use anyhow::{Context, Result, bail, ensure};
use clap::Args;
use serde_json::Value;
use std::{
    env, fmt,
    fs::File,
    io::{self, IsTerminal, Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    str::FromStr,
    time::{Duration, Instant},
};

#[derive(Args)]
pub struct Content {
    /// UTF-8 file or - for stdin. For a file without a caption, omit at an interactive terminal.
    input: Option<PathBuf>,
    /// Attach one file (up to 4 MiB).
    #[arg(long)]
    attach: Option<PathBuf>,
}

fn is_hex(s: &str, n: usize) -> bool {
    s.len() == n
        && s.bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

#[derive(Clone, Debug, PartialEq)]
pub struct Endpoint {
    fp: String,
    pub route: String,
}
impl Endpoint {
    pub fn label(&self) -> String {
        format!("tmsg={self}")
    }
}
impl fmt::Display for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.fp, self.route)
    }
}
impl FromStr for Endpoint {
    type Err = anyhow::Error;
    fn from_str(s: &str) -> Result<Self> {
        let (fp, route) = s.split_once('/').context("expected device/route")?;
        ensure!(
            is_hex(fp, 16) && is_hex(route, 16),
            "device and route must each be 16 lowercase hex digits"
        );
        Ok(Self {
            fp: fp.into(),
            route: route.into(),
        })
    }
}

// The device is *only* taken from the verified tmsg result. The sender can
// choose a return route on that device, never a different device or command.
fn routed(mut item: Value, route: &str) -> Option<Value> {
    let fp = item["from"].as_str()?;
    let (header, text) = item["text"].as_str()?.split_once('\n')?;
    let (src, dest) = header.strip_prefix("hc-tmsg/1 ")?.split_once(' ')?;
    if dest != route || !is_hex(src, 16) || !is_hex(fp, 16) {
        return None;
    }
    let sender = format!("{fp}/{src}");
    item["text"] = text.into();
    item["from"] = sender.into();
    Some(item)
}

pub struct Device {
    bin: PathBuf,
    home: Option<PathBuf>,
    fp: String,
}
impl Device {
    pub fn open(home: Option<PathBuf>) -> Result<Self> {
        let sibling =
            env::current_exe()?.with_file_name(format!("tmsg{}", env::consts::EXE_SUFFIX));
        let bin = if sibling.is_file() {
            sibling
        } else {
            PathBuf::from("tmsg")
        };
        let mut d = Self {
            home,
            bin,
            fp: String::new(),
        };
        // Require an existing profile before asking for the public device row.
        let members = d.read(&["members"])?;
        let row = d.read(&["device"])?;
        let fp = row
            .split_ascii_whitespace()
            .next()
            .context("empty device row")?;
        ensure!(
            is_hex(fp, 16) && members.lines().any(|m| m == fp),
            "not an enrolled device; check --home"
        );
        d.fp = fp.into();
        Ok(d)
    }
    pub fn check(&self, addr: &Endpoint) -> Result<()> {
        ensure!(
            addr.fp == self.fp,
            "address belongs to a different device; check --home"
        );
        Ok(())
    }
    pub fn new_endpoint(&self, route: Option<&str>) -> Result<Endpoint> {
        let route = match route {
            Some(s) => {
                ensure!(
                    is_hex(s, 16),
                    "expected 16 lowercase hex digits for --route"
                );
                s.to_owned()
            }
            None => {
                let mut bytes = [0; 8];
                getrandom::fill(&mut bytes)
                    .map_err(|e| anyhow::anyhow!("cannot generate route: {e}"))?;
                hex::encode(bytes)
            }
        };
        Ok(Endpoint {
            fp: self.fp.clone(),
            route,
        })
    }
    fn command(&self) -> Command {
        let mut cmd = Command::new(&self.bin);
        if let Some(home) = &self.home {
            cmd.arg("--home").arg(home);
        }
        cmd
    }
    fn read(&self, args: &[&str]) -> Result<String> {
        let start = Instant::now();
        loop {
            let out = self
                .command()
                .args(args)
                .output()
                .context("install tmsg beside hc-tmsg or on PATH")?;
            if out.status.success() {
                return Ok(String::from_utf8(out.stdout)?);
            }
            let err = String::from_utf8_lossy(&out.stderr);
            // Two local waiters can briefly overlap. Only retry a rejected lock,
            // never an uncertain push or any command carrying message input.
            if err.contains("another tmsg process is using this home")
                && start.elapsed() < Duration::from_secs(15)
            {
                std::thread::sleep(Duration::from_millis(400));
                continue;
            }
            bail!("tmsg {} failed: {:?}", args[0], err.trim());
        }
    }
    pub fn sync(&self) -> Result<()> {
        let output = self.read(&["sync"])?;
        if !output.is_empty() {
            eprintln!("reconciled pending publication: {:?}", output.trim());
        }
        Ok(())
    }
    fn items(&self, addr: &Endpoint, all: bool) -> Result<Vec<Value>> {
        let mut args = vec!["inbox", "--json"];
        if all {
            args.push("--all");
        }
        let rows: Vec<Value> = serde_json::from_str(&self.read(&args)?)?;
        Ok(rows
            .into_iter()
            .filter_map(|i| routed(i, &addr.route))
            .collect())
    }
    pub fn find(&self, addr: &Endpoint, id: &str) -> Result<Endpoint> {
        ensure!(is_hex(id, 40), "expected a full message ID");
        let item = self
            .items(addr, true)?
            .into_iter()
            .find(|m| m["id"] == id)
            .context("no such message on this route")?;
        item["from"].as_str().context("missing sender")?.parse()
    }
    pub fn inbox(&self, addr: &Endpoint, all: bool, json: bool) -> Result<bool> {
        let items = self.items(addr, all)?;
        if items.is_empty() {
            return Ok(false);
        }
        if json {
            println!("{}", serde_json::to_string(&items)?);
        } else {
            for item in items {
                println!(
                    "{}  from {}",
                    item["id"].as_str().context("missing id")?,
                    item["from"].as_str().context("missing sender")?
                );
                if let Some(parent) = item["reply"].as_str() {
                    println!("  reply to {parent}");
                }
                if let Some(name) = item["file"]["name"].as_str() {
                    println!("  attachment {name:?} ({} bytes)", item["file"]["bytes"]);
                }
                println!("{:?}", item["text"].as_str().context("missing text")?);
            }
        }
        Ok(true)
    }
    pub fn action(&self, verb: &str, id: &str, out: Option<PathBuf>) -> Result<()> {
        let mut cmd = self.command();
        cmd.args([verb, id]);
        if let Some(path) = out {
            cmd.arg("--out").arg(path);
        }
        ensure!(cmd.status()?.success(), "tmsg {verb} failed");
        Ok(())
    }
    pub fn send(
        &self,
        from: &Endpoint,
        to: &Endpoint,
        reply: Option<&str>,
        content: Content,
    ) -> Result<()> {
        let mut body = format!("hc-tmsg/1 {} {}\n", from.route, to.route).into_bytes();
        let limit = 65536 - body.len();
        if !(content.input.is_none() && content.attach.is_some() && io::stdin().is_terminal()) {
            let input = content.input.as_deref().unwrap_or(Path::new("-"));
            let reader: Box<dyn Read> = if input == Path::new("-") {
                Box::new(io::stdin().lock())
            } else {
                let f = File::open(input)?;
                ensure!(f.metadata()?.is_file(), "expected regular file");
                Box::new(f)
            };
            reader.take(limit as u64 + 1).read_to_end(&mut body)?;
            ensure!(body.len() <= 65536, "routed text exceeds {limit} bytes");
            std::str::from_utf8(&body).context("expected UTF-8 text")?;
        }
        let mut cmd = self.command();
        if let Some(id) = reply {
            cmd.args(["reply", id, "-"]);
        } else {
            cmd.args(["send", &to.fp, "-"]);
        }
        if let Some(path) = content.attach {
            cmd.arg("--attach").arg(path);
        }
        let mut child = cmd.stdin(Stdio::piped()).spawn()?;
        let sent = child.stdin.take().context("no pipe")?.write_all(&body);
        ensure!(
            child.wait()?.success(),
            "publication unconfirmed; run tmsg sync before retrying"
        );
        sent?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn routing_recognizes_only_a_strict_header() {
        let fp = "abcdef1234567890";
        let dst = "1234567890abcdef";
        let parse = |text: &str| routed(json!({"from":fp,"text":text}), dst);
        for text in [
            "hello",
            "hc-tmsg/1 abc 1234567890abcdef\n",
            "hc-tmsg/2 abcdef1234567890 1234567890abcdef\n",
            "hc-tmsg/1 abcdef1234567890 1234567890abcdef extra\n",
            "hc-tmsg/1 abcdef1234567890 a234567890abcdef\n",
        ] {
            assert!(parse(text).is_none());
        }
        let msg = parse("hc-tmsg/1 ffffffffffffffff 1234567890abcdef\na\nb").unwrap();
        assert_eq!(msg["from"], "abcdef1234567890/ffffffffffffffff");
        assert_eq!(msg["text"], "a\nb");
    }
}
