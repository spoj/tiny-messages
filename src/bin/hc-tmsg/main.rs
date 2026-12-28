#![forbid(unsafe_code)]
//! Local HC labels + an encrypted text convention. No input is typed into a terminal.
mod messages;

use anyhow::{Context, Result, bail, ensure};
use clap::{Args, Parser, Subcommand};
use messages::{Content, Device, Endpoint};
use serde_json::{Value, json};
use std::{
    env,
    ffi::OsString,
    io::{self, IsTerminal},
    path::PathBuf,
    process::{Command, ExitCode},
    time::Duration,
};

#[derive(Parser)]
#[command(
    name = "hc-tmsg",
    version,
    about = "Give an HC terminal a Tiny Messages address",
    override_usage = "hc-tmsg [OPTIONS] [--] <PROGRAM> [ARGS]...\n       hc-tmsg [OPTIONS] <COMMAND>",
    after_help = "Example: hc-tmsg --bg --name reviewer pi\nInside the terminal: hc-tmsg addr, hc-tmsg wait, hc-tmsg reply ID -\nUse -- before a program named like a command. Messages never become terminal input."
)]
struct Cli {
    /// Select a joined Tiny Messages profile. Defaults to TMSG_HOME or the platform default.
    #[arg(long, env = "TMSG_HOME", hide_env_values = true)]
    home: Option<PathBuf>,
    /// Use this local device/route without HC (for scripts or a closed terminal).
    #[arg(long = "as", value_name = "DEVICE/ROUTE", conflicts_with = "term")]
    address: Option<Endpoint>,
    /// Use a local HC terminal's label instead of the current terminal.
    #[arg(long)]
    term: Option<String>,
    /// Resume a previous 16-hex route when launching or binding a terminal.
    #[arg(long)]
    route: Option<String>,
    /// Machine-readable output.
    #[arg(long, global = true)]
    json: bool,
    #[command(flatten)]
    launch: Launch,
    #[command(subcommand)]
    action: Action,
}

#[derive(Args, Default, PartialEq)]
#[command(next_help_heading = "Launch options")]
struct Launch {
    /// Print the terminal and message addresses without attaching.
    #[arg(long)]
    bg: bool,
    /// Local HC name, not a messaging alias.
    #[arg(long)]
    name: Option<String>,
    /// Start the program in this directory.
    #[arg(long)]
    cwd: Option<PathBuf>,
    #[arg(long, value_name = "KEY=VALUE")]
    label: Vec<String>,
    #[arg(long)]
    no_parent: bool,
    #[arg(long)]
    no_notify: bool,
    #[arg(long)]
    outlive_parent: bool,
    #[arg(long)]
    keep: bool,
    #[arg(long)]
    rm: bool,
}

#[derive(Subcommand)]
enum Action {
    /// Bind an already-running local terminal. Repeating this returns the same address.
    Here,
    /// Show this terminal's device/route.
    Addr,
    /// Show this route's local messages without acknowledging them.
    Inbox {
        #[arg(long)]
        all: bool,
        /// Fetch new messages first.
        #[arg(long)]
        sync: bool,
    },
    /// Fetch until this route has unread messages. No daemon or automatic acknowledgement.
    Wait {
        /// Stop starting new syncs after this many seconds (exit 124 on timeout).
        #[arg(long, default_value_t = 180)]
        timeout: u64,
    },
    /// Send to another terminal, including one on the same device.
    Send {
        to: Endpoint,
        #[command(flatten)]
        content: Content,
    },
    /// Reply to a routed message by its full commit ID.
    Reply {
        id: String,
        #[command(flatten)]
        content: Content,
    },
    /// Mark a message on this route read.
    Ack { id: String },
    /// Save a routed attachment to a new file.
    Save {
        id: String,
        #[arg(long)]
        out: PathBuf,
    },
    #[command(external_subcommand)]
    Program(Vec<OsString>),
}

fn hc(args: &[&str]) -> Result<Value> {
    let out = Command::new("hc")
        .args(args)
        .arg("--json")
        .output()
        .context("could not start hc")?;
    parse_hc(out)
}

fn parse_hc(out: std::process::Output) -> Result<Value> {
    if !out.status.success() {
        // HC reports errors on stderr even in JSON mode. Do not echo argv or screens.
        let value: Value = serde_json::from_slice(&out.stderr)
            .or_else(|_| serde_json::from_slice(&out.stdout))
            .unwrap_or(Value::Null);
        let kind = value["error"]["kind"].as_str().unwrap_or("unknown error");
        let hint = value["error"]["hint"].as_str().unwrap_or("check hc --help");
        bail!("hc failed ({kind:?}): {hint:?}");
    }
    serde_json::from_slice(&out.stdout).context("expected JSON from hc; check hc --version")
}

fn local_term(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-_".contains(&c))
}

// HC starts programs itself and need not inherit the launcher's environment.
// Keep a non-default profile path beside the address in *local* HC metadata.
fn home_label(home: &PathBuf) -> Result<String> {
    let path = std::path::absolute(home)?;
    let s = path.to_str().context("profile path must be UTF-8")?;
    ensure!(!s.chars().any(char::is_control), "invalid profile path");
    Ok(format!("tmsg-home={s}"))
}

fn endpoint(cli: &Cli) -> Result<(Device, Endpoint)> {
    let new = matches!(cli.action, Action::Program(_));
    let here = matches!(cli.action, Action::Here);
    ensure!(
        new || cli.launch == Launch::default(),
        "launch options need a program"
    );
    ensure!(
        new || here || cli.route.is_none(),
        "--route is for launch or here; select an existing address with --as"
    );
    if let Some(addr) = &cli.address {
        ensure!(!new && !here, "use --route when binding a terminal");
        let device = Device::open(cli.home.clone())?;
        device.check(addr)?;
        return Ok((device, addr.clone()));
    }
    let mut target = String::new();
    if new {
        ensure!(cli.term.is_none(), "--term selects an existing terminal");
    } else {
        let term = cli
            .term
            .clone()
            .or_else(|| env::var("HC_TERMINAL_ID").ok())
            .context("not in HC: use --term NAME or --as DEVICE/ROUTE")?;
        ensure!(local_term(&term), "expected a local HC terminal ID or name");
        let t = hc(&["get", &term])?;
        target = t["address"]
            .as_str()
            .filter(|s| local_term(s))
            .context("expected a local terminal")?
            .to_owned();
        if let Some(label) = t["labels"]["tmsg"].as_str() {
            let addr: Endpoint = label.parse()?;
            let mut home = cli.home.clone();
            if home.is_none()
                && let Some(path) = t["labels"]["tmsg-home"].as_str()
            {
                let p = PathBuf::from(path);
                ensure!(
                    p.is_absolute() && !path.starts_with(r"\\") && !path.starts_with("//"),
                    "expected local profile path"
                );
                home = Some(p);
            }
            let device = Device::open(home)?;
            device.check(&addr)?;
            ensure!(
                cli.route.as_ref().is_none_or(|r| r == &addr.route),
                "terminal already has a different route"
            );
            return Ok((device, addr));
        }
        ensure!(here, "this terminal has no address; use hc-tmsg here");
        ensure!(t["state"] == "live", "terminal is no longer live");
    }
    let device = Device::open(cli.home.clone())?;
    let addr = device.new_endpoint(cli.route.as_deref())?;
    if cli.route.is_some() {
        let list = hc(&["ls", "--label", &addr.label()])?;
        ensure!(
            list["terminals"].as_array().is_some_and(Vec::is_empty),
            "route already in use in this HC session"
        );
    }
    if here {
        let home = cli
            .home
            .as_ref()
            .map(home_label)
            .transpose()?
            .unwrap_or_else(|| "tmsg-home=".to_owned());
        hc(&["label", &target, &addr.label(), &home])?;
    }
    Ok((device, addr))
}

fn launch(cli: &Cli, argv: &[OsString], addr: &Endpoint) -> Result<ExitCode> {
    let opts = &cli.launch;
    let mut cmd = Command::new("hc");
    cmd.args(["run", "--bg", "--json", "--label", &addr.label()]);
    if let Some(home) = &cli.home {
        cmd.arg("--label").arg(home_label(home)?);
    }
    if let Some(v) = &opts.name {
        cmd.arg("--name").arg(v);
    }
    if let Some(v) = &opts.cwd {
        cmd.arg("--cwd").arg(v);
    }
    for s in &opts.label {
        ensure!(
            !s.starts_with("tmsg=") && !s.starts_with("tmsg-home="),
            "reserved HC label"
        );
        cmd.arg("--label").arg(s);
    }
    for (flag, enabled) in [
        ("--no-parent", opts.no_parent),
        ("--no-notify", opts.no_notify),
        ("--outlive-parent", opts.outlive_parent),
        ("--keep", opts.keep),
        ("--rm", opts.rm),
    ] {
        if enabled {
            cmd.arg(flag);
        }
    }
    // Only locally supplied argv is passed to HC. No shell interpolation or message input.
    let mut details = parse_hc(
        cmd.arg("--")
            .args(argv)
            .output()
            .context("could not start hc")?,
    )?;
    let term = details["address"]
        .as_str()
        .filter(|s| local_term(s))
        .context("no local address in hc response")?;
    if cli.json {
        details["tmsg"] = json!(addr.to_string());
        println!("{details}");
    } else if opts.bg || !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        println!("{term} {addr}");
    } else {
        eprintln!("{term} {addr}");
        let status = Command::new("hc").args(["attach", term]).status()?;
        return Ok(ExitCode::from(status.code().unwrap_or(1) as u8));
    }
    Ok(ExitCode::SUCCESS)
}

fn run() -> Result<ExitCode> {
    let cli = Cli::parse();
    let (device, addr) = endpoint(&cli)?;
    match cli.action {
        Action::Program(ref argv) => return launch(&cli, argv, &addr),
        Action::Here | Action::Addr => {
            if cli.json {
                println!("{}", json!({"tmsg":addr.to_string()}))
            } else {
                println!("{addr}")
            }
        }
        Action::Send { to, content } => device.send(&addr, &to, None, content)?,
        Action::Reply { id, content } => {
            let to = device.find(&addr, &id)?;
            device.send(&addr, &to, Some(&id), content)?;
        }
        Action::Inbox { all, sync } => {
            if sync {
                device.sync()?;
            }
            if !device.inbox(&addr, all, cli.json)? && cli.json {
                println!("[]");
            }
        }
        Action::Wait { timeout } => {
            let start = std::time::Instant::now();
            let limit = Duration::from_secs(timeout);
            while !device.inbox(&addr, false, cli.json)? {
                if start.elapsed() >= limit {
                    return Ok(ExitCode::from(124));
                }
                device.sync()?;
                if device.inbox(&addr, false, cli.json)? {
                    break;
                }
                std::thread::sleep(
                    Duration::from_secs(10).min(limit.saturating_sub(start.elapsed())),
                );
            }
        }
        Action::Ack { id } => {
            device.find(&addr, &id)?;
            device.action("ack", &id, None)?;
        }
        Action::Save { id, out } => {
            device.find(&addr, &id)?;
            device.action("save", &id, Some(out))?;
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn main() -> ExitCode {
    run().unwrap_or_else(|e| {
        eprintln!("hc-tmsg: {e:#}");
        ExitCode::FAILURE
    })
}
