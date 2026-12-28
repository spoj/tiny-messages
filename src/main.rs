#![forbid(unsafe_code)]
mod git;
mod log;
mod mail;
mod roster;
mod store;

use anyhow::{Context, Result, bail, ensure};
use clap::{Args, Parser, Subcommand};
use git::Git;
use roster::Card;
use serde_json::json;
use std::{
    fs::File,
    io::{self, IsTerminal, Read},
    path::{Path, PathBuf},
};
use store::{Bootstrap, Identity, State, write_file};

#[derive(Parser)]
#[command(
    name = "tmsg",
    version,
    about = "Signed, encrypted mail over a private Git repository"
)]
struct Cli {
    /// Private local data directory. Use a distinct home for the admin and each device.
    #[arg(long, global = true, env = "TMSG_HOME")]
    home: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}
#[derive(Args)]
struct Content {
    /// Text file or - for stdin (default). Omit for a captionless file at a terminal.
    input: Option<PathBuf>,
    /// Include a single regular file up to 4 MiB.
    #[arg(long)]
    attach: Option<PathBuf>,
}
#[derive(Subcommand)]
enum Command {
    /// Generate keys if needed and print the public enrollment row.
    Device,
    /// Initialize an empty Git remote with a new admin key. Prints the bootstrap.
    Init { url: String },
    /// Print a fresh public trust checkpoint for new devices.
    Bootstrap,
    /// Enroll a trusted public device row (admin only).
    Admit {
        #[arg(default_value = "-")]
        row: PathBuf,
    },
    /// Permanently retire a device fingerprint (admin only).
    Remove { fp: String },
    /// Pin a trusted bootstrap JSON file (or -) and fetch the mailbox.
    Join { url: String, bootstrap: PathBuf },
    /// List current device fingerprints from local state.
    Members,
    /// Fetch and verify new mail and reconcile an interrupted push.
    Sync {
        /// Revalidate the complete history, preserving local acknowledgements.
        #[arg(long)]
        rescan: bool,
    },
    /// Send to a fingerprint or a repo-url#fingerprint address.
    Send {
        to: String,
        #[command(flatten)]
        content: Content,
    },
    /// Reply to the verified signer of an incoming message.
    Reply {
        id: String,
        #[command(flatten)]
        content: Content,
    },
    /// Read locally without fetching or marking messages read.
    Inbox {
        /// Include messages previously marked read.
        #[arg(long)]
        all: bool,
        /// Print a JSON array, including full IDs and attachment metadata.
        #[arg(long)]
        json: bool,
    },
    /// Mark one message read locally.
    Ack { id: String },
    /// Explicitly fetch, verify and decrypt one attachment to a new path.
    Save {
        id: String,
        #[arg(long)]
        out: PathBuf,
    },
}

fn input(path: &Path, limit: usize, stdin: bool) -> Result<Vec<u8>> {
    let reader: Box<dyn Read> = if stdin && path == Path::new("-") {
        Box::new(io::stdin().lock())
    } else {
        let f = File::open(path).context("cannot read input file")?;
        ensure!(f.metadata()?.is_file(), "expected a regular file");
        Box::new(f)
    };
    let mut b = Vec::new();
    reader.take(limit as u64 + 1).read_to_end(&mut b)?;
    ensure!(b.len() <= limit, "input exceeds {limit} bytes");
    Ok(b)
}

fn bootstrap(s: &State) -> Result<()> {
    let mut pin = s.pin.clone();
    pin.checkpoint = s
        .tip
        .clone()
        .context("genesis not yet published: run sync")?;
    println!("{}", serde_json::to_string(&pin)?);
    Ok(())
}

fn init(g: &Git, url: &str) -> Result<()> {
    ensure!(
        !g.home.join("age.key").try_exists()?,
        "use a separate admin home"
    );
    let url = g.configure(url)?;
    ensure!(
        g.str_out(&["ls-remote", "--refs", "origin"])?.is_empty(),
        "use a new empty remote"
    );
    if !g.home.join("sign").try_exists()? {
        g.keypair()?;
    }
    let me = Identity::load(g)?;
    let pin = Bootstrap {
        v: 1,
        genesis: String::new(),
        admin: me.sign.clone(),
        checkpoint: String::new(),
    };
    let mut s = State::new(url, pin);
    g.run(&["mktree"], &[])?;
    s.prepare(g, &me, log::EMPTY, &[], None)?;
    s.publish(g, &me)?;
    bootstrap(&s)
}

fn join(g: &Git, url: &str, src: &Path) -> Result<()> {
    let pin: Bootstrap = serde_json::from_slice(&input(src, 8192, true)?)?;
    pin.validate()?;
    let me = Identity::load(g).context("run device first")?;
    let (own, _) = me.member()?;
    let mut s = State::new(g.configure(url)?, pin);
    s.sync(g, &me, false)?;
    if me.active(&s).is_err() {
        eprintln!(
            "device {} is not enrolled in the current roster",
            own.short()
        );
    }
    Ok(())
}

fn send(
    g: &Git,
    s: &mut State,
    me: &Identity,
    to: &str,
    reply: Option<String>,
    content: Content,
) -> Result<()> {
    let from = me.active(s)?.id();
    let target = s.address(to)?.clone();
    let text = if content.input.is_none() && content.attach.is_some() && io::stdin().is_terminal() {
        String::new()
    } else {
        let path = content.input.as_deref().unwrap_or(Path::new("-"));
        String::from_utf8(input(path, mail::MAX_TEXT, true)?)
            .context("expected UTF-8 message text")?
    };
    let (file, tree) = if let Some(path) = content.attach {
        let name = path
            .file_name()
            .and_then(|s| s.to_str())
            .context("expected a UTF-8 display name")?;
        let (info, cipher) =
            mail::seal_file(&target.age, name, &input(&path, mail::MAX_FILE, false)?)?;
        (Some(info), g.attachment(&cipher)?)
    } else {
        (None, log::EMPTY.to_owned())
    };
    let msg = mail::Message {
        from,
        to: target.id(),
        reply,
        text,
        file,
    };
    let body = mail::seal(&target.age, &s.pin.genesis, &msg)?;
    s.prepare(g, me, &tree, &body, Some(target))
}

fn inbox(g: &Git, s: &State, me: &Identity, all: bool, as_json: bool) -> Result<()> {
    me.member()?;
    let mut items = Vec::new();
    for entry in s.inbox.iter().filter(|e| all || e.unread) {
        let (msg, _) = s.message(g, me, entry)?;
        let from = &entry.from[..16];
        if as_json {
            items.push(json!({"id":entry.id,"from":from,"reply":msg.reply,"text":msg.text,"file":msg.file,"unread":entry.unread}));
        } else {
            println!("{}  from {from}", entry.id);
            if let Some(parent) = msg.reply {
                println!("  reply to {parent}");
            }
            if let Some(f) = msg.file {
                println!("  attachment {:?} ({} bytes)", f.name, f.bytes);
            }
            // Quote controls from untrusted messages, including terminal escapes.
            println!("{:?}", msg.text);
        }
    }
    if as_json {
        println!("{}", serde_json::to_string(&items)?);
    }
    Ok(())
}

fn run() -> Result<()> {
    let cli = Cli::parse();
    let path = cli
        .home
        .or_else(|| dirs::data_local_dir().map(|p| p.join("tiny-messages")))
        .context("specify --home")?;
    let (g, _lock) = store::locked(path)?;
    use Command::*;
    let cmd = match cli.command {
        Device => {
            print!("{}", g.device()?.row());
            return Ok(());
        }
        Init { url } => return init(&g, &url),
        Join { url, bootstrap } => return join(&g, &url, &bootstrap),
        cmd => cmd,
    };
    let mut s = State::read(&g)?;
    let me = Identity::load(&g)?;
    me.check(&s)?;
    match cmd {
        Bootstrap => return bootstrap(&s),
        Members => {
            for fp in s.roster.members.keys() {
                println!("{fp}");
            }
            return Ok(());
        }
        Sync { rescan } => {
            if let Some(id) = s.sync(&g, &me, rescan)? {
                println!("{id}");
            }
            return Ok(());
        }
        Inbox { all, json } => return inbox(&g, &s, &me, all, json),
        Ack { id } => {
            s.inbox
                .iter_mut()
                .find(|m| m.id == id)
                .context("no such message")?
                .unread = false;
            return s.save(&g);
        }
        Save { id, out } => {
            ensure!(!out.try_exists()?, "destination already exists");
            let entry = s
                .inbox
                .iter()
                .find(|e| e.id == id)
                .context("no such message")?;
            let (msg, tree) = s.message(&g, &me, entry)?;
            let info = msg.file.context("message has no file")?;
            let blob = g.file_oid(&tree)?.context("invalid attachment tree")?;
            let bytes = mail::open_file(me.member()?.1, &info, &g.download(&blob)?)?;
            return write_file(&out, &bytes, false);
        }
        _ => (),
    }
    ensure!(
        s.pending.is_none(),
        "a previous push is unresolved: run sync first"
    );
    s.sync(&g, &me, false)?;
    match cmd {
        Admit { .. } | Remove { .. } => {
            ensure!(me.sign == s.pin.admin, "admin home required");
            let mut next = s.roster.clone();
            if let Admit { row } = cmd {
                let data = String::from_utf8(input(&row, 8192, true)?)?;
                let card = Card::parse(data.trim_end_matches(['\r', '\n']))?;
                ensure!(
                    next.members.insert(card.short(), card).is_none(),
                    "already enrolled or conflicting key"
                );
            } else if let Remove { fp } = cmd {
                next.members.remove(&fp).context("not an active device")?;
            }
            let body = next.body();
            s.roster.clone().replace(&s.pin.admin, body.as_bytes())?;
            s.prepare(&g, &me, log::EMPTY, body.as_bytes(), None)?;
        }
        Send { to, content } => send(&g, &mut s, &me, &to, None, content)?,
        Reply { id, content } => {
            let from = s
                .inbox
                .iter()
                .find(|m| m.id == id)
                .context("no such message")?
                .from
                .clone();
            ensure!(
                s.address(&from[..16])?.id() == from,
                "the original sender is no longer active"
            );
            send(&g, &mut s, &me, &from[..16], Some(id), content)?;
        }
        _ => bail!("unsupported operation"),
    }
    println!("{}", s.publish(&g, &me)?);
    Ok(())
}

fn main() -> std::process::ExitCode {
    match run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("tmsg: {e:#}");
            std::process::ExitCode::FAILURE
        }
    }
}
