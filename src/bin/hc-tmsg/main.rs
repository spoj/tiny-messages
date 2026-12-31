#![forbid(unsafe_code)]
//! Address Herdr Core (HC) terminals by message tag or dedicated Iroh identity.
//! Messages never become terminal input.

use anyhow::{Context, Result, bail, ensure};
use clap::{Args, Parser, Subcommand};
use serde_json::{Value, json};
use std::{
    collections::HashSet,
    env,
    ffi::OsString,
    io::IsTerminal,
    path::{Path, PathBuf},
    process::{Command, ExitCode},
};
use tiny_messages::{
    identity::{
        LocalIdentity, default_state_dir, delete_identity, init_identity, load_identity,
        read_default_identity_name,
    },
    net::RelaySetting,
    peers::{
        PeerDirectory, default_writable_peers_file, register_local_peer, unregister_local_peer,
        upsert_peer,
    },
};

#[derive(Parser)]
#[command(
    name = "hc-tmsg",
    version,
    about = "Address HC terminals with Tiny Messages",
    override_usage = "hc-tmsg [OPTIONS] [--] <PROGRAM> [ARGS]...\n       hc-tmsg [OPTIONS] <COMMAND>",
    after_help = "Example: hc-tmsg --bg --name reviewer pi\nSend to it with: tmsg send <peer> --tag <tag> -\nBy default terminals share the default tmsg identity (or TMSG_AS), each with its own tag. Messages never become terminal input."
)]
struct Cli {
    /// Local state directory for tmsg keys and local-peers.json.
    #[arg(long, env = "TMSG_STATE_DIR", global = true)]
    state_dir: Option<PathBuf>,

    /// Explicit JSON peer file(s) forwarded to tmsg.
    #[arg(long = "peers", global = true)]
    peers: Vec<PathBuf>,

    /// Relay override forwarded to tmsg (URL, 'n0', or 'none').
    #[arg(long, env = "TMSG_RELAY", global = true)]
    relay: Option<String>,

    /// Use a named identity instead of terminal labels; launch/here bind it without a tag.
    #[arg(long = "as", value_name = "NAME", conflicts_with = "term")]
    identity: Option<String>,

    /// Inspect or act on another local HC terminal by HC name/ID instead of the current terminal.
    #[arg(long)]
    term: Option<String>,

    /// Launch/bind with a dedicated identity and publish its public ID in peers.json.
    #[arg(long)]
    register: bool,

    /// Machine-readable JSON output.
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
    /// Print the terminal's messaging address without attaching.
    #[arg(long)]
    bg: bool,
    /// Local HC terminal name.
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
    /// Bind the current HC terminal for messaging (idempotent).
    Here,
    /// Print this terminal's identity name, Iroh EndpointId, and optional tag.
    Addr,
    /// Ping another peer from this terminal's Iroh identity.
    Ping {
        peer: String,
        #[arg(long, default_value_t = 3)]
        count: usize,
        #[arg(long, default_value_t = 30)]
        timeout: u64,
    },
    /// Send a real-time message from this terminal's Iroh identity.
    Send {
        peer: String,
        input: Option<String>,
        /// Destination tag, as shown by the receiving terminal's hc-tmsg addr.
        #[arg(long, value_name = "NAME")]
        tag: Option<String>,
        #[arg(long)]
        text: Option<String>,
        #[arg(long)]
        attach: Option<PathBuf>,
        #[arg(long, default_value_t = 30)]
        timeout: u64,
        #[arg(long, default_value_t = 0)]
        retry: u64,
    },
    /// Send a live request-reply call from this terminal's Iroh identity.
    Call {
        peer: String,
        input: Option<String>,
        #[arg(long)]
        text: Option<String>,
        #[arg(long, default_value_t = 60)]
        timeout: u64,
        #[arg(long, default_value_t = 0)]
        retry: u64,
    },
    /// Wait for one incoming real-time message (exit 124 on timeout).
    Wait {
        #[command(flatten)]
        subscription: Subscription,
        #[arg(long, default_value_t = 180)]
        timeout: u64,
    },
    /// Stream incoming real-time messages.
    Listen {
        #[command(flatten)]
        subscription: Subscription,
        #[arg(long)]
        max: Option<usize>,
        #[arg(long)]
        timeout: Option<u64>,
    },
    /// Remove stale auto-named dedicated HC identities and their local peer entries.
    Clean,
    #[command(external_subcommand)]
    Program(Vec<OsString>),
}

#[derive(Args)]
struct Subscription {
    #[arg(long)]
    allow: Vec<String>,
    #[arg(long)]
    allow_any: bool,
    #[arg(long)]
    save_dir: Option<PathBuf>,
    /// Select message tags (repeatable; overrides the terminal's tag).
    #[arg(long = "tag", value_name = "NAME")]
    tags: Vec<String>,
}

impl Subscription {
    fn apply(&self, cmd: &mut Command, terminal_tag: Option<&str>) {
        for peer in &self.allow {
            cmd.arg("--allow").arg(peer);
        }
        if self.allow_any {
            cmd.arg("--allow-any");
        }
        if let Some(dir) = &self.save_dir {
            cmd.arg("--save-dir").arg(dir);
        }
        let tags = self.tags.iter().map(String::as_str);
        for tag in tags.chain(terminal_tag.filter(|_| self.tags.is_empty())) {
            cmd.arg("--tag").arg(tag);
        }
    }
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
        let value: Value = serde_json::from_slice(&out.stderr)
            .or_else(|_| serde_json::from_slice(&out.stdout))
            .unwrap_or(Value::Null);
        let kind = value["error"]["kind"].as_str().unwrap_or("unknown error");
        let hint = value["error"]["hint"].as_str().unwrap_or("check hc --help");
        bail!("hc failed ({kind:?}): {hint:?}");
    }
    serde_json::from_slice(&out.stdout).context("expected JSON from hc")
}

fn find_tmsg_bin() -> PathBuf {
    if let Ok(exe) = env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let sibling = dir.join(if cfg!(windows) { "tmsg.exe" } else { "tmsg" });
        if sibling.is_file() {
            return sibling;
        }
    }
    PathBuf::from(if cfg!(windows) { "tmsg.exe" } else { "tmsg" })
}

fn random_hc_name() -> Result<String> {
    let mut rand = [0u8; 4];
    getrandom::fill(&mut rand).context("generate random HC suffix")?;
    Ok(format!("hc-{}", hex::encode(rand)))
}

fn label_value<'a>(term: &'a Value, key: &str) -> Option<&'a str> {
    term["labels"][key]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn term_address(term: &Value) -> Option<&str> {
    term["address"].as_str().or_else(|| term["id"].as_str())
}

fn local_term(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-_".contains(&c))
}

fn inspect_hc_term(explicit_term: Option<&str>) -> Result<Value> {
    let term = match explicit_term {
        Some(t) => t.to_string(),
        None => {
            env::var("HC_TERMINAL_ID").context("not inside an HC terminal (pass --term or --as)")?
        }
    };
    ensure!(local_term(&term), "expected a local HC terminal ID or name");
    hc(&["get", &term])
}

struct Binding {
    identity: LocalIdentity,
    state_dir: PathBuf,
    tag: Option<String>,
}

impl Binding {
    fn create(cli: &Cli, state_dir: &Path) -> Result<Self> {
        let (identity, tag) = if cli.identity.is_some() || cli.register {
            let name = cli.identity.clone().map_or_else(random_hc_name, Ok)?;
            let (identity, _) = init_identity(state_dir, &name, false, false)?;
            (identity, None)
        } else {
            let name = env::var("TMSG_AS").ok();
            (
                load_identity(state_dir, name.as_deref())?,
                Some(random_hc_name()?),
            )
        };
        let binding = Self {
            identity,
            state_dir: state_dir.to_path_buf(),
            tag,
        };
        if binding.tag.is_none() {
            binding.register(cli)?;
        }
        Ok(binding)
    }

    fn register(&self, cli: &Cli) -> Result<()> {
        let name = self.identity.name();
        let id = self.identity.id();
        let relay = RelaySetting::peer_relay_override(cli.relay.as_deref());
        let note = Some("hc terminal");
        register_local_peer(&self.state_dir, name, id, relay, note)?;
        if cli.register {
            let from_env;
            let explicit_peers = if cli.peers.is_empty() {
                from_env = env::var_os("TMSG_PEERS")
                    .map(|raw| {
                        env::split_paths(&raw)
                            .filter(|p| !p.as_os_str().is_empty())
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default();
                &from_env
            } else {
                &cli.peers
            };
            let shared = default_writable_peers_file(explicit_peers)?;
            upsert_peer(&shared, name, id, relay, note, None)?;
        }
        Ok(())
    }

    fn from_terminal(term: &Value, state_dir: &Path) -> Result<Self> {
        let name = label_value(term, "tmsg-as")
            .context("HC terminal has no tmsg-as label (run 'hc-tmsg here' first)")?;
        let state_dir = label_value(term, "tmsg-state-dir")
            .map(PathBuf::from)
            .unwrap_or_else(|| state_dir.to_path_buf());
        let identity = load_identity(&state_dir, Some(name))?;
        if let Some(id) = label_value(term, "tmsg-id") {
            ensure!(
                id == identity.id().to_string(),
                "HC label tmsg-id mismatch for '{name}'"
            );
        }
        Ok(Self {
            identity,
            state_dir,
            tag: label_value(term, "tmsg-tag").map(str::to_owned),
        })
    }

    fn labels(&self, label_state_dir: bool) -> Result<Vec<String>> {
        let mut labels = vec![
            format!("tmsg-as={}", self.identity.name()),
            format!("tmsg-id={}", self.identity.id()),
            format!("tmsg-tag={}", self.tag.as_deref().unwrap_or_default()),
        ];
        if label_state_dir {
            let abs = std::path::absolute(&self.state_dir)?;
            labels.push(format!("tmsg-state-dir={}", abs.display()));
        }
        Ok(labels)
    }

    fn print_addr(&self, term: Option<&str>, as_json: bool) -> Result<()> {
        if as_json {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "term": term,
                    "name": self.identity.name(),
                    "id": self.identity.id().to_string(),
                    "tag": self.tag,
                }))?
            );
        } else {
            println!("{}", self.addr_text());
        }
        Ok(())
    }

    fn addr_text(&self) -> String {
        let mut addr = format!("{} {}", self.identity.name(), self.identity.id());
        if let Some(tag) = &self.tag {
            addr.push(' ');
            addr.push_str(tag);
        }
        addr
    }

    fn tmsg(&self, cli: &Cli, action: &str) -> Command {
        let mut cmd = Command::new(find_tmsg_bin());
        cmd.arg("--as").arg(self.identity.name());
        cmd.arg("--state-dir").arg(&self.state_dir);
        for p in &cli.peers {
            cmd.arg("--peers").arg(p);
        }
        if let Some(relay) = &cli.relay {
            cmd.arg("--relay").arg(relay);
        }
        if cli.json {
            cmd.arg("--json");
        }
        cmd.arg(action);
        cmd
    }
}

fn resolve_binding(cli: &Cli, state_dir: &Path) -> Result<(Binding, Option<String>)> {
    if let Some(name) = &cli.identity {
        return Ok((
            Binding {
                identity: load_identity(state_dir, Some(name))?,
                state_dir: state_dir.to_path_buf(),
                tag: None,
            },
            None,
        ));
    }
    let term = inspect_hc_term(cli.term.as_deref())?;
    Ok((
        Binding::from_terminal(&term, state_dir)?,
        term_address(&term).map(str::to_owned),
    ))
}

fn exit_status(status: std::process::ExitStatus) -> ExitCode {
    ExitCode::from(
        status
            .code()
            .and_then(|c| u8::try_from(c).ok())
            .unwrap_or(1),
    )
}

fn launch(cli: &Cli, state_dir: &Path, prog: &[OsString]) -> Result<ExitCode> {
    ensure!(!prog.is_empty(), "missing program to launch");
    let binding = Binding::create(cli, state_dir)?;
    let mut cmd = Command::new("hc");
    cmd.arg("run");
    for (enabled, flag) in [
        (cli.launch.bg, "--bg"),
        (cli.launch.no_parent, "--no-parent"),
        (cli.launch.no_notify, "--no-notify"),
        (cli.launch.outlive_parent, "--outlive-parent"),
        (cli.launch.keep, "--keep"),
        (cli.launch.rm, "--rm"),
    ] {
        if enabled {
            cmd.arg(flag);
        }
    }
    if let Some(name) = &cli.launch.name {
        cmd.arg("--name").arg(name);
    }
    if let Some(cwd) = &cli.launch.cwd {
        cmd.arg("--cwd").arg(cwd);
    }
    for label in cli
        .launch
        .label
        .iter()
        .chain(binding.labels(cli.state_dir.is_some())?.iter())
    {
        cmd.arg("--label").arg(label);
    }

    if !cli.launch.bg && !cli.json && std::io::stdin().is_terminal() {
        eprintln!("{}", binding.addr_text());
        let status = cmd
            .arg("--")
            .args(prog)
            .status()
            .context("could not start hc run")?;
        return Ok(exit_status(status));
    }

    let out = cmd
        .args(["--json", "--"])
        .args(prog)
        .output()
        .context("could not start hc run")?;
    let mut val = parse_hc(out)?;
    if cli.json {
        if let Some(obj) = val.as_object_mut() {
            obj.insert("tmsg_as".into(), json!(binding.identity.name()));
            obj.insert("tmsg_id".into(), json!(binding.identity.id().to_string()));
            obj.insert("tmsg_tag".into(), json!(binding.tag));
        }
        println!("{}", serde_json::to_string_pretty(&val)?);
    } else {
        println!(
            "{} {}",
            term_address(&val).unwrap_or("-"),
            binding.addr_text()
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn bind_here(cli: &Cli, state_dir: &Path) -> Result<()> {
    let term = inspect_hc_term(cli.term.as_deref())?;
    let addr = term_address(&term).context("hc get missing terminal address")?;
    ensure!(local_term(addr), "expected a local HC terminal address");
    if cli.identity.is_none() && label_value(&term, "tmsg-as").is_some() {
        let binding = Binding::from_terminal(&term, state_dir)?;
        if !cli.register || binding.tag.is_none() {
            if cli.register {
                binding.register(cli)?;
            }
            return binding.print_addr(Some(addr), cli.json);
        }
    }

    let labeled_state = label_value(&term, "tmsg-state-dir").map(Path::new);
    let state_dir = if cli.state_dir.is_some() {
        state_dir
    } else {
        labeled_state.unwrap_or(state_dir)
    };
    let binding = Binding::create(cli, state_dir)?;
    let labels = binding.labels(cli.state_dir.is_some() || labeled_state.is_some())?;
    let args: Vec<_> = ["label", addr]
        .into_iter()
        .chain(labels.iter().map(String::as_str))
        .collect();
    hc(&args)?;
    binding.print_addr(Some(addr), cli.json)
}

fn clean(cli: &Cli, state_dir: &Path) -> Result<()> {
    let listed = hc(&["ls", "--all"])?;
    let terminals = listed["terminals"]
        .as_array()
        .or_else(|| listed.as_array())
        .context("hc ls missing terminal list; no identities cleaned")?;
    let mut live_names = HashSet::new();
    for item in terminals {
        let addr = term_address(item)
            .filter(|addr| local_term(addr))
            .context("hc ls missing local terminal address; no identities cleaned")?;
        let full = (!item["labels"].is_object())
            .then(|| hc(&["get", addr]))
            .transpose()?;
        let term = full.as_ref().unwrap_or(item);
        ensure!(
            term_address(term) == Some(addr) && term["labels"].is_object(),
            "hc get missing terminal details; no identities cleaned"
        );
        if let Some(name) = label_value(term, "tmsg-as") {
            live_names.insert(name.to_owned());
        }
    }
    let default = read_default_identity_name(state_dir)?;
    let env_identity = env::var("TMSG_AS").ok();
    let local = state_dir.join("local-peers.json");
    let mut removed = Vec::new();
    if local.exists() {
        let peers = PeerDirectory::load(&[local], state_dir)?;
        for peer in peers.peers() {
            let name = peer.name.as_str();
            let auto_named = name.strip_prefix("hc-").is_some_and(|s| {
                s.len() == 8 && s.bytes().all(|b| b"0123456789abcdef".contains(&b))
            });
            if auto_named
                && peer.note.as_deref() == Some("hc terminal")
                && default.as_deref() != Some(name)
                && env_identity.as_deref() != Some(name)
                && !live_names.contains(name)
                && let Ok(identity) = load_identity(state_dir, Some(name))
                && identity.id() == peer.id
                && delete_identity(state_dir, name)?
            {
                unregister_local_peer(state_dir, name)?;
                removed.push(name.to_owned());
            }
        }
    }
    if cli.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({ "removed": removed }))?
        );
    } else {
        println!("cleaned {} stale hc identities", removed.len());
    }
    Ok(())
}

fn run(cli: Cli) -> Result<ExitCode> {
    let state_dir = match &cli.state_dir {
        Some(path) => path.clone(),
        None => default_state_dir()?,
    };

    if let Action::Program(prog) = &cli.action {
        return launch(&cli, &state_dir, prog);
    }
    ensure!(
        cli.launch == Launch::default(),
        "launch options (--bg, --name, --cwd, ...) are only valid when launching a program"
    );
    match &cli.action {
        Action::Here => bind_here(&cli, &state_dir)?,
        Action::Clean => clean(&cli, &state_dir)?,
        Action::Addr => {
            let (binding, term) = resolve_binding(&cli, &state_dir)?;
            binding.print_addr(term.as_deref(), cli.json)?;
        }
        action => {
            let (binding, _) = resolve_binding(&cli, &state_dir)?;
            return run_tmsg(&cli, &binding, action);
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn run_tmsg(cli: &Cli, binding: &Binding, action: &Action) -> Result<ExitCode> {
    let mut cmd;
    match action {
        Action::Ping {
            peer,
            count,
            timeout,
        } => {
            cmd = binding.tmsg(cli, "ping");
            cmd.arg(peer)
                .arg("--count")
                .arg(count.to_string())
                .arg("--timeout")
                .arg(timeout.to_string());
        }
        Action::Send {
            peer,
            input,
            tag,
            text,
            attach,
            timeout,
            retry,
        } => {
            cmd = binding.tmsg(cli, "send");
            cmd.arg(peer)
                .arg("--timeout")
                .arg(timeout.to_string())
                .arg("--retry")
                .arg(retry.to_string());
            if let Some(tag) = tag {
                cmd.arg("--tag").arg(tag);
            }
            if let Some(text) = text {
                cmd.arg("--text").arg(text);
            }
            if let Some(path) = attach {
                cmd.arg("--attach").arg(path);
            }
            cmd.args(input);
        }
        Action::Call {
            peer,
            input,
            text,
            timeout,
            retry,
        } => {
            cmd = binding.tmsg(cli, "call");
            cmd.arg(peer)
                .arg("--timeout")
                .arg(timeout.to_string())
                .arg("--retry")
                .arg(retry.to_string());
            if let Some(text) = text {
                cmd.arg("--text").arg(text);
            }
            cmd.args(input);
        }
        Action::Wait {
            subscription,
            timeout,
        } => {
            cmd = binding.tmsg(cli, "recv");
            cmd.arg("--timeout").arg(timeout.to_string());
            subscription.apply(&mut cmd, binding.tag.as_deref());
        }
        Action::Listen {
            subscription,
            max,
            timeout,
        } => {
            cmd = binding.tmsg(cli, "listen");
            if let Some(max) = max {
                cmd.arg("--max").arg(max.to_string());
            }
            if let Some(timeout) = timeout {
                cmd.arg("--timeout").arg(timeout.to_string());
            }
            subscription.apply(&mut cmd, binding.tag.as_deref());
        }
        _ => unreachable!(),
    }
    let status = cmd.status().context("failed to execute tmsg")?;
    Ok(exit_status(status))
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("hc-tmsg: {err:#}");
            ExitCode::FAILURE
        }
    }
}
