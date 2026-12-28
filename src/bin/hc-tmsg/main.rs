#![forbid(unsafe_code)]
//! Give each Herdr Core (HC) terminal its own distinct Iroh identity for `tmsg`.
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
        default_state_dir, delete_identity, init_identity, list_identities, load_identity,
        local_peers_path, validate_name,
    },
    peers::{default_writable_peers_file, remove_peer, upsert_peer},
};

#[derive(Parser)]
#[command(
    name = "hc-tmsg",
    version,
    about = "Give each HC terminal its own Iroh identity for Tiny Messages",
    override_usage = "hc-tmsg [OPTIONS] [--] <PROGRAM> [ARGS]...\n       hc-tmsg [OPTIONS] <COMMAND>",
    after_help = "Example: hc-tmsg --bg --name reviewer pi\nInside the terminal: hc-tmsg addr, hc-tmsg wait --json, hc-tmsg send <peer> -\nEach terminal gets its own Iroh keypair and EndpointId. Messages never become terminal input."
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

    /// Explicit identity name (overrides HC label lookup, or picks the name when launching/binding).
    #[arg(long = "as", value_name = "NAME", conflicts_with = "term")]
    identity: Option<String>,

    /// Inspect or act on another local HC terminal by HC name/ID instead of the current terminal.
    #[arg(long)]
    term: Option<String>,

    /// Also register this terminal's public EndpointId into the synced dotfiles peers.json.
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
    /// Print the terminal and Iroh identity without attaching.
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
    /// Bind the current HC terminal to its own Iroh identity (idempotent).
    Here,
    /// Print this terminal's identity name and Iroh EndpointId.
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
    /// Wait for one incoming real-time message on this terminal's EndpointId (exit 124 on timeout).
    Wait {
        #[arg(long = "allow")]
        allow: Vec<String>,
        #[arg(long)]
        allow_any: bool,
        #[arg(long, default_value_t = 180)]
        timeout: u64,
        #[arg(long)]
        save_dir: Option<PathBuf>,
    },
    /// Stream incoming real-time messages on this terminal's EndpointId.
    Listen {
        #[arg(long = "allow")]
        allow: Vec<String>,
        #[arg(long)]
        allow_any: bool,
        #[arg(long)]
        max: Option<usize>,
        #[arg(long)]
        timeout: Option<u64>,
        #[arg(long)]
        save_dir: Option<PathBuf>,
    },
    /// Remove stale local `hc-*` keys and local-peers.json entries whose HC terminal is gone.
    Clean,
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

fn random_hc_identity_name() -> Result<String> {
    let mut rand = [0u8; 4];
    getrandom::fill(&mut rand).context("generate random hc identity suffix")?;
    Ok(format!("hc-{}", hex::encode(rand)))
}

fn label_value(term: &Value, key: &str) -> Option<String> {
    term["labels"][key]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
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
        None => env::var("HC_TERMINAL_ID")
            .context("not inside an HC terminal (pass --term or --as)")?,
    };
    ensure!(local_term(&term), "expected a local HC terminal ID or name");
    hc(&["get", &term])
}

fn ensure_hc_identity(
    state_dir: &Path,
    requested_name: Option<&str>,
    register_shared: bool,
    explicit_peers: &[PathBuf],
    relay: Option<&str>,
) -> Result<(String, String)> {
    let name = match requested_name {
        Some(n) => {
            validate_name(n)?;
            n.to_string()
        }
        None => random_hc_identity_name()?,
    };
    let (ident, _) = init_identity(state_dir, &name, false, false)?;
    let relay_val = relay.filter(|r| {
        !matches!(
            r.to_ascii_lowercase().as_str(),
            "n0" | "default" | "none" | "disabled" | "off"
        )
    });
    let local_peers = local_peers_path(state_dir);
    upsert_peer(
        &local_peers,
        &name,
        ident.id(),
        relay_val,
        Some("hc terminal"),
        None,
    )?;
    if register_shared {
        let shared = default_writable_peers_file(explicit_peers)?;
        upsert_peer(&shared, &name, ident.id(), relay_val, Some("hc terminal"), None)?;
    }
    Ok((name, ident.id().to_string()))
}

fn resolve_terminal_identity(cli: &Cli, state_dir: &Path) -> Result<(String, String, Option<String>)> {
    if let Some(ref name) = cli.identity {
        let ident = load_identity(state_dir, Some(name))?;
        let id = ident.id().to_string();
        return Ok((ident.name, id, None));
    }
    let term = inspect_hc_term(cli.term.as_deref())?;
    let term_id = term["address"]
        .as_str()
        .or_else(|| term["id"].as_str())
        .map(str::to_string);
    let Some(name) = label_value(&term, "tmsg-as") else {
        bail!("HC terminal has no tmsg-as label (run 'hc-tmsg here' first)");
    };
    let effective_state = label_value(&term, "tmsg-state-dir")
        .map(PathBuf::from)
        .unwrap_or_else(|| state_dir.to_path_buf());
    let ident = load_identity(&effective_state, Some(&name))?;
    let id = ident.id().to_string();
    if let Some(labeled_id) = label_value(&term, "tmsg-id") {
        ensure!(
            labeled_id == id,
            "HC label tmsg-id mismatch for '{name}'"
        );
    }
    Ok((ident.name, id, term_id))
}

fn run_tmsg_passthrough(cli: &Cli, state_dir: &Path, identity_name: &str, sub_args: &[OsString]) -> Result<ExitCode> {
    let mut cmd = Command::new(find_tmsg_bin());
    cmd.arg("--as").arg(identity_name);
    cmd.arg("--state-dir").arg(state_dir);
    for p in &cli.peers {
        cmd.arg("--peers").arg(p);
    }
    if let Some(ref r) = cli.relay {
        cmd.arg("--relay").arg(r);
    }
    if cli.json {
        cmd.arg("--json");
    }
    cmd.args(sub_args);
    let status = cmd.status().context("failed to execute tmsg")?;
    let code = status
        .code()
        .and_then(|c| u8::try_from(c).ok())
        .unwrap_or(1);
    Ok(ExitCode::from(code))
}

fn run(cli: Cli) -> Result<ExitCode> {
    let state_dir = match cli.state_dir {
        Some(ref p) => p.clone(),
        None => default_state_dir()?,
    };

    if !matches!(cli.action, Action::Program(_)) {
        ensure!(
            cli.launch == Launch::default(),
            "launch options (--bg, --name, --cwd, ...) are only valid when launching a program"
        );
    }

    match cli.action {
        Action::Program(ref prog) => {
            ensure!(!prog.is_empty(), "missing program to launch");
            let (name, id) = ensure_hc_identity(
                &state_dir,
                cli.identity.as_deref(),
                cli.register,
                &cli.peers,
                cli.relay.as_deref(),
            )?;

            let mut cmd = Command::new("hc");
            cmd.arg("run");
            if cli.launch.bg {
                cmd.arg("--bg");
            }
            if let Some(ref n) = cli.launch.name {
                cmd.arg("--name").arg(n);
            }
            if let Some(ref cwd) = cli.launch.cwd {
                cmd.arg("--cwd").arg(cwd);
            }
            if cli.launch.no_parent {
                cmd.arg("--no-parent");
            }
            if cli.launch.no_notify {
                cmd.arg("--no-notify");
            }
            if cli.launch.outlive_parent {
                cmd.arg("--outlive-parent");
            }
            if cli.launch.keep {
                cmd.arg("--keep");
            }
            if cli.launch.rm {
                cmd.arg("--rm");
            }
            for l in &cli.launch.label {
                cmd.arg("--label").arg(l);
            }
            cmd.arg("--label").arg(format!("tmsg-as={name}"));
            cmd.arg("--label").arg(format!("tmsg-id={id}"));
            if cli.state_dir.is_some() {
                let abs = std::path::absolute(&state_dir)?;
                cmd.arg("--label")
                    .arg(format!("tmsg-state-dir={}", abs.display()));
            }
            if cli.launch.bg || cli.json {
                cmd.arg("--json");
            }
            cmd.arg("--").args(prog);

            if !cli.launch.bg && !cli.json && std::io::stdin().is_terminal() {
                let status = cmd.status().context("could not start hc run")?;
                return Ok(ExitCode::from(
                    status.code().and_then(|c| u8::try_from(c).ok()).unwrap_or(1),
                ));
            }

            let out = cmd.output().context("could not start hc run")?;
            let mut val = parse_hc(out)?;
            if let Some(obj) = val.as_object_mut() {
                obj.insert("tmsg_as".into(), json!(name));
                obj.insert("tmsg_id".into(), json!(id));
            }
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&val)?);
            } else {
                let hc_id = val["id"].as_str().unwrap_or("-");
                println!("{hc_id} {name} {id}");
            }
            Ok(ExitCode::SUCCESS)
        }

        Action::Here => {
            let term = inspect_hc_term(cli.term.as_deref())?;
            let term_id = term["address"]
                .as_str()
                .or_else(|| term["id"].as_str())
                .context("hc get missing terminal address")?
                .to_string();
            let (name, id) = if let Some(existing) = label_value(&term, "tmsg-as") {
                ensure_hc_identity(
                    &state_dir,
                    Some(&existing),
                    cli.register,
                    &cli.peers,
                    cli.relay.as_deref(),
                )?
            } else {
                ensure_hc_identity(
                    &state_dir,
                    cli.identity.as_deref(),
                    cli.register,
                    &cli.peers,
                    cli.relay.as_deref(),
                )?
            };
            let mut args = vec![
                "label".to_string(),
                term_id.clone(),
                format!("tmsg-as={name}"),
                format!("tmsg-id={id}"),
            ];
            if cli.state_dir.is_some() {
                let abs = std::path::absolute(&state_dir)?;
                args.push(format!("tmsg-state-dir={}", abs.display()));
            }
            let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
            let _ = hc(&arg_refs)?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "term": term_id,
                        "name": name,
                        "id": id,
                    }))?
                );
            } else {
                println!("{name} {id}");
            }
            Ok(ExitCode::SUCCESS)
        }

        Action::Addr => {
            let (name, id, term) = resolve_terminal_identity(&cli, &state_dir)?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "term": term,
                        "name": name,
                        "id": id,
                    }))?
                );
            } else {
                println!("{name} {id}");
            }
            Ok(ExitCode::SUCCESS)
        }

        Action::Ping {
            ref peer,
            count,
            timeout,
        } => {
            let (name, _, _) = resolve_terminal_identity(&cli, &state_dir)?;
            let args = vec![
                OsString::from("ping"),
                OsString::from(peer),
                OsString::from("--count"),
                OsString::from(count.to_string()),
                OsString::from("--timeout"),
                OsString::from(timeout.to_string()),
            ];
            run_tmsg_passthrough(&cli, &state_dir, &name, &args)
        }

        Action::Send {
            ref peer,
            ref input,
            ref text,
            ref attach,
            timeout,
            retry,
        } => {
            let (name, _, _) = resolve_terminal_identity(&cli, &state_dir)?;
            let mut args = vec![
                OsString::from("send"),
                OsString::from(peer),
                OsString::from("--timeout"),
                OsString::from(timeout.to_string()),
                OsString::from("--retry"),
                OsString::from(retry.to_string()),
            ];
            if let Some(t) = text {
                args.push(OsString::from("--text"));
                args.push(OsString::from(t));
            }
            if let Some(a) = attach {
                args.push(OsString::from("--attach"));
                args.push(a.as_os_str().to_os_string());
            }
            if let Some(i) = input {
                args.push(OsString::from(i));
            }
            run_tmsg_passthrough(&cli, &state_dir, &name, &args)
        }

        Action::Call {
            ref peer,
            ref input,
            ref text,
            timeout,
            retry,
        } => {
            let (name, _, _) = resolve_terminal_identity(&cli, &state_dir)?;
            let mut args = vec![
                OsString::from("call"),
                OsString::from(peer),
                OsString::from("--timeout"),
                OsString::from(timeout.to_string()),
                OsString::from("--retry"),
                OsString::from(retry.to_string()),
            ];
            if let Some(t) = text {
                args.push(OsString::from("--text"));
                args.push(OsString::from(t));
            }
            if let Some(i) = input {
                args.push(OsString::from(i));
            }
            run_tmsg_passthrough(&cli, &state_dir, &name, &args)
        }

        Action::Wait {
            ref allow,
            allow_any,
            timeout,
            ref save_dir,
        } => {
            let (name, _, _) = resolve_terminal_identity(&cli, &state_dir)?;
            let mut args = vec![
                OsString::from("recv"),
                OsString::from("--timeout"),
                OsString::from(timeout.to_string()),
            ];
            for a in allow {
                args.push(OsString::from("--allow"));
                args.push(OsString::from(a));
            }
            if allow_any {
                args.push(OsString::from("--allow-any"));
            }
            if let Some(d) = save_dir {
                args.push(OsString::from("--save-dir"));
                args.push(d.as_os_str().to_os_string());
            }
            run_tmsg_passthrough(&cli, &state_dir, &name, &args)
        }

        Action::Listen {
            ref allow,
            allow_any,
            max,
            timeout,
            ref save_dir,
        } => {
            let (name, _, _) = resolve_terminal_identity(&cli, &state_dir)?;
            let mut args = vec![OsString::from("listen")];
            for a in allow {
                args.push(OsString::from("--allow"));
                args.push(OsString::from(a));
            }
            if allow_any {
                args.push(OsString::from("--allow-any"));
            }
            if let Some(m) = max {
                args.push(OsString::from("--max"));
                args.push(OsString::from(m.to_string()));
            }
            if let Some(t) = timeout {
                args.push(OsString::from("--timeout"));
                args.push(OsString::from(t.to_string()));
            }
            if let Some(d) = save_dir {
                args.push(OsString::from("--save-dir"));
                args.push(d.as_os_str().to_os_string());
            }
            run_tmsg_passthrough(&cli, &state_dir, &name, &args)
        }

        Action::Clean => {
            let listed = hc(&["ls", "--all"]).unwrap_or_else(|_| json!({}));
            let mut live_names: HashSet<String> = HashSet::new();
            let terminals = listed["terminals"]
                .as_array()
                .or_else(|| listed.as_array());
            if let Some(arr) = terminals {
                for item in arr {
                    if let Some(n) = label_value(item, "tmsg-as") {
                        live_names.insert(n);
                    } else if let Some(addr) = item["address"].as_str()
                        && local_term(addr)
                        && let Ok(full) = hc(&["get", addr])
                        && let Some(n) = label_value(&full, "tmsg-as")
                    {
                        live_names.insert(n);
                    }
                }
            }
            let local_peers = local_peers_path(&state_dir);
            let mut removed = Vec::new();
            for (name, _, _) in list_identities(&state_dir)? {
                if name.starts_with("hc-") && !live_names.contains(&name) {
                    let _ = remove_peer(&local_peers, &name);
                    let _ = delete_identity(&state_dir, &name);
                    removed.push(name);
                }
            }
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&json!({ "removed": removed }))?);
            } else {
                println!("cleaned {} stale hc identities", removed.len());
            }
            Ok(ExitCode::SUCCESS)
        }
    }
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
