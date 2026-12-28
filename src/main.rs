#![forbid(unsafe_code)]

use anyhow::{Context, Result, bail, ensure};
use base64::Engine;
use clap::{Args, Parser, Subcommand};
use serde_json::{Value, json};
use std::{
    env,
    ffi::OsString,
    fs,
    io::{self, IsTerminal, Read, Write},
    net::SocketAddr,
    path::{Path, PathBuf},
    process::ExitCode,
    sync::Arc,
    time::Duration,
};
use tiny_messages::{
    identity::{
        LocalIdentity, default_state_dir, init_identity, list_identities, load_identity,
        read_default_identity_name, validate_name,
    },
    net::{
        ExchangeOpts, IncomingRequest, OutgoingResponse, RelaySetting, accept_and_handle,
        build_endpoint, run_exchange, run_ping,
    },
    peers::{
        Allowlist, PeerDirectory, default_writable_peers_file, remove_peer, upsert_peer,
    },
    wire::{
        DEFAULT_MAX_BYTES, RequestHeader, RequestKind, ResponseHeader, save_attachment,
    },
};

const EXIT_TIMEOUT: u8 = 124;

#[derive(Parser)]
#[command(
    name = "tmsg",
    version,
    about = "Real-time, post-quantum encrypted 1-to-1 messaging over Iroh",
    after_help = "Examples:\n  tmsg init mathk --default --register --relay https://aps1-1.relay.n0.iroh.link./\n  tmsg listen --as work-agent --json\n  printf 'hello' | tmsg send work-agent -\n  printf '{\"cmd\":\"hostname\"}' | tmsg call work-exec -"
)]
struct Cli {
    /// Local identity name (defaults to TMSG_AS or <state-dir>/default).
    #[arg(long = "as", env = "TMSG_AS", global = true, value_name = "NAME")]
    identity: Option<String>,

    /// Local directory for private keys and local state (never sync this directory).
    #[arg(long, env = "TMSG_STATE_DIR", global = true, value_name = "DIR")]
    state_dir: Option<PathBuf>,

    /// Explicit JSON peer file(s). When set, disables auto-discovery of dotfiles/local peer files.
    #[arg(long = "peers", global = true, value_name = "FILE")]
    peers: Vec<PathBuf>,

    /// Home relay override: relay URL, 'n0' (default global relays), or 'none' (direct IP only).
    #[arg(long, env = "TMSG_RELAY", global = true, value_name = "URL|n0|none")]
    relay: Option<String>,

    /// Maximum payload bytes accepted or received in a single message/response.
    #[arg(long, global = true, default_value_t = DEFAULT_MAX_BYTES)]
    max_bytes: usize,

    /// Machine-readable JSON output.
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Generate (or load) a per-program Iroh identity key locally.
    Init {
        /// Identity name ([a-z0-9._-], e.g. mathk, work-exec, reviewer).
        name: String,
        /// Also register this public EndpointId into the peers JSON file.
        #[arg(long)]
        register: bool,
        /// Save this name as the default local identity.
        #[arg(long)]
        default: bool,
        /// Preferred home relay URL to record in peers.json.
        #[arg(long = "peer-relay", value_name = "URL")]
        peer_relay: Option<String>,
        /// Optional human note stored in peers.json.
        #[arg(long)]
        note: Option<String>,
        /// Also set top-level default_relay in peers.json when registering.
        #[arg(long, value_name = "URL")]
        set_default_relay: Option<String>,
        /// Replace an existing private key (generates a new EndpointId).
        #[arg(long)]
        force: bool,
    },

    /// Print the active local identity's Iroh EndpointId.
    Id,

    /// Write the active local identity's public EndpointId into peers.json (never secrets).
    Register {
        /// Name to record in peers.json (defaults to the local identity name).
        #[arg(long)]
        alias: Option<String>,
        /// Preferred home relay URL to record for this peer.
        #[arg(long = "peer-relay", value_name = "URL")]
        peer_relay: Option<String>,
        /// Optional human note.
        #[arg(long)]
        note: Option<String>,
        /// Also set top-level default_relay in peers.json.
        #[arg(long, value_name = "URL")]
        set_default_relay: Option<String>,
    },

    /// Remove a peer entry from peers.json.
    Unregister { name: String },

    /// List known peers from peers.json (and local keys with --local).
    Peers {
        /// Show local private key identities in <state-dir>/keys instead of remote peers.
        #[arg(long)]
        local: bool,
    },

    /// Check live reachability, RTT, and active path (direct IP vs relay) to a peer.
    Ping {
        /// Peer name from peers.json or raw 64-hex EndpointId.
        peer: String,
        /// Number of echo round trips.
        #[arg(long, default_value_t = 3)]
        count: usize,
        #[command(flatten)]
        dial: DialOpts,
    },

    /// Send a 1-to-1 message (or file) and wait for real delivery confirmation.
    Send {
        /// Peer name from peers.json or raw 64-hex EndpointId.
        peer: String,
        #[command(flatten)]
        payload: PayloadOpts,
        #[command(flatten)]
        dial: DialOpts,
    },

    /// Send a 1-to-1 request and print the peer's live response on the same QUIC stream.
    Call {
        /// Peer name from peers.json or raw 64-hex EndpointId.
        peer: String,
        #[command(flatten)]
        payload: PayloadOpts,
        #[command(flatten)]
        dial: DialOpts,
    },

    /// Wait for one incoming message from an allowed peer, print it, ack, and exit (124 on timeout).
    Recv {
        #[command(flatten)]
        listen: ListenOpts,
        /// Timeout in seconds (exit 124 when expired with no message).
        #[arg(long, default_value_t = 180)]
        timeout: u64,
    },

    /// Stream incoming messages from allowed peers until interrupted or capped.
    Listen {
        #[command(flatten)]
        listen: ListenOpts,
        /// Exit after receiving this many messages.
        #[arg(long)]
        max: Option<usize>,
        /// Exit after this many seconds.
        #[arg(long)]
        timeout: Option<u64>,
    },

    /// Serve incoming ping, message, and request-reply calls from allowed peers.
    Serve {
        #[command(flatten)]
        listen: ListenOpts,
        /// Maximum concurrent in-flight requests.
        #[arg(long, default_value_t = 4)]
        concurrency: usize,
        /// Exit after handling this many non-ping requests/messages.
        #[arg(long)]
        max: Option<usize>,
        /// Exit after this many seconds.
        #[arg(long)]
        timeout: Option<u64>,
        /// Fixed local program invoked for incoming 'call' requests (request body passed on stdin).
        #[arg(long, value_name = "PROGRAM")]
        exec: Option<OsString>,
        /// Extra fixed arguments passed to --exec (follow '--').
        #[arg(last = true)]
        exec_args: Vec<OsString>,
    },
}

#[derive(Args, Default)]
struct DialOpts {
    /// Per-attempt timeout in seconds.
    #[arg(long, default_value_t = 30)]
    timeout: u64,
    /// Keep retrying dial for up to this many seconds if the peer is coming online.
    #[arg(long, default_value_t = 0)]
    retry: u64,
    /// Override the target peer's relay URL.
    #[arg(long = "peer-relay", value_name = "URL")]
    peer_relay: Option<String>,
    /// Direct IP:PORT hint(s) for the target peer (useful for local/offline LAN use).
    #[arg(long = "addr", value_name = "IP:PORT")]
    addrs: Vec<SocketAddr>,
}

#[derive(Args, Default)]
struct PayloadOpts {
    /// Input file path, or '-' to read stdin.
    input: Option<String>,
    /// Send inline UTF-8 text instead of a file/stdin.
    #[arg(long)]
    text: Option<String>,
    /// Send a binary/file attachment with its filename metadata.
    #[arg(long, value_name = "FILE")]
    attach: Option<PathBuf>,
    /// Explicit MIME content type.
    #[arg(long)]
    content_type: Option<String>,
}

#[derive(Args, Default)]
struct ListenOpts {
    /// Restrict inbound peers to these specific name(s) or 64-hex EndpointId(s).
    #[arg(long = "allow", value_name = "PEER")]
    allow: Vec<String>,
    /// Allow any Iroh peer regardless of peers.json (diagnostic only; off by default).
    #[arg(long)]
    allow_any: bool,
    /// Directory to save received file attachments safely (never overwrites).
    #[arg(long, value_name = "DIR")]
    save_dir: Option<PathBuf>,
    /// Write ready metadata JSON to this path once bound and online.
    #[arg(long, value_name = "PATH")]
    ready_file: Option<PathBuf>,
}

fn resolve_explicit_peers(cli_peers: &[PathBuf]) -> Vec<PathBuf> {
    if !cli_peers.is_empty() {
        return cli_peers.to_vec();
    }
    if let Some(raw) = env::var_os("TMSG_PEERS") {
        let paths: Vec<PathBuf> = env::split_paths(&raw)
            .filter(|p| !p.as_os_str().is_empty())
            .collect();
        if !paths.is_empty() {
            return paths;
        }
    }
    Vec::new()
}

fn resolve_relay_setting(
    cli_relay: Option<&str>,
    local_name: Option<&str>,
    dir: &PeerDirectory,
) -> Result<RelaySetting> {
    if let Some(raw) = cli_relay {
        return RelaySetting::parse(raw);
    }
    if let Some(name) = local_name
        && let Some(info) = dir.by_name.get(name)
        && let Some(ref url) = info.relay
    {
        return Ok(RelaySetting::Custom(url.clone()));
    }
    if let Some(ref url) = dir.default_relay {
        return Ok(RelaySetting::Custom(url.clone()));
    }
    Ok(RelaySetting::DefaultN0)
}

fn read_payload(opts: &PayloadOpts, max_bytes: usize) -> Result<(Vec<u8>, Option<String>, Option<String>)> {
    let sources = usize::from(opts.input.is_some())
        + usize::from(opts.text.is_some())
        + usize::from(opts.attach.is_some());
    ensure!(
        sources <= 1,
        "specify at most one of INPUT, --text, or --attach"
    );

    if let Some(ref text) = opts.text {
        let bytes = text.as_bytes().to_vec();
        ensure!(bytes.len() <= max_bytes, "payload exceeds max_bytes ({max_bytes})");
        let ct = opts
            .content_type
            .clone()
            .unwrap_or_else(|| "text/plain; charset=utf-8".to_string());
        return Ok((bytes, Some(ct), None));
    }

    if let Some(ref path) = opts.attach {
        let bytes = read_bounded_file(path, max_bytes)?;
        let fname = path
            .file_name()
            .and_then(|s| s.to_str())
            .map(str::to_string);
        let ct = opts
            .content_type
            .clone()
            .unwrap_or_else(|| "application/octet-stream".to_string());
        return Ok((bytes, Some(ct), fname));
    }

    match opts.input.as_deref() {
        Some("-") => {
            let bytes = read_bounded_stdin(max_bytes)?;
            let ct = opts.content_type.clone().unwrap_or_else(|| {
                if std::str::from_utf8(&bytes).is_ok() {
                    "text/plain; charset=utf-8".to_string()
                } else {
                    "application/octet-stream".to_string()
                }
            });
            Ok((bytes, Some(ct), None))
        }
        Some(path_str) => {
            let path = Path::new(path_str);
            let bytes = read_bounded_file(path, max_bytes)?;
            let fname = path
                .file_name()
                .and_then(|s| s.to_str())
                .map(str::to_string);
            let ct = opts.content_type.clone().unwrap_or_else(|| {
                if std::str::from_utf8(&bytes).is_ok() {
                    "text/plain; charset=utf-8".to_string()
                } else {
                    "application/octet-stream".to_string()
                }
            });
            Ok((bytes, Some(ct), fname))
        }
        None => {
            if !io::stdin().is_terminal() {
                let bytes = read_bounded_stdin(max_bytes)?;
                let ct = opts.content_type.clone().unwrap_or_else(|| {
                    if std::str::from_utf8(&bytes).is_ok() {
                        "text/plain; charset=utf-8".to_string()
                    } else {
                        "application/octet-stream".to_string()
                    }
                });
                return Ok((bytes, Some(ct), None));
            }
            bail!("provide INPUT (file or '-'), --text <str>, or --attach <file>");
        }
    }
}

fn read_bounded_file(path: &Path, max_bytes: usize) -> Result<Vec<u8>> {
    let meta = fs::metadata(path).with_context(|| format!("stat {}", path.display()))?;
    ensure!(
        meta.len() as usize <= max_bytes,
        "file {} ({} bytes) exceeds max_bytes ({max_bytes})",
        path.display(),
        meta.len()
    );
    fs::read(path).with_context(|| format!("read {}", path.display()))
}

fn read_bounded_stdin(max_bytes: usize) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    let mut limited = io::stdin().take((max_bytes as u64).saturating_add(1));
    limited.read_to_end(&mut buf).context("read stdin")?;
    ensure!(
        buf.len() <= max_bytes,
        "stdin exceeds max_bytes ({max_bytes})"
    );
    Ok(buf)
}

fn write_ready_info(
    ready_file: Option<&Path>,
    ident: &LocalIdentity,
    built: &tiny_messages::net::BuiltEndpoint,
) -> Result<()> {
    let addr = built.endpoint.addr();
    let ips: Vec<String> = addr.ip_addrs().map(|a| a.to_string()).collect();
    let relay_str = built
        .home_relay
        .as_ref()
        .map(ToString::to_string)
        .unwrap_or_else(|| "none".to_string());

    if let Some(path) = ready_file {
        let payload = json!({
            "name": ident.name,
            "id": ident.id().to_string(),
            "relay": built.home_relay.as_ref().map(ToString::to_string),
            "addrs": ips,
            "online_ms": built.online_ms,
        });
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp = path.with_extension("tmp");
        fs::write(&tmp, serde_json::to_vec_pretty(&payload)?)?;
        #[cfg(windows)]
        if path.exists() {
            let _ = fs::remove_file(path);
        }
        fs::rename(&tmp, path)?;
    }

    eprintln!(
        "READY name={} id={} relay={} addrs={} online_ms={}",
        ident.name,
        ident.id(),
        relay_str,
        ips.join(","),
        built.online_ms
    );
    Ok(())
}

fn format_incoming_json(
    req: &IncomingRequest,
    saved_to: Option<&Path>,
) -> Value {
    let (text, bytes_b64) = if saved_to.is_some() {
        (None, None)
    } else if let Ok(s) = std::str::from_utf8(&req.body) {
        (Some(s.to_string()), None)
    } else {
        (
            None,
            Some(base64::engine::general_purpose::STANDARD.encode(&req.body)),
        )
    };
    json!({
        "id": req.header.id,
        "kind": req.header.kind,
        "from": req.from_id.to_string(),
        "from_name": req.from_name,
        "content_type": req.header.content_type,
        "filename": req.header.filename,
        "bytes": req.body.len(),
        "text": text,
        "body_b64": bytes_b64,
        "saved_to": saved_to.map(|p| p.display().to_string()),
        "paths": req.paths,
    })
}

fn print_incoming_human(req: &IncomingRequest, saved_to: Option<&Path>) {
    let who = req
        .from_name
        .as_deref()
        .unwrap_or("unknown");
    let short = &req.from_id.to_string()[..12];
    if let Some(path) = saved_to {
        println!(
            "[{} {} ({short})] saved {} bytes -> {}",
            req.header.id,
            who,
            req.body.len(),
            path.display()
        );
    } else if let Ok(s) = std::str::from_utf8(&req.body) {
        println!("[{} {} ({short})] {}", req.header.id, who, s);
    } else {
        println!(
            "[{} {} ({short})] <binary {} bytes filename={:?}>",
            req.header.id,
            who,
            req.body.len(),
            req.header.filename
        );
    }
    let _ = io::stdout().flush();
}

async fn run_exec_handler(
    program: &OsString,
    args: &[OsString],
    ident: &LocalIdentity,
    req: &IncomingRequest,
    max_bytes: usize,
) -> OutgoingResponse {
    use tokio::io::AsyncWriteExt;
    use tokio::process::Command as TokioCommand;

    let mut cmd = TokioCommand::new(program);
    cmd.args(args)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .env("TMSG_FROM_ID", req.from_id.to_string())
        .env("TMSG_MSG_ID", &req.header.id)
        .env("TMSG_SELF_NAME", &ident.name)
        .env("TMSG_SELF_ID", ident.id().to_string());
    if let Some(ref name) = req.from_name {
        cmd.env("TMSG_FROM_NAME", name);
    }
    if let Some(ref ct) = req.header.content_type {
        cmd.env("TMSG_CONTENT_TYPE", ct);
    }
    if let Some(ref fname) = req.header.filename {
        cmd.env("TMSG_FILENAME", fname);
    }

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            return OutgoingResponse {
                header: ResponseHeader::err(
                    req.header.id.clone(),
                    format!("failed to spawn handler: {e}"),
                ),
                body: Vec::new(),
            };
        }
    };

    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(&req.body).await;
        let _ = stdin.shutdown().await;
    }

    let output = match child.wait_with_output().await {
        Ok(o) => o,
        Err(e) => {
            return OutgoingResponse {
                header: ResponseHeader::err(
                    req.header.id.clone(),
                    format!("handler wait failed: {e}"),
                ),
                body: Vec::new(),
            };
        }
    };

    if output.stdout.len() > max_bytes {
        return OutgoingResponse {
            header: ResponseHeader::err(
                req.header.id.clone(),
                format!(
                    "handler stdout ({} bytes) exceeds max_bytes ({max_bytes})",
                    output.stdout.len()
                ),
            ),
            body: Vec::new(),
        };
    }

    let code = output.status.code().unwrap_or(1);
    let ok = output.status.success();
    let stderr_str = String::from_utf8_lossy(&output.stderr).trim().to_string();
    let error = if ok || stderr_str.is_empty() {
        None
    } else {
        Some(stderr_str)
    };
    let ct = if std::str::from_utf8(&output.stdout).is_ok() {
        Some("text/plain; charset=utf-8".to_string())
    } else {
        Some("application/octet-stream".to_string())
    };
    OutgoingResponse {
        header: ResponseHeader {
            v: tiny_messages::wire::PROTOCOL_VERSION,
            id: req.header.id.clone(),
            ok,
            status: Some(code),
            content_type: ct,
            filename: None,
            error,
        },
        body: output.stdout,
    }
}

async fn run(cli: Cli) -> Result<ExitCode> {
    let state_dir = match cli.state_dir {
        Some(p) => p,
        None => default_state_dir()?,
    };
    let explicit_peers = resolve_explicit_peers(&cli.peers);

    match cli.command {
        Command::Init {
            name,
            register,
            default,
            peer_relay,
            note,
            set_default_relay,
            force,
        } => {
            let (ident, created) = init_identity(&state_dir, &name, force, default)?;
            let mut registered_in = None;
            if register {
                let target = default_writable_peers_file(&explicit_peers)?;
                let relay_for_entry = peer_relay
                    .as_deref()
                    .or(cli.relay.as_deref().filter(|r| !matches!(r.to_ascii_lowercase().as_str(), "n0" | "default" | "none" | "disabled" | "off")));
                upsert_peer(
                    &target,
                    &name,
                    ident.id(),
                    relay_for_entry,
                    note.as_deref(),
                    set_default_relay.as_deref(),
                )?;
                registered_in = Some(target);
            }
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "name": ident.name,
                        "id": ident.id().to_string(),
                        "created": created,
                        "default": default,
                        "key_path": ident.path.display().to_string(),
                        "registered_in": registered_in.map(|p| p.display().to_string()),
                    }))?
                );
            } else {
                println!("{}", ident.id());
            }
            Ok(ExitCode::SUCCESS)
        }

        Command::Id => {
            let ident = load_identity(&state_dir, cli.identity.as_deref())?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "name": ident.name,
                        "id": ident.id().to_string(),
                        "key_path": ident.path.display().to_string(),
                    }))?
                );
            } else {
                println!("{}", ident.id());
            }
            Ok(ExitCode::SUCCESS)
        }

        Command::Register {
            alias,
            peer_relay,
            note,
            set_default_relay,
        } => {
            let ident = load_identity(&state_dir, cli.identity.as_deref())?;
            let peer_name = alias.as_deref().unwrap_or(&ident.name);
            validate_name(peer_name)?;
            let target = default_writable_peers_file(&explicit_peers)?;
            let relay_for_entry = peer_relay
                .as_deref()
                .or(cli.relay.as_deref().filter(|r| !matches!(r.to_ascii_lowercase().as_str(), "n0" | "default" | "none" | "disabled" | "off")));
            upsert_peer(
                &target,
                peer_name,
                ident.id(),
                relay_for_entry,
                note.as_deref(),
                set_default_relay.as_deref(),
            )?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "name": peer_name,
                        "id": ident.id().to_string(),
                        "relay": relay_for_entry,
                        "note": note,
                        "file": target.display().to_string(),
                    }))?
                );
            } else {
                println!("{} {} -> {}", peer_name, ident.id(), target.display());
            }
            Ok(ExitCode::SUCCESS)
        }

        Command::Unregister { name } => {
            let target = default_writable_peers_file(&explicit_peers)?;
            let removed = remove_peer(&target, &name)?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "name": name,
                        "removed": removed,
                        "file": target.display().to_string(),
                    }))?
                );
            } else if removed {
                println!("removed {name} from {}", target.display());
            } else {
                println!("{name} not present in {}", target.display());
            }
            Ok(ExitCode::SUCCESS)
        }

        Command::Peers { local } => {
            if local {
                let idents = list_identities(&state_dir)?;
                let def = read_default_identity_name(&state_dir)?;
                if cli.json {
                    let list: Vec<Value> = idents
                        .iter()
                        .map(|(n, id, p)| {
                            json!({
                                "name": n,
                                "id": id.to_string(),
                                "default": def.as_deref() == Some(n.as_str()),
                                "key_path": p.display().to_string(),
                            })
                        })
                        .collect();
                    println!("{}", serde_json::to_string_pretty(&list)?);
                } else {
                    for (n, id, _) in idents {
                        let star = if def.as_deref() == Some(n.as_str()) { "*" } else { " " };
                        println!("{star} {n:24} {id}");
                    }
                }
            } else {
                let dir = PeerDirectory::load(&explicit_peers, &state_dir)?;
                if cli.json {
                    let list: Vec<Value> = dir
                        .by_name
                        .values()
                        .map(|p| {
                            json!({
                                "name": p.name,
                                "id": p.id.to_string(),
                                "relay": p.relay.as_ref().map(ToString::to_string),
                                "note": p.note,
                                "source": p.source.display().to_string(),
                            })
                        })
                        .collect();
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "default_relay": dir.default_relay.as_ref().map(ToString::to_string),
                            "files": dir.loaded_files.iter().map(|p| p.display().to_string()).collect::<Vec<_>>(),
                            "peers": list,
                        }))?
                    );
                } else {
                    for p in dir.by_name.values() {
                        let relay = p
                            .relay
                            .as_ref()
                            .map(ToString::to_string)
                            .unwrap_or_else(|| "-".to_string());
                        println!("{:24} {} {}", p.name, p.id, relay);
                    }
                }
            }
            Ok(ExitCode::SUCCESS)
        }

        Command::Ping { peer, count, dial } => {
            ensure!(count >= 1, "--count must be at least 1");
            let ident = load_identity(&state_dir, cli.identity.as_deref())?;
            let dir = PeerDirectory::load(&explicit_peers, &state_dir)?;
            let target = dir.resolve_target(&peer, dial.peer_relay.as_deref())?;
            let relay_setting =
                resolve_relay_setting(cli.relay.as_deref(), Some(&ident.name), &dir)?;
            let built = build_endpoint(
                ident.secret.clone(),
                &relay_setting,
                false,
                Duration::from_secs(dial.timeout.max(5)),
            )
            .await?;

            let res = run_ping(
                &built,
                &target,
                &dial.addrs,
                count,
                Duration::from_secs(dial.timeout),
                Duration::from_secs(dial.retry),
            )
            .await;
            let _ = tokio::time::timeout(Duration::from_millis(300), built.endpoint.close()).await;
            let res = res?;

            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "target": res.target_name,
                        "target_id": res.target_id.to_string(),
                        "online_ms": res.online_ms,
                        "connect_ms": res.connect_ms,
                        "rtt_ms": res.rtt_ms,
                        "my_relay": res.my_relay,
                        "paths": res.paths,
                        "pq_default": "X25519MLKEM768",
                    }))?
                );
            } else {
                println!(
                    "OK peer={} id={} online_ms={} connect_ms={} rtt_ms={:?} paths={:?}",
                    res.target_name.as_deref().unwrap_or("-"),
                    res.target_id,
                    res.online_ms,
                    res.connect_ms,
                    res.rtt_ms,
                    res.paths
                );
            }
            Ok(ExitCode::SUCCESS)
        }

        Command::Send {
            peer,
            payload,
            dial,
        } => {
            let ident = load_identity(&state_dir, cli.identity.as_deref())?;
            let dir = PeerDirectory::load(&explicit_peers, &state_dir)?;
            let target = dir.resolve_target(&peer, dial.peer_relay.as_deref())?;
            let (body, content_type, filename) = read_payload(&payload, cli.max_bytes)?;
            let relay_setting =
                resolve_relay_setting(cli.relay.as_deref(), Some(&ident.name), &dir)?;
            let built = build_endpoint(
                ident.secret.clone(),
                &relay_setting,
                false,
                Duration::from_secs(dial.timeout.max(5)),
            )
            .await?;

            let header = RequestHeader::new(RequestKind::Msg, content_type, filename)?;
            let res = run_exchange(
                &built,
                &target,
                header,
                &body,
                ExchangeOpts {
                    direct_addrs: &dial.addrs,
                    max_response_bytes: cli.max_bytes,
                    timeout: Duration::from_secs(dial.timeout),
                    retry: Duration::from_secs(dial.retry),
                },
            )
            .await;
            let _ = tokio::time::timeout(Duration::from_millis(300), built.endpoint.close()).await;
            let res = res?;

            if !res.response.ok {
                bail!(
                    "peer rejected message: {}",
                    res.response.error.as_deref().unwrap_or("unknown error")
                );
            }

            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "id": res.id,
                        "ok": true,
                        "to": target.name,
                        "to_id": target.id.to_string(),
                        "bytes": body.len(),
                        "connect_ms": res.connect_ms,
                        "paths": res.paths,
                    }))?
                );
            } else {
                println!("{}", res.id);
            }
            Ok(ExitCode::SUCCESS)
        }

        Command::Call {
            peer,
            payload,
            dial,
        } => {
            let ident = load_identity(&state_dir, cli.identity.as_deref())?;
            let dir = PeerDirectory::load(&explicit_peers, &state_dir)?;
            let target = dir.resolve_target(&peer, dial.peer_relay.as_deref())?;
            let (body, content_type, filename) = read_payload(&payload, cli.max_bytes)?;
            let relay_setting =
                resolve_relay_setting(cli.relay.as_deref(), Some(&ident.name), &dir)?;
            let built = build_endpoint(
                ident.secret.clone(),
                &relay_setting,
                false,
                Duration::from_secs(dial.timeout.max(5)),
            )
            .await?;

            let header = RequestHeader::new(RequestKind::Req, content_type, filename)?;
            let res = run_exchange(
                &built,
                &target,
                header,
                &body,
                ExchangeOpts {
                    direct_addrs: &dial.addrs,
                    max_response_bytes: cli.max_bytes,
                    timeout: Duration::from_secs(dial.timeout),
                    retry: Duration::from_secs(dial.retry),
                },
            )
            .await;
            let _ = tokio::time::timeout(Duration::from_millis(300), built.endpoint.close()).await;
            let res = res?;

            if cli.json {
                let (text, body_b64) = match std::str::from_utf8(&res.body) {
                    Ok(s) => (Some(s.to_string()), None),
                    Err(_) => (
                        None,
                        Some(base64::engine::general_purpose::STANDARD.encode(&res.body)),
                    ),
                };
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "id": res.id,
                        "ok": res.response.ok,
                        "status": res.response.status,
                        "content_type": res.response.content_type,
                        "filename": res.response.filename,
                        "error": res.response.error,
                        "text": text,
                        "body_b64": body_b64,
                        "connect_ms": res.connect_ms,
                        "paths": res.paths,
                    }))?
                );
            } else {
                if !res.body.is_empty() {
                    io::stdout().write_all(&res.body)?;
                    io::stdout().flush()?;
                }
                if !res.response.ok
                    && let Some(ref err) = res.response.error
                {
                    eprintln!("tmsg call error: {err}");
                }
            }

            if res.response.ok {
                Ok(ExitCode::SUCCESS)
            } else {
                let code = res
                    .response
                    .status
                    .and_then(|c| u8::try_from(c).ok())
                    .filter(|&c| c != 0)
                    .unwrap_or(1);
                Ok(ExitCode::from(code))
            }
        }

        Command::Recv { listen, timeout } => {
            let ident = load_identity(&state_dir, cli.identity.as_deref())?;
            let dir = PeerDirectory::load(&explicit_peers, &state_dir)?;
            let allowlist = Arc::new(Allowlist::from_directory(
                &dir,
                &listen.allow,
                listen.allow_any,
            )?);
            let relay_setting =
                resolve_relay_setting(cli.relay.as_deref(), Some(&ident.name), &dir)?;
            let built = build_endpoint(
                ident.secret.clone(),
                &relay_setting,
                true,
                Duration::from_secs(20),
            )
            .await?;
            write_ready_info(listen.ready_file.as_deref(), &ident, &built)?;

            let save_dir = listen.save_dir.clone();
            let json_mode = cli.json;
            let handler = Arc::new(move |req: IncomingRequest| {
                let save_dir = save_dir.clone();
                async move {
                    if req.header.kind != RequestKind::Msg {
                        return OutgoingResponse {
                            header: ResponseHeader::err(
                                req.header.id,
                                "recv only accepts one-way messages (use serve for call)",
                            ),
                            body: Vec::new(),
                        };
                    }
                    let saved = if let Some(ref dir) = save_dir {
                        if req.header.filename.is_some()
                            || std::str::from_utf8(&req.body).is_err()
                        {
                            match save_attachment(
                                dir,
                                &req.header.id,
                                req.header.filename.as_deref(),
                                &req.body,
                            ) {
                                Ok(p) => Some(p),
                                Err(e) => {
                                    return OutgoingResponse {
                                        header: ResponseHeader::err(
                                            req.header.id,
                                            format!("failed to save attachment: {e}"),
                                        ),
                                        body: Vec::new(),
                                    };
                                }
                            }
                        } else {
                            None
                        }
                    } else {
                        None
                    };

                    if json_mode {
                        println!("{}", format_incoming_json(&req, saved.as_deref()));
                        let _ = io::stdout().flush();
                    } else {
                        print_incoming_human(&req, saved.as_deref());
                    }
                    OutgoingResponse {
                        header: ResponseHeader::ok(req.header.id),
                        body: Vec::new(),
                    }
                }
            });

            let handled = accept_and_handle(
                &built.endpoint,
                allowlist,
                cli.max_bytes,
                1,
                Some(1),
                Some(Duration::from_secs(timeout)),
                handler,
            )
            .await?;
            built.endpoint.close().await;

            if handled == 0 {
                Ok(ExitCode::from(EXIT_TIMEOUT))
            } else {
                Ok(ExitCode::SUCCESS)
            }
        }

        Command::Listen {
            listen,
            max,
            timeout,
        } => {
            let ident = load_identity(&state_dir, cli.identity.as_deref())?;
            let dir = PeerDirectory::load(&explicit_peers, &state_dir)?;
            let allowlist = Arc::new(Allowlist::from_directory(
                &dir,
                &listen.allow,
                listen.allow_any,
            )?);
            let relay_setting =
                resolve_relay_setting(cli.relay.as_deref(), Some(&ident.name), &dir)?;
            let built = build_endpoint(
                ident.secret.clone(),
                &relay_setting,
                true,
                Duration::from_secs(20),
            )
            .await?;
            write_ready_info(listen.ready_file.as_deref(), &ident, &built)?;

            let save_dir = listen.save_dir.clone();
            let json_mode = cli.json;
            let handler = Arc::new(move |req: IncomingRequest| {
                let save_dir = save_dir.clone();
                async move {
                    if req.header.kind != RequestKind::Msg {
                        return OutgoingResponse {
                            header: ResponseHeader::err(
                                req.header.id,
                                "listen only accepts one-way messages (use serve for call)",
                            ),
                            body: Vec::new(),
                        };
                    }
                    let saved = if let Some(ref dir) = save_dir {
                        if req.header.filename.is_some()
                            || std::str::from_utf8(&req.body).is_err()
                        {
                            match save_attachment(
                                dir,
                                &req.header.id,
                                req.header.filename.as_deref(),
                                &req.body,
                            ) {
                                Ok(p) => Some(p),
                                Err(e) => {
                                    return OutgoingResponse {
                                        header: ResponseHeader::err(
                                            req.header.id,
                                            format!("failed to save attachment: {e}"),
                                        ),
                                        body: Vec::new(),
                                    };
                                }
                            }
                        } else {
                            None
                        }
                    } else {
                        None
                    };

                    if json_mode {
                        println!("{}", format_incoming_json(&req, saved.as_deref()));
                        let _ = io::stdout().flush();
                    } else {
                        print_incoming_human(&req, saved.as_deref());
                    }
                    OutgoingResponse {
                        header: ResponseHeader::ok(req.header.id),
                        body: Vec::new(),
                    }
                }
            });

            let _handled = accept_and_handle(
                &built.endpoint,
                allowlist,
                cli.max_bytes,
                4,
                max,
                timeout.map(Duration::from_secs),
                handler,
            )
            .await?;
            built.endpoint.close().await;
            Ok(ExitCode::SUCCESS)
        }

        Command::Serve {
            listen,
            concurrency,
            max,
            timeout,
            exec,
            exec_args,
        } => {
            let ident = Arc::new(load_identity(&state_dir, cli.identity.as_deref())?);
            let dir = PeerDirectory::load(&explicit_peers, &state_dir)?;
            let allowlist = Arc::new(Allowlist::from_directory(
                &dir,
                &listen.allow,
                listen.allow_any,
            )?);
            let relay_setting =
                resolve_relay_setting(cli.relay.as_deref(), Some(&ident.name), &dir)?;
            let built = build_endpoint(
                ident.secret.clone(),
                &relay_setting,
                true,
                Duration::from_secs(20),
            )
            .await?;
            write_ready_info(listen.ready_file.as_deref(), &ident, &built)?;

            let save_dir = listen.save_dir.clone();
            let json_mode = cli.json;
            let max_bytes = cli.max_bytes;
            let exec_prog = exec.map(Arc::new);
            let exec_args = Arc::new(exec_args);
            let ident_h = ident.clone();

            let handler = Arc::new(move |req: IncomingRequest| {
                let save_dir = save_dir.clone();
                let exec_prog = exec_prog.clone();
                let exec_args = exec_args.clone();
                let ident_h = ident_h.clone();
                async move {
                    match req.header.kind {
                        RequestKind::Ping => OutgoingResponse {
                            header: ResponseHeader::ok(req.header.id),
                            body: req.body,
                        },
                        RequestKind::Msg => {
                            let saved = if let Some(ref dir) = save_dir {
                                if req.header.filename.is_some()
                                    || std::str::from_utf8(&req.body).is_err()
                                {
                                    match save_attachment(
                                        dir,
                                        &req.header.id,
                                        req.header.filename.as_deref(),
                                        &req.body,
                                    ) {
                                        Ok(p) => Some(p),
                                        Err(e) => {
                                            return OutgoingResponse {
                                                header: ResponseHeader::err(
                                                    req.header.id,
                                                    format!("failed to save attachment: {e}"),
                                                ),
                                                body: Vec::new(),
                                            };
                                        }
                                    }
                                } else {
                                    None
                                }
                            } else {
                                None
                            };
                            if json_mode {
                                println!("{}", format_incoming_json(&req, saved.as_deref()));
                                let _ = io::stdout().flush();
                            } else {
                                print_incoming_human(&req, saved.as_deref());
                            }
                            OutgoingResponse {
                                header: ResponseHeader::ok(req.header.id),
                                body: Vec::new(),
                            }
                        }
                        RequestKind::Req => match exec_prog {
                            Some(ref prog) => {
                                run_exec_handler(prog, &exec_args, &ident_h, &req, max_bytes).await
                            }
                            None => OutgoingResponse {
                                header: ResponseHeader::err(
                                    req.header.id,
                                    "no --exec handler configured on server",
                                ),
                                body: Vec::new(),
                            },
                        },
                    }
                }
            });

            let _handled = accept_and_handle(
                &built.endpoint,
                allowlist,
                cli.max_bytes,
                concurrency,
                max,
                timeout.map(Duration::from_secs),
                handler,
            )
            .await?;
            built.endpoint.close().await;
            Ok(ExitCode::SUCCESS)
        }
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli).await {
        Ok(code) => code,
        Err(err) => {
            eprintln!("tmsg: {err:#}");
            ExitCode::FAILURE
        }
    }
}
