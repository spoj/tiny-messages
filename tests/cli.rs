use serde_json::Value;
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

fn tmsg_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_tmsg"))
}

fn tmsg_command(state: &Path, peers: &Path) -> Command {
    let mut cmd = Command::new(tmsg_bin());
    cmd.arg("--state-dir").arg(state).arg("--peers").arg(peers);
    cmd
}

fn run_tmsg(state: &Path, peers: &Path, extra: &[&str]) -> std::process::Output {
    tmsg_command(state, peers)
        .args(extra)
        .output()
        .expect("run tmsg")
}

fn wait_ready(ready_file: &Path, timeout: Duration) -> Value {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Ok(raw) = fs::read_to_string(ready_file)
            && let Ok(val) = serde_json::from_str::<Value>(&raw)
        {
            return val;
        }
        thread::sleep(Duration::from_millis(25));
    }
    panic!("timed out waiting for ready file {}", ready_file.display());
}

fn first_addr(ready: &Value) -> String {
    let addrs = ready["addrs"].as_array().expect("addrs array");
    // Prefer IPv4 loopback/LAN address if present for deterministic local dialing.
    for a in addrs {
        if let Some(s) = a.as_str()
            && !s.starts_with('[')
        {
            return s.to_string();
        }
    }
    addrs
        .first()
        .and_then(Value::as_str)
        .expect("at least one local socket addr")
        .to_string()
}

struct ChildGuard(Option<Child>);
impl ChildGuard {
    fn new(child: Child) -> Self {
        Self(Some(child))
    }
    fn wait_with_output(mut self) -> std::process::Output {
        self.0.take().unwrap().wait_with_output().unwrap()
    }
    fn wait_for_exit(mut self, timeout: Duration) -> std::process::Output {
        let deadline = Instant::now() + timeout;
        while self.0.as_mut().unwrap().try_wait().unwrap().is_none() {
            assert!(Instant::now() < deadline, "listener did not exit at --max");
            thread::sleep(Duration::from_millis(25));
        }
        self.wait_with_output()
    }
    fn stop_with_output(mut self) -> std::process::Output {
        self.0.as_mut().unwrap().kill().unwrap();
        self.wait_with_output()
    }
}
impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut c) = self.0.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

fn start_local_receiver(
    cmd: &mut Command,
    identity: &str,
    ready_file: &Path,
    timeout_secs: &str,
    args: &[&str],
) -> (ChildGuard, Value) {
    let (&subcommand, args) = args.split_first().unwrap();
    let child = cmd
        .args(["--as", identity, "--relay", "none", "--json", subcommand])
        .args(["--timeout", timeout_secs, "--ready-file"])
        .arg(ready_file)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let guard = ChildGuard::new(child);
    (guard, wait_ready(ready_file, Duration::from_secs(10)))
}

#[test]
fn init_register_peers_and_distinct_identities() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let peers = dir.path().join("peers.json");

    let out_a = run_tmsg(
        &state,
        &peers,
        &["init", "alpha", "--default", "--register", "--json"],
    );
    assert!(
        out_a.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out_a.stderr)
    );
    let ja: Value = serde_json::from_slice(&out_a.stdout).unwrap();
    let id_a = ja["id"].as_str().unwrap().to_string();
    assert_eq!(id_a.len(), 64);

    let out_b = run_tmsg(&state, &peers, &["init", "beta", "--register", "--json"]);
    assert!(out_b.status.success());
    let jb: Value = serde_json::from_slice(&out_b.stdout).unwrap();
    let id_b = jb["id"].as_str().unwrap().to_string();
    assert_eq!(id_b.len(), 64);
    assert_ne!(id_a, id_b, "programs on same machine must get distinct EndpointIds");

    // Ensure default identity resolves to alpha without --as
    let id_out = run_tmsg(&state, &peers, &["id"]);
    assert!(id_out.status.success());
    assert_eq!(String::from_utf8_lossy(&id_out.stdout).trim(), id_a);

    // The local default is visible, changeable, and separate from overrides.
    let status = run_tmsg(&state, &peers, &[]);
    let summary = String::from_utf8(status.stdout).unwrap();
    assert!(summary.contains("Default device: alpha") && summary.contains("tmsg listen"));
    assert!(run_tmsg(&state, &peers, &["default", "beta"]).status.success());
    assert!(!run_tmsg(&state, &peers, &["default", "missing"]).status.success());
    let out = run_tmsg(&state, &peers, &["--as", "alpha", "--json"]);
    let status: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(status["default"], "beta");
    assert_eq!(status["active"], "alpha");
    assert_eq!(status["file"], state.join("default").to_str().unwrap());
    assert_eq!(String::from_utf8(run_tmsg(&state, &peers, &["default"]).stdout).unwrap().trim(), "beta");

    // Ensure peers.json never contains secret key bytes
    let peers_text = fs::read_to_string(&peers).unwrap();
    let secret_a = fs::read_to_string(state.join("keys/alpha.key")).unwrap();
    assert!(!peers_text.contains(secret_a.trim()));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(state.join("keys/alpha.key"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    // List peers & unregister
    let list = run_tmsg(&state, &peers, &["peers", "--json"]);
    assert!(list.status.success());
    let jl: Value = serde_json::from_slice(&list.stdout).unwrap();
    assert_eq!(jl["peers"].as_array().unwrap().len(), 2);

    let unreg = run_tmsg(&state, &peers, &["unregister", "beta"]);
    assert!(unreg.status.success());
    let list2 = run_tmsg(&state, &peers, &["peers", "--json"]);
    let jl2: Value = serde_json::from_slice(&list2.stdout).unwrap();
    assert_eq!(jl2["peers"].as_array().unwrap().len(), 1);
}

#[test]
fn send_recv_allowlist_and_attachment_local_direct() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let peers = dir.path().join("peers.json");
    let ready_file = dir.path().join("beta.ready.json");
    let save_dir = dir.path().join("saved");

    let out_a = run_tmsg(&state, &peers, &["init", "alpha", "--register", "--json"]);
    assert!(out_a.status.success());
    let id_a = serde_json::from_slice::<Value>(&out_a.stdout).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();

    let out_b = run_tmsg(&state, &peers, &["init", "beta", "--register", "--json"]);
    assert!(out_b.status.success());
    let id_b = serde_json::from_slice::<Value>(&out_b.stdout).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();

    // Create an unregistered third identity (mallory)
    let out_m = run_tmsg(&state, &peers, &["init", "mallory", "--json"]);
    assert!(out_m.status.success());

    // Start beta listening for 1 message, allowing ONLY alpha
    let child = Command::new(tmsg_bin())
        .args([
            "--state-dir",
            state.to_str().unwrap(),
            "--peers",
            peers.to_str().unwrap(),
            "--as",
            "beta",
            "--relay",
            "none",
            "--json",
            "recv",
            "--allow",
            "alpha",
            "--timeout",
            "15",
            "--ready-file",
            ready_file.to_str().unwrap(),
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let guard = ChildGuard::new(child);

    let ready = wait_ready(&ready_file, Duration::from_secs(10));
    let addr = first_addr(&ready);

    // 1. Mallory tries to send to beta directly by EndpointId -> MUST BE REJECTED
    let mal_res = run_tmsg(
        &state,
        &peers,
        &[
            "--as",
            "mallory",
            "--relay",
            "none",
            "send",
            &id_b,
            "--text",
            "untrusted",
            "--addr",
            &addr,
            "--timeout",
            "5",
        ],
    );
    assert!(
        !mal_res.status.success(),
        "unauthorized peer mallory should have been rejected"
    );

    // 2. Alpha sends a legitimate message -> MUST SUCCEED
    let send_res = run_tmsg(
        &state,
        &peers,
        &[
            "--as",
            "alpha",
            "--relay",
            "none",
            "--json",
            "send",
            "beta",
            "--text",
            "hello post-quantum world",
            "--addr",
            &addr,
            "--timeout",
            "10",
        ],
    );
    assert!(
        send_res.status.success(),
        "alpha send failed: {}",
        String::from_utf8_lossy(&send_res.stderr)
    );
    let send_json: Value = serde_json::from_slice(&send_res.stdout).unwrap();
    assert_eq!(send_json["ok"], true);
    let sent_id = send_json["id"].as_str().unwrap().to_string();

    // Beta should exit 0 with the exact JSON payload
    let beta_out = guard.wait_with_output();
    assert!(
        beta_out.status.success(),
        "beta recv failed: {}",
        String::from_utf8_lossy(&beta_out.stderr)
    );
    let recv_json: Value = serde_json::from_slice(&beta_out.stdout).unwrap();
    assert_eq!(recv_json["id"], sent_id);
    assert_eq!(recv_json["from"], id_a);
    assert_eq!(recv_json["from_name"], "alpha");
    assert_eq!(recv_json["text"], "hello post-quantum world");

    // 3. Binary attachment delivery & save_dir check
    let sample_file = dir.path().join("payload.bin");
    let binary_data: Vec<u8> = (0u8..=255).cycle().take(4096).collect();
    fs::write(&sample_file, &binary_data).unwrap();
    let ready2 = dir.path().join("beta2.ready.json");

    let child2 = Command::new(tmsg_bin())
        .args([
            "--state-dir",
            state.to_str().unwrap(),
            "--peers",
            peers.to_str().unwrap(),
            "--as",
            "beta",
            "--relay",
            "none",
            "--json",
            "recv",
            "--timeout",
            "15",
            "--save-dir",
            save_dir.to_str().unwrap(),
            "--ready-file",
            ready2.to_str().unwrap(),
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let guard2 = ChildGuard::new(child2);

    let r2 = wait_ready(&ready2, Duration::from_secs(10));
    let addr2 = first_addr(&r2);

    let attach_res = run_tmsg(
        &state,
        &peers,
        &[
            "--as",
            "alpha",
            "--relay",
            "none",
            "send",
            "beta",
            "--attach",
            sample_file.to_str().unwrap(),
            "--addr",
            &addr2,
            "--timeout",
            "10",
        ],
    );
    assert!(
        attach_res.status.success(),
        "attach send failed: {}",
        String::from_utf8_lossy(&attach_res.stderr)
    );

    let out2 = guard2.wait_with_output();
    assert!(out2.status.success());
    let j2: Value = serde_json::from_slice(&out2.stdout).unwrap();
    let saved_path = PathBuf::from(j2["saved_to"].as_str().unwrap());
    assert!(saved_path.starts_with(&save_dir));
    assert_eq!(fs::read(&saved_path).unwrap(), binary_data);
}

#[test]
fn ping_and_call_serve_exec_roundtrip() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let peers = dir.path().join("peers.json");
    let ready_file = dir.path().join("srv.ready.json");

    assert!(run_tmsg(&state, &peers, &["init", "client", "--register"]).status.success());
    assert!(run_tmsg(&state, &peers, &["init", "server", "--register"]).status.success());

    let mut srv_cmd = Command::new(tmsg_bin());
    srv_cmd.args([
        "--state-dir",
        state.to_str().unwrap(),
        "--peers",
        peers.to_str().unwrap(),
        "--as",
        "server",
        "--relay",
        "none",
        "serve",
        "--allow",
        "client",
        "--max",
        "2",
        "--timeout",
        "20",
        "--ready-file",
        ready_file.to_str().unwrap(),
    ]);

    #[cfg(unix)]
    srv_cmd.args([
        "--exec",
        "/bin/sh",
        "--",
        "-c",
        "body=$(cat); if [ \"$body\" = \"fail\" ]; then echo 'bad input' >&2; exit 7; fi; printf 'echo:%s:%s' \"$TMSG_FROM_NAME\" \"$body\"",
    ]);

    #[cfg(windows)]
    srv_cmd.args([
        "--exec",
        "powershell.exe",
        "--",
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        "$body = [Console]::In.ReadToEnd(); if ($body -eq 'fail') { [Console]::Error.WriteLine('bad input'); exit 7 }; [Console]::Out.Write('echo:' + $env:TMSG_FROM_NAME + ':' + $body)",
    ]);

    let child = srv_cmd
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let guard = ChildGuard::new(child);

    let ready = wait_ready(&ready_file, Duration::from_secs(10));
    let addr = first_addr(&ready);

    // 1. Ping (does not consume --max 2!)
    let ping_res = run_tmsg(
        &state,
        &peers,
        &[
            "--as",
            "client",
            "--relay",
            "none",
            "--json",
            "ping",
            "server",
            "--count",
            "2",
            "--addr",
            &addr,
        ],
    );
    assert!(
        ping_res.status.success(),
        "ping failed: {}",
        String::from_utf8_lossy(&ping_res.stderr)
    );
    let pj: Value = serde_json::from_slice(&ping_res.stdout).unwrap();
    assert_eq!(pj["pq_default"], "X25519MLKEM768");
    assert_eq!(pj["rtt_ms"].as_array().unwrap().len(), 2);

    // 2. Successful call
    let call_ok = run_tmsg(
        &state,
        &peers,
        &[
            "--as",
            "client",
            "--relay",
            "none",
            "call",
            "server",
            "--text",
            "42",
            "--addr",
            &addr,
        ],
    );
    assert!(
        call_ok.status.success(),
        "call failed: {}",
        String::from_utf8_lossy(&call_ok.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&call_ok.stdout), "echo:client:42");

    // 3. Failing handler propagates remote exit code (7)
    let call_fail = run_tmsg(
        &state,
        &peers,
        &[
            "--as",
            "client",
            "--relay",
            "none",
            "call",
            "server",
            "--text",
            "fail",
            "--addr",
            &addr,
        ],
    );
    assert_eq!(call_fail.status.code(), Some(7));
    assert!(
        String::from_utf8_lossy(&call_fail.stderr).contains("bad input"),
        "stderr: {}",
        String::from_utf8_lossy(&call_fail.stderr)
    );

    let srv_out = guard.wait_with_output();
    assert!(srv_out.status.success());
}

#[test]
fn recv_timeout_exits_124() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let peers = dir.path().join("peers.json");

    assert!(run_tmsg(&state, &peers, &["init", "solo", "--register"]).status.success());
    let out = run_tmsg(
        &state,
        &peers,
        &[
            "--as",
            "solo",
            "--relay",
            "none",
            "recv",
            "--timeout",
            "1",
        ],
    );
    assert_eq!(out.status.code(), Some(124));
}

#[test]
#[ignore = "requires live internet access to n0 aps1-1 relay"]
fn live_aps1_relay_roundtrip() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let peers = dir.path().join("peers.json");
    let ready_file = dir.path().join("live.ready.json");
    let aps1 = "https://aps1-1.relay.n0.iroh.link./";

    assert!(
        run_tmsg(
            &state,
            &peers,
            &[
                "init",
                "a",
                "--register",
                "--peer-relay",
                aps1,
                "--set-default-relay",
                aps1,
            ]
        )
        .status
        .success()
    );
    assert!(
        run_tmsg(&state, &peers, &["init", "b", "--register", "--peer-relay", aps1])
            .status
            .success()
    );

    let child = Command::new(tmsg_bin())
        .args([
            "--state-dir",
            state.to_str().unwrap(),
            "--peers",
            peers.to_str().unwrap(),
            "--as",
            "b",
            "--json",
            "recv",
            "--timeout",
            "20",
            "--ready-file",
            ready_file.to_str().unwrap(),
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let guard = ChildGuard::new(child);
    let _ready = wait_ready(&ready_file, Duration::from_secs(15));

    let send_res = run_tmsg(
        &state,
        &peers,
        &[
            "--as",
            "a",
            "--json",
            "send",
            "b",
            "--text",
            "live aps1 pq test",
            "--timeout",
            "20",
        ],
    );
    assert!(
        send_res.status.success(),
        "live send failed: {}",
        String::from_utf8_lossy(&send_res.stderr)
    );
    let out = guard.wait_with_output();
    assert!(out.status.success());
    let j: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(j["text"], "live aps1 pq test");
}

#[test]
fn listen_max_two_and_retry_before_server_ready() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let peers = dir.path().join("peers.json");
    let ready_file = dir.path().join("listen.ready.json");

    assert!(run_tmsg(&state, &peers, &["init", "sender", "--register"]).status.success());
    assert!(run_tmsg(&state, &peers, &["init", "listener", "--register"]).status.success());

    let child = Command::new(tmsg_bin())
        .args([
            "--state-dir",
            state.to_str().unwrap(),
            "--peers",
            peers.to_str().unwrap(),
            "--as",
            "listener",
            "--relay",
            "none",
            "--json",
            "listen",
            "--max",
            "2",
            "--timeout",
            "15",
            "--ready-file",
            ready_file.to_str().unwrap(),
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let guard = ChildGuard::new(child);

    let ready = wait_ready(&ready_file, Duration::from_secs(10));
    let addr = first_addr(&ready);

    for msg in ["first-msg", "second-msg"] {
        let res = run_tmsg(
            &state,
            &peers,
            &[
                "--as",
                "sender",
                "--relay",
                "none",
                "send",
                "listener",
                "--text",
                msg,
                "--addr",
                &addr,
                "--retry",
                "5",
                "--timeout",
                "10",
            ],
        );
        assert!(
            res.status.success(),
            "send {msg} failed: {}",
            String::from_utf8_lossy(&res.stderr)
        );
    }

    let out = guard.wait_with_output();
    assert!(out.status.success());
    let lines: Vec<Value> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 2);
    assert_eq!(lines[0]["text"], "first-msg");
    assert_eq!(lines[1]["text"], "second-msg");
}

#[test]
fn tags_route_to_matching_local_listeners() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let peers = dir.path().join("peers.json");
    for name in ["sender", "listener"] {
        let out = run_tmsg(&state, &peers, &["init", name, "--register"]);
        assert!(out.status.success(), "init {name}: {out:?}");
    }

    let start_as = |identity: &str, name: &str, args: &[&str]| {
        start_local_receiver(
            &mut tmsg_command(&state, &peers),
            identity,
            &dir.path().join(format!("{name}.json")),
            "15",
            args,
        )
    };
    let start = |name: &str, args: &[&str]| start_as("listener", name, args);
    let (all, ready) = start("all", &["listen", "--max", "4"]);
    let (filtered, filtered_ready) = start(
        "filtered",
        &[
            "listen", "--max", "2", "--tag", "build", "--tag", "deploy", "--tag", "build",
        ],
    );
    let (one, one_ready) = start("one", &["recv", "--tag", "audit", "--tag", "build"]);
    assert_eq!(filtered_ready["addrs"], ready["addrs"]);
    assert_eq!(one_ready["addrs"], ready["addrs"]);

    let addr = first_addr(&ready);
    let messages = [
        ("untagged", None),
        ("not an exact match", Some("build-extra")),
        ("build message", Some("build")),
        ("deploy message", Some("deploy")),
    ];
    let send = |addr: &str, text: &str, tag: Option<&str>| {
        let mut args = vec!["--as", "sender", "--relay", "none", "send", "listener"];
        args.extend(["--text", text, "--addr", addr, "--timeout", "5"]);
        if let Some(tag) = tag {
            args.extend(["--tag", tag]);
        }
        run_tmsg(&state, &peers, &args)
    };
    for (text, tag) in messages {
        let out = send(&addr, text, tag);
        assert!(out.status.success(), "send {text}: {out:?}");
    }

    let check = |guard: ChildGuard, expected: &[(&str, Option<&str>)]| {
        let out = guard.wait_with_output();
        assert!(out.status.success(), "receiver: {out:?}");
        let stdout = String::from_utf8(out.stdout).unwrap();
        let lines: Vec<_> = stdout.lines().collect();
        assert_eq!(lines.len(), expected.len(), "{stdout}");
        for (line, &(text, tag)) in lines.into_iter().zip(expected) {
            let msg: Value = serde_json::from_str(line).unwrap();
            assert_eq!(msg["text"], text);
            assert_eq!(msg.get("tag"), tag.map(Value::from).as_ref());
        }
    };
    check(one, &messages[2..3]);
    check(filtered, &messages[2..]);
    check(all, &messages);

    // Only the follower authorizes sender. Its limit survives owner loss.
    let (owner, ready) = start("owner", &["listen", "--allow", "listener"]);
    let (backup, _) = start("backup", &["listen", "--tag", "audit", "--max", "2"]);
    let addr = first_addr(&ready);
    let missed = send(&addr, "no match", None);
    assert!(!missed.status.success());
    assert!(String::from_utf8_lossy(&missed.stderr).contains("no matching listener"));
    let audit = Some("audit");
    assert!(send(&addr, "before", audit).status.success());
    let path = dir.path().join("backup.json");
    fs::remove_file(&path).unwrap();
    drop(owner);
    let addr = first_addr(&wait_ready(&path, Duration::from_secs(5)));
    assert!(!send(&addr, "wrong tag", Some("other")).status.success());
    assert!(send(&addr, "after", audit).status.success());
    check(backup, &[("before", audit), ("after", audit)]);

    // Send through an active endpoint, both to itself and to a remote peer.
    let (local, _) = start("local", &["recv", "--tag", "hc"]);
    let (remote, ready) = start_as("sender", "remote", &["recv"]);
    let from_local = |args: &[&str]| {
        let mut cmd = vec!["--as", "listener", "--relay", "none", "send"];
        cmd.extend_from_slice(args);
        let out = run_tmsg(&state, &peers, &cmd);
        assert!(out.status.success(), "local send: {out:?}");
    };
    from_local(&["sender", "--text", "remote", "--addr", &first_addr(&ready)]);
    check(remote, &[("remote", None)]);
    from_local(&["listener", "--text", "self", "--tag", "hc"]);
    check(local, &[("self", Some("hc"))]);
}

#[test]
fn tagged_calls_share_an_endpoint_without_reaching_chat() {
    for serve_first in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state");
        let peers = dir.path().join("peers.json");
        let handler_log = dir.path().join("handler.log");
        for name in ["alice", "mallory", "worker"] {
            let out = run_tmsg(&state, &peers, &["init", name, "--register"]);
            assert!(out.status.success(), "init {name}: {out:?}");
        }

        let start = |identity: &str, name: &str, args: &[&str]| {
            start_local_receiver(
                tmsg_command(&state, &peers).env("TMSG_TEST_HANDLER_LOG", &handler_log),
                identity,
                &dir.path().join(format!("{name}.json")),
                "30",
                args,
            )
        };
        let serve = |name: &str, opts: &[&str]| {
            let mut args = vec!["serve"];
            args.extend_from_slice(opts);
            #[cfg(unix)]
            args.extend([
                "--exec",
                "/bin/sh",
                "--",
                "-c",
                r#"cat >> "$TMSG_TEST_HANDLER_LOG"; printf '\000\377bin'"#,
            ]);
            #[cfg(windows)]
            args.extend([
                "--exec", "powershell.exe", "--", "-NoProfile", "-NonInteractive", "-Command",
                "[IO.File]::AppendAllText($env:TMSG_TEST_HANDLER_LOG, [Console]::In.ReadToEnd()); [Console]::OpenStandardOutput().Write([byte[]](0,255,98,105,110),0,5)",
            ]);
            start("worker", name, &args)
        };
        let tagged = || serve("exec", &["--tag", "exec", "--allow", "alice", "--max", "2"]);
        let chat = || start("worker", "chat", &["listen"]);
        let ((exec, exec_ready), (chat, chat_ready)) = if serve_first {
            let exec = tagged();
            (exec, chat())
        } else {
            let chat = chat();
            (tagged(), chat)
        };
        let (filtered, filtered_ready) = start("worker", "filtered", &["listen", "--tag", "exec"]);
        assert_eq!(exec_ready["addrs"], chat_ready["addrs"]);
        assert_eq!(filtered_ready["addrs"], chat_ready["addrs"]);
        let addr = first_addr(&chat_ready);
        let (_caller, _) = start("alice", "caller", &["listen"]);

        let duplicate = run_tmsg(
            &state,
            &peers,
            &[
                "--as",
                "worker",
                "--relay",
                "none",
                "serve",
                "--tag",
                "exec",
                "--allow",
                "mallory",
                "--timeout",
                "1",
                "--exec",
                "never-invoked",
            ],
        );
        assert!(
            !duplicate.status.success()
                && String::from_utf8_lossy(&duplicate.stderr).contains("already registered"),
            "duplicate service: {duplicate:?}"
        );

        let exchange = |identity: &str, verb: &str, opts: &[&str]| {
            tmsg_command(&state, &peers)
                .args(["--as", identity, "--relay", "none"])
                .args([verb, "worker", "--timeout", "5"])
                .args(opts)
                .output()
                .expect("run tmsg")
        };
        for (caller, tag) in [
            ("alice", None),
            ("alice", Some("Exec")),
            ("mallory", Some("exec")),
        ] {
            let mut opts = vec!["--addr", &addr, "--text", "rejected;"];
            if let Some(tag) = tag {
                opts.extend(["--tag", tag]);
            }
            let out = exchange(caller, "call", &opts);
            assert!(
                !out.status.success(),
                "unexpected reply to {caller} {tag:?}: {out:?}"
            );
        }
        // An authorized caller's plain message goes only to chat. Mallory is also
        // authorized for chat on this endpoint, but not for calls to the handler.
        for caller in ["alice", "mallory"] {
            let out = exchange(
                caller,
                "send",
                &["--addr", &addr, "--tag", "exec", "--text", caller],
            );
            assert!(out.status.success(), "chat send from {caller}: {out:?}");
        }

        let (legacy, legacy_ready) = serve("legacy", &["--allow", "worker", "--max", "1"]);
        assert_eq!(legacy_ready["addrs"], exec_ready["addrs"]);
        // No direct address: a device can only call itself through its active
        // shared endpoint. A wrong tag must not select the untagged handler.
        let out = exchange(
            "worker",
            "call",
            &["--tag", "missing", "--text", "rejected;"],
        );
        assert!(
            !out.status.success(),
            "tag fell back to the untagged handler: {out:?}"
        );
        let out = exchange("worker", "call", &["--text", "self;"]);
        assert!(out.status.success(), "self-call: {out:?}");
        assert_eq!(out.stdout, b"\0\xffbin");
        let out = legacy.wait_for_exit(Duration::from_secs(5));
        assert!(out.status.success(), "untagged serve: {out:?}");

        let out = exchange(
            "alice",
            "call",
            &["--addr", &addr, "--tag", "exec", "--text", "raw;"],
        );
        assert!(out.status.success(), "raw reply: {out:?}");
        assert_eq!(out.stdout, b"\0\xffbin");
        let out = exchange(
            "alice",
            "call",
            &[
                "--addr", &addr, "--tag", "exec", "--text", "json;", "--json",
            ],
        );
        assert!(out.status.success(), "JSON reply: {out:?}");
        let reply: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(reply["ok"], true);
        assert_eq!(reply["status"], 0);
        assert_eq!(reply["content_type"], "application/octet-stream");
        assert_eq!(reply["text"], Value::Null);
        assert_eq!(reply["body_b64"], "AP9iaW4=");

        let out = exec.wait_for_exit(Duration::from_secs(5));
        assert!(out.status.success(), "tagged serve: {out:?}");
        assert!(
            out.stdout.is_empty(),
            "unexpected tagged serve output: {out:?}"
        );
        assert_eq!(fs::read(&handler_log).unwrap(), b"self;raw;json;");
        for receiver in [chat, filtered] {
            let out = receiver.stop_with_output();
            let messages: Vec<Value> = String::from_utf8_lossy(&out.stdout)
                .lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect();
            assert_eq!(
                messages.len(),
                2,
                "chat received a call or missed a send: {out:?}"
            );
            for (msg, caller) in messages.iter().zip(["alice", "mallory"]) {
                assert_eq!(msg["from_name"], caller);
                assert_eq!(msg["text"], caller);
                assert_eq!(msg["tag"], "exec");
            }
        }
    }
}

#[test]
#[ignore = "requires live internet access to n0 aps1-1 and usw1-1 relays"]
fn live_cross_relay_aps1_to_usw1() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let peers = dir.path().join("peers.json");
    let ready_file = dir.path().join("usw.ready.json");
    let aps1 = "https://aps1-1.relay.n0.iroh.link./";
    let usw1 = "https://usw1-1.relay.n0.iroh.link./";

    assert!(
        run_tmsg(&state, &peers, &["init", "hk", "--register", "--peer-relay", aps1])
            .status
            .success()
    );
    assert!(
        run_tmsg(&state, &peers, &["init", "sf", "--register", "--peer-relay", usw1])
            .status
            .success()
    );

    let child = Command::new(tmsg_bin())
        .args([
            "--state-dir",
            state.to_str().unwrap(),
            "--peers",
            peers.to_str().unwrap(),
            "--as",
            "sf",
            "--json",
            "recv",
            "--timeout",
            "25",
            "--ready-file",
            ready_file.to_str().unwrap(),
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let guard = ChildGuard::new(child);
    let _ready = wait_ready(&ready_file, Duration::from_secs(15));

    let send_res = run_tmsg(
        &state,
        &peers,
        &[
            "--as",
            "hk",
            "--json",
            "send",
            "sf",
            "--text",
            "cross relay ok",
            "--timeout",
            "20",
        ],
    );
    assert!(
        send_res.status.success(),
        "cross-relay send failed: {}",
        String::from_utf8_lossy(&send_res.stderr)
    );
    let out = guard.wait_with_output();
    assert!(out.status.success());
    let j: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(j["text"], "cross relay ok");
}
