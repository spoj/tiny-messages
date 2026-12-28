use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    env, fs,
    io::{self, Write},
    path::PathBuf,
    process::{Command, Output, Stdio},
};
use tempfile::TempDir;

const MAIN: &str = "refs/heads/main";

struct Mailbox {
    root: TempDir,
    remote: PathBuf,
}

struct Enrollment {
    fp: String,
    row: String,
}

impl Mailbox {
    fn new() -> Self {
        let mut builder = tempfile::Builder::new();
        builder.prefix("tmsg-cli-");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            builder.permissions(fs::Permissions::from_mode(0o700));
        }
        let root = builder
            .tempdir_in(std::path::absolute(env::temp_dir()).unwrap())
            .unwrap();
        let remote = root.path().join("mail repository.git");
        let mailbox = Self { root, remote };
        ok(
            mailbox
                .command("git")
                .args([
                    "init",
                    "-q",
                    "--bare",
                    "-b",
                    "main",
                    "--object-format=sha1",
                    "--template=",
                ])
                .arg(&mailbox.remote),
            b"",
        );
        for key in [
            "uploadpack.allowFilter",
            "uploadpack.allowReachableSHA1InWant",
        ] {
            ok(mailbox.git().args(["config", key, "true"]), b"");
        }
        ok(mailbox.cli("admin").arg("init").arg(&mailbox.remote), b"");
        mailbox
    }

    fn command(&self, program: &str) -> Command {
        let mut command = Command::new(program);
        // A developer's Git environment must not redirect even a fixture-only Git command.
        for (key, _) in env::vars_os() {
            if key
                .as_encoded_bytes()
                .get(..4)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"GIT_"))
            {
                command.env_remove(key);
            }
        }
        command
            .current_dir(self.root.path())
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env(
                "GIT_CONFIG_GLOBAL",
                self.root.path().join("empty.gitconfig"),
            )
            .env("GIT_ALLOW_PROTOCOL", "file")
            .env("GIT_TERMINAL_PROMPT", "0")
            .env_remove("SSH_AUTH_SOCK");
        command
    }

    fn git(&self) -> Command {
        let mut git = self.command("git");
        git.arg("-C").arg(&self.remote);
        git
    }

    fn local_git(&self, home: &str) -> Command {
        let mut git = self.command("git");
        git.args(["--no-lazy-fetch", "-C"])
            .arg(self.root.path().join(home).join("store.git"));
        git
    }

    fn cli(&self, home: &str) -> Command {
        let mut cli = self.command(env!("CARGO_BIN_EXE_tmsg"));
        cli.env("TMSG_HOME", self.root.path().join(home));
        cli
    }

    fn hc(&self, home: &str, address: &str) -> Command {
        let mut cli = self.command(env!("CARGO_BIN_EXE_hc-tmsg"));
        cli.env("TMSG_HOME", self.root.path().join(home))
            .env("HC_TERMINAL_ID", "not a terminal ID") // Explicit addresses ignore HC.
            .args(["--as", address]);
        cli
    }

    fn device(&self, home: &str) -> Enrollment {
        let row = text(self.cli(home).arg("device"), b"");
        let fields: Vec<_> = row.split_ascii_whitespace().collect();
        assert_eq!(row.lines().count(), 1);
        assert_eq!(fields.len(), 4);
        assert_hex(fields[0], 16);
        Enrollment {
            fp: fields[0].to_owned(),
            row,
        }
    }

    fn admit(&self, card: &Enrollment) {
        ok(self.cli("admin").args(["admit", "-"]), card.row.as_bytes());
    }

    fn joined_pair(&self) -> (Enrollment, Enrollment) {
        let alice = self.device("alice");
        let bob = self.device("bob");
        self.admit(&alice);
        self.admit(&bob);
        let bootstrap = self.bootstrap();
        ok(self.join("alice").arg("-"), &bootstrap);
        ok(self.join("bob").arg("-"), &bootstrap);
        (alice, bob)
    }

    fn bootstrap(&self) -> Vec<u8> {
        ok(self.cli("admin").arg("bootstrap"), b"")
    }

    fn join(&self, home: &str) -> Command {
        let mut cli = self.cli(home);
        cli.arg("join").arg(&self.remote);
        cli
    }

    fn send(&self, home: &str, to: &str) -> Command {
        let mut cli = self.cli(home);
        cli.args(["send", to, "-"]);
        cli
    }

    fn state_path(&self, home: &str) -> PathBuf {
        self.root.path().join(home).join("state.json")
    }

    fn state(&self, home: &str) -> Value {
        serde_json::from_slice(&fs::read(self.state_path(home)).unwrap()).unwrap()
    }

    fn stall_send(&self, home: &str, to: &str, body: &[u8]) -> String {
        // Refuse the push, but leave upload-pack free to serve the existing main.
        let parent = self.head();
        ok(self.git().args(["config", "receive.hideRefs", MAIN]), b"");
        reject(&mut self.send(home, to), body);
        ok(
            self.git().args(["config", "--unset", "receive.hideRefs"]),
            b"",
        );
        assert_eq!(self.head(), parent);
        let state = self.state(home);
        assert_eq!(state["pending"]["parent"], parent);
        let id = state["pending"]["id"].as_str().unwrap();
        assert_hex(id, 40);
        id.to_owned()
    }

    fn head(&self) -> String {
        oid(self.git().args(["rev-parse", MAIN]), b"")
    }

    fn move_main(&self, from: &str, to: &str) {
        ok(self.git().args(["update-ref", MAIN, to, from]), b"");
    }

    fn append_unsigned(&self, body: &str) {
        let parent = self.head();
        let tree = oid(self.git().arg("mktree"), b"");
        let commit = oid(
            self.git().args([
                "-c",
                "user.name=Tiny Messages fixture",
                "-c",
                "user.email=tmsg-fixture@example.invalid",
                "commit-tree",
                "--no-gpg-sign",
                &tree,
                "-p",
                &parent,
                "-F",
                "-",
            ]),
            body.as_bytes(),
        );
        self.move_main(&parent, &commit);
    }

    fn sync(&self, home: &str) {
        ok(self.cli(home).arg("sync"), b"");
    }

    fn members(&self, home: &str) -> String {
        text(self.cli(home).arg("members"), b"").trim().to_owned()
    }

    fn inbox(&self, home: &str, all: bool) -> Vec<Value> {
        let mut cli = self.cli(home);
        cli.args(["inbox", "--json"]);
        if all {
            cli.arg("--all");
        }
        inbox_json(&mut cli)
    }
}

#[track_caller]
fn inbox_json(command: &mut Command) -> Vec<Value> {
    serde_json::from_slice(&ok(command, b"")).unwrap()
}

fn run(command: &mut Command, input: &[u8]) -> Output {
    if input.is_empty() {
        return command.stdin(Stdio::null()).output().unwrap();
    }
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let write = child.stdin.take().unwrap().write_all(input);
    let output = child.wait_with_output().unwrap();
    if let Err(error) = write {
        assert!(
            error.kind() == io::ErrorKind::BrokenPipe && !output.status.success(),
            "couldn't write fixture input to {command:?}: {error}"
        );
    }
    output
}

#[track_caller]
fn ok(command: &mut Command, input: &[u8]) -> Vec<u8> {
    let output = run(command, input);
    assert!(
        output.status.success(),
        "{command:?} exited {}: {}",
        output.status,
        String::from_utf8_lossy(&output.stderr),
    );
    output.stdout
}

#[track_caller]
fn reject(command: &mut Command, input: &[u8]) {
    assert!(
        !run(command, input).status.success(),
        "{command:?} unexpectedly succeeded"
    );
}

fn text(command: &mut Command, input: &[u8]) -> String {
    String::from_utf8(ok(command, input)).unwrap()
}

fn assert_hex(value: &str, len: usize) {
    assert_eq!(value.len(), len, "unexpected hex width: {value:?}");
    assert!(
        value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    );
}

fn oid(command: &mut Command, input: &[u8]) -> String {
    let id = text(command, input).trim().to_owned();
    assert_hex(&id, 40);
    id
}

fn contains(bytes: &[u8], needle: &[u8]) -> bool {
    bytes.windows(needle.len()).any(|window| window == needle)
}

#[test]
#[ignore = "requires Git and OpenSSH 10.6+"]
fn encrypted_mail_reply_attachment_and_ack() {
    let mailbox = Mailbox::new();
    let alice = mailbox.device("alice");
    let bob = mailbox.device("bob");
    mailbox.admit(&alice);
    let row_file = mailbox.root.path().join("bob enrollment.txt");
    fs::write(&row_file, &bob.row).unwrap();
    ok(mailbox.cli("admin").arg("admit").arg(row_file), b"");
    let bootstrap = mailbox.bootstrap();
    let trust_file = mailbox.root.path().join("trusted bootstrap.json");
    fs::write(&trust_file, &bootstrap).unwrap();
    ok(mailbox.join("alice").arg("-"), &bootstrap);
    ok(mailbox.join("bob").arg(trust_file), b"");

    let name = "fixture 猫.bin";
    let binary = b"\x00\xff\x01 fixture bytes\n";
    let file = mailbox.root.path().join(name);
    fs::write(&file, binary).unwrap();
    let caption = "\nprivate fixture caption: π 📨\r\n\n";
    let id = oid(
        mailbox.send("alice", &bob.fp).arg("--attach").arg(file),
        caption.as_bytes(),
    );
    assert_eq!(mailbox.head(), id);
    assert!(mailbox.inbox("bob", false).is_empty()); // Inbox is local until sync.
    let raw = ok(mailbox.git().args(["cat-file", "commit", &id]), b"");
    assert!(contains(&raw, b"-----BEGIN AGE ENCRYPTED FILE-----"));
    assert!(!contains(&raw, b"private fixture caption"));
    assert!(!contains(&raw, name.as_bytes()));
    assert_eq!(
        text(mailbox.git().args(["ls-tree", "--name-only", &id]), b"").trim(),
        "attachment.age"
    );
    let blob = oid(
        mailbox
            .git()
            .args(["rev-parse", &format!("{id}:attachment.age")]),
        b"",
    );
    let cipher = ok(mailbox.git().args(["cat-file", "blob", &blob]), b"");
    assert!(!contains(&cipher, binary));

    mailbox.sync("bob");
    let mut expected = json!({
        "id": id, "from": alice.fp, "text": caption, "reply": null, "unread": true,
        "file": {"name": name, "bytes": binary.len(), "sha256": hex::encode(Sha256::digest(binary))},
    });
    assert_eq!(mailbox.inbox("bob", false), [expected.clone()]);
    ok(mailbox.cli("bob").args(["ack", &id]), b"");
    ok(mailbox.cli("bob").args(["sync", "--rescan"]), b"");
    assert_eq!(mailbox.head(), id);
    assert!(mailbox.inbox("bob", false).is_empty());
    expected["unread"] = json!(false);
    assert_eq!(mailbox.inbox("bob", true), [expected]);

    // The reader has the commit, but has not downloaded its attachment.
    ok(mailbox.local_git("bob").args(["cat-file", "-e", &id]), b"");
    reject(
        mailbox.local_git("bob").args(["cat-file", "-e", &blob]),
        b"",
    );
    let saved = mailbox.root.path().join("download.bin");
    let mut save = mailbox.cli("bob");
    save.args(["save", &id, "--out"]).arg(&saved);
    ok(&mut save, b"");
    assert_eq!(fs::read(&saved).unwrap(), binary);
    fs::write(&saved, b"leave alone").unwrap();
    reject(&mut save, b"");
    assert_eq!(fs::read(saved).unwrap(), b"leave alone");

    let answer = "fixture reply\n";
    let reply = oid(
        mailbox.cli("bob").args(["reply", &id, "-"]),
        answer.as_bytes(),
    );
    assert!(ok(mailbox.git().args(["ls-tree", &reply]), b"").is_empty());
    mailbox.sync("alice");
    assert_eq!(
        mailbox.inbox("alice", false),
        [json!({
            "id": reply, "from": bob.fp, "text": answer, "reply": id, "file": null, "unread": true,
        })]
    );
}

#[test]
#[ignore = "requires Git and OpenSSH 10.6+"]
fn ignores_unsigned_roster_and_preserves_mail_from_removed_device() {
    let mailbox = Mailbox::new();
    let (alice, bob) = mailbox.joined_pair();
    let mut send = mailbox.send("bob", &alice.fp);
    let before = oid(&mut send, b"before unsigned fixture");
    mailbox.append_unsigned(&alice.row); // A syntactically valid roster removing Bob.
    let after = oid(&mut send, b"after unsigned fixture");
    ok(mailbox.cli("admin").args(["remove", &bob.fp]), b"");
    let removed = mailbox.head();
    reject(&mut send, b"unpublishable fixture");
    assert_eq!(mailbox.head(), removed);

    mailbox.sync("alice");
    assert_eq!(mailbox.members("alice"), alice.fp);
    let inbox = mailbox.inbox("alice", false);
    assert_eq!(inbox.len(), 2);
    for (id, text) in [
        (before, "before unsigned fixture"),
        (after, "after unsigned fixture"),
    ] {
        assert!(inbox.contains(&json!({
            "id": id, "from": bob.fp, "text": text, "reply": null, "file": null, "unread": true,
        })));
    }
}

#[test]
#[ignore = "requires Git and OpenSSH 10.6+"]
fn rejects_wrong_genesis_and_rewind_after_trusting_newer_history() {
    let mailbox = Mailbox::new();
    let genesis = mailbox.head();
    let bootstrap = mailbox.bootstrap();
    let mut wrong: Value = serde_json::from_slice(&bootstrap).unwrap();
    assert_eq!(wrong["genesis"], genesis);
    assert_eq!(wrong["checkpoint"], genesis);

    let alice = mailbox.device("alice");
    mailbox.admit(&alice);
    let admitted = mailbox.head();
    // The replacement IDs exist and have a valid admin signature, but are not genesis.
    wrong["genesis"] = json!(admitted);
    wrong["checkpoint"] = json!(admitted);
    reject(
        mailbox.join("alice").arg("-"),
        &serde_json::to_vec(&wrong).unwrap(),
    );
    ok(mailbox.join("alice").arg("-"), &bootstrap);
    assert_eq!(mailbox.members("alice"), alice.fp);

    // The original pinned checkpoint is intact; it is the persisted cursor that's newer.
    mailbox.move_main(&admitted, &genesis);
    reject(mailbox.cli("alice").arg("sync"), b"");
    assert_eq!(mailbox.members("alice"), alice.fp);
    mailbox.move_main(&genesis, &admitted);
    mailbox.sync("alice");
}

#[test]
#[ignore = "requires Git and OpenSSH 10.6+"]
fn recovers_lost_push_ack_after_a_successor_lands() {
    let mailbox = Mailbox::new();
    let (alice, bob) = mailbox.joined_pair();
    let parent = mailbox.head();
    let sent = mailbox.stall_send("alice", &bob.fp, b"already delivered");
    let state = mailbox.state_path("alice");
    let snapshot = fs::read(&state).unwrap();
    assert_eq!(oid(mailbox.cli("alice").arg("sync"), b""), sent);
    let successor = oid(&mut mailbox.send("bob", &alice.fp), b"later mail");

    // Replay the durable state from before Alice knew that her push landed.
    let proposal_ref = format!("refs/tmsg/proposals/{sent}");
    ok(
        mailbox
            .local_git("alice")
            .args(["update-ref", &proposal_ref, &sent]),
        b"",
    );
    ok(
        mailbox
            .local_git("alice")
            .args(["update-ref", "refs/tmsg/accepted", &parent]),
        b"",
    );
    fs::write(state, snapshot).unwrap();
    assert_eq!(oid(mailbox.cli("alice").arg("sync"), b""), sent);
    assert_eq!(mailbox.head(), successor);
    let inbox = mailbox.inbox("alice", false);
    assert_eq!(inbox.len(), 1);
    assert_eq!(inbox[0]["id"], successor);
    assert!(mailbox.state("alice")["pending"].is_null());
}

#[test]
#[ignore = "requires Git and OpenSSH 10.6+"]
fn rebases_pending_mail_without_reencrypting() {
    let mailbox = Mailbox::new();
    let (alice, bob) = mailbox.joined_pair();
    let body = "pending fixture mail";
    let pending = mailbox.stall_send("alice", &bob.fp, body.as_bytes());
    let wire = ok(
        mailbox
            .local_git("alice")
            .args(["show", "-s", "--format=%B", &pending]),
        b"",
    );
    let winner = oid(&mut mailbox.send("bob", &alice.fp), b"competing mail");
    let landed = oid(mailbox.cli("alice").arg("sync"), b"");

    assert_ne!(landed, pending);
    assert_eq!(mailbox.head(), landed);
    assert_eq!(
        oid(
            mailbox.git().args(["rev-parse", &format!("{landed}^")]),
            b""
        ),
        winner
    );
    assert_eq!(
        ok(
            mailbox.git().args(["show", "-s", "--format=%B", &landed]),
            b""
        ),
        wire
    );
    mailbox.sync("bob");
    assert_eq!(
        mailbox.inbox("bob", false),
        [json!({
            "id": landed, "from": alice.fp, "text": body, "reply": null, "file": null, "unread": true,
        })]
    );
}

#[test]
#[ignore = "requires Git and OpenSSH 10.6+"]
fn drops_pending_mail_when_its_target_is_removed() {
    let mailbox = Mailbox::new();
    let (alice, bob) = mailbox.joined_pair();
    mailbox.stall_send("alice", &bob.fp, b"must not land after removal");
    ok(mailbox.cli("admin").args(["remove", &bob.fp]), b"");
    let removed = mailbox.head();

    reject(mailbox.cli("alice").arg("sync"), b"");
    assert!(mailbox.state("alice")["pending"].is_null());
    assert_eq!(mailbox.members("alice"), alice.fp);
    mailbox.sync("alice");
    assert_eq!(mailbox.head(), removed);
    mailbox.sync("bob");
    assert!(mailbox.inbox("bob", false).is_empty());
}

#[test]
#[ignore = "requires Git and OpenSSH 10.6+"]
fn hc_routes_filter_mail_and_scope_actions() {
    let mailbox = Mailbox::new();
    let (alice, bob) = mailbox.joined_pair();
    let alice_addr = format!("{}/0123456789abcdef", alice.fp);
    let bob_addr = format!("{}/1111111111111111", bob.fp);
    let other_addr = format!("{}/2222222222222222", bob.fp);
    let alice_hc = || mailbox.hc("alice", &alice_addr);
    let bob_hc = || mailbox.hc("bob", &bob_addr);
    let other_hc = || mailbox.hc("bob", &other_addr);

    let plain = "ordinary tmsg mail\n";
    let plain_id = oid(&mut mailbox.send("alice", &bob.fp), plain.as_bytes());
    let name = "routed fixture 猫.bin";
    let binary = b"\x00\xff\x01 routed attachment\n";
    let file = mailbox.root.path().join(name);
    fs::write(&file, binary).unwrap();
    let caption = "\nfixture caption: π 📨\t\0\x1b[0m\r\n";
    let id = oid(
        alice_hc()
            .args(["send", &bob_addr, "-", "--attach"])
            .arg(&file),
        caption.as_bytes(),
    );
    assert_eq!(mailbox.head(), id);
    let other_text = "mail for the other route";
    let other_id = oid(
        alice_hc().args(["send", &other_addr, "-"]),
        other_text.as_bytes(),
    );

    let mut expected = json!({
        "id": id, "from": alice_addr, "text": caption, "reply": null, "unread": true,
        "file": {"name": name, "bytes": binary.len(), "sha256": hex::encode(Sha256::digest(binary))},
    });
    let other_item = json!({
        "id": other_id, "from": alice_addr, "text": other_text, "reply": null,
        "file": null, "unread": true,
    });
    assert_eq!(
        inbox_json(bob_hc().args(["wait", "--timeout", "1", "--json"])),
        [expected.clone()]
    );
    assert_eq!(
        inbox_json(other_hc().args(["inbox", "--json", "--all"])),
        std::slice::from_ref(&other_item)
    );

    let saved = mailbox.root.path().join("routed download.bin");
    reject(other_hc().args(["ack", &id]), b"");
    reject(other_hc().args(["save", &id, "--out"]).arg(&saved), b"");
    assert!(!saved.exists());
    reject(other_hc().args(["reply", &id, "-"]), b"wrong route");
    reject(bob_hc().args(["ack", &plain_id]), b"");
    assert_eq!(mailbox.head(), other_id);
    assert_eq!(
        inbox_json(bob_hc().args(["inbox", "--json"])),
        [expected.clone()]
    );
    ok(bob_hc().args(["save", &id, "--out"]).arg(&saved), b"");
    assert_eq!(fs::read(&saved).unwrap(), binary);

    let answer = "routed reply\n";
    let reply = oid(bob_hc().args(["reply", &id, "-"]), answer.as_bytes());
    assert_eq!(mailbox.head(), reply);
    assert_eq!(
        inbox_json(alice_hc().args(["wait", "--timeout", "1", "--json"])),
        [json!({
            "id": reply, "from": bob_addr, "text": answer, "reply": id, "file": null, "unread": true,
        })]
    );

    ok(bob_hc().args(["ack", &id]), b"");
    assert!(inbox_json(bob_hc().args(["inbox", "--json"])).is_empty());
    expected["unread"] = json!(false);
    assert_eq!(
        inbox_json(bob_hc().args(["inbox", "--json", "--all"])),
        [expected]
    );
    assert_eq!(
        inbox_json(other_hc().args(["inbox", "--json"])),
        [other_item]
    );
    assert!(mailbox.inbox("bob", false).contains(&json!({
        "id": plain_id, "from": alice.fp, "text": plain, "reply": null, "file": null, "unread": true,
    })));
}

#[test]
#[ignore = "requires Git and OpenSSH 10.6+"]
fn hc_explicit_address_must_be_valid_and_match_the_device() {
    let mailbox = Mailbox::new();
    let (alice, bob) = mailbox.joined_pair();
    let route = "0123456789abcdef";
    let alice_addr = format!("{}/{route}", alice.fp);
    let bob_addr = format!("{}/{route}", bob.fp);
    assert_eq!(
        text(mailbox.hc("alice", &alice_addr).arg("addr"), b"").trim(),
        alice_addr
    );

    for bad in [
        alice.fp.clone(),
        format!("{}/123", alice.fp),
        format!("{}/g123456789abcdef", alice.fp),
        format!("abcd/{route}"),
        bob_addr.clone(),
    ] {
        reject(mailbox.hc("alice", &bad).arg("addr"), b"");
    }
    let head = mailbox.head();
    reject(
        mailbox
            .hc("alice", &bob_addr)
            .args(["send", &bob_addr, "-"]),
        b"mismatched sender",
    );
    assert_eq!(mailbox.head(), head);
}
