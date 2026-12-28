use anyhow::{Context, Result, anyhow, bail, ensure};
use base64::{Engine, engine::general_purpose as b64};
use sha2::{Digest, Sha256};
use std::{
    env,
    ffi::OsString,
    fs,
    io::{self, Read, Seek, Write},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};
use tempfile::{NamedTempFile, TempPath};
use wait_timeout::ChildExt;

const KEY_TYPE: &str = "ssh-mldsa44-ed25519";
const NULL_DEVICE: &str = if cfg!(windows) { "NUL" } else { "/dev/null" };
const IO_LIMIT: usize = 8 * 1024 * 1024;
const DIAGNOSTIC_LIMIT: u64 = 32 * 1024;
const LOCAL_TIMEOUT: Duration = Duration::from_secs(15);
const REMOTE_TIMEOUT: Duration = Duration::from_secs(60);

pub struct Git {
    pub home: PathBuf,
}

impl Git {
    pub fn keypair(&self) -> Result<()> {
        let private = self.home.join("sign");
        let public = self.home.join("sign.pub");
        absent(&private)?;
        absent(&public)?;

        let programs = Programs::find()?;
        let keygen = programs.keygen()?;
        let stage = tempfile::Builder::new()
            .prefix("sign-")
            .tempdir_in(&self.home)
            .context("could not stage signing keys")?;
        let mut cmd = self.command(&keygen, &programs)?;
        cmd.current_dir(stage.path()).args([
            "-q",
            "-t",
            "mldsa44-ed25519",
            "-N",
            "",
            "-C",
            "tmsg",
            "-f",
            "sign",
        ]);
        self.execute(cmd, &[], LOCAL_TIMEOUT)?
            .success("ssh-keygen")
            .context("hybrid signing key generation failed; use OpenSSH 10.6+ (TMSG_SSH_KEYGEN)")?;

        let tmp_priv = TempPath::try_from_path(stage.path().join("sign"))?;
        let tmp_pub = TempPath::try_from_path(stage.path().join("sign.pub"))?;
        ensure!(
            tmp_priv.is_file() && tmp_pub.is_file(),
            "key generation returned no keys"
        );
        tmp_pub
            .persist_noclobber(&public)
            .map_err(|_| anyhow!("could not install new signing public key"))?;
        if tmp_priv.persist_noclobber(&private).is_err() {
            let _ = fs::remove_file(public);
            bail!("could not install new signing key");
        }
        Ok(())
    }

    pub fn init(&self) -> Result<()> {
        let programs = Programs::find()?;
        let mut cmd = self.git_command(&programs, false)?;
        cmd.args([
            "init",
            "--quiet",
            "--bare",
            "--template=",
            "-b",
            "main",
            "--object-format=sha1",
            "store.git",
        ]);
        self.execute(cmd, &[], LOCAL_TIMEOUT)?.success("git init")?;
        Ok(())
    }

    pub fn run(&self, args: &[&str], input: &[u8]) -> Result<Vec<u8>> {
        let operation = match args.first().copied() {
            Some("fetch") => "git fetch",
            Some("push") => "git push",
            Some("ls-remote") => "git ls-remote",
            Some("config") => "git config",
            _ => "git",
        };
        self.run_raw(args, input)
            .context(operation)?
            .success(operation)
    }

    pub fn status(&self, args: &[&str]) -> Result<(i32, Vec<u8>)> {
        let output = self.run_raw(args, &[])?;
        Ok((output.code, output.stdout))
    }

    pub fn commit(&self, parent: Option<&str>, tree: &str, body: &[u8]) -> Result<String> {
        ensure!(
            lower_hex(tree, 40) && parent.is_none_or(|id| lower_hex(id, 40)),
            "expected full object ID"
        );
        let programs = Programs::find()?;
        let mut cmd = self.signature_command(&programs)?;
        config_path(&mut cmd, "user.signingKey", &self.home.join("sign"));
        cmd.envs([
            ("GIT_AUTHOR_NAME", "Tiny Messages"),
            ("GIT_AUTHOR_EMAIL", "tmsg@example.invalid"),
            ("GIT_COMMITTER_NAME", "Tiny Messages"),
            ("GIT_COMMITTER_EMAIL", "tmsg@example.invalid"),
        ]);
        cmd.args(["commit-tree", "-S", tree]);
        if let Some(parent) = parent {
            cmd.args(["-p", parent]);
        }
        cmd.args(["-F", "-"]);
        let result = self
            .execute(cmd, body, LOCAL_TIMEOUT)?
            .success("git commit signing")?;
        let id = std::str::from_utf8(&result)?;
        let id = id.strip_suffix('\n').unwrap_or(id);
        ensure!(lower_hex(id, 40), "unexpected git commit object ID");
        Ok(id.to_owned())
    }

    /// The caller screens raw commit headers and supplies its validated roster.
    pub fn verify(&self, id: &str, allowed: &str) -> Result<Option<String>> {
        ensure!(lower_hex(id, 40), "expected full commit ID");
        let expected = signer_fingerprints(allowed)?;
        let mut file =
            NamedTempFile::new_in(&self.home).context("could not stage allowed signers")?;
        file.write_all(allowed.as_bytes())
            .context("could not write allowed signers")?;
        let path = file.into_temp_path();

        let programs = Programs::find()?;
        let mut cmd = self.signature_command(&programs)?;
        config_path(&mut cmd, "gpg.ssh.allowedSignersFile", &path);
        cmd.args([
            "show",
            "--no-patch",
            "--no-notes",
            "--no-decorate",
            "--no-show-signature",
            "--format=%G?%x00%GF%x00%GS",
            "--end-of-options",
            id,
            "--",
        ]);
        let output = self.execute(cmd, &[], LOCAL_TIMEOUT)?;
        let hint = output.hint;
        let result = output.success("git signature inspection")?;
        let result = std::str::from_utf8(&result)?;
        let fields: Vec<_> = result
            .strip_suffix('\n')
            .unwrap_or(result)
            .splitn(3, '\0')
            .collect();
        match fields.as_slice() {
            ["G", fingerprint, principal]
                if expected
                    .iter()
                    .any(|(p, fp)| p == principal && fp == fingerprint) =>
            {
                Ok(Some((*principal).to_owned()))
            }
            ["N", "", ""] => {
                // A Git build without support for this signature format can
                // also say N. Only a genuinely unsigned object is skippable.
                let raw = self.run(&["cat-file", "commit", id], &[])?;
                let signed = raw
                    .split(|&b| b == b'\n')
                    .take_while(|line| !line.is_empty())
                    .any(|line| {
                        line.starts_with(b"gpgsig ") || line.starts_with(b"gpgsig-sha256 ")
                    });
                ensure!(!signed, "Git did not recognize a signed commit's signature");
                Ok(None)
            }
            ["U", fingerprint, ""]
                if valid_fingerprint(fingerprint)
                    && !expected.iter().any(|(_, fp)| fp == fingerprint) =>
            {
                Ok(None)
            }
            // Git also reports B for an unavailable or failing ssh-keygen.
            // It cannot safely be interpreted as a bad remote signature.
            _ => Err(with_hint(
                "indeterminate Git SSH signature verification",
                hint,
            )),
        }
    }

    fn run_raw(&self, args: &[&str], input: &[u8]) -> Result<Output> {
        let programs = Programs::find()?;
        let mut cmd = self.git_command(&programs, true)?;
        cmd.args(args);
        let timeout = match args.first().copied() {
            Some("fetch" | "push" | "ls-remote") => REMOTE_TIMEOUT,
            _ => LOCAL_TIMEOUT,
        };
        self.execute(cmd, input, timeout)
    }

    fn command(&self, program: &Path, programs: &Programs) -> Result<Command> {
        ensure!(self.home.is_absolute(), "Git home must be absolute");
        let mut cmd = Command::new(program);
        cmd.current_dir(&self.home).env_clear();
        // Keep the platform/user locations needed by OpenSSH and explicit
        // HTTPS credential helpers, but not ambient Git or shell overrides.
        for var in [
            "HOME",
            "XDG_CONFIG_HOME",
            "SSH_AUTH_SOCK",
            "USERPROFILE",
            "HOMEDRIVE",
            "HOMEPATH",
            "SYSTEMROOT",
            "WINDIR",
            "APPDATA",
            "LOCALAPPDATA",
        ] {
            if let Some(value) = env::var_os(var) {
                cmd.env(var, value);
            }
        }
        cmd.env(
            "PATH",
            env::join_paths(&programs.paths).context("invalid program search path")?,
        )
        .env("TMPDIR", &self.home)
        .env("TEMP", &self.home)
        .env("TMP", &self.home)
        .env("LC_ALL", "C")
        .env("SSH_ASKPASS_REQUIRE", "never");
        Ok(cmd)
    }

    fn git_command(&self, programs: &Programs, in_repo: bool) -> Result<Command> {
        let mut cmd = self.command(&programs.git, programs)?;
        cmd.envs([
            ("GIT_CONFIG_NOSYSTEM", "1"),
            ("GIT_CONFIG_GLOBAL", NULL_DEVICE),
            ("GIT_ATTR_NOSYSTEM", "1"),
            ("GIT_NO_LAZY_FETCH", "1"),
            ("GIT_NO_REPLACE_OBJECTS", "1"),
            ("GIT_GRAFT_FILE", NULL_DEVICE),
            ("GIT_TERMINAL_PROMPT", "0"),
            ("GIT_ALLOW_PROTOCOL", "file:https:ssh"),
            ("GCM_INTERACTIVE", "Never"),
            ("GH_PROMPT_DISABLED", "1"),
        ]);
        cmd.arg("--no-pager");
        if in_repo {
            cmd.args(["--git-dir", "store.git"]);
        }
        // This path is a file in the bare store, never a directory of hooks.
        config_path(
            &mut cmd,
            "core.hooksPath",
            &self.home.join("store.git/config"),
        );
        config_path(&mut cmd, "core.attributesFile", Path::new(NULL_DEVICE));
        let ssh = if let Some(path) = env::var_os("TMSG_SSH").map(PathBuf::from) {
            ensure!(
                path.is_absolute() && path.is_file(),
                "TMSG_SSH must be an absolute path to an SSH executable"
            );
            #[cfg(windows)]
            {
                ensure!(
                    path.extension()
                        .is_some_and(|ext| ext.eq_ignore_ascii_case("exe")),
                    "TMSG_SSH must select an .exe on Windows"
                );
                cmd.env("MSYS2_ARG_CONV_EXCL", "*");
            }
            // Quoted shell expansion is a single argv word, never shell code.
            cmd.env("TMSG_SSH", tool_path(&path));
            r#""$TMSG_SSH""#
        } else {
            "ssh"
        };
        cmd.arg("-c").arg(format!("core.sshCommand={ssh} -oBatchMode=yes -oConnectTimeout=15 -oServerAliveInterval=10 -oServerAliveCountMax=2"));
        cmd.args([
            "-c",
            "core.askPass=",
            "-c",
            "ssh.variant=ssh",
            "-c",
            "credential.interactive=false",
            "-c",
            "http.followRedirects=false",
            "-c",
            "maintenance.auto=false",
            "-c",
            "gc.auto=0",
        ]);
        Ok(cmd)
    }

    fn signature_command(&self, programs: &Programs) -> Result<Command> {
        let mut cmd = self.git_command(programs, true)?;
        cmd.args([
            "-c",
            "gpg.format=ssh",
            "-c",
            "gpg.openpgp.program=",
            "-c",
            "gpg.x509.program=",
        ]);
        config_path(&mut cmd, "gpg.ssh.program", &programs.keygen()?);
        Ok(cmd)
    }

    fn execute(&self, cmd: Command, input: &[u8], timeout: Duration) -> Result<Output> {
        ensure!(input.len() <= IO_LIMIT, "subprocess input exceeds limit");
        let stdin = if input.is_empty() {
            Stdio::null()
        } else {
            // A private, seekable stdin avoids a blocked writer on failure.
            let mut file =
                tempfile::tempfile_in(&self.home).context("could not stage subprocess input")?;
            file.write_all(input)
                .context("could not write subprocess input")?;
            file.rewind().context("could not open subprocess input")?;
            Stdio::from(file)
        };
        capture(cmd, stdin, timeout)
    }
}

struct Programs {
    git: PathBuf,
    paths: Vec<PathBuf>,
}

impl Programs {
    fn find() -> Result<Self> {
        let paths: Vec<_> = env::split_paths(&env::var_os("PATH").unwrap_or_default())
            .filter(|path| path.is_absolute())
            .collect();
        let git =
            find_program(&paths, Path::new("git")).context("installed Git not found on PATH")?;
        #[cfg(windows)]
        let paths = {
            let mut paths = paths;
            // Git for Windows' bundled OpenSSH may be newer than System32's.
            // Search both Git/cmd and e.g. Git/mingw64/bin layouts.
            if let Some(bin) = git
                .ancestors()
                .skip(1)
                .take(3)
                .map(|root| root.join("usr/bin"))
                .find(|bin| bin.join("ssh-keygen.exe").is_file())
            {
                paths.insert(0, bin);
            }
            paths
        };
        Ok(Self { git, paths })
    }

    fn keygen(&self) -> Result<PathBuf> {
        if let Some(override_path) = env::var_os("TMSG_SSH_KEYGEN") {
            let path = PathBuf::from(override_path);
            if path.is_absolute() && path.is_file() {
                return Ok(path);
            }
            if path.file_name() == Some(path.as_os_str())
                && let Some(program) = find_program(&self.paths, &path)
            {
                return Ok(program);
            }
            bail!("TMSG_SSH_KEYGEN must select an installed ssh-keygen executable");
        }
        find_program(&self.paths, Path::new("ssh-keygen"))
            .context("ssh-keygen not found; set TMSG_SSH_KEYGEN")
    }
}

fn find_program(paths: &[PathBuf], name: &Path) -> Option<PathBuf> {
    #[cfg(windows)]
    let name = if name.extension().is_none() {
        &name.with_extension("exe")
    } else {
        name
    };
    paths.iter().map(|dir| dir.join(name)).find(|p| p.is_file())
}

fn config_path(cmd: &mut Command, key: &str, path: &Path) {
    let mut arg = OsString::from(key);
    arg.push("=");
    arg.push(tool_path(path));
    cmd.arg("-c").arg(arg);
}

fn tool_path(path: &Path) -> OsString {
    #[cfg(not(windows))]
    {
        path.as_os_str().to_owned()
    }
    #[cfg(windows)]
    {
        // Slash-separated Windows paths work across native Git and MSYS OpenSSH.
        use std::os::windows::ffi::{OsStrExt, OsStringExt};
        let path: Vec<_> = path
            .as_os_str()
            .encode_wide()
            .map(|unit| {
                if unit == u16::from(b'\\') {
                    u16::from(b'/')
                } else {
                    unit
                }
            })
            .collect();
        OsString::from_wide(&path)
    }
}

fn absent(path: &Path) -> Result<()> {
    match path.symlink_metadata() {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Ok(_) => bail!("signing key already exists"),
        Err(_) => bail!("could not check existing signing keys"),
    }
}

fn lower_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn signer_fingerprints(allowed: &str) -> Result<Vec<(&str, String)>> {
    ensure!(
        allowed.len() <= 64 * 1024 && (allowed.is_empty() || allowed.ends_with('\n')),
        "invalid allowed signers"
    );
    allowed
        .split_terminator('\n')
        .map(|line| {
            let mut fields = line.split(' ');
            let principal = fields.next().context("missing principal")?;
            ensure!(
                principal == "admin" || lower_hex(principal, 16),
                "invalid signer principal"
            );
            ensure!(fields.next() == Some(KEY_TYPE), "invalid signer key type");
            let key = fields.next().context("missing signer key")?;
            ensure!(
                !key.is_empty() && fields.next().is_none(),
                "invalid signer key line"
            );
            let bytes = b64::STANDARD
                .decode(key)
                .context("invalid signer key encoding")?;
            let fingerprint = format!(
                "SHA256:{}",
                b64::STANDARD_NO_PAD.encode(Sha256::digest(bytes))
            );
            Ok((principal, fingerprint))
        })
        .collect()
}

fn valid_fingerprint(value: &str) -> bool {
    value
        .strip_prefix("SHA256:")
        .and_then(|hash| b64::STANDARD_NO_PAD.decode(hash).ok())
        .is_some_and(|hash| hash.len() == 32)
}

struct Output {
    code: i32,
    stdout: Vec<u8>,
    hint: Option<&'static str>,
}

impl Output {
    fn success(self, operation: &str) -> Result<Vec<u8>> {
        if self.code == 0 {
            return Ok(self.stdout);
        }
        Err(with_hint(
            &format!("{operation} failed (exit {})", self.code),
            self.hint,
        ))
    }
}

fn with_hint(message: &str, hint: Option<&str>) -> anyhow::Error {
    match hint {
        Some(hint) => anyhow!("{message}: {hint}"),
        None => anyhow!("{message}"),
    }
}

/// Stderr is only an untrusted diagnostic hint, never a protocol decision.
fn diagnostic(stderr: &[u8]) -> Option<&'static str> {
    const REPO: &str =
        "repository or branch unavailable; check the mailbox URL, main branch and Git access";
    // Alternatives within a category are separated by `|`.
    const HINTS: &[(&str, &str)] = &[
        (
            "host key verification failed|remote host identification has changed",
            "SSH host key verification failed; verify the host key independently before updating known_hosts",
        ),
        (
            "ssl certificate problem|server certificate verification failed",
            "HTTPS certificate verification failed; check the host and trusted CA configuration",
        ),
        (
            "permission denied (|too many authentication failures|sign_and_send_pubkey: signing failed",
            "SSH authentication failed; check the selected SSH key, agent and repository access",
        ),
        (
            "authentication failed|terminal prompts disabled|invalid username or token|http basic: access denied|returned error: 401|returned error: 403",
            "Git authentication or access denied; check credentials and repository permissions (prompts are disabled)",
        ),
        (
            "repository not found|does not appear to be a git repository|couldn't find remote ref",
            REPO,
        ),
        (
            "disk quota exceeded|no space left on device|file size limit|storage quota",
            "storage or size limit reached; check disk space and repository limits",
        ),
        (
            "non-fast-forward|fetch first",
            "push would not fast-forward; sync and reconcile the mailbox before retrying",
        ),
        (
            "hook declined|protected branch|repository rule violations|remote rejected",
            "remote rejected the push; check the host's branch rules and write permissions",
        ),
        (
            "bad config line|bad configuration option|bad boolean config value|unable to read config file",
            "invalid or unreadable Git/SSH configuration; check mailbox-local Git config and SSH host settings",
        ),
        (
            "unknown key type|unknown option|unknown switch|unsupported option|cannot run |ssh: not found",
            "Git/OpenSSH feature or executable unavailable; check the installed tools and selected SSH executable",
        ),
        (
            "cannot lock ref|could not lock config file|another git process seems to be running",
            "Git could not acquire a lock; check for another writer or a stale lock",
        ),
        (
            "permission denied|access is denied|operation not permitted|dubious ownership|bad owner or permissions",
            "permission denied; check local store ownership or the remote repository permissions",
        ),
        (
            "could not resolve host|connection refused|connection timed out|connection reset|failed to connect|network is unreachable",
            "Git transport connection failed; check network, DNS and the configured host",
        ),
        ("could not read from remote repository", REPO),
    ];
    let message = String::from_utf8_lossy(stderr).to_ascii_lowercase();
    HINTS
        .iter()
        .find_map(|(needles, hint)| {
            needles
                .split('|')
                .any(|needle| message.contains(needle))
                .then_some(*hint)
        })
        .or_else(|| {
            message
                .lines()
                .any(|line| {
                    line.starts_with("fatal: repository '") && line.ends_with("' not found")
                })
                .then_some(REPO)
        })
}

fn read_async<T: Send + 'static>(
    read: impl FnOnce() -> io::Result<T> + Send + 'static,
) -> io::Result<mpsc::Receiver<io::Result<T>>> {
    let (send, receive) = mpsc::sync_channel(1);
    thread::Builder::new().spawn(move || {
        let _ = send.send(read());
    })?;
    Ok(receive)
}

fn finish_read<T>(receiver: mpsc::Receiver<io::Result<T>>, deadline: Instant) -> Result<T> {
    receiver
        .recv_timeout(deadline.saturating_duration_since(Instant::now()))
        .context("could not finish reading subprocess output in time")?
        .context("could not read subprocess output")
}

fn capture(mut cmd: Command, stdin: Stdio, timeout: Duration) -> Result<Output> {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // CREATE_NO_WINDOW: subprocesses cannot prompt on the console.
        cmd.creation_flags(0x08000000);
    }
    let deadline = Instant::now() + timeout;
    let mut child = cmd
        .stdin(stdin)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("could not launch Git/OpenSSH subprocess")?;
    let stdout = child.stdout.take().expect("stdout was piped");
    let mut stderr = child.stderr.take().expect("stderr was piped");
    let readers = (|| -> io::Result<_> {
        let stdout = read_async(move || {
            let mut buf = Vec::new();
            stdout.take(IO_LIMIT as u64 + 1).read_to_end(&mut buf)?;
            Ok(buf)
        })?;
        let hint = read_async(move || {
            let mut sample = Vec::new();
            stderr
                .by_ref()
                .take(DIAGNOSTIC_LIMIT)
                .read_to_end(&mut sample)?;
            // Drain excess stderr rather than stall or break a valid transfer.
            io::copy(&mut stderr, &mut io::sink())?;
            Ok(diagnostic(&sample))
        })?;
        Ok((stdout, hint))
    })();
    let (stdout, hint) = readers
        .inspect_err(|_| stop_child(&mut child))
        .context("could not start subprocess output readers")?;
    let status = match child.wait_timeout(deadline.saturating_duration_since(Instant::now())) {
        Ok(Some(status)) => status,
        Ok(None) => {
            stop_child(&mut child);
            bail!("Git/OpenSSH subprocess timed out");
        }
        Err(e) => {
            let _ = child.kill();
            return Err(e).context("could not wait for Git/OpenSSH subprocess");
        }
    };
    // A descendant may have inherited a pipe. Do not block indefinitely on it.
    let stdout = finish_read(stdout, deadline)?;
    ensure!(stdout.len() <= IO_LIMIT, "subprocess output exceeds limit");
    Ok(Output {
        code: status
            .code()
            .context("Git/OpenSSH subprocess terminated abnormally")?,
        stdout,
        hint: finish_read(hint, deadline)?,
    })
}

fn stop_child(child: &mut Child) {
    // Best effort: also clean up ssh/HTTPS helpers before reaping their parent.
    #[cfg(unix)]
    {
        let mut kill = Command::new("/bin/kill");
        kill.args(["-s", "KILL", "--", &format!("-{}", child.id())]);
        run_cleanup(kill);
    }
    #[cfg(windows)]
    if let Some(root) = env::var_os("SYSTEMROOT")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
    {
        use std::os::windows::process::CommandExt;
        let mut kill = Command::new(root.join("System32/taskkill.exe"));
        kill.creation_flags(0x08000000)
            .args(["/F", "/T", "/PID", &child.id().to_string()]);
        run_cleanup(kill);
    }
    let _ = child.kill();
    let _ = child.wait_timeout(Duration::from_secs(1));
}

#[cfg(any(unix, windows))]
fn run_cleanup(mut cmd: Command) {
    cmd.env_clear();
    #[cfg(windows)]
    if let Some(root) = env::var_os("SYSTEMROOT") {
        cmd.env("SYSTEMROOT", root);
    }
    if let Ok(mut helper) = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    {
        let timeout = Duration::from_secs(1);
        if !matches!(helper.wait_timeout(timeout), Ok(Some(_))) {
            let _ = helper.kill();
            let _ = helper.wait_timeout(timeout);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diagnostics_report_only_public_hints() {
        for (raw, expected) in [
            (
                "synthetic-secret: Permission denied (publickey).",
                "SSH authentication failed",
            ),
            (
                "Host key verification failed.\nremote: synthetic-secret",
                "verify the host key independently",
            ),
            (
                "ssh: synthetic-secret: Connection refused\nfatal: Could not read from remote repository.",
                "transport connection failed",
            ),
            (
                " ! [remote rejected] synthetic-secret (pre-receive hook declined)",
                "remote rejected the push",
            ),
            ("unrecognized synthetic-secret", "git fetch failed (exit 1)"),
        ] {
            let output = Output {
                code: 1,
                stdout: vec![],
                hint: diagnostic(raw.as_bytes()),
            };
            let error = output.success("git fetch").unwrap_err().to_string();
            assert!(error.contains(expected));
            assert!(!error.contains("synthetic-secret"));
        }
    }

    #[test]
    #[ignore = "requires Git and OpenSSH with hybrid signature support"]
    fn hybrid_signatures_in_spaced_home() -> Result<()> {
        let temp = tempfile::Builder::new()
            .prefix("tmsg git test ")
            .tempdir()?;
        let git = Git {
            home: temp.path().to_owned(),
        };
        git.keypair()?;
        assert!(git.keypair().is_err());
        git.init()?;
        let tree = String::from_utf8(git.run(&["mktree"], &[])?)?;
        let tree = tree.trim();
        let public = fs::read_to_string(git.home.join("sign.pub"))?;
        let allowed = format!(
            "admin {}\n",
            public
                .split_whitespace()
                .take(2)
                .collect::<Vec<_>>()
                .join(" ")
        );
        let id = git.commit(None, tree, b"synthetic mail\n")?;
        assert_eq!(git.verify(&id, &allowed)?.as_deref(), Some("admin"));
        assert_eq!(git.verify(&id, "")?, None);
        let raw = git.run(&["cat-file", "commit", &id], &[])?;
        let mut tampered = raw.strip_suffix(b"synthetic mail\n").unwrap().to_vec();
        tampered.extend_from_slice(b"changed body\n");
        let bad = git.run(&["hash-object", "-w", "-t", "commit", "--stdin"], &tampered)?;
        assert!(
            git.verify(std::str::from_utf8(&bad)?.trim(), &allowed)
                .is_err()
        );
        let unsigned = git.run(
            &[
                "-c",
                "user.name=Test",
                "-c",
                "user.email=tmsg@example.invalid",
                "commit-tree",
                tree,
                "-F",
                "-",
            ],
            b"unsigned\n",
        )?;
        assert_eq!(
            git.verify(std::str::from_utf8(&unsigned)?.trim(), &allowed)?,
            None
        );
        Ok(())
    }
}
