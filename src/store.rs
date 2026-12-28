use crate::{
    git::Git,
    mail,
    roster::{self, Card, Roster, TYPE},
};
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File},
    io::Write,
    path::{Path, PathBuf},
};
use tempfile::NamedTempFile;

pub fn oid(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|c| matches!(c,b'0'..=b'9'|b'a'..=b'f'))
}

pub fn locked(path: PathBuf) -> Result<(Git, File)> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(&path)?;
    ensure!(
        !path.symlink_metadata()?.is_symlink(),
        "use a private directory, not a symlink"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        ensure!(
            path.metadata()?.permissions().mode() & 0o077 == 0,
            "TMSG_HOME must be private (chmod 700)"
        );
    }
    let lock = File::options()
        .create(true)
        .write(true)
        .truncate(false)
        .open(path.join("lock"))?;
    lock.try_lock()
        .context("another tmsg process is using this home")?;
    // Do not canonicalize Windows paths into a \\?\ prefix that external tools cannot use.
    Ok((
        Git {
            home: std::path::absolute(path)?,
        },
        lock,
    ))
}

pub fn write_file(path: &Path, bytes: &[u8], replace: bool) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut temp = NamedTempFile::new_in(parent)?;
    temp.write_all(bytes)?;
    temp.as_file().sync_all()?;
    if replace {
        temp.persist(path)?;
    } else {
        temp.persist_noclobber(path)?;
    }
    #[cfg(unix)]
    File::open(parent)?.sync_all()?;
    Ok(())
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Bootstrap {
    pub v: u8,
    pub genesis: String,
    pub admin: String,
    pub checkpoint: String,
}
impl Bootstrap {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.v == 1 && oid(&self.genesis) && oid(&self.checkpoint),
            "invalid v1 bootstrap"
        );
        roster::digest(&self.admin)?;
        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
pub struct Entry {
    pub id: String,
    pub from: String,
    pub unread: bool,
}
#[derive(Clone, Serialize, Deserialize)]
pub struct Pending {
    pub id: String,
    pub parent: Option<String>,
    // Only device mail can be re-signed, and only for this exact binding.
    pub target: Option<Card>,
}
#[derive(Serialize, Deserialize)]
pub struct State {
    pub url: String,
    pub pin: Bootstrap,
    pub tip: Option<String>,
    pub roster: Roster,
    pub inbox: Vec<Entry>,
    pub pending: Option<Pending>,
}
impl State {
    pub fn new(url: String, pin: Bootstrap) -> Self {
        Self {
            url,
            pin,
            tip: None,
            roster: Roster::default(),
            inbox: Vec::new(),
            pending: None,
        }
    }
    pub fn save(&self, g: &Git) -> Result<()> {
        // Reachability before publication; state.json is the authoritative cursor.
        if let Some(id) = &self.tip {
            g.run(&["update-ref", "refs/tmsg/accepted", id], &[])?;
        }
        write_file(&g.home.join("state.json"), &serde_json::to_vec(self)?, true)
    }
    pub fn read(g: &Git) -> Result<Self> {
        let st: Self = serde_json::from_slice(
            &fs::read(g.home.join("state.json"))
                .context("not configured: run init or join first")?,
        )?;
        st.pin.validate()?;
        ensure!(st.tip.as_deref().is_none_or(oid), "invalid local cursor");
        ensure!(
            g.str_out(&["config", "--local", "--get", "remote.origin.url"])? == st.url,
            "remote has changed"
        );
        Ok(st)
    }
    pub fn address(&self, address: &str) -> Result<&Card> {
        let fp = if let Some((url, fp)) = address.rsplit_once('#') {
            ensure!(url == self.url, "address belongs to a different repository");
            fp
        } else {
            address
        };
        self.roster
            .members
            .get(fp)
            .context("not an active recipient")
    }
}

pub struct Identity {
    pub sign: String,
    pub device: Option<(Card, String)>,
}
impl Identity {
    pub fn load(g: &Git) -> Result<Self> {
        let sign = g.signing_key()?;
        let age_path = g.home.join("age.key");
        let device = if age_path.try_exists()? {
            let secret = fs::read_to_string(age_path)?;
            let age = mail::public(&secret).context("invalid local age identity")?;
            Some((
                Card {
                    sign: sign.clone(),
                    age,
                },
                secret,
            ))
        } else {
            None
        };
        Ok(Self { sign, device })
    }
    pub fn member(&self) -> Result<(&Card, &str)> {
        self.device
            .as_ref()
            .map(|(c, s)| (c, s.as_str()))
            .context("use a device home, not the administrator")
    }
    pub fn check(&self, s: &State) -> Result<()> {
        if let Some((device, _)) = &self.device {
            ensure!(self.sign != s.pin.admin, "admin key cannot be a device");
            ensure!(
                s.roster
                    .members
                    .get(&device.short())
                    .is_none_or(|c| c == device),
                "local keys do not match the enrolled device"
            );
        } else {
            ensure!(
                self.sign == s.pin.admin,
                "missing local decryption identity"
            );
        }
        Ok(())
    }
    pub fn active(&self, s: &State) -> Result<&Card> {
        let (me, _) = self.member()?;
        ensure!(
            s.roster.members.get(&me.short()) == Some(me),
            "this device is not an active sender"
        );
        Ok(me)
    }
}

impl Git {
    pub fn str_out(&self, args: &[&str]) -> Result<String> {
        Ok(String::from_utf8(self.run(args, &[])?)?
            .trim_end_matches(['\n', '\r'])
            .to_owned())
    }
    pub fn signing_key(&self) -> Result<String> {
        ensure!(
            self.home.join("sign").is_file(),
            "missing local signing key"
        );
        let text = fs::read_to_string(self.home.join("sign.pub"))?;
        let mut it = text.split_ascii_whitespace();
        ensure!(it.next() == Some(TYPE), "unsupported signing key");
        let blob = it.next().context("missing signing public key")?;
        roster::digest(blob)?;
        Ok(blob.to_owned())
    }
    pub fn device(&self) -> Result<Card> {
        if !self.home.join("age.key").try_exists()? {
            ensure!(
                !self.home.join("state.json").try_exists()?
                    && !self.home.join("sign").try_exists()?,
                "refusing to change an existing identity"
            );
            let (secret, _) = mail::generate();
            write_file(&self.home.join("age.key"), secret.as_bytes(), false)?;
        }
        if !self.home.join("sign").try_exists()? {
            ensure!(
                !self.home.join("state.json").try_exists()?,
                "refusing to replace a signing key"
            );
            self.keypair()?;
        }
        Ok(Identity::load(self)?.member()?.0.clone())
    }
    pub fn configure(&self, url: &str) -> Result<String> {
        ensure!(
            !self.home.join("state.json").try_exists()?,
            "home is already bound to a mailbox"
        );
        ensure!(
            !url.is_empty()
                && !url.starts_with('-')
                && !url.contains(['#', '?'])
                && !url.chars().any(char::is_control),
            "invalid repository URL"
        );
        let remote = if url.starts_with("git@") || url.starts_with("ssh://") {
            ensure!(
                !url.chars().any(char::is_whitespace) && !url.contains("::") && !url.contains('\\'),
                "invalid Git URL"
            );
            if let Some(rest) = url.strip_prefix("ssh://") {
                let (host, path) = rest
                    .split_once('/')
                    .context("missing SSH repository path")?;
                ensure!(
                    !host.is_empty()
                        && !host.starts_with('-')
                        && !path.is_empty()
                        && host
                            .split_once('@')
                            .is_none_or(|(user, addr)| !user.is_empty()
                                && !user.contains(':')
                                && !addr.is_empty()
                                && !addr.contains('@')),
                    "invalid SSH URL; never embed credentials"
                );
            } else {
                let (host, path) = url[4..].split_once(':').context("expected git@host:path")?;
                ensure!(
                    !host.is_empty() && !host.contains(['/', '@']) && !path.is_empty(),
                    "expected git@host:path"
                );
            }
            url.to_owned()
        } else if Path::new(url).is_dir() {
            std::path::absolute(url)?
                .to_str()
                .context("non-UTF-8 path")?
                .to_owned()
        } else {
            bail!(
                "use git@host:path, ssh://host/path or a local repository directory; private HTTPS credentials are not loaded"
            )
        };
        self.init()?;
        self.run(&["config", "remote.origin.url", &remote], &[])?;
        self.run(&["config", "remote.origin.promisor", "true"], &[])?;
        self.run(
            &["config", "remote.origin.partialclonefilter", "blob:none"],
            &[],
        )?;
        Ok(remote)
    }
}
