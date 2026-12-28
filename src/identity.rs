use anyhow::{Context, Result, bail, ensure};
use iroh::{EndpointId, SecretKey};
use std::{
    fmt, fs,
    io::Write,
    path::{Path, PathBuf},
};

#[derive(Clone)]
pub struct LocalIdentity {
    name: String,
    secret: SecretKey,
    path: PathBuf,
}

impl fmt::Debug for LocalIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalIdentity")
            .field("name", &self.name)
            .field("id", &self.id().to_string())
            .field("secret", &"<redacted>")
            .field("path", &self.path)
            .finish()
    }
}

impl LocalIdentity {
    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn id(&self) -> EndpointId {
        self.secret.public()
    }

    pub fn key_path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn secret(&self) -> &SecretKey {
        &self.secret
    }
}

pub fn validate_name(name: &str) -> Result<()> {
    ensure!(
        !name.is_empty() && name.len() <= 64,
        "identity name must be 1..=64 ASCII characters"
    );
    let bytes = name.as_bytes();
    ensure!(
        bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit(),
        "identity name '{name}' must start with a lowercase letter or digit"
    );
    ensure!(
        bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')),
        "identity name '{name}' may contain only [a-z0-9._-]"
    );
    ensure!(
        !name.contains(".."),
        "identity name '{name}' must not contain '..'"
    );
    Ok(())
}

pub fn default_state_dir() -> Result<PathBuf> {
    if cfg!(windows) {
        let base = dirs::data_local_dir().context("could not determine LOCALAPPDATA directory")?;
        return Ok(base.join("tmsg"));
    }
    if let Some(state) = dirs::state_dir() {
        return Ok(state.join("tmsg"));
    }
    let base = dirs::data_local_dir().context("could not determine local data directory")?;
    Ok(base.join("tmsg"))
}

fn keys_dir(state_dir: &Path) -> PathBuf {
    state_dir.join("keys")
}

fn key_path(state_dir: &Path, name: &str) -> Result<PathBuf> {
    validate_name(name)?;
    Ok(keys_dir(state_dir).join(format!("{name}.key")))
}

fn default_name_path(state_dir: &Path) -> PathBuf {
    state_dir.join("default")
}

pub(crate) fn ensure_private_dir(dir: &Path) -> Result<()> {
    fs::create_dir_all(dir).with_context(|| format!("create directory {}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
            .with_context(|| format!("chmod 0700 {}", dir.display()))?;
    }
    Ok(())
}

fn write_private_file(path: &Path, contents: &[u8], overwrite: bool) -> Result<()> {
    let parent = path.parent().context("missing parent directory")?;
    ensure_private_dir(parent)?;
    if !overwrite && path.exists() {
        bail!(
            "refusing to overwrite existing file {} (pass --force to replace)",
            path.display()
        );
    }

    let mut rand = [0u8; 8];
    getrandom::fill(&mut rand).context("generate temp filename entropy")?;
    let tmp_name = format!(
        ".{}.{}.tmp",
        path.file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("tmsg"),
        hex::encode(rand)
    );
    let tmp_path = parent.join(tmp_name);

    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let write_res = (|| -> Result<()> {
        let mut f = opts
            .open(&tmp_path)
            .with_context(|| format!("create temp file {}", tmp_path.display()))?;
        f.write_all(contents)?;
        f.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    #[cfg(windows)]
    if overwrite && path.exists() {
        let _ = fs::remove_file(path);
    }

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err).with_context(|| format!("move {} to {}", tmp_path.display(), path.display()));
    }
    Ok(())
}

pub fn init_identity(
    state_dir: &Path,
    name: &str,
    force: bool,
    set_default: bool,
) -> Result<(LocalIdentity, bool)> {
    validate_name(name)?;
    ensure_private_dir(state_dir)?;
    let path = key_path(state_dir, name)?;
    let (secret, created) = if path.exists() && !force {
        (load_secret_file(&path)?, false)
    } else {
        let mut raw = [0u8; 32];
        getrandom::fill(&mut raw).context("generate Ed25519 secret key")?;
        let secret = SecretKey::from_bytes(&raw);
        let encoded = format!("{}\n", hex::encode(secret.to_bytes()));
        write_private_file(&path, encoded.as_bytes(), force)?;
        (secret, true)
    };

    if set_default {
        set_default_identity(state_dir, name)?;
    }

    Ok((
        LocalIdentity {
            name: name.to_string(),
            secret,
            path,
        },
        created,
    ))
}

pub fn set_default_identity(state_dir: &Path, name: &str) -> Result<()> {
    validate_name(name)?;
    ensure_private_dir(state_dir)?;
    let path = default_name_path(state_dir);
    write_private_file(&path, format!("{name}\n").as_bytes(), true)
}

pub fn read_default_identity_name(state_dir: &Path) -> Result<Option<String>> {
    let path = default_name_path(state_dir);
    if !path.exists() {
        return Ok(None);
    }
    let raw = fs::read_to_string(&path).with_context(|| format!("read {}", path.display()))?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    validate_name(trimmed)?;
    Ok(Some(trimmed.to_string()))
}

fn resolve_identity_name(state_dir: &Path, explicit: Option<&str>) -> Result<String> {
    if let Some(name) = explicit {
        validate_name(name)?;
        return Ok(name.to_string());
    }
    if let Some(def) = read_default_identity_name(state_dir)? {
        return Ok(def);
    }
    let fallback = key_path(state_dir, "default")?;
    if fallback.exists() {
        return Ok("default".to_string());
    }
    bail!(
        "no local identity selected (pass --as <name>, set TMSG_AS, or run 'tmsg init <name> --default --register')"
    );
}

pub fn load_identity(state_dir: &Path, explicit: Option<&str>) -> Result<LocalIdentity> {
    let name = resolve_identity_name(state_dir, explicit)?;
    let path = key_path(state_dir, &name)?;
    if !path.exists() {
        bail!(
            "local identity '{name}' not found at {} (run 'tmsg init {name} --register')",
            path.display()
        );
    }
    let secret = load_secret_file(&path)?;
    Ok(LocalIdentity { name, secret, path })
}

pub fn delete_identity(state_dir: &Path, name: &str) -> Result<bool> {
    let path = key_path(state_dir, name)?;
    if !path.exists() {
        return Ok(false);
    }
    fs::remove_file(&path).with_context(|| format!("remove {}", path.display()))?;
    Ok(true)
}

pub fn list_identities(state_dir: &Path) -> Result<Vec<(String, EndpointId, PathBuf)>> {
    let dir = keys_dir(state_dir);
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for entry in fs::read_dir(&dir).with_context(|| format!("read {}", dir.display()))? {
        let entry = entry?;
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) != Some("key") {
            continue;
        }
        let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        if validate_name(stem).is_err() {
            continue;
        }
        let secret = load_secret_file(&path)?;
        out.push((stem.to_string(), secret.public(), path));
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

fn load_secret_file(path: &Path) -> Result<SecretKey> {
    let raw = fs::read_to_string(path).with_context(|| format!("read key {}", path.display()))?;
    let trimmed = raw.trim();
    let bytes = hex::decode(trimmed).with_context(|| format!("invalid hex in {}", path.display()))?;
    ensure!(
        bytes.len() == 32,
        "key {} must be 32 bytes (64 hex chars), got {} bytes",
        path.display(),
        bytes.len()
    );
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&bytes);
    Ok(SecretKey::from_bytes(&arr))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_roundtrip_and_redacted_debug() {
        let dir = tempfile::tempdir().unwrap();
        let (id1, created1) = init_identity(dir.path(), "alice-ctl", false, true).unwrap();
        assert!(created1);
        let (id2, created2) = init_identity(dir.path(), "alice-ctl", false, false).unwrap();
        assert!(!created2);
        assert_eq!(id1.id(), id2.id());

        let dbg = format!("{id1:?}");
        assert!(dbg.contains("<redacted>"));
        assert!(!dbg.contains(&hex::encode(id1.secret().to_bytes())));

        let loaded = load_identity(dir.path(), None).unwrap();
        assert_eq!(loaded.name(), "alice-ctl");
        assert_eq!(loaded.id(), id1.id());

        let (id3, created3) = init_identity(dir.path(), "alice-ctl", true, false).unwrap();
        assert!(created3);
        assert_ne!(id1.id(), id3.id());
    }

    #[test]
    fn name_validation_rejects_traversal() {
        assert!(validate_name("alice").is_ok());
        assert!(validate_name("worker.1_a").is_ok());
        assert!(validate_name("").is_err());
        assert!(validate_name("../evil").is_err());
        assert!(validate_name("a..b").is_err());
        assert!(validate_name("Upper").is_err());
        assert!(validate_name("-flag").is_err());
    }
}
