use crate::{
    identity::{ensure_private_dir, validate_name},
    net::RelaySetting,
};
use anyhow::{Context, Result, bail, ensure};
use iroh::{EndpointId, RelayUrl};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fs,
    io::Write,
    path::{Path, PathBuf},
};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct PeersFile {
    #[serde(default = "default_version")]
    version: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    default_relay: Option<String>,
    #[serde(default)]
    peers: BTreeMap<String, PeerRecord>,
}

fn default_version() -> u8 {
    1
}

impl Default for PeersFile {
    fn default() -> Self {
        Self {
            version: 1,
            default_relay: None,
            peers: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct PeerRecord {
    id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    relay: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    note: Option<String>,
}

#[derive(Debug, Clone)]
pub struct PeerInfo {
    pub name: String,
    pub id: EndpointId,
    pub relay: Option<RelayUrl>,
    pub note: Option<String>,
    pub source: PathBuf,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResolvedTarget {
    pub name: Option<String>,
    pub id: EndpointId,
    pub relay: Option<RelayUrl>,
}

#[derive(Debug, Clone, Default)]
pub struct PeerDirectory {
    default_relay: Option<RelayUrl>,
    by_name: BTreeMap<String, PeerInfo>,
    by_id: HashMap<EndpointId, String>,
    loaded_files: Vec<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Allowlist {
    allowed: HashMap<EndpointId, Option<String>>,
    allow_any: bool,
}

impl Allowlist {
    pub fn from_directory(
        dir: &PeerDirectory,
        explicit_allow: &[String],
        allow_any: bool,
    ) -> Result<Self> {
        if allow_any {
            let mut allowed = HashMap::new();
            for (name, info) in &dir.by_name {
                allowed.insert(info.id, Some(name.clone()));
            }
            return Ok(Self {
                allowed,
                allow_any: true,
            });
        }

        let mut allowed = HashMap::new();
        if explicit_allow.is_empty() {
            for (name, info) in &dir.by_name {
                allowed.insert(info.id, Some(name.clone()));
            }
            ensure!(
                !allowed.is_empty(),
                "no allowed peers found in peers table (register peers, pass --allow <peer-or-id>, or pass --peers <file>)"
            );
        } else {
            for spec in explicit_allow {
                let target = dir.resolve_target(spec, None)?;
                allowed.insert(target.id, target.name);
            }
        }
        Ok(Self {
            allowed,
            allow_any: false,
        })
    }

    pub fn is_allowed(&self, id: &EndpointId) -> Option<Option<String>> {
        if let Some(name) = self.allowed.get(id) {
            return Some(name.clone());
        }
        if self.allow_any {
            return Some(None);
        }
        None
    }

    pub fn len(&self) -> usize {
        self.allowed.len()
    }

    pub fn is_empty(&self) -> bool {
        self.allowed.is_empty()
    }
}

impl PeerDirectory {
    pub fn load(explicit_files: &[PathBuf], state_dir: &Path) -> Result<Self> {
        let paths = if !explicit_files.is_empty() {
            explicit_files.to_vec()
        } else {
            discover_default_peer_files(state_dir)
        };

        let mut dir = Self::default();
        let mut seen_canon: HashSet<PathBuf> = HashSet::new();

        for path in paths {
            if !path.exists() {
                if !explicit_files.is_empty() {
                    bail!("peers file does not exist: {}", path.display());
                }
                continue;
            }
            let canon = fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
            if !seen_canon.insert(canon) {
                continue;
            }
            let file = read_peers_file(&path)?;
            if dir.default_relay.is_none()
                && let Some(ref r) = file.default_relay
            {
                let parsed: RelayUrl = r
                    .parse()
                    .with_context(|| format!("invalid default_relay '{r}' in {}", path.display()))?;
                dir.default_relay = Some(parsed);
            }
            for (name, rec) in file.peers {
                validate_name(&name)
                    .with_context(|| format!("invalid peer name '{name}' in {}", path.display()))?;
                let id: EndpointId = rec.id.parse().with_context(|| {
                    format!("invalid EndpointId for peer '{name}' in {}", path.display())
                })?;
                let relay = match rec.relay {
                    Some(ref s) => Some(s.parse::<RelayUrl>().with_context(|| {
                        format!("invalid relay '{s}' for peer '{name}' in {}", path.display())
                    })?),
                    None => None,
                };
                if let Some(existing) = dir.by_name.get(&name) {
                    ensure!(
                        existing.id == id,
                        "conflicting EndpointId for peer '{name}' between {} and {}",
                        existing.source.display(),
                        path.display()
                    );
                    continue;
                }
                if let Some(existing_name) = dir.by_id.get(&id) {
                    ensure!(
                        existing_name == &name,
                        "EndpointId {id} is assigned to both '{existing_name}' and '{name}'"
                    );
                }
                dir.by_id.insert(id, name.clone());
                dir.by_name.insert(
                    name.clone(),
                    PeerInfo {
                        name,
                        id,
                        relay,
                        note: rec.note,
                        source: path.clone(),
                    },
                );
            }
            dir.loaded_files.push(path);
        }

        Ok(dir)
    }

    pub fn peers(&self) -> impl Iterator<Item = &PeerInfo> {
        self.by_name.values()
    }

    pub fn loaded_files(&self) -> &[PathBuf] {
        &self.loaded_files
    }

    pub fn default_relay(&self) -> Option<&RelayUrl> {
        self.default_relay.as_ref()
    }

    pub fn resolve_relay(
        &self,
        cli_override: Option<&str>,
        local_name: Option<&str>,
    ) -> Result<RelaySetting> {
        if let Some(raw) = cli_override {
            return RelaySetting::parse(raw);
        }
        if let Some(name) = local_name
            && let Some(info) = self.by_name.get(name)
            && let Some(ref url) = info.relay
        {
            return Ok(RelaySetting::Custom(url.clone()));
        }
        if let Some(ref url) = self.default_relay {
            return Ok(RelaySetting::Custom(url.clone()));
        }
        Ok(RelaySetting::DefaultN0)
    }

    pub fn resolve_target(
        &self,
        spec: &str,
        override_relay: Option<&str>,
    ) -> Result<ResolvedTarget> {
        let override_url = match override_relay {
            Some(s) => Some(s.parse::<RelayUrl>().with_context(|| format!("invalid relay '{s}'"))?),
            None => None,
        };

        if let Some(info) = self.by_name.get(spec) {
            return Ok(ResolvedTarget {
                name: Some(info.name.clone()),
                id: info.id,
                relay: override_url.or_else(|| info.relay.clone()),
            });
        }

        if let Ok(id) = spec.parse::<EndpointId>() {
            let existing = self.by_id.get(&id).and_then(|n| self.by_name.get(n));
            return Ok(ResolvedTarget {
                name: existing.map(|e| e.name.clone()),
                id,
                relay: override_url.or_else(|| existing.and_then(|e| e.relay.clone())),
            });
        }

        bail!(
            "unknown peer '{spec}' (not found in peers table and not a valid 64-hex Iroh EndpointId)"
        );
    }

    pub fn name_of(&self, id: &EndpointId) -> Option<&str> {
        self.by_id.get(id).map(String::as_str)
    }
}

pub fn default_writable_peers_file(explicit_files: &[PathBuf]) -> Result<PathBuf> {
    if !explicit_files.is_empty() {
        ensure!(
            explicit_files.len() == 1,
            "pass a single --peers <file> when modifying the peer table"
        );
        return Ok(explicit_files[0].clone());
    }
    if let Some(home) = dirs::home_dir() {
        return Ok(home.join(".config").join("tmsg").join("peers.json"));
    }
    let cfg = dirs::config_dir().context("could not determine config directory")?;
    Ok(cfg.join("tmsg").join("peers.json"))
}

fn local_peers_path(state_dir: &Path) -> PathBuf {
    state_dir.join("local-peers.json")
}

pub fn register_local_peer(
    state_dir: &Path,
    name: &str,
    id: EndpointId,
    relay: Option<&str>,
    note: Option<&str>,
) -> Result<()> {
    ensure_private_dir(state_dir)?;
    let path = local_peers_path(state_dir);
    upsert_peer(&path, name, id, relay, note, None)
}

pub fn unregister_local_peer(state_dir: &Path, name: &str) -> Result<bool> {
    let path = local_peers_path(state_dir);
    remove_peer(&path, name)
}

fn discover_default_peer_files(state_dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Some(home) = dirs::home_dir() {
        push_config_root(&mut out, &home.join(".config").join("tmsg"));
    }
    if let Some(cfg) = dirs::config_dir() {
        push_config_root(&mut out, &cfg.join("tmsg"));
    }
    out.push(local_peers_path(state_dir));
    out
}

fn push_config_root(out: &mut Vec<PathBuf>, root: &Path) {
    out.push(root.join("peers.json"));
    let dir = root.join("peers.d");
    if let Ok(entries) = fs::read_dir(&dir) {
        let mut extras: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("json"))
            .collect();
        extras.sort();
        out.extend(extras);
    }
}

fn read_peers_file(path: &Path) -> Result<PeersFile> {
    let raw = fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    let parsed: PeersFile =
        serde_json::from_str(&raw).with_context(|| format!("parse JSON {}", path.display()))?;
    ensure!(
        parsed.version == 1,
        "unsupported peers file version {} in {} (expected 1)",
        parsed.version,
        path.display()
    );
    Ok(parsed)
}

fn write_peers_file(path: &Path, file: &PeersFile) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("create directory {}", parent.display()))?;
    }
    let mut json = serde_json::to_string_pretty(file)?;
    json.push('\n');

    let mut rand = [0u8; 8];
    getrandom::fill(&mut rand)?;
    let tmp = path.with_file_name(format!(
        ".{}.{}.tmp",
        path.file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("peers.json"),
        hex::encode(rand)
    ));

    let write_res = (|| -> Result<()> {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .with_context(|| format!("create temp {}", tmp.display()))?;
        f.write_all(json.as_bytes())?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }

    #[cfg(windows)]
    if path.exists() {
        let _ = fs::remove_file(path);
    }

    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(err).with_context(|| format!("replace {}", path.display()));
    }
    Ok(())
}

pub fn upsert_peer(
    path: &Path,
    name: &str,
    id: EndpointId,
    relay: Option<&str>,
    note: Option<&str>,
    set_default_relay: Option<&str>,
) -> Result<()> {
    validate_name(name)?;
    if let Some(r) = relay {
        let _: RelayUrl = r.parse().with_context(|| format!("invalid relay URL '{r}'"))?;
    }
    if let Some(r) = set_default_relay {
        let _: RelayUrl = r
            .parse()
            .with_context(|| format!("invalid default relay URL '{r}'"))?;
    }

    let mut file = if path.exists() {
        read_peers_file(path)?
    } else {
        PeersFile::default()
    };

    if let Some(r) = set_default_relay {
        file.default_relay = Some(r.to_string());
    }

    let existing = file.peers.get(name).cloned();
    let final_relay = relay
        .map(str::to_string)
        .or_else(|| existing.as_ref().and_then(|e| e.relay.clone()));
    let final_note = note
        .map(str::to_string)
        .or_else(|| existing.as_ref().and_then(|e| e.note.clone()));

    file.peers.insert(
        name.to_string(),
        PeerRecord {
            id: id.to_string(),
            relay: final_relay,
            note: final_note,
        },
    );

    write_peers_file(path, &file)
}

pub fn remove_peer(path: &Path, name: &str) -> Result<bool> {
    validate_name(name)?;
    if !path.exists() {
        return Ok(false);
    }
    let mut file = read_peers_file(path)?;
    let removed = file.peers.remove(name).is_some();
    if removed {
        write_peers_file(path, &file)?;
    }
    Ok(removed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::init_identity;

    #[test]
    fn upsert_load_and_allowlist() {
        let dir = tempfile::tempdir().unwrap();
        let peers_path = dir.path().join("peers.json");
        let (a, _) = init_identity(dir.path(), "alpha", false, false).unwrap();
        let (b, _) = init_identity(dir.path(), "beta", false, false).unwrap();

        upsert_peer(
            &peers_path,
            "alpha",
            a.id(),
            Some("https://relay.example.com/"),
            Some("test alpha"),
            Some("https://relay.example.com/"),
        )
        .unwrap();
        upsert_peer(&peers_path, "beta", b.id(), None, None, None).unwrap();

        let loaded = PeerDirectory::load(std::slice::from_ref(&peers_path), dir.path()).unwrap();
        assert_eq!(loaded.peers().count(), 2);
        assert_eq!(loaded.name_of(&a.id()), Some("alpha"));
        assert!(loaded.default_relay().is_some());

        let allow_all = Allowlist::from_directory(&loaded, &[], false).unwrap();
        assert!(allow_all.is_allowed(&a.id()).is_some());
        assert!(allow_all.is_allowed(&b.id()).is_some());

        let allow_only_a = Allowlist::from_directory(&loaded, &["alpha".into()], false).unwrap();
        assert!(allow_only_a.is_allowed(&a.id()).is_some());
        assert!(allow_only_a.is_allowed(&b.id()).is_none());

        assert!(remove_peer(&peers_path, "beta").unwrap());
        let loaded2 = PeerDirectory::load(&[peers_path], dir.path()).unwrap();
        assert_eq!(loaded2.peers().count(), 1);
    }
}
