//! Atomic JSON snapshot persistence for sitemap metadata (no full JS source stored).

use crate::sitemap::index::{EndpointRecord, ScriptRecord};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistSite {
    pub browser_instance_key: String,
    pub origin: String,
    #[serde(default)]
    pub session_ids: BTreeSet<String>,
    /// Owning project ids accumulated across visits (`#[serde(default)]` for old snapshots).
    #[serde(default)]
    pub project_ids: BTreeSet<String>,
    /// Session id → project ids seen together in traffic. Used to reject cross-project session
    /// scopes; `#[serde(default)]` keeps old snapshots loadable (falls back to set membership).
    #[serde(default)]
    pub session_projects: BTreeMap<String, BTreeSet<String>>,
    #[serde(default)]
    pub owners: BTreeSet<String>,
    #[serde(default)]
    pub page_paths: BTreeSet<String>,
    #[serde(default)]
    pub doc_count: u64,
    #[serde(default)]
    pub last_seen: u64,
    #[serde(default)]
    pub first_seen: u64,
    #[serde(default)]
    pub scripts: Vec<ScriptRecord>,
    #[serde(default)]
    pub endpoints: Vec<EndpointRecord>,
}

#[derive(Debug, Serialize, Deserialize)]
struct SnapshotFile {
    version: u32,
    #[serde(default)]
    pub sites: Vec<PersistSite>,
}

pub fn hash16(text: &str) -> String {
    // FNV-1a 64-bit: pure deterministic hash, identical across processes and restarts.
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in text.as_bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{h:016x}")
}

pub fn snapshot_path(dir: &Path, instance_key: &str) -> PathBuf {
    dir.join(format!("{}.json", hash16(instance_key)))
}

/// Load all valid per-instance snapshot files in `dir` (corrupt files are ignored).
pub fn load_all(dir: &Path) -> Vec<PersistSite> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) != Some("json") {
            continue;
        }
        let Ok(raw) = std::fs::read_to_string(&path) else {
            continue;
        };
        if let Ok(file) = serde_json::from_str::<SnapshotFile>(&raw)
            && file.version == 1
        {
            for site in file.sites {
                out.push(site);
            }
        }
    }
    out
}

fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)?;
    let tmp_name = format!(
        ".{}.tmp-{}",
        path.file_name().and_then(|s| s.to_str()).unwrap_or("snap"),
        std::process::id()
    );
    let tmp = parent.join(tmp_name);
    std::fs::write(&tmp, bytes)?;
    match std::fs::rename(&tmp, path) {
        Ok(()) => Ok(()),
        Err(err) => {
            let _ = std::fs::remove_file(&tmp);
            Err(err)
        }
    }
}

/// Write grouped per-instance snapshots, and remove previously written files that are no longer
/// present in `desired_files`. Only files inside `dir` with our exact hex `.json` names are touched.
pub fn write_grouped(
    dir: &Path,
    groups: &[(String, Vec<PersistSite>)],
    previously_known: &mut BTreeSet<PathBuf>,
) -> std::io::Result<BTreeSet<PathBuf>> {
    let mut desired: BTreeSet<PathBuf> = BTreeSet::new();
    for (inst_key, sites) in groups {
        if sites.is_empty() {
            continue;
        }
        let file = SnapshotFile { version: 1, sites: sites.clone() };
        let bytes = serde_json::to_vec(&file).map_err(std::io::Error::other)?;
        let path = snapshot_path(dir, inst_key);
        write_atomic(&path, &bytes)?;
        desired.insert(path);
    }
    for old in previously_known.iter() {
        if !desired.contains(old) && old.parent() == Some(dir) {
            let _ = std::fs::remove_file(old);
        }
    }
    *previously_known = desired.clone();
    Ok(desired)
}
