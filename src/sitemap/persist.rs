//! Atomic JSON snapshot persistence for sitemap metadata (no full JS source stored).

use crate::sitemap::extract::redact_text;
use crate::sitemap::index::{EndpointRecord, ScriptRecord};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

/// Serializes snapshot writes/removals across concurrent `persist_now` callers in this process.
static PERSIST_LOCK: Mutex<()> = Mutex::new(());
/// Monotonic suffix for temp files so same-process threads never share a temp path.
static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn redact_site(site: &mut PersistSite) {
    for endpoint in &mut site.endpoints {
        for snippet in &mut endpoint.snippets {
            snippet.snippet = redact_text(&snippet.snippet);
        }
        for sample in &mut endpoint.raw_samples {
            *sample = redact_text(sample);
        }
    }
}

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
            for mut site in file.sites {
                // Defense in depth for snapshots written before snippet redaction existed.
                redact_site(&mut site);
                out.push(site);
            }
        }
    }
    out
}

fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)?;
    let counter = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(
        ".{}.tmp-{}-{}",
        path.file_name().and_then(|s| s.to_str()).unwrap_or("snap"),
        std::process::id(),
        counter
    );
    let tmp = parent.join(tmp_name);
    if let Err(err) = std::fs::write(&tmp, bytes) {
        let _ = std::fs::remove_file(&tmp);
        return Err(err);
    }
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
    let _guard = PERSIST_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let mut desired: BTreeSet<PathBuf> = BTreeSet::new();
    for (inst_key, sites) in groups {
        if sites.is_empty() {
            continue;
        }
        let mut redacted = sites.clone();
        for site in &mut redacted {
            redact_site(site);
        }
        let file = SnapshotFile { version: 1, sites: redacted };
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


#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("oxsy-sitemap-persist-{tag}-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn site_with_secret(origin: &str) -> PersistSite {
        let endpoint: EndpointRecord = serde_json::from_value(json!({
            "key": format!("{origin}/api/x"),
            "node_id": "ep_x",
            "site_origin": origin,
            "browser_instance_key": "inst",
            "resolved_origin": origin,
            "path": "/api/x",
            "resolved_url": format!("{origin}/api/x"),
            "raw_samples": ["/api/x?token=testtoken12345"],
            "snippets": [{
                "script_node_id": "s1",
                "script_url": format!("{origin}/app.js"),
                "snippet": "const api_key = 'sk-test0000000000000001'; fetch('/api/x?token=testtoken12345')",
                "line": 1,
                "column": 1,
                "offset": 0,
                "inferred_method": null
            }]
        }))
        .unwrap();
        PersistSite {
            browser_instance_key: "inst".into(),
            origin: origin.into(),
            session_ids: BTreeSet::new(),
            project_ids: BTreeSet::new(),
            session_projects: BTreeMap::new(),
            owners: BTreeSet::new(),
            page_paths: BTreeSet::new(),
            doc_count: 0,
            last_seen: 0,
            first_seen: 0,
            scripts: Vec::new(),
            endpoints: vec![endpoint],
        }
    }

    #[test]
    fn write_grouped_redacts_snippets_uses_unique_tmp_and_survives_concurrency() {
        let dir = temp_dir("concurrent");
        let handles: Vec<_> = (0..8)
            .map(|i| {
                let dir = dir.clone();
                std::thread::spawn(move || {
                    let site = site_with_secret(&format!("https://s{i}.test"));
                    let groups = vec![("inst".to_string(), vec![site])];
                    let mut known = BTreeSet::new();
                    write_grouped(&dir, &groups, &mut known).unwrap();
                })
            })
            .collect();
        for handle in handles {
            handle.join().unwrap();
        }
        let files: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .map(|entry| entry.path())
            .collect();
        assert!(files.iter().any(|path| path.extension().and_then(|e| e.to_str()) == Some("json")));
        assert!(
            files.iter().all(|path| !path.file_name().unwrap().to_string_lossy().contains(".tmp-")),
            "no temp files left: {files:?}"
        );
        let loaded = load_all(&dir);
        assert!(!loaded.is_empty());
        for site in &loaded {
            let endpoint = &site.endpoints[0];
            let snippet = &endpoint.snippets[0].snippet;
            assert!(!snippet.contains("sk-test0000000000000001"), "{snippet}");
            assert!(!snippet.contains("testtoken12345"), "{snippet}");
            assert!(snippet.contains("[REDACTED]"), "{snippet}");
            assert!(!endpoint.raw_samples[0].contains("testtoken12345"));
            assert!(endpoint.raw_samples[0].contains("[REDACTED]"));
        }
        let raw = std::fs::read_to_string(files.iter().find(|p| p.extension().and_then(|e| e.to_str()) == Some("json")).unwrap()).unwrap();
        assert!(!raw.contains("testtoken12345"), "persisted JSON must not contain the secret");
        assert!(!raw.contains("sk-test0000000000000001"), "persisted JSON must not contain the secret");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
