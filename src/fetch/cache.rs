//! File-backed page cache with TTL, conditional-request metadata and size/count eviction (§4.3.4).

use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const DEFAULT_MAX_FILES: usize = 2000;
const DEFAULT_MAX_TOTAL_BYTES: u64 = 200 * 1024 * 1024;

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

pub fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct CachedPage {
    pub url: String,
    pub final_url: String,
    pub title: String,
    pub author: String,
    pub published_at: String,
    pub source: String,
    pub content: String,
    pub etag: Option<String>,
    pub last_modified: Option<String>,
    pub cached_at_unix: i64,
    #[serde(default)]
    pub image_urls: Vec<String>,
    #[serde(default)]
    pub content_type: String,
}

#[derive(Debug, Clone)]
pub struct PageCache {
    pub dir: PathBuf,
    pub ttl_secs: u64,
    pub max_files: usize,
    pub max_total_bytes: u64,
}

impl PageCache {
    pub fn new(dir: PathBuf, ttl_secs: u64) -> Self {
        Self { dir, ttl_secs, max_files: DEFAULT_MAX_FILES, max_total_bytes: DEFAULT_MAX_TOTAL_BYTES }
    }

    pub fn with_limits(dir: PathBuf, ttl_secs: u64, max_files: usize, max_total_bytes: u64) -> Self {
        Self { dir, ttl_secs, max_files, max_total_bytes }
    }

    pub fn default_dir() -> PathBuf {
        crate::config::oxsy_home_dir()
            .unwrap_or_else(|| PathBuf::from(".0xsy"))
            .join("cache")
            .join("fetch")
    }

    fn key_path(&self, key: &str) -> PathBuf {
        let digest = Sha256::digest(key.as_bytes());
        self.dir.join(format!("{}.json", to_hex(&digest[..16])))
    }

    fn read_entry(&self, path: &Path) -> Option<CachedPage> {
        let data = fs::read(path).ok()?;
        serde_json::from_slice(&data).ok()
    }

    pub fn get(&self, key: &str) -> Option<CachedPage> {
        if self.ttl_secs == 0 {
            return None;
        }
        let page = self.read_entry(&self.key_path(key))?;
        let now = now_unix();
        if now.saturating_sub(page.cached_at_unix) <= self.ttl_secs as i64 {
            Some(page)
        } else {
            None
        }
    }

    pub fn get_stale(&self, key: &str) -> Option<CachedPage> {
        self.read_entry(&self.key_path(key))
    }

    /// Serialize and atomically replace the cache entry, then evict old files if limits are exceeded.
    pub fn put(&self, key: &str, page: &CachedPage) {
        if fs::create_dir_all(&self.dir).is_err() {
            return;
        }
        let Ok(bytes) = serde_json::to_vec(page) else {
            return;
        };
        let target = self.key_path(key);
        let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp = self.dir.join(format!(".tmp-{}-{seq}", std::process::id()));
        if fs::write(&tmp, &bytes).is_err() {
            return;
        }
        if fs::rename(&tmp, &target).is_err() {
            let _ = fs::remove_file(&target);
            if fs::rename(&tmp, &target).is_err() {
                let _ = fs::remove_file(&tmp);
                return;
            }
        }
        self.evict_if_needed();
    }

    pub fn touch(&self, key: &str) {
        if let Some(mut page) = self.get_stale(key) {
            page.cached_at_unix = now_unix();
            self.put(key, &page);
        }
    }

    pub fn refresh_timestamp(&self, key: &str, mut page: CachedPage) {
        page.cached_at_unix = now_unix();
        self.put(key, &page);
    }

    pub fn evict_if_needed(&self) {
        let Ok(entries) = fs::read_dir(&self.dir) else {
            return;
        };
        let mut files: Vec<(PathBuf, u64, i64)> = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else { continue };
            if !name.ends_with(".json") || name.starts_with(".tmp-") {
                continue;
            }
            let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
            let ts = self
                .read_entry(&path)
                .map(|p| p.cached_at_unix)
                .unwrap_or(0);
            files.push((path, size, ts));
        }

        let mut count = files.len();
        let mut total_bytes: u64 = files.iter().map(|(_, s, _)| *s).sum();
        while (count > self.max_files || total_bytes > self.max_total_bytes) && !files.is_empty() {
            // Evict oldest `cached_at_unix` first (ties broken by path order for determinism).
            let mut oldest_idx = 0usize;
            for i in 1..files.len() {
                if (files[i].2, &files[i].0) < (files[oldest_idx].2, &files[oldest_idx].0) {
                    oldest_idx = i;
                }
            }
            let (path, size, _) = files.swap_remove(oldest_idx);
            let _ = fs::remove_file(&path);
            total_bytes = total_bytes.saturating_sub(size);
            count -= 1;
        }
    }
}

pub fn cache_key(url: &str, raw: bool, provider_mode: &str) -> String {
    format!("v1:{url}:{raw}:{provider_mode}")
}

/// Stable fingerprint of request headers that influence the fetched content (e.g. an
/// `Authorization` bearer token). Header names are lowercased and sorted; values are hashed
/// together with their names so credentials never appear in cache keys or file names.
pub fn header_fingerprint(headers: &[(String, String)]) -> String {
    if headers.is_empty() {
        return "none".to_string();
    }
    let mut pairs: Vec<(String, String)> = headers
        .iter()
        .map(|(name, value)| (name.trim().to_ascii_lowercase(), value.clone()))
        .collect();
    pairs.sort();
    let joined = pairs
        .into_iter()
        .map(|(name, value)| format!("{name}:{value}\n"))
        .collect::<String>();
    let digest = Sha256::digest(joined.as_bytes());
    to_hex(&digest[..8])
}

/// Isolation scope for a fetch cache entry: owning project and session. Entries cached for
/// one project/session are never served to another (private/signed URLs, logged-in browser
/// renders, per-project content).
pub fn cache_scope(project_id: Option<&str>, session_id: Option<&str>) -> String {
    let pid = project_id.map(str::trim).unwrap_or("");
    let sid = session_id.map(str::trim).unwrap_or("");
    format!("p={pid};s={sid}")
}

/// Versioned, scoped cache key. Includes the project/session scope, the URL, `raw` mode,
/// provider/source mode (`local`, `jina`, ...) and a fingerprint of content-affecting request
/// headers so local extractions and remote-reader results (or different credentials) never
/// overwrite or read each other's cache entries.
pub fn scoped_cache_key(
    url: &str,
    raw: bool,
    provider_mode: &str,
    scope: &str,
    headers: &[(String, String)],
) -> String {
    format!(
        "v2:{scope}:{}:{provider_mode}:{url}:{raw}",
        header_fingerprint(headers)
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    static DIR_SEQ: AtomicUsize = AtomicUsize::new(0);

    fn temp_cache_dir(tag: &str) -> PathBuf {
        let n = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "oxsy-fetch-cache-test-{tag}-{}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn sample_page(content: &str, ts: i64) -> CachedPage {
        CachedPage {
            url: "https://example.com/a".into(),
            final_url: "https://example.com/a".into(),
            title: "T".into(),
            author: String::new(),
            published_at: String::new(),
            source: "local-html".into(),
            content: content.into(),
            etag: Some("\"abc\"".into()),
            last_modified: None,
            cached_at_unix: ts,
            image_urls: Vec::new(),
            content_type: String::new(),
        }
    }

    #[test]
    fn ttl_hit_and_stale_on_expiry() {
        let dir = temp_cache_dir("ttl");
        let cache = PageCache::new(dir.clone(), 60);
        let now = now_unix();
        cache.put("k1", &sample_page("fresh content", now));
        assert!(cache.get("k1").is_some(), "fresh entry must hit within TTL");
        assert_eq!(cache.get("k1").unwrap().content, "fresh content");

        cache.put("k2", &sample_page("old content", now - 3600));
        assert!(cache.get("k2").is_none(), "expired entry must miss get");
        let stale = cache.get_stale("k2").expect("stale entry must be readable");
        assert_eq!(stale.content, "old content");
        assert_eq!(stale.etag.as_deref(), Some("\"abc\""));

        cache.refresh_timestamp("k2", stale);
        assert!(cache.get("k2").is_some(), "refreshed timestamp becomes fresh again");
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn atomic_put_overwrites_and_hashes_filenames() {
        let dir = temp_cache_dir("atomic");
        let cache = PageCache::new(dir.clone(), 600);
        cache.put("key-a", &sample_page("version one", now_unix()));
        cache.put("key-a", &sample_page("version two", now_unix()));
        assert_eq!(cache.get_stale("key-a").unwrap().content, "version two");

        // Exactly one .json file with 32 hex chars, no leftover .tmp files.
        let names: Vec<String> = fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().to_string())
            .collect();
        assert_eq!(names.len(), 1, "unexpected files: {names:?}");
        let stem = names[0].strip_suffix(".json").unwrap();
        assert_eq!(stem.len(), 32);
        assert!(stem.chars().all(|c| c.is_ascii_hexdigit()));
        assert_eq!(cache_key("https://a.test", false, "default"), "v1:https://a.test:false:default");

        // Scoped keys isolate projects/sessions, provider modes and request headers.
        let scope_a = cache_scope(Some("proj-a"), Some("sess-1"));
        let scope_b = cache_scope(Some("proj-b"), Some("sess-1"));
        assert_ne!(scope_a, scope_b);
        let key_a = scoped_cache_key("https://a.test", false, "local", &scope_a, &[]);
        let key_b = scoped_cache_key("https://a.test", false, "local", &scope_b, &[]);
        assert_ne!(key_a, key_b, "different projects must not share a cache key");
        let key_jina = scoped_cache_key("https://a.test", false, "jina", &scope_a, &[]);
        assert_ne!(key_a, key_jina, "jina and local extraction must not share a cache key");
        let auth = vec![("Authorization".to_string(), "Bearer token-a".to_string())];
        let auth2 = vec![("Authorization".to_string(), "Bearer token-b".to_string())];
        assert_ne!(
            scoped_cache_key("https://a.test", false, "jina", &scope_a, &auth),
            scoped_cache_key("https://a.test", false, "jina", &scope_a, &auth2),
            "different credentials must not share a cache key"
        );
        assert_eq!(
            scoped_cache_key("https://a.test", false, "jina", &scope_a, &auth),
            scoped_cache_key("https://a.test", false, "jina", &scope_a, &auth),
            "fingerprint is deterministic"
        );
        assert_eq!(header_fingerprint(&[]), "none");
        assert!(!header_fingerprint(&auth).contains("token-a"));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn eviction_removes_oldest_first_by_count_and_bytes() {
        let dir = temp_cache_dir("evict-count");
        let cache = PageCache::with_limits(dir.clone(), 3600, 2, 10 * 1024 * 1024);
        let base_ts = 1_700_000_000;
        cache.put("a", &sample_page("aaa", base_ts));
        cache.put("b", &sample_page("bbb", base_ts + 10));
        cache.put("c", &sample_page("ccc", base_ts + 20));
        assert!(cache.get_stale("a").is_none(), "oldest 'a' should be evicted");
        assert!(cache.get_stale("b").is_some());
        assert!(cache.get_stale("c").is_some());
        let _ = fs::remove_dir_all(&dir);

        let dir2 = temp_cache_dir("evict-bytes");
        let big = "x".repeat(600);
        let cache2 = PageCache::with_limits(dir2.clone(), 3600, 100, 1600);
        cache2.put("old", &sample_page(&big, base_ts));
        cache2.put("mid", &sample_page(&big, base_ts + 10));
        cache2.put("new", &sample_page(&big, base_ts + 20));
        assert!(cache2.get_stale("old").is_none(), "oldest entry must be evicted to fit byte cap");
        assert!(cache2.get_stale("new").is_some());
        let remaining: Vec<_> = fs::read_dir(&dir2).unwrap().flatten().collect();
        assert!(remaining.len() <= 2, "byte cap should keep at most 2 entries");
        let _ = fs::remove_dir_all(dir2);
    }
}
