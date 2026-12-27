//! Persistent circuit breaker with error-class-specific cooldown windows.

use crate::search::providers::FailureKind;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use std::time::{SystemTime, UNIX_EPOCH};

const MINUTE_MS: i64 = 60 * 1000;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HealthEntry {
    #[serde(default)]
    pub strikes: u32,
    #[serde(default)]
    pub last_strike_at_ms: i64,
    #[serde(default)]
    pub until_ms: i64,
    #[serde(default)]
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CooldownInfo {
    pub remaining_ms: i64,
    pub reason: String,
}

#[derive(Debug)]
pub struct HealthStore {
    inner: Mutex<HashMap<String, HealthEntry>>,
    path: Option<PathBuf>,
}

pub(crate) fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn lock_map(self_mtx: &Mutex<HashMap<String, HealthEntry>>) -> MutexGuard<'_, HashMap<String, HealthEntry>> {
    self_mtx.lock().unwrap_or_else(|e| e.into_inner())
}

impl HealthStore {
    pub fn new(path: Option<PathBuf>) -> Self {
        let mut map = HashMap::new();
        if let Some(p) = path.as_ref() {
            match fs::read_to_string(p) {
                Ok(content) if !content.trim().is_empty() => {
                    match serde_json::from_str::<HashMap<String, HealthEntry>>(&content) {
                        Ok(loaded) => map = loaded,
                        Err(err) => {
                            tracing::warn!("failed to parse search health file {}: {err}", p.display());
                        }
                    }
                }
                Ok(_) => {}
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => {
                    tracing::warn!("failed to read search health file {}: {err}", p.display());
                }
            }
        }
        Self { inner: Mutex::new(map), path }
    }

    pub fn cooldown(&self, key: &str) -> Option<CooldownInfo> {
        self.cooldown_at(key, now_ms())
    }

    pub fn cooldown_at(&self, key: &str, now: i64) -> Option<CooldownInfo> {
        let map = lock_map(&self.inner);
        let entry = map.get(key)?;
        if entry.until_ms > now {
            Some(CooldownInfo { remaining_ms: entry.until_ms - now, reason: entry.reason.clone() })
        } else {
            None
        }
    }

    pub fn record_success(&self, key: &str) {
        let removed = lock_map(&self.inner).remove(key).is_some();
        if removed {
            self.persist();
        }
    }

    pub fn record_failure(
        &self,
        key: &str,
        kind: FailureKind,
        reason: &str,
        keyless: bool,
        retry_after_ms: Option<u64>,
    ) {
        self.record_failure_at(key, kind, reason, keyless, retry_after_ms, now_ms());
    }

    pub fn record_failure_at(
        &self,
        key: &str,
        kind: FailureKind,
        reason: &str,
        keyless: bool,
        retry_after_ms: Option<u64>,
        now: i64,
    ) {
        {
            let mut map = lock_map(&self.inner);
            let entry = map.entry(key.to_string()).or_default();
            match kind {
                FailureKind::RateLimit | FailureKind::Quota => {
                    let base: i64 = if keyless { 10 * MINUTE_MS } else { 5 * MINUTE_MS };
                    let d = match retry_after_ms {
                        Some(ra) => (ra as i64).clamp(0, 30 * MINUTE_MS),
                        None => base,
                    };
                    entry.strikes = entry.strikes.saturating_add(1);
                    entry.until_ms = now + d;
                    entry.last_strike_at_ms = now;
                    entry.reason = reason.to_string();
                }
                FailureKind::Auth => {
                    entry.strikes = entry.strikes.saturating_add(1);
                    entry.until_ms = now + 5 * MINUTE_MS;
                    entry.last_strike_at_ms = now;
                    entry.reason = reason.to_string();
                }
                FailureKind::Server | FailureKind::Timeout | FailureKind::Network | FailureKind::Other => {
                    // `Other` covers RPC/tool-level errors and isError responses; repeated
                    // failures still trip the breaker so a permanently broken provider cannot
                    // stay in rotation forever.
                    if entry.strikes == 0 || now - entry.last_strike_at_ms > 10 * MINUTE_MS {
                        entry.strikes = 1;
                    } else {
                        entry.strikes = entry.strikes.saturating_add(1);
                    }
                    entry.last_strike_at_ms = now;
                    entry.reason = reason.to_string();
                    if entry.strikes >= 2 {
                        entry.until_ms = now + 5 * MINUTE_MS;
                    }
                }
            }
        }
        self.persist();
    }

    /// Current consecutive failure strikes for `key` (testing / diagnostics).
    pub fn strikes(&self, key: &str) -> u32 {
        lock_map(&self.inner).get(key).map(|entry| entry.strikes).unwrap_or(0)
    }

    fn persist(&self) {
        let Some(path) = self.path.as_ref() else {
            return;
        };
        let snapshot = {
            let map = lock_map(&self.inner);
            serde_json::to_string_pretty(&*map)
        };
        let Ok(json) = snapshot else {
            tracing::warn!("failed to serialize search health state");
            return;
        };
        write_atomic(path, json.as_bytes());
    }
}

fn write_atomic(path: &Path, bytes: &[u8]) {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            if let Err(err) = fs::create_dir_all(parent) {
                tracing::warn!("failed to create health dir {}: {err}", parent.display());
                return;
            }
        }
    }
    let tmp = PathBuf::from(format!("{}.tmp-{}", path.display(), std::process::id()));
    if let Err(err) = fs::write(&tmp, bytes) {
        tracing::warn!("failed to write temp health file {}: {err}", tmp.display());
        return;
    }
    if let Err(err) = fs::rename(&tmp, path) {
        tracing::warn!("failed to rename health file {} -> {}: {err}", tmp.display(), path.display());
        let _ = fs::remove_file(&tmp);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keyless_rate_limit_cooldown_and_retry_after() {
        let store = HealthStore::new(None);
        let now = 1_700_000_000_000i64;
        store.record_failure_at("parallel", FailureKind::RateLimit, "429", true, None, now);
        let cd = store.cooldown_at("parallel", now).expect("cooling down");
        assert_eq!(cd.remaining_ms, 10 * 60 * 1000);
        // Keyed 429 defaults to 5 minutes.
        store.record_failure_at("exa", FailureKind::RateLimit, "429", false, None, now);
        assert_eq!(store.cooldown_at("exa", now).unwrap().remaining_ms, 5 * 60 * 1000);
        // Retry-After overrides base window.
        store.record_failure_at("anysearch", FailureKind::RateLimit, "429", true, Some(60_000), now);
        assert_eq!(store.cooldown_at("anysearch", now).unwrap().remaining_ms, 60_000);
        // Retry-After capped at 30 minutes.
        store.record_failure_at("parallel", FailureKind::Quota, "402", false, Some(90 * 60_000), now);
        assert_eq!(store.cooldown_at("parallel", now).unwrap().remaining_ms, 30 * 60 * 1000);
        assert!(store.cooldown_at("anysearch", now + 60_001).is_none());
    }

    #[test]
    fn server_errors_need_two_strikes_within_window() {
        let store = HealthStore::new(None);
        let now = 1_700_000_000_000i64;
        store.record_failure_at("p", FailureKind::Server, "500", true, None, now);
        assert!(store.cooldown_at("p", now).is_none(), "first 5xx must not cool down");
        store.record_failure_at("p", FailureKind::Server, "502", true, None, now + 60_000);
        assert_eq!(
            store.cooldown_at("p", now + 60_000).unwrap().remaining_ms,
            5 * 60 * 1000
        );
        // Outside the 10-minute strike window strikes reset.
        store.record_failure_at("q", FailureKind::Timeout, "timeout", true, None, now);
        store.record_failure_at("q", FailureKind::Timeout, "timeout", true, None, now + 11 * 60 * 1000);
        assert!(store.cooldown_at("q", now + 11 * 60 * 1000).is_none());
    }

    #[test]
    fn auth_and_other_and_success_reset() {
        let store = HealthStore::new(None);
        let now = 1_700_000_000_000i64;
        store.record_failure_at("tavily", FailureKind::Other, "isError", false, None, now);
        assert!(store.cooldown_at("tavily", now).is_none(), "first Other strike does not cool down");

        // Repeated Other failures (e.g. a provider always returning isError) cool down too.
        store.record_failure_at("tavily", FailureKind::Other, "isError", false, None, now + 1_000);
        assert_eq!(store.strikes("tavily"), 2);
        assert!(store.cooldown_at("tavily", now + 1_000).is_some());
        store.record_success("tavily");
        assert!(store.cooldown_at("tavily", now + 1_000).is_none());

        store.record_failure_at("tavily", FailureKind::Auth, "401", false, None, now);
        assert_eq!(store.cooldown_at("tavily", now).unwrap().remaining_ms, 5 * 60 * 1000);
        store.record_success("tavily");
        assert!(store.cooldown_at("tavily", now).is_none());
    }

    #[test]
    fn persists_across_store_instances() {
        let dir = std::env::temp_dir().join(format!("oxsy-search-health-{}", uuid::Uuid::new_v4()));
        let path = dir.join("search_health.json");
        let now = now_ms();
        {
            let store = HealthStore::new(Some(path.clone()));
            store.record_failure_at("parallel", FailureKind::RateLimit, "429", true, None, now);
            assert!(store.cooldown("parallel").is_some());
        }
        {
            let reloaded = HealthStore::new(Some(path.clone()));
            let cd = reloaded.cooldown("parallel").expect("cooldown persisted");
            assert!(cd.remaining_ms > 9 * 60 * 1000 && cd.remaining_ms <= 10 * 60 * 1000);
            reloaded.record_success("parallel");
        }
        let reloaded2 = HealthStore::new(Some(path.clone()));
        assert!(reloaded2.cooldown("parallel").is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
