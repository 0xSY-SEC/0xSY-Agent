//! SRC-mode path coverage ledger (persisted per session as
//! `<session_dir>/<session_id>.coverage.json`).
//!
//! The ledger is seeded from the site map's endpoint records (one entry per
//! `site | METHOD | path`), handed out in risk order through [`claim_next`] (atomic claim with a
//! 10-minute lease), and updated through [`mark_items`]. Static assets start as `skipped` and
//! are only claimed when `include_assets` is requested.

use crate::sitemap::index::EndpointRecord;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

/// Lease duration for `in_progress` entries before `next` reclaims them.
pub const LEASE_TTL_MS: u64 = 10 * 60 * 1000;
/// Maximum number of ledger entries kept per session.
pub const MAX_COVERAGE_ITEMS: usize = 5000;
/// Ledger file format version.
pub const COVERAGE_VERSION: u32 = 1;

/// Risk keywords that boost a path in the `next` ordering.
const RISK_KEYWORDS: &[&str] = &[
    "admin",
    "manage",
    "console",
    "dashboard",
    "auth",
    "login",
    "logout",
    "register",
    "signup",
    "upload",
    "import",
    "export",
    "download",
    "delete",
    "remove",
    "update",
    "create",
    "write",
    "exec",
    "cmd",
    "shell",
    "run",
    "debug",
    "internal",
    "actuator",
    "backup",
    "config",
    "token",
    "key",
    "secret",
    "password",
    "reset",
    "verify",
];

/// Per-path coverage status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum CoverageStatus {
    #[default]
    Pending,
    InProgress,
    Clean,
    Suspected,
    Vulnerable,
    Skipped,
}

impl CoverageStatus {
    /// Canonical wire name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::InProgress => "in_progress",
            Self::Clean => "clean",
            Self::Suspected => "suspected",
            Self::Vulnerable => "vulnerable",
            Self::Skipped => "skipped",
        }
    }

    /// Tolerant parser (accepts `in-progress`, `inprogress`, `not_vulnerable`, ...).
    pub fn parse(raw: &str) -> Option<Self> {
        let normalized: String = raw
            .trim()
            .to_ascii_lowercase()
            .chars()
            .filter(|c| !matches!(c, '_' | '-' | ' '))
            .collect();
        match normalized.as_str() {
            "pending" | "todo" => Some(Self::Pending),
            "inprogress" | "claimed" | "testing" => Some(Self::InProgress),
            "clean" | "safe" | "notvulnerable" => Some(Self::Clean),
            "suspected" | "suspect" => Some(Self::Suspected),
            "vulnerable" | "vuln" | "confirmed" => Some(Self::Vulnerable),
            "skipped" | "skip" | "ignored" => Some(Self::Skipped),
            _ => None,
        }
    }
}

impl std::fmt::Display for CoverageStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for CoverageStatus {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for CoverageStatus {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw)
            .ok_or_else(|| serde::de::Error::custom(format!("invalid coverage status {raw:?}")))
    }
}

/// One tracked endpoint in the coverage ledger.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CoverageItem {
    pub key: String,
    pub site: String,
    pub method: String,
    pub path: String,
    pub resolved_url: Option<String>,
    pub status: CoverageStatus,
    pub verdict: Option<String>,
    pub categories: Vec<String>,
    pub traffic_ids: Vec<u64>,
    pub note: Option<String>,
    pub claimed_by: Option<String>,
    pub claimed_at_ms: Option<u64>,
    /// Last caller that wrote a terminal status via `mark` (used to reject stale
    /// cross-worker overwrites while still allowing the owning main agent to correct entries).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub marked_by: Option<String>,
    pub updated_at_ms: u64,
    pub asset: bool,
    pub from_js: bool,
    pub from_traffic: bool,
    pub param_hints: Vec<String>,
    pub query_keys: Vec<String>,
}

impl Default for CoverageItem {
    fn default() -> Self {
        Self {
            key: String::new(),
            site: String::new(),
            method: "GET".to_string(),
            path: String::new(),
            resolved_url: None,
            status: CoverageStatus::Pending,
            verdict: None,
            categories: Vec::new(),
            traffic_ids: Vec::new(),
            note: None,
            claimed_by: None,
            claimed_at_ms: None,
            marked_by: None,
            updated_at_ms: 0,
            asset: false,
            from_js: false,
            from_traffic: false,
            param_hints: Vec::new(),
            query_keys: Vec::new(),
        }
    }
}

/// Persisted coverage ledger for one session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SessionCoverage {
    pub version: u32,
    pub items: Vec<CoverageItem>,
    pub updated_at_ms: u64,
}

impl Default for SessionCoverage {
    fn default() -> Self {
        Self {
            version: COVERAGE_VERSION,
            items: Vec::new(),
            updated_at_ms: 0,
        }
    }
}

/// Filter for [`claim_next`].
#[derive(Debug, Clone, Default)]
pub struct CoverageFilter {
    pub site: Option<String>,
    pub prefix: Option<String>,
    pub include_assets: bool,
    pub limit: usize,
}

/// Reference to one ledger entry (used by `release`).
#[derive(Debug, Clone)]
pub struct CoverageRef {
    pub site: String,
    pub method: String,
    pub path: String,
}

/// One `mark` update.
#[derive(Debug, Clone)]
pub struct CoverageMarkInput {
    pub site: String,
    pub method: String,
    pub path: String,
    pub status: CoverageStatus,
    pub verdict: Option<String>,
    pub note: Option<String>,
    pub traffic_ids: Vec<u64>,
    pub categories: Vec<String>,
}

/// Result of one `mark` update.
#[derive(Debug, Clone, Serialize)]
pub struct CoverageMarkResult {
    pub key: String,
    pub ok: bool,
    pub status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// Path of the persisted coverage ledger for `session_id` (`None` for an invalid session id).
pub fn coverage_path(session_dir: &Path, session_id: &str) -> Option<PathBuf> {
    if crate::session::validate_session_id(session_id).is_err() {
        return None;
    }
    Some(session_dir.join(format!("{session_id}.coverage.json")))
}

/// Load the persisted coverage ledger. Missing or unreadable/corrupt files yield `None`.
pub fn load_coverage(session_dir: &Path, session_id: &str) -> Option<SessionCoverage> {
    let path = coverage_path(session_dir, session_id)?;
    let bytes = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return None,
        Err(err) => {
            tracing::warn!(session_id, %err, "failed to read session coverage ledger");
            return None;
        }
    };
    match serde_json::from_slice::<SessionCoverage>(&bytes) {
        Ok(cov) => Some(cov),
        Err(err) => {
            tracing::warn!(session_id, %err, "ignoring corrupt session coverage ledger");
            None
        }
    }
}

/// Persist `cov` atomically to `<session_dir>/<session_id>.coverage.json`.
pub fn save_coverage(
    session_dir: &Path,
    session_id: &str,
    cov: &SessionCoverage,
) -> std::io::Result<()> {
    let path = coverage_path(session_dir, session_id).ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("invalid session id `{session_id}`"),
        )
    })?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let bytes = serde_json::to_vec_pretty(cov).map_err(std::io::Error::other)?;
    crate::session::write_atomic(&path, &bytes)
}

/// Remove the persisted coverage ledger for a session (no-op when it does not exist).
pub fn delete_coverage(session_dir: &Path, session_id: &str) -> std::io::Result<()> {
    let Some(path) = coverage_path(session_dir, session_id) else {
        return Ok(());
    };
    match fs::remove_file(&path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

/// Normalized site key (trimmed, lowercase, no trailing slash).
pub fn normalize_site(site: &str) -> String {
    site.trim().trim_end_matches('/').to_ascii_lowercase()
}

/// Normalized HTTP method (uppercase, empty → `GET`).
pub fn normalize_method(method: &str) -> String {
    let trimmed = method.trim();
    if trimmed.is_empty() {
        "GET".to_string()
    } else {
        trimmed.to_ascii_uppercase()
    }
}

/// Normalized path (no query/fragment, leading slash).
pub fn normalize_cover_path(path: &str) -> String {
    crate::sitemap::normalize::normalize_path(path)
}

/// Stable ledger key: `{site}|{METHOD}|{path}` (site normalized lowercase, method uppercase).
pub fn coverage_key(site: &str, method: &str, path: &str) -> String {
    format!(
        "{}|{}|{}",
        normalize_site(site),
        normalize_method(method),
        normalize_cover_path(path)
    )
}

fn merge_unique<T: PartialEq + Clone>(target: &mut Vec<T>, extra: &[T]) {
    for value in extra {
        if !target.contains(value) {
            target.push(value.clone());
        }
    }
}

/// Seed/refresh the ledger from site-map endpoints. Returns the number of newly added entries.
/// Existing entries only have their metadata refreshed — status, verdict, note and claim are
/// never overwritten.
pub fn sync_endpoints(cov: &mut SessionCoverage, endpoints: &[EndpointRecord]) -> usize {
    let now = crate::session_meta::now_unix_ms();
    let mut added = 0usize;
    for ep in endpoints {
        let site = {
            let resolved = ep.resolved_origin.trim();
            let raw = if resolved.is_empty() {
                ep.site_origin.trim()
            } else {
                resolved
            };
            normalize_site(raw)
        };
        if site.is_empty() || ep.path.trim().is_empty() {
            continue;
        }
        let mut methods: Vec<String> = ep
            .methods
            .iter()
            .map(|m| normalize_method(m))
            .filter(|m| !m.is_empty())
            .collect();
        if methods.is_empty() {
            methods.push(normalize_method(ep.inferred_method.as_deref().unwrap_or("GET")));
        }
        methods.sort();
        methods.dedup();
        let query_keys: Vec<String> = ep.query_keys.iter().cloned().collect();
        for method in methods {
            let key = coverage_key(&site, &method, &ep.path);
            if let Some(existing) = cov.items.iter_mut().find(|it| it.key == key) {
                if !ep.resolved_url.trim().is_empty() {
                    existing.resolved_url = Some(ep.resolved_url.clone());
                }
                existing.site = site.clone();
                existing.from_js = ep.from_js;
                existing.from_traffic = ep.from_traffic;
                if !ep.traffic_ids.is_empty() {
                    let ids: Vec<u64> = ep.traffic_ids.iter().copied().take(20).collect();
                    merge_unique(&mut existing.traffic_ids, &ids);
                }
                if existing.asset != ep.asset {
                    existing.asset = ep.asset;
                    if ep.asset
                        && existing.status == CoverageStatus::Pending
                        && existing.claimed_by.is_none()
                        && existing.note.is_none()
                    {
                        existing.status = CoverageStatus::Skipped;
                        existing.note = Some("static asset".to_string());
                    } else if !ep.asset
                        && existing.status == CoverageStatus::Skipped
                        && existing.note.as_deref() == Some("static asset")
                    {
                        existing.status = CoverageStatus::Pending;
                        existing.note = None;
                    }
                }
                merge_unique(&mut existing.param_hints, &ep.param_hints);
                merge_unique(&mut existing.query_keys, &query_keys);
                continue;
            }
            if cov.items.len() >= MAX_COVERAGE_ITEMS {
                tracing::warn!(
                    max = MAX_COVERAGE_ITEMS,
                    "coverage ledger is full; ignoring additional endpoints"
                );
                break;
            }
            let asset = ep.asset;
            cov.items.push(CoverageItem {
                key,
                site: site.clone(),
                method,
                path: ep.path.clone(),
                resolved_url: (!ep.resolved_url.trim().is_empty())
                    .then(|| ep.resolved_url.clone()),
                status: if asset {
                    CoverageStatus::Skipped
                } else {
                    CoverageStatus::Pending
                },
                verdict: None,
                categories: Vec::new(),
                traffic_ids: ep.traffic_ids.iter().copied().take(20).collect(),
                note: asset.then(|| "static asset".to_string()),
                claimed_by: None,
                claimed_at_ms: None,
                marked_by: None,
                updated_at_ms: now,
                asset,
                from_js: ep.from_js,
                from_traffic: ep.from_traffic,
                param_hints: ep.param_hints.clone(),
                query_keys: query_keys.clone(),
            });
            added += 1;
        }
    }
    if added > 0 {
        cov.updated_at_ms = now;
    }
    added
}

/// Remove untouched `pending` entries (never claimed or marked) that are no longer present in
/// the provided full endpoint snapshot, but only for sites that still appear in that snapshot.
/// This keeps the ledger convergent after JS-bundle/endpoint deletions without wiping entries
/// when the site map is temporarily empty or disabled. Returns how many entries were removed.
pub fn prune_untouched_pending(cov: &mut SessionCoverage, endpoints: &[EndpointRecord]) -> usize {
    let mut current_keys: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut current_sites: std::collections::HashSet<String> = std::collections::HashSet::new();
    for ep in endpoints {
        let site = {
            let resolved = ep.resolved_origin.trim();
            let raw = if resolved.is_empty() {
                ep.site_origin.trim()
            } else {
                resolved
            };
            normalize_site(raw)
        };
        if site.is_empty() || ep.path.trim().is_empty() {
            continue;
        }
        current_sites.insert(site.clone());
        let mut methods: Vec<String> = ep
            .methods
            .iter()
            .map(|m| normalize_method(m))
            .filter(|m| !m.is_empty())
            .collect();
        if methods.is_empty() {
            methods.push(normalize_method(ep.inferred_method.as_deref().unwrap_or("GET")));
        }
        methods.sort();
        methods.dedup();
        for method in methods {
            current_keys.insert(coverage_key(&site, &method, &ep.path));
        }
    }
    if current_sites.is_empty() {
        return 0;
    }
    let before = cov.items.len();
    cov.items.retain(|it| {
        let untouched_pending = it.status == CoverageStatus::Pending
            && it.claimed_by.is_none()
            && it.claimed_at_ms.is_none()
            && it.note.is_none()
            && it.verdict.is_none()
            && it.traffic_ids.is_empty()
            && it.categories.is_empty();
        if untouched_pending && current_sites.contains(&normalize_site(&it.site)) {
            current_keys.contains(&it.key)
        } else {
            true
        }
    });
    let removed = before - cov.items.len();
    if removed > 0 {
        cov.updated_at_ms = crate::session_meta::now_unix_ms();
    }
    removed
}

/// Risk score used to order `next` claims (higher = tested first).
pub fn risk_score(item: &CoverageItem) -> u8 {
    let mut score: i16 = match item.method.as_str() {
        "GET" => 0,
        "POST" => 3,
        "PUT" | "PATCH" | "DELETE" => 4,
        _ => 1,
    };
    let path_lower = item.path.to_ascii_lowercase();
    let mut keyword_score: i16 = 0;
    for word in RISK_KEYWORDS {
        if path_lower.contains(word) {
            keyword_score += 2;
            if keyword_score >= 8 {
                break;
            }
        }
    }
    score += keyword_score;
    if !item.param_hints.is_empty() || !item.query_keys.is_empty() || item.path.contains('{') {
        score += 2;
    }
    if item.from_js && !item.from_traffic {
        score += 3;
    }
    if item.from_traffic {
        score += 1;
    }
    if item.asset {
        score -= 5;
    }
    score.clamp(0, 255) as u8
}

/// Release `in_progress` claims whose lease expired. Returns how many entries were reclaimed.
pub fn reclaim_expired(cov: &mut SessionCoverage, now_ms: u64) -> usize {
    let mut reclaimed = 0usize;
    for item in &mut cov.items {
        if item.status != CoverageStatus::InProgress {
            continue;
        }
        let expired = item
            .claimed_at_ms
            .is_none_or(|claimed| claimed.saturating_add(LEASE_TTL_MS) < now_ms);
        if expired {
            if item.asset {
                item.status = CoverageStatus::Skipped;
                if item.note.is_none() {
                    item.note = Some("static asset".to_string());
                }
            } else {
                item.status = CoverageStatus::Pending;
            }
            item.claimed_by = None;
            item.claimed_at_ms = None;
            item.updated_at_ms = now_ms;
            reclaimed += 1;
        }
    }
    if reclaimed > 0 {
        cov.updated_at_ms = now_ms;
    }
    reclaimed
}

/// Reclaim expired leases, then atomically claim up to `filter.limit` pending entries in risk
/// order (highest risk first, then path/method ascending) for `caller`.
pub fn claim_next(
    cov: &mut SessionCoverage,
    filter: &CoverageFilter,
    caller: &str,
    now_ms: u64,
) -> Vec<CoverageItem> {
    reclaim_expired(cov, now_ms);
    let site_filter = filter
        .site
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(normalize_site);
    let prefix_filter = filter
        .prefix
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let limit = filter.limit.max(1);

    let mut candidates: Vec<(u8, String, String, usize)> = Vec::new();
    for (idx, item) in cov.items.iter().enumerate() {
        let eligible = match item.status {
            // Assets skipped by default are only claimable when explicitly requested.
            CoverageStatus::Pending => filter.include_assets || !item.asset,
            CoverageStatus::Skipped => {
                filter.include_assets
                    && item.asset
                    && item.claimed_by.is_none()
                    && item.note.as_deref() == Some("static asset")
            }
            _ => false,
        };
        if !eligible {
            continue;
        }
        if let Some(site) = &site_filter {
            // Match either the normalized origin/original site string or the host extracted
            // from the filter (so `site="example.com/api"`, `https://example.com/` and
            // `EXAMPLE.COM` all select the site's endpoints).
            let site_l = normalize_site(&item.site);
            let host_l = crate::sitemap::normalize::host_of(&site_l).to_ascii_lowercase();
            let filter_site = normalize_site(site);
            let filter_host = crate::sitemap::normalize::host_of(&filter_site).to_ascii_lowercase();
            let host_match = !filter_host.is_empty() && host_l.contains(&filter_host);
            let site_match = site_l.contains(&filter_site) || host_l.contains(&filter_site);
            if !host_match && !site_match {
                continue;
            }
        }
        if let Some(prefix) = prefix_filter
            && !item.path.starts_with(prefix)
        {
            continue;
        }
        candidates.push((risk_score(item), item.path.clone(), item.method.clone(), idx));
    }
    candidates.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| a.1.cmp(&b.1))
            .then_with(|| a.2.cmp(&b.2))
    });

    let caller = if caller.trim().is_empty() { "agent" } else { caller.trim() };
    let mut claimed = Vec::new();
    for (_, _, _, idx) in candidates.into_iter().take(limit) {
        let item = &mut cov.items[idx];
        item.status = CoverageStatus::InProgress;
        item.claimed_by = Some(caller.to_string());
        item.claimed_at_ms = Some(now_ms);
        item.updated_at_ms = now_ms;
        claimed.push(item.clone());
    }
    if !claimed.is_empty() {
        cov.updated_at_ms = now_ms;
    }
    claimed
}

/// Apply `mark` updates to existing ledger entries.
///
/// Only terminal statuses are accepted (`clean`/`suspected`/`vulnerable`/`skipped`);
/// `clean` and `skipped` require a non-empty note. Unknown `site`/`method`/`path` keys are
/// rejected (they must already be in the ledger, typically seeded from the site map) so a
/// typo cannot silently pollute the coverage denominator.
///
/// Ownership/lease rules:
/// * `in_progress` entries require an unexpired lease; workers may mark entries they claimed,
///   while a claim held by another worker is rejected. On entries claimed by `main`, a worker
///   may only contribute upgrades (`suspected` / `vulnerable`), never `clean` / `skipped`
///   downgrades. The main agent may always override an entry.
/// * `pending` entries (including entries whose lease expired and were reclaimed) can only be
///   marked by the main agent; workers must claim them with `next` first.
/// * Terminal entries can be re-marked by the same caller or by the main agent; a different
///   worker cannot overwrite another worker's result.
/// * Marking `clean` clears stale vulnerability verdict/traffic ids/categories unless the new
///   call explicitly supplies them; marking `skipped` clears them unconditionally.
pub fn mark_items(
    cov: &mut SessionCoverage,
    updates: &[CoverageMarkInput],
    caller: &str,
    now_ms: u64,
) -> Vec<CoverageMarkResult> {
    let caller = caller.trim();
    let caller = if caller.is_empty() { "agent" } else { caller };
    let caller_is_main = caller == "main";
    let mut results = Vec::with_capacity(updates.len());
    let mut changed = false;
    for update in updates {
        let site = normalize_site(update.site.as_str());
        let path = update.path.trim();
        if site.is_empty() || path.is_empty() {
            results.push(CoverageMarkResult {
                key: String::new(),
                ok: false,
                status: update.status.as_str(),
                message: Some("site 和 path 不能为空".to_string()),
            });
            continue;
        }
        let method = normalize_method(&update.method);
        let key = coverage_key(&site, &method, path);
        let note = update
            .note
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        if matches!(update.status, CoverageStatus::Pending | CoverageStatus::InProgress) {
            results.push(CoverageMarkResult {
                key,
                ok: false,
                status: update.status.as_str(),
                message: Some(
                    "mark 仅支持终态 clean/suspected/vulnerable/skipped；待测路径请用 coverage(action=\"next\") 领取"
                        .to_string(),
                ),
            });
            continue;
        }
        if update.status == CoverageStatus::Clean && note.is_none() {
            results.push(CoverageMarkResult {
                key,
                ok: false,
                status: update.status.as_str(),
                message: Some("clean 必须填写 note 说明验证结论".to_string()),
            });
            continue;
        }
        if update.status == CoverageStatus::Skipped && note.is_none() {
            results.push(CoverageMarkResult {
                key,
                ok: false,
                status: update.status.as_str(),
                message: Some("skipped 必须填写 note 说明跳过原因".to_string()),
            });
            continue;
        }
        let Some(idx) = cov.items.iter().position(|it| it.key == key) else {
            results.push(CoverageMarkResult {
                key,
                ok: false,
                status: update.status.as_str(),
                message: Some(
                    "未知路径：台账中没有该 site/method/path 条目；请先 coverage(action=\"next\") 领取，并核对 site/method/path 是否与站点地图一致"
                        .to_string(),
                ),
            });
            continue;
        };
        let item = &mut cov.items[idx];
        let current_status = item.status;
        if current_status == CoverageStatus::InProgress {
            let lease_expired = item
                .claimed_at_ms
                .is_none_or(|claimed| claimed.saturating_add(LEASE_TTL_MS) < now_ms);
            if lease_expired {
                results.push(CoverageMarkResult {
                    key,
                    ok: false,
                    status: update.status.as_str(),
                    message: Some(
                        "领取租约已过期，请重新 coverage(action=\"next\") 领取后再回填".to_string(),
                    ),
                });
                continue;
            }
            match item.claimed_by.as_deref() {
                Some(owner) if owner == caller => {}
                Some("main") if !caller_is_main => {
                    // Workers may only contribute positive upgrades (suspected/vulnerable)
                    // on paths claimed by main; downgrading to clean/skipped here would
                    // erase verdict/categories/traffic_ids for a path main is testing.
                    if !matches!(update.status, CoverageStatus::Suspected | CoverageStatus::Vulnerable) {
                        results.push(CoverageMarkResult {
                            key,
                            ok: false,
                            status: update.status.as_str(),
                            message: Some(
                                "该路径当前由 `main` 领取（租约内），非领取者只能回填升级结论（suspected/vulnerable），不能标记 clean/skipped"
                                    .to_string(),
                            ),
                        });
                        continue;
                    }
                }
                Some(_) if caller_is_main => {}
                Some(owner) => {
                    results.push(CoverageMarkResult {
                        key,
                        ok: false,
                        status: update.status.as_str(),
                        message: Some(format!(
                            "该路径当前由 `{owner}` 领取（租约内），不能由 `{caller}` 回填；请重新领取或等租约到期"
                        )),
                    });
                    continue;
                }
                None if caller_is_main => {}
                None => {
                    results.push(CoverageMarkResult {
                        key,
                        ok: false,
                        status: update.status.as_str(),
                        message: Some(
                            "该路径处于 in_progress 但缺少领取者记录，请重新领取后再回填".to_string(),
                        ),
                    });
                    continue;
                }
            }
        } else if !caller_is_main {
            if current_status == CoverageStatus::Pending {
                results.push(CoverageMarkResult {
                    key,
                    ok: false,
                    status: update.status.as_str(),
                    message: Some(
                        "该路径尚未由你领取或租约已过期；请先 coverage(action=\"next\") 领取后再 mark"
                            .to_string(),
                    ),
                });
                continue;
            }
            match item.marked_by.as_deref() {
                Some(owner) if owner == caller => {}
                Some(owner) => {
                    results.push(CoverageMarkResult {
                        key,
                        ok: false,
                        status: update.status.as_str(),
                        message: Some(format!(
                            "该路径已由 `{owner}` 回填为 {}，不能由 `{caller}` 覆盖；如需更正请由主 Agent 处理",
                            current_status.as_str()
                        )),
                    });
                    continue;
                }
                None => {
                    results.push(CoverageMarkResult {
                        key,
                        ok: false,
                        status: update.status.as_str(),
                        message: Some(
                            "该路径已处于终态且缺少回填者记录，仅主 Agent 可覆写".to_string(),
                        ),
                    });
                    continue;
                }
            }
        }

        let verdict = update
            .verdict
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        item.site = site.clone();
        item.status = update.status;
        match update.status {
            CoverageStatus::Clean => {
                // Downgrading a previously vulnerable/suspected entry must not leave stale
                // vulnerability verdict/categories/traffic ids behind.
                item.verdict = verdict.map(str::to_string);
                item.categories.clear();
                merge_unique(&mut item.categories, &update.categories);
                item.traffic_ids.clear();
                merge_unique(&mut item.traffic_ids, &update.traffic_ids);
            }
            CoverageStatus::Skipped => {
                item.verdict = None;
                item.categories.clear();
                item.traffic_ids.clear();
            }
            _ => {
                if let Some(verdict) = verdict {
                    item.verdict = Some(verdict.to_string());
                }
                merge_unique(&mut item.categories, &update.categories);
                merge_unique(&mut item.traffic_ids, &update.traffic_ids);
            }
        }
        if let Some(note) = note {
            item.note = Some(note);
        }
        item.updated_at_ms = now_ms;
        item.claimed_by = None;
        item.claimed_at_ms = None;
        item.marked_by = Some(caller.to_string());
        changed = true;
        let message = if matches!(
            update.status,
            CoverageStatus::Vulnerable | CoverageStatus::Suspected
        ) {
            Some("记得调用 traffic_annotate 将该漏洞入库".to_string())
        } else {
            None
        };
        results.push(CoverageMarkResult {
            key,
            ok: true,
            status: update.status.as_str(),
            message,
        });
    }
    if changed {
        cov.updated_at_ms = now_ms;
    }
    results
}

/// Release `in_progress` claims back to `pending` (assets return to their default `skipped`
/// state). Returns how many entries were released.
pub fn release_items(cov: &mut SessionCoverage, refs: &[CoverageRef], now_ms: u64) -> usize {
    let mut released = 0usize;
    for r in refs {
        let key = coverage_key(&r.site, &r.method, &r.path);
        if let Some(item) = cov.items.iter_mut().find(|it| it.key == key)
            && item.status == CoverageStatus::InProgress
        {
            if item.asset {
                item.status = CoverageStatus::Skipped;
                if item.note.is_none() {
                    item.note = Some("static asset".to_string());
                }
            } else {
                item.status = CoverageStatus::Pending;
            }
            item.claimed_by = None;
            item.claimed_at_ms = None;
            item.updated_at_ms = now_ms;
            released += 1;
        }
    }
    if released > 0 {
        cov.updated_at_ms = now_ms;
    }
    released
}

/// Clear every ledger entry.
pub fn reset_items(cov: &mut SessionCoverage, now_ms: u64) {
    cov.items.clear();
    cov.updated_at_ms = now_ms;
}

#[derive(Default)]
struct StatusCounts {
    total: usize,
    pending: usize,
    in_progress: usize,
    clean: usize,
    suspected: usize,
    vulnerable: usize,
    skipped: usize,
}

impl StatusCounts {
    fn add(&mut self, item: &CoverageItem) {
        self.total += 1;
        match item.status {
            CoverageStatus::Pending => self.pending += 1,
            CoverageStatus::InProgress => self.in_progress += 1,
            CoverageStatus::Clean => self.clean += 1,
            CoverageStatus::Suspected => self.suspected += 1,
            CoverageStatus::Vulnerable => self.vulnerable += 1,
            CoverageStatus::Skipped => self.skipped += 1,
        }
    }

    fn tested(&self) -> usize {
        self.clean + self.suspected + self.vulnerable
    }

    fn percent(&self) -> f64 {
        coverage_percent(self.tested(), self.total, self.skipped)
    }

    fn to_json(&self, site: Option<&str>) -> Value {
        let mut v = json!({
            "total": self.total,
            "pending": self.pending,
            "in_progress": self.in_progress,
            "clean": self.clean,
            "suspected": self.suspected,
            "vulnerable": self.vulnerable,
            "skipped": self.skipped,
            "tested": self.tested(),
            "coverage_percent": self.percent(),
        });
        if let Some(site) = site
            && let Some(obj) = v.as_object_mut()
        {
            obj.insert("site".to_string(), json!(site));
            obj.insert("percent".to_string(), json!(self.percent()));
        }
        v
    }
}

fn coverage_percent(tested: usize, total: usize, skipped: usize) -> f64 {
    if total == 0 {
        return 0.0;
    }
    let denom = total.saturating_sub(skipped);
    if denom == 0 {
        // Everything was skipped (or the ledger is empty): there is no tested evidence, so
        // report 0% instead of letting `skipped` notes inflate coverage to 100%.
        return 0.0;
    }
    ((tested as f64 * 1000.0) / denom as f64).round() / 10.0
}

/// Aggregate overview (`total`/`pending`/... counts, `assets`, `tested`, `coverage_percent` and
/// per-site breakdown).
pub fn coverage_overview(cov: &SessionCoverage) -> Value {
    let mut overall = StatusCounts::default();
    let mut assets = 0usize;
    let mut per_site: BTreeMap<String, StatusCounts> = BTreeMap::new();
    for item in &cov.items {
        overall.add(item);
        if item.asset {
            assets += 1;
        }
        per_site.entry(normalize_site(&item.site)).or_default().add(item);
    }
    let sites: Vec<Value> = per_site
        .iter()
        .map(|(site, counts)| counts.to_json(Some(site.as_str())))
        .collect();
    let mut v = overall.to_json(None);
    if let Some(obj) = v.as_object_mut() {
        obj.insert("assets".to_string(), json!(assets));
        obj.insert("sites".to_string(), Value::Array(sites));
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "oxsy-coverage-{tag}-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn endpoint(site: &str, path: &str, methods: &[&str], asset: bool) -> EndpointRecord {
        EndpointRecord {
            key: format!("{site}{path}"),
            node_id: format!("ep-{path}"),
            site_origin: site.to_string(),
            browser_instance_key: "inst".to_string(),
            resolved_origin: site.to_string(),
            path: path.to_string(),
            resolved_url: format!("{site}{path}"),
            raw_samples: Vec::new(),
            methods: methods.iter().map(|m| m.to_string()).collect::<BTreeSet<_>>(),
            query_keys: BTreeSet::new(),
            statuses: BTreeSet::new(),
            last_status: None,
            last_seen: 0,
            first_seen: 0,
            from_js: false,
            from_traffic: true,
            confidence: "traffic".to_string(),
            inferred_method: None,
            param_hints: Vec::new(),
            asset,
            js_set: BTreeSet::new(),
            traffic_ids: Vec::new(),
            owners: BTreeSet::new(),
            session_ids: BTreeSet::new(),
            snippets: Vec::new(),
            origin_guessed: false,
            project_ids: BTreeSet::new(),
            sample_scopes: std::collections::BTreeMap::new(),
            param_hint_scopes: std::collections::BTreeMap::new(),
            owner_scopes: std::collections::BTreeMap::new(),
            query_key_scopes: std::collections::BTreeMap::new(),
        }
    }

    #[test]
    fn key_normalization_ignores_site_case_and_trailing_slash() {
        assert_eq!(
            coverage_key("HTTPS://Target.test/", "post", "api/user?id=1"),
            "https://target.test|POST|/api/user"
        );
        assert_eq!(coverage_key("https://a.test", "", "/x"), "https://a.test|GET|/x");
        assert_eq!(normalize_site(" https://A.test/// "), "https://a.test");
    }

    #[test]
    fn sync_adds_pending_endpoints_marks_assets_skipped_and_preserves_status() {
        let mut cov = SessionCoverage::default();
        let endpoints = vec![
            endpoint("https://a.test", "/api/login", &["GET", "POST"], false),
            endpoint("https://a.test", "/static/app.js", &["GET"], true),
            endpoint("https://a.test", "/api/user/{id}", &[], false),
        ];
        let added = sync_endpoints(&mut cov, &endpoints);
        assert_eq!(added, 4, "GET+POST login, asset, inferred GET template");
        let login_get = cov.items.iter().find(|i| i.key == "https://a.test|GET|/api/login").unwrap();
        assert_eq!(login_get.status, CoverageStatus::Pending);
        let asset = cov.items.iter().find(|i| i.path == "/static/app.js").unwrap();
        assert_eq!(asset.status, CoverageStatus::Skipped);
        assert_eq!(asset.note.as_deref(), Some("static asset"));
        let template = cov.items.iter().find(|i| i.path == "/api/user/{id}").unwrap();
        assert_eq!(template.method, "GET");

        // Mark one clean, then resync: status/note/claim must be preserved.
        let results = mark_items(
            &mut cov,
            &[CoverageMarkInput {
                site: "https://a.test".into(),
                method: "POST".into(),
                path: "/api/login".into(),
                status: CoverageStatus::Clean,
                verdict: Some("safe".into()),
                note: Some("tested SQLi/XSS, no issue".into()),
                traffic_ids: vec![7],
                categories: vec!["sqli".into()],
            }],
            "main",
            100,
        );
        assert!(results[0].ok, "{:?}", results[0]);
        let before = cov.items.iter().find(|i| i.key == "https://a.test|POST|/api/login").unwrap().clone();
        assert_eq!(sync_endpoints(&mut cov, &endpoints), 0);
        let after = cov.items.iter().find(|i| i.key == "https://a.test|POST|/api/login").unwrap();
        assert_eq!(after.status, CoverageStatus::Clean);
        assert_eq!(after.note, before.note);
        assert_eq!(after.verdict.as_deref(), Some("safe"));
        assert_eq!(after.traffic_ids, vec![7]);
    }

    #[test]
    fn risk_score_prefers_write_admin_hidden_param_paths() {
        let mut high = CoverageItem::default();
        high.method = "POST".into();
        high.path = "/api/admin/user/update".into();
        high.param_hints = vec!["id".into()];
        high.from_js = true;
        let mut low = CoverageItem::default();
        low.method = "GET".into();
        low.path = "/about".into();
        low.from_traffic = true;
        assert!(risk_score(&high) > risk_score(&low), "{} vs {}", risk_score(&high), risk_score(&low));
        let mut asset = CoverageItem::default();
        asset.asset = true;
        asset.from_traffic = true;
        assert_eq!(risk_score(&asset), 0, "assets are pushed to the bottom");
    }

    #[test]
    fn claim_next_orders_by_risk_and_never_double_claims() {
        let mut cov = SessionCoverage::default();
        sync_endpoints(
            &mut cov,
            &[
                endpoint("https://a.test", "/about", &["GET"], false),
                endpoint("https://a.test", "/api/admin/delete", &["POST"], false),
                endpoint("https://a.test", "/api/user", &["GET"], false),
                endpoint("https://a.test", "/static/x.css", &["GET"], true),
            ],
        );
        let filter = CoverageFilter { limit: 2, ..CoverageFilter::default() };
        let first = claim_next(&mut cov, &filter, "w1", 1_000);
        assert_eq!(first.len(), 2);
        assert_eq!(first[0].path, "/api/admin/delete", "highest risk first");
        assert!(first.iter().all(|i| i.status == CoverageStatus::InProgress && i.claimed_by.as_deref() == Some("w1")));
        let second = claim_next(&mut cov, &filter, "w2", 1_001);
        assert_eq!(second.len(), 1, "only one pending non-asset left");
        assert_eq!(second[0].path, "/api/user", "first batch took /api/admin/delete and /about");
        let third = claim_next(&mut cov, &filter, "w3", 1_002);
        assert!(third.is_empty(), "assets are skipped by default");
        assert_eq!(cov.items.iter().filter(|i| i.status == CoverageStatus::InProgress).count(), 3);

        // include_assets claims the skipped asset entry.
        let with_assets = CoverageFilter { include_assets: true, limit: 5, ..CoverageFilter::default() };
        let assets = claim_next(&mut cov, &with_assets, "w4", 1_003);
        assert_eq!(assets.len(), 1);
        assert_eq!(assets[0].path, "/static/x.css");
    }

    #[test]
    fn claim_next_filters_site_prefix_and_reclaims_expired_leases() {
        let mut cov = SessionCoverage::default();
        sync_endpoints(
            &mut cov,
            &[
                endpoint("https://a.test", "/api/a", &["GET"], false),
                endpoint("https://b.test", "/api/b", &["GET"], false),
            ],
        );
        let claimed = claim_next(
            &mut cov,
            &CoverageFilter { site: Some("B.TEST".into()), prefix: Some("/api".into()), limit: 5, include_assets: false },
            "w1",
            10,
        );
        assert_eq!(claimed.len(), 1);
        assert_eq!(claimed[0].site, "https://b.test");

        // Still within lease: not reclaimed and not handed out again.
        let again = claim_next(&mut cov, &CoverageFilter { limit: 5, ..CoverageFilter::default() }, "w2", 10 + LEASE_TTL_MS - 1);
        assert_eq!(again.len(), 1);
        assert_eq!(again[0].site, "https://a.test");

        // After lease expiry both in_progress entries are reclaimed and re-claimable.
        let reclaimed = reclaim_expired(&mut cov, 10 + 2 * LEASE_TTL_MS + 5);
        assert_eq!(reclaimed, 2);
        let all = claim_next(&mut cov, &CoverageFilter { limit: 5, ..CoverageFilter::default() }, "w3", 10 + 2 * LEASE_TTL_MS + 6);
        assert_eq!(all.len(), 2);
    }

    #[test]
    fn mark_validates_clean_note_rejects_unknown_paths_and_releases_claims() {
        let mut cov = SessionCoverage::default();
        sync_endpoints(&mut cov, &[endpoint("https://a.test", "/api/x", &["GET"], false)]);
        let claimed = claim_next(&mut cov, &CoverageFilter { limit: 5, ..CoverageFilter::default() }, "w1", 100);
        assert_eq!(claimed.len(), 1);

        let results = mark_items(
            &mut cov,
            &[
                CoverageMarkInput {
                    site: "https://a.test".into(),
                    method: "GET".into(),
                    path: "/api/x".into(),
                    status: CoverageStatus::Clean,
                    verdict: None,
                    note: None,
                    traffic_ids: vec![],
                    categories: vec![],
                },
                CoverageMarkInput {
                    site: "https://a.test".into(),
                    method: "post".into(),
                    path: "/outside/found".into(),
                    status: CoverageStatus::Vulnerable,
                    verdict: Some("confirmed".into()),
                    note: Some("sqli in id".into()),
                    traffic_ids: vec![42],
                    categories: vec!["sqli".into()],
                },
                CoverageMarkInput {
                    site: "https://a.test".into(),
                    method: "GET".into(),
                    path: "/api/x".into(),
                    status: CoverageStatus::Clean,
                    verdict: None,
                    note: Some("baseline 200, no injection".into()),
                    traffic_ids: vec![],
                    categories: vec![],
                },
            ],
            "w1",
            200,
        );
        assert!(!results[0].ok, "clean without note must fail");
        assert!(results[0].message.as_deref().unwrap().contains("note"));
        assert!(!results[1].ok, "unknown path must be rejected instead of polluting the ledger");
        assert!(results[1].message.as_deref().unwrap().contains("未知路径"));
        assert!(results[2].ok);
        let x = cov.items.iter().find(|i| i.path == "/api/x").unwrap();
        assert_eq!(x.status, CoverageStatus::Clean);
        assert!(x.claimed_by.is_none() && x.claimed_at_ms.is_none());
        assert_eq!(x.note.as_deref(), Some("baseline 200, no injection"));
        assert_eq!(cov.items.len(), 1, "unknown/outside path must not be added");
        assert!(cov.items.iter().all(|i| i.path != "/outside/found"));

        // Release a claimed entry back to pending.
        let mut cov2 = SessionCoverage::default();
        sync_endpoints(&mut cov2, &[endpoint("https://a.test", "/api/y", &["GET"], false)]);
        claim_next(&mut cov2, &CoverageFilter { limit: 5, ..CoverageFilter::default() }, "w1", 300);
        let released = release_items(
            &mut cov2,
            &[CoverageRef { site: "https://a.test".into(), method: "GET".into(), path: "/api/y".into() }],
            301,
        );
        assert_eq!(released, 1);
        let y = &cov2.items[0];
        assert_eq!(y.status, CoverageStatus::Pending);
        assert!(y.claimed_by.is_none());
    }

    #[test]
    fn overview_reports_counts_and_percentages() {
        let mut cov = SessionCoverage::default();
        sync_endpoints(
            &mut cov,
            &[
                endpoint("https://a.test", "/one", &["GET"], false),
                endpoint("https://a.test", "/two", &["GET"], false),
                endpoint("https://a.test", "/asset.js", &["GET"], true),
                endpoint("https://b.test", "/three", &["GET"], false),
            ],
        );
        mark_items(
            &mut cov,
            &[
                CoverageMarkInput {
                    site: "https://a.test".into(),
                    method: "GET".into(),
                    path: "/one".into(),
                    status: CoverageStatus::Clean,
                    verdict: None,
                    note: Some("ok".into()),
                    traffic_ids: vec![],
                    categories: vec![],
                },
                CoverageMarkInput {
                    site: "https://b.test".into(),
                    method: "GET".into(),
                    path: "/three".into(),
                    status: CoverageStatus::Vulnerable,
                    verdict: Some("confirmed".into()),
                    note: Some("xss".into()),
                    traffic_ids: vec![1],
                    categories: vec!["xss".into()],
                },
            ],
            "main",
            10,
        );
        let ov = coverage_overview(&cov);
        assert_eq!(ov["total"], 4);
        assert_eq!(ov["clean"], 1);
        assert_eq!(ov["vulnerable"], 1);
        assert_eq!(ov["pending"], 1);
        assert_eq!(ov["skipped"], 1);
        assert_eq!(ov["assets"], 1);
        assert_eq!(ov["tested"], 2);
        // tested 2 / (4 - 1 skipped) = 66.7%
        assert_eq!(ov["coverage_percent"], 66.7);
        assert_eq!(ov["sites"].as_array().unwrap().len(), 2);

        reset_items(&mut cov, 11);
        assert!(cov.items.is_empty());
        let empty = coverage_overview(&cov);
        assert_eq!(empty["total"], 0);
        assert_eq!(empty["coverage_percent"], 0.0);
    }

    #[test]
    fn persistence_roundtrip_corrupt_file_and_invalid_session_id() {
        let dir = temp_dir("persist");
        let sid = "sess-cov-1";
        let mut cov = SessionCoverage::default();
        sync_endpoints(&mut cov, &[endpoint("https://a.test", "/api/x", &["GET"], false)]);
        save_coverage(&dir, sid, &cov).unwrap();
        let loaded = load_coverage(&dir, sid).unwrap();
        assert_eq!(loaded, cov);
        assert!(coverage_path(&dir, "../evil").is_none());
        assert!(save_coverage(&dir, "a/b", &cov).is_err());
        assert!(load_coverage(&dir, "a/b").is_none());

        std::fs::write(coverage_path(&dir, sid).unwrap(), b"{not json").unwrap();
        assert!(load_coverage(&dir, sid).is_none());
        delete_coverage(&dir, sid).unwrap();
        assert!(load_coverage(&dir, sid).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn status_parse_and_serde_are_tolerant() {
        assert_eq!(CoverageStatus::parse("in-progress"), Some(CoverageStatus::InProgress));
        assert_eq!(CoverageStatus::parse("IN_PROGRESS"), Some(CoverageStatus::InProgress));
        assert_eq!(CoverageStatus::parse("not_vulnerable"), Some(CoverageStatus::Clean));
        assert_eq!(CoverageStatus::parse("vuln"), Some(CoverageStatus::Vulnerable));
        assert_eq!(CoverageStatus::parse("bogus"), None);
        let json = serde_json::to_string(&CoverageStatus::Skipped).unwrap();
        assert_eq!(json, "\"skipped\"");
        let back: CoverageStatus = serde_json::from_str("\"in-progress\"").unwrap();
        assert_eq!(back, CoverageStatus::InProgress);
    }

    fn mark_input(site: &str, path: &str, status: CoverageStatus, note: Option<&str>) -> CoverageMarkInput {
        CoverageMarkInput {
            site: site.into(),
            method: "GET".into(),
            path: path.into(),
            status,
            verdict: None,
            note: note.map(str::to_string),
            traffic_ids: vec![],
            categories: vec![],
        }
    }

    #[test]
    fn mark_rejects_non_terminal_statuses_requires_skip_note_and_normalizes_site() {
        let mut cov = SessionCoverage::default();
        sync_endpoints(&mut cov, &[endpoint("https://a.test", "/api/x", &["GET"], false)]);
        let results = mark_items(
            &mut cov,
            &[
                mark_input("https://a.test", "/api/x", CoverageStatus::InProgress, None),
                mark_input("https://a.test", "/api/x", CoverageStatus::Pending, None),
                mark_input("https://a.test", "/api/x", CoverageStatus::Skipped, None),
                mark_input("HTTPS://A.TEST/", "/api/x", CoverageStatus::Clean, Some("baseline only, no issue")),
            ],
            "main",
            10,
        );
        assert!(!results[0].ok, "mark must reject in_progress: {:?}", results[0]);
        assert!(results[0].message.as_deref().unwrap().contains("终态"), "{:?}", results[0]);
        assert!(!results[1].ok, "mark must reject pending: {:?}", results[1]);
        assert!(!results[2].ok, "skipped without note must fail: {:?}", results[2]);
        assert!(results[2].message.as_deref().unwrap().contains("skipped"), "{:?}", results[2]);
        assert!(results[3].ok, "{:?}", results[3]);
        assert_eq!(results[3].key, "https://a.test|GET|/api/x");
        let item = cov.items.iter().find(|i| i.path == "/api/x").unwrap();
        assert_eq!(item.site, "https://a.test", "site is normalized on mark");
        assert_eq!(item.status, CoverageStatus::Clean);
        let ov = coverage_overview(&cov);
        assert_eq!(ov["sites"].as_array().unwrap().len(), 1, "one normalized site bucket: {ov}");
    }

    #[test]
    fn asset_claims_release_and_expiry_return_to_default_skipped() {
        let mut cov = SessionCoverage::default();
        sync_endpoints(&mut cov, &[endpoint("https://a.test", "/static/app.js", &["GET"], true)]);
        let with_assets = CoverageFilter { include_assets: true, limit: 5, ..CoverageFilter::default() };
        let claimed = claim_next(&mut cov, &with_assets, "w1", 100);
        assert_eq!(claimed.len(), 1);
        assert_eq!(claimed[0].status, CoverageStatus::InProgress);
        assert_eq!(release_items(&mut cov, &[CoverageRef {
            site: "https://a.test".into(),
            method: "GET".into(),
            path: "/static/app.js".into(),
        }], 101), 1);
        assert_eq!(cov.items[0].status, CoverageStatus::Skipped, "released asset returns to skipped, not pending");
        assert_eq!(cov.items[0].note.as_deref(), Some("static asset"));
        assert!(claim_next(&mut cov, &CoverageFilter { limit: 5, ..CoverageFilter::default() }, "w2", 102).is_empty());

        // Expired asset lease also returns to skipped (default `next` must not hand it out).
        assert_eq!(claim_next(&mut cov, &with_assets, "w3", 200).len(), 1);
        assert_eq!(reclaim_expired(&mut cov, 200 + LEASE_TTL_MS + 1), 1);
        assert_eq!(cov.items[0].status, CoverageStatus::Skipped);
        assert!(claim_next(&mut cov, &CoverageFilter { limit: 5, ..CoverageFilter::default() }, "w4", 200 + LEASE_TTL_MS + 2).is_empty());

        // Once an asset is explicitly processed, include_assets must not claim it again.
        assert_eq!(claim_next(&mut cov, &with_assets, "w5", 300).len(), 1);
        let results = mark_items(
            &mut cov,
            &[mark_input("https://a.test", "/static/app.js", CoverageStatus::Clean, Some("bundle only, no secrets"))],
            "w5",
            301,
        );
        assert!(results[0].ok, "{:?}", results[0]);
        assert!(claim_next(&mut cov, &with_assets, "w6", 302).is_empty(), "processed asset must not be re-claimed");
    }

    #[test]
    fn claim_filters_normalize_site_and_stale_in_progress_is_reclaimed() {
        let mut cov = SessionCoverage::default();
        sync_endpoints(&mut cov, &[endpoint("https://a.test", "/api/a", &["GET"], false)]);
        let claimed = claim_next(
            &mut cov,
            &CoverageFilter { site: Some("HTTPS://A.TEST/".into()), limit: 5, ..CoverageFilter::default() },
            "w1",
            10,
        );
        assert_eq!(claimed.len(), 1, "trailing-slash/case site filter must match");
        // Legacy in_progress row without a lease timestamp is treated as expired.
        cov.items[0].claimed_at_ms = None;
        assert_eq!(reclaim_expired(&mut cov, 11), 1);
        assert_eq!(cov.items[0].status, CoverageStatus::Pending);
    }

    #[test]
    fn prune_removes_untouched_pending_for_missing_endpoints_but_keeps_marked_and_other_sites() {
        let mut cov = SessionCoverage::default();
        sync_endpoints(
            &mut cov,
            &[
                endpoint("https://a.test", "/keep", &["GET"], false),
                endpoint("https://a.test", "/gone", &["GET"], false),
                endpoint("https://b.test", "/other", &["GET"], false),
            ],
        );
        let results = mark_items(
            &mut cov,
            &[
                mark_input("https://a.test", "/keep", CoverageStatus::Clean, Some("tested")),
                mark_input("https://b.test", "/other", CoverageStatus::Clean, Some("tested")),
            ],
            "main",
            10,
        );
        assert!(results.iter().all(|r| r.ok));

        // Site map for a.test now only has /keep (JS bundle changed); b.test is absent from
        // this snapshot, so its ledger entries are left untouched.
        let removed = prune_untouched_pending(
            &mut cov,
            &[endpoint("https://a.test", "/keep", &["GET"], false)],
        );
        assert_eq!(removed, 1);
        assert!(cov.items.iter().all(|i| i.path != "/gone"), "stale untouched pending removed");
        assert!(cov.items.iter().any(|i| i.path == "/keep"));
        assert!(cov.items.iter().any(|i| i.path == "/other"), "sites missing from snapshot are kept");

        // Empty snapshot never prunes.
        assert_eq!(prune_untouched_pending(&mut cov, &[]), 0);
        assert_eq!(cov.items.len(), 2);
    }

    #[test]
    fn mark_checks_caller_lease_claimed_by_and_allows_main_claimed_batches() {
        let mut cov = SessionCoverage::default();
        sync_endpoints(
            &mut cov,
            &[
                endpoint("https://a.test", "/api/x", &["GET"], false),
                endpoint("https://a.test", "/api/y", &["GET"], false),
            ],
        );
        // Unknown site/key is rejected and does not grow the ledger.
        let results = mark_items(
            &mut cov,
            &[mark_input("https://a.test", "/missing", CoverageStatus::Clean, Some("ok"))],
            "main",
            10,
        );
        assert!(!results[0].ok);
        assert!(results[0].message.as_deref().unwrap().contains("未知路径"), "{:?}", results[0]);
        assert_eq!(cov.items.len(), 2);

        // A worker cannot mark a pending (unclaimed) entry.
        let results = mark_items(
            &mut cov,
            &[mark_input("https://a.test", "/api/x", CoverageStatus::Clean, Some("ok"))],
            "w1",
            10,
        );
        assert!(!results[0].ok);
        assert!(results[0].message.as_deref().unwrap().contains("领取"), "{:?}", results[0]);

        let claimed = claim_next(
            &mut cov,
            &CoverageFilter { site: Some("https://a.test/api/x".into()), limit: 1, ..CoverageFilter::default() },
            "w1",
            100,
        );
        assert_eq!(claimed.len(), 1);
        assert_eq!(claimed[0].path, "/api/x");

        // Another worker cannot overwrite an unexpired claim.
        let results = mark_items(
            &mut cov,
            &[mark_input("https://a.test", "/api/x", CoverageStatus::Clean, Some("ok"))],
            "w2",
            150,
        );
        assert!(!results[0].ok);
        assert!(results[0].message.as_deref().unwrap().contains("w1"), "{:?}", results[0]);

        // Expired lease cannot be marked by the stale worker...
        let expired_at = 100 + LEASE_TTL_MS + 1;
        let results = mark_items(
            &mut cov,
            &[mark_input("https://a.test", "/api/x", CoverageStatus::Clean, Some("late"))],
            "w1",
            expired_at,
        );
        assert!(!results[0].ok);
        assert!(results[0].message.as_deref().unwrap().contains("租约"), "{:?}", results[0]);

        // ...reclaim returns it to pending, and a stale worker still cannot mark it.
        assert_eq!(reclaim_expired(&mut cov, expired_at), 1);
        let results = mark_items(
            &mut cov,
            &[mark_input("https://a.test", "/api/x", CoverageStatus::Clean, Some("late"))],
            "w1",
            expired_at + 1,
        );
        assert!(!results[0].ok);
        assert!(results[0].message.as_deref().unwrap().contains("领取"), "{:?}", results[0]);

        // Main agent claims an entry and dispatches a worker: the worker may NOT downgrade
        // it to clean/skipped (BUG-45), but may contribute a positive upgrade.
        let claimed = claim_next(
            &mut cov,
            &CoverageFilter { site: Some("https://a.test/api/x".into()), limit: 1, ..CoverageFilter::default() },
            "main",
            expired_at + 2,
        );
        assert_eq!(claimed.len(), 1);
        let results = mark_items(
            &mut cov,
            &[mark_input("https://a.test", "/api/x", CoverageStatus::Clean, Some("baseline"))],
            "w2",
            expired_at + 3,
        );
        assert!(!results[0].ok, "worker cannot mark main-claimed path clean: {:?}", results[0]);
        let x = cov.items.iter().find(|i| i.path == "/api/x").unwrap();
        assert_eq!(x.status, CoverageStatus::InProgress);
        assert_eq!(x.claimed_by.as_deref(), Some("main"));
        assert!(x.marked_by.is_none());
        let results = mark_items(
            &mut cov,
            &[mark_input("https://a.test", "/api/x", CoverageStatus::Skipped, Some("skip it"))],
            "w2",
            expired_at + 3,
        );
        assert!(!results[0].ok, "worker cannot mark main-claimed path skipped: {:?}", results[0]);

        // Positive upgrade by the worker is accepted.
        let mut upgrade = mark_input("https://a.test", "/api/x", CoverageStatus::Vulnerable, Some("found sqli"));
        upgrade.verdict = Some("confirmed".into());
        upgrade.traffic_ids = vec![42];
        upgrade.categories = vec!["sqli".into()];
        let results = mark_items(&mut cov, &[upgrade], "w2", expired_at + 3);
        assert!(results[0].ok, "{:?}", results[0]);
        let x = cov.items.iter().find(|i| i.path == "/api/x").unwrap();
        assert_eq!(x.status, CoverageStatus::Vulnerable);
        assert_eq!(x.marked_by.as_deref(), Some("w2"));
        assert!(x.claimed_by.is_none());
        assert_eq!(x.traffic_ids, vec![42]);

        // A different worker cannot overwrite the terminal result; the same caller or the
        // main agent can.
        let results = mark_items(
            &mut cov,
            &[mark_input("https://a.test", "/api/x", CoverageStatus::Vulnerable, Some("hijack"))],
            "w3",
            expired_at + 4,
        );
        assert!(!results[0].ok);
        assert!(results[0].message.as_deref().unwrap().contains("已由"), "{:?}", results[0]);
        let results = mark_items(
            &mut cov,
            &[mark_input("https://a.test", "/api/x", CoverageStatus::Clean, Some("w2 recheck"))],
            "w2",
            expired_at + 5,
        );
        assert!(results[0].ok, "{:?}", results[0]);
        let results = mark_items(
            &mut cov,
            &[mark_input("https://a.test", "/api/x", CoverageStatus::Skipped, Some("main override"))],
            "main",
            expired_at + 6,
        );
        assert!(results[0].ok, "{:?}", results[0]);
    }

    #[test]
    fn downgrade_to_clean_or_skipped_clears_stale_verdict_traffic_and_categories() {
        let mut cov = SessionCoverage::default();
        sync_endpoints(&mut cov, &[endpoint("https://a.test", "/api/x", &["GET"], false)]);
        let vuln = CoverageMarkInput {
            site: "https://a.test".into(),
            method: "GET".into(),
            path: "/api/x".into(),
            status: CoverageStatus::Vulnerable,
            verdict: Some("confirmed".into()),
            note: Some("sqli".into()),
            traffic_ids: vec![1, 2],
            categories: vec!["sqli".into()],
        };
        assert!(mark_items(&mut cov, &[vuln.clone()], "main", 10)[0].ok);
        let clean = CoverageMarkInput {
            site: "https://a.test".into(),
            method: "GET".into(),
            path: "/api/x".into(),
            status: CoverageStatus::Clean,
            verdict: None,
            note: Some("baseline safe".into()),
            traffic_ids: vec![],
            categories: vec![],
        };
        assert!(mark_items(&mut cov, &[clean.clone()], "main", 20)[0].ok);
        let x = cov.items.iter().find(|i| i.path == "/api/x").unwrap();
        assert_eq!(x.status, CoverageStatus::Clean);
        assert_eq!(x.verdict, None, "stale confirmed verdict cleared on downgrade");
        assert!(x.traffic_ids.is_empty(), "stale traffic ids cleared on downgrade");
        assert!(x.categories.is_empty(), "stale categories cleared on downgrade");

        // Clean with explicitly supplied values keeps those new values.
        let clean_explicit = CoverageMarkInput {
            verdict: Some("safe".into()),
            traffic_ids: vec![9],
            categories: vec!["xss".into()],
            ..clean
        };
        assert!(mark_items(&mut cov, &[clean_explicit], "main", 25)[0].ok);
        let x = cov.items.iter().find(|i| i.path == "/api/x").unwrap();
        assert_eq!(x.verdict.as_deref(), Some("safe"));
        assert_eq!(x.traffic_ids, vec![9]);
        assert_eq!(x.categories, vec!["xss".to_string()]);

        // Vulnerable -> skipped always clears vulnerability payload.
        assert!(mark_items(&mut cov, &[vuln], "main", 30)[0].ok);
        let skipped = mark_input("https://a.test", "/api/x", CoverageStatus::Skipped, Some("out of scope"));
        assert!(mark_items(&mut cov, &[skipped], "main", 40)[0].ok);
        let x = cov.items.iter().find(|i| i.path == "/api/x").unwrap();
        assert_eq!(x.status, CoverageStatus::Skipped);
        assert_eq!(x.verdict, None);
        assert!(x.traffic_ids.is_empty());
        assert!(x.categories.is_empty());
    }

    #[test]
    fn claim_next_site_filter_matches_extracted_host() {
        let mut cov = SessionCoverage::default();
        sync_endpoints(
            &mut cov,
            &[
                endpoint("https://example.com", "/api/a", &["GET"], false),
                endpoint("https://other.test", "/api/b", &["GET"], false),
            ],
        );
        let claimed = claim_next(
            &mut cov,
            &CoverageFilter { site: Some("example.com/api".into()), limit: 5, ..CoverageFilter::default() },
            "w1",
            10,
        );
        assert_eq!(claimed.len(), 1, "host extracted from a site+path filter must match");
        assert_eq!(claimed[0].site, "https://example.com");
        assert_eq!(claimed[0].path, "/api/a");
    }

    #[test]
    fn overview_all_skipped_is_zero_percent_and_empty_is_zero() {
        let mut cov = SessionCoverage::default();
        sync_endpoints(&mut cov, &[endpoint("https://a.test", "/static/app.js", &["GET"], true)]);
        let ov = coverage_overview(&cov);
        assert_eq!(ov["coverage_percent"], 0.0, "skipped-only ledgers must not report 100%");
        let empty = coverage_overview(&SessionCoverage::default());
        assert_eq!(empty["coverage_percent"], 0.0);
    }
}
