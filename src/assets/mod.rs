//! Asset collection data layer (asset nodes, sources, storage, domain source interface).
//!
//! * [`AssetStore`] — in-memory asset nodes + append-only JSONL under `<oxsy_home>/assets/`
//!   with periodic snapshot compaction (same approach as [`crate::traffic::TrafficStore`]).
//! * [`DomainSource`] / [`register_domain_source`] — unified interface for domain candidate
//!   sources. Built-ins (DNS / certificate transparency / existing data) live in
//!   [`domain`]; mapping-platform adapters (`src/assets/ce_sources`) and company info
//!   (`src/assets/company.rs`) register themselves through [`register_domain_source`].
//! * [`http`] — `/api/assets/*` HTTP + SSE routes.
//! * [`tool`] — `asset_query` / `domain_collect` built-in tools.
//!
//! Every asset carries `project_id` / `session_id` attribution (same ownership rules as traffic
//! records); the store and every HTTP route / tool enforce that scope.

pub mod brute;
mod address_policy;
mod cancel;
pub mod ce_sources;
pub mod company;
pub mod company_tool;
pub mod dictionary;
pub mod dictionary_api;
pub mod domain;
pub mod due_diligence;
pub mod full_collect;
pub mod due_diligence_tool;
pub mod host_collide;
pub mod host_collide_tool;
pub mod http;
pub mod port_scan;
pub mod port_scan_tool;
pub mod project_scope;
pub mod tool;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, HashMap};
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::broadcast;

pub use domain::{
    CertTransparencySource, DnsDomainSource, DomainCandidate, DomainCollectOptions,
    DomainCollectProgressFn, DomainReport, DomainReportEntry, DomainSourceContext, DomainStatus,
    ExistingDataDomainSource, HttpProber, RateLimiter, WhoisInfo, collect_domain_report,
    collect_domain_report_with_progress, default_domain_sources, probe_domain_status,
    registered_domain_sources, scoped_http_get, select_domain_sources, ScopedHttpResponse,
    redact_url_query,
};
pub use brute::{
    BruteDiscovered, BruteGeneration, BruteProgress, BruteProgressFn, DEFAULT_BRUTE_TIMEOUT_MS,
    DEFAULT_MAX_CANDIDATES, DOMAIN_BRUTE_TOOL_NAME, DomainBruteOptions, DomainBruteResult,
    DomainBruteTool, MAX_CANDIDATES_HARD, generate_domain_candidates, normalize_brute_sources,
    resolve_brute_rate, run_domain_brute,
};
pub use http::router as assets_router;
pub use port_scan_tool::{PORT_SCAN_TOOL_NAME, PortScanTool};
pub use host_collide_tool::{HOST_COLLIDE_TOOL_NAME, HostCollideTool};
pub use due_diligence::{
    DEFAULT_DUE_DILIGENCE_MAX_QUERIES, DUE_DILIGENCE_DIMENSIONS, DUE_DILIGENCE_TOOL_NAME,
    DueDiligenceError, DueDiligenceOutcome, DueDiligenceReport, MAX_DUE_DILIGENCE_QUERIES,
    RISK_RATING_RULES, RiskBasis, DimensionOutcome, format_date_utc, format_datetime_utc,
    report_from_asset_node, run_due_diligence, save_due_diligence_report,
};
pub use due_diligence_tool::DueDiligenceTool;
pub use tool::{AssetQueryTool, DomainCollectTool, ASSET_QUERY_TOOL_NAME, DOMAIN_COLLECT_TOOL_NAME};

/// Broadcast ring capacity for live asset change events.
pub const ASSET_EVENT_CHANNEL_CAP: usize = 256;
/// Number of appended node snapshots before the JSONL file is rewritten (compacted).
pub const ASSET_PERSIST_REWRITE_AFTER_APPENDS: u32 = 256;
/// JSONL byte threshold that also triggers compaction.
pub const ASSET_PERSIST_REWRITE_BYTES: u64 = 4 * 1024 * 1024;
/// Default maximum number of retained asset nodes.
pub const DEFAULT_MAX_ASSETS: usize = 50_000;
/// Default per-target request rate (requests per second).
pub const DEFAULT_RATE_LIMIT_PER_SEC: f64 = 20.0;
/// Default query budget for a single domain collection run (mapping platforms). A task pauses
/// / stops with a clear message once the budget is exhausted.
pub const DEFAULT_QUERY_BUDGET: usize = 100;
/// Upper bound on retained source records per asset node.
const MAX_SOURCES_PER_ASSET: usize = 64;
const JSONL_META_KEY: &str = "\"__meta__\"";

pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Default asset JSONL path: `<oxsy_home>/assets/assets.jsonl`.
pub fn default_assets_persist_path() -> PathBuf {
    match crate::config::oxsy_home_dir() {
        Some(home) => home.join("assets").join("assets.jsonl"),
        None => std::env::temp_dir().join("oxsy-assets").join("assets.jsonl"),
    }
}

/// Asset node kinds (spec §2.1): domain, subdomain, IP, port/service, certificate, company,
/// person, API endpoint path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssetKind {
    Domain,
    Subdomain,
    Ip,
    PortService,
    Certificate,
    Company,
    Person,
    Endpoint,
    /// Virtual host discovered by HOST collision (candidate Host different from the default site).
    VirtualHost,
    /// Structured one-click due diligence report (value = report id, attributes hold the report
    /// JSON and Markdown).
    DueDiligenceReport,
}

impl AssetKind {
    pub const ALL: [AssetKind; 10] = [
        AssetKind::Domain,
        AssetKind::Subdomain,
        AssetKind::Ip,
        AssetKind::PortService,
        AssetKind::Certificate,
        AssetKind::Company,
        AssetKind::Person,
        AssetKind::Endpoint,
        AssetKind::VirtualHost,
        AssetKind::DueDiligenceReport,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            AssetKind::Domain => "domain",
            AssetKind::Subdomain => "subdomain",
            AssetKind::Ip => "ip",
            AssetKind::PortService => "port_service",
            AssetKind::Certificate => "certificate",
            AssetKind::Company => "company",
            AssetKind::Person => "person",
            AssetKind::Endpoint => "endpoint",
            AssetKind::VirtualHost => "virtual_host",
            AssetKind::DueDiligenceReport => "due_diligence_report",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "domain" => Some(AssetKind::Domain),
            "subdomain" => Some(AssetKind::Subdomain),
            "ip" | "ip_address" => Some(AssetKind::Ip),
            "port_service" | "port" | "service" => Some(AssetKind::PortService),
            "certificate" | "cert" => Some(AssetKind::Certificate),
            "company" => Some(AssetKind::Company),
            "person" => Some(AssetKind::Person),
            "endpoint" | "api" | "path" => Some(AssetKind::Endpoint),
            "virtual_host" | "vhost" | "host_collision" | "host_collide" => {
                Some(AssetKind::VirtualHost)
            }
            "due_diligence_report" | "due_diligence" | "dd_report" => {
                Some(AssetKind::DueDiligenceReport)
            }
            _ => None,
        }
    }
}

impl std::fmt::Display for AssetKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Where an asset fact came from (spec §2.1 source channels).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssetSource {
    Dns,
    CertificateTransparency,
    MappingPlatform,
    CompanyInfo,
    JsAnalysis,
    PortScan,
    HostCollision,
    Whois,
    ExistingData,
    Manual,
    /// Domain brute-force candidate discovered and validated by `domain_brute`.
    DomainBrute,
    /// One-click due diligence report generated by `due_diligence`.
    DueDiligence,
    /// Entry written from the project's authorized scope (domains / single IPs / CIDRs).
    ProjectScope,
}

impl AssetSource {
    pub fn as_str(self) -> &'static str {
        match self {
            AssetSource::Dns => "dns",
            AssetSource::CertificateTransparency => "certificate_transparency",
            AssetSource::MappingPlatform => "mapping_platform",
            AssetSource::CompanyInfo => "company_info",
            AssetSource::JsAnalysis => "js_analysis",
            AssetSource::PortScan => "port_scan",
            AssetSource::HostCollision => "host_collision",
            AssetSource::Whois => "whois",
            AssetSource::ExistingData => "existing_data",
            AssetSource::Manual => "manual",
            AssetSource::DomainBrute => "domain_brute",
            AssetSource::DueDiligence => "due_diligence",
            AssetSource::ProjectScope => "project_scope",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "dns" => Some(AssetSource::Dns),
            "certificate_transparency" | "ct" | "crt" => Some(AssetSource::CertificateTransparency),
            "mapping_platform" | "mapping" | "fofa" | "quake" | "hunter" | "shodan" => {
                Some(AssetSource::MappingPlatform)
            }
            "company_info" | "company" | "fn" => Some(AssetSource::CompanyInfo),
            "js_analysis" | "js" => Some(AssetSource::JsAnalysis),
            "port_scan" | "naabu" => Some(AssetSource::PortScan),
            "host_collision" => Some(AssetSource::HostCollision),
            "whois" => Some(AssetSource::Whois),
            "existing_data" | "existing" => Some(AssetSource::ExistingData),
            "manual" => Some(AssetSource::Manual),
            "domain_brute" | "brute" => Some(AssetSource::DomainBrute),
            "due_diligence" | "due_diligence_report" => Some(AssetSource::DueDiligence),
            "project_scope" | "project" | "scope" | "项目范围" => Some(AssetSource::ProjectScope),
            _ => None,
        }
    }
}

impl std::fmt::Display for AssetSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One provenance record attached to an asset node: channel, optional detail (e.g. `fofa` /
/// `fn` / script URL), query time and a short summary of the raw data.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetSourceRecord {
    pub source: AssetSource,
    #[serde(default)]
    pub detail: Option<String>,
    #[serde(default)]
    pub queried_at: u64,
    #[serde(default)]
    pub summary: String,
}

impl AssetSourceRecord {
    pub fn new(source: AssetSource, detail: Option<impl Into<String>>, summary: impl Into<String>) -> Self {
        Self {
            source,
            detail: detail.map(Into::into).map(|s: String| s.trim().to_string()).filter(|s| !s.is_empty()),
            queried_at: now_unix_ms(),
            summary: summary.into(),
        }
    }
}

/// One asset node (spec §2.1): identifier value, kind, attributes, first/last seen timestamps,
/// project/session ownership and provenance.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AssetNode {
    pub id: u64,
    pub kind: AssetKind,
    pub value: String,
    #[serde(default)]
    pub label: Option<String>,
    #[serde(default)]
    pub attributes: Map<String, Value>,
    #[serde(default)]
    pub project_id: Option<String>,
    #[serde(default)]
    pub session_id: Option<String>,
    pub first_seen: u64,
    pub last_seen: u64,
    #[serde(default)]
    pub sources: Vec<AssetSourceRecord>,
}

/// Input for creating/updating an asset node via [`AssetStore::upsert`].
#[derive(Debug, Clone)]
pub struct AssetDraft {
    pub kind: AssetKind,
    pub value: String,
    pub label: Option<String>,
    pub attributes: Map<String, Value>,
    pub project_id: Option<String>,
    pub session_id: Option<String>,
    pub source: AssetSourceRecord,
    /// Timestamp of the observation (defaults to now).
    pub seen_at: Option<u64>,
}

impl AssetDraft {
    pub fn new(kind: AssetKind, value: impl Into<String>, source: AssetSourceRecord) -> Self {
        Self {
            kind,
            value: value.into(),
            label: None,
            attributes: Map::new(),
            project_id: None,
            session_id: None,
            source,
            seen_at: None,
        }
    }

    pub fn with_owner(mut self, project_id: Option<String>, session_id: Option<String>) -> Self {
        self.project_id = project_id;
        self.session_id = session_id;
        self
    }

    pub fn with_label(mut self, label: impl Into<String>) -> Self {
        let label = label.into();
        let trimmed = label.trim();
        self.label = (!trimmed.is_empty()).then(|| trimmed.to_string());
        self
    }

    pub fn with_attribute(mut self, key: impl Into<String>, value: Value) -> Self {
        self.attributes.insert(key.into(), value);
        self
    }

    pub fn with_attributes(mut self, attributes: Map<String, Value>) -> Self {
        self.attributes = attributes;
        self
    }

    pub fn with_seen_at(mut self, seen_at: u64) -> Self {
        self.seen_at = Some(seen_at);
        self
    }
}

/// Asset store configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AssetStoreConfig {
    pub max_entries: usize,
}

impl Default for AssetStoreConfig {
    fn default() -> Self {
        Self { max_entries: DEFAULT_MAX_ASSETS }
    }
}

/// Asset list/query filter. Ownership semantics match [`crate::traffic::TrafficFilter`]:
/// `unassigned=true` selects nodes with `project_id = null` and takes precedence over
/// `project_id`; `session_id` is always an exact match.
#[derive(Debug, Clone, Default)]
pub struct AssetFilter {
    pub kind: Option<AssetKind>,
    pub q: Option<String>,
    pub project_id: Option<String>,
    pub session_id: Option<String>,
    pub unassigned: bool,
    pub offset: usize,
    pub limit: usize,
}

/// Ownership scope for summary / SSE filtering.
#[derive(Debug, Clone, Default)]
pub struct AssetScope {
    pub project_id: Option<String>,
    pub session_id: Option<String>,
    pub unassigned: bool,
}

/// Counts per kind (always contains every known kind key).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetSummary {
    pub total: usize,
    pub by_kind: BTreeMap<String, usize>,
}

/// Live asset change event carried by `/api/assets/stream` and [`AssetStore::subscribe`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AssetStreamEvent {
    #[serde(rename = "type")]
    pub event_type: String,
    pub action: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub asset: Option<AssetNode>,
}

/// Whether `node` belongs to the requested ownership scope.
pub fn asset_matches_scope(
    node: &AssetNode,
    project_id: Option<&str>,
    session_id: Option<&str>,
    unassigned: bool,
) -> bool {
    if let Some(sid) = session_id {
        if node.session_id.as_deref() != Some(sid) {
            return false;
        }
    }
    if unassigned {
        if node.project_id.is_some() {
            return false;
        }
    } else if let Some(pid) = project_id {
        if node.project_id.as_deref() != Some(pid) {
            return false;
        }
    }
    true
}

/// Normalize an asset identifier value for stable deduplication.
pub fn normalize_asset_value(kind: AssetKind, raw: &str) -> String {
    let trimmed = raw.trim();
    match kind {
        AssetKind::Domain | AssetKind::Subdomain => trimmed
            .trim_end_matches('.')
            .to_ascii_lowercase(),
        AssetKind::Ip => trimmed
            .parse::<std::net::IpAddr>()
            .map(|ip| ip.to_string())
            .unwrap_or_else(|_| trimmed.to_ascii_lowercase()),
        _ => trimmed.to_string(),
    }
}

fn asset_key(
    kind: AssetKind,
    value: &str,
    project_id: Option<&str>,
    session_id: Option<&str>,
) -> String {
    format!(
        "{}\u{1f}{}\u{1f}{}\u{1f}{}",
        kind.as_str(),
        value,
        project_id.unwrap_or(""),
        session_id.unwrap_or("")
    )
}

struct StoreInner {
    nodes: BTreeMap<u64, AssetNode>,
    by_key: HashMap<String, u64>,
    next_id: u64,
    file: Option<File>,
    appends_since_rewrite: u32,
    persist_bytes: u64,
    appended_bytes: u64,
}

impl Default for StoreInner {
    fn default() -> Self {
        Self {
            nodes: BTreeMap::new(),
            by_key: HashMap::new(),
            next_id: 1,
            file: None,
            appends_since_rewrite: 0,
            persist_bytes: 0,
            appended_bytes: 0,
        }
    }
}

/// In-memory + JSONL asset store. Cheap to share via `Arc`; all operations are synchronous and
/// safe to call from async contexts (short critical sections).
pub struct AssetStore {
    config: AssetStoreConfig,
    persist_path: Option<PathBuf>,
    inner: StdMutex<StoreInner>,
    events: broadcast::Sender<AssetStreamEvent>,
}

impl std::fmt::Debug for AssetStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AssetStore")
            .field("persist_path", &self.persist_path)
            .field("max_entries", &self.config.max_entries)
            .finish()
    }
}

impl AssetStore {
    /// In-memory store (no persistence). Use [`AssetStore::with_persist_path`] to enable JSONL.
    pub fn new(config: AssetStoreConfig) -> Self {
        Self {
            config,
            persist_path: None,
            inner: StdMutex::new(StoreInner::default()),
            events: broadcast::channel(ASSET_EVENT_CHANNEL_CAP).0,
        }
    }

    /// Attach a JSONL persistence path and load any existing nodes from it.
    pub fn with_persist_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.persist_path = Some(path.into());
        self.load_persisted();
        self
    }

    pub fn config(&self) -> AssetStoreConfig {
        self.config
    }

    pub fn persist_path(&self) -> Option<&Path> {
        self.persist_path.as_deref()
    }

    pub fn subscribe(&self) -> broadcast::Receiver<AssetStreamEvent> {
        self.events.subscribe()
    }

    pub fn len(&self) -> usize {
        self.inner.lock().unwrap_or_else(|p| p.into_inner()).nodes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn load_persisted(&mut self) {
        let Some(path) = &self.persist_path else { return };
        let Ok(file) = std::fs::File::open(path) else { return };
        let reader = BufReader::new(file);
        let mut persisted_next_id = 0u64;
        let mut by_id: BTreeMap<u64, AssetNode> = BTreeMap::new();
        for line in reader.lines() {
            let Ok(line) = line else { break };
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if trimmed.contains(JSONL_META_KEY)
                && let Some(next_id) = parse_meta_next_id(trimmed)
            {
                persisted_next_id = persisted_next_id.max(next_id);
                continue;
            }
            if let Ok(node) = serde_json::from_str::<AssetNode>(trimmed) {
                if node.id == 0 {
                    continue;
                }
                by_id.insert(node.id, node);
            }
        }
        let mut all: Vec<AssetNode> = by_id.into_values().collect();
        let max_id = all.iter().map(|n| n.id).max().unwrap_or(0);
        let keep_from = all.len().saturating_sub(self.config.max_entries);
        let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        guard.nodes.clear();
        guard.by_key.clear();
        for node in all.drain(keep_from..) {
            let key = asset_key(node.kind, &node.value, node.project_id.as_deref(), node.session_id.as_deref());
            guard.by_key.insert(key, node.id);
            guard.nodes.insert(node.id, node);
        }
        guard.next_id = max_id.saturating_add(1).max(persisted_next_id).max(1);
        guard.persist_bytes = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    }

    /// Create or update an asset node. Dedupe key is
    /// `(kind, normalized value, project_id, session_id)`; repeated observations merge
    /// attributes, update `last_seen` and append a provenance record. Returns the stored node
    /// (or `None` for an empty/oversized value).
    pub fn upsert(&self, draft: AssetDraft) -> Option<AssetNode> {
        let value = normalize_asset_value(draft.kind, &draft.value);
        if value.is_empty() || value.len() > 2048 {
            return None;
        }
        let seen = draft.seen_at.unwrap_or_else(now_unix_ms);
        let project_id = draft
            .project_id
            .map(|p| p.trim().to_string())
            .filter(|p| !p.is_empty());
        let session_id = draft
            .session_id
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let key = asset_key(draft.kind, &value, project_id.as_deref(), session_id.as_deref());
        let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let (node_id, action) = match guard.by_key.get(&key).copied() {
            Some(id) if guard.nodes.contains_key(&id) => {
                if let Some(node) = guard.nodes.get_mut(&id) {
                    node.last_seen = node.last_seen.max(seen);
                    node.first_seen = node.first_seen.min(seen);
                    if let Some(label) = draft.label.as_deref().map(str::trim).filter(|l| !l.is_empty()) {
                        node.label = Some(label.to_string());
                    }
                    for (k, v) in draft.attributes {
                        node.attributes.insert(k, v);
                    }
                    merge_source_record(&mut node.sources, draft.source);
                }
                (id, "update")
            }
            _ => {
                if guard.by_key.contains_key(&key) {
                    guard.by_key.remove(&key);
                }
                self.evict_locked(&mut guard);
                let id = guard.next_id.max(1);
                guard.next_id = id.saturating_add(1);
                let mut sources = Vec::new();
                merge_source_record(&mut sources, draft.source);
                let node = AssetNode {
                    id,
                    kind: draft.kind,
                    value: value.clone(),
                    label: draft
                        .label
                        .map(|l| l.trim().to_string())
                        .filter(|l| !l.is_empty()),
                    attributes: draft.attributes,
                    project_id,
                    session_id,
                    first_seen: seen,
                    last_seen: seen,
                    sources,
                };
                guard.by_key.insert(key, id);
                guard.nodes.insert(id, node);
                (id, "new")
            }
        };
        let node = guard.nodes.get(&node_id).cloned();
        if let Some(node) = node.as_ref() {
            self.persist_node_locked(&mut guard, node);
        }
        drop(guard);
        if let Some(node) = node {
            let _ = self.events.send(AssetStreamEvent {
                event_type: "asset".to_string(),
                action: action.to_string(),
                asset: Some(node.clone()),
            });
            Some(node)
        } else {
            None
        }
    }

    /// Look up one node by id.
    pub fn get(&self, id: u64) -> Option<AssetNode> {
        self.inner
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .nodes
            .get(&id)
            .cloned()
    }

    /// Query nodes with filters and pagination. Returns `(page, total_matching)`.
    pub fn list(&self, filter: &AssetFilter) -> (Vec<AssetNode>, usize) {
        let guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let q = filter
            .q
            .as_deref()
            .map(str::trim)
            .filter(|q| !q.is_empty())
            .map(str::to_ascii_lowercase);
        let mut matched: Vec<&AssetNode> = guard
            .nodes
            .values()
            .filter(|node| filter.kind.is_none_or(|k| node.kind == k))
            .filter(|node| {
                asset_matches_scope(
                    node,
                    filter.project_id.as_deref(),
                    filter.session_id.as_deref(),
                    filter.unassigned,
                )
            })
            .filter(|node| {
                q.as_deref().is_none_or(|needle| {
                    node.value.to_ascii_lowercase().contains(needle)
                        || node
                            .label
                            .as_deref()
                            .is_some_and(|l| l.to_ascii_lowercase().contains(needle))
                })
            })
            .collect();
        matched.sort_by(|a, b| {
            b.last_seen
                .cmp(&a.last_seen)
                .then_with(|| b.id.cmp(&a.id))
        });
        let total = matched.len();
        let limit = filter.limit.max(1);
        let page: Vec<AssetNode> = matched
            .into_iter()
            .skip(filter.offset)
            .take(limit)
            .cloned()
            .collect();
        (page, total)
    }

    /// Counts per kind for the given ownership scope (all known kinds always present).
    pub fn summary(&self, scope: &AssetScope) -> AssetSummary {
        let guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let mut by_kind: BTreeMap<String, usize> = AssetKind::ALL
            .iter()
            .map(|k| (k.as_str().to_string(), 0))
            .collect();
        let mut total = 0usize;
        for node in guard.nodes.values() {
            if !asset_matches_scope(
                node,
                scope.project_id.as_deref(),
                scope.session_id.as_deref(),
                scope.unassigned,
            ) {
                continue;
            }
            total += 1;
            *by_kind.entry(node.kind.as_str().to_string()).or_insert(0) += 1;
        }
        AssetSummary { total, by_kind }
    }

    /// Delete nodes matching explicit `project_id` / `session_id` ownership (or everything when
    /// both are `None`; callers must require `all=true` for that). Returns the number removed.
    pub fn clear_matching(&self, project_id: Option<&str>, session_id: Option<&str>) -> usize {
        let pid = project_id.map(str::trim).filter(|p| !p.is_empty());
        let sid = session_id.map(str::trim).filter(|s| !s.is_empty());
        let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let to_remove: Vec<u64> = guard
            .nodes
            .values()
            .filter(|node| match (pid, sid) {
                (None, None) => true,
                (Some(p), None) => node.project_id.as_deref() == Some(p),
                (None, Some(s)) => node.session_id.as_deref() == Some(s),
                (Some(p), Some(s)) => {
                    node.project_id.as_deref() == Some(p) && node.session_id.as_deref() == Some(s)
                }
            })
            .map(|node| node.id)
            .collect();
        for id in &to_remove {
            if let Some(node) = guard.nodes.remove(id) {
                let key = asset_key(
                    node.kind,
                    &node.value,
                    node.project_id.as_deref(),
                    node.session_id.as_deref(),
                );
                guard.by_key.remove(&key);
            }
        }
        let removed = to_remove.len();
        if removed > 0 {
            self.rewrite_snapshot_locked(&mut guard);
        }
        if removed > 0 || (pid.is_none() && sid.is_none()) {
            let _ = self.events.send(AssetStreamEvent {
                event_type: "asset".to_string(),
                action: "clear".to_string(),
                asset: None,
            });
        }
        removed
    }

    /// Detach every node of `project_id` (`project_id = None`), keeping the nodes as unattributed
    /// evidence; `session_id` is preserved. Used when deleting a project without physical purge.
    /// Returns the number of nodes detached (nodes that collide after detaching are merged).
    pub fn clear_project(&self, project_id: &str) -> usize {
        self.detach_project_or_session(Some(project_id), None)
    }

    /// Detach every node of `session_id` (`session_id = None`), keeping the nodes (and their
    /// project attribution, if any) as evidence when a session is deleted. Returns the number of
    /// nodes detached.
    pub fn clear_session(&self, session_id: &str) -> usize {
        self.detach_project_or_session(None, Some(session_id))
    }

    fn detach_project_or_session(
        &self,
        project_id: Option<&str>,
        session_id: Option<&str>,
    ) -> usize {
        let pid = project_id.map(str::trim).filter(|p| !p.is_empty());
        let sid = session_id.map(str::trim).filter(|s| !s.is_empty());
        if pid.is_none() && sid.is_none() {
            return 0;
        }
        let changed;
        {
            let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
            let target_ids: Vec<u64> = guard
                .nodes
                .values()
                .filter(|node| match (pid, sid) {
                    (Some(p), _) => node.project_id.as_deref() == Some(p),
                    (_, Some(s)) => node.session_id.as_deref() == Some(s),
                    _ => false,
                })
                .map(|node| node.id)
                .collect();
            if target_ids.is_empty() {
                return 0;
            }
            changed = target_ids.len();
            for node_id in target_ids {
                let Some(mut node) = guard.nodes.remove(&node_id) else { continue };
                let old_key = asset_key(
                    node.kind,
                    &node.value,
                    node.project_id.as_deref(),
                    node.session_id.as_deref(),
                );
                guard.by_key.remove(&old_key);
                if let Some(p) = pid {
                    if node.project_id.as_deref() == Some(p) {
                        node.project_id = None;
                    }
                } else if let Some(s) = sid
                    && node.session_id.as_deref() == Some(s)
                {
                    node.session_id = None;
                }
                let new_key = asset_key(
                    node.kind,
                    &node.value,
                    node.project_id.as_deref(),
                    node.session_id.as_deref(),
                );
                let collision = guard
                    .by_key
                    .get(&new_key)
                    .copied()
                    .filter(|existing_id| *existing_id != node.id);
                if let Some(existing_id) = collision
                    && let Some(existing) = guard.nodes.get_mut(&existing_id)
                {
                    if existing.label.is_none() {
                        existing.label = node.label;
                    }
                    for (k, v) in node.attributes {
                        existing.attributes.entry(k).or_insert(v);
                    }
                    for record in node.sources {
                        merge_source_record(&mut existing.sources, record);
                    }
                    existing.first_seen = existing.first_seen.min(node.first_seen);
                    existing.last_seen = existing.last_seen.max(node.last_seen);
                } else {
                    guard.by_key.insert(new_key, node.id);
                    guard.nodes.insert(node.id, node);
                }
            }
            self.rewrite_snapshot_locked(&mut guard);
        }
        let _ = self.events.send(AssetStreamEvent {
            event_type: "asset".to_string(),
            action: "clear".to_string(),
            asset: None,
        });
        changed
    }

    /// Physically delete every node matching `project_id` and/or `session_id` (both applied
    /// conjunctively when provided; at least one is required). Rewrites the JSONL snapshot and
    /// emits a `delete` event per removed node. Returns the number removed.
    pub fn remove_matching(&self, project_id: Option<&str>, session_id: Option<&str>) -> usize {
        let pid = project_id.map(str::trim).filter(|p| !p.is_empty());
        let sid = session_id.map(str::trim).filter(|s| !s.is_empty());
        if pid.is_none() && sid.is_none() {
            return 0;
        }
        let removed_nodes;
        {
            let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
            let target_ids: Vec<u64> = guard
                .nodes
                .values()
                .filter(|node| {
                    pid.is_none_or(|p| node.project_id.as_deref() == Some(p))
                        && sid.is_none_or(|s| node.session_id.as_deref() == Some(s))
                })
                .map(|node| node.id)
                .collect();
            if target_ids.is_empty() {
                return 0;
            }
            removed_nodes = target_ids
                .iter()
                .filter_map(|id| guard.nodes.remove(id))
                .collect::<Vec<_>>();
            for node in &removed_nodes {
                let key = asset_key(
                    node.kind,
                    &node.value,
                    node.project_id.as_deref(),
                    node.session_id.as_deref(),
                );
                guard.by_key.remove(&key);
            }
            self.rewrite_snapshot_locked(&mut guard);
        }
        let removed = removed_nodes.len();
        for node in removed_nodes {
            let _ = self.events.send(AssetStreamEvent {
                event_type: "asset".to_string(),
                action: "delete".to_string(),
                asset: Some(node),
            });
        }
        removed
    }

    /// Physically delete every node of `project_id` (`purge=true`). Returns the removed count.
    pub fn remove_by_project(&self, project_id: &str) -> usize {
        self.remove_matching(Some(project_id), None)
    }

    /// Physically delete every node attributed to `session_id`. Returns the removed count.
    pub fn remove_by_session(&self, session_id: &str) -> usize {
        self.remove_matching(None, Some(session_id))
    }

    fn evict_locked(&self, guard: &mut StoreInner) {
        let max = self.config.max_entries;
        if max == 0 {
            guard.nodes.clear();
            guard.by_key.clear();
            return;
        }
        while guard.nodes.len() >= max {
            let Some(oldest_id) = guard
                .nodes
                .values()
                .min_by_key(|n| (n.last_seen, n.id))
                .map(|n| n.id)
            else {
                break;
            };
            if let Some(node) = guard.nodes.remove(&oldest_id) {
                let key = asset_key(
                    node.kind,
                    &node.value,
                    node.project_id.as_deref(),
                    node.session_id.as_deref(),
                );
                guard.by_key.remove(&key);
                let _ = self.events.send(AssetStreamEvent {
                    event_type: "asset".to_string(),
                    action: "delete".to_string(),
                    asset: Some(node),
                });
            }
        }
    }

    fn persist_node_locked(&self, guard: &mut StoreInner, node: &AssetNode) {
        let Some(path_buf) = self.persist_path.clone() else { return };
        let Ok(json) = serde_json::to_string(node) else { return };
        if guard.file.is_none() {
            if let Some(parent) = path_buf.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            match OpenOptions::new().create(true).append(true).open(&path_buf) {
                Ok(f) => {
                    guard.persist_bytes = f.metadata().map(|m| m.len()).unwrap_or(0);
                    guard.file = Some(f);
                }
                Err(err) => {
                    tracing::debug!(path = %path_buf.display(), %err, "cannot open assets JSONL for append");
                    return;
                }
            }
        }
        let line_len = json.len() as u64 + 1;
        if let Some(file) = guard.file.as_mut() {
            if let Err(err) = writeln!(file, "{json}") {
                tracing::debug!(%err, "failed to write asset JSONL line");
            } else {
                guard.appends_since_rewrite = guard.appends_since_rewrite.saturating_add(1);
                guard.persist_bytes = guard.persist_bytes.saturating_add(line_len);
                guard.appended_bytes = guard.appended_bytes.saturating_add(line_len);
            }
        }
        if guard.appends_since_rewrite >= ASSET_PERSIST_REWRITE_AFTER_APPENDS
            || guard.persist_bytes >= ASSET_PERSIST_REWRITE_BYTES
        {
            self.rewrite_snapshot_locked(guard);
        }
    }

    fn rewrite_snapshot_locked(&self, guard: &mut StoreInner) {
        let Some(path_buf) = self.persist_path.clone() else { return };
        if let Some(parent) = path_buf.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let mut content = String::new();
        content.push_str(&format!(
            "{}\n",
            serde_json::json!({"__meta__": "assets", "next_id": guard.next_id})
        ));
        for node in guard.nodes.values() {
            if let Ok(json) = serde_json::to_string(node) {
                content.push_str(&json);
                content.push('\n');
            }
        }
        let tmp = path_buf.with_extension(format!("tmp-{}", std::process::id()));
        match std::fs::write(&tmp, content.as_bytes()).and_then(|_| std::fs::rename(&tmp, &path_buf)) {
            Ok(()) => {
                guard.file = None;
                guard.appends_since_rewrite = 0;
                guard.persist_bytes = content.len() as u64;
                guard.appended_bytes = 0;
            }
            Err(err) => {
                tracing::debug!(path = %path_buf.display(), %err, "failed to rewrite assets JSONL");
                let _ = std::fs::remove_file(&tmp);
            }
        }
    }
}

fn parse_meta_next_id(line: &str) -> Option<u64> {
    let value: Value = serde_json::from_str(line).ok()?;
    value.get("next_id").and_then(Value::as_u64)
}

fn merge_source_record(sources: &mut Vec<AssetSourceRecord>, record: AssetSourceRecord) {
    if let Some(existing) = sources.iter_mut().find(|s| {
        s.source == record.source && s.detail == record.detail && s.summary == record.summary
    }) {
        existing.queried_at = existing.queried_at.max(record.queried_at);
        return;
    }
    if sources.len() >= MAX_SOURCES_PER_ASSET {
        sources.remove(0);
    }
    sources.push(record);
}

// ---------------------------------------------------------------------------
// Domain source interface & registration (spec §3.1; shared with ce_sources/company modules)
// ---------------------------------------------------------------------------

/// Unified interface implemented by every domain candidate source (built-in DNS / certificate
/// transparency / existing data, plus mapping-platform adapters under `src/assets/ce_sources`
/// and company info in `src/assets/company.rs`).
#[async_trait]
pub trait DomainSource: Send + Sync {
    /// Stable id used in tool `sources` filters and report metadata (e.g. `dns`, `ct`,
    /// `existing`, `fofa`, `company`). Must be unique.
    fn id(&self) -> &str;

    /// Human-readable label for reports / UI.
    fn label(&self) -> &str {
        self.id()
    }

    /// Whether the source is usable right now (e.g. missing mapping-platform key or
    /// `FN_API_KEY` returns `false`; unconfigured sources are skipped without a request).
    fn configured(&self) -> bool {
        true
    }

    /// Collect domain candidates for `ctx.target_domain`. Errors are recorded in the report and
    /// do not abort other sources. Implementations must respect `ctx` rate limiting, query
    /// budget (`ctx.try_consume_query()`) and the policy/scope HTTP helpers.
    async fn collect(&self, ctx: &DomainSourceContext) -> Result<Vec<DomainCandidate>, String>;
}

static EXTRA_DOMAIN_SOURCES: OnceLock<StdMutex<Vec<Arc<dyn DomainSource>>>> = OnceLock::new();

fn extra_domain_sources() -> &'static StdMutex<Vec<Arc<dyn DomainSource>>> {
    EXTRA_DOMAIN_SOURCES.get_or_init(|| StdMutex::new(Vec::new()))
}

/// Register an external domain source (mapping platform adapter / company info module).
/// Idempotency: registering the same `id` twice returns an error. Safe to call from tests
/// (use [`unregister_domain_source`] to clean up).
pub fn register_domain_source(source: Arc<dyn DomainSource>) -> Result<(), String> {
    let id = source.id().trim();
    if id.is_empty() {
        return Err("domain source id must not be empty".to_string());
    }
    let mut guard = extra_domain_sources().lock().unwrap_or_else(|p| p.into_inner());
    if let Some(existing) = guard.iter().find(|s| s.id() == id) {
        return Err(format!(
            "domain source `{id}` is already registered (existing label: {})",
            existing.label()
        ));
    }
    guard.push(source);
    Ok(())
}

/// Remove a previously registered external domain source by id (primarily for tests).
pub fn unregister_domain_source(id: &str) -> bool {
    let mut guard = extra_domain_sources().lock().unwrap_or_else(|p| p.into_inner());
    let before = guard.len();
    guard.retain(|s| s.id() != id);
    guard.len() != before
}

/// Query budget helper used by sources with per-run quotas (mapping platforms): returns `true`
/// while the run still has budget, consuming one query; `false` once exhausted.
pub fn try_consume_query_budget(budget: &AtomicUsize) -> bool {
    let mut remaining = budget.load(Ordering::SeqCst);
    loop {
        if remaining == 0 {
            return false;
        }
        match budget.compare_exchange_weak(
            remaining,
            remaining - 1,
            Ordering::SeqCst,
            Ordering::SeqCst,
        ) {
            Ok(_) => return true,
            Err(actual) => remaining = actual,
        }
    }
}

/// Registry auto-registration hook for modules that live in separate files. The external
/// modules (`ce_sources`, `company`) are referenced here once present; built-ins are always
/// returned first.
fn register_external_domain_sources_once() {
    static ONCE: OnceLock<()> = OnceLock::new();
    ONCE.get_or_init(|| {
        // Mapping-platform adapters read their (optional) keys from user settings/env; without
        // keys they stay registered but unconfigured and emit no requests.
        let _ = crate::assets::ce_sources::register_ce_domain_sources_from_env();
    });
}

/// All available domain sources: built-ins followed by registered external sources.
pub fn all_domain_sources() -> Vec<Arc<dyn DomainSource>> {
    register_external_domain_sources_once();
    let mut out = default_domain_sources();
    let extra = extra_domain_sources().lock().unwrap_or_else(|p| p.into_inner()).clone();
    for source in extra {
        if !out.iter().any(|s| s.id() == source.id()) {
            out.push(source);
        }
    }
    out
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::{DomainSource, register_domain_source, unregister_domain_source};
    use std::sync::Arc;

    static DOMAIN_SOURCE_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    /// Serializes tests that temporarily register global domain sources. Callers must create
    /// this guard BEFORE other test locks (`ENV_LOCK`, `IsolatedOxsyHome`, `GlobalLogGuard`) so
    /// lock acquisition order is consistent and source-free `sources: []` runs inside these
    /// tests never observe another test's temporary source. Drop unregisters every source
    /// registered through it before releasing the lock (including on panic).
    pub(crate) struct DomainSourceTestGuard {
        ids: Vec<String>,
        _lock: tokio::sync::MutexGuard<'static, ()>,
    }

    impl DomainSourceTestGuard {
        pub(crate) async fn new() -> Self {
            let lock = DOMAIN_SOURCE_TEST_LOCK.lock().await;
            Self { ids: Vec::new(), _lock: lock }
        }

        pub(crate) fn register(&mut self, source: Arc<dyn DomainSource>) -> String {
            let id = source.id().to_string();
            register_domain_source(source).expect("register test domain source");
            self.ids.push(id.clone());
            id
        }

        pub(crate) fn unregister(&mut self, id: &str) {
            unregister_domain_source(id);
            self.ids.retain(|item| item != id);
        }
    }

    impl Drop for DomainSourceTestGuard {
        fn drop(&mut self) {
            for id in self.ids.drain(..) {
                unregister_domain_source(&id);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn draft(kind: AssetKind, value: &str, project: Option<&str>, session: Option<&str>) -> AssetDraft {
        AssetDraft::new(
            kind,
            value,
            AssetSourceRecord {
                source: AssetSource::Dns,
                detail: Some("a".to_string()),
                queried_at: 1000,
                summary: "test".to_string(),
            },
        )
        .with_owner(project.map(str::to_string), session.map(str::to_string))
    }

    #[test]
    fn upsert_dedups_by_kind_value_and_owner_and_merges_sources() {
        let store = AssetStore::new(AssetStoreConfig::default());
        let mut rx = store.subscribe();
        let a = store
            .upsert(
                draft(AssetKind::Subdomain, "API.Example.COM.", Some("p1"), Some("s1"))
                    .with_attribute("status", json!("accessible"))
                    .with_seen_at(1000),
            )
            .unwrap();
        assert_eq!(a.value, "api.example.com");
        assert_eq!(a.id, 1);
        assert_eq!(rx.try_recv().unwrap().action, "new");

        // Same kind/value/owner merges into the same node; a different owner is a distinct node.
        let b = store
            .upsert(
                AssetDraft::new(
                    AssetKind::Subdomain,
                    "api.example.com",
                    AssetSourceRecord::new(AssetSource::CertificateTransparency, None::<String>, "ct"),
                )
                .with_owner(Some("p1".into()), Some("s1".into()))
                .with_attribute("extra", json!(1))
                .with_seen_at(2000),
            )
            .unwrap();
        assert_eq!(b.id, a.id);
        assert_eq!(b.first_seen, 1000);
        assert_eq!(b.last_seen, 2000);
        assert_eq!(b.sources.len(), 2);
        assert_eq!(b.attributes.get("status").and_then(Value::as_str), Some("accessible"));
        assert_eq!(b.attributes.get("extra").and_then(Value::as_u64), Some(1));
        assert_eq!(rx.try_recv().unwrap().action, "update");

        let other = store
            .upsert(draft(AssetKind::Subdomain, "api.example.com", Some("p2"), Some("s2")))
            .unwrap();
        assert_ne!(other.id, a.id);
        assert_eq!(store.len(), 2);
    }

    #[test]
    fn list_filters_scope_kind_query_and_paginates() {
        let store = AssetStore::new(AssetStoreConfig::default());
        store.upsert(draft(AssetKind::Domain, "a.example.com", Some("p1"), Some("s1")).with_seen_at(1000));
        store.upsert(draft(AssetKind::Subdomain, "b.example.com", Some("p1"), Some("s1")).with_seen_at(2000));
        store.upsert(draft(AssetKind::Domain, "c.example.com", Some("p2"), Some("s2")).with_seen_at(3000));
        store.upsert(draft(AssetKind::Ip, "10.0.0.1", None, Some("s1")).with_seen_at(4000));

        let (page, total) = store.list(&AssetFilter {
            project_id: Some("p1".into()),
            limit: 10,
            ..Default::default()
        });
        assert_eq!(total, 2);
        assert_eq!(page.iter().map(|n| n.value.as_str()).collect::<Vec<_>>(), vec!["b.example.com", "a.example.com"]);

        let (page, total) = store.list(&AssetFilter {
            project_id: Some("p1".into()),
            kind: Some(AssetKind::Domain),
            limit: 10,
            ..Default::default()
        });
        assert_eq!(total, 1);
        assert_eq!(page[0].value, "a.example.com");

        let (page, total) = store.list(&AssetFilter {
            unassigned: true,
            project_id: Some("p2".into()),
            limit: 10,
            ..Default::default()
        });
        assert_eq!(total, 1, "unassigned takes precedence over project_id");
        assert_eq!(page[0].value, "10.0.0.1");

        let (page, total) = store.list(&AssetFilter { q: Some("EXAMPLE".into()), limit: 1, offset: 1, ..Default::default() });
        assert_eq!(total, 3);
        assert_eq!(page.len(), 1);

        let (page, total) = store.list(&AssetFilter {
            session_id: Some("s2".into()),
            limit: 10,
            ..Default::default()
        });
        assert_eq!(total, 1);
        assert_eq!(page[0].value, "c.example.com");
    }

    #[test]
    fn summary_and_clear_matching_respect_scope() {
        let store = AssetStore::new(AssetStoreConfig::default());
        store.upsert(draft(AssetKind::Domain, "a.test", Some("p1"), Some("s1")));
        store.upsert(draft(AssetKind::Subdomain, "b.test", Some("p1"), Some("s1")));
        store.upsert(draft(AssetKind::Domain, "c.test", Some("p2"), Some("s2")));
        store.upsert(draft(AssetKind::Ip, "1.1.1.1", None, Some("s1")));

        let summary = store.summary(&AssetScope { project_id: Some("p1".into()), ..Default::default() });
        assert_eq!(summary.total, 2);
        assert_eq!(summary.by_kind.get("domain"), Some(&1));
        assert_eq!(summary.by_kind.get("subdomain"), Some(&1));
        assert_eq!(summary.by_kind.get("ip"), Some(&0));
        assert_eq!(summary.by_kind.len(), AssetKind::ALL.len());

        assert_eq!(store.clear_matching(Some("p1"), None), 2);
        assert_eq!(store.len(), 2);
        assert_eq!(store.clear_matching(Some("p2"), None), 1);
        assert_eq!(store.len(), 1);
        assert_eq!(store.clear_matching(None, Some("s1")), 1);
        assert_eq!(store.len(), 0);
    }

    #[test]
    fn cleanup_methods_detach_or_remove_project_and_session_assets() {
        let store = AssetStore::new(AssetStoreConfig::default());
        let p1_a = store.upsert(draft(AssetKind::Domain, "a.test", Some("p1"), Some("s1"))).unwrap().id;
        let p1_b = store.upsert(draft(AssetKind::Subdomain, "b.test", Some("p1"), Some("s2"))).unwrap().id;
        let p2 = store.upsert(draft(AssetKind::Domain, "c.test", Some("p2"), Some("s2"))).unwrap().id;
        let mut rx = store.subscribe();

        // Detach session only: project attribution stays, session attribution clears.
        assert_eq!(store.clear_session("s1"), 1);
        let node = store.get(p1_a).unwrap();
        assert_eq!(node.session_id, None);
        assert_eq!(node.project_id.as_deref(), Some("p1"));
        assert_eq!(store.get(p1_b).unwrap().session_id.as_deref(), Some("s2"));
        assert_eq!(rx.try_recv().unwrap().action, "clear");

        // Detach project: project_id becomes None (unattributed), nodes survive.
        assert_eq!(store.clear_project("p1"), 2);
        assert_eq!(store.get(p1_a).unwrap().project_id, None);
        assert_eq!(store.get(p1_b).unwrap().project_id, None);
        assert_eq!(store.get(p1_b).unwrap().session_id.as_deref(), Some("s2"));
        assert_eq!(store.get(p2).unwrap().project_id.as_deref(), Some("p2"));
        assert_eq!(store.len(), 3);

        // Physical removal by project deletes only that project's nodes.
        assert_eq!(store.remove_by_project("p2"), 1);
        assert!(store.get(p2).is_none());
        assert_eq!(store.len(), 2);

        // Clearing a session after a project detach clears its remaining session attribution.
        assert_eq!(store.clear_session("s2"), 1);
        let (unassigned, total) = store.list(&AssetFilter { unassigned: true, limit: 10, ..Default::default() });
        assert_eq!(total, 2);
        assert!(unassigned.iter().all(|n| n.project_id.is_none() && n.session_id.is_none()));
        assert_eq!(store.remove_by_session("s2"), 0, "already detached");
        assert_eq!(store.remove_matching(None, None), 0, "a scope is mandatory");
    }

    #[test]
    fn jsonl_persist_roundtrip_compaction_and_clear() {
        let dir = std::env::temp_dir().join(format!("oxsy-assets-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("assets").join("assets.jsonl");
        {
            let store = AssetStore::new(AssetStoreConfig::default()).with_persist_path(&path);
            store.upsert(draft(AssetKind::Domain, "persist.test", Some("p1"), Some("s1")));
            store.upsert(draft(AssetKind::Ip, "1.2.3.4", Some("p1"), Some("s1")));
            store.upsert(draft(AssetKind::Domain, "other.test", Some("p2"), Some("s2")));
            assert_eq!(store.len(), 3);
        }
        {
            let reopened = AssetStore::new(AssetStoreConfig::default()).with_persist_path(&path);
            assert_eq!(reopened.len(), 3);
            let node = reopened
                .list(&AssetFilter { q: Some("persist.test".into()), limit: 10, ..Default::default() })
                .0;
            assert_eq!(node.len(), 1);
            assert_eq!(node[0].project_id.as_deref(), Some("p1"));
            // Clearing a scope rewrites the JSONL so removed nodes stay gone after reload.
            assert_eq!(reopened.clear_matching(Some("p1"), None), 2);
            assert_eq!(reopened.clear_matching(None, None), 1);
            assert_eq!(reopened.len(), 0);
            let new_node = reopened.upsert(draft(AssetKind::Domain, "new.test", None, None)).unwrap();
            assert!(new_node.id >= 4, "next_id stays monotonic across clear/reload: {}", new_node.id);
        }
        let after = AssetStore::new(AssetStoreConfig::default()).with_persist_path(&path);
        assert_eq!(after.len(), 1);
        assert_eq!(after.list(&AssetFilter::default()).0[0].value, "new.test");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
