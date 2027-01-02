//! In-memory site/JS/endpoint graph with traffic subscription, dedup, quotas and snapshots.

use crate::browser::BrowserPool;
use crate::jsintel::eval::category_tag;
use crate::jsintel::IntelEndpoint;
use crate::sitemap::extract::{extract, is_third_party_script, redact_text};
use crate::sitemap::normalize::{host_of, normalize_path, origin_of, path_from_full_url, query_keys_of};
use crate::sitemap::persist::{self, PersistSite};
use crate::sitemap::SitemapConfig;
use crate::traffic::{BodyEncoding, TrafficState, TrafficStore, now_unix_ms};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::time::Duration;
use tokio::sync::broadcast;

const MAX_PROCESSED_TRAFFIC_IDS: usize = 200_000;
const MAX_LAST_DOC_TABS: usize = 2_000;
const GLOBAL_MAX_ENDPOINTS: usize = 500_000;
const MAX_TRAFFIC_IDS_PER_EP: usize = 50;
const MAX_RAW_SAMPLES: usize = 5;
const MAX_PARAM_HINTS: usize = 10;
const MAX_OWNERS: usize = 20;
const MAX_SNIPPETS: usize = 6;

/// Read-side project/session scope for sitemap JS metadata (endpoint samples, snippets,
/// param hints, owners, scripts). Mirrors `detail_json_scoped` / traffic visibility rules.
#[derive(Clone, Copy, Debug, Default)]
struct ScopeFilter<'a> {
    project_id: Option<&'a str>,
    session_id: Option<&'a str>,
}

impl ScopeFilter<'_> {
    fn is_scoped(&self) -> bool {
        self.project_id.is_some() || self.session_id.is_some()
    }
}

/// Project/session attribution for one endpoint metadata item or owner. Stored with
/// `#[serde(default)]` so older snapshots remain loadable.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeAttribution {
    #[serde(default)]
    pub project_ids: BTreeSet<String>,
    #[serde(default)]
    pub session_ids: BTreeSet<String>,
}

impl ScopeAttribution {
    fn is_empty(&self) -> bool {
        self.project_ids.is_empty() && self.session_ids.is_empty()
    }

    fn record(&mut self, project_id: Option<&str>, session_id: Option<&str>) {
        if let Some(pid) = project_id.map(str::trim).filter(|p| !p.is_empty()) {
            self.project_ids.insert(pid.to_string());
        }
        if let Some(sid) = session_id.map(str::trim).filter(|s| !s.is_empty()) {
            self.session_ids.insert(sid.to_string());
        }
    }

    fn merge(&mut self, other: &Self) {
        self.project_ids.extend(other.project_ids.iter().cloned());
        self.session_ids.extend(other.session_ids.iter().cloned());
    }
}

pub fn browser_node_id(instance_key: &str) -> String {
    format!("b_{}", hash16_hex(instance_key))
}

fn hash16_hex(text: &str) -> String {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in text.as_bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{h:016x}")
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(digest.len() * 2);
    for &b in digest.iter() {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn site_map_key(inst_key: &str, origin: &str) -> String {
    format!("{inst_key}\n{origin}")
}

fn site_node_id(inst_key: &str, origin: &str) -> String {
    format!("st_{}", hash16_hex(&site_map_key(inst_key, origin)))
}

fn endpoint_node_id(site_node_id: &str, ep_key: &str) -> String {
    format!("ep_{}", hash16_hex(&format!("{site_node_id}\n{ep_key}")))
}

fn conf_rank(c: &str) -> u8 {
    match c {
        "traffic" => 4,
        "callsite" => 3,
        "string" => 2,
        _ => 1,
    }
}

fn instance_key_of(s: &crate::traffic::TrafficSummary) -> String {
    if let Some(k) = s.instance_key.as_deref().map(str::trim).filter(|k| !k.is_empty()) {
        return k.to_string();
    }
    if let Some(sid) = s.session_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        return sid.to_string();
    }
    "default".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnippetRecord {
    pub script_node_id: String,
    pub script_url: String,
    pub snippet: String,
    pub line: usize,
    pub column: usize,
    pub offset: usize,
    pub inferred_method: Option<String>,
    /// Owning project ids that observed this snippet (session-level attribution lives below).
    #[serde(default)]
    pub project_ids: BTreeSet<String>,
    /// Session ids that observed this snippet.
    #[serde(default)]
    pub session_ids: BTreeSet<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EndpointRecord {
    pub key: String,
    pub node_id: String,
    pub site_origin: String,
    pub browser_instance_key: String,
    pub resolved_origin: String,
    pub path: String,
    pub resolved_url: String,
    #[serde(default)]
    pub raw_samples: Vec<String>,
    #[serde(default)]
    pub methods: BTreeSet<String>,
    #[serde(default)]
    pub query_keys: BTreeSet<String>,
    #[serde(default)]
    pub statuses: BTreeSet<u16>,
    #[serde(default)]
    pub last_status: Option<u16>,
    #[serde(default)]
    pub last_seen: u64,
    #[serde(default)]
    pub first_seen: u64,
    #[serde(default)]
    pub from_js: bool,
    #[serde(default)]
    pub from_traffic: bool,
    #[serde(default)]
    pub confidence: String,
    #[serde(default)]
    pub inferred_method: Option<String>,
    #[serde(default)]
    pub param_hints: Vec<String>,
    #[serde(default)]
    pub asset: bool,
    #[serde(default)]
    pub js_set: BTreeSet<String>,
    #[serde(default)]
    pub traffic_ids: Vec<u64>,
    #[serde(default)]
    pub owners: BTreeSet<String>,
    #[serde(default)]
    pub session_ids: BTreeSet<String>,
    #[serde(default)]
    pub snippets: Vec<SnippetRecord>,
    #[serde(default)]
    pub origin_guessed: bool,
    /// Owning project ids that observed this endpoint (traffic or JS extraction).
    #[serde(default)]
    pub project_ids: BTreeSet<String>,
    /// Per-item attribution for JS/traffic endpoint metadata (older snapshots lack these and
    /// fall back to the record-level `project_ids` / `session_ids` sets).
    #[serde(default)]
    pub sample_scopes: BTreeMap<String, ScopeAttribution>,
    #[serde(default)]
    pub param_hint_scopes: BTreeMap<String, ScopeAttribution>,
    #[serde(default)]
    pub owner_scopes: BTreeMap<String, ScopeAttribution>,
    #[serde(default)]
    pub query_key_scopes: BTreeMap<String, ScopeAttribution>,
}

impl EndpointRecord {
    fn new(
        site_node_id: &str,
        site_origin: &str,
        inst_key: &str,
        resolved_origin: &str,
        path: &str,
        time: u64,
    ) -> Self {
        let key = format!("{resolved_origin}{path}");
        let node_id = endpoint_node_id(site_node_id, &key);
        Self {
            key,
            node_id,
            site_origin: site_origin.to_string(),
            browser_instance_key: inst_key.to_string(),
            resolved_origin: resolved_origin.to_string(),
            path: path.to_string(),
            resolved_url: format!("{resolved_origin}{path}"),
            raw_samples: Vec::new(),
            methods: BTreeSet::new(),
            query_keys: BTreeSet::new(),
            statuses: BTreeSet::new(),
            last_status: None,
            last_seen: time,
            first_seen: time,
            from_js: false,
            from_traffic: false,
            confidence: "string".to_string(),
            inferred_method: None,
            param_hints: Vec::new(),
            asset: false,
            js_set: BTreeSet::new(),
            traffic_ids: Vec::new(),
            owners: BTreeSet::new(),
            session_ids: BTreeSet::new(),
            snippets: Vec::new(),
            origin_guessed: false,
            project_ids: BTreeSet::new(),
            sample_scopes: BTreeMap::new(),
            param_hint_scopes: BTreeMap::new(),
            owner_scopes: BTreeMap::new(),
            query_key_scopes: BTreeMap::new(),
        }
    }

    fn push_project(&mut self, project_id: Option<&str>) {
        if let Some(pid) = project_id.map(str::trim).filter(|p| !p.is_empty()) {
            self.project_ids.insert(pid.to_string());
        }
    }

    fn push_owner(&mut self, owner: &Option<String>) {
        if let Some(o) = owner.as_deref().map(str::trim).filter(|o| !o.is_empty())
            && self.owners.len() < MAX_OWNERS
        {
            self.owners.insert(o.to_string());
        }
    }

    fn push_owner_scoped(
        &mut self,
        owner: &Option<String>,
        project_id: Option<&str>,
        session_id: Option<&str>,
    ) {
        self.push_owner(owner);
        if let Some(o) = owner.as_deref().map(str::trim).filter(|o| !o.is_empty()) {
            self.owner_scopes
                .entry(o.to_string())
                .or_default()
                .record(project_id, session_id);
        }
    }

    fn push_session(&mut self, session_id: &Option<String>) {
        if let Some(sid) = session_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            self.session_ids.insert(sid.to_string());
        }
    }

    fn push_query_keys<I: IntoIterator<Item = String>>(&mut self, keys: I) {
        for k in keys {
            if self.query_keys.len() >= 30 {
                break;
            }
            self.query_keys.insert(k);
        }
    }

    fn note_query_keys(
        &mut self,
        keys: &[String],
        project_id: Option<&str>,
        session_id: Option<&str>,
    ) {
        self.push_query_keys(keys.iter().cloned());
        for k in keys {
            if self.query_keys.contains(k) {
                self.query_key_scopes
                    .entry(k.clone())
                    .or_default()
                    .record(project_id, session_id);
            }
        }
    }

    fn note_raw_sample(&mut self, sample: &str, project_id: Option<&str>, session_id: Option<&str>) {
        if sample.is_empty() {
            return;
        }
        if self.raw_samples.len() < MAX_RAW_SAMPLES && !self.raw_samples.iter().any(|s| s == sample) {
            self.raw_samples.push(sample.to_string());
        }
        if self.raw_samples.iter().any(|s| s == sample) {
            self.sample_scopes
                .entry(sample.to_string())
                .or_default()
                .record(project_id, session_id);
        }
    }

    fn note_param_hint(&mut self, hint: &str, project_id: Option<&str>, session_id: Option<&str>) {
        if hint.is_empty() {
            return;
        }
        if self.param_hints.len() < MAX_PARAM_HINTS && !self.param_hints.iter().any(|h| h == hint) {
            self.param_hints.push(hint.to_string());
        }
        if self.param_hints.iter().any(|h| h == hint) {
            self.param_hint_scopes
                .entry(hint.to_string())
                .or_default()
                .record(project_id, session_id);
        }
    }

    /// Attribute all existing extracted metadata of an endpoint to a newly-observing
    /// project/session (e.g. the same script content reloaded by another project).
    fn attribute_existing_metadata(
        &mut self,
        project_id: Option<&str>,
        session_id: Option<&str>,
        script_node_id: &str,
    ) {
        for sample in &self.raw_samples {
            self.sample_scopes
                .entry(sample.clone())
                .or_default()
                .record(project_id, session_id);
        }
        for hint in &self.param_hints {
            self.param_hint_scopes
                .entry(hint.clone())
                .or_default()
                .record(project_id, session_id);
        }
        for key in &self.query_keys {
            self.query_key_scopes
                .entry(key.clone())
                .or_default()
                .record(project_id, session_id);
        }
        for sn in &mut self.snippets {
            if sn.script_node_id == script_node_id {
                if let Some(pid) = project_id.map(str::trim).filter(|p| !p.is_empty()) {
                    sn.project_ids.insert(pid.to_string());
                }
                if let Some(sid) = session_id.map(str::trim).filter(|s| !s.is_empty()) {
                    sn.session_ids.insert(sid.to_string());
                }
            }
        }
    }
}

fn merge_endpoint_into(dst: &mut EndpointRecord, src: EndpointRecord) {
    let dst_had_traffic = dst.from_traffic;
    dst.from_js |= src.from_js;
    dst.from_traffic |= src.from_traffic;
    dst.asset |= src.asset;
    dst.origin_guessed |= src.origin_guessed;
    dst.methods.extend(src.methods);
    dst.query_keys.extend(src.query_keys);
    dst.statuses.extend(src.statuses);
    if src.last_status.is_some()
        && (dst.last_status.is_none() || src.last_seen >= dst.last_seen)
    {
        dst.last_status = src.last_status;
    }
    dst.last_seen = dst.last_seen.max(src.last_seen);
    if dst.first_seen == 0 {
        dst.first_seen = src.first_seen;
    } else if src.first_seen > 0 {
        dst.first_seen = dst.first_seen.min(src.first_seen);
    }
    if src.from_traffic && !dst_had_traffic {
        dst.confidence = "traffic".to_string();
    } else if !dst.from_traffic && conf_rank(&src.confidence) > conf_rank(&dst.confidence) {
        dst.confidence = src.confidence;
    }
    if dst.inferred_method.is_none() {
        dst.inferred_method = src.inferred_method;
    }
    for h in src.param_hints {
        if dst.param_hints.len() >= MAX_PARAM_HINTS {
            break;
        }
        if !dst.param_hints.contains(&h) {
            dst.param_hints.push(h);
        }
    }
    for s in src.raw_samples {
        if dst.raw_samples.len() >= MAX_RAW_SAMPLES {
            break;
        }
        if !dst.raw_samples.contains(&s) {
            dst.raw_samples.push(s);
        }
    }
    dst.js_set.extend(src.js_set);
    for id in src.traffic_ids {
        if !dst.traffic_ids.contains(&id) {
            dst.traffic_ids.push(id);
        }
    }
    if dst.traffic_ids.len() > MAX_TRAFFIC_IDS_PER_EP {
        let excess = dst.traffic_ids.len() - MAX_TRAFFIC_IDS_PER_EP;
        dst.traffic_ids.drain(0..excess);
    }
    dst.owners.extend(src.owners);
    dst.session_ids.extend(src.session_ids);
    dst.project_ids.extend(src.project_ids);
    for (k, v) in src.sample_scopes {
        dst.sample_scopes.entry(k).or_default().merge(&v);
    }
    for (k, v) in src.param_hint_scopes {
        dst.param_hint_scopes.entry(k).or_default().merge(&v);
    }
    for (k, v) in src.owner_scopes {
        dst.owner_scopes.entry(k).or_default().merge(&v);
    }
    for (k, v) in src.query_key_scopes {
        dst.query_key_scopes.entry(k).or_default().merge(&v);
    }
    for sn in src.snippets {
        let existing = dst.snippets.iter_mut().find(|x| {
            x.script_node_id == sn.script_node_id
                && x.script_url == sn.script_url
                && x.line == sn.line
                && x.column == sn.column
        });
        if let Some(existing) = existing {
            existing.project_ids.extend(sn.project_ids);
            existing.session_ids.extend(sn.session_ids);
            continue;
        }
        if dst.snippets.len() >= MAX_SNIPPETS {
            continue;
        }
        dst.snippets.push(sn);
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScriptRecord {
    pub script_key: String,
    pub node_id: String,
    pub script_url: String,
    pub filename: String,
    pub site_origin: String,
    pub browser_instance_key: String,
    pub traffic_id: u64,
    pub size_bytes: u64,
    pub body_sha256: String,
    pub truncated: bool,
    pub status: Option<u16>,
    pub third_party: bool,
    pub sourcemap: Option<String>,
    pub extracted_count: usize,
    pub asset_count: usize,
    pub last_seen: u64,
    pub first_seen: u64,
    #[serde(default)]
    pub owners: BTreeSet<String>,
    #[serde(default)]
    pub session_ids: BTreeSet<String>,
    #[serde(default)]
    pub owned_ep_keys: BTreeSet<String>,
    /// Owning project ids that observed/loaded this script.
    #[serde(default)]
    pub project_ids: BTreeSet<String>,
    /// Per-owner project/session attribution for filtering script owners.
    #[serde(default)]
    pub owner_scopes: BTreeMap<String, ScopeAttribution>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct EndpointMeta {
    #[serde(default)]
    category_tag: String,
    #[serde(default)]
    base_inferred: bool,
}

/// Input for [`SiteMapStore::ingest_script_source`]: a JS source obtained outside normal
/// browser `Script` traffic (e.g. `js_analyze` local dir scan or direct fetch), plus any
/// endpoints inferred by the JS intelligence evaluator (including `base_inferred` items).
#[derive(Debug, Clone, Default)]
pub struct ScriptSourceInput {
    /// Full URL (local files may use `file://...` for idempotency).
    pub script_url: String,
    /// Owning page/site origin (not a CDN origin).
    pub origin: String,
    /// Full JS source text.
    pub source: String,
    pub session_id: Option<String>,
    pub project_id: Option<String>,
    /// Defaults to `session:<session_id>` (or `"default"`) when empty.
    pub instance_key: String,
    /// Extra endpoints from `jsintel::eval` (with `base_inferred` / `category_tag`).
    pub extra_endpoints: Vec<IntelEndpoint>,
}

struct SiteData {
    key: String,
    node_id: String,
    browser_instance_key: String,
    origin: String,
    host: String,
    session_ids: BTreeSet<String>,
    /// Owning project ids (a site may be visited from several projects).
    project_ids: BTreeSet<String>,
    /// Session id → project ids observed together (rejects cross-project session scopes).
    session_projects: BTreeMap<String, BTreeSet<String>>,
    owners: BTreeSet<String>,
    page_paths: BTreeSet<String>,
    doc_count: u64,
    last_seen: u64,
    first_seen: u64,
    scripts: HashMap<String, ScriptRecord>,
    endpoints: HashMap<String, EndpointRecord>,
    /// Side table keyed by endpoint key storing `category_tag` / `base_inferred`
    /// (kept out of `EndpointRecord` to preserve struct-literal compatibility for callers).
    endpoint_meta: HashMap<String, EndpointMeta>,
}

impl SiteData {
    fn new(inst_key: &str, origin: &str, time: u64) -> Self {
        Self {
            key: site_map_key(inst_key, origin),
            node_id: site_node_id(inst_key, origin),
            browser_instance_key: inst_key.to_string(),
            origin: origin.to_string(),
            host: host_of(origin),
            session_ids: BTreeSet::new(),
            project_ids: BTreeSet::new(),
            session_projects: BTreeMap::new(),
            owners: BTreeSet::new(),
            page_paths: BTreeSet::new(),
            doc_count: 0,
            last_seen: time,
            first_seen: time,
            scripts: HashMap::new(),
            endpoints: HashMap::new(),
            endpoint_meta: HashMap::new(),
        }
    }

    fn touch_meta(&mut self, time: u64, session_id: &Option<String>, owner: &Option<String>) {
        self.last_seen = self.last_seen.max(time);
        self.first_seen = self.first_seen.min(time);
        if let Some(sid) = session_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            self.session_ids.insert(sid.to_string());
        }
        if let Some(o) = owner.as_deref().map(str::trim).filter(|o| !o.is_empty())
            && self.owners.len() < MAX_OWNERS
        {
            self.owners.insert(o.to_string());
        }
    }

    fn push_project(&mut self, project_id: Option<&str>) {
        if let Some(pid) = project_id.map(str::trim).filter(|p| !p.is_empty()) {
            self.project_ids.insert(pid.to_string());
        }
    }

    fn push_session_project(&mut self, session_id: &Option<String>, project_id: Option<&str>) {
        let Some(sid) = session_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return;
        };
        let Some(pid) = project_id.map(str::trim).filter(|p| !p.is_empty()) else {
            return;
        };
        self.session_projects
            .entry(sid.to_string())
            .or_default()
            .insert(pid.to_string());
    }

    /// Remove `project_id` from this site (and from per-session project mappings). Returns
    /// whether the site previously belonged to the project.
    fn detach_project(&mut self, project_id: &str) -> bool {
        let removed = self.project_ids.remove(project_id);
        for projects in self.session_projects.values_mut() {
            projects.remove(project_id);
        }
        self.session_projects.retain(|_, projects| !projects.is_empty());
        // Drop this project's attribution from stored JS/traffic metadata so remaining
        // projects keep the shared site's data without it being hidden by a detached id.
        for script in self.scripts.values_mut() {
            script.project_ids.remove(project_id);
            for scope in script.owner_scopes.values_mut() {
                scope.project_ids.remove(project_id);
            }
        }
        for ep in self.endpoints.values_mut() {
            ep.project_ids.remove(project_id);
            for scope in ep.sample_scopes.values_mut() {
                scope.project_ids.remove(project_id);
            }
            for scope in ep.param_hint_scopes.values_mut() {
                scope.project_ids.remove(project_id);
            }
            for scope in ep.owner_scopes.values_mut() {
                scope.project_ids.remove(project_id);
            }
            for scope in ep.query_key_scopes.values_mut() {
                scope.project_ids.remove(project_id);
            }
            for sn in ep.snippets.iter_mut() {
                sn.project_ids.remove(project_id);
            }
        }
        removed
    }

    /// Remove `session_id` from this site's session ownership (and its per-session project
    /// mapping). Returns whether the site previously recorded that session.
    fn detach_session(&mut self, session_id: &str) -> bool {
        let removed = self.session_ids.remove(session_id);
        self.session_projects.remove(session_id);
        if removed {
            for script in self.scripts.values_mut() {
                script.session_ids.remove(session_id);
                for scope in script.owner_scopes.values_mut() {
                    scope.session_ids.remove(session_id);
                }
            }
            for ep in self.endpoints.values_mut() {
                ep.session_ids.remove(session_id);
                for scope in ep.sample_scopes.values_mut() {
                    scope.session_ids.remove(session_id);
                }
                for scope in ep.param_hint_scopes.values_mut() {
                    scope.session_ids.remove(session_id);
                }
                for scope in ep.owner_scopes.values_mut() {
                    scope.session_ids.remove(session_id);
                }
                for scope in ep.query_key_scopes.values_mut() {
                    scope.session_ids.remove(session_id);
                }
                for sn in ep.snippets.iter_mut() {
                    sn.session_ids.remove(session_id);
                }
            }
        }
        removed
    }

    /// Default listing counts: assets are hidden unless `include_assets` is requested, so
    /// overview counts must exclude them to match `/api/sitemap/tree` and `children` totals.
    fn visible_endpoint_count(&self) -> usize {
        self.endpoints.values().filter(|e| !e.asset).count()
    }

    fn hidden_count(&self) -> usize {
        self.endpoints
            .values()
            .filter(|e| !e.asset && !e.from_traffic)
            .count()
    }

    fn endpoint_tag_of(&self, e: &EndpointRecord) -> String {
        if let Some(meta) = self.endpoint_meta.get(&e.key)
            && !meta.category_tag.is_empty()
        {
            return meta.category_tag.clone();
        }
        let method = e
            .methods
            .iter()
            .next()
            .map(String::as_str)
            .or(e.inferred_method.as_deref());
        category_tag(&e.path, method).to_string()
    }

    fn endpoint_base_inferred(&self, e: &EndpointRecord) -> bool {
        self.endpoint_meta
            .get(&e.key)
            .map(|m| m.base_inferred)
            .unwrap_or(false)
    }

    /// Merge endpoint metadata: keep an existing non-`other` category tag, otherwise take the
    /// new value; `base_inferred` is `true` only if every source that touched the endpoint was
    /// base-inferred (`AND` semantics).
    fn merge_endpoint_meta(&mut self, ep_key: &str, tag: &str, base_inferred: bool) {
        let new_tag = tag.trim();
        let new_tag = if new_tag.is_empty() { "other" } else { new_tag };
        match self.endpoint_meta.get_mut(ep_key) {
            Some(meta) => {
                if (meta.category_tag.is_empty() || meta.category_tag == "other")
                    && (new_tag != "other" || meta.category_tag.is_empty())
                {
                    meta.category_tag = new_tag.to_string();
                }
                meta.base_inferred = meta.base_inferred && base_inferred;
            }
            None => {
                self.endpoint_meta.insert(
                    ep_key.to_string(),
                    EndpointMeta {
                        category_tag: new_tag.to_string(),
                        base_inferred,
                    },
                );
            }
        }
    }

    fn endpoint_tag_counts(&self) -> BTreeMap<String, usize> {
        let mut counts: BTreeMap<String, usize> = BTreeMap::new();
        for e in self.endpoints.values() {
            if e.asset {
                continue;
            }
            *counts.entry(self.endpoint_tag_of(e)).or_insert(0) += 1;
        }
        counts
    }

    fn script_hidden_count(&self, s: &ScriptRecord) -> usize {
        s.owned_ep_keys
            .iter()
            .filter_map(|k| self.endpoints.get(k))
            .filter(|e| !e.asset && !e.from_traffic)
            .count()
    }

    fn unauthorized_count(&self) -> usize {
        self.endpoints
            .values()
            .filter(|e| !e.asset && e.statuses.iter().any(|st| *st == 401 || *st == 403))
            .count()
    }

    fn page_count(&self) -> usize {
        self.page_paths.len()
    }

    fn script_counts(&self, s: &ScriptRecord) -> (usize, usize) {
        let mut non_asset = 0usize;
        let mut asset = 0usize;
        for k in &s.owned_ep_keys {
            if let Some(ep) = self.endpoints.get(k) {
                if ep.asset {
                    asset += 1;
                } else {
                    non_asset += 1;
                }
            }
        }
        (non_asset, asset)
    }

    fn to_persist(&self) -> PersistSite {
        PersistSite {
            browser_instance_key: self.browser_instance_key.clone(),
            origin: self.origin.clone(),
            session_ids: self.session_ids.clone(),
            project_ids: self.project_ids.clone(),
            session_projects: self.session_projects.clone(),
            owners: self.owners.clone(),
            page_paths: self.page_paths.iter().take(5_000).cloned().collect(),
            doc_count: self.doc_count,
            last_seen: self.last_seen,
            first_seen: self.first_seen,
            scripts: self.scripts.values().cloned().collect(),
            endpoints: self.endpoints.values().cloned().collect(),
        }
    }
}

#[derive(Clone)]
enum NodeLocator {
    Site { site_key: String },
    Script { site_key: String, script_key: String },
    Endpoint { site_key: String, ep_key: String },
}

#[derive(Default)]
struct IndexInner {
    sites: HashMap<String, SiteData>,
    node_locs: HashMap<String, NodeLocator>,
    last_doc_origin_by_tab: HashMap<String, (String, u64)>,
    last_doc_origin_by_instance: HashMap<String, (String, u64)>,
}

impl IndexInner {
    fn rebuild_locs(&mut self) {
        self.node_locs.clear();
        for (sk, site) in &self.sites {
            self.node_locs.insert(site.node_id.clone(), NodeLocator::Site { site_key: sk.clone() });
            for (k, s) in &site.scripts {
                self.node_locs.insert(
                    s.node_id.clone(),
                    NodeLocator::Script { site_key: sk.clone(), script_key: k.clone() },
                );
            }
            for (ek, e) in &site.endpoints {
                self.node_locs.insert(
                    e.node_id.clone(),
                    NodeLocator::Endpoint { site_key: sk.clone(), ep_key: ek.clone() },
                );
            }
        }
    }

    fn refresh_script_counts(&mut self, site_key: &str) {
        if let Some(site) = self.sites.get_mut(site_key) {
            let SiteData { scripts, endpoints, .. } = site;
            for rec in scripts.values_mut() {
                let mut non_asset = 0usize;
                let mut asset = 0usize;
                for k in &rec.owned_ep_keys {
                    if let Some(ep) = endpoints.get(k) {
                        if ep.asset {
                            asset += 1;
                        } else {
                            non_asset += 1;
                        }
                    }
                }
                rec.extracted_count = non_asset;
                rec.asset_count = asset;
            }
        }
    }

    fn refresh_script_counts_for_inst(&mut self, inst_key: &str) {
        let keys: Vec<String> = self
            .sites
            .iter()
            .filter(|(_, s)| s.browser_instance_key == inst_key)
            .map(|(k, _)| k.clone())
            .collect();
        for sk in keys {
            self.refresh_script_counts(&sk);
        }
    }

    fn remove_endpoint(&mut self, site_key: &str, ep_key: &str) {
        let Some(inst_key) = self
            .sites
            .get(site_key)
            .filter(|site| site.endpoints.contains_key(ep_key))
            .map(|site| site.browser_instance_key.clone())
        else {
            return;
        };
        let removed_node = self.sites.get_mut(site_key).and_then(|site| {
            let ep = site.endpoints.remove(ep_key)?;
            site.endpoint_meta.remove(ep_key);
            Some(ep.node_id)
        });
        if let Some(nid) = removed_node {
            self.node_locs.remove(&nid);
        }
        let site_keys: Vec<String> = self
            .sites
            .iter()
            .filter(|(_, s)| s.browser_instance_key == inst_key)
            .map(|(k, _)| k.clone())
            .collect();
        for sk in &site_keys {
            if let Some(site) = self.sites.get_mut(sk) {
                for rec in site.scripts.values_mut() {
                    rec.owned_ep_keys.remove(ep_key);
                }
            }
        }
        self.refresh_script_counts_for_inst(&inst_key);
        let drop_site = self.sites.get(site_key).is_some_and(|s| {
            s.endpoints.is_empty()
                && s.scripts.is_empty()
                && s.doc_count == 0
                && s.page_paths.is_empty()
        });
        if drop_site && let Some(site) = self.sites.remove(site_key) {
            self.node_locs.remove(&site.node_id);
        }
    }

    /// Remove `script_node_id`'s ownership from every endpoint it referenced (endpoints now
    /// live in the site matching their `resolved_origin`, so a script can own endpoints in
    /// several sites of the same browser instance). JS-only endpoints with no remaining owner
    /// are removed; traffic-backed endpoints keep their metadata minus this script's snippet.
    fn cleanup_script_endpoints(
        &mut self,
        inst_key: &str,
        script_node_id: &str,
        owned_ep_keys: &BTreeSet<String>,
        also_snippet_node: Option<&str>,
    ) {
        if owned_ep_keys.is_empty() {
            return;
        }
        let site_keys: Vec<String> = self
            .sites
            .iter()
            .filter(|(_, s)| s.browser_instance_key == inst_key)
            .map(|(k, _)| k.clone())
            .collect();
        let mut to_remove: Vec<(String, String)> = Vec::new();
        let mut touched: BTreeSet<String> = BTreeSet::new();
        for sk in &site_keys {
            let Some(site) = self.sites.get_mut(sk) else { continue };
            for ep_key in owned_ep_keys {
                let Some(ep) = site.endpoints.get_mut(ep_key) else { continue };
                let had_owner = ep.js_set.remove(script_node_id);
                let before_snips = ep.snippets.len();
                ep.snippets.retain(|sn| {
                    sn.script_node_id != script_node_id
                        && also_snippet_node.is_none_or(|n| sn.script_node_id != n)
                });
                if had_owner || ep.snippets.len() != before_snips {
                    touched.insert(sk.clone());
                }
                ep.from_js = !ep.js_set.is_empty();
                if ep.js_set.is_empty() && !ep.from_traffic {
                    to_remove.push((sk.clone(), ep_key.clone()));
                }
            }
        }
        for (sk, ek) in to_remove {
            self.remove_endpoint(&sk, &ek);
        }
        for sk in touched {
            self.refresh_script_counts(&sk);
        }
    }

    fn detach_script(&mut self, site_key: &str, script_key: &str) {
        let removed = self.sites.get_mut(site_key).and_then(|site| {
            let script = site.scripts.remove(script_key)?;
            Some((site.browser_instance_key.clone(), script))
        });
        let Some((inst_key, script)) = removed else { return };
        self.node_locs.remove(&script.node_id);
        self.cleanup_script_endpoints(&inst_key, &script.node_id, &script.owned_ep_keys, None);
        self.refresh_script_counts_for_inst(&inst_key);
    }

    /// Remove an entire site and clean up all cross-site script/endpoint references so no
    /// script keeps a dangling owned endpoint and no JS-only endpoint outside the removed site
    /// survives without its owning script. Returns the removed site's endpoint + script count.
    fn remove_site_and_cleanup(&mut self, site_key: &str) -> usize {
        let Some(site) = self.sites.remove(site_key) else { return 0 };
        let cleared = site.endpoints.len() + site.scripts.len();
        self.node_locs.remove(&site.node_id);
        let mut script_cleanups: Vec<(String, BTreeSet<String>)> = Vec::new();
        for s in site.scripts.values() {
            self.node_locs.remove(&s.node_id);
            script_cleanups.push((s.node_id.clone(), s.owned_ep_keys.clone()));
        }
        let removed_ep_keys: Vec<String> = site.endpoints.keys().cloned().collect();
        for e in site.endpoints.values() {
            self.node_locs.remove(&e.node_id);
        }
        let inst_key = site.browser_instance_key.clone();
        let remaining_site_keys: Vec<String> = self
            .sites
            .iter()
            .filter(|(_, s)| s.browser_instance_key == inst_key)
            .map(|(k, _)| k.clone())
            .collect();
        for sk in &remaining_site_keys {
            if let Some(s) = self.sites.get_mut(sk) {
                for rec in s.scripts.values_mut() {
                    for ek in &removed_ep_keys {
                        rec.owned_ep_keys.remove(ek);
                    }
                }
            }
        }
        for (node_id, owned) in script_cleanups {
            self.cleanup_script_endpoints(&inst_key, &node_id, &owned, None);
        }
        self.refresh_script_counts_for_inst(&inst_key);
        cleared
    }

    /// Migration for snapshots written before endpoints were grouped by their own
    /// `resolved_origin`: move any cross-origin endpoint out of the page site into the site
    /// matching its real origin, carrying observation ownership metadata over.
    fn normalize_endpoint_sites(&mut self) -> bool {
        let mut moved_any = false;
        let site_keys: Vec<String> = self.sites.keys().cloned().collect();
        for sk in site_keys {
            let Some(site) = self.sites.get(&sk) else { continue };
            let inst_key = site.browser_instance_key.clone();
            let site_origin = site.origin.trim_end_matches('/').to_string();
            let wrong_keys: Vec<String> = site
                .endpoints
                .iter()
                .filter(|(_, e)| {
                    let ro = e.resolved_origin.trim().trim_end_matches('/');
                    !ro.is_empty() && ro != site_origin
                })
                .map(|(k, _)| k.clone())
                .collect();
            if wrong_keys.is_empty() {
                continue;
            }
            let src_session_ids = site.session_ids.clone();
            let src_project_ids = site.project_ids.clone();
            let src_session_projects = site.session_projects.clone();
            let src_owners = site.owners.clone();
            let src_last_seen = site.last_seen;
            let src_first_seen = site.first_seen;
            let mut removed: Vec<(String, EndpointRecord, Option<EndpointMeta>)> = Vec::new();
            if let Some(site_mut) = self.sites.get_mut(&sk) {
                for ek in &wrong_keys {
                    if let Some(ep) = site_mut.endpoints.remove(ek) {
                        let meta = site_mut.endpoint_meta.remove(ek);
                        removed.push((ek.clone(), ep, meta));
                    }
                }
            }
            for (ek, mut ep, meta) in removed {
                moved_any = true;
                let ro = ep.resolved_origin.trim().trim_end_matches('/').to_string();
                let target_sk = site_map_key(&inst_key, &ro);
                if let Some(target) = self.sites.get_mut(&target_sk) {
                    target.session_ids.extend(src_session_ids.iter().cloned());
                    target.project_ids.extend(src_project_ids.iter().cloned());
                    for (sid, ps) in &src_session_projects {
                        target
                            .session_projects
                            .entry(sid.clone())
                            .or_default()
                            .extend(ps.iter().cloned());
                    }
                    target.owners.extend(src_owners.iter().cloned());
                    target.last_seen = target.last_seen.max(src_last_seen).max(ep.last_seen);
                    target.first_seen = target.first_seen.min(src_first_seen).min(ep.first_seen);
                } else {
                    let mut target = SiteData::new(&inst_key, &ro, src_last_seen.max(ep.last_seen));
                    target.session_ids = src_session_ids.clone();
                    target.project_ids = src_project_ids.clone();
                    target.session_projects = src_session_projects.clone();
                    target.owners = src_owners.clone();
                    target.first_seen = src_first_seen.min(ep.first_seen);
                    self.sites.insert(target_sk.clone(), target);
                }
                let target_node_id = self
                    .sites
                    .get(&target_sk)
                    .map(|t| t.node_id.clone())
                    .unwrap_or_default();
                ep.site_origin = ro;
                let new_node_loc; // Option<(String, String, String)>
                if let Some(target) = self.sites.get_mut(&target_sk) {
                    if let Some(existing) = target.endpoints.get_mut(&ek) {
                        merge_endpoint_into(existing, ep);
                        if let Some(m) = meta {
                            target.merge_endpoint_meta(&ek, &m.category_tag, m.base_inferred);
                        }
                        new_node_loc = None;
                    } else {
                        ep.node_id = endpoint_node_id(&target_node_id, &ek);
                        let nid = ep.node_id.clone();
                        target.endpoints.insert(ek.clone(), ep);
                        if let Some(m) = meta {
                            target.endpoint_meta.insert(ek.clone(), m);
                        }
                        new_node_loc = Some((nid, target_sk.clone(), ek.clone()));
                    }
                } else {
                    new_node_loc = None;
                }
                if let Some((nid, tsk, ekey)) = new_node_loc {
                    self.node_locs.insert(
                        nid,
                        NodeLocator::Endpoint {
                            site_key: tsk,
                            ep_key: ekey,
                        },
                    );
                }
            }
            self.refresh_script_counts(&sk);
        }
        if moved_any {
            self.rebuild_locs();
            let keys: Vec<String> = self.sites.keys().cloned().collect();
            for k in keys {
                self.refresh_script_counts(&k);
            }
        }
        moved_any
    }

    fn enforce_quotas(&mut self, site_key: &str, max_endpoints: usize, max_scripts: usize) {
        loop {
            let over_scripts = self
                .sites
                .get(site_key)
                .is_some_and(|s| s.scripts.len() > max_scripts);
            if !over_scripts {
                break;
            }
            let oldest_key = self.sites.get(site_key).and_then(|site| {
                site.scripts
                    .iter()
                    .min_by(|a, b| (a.1.last_seen, &a.0).cmp(&(b.1.last_seen, &b.0)))
                    .map(|(k, _)| k.clone())
            });
            match oldest_key {
                Some(k) => self.detach_script(site_key, &k),
                None => break,
            }
        }

        loop {
            let over_eps = self
                .sites
                .get(site_key)
                .is_some_and(|s| s.endpoints.len() > max_endpoints);
            if !over_eps {
                break;
            }
            let victim = self.sites.get(site_key).and_then(|site| {
                let mut candidates: Vec<(u8, u64, String)> = site
                    .endpoints
                    .iter()
                    .map(|(k, e)| {
                        let tier = if !e.from_traffic && e.confidence != "callsite" {
                            0
                        } else if !e.from_traffic {
                            1
                        } else {
                            2
                        };
                        (tier, e.last_seen, k.clone())
                    })
                    .collect();
                candidates.sort();
                candidates.first().map(|(_, _, k)| k.clone())
            });
            match victim {
                Some(k) => self.remove_endpoint(site_key, &k),
                None => break,
            }
        }
    }

    fn enforce_global_quota(&mut self, global_max: usize) {
        let total: usize = self.sites.values().map(|s| s.endpoints.len()).sum();
        if total <= global_max {
            return;
        }
        let mut victims: Vec<(u8, u64, String, String)> = Vec::new();
        for (sk, site) in &self.sites {
            for (ek, e) in &site.endpoints {
                let tier = if !e.from_traffic && e.confidence != "callsite" {
                    0
                } else if !e.from_traffic {
                    1
                } else {
                    2
                };
                victims.push((tier, e.last_seen, sk.clone(), ek.clone()));
            }
        }
        victims.sort();
        let mut excess = total - global_max;
        for (_, _, sk, ek) in victims {
            if excess == 0 {
                break;
            }
            self.remove_endpoint(&sk, &ek);
            excess -= 1;
        }
    }

    /// Clear sites matching the optional instance/site/session/project filters. Returns
    /// `(cleared_count, full_clear)`:
    /// * with a session filter, only that session's association is removed; the site is kept
    ///   while other sessions or any project still own it, and deleted only when no ownership
    ///   remains (counted as 1 when detached, else removed endpoints + scripts);
    /// * without a project or session filter, matching sites are removed entirely
    ///   (`cleared_count` counts removed endpoints + scripts);
    /// * with a project filter (and no session filter), sites owned only by that project are
    ///   removed, while shared sites merely lose that project's membership (counted as 1 each)
    ///   so other projects keep their data.
    ///
    /// `full_clear` is true only when **no** filter at all was supplied (an explicit `all=true`
    /// clear); every scoped clear leaves the per-tab/per-instance document-origin caches alone.
    fn clear_matching(
        &mut self,
        inst_filter: Option<&str>,
        site_filter: Option<&str>,
        session_filter: Option<&str>,
        project_filter: Option<&str>,
        pool: Option<&BrowserPool>,
    ) -> (usize, bool) {
        let inst_f = inst_filter.map(str::trim).filter(|s| !s.is_empty());
        let site_f = site_filter.map(str::trim).filter(|s| !s.is_empty());
        let sess_f = session_filter.map(str::trim).filter(|s| !s.is_empty());
        let proj_f = project_filter.map(str::trim).filter(|s| !s.is_empty());
        let mut to_clear: Vec<String> = Vec::new();
        let mut to_detach: Vec<(String, String)> = Vec::new();
        let mut to_detach_sessions: Vec<(String, String)> = Vec::new();
        for (sk, site) in &self.sites {
            let inst_ok = match inst_f {
                None => true,
                Some(bi) => {
                    site.browser_instance_key == bi
                        || site.session_ids.contains(bi)
                        || pool
                            .and_then(|p| p.find_by_key(&site.browser_instance_key))
                            .is_some_and(|inst| inst.key == bi || inst.session_id.as_deref() == Some(bi))
                }
            };
            if !inst_ok {
                continue;
            }
            if let Some(sid) = sess_f
                && !(site.session_ids.contains(sid) || site.browser_instance_key == sid)
            {
                continue;
            }
            if site_f.is_some_and(|sf| !site_matches_param(site, sf)) {
                continue;
            }
            if !SiteMapStore::site_matches_session_project(site, sess_f, proj_f) {
                continue;
            }
            if let (Some(bi), Some(pid)) = (inst_f, proj_f)
                && !SiteMapStore::site_matches_browser_session_project(site, Some(bi), Some(pid))
            {
                continue;
            }
            if let Some(sid) = sess_f {
                // Session-scoped clear only detaches this session's association; the site is
                // kept while other sessions or any project still own it (deleted below only
                // when no ownership remains).
                to_detach_sessions.push((sk.clone(), sid.to_string()));
                continue;
            }
            match proj_f {
                None => to_clear.push(sk.clone()),
                Some(pid) => {
                    if !site.project_ids.contains(pid) {
                        continue;
                    }
                    if site.project_ids.len() == 1 {
                        to_clear.push(sk.clone());
                    } else {
                        to_detach.push((sk.clone(), pid.to_string()));
                    }
                }
            }
        }
        let mut cleared = 0usize;
        for sk in to_clear {
            if self.sites.contains_key(&sk) {
                cleared += self.remove_site_and_cleanup(&sk);
            }
        }
        for (sk, pid) in to_detach {
            if let Some(site) = self.sites.get_mut(&sk)
                && site.detach_project(&pid)
            {
                cleared += 1;
            }
        }
        for (sk, sid) in to_detach_sessions {
            let (remove, size) = match self.sites.get_mut(&sk) {
                Some(site) => {
                    let detached = site.detach_session(&sid);
                    let no_owner = site.session_ids.is_empty() && site.project_ids.is_empty();
                    if detached && !no_owner {
                        cleared += 1;
                    }
                    (no_owner, site.endpoints.len() + site.scripts.len())
                }
                None => (false, 0),
            };
            if remove && self.sites.contains_key(&sk) {
                let _ = size;
                cleared += self.remove_site_and_cleanup(&sk);
            }
        }
        let full_clear =
            inst_f.is_none() && site_f.is_none() && sess_f.is_none() && proj_f.is_none();
        if full_clear {
            self.last_doc_origin_by_tab.clear();
            self.last_doc_origin_by_instance.clear();
        }
        (cleared, full_clear)
    }

    /// Reconcile sitemap data after a traffic reset (`clear` event): keep entries backed by
    /// traffic ids still present in the traffic store (or scripts whose URL is still present),
    /// drop everything only backed by removed traffic. Used so a project-scoped traffic purge
    /// does not wipe other projects' roadmap data.
    fn reconcile_live_traffic(
        &mut self,
        live_ids: &HashSet<u64>,
        live_scripts: &HashMap<String, u64>,
    ) -> bool {
        let mut changed = false;
        // 1. Drop scripts whose traffic is gone, unless the same script URL is still live
        //    under another traffic id (re-point it to the newest live id). Cleanup of their
        //    cross-site endpoint ownership happens after all sites have been scanned.
        let site_keys: Vec<String> = self.sites.keys().cloned().collect();
        let mut removed_scripts: Vec<(String, String, BTreeSet<String>)> = Vec::new();
        for sk in site_keys {
            let Some(site) = self.sites.get_mut(&sk) else { continue };
            let mut dead_scripts: Vec<String> = Vec::new();
            for (script_key, script) in site.scripts.iter_mut() {
                if live_ids.contains(&script.traffic_id) {
                    continue;
                }
                if let Some(&new_id) = live_scripts.get(&script.script_url) {
                    if script.traffic_id != new_id {
                        script.traffic_id = new_id;
                        changed = true;
                    }
                } else {
                    dead_scripts.push(script_key.clone());
                }
            }
            for script_key in dead_scripts {
                if let Some(script) = site.scripts.remove(&script_key) {
                    changed = true;
                    self.node_locs.remove(&script.node_id);
                    removed_scripts.push((
                        site.browser_instance_key.clone(),
                        script.node_id,
                        script.owned_ep_keys,
                    ));
                }
            }
        }
        for (inst_key, node_id, owned) in removed_scripts {
            self.cleanup_script_endpoints(&inst_key, &node_id, &owned, None);
        }
        // 2. Prune endpoint traffic references to live ids and drop endpoints left with
        //    neither live traffic nor JS ownership.
        let mut dead_eps: Vec<(String, String)> = Vec::new();
        let site_keys: Vec<String> = self.sites.keys().cloned().collect();
        for sk in &site_keys {
            let Some(site) = self.sites.get_mut(sk) else { continue };
            for (ep_key, ep) in site.endpoints.iter_mut() {
                let before = ep.traffic_ids.len();
                ep.traffic_ids.retain(|id| live_ids.contains(id));
                if ep.traffic_ids.len() != before {
                    changed = true;
                }
                let from_traffic = !ep.traffic_ids.is_empty();
                if ep.from_traffic != from_traffic {
                    ep.from_traffic = from_traffic;
                    changed = true;
                }
                let from_js = !ep.js_set.is_empty();
                if ep.from_js != from_js {
                    ep.from_js = from_js;
                    changed = true;
                }
                if ep.traffic_ids.is_empty() && ep.js_set.is_empty() {
                    dead_eps.push((sk.clone(), ep_key.clone()));
                }
            }
        }
        for (sk, ep_key) in dead_eps {
            self.remove_endpoint(&sk, &ep_key);
            changed = true;
        }
        // 3. Drop sites that lost all content.
        let empty_keys: Vec<String> = self
            .sites
            .iter()
            .filter(|(_, s)| s.scripts.is_empty() && s.endpoints.is_empty())
            .map(|(k, _)| k.clone())
            .collect();
        for sk in empty_keys {
            self.remove_site_and_cleanup(&sk);
            changed = true;
        }
        changed
    }
}

fn site_matches_param(site: &SiteData, param: &str) -> bool {
    let sp = param.trim();
    if sp.is_empty() {
        return true;
    }
    let sp_low = sp.trim_end_matches('/').to_ascii_lowercase();
    let origin_low = site.origin.trim_end_matches('/').to_ascii_lowercase();
    let host_low = site.host.to_ascii_lowercase();
    if origin_low == sp_low || host_low == sp_low {
        return true;
    }
    let host_part = sp_low
        .strip_prefix("https://")
        .or_else(|| sp_low.strip_prefix("http://"))
        .unwrap_or(&sp_low)
        .split(['/', ':'])
        .next()
        .unwrap_or("");
    !host_part.is_empty() && (host_low.contains(host_part) || origin_low.contains(&sp_low))
}

fn best_matching_site<'a>(candidates: Vec<&'a SiteData>, site_param: Option<&str>) -> Option<&'a SiteData> {
    let mut scored: Vec<(u8, u64, &SiteData)> = Vec::new();
    let sp = site_param.map(str::trim).filter(|s| !s.is_empty());
    let sp_low = sp.map(|s| s.trim_end_matches('/').to_ascii_lowercase());
    let host_part = sp_low.as_deref().map(|s| {
        s.strip_prefix("https://")
            .or_else(|| s.strip_prefix("http://"))
            .unwrap_or(s)
            .split(['/', ':'])
            .next()
            .unwrap_or("")
            .to_string()
    });
    for s in candidates {
        let origin_low = s.origin.trim_end_matches('/').to_ascii_lowercase();
        let host_low = s.host.to_ascii_lowercase();
        let score = match (&sp_low, &host_part) {
            (None, _) => 4u8,
            (Some(sl), hp) => {
                if origin_low == *sl {
                    0
                } else if hp.as_deref().is_some_and(|h| !h.is_empty() && host_low == h)
                    || host_low == sl.as_str()
                {
                    1
                } else if let Some(hp) = hp.as_deref().filter(|h| !h.is_empty()) {
                    if host_low.starts_with(hp) {
                        2
                    } else if host_low.contains(hp) || origin_low.contains(sl.as_str()) {
                        3
                    } else {
                        continue;
                    }
                } else {
                    continue;
                }
            }
        };
        scored.push((score, s.last_seen, s));
    }
    scored.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| b.1.cmp(&a.1))
            .then_with(|| a.2.origin.cmp(&b.2.origin))
    });
    scored.first().map(|(_, _, s)| *s)
}

fn browser_meta(
    pool: Option<&BrowserPool>,
    inst_key: &str,
    known_sid: Option<String>,
) -> (Option<String>, Option<String>, bool, String) {
    if let Some(inst) = pool.and_then(|p| p.find_by_key(inst_key)) {
        return (
            inst.session_id.clone(),
            inst.browser_session.clone(),
            inst.manager.is_running(),
            inst.manager.control_mode(),
        );
    }
    (known_sid, None, false, "agent".to_string())
}

fn base_stats() -> Value {
    json!({
        "scripts": 0, "endpoints": 0, "hidden": 0, "pages": 0,
        "unauthorized": 0, "size_bytes": 0, "child_count": 0, "remaining": 0
    })
}

fn browser_node_value(
    pool: Option<&BrowserPool>,
    inst_key: &str,
    known_sid: Option<String>,
    sites_count: usize,
    scripts_count: usize,
    endpoints_count: usize,
) -> Value {
    let (sid, bsid, running, mode) = browser_meta(pool, inst_key, known_sid);
    let mut stats = base_stats();
    stats["scripts"] = json!(scripts_count);
    stats["endpoints"] = json!(endpoints_count);
    stats["child_count"] = json!(sites_count);
    json!({
        "id": browser_node_id(inst_key),
        "kind": "browser",
        "parent_id": null,
        "label": inst_key,
        "title": inst_key,
        "url": null,
        "path": null,
        "stats": stats,
        "browser": {
            "instance_key": inst_key,
            "session_id": sid,
            "browser_session": bsid,
            "running": running,
            "control_mode": mode,
        },
        "script": null,
        "endpoint": null,
    })
}

fn scope_filter_from<'a>(
    site: &SiteData,
    project_id: Option<&'a str>,
    browser_instance: Option<&'a str>,
    session_id: Option<&'a str>,
) -> ScopeFilter<'a> {
    let project = project_id.map(str::trim).filter(|p| !p.is_empty());
    let explicit_session = session_id.map(str::trim).filter(|s| !s.is_empty());
    let session = explicit_session.or_else(|| {
        let bi = browser_instance.map(str::trim).filter(|s| !s.is_empty())?;
        site.session_ids.contains(bi).then_some(bi)
    });
    ScopeFilter { project_id: project, session_id: session }
}

fn attribution_matches(site: &SiteData, attr: &ScopeAttribution, scope: &ScopeFilter) -> bool {
    if !scope.is_scoped() {
        return true;
    }
    if let Some(pid) = scope.project_id {
        let hit = attr.project_ids.contains(pid)
            || attr
                .session_ids
                .iter()
                .any(|sid| site.session_projects.get(sid).is_some_and(|ps| ps.contains(pid)));
        if !hit {
            return false;
        }
    }
    if let Some(sid) = scope.session_id {
        let hit = attr.session_ids.contains(sid)
            || (attr.session_ids.is_empty()
                && site
                    .session_projects
                    .get(sid)
                    .is_some_and(|ps| attr.project_ids.iter().any(|p| ps.contains(p))));
        if !hit {
            return false;
        }
    }
    true
}

/// Legacy records without any project/session attribution stay visible only when the site is
/// single-project/single-session for the requested scope (or the request is unscoped).
fn legacy_site_allows(site: &SiteData, scope: &ScopeFilter) -> bool {
    if !scope.is_scoped() {
        return true;
    }
    if let Some(pid) = scope.project_id
        && (site.project_ids.len() > 1 || !site.project_ids.contains(pid))
    {
        return false;
    }
    if let Some(sid) = scope.session_id
        && (site.session_ids.len() > 1 || !site.session_ids.contains(sid))
    {
        return false;
    }
    true
}

fn endpoint_has_attribution(e: &EndpointRecord) -> bool {
    !e.project_ids.is_empty() || !e.session_ids.is_empty()
}

fn endpoint_attr_ok(site: &SiteData, e: &EndpointRecord, scope: &ScopeFilter) -> bool {
    if let Some(pid) = scope.project_id {
        let hit = e.project_ids.contains(pid)
            || e.session_ids
                .iter()
                .any(|sid| site.session_projects.get(sid).is_some_and(|ps| ps.contains(pid)));
        if !hit {
            return false;
        }
    }
    if let Some(sid) = scope.session_id {
        let hit = e.session_ids.contains(sid)
            || (e.session_ids.is_empty()
                && site
                    .session_projects
                    .get(sid)
                    .is_some_and(|ps| e.project_ids.iter().any(|p| ps.contains(p))));
        if !hit {
            return false;
        }
    }
    true
}

fn endpoint_visible_by_attribution(site: &SiteData, e: &EndpointRecord, scope: &ScopeFilter) -> bool {
    if !scope.is_scoped() {
        return true;
    }
    if endpoint_has_attribution(e) {
        return endpoint_attr_ok(site, e, scope);
    }
    legacy_site_allows(site, scope)
}

fn endpoint_in_scope(
    site: &SiteData,
    e: &EndpointRecord,
    scope: &ScopeFilter,
    visible_traffic_ids: Option<&HashSet<u64>>,
) -> bool {
    if !scope.is_scoped() {
        return true;
    }
    if endpoint_has_attribution(e) && endpoint_attr_ok(site, e, scope) {
        return true;
    }
    if !e.traffic_ids.is_empty() {
        return visible_traffic_ids
            .is_some_and(|ids| e.traffic_ids.iter().any(|id| ids.contains(id)));
    }
    if endpoint_has_attribution(e) {
        return false;
    }
    legacy_site_allows(site, scope)
}

fn script_has_attribution(s: &ScriptRecord) -> bool {
    !s.project_ids.is_empty() || !s.session_ids.is_empty()
}

fn script_in_scope(site: &SiteData, s: &ScriptRecord, scope: &ScopeFilter) -> bool {
    if !scope.is_scoped() {
        return true;
    }
    if !script_has_attribution(s) {
        return legacy_site_allows(site, scope);
    }
    if let Some(pid) = scope.project_id {
        let hit = s.project_ids.contains(pid)
            || s.session_ids
                .iter()
                .any(|sid| site.session_projects.get(sid).is_some_and(|ps| ps.contains(pid)));
        if !hit {
            return false;
        }
    }
    if let Some(sid) = scope.session_id {
        let hit = s.session_ids.contains(sid)
            || (s.session_ids.is_empty()
                && site
                    .session_projects
                    .get(sid)
                    .is_some_and(|ps| s.project_ids.iter().any(|p| ps.contains(p))));
        if !hit {
            return false;
        }
    }
    true
}

fn endpoint_record_attr(e: &EndpointRecord) -> ScopeAttribution {
    ScopeAttribution {
        project_ids: e.project_ids.clone(),
        session_ids: e.session_ids.clone(),
    }
}

fn entry_attr_map_visible(
    site: &SiteData,
    map: &BTreeMap<String, ScopeAttribution>,
    record_attr: &ScopeAttribution,
    item: &str,
    scope: &ScopeFilter,
) -> bool {
    if !scope.is_scoped() {
        return true;
    }
    if let Some(attr) = map.get(item)
        && !attr.is_empty()
    {
        return attribution_matches(site, attr, scope);
    }
    if !record_attr.is_empty() {
        return attribution_matches(site, record_attr, scope);
    }
    true
}

fn owner_visible(
    site: &SiteData,
    owner_scopes: &BTreeMap<String, ScopeAttribution>,
    record_attr: &ScopeAttribution,
    owner: &str,
    scope: &ScopeFilter,
) -> bool {
    if !scope.is_scoped() {
        return true;
    }
    if let Some(attr) = owner_scopes.get(owner)
        && !attr.is_empty()
    {
        return attribution_matches(site, attr, scope);
    }
    if !record_attr.is_empty() {
        return attribution_matches(site, record_attr, scope);
    }
    true
}

fn snippet_visible(
    site: &SiteData,
    e: &EndpointRecord,
    sn: &SnippetRecord,
    scope: &ScopeFilter,
) -> bool {
    if !scope.is_scoped() {
        return true;
    }
    let attr = ScopeAttribution {
        project_ids: sn.project_ids.clone(),
        session_ids: sn.session_ids.clone(),
    };
    if !attr.is_empty() {
        return attribution_matches(site, &attr, scope);
    }
    let record_attr = endpoint_record_attr(e);
    if !record_attr.is_empty() {
        return attribution_matches(site, &record_attr, scope);
    }
    true
}

#[derive(Default)]
struct SiteScopedMetrics {
    scripts: usize,
    third_party_scripts: usize,
    endpoints: usize,
    hidden: usize,
    unauthorized: usize,
    category_tags: BTreeMap<String, usize>,
}

fn site_scoped_metrics(site: &SiteData, scope: &ScopeFilter) -> SiteScopedMetrics {
    if !scope.is_scoped() {
        return SiteScopedMetrics {
            scripts: site.scripts.len(),
            third_party_scripts: site.scripts.values().filter(|sc| sc.third_party).count(),
            endpoints: site.visible_endpoint_count(),
            hidden: site.hidden_count(),
            unauthorized: site.unauthorized_count(),
            category_tags: site.endpoint_tag_counts(),
        };
    }
    let scripts: Vec<&ScriptRecord> = site
        .scripts
        .values()
        .filter(|s| script_in_scope(site, s, scope))
        .collect();
    let mut metrics = SiteScopedMetrics {
        scripts: scripts.len(),
        third_party_scripts: scripts.iter().filter(|s| s.third_party).count(),
        ..SiteScopedMetrics::default()
    };
    for e in site.endpoints.values() {
        if e.asset || !endpoint_visible_by_attribution(site, e, scope) {
            continue;
        }
        metrics.endpoints += 1;
        if !e.from_traffic {
            metrics.hidden += 1;
        }
        if endpoint_unauthorized(e) {
            metrics.unauthorized += 1;
        }
        *metrics.category_tags.entry(site.endpoint_tag_of(e)).or_insert(0) += 1;
    }
    metrics
}

fn script_node_value_scoped(site: &SiteData, s: &ScriptRecord, scope: Option<&ScopeFilter>) -> Value {
    let scoped = scope.filter(|sc| sc.is_scoped());
    let (non_asset, asset_cnt) = match scoped {
        None => site.script_counts(s),
        Some(sc) => {
            let mut non_asset = 0usize;
            let mut asset = 0usize;
            for k in &s.owned_ep_keys {
                if let Some(ep) = site.endpoints.get(k)
                    && endpoint_visible_by_attribution(site, ep, &sc)
                {
                    if ep.asset {
                        asset += 1;
                    } else {
                        non_asset += 1;
                    }
                }
            }
            (non_asset, asset)
        }
    };
    let hidden = match scoped {
        None => site.script_hidden_count(s),
        Some(sc) => s
            .owned_ep_keys
            .iter()
            .filter_map(|k| site.endpoints.get(k))
            .filter(|e| {
                !e.asset && !e.from_traffic && endpoint_visible_by_attribution(site, e, &sc)
            })
            .count(),
    };
    let record_attr = ScopeAttribution {
        project_ids: s.project_ids.clone(),
        session_ids: s.session_ids.clone(),
    };
    let owners: Vec<String> = s
        .owners
        .iter()
        .filter(|o| {
            scoped.is_none_or(|sc| owner_visible(site, &s.owner_scopes, &record_attr, o.as_str(), sc))
        })
        .cloned()
        .collect();
    let mut stats = base_stats();
    stats["scripts"] = json!(1);
    stats["endpoints"] = json!(non_asset);
    stats["hidden"] = json!(hidden);
    stats["size_bytes"] = json!(s.size_bytes);
    stats["child_count"] = json!(non_asset);
    let script_path = path_from_full_url(&s.script_url);
    json!({
        "id": s.node_id,
        "kind": "script",
        "parent_id": site.node_id,
        "label": s.filename,
        "title": s.script_url,
        "url": s.script_url,
        "path": script_path,
        "stats": stats,
        "browser": null,
        "script": {
            "script_id": s.node_id,
            "traffic_id": s.traffic_id,
            "size_bytes": s.size_bytes,
            "truncated": s.truncated,
            "third_party": s.third_party,
            "sourcemap": s.sourcemap,
            "endpoint_count": non_asset,
            "asset_count": asset_cnt,
            "owners": owners,
        },
        "endpoint": null,
    })
}

/// Build an endpoint node with an optional set of traffic ids visible under the request scope.
/// When present, only ids in the set are emitted (newest first), matching the scope applied by
/// `detail_json_scoped`; `None` keeps the unscoped behavior. `scope` additionally
/// filters JS/traffic metadata fields (query keys, param hints, owners) by project/session.
fn endpoint_node_value_scoped(
    site: &SiteData,
    e: &EndpointRecord,
    parent_id: &str,
    visible_traffic_ids: Option<&HashSet<u64>>,
    scope: Option<ScopeFilter>,
) -> Value {
    let scoped = scope.filter(|sc| sc.is_scoped());
    let record_attr = endpoint_record_attr(e);
    let mut methods: BTreeSet<String> = e.methods.clone();
    if methods.is_empty()
        && let Some(m) = &e.inferred_method
    {
        methods.insert(m.clone());
    }
    let sources: Vec<&str> = match (e.from_js, e.from_traffic) {
        (true, true) => vec!["js", "traffic"],
        (true, false) => vec!["js"],
        (false, true) => vec!["traffic"],
        (false, false) => Vec::new(),
    };
    let cross_origin = e.resolved_origin != site.origin;
    // Newest traffic first so UI actions that pick `traffic_ids[0]` (replay / cURL export)
    // use the most recent observation, matching `detail.traffic_samples` ordering.
    let mut traffic_ids = e.traffic_ids.clone();
    if let Some(visible) = visible_traffic_ids {
        traffic_ids.retain(|id| visible.contains(id));
    }
    traffic_ids.sort_unstable_by(|a, b| b.cmp(a));
    let query_keys: Vec<String> = e
        .query_keys
        .iter()
        .filter(|k| {
            scoped.is_none_or(|sc| {
                entry_attr_map_visible(site, &e.query_key_scopes, &record_attr, k.as_str(), &sc)
            })
        })
        .take(30)
        .cloned()
        .collect();
    let param_hints: Vec<String> = e
        .param_hints
        .iter()
        .filter(|h| {
            scoped.is_none_or(|sc| {
                entry_attr_map_visible(site, &e.param_hint_scopes, &record_attr, h.as_str(), &sc)
            })
        })
        .take(10)
        .cloned()
        .collect();
    let owners: Vec<String> = e
        .owners
        .iter()
        .filter(|o| {
            scoped.is_none_or(|sc| owner_visible(site, &e.owner_scopes, &record_attr, o.as_str(), &sc))
        })
        .take(20)
        .cloned()
        .collect();
    let mut stats = base_stats();
    stats["child_count"] = json!(e.js_set.len());
    json!({
        "id": e.node_id,
        "kind": "endpoint",
        "parent_id": parent_id,
        "label": e.path,
        "title": e.resolved_url,
        "url": e.resolved_url,
        "path": e.path,
        "stats": stats,
        "browser": null,
        "script": null,
        "endpoint": {
            "methods": methods.into_iter().collect::<Vec<_>>(),
            "sources": sources,
            "hidden": !e.from_traffic,
            "query_keys": query_keys,
            "last_status": e.last_status,
            "statuses": e.statuses.iter().copied().collect::<Vec<_>>(),
            "param_hints": param_hints,
            "confidence": e.confidence,
            "asset": e.asset,
            "cross_origin": cross_origin,
            "traffic_ids": traffic_ids,
            "js_count": e.js_set.len(),
            "owners": owners,
            "category_tag": site.endpoint_tag_of(e),
            "base_inferred": site.endpoint_base_inferred(e),
        },
    })
}

fn traffic_sample_value(s: &crate::traffic::TrafficSummary) -> Value {
    json!({
        "id": s.id,
        "method": s.method,
        "url": s.url,
        "status": s.status,
        "time": s.time,
        "mime": s.mime,
        "duration_ms": s.duration_ms,
    })
}

/// Whether a traffic entry belongs to the requested detail scope (direct `project_id` /
/// `session_id` attribution, matching the traffic API filters).
fn traffic_summary_in_scope(
    s: &crate::traffic::TrafficSummary,
    project_id: Option<&str>,
    session_id: Option<&str>,
) -> bool {
    if let Some(pid) = project_id
        && s.project_id.as_deref() != Some(pid)
    {
        return false;
    }
    if let Some(sid) = session_id
        && s.session_id.as_deref() != Some(sid)
    {
        return false;
    }
    true
}

/// Visible traffic ids for a `children`/`tree` request scope. Returns `None` when the request
/// carries no scope (unfiltered behavior). The project filter comes from `project_id`; a
/// session scope applies when `browser_instance` names one of the site's sessions (the request
/// selector may be a session id or a browser instance key). Matching entries must satisfy both,
/// mirroring `detail_json_scoped` so endpoint `traffic_ids` never point at another project's
/// traffic on a shared site.
fn scoped_traffic_visibility(
    traffic: &TrafficStore,
    site: &SiteData,
    project_id: Option<&str>,
    browser_instance: &str,
) -> Option<HashSet<u64>> {
    let project_f = project_id.map(str::trim).filter(|p| !p.is_empty());
    let bi = browser_instance.trim();
    let session_f = (!bi.is_empty() && site.session_ids.contains(bi)).then_some(bi);
    if project_f.is_none() && session_f.is_none() {
        return None;
    }
    let filter = crate::traffic::TrafficFilter {
        project_id: project_f.map(str::to_string),
        session_id: session_f.map(str::to_string),
        limit: usize::MAX,
        ..crate::traffic::TrafficFilter::default()
    };
    Some(traffic.query(&filter).into_iter().map(|s| s.id).collect())
}

/// Allowed semantic endpoint tags (plus `all` / empty meaning no filter).
pub const CATEGORY_TAGS: [&str; 9] = [
    "list", "get", "add", "update", "delete", "export", "upload", "auth", "other",
];

/// Validate/normalize a `category_tag` filter parameter (`None` / empty / `all` → `None`).
pub fn validate_category_tag_filter(raw: Option<&str>) -> Result<Option<String>, String> {
    let Some(raw) = raw else { return Ok(None) };
    let t = raw.trim();
    if t.is_empty() || t.eq_ignore_ascii_case("all") {
        return Ok(None);
    }
    let lower = t.to_ascii_lowercase();
    if CATEGORY_TAGS.contains(&lower.as_str()) {
        Ok(Some(lower))
    } else {
        Err(format!(
            "invalid `category_tag` `{raw}` (expected one of: all, list, get, add, update, delete, export, upload, auth, other)"
        ))
    }
}

/// Alias for [`validate_category_tag_filter`].
pub fn normalize_category_tag_filter(raw: Option<&str>) -> Result<Option<String>, String> {
    validate_category_tag_filter(raw)
}

fn pass_ep_filters(
    site: &SiteData,
    e: &EndpointRecord,
    q: Option<&str>,
    source: &str,
    include_assets: bool,
    category_filter: Option<&str>,
) -> bool {
    if e.asset && !include_assets {
        return false;
    }
    match source {
        "js_only" if !(e.from_js && !e.from_traffic) => return false,
        "requested_only" if !e.from_traffic => return false,
        _ => {}
    }
    if let Some(want) = category_filter
        && !want.is_empty()
        && site.endpoint_tag_of(e) != want
    {
        return false;
    }
    if let Some(ql) = q.map(str::trim).filter(|s| !s.is_empty()) {
        let ql = ql.to_ascii_lowercase();
        let hit = e.path.to_ascii_lowercase().contains(&ql)
            || e.resolved_url.to_ascii_lowercase().contains(&ql);
        if !hit {
            return false;
        }
    }
    true
}

fn validate_source_param(raw: &str) -> Result<(), String> {
    match raw.trim() {
        "all" | "js_only" | "requested_only" => Ok(()),
        other => Err(format!(
            "invalid `source` `{other}` (expected one of: all, js_only, requested_only)"
        )),
    }
}

fn paginated_json(
    nodes: Vec<Value>,
    total: usize,
    offset: usize,
    limit: usize,
    enabled: bool,
) -> Value {
    let n = nodes.len();
    let has_more = offset.saturating_add(n) < total;
    let next_offset = if has_more { offset.saturating_add(n) } else { total };
    json!({
        "ok": true,
        "enabled": enabled,
        "nodes": nodes,
        "total": total,
        "offset": offset,
        "limit": limit,
        "has_more": has_more,
        "next_offset": next_offset,
    })
}

const RISK_KEYS: [&str; 7] = ["write", "upload", "export", "auth", "admin", "read", "other"];

fn primary_risk_category(path: &str) -> &'static str {
    let p = path.to_ascii_lowercase();
    let hit = |words: &[&str]| words.iter().any(|w| p.contains(w));
    if hit(&[
        "save", "update", "delete", "remove", "add", "edit", "insert", "create", "batch", "drop", "truncate", "exec",
    ]) {
        return "write";
    }
    if hit(&["upload", "import", "oss", "attach", "file"]) {
        return "upload";
    }
    if hit(&["export", "download", "excel", "pdf", "word", "print"]) {
        return "export";
    }
    if hit(&["login", "logout", "auth", "token", "cas", "oauth", "sso", "sign", "pwd", "passw"]) {
        return "auth";
    }
    if hit(&["admin", "role", "permission", "menu", "right", "config", "system", "manage"]) {
        return "admin";
    }
    if hit(&["list", "query", "page", "get", "find", "search", "select", "detail", "info", "tree", "count"]) {
        return "read";
    }
    "other"
}

fn risk_index(cat: &str) -> usize {
    RISK_KEYS.iter().position(|k| *k == cat).unwrap_or(RISK_KEYS.len() - 1)
}

fn primary_risk_of_counts(counts: &[usize; 7]) -> usize {
    let mut idx = RISK_KEYS.len() - 1;
    let mut best = 0usize;
    for (i, &c) in counts.iter().enumerate() {
        if c > best {
            best = c;
            idx = i;
        }
    }
    idx
}

fn risk_counts_json(counts: &[usize; 7]) -> Value {
    let mut obj = serde_json::Map::new();
    for (i, k) in RISK_KEYS.iter().enumerate() {
        obj.insert((*k).to_string(), json!(counts[i]));
    }
    Value::Object(obj)
}

fn tree_entry_name(path: &str) -> String {
    let trimmed = path.trim_end_matches('/');
    match trimmed.rsplit('/').next() {
        Some(seg) if !seg.is_empty() => seg.to_string(),
        _ => "/".to_string(),
    }
}

fn normalize_tree_prefix(raw: &str) -> String {
    let t = raw.trim();
    if t.is_empty() || t == "/" {
        return String::new();
    }
    let mut p = String::with_capacity(t.len() + 1);
    if !t.starts_with('/') {
        p.push('/');
    }
    p.push_str(t);
    while p.len() > 1 && p.ends_with('/') {
        p.pop();
    }
    if p == "/" { String::new() } else { p }
}

fn path_under_prefix(path: &str, prefix: &str) -> bool {
    if prefix.is_empty() {
        return true;
    }
    path == prefix || (path.starts_with(prefix) && path.as_bytes().get(prefix.len()) == Some(&b'/'))
}

fn endpoint_unauthorized(e: &EndpointRecord) -> bool {
    e.statuses.iter().any(|st| *st == 401 || *st == 403)
}

#[derive(Default)]
struct TreeGroupAcc {
    count: usize,
    hidden: usize,
    requested: usize,
    unauthorized: usize,
    risk: [usize; 7],
}

impl TreeGroupAcc {
    fn add(&mut self, e: &EndpointRecord) {
        self.count += 1;
        if e.from_traffic {
            self.requested += 1;
        } else {
            self.hidden += 1;
        }
        if endpoint_unauthorized(e) {
            self.unauthorized += 1;
        }
        let idx = risk_index(primary_risk_category(&e.path));
        self.risk[idx] += 1;
    }
}

struct TreeEntry<'a> {
    is_group: bool,
    path: String,
    count: usize,
    hidden_count: usize,
    requested_count: usize,
    unauthorized_count: usize,
    risk_counts: [usize; 7],
    leaf: Option<&'a EndpointRecord>,
}

fn leaf_tree_entry<'a>(e: &'a EndpointRecord) -> TreeEntry<'a> {
    let mut risk = [0usize; 7];
    risk[risk_index(primary_risk_category(&e.path))] = 1;
    TreeEntry {
        is_group: false,
        path: e.path.clone(),
        count: 1,
        hidden_count: usize::from(!e.from_traffic),
        requested_count: usize::from(e.from_traffic),
        unauthorized_count: usize::from(endpoint_unauthorized(e)),
        risk_counts: risk,
        leaf: Some(e),
    }
}

fn tree_entry_value(
    site: &SiteData,
    entry: &TreeEntry<'_>,
    visible_traffic_ids: Option<&HashSet<u64>>,
    scope: Option<&ScopeFilter>,
) -> Value {
    let dominant = primary_risk_of_counts(&entry.risk_counts);
    if let Some(e) = entry.leaf {
        json!({
            "kind": "endpoint",
            "path": entry.path.as_str(),
            "name": tree_entry_name(&entry.path),
            "count": entry.count,
            "hidden_count": entry.hidden_count,
            "requested_count": entry.requested_count,
            "unauthorized_count": entry.unauthorized_count,
            "has_children": false,
            "risk_counts": risk_counts_json(&entry.risk_counts),
            "primary": RISK_KEYS[dominant],
            "node": endpoint_node_value_scoped(site, e, &site.node_id, visible_traffic_ids, scope.map(|s| *s)),
        })
    } else {
        json!({
            "kind": "group",
            "path": entry.path.as_str(),
            "name": tree_entry_name(&entry.path),
            "count": entry.count,
            "hidden_count": entry.hidden_count,
            "requested_count": entry.requested_count,
            "unauthorized_count": entry.unauthorized_count,
            "has_children": true,
            "risk_counts": risk_counts_json(&entry.risk_counts),
            "primary": RISK_KEYS[dominant],
            "node": Value::Null,
        })
    }
}

fn tree_response(
    enabled: bool,
    mode: &str,
    prefix: &str,
    total: usize,
    hidden_count: usize,
    entry_total: usize,
    offset: usize,
    limit: usize,
    entries: Vec<Value>,
) -> Value {
    let next_offset = offset.saturating_add(entries.len());
    let has_more = next_offset < entry_total;
    json!({
        "ok": true,
        "enabled": enabled,
        "mode": mode,
        "prefix": prefix,
        "total": total,
        "hidden_count": hidden_count,
        "entry_total": entry_total,
        "offset": offset,
        "limit": limit,
        "has_more": has_more,
        "next_offset": next_offset,
        "entries": entries,
    })
}

/// Parameters for `/api/sitemap/tree` and `site_map(action="list_groups")`.
#[derive(Debug, Clone)]
pub struct TreeParams {
    pub browser_instance: String,
    pub site: String,
    pub prefix: String,
    pub script: Option<String>,
    pub q: Option<String>,
    pub flat: bool,
    pub source: String,
    pub include_assets: bool,
    pub sort: String,
    pub offset: usize,
    pub limit: usize,
    pub project_id: Option<String>,
}

/// Parameters for `/api/sitemap/children` and internal callers.
#[derive(Debug, Clone)]
pub struct ChildrenParams {
    pub parent_kind: String,
    pub browser_instance: String,
    pub site: String,
    pub script: Option<String>,
    pub view: String,
    pub offset: usize,
    pub limit: usize,
    pub q: Option<String>,
    pub source: String,
    pub include_assets: bool,
    pub hide_third_party: bool,
    pub project_id: Option<String>,
}

/// Summary row used by overview and `site_map` tool.
#[derive(Debug, Clone)]
pub struct SiteSummary {
    pub site_key: String,
    pub origin: String,
    pub host: String,
    pub browser_instance_key: String,
    pub pages: usize,
    pub scripts: usize,
    pub third_party_scripts: usize,
    pub endpoints: usize,
    pub hidden: usize,
    pub unauthorized: usize,
    pub last_seen: u64,
}

struct ScriptIngestMeta {
    inst_key: String,
    site_origin: String,
    script_url: String,
    traffic_id: u64,
    size_bytes: u64,
    status: Option<u16>,
    time: u64,
    session_id: Option<String>,
    project_id: Option<String>,
    owner: Option<String>,
    body_truncated: bool,
}

struct IngestEp {
    resolved_origin: String,
    path: String,
    query_keys: Vec<String>,
    raw_sample: String,
    param_hints: Vec<String>,
    inferred_method: Option<String>,
    confidence: String,
    asset: bool,
    line: usize,
    column: usize,
    offset: usize,
    snippet: String,
    category_tag: String,
    base_inferred: bool,
}

impl IngestEp {
    fn from_extracted(ex: crate::sitemap::extract::ExtractedEndpoint) -> Self {
        let tag = if ex.category_tag.trim().is_empty() {
            category_tag(&ex.path, ex.inferred_method.as_deref()).to_string()
        } else {
            ex.category_tag.trim().to_ascii_lowercase()
        };
        Self {
            resolved_origin: ex.resolved_origin,
            path: ex.path,
            query_keys: ex.query_keys,
            raw_sample: ex.raw_sample,
            param_hints: ex.param_hints,
            inferred_method: ex.inferred_method.map(|m| m.trim().to_ascii_uppercase()),
            confidence: ex.confidence,
            asset: ex.asset,
            line: ex.line.max(1),
            column: ex.column.max(1),
            offset: ex.offset,
            snippet: ex.snippet,
            category_tag: tag,
            base_inferred: ex.base_inferred,
        }
    }

    fn from_intel(ep: IntelEndpoint, site_origin: &str) -> Option<Self> {
        let raw_url = ep.resolved_url.trim();
        let ep_path = ep.path.trim();
        let absolute = raw_url.starts_with("http://")
            || raw_url.starts_with("https://")
            || raw_url.starts_with("ws://")
            || raw_url.starts_with("wss://");
        let (resolved_origin, path) = if absolute {
            let origin = origin_of(raw_url).unwrap_or_else(|| site_origin.to_string());
            let url_path = path_from_full_url(raw_url);
            let path = if url_path == "/" && !ep_path.is_empty() && ep_path != "/" {
                ep_path.to_string()
            } else {
                url_path
            };
            (origin, path)
        } else {
            let p = if !ep_path.is_empty() {
                if ep_path.starts_with('/') {
                    ep_path.to_string()
                } else {
                    format!("/{ep_path}")
                }
            } else if raw_url.starts_with('/') {
                raw_url.to_string()
            } else if !raw_url.is_empty() {
                format!("/{raw_url}")
            } else {
                return None;
            };
            (site_origin.trim_end_matches('/').to_string(), p)
        };
        let path = {
            let no_frag = path.split('#').next().unwrap_or(&path);
            let no_query = no_frag.split('?').next().unwrap_or(no_frag);
            if no_query.is_empty() {
                "/".to_string()
            } else {
                no_query.to_string()
            }
        };
        if path == "/" {
            return None;
        }
        let inferred_method = ep
            .method
            .as_deref()
            .map(str::trim)
            .filter(|m| !m.is_empty())
            .map(str::to_ascii_uppercase);
        let tag_raw = ep.category_tag.trim();
        let tag = if tag_raw.is_empty() {
            category_tag(&path, inferred_method.as_deref()).to_string()
        } else {
            tag_raw.to_ascii_lowercase()
        };
        let mut query_keys: Vec<String> = Vec::new();
        for k in query_keys_of(raw_url).into_iter().chain(query_keys_of(&ep.path).into_iter()) {
            if query_keys.len() >= 30 {
                break;
            }
            if !query_keys.contains(&k) {
                query_keys.push(k);
            }
        }
        let param_hints: Vec<String> = ep
            .param_hints
            .into_iter()
            .map(|h| h.trim().to_string())
            .filter(|h| !h.is_empty())
            .take(MAX_PARAM_HINTS)
            .collect();
        let snippet: String = redact_text(&ep.snippet).chars().take(240).collect();
        let confidence = if ep.confidence.trim().is_empty() {
            "string".to_string()
        } else {
            ep.confidence.trim().to_string()
        };
        Some(Self {
            resolved_origin,
            path,
            query_keys,
            raw_sample: String::new(),
            param_hints,
            inferred_method,
            confidence,
            asset: ep.asset,
            line: ep.line.max(1),
            column: 1,
            offset: 0,
            snippet,
            category_tag: tag,
            base_inferred: ep.base_inferred,
        })
    }
}

/// Shared in-memory roadmap store attached to [`BrowserPool`].
pub struct SiteMapStore {
    pub config: SitemapConfig,
    pub enabled: bool,
    pub traffic: Arc<TrafficStore>,
    inner: RwLock<IndexInner>,
    processed_traffic: Mutex<HashSet<u64>>,
    persist_known: Mutex<BTreeSet<PathBuf>>,
    revision: AtomicU64,
    rev_tx: broadcast::Sender<u64>,
    dirty: AtomicBool,
}

impl std::fmt::Debug for SiteMapStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SiteMapStore")
            .field("enabled", &self.enabled)
            .field("persist", &self.config.persist)
            .field("revision", &self.revision())
            .finish()
    }
}

impl SiteMapStore {
    /// Create store, restore snapshots when `persist` is set, and (when inside a Tokio runtime)
    /// spawn the single subscription + backfill + persist task. Safe to call outside Tokio.
    pub fn new(config: SitemapConfig, traffic: Arc<TrafficStore>) -> Arc<Self> {
        let enabled = config.enabled;
        let mut inner = IndexInner::default();
        let mut known_files = BTreeSet::new();
        if config.persist {
            for ps in persist::load_all(&config.persist_dir) {
                let sk = site_map_key(&ps.browser_instance_key, &ps.origin);
                known_files.insert(persist::snapshot_path(&config.persist_dir, &ps.browser_instance_key));
                let mut site = SiteData::new(&ps.browser_instance_key, &ps.origin, ps.last_seen);
                site.session_ids = ps.session_ids;
                site.project_ids = ps.project_ids;
                site.session_projects = ps.session_projects;
                site.owners = ps.owners;
                site.page_paths = ps.page_paths;
                site.doc_count = ps.doc_count;
                site.first_seen = ps.first_seen;
                for s in ps.scripts {
                    site.scripts.insert(s.script_key.clone(), s);
                }
                for e in ps.endpoints {
                    let method = e
                        .methods
                        .iter()
                        .next()
                        .map(String::as_str)
                        .or(e.inferred_method.as_deref());
                    let tag = category_tag(&e.path, method).to_string();
                    let key = e.key.clone();
                    site.endpoints.insert(key.clone(), e);
                    site.endpoint_meta.insert(
                        key,
                        EndpointMeta {
                            category_tag: tag,
                            base_inferred: false,
                        },
                    );
                }
                inner.sites.insert(sk, site);
            }
            inner.normalize_endpoint_sites();
            inner.rebuild_locs();
        }
        let initial_rev = if inner.sites.is_empty() { 0 } else { 1 };
        let (rev_tx, _) = broadcast::channel::<u64>(16);
        let store = Arc::new(Self {
            config,
            enabled,
            traffic,
            inner: RwLock::new(inner),
            processed_traffic: Mutex::new(HashSet::new()),
            persist_known: Mutex::new(known_files),
            revision: AtomicU64::new(initial_rev),
            rev_tx,
            dirty: AtomicBool::new(false),
        });
        store.spawn_background();
        store
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub fn revision(&self) -> u64 {
        self.revision.load(Ordering::SeqCst)
    }

    pub fn subscribe_revisions(&self) -> broadcast::Receiver<u64> {
        self.rev_tx.subscribe()
    }

    fn bump_revision(&self) -> u64 {
        let r = self.revision.fetch_add(1, Ordering::SeqCst).saturating_add(1);
        let _ = self.rev_tx.send(r);
        r
    }

    fn notify_changed(&self) {
        self.dirty.store(true, Ordering::SeqCst);
        self.bump_revision();
    }

    fn is_processed(&self, id: u64) -> bool {
        self.processed_traffic
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .contains(&id)
    }

    fn spawn_background(self: &Arc<Self>) {
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let mut rx = self.traffic.subscribe();
        let weak_store: Weak<SiteMapStore> = Arc::downgrade(self);
        let weak_traffic: Weak<TrafficStore> = Arc::downgrade(&self.traffic);
        handle.spawn(async move {
            match (weak_store.upgrade(), weak_traffic.upgrade()) {
                (Some(store), Some(traffic)) => {
                    let list = traffic.summaries(5_000);
                    for s in list {
                        if s.state != TrafficState::Complete || store.is_processed(s.id) {
                            continue;
                        }
                        if let Some(d) = traffic.get(s.id) {
                            store.ingest_detail(&d);
                        }
                    }
                }
                _ => return,
            }

            let mut ticker = tokio::time::interval(Duration::from_secs(5));
            ticker.tick().await;

            loop {
                tokio::select! {
                    ev = rx.recv() => {
                        let Some(store) = weak_store.upgrade() else { break };
                        match ev {
                            Ok(e) => {
                                if e.action == "clear" {
                                    store.on_traffic_clear();
                                } else if matches!(e.action.as_str(), "new" | "update")
                                    && let Some(s) = &e.entry
                                    && s.state == TrafficState::Complete
                                    && !store.is_processed(s.id)
                                    && let Some(t) = weak_traffic.upgrade()
                                    && let Some(d) = t.get(s.id)
                                {
                                    store.ingest_detail(&d);
                                }
                            }
                            Err(broadcast::error::RecvError::Lagged(_)) => {
                                if let Some(t) = weak_traffic.upgrade() {
                                    for s in t.summaries(2_000) {
                                        if s.state != TrafficState::Complete || store.is_processed(s.id) {
                                            continue;
                                        }
                                        if let Some(d) = t.get(s.id) {
                                            store.ingest_detail(&d);
                                        }
                                    }
                                }
                            }
                            Err(broadcast::error::RecvError::Closed) => break,
                        }
                    }
                    _ = ticker.tick() => {
                        let Some(store) = weak_store.upgrade() else { break };
                        if store.config.persist && store.dirty.swap(false, Ordering::SeqCst) {
                            store.persist_now();
                        }
                    }
                }
            }
        });
    }

    fn on_traffic_clear(&self) {
        // Traffic emits `clear` both for a full clear and as the head of a project-scoped
        // reset sequence (`clear` followed by `update` for every remaining entry). Reconcile
        // against what is still live instead of blindly wiping every project's roadmap.
        let summaries = self.traffic.summaries(usize::MAX);
        let live_ids: HashSet<u64> = summaries.iter().map(|s| s.id).collect();
        let mut live_scripts: HashMap<String, u64> = HashMap::new();
        for s in &summaries {
            if !crate::traffic::is_script_resource(s.resource_type.as_deref(), s.mime.as_deref()) {
                continue;
            }
            let url = s.url.trim().split('#').next().unwrap_or("").to_string();
            if url.is_empty() {
                continue;
            }
            live_scripts
                .entry(url)
                .and_modify(|id| {
                    if s.id > *id {
                        *id = s.id;
                    }
                })
                .or_insert(s.id);
        }
        {
            let mut g = self.inner.write().unwrap_or_else(|p| p.into_inner());
            if live_ids.is_empty() {
                g.sites.clear();
                g.node_locs.clear();
                g.last_doc_origin_by_tab.clear();
                g.last_doc_origin_by_instance.clear();
            } else {
                g.reconcile_live_traffic(&live_ids, &live_scripts);
            }
        }
        {
            let mut done = self
                .processed_traffic
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            if live_ids.is_empty() {
                done.clear();
            } else {
                // Keep already-ingested live entries deduped; dead ids can be ingested again
                // if they ever reappear. The trailing `update` events re-add any live entry
                // that was never ingested.
                done.retain(|id| live_ids.contains(id));
            }
        }
        self.notify_changed();
        if self.config.persist {
            self.persist_now();
        }
    }

    fn find_preceding_doc_origin(
        &self,
        summary: &crate::traffic::TrafficSummary,
        inst_key: &str,
        tab_id: Option<&str>,
        before_time: u64,
        require_tab: bool,
    ) -> Option<String> {
        // Use cheap summaries (no cloned response bodies): query() would clone up to 500
        // full details including multi-MB JS bodies for every traffic entry lacking an origin.
        let rows = self.traffic.summaries(5_000);
        for s in rows.iter().rev() {
            if s.resource_type.as_deref() != Some("Document") {
                continue;
            }
            if s.id == summary.id {
                continue;
            }
            if require_tab && s.tab_id.as_deref() != tab_id {
                continue;
            }
            let same_inst = instance_key_of(s) == inst_key;
            let same_session = summary.session_id.is_some() && s.session_id == summary.session_id;
            if !(same_inst || same_session) {
                continue;
            }
            if before_time > 0 && s.time > 0 && s.time > before_time {
                continue;
            }
            if let Some(o) = origin_of(&s.url) {
                return Some(o);
            }
        }
        None
    }

    /// Resolve which page site owns a script.
    ///
    /// Priority: same-tab Document origin (at/before the script time) → the script's own
    /// origin when that origin was actually visited as a Document in this instance/session →
    /// the instance's latest preceding Document origin → own origin. This avoids attributing
    /// an earlier site's script (or a script fetched without a tab id) to whichever site was
    /// most recently visited in the same browser instance.
    fn resolve_script_site_origin(
        &self,
        summary: &crate::traffic::TrafficSummary,
        inst_key: &str,
        tab_id: Option<&str>,
        script_own_origin: &str,
        time: u64,
    ) -> String {
        let session_id = summary
            .session_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let tab_key = tab_id.map(|t| format!("{inst_key}\n{t}"));
        let mut tab_candidate: Option<String> = None;
        let mut inst_candidate: Option<String> = None;
        let own_origin_known;
        {
            let g = self.inner.read().unwrap_or_else(|p| p.into_inner());
            if let Some(k) = &tab_key
                && let Some((o, t)) = g.last_doc_origin_by_tab.get(k)
                && (*t == 0 || *t <= time)
            {
                tab_candidate = Some(o.clone());
            }
            if let Some((o, t)) = g.last_doc_origin_by_instance.get(inst_key)
                && (*t == 0 || *t <= time)
            {
                inst_candidate = Some(o.clone());
            }
            own_origin_known = g.sites.values().any(|s| {
                s.origin == script_own_origin
                    && (s.browser_instance_key == inst_key
                        || session_id.is_some_and(|sid| s.session_ids.contains(sid)))
                    && (s.doc_count > 0 || !s.page_paths.is_empty())
            });
        }
        if let Some(o) = tab_candidate {
            return o;
        }
        if tab_id.is_some()
            && let Some(o) = self.find_preceding_doc_origin(summary, inst_key, tab_id, time, true)
        {
            return o;
        }
        if own_origin_known && inst_candidate.as_deref() != Some(script_own_origin) {
            return script_own_origin.to_string();
        }
        if let Some(o) = inst_candidate {
            return o;
        }
        if let Some(o) = self.find_preceding_doc_origin(summary, inst_key, None, time, false) {
            return o;
        }
        script_own_origin.to_string()
    }

    /// Ingest a completed traffic detail into the index (idempotent per `traffic id`).
    pub fn ingest_detail(&self, d: &crate::traffic::TrafficDetail) {
        if !self.enabled || d.summary.state != TrafficState::Complete {
            return;
        }
        // Hold `processed_traffic` guard for the whole synchronous ingest so that once
        // `ingest_detail` returns (or skips as already-processed), the entry is guaranteed
        // to be fully committed into `inner` (prevents concurrent backfill+manual overlap).
        // Lock order is always processed_traffic -> inner; inner code never locks processed_traffic.
        let mut done = self.processed_traffic.lock().unwrap_or_else(|p| p.into_inner());
        if !done.insert(d.summary.id) {
            return;
        }
        if done.len() > MAX_PROCESSED_TRAFFIC_IDS {
            done.clear();
        }
        // A malformed/unexpected bundle must never kill the background sitemap task: catch
        // panics per entry, log, and leave the traffic id available for later updates.
        let changed = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.ingest_detail_inner(d)
        })) {
            Ok(changed) => changed,
            Err(_) => {
                tracing::warn!(
                    traffic_id = d.summary.id,
                    url = %d.summary.url,
                    "sitemap ingest panicked; skipping this entry"
                );
                done.remove(&d.summary.id);
                false
            }
        };
        // A headers-only response (emitted early while loadingFinished is slow or never shown)
        // carries no script body yet. Keep the traffic id unprocessed so the later full-body
        // update for the same entry can still be extracted.
        let script_missing_body = crate::traffic::is_script_resource(
            d.summary.resource_type.as_deref(),
            d.summary.mime.as_deref(),
        ) && d.response.as_ref().and_then(|r| r.body.as_ref()).is_none();
        if !changed && script_missing_body {
            done.remove(&d.summary.id);
        }
        drop(done);
        if changed {
            self.notify_changed();
        }
    }

    /// Ingest a JS source obtained outside normal browser `Script` traffic (e.g. `js_analyze`
    /// local dir scan or direct fetch). Bypasses `processed_traffic` and the `source == "agent"`
    /// non-Document filter, but still respects enabled/quota/dedup by sha256.
    ///
    /// Returns the number of new/updated non-asset endpoints (0 when the same content was
    /// already ingested).
    pub fn ingest_script_source(&self, input: ScriptSourceInput) -> usize {
        if !self.enabled {
            return 0;
        }
        let script_url = input
            .script_url
            .trim()
            .split('#')
            .next()
            .unwrap_or("")
            .trim()
            .to_string();
        if script_url.is_empty() {
            return 0;
        }
        let origin_raw = input.origin.trim();
        let site_origin = if !origin_raw.is_empty() {
            if origin_raw.contains("://") {
                origin_of(origin_raw).unwrap_or_else(|| origin_raw.trim_end_matches('/').to_string())
            } else {
                origin_raw.trim_end_matches('/').to_string()
            }
        } else {
            origin_of(&script_url).unwrap_or_default()
        };
        if site_origin.is_empty() {
            return 0;
        }
        let session_id = input
            .session_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let project_id = input
            .project_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let inst_key = {
            let k = input.instance_key.trim();
            if !k.is_empty() {
                k.to_string()
            } else if let Some(sid) = &session_id {
                format!("session:{sid}")
            } else {
                "default".to_string()
            }
        };
        let meta = ScriptIngestMeta {
            inst_key,
            site_origin: site_origin.clone(),
            script_url,
            traffic_id: 0,
            size_bytes: input.source.len() as u64,
            status: None,
            time: now_unix_ms(),
            session_id,
            project_id,
            owner: None,
            body_truncated: false,
        };
        let source = input.source;
        let extra = input.extra_endpoints;
        let (changed, count) = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.ingest_script_inner(meta, source.as_bytes(), extra)
        })) {
            Ok(v) => v,
            Err(_) => {
                tracing::warn!(origin = %site_origin, "sitemap ingest_script_source panicked; skipping");
                (false, 0)
            }
        };
        if changed {
            self.notify_changed();
            if self.config.persist {
                self.persist_now();
            }
        }
        count
    }

    fn ingest_detail_inner(&self, d: &crate::traffic::TrafficDetail) -> bool {
        let s = &d.summary;
        let inst_key = instance_key_of(s);
        let url = s.url.trim();
        let rt = s.resource_type.as_deref();
        let is_script = crate::traffic::is_script_resource(rt, s.mime.as_deref());
        let is_doc = rt == Some("Document");
        // Tunnel metadata (`CONNECT host:port`) is not an endpoint/page; never ingest it.
        if s.method.trim().eq_ignore_ascii_case("CONNECT")
            || rt.is_some_and(|r| r.eq_ignore_ascii_case("CONNECT"))
        {
            return false;
        }
        // Agent-initiated traffic (`web_fetch`, bash/skill capture proxy) only contributes
        // real page documents to the sitemap; sub-resource/API/failed agent entries carry no
        // browsing context (no tab/origin chain) and would create meaningless endpoints.
        if s.source.eq_ignore_ascii_case(crate::traffic::AGENT_TRAFFIC_SOURCE) && !is_doc {
            return false;
        }
        let session_id = s
            .session_id
            .as_deref()
            .map(str::trim)
            .filter(|x| !x.is_empty())
            .map(str::to_string);
        let project_id = s
            .project_id
            .as_deref()
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .map(str::to_string);
        let tab_id = s.tab_id.as_deref().map(str::trim).filter(|x| !x.is_empty());
        let owner = s
            .owner
            .as_deref()
            .map(str::trim)
            .filter(|o| !o.is_empty())
            .map(str::to_string);
        let time = if s.time == 0 { now_unix_ms() } else { s.time };

        if is_script {
            let Some(resp) = d.response.as_ref() else { return false };
            let Some(body) = resp.body.as_ref() else { return false };
            let raw_bytes = if resp.body_encoding == BodyEncoding::Base64 {
                crate::traffic::base64_decode(body).unwrap_or_else(|_| body.as_bytes().to_vec())
            } else {
                body.as_bytes().to_vec()
            };
            let Some(script_own_origin) = origin_of(url) else {
                return false;
            };
            let site_origin = self.resolve_script_site_origin(
                s,
                &inst_key,
                tab_id,
                &script_own_origin,
                time,
            );
            let script_url = url.split('#').next().unwrap_or(url).to_string();
            let meta = ScriptIngestMeta {
                inst_key,
                site_origin,
                script_url,
                traffic_id: s.id,
                size_bytes: s.size,
                status: s.status,
                time,
                session_id,
                project_id,
                owner,
                body_truncated: resp.body_truncated,
            };
            let (changed, _count) = self.ingest_script_inner(meta, &raw_bytes, Vec::new());
            return changed;
        }
        let skip_rt = matches!(
            rt,
            Some("Image" | "Stylesheet" | "Font" | "Media" | "Manifest" | "TextTrack")
        );
        if skip_rt || url.is_empty() {
            return false;
        }
        let Some(req_origin) = origin_of(url) else {
            return false;
        };
        let path = path_from_full_url(url);
        let qkeys = query_keys_of(url);

        // Every endpoint belongs to the site of its actual request origin. Page-origin
        // tracking is only used for script attribution and Document navigation history.
        let site_origin = req_origin.clone();
        let site_key = site_map_key(&inst_key, &site_origin);
        {
            let mut g = self.inner.write().unwrap_or_else(|p| p.into_inner());
            let IndexInner {
                sites,
                node_locs,
                last_doc_origin_by_tab,
                last_doc_origin_by_instance,
            } = &mut *g;
            if is_doc {
                last_doc_origin_by_instance.insert(inst_key.clone(), (site_origin.clone(), time));
                if last_doc_origin_by_instance.len() > MAX_LAST_DOC_TABS * 2
                    && let Some(k) = last_doc_origin_by_instance.keys().next().cloned()
                {
                    last_doc_origin_by_instance.remove(&k);
                }
                if let Some(t) = tab_id {
                    last_doc_origin_by_tab
                        .insert(format!("{inst_key}\n{t}"), (site_origin.clone(), time));
                    if last_doc_origin_by_tab.len() > MAX_LAST_DOC_TABS
                        && let Some(k) = last_doc_origin_by_tab.keys().next().cloned()
                    {
                        last_doc_origin_by_tab.remove(&k);
                    }
                }
            }

            let site = sites
                .entry(site_key.clone())
                .or_insert_with(|| SiteData::new(&inst_key, &site_origin, time));
            site.touch_meta(time, &session_id, &owner);
            site.push_project(project_id.as_deref());
            site.push_session_project(&session_id, project_id.as_deref());
            node_locs.insert(
                site.node_id.clone(),
                NodeLocator::Site { site_key: site_key.clone() },
            );
            if is_doc {
                site.doc_count += 1;
                if site.page_paths.len() < 5_000 {
                    site.page_paths.insert(path.clone());
                }
            }
            let ep_key = format!("{req_origin}{path}");
            if !site.endpoints.contains_key(&ep_key) {
                let ep = EndpointRecord::new(
                    &site.node_id,
                    &site_origin,
                    &inst_key,
                    &req_origin,
                    &path,
                    time,
                );
                node_locs.insert(
                    ep.node_id.clone(),
                    NodeLocator::Endpoint {
                        site_key: site_key.clone(),
                        ep_key: ep_key.clone(),
                    },
                );
                site.endpoints.insert(ep_key.clone(), ep);
            }
            if let Some(ep) = site.endpoints.get_mut(&ep_key) {
                ep.from_traffic = true;
                ep.confidence = "traffic".to_string();
                if !s.method.trim().is_empty() {
                    ep.methods.insert(s.method.trim().to_ascii_uppercase());
                }
                if let Some(st) = s.status {
                    ep.statuses.insert(st);
                    ep.last_status = Some(st);
                }
                ep.last_seen = ep.last_seen.max(time);
                ep.first_seen = ep.first_seen.min(time);
                ep.push_project(project_id.as_deref());
                ep.note_query_keys(&qkeys, project_id.as_deref(), session_id.as_deref());
                ep.push_owner_scoped(&owner, project_id.as_deref(), session_id.as_deref());
                ep.push_session(&session_id);
                if !ep.traffic_ids.contains(&s.id) {
                    ep.traffic_ids.push(s.id);
                    if ep.traffic_ids.len() > MAX_TRAFFIC_IDS_PER_EP {
                        let excess = ep.traffic_ids.len() - MAX_TRAFFIC_IDS_PER_EP;
                        ep.traffic_ids.drain(0..excess);
                    }
                }
            }
            let traffic_method = if s.method.trim().is_empty() {
                None
            } else {
                Some(s.method.trim().to_ascii_uppercase())
            };
            let traffic_tag = category_tag(&path, traffic_method.as_deref()).to_string();
            site.merge_endpoint_meta(&ep_key, &traffic_tag, false);
        }
        {
            let mut g = self.inner.write().unwrap_or_else(|p| p.into_inner());
            g.enforce_quotas(
                &site_key,
                self.config.max_endpoints_per_site,
                self.config.max_scripts_per_site,
            );
            g.enforce_global_quota(GLOBAL_MAX_ENDPOINTS);
        }
        true
    }

    /// Shared script ingest path used by both `ingest_detail` (browser Script traffic) and
    /// `ingest_script_source` (external JS sources). Dedup key is
    /// `(script_key, body_sha256, truncated)`.
    fn ingest_script_inner(
        &self,
        meta: ScriptIngestMeta,
        raw_bytes: &[u8],
        extra: Vec<IntelEndpoint>,
    ) -> (bool, usize) {
        let full_len = raw_bytes.len();
        let body_sha256 = sha256_hex(raw_bytes);
        let cap = self.config.max_script_bytes.max(1);
        let capped = raw_bytes.len() > cap;
        let slice = if capped { &raw_bytes[..cap] } else { raw_bytes };
        let text = String::from_utf8_lossy(slice).into_owned();
        let site_origin = meta.site_origin.trim().trim_end_matches('/').to_string();
        if site_origin.is_empty() {
            return (false, 0);
        }
        let script_url = meta
            .script_url
            .trim()
            .split('#')
            .next()
            .unwrap_or("")
            .trim()
            .to_string();
        if script_url.is_empty() {
            return (false, 0);
        }
        let (extracted, sourcemap) = extract(&text, &site_origin);
        let mut ingest_eps: Vec<IngestEp> = extracted.into_iter().map(IngestEp::from_extracted).collect();
        for ep in extra {
            if let Some(n) = IngestEp::from_intel(ep, &site_origin) {
                ingest_eps.push(n);
            }
        }
        let third_party = is_third_party_script(&script_url, &site_origin);
        let script_key = format!("{site_origin}\n{script_url}");
        let node_id = format!("js_{}", hash16_hex(&script_key));
        let filename = crate::sitemap::normalize::script_filename(&script_url);
        let truncated_flag = meta.body_truncated || capped;
        let size_bytes = if meta.size_bytes > 0 { meta.size_bytes } else { full_len as u64 };
        let site_key = site_map_key(&meta.inst_key, &site_origin);
        let mut touched_site_keys: BTreeSet<String> = BTreeSet::new();
        touched_site_keys.insert(site_key.clone());
        let touched_non_asset;
        {
            let mut g = self.inner.write().unwrap_or_else(|p| p.into_inner());
            let page_node_id = {
                let site = g
                    .sites
                    .entry(site_key.clone())
                    .or_insert_with(|| SiteData::new(&meta.inst_key, &site_origin, meta.time));
                site.touch_meta(meta.time, &meta.session_id, &meta.owner);
                site.push_project(meta.project_id.as_deref());
                site.push_session_project(&meta.session_id, meta.project_id.as_deref());
                site.node_id.clone()
            };
            g.node_locs.insert(
                page_node_id,
                NodeLocator::Site { site_key: site_key.clone() },
            );

            if let Some(old) = g
                .sites
                .get(&site_key)
                .and_then(|site| site.scripts.get(&script_key))
                && old.body_sha256 == body_sha256
                && old.truncated == truncated_flag
            {
                let owned_keys = old.owned_ep_keys.clone();
                if let Some(m) = g
                    .sites
                    .get_mut(&site_key)
                    .and_then(|site| site.scripts.get_mut(&script_key))
                {
                    m.traffic_id = meta.traffic_id;
                    m.last_seen = m.last_seen.max(meta.time);
                    m.status = meta.status.or(m.status);
                    if let Some(sid) = &meta.session_id {
                        m.session_ids.insert(sid.clone());
                    }
                    if let Some(pid) = meta.project_id.as_deref().map(str::trim).filter(|p| !p.is_empty()) {
                        m.project_ids.insert(pid.to_string());
                    }
                    if let Some(o) = &meta.owner {
                        if m.owners.len() < MAX_OWNERS {
                            m.owners.insert(o.clone());
                        }
                        m.owner_scopes.entry(o.clone()).or_default().record(
                            meta.project_id.as_deref(),
                            meta.session_id.as_deref(),
                        );
                    }
                }
                for ek in &owned_keys {
                    for s in g.sites.values_mut() {
                        if s.browser_instance_key == meta.inst_key
                            && s.endpoints.contains_key(ek)
                        {
                            s.touch_meta(meta.time, &meta.session_id, &meta.owner);
                            s.push_project(meta.project_id.as_deref());
                            s.push_session_project(&meta.session_id, meta.project_id.as_deref());
                            if let Some(ep) = s.endpoints.get_mut(ek) {
                                ep.push_project(meta.project_id.as_deref());
                                ep.push_session(&meta.session_id);
                                ep.push_owner_scoped(
                                    &meta.owner,
                                    meta.project_id.as_deref(),
                                    meta.session_id.as_deref(),
                                );
                                ep.attribute_existing_metadata(
                                    meta.project_id.as_deref(),
                                    meta.session_id.as_deref(),
                                    &node_id,
                                );
                            }
                        }
                    }
                }
                return (false, 0);
            }

            // Clean old script references before merging new extraction (across all origin
            // sites this script previously touched).
            let prev_script = g
                .sites
                .get_mut(&site_key)
                .and_then(|site| site.scripts.remove(&script_key));
            if let Some(old) = &prev_script {
                g.node_locs.remove(&old.node_id);
                g.cleanup_script_endpoints(
                    &meta.inst_key,
                    &old.node_id,
                    &old.owned_ep_keys,
                    Some(&node_id),
                );
            }

            let mut owned = BTreeSet::new();
            let mut touched_keys: BTreeSet<String> = BTreeSet::new();
            for ex in ingest_eps {
                let ep_origin = ex.resolved_origin.trim().trim_end_matches('/').to_string();
                let ep_origin = if ep_origin.is_empty() {
                    site_origin.clone()
                } else {
                    ep_origin
                };
                let ep_key = format!("{}{}", ep_origin, ex.path);
                owned.insert(ep_key.clone());
                touched_keys.insert(ep_key.clone());
                let target_site_key = site_map_key(&meta.inst_key, &ep_origin);
                touched_site_keys.insert(target_site_key.clone());
                let target_node_id = {
                    let target = g
                        .sites
                        .entry(target_site_key.clone())
                        .or_insert_with(|| SiteData::new(&meta.inst_key, &ep_origin, meta.time));
                    target.touch_meta(meta.time, &meta.session_id, &meta.owner);
                    target.push_project(meta.project_id.as_deref());
                    target.push_session_project(&meta.session_id, meta.project_id.as_deref());
                    target.node_id.clone()
                };
                g.node_locs.insert(
                    target_node_id.clone(),
                    NodeLocator::Site { site_key: target_site_key.clone() },
                );
                let new_ep_node = {
                    let target = g
                        .sites
                        .get_mut(&target_site_key)
                        .expect("target site just ensured");
                    if !target.endpoints.contains_key(&ep_key) {
                        let mut ep = EndpointRecord::new(
                            &target_node_id,
                            &ep_origin,
                            &meta.inst_key,
                            &ep_origin,
                            &ex.path,
                            meta.time,
                        );
                        ep.asset = ex.asset;
                        let nid = ep.node_id.clone();
                        target.endpoints.insert(ep_key.clone(), ep);
                        Some(nid)
                    } else {
                        None
                    }
                };
                if let Some(nid) = new_ep_node {
                    g.node_locs.insert(
                        nid,
                        NodeLocator::Endpoint {
                            site_key: target_site_key.clone(),
                            ep_key: ep_key.clone(),
                        },
                    );
                }
                let Some(target) = g.sites.get_mut(&target_site_key) else { continue };
                {
                    let Some(ep) = target.endpoints.get_mut(&ep_key) else { continue };
                    ep.from_js = true;
                    ep.js_set.insert(node_id.clone());
                    ep.last_seen = ep.last_seen.max(meta.time);
                    ep.first_seen = ep.first_seen.min(meta.time);
                    ep.push_project(meta.project_id.as_deref());
                    if conf_rank(&ex.confidence) >= conf_rank(&ep.confidence) && !ep.from_traffic {
                        ep.confidence = ex.confidence.clone();
                    }
                    if let Some(m) = &ex.inferred_method {
                        ep.inferred_method = Some(m.clone());
                        ep.methods.insert(m.clone());
                    }
                    ep.note_raw_sample(
                        &ex.raw_sample,
                        meta.project_id.as_deref(),
                        meta.session_id.as_deref(),
                    );
                    ep.note_query_keys(
                        &ex.query_keys,
                        meta.project_id.as_deref(),
                        meta.session_id.as_deref(),
                    );
                    ep.push_owner_scoped(
                        &meta.owner,
                        meta.project_id.as_deref(),
                        meta.session_id.as_deref(),
                    );
                    ep.push_session(&meta.session_id);
                    for h in &ex.param_hints {
                        ep.note_param_hint(
                            h,
                            meta.project_id.as_deref(),
                            meta.session_id.as_deref(),
                        );
                    }
                    if let Some(existing) = ep
                        .snippets
                        .iter_mut()
                        .find(|sn| sn.script_node_id == node_id)
                    {
                        if let Some(pid) = meta
                            .project_id
                            .as_deref()
                            .map(str::trim)
                            .filter(|p| !p.is_empty())
                        {
                            existing.project_ids.insert(pid.to_string());
                        }
                        if let Some(sid) = meta.session_id.as_deref() {
                            existing.session_ids.insert(sid.to_string());
                        }
                    } else if ep.snippets.len() < MAX_SNIPPETS {
                        let mut sn = SnippetRecord {
                            script_node_id: node_id.clone(),
                            script_url: script_url.clone(),
                            snippet: ex.snippet.chars().take(240).collect(),
                            line: ex.line,
                            column: ex.column,
                            offset: ex.offset,
                            inferred_method: ex.inferred_method.clone(),
                            project_ids: BTreeSet::new(),
                            session_ids: BTreeSet::new(),
                        };
                        if let Some(pid) = meta
                            .project_id
                            .as_deref()
                            .map(str::trim)
                            .filter(|p| !p.is_empty())
                        {
                            sn.project_ids.insert(pid.to_string());
                        }
                        if let Some(sid) = meta.session_id.as_deref() {
                            sn.session_ids.insert(sid.to_string());
                        }
                        ep.snippets.push(sn);
                    }
                }
                target.merge_endpoint_meta(&ep_key, &ex.category_tag, ex.base_inferred);
            }
            touched_non_asset = touched_keys
                .iter()
                .filter(|k| {
                    g.sites
                        .values()
                        .filter(|s| s.browser_instance_key == meta.inst_key)
                        .any(|s| s.endpoints.get(*k).is_some_and(|e| !e.asset))
                })
                .count();

            let mut merged_owners = prev_script
                .as_ref()
                .map(|p| p.owners.clone())
                .unwrap_or_default();
            if let Some(o) = meta.owner.as_deref().map(str::trim).filter(|o| !o.is_empty())
                && merged_owners.len() < MAX_OWNERS
            {
                merged_owners.insert(o.to_string());
            }
            let mut session_ids = prev_script
                .as_ref()
                .map(|p| p.session_ids.clone())
                .unwrap_or_default();
            if let Some(sid) = &meta.session_id {
                session_ids.insert(sid.clone());
            }
            let mut project_ids = prev_script
                .as_ref()
                .map(|p| p.project_ids.clone())
                .unwrap_or_default();
            if let Some(pid) = meta
                .project_id
                .as_deref()
                .map(str::trim)
                .filter(|p| !p.is_empty())
            {
                project_ids.insert(pid.to_string());
            }
            let mut owner_scopes = prev_script
                .as_ref()
                .map(|p| p.owner_scopes.clone())
                .unwrap_or_default();
            if let Some(o) = meta
                .owner
                .as_deref()
                .map(str::trim)
                .filter(|o| !o.is_empty())
            {
                owner_scopes.entry(o.to_string()).or_default().record(
                    meta.project_id.as_deref(),
                    meta.session_id.as_deref(),
                );
            }
            let first_seen = prev_script
                .as_ref()
                .map(|p| p.first_seen.min(meta.time))
                .unwrap_or(meta.time);

            let rec = ScriptRecord {
                script_key: script_key.clone(),
                node_id: node_id.clone(),
                script_url,
                filename,
                site_origin: site_origin.clone(),
                browser_instance_key: meta.inst_key.clone(),
                traffic_id: meta.traffic_id,
                size_bytes,
                body_sha256,
                truncated: truncated_flag,
                status: meta.status,
                third_party,
                sourcemap,
                extracted_count: 0,
                asset_count: 0,
                last_seen: meta.time,
                first_seen,
                owners: merged_owners,
                session_ids,
                owned_ep_keys: owned,
                project_ids,
                owner_scopes,
            };
            g.node_locs.insert(
                rec.node_id.clone(),
                NodeLocator::Script {
                    site_key: site_key.clone(),
                    script_key: script_key.clone(),
                },
            );
            if let Some(site) = g.sites.get_mut(&site_key) {
                site.scripts.insert(script_key.clone(), rec);
            }
            g.refresh_script_counts(&site_key);
        }
        {
            let mut g = self.inner.write().unwrap_or_else(|p| p.into_inner());
            for sk in &touched_site_keys {
                g.enforce_quotas(
                    sk,
                    self.config.max_endpoints_per_site,
                    self.config.max_scripts_per_site,
                );
            }
            g.enforce_global_quota(GLOBAL_MAX_ENDPOINTS);
        }
        (true, touched_non_asset)
    }

    fn build_persist_groups(&self) -> Vec<(String, Vec<PersistSite>)> {
        let g = self.inner.read().unwrap_or_else(|p| p.into_inner());
        let mut grouped: HashMap<String, Vec<PersistSite>> = HashMap::new();
        for site in g.sites.values() {
            grouped
                .entry(site.browser_instance_key.clone())
                .or_default()
                .push(site.to_persist());
        }
        grouped.into_iter().collect()
    }

    /// Write current snapshots to disk (best effort; only touches files it manages).
    pub fn persist_now(&self) {
        if !self.config.persist {
            return;
        }
        let groups = self.build_persist_groups();
        let dir = self.config.persist_dir.clone();
        let mut known = self.persist_known.lock().unwrap_or_else(|p| p.into_inner());
        if let Err(err) = persist::write_grouped(&dir, &groups, &mut known) {
            tracing::warn!(path = %dir.display(), %err, "failed to persist sitemap snapshots");
        }
    }

    fn site_in_scope(
        pool: Option<&BrowserPool>,
        site: &SiteData,
        browser_instance: Option<&str>,
        session_id: Option<&str>,
    ) -> bool {
        if let Some(bi) = browser_instance.map(str::trim).filter(|s| !s.is_empty()) {
            return site.browser_instance_key == bi
                || site.session_ids.contains(bi)
                || pool
                    .and_then(|p| p.find_by_key(&site.browser_instance_key))
                    .is_some_and(|inst| inst.key == bi || inst.session_id.as_deref() == Some(bi));
        }
        if let Some(sid) = session_id.map(str::trim).filter(|s| !s.is_empty()) {
            return site.session_ids.contains(sid) || site.browser_instance_key == sid;
        }
        true
    }

    fn site_in_project(site: &SiteData, project_id: Option<&str>) -> bool {
        project_id
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .is_none_or(|pid| site.project_ids.contains(pid))
    }

    /// When both `session_id` and `project_id` are given, require the session to have actually
    /// been observed together with that project on this site. Prevents a cross-project session
    /// deep link from leaking a site shared by several projects. Legacy sites without per-session
    /// project mappings fall back to plain set membership.
    fn site_matches_session_project(
        site: &SiteData,
        session_id: Option<&str>,
        project_id: Option<&str>,
    ) -> bool {
        let sid = session_id.map(str::trim).filter(|s| !s.is_empty());
        let pid = project_id.map(str::trim).filter(|p| !p.is_empty());
        let (Some(sid), Some(pid)) = (sid, pid) else {
            return true;
        };
        match site.session_projects.get(sid) {
            Some(projects) => projects.contains(pid),
            None => site.session_ids.contains(sid) && site.project_ids.contains(pid),
        }
    }

    /// Same guard when a session id is passed through `browser_instance` (children/tree and the
    /// `site_map` tool do this). If the value is an instance key rather than a known session id,
    /// no extra restriction is applied.
    fn site_matches_browser_session_project(
        site: &SiteData,
        browser_instance: Option<&str>,
        project_id: Option<&str>,
    ) -> bool {
        let bi = browser_instance.map(str::trim).filter(|s| !s.is_empty());
        let pid = project_id.map(str::trim).filter(|p| !p.is_empty());
        let (Some(bi), Some(pid)) = (bi, pid) else {
            return true;
        };
        if !site.session_ids.contains(bi) {
            return true;
        }
        site.session_projects
            .get(bi)
            .is_none_or(|projects| projects.contains(pid))
    }

    /// Summaries scoped by `browser_instance` / `session_id` / `site` and optional
    /// `project_id` (`site.project_ids` membership).
    pub fn site_summaries(
        &self,
        browser_instance: Option<&str>,
        session_id: Option<&str>,
        site_filter: Option<&str>,
    ) -> Vec<SiteSummary> {
        self.site_summaries_filtered(browser_instance, session_id, site_filter, None)
    }

    /// [`SiteMapStore::site_summaries`] restricted to sites visited by `project_id`.
    pub fn site_summaries_filtered(
        &self,
        browser_instance: Option<&str>,
        session_id: Option<&str>,
        site_filter: Option<&str>,
        project_id: Option<&str>,
    ) -> Vec<SiteSummary> {
        if !self.enabled {
            return Vec::new();
        }
        let g = self.inner.read().unwrap_or_else(|p| p.into_inner());
        let mut out: Vec<SiteSummary> = g
            .sites
            .values()
            .filter(|s| Self::site_in_scope(None, s, browser_instance, session_id))
            .filter(|s| Self::site_in_project(s, project_id))
            .filter(|s| Self::site_matches_session_project(s, session_id, project_id))
            .filter(|s| Self::site_matches_browser_session_project(s, browser_instance, project_id))
            .filter(|s| {
                site_filter
                    .map(str::trim)
                    .filter(|x| !x.is_empty())
                    .is_none_or(|sf| site_matches_param(s, sf))
            })
            .map(|s| {
                let scope = scope_filter_from(s, project_id, browser_instance, session_id);
                let metrics = site_scoped_metrics(s, &scope);
                SiteSummary {
                    site_key: s.key.clone(),
                    origin: s.origin.clone(),
                    host: s.host.clone(),
                    browser_instance_key: s.browser_instance_key.clone(),
                    pages: s.page_count(),
                    scripts: metrics.scripts,
                    third_party_scripts: metrics.third_party_scripts,
                    endpoints: metrics.endpoints,
                    hidden: metrics.hidden,
                    unauthorized: metrics.unauthorized,
                    last_seen: s.last_seen,
                }
            })
            .collect();
        out.sort_by(|a, b| b.last_seen.cmp(&a.last_seen).then_with(|| a.origin.cmp(&b.origin)));
        out
    }

    pub fn site_endpoints_snapshot(&self, site_key: &str) -> Vec<EndpointRecord> {
        let g = self.inner.read().unwrap_or_else(|p| p.into_inner());
        g.sites
            .get(site_key)
            .map(|s| s.endpoints.values().cloned().collect())
            .unwrap_or_default()
    }

    /// Side-table metadata snapshot for a site's endpoints: endpoint key → `(category_tag, base_inferred)`.
    pub fn site_endpoint_meta_snapshot(&self, site_key: &str) -> HashMap<String, (String, bool)> {
        let g = self.inner.read().unwrap_or_else(|p| p.into_inner());
        g.sites
            .get(site_key)
            .map(|s| {
                s.endpoints
                    .values()
                    .map(|e| {
                        (
                            e.key.clone(),
                            (s.endpoint_tag_of(e), s.endpoint_base_inferred(e)),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn site_scripts_snapshot(&self, site_key: &str) -> Vec<ScriptRecord> {
        let g = self.inner.read().unwrap_or_else(|p| p.into_inner());
        g.sites
            .get(site_key)
            .map(|s| s.scripts.values().cloned().collect())
            .unwrap_or_default()
    }

    /// Resolve best matching site map key within scope (optional `site` param).
    pub fn resolve_site_key(
        &self,
        browser_instance: Option<&str>,
        session_id: Option<&str>,
        site_filter: Option<&str>,
    ) -> Option<String> {
        self.resolve_site_key_filtered(browser_instance, session_id, site_filter, None)
    }

    /// [`SiteMapStore::resolve_site_key`] restricted to sites visited by `project_id`.
    pub fn resolve_site_key_filtered(
        &self,
        browser_instance: Option<&str>,
        session_id: Option<&str>,
        site_filter: Option<&str>,
        project_id: Option<&str>,
    ) -> Option<String> {
        if !self.enabled {
            return None;
        }
        let g = self.inner.read().unwrap_or_else(|p| p.into_inner());
        let candidates: Vec<&SiteData> = g
            .sites
            .values()
            .filter(|s| Self::site_in_scope(None, s, browser_instance, session_id))
            .filter(|s| Self::site_in_project(s, project_id))
            .filter(|s| Self::site_matches_session_project(s, session_id, project_id))
            .filter(|s| Self::site_matches_browser_session_project(s, browser_instance, project_id))
            .collect();
        best_matching_site(candidates, site_filter).map(|s| s.key.clone())
    }

    pub fn overview_json(
        &self,
        pool: &BrowserPool,
        browser_instance: Option<&str>,
        session_id: Option<&str>,
        site_filter: Option<&str>,
    ) -> Value {
        self.overview_json_filtered(pool, browser_instance, session_id, site_filter, None)
    }

    pub fn overview_json_filtered(
        &self,
        pool: &BrowserPool,
        browser_instance: Option<&str>,
        session_id: Option<&str>,
        site_filter: Option<&str>,
        project_id: Option<&str>,
    ) -> Value {
        if !self.enabled {
            return json!({
                "ok": true,
                "enabled": false,
                "browsers": [],
                "totals": { "browsers": 0, "sites": 0, "scripts": 0, "endpoints": 0, "hidden": 0 }
            });
        }

        struct BEntry {
            inst_key: String,
            sites: Vec<Value>,
            max_last: u64,
            sum_scripts: usize,
            sum_endpoints: usize,
            sum_hidden: usize,
            total_sites: usize,
            known_sid: Option<String>,
            last_used: u64,
        }
        let mut by_inst: HashMap<String, BEntry> = HashMap::new();

        {
            let g = self.inner.read().unwrap_or_else(|p| p.into_inner());
            let mut scoped: Vec<&SiteData> = g
                .sites
                .values()
                .filter(|s| Self::site_in_scope(Some(pool), s, browser_instance, session_id))
                .filter(|s| Self::site_in_project(s, project_id))
                .filter(|s| Self::site_matches_session_project(s, session_id, project_id))
                .filter(|s| Self::site_matches_browser_session_project(s, browser_instance, project_id))
                .filter(|s| {
                    site_filter
                        .map(str::trim)
                        .filter(|x| !x.is_empty())
                        .is_none_or(|sf| site_matches_param(s, sf))
                })
                .collect();
            scoped.sort_by(|a, b| b.last_seen.cmp(&a.last_seen).then_with(|| a.origin.cmp(&b.origin)));
            for s in scoped {
                let site_scope = scope_filter_from(s, project_id, browser_instance, session_id);
                let metrics = site_scoped_metrics(s, &site_scope);
                let entry = by_inst
                    .entry(s.browser_instance_key.clone())
                    .or_insert_with(|| BEntry {
                        inst_key: s.browser_instance_key.clone(),
                        sites: Vec::new(),
                        max_last: 0,
                        sum_scripts: 0,
                        sum_endpoints: 0,
                        sum_hidden: 0,
                        total_sites: 0,
                        known_sid: s.session_ids.iter().next().cloned(),
                        last_used: 0,
                    });
                entry.max_last = entry.max_last.max(s.last_seen);
                entry.sum_scripts += metrics.scripts;
                entry.sum_endpoints += metrics.endpoints;
                entry.sum_hidden += metrics.hidden;
                entry.total_sites += 1;
                entry.sites.push(json!({
                    "id": s.node_id,
                    "origin": s.origin,
                    "host": s.host,
                    "project_ids": s.project_ids.iter().cloned().collect::<Vec<_>>(),
                    "page_count": s.page_count(),
                    "script_count": metrics.scripts,
                    "third_party_scripts": metrics.third_party_scripts,
                    "endpoint_count": metrics.endpoints,
                    "hidden_count": metrics.hidden,
                    "unauthorized_count": metrics.unauthorized,
                    "category_tags": metrics.category_tags.clone(),
                    "last_seen": s.last_seen,
                }));
            }
        }

        for inst in pool.all_instances() {
            // Under a project filter, only surface instances that already own a site in that
            // project (otherwise an empty browser row would leak across projects).
            if project_id.map(str::trim).filter(|p| !p.is_empty()).is_some()
                && !by_inst.contains_key(&inst.key)
            {
                continue;
            }
            let in_scope = if let Some(bi) = browser_instance.map(str::trim).filter(|x| !x.is_empty()) {
                inst.key == bi || inst.session_id.as_deref() == Some(bi)
            } else if let Some(sid) = session_id.map(str::trim).filter(|x| !x.is_empty()) {
                inst.session_id.as_deref() == Some(sid) || inst.key == sid
            } else {
                true
            };
            if !in_scope {
                continue;
            }
            by_inst
                .entry(inst.key.clone())
                .or_insert_with(|| BEntry {
                    inst_key: inst.key.clone(),
                    sites: Vec::new(),
                    max_last: 0,
                    sum_scripts: 0,
                    sum_endpoints: 0,
                    sum_hidden: 0,
                    total_sites: 0,
                    known_sid: inst.session_id.clone(),
                    last_used: inst.manager.last_used_ms(),
                });
        }

        let mut entries: Vec<BEntry> = by_inst.into_values().collect();
        entries.sort_by(|a, b| {
            b.max_last
                .cmp(&a.max_last)
                .then_with(|| b.last_used.cmp(&a.last_used))
                .then_with(|| a.inst_key.cmp(&b.inst_key))
        });
        let mut browsers = Vec::new();
        let (mut t_sites, mut t_scripts, mut t_endpoints, mut t_hidden) = (0usize, 0usize, 0usize, 0usize);
        for e in entries {
            let (sid, bsid, running, mode) = browser_meta(Some(pool), &e.inst_key, e.known_sid);
            t_sites += e.total_sites;
            t_scripts += e.sum_scripts;
            t_endpoints += e.sum_endpoints;
            t_hidden += e.sum_hidden;
            browsers.push(json!({
                "id": browser_node_id(&e.inst_key),
                "instance_key": e.inst_key,
                "session_id": sid,
                "browser_session": bsid,
                "running": running,
                "control_mode": mode,
                "sites": e.sites,
            }));
        }
        let browsers_len = browsers.len();
        json!({
            "ok": true,
            "enabled": true,
            "browsers": browsers,
            "totals": {
                "browsers": browsers_len,
                "sites": t_sites,
                "scripts": t_scripts,
                "endpoints": t_endpoints,
                "hidden": t_hidden,
            }
        })
    }

    pub fn children_json(
        &self,
        pool: Option<&BrowserPool>,
        p: &ChildrenParams,
    ) -> Result<Value, String> {
        self.children_json_with_category_tag(pool, p, None)
    }

    /// [`SiteMapStore::children_json`] with an optional semantic `category_tag` filter.
    pub fn children_json_with_category_tag(
        &self,
        pool: Option<&BrowserPool>,
        p: &ChildrenParams,
        category_tag: Option<&str>,
    ) -> Result<Value, String> {
        let tag_filter = validate_category_tag_filter(category_tag)?;
        if p.parent_kind != "site" && p.parent_kind != "script" {
            return Err(format!(
                "invalid `parent_kind` `{}` (expected `site` or `script`)",
                p.parent_kind
            ));
        }
        if p.browser_instance.trim().is_empty() {
            return Err("`browser_instance` is required and must be non-empty".to_string());
        }
        if p.site.trim().is_empty() {
            return Err("`site` is required and must be non-empty".to_string());
        }
        if p.parent_kind == "script"
            && p.script
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .is_none()
        {
            return Err("`script` is required when `parent_kind` is `script`".to_string());
        }
        if p.view != "js" && p.view != "paths" {
            return Err(format!(
                "invalid `view` `{}` (expected `js` or `paths`)",
                p.view
            ));
        }
        validate_source_param(&p.source)?;

        let limit = p.limit.min(500);
        if !self.enabled {
            return Ok(paginated_json(Vec::new(), 0, p.offset, limit, false));
        }

        let g = self.inner.read().unwrap_or_else(|p| p.into_inner());
        let candidates: Vec<&SiteData> = g
            .sites
            .values()
            .filter(|s| Self::site_in_scope(pool, s, Some(&p.browser_instance), None))
            .filter(|s| Self::site_in_project(s, p.project_id.as_deref()))
            .filter(|s| {
                Self::site_matches_browser_session_project(
                    s,
                    Some(&p.browser_instance),
                    p.project_id.as_deref(),
                )
            })
            .collect();
        let Some(site) = best_matching_site(candidates, Some(&p.site)) else {
            return Ok(paginated_json(Vec::new(), 0, p.offset, limit, true));
        };
        let visible_traffic_ids = scoped_traffic_visibility(
            &self.traffic,
            site,
            p.project_id.as_deref(),
            &p.browser_instance,
        );
        let visible_traffic_ids = visible_traffic_ids.as_ref();
        let scope = scope_filter_from(site, p.project_id.as_deref(), Some(&p.browser_instance), None);

        if p.parent_kind == "site" && p.view != "paths" {
            let q = p
                .q
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_ascii_lowercase);
            let mut scripts: Vec<&ScriptRecord> = site
                .scripts
                .values()
                .filter(|s| script_in_scope(site, s, &scope))
                .filter(|s| !p.hide_third_party || !s.third_party)
                .filter(|s| {
                    q.as_ref().is_none_or(|ql| {
                        s.filename.to_ascii_lowercase().contains(ql.as_str())
                            || s.script_url.to_ascii_lowercase().contains(ql.as_str())
                    })
                })
                .collect();
            scripts.sort_by(|a, b| {
                a.third_party
                    .cmp(&b.third_party)
                    .then_with(|| b.last_seen.cmp(&a.last_seen))
            });
            let total = scripts.len();
            let start = p.offset.min(total);
            let end = start.saturating_add(limit).min(total);
            let nodes: Vec<Value> = scripts[start..end]
                .iter()
                .map(|s| script_node_value_scoped(site, s, Some(&scope)))
                .collect();
            return Ok(paginated_json(nodes, total, p.offset, limit, true));
        }

        if p.parent_kind == "site" {
            let mut eps: Vec<&EndpointRecord> = site
                .endpoints
                .values()
                .filter(|e| endpoint_in_scope(site, e, &scope, visible_traffic_ids))
                .filter(|e| {
                    pass_ep_filters(
                        site,
                        e,
                        p.q.as_deref(),
                        &p.source,
                        p.include_assets,
                        tag_filter.as_deref(),
                    )
                })
                .collect();
            eps.sort_by(|a, b| a.path.cmp(&b.path).then_with(|| a.resolved_origin.cmp(&b.resolved_origin)));
            let total = eps.len();
            let start = p.offset.min(total);
            let end = start.saturating_add(limit).min(total);
            let nodes: Vec<Value> = eps[start..end]
                .iter()
                .map(|e| {
                    endpoint_node_value_scoped(
                        site,
                        e,
                        &site.node_id,
                        visible_traffic_ids,
                        Some(scope),
                    )
                })
                .collect();
            return Ok(paginated_json(nodes, total, p.offset, limit, true));
        }

        let sp = p.script.as_deref().map(str::trim).unwrap_or("");
        let mut matched: Vec<&ScriptRecord> = site
            .scripts
            .values()
            .filter(|s| script_in_scope(site, s, &scope))
            .filter(|s| &s.node_id == sp)
            .collect();
        if matched.is_empty() {
            matched = site
                .scripts
                .values()
                .filter(|s| script_in_scope(site, s, &scope))
                .filter(|s| s.script_url == sp)
                .collect();
        }
        if matched.is_empty() {
            matched = site
                .scripts
                .values()
                .filter(|s| script_in_scope(site, s, &scope))
                .filter(|s| s.filename.contains(sp))
                .collect();
        }
        matched.sort_by(|a, b| b.last_seen.cmp(&a.last_seen));
        let Some(script) = matched.first().copied() else {
            return Ok(paginated_json(Vec::new(), 0, p.offset, limit, true));
        };
        let mut eps: Vec<&EndpointRecord> = script
            .owned_ep_keys
            .iter()
            .filter_map(|k| site.endpoints.get(k))
            .filter(|e| endpoint_in_scope(site, e, &scope, visible_traffic_ids))
            .filter(|e| {
                pass_ep_filters(
                    site,
                    e,
                    p.q.as_deref(),
                    &p.source,
                    p.include_assets,
                    tag_filter.as_deref(),
                )
            })
            .collect();
        eps.sort_by(|a, b| a.path.cmp(&b.path).then_with(|| a.resolved_origin.cmp(&b.resolved_origin)));
        let total = eps.len();
        let start = p.offset.min(total);
        let end = start.saturating_add(limit).min(total);
        let nodes: Vec<Value> = eps[start..end]
            .iter()
            .map(|e| {
                endpoint_node_value_scoped(
                    site,
                    e,
                    &script.node_id,
                    visible_traffic_ids,
                    Some(scope),
                )
            })
            .collect();
        Ok(paginated_json(nodes, total, p.offset, limit, true))
    }

    /// Directory-tree / flat-search view of a site's endpoints.
    pub fn tree_json(&self, pool: Option<&BrowserPool>, p: &TreeParams) -> Result<Value, String> {
        self.tree_json_with_category_tag(pool, p, None)
    }

    /// [`SiteMapStore::tree_json`] with an optional semantic `category_tag` filter.
    pub fn tree_json_with_category_tag(
        &self,
        pool: Option<&BrowserPool>,
        p: &TreeParams,
        category_tag: Option<&str>,
    ) -> Result<Value, String> {
        let tag_filter = validate_category_tag_filter(category_tag)?;
        if p.browser_instance.trim().is_empty() {
            return Err("`browser_instance` is required and must be non-empty".to_string());
        }
        if p.site.trim().is_empty() {
            return Err("`site` is required and must be non-empty".to_string());
        }
        validate_source_param(&p.source)?;
        if !p.sort.trim().eq_ignore_ascii_case("count") && !p.sort.trim().eq_ignore_ascii_case("path") {
            return Err(format!(
                "invalid `sort` `{}` (expected `count` or `path`)",
                p.sort
            ));
        }
        let limit = p.limit.min(500);
        let prefix = normalize_tree_prefix(&p.prefix);
        let q_opt = p.q.as_deref().map(str::trim).filter(|s| !s.is_empty());
        let flat_mode = p.flat || q_opt.is_some();
        let mode = if flat_mode { "flat" } else { "tree" };

        if !self.enabled {
            return Ok(tree_response(false, mode, &prefix, 0, 0, 0, p.offset, limit, Vec::new()));
        }

        let g = self.inner.read().unwrap_or_else(|p| p.into_inner());
        let candidates: Vec<&SiteData> = g
            .sites
            .values()
            .filter(|s| Self::site_in_scope(pool, s, Some(&p.browser_instance), None))
            .filter(|s| Self::site_in_project(s, p.project_id.as_deref()))
            .filter(|s| {
                Self::site_matches_browser_session_project(
                    s,
                    Some(&p.browser_instance),
                    p.project_id.as_deref(),
                )
            })
            .collect();
        let Some(site) = best_matching_site(candidates, Some(&p.site)) else {
            return Ok(tree_response(true, mode, &prefix, 0, 0, 0, p.offset, limit, Vec::new()));
        };
        let visible_traffic_ids = scoped_traffic_visibility(
            &self.traffic,
            site,
            p.project_id.as_deref(),
            &p.browser_instance,
        );
        let visible_traffic_ids = visible_traffic_ids.as_ref();
        let scope = scope_filter_from(site, p.project_id.as_deref(), Some(&p.browser_instance), None);

        let script_filter = p.script.as_deref().map(str::trim).filter(|s| !s.is_empty());
        let mut script_missing = false;
        let owned_ep_keys: Option<BTreeSet<String>> = match script_filter {
            Some(sp) => {
                let mut matched: Vec<&ScriptRecord> = site
                    .scripts
                    .values()
                    .filter(|s| script_in_scope(site, s, &scope))
                    .filter(|s| s.node_id == sp)
                    .collect();
                if matched.is_empty() {
                    matched = site
                        .scripts
                        .values()
                        .filter(|s| script_in_scope(site, s, &scope))
                        .filter(|s| s.script_url == sp)
                        .collect();
                }
                if matched.is_empty() {
                    matched = site
                        .scripts
                        .values()
                        .filter(|s| script_in_scope(site, s, &scope))
                        .filter(|s| s.filename.contains(sp))
                        .collect();
                }
                matched.sort_by(|a, b| b.last_seen.cmp(&a.last_seen));
                match matched.first() {
                    Some(script) => Some(script.owned_ep_keys.clone()),
                    None => {
                        script_missing = true;
                        None
                    }
                }
            }
            None => None,
        };
        if script_missing {
            return Ok(tree_response(true, mode, &prefix, 0, 0, 0, p.offset, limit, Vec::new()));
        }

        let scope_eps: Vec<&EndpointRecord> = site
            .endpoints
            .values()
            .filter(|e| owned_ep_keys.as_ref().is_none_or(|keys| keys.contains(&e.key)))
            .filter(|e| endpoint_in_scope(site, e, &scope, visible_traffic_ids))
            .filter(|e| {
                pass_ep_filters(
                    site,
                    e,
                    None,
                    &p.source,
                    p.include_assets,
                    tag_filter.as_deref(),
                )
            })
            .collect();

        if flat_mode {
            let mut matched: Vec<&EndpointRecord> = scope_eps
                .into_iter()
                .filter(|e| {
                    pass_ep_filters(
                        site,
                        e,
                        q_opt,
                        &p.source,
                        p.include_assets,
                        tag_filter.as_deref(),
                    )
                })
                .filter(|e| path_under_prefix(&e.path, &prefix))
                .collect();
            matched.sort_by(|a, b| {
                a.path
                    .cmp(&b.path)
                    .then_with(|| a.resolved_origin.cmp(&b.resolved_origin))
            });
            let total = matched.len();
            let hidden_count = matched.iter().filter(|e| !e.from_traffic).count();
            let start = p.offset.min(total);
            let end = start.saturating_add(limit).min(total);
            let entries: Vec<Value> = matched[start..end]
                .iter()
                .map(|e| {
                    let entry = leaf_tree_entry(e);
                    tree_entry_value(site, &entry, visible_traffic_ids, Some(&scope))
                })
                .collect();
            return Ok(tree_response(
                true, "flat", &prefix, total, hidden_count, total, p.offset, limit, entries,
            ));
        }

        let mut filtered: Vec<&EndpointRecord> = scope_eps
            .into_iter()
            .filter(|e| path_under_prefix(&e.path, &prefix))
            .collect();
        filtered.sort_by(|a, b| {
            a.path
                .cmp(&b.path)
                .then_with(|| a.resolved_origin.cmp(&b.resolved_origin))
        });
        let total = filtered.len();
        let hidden_count = filtered.iter().filter(|e| !e.from_traffic).count();

        let mut groups: HashMap<String, TreeGroupAcc> = HashMap::new();
        let mut leaves: HashMap<String, &EndpointRecord> = HashMap::new();
        for e in filtered {
            let rel: &str = if prefix.is_empty() {
                e.path.trim_start_matches('/')
            } else if e.path == prefix {
                ""
            } else {
                e.path
                    .strip_prefix(&prefix)
                    .and_then(|r| r.strip_prefix('/'))
                    .unwrap_or("")
            };
            if rel.is_empty() {
                leaves.entry(e.path.clone()).or_insert(e);
                continue;
            }
            let leading_prefix = if prefix.is_empty() {
                String::new()
            } else {
                prefix.clone()
            };
            match rel.find('/') {
                Some(pos) if pos + 1 < rel.len() => {
                    let seg = &rel[..pos];
                    let cpath = format!("{leading_prefix}/{seg}");
                    groups.entry(cpath).or_default().add(e);
                }
                _ => {
                    let seg = rel.split('/').next().unwrap_or(rel);
                    let cpath = format!("{leading_prefix}/{seg}");
                    leaves.entry(cpath).or_insert(e);
                }
            }
        }

        // Exact leaf path colliding with a group path: fold leaf stats into the group.
        let collided: Vec<String> = leaves
            .keys()
            .filter(|path| groups.contains_key(*path))
            .cloned()
            .collect();
        for path in collided {
            if let Some(e) = leaves.remove(&path)
                && let Some(gacc) = groups.get_mut(&path)
            {
                gacc.add(e);
            }
        }

        let mut tree_entries: Vec<TreeEntry<'_>> = Vec::with_capacity(groups.len() + leaves.len());
        for (path, gacc) in groups {
            tree_entries.push(TreeEntry {
                is_group: true,
                path,
                count: gacc.count,
                hidden_count: gacc.hidden,
                requested_count: gacc.requested,
                unauthorized_count: gacc.unauthorized,
                risk_counts: gacc.risk,
                leaf: None,
            });
        }
        for (path, e) in leaves {
            let mut entry = leaf_tree_entry(e);
            entry.path = path;
            tree_entries.push(entry);
        }

        let sort_value = p.sort.trim().eq_ignore_ascii_case("path");
        tree_entries.sort_by(|a, b| {
            if sort_value {
                a.path.cmp(&b.path)
            } else {
                match (a.is_group, b.is_group) {
                    (true, false) => std::cmp::Ordering::Less,
                    (false, true) => std::cmp::Ordering::Greater,
                    (true, true) => b.count.cmp(&a.count).then_with(|| a.path.cmp(&b.path)),
                    (false, false) => a.path.cmp(&b.path),
                }
            }
        });

        let entry_total = tree_entries.len();
        let start = p.offset.min(entry_total);
        let end = start.saturating_add(limit).min(entry_total);
        let entries: Vec<Value> = tree_entries[start..end]
            .iter()
            .map(|entry| tree_entry_value(site, entry, visible_traffic_ids, Some(&scope)))
            .collect();
        Ok(tree_response(
            true, "tree", &prefix, total, hidden_count, entry_total, p.offset, limit, entries,
        ))
    }

    pub fn detail_json(&self, traffic: &TrafficStore, node_id: &str) -> Option<Value> {
        self.detail_json_scoped(traffic, node_id, None, None)
    }

    /// Like [`SiteMapStore::detail_json`] with an optional ownership scope: `traffic_samples`
    /// and an endpoint's `traffic_ids` only include traffic entries matching the requested
    /// `project_id` / `session_id`. Passing neither scope keeps the existing (unfiltered)
    /// behavior.
    pub fn detail_json_scoped(
        &self,
        traffic: &TrafficStore,
        node_id: &str,
        project_id: Option<&str>,
        session_id: Option<&str>,
    ) -> Option<Value> {
        let project_f = project_id.map(str::trim).filter(|p| !p.is_empty());
        let session_f = session_id.map(str::trim).filter(|s| !s.is_empty());
        let scope = ScopeFilter { project_id: project_f, session_id: session_f };
        let scoped = scope.is_scoped();
        let active_scope = scoped.then_some(scope);
        let nid = node_id.trim();
        if nid.is_empty() {
            return None;
        }
        let g = self.inner.read().unwrap_or_else(|p| p.into_inner());
        match g.node_locs.get(nid).cloned() {
            Some(NodeLocator::Endpoint { site_key, ep_key }) => {
                let site = g.sites.get(&site_key)?;
                let e = site.endpoints.get(&ep_key)?;
                let mut sums: Vec<crate::traffic::TrafficSummary> = Vec::new();
                let mut visible_ids: Vec<u64> = Vec::new();
                for tid in &e.traffic_ids {
                    if let Some(d) = traffic.get(*tid) {
                        if scoped
                            && !traffic_summary_in_scope(&d.summary, project_f, session_f)
                        {
                            continue;
                        }
                        visible_ids.push(*tid);
                        sums.push(d.summary);
                    }
                }
                if scoped {
                    // Hide endpoints attributed to other projects/sessions when no in-scope
                    // traffic backs them either.
                    if endpoint_has_attribution(e) {
                        if !endpoint_attr_ok(site, e, &scope) && visible_ids.is_empty() {
                            return None;
                        }
                    } else if visible_ids.is_empty() && !legacy_site_allows(site, &scope) {
                        return None;
                    }
                }
                visible_ids.sort_unstable_by(|a, b| b.cmp(a));
                let visible_id_set: HashSet<u64> = visible_ids.iter().copied().collect();
                let mut node = endpoint_node_value_scoped(
                    site,
                    e,
                    &site.node_id,
                    scoped.then_some(&visible_id_set),
                    active_scope,
                );
                let record_attr = endpoint_record_attr(e);
                let raw_samples: Vec<String> = match active_scope {
                    None => e.raw_samples.clone(),
                    Some(sc) => e
                        .raw_samples
                        .iter()
                        .filter(|s| {
                            entry_attr_map_visible(
                                site,
                                &e.sample_scopes,
                                &record_attr,
                                s.as_str(),
                                &sc,
                            )
                        })
                        .cloned()
                        .collect(),
                };
                let visible_snippets: Vec<&SnippetRecord> = e
                    .snippets
                    .iter()
                    .filter(|sn| {
                        active_scope.is_none_or(|sc| snippet_visible(site, e, sn, &sc))
                    })
                    .collect();
                let sources: Vec<Value> = visible_snippets
                    .iter()
                    .take(10)
                    .map(|s| {
                        json!({
                            "script_id": s.script_node_id,
                            "script_url": s.script_url,
                            "snippet": s.snippet,
                            "line": s.line,
                            "column": s.column,
                            "inferred_method": s.inferred_method,
                        })
                    })
                    .collect();
                if scoped {
                    // Newest first, matching the unscoped `traffic_ids` ordering.
                    node["endpoint"]["traffic_ids"] = json!(visible_ids);
                }
                sums.sort_by(|a, b| b.time.cmp(&a.time).then_with(|| b.id.cmp(&a.id)));
                sums.truncate(20);
                let traffic_samples: Vec<Value> = sums.iter().map(traffic_sample_value).collect();
                let total_source_refs = e.js_set.len().max(visible_snippets.len());
                Some(json!({
                    "ok": true,
                    "node": node,
                    "resolved_url": e.resolved_url,
                    "raw_samples": raw_samples,
                    "sources": sources,
                    "traffic_samples": traffic_samples,
                    "total_source_refs": total_source_refs,
                }))
            }
            Some(NodeLocator::Script { site_key, script_key }) => {
                let site = g.sites.get(&site_key)?;
                let s = site.scripts.get(&script_key)?;
                if scoped && !script_in_scope(site, s, &scope) {
                    return None;
                }
                let mut node = script_node_value_scoped(site, s, active_scope.as_ref());
                let mut traffic_samples = Vec::new();
                if let Some(d) = traffic.get(s.traffic_id) {
                    if !scoped
                        || traffic_summary_in_scope(&d.summary, project_f, session_f)
                    {
                        traffic_samples.push(traffic_sample_value(&d.summary));
                    } else {
                        node["script"]["traffic_id"] = Value::Null;
                    }
                }
                Some(json!({
                    "ok": true,
                    "node": node,
                    "resolved_url": s.script_url,
                    "raw_samples": [],
                    "sources": [],
                    "traffic_samples": traffic_samples,
                    "total_source_refs": 0,
                }))
            }
            Some(NodeLocator::Site { site_key }) => {
                let site = g.sites.get(&site_key)?;
                let metrics = site_scoped_metrics(site, &scope);
                let mut stats = base_stats();
                stats["scripts"] = json!(metrics.scripts);
                stats["endpoints"] = json!(metrics.endpoints);
                stats["hidden"] = json!(metrics.hidden);
                stats["pages"] = json!(site.page_count());
                stats["unauthorized"] = json!(metrics.unauthorized);
                stats["child_count"] = json!(metrics.scripts);
                let node = json!({
                    "id": site.node_id,
                    "kind": "site",
                    "parent_id": browser_node_id(&site.browser_instance_key),
                    "label": site.host,
                    "title": site.origin,
                    "url": site.origin,
                    "path": null,
                    "stats": stats,
                    "browser": null,
                    "script": null,
                    "endpoint": null,
                    "project_ids": site.project_ids.iter().cloned().collect::<Vec<_>>(),
                });
                Some(json!({
                    "ok": true,
                    "node": node,
                    "resolved_url": site.origin,
                    "raw_samples": [],
                    "sources": [],
                    "traffic_samples": [],
                    "total_source_refs": 0,
                }))
            }
            None => {
                for site in g.sites.values() {
                    if browser_node_id(&site.browser_instance_key) == nid {
                        let inst_sites: Vec<&SiteData> = g
                            .sites
                            .values()
                            .filter(|s| s.browser_instance_key == site.browser_instance_key)
                            .filter(|s| Self::site_in_project(s, project_f))
                            .filter(|s| {
                                session_f.is_none_or(|sid| {
                                    s.session_ids.contains(sid)
                                        || s.browser_instance_key == sid
                                })
                            })
                            .collect();
                        let mut scripts = 0usize;
                        let mut eps = 0usize;
                        for s in &inst_sites {
                            let site_scope = scope_filter_from(*s, project_f, None, session_f);
                            let metrics = site_scoped_metrics(*s, &site_scope);
                            scripts += metrics.scripts;
                            eps += metrics.endpoints;
                        }
                        return Some(json!({
                            "ok": true,
                            "node": browser_node_value(None, &site.browser_instance_key, site.session_ids.iter().next().cloned(), inst_sites.len(), scripts, eps),
                            "resolved_url": site.browser_instance_key,
                            "raw_samples": [],
                            "sources": [],
                            "traffic_samples": [],
                            "total_source_refs": 0,
                        }));
                    }
                }
                None
            }
        }
    }

    pub fn clear(&self, browser_instance: Option<&str>, site: Option<&str>) -> usize {
        self.clear_with_pool_opt(None, browser_instance, site, None, None)
    }

    pub fn clear_with_pool(
        &self,
        pool: &BrowserPool,
        browser_instance: Option<&str>,
        site: Option<&str>,
    ) -> usize {
        self.clear_with_pool_opt(Some(pool), browser_instance, site, None, None)
    }

    /// Scoped clear: sites matching the optional `browser_instance` / `site` / `session_id` /
    /// `project_id` filters are cleared. With `session_id`, only that session's association is
    /// removed; the site is deleted only when no other session or project ownership remains.
    /// With `project_id`, sites owned only by that project are removed while shared sites lose
    /// that project's membership but keep data for other projects. With no filter at all this
    /// clears everything (callers must require an explicit `all=true` for that, see
    /// `src/sitemap/http.rs::clear`).
    pub fn clear_with_pool_filtered(
        &self,
        pool: &BrowserPool,
        browser_instance: Option<&str>,
        site: Option<&str>,
        session_id: Option<&str>,
        project_id: Option<&str>,
    ) -> usize {
        self.clear_with_pool_opt(Some(pool), browser_instance, site, session_id, project_id)
    }

    fn clear_with_pool_opt(
        &self,
        pool: Option<&BrowserPool>,
        browser_instance: Option<&str>,
        site: Option<&str>,
        session_id: Option<&str>,
        project_id: Option<&str>,
    ) -> usize {
        let (cleared, full_clear) = {
            let mut g = self.inner.write().unwrap_or_else(|p| p.into_inner());
            g.clear_matching(browser_instance, site, session_id, project_id, pool)
        };
        if full_clear {
            self.processed_traffic
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .clear();
        }
        self.notify_changed();
        if self.config.persist {
            self.persist_now();
        }
        cleared
    }

    /// Roadmap hint line appended to successful `browser` `navigate` / `new_tab` results.
    pub fn nav_summary_line(&self, url: &str) -> Option<String> {
        let u = url.trim();
        if !(u.starts_with("http://") || u.starts_with("https://")) || !self.enabled {
            return None;
        }
        let origin = origin_of(u);
        let host = host_of(u);
        let found = {
            let g = self.inner.read().unwrap_or_else(|p| p.into_inner());
            let mut best: Option<&SiteData> = None;
            for s in g.sites.values() {
                let matches_origin = origin.as_deref() == Some(s.origin.as_str());
                let matches_host = !host.is_empty() && s.host == host;
                if (matches_origin || matches_host) && best.is_none_or(|b| s.last_seen > b.last_seen) {
                    best = Some(s);
                }
            }
            best.map(|s| (s.host.clone(), s.scripts.len(), s.visible_endpoint_count(), s.hidden_count()))
        };
        match found {
            Some((h, scripts, total, hidden)) => Some(format!(
                "[路线图] 本站（{h}）路线图已收录 {scripts} 个 JS、{total} 条候选路径（{hidden} 条未请求）。挖掘隐藏接口请调 site_map(action=\"list_endpoints\", site=\"{h}\", source=\"js_only\")"
            )),
            None => Some(
                "[路线图] 路线图正在自动索引本站 JS 与接口，稍后可用 site_map(action=\"overview\") 查看已发现的隐藏入口。"
                    .to_string(),
            ),
        }
    }

    pub fn url_origin(url: &str) -> Option<String> {
        origin_of(url)
    }

    /// Number of sites that belong to `project_id` (`site.project_ids` membership).
    pub fn count_by_project(&self, project_id: &str) -> usize {
        let g = self.inner.read().unwrap_or_else(|p| p.into_inner());
        g.sites
            .values()
            .filter(|s| s.project_ids.contains(project_id))
            .count()
    }

    /// Idempotent startup backfill: for each site with an empty `project_ids`, resolve one
    /// project from its `session_ids` (the resolver receives the first session id, or `None`
    /// when the site has none, so callers can fall back to the default project). Sites the
    /// resolver leaves `None` stay untouched. Persists and bumps the revision when anything
    /// changed.
    pub fn migrate_projects<F>(&self, resolve: F) -> usize
    where
        F: Fn(Option<&str>) -> Option<String>,
    {
        let mut changed = 0usize;
        {
            let mut g = self.inner.write().unwrap_or_else(|p| p.into_inner());
            for site in g.sites.values_mut() {
                if !site.project_ids.is_empty() {
                    continue;
                }
                let session = site.session_ids.iter().next().cloned();
                let resolved = resolve(session.as_deref()).filter(|p| !p.trim().is_empty());
                if let Some(project_id) = resolved {
                    site.project_ids.insert(project_id.clone());
                    if let Some(sid) = session {
                        site.session_projects
                            .entry(sid)
                            .or_default()
                            .insert(project_id);
                    }
                    changed += 1;
                }
            }
        }
        if changed > 0 {
            self.notify_changed();
            if self.config.persist {
                self.persist_now();
            }
        }
        changed
    }

    /// Detach every site of `project_id` from it (`project_ids` removes the id). Sites left
    /// with no project remain in the map as unattributed. Returns the number changed.
    pub fn clear_project(&self, project_id: &str) -> usize {
        let mut changed = 0usize;
        {
            let mut g = self.inner.write().unwrap_or_else(|p| p.into_inner());
            for site in g.sites.values_mut() {
                if site.detach_project(project_id) {
                    changed += 1;
                }
            }
        }
        if changed > 0 {
            self.notify_changed();
            if self.config.persist {
                self.persist_now();
            }
        }
        changed
    }

    /// Physically delete every site that belongs only to `project_id` (a site shared with
    /// another project survives with `project_id` removed). Returns the number of sites removed.
    pub fn remove_by_project(&self, project_id: &str) -> usize {
        let mut removed = 0usize;
        {
            let mut g = self.inner.write().unwrap_or_else(|p| p.into_inner());
            let remove_keys: Vec<String> = g
                .sites
                .iter()
                .filter(|(_, s)| s.project_ids.contains(project_id) && s.project_ids.len() == 1)
                .map(|(k, _)| k.clone())
                .collect();
            for key in &remove_keys {
                if g.sites.contains_key(key) {
                    g.remove_site_and_cleanup(key);
                }
            }
            removed += remove_keys
                .iter()
                .filter(|key| !g.sites.contains_key(*key))
                .count();
            // Shared sites: just drop this project's membership.
            for site in g.sites.values_mut() {
                if site.detach_project(project_id) {
                    removed += 1;
                }
            }
        }
        if removed > 0 {
            self.processed_traffic
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .clear();
            self.notify_changed();
            if self.config.persist {
                self.persist_now();
            }
        }
        removed
    }

    pub fn endpoint_aggregate_key(resolved_origin: &str, path: &str) -> String {
        format!("{}{}", resolved_origin.trim_end_matches('/'), normalize_path(path))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::browser::{BrowserManagerConfig, BrowserPool};
    use crate::jsintel::eval::evaluate_endpoints;
    use crate::traffic::TrafficConfig;
    use std::sync::Arc;

    fn new_store() -> (Arc<TrafficStore>, Arc<SiteMapStore>) {
        let traffic = Arc::new(TrafficStore::new(TrafficConfig::default()));
        let store = SiteMapStore::new(SitemapConfig::default(), traffic.clone());
        (traffic, store)
    }

    fn pool_for(traffic: &Arc<TrafficStore>) -> Arc<BrowserPool> {
        let dir = std::env::temp_dir().join(format!(
            "oxsy-sitemap-index-test-{}",
            uuid::Uuid::new_v4()
        ));
        Arc::new(BrowserPool::new(
            BrowserManagerConfig::default(),
            traffic.clone(),
            dir.join("profiles"),
            dir.join("screenshots"),
        ))
    }

    #[test]
    fn ingest_script_source_bypasses_traffic_filter_and_dedups_with_tags() {
        let (traffic, store) = new_store();
        let pool = pool_for(&traffic);
        let source = r#"
const BASE = "/prod-api";
const api = axios.create({ baseURL: BASE });
fetch("/system/user/list");
axios.post("/system/user/export");
"#;
        let extra = evaluate_endpoints(source, "https://target.com", "file:///tmp/app.js");
        assert!(
            extra.iter().any(|e| e.base_inferred
                && e.resolved_url == "https://target.com/prod-api/system/user/list"),
            "eval must produce base-inferred endpoint: {extra:#?}"
        );
        let make_input = || ScriptSourceInput {
            script_url: "file:///tmp/app.js".to_string(),
            origin: "https://target.com".to_string(),
            source: source.to_string(),
            session_id: Some("s1".to_string()),
            project_id: Some("p1".to_string()),
            instance_key: "session:s1".to_string(),
            extra_endpoints: extra.clone(),
        };
        let touched = store.ingest_script_source(make_input());
        assert!(touched >= 2, "touched non-asset endpoints: {touched}");
        // Same content re-ingested (dedup by sha256) must not add/update endpoints.
        assert_eq!(store.ingest_script_source(make_input()), 0);

        let ov = store.overview_json(pool.as_ref(), None, None, None);
        let sites = ov["browsers"][0]["sites"].as_array().expect("sites array");
        let site = sites
            .iter()
            .find(|s| s["origin"] == "https://target.com")
            .expect("target site present");
        let count_before = site["endpoint_count"].as_u64().unwrap();
        assert!(count_before >= 2, "overview endpoint_count: {count_before}");
        assert!(site["category_tags"]["list"].as_u64().unwrap_or(0) >= 1, "{site}");

        let params = ChildrenParams {
            parent_kind: "site".to_string(),
            browser_instance: "session:s1".to_string(),
            site: "https://target.com".to_string(),
            script: None,
            view: "paths".to_string(),
            offset: 0,
            limit: 200,
            q: None,
            source: "all".to_string(),
            include_assets: false,
            hide_third_party: true,
            project_id: Some("p1".to_string()),
        };
        let ch = store
            .children_json_with_category_tag(Some(pool.as_ref()), &params, None)
            .unwrap();
        let nodes = ch["nodes"].as_array().expect("nodes");
        let base_node = nodes
            .iter()
            .find(|n| {
                n["endpoint"]["base_inferred"] == true && n["path"] == "/prod-api/system/user/list"
            })
            .unwrap_or_else(|| panic!("missing base-inferred node in {nodes:#?}"));
        assert_eq!(base_node["endpoint"]["category_tag"], "list");
        let export_node = nodes
            .iter()
            .find(|n| n["path"] == "/system/user/export")
            .expect("export node");
        assert_eq!(export_node["endpoint"]["category_tag"], "export");
        assert_eq!(export_node["endpoint"]["base_inferred"], false);

        let ch_export = store
            .children_json_with_category_tag(Some(pool.as_ref()), &params, Some("export"))
            .unwrap();
        let export_nodes = ch_export["nodes"].as_array().expect("filtered nodes");
        assert!(!export_nodes.is_empty());
        assert!(export_nodes
            .iter()
            .all(|n| n["endpoint"]["category_tag"] == "export"));
        assert!(ch_export["total"].as_u64().unwrap() >= 1);
        assert!(store
            .children_json_with_category_tag(Some(pool.as_ref()), &params, Some("bogus"))
            .is_err());

        // tree_json_with_category_tag also filters.
        let tree_params = TreeParams {
            browser_instance: "session:s1".to_string(),
            site: "https://target.com".to_string(),
            prefix: String::new(),
            script: None,
            q: None,
            flat: true,
            source: "all".to_string(),
            include_assets: false,
            sort: "path".to_string(),
            offset: 0,
            limit: 200,
            project_id: Some("p1".to_string()),
        };
        let tree = store
            .tree_json_with_category_tag(Some(pool.as_ref()), &tree_params, Some("export"))
            .unwrap();
        let entries = tree["entries"].as_array().expect("tree entries");
        assert!(!entries.is_empty());
        assert!(entries
            .iter()
            .all(|e| e["node"]["endpoint"]["category_tag"] == "export"));

        // Duplicate ingest did not change overview counts.
        let ov2 = store.overview_json(pool.as_ref(), None, None, None);
        let site2 = ov2["browsers"][0]["sites"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["origin"] == "https://target.com")
            .unwrap();
        assert_eq!(site2["endpoint_count"].as_u64().unwrap(), count_before);
    }

    #[test]
    fn ingest_script_source_dedups_endpoint_metadata_across_sources() {
        let (traffic, store) = new_store();
        let pool = pool_for(&traffic);
        let src = r#"fetch("/api/user/list");"#;
        let base_input = |url: &str, extra: Vec<IntelEndpoint>| ScriptSourceInput {
            script_url: url.to_string(),
            origin: "https://target.com".to_string(),
            source: src.to_string(),
            session_id: None,
            project_id: None,
            instance_key: "inst-meta".to_string(),
            extra_endpoints: extra,
        };
        store.ingest_script_source(base_input("https://target.com/a.js", vec![]));
        let extra = vec![IntelEndpoint {
            path: "/api/user/list".to_string(),
            resolved_url: "https://target.com/api/user/list".to_string(),
            method: Some("GET".to_string()),
            category_tag: "list".to_string(),
            confidence: "base_inferred".to_string(),
            base_inferred: true,
            asset: false,
            script_url: "https://target.com/b.js".to_string(),
            line: 1,
            param_hints: Vec::new(),
            snippet: String::new(),
        }];
        store.ingest_script_source(base_input("https://target.com/b.js", extra));
        let params = ChildrenParams {
            parent_kind: "site".to_string(),
            browser_instance: "inst-meta".to_string(),
            site: "https://target.com".to_string(),
            script: None,
            view: "paths".to_string(),
            offset: 0,
            limit: 100,
            q: None,
            source: "all".to_string(),
            include_assets: false,
            hide_third_party: true,
            project_id: None,
        };
        let ch = store.children_json(Some(pool.as_ref()), &params).unwrap();
        let nodes = ch["nodes"].as_array().unwrap();
        let node = nodes
            .iter()
            .find(|n| n["path"] == "/api/user/list")
            .expect("shared endpoint");
        // Merging a non-base-inferred source clears base_inferred.
        assert_eq!(node["endpoint"]["base_inferred"], false);
        assert_eq!(node["endpoint"]["category_tag"], "list");
        assert_eq!(node["endpoint"]["js_count"], 2);
    }

    #[test]
    fn children_and_tree_filter_traffic_ids_by_project_and_session_scope() {
        let (traffic, store) = new_store();
        let pool = pool_for(&traffic);
        let feed = |key: &str, sid: &str, pid: &str, ts: u64| -> u64 {
            assert!(traffic.handle_notification_for_project(
                &json!({
                    "key": key,
                    "phase": "request",
                    "request": {
                        "method": "GET",
                        "url": "https://shared.test/api/item",
                        "headers": {},
                        "timestamp_ms": ts
                    }
                }),
                Some(sid),
                Some("inst-shared"),
                Some(pid),
            ));
            assert!(traffic.handle_notification_for_project(
                &json!({
                    "key": key,
                    "phase": "response",
                    "response": {
                        "status": 200,
                        "status_text": "OK",
                        "mime": "application/json",
                        "resource_type": "XHR",
                        "headers": {"Content-Type": "application/json"},
                        "body": "{}",
                        "body_encoding": "text",
                        "body_truncated": false,
                        "encoded_data_length": 2
                    }
                }),
                Some(sid),
                Some("inst-shared"),
                Some(pid),
            ));
            traffic
                .query(&crate::traffic::TrafficFilter { limit: 1000, ..Default::default() })
                .into_iter()
                .find(|s| s.key == key)
                .expect("traffic entry")
                .id
        };
        // Two projects share the same site/browser instance and hit the same endpoint.
        let a_id = feed("shared-a", "sess-a", "proj-a", 1000);
        let b_id = feed("shared-b", "sess-b", "proj-b", 2000);
        assert!(b_id > a_id);
        for id in [a_id, b_id] {
            let detail = traffic.get(id).expect("detail");
            store.ingest_detail(&detail);
        }
        let all_ids = json!([b_id, a_id]);

        let children = |project_id: Option<&str>, inst: &str| ChildrenParams {
            parent_kind: "site".to_string(),
            browser_instance: inst.to_string(),
            site: "shared.test".to_string(),
            script: None,
            view: "paths".to_string(),
            offset: 0,
            limit: 100,
            q: None,
            source: "all".to_string(),
            include_assets: false,
            hide_third_party: true,
            project_id: project_id.map(str::to_string),
        };
        let tree = |project_id: Option<&str>, inst: &str, flat: bool, prefix: &str| TreeParams {
            browser_instance: inst.to_string(),
            site: "shared.test".to_string(),
            prefix: prefix.to_string(),
            script: None,
            q: None,
            flat,
            source: "all".to_string(),
            include_assets: false,
            sort: "path".to_string(),
            offset: 0,
            limit: 100,
            project_id: project_id.map(str::to_string),
        };

        // Unscoped requests keep every traffic id (newest first), as before.
        let ch_all = store.children_json(Some(pool.as_ref()), &children(None, "inst-shared")).unwrap();
        assert_eq!(ch_all["nodes"][0]["endpoint"]["traffic_ids"], all_ids);
        let tree_all = store.tree_json(Some(pool.as_ref()), &tree(None, "inst-shared", true, "")).unwrap();
        let leaf_all = tree_all["entries"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["kind"] == "endpoint")
            .expect("endpoint leaf");
        assert_eq!(leaf_all["node"]["endpoint"]["traffic_ids"], all_ids);

        // Project scope only exposes traffic owned by that project.
        let ch_a = store
            .children_json(Some(pool.as_ref()), &children(Some("proj-a"), "inst-shared"))
            .unwrap();
        assert_eq!(ch_a["nodes"][0]["endpoint"]["traffic_ids"], json!([a_id]));
        for tree_a in [
            store
                .tree_json(Some(pool.as_ref()), &tree(Some("proj-a"), "inst-shared", true, ""))
                .unwrap(),
            // Non-flat tree view drills into the `/api` directory (leaf built there too).
            store
                .tree_json(Some(pool.as_ref()), &tree(Some("proj-a"), "inst-shared", false, "/api"))
                .unwrap(),
        ] {
            let leaf_a = tree_a["entries"]
                .as_array()
                .unwrap()
                .iter()
                .find(|e| e["kind"] == "endpoint")
                .expect("endpoint leaf");
            assert_eq!(leaf_a["node"]["endpoint"]["traffic_ids"], json!([a_id]));
        }

        // Session scope (browser_instance naming a session) narrows to that session's traffic.
        let ch_sess_b = store
            .children_json(Some(pool.as_ref()), &children(None, "sess-b"))
            .unwrap();
        assert_eq!(ch_sess_b["nodes"][0]["endpoint"]["traffic_ids"], json!([b_id]));
        let tree_sess_b = store
            .tree_json(Some(pool.as_ref()), &tree(None, "sess-b", true, ""))
            .unwrap();
        let leaf_sess_b = tree_sess_b["entries"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["kind"] == "endpoint")
            .expect("endpoint leaf");
        assert_eq!(leaf_sess_b["node"]["endpoint"]["traffic_ids"], json!([b_id]));
    }

    #[test]
    fn shared_origin_js_metadata_is_isolated_by_project_and_session() {
        let (traffic, store) = new_store();
        let pool = pool_for(&traffic);
        let a_src = r#"
fetch(`/api/shared/a/${userId}`);
fetch('/api/only-a/list');
"#;
        let b_src = r#"
fetch(`/api/shared/a/${itemId}`);
fetch('/api/only-b/detail');
"#;
        let ingest = |url: &str, src: &str, sid: &str, pid: &str| {
            let extra = evaluate_endpoints(src, "https://shared.test", url);
            store.ingest_script_source(ScriptSourceInput {
                script_url: url.to_string(),
                origin: "https://shared.test".to_string(),
                source: src.to_string(),
                session_id: Some(sid.to_string()),
                project_id: Some(pid.to_string()),
                instance_key: "inst-shared".to_string(),
                extra_endpoints: extra,
            })
        };
        assert!(ingest("https://shared.test/a.js", a_src, "sa", "proj-a") > 0);
        assert!(ingest("https://shared.test/b.js", b_src, "sb", "proj-b") > 0);

        let children = |project_id: Option<&str>, inst: &str, view: &str| ChildrenParams {
            parent_kind: "site".to_string(),
            browser_instance: inst.to_string(),
            site: "https://shared.test".to_string(),
            script: None,
            view: view.to_string(),
            offset: 0,
            limit: 200,
            q: None,
            source: "all".to_string(),
            include_assets: false,
            hide_third_party: true,
            project_id: project_id.map(str::to_string),
        };

        let ch_a = store
            .children_json(Some(pool.as_ref()), &children(Some("proj-a"), "inst-shared", "paths"))
            .unwrap();
        let paths_a: Vec<&str> = ch_a["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|n| n["path"].as_str().unwrap())
            .collect();
        assert!(paths_a.contains(&"/api/only-a/list"), "{paths_a:?}");
        assert!(paths_a.contains(&"/api/shared/a/{param}"), "{paths_a:?}");
        assert!(
            !paths_a.iter().any(|p| p.contains("only-b")),
            "proj-a must not see proj-b JS endpoints: {paths_a:?}"
        );

        let ch_b = store
            .children_json(Some(pool.as_ref()), &children(Some("proj-b"), "inst-shared", "paths"))
            .unwrap();
        let paths_b: Vec<&str> = ch_b["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|n| n["path"].as_str().unwrap())
            .collect();
        assert!(paths_b.contains(&"/api/only-b/detail"), "{paths_b:?}");
        assert!(
            !paths_b.iter().any(|p| p.contains("only-a")),
            "proj-b must not see proj-a JS endpoints: {paths_b:?}"
        );

        // Script lists are filtered by project.
        let js_a = store
            .children_json(Some(pool.as_ref()), &children(Some("proj-a"), "inst-shared", "js"))
            .unwrap();
        let urls_a: Vec<&str> = js_a["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|n| n["url"].as_str().unwrap())
            .collect();
        assert_eq!(urls_a, vec!["https://shared.test/a.js"], "{js_a}");
        let js_b = store
            .children_json(Some(pool.as_ref()), &children(Some("proj-b"), "inst-shared", "js"))
            .unwrap();
        let urls_b: Vec<&str> = js_b["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|n| n["url"].as_str().unwrap())
            .collect();
        assert_eq!(urls_b, vec!["https://shared.test/b.js"], "{js_b}");

        // Endpoint detail filters raw_samples / param_hints / snippet sources per project.
        let shared_node_a = ch_a["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|n| n["path"] == "/api/shared/a/{param}")
            .expect("shared endpoint")["id"]
            .as_str()
            .unwrap()
            .to_string();
        let det_a = store
            .detail_json_scoped(&traffic, &shared_node_a, Some("proj-a"), None)
            .expect("proj-a detail");
        let det_b = store
            .detail_json_scoped(&traffic, &shared_node_a, Some("proj-b"), None)
            .expect("proj-b detail");
        let raw_a = serde_json::to_string(&det_a["raw_samples"]).unwrap();
        let raw_b = serde_json::to_string(&det_b["raw_samples"]).unwrap();
        assert!(raw_a.contains("userId"), "{raw_a}");
        assert!(!raw_a.contains("itemId"), "proj-a leaked proj-b raw sample: {raw_a}");
        assert!(raw_b.contains("itemId"), "{raw_b}");
        assert!(!raw_b.contains("userId"), "proj-b leaked proj-a raw sample: {raw_b}");
        assert_eq!(det_a["node"]["endpoint"]["param_hints"], json!(["userId"]));
        assert_eq!(det_b["node"]["endpoint"]["param_hints"], json!(["itemId"]));
        assert_eq!(det_a["sources"][0]["script_url"], "https://shared.test/a.js");
        assert_eq!(det_b["sources"][0]["script_url"], "https://shared.test/b.js");

        // A project-specific JS-only endpoint is not visible to the other project.
        let only_a_node = ch_a["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|n| n["path"] == "/api/only-a/list")
            .expect("only-a endpoint")["id"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(store.detail_json_scoped(&traffic, &only_a_node, Some("proj-b"), None).is_none());
        assert!(store.detail_json_scoped(&traffic, &only_a_node, Some("proj-a"), None).is_some());

        // Session scope (browser_instance naming a session) also isolates metadata.
        let sess_a = store
            .children_json(Some(pool.as_ref()), &children(None, "sa", "js"))
            .unwrap();
        let sess_urls: Vec<&str> = sess_a["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|n| n["url"].as_str().unwrap())
            .collect();
        assert_eq!(sess_urls, vec!["https://shared.test/a.js"], "{sess_a}");
        let sess_a_paths = store
            .children_json(Some(pool.as_ref()), &children(None, "sa", "paths"))
            .unwrap();
        let sess_paths: Vec<&str> = sess_a_paths["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|n| n["path"].as_str().unwrap())
            .collect();
        assert!(sess_paths.contains(&"/api/only-a/list"), "{sess_paths:?}");
        assert!(!sess_paths.iter().any(|p| p.contains("only-b")), "{sess_paths:?}");

        // Tree and overview counts follow the project scope.
        let tree_params = TreeParams {
            browser_instance: "inst-shared".to_string(),
            site: "https://shared.test".to_string(),
            prefix: String::new(),
            script: None,
            q: None,
            flat: true,
            source: "all".to_string(),
            include_assets: false,
            sort: "path".to_string(),
            offset: 0,
            limit: 200,
            project_id: Some("proj-a".to_string()),
        };
        let tree_a = store.tree_json(Some(pool.as_ref()), &tree_params).unwrap();
        let tree_paths: Vec<&str> = tree_a["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["path"].as_str().unwrap())
            .collect();
        assert!(tree_paths.contains(&"/api/only-a/list"), "{tree_paths:?}");
        assert!(!tree_paths.iter().any(|p| p.contains("only-b")), "{tree_paths:?}");

        let ov_a = store.overview_json_filtered(pool.as_ref(), None, None, None, Some("proj-a"));
        let site_a = ov_a["browsers"]
            .as_array()
            .unwrap()
            .iter()
            .flat_map(|b| b["sites"].as_array().unwrap())
            .find(|s| s["origin"] == "https://shared.test")
            .expect("shared site in proj-a overview");
        assert_eq!(site_a["script_count"], 1, "{site_a}");
        assert_eq!(site_a["endpoint_count"], 2, "{site_a}");
    }
}
