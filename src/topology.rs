//! Session network/attack topology (shown in the Web console's "网络拓扑" view).
//!
//! The main agent maintains an incremental graph of domains, domain controllers, hosts, networks,
//! identities, credentials, vulnerabilities, flags and the attack/relationship edges between
//! them via the `update_topology` tool. Subagents may also add/update nodes, edges and the title
//! (only the main agent may clear or remove entries). Inputs are merged into the previously
//! persisted graph so the model can send only new or changed nodes/edges on each call.
//!
//! Persistence is one JSON file per session: `<session_dir>/<session_id>.topology.json`.
//! Missing or corrupt files are ignored (they must never break session loading). An empty graph
//! (no nodes and no edges) is treated as "no topology" and deletes the file.
//!
//! Multiple agents may read-modify-write the file concurrently; every `update_topology` call
//! holds the per-session [`with_session_topology_lock`] guard around load → merge → save so no
//! update is lost or torn.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, Weak};

/// Maximum number of nodes accepted in one topology.
pub const MAX_TOPOLOGY_NODES: usize = 200;
/// Maximum number of edges accepted in one topology.
pub const MAX_TOPOLOGY_EDGES: usize = 400;
/// Maximum characters kept for a node id (ids are stable and never truncated).
pub const MAX_NODE_ID_CHARS: usize = 80;
/// Maximum characters kept for a node label.
pub const MAX_NODE_LABEL_CHARS: usize = 120;
/// Maximum characters kept for a node note.
pub const MAX_NOTE_CHARS: usize = 600;
/// Maximum number of services stored on one node.
pub const MAX_SERVICES: usize = 30;
/// Maximum number of tags stored on one node.
pub const MAX_TAGS: usize = 20;
/// Maximum characters kept for a single service entry.
pub const MAX_SERVICE_CHARS: usize = 80;
/// Maximum characters kept for a single tag.
pub const MAX_TAG_CHARS: usize = 80;
/// Maximum characters kept for the topology title.
pub const MAX_TITLE_CHARS: usize = 200;
/// Maximum characters kept for an edge label/technique.
pub const MAX_EDGE_LABEL_CHARS: usize = 140;
/// Maximum characters kept for an edge note.
pub const MAX_EDGE_NOTE_CHARS: usize = 300;

const MAX_NODE_ATTR_CHARS: usize = 120;

/// Run `f` while holding a per-session topology lock. Mutations of different sessions do not
/// block each other; locks are kept in a weak map so idle sessions are reclaimed automatically.
/// Poisoning is tolerated (a panic in one tool call must not wedge every other agent's topology
/// access).
pub fn with_session_topology_lock<T>(
    session_dir: &Path,
    session_id: &str,
    f: impl FnOnce() -> T,
) -> T {
    static SESSION_LOCKS: OnceLock<Mutex<HashMap<(PathBuf, String), Weak<Mutex<()>>>>> =
        OnceLock::new();
    let key = (session_dir.to_path_buf(), session_id.to_string());
    let lock = {
        let mut map = SESSION_LOCKS
            .get_or_init(|| Mutex::new(HashMap::new()))
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        map.retain(|_, weak| weak.strong_count() > 0);
        if let Some(existing) = map.get(&key).and_then(Weak::upgrade) {
            existing
        } else {
            let new_lock = Arc::new(Mutex::new(()));
            map.insert(key, Arc::downgrade(&new_lock));
            new_lock
        }
    };
    let _guard = lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    f()
}

/// Process-wide tombstone of deleted sessions. `delete_session_core` marks a session under the
/// per-session topology lock before removing its files, so an in-flight `js_analyze` /
/// `update_topology` write cannot recreate an orphan `<session_id>.topology.json` afterwards.
static DELETED_SESSIONS: OnceLock<Mutex<HashSet<(PathBuf, String)>>> = OnceLock::new();

fn deleted_session_set() -> &'static Mutex<HashSet<(PathBuf, String)>> {
    DELETED_SESSIONS.get_or_init(|| Mutex::new(HashSet::new()))
}

fn tombstone_key(session_dir: &Path, session_id: &str) -> (PathBuf, String) {
    (session_dir.to_path_buf(), session_id.to_string())
}

/// Mark a session as deleted so later topology writes are refused. Call while holding the
/// session topology lock (or alongside [`delete_topology`] in the deletion flow).
pub fn mark_session_deleted(session_dir: &Path, session_id: &str) {
    if !valid_session_id(session_id) {
        return;
    }
    deleted_session_set()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .insert(tombstone_key(session_dir, session_id));
}

/// Whether this session has been tombstoned as deleted.
pub fn session_is_tombstoned(session_dir: &Path, session_id: &str) -> bool {
    if !valid_session_id(session_id) {
        return false;
    }
    deleted_session_set()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .contains(&tombstone_key(session_dir, session_id))
}

/// Clear a session tombstone (rollback when session deletion failed before removing files).
pub fn unmark_session_deleted(session_dir: &Path, session_id: &str) {
    if !valid_session_id(session_id) {
        return;
    }
    deleted_session_set()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .remove(&tombstone_key(session_dir, session_id));
}

const NODE_KIND_LIST: &str = "domain, dc, host, network, user, group, credential, vuln, flag, other";
const NODE_STATUS_LIST: &str = "unknown, discovered, compromised, controlled, blocked";
const EDGE_KIND_LIST: &str = "attack, network, membership, trust, other";
const EDGE_STATUS_LIST: &str = "confirmed, potential, attempted, failed";

/// Canonical kind of a topology node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum TopologyNodeKind {
    Domain,
    Dc,
    Host,
    Network,
    User,
    Group,
    Credential,
    Vuln,
    Flag,
    #[default]
    Other,
}

impl TopologyNodeKind {
    /// Lowercase wire label.
    pub fn as_str(self) -> &'static str {
        match self {
            TopologyNodeKind::Domain => "domain",
            TopologyNodeKind::Dc => "dc",
            TopologyNodeKind::Host => "host",
            TopologyNodeKind::Network => "network",
            TopologyNodeKind::User => "user",
            TopologyNodeKind::Group => "group",
            TopologyNodeKind::Credential => "credential",
            TopologyNodeKind::Vuln => "vuln",
            TopologyNodeKind::Flag => "flag",
            TopologyNodeKind::Other => "other",
        }
    }

    /// Parse a model-supplied kind (tolerant of common aliases).
    pub fn parse(raw: &str) -> Option<Self> {
        match normalize_alias(raw).as_str() {
            "domain" => Some(Self::Domain),
            "dc" | "domaincontroller" | "domain_controller" => Some(Self::Dc),
            "host" | "server" | "computer" | "machine" | "workstation" | "device" | "service" => {
                Some(Self::Host)
            }
            "network" | "subnet" | "cidr" | "segment" => Some(Self::Network),
            "user" | "account" | "principal" | "identity" => Some(Self::User),
            "group" => Some(Self::Group),
            "credential" | "secret" | "hash" | "ticket" | "key" => Some(Self::Credential),
            "vuln" | "vulnerability" | "finding" => Some(Self::Vuln),
            "flag" => Some(Self::Flag),
            "other" => Some(Self::Other),
            _ => None,
        }
    }
}

/// Canonical exploitation status of a topology node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum TopologyNodeStatus {
    #[default]
    Unknown,
    Discovered,
    Compromised,
    Controlled,
    Blocked,
}

impl TopologyNodeStatus {
    /// Lowercase wire label.
    pub fn as_str(self) -> &'static str {
        match self {
            TopologyNodeStatus::Unknown => "unknown",
            TopologyNodeStatus::Discovered => "discovered",
            TopologyNodeStatus::Compromised => "compromised",
            TopologyNodeStatus::Controlled => "controlled",
            TopologyNodeStatus::Blocked => "blocked",
        }
    }

    /// Parse a model-supplied status (tolerant of common aliases).
    pub fn parse(raw: &str) -> Option<Self> {
        match normalize_alias(raw).as_str() {
            "unknown" => Some(Self::Unknown),
            "discovered" | "found" | "seen" | "open" => Some(Self::Discovered),
            "compromised" | "exploited" | "pwned" | "owned" | "admin" | "taken" => {
                Some(Self::Compromised)
            }
            "controlled" | "full_control" | "root" | "domain_admin" => Some(Self::Controlled),
            "blocked" | "denied" | "unreachable" | "closed" => Some(Self::Blocked),
            _ => None,
        }
    }
}

/// Canonical kind of a topology edge.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum TopologyEdgeKind {
    #[default]
    Attack,
    Network,
    Membership,
    Trust,
    Other,
}

impl TopologyEdgeKind {
    /// Lowercase wire label.
    pub fn as_str(self) -> &'static str {
        match self {
            TopologyEdgeKind::Attack => "attack",
            TopologyEdgeKind::Network => "network",
            TopologyEdgeKind::Membership => "membership",
            TopologyEdgeKind::Trust => "trust",
            TopologyEdgeKind::Other => "other",
        }
    }

    /// Parse a model-supplied edge kind (tolerant of common aliases).
    pub fn parse(raw: &str) -> Option<Self> {
        match normalize_alias(raw).as_str() {
            "attack" | "acl" | "exploit" | "privilege" | "privilege_escalation"
            | "attack_path" => Some(Self::Attack),
            "network" | "connect" | "connection" | "link" | "reachable" => Some(Self::Network),
            "membership" | "member" | "members" => Some(Self::Membership),
            "trust" | "delegate" | "delegation" => Some(Self::Trust),
            "other" => Some(Self::Other),
            _ => None,
        }
    }
}

/// Confirmation status of a topology edge.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum TopologyEdgeStatus {
    #[default]
    Confirmed,
    Potential,
    Attempted,
    Failed,
}

impl TopologyEdgeStatus {
    /// Lowercase wire label.
    pub fn as_str(self) -> &'static str {
        match self {
            TopologyEdgeStatus::Confirmed => "confirmed",
            TopologyEdgeStatus::Potential => "potential",
            TopologyEdgeStatus::Attempted => "attempted",
            TopologyEdgeStatus::Failed => "failed",
        }
    }

    /// Parse a model-supplied edge status (tolerant of common aliases).
    pub fn parse(raw: &str) -> Option<Self> {
        match normalize_alias(raw).as_str() {
            "confirmed" | "verified" | "success" | "succeeded" | "exploited" | "ok" => {
                Some(Self::Confirmed)
            }
            "potential" | "suspected" | "possible" | "hypothesis" => Some(Self::Potential),
            "attempted" | "tried" => Some(Self::Attempted),
            "failed" | "blocked" | "denied" | "error" => Some(Self::Failed),
            _ => None,
        }
    }
}

/// One node in the session network/attack topology.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TopologyNode {
    /// Stable node id (unique within the topology).
    pub id: String,
    /// Human-readable label (defaults to the id).
    #[serde(default)]
    pub label: String,
    /// Node kind.
    #[serde(default)]
    pub kind: TopologyNodeKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub services: Vec<String>,
    /// Exploitation status.
    #[serde(default)]
    pub status: TopologyNodeStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
}

/// One directed edge/relationship between two nodes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TopologyEdge {
    /// Source node id.
    pub from: String,
    /// Target node id.
    pub to: String,
    /// Edge label/technique (empty string means no label).
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub kind: TopologyEdgeKind,
    #[serde(default)]
    pub status: TopologyEdgeStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
}

/// Full topology persisted for one session (incrementally merged by `update_topology`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct SessionTopology {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default)]
    pub nodes: Vec<TopologyNode>,
    #[serde(default)]
    pub edges: Vec<TopologyEdge>,
    /// Last update time (unix milliseconds).
    #[serde(default)]
    pub updated_at_ms: u64,
}

fn normalize_alias(raw: &str) -> String {
    let lower = raw.trim().to_lowercase();
    let mut out = String::with_capacity(lower.len());
    for ch in lower.chars() {
        if ch == '-' || ch.is_whitespace() {
            out.push('_');
        } else {
            out.push(ch);
        }
    }
    out
}

/// Truncate `text` to at most `max_chars` characters (UTF-8 safe, appends `…` when cut).
fn truncate_chars(text: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    if text.chars().count() <= max_chars {
        return text.to_string();
    }
    let mut out: String = text.chars().take(max_chars - 1).collect();
    out.push('…');
    out
}

/// Whether `session_id` is safe to use in a topology file name.
fn valid_session_id(session_id: &str) -> bool {
    !session_id.is_empty()
        && session_id.len() <= 128
        && session_id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

/// Path of the persisted topology file for `session_id` (`None` for an invalid session id).
pub fn topology_path(session_dir: &Path, session_id: &str) -> Option<PathBuf> {
    if !valid_session_id(session_id) {
        return None;
    }
    Some(session_dir.join(format!("{session_id}.topology.json")))
}

/// Load the persisted topology for a session. Missing, corrupt or empty files yield `None`.
pub fn load_topology(session_dir: &Path, session_id: &str) -> Option<SessionTopology> {
    let path = topology_path(session_dir, session_id)?;
    let bytes = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return None,
        Err(err) => {
            tracing::warn!(session_id, %err, "failed to read session topology");
            return None;
        }
    };
    match serde_json::from_slice::<SessionTopology>(&bytes) {
        Ok(mut topology) => {
            let clean = |value: Option<String>| {
                value.and_then(|text| {
                    let trimmed = text.trim();
                    if trimmed.is_empty() {
                        None
                    } else {
                        Some(trimmed.to_string())
                    }
                })
            };
            for node in &mut topology.nodes {
                if node.label.trim().is_empty() {
                    node.label = node.id.clone();
                }
                node.ip = clean(node.ip.take());
                node.hostname = clean(node.hostname.take());
                node.domain = clean(node.domain.take());
                node.os = clean(node.os.take());
                node.notes = clean(node.notes.take());
            }
            for edge in &mut topology.edges {
                edge.label = edge.label.trim().to_string();
                edge.notes = clean(edge.notes.take());
            }
            if topology.nodes.is_empty() && topology.edges.is_empty() {
                None
            } else {
                Some(topology)
            }
        }
        Err(err) => {
            tracing::warn!(session_id, %err, "ignoring corrupt session topology file");
            None
        }
    }
}

/// Persist `topology` atomically to `<session_dir>/<session_id>.topology.json`.
///
/// Refuses writes for sessions tombstoned by [`mark_session_deleted`] so late/in-flight
/// writers can never recreate an orphan topology file after session deletion.
pub fn save_topology(
    session_dir: &Path,
    session_id: &str,
    topology: &SessionTopology,
) -> std::io::Result<()> {
    let path = topology_path(session_dir, session_id).ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("invalid session id `{session_id}`"),
        )
    })?;
    if session_is_tombstoned(session_dir, session_id) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("session `{session_id}` was deleted"),
        ));
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let bytes = serde_json::to_vec_pretty(topology).map_err(std::io::Error::other)?;
    crate::session::write_atomic(&path, &bytes)
}

/// Merge a published [`SessionTopology`] snapshot event into the persisted graph. The caller
/// MUST hold [`with_session_topology_lock`] for this session.
///
/// * tombstoned sessions are left untouched;
/// * a newer persisted graph (`updated_at_ms` greater than the event) is never overwritten by a
///   stale snapshot event;
/// * an empty event clears the file only when it is not older than the persisted graph;
/// * otherwise the event snapshot is merged with any persisted nodes/edges it does not mention
///   (so an older snapshot event cannot drop nodes added by a concurrent writer).
pub fn merge_published_topology(
    session_dir: &Path,
    session_id: &str,
    incoming: &SessionTopology,
) -> std::io::Result<()> {
    if session_is_tombstoned(session_dir, session_id) {
        return Ok(());
    }
    let current = load_topology(session_dir, session_id);
    if let Some(current) = current.as_ref()
        && current.updated_at_ms > incoming.updated_at_ms
    {
        return Ok(());
    }
    let empty = incoming.nodes.is_empty() && incoming.edges.is_empty();
    if empty {
        return delete_topology(session_dir, session_id);
    }
    let mut merged = incoming.clone();
    if let Some(current) = current.as_ref() {
        if merged.title.is_none() {
            merged.title = current.title.clone();
        }
        for node in &current.nodes {
            if merged.nodes.len() >= MAX_TOPOLOGY_NODES {
                break;
            }
            if !merged.nodes.iter().any(|existing| existing.id == node.id) {
                merged.nodes.push(node.clone());
            }
        }
        for edge in &current.edges {
            if merged.edges.len() >= MAX_TOPOLOGY_EDGES {
                break;
            }
            let key = edge.label.trim().to_lowercase();
            let exists = merged.edges.iter().any(|existing| {
                existing.from == edge.from
                    && existing.to == edge.to
                    && existing.label.trim().to_lowercase() == key
            });
            if !exists {
                merged.edges.push(edge.clone());
            }
        }
        merged.updated_at_ms = merged.updated_at_ms.max(current.updated_at_ms);
    }
    save_topology(session_dir, session_id, &merged)
}

/// Remove the persisted topology for a session (no-op when it does not exist).
pub fn delete_topology(session_dir: &Path, session_id: &str) -> std::io::Result<()> {
    let Some(path) = topology_path(session_dir, session_id) else {
        return Ok(());
    };
    match fs::remove_file(&path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

fn read_enum_update<T>(
    entry: &serde_json::Map<String, Value>,
    key: &str,
    context: &str,
    allowed: &str,
    parse: fn(&str) -> Option<T>,
) -> Result<Option<T>, String> {
    match entry.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(raw)) => parse(raw).map(Some).ok_or_else(|| {
            format!("{context}.{key} has invalid value `{}` (allowed: {allowed})", raw.trim())
        }),
        Some(other) => Err(format!("{context}.{key} must be a string, got {other}")),
    }
}

/// Optional string field update: `None` = field absent (preserve), `Some(None)` = clear,
/// `Some(Some(text))` = set (trimmed + truncated).
fn read_opt_string_update(
    entry: &serde_json::Map<String, Value>,
    key: &str,
    max_chars: usize,
    context: &str,
) -> Result<Option<Option<String>>, String> {
    let Some(value) = entry.get(key) else {
        return Ok(None);
    };
    match value {
        Value::Null => Ok(Some(None)),
        Value::String(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                Ok(Some(None))
            } else {
                Ok(Some(Some(truncate_chars(trimmed, max_chars))))
            }
        }
        other => Err(format!("{context}.{key} must be a string or null, got {other}")),
    }
}

fn push_list_item(
    out: &mut Vec<String>,
    seen: &mut HashSet<String>,
    raw: &str,
    max_items: usize,
    max_item_chars: usize,
) {
    let trimmed = raw.trim();
    if trimmed.is_empty() || out.len() >= max_items {
        return;
    }
    let item = truncate_chars(trimmed, max_item_chars);
    if seen.insert(item.to_lowercase()) {
        out.push(item);
    }
}

fn parse_string_list(
    value: &Value,
    context: &str,
    max_items: usize,
    max_item_chars: usize,
) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    match value {
        Value::Null => {}
        Value::String(raw) => {
            for part in raw.split(|c: char| matches!(c, ',' | '\n' | '\r' | '，')) {
                push_list_item(&mut out, &mut seen, part, max_items, max_item_chars);
            }
        }
        Value::Array(entries) => {
            for (index, entry) in entries.iter().enumerate() {
                match entry {
                    Value::String(raw) => {
                        push_list_item(&mut out, &mut seen, raw, max_items, max_item_chars);
                    }
                    other => {
                        return Err(format!(
                            "{context}[{index}] must be a string, got {other}"
                        ));
                    }
                }
            }
        }
        other => {
            return Err(format!(
                "{context} must be an array of strings or a comma/newline separated string, got {other}"
            ));
        }
    }
    Ok(out)
}

fn validate_node_id(raw: &str, context: &str) -> Result<String, String> {
    let id = raw.trim();
    if id.is_empty() {
        return Err(format!("{context}.id must be a non-empty string"));
    }
    if id.chars().any(char::is_control) {
        return Err(format!("{context}.id must not contain control characters"));
    }
    let len = id.chars().count();
    if len > MAX_NODE_ID_CHARS {
        return Err(format!(
            "{context}.id has {len} characters; the maximum is {MAX_NODE_ID_CHARS}"
        ));
    }
    Ok(id.to_string())
}

fn pick_unique(
    matches: Vec<&TopologyNode>,
    needle: &str,
    field: &str,
    context: &str,
) -> Result<Option<String>, String> {
    match matches.len() {
        0 => Ok(None),
        1 => Ok(Some(matches[0].id.clone())),
        _ => {
            let ids = matches
                .iter()
                .map(|node| format!("`{}`", node.id))
                .collect::<Vec<_>>()
                .join(", ");
            Err(format!(
                "{context} `{needle}` is ambiguous ({field} matches nodes {ids}); use an existing node id"
            ))
        }
    }
}

fn resolve_remove_target(raw: &str, nodes: &[TopologyNode], context: &str) -> Result<String, String> {
    let needle = raw.trim();
    if needle.is_empty() {
        return Err(format!("{context} must be a non-empty node id or name"));
    }
    if let Some(node) = nodes.iter().find(|node| node.id == needle) {
        return Ok(node.id.clone());
    }
    let needle_lower = needle.to_lowercase();
    let id_matches: Vec<&TopologyNode> = nodes
        .iter()
        .filter(|node| node.id.to_lowercase() == needle_lower)
        .collect();
    if let Some(id) = pick_unique(id_matches, needle, "id", context)? {
        return Ok(id);
    }
    let alias_matches: Vec<&TopologyNode> = nodes
        .iter()
        .filter(|node| {
            let eq = |field: &str| field.to_lowercase() == needle_lower;
            eq(&node.label)
                || node.hostname.as_deref().is_some_and(eq)
                || node.ip.as_deref().is_some_and(eq)
        })
        .collect();
    if let Some(id) = pick_unique(alias_matches, needle, "label/hostname/ip", context)? {
        return Ok(id);
    }
    Err(format!("unknown node `{needle}` in {context}"))
}

fn resolve_edge_endpoint(raw: &str, nodes: &[TopologyNode], context: &str) -> Result<String, String> {
    let needle = raw.trim();
    if needle.is_empty() {
        return Err(format!("{context} must be a non-empty node id or name"));
    }
    if let Some(node) = nodes.iter().find(|node| node.id == needle) {
        return Ok(node.id.clone());
    }
    let needle_lower = needle.to_lowercase();
    let id_matches: Vec<&TopologyNode> = nodes
        .iter()
        .filter(|node| node.id.to_lowercase() == needle_lower)
        .collect();
    if let Some(id) = pick_unique(id_matches, needle, "id", context)? {
        return Ok(id);
    }
    let label_matches: Vec<&TopologyNode> = nodes
        .iter()
        .filter(|node| node.label.to_lowercase() == needle_lower)
        .collect();
    if let Some(id) = pick_unique(label_matches, needle, "label", context)? {
        return Ok(id);
    }
    let hostname_matches: Vec<&TopologyNode> = nodes
        .iter()
        .filter(|node| {
            node.hostname
                .as_deref()
                .is_some_and(|hostname| hostname.to_lowercase() == needle_lower)
        })
        .collect();
    if let Some(id) = pick_unique(hostname_matches, needle, "hostname", context)? {
        return Ok(id);
    }
    let ip_matches: Vec<&TopologyNode> = nodes
        .iter()
        .filter(|node| {
            node.ip
                .as_deref()
                .is_some_and(|ip| ip.to_lowercase() == needle_lower)
        })
        .collect();
    if let Some(id) = pick_unique(ip_matches, needle, "ip", context)? {
        return Ok(id);
    }
    Err(format!(
        "unknown node `{needle}` in {context}; add the node first or use an existing node id"
    ))
}

fn apply_node_entry(
    entry: &Value,
    index: usize,
    nodes: &mut Vec<TopologyNode>,
) -> Result<(), String> {
    let context = format!("nodes[{index}]");
    let object = entry
        .as_object()
        .ok_or_else(|| format!("{context} must be an object"))?;
    let raw_id = object
        .get("id")
        .filter(|value| !value.is_null())
        .or_else(|| object.get("key"));
    let id = match raw_id {
        Some(Value::String(raw)) => validate_node_id(raw, &context)?,
        Some(other) => return Err(format!("{context}.id must be a string, got {other}")),
        None => return Err(format!("{context} is missing `id`")),
    };
    let existing_index = nodes.iter().position(|node| node.id == id);
    let mut node = match existing_index {
        Some(existing) => nodes[existing].clone(),
        None => TopologyNode {
            id: id.clone(),
            label: id.clone(),
            kind: TopologyNodeKind::Other,
            ip: None,
            hostname: None,
            domain: None,
            os: None,
            services: Vec::new(),
            status: TopologyNodeStatus::Unknown,
            notes: None,
            tags: Vec::new(),
        },
    };
    if let Some(update) = read_opt_string_update(object, "label", MAX_NODE_LABEL_CHARS, &context)? {
        node.label = update.unwrap_or_else(|| node.id.clone());
    }
    if let Some(kind) = read_enum_update(
        object,
        "kind",
        &context,
        NODE_KIND_LIST,
        TopologyNodeKind::parse,
    )? {
        node.kind = kind;
    }
    if let Some(update) =
        read_opt_string_update(object, "ip", MAX_NODE_ATTR_CHARS, &context)?
    {
        node.ip = update;
    }
    if let Some(update) =
        read_opt_string_update(object, "hostname", MAX_NODE_ATTR_CHARS, &context)?
    {
        node.hostname = update;
    }
    if let Some(update) =
        read_opt_string_update(object, "domain", MAX_NODE_ATTR_CHARS, &context)?
    {
        node.domain = update;
    }
    if let Some(update) = read_opt_string_update(object, "os", MAX_NODE_ATTR_CHARS, &context)? {
        node.os = update;
    }
    if let Some(value) = object.get("services") {
        node.services = parse_string_list(
            value,
            &format!("{context}.services"),
            MAX_SERVICES,
            MAX_SERVICE_CHARS,
        )?;
    }
    if let Some(status) = read_enum_update(
        object,
        "status",
        &context,
        NODE_STATUS_LIST,
        TopologyNodeStatus::parse,
    )? {
        node.status = status;
    }
    if let Some(update) = read_opt_string_update(object, "notes", MAX_NOTE_CHARS, &context)? {
        node.notes = update;
    }
    if let Some(value) = object.get("tags") {
        node.tags = parse_string_list(value, &format!("{context}.tags"), MAX_TAGS, MAX_TAG_CHARS)?;
    }

    match existing_index {
        Some(existing) => nodes[existing] = node,
        None => nodes.push(node),
    }
    Ok(())
}

fn apply_remove_nodes(
    raw: &[Value],
    nodes: &mut Vec<TopologyNode>,
    edges: &mut Vec<TopologyEdge>,
) -> Result<(), String> {
    let mut ids = Vec::new();
    for (index, value) in raw.iter().enumerate() {
        let context = format!("remove_nodes[{index}]");
        let Some(name) = value.as_str() else {
            return Err(format!("{context} must be a string, got {value}"));
        };
        let resolved = resolve_remove_target(name, nodes, &context)?;
        if !ids.contains(&resolved) {
            ids.push(resolved);
        }
    }
    if ids.is_empty() {
        return Ok(());
    }
    nodes.retain(|node| !ids.contains(&node.id));
    edges.retain(|edge| !ids.contains(&edge.from) && !ids.contains(&edge.to));
    Ok(())
}

fn required_string_field<'a>(
    object: &'a serde_json::Map<String, Value>,
    primary: &str,
    alias: Option<&str>,
    context: &str,
) -> Result<&'a str, String> {
    let value = object
        .get(primary)
        .filter(|value| !value.is_null())
        .or_else(|| {
            alias.and_then(|alias| object.get(alias)).filter(|value| !value.is_null())
        });
    match value {
        Some(Value::String(text)) => Ok(text.as_str()),
        Some(other) => Err(format!("{context}.{primary} must be a string, got {other}")),
        None => Err(format!("{context} is missing `{primary}`")),
    }
}

fn parse_edge_label_update(
    object: &serde_json::Map<String, Value>,
    context: &str,
) -> Result<String, String> {
    let raw = ["label", "technique", "action"]
        .into_iter()
        .find_map(|key| {
            object
                .get(key)
                .filter(|value| !value.is_null())
                .map(|value| (key, value))
        });
    let Some((key, value)) = raw else {
        return Ok(String::new());
    };
    match value {
        Value::String(text) => {
            let trimmed = text.trim();
            if trimmed.is_empty() {
                Ok(String::new())
            } else {
                Ok(truncate_chars(trimmed, MAX_EDGE_LABEL_CHARS))
            }
        }
        other => Err(format!("{context}.{key} must be a string, got {other}")),
    }
}

fn apply_remove_edges(
    raw: &[Value],
    nodes: &[TopologyNode],
    edges: &mut Vec<TopologyEdge>,
) -> Result<(), String> {
    for (index, value) in raw.iter().enumerate() {
        let context = format!("remove_edges[{index}]");
        let object = value
            .as_object()
            .ok_or_else(|| format!("{context} must be an object with `from` and `to`"))?;
        let from_raw = required_string_field(object, "from", Some("source"), &context)?;
        let from = resolve_edge_endpoint(from_raw, nodes, &format!("{context}.from"))?;
        let to_raw = required_string_field(object, "to", Some("target"), &context)?;
        let to = resolve_edge_endpoint(to_raw, nodes, &format!("{context}.to"))?;
        let label_filter = match object.get("label") {
            None | Some(Value::Null) => None,
            Some(Value::String(text)) => {
                let trimmed = text.trim();
                if trimmed.is_empty() {
                    None
                } else {
                    let display = truncate_chars(trimmed, MAX_EDGE_LABEL_CHARS);
                    let lower = display.to_lowercase();
                    Some((display, lower))
                }
            }
            Some(other) => return Err(format!("{context}.label must be a string, got {other}")),
        };
        let before = edges.len();
        edges.retain(|edge| {
            let endpoint_match = edge.from == from && edge.to == to;
            let label_match = label_filter
                .as_ref()
                .is_none_or(|(_, lower)| edge.label.trim().to_lowercase() == *lower);
            !(endpoint_match && label_match)
        });
        if edges.len() == before {
            let label_desc = label_filter
                .as_ref()
                .map(|(display, _)| format!(" with label `{display}`"))
                .unwrap_or_default();
            return Err(format!(
                "{context}: no edge from `{from}` to `{to}`{label_desc} to remove"
            ));
        }
    }
    Ok(())
}

fn apply_edge_entry(
    value: &Value,
    index: usize,
    nodes: &[TopologyNode],
    edges: &mut Vec<TopologyEdge>,
) -> Result<(), String> {
    let context = format!("edges[{index}]");
    let object = value
        .as_object()
        .ok_or_else(|| format!("{context} must be an object"))?;
    let from_raw = required_string_field(object, "from", Some("source"), &context)?;
    let from = resolve_edge_endpoint(from_raw, nodes, &format!("{context}.from"))?;
    let to_raw = required_string_field(object, "to", Some("target"), &context)?;
    let to = resolve_edge_endpoint(to_raw, nodes, &format!("{context}.to"))?;
    let label = parse_edge_label_update(object, &context)?;
    let kind_update = read_enum_update(
        object,
        "kind",
        &context,
        EDGE_KIND_LIST,
        TopologyEdgeKind::parse,
    )?;
    let status_update = read_enum_update(
        object,
        "status",
        &context,
        EDGE_STATUS_LIST,
        TopologyEdgeStatus::parse,
    )?;
    let notes_update =
        read_opt_string_update(object, "notes", MAX_EDGE_NOTE_CHARS, &context)?;

    let key_label = label.to_lowercase();
    if let Some(existing) = edges.iter_mut().find(|edge| {
        edge.from == from && edge.to == to && edge.label.trim().to_lowercase() == key_label
    }) {
        if let Some(kind) = kind_update {
            existing.kind = kind;
        }
        if let Some(status) = status_update {
            existing.status = status;
        }
        if let Some(notes) = notes_update {
            existing.notes = notes;
        }
    } else {
        edges.push(TopologyEdge {
            from,
            to,
            label,
            kind: kind_update.unwrap_or_default(),
            status: status_update.unwrap_or_default(),
            notes: notes_update.flatten(),
        });
    }
    Ok(())
}

fn parse_title_update(
    object: &serde_json::Map<String, Value>,
) -> Result<Option<Option<String>>, String> {
    let Some(value) = object.get("title") else {
        return Ok(None);
    };
    match value {
        Value::Null => Ok(Some(None)),
        Value::String(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                Ok(Some(None))
            } else {
                Ok(Some(Some(truncate_chars(trimmed, MAX_TITLE_CHARS))))
            }
        }
        other => Err(format!("`title` must be a string or null, got {other}")),
    }
}

fn array_field<'a>(
    object: &'a serde_json::Map<String, Value>,
    key: &str,
) -> Result<Option<&'a Vec<Value>>, String> {
    match object.get(key) {
        None => Ok(None),
        Some(Value::Array(items)) => Ok(Some(items)),
        Some(other) => Err(format!("`{key}` must be an array, got {other}")),
    }
}

/// Validate and incrementally merge a model-supplied `update_topology` input into `existing`.
///
/// Accepted root fields (unknown fields are ignored):
/// * `clear`: boolean — start from an empty topology before applying the other fields;
/// * `title`: string/null — set (trimmed, ≤200 chars) or clear the title;
/// * `remove_nodes`: array of node ids/labels/hostnames/ips — deletes nodes and adjacent edges;
/// * `nodes`: array of node objects (upserted by stable `id`/`key`, only provided fields change);
/// * `remove_edges`: array of `{from, to, label?}` — deletes matching directed edges;
/// * `edges`: array of edge objects (upserted by resolved endpoints + case-insensitive label).
///
/// Order of operations: clear → title → remove_nodes → nodes → remove_edges → edges.
pub fn parse_topology_input(
    input: &Value,
    existing: Option<&SessionTopology>,
) -> Result<SessionTopology, String> {
    let Some(object) = input.as_object() else {
        return Err("topology input must be a JSON object".to_string());
    };
    let clear = match object.get("clear") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(value)) => *value,
        Some(other) => return Err(format!("`clear` must be a boolean, got {other}")),
    };
    let has_title = object.contains_key("title");
    let has_nodes = object.contains_key("nodes");
    let has_edges = object.contains_key("edges");
    let has_remove_nodes = object.contains_key("remove_nodes");
    let has_remove_edges = object.contains_key("remove_edges");
    if !(clear
        || has_title
        || has_nodes
        || has_edges
        || has_remove_nodes
        || has_remove_edges)
    {
        return Err(
            "no topology changes supplied (provide nodes, edges, remove_nodes, remove_edges, title, or clear: true)"
                .to_string(),
        );
    }

    let base = if clear {
        SessionTopology::default()
    } else {
        existing.cloned().unwrap_or_default()
    };
    let mut topology = SessionTopology {
        title: base.title,
        nodes: base.nodes,
        edges: base.edges,
        updated_at_ms: 0,
    };

    if let Some(title_update) = parse_title_update(object)? {
        topology.title = title_update;
    }
    if let Some(raw_nodes) = array_field(object, "remove_nodes")? {
        apply_remove_nodes(raw_nodes, &mut topology.nodes, &mut topology.edges)?;
    }
    if let Some(raw_nodes) = array_field(object, "nodes")? {
        for (index, entry) in raw_nodes.iter().enumerate() {
            apply_node_entry(entry, index, &mut topology.nodes)?;
        }
    }
    if let Some(raw_edges) = array_field(object, "remove_edges")? {
        apply_remove_edges(raw_edges, &topology.nodes, &mut topology.edges)?;
    }
    if let Some(raw_edges) = array_field(object, "edges")? {
        for (index, entry) in raw_edges.iter().enumerate() {
            apply_edge_entry(entry, index, &topology.nodes, &mut topology.edges)?;
        }
    }

    if topology.nodes.len() > MAX_TOPOLOGY_NODES {
        return Err(format!(
            "topology has {} nodes; the maximum is {MAX_TOPOLOGY_NODES}",
            topology.nodes.len()
        ));
    }
    if topology.edges.len() > MAX_TOPOLOGY_EDGES {
        return Err(format!(
            "topology has {} edges; the maximum is {MAX_TOPOLOGY_EDGES}",
            topology.edges.len()
        ));
    }
    topology.updated_at_ms = crate::plan::now_ms();
    Ok(topology)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "oxsy-topology-{name}-{}-{}",
            std::process::id(),
            crate::plan::now_ms()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn node<'a>(topology: &'a SessionTopology, id: &str) -> &'a TopologyNode {
        topology
            .nodes
            .iter()
            .find(|node| node.id == id)
            .unwrap_or_else(|| panic!("node {id} missing"))
    }

    #[test]
    fn enums_accept_documented_aliases_and_reject_unknown_values() {
        assert_eq!(TopologyNodeKind::parse("server"), Some(TopologyNodeKind::Host));
        assert_eq!(TopologyNodeKind::parse("domain-controller"), Some(TopologyNodeKind::Dc));
        assert_eq!(TopologyNodeKind::parse("subnet"), Some(TopologyNodeKind::Network));
        assert_eq!(TopologyNodeKind::parse("account"), Some(TopologyNodeKind::User));
        assert_eq!(TopologyNodeKind::parse("vulnerability"), Some(TopologyNodeKind::Vuln));
        assert_eq!(TopologyNodeKind::parse("ticket"), Some(TopologyNodeKind::Credential));
        assert_eq!(TopologyNodeKind::parse("nope"), None);

        assert_eq!(TopologyNodeStatus::parse("found"), Some(TopologyNodeStatus::Discovered));
        assert_eq!(TopologyNodeStatus::parse("pwned"), Some(TopologyNodeStatus::Compromised));
        assert_eq!(
            TopologyNodeStatus::parse("domain_admin"),
            Some(TopologyNodeStatus::Controlled)
        );
        assert_eq!(TopologyNodeStatus::parse("denied"), Some(TopologyNodeStatus::Blocked));
        assert_eq!(TopologyNodeStatus::parse("nope"), None);

        assert_eq!(TopologyEdgeKind::parse("acl"), Some(TopologyEdgeKind::Attack));
        assert_eq!(
            TopologyEdgeKind::parse("privilege-escalation"),
            Some(TopologyEdgeKind::Attack)
        );
        assert_eq!(TopologyEdgeKind::parse("reachable"), Some(TopologyEdgeKind::Network));
        assert_eq!(TopologyEdgeKind::parse("members"), Some(TopologyEdgeKind::Membership));
        assert_eq!(TopologyEdgeKind::parse("delegation"), Some(TopologyEdgeKind::Trust));
        assert_eq!(TopologyEdgeKind::parse("nope"), None);

        assert_eq!(TopologyEdgeStatus::parse("verified"), Some(TopologyEdgeStatus::Confirmed));
        assert_eq!(TopologyEdgeStatus::parse("suspected"), Some(TopologyEdgeStatus::Potential));
        assert_eq!(TopologyEdgeStatus::parse("tried"), Some(TopologyEdgeStatus::Attempted));
        assert_eq!(TopologyEdgeStatus::parse("blocked"), Some(TopologyEdgeStatus::Failed));
        assert_eq!(TopologyEdgeStatus::parse("nope"), None);
    }

    #[test]
    fn parse_topology_input_normalizes_aliases_and_increments() {
        let topology = parse_topology_input(
            &json!({
                "title": "  sec.lab 内网  ",
                "nodes": [
                    {"key": "domain:sec.lab", "label": "sec.lab", "kind": "domain", "status": "found"},
                    {
                        "id": "dc",
                        "label": "AD.sec.lab",
                        "kind": "domain-controller",
                        "ip": "192.168.111.10",
                        "hostname": "AD.sec.lab",
                        "domain": "sec.lab",
                        "services": "LDAP, DNS\nKerberos, ldap",
                        "tags": "dc, ad",
                        "status": "pwned",
                        "notes": "domain controller"
                    },
                    {"id": "mhtlv1", "label": "MHTLV1", "kind": "computer", "status": "owned"}
                ],
                "edges": [
                    {
                        "source": "mhtlv1",
                        "target": "dc",
                        "technique": "WriteOwner",
                        "kind": "acl",
                        "status": "verified",
                        "notes": "GenericWrite on GATE$"
                    },
                    {
                        "from": "MHTLV1",
                        "to": "AD.sec.lab",
                        "action": "AS-REP roast",
                        "kind": "privilege_escalation",
                        "status": "possible"
                    }
                ]
            }),
            None,
        )
        .unwrap();
        assert!(topology.updated_at_ms > 0);
        assert_eq!(topology.title.as_deref(), Some("sec.lab 内网"));
        assert_eq!(topology.nodes.len(), 3);
        assert_eq!(topology.nodes[0].id, "domain:sec.lab");
        assert_eq!(topology.nodes[0].kind, TopologyNodeKind::Domain);
        assert_eq!(topology.nodes[0].status, TopologyNodeStatus::Discovered);
        let dc = node(&topology, "dc");
        assert_eq!(dc.kind, TopologyNodeKind::Dc);
        assert_eq!(dc.status, TopologyNodeStatus::Compromised);
        assert_eq!(dc.services, vec!["LDAP", "DNS", "Kerberos"]);
        assert_eq!(dc.tags, vec!["dc", "ad"]);
        let mhtlv1 = node(&topology, "mhtlv1");
        assert_eq!(mhtlv1.kind, TopologyNodeKind::Host);
        assert_eq!(mhtlv1.status, TopologyNodeStatus::Compromised);

        assert_eq!(topology.edges.len(), 2);
        let first = &topology.edges[0];
        assert_eq!(first.from, "mhtlv1");
        assert_eq!(first.to, "dc");
        assert_eq!(first.label, "WriteOwner");
        assert_eq!(first.kind, TopologyEdgeKind::Attack);
        assert_eq!(first.status, TopologyEdgeStatus::Confirmed);
        assert_eq!(first.notes.as_deref(), Some("GenericWrite on GATE$"));
        let second = &topology.edges[1];
        assert_eq!(second.from, "mhtlv1");
        assert_eq!(second.to, "dc");
        assert_eq!(second.label, "AS-REP roast");
        assert_eq!(second.kind, TopologyEdgeKind::Attack);
        assert_eq!(second.status, TopologyEdgeStatus::Potential);
    }

    #[test]
    fn parse_topology_input_defaults_and_incremental_upsert_preserves_fields() {
        let first = parse_topology_input(
            &json!({
                "nodes": [
                    {
                        "id": "user:gate$",
                        "label": "GATE$",
                        "kind": "user",
                        "ip": "192.168.111.20",
                        "hostname": "GATE$",
                        "domain": "sec.lab",
                        "os": "Windows",
                        "services": ["SMB", "SMB", "LDAP"],
                        "status": "discovered",
                        "notes": "service account",
                        "tags": ["kerberoastable"]
                    },
                    {"id": "plain"}
                ],
                "edges": [
                    {"from": "user:gate$", "to": "plain", "label": "MemberOf"}
                ]
            }),
            None,
        )
        .unwrap();
        assert_eq!(node(&first, "plain").label, "plain");
        assert_eq!(node(&first, "plain").kind, TopologyNodeKind::Other);
        assert_eq!(node(&first, "plain").status, TopologyNodeStatus::Unknown);
        assert!(node(&first, "plain").ip.is_none());
        assert_eq!(first.edges[0].kind, TopologyEdgeKind::Attack);
        assert_eq!(first.edges[0].status, TopologyEdgeStatus::Confirmed);

        // Only label/status on the node and status/notes on the edge: everything else is kept.
        let second = parse_topology_input(
            &json!({
                "title": "sec.lab",
                "nodes": [
                    {"id": "user:gate$", "label": "GATE$ (svc)", "status": "compromised"}
                ],
                "edges": [
                    {"from": "GATE$ (svc)", "to": "plain", "label": "memberof", "status": "attempted", "notes": "trying"}
                ]
            }),
            Some(&first),
        )
        .unwrap();
        assert_eq!(second.title.as_deref(), Some("sec.lab"));
        let gate = node(&second, "user:gate$");
        assert_eq!(gate.label, "GATE$ (svc)");
        assert_eq!(gate.ip.as_deref(), Some("192.168.111.20"));
        assert_eq!(gate.hostname.as_deref(), Some("GATE$"));
        assert_eq!(gate.domain.as_deref(), Some("sec.lab"));
        assert_eq!(gate.os.as_deref(), Some("Windows"));
        assert_eq!(gate.services, vec!["SMB", "LDAP"]);
        assert_eq!(gate.status, TopologyNodeStatus::Compromised);
        assert_eq!(gate.notes.as_deref(), Some("service account"));
        assert_eq!(gate.tags, vec!["kerberoastable"]);
        assert_eq!(second.edges.len(), 1);
        assert_eq!(second.edges[0].label, "MemberOf");
        assert_eq!(second.edges[0].status, TopologyEdgeStatus::Attempted);
        assert_eq!(second.edges[0].notes.as_deref(), Some("trying"));
        assert_eq!(second.edges[0].kind, TopologyEdgeKind::Attack);

        // Explicit nulls clear optional fields; a new edge defaults kind/status.
        let third = parse_topology_input(
            &json!({
                "nodes": [
                    {"id": "user:gate$", "ip": null, "notes": "  ", "services": null, "tags": ""}
                ],
                "edges": [
                    {"from": "user:gate$", "to": "plain"}
                ]
            }),
            Some(&second),
        )
        .unwrap();
        let gate = node(&third, "user:gate$");
        assert!(gate.ip.is_none());
        assert!(gate.notes.is_none());
        assert!(gate.services.is_empty());
        assert!(gate.tags.is_empty());
        assert_eq!(third.edges.len(), 2);
        assert_eq!(third.edges[1].label, "");
        assert_eq!(third.edges[1].kind, TopologyEdgeKind::Attack);
        assert_eq!(third.edges[1].status, TopologyEdgeStatus::Confirmed);
    }

    #[test]
    fn parse_topology_input_resolves_endpoints_and_removes_nodes_and_edges() {
        let topology = parse_topology_input(
            &json!({
                "nodes": [
                    {"id": "mhtlv1", "label": "MHTLV1", "kind": "host", "hostname": "MHTLV1.sec.lab", "ip": "192.168.111.21"},
                    {"id": "gate", "label": "GATE$", "kind": "user", "ip": "192.168.111.20"},
                    {"id": "main", "label": "MAIN", "kind": "host", "hostname": "MAIN.sec.lab"},
                    {"id": "admin", "label": "Administrator", "kind": "user"}
                ],
                "edges": [
                    {"from": "MHTLV1", "to": "GATE$", "label": "WriteOwner"},
                    {"from": "192.168.111.21", "to": "192.168.111.20", "label": "RBCD", "kind": "member"},
                    {"from": "main.sec.lab", "to": "GATE$", "label": "S4U2Proxy", "kind": "delegate"},
                    {"from": "Administrator", "to": "Administrator", "label": "self"}
                ]
            }),
            None,
        )
        .unwrap();
        assert_eq!(topology.edges[0].from, "mhtlv1");
        assert_eq!(topology.edges[0].to, "gate");
        assert_eq!(topology.edges[1].from, "mhtlv1");
        assert_eq!(topology.edges[1].to, "gate");
        assert_eq!(topology.edges[1].kind, TopologyEdgeKind::Membership);
        assert_eq!(topology.edges[2].from, "main");
        assert_eq!(topology.edges[2].kind, TopologyEdgeKind::Trust);
        assert_eq!(topology.edges[3].from, "admin");
        assert_eq!(topology.edges[3].to, "admin");

        // Remove one labelled edge, leaving the other edge between the same endpoints.
        let trimmed = parse_topology_input(
            &json!({"remove_edges": [{"from": "MHTLV1", "to": "GATE$", "label": "writeowner"}]}),
            Some(&topology),
        )
        .unwrap();
        assert_eq!(trimmed.edges.len(), 3);
        assert!(trimmed.edges.iter().all(|edge| edge.label != "WriteOwner"));

        // Removing without a label removes every edge between the pair.
        let trimmed = parse_topology_input(
            &json!({"remove_edges": [{"from": "mhtlv1", "to": "gate"}]}),
            Some(&trimmed),
        )
        .unwrap();
        assert_eq!(trimmed.edges.len(), 2);
        assert!(trimmed.edges.iter().all(|edge| !(edge.from == "mhtlv1" && edge.to == "gate")));

        // Removing a node deletes all adjacent edges (including the self-loop on Administrator).
        let trimmed = parse_topology_input(
            &json!({"remove_nodes": ["Administrator"]}),
            Some(&trimmed),
        )
        .unwrap();
        assert_eq!(trimmed.nodes.len(), 3);
        assert_eq!(trimmed.edges.len(), 1);

        // Node removal also works by hostname/ip/label; ambiguous/unknown names fail clearly.
        let by_hostname = parse_topology_input(
            &json!({"remove_nodes": ["MAIN.sec.lab"]}),
            Some(&topology),
        )
        .unwrap();
        assert!(!by_hostname.nodes.iter().any(|node| node.id == "main"));
        assert!(by_hostname.edges.iter().all(|edge| edge.from != "main" && edge.to != "main"));
        let by_ip = parse_topology_input(
            &json!({"remove_nodes": ["192.168.111.21"]}),
            Some(&topology),
        )
        .unwrap();
        assert!(!by_ip.nodes.iter().any(|node| node.id == "mhtlv1"));
        assert!(by_ip.edges.iter().all(|edge| edge.from != "mhtlv1" && edge.to != "mhtlv1"));

        let ambiguous = parse_topology_input(
            &json!({
                "nodes": [
                    {"id": "a", "label": "same"},
                    {"id": "b", "label": "same"}
                ]
            }),
            None,
        )
        .unwrap();
        let err = parse_topology_input(&json!({"remove_nodes": ["same"]}), Some(&ambiguous))
            .unwrap_err();
        assert!(err.contains("ambiguous"), "{err}");
        let err = parse_topology_input(&json!({"remove_nodes": ["ghost"]}), Some(&ambiguous))
            .unwrap_err();
        assert!(err.contains("unknown node `ghost`"), "{err}");

        let err = parse_topology_input(
            &json!({"remove_edges": [{"from": "main", "to": "gate", "label": "missing"}]}),
            Some(&topology),
        )
        .unwrap_err();
        assert!(err.contains("no edge from `main` to `gate` with label `missing`"), "{err}");
        let err = parse_topology_input(
            &json!({"remove_edges": [{"from": "gate", "to": "main"}]}),
            Some(&trimmed),
        )
        .unwrap_err();
        assert!(err.contains("no edge"), "{err}");
    }

    #[test]
    fn parse_topology_input_reports_unknown_and_ambiguous_endpoints() {
        let base = parse_topology_input(
            &json!({
                "nodes": [
                    {"id": "host-a", "label": "dup", "kind": "host", "ip": "10.0.0.1"},
                    {"id": "host-b", "label": "dup", "kind": "host", "ip": "10.0.0.1"}
                ]
            }),
            None,
        )
        .unwrap();
        let err = parse_topology_input(
            &json!({"edges": [{"from": "host-a", "to": "missing"}]}),
            Some(&base),
        )
        .unwrap_err();
        assert!(err.contains("unknown node `missing`"), "{err}");
        assert!(err.contains("add the node first or use an existing node id"), "{err}");

        let err = parse_topology_input(
            &json!({"edges": [{"from": "HOST-A", "to": "dup"}]}),
            Some(&base),
        )
        .unwrap_err();
        assert!(err.contains("ambiguous"), "{err}");
        let err = parse_topology_input(
            &json!({"edges": [{"from": "host-a", "to": "10.0.0.1"}]}),
            Some(&base),
        )
        .unwrap_err();
        assert!(err.contains("ambiguous"), "{err}");
        // Case-insensitive ids still resolve before labels.
        let ok = parse_topology_input(
            &json!({"edges": [{"from": "HOST-A", "to": "host-b"}]}),
            Some(&base),
        )
        .unwrap();
        assert_eq!(ok.edges.len(), 1);
    }

    #[test]
    fn parse_topology_input_clear_and_structural_validation() {
        let base = parse_topology_input(
            &json!({
                "title": "old",
                "nodes": [{"id": "a", "label": "A"}],
                "edges": [{"from": "a", "to": "a"}]
            }),
            None,
        )
        .unwrap();

        let cleared = parse_topology_input(&json!({"clear": true}), Some(&base)).unwrap();
        assert!(cleared.title.is_none());
        assert!(cleared.nodes.is_empty());
        assert!(cleared.edges.is_empty());

        let reset = parse_topology_input(
            &json!({
                "clear": true,
                "title": "new",
                "nodes": [{"id": "b", "kind": "host"}]
            }),
            Some(&base),
        )
        .unwrap();
        assert_eq!(reset.title.as_deref(), Some("new"));
        assert_eq!(reset.nodes.len(), 1);
        assert_eq!(reset.nodes[0].id, "b");
        assert!(reset.edges.is_empty());

        assert!(parse_topology_input(&json!(null), None).unwrap_err().contains("JSON object"));
        assert!(parse_topology_input(&json!({}), None).unwrap_err().contains("no topology changes"));
        assert!(
            parse_topology_input(&json!({"clear": false}), None)
                .unwrap_err()
                .contains("no topology changes")
        );
        assert!(parse_topology_input(&json!({"clear": "yes"}), None)
            .unwrap_err()
            .contains("`clear` must be a boolean"));
        assert!(parse_topology_input(&json!({"nodes": "nope"}), None)
            .unwrap_err()
            .contains("`nodes` must be an array"));
        assert!(parse_topology_input(&json!({"nodes": [42]}), None)
            .unwrap_err()
            .contains("must be an object"));
        assert!(parse_topology_input(&json!({"nodes": [{"id": ""}]}), None)
            .unwrap_err()
            .contains("non-empty"));
        assert!(parse_topology_input(&json!({"nodes": [{"id": "bad\nid"}]}), None)
            .unwrap_err()
            .contains("control characters"));
        let long_id = "x".repeat(MAX_NODE_ID_CHARS + 1);
        assert!(parse_topology_input(&json!({"nodes": [{"id": long_id}]}), None)
            .unwrap_err()
            .contains("maximum"));
        assert!(parse_topology_input(&json!({"nodes": [{"id": "a", "kind": "bogus"}]}), None)
            .unwrap_err()
            .contains("allowed: domain, dc, host, network, user, group, credential, vuln, flag, other"));
        assert!(parse_topology_input(&json!({"nodes": [{"id": "a", "status": "bogus"}]}), None)
            .unwrap_err()
            .contains("allowed: unknown, discovered, compromised, controlled, blocked"));
        assert!(parse_topology_input(&json!({"nodes": [{"id": "a", "services": [1]}]}), None)
            .unwrap_err()
            .contains("must be a string"));
        assert!(parse_topology_input(&json!({"nodes": [{"id": "a"}], "edges": [{"from": "a"}]}), None)
            .unwrap_err()
            .contains("missing `to`"));
        assert!(parse_topology_input(
            &json!({"nodes": [{"id": "a"}], "edges": [{"from": "a", "to": "a", "kind": "bogus"}]}),
            None
        )
        .unwrap_err()
        .contains("allowed: attack, network, membership, trust, other"));
        assert!(parse_topology_input(
            &json!({"nodes": [{"id": "a"}], "edges": [{"from": "a", "to": "a", "status": "bogus"}]}),
            None
        )
        .unwrap_err()
        .contains("allowed: confirmed, potential, attempted, failed"));
        assert!(parse_topology_input(
            &json!({"nodes": [{"id": "a"}], "remove_edges": [{"from": "a"}]}),
            None
        )
        .unwrap_err()
        .contains("missing `to`"));
        // Unknown fields are ignored when at least one recognized field is present.
        let unknown_ok =
            parse_topology_input(&json!({"title": "ok", "future_field": {"x": 1}}), None).unwrap();
        assert_eq!(unknown_ok.title.as_deref(), Some("ok"));
    }

    #[test]
    fn parse_topology_input_truncates_long_fields_and_enforces_limits() {
        let long = "长".repeat(MAX_NOTE_CHARS + 50);
        let long_label = "标".repeat(MAX_NODE_LABEL_CHARS + 20);
        let topology = parse_topology_input(
            &json!({
                "title": "题".repeat(MAX_TITLE_CHARS + 10),
                "nodes": [{
                    "id": "n1",
                    "label": long_label,
                    "notes": long,
                    "services": (0..MAX_SERVICES + 5).map(|i| format!("svc-{i}-{}", "x".repeat(100))).collect::<Vec<_>>(),
                    "tags": "t1, t2, T1, , t3"
                }],
                "edges": [{
                    "from": "n1",
                    "to": "n1",
                    "label": "技".repeat(MAX_EDGE_LABEL_CHARS + 10),
                    "notes": "注".repeat(MAX_EDGE_NOTE_CHARS + 10)
                }]
            }),
            None,
        )
        .unwrap();
        assert_eq!(topology.title.as_deref().unwrap().chars().count(), MAX_TITLE_CHARS);
        assert!(topology.title.as_deref().unwrap().ends_with('…'));
        let node = node(&topology, "n1");
        assert_eq!(node.label.chars().count(), MAX_NODE_LABEL_CHARS);
        assert!(node.label.ends_with('…'));
        assert_eq!(node.notes.as_deref().unwrap().chars().count(), MAX_NOTE_CHARS);
        assert_eq!(node.services.len(), MAX_SERVICES);
        assert_eq!(node.services[0].chars().count(), MAX_SERVICE_CHARS);
        assert_eq!(node.tags, vec!["t1", "t2", "t3"]);
        let edge = &topology.edges[0];
        assert_eq!(edge.label.chars().count(), MAX_EDGE_LABEL_CHARS);
        assert_eq!(edge.notes.as_deref().unwrap().chars().count(), MAX_EDGE_NOTE_CHARS);

        let too_many_nodes: Vec<Value> = (0..=MAX_TOPOLOGY_NODES)
            .map(|i| json!({"id": format!("n{i}")}))
            .collect();
        let err = parse_topology_input(&json!({"nodes": too_many_nodes}), None).unwrap_err();
        assert!(err.contains(&format!("maximum is {MAX_TOPOLOGY_NODES}")), "{err}");

        let many_edges: Vec<Value> = (0..=MAX_TOPOLOGY_EDGES)
            .map(|i| json!({"from": "n", "to": "n", "label": format!("e{i}")}))
            .collect();
        let err = parse_topology_input(
            &json!({"nodes": [{"id": "n"}], "edges": many_edges}),
            None,
        )
        .unwrap_err();
        assert!(err.contains(&format!("maximum is {MAX_TOPOLOGY_EDGES}")), "{err}");
    }

    #[test]
    fn save_load_delete_roundtrip_corrupt_and_path_safety() {
        let dir = temp_dir("roundtrip");
        assert!(load_topology(&dir, "sess-1").is_none());

        let topology = parse_topology_input(
            &json!({
                "title": "sec.lab",
                "nodes": [{"id": "dc", "label": "AD", "kind": "dc", "ip": "192.168.111.10"}],
                "edges": [{"from": "dc", "to": "dc", "label": "self"}]
            }),
            None,
        )
        .unwrap();
        save_topology(&dir, "sess-1", &topology).unwrap();
        assert_eq!(load_topology(&dir, "sess-1"), Some(topology.clone()));

        // Persisted JSON keeps the documented wire shape (no-null optional fields omitted).
        let raw: Value = serde_json::from_slice(
            &fs::read(topology_path(&dir, "sess-1").unwrap()).unwrap(),
        )
        .unwrap();
        assert_eq!(raw["title"], "sec.lab");
        assert_eq!(raw["nodes"][0]["kind"], "dc");
        assert!(raw["nodes"][0].get("os").is_none());
        assert_eq!(raw["edges"][0]["label"], "self");

        // Missing fields in an older file fall back to defaults; empty label becomes the id.
        let legacy = parse_topology_input(
            &json!({"nodes": [{"id": "a"}], "edges": [{"from": "a", "to": "a"}]}),
            None,
        )
        .unwrap();
        let mut legacy_value = serde_json::to_value(&legacy).unwrap();
        legacy_value["nodes"][0].as_object_mut().unwrap().remove("label");
        legacy_value["nodes"][0].as_object_mut().unwrap().remove("kind");
        legacy_value["nodes"][0].as_object_mut().unwrap().remove("status");
        fs::write(
            topology_path(&dir, "legacy").unwrap(),
            serde_json::to_vec(&legacy_value).unwrap(),
        )
        .unwrap();
        let loaded = load_topology(&dir, "legacy").unwrap();
        assert_eq!(loaded.nodes[0].label, "a");
        assert_eq!(loaded.nodes[0].kind, TopologyNodeKind::Other);
        assert_eq!(loaded.nodes[0].status, TopologyNodeStatus::Unknown);
        assert_eq!(loaded.edges[0].kind, TopologyEdgeKind::Attack);
        assert_eq!(loaded.edges[0].status, TopologyEdgeStatus::Confirmed);

        // Empty topology is treated as absent on load.
        let empty = SessionTopology::default();
        save_topology(&dir, "empty", &empty).unwrap();
        assert!(load_topology(&dir, "empty").is_none());

        // Corrupt file is ignored.
        fs::write(topology_path(&dir, "sess-1").unwrap(), b"{not json").unwrap();
        assert!(load_topology(&dir, "sess-1").is_none());

        delete_topology(&dir, "sess-1").unwrap();
        assert!(load_topology(&dir, "sess-1").is_none());
        delete_topology(&dir, "sess-1").unwrap();

        // Invalid session ids never escape the session directory.
        assert!(topology_path(&dir, "../evil").is_none());
        assert!(topology_path(&dir, "a/b").is_none());
        assert!(topology_path(&dir, "..").is_none());
        assert!(topology_path(&dir, "").is_none());
        assert!(topology_path(&dir, &"a".repeat(129)).is_none());
        assert!(topology_path(&dir, "3eaa05a6-37eb-46eb-8725-6ce5f58f02f5").is_some());
        assert!(save_topology(&dir, "../evil", &empty).is_err());
        delete_topology(&dir, "../evil").unwrap();
        assert!(load_topology(&dir, "../evil").is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn deleted_session_tombstone_blocks_late_topology_saves() {
        let dir = temp_dir("tombstone");
        let topology = parse_topology_input(
            &json!({"nodes": [{"id": "a", "label": "A"}]}),
            None,
        )
        .unwrap();
        mark_session_deleted(&dir, "sess-tomb");
        assert!(session_is_tombstoned(&dir, "sess-tomb"));
        let err = save_topology(&dir, "sess-tomb", &topology).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
        assert!(load_topology(&dir, "sess-tomb").is_none());
        assert!(!topology_path(&dir, "sess-tomb").unwrap().exists());
        // Other sessions remain writable.
        save_topology(&dir, "sess-live", &topology).unwrap();
        assert_eq!(load_topology(&dir, "sess-live"), Some(topology));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn merge_published_topology_never_clobbers_newer_nodes() {
        let dir = temp_dir("merge-published");
        let older_event = SessionTopology {
            title: Some("old".into()),
            nodes: parse_topology_input(&json!({"nodes": [{"id": "old", "label": "OLD"}]}), None)
                .unwrap()
                .nodes,
            edges: Vec::new(),
            updated_at_ms: 1_000,
        };
        let newer_persisted = SessionTopology {
            title: Some("new".into()),
            nodes: parse_topology_input(
                &json!({"nodes": [{"id": "old", "label": "OLD (new)"}, {"id": "new", "label": "NEW"}]}),
                None,
            )
            .unwrap()
            .nodes,
            edges: Vec::new(),
            updated_at_ms: 2_000,
        };
        save_topology(&dir, "sess-merge", &newer_persisted).unwrap();
        // A stale snapshot event arriving after the newer persisted graph must be ignored.
        merge_published_topology(&dir, "sess-merge", &older_event).unwrap();
        assert_eq!(load_topology(&dir, "sess-merge"), Some(newer_persisted.clone()));

        // An older clear event must not wipe the newer persisted graph either.
        let stale_clear = SessionTopology { updated_at_ms: 1_500, ..Default::default() };
        merge_published_topology(&dir, "sess-merge", &stale_clear).unwrap();
        assert!(load_topology(&dir, "sess-merge").is_some());

        // A newer event missing a node that another writer just added keeps that node.
        let newer_event = SessionTopology {
            title: Some("new".into()),
            nodes: parse_topology_input(
                &json!({"nodes": [{"id": "old", "label": "OLD (new)"}, {"id": "event-only", "label": "E"}]}),
                None,
            )
            .unwrap()
            .nodes,
            edges: Vec::new(),
            updated_at_ms: 3_000,
        };
        merge_published_topology(&dir, "sess-merge", &newer_event).unwrap();
        let merged = load_topology(&dir, "sess-merge").unwrap();
        assert!(merged.nodes.iter().any(|n| n.id == "new"));
        assert!(merged.nodes.iter().any(|n| n.id == "event-only"));
        assert_eq!(merged.updated_at_ms, 3_000);

        // A newer clear event deletes the persisted file.
        let fresh_clear = SessionTopology { updated_at_ms: 4_000, ..Default::default() };
        merge_published_topology(&dir, "sess-merge", &fresh_clear).unwrap();
        assert!(load_topology(&dir, "sess-merge").is_none());

        // Tombstoned sessions are never recreated.
        mark_session_deleted(&dir, "sess-merge");
        merge_published_topology(
            &dir,
            "sess-merge",
            &SessionTopology { nodes: newer_persisted.nodes.clone(), updated_at_ms: 5_000, ..Default::default() },
        )
        .unwrap();
        assert!(load_topology(&dir, "sess-merge").is_none());
        let _ = fs::remove_dir_all(&dir);
    }
}
