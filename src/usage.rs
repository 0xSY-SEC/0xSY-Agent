//! Unified Token usage ledger (Token 用量监测方案 §3).
//!
//! Every successful model turn is recorded once by the provider layer through
//! [`UsageStore::record`]. Records are kept in memory and appended to a JSONL file:
//!
//! ```text
//! <session_dir>/usage/usage.jsonl
//! ```
//!
//! On startup the file is loaded into memory, malformed / invalid-UTF-8 lines are skipped with a
//! WARN and the file is atomically rewritten clean, and the ledger is pruned to the most recent
//! 365 days / 200,000 records (the file is atomically rewritten when pruning removed anything).
//! An unreadable ledger file is moved aside to `<file>.corrupt-<ts>` before starting empty.
//!
//! Records are appended to memory synchronously (immediately queryable) while disk writes go
//! through a background writer thread so [`UsageStore::record`] never blocks the model call path
//! on filesystem I/O. [`UsageStore::flush`] waits for queued writes and `Drop` drains them.
//!
//! The store answers the queries needed by the usage dashboard / API:
//!
//! * [`UsageStore::query`] — filtered, `ts_ms` descending, paginated records;
//! * [`UsageStore::overview`] — aggregated totals and `by_*` breakdowns;
//! * [`UsageStore::filters`] — distinct projects/models/sources/agents for filter dropdowns;
//! * [`UsageStore::export_csv`] — RFC 4180 CSV export.

use crate::core::events::UsageTotals;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex, RwLock};
use std::thread::JoinHandle;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Maximum number of records kept in the ledger (enforced at startup and at runtime).
pub const MAX_RECORDS: usize = 200_000;
/// Retention window in days (enforced at startup and at runtime).
pub const RETENTION_DAYS: u64 = 365;
/// Check retention/count limits every N appended records at runtime.
pub const PRUNE_CHECK_EVERY: u64 = 512;
/// Also check retention at least once per hour while the process is running.
pub const PRUNE_INTERVAL_MS: u64 = 60 * 60 * 1000;
/// Runtime count-prune slack: only rewrite the ledger once the in-memory length exceeds
/// `MAX_RECORDS + PRUNE_COUNT_SLACK`, then trim back to `MAX_RECORDS`.
pub const PRUNE_COUNT_SLACK: usize = 2048;
/// Top-N cap for `by_session` / `by_agent` in [`UsageOverview`].
pub const TOP_GROUP_LIMIT: usize = 100;
/// Day boundary timezone offset used by `by_day` (UTC+8).
pub const DAY_TZ_OFFSET_MS: i64 = 8 * 60 * 60 * 1000;
/// Milliseconds per day.
const MS_PER_DAY: u64 = 24 * 60 * 60 * 1000;
/// Missing `agent_id` / `agent_type` bucket.
pub const UNKNOWN_AGENT: &str = "unknown";
/// CSV header for [`UsageStore::export_csv`].
pub const CSV_HEADER: &str = "ts_ms,project,session,agent_id,agent_type,source,model,provider,run_id,turn,input_tokens,output_tokens,cache_read_input_tokens,cache_creation_input_tokens,total_tokens";

/// Default JSONL ledger path under a session directory: `<session_dir>/usage/usage.jsonl`.
pub fn usage_file_path(session_dir: &Path) -> PathBuf {
    session_dir.join("usage").join("usage.jsonl")
}

/// Why a model call was made (Token 用量监测方案 §3.2).
///
/// Serialized as the dotted string (`"chat.main"`, `"memory.extract"`, ...).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum UsageSource {
    ChatMain,
    ChatSubagent,
    MemoryExtract,
    MemoryConsolidate,
    TitleAuto,
    ContextCompact,
    Other,
}

impl UsageSource {
    /// All variants in dashboard display order.
    pub const ALL: [UsageSource; 7] = [
        UsageSource::ChatMain,
        UsageSource::ChatSubagent,
        UsageSource::MemoryExtract,
        UsageSource::MemoryConsolidate,
        UsageSource::TitleAuto,
        UsageSource::ContextCompact,
        UsageSource::Other,
    ];

    /// Canonical dotted string representation.
    pub fn as_str(&self) -> &'static str {
        match self {
            UsageSource::ChatMain => "chat.main",
            UsageSource::ChatSubagent => "chat.subagent",
            UsageSource::MemoryExtract => "memory.extract",
            UsageSource::MemoryConsolidate => "memory.consolidate",
            UsageSource::TitleAuto => "title.auto",
            UsageSource::ContextCompact => "context.compact",
            UsageSource::Other => "other",
        }
    }
}

impl fmt::Display for UsageSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for UsageSource {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            "chat.main" => Ok(UsageSource::ChatMain),
            "chat.subagent" => Ok(UsageSource::ChatSubagent),
            "memory.extract" => Ok(UsageSource::MemoryExtract),
            "memory.consolidate" => Ok(UsageSource::MemoryConsolidate),
            "title.auto" => Ok(UsageSource::TitleAuto),
            "context.compact" => Ok(UsageSource::ContextCompact),
            "other" => Ok(UsageSource::Other),
            other => Err(format!("unknown usage source: {other}")),
        }
    }
}

impl Serialize for UsageSource {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for UsageSource {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        raw.parse().map_err(serde::de::Error::custom)
    }
}

/// One persisted usage record (Token 用量监测方案 §3.3).
///
/// `model` is the effective model that actually produced the response (after any fallback),
/// while `requested_model` is the configured model the caller asked for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsageRecord {
    pub id: String,
    pub ts_ms: u64,
    pub source: UsageSource,
    pub actor_id: Option<String>,
    pub project_id: Option<String>,
    pub project_name: Option<String>,
    pub session_id: Option<String>,
    pub session_title: Option<String>,
    pub run_id: Option<String>,
    pub agent_id: Option<String>,
    pub agent_type: Option<String>,
    pub parent_agent_id: Option<String>,
    pub task_id: Option<String>,
    pub turn: Option<u32>,
    pub model: String,
    pub requested_model: String,
    pub provider: String,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cache_read_input_tokens: u64,
    pub cache_creation_input_tokens: u64,
}

impl UsageRecord {
    /// Sum of the four token counters (`input` is uncached input).
    pub fn total_tokens(&self) -> u64 {
        self.input_tokens
            .saturating_add(self.output_tokens)
            .saturating_add(self.cache_read_input_tokens)
            .saturating_add(self.cache_creation_input_tokens)
    }

    /// `cache_read / (input + cache_read + cache_creation)`; `0.0` when the denominator is 0.
    pub fn cache_hit_rate(&self) -> f64 {
        cache_hit_rate(
            self.input_tokens,
            self.cache_read_input_tokens,
            self.cache_creation_input_tokens,
        )
    }
}

fn cache_hit_rate(input_tokens: u64, cache_read_input_tokens: u64, cache_creation_input_tokens: u64) -> f64 {
    let denom = input_tokens
        .saturating_add(cache_read_input_tokens)
        .saturating_add(cache_creation_input_tokens);
    if denom == 0 {
        0.0
    } else {
        cache_read_input_tokens as f64 / denom as f64
    }
}

/// Per-call attribution metadata passed into the provider layer (`LlmTurnRequest::usage`).
#[derive(Clone)]
pub struct UsageMeta {
    /// Ledger that receives the record on a successful response.
    pub store: Arc<UsageStore>,
    pub source: UsageSource,
    pub actor_id: Option<String>,
    pub project_id: Option<String>,
    pub project_name: Option<String>,
    pub session_id: Option<String>,
    pub session_title: Option<String>,
    pub run_id: Option<String>,
    pub agent_id: Option<String>,
    pub agent_type: Option<String>,
    pub parent_agent_id: Option<String>,
    pub task_id: Option<String>,
    pub turn: Option<u32>,
    pub requested_model: String,
    pub provider_hint: Option<String>,
}

/// Filter shared by `query` / `overview` / `export_csv`.
///
/// Multiple fields combine with AND. `project_id` and `unassigned = true` select a specific
/// project vs. records without a project; when `unassigned` is true it takes precedence.
/// `from_ms` / `to_ms` are inclusive bounds on `ts_ms`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct UsageFilter {
    pub from_ms: Option<u64>,
    pub to_ms: Option<u64>,
    pub project_id: Option<String>,
    pub unassigned: bool,
    pub session_id: Option<String>,
    pub agent_id: Option<String>,
    pub agent_type: Option<String>,
    pub model: Option<String>,
    pub source: Option<UsageSource>,
}

/// Paginated result of [`UsageStore::query`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueryResult {
    pub items: Vec<UsageRecord>,
    /// Total number of records matching the filter (independent of `offset` / `limit`).
    pub total: usize,
    pub offset: usize,
    pub limit: usize,
}

/// `totals` block of [`UsageOverview`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UsageTotalsSummary {
    pub calls: u64,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cache_read_input_tokens: u64,
    pub cache_creation_input_tokens: u64,
    pub total_tokens: u64,
    pub cache_hit_rate: f64,
}

/// One `by_model` row (grouped by effective `model` + `provider`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ModelUsage {
    pub model: String,
    pub provider: String,
    pub calls: u64,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cache_read_input_tokens: u64,
    pub cache_creation_input_tokens: u64,
    pub total_tokens: u64,
    pub cache_hit_rate: f64,
    pub last_ts_ms: u64,
}

/// One `by_project` row. `project_id = null` is the unassigned bucket.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProjectUsage {
    pub project_id: Option<String>,
    pub project_name: Option<String>,
    pub calls: u64,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cache_read_input_tokens: u64,
    pub cache_creation_input_tokens: u64,
    pub total_tokens: u64,
    pub cache_hit_rate: f64,
    pub last_ts_ms: u64,
}

/// One `by_session` row. `session_id = null` is the unknown-session bucket.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SessionUsage {
    pub session_id: Option<String>,
    pub session_title: Option<String>,
    pub project_id: Option<String>,
    pub calls: u64,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cache_read_input_tokens: u64,
    pub cache_creation_input_tokens: u64,
    pub total_tokens: u64,
    pub cache_hit_rate: f64,
    pub models: Vec<String>,
    pub last_ts_ms: u64,
}

/// One `by_agent` row. Missing `agent_id` / `agent_type` fall back to `"unknown"`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AgentUsage {
    pub agent_id: String,
    pub agent_type: String,
    pub parent_agent_id: Option<String>,
    pub session_id: Option<String>,
    pub project_id: Option<String>,
    pub calls: u64,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cache_read_input_tokens: u64,
    pub cache_creation_input_tokens: u64,
    pub total_tokens: u64,
    pub cache_hit_rate: f64,
    pub models: Vec<String>,
    pub last_ts_ms: u64,
}

/// One `by_source` row.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SourceUsage {
    pub source: UsageSource,
    pub calls: u64,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cache_read_input_tokens: u64,
    pub cache_creation_input_tokens: u64,
    pub total_tokens: u64,
    pub cache_hit_rate: f64,
}

/// One `by_day` row; `day` is `YYYY-MM-DD` in UTC+8, rows sorted by day ascending.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DayUsage {
    pub day: String,
    pub calls: u64,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cache_read_input_tokens: u64,
    pub cache_creation_input_tokens: u64,
    pub total_tokens: u64,
}

/// Aggregated usage overview (Token 用量监测方案 §5.1).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UsageOverview {
    pub totals: UsageTotalsSummary,
    pub by_model: Vec<ModelUsage>,
    pub by_project: Vec<ProjectUsage>,
    pub by_session: Vec<SessionUsage>,
    pub by_agent: Vec<AgentUsage>,
    pub by_source: Vec<SourceUsage>,
    pub by_day: Vec<DayUsage>,
}

/// Project option for filter dropdowns.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct FilterProject {
    pub id: String,
    pub name: String,
}

/// Agent option for filter dropdowns (`{"id": ..., "type": ...}` in JSON).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct FilterAgent {
    pub id: String,
    #[serde(rename = "type")]
    pub agent_type: String,
}

/// Distinct filter options aggregated from existing records.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilterOptions {
    pub projects: Vec<FilterProject>,
    pub models: Vec<String>,
    pub sources: Vec<String>,
    pub agents: Vec<FilterAgent>,
}

/// Process-wide in-memory + JSONL usage ledger.
///
/// Reads are served from the in-memory `Vec` under an `RwLock`. New records are pushed to memory
/// synchronously and queued to a background writer thread that appends them to the JSONL file;
/// disk failures only log a WARN and never block or panic the model call path.
pub struct UsageStore {
    path: PathBuf,
    records: RwLock<Vec<UsageRecord>>,
    /// Serializes fallback synchronous appends when the writer thread is unavailable.
    write_lock: Mutex<()>,
    /// Background JSONL writer (lazily created in [`UsageStore::new`]).
    writer: Option<UsageWriter>,
    /// Records appended since the last runtime prune check.
    appends_since_prune: AtomicU64,
    /// Timestamp (ms) of the last runtime prune check.
    last_prune_ms: AtomicU64,
}

struct UsageWriter {
    tx: Mutex<mpsc::Sender<WriterMsg>>,
    join: Mutex<Option<JoinHandle<()>>>,
}

enum WriterMsg {
    Line(String),
    /// Replace the whole ledger with a pruned snapshot (serialized JSONL content).
    Rewrite(String),
    Flush(mpsc::SyncSender<()>),
    Shutdown(mpsc::SyncSender<()>),
}

impl UsageStore {
    /// Open (or create on first record) a usage store at `path`, loading existing JSONL records
    /// and pruning anything older than 365 days or beyond 200,000 records.
    ///
    /// When the load skipped malformed / invalid-UTF-8 lines the file is atomically rewritten
    /// clean on startup. Unreadable files (non-`NotFound` I/O errors) are moved to a
    /// `<file>.corrupt-<ts>` backup so the ledger starts empty without losing the original bytes.
    pub fn new(path: PathBuf) -> Self {
        let (records, needs_rewrite) = load_records(&path);
        let writer = spawn_writer(path.clone());
        let now = current_ts_ms();
        let store = Self {
            path,
            records: RwLock::new(records),
            write_lock: Mutex::new(()),
            writer,
            appends_since_prune: AtomicU64::new(0),
            last_prune_ms: AtomicU64::new(now),
        };
        store.prune_on_startup(needs_rewrite);
        store
    }

    /// Convenience constructor returning a shared [`Arc`].
    pub fn open(path: PathBuf) -> Arc<Self> {
        Arc::new(Self::new(path))
    }

    /// Ledger file path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Record one successful model call (one entry per successful turn).
    ///
    /// `effective_model` is the model that actually answered (after retries / fallback);
    /// `requested_model` is taken from `meta`. Negative token counts are clamped to 0.
    pub fn record(&self, meta: &UsageMeta, effective_model: &str, provider: &str, usage: &UsageTotals) {
        let record = UsageRecord {
            id: uuid::Uuid::new_v4().to_string(),
            ts_ms: current_ts_ms(),
            source: meta.source,
            actor_id: clean_opt(&meta.actor_id),
            project_id: clean_opt(&meta.project_id),
            project_name: clean_opt(&meta.project_name),
            session_id: clean_opt(&meta.session_id),
            session_title: clean_opt(&meta.session_title),
            run_id: clean_opt(&meta.run_id),
            agent_id: clean_opt(&meta.agent_id),
            agent_type: clean_opt(&meta.agent_type),
            parent_agent_id: clean_opt(&meta.parent_agent_id),
            task_id: clean_opt(&meta.task_id),
            turn: meta.turn,
            model: effective_model.to_string(),
            requested_model: meta.requested_model.clone(),
            provider: provider.to_string(),
            input_tokens: token_u64(usage.input_tokens),
            output_tokens: token_u64(usage.output_tokens),
            cache_read_input_tokens: token_u64(usage.cache_read_input_tokens),
            cache_creation_input_tokens: token_u64(usage.cache_creation_input_tokens),
        };
        self.append_record(record);
    }

    fn append_record(&self, record: UsageRecord) {
        let line = match serde_json::to_string(&record) {
            Ok(line) => line,
            Err(err) => {
                tracing::warn!(%err, "failed to serialize usage record; skipping");
                return;
            }
        };
        // Memory is updated synchronously so the record is immediately queryable; disk
        // persistence is handed off to the background writer thread. While holding the
        // records write lock we also check runtime retention thresholds; if pruning drops
        // anything we enqueue a single atomic rewrite (ordered before later appends) and skip
        // the individual line append for this record.
        let mut records = self
            .records
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        records.push(record);
        let now = current_ts_ms();
        let appends = self.appends_since_prune.fetch_add(1, Ordering::Relaxed) + 1;
        let due_count = appends >= PRUNE_CHECK_EVERY;
        let due_time = now.saturating_sub(self.last_prune_ms.load(Ordering::Relaxed))
            >= PRUNE_INTERVAL_MS;
        let runtime_limit = MAX_RECORDS.saturating_add(PRUNE_COUNT_SLACK);
        let over_cap = records.len() > runtime_limit;
        if due_count || due_time || over_cap {
            self.appends_since_prune.store(0, Ordering::Relaxed);
            self.last_prune_ms.store(now, Ordering::Relaxed);
            let target_max = if over_cap { MAX_RECORDS } else { runtime_limit };
            if prune_records(&mut records, now, target_max, RETENTION_DAYS) {
                match serialize_jsonl(&records) {
                    Ok(content) => {
                        let remaining = records.len();
                        // Enqueue while still holding `records` so no later append can race
                        // ahead of the snapshot replace in the writer queue.
                        self.enqueue_rewrite(content);
                        tracing::info!(
                            remaining,
                            path = %self.path.display(),
                            "pruned usage store at runtime"
                        );
                        return;
                    }
                    Err(err) => {
                        tracing::warn!(%err, "failed to serialize pruned usage store; keeping append");
                    }
                }
            }
        }
        drop(records);
        self.enqueue_line(line);
    }

    fn enqueue_rewrite(&self, content: String) {
        if let Some(writer) = &self.writer {
            let sent = {
                let tx = writer
                    .tx
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                tx.send(WriterMsg::Rewrite(content))
            };
            match sent {
                Ok(()) => return,
                Err(mpsc::SendError(WriterMsg::Rewrite(content))) => self.rewrite_sync(&content),
                Err(_) => return,
            }
        } else {
            self.rewrite_sync(&content);
        }
    }

    fn rewrite_sync(&self, content: &str) {
        let _guard = self
            .write_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Err(err) = write_atomic(&self.path, content.as_bytes()) {
            tracing::warn!(%err, path = %self.path.display(), "failed to rewrite usage record");
        }
    }

    fn enqueue_line(&self, line: String) {
        if let Some(writer) = &self.writer {
            let sent = {
                let tx = writer
                    .tx
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                tx.send(WriterMsg::Line(line))
            };
            match sent {
                Ok(()) => return,
                Err(mpsc::SendError(WriterMsg::Line(line))) => {
                    // Writer thread is gone: fall back to a fallback append so the
                    // record is not lost.
                    self.append_line_sync(line);
                }
                Err(_) => return,
            }
        } else {
            self.append_line_sync(line);
        }
    }

    fn append_line_sync(&self, line: String) {
        let _guard = self.write_lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Err(err) = append_line(&self.path, &line) {
            tracing::warn!(%err, path = %self.path.display(), "failed to append usage record");
        }
    }

    /// Wait until every record queued so far has been written to the JSONL file (test /
    /// shutdown helper; [`UsageStore::record`] itself never waits for disk I/O).
    pub fn flush(&self) {
        let Some(writer) = &self.writer else { return };
        let (ack_tx, ack_rx) = mpsc::sync_channel(1);
        let sent = {
            let tx = writer
                .tx
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            tx.send(WriterMsg::Flush(ack_tx))
        };
        if sent.is_ok() {
            let _ = ack_rx.recv();
        }
    }

    /// Drop every record attributed to `session_id` (called when the session is deleted) and
    /// rewrite the ledger file without them. Returns the number of records removed. Records of
    /// other sessions (including those of the same project) are untouched.
    pub fn remove_session(&self, session_id: &str) -> usize {
        self.remove_where(|record| record.session_id.as_deref() == Some(session_id))
    }

    /// Drop every record attributed to `project_id` (called when a project is purged) and
    /// rewrite the ledger file without them. Returns the number of records removed. Records
    /// without a project and records of other projects are untouched.
    pub fn remove_project(&self, project_id: &str) -> usize {
        self.remove_where(|record| record.project_id.as_deref() == Some(project_id))
    }

    /// Remove records matching `predicate` from memory and queue a single atomic rewrite of
    /// the JSONL file. The rewrite is enqueued while the records write lock is held so no
    /// concurrent append can be ordered ahead of the snapshot (the same invariant the runtime
    /// prune path relies on). Returns the number of records removed.
    fn remove_where(&self, predicate: impl Fn(&UsageRecord) -> bool) -> usize {
        let mut records = self
            .records
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let before = records.len();
        records.retain(|record| !predicate(record));
        let removed = before - records.len();
        if removed == 0 {
            return 0;
        }
        match serialize_jsonl(&records) {
            Ok(content) => {
                self.enqueue_rewrite(content);
                tracing::info!(
                    removed,
                    remaining = records.len(),
                    path = %self.path.display(),
                    "removed usage records"
                );
            }
            Err(err) => {
                tracing::warn!(%err, "failed to serialize usage store after removal; keeping file");
            }
        }
        removed
    }

    /// Apply startup retention (and rewrite when the load skipped bad lines): keep the last 365
    /// days and at most 200,000 records, and atomically rewrite the JSONL file when anything was
    /// dropped or the original file contained malformed / invalid-UTF-8 lines.
    fn prune_on_startup(&self, rewrite_clean: bool) {
        let now = current_ts_ms();
        let mut records = self.records.write().unwrap_or_else(|poisoned| poisoned.into_inner());
        let pruned = prune_records(&mut records, now, MAX_RECORDS, RETENTION_DAYS);
        if !pruned && !rewrite_clean {
            return;
        }
        let remaining = records.len();
        match rewrite_jsonl(&self.path, &records) {
            Ok(()) => {
                tracing::info!(
                    remaining,
                    pruned,
                    rewrite_clean,
                    path = %self.path.display(),
                    "rewrote usage store on startup"
                );
            }
            Err(err) => {
                tracing::warn!(
                    %err,
                    path = %self.path.display(),
                    "failed to rewrite usage store after pruning/cleanup"
                );
            }
        }
    }

    /// All records matching `filter`, sorted by `ts_ms` descending (newest first; ties keep
    /// newest-appended first).
    pub fn query_all(&self, filter: &UsageFilter) -> Vec<UsageRecord> {
        let records = self.records.read().unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut out: Vec<UsageRecord> = records
            .iter()
            .rev()
            .filter(|record| matches_filter(record, filter))
            .cloned()
            .collect();
        drop(records);
        // Stable sort: equal timestamps keep the reversed insertion order (newest first).
        out.sort_by(|a, b| b.ts_ms.cmp(&a.ts_ms));
        out
    }

    /// Filtered, paginated query sorted by `ts_ms` descending.
    ///
    /// `offset` skips that many matches; `limit == 0` yields no items. `total` is the total match
    /// count regardless of pagination.
    pub fn query(&self, filter: &UsageFilter, offset: usize, limit: usize) -> QueryResult {
        let all = self.query_all(filter);
        let total = all.len();
        let items = if offset >= total || limit == 0 {
            Vec::new()
        } else {
            all.into_iter().skip(offset).take(limit).collect()
        };
        QueryResult { items, total, offset, limit }
    }

    /// Aggregate totals and breakdowns over all records matching `filter`.
    ///
    /// Every grouping is sorted by `total_tokens` descending (see the struct docs for tie-breaks);
    /// `by_session` and `by_agent` are capped at the top 100; `by_day` is ascending by day (UTC+8).
    pub fn overview(&self, filter: &UsageFilter) -> UsageOverview {
        let records = self.records.read().unwrap_or_else(|poisoned| poisoned.into_inner());

        let mut totals = Acc::default();
        let mut by_model: BTreeMap<(String, String), (Acc, u64)> = BTreeMap::new();
        let mut by_project: BTreeMap<Option<String>, ProjectAcc> = BTreeMap::new();
        let mut by_session: BTreeMap<Option<String>, SessionAcc> = BTreeMap::new();
        let mut by_agent: BTreeMap<(String, String, Option<String>), AgentAcc> = BTreeMap::new();
        let mut by_source: BTreeMap<UsageSource, Acc> = BTreeMap::new();
        let mut by_day: BTreeMap<String, Acc> = BTreeMap::new();

        for record in records.iter().filter(|record| matches_filter(record, filter)) {
            totals.add(record);

            // by model + provider
            let model_entry = by_model
                .entry((record.model.clone(), record.provider.clone()))
                .or_insert_with(|| (Acc::default(), 0));
            model_entry.0.add(record);
            model_entry.1 = model_entry.1.max(record.ts_ms);

            // by project
            let project_key = opt_non_blank(&record.project_id).map(str::to_string);
            let project = by_project.entry(project_key).or_default();
            project.acc.add(record);
            project.last_ts_ms = project.last_ts_ms.max(record.ts_ms);
            if let Some(name) = opt_non_blank(&record.project_name)
                && (project.name.is_none() || record.ts_ms >= project.name_ts_ms)
            {
                project.name = Some(name.to_string());
                project.name_ts_ms = record.ts_ms;
            }

            // by session
            let session_key = opt_non_blank(&record.session_id).map(str::to_string);
            let session = by_session.entry(session_key).or_default();
            session.acc.add(record);
            session.last_ts_ms = session.last_ts_ms.max(record.ts_ms);
            if !record.model.trim().is_empty() {
                session.models.insert(record.model.clone());
            }
            if let Some(title) = opt_non_blank(&record.session_title)
                && (session.title.is_none() || record.ts_ms >= session.title_ts_ms)
            {
                session.title = Some(title.to_string());
                session.title_ts_ms = record.ts_ms;
            }
            if let Some(project_id) = opt_non_blank(&record.project_id)
                && (session.project_id.is_none() || record.ts_ms >= session.project_ts_ms)
            {
                session.project_id = Some(project_id.to_string());
                session.project_ts_ms = record.ts_ms;
            }

            // by agent
            let agent_key = (
                effective_agent_id(record).to_string(),
                effective_agent_type(record).to_string(),
                opt_non_blank(&record.session_id).map(str::to_string),
            );
            let agent = by_agent.entry(agent_key).or_default();
            agent.acc.add(record);
            agent.last_ts_ms = agent.last_ts_ms.max(record.ts_ms);
            if !record.model.trim().is_empty() {
                agent.models.insert(record.model.clone());
            }
            if let Some(parent) = opt_non_blank(&record.parent_agent_id)
                && (agent.parent_agent_id.is_none() || record.ts_ms >= agent.parent_ts_ms)
            {
                agent.parent_agent_id = Some(parent.to_string());
                agent.parent_ts_ms = record.ts_ms;
            }
            if let Some(project_id) = opt_non_blank(&record.project_id)
                && (agent.project_id.is_none() || record.ts_ms >= agent.project_ts_ms)
            {
                agent.project_id = Some(project_id.to_string());
                agent.project_ts_ms = record.ts_ms;
            }

            // by source
            by_source.entry(record.source).or_default().add(record);

            // by day (UTC+8)
            by_day
                .entry(day_key_utc_plus_8(record.ts_ms))
                .or_default()
                .add(record);
        }
        drop(records);

        let mut by_model: Vec<ModelUsage> = by_model
            .into_iter()
            .map(|((model, provider), (acc, last_ts_ms))| ModelUsage {
                model,
                provider,
                calls: acc.calls,
                input_tokens: acc.input_tokens,
                output_tokens: acc.output_tokens,
                cache_read_input_tokens: acc.cache_read_input_tokens,
                cache_creation_input_tokens: acc.cache_creation_input_tokens,
                total_tokens: acc.total_tokens(),
                cache_hit_rate: acc.cache_hit_rate(),
                last_ts_ms,
            })
            .collect();
        by_model.sort_by(|a, b| {
            b.total_tokens
                .cmp(&a.total_tokens)
                .then_with(|| a.model.cmp(&b.model))
                .then_with(|| a.provider.cmp(&b.provider))
        });

        let mut by_project: Vec<ProjectUsage> = by_project
            .into_iter()
            .map(|(project_id, group)| ProjectUsage {
                project_id,
                project_name: group.name,
                calls: group.acc.calls,
                input_tokens: group.acc.input_tokens,
                output_tokens: group.acc.output_tokens,
                cache_read_input_tokens: group.acc.cache_read_input_tokens,
                cache_creation_input_tokens: group.acc.cache_creation_input_tokens,
                total_tokens: group.acc.total_tokens(),
                cache_hit_rate: group.acc.cache_hit_rate(),
                last_ts_ms: group.last_ts_ms,
            })
            .collect();
        by_project.sort_by(|a, b| {
            b.total_tokens
                .cmp(&a.total_tokens)
                .then_with(|| a.project_id.cmp(&b.project_id))
        });

        let mut by_session: Vec<SessionUsage> = by_session
            .into_iter()
            .map(|(session_id, group)| SessionUsage {
                session_id,
                session_title: group.title,
                project_id: group.project_id,
                calls: group.acc.calls,
                input_tokens: group.acc.input_tokens,
                output_tokens: group.acc.output_tokens,
                cache_read_input_tokens: group.acc.cache_read_input_tokens,
                cache_creation_input_tokens: group.acc.cache_creation_input_tokens,
                total_tokens: group.acc.total_tokens(),
                cache_hit_rate: group.acc.cache_hit_rate(),
                models: group.models.into_iter().collect(),
                last_ts_ms: group.last_ts_ms,
            })
            .collect();
        by_session.sort_by(|a, b| {
            b.total_tokens
                .cmp(&a.total_tokens)
                .then_with(|| a.session_id.cmp(&b.session_id))
        });
        by_session.truncate(TOP_GROUP_LIMIT);

        let mut by_agent: Vec<AgentUsage> = by_agent
            .into_iter()
            .map(|((agent_id, agent_type, session_id), group)| AgentUsage {
                agent_id,
                agent_type,
                parent_agent_id: group.parent_agent_id,
                session_id,
                project_id: group.project_id,
                calls: group.acc.calls,
                input_tokens: group.acc.input_tokens,
                output_tokens: group.acc.output_tokens,
                cache_read_input_tokens: group.acc.cache_read_input_tokens,
                cache_creation_input_tokens: group.acc.cache_creation_input_tokens,
                total_tokens: group.acc.total_tokens(),
                cache_hit_rate: group.acc.cache_hit_rate(),
                models: group.models.into_iter().collect(),
                last_ts_ms: group.last_ts_ms,
            })
            .collect();
        by_agent.sort_by(|a, b| {
            b.total_tokens
                .cmp(&a.total_tokens)
                .then_with(|| a.agent_id.cmp(&b.agent_id))
                .then_with(|| a.agent_type.cmp(&b.agent_type))
                .then_with(|| a.session_id.cmp(&b.session_id))
        });
        by_agent.truncate(TOP_GROUP_LIMIT);

        let mut by_source: Vec<SourceUsage> = by_source
            .into_iter()
            .map(|(source, acc)| SourceUsage {
                source,
                calls: acc.calls,
                input_tokens: acc.input_tokens,
                output_tokens: acc.output_tokens,
                cache_read_input_tokens: acc.cache_read_input_tokens,
                cache_creation_input_tokens: acc.cache_creation_input_tokens,
                total_tokens: acc.total_tokens(),
                cache_hit_rate: acc.cache_hit_rate(),
            })
            .collect();
        by_source.sort_by(|a, b| {
            b.total_tokens
                .cmp(&a.total_tokens)
                .then_with(|| a.source.as_str().cmp(b.source.as_str()))
        });

        let mut by_day: Vec<DayUsage> = by_day
            .into_iter()
            .map(|(day, acc)| DayUsage {
                day,
                calls: acc.calls,
                input_tokens: acc.input_tokens,
                output_tokens: acc.output_tokens,
                cache_read_input_tokens: acc.cache_read_input_tokens,
                cache_creation_input_tokens: acc.cache_creation_input_tokens,
                total_tokens: acc.total_tokens(),
            })
            .collect();
        by_day.sort_by(|a, b| a.day.cmp(&b.day));

        UsageOverview {
            totals: UsageTotalsSummary {
                calls: totals.calls,
                input_tokens: totals.input_tokens,
                output_tokens: totals.output_tokens,
                cache_read_input_tokens: totals.cache_read_input_tokens,
                cache_creation_input_tokens: totals.cache_creation_input_tokens,
                total_tokens: totals.total_tokens(),
                cache_hit_rate: totals.cache_hit_rate(),
            },
            by_model,
            by_project,
            by_session,
            by_agent,
            by_source,
            by_day,
        }
    }

    /// Distinct projects / models / sources / agents present in the ledger.
    pub fn filters(&self) -> FilterOptions {
        let records = self.records.read().unwrap_or_else(|poisoned| poisoned.into_inner());

        let mut projects: BTreeMap<String, (String, u64)> = BTreeMap::new();
        let mut models: BTreeSet<String> = BTreeSet::new();
        let mut sources: BTreeSet<UsageSource> = BTreeSet::new();
        let mut agents: BTreeSet<(String, String)> = BTreeSet::new();

        for record in records.iter() {
            if let Some(project_id) = opt_non_blank(&record.project_id) {
                let entry = projects
                    .entry(project_id.to_string())
                    .or_insert_with(|| (String::new(), 0));
                if let Some(name) = opt_non_blank(&record.project_name)
                    && (entry.0.is_empty() || record.ts_ms >= entry.1)
                {
                    entry.0 = name.to_string();
                    entry.1 = record.ts_ms;
                }
            }
            if !record.model.trim().is_empty() {
                models.insert(record.model.clone());
            }
            sources.insert(record.source);
            agents.insert((
                effective_agent_id(record).to_string(),
                effective_agent_type(record).to_string(),
            ));
        }
        drop(records);

        let mut projects: Vec<FilterProject> = projects
            .into_iter()
            .map(|(id, (name, _))| FilterProject { id, name })
            .collect();
        projects.sort_by(|a, b| {
            a.name
                .to_lowercase()
                .cmp(&b.name.to_lowercase())
                .then_with(|| a.id.cmp(&b.id))
        });

        FilterOptions {
            projects,
            models: models.into_iter().collect(),
            sources: UsageSource::ALL
                .iter()
                .filter(|source| sources.contains(source))
                .map(|source| source.as_str().to_string())
                .collect(),
            agents: agents
                .into_iter()
                .map(|(id, agent_type)| FilterAgent { id, agent_type })
                .collect(),
        }
    }

    /// RFC 4180 CSV export of the records matching `filter`, in the same order as
    /// [`UsageStore::query_all`] (`ts_ms` descending). The output starts with a UTF-8 BOM
    /// (`\u{feff}`), followed by [`CSV_HEADER`]; rows are terminated with CRLF. Fields that
    /// could be interpreted as spreadsheet formulas (`=`, `+`, `-`, `@`, tab, CR) are prefixed
    /// with a single quote.
    ///
    /// `project` prefers the recorded project name (fallback project id);
    /// `session` prefers the session title (fallback session id).
    pub fn export_csv(&self, filter: &UsageFilter) -> String {
        self.export_csv_with(filter, |_| None, |_| None)
    }

    /// Like [`UsageStore::export_csv`] but with optional live-name resolvers: `project_name` /
    /// `session_title` receive each record and return `Some(name)` to override the recorded
    /// snapshot (used by the HTTP layer to show current project / session names).
    pub fn export_csv_with<P, S>(
        &self,
        filter: &UsageFilter,
        project_name: P,
        session_title: S,
    ) -> String
    where
        P: Fn(&UsageRecord) -> Option<String>,
        S: Fn(&UsageRecord) -> Option<String>,
    {
        let mut out = String::new();
        out.push('\u{feff}');
        out.push_str(CSV_HEADER);
        out.push_str("\r\n");
        // Sort borrowed references instead of cloning every matching record (CSV export can
        // span the whole ledger); stable sort keeps equal-ts newest-appended-first order.
        let records = self.records.read().unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut matched: Vec<&UsageRecord> = records
            .iter()
            .rev()
            .filter(|record| matches_filter(record, filter))
            .collect();
        matched.sort_by(|a, b| b.ts_ms.cmp(&a.ts_ms));
        for record in matched {
            let project = project_name(record)
                .filter(|name| !name.trim().is_empty())
                .or_else(|| opt_non_blank(&record.project_name).map(str::to_string))
                .or_else(|| opt_non_blank(&record.project_id).map(str::to_string))
                .unwrap_or_default();
            let session = session_title(record)
                .filter(|title| !title.trim().is_empty())
                .or_else(|| opt_non_blank(&record.session_title).map(str::to_string))
                .or_else(|| opt_non_blank(&record.session_id).map(str::to_string))
                .unwrap_or_default();
            let fields = [
                record.ts_ms.to_string(),
                project,
                session,
                effective_agent_id(record).to_string(),
                effective_agent_type(record).to_string(),
                record.source.as_str().to_string(),
                record.model.clone(),
                record.provider.clone(),
                record.run_id.clone().unwrap_or_default(),
                record.turn.map(|turn| turn.to_string()).unwrap_or_default(),
                record.input_tokens.to_string(),
                record.output_tokens.to_string(),
                record.cache_read_input_tokens.to_string(),
                record.cache_creation_input_tokens.to_string(),
                record.total_tokens().to_string(),
            ];
            let escaped: Vec<String> = fields
                .iter()
                .map(|field| csv_escape(&csv_formula_guard(field)))
                .collect();
            out.push_str(&escaped.join(","));
            out.push_str("\r\n");
        }
        out
    }
}

impl Drop for UsageStore {
    fn drop(&mut self) {
        let Some(writer) = &self.writer else { return };
        let (ack_tx, ack_rx) = mpsc::sync_channel(1);
        let sent = {
            let tx = writer
                .tx
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            tx.send(WriterMsg::Shutdown(ack_tx))
        };
        if sent.is_ok() {
            let _ = ack_rx.recv();
        }
        if let Some(handle) = writer
            .join
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
        {
            let _ = handle.join();
        }
    }
}

/// Spawn the background JSONL writer thread for `path`. Returns `None` (falls back to
/// fallback appends) when the OS refuses to create a thread.
fn spawn_writer(path: PathBuf) -> Option<UsageWriter> {
    let (tx, rx) = mpsc::channel::<WriterMsg>();
    let thread_path = path.clone();
    let handle = std::thread::Builder::new()
        .name("usage-writer".to_string())
        .spawn(move || {
            while let Ok(message) = rx.recv() {
                match message {
                    WriterMsg::Line(line) => {
                        if let Err(err) = append_line(&thread_path, &line) {
                            tracing::warn!(
                                %err,
                                path = %thread_path.display(),
                                "failed to append usage record"
                            );
                        }
                    }
                    WriterMsg::Rewrite(content) => {
                        if let Err(err) = write_atomic(&thread_path, content.as_bytes()) {
                            tracing::warn!(
                                %err,
                                path = %thread_path.display(),
                                "failed to rewrite usage record"
                            );
                        }
                    }
                    WriterMsg::Flush(ack) => {
                        let _ = ack.send(());
                    }
                    WriterMsg::Shutdown(ack) => {
                        let _ = ack.send(());
                        break;
                    }
                }
            }
        });
    match handle {
        Ok(handle) => Some(UsageWriter {
            tx: Mutex::new(tx),
            join: Mutex::new(Some(handle)),
        }),
        Err(err) => {
            tracing::warn!(
                %err,
                path = %path.display(),
                "failed to spawn usage writer thread; falling back to synchronous appends"
            );
            None
        }
    }
}

// ---------------------------------------------------------------------------
// Internal aggregation helpers
// ---------------------------------------------------------------------------

#[derive(Default)]
struct Acc {
    calls: u64,
    input_tokens: u64,
    output_tokens: u64,
    cache_read_input_tokens: u64,
    cache_creation_input_tokens: u64,
}

impl Acc {
    fn add(&mut self, record: &UsageRecord) {
        self.calls = self.calls.saturating_add(1);
        self.input_tokens = self.input_tokens.saturating_add(record.input_tokens);
        self.output_tokens = self.output_tokens.saturating_add(record.output_tokens);
        self.cache_read_input_tokens = self
            .cache_read_input_tokens
            .saturating_add(record.cache_read_input_tokens);
        self.cache_creation_input_tokens = self
            .cache_creation_input_tokens
            .saturating_add(record.cache_creation_input_tokens);
    }

    fn total_tokens(&self) -> u64 {
        self.input_tokens
            .saturating_add(self.output_tokens)
            .saturating_add(self.cache_read_input_tokens)
            .saturating_add(self.cache_creation_input_tokens)
    }

    fn cache_hit_rate(&self) -> f64 {
        cache_hit_rate(
            self.input_tokens,
            self.cache_read_input_tokens,
            self.cache_creation_input_tokens,
        )
    }
}

#[derive(Default)]
struct ProjectAcc {
    acc: Acc,
    last_ts_ms: u64,
    name: Option<String>,
    name_ts_ms: u64,
}

#[derive(Default)]
struct SessionAcc {
    acc: Acc,
    last_ts_ms: u64,
    title: Option<String>,
    title_ts_ms: u64,
    project_id: Option<String>,
    project_ts_ms: u64,
    models: BTreeSet<String>,
}

#[derive(Default)]
struct AgentAcc {
    acc: Acc,
    last_ts_ms: u64,
    parent_agent_id: Option<String>,
    parent_ts_ms: u64,
    project_id: Option<String>,
    project_ts_ms: u64,
    models: BTreeSet<String>,
}

/// Non-blank optional string as a trimmed slice.
fn opt_non_blank(value: &Option<String>) -> Option<&str> {
    value.as_deref().map(str::trim).filter(|s| !s.is_empty())
}

/// Normalize an incoming metadata string: blank becomes `None`, otherwise kept as-is.
fn clean_opt(value: &Option<String>) -> Option<String> {
    value
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .map(str::to_string)
}

fn token_u64(value: i64) -> u64 {
    value.max(0) as u64
}

/// Effective `agent_id` used for filtering, grouping and CSV: missing/blank → `"unknown"`.
fn effective_agent_id(record: &UsageRecord) -> &str {
    opt_non_blank(&record.agent_id).unwrap_or(UNKNOWN_AGENT)
}

/// Effective `agent_type` used for filtering, grouping and CSV: missing/blank → `"unknown"`.
fn effective_agent_type(record: &UsageRecord) -> &str {
    opt_non_blank(&record.agent_type).unwrap_or(UNKNOWN_AGENT)
}

fn matches_filter(record: &UsageRecord, filter: &UsageFilter) -> bool {
    if let Some(from_ms) = filter.from_ms
        && record.ts_ms < from_ms
    {
        return false;
    }
    if let Some(to_ms) = filter.to_ms
        && record.ts_ms > to_ms
    {
        return false;
    }
    if filter.unassigned {
        if opt_non_blank(&record.project_id).is_some() {
            return false;
        }
    } else if let Some(project_id) = non_blank_filter(&filter.project_id)
        && opt_non_blank(&record.project_id) != Some(project_id)
    {
        return false;
    }
    if let Some(session_id) = non_blank_filter(&filter.session_id)
        && opt_non_blank(&record.session_id) != Some(session_id)
    {
        return false;
    }
    if let Some(agent_id) = non_blank_filter(&filter.agent_id)
        && effective_agent_id(record) != agent_id
    {
        return false;
    }
    if let Some(agent_type) = non_blank_filter(&filter.agent_type)
        && effective_agent_type(record) != agent_type
    {
        return false;
    }
    if let Some(model) = non_blank_filter(&filter.model)
        && record.model.trim() != model
    {
        return false;
    }
    if let Some(source) = filter.source
        && record.source != source
    {
        return false;
    }
    true
}

fn non_blank_filter(value: &Option<String>) -> Option<&str> {
    value.as_deref().map(str::trim).filter(|s| !s.is_empty())
}

fn current_ts_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis().min(u64::MAX as u128) as u64)
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// Persistence
// ---------------------------------------------------------------------------

/// Load the JSONL ledger as bytes so a single invalid UTF-8 line can never wipe the whole
/// ledger. Each non-empty line is decoded independently; invalid UTF-8 and malformed JSON lines
/// are skipped with a WARN. Returns `(records, needs_clean_rewrite)` where the second flag is
/// `true` when at least one line was skipped and the file should be atomically rewritten.
///
/// A non-`NotFound` read failure moves the original file to `<file>.corrupt-<ts>` (best effort)
/// and starts with an empty ledger so the unreadable bytes stay recoverable.
fn load_records(path: &Path) -> (Vec<UsageRecord>, bool) {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return (Vec::new(), false),
        Err(err) => {
            tracing::warn!(
                %err,
                path = %path.display(),
                "failed to read usage store; backing up the file and starting with an empty ledger"
            );
            backup_unreadable_file(path);
            return (Vec::new(), false);
        }
    };
    let mut records = Vec::new();
    let mut needs_rewrite = false;
    for (index, raw_line) in bytes.split(|byte| *byte == b'\n').enumerate() {
        let line_bytes = trim_ascii_bytes(raw_line);
        if line_bytes.is_empty() {
            continue;
        }
        let line = match std::str::from_utf8(line_bytes) {
            Ok(line) => line,
            Err(err) => {
                needs_rewrite = true;
                tracing::warn!(
                    line = index + 1,
                    %err,
                    path = %path.display(),
                    "skipping usage record line with invalid UTF-8"
                );
                continue;
            }
        };
        match serde_json::from_str::<UsageRecord>(line) {
            Ok(record) => records.push(record),
            Err(err) => {
                needs_rewrite = true;
                tracing::warn!(
                    line = index + 1,
                    %err,
                    path = %path.display(),
                    "skipping malformed usage record line"
                );
            }
        }
    }
    (records, needs_rewrite)
}

/// Trim ASCII whitespace (`\r`, `\t`, space, ...) from both ends of a raw line.
fn trim_ascii_bytes(mut bytes: &[u8]) -> &[u8] {
    while let Some((first, rest)) = bytes.split_first() {
        if !first.is_ascii_whitespace() {
            break;
        }
        bytes = rest;
    }
    while let Some((last, rest)) = bytes.split_last() {
        if !last.is_ascii_whitespace() {
            break;
        }
        bytes = rest;
    }
    bytes
}

/// Move an unreadable ledger file aside to `<file>.corrupt-<ts>` (best effort) so it stays
/// recoverable while the store starts fresh at the original path.
fn backup_unreadable_file(path: &Path) {
    if path.symlink_metadata().is_err() {
        return;
    }
    let ts = current_ts_ms();
    let mut backup_name = path.file_name().unwrap_or_default().to_os_string();
    backup_name.push(format!(".corrupt-{ts}"));
    let mut backup = path.with_file_name(&backup_name);
    if backup.exists() {
        let counter = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let mut suffix_name = path.file_name().unwrap_or_default().to_os_string();
        suffix_name.push(format!(".corrupt-{ts}-{counter}"));
        backup = path.with_file_name(suffix_name);
    }
    match fs::rename(path, &backup) {
        Ok(()) => tracing::warn!(
            path = %path.display(),
            backup = %backup.display(),
            "moved unreadable usage store aside; starting with an empty ledger"
        ),
        Err(err) => tracing::warn!(
            %err,
            path = %path.display(),
            "failed to back up unreadable usage store; starting with an empty ledger"
        ),
    }
}

/// Prune `records` in place: drop entries older than `retention_days` and keep at most
/// `max_records` newest entries. Returns `true` when anything was dropped.
fn prune_records(
    records: &mut Vec<UsageRecord>,
    now_ms: u64,
    max_records: usize,
    retention_days: u64,
) -> bool {
    let before = records.len();
    let cutoff = now_ms.saturating_sub(retention_days.saturating_mul(MS_PER_DAY));
    records.retain(|record| record.ts_ms >= cutoff);
    if records.len() > max_records {
        records.sort_by(|a, b| a.ts_ms.cmp(&b.ts_ms));
        let excess = records.len() - max_records;
        records.drain(0..excess);
    }
    records.len() != before
}

fn append_line(path: &Path, line: &str) -> std::io::Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
    file.write_all(line.as_bytes())?;
    file.write_all(b"\n")?;
    file.flush()
}

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Atomic rewrite: unique sibling temp file + rename. Rename is retried a few times on
/// transient failures (Windows can reject replacing an open file); the destination is never
/// deleted, so a failed write leaves the previous ledger intact.
fn write_atomic(path: &Path, content: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let counter = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut tmp_name = path.file_name().unwrap_or_default().to_os_string();
    tmp_name.push(format!(".{}.{}.tmp", std::process::id(), counter));
    let tmp = path.with_file_name(tmp_name);
    if let Err(err) = fs::write(&tmp, content) {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    const ATTEMPTS: u32 = 5;
    let mut last_err = None;
    for attempt in 0..ATTEMPTS {
        match fs::rename(&tmp, path) {
            Ok(()) => return Ok(()),
            Err(err) => {
                last_err = Some(err);
                if attempt + 1 < ATTEMPTS {
                    std::thread::sleep(Duration::from_millis(5 * u64::from(attempt + 1)));
                }
            }
        }
    }
    let _ = fs::remove_file(&tmp);
    Err(last_err.unwrap_or_else(|| std::io::Error::other("atomic rename failed")))
}

fn serialize_jsonl(records: &[UsageRecord]) -> std::io::Result<String> {
    let mut content = String::new();
    for record in records {
        let line = serde_json::to_string(record)
            .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err))?;
        content.push_str(&line);
        content.push('\n');
    }
    Ok(content)
}

fn rewrite_jsonl(path: &Path, records: &[UsageRecord]) -> std::io::Result<()> {
    let content = serialize_jsonl(records)?;
    write_atomic(path, content.as_bytes())
}

// ---------------------------------------------------------------------------
// CSV / date helpers
// ---------------------------------------------------------------------------

/// Neutralize spreadsheet formula injection: fields starting with `=`, `+`, `-`, `@`, tab or
/// carriage return get a leading single quote before CSV quoting.
fn csv_formula_guard(field: &str) -> String {
    match field.chars().next() {
        Some('=' | '+' | '-' | '@' | '\t' | '\r') => format!("'{field}"),
        _ => field.to_string(),
    }
}

fn csv_escape(field: &str) -> String {
    if field.contains(',') || field.contains('"') || field.contains('\n') || field.contains('\r') {
        let mut out = String::with_capacity(field.len() + 2);
        out.push('"');
        for ch in field.chars() {
            if ch == '"' {
                out.push('"');
            }
            out.push(ch);
        }
        out.push('"');
        out
    } else {
        field.to_string()
    }
}

/// `YYYY-MM-DD` day bucket in UTC+8 for a unix-millisecond timestamp.
fn day_key_utc_plus_8(ts_ms: u64) -> String {
    let shifted = ts_ms as i128 + DAY_TZ_OFFSET_MS as i128;
    let days = shifted.div_euclid(MS_PER_DAY as i128);
    let days = days.clamp(i64::MIN as i128, i64::MAX as i128) as i64;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}")
}

/// Convert days since the unix epoch to a proleptic Gregorian `(year, month, day)`
/// (Howard Hinnant's `civil_from_days`).
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agents::testing::TempDir;

    fn store_in(dir: &TempDir) -> (PathBuf, Arc<UsageStore>) {
        let path = usage_file_path(dir.path());
        let store = UsageStore::open(path.clone());
        (path, store)
    }

    fn test_meta(store: &Arc<UsageStore>, source: UsageSource) -> UsageMeta {
        UsageMeta {
            store: Arc::clone(store),
            source,
            actor_id: None,
            project_id: Some("p1".into()),
            project_name: Some("Project One".into()),
            session_id: Some("s1".into()),
            session_title: Some("Session One".into()),
            run_id: Some("run-1".into()),
            agent_id: Some("main".into()),
            agent_type: Some("main".into()),
            parent_agent_id: None,
            task_id: None,
            turn: Some(1),
            requested_model: "req-model".into(),
            provider_hint: Some("anthropic".into()),
        }
    }

    fn totals(input: i64, output: i64, cache_read: i64, cache_creation: i64) -> UsageTotals {
        UsageTotals {
            input_tokens: input,
            output_tokens: output,
            cache_read_input_tokens: cache_read,
            cache_creation_input_tokens: cache_creation,
        }
    }

    fn base_record(ts_ms: u64) -> UsageRecord {
        UsageRecord {
            id: format!("id-{ts_ms}"),
            ts_ms,
            source: UsageSource::ChatMain,
            actor_id: None,
            project_id: Some("p1".into()),
            project_name: Some("Project One".into()),
            session_id: Some("s1".into()),
            session_title: Some("Session One".into()),
            run_id: Some("r1".into()),
            agent_id: Some("main".into()),
            agent_type: Some("main".into()),
            parent_agent_id: None,
            task_id: None,
            turn: Some(1),
            model: "model-a".into(),
            requested_model: "model-a".into(),
            provider: "anthropic".into(),
            input_tokens: 100,
            output_tokens: 50,
            cache_read_input_tokens: 0,
            cache_creation_input_tokens: 0,
        }
    }

    /// Put explicit records into a store without touching disk timestamps.
    fn seed(store: &UsageStore, records: Vec<UsageRecord>) {
        for record in records {
            store.append_record(record);
        }
    }

    #[test]
    fn usage_source_string_round_trip_and_serde() {
        let cases = [
            (UsageSource::ChatMain, "chat.main"),
            (UsageSource::ChatSubagent, "chat.subagent"),
            (UsageSource::MemoryExtract, "memory.extract"),
            (UsageSource::MemoryConsolidate, "memory.consolidate"),
            (UsageSource::TitleAuto, "title.auto"),
            (UsageSource::ContextCompact, "context.compact"),
            (UsageSource::Other, "other"),
        ];
        for (source, text) in cases {
            assert_eq!(source.as_str(), text);
            assert_eq!(source.to_string(), text);
            assert_eq!(text.parse::<UsageSource>().unwrap(), source);
            assert_eq!(serde_json::to_string(&source).unwrap(), format!("\"{text}\""));
            let parsed: UsageSource = serde_json::from_str(&format!("\"{text}\"")).unwrap();
            assert_eq!(parsed, source);
        }
        assert!("bogus".parse::<UsageSource>().is_err());
        assert!(serde_json::from_str::<UsageSource>("\"bogus\"").is_err());
        assert_eq!(
            UsageSource::ALL.iter().map(|s| s.as_str()).collect::<Vec<_>>(),
            vec![
                "chat.main",
                "chat.subagent",
                "memory.extract",
                "memory.consolidate",
                "title.auto",
                "context.compact",
                "other",
            ]
        );
    }

    #[test]
    fn record_totals_and_cache_hit_rate() {
        let mut record = base_record(1);
        record.cache_read_input_tokens = 0;
        assert_eq!(record.total_tokens(), 150);
        assert_eq!(record.cache_hit_rate(), 0.0, "zero denominator → 0.0");

        record.input_tokens = 100;
        record.output_tokens = 50;
        record.cache_read_input_tokens = 300;
        record.cache_creation_input_tokens = 100;
        assert_eq!(record.total_tokens(), 550);
        assert!((record.cache_hit_rate() - 0.6).abs() < 1e-12);

        record.input_tokens = 0;
        record.cache_read_input_tokens = 0;
        record.cache_creation_input_tokens = 0;
        record.output_tokens = 42;
        assert_eq!(record.cache_hit_rate(), 0.0, "output tokens not in denominator");
    }

    #[test]
    fn record_json_uses_snake_case_dotted_source_and_null_options() {
        let record = base_record(1_700_000_000_000);
        let value = serde_json::to_value(&record).unwrap();
        for field in [
            "id",
            "ts_ms",
            "source",
            "actor_id",
            "project_id",
            "project_name",
            "session_id",
            "session_title",
            "run_id",
            "agent_id",
            "agent_type",
            "parent_agent_id",
            "task_id",
            "turn",
            "model",
            "requested_model",
            "provider",
            "input_tokens",
            "output_tokens",
            "cache_read_input_tokens",
            "cache_creation_input_tokens",
        ] {
            assert!(value.get(field).is_some(), "missing field {field}");
        }
        assert_eq!(value["source"], "chat.main");
        assert!(value["actor_id"].is_null());
        assert_eq!(value["input_tokens"], 100);
        let round_tripped: UsageRecord = serde_json::from_value(value).unwrap();
        assert_eq!(round_tripped, record);
    }

    #[test]
    fn record_persists_and_reloads_from_jsonl() {
        let dir = TempDir::new("usage-roundtrip");
        let (path, store) = store_in(&dir);
        let meta = test_meta(&store, UsageSource::ChatMain);
        store.record(&meta, "effective-model", "anthropic", &totals(100, 20, 300, 40));

        let meta2 = UsageMeta {
            source: UsageSource::MemoryExtract,
            project_id: None,
            project_name: None,
            ..test_meta(&store, UsageSource::MemoryExtract)
        };
        store.record(&meta2, "req-model", "openai", &totals(-5, 7, 0, 0));
        store.flush();

        assert!(path.is_file());
        let content = fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = content.lines().collect();
        assert_eq!(lines.len(), 2, "one JSONL line per record");

        let reopened = UsageStore::open(path.clone());
        let result = reopened.query(&UsageFilter::default(), 0, 10);
        assert_eq!(result.total, 2);
        assert_eq!(result.items.len(), 2);
        assert_eq!(result.limit, 10);
        assert_eq!(result.offset, 0);

        // Newest appended first on equal/later ts; find by source to be order-independent.
        let main = result.items.iter().find(|r| r.source == UsageSource::ChatMain).unwrap();
        assert_eq!(main.model, "effective-model");
        assert_eq!(main.requested_model, "req-model");
        assert_eq!(main.provider, "anthropic");
        assert_eq!(main.project_id.as_deref(), Some("p1"));
        assert_eq!(main.project_name.as_deref(), Some("Project One"));
        assert_eq!(main.session_id.as_deref(), Some("s1"));
        assert_eq!(main.session_title.as_deref(), Some("Session One"));
        assert_eq!(main.run_id.as_deref(), Some("run-1"));
        assert_eq!(main.agent_id.as_deref(), Some("main"));
        assert_eq!(main.agent_type.as_deref(), Some("main"));
        assert_eq!(main.turn, Some(1));
        assert_eq!(main.input_tokens, 100);
        assert_eq!(main.output_tokens, 20);
        assert_eq!(main.cache_read_input_tokens, 300);
        assert_eq!(main.cache_creation_input_tokens, 40);
        assert_eq!(main.total_tokens(), 460);
        assert!(!main.id.is_empty());

        let other = result.items.iter().find(|r| r.source == UsageSource::MemoryExtract).unwrap();
        assert!(other.project_id.is_none());
        assert!(other.project_name.is_none());
        assert_eq!(other.input_tokens, 0, "negative token counts clamp to 0");
        assert_eq!(other.output_tokens, 7);
        assert_ne!(main.id, other.id, "ids are unique");
    }

    #[test]
    fn bad_lines_and_blank_lines_are_skipped_on_load() {
        let dir = TempDir::new("usage-bad-lines");
        let path = usage_file_path(dir.path());
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let now = current_ts_ms();
        let mut first = base_record(now.saturating_sub(1_000));
        first.id = "first".into();
        let mut second = base_record(now);
        second.id = "second".into();
        let good1 = serde_json::to_string(&first).unwrap();
        let good2 = serde_json::to_string(&second).unwrap();
        let content = format!("{good1}\n\nnot json at all\n{{\"broken\":true}}\n{good2}\n");
        fs::write(&path, &content).unwrap();

        let store = UsageStore::open(path.clone());
        let result = store.query(&UsageFilter::default(), 0, 10);
        assert_eq!(result.total, 2);
        assert_eq!(result.items[0].id, "second");
        assert_eq!(result.items[1].id, "first");
        // Skipping bad lines triggers an atomic clean rewrite of the ledger file.
        assert_eq!(fs::read_to_string(&path).unwrap(), format!("{good1}\n{good2}\n"));
    }

    #[test]
    fn invalid_utf8_and_bad_json_lines_are_skipped_and_file_rewritten_clean() {
        let dir = TempDir::new("usage-invalid-utf8");
        let path = usage_file_path(dir.path());
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let now = current_ts_ms();
        let mut first = base_record(now.saturating_sub(1_000));
        first.id = "first".into();
        let mut second = base_record(now);
        second.id = "second".into();
        let good1 = serde_json::to_string(&first).unwrap();
        let good2 = serde_json::to_string(&second).unwrap();
        let mut bytes = Vec::new();
        bytes.extend_from_slice(good1.as_bytes());
        bytes.push(b'\n');
        // Invalid UTF-8 bytes in a line that could otherwise look like a JSON record.
        bytes.extend_from_slice(b"{\"id\":\"bad\",\"title\":\"");
        bytes.extend_from_slice(&[0xff, 0xfe, 0x80, b'\\', b'n', b'"', b'}']);
        bytes.push(b'\n');
        bytes.extend_from_slice(b"not json at all\n");
        bytes.extend_from_slice(good2.as_bytes());
        bytes.push(b'\n');
        fs::write(&path, &bytes).unwrap();

        let store = UsageStore::open(path.clone());
        let result = store.query(&UsageFilter::default(), 0, 10);
        assert_eq!(result.total, 2, "valid records survive invalid UTF-8 and bad JSON lines");
        assert_eq!(result.items[0].id, "second");
        assert_eq!(result.items[1].id, "first");

        // The rewritten file is clean UTF-8 containing only the valid records.
        let rewritten = fs::read(&path).unwrap();
        let text = std::str::from_utf8(&rewritten).expect("rewritten ledger is valid UTF-8");
        assert_eq!(text, format!("{good1}\n{good2}\n"));
        assert_eq!(store.query(&UsageFilter::default(), 0, 10).total, 2);
    }

    #[test]
    fn unreadable_ledger_file_is_backed_up_and_store_starts_empty() {
        let dir = TempDir::new("usage-unreadable");
        let path = usage_file_path(dir.path());
        // A directory at the ledger path makes `fs::read` fail with a non-NotFound error.
        fs::create_dir_all(&path).unwrap();

        let store = UsageStore::open(path.clone());
        assert_eq!(store.query(&UsageFilter::default(), 0, 10).total, 0);

        // The original entry was moved aside as `usage.jsonl.corrupt-<ts>`.
        let backups: Vec<String> = fs::read_dir(path.parent().unwrap())
            .unwrap()
            .filter_map(Result::ok)
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with("usage.jsonl.corrupt-"))
            .collect();
        assert_eq!(backups.len(), 1, "expected one corrupt backup: {backups:?}");
        assert!(path.parent().unwrap().join(&backups[0]).is_dir());

        // The store can still record and persist new entries at the original path.
        let meta = test_meta(&store, UsageSource::ChatMain);
        store.record(&meta, "m", "anthropic", &totals(1, 2, 0, 0));
        store.flush();
        assert!(path.is_file());
        let reopened = UsageStore::open(path.clone());
        assert_eq!(reopened.query(&UsageFilter::default(), 0, 10).total, 1);
    }

    #[test]
    fn missing_file_starts_empty_and_creates_parent_dirs_on_first_record() {
        let dir = TempDir::new("usage-missing");
        let path = dir.path().join("nested").join("dir").join("usage.jsonl");
        assert!(!path.exists());
        let store = UsageStore::open(path.clone());
        assert_eq!(store.query(&UsageFilter::default(), 0, 10).total, 0);
        let meta = test_meta(&store, UsageSource::TitleAuto);
        store.record(&meta, "m", "anthropic", &totals(1, 1, 0, 0));
        assert_eq!(store.query(&UsageFilter::default(), 0, 10).total, 1, "memory is updated synchronously");
        store.flush();
        assert!(path.is_file());
        assert_eq!(store.query(&UsageFilter::default(), 0, 10).total, 1);
    }

    #[test]
    fn prune_records_enforces_retention_and_count_limit() {
        let now = 2_000_000_000_000u64;
        let mut records = vec![
            base_record(now - 400 * MS_PER_DAY),
            base_record(now - 366 * MS_PER_DAY),
            base_record(now - 10 * MS_PER_DAY),
            base_record(now - 5 * MS_PER_DAY),
            base_record(now - 1 * MS_PER_DAY),
        ];
        assert!(prune_records(&mut records, now, 100, 365));
        assert_eq!(records.len(), 3);
        assert!(records.iter().all(|r| r.ts_ms >= now - 365 * MS_PER_DAY));

        // Count cap keeps the newest N records (small `now` keeps the retention cutoff at 0).
        let mut many: Vec<UsageRecord> = (1..=5).map(|n| base_record(n * 1_000)).collect();
        assert!(prune_records(&mut many, 10_000, 3, 365));
        assert_eq!(
            many.iter().map(|r| r.ts_ms).collect::<Vec<_>>(),
            vec![3_000, 4_000, 5_000],
            "newest three kept in ascending ts order"
        );
        // Nothing to drop → no rewrite signal.
        assert!(!prune_records(&mut many, 10_000, 3, 365));
    }

    #[test]
    fn startup_pruning_drops_old_records_and_rewrites_file_atomically() {
        let dir = TempDir::new("usage-prune-startup");
        let path = usage_file_path(dir.path());
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let now = current_ts_ms();
        let old = now.saturating_sub(400 * MS_PER_DAY);
        let recent = now.saturating_sub(MS_PER_DAY);
        let mut old_record1 = base_record(old);
        old_record1.id = "old-1".into();
        let mut old_record2 = base_record(old + 1_000);
        old_record2.id = "old-2".into();
        let mut recent_record = base_record(recent);
        recent_record.id = "recent".into();
        let content = [old_record1, old_record2, recent_record]
            .iter()
            .map(|r| serde_json::to_string(r).unwrap())
            .collect::<Vec<_>>()
            .join("\n")
            + "\n";
        fs::write(&path, content).unwrap();

        let store = UsageStore::open(path.clone());
        let result = store.query(&UsageFilter::default(), 0, 10);
        assert_eq!(result.total, 1);
        assert_eq!(result.items[0].id, "recent");

        let rewritten = fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = rewritten.lines().collect();
        assert_eq!(lines.len(), 1, "pruned file rewritten with surviving records");
        let parsed: UsageRecord = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(parsed.id, "recent");
        // No temp files left behind.
        let leftovers: Vec<_> = fs::read_dir(path.parent().unwrap())
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| entry.file_name().to_string_lossy().contains(".tmp"))
            .collect();
        assert!(leftovers.is_empty(), "temp files cleaned up: {leftovers:?}");
    }

    #[test]
    fn query_filters_every_dimension_and_paginates() {
        let dir = TempDir::new("usage-filters");
        let (_, store) = store_in(&dir);
        let mut records = Vec::new();

        // r1: p1/s1/main, model-a, chat.main, ts 1000
        let mut r1 = base_record(1_000);
        r1.id = "r1".into();
        r1.source = UsageSource::ChatMain;
        records.push(r1);

        // r2: p1/s1/sub agent, model-b, chat.subagent, ts 2000
        let mut r2 = base_record(2_000);
        r2.id = "r2".into();
        r2.source = UsageSource::ChatSubagent;
        r2.model = "model-b".into();
        r2.agent_id = Some("agent-1".into());
        r2.agent_type = Some("explore".into());
        r2.parent_agent_id = Some("main".into());
        r2.task_id = Some("agent-1".into());
        records.push(r2);

        // r3: p2/s2, title.auto, missing agent -> unknown, ts 3000
        let mut r3 = base_record(3_000);
        r3.id = "r3".into();
        r3.source = UsageSource::TitleAuto;
        r3.project_id = Some("p2".into());
        r3.project_name = Some("Project Two".into());
        r3.session_id = Some("s2".into());
        r3.session_title = Some("Session Two".into());
        r3.agent_id = None;
        r3.agent_type = None;
        r3.model = "model-a".into();
        records.push(r3);

        // r4: unassigned project/session, memory.extract, ts 4000
        let mut r4 = base_record(4_000);
        r4.id = "r4".into();
        r4.source = UsageSource::MemoryExtract;
        r4.project_id = None;
        r4.project_name = None;
        r4.session_id = None;
        r4.session_title = None;
        r4.agent_id = Some("memory-extractor".into());
        r4.agent_type = Some("memory-extractor".into());
        r4.model = "model-c".into();
        records.push(r4);
        seed(&store, records);

        let ids = |filter: &UsageFilter| -> Vec<String> {
            store
                .query_all(filter)
                .into_iter()
                .map(|r| r.id)
                .collect()
        };
        let all = UsageFilter::default();
        assert_eq!(ids(&all), vec!["r4", "r3", "r2", "r1"], "ts_ms descending");

        // from_ms / to_ms inclusive
        assert_eq!(ids(&UsageFilter { from_ms: Some(2_000), ..Default::default() }), vec!["r4", "r3", "r2"]);
        assert_eq!(ids(&UsageFilter { to_ms: Some(2_000), ..Default::default() }), vec!["r2", "r1"]);
        assert_eq!(
            ids(&UsageFilter { from_ms: Some(2_000), to_ms: Some(3_000), ..Default::default() }),
            vec!["r3", "r2"]
        );

        // project_id / unassigned
        assert_eq!(
            ids(&UsageFilter { project_id: Some("p1".into()), ..Default::default() }),
            vec!["r2", "r1"]
        );
        assert_eq!(
            ids(&UsageFilter { unassigned: true, ..Default::default() }),
            vec!["r4"]
        );
        // unassigned takes precedence over project_id
        assert_eq!(
            ids(&UsageFilter { project_id: Some("p1".into()), unassigned: true, ..Default::default() }),
            vec!["r4"]
        );

        // session_id
        assert_eq!(
            ids(&UsageFilter { session_id: Some("s1".into()), ..Default::default() }),
            vec!["r2", "r1"]
        );

        // agent_id / agent_type (missing agent matches "unknown")
        assert_eq!(
            ids(&UsageFilter { agent_id: Some("agent-1".into()), ..Default::default() }),
            vec!["r2"]
        );
        assert_eq!(
            ids(&UsageFilter { agent_id: Some("unknown".into()), ..Default::default() }),
            vec!["r3"]
        );
        assert_eq!(
            ids(&UsageFilter { agent_type: Some("explore".into()), ..Default::default() }),
            vec!["r2"]
        );
        assert_eq!(
            ids(&UsageFilter { agent_type: Some("unknown".into()), ..Default::default() }),
            vec!["r3"]
        );

        // model / source
        assert_eq!(
            ids(&UsageFilter { model: Some("model-a".into()), ..Default::default() }),
            vec!["r3", "r1"]
        );
        assert_eq!(
            ids(&UsageFilter { source: Some(UsageSource::MemoryExtract), ..Default::default() }),
            vec!["r4"]
        );

        // combined filter
        assert_eq!(
            ids(&UsageFilter {
                project_id: Some("p1".into()),
                model: Some("model-a".into()),
                source: Some(UsageSource::ChatMain),
                ..Default::default()
            }),
            vec!["r1"]
        );

        // Pagination.
        let page1 = store.query(&all, 0, 2);
        assert_eq!(page1.total, 4);
        assert_eq!(page1.offset, 0);
        assert_eq!(page1.limit, 2);
        assert_eq!(page1.items.iter().map(|r| r.id.as_str()).collect::<Vec<_>>(), vec!["r4", "r3"]);
        let page2 = store.query(&all, 2, 2);
        assert_eq!(page2.total, 4);
        assert_eq!(page2.items.iter().map(|r| r.id.as_str()).collect::<Vec<_>>(), vec!["r2", "r1"]);
        let page3 = store.query(&all, 4, 2);
        assert_eq!(page3.total, 4);
        assert!(page3.items.is_empty());
        assert!(store.query(&all, 0, 0).items.is_empty(), "limit 0 yields no items");
        assert_eq!(store.query(&all, 0, 0).total, 4);
    }

    #[test]
    fn overview_aggregates_totals_and_all_breakdowns() {
        let dir = TempDir::new("usage-overview");
        let (_, store) = store_in(&dir);

        // Day boundaries (UTC+8): 2024-01-01 00:00 UTC+8 = 2023-12-31 16:00 UTC.
        let day1_ts = 1_704_038_400_000u64; // 2024-01-01 00:00 UTC+8
        let day2_ts = day1_ts + MS_PER_DAY; // 2024-01-02 00:00 UTC+8

        let mut a = base_record(day1_ts);
        a.id = "a".into();
        a.project_id = Some("p1".into());
        a.project_name = Some("Alpha".into());
        a.session_id = Some("s1".into());
        a.session_title = Some("Session One".into());
        a.agent_id = Some("main".into());
        a.agent_type = Some("main".into());
        a.model = "model-a".into();
        a.provider = "anthropic".into();
        a.source = UsageSource::ChatMain;
        a.input_tokens = 100;
        a.output_tokens = 50;
        a.cache_read_input_tokens = 300;
        a.cache_creation_input_tokens = 50;

        let mut b = base_record(day1_ts + 1_000);
        b.id = "b".into();
        b.project_id = Some("p1".into());
        b.project_name = Some("Alpha Renamed".into()); // latest snapshot wins
        b.session_id = Some("s1".into());
        b.session_title = Some("Session One Renamed".into());
        b.agent_id = Some("main".into());
        b.agent_type = Some("main".into());
        b.model = "model-a".into();
        b.provider = "anthropic".into();
        b.source = UsageSource::ChatSubagent;
        b.input_tokens = 200;
        b.output_tokens = 0;
        b.cache_read_input_tokens = 0;
        b.cache_creation_input_tokens = 0;

        let mut c = base_record(day2_ts);
        c.id = "c".into();
        c.project_id = Some("p2".into());
        c.project_name = Some("Beta".into());
        c.session_id = Some("s2".into());
        c.session_title = Some("Session Two".into());
        c.agent_id = Some("agent-9".into());
        c.agent_type = Some("explore".into());
        c.parent_agent_id = Some("main".into());
        c.model = "model-b".into();
        c.provider = "openai".into();
        c.source = UsageSource::ChatSubagent;
        c.input_tokens = 10;
        c.output_tokens = 90;
        c.cache_read_input_tokens = 0;
        c.cache_creation_input_tokens = 0;

        let mut d = base_record(day2_ts + 1_000);
        d.id = "d".into();
        d.project_id = None;
        d.project_name = None;
        d.session_id = None;
        d.session_title = None;
        d.agent_id = None;
        d.agent_type = None;
        d.model = "model-b".into();
        d.provider = "openai".into();
        d.source = UsageSource::TitleAuto;
        d.input_tokens = 5;
        d.output_tokens = 5;
        d.cache_read_input_tokens = 5;
        d.cache_creation_input_tokens = 5;

        seed(&store, vec![a, b, c, d]);

        let overview = store.overview(&UsageFilter::default());

        // Totals.
        assert_eq!(overview.totals.calls, 4);
        assert_eq!(overview.totals.input_tokens, 315);
        assert_eq!(overview.totals.output_tokens, 145);
        assert_eq!(overview.totals.cache_read_input_tokens, 305);
        assert_eq!(overview.totals.cache_creation_input_tokens, 55);
        assert_eq!(overview.totals.total_tokens, 820);
        let expected_rate = 305.0 / (315.0 + 305.0 + 55.0);
        assert!((overview.totals.cache_hit_rate - expected_rate).abs() < 1e-12);

        // by_model: model-a (anthropic) 500 + 200 = 700; model-b (openai) 100 + 20 = 120.
        assert_eq!(overview.by_model.len(), 2);
        assert_eq!(overview.by_model[0].model, "model-a");
        assert_eq!(overview.by_model[0].provider, "anthropic");
        assert_eq!(overview.by_model[0].calls, 2);
        assert_eq!(overview.by_model[0].total_tokens, 700);
        assert_eq!(overview.by_model[0].last_ts_ms, day1_ts + 1_000);
        assert!((overview.by_model[0].cache_hit_rate - 300.0 / 650.0).abs() < 1e-12);
        assert_eq!(overview.by_model[1].model, "model-b");
        assert_eq!(overview.by_model[1].provider, "openai");
        assert_eq!(overview.by_model[1].calls, 2);
        assert_eq!(overview.by_model[1].total_tokens, 120);
        assert_eq!(overview.by_model[1].last_ts_ms, day2_ts + 1_000);

        // by_project: p1 = 700, p2 = 100, unassigned = 20.
        assert_eq!(overview.by_project.len(), 3);
        assert_eq!(overview.by_project[0].project_id.as_deref(), Some("p1"));
        assert_eq!(overview.by_project[0].project_name.as_deref(), Some("Alpha Renamed"));
        assert_eq!(overview.by_project[0].calls, 2);
        assert_eq!(overview.by_project[0].total_tokens, 700);
        assert_eq!(overview.by_project[0].last_ts_ms, day1_ts + 1_000);
        assert_eq!(overview.by_project[1].project_id.as_deref(), Some("p2"));
        assert_eq!(overview.by_project[1].project_name.as_deref(), Some("Beta"));
        assert_eq!(overview.by_project[1].total_tokens, 100);
        assert_eq!(overview.by_project[2].project_id, None);
        assert_eq!(overview.by_project[2].project_name, None);
        assert_eq!(overview.by_project[2].total_tokens, 20);

        // by_session: s1 = 700 (two calls, only model-a) then s2 = 100 then None = 20.
        assert_eq!(overview.by_session.len(), 3);
        assert_eq!(overview.by_session[0].session_id.as_deref(), Some("s1"));
        assert_eq!(overview.by_session[0].session_title.as_deref(), Some("Session One Renamed"));
        assert_eq!(overview.by_session[0].project_id.as_deref(), Some("p1"));
        assert_eq!(overview.by_session[0].total_tokens, 700);
        assert_eq!(overview.by_session[0].models, vec!["model-a".to_string()]);
        assert_eq!(overview.by_session[0].last_ts_ms, day1_ts + 1_000);
        assert_eq!(overview.by_session[1].session_id.as_deref(), Some("s2"));
        assert_eq!(overview.by_session[1].models, vec!["model-b".to_string()]);
        assert_eq!(overview.by_session[2].session_id, None);
        assert_eq!(overview.by_session[2].total_tokens, 20);

        // by_agent: main@s1 = 700; agent-9/explore@s2 = 100; unknown/unknown@None = 20.
        assert_eq!(overview.by_agent.len(), 3);
        let main = &overview.by_agent[0];
        assert_eq!(main.agent_id, "main");
        assert_eq!(main.agent_type, "main");
        assert_eq!(main.parent_agent_id, None);
        assert_eq!(main.session_id.as_deref(), Some("s1"));
        assert_eq!(main.project_id.as_deref(), Some("p1"));
        assert_eq!(main.total_tokens, 700);
        assert_eq!(main.models, vec!["model-a".to_string()]);
        let sub = &overview.by_agent[1];
        assert_eq!(sub.agent_id, "agent-9");
        assert_eq!(sub.agent_type, "explore");
        assert_eq!(sub.parent_agent_id.as_deref(), Some("main"));
        assert_eq!(sub.session_id.as_deref(), Some("s2"));
        assert_eq!(sub.project_id.as_deref(), Some("p2"));
        assert_eq!(sub.total_tokens, 100);
        let unknown = &overview.by_agent[2];
        assert_eq!(unknown.agent_id, "unknown");
        assert_eq!(unknown.agent_type, "unknown");
        assert_eq!(unknown.session_id, None);
        assert_eq!(unknown.project_id, None);
        assert_eq!(unknown.total_tokens, 20);

        // by_source: chat.main = 500, chat.subagent = 300, title.auto = 20.
        assert_eq!(overview.by_source.len(), 3);
        assert_eq!(overview.by_source[0].source, UsageSource::ChatMain);
        assert_eq!(overview.by_source[0].calls, 1);
        assert_eq!(overview.by_source[0].total_tokens, 500);
        assert_eq!(overview.by_source[1].source, UsageSource::ChatSubagent);
        assert_eq!(overview.by_source[1].calls, 2);
        assert_eq!(overview.by_source[1].total_tokens, 300);
        assert_eq!(overview.by_source[2].source, UsageSource::TitleAuto);
        assert_eq!(overview.by_source[2].total_tokens, 20);

        // by_day: ascending, UTC+8; day1 = 700 + 200 = 800? a=500, b=200 → 700; day2 = c=100, d=20 → 120.
        assert_eq!(
            overview.by_day,
            vec![
                DayUsage {
                    day: "2024-01-01".into(),
                    calls: 2,
                    input_tokens: 300,
                    output_tokens: 50,
                    cache_read_input_tokens: 300,
                    cache_creation_input_tokens: 50,
                    total_tokens: 700,
                },
                DayUsage {
                    day: "2024-01-02".into(),
                    calls: 2,
                    input_tokens: 15,
                    output_tokens: 95,
                    cache_read_input_tokens: 5,
                    cache_creation_input_tokens: 5,
                    total_tokens: 120,
                },
            ]
        );
    }

    #[test]
    fn overview_applies_filters_and_handles_empty_data() {
        let dir = TempDir::new("usage-overview-filter");
        let (_, store) = store_in(&dir);
        let empty = store.overview(&UsageFilter::default());
        assert_eq!(empty.totals.calls, 0);
        assert_eq!(empty.totals.total_tokens, 0);
        assert_eq!(empty.totals.cache_hit_rate, 0.0);
        assert!(empty.by_model.is_empty());
        assert!(empty.by_project.is_empty());
        assert!(empty.by_session.is_empty());
        assert!(empty.by_agent.is_empty());
        assert!(empty.by_source.is_empty());
        assert!(empty.by_day.is_empty());

        let mut a = base_record(1_000);
        a.id = "a".into();
        a.project_id = Some("p1".into());
        a.source = UsageSource::ChatMain;
        let mut b = base_record(2_000);
        b.id = "b".into();
        b.project_id = Some("p2".into());
        b.source = UsageSource::ChatMain;
        b.input_tokens = 1;
        b.output_tokens = 1;
        seed(&store, vec![a, b]);

        let filtered = store.overview(&UsageFilter {
            project_id: Some("p2".into()),
            ..Default::default()
        });
        assert_eq!(filtered.totals.calls, 1);
        assert_eq!(filtered.totals.total_tokens, 2);
        assert_eq!(filtered.by_project.len(), 1);
        assert_eq!(filtered.by_project[0].project_id.as_deref(), Some("p2"));
        assert_eq!(filtered.by_model.len(), 1);
        assert_eq!(filtered.by_day.len(), 1);
    }

    #[test]
    fn by_session_and_by_agent_are_truncated_to_top_100() {
        let dir = TempDir::new("usage-top-100");
        let (_, store) = store_in(&dir);
        let mut records = Vec::new();
        for i in 0..105u64 {
            let mut record = base_record(1_000 + i);
            record.id = format!("r{i}");
            record.session_id = Some(format!("s{i}"));
            record.session_title = Some(format!("Session {i}"));
            record.agent_id = Some(format!("a{i}"));
            record.agent_type = Some("explore".into());
            record.input_tokens = i;
            record.output_tokens = 0;
            records.push(record);
        }
        seed(&store, records);
        let overview = store.overview(&UsageFilter::default());
        assert_eq!(overview.totals.calls, 105);
        assert_eq!(overview.by_session.len(), TOP_GROUP_LIMIT);
        assert_eq!(overview.by_agent.len(), TOP_GROUP_LIMIT);
        // Highest total (104 input tokens) first; the 5 smallest (0..=4) are dropped.
        assert_eq!(overview.by_session[0].session_id.as_deref(), Some("s104"));
        assert_eq!(overview.by_session[0].total_tokens, 104);
        assert_eq!(overview.by_session[99].session_id.as_deref(), Some("s5"));
        assert_eq!(overview.by_agent[0].agent_id, "a104");
        assert_eq!(overview.by_agent[99].agent_id, "a5");
    }

    #[test]
    fn day_key_uses_utc_plus_8_boundaries() {
        assert_eq!(day_key_utc_plus_8(1_704_038_400_000), "2024-01-01");
        assert_eq!(day_key_utc_plus_8(1_704_038_399_999), "2023-12-31");
        assert_eq!(day_key_utc_plus_8(1_704_067_200_000), "2024-01-01"); // 2024-01-01 00:00 UTC
        assert_eq!(day_key_utc_plus_8(0), "1970-01-01");
        assert_eq!(day_key_utc_plus_8(1_000_000_000_000), "2001-09-09"); // 2001-09-09 01:46:40 UTC = 09:46:40 +8
    }

    #[test]
    fn filters_lists_distinct_projects_models_sources_agents() {
        let dir = TempDir::new("usage-filter-options");
        let (_, store) = store_in(&dir);
        assert_eq!(
            store.filters(),
            FilterOptions {
                projects: Vec::new(),
                models: Vec::new(),
                sources: Vec::new(),
                agents: Vec::new(),
            }
        );

        let mut a = base_record(1_000);
        a.project_id = Some("p2".into());
        a.project_name = Some("Beta".into());
        a.model = "model-b".into();
        a.source = UsageSource::TitleAuto;

        let mut b = base_record(2_000);
        b.project_id = Some("p1".into());
        b.project_name = Some("Alpha".into());
        b.model = "model-a".into();
        b.source = UsageSource::ChatMain;
        b.agent_id = Some("main".into());
        b.agent_type = Some("main".into());

        let mut c = base_record(3_000);
        c.project_id = Some("p1".into());
        c.project_name = None;
        c.model = "model-a".into();
        c.source = UsageSource::ChatSubagent;
        c.agent_id = Some("agent-1".into());
        c.agent_type = Some("explore".into());

        let mut d = base_record(4_000);
        d.project_id = None;
        d.project_name = None;
        d.model = "model-c".into();
        d.source = UsageSource::MemoryExtract;
        d.agent_id = None;
        d.agent_type = None;

        seed(&store, vec![a, b, c, d]);
        let options = store.filters();

        // Projects sorted by name; p1 keeps the non-empty snapshot name "Alpha".
        assert_eq!(
            options.projects,
            vec![
                FilterProject { id: "p1".into(), name: "Alpha".into() },
                FilterProject { id: "p2".into(), name: "Beta".into() },
            ]
        );
        assert_eq!(options.models, vec!["model-a", "model-b", "model-c"]);
        assert_eq!(
            options.sources,
            vec!["chat.main", "chat.subagent", "memory.extract", "title.auto"],
            "sources follow canonical display order"
        );
        assert_eq!(
            options.agents,
            vec![
                FilterAgent { id: "agent-1".into(), agent_type: "explore".into() },
                FilterAgent { id: "main".into(), agent_type: "main".into() },
                FilterAgent { id: "unknown".into(), agent_type: "unknown".into() },
            ]
        );

        // JSON shape: agents use {"id", "type"}.
        let value = serde_json::to_value(&options).unwrap();
        assert_eq!(value["agents"][0]["id"], "agent-1");
        assert_eq!(value["agents"][0]["type"], "explore");
        assert!(value["agents"][0].get("agent_type").is_none());
    }

    #[test]
    fn export_csv_escapes_rfc_4180_fields_and_matches_records() {
        let dir = TempDir::new("usage-csv");
        let (_, store) = store_in(&dir);
        let header = store.export_csv(&UsageFilter::default());
        assert_eq!(header, format!("\u{feff}{CSV_HEADER}\r\n"), "BOM + header only when empty");

        let mut a = base_record(2_000);
        a.id = "a".into();
        a.project_name = Some("Acme, \"Inc\"\nLine".into());
        a.session_title = Some("Title with \"quotes\", commas".into());
        a.agent_id = Some("agent-1".into());
        a.agent_type = Some("explore".into());
        a.source = UsageSource::ChatSubagent;
        a.model = "model-a".into();
        a.provider = "openai".into();
        a.run_id = Some("run,1".into());
        a.turn = Some(3);
        a.input_tokens = 10;
        a.output_tokens = 20;
        a.cache_read_input_tokens = 30;
        a.cache_creation_input_tokens = 40;

        let mut b = base_record(1_000);
        b.id = "b".into();
        b.project_id = None;
        b.project_name = None;
        b.session_id = None;
        b.session_title = None;
        b.agent_id = None;
        b.agent_type = None;
        b.run_id = None;
        b.turn = None;
        b.source = UsageSource::ChatMain;
        b.model = "model-b".into();
        b.provider = "anthropic".into();
        b.input_tokens = 1;
        b.output_tokens = 2;
        b.cache_read_input_tokens = 3;
        b.cache_creation_input_tokens = 4;

        seed(&store, vec![a, b]);
        let csv = store.export_csv(&UsageFilter::default());
        assert!(csv.starts_with('\u{feff}'), "CSV export must start with a UTF-8 BOM");
        assert!(csv.ends_with("\r\n"));

        // Parse rows by scanning RFC 4180 fields (quoted fields may contain commas/newlines).
        let csv_body = csv.strip_prefix('\u{feff}').expect("BOM prefix");
        let rows = parse_csv_rows(csv_body);
        assert_eq!(rows.len(), 3, "header + 2 data rows");
        assert_eq!(rows[0].join(","), CSV_HEADER);
        assert_eq!(rows[0].len(), 15);

        // Newest first (a has ts 2000).
        let row_a = &rows[1];
        assert_eq!(row_a.len(), 15);
        assert_eq!(row_a[0], "2000");
        assert_eq!(row_a[1], "Acme, \"Inc\"\nLine");
        assert_eq!(row_a[2], "Title with \"quotes\", commas");
        assert_eq!(row_a[3], "agent-1");
        assert_eq!(row_a[4], "explore");
        assert_eq!(row_a[5], "chat.subagent");
        assert_eq!(row_a[6], "model-a");
        assert_eq!(row_a[7], "openai");
        assert_eq!(row_a[8], "run,1");
        assert_eq!(row_a[9], "3");
        assert_eq!(row_a[10], "10");
        assert_eq!(row_a[11], "20");
        assert_eq!(row_a[12], "30");
        assert_eq!(row_a[13], "40");
        assert_eq!(row_a[14], "100");
        // Raw escaping form.
        assert!(csv.contains("\"Acme, \"\"Inc\"\"\nLine\""));
        assert!(csv.contains("\"run,1\""));

        // Row b: empty project/session, unknown agent, empty run/turn.
        let row_b = &rows[2];
        assert_eq!(row_b[0], "1000");
        assert_eq!(row_b[1], "");
        assert_eq!(row_b[2], "");
        assert_eq!(row_b[3], "unknown");
        assert_eq!(row_b[4], "unknown");
        assert_eq!(row_b[8], "");
        assert_eq!(row_b[9], "");
        assert_eq!(row_b[14], "10");

        // Filter applies to CSV export too.
        let filtered = store.export_csv(&UsageFilter {
            project_id: Some("p1".into()),
            ..Default::default()
        });
        let filtered_body = filtered.strip_prefix('\u{feff}').expect("BOM prefix");
        let filtered_rows = parse_csv_rows(filtered_body);
        assert_eq!(filtered_rows.len(), 2);
        assert_eq!(filtered_rows[1][0], "2000");
    }

    #[test]
    fn export_csv_guards_formula_prefixes_and_uses_current_name_overrides() {
        let dir = TempDir::new("usage-csv-formula");
        let (_, store) = store_in(&dir);
        let mut record = base_record(1_000);
        record.id = "formula".into();
        record.project_name = Some("=SUM(A1:A2)".into());
        record.session_title = Some("@cmd".into());
        record.agent_id = Some("+1".into());
        record.agent_type = Some("-2".into());
        record.model = "\tmodel".into();
        record.provider = "\rprovider".into();
        record.run_id = Some("=1+1".into());
        seed(&store, vec![record]);

        let csv = store.export_csv(&UsageFilter::default());
        assert!(csv.starts_with('\u{feff}'));
        let body = csv.strip_prefix('\u{feff}').unwrap();
        let rows = parse_csv_rows(body);
        assert_eq!(rows.len(), 2);
        let row = &rows[1];
        assert_eq!(row[1], "'=SUM(A1:A2)");
        assert_eq!(row[2], "'@cmd");
        assert_eq!(row[3], "'+1");
        assert_eq!(row[4], "'-2");
        assert_eq!(row[5], "chat.main", "plain values are not altered");
        assert_eq!(row[6], "'\tmodel");
        assert_eq!(row[7], "'\rprovider");
        assert_eq!(row[8], "'=1+1");
        // Guarded fields that also contain CR are still quoted by RFC 4180.
        assert!(body.contains("\"'\rprovider\""), "{body}");

        // Live-name resolvers override the recorded snapshots in the CSV.
        let overridden = store.export_csv_with(
            &UsageFilter::default(),
            |_| Some("Current Project".to_string()),
            |_| Some("Current Session".to_string()),
        );
        let rows = parse_csv_rows(overridden.strip_prefix('\u{feff}').unwrap());
        assert_eq!(rows[1][1], "Current Project");
        assert_eq!(rows[1][2], "Current Session");
    }

    #[test]
    fn record_flush_and_drop_persist_queued_writes() {
        let dir = TempDir::new("usage-async-writer");
        let path = usage_file_path(dir.path());
        {
            let store = UsageStore::open(path.clone());
            let meta = test_meta(&store, UsageSource::ChatMain);
            store.record(&meta, "m", "anthropic", &totals(1, 1, 0, 0));
            assert_eq!(store.query(&UsageFilter::default(), 0, 10).total, 1);
            store.flush();
            let lines = fs::read_to_string(&path).unwrap().lines().count();
            assert_eq!(lines, 1, "flush waits for queued disk writes");
            store.record(&meta, "m", "anthropic", &totals(2, 2, 0, 0));
            // Dropping the store drains queued writes before returning.
        }
        let lines = fs::read_to_string(&path).unwrap().lines().count();
        assert_eq!(lines, 2, "drop drains queued writes");
    }

    /// Minimal RFC 4180 parser used only to verify the export escaping.
    fn parse_csv_rows(csv: &str) -> Vec<Vec<String>> {
        let mut rows = Vec::new();
        let mut row = Vec::new();
        let mut field = String::new();
        let mut in_quotes = false;
        let chars: Vec<char> = csv.chars().collect();
        let mut i = 0;
        while i < chars.len() {
            let ch = chars[i];
            if in_quotes {
                if ch == '"' {
                    if i + 1 < chars.len() && chars[i + 1] == '"' {
                        field.push('"');
                        i += 1;
                    } else {
                        in_quotes = false;
                    }
                } else {
                    field.push(ch);
                }
            } else {
                match ch {
                    '"' => in_quotes = true,
                    ',' => {
                        row.push(std::mem::take(&mut field));
                    }
                    '\r' if i + 1 < chars.len() && chars[i + 1] == '\n' => {
                        row.push(std::mem::take(&mut field));
                        rows.push(std::mem::take(&mut row));
                        i += 1;
                    }
                    '\n' => {
                        row.push(std::mem::take(&mut field));
                        rows.push(std::mem::take(&mut row));
                    }
                    other => field.push(other),
                }
            }
            i += 1;
        }
        if !field.is_empty() || !row.is_empty() {
            row.push(field);
            rows.push(row);
        }
        rows
    }

    #[test]
    fn record_normalizes_blank_metadata_to_none() {
        let dir = TempDir::new("usage-blank-meta");
        let (_, store) = store_in(&dir);
        let mut meta = test_meta(&store, UsageSource::Other);
        meta.project_id = Some("   ".into());
        meta.project_name = Some(String::new());
        meta.agent_id = Some("".into());
        meta.agent_type = Some(" ".into());
        meta.run_id = None;
        store.record(&meta, "m", "anthropic", &totals(1, 2, 3, 4));

        let record = &store.query(&UsageFilter::default(), 0, 10).items[0];
        assert_eq!(record.project_id, None);
        assert_eq!(record.project_name, None);
        assert_eq!(record.agent_id, None);
        assert_eq!(record.agent_type, None);
        assert_eq!(record.run_id, None);

        // Missing agent fields group/filter as "unknown"; project as null/unassigned.
        let unassigned = store.query(&UsageFilter { unassigned: true, ..Default::default() }, 0, 10);
        assert_eq!(unassigned.total, 1);
        let unknown = store.query(&UsageFilter { agent_id: Some("unknown".into()), ..Default::default() }, 0, 10);
        assert_eq!(unknown.total, 1);
        let overview = store.overview(&UsageFilter::default());
        assert_eq!(overview.by_project[0].project_id, None);
        assert_eq!(overview.by_agent[0].agent_id, "unknown");
    }

    #[test]
    fn remove_session_and_remove_project_drop_only_matching_records_and_rewrite_file() {
        let dir = TempDir::new("usage-remove");
        let (path, store) = store_in(&dir);
        let record_for = |session: &str, project: &str| {
            let mut meta = test_meta(&store, UsageSource::ChatMain);
            meta.session_id = Some(session.into());
            meta.project_id = Some(project.into());
            store.record(&meta, "m", "anthropic", &totals(1, 2, 3, 4));
        };
        record_for("s-del", "p1");
        record_for("s-del", "p1");
        record_for("s-keep", "p1");
        record_for("s-other", "p2");
        let mut unattributed = test_meta(&store, UsageSource::TitleAuto);
        unattributed.session_id = None;
        unattributed.project_id = None;
        store.record(&unattributed, "m", "anthropic", &totals(1, 2, 3, 4));
        store.flush();

        // Deleting a session removes exactly its records (same-project sibling survives).
        assert_eq!(store.remove_session("s-del"), 2);
        store.flush();
        let remaining = store.query_all(&UsageFilter::default());
        // Same-millisecond records have no guaranteed order; compare as sets.
        let mut sessions: Vec<_> = remaining.iter().filter_map(|r| r.session_id.clone()).collect();
        sessions.sort();
        assert_eq!(sessions, vec!["s-keep", "s-other"]);
        assert_eq!(remaining.len(), 3, "the unattributed record survives too");
        let on_disk = fs::read_to_string(&path).unwrap();
        assert_eq!(on_disk.lines().count(), 3);
        assert!(!on_disk.contains("s-del"), "{on_disk}");
        // Idempotent: nothing left to remove, file untouched.
        assert_eq!(store.remove_session("s-del"), 0);
        assert_eq!(store.remove_session("never-existed"), 0);
        assert_eq!(fs::read_to_string(&path).unwrap(), on_disk);

        // Deleting a project removes its records only; other projects and unattributed stay.
        assert_eq!(store.remove_project("p1"), 1);
        store.flush();
        let remaining = store.query_all(&UsageFilter::default());
        assert_eq!(remaining.len(), 2);
        assert!(remaining.iter().all(|r| r.project_id.as_deref() != Some("p1")));
        let on_disk = fs::read_to_string(&path).unwrap();
        assert_eq!(on_disk.lines().count(), 2);
        assert!(!on_disk.contains("\"p1\""), "{on_disk}");

        // A store reopened from the rewritten file sees the same surviving records.
        let reopened = UsageStore::new(path.clone());
        assert_eq!(reopened.query_all(&UsageFilter::default()).len(), 2);
    }

    #[test]
    fn write_atomic_failure_never_deletes_destination_and_cleans_temp() {
        let dir = TempDir::new("usage-atomic-failure");
        let target = dir.path().join("usage.jsonl");
        // A directory at the destination makes rename fail on every platform.
        fs::create_dir_all(&target).unwrap();
        fs::write(target.join("keep"), b"keep").unwrap();
        assert!(write_atomic(&target, b"new content").is_err());
        assert!(target.is_dir(), "destination must never be deleted on rename failure");
        assert_eq!(fs::read(target.join("keep")).unwrap(), b"keep");
        let leftovers: Vec<String> = fs::read_dir(dir.path())
            .unwrap()
            .filter_map(Result::ok)
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.contains(".tmp"))
            .collect();
        assert!(leftovers.is_empty(), "temp file cleaned up: {leftovers:?}");
    }

    #[test]
    fn runtime_prune_drops_old_records_on_interval_and_count_triggers() {
        // Interval trigger: last prune was over an hour ago.
        let dir = TempDir::new("usage-runtime-prune-time");
        let (path, store) = store_in(&dir);
        let now = current_ts_ms();
        let mut old = base_record(now.saturating_sub(400 * MS_PER_DAY));
        old.id = "old-interval".into();
        store.append_record(old);
        store.flush();
        store.last_prune_ms.store(now.saturating_sub(PRUNE_INTERVAL_MS + 1), Ordering::Relaxed);
        store.appends_since_prune.store(0, Ordering::Relaxed);
        let mut fresh = base_record(now);
        fresh.id = "fresh-interval".into();
        store.append_record(fresh);
        store.flush();
        assert_eq!(store.query(&UsageFilter::default(), 0, 10).total, 1);
        assert_eq!(store.query(&UsageFilter::default(), 0, 10).items[0].id, "fresh-interval");
        let content = fs::read_to_string(&path).unwrap();
        assert!(content.contains("fresh-interval"), "{content}");
        assert!(!content.contains("old-interval"), "expired record rewritten out: {content}");
        assert_eq!(content.lines().count(), 1);

        // Count trigger: PRUNE_CHECK_EVERY appends since the last check.
        let dir = TempDir::new("usage-runtime-prune-count");
        let (path, store) = store_in(&dir);
        let mut old = base_record(now.saturating_sub(400 * MS_PER_DAY));
        old.id = "old-count".into();
        store.append_record(old);
        store.flush();
        store.last_prune_ms.store(now, Ordering::Relaxed);
        store.appends_since_prune.store(PRUNE_CHECK_EVERY - 1, Ordering::Relaxed);
        let mut fresh = base_record(now);
        fresh.id = "fresh-count".into();
        store.append_record(fresh);
        store.flush();
        assert_eq!(store.query(&UsageFilter::default(), 0, 10).total, 1);
        assert_eq!(store.query(&UsageFilter::default(), 0, 10).items[0].id, "fresh-count");
        let content = fs::read_to_string(&path).unwrap();
        assert!(content.contains("fresh-count"), "{content}");
        assert!(!content.contains("old-count"), "{content}");
    }

    #[test]
    fn overview_by_session_project_id_uses_latest_attribution() {
        let dir = TempDir::new("usage-session-latest-project");
        let (_, store) = store_in(&dir);
        // Insert oldest first so a "first non-empty wins" grouping would pick p1.
        let mut old = base_record(1_000);
        old.id = "old".into();
        old.session_id = Some("s1".into());
        old.project_id = Some("p1".into());
        old.project_name = Some("Old".into());
        let mut newer = base_record(2_000);
        newer.id = "new".into();
        newer.session_id = Some("s1".into());
        newer.project_id = Some("p2".into());
        newer.project_name = Some("New".into());
        let mut latest_unassigned = base_record(3_000);
        latest_unassigned.id = "latest".into();
        latest_unassigned.session_id = Some("s1".into());
        latest_unassigned.project_id = None;
        latest_unassigned.project_name = None;
        // Another session seeded newest-first must keep the newest attribution too.
        let mut s2_newest = base_record(2_500);
        s2_newest.id = "s2-new".into();
        s2_newest.session_id = Some("s2".into());
        s2_newest.project_id = Some("p3".into());
        let mut s2_older = base_record(1_500);
        s2_older.id = "s2-old".into();
        s2_older.session_id = Some("s2".into());
        s2_older.project_id = Some("p4".into());
        seed(&store, vec![old, newer, latest_unassigned, s2_newest, s2_older]);

        let overview = store.overview(&UsageFilter::default());
        let s1 = overview.by_session.iter().find(|s| s.session_id.as_deref() == Some("s1")).unwrap();
        assert_eq!(s1.project_id.as_deref(), Some("p2"), "latest dated attribution wins");
        let s2 = overview.by_session.iter().find(|s| s.session_id.as_deref() == Some("s2")).unwrap();
        assert_eq!(s2.project_id.as_deref(), Some("p3"), "older record cannot override newer attribution");
    }

    #[test]
    fn concurrent_records_all_persist() {
        let dir = TempDir::new("usage-concurrent");
        let store = UsageStore::open(usage_file_path(dir.path()));
        let store = Arc::new(store);
        let mut handles = Vec::new();
        for i in 0..8 {
            let store = Arc::clone(&store);
            handles.push(std::thread::spawn(move || {
                let mut meta = test_meta(&store, UsageSource::ChatMain);
                meta.actor_id = Some(format!("actor-{i}"));
                for _ in 0..5 {
                    store.record(&meta, "m", "anthropic", &totals(1, 1, 0, 0));
                }
            }));
        }
        for handle in handles {
            handle.join().unwrap();
        }
        assert_eq!(store.query(&UsageFilter::default(), 0, 100).total, 40);
        store.flush();
        let reopened = UsageStore::open(usage_file_path(dir.path()));
        assert_eq!(reopened.query(&UsageFilter::default(), 0, 100).total, 40);
    }
}
