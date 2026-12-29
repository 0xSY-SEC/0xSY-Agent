//! Session persistence and recovery (design doc §3.8) plus the simplified session memory
//! file (design doc §3.5).
//!
//! Layout under the session directory (default `~/.0xsy/sessions`, overridable through
//! `session_dir` in settings, `OXSY_SESSION_DIR`, or `OXSY_HOME`):
//!
//! * `<session_id>.jsonl` — the main agent's conversation, one serialized `MessageParam`
//!   per line. The file is rewritten atomically (temp file + rename) whenever the history
//!   changes;
//! * `index.json` — `{ "<absolute cwd>": "<last session id>" }`, used by `--continue`;
//! * `<session_id>.memory.md` — append-only session memory: autocompact summaries, each
//!   under a timestamped heading.
//!
//! Only the main agent (`agent_depth == 0`) persists to these files; subagents keep their
//! own transcripts under `~/.0xsy/agents/` (see [`crate::agents::runtime`]).

use crate::config::oxsy_home_dir;
use anthropic::types::messages::MessageParam;
use serde_json::Value;
use std::collections::BTreeMap;
use std::fmt;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Directory name under the 0xSY home holding session files.
pub const SESSIONS_DIR_NAME: &str = "sessions";
/// File name of the cwd -> last session id index.
pub const SESSION_INDEX_FILE: &str = "index.json";
/// Extension of a persisted conversation transcript.
pub const SESSION_TRANSCRIPT_EXT: &str = "jsonl";
/// Suffix (after `<session_id>.`) of the session memory file.
pub const SESSION_MEMORY_SUFFIX: &str = "memory.md";
/// Filename infix of pre-compaction archive transcripts (`<session_id>.precompact-<ts>.jsonl`).
pub const PRECOMPACT_ARCHIVE_INFIX: &str = ".precompact-";

/// Whether `name` is a pre-compaction archive transcript (`<session_id>.precompact-<ts>.jsonl`),
/// not a live session transcript (`<id>.jsonl`). Directory scans that enumerate session ids
/// must skip these so archives never appear as ghost sessions.
pub fn is_precompact_archive_file_name(name: &str) -> bool {
    name.contains(PRECOMPACT_ARCHIVE_INFIX) && name.ends_with(".jsonl")
}

/// Allocate a unique, non-existing pre-compaction archive path
/// `<session_dir>/<session_id>.precompact-<millis>.jsonl` for `session_id`.
pub fn precompact_archive_path(session_dir: &Path, session_id: &str) -> Result<PathBuf, SessionError> {
    validate_session_id(session_id)?;
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let base_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| u64::try_from(duration.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0);
    let mut stamp = base_ms;
    loop {
        let candidate = session_dir.join(format!(
            "{session_id}{PRECOMPACT_ARCHIVE_INFIX}{stamp}.{SESSION_TRANSCRIPT_EXT}"
        ));
        if !candidate.exists() {
            return Ok(candidate);
        }
        // Also mix the process-local sequence counter when two compactions land in the same ms.
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let next = base_ms.saturating_add(seq).saturating_add(1);
        stamp = stamp.max(next);
    }
}

/// Remove all `<session_id>.precompact-*.jsonl` archive files for `session_id` (session deletion).
/// Returns the number of files removed. Individual file errors are logged and skipped.
pub fn remove_precompact_archives(session_dir: &Path, session_id: &str) -> usize {
    if validate_session_id(session_id).is_err() {
        return 0;
    }
    let prefix = format!("{session_id}{PRECOMPACT_ARCHIVE_INFIX}");
    let Ok(entries) = std::fs::read_dir(session_dir) else {
        return 0;
    };
    let mut removed = 0usize;
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.starts_with(&prefix) || !is_precompact_archive_file_name(&name) {
            continue;
        }
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        match std::fs::remove_file(&path) {
            Ok(()) => removed += 1,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                tracing::warn!(path = %path.display(), %err, "failed to remove pre-compaction archive");
            }
        }
    }
    removed
}

/// Subdirectory under the session directory holding per-session persisted tool results
/// (`<session_dir>/tool-results/<session_id>/...`). BUG-53.
pub const TOOL_RESULTS_DIR_NAME: &str = "tool-results";
/// Age after which abandoned per-session tool-result directories are swept on write.
pub const STALE_TOOL_RESULTS_TTL: Duration = Duration::from_secs(7 * 24 * 60 * 60);

/// Path `<session_dir>/tool-results/<session_id>` for a valid session id (`None` when the id
/// is invalid/empty and could escape the session directory).
pub fn session_tool_results_dir(session_dir: &Path, session_id: &str) -> Option<PathBuf> {
    validate_session_id(session_id).ok()?;
    Some(session_dir.join(TOOL_RESULTS_DIR_NAME).join(session_id))
}

fn count_regular_files(dir: &Path) -> usize {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    let mut count = 0usize;
    for entry in entries.flatten() {
        let path = entry.path();
        match entry.file_type() {
            Ok(kind) if kind.is_file() => count += 1,
            Ok(kind) if kind.is_dir() => count += count_regular_files(&path),
            _ => {}
        }
    }
    count
}

fn newest_mtime_in_dir(dir: &Path) -> Option<SystemTime> {
    let entries = std::fs::read_dir(dir).ok()?;
    let mut newest: Option<SystemTime> = None;
    for entry in entries.flatten() {
        let path = entry.path();
        let meta = entry.metadata().ok()?;
        let candidate = if meta.is_dir() {
            newest_mtime_in_dir(&path).unwrap_or_else(|| meta.modified().unwrap_or(UNIX_EPOCH))
        } else {
            meta.modified().unwrap_or(UNIX_EPOCH)
        };
        newest = Some(match newest {
            Some(prev) => prev.max(candidate),
            None => candidate,
        });
    }
    newest
}

/// Remove all persisted tool results for `session_id` (`<session_dir>/tool-results/<session_id>`)
/// when a session is deleted. Returns the number of files removed; missing directories and
/// invalid ids are ignored. Call from session deletion (`src/web/api.rs::delete_session_core`)
/// next to `remove_precompact_archives`.
pub fn remove_session_tool_results(session_dir: &Path, session_id: &str) -> usize {
    let Some(dir) = session_tool_results_dir(session_dir, session_id) else {
        return 0;
    };
    let files = count_regular_files(&dir);
    match std::fs::remove_dir_all(&dir) {
        Ok(()) => files,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => 0,
        Err(err) => {
            tracing::warn!(path = %dir.display(), %err, "failed to remove session tool results");
            0
        }
    }
}

/// TTL sweep for abandoned per-session tool-result directories under
/// `<session_dir>/tool-results/`: removes directories whose newest file is at least `max_age`
/// old. Returns the number of files removed. Best-effort; errors are logged and skipped.
pub fn prune_stale_tool_results(session_dir: &Path, max_age: Duration) -> usize {
    let root = session_dir.join(TOOL_RESULTS_DIR_NAME);
    let Ok(entries) = std::fs::read_dir(&root) else {
        return 0;
    };
    let now = SystemTime::now();
    let mut removed = 0usize;
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = entry.metadata() else { continue };
        if !meta.is_dir() {
            continue;
        }
        let newest = newest_mtime_in_dir(&path)
            .unwrap_or_else(|| meta.modified().unwrap_or(UNIX_EPOCH));
        let age = now.duration_since(newest).unwrap_or_default();
        if age < max_age {
            continue;
        }
        let count = count_regular_files(&path);
        match std::fs::remove_dir_all(&path) {
            Ok(()) => removed += count.max(1),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                tracing::warn!(path = %path.display(), %err, "failed to prune stale tool results");
            }
        }
    }
    removed
}

/// Default directory for session files: `~/.0xsy/sessions` (honoring `OXSY_HOME`), or a
/// temp directory when no home directory can be determined.
pub fn default_session_dir() -> PathBuf {
    match oxsy_home_dir() {
        Some(home) => home.join(SESSIONS_DIR_NAME),
        None => std::env::temp_dir().join("oxsy-sessions"),
    }
}

/// Generate a fresh session id (UUID v4).
pub fn new_session_id() -> String {
    uuid::Uuid::new_v4().to_string()
}

/// Errors returned by the session helpers.
#[derive(Debug)]
pub enum SessionError {
    /// The session id is empty or contains characters that could escape the session dir.
    InvalidId(String),
    /// No transcript exists for the requested session id.
    NotFound { session_id: String, path: PathBuf },
    /// `--continue` was used but the cwd has no recorded session.
    NoSessionForCwd { cwd: PathBuf },
    /// `--continue` and `--resume` were given together.
    ConflictingFlags,
    /// Filesystem failure.
    Io { path: PathBuf, source: std::io::Error },
    /// A transcript line could not be parsed into a message.
    Parse { path: PathBuf, line: usize, message: String },
    /// A message or the index could not be serialized.
    Serialize(String),
}

impl fmt::Display for SessionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SessionError::InvalidId(id) => write!(
                f,
                "invalid session id {id:?} (must be a plain file name without path separators)"
            ),
            SessionError::NotFound { session_id, path } => {
                write!(f, "session `{session_id}` not found ({})", path.display())
            }
            SessionError::NoSessionForCwd { cwd } => write!(
                f,
                "no previous session found for {} (run oxsy without --continue first)",
                cwd.display()
            ),
            SessionError::ConflictingFlags => {
                write!(f, "cannot use --continue and --resume together")
            }
            SessionError::Io { path, source } => {
                write!(f, "cannot access session file {}: {source}", path.display())
            }
            SessionError::Parse { path, line, message } => {
                write!(f, "invalid session file {} (line {line}): {message}", path.display())
            }
            SessionError::Serialize(message) => {
                write!(f, "failed to serialize session data: {message}")
            }
        }
    }
}

impl std::error::Error for SessionError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            SessionError::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

/// Reject session ids that are empty or could escape the session directory.
pub fn validate_session_id(session_id: &str) -> Result<(), SessionError> {
    let valid = !session_id.is_empty()
        && session_id.len() <= 200
        && session_id != "."
        && session_id != ".."
        && session_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'));
    if valid {
        Ok(())
    } else {
        Err(SessionError::InvalidId(session_id.to_string()))
    }
}

/// Absolute path of the persisted transcript for `session_id`.
pub fn transcript_path(session_dir: &Path, session_id: &str) -> Result<PathBuf, SessionError> {
    validate_session_id(session_id)?;
    Ok(session_dir.join(format!("{session_id}.{SESSION_TRANSCRIPT_EXT}")))
}

/// Absolute path of the session memory file for `session_id`.
pub fn memory_path(session_dir: &Path, session_id: &str) -> Result<PathBuf, SessionError> {
    validate_session_id(session_id)?;
    Ok(session_dir.join(format!("{session_id}.{SESSION_MEMORY_SUFFIX}")))
}

/// Canonicalize `cwd` for the session index (falls back to the path as given).
pub fn normalize_cwd(cwd: &Path) -> PathBuf {
    std::fs::canonicalize(cwd).unwrap_or_else(|_| cwd.to_path_buf())
}

/// Overwrite `<session_dir>/<session_id>.jsonl` with `messages`, one JSON object per line.
///
/// The write goes to a temp file that is renamed over the transcript, so a crash mid-write
/// never leaves a half-written transcript behind.
pub fn save_session(
    session_dir: &Path,
    session_id: &str,
    messages: &[MessageParam],
) -> Result<(), SessionError> {
    validate_session_id(session_id)?;
    std::fs::create_dir_all(session_dir).map_err(|source| SessionError::Io {
        path: session_dir.to_path_buf(),
        source,
    })?;
    let path = transcript_path(session_dir, session_id)?;
    save_transcript_to_path(&path, messages)
}

/// Atomically write `messages` as a JSONL transcript to an explicit `path` (used for
/// pre-compaction archive snapshots as well as `<session_id>.jsonl`).
pub fn save_transcript_to_path(path: &Path, messages: &[MessageParam]) -> Result<(), SessionError> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|source| SessionError::Io {
            path: parent.to_path_buf(),
            source,
        })?;
    }
    let mut content = String::new();
    for message in messages {
        let line = serde_json::to_string(message)
            .map_err(|err| SessionError::Serialize(err.to_string()))?;
        content.push_str(&line);
        content.push('\n');
    }
    write_atomic(path, content.as_bytes()).map_err(|source| SessionError::Io {
        path: path.to_path_buf(),
        source,
    })
}

/// Load the messages persisted for `session_id`. A missing transcript is
/// [`SessionError::NotFound`]; a malformed line is [`SessionError::Parse`].
pub fn load_session(session_dir: &Path, session_id: &str) -> Result<Vec<MessageParam>, SessionError> {
    let path = transcript_path(session_dir, session_id)?;
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(SessionError::NotFound {
                session_id: session_id.to_string(),
                path,
            });
        }
        Err(source) => return Err(SessionError::Io { path, source }),
    };

    let mut messages = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let value: Value = serde_json::from_str(line).map_err(|err| SessionError::Parse {
            path: path.clone(),
            line: index + 1,
            message: err.to_string(),
        })?;
        let message = MessageParam::try_from(value).map_err(|err| SessionError::Parse {
            path: path.clone(),
            line: index + 1,
            message: err.to_string(),
        })?;
        messages.push(message);
    }
    Ok(messages)
}

/// Like [`load_session`], but skips malformed JSON lines instead of failing the whole
/// session (used by recovery / continuation paths that must survive a partially written
/// trailing line after an unclean shutdown).
pub fn load_session_tolerant(
    session_dir: &Path,
    session_id: &str,
) -> Result<Vec<MessageParam>, SessionError> {
    let path = transcript_path(session_dir, session_id)?;
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(SessionError::NotFound {
                session_id: session_id.to_string(),
                path,
            });
        }
        Err(source) => return Err(SessionError::Io { path, source }),
    };
    let mut messages = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let Ok(value) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        if value.get("role").and_then(Value::as_str).is_some() {
            messages.push(MessageParam::from_raw(value));
        }
    }
    Ok(messages)
}

/// Read the `cwd -> session id` index. Missing or corrupt files yield an empty map.
fn read_index(session_dir: &Path) -> BTreeMap<String, String> {
    let path = session_dir.join(SESSION_INDEX_FILE);
    let Ok(text) = std::fs::read_to_string(&path) else {
        return BTreeMap::new();
    };
    match serde_json::from_str::<BTreeMap<String, String>>(&text) {
        Ok(map) => map,
        Err(err) => {
            tracing::warn!(path = %path.display(), %err, "ignoring corrupt session index");
            BTreeMap::new()
        }
    }
}

fn cwd_key(cwd: &Path) -> String {
    normalize_cwd(cwd).to_string_lossy().into_owned()
}

/// Process-local lock serializing `index.json` read-modify-write cycles.
///
/// Multiple threads in one process (concurrent agent turns, Web session updates) update the
/// same index; without the lock two read-modify-write cycles could interleave and drop one
/// entry. Different processes rely on the atomic rename in [`write_atomic`] (last writer wins
/// per whole file, never a torn JSON document).
static SESSION_INDEX_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

fn session_index_lock() -> &'static Mutex<()> {
    SESSION_INDEX_LOCK.get_or_init(|| Mutex::new(()))
}

/// Record `cwd -> session_id` in `<session_dir>/index.json`, keeping other entries intact.
pub fn update_session_index(
    session_dir: &Path,
    cwd: &Path,
    session_id: &str,
) -> Result<(), SessionError> {
    validate_session_id(session_id)?;
    std::fs::create_dir_all(session_dir).map_err(|source| SessionError::Io {
        path: session_dir.to_path_buf(),
        source,
    })?;
    let _guard = session_index_lock().lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    let mut index = read_index(session_dir);
    index.insert(cwd_key(cwd), session_id.to_string());
    let path = session_dir.join(SESSION_INDEX_FILE);
    let content =
        serde_json::to_string_pretty(&index).map_err(|err| SessionError::Serialize(err.to_string()))?;
    write_atomic(&path, content.as_bytes()).map_err(|source| SessionError::Io {
        path: path.clone(),
        source,
    })
}

/// Drop every `cwd -> session_id` entry that points at `session_id` from the session index.
///
/// Used when a session is deleted so `--continue` never resolves to a removed transcript.
/// Other cwd entries are preserved; a missing or corrupt index is treated as a no-op.
pub fn remove_session_from_index(session_dir: &Path, session_id: &str) -> Result<(), SessionError> {
    validate_session_id(session_id)?;
    let _guard = session_index_lock().lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    let mut index = read_index(session_dir);
    let before = index.len();
    index.retain(|_, value| value != session_id);
    if index.len() == before {
        return Ok(());
    }
    let path = session_dir.join(SESSION_INDEX_FILE);
    let content = serde_json::to_string_pretty(&index)
        .map_err(|err| SessionError::Serialize(err.to_string()))?;
    write_atomic(&path, content.as_bytes()).map_err(|source| SessionError::Io {
        path: path.clone(),
        source,
    })
}

/// The most recent session id recorded for `cwd`, if any (`--continue`).
pub fn latest_session_for_cwd(session_dir: &Path, cwd: &Path) -> Option<String> {
    read_index(session_dir).get(&cwd_key(cwd)).cloned()
}

/// Resolve the `--continue` / `--resume` CLI flags into the session to restore.
///
/// Returns `Ok(None)` for a fresh session, or `Ok(Some((session_id, messages)))` when a
/// persisted session should be restored. Both flags together, an unknown session id, or
/// `--continue` without any recorded session for `cwd` are errors.
pub fn select_session(
    continue_flag: bool,
    resume: Option<&str>,
    session_dir: &Path,
    cwd: &Path,
) -> Result<Option<(String, Vec<MessageParam>)>, SessionError> {
    if continue_flag && resume.is_some() {
        return Err(SessionError::ConflictingFlags);
    }
    if let Some(raw) = resume {
        let session_id = raw.trim();
        let messages = load_session(session_dir, session_id)?;
        return Ok(Some((session_id.to_string(), messages)));
    }
    if continue_flag {
        let Some(session_id) = latest_session_for_cwd(session_dir, cwd) else {
            return Err(SessionError::NoSessionForCwd { cwd: cwd.to_path_buf() });
        };
        let messages = load_session(session_dir, &session_id)?;
        return Ok(Some((session_id, messages)));
    }
    Ok(None)
}

/// Heuristic used by late/background writers to avoid resurrecting per-session files after a
/// session was deleted: returns `true` when this session has no meta or transcript file while
/// the session directory is clearly an initialized store (has `projects.json`/`index.json` or
/// other session files). Fresh/standalone test directories with no store markers return
/// `false` so callers (and unit tests) can create the first session file normally.
pub fn session_looks_deleted(session_dir: &Path, session_id: &str) -> bool {
    if validate_session_id(session_id).is_err() {
        return false;
    }
    if crate::session_meta::meta_path(session_dir, session_id).exists() {
        return false;
    }
    if session_dir
        .join(format!("{session_id}.{SESSION_TRANSCRIPT_EXT}"))
        .exists()
    {
        return false;
    }
    let Ok(entries) = std::fs::read_dir(session_dir) else {
        return false;
    };
    let mut has_other_session_file = false;
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name == SESSION_INDEX_FILE || name == "projects.json" {
            return true;
        }
        if is_precompact_archive_file_name(&name) {
            continue;
        }
        if name.ends_with(".meta.json")
            || name.ends_with(&format!(".{SESSION_TRANSCRIPT_EXT}"))
        {
            has_other_session_file = true;
        }
    }
    has_other_session_file
}

/// Append an autocompact summary to `<session_dir>/<session_id>.memory.md` (created on
/// first use) under a UTC timestamped heading.
///
/// The header-check + open + write sequence is serialized with the shared session metadata IO
/// lock so concurrent first appends write exactly one header; `create_new` makes the initial
/// creation atomic and an existing zero-length file is re-seeded with the header. The same
/// lock also serializes with session deletion (which removes session files under that lock),
/// and a deleted session is skipped instead of recreating an orphan `.memory.md`.
pub fn append_session_memory(
    session_dir: &Path,
    session_id: &str,
    summary: &str,
) -> Result<(), SessionError> {
    let path = memory_path(session_dir, session_id)?;
    let _meta_guard = crate::web::lock_meta_io();
    if session_looks_deleted(session_dir, session_id) {
        tracing::debug!(
            session_id,
            dir = %session_dir.display(),
            "skipping session memory append for deleted session"
        );
        return Ok(());
    }
    std::fs::create_dir_all(session_dir).map_err(|source| SessionError::Io {
        path: session_dir.to_path_buf(),
        source,
    })?;
    let (mut file, write_header) = match OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
    {
        Ok(file) => (file, true),
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
            let existing_len = std::fs::metadata(&path).map(|meta| meta.len()).unwrap_or(0);
            let file = OpenOptions::new()
                .append(true)
                .open(&path)
                .map_err(|source| SessionError::Io { path: path.clone(), source })?;
            (file, existing_len == 0)
        }
        Err(source) => {
            return Err(SessionError::Io {
                path: path.clone(),
                source,
            });
        }
    };

    let mut text = String::new();
    if write_header {
        text.push_str(&format!("# Session memory ({session_id})\n\n"));
    }
    text.push_str(&format!(
        "## Session summary — {}\n\n{}\n\n",
        utc_timestamp(SystemTime::now()),
        summary.trim()
    ));
    file.write_all(text.as_bytes()).map_err(|source| SessionError::Io {
        path: path.clone(),
        source,
    })
}

/// Format `now` as `YYYY-MM-DD HH:MM:SS UTC` without a date/time crate.
pub fn utc_timestamp(now: SystemTime) -> String {
    let secs = now.duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let rem = secs % 86_400;
    format!(
        "{} {:02}:{:02}:{:02} UTC",
        crate::prompts::format_date_utc(UNIX_EPOCH + Duration::from_secs(secs)),
        rem / 3_600,
        (rem % 3_600) / 60,
        rem % 60
    )
}

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Write `content` to `path` via a unique sibling temp file + rename.
///
/// The temp file name includes the process id and a monotonic counter, so concurrent writers
/// never overwrite each other's temp file. The rename retries briefly on transient failures
/// (Windows can reject `MoveFileEx(MOVEFILE_REPLACE_EXISTING)` while another handle is open).
/// If every rename fails the temp file is removed and the error returned: the destination is
/// never deleted and there is no non-atomic direct-write fallback.
pub(crate) fn write_atomic(path: &Path, content: &[u8]) -> std::io::Result<()> {
    let file_name = path
        .file_name()
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "path has no file name"))?
        .to_string_lossy()
        .into_owned();
    let counter = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp = path.with_file_name(format!("{file_name}.tmp-{}-{counter}", std::process::id()));
    if let Err(err) = std::fs::write(&tmp, content) {
        let _ = std::fs::remove_file(&tmp);
        return Err(err);
    }
    const ATTEMPTS: u32 = 5;
    let mut last_err = None;
    for attempt in 0..ATTEMPTS {
        match std::fs::rename(&tmp, path) {
            Ok(()) => return Ok(()),
            Err(err) => {
                last_err = Some(err);
                if attempt + 1 < ATTEMPTS {
                    std::thread::sleep(Duration::from_millis(5 * u64::from(attempt + 1)));
                }
            }
        }
    }
    let _ = std::fs::remove_file(&tmp);
    Err(last_err.unwrap_or_else(|| std::io::Error::other("atomic rename failed")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::util::test_support::TempDir;
    use anthropic::types::messages::{ContentBlockParam, MessageContentParam};
    use serde_json::json;

    fn sample_messages() -> Vec<MessageParam> {
        let tool_use: ContentBlockParam = serde_json::from_value(json!({
            "type": "tool_use",
            "id": "toolu_1",
            "name": "echo",
            "input": {"text": "hi"}
        }))
        .unwrap();
        let tool_result: ContentBlockParam = serde_json::from_value(json!({
            "type": "tool_result",
            "tool_use_id": "toolu_1",
            "content": "echo:hi",
            "is_error": false
        }))
        .unwrap();
        vec![
            MessageParam::user("hello"),
            MessageParam::assistant(MessageContentParam::Blocks(vec![tool_use])),
            MessageParam::user(MessageContentParam::Blocks(vec![tool_result])),
            MessageParam::assistant("done"),
        ]
    }

    #[test]
    fn save_and_load_roundtrip_preserves_text_and_tool_blocks() {
        let dir = TempDir::new("session-roundtrip");
        let messages = sample_messages();

        save_session(dir.path(), "sess-1", &messages).unwrap();

        // One JSON object per line, `<id>.jsonl` on disk.
        let transcript = transcript_path(dir.path(), "sess-1").unwrap();
        assert_eq!(transcript, dir.path().join("sess-1.jsonl"));
        let text = std::fs::read_to_string(&transcript).unwrap();
        assert_eq!(text.lines().count(), 4);
        for line in text.lines() {
            let value: Value = serde_json::from_str(line).unwrap();
            assert!(value.is_object(), "{line}");
        }

        let loaded = load_session(dir.path(), "sess-1").unwrap();
        assert_eq!(loaded, messages);
        assert_eq!(loaded[0].content().unwrap().as_ref(), &MessageContentParam::Text("hello".into()));
        assert_eq!(loaded[1].kind(), "assistant");
        assert_eq!(loaded[2].kind(), "user");
        assert_eq!(loaded[3].kind(), "assistant");

        // Saving again overwrites the transcript completely.
        save_session(dir.path(), "sess-1", &messages[..2]).unwrap();
        let reloaded = load_session(dir.path(), "sess-1").unwrap();
        assert_eq!(reloaded, messages[..2]);
    }

    #[test]
    fn load_session_reports_missing_and_malformed_files() {
        let dir = TempDir::new("session-missing");
        let err = load_session(dir.path(), "nope").unwrap_err();
        assert!(matches!(err, SessionError::NotFound { .. }), "{err}");
        assert!(err.to_string().contains("session `nope` not found"), "{err}");
        assert!(err.to_string().contains("nope.jsonl"), "{err}");

        std::fs::write(dir.path().join("bad.jsonl"), "{\"role\":\"user\",\"content\":\"ok\"}\nnot json\n").unwrap();
        let err = load_session(dir.path(), "bad").unwrap_err();
        match err {
            SessionError::Parse { line, .. } => assert_eq!(line, 2),
            other => panic!("expected Parse, got {other:?}"),
        }

        // Valid JSON that is not a valid message also reports its line.
        std::fs::write(dir.path().join("bad2.jsonl"), "{\"role\":\"nonsense\"}\n").unwrap();
        let err = load_session(dir.path(), "bad2").unwrap_err();
        match err {
            SessionError::Parse { line, .. } => assert_eq!(line, 1),
            other => panic!("expected Parse, got {other:?}"),
        }
    }

    #[test]
    fn invalid_session_ids_are_rejected() {
        let dir = TempDir::new("session-ids");
        for bad in ["", ".", "..", "../escape", "a/b", "a\\b", "has space"] {
            assert!(validate_session_id(bad).is_err(), "{bad:?} should be invalid");
            assert!(matches!(
                save_session(dir.path(), bad, &[]),
                Err(SessionError::InvalidId(_))
            ));
            assert!(matches!(
                load_session(dir.path(), bad),
                Err(SessionError::InvalidId(_))
            ));
        }
        assert!(validate_session_id(&new_session_id()).is_ok());
        assert_ne!(new_session_id(), new_session_id());
    }

    #[test]
    fn index_maps_each_cwd_to_its_latest_session() {
        let dir = TempDir::new("session-index");
        let a = dir.path().join("project-a");
        let b = dir.path().join("project-b");
        std::fs::create_dir_all(&a).unwrap();
        std::fs::create_dir_all(&b).unwrap();

        assert_eq!(latest_session_for_cwd(dir.path(), &a), None);

        update_session_index(dir.path(), &a, "sess-a1").unwrap();
        update_session_index(dir.path(), &b, "sess-b1").unwrap();
        assert_eq!(latest_session_for_cwd(dir.path(), &a).as_deref(), Some("sess-a1"));
        assert_eq!(latest_session_for_cwd(dir.path(), &b).as_deref(), Some("sess-b1"));

        // A newer session for `a` replaces only `a`'s entry.
        update_session_index(dir.path(), &a, "sess-a2").unwrap();
        assert_eq!(latest_session_for_cwd(dir.path(), &a).as_deref(), Some("sess-a2"));
        assert_eq!(latest_session_for_cwd(dir.path(), &b).as_deref(), Some("sess-b1"));

        // The index key is the absolute cwd path.
        let index: Value =
            serde_json::from_str(&std::fs::read_to_string(dir.path().join(SESSION_INDEX_FILE)).unwrap())
                .unwrap();
        assert_eq!(index[normalize_cwd(&a).to_string_lossy().as_ref()], "sess-a2");
        assert_eq!(index.as_object().unwrap().len(), 2);

        // Corrupt index files are ignored (lookups yield None) and recover on next update.
        std::fs::write(dir.path().join(SESSION_INDEX_FILE), "{ not json").unwrap();
        assert_eq!(latest_session_for_cwd(dir.path(), &a), None);
        update_session_index(dir.path(), &a, "sess-a3").unwrap();
        assert_eq!(latest_session_for_cwd(dir.path(), &a).as_deref(), Some("sess-a3"));
    }

    #[test]
    fn concurrent_index_updates_are_serialized_and_lose_no_entries() {
        let dir = TempDir::new("session-index-concurrent");
        let sessions = dir.path().join("sessions");
        let projects: Vec<PathBuf> = (0..16)
            .map(|i| {
                let path = dir.path().join(format!("project-{i}"));
                std::fs::create_dir_all(&path).unwrap();
                path
            })
            .collect();
        std::thread::scope(|scope| {
            for (i, project) in projects.iter().enumerate() {
                let sessions = sessions.clone();
                scope.spawn(move || {
                    for round in 0..8 {
                        let id = format!("sess-{i}-{round}");
                        update_session_index(&sessions, project, &id).unwrap();
                    }
                });
            }
        });
        let index: BTreeMap<String, String> = serde_json::from_str(
            &std::fs::read_to_string(sessions.join(SESSION_INDEX_FILE)).unwrap(),
        )
        .unwrap();
        assert_eq!(index.len(), projects.len(), "every cwd entry must survive: {index:?}");
        for (i, project) in projects.iter().enumerate() {
            assert_eq!(
                latest_session_for_cwd(&sessions, project).as_deref(),
                Some(format!("sess-{i}-7").as_str())
            );
        }
        // Unique temp files are renamed away: no `.tmp-` debris remains.
        let leftovers: Vec<String> = std::fs::read_dir(&sessions)
            .unwrap()
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.contains(".tmp-"))
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
    }

    #[test]
    fn concurrent_transcript_writes_are_atomic_and_leave_no_temp_debris() {
        let dir = TempDir::new("session-transcript-concurrent");
        let mut first = sample_messages();
        let mut second = sample_messages();
        second.push(MessageParam::user("second variant"));
        first.push(MessageParam::user("first variant"));
        std::thread::scope(|scope| {
            for i in 0..8 {
                let dir = dir.path().to_path_buf();
                let messages = if i % 2 == 0 { first.clone() } else { second.clone() };
                scope.spawn(move || {
                    for _ in 0..5 {
                        save_session(&dir, "sess-race", &messages).unwrap();
                    }
                });
            }
        });
        // The final file must be a complete, parseable transcript (no torn JSON).
        let loaded = load_session(dir.path(), "sess-race").unwrap();
        assert!(loaded.len() == first.len() || loaded.len() == second.len(), "{loaded:?}");
        let leftovers: Vec<String> = std::fs::read_dir(dir.path())
            .unwrap()
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.contains(".tmp-"))
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
    }

    #[test]
    fn select_session_handles_resume_continue_conflict_and_missing() {
        let dir = TempDir::new("session-select");
        let cwd = dir.path().join("work");
        std::fs::create_dir_all(&cwd).unwrap();
        let sessions = dir.path().join("sessions");

        // No flags -> fresh session.
        assert!(select_session(false, None, &sessions, &cwd).unwrap().is_none());

        // --continue without a recorded session is an error.
        let err = select_session(true, None, &sessions, &cwd).unwrap_err();
        assert!(matches!(err, SessionError::NoSessionForCwd { .. }), "{err}");
        assert!(err.to_string().contains("--continue"), "{err}");

        // Persist a session + index entry.
        let messages = sample_messages();
        save_session(&sessions, "sess-1", &messages).unwrap();
        update_session_index(&sessions, &cwd, "sess-1").unwrap();

        // --continue restores the latest session for the cwd.
        let (id, restored) = select_session(true, None, &sessions, &cwd).unwrap().unwrap();
        assert_eq!(id, "sess-1");
        assert_eq!(restored, messages);

        // --resume restores a specific session by id (even from another cwd).
        save_session(&sessions, "sess-2", &messages[..1]).unwrap();
        let (id, restored) = select_session(false, Some("sess-2"), &sessions, &cwd).unwrap().unwrap();
        assert_eq!(id, "sess-2");
        assert_eq!(restored, messages[..1]);
        // --continue still points at the indexed session.
        let (id, _) = select_session(true, None, &sessions, &cwd).unwrap().unwrap();
        assert_eq!(id, "sess-1");

        // Both flags together -> conflict (even if the resume id is invalid).
        let err = select_session(true, Some("sess-2"), &sessions, &cwd).unwrap_err();
        assert!(matches!(err, SessionError::ConflictingFlags), "{err}");
        assert!(err.to_string().contains("--continue"), "{err}");
        assert!(err.to_string().contains("--resume"), "{err}");

        // Unknown resume id -> NotFound.
        let err = select_session(false, Some("missing"), &sessions, &cwd).unwrap_err();
        assert!(matches!(err, SessionError::NotFound { .. }), "{err}");

        // Path traversal in --resume is rejected.
        let err = select_session(false, Some("../sess-1"), &sessions, &cwd).unwrap_err();
        assert!(matches!(err, SessionError::InvalidId(_)), "{err}");
    }

    #[test]
    fn remove_session_from_index_drops_only_entries_for_the_deleted_session() {
        let dir = TempDir::new("session-index-remove");
        let a = dir.path().join("project-a");
        let b = dir.path().join("project-b");
        std::fs::create_dir_all(&a).unwrap();
        std::fs::create_dir_all(&b).unwrap();

        update_session_index(dir.path(), &a, "sess-1").unwrap();
        update_session_index(dir.path(), &b, "sess-2").unwrap();
        // A second cwd that also points at the deleted session must be cleared too.
        let c = dir.path().join("project-c");
        std::fs::create_dir_all(&c).unwrap();
        update_session_index(dir.path(), &c, "sess-1").unwrap();

        remove_session_from_index(dir.path(), "sess-1").unwrap();
        assert_eq!(latest_session_for_cwd(dir.path(), &a), None);
        assert_eq!(latest_session_for_cwd(dir.path(), &c), None);
        assert_eq!(latest_session_for_cwd(dir.path(), &b).as_deref(), Some("sess-2"));
        let index: Value =
            serde_json::from_str(&std::fs::read_to_string(dir.path().join(SESSION_INDEX_FILE)).unwrap())
                .unwrap();
        assert_eq!(index.as_object().unwrap().len(), 1, "{index}");

        // No-op when nothing references the id; missing index is fine too.
        remove_session_from_index(dir.path(), "not-indexed").unwrap();
        let empty = TempDir::new("session-index-remove-missing");
        remove_session_from_index(empty.path(), "sess-x").unwrap();
        assert!(!empty.path().join(SESSION_INDEX_FILE).exists());
    }

    #[test]
    fn session_memory_file_is_created_with_header_and_appended_with_timestamps() {
        let dir = TempDir::new("session-memory");
        let path = memory_path(dir.path(), "sess-m").unwrap();
        assert_eq!(path, dir.path().join("sess-m.memory.md"));
        assert!(!path.exists());

        append_session_memory(dir.path(), "sess-m", "FIRST SUMMARY").unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.starts_with("# Session memory (sess-m)\n"), "{text}");
        assert!(text.contains("## Session summary — "), "{text}");
        assert!(text.contains("UTC"), "{text}");
        assert!(text.contains("FIRST SUMMARY"), "{text}");

        append_session_memory(dir.path(), "sess-m", "SECOND SUMMARY").unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(text.matches("# Session memory").count(), 1, "header written once");
        assert_eq!(text.matches("## Session summary — ").count(), 2, "{text}");
        let first = text.find("FIRST SUMMARY").unwrap();
        let second = text.find("SECOND SUMMARY").unwrap();
        assert!(first < second, "summaries are appended in order");
    }

    #[test]
    fn concurrent_first_session_memory_appends_write_one_header() {
        let dir = TempDir::new("session-memory-concurrent");
        let sessions = dir.path().join("sessions");
        std::thread::scope(|scope| {
            for i in 0..8 {
                let sessions = sessions.clone();
                scope.spawn(move || {
                    append_session_memory(&sessions, "sess-race", &format!("SUMMARY-{i}")).unwrap();
                });
            }
        });
        let text = std::fs::read_to_string(sessions.join("sess-race.memory.md")).unwrap();
        assert_eq!(text.matches("# Session memory").count(), 1, "one header only: {text}");
        assert_eq!(text.matches("## Session summary — ").count(), 8, "{text}");
        for i in 0..8 {
            assert!(text.contains(&format!("SUMMARY-{i}")), "missing summary {i}: {text}");
        }
    }

    #[test]
    fn session_memory_is_not_recreated_for_a_deleted_session() {
        let dir = TempDir::new("session-memory-deleted");
        let sessions = dir.path().join("sessions");
        std::fs::create_dir_all(&sessions).unwrap();
        // Store marker (any Web/CLI session directory has projects.json or index.json), while
        // this session's meta/transcript were removed by deletion.
        std::fs::write(sessions.join("projects.json"), "{\"version\":1,\"projects\":[]}").unwrap();
        append_session_memory(&sessions, "sess-deleted", "late summary").unwrap();
        assert!(!sessions.join("sess-deleted.memory.md").exists(), "orphan memory file must not be recreated");

        // Empty file left by a crash is re-seeded with the header on the next append.
        let empty_path = memory_path(&sessions, "sess-empty").unwrap();
        std::fs::write(&empty_path, "").unwrap();
        std::fs::write(sessions.join("sess-empty.meta.json"), "{}").unwrap();
        append_session_memory(&sessions, "sess-empty", "reseeded").unwrap();
        let text = std::fs::read_to_string(&empty_path).unwrap();
        assert!(text.starts_with("# Session memory (sess-empty)\n"), "{text}");
        assert!(text.contains("reseeded"), "{text}");
    }

    #[test]
    fn utc_timestamp_formats_known_instants() {
        assert_eq!(
            utc_timestamp(UNIX_EPOCH + Duration::from_secs(1_735_689_600 + 3_661)),
            "2025-01-01 01:01:01 UTC"
        );
        assert_eq!(utc_timestamp(UNIX_EPOCH), "1970-01-01 00:00:00 UTC");
    }

    #[test]
    fn precompact_archives_are_distinct_excluded_from_ids_and_cleaned_per_session() {
        let dir = std::env::temp_dir().join(format!("oxsy-precompact-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let sessions = dir.join("sessions");
        std::fs::create_dir_all(&sessions).unwrap();

        let sid = "sess-arch-1";
        let other_sid = "sess-arch-2";
        let original = vec![
            MessageParam::user("exact payload: A=123456"),
            MessageParam::assistant("working on it"),
        ];
        save_session(&sessions, sid, &original).unwrap();
        save_session(&sessions, other_sid, &original).unwrap();

        let p1 = precompact_archive_path(&sessions, sid).unwrap();
        assert!(p1.to_string_lossy().contains(".precompact-"), "{}", p1.display());
        save_transcript_to_path(&p1, &original).unwrap();
        let p2 = precompact_archive_path(&sessions, sid).unwrap();
        assert_ne!(p1, p2, "archive paths must be unique");
        save_transcript_to_path(&p2, &original).unwrap();

        // Archive file names are flagged so session-id directory scans skip them.
        assert!(is_precompact_archive_file_name(
            p1.file_name().unwrap().to_str().unwrap()
        ));
        assert!(!is_precompact_archive_file_name("sess-arch-1.jsonl"));
        assert!(!is_precompact_archive_file_name("sess-arch-1.meta.json"));

        // Other session's archives and live transcripts survive targeted cleanup.
        let other_archive = precompact_archive_path(&sessions, other_sid).unwrap();
        save_transcript_to_path(&other_archive, &original).unwrap();

        let removed = remove_precompact_archives(&sessions, sid);
        assert_eq!(removed, 2, "both archives for sid removed");
        assert!(!p1.exists() && !p2.exists());
        assert!(transcript_path(&sessions, sid).unwrap().exists());
        assert!(transcript_path(&sessions, other_sid).unwrap().exists());
        assert!(other_archive.exists(), "other session's archive untouched");

        // Live transcript itself was never the archive and stays intact.
        let loaded = load_session(&sessions, sid).unwrap();
        assert_eq!(loaded.len(), original.len());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn session_tool_results_are_per_session_removed_and_ttl_pruned() {
        let dir = std::env::temp_dir().join(format!("oxsy-toolres-test-{}", uuid::Uuid::new_v4()));
        let sessions = dir.join("sessions");
        std::fs::create_dir_all(&sessions).unwrap();

        let a = session_tool_results_dir(&sessions, "sess-a").unwrap();
        let b = session_tool_results_dir(&sessions, "sess-b").unwrap();
        assert_eq!(a, sessions.join("tool-results").join("sess-a"));
        assert!(session_tool_results_dir(&sessions, "../escape").is_none());
        assert!(session_tool_results_dir(&sessions, "").is_none());
        std::fs::create_dir_all(&a).unwrap();
        std::fs::create_dir_all(&b).unwrap();
        std::fs::write(a.join("1.txt"), "sensitive result").unwrap();
        std::fs::write(a.join("2.txt"), "another").unwrap();
        std::fs::write(b.join("keep.txt"), "other session").unwrap();

        // Deleting session A removes only its directory/files; B and invalid ids are untouched.
        assert_eq!(remove_session_tool_results(&sessions, "sess-a"), 2);
        assert!(!a.exists());
        assert!(b.join("keep.txt").exists());
        assert_eq!(remove_session_tool_results(&sessions, "sess-a"), 0, "idempotent");
        assert_eq!(remove_session_tool_results(&sessions, "../bad"), 0);

        // TTL sweep: a huge max_age keeps fresh dirs, a zero max_age prunes them.
        assert_eq!(prune_stale_tool_results(&sessions, Duration::from_secs(86_400)), 0);
        assert!(b.join("keep.txt").exists());
        assert_eq!(prune_stale_tool_results(&sessions, Duration::from_secs(0)), 1);
        assert!(!b.exists());
        // Root directory with no subdirs/pruned dirs is a harmless no-op.
        assert_eq!(prune_stale_tool_results(&sessions, Duration::from_secs(0)), 0);
        assert_eq!(prune_stale_tool_results(&dir.join("missing"), Duration::from_secs(0)), 0);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
