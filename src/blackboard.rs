//! Session blackboard — a shared findings board for the main agent and every subagent of the
//! same session (synchronous, background and fork workers).
//!
//! Agents read it before starting work to avoid duplicating effort, and `post` hosts,
//! credentials, vulnerabilities, flags, file paths, reusable commands and phase conclusions
//! with stable keys (`host:192.168.111.10`, `cred:mhtlv1`, `finding:<url>`, `flag:flag.txt`).
//! Posting an existing key updates that entry in place (omitted fields are preserved).
//!
//! Persistence is one JSON file per session: `<session_dir>/<session_id>.blackboard.json`.
//! Missing or corrupt files yield an empty board (they must never break session loading).
//! Multiple subagents may read-modify-write the file concurrently; every tool call holds the
//! process-wide [`with_blackboard_lock`] guard around load → mutate → save, and writes go
//! through [`crate::session::write_atomic`] so no update is lost or torn.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{SystemTime, UNIX_EPOCH};

/// Maximum number of entries kept on one session blackboard.
pub const MAX_BOARD_ENTRIES: usize = 200;
/// Maximum characters allowed for an entry key (keys are stable and never truncated).
pub const MAX_KEY_CHARS: usize = 120;
/// Maximum characters kept for an entry title.
pub const MAX_TITLE_CHARS: usize = 200;
/// Maximum characters allowed for entry content (larger content must be split or written to a file).
pub const MAX_CONTENT_CHARS: usize = 20_000;
/// Maximum number of tags stored on one entry.
pub const MAX_TAGS: usize = 12;
/// Maximum characters kept for a single tag.
pub const MAX_TAG_CHARS: usize = 40;
/// Maximum characters kept for an author identity.
pub const MAX_AUTHOR_CHARS: usize = 80;

/// Comma-separated list of allowed entry kinds (for error messages and tool schemas).
pub const BLACKBOARD_KIND_LIST: &str = "note, finding, host, credential, vuln, flag, task, other";

/// Serializes read-modify-write updates of session blackboard files across all agents/threads
/// in this process.
static BLACKBOARD_LOCK: Mutex<()> = Mutex::new(());

/// Run `f` while holding the process-wide blackboard lock. Poisoning is tolerated (a panic in
/// one tool call must not wedge every other agent's blackboard access).
pub fn with_blackboard_lock<T>(f: impl FnOnce() -> T) -> T {
    let _guard = BLACKBOARD_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    f()
}

/// Run `f` while holding a per-session blackboard lock. Mutations of different sessions do not
/// block each other (unlike the process-wide [`BLACKBOARD_LOCK`]); locks are kept in a weak
/// map so idle sessions are reclaimed automatically. The tool runs these closures on Tokio's
/// blocking pool so file I/O never blocks an async worker thread.
pub fn with_session_blackboard_lock<T>(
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

/// Canonical kind of a blackboard entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum BlackboardKind {
    /// Free-form note / context.
    #[default]
    Note,
    /// Phase conclusion, result or analysis finding.
    Finding,
    /// Host, service or asset.
    Host,
    /// Credential, pass, hash, token or ticket.
    Credential,
    /// Vulnerability or exploitable issue.
    Vuln,
    /// Captured flag.
    Flag,
    /// Task/checklist item or plan note.
    Task,
    /// Anything else.
    Other,
}

impl BlackboardKind {
    /// Lowercase wire label.
    pub fn as_str(self) -> &'static str {
        match self {
            BlackboardKind::Note => "note",
            BlackboardKind::Finding => "finding",
            BlackboardKind::Host => "host",
            BlackboardKind::Credential => "credential",
            BlackboardKind::Vuln => "vuln",
            BlackboardKind::Flag => "flag",
            BlackboardKind::Task => "task",
            BlackboardKind::Other => "other",
        }
    }

    /// Parse a model-supplied kind (tolerant of common aliases). Unknown values return `None`
    /// so callers can surface a clear error listing the allowed kinds.
    pub fn parse(raw: &str) -> Option<Self> {
        match normalize_alias(raw).as_str() {
            "note" | "memo" | "info" | "observation" | "remark" | "comment" => Some(Self::Note),
            "finding" | "result" | "conclusion" | "summary" | "discovery" => Some(Self::Finding),
            "host" | "hostname" | "asset" | "server" | "machine" | "computer" | "target" => {
                Some(Self::Host)
            }
            "credential" | "creds" | "cred" | "pass" | "pwd" | "passwd" | "hash"
            | "ntlm" | "ntlm_hash" | "token" | "ticket" | "ccache" | "key" | "secret" => {
                Some(Self::Credential)
            }
            "vuln" | "vulnerability" | "issue" | "bug" | "cve" | "weakness" | "exploit" => {
                Some(Self::Vuln)
            }
            "flag" | "flags" => Some(Self::Flag),
            "task" | "todo" | "plan" | "step" | "checklist" | "job" => Some(Self::Task),
            "other" | "misc" | "general" => Some(Self::Other),
            _ => None,
        }
    }
}

/// One shared entry on the session blackboard.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlackboardEntry {
    /// Stable key (`host:192.168.111.10`, `cred:mhtlv1`, ...); posting the same key updates it.
    pub key: String,
    /// Short human-readable title (defaults to the key when created).
    #[serde(default)]
    pub title: String,
    /// Full content: findings, evidence, paths, commands, reproduction steps, links.
    pub content: String,
    /// Entry kind.
    #[serde(default)]
    pub kind: BlackboardKind,
    /// Optional tags.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    /// Author who created the entry (preserved across updates).
    #[serde(default)]
    pub author: String,
    /// Author who last edited the entry (`None` until the first update).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_by: Option<String>,
    /// Creation time (unix milliseconds).
    #[serde(default)]
    pub created_at_ms: u64,
    /// Last update time (unix milliseconds).
    #[serde(default)]
    pub updated_at_ms: u64,
}

/// Full blackboard persisted for one session. An empty board (`entries = []`, `version = 0`)
/// is valid; every successful mutation increments `version` and refreshes `updated_at_ms`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct Blackboard {
    /// Monotonic mutation counter (useful for polling with `since_version`).
    #[serde(default)]
    pub version: u64,
    /// Last mutation time (unix milliseconds).
    #[serde(default)]
    pub updated_at_ms: u64,
    /// Entries in creation order (tools display them sorted by `updated_at_ms`).
    #[serde(default)]
    pub entries: Vec<BlackboardEntry>,
}

/// Parsed `post` input. `None` means "not provided" (preserve the existing value on update).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BlackboardPost {
    pub key: Option<String>,
    pub title: Option<String>,
    pub content: Option<String>,
    pub kind: Option<BlackboardKind>,
    pub tags: Option<Vec<String>>,
}

/// Current unix time in milliseconds.
pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0)
}

/// Whether `session_id` is safe to use in a blackboard file name (same rule as `plan.rs`).
fn valid_session_id(session_id: &str) -> bool {
    !session_id.is_empty()
        && session_id.len() <= 128
        && session_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

/// Path of the persisted blackboard file for `session_id` (`None` for an invalid session id).
pub fn blackboard_path(session_dir: &Path, session_id: &str) -> Option<PathBuf> {
    if !valid_session_id(session_id) {
        return None;
    }
    Some(session_dir.join(format!("{session_id}.blackboard.json")))
}

/// Load the persisted blackboard for a session. Missing, unreadable or corrupt files yield an
/// empty default board (a corrupt blackboard must never break session loading).
pub fn load_blackboard(session_dir: &Path, session_id: &str) -> Blackboard {
    let Some(path) = blackboard_path(session_dir, session_id) else {
        return Blackboard::default();
    };
    let bytes = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Blackboard::default(),
        Err(err) => {
            tracing::warn!(session_id, %err, "failed to read session blackboard");
            return Blackboard::default();
        }
    };
    match serde_json::from_slice::<Blackboard>(&bytes) {
        Ok(mut board) => {
            for entry in &mut board.entries {
                if entry.title.trim().is_empty() {
                    entry.title = entry.key.clone();
                }
                if entry.author.trim().is_empty() {
                    entry.author = "unknown".to_string();
                }
            }
            board
        }
        Err(err) => {
            tracing::warn!(session_id, %err, "ignoring corrupt session blackboard file");
            // Keep the polling generation monotonic: recover any parseable `version` field
            // from the damaged payload and bump it by one so `since_version` callers observe
            // that the board was reset instead of treating the reset board as "no change".
            match recover_version(&bytes) {
                Some(version) => Blackboard {
                    version: version.saturating_add(1),
                    updated_at_ms: now_ms(),
                    entries: Vec::new(),
                },
                None => Blackboard::default(),
            }
        }
    }
}

/// Best-effort recovery of the persisted `version` from corrupt blackboard bytes. Tries a
/// tolerant JSON value parse first and falls back to scanning for `"version": <digits>` so a
/// truncated file still preserves a monotonic mutation counter.
fn recover_version(bytes: &[u8]) -> Option<u64> {
    if let Ok(Value::Object(object)) = serde_json::from_slice::<Value>(bytes)
        && let Some(version) = object.get("version").and_then(Value::as_u64)
    {
        return Some(version);
    }
    let text = String::from_utf8_lossy(bytes);
    let mut search = text.as_ref();
    while let Some(pos) = search.find("\"version\"") {
        let after = search[pos + "\"version\"".len()..].trim_start();
        if let Some(rest) = after.strip_prefix(':') {
            let digits: String = rest
                .trim_start()
                .chars()
                .take_while(char::is_ascii_digit)
                .collect();
            if let Ok(version) = digits.parse::<u64>() {
                return Some(version);
            }
        }
        search = &search[pos + 1..];
    }
    None
}

/// Persist `board` atomically to `<session_dir>/<session_id>.blackboard.json`.
pub fn save_blackboard(
    session_dir: &Path,
    session_id: &str,
    board: &Blackboard,
) -> std::io::Result<()> {
    let path = blackboard_path(session_dir, session_id).ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("invalid session id `{session_id}`"),
        )
    })?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let bytes = serde_json::to_vec_pretty(board).map_err(std::io::Error::other)?;
    crate::session::write_atomic(&path, &bytes)
}

/// Remove the persisted blackboard for a session (no-op when it does not exist; invalid ids
/// never delete anything).
pub fn delete_blackboard(session_dir: &Path, session_id: &str) -> std::io::Result<()> {
    let Some(path) = blackboard_path(session_dir, session_id) else {
        return Ok(());
    };
    match fs::remove_file(&path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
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

/// Hard-clip `text` to at most `max_chars` characters without adding a marker (for keys/authors).
fn clip_chars(text: &str, max_chars: usize) -> String {
    text.chars().take(max_chars).collect()
}

/// Validate a stable entry key: trimmed, non-empty, no control characters, at most
/// [`MAX_KEY_CHARS`] characters. Keys are never truncated because they are the upsert identity.
pub fn validate_key(raw: &str) -> Result<String, String> {
    let key = raw.trim();
    if key.is_empty() {
        return Err("`key` must not be empty".to_string());
    }
    if key.chars().any(char::is_control) {
        return Err("`key` must not contain control characters".to_string());
    }
    let len = key.chars().count();
    if len > MAX_KEY_CHARS {
        return Err(format!(
            "`key` has {len} characters; the maximum is {MAX_KEY_CHARS}"
        ));
    }
    Ok(key.to_string())
}

fn normalize_author(author: &str) -> String {
    let trimmed = author.trim();
    if trimmed.is_empty() {
        return "unknown".to_string();
    }
    clip_chars(trimmed, MAX_AUTHOR_CHARS)
}

fn normalize_content(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("`content` must not be empty".to_string());
    }
    let len = trimmed.chars().count();
    if len > MAX_CONTENT_CHARS {
        return Err(format!(
            "`content` has {len} characters; the maximum is {MAX_CONTENT_CHARS}. Split it into multiple entries with different keys, or write the full text to a file and reference its path here."
        ));
    }
    Ok(trimmed.to_string())
}

fn push_tag(out: &mut Vec<String>, seen: &mut HashSet<String>, raw: &str) {
    let trimmed = raw.trim();
    if trimmed.is_empty() || out.len() >= MAX_TAGS {
        return;
    }
    let tag = truncate_chars(trimmed, MAX_TAG_CHARS);
    if seen.insert(tag.to_lowercase()) {
        out.push(tag);
    }
}

fn normalize_tags(tags: Vec<String>) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for tag in tags {
        push_tag(&mut out, &mut seen, &tag);
    }
    out
}

fn parse_tags(value: &Value) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    match value {
        Value::Null => {}
        Value::String(raw) => {
            for part in raw.split(|c: char| matches!(c, ',' | '\n' | '\r' | '，')) {
                push_tag(&mut out, &mut seen, part);
            }
        }
        Value::Array(entries) => {
            for (index, entry) in entries.iter().enumerate() {
                match entry {
                    Value::String(raw) => push_tag(&mut out, &mut seen, raw),
                    other => return Err(format!("`tags[{index}]` must be a string, got {other}")),
                }
            }
        }
        other => {
            return Err(format!(
                "`tags` must be an array of strings or a comma/newline separated string, got {other}"
            ));
        }
    }
    Ok(out)
}

/// Parse and validate the model-supplied `post` input.
///
/// * `key` is optional (trimmed; blank is treated as omitted; non-empty keys must pass
///   [`validate_key`]);
/// * `content` must be a non-empty string of at most [`MAX_CONTENT_CHARS`] characters when
///   provided (explicit blank content is an error);
/// * `title` is trimmed and truncated to [`MAX_TITLE_CHARS`];
/// * `kind` accepts canonical kinds and common aliases, and rejects unknown values with the
///   allowed list;
/// * `tags` accepts an array of strings or a comma/newline separated string, deduplicated
///   case-insensitively, at most [`MAX_TAGS`] entries, each truncated to [`MAX_TAG_CHARS`].
pub fn parse_post_input(input: &Value) -> Result<BlackboardPost, String> {
    let Some(object) = input.as_object() else {
        return Err("input must be a JSON object".to_string());
    };
    let key = match object.get("key") {
        None | Some(Value::Null) => None,
        Some(Value::String(raw)) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(validate_key(trimmed)?)
            }
        }
        Some(other) => return Err(format!("`key` must be a string, got {other}")),
    };
    let title = match object.get("title") {
        None | Some(Value::Null) => None,
        Some(Value::String(raw)) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(truncate_chars(trimmed, MAX_TITLE_CHARS))
            }
        }
        Some(other) => return Err(format!("`title` must be a string, got {other}")),
    };
    let content = match object.get("content") {
        None | Some(Value::Null) => None,
        Some(Value::String(raw)) => Some(normalize_content(raw)?),
        Some(other) => return Err(format!("`content` must be a string, got {other}")),
    };
    let kind = match object.get("kind") {
        None | Some(Value::Null) => None,
        Some(Value::String(raw)) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(BlackboardKind::parse(trimmed).ok_or_else(|| {
                    format!(
                        "invalid `kind` `{trimmed}` (allowed: {BLACKBOARD_KIND_LIST}; common aliases are accepted)"
                    )
                })?)
            }
        }
        Some(other) => return Err(format!("`kind` must be a string, got {other}")),
    };
    let tags = match object.get("tags") {
        None | Some(Value::Null) => None,
        Some(value) => Some(parse_tags(value)?),
    };
    Ok(BlackboardPost {
        key,
        title,
        content,
        kind,
        tags,
    })
}

/// Generate a stable key slug from a title or content line.
fn slugify(text: &str) -> String {
    let mut out = String::new();
    let mut pending_dash = false;
    for ch in text.trim().chars() {
        if ch.is_alphanumeric() {
            if pending_dash && !out.is_empty() {
                out.push('-');
            }
            pending_dash = false;
            for lower in ch.to_lowercase() {
                out.push(lower);
            }
        } else if matches!(ch, '-' | '_' | '.' | ':') {
            if pending_dash && !out.is_empty() {
                out.push('-');
            }
            pending_dash = false;
            out.push(ch);
        } else if !out.is_empty() {
            pending_dash = true;
        }
    }
    let trimmed = out
        .trim_matches(|c| c == '-' || c == '_' || c == ':' || c == '.')
        .to_string();
    if trimmed.is_empty() {
        return "entry".to_string();
    }
    let clipped = clip_chars(&trimmed, MAX_KEY_CHARS);
    clipped
        .trim_end_matches(|c| c == '-' || c == '_' || c == ':' || c == '.')
        .to_string()
}

/// Ensure a generated key is unique on `board` by appending `-2`, `-3`, ... when needed.
fn unique_key(base: &str, board: &Blackboard) -> String {
    let exists = |key: &str| board.entries.iter().any(|entry| entry.key == key);
    if !exists(base) {
        return base.to_string();
    }
    let mut counter: u64 = 2;
    loop {
        let suffix = format!("-{counter}");
        let budget = MAX_KEY_CHARS.saturating_sub(suffix.chars().count());
        let stem: String = base.chars().take(budget).collect();
        let stem = stem.trim_end_matches(|c| c == '-' || c == '_' || c == ':' || c == '.');
        let candidate = format!("{stem}{suffix}");
        if !exists(&candidate) {
            return candidate;
        }
        counter += 1;
    }
}

/// Find an entry by its exact key.
pub fn find_entry<'a>(board: &'a Blackboard, key: &str) -> Option<&'a BlackboardEntry> {
    let key = key.trim();
    board.entries.iter().find(|entry| entry.key == key)
}

/// Create or update an entry on `board`.
///
/// * With an existing key: explicitly provided `title` / `content` / `kind` / `tags` replace the
///   stored values, omitted fields are preserved, `author` and `created_at_ms` are kept, and
///   `updated_by` records the current author. At least one update field is required.
/// * Without a key (or with a new key): `content` is required; `title` defaults to the key,
///   `kind` to [`BlackboardKind::Note`], and the entry is created by `author`. When no key is
///   provided, one is generated from the title (or the first content line) and made unique.
/// * Every successful mutation increments `board.version` and refreshes `board.updated_at_ms`.
pub fn post_entry(
    board: &mut Blackboard,
    input: BlackboardPost,
    author: &str,
    now_ms: u64,
) -> Result<BlackboardEntry, String> {
    let author = normalize_author(author);
    let key = match input.key {
        Some(raw) => validate_key(&raw)?,
        None => {
            let source = input
                .title
                .clone()
                .or_else(|| {
                    input
                        .content
                        .as_deref()
                        .and_then(|content| content.lines().map(str::trim).find(|line| !line.is_empty()))
                        .map(str::to_string)
                })
                .unwrap_or_default();
            if source.trim().is_empty() {
                return Err(
                    "`key` is required when neither `title` nor `content` is provided".to_string(),
                );
            }
            unique_key(&slugify(&source), board)
        }
    };

    if let Some(index) = board.entries.iter().position(|entry| entry.key == key) {
        if input.title.is_none()
            && input.content.is_none()
            && input.kind.is_none()
            && input.tags.is_none()
        {
            return Err(format!(
                "entry `{key}` already exists; provide `content`, `title`, `kind` or `tags` to update it"
            ));
        }
        let entry = &mut board.entries[index];
        if let Some(title) = input.title {
            let title = title.trim();
            if !title.is_empty() {
                entry.title = truncate_chars(title, MAX_TITLE_CHARS);
            }
        }
        if let Some(content) = input.content {
            entry.content = normalize_content(&content)?;
        }
        if let Some(kind) = input.kind {
            entry.kind = kind;
        }
        if let Some(tags) = input.tags {
            entry.tags = normalize_tags(tags);
        }
        entry.updated_by = Some(author);
        entry.updated_at_ms = now_ms;
        let updated = entry.clone();
        board.version = board.version.saturating_add(1);
        board.updated_at_ms = now_ms;
        return Ok(updated);
    }

    let content = input
        .content
        .ok_or_else(|| "`content` is required when creating a new blackboard entry".to_string())?;
    let content = normalize_content(&content)?;
    if board.entries.len() >= MAX_BOARD_ENTRIES {
        return Err(format!(
            "blackboard already has {} entries (max {MAX_BOARD_ENTRIES}); delete unused entries (`delete`) or update an existing key instead of adding a new one",
            board.entries.len()
        ));
    }
    let title = input
        .title
        .map(|title| truncate_chars(title.trim(), MAX_TITLE_CHARS))
        .filter(|title| !title.is_empty())
        .unwrap_or_else(|| key.clone());
    let entry = BlackboardEntry {
        key,
        title,
        content,
        kind: input.kind.unwrap_or_default(),
        tags: normalize_tags(input.tags.unwrap_or_default()),
        author,
        updated_by: None,
        created_at_ms: now_ms,
        updated_at_ms: now_ms,
    };
    board.entries.push(entry.clone());
    board.version = board.version.saturating_add(1);
    board.updated_at_ms = now_ms;
    Ok(entry)
}

/// Delete the entry with `key`, bumping `version` and `updated_at_ms`. Missing keys are errors.
pub fn delete_entry(
    board: &mut Blackboard,
    key: &str,
    now_ms: u64,
) -> Result<BlackboardEntry, String> {
    let key = key.trim();
    if key.is_empty() {
        return Err("`key` is required".to_string());
    }
    let Some(index) = board.entries.iter().position(|entry| entry.key == key) else {
        return Err(format!("blackboard has no entry with key `{key}`"));
    };
    let removed = board.entries.remove(index);
    board.version = board.version.saturating_add(1);
    board.updated_at_ms = now_ms;
    Ok(removed)
}

/// Remove every entry from `board`, bumping `version` and `updated_at_ms`.
pub fn clear_board(board: &mut Blackboard, now_ms: u64) {
    board.entries.clear();
    board.version = board.version.saturating_add(1);
    board.updated_at_ms = now_ms;
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "oxsy-blackboard-{name}-{}-{}",
            std::process::id(),
            now_ms()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn post(key: Option<&str>, title: Option<&str>, content: Option<&str>) -> BlackboardPost {
        BlackboardPost {
            key: key.map(str::to_string),
            title: title.map(str::to_string),
            content: content.map(str::to_string),
            kind: None,
            tags: None,
        }
    }

    #[test]
    fn kind_parse_accepts_canonical_names_and_aliases() {
        for (raw, expected) in [
            ("note", BlackboardKind::Note),
            ("memo", BlackboardKind::Note),
            ("finding", BlackboardKind::Finding),
            ("result", BlackboardKind::Finding),
            ("conclusion", BlackboardKind::Finding),
            ("host", BlackboardKind::Host),
            ("hostname", BlackboardKind::Host),
            ("asset", BlackboardKind::Host),
            ("credential", BlackboardKind::Credential),
            ("creds", BlackboardKind::Credential),
            ("HASH", BlackboardKind::Credential),
            ("token", BlackboardKind::Credential),
            ("ticket", BlackboardKind::Credential),
            ("vulnerability", BlackboardKind::Vuln),
            ("issue", BlackboardKind::Vuln),
            ("flag", BlackboardKind::Flag),
            ("todo", BlackboardKind::Task),
            ("plan", BlackboardKind::Task),
            ("misc", BlackboardKind::Other),
        ] {
            assert_eq!(BlackboardKind::parse(raw), Some(expected), "raw={raw}");
        }
        assert_eq!(BlackboardKind::parse("bogus"), None);
        assert_eq!(BlackboardKind::parse(""), None);
        assert_eq!(BlackboardKind::default(), BlackboardKind::Note);
        assert_eq!(BlackboardKind::default().as_str(), "note");
    }

    #[test]
    fn parse_post_input_validates_fields_and_aliases() {
        let parsed = parse_post_input(&json!({
            "key": "  host:192.168.111.10 ",
            "title": "  MHTLV1  ",
            "content": "  open SMB  ",
            "kind": "hostname",
            "tags": "Domain, smb, domain"
        }))
        .unwrap();
        assert_eq!(parsed.key.as_deref(), Some("host:192.168.111.10"));
        assert_eq!(parsed.title.as_deref(), Some("MHTLV1"));
        assert_eq!(parsed.content.as_deref(), Some("open SMB"));
        assert_eq!(parsed.kind, Some(BlackboardKind::Host));
        assert_eq!(parsed.tags, Some(vec!["Domain".to_string(), "smb".to_string()]));

        // Blank key/title/kind are treated as omitted; null fields are omitted.
        let parsed = parse_post_input(&json!({
            "key": "   ",
            "title": "",
            "kind": "",
            "content": null,
            "tags": null
        }))
        .unwrap();
        assert_eq!(parsed, BlackboardPost::default());

        // Errors are explicit.
        assert!(parse_post_input(&json!("nope")).unwrap_err().contains("JSON object"));
        assert!(parse_post_input(&json!({"key": 5})).unwrap_err().contains("`key` must be a string"));
        assert!(parse_post_input(&json!({"content": "   "})).unwrap_err().contains("must not be empty"));
        assert!(parse_post_input(&json!({"content": 7})).unwrap_err().contains("`content` must be a string"));
        let err = parse_post_input(&json!({"content": "x", "kind": "bogus"})).unwrap_err();
        assert!(err.contains("invalid `kind` `bogus`"), "{err}");
        assert!(err.contains("note, finding, host"), "{err}");
        assert!(parse_post_input(&json!({"content": "x", "tags": [1]})).unwrap_err().contains("`tags[0]`"));
        assert!(parse_post_input(&json!({"content": "x", "tags": 3})).unwrap_err().contains("`tags` must be"));
    }

    #[test]
    fn parse_post_input_enforces_content_and_key_limits_and_truncates() {
        let long_key = "k".repeat(MAX_KEY_CHARS + 1);
        let err = parse_post_input(&json!({"key": long_key, "content": "x"})).unwrap_err();
        assert!(err.contains("maximum is 120"), "{err}");
        assert!(parse_post_input(&json!({"key": "a\nb", "content": "x"}))
            .unwrap_err()
            .contains("control characters"));

        let too_long = "x".repeat(MAX_CONTENT_CHARS + 1);
        let err = parse_post_input(&json!({"content": too_long})).unwrap_err();
        assert!(err.contains("maximum is 20000"), "{err}");
        assert!(err.contains("file"), "{err}");

        let long_title = "标".repeat(MAX_TITLE_CHARS + 10);
        let long_tag = "t".repeat(MAX_TAG_CHARS + 10);
        let many_tags: Vec<String> = (0..MAX_TAGS + 5).map(|i| format!("tag{i}")).collect();
        let mut tags_json: Vec<Value> = many_tags.into_iter().map(Value::String).collect();
        tags_json.push(json!(long_tag));
        let parsed = parse_post_input(&json!({
            "content": "body",
            "title": long_title,
            "tags": tags_json
        }))
        .unwrap();
        assert_eq!(parsed.title.as_deref().unwrap().chars().count(), MAX_TITLE_CHARS);
        let tags = parsed.tags.unwrap();
        assert_eq!(tags.len(), MAX_TAGS);
        assert!(tags.iter().all(|tag| tag.chars().count() <= MAX_TAG_CHARS));
    }

    #[test]
    fn post_entry_creates_generates_unique_keys_and_preserves_fields_on_update() {
        let mut board = Blackboard::default();
        // Generated key from title, defaults for kind/title/tags, author + timestamps.
        let created = post_entry(
            &mut board,
            post(None, Some("MHTLV1 Host"), Some("SMB open, hostname MHTLV1")),
            "main",
            100,
        )
        .unwrap();
        assert_eq!(created.key, "mhtlv1-host");
        assert_eq!(created.title, "MHTLV1 Host");
        assert_eq!(created.kind, BlackboardKind::Note);
        assert_eq!(created.author, "main");
        assert_eq!(created.updated_by, None);
        assert_eq!(created.created_at_ms, 100);
        assert_eq!(created.updated_at_ms, 100);
        assert_eq!(board.version, 1);
        assert_eq!(board.updated_at_ms, 100);

        // Same title again -> unique key with -2 suffix.
        let second = post_entry(
            &mut board,
            post(None, Some("MHTLV1 Host"), Some("another host")),
            "a111",
            110,
        )
        .unwrap();
        assert_eq!(second.key, "mhtlv1-host-2");
        assert_eq!(second.author, "a111");
        assert_eq!(board.version, 2);

        // Keyless post falls back to the first non-empty content line.
        let third = post_entry(
            &mut board,
            post(None, None, Some("\n\n  host:10.0.0.5\nmore details")),
            "a222",
            120,
        )
        .unwrap();
        assert_eq!(third.key, "host:10.0.0.5");

        // Explicit key update: omitted fields preserved, author preserved, updated_by set.
        let updated = post_entry(
            &mut board,
            BlackboardPost {
                key: Some("mhtlv1-host".into()),
                title: None,
                content: Some("SMB open; admin creds found".into()),
                kind: Some(BlackboardKind::Host),
                tags: Some(vec!["smb".into(), "domain".into(), "SMB".into()]),
            },
            "a111",
            200,
        )
        .unwrap();
        assert_eq!(updated.key, "mhtlv1-host");
        assert_eq!(updated.title, "MHTLV1 Host", "omitted title preserved");
        assert_eq!(updated.content, "SMB open; admin creds found");
        assert_eq!(updated.kind, BlackboardKind::Host);
        assert_eq!(updated.tags, vec!["smb".to_string(), "domain".to_string()]);
        assert_eq!(updated.author, "main", "creator preserved");
        assert_eq!(updated.updated_by.as_deref(), Some("a111"));
        assert_eq!(updated.created_at_ms, 100);
        assert_eq!(updated.updated_at_ms, 200);
        assert_eq!(board.version, 4);
        assert_eq!(board.updated_at_ms, 200);

        // Explicit empty tags clear the list; no-op update (no fields) is rejected.
        let cleared = post_entry(
            &mut board,
            BlackboardPost {
                key: Some("mhtlv1-host".into()),
                tags: Some(Vec::new()),
                ..BlackboardPost::default()
            },
            "main",
            210,
        )
        .unwrap();
        assert!(cleared.tags.is_empty());
        let err = post_entry(
            &mut board,
            post(Some("mhtlv1-host"), None, None),
            "main",
            220,
        )
        .unwrap_err();
        assert!(err.contains("already exists"), "{err}");

        // Creating a new key requires content; blank author becomes `unknown`.
        let err = post_entry(&mut board, post(Some("new:key"), Some("t"), None), "main", 230).unwrap_err();
        assert!(err.contains("`content` is required"), "{err}");
        let unknown = post_entry(&mut board, post(Some("new:key"), None, Some("body")), "  ", 230).unwrap();
        assert_eq!(unknown.author, "unknown");
        assert_eq!(unknown.title, "new:key", "title defaults to key");
        assert_eq!(unknown.updated_by, None);
    }

    #[test]
    fn post_entry_enforces_max_entries_and_allows_updates_at_limit() {
        let mut board = Blackboard::default();
        for i in 0..MAX_BOARD_ENTRIES {
            post_entry(
                &mut board,
                post(Some(&format!("k{i}")), None, Some("body")),
                "main",
                i as u64,
            )
            .unwrap();
        }
        assert_eq!(board.entries.len(), MAX_BOARD_ENTRIES);
        let err = post_entry(
            &mut board,
            post(Some("overflow"), None, Some("body")),
            "main",
            999,
        )
        .unwrap_err();
        assert!(err.contains("max 200"), "{err}");
        assert!(err.contains("delete"), "{err}");
        // Updating an existing key still works at the limit.
        let updated = post_entry(
            &mut board,
            post(Some("k0"), None, Some("updated body")),
            "a1",
            1000,
        )
        .unwrap();
        assert_eq!(updated.content, "updated body");
        assert_eq!(board.entries.len(), MAX_BOARD_ENTRIES);
    }

    #[test]
    fn delete_and_clear_bump_version_and_report_missing_keys() {
        let mut board = Blackboard::default();
        post_entry(&mut board, post(Some("a"), None, Some("body")), "main", 10).unwrap();
        post_entry(&mut board, post(Some("b"), None, Some("body")), "main", 20).unwrap();
        assert!(find_entry(&board, "a").is_some());
        assert!(find_entry(&board, "missing").is_none());

        let removed = delete_entry(&mut board, " a ", 30).unwrap();
        assert_eq!(removed.key, "a");
        assert_eq!(board.version, 3);
        assert_eq!(board.updated_at_ms, 30);
        assert!(find_entry(&board, "a").is_none());
        assert!(delete_entry(&mut board, "a", 40).unwrap_err().contains("no entry with key `a`"));
        assert!(delete_entry(&mut board, "  ", 40).unwrap_err().contains("`key` is required"));

        clear_board(&mut board, 50);
        assert!(board.entries.is_empty());
        assert_eq!(board.version, 4);
        assert_eq!(board.updated_at_ms, 50);
    }

    #[test]
    fn save_load_delete_roundtrip_corrupt_and_invalid_ids() {
        let dir = temp_dir("roundtrip");
        assert_eq!(load_blackboard(&dir, "sess-1"), Blackboard::default());

        let mut board = Blackboard::default();
        let entry = post_entry(
            &mut board,
            BlackboardPost {
                key: Some("host:192.168.111.10".into()),
                title: Some("DC".into()),
                content: Some("Domain controller, LDAP + SMB".into()),
                kind: Some(BlackboardKind::Host),
                tags: Some(vec!["dc".into()]),
            },
            "main",
            1234,
        )
        .unwrap();
        save_blackboard(&dir, "sess-1", &board).unwrap();
        let loaded = load_blackboard(&dir, "sess-1");
        assert_eq!(loaded, board);
        assert_eq!(loaded.entries[0], entry);
        // JSON shape is stable and snake_case.
        let raw: Value = serde_json::from_slice(&fs::read(blackboard_path(&dir, "sess-1").unwrap()).unwrap()).unwrap();
        assert_eq!(raw["version"], 1);
        assert_eq!(raw["entries"][0]["kind"], "host");
        assert_eq!(raw["entries"][0]["author"], "main");
        assert!(raw["entries"][0].get("updated_by").is_none(), "empty updated_by omitted");

        // Corrupt file is ignored and yields an empty board.
        fs::write(blackboard_path(&dir, "sess-1").unwrap(), b"{not json").unwrap();
        assert_eq!(load_blackboard(&dir, "sess-1"), Blackboard::default());

        delete_blackboard(&dir, "sess-1").unwrap();
        assert!(!blackboard_path(&dir, "sess-1").unwrap().exists());
        delete_blackboard(&dir, "sess-1").unwrap();

        // Invalid session ids never escape the session directory or touch files.
        assert!(blackboard_path(&dir, "../evil").is_none());
        assert!(blackboard_path(&dir, "a/b").is_none());
        assert!(blackboard_path(&dir, "..").is_none());
        assert!(blackboard_path(&dir, "").is_none());
        assert!(blackboard_path(&dir, &"a".repeat(129)).is_none());
        assert!(blackboard_path(&dir, "3eaa05a6-37eb-46eb-8725-6ce5f58f02f5").is_some());
        assert!(save_blackboard(&dir, "../evil", &Blackboard::default()).is_err());
        delete_blackboard(&dir, "../evil").unwrap();
        assert_eq!(load_blackboard(&dir, "../evil"), Blackboard::default());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupt_blackboard_recovers_monotonic_version_for_since_version_callers() {
        let dir = temp_dir("corrupt-version");
        let sid = "sess-corrupt-version";
        let path = blackboard_path(&dir, sid).unwrap();
        // Truncated/corrupt payload still contains a parseable version field.
        fs::write(&path, br#"{"version": 41, "updated_at_ms": 123, "entries": [{"key":"k","content":]"#).unwrap();
        let loaded = load_blackboard(&dir, sid);
        assert!(loaded.entries.is_empty());
        assert_eq!(loaded.version, 42, "recovered version is bumped so pollers see the reset");
        let mut board = loaded;
        post_entry(&mut board, post(Some("k"), None, Some("body")), "main", 500).unwrap();
        assert_eq!(board.version, 43, "mutations stay monotonic after recovery");
        save_blackboard(&dir, sid, &board).unwrap();
        let reloaded = load_blackboard(&dir, sid);
        assert_eq!(reloaded.version, 43);
        assert_eq!(reloaded.entries.len(), 1);

        // Malformed JSON object with a readable version field via value parse.
        fs::write(&path, br#"{"version": 7, "entries": "not-an-array"}"#).unwrap();
        let loaded = load_blackboard(&dir, sid);
        assert_eq!(loaded.version, 8);
        assert!(loaded.entries.is_empty());

        // Completely unreadable payload degrades to the empty default board.
        fs::write(&path, b"{not json").unwrap();
        assert_eq!(load_blackboard(&dir, sid), Blackboard::default());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn concurrent_posts_through_lock_never_lose_entries() {
        let dir = temp_dir("concurrent");
        let session_id = "sess-concurrent";
        let mut handles = Vec::new();
        for worker in 0..8u64 {
            let dir = dir.clone();
            let session_id = session_id.to_string();
            handles.push(std::thread::spawn(move || {
                for item in 0..5u64 {
                    with_blackboard_lock(|| {
                        let mut board = load_blackboard(&dir, &session_id);
                        post_entry(
                            &mut board,
                            BlackboardPost {
                                key: Some(format!("host:10.0.0.{worker}-{item}")),
                                title: Some(format!("host {worker}-{item}")),
                                content: Some(format!("worker {worker} item {item}")),
                                kind: Some(BlackboardKind::Host),
                                tags: None,
                            },
                            &format!("worker-{worker}"),
                            1_000 + worker * 100 + item,
                        )
                        .unwrap();
                        save_blackboard(&dir, &session_id, &board).unwrap();
                    });
                }
            }));
        }
        for handle in handles {
            handle.join().unwrap();
        }
        let board = load_blackboard(&dir, session_id);
        assert_eq!(board.entries.len(), 40, "no concurrent update lost");
        assert_eq!(board.version, 40);
        let _ = fs::remove_dir_all(&dir);
    }
}
