//! Per-session metadata (`<session_dir>/<id>.meta.json`) and session-management helpers.
//!
//! Metadata stores the display title, whether the user chose it manually
//! (`custom_title`), whether automatic titling is enabled / has been attempted
//! (`title_auto`), how many real user messages existed when the last automatic title
//! request was scheduled (`title_user_messages`), `cwd`, timestamps (unix milliseconds)
//! and the optional source session id when forked. Every field has a serde default so
//! older or partial files still load.
//!
//! Also holds the shared attachments-directory convention and pure message helpers used
//! by `web::api` and `web::session_api` (title derivation, searchable text extraction that
//! never includes image base64, dangling `tool_use` detection/repair, and building a rich
//! user `MessageParam` from uploaded attachments).

use anthropic::types::messages::{
    Base64ImageSourceMediaType, ContentBlockParam, ImageBlockParam, ImageBlockParamSource,
    MessageContentParam, MessageParam, ToolResultBlockParam, ToolResultBlockParamContent,
};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::engagement::EngagementMode;
use crate::session;

/// Fallback title when a session has no user text yet.
pub const DEFAULT_TITLE: &str = "新对话";
/// Maximum characters for derived / fork titles.
pub const MAX_TITLE_CHARS: usize = 80;
/// Maximum characters accepted by manual rename.
pub const MAX_RENAME_CHARS: usize = 200;
/// Placeholder `tool_result` content inserted for tool calls interrupted by a shutdown.
pub const INTERRUPTED_TOOL_RESULT_TEXT: &str = "[工具因服务中断未返回结果，请按需重试]";
/// Prompt pushed when continuing an interrupted session.
pub const CONTINUE_PROMPT: &str = "请继续完成刚才未完成的任务。";

fn default_true() -> bool {
    true
}

/// Metadata persisted next to `<id>.jsonl` as `<id>.meta.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SessionMeta {
    pub id: String,
    pub title: String,
    pub custom_title: bool,
    /// Whether automatic titling is enabled / has been attempted at least once. Defaults
    /// to `true` when absent in an existing JSON file (pre-existing titled sessions keep
    /// their title until a later user turn refreshes it once); fresh in-memory defaults use
    /// `false` so brand-new sessions auto-title after their first completed run.
    #[serde(default = "default_true")]
    pub title_auto: bool,
    /// Number of real user text messages (`count_user_text_messages`) in the conversation
    /// when the last automatic title request was scheduled. Auto-titled sessions refresh
    /// their title when a later user turn raises this count. Missing in older meta files →
    /// `0`, which allows one refresh on the next successful user run.
    #[serde(default)]
    pub title_user_messages: usize,
    pub cwd: String,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
    pub forked_from: Option<String>,
    /// Owning project id. Optional only for backward compatibility with pre-project meta
    /// files; startup migration assigns legacy sessions to the default project.
    #[serde(default)]
    pub project_id: Option<String>,
    /// Last API-reported context size for this session (input + cache read + cache creation
    /// + output tokens, as recorded in [`crate::core::context::AgentContext::last_context_tokens`]).
    /// Persisted so the context meter and the next compaction decision stay truthful after a
    /// server restart (the in-memory session slot loses it). `None` when unknown or when the
    /// history was just replaced by an autocompact summary.
    #[serde(default)]
    pub last_context_tokens: Option<usize>,
    /// Engagement workflow mode (`red_team` default; SRC enables path-by-path coverage and
    /// forbids post-exploitation). Missing in older meta files falls back to `red_team`; an
    /// unknown/corrupt value is tolerated and falls back to `red_team` instead of rejecting the
    /// whole meta file (which would lose the title/project/fork metadata).
    #[serde(default, deserialize_with = "deserialize_engagement_mode_lenient")]
    pub engagement_mode: EngagementMode,
    /// Optional session-level scope override (takes precedence over `Project.scope` when set).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<crate::scope::ScopePolicy>,
    /// Optional session-level model override (BUG-42). Persisted so a rebuilt context
    /// (server restart or a dropped slot context) keeps using the model the session switched
    /// to, and `GET /api/sessions/{id}` resolves `compact_threshold` against the same model.
    /// `None` means "follow the global configured model". Always stored only when different
    /// from the configured default so switching back to the default stays dynamic.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    /// Whether this session's main agent runs in 「指挥」(commander) mode: conversational
    /// master controller that dispatches 0xSY Recon tasks and pentest subagents.
    #[serde(default)]
    pub commander: bool,
}

fn deserialize_engagement_mode_lenient<'de, D>(deserializer: D) -> Result<EngagementMode, D::Error>
where
    D: Deserializer<'de>,
{
    let raw = Option::<Value>::deserialize(deserializer)?;
    Ok(raw
        .as_ref()
        .and_then(Value::as_str)
        .and_then(EngagementMode::parse)
        .unwrap_or_default())
}

impl Default for SessionMeta {
    fn default() -> Self {
        Self {
            id: String::new(),
            title: DEFAULT_TITLE.to_string(),
            custom_title: false,
            title_auto: false,
            title_user_messages: 0,
            cwd: String::new(),
            created_at_ms: 0,
            updated_at_ms: 0,
            forked_from: None,
            project_id: None,
            last_context_tokens: None,
            engagement_mode: EngagementMode::RedTeam,
            scope: None,
            model: None,
            commander: false,
        }
    }
}


impl SessionMeta {
    /// Construct fresh metadata for a brand-new session (`title_auto: false`,
    /// `title_user_messages: 0`).
    pub fn fresh(id: impl Into<String>, title: impl Into<String>, cwd: impl Into<String>) -> Self {
        let now = now_unix_ms();
        Self {
            id: id.into(),
            title: title.into(),
            custom_title: false,
            title_auto: false,
            title_user_messages: 0,
            cwd: cwd.into(),
            created_at_ms: now,
            updated_at_ms: now,
            forked_from: None,
            project_id: None,
            last_context_tokens: None,
            engagement_mode: EngagementMode::RedTeam,
            scope: None,
            model: None,
            commander: false,
        }
    }

    /// Attach an owning project id (builder style) for a newly created session.
    pub fn with_project_id(mut self, project_id: Option<String>) -> Self {
        self.project_id = project_id;
        self
    }

    /// Attach an owning project id from any string-like value.
    pub fn in_project(mut self, project_id: impl Into<String>) -> Self {
        self.project_id = Some(project_id.into());
        self
    }

    /// Attach the engagement workflow mode (builder style).
    /// Mark this session as a 「指挥」 commander session (builder style).
    pub fn with_commander(mut self, commander: bool) -> Self {
        self.commander = commander;
        self
    }

    pub fn with_engagement_mode(mut self, engagement_mode: EngagementMode) -> Self {
        self.engagement_mode = engagement_mode;
        self
    }
}

/// Current unix timestamp in milliseconds (0 before epoch).
pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis().min(u128::from(u64::MAX)) as u64)
        .unwrap_or(0)
}

/// Path of `<session_dir>/<session_id>.meta.json`. Callers validate `session_id` before use.
pub fn meta_path(session_dir: &Path, session_id: &str) -> PathBuf {
    session_dir.join(format!("{session_id}.meta.json"))
}

/// Read `<id>.meta.json`. Returns `None` when missing, unreadable, invalid id, or corrupt
/// JSON (not an object).
pub fn load(session_dir: &Path, session_id: &str) -> Option<SessionMeta> {
    if session::validate_session_id(session_id).is_err() {
        return None;
    }
    let text = std::fs::read_to_string(meta_path(session_dir, session_id)).ok()?;
    let value: Value = serde_json::from_str(&text).ok()?;
    if !value.is_object() {
        return None;
    }
    let mut meta: SessionMeta = serde_json::from_value(value).ok()?;
    if meta.id.trim().is_empty() {
        meta.id = session_id.to_string();
    }
    if meta.title.trim().is_empty() {
        meta.title = DEFAULT_TITLE.to_string();
    }
    Some(meta)
}

/// Atomically write `<id>.meta.json` (unique sibling temp file + rename).
pub fn save(session_dir: &Path, meta: &SessionMeta) -> Result<(), String> {
    session::validate_session_id(&meta.id).map_err(|err| err.to_string())?;
    std::fs::create_dir_all(session_dir)
        .map_err(|err| format!("cannot create session directory {}: {err}", session_dir.display()))?;
    let path = meta_path(session_dir, &meta.id);
    let bytes = serde_json::to_vec_pretty(meta).map_err(|err| err.to_string())?;
    write_atomic(&path, &bytes).map_err(|err| format!("cannot write {}: {err}", path.display()))
}

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn write_atomic(path: &Path, content: &[u8]) -> std::io::Result<()> {
    write_atomic_with(path, content, |from, to| std::fs::rename(from, to))
}

/// Shared atomic-write core with an injectable rename operation (for deterministic tests).
/// Retries only the rename; the destination is never deleted, so a failed write leaves the
/// previous file intact and cleans up the temporary file.
fn write_atomic_with<F>(path: &Path, content: &[u8], mut rename: F) -> std::io::Result<()>
where
    F: FnMut(&Path, &Path) -> std::io::Result<()>,
{
    const ATTEMPTS: u32 = 5;
    let counter = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut tmp_name = path.file_name().unwrap_or_default().to_os_string();
    tmp_name.push(format!(".{}.{}.tmp", std::process::id(), counter));
    let tmp = path.with_file_name(tmp_name);
    if let Err(err) = std::fs::write(&tmp, content) {
        let _ = std::fs::remove_file(&tmp);
        return Err(err);
    }
    let mut last_err = None;
    for attempt in 0..ATTEMPTS {
        match rename(&tmp, path) {
            Ok(()) => return Ok(()),
            Err(err) => {
                last_err = Some(err);
                if attempt + 1 < ATTEMPTS {
                    std::thread::sleep(std::time::Duration::from_millis(5 * u64::from(attempt + 1)));
                }
            }
        }
    }
    let _ = std::fs::remove_file(&tmp);
    Err(last_err.unwrap_or_else(|| std::io::Error::other("atomic rename failed")))
}

/// Load `<id>.meta.json`, or derive default metadata from fallback messages when the file
/// does not exist or is corrupt. Derived metadata uses `custom_title: false` and
/// `title_auto: true` (with the legacy `title_user_messages: 0`) so older sessions get at
/// most one title refresh on their next successful user run.
pub fn load_or_derive(
    session_dir: &Path,
    session_id: &str,
    fallback_messages: &[MessageParam],
) -> SessionMeta {
    if let Some(meta) = load(session_dir, session_id) {
        return meta;
    }
    let now = now_unix_ms();
    SessionMeta {
        id: session_id.to_string(),
        title: title_from_messages(fallback_messages),
        custom_title: false,
        title_auto: true,
        title_user_messages: 0,
        cwd: String::new(),
        created_at_ms: now,
        updated_at_ms: now,
        forked_from: None,
        project_id: None,
        last_context_tokens: None,
        engagement_mode: EngagementMode::RedTeam,
        scope: None,
        model: None,
        commander: false,
    }
}

/// Persist the most recent API-reported context size into `<id>.meta.json` (best effort).
///
/// Only existing meta files are updated (brand-new sessions get one from their creation
/// path). Writes are skipped when the stored value already matches, so the agent loop can
/// call this on every transcript persist. Failures are logged and never interrupt the run.
pub fn record_last_context_tokens(session_dir: &Path, session_id: &str, tokens: Option<usize>) {
    // Serialize this read-modify-write with manual rename / auto-title / initial-meta
    // persistence (all guarded by the shared web meta-I/O lock) so a concurrent title or
    // project update is never clobbered by a stale snapshot.
    let _guard = crate::web::lock_meta_io();
    let Some(mut meta) = load(session_dir, session_id) else { return };
    if meta.last_context_tokens == tokens {
        return;
    }
    meta.last_context_tokens = tokens;
    if let Err(err) = save(session_dir, &meta) {
        tracing::warn!(
            session_id = %session_id,
            %err,
            "failed to persist last_context_tokens"
        );
    }
}

/// Collapse whitespace into one line, trim, and cap at `max_chars` (chars, not bytes).
pub fn single_line_truncated(text: &str, max_chars: usize) -> String {
    let collapsed = text.split_whitespace().collect::<Vec<_>>().join(" ");
    collapsed.chars().take(max_chars).collect()
}

/// Derive a short title from a raw user prompt (fallback `"新对话"`).
/// Synthetic `<system-reminder>` blocks and notification/continue-only payloads are ignored.
pub fn title_from_text(text: &str) -> String {
    let stripped = strip_system_reminder_blocks(text);
    let visible = stripped.trim();
    if visible.is_empty()
        || visible == CONTINUE_PROMPT
        || looks_like_task_notification(visible)
    {
        return DEFAULT_TITLE.to_string();
    }
    let normalized = single_line_truncated(visible, MAX_TITLE_CHARS);
    if normalized.is_empty() {
        DEFAULT_TITLE.to_string()
    } else {
        normalized
    }
}

/// Remove `<system-reminder>...</system-reminder>` blocks (including an unclosed trailing
/// block) injected by the runtime so synthetic reminders are never treated as user prompt.
pub(crate) fn strip_system_reminder_blocks(text: &str) -> String {
    const OPEN: &str = "<system-reminder>";
    const CLOSE: &str = "</system-reminder>";
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find(OPEN) {
        out.push_str(&rest[..start]);
        let after_open = &rest[start + OPEN.len()..];
        if let Some(end) = after_open.find(CLOSE) {
            rest = &after_open[end + CLOSE.len()..];
        } else {
            rest = "";
            break;
        }
    }
    out.push_str(rest);
    out
}

/// Clean user-visible message text: strip synthetic `<system-reminder>` blocks, then drop
/// empty text, task/subagent notifications and the synthetic continue prompt.
pub(crate) fn clean_user_visible_text(text: &str) -> Option<String> {
    let stripped = strip_system_reminder_blocks(text);
    let trimmed = stripped.trim();
    if trimmed.is_empty()
        || trimmed == CONTINUE_PROMPT
        || looks_like_task_notification(trimmed)
    {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn looks_like_task_notification(text: &str) -> bool {
    let trimmed = text.trim_start();
    trimmed.starts_with("<task-notification>")
        || trimmed.starts_with("<subagent-message>")
        || trimmed.starts_with("<system-reminder>")
}

fn first_visible_user_text(message: &MessageParam) -> Option<String> {
    let content = message.content()?;
    match &*content {
        MessageContentParam::Text(text) => clean_user_visible_text(text),
        MessageContentParam::Blocks(blocks) => blocks.iter().find_map(|block| match block {
            ContentBlockParam::Text(t) => clean_user_visible_text(&t.text),
            _ => None,
        }),
        _ => None,
    }
}

/// Extract the first real user text from `MessageParam`s as a one-line title of at most 80
/// characters. Skips `tool_result`-only user messages, `<task-notification>` /
/// `<subagent-message>` / `<system-reminder>` injections and non-text blocks
/// (images/documents). Falls back to `"新对话"`.
pub fn title_from_messages(messages: &[MessageParam]) -> String {
    for message in messages {
        if message.kind() != "user" {
            continue;
        }
        if let Some(text) = first_visible_user_text(message) {
            return title_from_text(&text);
        }
    }
    DEFAULT_TITLE.to_string()
}

/// Clean raw model-generated title text: first non-empty line, stripped surrounding
/// quotes and trailing sentence punctuation, capped at 40 characters. Empty on junk.
pub fn clean_generated_title(raw: &str) -> String {
    let mut first_line = String::new();
    for line in raw.lines() {
        if !line.trim().is_empty() {
            first_line = line.trim().to_string();
            break;
        }
    }
    let mut s = first_line.as_str();
    loop {
        let next = s
            .trim_matches(|c: char| {
                c.is_whitespace()
                    || matches!(
                        c,
                        '"' | '\'' | '`' | '“' | '”' | '‘' | '’' | '《' | '》' | '「' | '」'
                    )
            })
            .trim_end_matches(['。', '.', '，', ',', '；', ';', '：', ':', '！', '!'])
            .trim();
        if next == s {
            break;
        }
        s = next;
    }
    // Strip a leading "标题：" prefix if the model emitted one.
    let s = s
        .strip_prefix("标题：")
        .or_else(|| s.strip_prefix("标题:"))
        .unwrap_or(s)
        .trim();
    s.chars().take(40).collect()
}

/// Count real user text turns for auto-title tracking: user-role messages carrying
/// non-empty plain text, skipping pure `tool_result` messages, image-only blocks,
/// `<task-notification>` / `<subagent-message>` injections, `<system-reminder>` blocks
/// and the synthetic [`CONTINUE_PROMPT`].
pub fn count_user_text_messages(messages: &[MessageParam]) -> usize {
    messages
        .iter()
        .filter(|message| {
            if message.kind() != "user" {
                return false;
            }
            let text = plain_text_of_message(message);
            clean_user_visible_text(&text).is_some()
        })
        .count()
}

/// Whether a successful run should (re)generate an automatic title:
/// * a manual rename (`custom_title`) always wins and is never touched;
/// * no real user text yet → nothing to title;
/// * a fresh session (`title_auto == false`) auto-titles once;
/// * an already auto-titled session refreshes only after a later user turn raised the real
///   user message count above `title_user_messages` (legacy meta files default the count
///   to `0`, allowing one refresh on their next successful user run).
pub fn should_schedule_auto_title(meta: &SessionMeta, user_count: usize) -> bool {
    if meta.custom_title || user_count == 0 {
        return false;
    }
    if !meta.title_auto {
        return true;
    }
    user_count > meta.title_user_messages
}

/// Build a short conversation excerpt (user + assistant plain text, skipping tool results,
/// image base64, `<task-notification>` / `<subagent-message>` / `<system-reminder>` blocks
/// and the synthetic [`CONTINUE_PROMPT`]) capped at `max_chars` characters.
///
/// When the conversation does not fit, the tail is anchored at the latest real user turn
/// (plus everything after it) so a later correction is never dropped; any remaining budget
/// is filled from the start of the conversation, separated by `…` when the middle was
/// omitted.
pub fn conversation_excerpt(messages: &[MessageParam], max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let mut entries: Vec<(bool, String)> = Vec::new();
    for message in messages {
        let role = message.kind();
        if role != "user" && role != "assistant" {
            continue;
        }
        let text = plain_text_of_message(message);
        let Some(text) = clean_user_visible_text(&text) else {
            continue;
        };
        let is_user = role == "user";
        let label = if is_user { "用户" } else { "助手" };
        entries.push((is_user, format!("{label}：{text}\n")));
    }
    if entries.is_empty() {
        return String::new();
    }
    let total_chars: usize = entries.iter().map(|(_, piece)| piece.chars().count()).sum();
    if total_chars <= max_chars {
        return entries.into_iter().map(|(_, piece)| piece).collect();
    }

    let latest_user = entries
        .iter()
        .rposition(|(is_user, _)| *is_user)
        .unwrap_or(0);
    let recent: String = entries[latest_user..]
        .iter()
        .map(|(_, piece)| piece.as_str())
        .collect();
    let recent_chars = recent.chars().count();
    if recent_chars >= max_chars {
        return recent.chars().take(max_chars).collect();
    }
    let earlier: String = entries[..latest_user]
        .iter()
        .map(|(_, piece)| piece.as_str())
        .collect();
    if earlier.is_empty() {
        return recent;
    }
    let marker = "…\n";
    let remaining = max_chars.saturating_sub(recent_chars + marker.chars().count());
    if remaining == 0 {
        return recent;
    }
    let head: String = earlier.chars().take(remaining).collect();
    format!("{head}{marker}{recent}")
}

fn plain_text_of_message(message: &MessageParam) -> String {
    let Some(content) = message.content() else {
        return String::new();
    };
    match &*content {
        MessageContentParam::Text(text) => text.clone(),
        MessageContentParam::Blocks(blocks) => {
            let mut parts = Vec::new();
            for block in blocks {
                if let ContentBlockParam::Text(t) = block {
                    if !t.text.trim().is_empty() {
                        parts.push(t.text.as_str());
                    }
                }
            }
            parts.join("\n")
        }
        _ => String::new(),
    }
}

// ---------------------------------------------------------------------------
// Search / interruption helpers on raw transcript JSON values
// ---------------------------------------------------------------------------

/// Extract searchable plain text from one raw `MessageParam` JSON object:
/// * string `content` → the string itself (with synthetic `<system-reminder>` and
///   notification/continue-only messages filtered out);
/// * `text` blocks → their filtered `text` (never `source.data` / base64);
/// * `tool_result` blocks → their text content truncated to 200 chars;
/// * `image` / `document` / `thinking` / `tool_use` blocks → skipped entirely.
pub fn searchable_text_from_value(value: &Value) -> String {
    let Some(content) = value.get("content") else {
        return String::new();
    };
    match content {
        Value::String(text) => clean_user_visible_text(text).unwrap_or_default(),
        Value::Array(blocks) => {
            let mut parts: Vec<String> = Vec::new();
            for block in blocks {
                let btype = block.get("type").and_then(Value::as_str).unwrap_or("");
                match btype {
                    "text" => {
                        if let Some(t) = block.get("text").and_then(Value::as_str) {
                            if let Some(cleaned) = clean_user_visible_text(t) {
                                parts.push(cleaned);
                            }
                        }
                    }
                    "tool_result" => {
                        let inner = tool_result_text(block.get("content"));
                        let cleaned = strip_system_reminder_blocks(&inner);
                        let truncated: String = cleaned.trim().chars().take(200).collect();
                        if !truncated.is_empty() {
                            parts.push(truncated);
                        }
                    }
                    _ => {}
                }
            }
            parts.join("\n")
        }
        _ => String::new(),
    }
}

fn tool_result_text(content: Option<&Value>) -> String {
    match content {
        Some(Value::String(text)) => text.clone(),
        Some(Value::Array(blocks)) => {
            let mut parts = Vec::new();
            for block in blocks {
                if block.get("type").and_then(Value::as_str) == Some("text") {
                    if let Some(t) = block.get("text").and_then(Value::as_str) {
                        parts.push(t);
                    }
                }
            }
            parts.join(" ")
        }
        _ => String::new(),
    }
}

fn block_tool_use_ids(message: &Value) -> Vec<String> {
    if message.get("role").and_then(Value::as_str) != Some("assistant") {
        return Vec::new();
    }
    let Some(blocks) = message.get("content").and_then(Value::as_array) else {
        return Vec::new();
    };
    blocks
        .iter()
        .filter(|b| b.get("type").and_then(Value::as_str) == Some("tool_use"))
        .filter_map(|b| b.get("id").and_then(Value::as_str).map(str::to_string))
        .collect()
}

fn user_value_has_tool_result(message: &Value) -> bool {
    if message.get("role").and_then(Value::as_str) != Some("user") {
        return false;
    }
    match message.get("content") {
        Some(Value::Array(blocks)) => blocks
            .iter()
            .any(|block| block.get("type").and_then(Value::as_str) == Some("tool_result")),
        _ => false,
    }
}

fn user_value_text(message: &Value) -> String {
    match message.get("content") {
        Some(Value::String(text)) => text.clone(),
        Some(Value::Array(blocks)) => blocks
            .iter()
            .filter_map(|block| block.get("text").and_then(Value::as_str))
            .collect::<Vec<_>>()
            .join("\n"),
        _ => String::new(),
    }
}

/// Whether a user-role message is purely a runtime/system injection (`<task-notification>`,
/// `<subagent-message>`, `<system-reminder>` or `CONTINUE_PROMPT`) rather than real user input.
/// Tool-result messages are never synthetic for interruption purposes: an answered tool call
/// whose model continuation never arrived IS an interrupted run.
fn is_synthetic_user_value(message: &Value) -> bool {
    if message.get("role").and_then(Value::as_str) != Some("user") {
        return false;
    }
    if user_value_has_tool_result(message) {
        return false;
    }
    clean_user_visible_text(&user_value_text(message)).is_none()
}

/// Whether the raw history is in an unclosed state when no run is active:
/// the last non-synthetic user/assistant message is `user` (real user text or tool_result with
/// no assistant reply), or it is `assistant` with `tool_use` ids unmatched by any subsequent
/// `tool_result`. Synthetic trailing injections (`<task-notification>`, `<system-reminder>`,
/// `<subagent-message>`, `CONTINUE_PROMPT`) are skipped so opening an idle session whose tail
/// was written by a background notification never looks interrupted (BUG-05).
pub fn is_interrupted_values(messages: &[Value]) -> bool {
    let Some(last_pos) = messages.iter().rposition(|m| {
        matches!(m.get("role").and_then(Value::as_str), Some("user" | "assistant"))
            && !is_synthetic_user_value(m)
    }) else {
        return false;
    };
    let last = &messages[last_pos];
    match last.get("role").and_then(Value::as_str) {
        Some("user") => true,
        Some("assistant") => {
            let ids = block_tool_use_ids(last);
            if ids.is_empty() {
                return false;
            }
            let mut answered = HashSet::new();
            for msg in &messages[last_pos + 1..] {
                collect_tool_result_ids(msg, &mut answered);
            }
            ids.iter().any(|id| !answered.contains(id))
        }
        _ => false,
    }
}

fn collect_tool_result_ids(message: &Value, out: &mut HashSet<String>) {
    if message.get("role").and_then(Value::as_str) != Some("user") {
        return;
    }
    if let Some(blocks) = message.get("content").and_then(Value::as_array) {
        for block in blocks {
            if block.get("type").and_then(Value::as_str) == Some("tool_result") {
                if let Some(id) = block.get("tool_use_id").and_then(Value::as_str) {
                    out.insert(id.to_string());
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Typed tool_use / tool_result repair for continuation
// ---------------------------------------------------------------------------

fn message_tool_use_ids(message: &MessageParam) -> Vec<String> {
    if message.kind() != "assistant" {
        return Vec::new();
    }
    let Some(content) = message.content() else {
        return Vec::new();
    };
    match &*content {
        MessageContentParam::Blocks(blocks) => blocks
            .iter()
            .filter_map(|b| match b {
                ContentBlockParam::ToolUse(t) => Some(t.id.clone()),
                _ => None,
            })
            .collect(),
        _ => Vec::new(),
    }
}

fn message_tool_result_ids(message: &MessageParam) -> HashSet<String> {
    let mut set = HashSet::new();
    if message.kind() != "user" {
        return set;
    }
    if let Some(content) = message.content() {
        if let MessageContentParam::Blocks(blocks) = &*content {
            for block in blocks {
                if let ContentBlockParam::ToolResult(t) = block {
                    set.insert(t.tool_use_id.clone());
                }
            }
        }
    }
    set
}

fn placeholder_tool_result(id: &str) -> ContentBlockParam {
    ContentBlockParam::ToolResult(
        ToolResultBlockParam::new(id)
            .content(ToolResultBlockParamContent::Text(
                INTERRUPTED_TOOL_RESULT_TEXT.to_string(),
            ))
            .is_error(true),
    )
}

/// Ensure every assistant `tool_use` block is immediately followed by a user message
/// carrying its matching `tool_result` (filling missing ones with an `is_error: true`
/// interruption placeholder). Returns `true` when the history was modified.
pub fn repair_dangling_tool_results(messages: &mut Vec<MessageParam>) -> bool {
    let mut modified = false;
    let mut i = 0;
    while i < messages.len() {
        let ids = message_tool_use_ids(&messages[i]);
        if ids.is_empty() {
            i += 1;
            continue;
        }
        let next_is_user = messages.get(i + 1).is_some_and(|m| m.kind() == "user");
        if next_is_user {
            let existing = message_tool_result_ids(&messages[i + 1]);
            let missing: Vec<String> = ids
                .iter()
                .filter(|id| !existing.contains(*id))
                .cloned()
                .collect();
            if !missing.is_empty() {
                if let MessageParam::User(user) = &mut messages[i + 1] {
                    prepend_tool_results(&mut user.content, missing);
                    modified = true;
                }
            }
        } else {
            let blocks: Vec<ContentBlockParam> =
                ids.iter().map(|id| placeholder_tool_result(id)).collect();
            messages.insert(i + 1, MessageParam::user(MessageContentParam::Blocks(blocks)));
            modified = true;
            i += 1;
        }
        i += 1;
    }
    modified
}

fn prepend_tool_results(content: &mut MessageContentParam, missing_ids: Vec<String>) {
    let missing_blocks: Vec<ContentBlockParam> =
        missing_ids.iter().map(|id| placeholder_tool_result(id)).collect();
    match content {
        MessageContentParam::Blocks(blocks) => {
            let insert_at = blocks
                .iter()
                .rposition(|b| matches!(b, ContentBlockParam::ToolResult(_)))
                .map(|pos| pos + 1)
                .unwrap_or(0);
            for (offset, block) in missing_blocks.into_iter().enumerate() {
                blocks.insert(insert_at + offset, block);
            }
        }
        MessageContentParam::Text(text) => {
            let mut all = missing_blocks;
            all.push(ContentBlockParam::from(std::mem::take(text)));
            *content = MessageContentParam::Blocks(all);
        }
        _ => {
            *content = MessageContentParam::Blocks(missing_blocks);
        }
    }
}

/// Whether `content` contains at least one `tool_result` block.
pub fn content_has_tool_result(content: &MessageContentParam) -> bool {
    match content {
        MessageContentParam::Blocks(blocks) => {
            blocks.iter().any(|b| matches!(b, ContentBlockParam::ToolResult(_)))
        }
        _ => false,
    }
}

/// Whether a user message already carries some non-empty plain text.
pub fn user_message_has_text(message: &MessageParam) -> bool {
    !plain_text_of_message(message).trim().is_empty()
}

/// Append a plain text block to a user `MessageParam`'s content (preserving tool_result
/// blocks first).
pub fn append_text_to_user_message(message: &mut MessageParam, text: &str) {
    if let MessageParam::User(user) = message {
        match &mut user.content {
            MessageContentParam::Blocks(blocks) => {
                blocks.push(ContentBlockParam::from(text.to_string()));
            }
            MessageContentParam::Text(existing) => {
                let next = if existing.trim().is_empty() {
                    text.to_string()
                } else {
                    format!("{existing}\n\n{text}")
                };
                user.content = MessageContentParam::Text(next);
            }
            _ => {
                user.content = MessageContentParam::Text(text.to_string());
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Attachments: shared directory convention & rich user message construction
// ---------------------------------------------------------------------------

/// Root directory holding uploaded attachments: `<oxsy_home>/attachments`, falling back
/// to `<temp_dir>/attachments` when no home directory is resolvable.
/// Layout inside a session directory (`<root>/<session_id>/`):
/// * raw file bytes at `<id>`;
/// * metadata JSON at `<id>.json` (`{"id","filename","media_type","kind","size"}`).
pub fn attachments_root_dir() -> PathBuf {
    crate::config::oxsy_home_dir()
        .unwrap_or_else(std::env::temp_dir)
        .join("attachments")
}

/// Attachment reference accepted on `POST /api/sessions/{id}/messages`.
/// Extra client-supplied fields (such as `path`) are deliberately ignored: paths are always
/// resolved server-side from `session_id` + `id`.
#[derive(Debug, Clone, Deserialize)]
pub struct AttachmentInput {
    pub id: String,
    #[serde(default)]
    pub filename: Option<String>,
    #[serde(default)]
    pub media_type: Option<String>,
    #[serde(default)]
    pub kind: Option<String>,
}

/// Strict attachment id check: 1..=128 chars of `[A-Za-z0-9_-]` only (no `.`, `/`, `\`).
pub fn is_valid_attachment_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
}

fn non_empty(value: Option<&str>) -> Option<&str> {
    value.map(str::trim).filter(|s| !s.is_empty())
}

fn guess_media_type_from_name(filename: &str) -> Option<&'static str> {
    let ext = Path::new(filename)
        .extension()
        .and_then(|ext| ext.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    match ext.as_str() {
        "png" => Some("image/png"),
        "jpg" | "jpeg" => Some("image/jpeg"),
        "gif" => Some("image/gif"),
        "webp" => Some("image/webp"),
        "pdf" => Some("application/pdf"),
        "txt" | "md" => Some("text/plain"),
        _ => None,
    }
}

/// Maximum size for inline image blocks (8 MiB; provider per-image limit is ~10 MB).
const MAX_INLINE_IMAGE_BYTES: usize = 8 * 1024 * 1024;

/// Strictly resolve one of the four image MIME types accepted by Anthropic.
/// Never pass through arbitrary `image/*` values such as `image/x-icon` or `image/svg+xml`.
fn resolve_image_media_type(media_type: &str, filename: &str) -> Option<&'static str> {
    let lower = media_type.trim().to_ascii_lowercase();
    match lower.as_str() {
        "image/jpeg" | "image/jpg" => return Some("image/jpeg"),
        "image/png" => return Some("image/png"),
        "image/gif" => return Some("image/gif"),
        "image/webp" => return Some("image/webp"),
        _ => {}
    }
    match guess_media_type_from_name(filename) {
        Some(m) if matches!(m, "image/png" | "image/jpeg" | "image/gif" | "image/webp") => Some(m),
        _ => None,
    }
}

/// Sniff PNG / JPEG / GIF / WebP from actual file magic bytes (never trust extension or client MIME).
fn sniff_supported_image_mime(bytes: &[u8]) -> Option<&'static str> {
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        return Some("image/png");
    }
    if bytes.starts_with(b"\xFF\xD8\xFF") {
        return Some("image/jpeg");
    }
    if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        return Some("image/gif");
    }
    if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        return Some("image/webp");
    }
    None
}

/// Build a user `MessageParam` from `text` plus uploaded attachments resolved from
/// `<root>/<session_id>/<id>` (never trusting client paths).
///
/// Returns `Err` messages intended for HTTP 400 responses:
/// * `"content must not be empty"` when both text and attachments are empty;
/// * `"invalid attachment id"` on bad id characters / length;
/// * `"attachment not found: <id>"` when the raw file is missing.
pub fn build_user_message_with_attachments(
    root: &Path,
    session_id: &str,
    text: &str,
    attachments: &[AttachmentInput],
) -> Result<MessageParam, String> {
    session::validate_session_id(session_id).map_err(|err| err.to_string())?;
    if attachments.is_empty() {
        if text.trim().is_empty() {
            return Err("content must not be empty".to_string());
        }
        return Ok(MessageParam::user(text.to_string()));
    }

    let dir = root.join(session_id);
    let mut image_blocks: Vec<ContentBlockParam> = Vec::new();
    let mut notes = String::new();

    for att in attachments {
        if !is_valid_attachment_id(&att.id) {
            return Err("invalid attachment id".to_string());
        }
        let file_path = dir.join(&att.id);
        if !file_path.exists() {
            return Err(format!("attachment not found: {}", att.id));
        }

        let meta_json: Option<Value> = std::fs::read_to_string(dir.join(format!("{}.json", att.id)))
            .ok()
            .and_then(|text| serde_json::from_str(&text).ok())
            .filter(Value::is_object);

        let meta_str = |key: &str| -> Option<String> {
            meta_json
                .as_ref()
                .and_then(|m| m.get(key))
                .and_then(Value::as_str)
                .map(str::to_string)
        };

        let filename = non_empty(meta_str("filename").as_deref())
            .map(str::to_string)
            .or_else(|| non_empty(att.filename.as_deref()).map(str::to_string))
            .unwrap_or_else(|| att.id.clone());

        let media_type = non_empty(meta_str("media_type").as_deref())
            .map(str::to_string)
            .or_else(|| non_empty(att.media_type.as_deref()).map(str::to_string))
            .or_else(|| guess_media_type_from_name(&filename).map(str::to_string))
            .unwrap_or_else(|| "application/octet-stream".to_string());

        let kind = non_empty(meta_str("kind").as_deref())
            .map(str::to_string)
            .or_else(|| non_empty(att.kind.as_deref()).map(str::to_string))
            .unwrap_or_else(|| {
                if media_type.starts_with("image/") {
                    "image".to_string()
                } else {
                    "file".to_string()
                }
            });

        let is_image_hint = kind == "image" || media_type.starts_with("image/");
        let resolved_hint = resolve_image_media_type(&media_type, &filename);
        if is_image_hint || resolved_hint.is_some() {
            let bytes = std::fs::read(&file_path)
                .map_err(|_| format!("attachment not found: {}", att.id))?;
            if bytes.len() >= 8 && bytes.len() <= MAX_INLINE_IMAGE_BYTES {
                if let Some(sniffed_mt) = sniff_supported_image_mime(&bytes) {
                    let data = crate::traffic::base64_encode(&bytes);
                    let source = ImageBlockParamSource::base64(
                        data,
                        Base64ImageSourceMediaType::from_raw(sniffed_mt.to_string()),
                    );
                    image_blocks.push(ContentBlockParam::Image(ImageBlockParam::new(source)));
                    continue;
                }
            }
            let abs_path = std::fs::canonicalize(&file_path).unwrap_or_else(|_| file_path.clone());
            notes.push_str(&format!(
                "\n\n[附件] {filename}（路径：{}，可用 file_read 工具读取）（该附件未作为内嵌图片处理：格式非 PNG/JPEG/GIF/WebP 或大小超限，Agent 可用工具进一步处理）",
                abs_path.display()
            ));
        } else {
            let abs_path = std::fs::canonicalize(&file_path).unwrap_or_else(|_| file_path.clone());
            notes.push_str(&format!(
                "\n\n[附件] {filename}（路径：{}，可用 file_read 工具读取）",
                abs_path.display()
            ));
        }
    }

    let text_block = if text.trim().is_empty() {
        format!("请查看附件{notes}")
    } else {
        format!("{text}{notes}")
    };
    let mut blocks = image_blocks;
    blocks.push(ContentBlockParam::from(text_block));
    Ok(MessageParam::user(MessageContentParam::Blocks(blocks)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "oxsy-session-meta-{tag}-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn meta_save_load_and_corrupt_derivation() {
        let dir = temp_dir("roundtrip");
        let sid = "s-meta-1";
        assert!(load(&dir, sid).is_none());
        let messages = vec![MessageParam::user("  帮我修复\n登录 bug  ")];
        let derived = load_or_derive(&dir, sid, &messages);
        assert_eq!(derived.id, sid);
        assert_eq!(derived.title, "帮我修复 登录 bug");
        assert!(!derived.custom_title);
        assert!(derived.title_auto);
        assert_eq!(derived.title_user_messages, 0);
        assert_eq!(derived.engagement_mode, EngagementMode::RedTeam);

        let mut custom = derived.clone();
        custom.title = "手动标题".to_string();
        custom.custom_title = true;
        custom.title_auto = true;
        custom.title_user_messages = 3;
        custom.forked_from = Some("origin".to_string());
        custom.engagement_mode = EngagementMode::Src;
        save(&dir, &custom).unwrap();
        let loaded = load(&dir, sid).unwrap();
        assert_eq!(loaded, custom);
        assert_eq!(loaded.title_user_messages, 3);

        // Missing fields default cleanly when reading older JSON (title_user_messages → 0).
        std::fs::write(
            meta_path(&dir, sid),
            json!({"id": sid, "title": "partial"}).to_string(),
        )
        .unwrap();
        let partial = load(&dir, sid).unwrap();
        assert_eq!(partial.title, "partial");
        assert!(!partial.custom_title);
        assert!(partial.title_auto);
        assert_eq!(partial.title_user_messages, 0);
        assert_eq!(
            partial.engagement_mode,
            EngagementMode::RedTeam,
            "older meta without engagement_mode falls back to red_team"
        );

        // Unknown engagement_mode values are tolerated without discarding the rest of the meta.
        std::fs::write(
            meta_path(&dir, sid),
            json!({
                "id": sid,
                "title": "weird-mode",
                "custom_title": true,
                "engagement_mode": "bogus"
            })
            .to_string(),
        )
        .unwrap();
        let weird = load(&dir, sid).unwrap();
        assert_eq!(weird.title, "weird-mode");
        assert!(weird.custom_title, "other metadata must survive an invalid mode value");
        assert_eq!(weird.engagement_mode, EngagementMode::RedTeam);

        // Corrupt JSON derives cleanly without failing.
        std::fs::write(meta_path(&dir, sid), "{not json").unwrap();
        assert!(load(&dir, sid).is_none());
        let recovered = load_or_derive(&dir, sid, &messages);
        assert_eq!(recovered.title, "帮我修复 登录 bug");
        assert!(!recovered.custom_title);
        assert!(recovered.title_auto);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn title_from_messages_skips_tool_results_and_notifications() {
        let tool_use = serde_json::from_value(json!({
            "type": "tool_use", "id": "t1", "name": "echo", "input": {}
        }))
        .unwrap();
        let tool_result = serde_json::from_value(json!({
            "type": "tool_result", "tool_use_id": "t1", "content": "result"
        }))
        .unwrap();
        let messages = vec![
            MessageParam::user("<task-notification>task finished</task-notification>"),
            MessageParam::user("<subagent-message>child update</subagent-message>"),
            MessageParam::user("<system-reminder>\nRepeated identical tool call detected.\n</system-reminder>"),
            MessageParam::user(CONTINUE_PROMPT),
            MessageParam::user(MessageContentParam::Blocks(vec![tool_result])),
            MessageParam::assistant(MessageContentParam::Blocks(vec![tool_use])),
            MessageParam::user(MessageContentParam::Blocks(vec![
                ContentBlockParam::from("真正的用户问题"),
                ContentBlockParam::from("第二段"),
            ])),
        ];
        assert_eq!(title_from_messages(&messages), "真正的用户问题");
        let mixed = vec![MessageParam::user(
            "真实问题<system-reminder>\nThe date has changed.\n</system-reminder>",
        )];
        assert_eq!(title_from_messages(&mixed), "真实问题");
        assert_eq!(
            title_from_text("<system-reminder>\nRepeated tool call\n</system-reminder>"),
            DEFAULT_TITLE
        );
        assert_eq!(title_from_text("真实标题<system-reminder>\nnoise\n</system-reminder>"), "真实标题");
        assert_eq!(title_from_messages(&[]), "新对话");
        assert_eq!(title_from_messages(&[MessageParam::user("   \n ")]), "新对话");
        let long = "字".repeat(100);
        assert_eq!(title_from_messages(&[MessageParam::user(long)]).chars().count(), 80);
    }

    #[test]
    fn count_user_text_messages_skips_tool_results_notifications_and_continue_prompt() {
        let tool_result = serde_json::from_value(json!({
            "type": "tool_result", "tool_use_id": "t1", "content": "result"
        }))
        .unwrap();
        let messages = vec![
            MessageParam::user("第一问"),
            MessageParam::assistant("回答"),
            MessageParam::user("<task-notification>task finished</task-notification>"),
            MessageParam::user("<subagent-message>child update</subagent-message>"),
            MessageParam::user("<system-reminder>\nThe date has changed. Today's date is now 2026-12-22.\n</system-reminder>"),
            MessageParam::user(MessageContentParam::Blocks(vec![tool_result])),
            MessageParam::user(MessageContentParam::Blocks(vec![
                serde_json::from_value(json!({
                    "type": "tool_result", "tool_use_id": "t2", "content": "result"
                }))
                .unwrap(),
                ContentBlockParam::from(CONTINUE_PROMPT),
            ])),
            MessageParam::user("其实端口应该是 9999"),
            MessageParam::user("   \n "),
        ];
        assert_eq!(count_user_text_messages(&messages), 2);
        assert_eq!(count_user_text_messages(&[]), 0);
    }

    #[test]
    fn should_schedule_auto_title_rules() {
        let mut meta = SessionMeta::default();
        // Fresh session: needs real user text, then auto-titles once.
        assert!(!should_schedule_auto_title(&meta, 0));
        assert!(should_schedule_auto_title(&meta, 1));

        // Already auto-titled: refresh only after a new real user turn.
        meta.title_auto = true;
        meta.title_user_messages = 2;
        assert!(!should_schedule_auto_title(&meta, 2));
        assert!(!should_schedule_auto_title(&meta, 1));
        assert!(should_schedule_auto_title(&meta, 3));

        // Legacy meta without title_user_messages (0): one refresh on the next user run.
        meta.title_user_messages = 0;
        assert!(!should_schedule_auto_title(&meta, 0));
        assert!(should_schedule_auto_title(&meta, 1));

        // Manual rename always wins.
        meta.custom_title = true;
        assert!(!should_schedule_auto_title(&meta, 5));
    }

    #[test]
    fn conversation_excerpt_keeps_latest_user_correction_when_truncated() {
        let mut messages = vec![
            MessageParam::user("最初的问题：服务监听 http://127.0.0.1:8787/ 无法访问"),
            MessageParam::assistant("旧回答"),
        ];
        for i in 0..40 {
            messages.push(MessageParam::user(format!(
                "中间追问 {i}：{}",
                "细节".repeat(80)
            )));
            messages.push(MessageParam::assistant("中间回答"));
        }
        messages.push(MessageParam::user("其实端口应该是 9999"));
        let excerpt = conversation_excerpt(&messages, 1500);
        assert!(excerpt.chars().count() <= 1500, "len {}", excerpt.chars().count());
        assert!(excerpt.contains("其实端口应该是 9999"), "{excerpt}");
        assert!(excerpt.contains("最初的问题"), "head context kept: {excerpt}");
        assert!(excerpt.contains('…'));

        // Short conversations are returned whole; notifications and continue prompts skipped.
        let short = vec![
            MessageParam::user("<task-notification>x</task-notification>"),
            MessageParam::user("<subagent-message>child update</subagent-message>"),
            MessageParam::user("<system-reminder>\nRepeated identical tool call detected.\n</system-reminder>"),
            MessageParam::user(CONTINUE_PROMPT),
            MessageParam::user("短问题"),
            MessageParam::assistant("短回答"),
        ];
        let short_excerpt = conversation_excerpt(&short, 1500);
        assert!(!short_excerpt.contains("task-notification"));
        assert!(!short_excerpt.contains("subagent-message"));
        assert!(!short_excerpt.contains("system-reminder"));
        assert!(!short_excerpt.contains("Repeated identical"));
        assert!(!short_excerpt.contains("请继续完成"));
        assert!(short_excerpt.contains("用户：短问题"));
        assert!(short_excerpt.contains("助手：短回答"));
    }

    #[test]
    fn searchable_text_strips_system_reminders_and_drops_synthetic_messages() {
        let reminder_only = json!({
            "role": "user",
            "content": "<system-reminder>\nRepeated identical tool call detected.\n</system-reminder>"
        });
        assert_eq!(searchable_text_from_value(&reminder_only), "");

        let mixed = json!({
            "role": "user",
            "content": "请检查日志<system-reminder>\nThe date has changed.\n</system-reminder>"
        });
        let text = searchable_text_from_value(&mixed);
        assert!(text.contains("请检查日志"), "{text}");
        assert!(!text.contains("system-reminder"), "{text}");
        assert!(!text.contains("date has changed"), "{text}");

        let blocks = json!({
            "role": "user",
            "content": [
                {"type": "text", "text": "<system-reminder>\nsynthetic\n</system-reminder>"},
                {"type": "text", "text": "真实内容"},
                {"type": "tool_result", "tool_use_id": "t1", "content": "工具结果<system-reminder>noise</system-reminder>"}
            ]
        });
        let text = searchable_text_from_value(&blocks);
        assert!(text.contains("真实内容"), "{text}");
        assert!(text.contains("工具结果"), "{text}");
        assert!(!text.contains("synthetic"), "{text}");
        assert!(!text.contains("noise"), "{text}");

        let notification = json!({
            "role": "user",
            "content": "<task-notification><task-id>t</task-id></task-notification>"
        });
        assert_eq!(searchable_text_from_value(&notification), "");
    }

    #[test]
    fn clean_generated_title_strips_quotes_and_limits_length() {
        assert_eq!(clean_generated_title("“修复登录问题”。\n多余解释"), "修复登录问题");
        assert_eq!(clean_generated_title("  《 Rust 重构 》  "), "Rust 重构");
        let long = format!("「{}」", "长".repeat(50));
        assert_eq!(clean_generated_title(&long).chars().count(), 40);
    }

    #[test]
    fn repair_dangling_tool_results_completes_history() {
        let tu = |id: &str| -> ContentBlockParam {
            serde_json::from_value(json!({
                "type": "tool_use", "id": id, "name": "echo", "input": {}
            }))
            .unwrap()
        };
        // Dangling at end.
        let mut msgs = vec![
            MessageParam::user("hi"),
            MessageParam::assistant(MessageContentParam::Blocks(vec![tu("t1"), tu("t2")])),
        ];
        assert!(repair_dangling_tool_results(&mut msgs));
        assert_eq!(msgs.len(), 3);
        let ids = message_tool_result_ids(&msgs[2]);
        assert!(ids.contains("t1") && ids.contains("t2"));
        assert!(!repair_dangling_tool_results(&mut msgs), "second run is idempotent");

        // Partial tool_result already present in next user message.
        let mut msgs2 = vec![
            MessageParam::assistant(MessageContentParam::Blocks(vec![tu("a1"), tu("a2")])),
            MessageParam::user(MessageContentParam::Blocks(vec![
                serde_json::from_value(json!({
                    "type": "tool_result", "tool_use_id": "a1", "content": "ok"
                }))
                .unwrap(),
            ])),
        ];
        assert!(repair_dangling_tool_results(&mut msgs2));
        assert_eq!(msgs2.len(), 2);
        let ids2 = message_tool_result_ids(&msgs2[1]);
        assert!(ids2.contains("a1") && ids2.contains("a2"));
        // Tool results must come before any text blocks.
        if let MessageContentParam::Blocks(blocks) = msgs2[1].content().unwrap().as_ref() {
            assert!(matches!(blocks[0], ContentBlockParam::ToolResult(_)));
            assert!(matches!(blocks[1], ContentBlockParam::ToolResult(_)));
        } else {
            panic!("expected blocks");
        }
    }

    #[test]
    fn interrupted_detection_covers_user_end_assistant_and_dangling() {
        assert!(!is_interrupted_values(&[]));
        let ok = vec![
            json!({"role": "user", "content": "hi"}),
            json!({"role": "assistant", "content": [{"type": "text", "text": "hello"}]}),
        ];
        assert!(!is_interrupted_values(&ok));

        let trailing_user = vec![
            json!({"role": "assistant", "content": [{"type": "text", "text": "hello"}]}),
            json!({"role": "user", "content": "follow up"}),
        ];
        assert!(is_interrupted_values(&trailing_user));

        let trailing_tool_result = vec![
            json!({"role": "assistant", "content": [{"type": "tool_use", "id": "t1", "name": "x", "input": {}}]}),
            json!({"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t1", "content": "r"}]}),
        ];
        assert!(is_interrupted_values(&trailing_tool_result));

        let dangling = vec![
            json!({"role": "user", "content": "hi"}),
            json!({"role": "assistant", "content": [{"type": "tool_use", "id": "t1", "name": "x", "input": {}}]}),
        ];
        assert!(is_interrupted_values(&dangling));
    }

    #[test]
    fn interrupted_detection_skips_trailing_synthetic_user_messages() {
        let completed = json!({"role": "assistant", "content": [{"type": "text", "text": "all done"}]});
        let user_hi = json!({"role": "user", "content": "scan target"});

        // Tail injections after a finished assistant reply are not user interruptions (BUG-05).
        for synthetic in [
            json!({"role": "user", "content": "<task-notification>\n<task-id>b1</task-id>\n<status>completed</status>\n</task-notification>"}),
            json!({"role": "user", "content": "<subagent-message>\nupdate\n</subagent-message>"}),
            json!({"role": "user", "content": "<system-reminder>\nbackground update\n</system-reminder>"}),
            json!({"role": "user", "content": CONTINUE_PROMPT}),
            json!({"role": "user", "content": [{"type": "text", "text": "<task-notification><task-id>b2</task-id></task-notification>"}]}),
        ] {
            let history = vec![user_hi.clone(), completed.clone(), synthetic.clone()];
            assert!(
                !is_interrupted_values(&history),
                "synthetic tail must not be marked interrupted: {synthetic}"
            );
        }

        // A history containing ONLY synthetic messages has no pending user turn.
        assert!(!is_interrupted_values(&[
            json!({"role": "user", "content": "<task-notification><task-id>b1</task-id></task-notification>"})
        ]));

        // Unanswered real user text is still interrupted even with trailing CONTINUE_PROMPT.
        assert!(is_interrupted_values(&[
            user_hi.clone(),
            completed.clone(),
            json!({"role": "user", "content": "next step"}),
            json!({"role": "user", "content": CONTINUE_PROMPT}),
        ]));

        // Trailing tool_result is still interrupted (assistant never continued after tool ran).
        assert!(is_interrupted_values(&[
            user_hi.clone(),
            json!({"role": "assistant", "content": [{"type": "tool_use", "id": "t1", "name": "bash", "input": {}}]}),
            json!({"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t1", "content": "ok"}]}),
            json!({"role": "user", "content": "<task-notification><task-id>b1</task-id></task-notification>"}),
        ]));

        // Dangling tool_use followed by a system reminder is still interrupted (tool_use unanswered).
        assert!(is_interrupted_values(&[
            user_hi,
            json!({"role": "assistant", "content": [{"type": "tool_use", "id": "t9", "name": "bash", "input": {}}]}),
            json!({"role": "user", "content": "<system-reminder>reminder</system-reminder>"}),
        ]));
    }

    #[test]
    fn attachments_build_image_and_file_blocks_and_reject_traversal() {
        let root = temp_dir("att");
        let sid = "sess-att";
        let dir = root.join(sid);
        std::fs::create_dir_all(&dir).unwrap();

        let png_bytes = b"\x89PNG\r\n\x1a\nFAKEPNGDATA";
        std::fs::write(dir.join("img-1"), png_bytes).unwrap();
        std::fs::write(
            dir.join("img-1.json"),
            json!({"id":"img-1","filename":"pic.png","media_type":"image/png","kind":"image","size":png_bytes.len()}).to_string(),
        )
        .unwrap();

        let doc_bytes = b"hello pdf content";
        std::fs::write(dir.join("doc_2"), doc_bytes).unwrap();
        std::fs::write(
            dir.join("doc_2.json"),
            json!({"id":"doc_2","filename":"notes.pdf","media_type":"application/pdf","kind":"file","size":doc_bytes.len()}).to_string(),
        )
        .unwrap();

        let msg = build_user_message_with_attachments(
            &root,
            sid,
            "",
            &[
                AttachmentInput {
                    id: "img-1".into(),
                    filename: None,
                    media_type: None,
                    kind: None,
                },
                AttachmentInput {
                    id: "doc_2".into(),
                    filename: None,
                    media_type: None,
                    kind: None,
                },
            ],
        )
        .unwrap();
        let val = serde_json::to_value(&msg).unwrap();
        let blocks = val["content"].as_array().unwrap();
        assert_eq!(blocks.len(), 2);
        assert_eq!(blocks[0]["type"], "image");
        assert_eq!(blocks[0]["source"]["type"], "base64");
        assert_eq!(blocks[0]["source"]["media_type"], "image/png");
        assert_eq!(
            blocks[0]["source"]["data"],
            crate::traffic::base64_encode(png_bytes)
        );
        assert_eq!(blocks[1]["type"], "text");
        assert!(blocks[1]["text"].as_str().unwrap().starts_with("请查看附件"));
        assert!(blocks[1]["text"].as_str().unwrap().contains("notes.pdf"));
        assert!(blocks[1]["text"].as_str().unwrap().contains("file_read"));

        // Traversal ids rejected.
        for bad in ["../x", "a/b", "a\\b", "a.b", "", "a b"] {
            let err = build_user_message_with_attachments(
                &root,
                sid,
                "hi",
                &[AttachmentInput {
                    id: bad.to_string(),
                    filename: None,
                    media_type: None,
                    kind: None,
                }],
            )
            .unwrap_err();
            assert_eq!(err, "invalid attachment id", "bad id {bad:?}");
        }

        // Missing file rejected.
        let err = build_user_message_with_attachments(
            &root,
            sid,
            "hi",
            &[AttachmentInput {
                id: "missing-id".to_string(),
                filename: None,
                media_type: None,
                kind: None,
            }],
        )
        .unwrap_err();
        assert_eq!(err, "attachment not found: missing-id");

        // Searchable text never leaks image base64.
        let raw: Value = serde_json::from_value(val).unwrap();
        let search_text = searchable_text_from_value(&raw);
        assert!(!search_text.contains(&crate::traffic::base64_encode(png_bytes)));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn inline_images_use_magic_sniffed_mime_and_degrade_nonstandard_or_fake_images() {
        let root = temp_dir("img-sniff");
        let sid = "sess-img-sniff";
        let dir = root.join(sid);
        std::fs::create_dir_all(&dir).unwrap();

        let write_att = |id: &str, filename: &str, media_type: &str, kind: &str, bytes: &[u8]| {
            std::fs::write(dir.join(id), bytes).unwrap();
            std::fs::write(
                dir.join(format!("{id}.json")),
                json!({"id": id, "filename": filename, "media_type": media_type, "kind": kind, "size": bytes.len()})
                    .to_string(),
            )
            .unwrap();
            AttachmentInput {
                id: id.to_string(),
                filename: Some(filename.to_string()),
                media_type: Some(media_type.to_string()),
                kind: Some(kind.to_string()),
            }
        };

        // Magic-mismatch metadata must be overridden by sniffed MIME (PNG metadata, JPEG bytes).
        let jpeg_bytes = b"\xFF\xD8\xFF\xE0\x00\x10JFIF\x00\x01\x01\x00\x00\x01";
        let att_jpeg = write_att("att-jpg", "renamed.png", "image/png", "image", jpeg_bytes);
        let msg = build_user_message_with_attachments(&root, sid, "看图", &[att_jpeg]).unwrap();
        let val = serde_json::to_value(&msg).unwrap();
        let blocks = val["content"].as_array().unwrap();
        assert_eq!(blocks[0]["type"], "image");
        assert_eq!(blocks[0]["source"]["media_type"], "image/jpeg");
        assert_eq!(blocks[0]["source"]["data"], crate::traffic::base64_encode(jpeg_bytes));

        // GIF87a / GIF89a & WebP magic sniffing.
        let gif_bytes = b"GIF89a\x01\x00\x01\x00\x00\x00\x00;";
        let att_gif = write_att("att-gif", "anim.bin", "application/octet-stream", "image", gif_bytes);
        let webp_bytes = b"RIFF\x14\x00\x00\x00WEBPVP8 \x08\x00\x00\x00";
        let att_webp = write_att("att-webp", "pic.webp", "image/webp", "image", webp_bytes);
        let msg = build_user_message_with_attachments(&root, sid, "两图", &[att_gif, att_webp]).unwrap();
        let val = serde_json::to_value(&msg).unwrap();
        let blocks = val["content"].as_array().unwrap();
        assert_eq!(blocks.len(), 3);
        assert_eq!(blocks[0]["source"]["media_type"], "image/gif");
        assert_eq!(blocks[1]["source"]["media_type"], "image/webp");

        // Non-standard / truncated / fake images degrade to path notes, never inline image blocks.
        let ico_bytes = b"\x00\x00\x01\x00\x01\x00\x10\x10\x00\x00\x01\x00";
        let att_ico = write_att("att-ico", "favicon.ico", "image/x-icon", "image", ico_bytes);
        let svg_bytes = b"<svg xmlns=\"http://www.w3.org/2000/svg\"><script>alert(1)</script></svg>";
        let att_svg = write_att("att-svg", "icon.svg", "image/svg+xml", "image", svg_bytes);
        let bmp_bytes = b"BM\x3a\x00\x00\x00\x00\x00\x00\x00";
        let att_bmp = write_att("att-bmp", "a.bmp", "image/bmp", "image", bmp_bytes);
        let fake_png = b"this is just plain text pretending to be a png";
        let att_fake = write_att("att-fake", "evil.png", "image/png", "image", fake_png);
        let att_short = write_att("att-short", "tiny.png", "image/png", "image", b"\x89PNG");

        let msg = build_user_message_with_attachments(
            &root,
            sid,
            "检查这些文件",
            &[att_ico, att_svg, att_bmp, att_fake, att_short],
        )
        .expect("non-image files must not error");
        let val = serde_json::to_value(&msg).unwrap();
        let blocks = val["content"].as_array().unwrap();
        assert_eq!(blocks.len(), 1, "only a text block expected: {val}");
        assert_eq!(blocks[0]["type"], "text");
        let text = blocks[0]["text"].as_str().unwrap();
        for name in ["favicon.ico", "icon.svg", "a.bmp", "evil.png", "tiny.png"] {
            assert!(text.contains(name), "missing {name} in note: {text}");
        }
        assert!(text.contains("file_read"));
        assert!(text.contains("未作为内嵌图片处理"));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn record_last_context_tokens_persists_and_clears() {
        let dir = temp_dir("context-tokens");
        let sid = "s-ctx-1";
        let meta = SessionMeta::fresh(sid, "ctx", "/tmp/project");
        save(&dir, &meta).unwrap();
        assert_eq!(load(&dir, sid).unwrap().last_context_tokens, None);

        record_last_context_tokens(&dir, sid, Some(123_456));
        assert_eq!(load(&dir, sid).unwrap().last_context_tokens, Some(123_456));
        // The title/cwd/mode fields are preserved.
        let loaded = load(&dir, sid).unwrap();
        assert_eq!(loaded.title, "ctx");
        assert_eq!(loaded.cwd, "/tmp/project");

        // Autocompact clears the value; the writer removes it from disk as well.
        record_last_context_tokens(&dir, sid, None);
        assert_eq!(load(&dir, sid).unwrap().last_context_tokens, None);

        // Missing/malformed meta or invalid ids are silently ignored.
        record_last_context_tokens(&dir, "missing-session", Some(10));
        record_last_context_tokens(&dir, "../evil", Some(10));
        assert!(load(&dir, "missing-session").is_none());

        // Older meta files without the field still load with None.
        std::fs::write(meta_path(&dir, sid), json!({"id": sid, "title": "old"}).to_string()).unwrap();
        assert_eq!(load(&dir, sid).unwrap().last_context_tokens, None);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn record_last_context_tokens_preserves_concurrent_rename() {
        let dir = temp_dir("context-tokens-race");
        let sid = "s-ctx-race";
        save(&dir, &SessionMeta::fresh(sid, "original", "/tmp/project")).unwrap();

        let (locked_tx, locked_rx) = std::sync::mpsc::channel::<()>();
        let (go_tx, go_rx) = std::sync::mpsc::channel::<()>();
        let rename_dir = dir.clone();
        let renamer = std::thread::spawn(move || {
            // Simulate a manual rename that loads the metadata, then writes it back while
            // holding the shared meta-I/O lock.
            let _guard = crate::web::lock_meta_io();
            let mut meta = load(&rename_dir, sid).unwrap();
            meta.title = "renamed by user".to_string();
            meta.custom_title = true;
            locked_tx.send(()).unwrap();
            go_rx.recv().unwrap();
            save(&rename_dir, &meta).unwrap();
        });
        locked_rx.recv().unwrap();

        let write_dir = dir.clone();
        let (started_tx, started_rx) = std::sync::mpsc::channel::<()>();
        let writer = std::thread::spawn(move || {
            started_tx.send(()).unwrap();
            record_last_context_tokens(&write_dir, sid, Some(777));
        });
        started_rx.recv().unwrap();
        // Give the context-token writer a chance to run while the rename still holds the lock;
        // if the writer ignored the shared lock it would save first and the stale rename
        // snapshot would then wipe `last_context_tokens` back to None.
        std::thread::sleep(std::time::Duration::from_millis(100));
        go_tx.send(()).unwrap();
        renamer.join().unwrap();
        writer.join().unwrap();

        let meta = load(&dir, sid).unwrap();
        assert_eq!(meta.title, "renamed by user");
        assert!(meta.custom_title);
        assert_eq!(meta.last_context_tokens, Some(777));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn write_atomic_failure_keeps_existing_file_and_cleans_temp() {
        let dir = temp_dir("write-atomic-failure");
        let path = dir.join("session.meta.json");
        std::fs::write(&path, b"old-content").unwrap();

        let err = write_atomic_with(&path, b"new-content", |_from, _to| {
            Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, "rename denied"))
        })
        .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);

        // The previous destination content must be left untouched (never deleted first).
        assert_eq!(std::fs::read(&path).unwrap(), b"old-content");
        let leftovers: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.contains(".tmp"))
            .collect();
        assert!(leftovers.is_empty(), "temp files must be cleaned up: {leftovers:?}");

        // A successful write replaces the destination and leaves no temp debris.
        write_atomic(&path, b"fresh-content").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"fresh-content");
        let leftovers: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.contains(".tmp"))
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn scope_round_trips_and_legacy_meta_without_scope_loads() {
        let dir = temp_dir("session-meta-scope");
        let sid = "s-scope-meta";
        let scope = crate::scope::ScopePolicy {
            domains: vec!["example.com".into()],
            cidrs: vec!["10.0.0.0/8".into()],
            ports: vec![443],
            ..crate::scope::ScopePolicy::default()
        };
        let mut meta = SessionMeta::fresh(sid, "scoped", "/tmp/project");
        assert_eq!(meta.scope, None, "fresh meta has no scope override");
        meta.scope = Some(scope.clone());
        save(&dir, &meta).unwrap();

        let loaded = load(&dir, sid).expect("meta loads");
        assert_eq!(loaded.scope.as_ref(), Some(&scope));

        // Old meta JSON without a `scope` key loads with scope = None.
        let legacy = json!({
            "id": "legacy-scope",
            "title": "old",
            "custom_title": false,
            "title_auto": true,
            "title_user_messages": 0,
            "cwd": "/tmp/project",
            "created_at_ms": 1,
            "updated_at_ms": 2
        });
        std::fs::write(meta_path(&dir, "legacy-scope"), serde_json::to_vec(&legacy).unwrap()).unwrap();
        let legacy_loaded = load(&dir, "legacy-scope").expect("legacy meta loads");
        assert_eq!(legacy_loaded.scope, None);

        // A None scope is omitted from the serialized JSON.
        let plain = SessionMeta::fresh("plain-scope", "plain", "/tmp/project");
        save(&dir, &plain).unwrap();
        let raw = std::fs::read_to_string(meta_path(&dir, "plain-scope")).unwrap();
        assert!(!raw.contains("\"scope\""), "None scope should be skipped: {raw}");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
