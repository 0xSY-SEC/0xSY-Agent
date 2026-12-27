//! `blackboard` — the session-wide shared findings board for the main agent and every
//! subagent (synchronous, background and fork workers).
//!
//! Agents check the board before starting work (`list` / `search` / `read`) and `post` hosts,
//! credentials, vulnerabilities, flags, file paths, reusable commands and phase conclusions
//! under stable keys so other agents of the same session can reuse them instead of repeating
//! the work. Posting an existing key updates that entry in place.
//!
//! Every call resolves the owning session from [`ToolContext::parent_agent`] (the same source
//! as `update_topology`) and persists to `<session_dir>/<session_id>.blackboard.json` through
//! [`crate::blackboard`], holding the process-wide blackboard lock across load → mutate → save.

use crate::blackboard::{self, Blackboard, BlackboardEntry, BlackboardKind, BLACKBOARD_KIND_LIST};
use crate::tools::contract::{Tool, ToolContext, ToolError, ToolResult};
use async_trait::async_trait;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

/// Model-facing name of the tool.
pub const BLACKBOARD_TOOL_NAME: &str = "blackboard";

const ACTION_LIST: &str = "post, read, list, search, delete, clear";
const DEFAULT_LIST_LIMIT: usize = 50;
const MAX_LIST_LIMIT: usize = 200;
const PREVIEW_CHARS: usize = 300;

/// Built-in `blackboard` tool. Available to the main agent and all subagents of a session.
pub struct BlackboardTool;

impl BlackboardTool {
    pub fn new() -> Self {
        Self
    }
}

impl Default for BlackboardTool {
    fn default() -> Self {
        Self::new()
    }
}

/// Resolve `(session_dir, session_id)` for the calling agent's session. Subagents inherit the
/// root session's `session_dir` / `session_id`, so every agent of the session shares one board.
fn persistence_target(ctx: &ToolContext) -> Option<(PathBuf, String)> {
    let parent = ctx.parent_agent.as_ref()?;
    if parent.session_dir.as_os_str().is_empty() {
        return None;
    }
    let session_id = if parent.session_id.trim().is_empty() {
        ctx.session_id.clone().unwrap_or_default()
    } else {
        parent.session_id.clone()
    };
    let session_id = session_id.trim().to_string();
    if session_id.is_empty() {
        None
    } else {
        Some((parent.session_dir.clone(), session_id))
    }
}

/// Author identity: the caller's `caller_id` (`"main"` for the main agent, the agent id for a
/// subagent); blank/missing becomes `"unknown"`, capped at [`blackboard::MAX_AUTHOR_CHARS`].
fn author_from_ctx(ctx: &ToolContext) -> String {
    let raw = ctx.caller_id.as_deref().map(str::trim).unwrap_or("");
    let author = if raw.is_empty() { "unknown" } else { raw };
    author.chars().take(blackboard::MAX_AUTHOR_CHARS).collect()
}

/// Whether the caller is the main agent (same rule as `update_plan`).
fn caller_is_main(ctx: &ToolContext) -> bool {
    let depth = ctx
        .parent_agent
        .as_ref()
        .map(|parent| parent.agent_depth)
        .unwrap_or(0);
    let caller_is_main = ctx
        .caller_id
        .as_deref()
        .map(str::trim)
        .is_none_or(|id| id.is_empty() || id == "main");
    depth == 0 && caller_is_main
}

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

/// Collapse whitespace/newlines and truncate for a compact one-line preview.
fn preview_text(text: &str, max_chars: usize) -> String {
    let normalized = text.split_whitespace().collect::<Vec<_>>().join(" ");
    truncate_chars(&normalized, max_chars)
}

fn required_key(input: &Value, action: &str) -> Result<String, String> {
    match input.get("key") {
        Some(Value::String(raw)) => blackboard::validate_key(raw),
        Some(Value::Null) | None => Err(format!("`key` is required for `{action}`")),
        Some(other) => Err(format!("`key` must be a string, got {other}")),
    }
}

fn parse_limit(input: &Value) -> Result<usize, String> {
    match input.get("limit") {
        None | Some(Value::Null) => Ok(DEFAULT_LIST_LIMIT),
        Some(value) => {
            let raw = value
                .as_u64()
                .ok_or_else(|| format!("`limit` must be a positive integer, got {value}"))?;
            if raw == 0 {
                return Err("`limit` must be at least 1".to_string());
            }
            Ok(usize::try_from(raw).unwrap_or(usize::MAX).min(MAX_LIST_LIMIT))
        }
    }
}

fn parse_bool(input: &Value, field: &str) -> Result<bool, String> {
    match input.get(field) {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(value)) => Ok(*value),
        Some(other) => Err(format!("`{field}` must be a boolean, got {other}")),
    }
}

fn parse_since_version(input: &Value) -> Result<Option<u64>, String> {
    match input.get("since_version") {
        None | Some(Value::Null) => Ok(None),
        Some(value) => value
            .as_u64()
            .map(Some)
            .ok_or_else(|| format!("`since_version` must be a non-negative integer, got {value}")),
    }
}

fn parse_kind_filter(input: &Value) -> Result<Option<BlackboardKind>, String> {
    match input.get("kind") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(raw)) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Ok(None);
            }
            BlackboardKind::parse(trimmed).map(Some).ok_or_else(|| {
                format!(
                    "invalid `kind` `{trimmed}` (allowed: {BLACKBOARD_KIND_LIST}; common aliases are accepted)"
                )
            })
        }
        Some(other) => Err(format!("`kind` must be a string, got {other}")),
    }
}

fn format_entry(entry: &BlackboardEntry, full: bool) -> String {
    let tags = if entry.tags.is_empty() {
        "-".to_string()
    } else {
        entry.tags.join(", ")
    };
    let mut out = format!(
        "- `{}` · {} · {} · by {} · updated_at_ms={} · tags={}",
        entry.key,
        entry.kind.as_str(),
        entry.title,
        entry.author,
        entry.updated_at_ms,
        tags
    );
    let chars = entry.content.chars().count();
    if full {
        out.push_str(&format!("\n  内容（{chars} 字符）:\n{}\n", entry.content));
    } else {
        out.push_str(&format!(
            "\n  预览: {}（共 {chars} 字符，用 `read` 查看完整内容）",
            preview_text(&entry.content, PREVIEW_CHARS)
        ));
    }
    out
}

fn entry_matches(entry: &BlackboardEntry, needle_lower: &str) -> bool {
    entry.key.to_lowercase().contains(needle_lower)
        || entry.title.to_lowercase().contains(needle_lower)
        || entry.content.to_lowercase().contains(needle_lower)
        || entry.kind.as_str().contains(needle_lower)
        || entry
            .tags
            .iter()
            .any(|tag| tag.to_lowercase().contains(needle_lower))
}

fn persist_board(session_dir: &Path, session_id: &str, board: &Blackboard) -> Result<(), String> {
    // Serialize with session deletion (which removes session files under the shared metadata
    // IO lock) and refuse to recreate an orphan blackboard for a session that was deleted while
    // this mutation was in flight.
    let _guard = crate::web::lock_meta_io();
    if crate::session::session_looks_deleted(session_dir, session_id) {
        return Err(format!(
            "session `{session_id}` was deleted; blackboard write aborted"
        ));
    }
    blackboard::save_blackboard(session_dir, session_id, board)
        .map_err(|err| format!("failed to save blackboard: {err}"))
}

fn handle_post(
    board: &mut Blackboard,
    input: &Value,
    session_dir: &Path,
    session_id: &str,
    author: &str,
) -> ToolResult {
    let post = match blackboard::parse_post_input(input) {
        Ok(post) => post,
        Err(err) => return ToolResult::error(format!("invalid blackboard post: {err}")),
    };
    let entry = match blackboard::post_entry(board, post, author, blackboard::now_ms()) {
        Ok(entry) => entry,
        Err(err) => return ToolResult::error(format!("blackboard post failed: {err}")),
    };
    if let Err(err) = persist_board(session_dir, session_id, board) {
        tracing::warn!(session_id, %err, "failed to persist session blackboard");
        return ToolResult::error(err);
    }
    let updated = entry.updated_by.is_some();
    let total = board.entries.len();
    let verb = if updated { "已更新黑板" } else { "已写入黑板" };
    let mut out = format!(
        "{verb}：{}（{}，version {}，共 {} 条）",
        entry.key,
        entry.kind.as_str(),
        board.version,
        total
    );
    out.push_str(&format!("\n- 标题: {}", entry.title));
    out.push_str(&format!("\n- 作者: {}", entry.author));
    if let Some(by) = &entry.updated_by {
        out.push_str(&format!("（最后编辑: {by}）"));
    }
    if !entry.tags.is_empty() {
        out.push_str(&format!("\n- 标签: {}", entry.tags.join(", ")));
    }
    let chars = entry.content.chars().count();
    out.push_str(&format!(
        "\n- 内容（{chars} 字符）: {}",
        preview_text(&entry.content, PREVIEW_CHARS)
    ));
    out.push_str(&format!(
        "\n其他 Agent 可用 `blackboard` 的 `read` 或 `search` 获取完整内容（key: `{}`）。",
        entry.key
    ));
    ToolResult::ok(out).with_summary(format!("黑板 {}", entry.key))
}

fn handle_read(board: &Blackboard, input: &Value) -> ToolResult {
    let key = match required_key(input, "read") {
        Ok(key) => key,
        Err(err) => return ToolResult::error(err),
    };
    let Some(entry) = blackboard::find_entry(board, &key) else {
        return ToolResult::error(format!(
            "黑板中没有 key `{key}`（当前共 {} 条，version {}）。可用 `blackboard` 的 `list` 或 `search` 查看已有条目。",
            board.entries.len(),
            board.version
        ));
    };
    let mut out = format!("黑板条目：{}\n", entry.key);
    out.push_str(&format!("- 标题: {}\n", entry.title));
    out.push_str(&format!("- 类型: {}\n", entry.kind.as_str()));
    out.push_str(&format!("- 作者: {}", entry.author));
    if let Some(by) = &entry.updated_by {
        out.push_str(&format!("（最后编辑: {by}）"));
    }
    out.push('\n');
    out.push_str(&format!("- 创建时间: {} ms\n", entry.created_at_ms));
    out.push_str(&format!("- 更新时间: {} ms\n", entry.updated_at_ms));
    if entry.tags.is_empty() {
        out.push_str("- 标签: -\n");
    } else {
        out.push_str(&format!("- 标签: {}\n", entry.tags.join(", ")));
    }
    out.push_str(&format!(
        "- 内容（{} 字符）:\n---\n{}\n---\n",
        entry.content.chars().count(),
        entry.content
    ));
    out.push_str(&format!("（version {}，共 {} 条）", board.version, board.entries.len()));
    ToolResult::ok(out).with_summary(format!("黑板 {}", entry.key))
}

fn handle_list(board: &Blackboard, input: &Value) -> ToolResult {
    let kind_filter = match parse_kind_filter(input) {
        Ok(kind) => kind,
        Err(err) => return ToolResult::error(err),
    };
    let limit = match parse_limit(input) {
        Ok(limit) => limit,
        Err(err) => return ToolResult::error(err),
    };
    let full = match parse_bool(input, "full") {
        Ok(full) => full,
        Err(err) => return ToolResult::error(err),
    };
    let since_version = match parse_since_version(input) {
        Ok(since) => since,
        Err(err) => return ToolResult::error(err),
    };
    if let Some(since) = since_version
        && since >= board.version
    {
        return ToolResult::ok(format!("黑板无变化（version {}）", board.version))
            .with_summary(format!("黑板 {} 条（无变化）", board.entries.len()));
    }

    let total = board.entries.len();
    if total == 0 {
        return ToolResult::ok(format!(
            "黑板为空（version {}）。用 `post` 写入第一条共享发现（如 host/credential/vuln/flag/finding）。",
            board.version
        ))
        .with_summary("黑板 0 条");
    }
    let mut entries: Vec<&BlackboardEntry> = board
        .entries
        .iter()
        .filter(|entry| kind_filter.is_none_or(|kind| entry.kind == kind))
        .collect();
    entries.sort_by(|a, b| b.updated_at_ms.cmp(&a.updated_at_ms));
    let matched = entries.len();
    if matched == 0 {
        let kind = kind_filter.map(BlackboardKind::as_str).unwrap_or("");
        return ToolResult::ok(format!(
            "黑板中没有 kind `{kind}` 的条目（共 {total} 条，version {}）。",
            board.version
        ))
        .with_summary("黑板 0 条");
    }
    let shown = matched.min(limit);
    let mut out = match kind_filter {
        Some(kind) => format!(
            "黑板（version {}，共 {total} 条，kind={}，显示 {shown}/{matched} 条）:\n",
            board.version,
            kind.as_str()
        ),
        None => format!(
            "黑板（version {}，共 {total} 条，显示 {shown}/{matched} 条）:\n",
            board.version
        ),
    };
    for (index, entry) in entries.iter().take(limit).enumerate() {
        if index > 0 {
            out.push('\n');
        }
        out.push_str(&format_entry(entry, full));
    }
    if matched > shown {
        out.push_str(&format!(
            "\n…还有 {} 条未显示；用更大的 `limit` 或 `search`/`read` 查看。",
            matched - shown
        ));
    }
    ToolResult::ok(out).with_summary(format!("黑板 {matched} 条"))
}

fn handle_search(board: &Blackboard, input: &Value) -> ToolResult {
    let query = match input.get("query") {
        Some(Value::String(raw)) => raw.trim().to_string(),
        Some(other) => {
            return ToolResult::error(format!("`query` must be a non-empty string, got {other}"));
        }
        None => return ToolResult::error("`query` is required for `search`"),
    };
    if query.is_empty() {
        return ToolResult::error("`query` must not be empty");
    }
    let kind_filter = match parse_kind_filter(input) {
        Ok(kind) => kind,
        Err(err) => return ToolResult::error(err),
    };
    let limit = match parse_limit(input) {
        Ok(limit) => limit,
        Err(err) => return ToolResult::error(err),
    };
    let full = match parse_bool(input, "full") {
        Ok(full) => full,
        Err(err) => return ToolResult::error(err),
    };

    let needle = query.to_lowercase();
    let total = board.entries.len();
    let mut hits: Vec<&BlackboardEntry> = board
        .entries
        .iter()
        .filter(|entry| kind_filter.is_none_or(|kind| entry.kind == kind))
        .filter(|entry| entry_matches(entry, &needle))
        .collect();
    hits.sort_by(|a, b| b.updated_at_ms.cmp(&a.updated_at_ms));
    let matched = hits.len();
    if matched == 0 {
        return ToolResult::ok(format!(
            "黑板中没有匹配 `{query}` 的条目（共 {total} 条，version {}）。",
            board.version
        ))
        .with_summary(format!("搜索 {query} → 0 条"));
    }
    let shown = matched.min(limit);
    let mut out = format!(
        "搜索 `{query}` 命中 {matched} 条（共 {total} 条，version {}，显示 {shown}/{matched} 条）:\n",
        board.version
    );
    for (index, entry) in hits.iter().take(limit).enumerate() {
        if index > 0 {
            out.push('\n');
        }
        out.push_str(&format_entry(entry, full));
    }
    if matched > shown {
        out.push_str(&format!(
            "\n…还有 {} 条未显示；用更大的 `limit` 查看。",
            matched - shown
        ));
    }
    ToolResult::ok(out).with_summary(format!("搜索 {query} → {matched} 条"))
}

fn handle_delete(
    board: &mut Blackboard,
    input: &Value,
    session_dir: &Path,
    session_id: &str,
) -> ToolResult {
    let key = match required_key(input, "delete") {
        Ok(key) => key,
        Err(err) => return ToolResult::error(err),
    };
    let removed = match blackboard::delete_entry(board, &key, blackboard::now_ms()) {
        Ok(removed) => removed,
        Err(err) => return ToolResult::error(err),
    };
    if let Err(err) = persist_board(session_dir, session_id, board) {
        tracing::warn!(session_id, %err, "failed to persist session blackboard");
        return ToolResult::error(err);
    }
    ToolResult::ok(format!(
        "已删除黑板条目：{}（version {}，剩余 {} 条）",
        removed.key,
        board.version,
        board.entries.len()
    ))
    .with_summary(format!("删除黑板 {}", removed.key))
}

fn handle_clear(
    board: &mut Blackboard,
    session_dir: &Path,
    session_id: &str,
    is_main: bool,
) -> ToolResult {
    if !is_main {
        return ToolResult::error(
            "`blackboard` 的 `clear` 仅主 Agent 可用；子 Agent 请用 `delete` 删除不需要的条目。",
        );
    }
    let removed = board.entries.len();
    blackboard::clear_board(board, blackboard::now_ms());
    if let Err(err) = persist_board(session_dir, session_id, board) {
        tracing::warn!(session_id, %err, "failed to persist session blackboard");
        return ToolResult::error(err);
    }
    ToolResult::ok(format!(
        "黑板已清空（删除 {removed} 条，version {}）。",
        board.version
    ))
    .with_summary("黑板已清空")
}

fn handle_action(
    action: &str,
    input: &Value,
    session_dir: &Path,
    session_id: &str,
    author: &str,
    is_main: bool,
) -> ToolResult {
    let mut board = blackboard::load_blackboard(session_dir, session_id);
    match action {
        "post" => handle_post(&mut board, input, session_dir, session_id, author),
        "read" => handle_read(&board, input),
        "list" => handle_list(&board, input),
        "search" => handle_search(&board, input),
        "delete" => handle_delete(&mut board, input, session_dir, session_id),
        "clear" => handle_clear(&mut board, session_dir, session_id, is_main),
        other => ToolResult::error(format!("invalid action `{other}` (allowed: {ACTION_LIST})")),
    }
}

#[async_trait]
impl Tool for BlackboardTool {
    fn name(&self) -> &str {
        BLACKBOARD_TOOL_NAME
    }

    fn description(&self) -> &str {
        "Session-wide shared blackboard for the main agent and all subagents of this session (synchronous, background and fork workers). Before starting a subtask, call `list` / `search` / `read` to check findings other agents already recorded (hosts, credentials, vulnerabilities, flags, file paths, results) so you do not repeat their work. After discovering anything useful to others — a new host, credential, vulnerability, flag, file path, reusable command or phase conclusion — `post` it with a stable `key` (e.g. `host:192.168.111.10`, `cred:mhtlv1`, `finding:<url>`, `flag:flag.txt`) and concise evidence, paths and commands; posting the same key again updates the existing entry (omitted fields are preserved). Subagents must write useful results to the blackboard instead of leaving them only in their final reply. Actions: `post` (create/update an entry; `content` required for new entries), `read` (full entry by `key`), `list` (summaries, optional `kind` filter, `limit`, `full`, `since_version` polling), `search` (case-insensitive match on key/title/content/tags/kind), `delete` (remove by `key`), `clear` (main agent only). Keys are case-sensitive and at most 120 chars; content at most 20000 chars."
    }

    fn input_schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["post", "read", "list", "search", "delete", "clear"],
                    "description": "Operation to perform on the session blackboard: `post` create/update an entry, `read` one entry by key, `list` summaries, `search` entries, `delete` one entry, `clear` the whole board (main agent only)."
                },
                "key": {
                    "type": "string",
                    "description": "Stable entry key (max 120 chars, no control characters), e.g. `host:192.168.111.10`, `cred:mhtlv1`, `finding:url-...`, `flag:flag.txt`. Required for `read` and `delete`; optional for `post` (omitted -> generated from `title` or the first content line; posting an existing key updates that entry)."
                },
                "title": {
                    "type": "string",
                    "description": "Short human-readable title (max 200 chars; defaults to the key when creating an entry; omitted on update preserves the old title)."
                },
                "content": {
                    "type": "string",
                    "description": "Full entry content: findings, evidence, file paths, commands, reproduction steps, links (max 20000 chars). Required when creating a new entry; posting an existing key without `content` preserves the old content. If content is larger, split it into multiple entries or write a file and reference its path."
                },
                "kind": {
                    "type": "string",
                    "enum": ["note", "finding", "host", "credential", "vuln", "flag", "task", "other"],
                    "description": "Entry kind (default `note`; common aliases such as hostname/asset, creds/hash/token/ticket, vulnerability/issue, result/conclusion, todo/plan are accepted). For `list`/`search`, filters by kind."
                },
                "tags": {
                    "type": "array",
                    "items": { "type": "string" },
                    "description": "Optional tags (max 12, each truncated to 40 chars; array of strings or a comma/newline separated string)."
                },
                "query": {
                    "type": "string",
                    "description": "Case-insensitive search query matched against key, title, content, tags and kind. Required for `search`."
                },
                "limit": {
                    "type": "integer",
                    "description": "Maximum entries returned by `list` or `search` (default 50, max 200)."
                },
                "full": {
                    "type": "boolean",
                    "description": "For `list`/`search`: include each entry's full content instead of a truncated preview (default false)."
                },
                "since_version": {
                    "type": "integer",
                    "description": "For `list`: when the current board version is <= this value, return a short `黑板无变化（version N）` reply instead of the listing (useful for polling)."
                }
            },
            "required": ["action"]
        })
    }

    /// Reads (`list` / `read` / `search`) are auto-allowed in the default permission mode;
    /// writes (`post` / `delete` / `clear`) follow normal write permission rules.
    fn is_read_only(&self, input: &Value) -> bool {
        matches!(
            input.get("action").and_then(Value::as_str),
            Some("list" | "read" | "search")
        )
    }

    /// Reads may run concurrently; writes are serialized by the tool itself and the
    /// process-wide blackboard lock in [`crate::blackboard`].
    fn is_concurrency_safe(&self, input: &Value) -> bool {
        self.is_read_only(input)
    }

    async fn call(&self, input: Value, ctx: &ToolContext) -> Result<ToolResult, ToolError> {
        let Some(object) = input.as_object() else {
            return Ok(ToolResult::error(
                "invalid blackboard input: expected a JSON object with an `action`",
            ));
        };
        let action = match object.get("action") {
            Some(Value::String(raw)) => raw.trim().to_ascii_lowercase(),
            Some(Value::Null) | None => {
                return Ok(ToolResult::error(format!(
                    "invalid blackboard input: `action` is required (allowed: {ACTION_LIST})"
                )));
            }
            Some(other) => {
                return Ok(ToolResult::error(format!(
                    "invalid blackboard input: `action` must be a string (allowed: {ACTION_LIST}), got {other}"
                )));
            }
        };
        if !matches!(
            action.as_str(),
            "post" | "read" | "list" | "search" | "delete" | "clear"
        ) {
            return Ok(ToolResult::error(format!(
                "invalid action `{action}` (allowed: {ACTION_LIST})"
            )));
        }

        let Some((session_dir, session_id)) = persistence_target(ctx) else {
            return Ok(ToolResult::error("blackboard is unavailable outside a session"));
        };
        if blackboard::blackboard_path(&session_dir, &session_id).is_none() {
            return Ok(ToolResult::error(format!(
                "blackboard is unavailable: invalid session id `{session_id}`"
            )));
        }

        let author = author_from_ctx(ctx);
        let is_main = caller_is_main(ctx);
        let read_only = matches!(action.as_str(), "read" | "list" | "search");
        // Run the blocking load / mutate / save work on Tokio's blocking pool. Reads rely on
        // atomic file replacement for consistency and take no lock; writes serialize only with
        // other writes of the same session.
        let join = tokio::task::spawn_blocking(move || {
            if read_only {
                handle_action(&action, &input, &session_dir, &session_id, &author, is_main)
            } else {
                blackboard::with_session_blackboard_lock(&session_dir, &session_id, || {
                    handle_action(&action, &input, &session_dir, &session_id, &author, is_main)
                })
            }
        });
        match join.await {
            Ok(result) => Ok(result),
            Err(err) => {
                tracing::warn!(%err, "blackboard blocking task failed");
                Ok(ToolResult::error(format!("blackboard operation failed: {err}")))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agents::registry::AgentRegistry;
    use crate::agents::runtime::ParentAgentState;
    use crate::agents::testing::{ScriptedProvider, TempDir, parent_context};
    use crate::tools::registry::ToolRegistry;
    use serde_json::json;
    use std::path::Path;
    use std::sync::Arc;

    fn base_ctx(caller: Option<&str>, parent: Option<Arc<ParentAgentState>>) -> ToolContext {
        ToolContext {
            caller_id: caller.map(str::to_string),
            session_id: Some("sess-1".into()),
            project_id: None,
            cwd: PathBuf::from("."),
            bash_timeout_ms: 1_000,
            max_result_size_chars: 30_000,
            tool_output_dir: std::env::temp_dir(),
            parent_agent: parent,
            parent_tool_use_id: None,
            subagent_event_tx: None,
            skills: None,
            tasks: None,
            tools: None,
            traffic: None,
        }
    }

    fn parent_state(dir: &Path, session_id: &str, depth: u32) -> Arc<ParentAgentState> {
        let provider = Arc::new(ScriptedProvider::new(Vec::new()));
        let agents = AgentRegistry::with_user_dir(dir, None);
        let mut parent = parent_context(provider, ToolRegistry::new(), dir, agents);
        parent.session_id = session_id.to_string();
        parent.session_dir = dir.join("sessions");
        parent.agent_depth = depth;
        Arc::new(ParentAgentState::from_context(&parent))
    }

    fn session_dir(dir: &Path) -> PathBuf {
        dir.join("sessions")
    }

    #[test]
    fn blackboard_schema_and_flags() {
        let tool = BlackboardTool::new();
        assert_eq!(tool.name(), BLACKBOARD_TOOL_NAME);
        assert_eq!(tool.name(), "blackboard");
        assert!(!tool.should_defer());
        assert!(tool.description().contains("blackboard"));
        assert!(tool.description().contains("subagent"));
        assert!(tool.description().contains("post"));
        assert!(tool.description().contains("host:192.168.111.10"));
        assert!(tool.description().contains("cred:mhtlv1"));
        assert!(tool.description().contains("main agent only"));

        let schema = tool.input_schema();
        assert_eq!(schema["type"], "object");
        assert_eq!(schema["required"], json!(["action"]));
        assert_eq!(
            schema["properties"]["action"]["enum"],
            json!(["post", "read", "list", "search", "delete", "clear"])
        );
        assert_eq!(
            schema["properties"]["kind"]["enum"],
            json!(["note", "finding", "host", "credential", "vuln", "flag", "task", "other"])
        );
        for key in [
            "action",
            "key",
            "title",
            "content",
            "kind",
            "tags",
            "query",
            "limit",
            "full",
            "since_version",
        ] {
            assert!(schema["properties"].get(key).is_some(), "schema missing {key}");
        }
        assert_eq!(schema["properties"]["tags"]["type"], "array");
        assert_eq!(schema["properties"]["tags"]["items"]["type"], "string");
        assert_eq!(schema["properties"]["limit"]["type"], "integer");
        assert_eq!(schema["properties"]["full"]["type"], "boolean");
        assert_eq!(schema["properties"]["since_version"]["type"], "integer");

        for action in ["list", "read", "search"] {
            let input = json!({"action": action});
            assert!(tool.is_read_only(&input), "{action} should be read-only");
            assert!(tool.is_concurrency_safe(&input), "{action} should be concurrency-safe");
        }
        for action in ["post", "delete", "clear"] {
            let input = json!({"action": action});
            assert!(!tool.is_read_only(&input), "{action} should not be read-only");
            assert!(!tool.is_concurrency_safe(&input), "{action} should not be concurrency-safe");
        }
        assert!(!tool.is_read_only(&json!({})));
        assert!(!tool.is_concurrency_safe(&json!({})));
    }

    #[tokio::test]
    async fn post_read_list_search_delete_round_trip() {
        let dir = TempDir::new("blackboard-tool");
        let parent = parent_state(dir.path(), "sess-1", 0);
        let tool = BlackboardTool::new();
        let ctx = base_ctx(Some("main"), Some(Arc::clone(&parent)));

        // Empty board.
        let result = tool.call(json!({"action": "list"}), &ctx).await.unwrap();
        assert!(!result.is_error, "{}", result.content);
        assert!(result.content.contains("黑板为空"), "{}", result.content);
        assert_eq!(result.summary.as_deref(), Some("黑板 0 条"));

        // Create entries with stable keys and generated keys.
        let result = tool
            .call(
                json!({
                    "action": "post",
                    "key": "host:192.168.111.10",
                    "title": "DC (AD.sec.lab)",
                    "content": "Domain controller: LDAP 389, SMB 445, WinRM 5985. See notes in /tmp/dc.txt",
                    "kind": "hostname",
                    "tags": ["dc", "domain", "DC"]
                }),
                &ctx,
            )
            .await
            .unwrap();
        assert!(!result.is_error, "{}", result.content);
        assert!(result.content.contains("已写入黑板：host:192.168.111.10（host，version 1，共 1 条）"), "{}", result.content);
        assert!(result.content.contains("- 作者: main"), "{}", result.content);
        assert!(result.content.contains("- 标签: dc, domain"), "{}", result.content);
        assert_eq!(result.summary.as_deref(), Some("黑板 host:192.168.111.10"));

        let result = tool
            .call(
                json!({
                    "action": "post",
                    "title": "MHTLV1 Credentials",
                    "content": "mhtlv1:password (valid for SMB)",
                    "kind": "creds"
                }),
                &ctx,
            )
            .await
            .unwrap();
        assert!(!result.is_error, "{}", result.content);
        assert!(result.content.contains("已写入黑板：mhtlv1-credentials（credential，version 2，共 2 条）"), "{}", result.content);

        // Update same key: omitted fields preserved, author preserved, updated_by recorded.
        let result = tool
            .call(
                json!({
                    "action": "post",
                    "key": "host:192.168.111.10",
                    "content": "Domain controller: LDAP 389, SMB 445, WinRM 5985. Admin hash in /tmp/dc.txt",
                    "tags": ["dc", "domain", "admin"]
                }),
                &ctx,
            )
            .await
            .unwrap();
        assert!(!result.is_error, "{}", result.content);
        assert!(result.content.contains("已更新黑板：host:192.168.111.10（host，version 3，共 2 条）"), "{}", result.content);
        assert!(result.content.contains("最后编辑: main"), "{}", result.content);
        let stored = blackboard::load_blackboard(&session_dir(dir.path()), "sess-1");
        assert_eq!(stored.version, 3);
        let host = blackboard::find_entry(&stored, "host:192.168.111.10").unwrap();
        assert_eq!(host.title, "DC (AD.sec.lab)", "omitted title preserved");
        assert_eq!(host.kind, BlackboardKind::Host, "omitted kind preserved");
        assert_eq!(host.author, "main");
        assert_eq!(host.updated_by.as_deref(), Some("main"));
        assert_eq!(host.tags, vec!["dc", "domain", "admin"]);

        // read returns full content and metadata.
        let result = tool
            .call(json!({"action": "read", "key": "host:192.168.111.10"}), &ctx)
            .await
            .unwrap();
        assert!(!result.is_error, "{}", result.content);
        assert!(result.content.contains("黑板条目：host:192.168.111.10"), "{}", result.content);
        assert!(result.content.contains("- 类型: host"), "{}", result.content);
        assert!(result.content.contains("Admin hash in /tmp/dc.txt"), "{}", result.content);
        assert!(result.content.contains("version 3，共 2 条"), "{}", result.content);
        assert_eq!(result.summary.as_deref(), Some("黑板 host:192.168.111.10"));

        // read missing key is an error pointing at list/search.
        let result = tool
            .call(json!({"action": "read", "key": "nope"}), &ctx)
            .await
            .unwrap();
        assert!(result.is_error);
        assert!(result.content.contains("黑板中没有 key `nope`"), "{}", result.content);
        assert!(result.content.contains("list"), "{}", result.content);

        // list returns summaries sorted by updated_at desc with version/total.
        let result = tool.call(json!({"action": "list"}), &ctx).await.unwrap();
        assert!(!result.is_error, "{}", result.content);
        assert!(result.content.contains("黑板（version 3，共 2 条，显示 2/2 条）"), "{}", result.content);
        assert!(result.content.contains("- `host:192.168.111.10` · host · DC (AD.sec.lab) · by main"), "{}", result.content);
        assert!(result.content.contains("- `mhtlv1-credentials` · credential · MHTLV1 Credentials · by main"), "{}", result.content);
        assert!(result.content.contains("预览:"), "{}", result.content);
        assert!(result.content.contains("共 67 字符") || result.content.contains("字符，用 `read`"), "{}", result.content);
        let host_pos = result.content.find("host:192.168.111.10").unwrap();
        let cred_pos = result.content.find("mhtlv1-credentials").unwrap();
        assert!(host_pos < cred_pos, "most recently updated entry comes first");

        // list full includes full content.
        let result = tool
            .call(json!({"action": "list", "full": true, "kind": "credential"}), &ctx)
            .await
            .unwrap();
        assert!(!result.is_error, "{}", result.content);
        assert!(result.content.contains("kind=credential，显示 1/1 条"), "{}", result.content);
        assert!(result.content.contains("mhtlv1:password (valid for SMB)"), "{}", result.content);
        assert!(!result.content.contains("host:192.168.111.10"), "kind filter excludes other kinds");

        // list with since_version >= current version returns the short no-change reply.
        let result = tool
            .call(json!({"action": "list", "since_version": 3}), &ctx)
            .await
            .unwrap();
        assert!(!result.is_error, "{}", result.content);
        assert_eq!(result.content, "黑板无变化（version 3）");
        let result = tool
            .call(json!({"action": "list", "since_version": 2}), &ctx)
            .await
            .unwrap();
        assert!(result.content.contains("version 3，共 2 条"), "{}", result.content);

        // list limit truncates and mentions remaining entries.
        let result = tool
            .call(json!({"action": "list", "limit": 1}), &ctx)
            .await
            .unwrap();
        assert!(result.content.contains("显示 1/2 条"), "{}", result.content);
        assert!(result.content.contains("还有 1 条未显示"), "{}", result.content);

        // search is case-insensitive across key/title/content/tags/kind.
        for query in ["ADMIN HASH", "mhtlv1-credentials", "domain", "credential"] {
            let result = tool
                .call(json!({"action": "search", "query": query}), &ctx)
                .await
                .unwrap();
            assert!(!result.is_error, "{}", result.content);
            assert!(result.content.contains("命中 1 条"), "query={query}: {}", result.content);
        }
        let result = tool
            .call(json!({"action": "search", "query": "zzz-no-match"}), &ctx)
            .await
            .unwrap();
        assert!(!result.is_error, "{}", result.content);
        assert!(result.content.contains("没有匹配"), "{}", result.content);
        assert_eq!(result.summary.as_deref(), Some("搜索 zzz-no-match → 0 条"));

        // delete removes an entry and bumps version.
        let result = tool
            .call(json!({"action": "delete", "key": "mhtlv1-credentials"}), &ctx)
            .await
            .unwrap();
        assert!(!result.is_error, "{}", result.content);
        assert!(result.content.contains("已删除黑板条目：mhtlv1-credentials（version 4，剩余 1 条）"), "{}", result.content);
        let result = tool
            .call(json!({"action": "delete", "key": "mhtlv1-credentials"}), &ctx)
            .await
            .unwrap();
        assert!(result.is_error);
        assert!(result.content.contains("no entry with key"), "{}", result.content);

        // clear is allowed for the main agent.
        let result = tool.call(json!({"action": "clear"}), &ctx).await.unwrap();
        assert!(!result.is_error, "{}", result.content);
        assert!(result.content.contains("黑板已清空"), "{}", result.content);
        assert_eq!(result.summary.as_deref(), Some("黑板已清空"));
        let stored = blackboard::load_blackboard(&session_dir(dir.path()), "sess-1");
        assert!(stored.entries.is_empty());
        assert_eq!(stored.version, 5, "clear bumps version and persists the empty board");
    }

    #[tokio::test]
    async fn validation_errors_are_tool_errors_and_do_not_corrupt_the_board() {
        let dir = TempDir::new("blackboard-invalid");
        let parent = parent_state(dir.path(), "sess-1", 0);
        let tool = BlackboardTool::new();
        let ctx = base_ctx(Some("main"), Some(Arc::clone(&parent)));

        let bad_inputs = [
            json!({}),
            json!({"action": 42}),
            json!({"action": "bogus"}),
            json!({"action": "post"}),
            json!({"action": "post", "content": "   "}),
            json!({"action": "post", "key": "k", "content": "x", "kind": "weird"}),
            json!({"action": "post", "content": "x".repeat(blackboard::MAX_CONTENT_CHARS + 1)}),
            json!({"action": "post", "key": "k".repeat(blackboard::MAX_KEY_CHARS + 1), "content": "x"}),
            json!({"action": "read"}),
            json!({"action": "read", "key": 5}),
            json!({"action": "search"}),
            json!({"action": "search", "query": "   "}),
            json!({"action": "delete"}),
            json!({"action": "list", "limit": 0}),
            json!({"action": "list", "limit": "10"}),
            json!({"action": "list", "full": "yes"}),
            json!({"action": "list", "since_version": -1}),
            json!({"action": "list", "kind": "nonsense"}),
        ];
        for input in bad_inputs {
            let result = tool.call(input.clone(), &ctx).await.unwrap();
            assert!(result.is_error, "expected error for {input}: {}", result.content);
        }
        // Nothing was persisted by the rejected calls.
        assert!(!blackboard::blackboard_path(&session_dir(dir.path()), "sess-1").unwrap().exists());

        // Empty update on an existing key is rejected.
        let ok = tool
            .call(json!({"action": "post", "key": "a", "content": "body"}), &ctx)
            .await
            .unwrap();
        assert!(!ok.is_error, "{}", ok.content);
        let result = tool
            .call(json!({"action": "post", "key": "a"}), &ctx)
            .await
            .unwrap();
        assert!(result.is_error);
        assert!(result.content.contains("already exists"), "{}", result.content);

        // Outside a session (no parent_agent) the board is unavailable.
        let result = tool.call(json!({"action": "list"}), &base_ctx(Some("main"), None)).await.unwrap();
        assert!(result.is_error);
        assert_eq!(result.content, "blackboard is unavailable outside a session");
    }

    #[tokio::test]
    async fn main_and_subagents_share_the_same_board_and_only_main_can_clear() {
        let dir = TempDir::new("blackboard-shared");
        // Main agent context (depth 0) and a subagent context (depth 1) of the same session.
        let main_parent = parent_state(dir.path(), "sess-shared", 0);
        let sub_parent = parent_state(dir.path(), "sess-shared", 1);
        let tool = BlackboardTool::new();
        let main_ctx = base_ctx(Some("main"), Some(Arc::clone(&main_parent)));
        let sub_ctx = base_ctx(Some("a123456"), Some(Arc::clone(&sub_parent)));

        // Main posts a host; the subagent reads it before starting its own work.
        let result = tool
            .call(
                json!({
                    "action": "post",
                    "key": "host:192.168.111.21",
                    "title": "MHTLV1",
                    "content": "Windows Server 2019, SMB 445 open",
                    "kind": "host"
                }),
                &main_ctx,
            )
            .await
            .unwrap();
        assert!(!result.is_error, "{}", result.content);
        let result = tool
            .call(json!({"action": "read", "key": "host:192.168.111.21"}), &sub_ctx)
            .await
            .unwrap();
        assert!(!result.is_error, "{}", result.content);
        assert!(result.content.contains("Windows Server 2019, SMB 445 open"), "{}", result.content);

        // Subagent posts a finding; the main agent lists it and sees the subagent as author.
        let result = tool
            .call(
                json!({
                    "action": "post",
                    "key": "finding:smb-null-session",
                    "title": "SMB null session on MHTLV1",
                    "content": "smbclient -N -L //192.168.111.21 lists shares; repro in /tmp/smb.sh",
                    "kind": "result",
                    "tags": ["smb", "mhtlv1"]
                }),
                &sub_ctx,
            )
            .await
            .unwrap();
        assert!(!result.is_error, "{}", result.content);
        assert!(result.content.contains("已写入黑板：finding:smb-null-session（finding，version 2，共 2 条）"), "{}", result.content);
        let result = tool.call(json!({"action": "list"}), &main_ctx).await.unwrap();
        assert!(result.content.contains("- `finding:smb-null-session` · finding · SMB null session on MHTLV1 · by a123456"), "{}", result.content);

        // Subagent updates the main agent's entry: creator stays `main`, updated_by becomes the subagent.
        let result = tool
            .call(
                json!({
                    "action": "post",
                    "key": "host:192.168.111.21",
                    "content": "Windows Server 2019, SMB 445 open; null session works"
                }),
                &sub_ctx,
            )
            .await
            .unwrap();
        assert!(!result.is_error, "{}", result.content);
        let stored = blackboard::load_blackboard(&session_dir(dir.path()), "sess-shared");
        let host = blackboard::find_entry(&stored, "host:192.168.111.21").unwrap();
        assert_eq!(host.author, "main");
        assert_eq!(host.updated_by.as_deref(), Some("a123456"));
        assert_eq!(host.kind, BlackboardKind::Host);

        // Subagent cannot clear, even when it claims caller_id "main" (depth > 0).
        let result = tool.call(json!({"action": "clear"}), &sub_ctx).await.unwrap();
        assert!(result.is_error);
        assert!(result.content.contains("仅主 Agent"), "{}", result.content);
        let spoofed = base_ctx(Some("main"), Some(Arc::clone(&sub_parent)));
        let result = tool.call(json!({"action": "clear"}), &spoofed).await.unwrap();
        assert!(result.is_error, "depth > 0 is never the main agent");
        assert_eq!(blackboard::load_blackboard(&session_dir(dir.path()), "sess-shared").entries.len(), 2);

        // Main agent can clear.
        let result = tool.call(json!({"action": "clear"}), &main_ctx).await.unwrap();
        assert!(!result.is_error, "{}", result.content);
        assert!(blackboard::load_blackboard(&session_dir(dir.path()), "sess-shared").entries.is_empty());
    }

    #[tokio::test]
    async fn blackboard_tool_does_not_emit_agent_events() {
        let dir = TempDir::new("blackboard-no-events");
        let parent = parent_state(dir.path(), "sess-events", 0);
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let mut ctx = base_ctx(Some("main"), Some(parent));
        ctx.subagent_event_tx = Some(tx);
        let tool = BlackboardTool::new();
        let result = tool
            .call(json!({"action": "post", "key": "host:10.0.0.1", "content": "open"}), &ctx)
            .await
            .unwrap();
        assert!(!result.is_error, "{}", result.content);
        let result = tool.call(json!({"action": "list"}), &ctx).await.unwrap();
        assert!(!result.is_error, "{}", result.content);
        assert!(
            rx.try_recv().is_err(),
            "blackboard writes are persisted and read via GET /api/sessions/<id>/blackboard, not SSE events"
        );
    }

    #[tokio::test]
    async fn write_is_aborted_for_a_deleted_session_instead_of_recreating_orphan_file() {
        let dir = TempDir::new("blackboard-deleted");
        let sessions = session_dir(dir.path());
        std::fs::create_dir_all(&sessions).unwrap();
        // The session directory is an initialized store (projects.json exists) but this
        // session's meta/transcript files were removed by deletion.
        std::fs::write(sessions.join("projects.json"), "{\"version\":1,\"projects\":[]}").unwrap();
        let parent = parent_state(dir.path(), "sess-deleted", 0);
        let tool = BlackboardTool::new();
        let ctx = base_ctx(Some("main"), Some(parent));

        let result = tool
            .call(json!({"action": "post", "key": "host:10.0.0.1", "content": "late"}), &ctx)
            .await
            .unwrap();
        assert!(result.is_error, "deleted session write must fail: {}", result.content);
        assert!(result.content.contains("deleted"), "{}", result.content);
        assert!(
            !blackboard::blackboard_path(&sessions, "sess-deleted").unwrap().exists(),
            "blackboard must not be recreated after session deletion"
        );

        // A live session (meta present) still writes normally.
        std::fs::write(sessions.join("sess-deleted.meta.json"), "{}").unwrap();
        let result = tool
            .call(json!({"action": "post", "key": "host:10.0.0.1", "content": "live"}), &ctx)
            .await
            .unwrap();
        assert!(!result.is_error, "{}", result.content);
        assert!(blackboard::blackboard_path(&sessions, "sess-deleted").unwrap().exists());
    }

    #[tokio::test]
    async fn board_is_isolated_per_session_and_survives_corrupt_files() {
        let dir = TempDir::new("blackboard-isolated");
        let parent_a = parent_state(dir.path(), "sess-a", 0);
        let parent_b = parent_state(dir.path(), "sess-b", 0);
        let tool = BlackboardTool::new();
        let ctx_a = base_ctx(Some("main"), Some(parent_a));
        let ctx_b = base_ctx(Some("main"), Some(parent_b));

        tool.call(json!({"action": "post", "key": "k", "content": "in A"}), &ctx_a)
            .await
            .unwrap();
        let result = tool.call(json!({"action": "list"}), &ctx_b).await.unwrap();
        assert!(result.content.contains("黑板为空"), "{}", result.content);

        // Corrupt file is ignored and yields an empty board instead of failing.
        let path = blackboard::blackboard_path(&session_dir(dir.path()), "sess-a").unwrap();
        std::fs::write(&path, b"{broken").unwrap();
        let result = tool.call(json!({"action": "list"}), &ctx_a).await.unwrap();
        assert!(!result.is_error, "{}", result.content);
        assert!(result.content.contains("黑板为空"), "{}", result.content);
    }
}
