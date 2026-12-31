//! `memory` tool: cross-session long-term memory (design doc §14.7).
//!
//! Actions: `search`, `list`, `read`, `write`, `delete`. Memories live in the user memory
//! directory (`<OXSY_HOME>/memory/`, default `~/.0xsy/memory/`) or the project memory
//! directory (`<cwd>/.0xsy/memory/`). `write`/`delete` update the directory's `MEMORY.md`
//! index; `search`/`list`/`read` never modify files.

use crate::memory::{self, MemoryEntry};
use crate::tools::contract::{Tool, ToolContext, ToolError, ToolResult};
use async_trait::async_trait;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

/// Project memory directory for the calling context: project-scoped
/// (`<cwd>/.0xsy/memory/<project-key>/`) when the caller has a `project_id`, otherwise the
/// legacy `<cwd>/.0xsy/memory` root.
fn ctx_project_memory_dir(ctx: &ToolContext) -> PathBuf {
    memory::project_memory_dir_for(&ctx.cwd, ctx.project_id.as_deref())
}

/// A path guaranteed not to be a memory directory (used to exclude one scope from a
/// two-directory helper without changing its public signature).
fn excluded_memory_dir(ctx: &ToolContext, name: &str) -> PathBuf {
    ctx.tool_output_dir.join(format!(".no-{name}-memory"))
}

/// After a project-scoped write, keep the legacy `<cwd>/.0xsy/memory` mirror current for old
/// scripts (only the first project in a shared cwd mirrors; reads are always project-scoped).
fn mirror_if_scoped(ctx: &ToolContext, dir: &Path) {
    if let Some(project_id) = ctx.project_id.as_deref().map(str::trim).filter(|p| !p.is_empty()) {
        memory::mirror_project_memory_to_legacy(&ctx.cwd, project_id, dir);
    }
}

/// Model-facing tool name.
pub const MEMORY_TOOL_NAME: &str = "memory";

pub const MEMORY_DESCRIPTION: &str = "Read and write cross-session long-term memory. Memories are Markdown notes \
kept in the user memory directory (`~/.0xsy/memory/`, shared across sessions) and the project memory directory \
(`<cwd>/.0xsy/memory/`), each indexed in a `MEMORY.md` file whose entries are shown in your system prompt. Actions: \
`search` (keywords matched case-insensitively against title, description and body; returns top hits with snippets), \
`list` (list memories; `scope` limits to project or user, omitted returns both scopes, project first), `search` (same scope handling) `read` (`filename`: slug or `<slug>.md`; returns the body, \
using the project scope unless `scope` is given), `write` (`name` slug, `title`, `description`, `type`, \
`content` markdown; `scope` defaults to `project`; creates or updates `<slug>.md` and its `MEMORY.md` line), and \
`delete` (`filename` plus optional `scope`; defaults to the project scope; removes the file and its index line). \
When `scope` is omitted, read/write/delete all target the project scope first so the same slug resolves \
consistently; read/delete fall back to user memory only when no project memory with that slug exists. Use `write` proactively when you \
learn durable user preferences, project constraints or non-obvious environment conventions worth remembering in \
future sessions. Slugs must match [a-z0-9][a-z0-9-]{0,63}.";

const ACTIONS: &[&str] = &["search", "list", "read", "write", "delete"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Action {
    Search,
    List,
    Read,
    Write,
    Delete,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Scope {
    User,
    Project,
}

impl Scope {
    fn as_str(self) -> &'static str {
        match self {
            Scope::User => memory::USER_SCOPE,
            Scope::Project => memory::PROJECT_SCOPE,
        }
    }
}

struct ParsedInput {
    action: Action,
    query: Option<String>,
    filename: Option<String>,
    name: Option<String>,
    title: Option<String>,
    description: Option<String>,
    memory_type: Option<String>,
    content: Option<String>,
    scope: Option<Scope>,
    limit: Option<usize>,
}

fn optional_string(input: &Value, key: &str) -> Result<Option<String>, String> {
    match input.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) => Ok(Some(value.clone())),
        Some(_) => Err(format!("memory: `{key}` must be a string")),
    }
}

fn parse_input(input: &Value) -> Result<ParsedInput, String> {
    let action_raw = match input.get("action") {
        Some(Value::String(value)) => value.trim().to_ascii_lowercase(),
        Some(_) => return Err("memory: `action` must be a string".to_string()),
        None => {
            return Err(
                "memory: `action` is required (one of search, list, read, write, delete)".to_string()
            );
        }
    };
    let action = match action_raw.as_str() {
        "search" => Action::Search,
        "list" => Action::List,
        "read" => Action::Read,
        "write" => Action::Write,
        "delete" => Action::Delete,
        other => {
            return Err(format!(
                "memory: invalid action `{other}` (expected one of search, list, read, write, delete)"
            ));
        }
    };
    let query = optional_string(input, "query")?;
    let filename = optional_string(input, "filename")?;
    let name = optional_string(input, "name")?;
    let title = optional_string(input, "title")?;
    let description = optional_string(input, "description")?;
    let memory_type = optional_string(input, "type")?;
    let content = optional_string(input, "content")?;
    let scope = match optional_string(input, "scope")? {
        None => None,
        Some(raw) => match raw.trim().to_ascii_lowercase().as_str() {
            "" => None,
            "user" => Some(Scope::User),
            "project" => Some(Scope::Project),
            other => {
                return Err(format!(
                    "memory: invalid scope `{other}` (expected `user` or `project`)"
                ));
            }
        },
    };
    let limit = match input.get("limit") {
        None | Some(Value::Null) => None,
        Some(value) => {
            let Some(number) = value.as_u64() else {
                return Err("memory: `limit` must be a non-negative integer".to_string());
            };
            Some(number as usize)
        }
    };
    let parsed = ParsedInput {
        action,
        query,
        filename,
        name,
        title,
        description,
        memory_type,
        content,
        scope,
        limit,
    };
    match parsed.action {
        Action::Write => {
            if parsed.name.as_deref().map(str::trim).unwrap_or("").is_empty() {
                return Err(
                    "memory: write requires `name` (a slug matching [a-z0-9][a-z0-9-]{0,63})"
                        .to_string(),
                );
            }
            if parsed.content.as_deref().map(str::trim).unwrap_or("").is_empty() {
                return Err(
                    "memory: write requires non-empty `content` (the markdown body)".to_string()
                );
            }
        }
        Action::Read | Action::Delete => {
            if raw_target(&parsed).is_none() {
                let which = if parsed.action == Action::Read { "read" } else { "delete" };
                return Err(format!(
                    "memory: {which} requires `filename` (a slug or `<slug>.md`)"
                ));
            }
        }
        Action::Search | Action::List => {}
    }
    Ok(parsed)
}

fn raw_target(parsed: &ParsedInput) -> Option<&str> {
    parsed
        .filename
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .or_else(|| parsed.name.as_deref().map(str::trim).filter(|value| !value.is_empty()))
}

fn action_name(input: &Value) -> Option<String> {
    input
        .get("action")
        .and_then(Value::as_str)
        .map(|value| value.trim().to_ascii_lowercase())
}

fn slug_error(detail: String) -> ToolResult {
    ToolResult::error(format!("memory: {detail}"))
        .with_summary("memory → invalid slug".to_string())
}

fn format_entry(entry: &MemoryEntry, index: usize) -> String {
    format!(
        "{index}. [{}] {} ({}) — {}",
        entry.scope, entry.title, entry.filename, entry.description
    )
}

/// The `memory` tool.
#[derive(Debug, Default, Clone, Copy)]
pub struct MemoryTool;

impl MemoryTool {
    pub fn new() -> Self {
        Self
    }

    fn write(&self, parsed: ParsedInput, ctx: &ToolContext) -> Result<ToolResult, ToolError> {
        let raw_name = parsed.name.as_deref().unwrap_or("");
        let slug = match memory::normalize_slug(raw_name) {
            Ok(slug) => slug,
            Err(detail) => return Ok(slug_error(detail)),
        };
        let memory_type = match parsed
            .memory_type
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            None => memory::DEFAULT_MEMORY_TYPE.to_string(),
            Some(raw) => {
                let lower = raw.to_ascii_lowercase();
                if memory::MEMORY_TYPES.contains(&lower.as_str()) {
                    lower
                } else {
                    return Ok(ToolResult::error(format!(
                        "memory: invalid `type` `{raw}` (expected one of user, feedback, project, reference)"
                    ))
                    .with_summary("memory → invalid type".to_string()));
                }
            }
        };
        let scope = parsed.scope.unwrap_or(Scope::Project);
        let dir = match scope {
            Scope::User => memory::user_memory_dir(),
            Scope::Project => ctx_project_memory_dir(ctx),
        };
        let content = parsed.content.as_deref().unwrap_or("");
        let title = parsed.title.as_deref().unwrap_or("");
        let description = parsed.description.as_deref().unwrap_or("");
        match memory::save_memory(&dir, &slug, title, description, &memory_type, content) {
            Ok(path) => {
                if scope == Scope::Project {
                    mirror_if_scoped(ctx, &dir);
                }
                let path_display = path.display().to_string();
                Ok(ToolResult::ok(format!(
                    "Saved memory \"{slug}\" to {} memory ({path_display}) and updated MEMORY.md",
                    scope.as_str(),
                ))
                .with_summary(format!("memory write {slug} → {}", scope.as_str())))
            }
            Err(err) => Ok(ToolResult::error(format!(
                "memory: failed to save memory \"{slug}\": {err}"
            ))
            .with_summary(format!("memory write {slug} → failed"))),
        }
    }

    fn read(&self, parsed: ParsedInput, ctx: &ToolContext) -> Result<ToolResult, ToolError> {
        let raw = raw_target(&parsed).unwrap_or("");
        let slug = match memory::normalize_slug(raw) {
            Ok(slug) => slug,
            Err(detail) => return Ok(slug_error(detail)),
        };
        let user_dir = memory::user_memory_dir();
        let project_dir = ctx_project_memory_dir(ctx);
        let candidates: Vec<(Scope, PathBuf)> = match parsed.scope {
            Some(Scope::User) => vec![(Scope::User, user_dir)],
            Some(Scope::Project) => vec![(Scope::Project, project_dir)],
            None => vec![
                (Scope::Project, project_dir),
                (Scope::User, user_dir),
            ],
        };
        let filename = format!("{slug}.md");
        for (scope, dir) in candidates {
            let path = dir.join(&filename);
            if !path.is_file() {
                continue;
            }
            return match std::fs::read_to_string(&path) {
                Ok(text) => {
                    let mut entry = memory::parse_memory_file(&text, &filename);
                    entry.scope = scope.as_str().to_string();
                    Ok(ToolResult::ok(entry.body)
                        .with_summary(format!("memory read {slug} ({})", scope.as_str())))
                }
                Err(err) => Ok(ToolResult::error(format!(
                    "memory: failed to read {}: {err}",
                    path.display()
                ))
                .with_summary(format!("memory read {slug} → failed"))),
            };
        }
        let (message, summary) = match parsed.scope {
            Some(scope) => (
                format!(
                    "memory: no memory named \"{slug}\" found in {} memory",
                    scope.as_str()
                ),
                format!("memory read {slug} ({} → not found)", scope.as_str()),
            ),
            None => (
                format!("memory: no memory named \"{slug}\" found in user or project memory"),
                format!("memory read {slug} → not found"),
            ),
        };
        Ok(ToolResult::error(message).with_summary(summary))
    }

    fn delete(&self, parsed: ParsedInput, ctx: &ToolContext) -> Result<ToolResult, ToolError> {
        let raw = raw_target(&parsed).unwrap_or("");
        let slug = match memory::normalize_slug(raw) {
            Ok(slug) => slug,
            Err(detail) => return Ok(slug_error(detail)),
        };
        let user_dir = memory::user_memory_dir();
        let project_dir = ctx_project_memory_dir(ctx);
        let candidates: Vec<(Scope, PathBuf)> = match parsed.scope {
            Some(Scope::User) => vec![(Scope::User, user_dir)],
            Some(Scope::Project) => vec![(Scope::Project, project_dir)],
            None => vec![
                (Scope::Project, project_dir),
                (Scope::User, user_dir),
            ],
        };
        let filename = format!("{slug}.md");
        for (scope, dir) in candidates {
            let path = dir.join(&filename);
            if !path.is_file() {
                continue;
            }
            return match memory::delete_memory(&dir, &slug) {
                Ok(_) => Ok(ToolResult::ok(format!(
                    "Deleted memory \"{slug}\" from {} memory ({}) and removed its MEMORY.md entry",
                    scope.as_str(),
                    path.display()
                ))
                .with_summary(format!("memory delete {slug} ({})", scope.as_str()))),
                Err(err) => Ok(ToolResult::error(format!(
                    "memory: failed to delete memory \"{slug}\": {err}"
                ))
                .with_summary(format!("memory delete {slug} → failed"))),
            };
        }
        Ok(ToolResult::error(format!(
            "memory: no memory named \"{slug}\" found to delete"
        ))
        .with_summary(format!("memory delete {slug} → not found")))
    }

    fn list(&self, parsed: ParsedInput, ctx: &ToolContext) -> Result<ToolResult, ToolError> {
        let user_dir = memory::user_memory_dir();
        let project_dir = ctx_project_memory_dir(ctx);
        // Honor an explicit `scope`: project-only never returns user-global memories and vice
        // versa. Omitted scope keeps the historical combined view (project first, then user).
        let all = match parsed.scope {
            Some(Scope::Project) => memory::list_project_memories(&project_dir),
            Some(Scope::User) => {
                memory::list_memories(&user_dir, &excluded_memory_dir(ctx, "project"))
            }
            None => memory::list_memories(&user_dir, &project_dir),
        };
        let limit = match parsed.limit {
            None | Some(0) => memory::DEFAULT_SEARCH_LIMIT,
            Some(limit) => limit.min(memory::MAX_SEARCH_LIMIT),
        };
        let entries: Vec<MemoryEntry> = all.into_iter().take(limit).collect();
        if entries.is_empty() {
            return Ok(ToolResult::ok("No memories saved yet.")
                .with_summary("memory list → 0 memories"));
        }
        let mut out = format!("Memory index ({} entries):", entries.len());
        for (index, entry) in entries.iter().enumerate() {
            out.push('\n');
            out.push_str(&format_entry(entry, index + 1));
        }
        let count = entries.len();
        Ok(ToolResult::ok(out).with_summary(format!("memory list → {count} memories")))
    }

    fn search(&self, parsed: ParsedInput, ctx: &ToolContext) -> Result<ToolResult, ToolError> {
        let user_dir = memory::user_memory_dir();
        let project_dir = ctx_project_memory_dir(ctx);
        let query = parsed.query.as_deref().unwrap_or("").trim().to_string();
        let limit = match parsed.limit {
            None | Some(0) => memory::DEFAULT_SEARCH_LIMIT,
            Some(limit) => limit.min(memory::MAX_SEARCH_LIMIT),
        };
        let hits = match parsed.scope {
            Some(Scope::Project) => {
                memory::search_memories(&excluded_memory_dir(ctx, "user"), &project_dir, &query, limit)
            }
            Some(Scope::User) => {
                memory::search_memories(&user_dir, &excluded_memory_dir(ctx, "project"), &query, limit)
            }
            None => memory::search_memories(&user_dir, &project_dir, &query, limit),
        };
        if hits.is_empty() {
            let message = if query.is_empty() {
                "No memories saved yet.".to_string()
            } else {
                format!("No memories matching \"{query}\".")
            };
            return Ok(ToolResult::ok(message).with_summary("memory search → 0 hits"));
        }
        let mut out = if query.is_empty() {
            format!("Showing {} memories:", hits.len())
        } else {
            format!("Found {} memories for \"{query}\":", hits.len())
        };
        for (index, hit) in hits.iter().enumerate() {
            out.push('\n');
            out.push_str(&format!(
                "{}. [{}] {} ({}) — {}",
                index + 1,
                hit.scope,
                hit.title,
                hit.filename,
                hit.description
            ));
            if !hit.snippet.trim().is_empty() {
                out.push_str("\n   ");
                out.push_str(hit.snippet.trim());
            }
        }
        let count = hits.len();
        Ok(ToolResult::ok(out)
            .with_summary(format!("memory search {query:?} → {count} hits")))
    }
}

#[async_trait]
impl Tool for MemoryTool {
    fn name(&self) -> &str {
        MEMORY_TOOL_NAME
    }

    fn description(&self) -> &str {
        MEMORY_DESCRIPTION
    }

    fn input_schema(&self) -> Value {
        memory_input_schema()
    }

    fn is_read_only(&self, input: &Value) -> bool {
        matches!(
            action_name(input).as_deref(),
            Some("search") | Some("list") | Some("read")
        )
    }

    fn is_concurrency_safe(&self, input: &Value) -> bool {
        self.is_read_only(input)
    }

    /// Deleting a memory entry is a medium-risk operation.
    fn risk_assessment(&self, input: &Value, _ctx: &ToolContext) -> Option<crate::tools::risk::RiskHit> {
        if action_name(input).as_deref() != Some("delete") {
            return None;
        }
        let target = input
            .get("filename")
            .or_else(|| input.get("name"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .unwrap_or("");
        Some(crate::tools::risk::RiskHit::new(
            crate::tools::risk::RiskLevel::Medium,
            crate::tools::risk::RiskCategory::Delete,
            format!("删除记忆条目 `{target}`"),
            target,
        ))
    }

    fn validate_input(&self, input: &Value, _ctx: &ToolContext) -> Result<(), String> {
        let parsed = parse_input(input)?;
        match parsed.action {
            Action::Write => {
                let raw = parsed.name.as_deref().unwrap_or("");
                memory::normalize_slug(raw).map_err(|detail| format!("memory: {detail}"))?;
            }
            Action::Read | Action::Delete => {
                let raw = raw_target(&parsed).unwrap_or("");
                memory::normalize_slug(raw).map_err(|detail| format!("memory: {detail}"))?;
            }
            Action::Search | Action::List => {}
        }
        Ok(())
    }

    async fn call(&self, input: Value, ctx: &ToolContext) -> Result<ToolResult, ToolError> {
        let parsed = parse_input(&input).map_err(ToolError::new)?;
        match parsed.action {
            Action::Write => self.write(parsed, ctx),
            Action::Read => self.read(parsed, ctx),
            Action::Delete => self.delete(parsed, ctx),
            Action::List => self.list(parsed, ctx),
            Action::Search => self.search(parsed, ctx),
        }
    }
}

fn memory_input_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "action": {
                "type": "string",
                "enum": ACTIONS,
                "description": "Operation to perform: search, list, read, write, or delete."
            },
            "query": {
                "type": "string",
                "description": "Search query (search only). Whitespace-separated words matched case-insensitively against title, description and body. Empty returns the first entries."
            },
            "filename": {
                "type": "string",
                "description": "Memory slug or `<slug>.md` filename (read/delete)."
            },
            "name": {
                "type": "string",
                "description": "Slug for write (`[a-z0-9][a-z0-9-]{0,63}`; `<slug>.md` is accepted and lowercased)."
            },
            "title": {
                "type": "string",
                "description": "Short human-readable title for write (shown in MEMORY.md; defaults to the description or slug)."
            },
            "description": {
                "type": "string",
                "description": "One-line description for write (shown in MEMORY.md; defaults to the first line of content)."
            },
            "type": {
                "type": "string",
                "enum": memory::MEMORY_TYPES,
                "description": "Memory category for write: user, feedback, project, or reference (default `reference`)."
            },
            "content": {
                "type": "string",
                "description": "Markdown body for write (required, non-empty)."
            },
            "scope": {
                "type": "string",
                "enum": ["user", "project"],
                "description": "Target/reported scope: `project` (default for read/write/delete; isolated per project under `<cwd>/.0xsy/memory/<project_id>`) or `user` (global `~/.0xsy/memory`). For `list`/`search`, passing `scope` restricts results to that scope only (`project` never returns user-global memories); omitting it returns both. When omitted for read/delete, operations target the project scope first and fall back to user memory only when no project memory with that slug exists."
            },
            "limit": {
                "type": "integer",
                "minimum": 1,
                "maximum": 50,
                "description": "Maximum results for search/list (default 10, max 50)."
            }
        },
        "required": ["action"]
    })
}

/// Description for a custom agent's scoped persistent-memory tool (same `memory` name and
/// action schema, but every operation is restricted to the agent's own directory).
pub const AGENT_MEMORY_DESCRIPTION: &str = "Read and write this agent's dedicated cross-session long-term memory. All actions operate only on this agent profile's isolated memory directory named in the system prompt (`search`, `list`, `read`, `write`, `delete`), updating its own `MEMORY.md` index. `write` takes `name`, `title`, `description`, `type` and `content`; slugs must match [a-z0-9][a-z0-9-]{0,63}.";

/// Custom-agent persistent memory tool: same model-facing name `memory`, bound to one fixed
/// directory so an agent with `memory: user|project|local` cannot read or alter the main
/// agent's user/project memories.
#[derive(Debug, Clone)]
pub struct AgentMemoryTool {
    /// Project-scoped directory new writes go to.
    root: PathBuf,
    /// Legacy (pre-project-isolation) directory, read-only fallback when `root` has no
    /// memories yet. Existing files there are never moved or deleted automatically.
    legacy_root: Option<PathBuf>,
}

impl AgentMemoryTool {
    pub fn new(root: PathBuf) -> Self {
        Self { root, legacy_root: None }
    }

    /// Tool bound to a project-scoped directory with read-back of the legacy directory when
    /// the new directory is still empty.
    pub fn with_legacy(root: PathBuf, legacy_root: Option<PathBuf>) -> Self {
        Self { root, legacy_root }
    }

    /// Directory reads/listing/deletes operate on: the project-scoped directory once it has
    /// memories, otherwise the legacy directory when that one has memories.
    fn read_root(&self) -> &Path {
        memory::agent_memory_effective_read_dir(&self.root, self.legacy_root.as_deref())
    }

    fn write(&self, parsed: ParsedInput, ctx: &ToolContext) -> Result<ToolResult, ToolError> {
        let raw_name = parsed.name.as_deref().unwrap_or("");
        let slug = match memory::normalize_slug(raw_name) {
            Ok(slug) => slug,
            Err(detail) => return Ok(slug_error(detail)),
        };
        let memory_type = match parsed
            .memory_type
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            None => memory::DEFAULT_MEMORY_TYPE.to_string(),
            Some(raw) => {
                let lower = raw.to_ascii_lowercase();
                if memory::MEMORY_TYPES.contains(&lower.as_str()) {
                    lower
                } else {
                    return Ok(ToolResult::error(format!(
                        "memory: invalid `type` `{raw}` (expected one of user, feedback, project, reference)"
                    ))
                    .with_summary("memory → invalid type".to_string()));
                }
            }
        };
        let content = parsed.content.as_deref().unwrap_or("");
        let title = parsed.title.as_deref().unwrap_or("");
        let description = parsed.description.as_deref().unwrap_or("");
        match memory::save_memory_with_origin(
            &self.root,
            &slug,
            title,
            description,
            &memory_type,
            content,
            ctx.session_id.as_deref(),
        ) {
            Ok(path) => Ok(ToolResult::ok(format!(
                "Saved agent memory \"{slug}\" ({}) and updated its MEMORY.md",
                path.display()
            ))
            .with_summary(format!("memory write {slug} → agent"))),
            Err(err) => Ok(ToolResult::error(format!(
                "memory: failed to save agent memory \"{slug}\": {err}"
            ))
            .with_summary(format!("memory write {slug} → failed"))),
        }
    }

    fn read(&self, parsed: ParsedInput) -> Result<ToolResult, ToolError> {
        let raw = raw_target(&parsed).unwrap_or("");
        let slug = match memory::normalize_slug(raw) {
            Ok(slug) => slug,
            Err(detail) => return Ok(slug_error(detail)),
        };
        let path = self.read_root().join(format!("{slug}.md"));
        if !path.is_file() {
            return Ok(ToolResult::error(format!(
                "memory: no agent memory named \"{slug}\" found"
            ))
            .with_summary(format!("memory read {slug} → not found")));
        }
        match std::fs::read_to_string(&path) {
            Ok(text) => {
                let entry = memory::parse_memory_file(&text, &format!("{slug}.md"));
                Ok(ToolResult::ok(entry.body)
                    .with_summary(format!("memory read {slug} (agent)")))
            }
            Err(err) => Ok(ToolResult::error(format!(
                "memory: failed to read {}: {err}",
                path.display()
            ))
            .with_summary(format!("memory read {slug} → failed"))),
        }
    }

    fn delete(&self, parsed: ParsedInput) -> Result<ToolResult, ToolError> {
        let raw = raw_target(&parsed).unwrap_or("");
        let slug = match memory::normalize_slug(raw) {
            Ok(slug) => slug,
            Err(detail) => return Ok(slug_error(detail)),
        };
        match memory::delete_memory(self.read_root(), &slug) {
            Ok(true) => Ok(ToolResult::ok(format!(
                "Deleted agent memory \"{slug}\" and removed its MEMORY.md entry"
            ))
            .with_summary(format!("memory delete {slug} (agent)"))),
            Ok(false) => Ok(ToolResult::error(format!(
                "memory: no agent memory named \"{slug}\" found to delete"
            ))
            .with_summary(format!("memory delete {slug} → not found"))),
            Err(err) => Ok(ToolResult::error(format!(
                "memory: failed to delete agent memory \"{slug}\": {err}"
            ))
            .with_summary(format!("memory delete {slug} → failed"))),
        }
    }

    fn list(&self, parsed: ParsedInput) -> Result<ToolResult, ToolError> {
        let mut entries = memory::list_project_memories(self.read_root());
        for entry in &mut entries {
            entry.scope = "agent".to_string();
        }
        let limit = match parsed.limit {
            None | Some(0) => memory::DEFAULT_SEARCH_LIMIT,
            Some(limit) => limit.min(memory::MAX_SEARCH_LIMIT),
        };
        entries.truncate(limit);
        if entries.is_empty() {
            return Ok(ToolResult::ok("No agent memories saved yet.")
                .with_summary("memory list → 0 memories"));
        }
        let mut out = format!("Agent memory index ({} entries):", entries.len());
        for (index, entry) in entries.iter().enumerate() {
            out.push('\n');
            out.push_str(&format_entry(entry, index + 1));
        }
        let count = entries.len();
        Ok(ToolResult::ok(out).with_summary(format!("memory list → {count} agent memories")))
    }

    fn search(&self, parsed: ParsedInput) -> Result<ToolResult, ToolError> {
        let query = parsed.query.as_deref().unwrap_or("").trim().to_string();
        let limit = match parsed.limit {
            None | Some(0) => memory::DEFAULT_SEARCH_LIMIT,
            Some(limit) => limit.min(memory::MAX_SEARCH_LIMIT),
        };
        // Pass a guaranteed-missing sibling user directory so only the agent directory is scanned.
        let empty = self.root.join("__oxsy_agent_memory_user_scope_empty__");
        let mut hits = memory::search_memories(&empty, self.read_root(), &query, limit);
        for hit in &mut hits {
            hit.scope = "agent".to_string();
        }
        if hits.is_empty() {
            let message = if query.is_empty() {
                "No agent memories saved yet.".to_string()
            } else {
                format!("No agent memories matching \"{query}\".")
            };
            return Ok(ToolResult::ok(message).with_summary("memory search → 0 hits"));
        }
        let mut out = if query.is_empty() {
            format!("Showing {} agent memories:", hits.len())
        } else {
            format!("Found {} agent memories for \"{query}\":", hits.len())
        };
        for (index, hit) in hits.iter().enumerate() {
            out.push('\n');
            out.push_str(&format!(
                "{}. [{}] {} ({}) — {}",
                index + 1,
                hit.scope,
                hit.title,
                hit.filename,
                hit.description
            ));
            if !hit.snippet.trim().is_empty() {
                out.push_str("\n   ");
                out.push_str(hit.snippet.trim());
            }
        }
        let count = hits.len();
        Ok(ToolResult::ok(out).with_summary(format!("memory search {query:?} → {count} hits")))
    }
}

#[async_trait]
impl Tool for AgentMemoryTool {
    fn name(&self) -> &str {
        MEMORY_TOOL_NAME
    }

    fn description(&self) -> &str {
        AGENT_MEMORY_DESCRIPTION
    }

    fn input_schema(&self) -> Value {
        memory_input_schema()
    }

    fn is_read_only(&self, input: &Value) -> bool {
        matches!(
            action_name(input).as_deref(),
            Some("search") | Some("list") | Some("read")
        )
    }

    fn is_concurrency_safe(&self, input: &Value) -> bool {
        self.is_read_only(input)
    }

    /// Deleting a memory entry is a medium-risk operation.
    fn risk_assessment(&self, input: &Value, _ctx: &ToolContext) -> Option<crate::tools::risk::RiskHit> {
        if action_name(input).as_deref() != Some("delete") {
            return None;
        }
        let target = input
            .get("filename")
            .or_else(|| input.get("name"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .unwrap_or("");
        Some(crate::tools::risk::RiskHit::new(
            crate::tools::risk::RiskLevel::Medium,
            crate::tools::risk::RiskCategory::Delete,
            format!("删除记忆条目 `{target}`"),
            target,
        ))
    }

    fn validate_input(&self, input: &Value, _ctx: &ToolContext) -> Result<(), String> {
        let parsed = parse_input(input)?;
        match parsed.action {
            Action::Write => {
                memory::normalize_slug(parsed.name.as_deref().unwrap_or(""))
                    .map_err(|detail| format!("memory: {detail}"))?;
            }
            Action::Read | Action::Delete => {
                memory::normalize_slug(raw_target(&parsed).unwrap_or(""))
                    .map_err(|detail| format!("memory: {detail}"))?;
            }
            Action::Search | Action::List => {}
        }
        Ok(())
    }

    async fn call(&self, input: Value, ctx: &ToolContext) -> Result<ToolResult, ToolError> {
        let parsed = parse_input(&input).map_err(ToolError::new)?;
        match parsed.action {
            Action::Write => self.write(parsed, ctx),
            Action::Read => self.read(parsed),
            Action::Delete => self.delete(parsed),
            Action::List => self.list(parsed),
            Action::Search => self.search(parsed),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::util::test_support::TempDir;
    use std::path::Path;

    #[test]
    fn memory_risk_assessment_gates_only_delete() {
        use crate::tools::risk::{RiskCategory, RiskLevel};
        let dir = TempDir::new("memory-risk");
        let ctx = dir.ctx();
        let tool = MemoryTool::new();
        // Read-only actions and writes are not gated.
        for input in [
            json!({"action": "list"}),
            json!({"action": "search", "query": "x"}),
            json!({"action": "read", "filename": "note"}),
            json!({"action": "write", "name": "note", "content": "body"}),
            json!({}),
            json!({"action": "bogus"}),
        ] {
            assert_eq!(tool.risk_assessment(&input, &ctx), None, "{input}");
        }
        // delete is a medium deletion naming the entry (filename or name).
        let hit = tool
            .risk_assessment(&json!({"action": "delete", "filename": "deploy-notes", "scope": "project"}), &ctx)
            .expect("delete is gated");
        assert_eq!(hit.level, RiskLevel::Medium);
        assert_eq!(hit.category, RiskCategory::Delete);
        assert_eq!(hit.reason, "删除记忆条目 `deploy-notes`");
        assert_eq!(hit.target, "deploy-notes");
        assert_eq!(hit.scope, "delete:deploy-notes");
        let by_name = tool.risk_assessment(&json!({"action": "DELETE", "name": "other"}), &ctx).unwrap();
        assert_eq!(by_name.target, "other");
        // Different entries never share a session key.
        assert_ne!(hit.scope, by_name.scope);
    }

    struct EnvHomeGuard {
        previous: Option<std::ffi::OsString>,
    }

    impl EnvHomeGuard {
        fn set(home: &Path) -> Self {
            let previous = std::env::var_os("OXSY_HOME");
            // SAFETY: callers hold the shared OXSY_HOME_ENV_LOCK.
            unsafe { std::env::set_var("OXSY_HOME", home) };
            Self { previous }
        }
    }

    impl Drop for EnvHomeGuard {
        fn drop(&mut self) {
            // SAFETY: callers hold the shared OXSY_HOME_ENV_LOCK.
            unsafe {
                match &self.previous {
                    Some(value) => std::env::set_var("OXSY_HOME", value),
                    None => std::env::remove_var("OXSY_HOME"),
                }
            }
        }
    }

    fn lock_env() -> impl std::future::Future<Output = tokio::sync::MutexGuard<'static, ()>> {
        crate::mcp::integration_tests::OXSY_HOME_ENV_LOCK.lock()
    }

    #[test]
    fn schema_flags_and_validation() {
        let tool = MemoryTool::new();
        assert_eq!(tool.name(), "memory");
        assert!(!tool.description().is_empty());
        let schema = tool.input_schema();
        assert_eq!(schema["required"], json!(["action"]));
        for key in [
            "action", "query", "filename", "name", "title", "description", "type", "content",
            "scope", "limit",
        ] {
            assert!(schema["properties"][key].is_object(), "missing schema field {key}: {schema}");
        }
        assert_eq!(
            schema["properties"]["action"]["enum"],
            json!(["search", "list", "read", "write", "delete"])
        );
        assert_eq!(
            schema["properties"]["scope"]["enum"],
            json!(["user", "project"])
        );
        assert_eq!(
            schema["properties"]["type"]["enum"],
            json!(["user", "feedback", "project", "reference"])
        );

        for action in ["search", "list", "read"] {
            let input = json!({"action": action});
            assert!(tool.is_read_only(&input), "{action} should be read-only");
            assert!(tool.is_concurrency_safe(&input), "{action} should be concurrency-safe");
        }
        for action in ["write", "delete", "bogus"] {
            let input = json!({"action": action});
            assert!(!tool.is_read_only(&input), "{action} should not be read-only");
            assert!(!tool.is_concurrency_safe(&input));
        }
        assert!(!tool.is_read_only(&json!({})));

        let dir = TempDir::new("memory-schema");
        let ctx = dir.ctx();
        assert!(tool.validate_input(&json!({}), &ctx).is_err());
        assert!(tool.validate_input(&json!({"action": "nope"}), &ctx).is_err());
        assert!(tool.validate_input(&json!({"action": "search"}), &ctx).is_ok());
        assert!(tool.validate_input(&json!({"action": "list"}), &ctx).is_ok());
        assert!(tool.validate_input(&json!({"action": "write", "name": "ok-slug", "content": "body"}), &ctx).is_ok());
        assert!(tool.validate_input(&json!({"action": "write", "name": "../evil", "content": "body"}), &ctx).is_err());
        assert!(tool.validate_input(&json!({"action": "write", "name": "ok-slug"}), &ctx).is_err());
        assert!(tool.validate_input(&json!({"action": "read", "filename": "ok-slug.md"}), &ctx).is_ok());
        assert!(tool.validate_input(&json!({"action": "read", "filename": "../etc/passwd"}), &ctx).is_err());
        assert!(tool.validate_input(&json!({"action": "delete", "filename": "ok-slug"}), &ctx).is_ok());
        assert!(tool.validate_input(&json!({"action": "delete"}), &ctx).is_err());
    }

    #[tokio::test]
    async fn full_workflow_user_and_project_scopes() {
        let _lock = lock_env().await;
        let root = TempDir::new("memory-workflow");
        let home = root.path().join("oxsy-home");
        let project = root.path().join("project");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&project).unwrap();
        let _guard = EnvHomeGuard::set(&home);
        let ctx = {
            let mut ctx = root.ctx();
            ctx.cwd = project.clone();
            ctx
        };
        let tool = MemoryTool::new();

        // 1. Write a user-scope memory.
        let body = "The user always uses Neovim and prefers vim keybindings; NEVER switch to Emacs.";
        let write_user = tool
            .call(
                json!({
                    "action": "write",
                    "name": "user-editor-pref",
                    "title": "Preferred editor",
                    "description": "User prefers Neovim keybindings",
                    "type": "user",
                    "scope": "user",
                    "content": body
                }),
                &ctx,
            )
            .await
            .unwrap();
        assert!(!write_user.is_error, "{}", write_user.content);
        assert!(write_user.content.contains("Saved memory \"user-editor-pref\" to user memory"), "{}", write_user.content);
        assert!(write_user.content.contains("MEMORY.md"), "{}", write_user.content);

        let user_memory_dir = home.join("memory");
        let user_file = user_memory_dir.join("user-editor-pref.md");
        assert!(user_file.is_file(), "memory file must exist at {}", user_file.display());
        let file_text = std::fs::read_to_string(&user_file).unwrap();
        assert!(file_text.contains("name: user-editor-pref"), "{file_text}");
        assert!(file_text.contains("description: User prefers Neovim keybindings"), "{file_text}");
        assert!(file_text.contains("  type: user"), "{file_text}");
        assert!(file_text.contains(body), "{file_text}");
        let index_text = std::fs::read_to_string(user_memory_dir.join("MEMORY.md")).unwrap();
        assert!(
            index_text.contains("- [Preferred editor](user-editor-pref.md) — User prefers Neovim keybindings"),
            "{index_text}"
        );

        // 2. The system-prompt index section sees the new entry.
        let section = memory::index_prompt_section(&project).expect("memory section");
        assert!(section.contains("- [Preferred editor](user-editor-pref.md) — User prefers Neovim keybindings"), "{section}");

        // 3. Search matches case-insensitively and includes context in the snippet.
        let search = tool
            .call(json!({"action": "search", "query": "NEOVIM"}), &ctx)
            .await
            .unwrap();
        assert!(!search.is_error, "{}", search.content);
        assert!(search.content.contains("user-editor-pref.md"), "{}", search.content);
        assert!(search.content.contains("Preferred editor"), "{}", search.content);
        assert!(search.content.contains("The user always uses Neovim"), "{}", search.content);
        assert!(search.content.contains("vim keybindings"), "{}", search.content);

        // 4. Read returns the body (with or without the .md suffix).
        let read = tool
            .call(json!({"action": "read", "filename": "user-editor-pref.md"}), &ctx)
            .await
            .unwrap();
        assert!(!read.is_error, "{}", read.content);
        assert_eq!(read.content, body);
        let read_slug = tool
            .call(json!({"action": "read", "filename": "user-editor-pref"}), &ctx)
            .await
            .unwrap();
        assert_eq!(read_slug.content, body);

        // 5. Write a project-scope memory into <cwd>/.0xsy/memory.
        let project_write = tool
            .call(
                json!({
                    "action": "write",
                    "name": "build-config",
                    "title": "Build config",
                    "description": "Cargo test command",
                    "type": "project",
                    "scope": "project",
                    "content": "Run cargo test with CARGO_BUILD_JOBS=2."
                }),
                &ctx,
            )
            .await
            .unwrap();
        assert!(!project_write.is_error, "{}", project_write.content);
        assert!(project_write.content.contains("to project memory"), "{}", project_write.content);
        let project_memory_dir = project.join(".0xsy").join("memory");
        assert!(project_memory_dir.join("build-config.md").is_file());
        let project_index = std::fs::read_to_string(project_memory_dir.join("MEMORY.md")).unwrap();
        assert!(project_index.contains("- [Build config](build-config.md) — Cargo test command"), "{project_index}");

        // 6. List shows both scopes with project entries first.
        let list = tool.call(json!({"action": "list"}), &ctx).await.unwrap();
        assert!(!list.is_error, "{}", list.content);
        assert!(list.content.contains("build-config.md"), "{}", list.content);
        assert!(list.content.contains("user-editor-pref.md"), "{}", list.content);
        assert!(list.content.contains("[project]"), "{}", list.content);
        assert!(list.content.contains("[user]"), "{}", list.content);
        let project_pos = list.content.find("[project] Build config").expect("project entry");
        let user_pos = list.content.find("[user] Preferred editor").expect("user entry");
        assert!(project_pos < user_pos, "project entries must come first: {}", list.content);

        // 7. Overwriting the same slug updates the file and keeps a single index line.
        let overwrite = tool
            .call(
                json!({
                    "action": "write",
                    "name": "user-editor-pref",
                    "title": "Editor preference v2",
                    "description": "Now uses Helix",
                    "scope": "user",
                    "content": "Now uses Helix instead."
                }),
                &ctx,
            )
            .await
            .unwrap();
        assert!(!overwrite.is_error, "{}", overwrite.content);
        let index_text = std::fs::read_to_string(user_memory_dir.join("MEMORY.md")).unwrap();
        assert_eq!(index_text.matches("](user-editor-pref.md)").count(), 1, "{index_text}");
        assert!(index_text.contains("- [Editor preference v2](user-editor-pref.md) — Now uses Helix"), "{index_text}");
        assert!(!index_text.contains("Preferred editor"), "{index_text}");
        let updated_file = std::fs::read_to_string(&user_file).unwrap();
        assert!(updated_file.contains("Now uses Helix instead."), "{updated_file}");
        assert!(updated_file.contains("  type: reference"), "defaults missing type to reference: {updated_file}");
        let read_updated = tool
            .call(json!({"action": "read", "filename": "user-editor-pref"}), &ctx)
            .await
            .unwrap();
        assert_eq!(read_updated.content, "Now uses Helix instead.");

        // 8. Delete removes file and index line; project memory remains until deleted too.
        let delete_user = tool
            .call(json!({"action": "delete", "filename": "user-editor-pref"}), &ctx)
            .await
            .unwrap();
        assert!(!delete_user.is_error, "{}", delete_user.content);
        assert!(delete_user.content.contains("Deleted memory \"user-editor-pref\" from user memory"), "{}", delete_user.content);
        assert!(!user_file.exists());
        let index_text = std::fs::read_to_string(user_memory_dir.join("MEMORY.md")).unwrap();
        assert!(!index_text.contains("user-editor-pref"), "{index_text}");
        let section = memory::index_prompt_section(&project).expect("project memory still present");
        assert!(section.contains("## Project memory (.0xsy/memory)"), "{section}");
        assert!(!section.contains("## User memory"), "{section}");

        let delete_project = tool
            .call(
                json!({"action": "delete", "filename": "build-config.md", "scope": "project"}),
                &ctx,
            )
            .await
            .unwrap();
        assert!(!delete_project.is_error, "{}", delete_project.content);
        assert!(!project_memory_dir.join("build-config.md").exists());
        let project_index = std::fs::read_to_string(project_memory_dir.join("MEMORY.md")).unwrap();
        assert!(!project_index.contains("build-config"), "{project_index}");
        assert_eq!(
            memory::index_prompt_section(&project),
            None,
            "no indexes left -> no prompt section"
        );

        // Deleting a missing memory is an error result.
        let missing = tool
            .call(json!({"action": "delete", "filename": "user-editor-pref"}), &ctx)
            .await
            .unwrap();
        assert!(missing.is_error);
        assert!(missing.content.contains("no memory named"), "{}", missing.content);
    }

    #[tokio::test]
    async fn read_prefers_project_scope_and_honors_explicit_scope() {
        let _lock = lock_env().await;
        let root = TempDir::new("memory-read-scope");
        let home = root.path().join("oxsy-home");
        let project = root.path().join("project");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&project).unwrap();
        let _guard = EnvHomeGuard::set(&home);
        let mut ctx = root.ctx();
        ctx.cwd = project.clone();
        let tool = MemoryTool::new();

        for (scope, body) in [("user", "user body"), ("project", "project body")] {
            let result = tool
                .call(
                    json!({
                        "action": "write",
                        "name": "shared",
                        "title": "Shared",
                        "description": "Shared desc",
                        "scope": scope,
                        "content": body
                    }),
                    &ctx,
                )
                .await
                .unwrap();
            assert!(!result.is_error, "{}", result.content);
        }

        let default_read = tool
            .call(json!({"action": "read", "filename": "shared"}), &ctx)
            .await
            .unwrap();
        assert_eq!(default_read.content, "project body", "project scope wins by default");
        let user_read = tool
            .call(json!({"action": "read", "filename": "shared", "scope": "user"}), &ctx)
            .await
            .unwrap();
        assert_eq!(user_read.content, "user body", "explicit scope is preferred");
        let project_read = tool
            .call(json!({"action": "read", "filename": "shared", "scope": "project"}), &ctx)
            .await
            .unwrap();
        assert_eq!(project_read.content, "project body");

        // An explicit scope never falls back to the other scope.
        for (name, scope, body) in [
            ("only-user", "user", "only user body"),
            ("only-project", "project", "only project body"),
        ] {
            let result = tool
                .call(
                    json!({
                        "action": "write",
                        "name": name,
                        "title": name,
                        "description": "desc",
                        "scope": scope,
                        "content": body
                    }),
                    &ctx,
                )
                .await
                .unwrap();
            assert!(!result.is_error, "{}", result.content);
        }
        let wrong_user = tool
            .call(json!({"action": "read", "filename": "only-project", "scope": "user"}), &ctx)
            .await
            .unwrap();
        assert!(wrong_user.is_error, "explicit user scope must not read project: {}", wrong_user.content);
        assert!(wrong_user.content.contains("found in user memory"), "{}", wrong_user.content);
        assert!(!wrong_user.content.contains("only project body"), "{}", wrong_user.content);
        let wrong_project = tool
            .call(json!({"action": "read", "filename": "only-user", "scope": "project"}), &ctx)
            .await
            .unwrap();
        assert!(wrong_project.is_error, "explicit project scope must not read user: {}", wrong_project.content);
        assert!(wrong_project.content.contains("found in project memory"), "{}", wrong_project.content);
        assert!(!wrong_project.content.contains("only user body"), "{}", wrong_project.content);

        let list = tool.call(json!({"action": "list"}), &ctx).await.unwrap();
        assert!(list.content.contains("[project] Shared"), "{}", list.content);
        assert!(list.content.contains("[user] Shared"), "{}", list.content);
    }

    #[tokio::test]
    async fn path_traversal_inputs_are_rejected_without_creating_files() {
        let _lock = lock_env().await;
        let root = TempDir::new("memory-traversal");
        let home = root.path().join("oxsy-home");
        let project = root.path().join("project");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&project).unwrap();
        let _guard = EnvHomeGuard::set(&home);
        let mut ctx = root.ctx();
        ctx.cwd = project.clone();
        let tool = MemoryTool::new();

        for bad_name in ["../escape", "../../evil", "sub/dir", "Back\\slash", "..", "Bad.Name"] {
            let result = tool
                .call(
                    json!({
                        "action": "write",
                        "name": bad_name,
                        "content": "payload"
                    }),
                    &ctx,
                )
                .await
                .unwrap();
            assert!(result.is_error, "{bad_name} must be rejected: {}", result.content);
            assert!(result.content.contains("invalid slug"), "{bad_name}: {}", result.content);
            assert!(result.content.contains("[a-z0-9][a-z0-9-]{0,63}"), "slug rule must be shown: {}", result.content);
        }

        for (action, field) in [("read", "filename"), ("delete", "filename")] {
            let result = tool
                .call(json!({"action": action, field: "../etc/passwd"}), &ctx)
                .await
                .unwrap();
            assert!(result.is_error, "{action} traversal must fail: {}", result.content);
            assert!(result.content.contains("invalid slug"), "{}", result.content);
            assert!(result.content.contains("[a-z0-9][a-z0-9-]{0,63}"), "{}", result.content);
        }

        // Nothing was written outside (or inside) the memory dirs.
        assert!(!home.join("memory").exists(), "rejected write must not create the memory dir");
        assert!(!project.join(".0xsy").exists(), "rejected write must not create project memory");
        assert!(!root.path().join("escape.md").exists());
        assert!(!root.path().join("evil.md").exists());
        for dir in [root.path(), home.as_path(), project.as_path()] {
            let entries: Vec<String> = std::fs::read_dir(dir)
                .unwrap()
                .flatten()
                .map(|entry| entry.file_name().to_string_lossy().into_owned())
                .collect();
            assert!(
                entries.iter().all(|name| !name.ends_with(".md")),
                "unexpected markdown file in {}: {entries:?}",
                dir.display()
            );
        }
    }

    #[tokio::test]
    async fn write_defaults_and_delete_falls_back_across_scopes() {
        let _lock = lock_env().await;
        let root = TempDir::new("memory-defaults");
        let home = root.path().join("oxsy-home");
        let project = root.path().join("project");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&project).unwrap();
        let _guard = EnvHomeGuard::set(&home);
        let mut ctx = root.ctx();
        ctx.cwd = project.clone();
        let tool = MemoryTool::new();

        // name accepts <slug>.md and is lowercased; description defaults to the first body
        // line; type defaults to reference; scope defaults to project (same as read/delete).
        let long_first_line = format!("{} trailing words", "Default description ".repeat(5));
        let write = tool
            .call(
                json!({
                    "action": "write",
                    "name": "My-Note.md",
                    "content": format!("{long_first_line}\nsecond line")
                }),
                &ctx,
            )
            .await
            .unwrap();
        assert!(!write.is_error, "{}", write.content);
        assert!(write.content.contains("Saved memory \"my-note\" to project memory"), "{}", write.content);
        let project_memory_dir = project.join(".0xsy").join("memory");
        let file = project_memory_dir.join("my-note.md");
        assert!(file.is_file(), "default write must target project memory: {}", file.display());
        assert!(!home.join("memory").join("my-note.md").exists(), "user memory must stay untouched");
        let text = std::fs::read_to_string(&file).unwrap();
        assert!(text.contains("name: my-note"), "{text}");
        assert!(text.contains("  type: reference"), "{text}");
        assert!(text.contains("Default description"), "{text}");
        let index = std::fs::read_to_string(project_memory_dir.join("MEMORY.md")).unwrap();
        assert!(index.contains("](my-note.md)"), "{index}");
        let description_line = index.lines().find(|line| line.contains("](my-note.md)")).unwrap();
        let desc = description_line.rsplit(" — ").next().unwrap();
        assert!(desc.chars().count() <= 80, "{desc}");
        assert!(!desc.contains('\n'));

        // Invalid type is rejected with is_error.
        let bad_type = tool
            .call(
                json!({
                    "action": "write",
                    "name": "bad-type",
                    "type": "note",
                    "content": "body"
                }),
                &ctx,
            )
            .await
            .unwrap();
        assert!(bad_type.is_error);
        assert!(bad_type.content.contains("invalid `type`"), "{}", bad_type.content);

        // Project-only memory is deleted when no scope is given (project scope is the default).
        let project_write = tool
            .call(
                json!({
                    "action": "write",
                    "name": "project-only",
                    "scope": "project",
                    "content": "project scoped body"
                }),
                &ctx,
            )
            .await
            .unwrap();
        assert!(!project_write.is_error, "{}", project_write.content);
        let project_file = project.join(".0xsy").join("memory").join("project-only.md");
        assert!(project_file.is_file());
        let delete = tool
            .call(json!({"action": "delete", "filename": "project-only"}), &ctx)
            .await
            .unwrap();
        assert!(!delete.is_error, "{}", delete.content);
        assert!(delete.content.contains("from project memory"), "{}", delete.content);
        assert!(!project_file.exists());

        // A user-only memory is still found by an omitted-scope delete (fallback after project).
        let user_only = tool
            .call(
                json!({
                    "action": "write",
                    "name": "user-only",
                    "scope": "user",
                    "content": "user scoped body"
                }),
                &ctx,
            )
            .await
            .unwrap();
        assert!(!user_only.is_error, "{}", user_only.content);
        let user_file = home.join("memory").join("user-only.md");
        assert!(user_file.is_file());
        let delete = tool
            .call(json!({"action": "delete", "filename": "user-only"}), &ctx)
            .await
            .unwrap();
        assert!(!delete.is_error, "{}", delete.content);
        assert!(delete.content.contains("from user memory"), "{}", delete.content);
        assert!(!user_file.exists());

        // Missing required fields are hard errors (Err/ToolError), invalid types are errors.
        assert!(tool.call(json!({"action": "write", "name": "x"}), &ctx).await.is_err());
        assert!(tool.call(json!({"action": "write", "name": "x", "content": "   "}), &ctx).await.is_err());
        assert!(tool.call(json!({"action": "read"}), &ctx).await.is_err());
        assert!(tool.call(json!({"action": "search"}), &ctx).await.is_ok());

        let read_missing = tool
            .call(json!({"action": "read", "filename": "does-not-exist"}), &ctx)
            .await
            .unwrap();
        assert!(read_missing.is_error);
        assert!(read_missing.content.contains("no memory named"), "{}", read_missing.content);
    }

    #[tokio::test]
    async fn omitted_scope_targets_project_consistently_when_slug_exists_in_both_scopes() {
        let _lock = lock_env().await;
        let root = TempDir::new("memory-omitted-scope");
        let home = root.path().join("oxsy-home");
        let project = root.path().join("project");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&project).unwrap();
        let _guard = EnvHomeGuard::set(&home);
        let mut ctx = root.ctx();
        ctx.cwd = project.clone();
        let tool = MemoryTool::new();

        for (scope, body) in [("user", "user body"), ("project", "project body")] {
            let result = tool
                .call(
                    json!({
                        "action": "write",
                        "name": "shared",
                        "title": "Shared",
                        "description": "Shared desc",
                        "scope": scope,
                        "content": body
                    }),
                    &ctx,
                )
                .await
                .unwrap();
            assert!(!result.is_error, "{}", result.content);
        }
        let user_file = home.join("memory").join("shared.md");
        let project_file = project.join(".0xsy").join("memory").join("shared.md");

        // Read without scope sees the project copy.
        let read = tool.call(json!({"action": "read", "filename": "shared"}), &ctx).await.unwrap();
        assert_eq!(read.content, "project body");

        // Write without scope updates the project copy only; user copy is untouched.
        let write = tool
            .call(
                json!({
                    "action": "write",
                    "name": "shared",
                    "title": "Shared project v2",
                    "description": "updated project",
                    "content": "project body v2"
                }),
                &ctx,
            )
            .await
            .unwrap();
        assert!(!write.is_error, "{}", write.content);
        assert!(write.content.contains("to project memory"), "{}", write.content);
        assert!(std::fs::read_to_string(&project_file).unwrap().contains("project body v2"));
        assert!(std::fs::read_to_string(&user_file).unwrap().contains("user body"));

        // Delete without scope removes the project copy first; user copy remains.
        let delete = tool.call(json!({"action": "delete", "filename": "shared"}), &ctx).await.unwrap();
        assert!(!delete.is_error, "{}", delete.content);
        assert!(delete.content.contains("from project memory"), "{}", delete.content);
        assert!(!project_file.exists());
        assert!(user_file.is_file(), "user memory must not be deleted while project copy existed");

        // Now that only the user copy exists, omitted-scope read falls back to user memory.
        let read = tool.call(json!({"action": "read", "filename": "shared"}), &ctx).await.unwrap();
        assert_eq!(read.content, "user body");
    }

    #[tokio::test]
    async fn agent_memory_tool_is_scoped_to_its_own_directory() {
        let root = TempDir::new("agent-memory-tool");
        let agent_dir = root.path().join("agent-memory-root");
        let mut ctx = root.ctx();
        ctx.session_id = Some("sess-agent-memory".to_string());
        let tool = AgentMemoryTool::new(agent_dir.clone());
        assert_eq!(tool.name(), "memory");
        assert!(tool.description().contains("dedicated"));
        assert!(tool.is_read_only(&json!({"action": "list"})));
        assert!(tool.is_read_only(&json!({"action": "read"})));
        assert!(!tool.is_read_only(&json!({"action": "write"})));
        assert_eq!(tool.input_schema()["required"], json!(["action"]));

        let write = tool
            .call(
                json!({
                    "action": "write",
                    "name": "report-style",
                    "title": "Report style",
                    "description": "Use concise Chinese reports",
                    "type": "user",
                    "content": "Prefer concise Chinese reports."
                }),
                &ctx,
            )
            .await
            .unwrap();
        assert!(!write.is_error, "{}", write.content);
        let file = agent_dir.join("report-style.md");
        assert!(file.is_file());
        let text = std::fs::read_to_string(&file).unwrap();
        assert!(text.contains("originSessionId: sess-agent-memory"), "{text}");
        assert!(agent_dir.join("MEMORY.md").is_file());
        // The main/project memory roots are untouched.
        assert!(!crate::memory::project_memory_dir(root.path()).exists());

        let list = tool.call(json!({"action": "list"}), &ctx).await.unwrap();
        assert!(list.content.contains("[agent] Report style"), "{}", list.content);
        let read = tool
            .call(json!({"action": "read", "filename": "report-style"}), &ctx)
            .await
            .unwrap();
        assert_eq!(read.content, "Prefer concise Chinese reports.");
        let search = tool
            .call(json!({"action": "search", "query": "concise"}), &ctx)
            .await
            .unwrap();
        assert!(search.content.contains("[agent] Report style"), "{}", search.content);
        let deleted = tool
            .call(json!({"action": "delete", "filename": "report-style"}), &ctx)
            .await
            .unwrap();
        assert!(!deleted.is_error, "{}", deleted.content);
        assert!(!file.exists());
    }

    #[tokio::test]
    async fn project_memory_is_isolated_by_project_id_and_scope_filters_list_and_search() {
        let _lock = lock_env().await;
        let root = TempDir::new("memory-project-isolation");
        let home = root.path().join("oxsy-home");
        let project = root.path().join("project");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&project).unwrap();
        let _guard = EnvHomeGuard::set(&home);
        let mut ctx_a = root.ctx();
        ctx_a.cwd = project.clone();
        ctx_a.project_id = Some("proj-aaaa".into());
        let mut ctx_b = root.ctx();
        ctx_b.cwd = project.clone();
        ctx_b.project_id = Some("proj-bbbb".into());
        let tool = MemoryTool::new();

        // Same cwd, two different projects: same slug is stored in distinct directories.
        let write = |ctx: ToolContext, name: &'static str, body: &'static str| {
            let tool = MemoryTool::new();
            async move {
                tool.call(
                    json!({
                        "action": "write",
                        "name": name,
                        "title": name,
                        "description": format!("desc for {name}"),
                        "scope": "project",
                        "content": body
                    }),
                    &ctx,
                )
                .await
                .unwrap()
            }
        };
        let wa = write(ctx_a.clone(), "target-fact", "project A secret fact").await;
        assert!(!wa.is_error, "{}", wa.content);
        let wb = write(ctx_b.clone(), "target-fact", "project B different fact").await;
        assert!(!wb.is_error, "{}", wb.content);
        // User-global memory.
        let wu = tool
            .call(
                json!({
                    "action": "write",
                    "name": "user-pref",
                    "title": "User pref",
                    "description": "global preference",
                    "scope": "user",
                    "content": "user global preference"
                }),
                &ctx_a,
            )
            .await
            .unwrap();
        assert!(!wu.is_error, "{}", wu.content);

        let dir_a = memory::project_memory_dir_for(&project, Some("proj-aaaa"));
        let dir_b = memory::project_memory_dir_for(&project, Some("proj-bbbb"));
        assert_ne!(dir_a, dir_b);
        assert!(dir_a.join("target-fact.md").is_file());
        assert!(dir_b.join("target-fact.md").is_file());
        assert!(dir_a.join("target-fact.md") != dir_b.join("target-fact.md"));

        // Reads are isolated per project.
        let read_a = tool
            .call(json!({"action": "read", "filename": "target-fact"}), &ctx_a)
            .await
            .unwrap();
        assert_eq!(read_a.content, "project A secret fact");
        let read_b = tool
            .call(json!({"action": "read", "filename": "target-fact"}), &ctx_b)
            .await
            .unwrap();
        assert_eq!(read_b.content, "project B different fact");

        // list with scope=project never returns user-global memories.
        let list_project = tool
            .call(json!({"action": "list", "scope": "project"}), &ctx_a)
            .await
            .unwrap();
        assert!(list_project.content.contains("target-fact.md"), "{}", list_project.content);
        assert!(!list_project.content.contains("user-pref.md"), "{}", list_project.content);
        // list with scope=user never returns project memories.
        let list_user = tool
            .call(json!({"action": "list", "scope": "user"}), &ctx_a)
            .await
            .unwrap();
        assert!(list_user.content.contains("user-pref.md"), "{}", list_user.content);
        assert!(!list_user.content.contains("target-fact.md"), "{}", list_user.content);
        // Omitted scope keeps the combined view.
        let list_all = tool.call(json!({"action": "list"}), &ctx_a).await.unwrap();
        assert!(list_all.content.contains("target-fact.md"), "{}", list_all.content);
        assert!(list_all.content.contains("user-pref.md"), "{}", list_all.content);

        // search honors scope too: project search in B never sees A's body or user-global.
        let search_a = tool
            .call(json!({"action": "search", "query": "fact", "scope": "project"}), &ctx_a)
            .await
            .unwrap();
        assert!(search_a.content.contains("project A secret fact"), "{}", search_a.content);
        assert!(!search_a.content.contains("project B different fact"), "{}", search_a.content);
        let search_b = tool
            .call(json!({"action": "search", "query": "fact", "scope": "project"}), &ctx_b)
            .await
            .unwrap();
        assert!(search_b.content.contains("project B different fact"), "{}", search_b.content);
        assert!(!search_b.content.contains("project A secret fact"), "{}", search_b.content);
        let search_user = tool
            .call(json!({"action": "search", "query": "preference", "scope": "user"}), &ctx_a)
            .await
            .unwrap();
        assert!(search_user.content.contains("[user] User pref"), "{}", search_user.content);
        assert!(!search_user.content.contains("target-fact"), "{}", search_user.content);
        let search_user_only = tool
            .call(json!({"action": "search", "query": "secret", "scope": "user"}), &ctx_a)
            .await
            .unwrap();
        assert!(search_user_only.content.contains("No memories matching"), "{}", search_user_only.content);

        // Legacy compatibility mirror exists for the first project in this cwd only; the
        // project markers keep the shared root out of the unscoped prompt index.
        let legacy = memory::project_memory_dir(&project);
        assert!(legacy.join(memory::PROJECT_ISOLATION_MARKER).is_file());
        assert!(legacy.join("target-fact.md").is_file());
        assert_eq!(
            std::fs::read_to_string(legacy.join("target-fact.md")).unwrap().contains("project A secret fact"),
            true,
            "first project mirrored into legacy root"
        );
    }
}
