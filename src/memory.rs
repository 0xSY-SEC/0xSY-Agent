//! Cross-session long-term memory (design doc §14.7).
//!
//! Two directory-based scopes:
//!
//! * user memory: `<OXSY_HOME>/memory/` (default `~/.0xsy/memory/`), shared across sessions;
//! * project memory: `<cwd>/.0xsy/memory/`, local to the current project.
//!
//! Every memory is a Markdown file `<slug>.md` with a small frontmatter block (`name`,
//! `description`, `metadata.type`) followed by a Markdown body. Each directory keeps a
//! `MEMORY.md` index with one line per memory (`- [title](<slug>.md) — description`), which is
//! injected into the system prompt as a dynamic section so the model knows what it can read
//! through the `memory` tool.
//!
//! All helpers are synchronous: memory files are tiny and writes are quick.

use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::UNIX_EPOCH;

/// Directory name under the user home / project `.0xsy` dir.
pub const MEMORY_DIR_NAME: &str = "memory";
/// Name of the per-directory index file.
pub const MEMORY_INDEX_FILENAME: &str = "MEMORY.md";
/// Scope label for user-level memories.
pub const USER_SCOPE: &str = "user";
/// Scope label for project-level memories.
pub const PROJECT_SCOPE: &str = "project";
/// Default frontmatter `metadata.type`.
pub const DEFAULT_MEMORY_TYPE: &str = "reference";
/// Allowed memory types.
pub const MEMORY_TYPES: &[&str] = &["user", "feedback", "project", "reference"];
/// Slug pattern (documented in error messages): lowercase ASCII letter/digit first, then
/// lowercase letters, digits or hyphens, 1..=64 characters total.
pub const SLUG_RULE: &str = "[a-z0-9][a-z0-9-]{0,63}";
/// Maximum number of characters of index lines injected into the system prompt.
pub const MAX_INDEX_PROMPT_CHARS: usize = 6000;
/// Default number of search/list results.
pub const DEFAULT_SEARCH_LIMIT: usize = 10;
/// Hard cap on search/list results.
pub const MAX_SEARCH_LIMIT: usize = 50;
const SNIPPET_CONTEXT_CHARS: usize = 60;
const DEFAULT_DESCRIPTION_MAX_CHARS: usize = 80;

/// One parsed memory file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemoryEntry {
    /// `"user"` or `"project"` once loaded from a memory directory (empty after pure parsing).
    pub scope: String,
    /// Memory slug (`frontmatter.name` or the filename stem).
    pub name: String,
    /// Human-readable title (from the index line or the filename).
    pub title: String,
    /// One-line description (from frontmatter or the first body line).
    pub description: String,
    /// `metadata.type` (`user` / `feedback` / `project` / `reference`).
    pub memory_type: String,
    /// File name (`<slug>.md`).
    pub filename: String,
    /// Markdown body without frontmatter.
    pub body: String,
    /// Last modification time in milliseconds since the Unix epoch (0 after pure parsing).
    pub updated_at_ms: u64,
}

/// One search result returned by [`search_memories`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchHit {
    pub filename: String,
    pub scope: String,
    pub title: String,
    pub description: String,
    pub snippet: String,
}

/// Pure mapping from an 0xSY home directory (`~/.0xsy` or `$OXSY_HOME`) to its memory dir.
pub fn user_memory_dir_at(oxsy_home: &Path) -> PathBuf {
    oxsy_home.join(MEMORY_DIR_NAME)
}

/// User-level memory directory: `$OXSY_HOME/memory` when `OXSY_HOME` is set (non-blank),
/// otherwise `~/.0xsy/memory`, falling back to `<temp>/oxsy-memory`.
///
/// The environment is read on every call (never cached) so tests and isolated runs can
/// redirect the location through `OXSY_HOME`.
pub fn user_memory_dir() -> PathBuf {
    if let Ok(raw) = std::env::var("OXSY_HOME") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return user_memory_dir_at(Path::new(trimmed));
        }
    }
    match crate::config::home_dir() {
        Some(home) => home.join(".0xsy").join(MEMORY_DIR_NAME),
        None => std::env::temp_dir().join("oxsy-memory"),
    }
}

/// Project-level memory directory (legacy shared layout): `<cwd>/.0xsy/memory`.
///
/// Project memory written by project-scoped sessions/tools lives under
/// [`project_memory_dir_for`] (`<cwd>/.0xsy/memory/<project-key>/`) so two projects sharing the
/// same `cwd` no longer share memories. This helper keeps the legacy path for unscoped CLI
/// callers and old scripts.
pub fn project_memory_dir(cwd: &Path) -> PathBuf {
    cwd.join(".0xsy").join(MEMORY_DIR_NAME)
}

/// Marker written in the legacy memory root once any project-scoped memory directory has been
/// used in this `cwd`. When present the system-prompt index stops reading the shared legacy root
/// (preventing cross-project leaks); project-scoped callers should use
/// [`index_prompt_section_for`].
pub const PROJECT_ISOLATION_MARKER: &str = ".project-isolated";
/// Records the first project that mirrored its memories into the legacy root (compatibility).
const LEGACY_MIRROR_MARKER: &str = ".legacy-mirror-project";

/// Deterministic, filesystem-safe directory key for a project id. Plain `[A-Za-z0-9_-]` ids
/// (UUIDs etc.) are used verbatim; anything else is sanitized and suffixed with a short hash so
/// distinct ids cannot collide or escape the memory root.
pub fn project_memory_key(project_id: &str) -> String {
    let trimmed = project_id.trim();
    if !trimmed.is_empty()
        && trimmed.len() <= 80
        && trimmed != "."
        && trimmed != ".."
        && trimmed
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == '-')
    {
        return trimmed.to_string();
    }
    let sanitized: String = trimmed
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
                ch
            } else {
                '-'
            }
        })
        .take(60)
        .collect();
    let sanitized = if sanitized.is_empty() {
        "project".to_string()
    } else {
        sanitized
    };
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(trimmed.as_bytes());
    let mut suffix = String::with_capacity(8);
    for byte in digest.iter().take(4) {
        use std::fmt::Write as _;
        let _ = write!(suffix, "{byte:02x}");
    }
    format!("{sanitized}-{suffix}")
}

/// Project-scoped memory directory: `<cwd>/.0xsy/memory/<project-key>/` when `project_id` is
/// set, otherwise the legacy `<cwd>/.0xsy/memory` root.
pub fn project_memory_dir_for(cwd: &Path, project_id: Option<&str>) -> PathBuf {
    match project_id.map(str::trim).filter(|id| !id.is_empty()) {
        Some(id) => project_memory_dir(cwd).join(project_memory_key(id)),
        None => project_memory_dir(cwd),
    }
}

/// Write/update the compatibility mirror of a project-scoped memory directory into the legacy
/// `<cwd>/.0xsy/memory` root (only the first project to use this `cwd` mirrors; later projects
/// never write into the shared root). Also marks the root as project-isolated so the system
/// prompt stops exposing legacy shared entries.
pub fn mirror_project_memory_to_legacy(cwd: &Path, project_id: &str, scoped_dir: &Path) {
    let legacy = project_memory_dir(cwd);
    if scoped_dir == legacy {
        return;
    }
    let key = project_memory_key(project_id);
    with_memory_dir_lock(&legacy, || {
        if std::fs::create_dir_all(&legacy).is_err() {
            return;
        }
        let _ = atomic_write(&legacy.join(PROJECT_ISOLATION_MARKER), &format!("{key}\n"));
        let mirror_owner = std::fs::read_to_string(legacy.join(LEGACY_MIRROR_MARKER))
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        if let Some(owner) = mirror_owner.as_deref()
            && owner != key
        {
            return;
        }
        let _ = atomic_write(&legacy.join(LEGACY_MIRROR_MARKER), &format!("{key}\n"));
        let Ok(entries) = std::fs::read_dir(scoped_dir) else {
            return;
        };
        for entry in entries.flatten() {
            let Ok(file_type) = entry.file_type() else { continue };
            if !file_type.is_file() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            if name != MEMORY_INDEX_FILENAME && !is_memory_markdown(&name) {
                continue;
            }
            if let Ok(text) = std::fs::read_to_string(entry.path()) {
                let _ = atomic_write(&legacy.join(&name), &text);
            }
        }
    });
}

/// SHA-256 hex digest of a memory file's raw bytes (`None` when the file is absent).
pub fn memory_file_hash(path: &Path) -> Option<String> {
    let bytes = std::fs::read(path).ok()?;
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(&bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    Some(out)
}

/// Map of memory slug -> raw file content hash for every memory file in `dir` (used for
/// optimistic-concurrency CAS in background memory automation).
pub fn memory_snapshot_hashes(dir: &Path) -> HashMap<String, String> {
    let mut out = HashMap::new();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return out;
    };
    for entry in entries.flatten() {
        let Ok(file_type) = entry.file_type() else { continue };
        if !file_type.is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if !is_memory_markdown(&name) {
            continue;
        }
        let slug = slug_from_filename(&name);
        if let Some(hash) = memory_file_hash(&entry.path()) {
            out.insert(slug, hash);
        }
    }
    out
}

/// Directory name for custom-agent persistent memory (project scope and user scope).
pub const AGENT_MEMORY_DIR_NAME: &str = "agent-memory";
/// Directory name for custom-agent local-only persistent memory.
pub const AGENT_MEMORY_LOCAL_DIR_NAME: &str = "agent-memory-local";

/// Sanitize an agent name into a stable directory key (`[A-Za-z0-9_-]`, non-matching characters
/// replaced with `-`; empty names fall back to `unknown`). Names that need sanitization get a
/// short deterministic hash suffix so distinct names such as `a b` and `a/b` cannot collide.
pub fn agent_memory_key(agent_name: &str) -> String {
    if agent_name.is_empty() {
        return "unknown".to_string();
    }
    if agent_name
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == '-')
    {
        return agent_name.to_string();
    }
    let sanitized: String = agent_name
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
                ch
            } else {
                '-'
            }
        })
        .collect();
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(agent_name.as_bytes());
    let mut suffix = String::with_capacity(8);
    for byte in digest.iter().take(4) {
        use std::fmt::Write as _;
        let _ = write!(suffix, "{byte:02x}");
    }
    format!("{sanitized}-{suffix}")}

/// Legacy (pre-project-isolation) location of a custom agent's persistent memory directory.
///
/// The original layout keyed only by `cwd` + agent name, so two projects sharing one working
/// directory shared an agent's `project` / `local` memory. It is kept for read-back of
/// existing files: nothing here is ever deleted automatically.
///
/// * `user`    → `<OXSY_HOME>/agent-memory/<agent-key>/`
/// * `project` → `<cwd>/.0xsy/agent-memory/<agent-key>/`
/// * `local`   → `<cwd>/.0xsy/agent-memory-local/<agent-key>/`
pub fn agent_memory_legacy_dir(scope: &str, cwd: &Path, agent_name: &str) -> PathBuf {
    let key = agent_memory_key(agent_name);
    match scope.trim().to_ascii_lowercase().as_str() {
        "user" => crate::config::oxsy_home_dir()
            .unwrap_or_else(|| std::env::temp_dir().join("oxsy-agent-memory"))
            .join(AGENT_MEMORY_DIR_NAME)
            .join(key),
        "local" => cwd
            .join(".0xsy")
            .join(AGENT_MEMORY_LOCAL_DIR_NAME)
            .join(key),
        _ => cwd.join(".0xsy").join(AGENT_MEMORY_DIR_NAME).join(key),
    }
}

/// Resolve a custom agent's persistent memory directory, isolated per owning project for the
/// `project` / `local` scopes:
/// * `user`    → `<OXSY_HOME>/agent-memory/<agent-key>/` (user-global by design)
/// * `project` → `<cwd>/.0xsy/agent-memory/<project-key>/<agent-key>/`
/// * `local`   → `<cwd>/.0xsy/agent-memory-local/<project-key>/<agent-key>/`
///
/// Without a project id (unscoped CLI callers) the legacy `<agent-key>/` layout is used.
pub fn agent_memory_dir_for(
    scope: &str,
    cwd: &Path,
    project_id: Option<&str>,
    agent_name: &str,
) -> PathBuf {
    let key = agent_memory_key(agent_name);
    let with_project = |root: PathBuf| match project_id.map(str::trim).filter(|id| !id.is_empty()) {
        Some(id) => root.join(project_memory_key(id)).join(&key),
        None => root.join(&key),
    };
    match scope.trim().to_ascii_lowercase().as_str() {
        "user" => agent_memory_legacy_dir("user", cwd, agent_name),
        "local" => with_project(cwd.join(".0xsy").join(AGENT_MEMORY_LOCAL_DIR_NAME)),
        _ => with_project(cwd.join(".0xsy").join(AGENT_MEMORY_DIR_NAME)),
    }
}

/// Legacy location for `agent_name` (no project key). See [`agent_memory_legacy_dir`]; use
/// [`agent_memory_dir_for`] for new writes.
pub fn agent_memory_dir(scope: &str, cwd: &Path, agent_name: &str) -> PathBuf {
    agent_memory_dir_for(scope, cwd, None, agent_name)
}

/// Directory reads should use for a custom agent's memory: the new project-scoped directory
/// when it already contains memories, otherwise the legacy directory when that one has
/// memories (read-back of files written before project isolation). Files are never moved or
/// deleted; writes always go to the project-scoped directory.
pub fn agent_memory_effective_read_dir<'a>(
    primary: &'a Path,
    legacy: Option<&'a Path>,
) -> &'a Path {
    match legacy {
        Some(legacy)
            if project_memory_count(primary) == 0 && project_memory_count(legacy) > 0 =>
        {
            legacy
        }
        _ => primary,
    }
}

/// Build the system-prompt section for a custom agent with persistent memory. Includes the
/// dedicated directory, usage guidance and (when present) the bounded `MEMORY.md` index.
pub fn agent_memory_prompt(dir: &Path) -> String {
    agent_memory_prompt_for(dir, None)
}

/// Like [`agent_memory_prompt`] with read-back of a legacy directory when the new directory
/// is still empty (see [`agent_memory_effective_read_dir`]).
pub fn agent_memory_prompt_for(dir: &Path, legacy: Option<&Path>) -> String {
    let mut out = format!(
        "# Persistent Agent Memory\n\
Your dedicated persistent memory directory is `{root}`. It persists across sessions for this agent profile. \
Use the `memory` tool to `search`, `list`, `read`, `write`, or `delete` durable facts in this directory; all operations are scoped to it. \
Save stable user preferences, confirmed feedback, project constraints, and useful external references; never save secrets, credentials, tokens, transient task state, or large logs. Existing entries are indexed in `MEMORY.md` — update an existing memory instead of duplicating it.",
        root = dir.display()
    );
    let read_dir = agent_memory_effective_read_dir(dir, legacy);
    if let Some(index) = read_index_text(read_dir) {
        let trimmed = index.trim();
        if !trimmed.is_empty() {
            out.push_str("\n\n## Current memory index\n");
            let budget = MAX_INDEX_PROMPT_CHARS.min(6000);
            let mut used = 0usize;
            let mut truncated = false;
            for line in trimmed.lines() {
                let len = line.chars().count() + 1;
                if used + len > budget {
                    truncated = true;
                    break;
                }
                used += len;
                out.push('\n');
                out.push_str(line);
            }
            if truncated {
                out.push_str("\n... (index truncated)");
            }
        }
    }
    out
}

/// Validate a memory slug: `[a-z0-9][a-z0-9-]{0,63}`. Rejects path separators, `.`, `..`,
/// uppercase letters, spaces and anything longer than 64 characters (prevents path escape).
pub fn validate_slug(slug: &str) -> Result<(), String> {
    if slug.is_empty() {
        return Err(format!("slug must not be empty (expected {SLUG_RULE})"));
    }
    if slug.len() > 64 {
        return Err(format!("slug `{slug}` is too long (max 64 characters; expected {SLUG_RULE})"));
    }
    let bytes = slug.as_bytes();
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return Err(format!(
            "slug `{slug}` must start with a lowercase letter or digit (expected {SLUG_RULE})"
        ));
    }
    if let Some(bad) = bytes
        .iter()
        .find(|b| !(b.is_ascii_lowercase() || b.is_ascii_digit() || **b == b'-'))
    {
        return Err(format!(
            "slug `{slug}` contains invalid character {:?}; only lowercase letters, digits and hyphens are allowed (expected {SLUG_RULE})",
            *bad as char
        ));
    }
    Ok(())
}

/// Normalize a user/model supplied slug: trim, lowercase, strip an optional `.md` suffix,
/// then validate. Returns an error message containing [`SLUG_RULE`] when invalid.
pub fn normalize_slug(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.contains('/') || trimmed.contains('\\') || trimmed.contains("..") {
        return Err(format!(
            "invalid slug `{raw}`: path separators and `..` are not allowed; slugs must match {SLUG_RULE} (lowercase letters, digits and hyphens only)"
        ));
    }
    let lowered = trimmed.to_ascii_lowercase();
    let without_ext = lowered.strip_suffix(".md").unwrap_or(&lowered);
    if without_ext.is_empty() {
        return Err(format!(
            "invalid slug `{raw}`: slugs must match {SLUG_RULE} (lowercase letters, digits and hyphens only)"
        ));
    }
    validate_slug(without_ext).map(|()| without_ext.to_string()).map_err(|detail| {
        format!(
            "invalid slug `{raw}`: {detail}; slugs must match {SLUG_RULE} (lowercase letters, digits and hyphens only)"
        )
    })
}

fn slug_from_filename(filename: &str) -> String {
    let trimmed = filename.trim();
    if let Some(stem) = trimmed.strip_suffix(".md") {
        return stem.to_string();
    }
    let path = Path::new(trimmed);
    if is_markdown_extension(path) {
        if let Some(stem) = path.file_stem().and_then(|stem| stem.to_str()) {
            return stem.to_string();
        }
    }
    trimmed.to_string()
}

fn is_markdown_extension(path: &Path) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("md"))
}

/// Replace line breaks with spaces so a value fits on one index line.
fn one_line(text: &str) -> String {
    text.replace("\r\n", " ").replace(['\r', '\n'], " ").trim().to_string()
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        text.to_string()
    } else {
        text.chars().take(max_chars).collect()
    }
}

fn description_from_body(body: &str) -> String {
    let line = body
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .unwrap_or("");
    let line = one_line(line);
    truncate_chars(&line, DEFAULT_DESCRIPTION_MAX_CHARS).trim().to_string()
}

fn unquote(value: &str) -> &str {
    let trimmed = value.trim();
    if trimmed.len() >= 2
        && ((trimmed.starts_with('"') && trimmed.ends_with('"'))
            || (trimmed.starts_with('\'') && trimmed.ends_with('\'')))
    {
        &trimmed[1..trimmed.len() - 1]
    } else {
        trimmed
    }
}

fn normalize_memory_type(raw: &str) -> String {
    let lower = raw.trim().to_ascii_lowercase();
    if MEMORY_TYPES.contains(&lower.as_str()) {
        lower
    } else {
        DEFAULT_MEMORY_TYPE.to_string()
    }
}

/// Parse a memory file (frontmatter optional, tolerant of CRLF / BOM / malformed blocks).
///
/// When the frontmatter is absent or incomplete the whole text is treated as the body; the
/// name falls back to the filename stem, the description to the first body line truncated to
/// 80 characters, and the type to `reference`.
pub fn parse_memory_file(text: &str, filename: &str) -> MemoryEntry {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let lines: Vec<&str> = text.lines().collect();
    let default_name = slug_from_filename(filename);
    let mut fm_name: Option<String> = None;
    let mut fm_description: Option<String> = None;
    let mut fm_type: Option<String> = None;
    let mut body = text.trim().to_string();

    if lines.first().map(|line| line.trim()) == Some("---")
        && let Some(close_offset) = lines[1..].iter().position(|line| matches!(line.trim(), "---" | "..."))
    {
        let close = close_offset + 1;
        let mut in_metadata = false;
        for raw in &lines[1..close] {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            let indented = raw.starts_with(' ') || raw.starts_with('\t');
            if let Some((key, value)) = trimmed.split_once(':') {
                let key_lower = key.trim().to_ascii_lowercase();
                let value = unquote(value).to_string();
                if indented && in_metadata {
                    if key_lower == "type" && !value.is_empty() {
                        fm_type = Some(value);
                    }
                    continue;
                }
                in_metadata = false;
                match key_lower.as_str() {
                    "name" if !value.is_empty() => fm_name = Some(value),
                    "description" => {
                        if !value.is_empty() {
                            fm_description = Some(value);
                        }
                    }
                    "type" if !value.is_empty() => fm_type = Some(value),
                    "metadata" => in_metadata = true,
                    _ => {}
                }
            }
        }
        body = lines[close + 1..].join("\n").trim().to_string();
    }

    let name = fm_name.filter(|value| !value.trim().is_empty()).unwrap_or(default_name);
    let description = fm_description
        .map(|value| one_line(&value))
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| description_from_body(&body));
    let memory_type = fm_type
        .map(|value| value.trim().to_ascii_lowercase())
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| DEFAULT_MEMORY_TYPE.to_string());

    MemoryEntry {
        scope: String::new(),
        title: name.clone(),
        name,
        description,
        memory_type,
        filename: filename.to_string(),
        body,
        updated_at_ms: 0,
    }
}

/// Render the on-disk format for a memory file. `description` is collapsed onto one line and
/// `memory_type` falls back to `reference` when unknown.
pub fn render_memory_file(slug: &str, description: &str, memory_type: &str, content: &str) -> String {
    render_memory_file_with_origin(slug, description, memory_type, content, None)
}

/// Render a memory file, optionally recording the session that created or last refreshed it
/// under `metadata.originSessionId` (used by automatic extraction).
pub fn render_memory_file_with_origin(
    slug: &str,
    description: &str,
    memory_type: &str,
    content: &str,
    origin_session_id: Option<&str>,
) -> String {
    let description = if description.trim().is_empty() {
        description_from_body(content)
    } else {
        one_line(description)
    };
    let memory_type = normalize_memory_type(memory_type);
    let origin = origin_session_id
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(|value| format!("\n  originSessionId: {}", one_line(value)))
        .unwrap_or_default();
    let body = content.trim();
    if body.is_empty() {
        format!(
            "---\nname: {slug}\ndescription: {description}\nmetadata:\n  type: {memory_type}{origin}\n---\n"
        )
    } else {
        format!(
            "---\nname: {slug}\ndescription: {description}\nmetadata:\n  type: {memory_type}{origin}\n---\n\n{body}\n"
        )
    }
}

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);
/// Per-directory writer locks, held weakly so entries disappear once no writer holds the
/// lock (long-running processes no longer accumulate one map entry per memory directory).
static MEMORY_DIR_LOCKS: OnceLock<Mutex<HashMap<PathBuf, Weak<Mutex<()>>>>> = OnceLock::new();

fn memory_dir_lock_map() -> &'static Mutex<HashMap<PathBuf, Weak<Mutex<()>>>> {
    MEMORY_DIR_LOCKS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn memory_dir_lock_key(dir: &Path) -> PathBuf {
    if let Ok(canonical) = std::fs::canonicalize(dir) {
        return canonical;
    }
    if let (Some(parent), Some(name)) = (dir.parent(), dir.file_name()) {
        if let Ok(canonical_parent) = std::fs::canonicalize(parent) {
            return canonical_parent.join(name);
        }
    }
    dir.to_path_buf()
}

fn memory_dir_lock(dir: &Path) -> Arc<Mutex<()>> {
    let key = memory_dir_lock_key(dir);
    let mut map = memory_dir_lock_map()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some(existing) = map.get(&key).and_then(Weak::upgrade) {
        return existing;
    }
    // Drop entries whose lock is no longer held by anyone.
    map.retain(|_, weak| weak.strong_count() > 0);
    let lock = Arc::new(Mutex::new(()));
    map.insert(key, Arc::downgrade(&lock));
    lock
}

/// Run `f` while holding the process-local lock shared by every memory writer for `dir`
/// (`MemoryTool`, `AgentMemoryTool`, `save_memory*`, `delete_memory`, `memory_auto`).
///
/// Re-entrant calls are not supported: callers already holding the lock must use the
/// `*_locked` helpers.
pub fn with_memory_dir_lock<T>(dir: &Path, f: impl FnOnce() -> T) -> T {
    let lock = memory_dir_lock(dir);
    let _guard = lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    f()
}

/// Atomic file write: write a uniquely named `<file>.tmp-<pid>-<counter>` sibling and rename
/// it into place. Rename retries briefly on transient failures (Windows can reject
/// `MoveFileEx(MOVEFILE_REPLACE_EXISTING)` while another handle is open). If every attempt
/// fails the temp file is removed and the error returned: the destination is never deleted
/// and there is no non-atomic direct-write fallback.
pub fn atomic_write(path: &Path, content: &str) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let file_name = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path has no file name"))?
        .to_string_lossy()
        .into_owned();
    let counter = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp = path.with_file_name(format!(
        "{file_name}.tmp-{}-{counter}",
        std::process::id()
    ));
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
                    std::thread::sleep(std::time::Duration::from_millis(5 * u64::from(attempt + 1)));
                }
            }
        }
    }
    let _ = std::fs::remove_file(&tmp);
    Err(last_err.unwrap_or_else(|| io::Error::other("atomic rename failed")))
}

/// Parse one `- [title](<slug>.md) — description` index line.
fn parse_index_line(line: &str) -> Option<(String, String, String)> {
    let trimmed = line.trim();
    let rest = trimmed.strip_prefix("- [")?;
    let close_bracket = rest.find("](")?;
    let title = rest[..close_bracket].trim().to_string();
    let after = &rest[close_bracket + 2..];
    let close_paren = after.find(')')?;
    let target = after[..close_paren].trim();
    let target_name = target.rsplit('/').next().unwrap_or(target);
    let slug = target_name.strip_suffix(".md")?.to_string();
    if slug.is_empty() {
        return None;
    }
    let tail = after[close_paren + 1..].trim();
    let description = tail
        .strip_prefix('—')
        .or_else(|| tail.strip_prefix('–'))
        .or_else(|| tail.strip_prefix("--"))
        .or_else(|| tail.strip_prefix('-'))
        .unwrap_or(tail)
        .trim()
        .to_string();
    Some((slug, title, description))
}

fn read_index_text(dir: &Path) -> Option<String> {
    read_index_text_result(dir).ok().flatten()
}

/// Read `MEMORY.md`, distinguishing a missing index (`Ok(None)`) from real IO/read errors so
/// callers that rewrite the index never treat an unreadable old index as empty.
fn read_index_text_result(dir: &Path) -> io::Result<Option<String>> {
    match std::fs::read_to_string(dir.join(MEMORY_INDEX_FILENAME)) {
        Ok(text) => Ok(Some(text)),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err),
    }
}

fn index_line_matches(line: &str, slug: &str) -> bool {
    match parse_index_line(line) {
        Some((line_slug, _, _)) => line_slug == slug,
        None => line.contains(&format!("]({slug}.md)")),
    }
}

fn clean_index_title(title: &str) -> String {
    let cleaned = one_line(title).replace(']', ")").replace('[', "(");
    if cleaned.is_empty() {
        "Untitled memory".to_string()
    } else {
        cleaned
    }
}

/// Insert or update the index line for `slug` in `<dir>/MEMORY.md`.
///
/// Creates the directory and `MEMORY.md` (with a `# Memory Index` header) when missing,
/// replaces an existing line pointing at `<slug>.md` in place (no duplicates), appends new
/// entries, normalizes blank lines and writes atomically via a unique temp file + rename.
/// Newlines in `description` and `title` are collapsed to spaces.
pub fn upsert_index_entry(dir: &Path, title: &str, slug: &str, description: &str) -> io::Result<()> {
    validate_slug(slug).map_err(|msg| io::Error::new(io::ErrorKind::InvalidInput, msg))?;
    with_memory_dir_lock(dir, || upsert_index_entry_locked(dir, title, slug, description))
}

/// Like [`upsert_index_entry`], for callers already holding [`with_memory_dir_lock`].
pub(crate) fn upsert_index_entry_locked(
    dir: &Path,
    title: &str,
    slug: &str,
    description: &str,
) -> io::Result<()> {
    validate_slug(slug).map_err(|msg| io::Error::new(io::ErrorKind::InvalidInput, msg))?;
    std::fs::create_dir_all(dir)?;
    let path = dir.join(MEMORY_INDEX_FILENAME);
    let existing = read_index_text_result(dir)?.unwrap_or_default();
    let title = clean_index_title(title);
    let description = one_line(description);
    let new_line = format!("- [{title}]({slug}.md) — {description}");

    let mut entries: Vec<String> = Vec::new();
    let mut replaced = false;
    for raw in existing.lines() {
        let line = raw.trim();
        if line.is_empty() || line == "# Memory Index" {
            continue;
        }
        if index_line_matches(line, slug) {
            if !replaced {
                entries.push(new_line.clone());
                replaced = true;
            }
            continue;
        }
        entries.push(line.to_string());
    }
    if !replaced {
        entries.push(new_line);
    }
    let mut out = String::from("# Memory Index\n");
    if !entries.is_empty() {
        out.push('\n');
        out.push_str(&entries.join("\n"));
        out.push('\n');
    }
    atomic_write(&path, &out)
}

/// Remove the index line pointing at `<slug>.md` from `<dir>/MEMORY.md`.
/// Returns `Ok(false)` when the index file is missing or no line matched.
pub fn remove_index_entry(dir: &Path, slug: &str) -> io::Result<bool> {
    validate_slug(slug).map_err(|msg| io::Error::new(io::ErrorKind::InvalidInput, msg))?;
    with_memory_dir_lock(dir, || remove_index_entry_locked(dir, slug))
}

/// Like [`remove_index_entry`], for callers already holding [`with_memory_dir_lock`].
pub(crate) fn remove_index_entry_locked(dir: &Path, slug: &str) -> io::Result<bool> {
    validate_slug(slug).map_err(|msg| io::Error::new(io::ErrorKind::InvalidInput, msg))?;
    let path = dir.join(MEMORY_INDEX_FILENAME);
    let Some(text) = read_index_text_result(dir)? else {
        return Ok(false);
    };
    let mut kept: Vec<String> = Vec::new();
    let mut removed = false;
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line == "# Memory Index" {
            continue;
        }
        if index_line_matches(line, slug) {
            removed = true;
            continue;
        }
        kept.push(line.to_string());
    }
    if !removed {
        return Ok(false);
    }
    let mut out = String::from("# Memory Index\n");
    if !kept.is_empty() {
        out.push('\n');
        out.push_str(&kept.join("\n"));
        out.push('\n');
    }
    atomic_write(&path, &out)?;
    Ok(true)
}

fn index_entries(dir: &Path) -> HashMap<String, (String, String)> {
    let mut map = HashMap::new();
    let Some(text) = read_index_text(dir) else { return map };
    for line in text.lines() {
        if let Some((slug, title, description)) = parse_index_line(line) {
            map.insert(slug, (title, description));
        }
    }
    map
}

fn index_listing_lines(dir: &Path) -> Vec<String> {
    let Some(text) = read_index_text(dir) else { return Vec::new() };
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .filter(|line| parse_index_line(line).is_some() || line.starts_with("- ["))
        .map(str::to_string)
        .collect()
}

fn is_memory_markdown(filename: &str) -> bool {
    let trimmed = filename.trim();
    if trimmed.eq_ignore_ascii_case(MEMORY_INDEX_FILENAME) {
        return false;
    }
    is_markdown_extension(Path::new(trimmed))
}

fn scan_memory_dir(dir: &Path, scope: &str) -> Vec<MemoryEntry> {
    let index = index_entries(dir);
    let Ok(read_dir) = std::fs::read_dir(dir) else { return Vec::new() };
    let mut entries = Vec::new();
    for entry in read_dir.flatten() {
        let Ok(file_type) = entry.file_type() else { continue };
        if !file_type.is_file() {
            continue;
        }
        let filename = entry.file_name().to_string_lossy().into_owned();
        if !is_memory_markdown(&filename) {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(entry.path()) else { continue };
        let mut parsed = parse_memory_file(&text, &filename);
        parsed.scope = scope.to_string();
        let stem = slug_from_filename(&filename);
        if let Some((index_title, _)) = index.get(&stem).or_else(|| index.get(&parsed.name)) {
            if !index_title.trim().is_empty() {
                parsed.title = index_title.clone();
            }
        }
        parsed.updated_at_ms = entry
            .metadata()
            .ok()
            .and_then(|meta| meta.modified().ok())
            .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
            .map(|duration| duration.as_millis().min(u128::from(u64::MAX)) as u64)
            .unwrap_or(0);
        entries.push(parsed);
    }
    entries.sort_by(|a, b| a.filename.cmp(&b.filename));
    entries
}

/// List every memory in both directories (project entries first, then user entries). Files
/// named `MEMORY.md` and non-`.md` files are ignored; entries with the same slug in both
/// scopes are both returned. Titles come from the directory index when present, otherwise
/// from the filename/frontmatter.
pub fn list_memories(user_dir: &Path, project_dir: &Path) -> Vec<MemoryEntry> {
    let mut entries = scan_memory_dir(project_dir, PROJECT_SCOPE);
    entries.extend(scan_memory_dir(user_dir, USER_SCOPE));
    entries
}

/// List only the memories stored in one project memory directory
/// (`<cwd>/.0xsy/memory/`), sorted by filename.
pub fn list_project_memories(project_dir: &Path) -> Vec<MemoryEntry> {
    scan_memory_dir(project_dir, PROJECT_SCOPE)
}

/// Number of project memory entries (excluding `MEMORY.md` and hidden state files).
pub fn project_memory_count(project_dir: &Path) -> usize {
    scan_memory_dir(project_dir, PROJECT_SCOPE).len()
}

/// Heading of the user-level memory section in the system prompt.
pub const USER_MEMORY_SECTION_HEADING: &str = "## User memory (~/.0xsy/memory)";
/// Heading of the project-level memory section in the system prompt.
pub const PROJECT_MEMORY_SECTION_HEADING: &str = "## Project memory (.0xsy/memory)";

/// Build the dynamic system-prompt section from the two `MEMORY.md` indexes.
///
/// Returns `None` when both directories have no index entries (zero prompt pollution). The
/// index lines are capped at [`MAX_INDEX_PROMPT_CHARS`] characters; when truncated the
/// section ends with `... (index truncated)`.
pub fn index_prompt_section_at(user_dir: &Path, project_dir: &Path) -> Option<String> {
    let user_lines = index_listing_lines(user_dir);
    let project_lines = index_listing_lines(project_dir);
    if user_lines.is_empty() && project_lines.is_empty() {
        return None;
    }
    let mut out = String::from(
        "# Long-term memory\n\
你有跨会话长期记忆，下面是记忆索引（标题+一句话描述）。需要详情时用 `memory` 工具 read 读取；学到用户偏好/项目约束/重要经验时用 `memory` 工具 write 保存。\n\
注意：同一项目下可能并行存在多个不同目标（IP/域名/会话）的记忆；先核对索引里的目标是否与当前任务一致，只读取相关条目，不要把其他靶场的进度、凭据或 flag 当成当前目标的事实。",
    );
    let sections: [(&str, &Vec<String>); 2] = [
        (USER_MEMORY_SECTION_HEADING, &user_lines),
        (PROJECT_MEMORY_SECTION_HEADING, &project_lines),
    ];
    let mut remaining = MAX_INDEX_PROMPT_CHARS;
    let mut truncated = false;
    for (heading, lines) in sections {
        if lines.is_empty() {
            continue;
        }
        if remaining == 0 {
            truncated = true;
            continue;
        }
        let mut included: Vec<String> = Vec::new();
        for line in lines {
            let len = line.chars().count() + 1;
            if len > remaining {
                if remaining > 1 {
                    let mut cut: String = line.chars().take(remaining - 1).collect();
                    cut.push('…');
                    included.push(cut);
                }
                remaining = 0;
                truncated = true;
                break;
            }
            remaining -= len;
            included.push(line.clone());
        }
        if !included.is_empty() {
            out.push_str("\n\n");
            out.push_str(heading);
            for line in included {
                out.push('\n');
                out.push_str(&line);
            }
        }
    }
    if truncated {
        out.push_str("\n... (index truncated)");
    }
    Some(out)
}

/// System-prompt section for `cwd`: reads the user memory dir (`OXSY_HOME` aware) and the
/// legacy project memory dir (`<cwd>/.0xsy/memory`). Once project-scoped memory isolation has
/// been activated in this `cwd` (marker present), the shared legacy project directory is no
/// longer exposed in the prompt (project-scoped callers should use
/// [`index_prompt_section_for`]).
pub fn index_prompt_section(cwd: &Path) -> Option<String> {
    let legacy = project_memory_dir(cwd);
    if legacy.join(PROJECT_ISOLATION_MARKER).is_file() {
        // Passing a file path ensures no project index lines are read from the shared root.
        return index_prompt_section_at(&user_memory_dir(), &legacy.join(PROJECT_ISOLATION_MARKER));
    }
    index_prompt_section_at(&user_memory_dir(), &legacy)
}

/// Project-aware system-prompt section: user memory plus the caller project's isolated memory
/// directory (`<cwd>/.0xsy/memory/<project-key>/`). Equivalent to [`index_prompt_section`] for
/// `None` (legacy layout).
pub fn index_prompt_section_for(cwd: &Path, project_id: Option<&str>) -> Option<String> {
    let project_dir = project_memory_dir_for(cwd, project_id);
    if project_id
        .map(str::trim)
        .is_some_and(|p| !p.is_empty())
    {
        index_prompt_section_at(&user_memory_dir(), &project_dir)
    } else {
        index_prompt_section(cwd)
    }
}

/// Standalone project-memory index section (project entries only, no user section and no
/// `# Long-term memory` intro). Used by the Web layer when the user-memory section was
/// already added by `AgentContext::from_config` (which runs before the session's project id
/// is known). Returns `None` when the project has no index entries.
pub fn project_index_prompt_section(cwd: &Path, project_id: Option<&str>) -> Option<String> {
    let project_dir = project_memory_dir_for(cwd, project_id);
    let project_lines = index_listing_lines(&project_dir);
    if project_lines.is_empty() {
        return None;
    }
    let mut out = String::from(PROJECT_MEMORY_SECTION_HEADING);
    let mut remaining = MAX_INDEX_PROMPT_CHARS;
    let mut truncated = false;
    for line in &project_lines {
        let len = line.chars().count() + 1;
        if len > remaining {
            if remaining > 1 {
                let mut cut: String = line.chars().take(remaining - 1).collect();
                cut.push('…');
                out.push('\n');
                out.push_str(&cut);
            }
            truncated = true;
            break;
        }
        remaining -= len;
        out.push('\n');
        out.push_str(line);
    }
    if truncated {
        out.push_str("\n... (index truncated)");
    }
    Some(out)
}

fn excerpt(text: &str, max_chars: usize) -> String {
    let total = text.chars().count();
    let mut out: String = text
        .chars()
        .take(max_chars)
        .map(|ch| if ch == '\n' || ch == '\r' { ' ' } else { ch })
        .collect();
    if total > max_chars {
        out.push('…');
    }
    out
}

/// Case-insensitive contiguous substring search: returns the character index of `needle`
/// (already lowercased) in `body`, or `None`. Matching is substring-based (not a scattered
/// subsequence), consistent with the scoring in [`search_memories`].
fn find_substring_ci_char_index(body_lower: &str, needle_lower: &str) -> Option<usize> {
    if needle_lower.is_empty() {
        return None;
    }
    let byte_index = body_lower.find(needle_lower)?;
    Some(body_lower[..byte_index].chars().count())
}

fn snippet_for_terms(body: &str, terms: &[String]) -> String {
    let chars: Vec<char> = body.chars().collect();
    let body_lower = body.to_lowercase();
    let mut best: Option<(usize, usize)> = None;
    for term in terms {
        if let Some(index) = find_substring_ci_char_index(&body_lower, term) {
            let len = term.chars().count();
            if best.is_none_or(|(best_index, _)| index < best_index) {
                best = Some((index, len));
            }
        }
    }
    let Some((index, len)) = best else { return excerpt(body, 120) };
    let start = index.saturating_sub(SNIPPET_CONTEXT_CHARS);
    let end = (index + len + SNIPPET_CONTEXT_CHARS).min(chars.len());
    let mut snippet = String::new();
    if start > 0 {
        snippet.push('…');
    }
    snippet.extend(chars[start..end].iter().map(|ch| if *ch == '\n' || *ch == '\r' { ' ' } else { *ch }));
    if end < chars.len() {
        snippet.push('…');
    }
    snippet
}

/// Search memories across both scopes. The query is split on whitespace and matched
/// case-insensitively against title, description and body; every query term that matches
/// adds 1 to the score (OR semantics), results are ordered by score descending (project
/// entries keep priority on ties) and cut to `limit` (0 -> default 10, capped at 50). An empty
/// query falls back to the first `limit` entries from [`list_memories`].
pub fn search_memories(
    user_dir: &Path,
    project_dir: &Path,
    query: &str,
    limit: usize,
) -> Vec<SearchHit> {
    let limit = if limit == 0 { DEFAULT_SEARCH_LIMIT } else { limit.min(MAX_SEARCH_LIMIT) };
    let entries = list_memories(user_dir, project_dir);
    let mut terms: Vec<String> = Vec::new();
    for term in query.split_whitespace().map(str::to_lowercase) {
        if !term.is_empty() && !terms.contains(&term) {
            terms.push(term);
        }
    }
    if terms.is_empty() {
        return entries
            .into_iter()
            .take(limit)
            .map(|entry| SearchHit {
                filename: entry.filename,
                scope: entry.scope,
                title: entry.title,
                description: entry.description,
                snippet: excerpt(&entry.body, 120),
            })
            .collect();
    }

    let mut scored: Vec<(usize, SearchHit)> = Vec::new();
    for entry in entries {
        let title_lower = entry.title.to_lowercase();
        let description_lower = entry.description.to_lowercase();
        let body_lower = entry.body.to_lowercase();
        let score = terms
            .iter()
            .filter(|term| {
                title_lower.contains(term.as_str())
                    || description_lower.contains(term.as_str())
                    || body_lower.contains(term.as_str())
            })
            .count();
        if score == 0 {
            continue;
        }
        let snippet = snippet_for_terms(&entry.body, &terms);
        scored.push((
            score,
            SearchHit {
                filename: entry.filename,
                scope: entry.scope,
                title: entry.title,
                description: entry.description,
                snippet,
            },
        ));
    }
    scored.sort_by(|a, b| b.0.cmp(&a.0));
    scored.into_iter().take(limit).map(|(_, hit)| hit).collect()
}

/// Write `<dir>/<slug>.md` (frontmatter + content) atomically and upsert its index line.
/// `title` and `description` default to the description (derived from the first body line)
/// and the slug when omitted. Returns the written path.
pub fn save_memory(
    dir: &Path,
    slug: &str,
    title: &str,
    description: &str,
    memory_type: &str,
    content: &str,
) -> io::Result<PathBuf> {
    save_memory_with_origin(dir, slug, title, description, memory_type, content, None)
}

/// Like [`save_memory`], optionally recording the originating session in frontmatter
/// (`metadata.originSessionId`). Existing callers keep the original format unchanged.
pub fn save_memory_with_origin(
    dir: &Path,
    slug: &str,
    title: &str,
    description: &str,
    memory_type: &str,
    content: &str,
    origin_session_id: Option<&str>,
) -> io::Result<PathBuf> {
    validate_slug(slug).map_err(|msg| io::Error::new(io::ErrorKind::InvalidInput, msg))?;
    with_memory_dir_lock(dir, || {
        save_memory_with_origin_locked(
            dir,
            slug,
            title,
            description,
            memory_type,
            content,
            origin_session_id,
        )
    })
}

/// Like [`save_memory_with_origin`], for callers already holding [`with_memory_dir_lock`].
pub(crate) fn save_memory_with_origin_locked(
    dir: &Path,
    slug: &str,
    title: &str,
    description: &str,
    memory_type: &str,
    content: &str,
    origin_session_id: Option<&str>,
) -> io::Result<PathBuf> {
    validate_slug(slug).map_err(|msg| io::Error::new(io::ErrorKind::InvalidInput, msg))?;
    let description = if description.trim().is_empty() {
        description_from_body(content)
    } else {
        one_line(description)
    };
    let title = if title.trim().is_empty() {
        if description.is_empty() {
            slug.to_string()
        } else {
            truncate_chars(&description, DEFAULT_DESCRIPTION_MAX_CHARS)
        }
    } else {
        title.trim().to_string()
    };
    std::fs::create_dir_all(dir)?;
    let text = render_memory_file_with_origin(
        slug,
        &description,
        memory_type,
        content,
        origin_session_id,
    );
    let path = dir.join(format!("{slug}.md"));
    atomic_write(&path, &text)?;
    upsert_index_entry_locked(dir, &title, slug, &description)?;
    Ok(path)
}

/// Delete `<dir>/<slug>.md` and remove its index line. Returns whether a file or index entry
/// was removed (false when the memory does not exist).
pub fn delete_memory(dir: &Path, slug: &str) -> io::Result<bool> {
    validate_slug(slug).map_err(|msg| io::Error::new(io::ErrorKind::InvalidInput, msg))?;
    with_memory_dir_lock(dir, || delete_memory_locked(dir, slug))
}

/// Like [`delete_memory`], for callers already holding [`with_memory_dir_lock`].
pub(crate) fn delete_memory_locked(dir: &Path, slug: &str) -> io::Result<bool> {
    validate_slug(slug).map_err(|msg| io::Error::new(io::ErrorKind::InvalidInput, msg))?;
    let path = dir.join(format!("{slug}.md"));
    let existed = match std::fs::remove_file(&path) {
        Ok(()) => true,
        Err(err) if err.kind() == io::ErrorKind::NotFound => false,
        Err(err) => return Err(err),
    };
    let index_changed = remove_index_entry_locked(dir, slug)?;
    Ok(existed || index_changed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::providers::{
        LlmError, LlmProvider, LlmTurnRequest, LlmTurnResponse, TextCallback, ThinkingCallback,
    };
    use async_trait::async_trait;
    use std::sync::Arc;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("oxsy-memory-{label}-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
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

    struct NoopProvider;

    #[async_trait]
    impl LlmProvider for NoopProvider {
        async fn stream_turn<'a>(
            &'a self,
            _req: LlmTurnRequest<'a>,
            _on_text: TextCallback<'a>,
            _on_thinking: ThinkingCallback<'a>,
        ) -> Result<LlmTurnResponse, LlmError> {
            Err(LlmError::new("noop"))
        }
    }

    #[test]
    fn parse_memory_file_reads_frontmatter_and_body() {
        let text = "---\nname: rust-style\ndescription: Use tabs for indentation\nmetadata:\n  type: feedback\n---\n\nAlways use tabs.\n";
        let entry = parse_memory_file(text, "rust-style.md");
        assert_eq!(entry.name, "rust-style");
        assert_eq!(entry.title, "rust-style");
        assert_eq!(entry.description, "Use tabs for indentation");
        assert_eq!(entry.memory_type, "feedback");
        assert_eq!(entry.filename, "rust-style.md");
        assert_eq!(entry.body, "Always use tabs.");
        assert_eq!(entry.scope, "");
        assert_eq!(entry.updated_at_ms, 0);

        // CRLF line endings and a quoted description also parse.
        let crlf = "---\r\nname: crlf-note\r\ndescription: \"Quoted desc\"\r\nmetadata:\r\n  type: project\r\n---\r\nbody line\r\n";
        let entry = parse_memory_file(crlf, "crlf-note.md");
        assert_eq!(entry.name, "crlf-note");
        assert_eq!(entry.description, "Quoted desc");
        assert_eq!(entry.memory_type, "project");
        assert_eq!(entry.body, "body line");
    }

    #[test]
    fn parse_memory_file_tolerates_missing_or_broken_frontmatter() {
        let long_line = "A".repeat(120);
        let text = format!("# Heading\n\n{long_line}\nsecond line\n");
        let entry = parse_memory_file(&text, "no-frontmatter.md");
        assert_eq!(entry.name, "no-frontmatter");
        assert_eq!(entry.title, "no-frontmatter");
        assert_eq!(entry.memory_type, "reference");
        assert_eq!(entry.description, "# Heading");
        assert!(entry.body.contains(&long_line));
        assert!(entry.body.contains("second line"));

        // First body line longer than 80 chars is truncated to 80 chars.
        let entry = parse_memory_file(&format!("{long_line}\nrest"), "long-desc.md");
        assert_eq!(entry.description.chars().count(), 80);
        assert_eq!(entry.description, "A".repeat(80));

        // Broken frontmatter (no closing fence) keeps the whole text as body.
        let broken = "---\nname: broken\nthis never closes";
        let entry = parse_memory_file(broken, "broken.md");
        assert_eq!(entry.name, "broken");
        assert!(entry.body.contains("this never closes"));
    }

    #[test]
    fn slug_validation_rejects_traversal_and_invalid_characters() {
        assert!(validate_slug("a").is_ok());
        assert!(validate_slug("preferred-editor-2").is_ok());
        assert!(validate_slug(&"a".repeat(64)).is_ok());
        for bad in [
            "",
            "-leading",
            "Upper",
            "a/b",
            "a\\b",
            "..",
            "a..b",
            "a b",
            "a.b",
            "a_b",
            &"a".repeat(65),
        ] {
            assert!(validate_slug(bad).is_err(), "expected {bad:?} to be rejected");
        }

        assert_eq!(normalize_slug("  My-Memory.MD ").unwrap(), "my-memory");
        assert_eq!(normalize_slug("plain").unwrap(), "plain");
        for traversal in ["../etc/passwd", "../../evil", "sub/dir", "..\\evil", "MEMORY.md/.."] {
            let err = normalize_slug(traversal).unwrap_err();
            assert!(err.contains(SLUG_RULE), "error must state the slug rule: {err}");
        }
    }

    #[test]
    fn upsert_index_entry_updates_in_place_appends_and_cleans_newlines() {
        let tmp = TempDir::new("index-upsert");
        let dir = tmp.path();

        upsert_index_entry(dir, "First memory", "first", "first description").unwrap();
        let index_path = dir.join("MEMORY.md");
        let text = std::fs::read_to_string(&index_path).unwrap();
        assert!(text.starts_with("# Memory Index\n"), "{text}");
        assert!(text.contains("- [First memory](first.md) — first description"), "{text}");

        // Updating the same slug replaces the line in place and sanitizes newlines.
        upsert_index_entry(dir, "First updated", "first", "line one\nline two\r\nline three").unwrap();
        let text = std::fs::read_to_string(&index_path).unwrap();
        assert_eq!(text.matches("](first.md)").count(), 1, "{text}");
        assert!(text.contains("- [First updated](first.md) — line one line two line three"), "{text}");
        assert!(!text.contains("First memory"), "{text}");
        assert!(!text.contains("line one\nline two"), "{text}");

        // A second slug is appended after the first.
        upsert_index_entry(dir, "Second", "second", "second description").unwrap();
        let text = std::fs::read_to_string(&index_path).unwrap();
        let first_pos = text.find("](first.md)").unwrap();
        let second_pos = text.find("](second.md)").unwrap();
        assert!(first_pos < second_pos, "{text}");
        assert!(!text.contains("\n\n\n"), "blank lines are normalized: {text}");

        // No temporary file is left behind.
        let leftovers: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.contains(".tmp-"))
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");

        // Invalid slugs are rejected by the index helpers too.
        assert!(upsert_index_entry(dir, "Bad", "../evil", "desc").is_err());
    }

    #[test]
    fn remove_index_entry_removes_only_the_matching_line() {
        let tmp = TempDir::new("index-remove");
        let dir = tmp.path();

        // Missing index file: nothing to remove.
        assert!(!remove_index_entry(dir, "first").unwrap());

        upsert_index_entry(dir, "First", "first", "desc one").unwrap();
        upsert_index_entry(dir, "Second", "second", "desc two").unwrap();

        assert!(remove_index_entry(dir, "first").unwrap());
        let text = std::fs::read_to_string(dir.join("MEMORY.md")).unwrap();
        assert!(!text.contains("first.md"), "{text}");
        assert!(text.contains("- [Second](second.md) — desc two"), "{text}");

        // Removing a missing slug reports false and leaves the file untouched.
        assert!(!remove_index_entry(dir, "missing").unwrap());
        assert!(remove_index_entry(dir, "second").unwrap());
        let text = std::fs::read_to_string(dir.join("MEMORY.md")).unwrap();
        assert_eq!(text, "# Memory Index\n");

        assert!(remove_index_entry(dir, "../evil").is_err());
    }

    #[test]
    fn save_and_delete_memory_roundtrip_with_index() {
        let tmp = TempDir::new("save-delete");
        let dir = tmp.path().join("memory");

        let path = save_memory(&dir, "pref-editor", "Editor choice", "Uses vim keybindings", "user", "Always use vim.").unwrap();
        assert_eq!(path, dir.join("pref-editor.md"));
        let file_text = std::fs::read_to_string(&path).unwrap();
        assert!(file_text.starts_with("---\nname: pref-editor\ndescription: Uses vim keybindings\nmetadata:\n  type: user\n---\n"), "{file_text}");
        assert!(file_text.contains("Always use vim."));
        let index_text = std::fs::read_to_string(dir.join("MEMORY.md")).unwrap();
        assert!(index_text.contains("- [Editor choice](pref-editor.md) — Uses vim keybindings"), "{index_text}");

        let parsed = parse_memory_file(&file_text, "pref-editor.md");
        assert_eq!(parsed.body, "Always use vim.");
        assert_eq!(parsed.memory_type, "user");

        assert!(delete_memory(&dir, "pref-editor").unwrap());
        assert!(!path.exists());
        let index_text = std::fs::read_to_string(dir.join("MEMORY.md")).unwrap();
        assert!(!index_text.contains("pref-editor.md"), "{index_text}");
        assert!(!delete_memory(&dir, "pref-editor").unwrap());
    }

    #[test]
    fn list_memories_lists_project_first_and_uses_index_titles() {
        let tmp = TempDir::new("list");
        let user_dir = tmp.path().join("home").join("memory");
        let project_dir = tmp.path().join("project").join(".0xsy").join("memory");

        save_memory(&user_dir, "shared", "User shared", "User scope desc", "user", "user body").unwrap();
        save_memory(&project_dir, "shared", "Project shared", "Project scope desc", "project", "project body").unwrap();
        save_memory(&user_dir, "only-user", "Only user", "User only desc", "reference", "user only body").unwrap();
        // Extra non-memory files must be ignored.
        std::fs::write(user_dir.join("notes.txt"), "not a memory").unwrap();
        std::fs::write(project_dir.join("MEMORY.md.tmp-1"), "temp").unwrap();

        let entries = list_memories(&user_dir, &project_dir);
        let filenames: Vec<(String, String)> = entries
            .iter()
            .map(|entry| (entry.scope.clone(), entry.filename.clone()))
            .collect();
        assert_eq!(
            filenames,
            vec![
                ("project".to_string(), "shared.md".to_string()),
                ("user".to_string(), "only-user.md".to_string()),
                ("user".to_string(), "shared.md".to_string()),
            ],
            "project entries come first; both scopes list the same slug"
        );
        let project_entry = &entries[0];
        assert_eq!(project_entry.title, "Project shared");
        assert_eq!(project_entry.description, "Project scope desc");
        assert_eq!(project_entry.body, "project body");
        assert!(project_entry.updated_at_ms > 0);
        assert_eq!(entries[1].title, "Only user");
        assert_eq!(entries[2].title, "User shared");
        assert_eq!(entries[2].body, "user body");
    }

    #[test]
    fn prompt_section_is_none_when_empty_and_lists_both_scopes() {
        let tmp = TempDir::new("prompt");
        let user_dir = tmp.path().join("home").join("memory");
        let project_dir = tmp.path().join("project").join(".0xsy").join("memory");

        assert_eq!(index_prompt_section_at(&user_dir, &project_dir), None);
        std::fs::create_dir_all(&user_dir).unwrap();
        std::fs::create_dir_all(&project_dir).unwrap();
        std::fs::write(user_dir.join("MEMORY.md"), "").unwrap();
        std::fs::write(project_dir.join("MEMORY.md"), "# Memory Index\n").unwrap();
        assert_eq!(index_prompt_section_at(&user_dir, &project_dir), None);

        save_memory(&user_dir, "pref-a", "Preference A", "User desc", "user", "body a").unwrap();
        save_memory(&project_dir, "rule-b", "Rule B", "Project desc", "project", "body b").unwrap();

        let section = index_prompt_section_at(&user_dir, &project_dir).expect("prompt section");
        assert!(section.starts_with("# Long-term memory\n"), "{section}");
        assert!(section.contains("memory` 工具 read"), "{section}");
        assert!(section.contains("memory` 工具 write"), "{section}");
        assert!(section.contains("## User memory (~/.0xsy/memory)"), "{section}");
        assert!(section.contains("## Project memory (.0xsy/memory)"), "{section}");
        assert!(section.contains("- [Preference A](pref-a.md) — User desc"), "{section}");
        assert!(section.contains("- [Rule B](rule-b.md) — Project desc"), "{section}");

        // Only the project scope has entries: only that subsection is advertised.
        let empty_user = tmp.path().join("empty-home");
        let only_project = index_prompt_section_at(&empty_user, &project_dir).expect("section");
        assert!(!only_project.contains("## User memory"), "{only_project}");
        assert!(only_project.contains("## Project memory (.0xsy/memory)"), "{only_project}");
    }

    #[test]
    fn prompt_section_truncates_index_over_budget() {
        let tmp = TempDir::new("prompt-budget");
        let user_dir = tmp.path().join("user-memory");
        let project_dir = tmp.path().join("project-memory");
        std::fs::create_dir_all(&user_dir).unwrap();

        let mut index = String::from("# Memory Index\n\n");
        for i in 0..200 {
            index.push_str(&format!(
                "- [Entry {i:03}](entry-{i:03}.md) — {}\n",
                "description ".repeat(8).trim()
            ));
        }
        std::fs::write(user_dir.join("MEMORY.md"), index).unwrap();

        let section = index_prompt_section_at(&user_dir, &project_dir).expect("section");
        assert!(section.contains("- [Entry 000](entry-000.md)"), "{section}");
        assert!(section.ends_with("\n... (index truncated)"), "{section}");
        assert!(!section.contains("entry-199.md"), "tail entries must be cut");
        let index_part: usize = section
            .lines()
            .filter(|line| line.starts_with("- ["))
            .map(|line| line.chars().count())
            .sum();
        assert!(index_part <= MAX_INDEX_PROMPT_CHARS, "index lines: {index_part}");
    }

    #[test]
    fn search_memories_scores_matches_and_returns_context_snippets() {
        let tmp = TempDir::new("search");
        let user_dir = tmp.path().join("user-memory");
        let project_dir = tmp.path().join("project-memory");

        let context = format!("{}keyword target context{}", "before ".repeat(12), " after".repeat(12));
        save_memory(&user_dir, "alpha", "Alpha widget", "About widgets", "reference", &context).unwrap();
        save_memory(&project_dir, "beta", "Beta widget", "Only widget in desc", "reference", "unrelated body text").unwrap();
        save_memory(&user_dir, "gamma", "Gamma", "Nothing matching", "reference", "plain text body").unwrap();

        // Case-insensitive match with a snippet showing ~60 chars of context around the hit.
        let hits = search_memories(&user_dir, &project_dir, "KEYWORD", 10);
        assert_eq!(hits.len(), 1, "{hits:?}");
        assert_eq!(hits[0].filename, "alpha.md");
        assert_eq!(hits[0].scope, "user");
        assert_eq!(hits[0].title, "Alpha widget");
        assert_eq!(hits[0].description, "About widgets");
        assert!(hits[0].snippet.contains("keyword target context"), "{}", hits[0].snippet);
        assert!(hits[0].snippet.contains("before"), "snippet should include preceding context: {}", hits[0].snippet);
        assert!(hits[0].snippet.contains("after"), "snippet should include following context: {}", hits[0].snippet);
        let snippet_chars = hits[0].snippet.chars().count();
        assert!(snippet_chars <= 60 + "keyword".len() + 60 + 4, "too long: {snippet_chars}");

        // Two terms: beta matches only "widget" (description), alpha matches both terms.
        let hits = search_memories(&user_dir, &project_dir, "alpha widget", 10);
        assert_eq!(hits.len(), 2, "{hits:?}");
        assert_eq!(hits[0].filename, "alpha.md", "higher score ranks first");
        assert_eq!(hits[1].filename, "beta.md");

        // Empty query falls back to the first entries (project first) and honors limit.
        let hits = search_memories(&user_dir, &project_dir, "   ", 2);
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].filename, "beta.md");
        assert_eq!(hits[0].scope, "project");
        assert_eq!(hits[1].filename, "alpha.md");

        // No match returns empty; zero limit uses the default instead of returning nothing.
        assert!(search_memories(&user_dir, &project_dir, "nomatchword", 10).is_empty());
        assert_eq!(search_memories(&user_dir, &project_dir, "", 0).len(), 3);
    }

    #[tokio::test]
    async fn user_memory_dir_honors_oxsy_home_env_on_every_call() {
        let _lock = crate::mcp::integration_tests::OXSY_HOME_ENV_LOCK.lock().await;
        let tmp = TempDir::new("env-home");
        let home = tmp.path().join("custom-home");
        let _guard = EnvHomeGuard::set(&home);
        assert_eq!(user_memory_dir(), home.join("memory"));
        assert_eq!(user_memory_dir_at(&home), home.join("memory"));

        let other = tmp.path().join("other-home");
        unsafe { std::env::set_var("OXSY_HOME", &other) };
        assert_eq!(user_memory_dir(), other.join("memory"), "env is re-read without caching");
    }

    #[tokio::test]
    async fn from_config_injects_memory_index_for_normal_mode_only() {
        let _lock = crate::mcp::integration_tests::OXSY_HOME_ENV_LOCK.lock().await;
        let tmp = TempDir::new("from-config");
        let home = tmp.path().join("oxsy-home");
        let project = tmp.path().join("project");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&project).unwrap();
        let _guard = EnvHomeGuard::set(&home);

        save_memory(
            &user_memory_dir_at(&home),
            "user-pref",
            "User preference",
            "Prefers vim",
            "user",
            "Always use vim keybindings.",
        )
        .unwrap();
        save_memory(
            &project_memory_dir(&project),
            "project-rule",
            "Project rule",
            "Run cargo test",
            "project",
            "Always run cargo test before committing.",
        )
        .unwrap();

        let cfg = crate::config::Config {
            model: "test-model".into(),
            cwd: project.clone(),
            ..crate::config::Config::default()
        };
        let registry = Arc::new(crate::tools::ToolRegistry::new());
        let ctx = crate::core::AgentContext::from_config(&cfg, Arc::new(NoopProvider), Arc::clone(&registry));
        let memory_section = ctx
            .system_prompt
            .dynamic_sections()
            .iter()
            .find(|section| section.starts_with("# Long-term memory"))
            .unwrap_or_else(|| panic!("memory section missing: {:?}", ctx.system_prompt.dynamic_sections()));
        assert!(memory_section.contains("- [User preference](user-pref.md) — Prefers vim"), "{memory_section}");
        assert!(memory_section.contains("- [Project rule](project-rule.md) — Run cargo test"), "{memory_section}");
        assert!(
            memory_section.contains("同一项目下可能并行存在多个不同目标"),
            "memory index must warn that one project can hold multiple targets: {memory_section}"
        );

        // Coordinator mode never injects the memory section.
        let coordinator_cfg = crate::config::Config {
            coordinator_mode: true,
            ..cfg.clone()
        };
        let coordinator = crate::core::AgentContext::from_config(
            &coordinator_cfg,
            Arc::new(NoopProvider),
            Arc::clone(&registry),
        );
        assert!(
            coordinator.system_prompt.dynamic_sections().iter().all(|section| !section.starts_with("# Long-term memory")),
            "{:?}",
            coordinator.system_prompt.dynamic_sections()
        );
        assert!(!coordinator.system_prompt.render().contains("# Long-term memory"));

        // With no memory anywhere the section is completely absent.
        let empty_home = tmp.path().join("empty-home");
        let empty_project = tmp.path().join("empty-project");
        std::fs::create_dir_all(&empty_home).unwrap();
        std::fs::create_dir_all(&empty_project).unwrap();
        let _empty_guard = EnvHomeGuard::set(&empty_home);
        let empty_cfg = crate::config::Config {
            model: "test-model".into(),
            cwd: empty_project,
            ..crate::config::Config::default()
        };
        let empty = crate::core::AgentContext::from_config(&empty_cfg, Arc::new(NoopProvider), registry);
        assert!(
            empty.system_prompt.dynamic_sections().iter().all(|section| !section.starts_with("# Long-term memory")),
            "{:?}",
            empty.system_prompt.dynamic_sections()
        );
    }

    #[test]
    fn non_ascii_filenames_do_not_panic_on_suffix_checks() {
        assert_eq!(slug_from_filename("笔记-备忘"), "笔记-备忘");
        assert_eq!(slug_from_filename("笔记.MD"), "笔记");
        assert_eq!(slug_from_filename("笔记.md"), "笔记");
        assert!(is_memory_markdown("笔记.md"));
        assert!(is_memory_markdown("笔记.MD"));
        assert!(!is_memory_markdown("笔记.txt"));
        assert!(!is_memory_markdown("笔记-备忘"));
        assert!(!is_memory_markdown("MEMORY.md"));

        let tmp = TempDir::new("non-ascii-scan");
        let dir = tmp.path();
        std::fs::write(dir.join("笔记-备忘"), "stray file").unwrap();
        std::fs::write(dir.join("真正的记忆.md"), "body").unwrap();
        let entries = list_project_memories(dir);
        assert_eq!(entries.len(), 1, "{entries:?}");
        assert_eq!(entries[0].filename, "真正的记忆.md");
        assert_eq!(entries[0].name, "真正的记忆");
    }

    #[test]
    fn agent_memory_key_keeps_clean_names_and_disambiguates_sanitized_ones() {
        assert_eq!(agent_memory_key("memo-worker_1"), "memo-worker_1");
        assert_eq!(agent_memory_key(""), "unknown");
        let space = agent_memory_key("a b");
        let slash = agent_memory_key("a/b");
        assert_ne!(space, slash, "distinct invalid names must not collide");
        assert!(space.starts_with("a-b-"), "{space}");
        assert!(slash.starts_with("a-b-"), "{slash}");
        for key in [space, slash, agent_memory_key("记忆")] {
            assert!(
                key.chars().all(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == '-'),
                "unsafe key {key}"
            );
        }
    }

    #[test]
    fn concurrent_saves_preserve_every_index_entry() {
        let tmp = TempDir::new("concurrent-save");
        let dir = tmp.path().join("memory");
        let slugs: Vec<String> = (0..12).map(|i| format!("fact-{i}")).collect();
        std::thread::scope(|scope| {
            for slug in &slugs {
                let dir = dir.clone();
                let slug = slug.clone();
                scope.spawn(move || {
                    for round in 0..6 {
                        save_memory(
                            &dir,
                            &slug,
                            &format!("Title {slug}"),
                            &format!("Description {slug} round {round}"),
                            "reference",
                            &format!("Body {slug} round {round}"),
                        )
                        .unwrap();
                    }
                });
            }
        });
        let index = std::fs::read_to_string(dir.join("MEMORY.md")).unwrap();
        assert!(index.starts_with("# Memory Index\n"), "{index}");
        for slug in &slugs {
            assert_eq!(
                index.matches(&format!("]({slug}.md)")).count(),
                1,
                "missing/duplicated index entry for {slug}: {index}"
            );
        }
        let entries = list_project_memories(&dir);
        assert_eq!(entries.len(), slugs.len(), "{entries:?}");
        let leftovers: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.contains(".tmp-"))
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
    }

    #[test]
    fn concurrent_atomic_writes_use_unique_temp_files_and_leave_no_debris() {
        let tmp = TempDir::new("atomic-concurrent");
        let target = tmp.path().join("shared.txt");
        let payloads: Vec<String> = (0..10)
            .map(|i| format!("payload-{i}-{}", "x".repeat(64)))
            .collect();
        std::thread::scope(|scope| {
            for payload in &payloads {
                let target = target.clone();
                scope.spawn(move || {
                    for _ in 0..10 {
                        atomic_write(&target, payload).unwrap();
                    }
                });
            }
        });
        let final_text = std::fs::read_to_string(&target).unwrap();
        assert!(payloads.contains(&final_text), "torn content: {final_text}");
        let leftovers: Vec<String> = std::fs::read_dir(tmp.path())
            .unwrap()
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.contains(".tmp-"))
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
    }

    #[test]
    fn upsert_and_remove_propagate_index_read_errors_instead_of_overwriting() {
        let tmp = TempDir::new("index-read-error");
        let dir = tmp.path();
        let blocked = dir.join("MEMORY.md");
        std::fs::create_dir_all(&blocked).unwrap();
        assert!(upsert_index_entry(dir, "Title", "slug", "desc").is_err());
        assert!(blocked.is_dir(), "the unreadable path must not be replaced");
        assert!(remove_index_entry(dir, "slug").is_err());
        assert!(blocked.is_dir());
    }

    #[test]
    fn atomic_write_failure_keeps_destination_and_cleans_temp_file() {
        let tmp = TempDir::new("atomic-fail");
        let target = tmp.path().join("target-dir");
        std::fs::create_dir_all(&target).unwrap();
        assert!(atomic_write(&target, "data").is_err());
        assert!(target.is_dir(), "a failed rename must not delete or replace the destination");
        let leftovers: Vec<String> = std::fs::read_dir(tmp.path())
            .unwrap()
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.contains(".tmp-"))
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
    }

    #[test]
    fn search_uses_contiguous_case_insensitive_substring_matching() {
        let tmp = TempDir::new("search-substring");
        let user_dir = tmp.path().join("user-memory");
        let project_dir = tmp.path().join("project-memory");
        save_memory(
            &user_dir,
            "scattered",
            "Scattered",
            "letters apart",
            "reference",
            "alpha beta gamma delta",
        )
        .unwrap();

        // "abg" is a subsequence but not a contiguous substring: no hit.
        assert!(search_memories(&user_dir, &project_dir, "abg", 10).is_empty());
        // Case-insensitive contiguous substring matches and the snippet finds the hit.
        let hits = search_memories(&user_dir, &project_dir, "BETA", 10);
        assert_eq!(hits.len(), 1, "{hits:?}");
        assert!(hits[0].snippet.contains("beta"), "{}", hits[0].snippet);
    }

    #[test]
    fn memory_dir_lock_map_does_not_accumulate_dead_entries() {
        let tmp = TempDir::new("lock-weak");
        let mut dead_keys = Vec::new();
        for i in 0..5 {
            let dir = tmp.path().join(format!("m{i}"));
            std::fs::create_dir_all(&dir).unwrap();
            dead_keys.push(memory_dir_lock_key(&dir));
            with_memory_dir_lock(&dir, || ());
        }
        // Acquiring a lock for another directory prunes weak entries whose strong count hit
        // zero, so dead per-directory locks are not kept forever.
        let final_dir = tmp.path().join("m-final");
        std::fs::create_dir_all(&final_dir).unwrap();
        with_memory_dir_lock(&final_dir, || ());
        let map = memory_dir_lock_map().lock().unwrap();
        for key in &dead_keys {
            assert!(!map.contains_key(key), "dead lock entry was not pruned: {}", key.display());
        }
        // The currently-acquired (then dropped) final entry may still be present until the
        // next prune; it must be weak so the map does not own the mutex.
        if let Some(weak) = map.get(&memory_dir_lock_key(&final_dir)) {
            assert_eq!(weak.strong_count(), 0, "map must hold only weak references");
        }
    }

    #[test]
    fn project_memory_dir_is_isolated_per_project_id_and_keys_are_safe() {
        let cwd = Path::new("/tmp/shared-cwd");
        let legacy = project_memory_dir(cwd);
        assert_eq!(legacy, cwd.join(".0xsy").join("memory"));
        let a = project_memory_dir_for(cwd, Some("proj-aaaa"));
        let b = project_memory_dir_for(cwd, Some("proj-bbbb"));
        assert_ne!(a, b, "different projects sharing a cwd get distinct memory dirs");
        assert_eq!(a, legacy.join("proj-aaaa"));
        assert_eq!(b, legacy.join("proj-bbbb"));
        assert_eq!(project_memory_dir_for(cwd, None), legacy);
        assert_eq!(project_memory_dir_for(cwd, Some("   ")), legacy);
        // Path traversal / odd characters are sanitized with a hash suffix (no escape).
        let evil = project_memory_dir_for(cwd, Some("../../etc/passwd"));
        let evil_key = evil.file_name().unwrap().to_string_lossy().into_owned();
        assert!(!evil_key.contains('/') && !evil_key.contains('\\') && !evil_key.contains(".."));
        assert!(evil.starts_with(&legacy));
        // Distinct unsafe ids never collide after sanitization.
        let x = project_memory_key("a/b");
        let y = project_memory_key("a:b");
        assert_ne!(x, y);
        assert_eq!(project_memory_key(" 950a-uuid  "), "950a-uuid");
    }

    #[test]
    fn isolated_legacy_mirror_marks_root_and_prompt_for_uses_project_dir() {
        let tmp = TempDir::new("isolated-mirror");
        let cwd = tmp.path();
        let scoped = project_memory_dir_for(cwd, Some("proj-a"));
        save_memory(&scoped, "fact-a", "Fact A", "desc a", "project", "body a").unwrap();
        mirror_project_memory_to_legacy(cwd, "proj-a", &scoped);
        let legacy = project_memory_dir(cwd);
        assert!(legacy.join(PROJECT_ISOLATION_MARKER).is_file());
        // Compatibility mirror contains the project's files and index.
        assert!(legacy.join("fact-a.md").is_file());
        assert!(std::fs::read_to_string(legacy.join(MEMORY_INDEX_FILENAME))
            .unwrap()
            .contains("fact-a.md"));
        // Another project never mirrors into the shared legacy root and reads its own dir.
        let scoped_b = project_memory_dir_for(cwd, Some("proj-b"));
        save_memory(&scoped_b, "fact-b", "Fact B", "desc b", "project", "body b").unwrap();
        mirror_project_memory_to_legacy(cwd, "proj-b", &scoped_b);
        assert!(!legacy.join("fact-b.md").exists(), "second project must not write shared root");
        assert_eq!(
            list_project_memories(&scoped_b)
                .into_iter()
                .map(|e| e.filename)
                .collect::<Vec<_>>(),
            vec!["fact-b.md".to_string()]
        );
        assert!(list_project_memories(&scoped)
            .iter()
            .all(|e| e.filename != "fact-b.md"));

        // Prompt index for an isolated cwd stops exposing the shared legacy root...
        if let Some(section) = index_prompt_section(cwd) {
            assert!(!section.contains("fact-a.md"), "{section}");
            assert!(!section.contains("fact-b.md"), "{section}");
        }
        // ...while the project-aware helper shows only the requested project's index.
        let section_a = index_prompt_section_for(cwd, Some("proj-a")).expect("proj-a section");
        assert!(section_a.contains("fact-a.md"), "{section_a}");
        assert!(!section_a.contains("fact-b.md"), "{section_a}");
        let section_b = index_prompt_section_for(cwd, Some("proj-b")).expect("proj-b section");
        assert!(section_b.contains("fact-b.md"), "{section_b}");
        assert!(!section_b.contains("fact-a.md"), "{section_b}");
    }
}
