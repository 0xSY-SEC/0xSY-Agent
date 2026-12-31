//! Automated long-term memory maintenance (ZCode-inspired memory automation).
//!
//! After a successful root-agent turn, 0xSY-Agent schedules a *background* model call that
//! reviews the latest turn and updates the project's memory directory
//! (`<cwd>/.0xsy/memory/`):
//!
//! * **Extraction** — saves durable user preferences, feedback, project constraints and
//!   reference pointers as small Markdown files (`memory::save_memory_with_origin`) and
//!   updates `MEMORY.md`. Existing project memories are included in the prompt so the model
//!   can update them in place instead of creating duplicates. Direct `memory` tool writes in
//!   the same turn skip extraction.
//! * **Consolidation (dream)** — once the project memory grows past
//!   [`DEFAULT_CONSOLIDATE_MIN_FILES`] and at least
//!   [`DEFAULT_CONSOLIDATE_INTERVAL_MS`] has elapsed since the last consolidation, a
//!   restricted background pass merges duplicate/obsolete facts and prunes the index. The
//!   timestamp lives in `<project memory>/.last-consolidated`.
//!
//! Scheduling is best-effort and never blocks or fails a user turn: one running job plus one
//! latest-pending job per session, process-local project locks around memory mutation,
//! bounded prompt sizes and a fixed request timeout. Headless one-shot runs (`oxsy -p`) do
//! not schedule automation (matching ZCode's headless extraction gate).

use crate::memory;
use crate::prompts::SystemPrompt;
use crate::providers::{LlmError, LlmProvider, LlmTurnRequest};
use crate::usage::{UsageMeta, UsageSource, UsageStore};
use anthropic::types::messages::{
    ContentBlockParam, MessageContentParam, MessageParam, ToolResultBlockParamContent,
};
use std::collections::{HashMap, HashSet};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Default for `memory_auto_extract` in loaded settings.
pub const DEFAULT_MEMORY_AUTO_EXTRACT: bool = true;
/// Default for `memory_auto_consolidate` in loaded settings.
pub const DEFAULT_MEMORY_AUTO_CONSOLIDATE: bool = true;
/// Minimum number of project memory files before automatic consolidation runs.
pub const DEFAULT_CONSOLIDATE_MIN_FILES: usize = 12;
/// Minimum interval between automatic consolidations (24 hours).
pub const DEFAULT_CONSOLIDATE_INTERVAL_MS: u64 = 24 * 60 * 60 * 1000;
/// Hidden timestamp file written after a successful consolidation.
pub const CONSOLIDATE_STAMP_FILE: &str = ".last-consolidated";

const MAX_SAVES_EXTRACT: usize = 8;
const MAX_DELETES_EXTRACT: usize = 4;
const MAX_SAVES_CONSOLIDATE: usize = 16;
const MAX_DELETES_CONSOLIDATE: usize = 16;
const MAX_MEMORY_CONTENT_CHARS: usize = 4_000;
const MAX_MEMORY_TITLE_CHARS: usize = 120;
const MAX_MEMORY_DESCRIPTION_CHARS: usize = 200;
const MAX_TURN_TRANSCRIPT_CHARS: usize = 16_000;
const MAX_EXISTING_MEMORY_CHARS: usize = 20_000;
const MODEL_TIMEOUT: Duration = Duration::from_secs(60);

const EXTRACTION_SYSTEM_PROMPT: &str = "\
You maintain the project's long-term memory for 0xSY-Agent, a coding and security-testing agent. \
Analyze the latest user/assistant turn and decide which durable facts are worth remembering in future sessions.

Memory types:
- user: stable user role, expertise, goals, or preferences.
- feedback: user corrections or confirmed collaboration preferences. The body must include `Why:` and `How to apply:`.
- project: project-specific constraints, decisions, or context that cannot be derived from the code. The body must include `Why:` and `How to apply:`.
- reference: pointers to external resources (URLs, dashboards, docs) to consult later.

Rules:
- Base the extraction ONLY on the latest conversation turn provided below. Do not call any tools, scan the source code, or re-visit targets to verify anything — decide from this turn alone.
- Save only reusable, long-lived facts. If nothing in this turn is worth persisting, return an empty plan (`{\"memories\":[],\"delete\":[]}`).
- Never save secrets, credentials, API keys, tokens, transient task progress, one-off scan output, or facts already documented in CLAUDE.md or the codebase, unless you are correcting or updating an existing memory.
- Existing project memories are listed below by slug. Reuse an existing slug to update that memory instead of creating a duplicate. Delete a slug only when the latest turn clearly makes it obsolete or wrong.
- Keep one fact per file; titles are short, descriptions are one line for recall, bodies are concise Markdown. Convert relative dates (for example \"yesterday\" or \"next Friday\") to absolute dates when the context makes them known.
- Return STRICT JSON only, with no Markdown fences and no commentary:
{\"memories\":[{\"name\":\"kebab-slug\",\"title\":\"short title\",\"description\":\"one-line recall description\",\"type\":\"user|feedback|project|reference\",\"content\":\"markdown body\"}],\"delete\":[\"existing-slug\"]}
- Use empty arrays when nothing should change. Save at most 8 memories and delete at most 4. Slugs must match [a-z0-9][a-z0-9-]{0,63}.";

const CONSOLIDATION_SYSTEM_PROMPT: &str = "\
You consolidate the project's long-term memory for 0xSY-Agent, a coding and security-testing agent. \
Review the existing project memories and produce a cleaner, smaller, non-redundant set.

Rules:
- Merge duplicate or overlapping facts into the clearest existing slug (or a concise new slug).
- Tighten titles, one-line descriptions and bodies; convert relative dates to absolute dates when known.
- Resolve contradictions using the latest facts, preserving `Why:` and `How to apply:` for feedback/project memories.
- Delete only clearly obsolete, contradicted, or duplicate entries. Never invent facts that are not present.
- Never store secrets, credentials, tokens, or transient task logs.
- Return STRICT JSON only, with no Markdown fences and no commentary:
{\"memories\":[{\"name\":\"kebab-slug\",\"title\":\"short title\",\"description\":\"one-line recall description\",\"type\":\"user|feedback|project|reference\",\"content\":\"markdown body\"}],\"delete\":[\"old-slug\"]}
- Include only files that should be written or updated, plus old slugs that should be removed. Use empty arrays when nothing needs changing. Save at most 16 memories and delete at most 16.";

/// One validated memory save operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedMemory {
    pub slug: String,
    pub title: String,
    pub description: String,
    pub memory_type: String,
    pub content: String,
}

/// Validated operations produced by a memory model call.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MemoryPlan {
    pub saves: Vec<PlannedMemory>,
    pub deletes: Vec<String>,
}

/// Result of applying one plan to the project memory directory.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ApplySummary {
    pub saved: usize,
    pub deleted: usize,
    pub skipped: usize,
    /// Failed save/delete operations; non-zero means the plan was not fully applied.
    pub failed: usize,
}

#[derive(Debug, Clone)]
struct TurnContext {
    transcript: String,
    signature: u64,
    direct_write: bool,
}

struct ExtractionJob {
    session_id: String,
    cwd: PathBuf,
    llm: Arc<dyn LlmProvider>,
    transcript: String,
    extract: bool,
    consolidate: bool,
    /// Token usage ledger shared with the provider layer (`None` disables usage records).
    usage_store: Option<Arc<UsageStore>>,
    /// Owning project id / name captured from the agent context.
    project_id: Option<String>,
    project_name: Option<String>,
    /// Session title snapshot (injected by the Web layer when available).
    session_title: Option<String>,
    /// Web run id of the run that scheduled this job.
    run_id: Option<String>,
    /// Requested model of the session (recorded as `requested_model`; the effective model
    /// comes from the provider response).
    requested_model: String,
}

#[derive(Default)]
struct SessionQueue {
    running: bool,
    pending: Option<ExtractionJob>,
    last_signature: Option<u64>,
}

static SESSION_QUEUES: OnceLock<Mutex<HashMap<String, SessionQueue>>> = OnceLock::new();
/// Per-project-memory-directory async locks, held weakly so entries vanish once no job uses
/// them. Keys are canonicalized paths so symlinked / relative spellings share one lock.
static PROJECT_LOCKS: OnceLock<Mutex<HashMap<PathBuf, Weak<tokio::sync::Mutex<()>>>>> =
    OnceLock::new();

fn session_queues() -> &'static Mutex<HashMap<String, SessionQueue>> {
    SESSION_QUEUES.get_or_init(|| Mutex::new(HashMap::new()))
}

fn project_lock_key(dir: &Path) -> PathBuf {
    if let Ok(canonical) = std::fs::canonicalize(dir) {
        return canonical;
    }
    if let (Some(parent), Some(name)) = (dir.parent(), dir.file_name())
        && let Ok(canonical_parent) = std::fs::canonicalize(parent)
    {
        return canonical_parent.join(name);
    }
    dir.to_path_buf()
}

fn project_lock(dir: &Path) -> Arc<tokio::sync::Mutex<()>> {
    let key = project_lock_key(dir);
    let mut map = PROJECT_LOCKS
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some(existing) = map.get(&key).and_then(Weak::upgrade) {
        return existing;
    }
    map.retain(|_, weak| weak.strong_count() > 0);
    let lock = Arc::new(tokio::sync::Mutex::new(()));
    map.insert(key, Arc::downgrade(&lock));
    lock
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis().min(u128::from(u64::MAX)) as u64)
        .unwrap_or(0)
}

fn take_chars(text: &str, max_chars: usize) -> String {
    text.chars().take(max_chars).collect()
}

fn truncate_middle(text: &str, max_chars: usize) -> String {
    let total = text.chars().count();
    if total <= max_chars {
        return text.to_string();
    }
    let head_budget = max_chars / 4;
    let tail_budget = max_chars.saturating_sub(head_budget + 80);
    let head: String = text.chars().take(head_budget).collect();
    let tail: String = text
        .chars()
        .skip(total.saturating_sub(tail_budget))
        .collect();
    format!("{head}\n... [middle omitted to fit memory context] ...\n{tail}")
}

fn plain_user_text(message: &MessageParam) -> Option<String> {
    if message.kind() != "user" {
        return None;
    }
    let content = message.content()?;
    let text = match &*content {
        MessageContentParam::Text(text) => text.clone(),
        MessageContentParam::Blocks(blocks) => {
            let mut parts = Vec::new();
            for block in blocks {
                if let ContentBlockParam::Text(text) = block {
                    if !text.text.trim().is_empty() {
                        parts.push(text.text.as_str());
                    }
                }
            }
            if parts.is_empty() {
                return None;
            }
            parts.join("\n")
        }
        _ => return None,
    };
    crate::session_meta::clean_user_visible_text(&text)
}

fn is_substantive_prompt(text: &str) -> bool {
    let trimmed = text.trim();
    if trimmed.chars().count() < 4 {
        return false;
    }
    let words = trimmed.split_whitespace().count();
    let cjk = trimmed
        .chars()
        .filter(|ch| ('\u{4e00}'..='\u{9fff}').contains(ch))
        .count();
    words >= 3 || cjk >= 4
}

fn failed_tool_result_ids(messages: &[MessageParam]) -> HashSet<String> {
    let mut failed = HashSet::new();
    for message in messages {
        if message.kind() != "user" {
            continue;
        }
        let Some(content) = message.content() else { continue };
        let MessageContentParam::Blocks(blocks) = &*content else {
            continue;
        };
        for block in blocks {
            let ContentBlockParam::ToolResult(result) = block else {
                continue;
            };
            let flagged = result.is_error.unwrap_or(false);
            let error_marker = matches!(
                &result.content,
                Some(ToolResultBlockParamContent::Text(text))
                    if text.trim_start().starts_with("<tool_use_error>")
            );
            if flagged || error_marker {
                failed.insert(result.tool_use_id.clone());
            }
        }
    }
    failed
}

fn has_direct_memory_write(messages: &[MessageParam]) -> bool {
    let failed_ids = failed_tool_result_ids(messages);
    for message in messages {
        if message.kind() != "assistant" {
            continue;
        }
        let Some(content) = message.content() else { continue };
        let MessageContentParam::Blocks(blocks) = &*content else {
            continue;
        };
        for block in blocks {
            let ContentBlockParam::ToolUse(tool_use) = block else {
                continue;
            };
            if tool_use.name != crate::tools::memory::MEMORY_TOOL_NAME {
                continue;
            }
            let action = tool_use
                .input
                .get("action")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            if matches!(action.as_str(), "write" | "delete")
                && !failed_ids.contains(&tool_use.id)
            {
                return true;
            }
        }
    }
    false
}

fn assistant_text(message: &MessageParam) -> String {
    let Some(content) = message.content() else {
        return String::new();
    };
    match &*content {
        MessageContentParam::Text(text) => text.clone(),
        MessageContentParam::Blocks(blocks) => blocks
            .iter()
            .filter_map(|block| match block {
                ContentBlockParam::Text(text) => Some(text.text.as_str()),
                _ => None,
            })
            .collect::<Vec<_>>()
            .join("\n"),
        _ => String::new(),
    }
}

/// Inspect `messages[from_index..]` and return the latest real user turn, if any. Synthetic
/// notifications, tool results, `Continue` prompts and trivial inputs are ignored.
fn analyze_turn(messages: &[MessageParam], from_index: usize) -> Option<TurnContext> {
    let start = from_index.min(messages.len());
    let slice = &messages[start..];
    let (relative_user, user_text) = slice
        .iter()
        .enumerate()
        .rev()
        .find_map(|(index, message)| {
            let text = plain_user_text(message)?;
            is_substantive_prompt(&text).then_some((index, text))
        })?;
    let turn = &slice[relative_user..];
    let direct_write = has_direct_memory_write(turn);
    let raw = crate::context::compact::render_transcript(turn);
    let transcript = truncate_middle(&raw, MAX_TURN_TRANSCRIPT_CHARS);
    let final_text = turn
        .iter()
        .rev()
        .find(|message| message.kind() == "assistant")
        .map(assistant_text)
        .unwrap_or_default();
    let mut hasher = DefaultHasher::new();
    user_text.hash(&mut hasher);
    final_text.hash(&mut hasher);
    Some(TurnContext {
        transcript,
        signature: hasher.finish(),
        direct_write,
    })
}

fn format_project_memories(dir: &Path) -> String {
    let entries = memory::list_project_memories(dir);
    if entries.is_empty() {
        return "(none yet)".to_string();
    }
    let mut out = String::new();
    let mut remaining = MAX_EXISTING_MEMORY_CHARS;
    let total = entries.len();
    for entry in entries {
        let slug = entry
            .filename
            .strip_suffix(".md")
            .unwrap_or(&entry.filename)
            .to_string();
        let body = if entry.body.trim().is_empty() {
            "(empty)"
        } else {
            entry.body.trim()
        };
        let piece = format!(
            "### {slug}\n- title: {}\n- description: {}\n- type: {}\n\n{}\n\n",
            entry.title.trim(),
            entry.description.trim(),
            entry.memory_type.trim(),
            body
        );
        if piece.chars().count() > remaining {
            if remaining > 80 {
                out.push_str(&take_chars(&piece, remaining.saturating_sub(1)));
                out.push_str("…\n");
            }
            out.push_str("(more memories omitted for brevity)\n");
            break;
        }
        remaining -= piece.chars().count();
        out.push_str(&piece);
    }
    if out.is_empty() && total > 0 {
        "(memory snapshot could not fit)".to_string()
    } else {
        out
    }
}

fn slugify_title(title: &str) -> Option<String> {
    let mut slug = String::new();
    let mut last_dash = false;
    for ch in title.trim().to_ascii_lowercase().chars() {
        if ch.is_ascii_lowercase() || ch.is_ascii_digit() {
            slug.push(ch);
            last_dash = false;
        } else if !last_dash && !slug.is_empty() {
            slug.push('-');
            last_dash = true;
        }
        if slug.len() >= 64 {
            break;
        }
    }
    while slug.ends_with('-') {
        slug.pop();
    }
    memory::validate_slug(&slug).ok().map(|()| slug)
}

fn normalize_memory_type(raw: Option<&str>) -> String {
    match raw.map(|value| value.trim().to_ascii_lowercase()) {
        Some(value) if memory::MEMORY_TYPES.contains(&value.as_str()) => value,
        _ => memory::DEFAULT_MEMORY_TYPE.to_string(),
    }
}

/// Parse strict JSON from a memory model reply. Tolerates Markdown fences / surrounding
/// prose by extracting the outermost `{...}` object; returns `None` for malformed output.
pub fn parse_memory_plan(raw: &str, max_saves: usize, max_deletes: usize) -> Option<MemoryPlan> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.eq_ignore_ascii_case("Nothing to save.")
        || trimmed.eq_ignore_ascii_case("Nothing to save")
    {
        return Some(MemoryPlan::default());
    }
    let start = trimmed.find('{')?;
    let end = trimmed.rfind('}')?;
    if end < start {
        return None;
    }
    let value: serde_json::Value =
        serde_json::from_str(&trimmed[start..=end]).ok()?;
    let object = value.as_object()?;
    // Either array may be omitted (treated as empty), but the object must contain at least
    // one of them (`memories` or `delete`/`deletes`) so `{}` is still rejected as malformed.
    let has_memories = object.contains_key("memories");
    let delete_value = object.get("delete").or_else(|| object.get("deletes"));
    if !has_memories && delete_value.is_none() {
        return None;
    }
    let empty: &[serde_json::Value] = &[];
    let memory_items: &[serde_json::Value] = match object.get("memories") {
        None | Some(serde_json::Value::Null) => empty,
        Some(value) => value.as_array()?.as_slice(),
    };
    let delete_items: &[serde_json::Value] = match delete_value {
        None | Some(serde_json::Value::Null) => empty,
        Some(value) => value.as_array()?.as_slice(),
    };
    let mut plan = MemoryPlan::default();
    let mut seen_saves: HashMap<String, usize> = HashMap::new();

    for item in memory_items {
        if plan.saves.len() >= max_saves {
            break;
        }
        let Some(object) = item.as_object() else {
            continue;
        };
        let Some(content) = object
            .get("content")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
        else {
            continue;
        };
        let content = take_chars(content, MAX_MEMORY_CONTENT_CHARS);
        let title = object
            .get("title")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .unwrap_or("");
        let raw_name = object
            .get("name")
            .or_else(|| object.get("slug"))
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .unwrap_or("");
        let slug = if raw_name.is_empty() {
            let Some(slug) = slugify_title(title) else {
                continue;
            };
            slug
        } else {
            match memory::normalize_slug(raw_name) {
                Ok(slug) => slug,
                Err(_) => {
                    let Some(slug) = slugify_title(title).or_else(|| slugify_title(raw_name))
                    else {
                        continue;
                    };
                    slug
                }
            }
        };
        let description = object
            .get("description")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .map(|value| take_chars(value, MAX_MEMORY_DESCRIPTION_CHARS))
            .unwrap_or_default();
        let title = take_chars(title, MAX_MEMORY_TITLE_CHARS);
        let memory_type = normalize_memory_type(
            object.get("type").and_then(serde_json::Value::as_str),
        );
        let planned = PlannedMemory {
            slug: slug.clone(),
            title,
            description,
            memory_type,
            content,
        };
        if let Some(index) = seen_saves.get(&slug) {
            plan.saves[*index] = planned;
        } else {
            seen_saves.insert(slug, plan.saves.len());
            plan.saves.push(planned);
        }
    }

    let mut seen_deletes = HashSet::new();
    for item in delete_items {
        if plan.deletes.len() >= max_deletes {
            break;
        }
        let Some(raw) = item.as_str() else { continue };
        let Ok(slug) = memory::normalize_slug(raw) else {
            continue;
        };
        if seen_deletes.insert(slug.clone()) {
            plan.deletes.push(slug);
        }
    }
    Some(plan)
}

fn existing_project_map(dir: &Path) -> HashMap<String, memory::MemoryEntry> {
    memory::list_project_memories(dir)
        .into_iter()
        .map(|entry| {
            let slug = entry
                .filename
                .strip_suffix(".md")
                .unwrap_or(&entry.filename)
                .to_string();
            (slug, entry)
        })
        .collect()
}

/// Content hashes captured before the model call, used for optimistic-concurrency CAS.
type MemoryHashes = HashMap<String, String>;

/// Apply a validated plan to `<project memory>/`. Existing values are compared before saving
/// so repeated extraction does not rewrite unchanged files. A baseline snapshot is taken at
/// apply time (direct callers) and enforced as a CAS guard.
#[cfg(test)]
fn apply_plan(dir: &Path, plan: &MemoryPlan, origin_session_id: &str) -> ApplySummary {
    memory::with_memory_dir_lock(dir, || {
        let baseline = memory::memory_snapshot_hashes(dir);
        apply_plan_locked(dir, plan, origin_session_id, false, Some(&baseline)).unwrap_or_default()
    })
}

/// Apply a plan while holding the memory-directory lock. Any save failure skips every delete
/// so a partially failed plan can never erase the existing memories. When `protect_non_empty`
/// is set (dream consolidation), the delete phase also verifies from the actual directory
/// contents that at least one memory will remain.
///
/// `baseline` is the content-hash snapshot captured before the model call. Saves and deletes
/// only touch files whose current content hash still matches the snapshot; files created,
/// modified or deleted concurrently (e.g. by the `memory` tool while the model was running)
/// are skipped so a stale plan can never clobber fresh writes.
fn apply_plan_locked(
    dir: &Path,
    plan: &MemoryPlan,
    origin_session_id: &str,
    protect_non_empty: bool,
    baseline: Option<&MemoryHashes>,
) -> Result<ApplySummary, String> {
    let computed_baseline: MemoryHashes;
    let baseline = match baseline {
        Some(b) => b,
        None => {
            computed_baseline = memory::memory_snapshot_hashes(dir);
            &computed_baseline
        }
    };
    let existing = existing_project_map(dir);
    let mut summary = ApplySummary::default();
    let mut saved_slugs = HashSet::new();
    let mut save_failed = false;
    for save in &plan.saves {
        let path = dir.join(format!("{}.md", save.slug));
        let current_hash = memory::memory_file_hash(&path);
        let snapshot_hash = baseline.get(&save.slug);
        let unchanged_since_snapshot = match (snapshot_hash, current_hash.as_deref()) {
            (None, None) => true,
            (Some(expected), Some(current)) => expected == current,
            _ => false,
        };
        if !unchanged_since_snapshot {
            summary.skipped += 1;
            saved_slugs.insert(save.slug.clone());
            tracing::info!(
                slug = %save.slug,
                "memory automation skipped save: file changed concurrently after snapshot"
            );
            continue;
        }
        if let Some(current) = existing.get(&save.slug) {
            let same = current.body.trim() == save.content.trim()
                && current.description.trim() == save.description.trim()
                && current.memory_type.trim().eq_ignore_ascii_case(&save.memory_type)
                && (save.title.trim().is_empty()
                    || current.title.trim() == save.title.trim());
            if same {
                summary.skipped += 1;
                saved_slugs.insert(save.slug.clone());
                continue;
            }
        }
        match memory::save_memory_with_origin_locked(
            dir,
            &save.slug,
            &save.title,
            &save.description,
            &save.memory_type,
            &save.content,
            Some(origin_session_id),
        ) {
            Ok(_) => {
                summary.saved += 1;
                saved_slugs.insert(save.slug.clone());
            }
            Err(err) => {
                summary.failed += 1;
                summary.skipped += 1;
                save_failed = true;
                tracing::debug!(slug = %save.slug, %err, "memory automation could not save memory");
            }
        }
    }

    let mut candidate_deletes: Vec<String> = Vec::new();
    let mut seen_deletes = HashSet::new();
    for slug in &plan.deletes {
        if saved_slugs.contains(slug) {
            summary.skipped += 1;
            continue;
        }
        // Only delete files that existed at snapshot time and are still byte-identical to it.
        let Some(snapshot_hash) = baseline.get(slug) else {
            summary.skipped += 1;
            continue;
        };
        let current_hash = memory::memory_file_hash(&dir.join(format!("{slug}.md")));
        if current_hash.as_deref() != Some(snapshot_hash.as_str()) {
            summary.skipped += 1;
            tracing::info!(
                %slug,
                "memory automation skipped delete: file changed concurrently after snapshot"
            );
            continue;
        }
        if !seen_deletes.insert(slug.clone()) {
            summary.skipped += 1;
            continue;
        }
        candidate_deletes.push(slug.clone());
    }

    if save_failed {
        summary.skipped += candidate_deletes.len();
        tracing::warn!(
            skipped_deletes = candidate_deletes.len(),
            "memory plan had save failures; skipping all deletes to preserve existing memories"
        );
        return Ok(summary);
    }

    if protect_non_empty {
        let current_count = memory::project_memory_count(dir);
        let deletable_count = candidate_deletes
            .iter()
            .filter(|slug| dir.join(format!("{slug}.md")).is_file())
            .count();
        if current_count == 0 || current_count <= deletable_count {
            return Err(
                "memory consolidation attempted to delete every memory without retaining a replacement; skipped"
                    .to_string(),
            );
        }
    }

    for slug in &candidate_deletes {
        match memory::delete_memory_locked(dir, slug) {
            Ok(true) => summary.deleted += 1,
            Ok(false) => summary.skipped += 1,
            Err(err) => {
                summary.failed += 1;
                summary.skipped += 1;
                tracing::debug!(%slug, %err, "memory automation could not delete memory");
            }
        }
    }
    Ok(summary)
}

async fn call_memory_model(
    llm: &Arc<dyn LlmProvider>,
    system_text: &str,
    prompt: String,
    usage: Option<&UsageMeta>,
) -> Result<String, String> {
    let system = SystemPrompt::from_text(system_text.to_string());
    let messages = vec![MessageParam::user(prompt)];
    let mut collected = String::new();
    let started = std::time::Instant::now();
    let call = async {
        let mut on_text = |delta: &str| {
            collected.push_str(delta);
        };
        let mut on_thinking = |_delta: &str| {};
        llm.stream_turn(
            LlmTurnRequest {
                system: &system,
                messages: &messages,
                tools: Vec::new(),
                reasoning_effort: Some("none"),
                on_retry: None,
                usage,
            },
            &mut on_text,
            &mut on_thinking,
        )
        .await
    };
    let response: Result<Result<crate::providers::LlmTurnResponse, LlmError>, _> =
        tokio::time::timeout(MODEL_TIMEOUT, call).await;
    let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let log_context = match usage {
        Some(meta) => crate::logs::LogContext {
            project_id: meta.project_id.clone(),
            session_id: meta.session_id.clone(),
            task_id: meta.task_id.clone(),
        },
        None => crate::logs::LogContext::default(),
    };
    let requested_model = usage
        .map(|meta| meta.requested_model.clone())
        .filter(|model| !model.trim().is_empty())
        .unwrap_or_else(|| "unknown".to_string());
    match response {
        Ok(Ok(response)) => {
            let model = if response.effective_model.trim().is_empty() {
                requested_model.as_str()
            } else {
                response.effective_model.as_str()
            };
            let turn_usage = &response.message.usage;
            crate::logs::log_llm_request(
                &log_context,
                model,
                turn_usage.input_tokens,
                turn_usage.output_tokens,
                turn_usage.cache_read_input_tokens.unwrap_or(0),
                turn_usage.cache_creation_input_tokens.unwrap_or(0),
                duration_ms,
                None,
            );
            if collected.trim().is_empty() {
                Ok(response.message.text())
            } else {
                Ok(collected)
            }
        }
        Ok(Err(err)) => {
            crate::logs::log_llm_request(
                &log_context,
                &requested_model,
                0,
                0,
                0,
                0,
                duration_ms,
                Some(&err.message),
            );
            Err(err.message)
        }
        Err(_) => {
            let error = "memory automation model request timed out";
            crate::logs::log_llm_request(
                &log_context,
                &requested_model,
                0,
                0,
                0,
                0,
                duration_ms,
                Some(error),
            );
            Err(error.to_string())
        }
    }
}

fn extraction_user_prompt(existing: &str, transcript: &str) -> String {
    format!(
        "## Existing project memories\n{existing}\n\n## Latest conversation turn\n\
Extract memories only from the conversation turn below. Do not call tools, scan the source code, or re-visit targets to verify it. If nothing is worth persisting, return an empty plan.\n\n{transcript}"
    )
}

fn consolidation_user_prompt(existing: &str, transcript: Option<&str>) -> String {
    let mut prompt = format!("## Existing project memories\n{existing}\n");
    if let Some(transcript) = transcript.filter(|text| !text.trim().is_empty()) {
        prompt.push_str("\n## Recent turn context (for resolving contradictions)\n");
        prompt.push_str(transcript);
    }
    prompt
}

async fn extract_locked(
    llm: &Arc<dyn LlmProvider>,
    cwd: &Path,
    project_id: Option<&str>,
    session_id: &str,
    transcript: &str,
    usage: Option<&UsageMeta>,
) -> Result<ApplySummary, String> {
    let dir = memory::project_memory_dir_for(cwd, project_id);
    // Snapshot the existing memories + content hashes under the directory lock BEFORE the
    // model call; the hashes serve as the CAS baseline when applying the returned plan.
    let (existing, baseline) = memory::with_memory_dir_lock(&dir, || {
        (format_project_memories(&dir), memory::memory_snapshot_hashes(&dir))
    });
    let prompt = extraction_user_prompt(&existing, transcript);
    let raw = call_memory_model(llm, EXTRACTION_SYSTEM_PROMPT, prompt, usage).await?;
    let plan = parse_memory_plan(&raw, MAX_SAVES_EXTRACT, MAX_DELETES_EXTRACT)
        .ok_or_else(|| "memory extraction returned invalid JSON".to_string())?;
    let summary = memory::with_memory_dir_lock(&dir, || {
        apply_plan_locked(&dir, &plan, session_id, false, Some(&baseline))
    })?;
    if let Some(pid) = project_id.map(str::trim).filter(|p| !p.is_empty()) {
        memory::mirror_project_memory_to_legacy(cwd, pid, &dir);
    }
    Ok(summary)
}

fn consolidation_stamp_path(dir: &Path) -> PathBuf {
    dir.join(CONSOLIDATE_STAMP_FILE)
}

fn last_consolidated_ms(dir: &Path) -> u64 {
    std::fs::read_to_string(consolidation_stamp_path(dir))
        .ok()
        .and_then(|text| text.trim().parse::<u64>().ok())
        .unwrap_or(0)
}

/// Whether automatic consolidation should run now (enough memories and the interval elapsed).
pub fn consolidation_due(cwd: &Path) -> bool {
    consolidation_due_for(cwd, None)
}

/// Project-aware [`consolidation_due`] using the isolated project memory directory.
pub fn consolidation_due_for(cwd: &Path, project_id: Option<&str>) -> bool {
    let dir = memory::project_memory_dir_for(cwd, project_id);
    if memory::project_memory_count(&dir) < DEFAULT_CONSOLIDATE_MIN_FILES {
        return false;
    }
    now_ms().saturating_sub(last_consolidated_ms(&dir)) >= DEFAULT_CONSOLIDATE_INTERVAL_MS
}

async fn consolidate_locked(
    llm: &Arc<dyn LlmProvider>,
    cwd: &Path,
    project_id: Option<&str>,
    session_id: &str,
    transcript: Option<&str>,
    usage: Option<&UsageMeta>,
) -> Result<ApplySummary, String> {
    let dir = memory::project_memory_dir_for(cwd, project_id);
    let existing_count = memory::project_memory_count(&dir);
    if existing_count == 0 {
        return Ok(ApplySummary::default());
    }
    let (existing, baseline) = memory::with_memory_dir_lock(&dir, || {
        (format_project_memories(&dir), memory::memory_snapshot_hashes(&dir))
    });
    let prompt = consolidation_user_prompt(&existing, transcript);
    let raw = call_memory_model(llm, CONSOLIDATION_SYSTEM_PROMPT, prompt, usage).await?;
    let plan = parse_memory_plan(&raw, MAX_SAVES_CONSOLIDATE, MAX_DELETES_CONSOLIDATE)
        .ok_or_else(|| "memory consolidation returned invalid JSON".to_string())?;
    // Apply and stamp under the shared memory-directory lock. The guard inside
    // `apply_plan_locked` uses the CAS baseline + actual post-save directory contents and
    // skips all deletes if any save failed; the stamp is only written after a fully successful
    // pass that left at least one memory behind.
    let summary = memory::with_memory_dir_lock(&dir, || -> Result<ApplySummary, String> {
        let summary = apply_plan_locked(&dir, &plan, session_id, true, Some(&baseline))?;
        if summary.failed > 0 {
            return Err(format!(
                "memory consolidation had {} failed operation(s); skipped deletes and did not update the consolidation stamp",
                summary.failed
            ));
        }
        let retained = memory::project_memory_count(&dir);
        if retained == 0 {
            return Err(
                "memory consolidation left no memories; consolidation stamp not updated"
                    .to_string(),
            );
        }
        std::fs::create_dir_all(&dir)
            .map_err(|err| format!("cannot create memory dir: {err}"))?;
        memory::atomic_write(&consolidation_stamp_path(&dir), &format!("{}\n", now_ms()))
            .map_err(|err| format!("cannot write consolidation stamp: {err}"))?;
        Ok(summary)
    })?;
    if let Some(pid) = project_id.map(str::trim).filter(|p| !p.is_empty()) {
        memory::mirror_project_memory_to_legacy(cwd, pid, &dir);
    }
    Ok(summary)
}

/// Build the usage attribution metadata for one background memory model call.
fn memory_usage_meta(job: &ExtractionJob, source: UsageSource, agent: &str) -> Option<UsageMeta> {
    let store = job.usage_store.as_ref()?;
    Some(UsageMeta {
        store: Arc::clone(store),
        source,
        actor_id: None,
        project_id: job.project_id.clone(),
        project_name: job.project_name.clone(),
        session_id: Some(job.session_id.clone()),
        session_title: job.session_title.clone(),
        run_id: job.run_id.clone(),
        agent_id: Some(agent.to_string()),
        agent_type: Some(agent.to_string()),
        parent_agent_id: None,
        task_id: None,
        turn: None,
        requested_model: job.requested_model.clone(),
        provider_hint: None,
    })
}

async fn run_job(job: ExtractionJob) {
    let dir = memory::project_memory_dir_for(&job.cwd, job.project_id.as_deref());
    let lock = project_lock(&dir);
    let _guard = lock.lock().await;
    if job.extract {
        let usage = memory_usage_meta(&job, UsageSource::MemoryExtract, "memory-extractor");
        match extract_locked(
            &job.llm,
            &job.cwd,
            job.project_id.as_deref(),
            &job.session_id,
            &job.transcript,
            usage.as_ref(),
        )
        .await
        {
            Ok(summary) if summary.saved > 0 || summary.deleted > 0 => {
                tracing::info!(
                    session_id = %job.session_id,
                    saved = summary.saved,
                    deleted = summary.deleted,
                    "memory auto-extraction updated project memory"
                );
            }
            Ok(_) => {}
            Err(err) => {
                tracing::debug!(
                    session_id = %job.session_id,
                    %err,
                    "memory auto-extraction skipped/failed"
                );
            }
        }
    }
    if job.consolidate && consolidation_due_for(&job.cwd, job.project_id.as_deref()) {
        let usage = memory_usage_meta(&job, UsageSource::MemoryConsolidate, "memory-consolidator");
        match consolidate_locked(
            &job.llm,
            &job.cwd,
            job.project_id.as_deref(),
            &job.session_id,
            Some(&job.transcript),
            usage.as_ref(),
        )
        .await
        {
            Ok(summary) if summary.saved > 0 || summary.deleted > 0 => {
                tracing::info!(
                    session_id = %job.session_id,
                    saved = summary.saved,
                    deleted = summary.deleted,
                    "memory auto-consolidation refreshed project memory"
                );
            }
            Ok(_) => {}
            Err(err) => {
                tracing::debug!(
                    session_id = %job.session_id,
                    %err,
                    "memory auto-consolidation skipped/failed"
                );
            }
        }
    }
}

async fn worker_loop(session_id: String) {
    loop {
        let job = {
            let mut map = session_queues()
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let Some(queue) = map.get_mut(&session_id) else {
                return;
            };
            match queue.pending.take() {
                Some(job) => {
                    queue.running = true;
                    job
                }
                None => {
                    queue.running = false;
                    map.remove(&session_id);
                    return;
                }
            }
        };
        run_job(job).await;
    }
}

fn enqueue(job: ExtractionJob) -> bool {
    let session_id = job.session_id.clone();
    let mut map = session_queues()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let queue = map.entry(session_id.clone()).or_default();
    if queue.running {
        queue.pending = Some(job);
        return true;
    }
    queue.running = true;
    queue.pending = Some(job);
    drop(map);
    let Ok(handle) = tokio::runtime::Handle::try_current() else {
        if let Some(queue) = session_queues()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get_mut(&session_id)
        {
            queue.running = false;
            queue.pending = None;
        }
        return false;
    };
    handle.spawn(worker_loop(session_id));
    true
}

/// Schedule background memory automation for a successful main-agent turn.
///
/// `from_index` is the first message belonging to this turn (for example the user prompt
/// appended before the run, or the history length captured before the run). Returns `true`
/// when a job was queued.
pub fn schedule_from_context(
    ctx: &crate::core::AgentContext,
    from_index: usize,
) -> bool {
    if ctx.agent_depth != 0 {
        return false;
    }
    let auto_extract = ctx.memory_auto_extract;
    let auto_consolidate = ctx.memory_auto_consolidate;
    if !auto_extract && !auto_consolidate {
        return false;
    }
    let Some(turn) = analyze_turn(&ctx.messages, from_index) else {
        return false;
    };
    let want_extract = auto_extract && !turn.direct_write;
    let want_consolidate = auto_consolidate
        && consolidation_due_for(&ctx.cwd, ctx.tool_ctx.project_id.as_deref());
    if !want_extract && !want_consolidate {
        return false;
    }
    {
        let mut map = session_queues()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let queue = map.entry(ctx.session_id.clone()).or_default();
        if queue.last_signature == Some(turn.signature)
            && queue.pending.is_none()
            && !queue.running
        {
            return false;
        }
        queue.last_signature = Some(turn.signature);
    }
    enqueue(ExtractionJob {
        session_id: ctx.session_id.clone(),
        cwd: ctx.cwd.clone(),
        llm: Arc::clone(&ctx.llm),
        transcript: turn.transcript,
        extract: want_extract,
        consolidate: auto_consolidate,
        usage_store: ctx.usage_store.clone(),
        project_id: ctx.tool_ctx.project_id.clone(),
        project_name: ctx.project_name.clone(),
        session_title: ctx.session_title.clone(),
        run_id: ctx.run_id.clone(),
        requested_model: ctx.model.clone(),
    })
}

/// Wait until no background memory automation is running or pending for `session_id` (tests
/// and graceful shutdown helpers).
pub async fn wait_for_session(session_id: &str) {
    for _ in 0..400 {
        let busy = {
            let map = session_queues()
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            map.get(session_id).is_some_and(|queue| queue.running || queue.pending.is_some())
        };
        if !busy {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agents::testing::{ScriptedProvider, TempDir, end_turn_reply};
    use serde_json::json;

    fn user(text: &str) -> MessageParam {
        MessageParam::user(text.to_string())
    }

    fn assistant(text: &str) -> MessageParam {
        MessageParam::assistant(text.to_string())
    }

    fn write_memory_via_tool(action: &str) -> MessageParam {
        let message = json!({
            "role": "assistant",
            "content": [{
                "type": "tool_use",
                "id": "toolu_mem",
                "name": "memory",
                "input": {"action": action, "name": "pref", "content": "x"}
            }]
        });
        serde_json::from_value(message).unwrap()
    }

    #[test]
    fn config_resolve_enables_memory_automation_by_default_and_honors_layers_and_env() {
        use crate::config::{Config, FileSettings};
        let env_none = |_: &str| None;
        let cfg = Config::resolve(Path::new("/tmp/mem-cfg"), None, None, env_none).unwrap();
        assert!(cfg.memory_auto_extract);
        assert!(cfg.memory_auto_consolidate);
        // Bare Config::default() keeps programmatic/test contexts quiet.
        assert!(!Config::default().memory_auto_extract);

        let file: FileSettings = serde_json::from_str(
            r#"{"memory_auto_extract": false, "memory_auto_consolidate": false}"#,
        )
        .unwrap();
        let cfg = Config::resolve(Path::new("/tmp/mem-cfg"), Some(&file), None, env_none).unwrap();
        assert!(!cfg.memory_auto_extract);
        assert!(!cfg.memory_auto_consolidate);

        let env = |name: &str| match name {
            "OXSY_MEMORY_AUTO_EXTRACT" => Some("1".to_string()),
            "OXSY_MEMORY_AUTO_CONSOLIDATE" => Some("off".to_string()),
            _ => None,
        };
        let cfg = Config::resolve(Path::new("/tmp/mem-cfg"), None, None, env).unwrap();
        assert!(cfg.memory_auto_extract);
        assert!(!cfg.memory_auto_consolidate);
    }

    #[test]
    fn analyze_turn_requires_substantive_real_user_text_and_detects_direct_writes() {
        let messages = vec![
            user("short"),
            assistant("ok"),
            user("Please remember that I prefer concise Chinese reports."),
            assistant("Noted."),
        ];
        let turn = analyze_turn(&messages, 0).unwrap();
        assert!(turn.transcript.contains("prefer concise Chinese reports"));
        assert!(!turn.direct_write);

        // Notification-only turn (auto-continue) has no real user prose.
        let synthetic = vec![
            assistant("earlier"),
            user("<task-notification>\n<task-id>a1</task-id>\n</task-notification>"),
            assistant("background handled"),
        ];
        assert!(analyze_turn(&synthetic, 1).is_none());

        // Trivial short prompts are skipped.
        assert!(analyze_turn(&[user("hi"), assistant("hello")], 0).is_none());

        // Direct `memory` write/delete in the turn skips extraction.
        let direct = vec![
            user("Please remember my preferred report format is Chinese."),
            write_memory_via_tool("write"),
            assistant("Saved."),
        ];
        assert!(analyze_turn(&direct, 0).unwrap().direct_write);
        let direct_read = vec![
            user("Please remember my preferred report format is Chinese."),
            write_memory_via_tool("read"),
            assistant("Done."),
        ];
        assert!(!analyze_turn(&direct_read, 0).unwrap().direct_write);
    }

    #[test]
    fn extraction_prompt_limits_extraction_to_recent_turn_and_rejects_transient_facts() {
        let system = EXTRACTION_SYSTEM_PROMPT.to_lowercase();
        assert!(system.contains("only on the latest conversation turn"), "{system}");
        assert!(system.contains("do not call any tools"), "{system}");
        assert!(system.contains("scan the source code"), "{system}");
        assert!(system.contains("re-visit targets"), "{system}");
        assert!(system.contains("empty plan"), "{system}");
        assert!(system.contains("transient task progress"), "{system}");
        assert!(system.contains("one-off scan output"), "{system}");
        assert!(system.contains("claude.md"), "{system}");
        assert!(system.contains("codebase"), "{system}");
        assert!(system.contains("relative dates"), "{system}");
        assert!(system.contains("absolute dates"), "{system}");

        let prompt = extraction_user_prompt("(none yet)", "user: remember X\nassistant: ok");
        let lower = prompt.to_lowercase();
        assert!(lower.contains("latest conversation turn"), "{prompt}");
        assert!(lower.contains("only from the conversation turn below"), "{prompt}");
        assert!(lower.contains("do not call tools"), "{prompt}");
        assert!(lower.contains("scan the source code"), "{prompt}");
        assert!(lower.contains("re-visit targets"), "{prompt}");
        assert!(lower.contains("empty plan"), "{prompt}");
        assert!(prompt.contains("user: remember X"), "{prompt}");
    }

    #[test]
    fn parse_plan_handles_fences_nothing_to_save_and_invalid_entries() {
        assert_eq!(
            parse_memory_plan("Nothing to save.", 8, 4),
            Some(MemoryPlan::default())
        );
        let raw = "```json\n{\"memories\":[{\"name\":\"Report Style\",\"title\":\"Report style\",\"description\":\"Use concise Chinese\",\"type\":\"user\",\"content\":\"Prefer concise Chinese reports.\"},{\"name\":\"bad slug!\",\"title\":\"Tabs\",\"description\":\"Use tabs\",\"type\":\"feedback\",\"content\":\"Why: user asked.\\nHow to apply: use tabs.\"},{\"name\":\"no-content\"}],\"delete\":[\"old-fact.md\", \"bad slug!\"]}\n```";
        let plan = parse_memory_plan(raw, 8, 4).unwrap();
        assert_eq!(plan.saves.len(), 2);
        assert_eq!(plan.saves[0].slug, "report-style");
        assert_eq!(plan.saves[1].slug, "tabs");
        assert_eq!(plan.deletes, vec!["old-fact".to_string()]);
        assert!(parse_memory_plan("not json", 8, 4).is_none());
    }

    #[test]
    fn apply_plan_saves_updates_deletes_and_records_origin() {
        let dir = TempDir::new("mem-auto-apply");
        let cwd = dir.path();
        let memory_dir = memory::project_memory_dir(cwd);
        memory::save_memory(&memory_dir, "old-fact", "Old fact", "obsolete", "project", "Old body")
            .unwrap();
        memory::save_memory(&memory_dir, "report-style", "Report", "old desc", "user", "Old style")
            .unwrap();
        let plan = MemoryPlan {
            saves: vec![
                PlannedMemory {
                    slug: "report-style".into(),
                    title: "Report style".into(),
                    description: "Concise Chinese reports".into(),
                    memory_type: "user".into(),
                    content: "Prefer concise Chinese reports.".into(),
                },
                PlannedMemory {
                    slug: "new-fact".into(),
                    title: "New fact".into(),
                    description: "A new durable fact".into(),
                    memory_type: "project".into(),
                    content: "Why: test.\nHow to apply: keep it.".into(),
                },
            ],
            deletes: vec!["old-fact".into()],
        };
        let summary = apply_plan(&memory_dir, &plan, "sess-auto-1");
        assert_eq!(summary.saved, 2);
        assert_eq!(summary.deleted, 1);
        let entries = memory::list_project_memories(&memory_dir);
        let slugs: Vec<&str> = entries
            .iter()
            .map(|entry| entry.filename.as_str())
            .collect();
        assert_eq!(slugs, vec!["new-fact.md", "report-style.md"]);
        let saved = std::fs::read_to_string(memory_dir.join("report-style.md")).unwrap();
        assert!(saved.contains("content") || saved.contains("Prefer concise Chinese reports."));
        assert!(saved.contains("originSessionId: sess-auto-1"), "{saved}");
        assert!(memory_dir.join("report-style.md").is_file());
        let index = std::fs::read_to_string(memory_dir.join("MEMORY.md")).unwrap();
        assert!(index.contains("new-fact.md"));
        assert!(!index.contains("old-fact.md"));
        // Applying the same plan again is a no-op for unchanged contents.
        let again = apply_plan(&memory_dir, &plan, "sess-auto-2");
        assert_eq!(again.saved, 0);
        assert_eq!(again.deleted, 0);
        assert!(again.skipped >= 3);
    }

    #[tokio::test]
    async fn extraction_model_reply_writes_project_memory_and_skips_duplicates() {
        let dir = TempDir::new("mem-auto-llm");
        let llm = Arc::new(ScriptedProvider::new(vec![end_turn_reply(
            r#"{"memories":[{"name":"report-style","title":"Report style","description":"Concise Chinese reports","type":"user","content":"Prefer concise Chinese reports."}],"delete":[]}"#,
        )]));
        let llm_dyn: Arc<dyn LlmProvider> = llm.clone();
        let summary = extract_locked(
            &llm_dyn,
            dir.path(),
            None,
            "sess-llm",
            "user: Please remember I prefer concise Chinese reports.\nassistant: Noted.",
            None,
        )
        .await
        .unwrap();
        assert_eq!(summary.saved, 1);
        let memory_dir = memory::project_memory_dir(dir.path());
        let text = std::fs::read_to_string(memory_dir.join("report-style.md")).unwrap();
        assert!(text.contains("Prefer concise Chinese reports."));
        assert!(text.contains("originSessionId: sess-llm"));
        let seen = llm.seen();
        assert_eq!(seen.len(), 1);
        assert!(seen[0].system.contains("strict JSON") || seen[0].system.contains("STRICT JSON"));
    }

    #[tokio::test]
    async fn consolidation_runs_when_due_merges_and_stamps() {
        let dir = TempDir::new("mem-auto-dream");
        let memory_dir = memory::project_memory_dir(dir.path());
        for index in 0..DEFAULT_CONSOLIDATE_MIN_FILES {
            memory::save_memory(
                &memory_dir,
                &format!("fact-{index}"),
                &format!("Fact {index}"),
                "dup",
                "reference",
                &format!("Duplicate fact {index}"),
            )
            .unwrap();
        }
        assert!(consolidation_due(dir.path()));
        let reply = r#"{"memories":[{"name":"facts-merged","title":"Merged facts","description":"All facts","type":"reference","content":"One concise merged fact."}],"delete":["fact-0","fact-1","fact-2","fact-3","fact-4","fact-5","fact-6","fact-7","fact-8","fact-9","fact-10","fact-11"]}"#;
        let llm = Arc::new(ScriptedProvider::new(vec![end_turn_reply(reply)]));
        let llm_dyn: Arc<dyn LlmProvider> = llm.clone();
        let summary = consolidate_locked(
            &llm_dyn,
            dir.path(),
            None,
            "sess-dream",
            Some("user: cleanup\nassistant: ok"),
            None,
        )
        .await
        .unwrap();
        assert_eq!(summary.saved, 1);
        assert_eq!(summary.deleted, 12);
        assert_eq!(memory::project_memory_count(&memory_dir), 1);
        assert!(!consolidation_due(dir.path()), "stamp prevents immediate rerun");
        assert!(memory_dir.join(CONSOLIDATE_STAMP_FILE).is_file());

        // A wipe plan is rejected instead of deleting everything.
        std::fs::write(consolidation_stamp_path(&memory_dir), "0\n").unwrap();
        make_more_for_wipe(&memory_dir);
        let wipe_llm = Arc::new(ScriptedProvider::new(vec![end_turn_reply(
            r#"{"memories":[],"delete":["facts-merged","wipe-1"]}"#,
        )]));
        let wipe_dyn: Arc<dyn LlmProvider> = wipe_llm.clone();
        let err = consolidate_locked(
            &wipe_dyn,
            dir.path(),
            None,
            "sess-dream",
            None,
            None,
        )
        .await
        .unwrap_err();
        assert!(err.contains("delete every memory"), "{err}");
        assert_eq!(memory::project_memory_count(&memory_dir), 2);
    }

    fn make_more_for_wipe(memory_dir: &Path) {
        memory::save_memory(
            memory_dir,
            "wipe-1",
            "Wipe 1",
            "desc",
            "reference",
            "second fact",
        )
        .unwrap();
    }

    fn tool_result_message(id: &str, is_error: bool, content: &str) -> MessageParam {
        let message = json!({
            "role": "user",
            "content": [{
                "type": "tool_result",
                "tool_use_id": id,
                "content": content,
                "is_error": is_error
            }]
        });
        serde_json::from_value(message).unwrap()
    }

    #[test]
    fn parse_plan_tolerates_missing_arrays_and_skips_invalid_entries() {
        // Both arrays missing -> malformed.
        assert!(parse_memory_plan("{}", 8, 4).is_none());
        // Either array alone is enough; the missing one is treated as empty.
        assert_eq!(
            parse_memory_plan(r#"{"memories":[]}"#, 8, 4),
            Some(MemoryPlan::default())
        );
        assert_eq!(
            parse_memory_plan(r#"{"delete":[]}"#, 8, 4),
            Some(MemoryPlan::default())
        );
        assert_eq!(
            parse_memory_plan(r#"{"deletes":["old-fact"]}"#, 8, 4),
            Some(MemoryPlan { saves: Vec::new(), deletes: vec!["old-fact".to_string()] })
        );
        // Present but wrong-typed arrays are still rejected as malformed.
        assert!(parse_memory_plan(r#"{"memories":{},"delete":[]}"#, 8, 4).is_none());
        assert!(parse_memory_plan(r#"{"memories":[]}"#, 8, 4).is_some());
        assert!(parse_memory_plan(r#"{"memories":[],"delete":"none"}"#, 8, 4).is_none());
        assert!(parse_memory_plan(r#"{"memories":"nope"}"#, 8, 4).is_none());
        assert_eq!(
            parse_memory_plan(r#"{"memories":[],"delete":[]}"#, 8, 4),
            Some(MemoryPlan::default())
        );

        // Invalid entries are skipped individually instead of failing the whole plan.
        let plan = parse_memory_plan(
            r#"{"memories":[123,{"title":"missing content"},{"name":"good-one","title":"Good","content":"Useful fact"},{"name":"bad name!","title":"Bad Slug","content":"still saved via title slug"}],"delete":[7,"good-one","BAD SLUG","old-fact"]}"#,
            8,
            4,
        )
        .expect("valid plan despite invalid entries");
        assert_eq!(plan.saves.len(), 2, "{:?}", plan.saves);
        assert_eq!(plan.saves[0].slug, "good-one");
        assert_eq!(plan.saves[1].slug, "bad-slug");
        assert_eq!(plan.deletes, vec!["good-one".to_string(), "old-fact".to_string()]);
    }

    #[test]
    fn synthetic_system_reminders_are_not_treated_as_user_prompts() {
        let reminder = MessageParam::user(
            "<system-reminder>\nRepeated identical tool call detected: `bash` was called 3 consecutive times with the same arguments.\n</system-reminder>",
        );
        assert!(plain_user_text(&reminder).is_none());
        assert!(plain_user_text(&user("<task-notification>done</task-notification>")).is_none());
        assert!(plain_user_text(&user("<subagent-message>progress</subagent-message>")).is_none());
        assert!(
            plain_user_text(&user(crate::session_meta::CONTINUE_PROMPT)).is_none()
        );
        let mixed = MessageParam::user(
            "Please remember that I prefer concise Chinese reports.\n<system-reminder>\nThe date has changed. Today's date is now 2026-12-22.\n</system-reminder>",
        );
        assert_eq!(
            plain_user_text(&mixed).as_deref(),
            Some("Please remember that I prefer concise Chinese reports.")
        );
        let reminder_turn = vec![assistant("earlier"), reminder, assistant("ack")];
        assert!(
            analyze_turn(&reminder_turn, 1).is_none(),
            "a reminder-only turn must not schedule extraction"
        );
    }

    #[test]
    fn failed_memory_write_tool_call_does_not_skip_extraction() {
        let prompt = "Please remember that I prefer concise Chinese reports.";
        let failed = vec![
            user(prompt),
            write_memory_via_tool("write"),
            tool_result_message("toolu_mem", true, "memory: failed to save memory"),
            assistant("Failed."),
        ];
        assert!(!analyze_turn(&failed, 0).unwrap().direct_write);
        let succeeded = vec![
            user(prompt),
            write_memory_via_tool("write"),
            tool_result_message("toolu_mem", false, "Saved memory"),
            assistant("Saved."),
        ];
        assert!(analyze_turn(&succeeded, 0).unwrap().direct_write);
    }

    #[test]
    fn apply_plan_save_failure_skips_all_deletes() {
        let dir = TempDir::new("mem-auto-save-fail");
        let memory_dir = memory::project_memory_dir(dir.path());
        memory::save_memory(&memory_dir, "keep-me", "Keep", "keep desc", "project", "Keep body")
            .unwrap();
        // A directory at the target path makes the replacement save fail.
        std::fs::create_dir_all(memory_dir.join("blocked-save.md")).unwrap();
        let plan = MemoryPlan {
            saves: vec![PlannedMemory {
                slug: "blocked-save".into(),
                title: "Blocked".into(),
                description: "blocked desc".into(),
                memory_type: "project".into(),
                content: "new body".into(),
            }],
            deletes: vec!["keep-me".into()],
        };
        let summary = apply_plan(&memory_dir, &plan, "sess-fail");
        assert_eq!(summary.failed, 1);
        assert_eq!(summary.deleted, 0);
        assert!(
            memory_dir.join("keep-me.md").is_file(),
            "existing memories must survive when any save fails"
        );
        let index = std::fs::read_to_string(memory_dir.join("MEMORY.md")).unwrap();
        assert!(index.contains("keep-me.md"), "{index}");
    }

    #[tokio::test]
    async fn consolidation_save_failure_keeps_memories_and_skips_stamp() {
        let dir = TempDir::new("mem-auto-dream-fail");
        let memory_dir = memory::project_memory_dir(dir.path());
        memory::save_memory(&memory_dir, "old-a", "Old A", "desc a", "reference", "body a")
            .unwrap();
        memory::save_memory(&memory_dir, "old-b", "Old B", "desc b", "reference", "body b")
            .unwrap();
        std::fs::create_dir_all(memory_dir.join("bad-save.md")).unwrap();
        let reply = r#"{"memories":[{"name":"bad-save","title":"Bad","description":"bad","type":"reference","content":"new content"}],"delete":["old-a"]}"#;
        let llm = Arc::new(ScriptedProvider::new(vec![end_turn_reply(reply)]));
        let llm_dyn: Arc<dyn LlmProvider> = llm.clone();
        let err = consolidate_locked(&llm_dyn, dir.path(), None, "sess-dream-fail", None, None)
            .await
            .unwrap_err();
        assert!(err.contains("failed"), "{err}");
        assert!(
            memory_dir.join("old-a.md").is_file(),
            "a failed save must skip the plan's deletes"
        );
        assert!(memory_dir.join("old-b.md").is_file());
        assert!(
            !memory_dir.join(CONSOLIDATE_STAMP_FILE).exists(),
            "stamp is only written after a fully successful consolidation"
        );
        let index = std::fs::read_to_string(memory_dir.join("MEMORY.md")).unwrap();
        assert!(index.contains("old-a.md"), "{index}");
    }

    #[tokio::test]
    async fn scheduled_extraction_records_usage_with_session_project_and_run() {
        let dir = TempDir::new("mem-auto-usage-extract");
        let store = UsageStore::open(dir.path().join("usage.jsonl"));
        let session_id = format!("sess-mem-usage-{}", uuid::Uuid::new_v4());
        let llm = Arc::new(ScriptedProvider::new(vec![end_turn_reply(
            r#"{"memories":[],"delete":[]}"#,
        )]));
        let cfg = crate::config::Config {
            model: "test-model".into(),
            cwd: dir.path().to_path_buf(),
            memory_auto_extract: true,
            memory_auto_consolidate: false,
            ..crate::config::Config::default()
        };
        let mut ctx = crate::core::AgentContext::from_config(
            &cfg,
            llm,
            Arc::new(crate::tools::ToolRegistry::new()),
        );
        ctx.session_id = session_id.clone();
        ctx.tool_ctx.session_id = Some(session_id.clone());
        ctx.session_dir = dir.path().join("sessions");
        ctx.usage_store = Some(Arc::clone(&store));
        ctx.tool_ctx.project_id = Some("proj-mem".into());
        ctx.project_name = Some("Project Mem".into());
        ctx.session_title = Some("Session Mem".into());
        ctx.run_id = Some("run-mem".into());
        ctx.messages.push(user("Please remember that I prefer concise Chinese reports."));
        ctx.messages.push(assistant("Noted."));

        assert!(schedule_from_context(&ctx, 0), "extraction job should be scheduled");
        wait_for_session(&session_id).await;

        let records = store.query_all(&crate::usage::UsageFilter::default());
        assert_eq!(records.len(), 1, "one extraction model call recorded");
        let record = &records[0];
        assert_eq!(record.source, UsageSource::MemoryExtract);
        assert_eq!(record.agent_id.as_deref(), Some("memory-extractor"));
        assert_eq!(record.agent_type.as_deref(), Some("memory-extractor"));
        assert_eq!(record.project_id.as_deref(), Some("proj-mem"));
        assert_eq!(record.project_name.as_deref(), Some("Project Mem"));
        assert_eq!(record.session_id.as_deref(), Some(session_id.as_str()));
        assert_eq!(record.session_title.as_deref(), Some("Session Mem"));
        assert_eq!(record.run_id.as_deref(), Some("run-mem"));
        assert_eq!(record.turn, None);
        assert_eq!(record.model, "test-model");
        assert_eq!(record.requested_model, "test-model");
        assert_eq!(record.input_tokens, 12);
        assert_eq!(record.output_tokens, 7);
    }

    #[tokio::test]
    async fn consolidation_records_usage_with_memory_consolidate_source() {
        let dir = TempDir::new("mem-auto-usage-consolidate");
        let store = UsageStore::open(dir.path().join("usage.jsonl"));
        let memory_dir = memory::project_memory_dir(dir.path());
        memory::save_memory(
            &memory_dir,
            "fact-a",
            "Fact A",
            "desc",
            "reference",
            "body a",
        )
        .unwrap();
        let llm = Arc::new(ScriptedProvider::new(vec![end_turn_reply(
            r#"{"memories":[],"delete":[]}"#,
        )]));
        let llm_dyn: Arc<dyn LlmProvider> = llm.clone();
        let meta = UsageMeta {
            store: Arc::clone(&store),
            source: UsageSource::MemoryConsolidate,
            actor_id: None,
            project_id: Some("proj-cons".into()),
            project_name: Some("Project Cons".into()),
            session_id: Some("sess-cons".into()),
            session_title: Some("Session Cons".into()),
            run_id: Some("run-cons".into()),
            agent_id: Some("memory-consolidator".into()),
            agent_type: Some("memory-consolidator".into()),
            parent_agent_id: None,
            task_id: None,
            turn: None,
            requested_model: "test-model".into(),
            provider_hint: None,
        };

        let summary = consolidate_locked(
            &llm_dyn,
            dir.path(),
            None,
            "sess-cons",
            None,
            Some(&meta),
        )
        .await
        .unwrap();
        assert_eq!(summary.saved, 0);

        let records = store.query_all(&crate::usage::UsageFilter::default());
        assert_eq!(records.len(), 1, "one consolidation model call recorded");
        let record = &records[0];
        assert_eq!(record.source, UsageSource::MemoryConsolidate);
        assert_eq!(record.agent_id.as_deref(), Some("memory-consolidator"));
        assert_eq!(record.agent_type.as_deref(), Some("memory-consolidator"));
        assert_eq!(record.project_id.as_deref(), Some("proj-cons"));
        assert_eq!(record.project_name.as_deref(), Some("Project Cons"));
        assert_eq!(record.session_id.as_deref(), Some("sess-cons"));
        assert_eq!(record.session_title.as_deref(), Some("Session Cons"));
        assert_eq!(record.run_id.as_deref(), Some("run-cons"));
        assert_eq!(record.turn, None);
    }

    #[test]
    fn apply_plan_cas_preserves_concurrent_writes_and_only_deletes_unchanged_files() {
        let dir = TempDir::new("mem-auto-cas");
        let mem = dir.path().join("scoped-memory");
        std::fs::create_dir_all(&mem).unwrap();
        memory::save_memory(&mem, "fact", "Fact", "d", "project", "old fact").unwrap();
        memory::save_memory(&mem, "obsolete", "Obs", "d", "project", "obsolete body").unwrap();
        memory::save_memory(&mem, "plain-old", "Plain", "d", "project", "delete me").unwrap();
        let baseline = memory::memory_snapshot_hashes(&mem);
        assert_eq!(baseline.len(), 3);

        // Concurrent writes happen while the model is running (baseline is now stale).
        memory::save_memory(&mem, "fact", "Fact", "d", "project", "fresh concurrent write").unwrap();
        memory::save_memory(&mem, "obsolete", "Obs", "d", "project", "obsolete concurrently changed")
            .unwrap();
        memory::save_memory(&mem, "new-slug", "New", "d", "project", "created concurrently").unwrap();

        let plan = MemoryPlan {
            saves: vec![
                PlannedMemory {
                    slug: "fact".into(),
                    title: "Fact".into(),
                    description: "d".into(),
                    memory_type: "project".into(),
                    content: "stale model overwrite".into(),
                },
                PlannedMemory {
                    slug: "new-slug".into(),
                    title: "New".into(),
                    description: "d".into(),
                    memory_type: "project".into(),
                    content: "model tries to overwrite concurrent create".into(),
                },
                PlannedMemory {
                    slug: "brand-new".into(),
                    title: "Brand new".into(),
                    description: "d".into(),
                    memory_type: "project".into(),
                    content: "brand new saved".into(),
                },
            ],
            deletes: vec!["obsolete".into(), "plain-old".into(), "fact".into()],
        };
        let summary = memory::with_memory_dir_lock(&mem, || {
            apply_plan_locked(&mem, &plan, "sess-cas", false, Some(&baseline))
        })
        .unwrap();
        assert_eq!(summary.saved, 1, "only the brand-new slug is saved: {summary:?}");
        assert_eq!(summary.deleted, 1, "only the unchanged obsolete file is deleted: {summary:?}");
        assert_eq!(summary.failed, 0);
        assert!(summary.skipped >= 3, "{summary:?}");

        let fact = std::fs::read_to_string(mem.join("fact.md")).unwrap();
        assert!(fact.contains("fresh concurrent write"), "{fact}");
        assert!(!fact.contains("stale model overwrite"), "{fact}");
        let obsolete = std::fs::read_to_string(mem.join("obsolete.md")).unwrap();
        assert!(obsolete.contains("obsolete concurrently changed"), "{obsolete}");
        let new_slug = std::fs::read_to_string(mem.join("new-slug.md")).unwrap();
        assert!(new_slug.contains("created concurrently"), "{new_slug}");
        assert!(!mem.join("plain-old.md").exists(), "unchanged file was deleted");
        assert!(mem.join("brand-new.md").is_file());
    }

    #[test]
    fn project_lock_canonicalizes_paths_and_prunes_dead_weak_entries() {
        let dir = TempDir::new("mem-lock-weak");
        let base = dir.path().join("root");
        std::fs::create_dir_all(&base).unwrap();
        let mem = base.join("mem");
        let a = project_lock(&mem);
        let b = project_lock(&base.join(".").join("mem"));
        assert!(Arc::ptr_eq(&a, &b), "canonicalized spellings share one lock");
        let key = project_lock_key(&mem);
        drop(a);
        drop(b);
        // Locking another directory prunes weak entries whose strong count reached zero.
        let other = base.join("other");
        let _c = project_lock(&other);
        let map = PROJECT_LOCKS.get().unwrap().lock().unwrap();
        assert!(!map.contains_key(&key), "dead weak lock entry was pruned");
        assert!(map.get(&project_lock_key(&other)).is_some_and(|w| w.strong_count() > 0));
    }

    #[tokio::test]
    async fn extract_with_project_id_writes_isolated_dir_and_mirrors_legacy_root() {
        let dir = TempDir::new("mem-auto-isolated");
        let llm = Arc::new(ScriptedProvider::new(vec![end_turn_reply(
            r#"{"memories":[{"name":"iso-fact","title":"Iso fact","description":"isolated","type":"project","content":"Why: test.\nHow to apply: isolate."}],"delete":[]}"#,
        )]));
        let llm_dyn: Arc<dyn LlmProvider> = llm.clone();
        let summary = extract_locked(
            &llm_dyn,
            dir.path(),
            Some("proj-iso-a"),
            "sess-iso",
            "user: Please remember this project-specific fact.",
            None,
        )
        .await
        .unwrap();
        assert_eq!(summary.saved, 1);
        let scoped_a = memory::project_memory_dir_for(dir.path(), Some("proj-iso-a"));
        let scoped_b = memory::project_memory_dir_for(dir.path(), Some("proj-iso-b"));
        assert!(scoped_a.join("iso-fact.md").is_file());
        assert!(!scoped_b.join("iso-fact.md").exists(), "other project is isolated");
        assert!(memory::list_project_memories(&scoped_b).is_empty());
        // Compatibility mirror + isolation marker in the legacy root.
        let legacy = memory::project_memory_dir(dir.path());
        assert!(legacy.join(memory::PROJECT_ISOLATION_MARKER).is_file());
        assert!(legacy.join("iso-fact.md").is_file());
        // Project-aware prompt index exposes it only for the owning project.
        let section = memory::index_prompt_section_for(dir.path(), Some("proj-iso-a")).unwrap_or_default();
        assert!(section.contains("iso-fact.md"), "{section}");
        let other_section = memory::index_prompt_section_for(dir.path(), Some("proj-iso-b")).unwrap_or_default();
        assert!(!other_section.contains("iso-fact.md"), "{other_section}");
    }
}
