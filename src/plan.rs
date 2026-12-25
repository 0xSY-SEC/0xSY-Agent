//! Session task plan (the main agent's numbered checklist shown in the Web console).
//!
//! The `update_plan` tool validates the model-supplied plan and emits
//! [`crate::core::events::AgentEvent::PlanUpdate`]. The Web runner persists the plan to
//! `<session_dir>/<session_id>.plan.json` and the console renders it next to the subagent
//! list (1, 2, 3 ... with per-step status and progress).

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Maximum number of steps accepted in one plan.
pub const MAX_PLAN_ITEMS: usize = 50;
/// Maximum characters kept for a step title.
pub const MAX_PLAN_STEP_CHARS: usize = 200;
/// Maximum characters kept for an optional progress note.
pub const MAX_PLAN_NOTE_CHARS: usize = 300;

/// Status of one numbered plan step.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum PlanStatus {
    /// Not started yet.
    #[default]
    Pending,
    /// Currently being worked on (at most one step per plan).
    InProgress,
    /// Finished (and verified).
    Completed,
}

impl PlanStatus {
    /// Lowercase wire label (`pending` / `in_progress` / `completed`).
    pub fn as_str(self) -> &'static str {
        match self {
            PlanStatus::Pending => "pending",
            PlanStatus::InProgress => "in_progress",
            PlanStatus::Completed => "completed",
        }
    }

    /// Parse a model-supplied status (tolerant of common aliases).
    pub fn parse(raw: &str) -> Option<Self> {
        let normalized = raw.trim().to_ascii_lowercase().replace('-', "_");
        match normalized.as_str() {
            "" | "pending" | "todo" | "not_started" | "queued" | "waiting" => Some(PlanStatus::Pending),
            "in_progress" | "active" | "doing" | "current" | "started" | "working" => {
                Some(PlanStatus::InProgress)
            }
            "completed" | "complete" | "done" | "finished" => Some(PlanStatus::Completed),
            _ => None,
        }
    }
}

/// One numbered step of a session plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanItem {
    /// Short step title (displayed after its 1-based number).
    pub step: String,
    /// Current status of the step.
    #[serde(default)]
    pub status: PlanStatus,
    /// Optional short progress / result note.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// Full plan for one session (replaced atomically by every `update_plan` call).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct SessionPlan {
    /// Ordered steps (index + 1 is the displayed step number).
    #[serde(default)]
    pub items: Vec<PlanItem>,
    /// Last update time (unix milliseconds).
    #[serde(default)]
    pub updated_at_ms: u64,
}

/// Current unix time in milliseconds.
pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0)
}

/// Whether `session_id` is safe to use in a plan file name.
fn valid_session_id(session_id: &str) -> bool {
    !session_id.is_empty()
        && session_id.len() <= 128
        && session_id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

/// Path of the persisted plan file for `session_id` (`None` for an invalid session id).
pub fn plan_path(session_dir: &Path, session_id: &str) -> Option<PathBuf> {
    if !valid_session_id(session_id) {
        return None;
    }
    Some(session_dir.join(format!("{session_id}.plan.json")))
}

/// Load the persisted plan for a session. Missing or unreadable/corrupt files yield `None`
/// (a corrupt plan must never break session loading).
pub fn load_plan(session_dir: &Path, session_id: &str) -> Option<SessionPlan> {
    let path = plan_path(session_dir, session_id)?;
    let bytes = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return None,
        Err(err) => {
            tracing::warn!(session_id, %err, "failed to read session plan");
            return None;
        }
    };
    match serde_json::from_slice::<SessionPlan>(&bytes) {
        Ok(plan) if !plan.items.is_empty() => Some(plan),
        Ok(_) => None,
        Err(err) => {
            tracing::warn!(session_id, %err, "ignoring corrupt session plan file");
            None
        }
    }
}

/// Persist `plan` atomically to `<session_dir>/<session_id>.plan.json`.
pub fn save_plan(session_dir: &Path, session_id: &str, plan: &SessionPlan) -> std::io::Result<()> {
    let path = plan_path(session_dir, session_id).ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("invalid session id `{session_id}`"),
        )
    })?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let bytes = serde_json::to_vec_pretty(plan).map_err(std::io::Error::other)?;
    crate::session::write_atomic(&path, &bytes)
}

/// Remove the persisted plan for a session (no-op when it does not exist).
pub fn delete_plan(session_dir: &Path, session_id: &str) -> std::io::Result<()> {
    let Some(path) = plan_path(session_dir, session_id) else {
        return Ok(());
    };
    match fs::remove_file(&path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

/// Truncate `text` to at most `max_chars` characters (UTF-8 safe, appends `…` when cut).
fn truncate_chars(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.to_string();
    }
    let mut out: String = text.chars().take(max_chars.saturating_sub(1)).collect();
    out.push('…');
    out
}

/// Validate and normalize the model-supplied `update_plan` input into plan items.
///
/// Accepted shapes (tolerant of common aliases so a slightly different tool call still works):
/// * root object with `plan` (canonical) or `items` array; an empty array clears the plan;
/// * each item: string (title, status `pending`) or object with `step` / `title` / `content`
///   plus optional `status` (`pending` / `in_progress` / `completed` and aliases) and `note`
///   (`note` / `detail` / `progress`).
///
/// Rules: at most [`MAX_PLAN_ITEMS`] items, non-empty titles truncated to
/// [`MAX_PLAN_STEP_CHARS`], at most one `in_progress` step.
pub fn parse_plan_input(input: &Value) -> Result<Vec<PlanItem>, String> {
    let Some(object) = input.as_object() else {
        return Err("input must be a JSON object with a `plan` array".to_string());
    };
    let raw_items = match object.get("plan").or_else(|| object.get("items")) {
        Some(Value::Array(items)) => items,
        Some(_) => return Err("`plan` must be an array of steps".to_string()),
        None => {
            return Err(
                "`plan` array is required (send the complete ordered step list, or `plan: []` to clear)"
                    .to_string(),
            );
        }
    };
    if raw_items.len() > MAX_PLAN_ITEMS {
        return Err(format!(
            "plan has {} steps; the maximum is {MAX_PLAN_ITEMS}",
            raw_items.len()
        ));
    }

    let mut items = Vec::with_capacity(raw_items.len());
    for (index, raw) in raw_items.iter().enumerate() {
        let (step, status, note) = match raw {
            Value::String(text) => (text.trim().to_string(), PlanStatus::Pending, None),
            Value::Object(entry) => {
                let step = entry
                    .get("step")
                    .or_else(|| entry.get("title"))
                    .or_else(|| entry.get("content"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .unwrap_or("");
                if step.is_empty() {
                    return Err(format!(
                        "plan[{index}] is missing a non-empty `step` string"
                    ));
                }
                let status = match entry.get("status") {
                    None | Some(Value::Null) => PlanStatus::Pending,
                    Some(Value::String(raw_status)) => match PlanStatus::parse(raw_status) {
                        Some(status) => status,
                        None => {
                            return Err(format!(
                                "plan[{index}] has invalid status `{raw_status}` (expected pending, in_progress or completed)"
                            ));
                        }
                    },
                    Some(other) => {
                        return Err(format!(
                            "plan[{index}].status must be a string, got {other}"
                        ));
                    }
                };
                let note = entry
                    .get("note")
                    .or_else(|| entry.get("detail"))
                    .or_else(|| entry.get("progress"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|text| !text.is_empty())
                    .map(|text| truncate_chars(text, MAX_PLAN_NOTE_CHARS));
                (step.to_string(), status, note)
            }
            other => {
                return Err(format!(
                    "plan[{index}] must be an object with `step`/`status` or a string, got {other}"
                ));
            }
        };
        if step.is_empty() {
            return Err(format!("plan[{index}] has an empty `step`"));
        }
        items.push(PlanItem {
            step: truncate_chars(&step, MAX_PLAN_STEP_CHARS),
            status,
            note,
        });
    }

    let in_progress: Vec<usize> = items
        .iter()
        .enumerate()
        .filter(|(_, item)| item.status == PlanStatus::InProgress)
        .map(|(index, _)| index + 1)
        .collect();
    if in_progress.len() > 1 {
        return Err(format!(
            "plan has steps {} marked in_progress; only one step may be in_progress (mark the others pending or completed)",
            in_progress
                .iter()
                .map(|n| n.to_string())
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }

    Ok(items)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "oxsy-plan-{name}-{}-{}",
            std::process::id(),
            now_ms()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn parse_plan_input_accepts_canonical_and_alias_shapes() {
        let items = parse_plan_input(&json!({
            "plan": [
                {"step": "信息收集", "status": "completed", "note": "子域 12 个"},
                {"step": "目录枚举", "status": "in_progress"},
                {"step": "漏洞验证", "status": "pending"}
            ]
        }))
        .unwrap();
        assert_eq!(items.len(), 3);
        assert_eq!(items[0].step, "信息收集");
        assert_eq!(items[0].status, PlanStatus::Completed);
        assert_eq!(items[0].note.as_deref(), Some("子域 12 个"));
        assert_eq!(items[1].status, PlanStatus::InProgress);
        assert_eq!(items[2].status, PlanStatus::Pending);

        // Aliases: `items`, `title`, `detail`, `done`, `active`, string items, default status.
        let items = parse_plan_input(&json!({
            "items": [
                "侦察",
                {"title": "利用", "status": "active", "detail": "尝试 payload 2/5"},
                {"content": "报告", "status": "done"},
                {"step": "复测"}
            ]
        }))
        .unwrap();
        assert_eq!(
            items.iter().map(|i| i.status).collect::<Vec<_>>(),
            vec![
                PlanStatus::Pending,
                PlanStatus::InProgress,
                PlanStatus::Completed,
                PlanStatus::Pending
            ]
        );
        assert_eq!(items[1].note.as_deref(), Some("尝试 payload 2/5"));
    }

    #[test]
    fn parse_plan_input_validates_structure_and_status() {
        assert!(parse_plan_input(&json!(null)).unwrap_err().contains("JSON object"));
        assert!(parse_plan_input(&json!({})).unwrap_err().contains("`plan` array is required"));
        assert!(parse_plan_input(&json!({"plan": "nope"})).unwrap_err().contains("must be an array"));
        assert!(parse_plan_input(&json!({"plan": [{"status": "pending"}]}))
            .unwrap_err()
            .contains("missing a non-empty `step`"));
        assert!(parse_plan_input(&json!({"plan": [{"step": "a", "status": "bogus"}]}))
            .unwrap_err()
            .contains("invalid status `bogus`"));
        assert!(parse_plan_input(&json!({"plan": [42]})).unwrap_err().contains("must be an object"));
        let too_many: Vec<_> = (0..MAX_PLAN_ITEMS + 1)
            .map(|i| json!({"step": format!("s{i}"), "status": "pending"}))
            .collect();
        assert!(parse_plan_input(&json!({"plan": too_many}))
            .unwrap_err()
            .contains("maximum"));
    }

    #[test]
    fn parse_plan_input_allows_only_one_in_progress_step() {
        let err = parse_plan_input(&json!({
            "plan": [
                {"step": "a", "status": "in_progress"},
                {"step": "b", "status": "in_progress"}
            ]
        }))
        .unwrap_err();
        assert!(err.contains("steps 1, 2 marked in_progress"), "{err}");

        // Empty plan is valid and clears the plan.
        assert!(parse_plan_input(&json!({"plan": []})).unwrap().is_empty());
    }

    #[test]
    fn parse_plan_input_truncates_long_text_safely() {
        let long_step = "步".repeat(MAX_PLAN_STEP_CHARS + 20);
        let long_note = "注".repeat(MAX_PLAN_NOTE_CHARS + 20);
        let items = parse_plan_input(&json!({
            "plan": [{"step": long_step, "note": long_note}]
        }))
        .unwrap();
        assert_eq!(items[0].step.chars().count(), MAX_PLAN_STEP_CHARS);
        assert!(items[0].step.ends_with('…'));
        assert_eq!(
            items[0].note.as_deref().unwrap().chars().count(),
            MAX_PLAN_NOTE_CHARS
        );
        // Blank notes are dropped.
        let items = parse_plan_input(&json!({"plan": [{"step": "a", "note": "   "}]})).unwrap();
        assert_eq!(items[0].note, None);
    }

    #[test]
    fn save_load_delete_roundtrip_and_corrupt_handling() {
        let dir = temp_dir("roundtrip");
        assert!(load_plan(&dir, "sess-1").is_none());

        let plan = SessionPlan {
            items: vec![
                PlanItem { step: "收集".into(), status: PlanStatus::Completed, note: None },
                PlanItem { step: "验证".into(), status: PlanStatus::InProgress, note: Some("进行中".into()) },
            ],
            updated_at_ms: 1234,
        };
        save_plan(&dir, "sess-1", &plan).unwrap();
        assert_eq!(load_plan(&dir, "sess-1"), Some(plan));

        // Corrupt file is ignored instead of failing session loading.
        fs::write(plan_path(&dir, "sess-1").unwrap(), b"{not json").unwrap();
        assert!(load_plan(&dir, "sess-1").is_none());

        delete_plan(&dir, "sess-1").unwrap();
        assert!(load_plan(&dir, "sess-1").is_none());
        // Deleting a missing plan is a no-op.
        delete_plan(&dir, "sess-1").unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn invalid_session_ids_never_escape_the_session_directory() {
        let dir = temp_dir("paths");
        assert!(plan_path(&dir, "../evil").is_none());
        assert!(plan_path(&dir, "a/b").is_none());
        assert!(plan_path(&dir, "..").is_none());
        assert!(plan_path(&dir, "").is_none());
        assert!(plan_path(&dir, &"a".repeat(129)).is_none());
        assert!(plan_path(&dir, "3eaa05a6-37eb-46eb-8725-6ce5f58f02f5").is_some());
        assert!(save_plan(&dir, "../evil", &SessionPlan::default()).is_err());
        // Invalid session ids never delete anything.
        delete_plan(&dir, "../evil").unwrap();
        let _ = fs::remove_dir_all(&dir);
    }
}
