//! `edit` tool: exact string replacement in an existing text file.
//!
//! Behavior:
//! - `file_path` may be absolute or relative to `ctx.cwd`.
//! - `old_string` must not be empty and must match exactly (including whitespace/indentation).
//! - Not found -> error; multiple matches without `replace_all` -> error (tells the model to
//!   add context or set `replace_all`); `replace_all: true` replaces every occurrence.
//! - `old_string == new_string` -> error (nothing to change).
//! - Only valid UTF-8 text files can be edited.
//! - Not read-only and not safe for concurrent execution.

use crate::permissions::normalize_permission_subject_path;
use crate::tools::contract::{Tool, ToolContext, ToolError, ToolResult};
use crate::tools::file_read::{is_tilde_path, resolve_confined_path};
use crate::tools::util::{display_path, input_schema_for, resolve_path};
use async_trait::async_trait;
use schemars::JsonSchema;
use serde::Deserialize;

pub const EDIT_DESCRIPTION: &str = "Replace text in an existing file. `file_path` (absolute or relative to the working \
directory), `old_string` and `new_string` are required. `old_string` is the exact text to find and must \
not be empty; it is matched literally, including all whitespace and indentation, and must match exactly \
once. If `old_string` is not found the edit fails; if it occurs more than once the edit also fails unless \
`replace_all` is true (default false). When `old_string` matches several places, either extend \
`old_string` with more surrounding context so it is unique, or set `replace_all` to true to replace every \
occurrence. `new_string` may be empty to delete the matched text and must differ from `old_string`. \
Read the file first so `old_string` matches exactly. Returns the number of replacements made. Only \
UTF-8 text files can be edited.";

/// Input schema for the `edit` tool.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct EditInput {
    /// Absolute path, or path relative to the working directory, of the file to modify.
    pub file_path: String,
    /// Exact text to find. Must not be empty; whitespace and indentation must match.
    pub old_string: String,
    /// Text that replaces `old_string`. May be empty to delete the match.
    pub new_string: String,
    /// Replace every occurrence of `old_string` (default false: it must match exactly once).
    pub replace_all: Option<bool>,
}

/// The `edit` tool.
#[derive(Debug, Default, Clone, Copy)]
pub struct EditTool;

impl EditTool {
    pub fn new() -> Self {
        Self
    }
}

fn edit_error(shown_path: &str, reason: &str, message: String) -> ToolResult {
    ToolResult::error(message).with_summary(format!("edit {shown_path} → {reason}"))
}

#[async_trait]
impl Tool for EditTool {
    fn name(&self) -> &str {
        "edit"
    }

    fn description(&self) -> &str {
        EDIT_DESCRIPTION
    }

    fn input_schema(&self) -> serde_json::Value {
        input_schema_for::<EditInput>()
    }

    fn is_read_only(&self, _input: &serde_json::Value) -> bool {
        false
    }

    fn is_concurrency_safe(&self, _input: &serde_json::Value) -> bool {
        false
    }

    fn validate_input(&self, input: &serde_json::Value, _ctx: &ToolContext) -> Result<(), String> {
        match input.get("file_path").and_then(serde_json::Value::as_str) {
            Some(path) if !path.trim().is_empty() => Ok(()),
            Some(_) => Err("edit: `file_path` must not be empty".to_string()),
            None => Err("edit: `file_path` is required and must be a string".to_string()),
        }
    }

    fn permission_subject(&self, input: &serde_json::Value) -> Option<String> {
        input
            .get("file_path")
            .and_then(serde_json::Value::as_str)
            .map(normalize_permission_subject_path)
            .filter(|path| !path.is_empty())
    }

    /// `edit` always rewrites an existing file, so it is reported as a medium-risk
    /// overwrite of that file (the checker applies the configured level / exempt paths).
    fn risk_assessment(
        &self,
        input: &serde_json::Value,
        ctx: &ToolContext,
    ) -> Option<crate::tools::risk::RiskHit> {
        let raw = input.get("file_path").and_then(serde_json::Value::as_str)?.trim();
        let path = resolve_path(&ctx.cwd, raw);
        if is_tilde_path(raw) {
            return None;
        }
        let real_path = resolve_confined_path(&ctx.cwd, &path).ok()?;
        let meta = std::fs::metadata(&real_path).ok()?;
        if meta.is_dir() {
            return None;
        }
        Some(crate::tools::risk::RiskHit::new(
            crate::tools::risk::RiskLevel::Medium,
            crate::tools::risk::RiskCategory::Overwrite,
            format!("修改已有文件 {}", display_path(&path, &ctx.cwd)),
            path.to_string_lossy().into_owned(),
        ))
    }

    async fn call(&self, input: serde_json::Value, ctx: &ToolContext) -> Result<ToolResult, ToolError> {
        let parsed: EditInput = serde_json::from_value(input)
            .map_err(|e| ToolError::new(format!("invalid input for edit: {e}")))?;
        let raw_path = parsed.file_path.trim();
        if raw_path.is_empty() {
            return Err(ToolError::new("edit: `file_path` must not be empty"));
        }
        if parsed.old_string.is_empty() {
            return Err(ToolError::new("edit: `old_string` must not be empty"));
        }
        if parsed.old_string == parsed.new_string {
            return Err(ToolError::new(
                "edit: `old_string` and `new_string` are identical; nothing to change",
            ));
        }
        let replace_all = parsed.replace_all.unwrap_or(false);

        let path = resolve_path(&ctx.cwd, raw_path);
        let shown_path = display_path(&path, &ctx.cwd);
        let real_path = match if is_tilde_path(raw_path) {
            Err(format!(
                "path is outside the project directory (路径超出了项目目录): `{raw_path}` refers to the home directory"
            ))
        } else {
            resolve_confined_path(&ctx.cwd, &path)
        } {
            Ok(real) => real,
            Err(msg) => {
                return Ok(edit_error(
                    &shown_path,
                    "outside project directory",
                    format!("edit: access denied for `{raw_path}`: {msg}"),
                ));
            }
        };

        let meta = match std::fs::metadata(&real_path) {
            Ok(meta) => meta,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(edit_error(
                    &shown_path,
                    "not found",
                    format!(
                        "edit: file not found: {raw_path} (resolved to {}). Check the path or use the glob tool to locate the file.",
                        path.display()
                    ),
                ));
            }
            Err(e) => {
                return Ok(edit_error(
                    &shown_path,
                    "cannot access",
                    format!("edit: cannot access {}: {e}", path.display()),
                ));
            }
        };
        if meta.is_dir() {
            return Ok(edit_error(
                &shown_path,
                "is a directory",
                format!("edit: {} is a directory, not a file.", path.display()),
            ));
        }
        if !meta.is_file() {
            return Ok(edit_error(
                &shown_path,
                "not a regular file",
                format!("edit: {} is not a regular file.", path.display()),
            ));
        }
        let bytes = match std::fs::read(&real_path) {
            Ok(bytes) => bytes,
            Err(e) => {
                return Ok(edit_error(
                    &shown_path,
                    "read failed",
                    format!("edit: failed to read {}: {e}", path.display()),
                ));
            }
        };
        let content = match String::from_utf8(bytes) {
            Ok(text) => text,
            Err(_) => {
                return Ok(edit_error(
                    &shown_path,
                    "not UTF-8",
                    format!(
                        "edit: {} is not valid UTF-8 text; binary files cannot be edited with this tool.",
                        path.display()
                    ),
                ));
            }
        };

        let count = content.matches(parsed.old_string.as_str()).count();
        if count == 0 {
            return Ok(edit_error(
                &shown_path,
                "not found",
                format!(
                    "edit: `old_string` was not found in {shown_path}. Read the file first and copy the exact text, including whitespace and indentation."
                ),
            ));
        }
        if count > 1 && !replace_all {
            return Ok(edit_error(
                &shown_path,
                &format!("{count} matches, not unique"),
                format!(
                    "edit: `old_string` matches {count} locations in {shown_path}; the edit was not applied. Provide a longer `old_string` with more surrounding context so it is unique, or set `replace_all` to true to replace all {count} occurrences."
                ),
            ));
        }

        let updated = if replace_all {
            content.replace(parsed.old_string.as_str(), &parsed.new_string)
        } else {
            content.replacen(parsed.old_string.as_str(), &parsed.new_string, 1)
        };
        if let Err(e) = std::fs::write(&real_path, updated.as_bytes()) {
            return Ok(edit_error(
                &shown_path,
                "write failed",
                format!("edit: failed to write {}: {e}", path.display()),
            ));
        }

        let noun = if count == 1 { "occurrence" } else { "occurrences" };
        let summary_suffix = if count == 1 { "" } else { "s" };
        Ok(ToolResult::ok(format!("Replaced {count} {noun} in {shown_path}."))
            .with_summary(format!("edit {shown_path} → {count} replacement{summary_suffix}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::util::test_support::TempDir;
    use serde_json::json;

    #[tokio::test]
    async fn replaces_a_unique_match() {
        let dir = TempDir::new("edit");
        let ctx = dir.ctx();
        let file = dir.path().join("main.rs");
        std::fs::write(&file, "fn main() {\n    let x = 1;\n}\n").unwrap();

        let result = EditTool::new()
            .call(
                json!({"file_path": "main.rs", "old_string": "let x = 1;", "new_string": "let x = 2;"}),
                &ctx,
            )
            .await
            .unwrap();
        assert!(!result.is_error, "content: {}", result.content);
        assert!(result.content.contains("Replaced 1 occurrence in main.rs."), "{}", result.content);
        assert_eq!(result.summary.unwrap(), "edit main.rs → 1 replacement");
        assert_eq!(
            std::fs::read_to_string(&file).unwrap(),
            "fn main() {\n    let x = 2;\n}\n"
        );

        // new_string may be empty (deletion).
        let result = EditTool::new()
            .call(json!({"file_path": "main.rs", "old_string": "    let x = 2;\n", "new_string": ""}), &ctx)
            .await
            .unwrap();
        assert!(!result.is_error, "content: {}", result.content);
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "fn main() {\n}\n");
    }

    #[tokio::test]
    async fn errors_on_missing_multiple_and_bad_arguments() {
        let dir = TempDir::new("edit");
        let ctx = dir.ctx();
        let file = dir.path().join("dup.txt");
        std::fs::write(&file, "a\na\nb\n").unwrap();

        // Not found.
        let result = EditTool::new()
            .call(json!({"file_path": "dup.txt", "old_string": "zzz", "new_string": "y"}), &ctx)
            .await
            .unwrap();
        assert!(result.is_error);
        assert!(result.content.contains("not found"), "{}", result.content);
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "a\na\nb\n");

        // Multiple matches without replace_all.
        let result = EditTool::new()
            .call(json!({"file_path": "dup.txt", "old_string": "a", "new_string": "x"}), &ctx)
            .await
            .unwrap();
        assert!(result.is_error);
        assert!(result.content.contains("matches 2 locations"), "{}", result.content);
        assert!(result.content.contains("replace_all"), "{}", result.content);
        assert!(result.content.contains("longer `old_string`"), "{}", result.content);
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "a\na\nb\n");

        // replace_all replaces every occurrence.
        let result = EditTool::new()
            .call(
                json!({"file_path": "dup.txt", "old_string": "a", "new_string": "x", "replace_all": true}),
                &ctx,
            )
            .await
            .unwrap();
        assert!(!result.is_error, "content: {}", result.content);
        assert!(result.content.contains("Replaced 2 occurrences"), "{}", result.content);
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "x\nx\nb\n");
        assert_eq!(result.summary.unwrap(), "edit dup.txt → 2 replacements");

        // Empty old_string / identical strings / missing file / invalid input.
        assert!(
            EditTool::new()
                .call(json!({"file_path": "dup.txt", "old_string": "", "new_string": "x"}), &ctx)
                .await
                .is_err()
        );
        assert!(
            EditTool::new()
                .call(json!({"file_path": "dup.txt", "old_string": "x", "new_string": "x"}), &ctx)
                .await
                .is_err()
        );
        let missing = EditTool::new()
            .call(json!({"file_path": "nope.txt", "old_string": "a", "new_string": "b"}), &ctx)
            .await
            .unwrap();
        assert!(missing.is_error);
        assert!(missing.content.contains("not found"), "{}", missing.content);
        assert!(
            EditTool::new()
                .call(json!({"file_path": "dup.txt", "old_string": "a"}), &ctx)
                .await
                .is_err()
        );
    }

    #[test]
    fn schema_and_flags() {
        let tool = EditTool::new();
        let schema = tool.input_schema();
        assert!(schema["properties"]["file_path"].is_object(), "{schema}");
        assert!(schema["properties"]["old_string"].is_object(), "{schema}");
        assert!(schema["properties"]["new_string"].is_object(), "{schema}");
        assert!(schema["properties"]["replace_all"].is_object(), "{schema}");
        assert_eq!(
            schema["required"],
            json!(["file_path", "old_string", "new_string"]),
            "{schema}"
        );
        assert!(schema.get("$schema").is_none(), "{schema}");
        let input = json!({});
        assert!(!tool.is_read_only(&input));
        assert!(!tool.is_concurrency_safe(&input));
        assert_eq!(tool.name(), "edit");
    }

    fn relative_sibling_path(project: &TempDir, target: &std::path::Path) -> String {
        let base = project.path().parent().expect("temp dir has a parent");
        let rel = target.strip_prefix(base).expect("target under same temp root");
        format!("../{}", rel.to_string_lossy().replace('\\', "/"))
    }

    #[tokio::test]
    async fn rejects_edits_outside_project_directory_and_allows_in_project_symlinks() {
        let dir = TempDir::new("edit-confine");
        let outside = TempDir::new("edit-outside");
        let ctx = dir.ctx();
        let outside_file = outside.path().join("secret.txt");
        std::fs::write(&outside_file, "top secret\n").unwrap();
        std::fs::write(dir.path().join("inside.txt"), "alpha\n").unwrap();
        let tool = EditTool::new();

        // Absolute outside path.
        let result = tool
            .call(json!({"file_path": outside_file.to_string_lossy(), "old_string": "top", "new_string": "pwn"}), &ctx)
            .await
            .unwrap();
        assert!(result.is_error, "content: {}", result.content);
        assert!(result.content.contains("outside the project directory"), "{}", result.content);
        assert!(result.content.contains("路径超出了项目目录"), "{}", result.content);
        assert_eq!(std::fs::read_to_string(&outside_file).unwrap(), "top secret\n");

        // Relative `..` escape.
        let rel = relative_sibling_path(&dir, &outside_file);
        let result = tool
            .call(json!({"file_path": rel, "old_string": "top", "new_string": "pwn"}), &ctx)
            .await
            .unwrap();
        assert!(result.is_error, "content: {}", result.content);
        assert!(result.content.contains("outside the project directory"), "{}", result.content);
        assert_eq!(std::fs::read_to_string(&outside_file).unwrap(), "top secret\n");

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            symlink(&outside_file, dir.path().join("link-out")).unwrap();
            let result = tool
                .call(json!({"file_path": "link-out", "old_string": "top", "new_string": "pwn"}), &ctx)
                .await
                .unwrap();
            assert!(result.is_error, "content: {}", result.content);
            assert!(result.content.contains("outside the project directory"), "{}", result.content);
            assert_eq!(std::fs::read_to_string(&outside_file).unwrap(), "top secret\n");

            symlink(dir.path().join("inside.txt"), dir.path().join("link-in")).unwrap();
            let result = tool
                .call(json!({"file_path": "link-in", "old_string": "alpha", "new_string": "beta"}), &ctx)
                .await
                .unwrap();
            assert!(!result.is_error, "content: {}", result.content);
            assert_eq!(std::fs::read_to_string(dir.path().join("inside.txt")).unwrap(), "beta\n");
        }
    }

    #[test]
    fn permission_subject_is_lexically_normalized() {
        let tool = EditTool::new();
        assert_eq!(
            tool.permission_subject(&json!({"file_path": "./secrets/../secrets/key.txt"})),
            Some("secrets/key.txt".to_string())
        );
        assert_eq!(tool.permission_subject(&json!({"file_path": "  "})), None);
    }

    #[test]
    fn risk_assessment_reports_edits_of_existing_files() {
        let dir = TempDir::new("edit-risk");
        let ctx = dir.ctx();
        std::fs::write(dir.path().join("main.rs"), "fn main() {}\n").unwrap();
        let tool = EditTool::new();
        // A missing file is an error from `call`, not a risk hit.
        assert_eq!(
            tool.risk_assessment(&json!({"file_path": "nope.rs", "old_string": "a", "new_string": "b"}), &ctx),
            None
        );
        let hit = tool
            .risk_assessment(&json!({"file_path": "main.rs", "old_string": "a", "new_string": "b"}), &ctx)
            .expect("editing an existing file is a risk hit");
        assert_eq!(hit.level, crate::tools::risk::RiskLevel::Medium);
        assert_eq!(hit.category, crate::tools::risk::RiskCategory::Overwrite);
        assert!(hit.reason.contains("修改已有文件"), "{}", hit.reason);
        assert!(hit.target.ends_with("main.rs"), "{}", hit.target);
    }
}
