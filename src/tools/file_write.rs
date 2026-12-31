//! `write` tool: create or overwrite a text file (creating parent directories as needed).
//!
//! Behavior:
//! - `file_path` may be absolute or relative to `ctx.cwd`; `content` is the complete new
//!   file content and replaces anything already in the file.
//! - Missing parent directories are created automatically.
//! - Returns the number of bytes and lines written.
//! - Not read-only and not safe for concurrent execution (file edits must be serialized).

use crate::permissions::normalize_permission_subject_path;
use crate::tools::contract::{Tool, ToolContext, ToolError, ToolResult};
use crate::tools::file_read::{is_tilde_path, resolve_confined_path};
use crate::tools::util::{display_path, input_schema_for, resolve_path};
use async_trait::async_trait;
use schemars::JsonSchema;
use serde::Deserialize;

pub const WRITE_DESCRIPTION: &str = "Write a text file to the filesystem, creating parent directories as needed and \
overwriting the file if it already exists. `file_path` is required and may be absolute or relative to \
the working directory; `content` is required and is the complete new content of the file (it replaces \
whatever was there before). Returns the path, the number of bytes written and the number of lines. \
To change part of an existing file, prefer the `edit` tool instead of rewriting the whole file.";

/// Input schema for the `write` tool.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct WriteInput {
    /// Absolute path, or path relative to the working directory, of the file to write.
    pub file_path: String,
    /// Complete new content of the file. Replaces any existing content.
    pub content: String,
}

/// The `write` tool.
#[derive(Debug, Default, Clone, Copy)]
pub struct WriteTool;

impl WriteTool {
    pub fn new() -> Self {
        Self
    }
}

fn write_error(shown_path: &str, reason: &str, message: String) -> ToolResult {
    ToolResult::error(message).with_summary(format!("write {shown_path} → {reason}"))
}

#[async_trait]
impl Tool for WriteTool {
    fn name(&self) -> &str {
        "write"
    }

    fn description(&self) -> &str {
        WRITE_DESCRIPTION
    }

    fn input_schema(&self) -> serde_json::Value {
        input_schema_for::<WriteInput>()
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
            Some(_) => Err("write: `file_path` must not be empty".to_string()),
            None => Err("write: `file_path` is required and must be a string".to_string()),
        }
    }

    fn permission_subject(&self, input: &serde_json::Value) -> Option<String> {
        input
            .get("file_path")
            .and_then(serde_json::Value::as_str)
            .map(normalize_permission_subject_path)
            .filter(|path| !path.is_empty())
    }

    /// Overwriting an existing file is a medium-risk operation (creating a new file is not).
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
            format!("覆盖已有文件 {}", display_path(&path, &ctx.cwd)),
            path.to_string_lossy().into_owned(),
        ))
    }

    async fn call(&self, input: serde_json::Value, ctx: &ToolContext) -> Result<ToolResult, ToolError> {
        let parsed: WriteInput = serde_json::from_value(input)
            .map_err(|e| ToolError::new(format!("invalid input for write: {e}")))?;
        let raw_path = parsed.file_path.trim();
        if raw_path.is_empty() {
            return Err(ToolError::new("write: `file_path` must not be empty"));
        }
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
                return Ok(write_error(
                    &shown_path,
                    "outside project directory",
                    format!("write: access denied for `{raw_path}`: {msg}"),
                ));
            }
        };

        let existed = match std::fs::metadata(&real_path) {
            Ok(meta) if meta.is_dir() => {
                return Ok(write_error(
                    &shown_path,
                    "is a directory",
                    format!("write: {} is a directory; cannot overwrite a directory with a file.", path.display()),
                ));
            }
            Ok(_) => true,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
            Err(e) => {
                return Ok(write_error(
                    &shown_path,
                    "cannot access",
                    format!("write: cannot access {}: {e}", path.display()),
                ));
            }
        };

        if let Some(parent) = real_path.parent() {
            if !parent.as_os_str().is_empty() {
                if let Err(e) = std::fs::create_dir_all(parent) {
                    return Ok(write_error(
                        &shown_path,
                        "cannot create directory",
                        format!("write: cannot create parent directory {}: {e}", parent.display()),
                    ));
                }
            }
        }

        let bytes = parsed.content.len();
        let lines = parsed.content.lines().count();
        if let Err(e) = std::fs::write(&real_path, parsed.content.as_bytes()) {
            return Ok(write_error(
                &shown_path,
                "write failed",
                format!("write: failed to write {}: {e}", path.display()),
            ));
        }

        let action = if existed { "overwrote existing file" } else { "created new file" };
        let line_word = if lines == 1 { "line" } else { "lines" };
        Ok(ToolResult::ok(format!(
            "Wrote {bytes} bytes ({lines} {line_word}) to {shown_path} ({action})."
        ))
        .with_summary(format!("write {shown_path} → {bytes} bytes, {lines} {line_word}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::util::test_support::TempDir;
    use serde_json::json;

    #[tokio::test]
    async fn creates_parent_directories_and_overwrites() {
        let dir = TempDir::new("write");
        let ctx = dir.ctx();

        let result = WriteTool::new()
            .call(json!({"file_path": "nested/dir/notes.txt", "content": "hello\nworld\n"}), &ctx)
            .await
            .unwrap();
        assert!(!result.is_error, "content: {}", result.content);
        assert!(result.content.contains("12 bytes"), "{}", result.content);
        assert!(result.content.contains("2 lines"), "{}", result.content);
        assert!(result.content.contains("created new file"), "{}", result.content);
        assert_eq!(
            std::fs::read_to_string(dir.path().join("nested/dir/notes.txt")).unwrap(),
            "hello\nworld\n"
        );
        assert_eq!(result.summary.unwrap(), "write nested/dir/notes.txt → 12 bytes, 2 lines");

        // Overwrite the same file with shorter content.
        let result = WriteTool::new()
            .call(json!({"file_path": "nested/dir/notes.txt", "content": "bye"}), &ctx)
            .await
            .unwrap();
        assert!(!result.is_error, "content: {}", result.content);
        assert!(result.content.contains("3 bytes"), "{}", result.content);
        assert!(result.content.contains("1 line)"), "{}", result.content);
        assert!(result.content.contains("overwrote existing file"), "{}", result.content);
        assert_eq!(std::fs::read_to_string(dir.path().join("nested/dir/notes.txt")).unwrap(), "bye");

        // Absolute path and empty content are accepted.
        let abs = dir.path().join("empty.txt");
        let result = WriteTool::new()
            .call(json!({"file_path": abs.to_string_lossy(), "content": ""}), &ctx)
            .await
            .unwrap();
        assert!(!result.is_error, "content: {}", result.content);
        assert!(result.content.contains("0 bytes"), "{}", result.content);
        assert_eq!(std::fs::read(&abs).unwrap().len(), 0);
    }

    #[tokio::test]
    async fn rejects_directories_and_invalid_input() {
        let dir = TempDir::new("write");
        let ctx = dir.ctx();
        std::fs::create_dir(dir.path().join("sub")).unwrap();

        let result = WriteTool::new()
            .call(json!({"file_path": "sub", "content": "x"}), &ctx)
            .await
            .unwrap();
        assert!(result.is_error);
        assert!(result.content.contains("is a directory"), "{}", result.content);

        assert!(WriteTool::new().call(json!({"file_path": "  ", "content": "x"}), &ctx).await.is_err());
        assert!(WriteTool::new().call(json!({"file_path": "a.txt"}), &ctx).await.is_err());
        assert!(WriteTool::new().call(json!({"content": "x"}), &ctx).await.is_err());
    }

    #[test]
    fn schema_and_flags() {
        let tool = WriteTool::new();
        let schema = tool.input_schema();
        assert!(schema["properties"]["file_path"].is_object(), "{schema}");
        assert!(schema["properties"]["content"].is_object(), "{schema}");
        assert_eq!(schema["required"], json!(["file_path", "content"]), "{schema}");
        assert!(schema.get("$schema").is_none(), "{schema}");
        let input = json!({});
        assert!(!tool.is_read_only(&input));
        assert!(!tool.is_concurrency_safe(&input));
        assert_eq!(tool.name(), "write");
    }

    fn relative_sibling_path(project: &TempDir, target: &std::path::Path) -> String {
        let base = project.path().parent().expect("temp dir has a parent");
        let rel = target.strip_prefix(base).expect("target under same temp root");
        format!("../{}", rel.to_string_lossy().replace('\\', "/"))
    }

    #[tokio::test]
    async fn rejects_writes_outside_project_directory_and_allows_in_project_symlinks() {
        let dir = TempDir::new("write-confine");
        let outside = TempDir::new("write-outside");
        let ctx = dir.ctx();
        let tool = WriteTool::new();
        let outside_target = outside.path().join("evil.txt");

        // Absolute path outside.
        let result = tool
            .call(json!({"file_path": outside_target.to_string_lossy(), "content": "pwn"}), &ctx)
            .await
            .unwrap();
        assert!(result.is_error, "content: {}", result.content);
        assert!(result.content.contains("outside the project directory"), "{}", result.content);
        assert!(result.content.contains("路径超出了项目目录"), "{}", result.content);
        assert!(!outside_target.exists(), "outside file must not be created");

        // Relative `..` escaping.
        let rel = relative_sibling_path(&dir, &outside_target);
        let result = tool
            .call(json!({"file_path": rel, "content": "pwn"}), &ctx)
            .await
            .unwrap();
        assert!(result.is_error, "content: {}", result.content);
        assert!(result.content.contains("outside the project directory"), "{}", result.content);
        assert!(!outside_target.exists(), "outside file must not be created");

        // `..` staying inside and `.0xsy` are allowed.
        std::fs::create_dir(dir.path().join("sub")).unwrap();
        let result = tool
            .call(json!({"file_path": "sub/../inside.txt", "content": "ok"}), &ctx)
            .await
            .unwrap();
        assert!(!result.is_error, "content: {}", result.content);
        assert_eq!(std::fs::read_to_string(dir.path().join("inside.txt")).unwrap(), "ok");

        let result = tool
            .call(json!({"file_path": ".0xsy/state.json", "content": "{}"}), &ctx)
            .await
            .unwrap();
        assert!(!result.is_error, "content: {}", result.content);
        assert_eq!(std::fs::read_to_string(dir.path().join(".0xsy/state.json")).unwrap(), "{}");

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            // Symlink file inside pointing outside (existing and dangling).
            std::fs::write(outside.path().join("existing.txt"), "old").unwrap();
            symlink(outside.path().join("existing.txt"), dir.path().join("link-out-existing")).unwrap();
            let result = tool
                .call(json!({"file_path": "link-out-existing", "content": "pwn"}), &ctx)
                .await
                .unwrap();
            assert!(result.is_error, "content: {}", result.content);
            assert!(result.content.contains("outside the project directory"), "{}", result.content);
            assert_eq!(std::fs::read_to_string(outside.path().join("existing.txt")).unwrap(), "old");

            symlink(&outside_target, dir.path().join("link-out-dangling")).unwrap();
            let result = tool
                .call(json!({"file_path": "link-out-dangling", "content": "pwn"}), &ctx)
                .await
                .unwrap();
            assert!(result.is_error, "content: {}", result.content);
            assert!(result.content.contains("outside the project directory"), "{}", result.content);
            assert!(!outside_target.exists(), "dangling outside symlink must not be followed");

            // Symlink directory inside pointing outside.
            symlink(outside.path(), dir.path().join("link-dir")).unwrap();
            let result = tool
                .call(json!({"file_path": "link-dir/new.txt", "content": "pwn"}), &ctx)
                .await
                .unwrap();
            assert!(result.is_error, "content: {}", result.content);
            assert!(result.content.contains("outside the project directory"), "{}", result.content);
            assert!(!outside.path().join("new.txt").exists());

            // Symlink inside pointing to an inside target is allowed.
            symlink(dir.path().join("linked-target.txt"), dir.path().join("link-in")).unwrap();
            let result = tool
                .call(json!({"file_path": "link-in", "content": "inside-target"}), &ctx)
                .await
                .unwrap();
            assert!(!result.is_error, "content: {}", result.content);
            assert_eq!(
                std::fs::read_to_string(dir.path().join("linked-target.txt")).unwrap(),
                "inside-target"
            );
        }
    }

    #[test]
    fn permission_subject_is_lexically_normalized() {
        let tool = WriteTool::new();
        assert_eq!(
            tool.permission_subject(&json!({"file_path": "./secrets/../secrets/key.txt"})),
            Some("secrets/key.txt".to_string())
        );
        assert_eq!(tool.permission_subject(&json!({"file_path": ""})), None);
    }

    #[test]
    fn risk_assessment_only_reports_overwrite_of_existing_file() {
        let dir = TempDir::new("write-risk");
        let ctx = dir.ctx();
        std::fs::write(dir.path().join("exists.txt"), "old").unwrap();
        std::fs::create_dir(dir.path().join("sub")).unwrap();
        let tool = WriteTool::new();

        // New file: no risk.
        assert_eq!(tool.risk_assessment(&json!({"file_path": "new.txt", "content": "x"}), &ctx), None);
        // Existing file: medium overwrite with the resolved path as target.
        let hit = tool
            .risk_assessment(&json!({"file_path": "exists.txt", "content": "x"}), &ctx)
            .expect("existing file is a risk hit");
        assert_eq!(hit.level, crate::tools::risk::RiskLevel::Medium);
        assert_eq!(hit.category, crate::tools::risk::RiskCategory::Overwrite);
        assert!(hit.reason.contains("覆盖已有文件"), "{}", hit.reason);
        assert!(hit.target.ends_with("exists.txt"), "{}", hit.target);
        assert!(hit.scope.starts_with("overwrite:"), "{}", hit.scope);
        // A directory is rejected by `call`, not gated here.
        assert_eq!(tool.risk_assessment(&json!({"file_path": "sub", "content": "x"}), &ctx), None);
        // Missing / invalid input: no opinion.
        assert_eq!(tool.risk_assessment(&json!({"content": "x"}), &ctx), None);
    }
}
