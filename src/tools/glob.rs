//! `glob` tool: find files by glob pattern.
//!
//! Behavior:
//! - `pattern` is required and is matched against paths relative to `path` (default
//!   `ctx.cwd`). `*` does not cross `/`; use `**/` for recursive matching.
//! - Uses the `ignore` crate walker (respects `.gitignore` etc., skips `.git`) plus `globset`
//!   for matching. Hidden files are included.
//! - Returns files only (not directories), sorted by path and capped at 200 entries; a note
//!   is appended when the list is truncated.
//! - Read-only and safe to run concurrently.

use crate::tools::contract::{Tool, ToolContext, ToolError, ToolResult};
use crate::tools::file_read::resolve_confined_path;
use crate::tools::util::{display_path, input_schema_for, project_walker, resolve_path, to_slash_path};
use async_trait::async_trait;
use globset::GlobBuilder;
use schemars::JsonSchema;
use serde::Deserialize;
use std::path::Path;

/// Maximum number of paths returned by one `glob` call.
pub const MAX_GLOB_RESULTS: usize = 200;

pub const GLOB_DESCRIPTION: &str = "Find files by glob pattern and return matching file paths, sorted by path. \
`pattern` is required and is matched against paths relative to the search directory, e.g. `**/*.rs` \
(all Rust files at any depth), `src/**/*.ts` or `*.md`. `*` does not match `/`, so use `**/` for \
recursive matching (`*.rs` matches only top-level files; `**/*.rs` matches at any depth). `path` is \
optional (default: the working directory; absolute or relative to it) and selects the directory to \
search. The walker respects `.gitignore` rules, skips the `.git` directory, includes hidden files, \
and returns files only (not directories). Results are sorted by path and capped at 200 entries; when \
more exist a final bracketed note reports the truncation. Returned paths are relative to the working \
directory when possible. Prefer this tool over `bash` (find/ls) for finding files by name.";

/// Input schema for the `glob` tool.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct GlobInput {
    /// Glob pattern matched against paths relative to `path`, e.g. `**/*.rs` or `src/*.ts`.
    pub pattern: String,
    /// Directory to search (absolute or relative to the working directory). Defaults to the working directory.
    pub path: Option<String>,
}

/// The `glob` tool.
#[derive(Debug, Default, Clone, Copy)]
pub struct GlobTool;

impl GlobTool {
    pub fn new() -> Self {
        Self
    }
}

fn glob_error(shown_pattern: &str, reason: &str, message: String) -> ToolResult {
    ToolResult::error(message).with_summary(format!("glob {shown_pattern} → {reason}"))
}

/// Normalize the pattern to a `/`-separated path relative to `base`. An absolute pattern is
/// accepted only when it points inside `base`.
fn normalize_pattern(raw: &str, base: &Path) -> Result<String, String> {
    let text = if cfg!(windows) { raw.replace('\\', "/") } else { raw.to_string() };
    let path = Path::new(&text);
    if path.is_absolute() {
        match path.strip_prefix(base) {
            Ok(rel) => Ok(to_slash_path(rel)),
            Err(_) => Err(format!(
                "pattern must be relative to the search path ({}) or an absolute path inside it",
                base.display()
            )),
        }
    } else {
        Ok(text)
    }
}

#[async_trait]
impl Tool for GlobTool {
    fn name(&self) -> &str {
        "glob"
    }

    fn description(&self) -> &str {
        GLOB_DESCRIPTION
    }

    fn input_schema(&self) -> serde_json::Value {
        input_schema_for::<GlobInput>()
    }

    fn is_read_only(&self, _input: &serde_json::Value) -> bool {
        true
    }

    fn is_concurrency_safe(&self, _input: &serde_json::Value) -> bool {
        true
    }

    fn validate_input(&self, input: &serde_json::Value, _ctx: &ToolContext) -> Result<(), String> {
        match input.get("pattern").and_then(serde_json::Value::as_str) {
            Some(pattern) if !pattern.trim().is_empty() => Ok(()),
            Some(_) => Err("glob: `pattern` must not be empty".to_string()),
            None => Err("glob: `pattern` is required and must be a string".to_string()),
        }
    }

    fn permission_subject(&self, input: &serde_json::Value) -> Option<String> {
        let pattern = input.get("pattern").and_then(serde_json::Value::as_str)?.trim();
        if pattern.is_empty() {
            return None;
        }
        let raw_path = input
            .get("path")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|path| !path.is_empty())
            .unwrap_or(".");
        Some(format!(
            "{pattern}\n{}",
            crate::permissions::normalize_permission_subject_path(raw_path)
        ))
    }

    async fn call(&self, input: serde_json::Value, ctx: &ToolContext) -> Result<ToolResult, ToolError> {
        let parsed: GlobInput = serde_json::from_value(input)
            .map_err(|e| ToolError::new(format!("invalid input for glob: {e}")))?;
        let raw_pattern = parsed.pattern.trim();
        if raw_pattern.is_empty() {
            return Err(ToolError::new("glob: `pattern` must not be empty"));
        }

        // The search path is confined to the project working directory (same rules as
        // `read`/`write`/`edit`: lexical `..`, absolute paths and symlink escapes are
        // canonicalized and must stay inside `ctx.cwd`). `base` keeps the model-facing path
        // for display/pattern normalization, while `real_base` is used for filesystem access.
        let (base, real_base) = match parsed.path.as_deref().map(str::trim).filter(|p| !p.is_empty()) {
            Some(p) => {
                let candidate = resolve_path(&ctx.cwd, p);
                match resolve_confined_path(&ctx.cwd, &candidate) {
                    Ok(real) => (candidate, real),
                    Err(msg) => {
                        return Ok(glob_error(
                            raw_pattern,
                            "outside project directory",
                            format!("glob: access denied for search path `{p}`: {msg}"),
                        ));
                    }
                }
            }
            None => match resolve_confined_path(&ctx.cwd, &ctx.cwd) {
                Ok(real) => (ctx.cwd.clone(), real),
                Err(msg) => {
                    return Ok(glob_error(
                        raw_pattern,
                        "cannot access path",
                        format!("glob: cannot resolve project directory: {msg}"),
                    ));
                }
            },
        };
        match std::fs::metadata(&real_base) {
            Ok(meta) if meta.is_dir() => {}
            Ok(_) => {
                return Ok(glob_error(
                    raw_pattern,
                    "not a directory",
                    format!("glob: search path is not a directory: {}", base.display()),
                ));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(glob_error(
                    raw_pattern,
                    "path not found",
                    format!("glob: search path does not exist: {}", base.display()),
                ));
            }
            Err(e) => {
                return Ok(glob_error(
                    raw_pattern,
                    "cannot access path",
                    format!("glob: cannot access search path {}: {e}", base.display()),
                ));
            }
        }

        let pattern_text = match normalize_pattern(raw_pattern, &base) {
            Ok(text) => text,
            Err(msg) => return Ok(glob_error(raw_pattern, "invalid pattern", format!("glob: {msg}"))),
        };
        let matcher = match GlobBuilder::new(&pattern_text).literal_separator(true).build() {
            Ok(glob) => glob.compile_matcher(),
            Err(e) => {
                return Ok(glob_error(
                    raw_pattern,
                    "invalid pattern",
                    format!("glob: invalid pattern `{raw_pattern}`: {e}"),
                ));
            }
        };

        let mut matched: Vec<String> = Vec::new();
        for entry in project_walker(&real_base).build().filter_map(Result::ok) {
            if !entry.file_type().is_some_and(|ft| ft.is_file()) {
                continue;
            }
            let path = entry.path();
            let rel = path.strip_prefix(&real_base).unwrap_or(path);
            if matcher.is_match(to_slash_path(rel)) {
                let display = display_path(&base.join(rel), &ctx.cwd);
                matched.push(display);
            }
        }
        matched.sort();
        let total = matched.len();

        if total == 0 {
            let content = crate::logs::redact_text(&format!(
                "No files found matching `{raw_pattern}` in {}.",
                base.display()
            ));
            let summary = crate::logs::redact_text(&format!("glob {raw_pattern} → 0 matches"));
            return Ok(ToolResult::ok(content).with_summary(summary));
        }

        let truncated = total > MAX_GLOB_RESULTS;
        let shown = total.min(MAX_GLOB_RESULTS);
        let mut content = matched[..shown].join("\n");
        content.push('\n');
        if truncated {
            content.push_str(&format!(
                "… [truncated: showing {shown} of {total} matches; use a more specific pattern or path.]\n"
            ));
        }
        let content = crate::logs::redact_text(&content);
        let summary = crate::logs::redact_text(&format!(
            "glob {raw_pattern} → {total} match{}{}",
            if total == 1 { "" } else { "es" },
            if truncated { " (truncated)" } else { "" }
        ));
        Ok(ToolResult::ok(content).with_summary(summary))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::util::test_support::TempDir;
    use serde_json::json;

    fn write_file(dir: &Path, rel: &str, content: &str) {
        let path = dir.join(rel);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(path, content).unwrap();
    }

    #[tokio::test]
    async fn matches_recursively_sorted_and_respects_gitignore() {
        let dir = TempDir::new("glob");
        let ctx = dir.ctx();
        write_file(dir.path(), "a.rs", "fn a() {}\n");
        write_file(dir.path(), "src/b.rs", "fn b() {}\n");
        write_file(dir.path(), "src/nested/c.rs", "fn c() {}\n");
        write_file(dir.path(), "src/d.txt", "text\n");
        write_file(dir.path(), "ignored/e.rs", "fn e() {}\n");
        write_file(dir.path(), ".gitignore", "ignored/\n");
        write_file(dir.path(), ".hidden/f.rs", "fn f() {}\n");

        let result = GlobTool::new().call(json!({"pattern": "**/*.rs"}), &ctx).await.unwrap();
        assert!(!result.is_error, "content: {}", result.content);
        assert_eq!(
            result.content,
            ".hidden/f.rs\na.rs\nsrc/b.rs\nsrc/nested/c.rs\n",
            "content: {}",
            result.content
        );
        assert_eq!(result.summary.unwrap(), "glob **/*.rs → 4 matches");

        // `*` does not cross `/`: only top-level files match.
        let result = GlobTool::new().call(json!({"pattern": "*.rs"}), &ctx).await.unwrap();
        assert_eq!(result.content, "a.rs\n", "content: {}", result.content);

        // Explicit `path` restricts the search; results stay relative to the working directory.
        let result = GlobTool::new()
            .call(json!({"pattern": "**/*.rs", "path": "src"}), &ctx)
            .await
            .unwrap();
        assert_eq!(result.content, "src/b.rs\nsrc/nested/c.rs\n", "content: {}", result.content);

        // Absolute pattern inside the search path is accepted.
        let abs_pattern = dir.path().join("src/**/*.rs");
        let result = GlobTool::new()
            .call(json!({"pattern": abs_pattern.to_string_lossy()}), &ctx)
            .await
            .unwrap();
        assert_eq!(result.content, "src/b.rs\nsrc/nested/c.rs\n", "content: {}", result.content);
    }

    #[tokio::test]
    async fn no_matches_errors_and_truncation_limit() {
        let dir = TempDir::new("glob");
        let ctx = dir.ctx();
        for i in 0..205 {
            write_file(dir.path(), &format!("f{i:03}.txt"), "x");
        }

        let none = GlobTool::new().call(json!({"pattern": "**/*.zzz"}), &ctx).await.unwrap();
        assert!(!none.is_error);
        assert!(none.content.contains("No files found"), "{}", none.content);

        let invalid = GlobTool::new().call(json!({"pattern": "["}), &ctx).await.unwrap();
        assert!(invalid.is_error);
        assert!(invalid.content.contains("invalid pattern"), "{}", invalid.content);

        let missing = GlobTool::new()
            .call(json!({"pattern": "*.txt", "path": "does-not-exist"}), &ctx)
            .await
            .unwrap();
        assert!(missing.is_error);
        assert!(missing.content.contains("does not exist"), "{}", missing.content);

        assert!(GlobTool::new().call(json!({"pattern": "   "}), &ctx).await.is_err());
        assert!(GlobTool::new().call(json!({}), &ctx).await.is_err());

        let result = GlobTool::new().call(json!({"pattern": "*.txt"}), &ctx).await.unwrap();
        assert!(!result.is_error);
        let lines: Vec<&str> = result.content.lines().collect();
        assert_eq!(lines.len(), MAX_GLOB_RESULTS + 1, "lines: {}", lines.len());
        assert_eq!(lines[0], "f000.txt");
        assert_eq!(lines[MAX_GLOB_RESULTS - 1], "f199.txt");
        assert!(lines[MAX_GLOB_RESULTS].contains("showing 200 of 205 matches"), "{}", lines[MAX_GLOB_RESULTS]);
        assert!(result.summary.unwrap().contains("205 matches (truncated)"));
    }

    #[tokio::test]
    async fn confines_search_path_and_redacts_matches() {
        let dir = TempDir::new("glob-confine");
        let outside = TempDir::new("glob-confine-outside");
        let ctx = dir.ctx();
        write_file(dir.path(), "inside.txt", "x");
        write_file(outside.path(), "outside.txt", "x");

        // Absolute paths outside the project and `..` traversal are rejected.
        let abs_outside = outside.path().to_string_lossy().into_owned();
        for (path, label) in [(abs_outside.as_str(), "absolute"), ("..", "parent")] {
            let result = GlobTool::new()
                .call(json!({"pattern": "**/*", "path": path}), &ctx)
                .await
                .unwrap();
            assert!(result.is_error, "{label}: {}", result.content);
            assert!(result.content.contains("outside the project directory"), "{label}: {}", result.content);
        }

        // Absolute paths inside the project still work.
        let abs_inside = dir.path().to_string_lossy().into_owned();
        let result = GlobTool::new()
            .call(json!({"pattern": "**/*.txt", "path": abs_inside}), &ctx)
            .await
            .unwrap();
        assert!(!result.is_error, "{}", result.content);
        assert_eq!(result.content, "inside.txt\n", "{}", result.content);

        // Symlinks pointing outside the project are rejected.
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(outside.path(), dir.path().join("escape-dir")).unwrap();
            let result = GlobTool::new()
                .call(json!({"pattern": "**/*", "path": "escape-dir"}), &ctx)
                .await
                .unwrap();
            assert!(result.is_error, "{}", result.content);
            assert!(result.content.contains("outside the project directory"), "{}", result.content);
        }

        // Matched paths are redacted before they reach the model.
        write_file(dir.path(), "API_KEY=GLOB_INSIDE_SECRET_987654.txt", "x");
        let result = GlobTool::new().call(json!({"pattern": "API_KEY*"}), &ctx).await.unwrap();
        assert!(!result.is_error, "{}", result.content);
        assert!(!result.content.contains("GLOB_INSIDE_SECRET_987654"), "{}", result.content);
        assert!(result.content.contains("API_KEY="), "{}", result.content);
    }

    #[test]
    fn schema_and_flags() {
        let tool = GlobTool::new();
        let schema = tool.input_schema();
        assert!(schema["properties"]["pattern"].is_object(), "{schema}");
        assert!(schema["properties"]["path"].is_object(), "{schema}");
        assert_eq!(schema["required"], json!(["pattern"]), "{schema}");
        assert!(schema.get("$schema").is_none(), "{schema}");
        let input = json!({});
        assert!(tool.is_read_only(&input));
        assert!(tool.is_concurrency_safe(&input));
        assert_eq!(tool.name(), "glob");
    }

    #[test]
    fn permission_subject_includes_pattern_and_path() {
        let tool = GlobTool::new();
        let subject = tool
            .permission_subject(&json!({"pattern": "**/*.rs", "path": "./src"}))
            .unwrap();
        assert!(subject.starts_with("**/*.rs\n"), "{subject}");
        assert!(subject.ends_with("\nsrc"), "{subject}");
        assert_eq!(
            tool.permission_subject(&json!({"pattern": "*.md"})),
            Some("*.md\n.".to_string())
        );
        assert_eq!(tool.permission_subject(&json!({"pattern": "   "})), None);
    }
}
