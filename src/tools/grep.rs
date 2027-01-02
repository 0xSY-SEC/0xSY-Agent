//! `grep` tool: search text files for a regular expression.
//!
//! Behavior:
//! - `pattern` is required and compiled with the Rust `regex` crate; invalid regexes are
//!   reported as errors.
//! - `path` (default `ctx.cwd`) may be a single file or a directory. Directories are walked
//!   with the `ignore` crate (respects `.gitignore`, skips `.git`, includes hidden files).
//! - `glob` optionally filters files by name or relative path (e.g. `*.rs` matches Rust
//!   files at any depth).
//! - Binary files (NUL byte in the first block, or on a line) are skipped.
//! - Results are `path:line:text` lines, sorted by path then line number, capped at
//!   `max_results` (default 200) and by the context's result size budget; truncation is
//!   reported with a trailing note.
//! - Read-only and safe to run concurrently.

use crate::tools::contract::{Tool, ToolContext, ToolError, ToolResult};
use crate::tools::file_read::resolve_confined_path;
use crate::tools::util::{
    display_path, input_schema_for, project_walker, read_line_capped, resolve_path, strip_line_ending,
    to_slash_path, truncate_line,
};
use async_trait::async_trait;
use globset::{GlobBuilder, GlobMatcher};
use regex::Regex;
use schemars::JsonSchema;
use serde::Deserialize;
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::PathBuf;

/// Default maximum number of matching lines returned.
pub const DEFAULT_MAX_RESULTS: usize = 200;
/// Matching lines longer than this many characters are truncated with a marker.
const MAX_MATCH_LINE_CHARS: usize = 2000;
/// Bytes buffered per physical line; the remainder of an even longer line is skipped.
const MAX_LINE_BYTES: usize = 64 * 1024;

pub const GREP_DESCRIPTION: &str = "Search text files for a regular expression and return matching lines as \
`path:line:text`, where `line` is the 1-based line number of the match. `pattern` is required and uses \
Rust `regex` syntax (no lookaround or backreferences). `path` is optional (default: the working \
directory; may be a file or a directory; absolute or relative to the working directory). When \
searching a directory, `.gitignore` rules are respected, the `.git` directory is skipped, hidden \
files are included, and binary files (containing NUL bytes) are skipped. The optional `glob` \
parameter filters which files are searched, e.g. `*.rs` matches Rust files in any directory. At \
most `max_results` matching lines are returned (default 200) and the output is also capped by the \
result size budget; when either limit is hit, the last output line is a bracketed note reporting the \
truncation. Prefer this tool over `bash` (grep/rg) for searching file contents.";

/// Input schema for the `grep` tool.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct GrepInput {
    /// Regular expression (Rust `regex` syntax) to search for in each line.
    pub pattern: String,
    /// File or directory to search (absolute or relative to the working directory). Defaults to the working directory.
    pub path: Option<String>,
    /// Optional glob filter for file names or relative paths, e.g. `*.rs`.
    pub glob: Option<String>,
    /// Maximum number of matching lines to return. Defaults to 200.
    pub max_results: Option<usize>,
}

/// The `grep` tool.
#[derive(Debug, Default, Clone, Copy)]
pub struct GrepTool;

impl GrepTool {
    pub fn new() -> Self {
        Self
    }
}

fn grep_error(shown_pattern: &str, reason: &str, message: String) -> ToolResult {
    ToolResult::error(message).with_summary(format!("grep {shown_pattern} → {reason}"))
}

struct Candidate {
    path: PathBuf,
    display: String,
}

/// Whether a candidate file passes the optional `glob` filter. The glob is matched against
/// the file name and the `/`-separated path relative to the search root, so both `*.rs`
/// (any directory) and `src/**/*.rs` work.
fn glob_allows(matcher: Option<&GlobMatcher>, file_name: &str, rel_slash: &str) -> bool {
    match matcher {
        Some(matcher) => matcher.is_match(file_name) || matcher.is_match(rel_slash),
        None => true,
    }
}

#[async_trait]
impl Tool for GrepTool {
    fn name(&self) -> &str {
        "grep"
    }

    fn description(&self) -> &str {
        GREP_DESCRIPTION
    }

    fn input_schema(&self) -> serde_json::Value {
        input_schema_for::<GrepInput>()
    }

    fn is_read_only(&self, _input: &serde_json::Value) -> bool {
        true
    }

    fn is_concurrency_safe(&self, _input: &serde_json::Value) -> bool {
        true
    }

    fn validate_input(&self, input: &serde_json::Value, _ctx: &ToolContext) -> Result<(), String> {
        match input.get("pattern").and_then(serde_json::Value::as_str) {
            Some(pattern) if !pattern.is_empty() => Ok(()),
            Some(_) => Err("grep: `pattern` must not be empty".to_string()),
            None => Err("grep: `pattern` is required and must be a string".to_string()),
        }
    }

    fn permission_subject(&self, input: &serde_json::Value) -> Option<String> {
        let pattern = input.get("pattern").and_then(serde_json::Value::as_str)?;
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
        let parsed: GrepInput = serde_json::from_value(input)
            .map_err(|e| ToolError::new(format!("invalid input for grep: {e}")))?;
        let pattern = parsed.pattern;
        if pattern.is_empty() {
            return Err(ToolError::new("grep: `pattern` must not be empty"));
        }
        let regex = match Regex::new(&pattern) {
            Ok(regex) => regex,
            Err(e) => {
                return Ok(grep_error(
                    &pattern,
                    "invalid regex",
                    format!("grep: invalid regular expression `{pattern}`: {e}"),
                ));
            }
        };
        let max_results = parsed.max_results.unwrap_or(DEFAULT_MAX_RESULTS);
        if max_results == 0 {
            return Err(ToolError::new("grep: `max_results` must be at least 1"));
        }

        let glob_matcher = match parsed.glob.as_deref().map(str::trim).filter(|g| !g.is_empty()) {
            Some(raw_glob) => {
                let text = if cfg!(windows) { raw_glob.replace('\\', "/") } else { raw_glob.to_string() };
                match GlobBuilder::new(&text).literal_separator(true).build() {
                    Ok(glob) => Some(glob.compile_matcher()),
                    Err(e) => {
                        return Ok(grep_error(
                            &pattern,
                            "invalid glob",
                            format!("grep: invalid glob filter `{raw_glob}`: {e}"),
                        ));
                    }
                }
            }
            None => None,
        };

        // The search path is confined to the project working directory (same rules as
        // `read`/`write`/`edit`: lexical `..`, absolute paths and symlink escapes are
        // canonicalized and must stay inside `ctx.cwd`). `base` keeps the model-facing path
        // for display/globbing, while `real_base` is used for all filesystem access.
        let (base, real_base) = match parsed.path.as_deref().map(str::trim).filter(|p| !p.is_empty()) {
            Some(p) => {
                let candidate = resolve_path(&ctx.cwd, p);
                match resolve_confined_path(&ctx.cwd, &candidate) {
                    Ok(real) => (candidate, real),
                    Err(msg) => {
                        return Ok(grep_error(
                            &pattern,
                            "outside project directory",
                            format!("grep: access denied for search path `{p}`: {msg}"),
                        ));
                    }
                }
            }
            None => match resolve_confined_path(&ctx.cwd, &ctx.cwd) {
                Ok(real) => (ctx.cwd.clone(), real),
                Err(msg) => {
                    return Ok(grep_error(
                        &pattern,
                        "cannot access path",
                        format!("grep: cannot resolve project directory: {msg}"),
                    ));
                }
            },
        };
        let base_display = display_path(&base, &ctx.cwd);
        let meta = match std::fs::metadata(&real_base) {
            Ok(meta) => meta,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(grep_error(
                    &pattern,
                    "path not found",
                    format!("grep: search path does not exist: {}", base.display()),
                ));
            }
            Err(e) => {
                return Ok(grep_error(
                    &pattern,
                    "cannot access path",
                    format!("grep: cannot access search path {}: {e}", base.display()),
                ));
            }
        };

        let mut candidates: Vec<Candidate> = Vec::new();
        if meta.is_file() {
            let display = base_display.clone();
            let file_name = base
                .file_name()
                .or_else(|| real_base.file_name())
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            if glob_allows(glob_matcher.as_ref(), &file_name, &display) {
                candidates.push(Candidate { path: real_base.clone(), display });
            }
        } else if meta.is_dir() {
            for entry in project_walker(&real_base).build().filter_map(Result::ok) {
                if !entry.file_type().is_some_and(|ft| ft.is_file()) {
                    continue;
                }
                let path = entry.path();
                let rel = path.strip_prefix(&real_base).unwrap_or(path);
                let rel_slash = to_slash_path(rel);
                let file_name = entry.file_name().to_string_lossy();
                if !glob_allows(glob_matcher.as_ref(), &file_name, &rel_slash) {
                    continue;
                }
                let display = display_path(&base.join(rel), &ctx.cwd);
                candidates.push(Candidate { path: path.to_path_buf(), display });
            }
            candidates.sort_by(|a, b| a.display.cmp(&b.display));
        } else {
            return Ok(grep_error(
                &pattern,
                "not a file or directory",
                format!("grep: {} is neither a regular file nor a directory.", base.display()),
            ));
        }

        let budget = if ctx.max_result_size_chars == 0 { usize::MAX } else { ctx.max_result_size_chars };
        let mut out = String::new();
        let mut out_chars = 0usize;
        let mut matches = 0usize;
        let mut files_with_matches = 0usize;
        let mut hit_limit = false;
        let mut hit_budget = false;
        let mut buf: Vec<u8> = Vec::new();

        'files: for candidate in &candidates {
            let file = match File::open(&candidate.path) {
                Ok(file) => file,
                Err(_) => continue,
            };
            let mut reader = BufReader::new(file);
            // Skip binary files: NUL byte in the first buffered block.
            match reader.fill_buf() {
                Ok(head) if head.contains(&0) => continue,
                Ok(_) => {}
                Err(_) => continue,
            }

            let mut line_no = 0usize;
            let mut matched_this_file = false;
            loop {
                let read = match read_line_capped(&mut reader, &mut buf, MAX_LINE_BYTES) {
                    Ok(n) => n,
                    Err(_) => break,
                };
                if read == 0 {
                    break;
                }
                line_no += 1;
                if buf.contains(&0) {
                    // NUL byte mid-file: treat the rest of the file as binary.
                    break;
                }
                let line = String::from_utf8_lossy(strip_line_ending(&buf));
                if !regex.is_match(&line) {
                    continue;
                }
                if matches >= max_results {
                    hit_limit = true;
                    break 'files;
                }
                let text = truncate_line(&line, MAX_MATCH_LINE_CHARS);
                let entry = format!("{}:{}:{}\n", candidate.display, line_no, text);
                let entry_chars = entry.chars().count();
                if out_chars.saturating_add(entry_chars) > budget {
                    let remaining = budget.saturating_sub(out_chars);
                    if matches == 0 {
                        // The first match itself may exceed the budget: keep a truncated prefix
                        // (bounded by the remaining budget) and mark the budget hit below.
                        if remaining > 0 {
                            let prefix: String = entry.chars().take(remaining).collect();
                            out.push_str(&prefix);
                        }
                        matches += 1;
                        files_with_matches += 1;
                    }
                    hit_budget = true;
                    break 'files;
                }
                out.push_str(&entry);
                out_chars += entry_chars;
                matches += 1;
                if !matched_this_file {
                    matched_this_file = true;
                    files_with_matches += 1;
                }
            }
        }

        if matches == 0 {
            let content = crate::logs::redact_text(&format!(
                "No matches found for pattern `{pattern}` in {base_display}."
            ));
            let summary = crate::logs::redact_text(&format!("grep {pattern} → 0 matches"));
            return Ok(ToolResult::ok(content).with_summary(summary));
        }

        if hit_budget {
            out.push_str(&format!(
                "… [output truncated at {budget} chars; showing {matches} matches; refine the pattern or use a more specific path/glob.]\n"
            ));
        } else if hit_limit {
            out.push_str(&format!(
                "… [truncated: showing the first {matches} matches; more matches exist. Refine the pattern or path, or raise max_results (currently {max_results}).]\n"
            ));
        }

        let summary = crate::logs::redact_text(&format!(
            "grep {pattern} → {matches} match{} in {files_with_matches} file{}{}",
            if matches == 1 { "" } else { "es" },
            if files_with_matches == 1 { "" } else { "s" },
            if hit_limit || hit_budget { " (truncated)" } else { "" }
        ));
        // Redact credentials/secrets in file contents returned to the model.
        let content = crate::logs::redact_text(&out);
        Ok(ToolResult::ok(content).with_summary(summary))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::util::test_support::TempDir;
    use serde_json::json;
    use std::path::Path;

    fn write_file(dir: &Path, rel: &str, content: &[u8]) {
        let path = dir.join(rel);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(path, content).unwrap();
    }

    #[tokio::test]
    async fn finds_matches_with_path_line_text_and_skips_binary() {
        let dir = TempDir::new("grep");
        let ctx = dir.ctx();
        write_file(dir.path(), "a.rs", b"fn alpha() {}\nlet x = 42;\n");
        write_file(dir.path(), "sub/b.rs", b"let y = 42;\r\nplain\r\n");
        write_file(dir.path(), "c.txt", b"42\n");
        write_file(dir.path(), "ignored/d.rs", b"let z = 42;\n");
        write_file(dir.path(), ".gitignore", b"ignored/\n");
        write_file(dir.path(), "bin.dat", b"42\0binary\n");
        write_file(dir.path(), "latent.dat", b"42 ok\nmore\n\0binary\n");

        let result = GrepTool::new().call(json!({"pattern": "42"}), &ctx).await.unwrap();
        assert!(!result.is_error, "content: {}", result.content);
        assert_eq!(
            result.content,
            "a.rs:2:let x = 42;\nc.txt:1:42\nsub/b.rs:1:let y = 42;\n",
            "content: {}",
            result.content
        );
        assert_eq!(result.summary.unwrap(), "grep 42 → 3 matches in 3 files");

        // `glob: "*.rs"` matches Rust files at any depth (name match) and ignores .txt.
        let result = GrepTool::new()
            .call(json!({"pattern": "let \\w+ = 42", "glob": "*.rs"}), &ctx)
            .await
            .unwrap();
        assert_eq!(
            result.content,
            "a.rs:2:let x = 42;\nsub/b.rs:1:let y = 42;\n",
            "content: {}",
            result.content
        );

        // `path` may point at a single file; `glob` is matched against its name.
        let result = GrepTool::new()
            .call(json!({"pattern": "42", "path": "c.txt", "glob": "*.txt"}), &ctx)
            .await
            .unwrap();
        assert_eq!(result.content, "c.txt:1:42\n", "content: {}", result.content);

        let filtered = GrepTool::new()
            .call(json!({"pattern": "42", "path": "c.txt", "glob": "*.rs"}), &ctx)
            .await
            .unwrap();
        assert!(!filtered.is_error);
        assert!(filtered.content.contains("No matches found"), "{}", filtered.content);
    }

    #[tokio::test]
    async fn respects_max_results_budget_and_reports_errors() {
        let dir = TempDir::new("grep");
        let mut ctx = dir.ctx();
        write_file(dir.path(), "many.txt", b"hit 1\nhit 2\nhit 3\nhit 4\nhit 5\n");

        let result = GrepTool::new()
            .call(json!({"pattern": "^hit", "max_results": 2}), &ctx)
            .await
            .unwrap();
        assert!(!result.is_error, "content: {}", result.content);
        let lines: Vec<&str> = result.content.lines().collect();
        assert_eq!(lines.len(), 3, "content: {}", result.content);
        assert_eq!(lines[0], "many.txt:1:hit 1");
        assert_eq!(lines[1], "many.txt:2:hit 2");
        assert!(lines[2].contains("showing the first 2 matches"), "{}", lines[2]);
        assert!(result.summary.unwrap().contains("2 matches in 1 file (truncated)"));

        // Exactly at the limit: no truncation note.
        let result = GrepTool::new()
            .call(json!({"pattern": "^hit", "max_results": 5}), &ctx)
            .await
            .unwrap();
        assert_eq!(result.content.lines().count(), 5, "content: {}", result.content);
        assert!(!result.content.contains("truncated"), "{}", result.content);
        assert_eq!(result.summary.unwrap(), "grep ^hit → 5 matches in 1 file");

        // Result size budget stops early and says so.
        ctx.max_result_size_chars = 40;
        let result = GrepTool::new().call(json!({"pattern": "^hit"}), &ctx).await.unwrap();
        assert!(result.content.contains("output truncated at 40 chars"), "{}", result.content);
        assert!(result.summary.unwrap().contains("(truncated)"));

        // A first match larger than the budget is truncated to the remaining budget and marked.
        ctx.max_result_size_chars = 10;
        let result = GrepTool::new().call(json!({"pattern": "^hit"}), &ctx).await.unwrap();
        assert!(!result.is_error, "content: {}", result.content);
        assert!(result.content.contains("output truncated at 10 chars"), "{}", result.content);
        assert!(result.content.contains("showing 1 matches"), "{}", result.content);
        assert!(result.content.starts_with("many.txt:1"), "{}", result.content);
        assert!(!result.content.contains(":hit 1\n"), "{}", result.content);
        assert!(result.summary.unwrap().contains("(truncated)"));

        // No matches is a normal (non-error) result.
        let none = GrepTool::new().call(json!({"pattern": "zzz"}), &ctx).await.unwrap();
        assert!(!none.is_error);
        assert!(none.content.contains("No matches found"), "{}", none.content);

        // Invalid regex / missing path / bad args.
        let bad_regex = GrepTool::new().call(json!({"pattern": "("}), &ctx).await.unwrap();
        assert!(bad_regex.is_error);
        assert!(bad_regex.content.contains("invalid regular expression"), "{}", bad_regex.content);

        let bad_glob = GrepTool::new()
            .call(json!({"pattern": "hit", "glob": "["}), &ctx)
            .await
            .unwrap();
        assert!(bad_glob.is_error);
        assert!(bad_glob.content.contains("invalid glob"), "{}", bad_glob.content);

        let missing = GrepTool::new()
            .call(json!({"pattern": "hit", "path": "missing-dir"}), &ctx)
            .await
            .unwrap();
        assert!(missing.is_error);
        assert!(missing.content.contains("does not exist"), "{}", missing.content);

        assert!(GrepTool::new().call(json!({"pattern": ""}), &ctx).await.is_err());
        assert!(GrepTool::new().call(json!({"pattern": "x", "max_results": 0}), &ctx).await.is_err());
        assert!(GrepTool::new().call(json!({}), &ctx).await.is_err());
    }

    #[tokio::test]
    async fn confines_search_path_and_redacts_output() {
        let dir = TempDir::new("grep-confine");
        let outside = TempDir::new("grep-confine-outside");
        let ctx = dir.ctx();
        write_file(dir.path(), "inside.txt", b"needle\n");
        write_file(outside.path(), "outside.txt", b"needle\nAPI_KEY=GREP_OUTSIDE_SECRET_123456\n");

        // Absolute paths outside the project and `..` traversal are rejected.
        let abs_outside = outside.path().join("outside.txt").to_string_lossy().into_owned();
        for (path, label) in [(abs_outside.as_str(), "absolute"), ("..", "parent"), ("../outside.txt", "dotdot")] {
            let result = GrepTool::new()
                .call(json!({"pattern": "needle", "path": path}), &ctx)
                .await
                .unwrap();
            assert!(result.is_error, "{label}: {}", result.content);
            assert!(result.content.contains("outside the project directory"), "{label}: {}", result.content);
            assert!(!result.content.contains("GREP_OUTSIDE_SECRET_123456"), "{label}: {}", result.content);
        }

        // Absolute paths inside the project still work.
        let abs_inside = dir.path().join("inside.txt").to_string_lossy().into_owned();
        let result = GrepTool::new()
            .call(json!({"pattern": "needle", "path": abs_inside}), &ctx)
            .await
            .unwrap();
        assert!(!result.is_error, "{}", result.content);
        assert_eq!(result.content, "inside.txt:1:needle\n", "{}", result.content);

        // Symlinks pointing outside the project are rejected.
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(outside.path().join("outside.txt"), dir.path().join("escape.txt"))
                .unwrap();
            std::os::unix::fs::symlink(outside.path(), dir.path().join("escape-dir")).unwrap();
            for link in ["escape.txt", "escape-dir"] {
                let result = GrepTool::new()
                    .call(json!({"pattern": "needle", "path": link}), &ctx)
                    .await
                    .unwrap();
                assert!(result.is_error, "{link}: {}", result.content);
                assert!(
                    result.content.contains("outside the project directory"),
                    "{link}: {}",
                    result.content
                );
            }
        }

        // Matched content is redacted before it reaches the model.
        write_file(dir.path(), "creds.env", b"API_KEY=GREP_INSIDE_SECRET_987654\n");
        let result = GrepTool::new().call(json!({"pattern": "API_KEY"}), &ctx).await.unwrap();
        assert!(!result.is_error, "{}", result.content);
        assert!(!result.content.contains("GREP_INSIDE_SECRET_987654"), "{}", result.content);
        assert!(result.content.contains("API_KEY="), "{}", result.content);
    }

    #[test]
    fn schema_and_flags() {
        let tool = GrepTool::new();
        let schema = tool.input_schema();
        assert!(schema["properties"]["pattern"].is_object(), "{schema}");
        assert!(schema["properties"]["path"].is_object(), "{schema}");
        assert!(schema["properties"]["glob"].is_object(), "{schema}");
        assert!(schema["properties"]["max_results"].is_object(), "{schema}");
        assert_eq!(schema["required"], json!(["pattern"]), "{schema}");
        assert!(schema.get("$schema").is_none(), "{schema}");
        let input = json!({});
        assert!(tool.is_read_only(&input));
        assert!(tool.is_concurrency_safe(&input));
        assert_eq!(tool.name(), "grep");
    }

    #[test]
    fn permission_subject_includes_pattern_and_path() {
        let tool = GrepTool::new();
        let subject = tool
            .permission_subject(&json!({"pattern": "secret", "path": "./src"}))
            .unwrap();
        assert!(subject.starts_with("secret\n"), "{subject}");
        assert!(subject.ends_with("\nsrc"), "{subject}");
        assert_eq!(
            tool.permission_subject(&json!({"pattern": "secret"})),
            Some("secret\n.".to_string())
        );
        assert_eq!(tool.permission_subject(&json!({"pattern": ""})), None);
    }
}
