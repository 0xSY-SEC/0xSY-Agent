//! Helpers shared by the built-in file tools.
//!
//! Internal to `crate::tools`; not part of the model-facing tool surface.

use schemars::JsonSchema;
use std::path::{Path, PathBuf};

/// Serialize a `JsonSchema`-derived input struct into a JSON Schema value, dropping metadata
/// keywords (`$schema`, `title`) that are noise for the model / some gateways.
pub(crate) fn input_schema_for<T: JsonSchema>() -> serde_json::Value {
    let schema = schemars::schema_for!(T);
    let mut value = serde_json::to_value(schema).expect("tool input schema must serialize");
    if let Some(obj) = value.as_object_mut() {
        obj.remove("$schema");
        obj.remove("title");
    }
    value
}

/// Resolve a model-supplied path against `cwd`. Absolute paths are used as-is; relative
/// paths are joined onto `cwd`.
pub(crate) fn resolve_path(cwd: &Path, raw: &str) -> PathBuf {
    let path = Path::new(raw);
    if path.is_absolute() { path.to_path_buf() } else { cwd.join(path) }
}

/// Render a path with forward slashes (globset patterns and path listings use `/` on every
/// platform).
pub(crate) fn to_slash_path(path: &Path) -> String {
    let text = path.to_string_lossy();
    if cfg!(windows) { text.replace('\\', "/") } else { text.into_owned() }
}

/// Path shown to the model: relative to `cwd` when the file lives under it, otherwise the
/// path as-is. Always uses `/` separators.
pub(crate) fn display_path(path: &Path, cwd: &Path) -> String {
    match path.strip_prefix(cwd) {
        Ok(rel) if !rel.as_os_str().is_empty() => to_slash_path(rel),
        _ => to_slash_path(path),
    }
}

/// Strip a trailing `\n` and optional `\r` from a raw line.
pub(crate) fn strip_line_ending(bytes: &[u8]) -> &[u8] {
    let mut end = bytes.len();
    if end > 0 && bytes[end - 1] == b'\n' {
        end -= 1;
    }
    if end > 0 && bytes[end - 1] == b'\r' {
        end -= 1;
    }
    &bytes[..end]
}

/// Truncate a single line to at most `max_chars` characters, appending a visible marker when
/// anything was cut.
pub(crate) fn truncate_line(text: &str, max_chars: usize) -> String {
    let total = text.chars().count();
    if total <= max_chars {
        return text.to_string();
    }
    let mut out: String = text.chars().take(max_chars).collect();
    out.push_str(&format!("… [line truncated; {total} chars]"));
    out
}

/// Read one physical line (up to and including `\n`) into `buf`, returning the total number
/// of bytes the line occupied in the input. Lines longer than `cap` bytes are cut in `buf`
/// and the remainder is skipped, so a single huge line cannot exhaust memory.
pub(crate) fn read_line_capped<R: std::io::BufRead>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    cap: usize,
) -> std::io::Result<usize> {
    buf.clear();
    let mut total = 0usize;
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            return Ok(total);
        }
        let (chunk_len, found_newline) = match available.iter().position(|&b| b == b'\n') {
            Some(i) => (i + 1, true),
            None => (available.len(), false),
        };
        let remaining_cap = cap.saturating_sub(buf.len());
        if remaining_cap > 0 {
            let take = chunk_len.min(remaining_cap);
            buf.extend_from_slice(&available[..take]);
        }
        reader.consume(chunk_len);
        total += chunk_len;
        if found_newline {
            return Ok(total);
        }
    }
}

/// Standard project walker for `glob`/`grep`: respects `.gitignore`, `.ignore`, the global
/// gitignore and `.git/info/exclude` (even outside a git repository), includes hidden files,
/// never follows symlinks and always skips the `.git` directory itself.
pub(crate) fn project_walker(root: &Path) -> ignore::WalkBuilder {
    let mut builder = ignore::WalkBuilder::new(root);
    builder
        .hidden(false)
        .git_ignore(true)
        .git_global(true)
        .git_exclude(true)
        .parents(true)
        .require_git(false)
        .follow_links(false)
        .filter_entry(|entry| entry.file_name() != std::ffi::OsStr::new(".git"));
    builder
}

/// Prune the oldest persisted tool-output files so that at most `keep` remain across both
/// `<output_dir>/` (bash output files) and `<output_dir>/tool-results/` (oversized tool
/// results).
///
/// `keep == 0` disables cleanup. Only regular files directly inside the two directories are
/// considered (subdirectories and symlinks are left alone); files are ordered by modification
/// time (newest kept, ties broken by path). Every filesystem error is ignored. Returns the
/// number of files removed.
pub fn prune_tool_outputs(output_dir: &Path, keep: usize) -> usize {
    if keep == 0 {
        return 0;
    }
    let mut entries: Vec<(std::time::SystemTime, PathBuf)> = Vec::new();
    for dir in [output_dir.to_path_buf(), output_dir.join("tool-results")] {
        let Ok(read_dir) = std::fs::read_dir(&dir) else { continue };
        for entry in read_dir.flatten() {
            let Ok(file_type) = entry.file_type() else { continue };
            if !file_type.is_file() {
                continue;
            }
            let modified = entry
                .metadata()
                .ok()
                .and_then(|meta| meta.modified().ok())
                .unwrap_or(std::time::UNIX_EPOCH);
            entries.push((modified, entry.path()));
        }
    }
    if entries.len() <= keep {
        return 0;
    }
    // Newest first; equal timestamps fall back to the path so the result is deterministic.
    entries.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    let mut removed = 0;
    for (_, path) in entries.into_iter().skip(keep) {
        if std::fs::remove_file(&path).is_ok() {
            removed += 1;
        }
    }
    removed
}

#[cfg(test)]
mod tests {
    use super::test_support::TempDir;
    use super::*;
    use std::fs::File;
    use std::time::{Duration, UNIX_EPOCH};

    fn touch_with_mtime(path: &Path, secs: u64) {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(path, "output").unwrap();
        let file = File::options().write(true).open(path).unwrap();
        file.set_times(
            std::fs::FileTimes::new().set_modified(UNIX_EPOCH + Duration::from_secs(secs)),
        )
        .unwrap();
    }

    #[test]
    fn prune_tool_outputs_keeps_newest_files_across_root_and_tool_results() {
        let dir = TempDir::new("prune");
        let root = dir.path();
        let results = root.join("tool-results");

        // 3 files in tool-output/ and 3 in tool-output/tool-results/, with explicit mtimes.
        let files = [
            (root.join("a.txt"), 10),
            (root.join("b.txt"), 30),
            (root.join("c.txt"), 50),
            (results.join("d.txt"), 20),
            (results.join("e.txt"), 40),
            (results.join("f.txt"), 60),
        ];
        for (path, secs) in &files {
            touch_with_mtime(path, *secs);
        }
        // A subdirectory inside tool-results must never be removed or counted.
        std::fs::create_dir_all(results.join("nested")).unwrap();
        std::fs::write(results.join("nested").join("keep.txt"), "x").unwrap();

        // keep = 2: only the two newest (f: 60, c: 50) survive.
        assert_eq!(prune_tool_outputs(root, 2), 4);
        assert!(root.join("c.txt").exists());
        assert!(results.join("f.txt").exists());
        for stale in [
            root.join("a.txt"),
            root.join("b.txt"),
            results.join("d.txt"),
            results.join("e.txt"),
        ] {
            assert!(!stale.exists(), "{} should have been pruned", stale.display());
        }
        assert!(results.join("nested").join("keep.txt").exists(), "subdirectories are untouched");

        // keep = 0 disables cleanup: nothing is removed.
        touch_with_mtime(&root.join("old.txt"), 1);
        assert_eq!(prune_tool_outputs(root, 0), 0);
        assert!(root.join("old.txt").exists());

        // Nothing to do when fewer files than `keep` exist, or the dir does not exist.
        assert_eq!(prune_tool_outputs(root, 10), 0);
        assert!(root.join("old.txt").exists());
        assert_eq!(prune_tool_outputs(&root.join("missing"), 2), 0);
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    use crate::tools::contract::ToolContext;
    use std::path::{Path, PathBuf};

    /// Temporary directory that removes itself on drop.
    pub(crate) struct TempDir(PathBuf);

    impl TempDir {
        pub(crate) fn new(tag: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("oxsy-{tag}-test-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        pub(crate) fn path(&self) -> &Path {
            &self.0
        }

        pub(crate) fn ctx(&self) -> ToolContext {
            ToolContext {
                caller_id: None,
                session_id: None,
                project_id: None,
                cwd: self.0.clone(),
                bash_timeout_ms: 5_000,
                max_result_size_chars: 30_000,
                tool_output_dir: self.0.join("tool-output"),
                parent_agent: None,
                parent_tool_use_id: None,
                subagent_event_tx: None,
                skills: None,
                tasks: None,
                tools: None,
                traffic: None,
            }
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
}
