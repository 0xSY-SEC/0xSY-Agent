//! L2 user context: CLAUDE.md hierarchy + current date (design doc §3.3, §3.5).
//!
//! The rendered context is wrapped in a `<system-reminder>` "meta" user message and prepended
//! to the messages of every model request. It is never stored in `AgentContext::messages`,
//! so it cannot drift or be duplicated in history.
//!
//! CLAUDE.md discovery (lowest to highest priority, later files win):
//! 1. User: `~/.0xsy/CLAUDE.md`
//! 2. Project: for every directory from the filesystem root (or the home directory,
//!    whichever is deeper) down to `cwd`: `<dir>/CLAUDE.md`, then `<dir>/.0xsy/CLAUDE.md`
//!
//! Files may pull in other files with `@path`, `@./relative/path`, `@../path`, `@~/path` or
//! `@/absolute/path` on a non-code-fence line. Includes are resolved relative to the
//! including file, canonicalized, and confined to the current working directory or
//! `~/.0xsy`; paths outside those roots are rejected with a warning. Cycles and duplicates
//! are skipped (each file is emitted at most once).

use crate::config::home_dir;
use anthropic::types::messages::MessageParam;
use std::collections::HashSet;
use std::path::{Component, Path, PathBuf};

/// Where a CLAUDE.md file came from (only affects its description in the prompt).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClaudeMdScope {
    User,
    Project,
}

impl ClaudeMdScope {
    /// Description appended to `Contents of <path> (...)` in the rendered context.
    pub fn description(self) -> &'static str {
        match self {
            ClaudeMdScope::User => "(user's private global instructions for all projects)",
            ClaudeMdScope::Project => "(project instructions, checked into the codebase)",
        }
    }
}

/// One loaded CLAUDE.md file (after `@include` expansion, before dedupe of already-seen
/// nested files).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaudeMdFile {
    pub path: PathBuf,
    pub scope: ClaudeMdScope,
    pub content: String,
}

/// Canonical roots that `@include` files are allowed to live under.
#[derive(Debug, Clone)]
struct IncludeRoots {
    /// Current working directory (project root).
    cwd: PathBuf,
    /// User-level `~/.0xsy` directory, when a home directory is configured.
    user: Option<PathBuf>,
}

impl IncludeRoots {
    fn allows(&self, path: &Path) -> bool {
        path.starts_with(&self.cwd)
            || self.user.as_ref().is_some_and(|user| path.starts_with(user))
    }
}

/// Discovers and loads CLAUDE.md files for a working directory.
#[derive(Debug, Clone)]
pub struct ClaudeMdLoader {
    /// Home directory used for `~/.0xsy/CLAUDE.md` and `@~/` includes. `None` disables both
    /// (handy for isolated tests).
    pub home_dir: Option<PathBuf>,
    /// Maximum `@include` nesting depth (also guards against pathological input).
    pub max_include_depth: usize,
}

impl Default for ClaudeMdLoader {
    fn default() -> Self {
        Self::new(home_dir())
    }
}

impl ClaudeMdLoader {
    pub fn new(home_dir: Option<PathBuf>) -> Self {
        Self { home_dir: home_dir.map(|h| canonical_key(&h)), max_include_depth: 8 }
    }

    /// Load the CLAUDE.md hierarchy for `cwd` in priority order (lowest first).
    pub fn load(&self, cwd: &Path) -> Vec<ClaudeMdFile> {
        let mut files = Vec::new();
        let mut visited: HashSet<PathBuf> = HashSet::new();
        let cwd_key = canonical_key(cwd);
        let allowed = IncludeRoots {
            cwd: cwd_key.clone(),
            user: self.home_dir.as_ref().map(|home| canonical_key(&home.join(".0xsy"))),
        };

        // 1. User-level memory: ~/.0xsy/CLAUDE.md
        if let Some(home) = &self.home_dir {
            self.load_file(
                &home.join(".0xsy").join("CLAUDE.md"),
                ClaudeMdScope::User,
                &mut files,
                &mut visited,
                0,
                &allowed,
            );
        }

        // 2. Project-level memory: walk from the top-most directory down to cwd so that
        //    nearer files are loaded later (and therefore have higher priority).
        let mut dirs: Vec<PathBuf> = Vec::new();
        let mut current: Option<&Path> = Some(cwd_key.as_path());
        while let Some(dir) = current {
            dirs.push(dir.to_path_buf());
            if self.home_dir.as_deref() == Some(dir) {
                // Stop at the home directory: nothing above it is project-specific.
                break;
            }
            current = dir.parent();
        }
        dirs.reverse();

        for dir in &dirs {
            self.load_file(
                &dir.join("CLAUDE.md"),
                ClaudeMdScope::Project,
                &mut files,
                &mut visited,
                0,
                &allowed,
            );
            self.load_file(
                &dir.join(".0xsy").join("CLAUDE.md"),
                ClaudeMdScope::Project,
                &mut files,
                &mut visited,
                0,
                &allowed,
            );
        }

        files
    }

    fn load_file(
        &self,
        path: &Path,
        scope: ClaudeMdScope,
        files: &mut Vec<ClaudeMdFile>,
        visited: &mut HashSet<PathBuf>,
        depth: usize,
        allowed: &IncludeRoots,
    ) {
        let key = canonical_key(path);
        if visited.contains(&key) || !key.is_file() {
            return;
        }
        let Ok(raw) = std::fs::read_to_string(&key) else {
            return;
        };
        visited.insert(key.clone());
        if raw.trim().is_empty() {
            return;
        }
        let base_dir = key.parent().map(Path::to_path_buf).unwrap_or_else(|| PathBuf::from("."));
        let content = self.expand_includes(&raw, &base_dir, visited, depth, allowed);
        files.push(ClaudeMdFile { path: key, scope, content });
    }

    /// Expand `@path` includes in `content`. Lines inside fenced code blocks (``` or ~~~)
    /// are left untouched.
    fn expand_includes(
        &self,
        content: &str,
        base_dir: &Path,
        visited: &mut HashSet<PathBuf>,
        depth: usize,
        allowed: &IncludeRoots,
    ) -> String {
        if depth >= self.max_include_depth {
            return content.to_string();
        }
        let mut out = String::with_capacity(content.len());
        let mut in_code_fence = false;
        for (index, line) in content.lines().enumerate() {
            if index > 0 {
                out.push('\n');
            }
            let trimmed = line.trim_start();
            if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
                in_code_fence = !in_code_fence;
                out.push_str(line);
                continue;
            }
            if in_code_fence {
                out.push_str(line);
                continue;
            }
            out.push_str(&self.expand_line(line, base_dir, visited, depth, allowed));
        }
        if content.ends_with('\n') {
            out.push('\n');
        }
        out
    }

    fn expand_line(
        &self,
        line: &str,
        base_dir: &Path,
        visited: &mut HashSet<PathBuf>,
        depth: usize,
        allowed: &IncludeRoots,
    ) -> String {
        let tokens = extract_include_tokens(line);
        if tokens.is_empty() {
            return line.to_string();
        }
        let mut result = line.to_string();
        for token in tokens {
            let Some(candidate) = self.resolve_include_path(&token, base_dir) else {
                continue;
            };
            // Canonicalize first so `..` escapes and symlinks pointing outside are resolved
            // before the confinement check.
            let key = match std::fs::canonicalize(&candidate) {
                Ok(key) => key,
                Err(_) => {
                    // Missing target: still reject (with a warning) paths that lexically escape
                    // the allowed roots.
                    let lexical = lexical_path(&candidate);
                    if !allowed.allows(&lexical) {
                        tracing::warn!(
                            include = %token,
                            path = %lexical.display(),
                            "ignoring CLAUDE.md @include outside the working directory and ~/.0xsy"
                        );
                    }
                    continue;
                }
            };
            if !allowed.allows(&key) {
                tracing::warn!(
                    include = %token,
                    path = %key.display(),
                    "ignoring CLAUDE.md @include outside the working directory and ~/.0xsy"
                );
                continue;
            }
            if !key.is_file() || visited.contains(&key) {
                continue;
            }
            let Ok(text) = std::fs::read_to_string(&key) else {
                continue;
            };
            // Mark as visited before recursing: this breaks include cycles.
            visited.insert(key.clone());
            let nested_base = key.parent().map(Path::to_path_buf).unwrap_or_else(|| base_dir.to_path_buf());
            let expanded = self.expand_includes(&text, &nested_base, visited, depth + 1, allowed);
            result = result.replace(&token, expanded.trim_end_matches('\n'));
        }
        result
    }

    fn resolve_include_path(&self, token: &str, base_dir: &Path) -> Option<PathBuf> {
        let raw = token.strip_prefix('@')?;
        if raw.is_empty() {
            return None;
        }
        if let Some(rest) = raw.strip_prefix("~/") {
            return self.home_dir.as_ref().map(|home| home.join(rest));
        }
        let path = Path::new(raw);
        if path.is_absolute() {
            Some(path.to_path_buf())
        } else {
            // `@path`, `@./rel` and `@../rel` are all relative to the including file.
            Some(base_dir.join(raw))
        }
    }
}

/// Extract `@path` tokens from one line: `@` at the start of the line or after whitespace,
/// followed by non-whitespace characters.
fn extract_include_tokens(line: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut prev_ws = true;
    let mut current: Option<(usize, usize)> = None; // (start, end) byte offsets

    for (idx, ch) in line.char_indices() {
        if let Some((start, end)) = current {
            if ch.is_whitespace() || matches!(ch, ')' | ']' | '>' | ',' | ';' | '"' | '\'' | '`' | '，' | '。' | '）') {
                if end > start + 1 {
                    tokens.push(line[start..end].to_string());
                }
                current = None;
                prev_ws = ch.is_whitespace();
                continue;
            }
            current = Some((start, idx + ch.len_utf8()));
            continue;
        }
        if ch == '@' && prev_ws {
            current = Some((idx, idx + 1));
        }
        prev_ws = ch.is_whitespace();
    }
    if let Some((start, end)) = current
        && end > start + 1
    {
        tokens.push(line[start..end].to_string());
    }
    tokens
}

/// Canonicalize when possible so duplicate spellings of the same file share one key.
fn canonical_key(path: &Path) -> PathBuf {
    path.canonicalize().unwrap_or_else(|_| path.to_path_buf())
}

/// Collapse `.` and `..` without touching the filesystem (used for missing include targets).
fn lexical_path(path: &Path) -> PathBuf {
    let absolute = path.is_absolute();
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(out.components().next_back(), Some(Component::Normal(_))) {
                    out.pop();
                } else if !absolute {
                    out.push("..");
                }
            }
            Component::RootDir | Component::Prefix(_) | Component::Normal(_) => {
                out.push(component.as_os_str());
            }
        }
    }
    out
}

/// Render loaded CLAUDE.md files in the `# claudeMd` shape used by the user context.
pub fn render_claude_md(files: &[ClaudeMdFile]) -> Option<String> {
    let parts: Vec<String> = files
        .iter()
        .filter(|file| !file.content.trim().is_empty())
        .map(|file| {
            format!(
                "Contents of {} {}:\n\n{}",
                file.path.display(),
                file.scope.description(),
                file.content.trim()
            )
        })
        .collect();
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("\n\n"))
    }
}

/// L2 user context for one session: the rendered CLAUDE.md hierarchy and the session date.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserContext {
    /// Rendered CLAUDE.md contents (`None` when no CLAUDE.md file was loaded).
    pub claude_md: Option<String>,
    /// Date captured at session start (`YYYY-MM-DD`); stays fixed so the request prefix is
    /// cache-stable. A date rollover is announced separately by the `date_change` attachment.
    pub current_date: String,
}

impl UserContext {
    /// Load with the default loader (`~/.0xsy/CLAUDE.md` + project hierarchy of `cwd`).
    pub fn load(cwd: &Path, current_date: impl Into<String>) -> Self {
        Self::load_with(&ClaudeMdLoader::default(), cwd, current_date)
    }

    /// Load with an explicit loader (isolated home directory, custom include depth).
    pub fn load_with(loader: &ClaudeMdLoader, cwd: &Path, current_date: impl Into<String>) -> Self {
        let files = loader.load(cwd);
        Self { claude_md: render_claude_md(&files), current_date: current_date.into() }
    }

    /// A session with no CLAUDE.md (still carries the date).
    pub fn date_only(current_date: impl Into<String>) -> Self {
        Self { claude_md: None, current_date: current_date.into() }
    }

    pub fn has_claude_md(&self) -> bool {
        self.claude_md.as_deref().map(|s| !s.trim().is_empty()).unwrap_or(false)
    }

    /// Render the `<system-reminder>` meta message that is prepended to every request.
    pub fn render_meta_message(&self) -> String {
        let mut out = String::new();
        out.push_str("<system-reminder>\n");
        out.push_str("As you answer the user's questions, you can use the following context:\n");
        if let Some(claude_md) = &self.claude_md
            && !claude_md.trim().is_empty()
        {
            out.push_str("# claudeMd\n");
            out.push_str(claude_md.trim_end());
            out.push('\n');
        }
        out.push_str("# currentDate\n");
        out.push_str(&format!("Today's date is {}.\n", self.current_date));
        out.push('\n');
        out.push_str("IMPORTANT: this context may or may not be relevant to your tasks. You should not respond to this context unless it is highly relevant to your task.\n");
        out.push_str("</system-reminder>");
        out
    }

    /// The meta user message prepended to every request (never stored in `messages`).
    pub fn meta_message(&self) -> MessageParam {
        MessageParam::user(self.render_meta_message())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("oxsy-ctx-{label}-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir.canonicalize().unwrap())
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

    fn write(path: &Path, content: &str) {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(path, content).unwrap();
    }

    #[test]
    fn loads_user_then_project_hierarchy_in_priority_order() {
        let root = TempDir::new("hierarchy");
        let home = root.path().join("home");
        let project = root.path().join("project");
        let sub = project.join("sub");

        write(&home.join(".0xsy/CLAUDE.md"), "USER LEVEL RULES");
        write(&project.join("CLAUDE.md"), "PROJECT ROOT RULES");
        write(&project.join(".0xsy/CLAUDE.md"), "PROJECT DOT RULES");
        write(&sub.join("CLAUDE.md"), "SUB DIR RULES");

        let loader = ClaudeMdLoader::new(Some(home.clone()));
        let files = loader.load(&sub);
        let contents: Vec<&str> = files.iter().map(|f| f.content.trim()).collect();
        assert_eq!(
            contents,
            vec!["USER LEVEL RULES", "PROJECT ROOT RULES", "PROJECT DOT RULES", "SUB DIR RULES"]
        );
        assert_eq!(files[0].scope, ClaudeMdScope::User);
        assert!(files[1..].iter().all(|f| f.scope == ClaudeMdScope::Project));

        let ctx = UserContext::load_with(&loader, &sub, "2026-12-21");
        let rendered = ctx.claude_md.as_deref().unwrap();
        assert!(ctx.has_claude_md());
        assert!(rendered.contains("Contents of"));
        assert!(rendered.contains("(user's private global instructions for all projects)"));
        assert!(rendered.contains("(project instructions, checked into the codebase)"));
        // Priority order: later (nearer) files come later in the rendered text.
        let user_pos = rendered.find("USER LEVEL RULES").unwrap();
        let root_pos = rendered.find("PROJECT ROOT RULES").unwrap();
        let sub_pos = rendered.find("SUB DIR RULES").unwrap();
        assert!(user_pos < root_pos && root_pos < sub_pos);
    }

    #[test]
    fn walk_stops_at_home_and_dedupes_home_dot_file() {
        let root = TempDir::new("home-stop");
        // home is an ancestor of cwd: project walk stops at home and does not double-load
        // ~/.0xsy/CLAUDE.md.
        write(&root.path().join(".0xsy/CLAUDE.md"), "HOME DOT FILE");
        write(&root.path().join("CLAUDE.md"), "HOME ROOT FILE");
        let cwd = root.path().join("work/app");
        std::fs::create_dir_all(&cwd).unwrap();

        let loader = ClaudeMdLoader::new(Some(root.path().to_path_buf()));
        let files = loader.load(&cwd);
        let contents: Vec<&str> = files.iter().map(|f| f.content.trim()).collect();
        assert_eq!(contents, vec!["HOME DOT FILE", "HOME ROOT FILE"]);
    }

    #[test]
    fn expands_includes_and_skips_code_fences_and_cycles() {
        let root = TempDir::new("includes");
        let home = root.path().join("home");
        let project = root.path().join("project");
        let extra_home = home.join(".0xsy").join("shared.md");

        write(&extra_home, "SHARED VIA HOME INCLUDE");
        write(&project.join("extra.md"), "EXTRA FILE BODY");
        write(&project.join("a.md"), "FILE A BODY\n@./b.md\nEND A");
        write(&project.join("b.md"), "FILE B BODY\n@./a.md\nEND B");
        write(
            &project.join("CLAUDE.md"),
            "TOP\n@./extra.md\n@~/.0xsy/shared.md\n```\n@./extra.md\n```\n@./a.md\n@./missing.md",
        );

        let loader = ClaudeMdLoader::new(Some(home.clone()));
        let files = loader.load(&project);
        let content = &files[0].content;

        // Normal include is expanded in place.
        assert!(content.contains("TOP\nEXTRA FILE BODY"), "{content}");
        assert!(content.contains("SHARED VIA HOME INCLUDE"), "{content}");
        // Code fence contents are untouched.
        assert!(content.contains("```\n@./extra.md\n```"), "{content}");
        // Nested include expanded, cycle back to a.md skipped.
        assert!(content.contains("FILE A BODY\nFILE B BODY"), "{content}");
        assert_eq!(content.matches("FILE A BODY").count(), 1, "{content}");
        assert_eq!(content.matches("FILE B BODY").count(), 1, "{content}");
        // Missing include is left as-is.
        assert!(content.contains("@./missing.md"));
        // Not expanded again inside the code fence.
        assert_eq!(content.matches("EXTRA FILE BODY").count(), 1, "{content}");
    }

    #[test]
    fn includes_reject_paths_outside_cwd_and_user_0xsy() {
        let root = TempDir::new("include-confine");
        let home = root.path().join("home");
        let project = root.path().join("work/project");
        let outside = root.path().join("outside.md");
        let ssh_key = home.join(".ssh/id_rsa");
        let allowed_user = home.join(".0xsy/allowed.md");
        let allowed_cwd = project.join("allowed.md");

        write(&outside, "OUTSIDE SECRET BODY");
        write(&ssh_key, "SSH PRIVATE KEY BODY");
        write(&allowed_user, "USER 0XSY INCLUDE BODY");
        write(&allowed_cwd, "CWD INCLUDE BODY");
        // `project/../../outside.md` resolves to `root/outside.md`, outside cwd.
        write(
            &project.join("CLAUDE.md"),
            "TOP\n@./allowed.md\n@~/.0xsy/allowed.md\n@/etc/passwd\n@~/.ssh/id_rsa\n@../../outside.md\nEND",
        );

        let loader = ClaudeMdLoader::new(Some(home.clone()));
        let files = loader.load(&project);
        let content = &files[0].content;

        assert!(content.contains("CWD INCLUDE BODY"), "cwd include allowed: {content}");
        assert!(content.contains("USER 0XSY INCLUDE BODY"), "~/.0xsy include allowed: {content}");

        // Absolute paths outside cwd/~/.0xsy, ~/ paths outside ~/.0xsy, and `..` escapes are rejected.
        assert!(!content.contains("OUTSIDE SECRET BODY"), ".. escape must be rejected: {content}");
        assert!(!content.contains("SSH PRIVATE KEY BODY"), "~/.ssh include must be rejected: {content}");
        assert!(!content.contains("root:x:0:0"), "/etc/passwd must be rejected: {content}");
        assert!(content.contains("@/etc/passwd"), "rejected token stays literal: {content}");
        assert!(content.contains("@~/.ssh/id_rsa"), "rejected token stays literal: {content}");
        assert!(content.contains("@../../outside.md"), "rejected token stays literal: {content}");

        // A symlink inside cwd that points outside is also rejected after canonicalization.
        #[cfg(unix)]
        {
            let link = project.join("escape-link.md");
            std::os::unix::fs::symlink(&outside, &link).unwrap();
            write(&project.join("CLAUDE.md"), "TOP\n@./escape-link.md\nEND");
            let files = loader.load(&project);
            assert!(!files[0].content.contains("OUTSIDE SECRET BODY"), "{}", files[0].content);
            assert!(files[0].content.contains("@./escape-link.md"));
        }
    }

    #[test]
    fn meta_message_matches_design_shape() {
        let ctx = UserContext { claude_md: Some("Contents of /p/CLAUDE.md (...):\n\nRULES".into()), current_date: "2026-12-21".into() };
        let msg = ctx.render_meta_message();
        assert!(msg.starts_with("<system-reminder>\n"));
        assert!(msg.ends_with("</system-reminder>"));
        assert!(msg.contains("As you answer the user's questions, you can use the following context:"));
        assert!(msg.contains("# claudeMd\n"));
        assert!(msg.contains("RULES"));
        assert!(msg.contains("# currentDate\nToday's date is 2026-12-21."));
        assert!(msg.contains("IMPORTANT: this context may or may not be relevant to your tasks."));

        // Without CLAUDE.md the date is still present and the claudeMd block is omitted.
        let date_only = UserContext::date_only("2026-12-21").render_meta_message();
        assert!(!date_only.contains("# claudeMd"));
        assert!(date_only.contains("# currentDate\nToday's date is 2026-12-21."));
    }

    #[test]
    fn no_claude_md_yields_none() {
        let root = TempDir::new("empty");
        let loader = ClaudeMdLoader::new(Some(root.path().join("nohome")));
        let ctx = UserContext::load_with(&loader, root.path(), "2026-12-21");
        assert!(ctx.claude_md.is_none());
        assert!(!ctx.has_claude_md());
    }
}
