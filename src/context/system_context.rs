//! L2 system context: a snapshot of git state at session start (design doc §3.3).
//!
//! Collected once in `AgentContext::from_config` and appended to the system prompt as the
//! `gitStatus` dynamic section. Outside a git repository — or when `git` is missing or any
//! command fails — collection silently yields `None`; it never blocks or errors a session.
//!
//! Commands are run with `git --no-optional-locks` so reading status does not take the
//! index lock and disturb a concurrent git command.

use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Maximum number of characters of `git status --short` output kept in the snapshot.
pub const MAX_GIT_STATUS_CHARS: usize = 2000;
/// Number of recent commits included in the snapshot.
pub const RECENT_COMMIT_COUNT: usize = 5;
/// Upper bound for each git command spawned by system-context collection. A command that
/// does not finish in time is killed and skipped so a stuck git process (lock contention,
/// slow hook, huge repo) can never block context building indefinitely.
pub const GIT_COMMAND_TIMEOUT: Duration = Duration::from_secs(5);

/// Result of system-context collection for one working directory.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SystemContext {
    /// Whether `cwd` is inside a git work tree.
    pub is_git_repo: bool,
    /// Rendered git status snapshot (`None` outside a git repository).
    pub git_status: Option<String>,
}

/// Collect the git snapshot for `cwd`. Never fails: non-git directories yield the default
/// empty context.
pub fn collect_system_context(cwd: &Path) -> SystemContext {
    if !is_git_repo(cwd) {
        return SystemContext::default();
    }

    let branch = run_git(cwd, &["branch", "--show-current"]).unwrap_or_default();
    let status = run_git(cwd, &["--no-optional-locks", "status", "--short"]).unwrap_or_default();
    let recent_commits = run_git(
        cwd,
        &["--no-optional-locks", "log", "--oneline", "-n", &RECENT_COMMIT_COUNT.to_string()],
    )
    .unwrap_or_default();

    SystemContext {
        is_git_repo: true,
        git_status: Some(format_git_status(&branch, &status, &recent_commits)),
    }
}

/// Whether `cwd` is inside a git work tree. `false` when git is unavailable.
pub fn is_git_repo(cwd: &Path) -> bool {
    run_git(cwd, &["rev-parse", "--is-inside-work-tree"]).is_some_and(|out| out.trim() == "true")
}

/// Format the snapshot text (without the `# gitStatus` heading, which the prompt adds).
pub fn format_git_status(branch: &str, status: &str, recent_commits: &str) -> String {
    let (status_text, truncated) = truncate_status(status);

    let branch_text = match branch.trim() {
        "" => "(detached or unknown)",
        b => b,
    };
    let status_body = if status_text.trim().is_empty() { "(clean)" } else { status_text.trim_end() };
    let commits_text = match recent_commits.trim() {
        "" => "(no commits yet)",
        c => c,
    };

    let mut out = String::new();
    out.push_str(
        "This is the git status at the start of the conversation. Note that this status is a snapshot in time, and will not update during the conversation.\n",
    );
    out.push_str(&format!("Current branch: {branch_text}\n"));
    out.push_str(&format!("Status:\n{status_body}"));
    if truncated {
        out.push_str(&format!(
            "\n... (truncated because it exceeds {MAX_GIT_STATUS_CHARS} characters. If you need more information, run \"git status\" using the bash tool)"
        ));
    }
    out.push('\n');
    out.push_str(&format!("Recent commits:\n{commits_text}"));
    out
}

/// Truncate `status` to [`MAX_GIT_STATUS_CHARS`] characters (char-boundary safe).
fn truncate_status(status: &str) -> (String, bool) {
    let trimmed = status.trim_end();
    if trimmed.chars().count() <= MAX_GIT_STATUS_CHARS {
        (trimmed.to_string(), false)
    } else {
        let kept: String = trimmed.chars().take(MAX_GIT_STATUS_CHARS).collect();
        (kept, true)
    }
}

/// Run one git command in `cwd`, returning its stdout with trailing whitespace removed on
/// success. Leading whitespace is preserved: `git status --short` encodes the worktree /
/// index state in its first two columns (` M file` vs `M  file`).
fn run_git(cwd: &Path, args: &[&str]) -> Option<String> {
    let mut command = Command::new("git");
    command
        .arg("-C")
        .arg(cwd)
        .args(args)
        .env("GIT_PAGER", "cat")
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NO_WINDOW);
    }
    let output = run_command_with_timeout(command, GIT_COMMAND_TIMEOUT)?;
    Some(output.trim_end().to_string())
}

/// Run `command` capturing stdout with a hard wall-clock timeout. On timeout the child is
/// killed and `None` is returned. Stdout is drained on a helper thread so a chatty child
/// (`git status` in a huge repo) cannot block on a full pipe while we poll for exit.
fn run_command_with_timeout(mut command: Command, timeout: Duration) -> Option<String> {
    let mut child = command.spawn().ok()?;
    let stdout = child.stdout.take();
    let (stdout_tx, stdout_rx) = std::sync::mpsc::channel::<Vec<u8>>();
    std::thread::spawn(move || {
        let mut bytes = Vec::new();
        if let Some(mut pipe) = stdout {
            let _ = pipe.read_to_end(&mut bytes);
        }
        let _ = stdout_tx.send(bytes);
    });
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    };
    if !status.success() {
        return None;
    }
    // Bound the post-exit drain too: a stray descendant holding the stdout pipe must not
    // block context building after the git process itself exited.
    let stdout = stdout_rx.recv_timeout(Duration::from_secs(1)).ok()?;
    Some(String::from_utf8_lossy(&stdout).into_owned())
}

/// Helper for tests: make `dir` a fresh git repository with one commit.
/// Returns `None` when `git` is not available in this environment.
#[cfg(test)]
pub(crate) fn init_test_repo(dir: &Path) -> Option<std::path::PathBuf> {
    let git = |args: &[&str]| -> bool {
        Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    };
    // Skip the test when git is missing.
    Command::new("git").arg("--version").output().ok()?;

    if !git(&["init", "-q"]) {
        return None;
    }
    std::fs::write(dir.join("hello.txt"), "hello\n").ok()?;
    if !git(&["add", "hello.txt"]) {
        return None;
    }
    if !git(&[
        "-c",
        "user.name=0xSY Test",
        "-c",
        "user.email=test@example.invalid",
        "commit",
        "-q",
        "-m",
        "initial commit",
    ]) {
        return None;
    }
    Some(dir.to_path_buf())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("oxsy-git-{label}-{}", uuid::Uuid::new_v4()));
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

    #[test]
    fn non_git_directory_is_skipped_silently() {
        let dir = TempDir::new("plain");
        let ctx = collect_system_context(dir.path());
        // /tmp is not a git repo (unless the environment is unusual, in which case only the
        // git-repo flag could be true; the status text is never an error).
        assert!(!ctx.is_git_repo);
        assert!(ctx.git_status.is_none());
    }

    #[test]
    fn format_git_status_handles_clean_and_truncated_output() {
        let clean = format_git_status("main\n", "", "abc1234 initial commit");
        assert!(clean.contains("Current branch: main"));
        assert!(clean.contains("Status:\n(clean)"));
        assert!(clean.contains("Recent commits:\nabc1234 initial commit"));
        assert!(!clean.contains("truncated"));

        let long_status: String = (0..300).map(|i| format!(" M file_{i:04}.rs\n")).collect();
        let truncated = format_git_status("", &long_status, "");
        assert!(truncated.contains("(detached or unknown)"));
        assert!(truncated.contains("(no commits yet)"));
        assert!(truncated.contains("truncated because it exceeds 2000 characters"));
        // 2000 status chars + the rest of the snapshot stay far below the untruncated size.
        assert!(truncated.len() < long_status.len() + 600);
    }

    #[test]
    fn collects_branch_status_and_log_from_a_real_repo() {
        let dir = TempDir::new("repo");
        if init_test_repo(dir.path()).is_none() {
            eprintln!("skipping git repository test: git is not available");
            return;
        }

        std::fs::write(dir.path().join("hello.txt"), "changed\n").unwrap();
        let ctx = collect_system_context(dir.path());
        assert!(ctx.is_git_repo);
        let status = ctx.git_status.expect("git status snapshot");
        assert!(status.contains("This is the git status at the start of the conversation."));
        assert!(status.contains("Current branch: "), "{status}");
        assert!(status.contains(" M hello.txt"), "{status}");
        assert!(status.contains("Recent commits:\n"), "{status}");
        assert!(status.contains("initial commit"), "{status}");
    }

    #[test]
    fn nested_directory_inside_repo_is_detected() {
        let dir = TempDir::new("repo-nested");
        if init_test_repo(dir.path()).is_none() {
            eprintln!("skipping git repository test: git is not available");
            return;
        }
        let nested = dir.path().join("a/b");
        std::fs::create_dir_all(&nested).unwrap();
        assert!(is_git_repo(&nested));
        let ctx = collect_system_context(&nested);
        assert!(ctx.is_git_repo);
        assert!(ctx.git_status.unwrap().contains("initial commit"));
    }

    #[cfg(unix)]
    #[test]
    fn command_timeout_kills_slow_command_and_captures_fast_output() {
        let mut slow = Command::new("sh");
        slow.arg("-c").arg("sleep 10").stdout(Stdio::piped()).stderr(Stdio::null());
        let started = Instant::now();
        let out = run_command_with_timeout(slow, Duration::from_millis(120));
        assert!(out.is_none(), "timed-out command must be skipped");
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "timeout should kill promptly, took {:?}",
            started.elapsed()
        );

        let mut fast = Command::new("sh");
        fast.arg("-c").arg("printf 'hello\\n'").stdout(Stdio::piped()).stderr(Stdio::null());
        let out = run_command_with_timeout(fast, Duration::from_secs(2));
        assert_eq!(out.as_deref(), Some("hello\n"));

        let mut failing = Command::new("sh");
        failing.arg("-c").arg("printf 'partial'; exit 3").stdout(Stdio::piped()).stderr(Stdio::null());
        assert!(run_command_with_timeout(failing, Duration::from_secs(2)).is_none());
    }
}
