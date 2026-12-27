//! Git worktree isolation for subagents (design doc §2.9, §8.4).
//!
//! When an `agent` call (or its definition) requests `isolation: worktree`, the child runs in
//! a fresh worktree of the parent's git repository:
//!
//! * the repository root is resolved with `git -C <cwd> rev-parse --show-toplevel` (a clear
//!   error is returned outside a git repository);
//! * the worktree lives at `<base>/<agentId>` (default base: `~/.0xsy/worktrees`, or a temp
//!   directory without a home directory) on a new branch `oxsy-wt/<first 8 chars of agentId>`
//!   created from `HEAD`;
//! * when the child finishes, [`finalize_worktree`] checks `git status --porcelain`: a dirty
//!   worktree is kept (path + branch are reported back in the tool result), a clean one is
//!   removed together with its branch.

use crate::config::oxsy_home_dir;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

/// Directory name under `~/.0xsy` holding subagent worktrees.
pub const WORKTREE_DIR_NAME: &str = "worktrees";
/// Prefix of the branch created for one isolated subagent.
pub const WORKTREE_BRANCH_PREFIX: &str = "oxsy-wt/";
/// Number of leading agent-id characters used in the branch name.
const BRANCH_ID_CHARS: usize = 8;
/// Maximum time any git command (status / worktree add / remove / rev-list) may run before
/// the process group is killed, so a wedged git process can never hang a subagent forever.
pub const GIT_COMMAND_TIMEOUT: Duration = Duration::from_secs(15);

/// A worktree created for one isolated subagent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorktreeIsolation {
    /// Root of the git repository that owns the worktree.
    pub repo_root: PathBuf,
    /// Filesystem path of the worktree (the child's working directory).
    pub path: PathBuf,
    /// Git branch checked out in the worktree (`oxsy-wt/<id8>`).
    pub branch: String,
}

impl WorktreeIsolation {
    /// Trailer appended to the agent tool result when the worktree was kept:
    /// `worktreePath: <path>\nworktreeBranch: <branch>`.
    pub fn result_trailer(&self) -> String {
        format!("worktreePath: {}\nworktreeBranch: {}", self.path.display(), self.branch)
    }
}

/// Outcome of [`finalize_worktree`] after the subagent finished.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorktreeFinalize {
    /// The worktree had uncommitted changes: it and its branch were kept.
    Kept,
    /// The worktree was clean: it and its branch were removed.
    Removed,
}

/// Base directory for worktrees: `~/.0xsy/worktrees` (via [`oxsy_home_dir`]), or a temp
/// directory when no home directory can be determined.
pub fn default_worktree_base_dir() -> PathBuf {
    match oxsy_home_dir() {
        Some(home) => home.join(WORKTREE_DIR_NAME),
        None => std::env::temp_dir().join("oxsy-worktrees"),
    }
}

/// Branch name for an agent id: `oxsy-wt/<first 8 characters of agentId>`.
pub fn worktree_branch_for(agent_id: &str) -> String {
    let short: String = agent_id.chars().take(BRANCH_ID_CHARS).collect();
    format!("{WORKTREE_BRANCH_PREFIX}{short}")
}

/// Kill the child's whole process group (Unix) or process tree (Windows child) on timeout.
#[cfg(unix)]
fn kill_child_process_tree(child: &mut std::process::Child) {
    let pid = child.id();
    if pid != 0 && pid <= i32::MAX as u32 {
        let pgid = nix::unistd::Pid::from_raw(pid as i32);
        let _ = nix::sys::signal::killpg(pgid, nix::sys::signal::Signal::SIGKILL);
    }
    let _ = child.kill();
    let _ = child.wait();
}

#[cfg(not(unix))]
fn kill_child_process_tree(child: &mut std::process::Child) {
    let _ = child.kill();
    let _ = child.wait();
}

/// Run a command with piped stdout/stderr, a hard timeout and process-group kill on timeout.
fn run_command_with_timeout(
    mut command: Command,
    display: &str,
    timeout: Duration,
) -> Result<(ExitStatus, Vec<u8>, Vec<u8>), String> {
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    let mut child = command
        .spawn()
        .map_err(|err| format!("failed to run {display}: {err}"))?;
    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();
    let stdout_reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(pipe) = stdout_pipe.as_mut() {
            let _ = pipe.read_to_end(&mut buf);
        }
        buf
    });
    let stderr_reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(pipe) = stderr_pipe.as_mut() {
            let _ = pipe.read_to_end(&mut buf);
        }
        buf
    });
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if Instant::now() >= deadline {
                    kill_child_process_tree(&mut child);
                    return Err(format!(
                        "{display} timed out after {}ms",
                        timeout.as_millis()
                    ));
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(err) => {
                kill_child_process_tree(&mut child);
                return Err(format!("failed to wait for {display}: {err}"));
            }
        }
    };
    let stdout = stdout_reader.join().unwrap_or_default();
    let stderr = stderr_reader.join().unwrap_or_default();
    Ok((status, stdout, stderr))
}

/// Run `git -C <cwd> <args>` and return trimmed stdout on success.
fn run_git(cwd: &Path, args: &[&str]) -> Result<String, String> {
    run_git_with_timeout(cwd, args, GIT_COMMAND_TIMEOUT)
}

fn run_git_with_timeout(cwd: &Path, args: &[&str], timeout: Duration) -> Result<String, String> {
    let mut command = Command::new("git");
    command.arg("-C").arg(cwd).args(args);
    let display = format!("git {}", args.join(" "));
    let (status, stdout, stderr) = run_command_with_timeout(command, &display, timeout)?;
    if status.success() {
        Ok(String::from_utf8_lossy(&stdout).into_owned())
    } else {
        let stderr = String::from_utf8_lossy(&stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&stdout).trim().to_string();
        let message = if !stderr.is_empty() {
            stderr
        } else if !stdout.is_empty() {
            stdout
        } else {
            format!("git {} failed with status {}", args.join(" "), status)
        };
        Err(message)
    }
}

/// Resolve the git repository root containing `cwd`.
///
/// Returns a clear error when `cwd` is not inside a git repository or `git` is unavailable.
pub fn git_toplevel(cwd: &Path) -> Result<PathBuf, String> {
    let out = run_git(cwd, &["rev-parse", "--show-toplevel"]).map_err(|err| {
        if err.to_ascii_lowercase().contains("not a git repository") {
            // Lead with the clear reason so tool-result truncation never hides it.
            format!("not a git repository: `{}` ({err})", cwd.display())
        } else {
            format!("cannot resolve git repository root for `{}`: {err}", cwd.display())
        }
    })?;
    let root = out.trim();
    if root.is_empty() {
        return Err(format!("not a git repository: `{}`", cwd.display()));
    }
    Ok(PathBuf::from(root))
}

/// Create a worktree for `agent_id` in the repository containing `cwd`.
///
/// Runs `git -C <repo_root> worktree add -b oxsy-wt/<agentId前8位> <worktree_path> HEAD`
/// (creating parent directories of `worktree_path` first). Returns a clear error outside a
/// git repository or when git refuses to create the worktree.
pub fn create_worktree(
    cwd: &Path,
    agent_id: &str,
    worktree_path: &Path,
) -> Result<WorktreeIsolation, String> {
    let repo_root = git_toplevel(cwd)?;
    if let Some(parent) = worktree_path.parent() {
        std::fs::create_dir_all(parent).map_err(|err| {
            format!("cannot create worktree directory `{}`: {err}", parent.display())
        })?;
    }
    let branch = worktree_branch_for(agent_id);
    let path_arg = worktree_path.to_string_lossy().into_owned();
    run_git(&repo_root, &["worktree", "add", "-b", &branch, &path_arg, "HEAD"]).map_err(|err| {
        format!(
            "git worktree add failed for branch `{branch}` at `{}`: {err}",
            worktree_path.display()
        )
    })?;
    Ok(WorktreeIsolation { repo_root, path: worktree_path.to_path_buf(), branch })
}

/// Whether the worktree has uncommitted changes (including untracked files), determined with
/// `git -C <worktree> status --porcelain`. A failing `git status` (lock, corrupt repo, timeout)
/// conservatively counts as "has changes" so the worktree is never force-deleted.
pub fn worktree_has_changes(worktree_path: &Path) -> bool {
    match run_git(worktree_path, &["status", "--porcelain"]) {
        Ok(out) => !out.trim().is_empty(),
        Err(err) => {
            tracing::warn!(
                worktree = %worktree_path.display(),
                %err,
                "git status failed for worktree; keeping it conservatively"
            );
            true
        }
    }
}

/// Whether the worktree branch contains commits not reachable from the repository's current
/// `HEAD` (i.e. work the subagent committed that has not been merged). Errors are treated
/// conservatively as "has unmerged commits" so nothing is force-deleted.
pub fn worktree_has_unmerged_commits(info: &WorktreeIsolation) -> bool {
    let range = format!("HEAD..{}", info.branch);
    match run_git(&info.repo_root, &["rev-list", "--count", &range]) {
        Ok(out) => out.trim().parse::<u64>().map(|count| count > 0).unwrap_or(true),
        Err(err) => {
            tracing::warn!(
                branch = %info.branch,
                %err,
                "cannot check worktree branch for unmerged commits; keeping it conservatively"
            );
            true
        }
    }
}

/// Remove the worktree and delete its branch (best effort; failures are ignored).
pub fn remove_worktree(info: &WorktreeIsolation) {
    let path_arg = info.path.to_string_lossy().into_owned();
    let _ = run_git(&info.repo_root, &["worktree", "remove", "--force", &path_arg]);
    let _ = run_git(&info.repo_root, &["branch", "-D", &info.branch]);
    // Drop stale admin entries if removal failed part-way.
    let _ = run_git(&info.repo_root, &["worktree", "prune"]);
}

/// Finalize a worktree after the subagent finished (success, failure or cancellation):
/// keep the worktree and its branch when the worktree is dirty (or `git status` fails) or the
/// branch has commits not merged into the repository HEAD; only a clean worktree without
/// unmerged commits is removed together with its branch.
pub fn finalize_worktree(info: &WorktreeIsolation) -> WorktreeFinalize {
    if worktree_has_changes(&info.path) || worktree_has_unmerged_commits(info) {
        return WorktreeFinalize::Kept;
    }
    remove_worktree(info);
    WorktreeFinalize::Removed
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agents::testing::TempDir;
    use crate::context::system_context::init_test_repo;

    fn branch_exists(repo: &Path, branch: &str) -> bool {
        Command::new("git")
            .arg("-C")
            .arg(repo)
            .args(["rev-parse", "--verify", "--quiet", branch])
            .stdin(Stdio::null())
            .output()
            .map(|output| output.status.success())
            .unwrap_or(false)
    }

    #[test]
    fn worktree_branch_uses_first_eight_agent_id_chars() {
        assert_eq!(worktree_branch_for("a1234567890abcdef"), "oxsy-wt/a1234567");
        assert_eq!(worktree_branch_for("short"), "oxsy-wt/short");
    }

    #[test]
    fn creates_worktree_and_cleans_up_when_clean() {
        let repo = TempDir::new("wt-clean-repo");
        if init_test_repo(repo.path()).is_none() {
            eprintln!("skipping worktree test: git is not available");
            return;
        }
        let base = TempDir::new("wt-clean-base");
        let agent_id = "a1234567890abcdef";
        let path = base.path().join(agent_id);

        let info = create_worktree(repo.path(), agent_id, &path).unwrap();
        assert_eq!(info.branch, "oxsy-wt/a1234567");
        assert_eq!(info.path, path);
        assert!(info.path.is_dir(), "worktree directory created");
        assert!(info.path.join("hello.txt").is_file(), "worktree has the repo HEAD contents");
        assert!(branch_exists(repo.path(), &info.branch), "branch created");
        assert!(!worktree_has_changes(&info.path), "fresh worktree is clean");

        // No changes -> finalize removes both the worktree directory and the branch.
        assert_eq!(finalize_worktree(&info), WorktreeFinalize::Removed);
        assert!(!info.path.exists(), "clean worktree directory removed");
        assert!(!branch_exists(repo.path(), &info.branch), "clean worktree branch deleted");

        // The main repository still has its branch and file.
        assert!(repo.path().join("hello.txt").is_file());
    }

    #[test]
    fn keeps_dirty_worktree_and_its_branch() {
        let repo = TempDir::new("wt-dirty-repo");
        if init_test_repo(repo.path()).is_none() {
            eprintln!("skipping worktree test: git is not available");
            return;
        }
        let base = TempDir::new("wt-dirty-base");
        let agent_id = "b1234567890abcdef";
        let path = base.path().join(agent_id);

        let info = create_worktree(repo.path(), agent_id, &path).unwrap();
        std::fs::write(info.path.join("wt-test.txt"), "from-worktree").unwrap();
        assert!(worktree_has_changes(&info.path), "untracked file counts as a change");

        assert_eq!(finalize_worktree(&info), WorktreeFinalize::Kept);
        assert!(info.path.is_dir(), "dirty worktree kept");
        assert!(info.path.join("wt-test.txt").is_file());
        assert!(branch_exists(repo.path(), &info.branch), "branch kept");
        assert!(
            info.result_trailer().contains(&format!("worktreePath: {}", info.path.display())),
            "{}",
            info.result_trailer()
        );
        assert!(info.result_trailer().contains("worktreeBranch: oxsy-wt/b1234567"));

        // Cleanup for the test run (remove_worktree is best effort).
        remove_worktree(&info);
        assert!(!info.path.exists(), "manual cleanup removes the worktree");
        assert!(!branch_exists(repo.path(), &info.branch), "manual cleanup deletes the branch");
    }

    #[test]
    fn non_git_directory_returns_a_clear_error() {
        let plain = TempDir::new("wt-nogit");
        let err = create_worktree(plain.path(), "c1234567890", &plain.path().join("wt")).unwrap_err();
        assert!(err.starts_with("not a git repository"), "{err}");
        assert!(!plain.path().join("wt").exists(), "failed creation leaves no worktree");
    }

    #[test]
    fn committed_clean_worktree_with_unmerged_commits_is_kept() {
        let repo = TempDir::new("wt-commit-repo");
        if init_test_repo(repo.path()).is_none() {
            eprintln!("skipping worktree test: git is not available");
            return;
        }
        let base = TempDir::new("wt-commit-base");
        let agent_id = "d1234567890abcdef";
        let path = base.path().join(agent_id);
        let info = create_worktree(repo.path(), agent_id, &path).unwrap();
        std::fs::write(info.path.join("committed.txt"), "work done").unwrap();
        run_git(&info.path, &["add", "committed.txt"]).unwrap();
        run_git(
            &info.path,
            &[
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.com",
                "commit",
                "-m",
                "subagent work",
            ],
        )
        .unwrap();
        assert!(!worktree_has_changes(&info.path), "committed worktree is clean");
        assert!(worktree_has_unmerged_commits(&info), "branch has an unmerged commit");

        assert_eq!(
            finalize_worktree(&info),
            WorktreeFinalize::Kept,
            "committed work must not be force-deleted as a clean worktree"
        );
        assert!(info.path.is_dir());
        assert!(branch_exists(repo.path(), &info.branch), "branch with commits kept");
        assert!(info.result_trailer().contains(&info.branch));

        remove_worktree(&info);
    }

    #[test]
    fn failing_git_status_is_treated_conservatively_as_dirty() {
        let missing = TempDir::new("wt-status-fail-base").path().join("does-not-exist");
        assert!(
            worktree_has_changes(&missing),
            "git status error (missing worktree) must conservatively count as changes"
        );
        let info = WorktreeIsolation {
            repo_root: TempDir::new("wt-status-fail-repo").path().to_path_buf(),
            path: missing,
            branch: "oxsy-wt/missing".into(),
        };
        assert_eq!(finalize_worktree(&info), WorktreeFinalize::Kept);
    }

    #[cfg(unix)]
    #[test]
    fn run_command_with_timeout_kills_the_process_group() {
        let mut command = Command::new("sh");
        command.args(["-c", "sleep 30"]);
        let started = Instant::now();
        let err = run_command_with_timeout(command, "test-sleep", Duration::from_millis(150))
            .expect_err("sleeping command must time out");
        assert!(err.contains("timed out"), "{err}");
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "timeout must kill the process group promptly (took {:?})",
            started.elapsed()
        );
    }
}
