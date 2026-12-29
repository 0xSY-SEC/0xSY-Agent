//! Tool hooks: user-configured shell commands run around tool execution (design doc §5.3).
//!
//! Settings (`settings.json`):
//!
//! ```json
//! {
//!   "hooks": {
//!     "PreToolUse":  [{"matcher": "bash", "command": "..."}],
//!     "PostToolUse": [{"matcher": "*",    "command": "..."}],
//!     "PostToolUseFailure": [{"matcher": "", "command": "..."}]
//!   }
//! }
//! ```
//!
//! `matcher` is a tool name, `*` or empty for all tools; simple globs (e.g. `mcp__*`) work.
//!
//! Each matching hook runs as `bash -lc <command>` (Unix) or `cmd /C <command>` (Windows) in
//! the tool's working directory with the hook payload as JSON on stdin:
//! `{"hook_event_name":"PreToolUse","tool_name":"bash","tool_input":{...},"cwd":"..."}`
//! (`PostToolUse` adds `tool_response`; `PostToolUseFailure` adds `error`). The child inherits
//! the environment minus sensitive variables (names containing `KEY`, `SECRET` or `TOKEN`,
//! reusing [`crate::tools::bash::is_sensitive_env_var`]).
//!
//! Semantics (Claude Code compatible):
//! - exit 0: the hook passed; non-empty stdout becomes `additional_context`;
//! - exit 2: **blocking**; stderr (or stdout when stderr is empty) is the reason;
//! - any other non-zero exit, spawn failure or timeout (30s default, or the hook's own
//!   `timeout_s` clamped to 1..=3600, process group killed): non-blocking error — logged as
//!   a warning, never crashes the agent loop.
//!
//! Each hook entry may set `timeout_s` (seconds, clamped to 1..=3600):
//! `{"matcher": "bash", "command": "...", "timeout_s": 5}`.

use crate::tools::bash::{is_sensitive_env_var, kill_process_tree};
use globset::{GlobBuilder, GlobMatcher};
use serde_json::{Map, Value};
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;
use tokio::task::JoinHandle;

/// Default timeout for one hook command (seconds).
pub const DEFAULT_HOOK_TIMEOUT_SECS: u64 = 30;
/// Lower bound for a per-hook `timeout_s`.
pub const MIN_HOOK_TIMEOUT_SECS: u64 = 1;
/// Upper bound for a per-hook `timeout_s` (1 hour).
pub const MAX_HOOK_TIMEOUT_SECS: u64 = 3_600;
/// Upper bound on how long we wait for hook output pipes after the process exited.
const PIPE_DRAIN_TIMEOUT: Duration = Duration::from_secs(2);
/// Maximum bytes captured from each hook output pipe (stdout/stderr). Excess output is
/// drained and discarded so a runaway hook cannot block on a full pipe or exhaust memory.
/// 512 KiB leaves room for a hook that echoes a maximum-size stdin payload unchanged.
pub const MAX_HOOK_OUTPUT_BYTES: usize = 512 * 1024;
/// Maximum serialized bytes of `tool_input` embedded in the hook stdin payload. Larger inputs
/// are replaced by a small object marked `"truncated": true` with a bounded preview.
pub const MAX_HOOK_TOOL_INPUT_BYTES: usize = 256 * 1024;

/// `hooks` section of `settings.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(default)]
pub struct HookSettings {
    #[serde(rename = "PreToolUse", alias = "preToolUse", alias = "pre_tool_use")]
    pub pre_tool_use: Vec<HookMatcherConfig>,
    #[serde(rename = "PostToolUse", alias = "postToolUse", alias = "post_tool_use")]
    pub post_tool_use: Vec<HookMatcherConfig>,
    #[serde(rename = "PostToolUseFailure", alias = "postToolUseFailure", alias = "post_tool_use_failure")]
    pub post_tool_use_failure: Vec<HookMatcherConfig>,
}

impl HookSettings {
    pub fn is_empty(&self) -> bool {
        self.pre_tool_use.is_empty() && self.post_tool_use.is_empty() && self.post_tool_use_failure.is_empty()
    }
}

/// One hook entry: which tools it matches and the shell command to run.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(default)]
pub struct HookMatcherConfig {
    /// Tool-name matcher: a tool name, `*` or empty for all tools; simple globs are allowed.
    pub matcher: String,
    /// Shell command run as `bash -lc <command>` (Unix) or `cmd /C <command>` (Windows).
    pub command: String,
    /// Optional timeout in seconds for this hook, clamped to 1..=3600. `None` uses the
    /// runner's default timeout (30s).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_s: Option<u64>,
}

/// The hook events supported by the runner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookEvent {
    PreToolUse,
    PostToolUse,
    PostToolUseFailure,
}

impl HookEvent {
    /// Event name as sent in the stdin payload and shown in messages.
    pub fn name(self) -> &'static str {
        match self {
            Self::PreToolUse => "PreToolUse",
            Self::PostToolUse => "PostToolUse",
            Self::PostToolUseFailure => "PostToolUseFailure",
        }
    }
}

/// Aggregated result of all hooks matching one event.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HookOutcome {
    /// Set when a hook exited with status 2: execution must be blocked; the string is the reason.
    pub blocking: Option<String>,
    /// Extra context collected from hooks (exit 0 stdout, non-blocking error details).
    pub additional_context: Vec<String>,
}

/// Tool-name matcher for a hook entry.
#[derive(Debug, Clone)]
enum Matcher {
    All,
    Exact(String),
    Glob(GlobMatcher),
}

impl Matcher {
    fn compile(text: &str) -> Self {
        let text = text.trim();
        if text.is_empty() || text == "*" {
            return Self::All;
        }
        let wildcards = ['*', '?', '[', '{'];
        if !text.contains(wildcards) {
            return Self::Exact(text.to_string());
        }
        match GlobBuilder::new(text).literal_separator(false).build() {
            Ok(glob) => Self::Glob(glob.compile_matcher()),
            Err(err) => {
                tracing::warn!(matcher = %text, %err, "invalid hook matcher; falling back to exact tool-name match");
                Self::Exact(text.to_string())
            }
        }
    }

    fn matches(&self, tool_name: &str) -> bool {
        match self {
            Self::All => true,
            Self::Exact(name) => name == tool_name,
            Self::Glob(glob) => glob.is_match(tool_name),
        }
    }
}

#[derive(Debug, Clone)]
struct HookCommand {
    matcher: Matcher,
    command: String,
    timeout: Duration,
}

/// Runs PreToolUse / PostToolUse / PostToolUseFailure hooks for tool calls.
#[derive(Debug, Clone)]
pub struct HookRunner {
    pre_tool_use: Vec<HookCommand>,
    post_tool_use: Vec<HookCommand>,
    post_tool_use_failure: Vec<HookCommand>,
}

impl HookRunner {
    /// Build a runner from settings with the default 30s timeout per hook.
    pub fn new(settings: &HookSettings) -> Self {
        Self::with_timeout(settings, Duration::from_secs(DEFAULT_HOOK_TIMEOUT_SECS))
    }

    /// Build a runner with a custom default per-hook timeout (used by tests). Hooks that
    /// set their own `timeout_s` keep it (clamped to 1..=3600s).
    pub fn with_timeout(settings: &HookSettings, timeout: Duration) -> Self {
        let compile = |entries: &[HookMatcherConfig]| -> Vec<HookCommand> {
            entries
                .iter()
                .filter(|entry| !entry.command.trim().is_empty())
                .map(|entry| HookCommand {
                    matcher: Matcher::compile(&entry.matcher),
                    command: entry.command.clone(),
                    timeout: match entry.timeout_s {
                        Some(secs) => Duration::from_secs(
                            secs.clamp(MIN_HOOK_TIMEOUT_SECS, MAX_HOOK_TIMEOUT_SECS),
                        ),
                        None => timeout,
                    },
                })
                .collect()
        };
        Self {
            pre_tool_use: compile(&settings.pre_tool_use),
            post_tool_use: compile(&settings.post_tool_use),
            post_tool_use_failure: compile(&settings.post_tool_use_failure),
        }
    }

    /// A runner with no hooks at all (`OXSY_HOOKS=0`).
    pub fn disabled() -> Self {
        Self { pre_tool_use: Vec::new(), post_tool_use: Vec::new(), post_tool_use_failure: Vec::new() }
    }

    /// Whether no hook is configured for any event.
    pub fn is_empty(&self) -> bool {
        self.pre_tool_use.is_empty()
            && self.post_tool_use.is_empty()
            && self.post_tool_use_failure.is_empty()
    }

    fn commands(&self, event: HookEvent) -> &[HookCommand] {
        match event {
            HookEvent::PreToolUse => &self.pre_tool_use,
            HookEvent::PostToolUse => &self.post_tool_use,
            HookEvent::PostToolUseFailure => &self.post_tool_use_failure,
        }
    }

    /// Run the `PreToolUse` hooks matching `tool_name`.
    pub async fn run_pre_tool_use(&self, tool_name: &str, input: &Value, cwd: &Path) -> HookOutcome {
        self.run_event(HookEvent::PreToolUse, tool_name, input, cwd, None).await
    }

    /// Run the `PostToolUse` hooks matching `tool_name` (the tool returned a non-error result).
    pub async fn run_post_tool_use(
        &self,
        tool_name: &str,
        input: &Value,
        cwd: &Path,
        content: &str,
        is_error: bool,
    ) -> HookOutcome {
        let extra = serde_json::json!({
            "tool_response": {"content": content, "is_error": is_error}
        });
        self.run_event(HookEvent::PostToolUse, tool_name, input, cwd, Some(extra)).await
    }

    /// Run the `PostToolUseFailure` hooks matching `tool_name` (the tool call failed).
    pub async fn run_post_tool_use_failure(
        &self,
        tool_name: &str,
        input: &Value,
        cwd: &Path,
        error: &str,
    ) -> HookOutcome {
        let extra = serde_json::json!({ "error": error });
        self.run_event(HookEvent::PostToolUseFailure, tool_name, input, cwd, Some(extra)).await
    }

    async fn run_event(
        &self,
        event: HookEvent,
        tool_name: &str,
        input: &Value,
        cwd: &Path,
        extra: Option<Value>,
    ) -> HookOutcome {
        let matching: Vec<&HookCommand> = self
            .commands(event)
            .iter()
            .filter(|hook| hook.matcher.matches(tool_name))
            .collect();
        let mut outcome = HookOutcome::default();
        if matching.is_empty() {
            return outcome;
        }

        let mut payload = Map::new();
        payload.insert("hook_event_name".into(), Value::String(event.name().to_string()));
        payload.insert("tool_name".into(), Value::String(tool_name.to_string()));
        payload.insert("tool_input".into(), limit_hook_tool_input(input));
        payload.insert("cwd".into(), Value::String(cwd.display().to_string()));
        if let Some(Value::Object(extra)) = extra {
            for (key, value) in extra {
                payload.insert(key, value);
            }
        }
        let payload = Value::Object(payload);

        for hook in matching {
            let hook_outcome = run_hook_command(hook, &payload, cwd).await;
            outcome.additional_context.extend(hook_outcome.additional_context);
            if hook_outcome.blocking.is_some() {
                outcome.blocking = hook_outcome.blocking;
                break;
            }
        }
        outcome
    }
}

/// Build the platform shell command for a hook.
fn shell_command(command: &str) -> Command {
    #[cfg(unix)]
    {
        let mut cmd = Command::new("bash");
        cmd.arg("-lc").arg(command);
        cmd
    }
    #[cfg(windows)]
    {
        let mut cmd = Command::new("cmd");
        cmd.arg("/C").arg(command);
        cmd
    }
}

/// Strip sensitive environment variables from the hook child process (same policy as bash).
fn apply_env_filter(cmd: &mut Command) {
    cmd.env_clear();
    for (name, value) in std::env::vars_os() {
        if name.to_str().is_some_and(is_sensitive_env_var) {
            continue;
        }
        cmd.env(name, value);
    }
}

fn truncate_utf8_prefix(text: &str, max_bytes: usize) -> &str {
    if text.len() <= max_bytes {
        return text;
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// Bound the `tool_input` value sent to hooks. Normal-sized inputs pass through unchanged;
/// oversized inputs become `{"truncated": true, "original_bytes": N, "preview": "..."}` whose
/// serialized size stays close to [`MAX_HOOK_TOOL_INPUT_BYTES`].
fn limit_hook_tool_input(input: &Value) -> Value {
    let Ok(raw) = serde_json::to_vec(input) else {
        return input.clone();
    };
    if raw.len() <= MAX_HOOK_TOOL_INPUT_BYTES {
        return input.clone();
    }
    let text = String::from_utf8_lossy(&raw);
    let mut preview_bytes = MAX_HOOK_TOOL_INPUT_BYTES;
    loop {
        let preview = truncate_utf8_prefix(&text, preview_bytes).to_string();
        let limited = serde_json::json!({
            "truncated": true,
            "original_bytes": raw.len(),
            "limit_bytes": MAX_HOOK_TOOL_INPUT_BYTES,
            "preview": preview,
        });
        let size = serde_json::to_vec(&limited).map(|bytes| bytes.len()).unwrap_or(usize::MAX);
        if size <= MAX_HOOK_TOOL_INPUT_BYTES.saturating_add(1024) || preview_bytes <= 1024 {
            return limited;
        }
        preview_bytes /= 2;
    }
}

/// Read at most [`MAX_HOOK_OUTPUT_BYTES`] from `pipe`, continuing to drain (and discard) any
/// excess so the child never blocks writing to a full pipe and memory stays bounded.
async fn read_bounded_output<R: AsyncRead + Unpin>(pipe: Option<R>) -> Vec<u8> {
    let mut out = Vec::new();
    let Some(mut pipe) = pipe else {
        return out;
    };
    let mut chunk = [0u8; 8192];
    loop {
        match pipe.read(&mut chunk).await {
            Ok(0) => break,
            Ok(n) => {
                let remaining = MAX_HOOK_OUTPUT_BYTES.saturating_sub(out.len());
                if remaining > 0 {
                    let keep = remaining.min(n);
                    out.extend_from_slice(&chunk[..keep]);
                }
            }
            Err(_) => break,
        }
    }
    out
}

/// Wait for a pipe reader after the child exited; if it is still running (for example a
/// detached grandchild holds the pipe open), abort and reap it instead of leaking the task.
async fn collect_bounded_output(mut task: JoinHandle<Vec<u8>>) -> Vec<u8> {
    match tokio::time::timeout(PIPE_DRAIN_TIMEOUT, &mut task).await {
        Ok(Ok(bytes)) => bytes,
        _ => {
            task.abort();
            let _ = tokio::time::timeout(Duration::from_millis(200), task).await;
            Vec::new()
        }
    }
}

/// Run one hook command with the JSON payload on stdin and a hard timeout.
async fn run_hook_command(hook: &HookCommand, payload: &Value, cwd: &Path) -> HookOutcome {
    let mut outcome = HookOutcome::default();
    let stdin_bytes = serde_json::to_vec(payload).unwrap_or_else(|_| b"{}".to_vec());

    let mut cmd = shell_command(&hook.command);
    #[cfg(unix)]
    cmd.process_group(0);
    cmd.current_dir(cwd)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    apply_env_filter(&mut cmd);

    let mut child = match cmd.spawn() {
        Ok(child) => child,
        Err(err) => {
            tracing::warn!(command = %hook.command, %err, "failed to spawn hook command; ignoring");
            return outcome;
        }
    };

    // Write stdin concurrently with the child wait/timeout: a hook that never reads stdin
    // (or exits early) must not block the hook forever on a full pipe.
    let stdin_task = child.stdin.take().map(|mut stdin| {
        tokio::spawn(async move {
            let _ = stdin.write_all(&stdin_bytes).await;
            let _ = stdin.shutdown().await;
        })
    });

    let stdout_task = tokio::spawn(read_bounded_output(child.stdout.take()));
    let stderr_task = tokio::spawn(read_bounded_output(child.stderr.take()));

    let wait_result = tokio::time::timeout(hook.timeout, child.wait()).await;
    // The child exited (or timed out): stop any pending stdin write and close the pipe.
    if let Some(task) = stdin_task {
        task.abort();
    }
    let status = match wait_result {
        Ok(Ok(status)) => status,
        Ok(Err(err)) => {
            tracing::warn!(command = %hook.command, %err, "failed to wait for hook command; ignoring");
            stdout_task.abort();
            stderr_task.abort();
            let _ = tokio::time::timeout(PIPE_DRAIN_TIMEOUT, stdout_task).await;
            let _ = tokio::time::timeout(PIPE_DRAIN_TIMEOUT, stderr_task).await;
            return outcome;
        }
        Err(_) => {
            tracing::warn!(
                command = %hook.command,
                timeout_secs = hook.timeout.as_secs_f64(),
                "hook command timed out; killing its process group and ignoring"
            );
            kill_process_tree(&mut child);
            let _ = tokio::time::timeout(Duration::from_secs(5), child.wait()).await;
            // Abort the readers explicitly: a detached grandchild may still hold the pipe
            // write ends, so awaiting them would stall for PIPE_DRAIN_TIMEOUT and dropping the
            // handles un-aborted would leak tasks.
            stdout_task.abort();
            stderr_task.abort();
            let _ = tokio::time::timeout(PIPE_DRAIN_TIMEOUT, stdout_task).await;
            let _ = tokio::time::timeout(PIPE_DRAIN_TIMEOUT, stderr_task).await;
            return outcome;
        }
    };

    let stdout_bytes = collect_bounded_output(stdout_task).await;
    let stderr_bytes = collect_bounded_output(stderr_task).await;
    let stdout = String::from_utf8_lossy(&stdout_bytes).trim().to_string();
    let stderr = String::from_utf8_lossy(&stderr_bytes).trim().to_string();

    match status.code() {
        Some(0) => {
            if !stdout.is_empty() {
                outcome.additional_context.push(stdout);
            }
            if !stderr.is_empty() {
                tracing::debug!(command = %hook.command, %stderr, "hook command wrote to stderr");
            }
        }
        Some(2) => {
            // Blocking: stderr is the reason, falling back to stdout.
            let reason = if !stderr.is_empty() {
                stderr
            } else if !stdout.is_empty() {
                stdout
            } else {
                format!("hook command exited with status 2: {}", hook.command)
            };
            outcome.blocking = Some(reason);
        }
        Some(code) => {
            // Non-blocking error: log a warning and surface the detail to the caller.
            let detail = if !stderr.is_empty() { stderr } else { stdout };
            tracing::warn!(
                command = %hook.command,
                code,
                detail = %detail,
                "hook command exited with a non-blocking error"
            );
            if !detail.is_empty() {
                outcome.additional_context.push(detail);
            }
        }
        None => {
            tracing::warn!(command = %hook.command, "hook command terminated by a signal (non-blocking)");
        }
    }
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::util::test_support::TempDir;
    use serde_json::json;
    use std::time::Instant;

    fn settings(pre: &[(&str, &str)], post: &[(&str, &str)], failure: &[(&str, &str)]) -> HookSettings {
        let convert = |entries: &[(&str, &str)]| -> Vec<HookMatcherConfig> {
            entries
                .iter()
                .map(|(matcher, command)| HookMatcherConfig {
                    matcher: matcher.to_string(),
                    command: command.to_string(),
                    timeout_s: None,
                })
                .collect()
        };
        HookSettings {
            pre_tool_use: convert(pre),
            post_tool_use: convert(post),
            post_tool_use_failure: convert(failure),
        }
    }

    #[test]
    fn settings_parse_event_keys_in_camel_and_snake_case() {
        let parsed: HookSettings = serde_json::from_value(json!({
            "PreToolUse": [{"matcher": "bash", "command": "echo a"}],
            "PostToolUse": [{"matcher": "*", "command": "echo b"}],
            "PostToolUseFailure": [{"matcher": "", "command": "echo c"}]
        }))
        .unwrap();
        assert_eq!(parsed.pre_tool_use.len(), 1);
        assert_eq!(parsed.pre_tool_use[0].matcher, "bash");
        assert_eq!(parsed.post_tool_use[0].command, "echo b");
        assert_eq!(parsed.post_tool_use_failure[0].command, "echo c");

        let snake: HookSettings = serde_json::from_value(json!({
            "pre_tool_use": [{"matcher": "bash", "command": "echo a"}],
            "post_tool_use": [{"matcher": "*", "command": "echo b"}],
            "post_tool_use_failure": [{"matcher": "", "command": "echo c"}]
        }))
        .unwrap();
        assert_eq!(snake, parsed);

        // Unknown keys are ignored; missing keys default to empty lists.
        let empty: HookSettings = serde_json::from_value(json!({"Stop": []})).unwrap();
        assert!(empty.is_empty());
    }

    #[test]
    fn per_hook_timeout_s_is_parsed_clamped_and_defaults_to_the_runner_timeout() {
        let parsed: HookSettings = serde_json::from_value(json!({
            "PreToolUse": [
                {"matcher": "bash", "command": "echo default"},
                {"matcher": "bash", "command": "echo five", "timeout_s": 5},
                {"matcher": "bash", "command": "echo zero", "timeout_s": 0},
                {"matcher": "bash", "command": "echo huge", "timeout_s": 99999}
            ]
        }))
        .unwrap();
        assert_eq!(parsed.pre_tool_use[0].timeout_s, None, "missing timeout_s defaults to None");
        assert_eq!(parsed.pre_tool_use[1].timeout_s, Some(5));
        assert_eq!(parsed.pre_tool_use[2].timeout_s, Some(0));
        assert_eq!(parsed.pre_tool_use[3].timeout_s, Some(99_999));

        // Setting the field explicitly serializes it; None is omitted.
        let with_timeout = HookMatcherConfig {
            matcher: "bash".into(),
            command: "echo x".into(),
            timeout_s: Some(12),
        };
        let json = serde_json::to_value(&with_timeout).unwrap();
        assert_eq!(json["timeout_s"], 12);
        let without = HookMatcherConfig { matcher: "bash".into(), command: "echo x".into(), timeout_s: None };
        assert!(serde_json::to_value(&without).unwrap().get("timeout_s").is_none());

        // Runner::new uses the 30s default for hooks without timeout_s; explicit values are
        // clamped to 1..=3600s.
        let runner = HookRunner::new(&parsed);
        let durations: Vec<Duration> =
            runner.pre_tool_use.iter().map(|hook| hook.timeout).collect();
        assert_eq!(
            durations,
            vec![
                Duration::from_secs(DEFAULT_HOOK_TIMEOUT_SECS),
                Duration::from_secs(5),
                Duration::from_secs(MIN_HOOK_TIMEOUT_SECS),
                Duration::from_secs(MAX_HOOK_TIMEOUT_SECS),
            ]
        );

        // `with_timeout` still sets the default for hooks without `timeout_s`, but a hook's
        // own `timeout_s` takes precedence.
        let runner = HookRunner::with_timeout(&parsed, Duration::from_millis(250));
        let durations: Vec<Duration> =
            runner.pre_tool_use.iter().map(|hook| hook.timeout).collect();
        assert_eq!(durations[0], Duration::from_millis(250));
        assert_eq!(durations[1], Duration::from_secs(5));
    }

    #[test]
    fn matcher_handles_names_wildcards_and_empty() {
        assert!(Matcher::compile("").matches("bash"));
        assert!(Matcher::compile("*").matches("bash"));
        assert!(Matcher::compile("bash").matches("bash"));
        assert!(!Matcher::compile("bash").matches("read"));
        assert!(Matcher::compile("mcp__*").matches("mcp__fs__read"));
        assert!(!Matcher::compile("mcp__*").matches("bash"));
        // `bash` is a prefix of nothing else: exact match only.
        assert!(!Matcher::compile("bash").matches("bash_output"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn pre_tool_use_exit_2_blocks_with_stderr_reason() {
        let dir = TempDir::new("hooks-pre-block");
        let runner = HookRunner::new(&settings(&[("bash", "echo blocked by policy >&2; exit 2")], &[], &[]));

        let outcome = runner.run_pre_tool_use("bash", &json!({"command": "echo hi"}), dir.path()).await;
        assert_eq!(outcome.blocking.as_deref(), Some("blocked by policy"));
        assert!(outcome.additional_context.is_empty());

        // Non-matching tool: the hook is not run at all.
        let outcome = runner.run_pre_tool_use("read", &json!({"file_path": "x"}), dir.path()).await;
        assert_eq!(outcome, HookOutcome::default());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn exit_2_falls_back_to_stdout_when_stderr_is_empty() {
        let dir = TempDir::new("hooks-pre-stdout");
        let runner = HookRunner::new(&settings(&[("", "echo reason on stdout; exit 2")], &[], &[]));
        let outcome = runner.run_pre_tool_use("anything", &json!({}), dir.path()).await;
        assert_eq!(outcome.blocking.as_deref(), Some("reason on stdout"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn exit_0_stdout_becomes_additional_context_and_payload_is_on_stdin() {
        let dir = TempDir::new("hooks-stdin");
        // `cat` echoes the JSON payload it receives on stdin.
        let runner = HookRunner::new(&settings(&[("bash", "cat")], &[], &[]));

        let input = json!({"command": "echo hi"});
        let outcome = runner.run_pre_tool_use("bash", &input, dir.path()).await;
        assert!(outcome.blocking.is_none());
        assert_eq!(outcome.additional_context.len(), 1);

        let payload: Value = serde_json::from_str(&outcome.additional_context[0]).unwrap();
        assert_eq!(payload["hook_event_name"], "PreToolUse");
        assert_eq!(payload["tool_name"], "bash");
        assert_eq!(payload["tool_input"], input);
        assert_eq!(payload["cwd"], dir.path().display().to_string());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn post_tool_use_and_failure_hooks_run_with_event_specific_payload() {
        let dir = TempDir::new("hooks-post");
        let runner = HookRunner::new(&settings(
            &[],
            &[("echo", "cat")],
            &[("fail", "echo handled-failure; exit 0")],
        ));

        let post = runner
            .run_post_tool_use("echo", &json!({"text": "x"}), dir.path(), "echo:x", false)
            .await;
        let payload: Value = serde_json::from_str(&post.additional_context[0]).unwrap();
        assert_eq!(payload["hook_event_name"], "PostToolUse");
        assert_eq!(payload["tool_name"], "echo");
        assert_eq!(payload["tool_response"]["content"], "echo:x");
        assert_eq!(payload["tool_response"]["is_error"], false);

        let failure = runner
            .run_post_tool_use_failure("fail", &json!({}), dir.path(), "boom")
            .await;
        assert_eq!(failure.additional_context, vec!["handled-failure".to_string()]);
        assert!(failure.blocking.is_none());

        // The PostToolUse hook does not run for a different tool.
        let other = runner.run_post_tool_use("other", &json!({}), dir.path(), "ok", false).await;
        assert_eq!(other, HookOutcome::default());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn post_tool_use_exit_2_blocks_and_nonzero_exit_is_non_blocking() {
        let dir = TempDir::new("hooks-post-block");
        let runner = HookRunner::new(&settings(
            &[],
            &[("echo", "echo post says no >&2; exit 2")],
            &[("bash", "echo minor problem >&2; exit 1")],
        ));

        let blocked = runner.run_post_tool_use("echo", &json!({}), dir.path(), "out", false).await;
        assert_eq!(blocked.blocking.as_deref(), Some("post says no"));

        // exit 1 is non-blocking: warn + detail in additional_context.
        let soft = runner.run_post_tool_use_failure("bash", &json!({}), dir.path(), "err").await;
        assert!(soft.blocking.is_none());
        assert_eq!(soft.additional_context, vec!["minor problem".to_string()]);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn first_blocking_hook_wins_and_later_hooks_do_not_run() {
        let dir = TempDir::new("hooks-order");
        let marker = dir.path().join("second-ran.txt");
        let second = format!("echo ran > '{}'", marker.display());
        let runner = HookRunner::new(&settings(
            &[("bash", "echo first >&2; exit 2"), ("bash", second.as_str())],
            &[],
            &[],
        ));
        let outcome = runner.run_pre_tool_use("bash", &json!({}), dir.path()).await;
        assert_eq!(outcome.blocking.as_deref(), Some("first"));
        assert!(!marker.exists(), "hooks after a blocking hook must not run");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn hook_output_is_bounded_and_excess_is_drained() {
        let dir = TempDir::new("hooks-output-bound");
        // Emit ~1MB (2x the 512KB capture cap) on stdout; the hook must finish without
        // buffering the whole stream and the captured context must stay bounded.
        let runner = HookRunner::with_timeout(
            &settings(&[("bash", "yes x | head -c 1000000")], &[], &[]),
            Duration::from_secs(5),
        );
        let started = Instant::now();
        let outcome = runner.run_pre_tool_use("bash", &json!({}), dir.path()).await;
        assert_eq!(outcome.additional_context.len(), 1);
        let captured = outcome.additional_context[0].len();
        assert!(captured > 0, "hook stdout should still be captured");
        assert!(
            captured <= MAX_HOOK_OUTPUT_BYTES,
            "hook stdout capture must be bounded (got {captured} bytes)"
        );
        assert!(started.elapsed() < Duration::from_secs(4), "hook took {:?}", started.elapsed());

        // Exit-2 stderr (the blocking reason) is bounded too.
        let runner = HookRunner::with_timeout(
            &settings(&[("bash", "yes y | head -c 1000000 >&2; exit 2")], &[], &[]),
            Duration::from_secs(5),
        );
        let outcome = runner.run_pre_tool_use("bash", &json!({}), dir.path()).await;
        let reason = outcome.blocking.expect("blocking reason");
        assert!(!reason.is_empty());
        assert!(
            reason.len() <= MAX_HOOK_OUTPUT_BYTES,
            "hook stderr capture must be bounded (got {} bytes)",
            reason.len()
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn timeout_aborts_output_readers_even_when_a_detached_grandchild_holds_pipes() {
        if !crate::browser::binary_on_path("setsid") {
            eprintln!("skipping detached-pipe timeout test: setsid is not available");
            return;
        }
        let dir = TempDir::new("hooks-detached-pipe");
        // `setsid` moves the grandchild out of the hook's process group, so the timeout kill
        // cannot terminate it and it keeps the stdout/stderr pipe write ends open for 2s.
        // Dropping (instead of aborting) the reader tasks would wait PIPE_DRAIN_TIMEOUT twice.
        let command = "setsid sleep 2 & sleep 5";
        let runner = HookRunner::with_timeout(
            &settings(&[("bash", command)], &[], &[]),
            Duration::from_millis(250),
        );
        let started = Instant::now();
        let outcome = runner.run_pre_tool_use("bash", &json!({}), dir.path()).await;
        let elapsed = started.elapsed();
        assert_eq!(outcome, HookOutcome::default());
        assert!(
            elapsed < Duration::from_millis(1_500),
            "timeout must abort pipe readers instead of waiting for drain: {elapsed:?}"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn timeout_kills_the_hook_process_group_and_does_not_block() {
        let dir = TempDir::new("hooks-timeout");
        let marker = dir.path().join("leaked.txt");
        let command = format!("(sleep 1; echo leaked > '{}') & sleep 5", marker.display());
        let runner = HookRunner::with_timeout(
            &settings(&[("bash", command.as_str())], &[], &[]),
            Duration::from_millis(300),
        );

        let started = Instant::now();
        let outcome = runner.run_pre_tool_use("bash", &json!({}), dir.path()).await;
        let elapsed = started.elapsed();
        assert!(elapsed < Duration::from_secs(2), "timeout took too long: {elapsed:?}");
        assert_eq!(outcome, HookOutcome::default());

        tokio::time::sleep(Duration::from_millis(1_300)).await;
        assert!(!marker.exists(), "background process survived the process-group kill");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn nonexistent_command_or_script_does_not_crash_and_is_non_blocking() {
        let dir = TempDir::new("hooks-missing");
        let runner = HookRunner::new(&settings(
            &[("bash", "/nonexistent/oxsy-hook-script-xyz.sh")],
            &[],
            &[],
        ));
        let outcome = runner.run_pre_tool_use("bash", &json!({}), dir.path()).await;
        assert!(outcome.blocking.is_none());
        assert!(!outcome.additional_context.is_empty(), "stderr from the failed hook is surfaced");

        let empty = HookRunner::disabled();
        assert!(empty.is_empty());
        assert_eq!(empty.run_pre_tool_use("bash", &json!({}), dir.path()).await, HookOutcome::default());
    }

    #[test]
    fn oversized_tool_input_is_truncated_and_marked() {
        let small = json!({"command": "echo hi"});
        assert_eq!(limit_hook_tool_input(&small), small, "small payload untouched");

        let big = json!({"content": "x".repeat(MAX_HOOK_TOOL_INPUT_BYTES + 50_000)});
        let limited = limit_hook_tool_input(&big);
        let serialized_len = serde_json::to_vec(&limited).unwrap().len();
        assert!(serialized_len <= MAX_HOOK_TOOL_INPUT_BYTES + 1024, "limit exceeded: {serialized_len}");
        assert_eq!(limited["truncated"], true);
        assert!(limited["original_bytes"].as_u64().unwrap() as usize > MAX_HOOK_TOOL_INPUT_BYTES);
        assert!(limited["preview"].as_str().is_some_and(|preview| !preview.is_empty()));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn large_payload_is_truncated_before_reaching_hook_stdin() {
        let dir = TempDir::new("hooks-large-payload");
        let runner = HookRunner::with_timeout(
            &settings(&[("bash", "cat")], &[], &[]),
            Duration::from_secs(5),
        );
        let input = json!({"content": "y".repeat(MAX_HOOK_TOOL_INPUT_BYTES + 20_000)});
        let outcome = runner.run_pre_tool_use("bash", &input, dir.path()).await;
        let payload: Value = serde_json::from_str(&outcome.additional_context[0]).unwrap();
        assert_eq!(payload["tool_input"]["truncated"], true);
        assert!(payload["tool_input"]["original_bytes"].as_u64().unwrap() as usize > MAX_HOOK_TOOL_INPUT_BYTES);
        assert!(
            outcome.additional_context[0].len() <= MAX_HOOK_TOOL_INPUT_BYTES + 4096,
            "hook stdin payload too large: {} bytes",
            outcome.additional_context[0].len()
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn timeout_aborts_blocked_stdin_write_when_hook_never_reads_stdin() {
        let dir = TempDir::new("hooks-stdin-timeout");
        // `sleep 5` never reads stdin; a >pipe-buffer payload would block write_all forever on
        // the old sequential path. The hook timeout must still fire and kill the process group.
        let runner = HookRunner::with_timeout(
            &settings(&[("bash", "sleep 5")], &[], &[]),
            Duration::from_millis(250),
        );
        let input = json!({"content": "z".repeat(MAX_HOOK_TOOL_INPUT_BYTES + 50_000)});
        let started = Instant::now();
        let outcome = tokio::time::timeout(
            Duration::from_secs(3),
            runner.run_pre_tool_use("bash", &input, dir.path()),
        )
        .await
        .expect("hook timeout must interrupt a blocked stdin write");
        assert_eq!(outcome, HookOutcome::default());
        assert!(started.elapsed() < Duration::from_secs(2), "took {:?}", started.elapsed());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn sensitive_environment_variables_are_not_inherited_by_hooks() {
        let secret_name = "OXSY_TEST_HOOK_SECRET";
        let secret_value = "hook-secret-value-9f3a";
        // SAFETY: only this test touches this uniquely named variable.
        unsafe { std::env::set_var(secret_name, secret_value) };

        let dir = TempDir::new("hooks-env");
        let runner = HookRunner::new(&settings(&[("bash", "env")], &[], &[]));
        let outcome = runner.run_pre_tool_use("bash", &json!({}), dir.path()).await;

        // SAFETY: see above.
        unsafe { std::env::remove_var(secret_name) };

        let env_dump = outcome.additional_context.join("\n");
        assert!(!env_dump.is_empty(), "env output expected");
        assert!(!env_dump.contains(secret_name), "sensitive variable name leaked: {env_dump}");
        assert!(!env_dump.contains(secret_value), "sensitive variable value leaked: {env_dump}");
        assert!(env_dump.contains("PATH="), "non-sensitive variables should pass through");
    }
}
