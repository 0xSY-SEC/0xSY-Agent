//! Bash tool (design doc §5.8).
//!
//! Behavior:
//! - Unix: `bash -lc <command>`; Windows: `cmd /C <command>`.
//! - stdin is `/dev/null`; stdout and stderr are merged into one output file
//!   (`<tool_output_dir>/<uuid>.txt`).
//! - The shell runs in its own process group (`process_group(0)` on Unix); on timeout the
//!   whole group is killed with `killpg(SIGKILL)` (Windows: `taskkill /T /F`).
//! - The full output is persisted to disk. If it exceeds the result limit, the head and tail
//!   are kept and a `\n…[N chars truncated; full output: <path>]…\n` marker is inserted.
//! - The last line of the result is a status footer: `[exit <code>, <x.x>s]` or
//!   `[killed after <N>s timeout]`.
//! - Sensitive environment variables (names containing `KEY`, `SECRET` or `TOKEN`,
//!   case-insensitive, e.g. `ANTHROPIC_API_KEY`) are stripped from the child environment
//!   (both Unix and Windows). Setting `OXSY_BASH_KEEP_ENV=1` disables the filter.

use crate::permissions::PermissionDecision;
use crate::tasks::{self, TaskState, TaskStatus};
use crate::tools::contract::{Tool, ToolContext, ToolError, ToolResult};
use crate::traffic::proxy::{ShellTraffic, TrafficProxy, apply_proxy_env};
use async_trait::async_trait;
use schemars::JsonSchema;
use serde::Deserialize;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use tokio::process::Command;
use uuid::Uuid;

/// Lower bound for a model-supplied timeout (design doc §5.8: clamp to [1_000, 86_400_000]).
pub const MIN_TIMEOUT_MS: u64 = 1_000;
/// Upper bound for a model-supplied timeout (24 hours).
pub const MAX_TIMEOUT_MS: u64 = 86_400_000;

/// Output files up to this size are read fully into memory; larger ones only read head+tail.
const MAX_FULL_READ_BYTES: u64 = 32 * 1024 * 1024;
/// Bytes read from each end of an output file larger than `MAX_FULL_READ_BYTES`.
const EDGE_READ_BYTES: u64 = 1024 * 1024;
/// Maximum length of the command shown in the one-line activity summary.
const SUMMARY_COMMAND_MAX_CHARS: usize = 80;

/// Environment variable that disables the child environment filter when set to `1`.
pub const KEEP_ENV_VAR: &str = "OXSY_BASH_KEEP_ENV";
/// Case-insensitive substrings that mark an environment variable name as sensitive.
/// Covers API keys / tokens / secrets (design doc §5.8) plus passwords, credentials, auth
/// material, cookies/sessions and database/connection URLs that commonly embed passwords
/// (`DATABASE_URL`, `REDIS_URL`, `postgres://user:pass@host`, ...).
const SENSITIVE_ENV_MARKERS: [&str; 12] = [
    "KEY",
    "SECRET",
    "TOKEN",
    "PASSWORD",
    "PASSWD",
    "CREDENTIAL",
    "AUTH",
    "COOKIE",
    "SESSION",
    "DATABASE_URL",
    "REDIS_URL",
    "CONNECTION_STRING",
];
/// Additional sensitive substrings that only match as a suffix/whole name so ordinary
/// variables like `PWD` / `OLDPWD` are kept while `MYSQL_PWD` is stripped.
const SENSITIVE_ENV_SUFFIXES: [&str; 2] = ["_PWD", "_DSN"];
/// Exact names (case-insensitive) treated as sensitive even though they contain none of the
/// markers above.
const SENSITIVE_ENV_EXACT: [&str; 13] = [
    "DSN",
    "PGPASSFILE",
    "MONGO_URL",
    "MONGO_URI",
    "MONGODB_URI",
    "MYSQL_URL",
    "POSTGRES_URL",
    "POSTGRESQL_URL",
    "DB_URL",
    "PROXY_URL",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
];

const BASH_DESCRIPTION: &str = "Run a shell command in the working directory. \
On Unix the command runs as `bash -lc <command>`; on Windows as `cmd /C <command>`. \
stdout and stderr are captured together. Each call starts a fresh shell, so do not rely on \
`cd` or variables set in earlier calls. \
For long-running commands set `timeout_ms` (clamped to 1000..86400000 ms; defaults to the \
configured timeout); when a command times out its whole process group is killed. \
When the output is longer than the result limit, the middle is dropped (head and tail are kept) \
and the full output is saved to a file whose path appears in the truncation marker. \
The last line of the result is a status footer: `[exit <code>, <x.x>s]` on normal completion \
or `[killed after <N>s timeout]` on timeout. \
Environment variables whose names contain `KEY`, `SECRET` or `TOKEN` (case-insensitive, e.g. \
`ANTHROPIC_API_KEY`) are removed from the command's environment; set `OXSY_BASH_KEEP_ENV=1` in \
the agent's own environment to keep the full environment instead. \
Set `run_in_background=true` to launch a long-running command in its own process group and \
return immediately with a task id: stdout and stderr are appended to a log file, and you can \
read incremental output with `task_output` (using `offset` and `block=false`) and stop the whole \
process tree with `task_stop`.";

/// Input schema for the `bash` tool.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct BashInput {
    /// The shell command to run.
    pub command: String,
    /// Optional timeout for this call in milliseconds. Clamped to [1000, 86400000].
    /// Defaults to the configured bash timeout (120000 ms unless configured otherwise).
    pub timeout_ms: Option<u64>,
    /// Short human-readable description of what this command does (display only).
    pub description: Option<String>,
    /// Run the command in the background and return immediately with a task id (default false).
    #[serde(default)]
    pub run_in_background: Option<bool>,
}

/// The `bash` tool.
#[derive(Debug, Default, Clone, Copy)]
pub struct BashTool;

impl BashTool {
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl Tool for BashTool {
    fn name(&self) -> &str {
        "bash"
    }

    fn description(&self) -> &str {
        BASH_DESCRIPTION
    }

    fn input_schema(&self) -> serde_json::Value {
        let schema = schemars::schema_for!(BashInput);
        let mut value = serde_json::to_value(schema).expect("BashInput schema must serialize");
        if let Some(obj) = value.as_object_mut() {
            // Metadata keywords that are noise for the model / some gateways.
            obj.remove("$schema");
            obj.remove("title");
        }
        value
    }

    fn is_read_only(&self, _input: &serde_json::Value) -> bool {
        false
    }

    fn is_concurrency_safe(&self, _input: &serde_json::Value) -> bool {
        false
    }

    fn max_result_size_chars(&self) -> usize {
        30_000
    }

    fn validate_input(&self, input: &serde_json::Value, _ctx: &ToolContext) -> Result<(), String> {
        match input.get("command").and_then(serde_json::Value::as_str) {
            Some(command) if !command.trim().is_empty() => Ok(()),
            Some(_) => Err("bash: `command` must not be empty".to_string()),
            None => Err("bash: `command` is required and must be a string".to_string()),
        }
    }

    fn permission_subject(&self, input: &serde_json::Value) -> Option<String> {
        input.get("command").and_then(serde_json::Value::as_str).map(str::to_string)
    }

    fn check_permissions(
        &self,
        input: &serde_json::Value,
        ctx: &ToolContext,
    ) -> PermissionDecision {
        match self.src_redline(input, ctx) {
            Some(reason) => PermissionDecision::Ask(reason),
            None => PermissionDecision::Allow,
        }
    }

    fn src_redline(
        &self,
        input: &serde_json::Value,
        ctx: &ToolContext,
    ) -> Option<String> {
        if !ctx.engagement_mode().is_src() {
            return None;
        }
        let command = input.get("command").and_then(serde_json::Value::as_str)?;
        src_write_reason(command).map(|reason| {
            format!(
                "SRC mode non-destructive policy: bash write-type command requires confirmation ({reason})"
            )
        })
    }

    fn risk_assessment(
        &self,
        input: &serde_json::Value,
        ctx: &ToolContext,
    ) -> Option<crate::tools::risk::RiskHit> {
        let command = input.get("command").and_then(serde_json::Value::as_str)?;
        let home = std::env::var("HOME")
            .ok()
            .or_else(|| std::env::var("USERPROFILE").ok())
            .map(PathBuf::from)
            .filter(|home| home.is_absolute());
        crate::tools::risk::assess_bash_command(command, &ctx.cwd, home.as_deref()).max().cloned()
    }

    async fn call(&self, input: serde_json::Value, ctx: &ToolContext) -> Result<ToolResult, ToolError> {
        let parsed: BashInput = serde_json::from_value(input)
            .map_err(|e| ToolError::new(format!("invalid input for bash: {e}")))?;
        if parsed.command.trim().is_empty() {
            return Err(ToolError::new("bash: `command` must not be empty"));
        }
        // Project scope hard gate: pre-check every http(s) URL in the command text before
        // spawning either a foreground or background shell.
        if let Some(scope) = ctx.scope() {
            if let Err(e) = scope.check_bash_command(&parsed.command) {
                return Ok(ToolResult::error(format!("blocked by project scope: {e}"))
                    .with_summary("bash: out of scope"));
            }
        }
        if parsed.run_in_background.unwrap_or(false) {
            return run_bash_background(&parsed, ctx).await;
        }
        let timeout_ms = match parsed.timeout_ms {
            Some(ms) => ms.clamp(MIN_TIMEOUT_MS, MAX_TIMEOUT_MS),
            None => ctx.bash_timeout_ms.max(1),
        };
        let shell_traffic = shell_traffic_from_ctx(ctx);
        let run = run_bash(
            &parsed.command,
            &ctx.cwd,
            timeout_ms,
            &ctx.tool_output_dir,
            ctx.max_result_size_chars,
            ctx.cancel_flag(),
            shell_traffic.as_ref(),
        )
        .await?;
        let summary = format!("{} → {}", summarize_command(&parsed.command), run.status_label);
        Ok(ToolResult {
            content: run.content,
            is_error: run.is_error,
            summary: Some(summary),
            images: Vec::new(),
        })
    }
}

/// Build the per-command shell traffic capture handle from the tool context.
///
/// When project scope is enforced, a local scope-enforcing proxy is ALWAYS provided even
/// when traffic capture is disabled or `ctx.traffic` is `None` (CLI / standalone contexts):
/// without it, schemeless or variable-built URLs (`curl "$H"`) would bypass scope entirely
/// (BUG-07). In that scope-only case exchanges are not recorded into a store. When scope is
/// not enforced, returns `None` if capture is disabled (historical behavior).
pub(crate) fn shell_traffic_from_ctx(ctx: &ToolContext) -> Option<ShellTraffic> {
    let enforced_scope = ctx.scope().filter(|s| s.is_enforced());
    if let Some(store) = ctx.traffic.as_ref()
        && let Some(handle) = ShellTraffic::from_store_with_scope(
            Arc::clone(store),
            ctx.caller_id.as_deref(),
            ctx.session_id.as_deref(),
            ctx.project_id.as_deref(),
            ctx.scope(),
        )
    {
        return Some(handle);
    }
    enforced_scope.map(|scope| {
        ShellTraffic::from_scope(
            scope,
            ctx.caller_id.as_deref(),
            ctx.session_id.as_deref(),
            ctx.project_id.as_deref(),
        )
    })
}

/// Whether a shell traffic handle carries an enforced project scope (proxy startup must
/// then fail closed rather than silently running the command unproxied).
pub(crate) fn scope_proxy_required(traffic: Option<&ShellTraffic>) -> bool {
    traffic
        .and_then(|t| t.config.scope.as_ref())
        .is_some_and(|s| s.is_enforced())
}

/// Static SRC non-destructive policy helper: returns a short reason when `command` contains
/// a network write-type invocation (`curl` POST/PUT/DELETE/PATCH or data/upload flags without
/// a safe method override, `wget --post-*`/`--method`, HTTPie write method). Used by both
/// `BashTool::check_permissions` and `PermissionChecker`'s SRC gate so write commands require
/// explicit confirmation rather than running silently (BUG-32).
pub(crate) fn src_write_reason(command: &str) -> Option<String> {
    use crate::traffic::replay::is_safe_probe_method;

    let tokens = crate::scope::tokenize_bash_words(command);
    for seg in tokens.split(|t| t == "\u{1}") {
        if seg.is_empty() {
            continue;
        }
        if let Some(first) = crate::scope::bash_tool_basename(&seg[0])
            && matches!(first.as_str(), "echo" | "printf")
        {
            continue;
        }
        for (idx, word) in seg.iter().enumerate() {
            let Some(base) = crate::scope::bash_tool_basename(word) else { continue };
            match base.as_str() {
                "curl" => {
                    let mut method: Option<String> = None;
                    let mut has_data = false;
                    let mut has_upload_or_form = false;
                    let mut force_get = false;
                    let args = &seg[idx + 1..];
                    let mut i = 0;
                    while i < args.len() {
                        let a = args[i].as_str();
                        match a {
                            "-G" | "--get" => force_get = true,
                            "-X" | "--request" => {
                                if let Some(m) = args.get(i + 1) {
                                    method = Some(m.trim().to_ascii_uppercase());
                                    i += 1;
                                }
                            }
                            "-d" | "--data" | "--data-raw" | "--data-binary" | "--data-ascii"
                            | "--data-urlencode" => {
                                has_data = true;
                                i += 1;
                            }
                            "-F" | "--form" | "--form-string" | "-T" | "--upload-file" => {
                                has_upload_or_form = true;
                                i += 1;
                            }
                            _ => {
                                if let Some(v) = a.strip_prefix("--request=") {
                                    method = Some(v.trim().to_ascii_uppercase());
                                } else if let Some(v) = a.strip_prefix("-X")
                                    && !v.is_empty()
                                {
                                    method = Some(v.trim().to_ascii_uppercase());
                                } else if a.starts_with("--data") && a.contains('=') {
                                    has_data = true;
                                } else if a.starts_with("-d") && !a.starts_with("--") && a.len() > 2 {
                                    has_data = true;
                                } else if (a.starts_with("-F") && !a.starts_with("--") && a.len() > 2)
                                    || a.starts_with("--form=")
                                    || a.starts_with("--form-string=")
                                {
                                    has_upload_or_form = true;
                                } else if (a.starts_with("-T") && !a.starts_with("--") && a.len() > 2)
                                    || a.starts_with("--upload-file=")
                                {
                                    has_upload_or_form = true;
                                }
                            }
                        }
                        i += 1;
                    }
                    let effective = method.unwrap_or_else(|| {
                        if has_upload_or_form {
                            "PUT".to_string()
                        } else if has_data && !force_get {
                            "POST".to_string()
                        } else {
                            "GET".to_string()
                        }
                    });
                    if !is_safe_probe_method(&effective) {
                        return Some(format!("curl request uses write method/payload `{effective}`"));
                    }
                    break;
                }
                "wget" => {
                    let mut method: Option<String> = None;
                    let mut has_post = false;
                    let args = &seg[idx + 1..];
                    let mut i = 0;
                    while i < args.len() {
                        let a = args[i].as_str();
                        match a {
                            "--method" => {
                                if let Some(m) = args.get(i + 1) {
                                    method = Some(m.trim().to_ascii_uppercase());
                                    i += 1;
                                }
                            }
                            "--post-data" | "--post-file" | "--body-data" | "--body-file" => {
                                has_post = true;
                                i += 1;
                            }
                            _ => {
                                if let Some(v) = a.strip_prefix("--method=") {
                                    method = Some(v.trim().to_ascii_uppercase());
                                }
                                if a.starts_with("--post-data=")
                                    || a.starts_with("--post-file=")
                                    || a.starts_with("--body-data=")
                                    || a.starts_with("--body-file=")
                                {
                                    has_post = true;
                                }
                            }
                        }
                        i += 1;
                    }
                    let effective = method
                        .unwrap_or_else(|| if has_post { "POST".into() } else { "GET".into() });
                    if !is_safe_probe_method(&effective) {
                        return Some(format!("wget request uses write method/payload `{effective}`"));
                    }
                    break;
                }
                "http" | "https" | "xh" => {
                    // HTTPie: `http [METHOD] URL [key=value ...]` — first positional is METHOD or URL.
                    for a in &seg[idx + 1..] {
                        if a.starts_with('-') {
                            continue;
                        }
                        let up = a.trim().to_ascii_uppercase();
                        if matches!(up.as_str(), "POST" | "PUT" | "PATCH" | "DELETE") {
                            return Some(format!("HTTPie request method `{up}`"));
                        }
                        break;
                    }
                    break;
                }
                _ => {}
            }
        }
    }
    None
}

/// Launch `command` in its own process group in the background, redirecting stdout and stderr
/// to `<tasks_dir>/<task_id>.log` and registering a `TaskKind::Bash` task in `ctx.tasks`.
/// Returns immediately; a spawned monitor task waits for exit and records the outcome.
async fn run_bash_background(parsed: &BashInput, ctx: &ToolContext) -> Result<ToolResult, ToolError> {
    let tasks = ctx.tasks.clone().ok_or_else(|| {
        ToolError::new("bash: run_in_background requires a task registry, but task registry is not available")
    })?;
    let tasks_dir = tasks::bash_tasks_dir();
    std::fs::create_dir_all(&tasks_dir).map_err(|e| {
        ToolError::new(format!("failed to create tasks directory {}: {e}", tasks_dir.display()))
    })?;

    let task_id = loop {
        let candidate = format!("b-{}", &Uuid::new_v4().to_string()[..8]);
        if tasks.get(&candidate).is_none() {
            break candidate;
        }
    };
    let log_path: PathBuf = tasks_dir.join(format!("{task_id}.log"));
    let log_file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(&log_path)
        .map_err(|e| {
            ToolError::new(format!("failed to create log file {}: {e}", log_path.display()))
        })?;

    let cwd = ctx.cwd.clone();
    let shell_traffic = shell_traffic_from_ctx(ctx);
    // Scope-enforced proxy must start (fail closed); capture-only proxy failure is best-effort.
    let proxy = match &shell_traffic {
        Some(t) => match t.start_proxy().await {
            Some(p) => Some(p),
            None if scope_proxy_required(shell_traffic.as_ref()) => {
                let _ = std::fs::remove_file(&log_path);
                return Ok(ToolResult::error(
                    "blocked by project scope: scope-enforcing proxy failed to start; refusing to run command unproxied",
                )
                .with_summary("bash: scope proxy unavailable"));
            }
            None => None,
        },
        None => None,
    };
    let mut cmd = build_command(&parsed.command, &cwd, &log_file, proxy.as_ref())?;
    let mut child = match cmd.spawn() {
        Ok(child) => child,
        Err(e) => {
            if let Some(p) = proxy {
                p.shutdown().await;
            }
            let _ = std::fs::remove_file(&log_path);
            return Err(ToolError::new(format!("failed to start background shell: {e}")));
        }
    };
    drop(log_file);

    let pid = child.id();
    let description = parsed
        .description
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| collapsed_command_prefix(&parsed.command, 80));

    let cancel_flag = Arc::new(AtomicBool::new(false));
    let mut state = TaskState::new_bash(&task_id, &parsed.command, &cwd, description, &log_path);
    state.pid = pid;
    state.session_id = ctx.session_id.clone();
    state.project_id = ctx.project_id.clone();
    state.cancel_flag = Some(Arc::clone(&cancel_flag));
    tasks.register(state);
    tasks.set_status(&task_id, TaskStatus::Running);

    let monitor_id = task_id.clone();
    let monitor_log_path = log_path.clone();
    tokio::spawn(async move {
        let waited = child.wait().await;
        // Keep the per-command capture proxy alive until the command finishes, then wait for
        // in-flight captures to land before marking the task terminal.
        if let Some(p) = proxy {
            p.shutdown().await;
        }
        let summary = read_log_tail(&monitor_log_path, 4096);
        if cancel_flag.load(Ordering::SeqCst) {
            // Already (or being) stopped via task_stop / stop endpoint: make sure status is
            // Killed without overriding an explicit stop into a failure or completion.
            tasks.kill(&monitor_id);
            return;
        }
        match waited {
            Ok(status) if status.success() => {
                let code = status.code();
                tasks.update(&monitor_id, move |t| t.exit_code = code);
                tasks.complete(&monitor_id, summary);
            }
            Ok(status) => {
                let code = status.code();
                let label = code.map(|c| c.to_string()).unwrap_or_else(|| "signal".to_string());
                tasks.update(&monitor_id, move |t| t.exit_code = code);
                tasks.fail(&monitor_id, format!("exit code {label}: {summary}"));
            }
            Err(err) => {
                tasks.fail(&monitor_id, format!("failed to wait for process: {err}"));
            }
        }
    });

    // Keep the summary prefix clean and stable: `bash <cmd first 60 chars> (background)`.
    let summary = format!("bash {} (background)", collapsed_command_prefix(&parsed.command, 60));
    let pid_text = pid.map(|p| p.to_string()).unwrap_or_else(|| "unknown".to_string());
    let content = format!(
        "Background command started.\n\
         task_id: {task_id}\n\
         pid: {pid_text}\n\
         log_file: {}\n\
         Use task_output with task_id=\"{task_id}\" and offset=0 to read incremental output; task_stop to stop the process tree.",
        log_path.display()
    );
    Ok(ToolResult::ok(content).with_summary(summary))
}

/// Collapse whitespace in `command` and take at most `max_chars` characters.
fn collapsed_command_prefix(command: &str, max_chars: usize) -> String {
    let collapsed = command.split_whitespace().collect::<Vec<_>>().join(" ");
    collapsed.chars().take(max_chars).collect()
}

/// Read the last `max_bytes` bytes of a log file as lossy UTF-8 (summary for notifications).
fn read_log_tail(path: &Path, max_bytes: u64) -> String {
    let Ok(mut file) = std::fs::File::open(path) else { return String::new() };
    let len = file.metadata().map(|m| m.len()).unwrap_or(0);
    let start = len.saturating_sub(max_bytes);
    if file.seek(SeekFrom::Start(start)).is_err() {
        return String::new();
    }
    let mut buf = Vec::new();
    if file.read_to_end(&mut buf).is_err() {
        return String::new();
    }
    String::from_utf8_lossy(&buf).trim().to_string()
}

/// Outcome of one shell invocation.
#[derive(Debug, Clone)]
struct BashRun {
    /// Text returned to the model: (possibly truncated) output plus status footer.
    content: String,
    /// e.g. `exit 0, 0.02s` or `killed after 0.3s timeout` (without brackets).
    status_label: String,
    is_error: bool,
}

/// Run `command` in `cwd` with a timeout; never returns `Err` for command failures
/// (non-zero exit / timeout / cancellation are reported in the result), only for
/// infrastructure errors such as being unable to create the output file or spawn the shell.
///
/// When `cancel` is set, the wait races the cancel flag: setting it kills the whole process
/// group and returns a cancelled result promptly (used by `task_stop` / session interruption).
async fn run_bash(
    command: &str,
    cwd: &Path,
    timeout_ms: u64,
    output_dir: &Path,
    max_result_chars: usize,
    cancel: Option<Arc<AtomicBool>>,
    shell_traffic: Option<&ShellTraffic>,
) -> Result<BashRun, ToolError> {
    tokio::fs::create_dir_all(output_dir).await.map_err(|e| {
        ToolError::new(format!("failed to create tool output dir {}: {e}", output_dir.display()))
    })?;
    let output_path = output_dir.join(format!("{}.txt", Uuid::new_v4()));
    let out_file = std::fs::File::create(&output_path).map_err(|e| {
        ToolError::new(format!("failed to create output file {}: {e}", output_path.display()))
    })?;

    // Per-command local capture/scope proxy: bind 127.0.0.1:0 and inject HTTP(S)_PROXY for
    // this child only. When scope is enforced the proxy is mandatory (fail closed on start
    // failure); otherwise startup failure is silent and never blocks the original command.
    let proxy = match shell_traffic {
        Some(t) => match t.start_proxy().await {
            Some(p) => Some(p),
            None if scope_proxy_required(Some(t)) => {
                return Err(ToolError::new(
                    "blocked by project scope: scope-enforcing proxy failed to start; refusing to run command unproxied",
                ));
            }
            None => None,
        },
        None => None,
    };
    let mut cmd = match build_command(command, cwd, &out_file, proxy.as_ref()) {
        Ok(cmd) => cmd,
        Err(err) => {
            if let Some(p) = proxy {
                p.shutdown().await;
            }
            return Err(err);
        }
    };
    let started = Instant::now();
    let mut child = match cmd.spawn() {
        Ok(child) => child,
        Err(e) => {
            if let Some(p) = proxy {
                p.shutdown().await;
            }
            return Err(ToolError::new(format!("failed to start shell: {e}")));
        }
    };
    // The child owns duplicated descriptors; drop the parent's copy.
    drop(out_file);

    enum WaitOutcome {
        Finished(std::io::Result<std::process::ExitStatus>),
        TimedOut,
        Cancelled,
    }
    let outcome = match cancel {
        Some(flag) => {
            tokio::select! {
                biased;
                _ = crate::providers::llm::wait_for_cancel(flag) => WaitOutcome::Cancelled,
                waited = tokio::time::timeout(Duration::from_millis(timeout_ms), child.wait()) => {
                    match waited {
                        Ok(result) => WaitOutcome::Finished(result),
                        Err(_) => WaitOutcome::TimedOut,
                    }
                }
            }
        }
        None => match tokio::time::timeout(Duration::from_millis(timeout_ms), child.wait()).await {
            Ok(result) => WaitOutcome::Finished(result),
            Err(_) => WaitOutcome::TimedOut,
        },
    };
    let outcome_result: Result<(String, bool), ToolError> = match outcome {
        WaitOutcome::Finished(Ok(status)) => {
            let secs = started.elapsed().as_secs_f64();
            Ok(match status.code() {
                Some(0) => (format!("exit 0, {secs:.1}s"), false),
                Some(code) => (format!("exit {code}, {secs:.1}s"), true),
                None => (format!("killed by signal, {secs:.1}s"), true),
            })
        }
        WaitOutcome::Finished(Err(e)) => Err(ToolError::new(format!("failed to wait for command: {e}"))),
        WaitOutcome::TimedOut => {
            kill_process_tree(&mut child);
            // Reap the killed child, bounded so a stuck process cannot hang the agent.
            let _ = tokio::time::timeout(Duration::from_secs(5), child.wait()).await;
            Ok((format!("killed after {}s timeout", format_timeout_secs(timeout_ms)), true))
        }
        WaitOutcome::Cancelled => {
            kill_process_tree(&mut child);
            let _ = tokio::time::timeout(Duration::from_secs(5), child.wait()).await;
            let secs = started.elapsed().as_secs_f64();
            Ok((format!("cancelled after {secs:.1}s"), true))
        }
    };
    // Stop the proxy and wait for in-flight captures (the command has finished).
    if let Some(p) = proxy {
        p.shutdown().await;
    }
    let (status_label, is_error) = outcome_result?;

    let raw = read_output_file(&output_path);
    let body = truncate_middle(&raw, max_result_chars, &output_path);

    let mut content = body;
    if !content.is_empty() && !content.ends_with('\n') {
        content.push('\n');
    }
    content.push('[');
    content.push_str(&status_label);
    content.push_str("]\n");

    Ok(BashRun { content, status_label, is_error })
}

/// Build the platform shell command with stdio wired to the shared output file.
fn build_command(
    command: &str,
    cwd: &Path,
    out_file: &std::fs::File,
    proxy: Option<&TrafficProxy>,
) -> Result<Command, ToolError> {
    #[cfg(unix)]
    let mut cmd = {
        let mut cmd = Command::new("bash");
        cmd.arg("-lc").arg(command);
        // Own process group led by the shell so a timeout can kill the whole tree.
        cmd.process_group(0);
        cmd
    };
    #[cfg(windows)]
    let mut cmd = {
        let mut cmd = Command::new("cmd");
        cmd.arg("/C").arg(command);
        cmd
    };

    let stdout = out_file
        .try_clone()
        .map_err(|e| ToolError::new(format!("failed to clone output handle: {e}")))?;
    let stderr = out_file
        .try_clone()
        .map_err(|e| ToolError::new(format!("failed to clone output handle: {e}")))?;
    cmd.current_dir(cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::from(stdout))
        .stderr(Stdio::from(stderr));
    // Same environment policy on Unix and Windows (design doc §5.8).
    apply_env_filter(&mut cmd);
    // Per-command capture proxy env vars are injected after the env filter (never stripped).
    if let Some(proxy) = proxy {
        apply_proxy_env(&mut cmd, proxy);
    }
    Ok(cmd)
}

/// Whether an environment variable name looks sensitive (case-insensitive). Matches names
/// containing `KEY`, `SECRET`, `TOKEN`, `PASSWORD`, `PASSWD`, `CREDENTIAL`, `AUTH`,
/// `COOKIE`, `SESSION`, `DATABASE_URL`, `REDIS_URL` or `CONNECTION_STRING`, names ending in
/// `_PWD` / `_DSN` (e.g. `MYSQL_PWD`), and exact connection/proxy variables such as `DSN`
/// or `MONGO_URL`. `PATH`, `HOME`, `PWD`, `OXSY_MODEL` and `ANTHROPIC_BASE_URL` are kept.
pub fn is_sensitive_env_var(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    if SENSITIVE_ENV_MARKERS.iter().any(|marker| upper.contains(marker)) {
        return true;
    }
    if SENSITIVE_ENV_SUFFIXES.iter().any(|suffix| upper.ends_with(suffix)) {
        return true;
    }
    SENSITIVE_ENV_EXACT.iter().any(|exact| upper == *exact)
}

/// Whether a value of `OXSY_BASH_KEEP_ENV` disables the environment filter (only `1` does).
pub fn keep_env_requested(value: Option<&str>) -> bool {
    matches!(value.map(str::trim), Some("1"))
}

fn bash_keep_env() -> bool {
    let value = std::env::var(KEEP_ENV_VAR).ok();
    keep_env_requested(value.as_deref())
}

/// Configure the child process environment. By default the child gets a clean environment
/// (parent environment minus sensitive variables); with `OXSY_BASH_KEEP_ENV=1` the child
/// simply inherits the parent environment unchanged. Shared with skill shell embedding.
pub(crate) fn apply_env_filter(cmd: &mut Command) {
    if bash_keep_env() {
        return;
    }
    cmd.env_clear();
    for (name, value) in std::env::vars_os() {
        if name.to_str().is_some_and(is_sensitive_env_var) {
            continue;
        }
        cmd.env(name, value);
    }
}

/// Kill the child and every process it spawned. Shared with the hooks runner.
#[cfg(unix)]
pub(crate) fn kill_process_tree(child: &mut tokio::process::Child) {
    if let Some(pid) = child.id() {
        // The child called `process_group(0)`, so its process group id equals its pid.
        let pgid = nix::unistd::Pid::from_raw(pid as i32);
        let _ = nix::sys::signal::killpg(pgid, nix::sys::signal::Signal::SIGKILL);
    }
    // Fallback in case the process group is already gone or killpg failed.
    let _ = child.start_kill();
}

#[cfg(windows)]
pub(crate) fn kill_process_tree(child: &mut tokio::process::Child) {
    if let Some(pid) = child.id() {
        let _ = std::process::Command::new("taskkill")
            .args(["/PID", &pid.to_string(), "/T", "/F"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    let _ = child.start_kill();
}

/// Format a timeout in milliseconds as a short seconds string: `120` → `120`, `300` → `0.3`.
fn format_timeout_secs(ms: u64) -> String {
    if ms % 1_000 == 0 {
        (ms / 1_000).to_string()
    } else if ms % 100 == 0 {
        format!("{:.1}", ms as f64 / 1_000.0)
    } else {
        format!("{:.2}", ms as f64 / 1_000.0)
    }
}

/// Read the persisted output. Files larger than `MAX_FULL_READ_BYTES` are read as head and
/// tail chunks only, so a runaway command cannot exhaust memory.
fn read_output_file(path: &Path) -> String {
    let len = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    if len <= MAX_FULL_READ_BYTES {
        return std::fs::read(path)
            .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
            .unwrap_or_default();
    }

    let mut file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(_) => return String::new(),
    };
    let mut head = vec![0u8; EDGE_READ_BYTES as usize];
    let head_read = file.read(&mut head).unwrap_or(0);
    head.truncate(head_read);

    let tail_start = len.saturating_sub(EDGE_READ_BYTES);
    let mut tail = Vec::with_capacity(EDGE_READ_BYTES as usize);
    if file.seek(SeekFrom::Start(tail_start)).is_ok() && file.read_to_end(&mut tail).is_ok() {
        if tail.len() as u64 > EDGE_READ_BYTES {
            let cut = tail.len() - EDGE_READ_BYTES as usize;
            tail.drain(..cut);
        }
    }

    let head = String::from_utf8_lossy(&head).into_owned();
    let tail = String::from_utf8_lossy(&tail).into_owned();
    format!(
        "{head}\n…[preview truncated: file is {len} bytes; full output: {}]…\n{tail}",
        path.display()
    )
}

/// Keep the head and tail of `text` when it has more than `max_chars` characters, inserting
/// `\n…[N chars truncated; full output: <path>]…\n` in the middle. `max_chars == 0` disables
/// truncation.
pub fn truncate_middle(text: &str, max_chars: usize, full_path: &Path) -> String {
    if max_chars == 0 {
        return text.to_string();
    }
    let total = text.chars().count();
    if total <= max_chars {
        return text.to_string();
    }
    let head_len = max_chars / 2;
    let tail_len = max_chars - head_len;
    let omitted = total - head_len - tail_len;

    let mut out = String::new();
    out.extend(text.chars().take(head_len));
    out.push_str(&format!(
        "\n…[{omitted} chars truncated; full output: {}]…\n",
        full_path.display()
    ));
    out.extend(text.chars().skip(total - tail_len));
    out
}

/// Collapse whitespace/newlines in a command to a single line and shorten it for display.
fn summarize_command(command: &str) -> String {
    let collapsed: String = command.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.chars().count() <= SUMMARY_COMMAND_MAX_CHARS {
        return collapsed;
    }
    let mut short: String = collapsed.chars().take(SUMMARY_COMMAND_MAX_CHARS - 1).collect();
    short.push('…');
    short
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::path::PathBuf;

    struct TestDir(PathBuf);

    impl TestDir {
        fn new() -> Self {
            let dir = std::env::temp_dir().join(format!("oxsy-bash-test-{}", Uuid::new_v4()));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
        fn path(&self) -> &Path {
            &self.0
        }
        fn ctx(&self, timeout_ms: u64, max_chars: usize) -> ToolContext {
            ToolContext {
                caller_id: None,
                session_id: None,
                project_id: None,
                cwd: self.0.clone(),
                bash_timeout_ms: timeout_ms,
                max_result_size_chars: max_chars,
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

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn foreground_bash_is_interrupted_by_the_cancel_flag() {
        use crate::agents::runtime::ParentAgentState;
        let dir = TestDir::new();
        let flag = Arc::new(AtomicBool::new(false));
        let provider: Arc<dyn crate::providers::LlmProvider> =
            Arc::new(crate::agents::testing::ScriptedProvider::new(Vec::new()));
        let mut parent = crate::agents::testing::parent_context(
            provider,
            crate::tools::registry::ToolRegistry::new(),
            dir.path(),
            crate::agents::registry::AgentRegistry::with_user_dir(dir.path(), None),
        );
        parent.cancel_flag = Some(Arc::clone(&flag));
        let mut ctx = dir.ctx(30_000, 30_000);
        ctx.parent_agent = Some(Arc::new(ParentAgentState::from_context(&parent)));

        let trigger = Arc::clone(&flag);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(150)).await;
            trigger.store(true, Ordering::SeqCst);
        });
        let started = Instant::now();
        let result = BashTool::new()
            .call(json!({"command": "sleep 10"}), &ctx)
            .await
            .expect("cancelled bash returns a result, not an infrastructure error");
        assert!(started.elapsed() < Duration::from_secs(3), "cancel must interrupt promptly");
        assert!(result.is_error);
        assert!(result.content.contains("[cancelled after "), "content: {}", result.content);
        let summary = result.summary.unwrap_or_default();
        assert!(summary.contains("cancelled after "), "summary: {summary}");
    }

    #[tokio::test]
    async fn echo_returns_output_exit_zero_and_persists_file() {
        let dir = TestDir::new();
        let ctx = dir.ctx(5_000, 30_000);
        let result = BashTool::new()
            .call(json!({"command": "echo hello-0xsy"}), &ctx)
            .await
            .unwrap();

        assert!(!result.is_error);
        assert!(result.content.contains("hello-0xsy"), "content: {}", result.content);
        assert!(result.content.starts_with("hello-0xsy\n"), "content: {}", result.content);
        assert!(result.content.trim_end().ends_with("s]"), "content: {}", result.content);
        assert!(result.content.contains("[exit 0, "), "content: {}", result.content);
        let summary = result.summary.expect("bash results carry a summary");
        assert!(summary.starts_with("echo hello-0xsy → exit 0, "), "summary: {summary}");

        let files: Vec<_> = std::fs::read_dir(dir.path().join("tool-output"))
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        assert_eq!(files.len(), 1);
        assert!(files[0].extension().is_some_and(|e| e == "txt"));
        let raw = std::fs::read_to_string(&files[0]).unwrap();
        assert_eq!(raw, "hello-0xsy\n");
    }

    #[tokio::test]
    async fn nonzero_exit_is_an_error_with_status_footer() {
        let dir = TestDir::new();
        let ctx = dir.ctx(5_000, 30_000);
        let result = BashTool::new()
            .call(json!({"command": "echo oops; exit 3"}), &ctx)
            .await
            .unwrap();
        assert!(result.is_error);
        assert!(result.content.contains("oops"));
        assert!(result.content.contains("[exit 3, "), "content: {}", result.content);
        assert!(result.summary.unwrap().contains("exit 3"));
    }

    #[tokio::test]
    async fn stderr_is_merged_into_output() {
        let dir = TestDir::new();
        let ctx = dir.ctx(5_000, 30_000);
        let result = BashTool::new()
            .call(json!({"command": "echo out-line; echo err-line >&2"}), &ctx)
            .await
            .unwrap();
        assert!(result.content.contains("out-line"));
        assert!(result.content.contains("err-line"));
        assert!(!result.is_error);
    }

    #[tokio::test]
    async fn timeout_kills_whole_process_group_quickly() {
        let dir = TestDir::new();
        let marker = dir.path().join("leaked.txt");
        // The background subshell would write `marker` after 1s if it survived the kill.
        let command = format!("(sleep 1; echo leaked > '{}') & sleep 5", marker.display());
        let ctx = dir.ctx(300, 30_000);

        let started = Instant::now();
        let result = BashTool::new()
            .call(json!({"command": command}), &ctx)
            .await
            .unwrap();
        let elapsed = started.elapsed();

        assert!(elapsed < Duration::from_secs(2), "timeout took too long: {elapsed:?}");
        assert!(result.is_error);
        assert!(
            result.content.contains("[killed after 0.3s timeout]"),
            "content: {}",
            result.content
        );
        assert!(result.summary.unwrap().contains("killed after 0.3s timeout"));

        // Wait past the point where the orphaned subshell would have written the marker.
        tokio::time::sleep(Duration::from_millis(1_300)).await;
        assert!(!marker.exists(), "background process survived the process-group kill");
    }

    #[tokio::test]
    async fn model_timeout_is_clamped_to_minimum() {
        let dir = TestDir::new();
        let ctx = dir.ctx(5_000, 30_000);
        // timeout_ms below 1000 ms is clamped up to 1000 ms, so `sleep 0.2` still finishes.
        let result = BashTool::new()
            .call(json!({"command": "sleep 0.2; echo done", "timeout_ms": 1}), &ctx)
            .await
            .unwrap();
        assert!(!result.is_error, "content: {}", result.content);
        assert!(result.content.contains("done"));
    }

    #[tokio::test]
    async fn long_output_is_truncated_in_the_middle_with_marker() {
        let dir = TestDir::new();
        let ctx = dir.ctx(10_000, 200);
        let result = BashTool::new()
            .call(json!({"command": "seq 1 5000"}), &ctx)
            .await
            .unwrap();

        assert!(!result.is_error);
        assert!(result.content.contains("chars truncated; full output: "), "content: {}", result.content);
        let out_dir = dir.path().join("tool-output");
        assert!(
            result.content.contains(&out_dir.display().to_string()),
            "marker should point into {}: {}",
            out_dir.display(),
            result.content
        );
        // The status footer is appended after the truncated body and stays visible.
        assert!(result.content.trim_end().ends_with("s]"));
        assert!(result.content.contains("[exit 0, "));
        // Head keeps the beginning and tail keeps the end of the command output.
        assert!(result.content.starts_with("1\n2\n3\n"), "content: {}", result.content);
        assert!(result.content.contains("\n5000\n[exit 0, "), "content: {}", result.content);
    }

    #[test]
    fn truncate_middle_keeps_head_tail_and_reports_exact_count() {
        // 100 chars: a b c ... (repeating alphabet)
        let text: String = (0..100).map(|i| char::from(b'a' + (i % 26) as u8)).collect();
        let head: String = text.chars().take(10).collect();
        let tail: String = text.chars().skip(90).collect();
        let out = truncate_middle(&text, 20, Path::new("/tmp/full.txt"));
        assert_eq!(
            out,
            format!("{head}\n…[80 chars truncated; full output: /tmp/full.txt]…\n{tail}")
        );
    }

    #[test]
    fn truncate_middle_is_char_based_and_noop_when_fits() {
        let text = "中".repeat(30);
        let out = truncate_middle(&text, 10, Path::new("/tmp/中.txt"));
        assert!(out.starts_with(&"中".repeat(5)));
        assert!(out.ends_with(&"中".repeat(5)));
        assert!(out.contains("…[20 chars truncated; full output: /tmp/中.txt]…"));

        assert_eq!(truncate_middle("short", 20, Path::new("/tmp/x")), "short");
        assert_eq!(truncate_middle("short", 5, Path::new("/tmp/x")), "short");
        // 0 disables truncation.
        assert_eq!(truncate_middle(&text, 0, Path::new("/tmp/x")), text);
    }

    #[test]
    fn timeout_seconds_are_formatted_compactly() {
        assert_eq!(format_timeout_secs(120_000), "120");
        assert_eq!(format_timeout_secs(300), "0.3");
        assert_eq!(format_timeout_secs(1_500), "1.5");
        assert_eq!(format_timeout_secs(250), "0.25");
    }

    #[test]
    fn command_summary_collapses_whitespace_and_shortens() {
        assert_eq!(summarize_command("echo   hi\n  there"), "echo hi there");
        let long = "x".repeat(200);
        let short = summarize_command(&long);
        assert_eq!(short.chars().count(), SUMMARY_COMMAND_MAX_CHARS);
        assert!(short.ends_with('…'));
    }

    #[test]
    fn schema_exposes_expected_fields() {
        let schema = BashTool::new().input_schema();
        let json = serde_json::to_string(&schema).unwrap();
        assert!(schema["properties"]["command"].is_object(), "{json}");
        assert!(schema["properties"]["timeout_ms"].is_object(), "{json}");
        assert!(schema["properties"]["description"].is_object(), "{json}");
        assert!(schema["properties"]["run_in_background"].is_object(), "{json}");
        assert_eq!(schema["required"], json!(["command"]), "{json}");
        assert!(schema.get("$schema").is_none(), "{json}");
        assert!(schema.get("title").is_none(), "{json}");
    }

    // ---------- environment filtering (design doc §5.8) ----------

    /// Serializes the tests that mutate process-wide environment variables.
    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// Sets test-only environment variables and removes them again on drop.
    struct EnvGuard {
        names: Vec<&'static str>,
    }

    impl EnvGuard {
        fn set(pairs: &[(&'static str, &str)]) -> Self {
            for (name, value) in pairs {
                // SAFETY: every test that mutates the process environment holds ENV_LOCK for
                // its whole duration, and the names are test-only (`OXSY_TEST_*`).
                unsafe { std::env::set_var(name, value) };
            }
            Self { names: pairs.iter().map(|(name, _)| *name).collect() }
        }
    }

    impl Drop for EnvGuard {
        fn drop(&mut self) {
            for name in &self.names {
                // SAFETY: see EnvGuard::set.
                unsafe { std::env::remove_var(name) };
            }
        }
    }

    #[test]
    fn sensitive_env_var_names_are_detected_case_insensitively() {
        for name in [
            "ANTHROPIC_API_KEY",
            "api_key",
            "OPENAI_API_KEY",
            "MY_SECRET",
            "secret_value",
            "GITHUB_TOKEN",
            "MyToken",
            "TOKEN",
            "MONKEY",
            "keyboard",
            "SECRETS",
            "DB_PASSWORD",
            "MYSQL_PASSWD",
            "PGPASSWORD",
            "MYSQL_PWD",
            "DATABASE_URL",
            "REDIS_URL",
            "AWS_CREDENTIALS",
            "GOOGLE_APPLICATION_CREDENTIALS",
            "BASIC_AUTH",
            "SESSION_COOKIE",
            "DSN",
            "MONGO_URL",
            "SOME_API_CONNECTION_STRING",
        ] {
            assert!(is_sensitive_env_var(name), "{name} should be treated as sensitive");
        }
        for name in [
            "PATH",
            "HOME",
            "PWD",
            "OLDPWD",
            "OXSY_MODEL",
            "OXSY_BASH_KEEP_ENV",
            "ANTHROPIC_BASE_URL",
            "LANG",
            "TERM",
        ] {
            assert!(!is_sensitive_env_var(name), "{name} should be kept");
        }
    }

    #[test]
    fn keep_env_flag_is_strict() {
        assert!(keep_env_requested(Some("1")));
        assert!(keep_env_requested(Some(" 1 ")));
        assert!(!keep_env_requested(Some("0")));
        assert!(!keep_env_requested(Some("true")));
        assert!(!keep_env_requested(Some("")));
        assert!(!keep_env_requested(None));
    }

    #[tokio::test]
    async fn sensitive_env_vars_are_stripped_from_child_process() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let secret_value = "oxsy-test-secret-value-9f3a";
        let plain_value = "oxsy-test-plain-value-7c2d";
        let _guard = EnvGuard::set(&[
            ("OXSY_TEST_SECRET_X", secret_value),
            ("OXSY_TEST_API_KEY", secret_value),
            ("OXSY_TEST_PLAIN_VAR", plain_value),
        ]);

        let dir = TestDir::new();
        let ctx = dir.ctx(5_000, 30_000);
        let result = BashTool::new()
            .call(
                json!({
                    "command": "printf 'plain=%s\\n' \"$OXSY_TEST_PLAIN_VAR\"; printenv OXSY_TEST_SECRET_X; echo \"secret_status=$?\"; printenv OXSY_TEST_API_KEY; echo \"api_key_status=$?\"; env"
                }),
                &ctx,
            )
            .await
            .unwrap();

        assert!(!result.is_error, "content: {}", result.content);
        assert!(
            result.content.contains(&format!("plain={plain_value}")),
            "non-sensitive variable should pass through: {}",
            result.content
        );
        assert!(result.content.contains("secret_status=1"), "content: {}", result.content);
        assert!(result.content.contains("api_key_status=1"), "content: {}", result.content);
        assert!(!result.content.contains(secret_value), "secret leaked: {}", result.content);
        assert!(!result.content.contains("OXSY_TEST_SECRET_X="), "content: {}", result.content);
        assert!(!result.content.contains("OXSY_TEST_API_KEY="), "content: {}", result.content);
        assert!(!result.content.contains("ANTHROPIC_API_KEY="), "content: {}", result.content);
    }

    #[tokio::test]
    async fn keep_env_flag_passes_environment_through() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let secret_value = "oxsy-test-kept-secret-5b1e";
        let _guard = EnvGuard::set(&[("OXSY_TEST_SECRET_KEEP", secret_value), (KEEP_ENV_VAR, "1")]);

        let dir = TestDir::new();
        let ctx = dir.ctx(5_000, 30_000);
        let result = BashTool::new()
            .call(json!({"command": "printenv OXSY_TEST_SECRET_KEEP"}), &ctx)
            .await
            .unwrap();
        assert!(!result.is_error, "content: {}", result.content);
        assert!(result.content.contains(secret_value), "content: {}", result.content);
    }

    #[tokio::test]
    async fn run_in_background_requires_task_registry_and_false_stays_sync() {
        let dir = TestDir::new();
        let ctx = dir.ctx(5_000, 30_000);
        assert!(ctx.tasks.is_none());
        let err = BashTool::new()
            .call(json!({"command": "echo hi", "run_in_background": true}), &ctx)
            .await
            .unwrap_err();
        assert!(err.message.contains("task registry"), "{}", err.message);

        // Explicit run_in_background=false keeps the synchronous code path working.
        let result = BashTool::new()
            .call(json!({"command": "echo sync-still", "run_in_background": false}), &ctx)
            .await
            .unwrap();
        assert!(!result.is_error);
        assert!(result.content.contains("sync-still"));
    }

    /// Local HTTP upstream for capture-proxy tests: always 200 HTML.
    #[cfg(unix)]
    async fn start_proxy_upstream() -> std::net::SocketAddr {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let _ = stream.read(&mut buf).await;
                    let body = "<html><body>captured-by-bash-proxy</body></html>";
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                });
            }
        });
        addr
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn bash_command_traffic_is_captured_by_the_per_command_proxy() {
        use crate::traffic::{TrafficConfig, TrafficFilter, TrafficState, TrafficStore};
        let upstream = start_proxy_upstream().await;
        let store = Arc::new(TrafficStore::new(TrafficConfig::default()));
        let dir = TestDir::new();
        let mut ctx = dir.ctx(10_000, 30_000);
        ctx.caller_id = Some("agent-t".to_string());
        ctx.session_id = Some("sess-bash".to_string());
        ctx.project_id = Some("proj-bash".to_string());
        ctx.traffic = Some(Arc::clone(&store));

        let url = format!("http://{upstream}/from-bash");
        let result = BashTool::new()
            .call(json!({"command": format!("curl -s {url}")}), &ctx)
            .await
            .unwrap();
        assert!(!result.is_error, "content: {}", result.content);
        assert!(
            result.content.contains("captured-by-bash-proxy"),
            "content: {}",
            result.content
        );

        let rows = store.query(&TrafficFilter::default());
        assert_eq!(rows.len(), 1, "one proxied request recorded: {rows:?}");
        let s = &rows[0];
        assert_eq!(s.source, "agent");
        assert_eq!(s.owner.as_deref(), Some("agent-t:bash-proxy"));
        assert_eq!(s.session_id.as_deref(), Some("sess-bash"));
        assert_eq!(s.project_id.as_deref(), Some("proj-bash"));
        assert_eq!(s.method, "GET");
        assert_eq!(s.url, url);
        assert_eq!(s.status, Some(200));
        assert_eq!(s.resource_type.as_deref(), Some("Document"));
        assert_eq!(s.state, TrafficState::Complete);

        // Without a traffic store (CLI-like context) the command still works and records nothing.
        let plain_ctx = dir.ctx(10_000, 30_000);
        let plain = BashTool::new()
            .call(json!({"command": format!("curl -s http://{upstream}/no-store")}), &plain_ctx)
            .await
            .unwrap();
        assert!(!plain.is_error, "content: {}", plain.content);
        assert!(plain.content.contains("captured-by-bash-proxy"));
        assert_eq!(
            store.query(&TrafficFilter::default()).len(),
            1,
            "context without a traffic store must not capture"
        );
    }

    #[tokio::test]
    async fn bash_scope_gate_blocks_out_of_scope_urls_foreground_and_background() {
        use crate::scope::ScopePolicy;
        use crate::tools::contract::tool_ctx_with_test_scope;

        let dir = TestDir::new();
        let ctx = tool_ctx_with_test_scope(
            dir.ctx(10_000, 30_000),
            ScopePolicy {
                domains: vec!["allowed.example".into()],
                ..ScopePolicy::default()
            },
        );

        for input in [
            json!({"command": "curl -sS https://evil.example/x"}),
            json!({"command": "curl -sS https://evil.example/x", "run_in_background": true}),
        ] {
            let result = BashTool::new().call(input, &ctx).await.unwrap();
            assert!(result.is_error, "{}", result.content);
            assert!(result.content.contains("blocked by project scope"), "{}", result.content);
            assert!(result.content.contains("out of scope: host `evil.example`"), "{}", result.content);
            assert_eq!(result.summary.as_deref(), Some("bash: out of scope"));
        }

        // In-scope URL is allowed through the gate and executes normally.
        let ok = BashTool::new()
            .call(json!({"command": "echo https://allowed.example/a"}), &ctx)
            .await
            .unwrap();
        assert!(!ok.is_error, "{}", ok.content);
        assert!(ok.content.contains("https://allowed.example/a"), "{}", ok.content);

        // `--noproxy` would bypass the scope proxy, so it is rejected when scope is enforced
        // (BUG-07).
        let denied = BashTool::new()
            .call(json!({"command": "echo --noproxy https://evil.example"}), &ctx)
            .await
            .unwrap();
        assert!(denied.is_error, "{}", denied.content);

        // The capture proxy handle built from the tool context carries the same scope.
        let store = Arc::new(crate::traffic::TrafficStore::new(crate::traffic::TrafficConfig::default()));
        let mut traffic_ctx = ctx.clone();
        traffic_ctx.traffic = Some(store);
        let handle = shell_traffic_from_ctx(&traffic_ctx).expect("traffic handle");
        assert_eq!(
            handle.config.scope.as_ref().map(|s| s.domains.clone()),
            Some(vec!["allowed.example".to_string()])
        );
    }
}
