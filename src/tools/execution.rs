//! Unified tool execution pipeline (design doc §5.3).
//!
//! [`execute_tool`] runs one `tool_use` block through the fixed pipeline:
//!
//! 1. look up the tool (unknown tool -> `<tool_use_error>Unknown tool: ...</tool_use_error>`);
//! 2. [`Tool::validate_input`] (error -> `<tool_use_error>...</tool_use_error>`);
//! 3. `PreToolUse` hooks (blocking -> `Execution stopped by PreToolUse hook: <reason>`,
//!    additional context -> `<hook>...</hook>` attached to the result);
//! 4. permissions: rules + [`Tool::check_permissions`] + mode + prompter
//!    ([`PermissionChecker::evaluate`]);
//! 5. [`Tool::call`] (a returned `Err` becomes `<tool_use_error>...</tool_use_error>`);
//! 6. `PostToolUse` / `PostToolUseFailure` hooks (blocking marks the result as an error and
//!    appends the reason; additional context is attached);
//! 7. result budget: `limit = min(tool.max_result_size_chars(), ctx.max_result_size_chars)`
//!    (0 = unlimited); when the content exceeds the limit, the full content is persisted to
//!    `<tool_output_dir>/tool-results/<uuid>.txt` and the head/tail are returned with a
//!    `\n…[N chars truncated; full output: <path>]…\n` marker.

use crate::hooks::{HookOutcome, HookRunner};
use crate::permissions::{
    PermissionChecker, PermissionDecision, PermissionEvaluation, PermissionPrompter,
};
use crate::tools::bash::truncate_middle;
use crate::tools::contract::{Tool, ToolContext, ToolImage};
use crate::tools::registry::ToolRegistry;
use anthropic::types::messages::ToolUseBlock;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;
use uuid::Uuid;

/// Maximum accepted size of one image's base64 payload (~4 MB). Larger images are dropped
/// and a note is appended to the text result instead of blowing up the request/history.
pub const MAX_TOOL_IMAGE_BASE64_BYTES: usize = 4 * 1024 * 1024;
/// Maximum number of inline images kept in one tool result. A malicious MCP server returning
/// many multi-megabyte images would otherwise build a huge request body (e.g. 100 × 3.9 MB).
pub const MAX_TOOL_IMAGES_PER_RESULT: usize = 10;
/// Maximum total base64 payload size of all inline images kept in one tool result (~16 MB).
pub const MAX_TOOL_IMAGES_TOTAL_BASE64_BYTES: usize = 16 * 1024 * 1024;

/// Everything one tool call needs from the agent context: the tool context (cwd, timeouts,
/// result budget, output dir) plus the permission and hook policy.
///
/// Cheap to clone into concurrent tasks (`Arc`s + small paths).
#[derive(Clone)]
pub struct ToolExecutionEnv {
    pub tool_ctx: ToolContext,
    /// Rules + mode checker. Engagement mode (SRC red line) is read from
    /// `tool_ctx.engagement_mode()` (the parent-agent snapshot attached per call) so it flows
    /// through this environment into the checker (BUG-32).
    pub permissions: Arc<PermissionChecker>,
    /// Per-context run-scoped allow rules (inline skill `allowed-tools`); not shared with children.
    pub skill_allow_rules: Arc<Vec<crate::permissions::PermissionRule>>,
    pub prompter: Arc<dyn PermissionPrompter>,
    pub hooks: Arc<HookRunner>,
}

/// Result of running one `tool_use` block through the pipeline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolExecutionOutcome {
    /// Text sent back to the model as the `tool_result` content.
    pub content: String,
    /// Whether the `tool_result` block is flagged as an error.
    pub is_error: bool,
    /// One-line activity summary for the CLI.
    pub summary: String,
    /// Wall-clock duration of the whole pipeline for this call.
    pub duration_ms: u64,
    /// Inline images attached to the `tool_result` (multimodal results).
    pub images: Vec<ToolImage>,
}

/// Execute one `tool_use` block through the full pipeline. Never returns `Err`: every failure
/// becomes an error outcome the model can see and recover from.
pub async fn execute_tool(
    block: &ToolUseBlock,
    tools: &ToolRegistry,
    env: &ToolExecutionEnv,
) -> ToolExecutionOutcome {
    let started = Instant::now();
    let mut outcome = execute_tool_inner(block, tools, env).await;
    outcome.duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let log_context = crate::logs::LogContext::from_tool_ctx(&env.tool_ctx);
    let error_text = outcome.is_error.then_some(outcome.content.as_str());
    crate::logs::log_tool_call(
        &log_context,
        &block.name,
        &block.input,
        &outcome.summary,
        outcome.duration_ms,
        !outcome.is_error,
        error_text,
    );
    outcome
}

fn error_outcome(content: impl Into<String>, summary: impl Into<String>) -> ToolExecutionOutcome {
    ToolExecutionOutcome {
        content: content.into(),
        is_error: true,
        summary: summary.into(),
        duration_ms: 0,
        images: Vec::new(),
    }
}

async fn execute_tool_inner(
    block: &ToolUseBlock,
    tools: &ToolRegistry,
    env: &ToolExecutionEnv,
) -> ToolExecutionOutcome {
    let tool_ctx = &env.tool_ctx;

    // 1. Look up the tool.
    let Some(tool): Option<Arc<dyn Tool>> = tools.get(&block.name) else {
        return error_outcome(
            format!("<tool_use_error>Unknown tool: {}</tool_use_error>", block.name),
            format!("unknown tool: {}", block.name),
        );
    };
    let tool_name = tool.name().to_string();

    // 2. Input validation.
    if let Err(message) = tool.validate_input(&block.input, tool_ctx) {
        let msg = one_line(&message);
        return error_outcome(
            format!("<tool_use_error>{msg}</tool_use_error>"),
            format!("error: {msg}"),
        );
    }

    // 3. PreToolUse hooks.
    let pre = env.hooks.run_pre_tool_use(&tool_name, &block.input, &tool_ctx.cwd).await;
    let mut extra_context = pre.additional_context;
    if let Some(reason) = pre.blocking {
        let reason = reason.trim().to_string();
        return error_outcome(
            format!("Execution stopped by PreToolUse hook: {reason}"),
            format!("blocked by PreToolUse hook: {}", one_line(&reason)),
        );
    }

    // 4. Permissions (deny rules -> ask rules -> allow rules -> tool check -> mode). `Ask`
    //    decisions are resolved through the prompter's async method so waiting for a user
    //    never blocks a Tokio worker thread (sync prompters run on the blocking pool).
    let permission = match env.permissions.evaluate_request_with_allow(
        tool.as_ref(),
        &block.input,
        tool_ctx,
        &env.skill_allow_rules,
    ) {
        PermissionEvaluation::Allow => PermissionDecision::Allow,
        PermissionEvaluation::Deny(reason) => PermissionDecision::Deny(reason),
        PermissionEvaluation::Ask(request) => {
            let request_tool = request.tool_name.clone();
            let request_reason = request.reason.clone();
            let prompter = Arc::clone(&env.prompter);
            match prompter.decide_async(request).await {
                PermissionDecision::Allow => PermissionDecision::Allow,
                PermissionDecision::Deny(reason) => PermissionDecision::Deny(reason),
                PermissionDecision::Ask(_) => PermissionDecision::Deny(format!(
                    "permission required for {request_tool}; denied: {}",
                    one_line(&request_reason)
                )),
            }
        }
    };
    match permission {
        PermissionDecision::Allow => {}
        PermissionDecision::Deny(reason) => {
            let reason = reason.trim().to_string();
            let summary = format!("denied: {}", one_line(&reason));
            return error_outcome(reason, summary);
        }
        PermissionDecision::Ask(reason) => {
            // Defensive: the checker routes every Ask through the prompter (or dontAsk); a
            // leftover Ask is treated as a denial rather than silently allowing the call.
            let reason = format!("permission required for {tool_name}; denied: {}", one_line(&reason));
            let summary = format!("denied: {}", one_line(&reason));
            return error_outcome(reason, summary);
        }
    }

    // 5. Execute the tool.
    let (mut content, mut is_error, mut summary, mut images) =
        match tool.call(block.input.clone(), tool_ctx).await {
            Ok(result) => {
                let summary = result.summary.unwrap_or_else(|| {
                    if result.is_error { "error".to_string() } else { "ok".to_string() }
                });
                (result.content, result.is_error, summary, result.images)
            }
            Err(err) => {
                let msg = one_line(&err.to_string());
                (
                    format!("<tool_use_error>{msg}</tool_use_error>"),
                    true,
                    format!("error: {msg}"),
                    Vec::new(),
                )
            }
        };

    // 6. PostToolUse / PostToolUseFailure hooks.
    let (event_name, post) = if is_error {
        (
            "PostToolUseFailure",
            env.hooks
                .run_post_tool_use_failure(&tool_name, &block.input, &tool_ctx.cwd, &content)
                .await,
        )
    } else {
        (
            "PostToolUse",
            env.hooks
                .run_post_tool_use(&tool_name, &block.input, &tool_ctx.cwd, &content, is_error)
                .await,
        )
    };
    apply_post_hooks(&mut content, &mut is_error, &mut summary, event_name, post, &mut extra_context);
    attach_additional_context(&mut content, &extra_context);

    // 7. Result budget (text only; images are capped separately, not persisted/truncated).
    let limit = effective_result_limit(tool.max_result_size_chars(), tool_ctx.max_result_size_chars);
    content = apply_result_budget(content, limit, tool_ctx).await;
    images = enforce_image_limits(images, &mut content);

    ToolExecutionOutcome { content, is_error, summary, duration_ms: 0, images }
}

/// Enforce per-image, per-result count and total-size limits on inline images. Omitted
/// images are reported in the text result so the model knows why they are missing.
fn enforce_image_limits(images: Vec<ToolImage>, content: &mut String) -> Vec<ToolImage> {
    let mut kept = Vec::with_capacity(images.len().min(MAX_TOOL_IMAGES_PER_RESULT));
    let mut omitted_large = 0usize;
    let mut omitted_count = 0usize;
    let mut omitted_total = 0usize;
    let mut total_bytes = 0usize;
    for image in images {
        if image.data_base64.len() > MAX_TOOL_IMAGE_BASE64_BYTES {
            omitted_large += 1;
            continue;
        }
        if kept.len() >= MAX_TOOL_IMAGES_PER_RESULT {
            omitted_count += 1;
            continue;
        }
        if total_bytes.saturating_add(image.data_base64.len()) > MAX_TOOL_IMAGES_TOTAL_BASE64_BYTES {
            omitted_total += 1;
            continue;
        }
        total_bytes += image.data_base64.len();
        kept.push(image);
    }
    let mut notes: Vec<String> = Vec::new();
    if omitted_large > 0 {
        notes.push(format!(
            "[{omitted_large} image(s) too large and omitted: 图片过大已省略]"
        ));
    }
    if omitted_count > 0 {
        notes.push(format!(
            "[{omitted_count} image(s) omitted: per-result image limit of {MAX_TOOL_IMAGES_PER_RESULT} reached]"
        ));
    }
    if omitted_total > 0 {
        notes.push(format!(
            "[{omitted_total} image(s) omitted: total inline image size limit reached]"
        ));
    }
    for note in notes {
        if !content.is_empty() && !content.ends_with('\n') {
            content.push('\n');
        }
        content.push_str(&note);
    }
    kept
}

/// Apply a PostToolUse / PostToolUseFailure outcome to the tool result.
fn apply_post_hooks(
    content: &mut String,
    is_error: &mut bool,
    summary: &mut String,
    event_name: &str,
    post: HookOutcome,
    extra_context: &mut Vec<String>,
) {
    extra_context.extend(post.additional_context);
    if let Some(reason) = post.blocking {
        let reason = reason.trim();
        *is_error = true;
        if !content.is_empty() && !content.ends_with('\n') {
            content.push('\n');
        }
        content.push_str(&format!("{event_name} hook blocked: {reason}"));
        *summary = format!("blocked by {event_name} hook: {}", one_line(reason));
    }
}

/// Attach hook-provided context to a tool result as `<hook>...</hook>` blocks.
fn attach_additional_context(content: &mut String, contexts: &[String]) {
    for context in contexts {
        let text = context.trim();
        if text.is_empty() {
            continue;
        }
        if !content.is_empty() && !content.ends_with('\n') {
            content.push('\n');
        }
        content.push_str("<hook>");
        content.push_str(text);
        content.push_str("</hook>\n");
    }
}

/// Combine the tool's own limit with the context limit (0 means unlimited on either side).
fn effective_result_limit(tool_limit: usize, ctx_limit: usize) -> usize {
    match (tool_limit, ctx_limit) {
        (0, 0) => 0,
        (0, ctx_limit) => ctx_limit,
        (tool_limit, 0) => tool_limit,
        (tool_limit, ctx_limit) => tool_limit.min(ctx_limit),
    }
}

/// Minimum interval between background TTL sweeps of stale per-session tool-result directories.
const STALE_TOOL_RESULTS_PRUNE_INTERVAL_SECS: u64 = 3600;

/// The session-scoped tool-results directory (`<session_dir>/tool-results/<session_id>`) when
/// `tool_ctx.tool_output_dir` was built that way (BUG-53). Legacy/overridden directories return
/// `None` and keep the historical `<tool_output_dir>/tool-results/` layout.
fn session_scoped_results_dir(tool_ctx: &ToolContext) -> Option<PathBuf> {
    let dir = &tool_ctx.tool_output_dir;
    let session_id = tool_ctx.session_id.as_deref().filter(|id| !id.is_empty())?;
    if dir.file_name().and_then(|name| name.to_str()) != Some(session_id) {
        return None;
    }
    let parent = dir.parent()?;
    if parent.file_name().and_then(|name| name.to_str())
        != Some(crate::session::TOOL_RESULTS_DIR_NAME)
    {
        return None;
    }
    Some(dir.clone())
}

/// Best-effort, throttled TTL sweep of stale sibling session tool-result directories under
/// `<session_dir>/tool-results/` (BUG-53).
fn maybe_prune_stale_session_tool_results(results_dir: &std::path::Path) {
    use std::sync::atomic::{AtomicU64, Ordering};
    static LAST_PRUNE_UNIX_SECS: AtomicU64 = AtomicU64::new(0);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0);
    let last = LAST_PRUNE_UNIX_SECS.load(Ordering::Relaxed);
    if now.saturating_sub(last) < STALE_TOOL_RESULTS_PRUNE_INTERVAL_SECS {
        return;
    }
    if LAST_PRUNE_UNIX_SECS
        .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
        .is_err()
    {
        return;
    }
    let Some(session_dir) = results_dir
        .parent()
        .and_then(|parent| {
            (parent.file_name().and_then(|name| name.to_str())
                == Some(crate::session::TOOL_RESULTS_DIR_NAME))
            .then(|| parent.parent())
            .flatten()
        })
        .map(std::path::Path::to_path_buf)
    else {
        return;
    };
    let Ok(handle) = tokio::runtime::Handle::try_current() else {
        return;
    };
    handle.spawn_blocking(move || {
        let removed = crate::session::prune_stale_tool_results(
            &session_dir,
            crate::session::STALE_TOOL_RESULTS_TTL,
        );
        if removed > 0 {
            tracing::debug!(removed, "pruned stale session tool-result files");
        }
    });
}

/// Enforce the result budget: when `content` exceeds `limit` characters (0 = unlimited) the
/// full text is persisted under the per-session tool-results directory
/// (`<session_dir>/tool-results/<session_id>/<uuid>.txt`) or, for legacy/standalone contexts
/// without a session-scoped directory, `<tool_output_dir>/tool-results/<uuid>.txt`, and the
/// head/tail are returned with a truncation marker pointing at the saved file.
///
/// BUG-53: never falls back to the shared system temp directory (`/tmp`); if persistence fails
/// the result is truncated in-memory without a file path.
async fn apply_result_budget(content: String, limit: usize, tool_ctx: &ToolContext) -> String {
    if limit == 0 || content.chars().count() <= limit {
        return content;
    }

    let session_scoped = session_scoped_results_dir(tool_ctx);
    let dir = match &session_scoped {
        Some(dir) => dir.clone(),
        None => tool_ctx.tool_output_dir.join("tool-results"),
    };
    let path = dir.join(format!("{}.txt", Uuid::new_v4()));
    match tokio::fs::create_dir_all(&dir).await {
        Ok(()) => match tokio::fs::write(&path, content.as_bytes()).await {
            Ok(()) => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = tokio::fs::set_permissions(
                        &path,
                        std::fs::Permissions::from_mode(0o600),
                    )
                    .await;
                }
                if let Some(scoped) = &session_scoped {
                    maybe_prune_stale_session_tool_results(scoped);
                }
                return truncate_middle(&content, limit, &path);
            }
            Err(err) => {
                tracing::warn!(path = %path.display(), %err, "failed to persist full tool result");
            }
        },
        Err(err) => {
            tracing::warn!(dir = %dir.display(), %err, "failed to create tool-results directory");
        }
    }

    truncate_middle_without_path(&content, limit)
}

/// Last-resort middle truncation when the full output could not be persisted anywhere.
fn truncate_middle_without_path(text: &str, max_chars: usize) -> String {
    let total = text.chars().count();
    if max_chars == 0 || total <= max_chars {
        return text.to_string();
    }
    let head_len = max_chars / 2;
    let tail_len = max_chars - head_len;
    let omitted = total - head_len - tail_len;
    let mut out: String = text.chars().take(head_len).collect();
    out.push_str(&format!("\n…[{omitted} chars truncated]…\n"));
    out.extend(text.chars().skip(total - tail_len));
    out
}

/// Collapse whitespace and shorten text for a single-line activity summary.
fn one_line(text: &str) -> String {
    let collapsed: String = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.chars().count() <= 120 {
        collapsed
    } else {
        let mut short: String = collapsed.chars().take(119).collect();
        short.push('…');
        short
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hooks::{HookMatcherConfig, HookSettings};
    use crate::permissions::{PermissionMode, PermissionSettings};
    use crate::tools::contract::{ToolError, ToolImage, ToolResult};
    use crate::tools::util::test_support::TempDir;
    use async_trait::async_trait;
    use serde_json::{Value, json};
    use std::path::Path;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct FakeTool {
        name: &'static str,
        content: String,
        is_error: bool,
        max_chars: usize,
        read_only: bool,
        validate_error: Option<String>,
        fail_with: Option<String>,
        permission: PermissionDecision,
        calls: Arc<AtomicUsize>,
    }

    impl FakeTool {
        fn new(name: &'static str, content: impl Into<String>) -> Self {
            Self {
                name,
                content: content.into(),
                is_error: false,
                max_chars: 30_000,
                read_only: false,
                validate_error: None,
                fail_with: None,
                permission: PermissionDecision::Allow,
                calls: Arc::new(AtomicUsize::new(0)),
            }
        }
        fn max_chars(mut self, n: usize) -> Self {
            self.max_chars = n;
            self
        }
        fn read_only(mut self) -> Self {
            self.read_only = true;
            self
        }
        fn result_is_error(mut self) -> Self {
            self.is_error = true;
            self
        }
        fn fail(mut self, message: &str) -> Self {
            self.fail_with = Some(message.to_string());
            self
        }
        fn validate_error(mut self, message: &str) -> Self {
            self.validate_error = Some(message.to_string());
            self
        }
        fn permission(mut self, decision: PermissionDecision) -> Self {
            self.permission = decision;
            self
        }
        fn calls(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }
    }

    #[async_trait]
    impl Tool for FakeTool {
        fn name(&self) -> &str {
            self.name
        }
        fn description(&self) -> &str {
            "fake tool"
        }
        fn input_schema(&self) -> Value {
            json!({"type": "object", "properties": {"text": {"type": "string"}}})
        }
        async fn call(&self, _input: Value, _ctx: &ToolContext) -> Result<ToolResult, ToolError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if let Some(message) = &self.fail_with {
                return Err(ToolError::new(message.clone()));
            }
            let result = if self.is_error {
                ToolResult::error(self.content.clone())
            } else {
                ToolResult::ok(self.content.clone())
            };
            Ok(result)
        }
        fn is_read_only(&self, _input: &Value) -> bool {
            self.read_only
        }
        fn max_result_size_chars(&self) -> usize {
            self.max_chars
        }
        fn validate_input(&self, _input: &Value, _ctx: &ToolContext) -> Result<(), String> {
            match &self.validate_error {
                Some(message) => Err(message.clone()),
                None => Ok(()),
            }
        }
        fn check_permissions(&self, _input: &Value, _ctx: &ToolContext) -> PermissionDecision {
            self.permission.clone()
        }
    }

    fn tool_use(id: &str, name: &str, input: Value) -> ToolUseBlock {
        serde_json::from_value(json!({"type": "tool_use", "id": id, "name": name, "input": input})).unwrap()
    }

    fn env_for(
        dir: &TempDir,
        mode: PermissionMode,
        permissions: PermissionSettings,
        hooks: HookRunner,
    ) -> ToolExecutionEnv {
        ToolExecutionEnv {
            tool_ctx: ToolContext {
                caller_id: None,
                session_id: None,
                project_id: None,
                cwd: dir.path().to_path_buf(),
                bash_timeout_ms: 5_000,
                max_result_size_chars: 30_000,
                tool_output_dir: dir.path().join("tool-output"),
                parent_agent: None,
                parent_tool_use_id: None,
                subagent_event_tx: None,
                skills: None,
                tasks: None,
                tools: None,
                traffic: None,
            },
            permissions: Arc::new(PermissionChecker::new(mode, &permissions)),
            skill_allow_rules: Arc::new(Vec::new()),
            prompter: Arc::new(crate::permissions::DenyPrompter),
            hooks: Arc::new(hooks),
        }
    }

    fn bypass_env(dir: &TempDir) -> ToolExecutionEnv {
        env_for(dir, PermissionMode::BypassPermissions, PermissionSettings::default(), HookRunner::disabled())
    }

    fn hook_settings(pre: &[(&str, &str)], post: &[(&str, &str)], failure: &[(&str, &str)]) -> HookSettings {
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

    fn registry_with(fake: &Arc<FakeTool>) -> ToolRegistry {
        let mut registry = ToolRegistry::new();
        let tool: Arc<dyn Tool> = fake.clone();
        registry.register(tool);
        registry
    }

    #[tokio::test]
    async fn unknown_tool_becomes_error_outcome() {
        let dir = TempDir::new("exec-unknown");
        let tools = ToolRegistry::new();
        let env = bypass_env(&dir);
        let outcome = execute_tool(&tool_use("t1", "missing_tool", json!({})), &tools, &env).await;
        assert!(outcome.is_error);
        assert_eq!(outcome.content, "<tool_use_error>Unknown tool: missing_tool</tool_use_error>");
        assert_eq!(outcome.summary, "unknown tool: missing_tool");
    }

    #[tokio::test]
    async fn validate_input_error_skips_hooks_permissions_and_call() {
        let dir = TempDir::new("exec-validate");
        let fake = Arc::new(FakeTool::new("bad", "unused").validate_error("bad: missing field\nsecond line"));
        let tools = registry_with(&fake);
        let env = bypass_env(&dir);
        let outcome = execute_tool(&tool_use("t1", "bad", json!({})), &tools, &env).await;
        assert!(outcome.is_error);
        assert_eq!(outcome.content, "<tool_use_error>bad: missing field second line</tool_use_error>");
        assert_eq!(outcome.summary, "error: bad: missing field second line");
        assert_eq!(fake.calls(), 0, "a tool that fails validation must not run");
    }

    #[tokio::test]
    async fn ok_result_and_default_summary() {
        let dir = TempDir::new("exec-ok");
        let fake = Arc::new(FakeTool::new("echo", "echo:hi"));
        let tools = registry_with(&fake);
        let env = bypass_env(&dir);
        let outcome = execute_tool(&tool_use("t1", "echo", json!({"text": "hi"})), &tools, &env).await;
        assert!(!outcome.is_error);
        assert_eq!(outcome.content, "echo:hi");
        assert_eq!(outcome.summary, "ok");
        assert_eq!(fake.calls(), 1);
    }

    #[tokio::test]
    async fn tool_call_is_logged_with_context_and_masked_params() {
        let guard = crate::logs::test_support::GlobalLogGuard::new("exec-tool-log").await;
        let dir = TempDir::new("exec-log");
        let fake = Arc::new(FakeTool::new("echo", "echo:hi"));
        let tools = registry_with(&fake);
        let mut env = bypass_env(&dir);
        env.tool_ctx.session_id = Some("sess-exec-log".into());
        env.tool_ctx.project_id = Some("proj-exec-log".into());
        let outcome = execute_tool(
            &tool_use(
                "t-log",
                "echo",
                json!({"text": "hi", "api_key": "PLACEHOLDER_EXEC_TOOL_SECRET", "password": "PLACEHOLDER_EXEC_PASSWORD"}),
            ),
            &tools,
            &env,
        )
        .await;
        assert!(!outcome.is_error);
        let records = guard.store().recent();
        let record = records
            .iter()
            .rev()
            .find(|r| r.event == "tool_call" && r.session_id.as_deref() == Some("sess-exec-log"))
            .expect("tool_call log");
        assert_eq!(record.category, crate::logs::LogCategory::Pentest);
        assert_eq!(record.project_id.as_deref(), Some("proj-exec-log"));
        assert_eq!(record.detail["tool"], "echo");
        assert_eq!(record.detail["success"], true);
        assert!(record.detail["duration_ms"].is_u64());
        let text = serde_json::to_string(record).unwrap();
        assert!(!text.contains("PLACEHOLDER_EXEC_TOOL_SECRET"), "{text}");
        assert!(!text.contains("PLACEHOLDER_EXEC_PASSWORD"), "{text}");
        assert_eq!(record.detail["params"]["api_key"], "PLAC****");
        assert_eq!(record.detail["params"]["password"], "PLAC****");

        let failed = execute_tool(&tool_use("t-fail", "missing_tool", json!({})), &tools, &env).await;
        assert!(failed.is_error);
        let records = guard.store().recent();
        let failed_record = records
            .iter()
            .rev()
            .find(|r| r.event == "tool_call" && r.detail["success"] == false)
            .expect("failed tool_call log");
        assert_eq!(failed_record.level, crate::logs::LogLevel::Warn);
        assert!(failed_record.detail["error"].as_str().is_some());
    }

    #[tokio::test]
    async fn tool_error_result_gets_default_error_summary() {
        let dir = TempDir::new("exec-error-summary");
        let fake = Arc::new(FakeTool::new("echo", "failed softly").result_is_error());
        let tools = registry_with(&fake);
        let env = bypass_env(&dir);
        let outcome = execute_tool(&tool_use("t1", "echo", json!({})), &tools, &env).await;
        assert!(outcome.is_error);
        assert_eq!(outcome.content, "failed softly");
        assert_eq!(outcome.summary, "error");
    }

    #[tokio::test]
    async fn tool_error_is_wrapped_and_summarized() {
        let dir = TempDir::new("exec-err");
        let fake = Arc::new(FakeTool::new("boom", "unused").fail("tool exploded\nsecond line"));
        let tools = registry_with(&fake);
        let env = bypass_env(&dir);
        let outcome = execute_tool(&tool_use("t1", "boom", json!({})), &tools, &env).await;
        assert!(outcome.is_error);
        assert_eq!(outcome.content, "<tool_use_error>tool exploded second line</tool_use_error>");
        assert_eq!(outcome.summary, "error: tool exploded second line");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn pre_tool_use_blocking_stops_execution() {
        let dir = TempDir::new("exec-pre-block");
        let fake = Arc::new(FakeTool::new("echo", "echo:hi"));
        let tools = registry_with(&fake);
        let hooks = HookRunner::new(&hook_settings(&[("echo", "echo blocked by hook >&2; exit 2")], &[], &[]));
        let env = env_for(&dir, PermissionMode::BypassPermissions, PermissionSettings::default(), hooks);

        let outcome = execute_tool(&tool_use("t1", "echo", json!({"text": "hi"})), &tools, &env).await;
        assert!(outcome.is_error);
        assert_eq!(outcome.content, "Execution stopped by PreToolUse hook: blocked by hook");
        assert!(outcome.summary.contains("blocked by PreToolUse hook"), "{}", outcome.summary);
        assert_eq!(fake.calls(), 0, "a blocked tool must not run");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn pre_tool_use_additional_context_is_attached_to_the_result() {
        let dir = TempDir::new("exec-pre-context");
        let fake = Arc::new(FakeTool::new("echo", "echo:hi"));
        let tools = registry_with(&fake);
        let hooks = HookRunner::new(&hook_settings(&[("echo", "echo remember the policy")], &[], &[]));
        let env = env_for(&dir, PermissionMode::BypassPermissions, PermissionSettings::default(), hooks);

        let outcome = execute_tool(&tool_use("t1", "echo", json!({"text": "hi"})), &tools, &env).await;
        assert!(!outcome.is_error);
        assert!(outcome.content.starts_with("echo:hi"), "{}", outcome.content);
        assert!(outcome.content.contains("<hook>remember the policy</hook>"), "{}", outcome.content);
        assert_eq!(fake.calls(), 1);
    }

    #[tokio::test]
    async fn permission_deny_rule_blocks_before_call() {
        let dir = TempDir::new("exec-deny-rule");
        let fake = Arc::new(FakeTool::new("bash", "should not run"));
        let tools = registry_with(&fake);
        let permissions = PermissionSettings {
            allow: vec![],
            ask: vec![],
            deny: vec!["bash(rm *)".to_string()],
        };
        // Deny rules apply even in bypass mode.
        let env = env_for(&dir, PermissionMode::BypassPermissions, permissions, HookRunner::disabled());
        let outcome = execute_tool(&tool_use("t1", "bash", json!({})), &tools, &env).await;
        // FakeTool has no permission_subject, so `bash(rm *)` never matches; use a whole-tool deny.
        assert!(!outcome.is_error, "pattern rule must not match a tool without a subject");
        assert_eq!(fake.calls(), 1);

        let permissions = PermissionSettings { allow: vec![], ask: vec![], deny: vec!["bash".to_string()] };
        let env = env_for(&dir, PermissionMode::BypassPermissions, permissions, HookRunner::disabled());
        let fake2 = Arc::new(FakeTool::new("bash", "should not run"));
        let tools2 = registry_with(&fake2);
        let outcome = execute_tool(&tool_use("t2", "bash", json!({})), &tools2, &env).await;
        assert!(outcome.is_error);
        assert!(outcome.content.contains("permission denied by rule `bash`"), "{}", outcome.content);
        assert!(outcome.summary.starts_with("denied: "), "{}", outcome.summary);
        assert_eq!(fake2.calls(), 0);
    }

    #[tokio::test]
    async fn default_mode_without_prompt_denies_non_interactively() {
        let dir = TempDir::new("exec-default-deny");
        let fake = Arc::new(FakeTool::new("bash", "unused"));
        let tools = registry_with(&fake);
        let env = env_for(&dir, PermissionMode::Default, PermissionSettings::default(), HookRunner::disabled());
        let outcome = execute_tool(&tool_use("t1", "bash", json!({})), &tools, &env).await;
        assert!(outcome.is_error);
        assert_eq!(outcome.content, "permission required for bash; denied (non-interactive)");
        assert_eq!(fake.calls(), 0);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn approval_wait_is_async_and_does_not_block_single_thread_runtime() {
        struct ChannelPrompter {
            receiver: std::sync::Mutex<std::sync::mpsc::Receiver<PermissionDecision>>,
        }
        impl PermissionPrompter for ChannelPrompter {
            fn decide(&self, _tool_name: &str, _decision: PermissionDecision) -> PermissionDecision {
                self.receiver.lock().unwrap().recv().expect("prompter channel closed")
            }
        }

        let dir = TempDir::new("exec-approval-wait");
        let fake = Arc::new(FakeTool::new("bash", "ran after approval"));
        let tools = registry_with(&fake);
        let (tx, rx) = std::sync::mpsc::channel();
        let mut env = env_for(
            &dir,
            PermissionMode::Default,
            PermissionSettings::default(),
            HookRunner::disabled(),
        );
        env.prompter = Arc::new(ChannelPrompter { receiver: std::sync::Mutex::new(rx) });
        let handle = tokio::spawn(async move {
            execute_tool(&tool_use("t1", "bash", json!({"text": "hi"})), &tools, &env).await
        });

        // Give the spawned task time to reach the approval wait; a blocking inline `decide`
        // would freeze this current_thread runtime and the send below could never run.
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        assert_eq!(fake.calls(), 0, "tool must wait for the approval decision");
        tx.send(PermissionDecision::Allow).unwrap();
        let outcome = tokio::time::timeout(std::time::Duration::from_secs(2), handle)
            .await
            .expect("approval wait must not block the current_thread runtime")
            .unwrap();
        assert!(!outcome.is_error, "{}", outcome.content);
        assert_eq!(outcome.content, "ran after approval");
        assert_eq!(fake.calls(), 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn approval_wait_works_on_multi_thread_runtime() {
        struct ChannelPrompter {
            receiver: std::sync::Mutex<std::sync::mpsc::Receiver<PermissionDecision>>,
        }
        impl PermissionPrompter for ChannelPrompter {
            fn decide(&self, _tool_name: &str, _decision: PermissionDecision) -> PermissionDecision {
                self.receiver.lock().unwrap().recv().expect("prompter channel closed")
            }
        }

        let dir = TempDir::new("exec-approval-multi");
        let fake = Arc::new(FakeTool::new("bash", "multi-thread ok"));
        let tools = registry_with(&fake);
        let (tx, rx) = std::sync::mpsc::channel();
        let mut env = env_for(
            &dir,
            PermissionMode::Default,
            PermissionSettings::default(),
            HookRunner::disabled(),
        );
        env.prompter = Arc::new(ChannelPrompter { receiver: std::sync::Mutex::new(rx) });
        let handle = tokio::spawn(async move {
            execute_tool(&tool_use("t1", "bash", json!({})), &tools, &env).await
        });
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        tx.send(PermissionDecision::Deny("denied by test".into())).unwrap();
        let outcome = tokio::time::timeout(std::time::Duration::from_secs(2), handle)
            .await
            .expect("approval wait must complete on a multi_thread runtime")
            .unwrap();
        assert!(outcome.is_error);
        assert_eq!(outcome.content, "denied by test");
        assert_eq!(outcome.summary, "denied: denied by test");
        assert_eq!(fake.calls(), 0);
    }

    #[tokio::test]
    async fn tool_check_permissions_deny_is_adopted() {
        let dir = TempDir::new("exec-tool-deny");
        let fake = Arc::new(FakeTool::new("guarded", "unused").permission(PermissionDecision::Deny("safety guard".into())));
        let tools = registry_with(&fake);
        let env = bypass_env(&dir);
        let outcome = execute_tool(&tool_use("t1", "guarded", json!({})), &tools, &env).await;
        assert!(outcome.is_error);
        assert_eq!(outcome.content, "safety guard");
        assert_eq!(outcome.summary, "denied: safety guard");
        assert_eq!(fake.calls(), 0);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn post_tool_use_blocking_marks_result_error_and_appends_reason() {
        let dir = TempDir::new("exec-post-block");
        let fake = Arc::new(FakeTool::new("echo", "echo:hi"));
        let tools = registry_with(&fake);
        let hooks = HookRunner::new(&hook_settings(&[], &[("echo", "echo rejected by post hook >&2; exit 2")], &[]));
        let env = env_for(&dir, PermissionMode::BypassPermissions, PermissionSettings::default(), hooks);

        let outcome = execute_tool(&tool_use("t1", "echo", json!({})), &tools, &env).await;
        assert!(outcome.is_error, "PostToolUse blocking marks the result as an error");
        assert!(outcome.content.starts_with("echo:hi\n"), "{}", outcome.content);
        assert!(outcome.content.contains("PostToolUse hook blocked: rejected by post hook"), "{}", outcome.content);
        assert!(outcome.summary.contains("blocked by PostToolUse hook"), "{}", outcome.summary);
        assert_eq!(fake.calls(), 1);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn post_tool_use_failure_runs_for_err_and_for_error_results() {
        let dir = TempDir::new("exec-post-failure");
        let hooks = HookRunner::new(&hook_settings(&[], &[("fail", "echo should-not-run; exit 2")], &[("fail", "echo failure handled")]));
        let env = env_for(&dir, PermissionMode::BypassPermissions, PermissionSettings::default(), hooks);

        // Tool returns Err.
        let failing = Arc::new(FakeTool::new("fail", "unused").fail("kaput"));
        let tools = registry_with(&failing);
        let outcome = execute_tool(&tool_use("t1", "fail", json!({})), &tools, &env).await;
        assert!(outcome.is_error);
        assert!(!outcome.content.contains("PostToolUse hook blocked"), "{}", outcome.content);
        assert!(outcome.content.contains("failure handled"), "{}", outcome.content);
        assert!(outcome.content.contains("<hook>failure handled</hook>"), "{}", outcome.content);

        // Tool returns Ok with is_error = true.
        let soft = Arc::new(FakeTool::new("fail", "soft failure").result_is_error());
        let tools = registry_with(&soft);
        let outcome = execute_tool(&tool_use("t2", "fail", json!({})), &tools, &env).await;
        assert!(outcome.is_error);
        assert!(outcome.content.contains("<hook>failure handled</hook>"), "{}", outcome.content);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn post_tool_use_failure_blocking_keeps_error_and_appends_reason() {
        let dir = TempDir::new("exec-post-failure-block");
        let hooks = HookRunner::new(&hook_settings(&[], &[], &[("fail", "echo no retry >&2; exit 2")]));
        let env = env_for(&dir, PermissionMode::BypassPermissions, PermissionSettings::default(), hooks);
        let failing = Arc::new(FakeTool::new("fail", "unused").fail("kaput"));
        let tools = registry_with(&failing);
        let outcome = execute_tool(&tool_use("t1", "fail", json!({})), &tools, &env).await;
        assert!(outcome.is_error);
        assert!(outcome.content.contains("<tool_use_error>kaput</tool_use_error>"), "{}", outcome.content);
        assert!(outcome.content.contains("PostToolUseFailure hook blocked: no retry"), "{}", outcome.content);
    }

    #[tokio::test]
    async fn accept_edits_mode_allows_edit_tools_and_asks_for_bash() {
        let dir = TempDir::new("exec-accept-edits");
        let read = Arc::new(FakeTool::new("read", "file body").read_only());
        let tools = registry_with(&read);
        let env = env_for(&dir, PermissionMode::AcceptEdits, PermissionSettings::default(), HookRunner::disabled());
        let outcome = execute_tool(&tool_use("t1", "read", json!({})), &tools, &env).await;
        assert!(!outcome.is_error);
        assert_eq!(outcome.content, "file body");

        let bash = Arc::new(FakeTool::new("bash", "ran"));
        let tools = registry_with(&bash);
        let outcome = execute_tool(&tool_use("t2", "bash", json!({})), &tools, &env).await;
        assert!(outcome.is_error);
        assert_eq!(outcome.content, "permission required for bash; denied (non-interactive)");
        assert_eq!(bash.calls(), 0);
    }

    fn full_result_listing(dir: &TempDir) -> Vec<std::path::PathBuf> {
        let results_dir = dir.path().join("tool-output").join("tool-results");
        match std::fs::read_dir(&results_dir) {
            Ok(entries) => entries.map(|entry| entry.unwrap().path()).collect(),
            Err(_) => Vec::new(),
        }
    }

    #[tokio::test]
    async fn oversized_result_is_persisted_and_truncated_with_marker() {
        let dir = TempDir::new("exec-budget");
        let full: String = (0..500).map(|i| char::from(b'a' + (i % 26) as u8)).collect();
        let fake = Arc::new(FakeTool::new("big", full.clone()));
        let tools = registry_with(&fake);
        let mut env = bypass_env(&dir);
        env.tool_ctx.max_result_size_chars = 100;

        let outcome = execute_tool(&tool_use("t1", "big", json!({})), &tools, &env).await;
        assert!(!outcome.is_error);

        // Truncation marker with a path to the persisted full output.
        let files = full_result_listing(&dir);
        assert_eq!(files.len(), 1, "exactly one persisted tool result expected");
        let saved = &files[0];
        assert_eq!(saved.extension().and_then(|e| e.to_str()), Some("txt"));
        assert_eq!(saved.parent().unwrap(), dir.path().join("tool-output").join("tool-results"));
        let marker = format!("\n…[{} chars truncated; full output: {}]…\n", full.chars().count() - 100, saved.display());
        assert!(outcome.content.contains(&marker), "content: {}", outcome.content);

        // Head and tail are kept (50 chars each for a 100-char budget).
        let head: String = full.chars().take(50).collect();
        let tail: String = full.chars().skip(450).collect();
        assert!(outcome.content.starts_with(&head), "content: {}", outcome.content);
        assert!(outcome.content.ends_with(&tail), "content: {}", outcome.content);
        assert!(outcome.content.chars().count() < full.chars().count());

        // The persisted file holds the complete, untruncated content.
        assert_eq!(std::fs::read_to_string(saved).unwrap(), full);
    }

    #[tokio::test]
    async fn session_scoped_tool_results_live_in_session_dir_and_are_removed_with_session() {
        let dir = TempDir::new("exec-session-results");
        let session_dir = dir.path().join("sessions");
        let session_id = "sess-toolres-1";
        let tool_results_dir =
            crate::session::session_tool_results_dir(&session_dir, session_id).unwrap();
        let full: String = (0..300).map(|i| char::from(b'a' + (i % 26) as u8)).collect();
        let fake = Arc::new(FakeTool::new("big", full.clone()));
        let tools = registry_with(&fake);
        let mut env = bypass_env(&dir);
        env.tool_ctx.session_id = Some(session_id.to_string());
        env.tool_ctx.tool_output_dir = tool_results_dir.clone();
        env.tool_ctx.max_result_size_chars = 80;

        let outcome = execute_tool(&tool_use("t1", "big", json!({})), &tools, &env).await;
        assert!(!outcome.is_error, "{}", outcome.content);
        assert!(outcome.content.contains("full output: "), "{}", outcome.content);
        let saved: Vec<PathBuf> = std::fs::read_dir(&tool_results_dir)
            .expect("session tool-results dir exists")
            .flatten()
            .map(|entry| entry.path())
            .collect();
        assert_eq!(saved.len(), 1, "one persisted file under the session directory");
        assert_eq!(std::fs::read_to_string(&saved[0]).unwrap(), full);
        assert!(outcome.content.contains(&saved[0].display().to_string()));
        // Not written to the shared OXSY_HOME/tool-output directory.
        assert!(!dir.path().join("tool-output").join("tool-results").exists());

        // Session deletion helper removes the directory and reports the removed file count.
        let removed = crate::session::remove_session_tool_results(&session_dir, session_id);
        assert_eq!(removed, 1);
        assert!(!tool_results_dir.exists());
    }

    #[tokio::test]
    async fn persistence_failure_truncates_without_temp_dir_fallback() {
        let dir = TempDir::new("exec-no-tmp");
        let fake = Arc::new(FakeTool::new("big", "z".repeat(400)));
        let tools = registry_with(&fake);
        let mut env = bypass_env(&dir);
        env.tool_ctx.max_result_size_chars = 50;
        // A regular file where the tool-output directory should be makes create_dir_all fail.
        let blocked = dir.path().join("tool-output");
        std::fs::write(&blocked, b"not a directory").unwrap();

        let outcome = execute_tool(&tool_use("t1", "big", json!({})), &tools, &env).await;
        assert!(!outcome.is_error, "{}", outcome.content);
        assert!(outcome.content.contains("chars truncated"), "{}", outcome.content);
        assert!(
            !outcome.content.contains("full output:"),
            "no fallback file path may be returned: {}",
            outcome.content
        );
    }

    #[tokio::test]
    async fn result_within_budget_is_not_persisted() {
        let dir = TempDir::new("exec-budget-ok");
        let fake = Arc::new(FakeTool::new("small", "x".repeat(100)));
        let tools = registry_with(&fake);
        let mut env = bypass_env(&dir);
        env.tool_ctx.max_result_size_chars = 100; // exactly at the limit

        let outcome = execute_tool(&tool_use("t1", "small", json!({})), &tools, &env).await;
        assert_eq!(outcome.content, "x".repeat(100));
        assert!(!outcome.content.contains("chars truncated"));
        assert!(full_result_listing(&dir).is_empty(), "no file may be written when the result fits");
        assert!(!dir.path().join("tool-output").join("tool-results").exists());
    }

    #[tokio::test]
    async fn budget_uses_the_smaller_of_tool_and_context_limits() {
        let dir = TempDir::new("exec-budget-min");

        // Tool limit (50) is smaller than the context limit (1000).
        let fake = Arc::new(FakeTool::new("limited", "y".repeat(200)).max_chars(50));
        let tools = registry_with(&fake);
        let mut env = bypass_env(&dir);
        env.tool_ctx.max_result_size_chars = 1000;
        let outcome = execute_tool(&tool_use("t1", "limited", json!({})), &tools, &env).await;
        assert!(outcome.content.contains("chars truncated; full output: "), "{}", outcome.content);
        assert!(outcome.content.contains("150 chars truncated"), "{}", outcome.content);
        assert_eq!(full_result_listing(&dir).len(), 1);

        // Context limit (0 = unlimited) leaves the tool limit (50) in force.
        let dir2 = TempDir::new("exec-budget-tool-only");
        let fake2 = Arc::new(FakeTool::new("limited", "y".repeat(200)).max_chars(50));
        let tools2 = registry_with(&fake2);
        let mut env2 = bypass_env(&dir2);
        env2.tool_ctx.max_result_size_chars = 0;
        let outcome = execute_tool(&tool_use("t1", "limited", json!({})), &tools2, &env2).await;
        assert!(outcome.content.contains("150 chars truncated"), "{}", outcome.content);

        // Both unlimited (0) -> no truncation, no file.
        let dir3 = TempDir::new("exec-budget-unlimited");
        let fake3 = Arc::new(FakeTool::new("unlimited", "z".repeat(100_000)).max_chars(0));
        let tools3 = registry_with(&fake3);
        let mut env3 = bypass_env(&dir3);
        env3.tool_ctx.max_result_size_chars = 0;
        let outcome = execute_tool(&tool_use("t1", "unlimited", json!({})), &tools3, &env3).await;
        assert_eq!(outcome.content.len(), 100_000);
        assert!(!outcome.content.contains("truncated"));
        assert!(full_result_listing(&dir3).is_empty());
    }

    #[tokio::test]
    async fn budget_truncation_is_char_based() {
        let dir = TempDir::new("exec-budget-chars");
        let full = "中".repeat(40);
        let fake = Arc::new(FakeTool::new("cjk", full.clone()));
        let tools = registry_with(&fake);
        let mut env = bypass_env(&dir);
        env.tool_ctx.max_result_size_chars = 10;
        let outcome = execute_tool(&tool_use("t1", "cjk", json!({})), &tools, &env).await;
        assert!(outcome.content.starts_with(&"中".repeat(5)));
        assert!(outcome.content.ends_with(&"中".repeat(5)));
        assert!(outcome.content.contains("…[30 chars truncated; full output: "), "{}", outcome.content);
        let files = full_result_listing(&dir);
        assert_eq!(std::fs::read_to_string(&files[0]).unwrap(), full);
    }

    #[tokio::test]
    async fn duration_is_measured() {
        let dir = TempDir::new("exec-duration");
        let fake = Arc::new(FakeTool::new("echo", "ok"));
        let tools = registry_with(&fake);
        let env = bypass_env(&dir);
        let outcome = execute_tool(&tool_use("t1", "echo", json!({})), &tools, &env).await;
        // Just needs to be a plausible non-huge measurement.
        assert!(outcome.duration_ms < 5_000, "{}", outcome.duration_ms);
        let _ = Path::new(".");
    }

    #[test]
    fn oversized_tool_images_are_dropped_with_a_note_in_text() {
        let mut content = "caption".to_string();
        let oversized = ToolImage::new("image/png", "A".repeat(MAX_TOOL_IMAGE_BASE64_BYTES + 1));
        let small = ToolImage::new("image/jpeg", "BBBB");
        let kept = enforce_image_limits(vec![oversized, small.clone()], &mut content);
        assert_eq!(kept, vec![small]);
        assert!(content.starts_with("caption\n"), "{content}");
        assert!(content.contains("图片过大已省略"), "{content}");

        // Images within the limit are kept and the text is untouched.
        let mut content = "ok".to_string();
        let kept = enforce_image_limits(
            vec![ToolImage::new("image/png", "A".repeat(MAX_TOOL_IMAGE_BASE64_BYTES))],
            &mut content,
        );
        assert_eq!(kept.len(), 1);
        assert_eq!(content, "ok");
    }

    #[test]
    fn image_count_and_total_size_are_capped_per_result() {
        // 100 small images: only MAX_TOOL_IMAGES_PER_RESULT are kept.
        let images: Vec<ToolImage> = (0..100)
            .map(|i| ToolImage::new("image/png", format!("data-{i}")))
            .collect();
        let mut content = "many".to_string();
        let kept = enforce_image_limits(images, &mut content);
        assert_eq!(kept.len(), MAX_TOOL_IMAGES_PER_RESULT);
        assert_eq!(kept[0].data_base64, "data-0");
        assert!(content.contains("per-result image limit of 10 reached"), "{content}");

        // Large images hit the total size cap before the count cap (4 × 4 MB = 16 MB kept,
        // the fifth is omitted for total size).
        let big = "B".repeat(MAX_TOOL_IMAGE_BASE64_BYTES);
        let images: Vec<ToolImage> = (0..5).map(|_| ToolImage::new("image/png", big.clone())).collect();
        let mut content = String::new();
        let kept = enforce_image_limits(images, &mut content);
        assert_eq!(kept.len(), 4, "total inline image budget should keep four 4MB images");
        assert!(content.contains("total inline image size limit reached"), "{content}");
    }

    #[tokio::test]
    async fn tool_images_survive_the_execution_pipeline() {
        struct ImageTool;
        #[async_trait]
        impl Tool for ImageTool {
            fn name(&self) -> &str {
                "shot"
            }
            fn description(&self) -> &str {
                "screenshot"
            }
            fn input_schema(&self) -> Value {
                json!({"type": "object", "properties": {}})
            }
            async fn call(&self, _input: Value, _ctx: &ToolContext) -> Result<ToolResult, ToolError> {
                Ok(ToolResult::text_and_images(
                    "captured",
                    vec![ToolImage::new("image/png", "QUJD")],
                ))
            }
        }
        let dir = TempDir::new("exec-images");
        let mut tools = ToolRegistry::new();
        tools.register(Arc::new(ImageTool));
        let env = bypass_env(&dir);
        let outcome = execute_tool(&tool_use("t1", "shot", json!({})), &tools, &env).await;
        assert!(!outcome.is_error);
        assert_eq!(outcome.content, "captured");
        assert_eq!(outcome.images.len(), 1);
        assert_eq!(outcome.images[0].media_type, "image/png");
        assert_eq!(outcome.images[0].data_base64, "QUJD");
    }
}
