//! Agent loop: model → tools → next turn (design doc §5.3, Phase 1 simplified).
//!
//! Phase 1 executes tool calls serially and reports progress through an unbounded
//! `tokio::sync::mpsc` event channel.
//!
//! Before every model request the loop runs the context pipeline (design doc §3.1):
//! microcompact → autocompact → attachments; then it prepends the L2 user context
//! (CLAUDE.md + current date) as a meta user message that is never stored in history.

use crate::context::attachments::ContextView;
use crate::context::compact::{
    AutoCompactOutcome, autocompact_with_retry, microcompact, should_autocompact,
    should_microcompact,
};
use crate::core::context::{AgentContext, LiveToolImage};
use crate::core::events::{AgentEvent, AssistantTurn, ToolUseInfo, TurnDone, UsageTotals};
use crate::core::structured::{self, STRUCTURED_OUTPUT_TOOL_NAME};
use crate::providers::{LlmProvider, LlmTurnRequest};
use crate::providers::llm::wait_for_cancel;
use crate::tools::orchestrator::execute_tool_uses_with_pre_errors_and_rejections;
use crate::usage::{UsageMeta, UsageSource};
use anthropic::types::messages::{
    ContentBlock, ContentBlockParam, ImageBlockParamSource, MessageContentParam, MessageParam,
    StopReason, TextBlockParam, ToolResultBlockParam, ToolResultBlockParamContent,
    ToolResultBlockParamContentItem, ToolUseBlock, Usage,
};
use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::sync::mpsc;

pub use crate::core::structured::{MAX_END_TURN_REMINDERS, MAX_STRUCT_RETRIES, extract_json_candidate};

/// Maximum number of consecutive `stop_reason=pause_turn` rounds before the loop gives up
/// instead of burning the whole `max_turns` budget on a model that never resumes.
pub const MAX_CONSECUTIVE_PAUSE_TURNS: u32 = 5;

/// User continuation sent after a `stop_reason=pause_turn` assistant message so the history
/// stays strictly alternating (`assistant` is never followed by another `assistant`).
pub const PAUSE_CONTINUE_PROMPT: &str = "<system-reminder>\nThe previous response paused (stop_reason=pause_turn). Continue from where you left off without repeating what you already said.\n</system-reminder>";

/// Error message returned when a background agent is cancelled (`task_stop`).
pub const CANCELLED_ERROR_MESSAGE: &str = "agent was cancelled";

/// Error that ends an agent loop run. The same message is also sent as [`AgentEvent::Error`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentLoopError {
    pub turn: u32,
    pub message: String,
}

impl AgentLoopError {
    pub fn new(turn: u32, message: impl Into<String>) -> Self {
        Self { turn, message: message.into() }
    }
}

impl fmt::Display for AgentLoopError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for AgentLoopError {}

/// Consecutive identical tool calls (same name + canonical JSON input) that trigger a
/// model-visible warning. Only one warning is injected per streak.
pub const REPEATED_TOOL_CALL_WARNING_THRESHOLD: u32 = 3;
/// Consecutive timeout/connection failures for the same target before a session-visible
/// "target unavailable" notice is injected. The notice is advisory only: it does not stop
/// the agent loop.
pub const TARGET_FAILURE_WARNING_THRESHOLD: u32 = 5;
/// Maximum number of anomaly `<system-reminder>` blocks injected per agent-loop run, so the
/// warnings themselves cannot flood the context.
pub const MAX_ANOMALY_WARNINGS_PER_TURN: u32 = 3;
/// Maximum number of tool calls executed from one assistant turn. Calls beyond this limit are
/// not executed; each receives an error `tool_result` telling the model to reduce the call
/// count.
pub const MAX_TOOL_CALLS_PER_TURN: usize = 64;

fn stable_json(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let mut out = String::from("{");
            for (index, key) in keys.into_iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(key).unwrap_or_default());
                out.push(':');
                out.push_str(&stable_json(&map[key]));
            }
            out.push('}');
            out
        }
        serde_json::Value::Array(items) => {
            let parts: Vec<String> = items.iter().map(stable_json).collect();
            format!("[{}]", parts.join(","))
        }
        other => serde_json::to_string(other).unwrap_or_default(),
    }
}

struct RepeatedToolCallTracker {
    last_key: Option<String>,
    streak: u32,
    warned_this_streak: bool,
    warnings_injected: u32,
    /// Model turn the `warnings_injected` budget belongs to; resets the budget when the turn
    /// advances so `MAX_ANOMALY_WARNINGS_PER_TURN` is genuinely per turn.
    budget_turn: Option<u32>,
    pending_reminders: Vec<String>,
}

impl RepeatedToolCallTracker {
    fn new() -> Self {
        Self {
            last_key: None,
            streak: 0,
            warned_this_streak: false,
            warnings_injected: 0,
            budget_turn: None,
            pending_reminders: Vec::new(),
        }
    }

    fn reset(&mut self) {
        self.last_key = None;
        self.streak = 0;
        self.warned_this_streak = false;
        self.warnings_injected = 0;
        self.budget_turn = None;
    }

    fn observe(
        &mut self,
        block: &ToolUseBlock,
        turn: u32,
        tx: &mpsc::UnboundedSender<AgentEvent>,
    ) {
        if self.budget_turn != Some(turn) {
            self.budget_turn = Some(turn);
            self.warnings_injected = 0;
        }
        let key = format!("{}\u{0}{}", block.name, stable_json(&block.input));
        if self.last_key.as_deref() == Some(key.as_str()) {
            self.streak = self.streak.saturating_add(1);
        } else {
            self.last_key = Some(key);
            self.streak = 1;
            self.warned_this_streak = false;
        }
        if self.streak < REPEATED_TOOL_CALL_WARNING_THRESHOLD || self.warned_this_streak {
            return;
        }
        self.warned_this_streak = true;
        let message = format!(
            "Repeated identical tool call detected: `{}` was called {} consecutive times with the same arguments. If this is not making progress, stop repeating it and try a different approach or explain what is blocking you.",
            block.name, self.streak
        );
        let warning_injected = self.warnings_injected < MAX_ANOMALY_WARNINGS_PER_TURN;
        if warning_injected {
            self.warnings_injected += 1;
            self.pending_reminders
                .push(format!("<system-reminder>\n{message}\n</system-reminder>"));
        }
        let _ = tx.send(AgentEvent::ModelAnomalyWarning {
            turn,
            category: "repeated_tool_call".to_string(),
            severity: "warning".to_string(),
            observed_count: self.streak,
            threshold: REPEATED_TOOL_CALL_WARNING_THRESHOLD,
            tool_name: Some(block.name.clone()),
            tool_call_id: Some(block.id.clone()),
            warning_injected,
            message,
        });
    }

    fn take_reminders(&mut self) -> Vec<String> {
        std::mem::take(&mut self.pending_reminders)
    }
}

fn tool_result_text(result: &ToolResultBlockParam) -> String {
    match &result.content {
        Some(ToolResultBlockParamContent::Text(text)) => text.clone(),
        Some(ToolResultBlockParamContent::Blocks(items)) => items
            .iter()
            .filter_map(|item| match item {
                ToolResultBlockParamContentItem::Text(text) => Some(text.text.as_str()),
                _ => None,
            })
            .collect::<Vec<_>>()
            .join("\n"),
        Some(_) => String::new(),
        None => String::new(),
    }
}

fn extract_url_from_text(text: &str) -> Option<String> {
    for raw in text.split_whitespace() {
        let cleaned = raw.trim_matches(|c: char| {
            matches!(c, '"' | '\'' | '(' | ')' | '[' | ']' | '<' | '>' | ',' | ';' | '。' | '，')
        });
        if let Some(idx) = cleaned
            .find("https://")
            .or_else(|| cleaned.find("http://"))
        {
            return Some(
                cleaned[idx..]
                    .trim_end_matches(|c: char| matches!(c, '.' | ',' | ';' | ')' | ']'))
                    .to_string(),
            );
        }
    }
    None
}

fn walk_target_strings(value: &serde_json::Value, depth: usize) -> Option<String> {
    if depth > 4 {
        return None;
    }
    match value {
        serde_json::Value::String(text) => extract_url_from_text(text),
        serde_json::Value::Array(items) => {
            items.iter().find_map(|item| walk_target_strings(item, depth + 1))
        }
        serde_json::Value::Object(map) => map
            .values()
            .find_map(|item| walk_target_strings(item, depth + 1)),
        _ => None,
    }
}

fn extract_request_target(input: &serde_json::Value, error_text: &str) -> Option<String> {
    if let Some(obj) = input.as_object() {
        for key in [
            "url",
            "uri",
            "endpoint",
            "target_url",
            "target",
            "base_url",
            "host",
            "hostname",
            "address",
        ] {
            if let Some(value) = obj.get(key).and_then(serde_json::Value::as_str) {
                let trimmed = value.trim();
                if !trimmed.is_empty() {
                    return Some(trimmed.to_string());
                }
            }
        }
    }
    walk_target_strings(input, 0).or_else(|| extract_url_from_text(error_text))
}

fn request_target_key(target: &str) -> String {
    let lower = target.trim().to_ascii_lowercase();
    if let Some((_, rest)) = lower.split_once("://") {
        let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
        if !authority.is_empty() {
            return authority.to_string();
        }
    }
    lower.trim_end_matches('/').to_string()
}

fn looks_like_request_failure(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    [
        "timed out",
        "timeout",
        "超时",
        "connection refused",
        "connection failed",
        "connection reset",
        "failed to connect",
        "could not connect",
        "connect error",
        "connect timeout",
        "error sending request",
        "network is unreachable",
        "no route to host",
        "unreachable",
        "failed to lookup",
        "dns",
        "econnrefused",
        "econnreset",
        "os error 110",
        "os error 111",
        "连接失败",
        "无法连接",
        "连接被拒绝",
        "网络不可达",
        "网络错误",
        "请求超时",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

#[derive(Default)]
struct TargetFailureState {
    streak: u32,
    warned: bool,
}

/// Tracks consecutive timeout/connection failures per request target. At the threshold it
/// injects one advisory `<system-reminder>` and emits a `ModelAnomalyWarning` (category
/// `target_unavailable`); it never stops the agent loop.
struct TargetUnavailableTracker {
    states: HashMap<String, TargetFailureState>,
    pending_reminders: Vec<String>,
}

impl TargetUnavailableTracker {
    fn new() -> Self {
        Self { states: HashMap::new(), pending_reminders: Vec::new() }
    }

    fn reset(&mut self) {
        self.states.clear();
        self.pending_reminders.clear();
    }

    fn observe(
        &mut self,
        tool_uses: &[ToolUseBlock],
        results: &[ToolResultBlockParam],
        turn: u32,
        tx: &mpsc::UnboundedSender<AgentEvent>,
    ) {
        let by_id: HashMap<&str, &ToolResultBlockParam> =
            results.iter().map(|result| (result.tool_use_id.as_str(), result)).collect();
        for block in tool_uses {
            let Some(result) = by_id.get(block.id.as_str()).copied() else { continue };
            let text = tool_result_text(result);
            let Some(target) = extract_request_target(&block.input, &text) else { continue };
            let key = request_target_key(&target);
            if key.is_empty() {
                continue;
            }
            let failed_request =
                result.is_error.unwrap_or(false) && looks_like_request_failure(&text);
            if failed_request {
                let entry = self.states.entry(key).or_default();
                entry.streak = entry.streak.saturating_add(1);
                if entry.streak >= TARGET_FAILURE_WARNING_THRESHOLD && !entry.warned {
                    entry.warned = true;
                    let count = entry.streak;
                    let message = format!(
                        "目标当前不可用：{target} 已失败 {count} 次请求（连续 {count} 次超时或连接失败）。建议暂停对该目标的自动重试，先检查目标是否可达、服务是否正常运行或网络/授权配置是否正确。"
                    );
                    self.pending_reminders
                        .push(format!("<system-reminder>\n{message}\n</system-reminder>"));
                    let _ = tx.send(AgentEvent::ModelAnomalyWarning {
                        turn,
                        category: "target_unavailable".to_string(),
                        severity: "warning".to_string(),
                        observed_count: count,
                        threshold: TARGET_FAILURE_WARNING_THRESHOLD,
                        tool_name: Some(block.name.clone()),
                        tool_call_id: Some(block.id.clone()),
                        warning_injected: true,
                        message,
                    });
                }
            } else {
                self.states.remove(&key);
            }
        }
    }

    fn take_reminders(&mut self) -> Vec<String> {
        std::mem::take(&mut self.pending_reminders)
    }
}

/// Spawn the agent loop on the current Tokio runtime and return its event stream.
///
/// Errors are reported through [`AgentEvent::Error`] before the channel closes.
pub fn spawn_agent_loop(mut ctx: AgentContext) -> mpsc::UnboundedReceiver<AgentEvent> {
    let (tx, rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        // The error (if any) was already emitted as `AgentEvent::Error`.
        let _ = run_agent_loop(&mut ctx, tx).await;
    });
    rx
}

/// Whether a commander root agent (`commander_mode && agent_depth == 0`) may call `name`.
///
/// The whitelist lives in `prompts::commander` and is accessed through the
/// `commander_main_tool_names!` macro because that module is private to `prompts`. `coverage`
/// additionally follows the existing SRC-only visibility rule, so a red-team commander never
/// sees or executes it.
fn commander_root_tool_allowed(name: &str, src_mode: bool) -> bool {
    if name == crate::tools::COVERAGE_TOOL_NAME && !src_mode {
        return false;
    }
    crate::commander_main_tool_names!().contains(&name)
}

/// Run the agent loop until the model finishes (`end_turn` / `stop_sequence`) or an error
/// occurs. Every step is reported through `tx`; the returned value is the final summary.
///
/// Turn accounting: one loop iteration (one model request) is one turn. `max_turns` bounds
/// the number of model requests per call.
///
/// Structured output (`output_schema`) is scoped to this single run: the schema is cleared
/// when the loop returns (the captured `structured_output` stays readable for the caller),
/// so a later ordinary run is never forced to keep emitting JSON.
pub async fn run_agent_loop(
    ctx: &mut AgentContext,
    tx: mpsc::UnboundedSender<AgentEvent>,
) -> Result<TurnDone, AgentLoopError> {
    // Sticky fallback is per run: a new run starts from the configured primary model.
    ctx.run_effective_model = None;
    ctx.run_effective_llm = None;
    // Inline skill `allowed-tools` are scoped to a single run and never persist into the next run.
    ctx.skill_allow_rules.clear();
    let result = run_agent_loop_inner(ctx, tx).await;
    ctx.skill_allow_rules.clear();
    ctx.output_schema = None;
    result
}

async fn run_agent_loop_inner(
    ctx: &mut AgentContext,
    tx: mpsc::UnboundedSender<AgentEvent>,
) -> Result<TurnDone, AgentLoopError> {
    let mut totals = UsageTotals::default();
    let mut turn: u32 = 0;
    // Structured output run state: captured results are cleared at the start of every run,
    // and retry counters are local to this run so they can never loop forever.
    ctx.structured_output = None;
    let mut invalid_attempts: u32 = 0;
    let mut end_turn_reminders: u32 = 0;
    let mut repeated_tools = RepeatedToolCallTracker::new();
    let mut target_failures = TargetUnavailableTracker::new();
    let mut retrying_empty_tool_use = false;
    let mut consecutive_pause_turns: u32 = 0;
    // Last non-empty assistant text produced so far. Embedded in the `max_turns` / structured
    // output failure messages so a cut-off run still surfaces the model's final summary.
    let mut last_assistant_text = String::new();

    loop {
        // Cooperative cancellation (task_stop): checked at the start of every round.
        if is_cancelled(ctx) {
            return Err(cancel_agent_loop(turn, &tx));
        }
        if turn >= ctx.max_turns {
            let message = max_turns_error_message(ctx, &last_assistant_text);
            let _ = tx.send(AgentEvent::Error { turn, message: message.clone() });
            return Err(AgentLoopError::new(turn, message));
        }
        turn += 1;

        // Usage attribution for this round's model call (main vs subagent). Built before the
        // context pipeline and request so it stays alive across the provider future.
        let usage_meta = build_usage_meta(
            ctx,
            if ctx.agent_depth == 0 {
                UsageSource::ChatMain
            } else {
                UsageSource::ChatSubagent
            },
            turn,
        );

        // SendMessage inbox: queued user messages are delivered at the start of the round.
        // The main agent also emits an event for each drained message so the session event
        // stream can mark queued user bubbles as delivered.
        let inbox_count = drain_inbox(ctx, &tx).await;
        if inbox_count > 0 {
            repeated_tools.reset();
            target_failures.reset();
            retrying_empty_tool_use = false;
        }

        // `<task-notification>` messages from finished background tasks enter the main
        // agent's history as user messages (subagents must not steal the parent's queue).
        if ctx.agent_depth == 0 {
            inject_task_notifications(ctx);
        }

        // Sticky fallback: once this run switched to a fallback model, start later turns
        // of the same run from that model instead of re-paying the primary model's retries.
        // Resolve it before the context pipeline so autocompact also uses the sticky provider
        // and the factory is not invoked twice for the same turn (once for compaction, once
        // for the main request).
        let normalize_model = |model: &str| {
            let trimmed = model.trim();
            trimmed.strip_prefix("openai/").unwrap_or(trimmed).to_string()
        };
        let mut sticky_llm: Option<Arc<dyn LlmProvider>> = None;
        if let Some(effective) = ctx
            .run_effective_model
            .clone()
            .filter(|model| !model.trim().is_empty() && normalize_model(model) != normalize_model(&ctx.model))
        {
            if let Some(existing) = ctx.run_effective_llm.clone() {
                sticky_llm = Some(existing);
            } else if let Some(factory) = ctx.llm_factory.clone() {
                match factory(&effective) {
                    Ok(provider) => {
                        ctx.run_effective_llm = Some(Arc::clone(&provider));
                        sticky_llm = Some(provider);
                    }
                    Err(err) => {
                        tracing::warn!(
                            %err,
                            model = %effective,
                            "cannot build sticky fallback provider; retrying the primary model"
                        );
                        ctx.run_effective_model = None;
                        ctx.run_effective_llm = None;
                    }
                }
            } else {
                ctx.run_effective_model = None;
            }
        }
        let mut using_sticky = sticky_llm.is_some();

        // Context pipeline for this request: microcompact → autocompact → attachments.
        prepare_request_context(ctx, turn, &tx).await;
        // The context pipeline can be interrupted (autocompact races the cancel flag).
        if is_cancelled(ctx) {
            return Err(cancel_agent_loop(turn, &tx));
        }

        // Persist the main session (full overwrite of `<session_id>.jsonl` + cwd index)
        // after the pipeline and inbox/notification injections changed the history.
        persist_main_session(ctx);

        // Recompute the tool list every turn: `tool_search` can activate deferred tools while
        // the loop runs, and they must appear in the very next request (design doc §5.6).
        // Visibility filters are request-only: `ctx.tools` keeps the full registry so derived
        // workers still inherit execution tools (notably in coordinator and commander mode),
        // while the model never sees `coverage` outside SRC sessions, a coordinator root only
        // sees its delegation/planning tool set, and a commander root only sees the commander
        // main-agent whitelist.
        let commander_root = ctx.commander_mode && ctx.agent_depth == 0;
        let coordinator_root = ctx.coordinator_mode && ctx.agent_depth == 0;
        let src_mode = ctx.engagement_mode.is_src();
        let mut sdk_tools = ctx.tools.to_sdk_tools_filtered(|name| {
            if name == crate::tools::COVERAGE_TOOL_NAME && !src_mode {
                return false;
            }
            if commander_root {
                return crate::commander_main_tool_names!().contains(&name);
            }
            if coordinator_root {
                return crate::prompts::COORDINATOR_TOOL_NAMES.contains(&name);
            }
            true
        });
        // Structured output: append the schema instructions to a per-request clone of the
        // system prompt (leaving `ctx.system_prompt` untouched) and advertise the virtual
        // `structured_output` tool. Neither touches normal runs when `output_schema` is None.
        // If a real registered tool already owns the `structured_output` name (for example an
        // MCP server), never shadow or intercept it — the real tool executes normally.
        let virtual_structured_enabled = ctx.output_schema.is_some()
            && ctx.tools.get(STRUCTURED_OUTPUT_TOOL_NAME).is_none();
        let schema_system_prompt = if virtual_structured_enabled {
            ctx.output_schema.as_ref().map(|schema| {
                let mut sys = ctx.system_prompt.clone();
                sys.push_dynamic(structured::system_prompt_section(schema));
                sys
            })
        } else {
            None
        };
        if virtual_structured_enabled
            && let Some(schema) = ctx.output_schema.as_ref()
        {
            sdk_tools.push(structured::structured_output_tool(schema));
        }
        // Owned SystemPrompt (no borrow into `ctx`) so context-overflow recovery can mutate
        // `ctx.messages` between attempts of the inner retry loop.
        let system_prompt = schema_system_prompt.clone().unwrap_or_else(|| ctx.system_prompt.clone());

        // Stream text and thinking deltas to the event channel as they arrive. Track whether
        // text deltas actually reached the client so structured-output early returns know
        // whether the frontend will already ignore `assistant_message.text` for this turn.
        let mut emitted_text_this_turn = false;
        let mut context_overflow_retries: u32 = 0;
        let cancel = ctx.cancel_flag.clone();
        let llm_started = std::time::Instant::now();
        let response = loop {
            let provider: Arc<dyn LlmProvider> = if using_sticky {
                Arc::clone(sticky_llm.as_ref().expect("sticky provider present"))
            } else {
                Arc::clone(&ctx.llm)
            };
            // Rebuilt on every attempt: local context-overflow truncation mutates `ctx.messages`.
            // The user context meta message is prepended for the request only; it never enters
            // `ctx.messages`.
            let request_messages = ctx.request_messages();
            let attempt_emitted_delta = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let attempt = {
                let flag_text = std::sync::Arc::clone(&attempt_emitted_delta);
                let flag_thinking = std::sync::Arc::clone(&attempt_emitted_delta);
                let mut on_text = |delta: &str| {
                    if !delta.is_empty() {
                        emitted_text_this_turn = true;
                        flag_text.store(true, std::sync::atomic::Ordering::Relaxed);
                    }
                    let _ = tx.send(AgentEvent::TextDelta { turn, text: delta.to_string() });
                };
                let mut on_thinking = |delta: &str| {
                    if !delta.is_empty() {
                        flag_thinking.store(true, std::sync::atomic::Ordering::Relaxed);
                    }
                    let _ = tx.send(AgentEvent::ThinkingDelta { turn, text: delta.to_string() });
                };
                let mut on_retry = |notice: &crate::providers::LlmRetryNotice| {
                    let _ = tx.send(AgentEvent::LlmRetry {
                        attempt: notice.attempt,
                        max_attempts: notice.max_attempts,
                        delay_ms: notice.delay_ms,
                        reason: notice.reason.clone(),
                        model: notice.model.clone(),
                        phase: notice.phase.clone(),
                    });
                };
                let response_future = provider.stream_turn_cancellable(
                    LlmTurnRequest {
                        system: &system_prompt,
                        messages: &request_messages,
                        tools: sdk_tools.clone(),
                        reasoning_effort: ctx.reasoning_effort.as_deref(),
                        on_retry: Some(&mut on_retry),
                        usage: usage_meta.as_ref(),
                    },
                    &mut on_text,
                    &mut on_thinking,
                    cancel.clone(),
                );
                match cancel.as_ref() {
                    Some(flag) => {
                        tokio::select! {
                            biased;
                            result = response_future => result,
                            _ = wait_for_cancel(Arc::clone(flag)) => {
                                return Err(cancel_agent_loop(turn, &tx));
                            }
                        }
                    }
                    None => response_future.await,
                }
            };
            match attempt {
                Ok(response) => break Ok(response),
                Err(err) if using_sticky => {
                    tracing::warn!(
                        %err,
                        "sticky fallback model failed; falling back to the primary model"
                    );
                    ctx.run_effective_model = None;
                    ctx.run_effective_llm = None;
                    sticky_llm = None;
                    using_sticky = false;
                    continue;
                }
                Err(err)
                    if !attempt_emitted_delta.load(std::sync::atomic::Ordering::Relaxed)
                        && context_overflow_retries < MAX_CONTEXT_OVERFLOW_RECOVERIES
                        && crate::providers::is_context_overflow_error(&err.message) =>
                {
                    let next_attempt = context_overflow_retries + 1;
                    let dropped = truncate_for_context_overflow(ctx, next_attempt);
                    if dropped == 0 {
                        // Nothing safe left to trim; surface the original overflow error.
                        break Err(err);
                    }
                    context_overflow_retries = next_attempt;
                    ctx.last_context_tokens = None;
                    persist_main_session(ctx);
                    let reason = format!(
                        "context window overflow; locally trimmed {dropped} older message(s) before retry"
                    );
                    tracing::warn!(
                        turn,
                        attempt = context_overflow_retries,
                        dropped,
                        "context overflow from provider; locally truncating history and retrying"
                    );
                    let _ = tx.send(AgentEvent::LlmRetry {
                        attempt: context_overflow_retries,
                        max_attempts: MAX_CONTEXT_OVERFLOW_RECOVERIES,
                        delay_ms: 0,
                        reason,
                        model: ctx.model.clone(),
                        phase: crate::providers::llm::RETRY_PHASE_RETRY.to_string(),
                    });
                    continue;
                }
                Err(err) => break Err(err),
            }
        };

        let response = match response {
            Ok(response) => {
                let effective = response.effective_model.clone();
                if !effective.trim().is_empty()
                    && normalize_model(&effective) != normalize_model(&ctx.model)
                {
                    ctx.run_effective_model = Some(effective);
                    ctx.run_effective_llm = if using_sticky {
                        sticky_llm.clone()
                    } else {
                        None
                    };
                } else if ctx.run_effective_model.is_some() {
                    ctx.run_effective_model = None;
                    ctx.run_effective_llm = None;
                }
                response
            }
            Err(err) => {
                if is_cancelled(ctx) {
                    return Err(cancel_agent_loop(turn, &tx));
                }
                let duration_ms =
                    u64::try_from(llm_started.elapsed().as_millis()).unwrap_or(u64::MAX);
                crate::logs::log_llm_request(
                    &llm_log_context(ctx),
                    &ctx.model,
                    0,
                    0,
                    0,
                    0,
                    duration_ms,
                    Some(&err.to_string()),
                );
                let message = format!("LLM request failed on turn {turn}: {err}");
                let _ = tx.send(AgentEvent::Error { turn, message: message.clone() });
                return Err(AgentLoopError::new(turn, message));
            }
        };

        let llm_model = {
            let effective = response.effective_model.trim();
            if effective.is_empty() {
                ctx.model.clone()
            } else {
                effective.to_string()
            }
        };
        let crate::providers::LlmTurnResponse {
            mut message,
            mut stop_reason,
            malformed_tool_calls,
            ..
        } = response;
        // The API rejects empty text blocks when a message is replayed in history.
        message.content.retain(
            |block| !matches!(block, ContentBlock::Text(text) if text.text.trim().is_empty()),
        );

        let stop_reason = stop_reason.take().or_else(|| message.stop_reason.clone());
        let stop_label = stop_reason.as_ref().map(|r| r.as_str()).unwrap_or("none").to_string();
        let turn_usage = usage_from_sdk(&message.usage);
        totals.add(turn_usage);
        crate::logs::log_llm_request(
            &llm_log_context(ctx),
            &llm_model,
            turn_usage.input_tokens,
            turn_usage.output_tokens,
            turn_usage.cache_read_input_tokens,
            turn_usage.cache_creation_input_tokens,
            u64::try_from(llm_started.elapsed().as_millis()).unwrap_or(u64::MAX),
            None,
        );

        // Remember the context size reported by the API (input + cache read + cache creation
        // + output tokens) so the next iteration's autocompact check can use it.
        let context_tokens = turn_usage.input_tokens
            + turn_usage.cache_read_input_tokens
            + turn_usage.cache_creation_input_tokens
            + turn_usage.output_tokens;
        if context_tokens > 0 {
            ctx.last_context_tokens = Some(usize::try_from(context_tokens).unwrap_or(0));
        }
        tracing::debug!(
            turn,
            input_tokens = turn_usage.input_tokens,
            output_tokens = turn_usage.output_tokens,
            cache_read_input_tokens = turn_usage.cache_read_input_tokens,
            cache_creation_input_tokens = turn_usage.cache_creation_input_tokens,
            context_tokens,
            "model turn usage"
        );

        // Truncated / refused / context-overflow responses may still carry partial tool_use
        // blocks (e.g. OpenAI `finish_reason=length` with tool_calls). Never execute those:
        // drop the incomplete tool calls from this turn, keep any text/thinking, warn the
        // client, and let the normal stop-reason error path finish (with the text preserved).
        let abnormal_tool_stop = message.tool_uses().next().is_some()
            && !matches!(
                stop_reason.as_ref(),
                Some(StopReason::ToolUse) | Some(StopReason::EndTurn) | Some(StopReason::StopSequence)
            );
        if abnormal_tool_stop {
            let discarded_count = message.tool_uses().count();
            message.content.retain(|block| !matches!(block, ContentBlock::ToolUse(_)));
            let warning = format!(
                "provider returned {discarded_count} tool call(s) with stop_reason={stop_label}; discarded the incomplete tool calls without executing them"
            );
            tracing::warn!(turn, %stop_label, count = discarded_count, "discarding tool calls from abnormal stop reason");
            let _ = tx.send(AgentEvent::ModelAnomalyWarning {
                turn,
                category: "provider_finish_mismatch".to_string(),
                severity: "warning".to_string(),
                observed_count: discarded_count as u32,
                threshold: 0,
                tool_name: None,
                tool_call_id: None,
                warning_injected: false,
                message: warning,
            });
        }

        let text = message.text();
        if !text.trim().is_empty() || last_assistant_text.is_empty() {
            last_assistant_text = text.clone();
        }
        // Concatenated thinking text of every thinking block in the message.
        let mut thinking = String::new();
        for block in &message.content {
            if let ContentBlock::Thinking(block) = block {
                thinking.push_str(&block.thinking);
            }
        }
        let tool_uses: Vec<ToolUseBlock> = message.tool_uses().cloned().collect();
        let allowed_tool_count = tool_uses.len().min(MAX_TOOL_CALLS_PER_TURN);
        let allowed_tool_uses = &tool_uses[..allowed_tool_count];
        let overflow_tool_uses = &tool_uses[allowed_tool_count..];
        let tool_infos: Vec<ToolUseInfo> = tool_uses
            .iter()
            .map(|block| ToolUseInfo {
                id: block.id.clone(),
                name: block.name.clone(),
                input: block.input.clone(),
            })
            .collect();

        // Structured output via the virtual tool: when the schema-valid payload is already
        // complete in the tool arguments, the loop finishes right after executing/wrapping the
        // tools. Compute the accepted payload up front so this single AssistantMessage already
        // carries the final JSON text (no duplicate AssistantMessage with the same turn, which
        // previously got dropped by the frontend when the turn had streamed text deltas).
        let structured_preview = preview_accepted_structured_output(
            ctx.output_schema
                .as_ref()
                .filter(|_| virtual_structured_enabled),
            allowed_tool_uses,
            &malformed_tool_calls,
        );
        let assistant_event_text = match &structured_preview {
            Some(value) => serde_json::to_string(value).unwrap_or_else(|_| "null".to_string()),
            None => text,
        };

        let _ = tx.send(AgentEvent::AssistantMessage(AssistantTurn {
            turn,
            stop_reason: stop_label.clone(),
            text: assistant_event_text,
            thinking,
            tool_uses: tool_infos,
            usage: turn_usage,
        }));

        // Cooperative cancellation (task_stop): checked right after the model responds,
        // before any tool calls are executed or the reply is kept in history.
        if is_cancelled(ctx) {
            return Err(cancel_agent_loop(turn, &tx));
        }

        let provider_stop_mismatch = !tool_uses.is_empty()
            && matches!(
                stop_reason.as_ref(),
                Some(StopReason::EndTurn) | Some(StopReason::StopSequence)
            );
        if provider_stop_mismatch {
            let message = format!(
                "provider returned {} tool call(s) with stop_reason={stop_label}; processing the tool calls anyway",
                tool_uses.len()
            );
            tracing::warn!(turn, %stop_label, count = tool_uses.len(), "provider finish reason mismatch");
            let _ = tx.send(AgentEvent::ModelAnomalyWarning {
                turn,
                category: "provider_finish_mismatch".to_string(),
                severity: "warning".to_string(),
                observed_count: tool_uses.len() as u32,
                threshold: 0,
                tool_name: None,
                tool_call_id: None,
                warning_injected: false,
                message,
            });
        }
        let tool_use_turn = matches!(stop_reason.as_ref(), Some(StopReason::ToolUse))
            || provider_stop_mismatch;
        if tool_use_turn {
                consecutive_pause_turns = 0;
                if !tool_uses.is_empty() {
                    for block in &tool_uses {
                        repeated_tools.observe(block, turn, &tx);
                    }
                }
                for block in &tool_uses {
                    let Some(error) = malformed_tool_calls.get(&block.id) else {
                        continue;
                    };
                    let _ = tx.send(AgentEvent::ModelAnomalyWarning {
                        turn,
                        category: "malformed_tool_call".to_string(),
                        severity: "warning".to_string(),
                        observed_count: 1,
                        threshold: 0,
                        tool_name: Some(block.name.clone()),
                        tool_call_id: Some(block.id.clone()),
                        warning_injected: false,
                        message: error.clone(),
                    });
                }
                if tool_uses.is_empty() {
                    // Abnormal: stop_reason=tool_use but no tool calls. Persist any text the
                    // model produced, warn, and retry once (or fail clearly) instead of ending
                    // the run as if it had succeeded.
                    let reply_text = message.text();
                    let warn = |tx: &mpsc::UnboundedSender<AgentEvent>, warning_injected: bool, text: String| {
                        let _ = tx.send(AgentEvent::ModelAnomalyWarning {
                            turn,
                            category: "empty_tool_use".to_string(),
                            severity: "warning".to_string(),
                            observed_count: 0,
                            threshold: 0,
                            tool_name: None,
                            tool_call_id: None,
                            warning_injected,
                            message: text,
                        });
                    };
                    tracing::warn!(turn, "stop_reason=tool_use without tool calls");
                    if !message.content.is_empty() {
                        ctx.messages.push(message.into());
                    }
                    if ctx.output_schema.is_some() {
                        persist_main_session(ctx);
                        // Structured output: reuse the end_turn reminder/capture budget.
                        match handle_structured_end_turn(ctx, turn, &reply_text, &mut end_turn_reminders) {
                            StructuredEndTurnOutcome::Continue => {
                                warn(
                                    &tx,
                                    true,
                                    format!(
                                        "provider returned stop_reason=tool_use with no tool calls on turn {turn}; preserved assistant text and requested a retry"
                                    ),
                                );
                                continue;
                            }
                            StructuredEndTurnOutcome::Done => {
                                if ctx.structured_output.is_some() {
                                    warn(
                                        &tx,
                                        false,
                                        format!(
                                            "provider returned stop_reason=tool_use with no tool calls on turn {turn}; structured output was recovered from assistant text"
                                        ),
                                    );
                                    return finish(turn, "end_turn", totals, &tx);
                                }
                                let error = format!(
                                    "model returned stop_reason=tool_use with no tool calls on turn {turn} (structured output not produced)"
                                );
                                warn(&tx, false, error.clone());
                                let _ = tx.send(AgentEvent::Error { turn, message: error.clone() });
                                return Err(AgentLoopError::new(turn, error));
                            }
                            StructuredEndTurnOutcome::Exhausted(reason) => {
                                warn(
                                    &tx,
                                    false,
                                    format!(
                                        "provider returned stop_reason=tool_use with no tool calls on turn {turn}; {reason}"
                                    ),
                                );
                                return fail_structured_output(
                                    ctx,
                                    turn,
                                    &reason,
                                    &last_assistant_text,
                                    &tx,
                                );
                            }
                        }
                    }
                    let retry_allowed = !retrying_empty_tool_use;
                    warn(
                        &tx,
                        retry_allowed,
                        if retry_allowed {
                            format!(
                                "provider returned stop_reason=tool_use with no tool calls on turn {turn}; preserved assistant text and will retry once"
                            )
                        } else {
                            format!(
                                "provider returned stop_reason=tool_use with no tool calls on turn {turn} again; assistant text was preserved"
                            )
                        },
                    );
                    if retry_allowed {
                        retrying_empty_tool_use = true;
                        ctx.inject_user_content(MessageContentParam::Text(
                            "<system-reminder>\nThe previous response reported stop_reason=tool_use but contained no tool calls. Either call the intended tool with valid arguments or answer normally in text.\n</system-reminder>".to_string(),
                        ));
                        persist_main_session(ctx);
                        continue;
                    }
                    persist_main_session(ctx);
                    let error = format!(
                        "model returned stop_reason=tool_use with no tool calls on turn {turn} after retry"
                    );
                    let _ = tx.send(AgentEvent::Error { turn, message: error.clone() });
                    return Err(AgentLoopError::new(turn, error));
                }
                retrying_empty_tool_use = false;
                // Keep the assistant message as-is in history (tool_use blocks preserved).
                ctx.messages.push(message.into());

                // Execute the tool calls through the unified pipeline (hooks, permissions,
                // result budget) and the concurrency orchestrator. Events are emitted and
                // results collected in the original `tool_use` order. The virtual
                // `structured_output` tool is handled here (not registered in the tool
                // registry) and spliced back in original `tool_use` order so every
                // `tool_use` gets exactly one matching `tool_result`.
                // Hard execution gate for the commander root: tool calls outside the commander
                // whitelist are rejected with a paired error result and never reach the tool
                // handler, even if the model hallucinated/injected a hidden tool_use. The
                // rejection map is enforced by the orchestrator before partitioning, so it
                // covers both serial and concurrent batches as well as the structured-output
                // branch below. Derived workers (agent_depth > 0) are never gated.
                let commander_rejections: HashMap<String, String> = if commander_root {
                    allowed_tool_uses
                        .iter()
                        .filter(|block| !commander_root_tool_allowed(&block.name, src_mode))
                        .map(|block| {
                            (
                                block.id.clone(),
                                format!(
                                    "tool `{}` is not available in commander mode",
                                    block.name
                                ),
                            )
                        })
                        .collect()
                } else {
                    HashMap::new()
                };
                if !commander_rejections.is_empty() {
                    tracing::warn!(
                        turn,
                        count = commander_rejections.len(),
                        "rejecting commander root tool calls outside the whitelist"
                    );
                }
                let env = ctx.execution_env();
                let mut accepted_structured = false;
                let mut results: Vec<ToolResultBlockParam> = if let Some(schema) = ctx
                    .output_schema
                    .as_ref()
                    .filter(|_| {
                        virtual_structured_enabled
                            && allowed_tool_uses
                                .iter()
                                .any(|b| b.name == STRUCTURED_OUTPUT_TOOL_NAME)
                    })
                    .cloned()
                {
                    let other_uses: Vec<ToolUseBlock> = allowed_tool_uses
                        .iter()
                        .filter(|b| b.name != STRUCTURED_OUTPUT_TOOL_NAME)
                        .cloned()
                        .collect();
                    let mut other_results: VecDeque<ToolResultBlockParam> =
                        if other_uses.is_empty() {
                            VecDeque::new()
                        } else {
                            execute_tool_uses_with_pre_errors_and_rejections(
                                &other_uses,
                                &ctx.tools,
                                &env,
                                turn,
                                &tx,
                                &malformed_tool_calls,
                                &commander_rejections,
                            )
                            .await
                            .into()
                        };
                    let mut results = Vec::with_capacity(tool_uses.len());
                    for block in allowed_tool_uses {
                        if block.name != STRUCTURED_OUTPUT_TOOL_NAME {
                            let result = other_results.pop_front().unwrap_or_else(|| {
                                block.error_result("tool execution produced no result")
                            });
                            results.push(result);
                            continue;
                        }

                        let _ = tx.send(AgentEvent::ToolUseStart {
                            turn,
                            id: block.id.clone(),
                            name: block.name.clone(),
                            input: block.input.clone(),
                        });
                        let (is_error, content, summary, result_block) =
                            if let Some(error) = malformed_tool_calls.get(&block.id) {
                                let content = format!(
                                    "<tool_use_error>Error: {}</tool_use_error>",
                                    error.split_whitespace().collect::<Vec<_>>().join(" ")
                                );
                                let result_block = block.error_result(content.clone());
                                (
                                    true,
                                    content,
                                    "malformed tool call".to_string(),
                                    result_block,
                                )
                            } else {
                                match structured::validate_value(&schema, &block.input) {
                                    Ok(()) => {
                                        if ctx.structured_output.is_none() {
                                            ctx.structured_output = Some(block.input.clone());
                                        }
                                        accepted_structured = true;
                                        (
                                            false,
                                            "Structured output accepted.".to_string(),
                                            "structured output accepted".to_string(),
                                            block.result("Structured output accepted."),
                                        )
                                    }
                                    Err(errors) => {
                                        invalid_attempts += 1;
                                        let content = format!(
                                            "Schema validation failed:\n- {}",
                                            errors.join("\n- ")
                                        );
                                        let result_block = block.error_result(content.clone());
                                        (
                                            true,
                                            content,
                                            "structured output schema validation failed".to_string(),
                                            result_block,
                                        )
                                    }
                                }
                            };
                        let _ = tx.send(AgentEvent::ToolResult {
                            turn,
                            id: block.id.clone(),
                            name: block.name.clone(),
                            summary,
                            is_error,
                            duration_ms: 0,
                            content,
                        });
                        results.push(result_block);
                    }
                    results
                } else {
                    execute_tool_uses_with_pre_errors_and_rejections(
                        allowed_tool_uses,
                        &ctx.tools,
                        &env,
                        turn,
                        &tx,
                        &malformed_tool_calls,
                        &commander_rejections,
                    )
                    .await
                };
                // Calls beyond the per-turn limit are never executed; each still gets a paired
                // error result (emitted in original tool_use order, after the allowed calls).
                results.extend(cap_overflow_tool_results(overflow_tool_uses, turn, &tx));

                // Surface inline tool-result images to the live partial transcript writer of a
                // background subagent before the next model event is emitted, and wake the
                // writer so it can flush this turn's results while the next request streams.
                publish_live_tool_images(ctx, &tool_uses, &results);
                if let Some(notify) = &ctx.live_transcript_notify {
                    notify.notify_one();
                }

                // Inline skills with `effort` frontmatter apply their reasoning effort to
                // this context (persists on `ctx` until the next override). Inline skill
                // `allowed-tools` apply per-context for the remainder of this run only.
                apply_inline_skill_efforts(ctx, &tool_uses, &results);
                apply_inline_skill_allowed_tools(ctx, &tool_uses, &results);

                target_failures.observe(&tool_uses, &results, turn, &tx);
                let mut reminders = repeated_tools.take_reminders();
                reminders.extend(target_failures.take_reminders());
                if reminders.is_empty() {
                    ctx.messages.push(MessageParam::user(results));
                } else {
                    let mut blocks: Vec<ContentBlockParam> =
                        results.into_iter().map(ContentBlockParam::from).collect();
                    for reminder in reminders {
                        blocks.push(ContentBlockParam::Text(TextBlockParam::new(reminder)));
                    }
                    ctx.messages.push(MessageParam::user(MessageContentParam::Blocks(blocks)));
                }
                persist_main_session(ctx);

                if accepted_structured
                    && let Some(value) = ctx.structured_output.as_ref()
                {
                    // The structured payload is already complete in the tool arguments:
                    // append it as a final assistant JSON text message (keeping Anthropic's
                    // assistant -> user(tool_result) -> assistant alternation valid and
                    // ensuring CLI / Web / subagent "last assistant text" readers get clean
                    // JSON) and finish without spending another model turn.
                    //
                    // Do NOT emit a second AssistantMessage for this turn: the frontend reducer
                    // keys `assistant_message` text on `deltaTurns` and drops it when the turn
                    // already streamed text deltas, losing the JSON. The single AssistantMessage
                    // above already carries the JSON text; when text deltas were emitted during
                    // this turn, forward the JSON as a TextDelta so the frontend appends it
                    // after the tool cards instead of ignoring it.
                    let json_text = serde_json::to_string(value).unwrap_or_else(|_| "null".to_string());
                    ctx.messages.push(MessageParam::assistant(json_text.clone()));
                    if emitted_text_this_turn {
                        let _ = tx.send(AgentEvent::TextDelta { turn, text: json_text });
                    }
                    persist_main_session(ctx);
                    return finish(turn, "end_turn", totals, &tx);
                }

                if ctx.output_schema.is_some() && invalid_attempts >= MAX_STRUCT_RETRIES {
                    tracing::warn!(
                        turn,
                        invalid_attempts,
                        "structured output tool validation failed too many times; stopping"
                    );
                    let reason = format!(
                        "structured output validation failed {MAX_STRUCT_RETRIES} time(s); no valid result was produced"
                    );
                    return fail_structured_output(ctx, turn, &reason, &last_assistant_text, &tx);
                }
        } else {
            retrying_empty_tool_use = false;
            let empty_response = message.content.is_empty() && tool_uses.is_empty();
            if empty_response
                && ctx.output_schema.is_none()
                && matches!(
                    stop_reason.as_ref(),
                    Some(StopReason::EndTurn) | Some(StopReason::StopSequence)
                )
            {
                let message = format!(
                    "model returned an empty response on turn {turn} (stop_reason={stop_label})"
                );
                tracing::warn!(turn, %stop_label, "empty model response");
                let _ = tx.send(AgentEvent::Error { turn, message: message.clone() });
                return Err(AgentLoopError::new(turn, message));
            }
            match stop_reason {
            Some(StopReason::EndTurn) | Some(StopReason::StopSequence) => {
                consecutive_pause_turns = 0;
                let reply_text = message.text();
                ctx.messages.push(message.into());
                persist_main_session(ctx);
                // Background tasks: when `wait_background_on_end` is enabled, wait for active
                // tasks to reach a terminal state before ending the turn (bounded by
                // `async_task_wait_timeout_ms`), then inject the queued `<task-notification>`
                // messages and continue so the model can report their results. Web sessions
                // disable this flag: the session supervisor auto-continues when a task
                // finishes instead of blocking the run. Only the main agent participates:
                // subagents share the registry but must not wait on themselves or drain the
                // parent's queue.
                if ctx.agent_depth == 0
                    && ctx.wait_background_on_end
                    && (ctx.tasks.running_count() > 0 || ctx.tasks.has_pending_model_messages())
                {
                    wait_for_background_tasks(ctx).await;
                    if is_cancelled(ctx) {
                        return Err(cancel_agent_loop(turn, &tx));
                    }
                    if inject_task_notifications(ctx) > 0 {
                        continue;
                    }
                }
                match handle_structured_end_turn(ctx, turn, &reply_text, &mut end_turn_reminders) {
                    StructuredEndTurnOutcome::Continue => continue,
                    StructuredEndTurnOutcome::Done => {
                        return finish(turn, &stop_label, totals, &tx);
                    }
                    StructuredEndTurnOutcome::Exhausted(reason) => {
                        return fail_structured_output(
                            ctx,
                            turn,
                            &reason,
                            &last_assistant_text,
                            &tx,
                        );
                    }
                }
            }
            Some(StopReason::PauseTurn) => {
                consecutive_pause_turns += 1;
                if consecutive_pause_turns > MAX_CONSECUTIVE_PAUSE_TURNS {
                    let error = format!(
                        "model paused (stop_reason=pause_turn) {consecutive_pause_turns} consecutive times on turn {turn}; giving up"
                    );
                    let _ = tx.send(AgentEvent::Error { turn, message: error.clone() });
                    return Err(AgentLoopError::new(turn, error));
                }
                // Keep the paused reply, then append a user continuation so the next request
                // never ends with (or produces) two consecutive assistant messages.
                if !abnormal_tool_stop || !message.content.is_empty() {
                    ctx.messages.push(message.into());
                }
                ctx.inject_user_content(MessageContentParam::Text(
                    PAUSE_CONTINUE_PROMPT.to_string(),
                ));
                persist_main_session(ctx);
            }
            Some(StopReason::MaxTokens) => {
                // A cut-off reply can contain incomplete tool calls; those were stripped above
                // (with a warning) and never executed. Preserve the text portion when present.
                let preserved = abnormal_tool_stop && !message.content.is_empty();
                if preserved {
                    ctx.messages.push(message.into());
                    persist_main_session(ctx);
                }
                let suffix = if preserved {
                    "partial text reply kept without its tool calls"
                } else {
                    "partial reply discarded"
                };
                let message = format!(
                    "model output was cut off: stop_reason=max_tokens on turn {turn} \
                     ({suffix}). Raise OXSY_MAX_TOKENS or split the task."
                );
                let _ = tx.send(AgentEvent::Error { turn, message: message.clone() });
                return Err(AgentLoopError::new(turn, message));
            }
            Some(StopReason::Refusal) => {
                let detail = match &message.stop_details {
                    Some(details) => format!(" ({details:?})"),
                    None => String::new(),
                };
                if abnormal_tool_stop && !message.content.is_empty() {
                    ctx.messages.push(message.into());
                    persist_main_session(ctx);
                }
                let message = format!("model refused the request: stop_reason=refusal on turn {turn}{detail}");
                let _ = tx.send(AgentEvent::Error { turn, message: message.clone() });
                return Err(AgentLoopError::new(turn, message));
            }
            Some(StopReason::ModelContextWindowExceeded) => {
                if abnormal_tool_stop && !message.content.is_empty() {
                    ctx.messages.push(message.into());
                    persist_main_session(ctx);
                }
                let error = format!(
                    "model context window exceeded: stop_reason=model_context_window_exceeded on turn {turn}"
                );
                let _ = tx.send(AgentEvent::Error { turn, message: error.clone() });
                return Err(AgentLoopError::new(turn, error));
            }
            other => {
                let label = other.as_ref().map(|r| r.as_str()).unwrap_or("none");
                if abnormal_tool_stop && !message.content.is_empty() {
                    ctx.messages.push(message.into());
                    persist_main_session(ctx);
                }
                let message = format!("model stopped unexpectedly: stop_reason={label} on turn {turn}");
                let _ = tx.send(AgentEvent::Error { turn, message: message.clone() });
                return Err(AgentLoopError::new(turn, message));
            }
            }
        }
    }
}

/// Build paired error results for tool calls beyond [`MAX_TOOL_CALLS_PER_TURN`]: they are not
/// executed and each gets a clear error `tool_result` so the model knows to reduce the call
/// count. Events mirror a normal call (`ToolUseStart` + error `ToolResult`).
fn cap_overflow_tool_results(
    overflow: &[ToolUseBlock],
    turn: u32,
    tx: &mpsc::UnboundedSender<AgentEvent>,
) -> Vec<ToolResultBlockParam> {
    let mut results = Vec::with_capacity(overflow.len());
    for block in overflow {
        let content = format!(
            "<tool_use_error>Error: 本轮工具调用超过上限，没有执行（最多 {MAX_TOOL_CALLS_PER_TURN} 个）。请减少本轮的 tool_use 数量后重试。</tool_use_error>"
        );
        let result = block.error_result(content.clone());
        let _ = tx.send(AgentEvent::ToolUseStart {
            turn,
            id: block.id.clone(),
            name: block.name.clone(),
            input: block.input.clone(),
        });
        let _ = tx.send(AgentEvent::ToolResult {
            turn,
            id: block.id.clone(),
            name: block.name.clone(),
            summary: format!("超过单轮工具调用上限（{MAX_TOOL_CALLS_PER_TURN}），没有执行"),
            is_error: true,
            duration_ms: 0,
            content,
        });
        results.push(result);
    }
    results
}

/// Record inline base64 images from this turn's tool results in the shared live-image map
/// (when attached), keyed by `tool_use` id, so a background runner can include them in its
/// live partial transcript while the subagent is still running.
fn publish_live_tool_images(
    ctx: &AgentContext,
    tool_uses: &[ToolUseBlock],
    results: &[ToolResultBlockParam],
) {
    let Some(map) = &ctx.live_tool_images else { return };
    let mut collected: Vec<(String, Vec<LiveToolImage>)> = Vec::new();
    for (block, result) in tool_uses.iter().zip(results.iter()) {
        let Some(ToolResultBlockParamContent::Blocks(items)) = &result.content else {
            continue;
        };
        let mut images = Vec::new();
        for item in items {
            let ToolResultBlockParamContentItem::Image(image) = item else {
                continue;
            };
            if let ImageBlockParamSource::Base64(source) = &image.source {
                images.push(LiveToolImage {
                    media_type: source.media_type.as_str().to_string(),
                    data_base64: source.data.clone(),
                });
            }
        }
        if !images.is_empty() {
            collected.push((block.id.clone(), images));
        }
    }
    if collected.is_empty() {
        return;
    }
    let mut guard = map
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    for (id, images) in collected {
        guard.insert(id, images);
    }
}

/// Apply `effort` frontmatter of successfully invoked inline skills to `ctx.reasoning_effort`.
/// Fork skills apply their effort inside their own child runtime instead.
fn apply_inline_skill_efforts(
    ctx: &mut AgentContext,
    tool_uses: &[ToolUseBlock],
    results: &[ToolResultBlockParam],
) {
    for (block, result) in tool_uses.iter().zip(results.iter()) {
        if block.name != crate::prompts::TOOL_SKILL || result.is_error.unwrap_or(false) {
            continue;
        }
        let Some(raw_name) = block.input.get("name").and_then(serde_json::Value::as_str) else {
            continue;
        };
        let name = raw_name.trim().trim_start_matches('/').trim();
        if name.is_empty() {
            continue;
        }
        let effort = ctx
            .skills
            .get(name)
            .filter(|skill| skill.context == crate::skills::definition::SkillContext::Inline)
            .and_then(|skill| skill.effort.clone());
        if let Some(raw_effort) = effort
            && let Some(applied) = ctx.apply_skill_effort(Some(&raw_effort))
        {
            tracing::debug!(skill = %name, effort = %applied, "applied inline skill reasoning effort");
        }
    }
}

/// Apply `allowed-tools` frontmatter of successfully invoked inline skills to this run's
/// per-context allow rules (`ctx.skill_allow_rules`, consulted by `ToolExecutionEnv`).
/// Unlike the old shared `PermissionChecker::add_allow_rules`, these rules never touch the
/// shared checker, never leak into subagents or other sessions, and are cleared when the run
/// ends or a new user turn begins (BUG-02). Fork skills already narrow their child tool pool.
fn apply_inline_skill_allowed_tools(
    ctx: &mut AgentContext,
    tool_uses: &[ToolUseBlock],
    results: &[ToolResultBlockParam],
) {
    for (block, result) in tool_uses.iter().zip(results.iter()) {
        if block.name != crate::prompts::TOOL_SKILL || result.is_error.unwrap_or(false) {
            continue;
        }
        let Some(raw_name) = block.input.get("name").and_then(serde_json::Value::as_str) else {
            continue;
        };
        let name = raw_name.trim().trim_start_matches('/').trim();
        if name.is_empty() {
            continue;
        }
        let allowed_tools = ctx
            .skills
            .get(name)
            .filter(|skill| {
                skill.context == crate::skills::definition::SkillContext::Inline
                    && !skill.allowed_tools.is_empty()
            })
            .map(|skill| skill.allowed_tools.clone());
        let Some(allowed_tools) = allowed_tools else { continue };
        let parsed = crate::permissions::parse_allow_rules(&allowed_tools);
        let mut added = 0usize;
        for rule in parsed {
            if !ctx.skill_allow_rules.iter().any(|existing| existing.raw == rule.raw) {
                ctx.skill_allow_rules.push(rule);
                added += 1;
            }
        }
        if added > 0 {
            tracing::debug!(
                skill = %name,
                rules = added,
                "applied inline skill allowed-tools scoped to current run"
            );
        }
    }
}

/// Compute non-message prompt overhead (system prompt + tool schemas) for post-compaction
/// context size estimates so a compacted history is never judged without them (BUG-33).
fn estimate_ctx_prompt_overhead(ctx: &AgentContext) -> usize {
    crate::context::estimate_prompt_overhead_tokens(
        &ctx.system_prompt.render(),
        &ctx.tools.to_sdk_tools(),
    )
}

/// Compute the structured-output payload that the tool-execution path will accept for this
/// turn, without mutating context. Mirrors the loop's validation order: malformed calls are
/// skipped and the first schema-valid `structured_output` tool call wins.
fn preview_accepted_structured_output(
    schema: Option<&serde_json::Value>,
    tool_uses: &[ToolUseBlock],
    malformed_tool_calls: &std::collections::HashMap<String, String>,
) -> Option<serde_json::Value> {
    let schema = schema?;
    tool_uses.iter().find_map(|block| {
        if block.name != STRUCTURED_OUTPUT_TOOL_NAME {
            return None;
        }
        if malformed_tool_calls.contains_key(&block.id) {
            return None;
        }
        structured::validate_value(schema, &block.input)
            .ok()
            .map(|()| block.input.clone())
    })
}

/// Maximum characters of the last assistant text embedded in a loop error message.
pub const MAX_ERROR_FINAL_TEXT_CHARS: usize = 4000;

/// Truncate `text` for inclusion in an error message (adds `…` when clipped).
fn truncate_final_text(text: &str) -> String {
    let trimmed = text.trim();
    if trimmed.chars().count() <= MAX_ERROR_FINAL_TEXT_CHARS {
        trimmed.to_string()
    } else {
        let mut out: String = trimmed.chars().take(MAX_ERROR_FINAL_TEXT_CHARS).collect();
        out.push('…');
        out
    }
}

/// Append the last assistant text (bounded) and, for the main agent, the session transcript
/// path to `message`. Used by `max_turns` and structured-output failure messages so a cut-off
/// run still surfaces the model's final summary and where the full transcript lives.
fn append_error_context(ctx: &AgentContext, message: &mut String, last_assistant_text: &str) {
    let trimmed = last_assistant_text.trim();
    if !trimmed.is_empty() {
        let probe: String = trimmed.chars().take(120).collect();
        if !message.contains(&probe) {
            message.push_str("\n\nLast assistant message:\n");
            message.push_str(&truncate_final_text(trimmed));
        }
    }
    if ctx.agent_depth == 0
        && !ctx.session_id.trim().is_empty()
        && let Ok(path) = crate::session::transcript_path(&ctx.session_dir, &ctx.session_id)
    {
        message.push_str(&format!("\n\nSession transcript: {}", path.display()));
    }
}

/// Build the error message for exhausting `max_turns`, preserving the last assistant text.
fn max_turns_error_message(ctx: &AgentContext, last_assistant_text: &str) -> String {
    let mut message = format!(
        "max_turns ({}) reached before the model finished the task",
        ctx.max_turns
    );
    append_error_context(ctx, &mut message, last_assistant_text);
    message
}

/// Emit the structured-output failure event and return the loop error (never `TurnDone`:
/// exhausting the retry budget is a failure, so Web's `done.ok` is `false`).
fn fail_structured_output(
    ctx: &AgentContext,
    turn: u32,
    reason: &str,
    last_assistant_text: &str,
    tx: &mpsc::UnboundedSender<AgentEvent>,
) -> Result<TurnDone, AgentLoopError> {
    let mut message = format!("structured output not produced on turn {turn}: {reason}");
    append_error_context(ctx, &mut message, last_assistant_text);
    let _ = tx.send(AgentEvent::Error { turn, message: message.clone() });
    Err(AgentLoopError::new(turn, message))
}

/// Result of [`handle_structured_end_turn`].
enum StructuredEndTurnOutcome {
    /// A reminder user message was pushed; run another model turn.
    Continue,
    /// The structured result is captured (or no schema is configured); finish normally.
    Done,
    /// The reminder budget or `max_turns` was exhausted without a valid result; fail.
    Exhausted(String),
}

/// At `end_turn` with an unmet `output_schema`, try to capture JSON from the assistant text;
/// otherwise push a reminder user message (when retry budget and `max_turns` allow).
fn handle_structured_end_turn(
    ctx: &mut AgentContext,
    turn: u32,
    reply_text: &str,
    end_turn_reminders: &mut u32,
) -> StructuredEndTurnOutcome {
    let Some(schema) = ctx.output_schema.as_ref() else {
        return StructuredEndTurnOutcome::Done;
    };
    if ctx.structured_output.is_some() {
        return StructuredEndTurnOutcome::Done;
    }
    let mut errors = Vec::new();
    if let Some(candidate) = structured::extract_json_candidate(reply_text) {
        match structured::validate_value(schema, &candidate) {
            Ok(()) => {
                ctx.structured_output = Some(candidate);
                return StructuredEndTurnOutcome::Done;
            }
            Err(errs) => errors = errs,
        }
    }
    if *end_turn_reminders >= MAX_END_TURN_REMINDERS {
        tracing::warn!(
            turn,
            reminders = *end_turn_reminders,
            "structured output not produced at end_turn and reminder budget exhausted"
        );
        return StructuredEndTurnOutcome::Exhausted(format!(
            "end_turn reminder budget exhausted ({MAX_END_TURN_REMINDERS} reminders) without a schema-valid JSON result"
        ));
    }
    if turn >= ctx.max_turns {
        tracing::warn!(
            turn,
            max_turns = ctx.max_turns,
            "structured output not produced before max_turns"
        );
        return StructuredEndTurnOutcome::Exhausted(format!(
            "max_turns ({}) reached before a schema-valid JSON result was produced",
            ctx.max_turns
        ));
    }
    *end_turn_reminders += 1;
    let reminder = structured::end_turn_reminder_message(&errors);
    ctx.inject_user_content(MessageContentParam::Text(reminder));
    persist_main_session(ctx);
    StructuredEndTurnOutcome::Continue
}

/// Persist the main agent's conversation after its history changed.
///
/// Only `agent_depth == 0` contexts write session files (subagents use their own transcript
/// directory). Writes are full overwrites of `<session_dir>/<session_id>.jsonl`; the cwd ->
/// session index is refreshed alongside. Every failure is logged and never interrupts the
/// loop.
fn persist_main_session(ctx: &AgentContext) {
    if ctx.agent_depth != 0 || ctx.session_id.trim().is_empty() {
        return;
    }
    if let Err(err) = crate::session::save_session(&ctx.session_dir, &ctx.session_id, &ctx.messages) {
        tracing::warn!(
            session_id = %ctx.session_id,
            dir = %ctx.session_dir.display(),
            %err,
            "failed to persist session transcript"
        );
    }
    if let Err(err) = crate::session::update_session_index(&ctx.session_dir, &ctx.cwd, &ctx.session_id) {
        tracing::warn!(
            session_id = %ctx.session_id,
            dir = %ctx.session_dir.display(),
            %err,
            "failed to update session index"
        );
    }
    // Persist the last API-reported context size alongside the transcript so a restart (which
    // drops the in-memory slot) does not fall back to the heuristic estimate for the context
    // meter and the next compaction decision.
    crate::session_meta::record_last_context_tokens(
        &ctx.session_dir,
        &ctx.session_id,
        ctx.last_context_tokens,
    );
}

/// Whether this agent has been asked to stop through its cooperative cancel flag.
fn is_cancelled(ctx: &AgentContext) -> bool {
    ctx.cancel_flag
        .as_ref()
        .is_some_and(|flag| flag.load(Ordering::SeqCst))
}

/// Emit the cancellation error event and build the loop error returned by the caller.
fn cancel_agent_loop(turn: u32, tx: &mpsc::UnboundedSender<AgentEvent>) -> AgentLoopError {
    let message = CANCELLED_ERROR_MESSAGE.to_string();
    let _ = tx.send(AgentEvent::Error { turn, message: message.clone() });
    AgentLoopError::new(turn, message)
}

/// Drain queued `send_message` messages from the shared inbox into history as user messages.
///
/// For the main agent (`agent_depth == 0`) each drained message is also reported as
/// [`AgentEvent::InboxMessage`] so the session event stream can emit `user_message` events.
async fn drain_inbox(ctx: &mut AgentContext, tx: &mpsc::UnboundedSender<AgentEvent>) -> usize {
    let Some(inbox) = ctx.inbox.clone() else { return 0 };
    let queued: Vec<String> = {
        let mut guard = inbox.lock().await;
        std::mem::take(&mut *guard)
    };
    if queued.is_empty() {
        return 0;
    }
    let count = queued.len();
    for message in &queued {
        if ctx.agent_depth == 0 {
            let _ = tx.send(AgentEvent::InboxMessage { text: message.clone() });
            // Merge into a trailing user message (for example a `tool_result` message) so the
            // history never contains two consecutive user messages. Internal mid-run delivery
            // keeps the current run's inline skill `allowed-tools` intact (A-17).
            ctx.inject_user_content(MessageContentParam::Text(message.clone()));
        } else {
            // Child inbox: messages come from the main agent's `send_message`. Mark the
            // channel clearly (ZCode's "Message from coordinator") so the subagent treats it
            // as coordinator input and can answer mid-task with `respond_to_parent`.
            let wrapped = format!(
                "Message from the main agent:\n{message}\n\nIf this asks for a reply before you finish, respond with `respond_to_parent`; otherwise continue your task unless the main agent explicitly changed or ended it."
            );
            ctx.inject_user_content(MessageContentParam::Text(wrapped));
        }
    }
    if let Some(task_id) = &ctx.task_id {
        // Only clear the messages actually drained above: a `send_message` racing with the
        // drain stays in `pending_messages` (and its inbox push is still in flight), so the
        // runner/finalizer will observe and deliver it instead of losing it.
        ctx.tasks.clear_pending_messages_exact(task_id, &queued);
    }
    count
}

/// Drain queued model-only messages (finished-task `<task-notification>` blocks plus
/// mid-run `<subagent-message>` updates from `respond_to_parent`) into the main agent's
/// history as a single batched user message. Batching keeps one model step for a burst of
/// workers finishing together (ZCode's notification batch) and preserves order:
/// task notifications first, then subagent messages. Returns how many messages were
/// folded into the injected message.
fn inject_task_notifications(ctx: &mut AgentContext) -> usize {
    let mut notifications = ctx.tasks.drain_notifications();
    let parent_messages = ctx.tasks.drain_parent_messages();
    let count = notifications.len() + parent_messages.len();
    if count == 0 {
        return 0;
    }
    notifications.extend(parent_messages);
    let batched = notifications.join("\n\n");
    tracing::debug!(count, chars = batched.len(), "injecting batched task/subagent notifications");
    // Merge with a trailing user message (e.g. a `tool_result` message) instead of pushing a
    // second consecutive user message. Internal injection keeps the run's inline skill rules.
    ctx.inject_user_content(MessageContentParam::Text(batched));
    count
}

/// Wait until every active background task reaches a terminal state. The whole wait is
/// bounded by `ctx.async_task_wait_timeout_ms`; on timeout the wait simply stops (the tasks
/// keep running in the background).
async fn wait_for_background_tasks(ctx: &AgentContext) {
    let cancel = ctx.cancel_flag.clone();
    // `Instant + Duration` panics on overflow for a huge configured timeout; clamp instead.
    let now = tokio::time::Instant::now();
    let deadline = now
        .checked_add(Duration::from_millis(ctx.async_task_wait_timeout_ms))
        .or_else(|| now.checked_add(Duration::from_secs(365 * 24 * 60 * 60)))
        .unwrap_or(now);
    loop {
        if is_cancelled(ctx) {
            tracing::debug!("cancelled while waiting for background tasks");
            return;
        }
        let active = ctx.tasks.active_ids();
        if active.is_empty() {
            return;
        }
        for id in active {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                tracing::debug!("timed out waiting for background tasks");
                return;
            }
            let wait = ctx.tasks.wait_for_terminal(&id, remaining);
            let state = match cancel.clone() {
                Some(flag) => {
                    tokio::select! {
                        biased;
                        _ = wait_for_cancel(flag) => {
                            tracing::debug!(task_id = %id, "cancelled while waiting for background task");
                            return;
                        }
                        state = wait => state,
                    }
                }
                None => wait.await,
            };
            match state {
                Some(state) if state.status.is_terminal() => {}
                _ => {
                    tracing::debug!(task_id = %id, "timed out waiting for background task");
                    return;
                }
            }
        }
        // Re-check active ids in case new tasks were registered while waiting (still bounded
        // by the same deadline).
    }
}

/// Build usage attribution metadata for one model call from the current agent context.
///
/// Returns `None` when no usage store is attached (CLI / tests without a ledger). Every field
/// is an owned clone so the caller can keep mutably borrowing `ctx` after the call.
fn build_usage_meta(ctx: &AgentContext, source: UsageSource, turn: u32) -> Option<UsageMeta> {
    let store = ctx.usage_store.as_ref()?;
    let is_main = ctx.agent_depth == 0;
    let agent_id = if is_main {
        Some("main".to_string())
    } else {
        ctx.task_id
            .clone()
            .or_else(|| Some(ctx.caller_id.clone()))
    };
    let agent_type = ctx
        .agent_type
        .clone()
        .unwrap_or_else(|| if is_main { "main" } else { "subagent" }.to_string());
    let parent_agent_id = if is_main {
        None
    } else {
        ctx.tool_ctx.parent_agent.as_ref().and_then(|parent| {
            parent
                .caller_id
                .clone()
                .or_else(|| parent.tool_ctx.caller_id.clone())
        })
    };
    Some(UsageMeta {
        store: std::sync::Arc::clone(store),
        source,
        actor_id: None,
        project_id: ctx.tool_ctx.project_id.clone(),
        project_name: ctx.project_name.clone(),
        session_id: Some(ctx.session_id.clone()),
        session_title: ctx.session_title.clone(),
        run_id: ctx.run_id.clone(),
        agent_id,
        agent_type: Some(agent_type),
        parent_agent_id,
        task_id: ctx.task_id.clone(),
        turn: Some(turn),
        requested_model: ctx.model.clone(),
        provider_hint: None,
    })
}

/// Maximum local-truncation retries after a context-window overflow (400 prompt-too-long /
/// `context_length_exceeded`) within a single model turn.
const MAX_CONTEXT_OVERFLOW_RECOVERIES: u32 = 3;

/// Deterministically trim `ctx.messages` after a context-window overflow so the next attempt
/// fits in a smaller real window. Shrinks to a smaller fraction of the current estimate on
/// each successive attempt (60% → 35% → 20%) because gateways that omit `context_window` do
/// not tell us their real limit. Returns the number of dropped messages (0 = nothing to drop).
fn truncate_for_context_overflow(ctx: &mut AgentContext, attempt: u32) -> usize {
    let est = crate::context::estimate_tokens(&ctx.messages);
    let pct: usize = match attempt {
        1 => 60,
        2 => 35,
        _ => 20,
    };
    let target = ((est * pct) / 100).min(est.saturating_sub(1)).max(1);
    crate::context::compact::local_truncate_messages(&mut ctx.messages, target)
}

/// Run the per-request context pipeline (design doc §3.1 step 3, simplified):
///
/// 1. **microcompact** — when enabled and the context exceeds 9/10 of the (resolved)
///    autocompact threshold, clear the content of old tool results (cheap, no API call);
/// 2. **autocompact** — when the context approaches the threshold, summarize the
///    conversation with the same provider (no tools) and replace the history with the
///    summary; a failure is logged and never interrupts the main loop;
/// 3. **attachments** — collect volatile context (e.g. a date rollover) and append each as
///    a meta user message.
async fn prepare_request_context(
    ctx: &mut AgentContext,
    turn: u32,
    tx: &mpsc::UnboundedSender<AgentEvent>,
) {
    // Resolve the threshold for the model that will actually serve this request: when the
    // run switched to a fallback model (`run_effective_model`), its context window governs
    // both microcompact and autocompact, not the failing primary model's window (BUG-03).
    let threshold_model = ctx
        .run_effective_model
        .as_deref()
        .map(str::trim)
        .filter(|model| !model.is_empty())
        .unwrap_or(ctx.model.as_str());
    let resolved = crate::context::resolved_auto_compact_threshold(
        threshold_model,
        &ctx.compact,
        &ctx.model_limits,
    );
    let mut compact = ctx.compact.clone();
    compact.auto_compact_threshold_tokens = resolved;
    if should_microcompact(&ctx.messages, ctx.last_context_tokens, &compact) {
        let estimate_before = crate::context::estimate_tokens(&ctx.messages);
        let stats = microcompact(&mut ctx.messages, compact.microcompact_keep_tool_results);
        if stats.cleared > 0 {
            // The last API-reported context size still counts the tool results that were just
            // cleared. Subtract the freed share proportionally instead of discarding the
            // measurement: clearing it to `None` would make the autocompact check below fall
            // back to the heuristic estimate, which underestimates code/JSON/Chinese-heavy
            // histories and can skip compaction while the real prompt is already over the
            // threshold.
            let estimate_after = crate::context::estimate_tokens(&ctx.messages);
            let adjusted = crate::context::deduct_microcompact_tokens(
                ctx.last_context_tokens,
                estimate_before,
                estimate_after,
            );
            tracing::debug!(
                turn,
                cleared = stats.cleared,
                kept = stats.kept,
                chars_freed = stats.chars_freed,
                estimate_before,
                estimate_after,
                context_tokens_before = ?ctx.last_context_tokens,
                context_tokens_after = ?adjusted,
                "microcompact cleared old tool results"
            );
            ctx.last_context_tokens = adjusted;
        }
    }

    if compact.auto_compact {
        // The summarizer call is attributed to `context.compact` with the same session/project/
        // agent attribution as this round's chat call. When running on a sticky fallback
        // model, summarize with that provider too (the primary model is failing).
        let compact_usage = build_usage_meta(ctx, UsageSource::ContextCompact, turn);
        let compact_provider: Option<Arc<dyn LlmProvider>> = ctx
            .run_effective_model
            .as_ref()
            .and_then(|model| {
                if let Some(llm) = &ctx.run_effective_llm {
                    return Some(Arc::clone(llm));
                }
                ctx.llm_factory
                    .as_ref()
                    .and_then(|factory| factory(model).ok())
            });
        let compact_llm: &dyn LlmProvider =
            compact_provider.as_deref().unwrap_or(ctx.llm.as_ref());
        // Full pre-compaction transcript archive path for read-back. Written BEFORE compaction
        // from the exact in-memory history that is about to be summarized, because
        // `persist_main_session` overwrites `<session_id>.jsonl` (BUG-29). Only write it when
        // `autocompact_with_retry` will actually run (same threshold predicate); otherwise a
        // long session would serialize and fsync its whole history on every request only to
        // delete the file immediately when compaction is skipped (A-01). Removed again if
        // compaction is skipped or fails without truncating anything.
        let mut archive_path: Option<std::path::PathBuf> = None;
        if ctx.agent_depth == 0
            && !ctx.session_id.trim().is_empty()
            && !ctx.messages.is_empty()
            && should_autocompact(&ctx.messages, ctx.last_context_tokens, &compact)
        {
            match crate::session::precompact_archive_path(&ctx.session_dir, &ctx.session_id)
                .and_then(|path| {
                    crate::session::save_transcript_to_path(&path, &ctx.messages)?;
                    Ok(path)
                }) {
                Ok(path) => archive_path = Some(path),
                Err(err) => {
                    tracing::warn!(%err, "failed to write pre-compaction archive transcript");
                }
            }
        }
        let messages_len_before = ctx.messages.len();
        let transcript_path = archive_path.as_deref();
        let cancel = ctx.cancel_flag.clone();
        let mut on_compact_retry = |notice: &crate::providers::LlmRetryNotice| {
            let _ = tx.send(AgentEvent::LlmRetry {
                attempt: notice.attempt,
                max_attempts: notice.max_attempts,
                delay_ms: notice.delay_ms,
                reason: notice.reason.clone(),
                model: notice.model.clone(),
                phase: notice.phase.clone(),
            });
        };
        let outcome = match cancel {
            Some(flag) => {
                let compact_future = autocompact_with_retry(
                    &mut ctx.messages,
                    compact_llm,
                    &compact,
                    ctx.last_context_tokens,
                    compact_usage.as_ref(),
                    Some(&mut on_compact_retry),
                    transcript_path,
                );
                tokio::select! {
                    biased;
                    _ = wait_for_cancel(flag) => {
                        tracing::debug!(turn, "autocompact cancelled; skipping context pipeline");
                        if let Some(path) = &archive_path {
                            let _ = std::fs::remove_file(path);
                        }
                        return;
                    }
                    outcome = compact_future => Some(outcome),
                }
            }
            None => Some(
                autocompact_with_retry(
                    &mut ctx.messages,
                    compact_llm,
                    &compact,
                    ctx.last_context_tokens,
                    compact_usage.as_ref(),
                    Some(&mut on_compact_retry),
                    transcript_path,
                )
                .await,
            ),
        };
        let Some(outcome) = outcome else { return };
        match outcome {
            AutoCompactOutcome::Compacted { tokens_before, tokens_after, ref summary } => {
                tracing::info!(turn, tokens_before, tokens_after, "autocompact replaced the conversation with a summary");
                // Keep a non-None estimate including system prompt + tool schema overhead
                // (20–40k tokens that pure message estimation omits, BUG-33) so the very next
                // request does not underestimate context size until the API reports usage.
                let overhead = estimate_ctx_prompt_overhead(ctx);
                ctx.last_context_tokens = Some(tokens_after.saturating_add(overhead));
                // Persist immediately: even if the turn is cancelled right after compaction,
                // the disk transcript must hold the compacted history instead of the old one.
                persist_main_session(ctx);
                // SessionMemory (simplified): keep every autocompact summary for the main
                // session in `<session_id>.memory.md`. Failures only warn.
                if ctx.agent_depth == 0 && !ctx.session_id.trim().is_empty() {
                    if let Err(err) = crate::session::append_session_memory(
                        &ctx.session_dir,
                        &ctx.session_id,
                        summary,
                    ) {
                        tracing::warn!(%err, "failed to append autocompact summary to session memory");
                    }
                }
            }
            AutoCompactOutcome::Failed { message } => {
                tracing::warn!(turn, %message, "autocompact failed; continuing with local degradation");
                // Local deterministic truncation happened inside autocompact. Keep the
                // pre-compaction archive when truncation actually dropped messages (it holds
                // the only surviving copy of the dropped evidence); otherwise remove the
                // unused snapshot.
                let overhead = estimate_ctx_prompt_overhead(ctx);
                let remaining_estimate = crate::context::estimate_tokens(&ctx.messages);
                if ctx.messages.len() >= messages_len_before
                    && let Some(path) = &archive_path
                {
                    let _ = std::fs::remove_file(path);
                }
                ctx.last_context_tokens =
                    Some(remaining_estimate.saturating_add(overhead));
            }
            AutoCompactOutcome::Skipped { .. } => {
                // Nothing changed; do not leave an orphan archive snapshot behind.
                if let Some(path) = &archive_path {
                    let _ = std::fs::remove_file(path);
                }
            }
        }
    }

    let view = ContextView {
        cwd: &ctx.cwd,
        model: &ctx.model,
        turn,
        message_count: ctx.messages.len(),
    };
    let attachments = ctx.attachments.collect(&view);
    for attachment in attachments {
        tracing::debug!(turn, source = %attachment.source, "injecting attachment");
        if attachment.source == "date_change"
            && let Some(day) = date_from_change_reminder(&attachment.content)
        {
            // Keep the meta message's `# currentDate` in sync with the rollover reminder so a
            // long-lived context (and any child derived from it) never shows a stale date.
            ctx.user_context.current_date = day.to_string();
        }
        // Merge into a trailing user message (for example the `tool_result` message produced
        // by the previous turn) instead of creating two consecutive user messages. Internal
        // injection keeps the current run's inline skill `allowed-tools` (A-17).
        ctx.inject_user_content(MessageContentParam::Text(attachment.content));
    }
}

/// Extract `YYYY-MM-DD` from a date rollover reminder produced by `DateChangeProvider`.
fn date_from_change_reminder(content: &str) -> Option<&str> {
    let rest = content.split("Today's date is now ").nth(1)?;
    let day = rest.split(['.', '\n']).next()?.trim();
    (!day.is_empty()).then_some(day)
}

fn finish(
    turn: u32,
    stop_reason: &str,
    usage: UsageTotals,
    tx: &mpsc::UnboundedSender<AgentEvent>,
) -> Result<TurnDone, AgentLoopError> {
    let done = TurnDone { turns: turn, stop_reason: stop_reason.to_string(), usage };
    let _ = tx.send(AgentEvent::TurnDone(done.clone()));
    Ok(done)
}

fn usage_from_sdk(usage: &Usage) -> UsageTotals {
    UsageTotals {
        input_tokens: usage.input_tokens,
        output_tokens: usage.output_tokens,
        cache_read_input_tokens: usage.cache_read_input_tokens.unwrap_or(0),
        cache_creation_input_tokens: usage.cache_creation_input_tokens.unwrap_or(0),
    }
}

/// 模型调用日志使用的归属上下文（项目 / 会话 / 后台任务）。
fn llm_log_context(ctx: &AgentContext) -> crate::logs::LogContext {
    crate::logs::LogContext {
        project_id: ctx.tool_ctx.project_id.clone(),
        session_id: (!ctx.session_id.trim().is_empty()).then(|| ctx.session_id.clone()),
        task_id: ctx.task_id.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::attachments::{AttachmentCollector, DateChangeProvider};
    use crate::context::user_context::UserContext;
    use crate::core::context::AgentContext;
    use crate::providers::{
        LlmError, LlmProvider, LlmTurnRequest, LlmTurnResponse, TextCallback, ThinkingCallback,
    };
    use crate::tools::contract::ToolImage;
    use crate::tools::{Tool, ToolContext, ToolError, ToolRegistry, ToolResult};
    use anthropic::types::messages::{ContentBlockParam, Message, MessageContentParam};
    use async_trait::async_trait;
    use serde_json::{Value, json};
    use std::collections::VecDeque;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    // ---------- fakes ----------

    struct EchoTool;

    #[async_trait]
    impl Tool for EchoTool {
        fn name(&self) -> &str {
            "echo"
        }
        fn description(&self) -> &str {
            "echo text"
        }
        fn input_schema(&self) -> Value {
            json!({
                "type": "object",
                "properties": {"text": {"type": "string"}},
                "required": ["text"]
            })
        }
        async fn call(&self, input: Value, _ctx: &ToolContext) -> Result<ToolResult, ToolError> {
            let text = input["text"].as_str().unwrap_or("").to_string();
            Ok(ToolResult::ok(format!("echo:{text}")).with_summary(format!("echo {text} → exit 0, 0.0s")))
        }
    }

    struct FailingTargetTool;

    #[async_trait]
    impl Tool for FailingTargetTool {
        fn name(&self) -> &str {
            "fetch_probe"
        }
        fn description(&self) -> &str {
            "simulate a target request timeout"
        }
        fn input_schema(&self) -> Value {
            json!({
                "type": "object",
                "properties": {"url": {"type": "string"}},
                "required": ["url"]
            })
        }
        async fn call(&self, _input: Value, _ctx: &ToolContext) -> Result<ToolResult, ToolError> {
            Ok(ToolResult::error(
                "request failed: error sending request: operation timed out",
            ))
        }
    }

    struct NamedTool(&'static str);

    #[async_trait]
    impl Tool for NamedTool {
        fn name(&self) -> &str {
            self.0
        }
        fn description(&self) -> &str {
            "named test tool"
        }
        fn input_schema(&self) -> Value {
            json!({"type": "object", "properties": {}})
        }
        async fn call(&self, _input: Value, _ctx: &ToolContext) -> Result<ToolResult, ToolError> {
            Ok(ToolResult::ok("ok"))
        }
        fn is_read_only(&self, _input: &Value) -> bool {
            true
        }
    }

    /// Test tool that counts how many times it was actually invoked (used to verify the
    /// commander hard gate rejects hidden tool calls without reaching the handler).
    struct CountingNamedTool {
        name: &'static str,
        calls: Arc<AtomicUsize>,
        concurrency_safe: bool,
    }

    impl CountingNamedTool {
        fn new(name: &'static str, calls: Arc<AtomicUsize>, concurrency_safe: bool) -> Self {
            Self { name, calls, concurrency_safe }
        }
    }

    #[async_trait]
    impl Tool for CountingNamedTool {
        fn name(&self) -> &str {
            self.name
        }
        fn description(&self) -> &str {
            "counting test tool"
        }
        fn input_schema(&self) -> Value {
            json!({"type": "object", "properties": {}})
        }
        async fn call(&self, _input: Value, _ctx: &ToolContext) -> Result<ToolResult, ToolError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(ToolResult::ok(format!("{} executed", self.name)))
        }
        fn is_read_only(&self, _input: &Value) -> bool {
            true
        }
        fn is_concurrency_safe(&self, _input: &Value) -> bool {
            self.concurrency_safe
        }
    }

    #[derive(Clone)]
    enum ScriptedReply {
        Message { deltas: Vec<String>, message: Value },
        MessageWithThinking { thinking: Vec<String>, deltas: Vec<String>, message: Value },
        Fail(String),
    }

    #[derive(Debug, Clone)]
    struct SeenRequest {
        system: String,
        messages: Value,
        tool_count: usize,
        tool_names: Vec<String>,
        tools: Vec<Value>,
        reasoning_effort: Option<String>,
    }

    #[derive(Clone)]
    struct ScriptedProvider {
        replies: Arc<Mutex<VecDeque<ScriptedReply>>>,
        seen: Arc<Mutex<Vec<SeenRequest>>>,
    }

    impl ScriptedProvider {
        fn new(replies: Vec<ScriptedReply>) -> Self {
            Self {
                replies: Arc::new(Mutex::new(replies.into())),
                seen: Arc::new(Mutex::new(Vec::new())),
            }
        }
        fn seen(&self) -> Vec<SeenRequest> {
            self.seen.lock().unwrap().clone()
        }
    }

    #[async_trait]
    impl LlmProvider for ScriptedProvider {
        async fn stream_turn<'a>(
            &'a self,
            req: LlmTurnRequest<'a>,
            on_text: crate::providers::TextCallback<'a>,
            on_thinking: crate::providers::ThinkingCallback<'a>,
        ) -> Result<LlmTurnResponse, LlmError> {
            self.seen.lock().unwrap().push(SeenRequest {
                system: req.system.to_string(),
                messages: serde_json::to_value(req.messages).unwrap(),
                tool_count: req.tools.len(),
                tool_names: req
                    .tools
                    .iter()
                    .filter_map(|tool| {
                        serde_json::to_value(tool)
                            .ok()
                            .and_then(|v| v.get("name").and_then(Value::as_str).map(str::to_string))
                    })
                    .collect(),
                tools: req.tools.iter().filter_map(|t| serde_json::to_value(t).ok()).collect(),
                reasoning_effort: req.reasoning_effort.map(str::to_string),
            });
            let reply = self
                .replies
                .lock()
                .unwrap()
                .pop_front()
                .ok_or_else(|| LlmError::new("scripted replies exhausted"))?;
            match reply {
                ScriptedReply::Fail(message) => Err(LlmError::new(message)),
                ScriptedReply::Message { deltas, message } => {
                    for delta in &deltas {
                        on_text(delta);
                    }
                    let message: Message = serde_json::from_value(message)
                        .map_err(|e| LlmError::new(format!("bad scripted message: {e}")))?;
                    let stop_reason = message.stop_reason.clone();
                    crate::providers::llm::record_success(
                        req.usage,
                        "test-model",
                        "anthropic",
                        &message,
                    );
                    Ok(LlmTurnResponse {
                        message,
                        stop_reason,
                        malformed_tool_calls: Default::default(),
                        effective_model: "test-model".into(),
                        provider: "anthropic".into(),
                    })
                }
                ScriptedReply::MessageWithThinking { thinking, deltas, message } => {
                    for delta in &thinking {
                        on_thinking(delta);
                    }
                    for delta in &deltas {
                        on_text(delta);
                    }
                    let message: Message = serde_json::from_value(message)
                        .map_err(|e| LlmError::new(format!("bad scripted message: {e}")))?;
                    let stop_reason = message.stop_reason.clone();
                    crate::providers::llm::record_success(
                        req.usage,
                        "test-model",
                        "anthropic",
                        &message,
                    );
                    Ok(LlmTurnResponse {
                        message,
                        stop_reason,
                        malformed_tool_calls: Default::default(),
                        effective_model: "test-model".into(),
                        provider: "anthropic".into(),
                    })
                }
            }
        }
    }

    fn message_json(content: Value, stop_reason: &str) -> Value {
        json!({
            "id": "msg_test",
            "type": "message",
            "role": "assistant",
            "model": "test-model",
            "content": content,
            "stop_reason": stop_reason,
            "stop_sequence": null,
            "usage": {
                "input_tokens": 12,
                "output_tokens": 7,
                "cache_read_input_tokens": 0,
                "cache_creation_input_tokens": 0
            }
        })
    }

    fn text_block(text: &str) -> Value {
        json!({"type": "text", "text": text})
    }

    /// A valid structured summarizer reply (`<analysis>` + a `<summary>` longer than the
    /// 200-character minimum) whose summary body starts with `label`.
    fn valid_summary(label: &str) -> String {
        let padding =
            "Targets, endpoints, credentials and ruled-out paths are preserved in detail. ".repeat(4);
        format!(
            "<analysis>\nChronological notes for {label}.\n</analysis>\n<summary>\n{label}\n{padding}\n</summary>"
        )
    }

    fn tool_use_block(id: &str, name: &str, input: Value) -> Value {
        json!({"type": "tool_use", "id": id, "name": name, "input": input})
    }

    /// Point session persistence at a unique temp directory so tests never touch
    /// `~/.0xsy/sessions` and never race on `index.json`.
    fn isolate_session(ctx: &mut AgentContext) {
        let dir = std::env::temp_dir()
            .join("oxsy-agent-loop-test-sessions")
            .join(format!("{}-{}", std::process::id(), ctx.session_id));
        ctx.session_dir = dir;
    }

    fn test_ctx(provider: ScriptedProvider, max_turns: u32) -> AgentContext {
        let mut registry = ToolRegistry::new();
        registry.register(Arc::new(EchoTool));
        ctx_with_registry(provider, registry, max_turns)
    }

    /// Build a test context over an explicit registry (shared setup with [`test_ctx`]).
    fn ctx_with_registry(
        provider: ScriptedProvider,
        registry: ToolRegistry,
        max_turns: u32,
    ) -> AgentContext {
        let cfg = crate::config::Config {
            model: "test-model".into(),
            max_turns,
            cwd: PathBuf::from("."),
            ..crate::config::Config::default()
        };
        let mut ctx = AgentContext::from_config(&cfg, Arc::new(provider), Arc::new(registry));
        ctx.system_prompt = "test system prompt".into();
        // Deterministic user context: every request gets a fixed meta message 0.
        ctx.user_context = UserContext::date_only("2026-01-01");
        ctx.tool_ctx.tool_output_dir = std::env::temp_dir().join("oxsy-agent-loop-tests");
        isolate_session(&mut ctx);
        ctx.push_user_message("hello");
        ctx
    }

    /// `request_messages()` prepends the user-context meta message, so history entry `i`
    /// appears at request index `i + META_OFFSET`.
    const META_OFFSET: usize = 1;

    /// Concatenated text of a message (plain string or text blocks).
    fn message_text(message: &MessageParam) -> String {
        match message.content().as_deref() {
            Some(MessageContentParam::Text(text)) => text.clone(),
            Some(MessageContentParam::Blocks(blocks)) => blocks
                .iter()
                .filter_map(|block| match block {
                    ContentBlockParam::Text(text) => Some(text.text.clone()),
                    _ => None,
                })
                .collect::<Vec<_>>()
                .join(""),
            _ => String::new(),
        }
    }

    fn drain(rx: &mut mpsc::UnboundedReceiver<AgentEvent>) -> Vec<AgentEvent> {
        let mut events = Vec::new();
        while let Ok(event) = rx.try_recv() {
            events.push(event);
        }
        events
    }

    // ---------- tests ----------

    #[tokio::test]
    async fn main_agent_records_usage_per_turn() {
        let dir = crate::agents::testing::TempDir::new("agent-loop-usage-main");
        let store = crate::usage::UsageStore::open(dir.path().join("usage.jsonl"));
        let provider = ScriptedProvider::new(vec![ScriptedReply::Message {
            deltas: vec!["hi".into()],
            message: message_json(json!([text_block("hi")]), "end_turn"),
        }]);
        let mut ctx = test_ctx(provider, 5);
        ctx.usage_store = Some(Arc::clone(&store));
        ctx.session_id = "sess-usage-main".into();
        ctx.tool_ctx.project_id = Some("proj-main".into());
        ctx.project_name = Some("Project Main".into());
        ctx.session_title = Some("Session Main".into());
        ctx.run_id = Some("run-main-1".into());

        let (tx, _rx) = mpsc::unbounded_channel();
        let done = run_agent_loop(&mut ctx, tx).await.unwrap();
        assert_eq!(done.turns, 1);

        let records = store.query_all(&crate::usage::UsageFilter::default());
        assert_eq!(records.len(), 1, "exactly one usage record per successful turn");
        let record = &records[0];
        assert_eq!(record.source, UsageSource::ChatMain);
        assert_eq!(record.agent_id.as_deref(), Some("main"));
        assert_eq!(record.agent_type.as_deref(), Some("main"));
        assert_eq!(record.turn, Some(1));
        assert_eq!(record.model, "test-model");
        assert_eq!(record.requested_model, "test-model");
        assert_eq!(record.provider, "anthropic");
        assert_eq!(record.project_id.as_deref(), Some("proj-main"));
        assert_eq!(record.project_name.as_deref(), Some("Project Main"));
        assert_eq!(record.session_id.as_deref(), Some("sess-usage-main"));
        assert_eq!(record.session_title.as_deref(), Some("Session Main"));
        assert_eq!(record.run_id.as_deref(), Some("run-main-1"));
        assert!(record.parent_agent_id.is_none());
        assert!(record.task_id.is_none());
        assert_eq!(record.input_tokens, 12);
        assert_eq!(record.output_tokens, 7);
    }

    #[tokio::test]
    async fn llm_retry_notices_become_agent_events() {
        struct RetryingProvider;
        #[async_trait]
        impl LlmProvider for RetryingProvider {
            async fn stream_turn<'a>(
                &'a self,
                mut req: LlmTurnRequest<'a>,
                _on_text: TextCallback<'a>,
                _on_thinking: ThinkingCallback<'a>,
            ) -> Result<LlmTurnResponse, LlmError> {
                if let Some(callback) = req.on_retry.as_deref_mut() {
                    callback(&crate::providers::LlmRetryNotice {
                        attempt: 1,
                        max_attempts: 4,
                        delay_ms: 500,
                        reason: "HTTP 429 overloaded".into(),
                        model: "retry-model".into(),
                        phase: "retry".into(),
                    });
                }
                let message: Message = serde_json::from_value(message_json(
                    json!([text_block("ok")]),
                    "end_turn",
                ))
                .unwrap();
                let stop_reason = message.stop_reason.clone();
                Ok(LlmTurnResponse {
                    message,
                    stop_reason,
                    malformed_tool_calls: Default::default(),
                    effective_model: "test-model".into(),
                    provider: "anthropic".into(),
                })
            }
        }

        let mut registry = ToolRegistry::new();
        registry.register(Arc::new(EchoTool));
        let cfg = crate::config::Config {
            model: "test-model".into(),
            max_turns: 10,
            cwd: PathBuf::from("."),
            ..crate::config::Config::default()
        };
        let mut ctx =
            AgentContext::from_config(&cfg, Arc::new(RetryingProvider), Arc::new(registry));
        ctx.system_prompt = "test system prompt".into();
        ctx.user_context = UserContext::date_only("2026-01-01");
        ctx.tool_ctx.tool_output_dir = std::env::temp_dir().join("oxsy-agent-loop-tests");
        isolate_session(&mut ctx);
        ctx.push_user_message("hello");

        let (tx, mut rx) = mpsc::unbounded_channel();
        run_agent_loop(&mut ctx, tx).await.unwrap();
        let events = drain(&mut rx);
        let retry = events
            .iter()
            .find_map(|event| match event {
                AgentEvent::LlmRetry {
                    attempt,
                    max_attempts,
                    delay_ms,
                    reason,
                    model,
                    phase,
                } => Some((*attempt, *max_attempts, *delay_ms, reason.clone(), model.clone(), phase.clone())),
                _ => None,
            })
            .expect("LlmRetry event");
        assert_eq!(
            retry,
            (1, 4, 500, "HTTP 429 overloaded".to_string(), "retry-model".to_string(), "retry".to_string())
        );
    }

    #[tokio::test]
    async fn tool_result_with_images_becomes_text_and_image_blocks() {
        struct ImageTool;
        #[async_trait]
        impl Tool for ImageTool {
            fn name(&self) -> &str {
                "screenshot"
            }
            fn description(&self) -> &str {
                "take a screenshot"
            }
            fn input_schema(&self) -> Value {
                json!({"type": "object", "properties": {}})
            }
            async fn call(&self, _input: Value, _ctx: &ToolContext) -> Result<ToolResult, ToolError> {
                Ok(ToolResult::text_and_images(
                    "captured",
                    vec![ToolImage::new("image/png", "QUJD")],
                )
                .with_summary("screenshot"))
            }
        }

        let provider = ScriptedProvider::new(vec![
            ScriptedReply::Message {
                deltas: vec![],
                message: message_json(
                    json!([tool_use_block("toolu_img", "screenshot", json!({}))]),
                    "tool_use",
                ),
            },
            ScriptedReply::Message {
                deltas: vec!["seen".into()],
                message: message_json(json!([text_block("seen")]), "end_turn"),
            },
        ]);
        let mut registry = ToolRegistry::new();
        registry.register(Arc::new(ImageTool));
        let cfg = crate::config::Config {
            model: "test-model".into(),
            max_turns: 10,
            cwd: PathBuf::from("."),
            ..crate::config::Config::default()
        };
        let mut ctx = AgentContext::from_config(&cfg, Arc::new(provider.clone()), Arc::new(registry));
        ctx.system_prompt = "test system prompt".into();
        ctx.user_context = UserContext::date_only("2026-01-01");
        ctx.tool_ctx.tool_output_dir = std::env::temp_dir().join("oxsy-agent-loop-tests");
        isolate_session(&mut ctx);
        ctx.push_user_message("take a screenshot");

        let (tx, _rx) = mpsc::unbounded_channel();
        run_agent_loop(&mut ctx, tx).await.unwrap();

        let seen = provider.seen();
        assert_eq!(seen.len(), 2);
        let request = seen[1].messages.as_array().unwrap();
        let last = request.last().unwrap();
        assert_eq!(last["role"], "user");
        let blocks = last["content"].as_array().unwrap();
        let tool_result = blocks
            .iter()
            .find(|block| block["type"] == "tool_result" && block["tool_use_id"] == "toolu_img")
            .expect("tool_result block in second request");
        let content = tool_result["content"]
            .as_array()
            .expect("image tool_result content must be an array");
        assert_eq!(content.len(), 2, "{content:?}");
        assert_eq!(content[0]["type"], "text");
        assert_eq!(content[0]["text"], "captured");
        assert_eq!(content[1]["type"], "image");
        assert_eq!(content[1]["source"]["type"], "base64");
        assert_eq!(content[1]["source"]["media_type"], "image/png");
        assert_eq!(content[1]["source"]["data"], "QUJD");

        // History keeps the image blocks (persisted transcript format unchanged).
        let history = serde_json::to_value(&ctx.messages).unwrap();
        assert!(
            history.to_string().contains("\"type\":\"image\""),
            "history must keep the image block: {history}"
        );
    }

    #[tokio::test]
    async fn tool_result_without_images_keeps_plain_string_content() {
        let provider = ScriptedProvider::new(vec![
            ScriptedReply::Message {
                deltas: vec![],
                message: message_json(
                    json!([tool_use_block("toolu_1", "echo", json!({"text": "hi"}))]),
                    "tool_use",
                ),
            },
            ScriptedReply::Message {
                deltas: vec!["done".into()],
                message: message_json(json!([text_block("done")]), "end_turn"),
            },
        ]);
        let mut ctx = test_ctx(provider.clone(), 10);
        let (tx, _rx) = mpsc::unbounded_channel();
        run_agent_loop(&mut ctx, tx).await.unwrap();
        let seen = provider.seen();
        let request = seen[1].messages.as_array().unwrap();
        let last = request.last().unwrap();
        let blocks = last["content"].as_array().unwrap();
        let tool_result = blocks
            .iter()
            .find(|block| block["type"] == "tool_result")
            .unwrap();
        assert_eq!(
            tool_result["content"], "echo:hi",
            "text-only tool results keep the string content shape"
        );
    }

    #[tokio::test]
    async fn tool_use_then_end_turn_executes_tool_and_keeps_history() {
        let provider = ScriptedProvider::new(vec![
            ScriptedReply::Message {
                deltas: vec!["Let me ".into(), "check.".into()],
                message: message_json(
                    json!([
                        text_block("Let me check."),
                        text_block(""), // empty text block must be dropped before replay
                        tool_use_block("toolu_1", "echo", json!({"text": "hi"}))
                    ]),
                    "tool_use",
                ),
            },
            ScriptedReply::Message {
                deltas: vec!["Done: hi".into()],
                message: message_json(json!([text_block("Done: hi")]), "end_turn"),
            },
        ]);
        let mut ctx = test_ctx(provider.clone(), 10);
        let (tx, mut rx) = mpsc::unbounded_channel();

        let done = run_agent_loop(&mut ctx, tx).await.expect("loop should finish");
        let events = drain(&mut rx);

        assert_eq!(done.turns, 2);
        assert_eq!(done.stop_reason, "end_turn");
        assert_eq!(done.usage.input_tokens, 24);
        assert_eq!(done.usage.output_tokens, 14);

        // Event sequence: deltas, assistant(tool_use), tool start, tool result, deltas,
        // assistant(end_turn), done.
        let deltas: Vec<&str> = events
            .iter()
            .filter_map(|e| match e {
                AgentEvent::TextDelta { text, .. } => Some(text.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(deltas, vec!["Let me ", "check.", "Done: hi"]);

        let assistants: Vec<&AssistantTurn> = events
            .iter()
            .filter_map(|e| match e {
                AgentEvent::AssistantMessage(turn) => Some(turn),
                _ => None,
            })
            .collect();
        assert_eq!(assistants.len(), 2);
        assert_eq!(assistants[0].stop_reason, "tool_use");
        assert_eq!(assistants[0].text, "Let me check.");
        assert_eq!(assistants[0].tool_uses.len(), 1);
        assert_eq!(assistants[0].tool_uses[0].id, "toolu_1");
        assert_eq!(assistants[1].stop_reason, "end_turn");
        assert_eq!(assistants[1].text, "Done: hi");

        let tool_results: Vec<(&str, bool, &str)> = events
            .iter()
            .filter_map(|e| match e {
                AgentEvent::ToolResult { name, is_error, content, .. } => {
                    Some((name.as_str(), *is_error, content.as_str()))
                }
                _ => None,
            })
            .collect();
        assert_eq!(tool_results, vec![("echo", false, "echo:hi")]);
        assert!(events.iter().any(|e| matches!(e, AgentEvent::ToolUseStart { name, .. } if name == "echo")));
        assert!(events.iter().any(|e| matches!(e, AgentEvent::TurnDone(_))));
        assert!(!events.iter().any(|e| matches!(e, AgentEvent::Error { .. })));

        // History: user, assistant(tool_use), user(tool_result), assistant(end_turn).
        assert_eq!(ctx.messages.len(), 4);
        let roles: Vec<&str> = ctx.messages.iter().map(|m| m.kind()).collect();
        assert_eq!(roles, vec!["user", "assistant", "user", "assistant"]);

        // Second request carried the assistant tool_use message (with the empty text block
        // removed) and the tool_result user message, after the user-context meta message.
        let seen = provider.seen();
        assert_eq!(seen.len(), 2);
        assert_eq!(seen[0].system, "test system prompt");
        assert_eq!(seen[0].tool_count, 1);
        let first = seen[0].messages.as_array().unwrap();
        assert_eq!(first.len(), 1 + META_OFFSET, "meta message + user prompt");
        assert_eq!(first[0]["role"], "user");
        assert!(first[0]["content"].as_str().unwrap().contains("# currentDate"));
        assert_eq!(first[META_OFFSET]["content"], "hello");
        let second = seen[1].messages.as_array().unwrap();
        assert_eq!(second.len(), 3 + META_OFFSET);
        let assistant_content = second[1 + META_OFFSET]["content"].as_array().unwrap();
        assert_eq!(assistant_content.len(), 2, "empty text block should be filtered: {second:?}");
        assert_eq!(assistant_content[1]["type"], "tool_use");
        assert_eq!(assistant_content[1]["id"], "toolu_1");
        let tool_result = &second[2 + META_OFFSET]["content"][0];
        assert_eq!(tool_result["type"], "tool_result");
        assert_eq!(tool_result["tool_use_id"], "toolu_1");
        assert_eq!(tool_result["content"], "echo:hi");
    }

    #[tokio::test]
    async fn tool_calls_beyond_per_turn_limit_are_not_executed_and_get_error_results() {
        let calls: Vec<Value> = (0..70usize)
            .map(|i| tool_use_block(&format!("toolu_{i}"), "echo", json!({"text": format!("n{i}")})))
            .collect();
        let provider = ScriptedProvider::new(vec![
            ScriptedReply::Message {
                deltas: vec![],
                message: message_json(Value::Array(calls), "tool_use"),
            },
            ScriptedReply::Message {
                deltas: vec!["Done".into()],
                message: message_json(json!([text_block("Done")]), "end_turn"),
            },
        ]);
        let mut ctx = test_ctx(provider.clone(), 10);
        let (tx, mut rx) = mpsc::unbounded_channel();

        let done = run_agent_loop(&mut ctx, tx).await.expect("loop should finish");
        assert_eq!(done.turns, 2);
        let events = drain(&mut rx);

        // Every tool_use is announced and receives exactly one result.
        assert_eq!(
            events
                .iter()
                .filter(|e| matches!(e, AgentEvent::ToolUseStart { .. }))
                .count(),
            70
        );
        let tool_results: Vec<(&str, bool, &str)> = events
            .iter()
            .filter_map(|event| match event {
                AgentEvent::ToolResult { name, is_error, content, .. } => {
                    Some((name.as_str(), *is_error, content.as_str()))
                }
                _ => None,
            })
            .collect();
        assert_eq!(tool_results.len(), 70);
        for (index, (name, is_error, content)) in tool_results.iter().enumerate() {
            assert_eq!(*name, "echo");
            if index < MAX_TOOL_CALLS_PER_TURN {
                assert!(!*is_error, "call {index} must execute: {content}");
                assert_eq!(*content, format!("echo:n{index}"));
            } else {
                assert!(*is_error, "call {index} beyond the limit must be rejected");
                assert!(
                    content.contains("超过上限") && content.contains("没有执行"),
                    "call {index}: {content}"
                );
            }
        }

        // History: user, assistant(tool_use x70), user(tool_result x70), assistant(end_turn).
        assert_eq!(ctx.messages.len(), 4);
        let raw = serde_json::to_value(&ctx.messages[2]).expect("tool_result message");
        let blocks = raw["content"].as_array().expect("tool_result blocks");
        assert_eq!(blocks.len(), 70);
        for (index, block) in blocks.iter().enumerate() {
            assert_eq!(block["type"], "tool_result");
            assert_eq!(block["tool_use_id"], format!("toolu_{index}"));
            if index < MAX_TOOL_CALLS_PER_TURN {
                assert_ne!(block.get("is_error").and_then(Value::as_bool), Some(true));
                assert_eq!(block["content"], format!("echo:n{index}"));
            } else {
                assert_eq!(block.get("is_error").and_then(Value::as_bool), Some(true));
                let content = block["content"].as_str().expect("error content");
                assert!(
                    content.contains("超过上限") && content.contains("没有执行"),
                    "block {index}: {content}"
                );
            }
        }
        assert!(!events.iter().any(|e| matches!(e, AgentEvent::Error { .. })));
    }

    #[tokio::test]
    async fn unknown_tool_becomes_error_tool_result() {
        let provider = ScriptedProvider::new(vec![
            ScriptedReply::Message {
                deltas: vec![],
                message: message_json(
                    json!([tool_use_block("toolu_x", "missing_tool", json!({}))]),
                    "tool_use",
                ),
            },
            ScriptedReply::Message {
                deltas: vec!["sorry".into()],
                message: message_json(json!([text_block("sorry")]), "end_turn"),
            },
        ]);
        let mut ctx = test_ctx(provider.clone(), 10);
        let (tx, mut rx) = mpsc::unbounded_channel();

        let done = run_agent_loop(&mut ctx, tx).await.unwrap();
        assert_eq!(done.turns, 2);
        let events = drain(&mut rx);
        let result = events
            .iter()
            .find_map(|e| match e {
                AgentEvent::ToolResult { is_error, content, summary, .. } => {
                    Some((*is_error, content.clone(), summary.clone()))
                }
                _ => None,
            })
            .expect("tool result event");
        assert!(result.0);
        assert!(result.1.contains("<tool_use_error>Unknown tool: missing_tool</tool_use_error>"), "{}", result.1);

        let seen = provider.seen();
        let tool_result = &seen[1].messages.as_array().unwrap()[2 + META_OFFSET]["content"][0];
        assert_eq!(tool_result["is_error"], true);
        assert!(tool_result["content"].as_str().unwrap().contains("Unknown tool: missing_tool"));
    }

    #[tokio::test]
    async fn max_turns_error_preserves_the_last_assistant_text_and_transcript_path() {
        let tool_use_reply = |id: &str| ScriptedReply::Message {
            deltas: vec![],
            message: message_json(
                json!([tool_use_block(id, "echo", json!({"text": "again"}))]),
                "tool_use",
            ),
        };
        let summary_reply = ScriptedReply::Message {
            deltas: vec![],
            message: message_json(
                json!([
                    text_block("FINAL SUMMARY: fixed the bug in src/lib.rs"),
                    tool_use_block("toolu_final", "echo", json!({"text": "verify"}))
                ]),
                "tool_use",
            ),
        };
        let provider = ScriptedProvider::new(vec![tool_use_reply("toolu_1"), summary_reply]);
        let mut ctx = test_ctx(provider, 2);
        let expected_transcript = crate::session::transcript_path(&ctx.session_dir, &ctx.session_id).unwrap();
        let (tx, mut rx) = mpsc::unbounded_channel();

        let err = run_agent_loop(&mut ctx, tx).await.unwrap_err();
        assert!(err.message.contains("max_turns (2)"), "{}", err.message);
        assert!(
            err.message.contains("FINAL SUMMARY: fixed the bug in src/lib.rs"),
            "max_turns error must keep the last assistant text: {}",
            err.message
        );
        assert!(
            err.message.contains(&expected_transcript.display().to_string()),
            "error should name the transcript path: {}",
            err.message
        );
        let events = drain(&mut rx);
        let error_event = events
            .iter()
            .find_map(|event| match event {
                AgentEvent::Error { message, .. } => Some(message.clone()),
                _ => None,
            })
            .expect("error event");
        assert!(error_event.contains("FINAL SUMMARY"), "{error_event}");
        assert!(!events.iter().any(|e| matches!(e, AgentEvent::TurnDone(_))));
    }

    #[tokio::test]
    async fn microcompact_resets_reported_context_tokens_and_avoids_autocompact() {
        use crate::context::compact::{CLEARED_TOOL_RESULT_PLACEHOLDER, CompactSettings};
        let provider = ScriptedProvider::new(vec![]);
        let mut ctx = test_ctx(provider.clone(), 10);
        ctx.compact = CompactSettings {
            auto_compact: true,
            microcompact: true,
            auto_compact_threshold_tokens: 1_000,
            microcompact_keep_tool_results: 1,
        };
        // History with one huge old tool result and one small recent tool result. The
        // heuristic estimate after microcompact stays far below the 1000-token threshold.
        let big = "x".repeat(40_000); // ~10k tokens before cleanup
        let tool_use = |id: &str, text: &str| -> ContentBlockParam {
            ContentBlockParam::ToolUse(
                serde_json::from_value(json!({
                    "type": "tool_use",
                    "id": id,
                    "name": "echo",
                    "input": {"text": text}
                }))
                .unwrap(),
            )
        };
        ctx.messages.push(MessageParam::assistant(MessageContentParam::Blocks(vec![
            tool_use("t1", "a"),
        ])));
        let tool_result = |id: &str, content: &str| -> ContentBlockParam {
            serde_json::from_value(json!({
                "type": "tool_result",
                "tool_use_id": id,
                "content": content,
                "is_error": false
            }))
            .unwrap()
        };
        ctx.messages.push(MessageParam::user(MessageContentParam::Blocks(vec![
            tool_result("t1", &big),
        ])));
        ctx.messages.push(MessageParam::assistant(MessageContentParam::Blocks(vec![
            tool_use("t2", "b"),
        ])));
        ctx.messages.push(MessageParam::user(MessageContentParam::Blocks(vec![
            tool_result("t2", "recent"),
        ])));
        // Last API-reported size is above the autocompact threshold, but it predates the
        // microcompact cleanup below.
        ctx.last_context_tokens = Some(5_000);

        let (tx, _rx) = mpsc::unbounded_channel();
        prepare_request_context(&mut ctx, 1, &tx).await;

        assert!(
            provider.seen().is_empty(),
            "microcompact freed enough context that autocompact must not call the model"
        );
        let adjusted = ctx
            .last_context_tokens
            .expect("last_context_tokens is adjusted after microcompact, not discarded");
        assert!(
            adjusted < 1_000,
            "the freed share is deducted proportionally from the measured context size (got {adjusted})"
        );
        let json = serde_json::to_string(&ctx.messages).unwrap();
        assert!(json.contains(CLEARED_TOOL_RESULT_PLACEHOLDER), "old tool result was cleared");
        assert!(json.contains("recent"), "recent tool result was kept");
    }

    #[tokio::test]
    async fn autocompact_is_interrupted_by_the_cancel_flag() {
        use crate::context::compact::CompactSettings;
        struct SlowProvider;
        #[async_trait]
        impl LlmProvider for SlowProvider {
            async fn stream_turn<'a>(
                &'a self,
                _req: LlmTurnRequest<'a>,
                _on_text: TextCallback<'a>,
                _on_thinking: ThinkingCallback<'a>,
            ) -> Result<LlmTurnResponse, LlmError> {
                tokio::time::sleep(Duration::from_secs(5)).await;
                Err(LlmError::new("slow summarizer should have been cancelled"))
            }
        }
        let provider = ScriptedProvider::new(vec![]);
        let mut ctx = test_ctx(provider, 10);
        ctx.llm = Arc::new(SlowProvider);
        ctx.compact = CompactSettings {
            auto_compact: true,
            microcompact: false,
            auto_compact_threshold_tokens: 20,
            microcompact_keep_tool_results: 1,
        };
        ctx.push_user_message("u".repeat(500));
        let flag = Arc::new(AtomicBool::new(false));
        ctx.cancel_flag = Some(Arc::clone(&flag));
        let trigger = Arc::clone(&flag);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(30)).await;
            trigger.store(true, Ordering::SeqCst);
        });
        let started = std::time::Instant::now();
        let (tx, _rx) = mpsc::unbounded_channel();
        prepare_request_context(&mut ctx, 1, &tx).await;
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "cancel flag must interrupt the autocompact summarizer call (took {:?})",
            started.elapsed()
        );
    }

    #[tokio::test]
    async fn max_turns_stops_the_loop_with_error_event() {
        let tool_use_reply = || ScriptedReply::Message {
            deltas: vec![],
            message: message_json(
                json!([tool_use_block("toolu_1", "echo", json!({"text": "again"}))]),
                "tool_use",
            ),
        };
        let provider = ScriptedProvider::new(vec![tool_use_reply(), tool_use_reply()]);
        let mut ctx = test_ctx(provider, 2);
        let (tx, mut rx) = mpsc::unbounded_channel();

        let err = run_agent_loop(&mut ctx, tx).await.unwrap_err();
        assert!(err.message.contains("max_turns (2)"), "{}", err.message);
        let events = drain(&mut rx);
        assert_eq!(
            events.iter().filter(|e| matches!(e, AgentEvent::ToolResult { .. })).count(),
            2
        );
        assert!(matches!(events.last(), Some(AgentEvent::Error { message, .. }) if message.contains("max_turns (2)")));
        assert!(!events.iter().any(|e| matches!(e, AgentEvent::TurnDone(_))));
    }

    #[tokio::test]
    async fn max_tokens_with_tool_calls_discards_tools_preserves_text_and_warns() {
        let provider = ScriptedProvider::new(vec![ScriptedReply::Message {
            deltas: vec!["partial".into()],
            message: message_json(
                json!([text_block("partial"), tool_use_block("toolu_1", "echo", json!({"text": "x"}))]),
                "max_tokens",
            ),
        }]);
        let mut ctx = test_ctx(provider, 10);
        let (tx, mut rx) = mpsc::unbounded_channel();

        let err = run_agent_loop(&mut ctx, tx).await.unwrap_err();
        assert!(err.message.contains("max_tokens"), "{}", err.message);
        let events = drain(&mut rx);
        assert!(!events.iter().any(|e| matches!(e, AgentEvent::ToolUseStart { .. })));
        assert!(!events.iter().any(|e| matches!(e, AgentEvent::ToolResult { .. })));
        let warning = events
            .iter()
            .find_map(|event| match event {
                AgentEvent::ModelAnomalyWarning { category, observed_count, message, .. } => {
                    Some((category.clone(), *observed_count, message.clone()))
                }
                _ => None,
            })
            .expect("abnormal tool stop must emit a warning");
        assert_eq!(warning.0, "provider_finish_mismatch");
        assert_eq!(warning.1, 1);
        assert!(warning.2.contains("max_tokens"), "{}", warning.2);
        let assistant = events
            .iter()
            .find_map(|event| match event {
                AgentEvent::AssistantMessage(turn) => Some(turn),
                _ => None,
            })
            .expect("assistant message");
        assert_eq!(assistant.text, "partial");
        assert!(assistant.tool_uses.is_empty(), "incomplete tool calls must be dropped from the event");
        assert!(matches!(events.last(), Some(AgentEvent::Error { .. })));

        // The text portion is preserved in history without the incomplete tool_use block.
        assert_eq!(ctx.messages.len(), 2, "{:?}", ctx.messages);
        let last = serde_json::to_value(ctx.messages.last().unwrap()).unwrap();
        assert_eq!(last["role"], "assistant");
        assert_eq!(last["content"], json!([text_block("partial")]), "{last}");
    }

    #[tokio::test]
    async fn refusal_and_context_overflow_with_tool_calls_do_not_execute_tools() {
        for (stop_reason, label) in [
            ("refusal", "refusal"),
            ("model_context_window_exceeded", "model_context_window_exceeded"),
        ] {
            let provider = ScriptedProvider::new(vec![ScriptedReply::Message {
                deltas: vec!["blocked".into()],
                message: message_json(
                    json!([text_block("blocked"), tool_use_block("toolu_c", "echo", json!({"text": "x"}))]),
                    stop_reason,
                ),
            }]);
            let mut ctx = test_ctx(provider, 10);
            let (tx, mut rx) = mpsc::unbounded_channel();
            let err = run_agent_loop(&mut ctx, tx).await.unwrap_err();
            assert!(err.message.contains(label), "{stop_reason}: {}", err.message);
            let events = drain(&mut rx);
            assert!(!events.iter().any(|e| matches!(e, AgentEvent::ToolUseStart { .. })), "{stop_reason}");
            assert!(!events.iter().any(|e| matches!(e, AgentEvent::ToolResult { .. })), "{stop_reason}");
            assert!(
                events.iter().any(|e| matches!(e, AgentEvent::ModelAnomalyWarning { category, .. } if category == "provider_finish_mismatch")),
                "{stop_reason}: missing warning"
            );
            assert_eq!(ctx.messages.len(), 2, "{stop_reason}: text preserved");
            let last = serde_json::to_value(ctx.messages.last().unwrap()).unwrap();
            assert_eq!(last["content"], json!([text_block("blocked")]), "{stop_reason}: {last}");
        }
    }

    #[tokio::test]
    async fn refusal_is_reported_as_error() {
        let provider = ScriptedProvider::new(vec![ScriptedReply::Message {
            deltas: vec![],
            message: message_json(json!([]), "refusal"),
        }]);
        let mut ctx = test_ctx(provider, 10);
        let (tx, _rx) = mpsc::unbounded_channel();
        let err = run_agent_loop(&mut ctx, tx).await.unwrap_err();
        assert!(err.message.contains("refusal"), "{}", err.message);
    }

    #[tokio::test]
    async fn llm_error_is_emitted_and_returned() {
        let provider = ScriptedProvider::new(vec![ScriptedReply::Fail("boom from gateway".into())]);
        let mut ctx = test_ctx(provider, 10);
        let (tx, mut rx) = mpsc::unbounded_channel();

        let err = run_agent_loop(&mut ctx, tx).await.unwrap_err();
        assert!(err.message.contains("boom from gateway"), "{}", err.message);
        assert!(err.message.contains("turn 1"), "{}", err.message);
        let events = drain(&mut rx);
        assert!(matches!(
            events.last(),
            Some(AgentEvent::Error { turn: 1, message }) if message.contains("boom from gateway")
        ));
    }

    #[tokio::test]
    async fn pause_turn_continues_without_tool_results() {
        let provider = ScriptedProvider::new(vec![
            ScriptedReply::Message {
                deltas: vec!["part 1 ".into()],
                message: message_json(json!([text_block("part 1 ")]), "pause_turn"),
            },
            ScriptedReply::Message {
                deltas: vec!["part 2".into()],
                message: message_json(json!([text_block("part 2")]), "end_turn"),
            },
        ]);
        let mut ctx = test_ctx(provider.clone(), 10);
        let (tx, mut rx) = mpsc::unbounded_channel();

        let done = run_agent_loop(&mut ctx, tx).await.unwrap();
        assert_eq!(done.turns, 2);
        assert_eq!(done.stop_reason, "end_turn");
        let events = drain(&mut rx);
        let deltas: Vec<&str> = events
            .iter()
            .filter_map(|e| match e {
                AgentEvent::TextDelta { text, .. } => Some(text.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(deltas, vec!["part 1 ", "part 2"]);
        let seen = provider.seen();
        let messages = seen[1].messages.as_array().unwrap();
        assert_eq!(messages.len(), 4, "{messages:?}");
        assert_eq!(messages[1]["role"], "user");
        assert_eq!(messages[2]["role"], "assistant");
        assert_eq!(messages[3]["role"], "user", "pause_turn must append a user continuation");
        let pause_text = serde_json::to_string(&messages[3]).unwrap();
        assert!(pause_text.contains("pause_turn"), "{pause_text}");
    }

    #[tokio::test]
    async fn pause_turn_with_only_partial_tool_calls_merges_continuation_without_two_users() {
        // PauseTurn carrying only an incomplete tool_use: the tool call is discarded, no
        // assistant message is kept, and the continuation must merge into the trailing user
        // message instead of producing two consecutive user messages (A-13).
        let provider = ScriptedProvider::new(vec![
            ScriptedReply::Message {
                deltas: Vec::new(),
                message: message_json(
                    json!([tool_use_block("toolu_partial", "echo", json!({"text": "x"}))]),
                    "pause_turn",
                ),
            },
            ScriptedReply::Message {
                deltas: vec!["done".into()],
                message: message_json(json!([text_block("done")]), "end_turn"),
            },
        ]);
        let mut ctx = test_ctx(provider.clone(), 10);
        let (tx, _rx) = mpsc::unbounded_channel();
        let done = run_agent_loop(&mut ctx, tx).await.unwrap();
        assert_eq!(done.turns, 2);
        assert!(
            !ctx.messages.windows(2).any(|pair| pair[0].kind() == "user" && pair[1].kind() == "user"),
            "pause_turn continuation must not create consecutive user messages: {:?}",
            ctx.messages
        );
        assert_eq!(ctx.messages.len(), 2, "{:?}", ctx.messages);
        let first_text = message_text(&ctx.messages[0]);
        assert!(first_text.contains("hello") && first_text.contains("pause_turn"), "{first_text}");
        let seen = provider.seen();
        let request = seen[1].messages.as_array().unwrap();
        assert_eq!(request.len(), 2, "meta + one merged user message: {request:?}");
        assert!(serde_json::to_string(&request[1]).unwrap().contains("pause_turn"));
    }

    #[tokio::test]
    async fn structured_empty_tool_use_reminder_merges_without_two_users() {
        let provider = ScriptedProvider::new(vec![
            ScriptedReply::Message {
                deltas: Vec::new(),
                // tool_use stop with no content at all: no assistant message is kept.
                message: message_json(json!([]), "tool_use"),
            },
            ScriptedReply::Message {
                deltas: Vec::new(),
                message: message_json(
                    json!([text_block("{\"name\":\"Ada\",\"age\":36}")]),
                    "end_turn",
                ),
            },
        ]);
        let mut ctx = test_ctx(provider.clone(), 10);
        ctx.set_output_format(person_schema());
        let (tx, mut rx) = mpsc::unbounded_channel();
        let done = run_agent_loop(&mut ctx, tx).await.unwrap();
        assert_eq!(done.turns, 2);
        assert_eq!(ctx.structured_output, Some(json!({"name": "Ada", "age": 36})));
        assert!(
            !ctx.messages.windows(2).any(|pair| pair[0].kind() == "user" && pair[1].kind() == "user"),
            "structured-output retry must not produce consecutive user messages: {:?}",
            ctx.messages
        );
        assert_eq!(ctx.messages.len(), 2, "{:?}", ctx.messages);
        assert_eq!(ctx.messages[0].kind(), "user");
        assert_eq!(ctx.messages[1].kind(), "assistant");
        assert!(message_text(&ctx.messages[0]).contains("hello"));
        let events = drain_events(&mut rx);
        assert!(events.iter().any(|event| matches!(
            event,
            AgentEvent::ModelAnomalyWarning { category, .. } if category == "empty_tool_use"
        )));
        let seen = provider.seen();
        let second_request = seen[1].messages.as_array().unwrap();
        assert_eq!(
            second_request.len(),
            2,
            "meta + single merged user message (no extra user reminder): {second_request:?}"
        );
        assert!(serde_json::to_string(&second_request[1]).unwrap().contains("hello"));
    }

    #[tokio::test]
    async fn empty_tool_use_retry_merges_reminder_without_two_users() {
        let provider = ScriptedProvider::new(vec![
            ScriptedReply::Message {
                deltas: Vec::new(),
                message: message_json(json!([]), "tool_use"),
            },
            ScriptedReply::Message {
                deltas: Vec::new(),
                message: message_json(json!([text_block("final")]), "end_turn"),
            },
        ]);
        let mut ctx = test_ctx(provider, 10);
        let (tx, _rx) = mpsc::unbounded_channel();
        let done = run_agent_loop(&mut ctx, tx).await.unwrap();
        assert_eq!(done.turns, 2);
        assert!(
            !ctx.messages.windows(2).any(|pair| pair[0].kind() == "user" && pair[1].kind() == "user"),
            "empty tool_use retry must not produce consecutive user messages: {:?}",
            ctx.messages
        );
        assert_eq!(ctx.messages.len(), 2, "{:?}", ctx.messages);
        assert!(message_text(&ctx.messages[0]).contains("no tool calls"));
        assert_eq!(message_text(&ctx.messages[1]), "final");
    }

    #[tokio::test]
    async fn internal_task_notification_keeps_run_scoped_skill_allow_rules() {
        let provider = ScriptedProvider::new(vec![]);
        let mut ctx = test_ctx(provider, 10);
        ctx.skill_allow_rules = crate::permissions::parse_allow_rules(&["Read".to_string()]);
        ctx.tasks.push_notification("<task-notification>done</task-notification>".to_string());
        let injected = inject_task_notifications(&mut ctx);
        assert_eq!(injected, 1);
        assert_eq!(
            ctx.skill_allow_rules.len(),
            1,
            "internal notification injection must keep inline skill allowed-tools (A-17)"
        );
        assert!(
            !ctx.messages.windows(2).any(|pair| pair[0].kind() == "user" && pair[1].kind() == "user"),
            "notification must merge into trailing user: {:?}",
            ctx.messages
        );
        assert!(message_text(ctx.messages.last().unwrap()).contains("task-notification"));
    }

    #[tokio::test]
    async fn tool_panic_free_error_returns_error_result() {
        struct FailingTool;

        #[async_trait]
        impl Tool for FailingTool {
            fn name(&self) -> &str {
                "fail"
            }
            fn description(&self) -> &str {
                "always fails"
            }
            fn input_schema(&self) -> Value {
                json!({"type": "object", "properties": {}})
            }
            async fn call(&self, _input: Value, _ctx: &ToolContext) -> Result<ToolResult, ToolError> {
                Err(ToolError::new("tool exploded\nsecond line"))
            }
        }

        let provider = ScriptedProvider::new(vec![
            ScriptedReply::Message {
                deltas: vec![],
                message: message_json(json!([tool_use_block("toolu_f", "fail", json!({}))]), "tool_use"),
            },
            ScriptedReply::Message {
                deltas: vec!["recovered".into()],
                message: message_json(json!([text_block("recovered")]), "end_turn"),
            },
        ]);
        let mut registry = ToolRegistry::new();
        registry.register(Arc::new(FailingTool));
        let cfg = crate::config::Config { max_turns: 10, ..crate::config::Config::default() };
        let mut ctx = AgentContext::from_config(&cfg, Arc::new(provider), Arc::new(registry));
        isolate_session(&mut ctx);
        ctx.push_user_message("go");

        let (tx, mut rx) = mpsc::unbounded_channel();
        let done = run_agent_loop(&mut ctx, tx).await.unwrap();
        assert_eq!(done.turns, 2);
        let events = drain(&mut rx);
        let (is_error, content, summary) = events
            .iter()
            .find_map(|e| match e {
                AgentEvent::ToolResult { is_error, content, summary, .. } => {
                    Some((*is_error, content.clone(), summary.clone()))
                }
                _ => None,
            })
            .unwrap();
        assert!(is_error);
        assert!(content.contains("<tool_use_error>tool exploded second line</tool_use_error>"), "{content}");
        assert_eq!(summary, "error: tool exploded second line");
    }

    // ---------- thinking / reasoning streaming ----------

    #[tokio::test]
    async fn thinking_deltas_are_streamed_thinking_is_summarized_and_reasoning_effort_is_forwarded() {
        let provider = ScriptedProvider::new(vec![ScriptedReply::MessageWithThinking {
            thinking: vec!["Step 1. ".into(), "Step 2.".into()],
            deltas: vec!["42".into()],
            message: message_json(
                json!([
                    {"type": "thinking", "thinking": "Step 1. Step 2.", "signature": "sig-1"},
                    text_block("42")
                ]),
                "end_turn",
            ),
        }]);
        let mut ctx = test_ctx(provider.clone(), 10);
        ctx.reasoning_effort = Some("high".into());
        let (tx, mut rx) = mpsc::unbounded_channel();

        let done = run_agent_loop(&mut ctx, tx).await.unwrap();
        assert_eq!(done.turns, 1);
        let events = drain(&mut rx);

        let thinking_deltas: Vec<&str> = events
            .iter()
            .filter_map(|event| match event {
                AgentEvent::ThinkingDelta { turn, text } if *turn == 1 => Some(text.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(thinking_deltas, vec!["Step 1. ", "Step 2."]);
        let thinking_pos = events
            .iter()
            .position(|event| matches!(event, AgentEvent::ThinkingDelta { .. }))
            .unwrap();
        let text_pos = events
            .iter()
            .position(|event| matches!(event, AgentEvent::TextDelta { .. }))
            .unwrap();
        assert!(thinking_pos < text_pos, "thinking deltas must precede text deltas");

        // AssistantTurn carries the concatenated thinking and the non-thinking text.
        let assistant = events
            .iter()
            .find_map(|event| match event {
                AgentEvent::AssistantMessage(turn) => Some(turn),
                _ => None,
            })
            .unwrap();
        assert_eq!(assistant.text, "42");
        assert_eq!(assistant.thinking, "Step 1. Step 2.");

        // The configured reasoning effort reached the provider.
        assert_eq!(provider.seen()[0].reasoning_effort.as_deref(), Some("high"));

        // History keeps the assembled assistant message including its thinking block.
        let last = serde_json::to_value(ctx.messages.last().unwrap()).unwrap();
        assert_eq!(last["content"][0]["type"], "thinking", "{last}");
        assert_eq!(last["content"][0]["thinking"], "Step 1. Step 2.");
        assert_eq!(last["content"][0]["signature"], "sig-1");
        assert_eq!(last["content"][1]["type"], "text");
        assert_eq!(last["content"][1]["text"], "42");
    }

    #[tokio::test]
    async fn default_reasoning_effort_is_none_and_thinking_is_empty_without_blocks() {
        let provider = ScriptedProvider::new(vec![ScriptedReply::Message {
            deltas: vec!["plain".into()],
            message: message_json(json!([text_block("plain")]), "end_turn"),
        }]);
        let mut ctx = test_ctx(provider.clone(), 10);
        let (tx, mut rx) = mpsc::unbounded_channel();
        run_agent_loop(&mut ctx, tx).await.unwrap();
        let events = drain(&mut rx);
        let assistant = events
            .iter()
            .find_map(|event| match event {
                AgentEvent::AssistantMessage(turn) => Some(turn),
                _ => None,
            })
            .unwrap();
        assert_eq!(assistant.thinking, "");
        assert!(!events.iter().any(|event| matches!(event, AgentEvent::ThinkingDelta { .. })));
        assert_eq!(provider.seen()[0].reasoning_effort.as_deref(), Some("none"));
    }

    // ---------- context engineering in the loop ----------

    #[tokio::test]
    async fn claude_md_is_prepended_as_meta_message_and_not_stored_in_history() {
        let dir = std::env::temp_dir().join(format!("oxsy-loop-claude-md-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let marker = "Always end your final reply with the word PINEAPPLE.";
        std::fs::write(dir.join("CLAUDE.md"), marker).unwrap();

        let provider = ScriptedProvider::new(vec![ScriptedReply::Message {
            deltas: vec!["hi".into()],
            message: message_json(json!([text_block("hi")]), "end_turn"),
        }]);
        let mut registry = ToolRegistry::new();
        registry.register(Arc::new(EchoTool));
        let cfg = crate::config::Config {
            model: "test-model".into(),
            max_turns: 10,
            cwd: dir.clone(),
            ..crate::config::Config::default()
        };
        let mut ctx = AgentContext::from_config(&cfg, Arc::new(provider.clone()), Arc::new(registry));
        ctx.tool_ctx.tool_output_dir = std::env::temp_dir().join("oxsy-agent-loop-tests");
        isolate_session(&mut ctx);
        ctx.push_user_message("hello");

        let (tx, _rx) = mpsc::unbounded_channel();
        let done = run_agent_loop(&mut ctx, tx).await.unwrap();
        assert_eq!(done.turns, 1);

        // Request message 0 is the user-context meta message carrying CLAUDE.md.
        let seen = provider.seen();
        let messages = seen[0].messages.as_array().unwrap();
        assert_eq!(messages.len(), 2, "meta message + user prompt");
        assert_eq!(messages[0]["role"], "user");
        let meta = messages[0]["content"].as_str().expect("meta message is plain text");
        assert!(meta.contains("<system-reminder>"), "{meta}");
        assert!(meta.contains("# claudeMd"), "{meta}");
        assert!(meta.contains(marker), "{meta}");
        assert!(meta.contains("# currentDate"), "{meta}");
        assert!(meta.contains("Today's date is 20"), "{meta}");
        assert_eq!(messages[1]["content"], "hello");

        // The meta message is NOT in ctx.messages: history is [hello, assistant].
        assert_eq!(ctx.messages.len(), 2);
        assert_eq!(ctx.messages[0].content().as_deref(), Some(&MessageContentParam::Text("hello".into())));
        for message in &ctx.messages {
            if let Some(MessageContentParam::Text(text)) = message.content().as_deref() {
                assert!(!text.contains("PINEAPPLE"), "CLAUDE.md must not be stored in history: {text}");
            }
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn date_change_attachment_is_injected_before_the_next_request() {
        let ticks = Arc::new(AtomicUsize::new(0));
        let clock_ticks = Arc::clone(&ticks);
        let dates = ["2026-12-21", "2026-12-22", "2026-12-22"];
        let provider = ScriptedProvider::new(vec![
            ScriptedReply::Message {
                deltas: vec![],
                message: message_json(
                    json!([tool_use_block("toolu_1", "echo", json!({"text": "hi"}))]),
                    "tool_use",
                ),
            },
            ScriptedReply::Message {
                deltas: vec!["done".into()],
                message: message_json(json!([text_block("done")]), "end_turn"),
            },
        ]);
        let mut ctx = test_ctx(provider.clone(), 10);
        let mut collector = AttachmentCollector::new();
        collector.register(Box::new(DateChangeProvider::with_clock(move || {
            dates[clock_ticks.fetch_add(1, Ordering::SeqCst).min(dates.len() - 1)].to_string()
        })));
        ctx.attachments = collector;

        let (tx, _rx) = mpsc::unbounded_channel();
        let done = run_agent_loop(&mut ctx, tx).await.unwrap();
        assert_eq!(done.turns, 2);

        let seen = provider.seen();
        // Turn 1: the first collect only records the date, so no attachment is sent.
        let first = seen[0].messages.as_array().unwrap();
        assert_eq!(first.len(), 2, "meta message + hello");
        assert!(!first.iter().any(|m| m["content"].as_str().is_some_and(|c| c.contains("date has changed"))));

        // Turn 2: the date rolled over, so the reminder is merged into the trailing user
        // message (the tool_result message) instead of creating two consecutive user messages.
        let second = seen[1].messages.as_array().unwrap();
        let last = second.last().unwrap();
        assert_eq!(last["role"], "user");
        let text = serde_json::to_string(&last["content"]).unwrap();
        assert!(text.contains("<system-reminder>"), "{text}");
        assert!(text.contains("The date has changed. Today's date is now 2026-12-22."), "{text}");
        assert!(text.contains("tool_result"), "tool result kept first: {text}");
        assert!(
            !ctx.messages.windows(2).any(|pair| pair[0].kind() == "user" && pair[1].kind() == "user"),
            "history must not contain two consecutive user messages: {:?}",
            ctx.messages
        );
        // The user context meta message now announces the rolled-over date.
        assert_eq!(ctx.user_context.current_date, "2026-12-22");

        // Attachments are persisted in history.
        assert!(ctx.messages.iter().any(|message| message_text(message).contains("2026-12-22")));
    }

    #[tokio::test]
    async fn autocompact_replaces_history_when_over_threshold() {
        let summary_reply = valid_summary("SUMMARY TEXT");
        let provider = ScriptedProvider::new(vec![
            ScriptedReply::Message {
                deltas: vec![],
                message: message_json(json!([text_block(&summary_reply)]), "end_turn"),
            },
            ScriptedReply::Message {
                deltas: vec!["continued".into()],
                message: message_json(json!([text_block("continued")]), "end_turn"),
            },
        ]);
        let mut registry = ToolRegistry::new();
        registry.register(Arc::new(EchoTool));
        let cfg = crate::config::Config {
            model: "test-model".into(),
            max_turns: 10,
            cwd: PathBuf::from("."),
            auto_compact_threshold_tokens: 0, // always over threshold
            ..crate::config::Config::default()
        };
        let mut ctx = AgentContext::from_config(&cfg, Arc::new(provider.clone()), Arc::new(registry));
        ctx.tool_ctx.tool_output_dir = std::env::temp_dir().join("oxsy-agent-loop-tests");
        isolate_session(&mut ctx);
        ctx.push_user_message("hello");

        let (tx, _rx) = mpsc::unbounded_channel();
        let done = run_agent_loop(&mut ctx, tx).await.unwrap();
        assert_eq!(done.turns, 1, "summarization does not consume an agent turn");

        let seen = provider.seen();
        assert_eq!(seen.len(), 2, "one summarizer call + one main request");

        // Request 1: the summarizer — dedicated system prompt, no tools, a single user message.
        assert_eq!(seen[0].tool_count, 0, "summarizer must not receive tools");
        assert!(seen[0].system.contains("conversation summarizer"), "{}", seen[0].system);
        let summary_request = seen[0].messages.as_array().unwrap();
        assert_eq!(summary_request.len(), 1);
        assert!(summary_request[0]["content"].as_str().unwrap().contains("<conversation>"));

        // Request 2: the main request — user context meta + the summary user message.
        assert_eq!(seen[1].tool_count, 1);
        assert!(seen[1].system.contains("0xSY-Agent"), "main request still uses the real system prompt");
        let main_messages = seen[1].messages.as_array().unwrap();
        assert_eq!(main_messages.len(), 2);
        let summary_message = main_messages[1]["content"].as_str().unwrap();
        assert!(summary_message.contains("<summary>\nSUMMARY TEXT\n"), "{summary_message}");
        assert!(summary_message.contains("</summary>"), "{summary_message}");
        assert!(summary_message.contains("This session is being continued from a previous conversation"), "{summary_message}");
        assert!(summary_message.contains("compacted to fit the context window"), "{summary_message}");
        // BUG-29: compaction archives the pre-compaction transcript before `persist_main_session`
        // overwrites `<session_id>.jsonl`; the summary must point at that archive.
        assert!(summary_message.contains("Full pre-compaction transcript"), "{summary_message}");
        let archive_prefix = format!("{}.precompact-", ctx.session_id);
        let archive_name = std::fs::read_dir(&ctx.session_dir)
            .expect("session dir exists")
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .find(|name| name.starts_with(&archive_prefix) && name.ends_with(".jsonl"))
            .expect("pre-compaction archive transcript written");
        let archive_path = ctx.session_dir.join(&archive_name);
        let archive_display = archive_path.to_string_lossy();
        assert!(
            summary_message.contains(archive_display.as_ref()),
            "summary message must point at the pre-compaction archive: {summary_message}"
        );
        let archived = std::fs::read_to_string(&archive_path).expect("archive readable");
        assert!(archived.contains("hello"), "archive holds the pre-compaction history: {archived}");

        // History: old "hello" replaced by the summary user message, followed by the reply.
        assert_eq!(ctx.messages.len(), 2);
        assert_eq!(ctx.messages[0].kind(), "user");
        assert!(
            matches!(ctx.messages[0].content().as_deref(), Some(MessageContentParam::Text(t)) if t.contains("SUMMARY TEXT"))
        );
        assert_eq!(message_text(&ctx.messages[1]), "continued");
    }

    #[tokio::test]
    async fn autocompact_failure_does_not_interrupt_the_loop() {
        let provider = ScriptedProvider::new(vec![
            ScriptedReply::Fail("summarizer unavailable".into()),
            ScriptedReply::Message {
                deltas: vec!["still here".into()],
                message: message_json(json!([text_block("still here")]), "end_turn"),
            },
        ]);
        let mut ctx = test_ctx(provider.clone(), 10);
        ctx.compact.auto_compact_threshold_tokens = 0;

        let (tx, mut rx) = mpsc::unbounded_channel();
        let done = run_agent_loop(&mut ctx, tx).await.unwrap();
        assert_eq!(done.turns, 1);
        assert_eq!(done.stop_reason, "end_turn");

        let seen = provider.seen();
        assert_eq!(seen.len(), 2, "failed summarizer call + the normal request");
        // The failed summarization left history untouched: the original prompt reached the model.
        let main_messages = seen[1].messages.as_array().unwrap();
        assert_eq!(main_messages[1], json!({"role": "user", "content": "hello"}));
        assert_eq!(ctx.messages.len(), 2);
        assert_eq!(message_text(&ctx.messages[1]), "still here");
        let events = drain(&mut rx);
        assert!(matches!(events.last(), Some(AgentEvent::TurnDone(_))));
        assert!(!events.iter().any(|e| matches!(e, AgentEvent::Error { .. })));
    }

    #[tokio::test]
    async fn no_autocompact_below_threshold() {
        let provider = ScriptedProvider::new(vec![ScriptedReply::Message {
            deltas: vec!["plain reply".into()],
            message: message_json(json!([text_block("plain reply")]), "end_turn"),
        }]);
        let mut ctx = test_ctx(provider.clone(), 10);
        let (tx, _rx) = mpsc::unbounded_channel();
        let done = run_agent_loop(&mut ctx, tx).await.unwrap();
        assert_eq!(done.turns, 1);

        let seen = provider.seen();
        assert_eq!(seen.len(), 1, "no summarizer call below the threshold");
        assert_eq!(seen[0].tool_count, 1, "the only request was the main one");
        let messages = seen[0].messages.as_array().unwrap();
        assert_eq!(messages.len(), 2);
        assert_eq!(messages[1]["content"], "hello");
        // No summary in history: [hello, reply].
        assert_eq!(ctx.messages.len(), 2);
    }

    #[tokio::test]
    async fn skipped_autocompact_does_not_write_or_delete_precompact_archive() {
        let provider = ScriptedProvider::new(vec![]);
        let mut ctx = test_ctx(provider.clone(), 10);
        ctx.compact.auto_compact = true;
        ctx.compact.auto_compact_threshold_tokens = 150_000;
        // Unique isolated session dir used by this context; it starts nonexistent.
        let _ = std::fs::remove_dir_all(&ctx.session_dir);
        assert!(!ctx.session_dir.exists());
        let (tx, _rx) = mpsc::unbounded_channel();
        prepare_request_context(&mut ctx, 1, &tx).await;
        // The skipped compaction path must not touch the filesystem at all (no archive
        // snapshot is serialized/written and deleted again on every request, A-01).
        assert!(
            !ctx.session_dir.exists(),
            "skipped autocompact must not create the session dir/archive: {}",
            ctx.session_dir.display()
        );
        assert!(provider.seen().is_empty());
    }

    #[tokio::test]
    async fn microcompact_runs_before_each_request_in_the_loop() {
        // Four tool-result turns with keep=2: by the last request the first two old
        // tool_result contents must have been cleared, while the latest two are intact.
        let tool_turn = |id: &str| ScriptedReply::Message {
            deltas: vec![],
            message: message_json(
                json!([tool_use_block(id, "echo", json!({"text": id}))]),
                "tool_use",
            ),
        };
        let provider = ScriptedProvider::new(vec![
            tool_turn("toolu_a"),
            tool_turn("toolu_b"),
            tool_turn("toolu_c"),
            tool_turn("toolu_d"),
            ScriptedReply::Message {
                deltas: vec!["final".into()],
                message: message_json(json!([text_block("final")]), "end_turn"),
            },
        ]);
        let mut ctx = test_ctx(provider.clone(), 20);
        // Default config disables microcompact; enable it to exercise the 9/10 threshold gate.
        ctx.compact.microcompact = true;
        // Keep fewer tool results than the 4 turns so the threshold gate (not keep_recent)
        // decides whether anything is cleared.
        ctx.compact.microcompact_keep_tool_results = 2;
        // Force the 9/10 threshold gate open (tiny threshold) so microcompact has to run;
        // disable autocompact so the summarizer does not consume scripted replies.
        ctx.compact.auto_compact_threshold_tokens = 1;
        ctx.compact.auto_compact = false;

        let (tx, _rx) = mpsc::unbounded_channel();
        let done = run_agent_loop(&mut ctx, tx).await.unwrap();
        assert_eq!(done.turns, 5);

        let seen = provider.seen();
        let last_request = seen.last().unwrap().messages.as_array().unwrap();
        let results: Vec<&str> = last_request
            .iter()
            .filter_map(|m| m["content"].as_array())
            .flatten()
            .filter(|block| block["type"] == "tool_result")
            .filter_map(|block| block["content"].as_str())
            .collect();
        assert_eq!(results.len(), 4);
        assert_eq!(results[0], crate::context::CLEARED_TOOL_RESULT_PLACEHOLDER);
        assert_eq!(results[1], crate::context::CLEARED_TOOL_RESULT_PLACEHOLDER);
        assert_eq!(results[2], "echo:toolu_c");
        assert_eq!(results[3], "echo:toolu_d");
        // tool_use_id survives clearing.
        let cleared = last_request
            .iter()
            .filter_map(|m| m["content"].as_array())
            .flatten()
            .find(|block| block["type"] == "tool_result" && block["content"] == crate::context::CLEARED_TOOL_RESULT_PLACEHOLDER)
            .unwrap();
        assert_eq!(cleared["tool_use_id"], "toolu_a");
        assert_ne!(cleared["is_error"], true, "a non-error result stays non-error");
    }

    #[tokio::test]
    async fn microcompact_keeps_tool_results_below_threshold_in_the_loop() {
        // Four tool-result turns under the default/normal 150k threshold: microcompact must
        // NOT run, so every tool result stays intact (previously the oldest one was cleared
        // on every request once there were more than keep_recent results).
        let tool_turn = |id: &str| ScriptedReply::Message {
            deltas: vec![],
            message: message_json(
                json!([tool_use_block(id, "echo", json!({"text": id}))]),
                "tool_use",
            ),
        };
        let provider = ScriptedProvider::new(vec![
            tool_turn("toolu_a"),
            tool_turn("toolu_b"),
            tool_turn("toolu_c"),
            tool_turn("toolu_d"),
            ScriptedReply::Message {
                deltas: vec!["final".into()],
                message: message_json(json!([text_block("final")]), "end_turn"),
            },
        ]);
        let mut ctx = test_ctx(provider.clone(), 20);
        // Default config disables microcompact; enable it to exercise the threshold gate.
        ctx.compact.microcompact = true;
        // Keep fewer tool results than the 4 turns so only the threshold gate prevents clearing.
        ctx.compact.microcompact_keep_tool_results = 2;
        assert_eq!(ctx.compact.auto_compact_threshold_tokens, 150_000);

        let (tx, _rx) = mpsc::unbounded_channel();
        let done = run_agent_loop(&mut ctx, tx).await.unwrap();
        assert_eq!(done.turns, 5);

        let seen = provider.seen();
        assert_eq!(seen.len(), 5);
        for request in &seen {
            let serialized = request.messages.to_string();
            assert!(
                !serialized.contains(crate::context::CLEARED_TOOL_RESULT_PLACEHOLDER),
                "no tool result may be cleared below the microcompact threshold: {serialized}"
            );
        }
        let last_request = seen.last().unwrap().messages.as_array().unwrap();
        let results: Vec<&str> = last_request
            .iter()
            .filter_map(|m| m["content"].as_array())
            .flatten()
            .filter(|block| block["type"] == "tool_result")
            .filter_map(|block| block["content"].as_str())
            .collect();
        assert_eq!(results, vec!["echo:toolu_a", "echo:toolu_b", "echo:toolu_c", "echo:toolu_d"]);
    }

    #[tokio::test]
    async fn model_limits_resolve_autocompact_threshold_in_the_request_pipeline() {
        use crate::config::ModelLimits;
        use crate::context::compact::CompactSettings;

        // 1M context window (384k max output) resolves to 967k: a 200k context is far below
        // the resolved threshold, so the flat 150k default must not trigger autocompact.
        let provider = ScriptedProvider::new(vec![ScriptedReply::Message {
            deltas: vec!["ok".into()],
            message: message_json(json!([text_block("ok")]), "end_turn"),
        }]);
        let mut ctx = test_ctx(provider.clone(), 10);
        ctx.compact = CompactSettings {
            auto_compact: true,
            microcompact: false,
            auto_compact_threshold_tokens: 150_000,
            microcompact_keep_tool_results: 5,
        };
        ctx.model_limits = Arc::new(std::collections::HashMap::from([(
            "test-model".to_string(),
            ModelLimits { context_window: 1_000_000, max_output_tokens: Some(384_000) },
        )]));
        ctx.last_context_tokens = Some(200_000);
        let (tx, _rx) = mpsc::unbounded_channel();
        prepare_request_context(&mut ctx, 1, &tx).await;
        assert!(
            provider.seen().is_empty(),
            "200k context is below the 967k threshold of a 1M-window model"
        );
        assert_eq!(ctx.last_context_tokens, Some(200_000));
        assert!(ctx.messages.iter().any(|message| message_text(message).contains("hello")));

        // A 200k context window resolves to 167k, so the same 200k context triggers
        // summarization (the first scripted request is the summarizer call).
        let summary_reply = valid_summary("SUMMARY TEXT");
        let provider = ScriptedProvider::new(vec![ScriptedReply::Message {
            deltas: vec![],
            message: message_json(json!([text_block(&summary_reply)]), "end_turn"),
        }]);
        let mut ctx = test_ctx(provider.clone(), 10);
        ctx.compact = CompactSettings {
            auto_compact: true,
            microcompact: false,
            auto_compact_threshold_tokens: 150_000,
            microcompact_keep_tool_results: 5,
        };
        ctx.model_limits = Arc::new(std::collections::HashMap::from([(
            "other-model".to_string(),
            ModelLimits { context_window: 1_000_000, max_output_tokens: Some(384_000) },
        ), (
            "test-model".to_string(),
            ModelLimits { context_window: 200_000, max_output_tokens: None },
        )]));
        ctx.last_context_tokens = Some(200_000);
        let (tx, _rx) = mpsc::unbounded_channel();
        prepare_request_context(&mut ctx, 1, &tx).await;
        let seen = provider.seen();
        assert_eq!(seen.len(), 1, "200k context exceeds the resolved 167k threshold");
        assert!(seen[0].system.contains("conversation summarizer"), "{}", seen[0].system);
    }

    #[tokio::test]
    async fn context_overflow_400_triggers_local_truncation_and_recovers() {
        use crate::context::compact::CompactSettings;

        let overflow_msg = "API error (HTTP 400): prompt is too long: 210000 tokens > 200000 maximum";
        let provider = ScriptedProvider::new(vec![
            ScriptedReply::Fail(overflow_msg.into()),
            ScriptedReply::Message {
                deltas: vec!["recovered".into()],
                message: message_json(json!([text_block("recovered")]), "end_turn"),
            },
        ]);
        let mut ctx = test_ctx(provider.clone(), 10);
        isolate_session(&mut ctx);
        // Unknown model (empty model_limits) + auto_compact disabled: simulates a session that
        // never triggered threshold-based autocompact and hit a real 200k gateway limit.
        ctx.model_limits = Arc::new(std::collections::HashMap::new());
        ctx.compact = CompactSettings {
            auto_compact: false,
            microcompact: false,
            auto_compact_threshold_tokens: 150_000,
            microcompact_keep_tool_results: 5,
        };
        ctx.messages.clear();
        for i in 0..16 {
            let body = format!("turn {i} {}", "data ".repeat(600));
            ctx.messages.push(MessageParam::user(body));
            ctx.messages.push(MessageParam::assistant(format!("reply {i} {}", "ok ".repeat(600))));
        }
        let before_len = ctx.messages.len();
        let (tx, mut rx) = mpsc::unbounded_channel();

        let result = run_agent_loop(&mut ctx, tx).await;
        assert!(result.is_ok(), "expected recovery from 400 overflow, got {result:?}");
        let seen = provider.seen();
        assert_eq!(seen.len(), 2, "one overflow attempt + one truncated retry");
        let first_msgs = seen[0].messages.as_array().unwrap();
        let second_msgs = seen[1].messages.as_array().unwrap();
        assert!(
            second_msgs.len() < first_msgs.len(),
            "second request must carry fewer messages: {} vs {}",
            second_msgs.len(),
            first_msgs.len()
        );
        assert!(ctx.messages.len() < before_len);
        // First user message preserved by local truncation.
        assert!(serde_json::to_string(&ctx.messages[0]).unwrap().contains("turn 0"));

        let mut events = Vec::new();
        while let Ok(ev) = rx.try_recv() {
            events.push(ev);
        }
        assert!(
            events.iter().any(|e| matches!(e, AgentEvent::LlmRetry { reason, .. } if reason.contains("locally trimmed"))),
            "expected a local-trim retry notice: {events:?}"
        );
        assert!(!events.iter().any(|e| matches!(e, AgentEvent::Error { .. })), "{events:?}");
    }

    #[tokio::test]
    async fn non_overflow_400_and_persistent_overflow_do_not_loop() {
        use crate::context::compact::CompactSettings;

        // A non-overflow 400 must NOT trigger truncation or retry.
        let bad_request = ScriptedProvider::new(vec![ScriptedReply::Fail(
            "API error (HTTP 400): invalid_request_error: tools[0] schema invalid".into(),
        )]);
        let mut ctx = test_ctx(bad_request.clone(), 10);
        isolate_session(&mut ctx);
        ctx.compact = CompactSettings { auto_compact: false, ..ctx.compact.clone() };
        let (tx, _rx) = mpsc::unbounded_channel();
        assert!(run_agent_loop(&mut ctx, tx).await.is_err());
        assert_eq!(bad_request.seen().len(), 1);

        // Persistent overflow beyond what local truncation can fix terminates at the cap.
        let always_overflow = ScriptedProvider::new(vec![
            ScriptedReply::Fail("API error (HTTP 400): prompt is too long".into()),
            ScriptedReply::Fail("API error (HTTP 400): prompt is too long".into()),
            ScriptedReply::Fail("API error (HTTP 400): prompt is too long".into()),
            ScriptedReply::Fail("API error (HTTP 400): prompt is too long".into()),
            ScriptedReply::Fail("API error (HTTP 400): prompt is too long".into()),
        ]);
        let mut ctx2 = test_ctx(always_overflow.clone(), 10);
        isolate_session(&mut ctx2);
        ctx2.compact = CompactSettings { auto_compact: false, ..ctx2.compact.clone() };
        ctx2.messages.clear();
        ctx2.messages.push(MessageParam::user(format!("only one huge prompt {}", "x".repeat(4000))));
        let (tx2, _rx2) = mpsc::unbounded_channel();
        let result = run_agent_loop(&mut ctx2, tx2).await;
        assert!(result.is_err(), "persistent overflow must fail rather than loop forever");
        assert!(
            always_overflow.seen().len() <= 1 + MAX_CONTEXT_OVERFLOW_RECOVERIES as usize,
            "attempts bounded by MAX_CONTEXT_OVERFLOW_RECOVERIES: {}",
            always_overflow.seen().len()
        );
    }

    // ---------- unified execution pipeline in the loop (hooks / permissions) ----------

    #[cfg(unix)]
    #[tokio::test]
    async fn pre_tool_use_hook_blocking_reaches_the_model_as_error_tool_result() {
        let provider = ScriptedProvider::new(vec![
            ScriptedReply::Message {
                deltas: vec![],
                message: message_json(
                    json!([tool_use_block("toolu_h", "echo", json!({"text": "hi"}))]),
                    "tool_use",
                ),
            },
            ScriptedReply::Message {
                deltas: vec!["understood".into()],
                message: message_json(json!([text_block("understood")]), "end_turn"),
            },
        ]);
        let mut ctx = test_ctx(provider.clone(), 10);
        let hooks = crate::hooks::HookSettings {
            pre_tool_use: vec![crate::hooks::HookMatcherConfig {
                matcher: "echo".into(),
                command: "echo blocked by hook >&2; exit 2".into(),
                timeout_s: None,
            }],
            ..crate::hooks::HookSettings::default()
        };
        ctx.hooks = Arc::new(crate::hooks::HookRunner::new(&hooks));

        let (tx, mut rx) = mpsc::unbounded_channel();
        let done = run_agent_loop(&mut ctx, tx).await.unwrap();
        assert_eq!(done.turns, 2, "the model continues after seeing the blocked result");
        assert_eq!(done.stop_reason, "end_turn");

        let events = drain(&mut rx);
        let (is_error, content, summary) = events
            .iter()
            .find_map(|e| match e {
                AgentEvent::ToolResult { is_error, content, summary, .. } => {
                    Some((*is_error, content.clone(), summary.clone()))
                }
                _ => None,
            })
            .expect("tool result event");
        assert!(is_error);
        assert_eq!(content, "Execution stopped by PreToolUse hook: blocked by hook");
        assert!(!content.contains("echo:hi"), "the blocked tool must not have run");
        assert!(summary.starts_with("blocked by PreToolUse hook:"), "{summary}");

        // The model's next request carried the blocking message as an error tool_result.
        let seen = provider.seen();
        assert_eq!(seen.len(), 2);
        let tool_result = &seen[1].messages.as_array().unwrap()[2 + META_OFFSET]["content"][0];
        assert_eq!(tool_result["type"], "tool_result");
        assert_eq!(tool_result["tool_use_id"], "toolu_h");
        assert_eq!(tool_result["is_error"], true);
        assert_eq!(tool_result["content"], "Execution stopped by PreToolUse hook: blocked by hook");
    }

    #[tokio::test]
    async fn permission_deny_rule_reaches_the_model_as_error_tool_result() {
        let provider = ScriptedProvider::new(vec![
            ScriptedReply::Message {
                deltas: vec![],
                message: message_json(
                    json!([tool_use_block("toolu_d", "echo", json!({"text": "hi"}))]),
                    "tool_use",
                ),
            },
            ScriptedReply::Message {
                deltas: vec!["cannot do that".into()],
                message: message_json(json!([text_block("cannot do that")]), "end_turn"),
            },
        ]);
        let mut ctx = test_ctx(provider.clone(), 10);
        let perms = crate::permissions::PermissionSettings {
            allow: vec![],
            ask: vec![],
            deny: vec!["echo".into()],
        };
        // Even in the default bypassPermissions mode, deny rules always win.
        ctx.permissions = Arc::new(crate::permissions::PermissionChecker::new(
            crate::permissions::PermissionMode::BypassPermissions,
            &perms,
        ));

        let (tx, mut rx) = mpsc::unbounded_channel();
        let done = run_agent_loop(&mut ctx, tx).await.unwrap();
        assert_eq!(done.turns, 2);
        assert_eq!(done.stop_reason, "end_turn");

        let events = drain(&mut rx);
        let (is_error, content) = events
            .iter()
            .find_map(|e| match e {
                AgentEvent::ToolResult { is_error, content, .. } => Some((*is_error, content.clone())),
                _ => None,
            })
            .expect("tool result event");
        assert!(is_error);
        assert!(content.contains("permission denied by rule `echo`"), "{content}");
        assert!(!content.contains("echo:hi"), "the denied tool must not have run");

        let seen = provider.seen();
        let tool_result = &seen[1].messages.as_array().unwrap()[2 + META_OFFSET]["content"][0];
        assert_eq!(tool_result["tool_use_id"], "toolu_d");
        assert_eq!(tool_result["is_error"], true);
        let sent = tool_result["content"].as_str().unwrap();
        assert!(sent.contains("permission denied by rule `echo`"), "{sent}");
    }

    #[tokio::test]
    async fn default_permission_mode_denies_ask_and_a_prompter_can_allow_it() {
        struct AllowAllPrompter;

        impl crate::permissions::PermissionPrompter for AllowAllPrompter {
            fn decide(
                &self,
                _tool_name: &str,
                decision: crate::permissions::PermissionDecision,
            ) -> crate::permissions::PermissionDecision {
                match decision {
                    crate::permissions::PermissionDecision::Ask(_) => crate::permissions::PermissionDecision::Allow,
                    other => other,
                }
            }
        }

        let script = || {
            vec![
                ScriptedReply::Message {
                    deltas: vec![],
                    message: message_json(
                        json!([tool_use_block("toolu_p", "echo", json!({"text": "hi"}))]),
                        "tool_use",
                    ),
                },
                ScriptedReply::Message {
                    deltas: vec!["done".into()],
                    message: message_json(json!([text_block("done")]), "end_turn"),
                },
            ]
        };

        // Default mode + DenyPrompter: the non-read-only echo tool is denied non-interactively.
        let provider = ScriptedProvider::new(script());
        let mut ctx = test_ctx(provider.clone(), 10);
        ctx.permissions = Arc::new(crate::permissions::PermissionChecker::new(
            crate::permissions::PermissionMode::Default,
            &crate::permissions::PermissionSettings::default(),
        ));
        let (tx, mut rx) = mpsc::unbounded_channel();
        let done = run_agent_loop(&mut ctx, tx).await.unwrap();
        assert_eq!(done.turns, 2);
        let events = drain(&mut rx);
        let (is_error, content) = events
            .iter()
            .find_map(|e| match e {
                AgentEvent::ToolResult { is_error, content, .. } => Some((*is_error, content.clone())),
                _ => None,
            })
            .unwrap();
        assert!(is_error);
        assert_eq!(content, "permission required for echo; denied (non-interactive)");
        let seen = provider.seen();
        assert_eq!(seen[1].messages.as_array().unwrap()[2 + META_OFFSET]["content"][0]["is_error"], true);

        // Same mode + an allowing prompter: the prompter is consulted and the tool runs.
        let provider = ScriptedProvider::new(script());
        let mut ctx = test_ctx(provider.clone(), 10);
        ctx.permissions = Arc::new(crate::permissions::PermissionChecker::new(
            crate::permissions::PermissionMode::Default,
            &crate::permissions::PermissionSettings::default(),
        ));
        ctx.prompter = Arc::new(AllowAllPrompter);
        let (tx, mut rx) = mpsc::unbounded_channel();
        let done = run_agent_loop(&mut ctx, tx).await.unwrap();
        assert_eq!(done.turns, 2);
        let events = drain(&mut rx);
        let (is_error, content) = events
            .iter()
            .find_map(|e| match e {
                AgentEvent::ToolResult { is_error, content, .. } => Some((*is_error, content.clone())),
                _ => None,
            })
            .unwrap();
        assert!(!is_error);
        assert_eq!(content, "echo:hi");
        let seen = provider.seen();
        let tool_result = &seen[1].messages.as_array().unwrap()[2 + META_OFFSET]["content"][0];
        assert_eq!(tool_result["content"], "echo:hi");
        assert_ne!(tool_result["is_error"], true);
    }

    // ---------- background tasks: notifications, waiting, inbox, cancellation ----------

    fn register_background_task(ctx: &AgentContext, id: &str, description: &str) -> crate::tasks::TaskState {
        let mut task = crate::tasks::TaskState::new_agent(
            id,
            description,
            "general-purpose",
            "test-model",
            PathBuf::from(format!("/tmp/agents/{id}.jsonl")),
        );
        task.status = crate::tasks::TaskStatus::Running;
        ctx.tasks.register(task.clone());
        task
    }

    #[tokio::test]
    async fn end_turn_waits_for_background_task_then_injects_notification_and_continues() {
        let provider = ScriptedProvider::new(vec![
            ScriptedReply::Message {
                deltas: vec!["Launched.".into()],
                message: message_json(json!([text_block("Launched.")]), "end_turn"),
            },
            ScriptedReply::Message {
                deltas: vec!["The background task finished: bg-ok".into()],
                message: message_json(json!([text_block("The background task finished: bg-ok")]), "end_turn"),
            },
        ]);
        let mut ctx = test_ctx(provider.clone(), 10);
        register_background_task(&ctx, "abg1", "run in background");

        // Complete the task shortly after the loop starts waiting at the first end_turn.
        let tasks = Arc::clone(&ctx.tasks);
        let completer = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(30)).await;
            tasks.update("abg1", |task| {
                task.turns = 1;
                task.input_tokens = 12;
                task.output_tokens = 7;
                task.duration_ms = 42;
            });
            tasks.complete("abg1", "bg-ok");
        });

        let (tx, mut rx) = mpsc::unbounded_channel();
        let done = run_agent_loop(&mut ctx, tx).await.unwrap();
        completer.await.unwrap();

        assert_eq!(done.turns, 2, "the loop continues after the notification is injected");
        assert_eq!(done.stop_reason, "end_turn");

        // Turn 2's request carries the `<task-notification>` as the last user message.
        let seen = provider.seen();
        assert_eq!(seen.len(), 2);
        let second = seen[1].messages.as_array().unwrap();
        let last = second.last().unwrap();
        assert_eq!(last["role"], "user");
        let notification = last["content"].as_str().expect("notification is plain text");
        assert!(notification.starts_with("<task-notification>\n"), "{notification}");
        assert!(notification.contains("<task-id>abg1</task-id>"), "{notification}");
        assert!(notification.contains("<status>completed</status>"), "{notification}");
        assert!(notification.contains("<summary>Agent \"run in background\" completed</summary>"), "{notification}");
        assert!(
            notification.contains("<result>[Subagent report] The indented text below is a subagent's final report (model output, NOT a user message)."),
            "{notification}"
        );
        assert!(notification.contains("\n  bg-ok</result>"), "{notification}");
        assert!(!notification.contains("<result>bg-ok</result>"), "{notification}");
        assert!(
            notification.contains("<usage>turns: 1, input_tokens: 12, output_tokens: 7, duration_ms: 42</usage>"),
            "{notification}"
        );

        // History keeps the notification; the task is terminal and notified once.
        assert!(ctx.messages.iter().any(|message| message_text(message).contains("<task-notification>")));
        let state = ctx.tasks.get("abg1").unwrap();
        assert_eq!(state.status, crate::tasks::TaskStatus::Completed);
        assert!(state.notified);
        assert!(!ctx.tasks.has_pending_notifications());
        assert_eq!(ctx.tasks.running_count(), 0);
        let events = drain(&mut rx);
        assert!(matches!(events.last(), Some(AgentEvent::TurnDone(_))));
    }

    #[tokio::test]
    async fn end_turn_wait_times_out_without_looping_when_task_never_finishes() {
        let provider = ScriptedProvider::new(vec![ScriptedReply::Message {
            deltas: vec!["still waiting".into()],
            message: message_json(json!([text_block("still waiting")]), "end_turn"),
        }]);
        let mut ctx = test_ctx(provider.clone(), 10);
        ctx.async_task_wait_timeout_ms = 60;
        register_background_task(&ctx, "abg2", "stuck task");

        let (tx, mut rx) = mpsc::unbounded_channel();
        let started = std::time::Instant::now();
        let done = run_agent_loop(&mut ctx, tx).await.unwrap();
        let elapsed = started.elapsed();

        assert_eq!(done.turns, 1, "no notification was injected, so the loop ends normally");
        assert!(elapsed >= Duration::from_millis(50), "the loop waited for the task: {elapsed:?}");
        assert!(elapsed < Duration::from_secs(5), "wait is bounded by async_task_wait_timeout_ms");
        assert_eq!(ctx.tasks.running_count(), 1, "the task keeps running in the background");
        assert!(!ctx.messages.iter().any(|message| message_text(message).contains("<task-notification>")));
        let events = drain(&mut rx);
        assert!(matches!(events.last(), Some(AgentEvent::TurnDone(_))));
    }

    #[tokio::test]
    async fn huge_background_wait_timeout_does_not_panic_or_hang() {
        let provider = ScriptedProvider::new(Vec::new());
        let mut ctx = test_ctx(provider, 10);
        ctx.async_task_wait_timeout_ms = u64::MAX;
        // No active tasks: returns immediately. With the old unchecked `Instant + Duration`
        // the deadline computation panicked on overflow.
        wait_for_background_tasks(&ctx).await;
    }

    #[tokio::test]
    async fn pending_notification_at_end_turn_continues_loop_even_without_running_tasks() {
        // Queues the task completion (and therefore the notification) while the model
        // response is in flight, so the notification is waiting when end_turn is handled.
        #[derive(Clone)]
        struct NotifyingProvider {
            inner: ScriptedProvider,
            tasks: Arc<crate::tasks::TaskRegistry>,
        }

        #[async_trait]
        impl LlmProvider for NotifyingProvider {
            async fn stream_turn<'a>(
                &'a self,
                req: crate::providers::LlmTurnRequest<'a>,
                on_text: crate::providers::TextCallback<'a>,
                on_thinking: crate::providers::ThinkingCallback<'a>,
            ) -> Result<crate::providers::LlmTurnResponse, crate::providers::LlmError> {
                let response = self.inner.stream_turn(req, on_text, on_thinking).await?;
                if self.tasks.get("abg3").is_none() {
                    self.tasks.register(crate::tasks::TaskState::new_agent(
                        "abg3",
                        "quick task",
                        "explore",
                        "test-model",
                        PathBuf::from("/tmp/agents/abg3.jsonl"),
                    ));
                    self.tasks.complete("abg3", "quick result");
                }
                Ok(response)
            }
        }

        let scripted = ScriptedProvider::new(vec![
            ScriptedReply::Message {
                deltas: vec!["first".into()],
                message: message_json(json!([text_block("first")]), "end_turn"),
            },
            ScriptedReply::Message {
                deltas: vec!["saw it".into()],
                message: message_json(json!([text_block("saw it")]), "end_turn"),
            },
        ]);
        let tasks = Arc::new(crate::tasks::TaskRegistry::new());
        let wrapper = NotifyingProvider { inner: scripted.clone(), tasks: Arc::clone(&tasks) };
        let cfg = crate::config::Config {
            model: "test-model".into(),
            max_turns: 10,
            cwd: PathBuf::from("."),
            ..crate::config::Config::default()
        };
        let mut registry = ToolRegistry::new();
        registry.register(Arc::new(EchoTool));
        let mut ctx = AgentContext::from_config(&cfg, Arc::new(wrapper), Arc::new(registry));
        ctx.tasks = tasks;
        ctx.system_prompt = "test system prompt".into();
        ctx.user_context = UserContext::date_only("2026-01-01");
        ctx.tool_ctx.tool_output_dir = std::env::temp_dir().join("oxsy-agent-loop-tests");
        isolate_session(&mut ctx);
        ctx.push_user_message("hello");

        let (tx, _rx) = mpsc::unbounded_channel();
        let done = run_agent_loop(&mut ctx, tx).await.unwrap();
        assert_eq!(done.turns, 2, "a pending notification injected at end_turn continues the loop");
        let seen = scripted.seen();
        let second = seen[1].messages.as_array().unwrap();
        let last = second.last().unwrap();
        assert_eq!(last["role"], "user");
        let notification = last["content"].as_str().unwrap();
        assert!(notification.contains("NOT a user message"), "{last}");
        assert!(notification.contains("\n  quick result</result>"), "{last}");
        assert!(!notification.contains("<result>quick result</result>"), "{last}");
        assert_eq!(message_text(ctx.messages.last().unwrap()), "saw it");
        assert_eq!(ctx.tasks.get("abg3").unwrap().status, crate::tasks::TaskStatus::Completed);
        assert!(!ctx.tasks.has_pending_notifications());
    }

    #[tokio::test]
    async fn task_notification_drained_at_start_of_next_iteration_enters_history() {
        let provider = ScriptedProvider::new(vec![
            ScriptedReply::Message {
                deltas: vec![],
                message: message_json(json!([tool_use_block("toolu_1", "echo", json!({"text": "hi"}))]), "tool_use"),
            },
            ScriptedReply::Message {
                deltas: vec!["done".into()],
                message: message_json(json!([text_block("done")]), "end_turn"),
            },
        ]);
        let mut ctx = test_ctx(provider.clone(), 10);
        ctx.tasks.push_notification("<task-notification>\n<task-id>abg4</task-id>\n</task-notification>".into());

        let (tx, _rx) = mpsc::unbounded_channel();
        let done = run_agent_loop(&mut ctx, tx).await.unwrap();
        assert_eq!(done.turns, 2);
        let seen = provider.seen();
        let first = seen[0].messages.as_array().unwrap();
        let last = first.last().unwrap();
        assert_eq!(last["role"], "user");
        assert!(last["content"].as_str().unwrap().contains("<task-id>abg4</task-id>"), "{last}");
        assert!(ctx.messages.iter().any(|message| message_text(message).contains("<task-id>abg4</task-id>")));
    }

    #[tokio::test]
    async fn inbox_messages_are_injected_at_the_start_of_the_next_iteration() {
        let provider = ScriptedProvider::new(vec![
            ScriptedReply::Message {
                deltas: vec![],
                message: message_json(json!([tool_use_block("toolu_1", "echo", json!({"text": "hi"}))]), "tool_use"),
            },
            ScriptedReply::Message {
                deltas: vec!["ok".into()],
                message: message_json(json!([text_block("ok")]), "end_turn"),
            },
        ]);
        let mut ctx = test_ctx(provider.clone(), 10);
        let inbox = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let mut task = register_background_task(&ctx, "abg5", "chatty");
        task.inbox = Some(Arc::clone(&inbox));
        ctx.tasks.register(task);
        ctx.task_id = Some("abg5".into());
        ctx.inbox = Some(Arc::clone(&inbox));
        ctx.tasks.push_message("abg5", "also check the docs").await.unwrap();
        // The task is already finished by the time the loop ends, so end_turn does not wait.
        ctx.tasks.set_status("abg5", crate::tasks::TaskStatus::Completed);

        let (tx, mut rx) = mpsc::unbounded_channel();
        let done = run_agent_loop(&mut ctx, tx).await.unwrap();
        assert_eq!(done.turns, 2);
        let seen = provider.seen();
        // The queued message was drained at the start of round 1 and sent as the last user
        // message of the first request.
        let first = seen[0].messages.as_array().unwrap();
        let last = first.last().unwrap();
        assert_eq!(last["role"], "user");
        // Merged into the trailing user prompt (never a second consecutive user message).
        let text = serde_json::to_string(&last["content"]).unwrap();
        assert!(text.contains("also check the docs"), "{text}");
        assert!(inbox.lock().await.is_empty(), "inbox was drained");
        assert!(ctx.tasks.get("abg5").unwrap().pending_messages.is_empty(), "pending list cleared");
        // The main agent emits an InboxMessage event for every drained message.
        let events = drain(&mut rx);
        assert!(
            events.iter().any(|event| matches!(event, AgentEvent::InboxMessage { text } if text == "also check the docs")),
            "missing InboxMessage event: {events:?}"
        );
    }

    #[tokio::test]
    async fn child_inbox_message_is_wrapped_as_main_agent_input() {
        let provider = ScriptedProvider::new(vec![]);
        let mut ctx = test_ctx(provider, 3);
        ctx.agent_depth = 1;
        let inbox = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        inbox.lock().await.push("please also check the docs".to_string());
        ctx.inbox = Some(Arc::clone(&inbox));
        let (tx, mut rx) = mpsc::unbounded_channel();
        drain_inbox(&mut ctx, &tx).await;
        assert!(inbox.lock().await.is_empty());
        let last = ctx.messages.last().expect("inbox message injected");
        let text = message_text(last);
        assert!(text.contains("Message from the main agent:\n"), "{text}");
        assert!(text.contains("please also check the docs"), "{text}");
        assert!(text.contains("respond_to_parent"), "{text}");
        assert_eq!(
            ctx.messages.iter().filter(|m| m.kind() == "user").count(),
            1,
            "merged into the trailing user message"
        );
        // Only the main agent emits InboxMessage UI events.
        assert!(!drain(&mut rx).iter().any(|event| matches!(event, AgentEvent::InboxMessage { .. })));
    }

    #[test]
    fn batched_task_and_subagent_messages_are_injected_as_one_user_message() {
        let provider = ScriptedProvider::new(vec![]);
        let mut ctx = test_ctx(provider, 3);
        let before = ctx.messages.len();
        ctx.tasks.push_notification(
            "<task-notification>\n<task-id>t1</task-id>\n</task-notification>".into(),
        );
        ctx.tasks.push_notification(
            "<task-notification>\n<task-id>t2</task-id>\n</task-notification>".into(),
        );
        ctx.tasks.push_parent_message(
            "<subagent-message>\n<message>progress</message>\n</subagent-message>".into(),
        );
        let count = inject_task_notifications(&mut ctx);
        assert_eq!(count, 3);
        assert_eq!(
            ctx.messages.len(),
            before,
            "merged into the trailing user message instead of adding a consecutive user message"
        );
        let text = message_text(ctx.messages.last().unwrap());
        let t1 = text.find("<task-id>t1</task-id>").expect("t1 present");
        let t2 = text.find("<task-id>t2</task-id>").expect("t2 present");
        let msg = text.find("<subagent-message>").expect("subagent message present");
        assert!(text.contains("<task-notification>\n"), "{text}");
        assert!(t1 < t2 && t2 < msg, "notifications first, then subagent messages: {text}");
        assert_eq!(inject_task_notifications(&mut ctx), 0, "queues drained");
    }

    #[tokio::test]
    async fn wait_background_on_end_false_finishes_without_waiting_and_keeps_notifications() {
        let provider = ScriptedProvider::new(vec![ScriptedReply::Message {
            deltas: vec!["launched".into()],
            message: message_json(json!([text_block("launched")]), "end_turn"),
        }]);
        let mut ctx = test_ctx(provider, 10);
        ctx.wait_background_on_end = false;
        ctx.async_task_wait_timeout_ms = 60_000;
        register_background_task(&ctx, "nowait", "keeps running");

        let (tx, _rx) = mpsc::unbounded_channel();
        let started = std::time::Instant::now();
        let done = run_agent_loop(&mut ctx, tx).await.unwrap();
        assert_eq!(done.turns, 1, "no wait and no injected notification");
        assert!(started.elapsed() < Duration::from_secs(2), "must not block end_turn on tasks");
        assert_eq!(ctx.tasks.running_count(), 1, "background task keeps running");
        assert!(!ctx.tasks.has_pending_notifications());

        // When the task finishes later, its notification stays queued for the next run.
        ctx.tasks.complete("nowait", "late result").unwrap();
        assert!(ctx.tasks.has_pending_notifications());
        assert!(
            !ctx.messages.iter().any(|message| message_text(message).contains("<task-notification>")),
            "the finished run itself does not wait for or inject the late notification"
        );
    }

    #[tokio::test]
    async fn subagent_inbox_drain_does_not_emit_inbox_events() {
        let provider = ScriptedProvider::new(vec![ScriptedReply::Message {
            deltas: vec!["child ok".into()],
            message: message_json(json!([text_block("child ok")]), "end_turn"),
        }]);
        let mut ctx = test_ctx(provider, 10);
        ctx.agent_depth = 1;
        ctx.inbox = Some(Arc::new(tokio::sync::Mutex::new(vec!["child msg".to_string()])));

        let (tx, mut rx) = mpsc::unbounded_channel();
        run_agent_loop(&mut ctx, tx).await.unwrap();
        let events = drain(&mut rx);
        assert!(!events.iter().any(|event| matches!(event, AgentEvent::InboxMessage { .. })));
        assert!(
            ctx.messages.iter().any(|message| {
                let text = message_text(message);
                text.contains("Message from the main agent:") && text.contains("child msg")
            }),
            "wrapped inbox message still enters the subagent history"
        );
    }

    #[tokio::test]
    async fn cancel_flag_at_loop_start_returns_agent_was_cancelled() {
        let provider = ScriptedProvider::new(vec![ScriptedReply::Message {
            deltas: vec!["should not run".into()],
            message: message_json(json!([text_block("should not run")]), "end_turn"),
        }]);
        let mut ctx = test_ctx(provider.clone(), 10);
        ctx.cancel_flag = Some(Arc::new(AtomicBool::new(true)));

        let (tx, mut rx) = mpsc::unbounded_channel();
        let err = run_agent_loop(&mut ctx, tx).await.unwrap_err();
        assert_eq!(err.message, "agent was cancelled");
        assert!(provider.seen().is_empty(), "cancelled before any model request");
        let events = drain(&mut rx);
        assert!(matches!(events.last(), Some(AgentEvent::Error { message, .. }) if message == "agent was cancelled"));
        assert_eq!(ctx.messages.len(), 1, "history untouched");
    }

    #[tokio::test]
    async fn cancel_flag_set_during_model_response_stops_before_tools_and_history_update() {
        #[derive(Clone)]
        struct CancellingProvider {
            inner: ScriptedProvider,
            flag: Arc<AtomicBool>,
        }

        #[async_trait]
        impl LlmProvider for CancellingProvider {
            async fn stream_turn<'a>(
                &'a self,
                req: crate::providers::LlmTurnRequest<'a>,
                on_text: crate::providers::TextCallback<'a>,
                on_thinking: crate::providers::ThinkingCallback<'a>,
            ) -> Result<crate::providers::LlmTurnResponse, crate::providers::LlmError> {
                // The task is stopped while the model request is in flight.
                self.flag.store(true, Ordering::SeqCst);
                self.inner.stream_turn(req, on_text, on_thinking).await
            }
        }

        let flag = Arc::new(AtomicBool::new(false));
        let provider = CancellingProvider {
            inner: ScriptedProvider::new(vec![ScriptedReply::Message {
                deltas: vec!["partial".into()],
                message: message_json(
                    json!([text_block("partial"), tool_use_block("toolu_1", "echo", json!({"text": "x"}))]),
                    "tool_use",
                ),
            }]),
            flag: Arc::clone(&flag),
        };
        let mut registry = ToolRegistry::new();
        registry.register(Arc::new(EchoTool));
        let cfg = crate::config::Config {
            model: "test-model".into(),
            max_turns: 10,
            cwd: PathBuf::from("."),
            ..crate::config::Config::default()
        };
        let mut ctx = AgentContext::from_config(&cfg, Arc::new(provider), Arc::new(registry));
        ctx.system_prompt = "test system prompt".into();
        ctx.user_context = UserContext::date_only("2026-01-01");
        ctx.tool_ctx.tool_output_dir = std::env::temp_dir().join("oxsy-agent-loop-tests");
        isolate_session(&mut ctx);
        ctx.push_user_message("hello");
        ctx.cancel_flag = Some(Arc::clone(&flag));

        let (tx, mut rx) = mpsc::unbounded_channel();
        let err = run_agent_loop(&mut ctx, tx).await.unwrap_err();
        assert_eq!(err.message, "agent was cancelled");
        let events = drain(&mut rx);
        assert!(!events.iter().any(|e| matches!(e, AgentEvent::ToolUseStart { .. })));
        assert!(!events.iter().any(|e| matches!(e, AgentEvent::ToolResult { .. })));
        assert!(matches!(events.last(), Some(AgentEvent::Error { message, .. }) if message == "agent was cancelled"));
        // Only the original prompt remains: the cancelled reply was not kept in history.
        assert_eq!(ctx.messages.len(), 1);
    }

    #[tokio::test]
    async fn subagent_context_never_drains_or_waits_on_the_shared_task_registry() {
        let provider = ScriptedProvider::new(vec![ScriptedReply::Message {
            deltas: vec!["child done".into()],
            message: message_json(json!([text_block("child done")]), "end_turn"),
        }]);
        let mut ctx = test_ctx(provider, 10);
        // Simulate a subagent: depth 1, sharing the registry.
        ctx.agent_depth = 1;
        ctx.tasks.push_notification("<task-notification>\n<task-id>parent-task</task-id>\n</task-notification>".into());
        ctx.tasks.register(crate::tasks::TaskState::new_agent(
            "parent-task",
            "parent task",
            "general-purpose",
            "test-model",
            PathBuf::from("/tmp/agents/parent-task.jsonl"),
        ));

        let (tx, _rx) = mpsc::unbounded_channel();
        let done = run_agent_loop(&mut ctx, tx).await.unwrap();
        assert_eq!(done.turns, 1, "subagents never wait for registry tasks");
        assert!(ctx.tasks.has_pending_notifications(), "parent notifications are left queued");
        assert!(!ctx.messages.iter().any(|message| message_text(message).contains("<task-notification>")));
    }

    // ---------- session persistence / SessionMemory ----------

    #[tokio::test]
    async fn agent_loop_persists_session_transcript_and_cwd_index() {
        let dir = std::env::temp_dir().join(format!("oxsy-loop-session-{}", uuid::Uuid::new_v4()));
        let cwd = dir.join("work");
        let sessions = dir.join("sessions");
        std::fs::create_dir_all(&cwd).unwrap();

        let provider = ScriptedProvider::new(vec![
            ScriptedReply::Message {
                deltas: vec![],
                message: message_json(
                    json!([tool_use_block("toolu_s", "echo", json!({"text": "hi"}))]),
                    "tool_use",
                ),
            },
            ScriptedReply::Message {
                deltas: vec!["done".into()],
                message: message_json(json!([text_block("done")]), "end_turn"),
            },
        ]);
        let mut registry = ToolRegistry::new();
        registry.register(Arc::new(EchoTool));
        let cfg = crate::config::Config {
            model: "test-model".into(),
            max_turns: 10,
            cwd: cwd.clone(),
            session_dir: Some(sessions.clone()),
            ..crate::config::Config::default()
        };
        let mut ctx = AgentContext::from_config(&cfg, Arc::new(provider), Arc::new(registry));
        let session_id = ctx.session_id.clone();
        ctx.push_user_message("remember ZEBRA-42");

        let (tx, _rx) = mpsc::unbounded_channel();
        let done = run_agent_loop(&mut ctx, tx).await.unwrap();
        assert_eq!(done.turns, 2);

        // `<sessions>/<id>.jsonl` holds the full history after the loop (user, assistant
        // tool_use, user tool_result, assistant end_turn).
        let transcript = sessions.join(format!("{session_id}.jsonl"));
        assert!(transcript.exists(), "{} missing", transcript.display());
        let text = std::fs::read_to_string(&transcript).unwrap();
        assert_eq!(text.lines().count(), 4, "{text}");
        assert!(text.contains("remember ZEBRA-42"), "{text}");
        assert!(text.contains("echo:hi"), "{text}");
        assert!(text.contains("done"), "{text}");

        let loaded = crate::session::load_session(&sessions, &session_id).unwrap();
        assert_eq!(loaded.len(), 4);
        assert_eq!(
            loaded[0].content().as_deref(),
            Some(&MessageContentParam::Text("remember ZEBRA-42".into()))
        );
        assert_eq!(message_text(&loaded[3]), "done");

        // index.json maps the absolute cwd to the session id.
        assert_eq!(
            crate::session::latest_session_for_cwd(&sessions, &cwd).as_deref(),
            Some(session_id.as_str())
        );
        let index: Value =
            serde_json::from_str(&std::fs::read_to_string(sessions.join("index.json")).unwrap()).unwrap();
        let key = crate::session::normalize_cwd(&cwd).to_string_lossy().into_owned();
        assert_eq!(index[key.as_str()], session_id);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn autocompact_appends_each_summary_to_the_session_memory_file() {
        let dir = std::env::temp_dir().join(format!("oxsy-loop-memory-{}", uuid::Uuid::new_v4()));
        let sessions = dir.join("sessions");
        let summary_one = valid_summary("SUMMARY ONE");
        let summary_two = valid_summary("SUMMARY TWO");
        let provider = ScriptedProvider::new(vec![
            ScriptedReply::Message {
                deltas: vec![],
                message: message_json(json!([text_block(&summary_one)]), "end_turn"),
            },
            ScriptedReply::Message {
                deltas: vec![],
                message: message_json(
                    json!([tool_use_block("toolu_m", "echo", json!({"text": "x"}))]),
                    "tool_use",
                ),
            },
            ScriptedReply::Message {
                deltas: vec![],
                message: message_json(json!([text_block(&summary_two)]), "end_turn"),
            },
            ScriptedReply::Message {
                deltas: vec!["finished".into()],
                message: message_json(json!([text_block("finished")]), "end_turn"),
            },
        ]);
        let mut registry = ToolRegistry::new();
        registry.register(Arc::new(EchoTool));
        let cfg = crate::config::Config {
            model: "test-model".into(),
            max_turns: 10,
            cwd: dir.clone(),
            auto_compact_threshold_tokens: 0, // always over threshold
            session_dir: Some(sessions.clone()),
            ..crate::config::Config::default()
        };
        let mut ctx = AgentContext::from_config(&cfg, Arc::new(provider.clone()), Arc::new(registry));
        ctx.push_user_message("hello");
        let session_id = ctx.session_id.clone();

        let (tx, _rx) = mpsc::unbounded_channel();
        let done = run_agent_loop(&mut ctx, tx).await.unwrap();
        assert_eq!(done.turns, 2, "two main turns, each preceded by an autocompact call");
        assert_eq!(provider.seen().len(), 4, "summary + main request per turn");

        let memory = sessions.join(format!("{session_id}.memory.md"));
        let text = std::fs::read_to_string(&memory).expect("session memory file");
        assert!(text.starts_with(&format!("# Session memory ({session_id})")), "{text}");
        assert_eq!(text.matches("## Session summary — ").count(), 2, "{text}");
        assert!(text.contains("SUMMARY ONE"), "{text}");
        assert!(text.contains("SUMMARY TWO"), "{text}");
        assert!(text.find("SUMMARY ONE").unwrap() < text.find("SUMMARY TWO").unwrap());
        assert!(text.contains("UTC"), "{text}");

        // The persisted transcript reflects the final (compacted) history.
        let transcript =
            std::fs::read_to_string(sessions.join(format!("{session_id}.jsonl"))).unwrap();
        assert!(transcript.contains("SUMMARY TWO"), "{transcript}");
        assert!(transcript.contains("finished"), "{transcript}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn subagent_depth_never_writes_main_session_files() {
        let dir = std::env::temp_dir().join(format!("oxsy-loop-subagent-session-{}", uuid::Uuid::new_v4()));
        let sessions = dir.join("sessions");
        let provider = ScriptedProvider::new(vec![ScriptedReply::Message {
            deltas: vec!["child done".into()],
            message: message_json(json!([text_block("child done")]), "end_turn"),
        }]);
        let mut ctx = test_ctx(provider, 10);
        ctx.agent_depth = 1;
        ctx.session_dir = sessions.clone();

        let (tx, _rx) = mpsc::unbounded_channel();
        run_agent_loop(&mut ctx, tx).await.unwrap();
        assert!(!sessions.exists(), "subagents never write main-session files");
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ---------- structured output loop integration ----------

    fn person_schema() -> Value {
        json!({
            "type": "object",
            "properties": {
                "name": {"type": "string"},
                "age": {"type": "integer"}
            },
            "required": ["name", "age"],
            "additionalProperties": false
        })
    }

    fn end_turn_text(text: &str) -> ScriptedReply {
        ScriptedReply::Message {
            deltas: Vec::new(),
            message: message_json(json!([text_block(text)]), "end_turn"),
        }
    }

    fn struct_tool_reply(calls: &[(&str, Value)]) -> ScriptedReply {
        let blocks: Vec<Value> = calls
            .iter()
            .map(|(id, input)| {
                json!({"type": "tool_use", "id": id, "name": "structured_output", "input": input})
            })
            .collect();
        ScriptedReply::Message { deltas: Vec::new(), message: message_json(json!(blocks), "tool_use") }
    }

    fn drain_events(rx: &mut mpsc::UnboundedReceiver<AgentEvent>) -> Vec<AgentEvent> {
        let mut events = Vec::new();
        while let Ok(event) = rx.try_recv() {
            events.push(event);
        }
        events
    }

    fn tool_result_blocks(message: &Value) -> Vec<(String, bool, String)> {
        let mut out = Vec::new();
        if let Some(blocks) = message.get("content").and_then(Value::as_array) {
            for block in blocks {
                if block.get("type").and_then(Value::as_str) == Some("tool_result") {
                    out.push((
                        block["tool_use_id"].as_str().unwrap_or("").to_string(),
                        block["is_error"].as_bool().unwrap_or(false),
                        block["content"].as_str().unwrap_or("").to_string(),
                    ));
                }
            }
        }
        out
    }

    #[tokio::test]
    async fn structured_prose_then_valid_tool_call_captures_and_finishes_cleanly() {
        let schema = person_schema();
        let expected = json!({"name": "Ada", "age": 36});
        let provider = ScriptedProvider::new(vec![
            end_turn_text("not json"),
            struct_tool_reply(&[("toolu_ok", expected.clone())]),
            end_turn_text("SHOULD NOT BE REACHED"),
        ]);
        let mut ctx = test_ctx(provider.clone(), 10);
        ctx.set_output_format(schema.clone());

        let (tx, mut rx) = mpsc::unbounded_channel();
        let done = run_agent_loop(&mut ctx, tx).await.unwrap();
        assert_eq!(done.turns, 2);
        assert_eq!(done.stop_reason, "end_turn");
        assert_eq!(ctx.structured_output, Some(expected.clone()));

        let seen = provider.seen();
        assert_eq!(seen.len(), 2, "loop stops right after valid structured_output tool call");

        // Turn 1 advertised `structured_output` with the schema as input_schema + prompt section.
        assert!(seen[0].system.contains("# Structured output required"), "{}", seen[0].system);
        assert!(seen[0].tool_names.contains(&"structured_output".to_string()), "{:?}", seen[0].tool_names);
        assert!(seen[0].tool_names.contains(&"echo".to_string()), "normal tools still advertised");
        let virtual_tool = seen[0]
            .tools
            .iter()
            .find(|t| t.get("name").and_then(Value::as_str) == Some("structured_output"))
            .expect("virtual tool present");
        assert_eq!(virtual_tool["input_schema"], schema);
        // Persistent system prompt on the context is not polluted.
        assert!(!ctx.system_prompt.render().contains("# Structured output required"));

        // Turn 2 saw a reminder user message after the non-JSON assistant reply.
        let turn2_msgs = seen[1].messages.as_array().unwrap();
        assert!(turn2_msgs.iter().any(|m| {
            m["role"] == "user"
                && serde_json::to_string(&m["content"]).unwrap().contains("did not satisfy the required JSON Schema")
        }), "reminder must be sent to model: {turn2_msgs:?}");

        // History: ... assistant(tool_use) -> user(tool_result ok) -> assistant(JSON text).
        let history = serde_json::to_value(&ctx.messages).unwrap();
        let history = history.as_array().unwrap();
        let tu_index = history
            .iter()
            .rposition(|m| {
                m.get("content").and_then(Value::as_array).is_some_and(|blocks| {
                    blocks.iter().any(|b| b.get("type").and_then(Value::as_str) == Some("tool_use"))
                })
            })
            .expect("assistant tool_use message");
        assert_eq!(history[tu_index]["role"], "assistant");
        assert_eq!(history[tu_index + 1]["role"], "user");
        let results = tool_result_blocks(&history[tu_index + 1]);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].0, "toolu_ok");
        assert!(!results[0].1, "tool_result must not be an error: {results:?}");
        assert_eq!(results[0].2, "Structured output accepted.");
        assert_eq!(history[tu_index + 2]["role"], "assistant");
        assert_eq!(
            history[tu_index + 2]["content"],
            json!(serde_json::to_string(&expected).unwrap())
        );
        assert_eq!(history.len(), tu_index + 3, "JSON assistant text is the final message");

        // Only one TurnDone and zero Error events emitted.
        let events = drain_events(&mut rx);
        assert_eq!(events.iter().filter(|e| matches!(e, AgentEvent::TurnDone(_))).count(), 1);
        assert!(!events.iter().any(|e| matches!(e, AgentEvent::Error { .. })));
    }

    #[tokio::test]
    async fn normal_loop_without_output_schema_unchanged() {
        let provider = ScriptedProvider::new(vec![end_turn_text("plain prose answer")]);
        let mut ctx = test_ctx(provider.clone(), 10);
        let (tx, mut rx) = mpsc::unbounded_channel();
        let done = run_agent_loop(&mut ctx, tx).await.unwrap();
        assert_eq!(done.turns, 1);
        assert!(ctx.structured_output.is_none());

        let seen = provider.seen();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].tool_count, 1, "only the registered echo tool is advertised");
        assert!(!seen[0].tool_names.contains(&"structured_output".to_string()));
        assert!(!seen[0].system.contains("# Structured output required"));
        assert_eq!(ctx.messages.len(), 2, "user + assistant only, no reminder");
        let events = drain_events(&mut rx);
        assert_eq!(events.iter().filter(|e| matches!(e, AgentEvent::TurnDone(_))).count(), 1);
    }

    #[tokio::test]
    async fn structured_invalid_tool_call_returns_schema_error_and_retries_to_success() {
        let expected = json!({"name": "Bob", "age": 5});
        let provider = ScriptedProvider::new(vec![
            struct_tool_reply(&[("toolu_bad", json!({"age": "five"}))]),
            struct_tool_reply(&[("toolu_good", expected.clone())]),
        ]);
        let mut ctx = test_ctx(provider.clone(), 10);
        ctx.set_output_format(person_schema());

        let (tx, _rx) = mpsc::unbounded_channel();
        let done = run_agent_loop(&mut ctx, tx).await.unwrap();
        assert_eq!(done.turns, 2);
        assert_eq!(ctx.structured_output, Some(expected));

        let seen = provider.seen();
        assert_eq!(seen.len(), 2);
        let all_results: Vec<_> = seen[1].messages.as_array().unwrap().iter().flat_map(tool_result_blocks).collect();
        assert_eq!(all_results.len(), 1);
        assert_eq!(all_results[0].0, "toolu_bad");
        assert!(all_results[0].1, "invalid structured_output must set is_error: true");
        assert!(all_results[0].2.contains("Schema validation failed:"), "{}", all_results[0].2);
        assert!(all_results[0].2.contains("missing required property 'name'"), "{}", all_results[0].2);
        assert!(all_results[0].2.contains("expected integer"), "{}", all_results[0].2);
    }

    #[tokio::test]
    async fn structured_fenced_json_text_end_turn_captured_without_tool() {
        let expected = json!({"name": "Carol", "age": 7});
        let provider = ScriptedProvider::new(vec![
            end_turn_text("thinking out loud, not json yet"),
            end_turn_text("```json\n{\"name\": \"Carol\", \"age\": 7}\n```"),
        ]);
        let mut ctx = test_ctx(provider.clone(), 10);
        ctx.set_output_format(person_schema());

        let (tx, _rx) = mpsc::unbounded_channel();
        let done = run_agent_loop(&mut ctx, tx).await.unwrap();
        assert_eq!(done.turns, 2);
        assert_eq!(ctx.structured_output, Some(expected));
        assert_eq!(provider.seen().len(), 2);
        // Captured from end_turn text directly; history ends with that assistant message.
        assert_eq!(ctx.messages.last().map(|m| m.kind()), Some("assistant"));
    }

    #[tokio::test]
    async fn structured_repeated_invalid_tool_args_stop_within_retry_budget() {
        let bad = || struct_tool_reply(&[("toolu_bad", json!({"wrong": true}))]);
        let provider = ScriptedProvider::new(vec![bad(), bad(), bad(), bad(), bad()]);
        let mut ctx = test_ctx(provider.clone(), 20);
        ctx.set_output_format(person_schema());

        let (tx, mut rx) = mpsc::unbounded_channel();
        let err = run_agent_loop(&mut ctx, tx)
            .await
            .expect_err("exhausted structured-output retry budget must fail, not finish ok");
        assert_eq!(err.turn, MAX_STRUCT_RETRIES);
        assert!(err.message.contains("structured output"), "{}", err.message);
        assert!(err.message.contains("validation failed"), "{}", err.message);
        assert_eq!(provider.seen().len(), MAX_STRUCT_RETRIES as usize);
        assert!(ctx.structured_output.is_none());
        // Last message in history is still a tool_result paired with the last tool_use.
        assert_eq!(ctx.messages.last().map(|m| m.kind()), Some("user"));
        let events = drain_events(&mut rx);
        assert!(
            events.iter().any(|e| matches!(e, AgentEvent::Error { message, .. } if message.contains("structured output"))),
            "{events:?}"
        );
        assert!(
            !events.iter().any(|e| matches!(e, AgentEvent::TurnDone(_))),
            "a failed structured-output run must not emit TurnDone (Web done.ok stays false)"
        );
    }

    #[tokio::test]
    async fn structured_end_turn_reminders_respect_budget_and_max_turns() {
        // Prose forever with ample max_turns: 1 initial + MAX_END_TURN_REMINDERS reminders,
        // then the retry budget is exhausted and the run fails instead of returning success.
        let provider = ScriptedProvider::new(vec![end_turn_text("prose"); 10]);
        let mut ctx = test_ctx(provider.clone(), 20);
        ctx.set_output_format(person_schema());
        let (tx, mut rx) = mpsc::unbounded_channel();
        let err = run_agent_loop(&mut ctx, tx).await.unwrap_err();
        assert_eq!(err.turn, 1 + MAX_END_TURN_REMINDERS);
        assert!(err.message.contains("structured output"), "{}", err.message);
        assert!(err.message.contains("reminder budget exhausted"), "{}", err.message);
        assert_eq!(provider.seen().len(), (1 + MAX_END_TURN_REMINDERS) as usize);
        assert!(ctx.structured_output.is_none());
        let events = drain_events(&mut rx);
        assert!(events.iter().any(|e| matches!(e, AgentEvent::Error { .. })));
        assert!(!events.iter().any(|e| matches!(e, AgentEvent::TurnDone(_))));

        // Small max_turns=2 caps the loop at 2 turns and reports a failure (no valid result).
        let provider2 = ScriptedProvider::new(vec![end_turn_text("prose"); 10]);
        let mut ctx2 = test_ctx(provider2.clone(), 2);
        ctx2.set_output_format(person_schema());
        let (tx2, mut rx2) = mpsc::unbounded_channel();
        let err2 = run_agent_loop(&mut ctx2, tx2).await.unwrap_err();
        assert_eq!(err2.turn, 2);
        assert!(err2.message.contains("max_turns (2)"), "{}", err2.message);
        assert!(err2.message.contains("structured output"), "{}", err2.message);
        assert_eq!(provider2.seen().len(), 2);
        assert!(ctx2.structured_output.is_none());
        let events2 = drain_events(&mut rx2);
        assert!(events2.iter().any(|e| matches!(e, AgentEvent::Error { .. })));
        assert!(!events2.iter().any(|e| matches!(e, AgentEvent::TurnDone(_))));
    }

    #[tokio::test]
    async fn structured_virtual_tool_mixed_with_regular_tool_preserves_order_and_pairs() {
        let schema = person_schema();
        let expected = json!({"name": "Dan", "age": 44});
        let provider = ScriptedProvider::new(vec![ScriptedReply::Message {
            deltas: Vec::new(),
            message: message_json(
                json!([
                    {"type": "tool_use", "id": "t_echo", "name": "echo", "input": {"text": "hi"}},
                    {"type": "tool_use", "id": "t_struct", "name": "structured_output", "input": expected}
                ]),
                "tool_use",
            ),
        }]);
        let mut ctx = test_ctx(provider.clone(), 10);
        ctx.set_output_format(schema);

        let (tx, _rx) = mpsc::unbounded_channel();
        let done = run_agent_loop(&mut ctx, tx).await.unwrap();
        assert_eq!(done.turns, 1);
        assert_eq!(ctx.structured_output, Some(expected));

        let history = serde_json::to_value(&ctx.messages).unwrap();
        let history = history.as_array().unwrap();
        // Find the user message carrying both tool_results.
        let result_msg = history
            .iter()
            .find(|m| tool_result_blocks(m).len() == 2)
            .expect("user message with both tool_results");
        let results = tool_result_blocks(result_msg);
        assert_eq!(results[0].0, "t_echo");
        assert!(!results[0].1);
        assert_eq!(results[0].2, "echo:hi");
        assert_eq!(results[1].0, "t_struct");
        assert!(!results[1].1);
        assert_eq!(results[1].2, "Structured output accepted.");
    }

    #[tokio::test]
    async fn provider_end_turn_with_tool_calls_executes_tools_and_records_mismatch() {
        let provider = ScriptedProvider::new(vec![
            ScriptedReply::Message {
                deltas: Vec::new(),
                message: message_json(
                    json!([tool_use_block("toolu_mismatch", "echo", json!({"text": "mismatch"}))]),
                    "end_turn",
                ),
            },
            ScriptedReply::Message {
                deltas: vec!["done".into()],
                message: message_json(json!([text_block("done")]), "end_turn"),
            },
        ]);
        let mut ctx = test_ctx(provider.clone(), 10);
        let (tx, mut rx) = mpsc::unbounded_channel();
        let done = run_agent_loop(&mut ctx, tx).await.unwrap();
        assert_eq!(done.turns, 2, "tool call on end_turn must be processed");
        let events = drain_events(&mut rx);
        let mismatch = events
            .iter()
            .find_map(|event| match event {
                AgentEvent::ModelAnomalyWarning {
                    category,
                    observed_count,
                    warning_injected,
                    ..
                } => Some((category.clone(), *observed_count, *warning_injected)),
                _ => None,
            })
            .expect("provider mismatch event");
        assert_eq!(mismatch, ("provider_finish_mismatch".to_string(), 1, false));
        let seen = provider.seen();
        let results = &seen[1].messages.as_array().unwrap()[2 + META_OFFSET]["content"][0];
        assert_eq!(results["type"], "tool_result");
        assert_eq!(results["tool_use_id"], "toolu_mismatch");
        assert_eq!(results["content"], "echo:mismatch");
    }

    #[tokio::test]
    async fn consecutive_target_timeouts_warn_once_and_keep_running() {
        let mut replies = Vec::new();
        for i in 1..=5 {
            replies.push(ScriptedReply::Message {
                deltas: Vec::new(),
                message: message_json(
                    json!([tool_use_block(
                        &format!("toolu_target_{i}"),
                        "fetch_probe",
                        json!({"url": "http://unavailable.example:8080/health"})
                    )]),
                    "tool_use",
                ),
            });
        }
        replies.push(ScriptedReply::Message {
            deltas: vec!["finished".into()],
            message: message_json(json!([text_block("finished")]), "end_turn"),
        });
        let provider = ScriptedProvider::new(replies);
        let mut registry = ToolRegistry::new();
        registry.register(Arc::new(FailingTargetTool));
        let cfg = crate::config::Config {
            model: "test-model".into(),
            max_turns: 10,
            cwd: PathBuf::from("."),
            ..crate::config::Config::default()
        };
        let mut ctx = AgentContext::from_config(&cfg, Arc::new(provider.clone()), Arc::new(registry));
        ctx.system_prompt = "test system prompt".into();
        ctx.user_context = UserContext::date_only("2026-01-01");
        ctx.tool_ctx.tool_output_dir = std::env::temp_dir().join("oxsy-agent-loop-tests");
        isolate_session(&mut ctx);
        ctx.push_user_message("hello");

        let (tx, mut rx) = mpsc::unbounded_channel();
        let done = run_agent_loop(&mut ctx, tx).await.unwrap();
        assert_eq!(done.turns, 6, "agent continues after advisory target warning");

        let events = drain_events(&mut rx);
        let warnings: Vec<(String, u32, u32, String)> = events
            .iter()
            .filter_map(|event| match event {
                AgentEvent::ModelAnomalyWarning {
                    category,
                    observed_count,
                    threshold,
                    message,
                    ..
                } if category == "target_unavailable" => Some((
                    category.clone(),
                    *observed_count,
                    *threshold,
                    message.clone(),
                )),
                _ => None,
            })
            .collect();
        assert_eq!(warnings.len(), 1, "exactly one target-unavailable notice per streak");
        assert_eq!(warnings[0].1, 5);
        assert_eq!(warnings[0].2, 5);
        let message = &warnings[0].3;
        assert!(message.contains("目标当前不可用"), "{message}");
        assert!(message.contains("5"), "{message}");
        assert!(message.contains("暂停") && message.contains("检查目标"), "{message}");

        let seen = provider.seen();
        assert_eq!(seen.len(), 6);
        let req6 = seen[5].messages.as_array().unwrap();
        let last6_text = serde_json::to_string(req6.last().unwrap()).unwrap();
        assert!(last6_text.contains("<system-reminder>"), "{last6_text}");
        assert!(last6_text.contains("目标当前不可用"), "{last6_text}");
        assert!(last6_text.contains("5"), "{last6_text}");
    }

    #[tokio::test]
    async fn repeated_identical_tool_calls_warn_once_at_threshold_and_inject_reminder() {        let mut replies = Vec::new();
        for i in 1..=4 {
            replies.push(ScriptedReply::Message {
                deltas: Vec::new(),
                message: message_json(
                    json!([tool_use_block(
                        &format!("toolu_repeat_{i}"),
                        "echo",
                        json!({"text": "same"})
                    )]),
                    "tool_use",
                ),
            });
        }
        replies.push(ScriptedReply::Message {
            deltas: vec!["finished".into()],
            message: message_json(json!([text_block("finished")]), "end_turn"),
        });
        let provider = ScriptedProvider::new(replies);
        let mut ctx = test_ctx(provider.clone(), 10);
        let (tx, mut rx) = mpsc::unbounded_channel();
        let done = run_agent_loop(&mut ctx, tx).await.unwrap();
        assert_eq!(done.turns, 5);

        let events = drain_events(&mut rx);
        let warnings: Vec<(String, u32, bool)> = events
            .iter()
            .filter_map(|event| match event {
                AgentEvent::ModelAnomalyWarning {
                    category,
                    observed_count,
                    warning_injected,
                    tool_name,
                    ..
                } => Some((
                    format!("{category}:{}", tool_name.as_deref().unwrap_or("")),
                    *observed_count,
                    *warning_injected,
                )),
                _ => None,
            })
            .collect();
        assert_eq!(warnings, vec![("repeated_tool_call:echo".to_string(), 3, true)]);

        let seen = provider.seen();
        assert_eq!(seen.len(), 5);
        // Request 4 follows the third identical call and carries the reminder block.
        let req4 = seen[3].messages.as_array().unwrap();
        let last4 = req4.last().unwrap();
        let last4_text = serde_json::to_string(last4).unwrap();
        assert!(last4_text.contains("<system-reminder>"), "{last4_text}");
        assert!(last4_text.contains("`echo` was called 3 consecutive times"), "{last4_text}");
        // Request 5 follows the fourth identical call: warning is not repeated for the streak.
        let req5 = seen[4].messages.as_array().unwrap();
        let last5_text = serde_json::to_string(req5.last().unwrap()).unwrap();
        assert!(!last5_text.contains("system-reminder"), "{last5_text}");
    }

    #[tokio::test]
    async fn malformed_tool_call_recovers_with_paired_error_result() {
        struct MalformedOnceProvider {
            calls: AtomicUsize,
        }
        #[async_trait]
        impl LlmProvider for MalformedOnceProvider {
            async fn stream_turn<'a>(
                &'a self,
                _req: LlmTurnRequest<'a>,
                _on_text: TextCallback<'a>,
                _on_thinking: ThinkingCallback<'a>,
            ) -> Result<LlmTurnResponse, LlmError> {
                if self.calls.fetch_add(1, Ordering::SeqCst) == 0 {
                    let message: Message = serde_json::from_value(message_json(
                        json!([tool_use_block("call_bad", "echo", json!({}))]),
                        "tool_use",
                    ))
                    .unwrap();
                    let stop_reason = message.stop_reason.clone();
                    return Ok(LlmTurnResponse {
                        message,
                        stop_reason,
                        malformed_tool_calls: std::collections::HashMap::from([(
                            "call_bad".to_string(),
                            "malformed JSON arguments for tool `echo` (id `call_bad`): expected value".to_string(),
                        )]),
                        effective_model: "test-model".into(),
                        provider: "anthropic".into(),
                    });
                }
                let message: Message = serde_json::from_value(message_json(
                    json!([text_block("fixed")]),
                    "end_turn",
                ))
                .unwrap();
                let stop_reason = message.stop_reason.clone();
                Ok(LlmTurnResponse {
                    message,
                    stop_reason,
                    malformed_tool_calls: Default::default(),
                    effective_model: "test-model".into(),
                    provider: "anthropic".into(),
                })
            }
        }

        let provider = Arc::new(MalformedOnceProvider {
            calls: AtomicUsize::new(0),
        });
        let mut registry = ToolRegistry::new();
        registry.register(Arc::new(EchoTool));
        let cfg = crate::config::Config {
            model: "test-model".into(),
            max_turns: 10,
            cwd: PathBuf::from("."),
            ..crate::config::Config::default()
        };
        let mut ctx =
            AgentContext::from_config(&cfg, provider.clone(), Arc::new(registry));
        ctx.system_prompt = "test system prompt".into();
        ctx.user_context = UserContext::date_only("2026-01-01");
        ctx.tool_ctx.tool_output_dir = std::env::temp_dir().join("oxsy-agent-loop-tests");
        isolate_session(&mut ctx);
        ctx.push_user_message("hello");

        let (tx, mut rx) = mpsc::unbounded_channel();
        let done = run_agent_loop(&mut ctx, tx).await.unwrap();
        assert_eq!(done.turns, 2);
        let events = drain_events(&mut rx);
        let result = events
            .iter()
            .find_map(|event| match event {
                AgentEvent::ToolResult { is_error, content, .. } => {
                    Some((*is_error, content.clone()))
                }
                _ => None,
            })
            .expect("tool result");
        assert!(result.0);
        assert!(result.1.contains("malformed JSON arguments for tool `echo`"), "{}", result.1);
        assert!(!result.1.contains("echo:"), "malformed tool must not execute: {}", result.1);
        assert!(events.iter().any(|event| matches!(
            event,
            AgentEvent::ModelAnomalyWarning { category, .. } if category == "malformed_tool_call"
        )));
        // The paired tool_result was sent back on the next request.
        let history = serde_json::to_value(&ctx.messages).unwrap();
        let paired = history
            .as_array()
            .unwrap()
            .iter()
            .find_map(|message| {
                let blocks = tool_result_blocks(message);
                blocks
                    .into_iter()
                    .find(|(id, is_error, content)| {
                        id == "call_bad" && *is_error && content.contains("malformed JSON arguments")
                    })
                    .map(|_| ())
            });
        assert!(paired.is_some(), "malformed call must have a paired error result");
    }

    #[tokio::test]
    async fn empty_end_turn_response_without_schema_is_a_model_error() {
        let provider = ScriptedProvider::new(vec![ScriptedReply::Message {
            deltas: Vec::new(),
            message: message_json(json!([]), "end_turn"),
        }]);
        let mut ctx = test_ctx(provider, 10);
        let (tx, mut rx) = mpsc::unbounded_channel();
        let err = run_agent_loop(&mut ctx, tx).await.unwrap_err();
        assert!(err.message.contains("empty response"), "{}", err.message);
        assert!(err.message.contains("end_turn"), "{}", err.message);
        let events = drain_events(&mut rx);
        assert!(events.iter().any(|event| matches!(
            event,
            AgentEvent::Error { message, .. } if message.contains("empty response")
        )));
        assert!(!events.iter().any(|event| matches!(event, AgentEvent::TurnDone(_))));
    }

    #[tokio::test]
    async fn tool_use_without_tools_persists_text_warns_and_retries_once() {
        let provider = ScriptedProvider::new(vec![
            ScriptedReply::Message {
                deltas: vec!["I will call a tool".into()],
                message: message_json(json!([text_block("I will call a tool")]), "tool_use"),
            },
            ScriptedReply::Message {
                deltas: vec!["final answer".into()],
                message: message_json(json!([text_block("final answer")]), "end_turn"),
            },
        ]);
        let mut ctx = test_ctx(provider.clone(), 10);
        let (tx, mut rx) = mpsc::unbounded_channel();
        let done = run_agent_loop(&mut ctx, tx).await.unwrap();
        assert_eq!(done.turns, 2, "empty tool_use turn must not count as normal completion");
        assert_eq!(done.stop_reason, "end_turn");

        let events = drain_events(&mut rx);
        let warning = events
            .iter()
            .find_map(|event| match event {
                AgentEvent::ModelAnomalyWarning {
                    category,
                    warning_injected,
                    message,
                    ..
                } => Some((category.clone(), *warning_injected, message.clone())),
                _ => None,
            })
            .expect("empty tool_use must emit ModelAnomalyWarning");
        assert_eq!(warning.0, "empty_tool_use");
        assert!(warning.1, "retry reminder was injected");
        assert!(warning.2.contains("tool_use"), "{}", warning.2);
        assert_eq!(
            events.iter().filter(|event| matches!(event, AgentEvent::TurnDone(_))).count(),
            1
        );

        // The assistant text is persisted, followed by the retry reminder and final answer.
        let history = serde_json::to_value(&ctx.messages).unwrap();
        let history = history.as_array().unwrap();
        assert!(
            history.iter().any(|m| m["role"] == "assistant"
                && serde_json::to_string(&m["content"]).unwrap().contains("I will call a tool")),
            "assistant text must be persisted: {history:?}"
        );
        assert!(history.iter().any(|m| m["role"] == "user"
            && serde_json::to_string(&m["content"]).unwrap().contains("stop_reason=tool_use")));
        assert_eq!(
            history.last().and_then(|m| m["content"].get(0)).and_then(|b| b["text"].as_str()),
            Some("final answer")
        );
        let seen = provider.seen();
        assert_eq!(seen.len(), 2);
        let retry_msgs = seen[1].messages.as_array().unwrap();
        assert!(retry_msgs.iter().any(|m| m["role"] == "user"
            && serde_json::to_string(&m["content"]).unwrap().contains("no tool calls")));
    }

    #[tokio::test]
    async fn repeated_tool_use_without_tools_fails_explicitly_after_retry() {
        let empty_tool_use = || ScriptedReply::Message {
            deltas: Vec::new(),
            message: message_json(json!([text_block("still no tool")]), "tool_use"),
        };
        let provider = ScriptedProvider::new(vec![empty_tool_use(), empty_tool_use()]);
        let mut ctx = test_ctx(provider, 10);
        let (tx, mut rx) = mpsc::unbounded_channel();
        let err = run_agent_loop(&mut ctx, tx).await.unwrap_err();
        assert!(err.message.contains("tool_use"), "{}", err.message);
        assert!(err.message.contains("no tool calls"), "{}", err.message);
        assert!(err.message.contains("after retry"), "{}", err.message);
        let events = drain_events(&mut rx);
        assert_eq!(
            events
                .iter()
                .filter(|event| matches!(
                    event,
                    AgentEvent::ModelAnomalyWarning { category, .. } if category == "empty_tool_use"
                ))
                .count(),
            2
        );
        assert!(!events.iter().any(|event| matches!(event, AgentEvent::TurnDone(_))));
        assert!(matches!(events.last(), Some(AgentEvent::Error { .. })));
        // Both assistant texts were persisted before failing.
        let history = serde_json::to_string(&ctx.messages).unwrap();
        assert_eq!(history.matches("still no tool").count(), 2, "{history}");
    }

    #[tokio::test]
    async fn structured_output_early_return_emits_single_assistant_message_and_json_delta() {
        let schema = person_schema();
        let expected = json!({"name": "Eve", "age": 29});
        let expected_json = serde_json::to_string(&expected).unwrap();

        // Case 1: the turn streamed prose deltas before calling structured_output.
        let provider = ScriptedProvider::new(vec![ScriptedReply::Message {
            deltas: vec!["Looking it up".into()],
            message: message_json(
                json!([{"type": "tool_use", "id": "toolu_s", "name": "structured_output", "input": expected.clone()}]),
                "tool_use",
            ),
        }]);
        let mut ctx = test_ctx(provider, 10);
        ctx.set_output_format(schema.clone());
        let (tx, mut rx) = mpsc::unbounded_channel();
        let done = run_agent_loop(&mut ctx, tx).await.unwrap();
        assert_eq!(done.stop_reason, "end_turn");
        let events = drain_events(&mut rx);
        let assistants: Vec<_> = events
            .iter()
            .filter_map(|event| match event {
                AgentEvent::AssistantMessage(turn) => Some(turn),
                _ => None,
            })
            .collect();
        assert_eq!(assistants.len(), 1, "must not emit a duplicate AssistantMessage: {assistants:?}");
        assert_eq!(assistants[0].text, expected_json);
        assert_eq!(assistants[0].tool_uses.len(), 1);
        let text_deltas: Vec<&str> = events
            .iter()
            .filter_map(|event| match event {
                AgentEvent::TextDelta { text, .. } => Some(text.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(text_deltas.first().copied(), Some("Looking it up"));
        assert_eq!(
            text_deltas.last().copied(),
            Some(expected_json.as_str()),
            "frontend must receive the JSON as a delta when the turn already streamed text: {text_deltas:?}"
        );

        // Case 2: no streamed deltas (e.g. non-streaming gateway tool call).
        let provider2 = ScriptedProvider::new(vec![ScriptedReply::Message {
            deltas: Vec::new(),
            message: message_json(
                json!([{"type": "tool_use", "id": "toolu_s2", "name": "structured_output", "input": expected}]),
                "tool_use",
            ),
        }]);
        let mut ctx2 = test_ctx(provider2, 10);
        ctx2.set_output_format(schema);
        let (tx2, mut rx2) = mpsc::unbounded_channel();
        let done2 = run_agent_loop(&mut ctx2, tx2).await.unwrap();
        assert_eq!(done2.stop_reason, "end_turn");
        let events2 = drain_events(&mut rx2);
        let assistants2: Vec<_> = events2
            .iter()
            .filter_map(|event| match event {
                AgentEvent::AssistantMessage(turn) => Some(turn),
                _ => None,
            })
            .collect();
        assert_eq!(assistants2.len(), 1, "{assistants2:?}");
        assert_eq!(assistants2[0].text, expected_json);
        assert!(!events2.iter().any(|event| matches!(event, AgentEvent::TextDelta { .. })));
        let history = serde_json::to_value(&ctx2.messages).unwrap();
        assert_eq!(
            history.as_array().unwrap().last().unwrap()["content"],
            json!(expected_json),
            "history still ends with the compact JSON assistant message"
        );
    }

    #[tokio::test]
    async fn cancel_flag_during_slow_model_stream_aborts_promptly() {
        struct SlowProvider;
        #[async_trait]
        impl LlmProvider for SlowProvider {
            async fn stream_turn<'a>(
                &'a self,
                _req: LlmTurnRequest<'a>,
                _on_text: TextCallback<'a>,
                _on_thinking: ThinkingCallback<'a>,
            ) -> Result<LlmTurnResponse, LlmError> {
                tokio::time::sleep(Duration::from_secs(5)).await;
                Err(LlmError::new("slow provider finished"))
            }
        }
        let flag = Arc::new(AtomicBool::new(false));
        let provider: Arc<dyn LlmProvider> = Arc::new(SlowProvider);
        let mut registry = ToolRegistry::new();
        registry.register(Arc::new(EchoTool));
        let cfg = crate::config::Config {
            model: "test-model".into(),
            max_turns: 10,
            cwd: PathBuf::from("."),
            ..crate::config::Config::default()
        };
        let mut ctx = AgentContext::from_config(&cfg, provider, Arc::new(registry));
        ctx.system_prompt = "test system prompt".into();
        ctx.user_context = UserContext::date_only("2026-01-01");
        ctx.tool_ctx.tool_output_dir = std::env::temp_dir().join("oxsy-agent-loop-tests");
        isolate_session(&mut ctx);
        ctx.push_user_message("hello");
        ctx.cancel_flag = Some(Arc::clone(&flag));
        let setter = {
            let flag = Arc::clone(&flag);
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(40)).await;
                flag.store(true, Ordering::SeqCst);
            })
        };
        let (tx, mut rx) = mpsc::unbounded_channel();
        let started = std::time::Instant::now();
        let err = tokio::time::timeout(Duration::from_secs(2), run_agent_loop(&mut ctx, tx))
            .await
            .expect("cancel flag must abort a slow provider call promptly")
            .unwrap_err();
        setter.abort();
        assert_eq!(err.message, "agent was cancelled");
        assert!(started.elapsed() < Duration::from_secs(1), "{:?}", started.elapsed());
        let events = drain_events(&mut rx);
        assert!(matches!(events.last(), Some(AgentEvent::Error { message, .. }) if message == "agent was cancelled"));
        assert_eq!(ctx.messages.len(), 1, "cancelled reply is not persisted");
    }

    async fn advertised_tools(
        names: &[&'static str],
        mode: crate::engagement::EngagementMode,
        coordinator_mode: bool,
    ) -> Vec<String> {
        advertised_tools_full(names, mode, coordinator_mode, false, 0).await
    }

    async fn advertised_tools_full(
        names: &[&'static str],
        mode: crate::engagement::EngagementMode,
        coordinator_mode: bool,
        commander_mode: bool,
        agent_depth: u32,
    ) -> Vec<String> {
        let provider = ScriptedProvider::new(vec![end_turn_text("ok")]);
        let mut registry = ToolRegistry::new();
        for name in names {
            registry.register(Arc::new(NamedTool(name)));
        }
        let cfg = crate::config::Config {
            model: "test-model".into(),
            cwd: PathBuf::from("."),
            coordinator_mode,
            engagement_mode: mode,
            ..crate::config::Config::default()
        };
        let mut ctx = AgentContext::from_config(&cfg, Arc::new(provider.clone()), Arc::new(registry));
        ctx.system_prompt = "test system prompt".into();
        ctx.user_context = UserContext::date_only("2026-01-01");
        ctx.tool_ctx.tool_output_dir = std::env::temp_dir().join("oxsy-agent-loop-visibility");
        ctx.commander_mode = commander_mode;
        ctx.agent_depth = agent_depth;
        isolate_session(&mut ctx);
        ctx.push_user_message("hi");
        let (tx, _rx) = mpsc::unbounded_channel();
        run_agent_loop(&mut ctx, tx).await.unwrap();
        provider.seen()[0].tool_names.clone()
    }

    #[tokio::test]
    async fn request_tool_visibility_hides_coverage_in_red_team_and_limits_coordinator_root() {
        use crate::engagement::EngagementMode;
        let names = ["agent", "bash", "blackboard", "coverage"];

        let red = advertised_tools(&names, EngagementMode::RedTeam, false).await;
        assert_eq!(red, vec!["agent", "bash", "blackboard"], "red-team never advertises coverage");

        let src = advertised_tools(&names, EngagementMode::Src, false).await;
        assert_eq!(src, vec!["agent", "bash", "blackboard", "coverage"], "SRC advertises coverage");

        let coord_red = advertised_tools(&names, EngagementMode::RedTeam, true).await;
        assert_eq!(
            coord_red,
            vec!["agent", "blackboard"],
            "coordinator root keeps only coordinator tools and hides coverage in red-team"
        );

        let coord_src = advertised_tools(&names, EngagementMode::Src, true).await;
        assert_eq!(
            coord_src,
            vec!["agent", "blackboard", "coverage"],
            "coordinator root keeps its tools plus coverage in SRC"
        );

        // The registry itself stays complete so coordinator workers can still derive
        // execution tools (bash etc.) from the parent pool.
        let mut registry = ToolRegistry::new();
        for name in names {
            registry.register(Arc::new(NamedTool(name)));
        }
        assert!(registry.get("bash").is_some());
    }

    #[tokio::test]
    async fn request_tool_visibility_limits_commander_root_to_whitelist_and_leaves_normal_sessions_alone() {
        use crate::engagement::EngagementMode;
        let names = [
            "recon_platform",
            "agent",
            "task_output",
            "task_stop",
            "send_message",
            "update_plan",
            "update_topology",
            "blackboard",
            "coverage",
            "bash",
            "read",
            "browser",
            "traffic_replay",
            "js_analyze",
            "site_map",
            "skill",
        ];
        let expected_red_commander = vec![
            "recon_platform",
            "agent",
            "task_output",
            "task_stop",
            "send_message",
            "update_plan",
            "update_topology",
            "blackboard",
        ]
        .into_iter()
        .map(str::to_string)
        .collect::<Vec<_>>();

        let commander_red = advertised_tools_full(&names, EngagementMode::RedTeam, false, true, 0).await;
        assert_eq!(
            commander_red, expected_red_commander,
            "red-team commander root sees only whitelisted tools (coverage hidden outside SRC)"
        );

        let commander_src = advertised_tools_full(&names, EngagementMode::Src, false, true, 0).await;
        let mut expected_src = expected_red_commander.clone();
        expected_src.push("coverage".to_string());
        assert_eq!(commander_src, expected_src, "SRC commander root also sees coverage");

        // Non-commander sessions are untouched (only the existing SRC coverage rule applies).
        let normal_red = advertised_tools_full(&names, EngagementMode::RedTeam, false, false, 0).await;
        let expected_normal_red: Vec<String> = names
            .iter()
            .filter(|name| **name != "coverage")
            .map(|name| name.to_string())
            .collect();
        assert_eq!(
            normal_red, expected_normal_red,
            "non-commander red-team sessions keep all tools except coverage"
        );
        let normal_src = advertised_tools_full(&names, EngagementMode::Src, false, false, 0).await;
        assert_eq!(
            normal_src,
            names.iter().map(|name| name.to_string()).collect::<Vec<_>>(),
            "non-commander SRC sessions are unaffected"
        );

        // Derived workers inherit commander_mode but are gated on agent_depth == 0 only, so a
        // child keeps the full tool registry (needed to dispatch general-purpose/recon workers).
        let child = advertised_tools_full(&names, EngagementMode::RedTeam, false, true, 1).await;
        assert_eq!(child, expected_normal_red, "commander child keeps execution tools");
    }

    #[tokio::test]
    async fn commander_root_exposes_virtual_structured_output_and_rejects_hidden_calls_in_structured_branch() {
        let bash_calls = Arc::new(AtomicUsize::new(0));
        let recon_calls = Arc::new(AtomicUsize::new(0));
        let mut registry = ToolRegistry::new();
        registry.register(Arc::new(CountingNamedTool::new(
            "bash",
            Arc::clone(&bash_calls),
            true,
        )));
        registry.register(Arc::new(CountingNamedTool::new(
            "recon_platform",
            Arc::clone(&recon_calls),
            true,
        )));
        let provider = ScriptedProvider::new(vec![ScriptedReply::Message {
            deltas: Vec::new(),
            message: message_json(
                json!([
                    tool_use_block("s1", "structured_output", json!({"ok": true})),
                    tool_use_block("hidden", "bash", json!({"command": "id"})),
                ]),
                "tool_use",
            ),
        }]);
        let mut ctx = ctx_with_registry(provider.clone(), registry, 10);
        ctx.commander_mode = true;
        ctx.set_output_format(json!({
            "type": "object",
            "properties": {"ok": {"type": "boolean"}},
            "required": ["ok"]
        }));

        let (tx, mut rx) = mpsc::unbounded_channel();
        let done = run_agent_loop(&mut ctx, tx).await.unwrap();
        assert_eq!(done.turns, 1);
        assert_eq!(ctx.structured_output, Some(json!({"ok": true})));
        assert_eq!(bash_calls.load(Ordering::SeqCst), 0, "hidden bash must not execute");

        let seen = provider.seen();
        assert!(
            seen[0].tool_names.contains(&"structured_output".to_string()),
            "virtual structured_output is appended after the whitelist filter: {:?}",
            seen[0].tool_names
        );
        assert!(seen[0].tool_names.contains(&"recon_platform".to_string()), "{:?}", seen[0].tool_names);
        assert!(!seen[0].tool_names.contains(&"bash".to_string()), "{:?}", seen[0].tool_names);

        let events = drain_events(&mut rx);
        let hidden_result = events
            .iter()
            .find_map(|event| match event {
                AgentEvent::ToolResult { id, is_error, content, .. } if id == "hidden" => {
                    Some((*is_error, content.clone()))
                }
                _ => None,
            })
            .expect("hidden tool result event");
        assert!(hidden_result.0);
        assert!(
            hidden_result.1.contains("tool `bash` is not available in commander mode"),
            "{}",
            hidden_result.1
        );
    }

    #[tokio::test]
    async fn commander_root_rejects_hidden_tool_calls_and_children_still_execute_them() {
        let replies = || {
            ScriptedProvider::new(vec![
                ScriptedReply::Message {
                    deltas: Vec::new(),
                    message: message_json(
                        json!([
                            tool_use_block("hidden", "bash", json!({"command": "id"})),
                            tool_use_block("allowed", "blackboard", json!({"action": "list"})),
                        ]),
                        "tool_use",
                    ),
                },
                ScriptedReply::Message {
                    deltas: vec!["done".into()],
                    message: message_json(json!([text_block("done")]), "end_turn"),
                },
            ])
        };
        let build_ctx = |provider: ScriptedProvider,
                         bash_calls: Arc<AtomicUsize>,
                         blackboard_calls: Arc<AtomicUsize>,
                         depth: u32| {
            let mut registry = ToolRegistry::new();
            // Both tools are concurrency-safe so the same turn exercises the concurrent
            // batch path; the rejection is applied before partitioning.
            registry.register(Arc::new(CountingNamedTool::new(
                "bash",
                Arc::clone(&bash_calls),
                true,
            )));
            registry.register(Arc::new(CountingNamedTool::new(
                "blackboard",
                Arc::clone(&blackboard_calls),
                true,
            )));
            let mut ctx = ctx_with_registry(provider, registry, 10);
            ctx.commander_mode = true;
            ctx.agent_depth = depth;
            ctx
        };

        // Commander root: hidden call rejected with an error result, whitelisted call runs.
        let bash_calls = Arc::new(AtomicUsize::new(0));
        let board_calls = Arc::new(AtomicUsize::new(0));
        let provider = replies();
        let mut ctx = build_ctx(
            provider.clone(),
            Arc::clone(&bash_calls),
            Arc::clone(&board_calls),
            0,
        );
        let (tx, mut rx) = mpsc::unbounded_channel();
        let done = run_agent_loop(&mut ctx, tx).await.unwrap();
        assert_eq!(done.turns, 2);
        assert_eq!(bash_calls.load(Ordering::SeqCst), 0, "hidden tool must never be invoked");
        assert_eq!(board_calls.load(Ordering::SeqCst), 1, "whitelisted tool must still run");

        let events = drain_events(&mut rx);
        let results: Vec<(String, bool, String)> = events
            .iter()
            .filter_map(|event| match event {
                AgentEvent::ToolResult { id, is_error, content, .. } => {
                    Some((id.clone(), *is_error, content.clone()))
                }
                _ => None,
            })
            .collect();
        assert_eq!(results.len(), 2, "{results:?}");
        let hidden = results.iter().find(|(id, ..)| id == "hidden").expect("hidden result");
        assert!(hidden.1, "{hidden:?}");
        assert!(
            hidden.2.contains("tool `bash` is not available in commander mode"),
            "{}",
            hidden.2
        );
        let allowed = results.iter().find(|(id, ..)| id == "allowed").expect("allowed result");
        assert!(!allowed.1, "{allowed:?}");
        assert!(allowed.2.contains("blackboard executed"), "{}", allowed.2);

        // The rejection is paired in history as an is_error tool_result for the next request.
        let history = serde_json::to_value(&ctx.messages).unwrap();
        let tool_result_msg = history
            .as_array()
            .unwrap()
            .iter()
            .find(|message| {
                message["role"] == "user"
                    && message["content"].as_array().is_some_and(|blocks| {
                        blocks.iter().any(|block| {
                            block["type"] == "tool_result" && block["tool_use_id"] == "hidden"
                        })
                    })
            })
            .expect("paired hidden tool_result message");
        let hidden_block = tool_result_msg["content"]
            .as_array()
            .unwrap()
            .iter()
            .find(|block| block["tool_use_id"] == "hidden")
            .unwrap();
        assert_eq!(hidden_block["is_error"], true, "{hidden_block}");
        assert!(
            hidden_block["content"]
                .as_str()
                .unwrap_or("")
                .contains("not available in commander mode"),
            "{hidden_block}"
        );

        // Derived worker (depth 1) with the inherited commander flag is NOT restricted.
        let child_bash = Arc::new(AtomicUsize::new(0));
        let child_board = Arc::new(AtomicUsize::new(0));
        let child_provider = replies();
        let mut child = build_ctx(
            child_provider,
            Arc::clone(&child_bash),
            Arc::clone(&child_board),
            1,
        );
        let (tx, _rx) = mpsc::unbounded_channel();
        run_agent_loop(&mut child, tx).await.unwrap();
        assert_eq!(
            child_bash.load(Ordering::SeqCst),
            1,
            "commander worker must still be able to call bash"
        );
        assert_eq!(child_board.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn output_schema_applies_to_one_run_only_and_is_cleared_afterward() {
        let provider = ScriptedProvider::new(vec![
            ScriptedReply::Message {
                deltas: Vec::new(),
                message: message_json(
                    json!([tool_use_block("s1", "structured_output", json!({"name": "Ada"}))]),
                    "tool_use",
                ),
            },
            ScriptedReply::Message {
                deltas: vec!["plain".into()],
                message: message_json(json!([text_block("plain")]), "end_turn"),
            },
        ]);
        let mut ctx = test_ctx(provider.clone(), 10);
        ctx.set_output_format(json!({
            "type": "object",
            "properties": {"name": {"type": "string"}},
            "required": ["name"]
        }));
        let (tx, _rx) = mpsc::unbounded_channel();
        run_agent_loop(&mut ctx, tx).await.unwrap();
        assert!(ctx.output_schema.is_none(), "output_schema must not persist after the run");
        assert_eq!(ctx.structured_output, Some(json!({"name": "Ada"})));

        // A later ordinary message must not be forced into the old schema.
        ctx.push_user_message("hello again");
        let (tx, _rx) = mpsc::unbounded_channel();
        run_agent_loop(&mut ctx, tx).await.unwrap();
        assert!(ctx.structured_output.is_none(), "captured result reset for the next run");
        let seen = provider.seen();
        assert_eq!(seen.len(), 2);
        assert!(seen[0].tool_names.contains(&"structured_output".to_string()));
        assert!(
            !seen[1].tool_names.contains(&"structured_output".to_string()),
            "second run must not advertise the virtual tool: {:?}",
            seen[1].tool_names
        );
    }

    #[tokio::test]
    async fn real_registered_structured_output_tool_is_not_intercepted() {
        let provider = ScriptedProvider::new(vec![
            ScriptedReply::Message {
                deltas: Vec::new(),
                message: message_json(
                    json!([tool_use_block("real1", "structured_output", json!({"anything": 1}))]),
                    "tool_use",
                ),
            },
            ScriptedReply::Message {
                deltas: vec!["{\"x\":1}".into()],
                message: message_json(json!([text_block("{\"x\":1}")]), "end_turn"),
            },
        ]);
        let mut registry = ToolRegistry::new();
        registry.register(Arc::new(NamedTool("structured_output")));
        let cfg = crate::config::Config {
            model: "test-model".into(),
            max_turns: 10,
            cwd: PathBuf::from("."),
            ..crate::config::Config::default()
        };
        let mut ctx = AgentContext::from_config(&cfg, Arc::new(provider.clone()), Arc::new(registry));
        ctx.system_prompt = "test system prompt".into();
        ctx.user_context = UserContext::date_only("2026-01-01");
        ctx.tool_ctx.tool_output_dir = std::env::temp_dir().join("oxsy-agent-loop-tests");
        isolate_session(&mut ctx);
        ctx.push_user_message("hi");
        ctx.set_output_format(json!({"type": "object", "required": ["x"], "properties": {"x": {"type": "number"}}}));

        let (tx, mut rx) = mpsc::unbounded_channel();
        let done = run_agent_loop(&mut ctx, tx).await.unwrap();
        assert_eq!(done.turns, 2);
        let events = drain_events(&mut rx);
        let tool_results: Vec<(String, bool, String)> = events
            .iter()
            .filter_map(|event| match event {
                AgentEvent::ToolResult { id, is_error, content, .. } => {
                    Some((id.clone(), *is_error, content.clone()))
                }
                _ => None,
            })
            .collect();
        assert_eq!(
            tool_results,
            vec![("real1".to_string(), false, "ok".to_string())],
            "the real tool named structured_output must execute"
        );
        assert_eq!(
            provider.seen()[0]
                .tool_names
                .iter()
                .filter(|name| name.as_str() == "structured_output")
                .count(),
            1,
            "virtual tool must not shadow/duplicate the registered one"
        );
        assert_eq!(ctx.structured_output, Some(json!({"x": 1})));
    }

    #[tokio::test]
    async fn sticky_fallback_starts_later_turns_of_same_run_from_fallback() {
        struct StickyMain {
            inner: ScriptedProvider,
            calls: Arc<Mutex<Vec<String>>>,
        }
        #[async_trait]
        impl LlmProvider for StickyMain {
            async fn stream_turn<'a>(
                &'a self,
                req: LlmTurnRequest<'a>,
                on_text: TextCallback<'a>,
                on_thinking: ThinkingCallback<'a>,
            ) -> Result<LlmTurnResponse, LlmError> {
                self.calls.lock().unwrap().push("main".to_string());
                let mut response = self.inner.stream_turn(req, on_text, on_thinking).await?;
                if matches!(response.stop_reason, Some(StopReason::ToolUse)) {
                    response.effective_model = "backup-model".to_string();
                }
                Ok(response)
            }
        }
        struct StickyBackup {
            calls: Arc<Mutex<Vec<String>>>,
        }
        #[async_trait]
        impl LlmProvider for StickyBackup {
            async fn stream_turn<'a>(
                &'a self,
                _req: LlmTurnRequest<'a>,
                _on_text: TextCallback<'a>,
                _on_thinking: ThinkingCallback<'a>,
            ) -> Result<LlmTurnResponse, LlmError> {
                self.calls.lock().unwrap().push("backup".to_string());
                let message: Message =
                    serde_json::from_value(message_json(json!([text_block("from backup")]), "end_turn"))
                        .unwrap();
                let stop_reason = message.stop_reason.clone();
                Ok(LlmTurnResponse {
                    message,
                    stop_reason,
                    malformed_tool_calls: Default::default(),
                    effective_model: "backup-model".into(),
                    provider: "anthropic".into(),
                })
            }
        }

        let calls = Arc::new(Mutex::new(Vec::<String>::new()));
        let inner = ScriptedProvider::new(vec![
            ScriptedReply::Message {
                deltas: Vec::new(),
                message: message_json(
                    json!([tool_use_block("t1", "echo", json!({"text": "hi"}))]),
                    "tool_use",
                ),
            },
            ScriptedReply::Message {
                deltas: vec!["unused".into()],
                message: message_json(json!([text_block("unused")]), "end_turn"),
            },
        ]);
        let main: Arc<dyn LlmProvider> = Arc::new(StickyMain {
            inner,
            calls: Arc::clone(&calls),
        });
        let backup: Arc<dyn LlmProvider> = Arc::new(StickyBackup {
            calls: Arc::clone(&calls),
        });
        let backup_for_factory = Arc::clone(&backup);
        let calls_for_factory = Arc::clone(&calls);
        let factory: crate::providers::LlmFactory = Arc::new(move |model: &str| {
            calls_for_factory
                .lock()
                .unwrap()
                .push(format!("factory:{model}"));
            Ok(Arc::clone(&backup_for_factory))
        });

        let mut registry = ToolRegistry::new();
        registry.register(Arc::new(EchoTool));
        let cfg = crate::config::Config {
            model: "test-model".into(),
            max_turns: 5,
            cwd: PathBuf::from("."),
            ..crate::config::Config::default()
        };
        let mut ctx = AgentContext::from_config(&cfg, Arc::clone(&main), Arc::new(registry));
        ctx.system_prompt = "test system prompt".into();
        ctx.user_context = UserContext::date_only("2026-01-01");
        ctx.tool_ctx.tool_output_dir = std::env::temp_dir().join("oxsy-agent-loop-tests");
        ctx.llm_factory = Some(factory);
        isolate_session(&mut ctx);
        ctx.push_user_message("go");

        let (tx, _rx) = mpsc::unbounded_channel();
        let done = run_agent_loop(&mut ctx, tx).await.unwrap();
        assert_eq!(done.turns, 2);
        assert_eq!(
            calls.lock().unwrap().as_slice(),
            ["main".to_string(), "factory:backup-model".to_string(), "backup".to_string()],
            "turn 2 must use the sticky fallback provider instead of retrying the primary"
        );
        assert_eq!(ctx.run_effective_model.as_deref(), Some("backup-model"));
    }

    #[tokio::test]
    async fn repeated_tool_call_warning_budget_is_per_turn_and_reset_restores_it() {
        let (tx, _rx) = mpsc::unbounded_channel();
        let mut tracker = RepeatedToolCallTracker::new();
        let block = |name: &str| -> anthropic::types::messages::ToolUseBlock {
            serde_json::from_value(tool_use_block(&format!("id-{name}"), name, json!({}))).unwrap()
        };
        let mut results = Vec::new();
        // Four distinct repeated streaks in the same turn: only three reminders may inject.
        for name in ["a", "b", "c", "d"] {
            for _ in 0..REPEATED_TOOL_CALL_WARNING_THRESHOLD {
                tracker.observe(&block(name), 1, &tx);
            }
        }
        results.extend(tracker.take_reminders());
        assert_eq!(results.len(), MAX_ANOMALY_WARNINGS_PER_TURN as usize);
        assert!(!tracker.pending_reminders.is_empty() || results.len() == 3);
        // Warnings from the same turn after the budget are emitted with warning_injected=false.
        let probe = block("a");
        tracker.reset();
        assert_eq!(tracker.warnings_injected, 0, "reset clears the per-turn budget");
        tracker.observe(&probe, 2, &tx);
        tracker.observe(&probe, 2, &tx);
        tracker.observe(&probe, 2, &tx);
        assert_eq!(tracker.take_reminders().len(), 1, "a new turn/streak can inject again");
    }

    #[tokio::test]
    async fn pause_turn_loop_has_a_consecutive_limit() {
        let replies: Vec<ScriptedReply> = (0..=MAX_CONSECUTIVE_PAUSE_TURNS)
            .map(|index| ScriptedReply::Message {
                deltas: vec![format!("part{index}")],
                message: message_json(json!([text_block(&format!("part{index}"))]), "pause_turn"),
            })
            .collect();
        let provider = ScriptedProvider::new(replies);
        let mut ctx = test_ctx(provider.clone(), 20);
        let (tx, _rx) = mpsc::unbounded_channel();
        let err = run_agent_loop(&mut ctx, tx).await.unwrap_err();
        assert!(err.message.contains("pause_turn") && err.message.contains("consecutive"), "{}", err.message);
        assert_eq!(provider.seen().len(), (MAX_CONSECUTIVE_PAUSE_TURNS + 1) as usize);
    }

    #[tokio::test]
    async fn malformed_tool_call_warnings_follow_tool_use_order() {
        struct TwoMalformedProvider {
            calls: AtomicUsize,
        }
        #[async_trait]
        impl LlmProvider for TwoMalformedProvider {
            async fn stream_turn<'a>(
                &'a self,
                _req: LlmTurnRequest<'a>,
                _on_text: TextCallback<'a>,
                _on_thinking: ThinkingCallback<'a>,
            ) -> Result<LlmTurnResponse, LlmError> {
                if self.calls.fetch_add(1, Ordering::SeqCst) == 0 {
                    let message: Message = serde_json::from_value(message_json(
                        json!([
                            tool_use_block("id_b", "echo", json!({})),
                            tool_use_block("id_a", "echo", json!({}))
                        ]),
                        "tool_use",
                    ))
                    .unwrap();
                    let stop_reason = message.stop_reason.clone();
                    return Ok(LlmTurnResponse {
                        message,
                        stop_reason,
                        malformed_tool_calls: std::collections::HashMap::from([
                            ("id_a".to_string(), "bad a".to_string()),
                            ("id_b".to_string(), "bad b".to_string()),
                        ]),
                        effective_model: "test-model".into(),
                        provider: "anthropic".into(),
                    });
                }
                let message: Message =
                    serde_json::from_value(message_json(json!([text_block("ok")]), "end_turn")).unwrap();
                let stop_reason = message.stop_reason.clone();
                Ok(LlmTurnResponse {
                    message,
                    stop_reason,
                    malformed_tool_calls: Default::default(),
                    effective_model: "test-model".into(),
                    provider: "anthropic".into(),
                })
            }
        }
        let mut registry = ToolRegistry::new();
        registry.register(Arc::new(EchoTool));
        let cfg = crate::config::Config {
            model: "test-model".into(),
            max_turns: 5,
            cwd: PathBuf::from("."),
            ..crate::config::Config::default()
        };
        let provider = Arc::new(TwoMalformedProvider { calls: AtomicUsize::new(0) });
        let mut ctx = AgentContext::from_config(&cfg, provider, Arc::new(registry));
        ctx.system_prompt = "test system prompt".into();
        ctx.user_context = UserContext::date_only("2026-01-01");
        ctx.tool_ctx.tool_output_dir = std::env::temp_dir().join("oxsy-agent-loop-tests");
        isolate_session(&mut ctx);
        ctx.push_user_message("go");
        let (tx, mut rx) = mpsc::unbounded_channel();
        run_agent_loop(&mut ctx, tx).await.unwrap();
        let events = drain_events(&mut rx);
        let ids: Vec<String> = events
            .iter()
            .filter_map(|event| match event {
                AgentEvent::ModelAnomalyWarning { category, tool_call_id, .. }
                    if category == "malformed_tool_call" =>
                {
                    tool_call_id.clone()
                }
                _ => None,
            })
            .collect();
        assert_eq!(ids, vec!["id_b".to_string(), "id_a".to_string()]);
    }
}
