//! Concurrent tool-call orchestration (design doc §5.4).
//!
//! [`partition_tool_calls`] splits the `tool_use` blocks of one assistant message into
//! batches: a run of consecutive calls whose tool reports
//! [`Tool::is_concurrency_safe`]`(input) == true` becomes one [`ToolBatch::Concurrent`]
//! batch; every other call becomes its own [`ToolBatch::Serial`] batch. Unknown tools are
//! treated as not concurrency-safe (fail-closed) and therefore run serially.
//!
//! [`execute_tool_uses`] emits [`AgentEvent::ToolUseStart`] for every call up front, runs
//! concurrent batches with `tokio::task::JoinSet` (at most [`MAX_CONCURRENT_TOOL_CALLS`] at a
//! time) and serial batches one by one, and emits [`AgentEvent::ToolResult`] in the original
//! `tool_use` order. The returned `tool_result` blocks are in the same order.

use crate::core::events::AgentEvent;
use crate::tools::execution::{ToolExecutionEnv, ToolExecutionOutcome, execute_tool};
use crate::tools::registry::ToolRegistry;
use anthropic::types::messages::{
    Base64ImageSourceMediaType, ImageBlockParamSource, ToolResultBlockParam,
    ToolResultBlockParamContent, ToolResultBlockParamContentItem, ToolUseBlock,
};
use futures_util::FutureExt;
use std::collections::HashMap;
use std::panic::AssertUnwindSafe;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::sync::mpsc;
use tokio::task::JoinSet;

/// Maximum number of concurrency-safe tool calls running at the same time.
pub const MAX_CONCURRENT_TOOL_CALLS: usize = 10;

/// One scheduling unit produced by [`partition_tool_calls`]. Indices refer to positions in
/// the original `tool_use` slice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ToolBatch {
    /// Consecutive concurrency-safe calls, executed in parallel (results are still collected
    /// and emitted in index order).
    Concurrent(Vec<usize>),
    /// One non-concurrency-safe call, executed on its own.
    Serial(usize),
}

/// Partition `tool_uses` into concurrent and serial batches.
///
/// Consecutive concurrency-safe calls are grouped together; any other call (including a call
/// to an unknown tool) is a serial batch of one and breaks the current concurrent run.
pub fn partition_tool_calls(tool_uses: &[ToolUseBlock], tools: &ToolRegistry) -> Vec<ToolBatch> {
    let mut batches = Vec::new();
    let mut concurrent: Vec<usize> = Vec::new();

    for (index, block) in tool_uses.iter().enumerate() {
        let safe = tools
            .get(&block.name)
            .is_some_and(|tool| tool.is_concurrency_safe(&block.input));
        if safe {
            concurrent.push(index);
        } else {
            if !concurrent.is_empty() {
                batches.push(ToolBatch::Concurrent(std::mem::take(&mut concurrent)));
            }
            batches.push(ToolBatch::Serial(index));
        }
    }
    if !concurrent.is_empty() {
        batches.push(ToolBatch::Concurrent(concurrent));
    }
    batches
}

/// Execute all `tool_use` blocks of one assistant turn and return their `tool_result` blocks
/// in the original order, emitting [`AgentEvent::ToolUseStart`] / [`AgentEvent::ToolResult`]
/// along the way.
pub async fn execute_tool_uses(
    tool_uses: &[ToolUseBlock],
    tools: &Arc<ToolRegistry>,
    env: &ToolExecutionEnv,
    turn: u32,
    tx: &mpsc::UnboundedSender<AgentEvent>,
) -> Vec<ToolResultBlockParam> {
    execute_tool_uses_with_pre_errors(tool_uses, tools, env, turn, tx, &HashMap::new()).await
}

/// Like [`execute_tool_uses`], but tool calls whose id appears in `pre_errors` (for example
/// malformed provider-supplied JSON arguments) are never executed: each gets a paired
/// model-visible `<tool_use_error>` result, emitted through the normal tool events.
pub async fn execute_tool_uses_with_pre_errors(
    tool_uses: &[ToolUseBlock],
    tools: &Arc<ToolRegistry>,
    env: &ToolExecutionEnv,
    turn: u32,
    tx: &mpsc::UnboundedSender<AgentEvent>,
    pre_errors: &HashMap<String, String>,
) -> Vec<ToolResultBlockParam> {
    execute_tool_uses_with_pre_errors_and_rejections(
        tool_uses,
        tools,
        env,
        turn,
        tx,
        pre_errors,
        &HashMap::new(),
    )
    .await
}

/// Like [`execute_tool_uses_with_pre_errors`], but tool calls whose id appears in `rejected`
/// are also never executed: each gets a paired error result carrying the rejection reason
/// (for example the commander-mode hard gate for tools outside the main-agent whitelist).
/// Rejections are decided before partitioning, so both the serial and concurrent batch paths
/// skip the tool handler and hooks/permissions entirely.
pub async fn execute_tool_uses_with_pre_errors_and_rejections(
    tool_uses: &[ToolUseBlock],
    tools: &Arc<ToolRegistry>,
    env: &ToolExecutionEnv,
    turn: u32,
    tx: &mpsc::UnboundedSender<AgentEvent>,
    pre_errors: &HashMap<String, String>,
    rejected: &HashMap<String, String>,
) -> Vec<ToolResultBlockParam> {
    // Announce every call first, in input order.
    for block in tool_uses {
        let _ = tx.send(AgentEvent::ToolUseStart {
            turn,
            id: block.id.clone(),
            name: block.name.clone(),
            input: block.input.clone(),
        });
    }

    let mut outcomes: Vec<Option<ToolExecutionOutcome>> =
        (0..tool_uses.len()).map(|_| None).collect();

    // Pre-execution errors (malformed arguments / empty tool name) and rejected calls (for
    // example commander-mode whitelist violations): no tool execution, no hooks or
    // permissions; the model gets an error result it can correct.
    let mut executable_blocks: Vec<ToolUseBlock> = Vec::new();
    let mut executable_positions: Vec<usize> = Vec::new();
    for (index, block) in tool_uses.iter().enumerate() {
        if let Some(error) = pre_errors.get(&block.id) {
            let message = one_line_error(error);
            let outcome = ToolExecutionOutcome {
                content: format!("<tool_use_error>Error: {message}</tool_use_error>"),
                is_error: true,
                summary: format!("malformed tool call: {}", one_line_error(&block.name)),
                duration_ms: 0,
                images: Vec::new(),
            };
            emit_tool_result(tx, turn, block, &outcome);
            outcomes[index] = Some(outcome);
        } else if let Some(reason) = rejected.get(&block.id) {
            let message = one_line_error(reason);
            let outcome = ToolExecutionOutcome {
                content: format!("<tool_use_error>Error: {message}</tool_use_error>"),
                is_error: true,
                summary: format!("error: {message}"),
                duration_ms: 0,
                images: Vec::new(),
            };
            emit_tool_result(tx, turn, block, &outcome);
            outcomes[index] = Some(outcome);
        } else {
            executable_blocks.push(block.clone());
            executable_positions.push(index);
        }
    }

    let cancel_flag = env.tool_ctx.cancel_flag();
    let cancelled_now = || {
        cancel_flag
            .as_ref()
            .is_some_and(|flag| flag.load(Ordering::SeqCst))
    };
    let mut cancelled = false;
    let batches = partition_tool_calls(&executable_blocks, tools);
    for batch in batches {
        match batch {
            ToolBatch::Serial(index) => {
                let original = executable_positions[index];
                let block = &executable_blocks[index];
                let outcome = if cancelled || cancelled_now() {
                    cancelled = true;
                    cancelled_outcome()
                } else {
                    let call_env = env_for_call(env, block, tx);
                    let block_for_task = block.clone();
                    let tools_for_task = Arc::clone(tools);
                    let tool_name = block.name.clone();
                    let tool_id = block.id.clone();
                    // Run the serial tool on its own task so cancellation can stop *waiting*
                    // immediately without dropping the tool future (dropping bash mid-run could
                    // orphan its child process). Cancel-aware tools (bash, browser, agent) share
                    // the cancel flag through `ToolContext::cancel_flag()` and clean themselves
                    // up; detaching keeps that cleanup alive.
                    let mut task = tokio::spawn(async move {
                        // A panicking tool must become a paired error result instead of unwinding
                        // the agent loop (and potentially the whole background runner task).
                        match AssertUnwindSafe(execute_tool(&block_for_task, &tools_for_task, &call_env))
                            .catch_unwind()
                            .await
                        {
                            Ok(outcome) => outcome,
                            Err(payload) => {
                                let message = panic_payload_text(payload.as_ref());
                                tracing::warn!(
                                    tool = %tool_name,
                                    id = %tool_id,
                                    panic = %message,
                                    "tool execution panicked"
                                );
                                panic_outcome(&message)
                            }
                        }
                    });
                    match cancel_flag.as_ref() {
                        Some(flag) => {
                            tokio::select! {
                                biased;
                                _ = crate::providers::llm::wait_for_cancel(Arc::clone(flag)) => {
                                    // If the tool already completed (e.g. it set the cancel flag
                                    // itself and returned), keep its real result; otherwise stop
                                    // waiting immediately and return the cancelled result while the
                                    // detached task cleans up.
                                    if task.is_finished() {
                                        serial_join_outcome(task.await)
                                    } else {
                                        cancelled = true;
                                        cancelled_in_flight_outcome()
                                    }
                                }
                                joined = &mut task => serial_join_outcome(joined),
                            }
                        }
                        None => serial_join_outcome(task.await),
                    }
                };
                emit_tool_result(tx, turn, block, &outcome);
                outcomes[original] = Some(outcome);
            }
            ToolBatch::Concurrent(indices) => {
                let mut results = if cancelled || cancelled_now() {
                    cancelled = true;
                    indices
                        .iter()
                        .map(|&index| (index, cancelled_outcome()))
                        .collect()
                } else {
                    let (results, was_cancelled) = run_concurrent_batch(
                        &indices,
                        &executable_blocks,
                        tools,
                        env,
                        tx,
                        cancel_flag.clone(),
                    )
                    .await;
                    if was_cancelled {
                        cancelled = true;
                    }
                    results
                };
                // Results are emitted in the original tool_use order, not completion order.
                results.sort_by_key(|(index, _)| *index);
                for (index, outcome) in results {
                    let original = executable_positions[index];
                    emit_tool_result(tx, turn, &executable_blocks[index], &outcome);
                    outcomes[original] = Some(outcome);
                }
            }
        }
    }

    tool_uses
        .iter()
        .enumerate()
        .map(|(index, block)| {
            let outcome = outcomes[index].take().unwrap_or_else(|| ToolExecutionOutcome {
                content: "<tool_use_error>tool execution produced no result</tool_use_error>".to_string(),
                is_error: true,
                summary: "error: no result".to_string(),
                duration_ms: 0,
                images: Vec::new(),
            });
            let content = tool_result_content(&outcome);
            if outcome.is_error {
                block.error_result(content)
            } else {
                block.result(content)
            }
        })
        .collect()
}

fn one_line_error(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Build the `tool_result.content` payload: a plain string when the outcome has no images
/// (preserving the existing wire shape), otherwise an array of text + base64 image blocks.
pub(crate) fn tool_result_content(outcome: &ToolExecutionOutcome) -> ToolResultBlockParamContent {
    if outcome.images.is_empty() {
        return ToolResultBlockParamContent::Text(outcome.content.clone());
    }
    let mut items: Vec<ToolResultBlockParamContentItem> =
        Vec::with_capacity(outcome.images.len() + 1);
    if !outcome.content.is_empty() {
        items.push(ToolResultBlockParamContentItem::text(outcome.content.clone()));
    }
    for image in &outcome.images {
        items.push(ToolResultBlockParamContentItem::image(
            ImageBlockParamSource::base64(
                image.data_base64.clone(),
                Base64ImageSourceMediaType::from_raw(image.media_type.as_str()),
            ),
        ));
    }
    ToolResultBlockParamContent::Blocks(items)
}

fn emit_tool_result(
    tx: &mpsc::UnboundedSender<AgentEvent>,
    turn: u32,
    block: &ToolUseBlock,
    outcome: &ToolExecutionOutcome,
) {
    let _ = tx.send(AgentEvent::ToolResult {
        turn,
        id: block.id.clone(),
        name: block.name.clone(),
        summary: outcome.summary.clone(),
        is_error: outcome.is_error,
        duration_ms: outcome.duration_ms,
        content: outcome.content.clone(),
    });
}

/// Error outcome used for tool calls skipped because the agent run was cancelled. Keeps a
/// paired `tool_result` for every remaining `tool_use` so history stays valid.
fn cancelled_outcome() -> ToolExecutionOutcome {
    let message = "tool execution cancelled";
    ToolExecutionOutcome {
        content: format!("<tool_use_error>{message}</tool_use_error>"),
        is_error: true,
        summary: format!("error: {message}"),
        duration_ms: 0,
        images: Vec::new(),
    }
}

/// Error outcome for a serial tool whose execution was interrupted in flight by the cancel
/// flag (the tool itself is detached and cleans up via the same flag).
fn cancelled_in_flight_outcome() -> ToolExecutionOutcome {
    let message = "操作已取消";
    ToolExecutionOutcome {
        content: format!("<tool_use_error>{message}</tool_use_error>"),
        is_error: true,
        summary: format!("error: {message}"),
        duration_ms: 0,
        images: Vec::new(),
    }
}

fn serial_join_outcome(result: Result<ToolExecutionOutcome, tokio::task::JoinError>) -> ToolExecutionOutcome {
    match result {
        Ok(outcome) => outcome,
        Err(err) => {
            if err.is_panic() {
                let payload = err.into_panic();
                let message = panic_payload_text(payload.as_ref());
                tracing::warn!(panic = %message, "tool execution panicked");
                panic_outcome(&message)
            } else {
                tracing::warn!(%err, "tool execution task failed to join");
                panic_outcome(&format!("tool execution task failed: {err}"))
            }
        }
    }
}

/// Error outcome for a tool that panicked while executing.
fn panic_outcome(detail: &str) -> ToolExecutionOutcome {
    let message = if detail.trim().is_empty() {
        "tool execution panicked".to_string()
    } else {
        format!("tool execution panicked: {}", one_line_error(detail))
    };
    ToolExecutionOutcome {
        content: format!("<tool_use_error>{message}</tool_use_error>"),
        is_error: true,
        summary: format!("error: {message}"),
        duration_ms: 0,
        images: Vec::new(),
    }
}

fn panic_payload_text(payload: &(dyn std::any::Any + Send)) -> String {
    if let Some(text) = payload.downcast_ref::<&str>() {
        (*text).to_string()
    } else if let Some(text) = payload.downcast_ref::<String>() {
        text.clone()
    } else {
        "unknown panic".to_string()
    }
}

/// Per-call execution env: the base env plus the parent `tool_use` id of this call and the
/// parent event channel (used by the `agent` tool to forward synchronous subagent events).
fn env_for_call(
    env: &ToolExecutionEnv,
    block: &ToolUseBlock,
    tx: &mpsc::UnboundedSender<AgentEvent>,
) -> ToolExecutionEnv {
    let mut call_env = env.clone();
    call_env.tool_ctx.parent_tool_use_id = Some(block.id.clone());
    call_env.tool_ctx.subagent_event_tx = Some(tx.clone());
    call_env
}

/// Run one concurrent batch with a bounded number of in-flight tasks. Returns
/// `(original index, outcome)` pairs in completion order plus whether cancellation cut the
/// batch short. The caller re-sorts the pairs and fills the remaining batches.
///
/// When `cancel` is set, in-flight tasks are aborted and every index still receives a result
/// (completed tasks keep their outcome, aborted/not-yet-spawned calls get a cancelled error)
/// so `tool_use` / `tool_result` pairing is preserved.
async fn run_concurrent_batch(
    indices: &[usize],
    tool_uses: &[ToolUseBlock],
    tools: &Arc<ToolRegistry>,
    env: &ToolExecutionEnv,
    tx: &mpsc::UnboundedSender<AgentEvent>,
    cancel: Option<Arc<AtomicBool>>,
) -> (Vec<(usize, ToolExecutionOutcome)>, bool) {
    let mut set: JoinSet<(usize, ToolExecutionOutcome)> = JoinSet::new();
    let mut task_indices: HashMap<tokio::task::Id, usize> = HashMap::new();
    let mut results: Vec<(usize, ToolExecutionOutcome)> = Vec::with_capacity(indices.len());
    let mut next = 0usize;
    let mut cancelled = false;

    let flag_set = |cancel: &Option<Arc<AtomicBool>>| {
        cancel
            .as_ref()
            .is_some_and(|flag| flag.load(Ordering::SeqCst))
    };

    while next < indices.len() || !set.is_empty() {
        if cancelled {
            set.abort_all();
        } else if flag_set(&cancel) {
            cancelled = true;
            set.abort_all();
        }
        if !cancelled {
            while next < indices.len() && set.len() < MAX_CONCURRENT_TOOL_CALLS {
                if flag_set(&cancel) {
                    cancelled = true;
                    set.abort_all();
                    break;
                }
                let index = indices[next];
                next += 1;
                let block = tool_uses[index].clone();
                let tools = Arc::clone(tools);
                let call_env = env_for_call(env, &block, tx);
                let handle = set.spawn(async move {
                    let outcome = execute_tool(&block, &tools, &call_env).await;
                    (index, outcome)
                });
                task_indices.insert(handle.id(), index);
            }
        }
        if set.is_empty() {
            break;
        }
        let joined = match &cancel {
            Some(flag) if !cancelled => {
                tokio::select! {
                    biased;
                    _ = crate::providers::llm::wait_for_cancel(Arc::clone(flag)) => {
                        cancelled = true;
                        set.abort_all();
                        continue;
                    }
                    joined = set.join_next() => joined,
                }
            }
            _ => set.join_next().await,
        };
        let Some(joined) = joined else { break };
        match joined {
            Ok(pair) => results.push(pair),
            Err(join_err) => {
                tracing::warn!(%join_err, "a concurrent tool task failed to join");
                if let Some(index) = task_indices.remove(&join_err.id()) {
                    let outcome = if join_err.is_panic() {
                        let message = "tool execution panicked";
                        ToolExecutionOutcome {
                            content: format!("<tool_use_error>{message}</tool_use_error>"),
                            is_error: true,
                            summary: format!("error: {message}"),
                            duration_ms: 0,
                            images: Vec::new(),
                        }
                    } else {
                        cancelled_outcome()
                    };
                    results.push((index, outcome));
                }
            }
        }
    }
    // Calls that were never spawned because cancellation arrived first still need a paired
    // result.
    if next < indices.len() {
        for &index in &indices[next..] {
            results.push((index, cancelled_outcome()));
        }
    }
    (results, cancelled)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agents::testing::ScriptedProvider;
    use crate::browser::fake::FakeSidecar;
    use crate::config::Config;
    use crate::core::AgentContext;
    use crate::hooks::HookRunner;
    use crate::permissions::{DenyPrompter, PermissionChecker, PermissionMode, PermissionSettings};
    use crate::providers::LlmProvider;
    use crate::tasks::{TaskRegistry, TaskState};
    use crate::tools::browser::BrowserTool;
    use crate::tools::contract::{Tool, ToolContext, ToolError, ToolResult};
    use crate::tools::util::test_support::TempDir;
    use async_trait::async_trait;
    use serde_json::{Value, json};
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    /// Fake tool with configurable concurrency safety, latency and failure behavior.
    struct FakeTool {
        name: &'static str,
        concurrency_safe: bool,
        delay_ms: u64,
        fail: bool,
        running: Arc<AtomicUsize>,
        max_running: Arc<AtomicUsize>,
        log: Option<Arc<Mutex<Vec<String>>>>,
        calls: Arc<AtomicUsize>,
        started: Option<Arc<tokio::sync::Notify>>,
    }

    impl FakeTool {
        fn new(name: &'static str, concurrency_safe: bool, delay_ms: u64) -> Self {
            Self {
                name,
                concurrency_safe,
                delay_ms,
                fail: false,
                running: Arc::new(AtomicUsize::new(0)),
                max_running: Arc::new(AtomicUsize::new(0)),
                log: None,
                calls: Arc::new(AtomicUsize::new(0)),
                started: None,
            }
        }
        fn failing(mut self) -> Self {
            self.fail = true;
            self
        }
        fn with_log(mut self, log: Arc<Mutex<Vec<String>>>) -> Self {
            self.log = Some(log);
            self
        }
        fn with_started(mut self, started: Arc<tokio::sync::Notify>) -> Self {
            self.started = Some(started);
            self
        }
        fn max_running(&self) -> usize {
            self.max_running.load(Ordering::SeqCst)
        }
        fn calls(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }
        fn note(&self, text: String) {
            if let Some(log) = &self.log {
                log.lock().unwrap().push(text);
            }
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
            json!({"type": "object", "properties": {"id": {"type": "string"}}})
        }
        async fn call(&self, input: Value, _ctx: &ToolContext) -> Result<ToolResult, ToolError> {
            let id = input["id"].as_str().unwrap_or("?").to_string();
            self.calls.fetch_add(1, Ordering::SeqCst);
            let current = self.running.fetch_add(1, Ordering::SeqCst) + 1;
            self.max_running.fetch_max(current, Ordering::SeqCst);
            self.note(format!("start {id}"));
            if let Some(started) = &self.started {
                started.notify_one();
            }
            if self.delay_ms > 0 {
                tokio::time::sleep(Duration::from_millis(self.delay_ms)).await;
            }
            self.running.fetch_sub(1, Ordering::SeqCst);
            self.note(format!("end {id}"));
            if self.fail {
                return Err(ToolError::new(format!("{id} exploded")));
            }
            Ok(ToolResult::ok(format!("done {id}")).with_summary(format!("{id} ok")))
        }
        fn is_concurrency_safe(&self, _input: &Value) -> bool {
            self.concurrency_safe
        }
        fn is_read_only(&self, _input: &Value) -> bool {
            true
        }
    }

    fn tool_use(id: &str, name: &str, input: Value) -> ToolUseBlock {
        serde_json::from_value(json!({"type": "tool_use", "id": id, "name": name, "input": input})).unwrap()
    }

    fn env_for(dir: &TempDir) -> ToolExecutionEnv {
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
            permissions: Arc::new(PermissionChecker::new(PermissionMode::BypassPermissions, &PermissionSettings::default())),
            skill_allow_rules: Arc::new(Vec::new()),
            prompter: Arc::new(DenyPrompter),
            hooks: Arc::new(HookRunner::disabled()),
        }
    }

    /// Build an execution env carrying a cooperative cancel flag via the parent-agent snapshot,
    /// matching what `AgentContext::execution_env` attaches during a real run.
    fn env_with_cancel(dir: &TempDir, flag: Arc<AtomicBool>) -> ToolExecutionEnv {
        let cfg = Config {
            cwd: dir.path().to_path_buf(),
            ..Config::default()
        };
        let provider: Arc<dyn LlmProvider> = Arc::new(ScriptedProvider::new(vec![]));
        let tools = Arc::new(ToolRegistry::new());
        let mut ctx = AgentContext::from_config(&cfg, provider, tools);
        ctx.cancel_flag = Some(flag);
        ctx.execution_env()
    }

    /// Serial tool that flips the shared cancel flag as soon as it runs.
    struct FlagSettingTool {
        name: &'static str,
        flag: Arc<AtomicBool>,
        calls: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl Tool for FlagSettingTool {
        fn name(&self) -> &str {
            self.name
        }
        fn description(&self) -> &str {
            "sets the cancel flag"
        }
        fn input_schema(&self) -> Value {
            json!({"type": "object", "properties": {}})
        }
        async fn call(&self, _input: Value, _ctx: &ToolContext) -> Result<ToolResult, ToolError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.flag.store(true, Ordering::SeqCst);
            Ok(ToolResult::ok("flag set"))
        }
    }

    /// Serial tool that waits for the cancel flag and then performs a slow cleanup step
    /// (like killing a child process / stopping a browser action) before returning.
    struct CancelCleanupTool {
        name: &'static str,
        flag: Arc<AtomicBool>,
        started: Arc<tokio::sync::Notify>,
        cleaned: Arc<AtomicBool>,
        calls: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl Tool for CancelCleanupTool {
        fn name(&self) -> &str {
            self.name
        }
        fn description(&self) -> &str {
            "waits for cancel then cleans up"
        }
        fn input_schema(&self) -> Value {
            json!({"type": "object", "properties": {}})
        }
        async fn call(&self, _input: Value, _ctx: &ToolContext) -> Result<ToolResult, ToolError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.started.notify_one();
            while !self.flag.load(Ordering::SeqCst) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            tokio::time::sleep(Duration::from_millis(150)).await;
            self.cleaned.store(true, Ordering::SeqCst);
            Ok(ToolResult::ok("cleaned up after cancel"))
        }
        fn is_concurrency_safe(&self, _input: &Value) -> bool {
            false
        }
    }

    async fn wait_for_fake_rpc_log(fake: &FakeSidecar, needle: &str) -> String {
        let path = fake.path().join("screenshots").join("rpc_log.jsonl");
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Ok(text) = std::fs::read_to_string(&path)
                && text.contains(needle)
            {
                return text;
            }
            assert!(
                Instant::now() < deadline,
                "fake rpc log never contained {needle:?}"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    struct PanickingTool {
        name: &'static str,
        concurrency_safe: bool,
        calls: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl Tool for PanickingTool {
        fn name(&self) -> &str {
            self.name
        }
        fn description(&self) -> &str {
            "panics"
        }
        fn input_schema(&self) -> Value {
            json!({"type": "object", "properties": {}})
        }
        async fn call(&self, _input: Value, _ctx: &ToolContext) -> Result<ToolResult, ToolError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            panic!("boom from tool");
        }
        fn is_concurrency_safe(&self, _input: &Value) -> bool {
            self.concurrency_safe
        }
        fn is_read_only(&self, _input: &Value) -> bool {
            true
        }
    }

    fn register(registry: &mut ToolRegistry, fake: &Arc<FakeTool>) {
        let tool: Arc<dyn Tool> = fake.clone();
        registry.register(tool);
    }

    // ---------- partition_tool_calls ----------

    #[test]
    fn partition_groups_consecutive_safe_calls_and_singles_out_the_rest() {
        let safe = Arc::new(FakeTool::new("safe", true, 0));
        let unsafe_tool = Arc::new(FakeTool::new("unsafe", false, 0));
        let mut registry = ToolRegistry::new();
        register(&mut registry, &safe);
        register(&mut registry, &unsafe_tool);

        let calls = vec![
            tool_use("1", "safe", json!({})),
            tool_use("2", "safe", json!({})),
            tool_use("3", "unsafe", json!({})),
            tool_use("4", "safe", json!({})),
            tool_use("5", "unsafe", json!({})),
            tool_use("6", "unsafe", json!({})),
            tool_use("7", "safe", json!({})),
            tool_use("8", "safe", json!({})),
            tool_use("9", "safe", json!({})),
        ];
        let batches = partition_tool_calls(&calls, &registry);
        assert_eq!(
            batches,
            vec![
                ToolBatch::Concurrent(vec![0, 1]),
                ToolBatch::Serial(2),
                ToolBatch::Concurrent(vec![3]),
                ToolBatch::Serial(4),
                ToolBatch::Serial(5),
                ToolBatch::Concurrent(vec![6, 7, 8]),
            ]
        );

        assert!(partition_tool_calls(&[], &registry).is_empty());
    }

    #[test]
    fn unknown_tools_are_serial_and_break_a_concurrent_run() {
        let safe = Arc::new(FakeTool::new("safe", true, 0));
        let mut registry = ToolRegistry::new();
        register(&mut registry, &safe);

        let calls = vec![
            tool_use("1", "safe", json!({})),
            tool_use("2", "missing", json!({})),
            tool_use("3", "safe", json!({})),
        ];
        assert_eq!(
            partition_tool_calls(&calls, &registry),
            vec![ToolBatch::Concurrent(vec![0]), ToolBatch::Serial(1), ToolBatch::Concurrent(vec![2])]
        );
    }

    // ---------- execution ----------

    #[tokio::test]
    async fn concurrency_safe_calls_run_in_parallel() {
        let dir = TempDir::new("orch-parallel");
        let safe = Arc::new(FakeTool::new("safe", true, 150));
        let mut registry = ToolRegistry::new();
        register(&mut registry, &safe);
        let registry = Arc::new(registry);
        let env = env_for(&dir);
        let (tx, mut rx) = mpsc::unbounded_channel();

        let calls = vec![
            tool_use("a", "safe", json!({"id": "a"})),
            tool_use("b", "safe", json!({"id": "b"})),
        ];
        let started = Instant::now();
        let results = execute_tool_uses(&calls, &registry, &env, 1, &tx).await;
        let elapsed = started.elapsed();

        // Two 150ms calls in parallel must finish well under the 300ms serial time.
        assert!(elapsed < Duration::from_millis(260), "parallel batch took {elapsed:?}");
        assert!(safe.max_running() >= 2, "both calls should overlap (max running: {})", safe.max_running());
        assert_eq!(results.len(), 2);
        assert_eq!(results[0].content_text(), "done a");
        assert_eq!(results[1].content_text(), "done b");

        let events: Vec<AgentEvent> = drain(&mut rx);
        let starts: Vec<&str> = events
            .iter()
            .filter_map(|e| match e {
                AgentEvent::ToolUseStart { id, .. } => Some(id.as_str()),
                _ => None,
            })
            .collect();
        let ends: Vec<&str> = events
            .iter()
            .filter_map(|e| match e {
                AgentEvent::ToolResult { id, .. } => Some(id.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(starts, vec!["a", "b"]);
        assert_eq!(ends, vec!["a", "b"]);
        // All ToolUseStart events precede every ToolResult event.
        let last_start = events.iter().rposition(|e| matches!(e, AgentEvent::ToolUseStart { .. })).unwrap();
        let first_end = events.iter().position(|e| matches!(e, AgentEvent::ToolResult { .. })).unwrap();
        assert!(last_start < first_end, "ToolUseStart events must all be sent first");
    }

    #[tokio::test]
    async fn non_safe_calls_run_serially_in_order() {
        let dir = TempDir::new("orch-serial");
        let log = Arc::new(Mutex::new(Vec::new()));
        let serial = Arc::new(FakeTool::new("serial", false, 100).with_log(Arc::clone(&log)));
        let mut registry = ToolRegistry::new();
        register(&mut registry, &serial);
        let registry = Arc::new(registry);
        let env = env_for(&dir);
        let (tx, _rx) = mpsc::unbounded_channel();

        let calls = vec![
            tool_use("x", "serial", json!({"id": "x"})),
            tool_use("y", "serial", json!({"id": "y"})),
        ];
        let started = Instant::now();
        let results = execute_tool_uses(&calls, &registry, &env, 1, &tx).await;
        let elapsed = started.elapsed();

        assert!(elapsed >= Duration::from_millis(190), "serial calls should not overlap: {elapsed:?}");
        assert_eq!(serial.max_running(), 1, "serial batch must never overlap");
        assert_eq!(
            *log.lock().unwrap(),
            vec!["start x".to_string(), "end x".to_string(), "start y".to_string(), "end y".to_string()]
        );
        assert_eq!(results.len(), 2);
        assert_eq!(results[0].content_text(), "done x");
        assert_eq!(results[1].content_text(), "done y");
    }

    #[tokio::test]
    async fn results_and_events_keep_the_original_order_even_when_tools_finish_out_of_order() {
        let dir = TempDir::new("orch-order");
        // One slow tool type and one fast tool type, both concurrency-safe.
        let slow = Arc::new(FakeTool::new("slow", true, 200));
        let fast = Arc::new(FakeTool::new("fast", true, 20));
        let mut registry = ToolRegistry::new();
        register(&mut registry, &slow);
        register(&mut registry, &fast);
        let registry = Arc::new(registry);
        let env = env_for(&dir);
        let (tx, mut rx) = mpsc::unbounded_channel();

        let calls = vec![
            tool_use("slow-1", "slow", json!({"id": "s1"})),
            tool_use("fast-1", "fast", json!({"id": "f1"})),
            tool_use("slow-2", "slow", json!({"id": "s2"})),
            tool_use("fast-2", "fast", json!({"id": "f2"})),
        ];
        let results = execute_tool_uses(&calls, &registry, &env, 3, &tx).await;

        assert_eq!(
            results.iter().map(|r| r.content_text().to_string()).collect::<Vec<_>>(),
            vec!["done s1", "done f1", "done s2", "done f2"]
        );

        let events = drain(&mut rx);
        let ends: Vec<(&str, &str)> = events
            .iter()
            .filter_map(|e| match e {
                AgentEvent::ToolResult { id, content, .. } => {
                    Some((id.as_str(), content.as_str()))
                }
                _ => None,
            })
            .collect();
        assert_eq!(
            ends,
            vec![("slow-1", "done s1"), ("fast-1", "done f1"), ("slow-2", "done s2"), ("fast-2", "done f2")]
        );
        // Each result reports the per-call duration measured by the pipeline.
        let durations: Vec<u64> = events
            .iter()
            .filter_map(|e| match e {
                AgentEvent::ToolResult { duration_ms, .. } => Some(*duration_ms),
                _ => None,
            })
            .collect();
        assert!(durations[0] >= 180, "{durations:?}");
        assert!(durations[1] < durations[0], "{durations:?}");
    }

    #[tokio::test]
    async fn a_failing_tool_does_not_abort_other_calls_in_the_batch() {
        let dir = TempDir::new("orch-error");
        let ok = Arc::new(FakeTool::new("ok", true, 30));
        let bad = Arc::new(FakeTool::new("bad", true, 10).failing());
        let mut registry = ToolRegistry::new();
        register(&mut registry, &ok);
        register(&mut registry, &bad);
        let registry = Arc::new(registry);
        let env = env_for(&dir);
        let (tx, mut rx) = mpsc::unbounded_channel();

        let calls = vec![
            tool_use("1", "ok", json!({"id": "one"})),
            tool_use("2", "bad", json!({"id": "two"})),
            tool_use("3", "ok", json!({"id": "three"})),
        ];
        let results = execute_tool_uses(&calls, &registry, &env, 1, &tx).await;
        assert_eq!(results.len(), 3);
        assert_eq!(results[0].content_text(), "done one");
        assert_eq!(results[1].content_text(), "<tool_use_error>two exploded</tool_use_error>");
        assert_eq!(results[1].is_error, Some(true));
        assert_eq!(results[2].content_text(), "done three");
        assert_eq!(results[2].is_error, None);

        let events = drain(&mut rx);
        let errors: Vec<bool> = events
            .iter()
            .filter_map(|e| match e {
                AgentEvent::ToolResult { is_error, .. } => Some(*is_error),
                _ => None,
            })
            .collect();
        assert_eq!(errors, vec![false, true, false]);
        assert_eq!(ok.calls(), 2);
        assert_eq!(bad.calls(), 1);
    }

    #[tokio::test]
    async fn mixed_safe_and_unsafe_calls_preserve_order_and_run_safe_ones_together() {
        let dir = TempDir::new("orch-mixed");
        let log = Arc::new(Mutex::new(Vec::new()));
        let safe = Arc::new(FakeTool::new("safe", true, 100).with_log(Arc::clone(&log)));
        let serial = Arc::new(FakeTool::new("serial", false, 60).with_log(Arc::clone(&log)));
        let mut registry = ToolRegistry::new();
        register(&mut registry, &safe);
        register(&mut registry, &serial);
        let registry = Arc::new(registry);
        let env = env_for(&dir);
        let (tx, mut rx) = mpsc::unbounded_channel();

        let calls = vec![
            tool_use("1", "safe", json!({"id": "s1"})),
            tool_use("2", "safe", json!({"id": "s2"})),
            tool_use("3", "serial", json!({"id": "u1"})),
            tool_use("4", "safe", json!({"id": "s3"})),
        ];
        let results = execute_tool_uses(&calls, &registry, &env, 1, &tx).await;
        assert_eq!(
            results.iter().map(|r| r.content_text().to_string()).collect::<Vec<_>>(),
            vec!["done s1", "done s2", "done u1", "done s3"]
        );
        assert_eq!(safe.max_running(), 2, "the two leading safe calls should overlap");

        // The leading safe pair both start before either ends, and the serial call starts
        // only after both finished.
        let log = log.lock().unwrap().clone();
        let pos = |text: &str| log.iter().position(|entry| entry == text).unwrap();
        assert!(pos("start s1") < pos("end s1"));
        assert!(pos("start s2") < pos("end s2"));
        assert!(pos("start u1") > pos("end s1"));
        assert!(pos("start u1") > pos("end s2"));
        assert!(pos("start s3") > pos("end u1"));

        let events = drain(&mut rx);
        let ends: Vec<&str> = events
            .iter()
            .filter_map(|e| match e {
                AgentEvent::ToolResult { id, .. } => Some(id.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(ends, vec!["1", "2", "3", "4"]);
    }

    #[tokio::test]
    async fn concurrent_batches_respect_the_concurrency_limit() {
        let dir = TempDir::new("orch-limit");
        let safe = Arc::new(FakeTool::new("safe", true, 60));
        let mut registry = ToolRegistry::new();
        register(&mut registry, &safe);
        let registry = Arc::new(registry);
        let env = env_for(&dir);
        let (tx, _rx) = mpsc::unbounded_channel();

        let total = MAX_CONCURRENT_TOOL_CALLS + 5;
        let calls: Vec<ToolUseBlock> = (0..total)
            .map(|i| tool_use(&format!("id-{i}"), "safe", json!({"id": format!("n{i}")})))
            .collect();
        let results = execute_tool_uses(&calls, &registry, &env, 1, &tx).await;

        assert_eq!(results.len(), total);
        for (i, result) in results.iter().enumerate() {
            assert_eq!(result.content_text(), format!("done n{i}"));
        }
        assert_eq!(safe.calls(), total);
        assert!(safe.max_running() <= MAX_CONCURRENT_TOOL_CALLS, "max running {} exceeded limit", safe.max_running());
        assert!(safe.max_running() >= 2, "calls should run in parallel (max running {})", safe.max_running());
    }

    #[tokio::test]
    async fn pre_errors_skip_execution_and_return_paired_error_results() {
        let dir = TempDir::new("orch-pre-errors");
        let safe = Arc::new(FakeTool::new("safe", true, 0));
        let mut registry = ToolRegistry::new();
        register(&mut registry, &safe);
        let registry = Arc::new(registry);
        let env = env_for(&dir);
        let (tx, mut rx) = mpsc::unbounded_channel();
        let calls = vec![
            tool_use("ok", "safe", json!({"id": "ok"})),
            tool_use("bad", "safe", json!({"id": "bad"})),
        ];
        let pre_errors = HashMap::from([(
            "bad".to_string(),
            "malformed JSON arguments for tool `safe` (id `bad`): expected a JSON object".to_string(),
        )]);
        let results =
            execute_tool_uses_with_pre_errors(&calls, &registry, &env, 1, &tx, &pre_errors).await;
        assert_eq!(results.len(), 2);
        assert_eq!(results[0].content_text(), "done ok");
        assert_ne!(results[0].is_error, Some(true));
        assert_eq!(results[1].is_error, Some(true));
        assert!(results[1].content_text().contains("<tool_use_error>"));
        assert!(results[1].content_text().contains("malformed JSON arguments"));
        assert_eq!(safe.calls(), 1, "pre-error call must never reach the tool handler");
        let events = drain(&mut rx);
        assert_eq!(
            events.iter().filter(|event| matches!(event, AgentEvent::ToolUseStart { .. })).count(),
            2
        );
        let results_events: Vec<(String, bool)> = events
            .iter()
            .filter_map(|event| match event {
                AgentEvent::ToolResult { id, is_error, .. } => Some((id.clone(), *is_error)),
                _ => None,
            })
            .collect();
        assert_eq!(results_events.len(), 2, "{results_events:?}");
        assert!(results_events.iter().any(|(id, is_error)| id == "ok" && !*is_error));
        assert!(results_events.iter().any(|(id, is_error)| id == "bad" && *is_error));
    }

    #[tokio::test]
    async fn unknown_tool_in_a_batch_gets_an_error_result_without_breaking_others() {
        let dir = TempDir::new("orch-unknown");
        let safe = Arc::new(FakeTool::new("safe", true, 10));
        let mut registry = ToolRegistry::new();
        register(&mut registry, &safe);
        let registry = Arc::new(registry);
        let env = env_for(&dir);
        let (tx, _rx) = mpsc::unbounded_channel();

        let calls = vec![
            tool_use("1", "safe", json!({"id": "a"})),
            tool_use("2", "nope", json!({})),
            tool_use("3", "safe", json!({"id": "b"})),
        ];
        let results = execute_tool_uses(&calls, &registry, &env, 1, &tx).await;
        assert_eq!(results[0].content_text(), "done a");
        assert_eq!(results[1].content_text(), "<tool_use_error>Unknown tool: nope</tool_use_error>");
        assert_eq!(results[1].is_error, Some(true));
        assert_eq!(results[2].content_text(), "done b");
    }

    #[tokio::test]
    async fn cancelled_serial_batch_skips_remaining_calls_and_keeps_results_paired() {
        let dir = TempDir::new("orch-cancel-serial");
        let flag = Arc::new(AtomicBool::new(false));
        let flag_tool = Arc::new(FlagSettingTool {
            name: "flag",
            flag: Arc::clone(&flag),
            calls: Arc::new(AtomicUsize::new(0)),
        });
        let after = Arc::new(FakeTool::new("after", false, 0));
        let mut registry = ToolRegistry::new();
        registry.register(flag_tool.clone());
        register(&mut registry, &after);
        let registry = Arc::new(registry);
        let env = env_with_cancel(&dir, flag);
        let (tx, mut rx) = mpsc::unbounded_channel();

        let calls = vec![
            tool_use("1", "flag", json!({})),
            tool_use("2", "after", json!({"id": "a"})),
            tool_use("3", "after", json!({"id": "b"})),
        ];
        let results = execute_tool_uses(&calls, &registry, &env, 1, &tx).await;

        assert_eq!(results.len(), 3, "every tool_use must keep a paired tool_result");
        assert_eq!(results[0].content_text(), "flag set");
        assert_ne!(results[0].is_error, Some(true));
        for result in &results[1..] {
            assert_eq!(result.is_error, Some(true), "{:?}", result.content_text());
            assert!(result.content_text().contains("cancelled"), "{}", result.content_text());
        }
        assert_eq!(after.calls(), 0, "remaining serial tools must not execute after cancel");

        let events = drain(&mut rx);
        assert_eq!(
            events
                .iter()
                .filter(|event| matches!(event, AgentEvent::ToolUseStart { .. }))
                .count(),
            3
        );
        assert_eq!(
            events
                .iter()
                .filter(|event| matches!(event, AgentEvent::ToolResult { .. }))
                .count(),
            3,
            "cancelled calls still emit paired ToolResult events"
        );
    }

    #[tokio::test]
    async fn concurrent_batch_cancellation_aborts_in_flight_tools_promptly() {
        let dir = TempDir::new("orch-cancel-concurrent");
        let flag = Arc::new(AtomicBool::new(false));
        let started = Arc::new(tokio::sync::Notify::new());
        let safe = Arc::new(
            FakeTool::new("safe", true, 1_500).with_started(Arc::clone(&started)),
        );
        let mut registry = ToolRegistry::new();
        register(&mut registry, &safe);
        let registry = Arc::new(registry);
        let env = env_with_cancel(&dir, Arc::clone(&flag));
        let (tx, mut rx) = mpsc::unbounded_channel();

        let calls = vec![
            tool_use("a", "safe", json!({"id": "a"})),
            tool_use("b", "safe", json!({"id": "b"})),
        ];
        let cancel = async {
            started.notified().await;
            flag.store(true, Ordering::SeqCst);
        };
        let started_at = Instant::now();
        let (results, ()) = tokio::join!(
            execute_tool_uses(&calls, &registry, &env, 1, &tx),
            cancel
        );
        let elapsed = started_at.elapsed();

        assert!(
            elapsed < Duration::from_millis(900),
            "cancellation must abort long-running concurrent tools promptly, took {elapsed:?}"
        );
        assert_eq!(results.len(), 2, "both calls keep paired results");
        for result in &results {
            assert_eq!(result.is_error, Some(true), "{}", result.content_text());
            assert!(result.content_text().contains("cancelled"), "{}", result.content_text());
        }
        let events = drain(&mut rx);
        assert_eq!(
            events
                .iter()
                .filter(|event| matches!(event, AgentEvent::ToolResult { .. }))
                .count(),
            2
        );
    }

    #[tokio::test]
    async fn panicking_serial_tool_becomes_error_result_and_does_not_abort_batch() {
        let dir = TempDir::new("orch-panic-serial");
        let panicking = Arc::new(PanickingTool {
            name: "boom",
            concurrency_safe: false,
            calls: Arc::new(AtomicUsize::new(0)),
        });
        let after = Arc::new(FakeTool::new("after", false, 0));
        let mut registry = ToolRegistry::new();
        registry.register(panicking.clone());
        register(&mut registry, &after);
        let registry = Arc::new(registry);
        let env = env_for(&dir);
        let (tx, mut rx) = mpsc::unbounded_channel();

        let calls = vec![
            tool_use("1", "boom", json!({})),
            tool_use("2", "after", json!({"id": "ok"})),
        ];
        let results = execute_tool_uses(&calls, &registry, &env, 1, &tx).await;

        assert_eq!(results.len(), 2);
        assert_eq!(results[0].is_error, Some(true));
        assert!(results[0].content_text().contains("panicked"), "{}", results[0].content_text());
        assert_eq!(results[1].content_text(), "done ok");
        assert_eq!(panicking.calls.load(Ordering::SeqCst), 1);
        assert_eq!(after.calls(), 1);

        let events = drain(&mut rx);
        assert_eq!(
            events
                .iter()
                .filter(|event| matches!(event, AgentEvent::ToolResult { .. }))
                .count(),
            2,
            "panic and follow-up result are both emitted"
        );
    }

    #[tokio::test]
    async fn serial_browser_action_is_cancelled_promptly_by_task_stop() {
        let _home =
            crate::config::test_support::IsolatedOxsyHome::new("orch-browser-cancel").await;
        let dir = TempDir::new("orch-browser-cancel");
        let fake = FakeSidecar::new("orch-cancel");
        let manager = fake.manager();
        let after = Arc::new(FakeTool::new("after", false, 0));
        let mut registry = ToolRegistry::new();
        registry.register(Arc::new(BrowserTool::with_manager(manager.clone())));
        register(&mut registry, &after);
        let registry = Arc::new(registry);

        // A background subagent task whose shared cancel flag is exposed to tools.
        let tasks = TaskRegistry::new();
        let flag = Arc::new(AtomicBool::new(false));
        let mut task = TaskState::new_agent(
            "bg-browser",
            "background browser task",
            "general-purpose",
            "test-model",
            dir.path().join("agent.jsonl"),
        );
        task.cancel_flag = Some(Arc::clone(&flag));
        tasks.register(task);
        let env = env_with_cancel(&dir, Arc::clone(&flag));
        let (tx, mut rx) = mpsc::unbounded_channel();
        let calls = vec![
            tool_use("browser-1", "browser", json!({"action": "wait", "seconds": 30})),
            tool_use("after-1", "after", json!({"id": "tail"})),
        ];
        let registry_for_task = Arc::clone(&registry);
        let run = tokio::spawn(async move {
            execute_tool_uses(&calls, &registry_for_task, &env, 1, &tx).await
        });
        wait_for_fake_rpc_log(&fake, "\"action\": \"wait\"").await;
        tokio::time::sleep(Duration::from_millis(120)).await;

        let stop_started = Instant::now();
        assert!(
            tasks.kill("bg-browser").is_some(),
            "stop task must find the running background task"
        );
        let results = tokio::time::timeout(Duration::from_secs(2), run)
            .await
            .expect("cancelled serial batch must return promptly")
            .unwrap();
        let elapsed = stop_started.elapsed();
        assert!(
            elapsed < Duration::from_secs(2),
            "stopping a background browser task took {elapsed:?} (must be far below the 45s timeout)"
        );
        assert_eq!(results.len(), 2, "every tool_use keeps a paired tool_result");
        assert_eq!(results[0].is_error, Some(true));
        assert!(
            results[0].content_text().contains("操作已取消"),
            "{}",
            results[0].content_text()
        );
        assert_eq!(results[1].is_error, Some(true));
        assert!(
            results[1].content_text().contains("cancelled"),
            "{}",
            results[1].content_text()
        );
        assert_eq!(
            after.calls(),
            0,
            "tool calls after the cancelled browser operation must not execute"
        );
        let events = drain(&mut rx);
        let result_ids: Vec<&str> = events
            .iter()
            .filter_map(|event| match event {
                AgentEvent::ToolResult { id, .. } => Some(id.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(
            result_ids,
            vec!["browser-1", "after-1"],
            "results must stay paired in the original order"
        );
        let log = wait_for_fake_rpc_log(&fake, "\"method\": \"cancel\"").await;
        assert!(
            log.contains("\"request_id\""),
            "browser sidecar must receive a request-scoped cancel: {log}"
        );
        // The browser instance stays usable after the cancelled action.
        let fresh = tokio::time::timeout(
            Duration::from_secs(2),
            manager.request("state", json!({}), None),
        )
        .await
        .expect("browser must respond again after cancellation")
        .unwrap();
        assert_eq!(fresh["url"], "about:blank");
        manager.shutdown().await;
    }

    #[tokio::test]
    async fn session_interrupt_cancels_inflight_serial_browser_action() {
        let dir = TempDir::new("orch-browser-session-cancel");
        let fake = FakeSidecar::new("orch-session-cancel");
        let manager = fake.manager();
        let mut registry = ToolRegistry::new();
        registry.register(Arc::new(BrowserTool::with_manager(manager.clone())));
        let registry = Arc::new(registry);
        let flag = Arc::new(AtomicBool::new(false));
        // `env_with_cancel` attaches the same cancel flag the web session interrupt flips.
        let env = env_with_cancel(&dir, Arc::clone(&flag));
        let (tx, _rx) = mpsc::unbounded_channel();
        let calls = vec![tool_use(
            "browser-session",
            "browser",
            json!({"action": "wait", "seconds": 30}),
        )];
        let run = tokio::spawn(async move {
            execute_tool_uses(&calls, &registry, &env, 1, &tx).await
        });
        wait_for_fake_rpc_log(&fake, "\"action\": \"wait\"").await;
        tokio::time::sleep(Duration::from_millis(120)).await;

        let started = Instant::now();
        flag.store(true, Ordering::SeqCst);
        let results = tokio::time::timeout(Duration::from_secs(2), run)
            .await
            .expect("session interrupt must end the browser operation promptly")
            .unwrap();
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "session interrupt took {:?}",
            started.elapsed()
        );
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].is_error, Some(true));
        assert!(
            results[0].content_text().contains("操作已取消"),
            "{}",
            results[0].content_text()
        );
        let log = wait_for_fake_rpc_log(&fake, "\"method\": \"cancel\"").await;
        assert!(log.contains("\"request_id\""), "{log}");
        let fresh = tokio::time::timeout(
            Duration::from_secs(2),
            manager.request("state", json!({}), None),
        )
        .await
        .expect("browser must respond again after session interrupt")
        .unwrap();
        assert_eq!(fresh["url"], "about:blank");
        manager.shutdown().await;
    }

    #[tokio::test]
    async fn cancelled_serial_tool_is_detached_and_still_cleans_up() {
        let dir = TempDir::new("orch-cancel-detached");
        let flag = Arc::new(AtomicBool::new(false));
        let started = Arc::new(tokio::sync::Notify::new());
        let cleaned = Arc::new(AtomicBool::new(false));
        let calls = Arc::new(AtomicUsize::new(0));
        let tool = Arc::new(CancelCleanupTool {
            name: "cleaner",
            flag: Arc::clone(&flag),
            started: Arc::clone(&started),
            cleaned: Arc::clone(&cleaned),
            calls: Arc::clone(&calls),
        });
        let mut registry = ToolRegistry::new();
        registry.register(tool);
        let registry = Arc::new(registry);
        let env = env_with_cancel(&dir, Arc::clone(&flag));
        let (tx, _rx) = mpsc::unbounded_channel();
        let calls_uses = vec![tool_use("c1", "cleaner", json!({}))];
        let cancel = async {
            started.notified().await;
            tokio::time::sleep(Duration::from_millis(20)).await;
            flag.store(true, Ordering::SeqCst);
        };
        let started_at = Instant::now();
        let (results, ()) = tokio::join!(
            execute_tool_uses(&calls_uses, &registry, &env, 1, &tx),
            cancel
        );
        let elapsed = started_at.elapsed();
        assert!(
            elapsed < Duration::from_millis(120),
            "orchestrator must stop waiting without waiting for the tool's 150ms cleanup, took {elapsed:?}"
        );
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].is_error, Some(true));
        assert!(
            results[0].content_text().contains("操作已取消"),
            "{}",
            results[0].content_text()
        );
        // The detached tool observes the same cancel flag and finishes its cleanup.
        let deadline = Instant::now() + Duration::from_secs(2);
        while !cleaned.load(Ordering::SeqCst) {
            assert!(
                Instant::now() < deadline,
                "detached serial tool never ran its cleanup"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    fn drain(rx: &mut mpsc::UnboundedReceiver<AgentEvent>) -> Vec<AgentEvent> {
        let mut events = Vec::new();
        while let Ok(event) = rx.try_recv() {
            events.push(event);
        }
        events
    }

    /// Helper to read the text content out of a `ToolResultBlockParam`.
    trait ContentText {
        fn content_text(&self) -> String;
    }

    impl ContentText for ToolResultBlockParam {
        fn content_text(&self) -> String {
            match &self.content {
                Some(content) => match content {
                    anthropic::types::messages::ToolResultBlockParamContent::Text(text) => text.clone(),
                    other => serde_json::to_string(other).unwrap_or_default(),
                },
                None => String::new(),
            }
        }
    }
}
