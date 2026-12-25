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
use std::collections::HashMap;
use std::sync::Arc;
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

    // Pre-execution errors (malformed arguments / empty tool name): no tool execution,
    // no hooks or permissions; the model gets an error result it can correct.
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
        } else {
            executable_blocks.push(block.clone());
            executable_positions.push(index);
        }
    }

    let batches = partition_tool_calls(&executable_blocks, tools);
    for batch in batches {
        match batch {
            ToolBatch::Serial(index) => {
                let original = executable_positions[index];
                let block = &executable_blocks[index];
                let call_env = env_for_call(env, block, tx);
                let outcome = execute_tool(block, tools, &call_env).await;
                emit_tool_result(tx, turn, block, &outcome);
                outcomes[original] = Some(outcome);
            }
            ToolBatch::Concurrent(indices) => {
                let mut results = run_concurrent_batch(&indices, &executable_blocks, tools, env, tx).await;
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
/// `(original index, outcome)` pairs in completion order; the caller re-sorts them.
async fn run_concurrent_batch(
    indices: &[usize],
    tool_uses: &[ToolUseBlock],
    tools: &Arc<ToolRegistry>,
    env: &ToolExecutionEnv,
    tx: &mpsc::UnboundedSender<AgentEvent>,
) -> Vec<(usize, ToolExecutionOutcome)> {
    let mut set: JoinSet<(usize, ToolExecutionOutcome)> = JoinSet::new();
    let mut task_indices: HashMap<tokio::task::Id, usize> = HashMap::new();
    let mut results: Vec<(usize, ToolExecutionOutcome)> = Vec::with_capacity(indices.len());
    let mut next = 0usize;

    while next < indices.len() || !set.is_empty() {
        while next < indices.len() && set.len() < MAX_CONCURRENT_TOOL_CALLS {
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

        let Some(joined) = set.join_next().await else { break };
        match joined {
            Ok(pair) => results.push(pair),
            Err(join_err) => {
                tracing::warn!(%join_err, "a concurrent tool task failed to join");
                if let Some(index) = task_indices.remove(&join_err.id()) {
                    let message = if join_err.is_panic() {
                        "tool execution panicked"
                    } else {
                        "tool execution was cancelled"
                    };
                    results.push((
                        index,
                        ToolExecutionOutcome {
                            content: format!("<tool_use_error>{message}</tool_use_error>"),
                            is_error: true,
                            summary: format!("error: {message}"),
                            duration_ms: 0,
                            images: Vec::new(),
                        },
                    ));
                }
            }
        }
    }
    results
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hooks::HookRunner;
    use crate::permissions::{DenyPrompter, PermissionChecker, PermissionMode, PermissionSettings};
    use crate::tools::contract::{Tool, ToolContext, ToolError, ToolResult};
    use crate::tools::util::test_support::TempDir;
    use async_trait::async_trait;
    use serde_json::{Value, json};
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};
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
            prompter: Arc::new(DenyPrompter),
            hooks: Arc::new(HookRunner::disabled()),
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
