//! `task_stop` tool: stop a running background task (design doc §2.6, §2.7).
//!
//! Stopping a pending/running task atomically transitions it to `Killed`, sets its
//! cooperative cancel flag (the background agent loop returns `agent was cancelled` at its
//! next checkpoint) and enqueues exactly one "was stopped" `<task-notification>` (the
//! registry's `notified` dedup guarantees the runner cannot emit a second one). Tasks that
//! already reached a terminal status are left unchanged and a hint is returned.

use crate::prompts::TOOL_TASK_STOP;
use crate::tasks::{TaskKind, TaskRegistry, TaskState};
use crate::tools::contract::{Tool, ToolContext, ToolError, ToolResult};
use crate::tools::util::input_schema_for;
use async_trait::async_trait;
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::Value;
use std::sync::atomic::Ordering;
use std::time::Duration;

pub const TASK_STOP_DESCRIPTION: &str = "Stop a running background task (an agent launched with the `agent` tool and \
`run_in_background=true`, identified by its `agentId`, or a background shell command launched with `bash` and \
`run_in_background=true`). For a background command the entire process group/tree is terminated (SIGTERM, then \
SIGKILL after a grace period). The task is marked `killed` and a `<task-notification>` with the stopped status is \
sent to the conversation. Calling it on a task that already finished returns a hint and changes nothing. Fork subagents cannot use this tool: it is inherited only because a fork shares the parent's tool array for prompt caching, and calling it from a fork is rejected.";

/// Stop the operating-system process tree / process group of a Bash task (`task.pid`).
///
/// Unix: sends `SIGTERM` to the process group (`killpg`, falling back to `kill` on the leader),
/// polls up to 2 seconds for non-zombie members of the group to exit, then escalates to
/// `SIGKILL`. Windows: `taskkill /PID <pid> /T /F`. Does not touch the task registry — callers
/// should also call `TaskRegistry::kill`. Returns a short human-readable summary of what was done.
pub(crate) async fn stop_bash_task_process(task: &TaskState) -> String {
    let Some(pid) = task.pid else {
        return "no pid recorded for this background command".to_string();
    };
    if pid == 0 || pid > i32::MAX as u32 {
        return format!("invalid pid {pid}");
    }
    stop_process_tree_by_pid(pid).await
}

#[cfg(unix)]
async fn stop_process_tree_by_pid(pid: u32) -> String {
    use nix::sys::signal::{Signal, kill, killpg};
    use nix::unistd::Pid;

    let pgid = Pid::from_raw(pid as i32);
    let leader = Pid::from_raw(pid as i32);
    if killpg(pgid, Signal::SIGTERM).is_err() {
        let _ = kill(leader, Signal::SIGTERM);
    }

    let deadline = tokio::time::Instant::now() + Duration::from_millis(2_000);
    while tokio::time::Instant::now() < deadline {
        if !process_group_alive(pgid) {
            return format!("SIGTERM sent to process group {pid}; all processes exited within grace period");
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    if killpg(pgid, Signal::SIGKILL).is_err() {
        let _ = kill(leader, Signal::SIGKILL);
    }
    format!("SIGTERM grace period (2s) elapsed; SIGKILL sent to process group {pid}")
}

/// Whether any live (non-zombie) process remains in process group `pgid`.
#[cfg(target_os = "linux")]
fn process_group_alive(pgid: nix::unistd::Pid) -> bool {
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return nix::sys::signal::killpg(pgid, None).is_ok();
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else { continue };
        if name_str.parse::<u32>().is_err() {
            continue;
        }
        let Ok(stat) = std::fs::read_to_string(entry.path().join("stat")) else { continue };
        // Format: `pid (comm) state ppid pgrp ...`; `comm` may contain spaces or `)`.
        let Some(close) = stat.rfind(')') else { continue };
        let mut fields = stat[close + 1..].split_whitespace();
        let state = fields.next().unwrap_or("");
        let _ppid = fields.next();
        let pgrp = fields.next().and_then(|s| s.parse::<i32>().ok()).unwrap_or(-1);
        if pgrp == pgid.as_raw() && state != "Z" && state != "X" {
            return true;
        }
    }
    false
}

#[cfg(all(unix, not(target_os = "linux")))]
fn process_group_alive(pgid: nix::unistd::Pid) -> bool {
    nix::sys::signal::killpg(pgid, None).is_ok()
}

#[cfg(windows)]
async fn stop_process_tree_by_pid(pid: u32) -> String {
    let result = tokio::process::Command::new("taskkill")
        .args(["/PID", &pid.to_string(), "/T", "/F"])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .await;
    match result {
        Ok(status) if status.success() => format!("taskkill /PID {pid} /T /F succeeded"),
        Ok(status) => format!("taskkill /PID {pid} /T /F exited with {status} (process may already have exited)"),
        Err(err) => format!("failed to run taskkill for pid {pid}: {err}"),
    }
}

#[cfg(not(any(unix, windows)))]
async fn stop_process_tree_by_pid(pid: u32) -> String {
    format!("process group termination is unsupported on this platform (pid {pid})")
}

/// Input schema for the `task_stop` tool.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct TaskStopInput {
    /// Task id / agent id of the background task to stop.
    pub task_id: String,
}

fn parse_task_id(input: &Value) -> Result<String, String> {
    match input.get("task_id") {
        Some(Value::String(id)) if !id.trim().is_empty() => Ok(id.trim().to_string()),
        Some(Value::String(_)) => Err("task_stop: `task_id` must not be empty".to_string()),
        Some(_) => Err("task_stop: `task_id` must be a string".to_string()),
        None => Err("task_stop: `task_id` is required".to_string()),
    }
}

fn registry(ctx: &ToolContext) -> Result<&TaskRegistry, ToolError> {
    ctx.tasks
        .as_deref()
        .ok_or_else(|| ToolError::new("task_stop: task registry is not available"))
}

/// Whether the calling agent is the root/main agent (same rule as `send_message` /
/// `update_plan`). Fork children inherit the parent's exact tool array, so the tool must
/// reject them in code instead of relying on the prompt.
fn caller_is_main(ctx: &ToolContext) -> bool {
    let depth = ctx
        .parent_agent
        .as_ref()
        .map(|parent| parent.agent_depth)
        .unwrap_or(0);
    let caller_ok = ctx
        .caller_id
        .as_deref()
        .map(str::trim)
        .is_none_or(|id| id.is_empty() || id == "main");
    depth == 0 && caller_ok
}

/// The `task_stop` tool.
#[derive(Debug, Default, Clone)]
pub struct TaskStopTool;

impl TaskStopTool {
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl Tool for TaskStopTool {
    fn name(&self) -> &str {
        TOOL_TASK_STOP
    }

    fn description(&self) -> &str {
        TASK_STOP_DESCRIPTION
    }

    fn input_schema(&self) -> Value {
        input_schema_for::<TaskStopInput>()
    }

    fn is_read_only(&self, _input: &Value) -> bool {
        false
    }

    fn is_concurrency_safe(&self, _input: &Value) -> bool {
        true
    }

    fn validate_input(&self, input: &Value, _ctx: &ToolContext) -> Result<(), String> {
        parse_task_id(input).map(|_| ())
    }

    async fn call(&self, input: Value, ctx: &ToolContext) -> Result<ToolResult, ToolError> {
        let task_id = parse_task_id(&input).map_err(ToolError::new)?;
        if !caller_is_main(ctx) {
            return Err(ToolError::new(
                "task_stop: only the main agent can stop background tasks",
            ));
        }
        let registry = registry(ctx)?;
        let Some(task) = registry.get(&task_id) else {
            return Err(ToolError::new(format!("task_stop: unknown task id `{task_id}`")));
        };
        if task.status.is_terminal() {
            let status = task.status.as_str();
            return Ok(
                ToolResult::ok(format!("Task {task_id} is already {status}; nothing to stop."))
                    .with_summary(format!("task {task_id} already {status}")),
            );
        }

        if task.kind == TaskKind::Bash {
            // Set the shared cancel flag before signaling so the monitor task never records a
            // signal-induced non-zero exit as `Failed` while we are terminating the group.
            if let Some(flag) = &task.cancel_flag {
                flag.store(true, Ordering::SeqCst);
            }
            let detail = stop_bash_task_process(&task).await;
            // Either this call or the monitor task (observing child exit after cancel_flag was
            // set) performs the Killed transition; both converge on a single kill notification.
            let _ = registry.kill(&task_id);
            let current = registry.get(&task_id).unwrap_or_else(|| task.clone());
            if current.status == crate::tasks::TaskStatus::Killed {
                let exit_info = match current.exit_code.or(task.exit_code) {
                    Some(code) => format!("exit code {code} ({detail})"),
                    None => format!("terminated by signal (status: killed) ({detail})"),
                };
                let content = format!(
                    "Stopped background command {task_id} (\"{}\").\npid: {}\nstatus: {}\nexit info: {exit_info}",
                    current.description,
                    current
                        .pid
                        .map(|p| p.to_string())
                        .unwrap_or_else(|| "unknown".to_string()),
                    current.status.as_str(),
                );
                return Ok(ToolResult::ok(content).with_summary(format!("task {task_id} → killed")));
            }
            let status = current.status.as_str();
            return Ok(ToolResult::ok(format!(
                "Task {task_id} is already {status}; nothing to stop. Process group signal result: {detail}."
            ))
            .with_summary(format!("task {task_id} already {status}")));
        }

        // Atomically flips status to Killed, sets the cancel flag and enqueues the single
        // "was stopped" notification (unless one was already sent).
        match registry.kill(&task_id) {
            Some(stopped) => {
                let summary = format!("task {} → killed", stopped.id);
                Ok(ToolResult::ok(format!(
                    "Stopped task {task_id} (Agent \"{}\" was stopped).",
                    stopped.description
                ))
                .with_summary(summary))
            }
            None => {
                let status = registry
                    .get(&task_id)
                    .map(|task| task.status.as_str().to_string())
                    .unwrap_or_else(|| "already finished".to_string());
                Ok(
                    ToolResult::ok(format!("Task {task_id} is already {status}; nothing to stop."))
                        .with_summary(format!("task {task_id} already {status}")),
                )
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tasks::{TaskState, TaskStatus};
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    fn ctx_with_registry() -> (ToolContext, Arc<TaskRegistry>) {
        let registry = Arc::new(TaskRegistry::new());
        let ctx = ToolContext {
            caller_id: None,
            session_id: None,
            project_id: None,
            cwd: PathBuf::from("."),
            bash_timeout_ms: 1_000,
            max_result_size_chars: 30_000,
            tool_output_dir: std::env::temp_dir(),
            parent_agent: None,
            parent_tool_use_id: None,
            subagent_event_tx: None,
            skills: None,
            tasks: Some(Arc::clone(&registry)),
            tools: None,
            traffic: None,
        };
        (ctx, registry)
    }

    fn running_task(id: &str, description: &str, flag: Arc<AtomicBool>) -> TaskState {
        let mut task = TaskState::new_agent(
            id,
            description,
            "general-purpose",
            "test-model",
            PathBuf::from(format!("/tmp/agents/{id}.jsonl")),
        );
        task.status = TaskStatus::Running;
        task.cancel_flag = Some(flag);
        task
    }

    #[test]
    fn schema_and_flags() {
        let tool = TaskStopTool::new();
        let input = serde_json::json!({});
        assert_eq!(tool.name(), "task_stop");
        assert!(!tool.is_read_only(&input));
        assert!(tool.is_concurrency_safe(&input));
        assert_eq!(tool.input_schema()["required"], serde_json::json!(["task_id"]));
    }

    #[tokio::test]
    async fn stop_kills_running_task_sets_cancel_flag_and_notifies_once() {
        let tool = TaskStopTool::new();
        let (ctx, registry) = ctx_with_registry();
        let flag = Arc::new(AtomicBool::new(false));
        registry.register(running_task("a1", "slow job", Arc::clone(&flag)));

        let result = tool.call(serde_json::json!({"task_id": "a1"}), &ctx).await.unwrap();
        assert!(!result.is_error);
        assert!(result.content.contains("Stopped task a1"), "{}", result.content);
        assert!(result.content.contains("Agent \"slow job\" was stopped"), "{}", result.content);
        assert!(flag.load(Ordering::SeqCst), "cancel flag must be set by task_stop");

        let state = registry.get("a1").unwrap();
        assert_eq!(state.status, TaskStatus::Killed);
        assert!(state.notified);
        assert!(state.end_time.is_some());
        let notifications = registry.drain_notifications();
        assert_eq!(notifications.len(), 1);
        assert!(notifications[0].contains("<status>killed</status>"), "{}", notifications[0]);
        assert!(notifications[0].contains("<summary>Agent \"slow job\" was stopped</summary>"), "{}", notifications[0]);

        // A second stop (or the runner finishing later) never notifies again.
        let again = tool.call(serde_json::json!({"task_id": "a1"}), &ctx).await.unwrap();
        assert!(again.content.contains("already killed; nothing to stop"), "{}", again.content);
        assert!(registry.complete("a1", "late").is_none());
        assert!(registry.drain_notifications().is_empty());
    }

    #[tokio::test]
    async fn stop_on_terminal_task_returns_hint_and_unknown_id_errors() {
        let tool = TaskStopTool::new();
        let (ctx, registry) = ctx_with_registry();
        let mut task = running_task("a2", "done job", Arc::new(AtomicBool::new(false)));
        task.status = TaskStatus::Completed;
        registry.register(task);

        let result = tool.call(serde_json::json!({"task_id": "a2"}), &ctx).await.unwrap();
        assert!(!result.is_error);
        assert_eq!(result.content, "Task a2 is already completed; nothing to stop.");
        assert!(registry.drain_notifications().is_empty(), "terminal task is not notified by stop");

        let err = tool.call(serde_json::json!({"task_id": "missing"}), &ctx).await.unwrap_err();
        assert!(err.message.contains("unknown task id `missing`"), "{}", err.message);

        let mut bare = ctx.clone();
        bare.tasks = None;
        let err = tool.call(serde_json::json!({"task_id": "a2"}), &bare).await.unwrap_err();
        assert!(err.message.contains("task registry is not available"), "{}", err.message);
    }

    #[cfg(unix)]
    fn pgrp_pids(pgid: i32) -> Vec<i32> {
        let mut out = Vec::new();
        let Ok(entries) = std::fs::read_dir("/proc") else { return out };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(pid) = name.to_str().and_then(|s| s.parse::<i32>().ok()) else { continue };
            let Ok(stat) = std::fs::read_to_string(entry.path().join("stat")) else { continue };
            let Some(close) = stat.rfind(')') else { continue };
            let mut fields = stat[close + 1..].split_whitespace();
            let state = fields.next().unwrap_or("");
            let _ppid = fields.next();
            let pgrp = fields.next().and_then(|s| s.parse::<i32>().ok()).unwrap_or(-1);
            if pgrp == pgid && state != "Z" && state != "X" {
                out.push(pid);
            }
        }
        out
    }

    #[tokio::test]
    #[cfg(unix)]
    async fn stop_bash_background_task_kills_whole_process_group() {
        use crate::tools::bash::BashTool;
        use nix::sys::signal::kill;
        use nix::unistd::Pid;

        struct StopTestCleanup {
            dir: std::path::PathBuf,
            tasks_dir: std::path::PathBuf,
            ids: Vec<String>,
        }
        impl Drop for StopTestCleanup {
            fn drop(&mut self) {
                for id in &self.ids {
                    let _ = std::fs::remove_file(self.tasks_dir.join(format!("{id}.log")));
                    let _ = std::fs::remove_file(self.tasks_dir.join(format!("{id}.json")));
                }
                let _ = std::fs::remove_dir_all(&self.dir);
            }
        }

        let _home = crate::config::test_support::IsolatedOxsyHome::new("taskstop").await;
        let dir = std::env::temp_dir().join(format!("oxsy-taskstop-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let (mut ctx, registry) = ctx_with_registry();
        ctx.cwd = dir.clone();
        ctx.session_id = Some("sess-stop-test".to_string());

        let result = BashTool::new()
            .call(
                serde_json::json!({
                    "command": "bash -c 'sleep 30 & sleep 30'",
                    "run_in_background": true,
                    "description": "sleeping process tree",
                }),
                &ctx,
            )
            .await
            .unwrap();
        assert!(!result.is_error, "{}", result.content);
        let task_id = result
            .content
            .lines()
            .find_map(|l| l.strip_prefix("task_id: "))
            .unwrap()
            .trim()
            .to_string();
        let _cleanup = StopTestCleanup {
            dir: dir.clone(),
            tasks_dir: crate::tasks::bash_tasks_dir(),
            ids: vec![task_id.clone()],
        };

        let state = registry.get(&task_id).unwrap();
        assert_eq!(state.kind, crate::tasks::TaskKind::Bash);
        let pid = state.pid.expect("pid recorded");
        let leader = Pid::from_raw(pid as i32);

        // Wait until all shell children have spawned inside the process group.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while pgrp_pids(pid as i32).len() < 2 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let members_before = pgrp_pids(pid as i32);
        assert!(members_before.len() >= 2, "expected multiple processes in group before stop, got {members_before:?}");
        assert!(kill(leader, None).is_ok(), "leader alive before stop");

        let tool = TaskStopTool::new();
        let stopped = tool
            .call(serde_json::json!({"task_id": task_id}), &ctx)
            .await
            .unwrap();
        assert!(!stopped.is_error, "{}", stopped.content);
        assert!(stopped.content.contains("Stopped background command"), "{}", stopped.content);
        assert!(stopped.content.contains("killed"), "{}", stopped.content);
        assert!(stopped.content.contains("exit info:"), "{}", stopped.content);

        let state_after = registry.get(&task_id).unwrap();
        assert_eq!(state_after.status, TaskStatus::Killed);
        assert!(state_after.end_time.is_some());
        assert!(state_after.notified);

        let notes = registry.drain_notifications();
        assert_eq!(notes.len(), 1, "one kill notification");
        assert!(notes[0].contains("<status>killed</status>"), "{}", notes[0]);
        assert!(notes[0].contains("Background command \"sleeping process tree\" was stopped"), "{}", notes[0]);

        // Leader is reaped by our monitor (`kill(pid, 0)` fails with ESRCH) and no live group members remain.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        loop {
            let leader_gone = kill(leader, None).is_err();
            let remaining = pgrp_pids(pid as i32);
            if leader_gone && remaining.is_empty() {
                break;
            }
            assert!(tokio::time::Instant::now() < deadline, "process group still alive: leader_gone={leader_gone} remaining={remaining:?}");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        // Stopping again reports already stopped without a second notification.
        let again = tool.call(serde_json::json!({"task_id": task_id}), &ctx).await.unwrap();
        assert!(again.content.contains("already killed; nothing to stop"), "{}", again.content);
        assert!(registry.drain_notifications().is_empty());
    }

    #[tokio::test]
    async fn fork_child_caller_cannot_stop_tasks() {
        let tool = TaskStopTool::new();
        let (mut ctx, registry) = ctx_with_registry();
        let flag = Arc::new(AtomicBool::new(false));
        registry.register(running_task("a-fork-stop", "victim job", Arc::clone(&flag)));
        ctx.caller_id = Some("aforkchild".to_string());

        let err = tool
            .call(serde_json::json!({"task_id": "a-fork-stop"}), &ctx)
            .await
            .unwrap_err();
        assert!(err.message.contains("only the main agent"), "{}", err.message);
        assert!(!flag.load(Ordering::SeqCst), "cancel flag must stay untouched");
        assert_eq!(registry.get("a-fork-stop").unwrap().status, TaskStatus::Running);
        assert!(registry.drain_notifications().is_empty());
    }
}
