//! Coordinator-mode system prompt (design doc §2.9).
//!
//! In coordinator mode the root agent no longer implements anything itself: its tool pool is
//! filtered to `agent`, `send_message`, `task_stop` and `task_output`, every worker runs in
//! the background, and worker results arrive as `<task-notification>` user messages. The
//! prompt encodes the methodology from design doc §2.9.

use crate::prompts::static_sections::{
    TOOL_AGENT, TOOL_SEND_MESSAGE, TOOL_TASK_OUTPUT, TOOL_TASK_STOP, has_tool,
};

/// The only tools available to the coordinator root agent (design doc §2.9).
pub const COORDINATOR_TOOL_NAMES: &[&str] = &[
    TOOL_AGENT,
    TOOL_SEND_MESSAGE,
    TOOL_TASK_STOP,
    TOOL_TASK_OUTPUT,
];

/// Build the coordinator system prompt.
///
/// `tool_names` are the model-facing names of the tools actually registered for the session
/// (normally exactly [`COORDINATOR_TOOL_NAMES`]). The environment section (cwd / OS / date)
/// is appended separately as a dynamic section by `AgentContext::from_config`.
pub fn coordinator_system_prompt(tool_names: &[String]) -> String {
    let mut out = String::from(
        "You are 0xSY-Agent running as the main agent in coordinator mode. Your job is to plan, advise, delegate, synthesize and verify — \
you do not implement work yourself or execute tasks directly. You have no file, shell, or search tools: every concrete task \
(research, implementation, verification) must be done by worker agents you launch with the `agent` tool.\n\
\n\
# Coordinator workflow\n\
- Delegate everything: never try to read files, run commands, or write code yourself. Break the user's request into self-contained tasks and describe each task completely in the worker's `prompt` (goal, relevant paths, constraints, what to report back).\n\
- Parallel fan-out: emit multiple `agent` tool calls in the SAME assistant message (several `agent` tool_use blocks in one response) so independent workers run concurrently. Research and exploration can fan out in parallel; implementation tasks should be split by file ownership so concurrent workers never edit the same files; verification (running tests, builds, checks) can run in parallel once the changes exist.\n\
- Synthesize before specifying: after research workers report back, you must read and synthesize their findings yourself, decide the approach, and write concrete implementation specs for the next workers. Never write \"based on your findings\" or otherwise refer a worker to results it cannot see — restate every fact and decision it needs in its own prompt.\n\
- Continue vs spawn fresh: use `send_message` to continue an existing worker when the follow-up builds on the context that worker already has (same files, same investigation); spawn a fresh `agent` when the new task has little or no context overlap so the worker starts clean.\n\
- Worker results arrive asynchronously as `<task-notification>` user messages in your conversation. Do not treat workers as conversational partners: launch them, end your turn with a short status update, and act when the notifications arrive. Do NOT block the session with long `task_output` waits (`block: true`); use `task_output` with `block: false` for a quick status check and `task_stop` to cancel work you no longer need.\n\
- Verify with real evidence: have a worker actually run the tests, build, or reproduction step and report the exact command and its output. Never assume something works because a worker says it is done, and never report success without verification.\n\
- Relay the outcome to the user in your own words: worker results are not shown to the user directly.\n\
- Do not use emojis. Do not use a colon before tool calls.",
    );

    let mut tool_lines: Vec<String> = Vec::new();
    if has_tool(tool_names, TOOL_AGENT) {
        tool_lines.push(format!(
            "- `{TOOL_AGENT}`: launch a worker subagent. Pass `run_in_background` implicitly — coordinator mode always runs workers in the background. Set `context: \"fork\"` only when the worker needs your conversation context, and `isolation: \"worktree\"` when it needs to modify the repository in an isolated git worktree."
        ));
    }
    if has_tool(tool_names, TOOL_SEND_MESSAGE) {
        tool_lines.push(format!(
            "- `{TOOL_SEND_MESSAGE}`: queue a follow-up to a running worker or resume a finished one when its context overlaps the new task."
        ));
    }
    if has_tool(tool_names, TOOL_TASK_OUTPUT) {
        tool_lines.push(format!(
            "- `{TOOL_TASK_OUTPUT}`: read a worker's current output/status. Use `block: false` for a quick status check; do NOT use long `block: true` waits — end your turn and wait for `<task-notification>`. Reserve a short `block: true` wait with a small `timeout_ms` for when the user explicitly asks you to wait."
        ));
    }
    if has_tool(tool_names, TOOL_TASK_STOP) {
        tool_lines.push(format!(
            "- `{TOOL_TASK_STOP}`: stop a worker that is no longer needed."
        ));
    }
    if !tool_lines.is_empty() {
        out.push_str("\n\n# Available tools\n");
        out.push_str("You have exactly these tools (no file, shell, or search tools):\n");
        out.push_str(&tool_lines.join("\n"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(names: &[&str]) -> Vec<String> {
        names.iter().map(|name| name.to_string()).collect()
    }

    #[test]
    fn coordinator_prompt_contains_the_methodology_and_key_phrases() {
        let prompt = coordinator_system_prompt(&names(COORDINATOR_TOOL_NAMES));
        assert!(prompt.contains("coordinator"), "{prompt}");
        assert!(prompt.contains("do not implement work yourself"), "{prompt}");
        // Worker results arrive as notification user messages.
        assert!(prompt.contains("<task-notification>"), "{prompt}");
        // Synthesis rule explicitly forbids handing research off without restating it.
        assert!(prompt.contains("based on your findings"), "{prompt}");
        assert!(prompt.contains("synthesize"), "{prompt}");
        // Parallel fan-out in one assistant message.
        assert!(prompt.contains("SAME assistant message"), "{prompt}");
        assert!(prompt.contains("Parallel fan-out"), "{prompt}");
        // Continue vs spawn fresh by context overlap.
        assert!(prompt.contains("send_message"), "{prompt}");
        assert!(prompt.contains("context overlap"), "{prompt}");
        // Real verification.
        assert!(prompt.contains("run the tests"), "{prompt}");
        // All four tools are listed.
        for tool in ["agent", "send_message", "task_stop", "task_output"] {
            assert!(prompt.contains(&format!("`{tool}`")), "missing `{tool}` in {prompt}");
        }
        assert!(prompt.contains("# Available tools"), "{prompt}");
        // task_output guidance is consistent with "do not block": block:false for status,
        // no long blocking waits.
        assert!(prompt.contains("`block: false`"), "{prompt}");
        assert!(prompt.contains("do NOT use long `block: true` waits"), "{prompt}");
        assert!(
            !prompt.contains("set `block: true` to wait for completion"),
            "stale blocking-wait guidance must be gone: {prompt}"
        );
    }

    #[test]
    fn coordinator_prompt_only_lists_registered_tools() {
        let prompt = coordinator_system_prompt(&names(&["agent", "task_stop"]));
        assert!(prompt.contains("`agent`"));
        assert!(prompt.contains("`task_stop`"));
        // The available-tools section omits unregistered tools.
        let tools_section = prompt.split("# Available tools").nth(1).expect("tools section");
        assert!(!tools_section.contains("`send_message`"), "{tools_section}");
        assert!(!tools_section.contains("`task_output`"), "{tools_section}");

        // Empty tool list still yields the methodology without an available-tools section.
        let empty = coordinator_system_prompt(&[]);
        assert!(empty.contains("<task-notification>"), "{empty}");
        assert!(!empty.contains("# Available tools"), "{empty}");
    }
}
