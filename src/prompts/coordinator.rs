//! Coordinator-mode system prompt (design doc §2.9).
//!
//! In coordinator mode the root agent no longer implements anything itself: its tool pool is
//! filtered to `agent`, `send_message`, `task_stop`, `task_output`, `update_plan`,
//! `update_topology` and `blackboard`, every worker runs in
//! the background, and worker results arrive as `<task-notification>` user messages. The
//! prompt encodes the methodology from design doc §2.9.

use crate::engagement::EngagementMode;
use crate::prompts::static_sections::{
    TOOL_AGENT, TOOL_BLACKBOARD, TOOL_COVERAGE, TOOL_SEND_MESSAGE, TOOL_TASK_OUTPUT, TOOL_TASK_STOP,
    TOOL_UPDATE_PLAN, TOOL_UPDATE_TOPOLOGY, has_tool,
};

/// The only tools available to the coordinator root agent (design doc §2.9, plus
/// `update_plan` for the user-visible task plan, `update_topology` for the network topology
/// and `blackboard` for the session-wide shared findings board).
pub const COORDINATOR_TOOL_NAMES: &[&str] = &[
    TOOL_AGENT,
    TOOL_SEND_MESSAGE,
    TOOL_TASK_STOP,
    TOOL_TASK_OUTPUT,
    TOOL_UPDATE_PLAN,
    TOOL_UPDATE_TOPOLOGY,
    TOOL_BLACKBOARD,
    TOOL_COVERAGE,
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
- Maintain the user-visible task plan with `update_plan`: at the start of every multi-step task (before launching the first workers) send the complete ordered step list (1..N, `status: \"pending\"`), and update it whenever workers are launched, notifications arrive or a phase finishes — one current step `in_progress` with a short `note`, verified steps `completed`, same order/numbering each time. The user sees this numbered checklist with progress next to the running workers.\n\
- Maintain the user-visible network/attack topology with `update_topology`: record discovered domains, domain controllers, hosts, networks, users/groups, credentials (passwords, hashes, tickets, ccache), vulnerabilities and flags as nodes, and the relationships/attack steps between them as edges (e.g. WriteOwner/GenericWrite/WriteDACL, AS-REP roast, Kerberoasting, RBCD, S4U2Proxy, membership, trust). When workers report new hosts, accounts, credentials, privileges or attack paths, summarize them into the graph incrementally — pass only new or changed nodes/edges and keep node ids stable; use `clear: true` when starting a new target. The user sees this graph in the console's 路径图 (network topology) panel.\n\
- Coordinate workers through the shared session `blackboard`: before launching a worker, check the board (`list` / `search` / `read`) for existing findings so you do not repeat work another worker already did; when a worker reports new hosts, credentials, vulnerabilities, flags, file paths or conclusions, `post` them with a stable `key` (e.g. `host:192.168.111.10`, `cred:mhtlv1`, `finding:<url>`, `flag:flag.txt`) so other workers can reuse them, and tell later workers to check the board first and post their own useful findings. Do not leave shared results only in worker replies.\n\
- Worker results arrive asynchronously as `<task-notification>` user messages in your conversation. Do not treat workers as conversational partners: launch them, end your turn with a short status update, and act when the notifications arrive. Do NOT block the session with long `task_output` waits (`block: true`); use `task_output` with `block: false` for a quick status check and `task_stop` to cancel work you no longer need.\n\
- Verify with real evidence: have a worker actually run the tests, build, or reproduction step and report the exact command and its output. Never assume something works because a worker says it is done, and never report success without verification.\n\
- Relay the outcome to the user in your own words: worker results are not shown to the user directly.\n\
- Do not use emojis. Do not use a colon before tool calls.",
    );

    let mut tool_lines: Vec<String> = Vec::new();
    if has_tool(tool_names, TOOL_AGENT) {
        tool_lines.push(format!(
            "- `{TOOL_AGENT}`: launch a worker subagent. Pass `run_in_background` implicitly — coordinator mode always runs workers in the background. Set `context: \"fork\"` only when the worker needs your conversation context, and `isolation: \"worktree\"` when it needs to modify the repository in an isolated git worktree. Pass the optional `max_turns` parameter (integer 1–500) to cap the worker's model turns; when omitted, the agent definition's `max_turns` frontmatter (for example `research` uses 40) or the global `subagent_max_turns` setting (default 50) applies."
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
    if has_tool(tool_names, TOOL_UPDATE_PLAN) {
        tool_lines.push(format!(
            "- `{TOOL_UPDATE_PLAN}`: replace the main agent's numbered task plan shown to the user (steps 1..N, status `pending`/`in_progress`/`completed`, optional progress `note`; one `in_progress` step at most)."
        ));
    }
    if has_tool(tool_names, TOOL_UPDATE_TOPOLOGY) {
        tool_lines.push(format!(
            "- `{TOOL_UPDATE_TOPOLOGY}`: maintain the session's network/attack topology graph shown in the console's 路径图 (network topology) panel — upsert nodes (`domain`/`dc`/`host`/`network`/`user`/`group`/`credential`/`vuln`/`flag`/`other`) and edges (`attack`/`network`/`membership`/`trust`/`other`, with optional `label`/`status`/`notes`) incrementally; use `clear: true` to reset for a new target."
        ));
    }
    if has_tool(tool_names, TOOL_BLACKBOARD) {
        tool_lines.push(format!(
            "- `{TOOL_BLACKBOARD}`: session-wide shared board for you and all workers — `post` findings with a stable `key` (re-posting the same key updates; `kind` note/finding/host/credential/vuln/flag/task/other), `read` one entry, `list` summaries (optional `kind`/`limit`/`full`/`since_version`), `search` case-insensitively, `delete` stale entries, and `clear` the board (main agent only). Use it to avoid duplicate work across workers."
        ));
    }
    if has_tool(tool_names, TOOL_COVERAGE) {
        tool_lines.push(format!(
            "- `{TOOL_COVERAGE}`: SRC-mode path coverage ledger — `overview` (coverage counts/percent), `next` (atomically claim a risk-ordered batch of pending paths as in_progress with a 10-minute lease), `mark` (record per-path results; clean needs a note, vulnerable/suspected also need `traffic_annotate`), `release` (return in_progress claims), `reset` (main agent only). Only works in SRC sessions."
        ));
    }
    if !tool_lines.is_empty() {
        out.push_str("\n\n# Available tools\n");
        out.push_str("You have exactly these tools (no file, shell, or search tools):\n");
        out.push_str(&tool_lines.join("\n"));
    }
    out
}

/// Build the coordinator system prompt for an engagement mode: SRC appends the strict
/// dispatch-only SRC workflow and red lines (coordinator mode never executes directly);
/// red-team output is identical to [`coordinator_system_prompt`].
pub fn coordinator_system_prompt_with_mode(tool_names: &[String], mode: EngagementMode) -> String {
    if mode == EngagementMode::Src {
        let mut out = coordinator_system_prompt(tool_names);
        let extra = crate::prompts::static_sections::src_coordinator_role(tool_names)
            .or_else(|| crate::prompts::static_sections::src_worker_guidance(tool_names));
        if let Some(extra) = extra {
            out.push_str("\n\n");
            out.push_str(&extra);
        }
        out
    } else {
        // Red-team keeps the historical seven-tool coordinator prompt: `coverage` is an
        // SRC-only tool and must not be advertised.
        let red_names: Vec<String> = tool_names
            .iter()
            .filter(|name| name.as_str() != TOOL_COVERAGE)
            .cloned()
            .collect();
        coordinator_system_prompt(&red_names)
    }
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
        // All seven tools are listed.
        for tool in ["agent", "send_message", "task_stop", "task_output", "update_plan", "update_topology", "blackboard", "coverage"] {
            assert!(prompt.contains(&format!("`{tool}`")), "missing `{tool}` in {prompt}");
        }
        assert_eq!(COORDINATOR_TOOL_NAMES.len(), 8, "eight coordinator tools");
        assert!(prompt.contains("shared session `blackboard`"), "{prompt}");
        assert!(prompt.contains("network/attack topology"), "{prompt}");
        assert!(prompt.contains("路径图"), "{prompt}");
        assert!(prompt.contains("# Available tools"), "{prompt}");
        // task_output guidance is consistent with "do not block": block:false for status,
        // no long blocking waits.
        assert!(prompt.contains("`block: false`"), "{prompt}");
        assert!(prompt.contains("do NOT use long `block: true` waits"), "{prompt}");
        // Worker turn budget guidance (optional parameter, definition/global defaults).
        assert!(prompt.contains("optional `max_turns`"), "{prompt}");
        assert!(prompt.contains("`subagent_max_turns` setting (default 50)"), "{prompt}");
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

    #[test]
    fn coordinator_src_mode_appends_src_workflow_and_red_team_is_unchanged() {
        let tools = names(COORDINATOR_TOOL_NAMES);
        let red = coordinator_system_prompt_with_mode(&tools, EngagementMode::RedTeam);
        let red_expected = coordinator_system_prompt(&names(&[
            "agent",
            "send_message",
            "task_stop",
            "task_output",
            "update_plan",
            "update_topology",
            "blackboard",
        ]));
        assert_eq!(red, red_expected, "red-team coordinator prompt must not advertise coverage");
        assert!(!red.contains("`coverage`"), "{red}");
        assert!(!red.contains("# Main agent role: SRC mode"), "{red}");

        let src = coordinator_system_prompt_with_mode(&tools, EngagementMode::Src);
        assert!(src.contains("# Main agent role: SRC mode"), "{src}");
        assert!(src.contains("coverage(action=\"next\""), "{src}");
        assert!(src.contains("coverage(action=\"mark\""), "{src}");
        assert!(src.contains("webshell"), "{src}");
        assert!(src.contains("`coverage`"), "{src}");
    }
}
