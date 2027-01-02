//! Subagents: definitions, registry, and the synchronous + asynchronous runtime (design doc
//! §2, §3.9, §8.3).
//!
//! * [`definition`] — [`AgentDefinition`] and markdown frontmatter parsing;
//! * [`registry`] — [`AgentRegistry`]: built-in agents merged with `~/.0xsy/agents/*.md`
//!   (user) and `<cwd>/.0xsy/agents/*.md` (project), later layers overriding earlier ones;
//! * [`runtime`] — [`derive_child_context`], [`run_subagent`] (sync) and
//!   [`launch_async_subagent`] / [`resume_async_subagent`] (background): fresh or forked
//!   context, filtered tool pool without `agent`, shared permissions/hooks, transcript
//!   persistence;
//! * [`worktree`] — git worktree isolation for subagents (create / keep / clean up).

pub mod definition;
pub mod registry;
pub mod runtime;
pub mod worktree;

#[cfg(test)]
pub(crate) mod testing;

pub use definition::{
    AgentDefinition, AgentToolSet, SubagentContextMode, WORKTREE_ISOLATION, load_agent_file,
    parse_agent_markdown,
};
pub use registry::{
    AgentRegistry, COMMANDER_AGENT, EXPLORE_AGENT, GENERAL_PURPOSE_AGENT, builtin_agents,
};
pub use runtime::{
    AsyncAgentLaunch, DEFAULT_SUBAGENT_MAX_TURNS, FORK_PLACEHOLDER_TOOL_RESULT, ParentAgentState,
    SUBAGENT_DISALLOWED_TOOLS, SubagentOptions, SubagentOutcome, build_fork_messages,
    default_transcript_dir, derive_child_context, derive_child_context_for_run,
    derive_child_context_with_model, derive_child_context_with_options, filter_tools_for_agent,
    filter_tools_for_agent_with_allowlist, fork_directive, launch_async_subagent, new_agent_id,
    resolve_context_mode, resolve_isolation, resolve_subagent_max_turns,
    resume_async_subagent, run_subagent,
};
pub use worktree::{
    WORKTREE_BRANCH_PREFIX, WORKTREE_DIR_NAME, WorktreeFinalize, WorktreeIsolation,
    create_worktree, default_worktree_base_dir, finalize_worktree, git_toplevel, remove_worktree,
    worktree_branch_for, worktree_has_changes,
};
