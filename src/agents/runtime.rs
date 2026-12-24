//! Subagent runtime: synchronous and asynchronous (background) subagents (design doc
//! §2.3–§2.5, §2.6, §2.7, §3.9, §8.3).
//!
//! A subagent runs the same [`run_agent_loop`] as the main agent, but on a *derived* context:
//!
//! * **fresh conversation** — the child history starts with the single user `prompt`; the
//!   parent's messages are never inherited;
//! * **own system prompt** — the agent definition's `system_prompt`, subagent notes (absolute
//!   paths, concise report, no emoji) and an environment section (cwd / OS / date / model);
//! * **filtered tool pool** — the parent registry filtered by the definition's `tools` /
//!   `disallowed_tools`, with the `agent` tool always removed to prevent recursion;
//! * **shared policy** — permission checker, prompter and hooks are shared (`Arc` clones);
//! * **user context** — inherits the parent's CLAUDE.md, unless `omit_claude_md` is set (then
//!   only the date is kept);
//! * **nesting depth** — `agent_depth = parent + 1`; the `agent` tool rejects depth >= 1.
//!
//! The child's transcript (messages as JSONL) and metadata (`.json`) are persisted under
//! `~/.0xsy/agents/` (or a temp directory when no home directory is available).
//!
//! **Background agents** ([`launch_async_subagent`]) register a [`TaskState`] in the shared
//! [`TaskRegistry`], attach a cancel flag and an inbox to the child context, and run the same
//! loop on a `tokio::spawn` task. When the loop ends the task is transitioned to its terminal
//! status (atomically emitting one `<task-notification>` through the registry). A stopped
//! agent can be resumed in the background from its transcript with
//! [`resume_async_subagent`] (`send_message` to a terminal task).

use crate::agents::definition::{AgentDefinition, AgentToolSet, SubagentContextMode};
use crate::agents::registry::AgentRegistry;
use crate::agents::worktree::{
    WorktreeFinalize, WorktreeIsolation, create_worktree, default_worktree_base_dir,
    finalize_worktree,
};
use crate::config::oxsy_home_dir;
use crate::context::attachments::AttachmentCollector;
use crate::context::compact::CompactSettings;
use crate::context::system_context::is_git_repo;
use crate::context::user_context::UserContext;
use crate::core::agent_loop::{AgentLoopError, CANCELLED_ERROR_MESSAGE, run_agent_loop};
use crate::core::context::AgentContext;
use crate::core::events::{AgentEvent, TurnDone, UsageTotals};
use crate::hooks::HookRunner;
use crate::permissions::{PermissionChecker, PermissionPrompter};
use crate::prompts::{self, EnvInfo, SystemPrompt};
use crate::providers::{LlmFactory, LlmProvider};
use crate::skills::SkillRegistry;
use crate::tasks::{TaskRegistry, TaskState, TaskStatus};
use crate::tools::contract::ToolContext;
use crate::tools::registry::ToolRegistry;
use anthropic::types::messages::{
    ContentBlockParam, MessageContentParam, MessageParam, ToolResultBlockParam,
};
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;
use tokio::sync::mpsc;

/// Default maximum number of model turns for a subagent whose definition sets no limit.
pub const DEFAULT_SUBAGENT_MAX_TURNS: u32 = 50;
/// Directory name under `~/.0xsy` (or the temp dir) holding subagent transcripts.
pub const TRANSCRIPT_DIR_NAME: &str = "agents";
/// Maximum characters of the prompt kept in the metadata file.
const PROMPT_PREVIEW_CHARS: usize = 200;

/// Snapshot of everything a subagent needs to derive its child context from the parent.
///
/// Built from an [`AgentContext`] by [`ParentAgentState::from_context`] and carried inside
/// [`ToolContext::parent_agent`] so the `agent` tool can reach the parent at call time.
pub struct ParentAgentState {
    pub model: String,
    /// Reasoning effort inherited by derived child contexts.
    pub reasoning_effort: Option<String>,
    pub tools: Arc<ToolRegistry>,
    pub llm: Arc<dyn LlmProvider>,
    pub llm_factory: Option<LlmFactory>,
    pub cwd: PathBuf,
    pub tool_ctx: ToolContext,
    pub user_context: UserContext,
    pub compact: CompactSettings,
    pub permissions: Arc<PermissionChecker>,
    pub prompter: Arc<dyn PermissionPrompter>,
    pub hooks: Arc<HookRunner>,
    pub agents: Arc<AgentRegistry>,
    pub skills: Arc<SkillRegistry>,
    pub skill_listing_char_budget: usize,
    pub agent_depth: u32,
    /// Background task registry shared with the child and the task tools.
    pub tasks: Arc<TaskRegistry>,
    /// Maximum time (ms) the main loop waits for running background tasks at `end_turn`.
    pub async_task_wait_timeout_ms: u64,
    /// Whether the `agent` tool launches subagents in the background by default.
    pub agent_background_default: bool,
    /// Whether the main loop waits for background tasks at `end_turn`.
    pub wait_background_on_end: bool,
    /// Parent session id (child contexts are never persisted as main sessions, but keep the
    /// fields populated for consistency).
    pub session_id: String,
    /// Parent session directory.
    pub session_dir: PathBuf,
    /// Snapshot of the parent's conversation history at the time the tool call executes
    /// (fork subagents clone it as their initial conversation prefix).
    pub messages: Vec<MessageParam>,
    /// Snapshot of the parent's segmented system prompt (fork subagents reuse it
    /// byte-for-byte to share the prompt-cache prefix).
    pub system_prompt: SystemPrompt,
    /// Whether the parent runs in coordinator mode (forces every worker to launch async).
    pub coordinator_mode: bool,
}

impl ParentAgentState {
    /// Capture the parent state needed by [`derive_child_context`].
    pub fn from_context(ctx: &AgentContext) -> Self {
        let mut tool_ctx = ctx.tool_ctx.clone();
        // The base tool context never carries a parent handle (it is attached per call by
        // `AgentContext::execution_env`), so the snapshot cannot reference itself.
        tool_ctx.parent_agent = None;
        tool_ctx.parent_tool_use_id = None;
        tool_ctx.subagent_event_tx = None;
        tool_ctx.skills = Some(Arc::clone(&ctx.skills));
        tool_ctx.tasks = Some(Arc::clone(&ctx.tasks));
        tool_ctx.tools = Some(Arc::clone(&ctx.tools));
        Self {
            model: ctx.model.clone(),
            reasoning_effort: ctx.reasoning_effort.clone(),
            tools: Arc::clone(&ctx.tools),
            llm: Arc::clone(&ctx.llm),
            llm_factory: ctx.llm_factory.clone(),
            cwd: ctx.cwd.clone(),
            tool_ctx,
            user_context: ctx.user_context.clone(),
            compact: ctx.compact.clone(),
            permissions: Arc::clone(&ctx.permissions),
            prompter: Arc::clone(&ctx.prompter),
            hooks: Arc::clone(&ctx.hooks),
            agents: Arc::clone(&ctx.agents),
            skills: Arc::clone(&ctx.skills),
            skill_listing_char_budget: ctx.skill_listing_char_budget,
            agent_depth: ctx.agent_depth,
            tasks: Arc::clone(&ctx.tasks),
            async_task_wait_timeout_ms: ctx.async_task_wait_timeout_ms,
            agent_background_default: ctx.agent_background_default,
            wait_background_on_end: ctx.wait_background_on_end,
            session_id: ctx.session_id.clone(),
            session_dir: ctx.session_dir.clone(),
            messages: ctx.messages.clone(),
            system_prompt: ctx.system_prompt.clone(),
            coordinator_mode: ctx.coordinator_mode,
        }
    }
}

impl fmt::Debug for ParentAgentState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ParentAgentState")
            .field("model", &self.model)
            .field("tools", &self.tools.names())
            .field("cwd", &self.cwd)
            .field("agent_depth", &self.agent_depth)
            .finish_non_exhaustive()
    }
}

/// Options for one [`run_subagent`] invocation.
#[derive(Debug, Clone, Default)]
pub struct SubagentOptions {
    /// Short human-readable description of the delegated task (stored in metadata).
    pub description: String,
    /// Model override from the tool call; takes precedence over `definition.model`.
    pub model: Option<String>,
    /// Reasoning effort override from the tool call (`none`, `low`, `medium`, `high`,
    /// `xhigh`, `max`); takes precedence over `definition.effort`, which itself takes
    /// precedence over the parent's reasoning effort. Invalid values are ignored.
    pub effort: Option<String>,
    /// Explicit agent id (defaults to a fresh `a<uuid>`).
    pub agent_id: Option<String>,
    /// Directory for transcript + metadata files (`None` → `~/.0xsy/agents` or temp dir).
    pub transcript_dir: Option<PathBuf>,
    /// Extra tool allowlist applied on top of the agent definition's tool set (for example a
    /// fork skill's `allowed-tools`). `agent` and the task tools are still always removed.
    pub allowed_tools: Option<Vec<String>>,
    /// Context mode override from the tool call (`None` = `definition.context`).
    pub context: Option<SubagentContextMode>,
    /// Isolation override from the tool call (`None` = `definition.isolation`).
    pub isolation: Option<String>,
    /// Base directory for worktrees (`None` = `~/.0xsy/worktrees`); tests override it.
    pub worktree_base_dir: Option<PathBuf>,
    /// Parent `tool_use` id of the `agent` call (subagent runs forward their internal
    /// events tagged with it).
    pub parent_tool_use_id: Option<String>,
    /// Event channel of the parent run (subagent runs forward their internal events to it
    /// while the parent event receiver is still alive; sends fail silently once it is gone).
    pub subagent_event_tx: Option<mpsc::UnboundedSender<AgentEvent>>,
}

/// Result of a successful synchronous subagent run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubagentOutcome {
    pub agent_id: String,
    pub agent_type: String,
    /// Model actually used (after overrides, falling back to the parent model).
    pub model: String,
    /// Final assistant text (the last assistant turn's text).
    pub text: String,
    pub turns: u32,
    pub stop_reason: String,
    pub usage: UsageTotals,
    pub duration_ms: u64,
    /// Path of the persisted JSONL transcript, when writing succeeded.
    pub transcript_path: Option<PathBuf>,
    /// Kept worktree isolation (only when the child ran with `isolation: worktree` and left
    /// uncommitted changes; clean worktrees are removed and yield `None`).
    pub worktree: Option<WorktreeIsolation>,
}

/// Fixed placeholder `tool_result` content shared by every fork so the cached prefix is
/// byte-identical across forks (design doc §2.8).
pub const FORK_PLACEHOLDER_TOOL_RESULT: &str = "Fork started — processing in background";

/// Build the initial conversation for a fork subagent (design doc §2.8).
///
/// The parent history is cloned. When its last message is an assistant turn containing
/// `tool_use` blocks (the tool round that spawned the fork), one user message is appended
/// whose blocks are a placeholder `tool_result` for each of those `tool_use` ids (fixed
/// content [`FORK_PLACEHOLDER_TOOL_RESULT`], `is_error: false`) followed by a text block
/// carrying [`fork_directive`]. Otherwise (empty history or no pending `tool_use`) the
/// history is simply extended with a plain user message containing `prompt`.
pub fn build_fork_messages(parent_messages: &[MessageParam], prompt: &str) -> Vec<MessageParam> {
    let mut messages = parent_messages.to_vec();
    let tool_use_ids = last_assistant_tool_use_ids(parent_messages);
    if tool_use_ids.is_empty() {
        messages.push(MessageParam::user(prompt.to_string()));
        return messages;
    }
    let mut blocks: Vec<ContentBlockParam> = Vec::with_capacity(tool_use_ids.len() + 1);
    for id in tool_use_ids {
        blocks.push(ContentBlockParam::ToolResult(
            ToolResultBlockParam::new(id)
                .content(FORK_PLACEHOLDER_TOOL_RESULT)
                .is_error(false),
        ));
    }
    blocks.push(ContentBlockParam::text(fork_directive(prompt)));
    messages.push(MessageParam::user(MessageContentParam::Blocks(blocks)));
    messages
}

/// `tool_use` ids of the last message when it is an assistant message with pending tool
/// calls; empty otherwise.
fn last_assistant_tool_use_ids(messages: &[MessageParam]) -> Vec<String> {
    let Some(last) = messages.last() else { return Vec::new() };
    if last.kind() != "assistant" {
        return Vec::new();
    }
    match last.content().as_deref() {
        Some(MessageContentParam::Blocks(blocks)) => blocks
            .iter()
            .filter_map(|block| match block {
                ContentBlockParam::ToolUse(tool_use) => Some(tool_use.id.clone()),
                _ => None,
            })
            .collect(),
        _ => Vec::new(),
    }
}

/// Fork rules card prepended to the child's prompt (design doc §2.8): you are a fork, do not
/// spawn further agents, execute directly, and finish with a concise structured report.
pub fn fork_directive(prompt: &str) -> String {
    format!(
        "<fork-boilerplate>\n\
You are a forked subagent running in the background on a task delegated by the parent agent. Follow these rules:\n\
- Do not launch or delegate to further subagents (the `agent` tool is disabled for you).\n\
- Work directly with your tools and finish the task yourself; do not ask the user questions.\n\
- Keep your final reply concise and structured (at most about 500 words): start with `Scope:`, then report `Result:`, `Key files:`, `Files changed:`, and `Issues:` as applicable.\n\
</fork-boilerplate>\n\
\n\
{prompt}"
    )
}

/// Default directory for subagent transcripts: `~/.0xsy/agents`, or a temp directory when no
/// home directory can be determined.
pub fn default_transcript_dir() -> PathBuf {
    match oxsy_home_dir() {
        Some(home) => home.join(TRANSCRIPT_DIR_NAME),
        None => std::env::temp_dir().join("oxsy-agents"),
    }
}

/// Generate a fresh agent id (`a` prefix, like the design doc's `a=agent` convention).
pub fn new_agent_id() -> String {
    format!("a{}", uuid::Uuid::new_v4().simple())
}

/// Tools that subagents never receive: `agent` (anti-recursion) plus the task management
/// tools, which only operate on the parent's task registry.
pub const SUBAGENT_DISALLOWED_TOOLS: &[&str] = &[
    prompts::TOOL_AGENT,
    prompts::TOOL_TASK_OUTPUT,
    prompts::TOOL_TASK_STOP,
    prompts::TOOL_SEND_MESSAGE,
];

/// Filter the parent's tool registry for a subagent definition.
///
/// The `agent` tool and the task tools (`task_output`, `task_stop`, `send_message`) are
/// always removed (anti-recursion / parent-only), then `disallowed_tools` and the
/// definition's tool set are applied. Registration order is preserved so the tool array sent
/// to the model stays stable.
///
/// `tools: All` keeps every other tool, including MCP tools (`mcp__*`) and `tool_search` (and
/// deferred tools stay deferred until the child loads them with `tool_search`). An allowlist
/// keeps only the names it lists; a deferred tool that is named explicitly in the allowlist
/// is activated right away, since the child may not have `tool_search` to load it later.
pub fn filter_tools_for_agent(parent_tools: &ToolRegistry, def: &AgentDefinition) -> ToolRegistry {
    filter_tools_for_agent_with_allowlist(parent_tools, def, None)
}

/// [`filter_tools_for_agent`] with an optional extra tool allowlist (for example a fork
/// skill's `allowed-tools`). When `allowed_tools` is `Some`, a tool must satisfy both the
/// agent definition and the allowlist; an allowlist entry may be a bare tool name or
/// `name(...)` (the part before `(` is matched). `agent` and the task tools are always
/// removed, and an allowlisted deferred tool is activated right away.
pub fn filter_tools_for_agent_with_allowlist(
    parent_tools: &ToolRegistry,
    def: &AgentDefinition,
    allowed_tools: Option<&[String]>,
) -> ToolRegistry {
    let mut registry = ToolRegistry::new();
    for tool in parent_tools.tools() {
        let name = tool.name();
        if SUBAGENT_DISALLOWED_TOOLS.contains(&name) {
            continue;
        }
        if !def.allows_tool(name) {
            continue;
        }
        if let Some(allowlist) = allowed_tools
            && !allowlist_allows(allowlist, name)
        {
            continue;
        }
        registry.register(Arc::clone(&tool));
        let explicitly_allowlisted = match &def.tools {
            AgentToolSet::Allowlist(names) => names.iter().any(|listed| listed == name),
            AgentToolSet::All => false,
        } || allowed_tools.is_some_and(|allowlist| allowlist_allows(allowlist, name));
        if parent_tools.is_deferred(tool.as_ref()) && explicitly_allowlisted {
            registry.activate(name);
        }
    }
    registry
}

/// Whether an allowlist entry names `tool_name` (`read` or `read(...)`, case-insensitive).
fn allowlist_allows(allowlist: &[String], tool_name: &str) -> bool {
    allowlist.iter().any(|entry| {
        let entry = entry.trim();
        let entry_name = entry.split_once('(').map_or(entry, |(head, _)| head.trim());
        entry_name.eq_ignore_ascii_case(tool_name)
    })
}

/// Derive the isolated context for a fresh synchronous subagent (design doc §2.4, §3.9).
pub fn derive_child_context(
    parent: &ParentAgentState,
    def: &AgentDefinition,
    prompt: &str,
    agent_id: &str,
) -> AgentContext {
    derive_child_context_with_model(parent, def, prompt, agent_id, None)
}

/// [`derive_child_context`] with an optional tool-call model override
/// (`model_override` wins over `def.model`; `inherit` / empty / same-as-parent reuse the
/// parent provider).
pub fn derive_child_context_with_model(
    parent: &ParentAgentState,
    def: &AgentDefinition,
    prompt: &str,
    agent_id: &str,
    model_override: Option<&str>,
) -> AgentContext {
    derive_child_context_with_options(parent, def, prompt, agent_id, model_override, None)
}

/// [`derive_child_context_with_model`] with an optional extra tool allowlist (for example a
/// fork skill's `allowed-tools`) applied on top of the definition's tool set. Always derives
/// a *fresh* context; use [`derive_child_context_for_run`] to honor a context mode / worktree.
pub fn derive_child_context_with_options(
    parent: &ParentAgentState,
    def: &AgentDefinition,
    prompt: &str,
    agent_id: &str,
    model_override: Option<&str>,
    allowed_tools: Option<&[String]>,
) -> AgentContext {
    derive_child_context_for_run(
        parent,
        def,
        prompt,
        agent_id,
        model_override,
        allowed_tools,
        SubagentContextMode::Fresh,
        None,
    )
}

/// Resolve the effective reasoning effort for a subagent run:
/// explicit `option_effort` (tool-call override) > `def_effort` (frontmatter) >
/// `parent_effort`. Unset or invalid higher-priority values fall through cleanly.
pub fn resolve_reasoning_effort(
    parent_effort: Option<String>,
    def_effort: Option<&str>,
    option_effort: Option<&str>,
) -> Option<String> {
    if let Some(level) = option_effort.and_then(crate::skills::expansion::parse_effort) {
        return Some(level);
    }
    if let Some(level) = def_effort.and_then(crate::skills::expansion::parse_effort) {
        return Some(level);
    }
    parent_effort
}

/// Resolve the effective context mode for one run: an explicit tool-call override wins over
/// the definition's `context` frontmatter (default `fresh`).
pub fn resolve_context_mode(options: &SubagentOptions, def: &AgentDefinition) -> SubagentContextMode {
    options.context.unwrap_or(def.context)
}

/// Resolve the effective isolation mode (`Some("worktree")` or `None`): a tool-call override
/// wins over the definition's `isolation` frontmatter.
pub fn resolve_isolation(options: &SubagentOptions, def: &AgentDefinition) -> Option<String> {
    let raw = options.isolation.as_deref().or(def.isolation.as_deref())?.trim();
    if raw.eq_ignore_ascii_case(crate::agents::definition::WORKTREE_ISOLATION) {
        Some(crate::agents::definition::WORKTREE_ISOLATION.to_string())
    } else {
        None
    }
}

/// Derive the child context for one subagent run, honoring the requested context mode
/// (`fresh` or `fork`, design doc §2.4 / §2.8) and optional worktree isolation (design doc
/// §2.9).
///
/// * **fresh** — only the prompt; the definition's own system prompt, filtered tool pool and
///   optional model override.
/// * **fork** — the parent's exact message history (plus placeholder `tool_result` blocks and
///   a fork directive, see [`build_fork_messages`]), the parent's system prompt
///   byte-for-byte and the parent's exact tool registry (`Arc` clone) so the request prefix
///   matches the parent and shares its prompt cache. Model / provider always inherit the
///   parent; the definition's tool filtering and model override are ignored.
/// * **worktree** — `cwd` and `tool_ctx.cwd` point at the worktree and the system prompt
///   gains a short notice naming the worktree path and branch.
#[allow(clippy::too_many_arguments)]
pub fn derive_child_context_for_run(
    parent: &ParentAgentState,
    def: &AgentDefinition,
    prompt: &str,
    agent_id: &str,
    model_override: Option<&str>,
    allowed_tools: Option<&[String]>,
    context_mode: SubagentContextMode,
    worktree: Option<&WorktreeIsolation>,
) -> AgentContext {
    let cwd = worktree
        .map(|info| info.path.clone())
        .unwrap_or_else(|| parent.cwd.clone());
    match context_mode {
        SubagentContextMode::Fork => {
            derive_fork_child_context(parent, def, prompt, agent_id, cwd, worktree)
        }
        SubagentContextMode::Fresh => derive_fresh_child_context(
            parent,
            def,
            prompt,
            agent_id,
            model_override,
            allowed_tools,
            cwd,
            worktree,
        ),
    }
}

fn derive_fresh_child_context(
    parent: &ParentAgentState,
    def: &AgentDefinition,
    prompt: &str,
    agent_id: &str,
    model_override: Option<&str>,
    allowed_tools: Option<&[String]>,
    cwd: PathBuf,
    worktree: Option<&WorktreeIsolation>,
) -> AgentContext {
    let (model, llm) = resolve_child_model(parent, model_override.or(def.model.as_deref()));
    // Child-only mid-run channel to the parent (ZCode `RespondToCoordinator` equivalent):
    // appended after the allowlist filter so every fresh child can send an update or answer
    // a coordinator message without ending its task. Fork children intentionally keep the
    // parent's exact tool array for prompt-cache identity.
    let mut child_registry = filter_tools_for_agent_with_allowlist(&parent.tools, def, allowed_tools);
    let agent_memory_root = def
        .memory
        .filter(|_| !def.disallowed_tools.iter().any(|name| name == crate::tools::memory::MEMORY_TOOL_NAME))
        .map(|scope| crate::memory::agent_memory_dir(scope.as_str(), &parent.cwd, &def.name));
    if let Some(root) = &agent_memory_root {
        // Custom-agent persistent memory is isolated to this profile's directory; replace
        // the global user/project `memory` tool with the scoped variant (added even when the
        // profile's tool allowlist omitted `memory`, matching ZCode's memory tool augmentation).
        child_registry.remove(crate::tools::memory::MEMORY_TOOL_NAME);
        child_registry.register(Arc::new(crate::tools::memory::AgentMemoryTool::new(root.clone())));
    }
    child_registry.register(Arc::new(crate::tools::RespondToParentTool::new()));
    let tools = Arc::new(child_registry);

    let date = prompts::today_utc();
    let user_context = if def.omit_claude_md {
        UserContext::date_only(date.clone())
    } else {
        parent.user_context.clone()
    };

    let mut system_prompt = build_child_system_prompt(parent, def, &model, &cwd, &tools);
    if let Some(worktree) = worktree {
        system_prompt.push_dynamic(worktree_notice(worktree));
    }
    if let Some(root) = &agent_memory_root {
        system_prompt.push_dynamic(crate::memory::agent_memory_prompt(root));
    }
    // A child whose filtered pool has `tool_search` (e.g. general-purpose) also learns which
    // deferred tools it can load.
    if tools.get(crate::tools::TOOL_SEARCH_NAME).is_some() {
        let deferred: Vec<String> = tools
            .deferred_tools()
            .iter()
            .map(|tool| tool.name().to_string())
            .collect();
        if let Some(section) = prompts::deferred_tools(&deferred) {
            system_prompt.push_dynamic(section);
        }
    }

    let mut tool_ctx = parent.tool_ctx.clone();
    tool_ctx.caller_id = Some(agent_id.to_string());
    tool_ctx.parent_agent = None;
    tool_ctx.parent_tool_use_id = None;
    tool_ctx.subagent_event_tx = None;
    tool_ctx.cwd = cwd.clone();
    tool_ctx.skills = Some(Arc::clone(&parent.skills));
    tool_ctx.tasks = Some(Arc::clone(&parent.tasks));
    tool_ctx.tools = Some(Arc::clone(&tools));

    AgentContext {
        model,
        reasoning_effort: resolve_reasoning_effort(
            parent.reasoning_effort.clone(),
            def.effort.as_deref(),
            None,
        ),
        system_prompt,
        // Fresh context: the subagent only sees its own prompt, never the parent history.
        messages: vec![MessageParam::user(prompt.to_string())],
        tools,
        llm,
        llm_factory: parent.llm_factory.clone(),
        cwd,
        max_turns: def.max_turns.unwrap_or(DEFAULT_SUBAGENT_MAX_TURNS),
        tool_ctx,
        user_context,
        attachments: AttachmentCollector::with_defaults(),
        compact: parent.compact.clone(),
        last_context_tokens: None,
        permissions: Arc::clone(&parent.permissions),
        prompter: Arc::clone(&parent.prompter),
        hooks: Arc::clone(&parent.hooks),
        agents: Arc::clone(&parent.agents),
        skills: Arc::clone(&parent.skills),
        skill_listing_char_budget: parent.skill_listing_char_budget,
        memory_auto_extract: false,
        memory_auto_consolidate: false,
        agent_depth: parent.agent_depth.saturating_add(1),
        tasks: Arc::clone(&parent.tasks),
        task_id: None,
        cancel_flag: None,
        inbox: None,
        coordinator_mode: parent.coordinator_mode,
        async_task_wait_timeout_ms: parent.async_task_wait_timeout_ms,
        agent_background_default: parent.agent_background_default,
        wait_background_on_end: parent.wait_background_on_end,
        // Children never write main-session files (agent_depth >= 1), so they get their own
        // fresh id while sharing the parent's session directory.
        session_id: crate::session::new_session_id(),
        caller_id: agent_id.to_string(),
        session_dir: parent.session_dir.clone(),
        output_schema: None,
        structured_output: None,
    }
}

/// Derive a fork subagent: clone the parent's history, system prompt and exact tool
/// registry, inherit model/provider/user context, and share permissions/hooks/compact
/// settings (design doc §2.8).
fn derive_fork_child_context(
    parent: &ParentAgentState,
    def: &AgentDefinition,
    prompt: &str,
    agent_id: &str,
    cwd: PathBuf,
    worktree: Option<&WorktreeIsolation>,
) -> AgentContext {
    // Exact same tool registry (Arc clone) keeps the tool definitions prefix identical.
    let tools = Arc::clone(&parent.tools);
    // Byte-for-byte parent system prompt; a worktree notice is only appended when isolated.
    let mut system_prompt = parent.system_prompt.clone();
    if let Some(worktree) = worktree {
        system_prompt.push_dynamic(worktree_notice(worktree));
    }
    let messages = build_fork_messages(&parent.messages, prompt);

    let mut tool_ctx = parent.tool_ctx.clone();
    tool_ctx.caller_id = Some(agent_id.to_string());
    tool_ctx.parent_agent = None;
    tool_ctx.parent_tool_use_id = None;
    tool_ctx.subagent_event_tx = None;
    tool_ctx.cwd = cwd.clone();
    tool_ctx.skills = Some(Arc::clone(&parent.skills));
    tool_ctx.tasks = Some(Arc::clone(&parent.tasks));
    tool_ctx.tools = Some(Arc::clone(&tools));

    AgentContext {
        // Fork inherits the parent model/provider; tool and definition model overrides are
        // ignored so the request prefix stays cache-identical.
        model: parent.model.clone(),
        reasoning_effort: resolve_reasoning_effort(
            parent.reasoning_effort.clone(),
            def.effort.as_deref(),
            None,
        ),
        system_prompt,
        messages,
        tools,
        llm: Arc::clone(&parent.llm),
        llm_factory: parent.llm_factory.clone(),
        cwd,
        max_turns: def.max_turns.unwrap_or(DEFAULT_SUBAGENT_MAX_TURNS),
        tool_ctx,
        // Inherit the parent user context verbatim so the request meta message matches the
        // parent prefix.
        user_context: parent.user_context.clone(),
        attachments: AttachmentCollector::with_defaults(),
        compact: parent.compact.clone(),
        last_context_tokens: None,
        permissions: Arc::clone(&parent.permissions),
        prompter: Arc::clone(&parent.prompter),
        hooks: Arc::clone(&parent.hooks),
        agents: Arc::clone(&parent.agents),
        skills: Arc::clone(&parent.skills),
        skill_listing_char_budget: parent.skill_listing_char_budget,
        memory_auto_extract: false,
        memory_auto_consolidate: false,
        agent_depth: parent.agent_depth.saturating_add(1),
        tasks: Arc::clone(&parent.tasks),
        task_id: None,
        cancel_flag: None,
        inbox: None,
        coordinator_mode: parent.coordinator_mode,
        async_task_wait_timeout_ms: parent.async_task_wait_timeout_ms,
        agent_background_default: parent.agent_background_default,
        wait_background_on_end: parent.wait_background_on_end,
        session_id: crate::session::new_session_id(),
        caller_id: agent_id.to_string(),
        session_dir: parent.session_dir.clone(),
        output_schema: None,
        structured_output: None,
    }
}

/// Prompt section appended to a worktree-isolated child's system prompt (design doc §2.9).
fn worktree_notice(worktree: &WorktreeIsolation) -> String {
    format!(
        "# Worktree isolation\nYou are working in an isolated git worktree at `{}` on branch `{}`. All file and shell operations take place inside this worktree; the parent keeps it only if you leave uncommitted changes.",
        worktree.path.display(),
        worktree.branch
    )
}

/// Pick the child's model and provider. Same model → reuse the parent's provider; a
/// different model uses the LLM factory when available, otherwise logs and falls back to the
/// parent model/provider.
fn resolve_child_model(
    parent: &ParentAgentState,
    requested: Option<&str>,
) -> (String, Arc<dyn LlmProvider>) {
    let Some(raw) = requested.map(str::trim).filter(|model| {
        !model.is_empty() && !model.eq_ignore_ascii_case("inherit")
    }) else {
        return (parent.model.clone(), Arc::clone(&parent.llm));
    };
    if raw == parent.model {
        return (parent.model.clone(), Arc::clone(&parent.llm));
    }
    match &parent.llm_factory {
        Some(factory) => match factory(raw) {
            Ok(llm) => (raw.to_string(), llm),
            Err(err) => {
                tracing::warn!(model = %raw, %err, "failed to build provider for subagent model; falling back to parent model");
                (parent.model.clone(), Arc::clone(&parent.llm))
            }
        },
        None => {
            tracing::debug!(model = %raw, "no LLM factory available; ignoring subagent model override");
            (parent.model.clone(), Arc::clone(&parent.llm))
        }
    }
}

/// Subagent-specific instructions appended to every child system prompt (design doc §4.3).
fn subagent_notes(agent_type: &str) -> String {
    format!(
        "# Subagent notes\n\
- You are the `{agent_type}` subagent, running autonomously on a task delegated by a parent agent. Do not ask the user questions; if something is ambiguous, make the most reasonable assumption and note it in your report.\n\
- Your working directory is reset between shell calls, so use absolute paths in commands and when referring to files.\n\
- When you complete the task, respond with a concise report covering what was done and any key findings — the caller relays it to the user, so it only needs the essentials. Reference files by absolute path with line numbers where useful; include code snippets only when they are load-bearing.\n\
- If the main agent sends you a message while you work (shown as \"Message from the main agent\"), treat it as coordinator input: answer with `respond_to_parent` when a reply is needed before finishing, then continue your task unless the main agent explicitly changed or ended it. Your normal final message is still the task report.\n\
- Do not use emojis. Do not use a colon before tool calls."
    )
}

fn build_child_system_prompt(
    parent: &ParentAgentState,
    def: &AgentDefinition,
    model: &str,
    cwd: &Path,
    tools: &ToolRegistry,
) -> SystemPrompt {
    let date = prompts::today_utc();
    let platform = prompts::current_platform();
    let shell = prompts::current_shell();
    let os_version = prompts::current_os_version();
    let git_repo = is_git_repo(cwd);

    let mut prompt = SystemPrompt::new();
    if !def.system_prompt.trim().is_empty() {
        prompt.push_static(def.system_prompt.trim().to_string());
    }
    prompt.push_static(subagent_notes(&def.name));
    prompt.push_dynamic(prompts::env_info(&EnvInfo {
        cwd,
        model: Some(model),
        is_git_repo: git_repo,
        date: &date,
        platform: &platform,
        shell: &shell,
        os_version: &os_version,
    }));
    // Subagents whose filtered tool pool keeps the `skill` tool (e.g. general-purpose) also
    // get the available-skills listing; explore and tool-less agents do not.
    let has_skill_tool = tools.get(prompts::TOOL_SKILL).is_some();
    if has_skill_tool
        && let Some(section) =
            prompts::available_skills(&parent.skills, parent.skill_listing_char_budget)
    {
        prompt.push_dynamic(section);
    }
    prompt
}

/// Result of running the agent loop for one subagent plus the bookkeeping persisted with
/// its transcript.
struct SubagentLoopResult {
    loop_result: Result<TurnDone, AgentLoopError>,
    final_text: String,
    turns: u32,
    usage: UsageTotals,
    duration_ms: u64,
    error_event: Option<String>,
}

/// Tagger for subagent-internal events forwarded to a parent run's event stream.
struct SubagentEventForwarder {
    parent_tool_use_id: String,
    agent_name: String,
    agent_id: String,
    tx: mpsc::UnboundedSender<AgentEvent>,
}

/// Run `run_agent_loop` on a derived child context and drain its events internally: the
/// child's final assistant text, turn count, usage and error details are kept, and — when a
/// forwarder is present (synchronous and background `agent` tool calls) — thinking/text/tool
/// events are wrapped in [`AgentEvent::SubagentEvent`] and sent to the parent's event stream
/// as they arrive.
async fn execute_subagent_loop(
    child: &mut AgentContext,
    started: Instant,
    forwarder: Option<SubagentEventForwarder>,
) -> SubagentLoopResult {
    let (tx, mut rx) = mpsc::unbounded_channel();

    let mut final_text = String::new();
    let mut turns = 0u32;
    let mut accumulated_usage = UsageTotals::default();
    let mut done_usage: Option<UsageTotals> = None;
    let mut error_event: Option<String> = None;

    // Drain the child's events concurrently with the loop so nested events are forwarded to
    // the parent stream while the subagent is still running. The channel closes when
    // `run_agent_loop` returns and drops `tx`.
    let drain = async {
        while let Some(event) = rx.recv().await {
            match event {
                AgentEvent::AssistantMessage(turn) => {
                    final_text = turn.text;
                    turns = turns.max(turn.turn);
                    accumulated_usage.add(turn.usage);
                }
                AgentEvent::TurnDone(done) => {
                    turns = done.turns;
                    done_usage = Some(done.usage);
                }
                AgentEvent::Error { turn, message } => {
                    turns = turns.max(turn);
                    error_event = Some(message);
                }
                forwarded @ (AgentEvent::ThinkingDelta { .. }
                | AgentEvent::TextDelta { .. }
                | AgentEvent::ToolUseStart { .. }
                | AgentEvent::ToolResult { .. }
                | AgentEvent::LlmRetry { .. }
                | AgentEvent::ModelAnomalyWarning { .. }) => {
                    if let Some(forwarder) = &forwarder {
                        let _ = forwarder.tx.send(AgentEvent::SubagentEvent {
                            parent_tool_use_id: forwarder.parent_tool_use_id.clone(),
                            agent_name: forwarder.agent_name.clone(),
                            agent_id: forwarder.agent_id.clone(),
                            event: Box::new(forwarded),
                        });
                    }
                }
                // Nested agents are disabled at depth >= 1, so this is unreachable in practice.
                AgentEvent::SubagentEvent { .. } => {}
                // Subagents do not emit inbox-drain events (main agent only).
                AgentEvent::InboxMessage { .. } => {}
            }
        }
    };
    let (loop_result, ()) = tokio::join!(run_agent_loop(child, tx), drain);
    let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);

    let usage = done_usage.unwrap_or(accumulated_usage);
    SubagentLoopResult { loop_result, final_text, turns, usage, duration_ms, error_event }
}

/// Run one subagent synchronously on the derived child context and return its final report.
///
/// The child's events are consumed internally: `TextDelta`s are dropped (never printed) and
/// only the final assistant text, turn count and usage are returned to the parent. The
/// child's messages and metadata are persisted before returning (enabled by default at
/// [`default_transcript_dir`]); persistence failures are logged and never fail the run.
/// Create a worktree for this run when `isolation: worktree` is resolved from the options
/// or the definition; `None` when no isolation was requested.
fn create_run_worktree(
    parent: &ParentAgentState,
    agent_id: &str,
    options: &SubagentOptions,
    def: &AgentDefinition,
) -> Result<Option<WorktreeIsolation>, String> {
    if resolve_isolation(options, def).is_none() {
        return Ok(None);
    }
    let base = options
        .worktree_base_dir
        .clone()
        .unwrap_or_else(default_worktree_base_dir);
    let path = base.join(agent_id);
    create_worktree(&parent.cwd, agent_id, &path).map(Some)
}

pub async fn run_subagent(
    parent: &ParentAgentState,
    def: &AgentDefinition,
    prompt: &str,
    options: SubagentOptions,
) -> Result<SubagentOutcome, AgentLoopError> {
    let started = Instant::now();
    let agent_id = options
        .agent_id
        .clone()
        .filter(|id| !id.trim().is_empty())
        .unwrap_or_else(new_agent_id);
    let worktree = create_run_worktree(parent, &agent_id, &options, def)
        .map_err(|err| AgentLoopError::new(0, format!("cannot create worktree isolation: {err}")))?;
    let context_mode = resolve_context_mode(&options, def);
    let mut child = derive_child_context_for_run(
        parent,
        def,
        prompt,
        &agent_id,
        options.model.as_deref(),
        options.allowed_tools.as_deref(),
        context_mode,
        worktree.as_ref(),
    );
    child.reasoning_effort = resolve_reasoning_effort(
        child.reasoning_effort.clone(),
        def.effort.as_deref(),
        options.effort.as_deref(),
    );
    let model = child.model.clone();

    // Synchronous `agent` tool calls forward the child's internal events to the parent stream.
    let forwarder = match (options.parent_tool_use_id.clone(), options.subagent_event_tx.clone()) {
        (Some(parent_tool_use_id), Some(tx)) => Some(SubagentEventForwarder {
            parent_tool_use_id,
            agent_name: def.name.clone(),
            agent_id: agent_id.clone(),
            tx,
        }),
        _ => None,
    };
    let outcome = execute_subagent_loop(&mut child, started, forwarder).await;
    // Finalize the worktree after the child finished (success or failure): keep it when it
    // has uncommitted changes, remove it and its branch when clean.
    let kept_worktree = worktree.as_ref().and_then(|info| match finalize_worktree(info) {
        WorktreeFinalize::Kept => Some(info.clone()),
        WorktreeFinalize::Removed => None,
    });
    let status = if outcome.loop_result.is_ok() { "completed" } else { "failed" };
    let transcript_path = persist_transcript(
        options.transcript_dir.as_deref(),
        &agent_id,
        def,
        &options,
        &model,
        prompt,
        &child.messages,
        status,
        outcome.turns,
        outcome.usage,
        outcome.duration_ms,
        kept_worktree.as_ref(),
    );

    match outcome.loop_result {
        Ok(done) => Ok(SubagentOutcome {
            agent_id,
            agent_type: def.name.clone(),
            model,
            text: outcome.final_text,
            turns: done.turns,
            stop_reason: done.stop_reason,
            usage: done.usage,
            duration_ms: outcome.duration_ms,
            transcript_path,
            worktree: kept_worktree,
        }),
        Err(err) => {
            let message = outcome.error_event.unwrap_or_else(|| err.message.clone());
            let mut full = format!("subagent `{}` failed: {message}", def.name);
            if let Some(info) = &kept_worktree {
                full.push('\n');
                full.push_str(&info.result_trailer());
            }
            Err(AgentLoopError::new(err.turn, full))
        }
    }
}

// ---------------------------------------------------------------------------
// Background (asynchronous) subagents
// ---------------------------------------------------------------------------

/// Handle returned when a subagent is launched in the background.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AsyncAgentLaunch {
    /// Task id in the [`TaskRegistry`] (the same string as `agent_id`).
    pub task_id: String,
    /// Agent id of the background subagent.
    pub agent_id: String,
    /// Path of the JSONL transcript the subagent writes (also its `output_file`).
    pub output_file: PathBuf,
    /// Worktree created for this agent when isolation was requested (path + branch).
    pub worktree: Option<WorktreeIsolation>,
}

/// Launch a subagent in the background: register its task, derive the child context
/// (with the shared task registry, a fresh cancel flag and inbox) and spawn the runner on
/// the current Tokio runtime. Returns immediately.
///
/// Honors `context` (`fresh` / `fork`), `isolation` (`worktree`, created before the launch
/// and finalized when the background runner finishes) and the definition's settings.
pub fn launch_async_subagent(
    parent: &ParentAgentState,
    def: &AgentDefinition,
    prompt: &str,
    options: SubagentOptions,
) -> Result<AsyncAgentLaunch, String> {
    let agent_id = options
        .agent_id
        .clone()
        .filter(|id| !id.trim().is_empty())
        .unwrap_or_else(new_agent_id);
    let worktree = create_run_worktree(parent, &agent_id, &options, def)?;
    let context_mode = resolve_context_mode(&options, def);
    let mut child = derive_child_context_for_run(
        parent,
        def,
        prompt,
        &agent_id,
        options.model.as_deref(),
        options.allowed_tools.as_deref(),
        context_mode,
        worktree.as_ref(),
    );
    child.reasoning_effort = resolve_reasoning_effort(
        child.reasoning_effort.clone(),
        def.effort.as_deref(),
        options.effort.as_deref(),
    );
    spawn_background_agent(parent, def, child, agent_id, options, prompt.to_string(), worktree)
}

/// Resume a persisted subagent in the background: load `<id>.jsonl` (history) and `<id>.json`
/// (metadata) from `transcript_path`, append `message` as a new user turn, register a fresh
/// task (same id, `notified` reset, new inbox/cancel flag) and spawn the runner.
pub fn resume_async_subagent(
    parent: &ParentAgentState,
    agent_id: &str,
    transcript_path: &Path,
    message: &str,
) -> Result<AsyncAgentLaunch, String> {
    let meta_path = transcript_path.with_extension("json");
    let metadata_text = std::fs::read_to_string(&meta_path)
        .map_err(|err| format!("cannot read agent metadata {}: {err}", meta_path.display()))?;
    let metadata: serde_json::Value = serde_json::from_str(&metadata_text)
        .map_err(|err| format!("invalid agent metadata {}: {err}", meta_path.display()))?;
    let agent_type = metadata["agent_type"]
        .as_str()
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .ok_or_else(|| format!("agent metadata {} has no agent_type", meta_path.display()))?;
    let description = metadata["description"].as_str().unwrap_or("").to_string();
    let model = metadata["model"].as_str().map(str::trim).filter(|m| !m.is_empty());
    let original_prompt = metadata["prompt"].as_str().unwrap_or(message).to_string();

    let def = parent.agents.get(agent_type).cloned().ok_or_else(|| {
        format!(
            "cannot resume agent `{agent_id}`: unknown agent type `{agent_type}` (available: {})",
            parent.agents.names().join(", ")
        )
    })?;

    let transcript_text = std::fs::read_to_string(transcript_path)
        .map_err(|err| format!("cannot read transcript {}: {err}", transcript_path.display()))?;
    let mut history: Vec<MessageParam> = Vec::new();
    for line in transcript_text.lines().map(str::trim).filter(|line| !line.is_empty()) {
        let value: serde_json::Value = serde_json::from_str(line).map_err(|err| {
            format!("invalid transcript line in {}: {err}", transcript_path.display())
        })?;
        let parsed = MessageParam::try_from(value).map_err(|err| {
            format!("invalid transcript message in {}: {err}", transcript_path.display())
        })?;
        history.push(parsed);
    }
    history.push(MessageParam::user(message.to_string()));

    let mut child =
        derive_child_context_with_model(parent, &def, &original_prompt, agent_id, model);
    child.messages = history;

    let transcript_dir = transcript_path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .map(Path::to_path_buf);
    let options = SubagentOptions {
        description,
        model: model.map(str::to_string),
        agent_id: Some(agent_id.to_string()),
        transcript_dir,
        allowed_tools: None,
        ..SubagentOptions::default()
    };
    spawn_background_agent(
        parent,
        &def,
        child,
        agent_id.to_string(),
        options,
        original_prompt,
        None,
    )
}

/// Common background launch: attach the shared registry / cancel flag / inbox to `child`,
/// register the task, and spawn the runner.
fn spawn_background_agent(
    parent: &ParentAgentState,
    def: &AgentDefinition,
    mut child: AgentContext,
    agent_id: String,
    options: SubagentOptions,
    prompt: String,
    worktree: Option<WorktreeIsolation>,
) -> Result<AsyncAgentLaunch, String> {
    let handle = tokio::runtime::Handle::try_current().map_err(|_| {
        "cannot launch a background agent: no Tokio runtime is active".to_string()
    })?;
    let started = Instant::now();
    let transcript_dir = options.transcript_dir.clone().unwrap_or_else(default_transcript_dir);
    let output_file = transcript_dir.join(format!("{agent_id}.jsonl"));
    let model = child.model.clone();

    let cancel_flag = Arc::new(AtomicBool::new(false));
    let inbox = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let tasks = Arc::clone(&parent.tasks);
    child.tasks = Arc::clone(&tasks);
    child.task_id = Some(agent_id.clone());
    child.cancel_flag = Some(Arc::clone(&cancel_flag));
    child.inbox = Some(Arc::clone(&inbox));

    let mut state = TaskState::new_agent(
        agent_id.clone(),
        options.description.clone(),
        def.name.clone(),
        model,
        output_file.clone(),
    );
    state.status = TaskStatus::Running;
    state.cancel_flag = Some(Arc::clone(&cancel_flag));
    state.inbox = Some(Arc::clone(&inbox));
    tasks.register(state);

    let runner_tasks = Arc::clone(&tasks);
    let runner_def = def.clone();
    let runner_options = SubagentOptions { transcript_dir: Some(transcript_dir), ..options };
    let runner_agent_id = agent_id.clone();
    let launch_worktree = worktree.clone();
    handle.spawn(async move {
        run_background_subagent(
            runner_tasks,
            runner_def,
            runner_options,
            prompt,
            child,
            started,
            runner_agent_id,
            cancel_flag,
            worktree,
        )
        .await;
    });

    Ok(AsyncAgentLaunch {
        task_id: agent_id.clone(),
        agent_id,
        output_file,
        worktree: launch_worktree,
    })
}

/// Background runner: execute the child loop, transition the task to its terminal status
/// (emitting the `<task-notification>` exactly once) and persist the transcript.
#[allow(clippy::too_many_arguments)]
async fn run_background_subagent(
    tasks: Arc<TaskRegistry>,
    def: AgentDefinition,
    options: SubagentOptions,
    prompt: String,
    mut child: AgentContext,
    started: Instant,
    agent_id: String,
    cancel_flag: Arc<AtomicBool>,
    worktree: Option<WorktreeIsolation>,
) {
    // Background `agent` tool calls forward the child's internal events to the launching
    // parent run's event stream (tagged with the launch-time `tool_use` id) while it is
    // alive; once the parent run has ended the send simply fails and is ignored.
    let forwarder = match (options.parent_tool_use_id.clone(), options.subagent_event_tx.clone()) {
        (Some(parent_tool_use_id), Some(tx)) => Some(SubagentEventForwarder {
            parent_tool_use_id,
            agent_name: def.name.clone(),
            agent_id: agent_id.clone(),
            tx,
        }),
        _ => None,
    };
    let outcome = execute_subagent_loop(&mut child, started, forwarder).await;
    let duration_ms = outcome.duration_ms;
    let model = child.model.clone();

    // Worktree cleanup applies to every terminal state: keep a dirty worktree (and report
    // its path/branch), remove a clean one together with its branch.
    let kept_worktree = worktree.as_ref().and_then(|info| match finalize_worktree(info) {
        WorktreeFinalize::Kept => Some(info.clone()),
        WorktreeFinalize::Removed => None,
    });
    let worktree_trailer = kept_worktree.as_ref().map(WorktreeIsolation::result_trailer);
    let final_text = match &worktree_trailer {
        Some(trailer) if !outcome.final_text.is_empty() => {
            format!("{}\n\n{trailer}", outcome.final_text.trim_end())
        }
        Some(trailer) => trailer.clone(),
        None => outcome.final_text.clone(),
    };

    tasks.update(&agent_id, |task| {
        task.turns = outcome.turns;
        task.input_tokens = outcome.usage.input_tokens;
        task.output_tokens = outcome.usage.output_tokens;
        task.duration_ms = duration_ms;
    });

    let cancelled = cancel_flag.load(Ordering::SeqCst)
        || matches!(&outcome.loop_result, Err(err) if err.message == CANCELLED_ERROR_MESSAGE);
    if cancelled {
        // If `task_stop` already killed the task this is a no-op (and never re-notifies).
        let _ = tasks.kill(&agent_id);
    } else {
        match &outcome.loop_result {
            Ok(_) => {
                // `None` means the task was killed while the loop was finishing.
                let _ = tasks.complete(&agent_id, final_text.clone());
            }
            Err(err) => {
                let message = outcome.error_event.clone().unwrap_or_else(|| err.message.clone());
                let mut full = format!("subagent `{}` failed: {message}", def.name);
                if let Some(info) = &kept_worktree {
                    full.push('\n');
                    full.push_str(&info.result_trailer());
                }
                if !final_text.is_empty() {
                    let _ = tasks.update(&agent_id, |task| {
                        if task.result.is_none() {
                            task.result = Some(final_text.clone());
                        }
                    });
                }
                let _ = tasks.fail(&agent_id, full);
            }
        }
    }

    // Keep partial/final text for `task_output` even when a stop raced the completion.
    if !final_text.is_empty() {
        let _ = tasks.update(&agent_id, |task| {
            if task.result.is_none() {
                task.result = Some(final_text.clone());
            }
        });
    }

    let transcript_status = match tasks.get(&agent_id).map(|task| task.status) {
        Some(TaskStatus::Completed) => "completed",
        Some(TaskStatus::Killed) => "killed",
        _ => "failed",
    };
    let _ = persist_transcript(
        options.transcript_dir.as_deref(),
        &agent_id,
        &def,
        &options,
        &model,
        &prompt,
        &child.messages,
        transcript_status,
        outcome.turns,
        outcome.usage,
        duration_ms,
        kept_worktree.as_ref(),
    );
}

/// Write `<agent_id>.jsonl` (one serialized message per line) and `<agent_id>.json`
/// (metadata) under the transcript directory. Returns the JSONL path on success; every
/// failure is logged and yields `None`.
#[allow(clippy::too_many_arguments)]
fn persist_transcript(
    dir: Option<&Path>,
    agent_id: &str,
    def: &AgentDefinition,
    options: &SubagentOptions,
    model: &str,
    prompt: &str,
    messages: &[MessageParam],
    status: &str,
    turns: u32,
    usage: UsageTotals,
    duration_ms: u64,
    worktree: Option<&WorktreeIsolation>,
) -> Option<PathBuf> {
    let dir = dir.map(Path::to_path_buf).unwrap_or_else(default_transcript_dir);
    if let Err(err) = std::fs::create_dir_all(&dir) {
        tracing::warn!(dir = %dir.display(), %err, "failed to create subagent transcript directory");
        return None;
    }

    let jsonl_path = dir.join(format!("{agent_id}.jsonl"));
    let mut lines = String::new();
    for message in messages {
        match serde_json::to_string(message) {
            Ok(line) => {
                lines.push_str(&line);
                lines.push('\n');
            }
            Err(err) => tracing::warn!(%err, "failed to serialize subagent message"),
        }
    }
    if let Err(err) = std::fs::write(&jsonl_path, lines) {
        tracing::warn!(path = %jsonl_path.display(), %err, "failed to write subagent transcript");
        return None;
    }

    let prompt_preview: String = prompt.chars().take(PROMPT_PREVIEW_CHARS).collect();
    let metadata = serde_json::json!({
        "agent_id": agent_id,
        "agent_type": def.name,
        "description": options.description,
        "model": model,
        "prompt": prompt_preview,
        "prompt_chars": prompt.chars().count(),
        "status": status,
        "turns": turns,
        "duration_ms": duration_ms,
        "usage": {
            "input_tokens": usage.input_tokens,
            "output_tokens": usage.output_tokens,
            "cache_read_input_tokens": usage.cache_read_input_tokens,
            "cache_creation_input_tokens": usage.cache_creation_input_tokens,
        },
        "transcript_path": jsonl_path.display().to_string(),
        "worktree_path": worktree.map(|info| info.path.display().to_string()),
        "worktree_branch": worktree.map(|info| info.branch.clone()),
    });
    let meta_path = dir.join(format!("{agent_id}.json"));
    if let Err(err) = std::fs::write(&meta_path, serde_json::to_string_pretty(&metadata).unwrap_or_default()) {
        tracing::warn!(path = %meta_path.display(), %err, "failed to write subagent metadata");
    }

    Some(jsonl_path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agents::definition::AgentToolSet;
    use crate::agents::registry::{EXPLORE_AGENT, GENERAL_PURPOSE_AGENT};
    use crate::agents::testing::{
        ScriptedProvider, ScriptedReply, TempDir, end_turn_reply, fake_tool_registry,
        message_text, parent_context, tool_results_in_messages, tool_use_reply,
    };
    use crate::context::user_context::UserContext;
    use serde_json::json;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn snapshot(ctx: &AgentContext) -> ParentAgentState {
        ParentAgentState::from_context(ctx)
    }

    fn tool_names(ctx: &AgentContext) -> Vec<String> {
        ctx.tools.names().into_iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn explore_child_gets_only_read_only_tools_and_no_claude_md() {
        let dir = TempDir::new("explore-child");
        let scripted = Arc::new(ScriptedProvider::new(Vec::new()));
        let agents = AgentRegistry::with_user_dir(dir.path(), None);
        let mut parent = parent_context(
            scripted.clone() as Arc<dyn LlmProvider>,
            fake_tool_registry(),
            dir.path(),
            agents,
        );
        parent.user_context = UserContext {
            claude_md: Some("PARENT RULES".into()),
            current_date: "2026-12-21".into(),
        };
        let snap = snapshot(&parent);
        let def = parent.agents.get(EXPLORE_AGENT).unwrap().clone();
        let child = derive_child_context(&snap, &def, "find the widget", "a123");

        assert_eq!(tool_names(&child), vec!["read", "glob", "grep", "respond_to_parent"]);
        assert!(!tool_names(&child).contains(&"agent".to_string()));
        assert_eq!(child.agent_depth, 1);
        assert_eq!(child.max_turns, DEFAULT_SUBAGENT_MAX_TURNS);
        assert_eq!(child.max_turns, 50);
        assert!(!child.user_context.has_claude_md(), "explore omits CLAUDE.md");
        assert_eq!(child.user_context.current_date, prompts::today_utc());
        assert_eq!(child.messages.len(), 1, "fresh context: only the prompt");
        assert_eq!(message_text(&child.messages[0]), "find the widget");
        assert_eq!(child.model, "test-model");
        assert_eq!(child.reasoning_effort, parent.reasoning_effort, "reasoning effort inherited");
        assert!(Arc::ptr_eq(&child.llm, &snap.llm), "same model reuses the parent provider");
        assert_eq!(child.agents.len(), snap.agents.len());

        let rendered = child.system_prompt.render();
        assert!(rendered.contains("READ-ONLY"), "{rendered}");
        assert!(rendered.contains("Subagent notes"), "{rendered}");
        assert!(rendered.contains("Working directory: "), "{rendered}");
        assert!(rendered.contains("Today's date: "), "{rendered}");
        assert!(rendered.contains("Model: test-model"), "{rendered}");
        assert!(!rendered.contains("# Available skills"), "explore has no skill tool");
        // Parent state was not mutated.
        assert!(parent.messages.is_empty());
    }

    #[test]
    fn general_purpose_child_inherits_claude_md_and_drops_agent_from_tool_pool() {
        let dir = TempDir::new("gp-child");
        let scripted = Arc::new(ScriptedProvider::new(Vec::new()));
        let agents = AgentRegistry::with_user_dir(dir.path(), None);
        let mut parent = parent_context(
            scripted.clone() as Arc<dyn LlmProvider>,
            fake_tool_registry(),
            dir.path(),
            agents,
        );
        parent.user_context = UserContext {
            claude_md: Some("PARENT RULES".into()),
            current_date: "2026-12-21".into(),
        };
        let snap = snapshot(&parent);
        let def = parent.agents.get(GENERAL_PURPOSE_AGENT).unwrap().clone();
        let child = derive_child_context(&snap, &def, "do the task", "a456");

        assert_eq!(tool_names(&child), vec!["bash", "read", "write", "edit", "glob", "grep", "skill", "respond_to_parent"]);
        assert!(!tool_names(&child).contains(&"agent".to_string()));
        assert!(child.user_context.has_claude_md(), "general-purpose inherits CLAUDE.md");
        assert_eq!(child.user_context.claude_md.as_deref(), Some("PARENT RULES"));
        assert_eq!(child.agent_depth, 1);
        assert!(Arc::ptr_eq(&child.skills, &snap.skills), "skills registry is shared");
        assert!(Arc::ptr_eq(&child.tasks, &snap.tasks), "task registry is shared");
        assert!(child.cancel_flag.is_none() && child.inbox.is_none(), "sync children have no background channels");
        assert!(Arc::ptr_eq(
            child.tool_ctx.skills.as_ref().expect("child tool_ctx carries skills"),
            &parent.skills
        ));
        assert!(Arc::ptr_eq(
            child.tool_ctx.tasks.as_ref().expect("child tool_ctx carries tasks"),
            &parent.tasks
        ));
        let rendered = child.system_prompt.render();
        assert!(rendered.contains("general-purpose subagent"), "{rendered}");
        assert!(rendered.contains("# Available skills"), "{rendered}");
        assert!(rendered.contains("- commit:"), "{rendered}");
    }

    #[test]
    fn filter_tools_for_agent_keeps_mcp_and_tool_search_for_all_and_drops_them_for_explore() {
        use crate::tools::contract::{Tool, ToolError, ToolResult};
        use async_trait::async_trait;

        struct DeferredNamed(&'static str);

        #[async_trait]
        impl Tool for DeferredNamed {
            fn name(&self) -> &str {
                self.0
            }
            fn description(&self) -> &str {
                "deferred test tool"
            }
            fn input_schema(&self) -> serde_json::Value {
                json!({"type": "object", "properties": {}})
            }
            async fn call(
                &self,
                _input: serde_json::Value,
                _ctx: &ToolContext,
            ) -> Result<ToolResult, ToolError> {
                Ok(ToolResult::ok("ok"))
            }
            fn should_defer(&self) -> bool {
                true
            }
        }

        let sdk_names = |registry: &ToolRegistry| -> Vec<String> {
            registry
                .to_sdk_tools()
                .iter()
                .filter_map(|tool| {
                    let value = serde_json::to_value(tool).ok()?;
                    value.get("name").and_then(|name| name.as_str()).map(str::to_string)
                })
                .collect()
        };

        let dir = TempDir::new("filter-mcp");
        let scripted = Arc::new(ScriptedProvider::new(Vec::new()));
        let mut parent_registry = fake_tool_registry();
        parent_registry.register(Arc::new(DeferredNamed("mcp__fake__echo")));
        parent_registry.register(Arc::new(crate::tools::ToolSearchTool::new()));
        let parent = parent_context(
            scripted as Arc<dyn LlmProvider>,
            parent_registry,
            dir.path(),
            AgentRegistry::with_user_dir(dir.path(), None),
        );
        let snap = snapshot(&parent);

        // tools: All keeps MCP tools and `tool_search` (general-purpose).
        let gp = parent.agents.get(GENERAL_PURPOSE_AGENT).unwrap().clone();
        let gp_child = derive_child_context(&snap, &gp, "task", "a1");
        let names = tool_names(&gp_child);
        assert!(names.contains(&"mcp__fake__echo".to_string()), "{names:?}");
        assert!(names.contains(&"tool_search".to_string()), "{names:?}");
        assert!(names.contains(&"respond_to_parent".to_string()), "fresh child gets parent channel: {names:?}");
        assert!(gp_child.tools.has_deferred_tools(), "deferred state survives the filter");
        let sdk = sdk_names(&gp_child.tools);
        assert!(!sdk.contains(&"mcp__fake__echo".to_string()), "still deferred: {sdk:?}");
        assert!(sdk.contains(&"tool_search".to_string()), "{sdk:?}");
        let rendered = gp_child.system_prompt.render();
        assert!(rendered.contains("# Deferred tools"), "{rendered}");
        assert!(rendered.contains("- mcp__fake__echo"), "{rendered}");
        assert!(
            Arc::ptr_eq(gp_child.tool_ctx.tools.as_ref().expect("child tool_ctx carries tools"), &gp_child.tools),
            "tool_search in the child targets the child registry"
        );

        // explore's allowlist includes neither MCP tools nor `tool_search`.
        let explore = parent.agents.get(EXPLORE_AGENT).unwrap().clone();
        let explore_child = derive_child_context(&snap, &explore, "search", "a2");
        let names = tool_names(&explore_child);
        assert!(!names.contains(&"mcp__fake__echo".to_string()), "{names:?}");
        assert!(!names.contains(&"tool_search".to_string()), "{names:?}");
        assert!(names.contains(&"respond_to_parent".to_string()), "explore child gets parent channel: {names:?}");
        assert!(!explore_child.system_prompt.render().contains("# Deferred tools"));

        // An allowlist that names a deferred tool explicitly activates it (the child has no
        // tool_search to load it later).
        let custom = AgentDefinition {
            name: "custom".into(),
            description: "custom".into(),
            system_prompt: String::new(),
            tools: AgentToolSet::Allowlist(vec!["read".into(), "mcp__fake__echo".into()]),
            disallowed_tools: Vec::new(),
            model: None,
            effort: None,
            max_turns: None,
            background: false,
            omit_claude_md: false,
            context: SubagentContextMode::Fresh,
            isolation: None,
            memory: None,
        };
        let custom_child = derive_child_context(&snap, &custom, "task", "a3");
        assert_eq!(tool_names(&custom_child), vec!["read", "mcp__fake__echo", "respond_to_parent"]);
        assert!(
            sdk_names(&custom_child.tools).contains(&"mcp__fake__echo".to_string()),
            "explicitly allowlisted deferred tool is active"
        );
    }

    #[test]
    fn depth_increments_max_turns_disallowed_tools_and_model_resolution() {
        let dir = TempDir::new("model");
        let scripted = Arc::new(ScriptedProvider::new(Vec::new()));
        let mut parent = parent_context(
            scripted.clone() as Arc<dyn LlmProvider>,
            fake_tool_registry(),
            dir.path(),
            AgentRegistry::with_user_dir(dir.path(), None),
        );
        let def = AgentDefinition {
            name: "custom".into(),
            description: "custom agent".into(),
            system_prompt: "CUSTOM PROMPT".into(),
            tools: AgentToolSet::All,
            disallowed_tools: vec!["bash".into(), "write".into()],
            model: Some("other-model".into()),
            effort: None,
            max_turns: Some(7),
            background: false,
            omit_claude_md: false,
            context: SubagentContextMode::Fresh,
            isolation: None,
            memory: None,
        };

        // Without a factory the model override is ignored and the parent provider reused.
        parent.llm_factory = None;
        let snap = snapshot(&parent);
        let child = derive_child_context(&snap, &def, "go", "a1");
        assert_eq!(child.model, "test-model");
        assert!(Arc::ptr_eq(&child.llm, &snap.llm));
        assert_eq!(child.max_turns, 7);
        assert_eq!(tool_names(&child), vec!["read", "edit", "glob", "grep", "skill", "respond_to_parent"]);
        assert!(child.system_prompt.render().contains("CUSTOM PROMPT"));

        // With a factory, a different model builds a new provider through the factory.
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_clone = Arc::clone(&calls);
        let factory_provider = Arc::new(ScriptedProvider::new(Vec::new()));
        let fp: Arc<dyn LlmProvider> = factory_provider.clone();
        let factory: LlmFactory = Arc::new(move |_model: &str| {
            calls_clone.fetch_add(1, Ordering::SeqCst);
            Ok(fp.clone())
        });
        parent.llm_factory = Some(factory);
        let snap = snapshot(&parent);
        let child = derive_child_context(&snap, &def, "go", "a2");
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(child.model, "other-model");
        assert!(!Arc::ptr_eq(&child.llm, &snap.llm));

        // The tool-call override wins over def.model; same-as-parent reuses the parent llm.
        let override_child =
            derive_child_context_with_model(&snap, &def, "go", "a3", Some("third-model"));
        assert_eq!(override_child.model, "third-model");
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        let same_child =
            derive_child_context_with_model(&snap, &def, "go", "a4", Some("test-model"));
        assert_eq!(same_child.model, "test-model");
        assert!(Arc::ptr_eq(&same_child.llm, &snap.llm));
        assert_eq!(calls.load(Ordering::SeqCst), 2, "same model must not call the factory");

        // Deriving from a child context increments the depth again.
        let child_snap = snapshot(&child);
        assert_eq!(child_snap.agent_depth, 1);
        let explore = parent.agents.get(EXPLORE_AGENT).unwrap();
        let grandchild = derive_child_context(&child_snap, explore, "x", "a5");
        assert_eq!(grandchild.agent_depth, 2);
    }

    #[tokio::test]
    async fn run_subagent_returns_final_text_usage_and_persists_transcript() {
        let dir = TempDir::new("run");
        let transcripts = dir.path().join("transcripts");
        let scripted = Arc::new(ScriptedProvider::new(vec![end_turn_reply("Final child report")]));
        let mut parent = parent_context(
            scripted.clone() as Arc<dyn LlmProvider>,
            fake_tool_registry(),
            dir.path(),
            AgentRegistry::with_user_dir(dir.path(), None),
        );
        parent.push_user_message("SECRET PARENT HISTORY");
        let snap = snapshot(&parent);
        let def = parent.agents.get(EXPLORE_AGENT).unwrap().clone();

        let outcome = run_subagent(
            &snap,
            &def,
            "Find widgets",
            SubagentOptions {
                description: "find widgets".into(),
                transcript_dir: Some(transcripts.clone()),
                ..SubagentOptions::default()
            },
        )
        .await
        .unwrap();

        assert_eq!(outcome.text, "Final child report");
        assert_eq!(outcome.turns, 1);
        assert_eq!(outcome.stop_reason, "end_turn");
        assert_eq!(outcome.usage.input_tokens, 12);
        assert_eq!(outcome.usage.output_tokens, 7);
        assert_eq!(outcome.agent_type, EXPLORE_AGENT);
        assert_eq!(outcome.model, "test-model");
        assert!(outcome.agent_id.starts_with('a'));

        let seen = scripted.seen();
        assert_eq!(seen.len(), 1, "only the child request reached the provider");
        assert_eq!(seen[0].tool_names, vec!["read", "glob", "grep", "respond_to_parent"]);
        assert!(seen[0].system.contains("READ-ONLY"), "{}", seen[0].system);
        let request = seen[0].messages.as_array().unwrap();
        assert_eq!(request.len(), 2, "meta message + prompt only");
        assert_eq!(request[1]["content"], "Find widgets");
        assert!(
            !serde_json::to_string(&seen[0].messages).unwrap().contains("SECRET PARENT HISTORY"),
            "child must not inherit the parent conversation"
        );

        let transcript_path = outcome.transcript_path.clone().expect("transcript path");
        assert_eq!(transcript_path, transcripts.join(format!("{}.jsonl", outcome.agent_id)));
        let transcript = std::fs::read_to_string(&transcript_path).unwrap();
        let lines: Vec<&str> = transcript.lines().collect();
        assert_eq!(lines.len(), 2, "user prompt + assistant reply");
        assert!(lines[0].contains("Find widgets"), "{}", lines[0]);
        assert!(lines[1].contains("Final child report"), "{}", lines[1]);
        let meta_path = transcripts.join(format!("{}.json", outcome.agent_id));
        let metadata: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&meta_path).unwrap()).unwrap();
        assert_eq!(metadata["agent_type"], "explore");
        assert_eq!(metadata["description"], "find widgets");
        assert_eq!(metadata["model"], "test-model");
        assert_eq!(metadata["status"], "completed");
        assert_eq!(metadata["turns"], 1);
        assert!(metadata["prompt"].as_str().unwrap().starts_with("Find widgets"));
        // The parent context is untouched.
        assert_eq!(parent.messages.len(), 1);
    }

    #[tokio::test]
    async fn subagent_executes_tools_through_the_shared_pipeline() {
        let dir = TempDir::new("run-tools");
        let transcripts = dir.path().join("transcripts");
        let scripted = Arc::new(ScriptedProvider::new(vec![
            tool_use_reply(&[("c1", "grep", json!({"text": "needle"}))]),
            end_turn_reply("found needle"),
        ]));
        let parent = parent_context(
            scripted.clone() as Arc<dyn LlmProvider>,
            fake_tool_registry(),
            dir.path(),
            AgentRegistry::with_user_dir(dir.path(), None),
        );
        let snap = snapshot(&parent);
        let def = parent.agents.get(EXPLORE_AGENT).unwrap().clone();

        let outcome = run_subagent(
            &snap,
            &def,
            "find needle",
            SubagentOptions {
                description: "search".into(),
                transcript_dir: Some(transcripts.clone()),
                ..SubagentOptions::default()
            },
        )
        .await
        .unwrap();

        assert_eq!(outcome.text, "found needle");
        assert_eq!(outcome.turns, 2);
        assert_eq!(outcome.usage.input_tokens, 24);
        assert_eq!(outcome.usage.output_tokens, 14);

        let seen = scripted.seen();
        assert_eq!(seen.len(), 2);
        let results = tool_results_in_messages(&seen[1].messages);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].0, "c1");
        assert!(!results[0].1);
        assert_eq!(results[0].2, "grep:needle");

        // Transcript keeps both child turns (user, assistant tool_use, user tool_result, assistant).
        let transcript = std::fs::read_to_string(outcome.transcript_path.clone().unwrap()).unwrap();
        assert_eq!(transcript.lines().count(), 4, "{transcript}");
        assert!(transcript.contains("grep:needle"));
    }

    #[tokio::test]
    async fn run_subagent_reports_child_errors_and_persists_failed_metadata() {
        let dir = TempDir::new("run-fail");
        let transcripts = dir.path().join("transcripts");
        let scripted = Arc::new(ScriptedProvider::new(vec![ScriptedReply::Fail("boom".into())]));
        let parent = parent_context(
            scripted as Arc<dyn LlmProvider>,
            fake_tool_registry(),
            dir.path(),
            AgentRegistry::with_user_dir(dir.path(), None),
        );
        let snap = snapshot(&parent);
        let def = parent.agents.get(EXPLORE_AGENT).unwrap().clone();

        let err = run_subagent(
            &snap,
            &def,
            "find needle",
            SubagentOptions {
                description: "failing search".into(),
                transcript_dir: Some(transcripts.clone()),
                ..SubagentOptions::default()
            },
        )
        .await
        .unwrap_err();
        assert!(err.message.contains("subagent `explore` failed"), "{}", err.message);
        assert!(err.message.contains("boom"), "{}", err.message);

        let entries: Vec<PathBuf> = std::fs::read_dir(&transcripts)
            .unwrap()
            .filter_map(|entry| entry.ok().map(|entry| entry.path()))
            .collect();
        let meta = entries
            .iter()
            .find(|path| path.extension().and_then(|ext| ext.to_str()) == Some("json"))
            .expect("metadata file");
        let metadata: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(meta).unwrap()).unwrap();
        assert_eq!(metadata["status"], "failed");
        assert!(entries.iter().any(|path| path.extension().and_then(|ext| ext.to_str()) == Some("jsonl")));
        assert_eq!(metadata["description"], "failing search");
    }

    // ---------- fork context mode (design doc §2.8) ----------

    fn parent_with_pending_tool_use() -> AgentContext {
        let dir = TempDir::new("fork-derive");
        let scripted = Arc::new(ScriptedProvider::new(Vec::new()));
        let agents = AgentRegistry::with_user_dir(dir.path(), None);
        let mut parent = parent_context(
            scripted as Arc<dyn LlmProvider>,
            fake_tool_registry(),
            dir.path(),
            agents,
        );
        parent.user_context = UserContext {
            claude_md: Some("PARENT RULES".into()),
            current_date: "2026-12-21".into(),
        };
        let mut system_prompt = SystemPrompt::new();
        system_prompt.push_static("parent static section");
        system_prompt.push_dynamic("parent dynamic section");
        parent.system_prompt = system_prompt;
        let tool_use: ContentBlockParam = serde_json::from_value(json!({
            "type": "tool_use",
            "id": "toolu_fork_parent",
            "name": "agent",
            "input": {"description": "d", "prompt": "p"}
        }))
        .unwrap();
        parent.messages = vec![
            MessageParam::user("parent question"),
            MessageParam::assistant(MessageContentParam::Blocks(vec![tool_use])),
        ];
        parent
    }

    #[test]
    fn fork_child_reuses_parent_prefix_system_prompt_tools_and_model() {
        let mut parent = parent_with_pending_tool_use();
        parent.reasoning_effort = Some("medium".into());
        let parent_system = parent.system_prompt.render();
        let parent_messages_json = serde_json::to_value(&parent.messages).unwrap();
        let snap = snapshot(&parent);
        let def = parent.agents.get(GENERAL_PURPOSE_AGENT).unwrap().clone();

        let child = derive_child_context_for_run(
            &snap,
            &def,
            "what is 2+2?",
            "afork1234",
            Some("other-model"),
            None,
            SubagentContextMode::Fork,
            None,
        );

        // System prompt is byte-for-byte identical; tools are the exact same registry (so the
        // `agent` tool stays in the pool for cache consistency); model/provider inherit parent.
        assert_eq!(child.system_prompt.render(), parent_system);
        assert_eq!(child.system_prompt.sections(), parent.system_prompt.sections());
        assert!(Arc::ptr_eq(&child.tools, &parent.tools), "fork shares the parent tool registry");
        assert!(tool_names(&child).contains(&"agent".to_string()));
        assert_eq!(child.model, "test-model", "model override ignored for fork");
        assert_eq!(child.reasoning_effort.as_deref(), Some("medium"), "fork inherits reasoning effort");
        assert!(Arc::ptr_eq(&child.llm, &snap.llm), "fork reuses the parent provider");
        assert_eq!(child.user_context, parent.user_context, "user context inherited");
        assert_eq!(child.agent_depth, 1);
        assert!(Arc::ptr_eq(&child.permissions, &parent.permissions));
        assert!(Arc::ptr_eq(&child.hooks, &parent.hooks));
        assert!(Arc::ptr_eq(&child.agents, &parent.agents));
        assert!(child.compact == parent.compact);

        // Initial messages = parent messages + one user message with placeholder tool_result
        // blocks (one per parent tool_use) followed by the fork directive text block.
        assert_eq!(child.messages.len(), parent.messages.len() + 1);
        let child_prefix = serde_json::to_value(&child.messages[..parent.messages.len()]).unwrap();
        assert_eq!(child_prefix, parent_messages_json, "parent history is copied verbatim");
        let last = child.messages.last().unwrap();
        assert_eq!(last.kind(), "user");
        let last_content = last.content();
        let Some(MessageContentParam::Blocks(blocks)) = last_content.as_deref() else {
            panic!("fork directive message must be block content");
        };
        assert_eq!(blocks.len(), 2, "one placeholder tool_result + directive text");
        let ContentBlockParam::ToolResult(result) = &blocks[0] else {
            panic!("first block must be a tool_result: {:?}", blocks[0]);
        };
        assert_eq!(result.tool_use_id, "toolu_fork_parent");
        assert_eq!(result.is_error, Some(false));
        assert_eq!(
            result.content,
            Some(anthropic::types::messages::ToolResultBlockParamContent::Text(
                FORK_PLACEHOLDER_TOOL_RESULT.to_string()
            ))
        );
        let ContentBlockParam::Text(directive) = &blocks[1] else {
            panic!("second block must be directive text: {:?}", blocks[1]);
        };
        assert!(directive.text.contains("forked subagent"), "{}", directive.text);
        assert!(directive.text.contains("what is 2+2?"), "{}", directive.text);
        assert!(!directive.text.is_empty());

        // The child receives its own copy: mutating it never touches the parent history.
        let mut owned_child = child;
        owned_child.messages.push(MessageParam::user("child-only"));
        let followed = build_fork_messages(&snap.messages, "next");
        assert_eq!(snap.messages.len(), 2, "parent snapshot unchanged");
        assert_eq!(followed.len(), 3);
        assert_eq!(parent.messages.len(), 2, "parent context history untouched");
    }

    #[test]
    fn fork_messages_fall_back_to_plain_user_prompt_without_pending_tool_use() {
        // Empty parent history.
        let empty = build_fork_messages(&[], "do the thing");
        assert_eq!(empty.len(), 1);
        assert_eq!(message_text(&empty[0]), "do the thing");

        // Parent history ending in a plain user message.
        let history = vec![MessageParam::user("hello")];
        let messages = build_fork_messages(&history, "do the thing");
        assert_eq!(messages.len(), 2);
        assert_eq!(messages[0], history[0]);
        assert_eq!(message_text(&messages[1]), "do the thing");

        // Parent history ending in an assistant message without tool_use.
        let assistant = serde_json::from_value::<MessageParam>(json!({
            "role": "assistant",
            "content": [{"type": "text", "text": "plain reply"}]
        }))
        .unwrap();
        let messages = build_fork_messages(&[MessageParam::user("hi"), assistant], "next task");
        assert_eq!(messages.len(), 3);
        assert_eq!(message_text(messages.last().unwrap()), "next task");
    }

    #[test]
    fn fork_definition_mode_resolves_and_tool_override_wins() {
        let dir = TempDir::new("fork-mode-resolve");
        let scripted = Arc::new(ScriptedProvider::new(Vec::new()));
        let mut parent = parent_context(
            scripted as Arc<dyn LlmProvider>,
            fake_tool_registry(),
            dir.path(),
            AgentRegistry::with_user_dir(dir.path(), None),
        );
        let mut def = parent.agents.get(EXPLORE_AGENT).unwrap().clone();
        def.context = SubagentContextMode::Fork;
        def.isolation = Some("worktree".into());
        let _ = &mut parent;

        let default_options = SubagentOptions::default();
        assert_eq!(resolve_context_mode(&default_options, &def), SubagentContextMode::Fork);
        assert_eq!(resolve_isolation(&default_options, &def).as_deref(), Some("worktree"));

        let fresh_override = SubagentOptions {
            context: Some(SubagentContextMode::Fresh),
            isolation: None,
            ..SubagentOptions::default()
        };
        assert_eq!(resolve_context_mode(&fresh_override, &def), SubagentContextMode::Fresh);

        // Explore has omit_claude_md: true, but fork still inherits the parent user context
        // so the cached request prefix matches.
        let snap = snapshot(&parent);
        let child = derive_child_context_for_run(
            &snap,
            &def,
            "task",
            "a1234567890",
            None,
            None,
            SubagentContextMode::Fork,
            None,
        );
        assert!(child.user_context.has_claude_md() == parent.user_context.has_claude_md());
        assert_eq!(child.user_context, parent.user_context);
    }

    // ---------- reasoning effort inheritance & overrides ----------

    #[test]
    fn child_context_effort_resolution_precedence() {
        let dir = TempDir::new("effort-resolve");
        let scripted = Arc::new(ScriptedProvider::new(Vec::new()));
        let mut parent = parent_context(
            scripted as Arc<dyn LlmProvider>,
            fake_tool_registry(),
            dir.path(),
            AgentRegistry::with_user_dir(dir.path(), None),
        );
        parent.reasoning_effort = Some("medium".into());
        let snap = snapshot(&parent);

        // Definition effort overrides parent effort.
        let mut def = parent.agents.get(EXPLORE_AGENT).unwrap().clone();
        def.effort = Some("high".into());
        let child = derive_child_context(&snap, &def, "go", "ae1");
        assert_eq!(child.reasoning_effort.as_deref(), Some("high"));

        // No definition effort inherits parent.
        def.effort = None;
        let child = derive_child_context(&snap, &def, "go", "ae2");
        assert_eq!(child.reasoning_effort.as_deref(), Some("medium"));

        assert_eq!(
            resolve_reasoning_effort(Some("low".into()), Some("high"), Some(" max ")).as_deref(),
            Some("max")
        );
        assert_eq!(
            resolve_reasoning_effort(Some("low".into()), Some("high"), Some("bogus")).as_deref(),
            Some("high"),
            "invalid option effort falls back to definition effort"
        );
    }

    #[tokio::test]
    async fn run_subagent_sends_effort_from_options_def_or_parent() {
        let dir = TempDir::new("effort-run");
        let transcripts = dir.path().join("transcripts");
        let scripted = Arc::new(ScriptedProvider::new(vec![
            end_turn_reply("r1"),
            end_turn_reply("r2"),
            end_turn_reply("r3"),
            end_turn_reply("r4"),
        ]));
        let mut parent = parent_context(
            scripted.clone() as Arc<dyn LlmProvider>,
            fake_tool_registry(),
            dir.path(),
            AgentRegistry::with_user_dir(dir.path(), None),
        );
        parent.reasoning_effort = Some("medium".into());
        let snap = snapshot(&parent);
        let mut def = parent.agents.get(EXPLORE_AGENT).unwrap().clone();

        // 1. Definition `effort: high` is forwarded on the child's LlmTurnRequest.
        def.effort = Some("high".into());
        run_subagent(
            &snap,
            &def,
            "task 1",
            SubagentOptions {
                transcript_dir: Some(transcripts.clone()),
                ..SubagentOptions::default()
            },
        )
        .await
        .unwrap();

        // 2. Explicit tool-call `options.effort` overrides `def.effort`.
        run_subagent(
            &snap,
            &def,
            "task 2",
            SubagentOptions {
                effort: Some("LOW".into()),
                transcript_dir: Some(transcripts.clone()),
                ..SubagentOptions::default()
            },
        )
        .await
        .unwrap();

        // 3. Definition without effort inherits parent `medium`.
        def.effort = None;
        run_subagent(
            &snap,
            &def,
            "task 3",
            SubagentOptions {
                transcript_dir: Some(transcripts.clone()),
                ..SubagentOptions::default()
            },
        )
        .await
        .unwrap();

        // 4. Invalid override falls back to `def.effort` (`none` allowed and forwarded).
        def.effort = Some("none".into());
        run_subagent(
            &snap,
            &def,
            "task 4",
            SubagentOptions {
                effort: Some("not-a-level".into()),
                transcript_dir: Some(transcripts),
                ..SubagentOptions::default()
            },
        )
        .await
        .unwrap();

        let seen = scripted.seen();
        assert_eq!(seen.len(), 4);
        assert_eq!(seen[0].reasoning_effort.as_deref(), Some("high"));
        assert_eq!(seen[1].reasoning_effort.as_deref(), Some("low"));
        assert_eq!(seen[2].reasoning_effort.as_deref(), Some("medium"));
        assert_eq!(seen[3].reasoning_effort.as_deref(), Some("none"));
        assert_eq!(parent.reasoning_effort.as_deref(), Some("medium"), "parent ctx effort unchanged");
    }

    #[test]
    fn custom_agent_memory_replaces_memory_tool_and_injects_prompt() {
        use crate::agents::definition::{AgentMemoryScope, parse_agent_markdown};
        let dir = TempDir::new("agent-memory-child");
        let scripted = Arc::new(ScriptedProvider::new(Vec::new()));
        let parent = parent_context(
            scripted.clone() as Arc<dyn LlmProvider>,
            fake_tool_registry(),
            dir.path(),
            AgentRegistry::with_user_dir(dir.path(), None),
        );
        let snap = snapshot(&parent);
        let def = parse_agent_markdown(
            "---\nname: memo-worker\nmemory: project\ntools: read\n---\nRemember project facts.\n",
        )
        .unwrap();
        assert_eq!(def.memory, Some(AgentMemoryScope::Project));
        let child = derive_child_context(&snap, &def, "work", "a-mem");
        let names = tool_names(&child);
        assert_eq!(names, vec!["read", "memory", "respond_to_parent"], "{names:?}");
        let expected_root = crate::memory::agent_memory_dir("project", dir.path(), "memo-worker");
        assert_eq!(child.tool_ctx.cwd, dir.path());
        let rendered = child.system_prompt.render();
        assert!(rendered.contains("# Persistent Agent Memory"), "{rendered}");
        assert!(rendered.contains(&expected_root.display().to_string()), "{rendered}");
        assert!(rendered.contains("Use the `memory` tool"), "{rendered}");
        assert!(rendered.contains("Remember project facts."), "{rendered}");

        // Explicitly disallowing `memory` suppresses both the scoped tool and its prompt.
        let denied = parse_agent_markdown(
            "---\nname: memo-worker\nmemory: project\ndisallowed_tools: memory\n---\nBody.\n",
        )
        .unwrap();
        let child_denied = derive_child_context(&snap, &denied, "work", "a-mem2");
        assert!(!tool_names(&child_denied).contains(&"memory".to_string()));
        assert!(!child_denied.system_prompt.render().contains("# Persistent Agent Memory"));
    }
}
