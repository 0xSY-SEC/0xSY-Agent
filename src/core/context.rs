//! Agent context: everything one agent run needs (conversation state + configuration).

use crate::agents::registry::AgentRegistry;
use crate::agents::runtime::ParentAgentState;
use crate::config::{Config, ModelLimits, tool_output_dir};
use crate::context::attachments::AttachmentCollector;
use crate::context::compact::CompactSettings;
use crate::context::system_context::collect_system_context;
use crate::context::user_context::UserContext;
use crate::engagement::EngagementMode;
use crate::hooks::HookRunner;
use crate::permissions::{DenyPrompter, PermissionChecker, PermissionPrompter};
use crate::prompts::{self, SystemPrompt, SystemPromptInput};
use crate::providers::{LlmFactory, LlmProvider};
use crate::skills::SkillRegistry;
use crate::tasks::TaskRegistry;
use crate::tools::{ToolContext, ToolExecutionEnv, ToolRegistry};
use anthropic::types::messages::{ContentBlockParam, MessageContentParam, MessageParam};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

/// One inline base64 image attached to a live tool result (used to surface images in the
/// live partial transcript of a background subagent before its final transcript is written).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveToolImage {
    pub media_type: String,
    pub data_base64: String,
}

/// Shared map from `tool_use` id to the images of its result. The agent loop fills it while
/// executing tools; a background runner's live transcript writer reads it when flushing the
/// synthetic `tool_result` message for a turn.
pub type LiveToolImageMap =
    Arc<std::sync::Mutex<HashMap<String, Vec<LiveToolImage>>>>;

/// Conversation state and runtime configuration for one agent.
///
/// `messages` holds the full Anthropic-format history, including assistant messages with
/// their `tool_use` blocks and the user messages carrying `tool_result` blocks, so the
/// conversation can continue over multiple user prompts (REPL) or internal turns.
///
/// Things that are *not* part of `messages`:
/// * [`AgentContext::system_prompt`] — the segmented system prompt (static + dynamic).
/// * [`AgentContext::user_context`] — CLAUDE.md + current date, prepended to every request
///   as a meta user message by [`AgentContext::request_messages`].
pub struct AgentContext {
    pub model: String,
    /// Reasoning effort level sent with every model turn (`none` disables thinking; inherited
    /// from [`Config::reasoning_effort`] and by derived subagent contexts).
    pub reasoning_effort: Option<String>,
    pub system_prompt: SystemPrompt,
    pub messages: Vec<MessageParam>,
    pub tools: Arc<ToolRegistry>,
    pub llm: Arc<dyn LlmProvider>,
    /// Builds a provider for a different model id (subagent model overrides). Captured by
    /// [`AgentContext::from_config`] from the configuration; `None` on manually constructed
    /// contexts (overrides then fall back to the parent provider).
    pub llm_factory: Option<LlmFactory>,
    pub cwd: PathBuf,
    pub max_turns: u32,
    pub tool_ctx: ToolContext,
    /// L2 user context (CLAUDE.md + current date), snapshotted at session start.
    pub user_context: UserContext,
    /// L6 attachment providers, collected before every model request.
    pub attachments: AttachmentCollector,
    /// Context-window management settings (microcompact / autocompact).
    pub compact: CompactSettings,
    /// Per-model context-window metadata used to resolve the model-relative autocompact
    /// threshold at request time (from [`Config::model_limits`]; inherited by subagents).
    pub model_limits: Arc<HashMap<String, ModelLimits>>,
    /// Context size reported by the most recent model response (input + cache read +
    /// cache creation + output tokens). Used by the autocompact threshold check.
    pub last_context_tokens: Option<usize>,
    /// Permission rules + mode, consulted for every tool call by the execution pipeline.
    pub permissions: Arc<PermissionChecker>,
    /// Run-scoped inline skill `allowed-tools` allow rules (BUG-02). Lives only on this
    /// `AgentContext` (never in the shared `PermissionChecker` and never inherited by child
    /// agents); cleared on run entry/exit and new user turns.
    pub skill_allow_rules: Vec<crate::permissions::PermissionRule>,
    /// Resolves `Ask` permission decisions (default: non-interactive denial).
    pub prompter: Arc<dyn PermissionPrompter>,
    /// PreToolUse / PostToolUse / PostToolUseFailure hook runner.
    pub hooks: Arc<HookRunner>,
    /// Subagent definitions available to the `agent` tool (built-in + user + project).
    pub agents: Arc<AgentRegistry>,
    /// Skills available to the `skill` tool (built-in + user + project). Shared with
    /// derived subagent contexts.
    pub skills: Arc<SkillRegistry>,
    /// Character budget for the available-skills listing in the system prompt.
    pub skill_listing_char_budget: usize,
    /// Schedule background project-memory extraction after successful root-agent turns.
    pub memory_auto_extract: bool,
    /// Schedule background project-memory consolidation when the memory grows and the
    /// interval elapsed.
    pub memory_auto_consolidate: bool,
    /// Nesting depth: 0 for the main agent, parent + 1 for a subagent. The `agent` tool
    /// rejects calls at depth >= 1 (no nested subagents).
    pub agent_depth: u32,
    /// Background task registry (shared with subagent contexts and exposed to tools).
    pub tasks: Arc<TaskRegistry>,
    /// Task id of this agent when it runs as a background task (`None` for the main agent and
    /// synchronous subagents). Used to keep `TaskState::pending_messages` in sync.
    pub task_id: Option<String>,
    /// Cooperative cancel flag; checked at the start of every loop iteration and after every
    /// model response. `task_stop` sets it for background agents.
    pub cancel_flag: Option<Arc<AtomicBool>>,
    /// Inbox drained at the start of every loop iteration and appended to `messages` as user
    /// messages (messages queued by `send_message` while the agent is running).
    pub inbox: Option<Arc<tokio::sync::Mutex<Vec<String>>>>,
    /// Maximum time (ms) the main loop waits for running background tasks at `end_turn`.
    pub async_task_wait_timeout_ms: u64,
    /// Whether the `agent` tool launches subagents in the background by default when the
    /// call omits `run_in_background` (from [`Config::agent_background_default`]).
    pub agent_background_default: bool,
    /// Default maximum number of model turns for a subagent when neither the agent
    /// definition's `max_turns` frontmatter nor the `agent` call's `max_turns` parameter
    /// sets one (from [`Config::subagent_max_turns`]; default 50).
    pub subagent_max_turns: u32,
    /// Whether the main loop waits for background tasks at `end_turn` and injects their
    /// notifications before finishing the run (from [`Config::wait_background_on_end`]).
    /// Web sessions force this to `false`; the session supervisor auto-continues instead.
    pub wait_background_on_end: bool,
    /// Session identifier. The main agent persists its history to
    /// `<session_dir>/<session_id>.jsonl` and autocompact summaries to
    /// `<session_dir>/<session_id>.memory.md`.
    pub session_id: String,
    /// Caller identity for per-agent tab ownership (`"main"` for the main agent; subagent id
    /// for derived subagents). Threaded into tool calls as `ToolContext::caller_id`.
    pub caller_id: String,
    /// Directory holding session files (default `~/.0xsy/sessions`, overridable through
    /// `session_dir` in settings or `OXSY_SESSION_DIR` / `OXSY_HOME`).
    pub session_dir: PathBuf,
    /// Coordinator mode: the root agent only plans/delegates to background workers (its
    /// system prompt is the coordinator prompt, its tools are filtered by `main` and the
    /// `agent` tool always launches asynchronously). Subagent contexts inherit this flag;
    /// it has no effect for them because nested `agent` calls are rejected at depth >= 1.
    pub coordinator_mode: bool,
    /// Commander mode (「指挥」 conversational master controller): set by the Web layer from
    /// [`crate::session_meta::SessionMeta::commander`]. Only the root agent
    /// (`agent_depth == 0`) is restricted to the commander tool whitelist (request visibility
    /// and execution rejection in `core::agent_loop`); derived subagent contexts inherit the
    /// flag for session identity, but the gate ignores depth > 0 so workers keep the full
    /// inherited tool registry.
    pub commander_mode: bool,
    /// Engagement workflow mode (`red_team` default; SRC adds the path-by-path coverage
    /// workflow and forbids post-exploitation). Chosen per session and inherited by subagents.
    pub engagement_mode: EngagementMode,
    /// Optional JSON Schema constraining this agent's final structured result (set via
    /// [`AgentContext::set_output_format`]). `None` disables structured output completely.
    /// When `Some`, the agent loop advertises a virtual `structured_output` tool, validates
    /// candidate results with [`crate::core::structured::validate_value`] and only finishes
    /// once a conforming result is captured (within bounded retry budgets).
    pub output_schema: Option<serde_json::Value>,
    /// The structured result captured during the current/most recent agent loop run
    /// (validated against [`AgentContext::output_schema`]). Cleared when a loop run starts
    /// and when the output format is set or cleared.
    pub structured_output: Option<serde_json::Value>,
    /// Token usage store shared with providers (`None` in CLI/tests: no usage records).
    /// Injected by the Web/CLI layer; inherited by derived subagent contexts.
    pub usage_store: Option<Arc<crate::usage::UsageStore>>,
    /// Agent type for usage attribution: `"main"` for the root agent, the definition name
    /// for subagents. `from_config` leaves this `None` (the agent loop falls back to
    /// `"main"` at depth 0 and `"subagent"` otherwise).
    pub agent_type: Option<String>,
    /// Web run id (stringified) for grouping main/subagent calls of one run. Injected by the
    /// Web layer; inherited by derived subagent contexts.
    pub run_id: Option<String>,
    /// Display name of the project owning the session, snapshotted by the Web layer for
    /// usage attribution. Inherited by derived subagent contexts.
    pub project_name: Option<String>,
    /// Display title of the session, snapshotted by the Web layer for usage attribution.
    /// Inherited by derived subagent contexts.
    pub session_title: Option<String>,
    /// Project/session scope hard gate (injected by the Web layer from `Project.scope` or the
    /// session-level `SessionMeta.scope` override). Exposed to tools through the parent-agent
    /// snapshot and inherited by derived subagent contexts.
    pub scope: Option<Arc<crate::scope::ScopePolicy>>,
    /// Model that actually served the current run after a `llm_fallback_models` switch. Reset at
    /// the start of every agent-loop run; once set, later turns of the same run start from this
    /// model (`live_tool_images`-style sticky fallback) instead of paying the primary model's
    /// full retry/backoff sequence on every turn.
    pub run_effective_model: Option<String>,
    /// Provider built for [`AgentContext::run_effective_model`] through `llm_factory`; reused
    /// for the remaining turns of the same run.
    pub run_effective_llm: Option<Arc<dyn LlmProvider>>,
    /// Optional shared map filled by the agent loop with inline tool-result images so a
    /// background runner can render them in its live partial transcript.
    pub live_tool_images: Option<LiveToolImageMap>,
    /// Optional wake-up signal notified after the agent loop records the current turn's tool
    /// results (+ images) so a background runner's live transcript writer flushes promptly
    /// even while the next model request is still streaming.
    pub live_transcript_notify: Option<Arc<tokio::sync::Notify>>,
}

impl AgentContext {
    /// Build a context from the merged configuration, an LLM provider and a tool registry.
    ///
    /// Also snapshots everything the system prompt and user context need for the session:
    /// the CLAUDE.md hierarchy, git status, tool names and today's date.
    pub fn from_config(cfg: &Config, llm: Arc<dyn LlmProvider>, tools: Arc<ToolRegistry>) -> Self {
        let date = prompts::today_utc();
        let user_context = UserContext::load(&cfg.cwd, date.clone());
        let current_date_seed = user_context.current_date.clone();
        let system_context = collect_system_context(&cfg.cwd);

        let tool_names: Vec<String> = tools.names().into_iter().map(|s| s.to_string()).collect();
        let skills = Arc::new(SkillRegistry::new(&cfg.cwd));
        let system_prompt = if cfg.coordinator_mode {
            // Coordinator mode: replace the default static prompt with the coordinator
            // methodology and append only the dynamic environment section (no memory,
            // skills or deferred-tool sections).
            let mut prompt = SystemPrompt::new();
            prompt.push_static(prompts::coordinator_system_prompt_with_mode(
                &tool_names,
                cfg.engagement_mode,
            ));
            prompt.push_dynamic(prompts::env_info(&prompts::EnvInfo {
                cwd: &cfg.cwd,
                model: Some(&cfg.model),
                is_git_repo: system_context.is_git_repo,
                date: &date,
                platform: &prompts::current_platform(),
                shell: &prompts::current_shell(),
                os_version: &prompts::current_os_version(),
            }));
            prompt
        } else {
            let mut input = SystemPromptInput::new(&cfg.cwd, date);
            input.model = Some(cfg.model.clone());
            input.tool_names = tool_names;
            input.has_claude_md = user_context.has_claude_md();
            input.is_git_repo = system_context.is_git_repo;
            input.git_status = system_context.git_status;
            input.engagement_mode = cfg.engagement_mode;
            let mut prompt = prompts::build_system_prompt(&input);
            if let Some(section) = crate::memory::index_prompt_section(&cfg.cwd) {
                prompt.push_dynamic(section);
            }
            // Advertise model-invocable skills (omitted entirely when there are none).
            if let Some(section) = prompts::available_skills(&skills, cfg.skill_listing_char_budget) {
                prompt.push_dynamic(section);
            }
            // Deferred tools (MCP tools by default): list their names so the model knows what
            // `tool_search` can load. Only relevant when `tool_search` is registered.
            if tools.get(crate::tools::TOOL_SEARCH_NAME).is_some() {
                let deferred: Vec<String> = tools
                    .deferred_tools()
                    .iter()
                    .map(|tool| tool.name().to_string())
                    .collect();
                if let Some(section) = prompts::deferred_tools(&deferred) {
                    prompt.push_dynamic(section);
                }
            }
            prompt
        };

        let permissions = Arc::new(PermissionChecker::new(cfg.permission_mode, &cfg.permissions));
        let prompter: Arc<dyn PermissionPrompter> = Arc::new(DenyPrompter);
        let hooks = Arc::new(if cfg.hooks_enabled {
            HookRunner::new(&cfg.hooks)
        } else {
            HookRunner::disabled()
        });

        // A factory that builds a provider for an overridden subagent model from the same
        // configuration (endpoint, credentials, max_tokens). It only runs when a subagent
        // actually requests a different model.
        let llm_factory: LlmFactory = crate::providers::build_llm_factory_for_config(cfg);

        let tasks = Arc::new(TaskRegistry::new());
        let initial_session_id = crate::session::new_session_id();
        let session_dir = cfg
            .session_dir
            .clone()
            .unwrap_or_else(crate::session::default_session_dir);
        // BUG-53: per-session tool outputs/results live under `<session_dir>/tool-results/<sid>/`
        // (not in the shared `~/.0xsy/tool-output` directory or `/tmp`) so session deletion and
        // TTL sweeps can remove them. Falls back to the legacy directory only for invalid ids.
        let session_tool_output_dir =
            crate::session::session_tool_results_dir(&session_dir, &initial_session_id)
                .unwrap_or_else(tool_output_dir);
        let tool_ctx = ToolContext {
            caller_id: Some("main".to_string()),
            session_id: Some(initial_session_id.clone()),
            project_id: None,
            cwd: cfg.cwd.clone(),
            bash_timeout_ms: cfg.bash_timeout_ms,
            max_result_size_chars: cfg.max_result_size_chars,
            tool_output_dir: session_tool_output_dir,
            parent_agent: None,
            parent_tool_use_id: None,
            subagent_event_tx: None,
            skills: Some(Arc::clone(&skills)),
            tasks: Some(Arc::clone(&tasks)),
            tools: Some(Arc::clone(&tools)),
            traffic: None,
        };

        Self {
            model: cfg.model.clone(),
            reasoning_effort: cfg.reasoning_effort.clone(),
            system_prompt,
            messages: Vec::new(),
            tools,
            llm,
            llm_factory: Some(llm_factory),
            cwd: cfg.cwd.clone(),
            max_turns: cfg.max_turns,
            tool_ctx,
            user_context,
            attachments: AttachmentCollector::with_defaults_at(current_date_seed),
            compact: CompactSettings::from_config(cfg),
            model_limits: Arc::new(cfg.model_limits.clone()),
            last_context_tokens: None,
            permissions,
            skill_allow_rules: Vec::new(),
            prompter,
            hooks,
            agents: Arc::new(AgentRegistry::new(&cfg.cwd)),
            skills,
            skill_listing_char_budget: cfg.skill_listing_char_budget,
            memory_auto_extract: cfg.memory_auto_extract,
            memory_auto_consolidate: cfg.memory_auto_consolidate,
            agent_depth: 0,
            tasks,
            task_id: None,
            cancel_flag: None,
            inbox: None,
            async_task_wait_timeout_ms: cfg.async_task_wait_timeout_ms,
            agent_background_default: cfg.agent_background_default,
            subagent_max_turns: cfg.subagent_max_turns,
            wait_background_on_end: cfg.wait_background_on_end,
            session_id: initial_session_id,
            caller_id: "main".to_string(),
            session_dir: session_dir.clone(),
            coordinator_mode: cfg.coordinator_mode,
            commander_mode: false,
            engagement_mode: cfg.engagement_mode,
            output_schema: None,
            structured_output: None,
            // Usage attribution is injected by the Web/CLI layer once a session store exists.
            usage_store: None,
            agent_type: None,
            run_id: None,
            project_name: None,
            session_title: None,
            scope: None,
            run_effective_model: None,
            run_effective_llm: None,
            live_tool_images: None,
            live_transcript_notify: None,
        }
    }

    /// Pin this context to an existing session id (for example when resuming a persisted
    /// session) so further turns keep writing to the same transcript.
    pub fn with_session_id(mut self, session_id: impl Into<String>) -> Self {
        self.session_id = session_id.into();
        self.tool_ctx.session_id = Some(self.session_id.clone());
        // Keep the per-session tool-results directory aligned with the pinned session id
        // (BUG-53); invalid ids keep the previous directory.
        if let Some(dir) = crate::session::session_tool_results_dir(&self.session_dir, &self.session_id) {
            self.tool_ctx.tool_output_dir = dir;
        }
        self
    }

    /// Bundle the per-call execution state (current tool context + permission and hook
    /// policy). Cheap to clone and safe to move into concurrent tool tasks.
    ///
    /// The returned tool context carries a [`ParentAgentState`] snapshot of this context so
    /// the `agent` tool can derive subagent contexts at call time.
    pub fn execution_env(&self) -> ToolExecutionEnv {
        let mut tool_ctx = self.tool_ctx.clone();
        if tool_ctx.session_id.is_none() {
            tool_ctx.session_id = Some(self.session_id.clone());
        }
        tool_ctx.caller_id = Some(self.caller_id.clone());
        tool_ctx.skills = Some(Arc::clone(&self.skills));
        tool_ctx.tasks = Some(Arc::clone(&self.tasks));
        tool_ctx.tools = Some(Arc::clone(&self.tools));
        tool_ctx.parent_agent = Some(Arc::new(ParentAgentState::from_context(self)));
        ToolExecutionEnv {
            tool_ctx,
            permissions: Arc::clone(&self.permissions),
            skill_allow_rules: Arc::new(self.skill_allow_rules.clone()),
            prompter: Arc::clone(&self.prompter),
            hooks: Arc::clone(&self.hooks),
        }
    }

    /// Append a user text message to the history.
    ///
    /// When `text` is a skill expansion produced by `expand_slash_command` (or the inline
    /// `skill` tool, starting with `# Skill: <name>`) and that skill declares a valid
    /// `effort` frontmatter value, `reasoning_effort` is updated accordingly (persisting on
    /// this context until the next override).
    pub fn push_user_message(&mut self, text: impl Into<String>) {
        let text = text.into();
        self.apply_slash_skill_effort(&text);
        self.messages.push(MessageParam::user(text));
    }

    /// Apply an effort override string to `reasoning_effort` when it is a valid level
    /// (`none`, `low`, `medium`, `high`, `xhigh`, `max`, case-insensitive). Returns the
    /// normalized level that was applied, or `None` when `effort` was `None`/invalid
    /// (leaving `reasoning_effort` unchanged).
    pub fn apply_skill_effort(&mut self, effort: Option<&str>) -> Option<String> {
        let level = effort.and_then(crate::skills::expansion::parse_effort)?;
        self.reasoning_effort = Some(level.clone());
        Some(level)
    }

    /// Detect `# Skill: <name>\n...` slash-command expansions and apply the skill's
    /// `effort` frontmatter (if any and valid) to `reasoning_effort`.
    pub(crate) fn apply_slash_skill_effort(&mut self, text: &str) {
        let Some(first_line) = text.lines().next() else { return };
        let Some(name) = first_line.strip_prefix("# Skill: ").map(str::trim) else {
            return;
        };
        if name.is_empty() {
            return;
        }
        let effort = self
            .skills
            .get(name)
            .filter(|skill| skill.context == crate::skills::definition::SkillContext::Inline)
            .and_then(|skill| skill.effort.clone());
        if let Some(raw) = effort {
            if self.apply_skill_effort(Some(&raw)).is_none() {
                tracing::warn!(skill = %name, effort = %raw, "ignoring invalid skill effort value");
            }
        }
    }

    /// Require the final result of the next agent loop run to conform to `schema`.
    ///
    /// `schema` must be a JSON object or a JSON boolean (`true` / `false` schema); any other
    /// value is ignored (with a warning logged) and leaves the context unchanged. Setting a
    /// valid schema clears any previously captured `structured_output`.
    pub fn set_output_format(&mut self, schema: serde_json::Value) {
        if let Err(err) = self.try_set_output_format(schema) {
            tracing::warn!(%err, "ignoring invalid output format schema");
        }
    }

    /// [`AgentContext::set_output_format`] with an explicit error result for callers that
    /// want to surface validation feedback instead of logging a warning.
    pub fn try_set_output_format(&mut self, schema: serde_json::Value) -> Result<(), String> {
        if !schema.is_object() && !schema.is_boolean() {
            return Err(format!(
                "output schema must be a JSON object or boolean schema, got {}",
                schema
            ));
        }
        self.output_schema = Some(schema);
        self.structured_output = None;
        Ok(())
    }

    /// Disable structured output and clear any captured `structured_output`.
    pub fn clear_output_format(&mut self) {
        self.output_schema = None;
        self.structured_output = None;
    }

    /// Take ownership of the captured structured result, leaving `None` in its place.
    pub fn take_structured_output(&mut self) -> Option<serde_json::Value> {
        self.structured_output.take()
    }

    /// Borrow the captured structured result without consuming it.
    pub fn structured_output(&self) -> Option<&serde_json::Value> {
        self.structured_output.as_ref()
    }

    /// Begin a new user turn with a plain-text prompt, keeping the history legal for the
    /// next Messages API request.
    ///
    /// This replaces the old destructive "trim trailing user messages" behavior, which could
    /// both leave an unpaired assistant `tool_use` behind (a hard 400 from the API) and
    /// silently delete the user's real prompt. The invariants it establishes are:
    ///
    /// * every assistant `tool_use` block is paired with a `tool_result` (a failed round that
    ///   died between pushing the assistant message and pushing its results gets an
    ///   `is_error` interruption placeholder from
    ///   [`crate::session_meta::repair_dangling_tool_results`]);
    /// * the history never ends with two separate user messages: the new prompt is *merged*
    ///   into a trailing user message as extra text blocks, placed after any `tool_result`
    ///   blocks so the block order stays valid. Both the old and the new prompt text survive.
    pub fn begin_user_turn(&mut self, text: impl Into<String>) {
        let text = text.into();
        self.apply_slash_skill_effort(&text);
        self.begin_user_turn_content(MessageContentParam::Text(text));
    }

    /// [`AgentContext::begin_user_turn`] for a fully-built user message (for example a rich
    /// message carrying image/text blocks). Only the message content is used; its role must be
    /// `user`.
    pub fn begin_user_turn_param(&mut self, message: MessageParam) {
        let content = match message {
            MessageParam::User(user) => user.content,
            other => other
                .content()
                .map(|content| content.into_owned())
                .unwrap_or_else(|| MessageContentParam::Text(String::new())),
        };
        self.begin_user_turn_content(content);
    }

    /// Begin a user turn for an explicit *interrupt*: the cancelled turn is replaced by the
    /// new prompt.
    ///
    /// A web `mode: "interrupt"` message cancels the in-flight run and starts a fresh turn;
    /// the cancelled turn's prompt (which the user chose to replace) is dropped. Only a
    /// trailing plain-text prompt is removed — never a `tool_result`-carrying message, so no
    /// assistant `tool_use` can be left unpaired. Every other history shape falls back to
    /// [`AgentContext::begin_user_turn_content`], which merges/repairs instead of dropping.
    pub fn replace_cancelled_turn(&mut self, text: impl Into<String>) {
        let text = text.into();
        self.apply_slash_skill_effort(&text);
        let trailing_plain_prompt = self.messages.last().is_some_and(|message| {
            message.kind() == "user"
                && crate::session_meta::user_message_has_text(message)
                && !message
                    .content()
                    .as_deref()
                    .is_some_and(crate::session_meta::content_has_tool_result)
        });
        if trailing_plain_prompt {
            self.messages.pop();
        }
        self.begin_user_turn_content(MessageContentParam::Text(text));
    }

    /// [`AgentContext::begin_user_turn`] with explicit message content.
    ///
    /// This is the real user-input entry point: it ends the previous turn, so it also clears
    /// the run-scoped inline skill `allowed-tools` (a new user turn starts with a clean
    /// allow-rule set).
    pub fn begin_user_turn_content(&mut self, content: MessageContentParam) {
        // A new user turn never inherits an earlier turn's inline skill `allowed-tools`.
        self.skill_allow_rules.clear();
        self.append_user_content(content);
    }

    /// Append internal (non-turn-ending) user content to the history without clearing the
    /// run-scoped inline skill `allowed-tools` (A-17).
    ///
    /// Used for loop-internal injections (task notifications, inbox delivery, attachments,
    /// retry/continuation reminders): they keep the current run and turn alive, so the inline
    /// skill's `allowed-tools` must stay in effect. Still repairs dangling `tool_use` blocks
    /// and merges into a trailing user message so two consecutive user messages can never be
    /// produced (A-13).
    pub fn inject_user_content(&mut self, content: MessageContentParam) {
        self.append_user_content(content);
    }

    /// Shared append/merge path for user content. Repairs dangling `tool_use` blocks and
    /// merges into a trailing user message; never clears run-scoped skill allow rules.
    fn append_user_content(&mut self, content: MessageContentParam) {
        // Complete any dangling `tool_use` blocks first: a failed round can leave the history
        // ending in an assistant message whose tool calls never got results. Without this the
        // next request is rejected by the API.
        crate::session_meta::repair_dangling_tool_results(&mut self.messages);

        // Continuation / auto-continue callers use this method only to repair history before
        // the loop injects inbox or task-notification messages. An empty placeholder must not
        // become an extra user message (and must never create two consecutive user messages).
        if content_is_empty(&content) {
            return;
        }

        // Merge into a trailing user message (never drop a real prompt). `repair_dangling`
        // may have just appended an interruption `tool_result` user message; merging the new
        // prompt into it keeps `tool_result` blocks first, which is the legal block order.
        if let Some(last) = self.messages.last_mut()
            && last.kind() == "user"
        {
            merge_user_content(last, content);
            return;
        }
        self.messages.push(MessageParam::user(content));
    }

    /// The messages sent with the next model request: the user-context meta message first,
    /// then the conversation history. The real providers normalize this wire payload
    /// (moving the meta message off index 0 and merging it into the trailing user message,
    /// see `providers::normalize_request_messages`) so the API request never starts with two
    /// consecutive `user` messages and the volatile date does not break the cached prefix.
    /// Both providers (Anthropic in `providers/llm.rs`, OpenAI in `providers/openai.rs`) call
    /// that helper immediately before building the wire request; token estimation and
    /// compaction operate on `self.messages` (which never contains the meta message), so no
    /// consumer other than the provider normalization point sees meta at index 0.
    /// `self.messages` itself is left untouched, so the meta message is never persisted or
    /// replayed twice.
    pub fn request_messages(&self) -> Vec<MessageParam> {
        let mut messages = Vec::with_capacity(self.messages.len() + 1);
        messages.push(self.user_context.meta_message());
        messages.extend(self.messages.iter().cloned());
        messages
    }
}

/// Append `content` to an existing user message's content so the message stays valid: every
/// `tool_result` block keeps its leading position and the new blocks are appended after it.
fn content_is_empty(content: &MessageContentParam) -> bool {
    match content {
        MessageContentParam::Text(text) => text.trim().is_empty(),
        MessageContentParam::Blocks(blocks) => blocks.is_empty(),
        _ => true,
    }
}

fn merge_user_content(message: &mut MessageParam, content: MessageContentParam) {
    let MessageParam::User(user) = message else {
        return;
    };
    let incoming: Vec<ContentBlockParam> = match content {
        MessageContentParam::Text(text) => vec![ContentBlockParam::text(text)],
        MessageContentParam::Blocks(blocks) => blocks,
        // A provider shape this SDK version cannot model. Historically this arises only from
        // replayed forward-compatible content, never from user prompts, so it is dropped.
        _ => Vec::new(),
    };
    if incoming.is_empty() {
        return;
    }
    match &mut user.content {
        MessageContentParam::Blocks(blocks) => blocks.extend(incoming),
        MessageContentParam::Text(existing) => {
            // Text-only trailing user message (no tool_result): merge the text so the history
            // never carries the same prompt as two consecutive user messages.
            let joined = incoming
                .iter()
                .filter_map(|block| match block {
                    ContentBlockParam::Text(text) => Some(text.text.clone()),
                    _ => None,
                })
                .collect::<Vec<_>>()
                .join("\n\n");
            if incoming.len() == 1 && !joined.is_empty() {
                if existing.trim().is_empty() {
                    *existing = joined;
                } else {
                    existing.push_str("\n\n");
                    existing.push_str(&joined);
                }
            } else {
                let mut blocks = vec![ContentBlockParam::text(std::mem::take(existing))];
                blocks.extend(incoming);
                user.content = MessageContentParam::Blocks(blocks);
            }
        }
        // The trailing message itself is an unmodeled shape: fall back to the incoming content.
        _ => user.content = MessageContentParam::Blocks(incoming),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::system_context::init_test_repo;
    use crate::providers::{LlmError, LlmProvider, LlmTurnRequest, LlmTurnResponse, TextCallback, ThinkingCallback};
    use anthropic::types::messages::MessageContentParam;
    use async_trait::async_trait;
    use std::path::Path;

    struct NoopProvider;

    #[async_trait]
    impl LlmProvider for NoopProvider {
        async fn stream_turn<'a>(
            &'a self,
            _req: LlmTurnRequest<'a>,
            _on_text: TextCallback<'a>,
            _on_thinking: ThinkingCallback<'a>,
        ) -> Result<LlmTurnResponse, LlmError> {
            Err(LlmError::new("noop"))
        }
    }

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("oxsy-agentctx-{label}-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir.canonicalize().unwrap())
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn cfg_for(cwd: &Path) -> Config {
        Config { model: "test-model".into(), cwd: cwd.to_path_buf(), ..Config::default() }
    }

    #[test]
    fn from_config_builds_user_context_and_system_prompt() {
        let dir = TempDir::new("claude-md");
        std::fs::write(dir.path().join("CLAUDE.md"), "Always end your final reply with the word PINEAPPLE.").unwrap();

        let mut registry = ToolRegistry::new();
        registry.register(Arc::new(crate::tools::BashTool::new()));
        let ctx = AgentContext::from_config(&cfg_for(dir.path()), Arc::new(NoopProvider), Arc::new(registry));

        // CLAUDE.md was loaded into the user context (request message 0), not into history.
        assert!(ctx.user_context.has_claude_md());
        assert!(ctx.messages.is_empty());
        // Web-layer usage attribution fields start unset and are injected by the caller.
        assert!(ctx.project_name.is_none());
        assert!(ctx.session_title.is_none());
        let meta = ctx.user_context.render_meta_message();
        assert!(meta.contains("# claudeMd"));
        assert!(meta.contains("PINEAPPLE"));
        assert!(meta.contains("# currentDate"));

        // The system prompt gained the memory section and the env section.
        let rendered = ctx.system_prompt.render();
        assert!(rendered.contains("# Memory"));
        assert!(rendered.contains("CLAUDE.md"));
        assert!(rendered.contains("Today's date: 20"));
        assert!(rendered.contains(&dir.path().display().to_string()));
        assert!(rendered.contains("`bash`"));
        // Tools are interpolated from the registry: only `bash` is registered.
        assert!(!rendered.contains("`glob`"));
    }

    #[test]
    fn from_config_collects_git_status_snapshot() {
        let dir = TempDir::new("git-repo");
        if init_test_repo(dir.path()).is_none() {
            eprintln!("skipping git status test: git is not available");
            return;
        }

        let cfg = Config {
            model: "test-model".into(),
            cwd: dir.path().to_path_buf(),
            ..Config::default()
        };
        let ctx = AgentContext::from_config(&cfg, Arc::new(NoopProvider), Arc::new(ToolRegistry::new()));
        let rendered = ctx.system_prompt.render();
        assert!(rendered.contains("# gitStatus"), "{rendered}");
        assert!(rendered.contains("Current branch: "), "{rendered}");
        assert!(rendered.contains("initial commit"), "{rendered}");
        assert!(rendered.contains("Is a git repository: Yes"), "{rendered}");
        // gitStatus is a dynamic section (after the boundary).
        let dynamic = ctx.system_prompt.dynamic_sections();
        assert!(dynamic.iter().any(|s| s.starts_with("# gitStatus")), "{dynamic:?}");
        // The available-skills section is appended after gitStatus when skills exist.
        assert!(dynamic.last().unwrap().starts_with("# Available skills"));
    }

    #[test]
    fn request_messages_prepends_user_context_without_storing_it() {
        let ctx_dir = TempDir::new("request-messages-cwd");
        let mut registry = ToolRegistry::new();
        registry.register(Arc::new(crate::tools::BashTool::new()));
        let mut ctx = AgentContext::from_config(&cfg_for(ctx_dir.path()), Arc::new(NoopProvider), Arc::new(registry));
        ctx.user_context = UserContext::date_only("2026-12-21");
        ctx.push_user_message("hello");

        let request = ctx.request_messages();
        assert_eq!(request.len(), 2);
        assert_eq!(request[0].kind(), "user");
        let meta = request[0].content().unwrap();
        let MessageContentParam::Text(meta_text) = meta.as_ref() else {
            panic!("meta message must be text");
        };
        assert!(meta_text.contains("<system-reminder>"));
        assert!(meta_text.contains("Today's date is 2026-12-21."));
        assert_eq!(request[1].content().unwrap().as_ref(), &MessageContentParam::Text("hello".into()));

        // History itself is unchanged: no meta message stored.
        assert_eq!(ctx.messages.len(), 1);
        assert_eq!(ctx.messages[0].content().unwrap().as_ref(), &MessageContentParam::Text("hello".into()));
    }

    #[test]
    fn request_messages_are_wire_normalized_without_invalid_roles_or_leading_date() {
        let ctx_dir = TempDir::new("request-messages-normalize");
        let mut registry = ToolRegistry::new();
        registry.register(Arc::new(crate::tools::BashTool::new()));
        let mut ctx = AgentContext::from_config(&cfg_for(ctx_dir.path()), Arc::new(NoopProvider), Arc::new(registry));
        ctx.user_context = UserContext::date_only("2026-12-21");
        ctx.push_user_message("hello");

        // Both real providers (Anthropic in providers/llm.rs and OpenAI in providers/openai.rs)
        // run `normalize_request_messages` on the wire payload built from `request_messages()`.
        // The raw prepend stays an internal representation (history itself is never mutated);
        // normalizing moves the volatile meta reminder off index 0 so the request starts with
        // the real user prompt, never has consecutive user messages, and keeps the prompt-cache
        // prefix free of the date.
        let normalized = crate::providers::normalize_request_messages(&ctx.request_messages());
        assert_eq!(normalized.len(), 1, "{normalized:?}");
        assert_eq!(normalized[0].kind(), "user");
        let content = normalized[0].content().unwrap();
        let MessageContentParam::Text(text) = content.as_ref() else {
            panic!("merged user message must be text");
        };
        assert!(text.starts_with("hello\n\n<system-reminder>"), "{text}");
        assert!(text.contains("Today's date is 2026-12-21."), "{text}");

        // History still stores only the real prompt.
        assert_eq!(ctx.messages.len(), 1);
        assert_eq!(ctx.messages[0].content().unwrap().as_ref(), &MessageContentParam::Text("hello".into()));
    }

    #[test]
    fn request_messages_normalize_keeps_tool_result_blocks_first() {
        let ctx_dir = TempDir::new("request-messages-tool-result");
        let mut registry = ToolRegistry::new();
        registry.register(Arc::new(crate::tools::BashTool::new()));
        let mut ctx = AgentContext::from_config(&cfg_for(ctx_dir.path()), Arc::new(NoopProvider), Arc::new(registry));
        ctx.user_context = UserContext::date_only("2026-12-21");
        ctx.messages.push(MessageParam::user("do it"));
        let assistant: MessageParam = serde_json::from_value(serde_json::json!({
            "role": "assistant",
            "content": [{"type": "tool_use", "id": "t1", "name": "bash", "input": {}}]
        }))
        .unwrap();
        ctx.messages.push(assistant);
        let tool_result: MessageParam = serde_json::from_value(serde_json::json!({
            "role": "user",
            "content": [{"type": "tool_result", "tool_use_id": "t1", "content": "ok"}]
        }))
        .unwrap();
        ctx.messages.push(tool_result);

        let normalized = crate::providers::normalize_request_messages(&ctx.request_messages());
        let roles: Vec<&str> = normalized.iter().map(MessageParam::kind).collect();
        assert_eq!(roles, vec!["user", "assistant", "user"]);
        let last = serde_json::to_value(&normalized[2]).unwrap();
        let blocks = last["content"].as_array().expect("blocks");
        assert_eq!(blocks[0]["type"], "tool_result", "{blocks:?}");
        assert_eq!(blocks.last().unwrap()["type"], "text", "{blocks:?}");
        assert!(
            blocks.last().unwrap()["text"].as_str().unwrap().contains("Today's date is 2026-12-21."),
            "{blocks:?}"
        );
    }

    #[test]
    fn from_config_loads_agents_and_execution_env_attaches_parent_snapshot() {
        let dir = TempDir::new("agents");
        std::fs::create_dir_all(dir.path().join(".0xsy").join("agents")).unwrap();
        std::fs::write(
            dir.path().join(".0xsy").join("agents").join("project-agent.md"),
            "---\nname: project-agent\ndescription: project agent\ntools: read\n---\nDo it.\n",
        )
        .unwrap();

        let ctx = AgentContext::from_config(
            &cfg_for(dir.path()),
            Arc::new(NoopProvider),
            Arc::new(ToolRegistry::new()),
        );
        assert_eq!(ctx.agent_depth, 0);
        assert!(ctx.llm_factory.is_some());
        assert_eq!(ctx.reasoning_effort.as_deref(), Some("none"), "initialized from Config default");
        assert!(ctx.agents.get("project-agent").is_some(), "project .0xsy/agents loaded");
        assert!(ctx.agents.get("general-purpose").is_some());
        assert!(ctx.agents.get("explore").is_some());

        let env = ctx.execution_env();
        let parent = env.tool_ctx.parent_agent.as_ref().expect("parent snapshot attached");
        assert_eq!(parent.agent_depth, 0);
        assert_eq!(parent.model, "test-model");
        assert!(Arc::ptr_eq(&parent.tools, &ctx.tools));
        assert!(Arc::ptr_eq(&parent.agents, &ctx.agents));
        assert!(Arc::ptr_eq(&parent.skills, &ctx.skills));
        assert!(ctx.tool_ctx.parent_agent.is_none(), "base tool_ctx stays free of a parent handle");
    }

    #[test]
    fn from_config_loads_project_skills_into_prompt_and_tool_context() {
        let dir = TempDir::new("skills");
        let skill_dir = dir.path().join(".0xsy").join("skills").join("greet");
        std::fs::create_dir_all(&skill_dir).unwrap();
        std::fs::write(
            skill_dir.join("SKILL.md"),
            "---\nname: greet\ndescription: Greet the user in pirate style\n---\nSay arrr: $ARGUMENTS\n",
        )
        .unwrap();

        let ctx = AgentContext::from_config(
            &cfg_for(dir.path()),
            Arc::new(NoopProvider),
            Arc::new(ToolRegistry::new()),
        );

        let greet = ctx.skills.get("greet").expect("project skill loaded");
        assert_eq!(greet.description, "Greet the user in pirate style");
        assert!(ctx.skills.get(crate::skills::COMMIT_SKILL_NAME).is_some(), "builtin skill present");
        assert!(Arc::ptr_eq(
            ctx.tool_ctx.skills.as_ref().expect("tool_ctx carries skills"),
            &ctx.skills
        ));

        let rendered = ctx.system_prompt.render();
        assert!(rendered.contains("# Available skills"), "{rendered}");
        assert!(rendered.contains("- greet: Greet the user in pirate style"), "{rendered}");
        assert!(rendered.contains("Use the `skill` tool to invoke a skill by name"), "{rendered}");
        assert!(
            ctx.system_prompt.dynamic_sections().last().unwrap().starts_with("# Available skills"),
            "skills section is dynamic (after the cache boundary)"
        );

        // The listing obeys the configured budget.
        let tiny = Config {
            skill_listing_char_budget: 40,
            ..cfg_for(dir.path())
        };
        let tiny_ctx = AgentContext::from_config(
            &tiny,
            Arc::new(NoopProvider),
            Arc::new(ToolRegistry::new()),
        );
        let section = tiny_ctx
            .system_prompt
            .dynamic_sections()
            .iter()
            .find(|s| s.starts_with("# Available skills"))
            .expect("skills section with tiny budget");
        assert!(section.contains("truncated"), "{section}");
        assert!(!section.contains("- greet: Greet the user in pirate style"), "{section}");
    }

    #[test]
    fn from_config_injects_tool_registry_and_lists_deferred_tools() {
        use crate::tools::contract::{Tool, ToolError, ToolResult};
        use crate::tools::{ToolRegistry as Registry, ToolSearchTool};

        struct Deferred;

        #[async_trait]
        impl Tool for Deferred {
            fn name(&self) -> &str {
                "mcp__fake__echo"
            }
            fn description(&self) -> &str {
                "Echo a message"
            }
            fn input_schema(&self) -> serde_json::Value {
                serde_json::json!({"type": "object", "properties": {}})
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

        let dir = TempDir::new("deferred");

        // A deferred tool without `tool_search` is not advertised in the prompt.
        let mut plain = Registry::new();
        plain.register(Arc::new(crate::tools::BashTool::new()));
        plain.register(Arc::new(Deferred));
        let ctx = AgentContext::from_config(&cfg_for(dir.path()), Arc::new(NoopProvider), Arc::new(plain));
        assert!(!ctx.system_prompt.render().contains("# Deferred tools"));

        // With `tool_search` registered, the deferred names appear in a dynamic section and
        // the tool context carries the registry.
        let mut full = Registry::new();
        full.register(Arc::new(crate::tools::BashTool::new()));
        full.register(Arc::new(Deferred));
        full.register(Arc::new(ToolSearchTool::new()));
        let ctx = AgentContext::from_config(&cfg_for(dir.path()), Arc::new(NoopProvider), Arc::new(full));
        let rendered = ctx.system_prompt.render();
        assert!(rendered.contains("# Deferred tools"), "{rendered}");
        assert!(rendered.contains("- mcp__fake__echo"), "{rendered}");
        assert!(rendered.contains("Use the `tool_search` tool to load their schemas"), "{rendered}");
        let deferred_section = ctx
            .system_prompt
            .dynamic_sections()
            .iter()
            .find(|section| section.starts_with("# Deferred tools"))
            .expect("deferred tools section is dynamic");
        assert!(deferred_section.contains("mcp__fake__echo"), "{deferred_section}");

        // Deferred tool omitted from the SDK list; tool_search and normal tools are present.
        let sdk_names: Vec<String> = ctx
            .tools
            .to_sdk_tools()
            .iter()
            .filter_map(|tool| {
                let value = serde_json::to_value(tool).ok()?;
                value.get("name").and_then(|name| name.as_str()).map(str::to_string)
            })
            .collect();
        assert!(sdk_names.contains(&"tool_search".to_string()), "{sdk_names:?}");
        assert!(sdk_names.contains(&"bash".to_string()), "{sdk_names:?}");
        assert!(!sdk_names.contains(&"mcp__fake__echo".to_string()), "{sdk_names:?}");

        // ToolContext (base and per-call execution env) exposes the agent's registry.
        assert!(Arc::ptr_eq(ctx.tool_ctx.tools.as_ref().expect("tool_ctx carries tools"), &ctx.tools));
        let env = ctx.execution_env();
        assert!(Arc::ptr_eq(env.tool_ctx.tools.as_ref().expect("execution_env carries tools"), &ctx.tools));
        let parent = env.tool_ctx.parent_agent.as_ref().expect("parent snapshot");
        assert!(Arc::ptr_eq(&parent.tools, &ctx.tools));
    }

    #[test]
    fn from_config_generates_unique_session_ids_and_honors_configured_session_dir() {
        let dir = TempDir::new("session-fields");
        let session_dir = dir.path().join("custom-sessions");
        let cfg = Config {
            session_dir: Some(session_dir.clone()),
            ..cfg_for(dir.path())
        };
        let one = AgentContext::from_config(&cfg, Arc::new(NoopProvider), Arc::new(ToolRegistry::new()));
        let two = AgentContext::from_config(&cfg, Arc::new(NoopProvider), Arc::new(ToolRegistry::new()));
        assert!(!one.session_id.is_empty());
        assert_ne!(one.session_id, two.session_id, "each new context gets a fresh session id");
        assert_eq!(one.session_dir, session_dir, "configured session_dir is used");
        assert_eq!(
            one.tool_ctx.tool_output_dir,
            crate::session::session_tool_results_dir(&session_dir, &one.session_id).unwrap(),
            "tool outputs are session-scoped under <session_dir>/tool-results/<sid>"
        );

        // Without a configured dir the default `~/.0xsy/sessions` (or OXSY_HOME override) applies.
        let default_ctx = AgentContext::from_config(
            &cfg_for(dir.path()),
            Arc::new(NoopProvider),
            Arc::new(ToolRegistry::new()),
        );
        assert_eq!(default_ctx.session_dir, crate::session::default_session_dir());

        // `with_session_id` pins an existing id (resume) for both the context and its
        // tool context / execution environment.
        let resumed = one.with_session_id("existing-session");
        assert_eq!(resumed.session_id, "existing-session");
        assert_eq!(resumed.session_dir, session_dir);
        assert_eq!(
            resumed.tool_ctx.session_id.as_deref(),
            Some("existing-session"),
            "with_session_id must overwrite the initial tool_ctx.session_id"
        );
        assert_eq!(
            resumed.execution_env().tool_ctx.session_id.as_deref(),
            Some("existing-session"),
            "execution_env must expose the resumed session id to tools"
        );
        assert_eq!(
            resumed.tool_ctx.tool_output_dir,
            crate::session::session_tool_results_dir(&session_dir, "existing-session").unwrap(),
            "with_session_id re-points the per-session tool output directory"
        );
    }

    #[test]
    fn cancel_flag_flows_into_parent_snapshot_and_tool_context() {
        let dir = TempDir::new("cancel-flow");
        let mut ctx = AgentContext::from_config(
            &cfg_for(dir.path()),
            Arc::new(NoopProvider),
            Arc::new(ToolRegistry::new()),
        );
        assert!(ctx.execution_env().tool_ctx.cancel_flag().is_none());
        let flag = Arc::new(AtomicBool::new(false));
        ctx.cancel_flag = Some(Arc::clone(&flag));
        let env = ctx.execution_env();
        let got = env.tool_ctx.cancel_flag().expect("cancel flag exposed to tools");
        assert!(Arc::ptr_eq(&got, &flag));
        flag.store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(env.tool_ctx.cancel_flag().unwrap().load(std::sync::atomic::Ordering::SeqCst));
    }

    #[test]
    fn scope_flows_from_agent_context_into_tool_context_and_derived_children() {
        let dir = TempDir::new("scope-flow");
        let mut ctx = AgentContext::from_config(
            &cfg_for(dir.path()),
            Arc::new(NoopProvider),
            Arc::new(ToolRegistry::new()),
        );
        assert!(ctx.scope.is_none(), "from_config leaves scope None for the Web layer to inject");
        assert!(ctx.execution_env().tool_ctx.scope().is_none());

        let scope = Arc::new(crate::scope::ScopePolicy {
            domains: vec!["example.com".into()],
            cidrs: vec!["10.0.0.0/8".into()],
            ..crate::scope::ScopePolicy::default()
        });
        ctx.scope = Some(Arc::clone(&scope));
        let env = ctx.execution_env();
        let got = env.tool_ctx.scope().expect("scope exposed to tools via parent snapshot");
        assert!(Arc::ptr_eq(&got, &scope));

        let parent = ParentAgentState::from_context(&ctx);
        assert!(parent.scope.as_ref().is_some_and(|s| Arc::ptr_eq(s, &scope)));
        let def = ctx.agents.get("general-purpose").expect("builtin general-purpose agent");
        let fresh = crate::agents::runtime::derive_child_context(
            &parent,
            def,
            "do scoped work",
            "agent-scope-fresh",
        );
        assert!(
            fresh.scope.as_ref().is_some_and(|s| Arc::ptr_eq(s, &scope)),
            "fresh child inherits parent scope"
        );
        let fresh_env = fresh.execution_env();
        assert!(
            fresh_env.tool_ctx.scope().as_ref().is_some_and(|s| Arc::ptr_eq(s, &scope)),
            "derived child tools see the inherited scope"
        );
    }

    #[test]
    fn commander_mode_defaults_false_and_derived_children_keep_full_tools() {
        let dir = TempDir::new("commander-child");
        let mut registry = ToolRegistry::new();
        for tool in crate::tools::builtin_tools() {
            registry.register(tool);
        }
        let mut ctx = AgentContext::from_config(
            &cfg_for(dir.path()),
            Arc::new(NoopProvider),
            Arc::new(registry),
        );
        assert!(!ctx.commander_mode, "from_config leaves commander mode off");
        ctx.commander_mode = true;
        let parent = ParentAgentState::from_context(&ctx);
        assert!(parent.commander_mode, "parent snapshot carries the flag");

        let def = ctx.agents.get("general-purpose").expect("builtin general-purpose");
        let child = crate::agents::runtime::derive_child_context(
            &parent,
            def,
            "run recon and pentest work",
            "agent-commander-child",
        );
        assert_eq!(child.agent_depth, 1, "derived children are never depth 0");
        assert!(child.commander_mode, "child inherits the session flag for identity");
        for tool in ["bash", "read", "browser", "traffic_replay", "js_analyze", "recon_platform"] {
            assert!(
                child.tools.get(tool).is_some(),
                "commander child keeps full tool registry entry `{tool}`"
            );
        }
        let env = child.execution_env();
        assert!(
            env.tool_ctx.tools.as_ref().is_some_and(|tools| tools.get("bash").is_some()),
            "derived child execution env exposes the full tool registry"
        );
    }

    #[test]
    fn skills_section_is_absent_without_any_skills() {
        let empty = Arc::new(SkillRegistry::from_skills(Vec::new()));
        assert!(prompts::available_skills(&empty, 8_000).is_none());

        // Building the prompt without pushing the section leaves no skills heading.
        let input = SystemPromptInput::new("/work/project", "2026-12-21");
        let prompt = prompts::build_system_prompt(&input);
        assert!(!prompt.render().contains("# Available skills"));
    }

    #[test]
    fn background_defaults_flow_from_config_into_context_and_parent_snapshot() {
        let dir = TempDir::new("bg-config");
        let defaults = AgentContext::from_config(
            &cfg_for(dir.path()),
            Arc::new(NoopProvider),
            Arc::new(ToolRegistry::new()),
        );
        assert!(defaults.agent_background_default, "background-by-default is on by default");
        assert!(defaults.wait_background_on_end, "wait at end_turn is on by default");
        assert_eq!(defaults.subagent_max_turns, crate::config::DEFAULT_SUBAGENT_MAX_TURNS);
        assert_eq!(defaults.subagent_max_turns, 50);

        let cfg = Config {
            agent_background_default: false,
            wait_background_on_end: false,
            subagent_max_turns: 17,
            ..cfg_for(dir.path())
        };
        let ctx = AgentContext::from_config(
            &cfg,
            Arc::new(NoopProvider),
            Arc::new(ToolRegistry::new()),
        );
        assert!(!ctx.agent_background_default);
        assert!(!ctx.wait_background_on_end);
        assert_eq!(ctx.subagent_max_turns, 17);
        let env = ctx.execution_env();
        let parent = env.tool_ctx.parent_agent.as_ref().expect("parent snapshot attached");
        assert!(!parent.agent_background_default);
        assert!(!parent.wait_background_on_end);
        assert_eq!(parent.subagent_max_turns, 17);
    }

    #[test]
    fn coordinator_mode_uses_coordinator_prompt_and_env_only() {
        let dir = TempDir::new("coordinator-prompt");
        std::fs::write(dir.path().join("CLAUDE.md"), "SECRET CLAUDE MD RULE").unwrap();
        let cfg = Config {
            coordinator_mode: true,
            ..cfg_for(dir.path())
        };
        let mut registry = ToolRegistry::new();
        for tool in crate::tools::builtin_tools() {
            registry.register(tool);
        }
        let registry = registry.filter_to_names(crate::prompts::COORDINATOR_TOOL_NAMES);
        let ctx = AgentContext::from_config(&cfg, Arc::new(NoopProvider), Arc::new(registry));

        assert!(ctx.coordinator_mode);
        let rendered = ctx.system_prompt.render();
        // Coordinator methodology replaces the default static sections.
        assert!(rendered.contains("coordinator"), "{rendered}");
        assert!(rendered.contains("<task-notification>"), "{rendered}");
        assert!(rendered.contains("based on your findings"), "{rendered}");
        assert!(
            !rendered.contains("You are 0xSY-Agent, an interactive CLI agent"),
            "default intro must not be present"
        );
        assert!(!rendered.contains("# Doing tasks"), "default static sections omitted");
        // Only one static section (the coordinator prompt) plus the dynamic env section.
        assert_eq!(ctx.system_prompt.static_sections().len(), 1);
        assert_eq!(ctx.system_prompt.dynamic_sections().len(), 1);
        let env = &ctx.system_prompt.dynamic_sections()[0];
        assert!(env.starts_with("# Environment"), "{env}");
        assert!(env.contains(&format!("Working directory: {}", dir.path().display())), "{env}");
        assert!(env.contains("Today's date: 20"), "{env}");
        assert!(env.contains("Platform: "), "{env}");
        // No memory/skills sections are added in coordinator mode.
        assert!(!rendered.contains("# Memory"), "{rendered}");
        assert!(!rendered.contains("SECRET CLAUDE MD RULE"), "{rendered}");
        assert!(!rendered.contains("# Available skills"), "{rendered}");
        // The prompt lists only the tools that are actually registered.
        let tools_section = rendered.split("# Available tools").nth(1).expect("available tools");
        for tool in ["agent", "send_message", "task_stop", "task_output"] {
            assert!(tools_section.contains(&format!("`{tool}`")), "{tools_section}");
        }
        assert!(!tools_section.contains("`bash`"), "{tools_section}");

        // Default (non-coordinator) config keeps the normal prompt and flag false.
        let normal = AgentContext::from_config(
            &cfg_for(dir.path()),
            Arc::new(NoopProvider),
            Arc::new(ToolRegistry::new()),
        );
        assert!(!normal.coordinator_mode);
        assert!(
            normal
                .system_prompt
                .render()
                .contains("You are 0xSY-Agent, an autonomous security assessment and penetration-testing agent")
        );
    }

    #[test]
    fn coordinator_prompt_hides_coverage_in_red_team_and_shows_it_in_src() {
        let dir = TempDir::new("coordinator-mode-coverage");
        let mut registry = ToolRegistry::new();
        for tool in crate::tools::builtin_tools() {
            registry.register(tool);
        }
        let registry =
            Arc::new(registry.filter_to_names(crate::prompts::COORDINATOR_TOOL_NAMES));
        let red = AgentContext::from_config(
            &Config { coordinator_mode: true, ..cfg_for(dir.path()) },
            Arc::new(NoopProvider),
            Arc::clone(&registry),
        );
        let red_prompt = red.system_prompt.render();
        assert!(red_prompt.contains("`blackboard`"), "{red_prompt}");
        assert!(
            !red_prompt.contains("`coverage`"),
            "red-team coordinator must not advertise coverage: {red_prompt}"
        );
        assert!(!red_prompt.contains("# Main agent role: SRC mode"), "{red_prompt}");

        let src = AgentContext::from_config(
            &Config {
                coordinator_mode: true,
                engagement_mode: EngagementMode::Src,
                ..cfg_for(dir.path())
            },
            Arc::new(NoopProvider),
            registry,
        );
        assert_eq!(src.engagement_mode, EngagementMode::Src);
        let sr_prompt = src.system_prompt.render();
        assert!(sr_prompt.contains("`coverage`"), "{sr_prompt}");
        assert!(sr_prompt.contains("# Main agent role: SRC mode"), "{sr_prompt}");
        assert!(sr_prompt.contains("coverage(action=\"next\""), "{sr_prompt}");
    }

    #[test]
    fn output_format_setters_and_getters_manage_state() {
        let dir = TempDir::new("output-format");
        let mut ctx = AgentContext::from_config(
            &cfg_for(dir.path()),
            Arc::new(NoopProvider),
            Arc::new(ToolRegistry::new()),
        );
        assert!(ctx.output_schema.is_none());
        assert!(ctx.structured_output.is_none());

        let schema = serde_json::json!({"type": "object", "required": ["ok"]});
        ctx.set_output_format(schema.clone());
        assert_eq!(ctx.output_schema.as_ref(), Some(&schema));
        assert!(ctx.structured_output.is_none());

        ctx.structured_output = Some(serde_json::json!({"ok": true}));
        assert_eq!(ctx.structured_output(), Some(&serde_json::json!({"ok": true})));
        // Non-consuming getter leaves the value in place.
        assert_eq!(ctx.structured_output().and_then(|v| v.get("ok")).and_then(|v| v.as_bool()), Some(true));

        let taken = ctx.take_structured_output();
        assert_eq!(taken, Some(serde_json::json!({"ok": true})));
        assert!(ctx.structured_output.is_none());
        assert!(ctx.take_structured_output().is_none());

        // Setting a new format clears any prior captured result.
        ctx.structured_output = Some(serde_json::json!(1));
        ctx.set_output_format(serde_json::json!(true));
        assert_eq!(ctx.output_schema, Some(serde_json::json!(true)));
        assert!(ctx.structured_output.is_none());

        // Invalid (non-object, non-boolean) schemas are rejected without clobbering state.
        ctx.set_output_format(serde_json::json!(42));
        assert_eq!(ctx.output_schema, Some(serde_json::json!(true)));
        assert!(ctx.try_set_output_format(serde_json::json!("bad")).is_err());

        ctx.clear_output_format();
        assert!(ctx.output_schema.is_none());
        assert!(ctx.structured_output.is_none());
    }

    #[test]
    fn apply_skill_effort_and_slash_user_message_set_reasoning_effort() {
        let dir = TempDir::new("skill-effort");
        let mut ctx = AgentContext::from_config(
            &cfg_for(dir.path()),
            Arc::new(NoopProvider),
            Arc::new(ToolRegistry::new()),
        );
        ctx.reasoning_effort = Some("high".to_string());
        assert_eq!(ctx.apply_skill_effort(Some(" LOW ")), Some("low".to_string()));
        assert_eq!(ctx.reasoning_effort.as_deref(), Some("low"));
        assert_eq!(ctx.apply_skill_effort(Some("bogus")), None);
        assert_eq!(ctx.reasoning_effort.as_deref(), Some("low"), "invalid effort leaves prior level");
        assert_eq!(ctx.apply_skill_effort(None), None);
        assert_eq!(ctx.reasoning_effort.as_deref(), Some("low"));

        // Slash expansion text `# Skill: <name>\n\n<body>` applies that skill's effort.
        let mut skill = crate::skills::definition::SkillDefinition {
            name: "fast".into(),
            description: "fast".into(),
            when_to_use: None,
            body: "Do it quickly".into(),
            allowed_tools: Vec::new(),
            argument_hint: None,
            arguments: Vec::new(),
            model: None,
            effort: Some("medium".into()),
            disable_model_invocation: false,
            user_invocable: true,
            context: crate::skills::definition::SkillContext::Inline,
            agent: None,
            paths: Vec::new(),
            base_dir: None,
            source: crate::skills::definition::SkillSource::Project,
        };
        ctx.skills = Arc::new(SkillRegistry::from_skills(vec![skill.clone()]));
        ctx.push_user_message("# Skill: fast\n\nDo it quickly");
        assert_eq!(ctx.reasoning_effort.as_deref(), Some("medium"));

        // A plain user message mentioning the text does not re-trigger unless it starts with the header.
        skill.effort = Some("low".into());
        ctx.skills = Arc::new(SkillRegistry::from_skills(vec![skill]));
        ctx.push_user_message("Please mention # Skill: fast inline");
        assert_eq!(ctx.reasoning_effort.as_deref(), Some("medium"));
    }

    // ---------- begin_user_turn keeps history legal (P1 regression) ----------

    fn ctx_for_turn(dir: &TempDir) -> AgentContext {
        AgentContext::from_config(
            &cfg_for(dir.path()),
            Arc::new(NoopProvider),
            Arc::new(ToolRegistry::new()),
        )
    }

    fn assistant_tool_use(id: &str) -> MessageParam {
        use anthropic::types::messages::{TextBlockParam, ToolUseBlockParam};
        let tool_use = ToolUseBlockParam::builder()
            .id(id)
            .name("bash")
            .input(serde_json::json!({"command": "false"}))
            .build();
        MessageParam::assistant(MessageContentParam::Blocks(vec![
            ContentBlockParam::Text(TextBlockParam::new("running a tool")),
            ContentBlockParam::ToolUse(tool_use),
        ]))
    }

    fn tool_result_ids(message: &MessageParam) -> Vec<String> {
        let content = message.content();
        let Some(MessageContentParam::Blocks(blocks)) = content.as_deref() else {
            return Vec::new();
        };
        blocks
            .iter()
            .filter_map(|block| match block {
                ContentBlockParam::ToolResult(result) => Some(result.tool_use_id.clone()),
                _ => None,
            })
            .collect()
    }

    fn tool_use_ids(message: &MessageParam) -> Vec<String> {
        let content = message.content();
        let Some(MessageContentParam::Blocks(blocks)) = content.as_deref() else {
            return Vec::new();
        };
        blocks
            .iter()
            .filter_map(|block| match block {
                ContentBlockParam::ToolUse(tool_use) => Some(tool_use.id.clone()),
                _ => None,
            })
            .collect()
    }

    fn text_of(message: &MessageParam) -> String {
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

    /// Asserts the API-visible invariants of a history: no two consecutive user messages and
    /// every assistant `tool_use` paired with a `tool_result` on the immediately following
    /// user message.
    fn assert_history_legal(messages: &[MessageParam]) {
        for window in messages.windows(2) {
            assert!(
                !(window[0].kind() == "user" && window[1].kind() == "user"),
                "history has two consecutive user messages: {messages:?}"
            );
        }
        for (index, message) in messages.iter().enumerate() {
            let ids = tool_use_ids(message);
            if ids.is_empty() {
                continue;
            }
            let next = messages
                .get(index + 1)
                .unwrap_or_else(|| panic!("assistant tool_use without a following message: {message:?}"));
            assert_eq!(next.kind(), "user", "tool_use must be followed by a tool_result user message");
            let results = tool_result_ids(next);
            for id in ids {
                assert!(results.contains(&id), "tool_use {id} has no matching tool_result: {messages:?}");
            }
        }
    }

    #[test]
    fn begin_user_turn_pairs_dangling_tool_use_and_keeps_new_prompt() {
        let dir = TempDir::new("turn-assistant-tool-use");
        let mut ctx = ctx_for_turn(&dir);
        ctx.push_user_message("do the thing");
        // A failed round that pushed the assistant tool_use but never its tool_result.
        ctx.messages.push(assistant_tool_use("toolu_1"));

        ctx.begin_user_turn("second question");

        assert_history_legal(&ctx.messages);
        // assistant tool_use, then a user message carrying the interruption tool_result AND the
        // new prompt (merged, not dropped).
        assert_eq!(ctx.messages.len(), 3, "{:?}", ctx.messages);
        assert_eq!(tool_use_ids(&ctx.messages[1]), vec!["toolu_1".to_string()]);
        assert_eq!(tool_result_ids(&ctx.messages[2]), vec!["toolu_1".to_string()]);
        assert_eq!(text_of(&ctx.messages[2]), "second question");
    }

    #[test]
    fn begin_user_turn_after_trailing_tool_result_merges_into_one_legal_user_message() {
        let dir = TempDir::new("turn-tool-result");
        let mut ctx = ctx_for_turn(&dir);
        ctx.push_user_message("run the tool");
        ctx.messages.push(assistant_tool_use("toolu_2"));
        let result_block = ContentBlockParam::ToolResult(
            anthropic::types::messages::ToolResultBlockParam::new("toolu_2").content("exit 0"),
        );
        ctx.messages.push(MessageParam::user(MessageContentParam::Blocks(vec![result_block])));

        ctx.begin_user_turn("follow-up");

        assert_history_legal(&ctx.messages);
        assert_eq!(ctx.messages.len(), 3, "no extra user message, tool_result kept: {:?}", ctx.messages);
        assert_eq!(tool_result_ids(&ctx.messages[2]), vec!["toolu_2".to_string()]);
        assert_eq!(text_of(&ctx.messages[2]), "follow-up");
    }

    #[test]
    fn begin_user_turn_after_real_user_prompt_merges_without_dropping_text() {
        let dir = TempDir::new("turn-real-user");
        let mut ctx = ctx_for_turn(&dir);
        ctx.push_user_message("hello");
        ctx.messages.push(MessageParam::assistant(MessageContentParam::Text("hi there".into())));
        // The previous turn died after appending the user's prompt but before any reply.
        ctx.push_user_message("unanswered real prompt");

        ctx.begin_user_turn("next prompt");

        assert_history_legal(&ctx.messages);
        assert_eq!(ctx.messages.len(), 3, "prompts merged, nothing dropped: {:?}", ctx.messages);
        let merged = text_of(&ctx.messages[2]);
        assert!(merged.contains("unanswered real prompt"), "{merged}");
        assert!(merged.contains("next prompt"), "{merged}");
    }

    #[test]
    fn begin_user_turn_with_empty_content_only_repairs_history() {
        let dir = TempDir::new("turn-empty-content");
        let mut ctx = ctx_for_turn(&dir);
        ctx.push_user_message("hello");
        ctx.messages.push(MessageParam::assistant(MessageContentParam::Text("hi there".into())));

        // Continuation / auto-continue use an empty placeholder: it must not become a user
        // message, otherwise the next inbox/notification injection creates two users in a row.
        ctx.begin_user_turn_content(MessageContentParam::Blocks(Vec::new()));
        assert_eq!(ctx.messages.len(), 2, "empty content must not append: {:?}", ctx.messages);
        assert_history_legal(&ctx.messages);

        // With a dangling tool_use, repair still runs, but still no extra empty user message.
        ctx.messages.push(assistant_tool_use("toolu_empty"));
        ctx.begin_user_turn_content(MessageContentParam::Blocks(Vec::new()));
        assert_eq!(ctx.messages.len(), 4, "only the placeholder tool_result was added: {:?}", ctx.messages);
        assert_history_legal(&ctx.messages);
    }

    #[test]
    fn begin_user_turn_param_merges_rich_message_blocks() {
        let dir = TempDir::new("turn-rich");
        let mut ctx = ctx_for_turn(&dir);
        ctx.push_user_message("first");
        ctx.messages
            .push(MessageParam::assistant(MessageContentParam::Text("reply".into())));
        ctx.push_user_message("previous prompt");
        // A rich user message (image + text) delivered as a prebuilt MessageParam.
        let rich = serde_json::from_value::<MessageParam>(serde_json::json!({
            "role": "user",
            "content": [
                {"type": "text", "text": "look at this"},
            ]
        }))
        .unwrap();
        ctx.begin_user_turn_param(rich);

        assert_history_legal(&ctx.messages);
        let last = ctx.messages.last().unwrap();
        assert!(text_of(last).contains("previous prompt"), "{:?}", ctx.messages);
        assert!(text_of(last).contains("look at this"), "{:?}", ctx.messages);
    }

    #[test]
    fn internal_injections_preserve_run_scoped_skill_allow_rules() {
        let dir = TempDir::new("turn-inject-rules");
        let mut ctx = ctx_for_turn(&dir);
        ctx.push_user_message("use the skill");
        ctx.messages.push(assistant_tool_use("toolu_skill"));
        let result_block = ContentBlockParam::ToolResult(
            anthropic::types::messages::ToolResultBlockParam::new("toolu_skill").content("ok"),
        );
        ctx.messages.push(MessageParam::user(MessageContentParam::Blocks(vec![result_block])));
        ctx.skill_allow_rules = crate::permissions::parse_allow_rules(&["Read".to_string()]);
        assert!(!ctx.skill_allow_rules.is_empty());

        // Internal injection merges into the trailing tool_result message and keeps the
        // run-scoped inline skill rules in effect (A-17).
        ctx.inject_user_content(MessageContentParam::Text("task notification".into()));
        assert_eq!(ctx.skill_allow_rules.len(), 1, "internal injection must not clear skill rules");
        assert_history_legal(&ctx.messages);
        assert_eq!(tool_result_ids(ctx.messages.last().unwrap()), vec!["toolu_skill".to_string()]);
        assert!(text_of(ctx.messages.last().unwrap()).contains("task notification"));

        // Internal injection still repairs a dangling tool_use without clearing the rules.
        ctx.messages.push(assistant_tool_use("toolu_after"));
        ctx.inject_user_content(MessageContentParam::Text("date rollover".into()));
        assert_eq!(ctx.skill_allow_rules.len(), 1);
        assert_history_legal(&ctx.messages);
        assert_eq!(tool_result_ids(ctx.messages.last().unwrap()), vec!["toolu_after".to_string()]);
        assert!(text_of(ctx.messages.last().unwrap()).contains("date rollover"));

        // A real new user turn clears them (original behavior preserved).
        ctx.begin_user_turn_content(MessageContentParam::Text("next real turn".into()));
        assert!(ctx.skill_allow_rules.is_empty(), "a new user turn must clear skill rules");
        assert!(text_of(ctx.messages.last().unwrap()).contains("next real turn"));
    }
}
