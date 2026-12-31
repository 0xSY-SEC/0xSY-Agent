//! `skill` tool: invoke a skill by name (design doc §7.5, §7.6).
//!
//! The tool looks up the [`SkillDefinition`] in the registry attached to
//! [`ToolContext::skills`] (or carried by [`ToolContext::parent_agent`]) and expands its body
//! with [`expand_skill_with_shell`] (arguments + embedded `` !`<command>` `` fragments).
//!
//! * **inline** (default): returns the expanded prompt as the `tool_result` content
//!   (`# Skill: <name>\n\n<expanded body>`), which the model then follows in the current
//!   conversation;
//! * **fork** (`context: fork`): runs the expanded body as the prompt of a synchronous
//!   subagent via [`crate::agents::runtime::run_subagent`] — the agent type comes from the
//!   skill's `agent` field (falling back to `general-purpose`), the skill's `model`
//!   overrides the child model, and `allowed-tools` narrows the child tool pool on top of
//!   the agent definition's tool set. Only the child's final report is returned:
//!   `Skill "<name>" completed (forked execution).\n\n<wrapped report>` (the report body goes
//!   through `wrap_subagent_report`, the same untrusted-content frame used for `agent`
//!   results); the child's progress deltas never reach the parent stream.
//!
//! `is_read_only` and `is_concurrency_safe` are both `false`: invoking a skill changes the
//! model's subsequent behaviour and only one skill should run at a time.

use crate::agents::registry::GENERAL_PURPOSE_AGENT;
use crate::agents::runtime::{SubagentOptions, run_subagent, wrap_subagent_report};
use crate::permissions::PermissionDecision;
use crate::skills::definition::{SkillContext, SkillDefinition};
use crate::skills::expansion::{EmbeddedShellPolicy, expand_skill_with_shell_guarded};
use crate::skills::registry::SkillRegistry;
use crate::tools::contract::{Tool, ToolContext, ToolError, ToolResult};
use crate::tools::util::input_schema_for;
use async_trait::async_trait;
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::Value;
use std::path::PathBuf;

pub const SKILL_DESCRIPTION: &str = "Invoke a skill by name. A skill is a reusable prompt workflow listed in your \
available-skills section. Calling this tool expands the skill's markdown prompt and returns it as the tool result; \
follow the returned instructions. Pass optional `args` for skills that accept arguments (substituted for \
`$ARGUMENTS` and `$1`..`$9`). Only invoke skills listed in your available-skills section — do not guess skill \
names. Skills run inline in the current conversation unless the skill is configured with `context: fork`, in which \
case it runs in an isolated subagent and only its final report is returned.";

/// Input schema for the `skill` tool.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct SkillInput {
    /// Name of the skill to invoke (a leading `/` is ignored).
    pub name: String,
    /// Optional arguments passed to the skill (`$ARGUMENTS` / `$1`..`$9`).
    #[serde(default)]
    pub args: Option<String>,
}

/// The `skill` tool.
#[derive(Debug, Default, Clone)]
pub struct SkillTool {
    /// Where forked-skill subagent transcripts are written. `None` uses the runtime default
    /// (`~/.0xsy/agents`, or a temp directory without a home directory).
    transcript_dir: Option<PathBuf>,
}

impl SkillTool {
    pub fn new() -> Self {
        Self::default()
    }

    /// Create a tool whose forked-skill subagents persist transcripts under `dir` (tests /
    /// custom deployments).
    pub fn with_transcript_dir(dir: impl Into<PathBuf>) -> Self {
        Self { transcript_dir: Some(dir.into()) }
    }
}

struct ParsedSkillInput {
    name: String,
    args: Option<String>,
}

fn parse_input(input: &Value) -> Result<ParsedSkillInput, String> {
    let name = match input.get("name").and_then(Value::as_str).map(str::trim) {
        Some(raw) if !raw.is_empty() => {
            let name = raw.trim_start_matches('/').trim().to_string();
            if name.is_empty() {
                return Err("skill: `name` must not be empty".to_string());
            }
            name
        }
        Some(_) => return Err("skill: `name` must not be empty".to_string()),
        None => return Err("skill: `name` is required and must be a string".to_string()),
    };
    let args = input.get("args").and_then(Value::as_str).map(str::to_string);
    Ok(ParsedSkillInput { name, args })
}

/// The skill registry for this call: attached directly to the tool context, or carried by
/// the parent-agent snapshot when the context was derived from one.
fn registry_from_ctx(ctx: &ToolContext) -> Option<&SkillRegistry> {
    ctx.skills
        .as_deref()
        .or_else(|| ctx.parent_agent.as_ref().map(|parent| parent.skills.as_ref()))
}

fn unknown_skill_message(name: &str, registry: &SkillRegistry) -> String {
    let names = registry.names();
    let available = if names.is_empty() { "none".to_string() } else { names.join(", ") };
    format!("skill: unknown skill `{name}` (available: {available})")
}

fn model_disabled_message(skill: &SkillDefinition) -> String {
    format!("skill `{}` cannot be invoked by the model", skill.name)
}

#[async_trait]
impl Tool for SkillTool {
    fn name(&self) -> &str {
        "skill"
    }

    fn description(&self) -> &str {
        SKILL_DESCRIPTION
    }

    fn input_schema(&self) -> Value {
        input_schema_for::<SkillInput>()
    }

    fn is_read_only(&self, _input: &Value) -> bool {
        false
    }

    fn is_concurrency_safe(&self, _input: &Value) -> bool {
        false
    }

    fn validate_input(&self, input: &Value, ctx: &ToolContext) -> Result<(), String> {
        let parsed = parse_input(input)?;
        let registry = registry_from_ctx(ctx)
            .ok_or_else(|| "skill: no skill registry available in this context".to_string())?;
        let Some(skill) = registry.get(&parsed.name) else {
            return Err(unknown_skill_message(&parsed.name, registry));
        };
        if skill.disable_model_invocation {
            return Err(model_disabled_message(skill));
        }
        Ok(())
    }

    fn permission_subject(&self, input: &Value) -> Option<String> {
        parse_input(input).ok().map(|parsed| parsed.name)
    }

    /// Tool-level permission check (mirrors the design's `Skill` rules):
    ///
    /// * deny / ask / allow rules (`Skill(name)`, `Skill(prefix:*)`, aliases canonicalized
    ///   by the permission layer) run before this check in the generic pipeline;
    /// * skills that only use safe properties (no `allowed-tools` / hooks) are auto-allowed;
    /// * skills declaring `allowed-tools` require confirmation (`Ask`) unless an allow rule
    ///   matches. `dontAsk` turns that `Ask` into a denial; `bypassPermissions` still allows.
    fn check_permissions(&self, input: &Value, ctx: &ToolContext) -> PermissionDecision {
        let Ok(parsed) = parse_input(input) else {
            return PermissionDecision::Allow;
        };
        let Some(registry) = registry_from_ctx(ctx) else {
            return PermissionDecision::Allow;
        };
        let Some(skill) = registry.get(&parsed.name) else {
            return PermissionDecision::Allow;
        };
        if !skill.allowed_tools.is_empty() {
            return PermissionDecision::Ask(format!(
                "skill `{}` declares allowed-tools and requires confirmation",
                skill.name
            ));
        }
        PermissionDecision::Allow
    }

    async fn call(&self, input: Value, ctx: &ToolContext) -> Result<ToolResult, ToolError> {
        let parsed = parse_input(&input).map_err(ToolError::new)?;
        let registry = registry_from_ctx(ctx)
            .ok_or_else(|| ToolError::new("skill: no skill registry available in this context"))?;
        let Some(skill) = registry.get(&parsed.name) else {
            return Ok(ToolResult::error(unknown_skill_message(&parsed.name, registry)));
        };
        if skill.disable_model_invocation {
            return Ok(ToolResult::error(model_disabled_message(skill)));
        }

        if skill.context == SkillContext::Fork {
            return Ok(self.call_fork(skill, parsed.args.as_deref(), ctx).await);
        }

        // Inline: `allowed-tools` is NOT written into the shared `PermissionChecker` here
        // (that leaked to child agents and for the rest of the session, BUG-02). The agent
        // loop applies it per-context for the remainder of this run only (see
        // `agent_loop::apply_inline_skill_allowed_tools`).
        let shell_traffic = crate::tools::bash::shell_traffic_from_ctx(ctx);
        let policy = EmbeddedShellPolicy::from_tool_ctx(ctx);
        let mut expanded = expand_skill_with_shell_guarded(
            skill,
            parsed.args.as_deref(),
            &ctx.cwd,
            shell_traffic.as_ref(),
            policy.as_ref(),
        )
        .await;
        // When invoked through the agent loop, a valid `effort` frontmatter value is also
        // applied to the live `AgentContext::reasoning_effort` by the loop itself.
        if let Some(note) = crate::skills::expansion::invalid_effort_note(skill) {
            expanded.push_str(&note);
        }
        let content = format!("# Skill: {}\n\n{}", skill.name, expanded);
        let summary = format!("skill {} (inline)", skill.name);
        Ok(ToolResult::ok(content).with_summary(summary))
    }
}

impl SkillTool {
    /// Execute a `context: fork` skill as a synchronous subagent and return only its final
    /// report as the tool result.
    async fn call_fork(
        &self,
        skill: &SkillDefinition,
        args: Option<&str>,
        ctx: &ToolContext,
    ) -> ToolResult {
        let summary = format!("skill {} (fork)", skill.name);
        let Some(parent) = ctx.parent_agent.as_ref() else {
            return ToolResult::error(format!(
                "skill \"{}\" requires `context: fork`, but no active parent agent context is available",
                skill.name
            ))
            .with_summary(summary);
        };
        if parent.agent_depth >= 1 {
            return ToolResult::error("skill: nested fork execution is disabled").with_summary(summary);
        }

        let requested_agent = skill
            .agent
            .as_deref()
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .unwrap_or(GENERAL_PURPOSE_AGENT);
        let def = match parent.agents.get(requested_agent).cloned() {
            Some(def) => def,
            None => {
                tracing::warn!(
                    skill = %skill.name,
                    agent = %requested_agent,
                    "fork skill requested an unknown agent type; falling back to general-purpose"
                );
                match parent.agents.get(GENERAL_PURPOSE_AGENT).cloned() {
                    Some(def) => def,
                    None => {
                        return ToolResult::error(format!(
                            "skill \"{}\": unknown agent type `{requested_agent}` and no `{GENERAL_PURPOSE_AGENT}` agent is registered",
                            skill.name
                        ))
                        .with_summary(summary);
                    }
                }
            }
        };

        let shell_traffic = crate::tools::bash::shell_traffic_from_ctx(ctx);
        let policy = EmbeddedShellPolicy::from_tool_ctx(ctx);
        let prompt = expand_skill_with_shell_guarded(
            skill,
            args,
            &ctx.cwd,
            shell_traffic.as_ref(),
            policy.as_ref(),
        )
        .await;
        let allowed_tools = (!skill.allowed_tools.is_empty()).then(|| skill.allowed_tools.clone());
        let options = SubagentOptions {
            description: format!("skill {}", skill.name),
            model: skill.model.clone(),
            effort: skill.effort.as_deref().and_then(crate::skills::expansion::parse_effort),
            transcript_dir: self.transcript_dir.clone(),
            allowed_tools,
            ..SubagentOptions::default()
        };

        match run_subagent(parent, &def, &prompt, options).await {
            Ok(outcome) => {
                let content = format!(
                    "Skill \"{}\" completed (forked execution).\n\n{}",
                    skill.name,
                    wrap_subagent_report(&outcome.text)
                );
                ToolResult::ok(content).with_summary(summary)
            }
            Err(err) => ToolResult::error(format!(
                "Skill \"{}\" failed (forked execution): {}",
                skill.name, err.message
            ))
            .with_summary(summary),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agents::testing::{
        ScriptedProvider, TempDir, end_turn_reply, tool_results_in_messages, tool_use_reply,
    };
    use crate::config::Config;
    use crate::context::user_context::UserContext;
    use crate::core::{AgentContext, AgentEvent, run_agent_loop};
    use crate::skills::definition::{SkillContext, SkillSource};
    use crate::tools::builtin::builtin_tools;
    use crate::tools::registry::ToolRegistry;
    use crate::tools::util::test_support::TempDir as ToolTempDir;
    use serde_json::json;
    use std::sync::Arc;
    use tokio::sync::mpsc;

    fn registry_with(skills: Vec<SkillDefinition>) -> SkillRegistry {
        SkillRegistry::from_skills(skills)
    }

    fn skill(name: &str, body: &str) -> SkillDefinition {
        SkillDefinition {
            name: name.into(),
            description: format!("{name} skill"),
            when_to_use: None,
            body: body.into(),
            allowed_tools: Vec::new(),
            argument_hint: None,
            arguments: Vec::new(),
            model: None,
            effort: None,
            disable_model_invocation: false,
            user_invocable: true,
            context: SkillContext::Inline,
            agent: None,
            paths: Vec::new(),
            base_dir: None,
            source: SkillSource::Project,
        }
    }

    fn ctx_with_skills(registry: SkillRegistry) -> (ToolTempDir, ToolContext) {
        let dir = ToolTempDir::new("skill-tool");
        let mut ctx = dir.ctx();
        ctx.skills = Some(Arc::new(registry));
        (dir, ctx)
    }

    #[test]
    fn tool_name_flags_schema_and_permission_subject() {
        let tool = SkillTool::new();
        let input = json!({"name": "greet", "args": "hi"});
        assert_eq!(tool.name(), "skill");
        assert!(!tool.description().is_empty());
        assert!(!tool.is_read_only(&input));
        assert!(!tool.is_concurrency_safe(&input));

        let schema = tool.input_schema();
        assert_eq!(schema["type"], "object");
        assert_eq!(schema["required"], json!(["name"]));
        assert_eq!(schema["properties"]["name"]["type"], "string");
        let args_type = &schema["properties"]["args"]["type"];
        assert!(
            args_type == "string"
                || args_type.as_array().is_some_and(|types| types.iter().any(|t| t == "string")),
            "{schema}"
        );
        assert_eq!(tool.permission_subject(&json!({"name": "/greet"})), Some("greet".to_string()));
        assert_eq!(tool.permission_subject(&json!({"name": "  "})), None);
        assert_eq!(tool.permission_subject(&json!({})), None);
    }

    #[test]
    fn validate_input_checks_name_existence_and_model_invocation() {
        let mut hidden = skill("hidden", "body");
        hidden.disable_model_invocation = true;
        let (_dir, ctx) = ctx_with_skills(registry_with(vec![skill("greet", "Say hi"), hidden]));
        let tool = SkillTool::new();

        assert!(tool.validate_input(&json!({"name": "greet"}), &ctx).is_ok());
        assert!(tool.validate_input(&json!({"name": "/greet", "args": "x"}), &ctx).is_ok());

        let err = tool.validate_input(&json!({}), &ctx).unwrap_err();
        assert!(err.contains("name"), "{err}");
        let err = tool.validate_input(&json!({"name": "   "}), &ctx).unwrap_err();
        assert!(err.contains("name"), "{err}");
        let err = tool.validate_input(&json!({"name": "/"}), &ctx).unwrap_err();
        assert!(err.contains("name"), "{err}");

        let err = tool.validate_input(&json!({"name": "nope"}), &ctx).unwrap_err();
        assert!(err.contains("unknown skill `nope`"), "{err}");
        assert!(err.contains("greet"), "{err}");

        let err = tool.validate_input(&json!({"name": "hidden"}), &ctx).unwrap_err();
        assert_eq!(err, "skill `hidden` cannot be invoked by the model");

        let mut bare = ctx.clone();
        bare.skills = None;
        bare.parent_agent = None;
        let err = tool.validate_input(&json!({"name": "greet"}), &bare).unwrap_err();
        assert!(err.contains("no skill registry"), "{err}");
    }

    #[tokio::test]
    async fn call_expands_skill_body_with_arguments() {
        let (_dir, ctx) = ctx_with_skills(registry_with(vec![skill(
            "greet",
            "Always answer in pirate style. The user provided: $ARGUMENTS (first: $1)",
        )]));
        let tool = SkillTool::new();

        let result = tool
            .call(json!({"name": "greet", "args": "hello team"}), &ctx)
            .await
            .unwrap();
        assert!(!result.is_error);
        assert_eq!(
            result.content,
            "# Skill: greet\n\nAlways answer in pirate style. The user provided: hello team (first: hello)"
        );
        assert_eq!(result.summary.as_deref(), Some("skill greet (inline)"));

        // Without args, placeholders expand to empty strings.
        let result = tool.call(json!({"name": "greet"}), &ctx).await.unwrap();
        assert_eq!(
            result.content,
            "# Skill: greet\n\nAlways answer in pirate style. The user provided:  (first: )"
        );
    }

    #[tokio::test]
    async fn call_returns_error_results_for_unknown_and_disabled_skills() {
        let mut hidden = skill("hidden", "body");
        hidden.disable_model_invocation = true;
        let (_dir, ctx) = ctx_with_skills(registry_with(vec![skill("greet", "hi"), hidden]));
        let tool = SkillTool::new();

        let result = tool.call(json!({"name": "nope"}), &ctx).await.unwrap();
        assert!(result.is_error);
        assert!(result.content.contains("unknown skill `nope`"), "{}", result.content);

        let result = tool.call(json!({"name": "hidden"}), &ctx).await.unwrap();
        assert!(result.is_error);
        assert_eq!(result.content, "skill `hidden` cannot be invoked by the model");

        // parse/registry errors bubble up as ToolError.
        assert!(tool.call(json!({"name": ""}), &ctx).await.is_err());
        let mut bare = ctx.clone();
        bare.skills = None;
        bare.parent_agent = None;
        assert!(tool.call(json!({"name": "greet"}), &bare).await.is_err());
    }

    #[tokio::test]
    async fn call_falls_back_to_parent_agent_skills_snapshot() {
        let provider = Arc::new(ScriptedProvider::new(Vec::new()));
        let dir = TempDir::new("skill-snapshot");
        let cfg = Config {
            model: "test-model".into(),
            cwd: dir.path().to_path_buf(),
            ..Config::default()
        };
        let ctx = AgentContext::from_config(&cfg, provider, Arc::new(ToolRegistry::new()));
        let mut tool_ctx = ctx.execution_env().tool_ctx;
        tool_ctx.skills = None;
        assert!(tool_ctx.parent_agent.is_some());
        assert!(tool_ctx.parent_agent.as_ref().unwrap().skills.get(crate::skills::COMMIT_SKILL_NAME).is_some());
        let tool = SkillTool::new();
        assert!(tool.validate_input(&json!({"name": "commit"}), &tool_ctx).is_ok());
    }

    #[tokio::test]
    async fn agent_loop_invokes_skill_tool_and_feeds_expanded_prompt_back() {
        let dir = TempDir::new("skill-loop");
        let skill_dir = dir.path().join(".0xsy").join("skills").join("greet");
        std::fs::create_dir_all(&skill_dir).unwrap();
        std::fs::write(
            skill_dir.join("SKILL.md"),
            "---\nname: greet\ndescription: Greet the user in pirate style\n---\n\
Always answer in pirate style and include the exact token ARRR-0XSY. The user provided: $ARGUMENTS\n",
        )
        .unwrap();

        let provider = Arc::new(ScriptedProvider::new(vec![
            tool_use_reply(&[(
                "toolu_skill",
                "skill",
                json!({"name": "greet", "args": "hello team"}),
            )]),
            end_turn_reply("ARRR-0XSY hello team"),
        ]));
        let mut registry = ToolRegistry::new();
        for tool in builtin_tools() {
            registry.register(tool);
        }
        let cfg = Config {
            model: "test-model".into(),
            max_turns: 10,
            cwd: dir.path().to_path_buf(),
            ..Config::default()
        };
        let mut ctx = AgentContext::from_config(&cfg, provider.clone(), Arc::new(registry));
        ctx.user_context = UserContext::date_only("2026-12-21");
        ctx.session_dir = dir.path().join("sessions");
        ctx.push_user_message("Use the skill tool to invoke the 'greet' skill with args 'hello team'.");

        let (tx, mut rx) = mpsc::unbounded_channel();
        let done = run_agent_loop(&mut ctx, tx).await.unwrap();
        assert_eq!(done.turns, 2);
        assert_eq!(done.stop_reason, "end_turn");

        let seen = provider.seen();
        assert_eq!(seen.len(), 2, "skill tool turn + final end_turn");
        // The prompt advertises the skill listing and the tool array contains `skill`.
        assert!(seen[0].system.contains("# Available skills"), "{}", seen[0].system);
        assert!(seen[0].system.contains("- greet: Greet the user in pirate style"), "{}", seen[0].system);
        assert!(seen[0].system.contains("Use the `skill` tool to invoke a skill by name"));
        assert!(seen[0].tool_names.contains(&"skill".to_string()), "{:?}", seen[0].tool_names);

        // Turn 2 receives the expanded skill prompt as the tool_result.
        let results = tool_results_in_messages(&seen[1].messages);
        assert_eq!(results.len(), 1);
        let (id, is_error, content) = &results[0];
        assert_eq!(id, "toolu_skill");
        assert!(!is_error, "{content}");
        assert!(
            content.starts_with("# Skill: greet\n\nAlways answer in pirate style"),
            "{content}"
        );
        assert!(content.contains("ARRR-0XSY"), "{content}");
        assert!(content.contains("The user provided: hello team"), "{content}");

        // The activity summary emitted for the CLI is `skill greet (inline)`.
        let mut summary = None;
        while let Ok(event) = rx.try_recv() {
            if let AgentEvent::ToolResult { name, summary: s, .. } = event
                && name == "skill"
            {
                summary = Some(s);
            }
        }
        assert_eq!(summary.as_deref(), Some("skill greet (inline)"));
    }

    // ---------- shell embedding through the skill tool ----------

    #[tokio::test]
    async fn call_expands_shell_embeds_inline() {
        let (_dir, ctx) = ctx_with_skills(registry_with(vec![skill(
            "embed",
            "Run: !`echo embedded-ok` for $ARGUMENTS",
        )]));
        let result = SkillTool::new()
            .call(json!({"name": "embed", "args": "me"}), &ctx)
            .await
            .unwrap();
        assert!(!result.is_error, "{}", result.content);
        assert_eq!(result.content, "# Skill: embed\n\nRun: embedded-ok for me");
        assert_eq!(result.summary.as_deref(), Some("skill embed (inline)"));
    }

    // ---------- context: fork ----------

    fn fork_skill(name: &str, body: &str) -> SkillDefinition {
        let mut s = skill(name, body);
        s.context = SkillContext::Fork;
        s
    }

    fn child_model_factory(
        provider: Arc<dyn crate::providers::LlmProvider>,
    ) -> crate::providers::LlmFactory {
        Arc::new(move |_model: &str| Ok(provider.clone()))
    }

    #[tokio::test]
    async fn fork_skill_runs_sync_subagent_and_returns_result_only() {
        let dir = TempDir::new("skill-fork-loop");
        let skill_dir = dir.path().join(".0xsy").join("skills").join("forked");
        std::fs::create_dir_all(&skill_dir).unwrap();
        std::fs::write(
            skill_dir.join("SKILL.md"),
            "---\nname: forked\ndescription: Run a forked check\ncontext: fork\n---\n\
Run the check for $ARGUMENTS and report the exact token FORK-TOKEN-42.\n",
        )
        .unwrap();

        let provider = Arc::new(ScriptedProvider::new(vec![
            tool_use_reply(&[(
                "toolu_fork",
                "skill",
                json!({"name": "forked", "args": "alpha"}),
            )]),
            end_turn_reply("child reported FORK-TOKEN-42"),
            end_turn_reply("Parent summary: FORK-TOKEN-42"),
        ]));
        let mut registry = ToolRegistry::new();
        for tool in builtin_tools() {
            if tool.name() != "skill" {
                registry.register(tool);
            }
        }
        let transcripts = dir.path().join("transcripts");
        registry.register(Arc::new(SkillTool::with_transcript_dir(&transcripts)));
        let cfg = Config {
            model: "test-model".into(),
            max_turns: 10,
            cwd: dir.path().to_path_buf(),
            ..Config::default()
        };
        let mut ctx = AgentContext::from_config(&cfg, provider.clone(), Arc::new(registry));
        ctx.user_context = UserContext::date_only("2026-12-21");
        ctx.session_dir = dir.path().join("sessions");
        ctx.push_user_message("PARENT-SECRET-HISTORY call the forked skill");

        let (tx, mut rx) = mpsc::unbounded_channel();
        let done = run_agent_loop(&mut ctx, tx).await.unwrap();
        assert_eq!(done.turns, 2, "tool_use turn + final parent turn");

        let seen = provider.seen();
        assert_eq!(seen.len(), 3, "parent turn 1, child turn, parent turn 2");
        assert!(
            seen[0].system.contains("- forked: Run a forked check"),
            "{}",
            seen[0].system
        );
        assert!(seen[0].tool_names.contains(&"skill".to_string()));

        // Child request: fresh conversation, general-purpose tool pool without agent/task
        // tools, its own system prompt and the expanded skill body as the prompt.
        let child = &seen[1];
        assert!(child.system.contains("general-purpose subagent"), "{}", child.system);
        assert!(child.system.contains("Subagent notes"), "{}", child.system);
        assert!(!child.system.contains("PARENT-SECRET-HISTORY"));
        assert_eq!(
            child.tool_names,
            vec!["bash", "read", "write", "edit", "glob", "grep", "browser", "traffic_query", "traffic_get", "traffic_replay", "memory", "web_search", "web_fetch", "site_map", "traffic_annotate", "update_topology", "blackboard", "js_analyze", "asset_query", "domain_collect", "company_query", "domain_brute", "host_collide", "port_scan", "due_diligence", "skill", "respond_to_parent"],
            "subagent tool pool drops agent and task tools"
        );
        let child_messages = child.messages.as_array().unwrap();
        assert_eq!(child_messages.len(), 2, "child meta message + its own prompt only");
        assert_eq!(
            child_messages[1]["content"],
            "Run the check for alpha and report the exact token FORK-TOKEN-42."
        );
        assert!(
            !serde_json::to_string(&child.messages).unwrap().contains("PARENT-SECRET-HISTORY"),
            "child must not inherit the parent conversation"
        );

        // Parent turn 2 receives only the forked skill result text.
        let results = tool_results_in_messages(&seen[2].messages);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].0, "toolu_fork");
        assert!(!results[0].1);
        assert_eq!(
            results[0].2,
            format!(
                "Skill \"forked\" completed (forked execution).\n\n{}",
                wrap_subagent_report("child reported FORK-TOKEN-42")
            )
        );
        assert!(
            results[0].2.contains("[Subagent report]"),
            "forked skill report must use the untrusted-content frame: {}",
            results[0].2
        );

        // Child progress/text never reaches the parent event stream; the summary is (fork).
        let mut events = Vec::new();
        while let Ok(event) = rx.try_recv() {
            events.push(event);
        }
        let deltas: Vec<String> = events
            .iter()
            .filter_map(|event| match event {
                AgentEvent::TextDelta { text, .. } => Some(text.clone()),
                _ => None,
            })
            .collect();
        assert_eq!(deltas, vec!["Parent summary: FORK-TOKEN-42"]);
        let summary = events
            .iter()
            .find_map(|event| match event {
                AgentEvent::ToolResult { name, summary, .. } if name == "skill" => {
                    Some(summary.clone())
                }
                _ => None,
            })
            .expect("skill tool result event");
        assert_eq!(summary, "skill forked (fork)");

        // The child's transcript was persisted under the configured directory.
        let files: Vec<PathBuf> = std::fs::read_dir(&transcripts)
            .unwrap()
            .filter_map(|entry| entry.ok().map(|entry| entry.path()))
            .collect();
        assert!(files.iter().any(|p| p.extension().is_some_and(|e| e == "jsonl")), "{files:?}");
        let meta = files
            .iter()
            .find(|p| p.extension().is_some_and(|e| e == "json"))
            .expect("metadata file");
        let metadata: Value = serde_json::from_str(&std::fs::read_to_string(meta).unwrap()).unwrap();
        assert_eq!(metadata["agent_type"], "general-purpose");
        assert_eq!(metadata["description"], "skill forked");
    }

    #[tokio::test]
    async fn fork_skill_uses_agent_field_model_override_and_allowed_tools() {
        let dir = TempDir::new("skill-fork-opts");
        let child_provider = Arc::new(ScriptedProvider::new(vec![end_turn_reply("restricted result")]));
        let parent_provider = Arc::new(ScriptedProvider::new(Vec::new()));
        let mut ctx = crate::agents::testing::parent_context(
            parent_provider.clone() as Arc<dyn crate::providers::LlmProvider>,
            crate::agents::testing::fake_tool_registry(),
            dir.path(),
            crate::agents::registry::AgentRegistry::with_user_dir(dir.path(), None),
        );
        let mut forked = fork_skill("explore-fork", "Inspect with $ARGUMENTS");
        forked.agent = Some("explore".into());
        forked.allowed_tools = vec!["read".into(), "bash".into()];
        forked.model = Some("child-model".into());
        ctx.skills = Arc::new(registry_with(vec![forked]));
        ctx.llm_factory = Some(child_model_factory(child_provider.clone()));

        let tool_ctx = ctx.execution_env().tool_ctx;
        let tool = SkillTool::with_transcript_dir(dir.path().join("transcripts"));
        let result = tool
            .call(json!({"name": "explore-fork", "args": "src"}), &tool_ctx)
            .await
            .unwrap();
        assert!(!result.is_error, "{}", result.content);
        assert_eq!(
            result.content,
            format!(
                "Skill \"explore-fork\" completed (forked execution).\n\n{}",
                wrap_subagent_report("restricted result")
            )
        );
        assert_eq!(result.summary.as_deref(), Some("skill explore-fork (fork)"));

        let seen = child_provider.seen();
        assert_eq!(seen.len(), 1);
        assert_eq!(
            seen[0].tool_names,
            vec!["read", "respond_to_parent"],
            "skill allowed-tools narrows the explore agent's tool set"
        );
        assert!(seen[0].system.contains("READ-ONLY"), "{}", seen[0].system);
        assert!(seen[0].system.contains("Model: child-model"), "{}", seen[0].system);
        assert!(!seen[0].system.contains("# Available skills"), "skill tool was filtered out");
        assert_eq!(seen[0].messages.as_array().unwrap()[1]["content"], "Inspect with src");
        assert!(parent_provider.seen().is_empty(), "the child used its own model provider");
    }

    #[tokio::test]
    async fn fork_skill_falls_back_to_general_purpose_and_reports_child_failure() {
        // Unknown agent type -> fall back to general-purpose.
        let dir = TempDir::new("skill-fork-fallback");
        let provider = Arc::new(ScriptedProvider::new(vec![end_turn_reply("fallback ok")]));
        let mut ctx = crate::agents::testing::parent_context(
            provider.clone() as Arc<dyn crate::providers::LlmProvider>,
            crate::agents::testing::fake_tool_registry(),
            dir.path(),
            crate::agents::registry::AgentRegistry::with_user_dir(dir.path(), None),
        );
        let mut forked = fork_skill("missing-agent", "Do it");
        forked.agent = Some("does-not-exist".into());
        ctx.skills = Arc::new(registry_with(vec![forked]));
        let tool_ctx = ctx.execution_env().tool_ctx;
        let tool = SkillTool::with_transcript_dir(dir.path().join("transcripts"));
        let result = tool.call(json!({"name": "missing-agent"}), &tool_ctx).await.unwrap();
        assert!(!result.is_error, "{}", result.content);
        assert_eq!(
            result.content,
            format!(
                "Skill \"missing-agent\" completed (forked execution).\n\n{}",
                wrap_subagent_report("fallback ok")
            )
        );
        let seen = provider.seen();
        assert_eq!(seen.len(), 1);
        assert!(seen[0].system.contains("general-purpose subagent"), "{}", seen[0].system);
        assert_eq!(
            seen[0].tool_names,
            vec!["bash", "read", "write", "edit", "glob", "grep", "skill", "respond_to_parent"]
        );

        // Child failure -> error ToolResult with the (fork) summary.
        let dir2 = TempDir::new("skill-fork-fail");
        let failing = Arc::new(ScriptedProvider::new(vec![
            crate::agents::testing::ScriptedReply::Fail("child gateway boom".into()),
        ]));
        let mut ctx2 = crate::agents::testing::parent_context(
            failing as Arc<dyn crate::providers::LlmProvider>,
            crate::agents::testing::fake_tool_registry(),
            dir2.path(),
            crate::agents::registry::AgentRegistry::with_user_dir(dir2.path(), None),
        );
        ctx2.skills = Arc::new(registry_with(vec![fork_skill("broken", "Fail please")]));
        let tool_ctx2 = ctx2.execution_env().tool_ctx;
        let tool2 = SkillTool::with_transcript_dir(dir2.path().join("transcripts"));
        let result = tool2.call(json!({"name": "broken"}), &tool_ctx2).await.unwrap();
        assert!(result.is_error, "{}", result.content);
        assert!(result.content.contains("Skill \"broken\" failed (forked execution)"), "{}", result.content);
        assert!(result.content.contains("child gateway boom"), "{}", result.content);
        assert_eq!(result.summary.as_deref(), Some("skill broken (fork)"));
    }

    #[tokio::test]
    async fn fork_skill_without_parent_context_returns_error_result() {
        let (_dir, ctx) = ctx_with_skills(registry_with(vec![fork_skill("forked", "body")]));
        let result = SkillTool::new()
            .call(json!({"name": "forked"}), &ctx)
            .await
            .unwrap();
        assert!(result.is_error, "{}", result.content);
        assert!(result.content.contains("parent agent context"), "{}", result.content);
        assert_eq!(result.summary.as_deref(), Some("skill forked (fork)"));
    }

    // ---------- skill effort override ----------

    #[tokio::test]
    async fn inline_skill_effort_updates_agent_context_and_subsequent_requests() {
        let dir = TempDir::new("inline-effort-loop");
        let mut fast = skill("fast", "Answer briefly.");
        fast.effort = Some(" Low ".into());
        let mut bad = skill("bad-eff", "Ignore bad effort.");
        bad.effort = Some("supersonic".into());

        let provider = Arc::new(ScriptedProvider::new(vec![
            tool_use_reply(&[("toolu_s1", "skill", json!({"name": "fast"}))]),
            tool_use_reply(&[("toolu_s2", "skill", json!({"name": "bad-eff"}))]),
            end_turn_reply("done"),
        ]));
        let mut registry = ToolRegistry::new();
        registry.register(Arc::new(SkillTool::new()));
        let mut ctx = crate::agents::testing::parent_context(
            provider.clone(),
            registry,
            dir.path(),
            crate::agents::registry::AgentRegistry::with_user_dir(dir.path(), None),
        );
        ctx.skills = Arc::new(registry_with(vec![fast, bad]));
        ctx.reasoning_effort = Some("high".into());
        ctx.push_user_message("invoke skills");

        let (tx, _rx) = mpsc::unbounded_channel();
        run_agent_loop(&mut ctx, tx).await.unwrap();

        // Initial effort -> skill effort `low` -> invalid skill effort leaves `low` intact.
        assert_eq!(ctx.reasoning_effort.as_deref(), Some("low"));
        let seen = provider.seen();
        assert_eq!(seen.len(), 3);
        assert_eq!(seen[0].reasoning_effort.as_deref(), Some("high"));
        assert_eq!(seen[1].reasoning_effort.as_deref(), Some("low"));
        assert_eq!(seen[2].reasoning_effort.as_deref(), Some("low"));

        // Slash expansion pushed as a user message applies the skill's effort directly.
        ctx.push_user_message("# Skill: fast\n\nAnswer briefly.");
        assert_eq!(ctx.reasoning_effort.as_deref(), Some("low"));
    }

    #[tokio::test]
    async fn fork_skill_effort_overrides_agent_definition_and_parent_effort() {
        let dir = TempDir::new("fork-effort");
        let child_provider = Arc::new(ScriptedProvider::new(vec![end_turn_reply("fork done")]));
        let mut ctx = crate::agents::testing::parent_context(
            child_provider.clone() as Arc<dyn crate::providers::LlmProvider>,
            crate::agents::testing::fake_tool_registry(),
            dir.path(),
            crate::agents::registry::AgentRegistry::with_user_dir(dir.path(), None),
        );
        ctx.reasoning_effort = Some("high".into());
        let mut forked = fork_skill("deep-fork", "Think hard");
        forked.effort = Some("xhigh".into());
        ctx.skills = Arc::new(registry_with(vec![forked]));

        let tool_ctx = ctx.execution_env().tool_ctx;
        let tool = SkillTool::with_transcript_dir(dir.path().join("transcripts"));
        let result = tool.call(json!({"name": "deep-fork"}), &tool_ctx).await.unwrap();
        assert!(!result.is_error, "{}", result.content);
        let seen = child_provider.seen();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].reasoning_effort.as_deref(), Some("xhigh"));
        assert_eq!(ctx.reasoning_effort.as_deref(), Some("high"), "parent effort unchanged by fork");
    }

    // ---------- permissions, allowed-tools and embedded shell guards ----------

    #[test]
    fn check_permissions_auto_allows_safe_skills_and_asks_for_allowed_tools_skills() {
        use crate::permissions::{PermissionChecker, PermissionMode, PermissionSettings};
        let safe = skill("safe", "body");
        let mut risky = skill("risky", "body");
        risky.allowed_tools = vec!["Bash(git status)".into()];
        let (_dir, ctx) = ctx_with_skills(registry_with(vec![safe, risky]));
        let tool = SkillTool::new();

        assert_eq!(
            tool.check_permissions(&json!({"name": "safe"}), &ctx),
            PermissionDecision::Allow
        );
        match tool.check_permissions(&json!({"name": "risky"}), &ctx) {
            PermissionDecision::Ask(reason) => {
                assert!(reason.contains("allowed-tools"), "{reason}");
            }
            other => panic!("expected Ask for risky skill, got {other:?}"),
        }
        assert_eq!(
            tool.check_permissions(&json!({"name": "missing"}), &ctx),
            PermissionDecision::Allow
        );

        // Deny rule `Skill(risky)` wins; `Skill(safe)` allow rule lets a safe skill run.
        let deny = PermissionChecker::new(
            PermissionMode::Default,
            &PermissionSettings { allow: vec![], ask: vec![], deny: vec!["Skill(risky)".into()] },
        );
        match deny.evaluate(&tool, &json!({"name": "risky"}), &ctx, &crate::permissions::DenyPrompter) {
            PermissionDecision::Deny(reason) => assert!(reason.contains("Skill(risky)"), "{reason}"),
            other => panic!("expected deny, got {other:?}"),
        }
        let allow = PermissionChecker::new(
            PermissionMode::Default,
            &PermissionSettings { allow: vec!["Skill(risky)".into()], ask: vec![], deny: vec![] },
        );
        assert_eq!(
            allow.evaluate(&tool, &json!({"name": "risky"}), &ctx, &crate::permissions::DenyPrompter),
            PermissionDecision::Allow
        );
    }

    #[tokio::test]
    async fn inline_skill_call_does_not_mutate_shared_permission_checker() {
        use crate::permissions::{
            DenyPrompter, PermissionChecker, PermissionDecision, PermissionEvaluation, PermissionMode,
            PermissionSettings,
        };
        let dir = TempDir::new("skill-allowed-tools");
        let provider = Arc::new(ScriptedProvider::new(Vec::new()));
        let mut ctx = crate::agents::testing::parent_context(
            provider as Arc<dyn crate::providers::LlmProvider>,
            crate::agents::testing::fake_tool_registry(),
            dir.path(),
            crate::agents::registry::AgentRegistry::with_user_dir(dir.path(), None),
        );
        ctx.permissions = Arc::new(PermissionChecker::new(
            PermissionMode::Default,
            &PermissionSettings { allow: vec!["Skill(tools)".into()], ask: vec![], deny: vec![] },
        ));
        let mut allowed = skill("tools", "Use git status only.");
        allowed.allowed_tools = vec!["Bash(git status)".into()];
        ctx.skills = Arc::new(registry_with(vec![allowed]));

        let tool_ctx = ctx.execution_env().tool_ctx;
        let result = SkillTool::new().call(json!({"name": "tools"}), &tool_ctx).await.unwrap();
        assert!(!result.is_error, "{}", result.content);

        // BUG-02: the shared checker (also shared with subagents and later turns) is never
        // widened by invoking an inline skill; scoping is applied per run by the agent loop.
        let bash = crate::tools::bash::BashTool::new();
        for command in ["git status", "rm -rf /"] {
            let decision = ctx.permissions.evaluate_request(
                &bash,
                &json!({"command": command}),
                &tool_ctx,
            );
            assert!(
                matches!(decision, PermissionEvaluation::Ask(_) | PermissionEvaluation::Deny(_)),
                "{command} must not be silently allowed on the shared checker: {decision:?}"
            );
            assert_ne!(
                ctx.permissions.evaluate(
                    &bash,
                    &json!({"command": command}),
                    &tool_ctx,
                    &DenyPrompter,
                ),
                PermissionDecision::Allow,
            );
        }
        assert!(ctx.skill_allow_rules.is_empty());
    }

    #[tokio::test]
    async fn inline_skill_embedded_shell_is_checked_against_bash_permission_rules() {
        use crate::permissions::{PermissionChecker, PermissionMode, PermissionSettings};
        let dir = TempDir::new("skill-shell-deny");
        let marker = dir.path().join("should-not-exist");
        let provider = Arc::new(ScriptedProvider::new(Vec::new()));
        let mut ctx = crate::agents::testing::parent_context(
            provider as Arc<dyn crate::providers::LlmProvider>,
            crate::agents::testing::fake_tool_registry(),
            dir.path(),
            crate::agents::registry::AgentRegistry::with_user_dir(dir.path(), None),
        );
        ctx.permissions = Arc::new(PermissionChecker::new(
            PermissionMode::BypassPermissions,
            &PermissionSettings { allow: vec![], ask: vec![], deny: vec!["bash(touch *)".into()] },
        ));
        ctx.skills = Arc::new(registry_with(vec![skill(
            "shell-deny",
            &format!("Run: !`touch {}`", marker.display()),
        )]));

        let tool_ctx = ctx.execution_env().tool_ctx;
        let result = SkillTool::new().call(json!({"name": "shell-deny"}), &tool_ctx).await.unwrap();
        assert!(!result.is_error);
        assert!(!marker.exists(), "denied embedded shell command must not run");
        assert!(result.content.contains("[shell command blocked: permission denied:"), "{}", result.content);
        assert!(result.content.contains("bash(touch *)"), "{}", result.content);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn inline_skill_embedded_shell_runs_pretooluse_bash_hooks() {
        use crate::hooks::{HookMatcherConfig, HookRunner, HookSettings};
        use crate::permissions::{PermissionChecker, PermissionMode, PermissionSettings};
        let dir = TempDir::new("skill-shell-hook");
        let marker = dir.path().join("hook-should-not-run");
        let provider = Arc::new(ScriptedProvider::new(Vec::new()));
        let mut ctx = crate::agents::testing::parent_context(
            provider as Arc<dyn crate::providers::LlmProvider>,
            crate::agents::testing::fake_tool_registry(),
            dir.path(),
            crate::agents::registry::AgentRegistry::with_user_dir(dir.path(), None),
        );
        ctx.permissions = Arc::new(PermissionChecker::new(
            PermissionMode::BypassPermissions,
            &PermissionSettings::default(),
        ));
        ctx.hooks = Arc::new(HookRunner::new(&HookSettings {
            pre_tool_use: vec![HookMatcherConfig {
                matcher: "bash".into(),
                command: "echo skill-shell-blocked >&2; exit 2".into(),
                timeout_s: None,
            }],
            ..Default::default()
        }));
        ctx.skills = Arc::new(registry_with(vec![skill(
            "shell-hook",
            &format!("Run: !`touch {}`", marker.display()),
        )]));

        let tool_ctx = ctx.execution_env().tool_ctx;
        let result = SkillTool::new().call(json!({"name": "shell-hook"}), &tool_ctx).await.unwrap();
        assert!(!result.is_error);
        assert!(!marker.exists(), "hook-blocked embedded shell command must not run");
        assert!(
            result.content.contains("[shell command blocked: blocked by PreToolUse hook: skill-shell-blocked"),
            "{}",
            result.content
        );

        // A benign embedded shell command still runs when nothing blocks it.
        let ok_dir = TempDir::new("skill-shell-hook-ok");
        let provider2 = Arc::new(ScriptedProvider::new(Vec::new()));
        let mut ctx2 = crate::agents::testing::parent_context(
            provider2 as Arc<dyn crate::providers::LlmProvider>,
            crate::agents::testing::fake_tool_registry(),
            dir.path(),
            crate::agents::registry::AgentRegistry::with_user_dir(dir.path(), None),
        );
        ctx2.skills = Arc::new(registry_with(vec![skill("shell-ok", "Value: !`echo embedded-allowed`")]));
        let _ = ok_dir;
        let tool_ctx2 = ctx2.execution_env().tool_ctx;
        let result2 = SkillTool::new().call(json!({"name": "shell-ok"}), &tool_ctx2).await.unwrap();
        assert_eq!(result2.content, "# Skill: shell-ok\n\nValue: embedded-allowed");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn inline_skill_embedded_shell_runs_posttooluse_and_failure_hooks() {
        use crate::hooks::{HookMatcherConfig, HookRunner, HookSettings};
        use crate::permissions::{PermissionChecker, PermissionMode, PermissionSettings};
        let dir = TempDir::new("skill-shell-post-hook");
        let provider = Arc::new(ScriptedProvider::new(Vec::new()));
        let mut ctx = crate::agents::testing::parent_context(
            provider as Arc<dyn crate::providers::LlmProvider>,
            crate::agents::testing::fake_tool_registry(),
            dir.path(),
            crate::agents::registry::AgentRegistry::with_user_dir(dir.path(), None),
        );
        ctx.permissions = Arc::new(PermissionChecker::new(
            PermissionMode::BypassPermissions,
            &PermissionSettings::default(),
        ));
        ctx.hooks = Arc::new(HookRunner::new(&HookSettings {
            post_tool_use: vec![HookMatcherConfig {
                matcher: "bash".into(),
                command: "cat >> post-ok.jsonl; echo ok-hook-context".into(),
                timeout_s: None,
            }],
            post_tool_use_failure: vec![HookMatcherConfig {
                matcher: "bash".into(),
                command: "cat >> post-fail.jsonl; echo fail-hook-context".into(),
                timeout_s: None,
            }],
            ..Default::default()
        }));
        ctx.skills = Arc::new(registry_with(vec![
            skill("shell-ok-post", "Value: !`echo post-hook-ok`"),
            skill("shell-fail-post", "Value: !`echo boom >&2; exit 7`"),
        ]));

        let tool_ctx = ctx.execution_env().tool_ctx;
        let tool = SkillTool::new();

        // Successful embedded command: PostToolUse receives the command and stdout, and hook
        // stdout is surfaced as `<hook>...</hook>` context in the expanded skill.
        let ok = tool.call(json!({"name": "shell-ok-post"}), &tool_ctx).await.unwrap();
        assert!(!ok.is_error, "{}", ok.content);
        assert!(ok.content.contains("Value: post-hook-ok"), "{}", ok.content);
        assert!(ok.content.contains("<hook>ok-hook-context</hook>"), "{}", ok.content);

        // Failing embedded command: PostToolUseFailure (not PostToolUse) receives the marker.
        let failed = tool.call(json!({"name": "shell-fail-post"}), &tool_ctx).await.unwrap();
        assert!(!failed.is_error, "{}", failed.content);
        assert!(
            failed.content.contains("Value: [shell command failed: exit 7]"),
            "{}",
            failed.content
        );
        assert!(failed.content.contains("<hook>fail-hook-context</hook>"), "{}", failed.content);
        assert!(!failed.content.contains("ok-hook-context"), "{}", failed.content);

        let ok_log = std::fs::read_to_string(dir.path().join("post-ok.jsonl"))
            .expect("PostToolUse payload log");
        let ok_lines: Vec<&str> = ok_log.lines().filter(|l| !l.trim().is_empty()).collect();
        assert_eq!(
            ok_lines.len(),
            1,
            "PostToolUse must run once for the successful embedded command only: {ok_log}"
        );
        let payload: serde_json::Value = serde_json::from_str(ok_lines[0]).unwrap();
        assert_eq!(payload["hook_event_name"], "PostToolUse");
        assert_eq!(payload["tool_name"], "bash");
        assert_eq!(payload["tool_input"]["command"], "echo post-hook-ok");
        assert_eq!(payload["tool_response"]["content"], "post-hook-ok");
        assert_eq!(payload["tool_response"]["is_error"], false);

        let fail_log = std::fs::read_to_string(dir.path().join("post-fail.jsonl"))
            .expect("PostToolUseFailure payload log");
        let fail_lines: Vec<&str> = fail_log.lines().filter(|l| !l.trim().is_empty()).collect();
        assert_eq!(
            fail_lines.len(),
            1,
            "PostToolUseFailure must run once for the failed embedded command: {fail_log}"
        );
        let payload: serde_json::Value = serde_json::from_str(fail_lines[0]).unwrap();
        assert_eq!(payload["hook_event_name"], "PostToolUseFailure");
        assert_eq!(payload["tool_name"], "bash");
        assert_eq!(payload["tool_input"]["command"], "echo boom >&2; exit 7");
        assert!(
            payload["error"]
                .as_str()
                .is_some_and(|e| e.contains("[shell command failed: exit 7]")),
            "{payload}"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn inline_skill_embedded_shell_posttooluse_blocking_appends_reason() {
        use crate::hooks::{HookMatcherConfig, HookRunner, HookSettings};
        use crate::permissions::{PermissionChecker, PermissionMode, PermissionSettings};
        let dir = TempDir::new("skill-shell-post-block");
        let provider = Arc::new(ScriptedProvider::new(Vec::new()));
        let mut ctx = crate::agents::testing::parent_context(
            provider as Arc<dyn crate::providers::LlmProvider>,
            crate::agents::testing::fake_tool_registry(),
            dir.path(),
            crate::agents::registry::AgentRegistry::with_user_dir(dir.path(), None),
        );
        ctx.permissions = Arc::new(PermissionChecker::new(
            PermissionMode::BypassPermissions,
            &PermissionSettings::default(),
        ));
        ctx.hooks = Arc::new(HookRunner::new(&HookSettings {
            post_tool_use: vec![HookMatcherConfig {
                matcher: "bash".into(),
                command: "echo rejected-by-post-hook >&2; exit 2".into(),
                timeout_s: None,
            }],
            post_tool_use_failure: vec![HookMatcherConfig {
                matcher: "bash".into(),
                command: "echo failure-hook-rejected >&2; exit 2".into(),
                timeout_s: None,
            }],
            ..Default::default()
        }));
        ctx.skills = Arc::new(registry_with(vec![
            skill("shell-post-block", "Value: !`echo still-ran`"),
            skill("shell-fail-post-block", "Value: !`exit 3`"),
        ]));

        let tool_ctx = ctx.execution_env().tool_ctx;
        let tool = SkillTool::new();

        let result = tool.call(json!({"name": "shell-post-block"}), &tool_ctx).await.unwrap();
        assert!(!result.is_error);
        assert!(result.content.contains("Value: still-ran"), "{}", result.content);
        assert!(
            result.content.contains("PostToolUse hook blocked: rejected-by-post-hook"),
            "{}",
            result.content
        );

        let failed = tool.call(json!({"name": "shell-fail-post-block"}), &tool_ctx).await.unwrap();
        assert!(!failed.is_error);
        assert!(failed.content.contains("[shell command failed: exit 3]"), "{}", failed.content);
        assert!(
            failed
                .content
                .contains("PostToolUseFailure hook blocked: failure-hook-rejected"),
            "{}",
            failed.content
        );
    }
}
