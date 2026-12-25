//! `tool_search` tool (design doc §5.6): discover deferred tools by keyword or exact name
//! and activate them so they are included in the next model request's tool list.
//!
//! Deferred tools (MCP tools by default) are registered in the [`ToolRegistry`] but omitted
//! from [`ToolRegistry::to_sdk_tools`] until activated. A `tool_search` call returns the
//! matched tools' full definitions (`<function>{...}</function>`) and activates them for the
//! next turn. Queries:
//!
//! * `select:<name>[,<name>...]` — exact tool names;
//! * keywords — case-insensitive substring match over name + description (+ search hint);
//!   `+term` is required, other terms are optional and only rank results.
//!
//! Registered by `main` (via [`crate::mcp::manager::register_mcp_tools`]) only when the
//! registry contains deferred tools, so it never appears when no MCP server is connected.

use crate::tools::contract::{Tool, ToolContext, ToolError, ToolResult};
use crate::tools::registry::ToolRegistry;
use crate::tools::util::input_schema_for;
use async_trait::async_trait;
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::Arc;

/// Model-facing tool name.
pub const TOOL_SEARCH_NAME: &str = "tool_search";
/// Default `max_results`.
pub const DEFAULT_MAX_RESULTS: usize = 5;
/// Hard cap on returned search results per call.
pub const MAX_MAX_RESULTS: usize = 50;

pub const TOOL_SEARCH_DESCRIPTION: &str = "Search for and load deferred tools. Deferred tools (for example MCP \
server tools) are listed in your `# Deferred tools` section, but their schemas are not in your tool list until you \
load them with this tool. Use `select:<name>,<name>` for exact tool names, or keywords to search tool names and \
descriptions (prefix a term with `+` to require it). Matched tools are activated and become directly callable on \
your next turn.";

/// Input schema for the `tool_search` tool.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct ToolSearchInput {
    /// `select:<name>,<name>,...` for exact tool names, or keywords (e.g. `+echo message`).
    pub query: String,
    /// Maximum number of tools to return (default 5, max 50).
    #[serde(default)]
    pub max_results: Option<u32>,
}

/// The `tool_search` tool.
#[derive(Debug, Default, Clone)]
pub struct ToolSearchTool {
    /// MCP servers that were still connecting when the tool was registered (named in the
    /// "no matches" message so the model can retry later).
    pending_servers: Vec<String>,
}

impl ToolSearchTool {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record MCP servers that are still connecting; they are mentioned when a search finds
    /// nothing.
    pub fn with_pending_servers(mut self, servers: Vec<String>) -> Self {
        self.pending_servers = servers;
        self
    }
}

struct ParsedQuery {
    raw: String,
    /// `Some(names)` for `select:<name>,<name>` queries.
    select: Option<Vec<String>>,
    /// `+term` terms that must all match.
    required: Vec<String>,
    /// Plain terms that rank matches (at least one must match).
    optional: Vec<String>,
    max_results: usize,
}

fn parse_query(input: &Value) -> Result<ParsedQuery, String> {
    let raw = match input.get("query").and_then(Value::as_str).map(str::trim) {
        Some(query) if !query.is_empty() => query.to_string(),
        Some(_) => return Err("tool_search: `query` must not be empty".to_string()),
        None => return Err("tool_search: `query` is required and must be a string".to_string()),
    };
    let max_results = match input.get("max_results") {
        None | Some(Value::Null) => DEFAULT_MAX_RESULTS,
        Some(value) => match value.as_u64() {
            Some(0) => DEFAULT_MAX_RESULTS,
            Some(count) => (count as usize).clamp(1, MAX_MAX_RESULTS),
            None => return Err("tool_search: `max_results` must be a non-negative integer".to_string()),
        },
    };

    let select = if raw.get(..7).is_some_and(|prefix| prefix.eq_ignore_ascii_case("select:")) {
        let names: Vec<String> = raw[7..]
            .split(',')
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .map(str::to_string)
            .collect();
        if names.is_empty() {
            return Err("tool_search: `select:` must list at least one tool name".to_string());
        }
        Some(names)
    } else {
        None
    };

    let mut required = Vec::new();
    let mut optional = Vec::new();
    for term in raw.split_whitespace() {
        if let Some(rest) = term.strip_prefix('+') {
            let term = rest.to_ascii_lowercase();
            if !term.is_empty() {
                required.push(term);
            }
        } else {
            optional.push(term.to_ascii_lowercase());
        }
    }
    if select.is_none() && required.is_empty() && optional.is_empty() {
        return Err("tool_search: `query` must contain a search term or `select:<names>`".to_string());
    }
    Ok(ParsedQuery { raw, select, required, optional, max_results })
}

/// Registry attached to the tool context, or carried by the parent-agent snapshot.
fn registry_from_ctx(ctx: &ToolContext) -> Option<&Arc<ToolRegistry>> {
    ctx.tools
        .as_ref()
        .or_else(|| ctx.parent_agent.as_ref().map(|parent| &parent.tools))
}

/// Match score for keyword mode: required terms must all occur in name/description/hint;
/// optional terms add score when they occur (name hits weigh more than description hits).
fn score_tool(tool: &dyn Tool, required: &[String], optional: &[String]) -> Option<u32> {
    let name = tool.name().to_ascii_lowercase();
    let description = tool.description().to_ascii_lowercase();
    let hint = tool.search_hint().unwrap_or("").to_ascii_lowercase();
    let hit = |term: &String| -> u32 {
        if name.contains(term.as_str()) {
            3
        } else if description.contains(term.as_str()) || hint.contains(term.as_str()) {
            1
        } else {
            0
        }
    };

    let mut score = 0u32;
    for term in required {
        let points = hit(term);
        if points == 0 {
            return None;
        }
        score += points;
    }
    let mut optional_hits = 0usize;
    for term in optional {
        let points = hit(term);
        if points > 0 {
            optional_hits += 1;
            score += points;
        }
    }
    if required.is_empty() && optional_hits == 0 {
        return None;
    }
    Some(score)
}

fn compact_query(query: &str) -> String {
    let collapsed = query.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.chars().count() > 80 {
        let mut short: String = collapsed.chars().take(77).collect();
        short.push_str("...");
        short
    } else {
        collapsed
    }
}

fn function_block(tool: &dyn Tool) -> String {
    let definition = json!({
        "name": tool.name(),
        "description": tool.description(),
        "parameters": tool.input_schema(),
    });
    format!(
        "<function>{}</function>",
        serde_json::to_string(&definition).unwrap_or_else(|_| "{}".to_string())
    )
}

/// Render the tool result for select-mode hits/misses.
fn render_select_result(
    matched: &[Arc<dyn Tool>],
    not_found: &[String],
    already_available: &[String],
    registry: &ToolRegistry,
    pending: &[String],
) -> String {
    let mut sections: Vec<String> = Vec::new();
    if matched.is_empty() {
        let mut message = String::from("No deferred tools were loaded.");
        if !not_found.is_empty() {
            message.push_str(&format!(" Not found: {}.", not_found.join(", ")));
        }
        let deferred: Vec<String> = registry
            .deferred_tools()
            .iter()
            .map(|tool| format!("`{}`", tool.name()))
            .collect();
        if !deferred.is_empty() {
            message.push_str(&format!(" Deferred tools you can load: {}.", deferred.join(", ")));
        }
        if !pending.is_empty() {
            message.push_str(&format!(
                " MCP server(s) still connecting (pending): {} — try again shortly.",
                pending.join(", ")
            ));
        }
        sections.push(message);
    } else {
        let count = matched.len();
        sections.push(format!(
            "Loaded {count} {} via tool_search. {} now available — call {} directly on your next turn.",
            if count == 1 { "tool" } else { "tools" },
            if count == 1 { "It is" } else { "They are" },
            if count == 1 { "it" } else { "them" },
        ));
        for tool in matched {
            sections.push(function_block(tool.as_ref()));
        }
        let mut notes: Vec<String> = Vec::new();
        if !already_available.is_empty() {
            notes.push(format!("Already available (not deferred): {}.", already_available.join(", ")));
        }
        if !not_found.is_empty() {
            notes.push(format!("Not found: {}.", not_found.join(", ")));
        }
        if !notes.is_empty() {
            sections.push(notes.join(" "));
        }
    }
    sections.join("\n\n")
}

/// Render the tool result for keyword-search hits/misses.
fn render_search_result(
    matched: &[Arc<dyn Tool>],
    query: &str,
    registry: &ToolRegistry,
    pending: &[String],
) -> String {
    if matched.is_empty() {
        let mut message = format!("No deferred tools matched `{}`.", compact_query(query));
        let deferred: Vec<String> = registry
            .deferred_tools()
            .iter()
            .map(|tool| format!("`{}`", tool.name()))
            .collect();
        if !deferred.is_empty() {
            message.push_str(&format!(
                " Deferred tools you can load with `select:<name>`: {}.",
                deferred.join(", ")
            ));
        }
        if !pending.is_empty() {
            message.push_str(&format!(
                " MCP server(s) still connecting (pending): {} — try again shortly.",
                pending.join(", ")
            ));
        }
        return message;
    }
    let mut sections: Vec<String> = Vec::new();
    let count = matched.len();
    sections.push(format!(
        "Loaded {count} {} via tool_search. {} now available — call {} directly on your next turn.",
        if count == 1 { "tool" } else { "tools" },
        if count == 1 { "It is" } else { "They are" },
        if count == 1 { "it" } else { "them" },
    ));
    for tool in matched {
        sections.push(function_block(tool.as_ref()));
    }
    sections.join("\n\n")
}

#[async_trait]
impl Tool for ToolSearchTool {
    fn name(&self) -> &str {
        TOOL_SEARCH_NAME
    }

    fn description(&self) -> &str {
        TOOL_SEARCH_DESCRIPTION
    }

    fn input_schema(&self) -> Value {
        input_schema_for::<ToolSearchInput>()
    }

    fn is_read_only(&self, _input: &Value) -> bool {
        true
    }

    fn is_concurrency_safe(&self, _input: &Value) -> bool {
        true
    }

    fn validate_input(&self, input: &Value, ctx: &ToolContext) -> Result<(), String> {
        parse_query(input)?;
        if registry_from_ctx(ctx).is_none() {
            return Err("tool_search: no tool registry available in this context".to_string());
        }
        Ok(())
    }

    async fn call(&self, input: Value, ctx: &ToolContext) -> Result<ToolResult, ToolError> {
        let parsed = parse_query(&input).map_err(ToolError::new)?;
        let registry = registry_from_ctx(ctx)
            .ok_or_else(|| ToolError::new("tool_search: no tool registry available in this context"))?;

        if let Some(names) = &parsed.select {
            let mut matched: Vec<Arc<dyn Tool>> = Vec::new();
            let mut not_found: Vec<String> = Vec::new();
            let mut already_available: Vec<String> = Vec::new();
            for name in names {
                match registry.get(name) {
                    Some(tool) if registry.is_deferred(tool.as_ref()) => {
                        registry.activate(name);
                        if !matched.iter().any(|existing| existing.name() == tool.name()) {
                            matched.push(tool);
                        }
                    }
                    Some(tool) => already_available.push(tool.name().to_string()),
                    None => not_found.push(name.clone()),
                }
            }
            let content = render_select_result(
                &matched,
                &not_found,
                &already_available,
                registry,
                &self.pending_servers,
            );
            let summary = if matched.is_empty() {
                "no tools loaded".to_string()
            } else {
                format!(
                    "loaded {}: {}",
                    matched.len(),
                    matched.iter().map(|tool| tool.name()).collect::<Vec<_>>().join(", ")
                )
            };
            return Ok(ToolResult::ok(content).with_summary(summary));
        }

        let mut candidates: Vec<(u32, Arc<dyn Tool>)> = registry
            .deferred_tools()
            .into_iter()
            .filter_map(|tool| {
                score_tool(tool.as_ref(), &parsed.required, &parsed.optional).map(|score| (score, tool))
            })
            .collect();
        candidates.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.name().cmp(b.1.name())));
        candidates.truncate(parsed.max_results);
        let matched: Vec<Arc<dyn Tool>> = candidates.into_iter().map(|(_, tool)| tool).collect();
        for tool in &matched {
            registry.activate(tool.name());
        }

        let content = render_search_result(&matched, &parsed.raw, registry, &self.pending_servers);
        let summary = if matched.is_empty() {
            format!("no matches for `{}`", compact_query(&parsed.raw))
        } else {
            format!(
                "loaded {}: {}",
                matched.len(),
                matched.iter().map(|tool| tool.name()).collect::<Vec<_>>().join(", ")
            )
        };
        Ok(ToolResult::ok(content).with_summary(summary))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agents::testing::{
        ScriptedProvider, TempDir, end_turn_reply, parent_context, tool_results_in_messages,
        tool_use_reply,
    };
    use crate::agents::registry::AgentRegistry;
    use crate::core::run_agent_loop;
    use std::path::PathBuf;
    use tokio::sync::mpsc;

    /// Test tool with configurable deferral / always-load / search hint.
    struct StubTool {
        name: &'static str,
        description: &'static str,
        schema: Value,
        defer: bool,
        always_load: bool,
        hint: Option<&'static str>,
    }

    impl StubTool {
        fn deferred(name: &'static str, description: &'static str) -> Self {
            Self {
                name,
                description,
                schema: json!({
                    "type": "object",
                    "properties": {"text": {"type": "string"}},
                    "required": ["text"]
                }),
                defer: true,
                always_load: false,
                hint: None,
            }
        }

        fn eager(name: &'static str, description: &'static str) -> Self {
            Self {
                name,
                description,
                schema: json!({"type": "object", "properties": {"file_path": {"type": "string"}}}),
                defer: false,
                always_load: false,
                hint: None,
            }
        }
    }

    #[async_trait]
    impl Tool for StubTool {
        fn name(&self) -> &str {
            self.name
        }
        fn description(&self) -> &str {
            self.description
        }
        fn input_schema(&self) -> Value {
            self.schema.clone()
        }
        async fn call(&self, input: Value, _ctx: &ToolContext) -> Result<ToolResult, ToolError> {
            Ok(ToolResult::ok(format!("{}:{}", self.name, input["text"].as_str().unwrap_or(""))))
        }
        fn should_defer(&self) -> bool {
            self.defer
        }
        fn always_load(&self) -> bool {
            self.always_load
        }
        fn search_hint(&self) -> Option<&str> {
            self.hint
        }
    }

    fn sdk_names(registry: &ToolRegistry) -> Vec<String> {
        registry
            .to_sdk_tools()
            .iter()
            .filter_map(|tool| {
                let value = serde_json::to_value(tool).ok()?;
                value.get("name").and_then(Value::as_str).map(str::to_string)
            })
            .collect()
    }

    fn registry_with_deferred() -> Arc<ToolRegistry> {
        let mut registry = ToolRegistry::new();
        registry.register(Arc::new(StubTool::eager("read", "Read a file")));
        registry.register(Arc::new(StubTool::deferred("mcp__fake__echo", "Echo a message back")));
        registry.register(Arc::new(StubTool::deferred("mcp__fake__add", "Add two numbers")));
        registry.register(Arc::new(StubTool {
            always_load: true,
            ..StubTool::deferred("mcp__fake__always", "Always loaded echo helper")
        }));
        registry.register(Arc::new(ToolSearchTool::new()));
        Arc::new(registry)
    }

    fn ctx_with_registry(registry: Arc<ToolRegistry>) -> ToolContext {
        ToolContext {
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
            tasks: None,
            tools: Some(registry),
            traffic: None,
        }
    }

    fn bare_ctx() -> ToolContext {
        ToolContext {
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
            tasks: None,
            tools: None,
            traffic: None,
        }
    }

    #[test]
    fn tool_search_metadata_and_schema() {
        let tool = ToolSearchTool::new();
        assert_eq!(tool.name(), "tool_search");
        assert!(tool.is_read_only(&json!({})));
        assert!(tool.is_concurrency_safe(&json!({})));
        assert!(!tool.should_defer());
        assert!(!tool.always_load());
        assert_eq!(tool.search_hint(), None);
        let schema = tool.input_schema();
        assert_eq!(schema["type"], "object");
        assert_eq!(schema["required"], json!(["query"]));
        assert_eq!(schema["properties"]["query"]["type"], "string");
        assert!(tool.description().contains("Deferred"), "{}", tool.description());
        assert!(tool.description().contains("select:"), "{}", tool.description());
    }

    #[tokio::test]
    async fn deferred_tools_are_hidden_until_tool_search_activates_them() {
        let registry = registry_with_deferred();

        // `read` is eager, the always_load MCP tool is eager, deferred MCP tools are hidden.
        assert_eq!(sdk_names(&registry), vec!["read", "mcp__fake__always", "tool_search"]);
        assert_eq!(registry.deferred_names(), vec!["mcp__fake__echo", "mcp__fake__add"]);
        assert!(registry.has_deferred_tools());

        let tool = ToolSearchTool::new();
        let ctx = ctx_with_registry(Arc::clone(&registry));
        let result = tool.call(json!({"query": "echo message"}), &ctx).await.unwrap();
        assert!(!result.is_error);

        // The echo tool matched; its full definition is in the result and it is activated.
        assert!(result.content.contains("Loaded 1 tool via tool_search"), "{}", result.content);
        assert!(result.content.contains("<function>"), "{}", result.content);
        assert!(result.content.contains("\"name\":\"mcp__fake__echo\""), "{}", result.content);
        assert!(result.content.contains("\"description\":\"Echo a message back\""), "{}", result.content);
        assert!(result.content.contains("\"parameters\""), "{}", result.content);
        assert!(result.content.contains("\"required\":[\"text\"]"), "{}", result.content);
        assert_eq!(result.summary.as_deref(), Some("loaded 1: mcp__fake__echo"));

        assert!(registry.is_activated("mcp__fake__echo"));
        assert!(!registry.is_activated("mcp__fake__add"));
        assert_eq!(
            sdk_names(&registry),
            vec!["read", "mcp__fake__echo", "mcp__fake__always", "tool_search"],
            "activated tool appears in the next SDK tool list (at its registration position)"
        );
    }

    #[tokio::test]
    async fn select_query_loads_exact_names_and_reports_unknown_or_eager_tools() {
        let registry = registry_with_deferred();
        let tool = ToolSearchTool::new();
        let ctx = ctx_with_registry(Arc::clone(&registry));

        let result = tool
            .call(
                json!({"query": "select:mcp__fake__add, mcp__fake__missing, mcp__fake__always, read"}),
                &ctx,
            )
            .await
            .unwrap();
        assert!(result.content.contains("Loaded 1 tool via tool_search"), "{}", result.content);
        assert!(result.content.contains("\"name\":\"mcp__fake__add\""), "{}", result.content);
        assert!(!result.content.contains("\"name\":\"mcp__fake__echo\""));
        assert!(result.content.contains("Already available (not deferred): mcp__fake__always, read"), "{}", result.content);
        assert!(result.content.contains("Not found: mcp__fake__missing"), "{}", result.content);

        assert!(registry.is_activated("mcp__fake__add"));
        assert!(!registry.is_activated("mcp__fake__echo"));
        assert!(sdk_names(&registry).contains(&"mcp__fake__add".to_string()));
        assert!(!sdk_names(&registry).contains(&"mcp__fake__echo".to_string()));
    }

    #[tokio::test]
    async fn required_terms_filter_and_max_results_limits_activated_tools() {
        let mut registry = ToolRegistry::new();
        registry.register(Arc::new(StubTool::deferred("mcp__m__add", "Add two numbers")));
        registry.register(Arc::new(StubTool::deferred("mcp__m__mul", "Multiply numbers")));
        registry.register(Arc::new(StubTool::deferred("mcp__m__sub", "Subtract numbers")));
        registry.register(Arc::new(StubTool::deferred("mcp__m__other", "Unrelated thing")));
        let registry = Arc::new(registry);
        let ctx = ctx_with_registry(Arc::clone(&registry));
        let tool = ToolSearchTool::new();

        let result = tool.call(json!({"query": "+numbers", "max_results": 2}), &ctx).await.unwrap();
        assert!(result.content.contains("Loaded 2 tools via tool_search"), "{}", result.content);
        assert_eq!(result.content.matches("<function>").count(), 2);
        // Ties are broken by name: add, mul.
        assert!(result.content.contains("mcp__m__add") && result.content.contains("mcp__m__mul"), "{}", result.content);
        assert!(!result.content.contains("mcp__m__sub"));
        assert!(registry.is_activated("mcp__m__add") && registry.is_activated("mcp__m__mul"));
        assert!(!registry.is_activated("mcp__m__sub") && !registry.is_activated("mcp__m__other"));

        // A required term that matches nothing yields no results and activates nothing.
        let miss = tool.call(json!({"query": "+nonexistent numbers"}), &ctx).await.unwrap();
        assert!(miss.content.contains("No deferred tools matched"), "{}", miss.content);
        assert!(!registry.is_activated("mcp__m__sub"));
    }

    #[tokio::test]
    async fn search_hint_participates_in_matching() {
        let mut registry = ToolRegistry::new();
        registry.register(Arc::new(StubTool {
            hint: Some("calculator arithmetic"),
            ..StubTool::deferred("mcp__m__plus", "Sum two values")
        }));
        let registry = Arc::new(registry);
        let ctx = ctx_with_registry(Arc::clone(&registry));
        let tool = ToolSearchTool::new();
        let result = tool.call(json!({"query": "calculator"}), &ctx).await.unwrap();
        assert!(result.content.contains("\"name\":\"mcp__m__plus\""), "{}", result.content);
        assert!(registry.is_activated("mcp__m__plus"));
    }

    #[tokio::test]
    async fn no_match_mentions_pending_mcp_servers_and_activates_nothing() {
        let registry = registry_with_deferred();
        let ctx = ctx_with_registry(Arc::clone(&registry));
        let tool = ToolSearchTool::new().with_pending_servers(vec!["slow-server".to_string()]);
        let result = tool.call(json!({"query": "zzz-does-not-exist"}), &ctx).await.unwrap();
        assert!(!result.is_error);
        assert!(result.content.contains("No deferred tools matched"), "{}", result.content);
        assert!(result.content.contains("slow-server"), "{}", result.content);
        assert!(result.content.contains("pending"), "{}", result.content);
        assert!(result.content.contains("mcp__fake__echo"), "{}", result.content);
        assert!(registry.activated_names().is_empty());
        assert!(result.summary.as_deref().unwrap().starts_with("no matches for"));
    }

    #[tokio::test]
    async fn missing_registry_and_invalid_input_are_rejected() {
        let tool = ToolSearchTool::new();
        let no_registry = bare_ctx();
        let err = tool.validate_input(&json!({"query": "echo"}), &no_registry).unwrap_err();
        assert!(err.contains("no tool registry"), "{err}");
        let err = tool.call(json!({"query": "echo"}), &no_registry).await.unwrap_err();
        assert!(err.message.contains("no tool registry"), "{}", err.message);

        let ctx = ctx_with_registry(registry_with_deferred());
        let err = tool.validate_input(&json!({}), &ctx).unwrap_err();
        assert!(err.contains("`query` is required"), "{err}");
        let err = tool.validate_input(&json!({"query": "   "}), &ctx).unwrap_err();
        assert!(err.contains("must not be empty"), "{err}");
        let err = tool.validate_input(&json!({"query": "select:"}), &ctx).unwrap_err();
        assert!(err.contains("select:"), "{err}");
        let err = tool.validate_input(&json!({"query": "echo", "max_results": "many"}), &ctx).unwrap_err();
        assert!(err.contains("max_results"), "{err}");
        assert!(tool.validate_input(&json!({"query": "echo"}), &ctx).is_ok());
    }

    #[tokio::test]
    async fn agent_loop_refreshes_the_sdk_tool_list_after_tool_search() {
        // End to end through the loop: turn 1 tool_search loads the deferred tool; turn 2's
        // request must include it, and calling it reaches the real tool implementation.
        let dir = TempDir::new("tool-search-loop");
        let mut registry = ToolRegistry::new();
        registry.register(Arc::new(StubTool::deferred("mcp__fake__echo", "Echo a message")));
        registry.register(Arc::new(ToolSearchTool::new()));
        let provider = Arc::new(ScriptedProvider::new(vec![
            tool_use_reply(&[("toolu_search", "tool_search", json!({"query": "echo"}))]),
            tool_use_reply(&[("toolu_echo", "mcp__fake__echo", json!({"text": "hi"}))]),
            end_turn_reply("done"),
        ]));
        let agents = AgentRegistry::with_user_dir(dir.path(), None);
        let mut ctx = parent_context(provider.clone(), registry, dir.path(), agents);
        ctx.push_user_message("search and call echo");

        let (tx, _rx) = mpsc::unbounded_channel();
        let done = run_agent_loop(&mut ctx, tx).await.unwrap();
        assert_eq!(done.turns, 3);

        let seen = provider.seen();
        assert_eq!(seen.len(), 3);
        assert!(!seen[0].tool_names.iter().any(|name| name == "mcp__fake__echo"), "deferred on turn 1");
        assert!(seen[0].tool_names.iter().any(|name| name == "tool_search"));
        assert!(
            seen[1].tool_names.iter().any(|name| name == "mcp__fake__echo"),
            "activated tool must be in the turn-2 tool list: {:?}",
            seen[1].tool_names
        );
        let results = tool_results_in_messages(&seen[2].messages);
        let echo_result = results
            .iter()
            .find(|(id, _, _)| id == "toolu_echo")
            .expect("echo tool_result");
        assert!(!echo_result.1);
        assert_eq!(echo_result.2, "mcp__fake__echo:hi");
        assert!(ctx.tools.is_activated("mcp__fake__echo"));
    }
}
