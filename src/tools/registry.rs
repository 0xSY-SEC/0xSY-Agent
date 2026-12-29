//! Tool registry: name lookup, deferred-tool activation state and conversion to SDK tool
//! definitions.

use crate::tools::contract::Tool;
use anthropic::types::messages::{Tool as SdkTool, ToolInputSchema, ToolUnion};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::{Arc, Mutex, RwLock};

/// Holds the tools available to an agent. Registration order is preserved and used as the
/// order of tool definitions sent to the model (a stable order keeps prompt prefixes cacheable).
///
/// Deferred tools ([`Tool::should_defer`] `&& !` [`Tool::always_load`]) stay registered and
/// callable, but [`ToolRegistry::to_sdk_tools`] omits them until [`ToolRegistry::activate`]
/// names them (done by the `tool_search` tool).
///
/// `tools` and `index` sit behind `RwLock` so shared holders (`Arc<ToolRegistry>`, e.g. MCP
/// hot-reload / management API) can replace one server's tools at runtime. Lock order is
/// always `tools` → `index` → `activated` and guards are never held across `.await`.
#[derive(Default)]
pub struct ToolRegistry {
    tools: RwLock<Vec<Arc<dyn Tool>>>,
    index: RwLock<HashMap<String, Arc<dyn Tool>>>,
    /// Names of deferred tools activated by `tool_search`. Interior mutability so tools
    /// holding a shared `Arc<ToolRegistry>` can activate tools mid-run.
    activated: Mutex<HashSet<String>>,
}

impl fmt::Debug for ToolRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ToolRegistry")
            .field("tools", &self.names())
            .field("deferred", &self.deferred_names())
            .field("activated", &self.activated_names())
            .finish()
    }
}

impl ToolRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a tool. A duplicate name is skipped with a warning (first registration wins)
    /// so a misbehaving plugin/MCP server can never abort process startup with a panic.
    pub fn register(&mut self, tool: Arc<dyn Tool>) -> &mut Self {
        self.register_shared(tool);
        self
    }

    /// Register a tool through `&self` (interior mutability, for runtime / shared owners).
    /// Duplicate names are skipped with a warning (the existing tool is kept); use
    /// [`Self::replace_mcp_server_tools`] for idempotent MCP server replacement.
    pub fn register_shared(&self, tool: Arc<dyn Tool>) {
        let mut tools = self.tools.write().unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut index = self.index.write().unwrap_or_else(|poisoned| poisoned.into_inner());
        let name = tool.name().to_string();
        if index.contains_key(&name) {
            tracing::warn!(tool = %name, "duplicate tool name registered; keeping the existing tool");
            return;
        }
        index.insert(name, Arc::clone(&tool));
        tools.push(tool);
    }

    /// Remove one registered tool by name (used when replacing the global `memory` tool
    /// with a custom agent's scoped persistent-memory tool). Preserves the order of others.
    pub fn remove(&mut self, name: &str) -> Option<Arc<dyn Tool>> {
        let removed = {
            let mut index = self.index.write().unwrap_or_else(|poisoned| poisoned.into_inner());
            index.remove(name)
        };
        if removed.is_some() {
            let mut tools = self.tools.write().unwrap_or_else(|poisoned| poisoned.into_inner());
            tools.retain(|tool| tool.name() != name);
            let mut activated = self.activated.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            activated.remove(name);
        }
        removed
    }

    /// Look up a tool by its model-facing name.
    pub fn get(&self, name: &str) -> Option<Arc<dyn Tool>> {
        let index = self.index.read().unwrap_or_else(|poisoned| poisoned.into_inner());
        index.get(name).cloned()
    }

    /// Tools in registration order (snapshot).
    pub fn tools(&self) -> Vec<Arc<dyn Tool>> {
        let tools = self.tools.read().unwrap_or_else(|poisoned| poisoned.into_inner());
        tools.clone()
    }

    pub fn names(&self) -> Vec<String> {
        let tools = self.tools.read().unwrap_or_else(|poisoned| poisoned.into_inner());
        tools.iter().map(|t| t.name().to_string()).collect()
    }

    pub fn len(&self) -> usize {
        let tools = self.tools.read().unwrap_or_else(|poisoned| poisoned.into_inner());
        tools.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Whether `tool` is a deferred tool: it asks to be deferred and does not opt out with
    /// [`Tool::always_load`].
    pub fn is_deferred(&self, tool: &dyn Tool) -> bool {
        tool.should_defer() && !tool.always_load()
    }

    /// All deferred tools (including ones already activated), in registration order.
    pub fn deferred_tools(&self) -> Vec<Arc<dyn Tool>> {
        self.tools().into_iter().filter(|tool| self.is_deferred(tool.as_ref())).collect()
    }

    /// Names of all deferred tools, in registration order.
    pub fn deferred_names(&self) -> Vec<String> {
        self.tools()
            .into_iter()
            .filter(|tool| self.is_deferred(tool.as_ref()))
            .map(|tool| tool.name().to_string())
            .collect()
    }

    /// Whether any registered tool is deferred.
    pub fn has_deferred_tools(&self) -> bool {
        self.tools().iter().any(|tool| self.is_deferred(tool.as_ref()))
    }

    /// Activate a deferred tool so the next [`ToolRegistry::to_sdk_tools`] call includes it.
    /// Returns `true` when `name` is a registered tool (activation is idempotent).
    pub fn activate(&self, name: &str) -> bool {
        if self.get(name).is_none() {
            return false;
        }
        let mut activated = self.activated.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        activated.insert(name.to_string());
        true
    }

    /// Whether `name` was activated through [`ToolRegistry::activate`].
    pub fn is_activated(&self, name: &str) -> bool {
        let activated = self.activated.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        activated.contains(name)
    }

    /// Names activated so far (sorted, mostly for debugging / tests).
    pub fn activated_names(&self) -> Vec<String> {
        let activated = self.activated.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut names: Vec<String> = activated.iter().cloned().collect();
        names.sort();
        names
    }

    /// Atomically replace all `mcp__<server>__*` tools belonging to `server` with `new_tools`
    /// (used by MCP hot-reload, reconnect and enable/disable):
    ///
    /// * all other tools keep their relative order;
    /// * `new_tools` are inserted where the first old `mcp__<server>__*` tool used to be (or
    ///   appended at the end if the server had no tools registered);
    /// * activation state of removed tools is dropped (kept for tools that still exist).
    pub fn replace_mcp_server_tools(&self, server: &str, new_tools: Vec<Arc<dyn Tool>>) {
        let prefix = crate::mcp::tool::mcp_server_tool_prefix(server);
        let mut tools = self.tools.write().unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut index = self.index.write().unwrap_or_else(|poisoned| poisoned.into_inner());

        // Deduplicate incoming tools by name, ignoring names owned by non-MCP/other tools or
        // belonging to a different server prefix.
        let mut seen_new: HashSet<String> = HashSet::new();
        let mut incoming: Vec<Arc<dyn Tool>> = Vec::with_capacity(new_tools.len());
        for tool in new_tools {
            let name = tool.name().to_string();
            if !name.starts_with(&prefix) {
                tracing::warn!(server, tool = %name, "ignoring MCP tool whose name does not belong to the server prefix");
                continue;
            }
            if let Some(existing) = index.get(&name) {
                if !existing.name().starts_with(&prefix) {
                    continue;
                }
            }
            if seen_new.insert(name) {
                incoming.push(tool);
            }
        }

        let first_pos = tools.iter().position(|tool| tool.name().starts_with(&prefix));
        let removed_names: HashSet<String> = tools
            .iter()
            .filter(|tool| tool.name().starts_with(&prefix))
            .map(|tool| tool.name().to_string())
            .collect();

        tools.retain(|tool| !tool.name().starts_with(&prefix));
        let insert_at = first_pos.map(|pos| pos.min(tools.len())).unwrap_or(tools.len());
        for (offset, tool) in incoming.into_iter().enumerate() {
            tools.insert(insert_at + offset, tool);
        }

        index.clear();
        for tool in tools.iter() {
            index.insert(tool.name().to_string(), Arc::clone(tool));
        }

        let mut activated = self.activated.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        activated.retain(|name| !removed_names.contains(name) || index.contains_key(name));
        activated.retain(|name| index.contains_key(name));
    }

    /// Alias for [`Self::replace_mcp_server_tools`] (same argument order and semantics).
    pub fn replace_server_mcp_tools(&self, server: &str, new_tools: Vec<Arc<dyn Tool>>) {
        self.replace_mcp_server_tools(server, new_tools);
    }

    /// Remove every `mcp__<server>__*` tool (e.g. when a server is disabled).
    pub fn remove_mcp_server_tools(&self, server: &str) {
        self.replace_mcp_server_tools(server, Vec::new());
    }

    /// Build a new registry containing only the tools whose names appear in `names`, in the
    /// original registration order. Names not present in this registry are ignored. The
    /// deferred-tool activation state of the kept tools is preserved.
    pub fn filter_to_names(&self, names: &[&str]) -> ToolRegistry {
        let mut filtered = ToolRegistry::new();
        for tool in self.tools() {
            if !names.contains(&tool.name()) {
                continue;
            }
            filtered.register(Arc::clone(&tool));
            if self.is_activated(tool.name()) {
                filtered.activate(tool.name());
            }
        }
        filtered
    }

    /// Snapshot this registry into a new one with the same tools, registration order and
    /// initial deferred-tool activation state, but an **independent** activation set.
    ///
    /// Used to derive fork subagents: the initial tool array stays byte-identical to the
    /// parent's (preserving the shared prompt-cache prefix) while a `tool_search` call in the
    /// fork or the parent no longer leaks into the other's visible tool list.
    pub fn clone_with_independent_activation(&self) -> ToolRegistry {
        let mut snapshot = ToolRegistry::new();
        for tool in self.tools() {
            snapshot.register(Arc::clone(&tool));
        }
        for name in self.activated_names() {
            snapshot.activate(&name);
        }
        snapshot
    }

    /// Convert the tools the model should currently see into Anthropic SDK tool definitions:
    /// every non-deferred tool (or `always_load` tool) plus the deferred tools that have been
    /// activated via `tool_search`.
    pub fn to_sdk_tools(&self) -> Vec<ToolUnion> {
        self.to_sdk_tools_filtered(|_| true)
    }

    /// Like [`Self::to_sdk_tools`], keeping only tools whose model-facing name satisfies
    /// `include`. Used to hide SRC-only or coordinator-excluded tools from the request while
    /// keeping the full registry available to workers.
    pub fn to_sdk_tools_filtered<F: Fn(&str) -> bool>(&self, include: F) -> Vec<ToolUnion> {
        let tools = self.tools.read().unwrap_or_else(|poisoned| poisoned.into_inner());
        let activated = self.activated.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        tools
            .iter()
            .filter(|tool| !self.is_deferred(tool.as_ref()) || activated.contains(tool.name()))
            .filter(|tool| include(tool.name()))
            .map(|tool| {
                let schema = ToolInputSchema::from_raw(tool.input_schema());
                let sdk_tool = SdkTool::new(tool.name(), schema).description(tool.description());
                ToolUnion::from(sdk_tool)
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::contract::{ToolContext, ToolError, ToolResult};
    use async_trait::async_trait;
    use std::path::PathBuf;

    struct EchoTool;

    #[async_trait]
    impl Tool for EchoTool {
        fn name(&self) -> &str {
            "echo"
        }
        fn description(&self) -> &str {
            "echo back"
        }
        fn input_schema(&self) -> serde_json::Value {
            serde_json::json!({
                "type": "object",
                "properties": {"text": {"type": "string"}},
                "required": ["text"]
            })
        }
        async fn call(&self, input: serde_json::Value, _ctx: &ToolContext) -> Result<ToolResult, ToolError> {
            Ok(ToolResult::ok(input["text"].as_str().unwrap_or("").to_string()))
        }
        fn is_read_only(&self, _input: &serde_json::Value) -> bool {
            true
        }
    }

    struct Deferred {
        name: &'static str,
        always_load: bool,
    }

    #[async_trait]
    impl Tool for Deferred {
        fn name(&self) -> &str {
            self.name
        }
        fn description(&self) -> &str {
            "deferred tool"
        }
        fn input_schema(&self) -> serde_json::Value {
            serde_json::json!({"type": "object", "properties": {}})
        }
        async fn call(&self, _input: serde_json::Value, _ctx: &ToolContext) -> Result<ToolResult, ToolError> {
            Ok(ToolResult::ok("deferred"))
        }
        fn should_defer(&self) -> bool {
            true
        }
        fn always_load(&self) -> bool {
            self.always_load
        }
    }

    fn sdk_names(registry: &ToolRegistry) -> Vec<String> {
        registry
            .to_sdk_tools()
            .iter()
            .filter_map(|tool| {
                let value = serde_json::to_value(tool).ok()?;
                value.get("name").and_then(|name| name.as_str()).map(str::to_string)
            })
            .collect()
    }

    #[test]
    fn lookup_and_sdk_conversion() {
        let mut registry = ToolRegistry::new();
        registry.register(Arc::new(EchoTool));
        assert_eq!(registry.names(), vec!["echo"]);
        assert!(registry.get("echo").is_some());
        assert!(registry.get("missing").is_none());

        let sdk_tools = registry.to_sdk_tools();
        assert_eq!(sdk_tools.len(), 1);
        let json = serde_json::to_value(&sdk_tools[0]).unwrap();
        assert_eq!(json["name"], "echo");
        assert_eq!(json["description"], "echo back");
        assert_eq!(json["input_schema"]["type"], "object");
        assert_eq!(json["input_schema"]["properties"]["text"]["type"], "string");
        assert_eq!(json["input_schema"]["required"][0], "text");
    }

    #[test]
    fn deferred_tools_are_hidden_until_activated_and_always_load_is_eager() {
        let mut registry = ToolRegistry::new();
        registry.register(Arc::new(EchoTool));
        registry.register(Arc::new(Deferred { name: "mcp__s__a", always_load: false }));
        registry.register(Arc::new(Deferred { name: "mcp__s__b", always_load: true }));

        // Deferred tool is hidden; the always_load tool is sent right away.
        assert_eq!(sdk_names(&registry), vec!["echo", "mcp__s__b"]);

        assert!(registry.is_deferred(registry.get("mcp__s__a").unwrap().as_ref()));
        assert!(!registry.is_deferred(registry.get("mcp__s__b").unwrap().as_ref()));
        assert!(!registry.is_deferred(registry.get("echo").unwrap().as_ref()));
        assert_eq!(
            registry.deferred_names(),
            vec!["mcp__s__a"],
            "always_load tools are not in the deferred pool"
        );
        assert!(registry.has_deferred_tools());
        assert!(registry.get("mcp__s__a").is_some(), "deferred tools stay registered/callable");

        assert!(!registry.is_activated("mcp__s__a"));
        assert!(registry.activate("mcp__s__a"));
        assert!(registry.is_activated("mcp__s__a"));
        assert_eq!(sdk_names(&registry), vec!["echo", "mcp__s__a", "mcp__s__b"]);
        assert_eq!(registry.activated_names(), vec!["mcp__s__a"]);

        // Idempotent; unknown names are rejected.
        assert!(registry.activate("mcp__s__a"));
        assert!(!registry.activate("nope"));
        assert!(!registry.is_activated("nope"));
        assert_eq!(registry.activated_names(), vec!["mcp__s__a"]);
    }

    #[test]
    fn registry_without_deferred_tools_changes_nothing() {
        let mut registry = ToolRegistry::new();
        registry.register(Arc::new(EchoTool));
        assert!(!registry.has_deferred_tools());
        assert!(registry.deferred_tools().is_empty());
        assert_eq!(sdk_names(&registry), vec!["echo"]);
    }

    #[test]
    fn filter_to_names_keeps_only_coordinator_tools_in_registration_order() {
        let mut registry = ToolRegistry::new();
        for tool in crate::tools::builtin_tools() {
            registry.register(tool);
        }
        registry.register(Arc::new(Deferred { name: "mcp__fake__echo", always_load: false }));

        let coordinator = registry.filter_to_names(crate::prompts::COORDINATOR_TOOL_NAMES);
        assert_eq!(coordinator.len(), 8, "exactly eight coordinator tools: {:?}", coordinator.names());
        assert_eq!(
            coordinator.names(),
            vec!["agent", "task_output", "task_stop", "send_message", "update_plan", "update_topology", "blackboard", "coverage"]
        );
        assert!(coordinator.get("bash").is_none());
        assert!(coordinator.get("read").is_none());
        assert!(coordinator.get("skill").is_none());
        assert!(coordinator.get("mcp__fake__echo").is_none());

        // Missing names are ignored; order follows the source registry.
        let mut partial = ToolRegistry::new();
        partial.register(Arc::new(Deferred { name: "send_message", always_load: false }));
        partial.register(Arc::new(EchoTool));
        partial.register(Arc::new(Deferred { name: "agent", always_load: false }));
        let filtered = partial.filter_to_names(crate::prompts::COORDINATOR_TOOL_NAMES);
        assert_eq!(filtered.names(), vec!["send_message", "agent"]);
    }

    #[tokio::test]
    async fn tool_call_through_registry() {
        let mut registry = ToolRegistry::new();
        registry.register(Arc::new(EchoTool));
        let tool = registry.get("echo").unwrap();
        let ctx = ToolContext {
            caller_id: None,
            session_id: None,
            project_id: None,
            cwd: PathBuf::from("."),
            bash_timeout_ms: 1_000,
            max_result_size_chars: 100,
            tool_output_dir: std::env::temp_dir(),
            parent_agent: None,
            parent_tool_use_id: None,
            subagent_event_tx: None,
            skills: None,
            tasks: None,
            tools: None,
            traffic: None,
        };
        let result = tool.call(serde_json::json!({"text": "hello"}), &ctx).await.unwrap();
        assert_eq!(result.content, "hello");
        assert!(!result.is_error);
    }

    fn named_deferred(name: &'static str) -> Arc<dyn Tool> {
        Arc::new(Deferred { name, always_load: false })
    }

    #[test]
    fn independent_activation_clone_preserves_tool_array_but_isolates_activation() {
        let mut registry = ToolRegistry::new();
        registry.register(Arc::new(EchoTool));
        registry.register(named_deferred("mcp__s__a"));
        registry.register(named_deferred("mcp__s__b"));
        registry.register(named_deferred("mcp__s__c"));
        assert!(registry.activate("mcp__s__a"));

        let fork = registry.clone_with_independent_activation();
        assert_eq!(fork.names(), registry.names(), "registration order is preserved");
        assert_eq!(sdk_names(&fork), sdk_names(&registry), "initial tool array is identical");
        assert!(fork.is_activated("mcp__s__a"), "parent activation snapshot is copied");

        assert!(fork.activate("mcp__s__b"));
        assert!(fork.is_activated("mcp__s__b"));
        assert!(!registry.is_activated("mcp__s__b"), "fork activation must not leak to parent");
        assert!(sdk_names(&fork).contains(&"mcp__s__b".to_string()));

        assert!(registry.activate("mcp__s__c"));
        assert!(!fork.is_activated("mcp__s__c"), "parent activation must not leak to fork");
        assert!(!sdk_names(&fork).contains(&"mcp__s__c".to_string()));
        assert_eq!(registry.activated_names(), vec!["mcp__s__a", "mcp__s__c"]);
        assert_eq!(fork.activated_names(), vec!["mcp__s__a", "mcp__s__b"]);
    }

    #[test]
    fn replace_mcp_server_tools_preserves_other_order_and_cleans_activation() {
        let mut registry = ToolRegistry::new();
        registry.register(Arc::new(EchoTool));
        registry.register(named_deferred("mcp__alpha__old1"));
        registry.register(named_deferred("mcp__alpha__old2"));
        registry.register(Arc::new(Deferred { name: "read", always_load: true }));
        registry.register(named_deferred("mcp__beta__keep"));

        assert!(registry.activate("mcp__alpha__old1"));
        assert!(registry.activate("mcp__alpha__old2"));
        assert!(registry.activate("mcp__beta__keep"));

        // Replace alpha: old2 survives by name, old1 disappears, new3 added.
        registry.replace_mcp_server_tools(
            "alpha",
            vec![named_deferred("mcp__alpha__old2"), named_deferred("mcp__alpha__new3")],
        );
        assert_eq!(
            registry.names(),
            vec!["echo", "mcp__alpha__old2", "mcp__alpha__new3", "read", "mcp__beta__keep"]
        );
        assert!(!registry.is_activated("mcp__alpha__old1"), "removed tool activation cleared");
        assert!(registry.is_activated("mcp__alpha__old2"), "surviving tool keeps activation");
        assert!(registry.is_activated("mcp__beta__keep"), "other server activation untouched");
        assert!(registry.get("mcp__alpha__old1").is_none());

        // Server with no existing tools is appended at the tail; removing works cleanly.
        registry.replace_mcp_server_tools("gamma", vec![named_deferred("mcp__gamma__t")]);
        assert_eq!(registry.names().last().map(String::as_str), Some("mcp__gamma__t"));
        registry.remove_mcp_server_tools("gamma");
        assert!(registry.get("mcp__gamma__t").is_none());

        // Non-MCP tools are never clobbered by an MCP replacement list.
        registry.replace_mcp_server_tools("beta", vec![Arc::new(Deferred { name: "echo", always_load: false }), named_deferred("mcp__beta__new")]);
        assert!(registry.get("mcp__beta__new").is_some());
        assert_eq!(registry.get("echo").unwrap().description(), "echo back");
    }

    #[test]
    fn register_shared_allows_runtime_registration_through_arc() {
        let registry = std::sync::Arc::new(ToolRegistry::new());
        registry.register_shared(Arc::new(EchoTool));
        assert_eq!(registry.len(), 1);
        assert!(registry.get("echo").is_some());
    }

    #[test]
    fn duplicate_registration_is_skipped_without_panicking() {
        let mut registry = ToolRegistry::new();
        registry.register(Arc::new(EchoTool));
        // Same name again: must not panic, and the first tool stays registered.
        registry.register(Arc::new(Deferred { name: "echo", always_load: false }));
        assert_eq!(registry.len(), 1);
        assert_eq!(registry.names(), vec!["echo"]);
        assert_eq!(registry.get("echo").unwrap().description(), "echo back");

        // Registration through &self shares the same contract.
        let shared = std::sync::Arc::new(ToolRegistry::new());
        shared.register_shared(Arc::new(EchoTool));
        shared.register_shared(Arc::new(Deferred { name: "echo", always_load: false }));
        assert_eq!(shared.len(), 1);
        assert_eq!(shared.get("echo").unwrap().description(), "echo back");
    }

    #[test]
    fn replace_mcp_server_tools_dedups_incoming_and_uses_sanitized_prefix() {
        let registry = std::sync::Arc::new(ToolRegistry::new());
        registry.replace_mcp_server_tools(
            "my server",
            vec![
                named_deferred("mcp__my_server__a"),
                named_deferred("mcp__my_server__a"),
                named_deferred("mcp__my_server__b"),
                named_deferred("mcp__other__stray"),
            ],
        );
        assert_eq!(registry.names(), vec!["mcp__my_server__a", "mcp__my_server__b"]);

        // Replacing by the raw server name removes the sanitized-prefix tools.
        registry.replace_mcp_server_tools("my server", vec![named_deferred("mcp__my_server__c")]);
        assert_eq!(registry.names(), vec!["mcp__my_server__c"]);
        registry.remove_mcp_server_tools("my server");
        assert!(registry.is_empty());
    }
}
