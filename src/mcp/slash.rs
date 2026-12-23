//! Global bridge connecting the process-wide [`McpManager`] to slash-command expansion.
//!
//! [`crate::skills::expansion::expand_slash_command`] only receives a `SkillRegistry`, so MCP
//! prompt slash commands (`/mcp__<server>__<prompt> [args]`) resolve through this lightweight
//! global slot after skill lookup misses (skills always win on name collisions).

use crate::mcp::manager::McpManager;
use std::sync::{Arc, LazyLock, RwLock};

static ACTIVE_MCP: LazyLock<RwLock<Option<Arc<McpManager>>>> = LazyLock::new(|| RwLock::new(None));

/// Register the active session/web MCP manager for `/mcp__...` slash expansion.
pub fn register_active_manager(manager: Arc<McpManager>) {
    let mut guard = ACTIVE_MCP.write().unwrap_or_else(|poisoned| poisoned.into_inner());
    *guard = Some(manager);
}

/// Clear the registered manager (used on shutdown and by tests to isolate global state).
pub fn clear_active_manager() {
    let mut guard = ACTIVE_MCP.write().unwrap_or_else(|poisoned| poisoned.into_inner());
    *guard = None;
}

/// Expand `/mcp__<server>__<prompt> ...` through the registered manager.
///
/// Returns `None` for non-MCP slash input, unknown server/prompt or when no manager is
/// registered. Prompt lookup/invocation failures return `Some("error: MCP prompt ...")`
/// so the model / user sees the cause.
pub async fn try_expand(input: &str) -> Option<String> {
    if !input.trim_start().starts_with("/mcp__") {
        return None;
    }
    let manager = {
        let guard = ACTIVE_MCP.read().unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.clone()
    };
    let manager = manager?;
    manager.expand_mcp_slash_command(input).await
}

/// Serialize tests that touch the global `ACTIVE_MCP` slot.
#[cfg(test)]
pub(crate) static BRIDGE_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mcp::manager::McpManager;
    use std::path::Path;

    #[tokio::test]
    async fn non_mcp_input_short_circuits_without_manager() {
        let _guard = super::BRIDGE_TEST_LOCK.lock().await;
        clear_active_manager();
        assert!(try_expand("/commit hello").await.is_none());
        assert!(try_expand("plain text").await.is_none());
        assert!(try_expand("").await.is_none());

        // A skill named mcp__... is never expanded by try_expand's fast path mismatch check
        // unless it starts with `/mcp__`; register a manager to verify clean restore below.
        let manager = Arc::new(McpManager::empty());
        register_active_manager(Arc::clone(&manager));
        assert!(try_expand("/mcp__nope__missing").await.is_none());

        // `expand_slash_command` prefers skills even for `/mcp__...` names.
        let skill = crate::skills::SkillDefinition {
            name: "mcp__shadow__p".into(),
            description: "skill".into(),
            when_to_use: None,
            body: "skill body $1".into(),
            allowed_tools: Vec::new(),
            argument_hint: None,
            arguments: Vec::new(),
            model: None,
            effort: None,
            disable_model_invocation: false,
            user_invocable: true,
            context: crate::skills::SkillContext::Inline,
            agent: None,
            paths: Vec::new(),
            base_dir: None,
            source: crate::skills::SkillSource::Project,
        };
        let skills = crate::skills::SkillRegistry::from_skills(vec![skill]);
        let expanded = crate::skills::expand_slash_command(&skills, Path::new("."), "/mcp__shadow__p hi").await;
        assert_eq!(expanded.as_deref(), Some("# Skill: mcp__shadow__p\n\nskill body hi"));

        clear_active_manager();
    }
}
