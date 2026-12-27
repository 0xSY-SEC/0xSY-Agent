//! Dynamic system prompt sections (design doc §3.2 items 8–10, §4.1).
//!
//! These depend on the session (enabled tools, CLAUDE.md presence, environment, git state)
//! and are placed after [`crate::prompts::SYSTEM_PROMPT_DYNAMIC_BOUNDARY`], so they never
//! invalidate the cached static prefix.

use crate::prompts::static_sections::{TOOL_BASH, TOOL_SKILL, has_tool};
use crate::skills::registry::{SkillRegistry, render_skill_listing};
use std::path::Path;

/// 8. Session guidance: only mentions tools that are actually enabled. `agent` usage guidance
/// lives in the `agent` tool description (`AGENT_DESCRIPTION`) so there is a single source.
pub fn session_guidance(tool_names: &[String]) -> Option<String> {
    let mut items: Vec<String> = Vec::new();

    if has_tool(tool_names, TOOL_BASH) {
        items.push(
            "`bash` runs each command in a fresh shell (`bash -lc <command>` on Unix, `cmd /C <command>` on Windows): commands must be self-contained — don't rely on `cd` or variables from earlier calls. Pass `timeout_ms` for commands that may run long and `description` for a short human-readable summary. Prefer dedicated file/search tools over `cat`/`head`/`grep` when they are available. Background commands (`run_in_background`) do not need a trailing `&`, and they notify you automatically when they finish — do not poll their output file."
                .to_string(),
        );
    }
    if has_tool(tool_names, TOOL_SKILL) {
        items.push(
            "`/<skill-name>` is shorthand for users to invoke a user-invocable skill. When executed, the skill expands to a full prompt. Only use the `skill` tool for skills listed in its available-skills section — do not guess or use built-in CLI commands."
                .to_string(),
        );
    }

    if items.is_empty() {
        return None;
    }
    let mut out = String::from("# Session-specific guidance");
    for item in &items {
        out.push('\n');
        out.push_str("- ");
        out.push_str(item);
    }
    Some(out)
}

/// 9. Memory guidance, included only when a CLAUDE.md file was loaded for the session.
pub fn memory() -> String {
    [
        "# Memory",
        "- User and project instructions from CLAUDE.md files are included at the start of the conversation in a <system-reminder> message under `# claudeMd`. Follow them as durable user instructions; they apply for the whole session unless the user overrides them.",
        "- If the user asks you to remember something for future sessions, write it to the appropriate CLAUDE.md file (the project's `CLAUDE.md` for project conventions, `~/.0xsy/CLAUDE.md` for personal preferences) rather than relying on conversation memory alone.",
    ]
    .join("\n")
}

/// Environment fields rendered into the `env_info` section.
#[derive(Debug, Clone, Copy)]
pub struct EnvInfo<'a> {
    pub cwd: &'a Path,
    pub model: Option<&'a str>,
    pub is_git_repo: bool,
    pub date: &'a str,
    pub platform: &'a str,
    pub shell: &'a str,
    pub os_version: &'a str,
}

/// 10. Environment info: cwd, git repo flag, platform, shell, OS, date, model.
pub fn env_info(env: &EnvInfo<'_>) -> String {
    let mut lines = vec![
        "# Environment".to_string(),
        "Here is useful information about the environment you are running in:".to_string(),
        "<env>".to_string(),
        format!("Working directory: {}", env.cwd.display()),
        format!("Is a git repository: {}", if env.is_git_repo { "Yes" } else { "No" }),
        format!("Platform: {}", env.platform),
        format!("Shell: {}", env.shell),
        format!("OS Version: {}", env.os_version),
        format!("Today's date: {}", env.date),
    ];
    if let Some(model) = env.model.map(str::trim).filter(|m| !m.is_empty()) {
        lines.push(format!("Model: {model}"));
    }
    lines.push("</env>".to_string());
    lines.join("\n")
}

/// 11. git status snapshot (only present inside a git repository).
pub fn git_status(snapshot: &str) -> String {
    format!("# gitStatus\n{}", snapshot.trim_end())
}

/// 12. Available skills: the budgeted listing of model-invocable skills. Returns `None` when
/// there are no invocable skills (or the listing is empty), so the section is omitted.
pub fn available_skills(skills: &SkillRegistry, char_budget: usize) -> Option<String> {
    let listing = render_skill_listing(skills.list(), char_budget);
    let listing = listing.trim_end();
    if listing.trim().is_empty() {
        return None;
    }
    Some(format!(
        "# Available skills\n{listing}\nUse the `skill` tool to invoke a skill by name. Users can also invoke a user-invocable skill directly with `/<name>` (for example `/<skill-name>`)."
    ))
}

/// 13. Deferred tools (design doc §5.6): names of tools whose schemas are not in the tool
/// list until loaded through `tool_search`. Returns `None` when there are none.
pub fn deferred_tools(tool_names: &[String]) -> Option<String> {
    let names: Vec<&str> = tool_names
        .iter()
        .map(|name| name.trim())
        .filter(|name| !name.is_empty())
        .collect();
    if names.is_empty() {
        return None;
    }
    let mut out = String::from(
        "# Deferred tools\nThe following tools are deferred and are not included in your tool list until loaded:",
    );
    for name in &names {
        out.push_str("\n- ");
        out.push_str(name);
    }
    out.push_str(
        "\nUse the `tool_search` tool to load their schemas (for example query `select:<tool-name>` or keywords); loaded tools become callable on your next turn.",
    );
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_guidance_is_conditional_on_tools() {
        assert!(session_guidance(&[]).is_none());
        assert!(
            session_guidance(&["agent".to_string()]).is_none(),
            "agent guidance lives in AGENT_DESCRIPTION, not session_guidance"
        );
        let bash_only = session_guidance(&["bash".to_string()]).unwrap();
        assert!(bash_only.starts_with("# Session-specific guidance"));
        assert!(bash_only.contains("`bash`"));
        assert!(bash_only.contains("do not poll their output file"), "{bash_only}");
        assert!(bash_only.contains("Prefer dedicated file/search tools"), "{bash_only}");
        assert!(!bash_only.contains("`skill`"));
        assert!(!bash_only.contains("`agent`"));

        let all = vec![
            "bash".to_string(),
            "agent".to_string(),
            "skill".to_string(),
        ];
        let guidance = session_guidance(&all).unwrap();
        assert!(!guidance.contains("`agent`"), "agent guidance must not be duplicated: {guidance}");
        assert!(!guidance.contains("Subagents run in the background"), "{guidance}");
        assert!(guidance.contains("`skill`"));
        assert!(!guidance.contains("do NOT hold the session open"), "{guidance}");
        assert!(!guidance.contains("block: false"), "{guidance}");
        assert!(!guidance.contains("block: true"), "{guidance}");
        assert!(!guidance.contains("task_output"), "{guidance}");
    }

    #[test]
    fn available_skills_section_lists_invocable_skills_and_is_omitted_when_empty() {
        use crate::skills::definition::{SkillContext, SkillDefinition, SkillSource};
        let empty = SkillRegistry::from_skills(Vec::new());
        assert_eq!(available_skills(&empty, 8_000), None);

        let disabled = SkillDefinition {
            name: "hidden".into(),
            description: "not invocable".into(),
            when_to_use: None,
            body: "body".into(),
            allowed_tools: Vec::new(),
            argument_hint: None,
            arguments: Vec::new(),
            model: None,
            effort: None,
            disable_model_invocation: true,
            user_invocable: true,
            context: SkillContext::Inline,
            agent: None,
            paths: Vec::new(),
            base_dir: None,
            source: SkillSource::Project,
        };
        let greet = SkillDefinition {
            name: "greet".into(),
            description: "Greet the user".into(),
            when_to_use: Some("Use when greeting".into()),
            body: "Say hi: $ARGUMENTS".into(),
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
        };
        let registry = SkillRegistry::from_skills(vec![greet, disabled]);
        let section = available_skills(&registry, 8_000).expect("skills section");
        assert!(section.starts_with("# Available skills\n"), "{section}");
        assert!(section.contains("- greet: Greet the user - Use when greeting"), "{section}");
        assert!(section.contains("Use the `skill` tool to invoke a skill by name"), "{section}");
        assert!(!section.contains("hidden"));

        // An all-disabled registry yields no section either.
        let only_disabled = SkillRegistry::from_skills(vec![SkillDefinition {
            name: "hidden".into(),
            description: "not invocable".into(),
            when_to_use: None,
            body: "body".into(),
            allowed_tools: Vec::new(),
            argument_hint: None,
            arguments: Vec::new(),
            model: None,
            effort: None,
            disable_model_invocation: true,
            user_invocable: true,
            context: SkillContext::Inline,
            agent: None,
            paths: Vec::new(),
            base_dir: None,
            source: SkillSource::Project,
        }]);
        assert_eq!(available_skills(&only_disabled, 8_000), None);
    }

    #[test]
    fn deferred_tools_section_lists_names_and_is_omitted_when_empty() {
        assert!(deferred_tools(&[]).is_none());
        assert!(deferred_tools(&["  ".to_string()]).is_none());

        let section = deferred_tools(&[
            "mcp__fake__echo".to_string(),
            "mcp__fake__add".to_string(),
        ])
        .expect("deferred section");
        assert!(section.starts_with("# Deferred tools\n"), "{section}");
        assert!(section.contains("- mcp__fake__echo"), "{section}");
        assert!(section.contains("- mcp__fake__add"), "{section}");
        assert!(section.contains("The following tools are deferred"), "{section}");
        assert!(section.contains("Use the `tool_search` tool to load their schemas"), "{section}");
    }

    #[test]
    fn env_info_contains_cwd_date_and_repo_flag() {
        let section = env_info(&EnvInfo {
            cwd: Path::new("/work/project"),
            model: Some("test-model"),
            is_git_repo: true,
            date: "2026-12-21",
            platform: "linux",
            shell: "bash -lc",
            os_version: "linux x86_64",
        });
        assert!(section.starts_with("# Environment"));
        assert!(section.contains("Working directory: /work/project"));
        assert!(section.contains("Is a git repository: Yes"));
        assert!(section.contains("Today's date: 2026-12-21"));
        assert!(section.contains("Platform: linux"));
        assert!(section.contains("Shell: bash -lc"));
        assert!(section.contains("Model: test-model"));
    }
}