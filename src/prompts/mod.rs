//! System prompt library (design doc §3.2, §4.1).
//!
//! [`build_system_prompt`] assembles the prompt for one session as a [`SystemPrompt`]:
//!
//! * static prefix (cacheable), role-split by whether the session has the `agent` tool:
//!   * main dispatcher: `intro`, role (`main_agent_role` / `src_main_agent_role`), `system`,
//!     `actions`, `tone_and_style`, `output_efficiency`
//!   * execution body (no `agent` tool, e.g. a single-agent CLI session): `intro`, role
//!     (`src_worker_guidance` in SRC mode), `system`, `doing_tasks`, `actions`,
//!     `using_your_tools`, `tone_and_style`, `output_efficiency`
//! * [`SYSTEM_PROMPT_DYNAMIC_BOUNDARY`] (sentinel between the cached and uncached blocks)
//! * dynamic suffix (per-session): `session_guidance`, `memory` (when CLAUDE.md exists),
//!   `env_info`, `git_status` (when inside a git repository), `available_skills` (when skills
//!   exist)
//!
//! The dynamic parts are built once at session start (`AgentContext::from_config`) so the
//! rendered prompt — and therefore the cached prefix — stays stable across turns.

mod commander;
mod coordinator;
mod dynamic_sections;
mod static_sections;
mod system_prompt;

pub use commander::COMMANDER_MAIN_ROLE;
pub use coordinator::{
    COORDINATOR_TOOL_NAMES, coordinator_system_prompt, coordinator_system_prompt_with_mode,
};
pub use dynamic_sections::{EnvInfo, available_skills, deferred_tools, env_info};
pub use static_sections::{
    TOOL_AGENT, TOOL_BASH, TOOL_BLACKBOARD, TOOL_BROWSER, TOOL_BROWSER_GUIDANCE, TOOL_EDIT,
    TOOL_GLOB, TOOL_GREP, TOOL_READ, TOOL_SEND_MESSAGE, TOOL_SKILL, TOOL_TASK_OUTPUT,
    TOOL_TASK_STOP, TOOL_UPDATE_PLAN, TOOL_UPDATE_TOPOLOGY, TOOL_WRITE, blackboard_guidance,
    browser_tool_guidance, src_coordinator_role, src_main_agent_role, src_worker_guidance,
    vulnerability_recording_guidance,
};
pub use system_prompt::{SYSTEM_PROMPT_DYNAMIC_BOUNDARY, SystemPrompt};

use crate::engagement::EngagementMode;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

/// Everything needed to build the system prompt for one session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemPromptInput {
    pub cwd: PathBuf,
    /// Model id, shown in the environment section when present.
    pub model: Option<String>,
    /// Model-facing names of the registered tools (from the tool registry).
    pub tool_names: Vec<String>,
    /// Whether a CLAUDE.md file was loaded; controls the `memory` section.
    pub has_claude_md: bool,
    /// Whether `cwd` is inside a git work tree.
    pub is_git_repo: bool,
    /// Rendered git status snapshot (system context); omitted when `None`.
    pub git_status: Option<String>,
    /// Today's date as `YYYY-MM-DD`.
    pub date: String,
    pub platform: String,
    pub shell: String,
    pub os_version: String,
    /// Engagement workflow mode (`red_team` default; SRC adds the coverage workflow prompt).
    pub engagement_mode: EngagementMode,
}

impl SystemPromptInput {
    /// Input with the platform/shell/OS fields detected from the current process, no tools,
    /// no CLAUDE.md and no git status.
    pub fn new(cwd: impl Into<PathBuf>, date: impl Into<String>) -> Self {
        Self {
            cwd: cwd.into(),
            model: None,
            tool_names: Vec::new(),
            has_claude_md: false,
            is_git_repo: false,
            git_status: None,
            date: date.into(),
            platform: current_platform(),
            shell: current_shell(),
            os_version: current_os_version(),
            engagement_mode: EngagementMode::RedTeam,
        }
    }
}

/// Build the segmented system prompt for one session.
///
/// Sessions that have the `agent` tool are main dispatchers: they only plan, delegate and
/// synthesize, so the execution-only sections (`doing_tasks`, `using_your_tools`) are not
/// injected. Sessions without the `agent` tool are execution bodies (single-agent CLI runs)
/// and keep those sections.
pub fn build_system_prompt(input: &SystemPromptInput) -> SystemPrompt {
    let mut prompt = SystemPrompt::new();
    let is_main_dispatcher = static_sections::has_tool(&input.tool_names, TOOL_AGENT);

    // Static, cacheable prefix — order is fixed by role (design doc §3.2 table, rows 1–7).
    prompt.push_static(static_sections::intro());
    // Root agents that can delegate get the hybrid lead role (direct small work + delegate
    // larger work). SRC sessions get the SRC role (or worker rules for single-agent sessions).
    if input.engagement_mode.is_src() {
        if let Some(role) = static_sections::src_main_agent_role(&input.tool_names) {
            prompt.push_static(role);
        } else if let Some(guidance) = static_sections::src_worker_guidance(&input.tool_names) {
            prompt.push_static(guidance);
        }
    } else if let Some(role) = static_sections::main_agent_role(&input.tool_names) {
        prompt.push_static(role);
    }
    prompt.push_static(static_sections::system());
    if !is_main_dispatcher {
        prompt.push_static(static_sections::doing_tasks());
    }
    prompt.push_static(static_sections::actions());
    if !is_main_dispatcher {
        prompt.push_static(static_sections::using_your_tools(&input.tool_names));
    }
    prompt.push_static(static_sections::tone_and_style());
    prompt.push_static(static_sections::output_efficiency());

    // Dynamic, per-session suffix.
    if let Some(guidance) = dynamic_sections::session_guidance(&input.tool_names) {
        prompt.push_dynamic(guidance);
    }
    if input.has_claude_md {
        prompt.push_dynamic(dynamic_sections::memory());
    }
    prompt.push_dynamic(dynamic_sections::env_info(&EnvInfo {
        cwd: &input.cwd,
        model: input.model.as_deref(),
        is_git_repo: input.is_git_repo,
        date: &input.date,
        platform: &input.platform,
        shell: &input.shell,
        os_version: &input.os_version,
    }));
    if let Some(status) = input.git_status.as_deref().filter(|s| !s.trim().is_empty()) {
        prompt.push_dynamic(dynamic_sections::git_status(status));
    }

    prompt
}

/// Today's date as `YYYY-MM-DD` (UTC).
pub fn today_utc() -> String {
    format_date_utc(SystemTime::now())
}

/// Platform label for the environment section (e.g. `linux`, `windows`, `macos`).
pub fn current_platform() -> String {
    std::env::consts::OS.to_string()
}

/// Shell invocation style used by the `bash` tool on this platform.
pub fn current_shell() -> String {
    if cfg!(windows) {
        "cmd /C".to_string()
    } else {
        "bash -lc".to_string()
    }
}

/// Short OS description for the environment section.
pub fn current_os_version() -> String {
    format!("{} {}", std::env::consts::OS, std::env::consts::ARCH)
}

/// Format `now` as `YYYY-MM-DD` (UTC) without pulling in a date/time crate.
pub fn format_date_utc(now: SystemTime) -> String {
    let secs = match now.duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_secs() as i64,
        Err(e) => -(e.duration().as_secs() as i64),
    };
    let days = secs.div_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}")
}

/// Convert days since 1970-01-01 to a proleptic Gregorian `(year, month, day)`.
/// (Howard Hinnant's `civil_from_days` algorithm.)
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32; // [1, 12]
    (y + i64::from(m <= 2), m, d)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn test_input() -> SystemPromptInput {
        let mut input = SystemPromptInput::new("/work/project", "2026-12-21");
        input.model = Some("test-model".into());
        input.tool_names = vec!["bash".into(), "read".into(), "grep".into()];
        input
    }

    #[test]
    fn formats_known_dates() {
        let at = |secs: u64| format_date_utc(UNIX_EPOCH + Duration::from_secs(secs));
        assert_eq!(at(0), "1970-01-01");
        assert_eq!(at(951_868_800), "2000-03-01"); // 2000 was a leap year
        assert_eq!(at(1_709_164_800), "2024-02-29");
        assert_eq!(at(1_735_689_600), "2025-01-01");
    }

    #[test]
    fn static_sections_come_before_the_dynamic_boundary() {
        let prompt = build_system_prompt(&test_input());
        let sections = prompt.sections();
        let boundary = sections
            .iter()
            .position(|s| *s == SYSTEM_PROMPT_DYNAMIC_BOUNDARY)
            .expect("boundary marker must be present");

        assert_eq!(boundary, prompt.static_sections().len());
        assert_eq!(prompt.static_sections().len(), 7, "seven static sections");
        assert!(boundary > 0, "static sections must precede the boundary");
        assert!(boundary < sections.len() - 1, "dynamic sections must follow the boundary");

        // Static section order for an execution body (no `agent` tool).
        assert!(sections[0].contains("0xSY-Agent"));
        assert!(sections[1].starts_with("# System"));
        assert!(sections[2].starts_with("# Doing tasks"));
        assert!(sections[3].starts_with("# Risk and honest reporting"));
        assert!(sections[4].starts_with("# Using your tools"));
        assert!(sections[5].starts_with("# Tone and style"));
        assert!(sections[6].starts_with("# Output efficiency"));

        // Dynamic section order: session_guidance, memory (only with CLAUDE.md), env_info.
        assert!(sections[boundary + 1].starts_with("# Session-specific guidance"));
        assert!(sections[boundary + 2].starts_with("# Environment"));
        assert!(prompt.render().contains(SYSTEM_PROMPT_DYNAMIC_BOUNDARY));
    }

    fn dispatcher_input() -> SystemPromptInput {
        let mut input = test_input();
        input.tool_names = vec![
            "bash".into(),
            "read".into(),
            "browser".into(),
            "agent".into(),
            "task_output".into(),
            "task_stop".into(),
            "send_message".into(),
            "update_plan".into(),
            "update_topology".into(),
            "blackboard".into(),
        ];
        input
    }

    #[test]
    fn main_dispatcher_skips_execution_sections_and_keeps_role_and_identity() {
        let prompt = build_system_prompt(&dispatcher_input());
        let rendered = prompt.render();
        assert!(rendered.contains("# Main agent role: lead directly, delegate when it pays off"), "{rendered}");
        assert!(rendered.contains("Handle small tasks directly"), "{rendered}");
        assert!(
            rendered.contains("autonomous security assessment and penetration-testing agent"),
            "{rendered}"
        );
        assert!(!rendered.contains("# Doing tasks"), "{rendered}");
        assert!(!rendered.contains("# Using your tools"), "{rendered}");
        assert_eq!(prompt.static_sections().len(), 6, "main dispatcher has six static sections");
        assert!(prompt.static_sections()[0].contains("0xSY-Agent"));
        assert!(prompt.static_sections()[1].starts_with("# Main agent role"));
        assert!(prompt.static_sections()[2].starts_with("# System"));
        assert!(prompt.static_sections()[3].starts_with("# Risk and honest reporting"));
        assert!(prompt.static_sections()[4].starts_with("# Tone and style"));
        assert!(prompt.static_sections()[5].starts_with("# Output efficiency"));
        // The identity section no longer carries the conflicting legacy rules.
        for legacy in [
            "software engineering tasks",
            "defensive security tasks only",
            "NEVER generate or guess URLs",
        ] {
            assert!(!rendered.contains(legacy), "legacy identity rule `{legacy}` must be gone");
        }
    }

    #[test]
    fn executor_without_agent_tool_keeps_doing_tasks_and_using_your_tools() {
        let prompt = build_system_prompt(&test_input());
        let rendered = prompt.render();
        assert!(!rendered.contains("# Main agent role"), "{rendered}");
        assert!(rendered.contains("# Doing tasks"), "{rendered}");
        assert!(rendered.contains("# Using your tools"), "{rendered}");
        assert_eq!(prompt.static_sections().len(), 7, "execution body has seven static sections");
    }

    #[test]
    fn background_wait_and_relay_guidance_have_a_single_source_in_agent_description() {
        let tools = dispatcher_input().tool_names;
        let role = static_sections::main_agent_role(&tools).expect("main agent role");
        let guidance = dynamic_sections::session_guidance(&tools).unwrap_or_default();
        let description = crate::tools::spawn_agent::AGENT_DESCRIPTION;
        let sources = [
            ("AGENT_DESCRIPTION", description),
            ("main_agent_role", role.as_str()),
            ("session_guidance", guidance.as_str()),
        ];
        let wait_sources: Vec<&str> = sources
            .iter()
            .filter(|(_, text)| {
                text.contains("block: true")
                    || text.contains("blocking `task_output`")
                    || text.contains("long blocking")
            })
            .map(|(name, _)| *name)
            .collect();
        assert_eq!(
            wait_sources,
            vec!["AGENT_DESCRIPTION"],
            "background-wait guidance must live only in AGENT_DESCRIPTION"
        );
        let relay_sources: Vec<&str> = sources
            .iter()
            .filter(|(_, text)| {
                text.contains("report is NOT shown to the user")
                    || text.contains("results are not shown to the user")
            })
            .map(|(name, _)| *name)
            .collect();
        assert_eq!(
            relay_sources,
            vec!["AGENT_DESCRIPTION"],
            "report-relay guidance must live only in AGENT_DESCRIPTION"
        );
    }

    #[test]
    fn main_prompt_has_only_one_pointer_to_vulnerability_recording() {
        let rendered = build_system_prompt(&dispatcher_input()).render();
        assert_eq!(
            rendered.matches("traffic_annotate").count(),
            1,
            "the main agent gets one sentence pointing workers at traffic_annotate: {rendered}"
        );
        assert!(!rendered.contains("NOT saved to the vulnerability library"), "{rendered}");
        assert!(!rendered.contains("MUST call `traffic_annotate`"), "{rendered}");

        // Detailed recording rules live in vulnerability_recording_guidance (worker side).
        let tools = vec!["bash".into(), "traffic_annotate".into()];
        let guidance = static_sections::vulnerability_recording_guidance(&tools).unwrap();
        assert!(guidance.contains("MUST call `traffic_annotate`"), "{guidance}");
        assert!(guidance.contains("NOT saved to the vulnerability library"), "{guidance}");
        assert!(guidance.contains("`traffic_id`") && guidance.contains("`url`"), "{guidance}");

        // The agent tool description carries one instruction pointing at traffic_annotate.
        let description = crate::tools::spawn_agent::AGENT_DESCRIPTION;
        assert_eq!(description.matches("traffic_annotate").count(), 1, "{description}");
    }

    #[test]
    fn env_info_contains_cwd_and_date() {
        let prompt = build_system_prompt(&test_input());
        let env = prompt
            .dynamic_sections()
            .iter()
            .find(|s| s.starts_with("# Environment"))
            .expect("env_info dynamic section");
        assert!(env.contains("Working directory: /work/project"));
        assert!(env.contains("Today's date: 2026-12-21"));
        assert!(env.contains("Is a git repository: No"));
        assert!(env.contains("Model: test-model"));
        assert!(env.contains(&format!("Platform: {}", current_platform())));
    }

    #[test]
    fn tool_names_appear_in_the_prompt() {
        // Execution body: tool conventions are generated from the enabled tool names.
        let mut input = test_input();
        input.tool_names = vec![
            "bash".into(),
            "read".into(),
            "write".into(),
            "edit".into(),
            "glob".into(),
            "grep".into(),
            "skill".into(),
        ];
        let rendered = build_system_prompt(&input).render();
        for tool in ["bash", "read", "write", "edit", "glob", "grep", "skill"] {
            assert!(rendered.contains(&format!("`{tool}`")), "missing tool `{tool}`");
        }
        // Tools that are not registered must not be advertised.
        let mut narrow = test_input();
        narrow.tool_names = vec!["read".into()];
        let rendered = build_system_prompt(&narrow).render();
        assert!(rendered.contains("`read`"));
        assert!(!rendered.contains("`glob`"));
        assert!(!rendered.contains("`skill`"));
        assert!(!rendered.contains("`agent`"));

        // Main dispatcher: the dispatch tools are named by the role section.
        let dispatcher = build_system_prompt(&dispatcher_input()).render();
        for tool in [
            "agent",
            "task_output",
            "task_stop",
            "send_message",
            "update_plan",
            "update_topology",
            "blackboard",
        ] {
            assert!(dispatcher.contains(&format!("`{tool}`")), "missing dispatch tool `{tool}`");
        }
    }

    #[test]
    fn main_agent_role_section_only_appears_with_agent_tool() {
        let without = build_system_prompt(&test_input()).render();
        assert!(!without.contains("# Main agent role"), "{without}");

        let input = dispatcher_input();
        let prompt = build_system_prompt(&input);
        let rendered = prompt.render();
        assert!(rendered.contains("# Main agent role: lead directly, delegate when it pays off"), "{rendered}");
        assert!(rendered.contains("Handle small tasks directly"), "{rendered}");
        assert!(rendered.contains("Delegate when it actually saves time"), "{rendered}");
        assert!(!rendered.contains("Never perform task execution directly"), "{rendered}");
        for tool in ["agent", "task_output", "task_stop", "send_message", "update_plan", "update_topology", "blackboard"] {
            assert!(rendered.contains(&format!("`{tool}`")), "missing `{tool}`");
        }
        // The role section is the first static section after intro and is cache-stable.
        assert_eq!(prompt.static_sections().len(), 6, "six static sections for a main dispatcher with `agent`");
        assert!(prompt.static_sections()[0].contains("0xSY-Agent"));
        assert!(prompt.static_sections()[1].starts_with("# Main agent role"));
        assert!(prompt.static_sections()[2].starts_with("# System"));
    }

    #[test]
    fn memory_section_only_appears_with_claude_md() {
        let without = build_system_prompt(&test_input());
        assert!(!without.render().contains("# Memory"));

        let mut input = test_input();
        input.has_claude_md = true;
        let with = build_system_prompt(&input);
        let memory_pos = with
            .dynamic_sections()
            .iter()
            .position(|s| s.starts_with("# Memory"))
            .expect("memory section");
        let env_pos = with
            .dynamic_sections()
            .iter()
            .position(|s| s.starts_with("# Environment"))
            .expect("env section");
        assert!(memory_pos < env_pos, "memory comes before env_info");
        assert!(with.render().contains("CLAUDE.md"));
    }

    #[test]
    fn git_status_section_only_appears_when_present() {
        let without = build_system_prompt(&test_input());
        assert!(!without.render().contains("# gitStatus"));

        let mut input = test_input();
        input.is_git_repo = true;
        input.git_status = Some("Current branch: main\nStatus:\n(clean)".into());
        let prompt = build_system_prompt(&input);
        let rendered = prompt.render();
        assert!(rendered.contains("# gitStatus"));
        assert!(rendered.contains("Current branch: main"));
        // gitStatus is the last dynamic section.
        assert!(prompt.dynamic_sections().last().unwrap().starts_with("# gitStatus"));
        assert!(rendered.contains("Is a git repository: Yes"));
    }

    #[test]
    fn src_mode_uses_src_prompts_and_red_team_stays_unchanged() {
        let mut input = test_input();
        input.tool_names = vec![
            "agent".into(),
            "coverage".into(),
            "traffic_annotate".into(),
            "blackboard".into(),
        ];
        let red = build_system_prompt(&input).render();
        assert!(red.contains("# Main agent role: lead directly, delegate when it pays off"), "{red}");
        assert!(!red.contains("# SRC mode rules"), "{red}");
        assert!(!red.contains("# Doing tasks"), "{red}");
        assert!(!red.contains("# Using your tools"), "{red}");

        input.engagement_mode = EngagementMode::Src;
        let prompt = build_system_prompt(&input);
        let src = prompt.render();
        assert!(src.contains("# Main agent role: SRC mode"), "{src}");
        assert!(src.contains("Handle small SRC work directly"), "{src}");
        assert!(src.contains("Do not spawn a fresh worker for a single path"), "{src}");
        assert!(src.contains("coverage(action=\"next\""), "{src}");
        assert!(src.contains("coverage(action=\"mark\""), "{src}");
        assert!(src.contains("webshell"), "{src}");
        assert!(src.contains("traffic_annotate"), "{src}");
        assert!(!src.contains("# Doing tasks"), "{src}");
        assert!(!src.contains("# Using your tools"), "{src}");
        assert_eq!(prompt.static_sections().len(), 6, "SRC main role replaces main-agent role");

        // Single-agent SRC session (no `agent` tool) gets the worker rules.
        let mut solo = test_input();
        solo.tool_names = vec!["bash".into(), "coverage".into(), "traffic_annotate".into()];
        solo.engagement_mode = EngagementMode::Src;
        let solo_prompt = build_system_prompt(&solo);
        assert!(solo_prompt.render().contains("# SRC mode rules (path-by-path security review)"));
        assert_eq!(solo_prompt.static_sections().len(), 8, "worker rules occupy the role slot");

        // Tools without `coverage`/`traffic_annotate` (e.g. a narrow custom worker) still get
        // the non-destructive SRC red lines, but are not told to call unavailable tools.
        let mut narrow = test_input();
        narrow.tool_names = vec!["bash".into()];
        narrow.engagement_mode = EngagementMode::Src;
        let narrow_rendered = build_system_prompt(&narrow).render();
        assert!(narrow_rendered.contains("# SRC mode rules (path-by-path security review)"));
        assert!(narrow_rendered.contains("webshell"), "red lines must still be present");
        assert!(!narrow_rendered.contains("coverage(action="), "unavailable coverage must not be required");
    }
}
