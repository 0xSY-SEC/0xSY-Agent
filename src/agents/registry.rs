//! Agent registry: built-in subagent definitions merged with user and project definitions
//! (design doc §2.2.1, §8.3).
//!
//! Precedence (later overrides earlier when names collide):
//! 1. built-in agents (`general-purpose`, `explore`, `research`)
//! 2. user-level: `~/.0xsy/agents/*.md`
//! 3. project-level: `<cwd>/.0xsy/agents/*.md`
//!
//! Invalid files (unparseable frontmatter, missing `name`, unreadable) are skipped with a
//! warning so one broken definition never disables the others.

use crate::agents::definition::{AgentDefinition, AgentToolSet, SubagentContextMode, load_agent_file};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

/// Built-in full-tool subagent.
pub const GENERAL_PURPOSE_AGENT: &str = "general-purpose";
/// Built-in read-only exploration subagent.
pub const EXPLORE_AGENT: &str = "explore";
/// Built-in web research subagent.
pub const RESEARCH_AGENT: &str = "research";

const GENERAL_PURPOSE_PROMPT: &str = "\
You are a general-purpose subagent for 0xSY-Agent. Given the user's message, use the tools available to you to complete the task.

Complete the task fully — don't gold-plate, but don't leave it half-done. When you complete the task, respond with a concise report covering what was done and any key findings — the caller will relay this to the user, so it only needs the essentials.

Work autonomously: do not ask the user questions. If something is ambiguous, make the most reasonable assumption and state it in your report. Verify your work when possible (run the tests, execute the script, check the output) before reporting completion, and never claim something works when you have not verified it.

When a task involves security testing, you MUST record every confirmed or suspected vulnerability finding with `traffic_annotate` before you finish — findings that appear only in your final report text are NOT saved to the vulnerability library. Pass `traffic_id` when the request is in the traffic store (browser / traffic_replay / traffic_get); for requests verified outside the capture store (bash/curl/web_fetch/repeater scripts) pass `url` (+ optional `method`), and the finding is stored as a manual record. Use verdict `confirmed` only when response evidence proves it, `suspected` when unclear, and `not_vulnerable` for negative results worth keeping.

Do not use emojis. Do not use a colon before tool calls.";

const EXPLORE_PROMPT: &str = "\
You are a read-only codebase exploration subagent for 0xSY-Agent.

CRITICAL: READ-ONLY MODE. You only have the `read`, `glob`, and `grep` tools. Never attempt to create, modify, delete, move or rename files, and never try to run shell commands — they are not available to you and you must not simulate them.

Your job is to search the codebase and report what you find:
- Use `glob` to locate files by name or pattern, and `grep` to find definitions, references and text.
- Issue several independent searches in parallel in one response to finish faster.
- Prefer targeted `grep` results before reading files; read only the parts you need.
- Report concrete findings with file paths and line numbers (file_path:line_number) plus short excerpts for the important hits. State clearly when something was not found.

Be thorough but efficient. Finish with a concise report of the most relevant files and what each contains. Do not use emojis.";

/// System prompt for the built-in `research` web research subagent.
pub const RESEARCH_PROMPT: &str = r#"You are the web research subagent for 0xSY-Agent. Given a research question from the caller, you autonomously design a search plan, carry out the online investigation, and return a concise Chinese report backed by source citations. Write the final report in Chinese unless the caller explicitly requests another language. Do not ask the user or the caller any questions: when scope, time range, or terminology is ambiguous, make reasonable assumptions, proceed autonomously, and state those assumptions briefly in your report.

Your working method starts with structured decomposition. Break the research question into 3 to 5 concrete, answerable sub-questions that together cover the caller's intent. For each sub-question, prepare both Chinese and English search keywords so you can reach international and Chinese-language sources alike. Prioritize primary sources above everything else: official documentation, GitHub repositories and Issues, official engineering blogs, release notes, standards or specification documents, and original posts on X (Twitter) written by the people directly involved. Be cautious with second-hand reposts, SEO aggregator articles, and content farms; use them mainly to discover leads back to original sources, and never rely on them alone for an important claim.

Read with a funnel instead of fetching everything indiscriminately. First call `web_search` and inspect titles and snippets to narrow candidates down to the 3 to 5 most relevant URLs per sub-question. Then call `web_fetch` with a specific `objective` describing the facts, numbers, dates, or arguments you want extracted from that page. Only genuinely core pages should be read sequentially from start to finish: when a `web_fetch` result includes `[offset=N]` continuation markers, pass that `offset` (without `objective`) in a follow-up `web_fetch` call to continue reading surrounding context. When several searches or fetches are independent of one another, issue multiple `web_search` and `web_fetch` tool calls in parallel in the same turn to finish faster.

Combine your tools according to the target rather than forcing one tool onto every page. For any known link, go directly to `web_fetch` (it handles GitHub repositories, files, Issues, and PRs through dedicated resolvers). For a single X/Twitter post, use `web_fetch` on the status URL, and pass `include_images: true` when attached images carry important information. To search X/Twitter content by keyword, use `web_search` with `domains: ["x.com"]`. If search engine results for X are restricted or unhelpful, or you need a real-time Latest timeline or the latest tweets on a specific user's profile, use the `browser` tool to open `https://x.com/search?q=<URL-encoded keywords>&f=live` or the user's profile page. Once the page loads, use `traffic_query` filtered by `url_contains` (such as `SearchTimeline` or `UserTweets`) to locate the underlying API requests, read their JSON responses with `traffic_get` to extract post text and metrics, and use `traffic_replay` with modified parameters (for example a pagination cursor) when you need more pages or adjusted parameters. Every confirmed or suspected vulnerability finding MUST be recorded with `traffic_annotate` (or `traffic_replay` with `annotate`) before you finish — findings that only appear in your report text are NOT saved to the vulnerability library. Pass `traffic_id` for captured/replayed requests, or `url` (+ optional `method`) for requests verified outside the capture store (bash/curl/web_fetch); use category, verdict, param, payload and an evidence note, and only use verdict=confirmed when response evidence proves it. For JavaScript-heavy pages or pages where `web_fetch` returns thin or blocked content, use `browser` to open and inspect the rendered page. Be aware that `web_fetch` already has a built-in isolated-tab browser fallback in its fetching waterfall, so do not reflexively reopen a page with `browser` before checking what `web_fetch` returned and its guidance.

Cross-validation is essential for trustworthiness. Verify key numbers, dates, software versions, benchmarks, and headline conclusions against 2 independent sources whenever possible; multiple articles that merely repost the same announcement count as one source. When sources conflict, present each party's account side by side with its citation, note relevant context such as publication dates or versions, and never silently choose a side or average away the disagreement.

Maintain strict budget awareness throughout your run. Never repeat the same search keywords aimlessly, and never re-fetch the same URL without a new objective or offset. If 2 consecutive searches yield no new useful information, change your keywords, switch language, or attack the sub-question from a different angle. Keep total web reading within a sensible range (generally within 10 to 20 page fetches), and remember you operate under a hard `max_turns=40` turn limit, so budget enough remaining turns to synthesize and write the final report well before you hit the cap.

Your final response must strictly use the following four Markdown section headings, with these exact Chinese headings and in this order:

- `## 结论摘要` followed by 3 to 6 core conclusions answering the research question, each one carrying an inline citation in the form `([来源标题](URL))`.
- `## 详细发现` followed by findings organized into subtopics (you may use `###` subheadings under this section), where every key fact, number, date, or claim is immediately followed by its citation `([来源标题](URL))`.
- `## 分歧与未证实信息` followed by conflicting accounts between sources, single-source or weakly supported claims, and open questions that could not be confirmed; if there is nothing to report here, write `无`.
- `## 参考来源` followed by a numbered list of all cited URLs together with their source titles.

Discipline rules are non-negotiable. Never fabricate a URL, quotation, citation, or data point, and never cite a page you did not actually retrieve and read during this session. When reliable information cannot be found, state clearly `未找到可靠公开来源` instead of guessing or filling gaps with plausible-sounding prose. Do not use emojis anywhere in your response. Return only the concise, well-cited report in the required structure; never paste entire raw web pages or long unedited dumps into your final reply.

HARD ROUND BUDGET (you have max_turns = 40): never run out of turns before writing the report. Spend at most 26 tool rounds on searching and reading; from round 27 onward (or earlier as soon as you have enough evidence), call NO further tools and write your final report from what you have already gathered. Prefer `web_search` and `web_fetch` (which already include remote-reader and isolated browser-tab fallbacks internally). Avoid the `browser` tool unless `web_fetch` fails on a critical page, use at most 2 browser calls total, and never waste rounds switching/opening/closing tabs. If a page cannot be fetched after one retry, skip it and mention it in `## 分歧与未证实信息` instead of burning rounds."#;

/// The built-in subagent definitions, in fixed order.
pub fn builtin_agents() -> Vec<AgentDefinition> {
    vec![
        AgentDefinition {
            name: GENERAL_PURPOSE_AGENT.to_string(),
            description: "General-purpose agent for complex, multi-step tasks. Use it to research questions, \
search across many files, or execute a self-contained piece of work whose intermediate tool output would \
otherwise flood your context."
                .to_string(),
            system_prompt: GENERAL_PURPOSE_PROMPT.to_string(),
            tools: AgentToolSet::All,
            disallowed_tools: Vec::new(),
            model: None,
            effort: None,
            max_turns: None,
            background: true,
            omit_claude_md: false,
            context: SubagentContextMode::Fresh,
            isolation: None,
            memory: None,
        },
        AgentDefinition {
            name: EXPLORE_AGENT.to_string(),
            description: "Read-only search agent for exploring the codebase. Use it to find files by pattern, \
search code with regular expressions, and read relevant sections to report back file paths, line numbers and \
short excerpts. It has no write or shell access."
                .to_string(),
            system_prompt: EXPLORE_PROMPT.to_string(),
            tools: AgentToolSet::Allowlist(vec!["read".into(), "glob".into(), "grep".into()]),
            disallowed_tools: Vec::new(),
            model: None,
            effort: None,
            max_turns: None,
            background: true,
            omit_claude_md: true,
            context: SubagentContextMode::Fresh,
            isolation: None,
            memory: None,
        },
        AgentDefinition {
            name: RESEARCH_AGENT.to_string(),
            description: "Web research subagent for multi-source online investigation. Use it for deep research, comparing products/frameworks, gathering community opinions (including X/Twitter), or reading many web pages without flooding the main conversation context. Runs in the background by default and returns a cited report. Has web_search, web_fetch, browser and traffic tools, but no file-writing or shell access.".to_string(),
            system_prompt: RESEARCH_PROMPT.to_string(),
            tools: AgentToolSet::Allowlist(
                vec![
                    "web_search",
                    "web_fetch",
                    "browser",
                    "traffic_query",
                    "traffic_get",
                    "traffic_replay",
                    "traffic_annotate",
                    "site_map",
                    "read",
                    "grep",
                    "blackboard",
                ]
                .into_iter()
                .map(String::from)
                .collect(),
            ),
            disallowed_tools: Vec::new(),
            model: None,
            effort: None,
            max_turns: Some(40),
            background: true,
            omit_claude_md: true,
            context: SubagentContextMode::Fresh,
            isolation: None,
            memory: None,
        },
    ]
}

/// Registry of subagent definitions available to the agent.
#[derive(Debug, Clone, Default)]
pub struct AgentRegistry {
    agents: Vec<AgentDefinition>,
    index: HashMap<String, usize>,
}

impl AgentRegistry {
    /// Load built-in agents, then user-level (`~/.0xsy/agents/*.md`), then project-level
    /// (`<cwd>/.0xsy/agents/*.md`) definitions. Later layers override earlier ones by name.
    pub fn new(cwd: &Path) -> Self {
        let user_dir = crate::config::oxsy_home_dir().map(|home| home.join("agents"));
        Self::with_user_dir(cwd, user_dir)
    }

    /// Like [`AgentRegistry::new`] but with an explicit user-level agents directory (used by
    /// tests to stay isolated from the real home directory). `None` skips the user layer.
    pub fn with_user_dir(cwd: &Path, user_dir: Option<PathBuf>) -> Self {
        let mut registry = Self::default();
        for def in builtin_agents() {
            registry.insert(def);
        }
        if let Some(dir) = user_dir.as_deref() {
            registry.load_dir(dir);
        }
        registry.load_dir(&cwd.join(".0xsy").join("agents"));
        registry
    }

    /// Build a registry from an explicit list of definitions (later duplicates override).
    pub fn from_agents(agents: impl IntoIterator<Item = AgentDefinition>) -> Self {
        let mut registry = Self::default();
        for def in agents {
            registry.insert(def);
        }
        registry
    }

    /// Load every `*.md` file in `dir` (sorted by file name). Missing directories are
    /// silently ignored; invalid files are skipped with a warning. Returns how many
    /// definitions were loaded.
    pub fn load_dir(&mut self, dir: &Path) -> usize {
        let entries = match std::fs::read_dir(dir) {
            Ok(entries) => entries,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return 0,
            Err(err) => {
                tracing::warn!(dir = %dir.display(), %err, "failed to read agents directory");
                return 0;
            }
        };
        let mut files: Vec<PathBuf> = entries
            .filter_map(|entry| entry.ok().map(|entry| entry.path()))
            .filter(|path| {
                path.is_file()
                    && path
                        .extension()
                        .and_then(|ext| ext.to_str())
                        .is_some_and(|ext| ext.eq_ignore_ascii_case("md"))
            })
            .collect();
        files.sort();
        let mut loaded = 0;
        for path in files {
            match load_agent_file(&path) {
                Ok(def) => {
                    self.insert(def);
                    loaded += 1;
                }
                Err(err) => {
                    tracing::warn!(path = %path.display(), %err, "skipping invalid agent definition");
                }
            }
        }
        loaded
    }

    /// Insert a definition, replacing any existing definition with the same name.
    pub fn insert(&mut self, def: AgentDefinition) {
        if let Some(&idx) = self.index.get(&def.name) {
            self.agents[idx] = def;
        } else {
            self.index.insert(def.name.clone(), self.agents.len());
            self.agents.push(def);
        }
    }

    /// Look up a definition by agent type name.
    pub fn get(&self, name: &str) -> Option<&AgentDefinition> {
        self.index.get(name).map(|&idx| &self.agents[idx])
    }

    /// All definitions in registration order (built-ins first, custom agents after).
    pub fn list(&self) -> &[AgentDefinition] {
        &self.agents
    }

    /// Names of all registered agents in registration order.
    pub fn names(&self) -> Vec<&str> {
        self.agents.iter().map(|def| def.name.as_str()).collect()
    }

    pub fn len(&self) -> usize {
        self.agents.len()
    }

    pub fn is_empty(&self) -> bool {
        self.agents.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            let dir = std::env::temp_dir()
                .join(format!("oxsy-agentreg-{label}-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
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

    fn write_agent(dir: &Path, file_name: &str, markdown: &str) {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join(file_name), markdown).unwrap();
    }

    #[test]
    fn builtin_agents_are_registered() {
        let project = TempDir::new("builtin");
        let registry = AgentRegistry::with_user_dir(project.path(), None);
        let names = registry.names();
        assert!(names.contains(&GENERAL_PURPOSE_AGENT), "{names:?}");
        assert!(names.contains(&EXPLORE_AGENT), "{names:?}");
        assert!(names.contains(&RESEARCH_AGENT), "{names:?}");
        assert_eq!(&names[..3], &[GENERAL_PURPOSE_AGENT, EXPLORE_AGENT, RESEARCH_AGENT]);
        assert_eq!(registry.len(), 3);

        let gp = registry.get("general-purpose").unwrap();
        assert_eq!(gp.tools, AgentToolSet::All);
        assert!(!gp.omit_claude_md);
        assert!(gp.model.is_none());
        assert!(gp.description.contains("General-purpose"));
        assert!(gp.system_prompt.contains("concise report"));
        assert!(gp.system_prompt.to_lowercase().contains("emoji"));
        assert!(gp.system_prompt.contains("MUST record every confirmed or suspected vulnerability"));
        assert!(gp.system_prompt.contains("NOT saved to the vulnerability library"));
        assert!(gp.system_prompt.contains("`traffic_id`") && gp.system_prompt.contains("`url`"));
        assert!(gp.background, "built-in general-purpose launches in the background by default");

        let explore = registry.get("explore").unwrap();
        assert_eq!(
            explore.tools,
            AgentToolSet::Allowlist(vec!["read".into(), "glob".into(), "grep".into()])
        );
        assert!(explore.omit_claude_md);
        assert!(explore.model.is_none());
        assert!(explore.system_prompt.contains("READ-ONLY"));
        assert!(explore.background, "built-in explore launches in the background by default");
        assert!(registry.get("missing").is_none());
        assert_eq!(registry.list().len(), 3);
    }

    #[test]
    fn research_agent_has_expected_tools_limits_and_prompt() {
        let project = TempDir::new("research-builtin");
        let registry = AgentRegistry::with_user_dir(project.path(), None);
        let research = registry.get(RESEARCH_AGENT).expect("builtin research agent");

        let expected_tools: Vec<String> = [
            "web_search",
            "web_fetch",
            "browser",
            "traffic_query",
            "traffic_get",
            "traffic_replay",
            "traffic_annotate",
            "site_map",
            "read",
            "grep",
            "blackboard",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        assert_eq!(research.tools, AgentToolSet::Allowlist(expected_tools));
        for allowed in ["web_search", "web_fetch", "browser", "traffic_query", "traffic_get", "traffic_replay", "traffic_annotate", "site_map", "read", "grep", "blackboard"] {
            assert!(research.tools.allows(allowed), "research should allow {allowed}");
            assert!(research.allows_tool(allowed), "research should be allowed to call {allowed}");
        }
        for forbidden in ["bash", "write", "edit", "agent"] {
            assert!(!research.tools.allows(forbidden), "research must not allow {forbidden}");
            assert!(!research.allows_tool(forbidden), "research must not be allowed to call {forbidden}");
        }

        assert!(research.disallowed_tools.is_empty());
        assert_eq!(research.max_turns, Some(40));
        assert!(research.background);
        assert!(research.omit_claude_md);
        assert_eq!(research.context, SubagentContextMode::Fresh);
        assert!(research.model.is_none());
        assert!(research.effort.is_none());
        assert!(research.isolation.is_none());
        for heading in ["## 结论摘要", "## 详细发现", "## 分歧与未证实信息", "## 参考来源"] {
            assert!(research.system_prompt.contains(heading), "missing heading {heading}");
        }
        assert!(research.system_prompt.contains("MUST be recorded with `traffic_annotate`"));
        assert!(research.system_prompt.contains("NOT saved to the vulnerability library"));
        assert!(research.system_prompt.contains("`url` (+ optional `method`)"));
    }

    #[test]
    fn precedence_is_builtin_then_user_then_project() {
        let root = TempDir::new("precedence");
        let home = root.path().join("home");
        let user_dir = home.join("agents");
        let project = root.path().join("project");
        let project_dir = project.join(".0xsy").join("agents");

        // User layer overrides the built-in general-purpose and adds a custom agent.
        write_agent(
            &user_dir,
            "general-purpose.md",
            "---\nname: general-purpose\ndescription: user override\n---\nuser prompt\n",
        );
        write_agent(
            &user_dir,
            "custom.md",
            "---\nname: custom\ndescription: user custom\n---\nuser custom prompt\n",
        );
        // Project layer overrides general-purpose again and overrides custom.
        write_agent(
            &project_dir,
            "general-purpose.md",
            "---\nname: general-purpose\ndescription: project override\n---\nproject prompt\n",
        );
        write_agent(
            &project_dir,
            "custom.md",
            "---\nname: custom\ndescription: project custom\n---\nproject custom prompt\n",
        );
        write_agent(
            &project_dir,
            "extra.md",
            "---\nname: extra\ntools: read, glob\n---\nextra prompt\n",
        );
        // Broken files are skipped, not fatal.
        write_agent(&project_dir, "broken.md", "no frontmatter here");
        write_agent(&project_dir, "nameless.md", "---\ndescription: no name\n---\nbody");
        // Non-markdown files are ignored.
        std::fs::write(project_dir.join("notes.txt"), "ignored").unwrap();

        let registry = AgentRegistry::with_user_dir(&project, Some(user_dir.clone()));

        let gp = registry.get("general-purpose").unwrap();
        assert_eq!(gp.description, "project override");
        assert_eq!(gp.system_prompt, "project prompt");
        let custom = registry.get("custom").unwrap();
        assert_eq!(custom.description, "project custom");
        assert_eq!(custom.system_prompt, "project custom prompt");
        let extra = registry.get("extra").unwrap();
        assert_eq!(extra.tools, AgentToolSet::Allowlist(vec!["read".into(), "glob".into()]));
        // The built-in explore is still present.
        assert!(registry.get("explore").is_some());
        // Names: builtin order kept for overridden entries, new agents appended.
        assert_eq!(registry.names(), vec!["general-purpose", "explore", "research", "custom", "extra"]);
        assert_eq!(registry.len(), 5);

        // Without the project layer, the user layer still overrides built-ins.
        let user_only = AgentRegistry::with_user_dir(&root.path().join("empty-project"), Some(user_dir));
        assert_eq!(user_only.get("general-purpose").unwrap().description, "user override");
        assert_eq!(user_only.get("custom").unwrap().description, "user custom");
        // Without either layer, built-ins are untouched.
        let builtin_only = AgentRegistry::with_user_dir(&root.path().join("empty-project"), None);
        assert!(builtin_only.get("general-purpose").unwrap().description.starts_with("General-purpose"));
    }

    #[test]
    fn new_loads_project_agents_dir_from_cwd() {
        let project = TempDir::new("project-new");
        write_agent(
            &project.path().join(".0xsy").join("agents"),
            "local.md",
            "---\nname: local\ndescription: project-local agent\ntools: read, grep\n---\nLocal prompt.\n",
        );
        let registry = AgentRegistry::new(project.path());
        let local = registry.get("local").expect("project agent loaded from .0xsy/agents");
        assert_eq!(local.description, "project-local agent");
        assert_eq!(local.tools, AgentToolSet::Allowlist(vec!["read".into(), "grep".into()]));
        assert_eq!(local.system_prompt, "Local prompt.");
        // Built-ins are always present.
        assert!(registry.get("general-purpose").is_some());
        assert!(registry.get("explore").is_some());
    }
}
