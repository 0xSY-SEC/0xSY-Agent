//! Agent definitions and markdown frontmatter parsing (design doc §2.2.1).
//!
//! An [`AgentDefinition`] describes one subagent type: its name, when the main agent should
//! use it, its system prompt, which tools it may use, and optional model / turn limits.
//!
//! Definitions are loaded from markdown files with YAML frontmatter:
//!
//! ```markdown
//! ---
//! name: code-reviewer
//! description: Reviews diffs for bugs and style issues
//! tools: ["read", "grep", "glob"]
//! disallowed_tools: bash
//! model: inherit
//! max_turns: 20
//! background: true
//! omit_claude_md: true
//! ---
//!
//! You are a code review specialist. ...
//! ```
//!
//! Supported frontmatter keys: `name` (required), `description` / `whenToUse`, `tools`
//! (inline array, block list or comma-separated string; `*` or omitted = all tools),
//! `disallowed_tools` / `disallowedTools`, `model` (`inherit` = parent model), `effort`
//! (`none` / `low` / `medium` / `high` / `xhigh` / `max`; `inherit` = parent effort),
//! `max_turns` / `maxTurns` (1..=500; values above 500 are clamped to 500), `background` (default false: always launch this agent in the
//! background), `omit_claude_md` / `omitClaudeMd`, `context` (`fresh` (default) or `fork`:
//! inherit the parent conversation / system prompt / exact tool array, design doc §2.8) and
//! `isolation` (`worktree`: run in an isolated git worktree of the parent repository, design
//! doc §2.9), `memory` (`user` / `project` / `local`: give this agent its own persistent
//! cross-session memory directory and scoped `memory` tool) and `memory_scope` alias. The
//! markdown body becomes the agent's system prompt. Unknown keys are ignored for forward
//! compatibility.

use std::path::Path;
use std::str::FromStr;

/// How a subagent receives its initial conversation context (design doc §2.8).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SubagentContextMode {
    /// Start from a fresh conversation containing only the prompt (default).
    #[default]
    Fresh,
    /// Inherit the parent's message history, system prompt (byte-for-byte) and exact tool
    /// array so the fork shares the parent's prompt-cache prefix.
    Fork,
}

impl SubagentContextMode {
    /// Lower-case label used in frontmatter and tool input (`fresh` / `fork`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Fresh => "fresh",
            Self::Fork => "fork",
        }
    }
}

impl FromStr for SubagentContextMode {
    type Err = String;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "fresh" => Ok(Self::Fresh),
            "fork" => Ok(Self::Fork),
            other => Err(format!("invalid `context` value `{other}` (expected `fresh` or `fork`)")),
        }
    }
}

/// Persistent memory scope for a custom agent (`memory` frontmatter).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgentMemoryScope {
    /// Shared across sessions under `<OXSY_HOME>/agent-memory/<agent-key>/`.
    User,
    /// Shared per project under `<cwd>/.0xsy/agent-memory/<agent-key>/`.
    Project,
    /// Local-only memory under `<cwd>/.0xsy/agent-memory-local/<agent-key>/`.
    Local,
}

impl AgentMemoryScope {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Project => "project",
            Self::Local => "local",
        }
    }
}

impl FromStr for AgentMemoryScope {
    type Err = String;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "user" => Ok(Self::User),
            "project" => Ok(Self::Project),
            "local" => Ok(Self::Local),
            other => Err(format!(
                "invalid `memory` value `{other}` (expected `user`, `project` or `local`)"
            )),
        }
    }
}

/// The only supported isolation mode (design doc §2.9): run the subagent in a fresh git
/// worktree of the parent's repository.
pub const WORKTREE_ISOLATION: &str = "worktree";

/// Which of the parent's tools a subagent may use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgentToolSet {
    /// Every tool in the parent registry (except `agent`, which is always removed).
    All,
    /// Only the listed tool names.
    Allowlist(Vec<String>),
}

impl AgentToolSet {
    /// Whether `tool_name` is allowed by this tool set (before `disallowed_tools` is applied).
    pub fn allows(&self, tool_name: &str) -> bool {
        match self {
            Self::All => true,
            Self::Allowlist(names) => names.iter().any(|name| name == tool_name),
        }
    }
}

/// One subagent type (built-in or loaded from `.0xsy/agents/*.md`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentDefinition {
    /// Unique agent type name (what `subagent_type` refers to).
    pub name: String,
    /// When the main agent should use this subagent (shown in tool docs / prompts).
    pub description: String,
    /// The agent's own system prompt (markdown body).
    pub system_prompt: String,
    /// Tool allowlist (`All` or a list of tool names).
    pub tools: AgentToolSet,
    /// Tools removed even when they would otherwise be in the tool set.
    pub disallowed_tools: Vec<String>,
    /// Model override; `None` inherits the parent agent's model.
    pub model: Option<String>,
    /// Reasoning effort override (`none`, `low`, `medium`, `high`, `xhigh`, `max`); `None`
    /// inherits the parent agent's reasoning effort.
    pub effort: Option<String>,
    /// Maximum number of model turns for the subagent (`None` = runtime default 50). Values
    /// are clamped to 1..=500 when parsed.
    pub max_turns: Option<u32>,
    /// Always launch this agent in the background (frontmatter `background: true`).
    pub background: bool,
    /// Omit CLAUDE.md from the subagent's user context (useful for read-only explore agents).
    pub omit_claude_md: bool,
    /// How the subagent's initial conversation is built (`fresh` by default, or `fork`).
    pub context: SubagentContextMode,
    /// Optional isolation mode (`Some("worktree")`; frontmatter `isolation: worktree`).
    pub isolation: Option<String>,
    /// Optional persistent memory scope for this agent profile (`memory: user|project|local`).
    pub memory: Option<AgentMemoryScope>,
}

impl AgentDefinition {
    /// Whether this definition lets the subagent use `tool_name` (ignoring the `agent` tool,
    /// which the runtime always strips to prevent recursion).
    pub fn allows_tool(&self, tool_name: &str) -> bool {
        self.tools.allows(tool_name)
            && !self.disallowed_tools.iter().any(|disallowed| disallowed == tool_name)
    }
}

/// Load and parse one agent markdown file.
pub fn load_agent_file(path: &Path) -> Result<AgentDefinition, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|err| format!("cannot read agent file: {err}"))?;
    parse_agent_markdown(&text)
}

/// Parse an agent definition from markdown text with YAML frontmatter.
pub fn parse_agent_markdown(content: &str) -> Result<AgentDefinition, String> {
    let (frontmatter, body) = split_frontmatter(content)?;
    let entries = parse_frontmatter(&frontmatter)?;

    let mut name: Option<String> = None;
    let mut description = String::new();
    let mut tools = AgentToolSet::All;
    let mut disallowed_tools: Vec<String> = Vec::new();
    let mut model: Option<String> = None;
    let mut effort: Option<String> = None;
    let mut max_turns: Option<u32> = None;
    let mut background = false;
    let mut omit_claude_md = false;
    let mut context = SubagentContextMode::Fresh;
    let mut isolation: Option<String> = None;
    let mut memory: Option<AgentMemoryScope> = None;

    for (key, value) in &entries {
        match key.as_str() {
            "name" => {
                name = Some(scalar(value, "name")?.trim().to_string());
            }
            "description" | "whenToUse" | "when_to_use" => {
                description = scalar(value, "description")?.trim().to_string();
            }
            "tools" => {
                tools = parse_tool_set(value)?;
            }
            "disallowed_tools" | "disallowedTools" => {
                disallowed_tools = parse_string_list(value);
            }
            "model" => {
                let raw = scalar(value, "model")?.trim().to_string();
                model = if raw.is_empty() || raw.eq_ignore_ascii_case("inherit") {
                    None
                } else {
                    Some(raw)
                };
            }
            "effort" => {
                let raw = scalar(value, "effort")?.trim().to_string();
                if raw.is_empty() || raw.eq_ignore_ascii_case("inherit") {
                    effort = None;
                } else if let Some(level) = crate::skills::expansion::parse_effort(&raw) {
                    effort = Some(level);
                } else {
                    return Err(format!(
                        "invalid `effort` value `{raw}` (expected one of none, low, medium, high, xhigh, max)"
                    ));
                }
            }
            "max_turns" | "maxTurns" => {
                let raw = scalar(value, "max_turns")?;
                let raw = raw.trim();
                if raw.is_empty() {
                    max_turns = None;
                } else {
                    let parsed: u32 = raw.parse().map_err(|_| {
                        format!("invalid `max_turns` value `{raw}` (expected a positive integer)")
                    })?;
                    if parsed == 0 {
                        return Err("invalid `max_turns` value `0` (must be at least 1)".to_string());
                    }
                    max_turns = Some(parsed.min(crate::config::MAX_SUBAGENT_MAX_TURNS));
                }
            }
            "background" => {
                background = parse_bool(&scalar(value, "background")?, "background")?;
            }
            "omit_claude_md" | "omitClaudeMd" => {
                omit_claude_md = parse_bool(&scalar(value, "omit_claude_md")?, "omit_claude_md")?;
            }
            "context" => {
                let raw = scalar(value, "context")?.trim().to_string();
                context = if raw.is_empty() {
                    SubagentContextMode::Fresh
                } else {
                    raw.parse::<SubagentContextMode>()?
                };
            }
            "isolation" => {
                let raw = scalar(value, "isolation")?;
                let trimmed = raw.trim();
                isolation = if trimmed.is_empty() {
                    None
                } else if trimmed.eq_ignore_ascii_case(WORKTREE_ISOLATION) {
                    Some(WORKTREE_ISOLATION.to_string())
                } else {
                    return Err(format!(
                        "invalid `isolation` value `{trimmed}` (expected `{WORKTREE_ISOLATION}`)"
                    ));
                };
            }
            "memory" | "memory_scope" | "memoryScope" => {
                let raw = scalar(value, "memory")?;
                let trimmed = raw.trim();
                memory = if trimmed.is_empty() {
                    None
                } else {
                    Some(trimmed.parse::<AgentMemoryScope>()?)
                };
            }
            // Unknown keys are ignored so newer definition files keep loading.
            _ => {}
        }
    }

    let name = name.filter(|name| !name.is_empty()).ok_or_else(|| {
        "missing required frontmatter field `name`".to_string()
    })?;

    Ok(AgentDefinition {
        name,
        description,
        system_prompt: body.trim().to_string(),
        tools,
        disallowed_tools,
        model,
        effort,
        max_turns,
        background,
        omit_claude_md,
        context,
        isolation,
        memory,
    })
}

// ---------------------------------------------------------------------------
// Minimal YAML frontmatter parsing (scalars, inline lists, block lists)
// ---------------------------------------------------------------------------

/// Split markdown text into its YAML frontmatter lines and the remaining body.
///
/// Shared with the skill loader: requires an opening `---` line and a closing `---` (or
/// `...`) line; the body is the text after the closing marker, joined with `\n`.
pub(crate) fn split_frontmatter(content: &str) -> Result<(Vec<&str>, String), String> {
    let text = content.strip_prefix('\u{feff}').unwrap_or(content);
    let mut lines = text.lines();
    let first = lines.next().unwrap_or("");
    if first.trim() != "---" {
        return Err("missing YAML frontmatter (the file must start with a `---` line)".to_string());
    }
    let mut frontmatter: Vec<&str> = Vec::new();
    let mut closed = false;
    for line in lines.by_ref() {
        let trimmed = line.trim();
        if trimmed == "---" || trimmed == "..." {
            closed = true;
            break;
        }
        frontmatter.push(line);
    }
    if !closed {
        return Err("unterminated YAML frontmatter (missing closing `---` line)".to_string());
    }
    let body = lines.collect::<Vec<_>>().join("\n");
    Ok((frontmatter, body))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum FmValue {
    Scalar(String),
    List(Vec<String>),
}

pub(crate) fn scalar(value: &FmValue, key: &str) -> Result<String, String> {
    match value {
        FmValue::Scalar(text) => Ok(text.clone()),
        FmValue::List(items) if items.len() == 1 => Ok(items[0].clone()),
        FmValue::List(_) => Err(format!("frontmatter field `{key}` must be a single value")),
    }
}

pub(crate) fn parse_frontmatter(lines: &[&str]) -> Result<Vec<(String, FmValue)>, String> {
    let mut out: Vec<(String, FmValue)> = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        let trimmed = lines[i].trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            i += 1;
            continue;
        }
        let Some((raw_key, raw_value)) = trimmed.split_once(':') else {
            return Err(format!("invalid frontmatter line (expected `key: value`): {trimmed}"));
        };
        let key = raw_key.trim();
        if key.is_empty() {
            return Err(format!("invalid frontmatter line (empty key): {trimmed}"));
        }
        let value = raw_value.trim();

        if value.is_empty() {
            // A value on following lines is a block sequence (`- item`).
            let mut items = Vec::new();
            let mut j = i + 1;
            while j < lines.len() {
                let item_line = lines[j].trim();
                if item_line.is_empty() {
                    j += 1;
                    continue;
                }
                if let Some(rest) = item_line.strip_prefix('-')
                    && (rest.is_empty() || rest.starts_with(char::is_whitespace))
                {
                    let item = unquote(rest.trim());
                    if !item.is_empty() {
                        items.push(item);
                    }
                    j += 1;
                    continue;
                }
                break;
            }
            if items.is_empty() {
                out.push((key.to_string(), FmValue::Scalar(String::new())));
            } else {
                out.push((key.to_string(), FmValue::List(items)));
                i = j;
                continue;
            }
        } else if let Some(inner) = value.strip_prefix('[') {
            let inner = inner
                .strip_suffix(']')
                .ok_or_else(|| format!("unterminated list for `{key}`"))?;
            out.push((key.to_string(), FmValue::List(split_inline_list(inner))));
        } else {
            out.push((key.to_string(), FmValue::Scalar(unquote(value))));
        }
        i += 1;
    }
    Ok(out)
}

fn parse_tool_set(value: &FmValue) -> Result<AgentToolSet, String> {
    let names: Vec<String> = match value {
        FmValue::List(items) => items.clone(),
        FmValue::Scalar(text) => {
            let trimmed = text.trim();
            if trimmed.is_empty() || trimmed == "*" {
                return Ok(AgentToolSet::All);
            }
            trimmed
                .split(',')
                .map(|part| unquote(part.trim()))
                .filter(|part| !part.is_empty())
                .collect()
        }
    };
    if names.is_empty() {
        return Ok(AgentToolSet::Allowlist(Vec::new()));
    }
    if names.iter().any(|name| name == "*") {
        return Ok(AgentToolSet::All);
    }
    Ok(AgentToolSet::Allowlist(names))
}

pub(crate) fn parse_string_list(value: &FmValue) -> Vec<String> {
    match value {
        FmValue::List(items) => items.clone(),
        FmValue::Scalar(text) => text
            .split(',')
            .map(|part| unquote(part.trim()))
            .filter(|part| !part.is_empty())
            .collect(),
    }
}

pub(crate) fn parse_bool(raw: &str, key: &str) -> Result<bool, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "true" | "yes" | "on" | "1" => Ok(true),
        "false" | "no" | "off" | "0" | "" => Ok(false),
        other => Err(format!("invalid boolean for `{key}`: `{other}`")),
    }
}

/// Split an inline YAML list body (`a, "b, c", d`) on top-level commas.
fn split_inline_list(inner: &str) -> Vec<String> {
    let mut items = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    for ch in inner.chars() {
        match quote {
            Some(q) => {
                current.push(ch);
                if ch == q {
                    quote = None;
                }
            }
            None => match ch {
                '"' | '\'' => {
                    quote = Some(ch);
                    current.push(ch);
                }
                ',' => {
                    let item = unquote(current.trim());
                    if !item.is_empty() {
                        items.push(item);
                    }
                    current.clear();
                }
                _ => current.push(ch),
            },
        }
    }
    let item = unquote(current.trim());
    if !item.is_empty() {
        items.push(item);
    }
    items
}

/// Strip matching single/double quotes and decode basic escapes.
pub(crate) fn unquote(raw: &str) -> String {
    let text = raw.trim();
    if text.len() >= 2 && text.starts_with('"') && text.ends_with('"') {
        let inner = &text[1..text.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                match chars.next() {
                    Some('n') => out.push('\n'),
                    Some('t') => out.push('\t'),
                    Some('r') => out.push('\r'),
                    Some(other) => out.push(other),
                    None => out.push('\\'),
                }
            } else {
                out.push(ch);
            }
        }
        return out;
    }
    if text.len() >= 2 && text.starts_with('\'') && text.ends_with('\'') {
        return text[1..text.len() - 1].replace("''", "'");
    }
    text.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            let dir = std::env::temp_dir()
                .join(format!("oxsy-agentdef-{label}-{}", uuid::Uuid::new_v4()));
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

    #[test]
    fn parses_frontmatter_fields_and_body() {
        let text = "\u{feff}---\n\
name: code-reviewer\n\
description: Reviews diffs for bugs\n\
tools: [\"read\", \"grep\", \"glob\"]\n\
disallowed_tools: bash, write\n\
model: some-model\n\
max_turns: 12\n\
background: true\n\
omit_claude_md: true\n\
context: fork\n\
isolation: worktree\n\
---\n\
\n\
You are a code review specialist.\n\
Report issues as file:line.\n";
        let def = parse_agent_markdown(text).unwrap();
        assert_eq!(def.name, "code-reviewer");
        assert_eq!(def.description, "Reviews diffs for bugs");
        assert_eq!(def.tools, AgentToolSet::Allowlist(vec!["read".into(), "grep".into(), "glob".into()]));
        assert_eq!(def.disallowed_tools, vec!["bash", "write"]);
        assert_eq!(def.model.as_deref(), Some("some-model"));
        assert_eq!(def.max_turns, Some(12));
        assert!(def.background, "background: true parsed");
        assert!(def.omit_claude_md);
        assert_eq!(def.context, SubagentContextMode::Fork, "context: fork parsed");
        assert_eq!(def.isolation.as_deref(), Some("worktree"));
        assert_eq!(def.system_prompt, "You are a code review specialist.\nReport issues as file:line.");
    }

    #[test]
    fn parses_comma_tools_block_lists_camel_case_aliases_and_inherit() {
        let text = "---\n\
name: reviewer\n\
whenToUse: \"Use when: a diff needs review\"\n\
tools:\n\
  - read\n\
  - 'grep'\n\
disallowedTools:\n\
  - bash\n\
  - write\n\
model: inherit\n\
maxTurns: 7\n\
omitClaudeMd: yes\n\
---\n\
Body text\n";
        let def = parse_agent_markdown(text).unwrap();
        assert_eq!(def.name, "reviewer");
        assert_eq!(def.description, "Use when: a diff needs review");
        assert_eq!(def.tools, AgentToolSet::Allowlist(vec!["read".into(), "grep".into()]));
        assert_eq!(def.disallowed_tools, vec!["bash", "write"]);
        assert_eq!(def.model, None, "`inherit` means inherit the parent model");
        assert_eq!(def.max_turns, Some(7));
        assert!(def.omit_claude_md);
        assert_eq!(def.system_prompt, "Body text");

        // Comma-separated tools scalar and wildcard.
        let comma = parse_agent_markdown("---\nname: a\ntools: read, glob\n---\nbody").unwrap();
        assert_eq!(comma.tools, AgentToolSet::Allowlist(vec!["read".into(), "glob".into()]));
        let star = parse_agent_markdown("---\nname: b\ntools: \"*\"\n---\nbody").unwrap();
        assert_eq!(star.tools, AgentToolSet::All);
        let omitted = parse_agent_markdown("---\nname: c\n---\nbody").unwrap();
        assert_eq!(omitted.tools, AgentToolSet::All);
        assert_eq!(omitted.description, "");
        assert!(!omitted.omit_claude_md);
        assert!(!omitted.background, "background defaults to false");
        assert_eq!(omitted.context, SubagentContextMode::Fresh, "context defaults to fresh");
        assert_eq!(omitted.isolation, None, "isolation defaults to none");

        // `tools: []` allows no tools at all.
        let empty = parse_agent_markdown("---\nname: d\ntools: []\n---\nbody").unwrap();
        assert_eq!(empty.tools, AgentToolSet::Allowlist(Vec::new()));
    }

    #[test]
    fn invalid_or_incomplete_definitions_are_rejected() {
        assert!(parse_agent_markdown("no frontmatter at all").is_err());
        assert!(parse_agent_markdown("---\nname: x\nno closing marker").is_err());
        let err = parse_agent_markdown("---\ndescription: no name\n---\nbody").unwrap_err();
        assert!(err.contains("name"), "{err}");
        assert!(parse_agent_markdown("---\nname:   \n---\nbody").is_err());
        let err = parse_agent_markdown("---\nname: x\nmax_turns: many\n---\nbody").unwrap_err();
        assert!(err.contains("max_turns"), "{err}");
        assert!(parse_agent_markdown("---\nname: x\nmax_turns: 0\n---\nbody").is_err());
        assert!(parse_agent_markdown("---\nname: x\nomit_claude_md: maybe\n---\nbody").is_err());
        assert!(parse_agent_markdown("---\nname: x\nbackground: sometime\n---\nbody").is_err());
        assert!(parse_agent_markdown("---\nname: x\ntools: [read, grep\n---\nbody").is_err());
        let err = parse_agent_markdown("---\nname: x\ncontext: replay\n---\nbody").unwrap_err();
        assert!(err.contains("context"), "{err}");
        let err = parse_agent_markdown("---\nname: x\nisolation: remote\n---\nbody").unwrap_err();
        assert!(err.contains("isolation"), "{err}");
    }

    #[test]
    fn max_turns_above_the_limit_is_clamped_to_500() {
        let huge = parse_agent_markdown("---\nname: x\nmax_turns: 100000\n---\nbody").unwrap();
        assert_eq!(huge.max_turns, Some(crate::config::MAX_SUBAGENT_MAX_TURNS));
        assert_eq!(huge.max_turns, Some(500));
        let at_limit = parse_agent_markdown("---\nname: x\nmaxTurns: 500\n---\nbody").unwrap();
        assert_eq!(at_limit.max_turns, Some(500));
        let just_over = parse_agent_markdown("---\nname: x\nmax_turns: 501\n---\nbody").unwrap();
        assert_eq!(just_over.max_turns, Some(500));
    }

    #[test]
    fn loads_from_file() {
        let dir = TempDir::new("file");
        let path = dir.path().join("x.md");
        std::fs::write(&path, "---\nname: x\ndescription: from file\n---\nDo the thing.\n").unwrap();
        let def = load_agent_file(&path).unwrap();
        assert_eq!(def.name, "x");
        assert_eq!(def.description, "from file");
        assert_eq!(def.system_prompt, "Do the thing.");

        let missing = load_agent_file(&dir.path().join("missing.md")).unwrap_err();
        assert!(missing.contains("cannot read"), "{missing}");
    }

    #[test]
    fn allows_tool_applies_allowlist_and_disallowed_list() {
        let def = AgentDefinition {
            name: "x".into(),
            description: String::new(),
            system_prompt: String::new(),
            tools: AgentToolSet::Allowlist(vec!["read".into(), "bash".into()]),
            disallowed_tools: vec!["bash".into()],
            model: None,
            effort: None,
            max_turns: None,
            background: false,
            omit_claude_md: false,
            context: SubagentContextMode::Fresh,
            isolation: None,
            memory: None,
        };
        assert!(def.allows_tool("read"));
        assert!(!def.allows_tool("bash"));
        assert!(!def.allows_tool("write"));
    }

    #[test]
    fn memory_frontmatter_parses_supported_scopes_and_rejects_invalid() {
        for (raw, expected) in [
            ("user", AgentMemoryScope::User),
            ("project", AgentMemoryScope::Project),
            ("local", AgentMemoryScope::Local),
            (" Project ", AgentMemoryScope::Project),
        ] {
            let def = parse_agent_markdown(&format!("---\nname: mem-agent\nmemory: {raw}\n---\nbody"))
                .unwrap();
            assert_eq!(def.memory, Some(expected), "raw={raw:?}");
        }
        let unset = parse_agent_markdown("---\nname: mem-agent\n---\nbody").unwrap();
        assert_eq!(unset.memory, None);
        let err = parse_agent_markdown("---\nname: mem-agent\nmemory: global\n---\nbody").unwrap_err();
        assert!(err.contains("memory") && err.contains("global"), "{err}");
    }

    #[test]
    fn effort_frontmatter_parses_normalizes_and_validates() {
        let high = parse_agent_markdown("---\nname: deep\neffort: high\n---\nbody").unwrap();
        assert_eq!(high.effort.as_deref(), Some("high"));

        let upper = parse_agent_markdown("---\nname: deep\neffort: XHigh\n---\nbody").unwrap();
        assert_eq!(upper.effort.as_deref(), Some("xhigh"));

        for unset in ["", "effort: \n", "effort: inherit\n", "effort: \"\"\n"] {
            let text = format!("---\nname: plain\n{unset}---\nbody");
            let def = parse_agent_markdown(&text).unwrap();
            assert_eq!(def.effort, None, "expected None for {unset:?}");
        }

        for bad in ["turbo", "none-ish", "max2"] {
            let text = format!("---\nname: bad\neffort: {bad}\n---\nbody");
            let err = parse_agent_markdown(&text).unwrap_err();
            assert!(err.contains("effort") && err.contains(bad), "{err}");
        }
    }
}
