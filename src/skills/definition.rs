//! Skill definitions and SKILL.md frontmatter parsing (design doc §7.2).
//!
//! A [`SkillDefinition`] is a reusable prompt workflow: a markdown body (the prompt) plus
//! optional frontmatter configuration. Skills are loaded from `SKILL.md` files:
//!
//! ```markdown
//! ---
//! name: greet
//! description: Greet the user in pirate style
//! when_to_use: Use when the user asks for a greeting
//! allowed-tools: bash, read
//! argument-hint: "<name>"
//! arguments: [name]
//! model: inherit
//! disable-model-invocation: false
//! user-invocable: true
//! context: inline
//! agent: general-purpose
//! paths: ["src/**"]
//! ---
//!
//! Always answer in pirate style. The user provided: $ARGUMENTS
//! ```
//!
//! Both kebab-case / snake_case and camelCase frontmatter keys are accepted. Unknown keys
//! are ignored for forward compatibility. `name` defaults to the skill directory name (or
//! file stem) when omitted, and `description` defaults to the first paragraph of the body.

use crate::agents::definition::{
    parse_bool, parse_frontmatter, parse_string_list, scalar, split_frontmatter,
};
use std::path::{Path, PathBuf};

/// How a skill is executed. `Fork` runs the skill body in an isolated synchronous subagent
/// through the `skill` tool's fork path (`crate::tools::skill::SkillTool::call_fork`);
/// slash `/name` invocations do not execute fork skills inline (the caller is told to use
/// the `skill` tool instead).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SkillContext {
    #[default]
    Inline,
    Fork,
}

/// Where a skill definition came from (later layers override earlier ones by name).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SkillSource {
    Builtin,
    User,
    #[default]
    Project,
}

impl SkillSource {
    /// Whether this source ships with the binary (bundled entries are never compressed).
    pub fn is_builtin(self) -> bool {
        matches!(self, SkillSource::Builtin)
    }
}

/// One skill: its metadata, the markdown prompt body and the source it was loaded from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkillDefinition {
    /// Unique skill name (what the `skill` tool's `name` refers to).
    pub name: String,
    /// Short description shown in the available-skills listing.
    pub description: String,
    /// Optional extra matching hint appended to the listing as ` - <when_to_use>`.
    pub when_to_use: Option<String>,
    /// Markdown body: the prompt expanded when the skill is invoked.
    pub body: String,
    /// Tool allowlist declared by the skill (frontmatter `allowed-tools`).
    pub allowed_tools: Vec<String>,
    /// Argument hint shown to users (frontmatter `argument-hint`).
    pub argument_hint: Option<String>,
    /// Named arguments declared by the skill (frontmatter `arguments`).
    pub arguments: Vec<String>,
    /// Model override; `None` inherits the current model (`inherit` or empty).
    pub model: Option<String>,
    /// Effort override (frontmatter `effort`), stored as a string.
    pub effort: Option<String>,
    /// When true the model may not invoke the skill through the `skill` tool.
    pub disable_model_invocation: bool,
    /// Whether users may invoke the skill with `/<name>` (default true).
    pub user_invocable: bool,
    /// Execution context (`inline` by default; `fork` runs the skill in a subagent via the
    /// `skill` tool).
    pub context: SkillContext,
    /// Agent type used when `context: fork` (name looked up in the agent registry, falling
    /// back to `general-purpose`).
    pub agent: Option<String>,
    /// Conditional activation path globs (frontmatter `paths`).
    pub paths: Vec<String>,
    /// Directory containing the `SKILL.md` (for reference files); `None` for built-ins.
    pub base_dir: Option<PathBuf>,
    /// Which layer this definition was loaded from.
    pub source: SkillSource,
}

impl SkillDefinition {
    /// Whether the model is allowed to invoke this skill through the `skill` tool.
    pub fn is_model_invocable(&self) -> bool {
        !self.disable_model_invocation
    }
}

/// Load and parse one skill file (`SKILL.md`). When the frontmatter omits `name`, the parent
/// directory name is used (or the file stem for non-`SKILL.md` files). `base_dir` is set to
/// the file's directory.
pub fn load_skill_file(path: &Path) -> Result<SkillDefinition, String> {
    let content = std::fs::read_to_string(path)
        .map_err(|err| format!("cannot read skill file: {err}"))?;
    let default_name = skill_name_from_path(path);
    let mut skill = parse_skill_markdown_with_default_name(&content, default_name.as_deref())?;
    skill.base_dir = path.parent().map(Path::to_path_buf);
    Ok(skill)
}

/// Parse a skill definition from markdown text with YAML frontmatter.
///
/// A missing `name` yields an empty `name` here; use [`load_skill_file`] (or
/// [`crate::skills::registry::SkillRegistry`]) to fill it from the file's directory name.
pub fn parse_skill_markdown(content: &str) -> Result<SkillDefinition, String> {
    parse_skill_markdown_with_default_name(content, None)
}

/// [`parse_skill_markdown`] with a default name used when the frontmatter omits `name`.
pub(crate) fn parse_skill_markdown_with_default_name(
    content: &str,
    default_name: Option<&str>,
) -> Result<SkillDefinition, String> {
    let (frontmatter, body) = split_frontmatter(content)?;
    let entries = parse_frontmatter(&frontmatter)?;

    let mut name: Option<String> = None;
    let mut description: Option<String> = None;
    let mut when_to_use: Option<String> = None;
    let mut allowed_tools: Vec<String> = Vec::new();
    let mut argument_hint: Option<String> = None;
    let mut arguments: Vec<String> = Vec::new();
    let mut model: Option<String> = None;
    let mut effort: Option<String> = None;
    let mut disable_model_invocation = false;
    let mut user_invocable = true;
    let mut context = SkillContext::Inline;
    let mut agent: Option<String> = None;
    let mut paths: Vec<String> = Vec::new();

    for (key, value) in &entries {
        match key.as_str() {
            "name" => {
                let raw = scalar(value, "name")?.trim().to_string();
                if !raw.is_empty() {
                    name = Some(raw);
                }
            }
            "description" => {
                let raw = scalar(value, "description")?.trim().to_string();
                if !raw.is_empty() {
                    description = Some(raw);
                }
            }
            "when_to_use" | "whenToUse" | "when-to-use" => {
                let raw = scalar(value, "when_to_use")?.trim().to_string();
                when_to_use = (!raw.is_empty()).then_some(raw);
            }
            "allowed-tools" | "allowed_tools" | "allowedTools" => {
                allowed_tools = parse_string_list(value)
                    .into_iter()
                    .map(|item| item.trim().to_string())
                    .filter(|item| !item.is_empty())
                    .collect();
            }
            "argument-hint" | "argument_hint" | "argumentHint" => {
                let raw = scalar(value, "argument-hint")?.trim().to_string();
                argument_hint = (!raw.is_empty()).then_some(raw);
            }
            "arguments" => {
                arguments = parse_string_list(value)
                    .into_iter()
                    .map(|item| item.trim().to_string())
                    .filter(|item| !item.is_empty())
                    .collect();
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
                effort = (!raw.is_empty()).then_some(raw);
            }
            "disable-model-invocation" | "disable_model_invocation" | "disableModelInvocation" => {
                disable_model_invocation =
                    parse_bool(&scalar(value, "disable-model-invocation")?, "disable-model-invocation")?;
            }
            "user-invocable" | "user_invocable" | "userInvocable" => {
                user_invocable = parse_bool(&scalar(value, "user-invocable")?, "user-invocable")?;
            }
            "context" => {
                let raw = scalar(value, "context")?.trim().to_ascii_lowercase();
                context = match raw.as_str() {
                    "" | "inline" => SkillContext::Inline,
                    "fork" => SkillContext::Fork,
                    other => {
                        return Err(format!(
                            "invalid `context` value `{other}` (expected `inline` or `fork`)"
                        ));
                    }
                };
            }
            "agent" => {
                let raw = scalar(value, "agent")?.trim().to_string();
                agent = (!raw.is_empty()).then_some(raw);
            }
            "paths" => {
                paths = parse_string_list(value)
                    .into_iter()
                    .map(|item| item.trim().to_string())
                    .filter(|item| !item.is_empty())
                    .collect();
            }
            // Unknown keys are ignored so newer skill files keep loading.
            _ => {}
        }
    }

    let body = body.trim().to_string();
    let name = name
        .or_else(|| default_name.map(str::trim).filter(|n| !n.is_empty()).map(str::to_string))
        .unwrap_or_default();
    let description = description.unwrap_or_else(|| derive_description(&body));

    Ok(SkillDefinition {
        name,
        description,
        when_to_use,
        body,
        allowed_tools,
        argument_hint,
        arguments,
        model,
        effort,
        disable_model_invocation,
        user_invocable,
        context,
        agent,
        paths,
        base_dir: None,
        source: SkillSource::Project,
    })
}

/// Default description: the first non-empty paragraph of the body, whitespace-collapsed.
fn derive_description(body: &str) -> String {
    body.lines()
        .skip_while(|line| line.trim().is_empty())
        .take_while(|line| !line.trim().is_empty())
        .map(str::trim)
        .collect::<Vec<_>>()
        .join(" ")
        .trim()
        .to_string()
}

/// Default skill name for a file: the parent directory name for `SKILL.md`, otherwise the
/// file stem.
fn skill_name_from_path(path: &Path) -> Option<String> {
    let file_name = path.file_name()?.to_string_lossy();
    let raw = if file_name.eq_ignore_ascii_case("SKILL.md") {
        path.parent()?.file_name()?.to_string_lossy().into_owned()
    } else {
        path.file_stem()?.to_string_lossy().into_owned()
    };
    let trimmed = raw.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            let dir = std::env::temp_dir()
                .join(format!("oxsy-skilldef-{label}-{}", uuid::Uuid::new_v4()));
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
    fn parses_all_frontmatter_fields_and_body() {
        let text = "\u{feff}---\n\
name: greet\n\
description: Greet the user\n\
when_to_use: Use when greeting\n\
allowed-tools: [\"bash\", \"read\"]\n\
argument-hint: \"<name>\"\n\
arguments: [name, tone]\n\
model: some-model\n\
effort: high\n\
disable-model-invocation: true\n\
user-invocable: false\n\
context: fork\n\
agent: general-purpose\n\
paths:\n\
  - src/**\n\
  - tests/**\n\
---\n\
\n\
Always answer in pirate style.\n\
The user provided: $ARGUMENTS\n";
        let def = parse_skill_markdown(text).unwrap();
        assert_eq!(def.name, "greet");
        assert_eq!(def.description, "Greet the user");
        assert_eq!(def.when_to_use.as_deref(), Some("Use when greeting"));
        assert_eq!(def.body, "Always answer in pirate style.\nThe user provided: $ARGUMENTS");
        assert_eq!(def.allowed_tools, vec!["bash", "read"]);
        assert_eq!(def.argument_hint.as_deref(), Some("<name>"));
        assert_eq!(def.arguments, vec!["name", "tone"]);
        assert_eq!(def.model.as_deref(), Some("some-model"));
        assert_eq!(def.effort.as_deref(), Some("high"));
        assert!(def.disable_model_invocation);
        assert!(!def.user_invocable);
        assert_eq!(def.context, SkillContext::Fork);
        assert_eq!(def.agent.as_deref(), Some("general-purpose"));
        assert_eq!(def.paths, vec!["src/**", "tests/**"]);
        assert_eq!(def.base_dir, None);
        assert_eq!(def.source, SkillSource::Project);
    }

    #[test]
    fn camel_case_aliases_comma_lists_and_defaults() {
        let text = "---\n\
name: reviewer\n\
whenToUse: \"Use when reviewing\"\n\
allowedTools: read, grep\n\
argumentHint: file\n\
disableModelInvocation: false\n\
userInvocable: yes\n\
model: inherit\n\
context: inline\n\
paths: draft/**\n\
---\n\
Review the code.\n";
        let def = parse_skill_markdown(text).unwrap();
        assert_eq!(def.name, "reviewer");
        assert_eq!(def.when_to_use.as_deref(), Some("Use when reviewing"));
        assert_eq!(def.allowed_tools, vec!["read", "grep"]);
        assert_eq!(def.argument_hint.as_deref(), Some("file"));
        assert!(!def.disable_model_invocation);
        assert!(def.user_invocable);
        assert_eq!(def.model, None, "`inherit` means inherit the current model");
        assert_eq!(def.context, SkillContext::Inline);
        assert_eq!(def.paths, vec!["draft/**"]);
        // Description defaults to the first paragraph of the body.
        assert_eq!(def.description, "Review the code.");
        assert_eq!(def.effort, None);
        assert_eq!(def.agent, None);
        assert_eq!(def.arguments, Vec::<String>::new());
    }

    #[test]
    fn defaults_are_model_invocable_and_user_invocable_inline() {
        let def = parse_skill_markdown("---\nname: plain\n---\nDo it.\n").unwrap();
        assert!(!def.disable_model_invocation);
        assert!(def.user_invocable);
        assert_eq!(def.context, SkillContext::Inline);
        assert!(def.is_model_invocable());
        assert_eq!(def.description, "Do it.");
        // Missing name parses to an empty name; loaders fill it from the path.
        let nameless = parse_skill_markdown("---\ndescription: x\n---\nBody").unwrap();
        assert_eq!(nameless.name, "");
    }

    #[test]
    fn description_defaults_to_first_paragraph_with_collapsed_whitespace() {
        let def = parse_skill_markdown(
            "---\nname: x\n---\n\n  First line of the prompt.  \nSecond line.\n\nSecond paragraph.\n",
        )
        .unwrap();
        assert_eq!(def.description, "First line of the prompt. Second line.");
    }

    #[test]
    fn load_skill_file_fills_name_from_directory_or_stem_and_sets_base_dir() {
        let root = TempDir::new("load");
        let skill_dir = root.path().join("skills").join("my-skill");
        std::fs::create_dir_all(&skill_dir).unwrap();
        let path = skill_dir.join("SKILL.md");
        std::fs::write(&path, "---\ndescription: dir named\n---\nUse the dir name.\n").unwrap();

        let def = load_skill_file(&path).unwrap();
        assert_eq!(def.name, "my-skill");
        assert_eq!(def.description, "dir named");
        assert_eq!(def.body, "Use the dir name.");
        assert_eq!(def.base_dir.as_deref(), Some(skill_dir.as_path()));

        // Explicit frontmatter name wins over the directory name.
        std::fs::write(&path, "---\nname: explicit\n---\nbody").unwrap();
        assert_eq!(load_skill_file(&path).unwrap().name, "explicit");

        // Non-SKILL.md files fall back to the file stem.
        let other = root.path().join("deploy.md");
        std::fs::write(&other, "---\n---\nDeploy it.\n").unwrap();
        let def = load_skill_file(&other).unwrap();
        assert_eq!(def.name, "deploy");
        assert_eq!(def.description, "Deploy it.");
        assert_eq!(def.base_dir.as_deref(), Some(root.path()));

        let missing = load_skill_file(&root.path().join("missing.md")).unwrap_err();
        assert!(missing.contains("cannot read"), "{missing}");
    }

    #[test]
    fn invalid_frontmatter_is_rejected() {
        assert!(parse_skill_markdown("no frontmatter at all").is_err());
        assert!(parse_skill_markdown("---\nname: x\nno closing marker").is_err());
        let err = parse_skill_markdown("---\nname: x\ndisable-model-invocation: maybe\n---\nbody").unwrap_err();
        assert!(err.contains("disable-model-invocation"), "{err}");
        let err = parse_skill_markdown("---\nname: x\ncontext: parallel\n---\nbody").unwrap_err();
        assert!(err.contains("context"), "{err}");
        assert!(parse_skill_markdown("---\nname: [a, b]\n---\nbody").is_err());
        assert!(parse_skill_markdown("---\nname: x\nallowed-tools: [read, grep\n---\nbody").is_err());
    }
}
