//! Skill system (design doc §7): markdown prompt workflows loaded from `SKILL.md` files
//! and invoked by the model through the `skill` tool.
//!
//! * [`definition`] — [`SkillDefinition`], [`SkillContext`], [`SkillSource`] and frontmatter
//!   parsing (`parse_skill_markdown`, `load_skill_file`);
//! * [`registry`] — [`SkillRegistry`]: built-in skills merged with `~/.0xsy/skills/**/SKILL.md`
//!   (user) and `<cwd>/.0xsy/skills/**/SKILL.md` (project), plus the budgeted
//!   [`render_skill_listing`];
//! * [`expansion`] — [`expand_skill`]: `$ARGUMENTS` / `$1`..`$9` substitution;
//!   [`expand_skill_with_shell`]: also executes embedded `` !`<command>` `` fragments;
//!   [`expand_slash_command`]: user `/name args` invocation against the registry.

pub mod definition;
pub mod expansion;
pub mod registry;

pub use definition::{
    SkillContext, SkillDefinition, SkillSource, load_skill_file, parse_skill_markdown,
};
pub use expansion::{
    SHELL_EMBED_TIMEOUT, expand_cli_slash_command, expand_skill, expand_skill_with_shell,
    expand_skill_with_shell_with_traffic, expand_slash_command,
    expand_slash_command_guarded, expand_slash_command_with_traffic, parse_slash_invocation,
};
pub use registry::{
    COMMIT_SKILL_NAME, DEFAULT_SKILL_LISTING_CHAR_BUDGET, LISTING_TRUNCATION_NOTE,
    MAX_LISTING_DESCRIPTION_CHARS, SkillRegistry, builtin_skills, render_skill_listing,
};
