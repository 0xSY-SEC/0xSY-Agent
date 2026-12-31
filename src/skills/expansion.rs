//! Skill prompt expansion (design doc §7.2, §7.5).
//!
//! [`expand_skill`] substitutes arguments into a skill's markdown body:
//!
//! * `$ARGUMENTS` (and `${ARGUMENTS}`) — the whole argument string;
//! * `$1`..`$9` (and `${1}`..`${9}`) — positional arguments split on whitespace, with
//!   simple single/double quote handling (`"b c"` is one argument);
//! * with no arguments, every placeholder expands to the empty string.
//!
//! [`expand_skill_with_shell`] additionally executes embedded shell commands written as
//! `` !`<command>` `` outside fenced code blocks and substitutes their stdout:
//!
//! * the command runs in the skill's working directory via `bash -lc <command>` on Unix (or
//!   `cmd /C <command>` on Windows) with sensitive environment variables stripped (same
//!   filter as the `bash` tool), a 30s timeout and process-group kill on timeout;
//! * argument placeholders inside the command (`$ARGUMENTS`, `${ARGUMENTS}`, `$1`..`$9`) are
//!   replaced with shell-single-quoted literal values (so user arguments can never inject
//!   shell syntax); the expanded args are also exported as `OXSY_ARGUMENTS` and
//!   `OXSY_ARG_1`..`OXSY_ARG_9` for commands that need to quote them themselves (for example
//!   `!`printf '%s' "$OXSY_ARGUMENTS"` `);
//! * stdout replaces the fragment with trailing newlines trimmed; a failing command (non-zero
//!   exit, timeout, spawn failure) is replaced by a `[shell command failed: ...]` marker
//!   (with a short stderr summary) and never aborts the rest of the expansion;
//! * fenced code blocks (``` / ~~~) are left untouched, and a backtick escaped as `` \` ``
//!   inside a command is treated as a literal backtick rather than the closing delimiter.
//!
//! [`expand_slash_command`] resolves a user-typed `/name args` invocation against a
//! [`SkillRegistry`] and expands the matching user-invocable inline skill to
//! `# Skill: <name>\n\n<expanded>` (the same shape as the inline `skill` tool). Fork skills
//! (`context: fork`) are never expanded inline by a slash command: a notice tells the caller
//! to invoke them through the `skill` tool, which runs the forked subagent path.

use crate::core::context::AgentContext;
use crate::hooks::HookRunner;
use crate::permissions::{PermissionChecker, PermissionDecision, PermissionPrompter};
use crate::skills::definition::{SkillContext, SkillDefinition};
use crate::skills::registry::SkillRegistry;
use crate::tools::contract::ToolContext;
use crate::traffic::proxy::{ShellTraffic, TrafficProxy, apply_proxy_env};
use std::path::Path;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncReadExt;

/// Timeout for one embedded shell command (`` !`<command>` ``).
pub const SHELL_EMBED_TIMEOUT: Duration = Duration::from_secs(30);

/// Valid reasoning-effort levels accepted by `effort` frontmatter / overrides.
pub const VALID_EFFORT_LEVELS: [&str; 6] = ["none", "low", "medium", "high", "xhigh", "max"];

/// Normalize a raw reasoning-effort string (trims whitespace, case-insensitive) against the
/// whitelist `none`, `low`, `medium`, `high`, `xhigh`, `max`. Invalid values return `None`
/// without panicking.
pub fn parse_effort(raw: &str) -> Option<String> {
    let normalized = raw.trim().to_ascii_lowercase();
    VALID_EFFORT_LEVELS
        .iter()
        .any(|level| *level == normalized.as_str())
        .then_some(normalized)
}

/// Alias of [`parse_effort`] for callers using "normalize" terminology.
pub fn normalize_effort(raw: &str) -> Option<String> {
    parse_effort(raw)
}

/// Apply `skill.effort` to `ctx.reasoning_effort`.
///
/// Valid levels replace `ctx.reasoning_effort` and persist on `ctx` until the next override
/// (matching per-session effort override semantics). Skills without an `effort` or with an
/// invalid `effort` leave `ctx.reasoning_effort` unchanged and return `None`. Returns the
/// applied normalized level on success.
pub fn apply_skill_effort(ctx: &mut AgentContext, skill: &SkillDefinition) -> Option<String> {
    let applied = ctx.apply_skill_effort(skill.effort.as_deref());
    if applied.is_none()
        && let Some(raw) = skill.effort.as_deref()
        && parse_effort(raw).is_none()
    {
        tracing::warn!(skill = %skill.name, effort = %raw, "ignoring invalid skill effort value");
    }
    applied
}

/// Resolve the normalized `effort` for a user slash invocation (`/name args`) against
/// `skills`, without expanding the body. Returns `None` when `input` is not a valid skill
/// slash invocation or the matched skill has no valid `effort`.
pub fn slash_command_effort(skills: &SkillRegistry, input: &str) -> Option<String> {
    let (name, _args) = parse_slash_invocation(input)?;
    let skill = skills.get(name)?;
    skill.effort.as_deref().and_then(parse_effort)
}

/// Human-readable note appended to expanded skill text when the skill declared an invalid
/// `effort` value (so neither the model nor the user is left wondering why it was ignored).
pub(crate) fn invalid_effort_note(skill: &SkillDefinition) -> Option<String> {
    let raw = skill.effort.as_deref()?;
    if parse_effort(raw).is_some() {
        return None;
    }
    Some(format!(
        "\n\n[note: skill `{}` has invalid effort `{raw}` (ignored); expected one of {}]",
        skill.name,
        VALID_EFFORT_LEVELS.join(", ")
    ))
}

/// Upper bound for the stderr summary appended to a failure marker.
const MAX_STDERR_SUMMARY_CHARS: usize = 200;
/// How long to wait for the stdout/stderr pipes to close after the shell exits.
const PIPE_DRAIN_TIMEOUT: Duration = Duration::from_secs(2);

/// Permission + hook policy applied to embedded shell commands (`` !`<command>` ``) when a
/// skill is invoked through the `skill` tool inside an agent loop. Each embedded command is
/// authorized as a `bash` tool call (`PreToolUse` hooks + `bash(...)` permission rules + mode)
/// before it runs, and its result is reported to the matching `PostToolUse` (success) or
/// `PostToolUseFailure` (non-zero exit / timeout / spawn failure) hooks afterwards, so
/// `deny bash(rm:*)` also blocks `rm` inside a skill and hooks observe embedded commands.
#[derive(Clone)]
pub struct EmbeddedShellPolicy {
    permissions: Arc<PermissionChecker>,
    prompter: Arc<dyn PermissionPrompter>,
    hooks: Arc<HookRunner>,
    tool_ctx: ToolContext,
}

impl std::fmt::Debug for EmbeddedShellPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EmbeddedShellPolicy").finish_non_exhaustive()
    }
}

impl EmbeddedShellPolicy {
    /// Build the policy from a tool context carrying a parent-agent snapshot. Returns `None`
    /// outside an agent loop (standalone tool tests / slash commands), where no permission
    /// or hook configuration exists.
    pub fn from_tool_ctx(ctx: &ToolContext) -> Option<Self> {
        let parent = ctx.parent_agent.as_ref()?;
        Some(Self {
            permissions: Arc::clone(&parent.permissions),
            prompter: Arc::clone(&parent.prompter),
            hooks: Arc::clone(&parent.hooks),
            tool_ctx: ctx.clone(),
        })
    }

    /// Build the policy from explicit parts (used by CLI slash expansion, whose confirmation
    /// channel is deliberately fail-closed instead of the interactive tool prompter).
    pub fn from_parts(
        permissions: Arc<PermissionChecker>,
        prompter: Arc<dyn PermissionPrompter>,
        hooks: Arc<HookRunner>,
        tool_ctx: ToolContext,
    ) -> Self {
        Self { permissions, prompter, hooks, tool_ctx }
    }

    async fn authorize(&self, command: &str) -> Result<(), String> {
        let bash = crate::tools::bash::BashTool::new();
        let input = serde_json::json!({ "command": command });
        let pre = self
            .hooks
            .run_pre_tool_use("bash", &input, &self.tool_ctx.cwd)
            .await;
        if let Some(reason) = pre.blocking {
            return Err(format!("blocked by PreToolUse hook: {}", reason.trim()));
        }
        // Async evaluation + `decide_async` so Web approvals can prompt interactively and
        // session-allow keys (`request.session_key`) are honoured instead of always failing
        // in synchronous `decide()` (BUG-34).
        let decision = match self.permissions.evaluate_request(&bash, &input, &self.tool_ctx) {
            crate::permissions::PermissionEvaluation::Allow => PermissionDecision::Allow,
            crate::permissions::PermissionEvaluation::Deny(reason) => PermissionDecision::Deny(reason),
            crate::permissions::PermissionEvaluation::Ask(request) => {
                Arc::clone(&self.prompter).decide_async(request).await
            }
        };
        match decision {
            PermissionDecision::Allow => Ok(()),
            PermissionDecision::Deny(reason) => Err(format!("permission denied: {reason}")),
            PermissionDecision::Ask(reason) => Err(format!("permission required: {reason}")),
        }
    }

    async fn run_post_tool_use(&self, command: &str, output: &str) -> crate::hooks::HookOutcome {
        let input = serde_json::json!({ "command": command });
        self.hooks
            .run_post_tool_use("bash", &input, &self.tool_ctx.cwd, output, false)
            .await
    }

    async fn run_post_tool_use_failure(
        &self,
        command: &str,
        error: &str,
    ) -> crate::hooks::HookOutcome {
        let input = serde_json::json!({ "command": command });
        self.hooks
            .run_post_tool_use_failure("bash", &input, &self.tool_ctx.cwd, error)
            .await
    }
}

/// Expand `skill.body` with `args` (arguments only; embedded shell commands are left as-is).
/// Use [`expand_skill_with_shell`] to also execute `` !`<command>` `` fragments.
pub fn expand_skill(skill: &SkillDefinition, args: Option<&str>) -> String {
    expand_arguments(&skill.body, args)
}

/// [`expand_skill`] plus embedded shell execution (`` !`<command>` ``) in `cwd`.
pub async fn expand_skill_with_shell(
    skill: &SkillDefinition,
    args: Option<&str>,
    cwd: &Path,
) -> String {
    expand_skill_with_shell_with_traffic(skill, args, cwd, None).await
}

/// Like [`expand_skill_with_shell`] but injects the per-command capture proxy when a
/// [`ShellTraffic`] handle is available (bash/skill shell traffic recording).
pub async fn expand_skill_with_shell_with_traffic(
    skill: &SkillDefinition,
    args: Option<&str>,
    cwd: &Path,
    traffic: Option<&ShellTraffic>,
) -> String {
    expand_skill_with_shell_guarded(skill, args, cwd, traffic, None).await
}

/// Like [`expand_skill_with_shell_with_traffic`] but authorizes every embedded shell
/// command through `policy` (bash permission rules + PreToolUse hooks) before running it and
/// reports its result to the matching PostToolUse / PostToolUseFailure hooks afterwards.
/// Blocked commands are replaced with a `[shell command blocked: ...]` marker.
pub async fn expand_skill_with_shell_guarded(
    skill: &SkillDefinition,
    args: Option<&str>,
    cwd: &Path,
    traffic: Option<&ShellTraffic>,
    policy: Option<&EmbeddedShellPolicy>,
) -> String {
    expand_text_with_shell(&skill.body, args, cwd, SHELL_EMBED_TIMEOUT, traffic, policy).await
}

/// Resolve `input` as a user slash invocation (`/<name> [args]`).
///
/// Returns the expanded prompt (`# Skill: <name>\n\n<expanded>`) when `input` starts with
/// `/` and names a registered skill with `user_invocable == true`; user-invocable skills
/// always take precedence. When no skill matches and `input` is a `/mcp__...` command,
/// delegates to [`crate::mcp::slash::try_expand`] for MCP prompt expansion. Returns `None`
/// otherwise so the caller sends the original text unchanged.
pub async fn expand_slash_command(
    skills: &SkillRegistry,
    cwd: &Path,
    input: &str,
) -> Option<String> {
    expand_slash_command_with_traffic(skills, cwd, input, None).await
}

/// Like [`expand_slash_command`] but passes a shell-traffic capture handle to any embedded
/// shell commands (Web runs inject the shared `TrafficStore`; CLI passes `None`).
pub async fn expand_slash_command_with_traffic(
    skills: &SkillRegistry,
    cwd: &Path,
    input: &str,
    traffic: Option<&ShellTraffic>,
) -> Option<String> {
    expand_slash_command_guarded(skills, cwd, input, traffic, None).await
}

/// Like [`expand_slash_command_with_traffic`] but authorizes embedded shell commands through
/// `policy` (bash permission rules, hooks, SRC red line, dangerous-operation gate and the
/// caller's confirmation prompter), matching the model-invoked `skill` tool path.
pub async fn expand_slash_command_guarded(
    skills: &SkillRegistry,
    cwd: &Path,
    input: &str,
    traffic: Option<&ShellTraffic>,
    policy: Option<&EmbeddedShellPolicy>,
) -> Option<String> {
    if let Some((name, args)) = parse_slash_invocation(input)
        && let Some(skill) = skills.get(name)
        && skill.user_invocable
    {
        if skill.context == SkillContext::Fork {
            // A slash command cannot run a forked skill inline: return a clear notice so the
            // caller (model or user) invokes it through the `skill` tool, which executes the
            // fork subagent path.
            return Some(fork_slash_notice(skill, args));
        }
        let args = (!args.is_empty()).then_some(args);
        let mut expanded = expand_skill_with_shell_guarded(skill, args, cwd, traffic, policy).await;
        if skill.context == SkillContext::Inline
            && let Some(note) = invalid_effort_note(skill)
        {
            expanded.push_str(&note);
        }
        return Some(format!("# Skill: {}\n\n{}", skill.name, expanded));
    }
    if input.trim_start().starts_with("/mcp__") {
        return crate::mcp::slash::try_expand(input).await;
    }
    None
}

/// Expand a CLI user slash invocation with the same permission/hook/SRC/scope checks as a
/// model `skill` call. The CLI has no interactive approval channel for slash commands, so any
/// embedded command that would require confirmation is denied with the prompter's reason.
pub async fn expand_cli_slash_command(ctx: &AgentContext, input: &str) -> Option<String> {
    if !input.trim_start().starts_with('/') {
        return None;
    }
    let env = ctx.execution_env();
    let traffic = crate::tools::bash::shell_traffic_from_ctx(&env.tool_ctx);
    let prompter: Arc<dyn PermissionPrompter> = Arc::new(crate::permissions::DenyPrompter);
    let policy = EmbeddedShellPolicy::from_parts(
        Arc::clone(&env.permissions),
        prompter,
        Arc::clone(&env.hooks),
        env.tool_ctx.clone(),
    );
    expand_slash_command_guarded(
        &ctx.skills,
        &ctx.cwd,
        input,
        traffic.as_ref(),
        Some(&policy),
    )
    .await
}

/// Notice returned instead of an inline expansion when a slash command names a
/// `context: fork` skill. It is sent as the user message so the model invokes the `skill`
/// tool (which spawns the forked subagent) rather than executing the skill body inline.
fn fork_slash_notice(skill: &SkillDefinition, args: &str) -> String {
    let trimmed = args.trim();
    let args_fragment = if trimmed.is_empty() {
        String::new()
    } else {
        let quoted = serde_json::to_string(trimmed).unwrap_or_else(|_| "\"\"".to_string());
        format!(", \"args\": {quoted}")
    };
    format!(
        "The `/{}` slash command cannot run this skill inline because `{}` declares `context: fork`. \
Use the `skill` tool to invoke it instead: call `skill` with {{\"name\": \"{}\"{args_fragment}}} so it runs in an isolated forked subagent.",
        skill.name, skill.name, skill.name
    )
}

/// Parse `/name [args]` into `(name, args)` (leading whitespace allowed; the name must be
/// non-empty). Returns `None` when `input` is not a slash invocation.
pub fn parse_slash_invocation(input: &str) -> Option<(&str, &str)> {
    let trimmed = input.trim_start();
    let rest = trimmed.strip_prefix('/')?;
    let mut parts = rest.splitn(2, char::is_whitespace);
    let name = parts.next().unwrap_or("");
    if name.is_empty() {
        return None;
    }
    let args = parts.next().unwrap_or("").trim();
    Some((name, args))
}

fn expand_arguments(body: &str, args: Option<&str>) -> String {
    let raw_args = args.unwrap_or("").trim();
    let positional = split_arguments(raw_args);
    let chars: Vec<char> = body.chars().collect();
    let mut out = String::with_capacity(body.len() + raw_args.len());
    let mut i = 0;

    while i < chars.len() {
        if chars[i] != '$' {
            out.push(chars[i]);
            i += 1;
            continue;
        }

        // `${...}` form: `${ARGUMENTS}` or `${1}`..`${9}`.
        if chars.get(i + 1) == Some(&'{') {
            if let Some(end_rel) = chars[i + 2..].iter().position(|&ch| ch == '}') {
                let inner: String = chars[i + 2..i + 2 + end_rel].iter().collect();
                let inner = inner.trim();
                let replacement = if inner == "ARGUMENTS" {
                    Some(raw_args.to_string())
                } else if let Ok(index) = inner.parse::<usize>() {
                    Some(positional_arg(&positional, index))
                } else {
                    None
                };
                if let Some(replacement) = replacement {
                    out.push_str(&replacement);
                    i = i + 2 + end_rel + 1;
                    continue;
                }
            }
            out.push('$');
            i += 1;
            continue;
        }

        // `$ARGUMENTS` (word-boundary so `$ARGUMENTS_FOO` is left alone).
        const KEYWORD: &str = "ARGUMENTS";
        let keyword_start = i + 1;
        if chars.len() >= keyword_start + KEYWORD.len() {
            let matches_keyword = KEYWORD
                .chars()
                .enumerate()
                .all(|(offset, expected)| chars[keyword_start + offset] == expected);
            let at_boundary = chars
                .get(keyword_start + KEYWORD.len())
                .is_none_or(|ch| !(ch.is_ascii_alphanumeric() || *ch == '_'));
            if matches_keyword && at_boundary {
                out.push_str(raw_args);
                i = keyword_start + KEYWORD.len();
                continue;
            }
        }

        // `$1`..`$9`: a single digit (so `$10` is `$1` followed by `0`, like the shell).
        if let Some(next) = chars.get(i + 1)
            && let Some(digit) = next.to_digit(10)
        {
            if (1..=9).contains(&digit) {
                out.push_str(&positional_arg(&positional, digit as usize));
                i += 2;
                continue;
            }
        }

        out.push('$');
        i += 1;
    }

    out
}

/// Quote `value` as one literal word for the current platform shell.
fn shell_quote(value: &str) -> String {
    shell_quote_for(value, cfg!(windows))
}

/// Platform-aware argument quoting for embedded shell commands.
///
/// * POSIX shells: wrap in single quotes, escaping embedded `'` as `'\''` (the result is
///   always one literal word; no `$`, backtick or `;` expansion).
/// * Windows `cmd.exe`: single quotes are NOT quoting characters, so a POSIX-quoted value
///   such as `'x & whoami'` would execute `whoami`. cmd values are instead wrapped in double
///   quotes, where `& | < > ^ ( )` are literal, embedded `"` is doubled (keeps quote parity so
///   no metacharacter can escape the quoted region), and control characters that could
///   terminate/append a command (`\r`, `\n`, NUL) are replaced with spaces.
fn shell_quote_for(value: &str, windows: bool) -> String {
    if windows {
        quote_windows_cmd(value)
    } else {
        format!("'{}'", value.replace('\'', "'\\''"))
    }
}

fn quote_windows_cmd(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\"\""),
            '\r' | '\n' | '\0' => out.push(' '),
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

/// Expand `$ARGUMENTS` / `${ARGUMENTS}` / `$1`..`$9` / `${1}`..`${9}` inside an embedded shell
/// command to shell-single-quoted literal argument values. Unlike [`expand_arguments`], this
/// never pastes raw user input into the command line, so arguments cannot inject shell syntax.
fn expand_shell_command_arguments(command: &str, args: Option<&str>) -> String {
    let raw_args = args.unwrap_or("").trim();
    let positional = split_arguments(raw_args);
    let chars: Vec<char> = command.chars().collect();
    let mut out = String::with_capacity(command.len() + raw_args.len() + 8);
    let mut i = 0;

    while i < chars.len() {
        if chars[i] != '$' {
            out.push(chars[i]);
            i += 1;
            continue;
        }
        if chars.get(i + 1) == Some(&'{') {
            if let Some(end_rel) = chars[i + 2..].iter().position(|&ch| ch == '}') {
                let inner: String = chars[i + 2..i + 2 + end_rel].iter().collect();
                let inner = inner.trim();
                if inner == "ARGUMENTS" {
                    out.push_str(&shell_quote(raw_args));
                    i = i + 2 + end_rel + 1;
                    continue;
                }
                if let Ok(index) = inner.parse::<usize>() {
                    if (1..=9).contains(&index) {
                        out.push_str(&shell_quote(&positional_arg(&positional, index)));
                        i = i + 2 + end_rel + 1;
                        continue;
                    }
                }
            }
            out.push('$');
            i += 1;
            continue;
        }
        const KEYWORD: &str = "ARGUMENTS";
        let keyword_start = i + 1;
        if chars.len() >= keyword_start + KEYWORD.len() {
            let matches_keyword = KEYWORD
                .chars()
                .enumerate()
                .all(|(offset, expected)| chars[keyword_start + offset] == expected);
            let at_boundary = chars
                .get(keyword_start + KEYWORD.len())
                .is_none_or(|ch| !(ch.is_ascii_alphanumeric() || *ch == '_'));
            if matches_keyword && at_boundary {
                out.push_str(&shell_quote(raw_args));
                i = keyword_start + KEYWORD.len();
                continue;
            }
        }
        if let Some(next) = chars.get(i + 1)
            && let Some(digit) = next.to_digit(10)
            && (1..=9).contains(&digit)
        {
            out.push_str(&shell_quote(&positional_arg(&positional, digit as usize)));
            i += 2;
            continue;
        }
        out.push('$');
        i += 1;
    }
    out
}

/// 1-based positional lookup; missing, zero or out-of-range arguments expand to "".
fn positional_arg(positional: &[String], index: usize) -> String {
    index
        .checked_sub(1)
        .and_then(|idx| positional.get(idx))
        .cloned()
        .unwrap_or_default()
}

/// Split an argument string on whitespace, honoring simple single/double quotes.
///
/// Quotes are stripped from the resulting tokens; a backslash inside double quotes escapes
/// the next character. An empty quoted token (`""`) produces an empty argument.
fn split_arguments(input: &str) -> Vec<String> {
    let mut tokens: Vec<String> = Vec::new();
    let mut current = String::new();
    let mut in_token = false;
    let mut quote: Option<char> = None;
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        match quote {
            Some('"') => match ch {
                '\\' => {
                    if let Some(escaped) = chars.next() {
                        current.push(escaped);
                    } else {
                        current.push('\\');
                    }
                }
                '"' => quote = None,
                other => current.push(other),
            },
            Some(q) => {
                if ch == q {
                    quote = None;
                } else {
                    current.push(ch);
                }
            }
            None => match ch {
                '"' | '\'' => {
                    quote = Some(ch);
                    in_token = true;
                }
                other if other.is_whitespace() => {
                    if in_token {
                        tokens.push(std::mem::take(&mut current));
                        in_token = false;
                    }
                }
                other => {
                    current.push(other);
                    in_token = true;
                }
            },
        }
    }
    if in_token {
        tokens.push(current);
    }
    tokens
}

// ---------------------------------------------------------------------------
// Embedded shell commands (`` !`<command>` ``)
// ---------------------------------------------------------------------------

async fn expand_text_with_shell(
    body: &str,
    args: Option<&str>,
    cwd: &Path,
    timeout: Duration,
    traffic: Option<&ShellTraffic>,
    policy: Option<&EmbeddedShellPolicy>,
) -> String {
    let chars: Vec<char> = body.chars().collect();
    let fences = find_fenced_code_ranges(&chars);
    let mut out = String::with_capacity(body.len());
    let mut pending = String::new();
    let mut i = 0usize;
    let mut fence_idx = 0usize;
    // Index right after the most recent shell embed, so adjacent embeds (`` !`a`!`b` ``)
    // are recognized even though the preceding character is a backtick.
    let mut last_embed_end: Option<usize> = None;

    while i < chars.len() {
        // Fenced code block: copy verbatim (argument placeholders still expand), never run
        // embedded shell commands inside it.
        if let Some(&(start, end)) = fences.get(fence_idx)
            && i == start
        {
            pending.extend(chars[start..end].iter());
            i = end;
            fence_idx += 1;
            continue;
        }

        if chars[i] == '!'
            && chars.get(i + 1) == Some(&'`')
            && (last_embed_end == Some(i)
                || can_start_shell_embed(i.checked_sub(1).map(|prev| chars[prev])))
            && let Some(close) = find_closing_backtick(&chars, i + 2)
        {
            let raw_command: String = chars[i + 2..close].iter().collect();
            let command = unescape_backticks(&raw_command);
            let command = command.trim();
            out.push_str(&expand_arguments(&pending, args));
            pending.clear();
            if !command.is_empty() {
                let command = expand_shell_command_arguments(command, args);
                out.push_str(&run_shell_embedding(&command, cwd, timeout, args, traffic, policy).await);
            }
            i = close + 1;
            last_embed_end = Some(i);
            continue;
        }

        pending.push(chars[i]);
        i += 1;
    }

    out.push_str(&expand_arguments(&pending, args));
    out
}

/// Whether an inline shell embed may start after `prev` (start of text, whitespace, or
/// punctuation such as `:` / `[` / `（`). Avoids false matches like `foo!`bar``, `$!`x``,
/// `` `!` `` and escaped `\!`.
fn can_start_shell_embed(prev: Option<char>) -> bool {
    match prev {
        None => true,
        Some(ch) => {
            ch.is_whitespace() || (!ch.is_alphanumeric() && !matches!(ch, '`' | '!' | '$' | '\\'))
        }
    }
}

/// Find the `!`-embed's closing backtick starting at `from`.
///
/// `\`` is an escaped literal backtick and never closes the command. A backtick that looks
/// like the start of a nested shell command substitution (preceded by whitespace or one of
/// `"` `'` `(` `=` `:`, followed by a non-whitespace non-backtick character — as in
/// `` !`echo `date`` ``) is matched with its own closing backtick instead of terminating the
/// embed early.
fn find_closing_backtick(chars: &[char], from: usize) -> Option<usize> {
    let mut i = from;
    let mut nested_depth = 0usize;
    while i < chars.len() {
        if chars[i] == '\\' && chars.get(i + 1) == Some(&'`') {
            i += 2;
            continue;
        }
        if chars[i] == '`' {
            if nested_depth > 0 {
                nested_depth -= 1;
            } else if is_nested_backtick_open(chars, i) {
                nested_depth += 1;
            } else {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}

/// Heuristic for a backtick that opens a nested command substitution inside an embed.
fn is_nested_backtick_open(chars: &[char], index: usize) -> bool {
    let Some(&next) = chars.get(index + 1) else {
        return false;
    };
    // A backtick followed by whitespace, another backtick, or closing/punctuation that cannot
    // start a command (e.g. the closing delimiter of `!`echo "$VAR"`|...`) is never a nested
    // command-substitution opener.
    if next.is_whitespace()
        || next == '`'
        || matches!(next, '|' | '&' | ';' | ',' | '.' | ')' | ']' | '}' | '!' | '?')
    {
        return false;
    }
    match index.checked_sub(1).map(|prev| chars[prev]) {
        None => true,
        Some(prev) => {
            prev.is_whitespace() || matches!(prev, '"' | '\'' | '(' | '=' | ':')
        }
    }
}

fn unescape_backticks(raw: &str) -> String {
    raw.replace("\\`", "`")
}

/// Character ranges `(start, end)` (end exclusive, fence lines included) of markdown fenced
/// code blocks: a line indented at most 3 spaces starting with >= 3 backticks or tildes,
/// closed by a line with at least as many of the same fence character and only whitespace
/// after it (an unclosed fence runs to the end of the text).
fn find_fenced_code_ranges(chars: &[char]) -> Vec<(usize, usize)> {
    let mut ranges = Vec::new();
    let mut line_start = 0usize;
    while line_start < chars.len() {
        let opening_end = line_end_at(chars, line_start);
        if let Some((fence_char, fence_len)) = fence_opening(chars, line_start, opening_end) {
            // Search subsequent lines for the closing fence.
            let mut scan = next_line_start(chars, line_start).unwrap_or(chars.len());
            let mut closed = false;
            while scan < chars.len() {
                let line_end = line_end_at(chars, scan);
                if is_fence_closing(chars, scan, line_end, fence_char, fence_len) {
                    let end = if line_end < chars.len() { line_end + 1 } else { line_end };
                    ranges.push((line_start, end));
                    line_start = end;
                    closed = true;
                    break;
                }
                scan = next_line_start(chars, scan).unwrap_or(chars.len());
            }
            if !closed {
                ranges.push((line_start, chars.len()));
                break;
            }
        } else {
            match next_line_start(chars, line_start) {
                Some(next) => line_start = next,
                None => break,
            }
        }
    }
    ranges
}

/// If the line starting at `start` opens a fenced code block, return `(fence_char, run_len)`.
fn fence_opening(chars: &[char], start: usize, line_end: usize) -> Option<(char, usize)> {
    let mut k = start;
    let mut indent = 0usize;
    while k < line_end && chars[k] == ' ' && indent < 4 {
        k += 1;
        indent += 1;
    }
    if indent > 3 || k >= line_end {
        return None;
    }
    let ch = chars[k];
    if ch != '`' && ch != '~' {
        return None;
    }
    let mut len = 0usize;
    while k + len < line_end && chars[k + len] == ch {
        len += 1;
    }
    (len >= 3).then_some((ch, len))
}

fn is_fence_closing(
    chars: &[char],
    start: usize,
    line_end: usize,
    fence_char: char,
    fence_len: usize,
) -> bool {
    let mut k = start;
    let mut indent = 0usize;
    while k < line_end && chars[k] == ' ' && indent < 4 {
        k += 1;
        indent += 1;
    }
    if indent > 3 {
        return false;
    }
    let mut len = 0usize;
    while k + len < line_end && chars[k + len] == fence_char {
        len += 1;
    }
    len >= fence_len && chars[k + len..line_end].iter().all(|ch| ch.is_whitespace())
}

fn line_end_at(chars: &[char], start: usize) -> usize {
    let mut i = start;
    while i < chars.len() && chars[i] != '\n' {
        i += 1;
    }
    i
}

fn next_line_start(chars: &[char], start: usize) -> Option<usize> {
    let mut i = start;
    while i < chars.len() {
        if chars[i] == '\n' {
            return Some(i + 1);
        }
        i += 1;
    }
    None
}

// ---------------------------------------------------------------------------
// Shell execution
// ---------------------------------------------------------------------------

async fn run_shell_embedding(
    command: &str,
    cwd: &Path,
    timeout: Duration,
    args: Option<&str>,
    traffic: Option<&ShellTraffic>,
    policy: Option<&EmbeddedShellPolicy>,
) -> String {
    if let Some(policy) = policy
        && let Err(reason) = policy.authorize(command).await
    {
        return format!("[shell command blocked: {reason}]");
    }
    // Match the bash tool: when a policy carries a ToolContext with an enforced scope,
    // make sure the embedded command still gets a scope-enforcing proxy handle (and thus the
    // real injected port). If the caller passed a handle without the scope, attach it; if
    // no handle was passed at all, build one from the policy's ToolContext.
    let owned_traffic = match (traffic, policy) {
        (None, Some(policy))
            if policy
                .tool_ctx
                .scope()
                .is_some_and(|scope| scope.is_enforced()) =>
        {
            crate::tools::bash::shell_traffic_from_ctx(&policy.tool_ctx)
        }
        (Some(t), Some(policy))
            if !t.config.scope.as_ref().is_some_and(|scope| scope.is_enforced()) =>
        {
            policy
                .tool_ctx
                .scope()
                .filter(|scope| scope.is_enforced())
                .map(|scope| {
                    let mut scoped = t.clone();
                    scoped.config.scope = Some(scope);
                    scoped
                })
        }
        _ => None,
    };
    let traffic = owned_traffic.as_ref().or(traffic);
    match run_embedded_shell_with_args(command, cwd, timeout, args, traffic).await {
        Ok(stdout) => {
            let mut output = stdout;
            if let Some(policy) = policy {
                let post = policy.run_post_tool_use(command, &output).await;
                append_embedded_hook_outcome(&mut output, "PostToolUse", post);
            }
            output
        }
        Err(marker) => {
            let mut output = marker;
            if let Some(policy) = policy {
                let post = policy.run_post_tool_use_failure(command, &output).await;
                append_embedded_hook_outcome(&mut output, "PostToolUseFailure", post);
            }
            output
        }
    }
}

/// Append PostToolUse/PostToolUseFailure hook output to an embedded shell command result using
/// the same contract as the normal tool pipeline: a blocking hook adds
/// `{event} hook blocked: <reason>` and non-empty hook stdout/error context is wrapped in
/// `<hook>...</hook>` blocks.
fn append_embedded_hook_outcome(
    output: &mut String,
    event_name: &str,
    outcome: crate::hooks::HookOutcome,
) {
    if let Some(reason) = outcome.blocking {
        let reason = reason.trim();
        if !reason.is_empty() {
            if !output.is_empty() && !output.ends_with('\n') {
                output.push('\n');
            }
            output.push_str(&format!("{event_name} hook blocked: {reason}"));
        }
    }
    for context in outcome.additional_context {
        let text = context.trim();
        if text.is_empty() {
            continue;
        }
        if !output.is_empty() && !output.ends_with('\n') {
            output.push('\n');
        }
        output.push_str("<hook>");
        output.push_str(text);
        output.push_str("</hook>\n");
    }
}

/// Run `command` in `cwd` and return its stdout (trailing newlines trimmed), or an error
/// marker string (`[shell command failed: ...]`) on non-zero exit / timeout / spawn failure.
#[cfg(test)]
async fn run_embedded_shell(
    command: &str,
    cwd: &Path,
    timeout: Duration,
) -> Result<String, String> {
    run_embedded_shell_with_args(command, cwd, timeout, None, None).await
}

async fn start_embedded_proxy(traffic: Option<&ShellTraffic>) -> Result<Option<TrafficProxy>, String> {
    match traffic {
        Some(t) => match t.start_proxy().await {
            Some(p) => Ok(Some(p)),
            None if crate::tools::bash::scope_proxy_required(traffic) => Err(
                "[shell command blocked: blocked by project scope: scope-enforcing proxy failed to start; refusing to run command unproxied]"
                    .to_string(),
            ),
            None => Ok(None),
        },
        None => Ok(None),
    }
}

async fn run_embedded_shell_with_args(
    command: &str,
    cwd: &Path,
    timeout: Duration,
    args: Option<&str>,
    traffic: Option<&ShellTraffic>,
) -> Result<String, String> {
    // Align with `src/tools/bash.rs`: start the per-command proxy BEFORE the scope check so
    // the checker receives the exact loopback port injected into the child, then pass the
    // project working directory so relative targets are resolved like a direct bash call.
    let proxy = start_embedded_proxy(traffic).await?;
    run_embedded_shell_with_proxy(command, cwd, timeout, args, traffic, proxy).await
}

async fn run_embedded_shell_with_proxy(
    command: &str,
    cwd: &Path,
    timeout: Duration,
    args: Option<&str>,
    traffic: Option<&ShellTraffic>,
    proxy: Option<TrafficProxy>,
) -> Result<String, String> {
    if let Some(scope) = traffic
        .and_then(|t| t.config.scope.as_ref())
        .filter(|s| s.is_enforced())
    {
        let proxy_port = proxy.as_ref().map(|p| p.addr().port());
        if let Err(e) = scope.check_bash_command_with_context(command, proxy_port, Some(cwd)) {
            if let Some(p) = proxy {
                p.shutdown().await;
            }
            return Err(format!("[shell command blocked: blocked by project scope: {e}]"));
        }
    }
    let mut cmd = shell_command(command, cwd, args, proxy.as_ref());
    let mut child = match cmd.spawn() {
        Ok(child) => child,
        Err(err) => {
            if let Some(p) = proxy {
                p.shutdown().await;
            }
            return Err(format!("[shell command failed: {err}]"));
        }
    };
    let mut stdout_pipe = child.stdout.take().expect("embedded shell stdout is piped");
    let mut stderr_pipe = child.stderr.take().expect("embedded shell stderr is piped");

    let stdout_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        let _ = stdout_pipe.read_to_end(&mut buf).await;
        buf
    });
    let stderr_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        let _ = stderr_pipe.read_to_end(&mut buf).await;
        buf
    });

    let result = match tokio::time::timeout(timeout, child.wait()).await {
        Ok(Ok(status)) => {
            let stdout = collect_pipe(stdout_task).await;
            let stderr = collect_pipe(stderr_task).await;
            let stdout_text = String::from_utf8_lossy(&stdout).into_owned();
            let stderr_text = String::from_utf8_lossy(&stderr).into_owned();
            if status.success() {
                Ok(trim_trailing_newlines(&stdout_text))
            } else {
                let reason = match status.code() {
                    Some(code) => format!("exit {code}"),
                    None => "killed by signal".to_string(),
                };
                Err(format_shell_failure(&reason, &stderr_text))
            }
        }
        Ok(Err(err)) => {
            stdout_task.abort();
            stderr_task.abort();
            Err(format!("[shell command failed: {err}]"))
        }
        Err(_) => {
            crate::tools::bash::kill_process_tree(&mut child);
            let _ = tokio::time::timeout(Duration::from_secs(5), child.wait()).await;
            stdout_task.abort();
            stderr_task.abort();
            Err(format!(
                "[shell command failed: timeout after {}]",
                format_timeout_label(timeout)
            ))
        }
    };
    if let Some(p) = proxy {
        p.shutdown().await;
    }
    result
}

/// Build the platform shell command (`bash -lc` on Unix with its own process group, `cmd /C`
/// on Windows), wired to piped stdio with the shared sensitive-env filter applied. The
/// expanded skill arguments are exported as `OXSY_ARGUMENTS` and `OXSY_ARG_1`..`OXSY_ARG_9`.
fn shell_command(
    command: &str,
    cwd: &Path,
    args: Option<&str>,
    proxy: Option<&TrafficProxy>,
) -> tokio::process::Command {
    #[cfg(unix)]
    let mut cmd = {
        let mut cmd = tokio::process::Command::new("bash");
        cmd.arg("-lc").arg(command);
        cmd.process_group(0);
        cmd
    };
    #[cfg(windows)]
    let mut cmd = {
        let mut cmd = tokio::process::Command::new("cmd");
        // /D disables AutoRun commands; /V:OFF disables delayed `!VAR!` expansion so
        // arguments containing `!` are literal.
        cmd.arg("/D").arg("/V:OFF").arg("/C").arg(command);
        cmd
    };
    let raw_args = args.unwrap_or("").trim();
    let positional = split_arguments(raw_args);
    cmd.current_dir(cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    crate::tools::bash::apply_env_filter(&mut cmd);
    // Inject the per-command capture proxy after the env filter.
    if let Some(proxy) = proxy {
        apply_proxy_env(&mut cmd, proxy);
    }
    // Set the skill argument variables after the shared env filter (which clears the child
    // environment and re-adds only non-sensitive parent vars).
    cmd.env("OXSY_ARGUMENTS", raw_args);
    for index in 1..=9 {
        let value = positional.get(index - 1).map(String::as_str).unwrap_or("");
        cmd.env(format!("OXSY_ARG_{index}"), value);
    }
    cmd
}

/// Wait briefly for a pipe reader task to finish; abort it if it does not.
async fn collect_pipe(mut handle: tokio::task::JoinHandle<Vec<u8>>) -> Vec<u8> {
    match tokio::time::timeout(PIPE_DRAIN_TIMEOUT, &mut handle).await {
        Ok(Ok(buf)) => buf,
        _ => {
            handle.abort();
            Vec::new()
        }
    }
}

fn trim_trailing_newlines(text: &str) -> String {
    text.trim_end_matches(|ch| ch == '\n' || ch == '\r').to_string()
}

fn format_shell_failure(reason: &str, stderr: &str) -> String {
    let mut out = format!("[shell command failed: {reason}]");
    let detail = summarize_stderr(stderr);
    if !detail.is_empty() {
        out.push(' ');
        out.push_str(&detail);
    }
    out
}

fn summarize_stderr(stderr: &str) -> String {
    let collapsed: String = stderr.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.chars().count() <= MAX_STDERR_SUMMARY_CHARS {
        return collapsed;
    }
    let mut out: String = collapsed.chars().take(MAX_STDERR_SUMMARY_CHARS - 1).collect();
    out.push('…');
    out
}

fn format_timeout_label(timeout: Duration) -> String {
    let secs = timeout.as_secs_f64();
    if secs.fract() == 0.0 {
        format!("{}s", timeout.as_secs())
    } else {
        format!("{secs:.1}s")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::skills::definition::{SkillContext, SkillSource};
    use std::path::{Path, PathBuf};

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            let dir = std::env::temp_dir()
                .join(format!("oxsy-skillexp-{label}-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir.canonicalize().unwrap())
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

    fn skill_with(body: &str) -> SkillDefinition {
        SkillDefinition {
            name: "test".into(),
            description: "test skill".into(),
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

    #[test]
    fn replaces_arguments_and_positional_placeholders() {
        let skill = skill_with("All: $ARGUMENTS\nFirst: $1\nSecond: $2\nThird: ${3}\nMissing: $4");
        let expanded = expand_skill(&skill, Some("alpha \"beta gamma\" delta"));
        assert_eq!(
            expanded,
            "All: alpha \"beta gamma\" delta\nFirst: alpha\nSecond: beta gamma\nThird: delta\nMissing: "
        );
    }

    #[test]
    fn handles_single_quotes_and_braced_arguments() {
        let skill = skill_with("$1|$2|${ARGUMENTS}");
        let expanded = expand_skill(&skill, Some("'one two' three"));
        assert_eq!(expanded, "one two|three|'one two' three");
    }

    #[test]
    fn missing_or_empty_arguments_expand_to_empty_strings() {
        let skill = skill_with("A[$ARGUMENTS] B[$1] C[${2}] D[${ARGUMENTS}]");
        assert_eq!(expand_skill(&skill, None), "A[] B[] C[] D[]");
        assert_eq!(expand_skill(&skill, Some("   ")), "A[] B[] C[] D[]");
        assert_eq!(expand_skill(&skill, Some("only")), "A[only] B[only] C[] D[only]");
    }

    #[test]
    fn leaves_unrelated_dollar_text_and_bodies_without_placeholders_untouched() {
        let plain = skill_with("No placeholders here.\n");
        assert_eq!(expand_skill(&plain, Some("ignored")), "No placeholders here.\n");

        let odd = skill_with("$HOME $0 $ x$y $ARGUMENTS_EXTRA");
        assert_eq!(expand_skill(&odd, Some("arg")), "$HOME $0 $ x$y $ARGUMENTS_EXTRA");
    }

    #[test]
    fn ten_dollar_is_first_argument_followed_by_zero_like_the_shell() {
        let skill = skill_with("$10-$1");
        assert_eq!(expand_skill(&skill, Some("a b")), "a0-a");
    }

    #[test]
    fn splits_arguments_with_quotes_and_empty_tokens() {
        assert_eq!(
            split_arguments("a \"b c\" 'd e' f"),
            vec!["a", "b c", "d e", "f"]
        );
        assert_eq!(split_arguments("  \"\"  x  "), vec!["", "x"]);
        assert_eq!(split_arguments("\"a \\\"b\\\"\""), vec!["a \"b\""]);
        assert!(split_arguments("   ").is_empty());
    }

    #[test]
    fn windows_cmd_quoting_neutralizes_command_separators() {
        // POSIX quoting keeps single quotes (not treated as quoting by cmd.exe).
        assert_eq!(shell_quote_for("x & whoami & rem ", false), "'x & whoami & rem '");

        // Windows quoting wraps in double quotes where & | < > are literal, doubles embedded
        // quotes so no metacharacter can escape the quoted region, and strips CR/LF/NUL.
        let quoted = shell_quote_for("x & whoami & rem ", true);
        assert_eq!(quoted, "\"x & whoami & rem \"");
        assert!(quoted.starts_with('"') && quoted.ends_with('"'));

        let tricky = shell_quote_for("a\" & whoami & \"b", true);
        assert_eq!(tricky, "\"a\"\" & whoami & \"\"b\"");
        // Every `&` sits inside an even quote region: count quotes before each `&`.
        for (idx, _) in tricky.match_indices('&') {
            let quotes_before = tricky[..idx].matches('"').count();
            assert_eq!(quotes_before % 2, 1, "ampersand at {idx} must be inside quotes: {tricky}");
        }

        let multiline = shell_quote_for("line1\r\nline2\0", true);
        assert_eq!(multiline, "\"line1  line2 \"");
        assert!(!multiline.contains('\n') && !multiline.contains('\r'));

        // Plain arguments keep their value.
        assert_eq!(shell_quote_for("hello world", true), "\"hello world\"");
        assert_eq!(shell_quote_for("it's", true), "\"it's\"");
    }

    #[test]
    fn sync_expand_skill_leaves_shell_embeds_untouched() {
        let skill = skill_with("Run !`echo hi` for $ARGUMENTS");
        assert_eq!(expand_skill(&skill, Some("me")), "Run !`echo hi` for me");
    }

    // ---------- embedded shell commands (`` !`<command>` ``) ----------

    #[tokio::test]
    async fn shell_embed_replaces_commands_and_keeps_argument_expansion() {
        let dir = TempDir::new("inline");
        let skill = skill_with("Args: $ARGUMENTS\nA: !`echo hi`\nB: !`echo two`");
        let expanded = expand_skill_with_shell(&skill, Some("value"), dir.path()).await;
        assert_eq!(expanded, "Args: value\nA: hi\nB: two");
    }

    #[tokio::test]
    async fn shell_embed_handles_multiple_segments_and_skips_fenced_code_blocks() {
        let dir = TempDir::new("fence");
        let body = "```sh\n!`echo not-run`\n```\nRun !`echo yes` and !`echo done`.";
        let skill = skill_with(body);
        let expanded = expand_skill_with_shell(&skill, None, dir.path()).await;
        assert!(expanded.contains("!`echo not-run`"), "{expanded}");
        assert!(expanded.ends_with("Run yes and done."), "{expanded}");
        // Also when the fenced block uses tildes or an unclosed fence.
        let tilde = skill_with("~~~\n!`echo nope`\n~~~\n!`echo yep`");
        assert_eq!(
            expand_skill_with_shell(&tilde, None, dir.path()).await,
            "~~~\n!`echo nope`\n~~~\nyep"
        );
        let unclosed = skill_with("```\n!`echo never`");
        assert_eq!(
            expand_skill_with_shell(&unclosed, None, dir.path()).await,
            "```\n!`echo never`"
        );
        // Adjacent embeds without separators still both run.
        let adjacent = skill_with("!`echo one`!`echo two`");
        assert_eq!(expand_skill_with_shell(&adjacent, None, dir.path()).await, "onetwo");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn shell_embed_handles_nested_backtick_command_substitution() {
        let dir = TempDir::new("nested");
        let skill = skill_with("Nested: !`echo `echo inner-ok`` and !`echo after`");
        let expanded = expand_skill_with_shell(&skill, None, dir.path()).await;
        assert!(expanded.contains("Nested: inner-ok"), "{expanded}");
        assert!(expanded.ends_with(" and after"), "{expanded}");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn shell_embed_runs_in_cwd_and_supports_escaped_backticks() {
        let dir = TempDir::new("cwd");
        std::fs::write(dir.path().join("marker.txt"), "from-cwd\n").unwrap();
        let skill = skill_with("CWD: !`cat marker.txt`\nTicks: !`echo '\\`hi\\`'`");
        let expanded = expand_skill_with_shell(&skill, None, dir.path()).await;
        assert!(expanded.contains("CWD: from-cwd"), "{expanded}");
        assert!(expanded.contains("Ticks: `hi`"), "{expanded}");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn shell_embed_failure_is_replaced_by_marker_without_aborting() {
        let dir = TempDir::new("fail");
        let skill = skill_with("before !`echo boom >&2; exit 7` after");
        let expanded = expand_skill_with_shell(&skill, None, dir.path()).await;
        assert!(expanded.starts_with("before [shell command failed: exit 7]"), "{expanded}");
        assert!(expanded.contains("boom"), "{expanded}");
        assert!(expanded.ends_with(" after"), "{expanded}");

        // A failed `!` command does not stop later commands from running.
        let two = skill_with("!`exit 2` then !`echo still-runs`");
        let expanded = expand_skill_with_shell(&two, None, dir.path()).await;
        assert!(expanded.starts_with("[shell command failed: exit 2] then "), "{expanded}");
        assert!(expanded.ends_with("still-runs"), "{expanded}");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn shell_embed_timeout_kills_the_command_and_returns_marker() {
        let dir = TempDir::new("timeout");
        let started = std::time::Instant::now();
        let result = run_embedded_shell("sleep 5", dir.path(), Duration::from_millis(200)).await;
        assert!(started.elapsed() < Duration::from_secs(2), "timeout took too long");
        let marker = result.unwrap_err();
        assert!(marker.contains("[shell command failed: timeout after 0.2s]"), "{marker}");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn shell_embed_strips_sensitive_env_vars() {
        // Unique test-only names so parallel tests are unaffected; guarded by a local lock.
        static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let secret = "oxsy-embed-secret-4d1f";
        let plain = "oxsy-embed-plain-9a2c";
        // SAFETY: unique test-only variable names guarded by ENV_LOCK.
        unsafe {
            std::env::set_var("OXSY_TEST_EMBED_API_KEY", secret);
            std::env::set_var("OXSY_TEST_EMBED_PLAIN", plain);
        }
        struct EnvGuard;
        impl Drop for EnvGuard {
            fn drop(&mut self) {
                // SAFETY: see above.
                unsafe {
                    std::env::remove_var("OXSY_TEST_EMBED_API_KEY");
                    std::env::remove_var("OXSY_TEST_EMBED_PLAIN");
                }
            }
        }
        let _guard = EnvGuard;

        let dir = TempDir::new("env");
        let skill = skill_with(
            "secret[!`printenv OXSY_TEST_EMBED_API_KEY; echo status=$?`]\n\
plain[!`echo $OXSY_TEST_EMBED_PLAIN`]\n\
api[!`printenv ANTHROPIC_API_KEY || true`]",
        );
        let expanded = expand_skill_with_shell(&skill, None, dir.path()).await;
        assert!(!expanded.contains(secret), "secret leaked: {expanded}");
        assert!(expanded.contains("secret[status=1]"), "{expanded}");
        assert!(expanded.contains(&format!("plain[{plain}]")), "{expanded}");
        assert!(expanded.ends_with("api[]"), "ANTHROPIC_API_KEY must not leak: {expanded}");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn shell_embed_expands_arguments_as_shell_quoted_literals() {
        let dir = TempDir::new("embed-args");
        let skill = skill_with("A: !`printf '%s' $ARGUMENTS`\nB: !`printf '%s' $2`");
        let expanded = expand_skill_with_shell(&skill, Some("hello world; touch pwned \"x\" 'y'"), dir.path()).await;
        assert!(
            expanded.contains("A: hello world; touch pwned \"x\" 'y'"),
            "arguments must arrive as one literal word: {expanded}"
        );
        assert!(!dir.path().join("pwned").exists(), "shell metacharacters in args must not execute");
        assert!(expanded.contains("B: "), "{expanded}");

        // Positional argument with spaces stays one literal word.
        let pos = skill_with("P: !`printf '%s' $2`");
        let expanded = expand_skill_with_shell(&pos, Some("one \"two three\" four"), dir.path()).await;
        assert_eq!(expanded, "P: two three");

        // Environment variables expose the raw arguments for explicit quoting.
        let env_skill = skill_with("E: !`printf '%s' \"$OXSY_ARGUMENTS\"`|F: !`printf '%s' \"$OXSY_ARG_2\"`");
        let expanded = expand_skill_with_shell(&env_skill, Some("first \"two three\""), dir.path()).await;
        assert!(expanded.contains("E: first \"two three\""), "{expanded}");
        assert!(expanded.contains("F: two three"), "{expanded}");
    }

    // ---------- slash invocation ----------

    #[tokio::test]
    async fn slash_invocation_expands_user_invocable_skills() {
        let dir = TempDir::new("slash");
        let mut hidden = skill_with("Hidden $ARGUMENTS");
        hidden.name = "hidden".into();
        hidden.user_invocable = false;
        let mut hello = skill_with("Hello $ARGUMENTS");
        hello.name = "hello".into();
        hello.disable_model_invocation = true;
        let mut embed = skill_with("Embed: !`echo shell-embed-88`");
        embed.name = "embed".into();
        let registry = SkillRegistry::from_skills(vec![hello, hidden, embed]);

        assert_eq!(parse_slash_invocation("/hello world  "), Some(("hello", "world")));
        assert_eq!(parse_slash_invocation("/hello"), Some(("hello", "")));
        assert_eq!(parse_slash_invocation("  /hello x"), Some(("hello", "x")));
        assert_eq!(parse_slash_invocation("no slash"), None);
        assert_eq!(parse_slash_invocation("/"), None);
        assert_eq!(parse_slash_invocation("/ hello"), None);

        // disable_model_invocation does not affect user invocation.
        let expanded = expand_slash_command(&registry, dir.path(), "/hello big world").await.unwrap();
        assert_eq!(expanded, "# Skill: hello\n\nHello big world");

        let embedded = expand_slash_command(&registry, dir.path(), "/embed").await.unwrap();
        assert_eq!(embedded, "# Skill: embed\n\nEmbed: shell-embed-88");

        // Non user-invocable and unknown slash commands are left for the caller.
        assert!(expand_slash_command(&registry, dir.path(), "/hidden x").await.is_none());
        assert!(expand_slash_command(&registry, dir.path(), "/unknown x").await.is_none());
        assert!(expand_slash_command(&registry, dir.path(), "plain text").await.is_none());
        assert!(expand_slash_command(&registry, dir.path(), "/helloX").await.is_none());
    }

    #[tokio::test]
    async fn slash_invocation_does_not_inline_fork_skills_and_points_to_the_skill_tool() {
        let dir = TempDir::new("slash-fork");
        let mut forked = skill_with("SECRET FORK BODY $ARGUMENTS !`echo SHOULD-NOT-RUN`");
        forked.name = "forky".into();
        forked.context = SkillContext::Fork;
        let registry = SkillRegistry::from_skills(vec![forked]);

        let message = expand_slash_command(&registry, dir.path(), "/forky alpha beta")
            .await
            .expect("fork slash invocation returns a notice");
        assert!(message.contains("`skill` tool"), "{message}");
        assert!(message.contains("context: fork"), "{message}");
        assert!(message.contains("forky"), "{message}");
        assert!(message.contains("alpha beta"), "args are preserved for the skill tool call: {message}");
        assert!(!message.contains("SECRET FORK BODY"), "fork body must not be inlined: {message}");
        assert!(!message.contains("SHOULD-NOT-RUN"), "fork shell embeds must not run: {message}");
    }

    // ---------- effort normalization & application ----------

    #[test]
    fn parse_effort_accepts_whitelist_case_and_whitespace_and_rejects_invalid() {
        assert_eq!(parse_effort("low"), Some("low".into()));
        assert_eq!(parse_effort("  HIGH  "), Some("high".into()));
        assert_eq!(parse_effort("Medium"), Some("medium".into()));
        assert_eq!(parse_effort("XHigh"), Some("xhigh".into()));
        assert_eq!(parse_effort("MAX"), Some("max".into()));
        assert_eq!(parse_effort(" None "), Some("none".into()));
        for invalid in ["", "   ", "turbo", "maximal", "high\nlow", "ultra", "0"] {
            assert_eq!(parse_effort(invalid), None, "should reject {invalid:?}");
        }
        assert_eq!(normalize_effort("Low"), Some("low".to_string()));
    }

    #[test]
    fn apply_skill_effort_updates_context_only_for_valid_effort() {
        use crate::agents::testing::{ScriptedProvider, fake_tool_registry};
        let dir = TempDir::new("apply-effort");
        let mut parent = crate::agents::testing::parent_context(
            std::sync::Arc::new(ScriptedProvider::new(Vec::new())),
            fake_tool_registry(),
            dir.path(),
            crate::agents::registry::AgentRegistry::with_user_dir(dir.path(), None),
        );
        parent.reasoning_effort = Some("high".to_string());
        let mut ctx = parent;

        let mut low = skill_with("Low effort body");
        low.effort = Some("Low".into());
        assert_eq!(apply_skill_effort(&mut ctx, &low).as_deref(), Some("low"));
        assert_eq!(ctx.reasoning_effort.as_deref(), Some("low"));

        // Skill without effort leaves current reasoning_effort untouched (persists until next override).
        let plain = skill_with("Plain body");
        assert_eq!(apply_skill_effort(&mut ctx, &plain), None);
        assert_eq!(ctx.reasoning_effort.as_deref(), Some("low"));

        // Invalid effort is ignored (no panic, prior level kept).
        let mut bad = skill_with("Bad effort body");
        bad.effort = Some("warp-speed".into());
        assert_eq!(apply_skill_effort(&mut ctx, &bad), None);
        assert_eq!(ctx.reasoning_effort.as_deref(), Some("low"));
        assert!(invalid_effort_note(&bad).is_some_and(|n| n.contains("warp-speed")));
        assert!(invalid_effort_note(&plain).is_none());
    }

    #[tokio::test]
    async fn slash_skill_effort_resolves_from_invocation_and_notes_invalid_in_expansion() {
        let dir = TempDir::new("slash-effort");
        let mut fast = skill_with("Fast body");
        fast.name = "fast".into();
        fast.effort = Some(" LOW ".into());
        let mut bad = skill_with("Bad body");
        bad.name = "bad".into();
        bad.effort = Some("wrong".into());
        let registry = SkillRegistry::from_skills(vec![fast, bad]);

        assert_eq!(slash_command_effort(&registry, "/fast go"), Some("low".to_string()));
        assert_eq!(slash_command_effort(&registry, "/unknown go"), None);
        assert_eq!(slash_command_effort(&registry, "plain"), None);

        let expanded = expand_slash_command(&registry, dir.path(), "/fast go").await.unwrap();
        assert_eq!(expanded, "# Skill: fast\n\nFast body");
        assert!(slash_command_effort(&registry, "/bad go").is_none());
        let bad_expanded = expand_slash_command(&registry, dir.path(), "/bad").await.unwrap();
        assert!(bad_expanded.contains("invalid effort `wrong`"), "{bad_expanded}");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn skill_shell_embed_honours_scope_precheck_like_bash() {
        use crate::scope::ScopePolicy;
        use crate::traffic::proxy::ShellTraffic;
        use std::sync::Arc;

        // Enforced scope: an out-of-scope URL is rejected before the command runs.
        let scope = Arc::new(ScopePolicy {
            domains: vec!["example.com".to_string()],
            ..ScopePolicy::default()
        });
        let traffic = ShellTraffic::from_scope(Arc::clone(&scope), Some("main"), Some("s"), Some("p"));
        let dir = TempDir::new("skillscope");
        let evil = skill_with("Out: !`curl -s https://evil.test/ && touch pwned`");
        let expanded = expand_skill_with_shell_with_traffic(&evil, None, dir.path(), Some(&traffic)).await;
        assert!(expanded.contains("blocked by project scope"), "{expanded}");
        assert!(!dir.path().join("pwned").exists(), "blocked command must not run");

        // Proxy-variable removal is a hard rejection for embedded shell too.
        let strip = skill_with("Out: !`unset HTTP_PROXY; curl https://evil.test/`");
        let expanded = expand_skill_with_shell_with_traffic(&strip, None, dir.path(), Some(&traffic)).await;
        assert!(expanded.contains("blocked by project scope"), "{expanded}");

        // In-scope local commands still run (echo needs no network).
        let ok = skill_with("Out: !`echo embedded-ok`");
        let expanded = expand_skill_with_shell_with_traffic(&ok, None, dir.path(), Some(&traffic)).await;
        assert_eq!(expanded, "Out: embedded-ok");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn skill_shell_embed_traffic_is_captured_by_the_proxy() {
        use crate::traffic::proxy::ShellTraffic;
        use crate::traffic::{TrafficConfig, TrafficFilter, TrafficStore};
        use std::sync::Arc;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let _ = stream.read(&mut buf).await;
                    let body = "skill-shell-proxy-ok";
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                });
            }
        });

        let store = Arc::new(TrafficStore::new(TrafficConfig::default()));
        let traffic = ShellTraffic::from_store(
            Arc::clone(&store),
            Some("main"),
            Some("sess-skill"),
            Some("proj-skill"),
        )
        .expect("enabled store yields a handle");
        let dir = TempDir::new("skilltraffic");
        let skill = skill_with(&format!("Out: !`curl -s http://{upstream}/from-skill`"));
        let expanded = expand_skill_with_shell_with_traffic(&skill, None, dir.path(), Some(&traffic)).await;
        assert_eq!(expanded, "Out: skill-shell-proxy-ok");

        let rows = store.query(&TrafficFilter::default());
        assert_eq!(rows.len(), 1, "one skill shell request recorded: {rows:?}");
        let s = &rows[0];
        assert_eq!(s.source, "agent");
        assert_eq!(s.owner.as_deref(), Some("main:bash-proxy"));
        assert_eq!(s.session_id.as_deref(), Some("sess-skill"));
        assert_eq!(s.project_id.as_deref(), Some("proj-skill"));
        assert_eq!(s.url, format!("http://{upstream}/from-skill"));
        assert_eq!(s.status, Some(200));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn skill_shell_embed_scope_uses_project_cwd_for_relative_targets() {
        use crate::scope::ScopePolicy;
        use crate::traffic::proxy::ShellTraffic;
        use std::os::unix::fs::PermissionsExt;
        use std::sync::Arc;

        let dir = TempDir::new("skill-scope-cwd");
        let bin = dir.path().join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        let stub = bin.join("wget");
        std::fs::write(&stub, "#!/bin/sh\necho stub-wget-ok\n").unwrap();
        let mut perms = std::fs::metadata(&stub).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&stub, perms).unwrap();
        std::fs::write(dir.path().join("targets.txt"), "https://example.com/\n").unwrap();
        std::fs::write(dir.path().join("evil.txt"), "https://evil.test/\n").unwrap();

        let scope = Arc::new(ScopePolicy {
            domains: vec!["example.com".to_string()],
            ..ScopePolicy::default()
        });
        let traffic = ShellTraffic::from_scope(Arc::clone(&scope), Some("main"), Some("s"), Some("p"));

        // Sanity: without the project cwd the relative target-list file cannot be verified.
        assert!(
            scope.check_bash_command("./bin/wget -i targets.txt").is_err(),
            "old context-less check must reject relative target list"
        );

        // With the project cwd supplied, the in-scope relative list is read and allowed.
        let ok = skill_with("Out: !`./bin/wget -i targets.txt`");
        let expanded =
            expand_skill_with_shell_with_traffic(&ok, None, dir.path(), Some(&traffic)).await;
        assert_eq!(expanded, "Out: stub-wget-ok");

        // A relative list inside the project cwd containing an out-of-scope URL is rejected.
        let bad = skill_with("Out: !`./bin/wget -i evil.txt`");
        let expanded =
            expand_skill_with_shell_with_traffic(&bad, None, dir.path(), Some(&traffic)).await;
        assert!(expanded.contains("blocked by project scope"), "{expanded}");

        // Same check via the slash-command guarded path used by CLI/Web.
        let mut skill = skill_with("Slash: !`./bin/wget -i targets.txt`");
        skill.name = "scoped".into();
        let registry = SkillRegistry::from_skills(vec![skill]);
        let expanded = expand_slash_command_guarded(
            &registry,
            dir.path(),
            "/scoped",
            Some(&traffic),
            None,
        )
        .await
        .expect("slash expansion");
        assert!(expanded.contains("Slash: stub-wget-ok"), "{expanded}");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn skill_shell_embed_scope_uses_injected_proxy_port() {
        use crate::scope::ScopePolicy;
        use crate::traffic::proxy::ShellTraffic;
        use std::sync::Arc;

        let dir = TempDir::new("skill-scope-port");
        let scope = Arc::new(ScopePolicy {
            domains: vec!["example.com".to_string()],
            ..ScopePolicy::default()
        });
        let traffic = ShellTraffic::from_scope(Arc::clone(&scope), Some("main"), Some("s"), Some("p"));

        // The started per-command proxy's real port is the only loopback proxy port allowed.
        let proxy = start_embedded_proxy(Some(&traffic))
            .await
            .expect("proxy start must not fail")
            .expect("scope-only traffic starts a proxy");
        let port = proxy.addr().port();
        let command = format!(
            "export http_proxy=http://127.0.0.1:{port}; echo proxy-port-ok"
        );
        assert!(
            scope.check_bash_command(&command).is_err(),
            "without the injected port this command must be rejected"
        );
        let output = run_embedded_shell_with_proxy(
            &command,
            dir.path(),
            Duration::from_secs(5),
            None,
            Some(&traffic),
            Some(proxy),
        )
        .await
        .expect("matching injected proxy port must be allowed");
        assert_eq!(output, "proxy-port-ok");

        // A different loopback port (e.g. another local proxy) is rejected before execution.
        let proxy2 = start_embedded_proxy(Some(&traffic))
            .await
            .expect("proxy start must not fail")
            .expect("scope-only traffic starts a proxy");
        let port2 = proxy2.addr().port();
        let wrong = if port2 == u16::MAX { port2 - 1 } else { port2 + 1 };
        let bad_command = format!(
            "export http_proxy=http://127.0.0.1:{wrong}; touch pwned-proxy-port; echo should-not-run"
        );
        let err = run_embedded_shell_with_proxy(
            &bad_command,
            dir.path(),
            Duration::from_secs(5),
            None,
            Some(&traffic),
            Some(proxy2),
        )
        .await
        .expect_err("non-injected loopback port must be rejected");
        assert!(err.contains("blocked by project scope"), "{err}");
        assert!(!dir.path().join("pwned-proxy-port").exists());

        // Normal in-scope commands through the public expansion path are not blocked.
        let normal = skill_with("Out: !`echo embedded-normal`");
        let expanded =
            expand_skill_with_shell_with_traffic(&normal, None, dir.path(), Some(&traffic)).await;
        assert_eq!(expanded, "Out: embedded-normal");
    }

}
