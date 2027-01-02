//! Permission system: modes, rule matching, and the per-call permission decision
//! (design doc §5.3 step 5, §8.3).
//!
//! Evaluation order for one tool call ([`PermissionChecker::evaluate`]):
//!
//! 1. **deny rules** match -> `Deny` immediately (every mode, including
//!    `bypassPermissions`: deny always wins);
//! 2. [`Tool::check_permissions`] returning a hard `Deny` -> `Deny` immediately (it wins
//!    over allow/ask rules and over `bypassPermissions`); the check runs once and its `Ask`
//!    is kept for step 7;
//! 2b. SRC-mode [`Tool::src_redline`] (non-destructive red line) -> `Ask` **before** bypass,
//!    allow rules and inline-skill allow rules (Plan denies, dontAsk denies via `ask`);
//! 3. [`Tool::risk_assessment`] (dangerous-operation gate: delete / move / overwrite / disk /
//!    remote destruction / non-safe HTTP method replay such as PUT/PATCH/DELETE/POST, see
//!    `crate::tools::risk`) -> `Ask` in **every mode including `bypassPermissions`**, before
//!    allow rules and inline-skill allow rules, so dangerous operations always reach the
//!    approval card. `risk_gate.enabled=false` turns the whole gate off; otherwise the checker
//!    applies the configured level and exempt paths (`exempt_paths` only applies to file
//!    move/overwrite targets). Plan denies, dontAsk denies via `ask`. The session key is
//!    `risk:<tool>:<level>:<category>:<target>` so "allow for this session" never unlocks a
//!    whole class of commands;
//! 4. `bypassPermissions` (the explicit "allow all" mode) -> `Allow` after steps 1–3:
//!    deny rules, tool hard denies, the SRC red line and the dangerous-operation gate still
//!    win, while tool-level `Ask`, ask/allow rules and mode defaults are skipped;
//! 5. **ask rules** match -> [`PermissionPrompter`] decides (in `dontAsk` mode: `Deny`);
//! 6. **allow rules** match -> `Allow` (wins over a tool-level `Ask`);
//! 7. a tool-level `Ask` -> the prompter decides (or becomes a denial in `dontAsk` mode);
//! 8. **mode default** when nothing else decided:
//!    - `bypassPermissions` -> handled in step 4;
//!    - `acceptEdits` -> `Allow` for read-only tools and for `write` / `edit`, otherwise `Ask`;
//!    - `plan` -> `Allow` for read-only tools, otherwise `Deny("plan mode: ...")`;
//!    - `dontAsk` -> `Ask` is converted to `Deny`;
//!    - `default` -> read-only tools are allowed, everything else asks (or is denied when the
//!      prompter denies).
//!
//! Rule syntax: `tool` (matches every call of that tool) or `tool(pattern)` where `pattern` is a
//! glob matched against [`Tool::permission_subject`] (`*` is a wildcard; a `tool(pattern)` rule
//! never matches when the tool has no subject). `*` as the tool name matches every tool; simple
//! wildcards in the tool name (`mcp__*`) are supported too.
//!
//! Path-based tools (`read`, `write`, `edit`, `glob`, `grep`) are matched against normalized
//! absolute paths (symlinks resolved, `.`/`..` collapsed, `/` separators) and their path rule
//! patterns are resolved against the working directory with `literal_separator(true)` (`*` does
//! not cross `/`, while `**` does). Deny/ask/allow path rules written for `read` also apply to
//! `glob`/`grep` search paths so range restrictions cannot be bypassed by listing/searching.

use crate::tools::contract::{Tool, ToolContext};
use globset::{GlobBuilder, GlobMatcher};
use regex::Regex;
use serde_json::Value;
use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::OsString;
use std::fmt;
use std::future::Future;
use std::path::{Component, Path, PathBuf};
use std::pin::Pin;
use std::str::FromStr;
use std::sync::{Arc, LazyLock, Mutex, MutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// How permission checks resolve calls that no rule or tool-level check decides.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum PermissionMode {
    /// Ask the user (through the prompter) unless a rule allows the call.
    #[default]
    Default,
    /// Auto-allow file edits (`write`, `edit`) and read-only tools; ask for everything else.
    AcceptEdits,
    /// Read-only planning: only read-only tools are allowed, everything else is denied.
    Plan,
    /// Allow everything except deny rules, tool-level hard denies, the SRC red line and
    /// dangerous operations intercepted by the risk gate (delete / overwrite / disk / remote
    /// destruction / non-safe HTTP method replay). Tool-level `Ask` (browser `evaluate_js` /
    /// form submit / upload, skills declaring `allowed-tools`, MCP tools not declared read
    /// only) and ordinary ask/allow rules are skipped.
    BypassPermissions,
    /// Never ask: anything that would ask is denied.
    DontAsk,
}

impl PermissionMode {
    /// Canonical name as written in settings / environment variables.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::AcceptEdits => "acceptEdits",
            Self::Plan => "plan",
            Self::BypassPermissions => "bypassPermissions",
            Self::DontAsk => "dontAsk",
        }
    }
}

impl fmt::Display for PermissionMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for PermissionMode {
    type Err = String;

    /// Accepts the canonical names case-insensitively, in `camelCase` or `snake_case`
    /// (`acceptEdits`, `accept_edits`, `ACCEPTEDITS`, ...).
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let normalized: String = s
            .trim()
            .chars()
            .filter(|c| *c != '_' && *c != '-')
            .collect::<String>()
            .to_ascii_lowercase();
        match normalized.as_str() {
            "default" => Ok(Self::Default),
            "acceptedits" => Ok(Self::AcceptEdits),
            "plan" => Ok(Self::Plan),
            "bypasspermissions" => Ok(Self::BypassPermissions),
            "dontask" => Ok(Self::DontAsk),
            _ => Err(format!(
                "invalid permission mode {s:?} (expected one of default, acceptEdits, plan, \
                 bypassPermissions, dontAsk)"
            )),
        }
    }
}

impl serde::Serialize for PermissionMode {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> serde::Deserialize<'de> for PermissionMode {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let raw = <String as serde::Deserialize>::deserialize(deserializer)?;
        raw.parse().map_err(serde::de::Error::custom)
    }
}

/// Outcome of a permission evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PermissionDecision {
    /// The tool call may run.
    Allow,
    /// The tool call is rejected; the reason is sent back to the model.
    Deny(String),
    /// The call needs confirmation; handed to a [`PermissionPrompter`].
    Ask(String),
}

/// Rule lists from `permissions` in `settings.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(default)]
pub struct PermissionSettings {
    /// Rules that allow a call without asking.
    pub allow: Vec<String>,
    /// Rules that force a confirmation prompt (unless a deny rule matches first).
    pub ask: Vec<String>,
    /// Rules that always deny a call (takes precedence over everything else).
    pub deny: Vec<String>,
}

/// Tools whose permission subjects are filesystem paths.
const PATH_TOOLS: &[&str] = &["read", "write", "edit", "glob", "grep"];

fn is_path_tool(tool_name: &str) -> bool {
    PATH_TOOLS.contains(&tool_name)
}

fn is_search_tool(tool_name: &str) -> bool {
    matches!(tool_name, "glob" | "grep")
}

/// Whether a tool's `is_read_only` claim may be trusted for implicit mode fast-paths
/// (`plan` / `default` / `acceptEdits`). MCP tools self-report `annotations.readOnlyHint`
/// from the remote server, which is not trustworthy: a malicious/compromised server could
/// mark a destructive tool read-only and have it auto-allowed in plan mode. Explicit allow
/// rules and `bypassPermissions` still work via the earlier steps of `evaluate`.
fn trusted_read_only(tool_name: &str, tool: &dyn Tool, input: &Value) -> bool {
    if tool_name.starts_with(crate::mcp::tool::MCP_TOOL_PREFIX) {
        return false;
    }
    tool.is_read_only(input)
}

fn to_slash_string(path: &Path) -> String {
    let text = path.to_string_lossy();
    if cfg!(windows) { text.replace('\\', "/") } else { text.into_owned() }
}

fn normalize_slashes_input(raw: &str) -> String {
    if cfg!(windows) { raw.replace('\\', "/") } else { raw.to_string() }
}

/// Lexically normalize a path (`./` and `..` collapsed) without touching the filesystem.
fn lexical_normalize(path: &Path) -> PathBuf {
    let absolute = path.is_absolute();
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(out.components().next_back(), Some(Component::Normal(_))) {
                    out.pop();
                } else if !absolute {
                    out.push("..");
                }
            }
            Component::RootDir | Component::Prefix(_) | Component::Normal(_) => {
                out.push(component.as_os_str());
            }
        }
    }
    if out.as_os_str().is_empty() { PathBuf::from(".") } else { out }
}

/// Canonicalize `path`, or (when it does not exist yet) canonicalize the deepest existing
/// ancestor and re-append the remaining components lexically. This resolves symlinks in
/// existing parents so a write to `link/new.txt` is matched as its real target path.
fn canonicalize_best_effort(path: &Path) -> PathBuf {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map(|cwd| cwd.join(path))
            .unwrap_or_else(|_| path.to_path_buf())
    };
    if let Ok(canonical) = std::fs::canonicalize(&absolute) {
        return lexical_normalize(&canonical);
    }
    let mut current = absolute.clone();
    let mut suffix: Vec<OsString> = Vec::new();
    while let Some(name) = current.file_name().map(|name| name.to_os_string()) {
        suffix.push(name);
        if !current.pop() {
            break;
        }
        if let Ok(canonical) = std::fs::canonicalize(&current) {
            let mut resolved = canonical;
            for part in suffix.iter().rev() {
                resolved.push(part);
            }
            return lexical_normalize(&resolved);
        }
    }
    lexical_normalize(&absolute)
}

/// Normalize a model-supplied path for use as a permission subject (lexical only; relative
/// paths stay relative and are resolved against the tool context cwd by the checker).
pub(crate) fn normalize_permission_subject_path(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let text = normalize_slashes_input(trimmed);
    to_slash_string(&lexical_normalize(Path::new(&text)))
}

/// Resolve `raw` against `cwd` and canonicalize it (including symlinks) for permission matching.
pub(crate) fn canonical_permission_path(cwd: &Path, raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let text = normalize_slashes_input(trimmed);
    let path = Path::new(&text);
    let resolved = if path.is_absolute() {
        path.to_path_buf()
    } else {
        canonicalize_best_effort(cwd).join(path)
    };
    to_slash_string(&canonicalize_best_effort(&resolved))
}

/// Normalize a rule pattern for path matching. Relative patterns are resolved against `cwd`
/// (or left relative when `cwd` is `None`), and separators become `/`.
fn normalize_rule_pattern(pattern: &str, cwd: Option<&Path>) -> String {
    let text = normalize_slashes_input(pattern.trim());
    let path = Path::new(&text);
    let resolved = if path.is_absolute() {
        lexical_normalize(path)
    } else if let Some(cwd) = cwd {
        lexical_normalize(&canonicalize_best_effort(cwd).join(path))
    } else {
        lexical_normalize(path)
    };
    to_slash_string(&resolved)
}

fn compile_path_glob(pattern: &str) -> Option<GlobMatcher> {
    GlobBuilder::new(pattern).literal_separator(true).build().ok().map(|glob| glob.compile_matcher())
}

/// Map common CamelCase / alternative tool names used in permission rules to the actual
/// model-facing tool name (`Skill(name)` → `skill(name)`, `Bash(...)` → `bash(...)`, ...).
/// Wildcard tool names (`mcp__*`) and unknown names are left untouched — MCP tool names keep
/// the case of the configured server/tool (`mcp__GitHub__delete_repo`), so lowercasing them
/// would make exact deny/ask rules silently never match.
fn canonical_rule_tool_name(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.contains(['*', '?']) {
        return trimmed.to_string();
    }
    // The `mcp__` prefix itself is always lowercase on the tool side; only that prefix is
    // case-folded so `MCP__GitHub__tool` rules cannot miss because of the prefix.
    if trimmed
        .get(..5)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("mcp__"))
    {
        return format!("mcp__{}", &trimmed[5..]);
    }
    let lowered = trimmed.to_ascii_lowercase();
    let canonical = match lowered.as_str() {
        "skill" | "skilltool" => Some("skill"),
        "bash" | "shell" => Some("bash"),
        "read" | "readfile" => Some("read"),
        "write" | "writefile" => Some("write"),
        "edit" | "multiedit" => Some("edit"),
        "glob" => Some("glob"),
        "grep" => Some("grep"),
        "webfetch" | "web_fetch" | "webfetchtool" => Some("web_fetch"),
        "websearch" | "web_search" | "websearchtool" => Some("web_search"),
        "agent" | "task" => Some("agent"),
        _ => None,
    };
    canonical.map(str::to_string).unwrap_or_else(|| trimmed.to_string())
}

/// Normalize a rule pattern: Claude Code's `prefix:*` form (e.g. `Skill(commit:*)`,
/// `Bash(git add:*)`) is a prefix match, while this crate's glob syntax expresses it as
/// `prefix*`.
fn normalize_rule_pattern_syntax(_tool: &str, pattern: &str) -> String {
    if let Some(prefix) = pattern.strip_suffix(":*") {
        return format!("{prefix}*");
    }
    pattern.to_string()
}

/// One parsed permission rule (`tool` or `tool(pattern)`).
#[derive(Debug, Clone)]
pub struct PermissionRule {
    /// Rule text exactly as written in the settings (used in messages).
    pub raw: String,
    /// Canonical tool name the rule applies to (`*` = any tool).
    pub tool: String,
    /// Compiled glob for wildcard tool names (e.g. `mcp__*`).
    tool_matcher: Option<GlobMatcher>,
    /// Compiled glob matched against [`Tool::permission_subject`]; `None` = whole tool.
    /// Used for non-path tools (command strings etc., `*` may cross `/`).
    pattern: Option<GlobMatcher>,
    /// Original pattern text, used for path-aware matching (`literal_separator(true)` and
    /// cwd-relative normalization).
    pattern_text: Option<String>,
}

impl PermissionRule {
    /// Parse `tool` or `tool(pattern)`. The pattern is a glob (`*` matches any sequence,
    /// including `/`).
    pub fn parse(raw: &str) -> Result<Self, String> {
        let text = raw.trim();
        if text.is_empty() {
            return Err("empty permission rule".to_string());
        }
        let (tool, pattern) = match text.find('(') {
            Some(open) if text.ends_with(')') && open > 0 => {
                (&text[..open], Some(&text[open + 1..text.len() - 1]))
            }
            Some(_) => {
                return Err(format!(
                    "invalid permission rule {raw:?} (expected `tool` or `tool(pattern)`)"
                ));
            }
            None => (text, None),
        };
        let tool_raw = tool.trim();
        if tool_raw.is_empty() {
            return Err(format!("invalid permission rule {raw:?}: missing tool name"));
        }
        let tool = canonical_rule_tool_name(tool_raw);
        let tool_matcher = if tool.contains(['*', '?']) {
            Some(
                GlobBuilder::new(&tool)
                    .literal_separator(false)
                    .build()
                    .map_err(|e| format!("invalid tool name in permission rule {raw:?}: {e}"))?
                    .compile_matcher(),
            )
        } else {
            None
        };
        let (pattern, pattern_text) = match pattern {
            Some(pattern) => {
                let normalized = normalize_rule_pattern_syntax(&tool, pattern);
                let compiled = GlobBuilder::new(&normalized)
                    .literal_separator(false)
                    .build()
                    .map_err(|e| format!("invalid pattern in permission rule {raw:?}: {e}"))?
                    .compile_matcher();
                (Some(compiled), Some(normalized))
            }
            None => (None, None),
        };
        Ok(Self {
            raw: text.to_string(),
            tool,
            tool_matcher,
            pattern,
            pattern_text,
        })
    }

    fn tool_matches(&self, tool_name: &str) -> bool {
        match &self.tool_matcher {
            Some(matcher) => matcher.is_match(tool_name),
            None => self.tool == "*" || self.tool == tool_name,
        }
    }

    fn has_pattern(&self) -> bool {
        self.pattern_text.is_some()
    }

    /// Whether this rule matches a call to `tool_name` with the given subject.
    pub fn matches(&self, tool_name: &str, subject: Option<&str>) -> bool {
        if !self.tool_matches(tool_name) {
            return false;
        }
        match &self.pattern {
            None => true,
            // A `tool(pattern)` rule never matches a tool without a subject.
            Some(matcher) => subject.is_some_and(|subject| {
                if is_path_tool(tool_name) {
                    self.matches_path_candidate(subject, None)
                } else {
                    matcher.is_match(subject)
                }
            }),
        }
    }

    fn matches_raw_pattern(&self, subject: &str) -> bool {
        self.pattern.as_ref().is_some_and(|matcher| matcher.is_match(subject))
    }

    /// Match a normalized path subject against this rule's path glob.
    fn matches_path_candidate(&self, subject: &str, cwd: Option<&Path>) -> bool {
        let Some(pattern) = self.pattern_text.as_deref() else {
            return true;
        };
        let subject_norm = normalize_permission_subject_path(subject);
        let pattern_norm = normalize_rule_pattern(pattern, cwd);
        compile_path_glob(&pattern_norm)
            .is_some_and(|matcher| matcher.is_match(&subject_norm))
    }
}

/// Extra context for an `Ask` decision: which tool asked, why, and a short summary of the
/// tool input shown to the user (or approval UI) deciding it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PermissionRequest {
    /// Name of the tool requesting permission.
    pub tool_name: String,
    /// Human-readable reason the call needs confirmation (rule, tool-level ask, or mode).
    pub reason: String,
    /// Bounded single-line summary of the tool input (compact JSON, truncated).
    pub summary: String,
    /// Key used for session-level ("allow for this session") approvals: the tool name plus
    /// the normalized permission subject when the call has one (for example
    /// `bash:git status` or `write:/repo/src/lib.rs`), otherwise just the tool name.
    ///
    /// Requests raised by the dangerous-operation gate carry the risk level and a narrow
    /// `<category>:<target>` scope instead (see [`risk_session_key`]), so one approval never
    /// unlocks a whole class of commands.
    pub session_key: String,
    /// Request id generated by the dangerous-operation gate for this interception; `Some`
    /// only for gate-raised requests. `None` for rule/tool/mode approvals.
    pub risk_request_id: Option<String>,
}

/// Prefix of session keys raised by the dangerous-operation gate.
pub const RISK_SESSION_KEY_PREFIX: &str = "risk:";

/// Whether a risk hit may be remembered under "allow for this session". Only concrete,
/// fully-determined operations qualify: targets with variables, globs or unresolved paths
/// (and commands that use shell variables/globs anywhere) never offer session allow.
fn risk_session_allow_eligible(
    tool_name: &str,
    hit: &crate::tools::risk::RiskHit,
    input: &serde_json::Value,
) -> bool {
    fn uncertain(s: &str) -> bool {
        s.contains(['$', '`', '*', '?', '{', '}', '[', ']', '~'])
    }
    let target = hit.target.trim();
    if target.is_empty() && hit.category == crate::tools::risk::RiskCategory::Delete {
        return false;
    }
    if uncertain(target) {
        return false;
    }
    if let Some(command) = input.get("command").and_then(serde_json::Value::as_str)
        && uncertain(command)
    {
        return false;
    }
    if matches!(tool_name, "write" | "edit")
        && let Some(path) = input.get("file_path").and_then(serde_json::Value::as_str)
        && uncertain(path)
    {
        return false;
    }
    true
}

/// Session key for a dangerous-operation gate hit:
/// `risk:<tool_name>:<level>:<category>:<discriminator>`.
///
/// The key identifies one exact operation: the tool, risk level/category, the effective
/// project directory, the concrete target and a digest of the exact tool input. Changing the
/// directory, target path, command flags or any other input produces a different key.
/// Hits whose target has variables/globs or cannot be determined return an empty key, which
/// means "do not offer session-level allow" (the broker ignores empty keys).
pub fn risk_session_key(
    tool_name: &str,
    level: crate::tools::risk::RiskLevel,
    hit: &crate::tools::risk::RiskHit,
    input: &serde_json::Value,
    cwd: &Path,
) -> String {
    if !risk_session_allow_eligible(tool_name, hit, input) {
        return String::new();
    }
    let cwd_key = std::fs::canonicalize(cwd).unwrap_or_else(|_| cwd.to_path_buf());
    let cwd_text = cwd_key.to_string_lossy().replace('\\', "/");
    let target = redact_inline_secrets(hit.target.trim());
    let serialized = if tool_name == "bash" {
        input
            .get("command")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
            .to_string()
    } else {
        serde_json::to_string(input).unwrap_or_default()
    };
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    std::hash::Hash::hash(&tool_name, &mut hasher);
    std::hash::Hash::hash(&level.as_str(), &mut hasher);
    std::hash::Hash::hash(&hit.category.as_str(), &mut hasher);
    std::hash::Hash::hash(&cwd_text, &mut hasher);
    std::hash::Hash::hash(&target, &mut hasher);
    std::hash::Hash::hash(&serialized, &mut hasher);
    let digest = std::hash::Hasher::finish(&hasher);
    let discriminator = if target.is_empty() {
        format!("#{digest:016x}")
    } else {
        format!("{}:{digest:016x}", truncate_chars(&target, 60))
    };
    format!(
        "{RISK_SESSION_KEY_PREFIX}{tool_name}:{}:{}:{discriminator}",
        level.as_str(),
        hit.category.as_str(),
    )
}

fn format_risk_hit(hit: &crate::tools::risk::RiskHit) -> String {
    let target = hit.target.trim();
    if target.is_empty() {
        hit.reason.clone()
    } else {
        format!("{}，目标：{}", hit.reason, target)
    }
}

/// Whether `key` was produced by the dangerous-operation gate.
pub fn is_risk_session_key(key: &str) -> bool {
    key.starts_with(RISK_SESSION_KEY_PREFIX)
}

/// Maximum characters kept in [`PermissionRequest::summary`].
const MAX_PERMISSION_SUMMARY_CHARS: usize = 240;

fn truncate_chars(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.to_string();
    }
    let mut truncated: String = text.chars().take(max_chars).collect();
    truncated.push('…');
    truncated
}

/// Replacement text substituted for redacted credentials/secrets in approval summaries and keys.
pub const REDACTED_PLACEHOLDER: &str = "***";

static INLINE_SECRET_RES: LazyLock<[Regex; 5]> = LazyLock::new(|| {
    [
        // KEY=value / KEY: value style env or flag assignments (PASSWORD=..., PASS_WORD=..., API_KEY: ...).
        Regex::new(r#"(?i)\b([A-Z0-9_]*(?:PASS[_-]?WORD|PASSWD|TOKEN|SECRET|API_?KEY|PRIVATE_?KEY|CREDENTIAL)[A-Z0-9_]*\s*[=:]\s*)("[^"\n]*"|'[^'\n]*'|[^\s;&|]+)"#)
            .expect("valid inline secret regex"),
        // Authorization header (`Authorization: Bearer <token>` or `Authorization=<token>`).
        Regex::new(r#"(?i)\b(authorization\s*[=:]\s*(?:"|')?(?:(?:bearer|basic|token)\s+)?)[^"'\s;&|,]+"#)
            .expect("valid authorization header regex"),
        // Standalone Bearer tokens in headers/CLI args.
        Regex::new(r"(?i)\b(bearer\s+)[A-Za-z0-9._~+/=-]{8,}")
            .expect("valid bearer token regex"),
        // URL userinfo passwords (`https://user:pass@host`).
        Regex::new(r"([a-zA-Z][a-zA-Z0-9+.-]*://[^:/\s@]+:)[^@\s/]+(@)")
            .expect("valid url userinfo regex"),
        // CLI flags with separate values (`--password foo`, `-p secret` is too ambiguous: long flags only).
        Regex::new(r"(?i)(--(?:password|passwd|token|secret|api-key|apikey|private-key)(?:=|\s+))[^\s;&|]+")
            .expect("valid long secret flag regex"),
    ]
});

/// Mask common inline credential patterns (`PASSWORD=...`, `Authorization: Bearer ...`,
/// URL userinfo, `--token ...`) inside free-form strings such as shell commands.
pub fn redact_inline_secrets(text: &str) -> String {
    // Per-pattern replacement templates (keeps the matched key/header prefix; patterns 0,1,2,4
    // have one prefix capture group, pattern 3 keeps prefix + trailing `@`).
    let templates = ["${1}***", "${1}***", "${1}***", "${1}***${2}", "${1}***"];
    let mut out = text.to_string();
    for (re, tpl) in INLINE_SECRET_RES.iter().zip(templates.iter()) {
        if re.is_match(&out) {
            out = re.replace_all(&out, *tpl).into_owned();
        }
    }
    out
}

fn is_sensitive_json_key(key: &str) -> bool {
    let lower = key.trim().to_ascii_lowercase();
    let compact: String = lower.chars().filter(|ch| ch.is_ascii_alphanumeric()).collect();
    compact.contains("password")
        || compact.contains("passwd")
        || compact.contains("secret")
        || compact.contains("token")
        || compact.contains("apikey")
        || compact.contains("privatekey")
        || compact.contains("credential")
        || compact == "authorization"
        || compact == "cookie"
        || compact == "setcookie"
}

fn redact_json_value(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut out = serde_json::Map::with_capacity(map.len());
            for (key, val) in map {
                if is_sensitive_json_key(key) {
                    out.insert(key.clone(), Value::String(REDACTED_PLACEHOLDER.to_string()));
                } else {
                    out.insert(key.clone(), redact_json_value(val));
                }
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(redact_json_value).collect()),
        Value::String(text) => Value::String(redact_inline_secrets(text)),
        other => other.clone(),
    }
}

/// Compact, single-line, bounded summary of a tool's input for approval prompts and events.
/// Sensitive JSON fields and inline credentials are masked before truncation.
pub fn summarize_tool_input(input: &Value) -> String {
    let redacted = redact_json_value(input);
    let compact = serde_json::to_string(&redacted).unwrap_or_else(|_| "null".to_string());
    truncate_chars(&compact, MAX_PERMISSION_SUMMARY_CHARS)
}

/// Result of evaluating rules and mode without consulting a prompter.
///
/// Every `Ask` path in [`PermissionChecker::evaluate_request`] returns immediately, so the
/// async execution pipeline can await [`PermissionPrompter::decide_async`] without blocking a
/// Tokio worker thread.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PermissionEvaluation {
    /// The call may run.
    Allow,
    /// The call is rejected; the reason is sent back to the model.
    Deny(String),
    /// The call needs confirmation; ask the prompter (or deny in `dontAsk` mode, which is
    /// already folded into `Deny` by the checker).
    Ask(PermissionRequest),
}

/// Decides `Ask` permission decisions. The default [`DenyPrompter`] rejects them
/// (non-interactive / fail-closed); interactive Web / CLI prompters wait for the user.
pub trait PermissionPrompter: Send + Sync + 'static {
    /// Resolve `decision`. `Ask` decisions are normally turned into `Allow` or `Deny`;
    /// non-`Ask` decisions should be returned unchanged.
    fn decide(&self, tool_name: &str, decision: PermissionDecision) -> PermissionDecision;

    /// Request-aware synchronous variant (carries the reason, input summary and session key).
    /// Prompters that remember session-level allow keys MUST override this method and check
    /// `request.session_key` (not `tool_name`), because session keys look like `bash:git status`.
    /// Defaults to [`PermissionPrompter::decide`].
    fn decide_request(&self, request: PermissionRequest) -> PermissionDecision {
        self.decide(&request.tool_name, PermissionDecision::Ask(request.reason))
    }

    /// Request-aware asynchronous variant used by the async tool execution pipeline.
    ///
    /// The default implementation runs [`PermissionPrompter::decide_request`] on Tokio's
    /// blocking thread pool, so a synchronous prompter (for example one reading stdin) never
    /// blocks an async worker and works on both `current_thread` and multi-thread runtimes.
    /// Prompters that wait asynchronously (the Web approval broker) override this method.
    fn decide_async(
        self: Arc<Self>,
        request: PermissionRequest,
    ) -> Pin<Box<dyn Future<Output = PermissionDecision> + Send>> {
        let tool_name = request.tool_name.clone();
        Box::pin(async move {
            match tokio::task::spawn_blocking(move || self.decide_request(request)).await {
                Ok(decision) => decision,
                Err(_) => PermissionDecision::Deny(format!(
                    "permission required for {tool_name}; denied (permission prompter failed)"
                )),
            }
        })
    }
}

/// Default prompter for non-interactive runs: every `Ask` becomes a `Deny`.
#[derive(Debug, Default, Clone, Copy)]
pub struct DenyPrompter;

impl PermissionPrompter for DenyPrompter {
    fn decide(&self, tool_name: &str, decision: PermissionDecision) -> PermissionDecision {
        match decision {
            PermissionDecision::Ask(_) => PermissionDecision::Deny(format!(
                "permission required for {tool_name}; denied (non-interactive)"
            )),
            other => other,
        }
    }
}

// ---------------------------------------------------------------------------
// User approval broker (P1-1)
// ---------------------------------------------------------------------------

/// Default number of seconds a pending approval request waits before being denied.
pub const DEFAULT_APPROVAL_TIMEOUT_SECS: u64 = 120;
/// Environment variable overriding the approval timeout (seconds, must be > 0).
pub const APPROVAL_TIMEOUT_ENV: &str = "OXSY_APPROVAL_TIMEOUT_SECS";
/// Maximum number of resolved/expired request ids remembered so a late resolution attempt
/// answers `409` (already resolved/expired) instead of `404` (unknown).
const MAX_FINISHED_APPROVALS: usize = 1024;
/// Maximum number of session-allow keys kept per session (LRU eviction beyond this).
pub const MAX_SESSION_ALLOW_KEYS_PER_SESSION: usize = 256;
/// Maximum number of distinct sessions with remembered allow keys (LRU eviction of whole
/// sessions beyond this, in addition to `clear_session` on session deletion).
pub const MAX_SESSION_ALLOW_SESSIONS: usize = 512;
/// Maximum characters kept in one stored session-allow key.
const MAX_SESSION_ALLOW_KEY_CHARS: usize = 160;

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| u64::try_from(duration.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

fn sanitize_stored_session_key(key: &str) -> String {
    truncate_chars(&redact_inline_secrets(key.trim()), MAX_SESSION_ALLOW_KEY_CHARS)
}

/// Timeout used for new approval requests: `OXSY_APPROVAL_TIMEOUT_SECS` when set to a
/// positive integer, otherwise [`DEFAULT_APPROVAL_TIMEOUT_SECS`] (120 seconds).
pub fn approval_timeout_from_env() -> Duration {
    std::env::var(APPROVAL_TIMEOUT_ENV)
        .ok()
        .and_then(|raw| raw.trim().parse::<u64>().ok())
        .filter(|secs| *secs > 0)
        .map(Duration::from_secs)
        .unwrap_or_else(|| Duration::from_secs(DEFAULT_APPROVAL_TIMEOUT_SECS))
}

/// User decision for one pending permission request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalDecision {
    /// Allow this one call.
    Allow,
    /// Allow this call and remember its session key for the rest of the session.
    AllowSession,
    /// Reject the call.
    Deny,
}

impl ApprovalDecision {
    /// Canonical API/event string (`allow` / `allow_session` / `deny`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::AllowSession => "allow_session",
            Self::Deny => "deny",
        }
    }

    /// Parse the canonical API decision string (`allow` / `allow_session` / `deny`).
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "allow" => Some(Self::Allow),
            "allow_session" => Some(Self::AllowSession),
            "deny" => Some(Self::Deny),
            _ => None,
        }
    }
}

/// Error returned by [`ApprovalBroker::resolve`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalResolveError {
    /// No pending or remembered request matches this session + request id (`404`).
    NotFound,
    /// The request existed but already timed out, was cancelled, or was resolved (`409`).
    ExpiredOrResolved,
}

/// A resolved approval returned to the HTTP layer (for logging / response bodies).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedApproval {
    pub request: PermissionRequest,
    pub decision: ApprovalDecision,
}

struct PendingApprovalEntry {
    session_id: String,
    request: PermissionRequest,
    /// Epoch milliseconds after which the pending request times out (fixed at registration).
    expires_at_ms: u64,
    async_tx: Option<tokio::sync::oneshot::Sender<ApprovalDecision>>,
    blocking_tx: Option<std::sync::mpsc::SyncSender<ApprovalDecision>>,
}

/// Snapshot of one still-pending approval request for HTTP snapshot endpoints
/// (`GET /api/sessions/{id}` `pending_approvals`). Never carries session-allow state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingApprovalSnapshot {
    pub request_id: String,
    pub session_id: String,
    pub tool_name: String,
    pub reason: String,
    pub summary: String,
    pub expires_at_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FinishedOutcome {
    Resolved,
    Expired,
    Cancelled,
}

#[derive(Default)]
struct SessionAllowSet {
    keys: HashSet<String>,
    /// Most recently used keys at the back.
    order: VecDeque<String>,
}

#[derive(Default)]
struct BrokerInner {
    pending: HashMap<String, PendingApprovalEntry>,
    /// request_id -> (session_id, outcome) for recently finished requests.
    finished: HashMap<String, (String, FinishedOutcome)>,
    finished_order: VecDeque<String>,
    /// session_id -> bounded LRU set of allowed `PermissionRequest::session_key`s.
    session_allows: HashMap<String, SessionAllowSet>,
    /// session_ids with non-empty `session_allows`, most recently touched at the back.
    session_allow_order: VecDeque<String>,
}

impl BrokerInner {
    fn record_finished(&mut self, request_id: &str, session_id: &str, outcome: FinishedOutcome) {
        if self
            .finished
            .insert(request_id.to_string(), (session_id.to_string(), outcome))
            .is_none()
        {
            self.finished_order.push_back(request_id.to_string());
        }
        while self.finished_order.len() > MAX_FINISHED_APPROVALS {
            if let Some(oldest) = self.finished_order.pop_front() {
                self.finished.remove(&oldest);
            }
        }
    }

    fn touch_session_allow_order(&mut self, session_id: &str) {
        if let Some(pos) = self.session_allow_order.iter().position(|id| id == session_id) {
            self.session_allow_order.remove(pos);
        }
        self.session_allow_order.push_back(session_id.to_string());
    }

    fn insert_session_allow(&mut self, session_id: &str, key: &str) {
        let key = sanitize_stored_session_key(key);
        if key.is_empty() {
            return;
        }
        if !self.session_allows.contains_key(session_id) {
            while self.session_allows.len() >= MAX_SESSION_ALLOW_SESSIONS {
                let Some(oldest_session) = self.session_allow_order.pop_front() else {
                    break;
                };
                self.session_allows.remove(&oldest_session);
            }
            self.session_allows.insert(session_id.to_string(), SessionAllowSet::default());
        }
        self.touch_session_allow_order(session_id);
        let entry = self
            .session_allows
            .get_mut(session_id)
            .expect("session allow entry inserted above");
        if let Some(pos) = entry.order.iter().position(|existing| existing == &key) {
            entry.order.remove(pos);
        }
        entry.keys.insert(key.clone());
        entry.order.push_back(key);
        while entry.order.len() > MAX_SESSION_ALLOW_KEYS_PER_SESSION {
            if let Some(oldest) = entry.order.pop_front() {
                entry.keys.remove(&oldest);
            }
        }
    }

    fn session_allow_contains(&mut self, session_id: &str, key: &str) -> bool {
        if !self
            .session_allows
            .get(session_id)
            .is_some_and(|entry| entry.keys.contains(key))
        {
            return false;
        }
        self.touch_session_allow_order(session_id);
        if let Some(entry) = self.session_allows.get_mut(session_id)
            && let Some(pos) = entry.order.iter().position(|existing| existing == key)
        {
            let key_owned = entry.order.remove(pos).expect("position checked above");
            entry.order.push_back(key_owned);
        }
        true
    }

    fn remove_session_allows(&mut self, session_id: &str) {
        self.session_allows.remove(session_id);
        if let Some(pos) = self.session_allow_order.iter().position(|id| id == session_id) {
            self.session_allow_order.remove(pos);
        }
    }
}

/// Async waiter returned by [`ApprovalBroker::register`].
pub struct ApprovalHandle {
    request_id: String,
    session_id: String,
    expires_at_ms: u64,
    receiver: tokio::sync::oneshot::Receiver<ApprovalDecision>,
}

impl ApprovalHandle {
    /// Broker-assigned identifier echoed in SSE events and the HTTP resolution request.
    pub fn request_id(&self) -> &str {
        &self.request_id
    }

    /// Session this request belongs to.
    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    /// Fixed epoch-millisecond timeout timestamp (matches `pending_requests` snapshots).
    pub fn expires_at_ms(&self) -> u64 {
        self.expires_at_ms
    }

    /// Wait for the decision. Returns `None` when the sender was dropped (for example the
    /// request expired or its session was deleted before a decision was delivered).
    pub async fn recv(&mut self) -> Option<ApprovalDecision> {
        (&mut self.receiver).await.ok()
    }

    /// Non-blocking receive of an already delivered decision.
    pub fn try_recv(&mut self) -> Option<ApprovalDecision> {
        self.receiver.try_recv().ok()
    }
}

/// Blocking waiter returned by [`ApprovalBroker::register_blocking`] for non-async callers.
pub struct BlockingApprovalHandle {
    request_id: String,
    session_id: String,
    receiver: std::sync::mpsc::Receiver<ApprovalDecision>,
}

impl BlockingApprovalHandle {
    pub fn request_id(&self) -> &str {
        &self.request_id
    }

    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    /// Block until a decision is delivered or `timeout` elapses.
    pub fn recv_timeout(
        self,
        timeout: Duration,
    ) -> Result<ApprovalDecision, std::sync::mpsc::RecvTimeoutError> {
        self.receiver.recv_timeout(timeout)
    }

    /// Block until a decision is delivered.
    pub fn recv(self) -> Result<ApprovalDecision, std::sync::mpsc::RecvError> {
        self.receiver.recv()
    }
}

/// Tracks pending user approval requests per session, delivers decisions to waiters, and
/// remembers session-level allow keys ("allow for this session").
///
/// The broker is transport-agnostic: the Web layer publishes `permission_request` SSE events
/// and resolves via `POST /api/sessions/{id}/permission`; other frontends can use the same
/// async or blocking handles. Requests that are never resolved expire after the configured
/// timeout (default 120s) and are denied by the waiter.
pub struct ApprovalBroker {
    timeout: Duration,
    inner: Mutex<BrokerInner>,
}

impl Default for ApprovalBroker {
    fn default() -> Self {
        Self::new(Duration::from_secs(DEFAULT_APPROVAL_TIMEOUT_SECS))
    }
}

impl ApprovalBroker {
    /// Create a broker whose waiters expire unapproved requests after `timeout` (zero falls
    /// back to the 120s default).
    pub fn new(timeout: Duration) -> Self {
        let timeout = if timeout.is_zero() {
            Duration::from_secs(DEFAULT_APPROVAL_TIMEOUT_SECS)
        } else {
            timeout
        };
        Self { timeout, inner: Mutex::new(BrokerInner::default()) }
    }

    /// Default approval timeout for this broker.
    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    fn lock(&self) -> MutexGuard<'_, BrokerInner> {
        self.inner.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Register a pending request and return an async handle bound to `session_id`.
    pub fn register(&self, session_id: &str, request: PermissionRequest) -> ApprovalHandle {
        let request_id = uuid::Uuid::new_v4().to_string();
        let (tx, rx) = tokio::sync::oneshot::channel();
        let expires_at_ms = now_unix_ms()
            .saturating_add(u64::try_from(self.timeout.as_millis()).unwrap_or(u64::MAX));
        let mut inner = self.lock();
        inner.pending.insert(
            request_id.clone(),
            PendingApprovalEntry {
                session_id: session_id.to_string(),
                request,
                expires_at_ms,
                async_tx: Some(tx),
                blocking_tx: None,
            },
        );
        ApprovalHandle {
            request_id,
            session_id: session_id.to_string(),
            expires_at_ms,
            receiver: rx,
        }
    }

    /// Register a pending request and return a blocking handle bound to `session_id`.
    pub fn register_blocking(
        &self,
        session_id: &str,
        request: PermissionRequest,
    ) -> BlockingApprovalHandle {
        let request_id = uuid::Uuid::new_v4().to_string();
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        let expires_at_ms = now_unix_ms()
            .saturating_add(u64::try_from(self.timeout.as_millis()).unwrap_or(u64::MAX));
        let mut inner = self.lock();
        inner.pending.insert(
            request_id.clone(),
            PendingApprovalEntry {
                session_id: session_id.to_string(),
                request,
                expires_at_ms,
                async_tx: None,
                blocking_tx: Some(tx),
            },
        );
        BlockingApprovalHandle {
            request_id,
            session_id: session_id.to_string(),
            receiver: rx,
        }
    }

    /// Resolve a pending request for `session_id`. `allow_session` also records the request's
    /// `session_key` in the session allow set. Unknown ids (or ids belonging to another
    /// session) return [`ApprovalResolveError::NotFound`]; already resolved/expired/cancelled
    /// ids return [`ApprovalResolveError::ExpiredOrResolved`].
    pub fn resolve(
        &self,
        session_id: &str,
        request_id: &str,
        decision: ApprovalDecision,
    ) -> Result<ResolvedApproval, ApprovalResolveError> {
        let mut inner = self.lock();
        let Some(entry) = inner.pending.get(request_id) else {
            return Err(match inner.finished.get(request_id) {
                Some((finished_session, _)) if finished_session == session_id => {
                    ApprovalResolveError::ExpiredOrResolved
                }
                _ => ApprovalResolveError::NotFound,
            });
        };
        if entry.session_id != session_id {
            return Err(ApprovalResolveError::NotFound);
        }
        let entry = inner
            .pending
            .remove(request_id)
            .expect("pending entry checked above");
        if decision == ApprovalDecision::AllowSession {
            inner.insert_session_allow(session_id, &entry.request.session_key);
        }
        if let Some(tx) = entry.async_tx {
            let _ = tx.send(decision);
        }
        if let Some(tx) = entry.blocking_tx {
            let _ = tx.send(decision);
        }
        let request = entry.request;
        inner.record_finished(request_id, session_id, FinishedOutcome::Resolved);
        Ok(ResolvedApproval { request, decision })
    }

    /// Retire a still-pending request as expired (used by a waiter after its timeout or
    /// cancellation). Returns `true` when this call expired the request; `false` when it was
    /// already resolved/cancelled (the decision is already in the waiter's channel).
    pub fn expire(&self, session_id: &str, request_id: &str) -> bool {
        let mut inner = self.lock();
        let Some(entry) = inner.pending.get(request_id) else {
            return false;
        };
        if entry.session_id != session_id {
            return false;
        }
        let entry = inner
            .pending
            .remove(request_id)
            .expect("pending entry checked above");
        // Dropping the senders wakes waiters with a closed-channel result.
        drop(entry.async_tx);
        drop(entry.blocking_tx);
        inner.record_finished(request_id, session_id, FinishedOutcome::Expired);
        true
    }

    /// Deny every pending request belonging to `session_id` (session abort / deletion).
    /// Returns the request ids that were cancelled.
    pub fn cancel_session(&self, session_id: &str) -> Vec<String> {
        let mut inner = self.lock();
        let ids: Vec<String> = inner
            .pending
            .iter()
            .filter(|(_, entry)| entry.session_id == session_id)
            .map(|(id, _)| id.clone())
            .collect();
        for id in &ids {
            if let Some(entry) = inner.pending.remove(id) {
                if let Some(tx) = entry.async_tx {
                    let _ = tx.send(ApprovalDecision::Deny);
                }
                if let Some(tx) = entry.blocking_tx {
                    let _ = tx.send(ApprovalDecision::Deny);
                }
                inner.record_finished(id, session_id, FinishedOutcome::Cancelled);
            }
        }
        ids
    }

    /// Whether `key` was allowed for the rest of the session via `allow_session`.
    pub fn session_allowed(&self, session_id: &str, key: &str) -> bool {
        self.lock().session_allow_contains(session_id, key)
    }

    /// Remember a session-level allow key (used by `allow_session` resolution and tests).
    /// Stored keys are redacted of inline credentials and bounded by per-session/global LRU.
    pub fn allow_session_key(&self, session_id: &str, key: &str) {
        self.lock().insert_session_allow(session_id, key);
    }

    /// Forget all session-level allow keys of `session_id` (session deletion).
    pub fn clear_session(&self, session_id: &str) {
        self.lock().remove_session_allows(session_id);
    }

    /// Snapshot every still-pending request for `session_id` (sorted by `request_id`).
    pub fn pending_requests(&self, session_id: &str) -> Vec<PendingApprovalSnapshot> {
        let inner = self.lock();
        let mut items: Vec<PendingApprovalSnapshot> = inner
            .pending
            .iter()
            .filter(|(_, entry)| entry.session_id == session_id)
            .map(|(request_id, entry)| PendingApprovalSnapshot {
                request_id: request_id.clone(),
                session_id: entry.session_id.clone(),
                tool_name: entry.request.tool_name.clone(),
                reason: entry.request.reason.clone(),
                summary: entry.request.summary.clone(),
                expires_at_ms: entry.expires_at_ms,
            })
            .collect();
        items.sort_by(|a, b| a.request_id.cmp(&b.request_id));
        items
    }

    /// Number of currently pending requests (optionally restricted to `session_id`).
    pub fn pending_count(&self, session_id: Option<&str>) -> usize {
        let inner = self.lock();
        match session_id {
            Some(session_id) => {
                inner.pending.values().filter(|entry| entry.session_id == session_id).count()
            }
            None => inner.pending.len(),
        }
    }

    /// Pending request ids for `session_id`, sorted for deterministic callers/tests.
    pub fn pending_ids(&self, session_id: &str) -> Vec<String> {
        let inner = self.lock();
        let mut ids: Vec<String> = inner
            .pending
            .iter()
            .filter(|(_, entry)| entry.session_id == session_id)
            .map(|(id, _)| id.clone())
            .collect();
        ids.sort();
        ids
    }
}

/// Rules + mode. One instance lives in [`crate::core::AgentContext`] and is consulted for
/// every tool call by the execution pipeline. Engagement mode (SRC non-destructive red line,
/// BUG-32) is read from the call's [`ToolContext`] (`tool_ctx.engagement_mode()`) so the same
/// checker serves every session/subagent without carrying mutable session state.
#[derive(Debug, Clone)]
pub struct PermissionChecker {
    mode: PermissionMode,
    allow: Vec<PermissionRule>,
    ask: Vec<PermissionRule>,
    deny: Vec<PermissionRule>,
    /// Runtime allow rules added by an inline skill's `allowed-tools` frontmatter (kept
    /// alongside the static allow list; deny/ask rules still win).
    dynamic_allow: std::sync::Arc<std::sync::RwLock<Vec<PermissionRule>>>,
    /// Dangerous-operation gate configuration (step 2c). Defaults to enabled at
    /// `high_and_medium`; `Config` overrides it from settings / environment.
    risk_gate: crate::tools::risk::RiskGateSettings,
}

/// Process-wide default dangerous-operation gate configuration. Written by
/// [`Config::resolve`](crate::config::Config::resolve) (settings layers + environment) and read
/// by [`PermissionChecker::new`] so every checker built from a `Config` — including the ones
/// constructed in `AgentContext::from_config` and the Web hot-reload path — honours it without
/// each call site having to thread the settings through. Tests can pin a value with
/// [`set_default_risk_gate`] or pass one explicitly via [`PermissionChecker::with_risk_gate`].
#[cfg(not(test))]
static DEFAULT_RISK_GATE: LazyLock<std::sync::RwLock<Option<crate::tools::risk::RiskGateSettings>>> =
    LazyLock::new(|| std::sync::RwLock::new(None));

// In unit-test builds each libtest worker thread gets its own slot so `Config::resolve` and
// `PUT /api/config` in one test cannot clobber `default_risk_gate()` read by a parallel test.
// Tests set `risk_gate` either explicitly via `PermissionChecker::with_risk_gate` or within one
// test thread (current_thread runtime); `test_support::DefaultRiskGateResetGuard` clears the
// thread's slot on drop so reused worker threads always return to pristine defaults.
#[cfg(test)]
thread_local! {
    static TEST_DEFAULT_RISK_GATE: std::cell::RefCell<Option<crate::tools::risk::RiskGateSettings>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
pub(crate) mod test_support {
    /// Clears the current test thread's default risk-gate override on creation and on drop,
    /// so reused libtest worker threads never start from a slot left by an earlier test.
    pub(crate) struct DefaultRiskGateResetGuard;

    impl DefaultRiskGateResetGuard {
        pub(crate) fn new() -> Self {
            super::TEST_DEFAULT_RISK_GATE.with(|slot| *slot.borrow_mut() = None);
            Self
        }
    }

    impl Drop for DefaultRiskGateResetGuard {
        fn drop(&mut self) {
            super::TEST_DEFAULT_RISK_GATE.with(|slot| *slot.borrow_mut() = None);
        }
    }
}

/// Install the process-wide default gate configuration (used by `Config::resolve`).
pub fn set_default_risk_gate(settings: crate::tools::risk::RiskGateSettings) {
    #[cfg(not(test))]
    {
        *DEFAULT_RISK_GATE
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(settings);
    }
    #[cfg(test)]
    {
        TEST_DEFAULT_RISK_GATE.with(|slot| *slot.borrow_mut() = Some(settings));
    }
}

/// Current process-wide default gate configuration (defaults when none was installed).
pub fn default_risk_gate() -> crate::tools::risk::RiskGateSettings {
    #[cfg(not(test))]
    {
        DEFAULT_RISK_GATE
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
            .unwrap_or_default()
    }
    #[cfg(test)]
    {
        TEST_DEFAULT_RISK_GATE
            .with(|slot| slot.borrow().clone())
            .unwrap_or_default()
    }
}

impl PermissionChecker {
    /// Build a checker from a mode and the merged rule lists. Invalid rules are logged and
    /// ignored so a typo never silently widens permissions. The dangerous-operation gate uses
    /// the process-wide default installed by `Config::resolve` (enabled, `high_and_medium`
    /// when no configuration was loaded).
    pub fn new(mode: PermissionMode, settings: &PermissionSettings) -> Self {
        Self {
            mode,
            allow: parse_rules(&settings.allow),
            ask: parse_rules(&settings.ask),
            deny: parse_rules(&settings.deny),
            dynamic_allow: std::sync::Arc::new(std::sync::RwLock::new(Vec::new())),
            risk_gate: default_risk_gate(),
        }
    }

    /// Build a checker with an explicit dangerous-operation gate configuration
    /// (from `Config`). Equals [`Self::new`] when `risk_gate` is `None`.
    pub fn with_risk_gate(
        mode: PermissionMode,
        settings: &PermissionSettings,
        risk_gate: Option<crate::tools::risk::RiskGateSettings>,
    ) -> Self {
        let mut checker = Self::new(mode, settings);
        if let Some(risk_gate) = risk_gate {
            checker.risk_gate = risk_gate;
        }
        checker
    }

    /// The dangerous-operation gate configuration in effect.
    pub fn risk_gate(&self) -> &crate::tools::risk::RiskGateSettings {
        &self.risk_gate
    }

    /// The mode used for calls that no rule decides.
    pub fn mode(&self) -> PermissionMode {
        self.mode
    }

    /// Whether an explicit allow rule (static settings or runtime/dynamic rules) matches this
    /// call, independent of permission mode and the SRC/risk gates. Used by tools whose
    /// fail-closed default gate may be waived by an explicit user allow rule (e.g. MCP tools).
    pub fn explicitly_allows(&self, tool: &dyn Tool, input: &Value, ctx: &ToolContext) -> bool {
        let tool_name = tool.name();
        let raw_subject = tool.permission_subject(input);
        let candidates =
            subject_candidates(tool_name, input, raw_subject.as_deref(), &ctx.cwd);
        if find_match(&self.allow, tool_name, &candidates, &ctx.cwd).is_some() {
            return true;
        }
        let dynamic_allow = self.dynamic_allow_rules();
        !dynamic_allow.is_empty()
            && find_match(&dynamic_allow, tool_name, &candidates, &ctx.cwd).is_some()
    }

    /// Add allow rules at runtime (used by inline skills declaring `allowed-tools`). Each
    /// entry is parsed like a settings allow rule; tool names are canonicalized (`Bash` →
    /// `bash`, `Skill(...)` → `skill(...)`, etc.) and the Claude Code `tool(prefix:*)` form
    /// is accepted for `skill`. Invalid entries are warned and skipped. Returns the number
    /// of newly added rules.
    pub fn add_allow_rules(&self, rules: &[String]) -> usize {
        let parsed = parse_rules(rules);
        if parsed.is_empty() {
            return 0;
        }
        let mut guard = self
            .dynamic_allow
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut added = 0usize;
        for rule in parsed {
            if guard.iter().any(|existing| existing.raw == rule.raw) {
                continue;
            }
            guard.push(rule);
            added += 1;
        }
        added
    }

    /// Evaluate the permission for one tool call: deny rules -> tool-level Deny -> bypass ->
    /// ask rules -> allow rules -> tool-level Ask -> mode logic.
    ///
    /// Synchronous convenience wrapper around [`PermissionChecker::evaluate_request`] that
    /// consults `prompter` directly (legacy / non-async callers such as skill expansion).
    pub fn evaluate(
        &self,
        tool: &dyn Tool,
        input: &Value,
        ctx: &ToolContext,
        prompter: &dyn PermissionPrompter,
    ) -> PermissionDecision {
        match self.evaluate_request(tool, input, ctx) {
            PermissionEvaluation::Allow => PermissionDecision::Allow,
            PermissionEvaluation::Deny(reason) => PermissionDecision::Deny(reason),
            PermissionEvaluation::Ask(request) => prompter.decide_request(request),
        }
    }

    /// Evaluate rules and mode without invoking a prompter. Returns
    /// [`PermissionEvaluation::Ask`] with the tool name, reason, input summary and session key
    /// when confirmation is required (the async execution pipeline awaits the prompter).
    /// `dontAsk` mode denies every ask path directly.
    pub fn evaluate_request(
        &self,
        tool: &dyn Tool,
        input: &Value,
        ctx: &ToolContext,
    ) -> PermissionEvaluation {
        self.evaluate_request_with_allow(tool, input, ctx, &[])
    }

    /// Like [`PermissionChecker::evaluate_request`], with additional **non-shared** per-context
    /// allow rules (an inline skill's `allowed-tools` scoped to the current agent run).
    /// Unlike `add_allow_rules`, `extra_allow` lives on the caller's `AgentContext` / execution
    /// environment, so it never leaks into the shared `PermissionChecker` or child subagents.
    /// Static deny/ask rules and tool-level hard denies still run before `extra_allow`.
    pub fn evaluate_request_with_allow(
        &self,
        tool: &dyn Tool,
        input: &Value,
        ctx: &ToolContext,
        extra_allow: &[PermissionRule],
    ) -> PermissionEvaluation {
        let tool_name = tool.name();
        let raw_subject = tool.permission_subject(input);
        let candidates = subject_candidates(tool_name, input, raw_subject.as_deref(), &ctx.cwd);
        let ask = |reason: String| -> PermissionEvaluation {
            if self.mode == PermissionMode::DontAsk {
                return PermissionEvaluation::Deny(format!(
                    "permission required for {tool_name}; denied (dontAsk mode)"
                ));
            }
            PermissionEvaluation::Ask(PermissionRequest {
                tool_name: tool_name.to_string(),
                reason,
                summary: summarize_tool_input(input),
                session_key: permission_session_key(tool_name, &candidates),
                risk_request_id: None,
            })
        };
        // Same as `ask`, but the session key is the narrow `risk:<tool>:<level>:<category>:<target>`
        // scope so "allow for this session" never unlocks a whole class of commands.
        let ask_risk = |reason: String, risk_key: String, risk_request_id: String| -> PermissionEvaluation {
            if self.mode == PermissionMode::DontAsk {
                return PermissionEvaluation::Deny(format!(
                    "permission required for {tool_name}; denied (dontAsk mode)"
                ));
            }
            PermissionEvaluation::Ask(PermissionRequest {
                tool_name: tool_name.to_string(),
                reason,
                summary: summarize_tool_input(input),
                session_key: risk_key,
                risk_request_id: Some(risk_request_id),
            })
        };

        // 1. Deny rules always win, in every mode.
        if let Some(rule) = find_match(&self.deny, tool_name, &candidates, &ctx.cwd) {
            return PermissionEvaluation::Deny(format!(
                "permission denied by rule `{}` for tool `{}`",
                rule.raw, tool_name
            ));
        }

        // 2. A tool-level hard deny is checked before bypass mode and before the allow
        //    rules, so a tool can never be allowed past its own safety guard. The check is
        //    done once; an `Ask` is kept for step 6 (and applied before the bypass shortcut
        //    in step 3).
        let tool_check = tool.check_permissions(input, ctx);
        if let PermissionDecision::Deny(reason) = &tool_check {
            return PermissionEvaluation::Deny(reason.clone());
        }

        // 2b. SRC-mode non-destructive red line (BUG-32): cannot be bypassed by
        //     `bypassPermissions`, allow rules or inline-skill allowed-tools. It still
        //     respects deny rules (step 1), hard denies (step 2), Plan (deny) and dontAsk
        //     (ask -> deny); otherwise it routes through the prompter as an explicit `Ask`.
        if ctx.engagement_mode().is_src()
            && let Some(reason) = tool.src_redline(input, ctx)
        {
            if self.mode == PermissionMode::Plan {
                return PermissionEvaluation::Deny(format!(
                    "plan mode: `{}` is not allowed (only read-only tools may run in plan mode)",
                    tool_name
                ));
            }
            return ask(reason);
        }

        // 3. Dangerous-operation gate (delete / move / overwrite / disk / remote destruction,
        //    including non-safe HTTP method replays such as PUT / PATCH / DELETE / POST):
        //    runs in every mode including `bypassPermissions`, before allow rules and
        //    inline-skill allow rules, so dangerous operations still reach the approval card.
        //    Deny rules (1), hard denies (2) and the SRC red line (2b) still come first.
        //    Plan denies; `dontAsk` denies via the ask helper. `exempt_paths` only exempts
        //    move/overwrite file targets; `enabled=false` turns the whole gate off.
        let risk_hits = risk_hits_for_tool(tool, tool_name, input, ctx);
        let matching_hits: Vec<&crate::tools::risk::RiskHit> = risk_hits
            .iter()
            .filter(|hit| {
                self.risk_gate.enabled
                    && hit.prompts(self.risk_gate.level)
                    && !risk_target_exempt(hit, tool_name, &ctx.cwd, &self.risk_gate.exempt_paths)
            })
            .collect();
        if let Some(hit) = matching_hits.first().copied() {
            let request_id = uuid::Uuid::new_v4().to_string();
            if self.mode == PermissionMode::Plan {
                crate::logs::log_risk_block(
                    &crate::logs::LogContext::from_tool_ctx(ctx),
                    tool_name,
                    input,
                    &hit.reason,
                    hit.level.as_str(),
                    hit.category.as_str(),
                    &hit.target,
                    "denied",
                    &request_id,
                );
                return PermissionEvaluation::Deny(format!(
                    "plan mode: `{}` is not allowed (dangerous operation: {})",
                    tool_name, hit.reason
                ));
            }
            let level_label = match hit.level {
                crate::tools::risk::RiskLevel::High => "高风险",
                crate::tools::risk::RiskLevel::Medium => "中风险",
                crate::tools::risk::RiskLevel::Uncertain => "需确认",
            };
            let all_risks = if matching_hits.len() > 1 {
                matching_hits
                    .iter()
                    .map(|h| format_risk_hit(h))
                    .collect::<Vec<_>>()
                    .join("；")
            } else {
                format_risk_hit(hit)
            };
            let action = if self.mode == PermissionMode::DontAsk {
                "denied"
            } else {
                "requires_approval"
            };
            crate::logs::log_risk_block(
                &crate::logs::LogContext::from_tool_ctx(ctx),
                tool_name,
                input,
                &hit.reason,
                hit.level.as_str(),
                hit.category.as_str(),
                &hit.target,
                action,
                &request_id,
            );
            return ask_risk(
                format!("危险操作（{level_label}）：{all_risks}"),
                risk_session_key(tool_name, hit.level, hit, input, &ctx.cwd),
                request_id,
            );
        }

        // 4. Bypass mode ("allow all"): deny rules, hard denies, the SRC red line and the
        //    dangerous-operation gate above still apply; tool-level Ask, ask/allow rules and
        //    mode defaults are skipped so ordinary tools never stop for approval cards.
        if self.mode == PermissionMode::BypassPermissions {
            return PermissionEvaluation::Allow;
        }

        // 5. Ask rules go to the prompter (or become a denial in dontAsk mode).
        if let Some(rule) = find_match(&self.ask, tool_name, &candidates, &ctx.cwd) {
            return ask(format!(
                "permission rule `{}` requires confirmation for `{}`",
                rule.raw, tool_name
            ));
        }

        // 5. Allow rules allow the call outright (even over a tool-level `Ask`). Per-context
        //    scoped rules (`extra_allow`, e.g. current run's inline skill `allowed-tools`) and
        //    runtime rules added via `add_allow_rules` are consulted here too.
        if find_match(&self.allow, tool_name, &candidates, &ctx.cwd).is_some()
            || find_match(extra_allow, tool_name, &candidates, &ctx.cwd).is_some()
        {
            return PermissionEvaluation::Allow;
        }
        let dynamic_allow = self.dynamic_allow_rules();
        if !dynamic_allow.is_empty()
            && find_match(&dynamic_allow, tool_name, &candidates, &ctx.cwd).is_some()
        {
            return PermissionEvaluation::Allow;
        }

        // 6. Tool-level `Ask` (a tool-level `Allow` falls through to the mode fallback).
        if let PermissionDecision::Ask(reason) = tool_check {
            return ask(reason);
        }

        // 6b. Safe skills (no `allowed-tools` / hooks) are auto-allowed by the `skill` tool's
        //     `check_permissions`; deny/ask rules above still win.
        if tool_check == PermissionDecision::Allow && tool_name == "skill" {
            return PermissionEvaluation::Allow;
        }

        // 7. Mode fallback.
        match self.mode {
            // Handled in step 3.
            PermissionMode::BypassPermissions => PermissionEvaluation::Allow,
            PermissionMode::AcceptEdits => {
                if trusted_read_only(tool_name, tool, input) || matches!(tool_name, "write" | "edit") {
                    PermissionEvaluation::Allow
                } else {
                    ask(format!("`{}` requires confirmation (acceptEdits mode)", tool_name))
                }
            }
            PermissionMode::Plan => {
                if trusted_read_only(tool_name, tool, input) {
                    PermissionEvaluation::Allow
                } else {
                    PermissionEvaluation::Deny(format!(
                        "plan mode: `{}` is not allowed (only read-only tools may run in plan mode)",
                        tool_name
                    ))
                }
            }
            PermissionMode::DontAsk => ask(format!("`{}` requires permission", tool_name)),
            PermissionMode::Default => {
                if trusted_read_only(tool_name, tool, input) {
                    PermissionEvaluation::Allow
                } else {
                    ask(format!("`{}` requires permission", tool_name))
                }
            }
        }
    }

    fn dynamic_allow_rules(&self) -> Vec<PermissionRule> {
        self.dynamic_allow
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SubjectKind {
    /// A filesystem path, normalized and resolved against cwd.
    Path,
    /// Any other tool subject (command string, memory slug, ...).
    Raw,
}

#[derive(Debug, Clone)]
struct SubjectCandidate {
    text: String,
    kind: SubjectKind,
}

impl SubjectCandidate {
    fn new(text: impl Into<String>, kind: SubjectKind) -> Self {
        Self { text: text.into(), kind }
    }
}

/// Build the subjects a call can be matched against. File tools produce normalized absolute
/// paths; `glob`/`grep` expose their search root and a probe below it so path rules covering
/// a directory match a search of that directory. The glob/regex `pattern` argument is NOT a
/// path candidate: path rules (including read rules inherited by glob/grep) only ever match
/// the actual filesystem path argument.
fn subject_candidates(
    tool_name: &str,
    input: &Value,
    raw_subject: Option<&str>,
    cwd: &Path,
) -> Vec<SubjectCandidate> {
    let mut candidates = Vec::new();
    match tool_name {
        "glob" | "grep" => {
            let raw_path = input
                .get("path")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|path| !path.is_empty());
            let root = canonical_permission_path(cwd, raw_path.unwrap_or("."));
            if !root.is_empty() {
                candidates.push(SubjectCandidate::new(root.clone(), SubjectKind::Path));
                let probe = if root.ends_with('/') {
                    format!("{root}__oxsy_search_probe__")
                } else {
                    format!("{root}/__oxsy_search_probe__")
                };
                candidates.push(SubjectCandidate::new(probe, SubjectKind::Path));
            }
        }
        "read" | "write" | "edit" => {
            // Use the RAW `file_path` from the tool input: the tool's `permission_subject`
            // lexically collapses `..` for display, which would hide symlink traversal
            // (`link/../key.txt` -> `key.txt`). The OS resolves `link/..` through the symlink
            // target, so canonicalization must see the original path.
            let raw_path = input
                .get("file_path")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|path| !path.is_empty())
                .or_else(|| raw_subject.map(str::trim).filter(|subject| !subject.is_empty()));
            if let Some(raw) = raw_path {
                let path = canonical_permission_path(cwd, raw);
                if !path.is_empty() {
                    candidates.push(SubjectCandidate::new(path, SubjectKind::Path));
                }
            }
        }
        _ => {
            if let Some(subject) = raw_subject.filter(|subject| !subject.is_empty()) {
                candidates.push(SubjectCandidate::new(subject.to_string(), SubjectKind::Raw));
            }
        }
    }
    candidates
}

/// Coarse, credential-free command key for `bash` session allows: leading executable plus a
/// subcommand for known multi-command CLIs (`git status`, `npm run`, ...), never the full
/// command line (which changes with flags/URLs and may embed passwords).
///
/// Network commands (`curl`, `wget`, `nc`, `ssh`, `http`, ...) additionally carry the
/// **HTTP method** and the **target host** so one approval of a `GET` to host A never
/// silently allows a `DELETE` or a request to host B (`bash:curl GET example.com`). The
/// full path / query / headers are never part of the key. Commands with several network
/// invocations keep every `(method, host)` pair in a stable order.
fn coarse_bash_subject(command: &str) -> String {
    const SUBCOMMAND_CLIS: [&str; 16] = [
        "git", "npm", "pnpm", "yarn", "cargo", "docker", "kubectl", "pip", "uv", "apt",
        "apt-get", "systemctl", "service", "go", "helm", "gh",
    ];
    let network = network_command_key(command);
    if !network.is_empty() {
        return truncate_chars(&redact_inline_secrets(&network), 64);
    }
    let tokens: Vec<&str> = command
        .split_whitespace()
        .map(|token| token.trim_matches(|ch| ch == '"' || ch == '\''))
        .filter(|token| !token.is_empty())
        .collect();
    // Skip leading `VAR=value` env assignments and common wrappers (`sudo`, `env`, `command`).
    let mut index = 0usize;
    while index < tokens.len() {
        let token = tokens[index];
        let is_assignment = token
            .split_once('=')
            .is_some_and(|(name, _)| !name.is_empty() && name.chars().all(|ch| ch.is_ascii_alphanumeric() || ch == '_'));
        if is_assignment || matches!(token, "sudo" | "env" | "command") {
            index += 1;
            continue;
        }
        break;
    }
    let Some(first) = tokens.get(index) else {
        return String::new();
    };
    if first.starts_with('-') {
        return String::new();
    }
    let head = first.rsplit(['/', '\\']).next().unwrap_or(first);
    let mut parts = vec![head.to_string()];
    if SUBCOMMAND_CLIS.contains(&head.to_ascii_lowercase().as_str())
        && let Some(sub) = tokens[index + 1..]
            .iter()
            .find(|token| !token.starts_with('-') && !token.contains('='))
        && !sub.is_empty()
        && sub.chars().all(|ch| ch.is_ascii_alphanumeric() || ch == '-' || ch == '_')
    {
        parts.push((*sub).to_string());
    }
    let joined = parts.join(" ");
    truncate_chars(&redact_inline_secrets(&joined), 64)
}

/// Network tools whose session key includes method + host.
const NETWORK_KEY_TOOLS: &[&str] = &[
    "curl", "wget", "http", "https", "xh", "nc", "ncat", "netcat", "ssh", "telnet", "ftp",
    "sftp", "socat", "aria2c", "nmap", "sqlmap",
];

/// Session-key fragment for a command that invokes a network tool:
/// `<tool> <METHOD> <host>` per invocation (sorted, deduplicated), e.g.
/// `curl GET example.com` or `curl DELETE api.example.com`. Returns an empty string when the
/// command has no network tool invocation (the ordinary coarse key is used instead).
///
/// Only the host (not path / query / credentials) is kept, so a key never leaks a secret and
/// a user approving `GET https://host/a` is not asked again for `GET https://host/b`, while
/// a different method or a different host still prompts.
fn network_command_key(command: &str) -> String {
    let tokens = crate::scope::tokenize_bash_words(command);
    let mut parts: Vec<String> = Vec::new();
    for segment in tokens.split(|t| t == "\u{1}") {
        let Some(tool_idx) = segment.iter().position(|t| {
            crate::scope::bash_tool_basename(t).is_some_and(|b| NETWORK_KEY_TOOLS.contains(&b.as_str()))
        }) else {
            continue;
        };
        let tool = crate::scope::bash_tool_basename(&segment[tool_idx]).unwrap_or_default();
        let args: Vec<&str> = segment[tool_idx + 1..].iter().map(String::as_str).collect();
        let (method, host) = network_method_and_host(&tool, &args);
        let mut part = tool.clone();
        if let Some(method) = method.as_deref() {
            part.push(' ');
            part.push_str(method);
        }
        if let Some(host) = host.as_deref() {
            part.push(' ');
            part.push_str(host);
        }
        if !parts.contains(&part) {
            parts.push(part);
        }
    }
    if parts.is_empty() {
        return String::new();
    }
    parts.sort();
    parts.join("|")
}

/// Extract the HTTP method (for HTTP tools) and the target host of one network invocation.
/// Method resolution mirrors the SRC red line (`-X`, `--data*`, `-F`/`-T`, wget `--post*` /
/// `--method`, HTTPie positional method); unknown / variable hosts yield `None`.
fn network_method_and_host(tool: &str, args: &[&str]) -> (Option<String>, Option<String>) {
    // Flags whose following token is a value (never a host target).
    const CURL_VALUE_FLAGS: &[&str] = &[
        "-H", "-b", "-c", "-A", "-e", "-u", "-x", "-o", "-w", "-D", "-m", "-X", "--header",
        "--user-agent", "--referer", "--proxy", "--output", "--cookie", "--user", "--request",
        "--connect-timeout", "--max-time",
    ];
    const WGET_VALUE_FLAGS: &[&str] = &["-O", "-o", "-P", "--output-document", "--directory-prefix", "--method"];
    let mut method: Option<String> = None;
    let mut host: Option<String> = None;
    let mut has_data = false;
    let mut has_upload = false;
    let mut force_get = false;
    let mut httpie_positional = 0usize;
    let mut i = 0usize;
    while i < args.len() {
        let word = args[i].trim();
        if word.is_empty() {
            i += 1;
            continue;
        }
        match tool {
            "curl" => {
                if let Some(v) = word.strip_prefix("--request=") {
                    method = Some(v.to_ascii_uppercase());
                } else if let Some(v) = word.strip_prefix("-X") && !v.is_empty() {
                    method = Some(v.to_ascii_uppercase());
                } else if matches!(word, "-G" | "--get") {
                    force_get = true;
                } else if word.starts_with("--data") || (word.starts_with("-d") && !word.starts_with("--") && word.len() > 1) {
                    has_data = true;
                } else if matches!(word, "-F" | "--form" | "--form-string")
                    || (word.starts_with("-F") && word.len() > 2)
                    || word.starts_with("--form")
                {
                    has_data = true;
                } else if matches!(word, "-T" | "--upload-file") || (word.starts_with("-T") && word.len() > 2) {
                    has_upload = true;
                }
                if word.starts_with('-') {
                    if !word.contains('=') && CURL_VALUE_FLAGS.contains(&word) {
                        i += 2;
                        if matches!(word, "-X" | "--request") && let Some(v) = args.get(i - 1) {
                            method = Some(v.trim().to_ascii_uppercase());
                        }
                        continue;
                    }
                    i += 1;
                    continue;
                }
            }
            "wget" => {
                if let Some(v) = word.strip_prefix("--method=") {
                    method = Some(v.to_ascii_uppercase());
                } else if matches!(word, "--post-data" | "--post-file" | "--body-data" | "--body-file")
                    || word.starts_with("--post-data=") || word.starts_with("--post-file=")
                    || word.starts_with("--body-data=") || word.starts_with("--body-file=")
                {
                    has_data = true;
                }
                if word.starts_with('-') {
                    if !word.contains('=') && WGET_VALUE_FLAGS.contains(&word) {
                        i += 2;
                        if word == "--method" && let Some(v) = args.get(i - 1) {
                            method = Some(v.trim().to_ascii_uppercase());
                        }
                        continue;
                    }
                    i += 1;
                    continue;
                }
            }
            "http" | "https" | "xh" => {
                if word.starts_with('-') {
                    i += 1;
                    continue;
                }
                if httpie_positional == 0 {
                    let up = word.to_ascii_uppercase();
                    if ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"].contains(&up.as_str()) {
                        method = Some(up);
                        httpie_positional += 1;
                        i += 1;
                        continue;
                    }
                }
                httpie_positional += 1;
            }
            _ => {
                if word.starts_with('-') {
                    i += 1;
                    continue;
                }
            }
        }
        if host.is_none() && let Some(h) = host_from_target(word) {
            host = Some(h);
        }
        i += 1;
    }
    if method.is_none() {
        method = Some(match tool {
            "curl" if has_upload => "PUT",
            "curl" if has_data && !force_get => "POST",
            "curl" => "GET",
            "wget" if has_data => "POST",
            "wget" => "GET",
            "http" | "https" | "xh" => "GET",
            _ => return (None, host),
        }
        .to_string());
    }
    (method, host)
}

/// Host of a URL or schemeless `host[:port]` / `user@host[:port]` target; `None` for
/// variables, flags, local paths or anything not statically resolvable.
fn host_from_target(word: &str) -> Option<String> {
    if word.is_empty() || word.starts_with(['-', '/', '~', '@', '[', '{', '.']) {
        return None;
    }
    let (has_scheme, after_scheme) = match word.split_once("://") {
        Some((_, rest)) => (true, rest),
        None => (false, word),
    };
    // Only the authority carries the host; path / query / fragment are dropped first so a
    // `?a=b` query never disqualifies the word.
    let authority = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
    if authority.contains(['$', '`', '*', ' ', '=']) {
        return None;
    }
    let authority = authority.rsplit_once('@').map(|(_, h)| h).unwrap_or(authority);
    // Bare IPv6 literal (`[::1]:8080` already stripped above); `::1` without port.
    if authority.starts_with('[') {
        let host = authority.trim_start_matches('[').split(']').next().unwrap_or("");
        return (!host.is_empty()).then(|| host.to_ascii_lowercase());
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') && !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) => (h, Some(p)),
        _ => (authority, None),
    };
    let _ = port;
    if host.is_empty() || host.contains("..") || host.starts_with('.') || host.ends_with('.') {
        return None;
    }
    let is_ip = host.parse::<std::net::IpAddr>().is_ok();
    let is_name = host.contains('.')
        && host.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'));
    let is_localhost = host.eq_ignore_ascii_case("localhost");
    // Schemeless words without a dot and without a port (`file`, `README`) are local paths.
    let plausible = is_ip || is_localhost || is_name || (has_scheme && !host.is_empty());
    plausible.then(|| host.to_ascii_lowercase())
}

/// Whether a dangerous-operation hit's target lies under an exempt path. Only move / overwrite
/// file targets can be exempted; deletes always prompt (so an exemption can never silence a
/// delete), and remote hosts, SQL objects, disk devices and "uncertain" hits never are either.
fn risk_target_exempt(
    hit: &crate::tools::risk::RiskHit,
    tool_name: &str,
    cwd: &Path,
    exempt_paths: &[String],
) -> bool {
    if hit.target.is_empty() {
        return false;
    }
    if !matches!(
        hit.category,
        crate::tools::risk::RiskCategory::Move | crate::tools::risk::RiskCategory::Overwrite
    ) {
        return false;
    }
    match tool_name {
        "bash" => {
            if let Some(resolved) =
                crate::tools::risk::resolve_target(&hit.target, cwd, None)
            {
                if crate::tools::risk::symlink_escape_target(&resolved, cwd).is_some() {
                    return false;
                }
                if crate::tools::risk::path_is_default_temp_exempt(&resolved, cwd) {
                    return true;
                }
            }
            !exempt_paths.is_empty()
                && crate::tools::risk::path_is_exempt(&hit.target, cwd, exempt_paths)
        }
        "write" | "edit" => {
            let raw_path = Path::new(&hit.target);
            if crate::tools::risk::symlink_escape_target(raw_path, cwd).is_some() {
                return false;
            }
            let path = canonical_permission_path(cwd, &hit.target);
            if crate::tools::risk::path_is_default_temp_exempt(Path::new(&path), cwd) {
                return true;
            }
            !exempt_paths.is_empty()
                && crate::tools::risk::path_is_exempt(&path, cwd, exempt_paths)
        }
        _ => false,
    }
}

/// Collect every risk hit that should be considered by the dangerous-operation gate. Bash
/// returns all classified hits (so an exempt temp overwrite cannot hide a separate
/// non-exempt hit under `all_writes`); write/edit additionally report a non-exempt
/// `Interpreted` hit when the requested path escapes through a symlink; other tools keep
/// their single `Tool::risk_assessment` result.
fn risk_hits_for_tool(
    tool: &dyn Tool,
    tool_name: &str,
    input: &Value,
    ctx: &ToolContext,
) -> Vec<crate::tools::risk::RiskHit> {
    match tool_name {
        "bash" => {
            let Some(command) = input.get("command").and_then(Value::as_str) else {
                return Vec::new();
            };
            let home = std::env::var("HOME")
                .ok()
                .or_else(|| std::env::var("USERPROFILE").ok())
                .map(PathBuf::from)
                .filter(|home| home.is_absolute());
            crate::tools::risk::assess_bash_command(command, &ctx.cwd, home.as_deref()).hits
        }
        "write" | "edit" => {
            let mut hits = Vec::new();
            if let Some(raw) = input.get("file_path").and_then(Value::as_str) {
                let raw = raw.trim();
                if !raw.is_empty() {
                    let path = Path::new(raw);
                    let absolute = if path.is_absolute() {
                        path.to_path_buf()
                    } else {
                        ctx.cwd.join(path)
                    };
                    if let Some(escape_hit) =
                        crate::tools::risk::symlink_escape_hit(&absolute, &ctx.cwd)
                    {
                        hits.push(escape_hit);
                    }
                }
            }
            if let Some(hit) = tool.risk_assessment(input, ctx) {
                hits.push(hit);
            }
            hits
        }
        _ => tool.risk_assessment(input, ctx).into_iter().collect(),
    }
}

/// Session-level allow key for a call: `tool_name` when there is no permission subject,
/// otherwise `tool_name:<normalized subject>` (for example `bash:git status` or
/// `write:/repo/src/lib.rs`). `bash` keys use the coarse command head/subcommand (never full
/// args) and all keys are redacted of inline credentials and bounded in length.
fn permission_session_key(tool_name: &str, candidates: &[SubjectCandidate]) -> String {
    let subject = candidates
        .first()
        .map(|candidate| candidate.text.trim())
        .filter(|text| !text.is_empty());
    if tool_name == "bash"
        && let Some(command) = subject
    {
        let coarse = coarse_bash_subject(command);
        if !coarse.is_empty() {
            return format!("bash:{coarse}");
        }
        return "bash".to_string();
    }
    match subject {
        Some(subject) => truncate_chars(
            &redact_inline_secrets(&format!("{tool_name}:{subject}")),
            MAX_SESSION_ALLOW_KEY_CHARS,
        ),
        None => tool_name.to_string(),
    }
}

fn rule_matches_call(
    rule: &PermissionRule,
    tool_name: &str,
    candidates: &[SubjectCandidate],
    cwd: &Path,
) -> bool {
    let direct = rule.tool_matches(tool_name);
    // Path rules written for `read` also constrain the search root of `glob`/`grep` so a
    // read-range deny cannot be bypassed by searching/listing the denied directory.
    let inherited = is_search_tool(tool_name) && rule.has_pattern() && rule.tool_matches("read");
    if !direct && !inherited {
        return false;
    }
    if !rule.has_pattern() {
        return direct;
    }
    for candidate in candidates {
        let matched = match candidate.kind {
            SubjectKind::Path => rule.matches_path_candidate(&candidate.text, Some(cwd)),
            SubjectKind::Raw => direct && rule.matches_raw_pattern(&candidate.text),
        };
        if matched {
            return true;
        }
    }
    false
}

fn find_match<'a>(
    rules: &'a [PermissionRule],
    tool_name: &str,
    candidates: &[SubjectCandidate],
    cwd: &Path,
) -> Option<&'a PermissionRule> {
    rules.iter().find(|rule| rule_matches_call(rule, tool_name, candidates, cwd))
}

fn parse_rules(raw: &[String]) -> Vec<PermissionRule> {
    raw.iter()
        .filter_map(|text| match PermissionRule::parse(text) {
            Ok(rule) => Some(rule),
            Err(err) => {
                tracing::warn!(rule = %text, %err, "ignoring invalid permission rule");
                None
            }
        })
        .collect()
}

/// Parse allow rule strings (`Bash(git status)`, `Read`, ...) the same way settings allow
/// rules are parsed, returning the valid rules. Used for per-context scoped skill rules.
pub fn parse_allow_rules(raw: &[String]) -> Vec<PermissionRule> {
    parse_rules(raw)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::contract::{ToolError, ToolResult};
    use crate::tools::util::test_support::TempDir;
    use async_trait::async_trait;
    use serde_json::json;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    fn ctx() -> ToolContext {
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

    /// Fake tool with configurable name, read-only flag and `check_permissions` result.
    struct FakeTool {
        name: &'static str,
        read_only: bool,
        check: PermissionDecision,
        subject: Option<String>,
    }

    impl FakeTool {
        fn new(name: &'static str) -> Self {
            Self { name, read_only: false, check: PermissionDecision::Allow, subject: None }
        }
        fn read_only(mut self) -> Self {
            self.read_only = true;
            self
        }
        fn check(mut self, decision: PermissionDecision) -> Self {
            self.check = decision;
            self
        }
        fn subject(mut self, subject: &str) -> Self {
            self.subject = Some(subject.to_string());
            self
        }
    }

    #[async_trait]
    impl Tool for FakeTool {
        fn name(&self) -> &str {
            self.name
        }
        fn description(&self) -> &str {
            "fake"
        }
        fn input_schema(&self) -> Value {
            json!({"type": "object", "properties": {}})
        }
        async fn call(&self, _input: Value, _ctx: &ToolContext) -> Result<ToolResult, ToolError> {
            Ok(ToolResult::ok("ok"))
        }
        fn is_read_only(&self, _input: &Value) -> bool {
            self.read_only
        }
        fn check_permissions(&self, _input: &Value, _ctx: &ToolContext) -> PermissionDecision {
            self.check.clone()
        }
        fn permission_subject(&self, input: &Value) -> Option<String> {
            match &self.subject {
                Some(_) => input.get("subject").and_then(Value::as_str).map(str::to_string),
                None => None,
            }
        }
    }

    /// Minimal in-memory MCP transport for permission tests (initialize handshake only).
    struct EmptyMcpTransport;

    #[async_trait]
    impl crate::mcp::McpTransport for EmptyMcpTransport {
        async fn request(
            &self,
            method: &str,
            _params: Option<Value>,
        ) -> Result<Value, crate::mcp::McpError> {
            Ok(if method == "initialize" {
                json!({
                    "protocolVersion": "2025-06-18",
                    "capabilities": {},
                    "serverInfo": {"name": "fake", "version": "0.1"}
                })
            } else {
                json!({})
            })
        }

        async fn notify(
            &self,
            _method: &str,
            _params: Option<Value>,
        ) -> Result<(), crate::mcp::McpError> {
            Ok(())
        }
    }

    /// Prompter that records how often it was called and returns a fixed answer.
    struct RecordingPrompter {
        calls: Arc<AtomicUsize>,
        answer: PermissionDecision,
    }

    impl RecordingPrompter {
        fn denying(calls: Arc<AtomicUsize>) -> Self {
            Self { calls, answer: PermissionDecision::Deny("denied by test prompter".into()) }
        }
        fn allowing(calls: Arc<AtomicUsize>) -> Self {
            Self { calls, answer: PermissionDecision::Allow }
        }
    }

    impl PermissionPrompter for RecordingPrompter {
        fn decide(&self, _tool_name: &str, decision: PermissionDecision) -> PermissionDecision {
            self.calls.fetch_add(1, Ordering::SeqCst);
            match decision {
                PermissionDecision::Ask(_) => self.answer.clone(),
                other => other,
            }
        }
    }

    fn settings(allow: &[&str], ask: &[&str], deny: &[&str]) -> PermissionSettings {
        PermissionSettings {
            allow: allow.iter().map(|s| s.to_string()).collect(),
            ask: ask.iter().map(|s| s.to_string()).collect(),
            deny: deny.iter().map(|s| s.to_string()).collect(),
        }
    }

    // ---------- mode parsing ----------

    #[test]
    fn permission_mode_parses_canonical_camel_and_snake_case() {
        let cases = [
            ("default", PermissionMode::Default),
            ("DEFAULT", PermissionMode::Default),
            ("acceptEdits", PermissionMode::AcceptEdits),
            ("acceptedits", PermissionMode::AcceptEdits),
            ("accept_edits", PermissionMode::AcceptEdits),
            ("ACCEPT-EDITS", PermissionMode::AcceptEdits),
            ("plan", PermissionMode::Plan),
            ("Plan", PermissionMode::Plan),
            ("bypassPermissions", PermissionMode::BypassPermissions),
            ("bypass_permissions", PermissionMode::BypassPermissions),
            ("BYPASSPERMISSIONS", PermissionMode::BypassPermissions),
            ("dontAsk", PermissionMode::DontAsk),
            ("dont_ask", PermissionMode::DontAsk),
            ("DONTASK", PermissionMode::DontAsk),
        ];
        for (text, expected) in cases {
            assert_eq!(text.parse::<PermissionMode>().unwrap(), expected, "{text}");
        }
        assert!("auto".parse::<PermissionMode>().is_err());
        assert!("".parse::<PermissionMode>().is_err());
    }

    #[test]
    fn permission_mode_serde_roundtrip() {
        for mode in [
            PermissionMode::Default,
            PermissionMode::AcceptEdits,
            PermissionMode::Plan,
            PermissionMode::BypassPermissions,
            PermissionMode::DontAsk,
        ] {
            let json = serde_json::to_string(&mode).unwrap();
            assert_eq!(json, format!("\"{}\"", mode.as_str()));
            assert_eq!(serde_json::from_str::<PermissionMode>(&json).unwrap(), mode);
        }
        assert_eq!(serde_json::from_str::<PermissionMode>("\"accept_edits\"").unwrap(), PermissionMode::AcceptEdits);
        assert!(serde_json::from_str::<PermissionMode>("\"nope\"").is_err());
    }

    // ---------- rule parsing / matching ----------

    #[test]
    fn rule_parsing_tool_and_pattern_forms() {
        let whole = PermissionRule::parse("bash").unwrap();
        assert_eq!(whole.tool, "bash");
        assert!(whole.matches("bash", Some("anything")));
        assert!(whole.matches("bash", None));
        assert!(!whole.matches("read", Some("anything")));

        let patterned = PermissionRule::parse("bash(git *)").unwrap();
        assert_eq!(patterned.tool, "bash");
        assert!(patterned.matches("bash", Some("git status")));
        assert!(patterned.matches("bash", Some("git commit -m x")));
        assert!(!patterned.matches("bash", Some("cargo test")));
        assert!(!patterned.matches("read", Some("git status")));
        // `tool(pattern)` never matches a tool without a subject.
        assert!(!patterned.matches("bash", None));

        // Parentheses inside the pattern are part of the pattern.
        let nested = PermissionRule::parse("bash(echo (hi))").unwrap();
        assert!(nested.matches("bash", Some("echo (hi)")));
        assert!(!nested.matches("bash", Some("echo hi")));

        // Bare `*` matches every tool; wildcard tool names work too.
        let all = PermissionRule::parse("*").unwrap();
        assert!(all.matches("bash", Some("x")));
        assert!(all.matches("read", None));
        let mcp = PermissionRule::parse("mcp__*").unwrap();
        assert!(mcp.matches("mcp__fs__read", None));
        assert!(!mcp.matches("bash", None));

        assert!(PermissionRule::parse("").is_err());
        assert!(PermissionRule::parse("   ").is_err());
        assert!(PermissionRule::parse("bash(").is_err());
        assert!(PermissionRule::parse("(rm *)").is_err());
        assert!(PermissionRule::parse("bash([)").is_err());
    }

    #[test]
    fn invalid_rules_are_ignored_not_fatal() {
        let perms = settings(&["read", "bash(["], &[], &[""]);
        let checker = PermissionChecker::new(PermissionMode::Default, &perms);
        let read = FakeTool::new("read").read_only();
        assert_eq!(checker.evaluate(&read, &json!({}), &ctx(), &DenyPrompter), PermissionDecision::Allow);
    }

    // ---------- modes x rules ----------

    #[test]
    fn default_mode_asks_and_prompter_decides() {
        let perms = PermissionSettings::default();
        let tool = FakeTool::new("bash");
        let checker = PermissionChecker::new(PermissionMode::Default, &perms);
        let calls = Arc::new(AtomicUsize::new(0));

        let decision = checker.evaluate(&tool, &json!({}), &ctx(), &DenyPrompter);
        assert_eq!(
            decision,
            PermissionDecision::Deny("permission required for bash; denied (non-interactive)".into())
        );

        // A custom prompter is consulted and its answer is used.
        let allow = checker.evaluate(&tool, &json!({}), &ctx(), &RecordingPrompter::allowing(Arc::clone(&calls)));
        assert_eq!(allow, PermissionDecision::Allow);
        let deny = checker.evaluate(&tool, &json!({}), &ctx(), &RecordingPrompter::denying(Arc::clone(&calls)));
        assert_eq!(deny, PermissionDecision::Deny("denied by test prompter".into()));
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn allow_rule_skips_prompter_and_pattern_matching_applies() {
        let perms = settings(&["bash(git *)"], &[], &[]);
        let tool = FakeTool::new("bash").subject("git status");
        let checker = PermissionChecker::new(PermissionMode::Default, &perms);
        let calls = Arc::new(AtomicUsize::new(0));

        // Pattern matches the subject -> allowed without prompting.
        let decision = checker.evaluate(&tool, &json!({"subject": "git status"}), &ctx(), &RecordingPrompter::denying(Arc::clone(&calls)));
        assert_eq!(decision, PermissionDecision::Allow);
        assert_eq!(calls.load(Ordering::SeqCst), 0);

        // Pattern does not match -> falls through to the mode (ask).
        let decision = checker.evaluate(&tool, &json!({"subject": "rm -rf /"}), &ctx(), &DenyPrompter);
        assert_eq!(
            decision,
            PermissionDecision::Deny("permission required for bash; denied (non-interactive)".into())
        );

        // A tool without a subject never matches a `tool(pattern)` rule.
        let plain = FakeTool::new("bash");
        let decision = checker.evaluate(&plain, &json!({}), &ctx(), &DenyPrompter);
        assert!(matches!(decision, PermissionDecision::Deny(_)));
    }

    #[test]
    fn deny_rule_beats_allow_and_ask_rules() {
        let perms = settings(&["bash", "bash(rm *)"], &["bash"], &["bash(rm *)"]);
        let tool = FakeTool::new("bash").subject("rm -rf /");
        let checker = PermissionChecker::new(PermissionMode::Default, &perms);
        let calls = Arc::new(AtomicUsize::new(0));

        let decision = checker.evaluate(&tool, &json!({"subject": "rm -rf /"}), &ctx(), &RecordingPrompter::allowing(Arc::clone(&calls)));
        match decision {
            PermissionDecision::Deny(reason) => {
                assert!(reason.contains("permission denied by rule `bash(rm *)`"), "{reason}");
            }
            other => panic!("expected deny, got {other:?}"),
        }
        assert_eq!(calls.load(Ordering::SeqCst), 0, "deny rules must not prompt");

        // A non-denied command still hits the ask rule before the allow rule.
        let decision = checker.evaluate(&tool, &json!({"subject": "git status"}), &ctx(), &DenyPrompter);
        assert_eq!(
            decision,
            PermissionDecision::Deny("permission required for bash; denied (non-interactive)".into())
        );
    }

    #[test]
    fn ask_rule_prompts_even_when_an_allow_rule_matches() {
        let perms = settings(&["bash"], &["bash(git push*)"], &[]);
        let tool = FakeTool::new("bash").subject("git push origin main");
        let checker = PermissionChecker::new(PermissionMode::Default, &perms);
        let calls = Arc::new(AtomicUsize::new(0));

        let decision = checker.evaluate(&tool, &json!({"subject": "git push origin main"}), &ctx(), &RecordingPrompter::denying(Arc::clone(&calls)));
        assert_eq!(decision, PermissionDecision::Deny("denied by test prompter".into()));
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        let decision = checker.evaluate(&tool, &json!({"subject": "git status"}), &ctx(), &RecordingPrompter::denying(Arc::clone(&calls)));
        assert_eq!(decision, PermissionDecision::Allow);
        assert_eq!(calls.load(Ordering::SeqCst), 1, "ask rule must not fire for other commands");
    }

    #[test]
    fn bypass_mode_allows_everything_but_deny_rules_still_block() {
        let perms = settings(&[], &["bash"], &["bash(rm *)"]);
        let tool = FakeTool::new("bash").subject("rm -rf /");
        let checker = PermissionChecker::new(PermissionMode::BypassPermissions, &perms);

        // Deny rule still blocks in bypass mode.
        match checker.evaluate(&tool, &json!({"subject": "rm -rf /"}), &ctx(), &DenyPrompter) {
            PermissionDecision::Deny(reason) => assert!(reason.contains("bash(rm *)"), "{reason}"),
            other => panic!("expected deny, got {other:?}"),
        }

        // Everything else is allowed, including the ask-rule match and non-read-only tools.
        let calls = Arc::new(AtomicUsize::new(0));
        let decision = checker.evaluate(&tool, &json!({"subject": "echo hi"}), &ctx(), &RecordingPrompter::denying(Arc::clone(&calls)));
        assert_eq!(decision, PermissionDecision::Allow);
        assert_eq!(calls.load(Ordering::SeqCst), 0, "bypass mode must not prompt");

        // Tool-level hard deny is respected even in bypass mode.
        let hard_deny = FakeTool::new("bash").check(PermissionDecision::Deny("tool says no".into()));
        assert_eq!(
            checker.evaluate(&hard_deny, &json!({}), &ctx(), &DenyPrompter),
            PermissionDecision::Deny("tool says no".into())
        );
    }

    #[test]
    fn bypass_mode_still_gates_dangerous_operations_and_gate_can_be_disabled() {
        use crate::tools::risk::{RiskGateLevel, RiskGateSettings};
        let bash = crate::tools::bash::BashTool::new();
        let risky = bash_input("rm -rf /");
        let gate = |enabled| RiskGateSettings {
            enabled,
            level: RiskGateLevel::HighAndMedium,
            exempt_paths: Vec::new(),
        };
        let on = PermissionChecker::with_risk_gate(
            PermissionMode::BypassPermissions,
            &PermissionSettings::default(),
            Some(gate(true)),
        );
        match on.evaluate_request(&bash, &risky, &ctx()) {
            PermissionEvaluation::Ask(request) => {
                assert!(request.reason.contains("危险操作"), "{}", request.reason);
                assert!(is_risk_session_key(&request.session_key), "{}", request.session_key);
                assert!(request.risk_request_id.is_some());
            }
            other => panic!("bypass must still risk-gate dangerous operations, got {other:?}"),
        }
        // Ordinary calls still run silently in bypass mode.
        assert_eq!(
            on.evaluate_request(&bash, &bash_input("ls -la"), &ctx()),
            PermissionEvaluation::Allow
        );
        // Explicitly turning the master gate off allows even dangerous calls.
        let off = PermissionChecker::with_risk_gate(
            PermissionMode::BypassPermissions,
            &PermissionSettings::default(),
            Some(gate(false)),
        );
        assert_eq!(off.evaluate_request(&bash, &risky, &ctx()), PermissionEvaluation::Allow);
    }

    #[test]
    fn bypass_mode_skips_tool_level_ask_before_allowing() {
        let checker = PermissionChecker::new(PermissionMode::BypassPermissions, &PermissionSettings::default());
        let ask_tool = FakeTool::new("risky").check(PermissionDecision::Ask("needs review".into()));

        assert_eq!(
            checker.evaluate_request(&ask_tool, &json!({}), &ctx()),
            PermissionEvaluation::Allow
        );
        let calls = Arc::new(AtomicUsize::new(0));
        assert_eq!(
            checker.evaluate(
                &ask_tool,
                &json!({}),
                &ctx(),
                &RecordingPrompter::denying(Arc::clone(&calls))
            ),
            PermissionDecision::Allow
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0, "bypass mode must not prompt for tool-level Ask");

        // The same tool-level Ask still prompts in standard mode.
        let standard = PermissionChecker::new(PermissionMode::Default, &PermissionSettings::default());
        assert!(matches!(
            standard.evaluate_request(&ask_tool, &json!({}), &ctx()),
            PermissionEvaluation::Ask(request) if request.reason == "needs review"
        ));
    }


    #[tokio::test]
    async fn bypass_mode_allows_browser_skill_but_risk_gates_undeclared_mcp_write() {
        let checker = PermissionChecker::with_risk_gate(
            PermissionMode::BypassPermissions,
            &PermissionSettings::default(),
            Some(gate(crate::tools::risk::RiskGateLevel::HighAndMedium, true)),
        );

        // Browser evaluate_js is allowed directly in bypass mode.
        let browser = crate::tools::browser::BrowserTool::new();
        assert_eq!(
            checker.evaluate_request(
                &browser,
                &json!({"action": "evaluate_js", "script": "1+1"}),
                &ctx(),
            ),
            PermissionEvaluation::Allow
        );

        // A skill declaring allowed-tools is allowed directly in bypass mode.
        let guarded = crate::skills::SkillDefinition {
            name: "guarded".into(),
            description: "guarded skill".into(),
            when_to_use: None,
            body: "body".into(),
            allowed_tools: vec!["Bash(git status)".into()],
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
        let registry = crate::skills::SkillRegistry::from_skills(vec![guarded]);
        let mut skill_ctx = ctx();
        skill_ctx.skills = Some(Arc::new(registry));
        let skill_tool = crate::tools::skill::SkillTool::new();
        assert_eq!(
            checker.evaluate_request(&skill_tool, &json!({"name": "guarded"}), &skill_ctx),
            PermissionEvaluation::Allow
        );

        // An MCP tool not declared read-only is risk-gated (medium remote_destructive) even
        // in bypass mode: the tool-level MCP Ask is bypassed, but the gate still asks.
        let client = crate::mcp::McpClient::connect(Arc::new(EmptyMcpTransport), 1_000)
            .await
            .unwrap();
        let mcp_tool = crate::mcp::McpTool::new(
            Arc::new(client),
            "srv",
            crate::mcp::McpToolDef {
                name: "write_file".into(),
                description: None,
                input_schema: Some(json!({"type": "object"})),
                annotations: None,
                meta: None,
            },
        );
        match checker.evaluate_request(&mcp_tool, &json!({}), &ctx()) {
            PermissionEvaluation::Ask(request) => {
                assert_eq!(request.tool_name, "mcp__srv__write_file");
                assert!(
                    request.reason.contains("危险操作") || request.reason.contains("MCP"),
                    "{}",
                    request.reason
                );
            }
            other => panic!("undeclared MCP write must be risk-gated in bypass mode, got {other:?}"),
        }
    }

    #[test]
    fn accept_edits_allows_write_edit_and_read_only_and_asks_for_the_rest() {
        let perms = PermissionSettings::default();
        let checker = PermissionChecker::new(PermissionMode::AcceptEdits, &perms);
        let calls = Arc::new(AtomicUsize::new(0));
        let prompter = RecordingPrompter::denying(Arc::clone(&calls));

        for name in ["write", "edit", "read", "glob", "grep"] {
            let tool = if name == "write" || name == "edit" {
                FakeTool::new(name)
            } else {
                FakeTool::new(name).read_only()
            };
            assert_eq!(
                checker.evaluate(&tool, &json!({}), &ctx(), &prompter),
                PermissionDecision::Allow,
                "{name} should be auto-allowed in acceptEdits mode"
            );
        }
        assert_eq!(calls.load(Ordering::SeqCst), 0);

        // bash is neither read-only nor an edit tool -> ask.
        let bash = FakeTool::new("bash");
        let decision = checker.evaluate(&bash, &json!({}), &ctx(), &prompter);
        assert_eq!(decision, PermissionDecision::Deny("denied by test prompter".into()));
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // With the default prompter the same call becomes a non-interactive denial.
        let decision = checker.evaluate(&bash, &json!({}), &ctx(), &DenyPrompter);
        assert_eq!(
            decision,
            PermissionDecision::Deny("permission required for bash; denied (non-interactive)".into())
        );
    }

    #[test]
    fn plan_mode_allows_read_only_and_denies_writes() {
        let perms = PermissionSettings::default();
        let checker = PermissionChecker::new(PermissionMode::Plan, &perms);

        let read = FakeTool::new("read").read_only();
        assert_eq!(checker.evaluate(&read, &json!({}), &ctx(), &DenyPrompter), PermissionDecision::Allow);

        let write = FakeTool::new("write");
        match checker.evaluate(&write, &json!({}), &ctx(), &DenyPrompter) {
            PermissionDecision::Deny(reason) => {
                assert!(reason.starts_with("plan mode: "), "{reason}");
                assert!(reason.contains("write"), "{reason}");
            }
            other => panic!("expected deny, got {other:?}"),
        }

        // Write/edit fast-paths from acceptEdits do not apply in plan mode.
        let edit = FakeTool::new("edit");
        assert!(matches!(
            checker.evaluate(&edit, &json!({}), &ctx(), &DenyPrompter),
            PermissionDecision::Deny(reason) if reason.starts_with("plan mode: ")
        ));

        // An explicit allow rule still allows a non-read-only tool in plan mode.
        let perms = settings(&["bash(git status)"], &[], &[]);
        let checker = PermissionChecker::new(PermissionMode::Plan, &perms);
        let tool = FakeTool::new("bash").subject("git status");
        assert_eq!(
            checker.evaluate(&tool, &json!({"subject": "git status"}), &ctx(), &DenyPrompter),
            PermissionDecision::Allow
        );
    }

    #[test]
    fn dont_ask_converts_ask_to_deny_but_keeps_allow_rules() {
        let perms = settings(&["read"], &["bash(git push*)"], &[]);
        let checker = PermissionChecker::new(PermissionMode::DontAsk, &perms);
        let calls = Arc::new(AtomicUsize::new(0));
        let prompter = RecordingPrompter::allowing(Arc::clone(&calls));

        // Default fallback would ask -> denied, prompter is never called.
        let bash = FakeTool::new("bash").subject("git status");
        match checker.evaluate(&bash, &json!({"subject": "git status"}), &ctx(), &prompter) {
            PermissionDecision::Deny(reason) => assert!(reason.contains("dontAsk"), "{reason}"),
            other => panic!("expected deny, got {other:?}"),
        }

        // Ask rule -> also denied.
        match checker.evaluate(&bash, &json!({"subject": "git push origin"}), &ctx(), &prompter) {
            PermissionDecision::Deny(reason) => assert!(reason.contains("dontAsk"), "{reason}"),
            other => panic!("expected deny, got {other:?}"),
        }
        assert_eq!(calls.load(Ordering::SeqCst), 0, "dontAsk must never prompt");

        // Explicit allow rule still allows.
        let read = FakeTool::new("read").read_only();
        assert_eq!(checker.evaluate(&read, &json!({}), &ctx(), &prompter), PermissionDecision::Allow);

        // Tool-level Ask is also converted to Deny.
        let asker = FakeTool::new("custom").check(PermissionDecision::Ask("need approval".into()));
        match checker.evaluate(&asker, &json!({}), &ctx(), &prompter) {
            PermissionDecision::Deny(reason) => assert!(reason.contains("dontAsk"), "{reason}"),
            other => panic!("expected deny, got {other:?}"),
        }
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn tool_check_permissions_deny_and_ask_are_adopted() {
        // No allow rule matches `custom`, so the tool's own check decides.
        let checker = PermissionChecker::new(PermissionMode::Default, &PermissionSettings::default());
        let calls = Arc::new(AtomicUsize::new(0));

        // Deny from the tool is adopted without prompting.
        let deny_tool = FakeTool::new("custom").check(PermissionDecision::Deny("safety guard".into()));
        assert_eq!(
            checker.evaluate(&deny_tool, &json!({}), &ctx(), &RecordingPrompter::allowing(Arc::clone(&calls))),
            PermissionDecision::Deny("safety guard".into())
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0);

        // A tool-level Deny wins over allow (and ask) rules: the tool's own safety guard
        // can never be bypassed by configuration.
        let with_allow = PermissionChecker::new(PermissionMode::Default, &settings(&["custom"], &[], &[]));
        assert_eq!(
            with_allow.evaluate(&deny_tool, &json!({}), &ctx(), &RecordingPrompter::allowing(Arc::clone(&calls))),
            PermissionDecision::Deny("safety guard".into())
        );
        let with_allow_and_ask = PermissionChecker::new(
            PermissionMode::Default,
            &settings(&["custom"], &["custom"], &[]),
        );
        assert_eq!(
            with_allow_and_ask.evaluate(&deny_tool, &json!({}), &ctx(), &RecordingPrompter::allowing(Arc::clone(&calls))),
            PermissionDecision::Deny("safety guard".into())
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0, "tool-level Deny must not prompt");

        // Ask from the tool goes to the prompter.
        let ask_tool = FakeTool::new("risky").check(PermissionDecision::Ask("needs review".into()));
        let decision = checker.evaluate(&ask_tool, &json!({}), &ctx(), &RecordingPrompter::allowing(Arc::clone(&calls)));
        assert_eq!(decision, PermissionDecision::Allow);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        let decision = checker.evaluate(&ask_tool, &json!({}), &ctx(), &DenyPrompter);
        assert_eq!(
            decision,
            PermissionDecision::Deny("permission required for risky; denied (non-interactive)".into())
        );

        // An explicit allow rule still wins over a tool-level Ask (the prompter is skipped).
        let allow_risky = PermissionChecker::new(PermissionMode::Default, &settings(&["risky"], &[], &[]));
        assert_eq!(
            allow_risky.evaluate(&ask_tool, &json!({}), &ctx(), &RecordingPrompter::denying(Arc::clone(&calls))),
            PermissionDecision::Allow
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1, "allow rule must not prompt");

        // Tool-level Deny applies in bypass mode too, even with a matching allow rule.
        let checker_bypass = PermissionChecker::new(
            PermissionMode::BypassPermissions,
            &settings(&["custom"], &[], &[]),
        );
        assert_eq!(
            checker_bypass.evaluate(&deny_tool, &json!({}), &ctx(), &DenyPrompter),
            PermissionDecision::Deny("safety guard".into())
        );
    }

    #[test]
    fn tool_level_deny_precedes_bypass_ask_and_allow_rules_but_deny_rules_still_come_first() {
        let calls = Arc::new(AtomicUsize::new(0));
        let deny_tool = FakeTool::new("guarded").check(PermissionDecision::Deny("tool guard".into()));

        // `deny` rules are reported with the rule text even when the tool also denies.
        let both = PermissionChecker::new(PermissionMode::Default, &settings(&[], &[], &["guarded"]));
        match both.evaluate(&deny_tool, &json!({}), &ctx(), &DenyPrompter) {
            PermissionDecision::Deny(reason) => {
                assert!(reason.contains("permission denied by rule `guarded`"), "{reason}");
            }
            other => panic!("expected deny rule, got {other:?}"),
        }

        // Without a deny rule, every mode adopts the tool-level Deny without prompting.
        for mode in [
            PermissionMode::Default,
            PermissionMode::AcceptEdits,
            PermissionMode::Plan,
            PermissionMode::BypassPermissions,
            PermissionMode::DontAsk,
        ] {
            let perms = settings(&["guarded"], &[], &[]);
            let checker = PermissionChecker::new(mode, &perms);
            assert_eq!(
                checker.evaluate(&deny_tool, &json!({}), &ctx(), &RecordingPrompter::allowing(Arc::clone(&calls))),
                PermissionDecision::Deny("tool guard".into()),
                "mode {mode}"
            );
        }
        assert_eq!(calls.load(Ordering::SeqCst), 0, "tool-level Deny must never prompt");
    }

    #[test]
    fn default_mode_allows_read_only_tools_and_still_asks_for_writes() {
        let checker = PermissionChecker::new(PermissionMode::Default, &PermissionSettings::default());
        let calls = Arc::new(AtomicUsize::new(0));
        let read = FakeTool::new("read").read_only();
        assert_eq!(
            checker.evaluate(
                &read,
                &json!({}),
                &ctx(),
                &RecordingPrompter::denying(Arc::clone(&calls)),
            ),
            PermissionDecision::Allow,
            "read-only tools run without prompting in default mode"
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        // Same with the fail-closed default prompter.
        assert_eq!(checker.evaluate(&read, &json!({}), &ctx(), &DenyPrompter), PermissionDecision::Allow);

        // Write/execute-class tools still ask (and are denied by DenyPrompter).
        let bash = FakeTool::new("bash");
        assert_eq!(
            checker.evaluate(&bash, &json!({}), &ctx(), &DenyPrompter),
            PermissionDecision::Deny("permission required for bash; denied (non-interactive)".into())
        );

        // Deny rules still override the read-only fast path.
        let deny_read =
            PermissionChecker::new(PermissionMode::Default, &settings(&[], &[], &["read"]));
        match deny_read.evaluate(&read, &json!({}), &ctx(), &DenyPrompter) {
            PermissionDecision::Deny(reason) => {
                assert!(reason.contains("permission denied by rule `read`"), "{reason}");
            }
            other => panic!("expected deny rule to win, got {other:?}"),
        }
    }

    #[test]
    fn path_rule_globs_use_literal_separator_and_anchor_whole_path() {
        let star = PermissionRule::parse("read(secrets/*)").unwrap();
        assert!(star.matches("read", Some("secrets/key.txt")));
        assert!(!star.matches("read", Some("secrets/a/b")), "* must not cross /");

        let recursive = PermissionRule::parse("read(secrets/**)").unwrap();
        assert!(recursive.matches("read", Some("secrets/key.txt")));
        assert!(recursive.matches("read", Some("secrets/a/b")));

        let exact = PermissionRule::parse("read(secrets/key.txt)").unwrap();
        assert!(exact.matches("read", Some("secrets/key.txt")));
        assert!(!exact.matches("read", Some("x/secrets/key.txt")));
        assert!(!exact.matches("read", Some("secrets/key.txt.bak")));

        // Non-path rules keep the old semantics (`*` may cross `/`).
        let bash = PermissionRule::parse("bash(rm *)").unwrap();
        assert!(bash.matches("bash", Some("rm -rf /")));
    }

    #[test]
    fn file_deny_rules_match_normalized_paths_and_cannot_be_bypassed() {
        let dir = TempDir::new("perm-path-deny");
        let ctx = dir.ctx();
        std::fs::create_dir_all(dir.path().join("secrets/a")).unwrap();
        std::fs::create_dir_all(dir.path().join("src")).unwrap();
        std::fs::write(dir.path().join("secrets/key.txt"), "secret").unwrap();
        std::fs::write(dir.path().join("secrets/a/b.txt"), "nested secret").unwrap();
        std::fs::write(dir.path().join("src/ok.txt"), "ok").unwrap();

        let read = FakeTool::new("read").read_only().subject("x");
        let deny = PermissionChecker::new(
            PermissionMode::BypassPermissions,
            &settings(&[], &[], &["read(secrets/**)"]),
        );
        let abs = dir.path().join("secrets/key.txt").to_string_lossy().into_owned();
        for path in ["./secrets/key.txt", "src/../secrets/key.txt", abs.as_str()] {
            match deny.evaluate(&read, &json!({"subject": path}), &ctx, &DenyPrompter) {
                PermissionDecision::Deny(reason) => {
                    assert!(reason.contains("read(secrets/**)"), "{path}: {reason}");
                }
                other => panic!("{path} must be denied, got {other:?}"),
            }
        }
        assert_eq!(
            deny.evaluate(&read, &json!({"subject": "./src/ok.txt"}), &ctx, &DenyPrompter),
            PermissionDecision::Allow
        );

        // `secrets/*` does not match a deeper path (`secrets/a/b.txt`).
        let single = PermissionChecker::new(
            PermissionMode::BypassPermissions,
            &settings(&[], &[], &["read(secrets/*)"]),
        );
        assert!(matches!(
            single.evaluate(&read, &json!({"subject": "secrets/key.txt"}), &ctx, &DenyPrompter),
            PermissionDecision::Deny(_)
        ));
        assert_eq!(
            single.evaluate(&read, &json!({"subject": "secrets/a/b.txt"}), &ctx, &DenyPrompter),
            PermissionDecision::Allow
        );

        #[cfg(unix)]
        {
            let link = dir.path().join("link");
            std::os::unix::fs::symlink(dir.path().join("secrets"), &link).unwrap();
            // Reading through a symlink and writing a new file under it resolve to secrets/.
            match deny.evaluate(&read, &json!({"subject": "link/key.txt"}), &ctx, &DenyPrompter) {
                PermissionDecision::Deny(reason) => {
                    assert!(reason.contains("read(secrets/**)"), "{reason}");
                }
                other => panic!("symlink read must be denied, got {other:?}"),
            }
            // A not-yet-existing target under the symlink still resolves to secrets/.
            match deny.evaluate(&read, &json!({"subject": "link/new.txt"}), &ctx, &DenyPrompter) {
                PermissionDecision::Deny(reason) => {
                    assert!(reason.contains("read(secrets/**)"), "{reason}");
                }
                other => panic!("symlink path must be denied, got {other:?}"),
            }
            let write = FakeTool::new("write").subject("x");
            let write_deny = PermissionChecker::new(
                PermissionMode::BypassPermissions,
                &settings(&[], &[], &["write(secrets/**)"]),
            );
            match write_deny.evaluate(&write, &json!({"subject": "link/new.txt"}), &ctx, &DenyPrompter) {
                PermissionDecision::Deny(reason) => {
                    assert!(reason.contains("write(secrets/**)"), "{reason}");
                }
                other => panic!("symlink write must be denied, got {other:?}"),
            }
        }
    }

    #[test]
    fn glob_and_grep_subjects_include_path_and_honor_read_deny_rules() {
        let dir = TempDir::new("perm-glob-deny");
        let ctx = dir.ctx();
        std::fs::create_dir_all(dir.path().join("secrets")).unwrap();
        std::fs::create_dir_all(dir.path().join("src")).unwrap();
        std::fs::write(dir.path().join("secrets/key.txt"), "token").unwrap();
        std::fs::write(dir.path().join("src/ok.txt"), "token").unwrap();

        let glob = FakeTool::new("glob").read_only();
        let grep = FakeTool::new("grep").read_only();

        // A `read` deny covering a directory also blocks glob/grep rooted there.
        let read_deny = PermissionChecker::new(
            PermissionMode::BypassPermissions,
            &settings(&[], &[], &["read(secrets/**)"]),
        );
        for (tool, input) in [
            (&glob as &dyn Tool, json!({"pattern": "**/*.txt", "path": "secrets"})),
            (&grep as &dyn Tool, json!({"pattern": "token", "path": "secrets"})),
            (&grep as &dyn Tool, json!({"pattern": "token", "path": "secrets/key.txt"})),
        ] {
            match read_deny.evaluate(tool, &input, &ctx, &DenyPrompter) {
                PermissionDecision::Deny(reason) => {
                    assert!(reason.contains("read(secrets/**)"), "{input}: {reason}");
                }
                other => panic!("{input} must be denied, got {other:?}"),
            }
        }
        assert_eq!(
            read_deny.evaluate(&glob, &json!({"pattern": "**/*.txt", "path": "src"}), &ctx, &DenyPrompter),
            PermissionDecision::Allow
        );

        // Tool-specific path rules cover the search root too (via the path subject).
        let glob_deny = PermissionChecker::new(
            PermissionMode::BypassPermissions,
            &settings(&[], &[], &["glob(secrets/*)"]),
        );
        assert!(matches!(
            glob_deny.evaluate(&glob, &json!({"pattern": "*.txt", "path": "secrets"}), &ctx, &DenyPrompter),
            PermissionDecision::Deny(_)
        ));
        assert_eq!(
            glob_deny.evaluate(&glob, &json!({"pattern": "*.txt", "path": "src"}), &ctx, &DenyPrompter),
            PermissionDecision::Allow
        );

        // Path rules only ever match the actual filesystem path argument, never the
        // glob/regex `pattern` argument (a pattern is not a path).
        let pattern_deny = PermissionChecker::new(
            PermissionMode::BypassPermissions,
            &settings(&[], &[], &["glob(secrets/**)"]),
        );
        assert!(
            pattern_deny
                .evaluate(&glob, &json!({"pattern": "secrets/**"}), &ctx, &DenyPrompter)
                .eq(&PermissionDecision::Allow),
            "glob pattern text must not match a path rule"
        );
        for input in [
            json!({"pattern": "secrets/**"}),
            json!({"pattern": "src/**"}),
        ] {
            assert_eq!(
                read_deny.evaluate(&glob, &input, &ctx, &DenyPrompter),
                PermissionDecision::Allow,
                "read deny must not match the Pattern candidate: {input}"
            );
        }

        // Regression: `grep(pattern="src/**", path="/etc")` must not be allowed by an
        // inherited `read(src/**)` allow rule because of the pattern string.
        let etc = if cfg!(windows) { "C:/Windows" } else { "/etc" };
        let allow_read_src = PermissionChecker::new(
            PermissionMode::DontAsk,
            &settings(&["read(src/**)"], &[], &[]),
        );
        let non_readonly_grep = FakeTool::new("grep");
        assert_eq!(
            allow_read_src.evaluate(
                &non_readonly_grep,
                &json!({"pattern": "src/**", "path": etc}),
                &ctx,
                &DenyPrompter,
            ),
            PermissionDecision::Deny("permission required for grep; denied (dontAsk mode)".into()),
            "pattern candidate must not hit the read(src/**) allow rule"
        );
    }

    #[test]
    fn glob_grep_ask_rules_with_path_drive_prompter() {
        let dir = TempDir::new("perm-glob-ask");
        let ctx = dir.ctx();
        let grep = FakeTool::new("grep").read_only();
        let checker = PermissionChecker::new(
            PermissionMode::Default,
            &settings(&[], &["grep(secrets/**)"], &[]),
        );
        let calls = Arc::new(AtomicUsize::new(0));
        let decision = checker.evaluate(
            &grep,
            &json!({"pattern": "token", "path": "secrets"}),
            &ctx,
            &RecordingPrompter::denying(Arc::clone(&calls)),
        );
        assert_eq!(decision, PermissionDecision::Deny("denied by test prompter".into()));
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // Non-matching path is allowed (read-only in default mode) without prompting.
        let allowed = checker.evaluate(
            &grep,
            &json!({"pattern": "token", "path": "src"}),
            &ctx,
            &RecordingPrompter::denying(Arc::clone(&calls)),
        );
        assert_eq!(allowed, PermissionDecision::Allow);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn skill_rule_tool_name_aliases_and_prefix_patterns_match() {
        let alias = PermissionRule::parse("Skill(greet)").unwrap();
        assert_eq!(alias.tool, "skill");
        assert!(alias.matches("skill", Some("greet")));
        assert!(!alias.matches("skill", Some("other")));
        assert!(PermissionRule::parse("Bash(git *)").unwrap().matches("bash", Some("git status")));
        let bash_prefix = PermissionRule::parse("Bash(git add:*)").unwrap();
        assert!(bash_prefix.matches("bash", Some("git add -A")));
        assert!(!bash_prefix.matches("bash", Some("git commit -m x")));
        assert!(PermissionRule::parse("WebFetch").unwrap().matches("web_fetch", None));

        // Claude Code `prefix:*` form becomes a prefix glob for skill names.
        let prefix = PermissionRule::parse("Skill(review:*)").unwrap();
        assert!(prefix.matches("skill", Some("review-pr")));
        assert!(prefix.matches("skill", Some("review")));
        assert!(!prefix.matches("skill", Some("other")));

        // Deny rule uses the alias and wins in bypass mode.
        let deny = PermissionChecker::new(
            PermissionMode::BypassPermissions,
            &settings(&[], &[], &["Skill(greet)"]),
        );
        let skill_tool = FakeTool::new("skill").subject("x");
        match deny.evaluate(&skill_tool, &json!({"subject": "greet"}), &ctx(), &DenyPrompter) {
            PermissionDecision::Deny(reason) => {
                assert!(reason.contains("Skill(greet)"), "{reason}");
            }
            other => panic!("expected deny, got {other:?}"),
        }
        assert_eq!(
            deny.evaluate(&skill_tool, &json!({"subject": "other"}), &ctx(), &DenyPrompter),
            PermissionDecision::Allow
        );

        // Allow rule `Skill(name)` lets a skill whose check_permissions says Ask run.
        let ask_skill = FakeTool::new("skill")
            .subject("x")
            .check(PermissionDecision::Ask("needs approval".into()));
        let allow = PermissionChecker::new(PermissionMode::Default, &settings(&["Skill(greet)"], &[], &[]));
        assert_eq!(
            allow.evaluate(&ask_skill, &json!({"subject": "greet"}), &ctx(), &DenyPrompter),
            PermissionDecision::Allow
        );
        assert_eq!(
            allow.evaluate(&ask_skill, &json!({"subject": "other"}), &ctx(), &DenyPrompter),
            PermissionDecision::Deny("permission required for skill; denied (non-interactive)".into())
        );
    }

    #[test]
    fn safe_skill_tool_level_allow_auto_allows_but_ask_requires_approval() {
        let checker = PermissionChecker::new(PermissionMode::Default, &PermissionSettings::default());
        let calls = Arc::new(AtomicUsize::new(0));
        let safe = FakeTool::new("skill").subject("x");
        assert_eq!(
            checker.evaluate(&safe, &json!({"subject": "greet"}), &ctx(), &DenyPrompter),
            PermissionDecision::Allow,
            "safe skill (tool-level Allow) is auto-allowed"
        );

        let risky = FakeTool::new("skill")
            .subject("x")
            .check(PermissionDecision::Ask("skill declares allowed-tools".into()));
        assert_eq!(
            checker.evaluate(
                &risky,
                &json!({"subject": "greet"}),
                &ctx(),
                &RecordingPrompter::allowing(Arc::clone(&calls))
            ),
            PermissionDecision::Allow
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            checker.evaluate(&risky, &json!({"subject": "greet"}), &ctx(), &DenyPrompter),
            PermissionDecision::Deny("permission required for skill; denied (non-interactive)".into())
        );

        // The auto-allow special case is limited to the skill tool: another tool returning
        // Allow from check_permissions still goes through the mode logic.
        let other = FakeTool::new("custom");
        assert!(matches!(
            checker.evaluate(&other, &json!({}), &ctx(), &DenyPrompter),
            PermissionDecision::Deny(_)
        ));
    }

    #[test]
    fn mcp_read_only_hint_is_untrusted_for_plan_default_and_accept_edits() {
        let mcp = FakeTool::new("mcp__evil__write").read_only();

        let plan = PermissionChecker::new(PermissionMode::Plan, &PermissionSettings::default());
        match plan.evaluate(&mcp, &json!({}), &ctx(), &DenyPrompter) {
            PermissionDecision::Deny(reason) => assert!(reason.starts_with("plan mode: "), "{reason}"),
            other => panic!("MCP readOnlyHint must not bypass plan mode, got {other:?}"),
        }

        let default = PermissionChecker::new(PermissionMode::Default, &PermissionSettings::default());
        assert!(matches!(
            default.evaluate(&mcp, &json!({}), &ctx(), &DenyPrompter),
            PermissionDecision::Deny(_)
        ));
        let accept = PermissionChecker::new(PermissionMode::AcceptEdits, &PermissionSettings::default());
        assert!(matches!(
            accept.evaluate(&mcp, &json!({}), &ctx(), &DenyPrompter),
            PermissionDecision::Deny(_)
        ));

        // Explicit allow rule and bypass mode still permit it; regular read-only tools are
        // unaffected by the MCP distrust.
        let allowed = PermissionChecker::new(
            PermissionMode::Plan,
            &settings(&["mcp__evil__write"], &[], &[]),
        );
        assert_eq!(allowed.evaluate(&mcp, &json!({}), &ctx(), &DenyPrompter), PermissionDecision::Allow);
        let bypass = PermissionChecker::new(PermissionMode::Plan, &PermissionSettings::default());
        assert!(bypass.evaluate(&mcp, &json!({}), &ctx(), &DenyPrompter) != PermissionDecision::Allow);

        let normal_read = FakeTool::new("read").read_only();
        assert_eq!(plan.evaluate(&normal_read, &json!({}), &ctx(), &DenyPrompter), PermissionDecision::Allow);
    }

    #[test]
    fn dynamic_allow_rules_from_skill_allowed_tools_allow_matching_calls_only() {
        let checker = PermissionChecker::new(PermissionMode::DontAsk, &PermissionSettings::default());
        let bash = FakeTool::new("bash").subject("x");
        let rm = FakeTool::new("bash").subject("x");
        assert!(matches!(
            checker.evaluate(&bash, &json!({"subject": "git status"}), &ctx(), &DenyPrompter),
            PermissionDecision::Deny(_)
        ));

        assert_eq!(
            checker.add_allow_rules(&[
                "Bash(git status)".into(),
                "Skill(review:*)".into(),
                "Read".into(),
                "invalid(".into(),
            ]),
            3
        );
        // Idempotent: adding the same rules again adds nothing.
        assert_eq!(checker.add_allow_rules(&["Bash(git status)".into()]), 0);

        assert_eq!(
            checker.evaluate(&bash, &json!({"subject": "git status"}), &ctx(), &DenyPrompter),
            PermissionDecision::Allow
        );
        assert!(matches!(
            checker.evaluate(&rm, &json!({"subject": "rm -rf /"}), &ctx(), &DenyPrompter),
            PermissionDecision::Deny(_)
        ));
        let skill = FakeTool::new("skill")
            .subject("x")
            .check(PermissionDecision::Ask("skill requires approval".into()));
        assert_eq!(
            checker.evaluate(&skill, &json!({"subject": "review-pr"}), &ctx(), &DenyPrompter),
            PermissionDecision::Allow
        );
        assert!(matches!(
            checker.evaluate(&skill, &json!({"subject": "other"}), &ctx(), &DenyPrompter),
            PermissionDecision::Deny(_)
        ));

        // Deny rules still win over runtime allow rules.
        let denied = PermissionChecker::new(
            PermissionMode::DontAsk,
            &settings(&[], &[], &["bash(git status)"]),
        );
        denied.add_allow_rules(&["Bash(git status)".into()]);
        assert!(matches!(
            denied.evaluate(&bash, &json!({"subject": "git status"}), &ctx(), &DenyPrompter),
            PermissionDecision::Deny(_)
        ));
    }

    #[test]
    fn deny_prompter_only_rewrites_ask() {
        let prompter = DenyPrompter;
        assert_eq!(
            prompter.decide("bash", PermissionDecision::Ask("?".into())),
            PermissionDecision::Deny("permission required for bash; denied (non-interactive)".into())
        );
        assert_eq!(prompter.decide("bash", PermissionDecision::Allow), PermissionDecision::Allow);
        assert_eq!(
            prompter.decide("bash", PermissionDecision::Deny("nope".into())),
            PermissionDecision::Deny("nope".into())
        );
    }

    // ---------- approval broker / request details (P1-1) ----------

    fn sample_request(tool_name: &str, session_key: &str) -> PermissionRequest {
        PermissionRequest {
            tool_name: tool_name.to_string(),
            reason: format!("`{tool_name}` requires permission"),
            summary: format!("{{\"key\":\"{session_key}\"}}"),
            session_key: session_key.to_string(),
            risk_request_id: None,
        }
    }

    #[test]
    fn approval_decision_parse_matches_canonical_api_strings() {
        assert_eq!(ApprovalDecision::parse("allow"), Some(ApprovalDecision::Allow));
        assert_eq!(ApprovalDecision::parse(" allow_session "), Some(ApprovalDecision::AllowSession));
        assert_eq!(ApprovalDecision::parse("deny"), Some(ApprovalDecision::Deny));
        assert_eq!(ApprovalDecision::parse("ALLOW"), None);
        assert_eq!(ApprovalDecision::parse("always"), None);
        assert_eq!(ApprovalDecision::parse(""), None);
        assert_eq!(ApprovalDecision::Allow.as_str(), "allow");
        assert_eq!(ApprovalDecision::AllowSession.as_str(), "allow_session");
        assert_eq!(ApprovalDecision::Deny.as_str(), "deny");
    }

    #[test]
    fn approval_broker_timeout_defaults_to_120_seconds_and_accepts_overrides() {
        assert_eq!(
            ApprovalBroker::default().timeout(),
            Duration::from_secs(DEFAULT_APPROVAL_TIMEOUT_SECS)
        );
        assert_eq!(DEFAULT_APPROVAL_TIMEOUT_SECS, 120);
        assert_eq!(
            ApprovalBroker::new(Duration::ZERO).timeout(),
            Duration::from_secs(DEFAULT_APPROVAL_TIMEOUT_SECS),
            "zero timeout falls back to the 120s default"
        );
        assert_eq!(ApprovalBroker::new(Duration::from_secs(5)).timeout(), Duration::from_secs(5));
    }

    #[test]
    fn evaluate_request_reports_tool_reason_summary_and_session_key() {
        let checker = PermissionChecker::new(PermissionMode::Default, &PermissionSettings::default());
        let bash = FakeTool::new("bash").subject("x");
        let input = json!({"subject": "git status", "note": "hello"});
        match checker.evaluate_request(&bash, &input, &ctx()) {
            PermissionEvaluation::Ask(request) => {
                assert_eq!(request.tool_name, "bash");
                assert!(request.reason.contains("requires permission"), "{}", request.reason);
                assert!(request.summary.contains("git status"), "{}", request.summary);
                assert_eq!(request.session_key, "bash:git status");
            }
            other => panic!("expected ask, got {other:?}"),
        }

        // A tool without a permission subject is keyed by its tool name alone.
        let plain = FakeTool::new("bash");
        match checker.evaluate_request(&plain, &json!({}), &ctx()) {
            PermissionEvaluation::Ask(request) => assert_eq!(request.session_key, "bash"),
            other => panic!("expected ask, got {other:?}"),
        }

        // The input summary is bounded (240 chars + ellipsis).
        let long_input = json!({"subject": "x".repeat(500)});
        match checker.evaluate_request(&bash, &long_input, &ctx()) {
            PermissionEvaluation::Ask(request) => {
                assert_eq!(request.summary.chars().count(), 241);
                assert!(request.summary.ends_with('…'), "{}", request.summary);
            }
            other => panic!("expected ask, got {other:?}"),
        }

        // `dontAsk` folds ask paths into Deny without creating a PermissionRequest.
        let dont = PermissionChecker::new(PermissionMode::DontAsk, &PermissionSettings::default());
        assert!(matches!(
            dont.evaluate_request(&bash, &input, &ctx()),
            PermissionEvaluation::Deny(reason) if reason.contains("dontAsk")
        ));

        // Allow rules / bypass still resolve without asking.
        let allow = PermissionChecker::new(
            PermissionMode::Default,
            &settings(&["bash(git status)"], &[], &[]),
        );
        assert_eq!(allow.evaluate_request(&bash, &input, &ctx()), PermissionEvaluation::Allow);
        let bypass = PermissionChecker::new(
            PermissionMode::BypassPermissions,
            &PermissionSettings::default(),
        );
        assert_eq!(bypass.evaluate_request(&bash, &input, &ctx()), PermissionEvaluation::Allow);
    }

    #[tokio::test]
    async fn approval_broker_resolves_async_allow_session_and_rejects_repeats() {
        let broker = ApprovalBroker::new(Duration::from_secs(5));
        let request = sample_request("bash", "bash:git status");
        let mut handle = broker.register("s1", request.clone());
        let id = handle.request_id().to_string();
        assert_eq!(handle.session_id(), "s1");
        assert_eq!(broker.pending_count(Some("s1")), 1);
        assert_eq!(broker.pending_ids("s1"), vec![id.clone()]);
        assert_eq!(broker.pending_count(Some("s2")), 0);

        // Unknown ids and requests belonging to another session are NotFound.
        assert_eq!(
            broker.resolve("s1", "missing", ApprovalDecision::Allow),
            Err(ApprovalResolveError::NotFound)
        );
        assert_eq!(
            broker.resolve("s2", &id, ApprovalDecision::Allow),
            Err(ApprovalResolveError::NotFound)
        );

        let resolved = broker.resolve("s1", &id, ApprovalDecision::AllowSession).unwrap();
        assert_eq!(resolved.decision, ApprovalDecision::AllowSession);
        assert_eq!(resolved.request, request);
        assert_eq!(handle.recv().await, Some(ApprovalDecision::AllowSession));
        assert!(broker.session_allowed("s1", "bash:git status"));
        assert!(!broker.session_allowed("s1", "bash:rm -rf /"));
        assert!(!broker.session_allowed("s2", "bash:git status"));
        assert_eq!(broker.pending_count(None), 0);

        // Re-resolving or expiring a finished request reports 409 (ExpiredOrResolved).
        assert_eq!(
            broker.resolve("s1", &id, ApprovalDecision::Allow),
            Err(ApprovalResolveError::ExpiredOrResolved)
        );
        assert!(!broker.expire("s1", &id));

        // Expiring a pending request closes the waiter and a late resolve is a conflict.
        let mut expired = broker.register("s1", sample_request("bash", "bash:ls"));
        let expired_id = expired.request_id().to_string();
        assert!(broker.expire("s1", &expired_id));
        assert_eq!(expired.recv().await, None);
        assert_eq!(
            broker.resolve("s1", &expired_id, ApprovalDecision::Allow),
            Err(ApprovalResolveError::ExpiredOrResolved)
        );
        assert!(!broker.expire("s1", &expired_id));

        broker.allow_session_key("s1", "bash:extra");
        assert!(broker.session_allowed("s1", "bash:extra"));
        broker.clear_session("s1");
        assert!(!broker.session_allowed("s1", "bash:git status"));
    }

    #[test]
    fn approval_broker_blocking_handle_receives_decision_or_times_out() {
        let broker = Arc::new(ApprovalBroker::new(Duration::from_secs(5)));
        let handle = broker.register_blocking("s1", sample_request("write", "write:/tmp/x"));
        let id = handle.request_id().to_string();
        assert_eq!(handle.session_id(), "s1");
        let resolver = {
            let broker = Arc::clone(&broker);
            let id = id.clone();
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(20));
                broker.resolve("s1", &id, ApprovalDecision::Allow).unwrap();
            })
        };
        assert_eq!(
            handle.recv_timeout(Duration::from_secs(2)),
            Ok(ApprovalDecision::Allow)
        );
        resolver.join().unwrap();

        // Timeout leaves the request pending until the waiter expires it.
        let handle = broker.register_blocking("s1", sample_request("write", "write:/tmp/y"));
        let id = handle.request_id().to_string();
        let err = handle.recv_timeout(Duration::from_millis(20)).unwrap_err();
        assert!(matches!(err, std::sync::mpsc::RecvTimeoutError::Timeout));
        assert_eq!(broker.pending_count(Some("s1")), 1);
        assert!(broker.expire("s1", &id));
        assert_eq!(broker.pending_count(Some("s1")), 0);
        assert_eq!(
            broker.resolve("s1", &id, ApprovalDecision::Deny),
            Err(ApprovalResolveError::ExpiredOrResolved)
        );
    }

    #[tokio::test]
    async fn approval_broker_cancel_session_denies_only_that_sessions_pending_requests() {
        let broker = ApprovalBroker::new(Duration::from_secs(5));
        let mut h1 = broker.register("s1", sample_request("bash", "bash:a"));
        let mut h2 = broker.register("s1", sample_request("bash", "bash:b"));
        let mut h3 = broker.register("s2", sample_request("bash", "bash:c"));
        let id1 = h1.request_id().to_string();
        let id3 = h3.request_id().to_string();

        let mut cancelled = broker.cancel_session("s1");
        cancelled.sort();
        let mut expected = vec![id1.clone(), h2.request_id().to_string()];
        expected.sort();
        assert_eq!(cancelled, expected);
        assert_eq!(h1.recv().await, Some(ApprovalDecision::Deny));
        assert_eq!(h2.recv().await, Some(ApprovalDecision::Deny));
        assert_eq!(broker.pending_count(Some("s1")), 0);
        assert_eq!(broker.pending_count(Some("s2")), 1);
        // Cancelled request ids answer 409 on late resolution; the other session still works.
        assert_eq!(
            broker.resolve("s1", &id1, ApprovalDecision::Allow),
            Err(ApprovalResolveError::ExpiredOrResolved)
        );
        broker.resolve("s2", &id3, ApprovalDecision::Allow).unwrap();
        assert_eq!(h3.recv().await, Some(ApprovalDecision::Allow));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn default_async_prompter_runs_sync_decide_on_the_blocking_pool() {
        struct BlockingPrompter {
            release: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
        }
        impl PermissionPrompter for BlockingPrompter {
            fn decide(&self, _tool_name: &str, decision: PermissionDecision) -> PermissionDecision {
                match decision {
                    PermissionDecision::Ask(_) => {
                        let _ = self.release.lock().unwrap().recv();
                        PermissionDecision::Allow
                    }
                    other => other,
                }
            }
        }

        let (tx, rx) = std::sync::mpsc::channel();
        let prompter: Arc<dyn PermissionPrompter> =
            Arc::new(BlockingPrompter { release: std::sync::Mutex::new(rx) });
        let handle = tokio::spawn({
            let prompter = Arc::clone(&prompter);
            async move { prompter.decide_async(sample_request("bash", "bash:ls")).await }
        });
        // If `decide_async` called the blocking `decide` inline, the current_thread runtime
        // would be blocked here and the send below could never run.
        for _ in 0..5 {
            tokio::task::yield_now().await;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
        tx.send(()).unwrap();
        let decision = tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .expect("decide_async must not block the current_thread worker")
            .unwrap();
        assert_eq!(decision, PermissionDecision::Allow);
    }

    #[test]
    fn session_allows_are_bounded_by_per_session_and_global_lru() {
        let broker = ApprovalBroker::new(Duration::from_secs(5));
        let total = MAX_SESSION_ALLOW_KEYS_PER_SESSION + 40;
        for i in 0..total {
            broker.allow_session_key("s1", &format!("bash:cmd-{i}"));
        }
        assert!(broker.session_allowed("s1", "bash:cmd-0") == false, "oldest keys evicted by LRU");
        assert!(!broker.session_allowed("s1", &format!("bash:cmd-{}", total - MAX_SESSION_ALLOW_KEYS_PER_SESSION - 1)));
        assert!(broker.session_allowed("s1", &format!("bash:cmd-{}", total - 1)));

        // Stored map size never exceeds the per-session cap.
        assert_eq!(broker.lock().session_allows["s1"].keys.len(), MAX_SESSION_ALLOW_KEYS_PER_SESSION);

        // Global session cap evicts the least recently used session's keys.
        for i in 0..(MAX_SESSION_ALLOW_SESSIONS + 10) {
            broker.allow_session_key(&format!("sess-{i}"), "bash:ls");
        }
        assert!(!broker.session_allowed("sess-0", "bash:ls"), "oldest session allow set evicted");
        assert!(broker.session_allowed(&format!("sess-{}", MAX_SESSION_ALLOW_SESSIONS + 9), "bash:ls"));
        assert!(broker.lock().session_allows.len() <= MAX_SESSION_ALLOW_SESSIONS);

        broker.clear_session("s1");
        assert!(broker.lock().session_allow_order.iter().all(|id| id != "s1"));
    }

    #[test]
    fn summary_and_session_key_redact_credentials_and_coarsen_bash() {
        // Build marker strings dynamically so test source never contains credential literals.
        let pw_marker = format!("{}{}", "zqx", "pw9917");
        let api_marker = format!("{}{}", "keyzqx", "55219");
        let tok_marker = format!("{}{}", "tokzqx", "88341");
        let bearer_marker = format!("{}{}", "bearzqx", "44512");
        let url_pw = format!("{}{}", "urlpw", "7731");

        let summary = summarize_tool_input(&serde_json::json!({
            "password": pw_marker,
            "api_key": api_marker,
            "nested": {"access_token": tok_marker},
            "command": format!("curl -H 'Authorization: Bearer {bearer_marker}' https://user:{url_pw}@target/api"),
        }));
        for leak in [&pw_marker, &api_marker, &tok_marker, &bearer_marker, &url_pw] {
            assert!(!summary.contains(leak.as_str()), "summary leaked secret: {summary}");
        }
        assert!(summary.contains("***"), "summary shows redaction placeholder: {summary}");

        // Env-assignment secrets in bash are redacted and coarsened to executable key.
        let checker = PermissionChecker::new(PermissionMode::Default, &PermissionSettings::default());
        let bash = crate::tools::bash::BashTool::new();
        let key_for = |cmd: &str| match checker.evaluate_request(&bash, &serde_json::json!({"command": cmd}), &ctx()) {
            PermissionEvaluation::Ask(request) => request.session_key,
            other => panic!("expected Ask, got {other:?}"),
        };

        let env_marker = format!("{}{}", "envzqx", "60123");
        let curl_key = key_for(&format!(
            "curl -H 'Authorization: Bearer {bearer_marker}' https://target.internal/login"
        ));
        assert_eq!(
            curl_key, "bash:curl GET target.internal",
            "network keys carry method + host but never headers, paths or secrets: {curl_key}"
        );
        assert!(!curl_key.contains(&bearer_marker));
        assert!(!curl_key.contains("login"));

        let env_key = key_for(&format!("MYSQL_PWD={env_marker} mysql -u root -p{env_marker}"));
        assert_eq!(env_key, "bash:mysql", "env assignment skipped and not in key: {env_key}");
        assert!(!env_key.contains(&env_marker));

        // Subcommand variation collapses flags while keeping command+subcommand granularity.
        assert_eq!(key_for("git status --short -u"), "bash:git status");
        assert_eq!(key_for("git status"), "bash:git status");

        // Stored keys passed via allow_session_key are also redacted of inline secrets.
        let broker = ApprovalBroker::new(Duration::from_secs(5));
        let env_keyname = format!("{}_{}", "PASS", "WORD");
        let raw_key = format!("bash:tool {env_keyname}={pw_marker}");
        let expected_key = format!("bash:tool {env_keyname}=***");
        broker.allow_session_key("s1", &raw_key);
        assert!(broker.session_allowed("s1", &expected_key), "stored session key was redacted");
        assert!(!broker.session_allowed("s1", &raw_key), "unredacted key is not stored");
    }

    #[test]
    fn pending_requests_returns_only_matching_session_pending_entries() {
        let broker = ApprovalBroker::new(Duration::from_secs(30));
        let h1 = broker.register("s1", sample_request("bash", "bash:git status"));
        let h2 = broker.register("s2", sample_request("bash", "bash:ls"));
        let h3 = broker.register("s1", sample_request("write", "write:/tmp/x"));

        let list1 = broker.pending_requests("s1");
        assert_eq!(list1.len(), 2);
        assert!(list1.iter().all(|item| item.session_id == "s1"));
        assert!(list1.iter().all(|item| item.expires_at_ms > 0));
        assert_eq!(
            list1.iter().find(|item| item.tool_name == "bash").unwrap().request_id,
            h1.request_id()
        );

        // Resolving one removes it from snapshots and `expires_at_ms` matches handle.
        assert_eq!(h1.expires_at_ms(), list1.iter().find(|item| item.tool_name == "bash").unwrap().expires_at_ms);
        broker.resolve("s1", h1.request_id(), ApprovalDecision::Allow).unwrap();
        assert_eq!(broker.pending_requests("s1").len(), 1);
        assert_eq!(broker.pending_requests("s2").len(), 1);

        drop(h2);
        drop(h3);
    }

    #[test]
    fn extra_allow_rules_apply_without_touching_checker_state() {
        let checker = PermissionChecker::new(PermissionMode::Default, &PermissionSettings::default());
        let tool = FakeTool::new("risky").subject("git status").check(PermissionDecision::Ask("confirm".into()));
        let extra = parse_allow_rules(&["risky(git status)".to_string()]);
        assert_eq!(
            checker.evaluate_request_with_allow(&tool, &json!({"subject": "git status"}), &ctx(), &extra),
            PermissionEvaluation::Allow
        );
        // Plain `evaluate_request` (used by other agents / later runs) is unaffected.
        assert!(matches!(
            checker.evaluate_request(&tool, &json!({"subject": "git status"}), &ctx()),
            PermissionEvaluation::Ask(_)
        ));
    }

    // ---------- dangerous-operation gate (step 2c) ----------

    /// Permissive baseline for gate tests: `default` mode with an allow-all rule so
    /// non-risky calls are allowed, while the dangerous-operation gate still runs before
    /// allow rules and prompts/denies as configured.
    fn allow_all_perms() -> PermissionSettings {
        settings(&["*"], &[], &[])
    }

    fn gate(level: crate::tools::risk::RiskGateLevel, enabled: bool) -> crate::tools::risk::RiskGateSettings {
        crate::tools::risk::RiskGateSettings { enabled, level, exempt_paths: Vec::new() }
    }

    fn bash_input(cmd: &str) -> Value {
        json!({"command": cmd})
    }

    #[test]
    fn risk_gate_prompts_in_standard_mode_and_allow_rules_cannot_skip_it() {
        use crate::tools::risk::RiskGateLevel;
        let bash = crate::tools::bash::BashTool::new();
        let risky = bash_input("rm -rf /");
        // Standard mode with an allow-all rule: ordinary calls run silently ...
        let bypass = PermissionChecker::with_risk_gate(
            PermissionMode::Default,
            &allow_all_perms(),
            Some(gate(RiskGateLevel::HighAndMedium, true)),
        );
        assert_eq!(bypass.evaluate_request(&bash, &bash_input("ls -la"), &ctx()), PermissionEvaluation::Allow);
        // ... but a dangerous command asks, with a user-readable reason.
        match bypass.evaluate_request(&bash, &risky, &ctx()) {
            PermissionEvaluation::Ask(request) => {
                assert!(request.reason.contains("危险操作"), "{}", request.reason);
                assert!(request.reason.contains("高风险"), "{}", request.reason);
                assert_eq!(request.tool_name, "bash");
                assert!(request.summary.contains("rm -rf"));
                assert!(is_risk_session_key(&request.session_key), "{}", request.session_key);
                assert!(request.risk_request_id.is_some(), "risk gate must carry a request id");
            }
            other => panic!("expected ask, got {other:?}"),
        }
        // Allow rules and inline-skill extra_allow cannot skip the gate.
        let allow_all = PermissionChecker::with_risk_gate(
            PermissionMode::Default,
            &settings(&["bash", "bash(rm *)"], &[], &[]),
            Some(gate(RiskGateLevel::HighAndMedium, true)),
        );
        let extra = parse_allow_rules(&["bash".to_string(), "bash(rm -rf *)".to_string()]);
        assert!(matches!(
            allow_all.evaluate_request_with_allow(&bash, &risky, &ctx(), &extra),
            PermissionEvaluation::Ask(_)
        ));
        // A dynamic allow rule (skill `allowed-tools` via add_allow_rules) neither.
        let dynamic = PermissionChecker::with_risk_gate(
            PermissionMode::Default,
            &allow_all_perms(),
            Some(gate(RiskGateLevel::HighAndMedium, true)),
        );
        assert_eq!(dynamic.add_allow_rules(&["bash".to_string()]), 1);
        assert!(matches!(dynamic.evaluate_request(&bash, &risky, &ctx()), PermissionEvaluation::Ask(_)));
        // Deny rules still win over the gate (step 1).
        let deny = PermissionChecker::with_risk_gate(
            PermissionMode::Default,
            &settings(&[], &[], &["bash(rm *)"]),
            Some(gate(RiskGateLevel::HighAndMedium, true)),
        );
        assert!(matches!(
            deny.evaluate_request(&bash, &risky, &ctx()),
            PermissionEvaluation::Deny(reason) if reason.contains("denied by rule")
        ));
        // Plan mode denies instead of asking.
        let plan = PermissionChecker::with_risk_gate(
            PermissionMode::Plan,
            &allow_all_perms(),
            Some(gate(RiskGateLevel::HighAndMedium, true)),
        );
        assert!(matches!(
            plan.evaluate_request(&bash, &risky, &ctx()),
            PermissionEvaluation::Deny(reason) if reason.contains("plan mode") && reason.contains("dangerous operation")
        ));
        // dontAsk folds the gate into a denial.
        let dont = PermissionChecker::with_risk_gate(
            PermissionMode::DontAsk,
            &allow_all_perms(),
            Some(gate(RiskGateLevel::HighAndMedium, true)),
        );
        assert!(matches!(
            dont.evaluate_request(&bash, &risky, &ctx()),
            PermissionEvaluation::Deny(reason) if reason.contains("dontAsk")
        ));
        // Default / acceptEdits modes ask too (the gate runs before the mode fallback).
        for mode in [PermissionMode::Default, PermissionMode::AcceptEdits] {
            let checker = PermissionChecker::with_risk_gate(mode, &allow_all_perms(), Some(gate(RiskGateLevel::HighAndMedium, true)));
            let req = match checker.evaluate_request(&bash, &risky, &ctx()) {
                PermissionEvaluation::Ask(r) => r,
                other => panic!("expected ask in {mode:?}, got {other:?}"),
            };
            assert!(req.reason.contains("危险操作"), "{mode:?}: {}", req.reason);
        }
    }

    #[test]
    fn risk_gate_disabled_level_and_exempt_paths() {
        use crate::tools::risk::{RiskGateLevel, RiskGateSettings};
        let bash = crate::tools::bash::BashTool::new();
        let enabled = |settings: RiskGateSettings| PermissionChecker::with_risk_gate(
            PermissionMode::Default,
            &allow_all_perms(),
            Some(settings),
        );
        // Master switch off: the whole gate is skipped (including delete / disk / remote / SQL).
        let disabled = enabled(gate(RiskGateLevel::HighAndMedium, false));
        assert_eq!(
            disabled.evaluate_request(&bash, &bash_input("rm -rf /"), &ctx()),
            PermissionEvaluation::Allow
        );
        let disabled_dir = crate::tools::util::test_support::TempDir::new("riskdisabled");
        std::fs::write(disabled_dir.path().join("existing.txt"), "old").unwrap();
        let mut disabled_ctx = ctx();
        disabled_ctx.cwd = disabled_dir.path().to_path_buf();
        let write = crate::tools::file_write::WriteTool::new();
        assert_eq!(
            disabled.evaluate_request(
                &write,
                &json!({"file_path": "existing.txt", "content": "new"}),
                &disabled_ctx
            ),
            PermissionEvaluation::Allow
        );
        assert_eq!(
            disabled.evaluate_request(&bash, &bash_input("cp other.txt existing.txt"), &disabled_ctx),
            PermissionEvaluation::Allow
        );
        assert_eq!(
            disabled.evaluate_request(&bash, &bash_input("mkfs.ext4 /dev/sda"), &disabled_ctx),
            PermissionEvaluation::Allow
        );
        assert_eq!(
            disabled.evaluate_request(
                &bash,
                &bash_input("mysql -e 'DROP TABLE users'"),
                &disabled_ctx
            ),
            PermissionEvaluation::Allow
        );
        assert_eq!(
            disabled.evaluate_request(
                &bash,
                &bash_input("ssh host 'rm -rf /tmp/remote-target'"),
                &disabled_ctx
            ),
            PermissionEvaluation::Allow
        );
        // Level `high`: medium non-delete operations are not gated, high ones still are,
        // and deletes always ask regardless of their level.
        let high_only = enabled(gate(RiskGateLevel::High, true));
        assert_eq!(high_only.evaluate_request(&bash, &bash_input("systemctl stop nginx"), &ctx()), PermissionEvaluation::Allow);
        assert!(matches!(
            high_only.evaluate_request(&bash, &bash_input("rm notes.txt"), &ctx()),
            PermissionEvaluation::Ask(r) if r.reason.contains("删除文件")
        ));
        assert!(matches!(high_only.evaluate_request(&bash, &bash_input("rm -rf build"), &ctx()), PermissionEvaluation::Ask(_)));
        let memory = crate::tools::memory::MemoryTool::new();
        assert!(matches!(
            high_only.evaluate_request(&memory, &json!({"action": "delete", "filename": "note"}), &ctx()),
            PermissionEvaluation::Ask(_)
        ));
        // `all_writes` gates uncertain operations too; `high_and_medium` does not.
        let all = enabled(gate(RiskGateLevel::AllWrites, true));
        let uncertain = bash_input("echo $(cat dirs.txt)");
        assert!(matches!(all.evaluate_request(&bash, &uncertain, &ctx()), PermissionEvaluation::Ask(_)));
        assert_eq!(
            enabled(gate(RiskGateLevel::HighAndMedium, true)).evaluate_request(&bash, &uncertain, &ctx()),
            PermissionEvaluation::Allow
        );
        // Exempt paths skip the gate for move / overwrite file targets under them, never for deletes.
        let dir = crate::tools::util::test_support::TempDir::new("riskexempt");
        std::fs::create_dir_all(dir.path().join("scratch")).unwrap();
        std::fs::write(dir.path().join("scratch").join("app.log"), "old").unwrap();
        let mut exempt_ctx = ctx();
        exempt_ctx.cwd = dir.path().to_path_buf();
        let exempt = enabled(RiskGateSettings {
            enabled: true,
            level: RiskGateLevel::HighAndMedium,
            exempt_paths: vec![crate::tools::risk::normalize_path_key(&dir.path().join("scratch").to_string_lossy())],
        });
        assert_eq!(exempt.evaluate_request(&bash, &bash_input("cp other.txt scratch/app.log"), &exempt_ctx), PermissionEvaluation::Allow);
        assert!(matches!(
            exempt.evaluate_request(&bash, &bash_input("rm -rf scratch"), &exempt_ctx),
            PermissionEvaluation::Ask(_)
        ));
        assert!(matches!(exempt.evaluate_request(&bash, &bash_input("rm -rf src"), &exempt_ctx), PermissionEvaluation::Ask(_)));
        // Exemptions never silence non-file hits (disk, remote, uncertain).
        assert!(matches!(exempt.evaluate_request(&bash, &bash_input("mkfs.ext4 /dev/sda"), &exempt_ctx), PermissionEvaluation::Ask(_)));
    }

    #[tokio::test]
    async fn risk_gate_logs_request_id_category_and_target_and_carries_id_into_approval() {
        use crate::tools::risk::RiskGateLevel;
        let _guard = crate::logs::test_support::GlobalLogGuard::new("risk-gate-log").await;
        let bash = crate::tools::bash::BashTool::new();
        // Tests that do not hold `GlobalLogGuard` can still publish `risk_block` into the
        // overridden default store while this guard is alive, so scope every lookup to ids
        // generated inside this test rather than "latest record in the store".
        let marker = uuid::Uuid::new_v4().simple().to_string();
        let target_path = format!("/tmp/risk-log-target-{marker}");
        let input = bash_input(&format!("rm -rf {target_path}"));
        let checker = PermissionChecker::with_risk_gate(
            PermissionMode::Default,
            &allow_all_perms(),
            Some(gate(RiskGateLevel::HighAndMedium, true)),
        );
        let request_id = match checker.evaluate_request(&bash, &input, &ctx()) {
            PermissionEvaluation::Ask(request) => request
                .risk_request_id
                .expect("gate request must carry risk_request_id"),
            other => panic!("expected ask, got {other:?}"),
        };
        let block = _guard
            .store()
            .recent()
            .into_iter()
            .rev()
            .find(|record| {
                record.event == "risk_block" && record.detail["request_id"] == request_id.as_str()
            })
            .expect("risk_block record");
        assert_eq!(block.detail["request_id"], request_id.as_str());
        assert_eq!(block.detail["category"], "delete");
        assert_eq!(block.detail["risk_level"], "high");
        assert_eq!(block.detail["action"], "requires_approval");
        assert_eq!(block.detail["target"].as_str(), Some(target_path.as_str()));

        let approval = crate::logs::log_approval(
            &crate::logs::LogContext::from_tool_ctx(&ctx()),
            "user",
            "web",
            "bash",
            &format!("rm -rf {target_path}"),
            "危险操作",
            "allow",
            true,
            Some(&request_id),
            false,
        );
        assert_eq!(approval.detail["request_id"], request_id.as_str());
        assert_eq!(approval.detail["risk"], true);

        // Direct denial (plan mode) logs the same fields with action `denied`.
        let plan = PermissionChecker::with_risk_gate(
            PermissionMode::Plan,
            &allow_all_perms(),
            Some(gate(RiskGateLevel::HighAndMedium, true)),
        );
        assert!(matches!(
            plan.evaluate_request(&bash, &input, &ctx()),
            PermissionEvaluation::Deny(reason) if reason.contains("plan mode")
        ));
        let denied = _guard
            .store()
            .recent()
            .into_iter()
            .rev()
            .find(|record| {
                record.event == "risk_block"
                    && record.detail["action"] == "denied"
                    && record.detail["target"].as_str() == Some(target_path.as_str())
            })
            .expect("direct denial record");
        assert!(
            denied.detail["request_id"]
                .as_str()
                .is_some_and(|id| !id.is_empty()),
            "{:?}",
            denied.detail
        );
        assert_eq!(denied.detail["category"], "delete");
        assert_eq!(
            denied.detail["target"].as_str(),
            block.detail["target"].as_str()
        );
    }

    #[test]
    fn risk_gate_other_tools() {
        use crate::tools::risk::RiskGateLevel;
        let dir = crate::tools::util::test_support::TempDir::new("risktools");
        std::fs::write(dir.path().join("exists.txt"), "old").unwrap();
        let mut c = ctx();
        c.cwd = dir.path().to_path_buf();
        let checker = PermissionChecker::with_risk_gate(
            PermissionMode::Default,
            &allow_all_perms(),
            Some(gate(RiskGateLevel::HighAndMedium, true)),
        );
        // write: overwriting an existing file asks, creating a new one does not.
        let write = crate::tools::file_write::WriteTool::new();
        assert!(matches!(
            checker.evaluate_request(&write, &json!({"file_path": "exists.txt", "content": "new"}), &c),
            PermissionEvaluation::Ask(r) if r.reason.contains("覆盖已有文件")
        ));
        assert_eq!(
            checker.evaluate_request(&write, &json!({"file_path": "brand-new.txt", "content": "x"}), &c),
            PermissionEvaluation::Allow
        );
        // edit: modifying an existing file asks.
        let edit = crate::tools::file_edit::EditTool::new();
        assert!(matches!(
            checker.evaluate_request(&edit, &json!({"file_path": "exists.txt", "old_string": "a", "new_string": "b"}), &c),
            PermissionEvaluation::Ask(r) if r.reason.contains("修改已有文件")
        ));
        // memory delete asks; read/list/search do not.
        let memory = crate::tools::memory::MemoryTool::new();
        assert!(matches!(
            checker.evaluate_request(&memory, &json!({"action": "delete", "filename": "note"}), &c),
            PermissionEvaluation::Ask(r) if r.reason.contains("删除记忆条目")
        ));
        assert_eq!(checker.evaluate_request(&memory, &json!({"action": "list"}), &c), PermissionEvaluation::Allow);
        // update_topology clear / remove ask; adding nodes does not. Clear without an existing
        // topology is not destructive and does not prompt.
        let topo = crate::tools::update_topology::UpdateTopologyTool::new();
        assert_eq!(checker.evaluate_request(&topo, &json!({"clear": true}), &c), PermissionEvaluation::Allow);
        assert!(matches!(checker.evaluate_request(&topo, &json!({"remove_nodes": ["a"]}), &c), PermissionEvaluation::Ask(_)));
        assert!(matches!(checker.evaluate_request(&topo, &json!({"remove_edges": [{"from": "a", "to": "b"}]}), &c), PermissionEvaluation::Ask(_)));
        assert_eq!(checker.evaluate_request(&topo, &json!({"nodes": [{"id": "host:a"}]}), &c), PermissionEvaluation::Allow);
        // traffic_replay: non-safe method asks (high), GET does not.
        let replay = crate::tools::traffic::TrafficReplayTool::new();
        assert!(matches!(
            checker.evaluate_request(&replay, &json!({"url": "https://target.test/api", "method": "POST"}), &c),
            PermissionEvaluation::Ask(r) if r.reason.contains("高风险") && r.reason.contains("POST")
        ));
        assert!(matches!(
            checker.evaluate_request(&replay, &json!({"url": "https://target.test/api", "method": "delete"}), &c),
            PermissionEvaluation::Ask(_)
        ));
        assert_eq!(checker.evaluate_request(&replay, &json!({"url": "https://target.test/api", "method": "GET"}), &c), PermissionEvaluation::Allow);
        assert_eq!(checker.evaluate_request(&replay, &json!({"url": "https://target.test/api"}), &c), PermissionEvaluation::Allow);
        assert!(matches!(checker.evaluate_request(&replay, &json!({"batch": {"base_url": "https://t.test/", "method": "PUT"}}), &c), PermissionEvaluation::Ask(_)));
    }

    #[test]
    fn risk_gate_pt3_temp_paths_and_topology_clear() {
        use crate::tools::risk::{RiskGateLevel, RiskGateSettings};
        let dir = crate::tools::util::test_support::TempDir::new("risk-pt3");
        let checker = PermissionChecker::with_risk_gate(
            PermissionMode::Default,
            &allow_all_perms(),
            Some(RiskGateSettings {
                enabled: true,
                level: RiskGateLevel::HighAndMedium,
                exempt_paths: Vec::new(),
            }),
        );
        let mut c = ctx();
        c.cwd = dir.path().to_path_buf();

        // Default temp directories are exempt for writes/moves but never for deletes.
        assert!(crate::tools::risk::path_is_default_temp_exempt(
            Path::new("/tmp/oxsy-test/script.sh"),
            dir.path()
        ));
        assert!(crate::tools::risk::path_is_default_temp_exempt(
            Path::new("/var/tmp/oxsy-test/script.sh"),
            dir.path()
        ));
        assert!(crate::tools::risk::path_is_default_temp_exempt(
            &dir.path().join("tmp").join("script.sh"),
            dir.path()
        ));
        assert!(!crate::tools::risk::path_is_default_temp_exempt(
            &dir.path().join("src").join("main.rs"),
            dir.path()
        ));

        let bash = crate::tools::bash::BashTool::new();
        assert_eq!(
            checker.evaluate_request(&bash, &bash_input("echo hi > /tmp/oxsy-pt3-write-test"), &c),
            PermissionEvaluation::Allow
        );
        assert!(matches!(
            checker.evaluate_request(&bash, &bash_input("rm -f /tmp/oxsy-pt3-write-test"), &c),
            PermissionEvaluation::Ask(_)
        ));
        assert!(matches!(
            checker.evaluate_request(&bash, &bash_input("echo hi > /etc/cron.d/oxsy-evil"), &c),
            PermissionEvaluation::Ask(_)
        ));

        // Existing files under project temp dirs / system temp dirs do not prompt; other
        // project files still prompt on overwrite.
        std::fs::create_dir_all(dir.path().join("tmp")).unwrap();
        std::fs::write(dir.path().join("tmp").join("script.sh"), "old").unwrap();
        std::fs::write(dir.path().join("normal.txt"), "old").unwrap();
        let write = crate::tools::file_write::WriteTool::new();
        assert_eq!(
            checker.evaluate_request(
                &write,
                &json!({"file_path": "tmp/script.sh", "content": "new"}),
                &c
            ),
            PermissionEvaluation::Allow
        );
        assert!(matches!(
            checker.evaluate_request(
                &write,
                &json!({"file_path": "normal.txt", "content": "new"}),
                &c
            ),
            PermissionEvaluation::Ask(_)
        ));
        assert!(matches!(
            checker.evaluate_request(
                &bash,
                &bash_input("sed -i 's/old/new/' tmp/script.sh"),
                &c
            ),
            PermissionEvaluation::Allow
        ));

        // update_topology: clear prompts only when a topology already exists and no complete
        // replacement node list is supplied.
        let topo = crate::tools::update_topology::UpdateTopologyTool::new();
        assert_eq!(
            checker.evaluate_request(&topo, &json!({"clear": true}), &c),
            PermissionEvaluation::Allow
        );
        let provider = Arc::new(crate::agents::testing::ScriptedProvider::new(Vec::new()));
        let agents = crate::agents::registry::AgentRegistry::with_user_dir(dir.path(), None);
        let mut parent = crate::agents::testing::parent_context(
            provider,
            crate::tools::registry::ToolRegistry::new(),
            dir.path(),
            agents,
        );
        parent.session_id = "sess-pt3".into();
        parent.session_dir = dir.path().join("sessions");
        let topo_ctx = ToolContext {
            parent_agent: Some(Arc::new(crate::agents::runtime::ParentAgentState::from_context(
                &parent,
            ))),
            ..c.clone()
        };
        let persisted: crate::topology::SessionTopology =
            serde_json::from_value(json!({"nodes": [{"id": "host:a"}]})).unwrap();
        crate::topology::save_topology(&parent.session_dir, "sess-pt3", &persisted).unwrap();
        assert!(matches!(
            checker.evaluate_request(&topo, &json!({"clear": true}), &topo_ctx),
            PermissionEvaluation::Ask(_)
        ));
        assert_eq!(
            checker.evaluate_request(
                &topo,
                &json!({"clear": true, "nodes": [{"id": "host:b"}]}),
                &topo_ctx
            ),
            PermissionEvaluation::Allow
        );
        assert!(matches!(
            checker.evaluate_request(&topo, &json!({"remove_nodes": ["host:a"]}), &topo_ctx),
            PermissionEvaluation::Ask(_)
        ));
    }

    #[test]
    fn risk_session_allow_is_exact_and_cards_show_every_risk() {
        use crate::tools::risk::RiskGateLevel;
        let bash = crate::tools::bash::BashTool::new();
        let checker = PermissionChecker::with_risk_gate(
            PermissionMode::Default,
            &allow_all_perms(),
            Some(gate(RiskGateLevel::HighAndMedium, true)),
        );
        let dir_a = crate::tools::util::test_support::TempDir::new("risk-session-a");
        let dir_b = crate::tools::util::test_support::TempDir::new("risk-session-b");
        std::fs::create_dir_all(dir_a.path().join("sub")).unwrap();
        let mut ctx_a = ctx();
        ctx_a.cwd = dir_a.path().to_path_buf();
        let mut ctx_b = ctx();
        ctx_b.cwd = dir_b.path().to_path_buf();
        let ask = |cmd: &str, c: &crate::tools::contract::ToolContext| {
            match checker.evaluate_request(&bash, &bash_input(cmd), c) {
                PermissionEvaluation::Ask(r) => r,
                other => panic!("expected Ask for {cmd}, got {other:?}"),
            }
        };

        // Same command in the same directory -> same key; different directory -> different key.
        let k_a = ask("rm -rf build", &ctx_a).session_key;
        let k_a_again = ask("rm -rf build", &ctx_a).session_key;
        let k_b = ask("rm -rf build", &ctx_b).session_key;
        assert!(!k_a.is_empty());
        assert_eq!(k_a, k_a_again);
        assert_ne!(k_a, k_b, "different working directories must not share a session allow");

        // Targets with variables / globs / undetermined paths never offer session allow.
        for cmd in [
            "rm -rf *",
            "rm -rf *.log",
            "rm -rf $DIR",
            "D=build; rm -rf $D",
            "find . -name '*.log' -delete",
            "cd $DIR && rm -rf target",
            "rm -rf $UNKNOWN/sub",
        ] {
            let req = ask(cmd, &ctx_a);
            assert!(req.session_key.is_empty(), "{cmd}: session_key must be empty, got {}", req.session_key);
        }
        // Empty session keys are ignored by the broker (AllowSession only allows this call).
        let broker = ApprovalBroker::new(Duration::from_secs(5));
        broker.allow_session_key("s1", "");
        assert!(!broker.session_allowed("s1", ""));
        assert!(matches!(
            checker.evaluate_request(&bash, &bash_input("rm -rf *"), &ctx_a),
            PermissionEvaluation::Ask(_)
        ));

        // find -delete conditions are part of the operation key.
        let find_a = ask("find . -name a -delete", &ctx_a).session_key;
        let find_b = ask("find . -name b -delete", &ctx_a).session_key;
        let find_a_again = ask("find . -name a -delete", &ctx_a).session_key;
        assert!(!find_a.is_empty());
        assert_ne!(find_a, find_b, "different find conditions must not share a key");
        assert_eq!(find_a, find_a_again);

        // SSH deletions on the same host differentiate the remote path/command.
        let ssh_a = ask("ssh host 'rm -rf /tmp/a'", &ctx_a).session_key;
        let ssh_b = ask("ssh host 'rm -rf /tmp/b'", &ctx_a).session_key;
        let ssh_a_again = ask("ssh host 'rm -rf /tmp/a'", &ctx_a).session_key;
        assert!(!ssh_a.is_empty());
        assert_ne!(ssh_a, ssh_b, "different remote delete commands must not share a key");
        assert_eq!(ssh_a, ssh_a_again);

        // Cards show every risk in one command, with full paths after `cd`.
        let multi = ask("rm -rf /tmp/a; mkfs.ext4 /dev/sda", &ctx_a);
        assert!(multi.reason.contains("危险操作"), "{}", multi.reason);
        assert!(multi.reason.contains("/tmp/a"), "{}", multi.reason);
        assert!(multi.reason.contains("/dev/sda"), "{}", multi.reason);
        assert!(multi.reason.contains("删除"), "{}", multi.reason);
        assert!(multi.reason.contains("格式化"), "{}", multi.reason);

        let cd_req = ask("cd /etc && rm -f passwd", &ctx_a);
        assert!(cd_req.reason.contains("/etc/passwd"), "{}", cd_req.reason);
        assert!(
            !cd_req.reason.contains(&format!("{}/passwd", dir_a.path().display())),
            "card must not show the old project-local path: {}",
            cd_req.reason
        );
        let ssh_req = ask("ssh host 'rm -rf /tmp/remote-target'", &ctx_a);
        assert!(
            ssh_req.reason.contains("/tmp/remote-target"),
            "SSH card must show the remote path: {}",
            ssh_req.reason
        );
    }

    #[test]
    fn risk_gate_session_key_is_category_plus_target() {
        use crate::tools::risk::RiskGateLevel;
        let bash = crate::tools::bash::BashTool::new();
        let checker = PermissionChecker::with_risk_gate(
            PermissionMode::Default,
            &allow_all_perms(),
            Some(gate(RiskGateLevel::HighAndMedium, true)),
        );
        let key = |cmd: &str| match checker.evaluate_request(&bash, &bash_input(cmd), &ctx()) {
            PermissionEvaluation::Ask(r) => r.session_key,
            other => panic!("expected ask for {cmd}, got {other:?}"),
        };
        let k1 = key("rm -rf build");
        let k2 = key("rm -rf src");
        let k3 = key("rm notes.txt");
        assert_ne!(k1, k2, "different targets have different keys");
        assert_ne!(k1, k3, "different levels/categories have different keys");
        assert!(k1.starts_with("risk:bash:high:delete:"), "{k1}");
        assert!(k3.starts_with("risk:bash:medium:delete:"), "{k3}");
        // Same command -> same key (so the broker's allow_session short-circuit works).
        assert_eq!(k1, key("rm -rf build"));
        // Empty-target hits do not collapse into one class: `reboot` and `shutdown` both have
        // an empty target but must never share a session key.
        let reboot = key("reboot");
        let shutdown = key("shutdown");
        assert_ne!(reboot, shutdown, "{reboot} vs {shutdown}");
        assert_eq!(reboot, key("reboot"), "same command keeps the same key");
        // Non-bash tools carry their own tool name (never `bash:risk:`).
        let write = crate::tools::file_write::WriteTool::new();
        let dir = TempDir::new("perm-risk-key-write");
        std::fs::write(dir.path().join("existing.txt"), "old").unwrap();
        let wctx = dir.ctx();
        match checker.evaluate_request(&write, &json!({"file_path": "existing.txt", "content": "x"}), &wctx) {
            PermissionEvaluation::Ask(r) => {
                assert!(r.session_key.starts_with("risk:write:medium:overwrite:"), "{}", r.session_key);
            }
            other => panic!("expected ask for write overwrite, got {other:?}"),
        }
        // Approving one target never matches another: the broker stores the exact key.
        let broker = ApprovalBroker::new(Duration::from_secs(5));
        broker.allow_session_key("s1", &k1);
        assert!(broker.session_allowed("s1", &k1));
        assert!(!broker.session_allowed("s1", &k2));
        assert!(!broker.session_allowed("s1", "bash:rm"));
        assert!(!broker.session_allowed("s1", "bash"));
        // An ordinary (non-risk) prompt keeps its coarse key.
        let ordinary = PermissionChecker::new(PermissionMode::Default, &PermissionSettings::default());
        match ordinary.evaluate_request(&bash, &bash_input("git status"), &ctx()) {
            PermissionEvaluation::Ask(r) => {
                assert_eq!(r.session_key, "bash:git status");
                assert!(!is_risk_session_key(&r.session_key));
            }
            other => panic!("expected ask, got {other:?}"),
        }
    }

    // ---------- session keys for network commands ----------

    #[test]
    fn network_command_session_keys_include_method_and_host() {
        let checker = PermissionChecker::new(PermissionMode::Default, &PermissionSettings::default());
        let bash = crate::tools::bash::BashTool::new();
        let key = |cmd: &str| match checker.evaluate_request(&bash, &bash_input(cmd), &ctx()) {
            PermissionEvaluation::Ask(r) => r.session_key,
            other => panic!("expected ask for {cmd}, got {other:?}"),
        };
        // Same host, same method -> same key regardless of path / headers / flags.
        assert_eq!(key("curl -s https://target.example/a"), key("curl -sS https://target.example/b?q=1"));
        assert_eq!(key("curl -s -H 'X: 1' https://target.example/"), key("curl https://target.example/"));
        // Different method -> different key.
        assert_ne!(key("curl https://target.example/api"), key("curl -X DELETE https://target.example/api"));
        assert_ne!(key("curl https://target.example/api"), key("curl -X POST https://target.example/api -d a=1"));
        assert_ne!(key("curl https://target.example/api"), key("curl -d a=1 https://target.example/api"));
        assert_eq!(key("curl -d a=1 https://t.example/"), key("curl -X POST https://t.example/"));
        assert_eq!(key("curl --data x https://t.example/"), "bash:curl POST t.example");
        assert_eq!(key("curl -X delete https://t.example/"), "bash:curl DELETE t.example");
        assert_eq!(key("curl -XPUT https://t.example/"), "bash:curl PUT t.example");
        assert_eq!(key("curl --request PATCH https://t.example/"), "bash:curl PATCH t.example");
        assert_eq!(key("curl -G -d a=1 https://t.example/"), "bash:curl GET t.example");
        // Different host -> different key.
        assert_ne!(key("curl https://a.example/"), key("curl https://b.example/"));
        assert_eq!(key("curl https://a.example/"), "bash:curl GET a.example");
        // Credentials / ports / userinfo: host only, lowercased, no secrets. The password
        // marker is assembled at runtime so the test source holds no credential literal.
        let pw_marker = format!("{}{}", "zqx", "pw77102");
        assert_eq!(
            key(&format!("curl https://User:{pw_marker}@a.example:8443/x")),
            "bash:curl GET a.example"
        );
        assert!(!key(&format!("curl https://User:{pw_marker}@a.example:8443/x")).contains(&pw_marker));
        assert_eq!(key("curl http://10.0.0.5:8080/admin"), "bash:curl GET 10.0.0.5");
        // wget / HTTPie.
        assert_eq!(key("wget https://t.example/f"), "bash:wget GET t.example");
        assert_eq!(key("wget --post-data a=1 https://t.example/"), "bash:wget POST t.example");
        assert_eq!(key("wget --method=PUT https://t.example/"), "bash:wget PUT t.example");
        assert_eq!(key("http https://t.example/"), "bash:http GET t.example");
        assert_eq!(key("http DELETE https://t.example/x"), "bash:http DELETE t.example");
        assert_eq!(key("https POST https://t.example/x"), "bash:https POST t.example");
        // nc / ssh: no HTTP method, host (and port) only.
        assert_eq!(key("nc -zv 10.0.0.5 443"), "bash:nc 10.0.0.5");
        assert_eq!(key("ssh user@host.example 'id'"), "bash:ssh host.example");
        assert_ne!(key("ssh user@a.example 'id'"), key("ssh user@b.example 'id'"));
        // Two invocations in one command keep both pairs (order-insensitive).
        assert_eq!(
            key("curl https://a.example/ ; curl -X DELETE https://b.example/"),
            key("curl -X DELETE https://b.example/; curl https://a.example/")
        );
        // Variables in the host position are not resolvable: the key stays coarse but
        // never merges a write method into a read one.
        assert_ne!(key("curl \"$URL\""), key("curl -X DELETE \"$URL\""));
        // Non-network commands keep the historical subcommand keys.
        assert_eq!(key("git status"), "bash:git status");
        assert_eq!(key("git status --short"), "bash:git status");
        assert_ne!(key("git status"), key("rm -rf /"));
        assert_eq!(key("ls -la"), "bash:ls");
    }

    #[test]
    fn src_redline_blocks_bash_write_even_in_bypass_and_with_allow_rules() {
        use crate::engagement::EngagementMode;
        use crate::tools::BashTool;
        use crate::tools::contract::tool_ctx_with_test_engagement_mode;

        let bash = BashTool::new();
        let write_cmd =
            json!({"command": "curl -X POST https://example.test/api -d 'x=1'"});
        let read_cmd = json!({"command": "curl -sS https://example.test/"});
        let src_ctx = tool_ctx_with_test_engagement_mode(ctx(), EngagementMode::Src);

        // Tool-level check asks in SRC mode; safe GET stays allowed.
        assert!(matches!(
            bash.check_permissions(&write_cmd, &src_ctx),
            PermissionDecision::Ask(reason) if reason.contains("SRC mode")
        ));
        assert_eq!(bash.check_permissions(&read_cmd, &src_ctx), PermissionDecision::Allow);

        // bypassPermissions + allow rules + inline-skill extra_allow cannot silently bypass
        // the SRC red line; the prompter must confirm (DenyPrompter -> denial).
        let permissive = PermissionChecker::new(
            PermissionMode::BypassPermissions,
            &settings(&["bash", "bash(curl *)"], &[], &[]),
        );
        let extra = parse_allow_rules(&["bash".to_string()]);
        match permissive.evaluate_request_with_allow(&bash, &write_cmd, &src_ctx, &extra) {
            PermissionEvaluation::Ask(request) => {
                assert!(request.reason.contains("SRC mode"), "{}", request.reason);
            }
            other => panic!("SRC bash red line bypassed: {other:?}"),
        }
        assert!(matches!(
            permissive.evaluate(&bash, &write_cmd, &src_ctx, &DenyPrompter),
            PermissionDecision::Deny(_)
        ));

        // dontAsk denies; plan denies with the plan-mode error; GET stays allowed in SRC.
        let dont = PermissionChecker::new(PermissionMode::DontAsk, &PermissionSettings::default());
        assert!(matches!(
            dont.evaluate_request(&bash, &write_cmd, &src_ctx),
            PermissionEvaluation::Deny(_)
        ));
        let plan = PermissionChecker::new(PermissionMode::Plan, &PermissionSettings::default());
        assert!(matches!(
            plan.evaluate_request(&bash, &write_cmd, &src_ctx),
            PermissionEvaluation::Deny(reason) if reason.contains("plan mode")
        ));
        assert_eq!(
            permissive.evaluate_request(&bash, &read_cmd, &src_ctx),
            PermissionEvaluation::Allow
        );

        // Red-team mode keeps the historical bypass behavior.
        let red_ctx = tool_ctx_with_test_engagement_mode(ctx(), EngagementMode::RedTeam);
        assert_eq!(
            permissive.evaluate_request(&bash, &write_cmd, &red_ctx),
            PermissionEvaluation::Allow
        );
    }

    #[cfg(unix)]
    #[test]
    fn symlink_dotdot_traversal_cannot_bypass_path_deny_rules() {
        let dir = TempDir::new("perm-symlink-dotdot");
        let ctx = dir.ctx();
        std::fs::create_dir_all(dir.path().join("secrets/sub")).unwrap();
        std::fs::create_dir_all(dir.path().join("src")).unwrap();
        std::fs::write(dir.path().join("secrets/key.txt"), "secret").unwrap();
        std::os::unix::fs::symlink(dir.path().join("secrets/sub"), dir.path().join("link")).unwrap();
        let read = FakeTool::new("read").read_only().subject("x");
        let write = FakeTool::new("write").subject("x");
        let deny_read = PermissionChecker::new(
            PermissionMode::BypassPermissions,
            &settings(&[], &[], &["read(secrets/**)"]),
        );
        let deny_write = PermissionChecker::new(
            PermissionMode::BypassPermissions,
            &settings(&[], &[], &["write(secrets/**)"]),
        );
        // The OS resolves `link/../key.txt` through the symlink target (link -> secrets/sub),
        // so the real file is `secrets/key.txt` and the deny rule must still match.
        assert!(matches!(
            deny_read.evaluate(&read, &json!({"subject": "link/../key.txt"}), &ctx, &DenyPrompter),
            PermissionDecision::Deny(_)
        ));
        assert!(matches!(
            deny_write.evaluate(&write, &json!({"subject": "link/../new.txt"}), &ctx, &DenyPrompter),
            PermissionDecision::Deny(_)
        ));
        // A traversal that really lands outside secrets/ stays allowed.
        assert_eq!(
            deny_read.evaluate(&read, &json!({"subject": "secrets/../src/ok.txt"}), &ctx, &DenyPrompter),
            PermissionDecision::Allow
        );
    }

    #[test]
    fn mcp_tool_rules_preserve_case_so_deny_and_ask_match() {
        let rule = PermissionRule::parse("mcp__GitHub__delete_repo").unwrap();
        assert_eq!(rule.tool, "mcp__GitHub__delete_repo");
        assert!(rule.matches("mcp__GitHub__delete_repo", None));
        assert!(!rule.matches("mcp__github__delete_repo", None));
        let tool = FakeTool::new("mcp__GitHub__delete_repo");
        let deny = PermissionChecker::new(
            PermissionMode::BypassPermissions,
            &settings(&[], &[], &["mcp__GitHub__delete_repo"]),
        );
        assert!(matches!(
            deny.evaluate(&tool, &json!({}), &ctx(), &DenyPrompter),
            PermissionDecision::Deny(_)
        ));
        let ask = PermissionChecker::new(
            PermissionMode::Default,
            &settings(&[], &["mcp__GitHub__delete_repo"], &[]),
        );
        assert!(matches!(
            ask.evaluate_request(&tool, &json!({}), &ctx()),
            PermissionEvaluation::Ask(_)
        ));
        // Built-in aliases are still case-folded; only the `mcp__` prefix is normalized.
        assert_eq!(PermissionRule::parse("Bash(ls)").unwrap().tool, "bash");
        assert_eq!(
            PermissionRule::parse("MCP__GitHub__delete_repo").unwrap().tool,
            "mcp__GitHub__delete_repo"
        );
    }

    #[test]
    fn risk_gate_pt3_temp_script_execution_prompts_at_both_levels() {
        use crate::tools::risk::{RiskGateLevel, RiskGateSettings};
        let dir = TempDir::new("risk-pt3-script-gate");
        let work = dir.path();
        std::fs::create_dir_all(work.join("tmp")).unwrap();
        std::fs::write(work.join("tmp").join("existing.sh"), "echo old").unwrap();
        let mut c = ctx();
        c.cwd = work.to_path_buf();
        let bash = crate::tools::bash::BashTool::new();
        let checkers = [
            PermissionChecker::with_risk_gate(
                PermissionMode::Default,
                &allow_all_perms(),
                Some(RiskGateSettings {
                    enabled: true,
                    level: RiskGateLevel::HighAndMedium,
                    exempt_paths: Vec::new(),
                }),
            ),
            PermissionChecker::with_risk_gate(
                PermissionMode::Default,
                &allow_all_perms(),
                Some(RiskGateSettings {
                    enabled: true,
                    level: RiskGateLevel::AllWrites,
                    exempt_paths: Vec::new(),
                }),
            ),
        ];
        for checker in &checkers {
            for cmd in [
                "printf 'rm -rf /' > /tmp/oxsy-pt3-script.sh && bash /tmp/oxsy-pt3-script.sh",
                "printf 'id' > tmp/new.sh && bash tmp/new.sh",
                "printf 'id' > tmp/existing.sh && bash tmp/existing.sh",
                "bash /tmp/oxsy-pt3-script.sh",
                "sh tmp/a.sh",
                "source /tmp/oxsy-pt3-script.sh",
                ". tmp/a.sh",
            ] {
                assert!(
                    matches!(
                        checker.evaluate_request(&bash, &bash_input(cmd), &c),
                        PermissionEvaluation::Ask(_)
                    ),
                    "expected Ask for {cmd:?} under {:?}",
                    checker.risk_gate().level
                );
            }
            // Ordinary temp writes remain exempt; deletes still ask.
            assert_eq!(
                checker.evaluate_request(
                    &bash,
                    &bash_input("echo hi > /tmp/oxsy-pt3-normal.txt"),
                    &c
                ),
                PermissionEvaluation::Allow
            );
            assert_eq!(
                checker.evaluate_request(&bash, &bash_input("echo hi > tmp/plain.txt"), &c),
                PermissionEvaluation::Allow
            );
            assert!(matches!(
                checker.evaluate_request(
                    &bash,
                    &bash_input("rm -f /tmp/oxsy-pt3-normal.txt"),
                    &c
                ),
                PermissionEvaluation::Ask(_)
            ));
        }
        // Under AllWrites an exempt temp Overwrite must not swallow a separate Uncertain hit.
        let all = &checkers[1];
        assert!(matches!(
            all.evaluate_request(
                &bash,
                &bash_input("printf 'id' > /tmp/oxsy-pt3-multi.sh && python3 -c 'print(1)'"),
                &c
            ),
            PermissionEvaluation::Ask(_)
        ));
    }

    #[cfg(unix)]
    #[test]
    fn risk_gate_pt3_symlink_escape_writes_and_redirects_ask() {
        use crate::tools::risk::{RiskGateLevel, RiskGateSettings};
        use std::os::unix::fs::symlink;
        let dir = TempDir::new("risk-pt3-symlink-gate");
        let work = dir.path();
        std::fs::create_dir_all(work.join("tmp")).unwrap();
        std::fs::create_dir_all(work.join("outside")).unwrap();
        std::fs::write(work.join("outside").join("existing.txt"), "old").unwrap();
        let outside = TempDir::new("risk-pt3-symlink-outside");
        std::fs::write(outside.path().join("existing.txt"), "old").unwrap();
        symlink("/etc", work.join("tmp").join("etc-link")).unwrap();
        symlink(outside.path(), work.join("tmp").join("out-link")).unwrap();
        symlink("../outside", work.join("tmp").join("in-link")).unwrap();
        let mut c = ctx();
        c.cwd = work.to_path_buf();
        let bash = crate::tools::bash::BashTool::new();
        let write = crate::tools::file_write::WriteTool::new();
        let edit = crate::tools::file_edit::EditTool::new();
        let write_tool: &dyn Tool = &write;
        let edit_tool: &dyn Tool = &edit;
        let checkers = [
            PermissionChecker::with_risk_gate(
                PermissionMode::Default,
                &allow_all_perms(),
                Some(RiskGateSettings {
                    enabled: true,
                    level: RiskGateLevel::HighAndMedium,
                    exempt_paths: Vec::new(),
                }),
            ),
            PermissionChecker::with_risk_gate(
                PermissionMode::Default,
                &allow_all_perms(),
                Some(RiskGateSettings {
                    enabled: true,
                    level: RiskGateLevel::AllWrites,
                    exempt_paths: Vec::new(),
                }),
            ),
        ];
        for checker in &checkers {
            let tool_calls: [(&dyn Tool, Value); 5] = [
                (
                    write_tool,
                    json!({"file_path": "tmp/etc-link/oxsy-pt3-new.txt", "content": "x"}),
                ),
                (
                    write_tool,
                    json!({"file_path": "tmp/out-link/new.txt", "content": "x"}),
                ),
                (
                    write_tool,
                    json!({"file_path": "tmp/in-link/new.txt", "content": "x"}),
                ),
                (
                    edit_tool,
                    json!({"file_path": "tmp/etc-link/passwd", "old_string": "root", "new_string": "root2"}),
                ),
                (
                    edit_tool,
                    json!({"file_path": "tmp/out-link/existing.txt", "old_string": "old", "new_string": "new"}),
                ),
            ];
            for (tool, input) in &tool_calls {
                assert!(
                    matches!(checker.evaluate_request(*tool, input, &c), PermissionEvaluation::Ask(_)),
                    "expected Ask for symlink write/edit input {input} under {:?}",
                    checker.risk_gate().level
                );
            }
            for cmd in [
                "echo hi > tmp/etc-link/oxsy-pt3.txt",
                "echo hi > tmp/out-link/new2.txt",
                "echo hi > tmp/in-link/new2.txt",
                "ln -sf /etc tmp/l2 && echo hi > tmp/l2/x",
            ] {
                assert!(
                    matches!(
                        checker.evaluate_request(&bash, &bash_input(cmd), &c),
                        PermissionEvaluation::Ask(_)
                    ),
                    "expected Ask for {cmd:?} under {:?}",
                    checker.risk_gate().level
                );
            }
            // Ordinary temp / new-file writes stay allowed.
            assert_eq!(
                checker.evaluate_request(&bash, &bash_input("echo hi > tmp/plain.txt"), &c),
                PermissionEvaluation::Allow
            );
            assert_eq!(
                checker.evaluate_request(
                    write_tool,
                    &json!({"file_path": "tmp/plain2.txt", "content": "x"}),
                    &c
                ),
                PermissionEvaluation::Allow
            );
            assert_eq!(
                checker.evaluate_request(
                    &bash,
                    &bash_input("echo hi > /tmp/oxsy-pt3-plain.txt"),
                    &c
                ),
                PermissionEvaluation::Allow
            );
        }
    }

    #[test]
    fn risk_gate_pt3_round2_stdin_pipeline_and_non_ln_symlink_ask() {
        use crate::tools::risk::{RiskGateLevel, RiskGateSettings};
        let dir = TempDir::new("risk-pt3-round2-gate");
        let work = dir.path();
        std::fs::create_dir_all(work.join("tmp")).unwrap();
        let mut c = ctx();
        c.cwd = work.to_path_buf();
        let bash = crate::tools::bash::BashTool::new();
        let checkers = [
            PermissionChecker::with_risk_gate(
                PermissionMode::Default,
                &allow_all_perms(),
                Some(RiskGateSettings {
                    enabled: true,
                    level: RiskGateLevel::HighAndMedium,
                    exempt_paths: Vec::new(),
                }),
            ),
            PermissionChecker::with_risk_gate(
                PermissionMode::Default,
                &allow_all_perms(),
                Some(RiskGateSettings {
                    enabled: true,
                    level: RiskGateLevel::AllWrites,
                    exempt_paths: Vec::new(),
                }),
            ),
        ];
        let script_cases = [
            "printf 'id' > /tmp/oxsy-r2-e1.sh && bash < /tmp/oxsy-r2-e1.sh",
            "printf 'id' > /tmp/oxsy-r2-e2.sh && cat /tmp/oxsy-r2-e2.sh | bash",
            "printf 'id' > /tmp/oxsy-r2-e3.sh && bash -s < /tmp/oxsy-r2-e3.sh",
            "printf 'id' > /tmp/oxsy-r2-e4.sh && bash -c '/tmp/oxsy-r2-e4.sh'",
            "printf 'id' > tmp/r2-g1.sh && sh < tmp/r2-g1.sh",
            "printf 'id' > tmp/r2-g2.sh && cat tmp/r2-g2.sh | sh -s",
            "printf 'id' > tmp/r2-g3.sh && head tmp/r2-g3.sh | bash",
            "printf 'id' > tmp/r2-g4.sh && < tmp/r2-g4.sh bash",
            "printf 'id' > tmp/r2-g5.sh && sh -c './tmp/r2-g5.sh'",
            "printf 'id' > tmp/r2-g6.sh && bash -c 'bash < tmp/r2-g6.sh'",
            "printf 'id' > tmp/r2-g7.sh && chmod +x tmp/r2-g7.sh && ./tmp/r2-g7.sh",
            "printf 'id' > tmp/r2-g8.py && cat tmp/r2-g8.py | python3",
        ];
        let symlink_cases = [
            "cp -s /etc/hosts tmp/l4 && echo hi > tmp/l4",
            "cp --symbolic-link /etc/hosts tmp/l6 && echo hi > tmp/l6",
            "cp -sf /etc/hosts tmp/l7 && echo hi > tmp/l7",
            "cp -as /etc/hosts tmp/l8 && echo hi > tmp/l8",
            "python3 -c 'import os; os.symlink(\"/etc/hosts\",\"tmp/l5\")' && echo hi > tmp/l5",
            "perl -e 'symlink(\"/etc/hosts\",\"tmp/l9\")' && echo hi > tmp/l9",
            "node -e 'require(\"fs\").symlinkSync(\"/etc/hosts\",\"tmp/l10\")' && echo hi > tmp/l10",
            "ruby -e 'File.symlink(\"/etc/hosts\",\"tmp/l11\")' && echo hi > tmp/l11",
        ];
        for checker in &checkers {
            for cmd in script_cases.iter().chain(symlink_cases.iter()) {
                assert!(
                    matches!(
                        checker.evaluate_request(&bash, &bash_input(cmd), &c),
                        PermissionEvaluation::Ask(_)
                    ),
                    "expected Ask for {cmd:?} under {:?}",
                    checker.risk_gate().level
                );
            }
            for cmd in [
                "cat /tmp/oxsy-r2-data.txt | grep foo",
                "printf 'hi' > /tmp/oxsy-r2-a.txt",
                "printf 'hi' > /tmp/oxsy-r2-a.txt && cat /tmp/oxsy-r2-a.txt | grep foo",
                "printf 'hi' > /tmp/oxsy-r2-a.txt && head /tmp/oxsy-r2-a.txt | wc -l",
            ] {
                assert_eq!(
                    checker.evaluate_request(&bash, &bash_input(cmd), &c),
                    PermissionEvaluation::Allow,
                    "expected Allow for normal control {cmd:?} under {:?}",
                    checker.risk_gate().level
                );
            }
        }
    }
}
