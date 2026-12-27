//! Permission system: modes, rule matching, and the per-call permission decision
//! (design doc §5.3 step 5, §8.3).
//!
//! Evaluation order for one tool call ([`PermissionChecker::evaluate`]):
//!
//! 1. **deny rules** match -> `Deny` immediately (every mode, including
//!    `bypassPermissions`: deny always wins);
//! 2. [`Tool::check_permissions`] returning a hard `Deny` -> `Deny` immediately (it wins
//!    over allow/ask rules and over `bypassPermissions`); the check runs once and its `Ask`
//!    is kept for step 6;
//! 3. `bypassPermissions` -> `Allow` (ask/allow rules and the mode fallback are skipped, but steps 1–2
//!    already ran);
//! 4. **ask rules** match -> [`PermissionPrompter`] decides (in `dontAsk` mode: `Deny`);
//! 5. **allow rules** match -> `Allow` (wins over a tool-level `Ask`);
//! 6. a tool-level `Ask` -> the prompter decides (or becomes a denial in `dontAsk` mode);
//! 7. **mode fallback** when nothing else decided:
//!    - `bypassPermissions` -> `Allow`;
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
use serde_json::Value;
use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::OsString;
use std::fmt;
use std::future::Future;
use std::path::{Component, Path, PathBuf};
use std::pin::Pin;
use std::str::FromStr;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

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
    /// Allow everything except deny rules and tool-level hard denies.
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
/// Wildcard tool names (`mcp__*`) and unknown names are left untouched.
fn canonical_rule_tool_name(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.contains(['*', '?']) {
        return trimmed.to_string();
    }
    match trimmed.to_ascii_lowercase().as_str() {
        "skill" => "skill",
        "bash" | "shell" => "bash",
        "read" | "readfile" => "read",
        "write" | "writefile" => "write",
        "edit" | "multiedit" => "edit",
        "glob" => "glob",
        "grep" => "grep",
        "webfetch" | "web_fetch" | "webfetchtool" => "web_fetch",
        "websearch" | "web_search" | "websearchtool" => "web_search",
        "agent" | "task" => "agent",
        "skilltool" => "skill",
        other => return other.to_string(),
    }
    .to_string()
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
    pub session_key: String,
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

/// Compact, single-line, bounded summary of a tool's input for approval prompts and events.
pub fn summarize_tool_input(input: &Value) -> String {
    let compact = serde_json::to_string(input).unwrap_or_else(|_| "null".to_string());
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
    async_tx: Option<tokio::sync::oneshot::Sender<ApprovalDecision>>,
    blocking_tx: Option<std::sync::mpsc::SyncSender<ApprovalDecision>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FinishedOutcome {
    Resolved,
    Expired,
    Cancelled,
}

#[derive(Default)]
struct BrokerInner {
    pending: HashMap<String, PendingApprovalEntry>,
    /// request_id -> (session_id, outcome) for recently finished requests.
    finished: HashMap<String, (String, FinishedOutcome)>,
    finished_order: VecDeque<String>,
    /// session_id -> allowed `PermissionRequest::session_key`s.
    session_allows: HashMap<String, HashSet<String>>,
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
}

/// Async waiter returned by [`ApprovalBroker::register`].
pub struct ApprovalHandle {
    request_id: String,
    session_id: String,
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
        let mut inner = self.lock();
        inner.pending.insert(
            request_id.clone(),
            PendingApprovalEntry {
                session_id: session_id.to_string(),
                request,
                async_tx: Some(tx),
                blocking_tx: None,
            },
        );
        ApprovalHandle {
            request_id,
            session_id: session_id.to_string(),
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
        let mut inner = self.lock();
        inner.pending.insert(
            request_id.clone(),
            PendingApprovalEntry {
                session_id: session_id.to_string(),
                request,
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
            inner
                .session_allows
                .entry(session_id.to_string())
                .or_default()
                .insert(entry.request.session_key.clone());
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
        self.lock()
            .session_allows
            .get(session_id)
            .is_some_and(|keys| keys.contains(key))
    }

    /// Remember a session-level allow key (used by `allow_session` resolution and tests).
    pub fn allow_session_key(&self, session_id: &str, key: &str) {
        self.lock()
            .session_allows
            .entry(session_id.to_string())
            .or_default()
            .insert(key.to_string());
    }

    /// Forget all session-level allow keys of `session_id` (session deletion).
    pub fn clear_session(&self, session_id: &str) {
        self.lock().session_allows.remove(session_id);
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
/// every tool call by the execution pipeline.
#[derive(Debug, Clone)]
pub struct PermissionChecker {
    mode: PermissionMode,
    allow: Vec<PermissionRule>,
    ask: Vec<PermissionRule>,
    deny: Vec<PermissionRule>,
    /// Runtime allow rules added by an inline skill's `allowed-tools` frontmatter (kept
    /// alongside the static allow list; deny/ask rules still win).
    dynamic_allow: std::sync::Arc<std::sync::RwLock<Vec<PermissionRule>>>,
}

impl PermissionChecker {
    /// Build a checker from a mode and the merged rule lists. Invalid rules are logged and
    /// ignored so a typo never silently widens permissions.
    pub fn new(mode: PermissionMode, settings: &PermissionSettings) -> Self {
        Self {
            mode,
            allow: parse_rules(&settings.allow),
            ask: parse_rules(&settings.ask),
            deny: parse_rules(&settings.deny),
            dynamic_allow: std::sync::Arc::new(std::sync::RwLock::new(Vec::new())),
        }
    }

    /// The mode used for calls that no rule decides.
    pub fn mode(&self) -> PermissionMode {
        self.mode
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
        //    done once; an `Ask` is kept for step 6.
        let tool_check = tool.check_permissions(input, ctx);
        if let PermissionDecision::Deny(reason) = &tool_check {
            return PermissionEvaluation::Deny(reason.clone());
        }

        // 3. Bypass mode allows everything that is not denied, skipping ask/allow rules and
        //    the mode fallback.
        if self.mode == PermissionMode::BypassPermissions {
            return PermissionEvaluation::Allow;
        }

        // 4. Ask rules go to the prompter (or become a denial in dontAsk mode).
        if let Some(rule) = find_match(&self.ask, tool_name, &candidates, &ctx.cwd) {
            return ask(format!(
                "permission rule `{}` requires confirmation for `{}`",
                rule.raw, tool_name
            ));
        }

        // 5. Allow rules allow the call outright (even over a tool-level `Ask`). Runtime
        //    rules added by inline skills (`allowed-tools`) are consulted here too.
        if find_match(&self.allow, tool_name, &candidates, &ctx.cwd).is_some() {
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
            if let Some(raw) = raw_subject.map(str::trim).filter(|subject| !subject.is_empty()) {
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

/// Session-level allow key for a call: `tool_name` when there is no permission subject,
/// otherwise `tool_name:<normalized subject>` (for example `bash:git status` or
/// `write:/repo/src/lib.rs`). Scoping to the subject keeps "allow for this session" from
/// silently widening to every future invocation of a broad tool such as `bash`.
fn permission_session_key(tool_name: &str, candidates: &[SubjectCandidate]) -> String {
    match candidates.first().map(|candidate| candidate.text.trim()).filter(|text| !text.is_empty()) {
        Some(subject) => format!("{tool_name}:{subject}"),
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
}
