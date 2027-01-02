//! Native `browser` tool (P2 / E2 / E3): drives Chrome via the Python `oxsy_browser` sidecar.
//!
//! - Registered in `builtin_tools()`, eagerly loaded (`should_defer = false`), sequential
//!   (`is_concurrency_safe = false`) and not read-only (`is_read_only = false`).
//! - Pool lookup (E2): resolves the `BrowserPool` bound to the calling agent (or `tool_output_dir`),
//!   then picks the pool instance by `ToolContext.session_id` and optional `browser_session`
//!   input (`<session_id>:<browser_session>`). Instances are lazy — no Chrome until first use.
//! - Permission subject: `navigate:<url>` for `navigate` / `new_tab` / `download` when a `url` is
//!   given (so `browser(navigate:https://example.com/*)` glob rules match), otherwise `<action>`.
//!   `check_permissions` returns `Ask` for `evaluate_js` and `type` with `submit=true`.
//! - URL policy (`policy::check_url_policy_async`) runs before `navigate` / `new_tab` / `download`
//!   URLs reach the sidecar; policy rejections return `ToolResult::error("blocked by policy: ...")`.
//! - `include_screenshot` (default `true` for `screenshot`, `false` otherwise) attaches the PNG as
//!   a base64 `ToolImage` multimodal block AND keeps the `screenshot_url: ...` text line.

use crate::browser::policy::validate_and_normalize_url_async;
use crate::browser::{
    BrowserError, BrowserManager, BrowserPolicyConfig, BrowserPool, cancel_requested,
    resolve_pool_for_tool_scoped, wait_or_cancel,
};
use crate::tools::contract::{Tool, ToolContext, ToolError, ToolImage, ToolResult};
use crate::traffic::base64_encode;
use crate::permissions::PermissionDecision;
use async_trait::async_trait;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::sync::Arc;

pub const BROWSER_ACTIONS: &[&str] = &[
    "navigate",
    "click",
    "type",
    "scroll",
    "back",
    "forward",
    "wait",
    "get_state",
    "screenshot",
    "tabs",
    "switch_tab",
    "new_tab",
    "close_tab",
    "share_tab",
    "select_option",
    "hover",
    "press_key",
    "upload_file",
    "evaluate_js",
    "extract",
    "download",
    "click_xy",
    "find_elements",
];

const MAX_STATE_TEXT_CHARS: usize = 20_000;
const MAX_MESSAGE_CHARS: usize = 2_000;
const MAX_RESULT_CHARS_CAP: usize = 10_000;

/// Browser actions that mutate page state / submit data. In SRC mode they require explicit
/// confirmation so the non-destructive red line cannot be bypassed by `bypassPermissions`
/// or allow rules (BUG-32). `type` without `submit` is included because typing can trigger
/// page scripts / live writes.
const BROWSER_SRC_WRITE_ACTIONS: &[&str] = &[
    "click",
    "click_xy",
    "type",
    "select_option",
    "press_key",
    "upload_file",
    "evaluate_js",
];

const BROWSER_DESCRIPTION: &str = "Control a web browser (Chrome via browser-use sidecar, isolated per session pool). \
Core actions: `navigate` (`url`), `click` (`index`), `type` (`index` plus `text` OR `secret` name, optional `submit`), \
`scroll` (`direction` down/up, `amount`), `back`, `forward`, `wait` (`seconds`), `get_state` (page `state_text` with \
`[index]` markers), `screenshot` (`full_page`, `include_screenshot` default true -> returns image block + screenshot_url), \
`tabs`, `switch_tab` (`index`). Extended actions: `new_tab` (`url?`), `close_tab` (`tab_index?`), `share_tab` (`tab_handle`, \
`share_with`: owner id or list — only the tab_handle creator may grant another agent access; other agents cannot join a \
handle by merely passing its string), `select_option` (`index`, \
`values` or `value`), `hover` (`index` or `x`,`y`), `press_key` (`key` e.g. Escape, Control+a), `upload_file` (`index`, \
`file_paths`), `evaluate_js` (`script`), `extract` (`selector`, optional `attribute`, `limit`), `download` (`url` or `index`), \
`click_xy` (`x`, `y`), `find_elements` (`text` and/or `tag`, optional `limit` default 20 max 50 — targeted lookup in the \
current selector map without a full state dump; returns matching elements with their live `[index]` markers). \
`state_text` is compacted on long listing pages (first ~30 links / ~80 interactive lines, hard char cap, omission note \
with counts; kept `[index]` markers are never renumbered). Optional params on any action: `include_screenshot` (attach PNG image to result), `browser_session` \
(named browser instance handle to isolate parallel browser contexts within the session; `[A-Za-z0-9._-]{1,128}`), \
`tab_handle` (explicit shared tab handle — the creator must call `share_tab` with `share_with` to authorize other agents; \
other agents cannot join just by passing the same string; explicit sharing lets agents take turns on the SAME tab; by default \
each agent gets its own tab while sharing session cookies/login state), `state_version` (optional state version from a prior \
result for optimistic concurrency check), `secret` (name of an `OXSY_SECRET_<NAME>` / configured secret for `type`, never \
echoed). Call `get_state` after page-changing actions to refresh `[index]` markers. \
For plain web search or reading static articles/GitHub/issues, prefer web_search and web_fetch first (faster and cheaper); \
use browser for JS-heavy pages, login-required flows, and interactive tasks. For discovering hidden API/URL paths inside loaded JavaScript without extra crawling, prefer the site_map tool after browsing a site.";

/// Native `browser` tool.
pub struct BrowserTool {
    pool: Option<Arc<BrowserPool>>,
    /// Explicit single-manager override (used by direct manager unit tests).
    manager: Option<Arc<BrowserManager>>,
}

impl Default for BrowserTool {
    fn default() -> Self {
        Self::new()
    }
}

impl BrowserTool {
    pub fn new() -> Self {
        Self { pool: None, manager: None }
    }

    pub fn with_pool(pool: Arc<BrowserPool>) -> Self {
        Self { pool: Some(pool), manager: None }
    }

    pub fn with_manager(manager: Arc<BrowserManager>) -> Self {
        Self { pool: None, manager: Some(manager) }
    }
}

#[async_trait]
impl Tool for BrowserTool {
    fn name(&self) -> &str {
        "browser"
    }

    fn description(&self) -> &str {
        BROWSER_DESCRIPTION
    }

    fn input_schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": BROWSER_ACTIONS,
                    "description": "Browser operation to perform."
                },
                "url": { "type": "string", "description": "Target URL (`navigate` requires it; `new_tab`/`download` optional)." },
                "index": { "type": "integer", "minimum": 0, "description": "Element index from state_text or find_elements result, or tab index for switch_tab." },
                "text": { "type": "string", "description": "Text to type (`type` requires `text` or `secret`) or case-insensitive substring to search for (`find_elements`)." },
                "tag": { "type": "string", "description": "HTML tag name filter for `find_elements` (e.g. `a`, `button`, `input`; case-insensitive exact tag)." },
                "secret": { "type": "string", "description": "Secret name (`type` only): value configured via OXSY_SECRET_<NAME> or settings sensitive_data; not echoed." },
                "submit": { "type": "boolean", "description": "Press Enter/submit after typing (`type` only; default false)." },
                "direction": { "type": "string", "enum": ["down", "up"], "description": "Scroll direction (`scroll` only; default `down`)." },
                "amount": { "type": "number", "description": "Scroll amount in pixels (`scroll` only; default 600)." },
                "seconds": { "type": "number", "description": "Seconds to wait (`wait` only; default 2)." },
                "full_page": { "type": "boolean", "description": "Capture full scrollable page (`screenshot` or include_screenshot)." },
                "include_screenshot": { "type": "boolean", "description": "Attach screenshot image to the tool result (default true for screenshot, false otherwise)." },
                "browser_session": { "type": "string", "description": "Named browser instance handle within the session (isolated Chrome pool entry)." },
                "values": { "type": "array", "items": {"type": "string"}, "description": "Option values for `select_option` (or use `value`)." },
                "value": { "type": "string", "description": "Single option value for `select_option`." },
                "key": { "type": "string", "description": "Key to press for `press_key` (e.g. `Escape`, `Enter`, `Control+a`)." },
                "file_paths": { "type": "array", "items": {"type": "string"}, "description": "Local file paths to upload for `upload_file`." },
                "script": { "type": "string", "description": "JavaScript expression to evaluate for `evaluate_js`." },
                "selector": { "type": "string", "description": "CSS selector for `extract`." },
                "attribute": { "type": "string", "description": "Optional attribute name to extract instead of text (`extract`)." },
                "limit": { "type": "integer", "minimum": 0, "description": "Max items to return (`extract` optional; `find_elements` optional, default 20, max 50)." },
                "x": { "type": "number", "description": "Viewport X coordinate (`click_xy`, or `hover` without index)." },
                "y": { "type": "number", "description": "Viewport Y coordinate (`click_xy`, or `hover` without index)." },
                "tab_index": { "type": "integer", "minimum": 0, "description": "Tab position to close (`close_tab` optional)." },
                "tab_handle": { "type": "string", "description": "Explicit shared tab handle: the creator shares it explicitly via `share_tab`; omit for each agent's own tab (shares cookies)." },
                "share_with": { "anyOf": [ {"type": "string"}, {"type": "array", "items": {"type": "string"}} ], "description": "Owner id (or list of owner ids) to authorize on a `tab_handle` (`share_tab` only; creator only)." },
                "state_version": { "type": "integer", "minimum": 0, "description": "Optional state_version from a previous result; sidecar rejects stale state if it changed." }
            },
            "required": ["action"]
        })
    }

    fn is_read_only(&self, _input: &Value) -> bool {
        false
    }

    fn is_concurrency_safe(&self, _input: &Value) -> bool {
        false
    }

    fn should_defer(&self) -> bool {
        false
    }

    fn permission_subject(&self, input: &Value) -> Option<String> {
        let action = input.get("action").and_then(Value::as_str)?;
        if matches!(action, "navigate" | "new_tab" | "download") {
            if let Some(url) = input.get("url").and_then(Value::as_str).map(str::trim).filter(|u| !u.is_empty()) {
                return Some(format!("navigate:{url}"));
            }
        }
        Some(action.to_string())
    }

    fn check_permissions(&self, input: &Value, ctx: &ToolContext) -> PermissionDecision {
        if ctx.engagement_mode().is_src()
            && let Some(reason) = crate::tools::sql_guard::detect_deep_sqli_value(input)
        {
            return PermissionDecision::Deny(format!(
                "SRC mode 非破坏红线：检测到 SQL 注入深入利用（{reason}）；SRC 只允许证明性 PoC"
            ));
        }
        if ctx.engagement_mode().is_src()
            && let Some(reason) = crate::tools::rce_guard::detect_src_rce_post_exploit_value(input)
        {
            return PermissionDecision::Deny(format!(
                "SRC mode 非破坏红线：检测到 RCE 后利用/越界行为（{reason}）；SRC 只允许无害命令证明（id/whoami/hostname/echo），禁止读文件/Webshell/反弹Shell/提权/横向/持久化"
            ));
        }
        if let Some(reason) = self.src_redline(input, ctx) {
            return PermissionDecision::Ask(reason);
        }
        match input.get("action").and_then(Value::as_str) {
            Some("evaluate_js") => PermissionDecision::Ask(
                "browser `evaluate_js` runs JavaScript in the page context".to_string(),
            ),
            Some("type")
                if input.get("submit").and_then(Value::as_bool).unwrap_or(false) =>
            {
                PermissionDecision::Ask(
                    "browser `type` with `submit=true` submits a form (presses Enter)".to_string(),
                )
            }
            Some("upload_file") => PermissionDecision::Ask(
                "browser `upload_file` reads local files and submits them to the page".to_string(),
            ),
            _ => PermissionDecision::Allow,
        }
    }

    fn src_redline(&self, input: &Value, ctx: &ToolContext) -> Option<String> {
        if !ctx.engagement_mode().is_src() {
            return None;
        }
        let action = input.get("action").and_then(Value::as_str)?;
        if BROWSER_SRC_WRITE_ACTIONS.contains(&action) {
            return Some(format!(
                "SRC mode non-destructive policy: browser write action `{action}` requires confirmation"
            ));
        }
        None
    }

    fn validate_input(&self, input: &Value, ctx: &ToolContext) -> Result<(), String> {
        validate_browser_input_with_ctx(input, Some(ctx))
    }

    async fn call(&self, input: Value, ctx: &ToolContext) -> Result<ToolResult, ToolError> {
        if let Err(msg) = validate_browser_input_with_ctx(&input, Some(ctx)) {
            return Ok(ToolResult::error(msg).with_summary("browser: invalid input"));
        }
        let action = input.get("action").and_then(Value::as_str).unwrap_or("").to_string();
        let cancel_flag = ctx.cancel_flag();
        if cancel_requested(cancel_flag.as_ref()) {
            return Ok(cancelled_browser_result(&action));
        }

        // Resolve target manager (pool instance or explicit override) and policy config.
        let mut active_pool: Option<Arc<BrowserPool>> = None;
        let (manager, policy): (Arc<BrowserManager>, BrowserPolicyConfig) =
            if let Some(m) = &self.manager {
                (Arc::clone(m), m.config().policy.clone())
            } else {
                let pool = match resolve_pool_for_tool_scoped(
                    self.pool.as_ref(),
                    ctx.tools.as_ref(),
                    &ctx.cwd,
                    &ctx.tool_output_dir,
                    ctx.session_id.as_deref(),
                    ctx.project_id.as_deref(),
                    ctx.traffic.is_some(),
                ) {
                    Ok(pool) => pool,
                    Err(err) => {
                        return Ok(ToolResult::error(format!("browser: {err}"))
                            .with_summary(format!("browser {action}: pool unavailable")));
                    }
                };
                let session_id = ctx
                    .session_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let browser_session = input
                    .get("browser_session")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let project_id = ctx
                    .project_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let created = wait_or_cancel(
                    pool.get_or_create_checked_with_project(session_id, browser_session, project_id),
                    cancel_flag.as_ref(),
                )
                .await;
                let Some(created) = created else {
                    return Ok(cancelled_browser_result(&action));
                };
                match created {
                    Ok(inst) => {
                        active_pool = Some(pool.clone());
                        (inst.manager.clone(), pool.policy_config())
                    }
                    Err(msg) => {
                        return Ok(ToolResult::error(msg)
                            .with_summary(format!("browser {action}: pool limit")));
                    }
                }
            };

        // Forward the project/session scope into the sidecar (start.scope / set_policy) so
        // sub-navigation, new tabs, redirects and request-level `Fetch` interception are
        // gated on the Python side too (BUG-26). An unconfigured/empty scope stays `null`
        // (legacy behaviour).
        manager.set_scope(
            ctx.scope()
                .filter(|scope| scope.is_enforced())
                .map(|scope| (*scope).clone()),
        );

        // E3 URL policy pre-check before sidecar execution. Validation returns the WHATWG
        // canonical URL (same parsing rules as Chrome), which is what gets forwarded to the
        // sidecar instead of the raw model string (closes backslash/authority parser confusions).
        let policy_url: Option<&str> = match action.as_str() {
            "navigate" => input.get("url").and_then(Value::as_str),
            "new_tab" | "download" => input
                .get("url")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|u| !u.is_empty()),
            _ => None,
        };
        let mut normalized_policy_url: Option<String> = None;
        if let Some(u) = policy_url {
            // Project scope hard gate runs FIRST, before the URL policy resolves DNS (an
            // out-of-scope hostname must not be resolved, and its error is `out of scope`).
            if let Some(scope) = ctx.scope() {
                if let Err(e) = scope.check_url(u) {
                    return Ok(ToolResult::error(e.to_string())
                        .with_summary("browser: out of scope"));
                }
            }
            let normalized = wait_or_cancel(
                validate_and_normalize_url_async(u, &policy),
                cancel_flag.as_ref(),
            )
            .await;
            let Some(normalized) = normalized else {
                return Ok(cancelled_browser_result(&action));
            };
            match normalized {
                Ok(canonical) => {
                    // Re-check the canonical (post-WHATWG) form so backslash/authority tricks
                    // cannot move the target out of scope.
                    if let Some(scope) = ctx.scope() {
                        if let Err(e) = scope.check_url(&canonical) {
                            return Ok(ToolResult::error(e.to_string())
                                .with_summary("browser: out of scope"));
                        }
                    }
                    normalized_policy_url = Some(canonical);
                }
                Err(reason) => {
                    return Ok(ToolResult::error(format!("blocked by policy: {reason}"))
                        .with_summary(format!("browser {action}: blocked by policy")));
                }
            }
        }

        let owner = ctx
            .caller_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("default")
            .to_string();
        let tab_handle = input
            .get("tab_handle")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let (method, mut params) = build_sidecar_request(&action, &input, &ctx.cwd);
        if let Some(canonical) = &normalized_policy_url {
            if let Some(obj) = params.as_object_mut() {
                obj.insert("url".to_string(), json!(canonical));
            }
        }
        if action == "upload_file" {
            let paths = match validated_upload_paths(&input, Some(ctx)) {
                Ok(p) => p,
                Err(msg) => return Ok(ToolResult::error(msg).with_summary("browser upload_file: invalid input")),
            };
            if let Some(obj) = params.as_object_mut() {
                let files: Vec<String> =
                    paths.iter().map(|p| p.to_string_lossy().into_owned()).collect();
                obj.insert("file_paths".to_string(), json!(files));
            }
        }
        if let Some(obj) = params.as_object_mut() {
            obj.insert("owner".to_string(), json!(owner));
            if let Some(th) = &tab_handle {
                obj.insert("tab_handle".to_string(), json!(th));
            }
            if let Some(sv) = input.get("state_version").and_then(Value::as_u64) {
                obj.insert("state_version".to_string(), json!(sv));
            }
        }
        if cancel_requested(cancel_flag.as_ref()) {
            return Ok(cancelled_browser_result(&action));
        }
        let mut res = match manager
            .request_cancellable(method, params, None, cancel_flag.clone())
            .await
        {
            Ok(r) => r,
            Err(BrowserError::Cancelled) => return Ok(cancelled_browser_result(&action)),
            Err(err) => {
                if cancel_requested(cancel_flag.as_ref()) {
                    return Ok(cancelled_browser_result(&action));
                }
                let raw = err.to_string();
                // Normalize sidecar scope rejections (redirects / Fetch-level blocks) to the
                // unified `out of scope: <reason>` wording and summary.
                if let Some(idx) = raw.find("out of scope:") {
                    return Ok(ToolResult::error(raw[idx..].to_string())
                        .with_summary("browser: out of scope"));
                }
                let content = format_tool_error(&action, &err);
                return Ok(ToolResult::error(content).with_summary(format!("browser {action}: error")));
            }
        };
        // Defense-in-depth (BUG-26): re-check every URL echoed by the sidecar (current page,
        // tabs, nested state) because in-page `location.href`, `target=_blank`, 302 redirects,
        // form submits or iframes may have moved to an out-of-scope origin even when the
        // initial action URL passed.
        if let Some(scope) = ctx.scope() {
            if let Err(err) = scope.check_reported_urls(&res) {
                return Ok(ToolResult::error(err.to_string())
                    .with_summary("browser: out of scope"));
            }
        }
        if cancel_requested(cancel_flag.as_ref()) {
            return Ok(cancelled_browser_result(&action));
        }

        let want_shot = input
            .get("include_screenshot")
            .and_then(Value::as_bool)
            .unwrap_or(action == "screenshot");
        let mut extra_note: Option<String> = None;

        if want_shot
            && res.get("screenshot_path").and_then(Value::as_str).is_none()
        {
            let full_page = input.get("full_page").and_then(Value::as_bool).unwrap_or(false);
            let mut shot_params = json!({"action": "screenshot", "full_page": full_page, "owner": owner});
            if let Some(th) = &tab_handle {
                shot_params["tab_handle"] = json!(th);
            }
            match manager
                .request_cancellable("act", shot_params, None, cancel_flag.clone())
                .await
            {
                Ok(shot_res) => {
                    if let Some(scope) = ctx.scope() {
                        if let Err(err) = scope.check_reported_urls(&shot_res) {
                            return Ok(ToolResult::error(err.to_string())
                                .with_summary("browser: out of scope"));
                        }
                    }
                    if let (Some(obj), Some(path)) = (
                        res.as_object_mut(),
                        shot_res.get("screenshot_path").and_then(Value::as_str).map(str::to_string),
                    ) {
                        obj.insert("screenshot_path".to_string(), Value::String(path));
                    } else {
                        extra_note = Some("note: screenshot call returned no screenshot_path".to_string());
                    }
                }
                Err(BrowserError::Cancelled) => return Ok(cancelled_browser_result(&action)),
                Err(e) => {
                    if cancel_requested(cancel_flag.as_ref()) {
                        return Ok(cancelled_browser_result(&action));
                    }
                    extra_note = Some(format!("note: failed to capture include_screenshot: {e}"));
                }
            }
        }

        let mut text = format_action_result(&action, &res);
        if let Some(n) = extra_note {
            text.push('\n');
            text.push_str(&n);
        }
        if self.manager.is_none() && matches!(action.as_str(), "navigate" | "new_tab")
            && let Some(pool) = active_pool.as_ref()
            && let Some(target_url) = sitemap_target_url(&input, &res, &text)
            && let Some(line) = pool.sitemap_store().nav_summary_line(&target_url)
        {
            text.push_str("\n\n");
            text.push_str(&line);
        }
        let summary = summarize_result(&action, &res);

        if want_shot {
            if let Some(path_str) = res.get("screenshot_path").and_then(Value::as_str) {
                let bytes = wait_or_cancel(tokio::fs::read(path_str), cancel_flag.as_ref()).await;
                let Some(bytes) = bytes else {
                    return Ok(cancelled_browser_result(&action));
                };
                match bytes {
                    Ok(bytes) => {
                        if cancel_requested(cancel_flag.as_ref()) {
                            return Ok(cancelled_browser_result(&action));
                        }
                        let b64 = base64_encode(&bytes);
                        let media_type = screenshot_media_type(path_str);
                        return Ok(ToolResult::text_and_images(text, vec![ToolImage::new(media_type, b64)])
                            .with_summary(summary));
                    }
                    Err(e) => {
                        if cancel_requested(cancel_flag.as_ref()) {
                            return Ok(cancelled_browser_result(&action));
                        }
                        text.push_str(&format!("\nnote: failed to read screenshot file {path_str}: {e}"));
                        return Ok(ToolResult::ok(text).with_summary(summary));
                    }
                }
            }
        }
        if cancel_requested(cancel_flag.as_ref()) {
            return Ok(cancelled_browser_result(&action));
        }

        Ok(ToolResult::ok(text).with_summary(summary))
    }
}

/// Result returned when a browser operation is interrupted by a cooperative cancel flag.
fn cancelled_browser_result(action: &str) -> ToolResult {
    ToolResult::error("操作已取消").with_summary(format!("browser {action}: 操作已取消"))
}

fn sitemap_target_url(input: &Value, res: &Value, text: &str) -> Option<String> {
    input
        .get("url")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| res.get("url").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()))
        .map(str::to_string)
        .or_else(|| first_http_url_in_text(text))
}

fn first_http_url_in_text(text: &str) -> Option<String> {
    let a = text.find("https://");
    let b = text.find("http://");
    let pos = match (a, b) {
        (Some(x), Some(y)) => x.min(y),
        (Some(x), None) => x,
        (None, Some(y)) => y,
        (None, None) => return None,
    };
    let tail = &text[pos..];
    let end = tail
        .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | '`' | ']'))
        .unwrap_or(tail.len());
    let s = tail[..end].trim_end_matches(['.', ',', ';', ')']);
    if s.len() > 8 { Some(s.to_string()) } else { None }
}

fn screenshot_media_type(path: &str) -> &'static str {
    let ext = Path::new(path)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    match ext.as_str() {
        "jpg" | "jpeg" => "image/jpeg",
        "webp" => "image/webp",
        _ => "image/png",
    }
}

fn has_index(input: &Value) -> bool {
    input.get("index").and_then(Value::as_u64).is_some()
}

fn has_xy(input: &Value) -> bool {
    input.get("x").and_then(Value::as_f64).is_some() && input.get("y").and_then(Value::as_f64).is_some()
}

fn non_empty_str<'a>(input: &'a Value, key: &str) -> Option<&'a str> {
    input.get(key).and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty())
}

/// Valid `browser_session` handle charset: `[A-Za-z0-9._-]{1,128}`. Disallowing `:` keeps
/// pool keys unambiguous (`session:browser_session`); pool_key also escapes separators.
fn is_valid_browser_session_handle(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

/// Validate action-specific required fields (friendly error messages for the model).
pub fn validate_browser_input(input: &Value) -> Result<(), String> {
    validate_browser_input_with_ctx(input, None)
}

fn validate_browser_input_with_ctx(input: &Value, ctx: Option<&ToolContext>) -> Result<(), String> {
    if !input.is_object() {
        return Err("browser: input must be a JSON object with an `action` field".to_string());
    }
    // Optional common params type checks.
    if let Some(v) = input.get("include_screenshot").filter(|v| !v.is_null()) {
        if !v.is_boolean() {
            return Err("browser: `include_screenshot` must be a boolean".to_string());
        }
    }
    if let Some(v) = input.get("browser_session").filter(|v| !v.is_null()) {
        match v.as_str() {
            None => return Err("browser: `browser_session` must be a string".to_string()),
            Some(s) => {
                let s = s.trim();
                if !is_valid_browser_session_handle(s) {
                    return Err(
                        "browser: `browser_session` must be 1-128 characters of [A-Za-z0-9._-] (no `:`, whitespace or control characters)"
                            .to_string(),
                    );
                }
            }
        }
    }
    if let Some(v) = input.get("tab_handle").filter(|v| !v.is_null()) {
        if !v.is_string() {
            return Err("browser: `tab_handle` must be a string".to_string());
        }
    }
    if let Some(v) = input.get("state_version").filter(|v| !v.is_null()) {
        if v.as_u64().is_none() {
            return Err("browser: `state_version` must be an integer >= 0".to_string());
        }
    }

    let action = match input.get("action") {
        None | Some(Value::Null) => {
            return Err(format!(
                "browser: `action` is required and must be one of: {}",
                BROWSER_ACTIONS.join(", ")
            ));
        }
        Some(Value::String(s)) if BROWSER_ACTIONS.contains(&s.as_str()) => s.as_str(),
        Some(Value::String(other)) => {
            return Err(format!(
                "browser: unknown `action` `{other}` (expected one of: {})",
                BROWSER_ACTIONS.join(", ")
            ));
        }
        Some(_) => {
            return Err(format!(
                "browser: `action` must be a string (one of: {})",
                BROWSER_ACTIONS.join(", ")
            ));
        }
    };

    match action {
        "navigate" => {
            if non_empty_str(input, "url").is_none() {
                return Err(
                    "browser: `url` is required and must be a non-empty string for action `navigate`"
                        .to_string(),
                );
            }
        }
        "click" | "switch_tab" => {
            if !has_index(input) {
                return Err(format!(
                    "browser: `index` is required and must be an integer >= 0 for action `{action}`"
                ));
            }
        }
        "type" => {
            if !has_index(input) {
                return Err(
                    "browser: `index` is required and must be an integer >= 0 for action `type`"
                        .to_string(),
                );
            }
            let has_text = input.get("text").and_then(Value::as_str).is_some();
            let has_secret = non_empty_str(input, "secret").is_some();
            if !has_text && !has_secret {
                return Err(
                    "browser: `type` requires `text` (string) or `secret` (non-empty secret name)"
                        .to_string(),
                );
            }
            if let Some(v) = input.get("submit").filter(|v| !v.is_null()) {
                if !v.is_boolean() {
                    return Err("browser: `submit` must be a boolean when provided".to_string());
                }
            }
        }
        "scroll" => {
            if let Some(dir) = input.get("direction").filter(|v| !v.is_null()) {
                match dir.as_str() {
                    Some("down" | "up") => {}
                    _ => return Err("browser: `direction` must be `\"down\"` or `\"up\"`".to_string()),
                }
            }
            if let Some(amount) = input.get("amount").filter(|v| !v.is_null()) {
                if !amount.is_number() {
                    return Err("browser: `amount` must be a number (pixels)".to_string());
                }
            }
        }
        "wait" => {
            if let Some(secs) = input.get("seconds").filter(|v| !v.is_null()) {
                match secs.as_f64() {
                    Some(n) if n >= 0.0 => {}
                    _ => return Err("browser: `seconds` must be a non-negative number".to_string()),
                }
            }
        }
        "screenshot" => {
            if let Some(fp) = input.get("full_page").filter(|v| !v.is_null()) {
                if !fp.is_boolean() {
                    return Err("browser: `full_page` must be a boolean".to_string());
                }
            }
        }
        "new_tab" => {
            if let Some(u) = input.get("url").filter(|v| !v.is_null()) {
                if !u.is_string() {
                    return Err("browser: `url` must be a string for `new_tab`".to_string());
                }
            }
        }
        "close_tab" => {
            if let Some(t) = input.get("tab_index").filter(|v| !v.is_null()) {
                if t.as_u64().is_none() {
                    return Err("browser: `tab_index` must be an integer >= 0".to_string());
                }
            }
        }
        "share_tab" => {
            if non_empty_str(input, "tab_handle").is_none() {
                return Err("browser: `share_tab` requires a non-empty `tab_handle`".to_string());
            }
            let share_with_ok = match input.get("share_with") {
                Some(Value::String(s)) => !s.trim().is_empty(),
                Some(Value::Array(arr)) => {
                    !arr.is_empty()
                        && arr.iter().all(|v| {
                            v.as_str().is_some_and(|s| !s.trim().is_empty())
                        })
                }
                _ => false,
            };
            if !share_with_ok {
                return Err(
                    "browser: `share_tab` requires `share_with` (non-empty owner id string or list of strings)"
                        .to_string(),
                );
            }
        }
        "select_option" => {
            if !has_index(input) {
                return Err("browser: `select_option` requires integer `index` >= 0".to_string());
            }
            let values_ok = input
                .get("values")
                .and_then(Value::as_array)
                .is_some_and(|arr| !arr.is_empty() && arr.iter().all(|v| v.is_string()));
            let value_ok = input.get("value").and_then(Value::as_str).is_some();
            if !values_ok && !value_ok {
                return Err(
                    "browser: `select_option` requires `values` (non-empty list of strings) or `value` (string)"
                        .to_string(),
                );
            }
        }
        "hover" => {
            if !has_index(input) && !has_xy(input) {
                return Err("browser: `hover` requires `index` or both `x` and `y`".to_string());
            }
        }
        "press_key" => {
            if non_empty_str(input, "key").is_none() {
                return Err("browser: `press_key` requires non-empty string `key`".to_string());
            }
        }
        "upload_file" => {
            if !has_index(input) {
                return Err("browser: `upload_file` requires integer `index` >= 0".to_string());
            }
            let paths = input
                .get("file_paths")
                .and_then(Value::as_array)
                .filter(|arr| !arr.is_empty() && arr.iter().all(|v| v.as_str().is_some_and(|s| !s.trim().is_empty())));
            let Some(_paths) = paths else {
                return Err("browser: `upload_file` requires non-empty string list `file_paths`".to_string());
            };
            // Canonicalize + confine every path to the working directory (rejects traversal /
            // symlink escape / sensitive files such as `.ssh` / `.env`).
            validated_upload_paths(input, ctx)?;
        }
        "evaluate_js" => {
            if non_empty_str(input, "script").is_none() {
                return Err("browser: `evaluate_js` requires non-empty string `script`".to_string());
            }
        }
        "extract" => {
            if non_empty_str(input, "selector").is_none() {
                return Err("browser: `extract` requires non-empty string `selector`".to_string());
            }
            if let Some(a) = input.get("attribute").filter(|v| !v.is_null()) {
                if !a.is_string() {
                    return Err("browser: `attribute` must be a string".to_string());
                }
            }
            if let Some(l) = input.get("limit").filter(|v| !v.is_null()) {
                if l.as_u64().is_none() {
                    return Err("browser: `limit` must be an integer >= 0".to_string());
                }
            }
        }
        "download" => {
            if non_empty_str(input, "url").is_none() && !has_index(input) {
                return Err("browser: `download` requires `url` or integer `index`".to_string());
            }
        }
        "click_xy" => {
            if !has_xy(input) {
                return Err("browser: `click_xy` requires numeric `x` and `y`".to_string());
            }
        }
        "find_elements" => {
            if let Some(v) = input.get("text").filter(|v| !v.is_null()) {
                if !v.is_string() {
                    return Err("browser: `text` must be a string for `find_elements`".to_string());
                }
            }
            if let Some(v) = input.get("tag").filter(|v| !v.is_null()) {
                if !v.is_string() {
                    return Err("browser: `tag` must be a string for `find_elements`".to_string());
                }
            }
            if non_empty_str(input, "text").is_none() && non_empty_str(input, "tag").is_none() {
                return Err(
                    "browser: `find_elements` requires a non-empty `text` or `tag` string".to_string(),
                );
            }
            if let Some(l) = input.get("limit").filter(|v| !v.is_null()) {
                if l.as_u64().is_none() {
                    return Err("browser: `limit` must be an integer >= 0".to_string());
                }
            }
        }
        _ => {}
    }
    Ok(())
}

fn resolve_upload_path(raw: &str, ctx: Option<&ToolContext>) -> PathBuf {
    let p = Path::new(raw);
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        let base = ctx.map(|c| c.cwd.as_path()).unwrap_or_else(|| Path::new("."));
        base.join(p)
    }
}

fn is_sensitive_upload_component(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if lower.starts_with(".env") {
        return true;
    }
    matches!(
        lower.as_str(),
        ".ssh"
            | ".aws"
            | ".gnupg"
            | ".kube"
            | ".docker"
            | ".git"
            | ".netrc"
            | ".npmrc"
            | ".pypirc"
            | ".git-credentials"
            | "id_rsa"
            | "id_ed25519"
            | "id_ecdsa"
            | "id_dsa"
            | "authorized_keys"
            | "known_hosts"
            | "credentials"
            | "credentials.json"
            | "secrets.json"
            | "master.key"
    )
}

/// Canonicalize `raw` relative to the tool cwd and require it to be a regular file inside that
/// directory, with no sensitive path component (e.g. `.ssh`, `.env`). Symlinks are resolved
/// first, so a link inside cwd pointing outside (or into a sensitive dir) is rejected.
pub(crate) fn validate_upload_path(raw: &str, ctx: Option<&ToolContext>) -> Result<PathBuf, String> {
    let Some(cwd) = ctx.map(|c| c.cwd.as_path()) else {
        return Err("browser: `upload_file` requires a working directory context".to_string());
    };
    let cwd_canon = std::fs::canonicalize(cwd).map_err(|e| {
        format!(
            "browser: cannot resolve working directory `{}` for `upload_file`: {e}",
            cwd.display()
        )
    })?;
    let candidate = resolve_upload_path(raw, ctx);
    let canon = std::fs::canonicalize(&candidate).map_err(|e| {
        format!(
            "browser: `upload_file` file not found: `{raw}` (resolved to {}): {e}",
            candidate.display()
        )
    })?;
    let meta = std::fs::metadata(&canon).map_err(|e| {
        format!("browser: `upload_file` cannot stat `{raw}`: {e}")
    })?;
    if !meta.is_file() {
        return Err(format!("browser: `upload_file` path is not a regular file: `{raw}`"));
    }
    if !canon.starts_with(&cwd_canon) {
        return Err(format!(
            "browser: `upload_file` path escapes the working directory: `{raw}`"
        ));
    }
    for comp in canon.components() {
        if let std::path::Component::Normal(part) = comp {
            let name = part.to_string_lossy();
            if is_sensitive_upload_component(&name) {
                return Err(format!(
                    "browser: `upload_file` refuses sensitive path component `{name}` in `{raw}`"
                ));
            }
        }
    }
    Ok(canon)
}

fn validated_upload_paths(input: &Value, ctx: Option<&ToolContext>) -> Result<Vec<PathBuf>, String> {
    let Some(arr) = input.get("file_paths").and_then(Value::as_array) else {
        return Err("browser: `upload_file` requires non-empty string list `file_paths`".to_string());
    };
    let mut out = Vec::with_capacity(arr.len());
    for v in arr {
        let raw = v.as_str().unwrap_or("");
        out.push(validate_upload_path(raw, ctx)?);
    }
    Ok(out)
}

fn build_sidecar_request(action: &str, input: &Value, cwd: &Path) -> (&'static str, Value) {
    if action == "get_state" {
        return ("state", json!({}));
    }
    let idx = input.get("index").and_then(Value::as_u64);
    let params = match action {
        "navigate" => {
            let url = input.get("url").and_then(Value::as_str).unwrap_or("").trim();
            json!({"action": "navigate", "url": url})
        }
        "click" => json!({"action": "click", "index": idx.unwrap_or(0)}),
        "type" => {
            let submit = input.get("submit").and_then(Value::as_bool).unwrap_or(false);
            if let Some(secret) = non_empty_str(input, "secret") {
                // Never pass `text` alongside `secret` (sidecar looks up secret internally).
                json!({"action": "type", "index": idx.unwrap_or(0), "secret": secret, "submit": submit})
            } else {
                json!({
                    "action": "type",
                    "index": idx.unwrap_or(0),
                    "text": input.get("text").and_then(Value::as_str).unwrap_or(""),
                    "submit": submit,
                })
            }
        }
        "scroll" => json!({
            "action": "scroll",
            "direction": input.get("direction").and_then(Value::as_str).unwrap_or("down"),
            "amount": input.get("amount").and_then(Value::as_f64).unwrap_or(600.0),
        }),
        "back" => json!({"action": "back"}),
        "forward" => json!({"action": "forward"}),
        "wait" => json!({
            "action": "wait",
            "seconds": input.get("seconds").and_then(Value::as_f64).unwrap_or(2.0),
        }),
        "screenshot" => json!({
            "action": "screenshot",
            "full_page": input.get("full_page").and_then(Value::as_bool).unwrap_or(false),
        }),
        "tabs" => json!({"action": "tabs"}),
        "switch_tab" => json!({"action": "switch_tab", "index": idx.unwrap_or(0)}),
        "new_tab" => {
            if let Some(u) = input.get("url").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) {
                json!({"action": "new_tab", "url": u})
            } else {
                json!({"action": "new_tab"})
            }
        }
        "close_tab" => {
            if let Some(ti) = input.get("tab_index").and_then(Value::as_u64) {
                json!({"action": "close_tab", "tab_index": ti})
            } else {
                json!({"action": "close_tab"})
            }
        }
        "share_tab" => {
            let share_with: Vec<String> = match input.get("share_with") {
                Some(Value::String(s)) => s
                    .trim()
                    .is_empty()
                    .then(Vec::new)
                    .unwrap_or_else(|| vec![s.trim().to_string()]),
                Some(Value::Array(arr)) => arr
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .collect(),
                _ => Vec::new(),
            };
            json!({"action": "share_tab", "share_with": share_with})
        }
        "select_option" => {
            let values: Vec<Value> = if let Some(arr) = input.get("values").and_then(Value::as_array).filter(|a| !a.is_empty()) {
                arr.iter().filter_map(|v| v.as_str().map(|s| json!(s))).collect()
            } else if let Some(v) = input.get("value").and_then(Value::as_str) {
                vec![json!(v)]
            } else {
                Vec::new()
            };
            json!({"action": "select_option", "index": idx.unwrap_or(0), "values": values})
        }
        "hover" => {
            if let Some(i) = idx {
                json!({"action": "hover", "index": i})
            } else {
                json!({
                    "action": "hover",
                    "x": input.get("x").and_then(Value::as_f64).unwrap_or(0.0),
                    "y": input.get("y").and_then(Value::as_f64).unwrap_or(0.0),
                })
            }
        }
        "press_key" => json!({
            "action": "press_key",
            "key": input.get("key").and_then(Value::as_str).unwrap_or(""),
        }),
        "upload_file" => {
            let cwd_ref = Path::new(cwd);
            let files: Vec<String> = input
                .get("file_paths")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str())
                        .map(|raw| {
                            let p = Path::new(raw);
                            let full = if p.is_absolute() { p.to_path_buf() } else { cwd_ref.join(p) };
                            full.to_string_lossy().into_owned()
                        })
                        .collect()
                })
                .unwrap_or_default();
            json!({"action": "upload_file", "index": idx.unwrap_or(0), "file_paths": files})
        }
        "evaluate_js" => json!({
            "action": "evaluate_js",
            "script": input.get("script").and_then(Value::as_str).unwrap_or(""),
        }),
        "extract" => {
            let mut v = json!({
                "action": "extract",
                "selector": input.get("selector").and_then(Value::as_str).unwrap_or(""),
            });
            if let Some(attr) = input.get("attribute").and_then(Value::as_str) {
                v["attribute"] = json!(attr);
            }
            if let Some(l) = input.get("limit").and_then(Value::as_u64) {
                v["limit"] = json!(l);
            }
            v
        }
        "download" => {
            let mut v = json!({"action": "download"});
            if let Some(u) = non_empty_str(input, "url") {
                v["url"] = json!(u);
            }
            if let Some(i) = idx {
                v["index"] = json!(i);
            }
            v
        }
        "click_xy" => json!({
            "action": "click_xy",
            "x": input.get("x").and_then(Value::as_f64).unwrap_or(0.0),
            "y": input.get("y").and_then(Value::as_f64).unwrap_or(0.0),
        }),
        "find_elements" => {
            let mut v = json!({"action": "find_elements"});
            if let Some(t) = non_empty_str(input, "text") {
                v["text"] = json!(t);
            }
            if let Some(t) = non_empty_str(input, "tag") {
                v["tag"] = json!(t);
            }
            if let Some(l) = input.get("limit").and_then(Value::as_u64) {
                v["limit"] = json!(l);
            }
            v
        }
        _ => json!({"action": action}),
    };
    ("act", params)
}

fn char_truncate(text: &str, max_chars: usize) -> (String, bool) {
    let count = text.chars().count();
    if count <= max_chars {
        return (text.to_string(), false);
    }
    (text.chars().take(max_chars).collect(), true)
}

/// Format a sidecar `act` / `state` result into concise model-facing text.
pub fn format_action_result(action: &str, res: &Value) -> String {
    let raw_msg = res
        .get("message")
        .and_then(Value::as_str)
        .unwrap_or(if action == "get_state" { "current page state" } else { "ok" });
    let msg_limit = if matches!(action, "evaluate_js" | "extract") {
        MAX_RESULT_CHARS_CAP
    } else {
        MAX_MESSAGE_CHARS
    };
    let (message, _) = char_truncate(&raw_msg.replace(['\r', '\n'], " "), msg_limit);
    // Keep newlines inside JSON message outputs from evaluate_js / extract readable if multiline? Keep single-line message label.
    let mut out = format!("Action {action}: {message}\n");
    if let Some(url) = res.get("url").and_then(Value::as_str) {
        out.push_str(&format!("url: {url}\n"));
    }
    if let Some(title) = res.get("title").and_then(Value::as_str) {
        out.push_str(&format!("title: {title}\n"));
    }
    if let Some(fp) = res.get("file_path").and_then(Value::as_str) {
        out.push_str(&format!("file_path: {fp}\n"));
    }
    if let Some(tid) = res.get("tab_id").and_then(Value::as_str).filter(|s| !s.is_empty()) {
        out.push_str(&format!("tab_id: {tid}\n"));
    }
    if let Some(sv) = res.get("state_version").and_then(Value::as_u64) {
        out.push_str(&format!("state_version: {sv}\n"));
    }

    if let Some(path) = res.get("screenshot_path").and_then(Value::as_str) {
        if let Some(filename) = basename_of(path).filter(|f| !f.is_empty()) {
            out.push_str(&format!(
                "Screenshot saved.\nscreenshot_url: /api/tool-files/browser/{filename}\n"
            ));
        }
    }

    if let Some(tabs) = res.get("tabs").and_then(Value::as_array).filter(|t| !t.is_empty()) {
        out.push_str(&format!("tabs ({}):\n", tabs.len()));
        for (i, tab) in tabs.iter().take(20).enumerate() {
            let t_url = tab.get("url").and_then(Value::as_str).unwrap_or("");
            let t_title = tab.get("title").and_then(Value::as_str).unwrap_or("");
            let active = if tab.get("active").and_then(Value::as_bool).unwrap_or(false) {
                " (active)"
            } else {
                ""
            };
            let clean_title = t_title.replace(['\r', '\n'], " ");
            out.push_str(&format!("  [{i}] {clean_title} — {t_url}{active}\n"));
        }
        if tabs.len() > 20 {
            out.push_str(&format!("  ... ({} more tabs)\n", tabs.len() - 20));
        }
    }

    if let Some(state_text) = res.get("state_text").and_then(Value::as_str).filter(|s| !s.is_empty()) {
        let (cut, truncated) = char_truncate(state_text, MAX_STATE_TEXT_CHARS);
        out.push_str("\nstate_text:\n");
        out.push_str(&cut);
        if truncated {
            out.push_str("\n... [state_text truncated at 20000 chars]");
        }
        out.push('\n');
    } else if let Some(elements) = res.get("elements").and_then(Value::as_array).filter(|e| !e.is_empty()) {
        let shown = elements.len() as u64;
        let total = res
            .get("total_matches")
            .and_then(Value::as_u64)
            .unwrap_or(shown)
            .max(shown);
        let truncated = res
            .get("truncated")
            .and_then(Value::as_bool)
            .unwrap_or(false)
            || total > shown;
        let block = format_elements_block(elements, total, truncated);
        let (cut, cut_off) = char_truncate(&block, MAX_STATE_TEXT_CHARS);
        out.push_str("\nelements:\n");
        out.push_str(&cut);
        if cut_off {
            out.push_str("\n... [elements truncated at 20000 chars]");
        }
        out.push('\n');
    }

    out.trim_end().to_string()
}

fn format_elements_block(elements: &[Value], total: u64, truncated: bool) -> String {
    let shown = elements.len() as u64;
    let mut lines: Vec<String> = Vec::with_capacity(elements.len() + 2);
    for el in elements {
        let idx = el.get("index").and_then(Value::as_u64).unwrap_or(0);
        let tag = el
            .get("tag")
            .and_then(Value::as_str)
            .unwrap_or("")
            .replace(['\r', '\n'], " ");
        let text = el
            .get("text")
            .and_then(Value::as_str)
            .unwrap_or("")
            .replace(['\r', '\n'], " ");
        let (text, _) = char_truncate(text.trim(), 120);
        let mut line = if text.is_empty() {
            format!("  [{idx}] <{tag}>")
        } else {
            format!("  [{idx}] <{tag}> \"{text}\"")
        };
        if let Some(attrs) = el.get("attributes").and_then(Value::as_object) {
            let mut pairs: Vec<(&String, &Value)> = attrs
                .iter()
                .filter(|(k, v)| {
                    !matches!(k.as_str(), "style" | "class")
                        && v.as_str().is_some_and(|s| !s.trim().is_empty())
                })
                .collect();
            pairs.sort_by(|a, b| a.0.cmp(b.0));
            for (k, v) in pairs.into_iter().take(6) {
                let raw = v
                    .as_str()
                    .unwrap_or("")
                    .replace(['\r', '\n', '\t'], " ");
                let (val, _) = char_truncate(raw.trim(), 100);
                line.push(' ');
                line.push_str(k);
                line.push('=');
                line.push_str(&val);
            }
        }
        lines.push(line);
    }
    if truncated {
        lines.push(format!(
            "  ... (showing {shown} of {total} matches; narrow `text`/`tag` or raise `limit` up to 50)"
        ));
    }
    lines.join("\n")
}

fn basename_of(path: &str) -> Option<&str> {
    path.rsplit(['/', '\\']).next()
}

fn summarize_result(action: &str, res: &Value) -> String {
    let detail = res
        .get("url")
        .and_then(Value::as_str)
        .or_else(|| res.get("message").and_then(Value::as_str))
        .unwrap_or("ok");
    let (detail, _) = char_truncate(&detail.replace(['\r', '\n'], " "), 80);
    format!("browser {action} → {detail}")
}

fn format_tool_error(action: &str, err: &BrowserError) -> String {
    match err {
        BrowserError::Timeout { timeout_ms, .. } => format!(
            "Browser `{action}` timed out after {timeout_ms} ms; the unresponsive sidecar was stopped and will restart automatically on the next browser call."
        ),
        BrowserError::Rpc(msg) => format!("Browser `{action}` failed: {msg}"),
        BrowserError::Unavailable(msg) => msg.clone(),
        BrowserError::Transport(msg) => format!("Browser `{action}` failed (sidecar error): {msg}"),
        BrowserError::Protocol(msg) => format!("Browser `{action}` protocol error: {msg}"),
        BrowserError::Cancelled => "操作已取消".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::browser::fake::FakeSidecar;
    use crate::tools::util::test_support::TempDir;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    /// Build a `ToolContext` whose `cancel_flag()` returns `flag` (the same plumbing the
    /// AgentContext execution env exposes to background subagents and foreground runs).
    fn ctx_with_cancel_flag(dir: &TempDir, flag: Arc<AtomicBool>) -> ToolContext {
        let cfg = crate::config::Config {
            cwd: dir.path().to_path_buf(),
            ..crate::config::Config::default()
        };
        let provider: Arc<dyn crate::providers::LlmProvider> =
            Arc::new(crate::agents::testing::ScriptedProvider::new(vec![]));
        let mut agent_ctx = crate::core::AgentContext::from_config(
            &cfg,
            provider,
            Arc::new(crate::tools::ToolRegistry::new()),
        );
        agent_ctx.cancel_flag = Some(flag);
        let mut ctx = agent_ctx.execution_env().tool_ctx;
        ctx.cwd = dir.path().to_path_buf();
        ctx.tool_output_dir = dir.path().join("tool-output");
        ctx
    }

    async fn wait_for_fake_rpc_log(fake: &FakeSidecar, needle: &str) -> String {
        let path = fake.path().join("screenshots").join("rpc_log.jsonl");
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            if let Ok(text) = std::fs::read_to_string(&path)
                && text.contains(needle)
            {
                return text;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "fake rpc log never contained {needle:?}"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    fn test_ctx() -> (TempDir, ToolContext) {
        let dir = TempDir::new("browser-tool");
        let ctx = dir.ctx();
        (dir, ctx)
    }

    #[test]
    fn schema_and_tool_flags_and_permissions() {
        let tool = BrowserTool::new();
        assert_eq!(tool.name(), "browser");
        assert!(!tool.is_read_only(&json!({})));
        assert!(!tool.is_concurrency_safe(&json!({})));
        assert!(!tool.should_defer());
        assert!(!tool.always_load());
        let schema = tool.input_schema();
        assert_eq!(schema["required"], json!(["action"]));
        assert_eq!(schema["properties"]["action"]["enum"].as_array().unwrap().len(), 23);
        for p in [
            "include_screenshot", "browser_session", "secret", "values", "value", "key",
            "file_paths", "script", "selector", "attribute", "limit", "x", "y", "tab_index",
            "full_page", "url", "index", "text", "tag", "submit", "direction", "amount", "seconds",
            "share_with",
        ] {
            assert!(schema["properties"].get(p).is_some(), "schema missing property {p}");
        }

        // permission_subject rules.
        assert_eq!(
            tool.permission_subject(&json!({"action": "navigate", "url": "https://example.com/x"})),
            Some("navigate:https://example.com/x".into())
        );
        assert_eq!(
            tool.permission_subject(&json!({"action": "new_tab", "url": "https://a.test/"})),
            Some("navigate:https://a.test/".into())
        );
        assert_eq!(tool.permission_subject(&json!({"action": "new_tab"})), Some("new_tab".into()));
        assert_eq!(tool.permission_subject(&json!({"action": "click", "index": 2})), Some("click".into()));

        // check_permissions Ask on evaluate_js and type(submit=true), Allow otherwise.
        let (_d, ctx) = test_ctx();
        assert!(matches!(
            tool.check_permissions(&json!({"action": "evaluate_js", "script": "1+1"}), &ctx),
            PermissionDecision::Ask(_)
        ));
        assert!(matches!(
            tool.check_permissions(&json!({"action": "type", "index": 1, "text": "hi", "submit": true}), &ctx),
            PermissionDecision::Ask(_)
        ));
        assert_eq!(
            tool.check_permissions(&json!({"action": "type", "index": 1, "text": "hi"}), &ctx),
            PermissionDecision::Allow
        );
        assert!(matches!(
            tool.check_permissions(&json!({"action": "upload_file", "index": 1, "file_paths": ["a.txt"]}), &ctx),
            PermissionDecision::Ask(_)
        ));
    }

    #[test]
    fn upload_file_paths_are_confined_to_cwd_and_reject_sensitive_files() {
        let tool = BrowserTool::new();
        let dir = TempDir::new("browser-upload");
        let ctx = dir.ctx();
        let ok_file = dir.path().join("upload.txt");
        std::fs::write(&ok_file, b"hello").unwrap();
        assert!(tool.validate_input(&json!({"action": "upload_file", "index": 0, "file_paths": [ok_file.to_string_lossy()]}), &ctx).is_ok());

        // Relative path inside cwd works.
        assert!(tool.validate_input(&json!({"action": "upload_file", "index": 0, "file_paths": ["upload.txt"]}), &ctx).is_ok());

        // Path outside cwd (absolute or relative `..`) is rejected.
        let outside = TempDir::new("browser-upload-outside");
        let secret = outside.path().join("secret.txt");
        std::fs::write(&secret, b"outside").unwrap();
        let err = tool.validate_input(&json!({"action": "upload_file", "index": 0, "file_paths": [secret.to_string_lossy()]}), &ctx).unwrap_err();
        assert!(err.contains("escapes the working directory"), "{err}");

        // Sensitive filenames / directories are refused.
        let env_file = dir.path().join(".env");
        std::fs::write(&env_file, b"TOKEN=1").unwrap();
        let err = tool.validate_input(&json!({"action": "upload_file", "index": 0, "file_paths": [env_file.to_string_lossy()]}), &ctx).unwrap_err();
        assert!(err.contains("sensitive"), "{err}");
        let ssh_dir = dir.path().join(".ssh");
        std::fs::create_dir_all(&ssh_dir).unwrap();
        let key = ssh_dir.join("id_rsa");
        std::fs::write(&key, b"key").unwrap();
        let err = tool.validate_input(&json!({"action": "upload_file", "index": 0, "file_paths": [key.to_string_lossy()]}), &ctx).unwrap_err();
        assert!(err.contains("sensitive"), "{err}");

        // Symlink inside cwd pointing outside is rejected after canonicalization.
        #[cfg(unix)]
        {
            let link = dir.path().join("link.txt");
            std::os::unix::fs::symlink(&secret, &link).unwrap();
            let err = tool.validate_input(&json!({"action": "upload_file", "index": 0, "file_paths": [link.to_string_lossy()]}), &ctx).unwrap_err();
            assert!(err.contains("escapes the working directory"), "{err}");
        }
    }

    #[test]
    fn validate_input_checks_required_fields_per_action() {
        let tool = BrowserTool::new();
        let dir = TempDir::new("browser-validate");
        let ctx = dir.ctx();
        let check = |v: Value| tool.validate_input(&v, &ctx);

        assert!(check(json!({})).is_err());
        assert!(check(json!({"action": "bogus"})).is_err());
        assert!(check(json!({"action": "navigate"})).is_err());
        assert!(check(json!({"action": "navigate", "url": "   "})).is_err());
        assert!(check(json!({"action": "navigate", "url": "https://example.com"})).is_ok());

        assert!(check(json!({"action": "click"})).is_err());
        assert!(check(json!({"action": "click", "index": -1})).is_err());
        assert!(check(json!({"action": "click", "index": 1.5})).is_err());
        assert!(check(json!({"action": "click", "index": 0})).is_ok());
        assert!(check(json!({"action": "switch_tab", "index": "2"})).is_err());
        assert!(check(json!({"action": "switch_tab", "index": 2})).is_ok());

        // type requires text OR secret.
        assert!(check(json!({"action": "type", "index": 1})).is_err());
        assert!(check(json!({"action": "type", "index": 1, "text": 42})).is_err());
        assert!(check(json!({"action": "type", "index": 1, "text": "hi"})).is_ok());
        assert!(check(json!({"action": "type", "index": 1, "secret": "PASSWORD"})).is_ok());
        assert!(check(json!({"action": "type", "index": 1, "secret": "  "})).is_err());
        assert!(check(json!({"action": "type", "index": 1, "text": "hi", "submit": "yes"})).is_err());

        assert!(check(json!({"action": "scroll", "direction": "sideways"})).is_err());
        assert!(check(json!({"action": "scroll"})).is_ok());
        assert!(check(json!({"action": "back"})).is_ok());
        assert!(check(json!({"action": "forward"})).is_ok());
        assert!(check(json!({"action": "wait", "seconds": -1})).is_err());
        assert!(check(json!({"action": "wait", "seconds": 1.5})).is_ok());
        assert!(check(json!({"action": "get_state"})).is_ok());
        assert!(check(json!({"action": "screenshot", "full_page": true})).is_ok());
        assert!(check(json!({"action": "tabs"})).is_ok());

        // E3 new actions.
        assert!(check(json!({"action": "new_tab"})).is_ok());
        assert!(check(json!({"action": "new_tab", "url": "https://a.test"})).is_ok());
        assert!(check(json!({"action": "close_tab"})).is_ok());
        assert!(check(json!({"action": "close_tab", "tab_index": 0})).is_ok());
        assert!(check(json!({"action": "close_tab", "tab_index": -1})).is_err());
        // share_tab requires tab_handle + share_with; browser_session charset rejects `:`.
        assert!(check(json!({"action": "share_tab", "tab_handle": "t1", "share_with": "agent-b"})).is_ok());
        assert!(check(json!({"action": "share_tab", "tab_handle": "t1", "share_with": ["a", "b"]})).is_ok());
        assert!(check(json!({"action": "share_tab", "tab_handle": "t1"})).is_err());
        assert!(check(json!({"action": "share_tab", "share_with": "a"})).is_err());
        assert!(check(json!({"action": "share_tab", "tab_handle": "t1", "share_with": ""})).is_err());
        assert!(check(json!({"action": "share_tab", "tab_handle": "t1", "share_with": []})).is_err());
        assert!(check(json!({"action": "get_state", "browser_session": "tab2"})).is_ok());
        assert!(check(json!({"action": "get_state", "browser_session": "A:B"})).is_err());
        assert!(check(json!({"action": "get_state", "browser_session": "bad session"})).is_err());
        assert!(check(json!({"action": "get_state", "browser_session": 5})).is_err());
        assert!(check(json!({"action": "select_option", "index": 3, "values": ["a"]})).is_ok());
        assert!(check(json!({"action": "select_option", "index": 3, "value": "b"})).is_ok());
        assert!(check(json!({"action": "select_option", "index": 3})).is_err());
        assert!(check(json!({"action": "select_option", "values": ["a"]})).is_err());
        assert!(check(json!({"action": "hover", "index": 2})).is_ok());
        assert!(check(json!({"action": "hover", "x": 10, "y": 20})).is_ok());
        assert!(check(json!({"action": "hover", "x": 10})).is_err());
        assert!(check(json!({"action": "press_key", "key": "Escape"})).is_ok());
        assert!(check(json!({"action": "press_key", "key": ""})).is_err());
        assert!(check(json!({"action": "upload_file", "index": 2})).is_err());
        assert!(check(json!({"action": "upload_file", "index": 2, "file_paths": []})).is_err());
        assert!(check(json!({"action": "upload_file", "index": 2, "file_paths": ["/nonexistent/file.txt"]})).is_err());
        // Real file exists -> passes existence check.
        let fpath = dir.path().join("upload.txt");
        std::fs::write(&fpath, b"hello").unwrap();
        assert!(check(json!({"action": "upload_file", "index": 2, "file_paths": [fpath.to_string_lossy()]})).is_ok());

        assert!(check(json!({"action": "evaluate_js", "script": "1+1"})).is_ok());
        assert!(check(json!({"action": "evaluate_js"})).is_err());
        assert!(check(json!({"action": "extract", "selector": "h1"})).is_ok());
        assert!(check(json!({"action": "extract"})).is_err());
        assert!(check(json!({"action": "download", "url": "https://a.test/f.zip"})).is_ok());
        assert!(check(json!({"action": "download", "index": 3})).is_ok());
        assert!(check(json!({"action": "download"})).is_err());
        assert!(check(json!({"action": "click_xy", "x": 10, "y": 20})).is_ok());
        assert!(check(json!({"action": "click_xy", "x": 10})).is_err());
        // find_elements requires non-empty text or tag; limit must be a non-negative integer.
        assert!(check(json!({"action": "find_elements"})).is_err());
        assert!(check(json!({"action": "find_elements", "text": "  "})).is_err());
        assert!(check(json!({"action": "find_elements", "tag": "  "})).is_err());
        assert!(check(json!({"action": "find_elements", "text": 42})).is_err());
        assert!(check(json!({"action": "find_elements", "tag": 7})).is_err());
        assert!(check(json!({"action": "find_elements", "text": "docs"})).is_ok());
        assert!(check(json!({"action": "find_elements", "tag": "a"})).is_ok());
        assert!(check(json!({"action": "find_elements", "text": "docs", "tag": "a", "limit": 10})).is_ok());
        assert!(check(json!({"action": "find_elements", "text": "docs", "limit": -1})).is_err());
        assert!(check(json!({"action": "find_elements", "text": "docs", "limit": "10"})).is_err());
    }

    #[test]
    fn browser_description_and_sitemap_url_extraction() {
        assert!(BROWSER_DESCRIPTION.contains("site_map"));
        assert!(BROWSER_DESCRIPTION.contains("discovering hidden API/URL paths"));
        assert!(BROWSER_DESCRIPTION.contains("find_elements"));
        assert_eq!(
            sitemap_target_url(&json!({"url": "https://a.test/x"}), &json!({}), "ignored"),
            Some("https://a.test/x".to_string())
        );
        assert_eq!(
            sitemap_target_url(&json!({}), &json!({}), "Navigated to https://b.test/p?x=1). Done"),
            Some("https://b.test/p?x=1".to_string())
        );
        assert_eq!(first_http_url_in_text("no url here"), None);
    }

    #[tokio::test]
    async fn navigate_click_get_state_format_and_traffic_capture() {
        let fake = FakeSidecar::new("tool-nav");
        let manager = fake.manager();
        let tool = BrowserTool::with_manager(manager.clone());
        let (_dir, ctx) = test_ctx();

        let nav = tool
            .call(json!({"action": "navigate", "url": "http://127.0.0.1:9999/index.html"}), &ctx)
            .await
            .unwrap();
        assert!(!nav.is_error, "{}", nav.content);
        assert!(nav.content.contains("Action navigate: Navigated to http://127.0.0.1:9999/index.html"), "{}", nav.content);
        assert!(nav.content.contains("url: http://127.0.0.1:9999/index.html"), "{}", nav.content);
        assert!(nav.content.contains("screenshot_url") == false, "include_screenshot defaults false for navigate");
        assert!(nav.images.is_empty());

        let status = manager.status();
        assert!(status.running);
        assert_eq!(status.url.as_deref(), Some("http://127.0.0.1:9999/index.html"));

        let click = tool.call(json!({"action": "click", "index": 0}), &ctx).await.unwrap();
        assert!(!click.is_error);
        let gs = tool.call(json!({"action": "get_state"}), &ctx).await.unwrap();
        assert!(gs.content.contains("Action get_state:") && gs.content.contains("tabs ("));

        let bad_click = tool.call(json!({"action": "click", "index": 9999}), &ctx).await.unwrap();
        assert!(bad_click.is_error && bad_click.content.contains("9999 not found"));

        let invalid = tool.call(json!({"action": "navigate"}), &ctx).await.unwrap();
        assert!(invalid.is_error && invalid.content.contains("`url` is required"));

        manager.shutdown().await;
    }

    #[tokio::test]
    async fn screenshot_emits_screenshot_url_and_inline_image_by_default() {
        let fake = FakeSidecar::new("tool-shot");
        let manager = fake.manager();
        let shot_dir = manager.screenshot_dir().to_path_buf();
        let tool = BrowserTool::with_manager(manager.clone());
        let (_dir, ctx) = test_ctx();

        // screenshot defaults include_screenshot=true -> text line + 1 ToolImage PNG.
        let res = tool.call(json!({"action": "screenshot"}), &ctx).await.unwrap();
        assert!(!res.is_error, "{}", res.content);
        assert!(res.content.contains("screenshot_url: /api/tool-files/browser/shot-1.png"), "{}", res.content);
        assert_eq!(res.images.len(), 1, "screenshot action attaches image block by default");
        assert_eq!(res.images[0].media_type, "image/png");
        assert!(!res.images[0].data_base64.is_empty());
        let decoded = crate::traffic::base64_decode(&res.images[0].data_base64).unwrap();
        assert!(decoded.starts_with(b"\x89PNG"), "decoded image is PNG bytes");

        // navigate with include_screenshot=true also attaches image and screenshot_url.
        let nav = tool.call(json!({"action": "navigate", "url": "http://example.test/", "include_screenshot": true}), &ctx).await.unwrap();
        assert!(!nav.is_error);
        assert_eq!(nav.images.len(), 1);
        assert!(nav.content.contains("screenshot_url: /api/tool-files/browser/"));

        // Explicit include_screenshot=false on screenshot suppresses image but keeps text.
        let shot_no_img = tool.call(json!({"action": "screenshot", "include_screenshot": false}), &ctx).await.unwrap();
        assert!(!shot_no_img.is_error);
        assert!(shot_no_img.images.is_empty());
        assert!(shot_no_img.content.contains("screenshot_url:"));

        let start_params: Value = serde_json::from_str(
            &std::fs::read_to_string(shot_dir.join("start_params.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(start_params["capture_traffic"], true);
        assert_eq!(start_params["headless"], true);
        assert_eq!(start_params["screenshot_dir"].as_str().unwrap(), shot_dir.to_string_lossy());
        manager.shutdown().await;
    }

    #[tokio::test]
    async fn secret_type_and_new_actions_via_fake_sidecar() {
        let fake = FakeSidecar::new("tool-e3-actions");
        let mut cfg = fake.config();
        cfg.sensitive_data.insert("API_TOKEN".to_string(), "super-secret-value-xyz".to_string());
        let manager = Arc::new(BrowserManager::new(cfg.clone()));
        let tool = BrowserTool::with_manager(manager.clone());
        let (dir, ctx) = test_ctx();

        // secret type: params must contain `secret` and NOT `text` (verified via fake response + start secret keys).
        let t = tool.call(json!({"action": "type", "index": 1, "secret": "API_TOKEN", "submit": true}), &ctx).await.unwrap();
        assert!(!t.is_error, "{}", t.content);
        assert!(t.content.contains("Typed secret [API_TOKEN]"), "{}", t.content);
        assert!(!t.content.contains("super-secret-value-xyz"), "secret value never echoed");

        // Unknown secret name -> sidecar error -> tool error.
        let bad = tool.call(json!({"action": "type", "index": 1, "secret": "MISSING"}), &ctx).await.unwrap();
        assert!(bad.is_error && bad.content.contains("unknown secret name"));

        for (input, needle) in [
            (json!({"action": "new_tab", "url": "http://example.test/new"}), "Opened new tab"),
            (json!({"action": "close_tab", "tab_index": 1}), "Closed tab"),
            (json!({"action": "select_option", "index": 4, "value": "opt1"}), "Selected opt1 in 4"),
            (json!({"action": "hover", "x": 12, "y": 34}), "Hovered"),
            (json!({"action": "press_key", "key": "Escape"}), "Pressed key Escape"),
            (json!({"action": "evaluate_js", "script": "return 6*7"}), "value"),
            (json!({"action": "extract", "selector": "h1"}), "extracted"),
            (json!({"action": "download", "url": "http://example.test/f"}), "Downloaded"),
            (json!({"action": "click_xy", "x": 100, "y": 200}), "Clicked at (100"),
        ] {
            let r = tool.call(input, &ctx).await.unwrap();
            assert!(!r.is_error, "{needle}: {}", r.content);
            assert!(r.content.contains(needle), "expected `{needle}` in {}", r.content);
        }

        let upload_file = dir.path().join("up.txt");
        std::fs::write(&upload_file, b"data").unwrap();
        let up = tool
            .call(json!({"action": "upload_file", "index": 3, "file_paths": [upload_file.to_string_lossy()]}), &ctx)
            .await
            .unwrap();
        assert!(!up.is_error, "{}", up.content);
        assert!(up.content.contains("Uploaded 1 file(s)"));

        // share_tab forwards normalized share_with list + tab_handle.
        let shared = tool
            .call(json!({"action": "share_tab", "tab_handle": "shared-1", "share_with": ["agent-b", "agent-c"]}), &ctx)
            .await
            .unwrap();
        assert!(!shared.is_error, "{}", shared.content);
        let log = std::fs::read_to_string(manager.screenshot_dir().join("rpc_log.jsonl")).unwrap();
        let last_share = log
            .lines()
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .filter(|v| v["params"]["action"] == "share_tab")
            .last()
            .expect("share_tab RPC logged");
        assert_eq!(last_share["params"]["tab_handle"], "shared-1");
        assert_eq!(last_share["params"]["share_with"], json!(["agent-b", "agent-c"]));

        manager.shutdown().await;
    }

    #[tokio::test]
    async fn navigate_forwards_whatwg_canonical_url_to_sidecar() {
        let fake = FakeSidecar::new("tool-canon-url");
        let mut cfg = fake.config();
        cfg.policy.block_private = false;
        let manager = Arc::new(BrowserManager::new(cfg));
        let tool = BrowserTool::with_manager(manager.clone());
        let (_dir, ctx) = test_ctx();

        // Backslash is normalized by WHATWG parsing; host stays 127.0.0.1 and canonical URL
        // (not the raw input) reaches the sidecar.
        let res = tool
            .call(json!({"action": "navigate", "url": "HTTP://127.0.0.1:9999\\foo"}), &ctx)
            .await
            .unwrap();
        assert!(!res.is_error, "{}", res.content);
        let log = std::fs::read_to_string(manager.screenshot_dir().join("rpc_log.jsonl")).unwrap();
        let nav = log
            .lines()
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .find(|v| v["params"]["action"] == "navigate")
            .expect("navigate RPC logged");
        let sent = nav["params"]["url"].as_str().unwrap();
        assert!(!sent.contains('\\'), "canonical URL must not contain backslash: {sent}");
        assert!(sent.starts_with("http://127.0.0.1:9999/"), "{sent}");

        // Raw backslash SSRF attempts (metadata always blocked) are rejected before sidecar.
        let r = tool
            .call(json!({"action": "navigate", "url": "http://169.254.169.254\\@evil.com/"}), &ctx)
            .await
            .unwrap();
        assert!(r.is_error && r.content.contains("blocked by policy"), "{}", r.content);

        manager.shutdown().await;
    }

    #[tokio::test]
    async fn url_policy_blocks_ssrf_and_metadata_before_sidecar() {
        let fake = FakeSidecar::new("tool-ssrf");
        let mut cfg = fake.config();
        cfg.policy.block_private = true; // enable SSRF blocking
        let manager = Arc::new(BrowserManager::new(cfg));
        let tool = BrowserTool::with_manager(manager.clone());
        let (_d, ctx) = test_ctx();

        for u in ["http://169.254.169.254/latest/meta-data/", "http://10.1.2.3/", "http://127.0.0.1:8080/", "file:///etc/passwd"] {
            let r = tool.call(json!({"action": "navigate", "url": u}), &ctx).await.unwrap();
            assert!(r.is_error, "{u} should be blocked: {}", r.content);
            assert!(r.content.contains("blocked by policy"), "{u}: {}", r.content);
        }
        // Metadata blocked even when block_private=false.
        let mut cfg2 = fake.config();
        cfg2.policy.block_private = false;
        let m2 = Arc::new(BrowserManager::new(cfg2));
        let t2 = BrowserTool::with_manager(m2.clone());
        let r2 = t2.call(json!({"action": "navigate", "url": "http://169.254.169.254/"}), &ctx).await.unwrap();
        assert!(r2.is_error && r2.content.contains("blocked by policy"));
        m2.shutdown().await;

        manager.shutdown().await;
    }

    #[tokio::test]
    async fn missing_python_returns_setup_instructions_and_sidecar_error_maps_to_tool_error() {
        let mut cfg = crate::browser::BrowserManagerConfig {
            launch_argv: None,
            python_bin: Some(std::path::PathBuf::from("/nonexistent/oxsy-python-xyz/bin/python")),
            ..Default::default()
        };
        cfg.screenshot_dir = std::env::temp_dir().join(format!("oxsy-missing-py-{}", uuid::Uuid::new_v4()));
        let manager = Arc::new(BrowserManager::new(cfg));
        let tool = BrowserTool::with_manager(manager.clone());
        let (_dir, ctx) = test_ctx();

        let status = manager.status();
        assert!(!status.available && !status.running);

        let res = tool.call(json!({"action": "get_state"}), &ctx).await.unwrap();
        assert!(res.is_error);
        assert!(res.content.contains("uv sync"), "{}", res.content);
        assert!(!manager.status().running);

        let fake = FakeSidecar::new("tool-err");
        let m2 = fake.manager();
        let t2 = BrowserTool::with_manager(m2.clone());
        let err = m2.request("unknown_method", json!({}), None).await.unwrap_err();
        assert_eq!(err, BrowserError::Rpc("unknown method unknown_method".into()));
        t2.call(json!({"action": "navigate", "url": "http://example.test"}), &ctx).await.unwrap();
        let err_res = t2.call(json!({"action": "click", "index": 12345}), &ctx).await.unwrap();
        assert!(err_res.is_error && err_res.content.contains("not found"));
        m2.shutdown().await;
    }

    #[test]
    fn large_state_text_capped_and_screenshot_url_preserved() {
        let big = "x".repeat(50_000);
        let res = json!({
            "ok": true, "message": "ok", "url": "http://example.test", "title": "T",
            "screenshot_path": "C:\\shots\\my-shot.png", "state_text": big,
        });
        let formatted = format_action_result("screenshot", &res);
        assert!(formatted.contains("screenshot_url: /api/tool-files/browser/my-shot.png"));
        assert!(formatted.chars().count() < 22_000);
    }

    #[test]
    fn find_elements_request_and_formatted_results() {
        let (method, params) = build_sidecar_request(
            "find_elements",
            &json!({"action": "find_elements", "text": "  Docs ", "tag": " A ", "limit": 5}),
            Path::new("."),
        );
        assert_eq!(method, "act");
        assert_eq!(params["action"], "find_elements");
        assert_eq!(params["text"], "Docs");
        assert_eq!(params["tag"], "A");
        assert_eq!(params["limit"], 5);

        let (_, tag_only) = build_sidecar_request(
            "find_elements",
            &json!({"action": "find_elements", "tag": "button"}),
            Path::new("."),
        );
        assert_eq!(tag_only["action"], "find_elements");
        assert_eq!(tag_only["tag"], "button");
        assert!(tag_only.get("text").is_none());
        assert!(tag_only.get("limit").is_none());

        let res = json!({
            "ok": true,
            "message": "Found 5 matching element(s) (showing 2; narrow text/tag or raise limit up to 50)",
            "url": "https://example.test/list",
            "title": "Listing",
            "elements": [
                {"index": 12, "tag": "a", "text": "Docs", "attributes": {"href": "/docs", "id": "docs-link"}},
                {"index": 18, "tag": "a", "text": "Sign in\nnow", "attributes": {"class": "noisy"}}
            ],
            "total_matches": 5,
            "truncated": true
        });
        let formatted = format_action_result("find_elements", &res);
        assert!(formatted.contains("Action find_elements: Found 5 matching element(s)"), "{}", formatted);
        assert!(formatted.contains("url: https://example.test/list"), "{}", formatted);
        assert!(formatted.contains("  [12] <a> \"Docs\" href=/docs id=docs-link"), "{}", formatted);
        assert!(formatted.contains("  [18] <a> \"Sign in now\""), "{}", formatted);
        assert!(!formatted.contains("class=noisy"), "{}", formatted);
        assert!(formatted.contains("showing 2 of 5 matches"), "{}", formatted);
        assert!(formatted.contains("raise `limit` up to 50"), "{}", formatted);
    }

    #[tokio::test]
    async fn scope_gate_blocks_out_of_scope_navigate_new_tab_and_download() {
        use crate::scope::ScopePolicy;
        use crate::tools::contract::tool_ctx_with_test_scope;

        let fake = FakeSidecar::new("tool-scope");
        let manager = fake.manager();
        let tool = BrowserTool::with_manager(manager.clone());
        let (_dir, ctx) = test_ctx();
        let ctx = tool_ctx_with_test_scope(
            ctx,
            ScopePolicy {
                domains: vec!["127.0.0.1".into()],
                ports: vec![9999],
                ..ScopePolicy::default()
            },
        );

        let denied = tool
            .call(json!({"action": "navigate", "url": "https://evil.example/"}), &ctx)
            .await
            .unwrap();
        assert!(denied.is_error, "{}", denied.content);
        assert!(denied.content.contains("out of scope: host `evil.example`"), "{}", denied.content);
        assert_eq!(denied.summary.as_deref(), Some("browser: out of scope"));

        let denied_port = tool
            .call(json!({"action": "navigate", "url": "http://127.0.0.1:8888/"}), &ctx)
            .await
            .unwrap();
        assert!(denied_port.is_error, "{}", denied_port.content);
        assert!(denied_port.content.contains("port 8888"), "{}", denied_port.content);

        let denied_tab = tool
            .call(json!({"action": "new_tab", "url": "https://evil.example/x"}), &ctx)
            .await
            .unwrap();
        assert!(denied_tab.is_error && denied_tab.content.contains("out of scope"), "{}", denied_tab.content);

        let denied_dl = tool
            .call(json!({"action": "download", "url": "https://evil.example/f.zip"}), &ctx)
            .await
            .unwrap();
        assert!(denied_dl.is_error && denied_dl.content.contains("out of scope"), "{}", denied_dl.content);

        // In-scope navigate still reaches the sidecar.
        let ok = tool
            .call(json!({"action": "navigate", "url": "http://127.0.0.1:9999/index.html"}), &ctx)
            .await
            .unwrap();
        assert!(!ok.is_error, "{}", ok.content);
        manager.shutdown().await;
    }

    #[tokio::test]
    async fn scope_forwarded_to_sidecar_and_result_urls_rechecked_after_subnavigation() {
        use crate::scope::ScopePolicy;
        use crate::tools::contract::tool_ctx_with_test_scope;

        let fake = FakeSidecar::new("tool-scope-echo");
        let manager = fake.manager();
        let tool = BrowserTool::with_manager(manager.clone());
        let (_dir, ctx) = test_ctx();
        let scope = ScopePolicy {
            domains: vec!["127.0.0.1".into()],
            ports: vec![9999],
            ..ScopePolicy::default()
        };
        let ctx = tool_ctx_with_test_scope(ctx, scope.clone());

        // In-scope navigate succeeds and the ScopePolicy is serialized into sidecar start.
        let ok = tool
            .call(json!({"action": "navigate", "url": "http://127.0.0.1:9999/index.html"}), &ctx)
            .await
            .unwrap();
        assert!(!ok.is_error, "{}", ok.content);
        let start_params: Value = serde_json::from_str(
            &std::fs::read_to_string(manager.screenshot_dir().join("start_params.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(start_params["scope"]["domains"], json!(["127.0.0.1"]));
        assert_eq!(start_params["scope"]["ports"], json!([9999]));
        assert_eq!(start_params["scope"]["allow_ip_direct"], json!(false));

        // In-page redirect/sub-navigation to an out-of-scope origin: the sidecar result echoes
        // the external URL -> Rust re-check rejects it with the unified wording.
        let redir = tool
            .call(json!({"action": "navigate", "url": "http://127.0.0.1:9999/redirect-out"}), &ctx)
            .await
            .unwrap();
        assert!(redir.is_error, "{}", redir.content);
        assert!(redir.content.contains("out of scope: host `evil.example`"), "{}", redir.content);
        assert_eq!(redir.summary.as_deref(), Some("browser: out of scope"));
        assert!(!redir.content.contains("state_text"), "out-of-scope result must not be echoed");

        // `get_state` on the now out-of-scope page is rejected too (no external content echo).
        let gs = tool.call(json!({"action": "get_state"}), &ctx).await.unwrap();
        assert!(gs.is_error && gs.content.contains("out of scope: host `evil.example`"), "{}", gs.content);

        // Click-driven sub-navigation out of scope.
        let nav = tool
            .call(json!({"action": "navigate", "url": "http://127.0.0.1:9999/trigger-click"}), &ctx)
            .await
            .unwrap();
        assert!(!nav.is_error, "{}", nav.content);
        let click = tool.call(json!({"action": "click", "index": 0}), &ctx).await.unwrap();
        assert!(click.is_error && click.content.contains("out of scope: host `evil.example`"), "{}", click.content);

        // A new tab whose tab list includes an out-of-scope URL is rejected as well.
        let nt = tool
            .call(json!({"action": "new_tab", "url": "http://127.0.0.1:9999/new/spawn-oos-tab"}), &ctx)
            .await
            .unwrap();
        assert!(nt.is_error && nt.content.contains("out of scope: host `evil.example`"), "{}", nt.content);
        manager.shutdown().await;
    }

    #[tokio::test]
    async fn scope_change_after_start_pushes_set_policy_to_sidecar() {
        use crate::scope::ScopePolicy;

        let fake = FakeSidecar::new("tool-scope-update");
        let manager = fake.manager();
        let tool = BrowserTool::with_manager(manager.clone());
        let (_dir, ctx) = test_ctx();

        // Started without scope.
        let r = tool.call(json!({"action": "get_state"}), &ctx).await.unwrap();
        assert!(!r.is_error, "{}", r.content);
        let start_params: Value = serde_json::from_str(
            &std::fs::read_to_string(manager.screenshot_dir().join("start_params.json")).unwrap(),
        )
        .unwrap();
        assert!(start_params["scope"].is_null(), "scope disabled keeps legacy behaviour: {start_params}");

        // A later call in a scoped context pushes the scope via `set_policy` before running.
        let scoped_ctx = crate::tools::contract::tool_ctx_with_test_scope(
            ctx,
            ScopePolicy { domains: vec!["127.0.0.1".into()], ..ScopePolicy::default() },
        );
        let r = tool
            .call(json!({"action": "navigate", "url": "http://127.0.0.1:9999/ok"}), &scoped_ctx)
            .await
            .unwrap();
        assert!(!r.is_error, "{}", r.content);
        let log = std::fs::read_to_string(manager.screenshot_dir().join("rpc_log.jsonl")).unwrap();
        let set_policy = log
            .lines()
            .filter_map(|line| serde_json::from_str::<Value>(line).ok())
            .find(|v| v["method"] == "set_policy")
            .expect("set_policy RPC sent when scope changes");
        assert_eq!(set_policy["params"]["scope"]["domains"], json!(["127.0.0.1"]));
        manager.shutdown().await;
    }

    #[test]
    fn src_mode_marks_browser_write_actions_ask_and_cannot_bypass_permissions() {
        use crate::engagement::EngagementMode;
        use crate::permissions::{DenyPrompter, PermissionChecker, PermissionEvaluation, PermissionMode, PermissionSettings};
        use crate::tools::contract::tool_ctx_with_test_engagement_mode;

        let tool = BrowserTool::new();
        let (_dir, ctx) = test_ctx();
        let src_ctx = tool_ctx_with_test_engagement_mode(ctx, EngagementMode::Src);

        for action in ["click", "click_xy", "type", "select_option", "press_key", "upload_file", "evaluate_js"] {
            let input = match action {
                "click" | "press_key" | "upload_file" | "select_option" | "evaluate_js" | "type" => {
                    json!({"action": action, "index": 1, "text": "x", "submit": false, "key": "Enter",
                           "values": ["a"], "file_paths": ["a.txt"], "script": "1", "x": 1.0, "y": 2.0})
                }
                _ => json!({"action": action, "x": 1.0, "y": 2.0}),
            };
            let decision = tool.check_permissions(&input, &src_ctx);
            assert!(
                matches!(&decision, PermissionDecision::Ask(reason) if reason.contains("SRC mode")),
                "{action}: {decision:?}"
            );
            // Even bypassPermissions + explicit allow rule must go through Ask in SRC mode.
            let checker = PermissionChecker::new(
                PermissionMode::BypassPermissions,
                &PermissionSettings {
                    allow: vec!["browser".into()],
                    ask: vec![],
                    deny: vec![],
                },
            );
            match checker.evaluate_request(&tool, &input, &src_ctx) {
                PermissionEvaluation::Ask(request) => {
                    assert!(request.reason.contains("SRC mode"), "{action}: {}", request.reason);
                }
                other => panic!("{action}: SRC red line bypassed: {other:?}"),
            }
            // A non-interactive prompter denies instead of silently allowing.
            assert!(matches!(
                checker.evaluate(&tool, &input, &src_ctx, &DenyPrompter),
                PermissionDecision::Deny(_)
            ));
        }
        for action in ["get_state", "tabs", "navigate", "screenshot", "extract"] {
            let input = match action {
                "navigate" => json!({"action": "navigate", "url": "http://127.0.0.1:9999/"}),
                "extract" => json!({"action": "extract", "selector": "h1"}),
                _ => json!({"action": action}),
            };
            assert_eq!(
                tool.check_permissions(&input, &src_ctx),
                PermissionDecision::Allow,
                "{action} must stay allowed in SRC mode"
            );
        }
    }

    #[tokio::test]
    async fn scope_is_checked_before_url_policy_dns_resolution() {
        let fake = FakeSidecar::new("tool-scope-order");
        let manager = fake.manager();
        let tool = BrowserTool::with_manager(manager.clone());
        let (_dir, ctx) = test_ctx();
        let scope = crate::scope::ScopePolicy {
            domains: vec!["allowed.test".into()],
            ..crate::scope::ScopePolicy::default()
        };
        let ctx = crate::tools::contract::tool_ctx_with_test_scope(ctx, scope);
        // A metadata IP would also be rejected by the URL policy; the scope check must run
        // first so the error is `out of scope` and no DNS/Policy work happens for it.
        let r = tool
            .call(
                json!({"action": "navigate", "url": "http://169.254.169.254/latest/meta-data/"}),
                &ctx,
            )
            .await
            .unwrap();
        assert!(r.is_error, "{}", r.content);
        assert!(r.content.contains("out of scope: host `169.254.169.254`"), "{}", r.content);
        assert_eq!(r.summary.as_deref(), Some("browser: out of scope"));
        manager.shutdown().await;
    }

    #[tokio::test]
    async fn cancel_flag_interrupts_inflight_browser_action_and_keeps_browser_alive() {
        let fake = FakeSidecar::new("tool-cancel-wait");
        let manager = fake.manager();
        let dir = TempDir::new("browser-tool-cancel");
        let flag = Arc::new(AtomicBool::new(false));
        let ctx = ctx_with_cancel_flag(&dir, Arc::clone(&flag));
        let handle = tokio::spawn({
            let tool = BrowserTool::with_manager(manager.clone());
            async move { tool.call(json!({"action": "wait", "seconds": 30}), &ctx).await }
        });
        wait_for_fake_rpc_log(&fake, "\"action\": \"wait\"").await;
        tokio::time::sleep(Duration::from_millis(120)).await;

        let started = Instant::now();
        flag.store(true, Ordering::SeqCst);
        let result = tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .expect("cancelled browser tool must return promptly")
            .unwrap()
            .unwrap();
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "cancelled browser action took {:?}",
            started.elapsed()
        );
        assert!(result.is_error, "{}", result.content);
        assert!(result.content.contains("操作已取消"), "{}", result.content);
        assert!(
            result.summary.as_deref().unwrap_or("").contains("操作已取消"),
            "{:?}",
            result.summary
        );

        let log = wait_for_fake_rpc_log(&fake, "\"method\": \"cancel\"").await;
        assert!(
            log.contains("\"request_id\""),
            "cancel RPC must target the in-flight request id: {log}"
        );
        assert!(manager.status().running, "browser sidecar must stay alive after cancellation");

        // Normal browser operations keep working after the cancelled action.
        let normal_ctx = ctx_with_cancel_flag(&dir, Arc::new(AtomicBool::new(false)));
        let tool = BrowserTool::with_manager(manager.clone());
        let tabs = tokio::time::timeout(
            Duration::from_secs(2),
            tool.call(json!({"action": "tabs"}), &normal_ctx),
        )
        .await
        .expect("normal browser action must not hang")
        .unwrap();
        assert!(!tabs.is_error, "{}", tabs.content);
        assert!(tabs.content.contains("tabs"), "{}", tabs.content);
        manager.shutdown().await;
    }

    #[tokio::test]
    async fn cancel_flag_while_waiting_for_sidecar_start_returns_immediately() {
        let fake = FakeSidecar::new("tool-cancel-start");
        let mut cfg = fake.config();
        cfg.extra_env.push((
            "OXSY_FAKE_START_DELAY_MS".to_string(),
            "8000".to_string(),
        ));
        let manager = Arc::new(BrowserManager::new(cfg));
        let dir = TempDir::new("browser-tool-cancel-start");
        let flag = Arc::new(AtomicBool::new(false));
        let ctx = ctx_with_cancel_flag(&dir, Arc::clone(&flag));
        let handle = tokio::spawn({
            let tool = BrowserTool::with_manager(manager.clone());
            async move { tool.call(json!({"action": "tabs"}), &ctx).await }
        });
        let start_params = fake.path().join("screenshots").join("start_params.json");
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while !start_params.exists() {
            assert!(
                tokio::time::Instant::now() < deadline,
                "fake sidecar start was never attempted"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        let started = Instant::now();
        flag.store(true, Ordering::SeqCst);
        let result = tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .expect("cancel while waiting for sidecar start must return promptly")
            .unwrap()
            .unwrap();
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "cancelled startup wait took {:?}",
            started.elapsed()
        );
        assert!(result.is_error, "{}", result.content);
        assert!(result.content.contains("操作已取消"), "{}", result.content);
        assert!(
            !manager.status().running,
            "aborted startup must not leave a running instance"
        );
        manager.shutdown().await;
    }
}
