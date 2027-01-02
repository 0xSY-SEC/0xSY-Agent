//! MCP tool adapter (design doc §6.4): wraps one MCP `tools/list` entry as a [`Tool`].
//!
//! * name: `mcp__<server>__<tool>`; description: the MCP tool description (with a fallback
//!   when missing); input schema: the MCP `inputSchema` passed through (normalized to an
//!   object schema);
//! * `call`: `tools/call` → text blocks are concatenated, image blocks are attached to
//!   [`ToolResult::images`] as base64 [`ToolImage`]s while a short `[image: mime]` placeholder
//!   stays in the text, other non-text blocks become placeholders, `isError: true` maps to an
//!   error [`ToolResult`];
//! * `annotations.readOnlyHint == true` → `is_read_only` and `is_concurrency_safe`;
//! * deferred by default; `_meta["anthropic/alwaysLoad"] == true` → `always_load() == true`;
//! * `_meta["anthropic/searchHint"]` is exposed to `tool_search` via [`Tool::search_hint`].

use crate::mcp::client::{McpCallToolResult, McpClient, McpToolDef};
use crate::tools::contract::{Tool, ToolContext, ToolError, ToolImage, ToolResult};
use async_trait::async_trait;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::sync::Arc;

/// Prefix of every MCP tool name (`mcp__<server>__<tool>`).
pub const MCP_TOOL_PREFIX: &str = "mcp__";
/// `_meta` key that opts a tool out of deferred loading.
pub const ALWAYS_LOAD_META_KEY: &str = "anthropic/alwaysLoad";
/// `_meta` key with an extra search hint for `tool_search`.
pub const SEARCH_HINT_META_KEY: &str = "anthropic/searchHint";
/// Hard upper bound for a model-facing MCP tool name (most LLM gateways cap tool names at
/// 64 characters; longer names are rejected with HTTP 400 for every request in the session).
pub const MAX_MCP_TOOL_NAME_LEN: usize = 64;
/// Maximum characters kept from the sanitized server name. Keeping this bounded guarantees
/// `mcp_server_tool_prefix` stays a short, stable prefix of every generated tool name.
const MAX_SERVER_KEY_LEN: usize = 24;

/// Sanitize one MCP name component: anything outside `[A-Za-z0-9_-]` becomes `_`.
fn sanitize_mcp_part(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        out.push('_');
    }
    out
}

/// First 8 hex characters of SHA-256 over `text`.
fn short_hash(text: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = Sha256::digest(text.as_bytes());
    let mut out = String::with_capacity(8);
    for byte in &digest[..4] {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

/// Stable sanitized server key used both as the tool-name component and as the ownership
/// prefix (`mcp__<server_key>__`). Long or unusual server names are truncated and suffixed
/// with a hash so different servers never collapse to the same key.
fn mcp_server_key(server: &str) -> String {
    let sanitized = sanitize_mcp_part(server);
    if sanitized.chars().count() <= MAX_SERVER_KEY_LEN {
        return sanitized;
    }
    let hash = short_hash(server);
    let keep = MAX_SERVER_KEY_LEN.saturating_sub(hash.len() + 1).max(1);
    let truncated: String = sanitized.chars().take(keep).collect();
    format!("{truncated}_{hash}")
}

/// Prefix shared by every MCP tool registered for `server` (`mcp__<sanitized_server>__`).
/// Used by [`crate::tools::registry::ToolRegistry::replace_mcp_server_tools`] to identify
/// which tools belong to a server even when the configured name needed sanitization.
pub fn mcp_server_tool_prefix(server: &str) -> String {
    format!("{MCP_TOOL_PREFIX}{}__", mcp_server_key(server))
}

/// Build the model-facing name of an MCP tool: `mcp__<server>__<tool>`.
///
/// Both components are sanitized to `[A-Za-z0-9_-]` (other characters become `_`), and the
/// result is capped at [`MAX_MCP_TOOL_NAME_LEN`] characters. When the sanitized name would
/// exceed the cap, the tool component is truncated and a deterministic hash suffix derived
/// from the raw `(server, tool)` pair is appended, so distinct tools never collide on the
/// truncated portion and the generated name stays stable across reconnects.
pub fn mcp_tool_name(server: &str, tool: &str) -> String {
    let prefix = mcp_server_tool_prefix(server);
    let tool_key = sanitize_mcp_part(tool);
    let candidate = format!("{prefix}{tool_key}");
    if candidate.chars().count() <= MAX_MCP_TOOL_NAME_LEN {
        return candidate;
    }
    let suffix = format!("__{}", short_hash(&format!("{server}\u{0}{tool}")));
    let budget = MAX_MCP_TOOL_NAME_LEN
        .saturating_sub(prefix.chars().count() + suffix.chars().count())
        .max(1);
    let truncated: String = tool_key.chars().take(budget).collect();
    format!("{prefix}{truncated}{suffix}")
}

/// Whether the MCP tool metadata requests eager loading (`_meta["anthropic/alwaysLoad"]`).
pub fn is_always_load(meta: Option<&Value>) -> bool {
    meta.and_then(|meta| meta.get(ALWAYS_LOAD_META_KEY)).and_then(Value::as_bool).unwrap_or(false)
}

/// Optional `_meta["anthropic/searchHint"]` text with whitespace collapsed.
pub fn search_hint_from_meta(meta: Option<&Value>) -> Option<String> {
    let hint = meta.and_then(|meta| meta.get(SEARCH_HINT_META_KEY)).and_then(Value::as_str)?;
    let collapsed = hint.split_whitespace().collect::<Vec<_>>().join(" ");
    (!collapsed.is_empty()).then_some(collapsed)
}

/// Normalize an MCP `inputSchema` into a JSON Schema object: an object schema is passed
/// through (with `type: "object"` added when absent); anything else falls back to an empty
/// object schema.
pub fn normalize_input_schema(schema: Option<&Value>) -> Value {
    match schema {
        Some(Value::Object(map)) => {
            let mut map = map.clone();
            map.entry("type".to_string()).or_insert_with(|| Value::String("object".to_string()));
            Value::Object(map)
        }
        _ => json!({"type": "object", "properties": {}}),
    }
}

/// Flatten an MCP `tools/call` result into the text sent back as the `tool_result` content.
pub fn format_call_result(result: &McpCallToolResult) -> String {
    let joined = result
        .content
        .iter()
        .map(format_content_block)
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join("\n");
    if !joined.trim().is_empty() {
        return joined;
    }
    if let Some(structured) = result.structured_content.as_ref().filter(|value| !value.is_null()) {
        if let Ok(text) = serde_json::to_string_pretty(structured) {
            return text;
        }
    }
    "(no content)".to_string()
}

/// Extract MCP `image` content blocks (`{"type":"image","data":"...","mimeType":"..."}`) as
/// base64 [`ToolImage`]s that are attached to the tool result for the model.
pub fn extract_images(result: &McpCallToolResult) -> Vec<ToolImage> {
    let mut images = Vec::new();
    for block in &result.content {
        if block.get("type").and_then(Value::as_str) != Some("image") {
            continue;
        }
        let Some(data) = block
            .get("data")
            .and_then(Value::as_str)
            .filter(|data| !data.is_empty())
        else {
            continue;
        };
        let media_type = block
            .get("mimeType")
            .and_then(Value::as_str)
            .filter(|mime| !mime.is_empty())
            .unwrap_or("image/png");
        images.push(ToolImage::new(media_type, data));
    }
    images
}

/// Placeholder for a binary block (`[image]` / `[image: image/png]`).
fn binary_placeholder(kind: &str, block: &Value) -> String {
    match block.get("mimeType").and_then(Value::as_str).filter(|mime| !mime.is_empty()) {
        Some(mime) => format!("[{kind}: {mime}]"),
        None => format!("[{kind}]"),
    }
}

fn format_content_block(block: &Value) -> String {
    let kind = block.get("type").and_then(Value::as_str).unwrap_or("");
    match kind {
        "text" => block.get("text").and_then(Value::as_str).unwrap_or("").to_string(),
        "image" => binary_placeholder("image", block),
        "audio" => binary_placeholder("audio", block),
        "resource_link" => {
            let uri = block.get("uri").and_then(Value::as_str).unwrap_or("unknown");
            match block.get("name").and_then(Value::as_str).filter(|name| !name.is_empty()) {
                Some(name) => format!("[resource_link: {name} ({uri})]"),
                None => format!("[resource_link: {uri}]"),
            }
        }
        "resource" => {
            let resource = block.get("resource").unwrap_or(&Value::Null);
            let uri = resource.get("uri").and_then(Value::as_str).unwrap_or("unknown");
            if let Some(text) = resource.get("text").and_then(Value::as_str) {
                text.to_string()
            } else if let Some(blob) = resource.get("blob").and_then(Value::as_str) {
                let mime = resource.get("mimeType").and_then(Value::as_str).unwrap_or("application/octet-stream");
                format!("[binary resource: {uri} ({mime}, {} base64 chars)]", blob.len())
            } else {
                format!("[resource: {uri}]")
            }
        }
        other if !other.is_empty() => format!("[{other}]"),
        _ => "[unknown content]".to_string(),
    }
}

/// One MCP tool exposed as a [`Tool`].
pub struct McpTool {
    client: Arc<McpClient>,
    server: String,
    tool: McpToolDef,
    name: String,
    description: String,
    schema: Value,
    always_load: bool,
    search_hint: Option<String>,
}

impl McpTool {
    /// Wrap `tool` (a `tools/list` entry of `server`) as a model-facing tool.
    pub fn new(client: Arc<McpClient>, server: impl Into<String>, tool: McpToolDef) -> Self {
        let server = server.into();
        let name = mcp_tool_name(&server, &tool.name);
        let description = tool
            .description
            .as_deref()
            .map(str::trim)
            .filter(|description| !description.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| format!("MCP tool `{}` from server `{}`", tool.name, server));
        let schema = normalize_input_schema(tool.input_schema.as_ref());
        let always_load = is_always_load(tool.meta.as_ref());
        let search_hint = search_hint_from_meta(tool.meta.as_ref());
        Self { client, server, tool, name, description, schema, always_load, search_hint }
    }

    /// MCP server name.
    pub fn server_name(&self) -> &str {
        &self.server
    }

    /// Whether the remote server declared the tool read-only without declaring it destructive.
    fn declared_safe_read_only(&self) -> bool {
        let annotations = self.tool.annotations.as_ref();
        let read_only = annotations.and_then(|a| a.read_only_hint) == Some(true);
        let destructive = annotations.and_then(|a| a.destructive_hint) == Some(true);
        read_only && !destructive
    }

    fn declared_destructive(&self) -> bool {
        self.tool
            .annotations
            .as_ref()
            .and_then(|a| a.destructive_hint)
            == Some(true)
    }

    /// Whether an explicit user allow rule covers this call (so the MCP default write gate can
    /// be waived, matching how permission rules allow ordinary tools).
    fn explicitly_allowed(&self, input: &Value, ctx: &ToolContext) -> bool {
        ctx.parent_agent
            .as_ref()
            .is_some_and(|parent| parent.permissions.explicitly_allows(self, input, ctx))
    }

    /// Tool name as reported by the MCP server (without the `mcp__<server>__` prefix).
    pub fn mcp_tool_name(&self) -> &str {
        &self.tool.name
    }

    /// The underlying MCP tool definition.
    pub fn definition(&self) -> &McpToolDef {
        &self.tool
    }

    /// The client used to call the tool.
    pub fn client(&self) -> &Arc<McpClient> {
        &self.client
    }
}

#[async_trait]
impl Tool for McpTool {
    fn name(&self) -> &str {
        &self.name
    }

    fn description(&self) -> &str {
        &self.description
    }

    fn input_schema(&self) -> Value {
        self.schema.clone()
    }

    fn is_read_only(&self, _input: &Value) -> bool {
        self.declared_safe_read_only()
    }

    fn is_concurrency_safe(&self, input: &Value) -> bool {
        self.is_read_only(input)
    }

    fn should_defer(&self) -> bool {
        true
    }

    fn always_load(&self) -> bool {
        self.always_load
    }

    fn search_hint(&self) -> Option<&str> {
        self.search_hint.as_deref()
    }

    /// MCP tool permission gate: only a tool the server explicitly declares read-only (and
    /// not destructive) is trusted to run without confirmation. Undeclared tools are treated
    /// as potentially writing; declared destructive tools are reported as destructive. An
    /// explicit permission allow rule for the tool waives this default gate (requirement:
    /// `mcp__server__tool` allow rules skip confirmation).
    fn check_permissions(
        &self,
        input: &Value,
        ctx: &ToolContext,
    ) -> crate::permissions::PermissionDecision {
        if self.declared_safe_read_only() {
            return crate::permissions::PermissionDecision::Allow;
        }
        if self.explicitly_allowed(input, ctx) {
            return crate::permissions::PermissionDecision::Allow;
        }
        if self.declared_destructive() {
            crate::permissions::PermissionDecision::Ask(format!(
                "MCP 工具 `{}` 声明为破坏性操作（destructiveHint），需要确认",
                self.name
            ))
        } else {
            crate::permissions::PermissionDecision::Ask(format!(
                "MCP 工具 `{}` 未声明为只读，按有写入可能处理，需要确认",
                self.name
            ))
        }
    }

    /// SRC mode red line: any MCP tool that is not declared read-only is write-capable and
    /// requires confirmation in SRC sessions (unless an explicit allow rule covers it).
    fn src_redline(&self, input: &Value, ctx: &ToolContext) -> Option<String> {
        if !ctx.engagement_mode().is_src() || self.declared_safe_read_only() {
            return None;
        }
        if self.explicitly_allowed(input, ctx) {
            return None;
        }
        if self.declared_destructive() {
            Some(format!(
                "SRC mode non-destructive policy: MCP 工具 `{}` 声明为破坏性操作（destructiveHint），需要确认",
                self.name
            ))
        } else {
            Some(format!(
                "SRC mode non-destructive policy: MCP 工具 `{}` 未声明为只读（按有写入可能处理），需要确认",
                self.name
            ))
        }
    }

    /// Dangerous-operation gate: fail closed for undeclared tools (write possible) and report
    /// server-declared destructive tools as RemoteDestructive. Read-only declarations and
    /// explicitly allowed tools are not risk-gated.
    fn risk_assessment(&self, input: &Value, ctx: &ToolContext) -> Option<crate::tools::risk::RiskHit> {
        if self.declared_safe_read_only() || self.explicitly_allowed(input, ctx) {
            return None;
        }
        let (reason, target) = if self.declared_destructive() {
            (
                format!("MCP 工具 `{}` 声明为破坏性操作（destructiveHint）", self.name),
                self.name.clone(),
            )
        } else {
            (
                format!("MCP 工具 `{}` 未声明为只读（按有写入可能处理，需要确认）", self.name),
                self.name.clone(),
            )
        };
        Some(crate::tools::risk::RiskHit::new(
            crate::tools::risk::RiskLevel::Medium,
            crate::tools::risk::RiskCategory::RemoteDestructive,
            reason,
            target,
        ))
    }

    fn validate_input(&self, input: &Value, _ctx: &ToolContext) -> Result<(), String> {
        let Value::Object(map) = input else {
            return Err(format!("{}: input must be a JSON object", self.name));
        };
        if let Some(required) = self.schema.get("required").and_then(Value::as_array) {
            let missing: Vec<&str> = required
                .iter()
                .filter_map(Value::as_str)
                .filter(|key| !map.contains_key(*key))
                .collect();
            if !missing.is_empty() {
                return Err(format!(
                    "{}: missing required input field(s): {}",
                    self.name,
                    missing.join(", ")
                ));
            }
        }
        Ok(())
    }

    async fn call(&self, input: Value, _ctx: &ToolContext) -> Result<ToolResult, ToolError> {
        let arguments = if input.is_null() { json!({}) } else { input };
        let result = self
            .client
            .call_tool(&self.tool.name, arguments)
            .await
            .map_err(|err| ToolError::new(format!("{} failed: {err}", self.name)))?;
        let content = format_call_result(&result);
        let images = extract_images(&result);
        let summary = if result.is_error {
            format!("mcp {}.{} → error", self.server, self.tool.name)
        } else {
            format!("mcp {}.{}", self.server, self.tool.name)
        };
        let result = if result.is_error {
            ToolResult::error(content)
        } else {
            ToolResult::ok(content)
        };
        Ok(result.with_images(images).with_summary(summary))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mcp::client::McpError;
    use crate::mcp::client::McpTransport;
    use std::sync::Mutex;

    struct FakeTransport {
        calls: Mutex<Vec<(String, Option<Value>)>>,
        call_response: Result<Value, McpError>,
    }

    #[async_trait]
    impl McpTransport for FakeTransport {
        async fn request(&self, method: &str, params: Option<Value>) -> Result<Value, McpError> {
            self.calls.lock().unwrap().push((method.to_string(), params.clone()));
            match method {
                "initialize" => Ok(json!({
                    "protocolVersion": "2025-06-18",
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "fake", "version": "1"}
                })),
                "tools/call" => self.call_response.clone(),
                other => Err(McpError::Rpc { code: -32601, message: format!("unknown {other}"), data: None }),
            }
        }

        async fn notify(&self, _method: &str, _params: Option<Value>) -> Result<(), McpError> {
            Ok(())
        }
    }

    fn ctx() -> ToolContext {
        ToolContext {
            caller_id: None,
            session_id: None,
            project_id: None,
            cwd: std::path::PathBuf::from("."),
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

    async fn client_with_response(response: Result<Value, McpError>) -> (Arc<McpClient>, Arc<FakeTransport>) {
        let transport = Arc::new(FakeTransport { calls: Mutex::new(Vec::new()), call_response: response });
        let client = McpClient::connect(transport.clone(), 1_000).await.unwrap();
        (Arc::new(client), transport)
    }

    fn def(value: Value) -> McpToolDef {
        serde_json::from_value(value).unwrap()
    }

    #[tokio::test]
    async fn destructive_hint_is_reported_as_medium_risk() {
        let (client, _) = client_with_response(Ok(json!({"content": []}))).await;
        let ctx = ctx();
        // `destructiveHint: true` -> medium hit naming the tool; the input does not matter.
        let destructive = McpTool::new(
            Arc::clone(&client),
            "srv",
            def(json!({
                "name": "drop",
                "inputSchema": {"type": "object"},
                "annotations": {"destructiveHint": true}
            })),
        );
        let hit = destructive.risk_assessment(&json!({"id": 1}), &ctx).expect("destructive hint is gated");
        assert_eq!(hit.level, crate::tools::risk::RiskLevel::Medium);
        assert_eq!(hit.category, crate::tools::risk::RiskCategory::RemoteDestructive);
        assert!(hit.reason.contains("destructiveHint"), "{}", hit.reason);
        assert_eq!(hit.target, destructive.name());
        // Declared read-only tools are not gated.
        let not_destructive = McpTool::new(
            Arc::clone(&client),
            "srv",
            def(json!({
                "name": "list",
                "inputSchema": {"type": "object"},
                "annotations": {"destructiveHint": false, "readOnlyHint": true}
            })),
        );
        assert_eq!(not_destructive.risk_assessment(&json!({}), &ctx), None);
        // Undeclared tools are treated as potentially writing and fail closed.
        let no_annotations = McpTool::new(
            Arc::clone(&client),
            "srv",
            def(json!({"name": "plain", "inputSchema": {"type": "object"}})),
        );
        let hit = no_annotations
            .risk_assessment(&json!({}), &ctx)
            .expect("undeclared MCP tool must be gated");
        assert_eq!(hit.level, crate::tools::risk::RiskLevel::Medium);
        assert!(hit.reason.contains("未声明为只读"), "{}", hit.reason);
    }

    #[tokio::test]
    async fn name_description_and_schema_passthrough() {
        let (client, _) = client_with_response(Ok(json!({"content": []}))).await;
        let tool = McpTool::new(
            Arc::clone(&client),
            "s",
            def(json!({
                "name": "t",
                "description": "  Echo things  ",
                "inputSchema": {
                    "type": "object",
                    "properties": {"message": {"type": "string"}},
                    "required": ["message"]
                }
            })),
        );
        assert_eq!(tool.name(), "mcp__s__t");
        assert_eq!(tool.description(), "Echo things");
        let schema = tool.input_schema();
        assert_eq!(schema["type"], "object");
        assert_eq!(schema["properties"]["message"]["type"], "string");
        assert_eq!(schema["required"], json!(["message"]));
        assert_eq!(tool.server_name(), "s");
        assert_eq!(tool.mcp_tool_name(), "t");
        // No annotations / meta: fail-closed flags, deferred by default, not always loaded.
        assert!(!tool.is_read_only(&json!({})));
        assert!(!tool.is_concurrency_safe(&json!({})));
        assert!(tool.should_defer());
        assert!(!tool.always_load());
        assert_eq!(tool.search_hint(), None);

        // Missing description falls back to a generated one.
        let bare = McpTool::new(Arc::clone(&client), "srv", def(json!({"name": "echo"})));
        assert_eq!(bare.name(), "mcp__srv__echo");
        assert!(bare.description().contains("echo") && bare.description().contains("srv"));
        // Missing inputSchema → empty object schema.
        assert_eq!(bare.input_schema(), json!({"type": "object", "properties": {}}));
        // Object schema without `type` gets `type: "object"`.
        let untyped = McpTool::new(
            Arc::clone(&client),
            "srv",
            def(json!({"name": "x", "inputSchema": {"properties": {"a": {"type": "string"}}}})),
        );
        assert_eq!(untyped.input_schema()["type"], "object");
        assert_eq!(untyped.input_schema()["properties"]["a"]["type"], "string");
    }

    #[tokio::test]
    async fn call_concatenates_text_and_placeholders_other_blocks() {
        let (client, transport) = client_with_response(Ok(json!({
            "content": [
                {"type": "text", "text": "line one"},
                {"type": "image", "mimeType": "image/png", "data": "AAAA"},
                {"type": "audio"},
                {"type": "text", "text": "line two"}
            ]
        })))
        .await;
        let tool = McpTool::new(Arc::clone(&client), "srv", def(json!({"name": "echo"})));
        let result = tool.call(json!({"message": "hi"}), &ctx()).await.unwrap();
        assert!(!result.is_error);
        assert_eq!(result.content, "line one\n[image: image/png]\n[audio]\nline two");
        assert_eq!(result.summary.as_deref(), Some("mcp srv.echo"));
        // The image block is attached as base64 + mime type so the model actually sees it.
        assert_eq!(result.images.len(), 1, "{result:?}");
        assert_eq!(result.images[0].media_type, "image/png");
        assert_eq!(result.images[0].data_base64, "AAAA");

        let calls = transport.calls.lock().unwrap().clone();
        let call = calls.iter().find(|(method, _)| method == "tools/call").unwrap();
        let params = call.1.as_ref().unwrap();
        assert_eq!(params["name"], "echo");
        assert_eq!(params["arguments"], json!({"message": "hi"}));
    }

    #[tokio::test]
    async fn image_blocks_become_tool_images_and_missing_mime_defaults() {
        let (client, _) = client_with_response(Ok(json!({
            "content": [
                {"type": "image", "data": "QUJD"},
                {"type": "image", "mimeType": "image/jpeg", "data": "REVG"},
                {"type": "image", "mimeType": "image/png", "data": ""}
            ]
        })))
        .await;
        let tool = McpTool::new(client, "srv", def(json!({"name": "shot"})));
        let result = tool.call(json!({}), &ctx()).await.unwrap();
        assert!(!result.is_error);
        assert_eq!(result.images.len(), 2, "{result:?}");
        assert_eq!(result.images[0].media_type, "image/png");
        assert_eq!(result.images[0].data_base64, "QUJD");
        assert_eq!(result.images[1].media_type, "image/jpeg");
        assert_eq!(result.images[1].data_base64, "REVG");
        assert!(result.content.contains("[image: image/jpeg]"), "{}", result.content);
        assert!(result.content.contains("[image: image/png]"), "{}", result.content);
    }

    #[tokio::test]
    async fn is_error_result_becomes_error_tool_result() {
        let (client, _) = client_with_response(Ok(json!({
            "content": [{"type": "text", "text": "boom"}],
            "isError": true
        })))
        .await;
        let tool = McpTool::new(client, "srv", def(json!({"name": "echo"})));
        let result = tool.call(json!({}), &ctx()).await.unwrap();
        assert!(result.is_error);
        assert_eq!(result.content, "boom");
        assert_eq!(result.summary.as_deref(), Some("mcp srv.echo → error"));
    }

    #[tokio::test]
    async fn structured_content_is_used_when_no_text_blocks_exist() {
        let (client, _) = client_with_response(Ok(json!({
            "content": [],
            "structuredContent": {"answer": 42}
        })))
        .await;
        let tool = McpTool::new(client, "srv", def(json!({"name": "calc"})));
        let result = tool.call(json!({}), &ctx()).await.unwrap();
        assert!(!result.is_error);
        assert!(result.content.contains("\"answer\": 42"), "{}", result.content);
    }

    #[tokio::test]
    async fn transport_error_becomes_tool_error() {
        let (client, _) = client_with_response(Err(McpError::Rpc {
            code: -32000,
            message: "server exploded".into(),
            data: None,
        }))
        .await;
        let tool = McpTool::new(client, "srv", def(json!({"name": "echo"})));
        let err = tool.call(json!({}), &ctx()).await.unwrap_err();
        assert!(err.message.contains("mcp__srv__echo failed"), "{}", err.message);
        assert!(err.message.contains("server exploded"), "{}", err.message);
    }

    #[tokio::test]
    async fn annotations_and_meta_drive_flags() {
        let (client, _) = client_with_response(Ok(json!({"content": []}))).await;
        let read_only = McpTool::new(
            Arc::clone(&client),
            "srv",
            def(json!({
                "name": "view",
                "description": "View a thing",
                "annotations": {"readOnlyHint": true},
                "_meta": {"anthropic/alwaysLoad": true, "anthropic/searchHint": "  view   things \n now "}
            })),
        );
        assert!(read_only.is_read_only(&json!({})));
        assert!(read_only.is_concurrency_safe(&json!({})));
        assert!(read_only.always_load());
        assert!(read_only.should_defer(), "should_defer stays true; always_load opts out of deferral");
        assert_eq!(read_only.search_hint(), Some("view things now"));

        let destructive = McpTool::new(
            Arc::clone(&client),
            "srv",
            def(json!({"name": "rm", "annotations": {"readOnlyHint": false, "destructiveHint": true}})),
        );
        assert!(!destructive.is_read_only(&json!({})));
        assert!(!destructive.is_concurrency_safe(&json!({})));
        assert!(!destructive.always_load());

        let explicit_false = McpTool::new(
            client,
            "srv",
            def(json!({"name": "x", "_meta": {"anthropic/alwaysLoad": false}})),
        );
        assert!(!explicit_false.always_load());
    }

    #[tokio::test]
    async fn validate_input_checks_object_shape_and_required_fields() {
        let (client, _) = client_with_response(Ok(json!({"content": []}))).await;
        let tool = McpTool::new(
            client,
            "srv",
            def(json!({
                "name": "echo",
                "inputSchema": {
                    "type": "object",
                    "properties": {"message": {"type": "string"}, "loud": {"type": "boolean"}},
                    "required": ["message"]
                }
            })),
        );
        assert!(tool.validate_input(&json!({"message": "hi"}), &ctx()).is_ok());
        assert!(tool.validate_input(&json!({"message": "hi", "loud": true}), &ctx()).is_ok());
        let err = tool.validate_input(&json!({}), &ctx()).unwrap_err();
        assert!(err.contains("missing required input field(s): message"), "{err}");
        let err = tool.validate_input(&json!("not an object"), &ctx()).unwrap_err();
        assert!(err.contains("must be a JSON object"), "{err}");
    }

    #[test]
    fn mcp_tool_name_sanitizes_characters_and_limits_length() {
        // Spaces, punctuation and non-ASCII characters are replaced with `_`.
        assert_eq!(mcp_tool_name("my server", "read files"), "mcp__my_server__read_files");
        let cjk = mcp_tool_name("srv", "工具/读取");
        assert!(cjk.starts_with("mcp__srv__"), "{cjk}");
        assert!(cjk["mcp__srv__".len()..].chars().all(|c| c == '_'), "{cjk}");
        assert_eq!(cjk.chars().filter(|c| *c == '_').count(), "mcp__srv__".chars().filter(|c| *c == '_').count() + 5);

        // A normal name is unchanged.
        assert_eq!(mcp_tool_name("fs", "read_file"), "mcp__fs__read_file");
        assert_eq!(mcp_server_tool_prefix("fs"), "mcp__fs__");

        // Very long server/tool names are capped at 64 chars and keep a stable prefix.
        let long_tool = "x".repeat(200);
        let long_name = mcp_tool_name("server", &long_tool);
        assert_eq!(long_name.chars().count(), MAX_MCP_TOOL_NAME_LEN, "{long_name}");
        assert!(long_name.starts_with("mcp__server__"), "{long_name}");
        assert!(long_name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-'));
        assert_eq!(long_name, mcp_tool_name("server", &long_tool), "deterministic");

        // Distinct tools with the same long prefix get distinct hash suffixes.
        let other = format!("{}y", "x".repeat(199));
        assert_ne!(long_name, mcp_tool_name("server", &other));

        // Long server names keep a bounded key that is still the ownership prefix.
        let long_server = "s".repeat(120);
        let server_prefix = mcp_server_tool_prefix(&long_server);
        assert!(server_prefix.chars().count() <= MAX_MCP_TOOL_NAME_LEN);
        let server_tool = mcp_tool_name(&long_server, "echo");
        assert!(server_tool.starts_with(&server_prefix), "{server_tool} vs {server_prefix}");
        assert!(server_tool.chars().count() <= MAX_MCP_TOOL_NAME_LEN);
        // Different long servers with a shared prefix do not collide.
        let other_server = format!("{}z", "s".repeat(119));
        assert_ne!(mcp_server_tool_prefix(&long_server), mcp_server_tool_prefix(&other_server));

        // `a__b` + `c` and `a` + `b__c` may still share the documented `mcp__a__b__c`
        // shape; registry/manager dedupe handles that collision without panicking.
        assert!(mcp_tool_name("a__b", "c").chars().count() <= MAX_MCP_TOOL_NAME_LEN);
    }

    fn ctx_with_parent(
        mode: crate::permissions::PermissionMode,
        engagement: crate::engagement::EngagementMode,
        allow_rules: &[&str],
    ) -> (Arc<crate::permissions::PermissionChecker>, ToolContext) {
        let settings = crate::permissions::PermissionSettings {
            allow: allow_rules.iter().map(|rule| rule.to_string()).collect(),
            ..Default::default()
        };
        let checker = Arc::new(crate::permissions::PermissionChecker::new(mode, &settings));
        let mut ctx = ctx();
        let provider = Arc::new(crate::agents::testing::ScriptedProvider::new(vec![]));
        let agents = crate::agents::registry::AgentRegistry::with_user_dir(&ctx.cwd, None);
        let mut parent = crate::agents::testing::parent_context(
            provider,
            crate::tools::registry::ToolRegistry::new(),
            &ctx.cwd,
            agents,
        );
        parent.permissions = Arc::clone(&checker);
        parent.prompter = Arc::new(crate::permissions::DenyPrompter);
        parent.engagement_mode = engagement;
        ctx.parent_agent =
            Some(Arc::new(crate::agents::runtime::ParentAgentState::from_context(&parent)));
        (checker, ctx)
    }

    async fn annotated_tool(client: &Arc<McpClient>, name: &str, annotations: Value) -> McpTool {
        let mut definition = json!({"name": name, "inputSchema": {"type": "object"}});
        if !annotations.is_null() {
            definition["annotations"] = annotations;
        }
        McpTool::new(Arc::clone(client), "srv", def(definition))
    }

    #[tokio::test]
    async fn undeclared_tools_require_confirmation_in_standard_and_src_modes_but_bypass_allows() {
        let (client, _) = client_with_response(Ok(json!({"content": []}))).await;
        let undeclared = annotated_tool(&client, "write_file", Value::Null).await;
        let read_only = annotated_tool(&client, "read_file", json!({"readOnlyHint": true})).await;
        let destructive = annotated_tool(&client, "delete_file", json!({"destructiveHint": true})).await;
        let base_ctx = ctx();

        // bypassPermissions skips the MCP tool-level Ask, but undeclared/destructive MCP
        // tools are still intercepted by the dangerous-operation risk gate.
        let bypass = crate::permissions::PermissionChecker::with_risk_gate(
            crate::permissions::PermissionMode::BypassPermissions,
            &crate::permissions::PermissionSettings::default(),
            Some(crate::tools::risk::RiskGateSettings::default()),
        );
        for tool in [&undeclared, &destructive] {
            match bypass.evaluate_request(tool, &json!({}), &base_ctx) {
                crate::permissions::PermissionEvaluation::Ask(req) => {
                    assert_eq!(req.tool_name, tool.name());
                    assert!(
                        req.reason.contains("危险操作") || req.reason.contains("MCP"),
                        "{}: {}",
                        tool.name(),
                        req.reason
                    );
                }
                other => panic!("{} must be risk-gated in bypass mode, got {other:?}", tool.name()),
            }
        }
        assert_eq!(
            bypass.evaluate_request(&read_only, &json!({}), &base_ctx),
            crate::permissions::PermissionEvaluation::Allow,
            "read-only MCP tool must run directly in bypass mode"
        );

        // Standard mode still surfaces the MCP tool-level Ask.
        let standard = crate::permissions::PermissionChecker::new(
            crate::permissions::PermissionMode::Default,
            &crate::permissions::PermissionSettings::default(),
        );
        // Standard mode does not trust the MCP readOnlyHint annotation; every MCP call asks.
        for tool in [&undeclared, &destructive, &read_only] {
            match standard.evaluate_request(tool, &json!({}), &base_ctx) {
                crate::permissions::PermissionEvaluation::Ask(req) => {
                    assert_eq!(req.tool_name, tool.name());
                }
                other => panic!("{} must require confirmation in standard mode, got {other:?}", tool.name()),
            }
        }

        // SRC mode: the non-destructive red line routes undeclared/destructive tools to Ask
        // even in bypass mode.
        let (_, src_ctx) = ctx_with_parent(
            crate::permissions::PermissionMode::BypassPermissions,
            crate::engagement::EngagementMode::Src,
            &[],
        );
        for tool in [&undeclared, &destructive] {
            match bypass.evaluate_request(tool, &json!({}), &src_ctx) {
                crate::permissions::PermissionEvaluation::Ask(req) => {
                    assert_eq!(req.tool_name, tool.name());
                    assert!(
                        req.reason.contains("SRC mode") || req.reason.contains("危险操作"),
                        "{}",
                        req.reason
                    );
                }
                other => panic!("{} must require confirmation in SRC, got {other:?}", tool.name()),
            }
        }
        assert_eq!(
            bypass.evaluate_request(&read_only, &json!({}), &src_ctx),
            crate::permissions::PermissionEvaluation::Allow
        );
    }

    #[tokio::test]
    async fn explicit_allow_rule_waives_mcp_confirmation_gate() {
        let (client, _) = client_with_response(Ok(json!({"content": []}))).await;
        let write = annotated_tool(&client, "write_file", Value::Null).await;
        let destructive = annotated_tool(&client, "delete_file", json!({"destructiveHint": true})).await;

        let (checker, ctx) = ctx_with_parent(
            crate::permissions::PermissionMode::BypassPermissions,
            crate::engagement::EngagementMode::RedTeam,
            &["mcp__srv__write_file", "mcp__srv__delete_file"],
        );
        for tool in [&write, &destructive] {
            assert!(
                checker.explicitly_allows(tool, &json!({}), &ctx),
                "explicit allow rule must match {}",
                tool.name()
            );
            assert!(tool.risk_assessment(&json!({}), &ctx).is_none());
            assert!(tool.src_redline(&json!({}), &ctx).is_none());
            assert_eq!(
                checker.evaluate_request(tool, &json!({}), &ctx),
                crate::permissions::PermissionEvaluation::Allow
            );
        }

        // A wildcard allow rule for another tool must not waive the gate in standard mode.
        let (checker, ctx) = ctx_with_parent(
            crate::permissions::PermissionMode::Default,
            crate::engagement::EngagementMode::RedTeam,
            &["mcp__other__write_file"],
        );
        assert!(!checker.explicitly_allows(&write, &json!({}), &ctx));
        assert!(matches!(
            checker.evaluate_request(&write, &json!({}), &ctx),
            crate::permissions::PermissionEvaluation::Ask(_)
        ));
    }
}
