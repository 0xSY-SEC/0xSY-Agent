//! MCP resource tools (design doc §6.5): `list_mcp_resources` and `read_mcp_resource`.
//!
//! Both tools hold the shared [`McpManager`] directly and are registered by `main` only when
//! at least one MCP server is connected (see
//! [`crate::mcp::manager::register_mcp_tools`]). They map to the MCP `resources/list` and
//! `resources/read` requests.

use crate::mcp::manager::{McpManager, ServerResource};
use crate::tools::contract::{Tool, ToolContext, ToolError, ToolResult};
use crate::tools::util::input_schema_for;
use async_trait::async_trait;
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::Value;
use std::sync::Arc;

/// Model-facing name of the list tool.
pub const LIST_MCP_RESOURCES_TOOL: &str = "list_mcp_resources";
/// Model-facing name of the read tool.
pub const READ_MCP_RESOURCE_TOOL: &str = "read_mcp_resource";

pub const LIST_MCP_RESOURCES_DESCRIPTION: &str = "List resources exposed by connected MCP servers \
(optionally filtered to one server). Each entry shows the server, URI, name, MIME type and description. Read a \
resource with `read_mcp_resource`.";

pub const READ_MCP_RESOURCE_DESCRIPTION: &str = "Read one MCP resource by server name and URI (URIs come from \
`list_mcp_resources`). Returns the resource's text (or a placeholder for binary content).";

/// Input schema for `list_mcp_resources`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct ListMcpResourcesInput {
    /// Server to list resources from. Omit to list resources from every connected server.
    #[serde(default)]
    pub server: Option<String>,
}

/// Input schema for `read_mcp_resource`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct ReadMcpResourceInput {
    /// Connected MCP server name.
    pub server: String,
    /// Resource URI as reported by `list_mcp_resources`.
    pub uri: String,
}

/// Format a resource listing as text lines.
pub fn format_resource_list(server: Option<&str>, resources: &[ServerResource]) -> String {
    if resources.is_empty() {
        return match server {
            Some(server) => format!("No resources found on MCP server `{server}`."),
            None => "No resources found on connected MCP servers.".to_string(),
        };
    }
    let mut lines = vec![format!("Resources ({}):", resources.len())];
    for item in resources {
        let resource = &item.resource;
        let mut line = format!("- [{}] {}", item.server, resource.uri);
        if let Some(name) = resource.name.as_deref().filter(|name| !name.is_empty()) {
            line.push_str(&format!(" ({name})"));
        }
        if let Some(mime) = resource.mime_type.as_deref().filter(|mime| !mime.is_empty()) {
            line.push_str(&format!(" [{mime}]"));
        }
        if let Some(description) = resource.description.as_deref().filter(|d| !d.trim().is_empty()) {
            line.push_str(&format!(" - {}", description.trim()));
        }
        lines.push(line);
    }
    lines.join("\n")
}

/// Format the `contents` array of a `resources/read` result.
pub fn format_resource_contents(uri: &str, contents: &[Value]) -> String {
    let mut parts: Vec<String> = Vec::new();
    for item in contents {
        if let Some(text) = item.get("text").and_then(Value::as_str) {
            parts.push(text.to_string());
        } else if let Some(blob) = item.get("blob").and_then(Value::as_str) {
            let mime = item.get("mimeType").and_then(Value::as_str).unwrap_or("application/octet-stream");
            let item_uri = item.get("uri").and_then(Value::as_str).unwrap_or(uri);
            parts.push(format!(
                "[binary resource: {item_uri} ({mime}, {} base64 chars)]",
                blob.len()
            ));
        } else {
            parts.push(format!(
                "[resource content: {}]",
                serde_json::to_string(item).unwrap_or_else(|_| "{}".to_string())
            ));
        }
    }
    if parts.is_empty() {
        "(resource has no contents)".to_string()
    } else {
        parts.join("\n")
    }
}

/// `list_mcp_resources` tool.
pub struct ListMcpResourcesTool {
    manager: Arc<McpManager>,
}

impl ListMcpResourcesTool {
    pub fn new(manager: Arc<McpManager>) -> Self {
        Self { manager }
    }
}

#[async_trait]
impl Tool for ListMcpResourcesTool {
    fn name(&self) -> &str {
        LIST_MCP_RESOURCES_TOOL
    }

    fn description(&self) -> &str {
        LIST_MCP_RESOURCES_DESCRIPTION
    }

    fn input_schema(&self) -> Value {
        input_schema_for::<ListMcpResourcesInput>()
    }

    fn is_read_only(&self, _input: &Value) -> bool {
        true
    }

    fn is_concurrency_safe(&self, _input: &Value) -> bool {
        true
    }

    fn validate_input(&self, input: &Value, _ctx: &ToolContext) -> Result<(), String> {
        match input.get("server") {
            None | Some(Value::Null) => Ok(()),
            Some(Value::String(server)) if server.trim().is_empty() => {
                Err("list_mcp_resources: `server` must not be empty when provided".to_string())
            }
            Some(Value::String(_)) => Ok(()),
            Some(_) => Err("list_mcp_resources: `server` must be a string".to_string()),
        }
    }

    async fn call(&self, input: Value, _ctx: &ToolContext) -> Result<ToolResult, ToolError> {
        let server = input.get("server").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty());
        match self.manager.resources_list(server).await {
            Ok(resources) => {
                let content = format_resource_list(server, &resources);
                let summary = format!("mcp resources: {} listed", resources.len());
                Ok(ToolResult::ok(content).with_summary(summary))
            }
            Err(err) => Ok(ToolResult::error(format!("list_mcp_resources failed: {err}"))
                .with_summary("error: list_mcp_resources")),
        }
    }
}

/// `read_mcp_resource` tool.
pub struct ReadMcpResourceTool {
    manager: Arc<McpManager>,
}

impl ReadMcpResourceTool {
    pub fn new(manager: Arc<McpManager>) -> Self {
        Self { manager }
    }
}

fn parse_read_input(input: &Value) -> Result<(String, String), String> {
    let field = |key: &str| match input.get(key).and_then(Value::as_str).map(str::trim) {
        Some(value) if !value.is_empty() => Ok(value.to_string()),
        Some(_) => Err(format!("read_mcp_resource: `{key}` must not be empty")),
        None => Err(format!("read_mcp_resource: `{key}` is required and must be a string")),
    };
    Ok((field("server")?, field("uri")?))
}

#[async_trait]
impl Tool for ReadMcpResourceTool {
    fn name(&self) -> &str {
        READ_MCP_RESOURCE_TOOL
    }

    fn description(&self) -> &str {
        READ_MCP_RESOURCE_DESCRIPTION
    }

    fn input_schema(&self) -> Value {
        input_schema_for::<ReadMcpResourceInput>()
    }

    fn is_read_only(&self, _input: &Value) -> bool {
        true
    }

    fn is_concurrency_safe(&self, _input: &Value) -> bool {
        true
    }

    fn validate_input(&self, input: &Value, _ctx: &ToolContext) -> Result<(), String> {
        parse_read_input(input).map(|_| ())
    }

    async fn call(&self, input: Value, _ctx: &ToolContext) -> Result<ToolResult, ToolError> {
        let (server, uri) = parse_read_input(&input).map_err(ToolError::new)?;
        match self.manager.resources_read(&server, &uri).await {
            Ok(result) => {
                let content = format_resource_contents(&uri, &result.contents);
                let summary = format!("mcp resource {server} {uri}");
                Ok(ToolResult::ok(content).with_summary(summary))
            }
            Err(err) => Ok(ToolResult::error(format!("read_mcp_resource failed: {err}"))
                .with_summary(format!("error: read_mcp_resource {uri}"))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mcp::client::McpResource;
    use serde_json::json;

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

    #[test]
    fn schemas_and_flags() {
        let manager = Arc::new(McpManager::empty());
        let list = ListMcpResourcesTool::new(Arc::clone(&manager));
        assert_eq!(list.name(), "list_mcp_resources");
        assert!(list.is_read_only(&json!({})) && list.is_concurrency_safe(&json!({})));
        assert_eq!(list.input_schema()["type"], "object");
        let server_type = &list.input_schema()["properties"]["server"]["type"];
        assert!(
            server_type == "string"
                || server_type.as_array().is_some_and(|types| types.iter().any(|t| t == "string")),
            "server schema: {server_type}"
        );
        assert!(list.input_schema().get("required").is_none(), "{}", list.input_schema());

        let read = ReadMcpResourceTool::new(manager);
        assert_eq!(read.name(), "read_mcp_resource");
        assert!(read.is_read_only(&json!({})) && read.is_concurrency_safe(&json!({})));
        assert_eq!(read.input_schema()["required"], json!(["server", "uri"]));
    }

    #[test]
    fn validate_input_checks_required_fields() {
        let manager = Arc::new(McpManager::empty());
        let read = ReadMcpResourceTool::new(manager);
        assert!(read.validate_input(&json!({"server": "s", "uri": "file:///a"}), &ctx()).is_ok());
        assert!(read.validate_input(&json!({"server": "s"}), &ctx()).unwrap_err().contains("uri"));
        assert!(read.validate_input(&json!({"server": " ", "uri": "x"}), &ctx()).unwrap_err().contains("server"));
        assert!(read.validate_input(&json!({"server": 1, "uri": "x"}), &ctx()).unwrap_err().contains("server"));
    }

    #[test]
    fn formats_resource_listings_and_contents() {
        let resources = vec![ServerResource {
            server: "fake".into(),
            resource: McpResource {
                uri: "file:///hello.txt".into(),
                name: Some("hello".into()),
                description: Some("A greeting".into()),
                mime_type: Some("text/plain".into()),
            },
        }];
        let text = format_resource_list(None, &resources);
        assert!(text.starts_with("Resources (1):"), "{text}");
        assert!(text.contains("[fake] file:///hello.txt (hello) [text/plain] - A greeting"), "{text}");
        assert_eq!(format_resource_list(Some("fake"), &[]), "No resources found on MCP server `fake`.");
        assert_eq!(format_resource_list(None, &[]), "No resources found on connected MCP servers.");

        let contents = vec![
            json!({"uri": "file:///a", "text": "hello"}),
            json!({"uri": "file:///b", "mimeType": "image/png", "blob": "AAAA"}),
        ];
        let text = format_resource_contents("file:///a", &contents);
        assert_eq!(text, "hello\n[binary resource: file:///b (image/png, 4 base64 chars)]");
        assert_eq!(format_resource_contents("file:///a", &[]), "(resource has no contents)");
    }
}
