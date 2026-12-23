//! MCP (Model Context Protocol) integration (design doc §6, §14.5).
//!
//! * [`config`] — [`McpServerConfig`] read from `settings.json` (`mcp_servers`), stdio or HTTP;
//! * [`client`] — JSON-RPC 2.0 client (`McpTransport` / `StdioTransport` / `McpClient`) plus
//!   MCP tool, resource and prompt protocol types;
//! * [`http_client`] — [`HttpTransport`], Streamable HTTP MCP transport (SSE + JSON, session
//!   re-init on 404, background GET notification listener);
//! * [`tool`] — [`McpTool`]: wraps an MCP tool as a model-facing `mcp__<server>__<tool>` tool;
//! * [`manager`] — [`McpManager`]: concurrent connections, runtime status, reconnect/toggle,
//!   hot reload (`list_changed`), prompts cache and `/mcp__...` slash expansion;
//! * [`slash`] — global bridge used by [`crate::skills::expand_slash_command`].

pub mod client;
pub mod config;
pub mod http_client;
pub mod manager;
pub mod slash;
pub mod tool;

#[cfg(test)]
pub(crate) mod integration_tests;

pub use client::{
    DEFAULT_REQUEST_TIMEOUT_MS, InitializeResult, MCP_CLIENT_NAME, MCP_CLIENT_VERSION,
    MCP_PROTOCOL_VERSION, McpCallToolResult, McpClient, McpError, McpGetPromptResult,
    McpPromptMessage, McpReadResourceResult, McpResource, McpToolAnnotations, McpToolDef,
    McpTransport, PromptArgumentDef, PromptDef, ServerInfo, StdioTransport, prompt_content_text,
};
pub use config::{McpServerConfig, McpTransportKind};
pub use http_client::HttpTransport;
pub use manager::{
    McpManager, McpRegistration, McpServerState, McpServerStatusInfo, McpToolInfo, ServerResource,
    apply_instructions, persist_mcp_disabled, register_mcp_tools,
};
pub use slash::{clear_active_manager, register_active_manager};
pub use tool::{
    ALWAYS_LOAD_META_KEY, MCP_TOOL_PREFIX, McpTool, SEARCH_HINT_META_KEY, mcp_tool_name,
};
