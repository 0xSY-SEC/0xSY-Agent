//! MCP server configuration (design doc §6.2, §6.7, §14.5).
//!
//! `mcp_servers` is read from the `settings.json` files (user + project layers) as an object
//! keyed by server name:
//!
//! ```json
//! {
//!   "mcp_servers": {
//!     "fs": { "command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", "/tmp"] },
//!     "remote": {
//!       "url": "https://example.com/mcp",
//!       "transport": "streamable-http",
//!       "headers": { "Authorization": "Bearer ${MCP_TOKEN}" }
//!     }
//!   }
//! }
//! ```
//!
//! Project settings override user settings with the same server name. Remote servers use the
//! MCP Streamable HTTP transport (single HTTP endpoint). Header values support `${ENV_NAME}`
//! and `$ENV_NAME` placeholders, expanded from process environment variables at connection
//! time so tokens never need to be written to `settings.json`.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// One MCP server entry from `settings.json` (`mcp_servers.<name>`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct McpServerConfig {
    /// Server name: the key in the `mcp_servers` object (filled in while merging settings).
    pub name: String,
    /// Executable for the stdio transport.
    pub command: Option<String>,
    /// Arguments passed to `command`.
    pub args: Vec<String>,
    /// Optional working directory for the stdio child process. When omitted, the MCP manager
    /// uses its configured/project directory instead of inheriting the platform process cwd.
    pub cwd: Option<String>,
    /// Extra environment variables for the child process. Applied after the sensitive
    /// variable filter, so explicitly configured entries (e.g. an API token) are kept.
    pub env: HashMap<String, String>,
    /// Remote endpoint URL (Streamable HTTP transport).
    pub url: Option<String>,
    /// Explicit transport selection: `"stdio"`, `"streamable-http"`, `"http"` or `"sse"`.
    /// When omitted, a non-empty `command` selects stdio and a `url`-only entry selects HTTP.
    pub transport: Option<String>,
    /// HTTP headers for the remote endpoint. Values may reference environment variables as
    /// `${ENV_NAME}` or `$ENV_NAME`; they are expanded when connecting.
    pub headers: HashMap<String, String>,
    /// When `true`, the server is configured but not connected at startup.
    pub disabled: bool,
}

/// The transport a server config selects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum McpTransportKind {
    /// Newline-delimited JSON-RPC over a child process's stdin/stdout.
    Stdio,
    /// MCP Streamable HTTP (JSON-RPC over HTTP POST, JSON or SSE responses).
    Http,
}

impl McpTransportKind {
    pub fn is_http(self) -> bool {
        matches!(self, Self::Http)
    }
}

/// Whether `transport` names an HTTP-family transport (`http`, `streamable-http`, `sse`).
pub fn is_http_transport_name(transport: &str) -> bool {
    matches!(transport.trim().to_ascii_lowercase().as_str(), "http" | "streamable-http" | "sse")
}

/// Expand `$ENV_NAME` and `${ENV_NAME}` placeholders in `input` using `lookup`.
/// Unknown / unset variables expand to the empty string (shell-like behavior). `$$`
/// produces a literal `$`.
pub fn expand_env_with<F>(input: &str, mut lookup: F) -> String
where
    F: FnMut(&str) -> Option<String>,
{
    let chars: Vec<char> = input.chars().collect();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < chars.len() {
        if chars[i] != '$' {
            out.push(chars[i]);
            i += 1;
            continue;
        }
        // `$$` escapes a literal dollar sign.
        if chars.get(i + 1) == Some(&'$') {
            out.push('$');
            i += 2;
            continue;
        }
        if chars.get(i + 1) == Some(&'{') {
            if let Some(end_rel) = chars[i + 2..].iter().position(|&c| c == '}') {
                let name: String = chars[i + 2..i + 2 + end_rel].iter().collect();
                if is_valid_env_name(name.trim()) {
                    out.push_str(&lookup(name.trim()).unwrap_or_default());
                    i += end_rel + 3;
                    continue;
                }
            }
            out.push('$');
            i += 1;
            continue;
        }
        // `$NAME` — `[A-Za-z_][A-Za-z0-9_]*`.
        let mut j = i + 1;
        if j < chars.len() && (chars[j].is_ascii_alphabetic() || chars[j] == '_') {
            j += 1;
            while j < chars.len() && (chars[j].is_ascii_alphanumeric() || chars[j] == '_') {
                j += 1;
            }
            let name: String = chars[i + 1..j].iter().collect();
            out.push_str(&lookup(&name).unwrap_or_default());
            i = j;
            continue;
        }
        out.push('$');
        i += 1;
    }
    out
}

fn is_valid_env_name(name: &str) -> bool {
    let mut chars = name.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

impl McpServerConfig {
    /// Build a stdio server config.
    pub fn stdio(name: impl Into<String>, command: impl Into<String>, args: Vec<String>) -> Self {
        Self { name: name.into(), command: Some(command.into()), args, ..Self::default() }
    }

    /// Build a remote Streamable HTTP server config.
    pub fn http(name: impl Into<String>, url: impl Into<String>) -> Self {
        Self { name: name.into(), url: Some(url.into()), ..Self::default() }
    }

    /// Human-readable name used in errors (`<unnamed>` when blank).
    pub fn display_name(&self) -> &str {
        if self.name.trim().is_empty() { "<unnamed>" } else { self.name.trim() }
    }

    /// Whether this entry configures a remote (`url`) endpoint.
    pub fn is_remote(&self) -> bool {
        self.url.as_deref().is_some_and(|url| !url.trim().is_empty())
    }

    fn has_command(&self) -> bool {
        self.command.as_deref().is_some_and(|command| !command.trim().is_empty())
    }

    fn explicit_transport(&self) -> Option<&str> {
        self.transport.as_deref().map(str::trim).filter(|t| !t.is_empty())
    }

    /// Whether the resolved transport is HTTP (`true` for Streamable HTTP endpoints).
    pub fn is_http(&self) -> bool {
        self.transport_kind().ok() == Some(McpTransportKind::Http)
    }

    /// Normalized transport label reported by status / management APIs
    /// (`"stdio"`, `"http"`, `"streamable-http"` or `"sse"`).
    pub fn transport_label(&self) -> &'static str {
        if let Some(explicit) = self.explicit_transport() {
            if is_http_transport_name(explicit) {
                return match explicit.to_ascii_lowercase().as_str() {
                    "http" => "http",
                    "sse" => "sse",
                    _ => "streamable-http",
                };
            }
            if explicit.eq_ignore_ascii_case("stdio") {
                return "stdio";
            }
        }
        match self.transport_kind() {
            Ok(McpTransportKind::Stdio) => "stdio",
            Ok(McpTransportKind::Http) => "streamable-http",
            Err(_) if self.has_command() => "stdio",
            Err(_) => "streamable-http",
        }
    }

    /// Validate the config and return the transport to use.
    ///
    /// * explicit `transport = "stdio"` requires a non-empty `command`;
    /// * explicit `transport` of `"http"` / `"streamable-http"` / `"sse"` requires `url`;
    /// * without `transport`, a non-empty `command` selects stdio and a non-empty `url`
    ///   selects HTTP (`streamable-http`);
    /// * neither `command` nor `url` is invalid configuration.
    pub fn transport_kind(&self) -> Result<McpTransportKind, String> {
        if let Some(explicit) = self.explicit_transport() {
            if explicit.eq_ignore_ascii_case("stdio") {
                return if self.has_command() {
                    Ok(McpTransportKind::Stdio)
                } else {
                    Err(format!(
                        "MCP server `{}`: missing `command` (transport `stdio` requires a command)",
                        self.display_name()
                    ))
                };
            }
            if is_http_transport_name(explicit) {
                return if self.is_remote() {
                    Ok(McpTransportKind::Http)
                } else {
                    Err(format!(
                        "MCP server `{}`: missing `url` (transport `{explicit}` requires a url)",
                        self.display_name()
                    ))
                };
            }
            return Err(format!(
                "MCP server `{}`: unsupported transport `{explicit}` \
                 (expected `stdio`, `streamable-http`, `http` or `sse`)",
                self.display_name()
            ));
        }

        if self.has_command() {
            return Ok(McpTransportKind::Stdio);
        }
        if self.is_remote() {
            return Ok(McpTransportKind::Http);
        }
        Err(format!(
            "MCP server `{}`: missing `command` or `url` (configure a stdio `command` or an HTTP `url`)",
            self.display_name()
        ))
    }

    /// Return a copy of `headers` with `${ENV}` / `$ENV` placeholders expanded from the
    /// current process environment (called at connection time, never persisted).
    pub fn expanded_headers(&self) -> HashMap<String, String> {
        self.headers
            .iter()
            .map(|(key, value)| (key.clone(), expand_env_with(value, |name| std::env::var(name).ok())))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_settings_shape_with_defaults() {
        let value = json!({
            "command": "npx",
            "args": ["-y", "server"],
            "env": {"API_TOKEN": "abc"}
        });
        let parsed: McpServerConfig = serde_json::from_value(value).unwrap();
        assert_eq!(parsed.name, "");
        assert_eq!(parsed.command.as_deref(), Some("npx"));
        assert_eq!(parsed.args, vec!["-y", "server"]);
        assert_eq!(parsed.env.get("API_TOKEN").map(String::as_str), Some("abc"));
        assert!(parsed.url.is_none());
        assert!(parsed.headers.is_empty());
        assert!(parsed.transport.is_none());
        assert!(!parsed.disabled);
        assert!(!parsed.is_remote());
        assert!(!parsed.is_http());
        assert_eq!(parsed.transport_kind(), Ok(McpTransportKind::Stdio));

        let minimal: McpServerConfig = serde_json::from_value(json!({"command": "srv"})).unwrap();
        assert!(minimal.args.is_empty());
        assert!(minimal.env.is_empty());
        assert_eq!(minimal.transport_kind(), Ok(McpTransportKind::Stdio));
    }

    #[test]
    fn url_selects_streamable_http_transport() {
        let parsed: McpServerConfig = serde_json::from_value(json!({
            "url": "https://example.invalid/mcp",
            "headers": {"Authorization": "Bearer x"}
        }))
        .unwrap();
        assert!(parsed.is_remote());
        assert!(parsed.is_http());
        assert_eq!(parsed.transport_label(), "streamable-http");
        assert_eq!(parsed.headers.get("Authorization").map(String::as_str), Some("Bearer x"));
        assert_eq!(parsed.transport_kind(), Ok(McpTransportKind::Http));

        for transport in ["http", "streamable-http", "sse"] {
            let with_t: McpServerConfig = serde_json::from_value(json!({
                "transport": transport,
                "url": "https://example.invalid/mcp"
            }))
            .unwrap();
            assert!(with_t.is_http(), "{transport}");
            assert_eq!(with_t.transport_kind(), Ok(McpTransportKind::Http));

            // Non-empty command + explicit http transport → HTTP.
            let both: McpServerConfig = serde_json::from_value(json!({
                "transport": transport,
                "command": "ignored",
                "url": "https://example.invalid/mcp"
            }))
            .unwrap();
            assert!(both.is_http());

            // Non-empty command + explicit stdio transport → stdio even with url.
            let stdio: McpServerConfig = serde_json::from_value(json!({
                "transport": "stdio",
                "command": "srv",
                "url": "https://example.invalid/mcp"
            }))
            .unwrap();
            assert!(!stdio.is_http());
            assert_eq!(stdio.transport_kind(), Ok(McpTransportKind::Stdio));
        }

        // Non-empty command and transport unset → stdio wins over url.
        let both_default: McpServerConfig = serde_json::from_value(json!({
            "command": "srv",
            "url": "https://example.invalid/mcp"
        }))
        .unwrap();
        assert!(!both_default.is_http());

        // HTTP transport without url is invalid.
        let bad: McpServerConfig = serde_json::from_value(json!({"transport": "http"})).unwrap();
        assert!(bad.transport_kind().unwrap_err().contains("missing `url`"));
    }

    #[test]
    fn missing_command_is_reported() {
        let config = McpServerConfig { name: "broken".into(), ..Default::default() };
        let message = config.transport_kind().unwrap_err();
        assert!(message.contains("broken"), "{message}");
        assert!(message.contains("missing `command`"), "{message}");
    }

    #[test]
    fn expands_env_placeholders_without_leaving_unset_tokens() {
        let mut lookup = |name: &str| match name {
            "MCP_TOKEN" => Some("tok-123".to_string()),
            "TENANT" => Some("acme".to_string()),
            _ => None,
        };
        assert_eq!(
            expand_env_with("Bearer ${MCP_TOKEN}-$TENANT-$MISSING-$$-${1bad}", &mut lookup),
            "Bearer tok-123-acme--$-${1bad}"
        );
        assert_eq!(expand_env_with("${MCP_TOKEN}", &mut lookup), "tok-123");
        assert_eq!(expand_env_with("$MCP_TOKEN", &mut lookup), "tok-123");
    }
}
