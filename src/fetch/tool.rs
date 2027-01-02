//! `web_fetch` tool contract implementation (spec §4.3.7).

use crate::fetch::cache::PageCache;
use crate::fetch::{FetchEngine, FetchOptions, UseBrowserMode, http};
use crate::permissions::PermissionDecision;
use crate::tools::contract::{Tool, ToolContext, ToolError, ToolResult};
use serde_json::{Value, json};
use std::sync::OnceLock;
use url::Url;

const WEB_FETCH_DESCRIPTION: &str = "Fetch a web page and return clean Markdown text. Uses dedicated fast parsers for GitHub (repos, code, issues, PRs via api.github.com), X/Twitter single posts (via fxtwitter), arXiv and WeChat articles; otherwise extracts main content locally. Pass `objective` to extract only relevant passages from long pages (local BM25, no LLM cost), or `offset` to page sequentially. Falls back to remote reader and (in auto mode) the session browser for JS-heavy or blocked pages. Always pass the original target URL: for X/Twitter posts pass https://x.com/<handle>/status/<id> directly (built-in fxtwitter parser reads it in seconds without login). NEVER wrap URLs in https://r.jina.ai/ yourself; remote reader fallback is automatic inside the tool. For interactive pages or internal JSON APIs, use `browser` with `traffic_query`/`traffic_get`.";

#[derive(Debug, Default)]
pub struct WebFetchTool;

impl WebFetchTool {
    pub fn new() -> Self {
        Self
    }

    fn shared_http_client() -> reqwest::Client {
        static CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
        CLIENT.get_or_init(http::build_http_client).clone()
    }
}

#[async_trait::async_trait]
impl Tool for WebFetchTool {
    fn name(&self) -> &str {
        "web_fetch"
    }

    fn description(&self) -> &str {
        WEB_FETCH_DESCRIPTION
    }

    fn input_schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "url": {
                    "type": "string",
                    "description": "HTTP or HTTPS URL of the web page or resource to fetch."
                },
                "objective": {
                    "type": "string",
                    "description": "What you want to learn from this page. When set, relevant passages are extracted locally via BM25 instead of returning sequential pages."
                },
                "max_chars": {
                    "type": "integer",
                    "default": 12000,
                    "maximum": 30000,
                    "description": "Maximum number of characters of page content to return (default 12000, max 30000)."
                },
                "offset": {
                    "type": "integer",
                    "default": 0,
                    "description": "Character offset to start reading from when paging sequentially without objective."
                },
                "raw": {
                    "type": "boolean",
                    "default": false,
                    "description": "Return raw response text without main-content extraction or HTML-to-Markdown conversion."
                },
                "include_images": {
                    "type": "boolean",
                    "default": false,
                    "description": "Attach up to 2 images from supported pages (e.g. tweet photos) as inline images so you can see them."
                },
                "use_browser": {
                    "type": "string",
                    "enum": ["auto", "never", "always"],
                    "default": "auto",
                    "description": "When to fall back to (or force) the session browser for rendering: auto (default), never, or always."
                }
            },
            "required": ["url"]
        })
    }

    fn is_read_only(&self, _input: &Value) -> bool {
        true
    }

    fn is_concurrency_safe(&self, _input: &Value) -> bool {
        true
    }

    fn should_defer(&self) -> bool {
        false
    }

    fn max_result_size_chars(&self) -> usize {
        32_000
    }

    fn permission_subject(&self, input: &Value) -> Option<String> {
        input.get("url").and_then(Value::as_str).map(str::to_string)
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
        PermissionDecision::Allow
    }

    fn validate_input(&self, input: &Value, _ctx: &ToolContext) -> Result<(), String> {
        let raw_url = input
            .get("url")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "`url` must be a non-empty string".to_string())?;
        let parsed = Url::parse(raw_url).map_err(|e| format!("invalid `url`: {e}"))?;
        if parsed.scheme() != "http" && parsed.scheme() != "https" {
            return Err("only http and https URLs are supported".to_string());
        }

        if let Some(v) = input.get("max_chars").filter(|v| !v.is_null()) {
            match v.as_u64() {
                Some(n) if (1..=30_000).contains(&n) => {}
                _ => return Err("`max_chars` must be an integer between 1 and 30000".to_string()),
            }
        }
        if let Some(v) = input.get("offset").filter(|v| !v.is_null()) {
            if v.as_u64().is_none() {
                return Err("`offset` must be a non-negative integer".to_string());
            }
        }
        for flag in ["raw", "include_images"] {
            if let Some(v) = input.get(flag).filter(|v| !v.is_null())
                && !v.is_boolean()
            {
                return Err(format!("`{flag}` must be a boolean"));
            }
        }
        if let Some(v) = input.get("use_browser").filter(|v| !v.is_null()) {
            match v.as_str() {
                Some("auto" | "never" | "always") => {}
                _ => return Err("`use_browser` must be one of: auto, never, always".to_string()),
            }
        }
        Ok(())
    }

    async fn call(&self, input: Value, ctx: &ToolContext) -> Result<ToolResult, ToolError> {
        if let Err(e) = self.validate_input(&input, ctx) {
            return Ok(ToolResult::error(e).with_summary("web_fetch: invalid input"));
        }
        let cfg = crate::config::Config::load(&ctx.cwd).unwrap_or_default();

        let url = input["url"].as_str().unwrap_or("").trim().to_string();
        let max_chars = input
            .get("max_chars")
            .and_then(Value::as_u64)
            .map(|v| v as usize)
            .unwrap_or(cfg.fetch_max_chars);
        let use_browser = match input.get("use_browser").and_then(Value::as_str).unwrap_or("auto") {
            "never" => UseBrowserMode::Never,
            "always" => UseBrowserMode::Always,
            _ => UseBrowserMode::Auto,
        };

        let opts = FetchOptions {
            url,
            objective: input
                .get("objective")
                .and_then(Value::as_str)
                .map(str::to_string)
                .filter(|s| !s.trim().is_empty()),
            max_chars,
            offset: input.get("offset").and_then(Value::as_u64).unwrap_or(0) as usize,
            raw: input.get("raw").and_then(Value::as_bool).unwrap_or(false),
            include_images: input.get("include_images").and_then(Value::as_bool).unwrap_or(false),
            use_browser,
            scope: ctx.scope(),
        };

        let client = Self::shared_http_client();
        let cache = PageCache::new(PageCache::default_dir(), cfg.fetch_cache_ttl_secs);
        let site_ctx = crate::fetch::sites::SiteContext::from_env();
        let engine = FetchEngine::with_components(client, cache, site_ctx)
            .with_traffic(ctx.traffic.clone());

        match engine.fetch(&cfg, opts, Some(ctx)).await {
            Ok(out) => {
                let title_short: String = out.title.chars().take(60).collect();
                Ok(ToolResult::ok(out.text)
                    .with_images(out.images)
                    .with_summary(format!("web_fetch: {} ({})", out.source, title_short)))
            }
            Err(e) => Ok(ToolResult::error(e).with_summary("web_fetch failed")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_ctx() -> ToolContext {
        ToolContext {
            project_id: None,
            cwd: std::env::temp_dir(),
            bash_timeout_ms: 1000,
            max_result_size_chars: 32_000,
            tool_output_dir: std::env::temp_dir(),
            parent_agent: None,
            parent_tool_use_id: None,
            subagent_event_tx: None,
            skills: None,
            tasks: None,
            tools: None,
            session_id: None,
            caller_id: None,
            traffic: None,
        }
    }

    #[test]
    fn tool_contract_flags_and_schema() {
        let tool = WebFetchTool::new();
        let ctx = test_ctx();
        assert_eq!(tool.name(), "web_fetch");
        assert!(tool.is_read_only(&json!({})));
        assert!(tool.is_concurrency_safe(&json!({})));
        assert!(!tool.should_defer());
        assert_eq!(tool.max_result_size_chars(), 32_000);
        assert_eq!(
            tool.permission_subject(&json!({"url": "https://example.com/x"})),
            Some("https://example.com/x".to_string())
        );
        assert_eq!(tool.permission_subject(&json!({})), None);

        let schema = tool.input_schema();
        assert_eq!(schema["required"], json!(["url"]));
        for key in ["url", "objective", "max_chars", "offset", "raw", "include_images", "use_browser"] {
            assert!(schema["properties"].get(key).is_some(), "missing property {key}");
        }
        assert_eq!(schema["properties"]["max_chars"]["default"], json!(12000));
        assert_eq!(schema["properties"]["max_chars"]["maximum"], json!(30000));
        assert_eq!(schema["properties"]["use_browser"]["enum"], json!(["auto", "never", "always"]));
        assert!(tool.description().contains("GitHub"));

        assert!(tool.validate_input(&json!({"url": "https://example.com/a", "max_chars": 500, "offset": 0, "use_browser": "auto"}), &ctx).is_ok());
    }

    #[test]
    fn validate_input_rejects_bad_schemes_and_bounds() {
        let tool = WebFetchTool::new();
        let ctx = test_ctx();
        for bad in [
            json!({}),
            json!({"url": ""}),
            json!({"url": "file:///etc/passwd"}),
            json!({"url": "ftp://example.com/x"}),
            json!({"url": "data:text/html,hello"}),
            json!({"url": "not a url"}),
            json!({"url": "https://ok.test", "max_chars": 0}),
            json!({"url": "https://ok.test", "max_chars": 30_001}),
            json!({"url": "https://ok.test", "max_chars": -5}),
            json!({"url": "https://ok.test", "offset": -1}),
            json!({"url": "https://ok.test", "raw": "yes"}),
            json!({"url": "https://ok.test", "include_images": 1}),
            json!({"url": "https://ok.test", "use_browser": "sometimes"}),
        ] {
            assert!(tool.validate_input(&bad, &ctx).is_err(), "should reject {bad}");
        }
        assert_eq!(
            tool.validate_input(&json!({"url": "file:///etc/passwd"}), &ctx).unwrap_err(),
            "only http and https URLs are supported"
        );
    }

    #[tokio::test]
    async fn call_returns_tool_error_result_for_rejected_scheme() {
        let tool = WebFetchTool::new();
        let ctx = test_ctx();
        let r = tool.call(json!({"url": "file:///etc/passwd"}), &ctx).await.unwrap();
        assert!(r.is_error);
        assert!(r.content.contains("only http and https URLs are supported"));
        assert_eq!(r.summary.as_deref(), Some("web_fetch: invalid input"));
    }

    #[tokio::test]
    async fn call_rejects_out_of_scope_url_before_any_fetch() {
        use crate::scope::ScopePolicy;
        use crate::tools::contract::tool_ctx_with_test_scope;

        let tool = WebFetchTool::new();
        let ctx = tool_ctx_with_test_scope(
            test_ctx(),
            ScopePolicy {
                domains: vec!["allowed.example".into()],
                ..ScopePolicy::default()
            },
        );
        let r = tool
            .call(json!({"url": "https://evil.example/secret"}), &ctx)
            .await
            .unwrap();
        assert!(r.is_error, "{}", r.content);
        assert!(r.content.contains("out of scope: host `evil.example`"), "{}", r.content);
        assert!(r.content.contains("blocked by project scope"), "{}", r.content);
        assert_eq!(r.summary.as_deref(), Some("web_fetch failed"));
    }
}
