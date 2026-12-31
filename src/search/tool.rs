//! `web_search` tool wrapper over [`crate::search::SearchEngine`].

use super::SearchEngine;
use super::query::{normalize_recency, parse_query};
use crate::config::Config;
use crate::tools::contract::{Tool, ToolContext, ToolError, ToolResult};
use serde_json::{Value, json};
use std::path::Path;
use std::sync::OnceLock;

/// User-visible disclosure required for `web_search`: it talks to public internet search
/// providers directly and is intentionally outside the project authorization scope gate.
pub const WEB_SEARCH_SCOPE_NOTE: &str =
    "该工具会访问公网搜索服务，不受项目授权范围限制。";

#[derive(Debug, Default)]
pub struct WebSearchTool;

impl WebSearchTool {
    pub fn new() -> Self {
        Self
    }
}

fn string_list(input: &Value, key: &str) -> Vec<String> {
    input
        .get(key)
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

fn truncate_chars(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        s.chars().take(max).collect()
    }
}

pub(crate) fn format_search_output(
    raw_query: &str,
    limit: usize,
    res: &super::SearchResponse,
    max_chars: usize,
    tool_output_dir: &Path,
) -> String {
    let budget = max_chars.min(6_000);
    let shown: Vec<&super::providers::RawHit> =
        res.hits.iter().take(limit.clamp(1, 30)).collect();
    let n = shown.len();
    let via = if res.providers_used.is_empty() {
        "none".to_string()
    } else {
        res.providers_used.join(", ")
    };
    let header = format!(
        "{WEB_SEARCH_SCOPE_NOTE}\n\nSearch: \"{}\" via {} ({}ms, mode={}), {} results",
        raw_query.replace('\n', " "),
        via,
        res.elapsed_ms,
        res.mode,
        n
    );

    let mut notes_lines: Vec<String> = Vec::new();
    if n == 0 {
        notes_lines.push(
            "No results found. Try broader or different keywords, mode=\"merge\", or removing site:/domain filters."
                .to_string(),
        );
    }
    for w in res.warnings.iter().take(5) {
        notes_lines.push(truncate_chars(w, 200));
    }
    let notes_block = if notes_lines.is_empty() {
        String::new()
    } else {
        let mut s = String::from("\n\nNotes:\n");
        for (i, l) in notes_lines.iter().enumerate() {
            if i > 0 {
                s.push('\n');
            }
            s.push_str("- ");
            s.push_str(l);
        }
        s
    };

    // Precompute candidate save path so we can reserve its exact footer length up front.
    let save_dir = tool_output_dir.join("web_search");
    let save_path = save_dir.join(format!("{}.json", uuid::Uuid::new_v4()));
    let footer_line = format!("\n\nFull results saved to {}", save_path.display());

    let reserve = notes_block.chars().count() + footer_line.chars().count() + 8;
    let body_budget = budget.saturating_sub(reserve);

    let mut body = header;
    let mut omitted = false;
    for (i, h) in shown.iter().enumerate() {
        let date = if h.published_at.trim().is_empty() { "date unknown" } else { h.published_at.trim() };
        let snippet = truncate_chars(h.snippet.trim(), 300);
        let block = format!("\n\n[{}] {}\n    {} ({})\n    {}", i + 1, h.title, h.url, date, snippet);
        if body.chars().count() + block.chars().count() > body_budget {
            omitted = true;
            break;
        }
        body.push_str(&block);
    }

    let mut footer = String::new();
    if omitted {
        let write_res = std::fs::create_dir_all(&save_dir).and_then(|_| {
            let json = serde_json::to_string_pretty(res).unwrap_or_else(|_| "{}".to_string());
            std::fs::write(&save_path, json)
        });
        match write_res {
            Ok(()) => footer = footer_line,
            Err(err) => tracing::warn!("failed to save full web_search results: {err}"),
        }
    }

    let mut out = format!("{body}{notes_block}{footer}");
    if out.chars().count() > budget {
        out = out.chars().take(budget).collect();
    }
    out
}

#[async_trait::async_trait]
impl Tool for WebSearchTool {
    fn name(&self) -> &str {
        "web_search"
    }

    fn description(&self) -> &str {
        "Search the web across multiple engines with automatic failover and deduplication. Supports `site:` / `-site:` operators in `query` or `domains`/`exclude_domains` params, and `recency` (day/week/month/year). Returns numbered titles, URLs, dates and snippets. Use `web_fetch` to read full page content of selected URLs. For X/Twitter content search pass `domains:[\"x.com\"]` (routed to sources that support X). For real-time X timelines or login-required site search, use the `browser` tool and inspect JSON APIs via `traffic_query`/`traffic_get`. 该工具会访问公网搜索服务，不受项目授权范围限制。"
    }

    fn input_schema(&self) -> Value {
        json!({
            "type": "object",
            "required": ["query"],
            "properties": {
                "query": {
                    "type": "string",
                    "description": "Search query. Supports site:host, site:host/path and -site:host operators."
                },
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 30,
                    "default": 10,
                    "description": "Maximum number of results to return (1-30, default 10)."
                },
                "recency": {
                    "type": "string",
                    "enum": ["day", "week", "month", "year"],
                    "description": "Restrict results to this publication time window."
                },
                "domains": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Only return results from these domains (e.g. [\"x.com\"])."
                },
                "exclude_domains": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Exclude results from these domains (e.g. [\"csdn.net\"])."
                },
                "provider": {
                    "type": "string",
                    "default": "auto",
                    "description": "Search source(s): \"auto\" (default) or comma-separated ids from parallel, exa, anysearch, tavily, brave, searxng."
                },
                "mode": {
                    "type": "string",
                    "enum": ["failover", "merge"],
                    "description": "failover tries sources in priority order; merge queries top sources concurrently and merges results."
                }
            }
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
        8_000
    }

    fn permission_subject(&self, input: &Value) -> Option<String> {
        input.get("query").and_then(|v| v.as_str()).map(str::to_string)
    }

    fn validate_input(&self, input: &Value, _ctx: &ToolContext) -> Result<(), String> {
        if !input.is_object() {
            return Err("web_search input must be an object".to_string());
        }
        match input.get("query").and_then(|v| v.as_str()) {
            None => return Err("query is required and must be a string".to_string()),
            Some(q) if q.trim().is_empty() => return Err("query must not be empty".to_string()),
            Some(_) => {}
        }

        if let Some(v) = input.get("limit").filter(|v| !v.is_null()) {
            match v.as_i64() {
                Some(n) if (1..=30).contains(&n) => {}
                _ => return Err("limit must be an integer between 1 and 30".to_string()),
            }
        }

        if let Some(v) = input.get("recency").filter(|v| !v.is_null()) {
            let s = v.as_str().ok_or_else(|| "recency must be a string".to_string())?;
            if !s.trim().is_empty() && normalize_recency(s).is_none() {
                return Err(format!(
                    "invalid recency '{s}': expected day, week, month, or year"
                ));
            }
        }

        if let Some(v) = input.get("mode").filter(|v| !v.is_null()) {
            let s = v.as_str().ok_or_else(|| "mode must be a string".to_string())?;
            if s != "failover" && s != "merge" {
                return Err(format!("invalid mode '{s}': expected failover or merge"));
            }
        }

        if let Some(v) = input.get("provider").filter(|v| !v.is_null()) {
            if !v.is_string() {
                return Err("provider must be a string".to_string());
            }
        }

        Ok(())
    }

    async fn call(&self, input: Value, ctx: &ToolContext) -> Result<ToolResult, ToolError> {
        if let Err(msg) = self.validate_input(&input, ctx) {
            return Ok(ToolResult::error(msg).with_summary("web_search: invalid input"));
        }

        let query = input.get("query").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let limit = input
            .get("limit")
            .and_then(|v| v.as_u64())
            .map(|n| n as usize)
            .unwrap_or(10)
            .clamp(1, 30);
        let recency = input
            .get("recency")
            .and_then(|v| v.as_str())
            .map(str::to_string)
            .filter(|s| !s.trim().is_empty());
        let domains = string_list(&input, "domains");
        let exclude_domains = string_list(&input, "exclude_domains");
        let provider = input.get("provider").and_then(|v| v.as_str()).map(str::to_string);
        let mode = input.get("mode").and_then(|v| v.as_str()).map(str::to_string);

        let parsed = parse_query(&query, &domains, &exclude_domains);
        if parsed.keywords.trim().is_empty()
            && parsed.domains.is_empty()
            && parsed.path_filters.is_empty()
        {
            return Ok(ToolResult::error("query must contain keywords or site:/domains filter")
                .with_summary("web_search: invalid query"));
        }

        let cfg = Config::load(&ctx.cwd).unwrap_or_default();
        static ENGINE: OnceLock<SearchEngine> = OnceLock::new();
        let engine = ENGINE.get_or_init(SearchEngine::new);

        let opts = super::SearchOptions {
            query: query.clone(),
            limit,
            recency,
            domains,
            exclude_domains,
            provider,
            mode,
        };

        match engine.search(&cfg, opts).await {
            Ok(res) => {
                let out = format_search_output(
                    &query,
                    limit,
                    &res,
                    ctx.max_result_size_chars,
                    &ctx.tool_output_dir,
                );
                let count = res.hits.len().min(limit);
                Ok(ToolResult::ok(out).with_summary(format!("web_search: {} results", count)))
            }
            Err(msg) => Ok(ToolResult::error(msg).with_summary("web_search: failed")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::search::providers::RawHit;

    fn test_ctx(dir: &Path) -> ToolContext {
        ToolContext {
            project_id: None,
            cwd: dir.to_path_buf(),
            bash_timeout_ms: 1_000,
            max_result_size_chars: 8_000,
            tool_output_dir: dir.to_path_buf(),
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

    fn sample_response(count: usize) -> super::super::SearchResponse {
        let hits = (0..count)
            .map(|i| RawHit {
                title: format!("Result {i}"),
                url: format!("https://example.com/{i}"),
                snippet: "x".repeat(400),
                published_at: if i % 2 == 0 { "2025-12-01".into() } else { String::new() },
                sources: vec!["parallel".into()],
            })
            .collect();
        super::super::SearchResponse {
            hits,
            providers_used: vec!["parallel".to_string()],
            attempts: vec!["parallel: ok".to_string()],
            warnings: vec!["exa ignored domain filter (matched 0/5)".to_string()],
            elapsed_ms: 42,
            mode: "failover".to_string(),
        }
    }

    #[test]
    fn schema_permissions_and_validate_input() {
        let t = WebSearchTool::new();
        assert_eq!(t.name(), "web_search");
        assert!(
            t.description()
                .contains("该工具会访问公网搜索服务，不受项目授权范围限制。"),
            "{}",
            t.description()
        );
        assert!(t.is_read_only(&json!({})));
        assert!(t.is_concurrency_safe(&json!({})));
        assert!(!t.should_defer());
        assert_eq!(t.max_result_size_chars(), 8_000);
        assert_eq!(t.permission_subject(&json!({"query": "hi"})), Some("hi".to_string()));
        let schema = t.input_schema();
        assert_eq!(schema["required"], json!(["query"]));
        assert_eq!(schema["properties"]["limit"]["maximum"], 30);

        let tmp = std::env::temp_dir();
        let ctx = test_ctx(&tmp);
        assert!(t.validate_input(&json!({"query": "rust"}), &ctx).is_ok());
        assert!(t.validate_input(&json!({}), &ctx).is_err());
        assert!(t.validate_input(&json!({"query": "   "}), &ctx).is_err());
        assert!(t.validate_input(&json!({"query": "rust", "limit": 0}), &ctx).is_err());
        assert!(t.validate_input(&json!({"query": "rust", "limit": 31}), &ctx).is_err());
        assert!(t.validate_input(&json!({"query": "rust", "limit": 1.5}), &ctx).is_err());
        assert!(t.validate_input(&json!({"query": "rust", "recency": "decade"}), &ctx).is_err());
        assert!(t.validate_input(&json!({"query": "rust", "recency": "day"}), &ctx).is_ok());
        assert!(t.validate_input(&json!({"query": "rust", "mode": "weird"}), &ctx).is_err());
        assert!(t.validate_input(&json!({"query": "rust", "provider": 42}), &ctx).is_err());
    }

    #[tokio::test]
    async fn call_rejects_site_less_or_unknown_provider_offline() {
        let dir = std::env::temp_dir().join(format!("oxsy-wstool-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let ctx = test_ctx(&dir);
        let t = WebSearchTool::new();

        let r = t.call(json!({"query": "site:"}), &ctx).await.unwrap();
        assert!(r.is_error);

        let r2 = t.call(json!({"query": "rust", "provider": "nonexistent"}), &ctx).await.unwrap();
        assert!(r2.is_error);
        assert!(r2.content.contains("unknown search provider"));

        // Non-free source without API key fails cleanly before any network call.
        let r3 = t.call(json!({"query": "rust", "provider": "tavily"}), &ctx).await.unwrap();
        assert!(r3.is_error);
        assert!(r3.content.contains("TAVILY_API_KEY"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn formats_results_and_saves_full_json_when_truncated() {
        let dir = std::env::temp_dir().join(format!("oxsy-wsfmt-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let res = sample_response(25);
        let out = format_search_output("test query", 30, &res, 1_800, &dir);
        assert!(out.chars().count() <= 1_800);
        assert!(
            out.starts_with(
                "该工具会访问公网搜索服务，不受项目授权范围限制。\n\nSearch: \"test query\" via parallel (42ms, mode=failover), 25 results"
            ),
            "{out}"
        );
        assert!(out.contains("[1] Result 0"));
        assert!(out.contains("(date unknown)"));
        assert!(out.contains("Notes:\n- exa ignored domain filter (matched 0/5)"));
        assert!(out.contains("Full results saved to "));
        let saved_dir = dir.join("web_search");
        let files: Vec<_> = std::fs::read_dir(&saved_dir).unwrap().collect();
        assert_eq!(files.len(), 1);
        let content = std::fs::read_to_string(files[0].as_ref().unwrap().path()).unwrap();
        let loaded: super::super::SearchResponse = serde_json::from_str(&content).unwrap();
        assert_eq!(loaded.hits.len(), 25);
        assert_eq!(loaded.attempts, vec!["parallel: ok".to_string()]);

        let empty = super::super::SearchResponse { hits: vec![], ..res };
        let out2 = format_search_output("q", 10, &empty, 6_000, &dir);
        assert!(out2.contains("0 results"));
        assert!(out2.contains("Try broader or different keywords"));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
