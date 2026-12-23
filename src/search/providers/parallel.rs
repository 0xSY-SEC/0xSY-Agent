//! Parallel search provider (free MCP + keyed REST).

use super::{
    build_domain_query,     BROWSER_UA, ProviderCaps, ProviderCred, ProviderError, RawHit, SearchProvider, SearchRequest,
    endpoint_url, field_str, http_error, is_http_url, json_from_text, map_reqwest_err, mcp_call,
    read_checked_body, truncate_chars,
};
use serde_json::{Value, json};
use std::sync::OnceLock;
use std::time::Duration;

const DEFAULT_MCP_URL: &str = "https://search.parallel.ai/mcp";
const DEFAULT_REST_URL: &str = "https://api.parallel.ai/v1beta/search";

#[derive(Debug, Default)]
pub struct ParallelProvider;

impl ParallelProvider {
    pub fn new() -> Self {
        Self
    }
}

fn session_id() -> &'static str {
    static SESSION: OnceLock<String> = OnceLock::new();
    SESSION.get_or_init(|| {
        let hex = uuid::Uuid::new_v4().simple().to_string();
        hex[..24].to_string()
    })
}

pub(crate) fn parse_parallel_value(v: &Value, source: &str) -> Vec<RawHit> {
    let Some(items) = v.get("results").and_then(|r| r.as_array()) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in items {
        let url = field_str(item, "url");
        if !is_http_url(&url) {
            continue;
        }
        let snippet = match item.get("excerpts") {
            Some(Value::Array(arr)) => arr
                .iter()
                .filter_map(|x| x.as_str())
                .collect::<Vec<_>>()
                .join("\n"),
            Some(Value::String(s)) => s.clone(),
            _ => field_str(item, "snippet"),
        };
        out.push(RawHit {
            title: field_str(item, "title"),
            url,
            snippet: truncate_chars(&snippet, 800),
            published_at: field_str(item, "publish_date"),
            sources: vec![source.to_string()],
        });
    }
    out
}

#[async_trait::async_trait]
impl SearchProvider for ParallelProvider {
    fn id(&self) -> &'static str {
        "parallel"
    }

    fn supports_free(&self) -> bool {
        true
    }

    fn caps(&self, _keyed: bool) -> ProviderCaps {
        ProviderCaps { server_side_domains: true, server_side_recency: false }
    }

    async fn search(
        &self,
        req: &SearchRequest,
        cred: &ProviderCred,
        client: &reqwest::Client,
    ) -> Result<Vec<RawHit>, ProviderError> {
        let q = build_domain_query(req);
        if cred.use_keyed() {
            let key = cred.non_blank_key().unwrap_or("");
            let endpoint = endpoint_url(cred, DEFAULT_REST_URL);
            let mut body = json!({
                "objective": q,
                "search_queries": [q],
                "max_results": req.limit,
            });
            if !req.domains.is_empty() || !req.exclude_domains.is_empty() {
                let mut policy = serde_json::Map::new();
                if !req.domains.is_empty() {
                    policy.insert("include_domains".into(), json!(req.domains));
                }
                if !req.exclude_domains.is_empty() {
                    policy.insert("exclude_domains".into(), json!(req.exclude_domains));
                }
                body["source_policy"] = Value::Object(policy);
            }
            let fut = async {
                let resp = client
                    .post(&endpoint)
                    .header(reqwest::header::USER_AGENT, BROWSER_UA)
                    .header("x-api-key", key)
                    .header("parallel-beta", "search-extract-2025-10-10")
                    .json(&body)
                    .send()
                    .await
                    .map_err(map_reqwest_err)?;
                let status = resp.status();
                if !status.is_success() {
                    let retry = resp
                        .headers()
                        .get(reqwest::header::RETRY_AFTER)
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_string);
                    let text = resp.text().await.map_err(map_reqwest_err)?;
                    return Err(http_error(status.as_u16(), retry.as_deref(), &text, &[key]));
                }
                let text = read_checked_body(resp, &[key]).await?;
                let v = json_from_text(&text)
                    .ok_or_else(|| ProviderError::other("parallel: invalid JSON response"))?;
                Ok(parse_parallel_value(&v, self.id()))
            };
            return match tokio::time::timeout(Duration::from_secs(30), fut).await {
                Ok(r) => r,
                Err(_) => Err(ProviderError::timeout("parallel request timed out")),
            };
        }

        let endpoint = endpoint_url(cred, DEFAULT_MCP_URL);
        let args = json!({
            "objective": q,
            "search_queries": [q],
            "session_id": session_id(),
        });
        let text = mcp_call(client, &endpoint, "web_search", args, Duration::from_secs(30)).await?;
        let v = json_from_text(&text)
            .ok_or_else(|| ProviderError::other("parallel MCP: failed to parse search results JSON"))?;
        Ok(parse_parallel_value(&v, self.id()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::search::providers::FailureKind;

    #[test]
    fn parses_excerpts_array_and_string() {
        let v = json!({
            "search_id": "s1",
            "results": [
                {"url": "https://x.com/a/status/1", "title": "A", "excerpts": ["line1", "line2"], "publish_date": "2025-01-01"},
                {"url": "https://example.com/b", "title": "B", "excerpts": "only text", "publish_date": ""},
                {"url": "ftp://bad", "title": "skip", "excerpts": ["x"]}
            ]
        });
        let hits = parse_parallel_value(&v, "parallel");
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].snippet, "line1\nline2");
        assert_eq!(hits[0].sources, vec!["parallel".to_string()]);
        assert_eq!(hits[0].published_at, "2025-01-01");
        assert_eq!(hits[1].snippet, "only text");
    }

    #[tokio::test]
    async fn mcp_sse_and_is_error_do_not_cool_down() {
        use crate::search::health::HealthStore;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            for _ in 0..2 {
                if let Ok((mut stream, _)) = listener.accept().await {
                    let mut buf = vec![0u8; 8192];
                    let _ = stream.read(&mut buf).await;
                    let payload = "event: message\r\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"{\\\"results\\\":[{\\\"url\\\":\\\"https://x.com/1\\\",\\\"title\\\":\\\"T\\\",\\\"excerpts\\\":[\\\"ok\\\"]}]}\"}]}}\r\n\r\n";
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        payload.len(),
                        payload
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.shutdown().await;
                }
            }
        });

        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let endpoint = format!("http://{addr}/mcp");
        let text = mcp_call(&client, &endpoint, "web_search", json!({"q": "x"}), Duration::from_secs(5))
            .await
            .unwrap();
        let v = json_from_text(&text).unwrap();
        let hits = parse_parallel_value(&v, "parallel");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].url, "https://x.com/1");

        // Direct parse of isError envelope produces Other which health ignores.
        let err = super::super::parse_mcp_body(
            "data: {\"result\":{\"isError\":true,\"content\":[{\"type\":\"text\",\"text\":\"bad args\"}]}}\n",
        )
        .unwrap_err();
        assert_eq!(err.kind, FailureKind::Other);
        let health = HealthStore::new(None);
        health.record_failure("parallel", err.kind, &err.message, true, err.retry_after_ms);
        assert!(health.cooldown("parallel").is_none());
        server.abort();
    }
}
