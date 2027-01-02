//! Offline integration tests for candidate routing, failover, merge, circuit breaking and adapters.

use super::health::HealthStore;
use super::providers::{FailureKind, SearchRequest};
use super::{SearchEngine, SearchOptions};
use crate::config::{Config, SearchProviderConfig};
use axum::body::Body;
use axum::http::{HeaderMap, StatusCode, Uri, header};
use axum::response::Response;
use axum::Router;
use serde_json::{Value, json};
use std::sync::{Arc, Mutex};
use tokio::task::JoinHandle;

#[derive(Debug, Clone)]
struct Recorded {
    uri: String,
    headers: Vec<(String, String)>,
    body: String,
}

struct MockServer {
    base: String,
    requests: Arc<Mutex<Vec<Recorded>>>,
    handle: JoinHandle<()>,
}

impl Drop for MockServer {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

impl MockServer {
    fn url(&self, path: &str) -> String {
        format!("{}{}", self.base, path)
    }

    fn recorded(&self) -> Vec<Recorded> {
        self.requests.lock().unwrap().clone()
    }

    fn count_calls_containing(&self, needle: &str) -> usize {
        self.recorded().iter().filter(|r| r.uri.contains(needle)).count()
    }
}

async fn start_mock<F>(f: F) -> MockServer
where
    F: Fn(&str, &[(String, String)], &str) -> (u16, &'static str, String) + Send + Sync + 'static,
{
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let requests: Arc<Mutex<Vec<Recorded>>> = Arc::new(Mutex::new(Vec::new()));
    let recs = Arc::clone(&requests);
    let f = Arc::new(f);

    let app = Router::new().fallback(
        move |uri: Uri, headers: HeaderMap, body: String| {
            let recs = Arc::clone(&recs);
            let f = Arc::clone(&f);
            async move {
                let hdr_vec: Vec<(String, String)> = headers
                    .iter()
                    .map(|(k, v)| (k.as_str().to_ascii_lowercase(), v.to_str().unwrap_or("").to_string()))
                    .collect();
                recs.lock().unwrap().push(Recorded {
                    uri: uri.to_string(),
                    headers: hdr_vec.clone(),
                    body: body.clone(),
                });
                let uri_str = uri.to_string();
                let (code, ctype, text) = f(&uri_str, &hdr_vec, &body);
                Response::builder()
                    .status(StatusCode::from_u16(code).unwrap())
                    .header(header::CONTENT_TYPE, ctype)
                    .body(Body::from(text))
                    .unwrap()
            }
        },
    );

    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    MockServer { base: format!("http://{addr}"), requests, handle }
}

fn test_client() -> reqwest::Client {
    reqwest::Client::builder().no_proxy().build().unwrap()
}

fn engine_with(client: reqwest::Client, health: HealthStore) -> SearchEngine {
    SearchEngine::with_http_client(client, health)
}

fn mcp_body(inner_text: &str) -> String {
    json!({
        "jsonrpc": "2.0",
        "id": 1,
        "result": {"content": [{"type": "text", "text": inner_text}]}
    })
    .to_string()
}

fn parallel_payload(urls: &[&str]) -> String {
    let results: Vec<Value> = urls
        .iter()
        .enumerate()
        .map(|(i, u)| {
            json!({
                "title": format!("Parallel hit {i}"),
                "url": u,
                "excerpts": [format!("Excerpt for {u} about the searched topic")],
                "publish_date": "2026-12-20"
            })
        })
        .collect();
    json!({"search_id": "s1", "results": results}).to_string()
}

fn mocked_base_cfg() -> Config {
    let mut cfg = Config::default();
    for id in super::providers::known_provider_ids() {
        cfg.search_providers.insert(
            (*id).to_string(),
            SearchProviderConfig {
                api_key: None,
                base_url: Some("http://127.0.0.1:9/unmocked".to_string()),
                enabled: true,
            },
        );
    }
    cfg
}

fn set_base(cfg: &mut Config, id: &str, url: String, api_key: Option<&str>) {
    cfg.search_providers.insert(
        id.to_string(),
        SearchProviderConfig {
            api_key: api_key.map(str::to_string),
            base_url: Some(url),
            enabled: true,
        },
    );
}

fn opts(query: &str) -> SearchOptions {
    SearchOptions { query: query.to_string(), limit: 10, ..SearchOptions::default() }
}

#[test]
fn candidate_chain_layering_and_priority_rules() {
    let engine = SearchEngine::new();

    // No keys: free sources in default order.
    let cfg = Config::default();
    assert_eq!(engine.candidate_chain(&cfg).unwrap(), vec!["parallel", "anysearch", "exa"]);

    // Tavily key present: keyed first, then free sources.
    let mut keyed = Config::default();
    keyed.search_providers.insert(
        "tavily".into(),
        SearchProviderConfig { api_key: Some("tv-key".into()), base_url: None, enabled: true },
    );
    assert_eq!(
        engine.candidate_chain(&keyed).unwrap(),
        vec!["tavily", "parallel", "anysearch", "exa"]
    );

    // Disable free fallback when allow_free is false.
    let mut no_free = keyed.clone();
    no_free.search_allow_free_fallback = false;
    assert_eq!(engine.candidate_chain(&no_free).unwrap(), vec!["tavily"]);

    // Searxng base_url counts as configured self-hosted credential.
    let mut sx = Config::default();
    sx.search_allow_free_fallback = false;
    sx.search_providers.insert(
        "searxng".into(),
        SearchProviderConfig { api_key: None, base_url: Some("http://localhost:8888".into()), enabled: true },
    );
    assert_eq!(engine.candidate_chain(&sx).unwrap(), vec!["searxng"]);

    // Explicit priority order, dedup, unknown/disabled/unkeyed non-free skipped.
    let mut prio = keyed.clone();
    prio.search_priority = vec![
        "parallel".into(),
        "brave".into(), // non-free without key -> skipped
        "tavily".into(),
        "exa".into(),
        "parallel".into(), // duplicate -> skipped
        "unknown-provider".into(),
    ];
    prio.search_disabled = vec!["EXA".into()];
    assert_eq!(engine.candidate_chain(&prio).unwrap(), vec!["parallel", "tavily"]);

    // Per-provider enabled=false respected.
    let mut disabled_cfg = cfg.clone();
    disabled_cfg.search_providers.insert(
        "anysearch".into(),
        SearchProviderConfig { api_key: None, base_url: None, enabled: false },
    );
    assert_eq!(
        engine.candidate_chain(&disabled_cfg).unwrap(),
        vec!["parallel", "exa"]
    );
}

#[tokio::test]
async fn explicit_provider_validation_errors() {
    let engine = engine_with(test_client(), HealthStore::new(None));
    let cfg = Config::default();

    let mut o = opts("rust");
    o.provider = Some("not-a-provider".into());
    let err = engine.search(&cfg, o).await.unwrap_err();
    assert!(err.contains("unknown search provider 'not-a-provider'"));
    assert!(err.contains("tavily"));

    let mut o2 = opts("rust");
    o2.provider = Some("tavily".into());
    let err2 = engine.search(&cfg, o2).await.unwrap_err();
    assert!(err2.contains("TAVILY_API_KEY"), "{err2}");

    let mut o3 = opts("rust");
    o3.provider = Some("searxng".into());
    let err3 = engine.search(&cfg, o3).await.unwrap_err();
    assert!(err3.contains("SEARXNG_URL"), "{err3}");

    // Disabled explicit source errors.
    let mut disabled_cfg = cfg.clone();
    disabled_cfg.search_disabled = vec!["parallel".into()];
    let mut o4 = opts("rust");
    o4.provider = Some("parallel".into());
    let err4 = engine.search(&disabled_cfg, o4).await.unwrap_err();
    assert!(err4.contains("disabled"), "{err4}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failover_500_switches_to_next_provider() {
    let server = start_mock(|path, _hdr, body| {
        if path.contains("parallel") {
            let v: Value = serde_json::from_str(body).unwrap();
            assert_eq!(v["method"], "tools/call");
            assert_eq!(v["params"]["name"], "web_search");
            assert!(v["params"]["arguments"]["objective"].is_string());
            assert!(v["params"]["arguments"]["session_id"].as_str().unwrap().len() == 24);
            (200, "application/json", mcp_body(&parallel_payload(&["https://example.com/a", "https://example.com/b"])))
        } else {
            (500, "text/plain", "internal server error".into())
        }
    })
    .await;

    let mut cfg = mocked_base_cfg();
    cfg.search_priority = vec!["exa".into(), "parallel".into()];
    set_base(&mut cfg, "exa", server.url("/exa"), None);
    set_base(&mut cfg, "parallel", server.url("/parallel"), None);

    let engine = engine_with(test_client(), HealthStore::new(None));
    let res = engine.search(&cfg, opts("rust async")).await.unwrap();
    assert_eq!(res.providers_used, vec!["parallel".to_string()]);
    assert_eq!(res.hits.len(), 2);
    assert!(res.hits.iter().all(|h| h.sources == vec!["parallel".to_string()]));
    assert!(res.attempts.iter().any(|a| a.starts_with("exa: error")), "{:?}", res.attempts);
    assert_eq!(res.mode, "failover");
    let recorded = server.recorded();
    let parallel_reqs: Vec<_> = recorded.iter().filter(|r| r.uri.contains("/parallel")).collect();
    assert_eq!(parallel_reqs.len(), 1);
    assert!(parallel_reqs[0].body.contains("web_search"), "recorded body should contain MCP tool name");
    assert!(parallel_reqs[0].headers.iter().any(|(k, v)| k == "accept" && v.contains("application/json")));
    // Single 5xx strike does not cool Exa down yet.
    assert!(engine.health().cooldown("exa").is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn empty_results_continue_failover_and_all_empty_is_ok() {
    // Case 1: A returns 200 with empty results -> B succeeds.
    let server = start_mock(|_p, _h, body| {
        if body.contains("exa") || body.contains("web_search_exa") {
            (200, "application/json", mcp_body("{\"results\":[]}"))
        } else {
            (200, "application/json", mcp_body(&parallel_payload(&["https://example.com/ok"])))
        }
    })
    .await;

    let mut cfg = mocked_base_cfg();
    set_base(&mut cfg, "exa", server.url("/exa"), None);
    set_base(&mut cfg, "parallel", server.url("/parallel"), None);

    let engine = engine_with(test_client(), HealthStore::new(None));
    let mut o = opts("anything");
    o.provider = Some("exa,parallel".into());
    let res = engine.search(&cfg, o.clone()).await.unwrap();
    assert_eq!(res.hits.len(), 1);
    assert_eq!(res.providers_used, vec!["parallel".to_string()]);
    assert_eq!(server.count_calls_containing("/exa"), 1);

    // Case 2: all sources return 200 empty -> Ok with empty hits (not an error).
    let empty_server = start_mock(|_p, _h, _b| {
        (200, "application/json", mcp_body("{\"results\":[]}"))
    })
    .await;
    let mut cfg2 = mocked_base_cfg();
    set_base(&mut cfg2, "parallel", empty_server.url("/p"), None);
    set_base(&mut cfg2, "exa", empty_server.url("/e"), None);
    let engine2 = engine_with(test_client(), HealthStore::new(None));
    let res2 = engine2.search(&cfg2, o).await.unwrap();
    assert!(res2.hits.is_empty());

    // Case 3: all sources return 500 -> Err.
    let fail_server = start_mock(|_p, _h, _b| (500, "text/plain", "boom".into())).await;
    let mut cfg3 = mocked_base_cfg();
    set_base(&mut cfg3, "parallel", fail_server.url("/p"), None);
    set_base(&mut cfg3, "exa", fail_server.url("/e"), None);
    let engine3 = engine_with(test_client(), HealthStore::new(None));
    let mut o3 = opts("x");
    o3.provider = Some("exa,parallel".into());
    let err3 = engine3.search(&cfg3, o3).await.unwrap_err();
    assert!(err3.contains("all search providers failed"), "{err3}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exa_domain_hijack_is_rejected_without_tripping_breaker() {
    let server = start_mock(|path, _h, _b| {
        if path.contains("exa") {
            let urls: Vec<String> = (0..5).map(|i| format!("https://offtopic-site{i}.example.org/p/{i}")).collect();
            let refs: Vec<&str> = urls.iter().map(String::as_str).collect();
            // Use SSE envelope for Exa to cover SSE parsing on engine path too.
            let inner = json!({"results": refs.iter().map(|u| json!({"title": "other", "url": u, "text": "body"})).collect::<Vec<_>>() }).to_string();
            let envelope = mcp_body(&inner);
            let sse = format!("event: message\ndata: {envelope}\n\n");
            (200, "text/event-stream", sse)
        } else {
            (200, "application/json", mcp_body(&parallel_payload(&[
                "https://x.com/user1/status/111",
                "https://twitter.com/user2/status/222",
                "https://x.com/user3/status/333",
            ])))
        }
    })
    .await;

    let mut cfg = mocked_base_cfg();
    cfg.search_priority = vec!["exa".into(), "parallel".into()];
    set_base(&mut cfg, "exa", server.url("/exa"), None);
    set_base(&mut cfg, "parallel", server.url("/parallel"), None);

    let health = HealthStore::new(None);
    let engine = engine_with(test_client(), health);
    let mut o = opts("something");
    o.domains = vec!["x.com".into()];
    let res = engine.search(&cfg, o).await.unwrap();

    assert_eq!(res.providers_used, vec!["parallel".to_string()]);
    assert_eq!(res.hits.len(), 3);
    assert!(res.hits.iter().all(|h| h.url.contains("x.com/") || h.url.contains("twitter.com/")));
    assert!(engine.health().cooldown("exa").is_none(), "domain hijack must NOT trip circuit breaker");
    assert!(
        res.warnings.iter().any(|w| w.contains("exa ignored domain filter")),
        "expected domain filter warning, got {:?}",
        res.warnings
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn merge_mode_dedups_and_ranks_consensus_first() {
    let shared = "https://example.com/shared";
    let server = start_mock(move |path, _h, _b| {
        if path.contains("exa") {
            let text = format!(
                "Title: Shared\nURL: {shared}?utm_source=exa\nPublished: 2026-12-19\nHighlights:\nExa longer snippet explaining the shared topic in detail with extra examples and context\n\nTitle: Exa Only\nURL: https://exa-only.example.net/1\nHighlights:\nonly exa"
            );
            (200, "application/json", mcp_body(&text))
        } else {
            (200, "application/json", mcp_body(&parallel_payload(&[shared, "https://p-only.example.net/1"])))
        }
    })
    .await;

    let mut cfg = mocked_base_cfg();
    cfg.search_mode = "merge".to_string();
    cfg.search_merge_sources = 2;
    set_base(&mut cfg, "parallel", server.url("/parallel"), None);
    set_base(&mut cfg, "exa", server.url("/exa"), None);

    let engine = engine_with(test_client(), HealthStore::new(None));
    let mut o = opts("shared topic");
    o.provider = Some("parallel,exa".into());
    o.mode = Some("merge".into());
    let res = engine.search(&cfg, o).await.unwrap();

    assert_eq!(res.mode, "merge");
    assert_eq!(res.providers_used.len(), 2);
    assert_eq!(res.hits.len(), 3, "overlapping URL must be deduplicated");
    assert_eq!(res.hits[0].url, "https://example.com/shared");
    assert_eq!(res.hits[0].sources.len(), 2);
    assert!(res.hits[0].snippet.contains("Exa longer snippet"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auth_failure_warns_and_explicit_single_cooldown_still_probes() {
    let server = start_mock(|path, _h, _b| {
        if path.contains("tavily") {
            (401, "application/json", "{\"error\":\"bad key\"}".into())
        } else {
            (200, "application/json", mcp_body(&parallel_payload(&["https://example.com/fine"])))
        }
    })
    .await;

    // 1) Auth failure triggers Auth cooldown + warning.
    let mut cfg = mocked_base_cfg();
    set_base(&mut cfg, "tavily", server.url("/tavily"), Some("secret-tavily-key-123"));
    set_base(&mut cfg, "parallel", server.url("/parallel"), None);
    let engine = engine_with(test_client(), HealthStore::new(None));
    let mut o = opts("hello");
    o.provider = Some("tavily,parallel".into());
    let res = engine.search(&cfg, o).await.unwrap();
    assert_eq!(res.providers_used, vec!["parallel".to_string()]);
    assert!(res.warnings.iter().any(|w| w.contains("tavily auth failed (check API key)")));
    let cd = engine.health().cooldown("tavily").expect("tavily should be in auth cooldown");
    assert!(cd.remaining_ms > 4 * 60 * 1000 && cd.remaining_ms <= 5 * 60 * 1000);
    // Key never leaks into attempts or warnings.
    assert!(!format!("{:?}{:?}", res.attempts, res.warnings).contains("secret-tavily-key-123"));

    // 2) Explicit single cooling-down source is tried anyway with warning.
    engine.health().record_failure("parallel", FailureKind::RateLimit, "429", true, None);
    let mut o2 = opts("hello again");
    o2.provider = Some("parallel".into());
    let res2 = engine.search(&cfg, o2).await.unwrap();
    assert_eq!(res2.hits.len(), 1);
    assert!(res2.warnings.iter().any(|w| w.contains("in cooldown") && w.contains("trying anyway")));
    // Successful probe clears the cooldown.
    assert!(engine.health().cooldown("parallel").is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn all_cooling_candidates_probe_with_warning_and_limit_validation() {
    let server = start_mock(|_p, _h, _b| {
        (200, "application/json", mcp_body(&parallel_payload(&["https://example.com/probe"])))
    })
    .await;

    let mut cfg = mocked_base_cfg();
    cfg.search_priority = vec!["parallel".into()];
    set_base(&mut cfg, "parallel", server.url("/parallel"), None);

    let health = HealthStore::new(None);
    health.record_failure("parallel", FailureKind::Quota, "402", true, None);
    let engine = engine_with(test_client(), health);

    let mut o = opts("probe");
    o.provider = None; // automatic chain -> all cooling -> warning + probe.
    let res = engine.search(&cfg, o).await.unwrap();
    assert_eq!(res.hits.len(), 1);
    assert!(res.warnings.iter().any(|w| w.contains("all candidate providers are cooling down")));

    let mut bad_rec = opts("probe");
    bad_rec.recency = Some("decade".into());
    assert!(engine.search(&cfg, bad_rec).await.is_err());

    let mut bad_mode = opts("probe");
    bad_mode.mode = Some("random".into());
    assert!(engine.search(&cfg, bad_mode).await.is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn anti_hijack_only_is_reported_as_failure_not_clean_empty() {
    // Exa ignores the domain filter (rejected), parallel fails with 500. The search must
    // report an error instead of an is_error=false empty list, and exa must not be tripped.
    let server = start_mock(|path, _h, _b| {
        if path.contains("exa") {
            let urls: Vec<String> = (0..5).map(|i| format!("https://offtopic{i}.example.org/p")).collect();
            let refs: Vec<&str> = urls.iter().map(String::as_str).collect();
            let inner = json!({"results": refs.iter().map(|u| json!({"title": "other", "url": u, "text": "body"})).collect::<Vec<_>>()}).to_string();
            (200, "application/json", mcp_body(&inner))
        } else {
            (500, "text/plain", "boom".into())
        }
    })
    .await;

    let mut cfg = mocked_base_cfg();
    cfg.search_priority = vec!["exa".into(), "parallel".into()];
    set_base(&mut cfg, "exa", server.url("/exa"), None);
    set_base(&mut cfg, "parallel", server.url("/parallel"), None);

    let engine = engine_with(test_client(), HealthStore::new(None));
    let mut o = opts("something");
    o.domains = vec!["x.com".into()];
    let err = engine.search(&cfg, o).await.unwrap_err();
    assert!(err.contains("all search providers failed"), "{err}");
    assert!(err.contains("domain filter ignored"), "attempt should note the rejection: {err}");
    assert!(engine.health().cooldown("exa").is_none(), "anti-hijack must not trip the breaker");
}

/// Start a TCP listener that accepts connections and never sends a response; used to model
/// a hanging provider without blocking any runtime worker thread.
async fn start_hanging_server() -> (String, JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((stream, _)) = listener.accept().await {
            held.push(stream);
        }
    });
    (format!("http://{addr}"), handle)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn overall_timeout_after_clean_empty_returns_empty_and_records_timeout_strike() {
    let empty_server = start_mock(|_path, _h, _b| {
        (200, "application/json", mcp_body("{\"results\":[]}"))
    })
    .await;
    let (hang_base, hang_handle) = start_hanging_server().await;

    let mut cfg = mocked_base_cfg();
    cfg.search_priority = vec!["exa".into(), "parallel".into()];
    set_base(&mut cfg, "exa", empty_server.url("/exa"), None);
    set_base(&mut cfg, "parallel", format!("{hang_base}/parallel"), None);

    // Generous deadline so the fast empty provider reliably completes before it fires.
    let engine = engine_with(test_client(), HealthStore::new(None)).with_overall_timeout_ms(800);
    let res = engine.search(&cfg, opts("timeout after empty")).await.unwrap();
    assert!(res.hits.is_empty(), "clean empty from exa must win over the timeout: {:?}", res.hits);
    assert!(
        res.attempts.iter().any(|a| a.contains("exa: ok (0 results)")),
        "attempts: {:?}",
        res.attempts
    );
    assert_eq!(
        engine.health().strikes("parallel"),
        1,
        "provider dropped by the overall timeout must accrue a timeout strike"
    );
    assert!(engine.health().cooldown("parallel").is_none(), "first strike does not cool down yet");
    hang_handle.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn overall_timeout_without_empty_is_error_and_trips_breaker_after_two_strikes() {
    let (hang_base, hang_handle) = start_hanging_server().await;
    let mut cfg = mocked_base_cfg();
    set_base(&mut cfg, "exa", format!("{hang_base}/exa"), None);

    let engine = engine_with(test_client(), HealthStore::new(None)).with_overall_timeout_ms(100);
    let mut o = opts("hang");
    o.provider = Some("exa".into());
    let err = engine.search(&cfg, o.clone()).await.unwrap_err();
    assert!(err.contains("search timed out after 100ms"), "{err}");
    assert!(err.contains("in-flight: exa"), "{err}");
    assert_eq!(engine.health().strikes("exa"), 1);

    // A second timeout in the same window trips the breaker for the hanging provider.
    let _ = engine.search(&cfg, o).await.unwrap_err();
    assert_eq!(engine.health().strikes("exa"), 2);
    assert!(engine.health().cooldown("exa").is_some(), "repeated overall timeouts should cool down");
    hang_handle.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn keyed_rest_adapters_hit_mock_endpoints_with_expected_params() {
    let server = start_mock(|path, headers, body| {
        if path == "/tavily" {
            let v: Value = serde_json::from_str(body).unwrap();
            assert_eq!(v["api_key"], "tv-secret");
            assert_eq!(v["days"], 7);
            assert_eq!(v["include_domains"], json!(["example.com"]));
            assert!(v.get("url").is_none());
            (200, "application/json", json!({"results": [{"title": "TV", "url": "https://example.com/tv", "content": "tv body", "published_date": "2026-12-20"}]}).to_string())
        } else if path.starts_with("/brave") {
            let token = headers.iter().find(|(k, _)| k == "x-subscription-token").map(|(_, v)| v.as_str());
            assert_eq!(token, Some("br-secret"));
            assert!(headers.iter().all(|(k, _)| k != "authorization"));
            assert!(path.contains("freshness=pd"));
            assert!(path.contains("count=20"));
            assert!(path.contains("q="));
            (200, "application/json", json!({"web": {"results": [{"title": "BR", "url": "https://example.com/br", "description": "br desc", "age": "2 days ago", "page_age": "2026-12-21"}]}}).to_string())
        } else if path.starts_with("/sx/search") {
            let token = headers.iter().find(|(k, _)| k == "authorization").map(|(_, v)| v.as_str());
            assert_eq!(token, Some("Bearer sx-token"));
            assert!(path.contains("format=json"));
            (200, "application/json", json!({"results": [{"title": "SX", "url": "https://example.com/sx", "content": "sx body", "publishedDate": "2026-12-22"}]}).to_string())
        } else {
            (404, "text/plain", "not found".into())
        }
    })
    .await;

    let client = test_client();
    let req = SearchRequest {
        query: "rust".into(),
        raw_query: "rust".into(),
        limit: 25,
        recency: Some("week".into()),
        domains: vec!["example.com".into()],
        exclude_domains: vec![],
        path_filters: vec![],
        exclude_path_filters: vec![],
    };

    use super::providers::SearchProvider;
    use super::providers::brave::BraveProvider;
    use super::providers::searxng::SearxngProvider;
    use super::providers::tavily::TavilyProvider;

    let tv = TavilyProvider::new();
    let tv_hits = tv
        .search(&req, &super::providers::ProviderCred { api_key: Some("tv-secret".into()), base_url: Some(server.url("/tavily")), keyed: true }, &client)
        .await
        .unwrap();
    assert_eq!(tv_hits.len(), 1);
    assert_eq!(tv_hits[0].published_at, "2026-12-20");
    assert_eq!(tv_hits[0].sources, vec!["tavily".to_string()]);

    let mut brave_req = req.clone();
    brave_req.recency = Some("day".into());
    brave_req.limit = 25;
    let br_hits = BraveProvider::new()
        .search(&brave_req, &super::providers::ProviderCred { api_key: Some("br-secret".into()), base_url: Some(server.url("/brave")), keyed: true }, &client)
        .await
        .unwrap();
    assert_eq!(br_hits.len(), 1);
    assert_eq!(br_hits[0].published_at, "2026-12-21");

    let sx_hits = SearxngProvider::new()
        .search(&req, &super::providers::ProviderCred { api_key: Some("sx-token".into()), base_url: Some(server.url("/sx")), keyed: true }, &client)
        .await
        .unwrap();
    assert_eq!(sx_hits.len(), 1);
    assert_eq!(sx_hits[0].snippet, "sx body");
    assert_eq!(sx_hits[0].published_at, "2026-12-22");
}

#[tokio::test]
async fn search_provider_endpoints_reject_metadata_and_non_http_schemes() {
    use super::providers::validate_search_endpoint;
    assert!(
        validate_search_endpoint("https://93.184.216.34/search").await.is_ok(),
        "public literal endpoints stay allowed"
    );
    assert!(
        validate_search_endpoint("http://127.0.0.1:8888/search").await.is_ok(),
        "self-hosted loopback endpoints stay allowed"
    );
    for bad in [
        "http://169.254.169.254/latest/meta-data/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://[fd00:ec2::254]/latest",
        "http://[64:ff9b::a9fe:a9fe]/",
        "http://100.100.100.200/latest/meta-data/",
        "file:///etc/passwd",
        "gopher://127.0.0.1/",
        "",
    ] {
        assert!(validate_search_endpoint(bad).await.is_err(), "{bad} must be rejected");
    }
    // DNS failures fail closed (never hand an unvalidated hostname to the HTTP stack).
    let err = validate_search_endpoint("http://no-such-host.invalid/search").await.unwrap_err();
    assert!(err.message.contains("provider endpoint blocked"), "{}", err.message);
}

#[tokio::test]
async fn pinned_search_client_connects_to_validated_address_not_dns() {
    use super::providers::build_pinned_search_client;
    let server = start_mock(|_path, _h, _b| {
        (200, "application/json", mcp_body("{\"results\":[]}"))
    })
    .await;
    let addr: std::net::SocketAddr = server.base.trim_start_matches("http://").parse().unwrap();
    // `.invalid` never resolves via DNS; the client must connect to the pinned loopback address.
    let url = format!("http://search-pinned.invalid:{}/mcp", addr.port());
    let client = build_pinned_search_client(&url, &[addr]).unwrap();
    let resp = client.get(&url).send().await.unwrap();
    assert_eq!(resp.status().as_u16(), 200);
    assert_eq!(server.recorded().len(), 1);
}

#[tokio::test]
async fn oversized_search_provider_response_is_rejected() {
    let big = "x".repeat(super::providers::MAX_SEARCH_RESPONSE_BYTES + 1024);
    let server = start_mock(move |_path, _h, _b| {
        (200, "application/json", big.clone())
    })
    .await;
    let req = SearchRequest {
        query: "rust".into(),
        raw_query: "rust".into(),
        limit: 10,
        recency: None,
        domains: vec![],
        exclude_domains: vec![],
        path_filters: vec![],
        exclude_path_filters: vec![],
    };

    use super::providers::SearchProvider;
    use super::providers::tavily::TavilyProvider;
    let err = TavilyProvider::new()
        .search(
            &req,
            &super::providers::ProviderCred {
                api_key: Some("tv-secret".into()),
                base_url: Some(server.url("/tavily")),
                keyed: true,
            },
            &test_client(),
        )
        .await
        .unwrap_err();
    assert!(err.message.contains("response body too large"), "{}", err.message);

    let err = super::providers::mcp_call(
        &test_client(),
        &server.url("/mcp"),
        "web_search",
        json!({"q": "x"}),
        std::time::Duration::from_secs(5),
    )
    .await
    .unwrap_err();
    assert!(err.message.contains("response body too large"), "{}", err.message);
}
