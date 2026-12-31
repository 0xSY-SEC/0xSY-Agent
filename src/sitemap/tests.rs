//! Integration and unit tests for sitemap store, persistence, tool and HTTP/SSE API contract.

use super::index::{ChildrenParams, SiteMapStore, TreeParams};
use super::{SitemapConfig, SiteMapTool};
use crate::agents::testing::{ScriptedProvider, TempDir};
use crate::browser::fake::FakeSidecar;
use crate::browser::{BrowserManagerConfig, BrowserPool};
use crate::config::{Config, FileSettings};
use crate::mcp::McpManager;
use crate::tools::{BrowserTool, Tool, ToolContext, ToolRegistry};
use crate::traffic::{TrafficConfig, TrafficFilter, TrafficState, TrafficStore};
use crate::web::{WebState, router};
use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tower::ServiceExt;

#[derive(Clone, Copy, Default)]
struct Tag<'a> {
    sid: Option<&'a str>,
    inst: Option<&'a str>,
    tab: Option<&'a str>,
    owner: Option<&'a str>,
}

fn req_phase(key: &str, method: &str, url: &str, req_body: &str, ts: u64, tab: Option<&str>, owner: Option<&str>) -> Value {
    json!({
        "key": key,
        "phase": "request",
        "tab_id": tab,
        "owner": owner,
        "request": {
            "method": method,
            "url": url,
            "headers": { "Accept": "*/*" },
            "body": req_body,
            "body_encoding": "text",
            "timestamp_ms": ts,
        }
    })
}

fn res_phase(key: &str, status: u16, rt: &str, mime: &str, body: &str, tab: Option<&str>, owner: Option<&str>) -> Value {
    json!({
        "key": key,
        "phase": "response",
        "tab_id": tab,
        "owner": owner,
        "response": {
            "status": status,
            "status_text": "OK",
            "headers": { "Content-Type": mime },
            "mime": mime,
            "resource_type": rt,
            "body": body,
            "body_encoding": "text",
            "body_truncated": false,
            "encoded_data_length": body.len(),
            "timing": { "duration_ms": 15.5, "ttfb_ms": 5.0 }
        }
    })
}

fn traffic_id_of(traffic: &TrafficStore, key: &str) -> u64 {
    traffic
        .query(&TrafficFilter { limit: 50_000, ..TrafficFilter::default() })
        .into_iter()
        .find(|s| s.key == key)
        .unwrap_or_else(|| panic!("traffic key {key} not found"))
        .id
}

#[allow(clippy::too_many_arguments)]
fn ingest_traffic(
    traffic: &TrafficStore,
    key: &str,
    method: &str,
    url: &str,
    rt: &str,
    mime: &str,
    status: u16,
    body: &str,
    tag: Tag<'_>,
    ts: u64,
) -> u64 {
    ingest_traffic_project(traffic, key, method, url, rt, mime, status, body, tag, ts, None)
}

#[allow(clippy::too_many_arguments)]
fn ingest_traffic_project(
    traffic: &TrafficStore,
    key: &str,
    method: &str,
    url: &str,
    rt: &str,
    mime: &str,
    status: u16,
    body: &str,
    tag: Tag<'_>,
    ts: u64,
    project_id: Option<&str>,
) -> u64 {
    assert!(traffic.handle_notification_for_project(
        &req_phase(key, method, url, "", ts, tag.tab, tag.owner),
        tag.sid,
        tag.inst,
        project_id,
    ));
    assert!(traffic.handle_notification_for_project(
        &res_phase(key, status, rt, mime, body, tag.tab, tag.owner),
        tag.sid,
        tag.inst,
        project_id,
    ));
    traffic_id_of(traffic, key)
}

fn mem_store(traffic: &Arc<TrafficStore>) -> Arc<SiteMapStore> {
    SiteMapStore::new(SitemapConfig::default(), traffic.clone())
}

fn feed_detail(store: &SiteMapStore, traffic: &TrafficStore, id: u64) {
    let d = traffic.get(id).expect("detail present");
    assert_eq!(d.summary.state, TrafficState::Complete);
    store.ingest_detail(&d);
}

fn in_mem_pool(traffic: &Arc<TrafficStore>) -> Arc<BrowserPool> {
    let dir = std::env::temp_dir().join(format!("sitemap-pool-{}", uuid::Uuid::new_v4()));
    Arc::new(BrowserPool::new(
        BrowserManagerConfig::default(),
        traffic.clone(),
        dir.join("profiles"),
        dir.join("screenshots"),
    ))
}

fn test_tool_ctx(session_id: Option<&str>, caller_id: Option<&str>, dir: &Path) -> ToolContext {
    ToolContext {
        caller_id: caller_id.map(str::to_string),
        session_id: session_id.map(str::to_string),
        project_id: None,
        cwd: dir.to_path_buf(),
        bash_timeout_ms: 5_000,
        max_result_size_chars: 30_000,
        tool_output_dir: dir.join("tool-output"),
        parent_agent: None,
        parent_tool_use_id: None,
        subagent_event_tx: None,
        skills: None,
        tasks: None,
        tools: None,
        traffic: None,
    }
}

fn children_params(parent_kind: &str, inst: &str, site: &str) -> ChildrenParams {
    ChildrenParams {
        parent_kind: parent_kind.to_string(),
        browser_instance: inst.to_string(),
        site: site.to_string(),
        script: None,
        view: "paths".to_string(),
        offset: 0,
        limit: 120,
        q: None,
        source: "all".to_string(),
        include_assets: false,
        hide_third_party: true,
        project_id: None,
    }
}

fn tree_params(inst: &str, site: &str) -> TreeParams {
    TreeParams {
        browser_instance: inst.to_string(),
        site: site.to_string(),
        prefix: String::new(),
        script: None,
        q: None,
        flat: false,
        source: "all".to_string(),
        include_assets: false,
        sort: "count".to_string(),
        offset: 0,
        limit: 100,
        project_id: None,
    }
}

fn build_tree_fixture() -> (Arc<TrafficStore>, Arc<SiteMapStore>) {
    let traffic = Arc::new(TrafficStore::new(TrafficConfig::default()));
    let store = mem_store(&traffic);
    let tag = Tag { sid: Some("s1"), inst: Some("inst"), tab: Some("t"), owner: None };
    let js = r#"
fetch('/api/users/list');
fetch('/api/users/save');
fetch('/api/users/delete');
fetch('/api/orders/export');
fetch('/api/orders/upload');
fetch('/api/auth/login');
fetch('/v1/items/query');
fetch('/health');
fetch('/login');
"#;
    let sid = ingest_traffic(&traffic, "t-js", "GET", "https://t.test/app.js", "Script", "application/javascript", 200, js, tag, 1000);
    feed_detail(&store, &traffic, sid);
    for (i, (key, url, status)) in [
        ("t-get", "https://t.test/api/users/get", 200u16),
        ("t-only", "https://t.test/api/traffic-only", 200),
        ("t-secret", "https://t.test/api/secret/get", 403),
        ("t-root-api", "https://t.test/api", 201),
    ]
    .into_iter()
    .enumerate()
    {
        let id = ingest_traffic(&traffic, key, "GET", url, "XHR", "application/json", status, "{}", tag, 2000 + i as u64);
        feed_detail(&store, &traffic, id);
    }
    (traffic, store)
}

fn assert_sitemap_node_shape(n: &Value) {    let obj = n.as_object().expect("node object");
    let expected: BTreeSet<&str> = [
        "id", "kind", "parent_id", "label", "title", "url", "path", "stats", "browser", "script", "endpoint",
    ]
    .into_iter()
    .collect();
    let actual: BTreeSet<&str> = obj.keys().map(|k| k.as_str()).collect();
    assert_eq!(actual, expected, "SitemapNode top-level keys must match contract");
    assert!(n["id"].as_str().is_some_and(|s| !s.is_empty()));
    assert!(matches!(
        n["kind"].as_str().unwrap_or(""),
        "browser" | "site" | "script" | "endpoint"
    ));
    let stats = n["stats"].as_object().expect("stats object");
    for key in ["scripts", "endpoints", "hidden", "pages", "unauthorized", "size_bytes", "child_count", "remaining"] {
        assert!(stats.get(key).and_then(Value::as_u64).is_some(), "stats.{key} numeric");
    }
    assert!(n["browser"].is_null() || n["kind"] == "browser");
    assert!(n["script"].is_null() || n["kind"] == "script");
    assert!(n["endpoint"].is_null() || n["kind"] == "endpoint");
}

async fn call_tool(tool: &SiteMapTool, input: Value, ctx: &ToolContext) -> Value {
    let r = tool.call(input, ctx).await.expect("tool call ok");
    assert!(!r.is_error, "unexpected tool error: {}", r.content);
    serde_json::from_str(&r.content).unwrap_or_else(|e| panic!("tool output not valid JSON ({e}): {}", r.content))
}

// ---------------------------------------------------------------------------
// Config & TrafficStore helpers
// ---------------------------------------------------------------------------

#[test]
fn config_defaults_file_layers_and_env_for_sitemap_and_script_body() {
    let no_env = |_: &str| None;
    let default_cfg = Config::resolve(Path::new("/tmp"), None, None, no_env).unwrap();
    assert_eq!(default_cfg.traffic_script_max_body_bytes, 5 * 1024 * 1024);
    assert!(default_cfg.sitemap_enabled);
    assert!(default_cfg.sitemap_persist);
    assert_eq!(
        crate::traffic::TrafficConfig::from_config(&default_cfg).script_max_body_bytes,
        5 * 1024 * 1024
    );
    let sc = SitemapConfig::from_config(&default_cfg);
    assert!(sc.enabled && sc.persist);
    assert_eq!(sc.script_max_body_bytes, 5 * 1024 * 1024);
    assert!(sc.persist_dir.ends_with("sitemap"));
    assert!(!SitemapConfig::default().persist, "Default SitemapConfig keeps tests in-memory");

    let json = r#"{
        "traffic_script_max_body_bytes": 7000000,
        "sitemap_enabled": false,
        "sitemap_persist": false,
        "traffic": { "script_max_body_bytes": 8000000 }
    }"#;
    let fs: FileSettings = serde_json::from_str(json).unwrap();
    let layered = Config::resolve(Path::new("/tmp"), None, Some(&fs), no_env).unwrap();
    assert_eq!(layered.traffic_script_max_body_bytes, 7_000_000, "flat key wins over nested traffic object");
    assert!(!layered.sitemap_enabled);
    assert!(!layered.sitemap_persist);

    let fs2: FileSettings = serde_json::from_str(r#"{ "traffic": { "script_max_body_bytes": 8000000 } }"#).unwrap();
    let layered2 = Config::resolve(Path::new("/tmp"), None, Some(&fs2), no_env).unwrap();
    assert_eq!(layered2.traffic_script_max_body_bytes, 8_000_000);

    let env = |name: &str| match name {
        "OXSY_TRAFFIC_SCRIPT_MAX_BODY_BYTES" => Some("3145728".to_string()),
        "OXSY_SITEMAP_ENABLED" => Some("yes".to_string()),
        "OXSY_SITEMAP_PERSIST" => Some("0".to_string()),
        _ => None,
    };
    let with_env = Config::resolve(Path::new("/tmp"), None, Some(&fs), env).unwrap();
    assert_eq!(with_env.traffic_script_max_body_bytes, 3_145_728);
    assert!(with_env.sitemap_enabled);
    assert!(!with_env.sitemap_persist);

    let bad_env = |name: &str| (name == "OXSY_SITEMAP_ENABLED").then(|| "maybe".to_string());
    assert!(Config::resolve(Path::new("/tmp"), None, None, bad_env).is_err());
}

#[test]
fn traffic_summaries_returns_recent_window_in_ascending_order() {
    let traffic = TrafficStore::new(TrafficConfig::default());
    for i in 0..5 {
        ingest_traffic(
            &traffic,
            &format!("sum-{i}"),
            "GET",
            &format!("https://h.test/{i}"),
            "XHR",
            "application/json",
            200,
            "{}",
            Tag::default(),
            1000 + i as u64,
        );
    }
    let last2 = traffic.summaries(2);
    assert_eq!(last2.len(), 2);
    assert!(last2[0].id < last2[1].id);
    assert_eq!(last2[1].id, 5);
}

// ---------------------------------------------------------------------------
// Store structure, ownership, dedup, merge, content update, pagination, filters
// ---------------------------------------------------------------------------

#[test]
fn non_tokio_store_origin_ownership_and_third_party_and_assets() {
    let traffic = Arc::new(TrafficStore::new(TrafficConfig::default()));
    let store = mem_store(&traffic);
    let t1 = Tag { sid: Some("s1"), inst: Some("inst-1"), tab: Some("t1"), owner: Some("main") };

    let doc = ingest_traffic(&traffic, "doc1", "GET", "https://target.com:443/app", "Document", "text/html", 200, "<html></html>", t1, 1000);
    feed_detail(&store, &traffic, doc);

    let js = "fetch(\"/api/v1/user/list?active=1&page=1\");\nfetch(`/api/v1/user/${userId}`, { method: \"POST\" });\naxios.get(\"https://api.other.com/v1/ping\");\nconst asset = \"/static/logo.png\";\n//# sourceMappingURL=app.js.map\n";
    let s1 = ingest_traffic(&traffic, "js-cdn", "GET", "https://cdn.other.com/static/app.js", "Script", "application/javascript", 200, js, t1, 1010);
    feed_detail(&store, &traffic, s1);

    let js2 = "fetch('/api/v2/selfsub');";
    let s2 = ingest_traffic(&traffic, "js-sub", "GET", "https://static.target.com/js/app2.js", "Script", "text/javascript", 200, js2, t1, 1020);
    feed_detail(&store, &traffic, s2);

    let summaries = store.site_summaries(None, None, None);
    assert_eq!(summaries.len(), 2, "page site + actual endpoint origin site");
    let target = summaries
        .iter()
        .find(|s| s.origin == "https://target.com")
        .expect("page site present");
    let api_site = summaries
        .iter()
        .find(|s| s.origin == "https://api.other.com")
        .expect("api.other.com endpoint site present");
    assert_eq!(target.browser_instance_key, "inst-1");
    assert_eq!(target.pages, 1);
    assert_eq!(target.scripts, 2, "scripts stay attached to the page origin site");
    assert_eq!(target.endpoints, 4, "document path + relative paths from both scripts");
    assert_eq!(api_site.endpoints, 1, "/v1/ping belongs to api.other.com");
    assert_eq!(api_site.pages, 0);

    let site_key = &target.site_key;
    let scripts = store.site_scripts_snapshot(site_key);
    let cdn = scripts.iter().find(|s| s.script_url.contains("cdn.other.com")).unwrap();
    assert_eq!(cdn.site_origin, "https://target.com");
    assert!(cdn.third_party);
    assert_eq!(cdn.filename, "app.js");
    assert_eq!(cdn.sourcemap.as_deref(), Some("app.js.map"));
    assert_eq!(cdn.extracted_count, 2, "same-site non-asset paths only");
    assert_eq!(cdn.asset_count, 1, "logo.png asset");

    let sub = scripts.iter().find(|s| s.script_url.contains("static.target.com")).unwrap();
    assert!(!sub.third_party);
    assert_eq!(sub.site_origin, "https://target.com");

    let pool = in_mem_pool(&traffic);
    let ch = store.children_json(Some(&pool), &children_params("site", "inst-1", "https://target.com")).unwrap();
    let nodes = ch["nodes"].as_array().unwrap();
    let paths: BTreeSet<&str> = nodes.iter().map(|n| n["path"].as_str().unwrap()).collect();
    assert!(paths.contains("/api/v1/user/list"));
    assert!(paths.contains("/api/v1/user/{param}"));
    assert!(paths.contains("/api/v2/selfsub"));
    assert!(!paths.contains("/v1/ping"), "cross-origin path must not be mixed into page site");
    assert!(!paths.contains("/static/logo.png"));

    for n in nodes {
        assert_sitemap_node_shape(n);
    }
    let tmpl = nodes.iter().find(|n| n["path"] == "/api/v1/user/{param}").unwrap();
    assert_eq!(tmpl["endpoint"]["param_hints"], json!(["userId"]));
    assert_eq!(tmpl["endpoint"]["methods"], json!(["POST"]));

    let api_ch = store.children_json(Some(&pool), &children_params("site", "inst-1", "api.other.com")).unwrap();
    let api_nodes = api_ch["nodes"].as_array().unwrap();
    assert_eq!(api_ch["total"], 1, "cross-origin path lives under its real origin site: {api_ch}");
    let ping = &api_nodes[0];
    assert_sitemap_node_shape(ping);
    assert_eq!(ping["path"], "/v1/ping");
    assert_eq!(ping["url"], "https://api.other.com/v1/ping");
    assert_eq!(ping["endpoint"]["cross_origin"], false);
    let det = store.detail_json(&traffic, ping["id"].as_str().unwrap()).unwrap();
    assert_eq!(det["resolved_url"], "https://api.other.com/v1/ping");
    assert!(det["sources"].as_array().unwrap().iter().any(|s| {
        s["script_url"].as_str().unwrap_or("").contains("cdn.other.com/static/app.js")
    }));

    // Include assets via include_assets=true.
    let mut p2 = children_params("site", "inst-1", "target.com");
    p2.include_assets = true;
    let ch2 = store.children_json(Some(&pool), &p2).unwrap();
    assert!(ch2["nodes"].as_array().unwrap().iter().any(|n| n["path"] == "/static/logo.png"));
}

#[test]
fn script_hash_dedup_and_reextract_cleans_stale_js_only_paths() {
    let traffic = Arc::new(TrafficStore::new(TrafficConfig::default()));
    let store = mem_store(&traffic);
    let tag = Tag { sid: Some("s1"), inst: Some("inst"), tab: Some("t"), owner: None };

    // Traffic-only endpoint that a script also references.
    let tr = ingest_traffic(&traffic, "tr1", "GET", "https://t.test/api/kept-by-traffic", "XHR", "application/json", 200, "{}", tag, 900);
    feed_detail(&store, &traffic, tr);

    let body_v1 = r#"fetch('/api/old/path'); fetch('/api/shared'); fetch('/api/kept-by-traffic');"#;
    let id1 = ingest_traffic(&traffic, "s-v1", "GET", "https://t.test/app.js", "Script", "application/javascript", 200, body_v1, tag, 1000);
    feed_detail(&store, &traffic, id1);

    let summaries = store.site_summaries(None, None, None);
    let sk = &summaries[0].site_key;
    assert_eq!(summaries[0].endpoints, 3, "old/path, shared, kept-by-traffic");
    let pool = in_mem_pool(&traffic);

    // Re-ingest same script_url and same body under a different traffic id -> hash dedup.
    let id2 = ingest_traffic(&traffic, "s-v1-reload", "GET", "https://t.test/app.js", "Script", "application/javascript", 200, body_v1, tag, 1010);
    feed_detail(&store, &traffic, id2);
    feed_detail(&store, &traffic, id1); // duplicate id ignored by processed_traffic
    let sc_after = store.site_scripts_snapshot(sk);
    assert_eq!(sc_after.len(), 1);
    assert_eq!(sc_after[0].traffic_id, id2, "same content updates traffic_id pointer without re-extract");
    assert_eq!(store.site_summaries(None, None, None)[0].endpoints, 3);

    // New script content: old/path removed, new/path added, shared & kept-by-traffic remain.
    let body_v2 = r#"fetch('/api/new/path'); fetch('/api/shared');"#;
    let id3 = ingest_traffic(&traffic, "s-v2", "GET", "https://t.test/app.js", "Script", "application/javascript", 200, body_v2, tag, 1020);
    feed_detail(&store, &traffic, id3);

    let ch = store.children_json(Some(&pool), &children_params("site", "inst", "https://t.test")).unwrap();
    let nodes = ch["nodes"].as_array().unwrap();
    let paths: Vec<&str> = nodes.iter().map(|n| n["path"].as_str().unwrap()).collect();
    assert!(!paths.contains(&"/api/old/path"), "stale JS-only endpoint removed after re-extract: {paths:?}");
    assert!(paths.contains(&"/api/new/path"));
    assert!(paths.contains(&"/api/shared"));

    let kept = nodes.iter().find(|n| n["path"] == "/api/kept-by-traffic").unwrap();
    assert_eq!(kept["endpoint"]["js_count"], 0, "script no longer references kept-by-traffic");
    assert_eq!(kept["endpoint"]["sources"], json!(["traffic"]));
    assert_eq!(kept["endpoint"]["hidden"], false);

    // Script children view also reflects new content.
    let mut sp = children_params("script", "inst", "https://t.test");
    sp.script = Some(sc_after_node_id(&store, sk, "https://t.test/app.js"));
    let script_ch = store.children_json(Some(&pool), &sp).unwrap();
    let spaths: Vec<&str> = script_ch["nodes"].as_array().unwrap().iter().map(|n| n["path"].as_str().unwrap()).collect();
    assert!(spaths.contains(&"/api/new/path") && spaths.contains(&"/api/shared"));
    assert!(!spaths.contains(&"/api/old/path") && !spaths.contains(&"/api/kept-by-traffic"));
}

fn sc_after_node_id(store: &SiteMapStore, sk: &str, url: &str) -> String {
    store
        .site_scripts_snapshot(sk)
        .into_iter()
        .find(|s| s.script_url == url)
        .unwrap()
        .node_id
}

#[test]
fn script_headers_only_response_does_not_block_later_full_body() {
    let traffic = Arc::new(TrafficStore::new(TrafficConfig::default()));
    let store = mem_store(&traffic);
    let tag = Tag { sid: Some("s1"), inst: Some("inst"), tab: Some("t"), owner: None };
    let script_url = "https://late.test/app.js";
    let site = "https://late.test";
    assert!(traffic.handle_notification_tagged(
        &req_phase("slow-key", "GET", script_url, "", 100, Some("t"), None),
        tag.sid,
        tag.inst,
    ));

    // Headers-only response (early emit when loadingFinished is slow / body unconsumed).
    let mut headers = res_phase("slow-key", 200, "Script", "application/javascript", "x", Some("t"), None);
    headers["response"]["body"] = Value::Null;
    headers["response"]["encoded_data_length"] = json!(600_000);
    assert!(traffic.handle_notification_tagged(&headers, tag.sid, tag.inst));
    let id = traffic_id_of(&traffic, "slow-key");
    {
        let d = traffic.get(id).expect("detail present");
        assert_eq!(d.summary.state, TrafficState::Complete);
        assert!(d.response.as_ref().expect("response").body.is_none(), "headers-only body absent");
        store.ingest_detail(&d);
    }
    let pool = in_mem_pool(&traffic);
    let before = store.children_json(Some(&pool), &children_params("site", "inst", site)).unwrap();
    assert_eq!(before["total"], 0, "headers-only script yields no endpoints yet");

    // Full body arrives later under the same traffic id/key.
    let full = res_phase(
        "slow-key",
        200,
        "Script",
        "application/javascript",
        "fetch('/api/late/endpoint');",
        Some("t"),
        None,
    );
    assert!(traffic.handle_notification_tagged(&full, tag.sid, tag.inst));
    let d2 = traffic.get(id).expect("detail present");
    assert!(d2.response.as_ref().expect("response").body.is_some());
    store.ingest_detail(&d2);

    let after = store.children_json(Some(&pool), &children_params("site", "inst", site)).unwrap();
    assert_eq!(after["total"], 1, "full body under same traffic id extracted after headers-only update");
    assert_eq!(after["nodes"][0]["path"], "/api/late/endpoint");
    assert_eq!(after["nodes"][0]["endpoint"]["hidden"], true);
}

#[test]
fn js_and_traffic_merge_into_one_record_with_combined_metadata() {
    let traffic = Arc::new(TrafficStore::new(TrafficConfig::default()));
    let store = mem_store(&traffic);
    let tag = Tag { sid: Some("s1"), inst: Some("inst"), tab: Some("t"), owner: Some("main") };

    let js = r#"fetch('/api/merge', { method: 'POST' });"#;
    let jsid = ingest_traffic(&traffic, "mjs", "GET", "https://m.test/app.js", "Script", "application/javascript", 200, js, tag, 1000);
    feed_detail(&store, &traffic, jsid);

    let pool = in_mem_pool(&traffic);
    let before = store.children_json(Some(&pool), &children_params("site", "inst", "m.test")).unwrap();
    assert_eq!(before["total"], 1);
    assert_eq!(before["nodes"][0]["endpoint"]["sources"], json!(["js"]));
    assert_eq!(before["endpoint_hidden_helper"] == Value::Null, true);

    let trid = ingest_traffic(&traffic, "mreq", "GET", "https://m.test/api/merge?foo=1&bar=2", "Fetch", "application/json", 401, "{}", tag, 2000);
    feed_detail(&store, &traffic, trid);

    let after = store.children_json(Some(&pool), &children_params("site", "inst", "m.test")).unwrap();
    assert_eq!(after["total"], 1, "same endpoint merged, not duplicated");
    let ep = &after["nodes"][0];
    assert_eq!(ep["endpoint"]["sources"], json!(["js", "traffic"]));
    assert_eq!(ep["endpoint"]["hidden"], false);
    assert_eq!(ep["endpoint"]["confidence"], "traffic");
    assert_eq!(ep["endpoint"]["last_status"], 401);
    assert_eq!(ep["endpoint"]["statuses"], json!([401]));
    assert_eq!(ep["endpoint"]["methods"], json!(["GET", "POST"]));
    assert_eq!(ep["endpoint"]["query_keys"], json!(["bar", "foo"]));
    assert_eq!(ep["endpoint"]["traffic_ids"], json!([trid]));
    assert_eq!(ep["endpoint"]["owners"], json!(["main"]));

    let ov = store.overview_json(&pool, None, None, None);
    assert_eq!(ov["browsers"][0]["sites"][0]["unauthorized_count"], 1);
    assert_eq!(ov["browsers"][0]["sites"][0]["hidden_count"], 0);

    // Detail shows both JS snippet source and traffic sample.
    let node_id = ep["id"].as_str().unwrap();
    let det = store.detail_json(&traffic, node_id).unwrap();
    assert_eq!(det["ok"], true);
    assert_eq!(det["resolved_url"], "https://m.test/api/merge");
    assert_eq!(det["sources"].as_array().unwrap().len(), 1);
    assert!(det["sources"][0]["snippet"].as_str().unwrap().contains("/api/merge"));
    assert_eq!(det["sources"][0]["inferred_method"], "POST");
    assert_eq!(det["sources"][0]["line"], 1);
    assert_eq!(det["traffic_samples"].as_array().unwrap().len(), 1);
    assert_eq!(det["traffic_samples"][0]["id"], trid);
    assert_eq!(det["traffic_samples"][0]["method"], "GET");
    assert_eq!(det["traffic_samples"][0]["status"], 401);
    assert_eq!(det["traffic_samples"][0]["duration_ms"], 15.5);
    assert!(det["total_source_refs"].as_u64().unwrap() >= 1);
}

#[test]
fn script_without_tab_uses_instance_doc_origin_and_base64_body() {
    let traffic = Arc::new(TrafficStore::new(TrafficConfig::default()));
    let store = mem_store(&traffic);
    // Document in instance "instB" tab "tabB".
    let doc_tag = Tag { sid: Some("sB"), inst: Some("instB"), tab: Some("tabB"), owner: None };
    let d = ingest_traffic(&traffic, "dB", "GET", "https://site-b.test/dashboard", "Document", "text/html", 200, "<html>", doc_tag, 1000);
    feed_detail(&store, &traffic, d);

    // Script on same instance "instB" but NO tab_id and from public CDN.
    let body = "fetch('/api/base64-ok');";
    let b64 = crate::traffic::base64_encode(body.as_bytes());
    traffic.handle_notification_tagged(
        &req_phase("js-b64", "GET", "https://cdnjs.cloudflare.com/libs/jquery.js", "", 1100, None, None),
        Some("sB"),
        Some("instB"),
    );
    traffic.handle_notification_tagged(
        &json!({
            "key": "js-b64",
            "phase": "response",
            "response": {
                "status": 200,
                "mime": "application/javascript",
                "resource_type": "Script",
                "body": b64,
                "body_encoding": "base64",
                "body_truncated": false
            }
        }),
        Some("sB"),
        Some("instB"),
    );
    let sid = traffic_id_of(&traffic, "js-b64");
    feed_detail(&store, &traffic, sid);

    // Cross-origin XHR on tabB -> endpoint belongs to its real origin site, not the page site.
    let xr = ingest_traffic(&traffic, "x1", "GET", "https://api-other.test/v2/items", "XHR", "application/json", 200, "[]", doc_tag, 1200);
    feed_detail(&store, &traffic, xr);
    let summaries2 = store.site_summaries(None, None, None);
    assert_eq!(summaries2.len(), 2, "site-b.test + api-other.test");
    let site_b = summaries2.iter().find(|s| s.origin == "https://site-b.test").unwrap();
    assert_eq!(site_b.scripts, 1);
    assert_eq!(site_b.third_party_scripts, 1, "cdnjs.cloudflare.com marked third-party");
    let eps = store.site_endpoints_snapshot(&site_b.site_key);
    assert!(eps.iter().any(|e| e.path == "/api/base64-ok"));
    assert!(!eps.iter().any(|e| e.path == "/v2/items"), "cross-origin XHR not mixed into page site");

    let api_site = summaries2.iter().find(|s| s.origin == "https://api-other.test").unwrap();
    let eps2 = store.site_endpoints_snapshot(&api_site.site_key);
    let cross = eps2.iter().find(|e| e.path == "/v2/items").unwrap();
    assert_eq!(cross.resolved_origin, "https://api-other.test");
    assert_eq!(cross.site_origin, "https://api-other.test");
    let pool = in_mem_pool(&traffic);
    let api_ch = store.children_json(Some(&pool), &children_params("site", "instB", "api-other.test")).unwrap();
    assert_eq!(api_ch["total"], 1);
    assert_eq!(api_ch["nodes"][0]["endpoint"]["cross_origin"], false);
}

#[test]
fn cross_site_scripts_and_paths_never_mix_into_wrong_site_tree() {
    let traffic = Arc::new(TrafficStore::new(TrafficConfig::default()));
    let store = mem_store(&traffic);
    let admin_tag = Tag { sid: Some("s1"), inst: Some("inst-mix"), tab: Some("tab-admin"), owner: Some("main") };
    let ry_tag = Tag { sid: Some("s1"), inst: Some("inst-mix"), tab: Some("tab-ry"), owner: Some("main") };
    let no_tab = Tag { sid: Some("s1"), inst: Some("inst-mix"), tab: None, owner: Some("main") };

    let doc_admin = ingest_traffic(
        &traffic,
        "mix-doc-admin",
        "GET",
        "https://admin.google.com/ac/home",
        "Document",
        "text/html",
        200,
        "<html></html>",
        admin_tag,
        1000,
    );
    feed_detail(&store, &traffic, doc_admin);
    let doc_ry = ingest_traffic(
        &traffic,
        "mix-doc-ry",
        "GET",
        "https://my.1password.com/",
        "Document",
        "text/html",
        200,
        "<html></html>",
        ry_tag,
        2000,
    );
    feed_detail(&store, &traffic, doc_ry);

    // Admin script captured without a tab id after the other site was visited: it must stay
    // with its own already-visited site, not attach to the instance's latest page.
    let admin_js = "fetch('/ac/groups'); fetch('/addons'); axios.get('https://admin.google.com/ac/groups'); fetch('https://mail.google.com/mail/u/0');";
    let admin_script = ingest_traffic(
        &traffic,
        "mix-js-admin",
        "GET",
        "https://admin.google.com/ac/unlocked-9803e058850d10b5f1cf.min.js",
        "Script",
        "application/javascript",
        200,
        admin_js,
        no_tab,
        2500,
    );
    feed_detail(&store, &traffic, admin_script);

    // Page script on the ry site: relative paths stay on ry; absolute URLs go to their own
    // origin sites instead of being mixed into the page site.
    let ry_js = "fetch('/api/ry/own'); fetch('https://admin.google.com/ac/groups'); fetch('https://cdn.example.net/vendor/thing');";
    let ry_script = ingest_traffic(
        &traffic,
        "mix-js-ry",
        "GET",
        "https://my.1password.com/static/app.js",
        "Script",
        "application/javascript",
        200,
        ry_js,
        ry_tag,
        2600,
    );
    feed_detail(&store, &traffic, ry_script);

    let pool = in_mem_pool(&traffic);
    let summaries = store.site_summaries(None, None, None);
    let origins: BTreeSet<&str> = summaries.iter().map(|s| s.origin.as_str()).collect();
    for want in [
        "https://admin.google.com",
        "https://my.1password.com",
        "https://cdn.example.net",
        "https://mail.google.com",
    ] {
        assert!(origins.contains(want), "missing site {want}: {origins:?}");
    }

    let admin = summaries.iter().find(|s| s.origin == "https://admin.google.com").unwrap();
    let ry = summaries.iter().find(|s| s.origin == "https://my.1password.com").unwrap();
    assert_eq!(admin.pages, 1);
    assert_eq!(ry.pages, 1);
    assert_eq!(admin.scripts, 1, "admin bundle stays under admin.google.com");
    assert_eq!(ry.scripts, 1, "only ry's own script stays under ry site");
    let admin_scripts = store.site_scripts_snapshot(&admin.site_key);
    assert!(admin_scripts[0].script_url.contains("unlocked-9803e058850d10b5f1cf.min.js"));
    let ry_scripts = store.site_scripts_snapshot(&ry.site_key);
    assert!(ry_scripts.iter().all(|s| s.script_url.contains("my.1password.com")));

    let children_paths = |site: &str| -> BTreeSet<String> {
        let ch = store
            .children_json(Some(&pool), &children_params("site", "inst-mix", site))
            .unwrap();
        ch["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|n| n["path"].as_str().unwrap().to_string())
            .collect()
    };
    let admin_paths = children_paths("https://admin.google.com");
    assert!(admin_paths.contains("/ac/groups"), "{admin_paths:?}");
    assert!(admin_paths.contains("/addons"), "{admin_paths:?}");
    let ry_paths = children_paths("https://my.1password.com");
    assert!(ry_paths.contains("/api/ry/own"), "{ry_paths:?}");
    assert!(!ry_paths.contains("/ac/groups"), "ry tree contains admin path: {ry_paths:?}");
    assert!(!ry_paths.contains("/addons"), "ry tree contains admin path: {ry_paths:?}");
    assert!(!ry_paths.contains("/vendor/thing"), "ry tree contains cdn path: {ry_paths:?}");
    assert!(!admin_paths.contains("/api/ry/own"));

    // Directory tree view on ry must not contain admin/google directories either.
    let mut tp = tree_params("inst-mix", "https://my.1password.com");
    tp.flat = true;
    tp.limit = 500;
    let tr = store.tree_json(Some(&pool), &tp).unwrap();
    let tree_paths: BTreeSet<String> = tr["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["path"].as_str().unwrap().to_string())
        .collect();
    assert!(!tree_paths.iter().any(|p| p.starts_with("/ac") || p.starts_with("/addons")), "{tree_paths:?}");

    // Endpoint detail under admin.google.com resolves to the real site as parent and keeps
    // the JS snippet provenance from the unlocked bundle.
    let admin_ch = store
        .children_json(Some(&pool), &children_params("site", "inst-mix", "https://admin.google.com"))
        .unwrap();
    let groups = admin_ch["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["path"] == "/ac/groups")
        .unwrap();
    assert_eq!(groups["url"], "https://admin.google.com/ac/groups");
    assert_eq!(groups["endpoint"]["cross_origin"], false);
    let det = store.detail_json(&traffic, groups["id"].as_str().unwrap()).unwrap();
    assert_eq!(det["resolved_url"], "https://admin.google.com/ac/groups");
    assert!(det["sources"].as_array().unwrap().iter().any(|s| {
        s["script_url"].as_str().unwrap_or("").contains("unlocked-9803e058850d10b5f1cf.min.js")
    }));
    let parent = store.detail_json(&traffic, det["node"]["parent_id"].as_str().unwrap()).unwrap();
    assert_eq!(parent["node"]["kind"], "site");
    assert_eq!(parent["node"]["url"], "https://admin.google.com");
}

#[test]
fn script_attribution_uses_preceding_doc_time_when_ingested_out_of_order() {
    let traffic = Arc::new(TrafficStore::new(TrafficConfig::default()));
    let store = mem_store(&traffic);
    let tag = Tag { sid: Some("s1"), inst: Some("inst-ooo"), tab: Some("t1"), owner: None };
    let doc_admin = ingest_traffic(
        &traffic,
        "ooo-doc-admin",
        "GET",
        "https://admin.google.com/home",
        "Document",
        "text/html",
        200,
        "<html></html>",
        tag,
        1000,
    );
    let script_admin = ingest_traffic(
        &traffic,
        "ooo-js-admin",
        "GET",
        "https://admin.google.com/ac/app.js",
        "Script",
        "application/javascript",
        200,
        "fetch('/ac/groups');",
        tag,
        1100,
    );
    let doc_ry = ingest_traffic(
        &traffic,
        "ooo-doc-ry",
        "GET",
        "https://ry.example.test/",
        "Document",
        "text/html",
        200,
        "<html></html>",
        tag,
        2000,
    );
    feed_detail(&store, &traffic, doc_admin);
    // Later site document ingested before the earlier script (e.g. concurrent/backfill order).
    feed_detail(&store, &traffic, doc_ry);
    feed_detail(&store, &traffic, script_admin);

    let summaries = store.site_summaries(None, None, None);
    let admin = summaries.iter().find(|s| s.origin == "https://admin.google.com").unwrap();
    let ry = summaries.iter().find(|s| s.origin == "https://ry.example.test").unwrap();
    assert_eq!(admin.scripts, 1, "script attributed to preceding tab document origin");
    assert_eq!(ry.scripts, 0, "later document site must not steal earlier script");
    let ry_eps = store.site_endpoints_snapshot(&ry.site_key);
    assert!(!ry_eps.iter().any(|e| e.path == "/ac/groups"));
    let admin_eps = store.site_endpoints_snapshot(&admin.site_key);
    assert!(admin_eps.iter().any(|e| e.path == "/ac/groups"));
}

#[test]
fn cross_site_endpoint_ownership_survives_reextract_clear_and_project_scope() {
    let traffic = Arc::new(TrafficStore::new(TrafficConfig::default()));
    let store = mem_store(&traffic);
    let tag = Tag { sid: Some("s1"), inst: Some("inst-x"), tab: Some("t"), owner: Some("main") };
    let doc = ingest_traffic_project(
        &traffic,
        "x-doc",
        "GET",
        "https://page.test/home",
        "Document",
        "text/html",
        200,
        "<html></html>",
        tag,
        1000,
        Some("proj-x"),
    );
    feed_detail(&store, &traffic, doc);
    let js_v1 = "fetch('/api/local'); fetch('https://other.test/o/one');";
    let s1 = ingest_traffic_project(
        &traffic,
        "x-js1",
        "GET",
        "https://page.test/app.js",
        "Script",
        "application/javascript",
        200,
        js_v1,
        tag,
        1100,
        Some("proj-x"),
    );
    feed_detail(&store, &traffic, s1);

    let pool = in_mem_pool(&traffic);
    let summaries = store.site_summaries(None, None, None);
    let page = summaries.iter().find(|s| s.origin == "https://page.test").unwrap();
    let other = summaries.iter().find(|s| s.origin == "https://other.test").unwrap();
    assert_eq!(page.scripts, 1);
    assert_eq!(other.endpoints, 1, "/o/one belongs to other.test");
    assert_eq!(
        store.site_summaries_filtered(None, None, None, Some("proj-x")).len(),
        2,
        "target origin site carries the page's project ownership"
    );
    assert!(store.site_summaries_filtered(None, None, None, Some("proj-y")).is_empty());
    let page_scripts = store.site_scripts_snapshot(&page.site_key);
    assert_eq!(page_scripts[0].extracted_count, 1, "script counts same-site endpoints only");

    // Script children view must not list the cross-site endpoint either.
    let mut sp = children_params("script", "inst-x", "https://page.test");
    sp.script = Some(page_scripts[0].node_id.clone());
    let script_ch = store.children_json(Some(&pool), &sp).unwrap();
    let script_paths: BTreeSet<&str> = script_ch["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|n| n["path"].as_str().unwrap())
        .collect();
    assert!(script_paths.contains("/api/local"));
    assert!(!script_paths.contains("/o/one"), "{script_paths:?}");

    // Cross-site endpoint retains snippet provenance pointing at the originating script.
    let other_ch = store
        .children_json(Some(&pool), &children_params("site", "inst-x", "https://other.test"))
        .unwrap();
    let ep_node_id = other_ch["nodes"][0]["id"].as_str().unwrap();
    let det = store.detail_json(&traffic, ep_node_id).unwrap();
    assert_eq!(det["resolved_url"], "https://other.test/o/one");
    assert!(det["sources"].as_array().unwrap().iter().any(|s| {
        s["script_url"].as_str().unwrap_or("") == "https://page.test/app.js"
    }));

    // Clearing only the target origin site removes its endpoint and strips the stale owned key
    // from the page script, while leaving page.test content intact.
    let cleared_other = store.clear(Some("inst-x"), Some("https://other.test"));
    assert!(cleared_other > 0);
    let after_clear = store.site_summaries(None, None, None);
    assert_eq!(after_clear.len(), 1);
    assert_eq!(after_clear[0].origin, "https://page.test");
    let page_scripts2 = store.site_scripts_snapshot(&page.site_key);
    assert!(page_scripts2[0]
        .owned_ep_keys
        .iter()
        .all(|k| !k.contains("other.test")));
    assert_eq!(page_scripts2[0].extracted_count, 1);
    assert!(store
        .site_endpoints_snapshot(&page.site_key)
        .iter()
        .any(|e| e.path == "/api/local"));

    // Re-extracting new script content re-adds fresh cross-site endpoints.
    let js_v2 = "fetch('/api/local'); fetch('https://other.test/o/one'); fetch('https://other.test/o/two');";
    let s2 = ingest_traffic_project(
        &traffic,
        "x-js2",
        "GET",
        "https://page.test/app.js",
        "Script",
        "application/javascript",
        200,
        js_v2,
        tag,
        1200,
        Some("proj-x"),
    );
    feed_detail(&store, &traffic, s2);
    let summaries2 = store.site_summaries(None, None, None);
    let other2 = summaries2.iter().find(|s| s.origin == "https://other.test").unwrap();
    assert_eq!(other2.endpoints, 2);
    let page_now = summaries2.iter().find(|s| s.origin == "https://page.test").unwrap();
    let page_scripts3 = store.site_scripts_snapshot(&page_now.site_key);
    assert_eq!(page_scripts3[0].extracted_count, 1);

    // Clearing the page site removes its script and therefore the JS-only endpoints it owned
    // on other.test (which has no other owner/traffic).
    let cleared_page = store.clear(Some("inst-x"), Some("https://page.test"));
    assert!(cleared_page > 0);
    assert!(store.site_summaries(None, None, None).is_empty(), "cross-site JS-only leftovers removed");
}

#[test]
fn snapshot_load_moves_legacy_cross_origin_endpoint_to_real_origin_site() {
    let dir = TempDir::new("sitemap-migrate-origin");
    let traffic = Arc::new(TrafficStore::new(TrafficConfig::default()));
    let mut cfg = SitemapConfig::default();
    cfg.persist = true;
    cfg.persist_dir = dir.path().join("snaps");
    std::fs::create_dir_all(&cfg.persist_dir).unwrap();
    let legacy = json!({
        "version": 1,
        "sites": [{
            "browser_instance_key": "inst-legacy",
            "origin": "https://page.test",
            "session_ids": ["s1"],
            "project_ids": ["proj-x"],
            "session_projects": { "s1": ["proj-x"] },
            "owners": ["main"],
            "page_paths": ["/home"],
            "doc_count": 1,
            "last_seen": 2000,
            "first_seen": 1000,
            "scripts": [{
                "script_key": "https://page.test\nhttps://page.test/app.js",
                "node_id": "js_legacy",
                "script_url": "https://page.test/app.js",
                "filename": "app.js",
                "site_origin": "https://page.test",
                "browser_instance_key": "inst-legacy",
                "traffic_id": 7,
                "size_bytes": 100,
                "body_sha256": "abc",
                "truncated": false,
                "status": 200,
                "third_party": false,
                "sourcemap": null,
                "extracted_count": 2,
                "asset_count": 0,
                "last_seen": 1500,
                "first_seen": 1500,
                "owners": ["main"],
                "session_ids": ["s1"],
                "owned_ep_keys": ["https://page.test/api/local", "https://other.test/o/cross"]
            }],
            "endpoints": [{
                "key": "https://page.test/api/local",
                "node_id": "ep_local",
                "site_origin": "https://page.test",
                "browser_instance_key": "inst-legacy",
                "resolved_origin": "https://page.test",
                "path": "/api/local",
                "resolved_url": "https://page.test/api/local",
                "from_js": true,
                "confidence": "callsite",
                "last_seen": 1500,
                "first_seen": 1500,
                "js_set": ["js_legacy"],
                "snippets": [{
                    "script_node_id": "js_legacy",
                    "script_url": "https://page.test/app.js",
                    "snippet": "fetch('/api/local')",
                    "line": 1,
                    "column": 1,
                    "offset": 0,
                    "inferred_method": null
                }]
            }, {
                "key": "https://other.test/o/cross",
                "node_id": "ep_cross_legacy",
                "site_origin": "https://page.test",
                "browser_instance_key": "inst-legacy",
                "resolved_origin": "https://other.test",
                "path": "/o/cross",
                "resolved_url": "https://other.test/o/cross",
                "from_js": true,
                "confidence": "callsite",
                "last_seen": 1500,
                "first_seen": 1500,
                "js_set": ["js_legacy"],
                "snippets": [{
                    "script_node_id": "js_legacy",
                    "script_url": "https://page.test/app.js",
                    "snippet": "fetch('https://other.test/o/cross')",
                    "line": 1,
                    "column": 1,
                    "offset": 0,
                    "inferred_method": null
                }]
            }]
        }]
    });
    std::fs::write(
        cfg.persist_dir.join("0123456789abcdef.json"),
        serde_json::to_vec(&legacy).unwrap(),
    )
    .unwrap();

    let store = SiteMapStore::new(cfg.clone(), traffic.clone());
    let summaries = store.site_summaries(None, None, None);
    let origins: BTreeSet<&str> = summaries.iter().map(|s| s.origin.as_str()).collect();
    assert!(origins.contains("https://page.test"), "{origins:?}");
    assert!(origins.contains("https://other.test"), "{origins:?}");
    let page = summaries.iter().find(|s| s.origin == "https://page.test").unwrap();
    let other = summaries.iter().find(|s| s.origin == "https://other.test").unwrap();
    let page_eps = store.site_endpoints_snapshot(&page.site_key);
    assert!(page_eps.iter().any(|e| e.path == "/api/local"));
    assert!(!page_eps.iter().any(|e| e.path == "/o/cross"), "legacy cross endpoint moved out");
    let other_eps = store.site_endpoints_snapshot(&other.site_key);
    assert_eq!(other_eps.len(), 1);
    assert_eq!(other_eps[0].site_origin, "https://other.test");
    let page_scripts = store.site_scripts_snapshot(&page.site_key);
    assert_eq!(page_scripts[0].extracted_count, 1, "count recalculated for same-site endpoints");
    assert_eq!(page_scripts[0].asset_count, 0);

    // Project/session ownership carried over to the migrated target site.
    let proj_x = store.site_summaries_filtered(None, None, None, Some("proj-x"));
    assert_eq!(proj_x.len(), 2);
    assert!(store.site_summaries_filtered(None, None, None, Some("proj-y")).is_empty());
    let pool = in_mem_pool(&traffic);
    let other_ch = store
        .children_json(Some(&pool), &children_params("site", "inst-legacy", "https://other.test"))
        .unwrap();
    assert_eq!(other_ch["total"], 1);
    let det = store.detail_json(&traffic, other_ch["nodes"][0]["id"].as_str().unwrap()).unwrap();
    assert_eq!(det["resolved_url"], "https://other.test/o/cross");
    assert_eq!(det["node"]["endpoint"]["cross_origin"], false);
    assert_eq!(det["sources"][0]["script_url"], "https://page.test/app.js");

    // Idempotent after persisting/reloading the migrated layout.
    store.persist_now();
    let reloaded = SiteMapStore::new(cfg, traffic);
    assert_eq!(reloaded.site_summaries(None, None, None).len(), 2);
    let other2 = reloaded.site_summaries(None, None, None)
        .into_iter()
        .find(|s| s.origin == "https://other.test")
        .unwrap();
    assert_eq!(reloaded.site_endpoints_snapshot(&other2.site_key).len(), 1);
}

#[test]
fn websocket_urls_normalized_to_http_and_ws_method_kept() {
    let traffic = Arc::new(TrafficStore::new(TrafficConfig::default()));
    let store = mem_store(&traffic);
    assert!(traffic.handle_ws_notification(
        &json!({
            "socket_key": "sock-1",
            "url": "wss://ws-host.test:8443/feed/realtime?room=42",
            "direction": "sent",
            "opcode": 1,
            "data": "ping",
            "timestamp_ms": 123456
        }),
        Some("s1"),
        Some("inst-ws"),
    ));
    let id = traffic_id_of(&traffic, "ws:sock-1");
    feed_detail(&store, &traffic, id);

    let pool = in_mem_pool(&traffic);
    let ch = store.children_json(Some(&pool), &children_params("site", "inst-ws", "ws-host.test")).unwrap();
    assert_eq!(ch["total"], 1, "{ch}");
    let ep = &ch["nodes"][0];
    assert_eq!(ep["path"], "/feed/realtime");
    assert_eq!(ep["url"], "https://ws-host.test:8443/feed/realtime");
    assert_eq!(ep["endpoint"]["methods"], json!(["WS"]));
    assert_eq!(ep["endpoint"]["query_keys"], json!(["room"]));
}

#[test]
fn pagination_filters_and_js_count_and_third_party_views() {
    let traffic = Arc::new(TrafficStore::new(TrafficConfig::default()));
    let store = mem_store(&traffic);
    let tag = Tag { sid: Some("s1"), inst: Some("inst"), tab: Some("t"), owner: Some("main") };
    let doc0 = ingest_traffic(&traffic, "pg-doc", "GET", "https://pg.test/", "Document", "text/html", 200, "<html>", tag, 500);
    feed_detail(&store, &traffic, doc0);

    // Two scripts both referencing /api/shared; each has distinct other paths.
    let mut js_a = String::new();
    for i in 0..25 {
        js_a.push_str(&format!("fetch('/api/a/{i:02}');\n"));
    }
    js_a.push_str("fetch('/api/shared');\nfetch('/assets/banner.png');\n");
    let a_id = ingest_traffic(&traffic, "pa", "GET", "https://pg.test/a.js", "Script", "application/javascript", 200, &js_a, tag, 1000);
    feed_detail(&store, &traffic, a_id);

    let js_b = "fetch('/api/shared');\nfetch('https://ext.test/api/only-b');\n";
    let b_id = ingest_traffic(&traffic, "pb", "GET", "https://cdn.jsdelivr.net/b.js", "Script", "application/javascript", 200, js_b, tag, 2000);
    feed_detail(&store, &traffic, b_id);

    // One traffic-only endpoint and one requested endpoint shared with JS.
    let t1 = ingest_traffic(&traffic, "tr-a0", "GET", "https://pg.test/api/a/00", "XHR", "application/json", 200, "{}", tag, 3000);
    feed_detail(&store, &traffic, t1);
    let t2 = ingest_traffic(&traffic, "tr-only", "GET", "https://pg.test/api/traffic-only", "XHR", "application/json", 200, "{}", tag, 3100);
    feed_detail(&store, &traffic, t2);

    let pool = in_mem_pool(&traffic);
    // 26 non-asset distinct paths from a.js + /api/only-b (abs path from ext.test has resolved_origin ext.test -> separate key from /api/a..) + /api/traffic-only = 28 total non-asset.
    let mut p = children_params("site", "inst", "pg.test");
    p.limit = 10;
    let page1 = store.children_json(Some(&pool), &p).unwrap();
    let total = page1["total"].as_u64().unwrap();
    assert!(total >= 27, "expected many endpoints, got {total}");
    assert_eq!(page1["nodes"].as_array().unwrap().len(), 10);
    assert_eq!(page1["has_more"], true);
    assert_eq!(page1["next_offset"], 10);
    assert_eq!(page1["limit"], 10);
    assert_eq!(page1["offset"], 0);

    p.offset = 10;
    let page2 = store.children_json(Some(&pool), &p).unwrap();
    assert_eq!(page2["next_offset"], 20);
    let last1: BTreeSet<String> = page1["nodes"].as_array().unwrap().iter().map(|n| n["path"].as_str().unwrap().to_string()).collect();
    let page2_paths: Vec<&str> = page2["nodes"].as_array().unwrap().iter().map(|n| n["path"].as_str().unwrap()).collect();
    assert!(page2_paths.windows(2).all(|w| w[0] <= w[1]), "sorted by path");
    assert!(last1.iter().all(|x| !page2_paths.contains(&x.as_str())));

    p.offset = (total as usize) - 3;
    let page_last = store.children_json(Some(&pool), &p).unwrap();
    assert_eq!(page_last["nodes"].as_array().unwrap().len(), 3);
    assert_eq!(page_last["has_more"], false);
    assert_eq!(page_last["next_offset"], total);

    // js_only: from_js && !from_traffic (excludes /api/a/00 which was requested).
    let mut pj = children_params("site", "inst", "pg.test");
    pj.source = "js_only".to_string();
    pj.limit = 500;
    let js_only = store.children_json(Some(&pool), &pj).unwrap();
    let jo_paths: Vec<&str> = js_only["nodes"].as_array().unwrap().iter().map(|n| n["path"].as_str().unwrap()).collect();
    assert!(jo_paths.contains(&"/api/shared"));
    assert!(!jo_paths.contains(&"/api/a/00"));
    assert!(!jo_paths.contains(&"/api/traffic-only"));
    for n in js_only["nodes"].as_array().unwrap() {
        assert_eq!(n["endpoint"]["sources"], json!(["js"]));
        assert_eq!(n["endpoint"]["hidden"], true);
    }

    // requested_only
    let mut pr = children_params("site", "inst", "pg.test");
    pr.source = "requested_only".to_string();
    let req_only = store.children_json(Some(&pool), &pr).unwrap();
    for n in req_only["nodes"].as_array().unwrap() {
        assert_eq!(n["endpoint"]["hidden"], false);
    }
    assert_eq!(req_only["total"], 3, "Document / plus 2 XHR traffic endpoints: {req_only}");

    // q case-insensitive + include_assets
    let mut pq = children_params("site", "inst", "pg.test");
    pq.q = Some("TRAFFIC-ONLY".to_string());
    let q_res = store.children_json(Some(&pool), &pq).unwrap();
    assert_eq!(q_res["total"], 1);

    let mut pa = children_params("site", "inst", "pg.test");
    pa.q = Some("banner".to_string());
    assert_eq!(store.children_json(Some(&pool), &pa).unwrap()["total"], 0);
    pa.include_assets = true;
    assert_eq!(store.children_json(Some(&pool), &pa).unwrap()["total"], 1);

    // parent_kind=site view=js: third_party hidden by default, sorted non-third-party first when shown.
    let mut ps = children_params("site", "inst", "pg.test");
    ps.view = "js".to_string();
    let v_default = store.children_json(Some(&pool), &ps).unwrap();
    assert_eq!(v_default["total"], 1, "third-party script hidden by default");
    let only_script = &v_default["nodes"][0];
    assert_sitemap_node_shape(only_script);
    assert_eq!(only_script["kind"], "script");
    assert_eq!(only_script["stats"]["scripts"], 1);
    assert_eq!(only_script["script"]["script_id"], only_script["id"]);
    assert_eq!(only_script["script"]["traffic_id"], a_id);
    assert_eq!(only_script["stats"]["child_count"], only_script["script"]["endpoint_count"]);
    // Non-asset endpoints from a.js: 25 `/api/a/xx` + `/api/shared` = 26.
    assert_eq!(only_script["script"]["endpoint_count"], 26);
    assert_eq!(only_script["script"]["asset_count"], 1);

    ps.hide_third_party = false;
    let v_all = store.children_json(Some(&pool), &ps).unwrap();
    assert_eq!(v_all["total"], 2);
    let first = &v_all["nodes"][0];
    let second = &v_all["nodes"][1];
    assert_eq!(first["script"]["third_party"], false);
    assert_eq!(second["script"]["third_party"], true);

    // parent_kind=script lookup by node_id, script_url, filename substring; shared endpoint js_count == 2.
    for script_ref in [
        first["id"].as_str().unwrap().to_string(),
        "https://pg.test/a.js".to_string(),
        "a.js".to_string(),
    ] {
        let mut psc = children_params("script", "inst", "pg.test");
        psc.script = Some(script_ref);
        let sc_res = store.children_json(Some(&pool), &psc).unwrap();
        assert_eq!(sc_res["total"], 26);
        for n in sc_res["nodes"].as_array().unwrap() {
            assert_eq!(n["parent_id"], first["id"]);
        }
        let shared = sc_res["nodes"].as_array().unwrap().iter().find(|n| n["path"] == "/api/shared").unwrap();
        assert_eq!(shared["endpoint"]["js_count"], 2, "total distinct JS referencing shared endpoint");
    }

    // site filter miss returns empty 200 list (total 0).
    let miss = store.children_json(Some(&pool), &children_params("site", "inst", "nonexistent-host.test")).unwrap();
    assert_eq!(miss["total"], 0);
    assert_eq!(miss["nodes"], json!([]));

    // Validation errors
    assert!(store.children_json(Some(&pool), &children_params("bad-kind", "inst", "pg.test")).is_err());
    assert!(store.children_json(Some(&pool), &children_params("site", "", "pg.test")).is_err());
    assert!(store.children_json(Some(&pool), &children_params("site", "inst", "")).is_err());
    assert!(store.children_json(Some(&pool), &children_params("script", "inst", "pg.test")).is_err());
}

#[test]
fn quotas_clear_and_nav_summary_lines() {
    let traffic = Arc::new(TrafficStore::new(TrafficConfig::default()));
    let mut cfg = SitemapConfig::default();
    cfg.max_endpoints_per_site = 10;
    cfg.max_scripts_per_site = 2;
    let store = SiteMapStore::new(cfg, traffic.clone());
    let tag = Tag { sid: Some("s1"), inst: Some("inst"), tab: Some("t"), owner: None };

    // Non-http url -> no nav hint.
    assert!(store.nav_summary_line("about:blank").is_none());
    let unknown_line = store.nav_summary_line("https://unknown.test/").unwrap();
    assert!(unknown_line.contains("正在自动索引"));
    assert!(unknown_line.contains("site_map(action=\"overview\")"));

    // Many string endpoints in one script -> capped to max_endpoints_per_site.
    let mut js = String::new();
    for i in 0..40 {
        js.push_str(&format!("const p{i} = \"/api/string-only/{i:03}\";\n"));
    }
    let s1 = ingest_traffic(&traffic, "qjs1", "GET", "https://q.test/s1.js", "Script", "application/javascript", 200, &js, tag, 1000);
    feed_detail(&store, &traffic, s1);

    // Traffic endpoints are preserved over JS-only ones on quota pressure.
    for i in 0..5 {
        let t = ingest_traffic(&traffic, &format!("qtr-{i}"), "GET", &format!("https://q.test/api/traffic/{i}"), "XHR", "application/json", 200, "{}", tag, 1100 + i);
        feed_detail(&store, &traffic, t);
    }
    // Trigger another quota pass via small script update.
    let s2 = ingest_traffic(&traffic, "qjs2", "GET", "https://q.test/s2.js", "Script", "application/javascript", 200, "const z = '/api/last-one';", tag, 1200);
    feed_detail(&store, &traffic, s2);
    let s3 = ingest_traffic(&traffic, "qjs3", "GET", "https://q.test/s3.js", "Script", "application/javascript", 200, "const z = '/api/another-one';", tag, 1300);
    feed_detail(&store, &traffic, s3);

    let summaries = store.site_summaries(None, None, None);
    assert_eq!(summaries.len(), 1);
    assert_eq!(summaries[0].scripts, 2, "max_scripts_per_site = 2 enforced");
    assert!(summaries[0].endpoints <= 10, "max_endpoints_per_site = 10 enforced: {}", summaries[0].endpoints);
    let eps = store.site_endpoints_snapshot(&summaries[0].site_key);
    for i in 0..5 {
        assert!(eps.iter().any(|e| e.path == format!("/api/traffic/{i}")), "traffic endpoint {i} kept");
    }

    // nav_summary_line with existing site data
    let line = store.nav_summary_line("https://q.test/anything").unwrap();
    assert!(line.contains("已收录 2 个 JS"), "{line}");
    assert!(line.contains("site_map(action=\"list_endpoints\", site=\"q.test\", source=\"js_only\")"));

    // Clear by site then clear all
    let c = store.clear(Some("inst"), Some("q.test"));
    assert!(c > 0);
    assert!(store.site_summaries(None, None, None).is_empty());
    assert_eq!(store.nav_summary_line("https://q.test/").is_some(), true, "enabled store still hints indexing for new loads");

    // Disabled store case
    let mut dcfg = SitemapConfig::default();
    dcfg.enabled = false;
    let disabled = SiteMapStore::new(dcfg, traffic.clone());
    feed_detail(&disabled, &traffic, s1);
    assert!(disabled.site_summaries(None, None, None).is_empty());
    assert!(disabled.nav_summary_line("https://q.test/").is_none());
    assert_eq!(disabled.overview_json(&in_mem_pool(&traffic), None, None, None)["enabled"], false);
    assert_eq!(disabled.clear(None, None), 0);
}

// ---------------------------------------------------------------------------
// Persistence roundtrip (no full JS source saved, stable node ids, corrupt safe)
// ---------------------------------------------------------------------------

#[test]
fn persist_roundtrip_stable_node_ids_and_corrupt_file_resilience() {
    let dir = TempDir::new("sitemap-persist");
    let traffic = Arc::new(TrafficStore::new(TrafficConfig::default()));
    let mut cfg = SitemapConfig::default();
    cfg.persist = true;
    cfg.persist_dir = dir.path().join("snaps");
    std::fs::create_dir_all(&cfg.persist_dir).unwrap();

    let filler = "Z".repeat(20_000);
    let js = format!("const filler = \"{filler}\";\n") + "fetch('/api/persisted');\nfetch(`/api/persisted/${userId}`);\n";
    let tag = Tag { sid: Some("sp"), inst: Some("inst-p"), tab: Some("t"), owner: Some("main") };

    let orig_ids = {
        let store = SiteMapStore::new(cfg.clone(), traffic.clone());
        let d = ingest_traffic(&traffic, "pdoc", "GET", "https://p.test/home", "Document", "text/html", 200, "<html>", tag, 1000);
        feed_detail(&store, &traffic, d);
        let sid = ingest_traffic(&traffic, "pjs", "GET", "https://p.test/app.js", "Script", "application/javascript", 200, &js, tag, 1010);
        feed_detail(&store, &traffic, sid);
        let pool = in_mem_pool(&traffic);
        let ch = store.children_json(Some(&pool), &children_params("site", "inst-p", "p.test")).unwrap();
        let ids: Vec<String> = ch["nodes"].as_array().unwrap().iter().map(|n| n["id"].as_str().unwrap().to_string()).collect();
        let st_id = store.overview_json(&pool, None, None, None)["browsers"][0]["sites"][0]["id"].as_str().unwrap().to_string();
        store.persist_now();

        // Snapshot files exist and never contain the full JS filler string.
        let mut found_snap = false;
        for entry in std::fs::read_dir(&cfg.persist_dir).unwrap().flatten() {
            let raw = std::fs::read_to_string(entry.path()).unwrap();
            assert!(!raw.contains(&filler), "full JS body must not be persisted");
            assert!(raw.contains("/api/persisted/"));
            found_snap = true;
        }
        assert!(found_snap);
        (ids, st_id)
    };

    // Drop non-Tokio store then restore into a new store with same config (non-Tokio again).
    let restored = SiteMapStore::new(cfg.clone(), traffic.clone());
    let pool = in_mem_pool(&traffic);
    let ch = restored.children_json(Some(&pool), &children_params("site", "inst-p", "p.test")).unwrap();
    let ids2: Vec<String> = ch["nodes"].as_array().unwrap().iter().map(|n| n["id"].as_str().unwrap().to_string()).collect();
    let mut ids1_sorted = orig_ids.0.clone();
    ids1_sorted.sort();
    let mut ids2_sorted = ids2.clone();
    ids2_sorted.sort();
    assert_eq!(ids1_sorted, ids2_sorted, "deterministic node ids survive restart");
    assert_eq!(restored.overview_json(&pool, None, None, None)["browsers"][0]["sites"][0]["id"], orig_ids.1);

    // Corrupt JSON file ignored without panic.
    std::fs::write(cfg.persist_dir.join("deadbeefdeadbeef.json"), b"{ not valid json !!!").unwrap();
    let restored2 = SiteMapStore::new(cfg.clone(), traffic.clone());
    assert_eq!(restored2.site_summaries(None, None, None).len(), 1);

    // Clear with persistence removes on-disk snapshots too.
    restored2.clear(None, None);
    let after_clear = SiteMapStore::new(cfg.clone(), traffic.clone());
    assert!(after_clear.site_summaries(None, None, None).is_empty());
}

// ---------------------------------------------------------------------------
// Live Tokio subscription, backfill and traffic clear event
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_subscription_backfill_dedup_and_traffic_clear_event() {
    let dir = TempDir::new("sitemap-live");
    let traffic = Arc::new(TrafficStore::new(TrafficConfig::default()));
    let pool = Arc::new(BrowserPool::new(
        BrowserManagerConfig::default(),
        traffic.clone(),
        dir.path().join("profiles"),
        dir.path().join("screenshots"),
    ));
    let tag = Tag { sid: Some("live-s"), inst: Some("live-inst"), tab: Some("t"), owner: None };

    // Historical traffic ingested BEFORE sitemap_store() is first created -> backfill must catch it.
    let doc_id = ingest_traffic(&traffic, "livedoc", "GET", "https://live.test/index", "Document", "text/html", 200, "<html>", tag, 1000);
    let _ = doc_id;
    let js_id = ingest_traffic(&traffic, "livejs", "GET", "https://live.test/a.js", "Script", "application/javascript", 200, "fetch('/api/from-backfill');", tag, 1010);
    let _ = js_id;

    let store1 = pool.sitemap_store();
    let store2 = pool.sitemap_store();
    assert!(Arc::ptr_eq(&store1, &store2), "BrowserPool sitemap_store is a singleton OnceLock Arc");

    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let s = store1.site_summaries(None, None, None);
            if s.len() == 1 && s[0].endpoints >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("backfill indexes pre-existing traffic within 5s");

    // Live traffic notification (not manually passed to store) is picked up by subscription.
    let live_id = ingest_traffic(&traffic, "livexhr", "POST", "https://live.test/api/live-stream", "Fetch", "application/json", 201, "{}", tag, 2000);
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let eps = store1.site_endpoints_snapshot(&store1.site_summaries(None, None, None)[0].site_key);
            if eps.iter().any(|e| e.path == "/api/live-stream" && e.from_traffic) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("live traffic event indexed within 5s");

    // Re-feeding same detail manually is a no-op thanks to processed_traffic dedup.
    let before = store1.site_endpoints_snapshot(&store1.site_summaries(None, None, None)[0].site_key);
    feed_detail(&store1, &traffic, live_id);
    let after = store1.site_endpoints_snapshot(&store1.site_summaries(None, None, None)[0].site_key);
    assert_eq!(before.len(), after.len());

    // traffic.clear() emits clear stream event -> subscription clears in-memory roadmap.
    traffic.clear();
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if store1.site_summaries(None, None, None).is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("clear event clears sitemap index");
}

#[test]
fn deep_endpoint_after_300kb_padding_and_script_cap_relaxation() {
    // Real TrafficStore with default config: Script body of 350KB must NOT be cut at 256KB,
    // while Document body IS cut at 256KB; sitemap sees path placed after 300KB of JS.
    let traffic = Arc::new(TrafficStore::new(TrafficConfig::from_config(&Config::default())));
    let padding = "/* ".to_string() + &"x".repeat(360 * 1024) + " */\n";
    let js = format!("{padding}\nfetch('/api/deep/beyond-256kb');\n");
    assert!(js.len() > 320 * 1024);

    let tag = Tag { sid: Some("d"), inst: Some("d"), tab: Some("t"), owner: None };
    let sid = ingest_traffic(&traffic, "deepjs", "GET", "https://deep.test/app.js", "Script", "application/javascript", 200, &js, tag, 1000);
    let d = traffic.get(sid).unwrap();
    let resp = d.response.unwrap();
    assert_eq!(resp.body.as_deref().map(str::len), Some(js.len()), "Script body preserved past 256KB");
    assert!(!resp.body_truncated);

    let did = ingest_traffic(&traffic, "deepdoc", "GET", "https://deep.test/", "Document", "text/html", 200, &"h".repeat(300 * 1024), tag, 1010);
    let dr = traffic.get(did).unwrap().response.unwrap();
    assert_eq!(dr.body.unwrap().len(), 262_144);
    assert!(dr.body_truncated);

    let store = mem_store(&traffic);
    feed_detail(&store, &traffic, sid);
    let eps = store.site_endpoints_snapshot(&store.site_summaries(None, None, None)[0].site_key);
    assert!(eps.iter().any(|e| e.path == "/api/deep/beyond-256kb"), "endpoint after 300KB padding extracted");
}

// ---------------------------------------------------------------------------
// HTTP API integration via WebState::new + router + oneshot
// ---------------------------------------------------------------------------

fn web_test_config(dir: &TempDir, sitemap_enabled: bool) -> Config {
    Config {
        cwd: dir.path().to_path_buf(),
        session_dir: Some(dir.path().join("sessions")),
        traffic_persist: false,
        sitemap_persist: false,
        sitemap_enabled,
        wait_background_on_end: false,
        ..Config::default()
    }
}

fn make_web_state(dir: &TempDir, sitemap_enabled: bool) -> Arc<WebState> {
    let cfg = web_test_config(dir, sitemap_enabled);
    Arc::new(WebState::new(
        cfg,
        Arc::new(ScriptedProvider::new(Vec::new())),
        Arc::new(ToolRegistry::new()),
        Arc::new(McpManager::empty()),
        None,
    ))
}

async fn http_json(app: &Router, method: &str, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
    let b = Request::builder().method(method).uri(uri);
    let req = match body {
        Some(v) => b.header("content-type", "application/json").body(Body::from(serde_json::to_vec(&v).unwrap())).unwrap(),
        None => b.body(Body::empty()).unwrap(),
    };
    let resp = app.clone().oneshot(req).await.expect("oneshot");
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let v: Value = serde_json::from_slice(&bytes).unwrap_or_else(|e| panic!("non-JSON response {status} ({e}): {}", String::from_utf8_lossy(&bytes)));
    (status, v)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_overview_children_detail_clear_contract_end_to_end() {
    let dir = TempDir::new("sitemap-http");
    let state = make_web_state(&dir, true);
    assert_eq!(state.traffic.config().script_max_body_bytes, 5 * 1024 * 1024);

    let tag = Tag { sid: Some("http-sess"), inst: Some("http-sess"), tab: Some("t1"), owner: Some("main") };
    let d = ingest_traffic(&state.traffic, "h-doc", "GET", "https://http.test/home", "Document", "text/html", 200, "<html>", tag, 1000);
    let j = ingest_traffic(
        &state.traffic,
        "h-js",
        "GET",
        "https://http.test/static/app.js",
        "Script",
        "application/javascript",
        200,
        "fetch(`/api/v1/user/${userId}`, { method: 'GET' }); fetch('/api/hidden-only');",
        tag,
        1010,
    );
    let r = ingest_traffic(&state.traffic, "h-xhr", "GET", "https://http.test/api/v1/user/42?id=7", "XHR", "application/json", 200, "{}", tag, 1020);
    let _ = (d, j, r);

    // Instantiate pool's store (starts backfill + subscription) and wait until traffic is indexed.
    let store = state.browser_pool.sitemap_store();
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let ov = store.overview_json(&state.browser_pool, None, None, None);
            if ov["totals"]["sites"] == json!(1) && ov["totals"]["endpoints"].as_u64().unwrap_or(0) >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("web traffic auto-indexed");

    let app = router(state.clone());

    // 1. overview
    let (st, ov) = http_json(&app, "GET", "/api/sitemap/overview", None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(ov["ok"], true);
    assert_eq!(ov["enabled"], true);
    assert_eq!(ov["browsers"].as_array().unwrap().len(), 1);
    let b0 = &ov["browsers"][0];
    assert!(b0["id"].as_str().unwrap().starts_with("b_"));
    assert_eq!(b0["instance_key"], "http-sess");
    assert_eq!(b0["session_id"], "http-sess");
    assert_eq!(b0["running"], false);
    assert_eq!(b0["control_mode"], "agent");
    let s0 = &b0["sites"][0];
    assert!(s0["id"].as_str().unwrap().starts_with("st_"));
    assert_eq!(s0["origin"], "https://http.test");
    assert_eq!(s0["host"], "http.test");
    assert_eq!(s0["page_count"], 1);
    assert_eq!(s0["script_count"], 1);
    assert_eq!(s0["third_party_scripts"], 0);
    assert!(s0["endpoint_count"].as_u64().unwrap() >= 2);
    assert!(ov["totals"]["endpoints"].as_u64().unwrap() == ov["totals"]["hidden"].as_u64().unwrap() || ov["totals"]["hidden"].as_u64().unwrap() <= ov["totals"]["endpoints"].as_u64().unwrap());

    // Scope filters on overview
    let (_, ov_other) = http_json(&app, "GET", "/api/sitemap/overview?browser_instance=other-inst", None).await;
    assert_eq!(ov_other["totals"]["sites"], 0);
    let (_, ov_sess) = http_json(&app, "GET", "/api/sitemap/overview?session_id=http-sess", None).await;
    assert_eq!(ov_sess["totals"]["sites"], 1);

    // 2. children paths
    let (st, ch) = http_json(
        &app,
        "GET",
        "/api/sitemap/children?parent_kind=site&browser_instance=http-sess&site=http.test&view=paths&limit=2&offset=0",
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(ch["ok"], true);
    assert_eq!(ch["enabled"], true);
    assert_eq!(ch["limit"], 2);
    assert_eq!(ch["offset"], 0);
    assert!(ch["total"].as_u64().unwrap() >= 2);
    assert_eq!(ch["nodes"].as_array().unwrap().len(), 2);
    assert_eq!(ch["has_more"], true);
    assert_eq!(ch["next_offset"], 2);
    assert_sitemap_node_shape(&ch["nodes"][0]);

    // children view=js (scripts)
    let (st, ch_js) = http_json(
        &app,
        "GET",
        "/api/sitemap/children?parent_kind=site&browser_instance=http-sess&site=http.test&view=js",
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(ch_js["total"], 1);
    let script_node = &ch_js["nodes"][0];
    assert_sitemap_node_shape(script_node);
    assert_eq!(script_node["parent_id"], s0["id"]);
    assert_eq!(script_node["kind"], "script");
    assert_eq!(script_node["script"]["traffic_id"], j);
    assert_eq!(script_node["script"]["third_party"], false);
    assert_eq!(script_node["script"]["script_id"], script_node["id"]);
    let script_node_id = script_node["id"].as_str().unwrap().to_string();

    // children of script
    let (st, ch_script_children) = http_json(
        &app,
        "GET",
        &format!("/api/sitemap/children?parent_kind=script&browser_instance=http-sess&site=http.test&script={script_node_id}"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(ch_script_children["total"], 2);
    assert!(ch_script_children["nodes"].as_array().unwrap().iter().all(|n| n["parent_id"] == script_node_id));

    // 400 cases
    for bad_uri in [
        "/api/sitemap/children",
        "/api/sitemap/children?parent_kind=bogus&browser_instance=http-sess&site=http.test",
        "/api/sitemap/children?parent_kind=site&browser_instance=&site=http.test",
        "/api/sitemap/children?parent_kind=site&browser_instance=http-sess&site=",
        "/api/sitemap/children?parent_kind=script&browser_instance=http-sess&site=http.test",
        "/api/sitemap/children?parent_kind=site&browser_instance=http-sess&site=http.test&offset=abc",
    ] {
        let (st, v) = http_json(&app, "GET", bad_uri, None).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "uri {bad_uri} should be 400");
        assert!(v["error"].is_string(), "error field present: {v}");
    }

    // 3. detail (endpoint from traffic + js)
    let ep_node_id = ch["nodes"][0]["id"].as_str().unwrap();
    let (st, det) = http_json(&app, "GET", &format!("/api/sitemap/detail?node_id={ep_node_id}"), None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(det["ok"], true);
    assert_sitemap_node_shape(&det["node"]);
    assert!(det["resolved_url"].is_string());
    assert!(det["raw_samples"].is_array());
    assert!(det["sources"].is_array());
    assert!(det["traffic_samples"].is_array());
    assert!(det["total_source_refs"].is_u64());

    // detail script and site nodes
    let (st, sdet) = http_json(&app, "GET", &format!("/api/sitemap/detail?node_id={script_node_id}"), None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(sdet["resolved_url"], "https://http.test/static/app.js");
    assert_eq!(sdet["traffic_samples"].as_array().unwrap().len(), 1);

    let st_id = s0["id"].as_str().unwrap();
    let (st, stdet) = http_json(&app, "GET", &format!("/api/sitemap/detail?node_id={st_id}"), None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(stdet["resolved_url"], "https://http.test");
    assert_eq!(stdet["node"]["kind"], "site");

    let (st, _) = http_json(&app, "GET", "/api/sitemap/detail", None).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let (st, notfound) = http_json(&app, "GET", "/api/sitemap/detail?node_id=ep_missing", None).await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    assert_eq!(notfound, json!({"error": "node not found"}));

    // 3b. tree route
    let (st, tr) = http_json(
        &app,
        "GET",
        "/api/sitemap/tree?browser_instance=http-sess&site=http.test",
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(tr["ok"], true);
    assert_eq!(tr["enabled"], true);
    assert_eq!(tr["mode"], "tree");
    assert_eq!(tr["prefix"], "");
    assert_eq!(tr["offset"], 0);
    assert_eq!(tr["limit"], 100);
    assert!(tr["total"].as_u64().unwrap() >= 2);
    assert!(tr["entries"].as_array().unwrap().iter().any(|e| e["path"] == "/api"));
    let (st, tr_flat) = http_json(
        &app,
        "GET",
        "/api/sitemap/tree?browser_instance=http-sess&site=http.test&q=hidden&flat=1&prefix=/api&sort=path&limit=2",
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(tr_flat["mode"], "flat");
    assert_eq!(tr_flat["prefix"], "/api");
    assert_eq!(tr_flat["limit"], 2);
    assert_eq!(tr_flat["offset"], 0);
    assert!(tr_flat["entries"].as_array().unwrap().iter().all(|e| e["kind"] == "endpoint"));
    for bad_uri in [
        "/api/sitemap/tree?browser_instance=http-sess",
        "/api/sitemap/tree?site=http.test",
        "/api/sitemap/tree?browser_instance=&site=http.test",
        "/api/sitemap/tree?browser_instance=http-sess&site=",
        "/api/sitemap/tree?browser_instance=http-sess&site=http.test&limit=abc",
        "/api/sitemap/tree?browser_instance=http-sess&site=http.test&offset=-1",
    ] {
        let (st, v) = http_json(&app, "GET", bad_uri, None).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "uri {bad_uri} should be 400");
        assert!(v["error"].is_string(), "error field present: {v}");
    }

    // 4. clear: requires `project_id` or `session_id` (or `all: true` alone);
    //    `browser_instance`/`site` are only additional filters and an empty body or `{}` is
    //    rejected.
    for (body, needle) in [
        (Some(json!({})), "refusing to clear"),
        (None, "refusing to clear"),
        (Some(json!({"project_id": "  "})), "refusing to clear"),
        (Some(json!({"browser_instance": "http-sess"})), "refusing to clear"),
        (Some(json!({"site": "http.test"})), "refusing to clear"),
        (Some(json!({"browser_instance": "http-sess", "site": "http.test"})), "refusing to clear"),
    ] {
        let (st, v) = http_json(&app, "POST", "/api/sitemap/clear", body).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{v}");
        assert!(v["error"].as_str().unwrap_or("").contains(needle), "{v}");
    }
    let (st, cl) = http_json(&app, "POST", "/api/sitemap/clear", Some(json!({"all": true}))).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(cl["ok"], true);
    assert!(cl["cleared"].as_u64().unwrap() > 0);
    let (_, ov_after) = http_json(&app, "GET", "/api/sitemap/overview", None).await;
    assert_eq!(ov_after["totals"]["sites"], 0);
    assert_eq!(ov_after["totals"]["endpoints"], 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_sitemap_disabled_contract_and_tool_disabled_hint() {
    let dir = TempDir::new("sitemap-disabled");
    let state = make_web_state(&dir, false);
    let app = router(state.clone());
    let (st, ov) = http_json(&app, "GET", "/api/sitemap/overview", None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(ov["enabled"], false);
    assert_eq!(ov["browsers"], json!([]));

    let (st, ch) = http_json(&app, "GET", "/api/sitemap/children?parent_kind=site&browser_instance=x&site=y", None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(ch["enabled"], false);
    assert_eq!(ch["nodes"], json!([]));
    assert_eq!(ch["total"], 0);

    let (st, cl) = http_json(&app, "POST", "/api/sitemap/clear", Some(json!({"all": true}))).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(cl["ok"], true);

    let tool = SiteMapTool::with_pool(state.browser_pool.clone());
    let ctx = test_tool_ctx(Some("any"), None, dir.path());
    for action in ["overview", "list_groups", "list_endpoints", "list_scripts", "endpoint_context"] {
        let v = call_tool(&tool, json!({"action": action, "browser_instance": "x"}), &ctx).await;
        assert_eq!(v["enabled"], false);
        assert!(v["hint"].as_str().unwrap_or("").contains("OXSY_SITEMAP_ENABLED=1"), "{v}");
    }
}

async fn next_sse_data_frame(body: &mut axum::body::Body) -> (String, Value) {
    tokio::time::timeout(Duration::from_secs(5), async {
        let mut raw = String::new();
        loop {
            let frame = body.frame().await.expect("stream ended").expect("body ok");
            let bytes = frame.into_data().map(|d| d.to_vec()).unwrap_or_default();
            raw.push_str(&String::from_utf8_lossy(&bytes));
            if let Some(pos) = raw.find("\n\n") {
                let chunk = raw[..pos].to_string();
                let data_lines: Vec<&str> = chunk
                    .lines()
                    .filter_map(|l| l.strip_prefix("data:").map(str::trim_start))
                    .collect();
                if !data_lines.is_empty() {
                    let parsed_val: Value = serde_json::from_str(&data_lines.join("\n")).unwrap();
                    return (chunk, parsed_val);
                }
                raw.clear();
            }
        }
    })
    .await
    .expect("SSE frame within 5s timeout")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_sse_stream_hello_changed_and_lagged_burst_resilience() {
    let dir = TempDir::new("sitemap-sse");
    let state = make_web_state(&dir, true);
    let app = router(state.clone());

    let resp = app.clone().oneshot(Request::builder().uri("/api/sitemap/stream").body(Body::empty()).unwrap()).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let ct = resp.headers().get("content-type").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    assert!(ct.starts_with("text/event-stream"), "{ct}");
    let mut body = resp.into_body();

    let (raw_hello, hello) = next_sse_data_frame(&mut body).await;
    assert!(raw_hello.starts_with("data:"));
    assert!(!raw_hello.contains("event:"), "unnamed SSE frame: {raw_hello}");
    assert_eq!(hello["type"], "sitemap");
    assert_eq!(hello["action"], "hello");
    let hello_rev = hello["revision"].as_u64().unwrap();

    // Trigger a burst larger than revision broadcast channel capacity (16) so the SSE task lags.
    let store = state.browser_pool.sitemap_store();
    for i in 0..60 {
        let id = ingest_traffic(
            &state.traffic,
            &format!("burst-{i}"),
            "GET",
            &format!("https://burst.test/api/{i}"),
            "XHR",
            "application/json",
            200,
            "{}",
            Tag { sid: Some("bs"), inst: Some("bs-inst"), tab: None, owner: None },
            1000 + i,
        );
        feed_detail(&store, &state.traffic, id);
    }

    let (_, changed) = next_sse_data_frame(&mut body).await;
    assert_eq!(changed["type"], "sitemap");
    assert_eq!(changed["action"], "changed");
    assert!(changed["revision"].as_u64().unwrap() > hello_rev);

    // Stream must still be alive and deliver subsequent changes after the burst.
    tokio::time::sleep(Duration::from_millis(450)).await;
    let extra_id = ingest_traffic(&state.traffic, "after-burst", "GET", "https://burst.test/api/after", "XHR", "application/json", 200, "{}", Tag { sid: Some("bs"), inst: Some("bs-inst"), tab: None, owner: None }, 9000);
    feed_detail(&store, &state.traffic, extra_id);
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let (_, ev) = next_sse_data_frame(&mut body).await;
            if ev["action"] == "changed" {
                break;
            }
        }
    })
    .await
    .expect("stream still produces changed events after burst");
}

// ---------------------------------------------------------------------------
// site_map AI tool tests
// ---------------------------------------------------------------------------

fn build_two_session_traffic() -> Arc<TrafficStore> {
    let traffic = Arc::new(TrafficStore::new(TrafficConfig::default()));
    let a = Tag { sid: Some("sess-A"), inst: Some("sess-A"), tab: Some("ta"), owner: Some("main") };
    ingest_traffic(&traffic, "a-doc", "GET", "https://a.test/home", "Document", "text/html", 200, "<html>", a, 1000);
    ingest_traffic(
        &traffic,
        "a-js",
        "GET",
        "https://a.test/app.js",
        "Script",
        "application/javascript",
        200,
        "fetch('/api/hidden-a'); fetch('/api/shared'); fetch(`/api/v1/user/${userId}`);",
        a,
        1010,
    );
    ingest_traffic(&traffic, "a-tr-only", "GET", "https://a.test/api/only-requested", "XHR", "application/json", 200, "{}", a, 1020);
    ingest_traffic(
        &traffic,
        "a-tr-shared",
        "POST",
        "https://a.test/api/shared",
        "XHR",
        "application/json",
        200,
        "{}",
        a,
        1030,
    );
    ingest_traffic(&traffic, "a-other-owner", "GET", "https://a.test/api/other-owner", "XHR", "application/json", 200, "{}", Tag { owner: Some("subagent-1"), ..a }, 1040);

    let b = Tag { sid: Some("sess-B"), inst: Some("sess-B"), tab: Some("tb"), owner: Some("main") };
    ingest_traffic(&traffic, "b-doc", "GET", "https://b.test/portal", "Document", "text/html", 200, "<html>", b, 2000);
    ingest_traffic(&traffic, "b-js", "GET", "https://b.test/b.js", "Script", "application/javascript", 200, "fetch('/api/hidden-b');", b, 2010);
    traffic
}

#[test]
fn site_map_tool_schema_and_strict_input_validation() {
    let tool = SiteMapTool::new();
    assert_eq!(tool.name(), "site_map");
    assert!(tool.is_read_only(&json!({ "action": "overview" })));
    assert!(!tool.should_defer());
    assert!(!tool.description().is_empty());
    assert!(tool.description().contains("js_only") && tool.description().contains("endpoint_context"));

    let schema = tool.input_schema();
    assert_eq!(schema["type"], "object");
    assert_eq!(schema["required"], json!(["action"]));
    assert_eq!(
        schema["properties"]["action"]["enum"],
        json!(["overview", "list_groups", "list_endpoints", "list_scripts", "endpoint_context"])
    );
    assert_eq!(schema["properties"]["source"]["enum"], json!(["all", "js_only", "requested_only"]));
    assert_eq!(schema["properties"]["sort"]["enum"], json!(["count", "path"]));
    for key in [
        "action", "browser_instance", "session_id", "owner", "site", "source", "script", "q", "path_prefix",
        "prefix", "sort", "status", "include_assets", "endpoints", "offset", "limit",
    ] {
        assert!(schema["properties"].get(key).is_some(), "schema missing {key}");
    }

    // Registered in builtin_tools as 19th; research allowlist includes it.
    let builtins = crate::tools::builtin_tools();
    assert_eq!(builtins.len(), 32);
    assert_eq!(builtins[18].name(), "site_map");
    assert_eq!(builtins[19].name(), "traffic_annotate");
    assert_eq!(builtins[20].name(), "update_plan");
    assert_eq!(builtins[21].name(), "update_topology");
    assert_eq!(builtins[22].name(), "blackboard");
    assert_eq!(builtins[23].name(), "coverage");
    assert_eq!(builtins[24].name(), "js_analyze");
    assert_eq!(builtins[25].name(), "asset_query");
    assert_eq!(builtins[26].name(), "domain_collect");
    assert_eq!(builtins[27].name(), "company_query");
    assert_eq!(builtins[28].name(), "domain_brute");
    assert_eq!(builtins[29].name(), "host_collide");
    assert_eq!(builtins[30].name(), "port_scan");
    assert_eq!(builtins[31].name(), "due_diligence");
    let agents = crate::agents::registry::AgentRegistry::with_user_dir(Path::new("/tmp/sitemap-no-agents-dir"), None);
    let research = agents.get("research").expect("research builtin agent");
    assert!(research.tools.allows("site_map"));

    let dir = PathBuf::from(".");
    let ctx = test_tool_ctx(Some("s"), Some("main"), &dir);
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let bad_inputs = [
        json!({ "action": "bogus" }),
        json!({}),
        json!({ "action": 42 }),
        json!({ "action": "list_endpoints", "limit": "60" }),
        json!({ "action": "list_endpoints", "limit": 0 }),
        json!({ "action": "list_endpoints", "offset": -1 }),
        json!({ "action": "list_endpoints", "include_assets": "yes" }),
        json!({ "action": "list_endpoints", "status": "200" }),
        json!({ "action": "endpoint_context", "endpoints": "not-array" }),
        json!({ "action": "endpoint_context", "endpoints": [123] }),
        json!({ "action": "list_endpoints", "site": 99 }),
        json!({ "action": "list_endpoints", "source": "weird" }),
    ];
    for input in bad_inputs {
        let r = rt.block_on(tool.call(input.clone(), &ctx)).unwrap();
        assert!(r.is_error, "expected error for input {input}");
        if input.get("action").and_then(Value::as_str) != Some("list_endpoints")
            && input.get("action").and_then(Value::as_str) != Some("endpoint_context")
        {
            assert!(r.content.starts_with("invalid action"), "invalid action msg: {}", r.content);
        }
        assert!(tool.validate_input(&input, &ctx).is_err(), "validate_input rejects {input}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn site_map_tool_actions_scopes_owner_and_isolation() {
    let traffic = build_two_session_traffic();
    let dir = TempDir::new("sitemap-tool");
    let pool = Arc::new(BrowserPool::new(
        BrowserManagerConfig::default(),
        traffic.clone(),
        dir.path().join("profiles"),
        dir.path().join("screenshots"),
    ));
    let store = pool.sitemap_store();
    for s in traffic.summaries(100) {
        if let Some(d) = traffic.get(s.id) {
            store.ingest_detail(&d);
        }
    }

    let tool = SiteMapTool::with_pool(pool.clone());
    let ctx_a = test_tool_ctx(Some("sess-A"), Some("main"), dir.path());

    // 1. overview defaults to ctx.session_id (sess-A), excludes sess-B.
    let ov = call_tool(&tool, json!({"action": "overview"}), &ctx_a).await;
    assert_eq!(ov["ok"], true);
    assert_eq!(ov["enabled"], true);
    let sites = ov["sites"].as_array().unwrap();
    assert_eq!(sites.len(), 1, "only sess-A site by default: {ov}");
    assert_eq!(sites[0]["site"], "https://a.test");
    assert_eq!(sites[0]["host"], "a.test");
    assert_eq!(sites[0]["pages"], 1);
    assert_eq!(sites[0]["scripts"], 1);
    assert!(ov["hint"].as_str().unwrap().contains("js_only"));

    // Explicit browser_instance overrides session scope (finds sess-B).
    let ov_b = call_tool(&tool, json!({"action": "overview", "browser_instance": "sess-B"}), &ctx_a).await;
    assert_eq!(ov_b["sites"].as_array().unwrap().len(), 1);
    assert_eq!(ov_b["sites"][0]["site"], "https://b.test");

    // owner=self filter on list_endpoints
    let own = call_tool(
        &tool,
        json!({"action": "list_endpoints", "site": "a.test", "source": "requested_only", "owner": "self"}),
        &ctx_a,
    )
    .await;
    assert!(own["items"].as_array().unwrap().iter().any(|i| i["path"] == "/api/only-requested"));
    assert!(!own["items"].as_array().unwrap().iter().any(|i| i["path"] == "/api/other-owner"), "owner=self excludes subagent-1 traffic");

    // js_only endpoints: hidden-a, user/{param}, NOT shared (shared was requested too).
    let le = call_tool(&tool, json!({"action": "list_endpoints", "site": "a.test", "source": "js_only"}), &ctx_a).await;
    assert_eq!(le["site"], "https://a.test");
    assert_eq!(le["total"], 2, "{le}");
    assert_eq!(le["has_more"], false);
    for item in le["items"].as_array().unwrap() {
        assert!(item.get("path").is_some());
        assert!(item.get("url").is_some());
        assert!(item.get("methods").is_some());
        assert_eq!(item["source"], "js");
        assert!(item.get("query_keys").is_some());
        assert!(item.get("last_status").is_some());
        assert!(item.get("param_hints").is_some());
        assert!(item.get("inferred_from").is_some());
    }
    let tmpl = le["items"].as_array().unwrap().iter().find(|i| i["path"] == "/api/v1/user/{param}").unwrap();
    assert_eq!(tmpl["param_hints"], json!(["userId"]));
    assert_eq!(tmpl["inferred_from"], "callsite");
    assert_eq!(tmpl["methods"], json!(["GET"]));

    // requested_only includes shared + only-requested (+ other-owner not filtered here)
    let ro = call_tool(&tool, json!({"action": "list_endpoints", "site": "a.test", "source": "requested_only"}), &ctx_a).await;
    assert!(ro["items"].as_array().unwrap().iter().any(|i| i["path"] == "/api/shared" && i["source"] == "js+traffic"));
    assert!(ro["items"].as_array().unwrap().iter().any(|i| i["path"] == "/api/only-requested" && i["source"] == "traffic"));

    // Multiple sites in scope without site -> candidate_sites (not error).
    let multi = call_tool(&tool, json!({"action": "list_endpoints", "session_id": "sess-A", "site": null, "browser_instance": null}), &ctx_a).await;
    assert_eq!(multi.get("candidate_sites").is_some() || multi["items"].is_array(), true);
    // Force multi-site in same scope via browser_instance matching sess-A? Both a.test & second site in sess-A:
    // Add second site to sess-A traffic & store, then check candidate_sites.
    let id_extra = ingest_traffic(&traffic, "a-second-doc", "GET", "https://second.test/index", "Document", "text/html", 200, "<html>", Tag { sid: Some("sess-A"), inst: Some("sess-A"), tab: Some("ta"), owner: Some("main") }, 5000);
    feed_detail(&store, &traffic, id_extra);
    let cand = call_tool(&tool, json!({"action": "list_endpoints"}), &ctx_a).await;
    assert!(cand["candidate_sites"].is_array(), "{cand}");
    assert!(cand["candidate_sites"].as_array().unwrap().len() >= 2);

    // list_scripts
    let ls = call_tool(&tool, json!({"action": "list_scripts", "site": "a.test"}), &ctx_a).await;
    assert_eq!(ls["total"], 1);
    assert_eq!(ls["limit"], 50);
    let s0 = &ls["items"][0];
    assert_eq!(s0["script_url"], "https://a.test/app.js");
    assert_eq!(s0["filename"], "app.js");
    assert_eq!(s0["third_party"], false);
    assert_eq!(s0["endpoint_count"], 3);

    // endpoint_context via path substring and URL, max 3 contexts, snippet <= 240.
    let ec = call_tool(
        &tool,
        json!({"action": "endpoint_context", "site": "a.test", "endpoints": ["/api/v1/user/{param}", "https://a.test/api/hidden-a"]}),
        &ctx_a,
    )
    .await;
    assert_eq!(ec["ok"], true);
    let items = ec["items"].as_array().unwrap();
    assert_eq!(items.len(), 2, "{ec}");
    for it in items {
        assert!(it.get("path").is_some() && it.get("url").is_some() && it.get("methods").is_some());
        let ctxs = it["contexts"].as_array().unwrap();
        assert!(!ctxs.is_empty() && ctxs.len() <= 3);
        for c in ctxs {
            assert!(c["script_url"].as_str().unwrap().contains("app.js"));
            assert!(c["snippet"].as_str().unwrap().chars().count() <= 240);
            assert!(c["line"].as_u64().unwrap() >= 1);
            assert!(c.get("inferred_method").is_some());
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn site_map_tool_24kb_cap_and_binding_resolution_and_script_param() {
    let dir = TempDir::new("sitemap-cap");
    let state = make_web_state(&dir, true);
    // Build pool-independent store via state pool; insert 80 long endpoints into a JS file.
    let mut js = String::new();
    for i in 0..80 {
        let pad = format!("{:03}", i);
        let long_tail = "a".repeat(180);
        js.push_str(&format!("const v{i} = '/api/long/{pad}/{long_tail}';\n"));
    }
    let tag = Tag { sid: Some("cap-sess"), inst: Some("cap-sess"), tab: Some("t"), owner: None };
    ingest_traffic(&state.traffic, "cap-doc", "GET", "https://cap.test/", "Document", "text/html", 200, "<html>", tag, 1000);
    ingest_traffic(&state.traffic, "cap-js", "GET", "https://cap.test/big.js", "Script", "application/javascript", 200, &js, tag, 1010);

    // Use SiteMapTool::new() WITHOUT explicit pool to verify resolve_pool_for_tool via WebState binding.
    let tools_arc = state.tools.clone();
    let tool = SiteMapTool::new();
    let mut ctx = test_tool_ctx(Some("cap-sess"), Some("main"), dir.path());
    ctx.tools = Some(tools_arc);

    let store = state.browser_pool.sitemap_store();
    // Feed synchronously (processed_traffic dedups against concurrent backfill).
    for s in state.traffic.summaries(10) {
        if let Some(d) = state.traffic.get(s.id) {
            store.ingest_detail(&d);
        }
    }

    let le = call_tool(&tool, json!({"action": "list_endpoints", "site": "cap.test", "q": "/api/long", "limit": 200}), &ctx).await;
    assert_eq!(le["total"], 80, "{le}");
    assert_eq!(le["truncated_by_size"], true, "response was shrunk under 24KB");
    assert!(le["items"].as_array().unwrap().len() < 80);

    // Also verify raw ToolResult string length <= 24_000 chars.
    let raw = tool
        .call(json!({"action": "list_endpoints", "site": "cap.test", "limit": 200}), &ctx)
        .await
        .unwrap();
    assert!(raw.content.chars().count() <= 24_000, "len={}", raw.content.len());
    assert!(!raw.is_error);

    // Pagination still consistent on unshrunk page size.
    let page = call_tool(&tool, json!({"action": "list_endpoints", "site": "cap.test", "q": "/api/long", "limit": 30, "offset": 0}), &ctx).await;
    assert_eq!(page["total"], 80);
    assert_eq!(page["items"].as_array().unwrap().len(), 30);
    assert_eq!(page["has_more"], true);
    assert_eq!(page["next_offset"], 30);

    // script param filter narrows endpoints to those extracted from matching script filename.
    let by_script = call_tool(&tool, json!({"action": "list_endpoints", "site": "cap.test", "script": "big.js", "limit": 200}), &ctx).await;
    assert_eq!(by_script["total"], 80);

    let ls = call_tool(&tool, json!({"action": "list_scripts", "site": "cap.test"}), &ctx).await;
    assert_eq!(ls["total"], 1);
    assert_eq!(ls["items"][0]["endpoint_count"], 80);

    let ctx_b = test_tool_ctx(Some("other-session"), Some("main"), dir.path());
    let isolated = call_tool(&tool, json!({"action": "overview"}), &ctx_b).await;
    assert_eq!(isolated["sites"], json!([]), "other session sees no cap-sess sites");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn browser_tool_navigate_appends_roadmap_line_via_pool_only() {
    let fake = FakeSidecar::new("sitemap-nav");
    let dir = TempDir::new("sitemap-nav-ctx");
    let traffic = Arc::new(TrafficStore::new(TrafficConfig::default()));
    let pool = Arc::new(BrowserPool::new(
        fake.config(),
        traffic.clone(),
        dir.path().join("profiles"),
        dir.path().join("screenshots"),
    ));
    let tool = BrowserTool::with_pool(pool.clone());
    let ctx = test_tool_ctx(Some("nav-sess"), None, dir.path());

    let nav1 = tool
        .call(json!({"action": "navigate", "url": "http://nav-site.test/page"}), &ctx)
        .await
        .unwrap();
    assert!(!nav1.is_error, "{}", nav1.content);
    assert!(nav1.content.contains("[路线图]"), "pool navigate gets roadmap hint: {}", nav1.content);
    assert!(nav1.content.contains("site_map"), "{}", nav1.content);

    // get_state must NOT get the roadmap line.
    let gs = tool.call(json!({"action": "get_state"}), &ctx).await.unwrap();
    assert!(!gs.content.contains("[路线图]"));

    // Now index site in pool's sitemap store -> subsequent navigate shows counts line.
    let store = pool.sitemap_store();
    let tag = Tag { sid: Some("nav-sess"), inst: Some("nav-sess"), tab: Some("t"), owner: None };
    let d = ingest_traffic(&traffic, "nd", "GET", "http://nav-site.test/page", "Document", "text/html", 200, "<html>", tag, 1000);
    let j = ingest_traffic(&traffic, "nj", "GET", "http://nav-site.test/a.js", "Script", "application/javascript", 200, "fetch('/api/nav-hidden');", tag, 1010);
    feed_detail(&store, &traffic, d);
    feed_detail(&store, &traffic, j);
    assert!(store.nav_summary_line("http://nav-site.test/page").unwrap().contains("已收录"));

    let nav2 = tool
        .call(json!({"action": "new_tab", "url": "http://nav-site.test/other"}), &ctx)
        .await
        .unwrap();
    if !nav2.is_error {
        assert!(nav2.content.contains("[路线图]") && nav2.content.contains("已收录"), "{}", nav2.content);
    }

    // Clean up our own sidecar child process.
    if let Some(inst) = pool.find(Some("nav-sess"), None) {
        inst.manager.stop().await;
    }
    drop(tool);
    drop(pool);
}

// ---------------------------------------------------------------------------
// Directory tree (/api/sitemap/tree, site_map list_groups)
// ---------------------------------------------------------------------------

fn tree_entry_paths(v: &Value) -> Vec<String> {
    v["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["path"].as_str().unwrap().to_string())
        .collect()
}

#[test]
fn tree_aggregation_counts_sorting_hidden_unauthorized_risk_and_leaf_detail() {
    let (traffic, store) = build_tree_fixture();
    let pool = in_mem_pool(&traffic);

    // Root aggregate view.
    let root = store.tree_json(Some(&pool), &tree_params("inst", "t.test")).unwrap();
    assert_eq!(root["ok"], true);
    assert_eq!(root["enabled"], true);
    assert_eq!(root["mode"], "tree");
    assert_eq!(root["prefix"], "");
    assert_eq!(root["total"], 13);
    assert_eq!(root["hidden_count"], 9);
    assert_eq!(root["entry_total"], 4);
    assert_eq!(root["has_more"], false);
    assert_eq!(tree_entry_paths(&root), vec!["/api", "/v1", "/health", "/login"]);

    let api = &root["entries"][0];
    assert_eq!(api["kind"], "group");
    assert_eq!(api["name"], "api");
    assert_eq!(api["has_children"], true);
    assert_eq!(api["count"], 10);
    assert_eq!(api["hidden_count"], 6);
    assert_eq!(api["requested_count"], 4);
    assert_eq!(api["unauthorized_count"], 1);
    assert!(api["node"].is_null());
    assert_eq!(api["primary"], "read");
    let risk = api["risk_counts"].as_object().unwrap();
    assert_eq!(risk.len(), 7, "all risk keys present: {risk:?}");
    assert_eq!(api["risk_counts"], json!({
        "write": 2, "upload": 1, "export": 1, "auth": 1, "admin": 0, "read": 3, "other": 2
    }));

    let v1 = &root["entries"][1];
    assert_eq!(v1["kind"], "group");
    assert_eq!(v1["count"], 1);
    assert_eq!(v1["hidden_count"], 1);
    assert_eq!(v1["primary"], "read");

    let health = &root["entries"][2];
    assert_eq!(health["kind"], "endpoint");
    assert_eq!(health["name"], "health");
    assert_eq!(health["has_children"], false);
    assert_eq!(health["count"], 1);
    assert_eq!(health["hidden_count"], 1);
    assert_eq!(health["requested_count"], 0);
    assert_eq!(health["unauthorized_count"], 0);
    assert_eq!(health["primary"], "other");
    assert_eq!(health["risk_counts"], json!({
        "write": 0, "upload": 0, "export": 0, "auth": 0, "admin": 0, "read": 0, "other": 1
    }));
    let node = &health["node"];
    assert_sitemap_node_shape(node);
    assert_eq!(node["kind"], "endpoint");
    assert_eq!(node["path"], "/health");
    let det = store.detail_json(&traffic, node["id"].as_str().unwrap()).unwrap();
    assert_eq!(det["ok"], true);
    assert_eq!(det["node"]["path"], "/health");

    let login_leaf = &root["entries"][3];
    assert_eq!(login_leaf["kind"], "endpoint");
    assert_eq!(login_leaf["primary"], "auth");

    // Prefix expansion one level below /api (exact /api endpoint leaf kept; no collision with group).
    let mut p = tree_params("inst", "t.test");
    p.prefix = "api/".to_string();
    let api_view = store.tree_json(Some(&pool), &p).unwrap();
    assert_eq!(api_view["prefix"], "/api");
    assert_eq!(api_view["total"], 10);
    assert_eq!(api_view["hidden_count"], 6);
    assert_eq!(api_view["entry_total"], 6);
    assert_eq!(
        tree_entry_paths(&api_view),
        vec!["/api/users", "/api/orders", "/api/auth", "/api/secret", "/api", "/api/traffic-only"]
    );
    let users = &api_view["entries"][0];
    assert_eq!(users["kind"], "group");
    assert_eq!(users["name"], "users");
    assert_eq!(users["count"], 4);
    assert_eq!(users["hidden_count"], 3);
    assert_eq!(users["requested_count"], 1);
    assert_eq!(users["primary"], "write");
    assert_eq!(users["risk_counts"]["write"], 2);
    assert_eq!(users["risk_counts"]["read"], 2);
    let orders = &api_view["entries"][1];
    assert_eq!(orders["count"], 2);
    assert_eq!(orders["primary"], "upload", "tie upload/export resolves by key priority");
    assert_eq!(orders["risk_counts"]["upload"], 1);
    assert_eq!(orders["risk_counts"]["export"], 1);
    let auth_grp = &api_view["entries"][2];
    assert_eq!(auth_grp["path"], "/api/auth");
    assert_eq!(auth_grp["primary"], "auth");
    let secret_grp = &api_view["entries"][3];
    assert_eq!(secret_grp["path"], "/api/secret");
    assert_eq!(secret_grp["unauthorized_count"], 1);
    assert_eq!(secret_grp["primary"], "read");
    let exact_api = &api_view["entries"][4];
    assert_eq!(exact_api["kind"], "endpoint");
    assert_eq!(exact_api["path"], "/api");
    assert_eq!(exact_api["requested_count"], 1);
    assert!(exact_api["node"]["id"].as_str().is_some());
    let leaf = &api_view["entries"][5];
    assert_eq!(leaf["path"], "/api/traffic-only");
    assert_eq!(leaf["kind"], "endpoint");
    assert_sitemap_node_shape(&leaf["node"]);

    // Exact /api endpoint folded into /api group in deeper prefix views was not duplicated at root.
    assert!(root["entries"].as_array().unwrap().iter().all(|e| e["kind"] == "group" || e["path"] != "/api"));

    // Root "/" normalization.
    let mut pr = tree_params("inst", "t.test");
    pr.prefix = "/".to_string();
    let root2 = store.tree_json(Some(&pool), &pr).unwrap();
    assert_eq!(root2["prefix"], "");
    assert_eq!(root2["entry_total"], 4);
}

#[test]
fn tree_pagination_and_sort_path() {
    let (traffic, store) = build_tree_fixture();
    let pool = in_mem_pool(&traffic);

    let mut p = tree_params("inst", "t.test");
    p.limit = 2;
    let page1 = store.tree_json(Some(&pool), &p).unwrap();
    assert_eq!(tree_entry_paths(&page1), vec!["/api", "/v1"]);
    assert_eq!(page1["entry_total"], 4);
    assert_eq!(page1["offset"], 0);
    assert_eq!(page1["limit"], 2);
    assert_eq!(page1["has_more"], true);
    assert_eq!(page1["next_offset"], 2);

    p.offset = 2;
    let page2 = store.tree_json(Some(&pool), &p).unwrap();
    assert_eq!(tree_entry_paths(&page2), vec!["/health", "/login"]);
    assert_eq!(page2["offset"], 2);
    assert_eq!(page2["has_more"], false);
    assert_eq!(page2["next_offset"], 4);

    p.offset = 99;
    let past = store.tree_json(Some(&pool), &p).unwrap();
    assert_eq!(tree_entry_paths(&past), Vec::<String>::new());
    assert_eq!(past["has_more"], false);
    assert_eq!(past["next_offset"], 99);

    // sort=path flattens ordering across groups and leaves.
    let mut ps = tree_params("inst", "t.test");
    ps.sort = "path".to_string();
    let sorted = store.tree_json(Some(&pool), &ps).unwrap();
    assert_eq!(tree_entry_paths(&sorted), vec!["/api", "/health", "/login", "/v1"]);

    ps.prefix = "/api".to_string();
    let sorted_api = store.tree_json(Some(&pool), &ps).unwrap();
    assert_eq!(
        tree_entry_paths(&sorted_api),
        vec!["/api", "/api/auth", "/api/orders", "/api/secret", "/api/traffic-only", "/api/users"]
    );
}

#[test]
fn tree_flat_search_mode_filters_and_paginates() {
    let (traffic, store) = build_tree_fixture();
    let pool = in_mem_pool(&traffic);

    let mut p = tree_params("inst", "t.test");
    p.q = Some("usErS".to_string());
    let res = store.tree_json(Some(&pool), &p).unwrap();
    assert_eq!(res["mode"], "flat");
    assert_eq!(res["prefix"], "");
    assert_eq!(res["total"], 4);
    assert_eq!(res["hidden_count"], 3);
    assert_eq!(res["entry_total"], 4);
    assert_eq!(
        tree_entry_paths(&res),
        vec!["/api/users/delete", "/api/users/get", "/api/users/list", "/api/users/save"]
    );
    for e in res["entries"].as_array().unwrap() {
        assert_eq!(e["kind"], "endpoint");
        assert_eq!(e["has_children"], false);
        assert_eq!(e["count"], 1);
        assert_sitemap_node_shape(&e["node"]);
    }
    assert_eq!(res["entries"][2]["hidden_count"], 1);
    assert_eq!(res["entries"][1]["requested_count"], 1);

    // Flat pagination.
    let mut pp = p.clone();
    pp.limit = 2;
    let page = store.tree_json(Some(&pool), &pp).unwrap();
    assert_eq!(tree_entry_paths(&page), vec!["/api/users/delete", "/api/users/get"]);
    assert_eq!(page["has_more"], true);
    assert_eq!(page["next_offset"], 2);
    assert_eq!(page["entry_total"], 4);
    pp.offset = 2;
    let page2 = store.tree_json(Some(&pool), &pp).unwrap();
    assert_eq!(tree_entry_paths(&page2), vec!["/api/users/list", "/api/users/save"]);
    assert_eq!(page2["has_more"], false);
    assert_eq!(page2["next_offset"], 4);

    // Search combined with prefix restrict.
    let mut pq = tree_params("inst", "t.test");
    pq.q = Some("get".to_string());
    pq.prefix = "/api".to_string();
    let res2 = store.tree_json(Some(&pool), &pq).unwrap();
    assert_eq!(res2["mode"], "flat");
    assert_eq!(res2["prefix"], "/api");
    assert_eq!(res2["total"], 2);
    assert_eq!(tree_entry_paths(&res2), vec!["/api/secret/get", "/api/users/get"]);

    // flat=true without q returns every endpoint flattened.
    let mut pf = tree_params("inst", "t.test");
    pf.flat = true;
    let flat_all = store.tree_json(Some(&pool), &pf).unwrap();
    assert_eq!(flat_all["mode"], "flat");
    assert_eq!(flat_all["total"], 13);
    assert_eq!(flat_all["hidden_count"], 9);
    assert_eq!(flat_all["entry_total"], 13);
    let paths = tree_entry_paths(&flat_all);
    assert_eq!(paths.len(), 13);
    assert!(paths.windows(2).all(|w| w[0] <= w[1]), "sorted by path: {paths:?}");
    assert_eq!(paths[0], "/api");
    assert_eq!(paths[12], "/v1/items/query");

    // No matches => empty flat response.
    let mut pn = tree_params("inst", "t.test");
    pn.q = Some("zzz-no-match".to_string());
    let none = store.tree_json(Some(&pool), &pn).unwrap();
    assert_eq!(none["mode"], "flat");
    assert_eq!(none["total"], 0);
    assert_eq!(none["hidden_count"], 0);
    assert_eq!(none["entry_total"], 0);
    assert_eq!(none["has_more"], false);
    assert_eq!(none["next_offset"], 0);
    assert_eq!(none["entries"], json!([]));
}

#[test]
fn tree_script_source_and_include_assets_filters() {
    let traffic = Arc::new(TrafficStore::new(TrafficConfig::default()));
    let store = mem_store(&traffic);
    let tag = Tag { sid: Some("s1"), inst: Some("inst"), tab: Some("t"), owner: None };
    let js_a = "fetch('/api/a/list'); fetch('/api/a/save'); fetch('/api/logo.png'); fetch('/api/shared');";
    let a_id = ingest_traffic(&traffic, "a-js", "GET", "https://s.test/a.js", "Script", "application/javascript", 200, js_a, tag, 1000);
    feed_detail(&store, &traffic, a_id);
    let js_b = "fetch('/api/b/list'); fetch('/api/shared');";
    let b_id = ingest_traffic(&traffic, "b-js", "GET", "https://s.test/b.js", "Script", "application/javascript", 200, js_b, tag, 1010);
    feed_detail(&store, &traffic, b_id);
    let tr_shared = ingest_traffic(&traffic, "tr-shared", "GET", "https://s.test/api/shared", "XHR", "application/json", 200, "{}", tag, 1020);
    feed_detail(&store, &traffic, tr_shared);
    let tr_req = ingest_traffic(&traffic, "tr-req", "GET", "https://s.test/api/req", "XHR", "application/json", 200, "{}", tag, 1030);
    feed_detail(&store, &traffic, tr_req);
    let pool = in_mem_pool(&traffic);

    // Script filter by filename.
    let mut p = tree_params("inst", "s.test");
    p.script = Some("a.js".to_string());
    let a_res = store.tree_json(Some(&pool), &p).unwrap();
    assert_eq!(a_res["mode"], "tree");
    assert_eq!(a_res["total"], 3);
    assert_eq!(a_res["hidden_count"], 2);
    assert_eq!(a_res["entry_total"], 1);
    let grp = &a_res["entries"][0];
    assert_eq!(grp["kind"], "group");
    assert_eq!(grp["path"], "/api");
    assert_eq!(grp["count"], 3);
    assert_eq!(grp["hidden_count"], 2);
    assert_eq!(grp["requested_count"], 1);
    assert_eq!(grp["risk_counts"], json!({
        "write": 1, "upload": 0, "export": 0, "auth": 0, "admin": 0, "read": 1, "other": 1
    }));
    assert_eq!(grp["primary"], "write");

    // include_assets adds /api/logo.png (hidden).
    p.include_assets = true;
    let a_assets = store.tree_json(Some(&pool), &p).unwrap();
    assert_eq!(a_assets["total"], 4);
    assert_eq!(a_assets["hidden_count"], 3);
    assert_eq!(a_assets["entries"][0]["count"], 4);

    // Script match by node_id and script_url.
    let a_node = store
        .site_scripts_snapshot(&store.site_summaries(None, None, None)[0].site_key)
        .into_iter()
        .find(|s| s.script_url == "https://s.test/a.js")
        .unwrap()
        .node_id;
    for script_ref in [a_node, "https://s.test/a.js".to_string()] {
        let mut p_ref = tree_params("inst", "s.test");
        p_ref.script = Some(script_ref);
        assert_eq!(store.tree_json(Some(&pool), &p_ref).unwrap()["total"], 3);
    }

    // source filters within script scope.
    let mut pj = tree_params("inst", "s.test");
    pj.script = Some("a.js".to_string());
    pj.source = "js_only".to_string();
    let js_only = store.tree_json(Some(&pool), &pj).unwrap();
    assert_eq!(js_only["total"], 2, "shared is requested, so excluded");
    assert_eq!(js_only["hidden_count"], 2);
    assert_eq!(js_only["entries"][0]["primary"], "write");

    let mut pr = tree_params("inst", "s.test");
    pr.script = Some("a.js".to_string());
    pr.source = "requested_only".to_string();
    let req_only = store.tree_json(Some(&pool), &pr).unwrap();
    assert_eq!(req_only["total"], 1);
    assert_eq!(req_only["hidden_count"], 0);
    assert_eq!(req_only["entries"][0]["requested_count"], 1);
    assert_eq!(req_only["entries"][0]["primary"], "other");

    // Script without the asset also excludes it naturally; script b owns two endpoints.
    let mut pb = tree_params("inst", "s.test");
    pb.script = Some("b.js".to_string());
    let b_res = store.tree_json(Some(&pool), &pb).unwrap();
    assert_eq!(b_res["total"], 2);
    assert_eq!(b_res["hidden_count"], 1);
    assert_eq!(b_res["entries"][0]["count"], 2);

    // Unknown script => empty ok response.
    let mut pm = tree_params("inst", "s.test");
    pm.script = Some("missing-script.js".to_string());
    let missing = store.tree_json(Some(&pool), &pm).unwrap();
    assert_eq!(missing["ok"], true);
    assert_eq!(missing["enabled"], true);
    assert_eq!(missing["total"], 0);
    assert_eq!(missing["entry_total"], 0);
    assert_eq!(missing["entries"], json!([]));

    // script + q (flat search) and script + prefix.
    let mut pq = tree_params("inst", "s.test");
    pq.script = Some("a.js".to_string());
    pq.q = Some("save".to_string());
    let sq = store.tree_json(Some(&pool), &pq).unwrap();
    assert_eq!(sq["mode"], "flat");
    assert_eq!(sq["total"], 1);
    assert_eq!(tree_entry_paths(&sq), vec!["/api/a/save"]);

    let mut pp = tree_params("inst", "s.test");
    pp.script = Some("a.js".to_string());
    pp.prefix = "/api/a".to_string();
    let sp = store.tree_json(Some(&pool), &pp).unwrap();
    assert_eq!(sp["mode"], "tree");
    assert_eq!(sp["prefix"], "/api/a");
    assert_eq!(sp["total"], 2);
    assert_eq!(tree_entry_paths(&sp), vec!["/api/a/list", "/api/a/save"]);
    assert_eq!(sp["entries"][0]["kind"], "endpoint");
}

#[test]
fn tree_unknown_site_disabled_and_param_validation() {
    let traffic = Arc::new(TrafficStore::new(TrafficConfig::default()));
    let store = mem_store(&traffic);

    let miss = store.tree_json(None, &tree_params("inst", "nope.test")).unwrap();
    assert_eq!(miss["ok"], true);
    assert_eq!(miss["enabled"], true);
    assert_eq!(miss["mode"], "tree");
    assert_eq!(miss["prefix"], "");
    assert_eq!(miss["total"], 0);
    assert_eq!(miss["hidden_count"], 0);
    assert_eq!(miss["entry_total"], 0);
    assert_eq!(miss["offset"], 0);
    assert_eq!(miss["limit"], 100);
    assert_eq!(miss["has_more"], false);
    assert_eq!(miss["next_offset"], 0);
    assert_eq!(miss["entries"], json!([]));

    let mut flat_miss = tree_params("inst", "nope.test");
    flat_miss.q = Some("x".to_string());
    let miss_flat = store.tree_json(None, &flat_miss).unwrap();
    assert_eq!(miss_flat["mode"], "flat");
    assert_eq!(miss_flat["entries"], json!([]));

    // Validation errors.
    assert!(store.tree_json(None, &tree_params("", "nope.test")).is_err());
    assert!(store.tree_json(None, &tree_params("inst", "")).is_err());
    assert!(store.tree_json(None, &tree_params("   ", "nope.test")).is_err());

    // Disabled store: empty ok with enabled=false and echoed offset/limit.
    let mut cfg = SitemapConfig::default();
    cfg.enabled = false;
    let disabled = SiteMapStore::new(cfg, traffic.clone());
    let mut pd = tree_params("inst", "nope.test");
    pd.prefix = "/api/".to_string();
    pd.offset = 5;
    pd.limit = 20;
    let off = disabled.tree_json(None, &pd).unwrap();
    assert_eq!(off["ok"], true);
    assert_eq!(off["enabled"], false);
    assert_eq!(off["mode"], "tree");
    assert_eq!(off["prefix"], "/api");
    assert_eq!(off["total"], 0);
    assert_eq!(off["entry_total"], 0);
    assert_eq!(off["offset"], 5);
    assert_eq!(off["limit"], 20);
    assert_eq!(off["has_more"], false);
    assert_eq!(off["next_offset"], 5);
    assert_eq!(off["entries"], json!([]));

    pd.q = Some("api".to_string());
    let off_flat = disabled.tree_json(None, &pd).unwrap();
    assert_eq!(off_flat["mode"], "flat");
    assert_eq!(off_flat["enabled"], false);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn site_map_tool_list_groups_action() {
    let traffic = build_two_session_traffic();
    let dir = TempDir::new("sitemap-tool-groups");
    let pool = Arc::new(BrowserPool::new(
        BrowserManagerConfig::default(),
        traffic.clone(),
        dir.path().join("profiles"),
        dir.path().join("screenshots"),
    ));
    let store = pool.sitemap_store();
    for s in traffic.summaries(100) {
        if let Some(d) = traffic.get(s.id) {
            store.ingest_detail(&d);
        }
    }
    let tool = SiteMapTool::with_pool(pool.clone());
    let ctx = test_tool_ctx(Some("sess-A"), Some("main"), dir.path());

    let v = call_tool(&tool, json!({"action": "list_groups", "site": "a.test", "prefix": "/api"}), &ctx).await;
    assert_eq!(v["ok"], true);
    assert_eq!(v["enabled"], true);
    assert_eq!(v["mode"], "tree");
    assert_eq!(v["prefix"], "/api");
    assert_eq!(v["total"], 5);
    assert_eq!(v["hidden_count"], 2);
    assert_eq!(v["entry_total"], 5);
    assert_eq!(v["offset"], 0);
    assert_eq!(v["limit"], 60);
    assert_eq!(v["has_more"], false);
    assert_eq!(v["next_offset"], 5);
    let entries = v["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 5);
    let grp = entries.iter().find(|e| e["path"] == "/api/v1").unwrap();
    assert_eq!(grp["kind"], "group");
    assert_eq!(grp["name"], "v1");
    assert_eq!(grp["count"], 1);
    assert_eq!(grp["hidden_count"], 1);
    assert_eq!(grp["requested_count"], 0);
    assert_eq!(grp["unauthorized_count"], 0);
    assert_eq!(grp["has_children"], true);
    assert_eq!(grp["primary"], "other");
    assert_eq!(grp["risk_counts"], json!({
        "write": 0, "upload": 0, "export": 0, "auth": 0, "admin": 0, "read": 0, "other": 1
    }));
    assert!(grp["node"].is_null());
    // Groups sort before endpoint leaves; remaining leaves are sorted by path.
    assert_eq!(entries[0]["path"], "/api/v1");
    let leaf_paths: Vec<&str> = entries[1..].iter().map(|e| e["path"].as_str().unwrap()).collect();
    assert_eq!(
        leaf_paths,
        vec!["/api/hidden-a", "/api/only-requested", "/api/other-owner", "/api/shared"]
    );

    // q switches list_groups into flat search mode with endpoint nodes.
    let qv = call_tool(&tool, json!({"action": "list_groups", "site": "a.test", "q": "user"}), &ctx).await;
    assert_eq!(qv["mode"], "flat");
    assert_eq!(qv["total"], 1);
    assert_eq!(tree_entry_paths(&qv), vec!["/api/v1/user/{param}"]);
    assert_sitemap_node_shape(&qv["entries"][0]["node"]);
    assert_eq!(qv["entries"][0]["kind"], "endpoint");

    // sort=path accepted; invalid sort rejected by validation.
    let sv = call_tool(&tool, json!({"action": "list_groups", "site": "a.test", "sort": "path"}), &ctx).await;
    assert_eq!(sv["ok"], true);
    let bad = tool
        .call(json!({"action": "list_groups", "site": "a.test", "sort": "weird"}), &ctx)
        .await
        .unwrap();
    assert!(bad.is_error);
}

#[test]
fn sitemap_sites_accumulate_project_ids_and_filter() {
    let traffic = Arc::new(TrafficStore::new(TrafficConfig::default()));
    let store = mem_store(&traffic);
    let tag = Tag { sid: Some("s1"), inst: Some("inst-p"), tab: Some("t"), owner: None };

    // Site a.test visited from project A, then project B.
    let id = ingest_traffic_project(
        &traffic, "pa1", "GET", "https://a.test/", "Document", "text/html", 200,
        "<html></html>", tag, 100, Some("proj-a"),
    );
    feed_detail(&store, &traffic, id);
    let id2 = ingest_traffic_project(
        &traffic, "pa2", "GET", "https://a.test/api/x", "XHR", "application/json", 200,
        "{}", tag, 200, Some("proj-b"),
    );
    feed_detail(&store, &traffic, id2);

    // Site b.test only in project B.
    let id3 = ingest_traffic_project(
        &traffic, "pb1", "GET", "https://b.test/", "Document", "text/html", 200,
        "<html></html>", tag, 300, Some("proj-b"),
    );
    feed_detail(&store, &traffic, id3);

    assert_eq!(store.count_by_project("proj-a"), 1);
    assert_eq!(store.count_by_project("proj-b"), 2);

    let all = store.site_summaries(None, None, None);
    assert_eq!(all.len(), 2);

    let a_sites = store.site_summaries_filtered(None, None, None, Some("proj-a"));
    assert_eq!(a_sites.len(), 1);
    assert_eq!(a_sites[0].origin, "https://a.test");

    let b_sites = store.site_summaries_filtered(None, None, None, Some("proj-b"));
    assert_eq!(b_sites.len(), 2);

    let unknown = store.site_summaries_filtered(None, None, None, Some("proj-z"));
    assert!(unknown.is_empty());

    // resolve_site_key honors the project filter.
    assert!(store
        .resolve_site_key_filtered(Some("inst-p"), None, Some("a.test"), Some("proj-a"))
        .is_some());
    assert!(store
        .resolve_site_key_filtered(Some("inst-p"), None, Some("b.test"), Some("proj-a"))
        .is_none());

    // children_json honors the project filter (site b.test is not in proj-a).
    let mut p = children_params("site", "inst-p", "b.test");
    p.project_id = Some("proj-a".to_string());
    let ch = store.children_json(None, &p).unwrap();
    assert_eq!(ch["total"], 0);

    // overview_json_filtered hides instances that own no site in the project.
    let pool = in_mem_pool(&traffic);
    let ov_a = store.overview_json_filtered(&pool, None, None, None, Some("proj-a"));
    let origins: Vec<&str> = ov_a["browsers"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|b| b["sites"].as_array().unwrap())
        .map(|s| s["origin"].as_str().unwrap())
        .collect();
    assert_eq!(origins, vec!["https://a.test"]);

    // Detach (unattributed) and purge semantics.
    assert_eq!(store.clear_project("proj-b"), 2);
    assert_eq!(store.count_by_project("proj-b"), 0);
    assert_eq!(store.count_by_project("proj-a"), 1, "shared site keeps proj-a");
    // The shared a.test site lost proj-b but survives.
    assert_eq!(store.site_summaries(None, None, None).len(), 2);

    // Purge proj-a: the a.test site has only proj-a left -> removed; b.test is unattributed.
    let removed = store.remove_by_project("proj-a");
    assert!(removed >= 1);
    let remaining = store.site_summaries(None, None, None);
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].origin, "https://b.test");
}

#[test]
fn sitemap_migration_backfills_from_sessions_and_is_idempotent() {
    let traffic = Arc::new(TrafficStore::new(TrafficConfig::default()));
    let store = mem_store(&traffic);
    let tag = Tag { sid: Some("sess-known"), inst: Some("inst-m"), tab: None, owner: None };
    let id = ingest_traffic_project(
        &traffic, "m1", "GET", "https://m.test/", "Document", "text/html", 200,
        "<html></html>", tag, 100, None,
    );
    feed_detail(&store, &traffic, id);
    // Site exists with no project yet.
    assert_eq!(store.count_by_project("proj-x"), 0);

    let resolve = |session: Option<&str>| match session {
        Some("sess-known") => Some("proj-x".to_string()),
        _ => Some("proj-default".to_string()),
    };
    assert_eq!(store.migrate_projects(resolve), 1);
    assert_eq!(store.count_by_project("proj-x"), 1);
    // Idempotent.
    assert_eq!(store.migrate_projects(resolve), 0);
}

#[tokio::test]
async fn site_map_tool_filters_by_caller_and_explicit_project() {
    let traffic = Arc::new(TrafficStore::new(TrafficConfig::default()));
    let dir = TempDir::new("sitemap-tool-project");
    let pool = Arc::new(BrowserPool::new(
        BrowserManagerConfig::default(),
        traffic.clone(),
        dir.path().join("profiles"),
        dir.path().join("screenshots"),
    ));
    let store = pool.sitemap_store();
    let a = Tag { sid: Some("sess-A"), inst: Some("sess-A"), tab: None, owner: Some("main") };
    let id = ingest_traffic_project(
        &traffic, "a-doc", "GET", "https://a.test/home", "Document", "text/html", 200,
        "<html>", a, 1000, Some("proj-tool"),
    );
    feed_detail(&store, &traffic, id);
    let b = Tag { sid: Some("sess-B"), inst: Some("sess-B"), tab: None, owner: Some("main") };
    let idb = ingest_traffic_project(
        &traffic, "b-doc", "GET", "https://b.test/home", "Document", "text/html", 200,
        "<html>", b, 2000, Some("proj-other"),
    );
    feed_detail(&store, &traffic, idb);

    let tool = SiteMapTool::with_pool(pool.clone());

    // Caller project restricts the site set even without an explicit browser_instance.
    let mut ctx = test_tool_ctx(None, Some("main"), dir.path());
    ctx.project_id = Some("proj-tool".to_string());
    let ov = call_tool(&tool, json!({"action": "overview"}), &ctx).await;
    let sites = ov["sites"].as_array().unwrap();
    assert_eq!(sites.len(), 1, "{ov}");
    assert_eq!(sites[0]["site"], "https://a.test");

    // Explicit project input must NOT widen the caller's project scope.
    let r = tool
        .call(json!({"action": "overview", "project_id": "proj-other"}), &ctx)
        .await
        .unwrap();
    assert!(r.is_error, "{}", r.content);
    assert!(r.content.contains("outside the caller's project scope"), "{}", r.content);
    assert!(!r.content.contains("b.test"), "other project data must not leak: {}", r.content);
    // Same project id stays allowed.
    let ov_same = call_tool(&tool, json!({"action": "overview", "project_id": "proj-tool"}), &ctx).await;
    assert_eq!(ov_same["sites"].as_array().unwrap().len(), 1, "{ov_same}");

    // Caller session is likewise a hard filter on explicit session_id / browser_instance.
    let mut sess_ctx = test_tool_ctx(Some("sess-A"), Some("main"), dir.path());
    sess_ctx.project_id = Some("proj-tool".to_string());
    let r = tool
        .call(json!({"action": "overview", "session_id": "sess-B"}), &sess_ctx)
        .await
        .unwrap();
    assert!(r.is_error, "{}", r.content);
    assert!(r.content.contains("outside the caller's session scope"), "{}", r.content);
    // An explicit browser_instance still selects an instance, but it cannot widen the
    // caller's project scope: sess-B's site belongs to proj-other, so it is filtered out.
    let ov_other_inst = call_tool(
        &tool,
        json!({"action": "overview", "browser_instance": "sess-B"}),
        &sess_ctx,
    )
    .await;
    assert_eq!(ov_other_inst["sites"].as_array().unwrap().len(), 0, "{ov_other_inst}");
    let ov_own = call_tool(&tool, json!({"action": "overview", "browser_instance": "sess-A"}), &sess_ctx).await;
    assert_eq!(ov_own["sites"][0]["site"], "https://a.test", "{ov_own}");
    let ov_same_sess = call_tool(&tool, json!({"action": "overview", "session_id": "sess-A"}), &sess_ctx).await;
    assert_eq!(ov_same_sess["sites"].as_array().unwrap().len(), 1, "{ov_same_sess}");

    // list_endpoints respects the project filter (b.test not in proj-tool).
    let eps = call_tool(
        &tool,
        json!({"action": "list_endpoints", "site": "b.test", "project_id": "proj-tool"}),
        &ctx,
    )
    .await;
    // Different site -> empty; the tool returns total 0.
    assert_eq!(eps["total"], 0, "{eps}");
}

// ---------------------------------------------------------------------------
// Review fixes: overview/tree count parity, session/project scope, project-scoped clear,
// traffic reset reconciliation, newest-first traffic samples.
// ---------------------------------------------------------------------------

#[test]
fn overview_counts_match_tree_and_expose_project_ids() {
    let traffic = Arc::new(TrafficStore::new(TrafficConfig::default()));
    let store = mem_store(&traffic);
    let tag = Tag { sid: Some("s1"), inst: Some("inst"), tab: Some("t"), owner: Some("main") };
    let doc = ingest_traffic_project(
        &traffic, "c-doc", "GET", "https://c.test/home", "Document", "text/html", 200,
        "<html>", tag, 1000, Some("proj-a"),
    );
    feed_detail(&store, &traffic, doc);
    let js = "fetch('/api/a/list'); fetch('/api/a/save'); fetch('/assets/logo.png');";
    let jsid = ingest_traffic_project(
        &traffic, "c-js", "GET", "https://c.test/app.js", "Script", "application/javascript", 200,
        js, tag, 1100, Some("proj-a"),
    );
    feed_detail(&store, &traffic, jsid);
    let xhr = ingest_traffic_project(
        &traffic, "c-xhr", "GET", "https://c.test/api/secret/get", "XHR", "application/json", 403,
        "{}", tag, 1200, Some("proj-a"),
    );
    feed_detail(&store, &traffic, xhr);
    let pool = in_mem_pool(&traffic);

    // 4 non-asset endpoints: /home (requested), /api/a/list + /api/a/save (hidden),
    // /api/secret/get (requested, 403); the asset /assets/logo.png is excluded by default.
    let tree = store.tree_json(Some(&pool), &tree_params("inst", "c.test")).unwrap();
    assert_eq!(tree["total"], 4, "{tree}");
    assert_eq!(tree["hidden_count"], 2, "{tree}");

    let ov = store.overview_json_filtered(&pool, None, None, None, None);
    let site = &ov["browsers"][0]["sites"][0];
    assert_eq!(site["endpoint_count"], tree["total"], "overview endpoint_count == tree total");
    assert_eq!(site["hidden_count"], tree["hidden_count"], "overview hidden_count == tree hidden_count");
    assert_eq!(site["unauthorized_count"], 1);
    assert_eq!(site["project_ids"], json!(["proj-a"]));
    assert_eq!(ov["totals"]["endpoints"], 4);

    // `include_assets=1` remains the explicit way to see the asset endpoint.
    let mut ta = tree_params("inst", "c.test");
    ta.include_assets = true;
    assert_eq!(store.tree_json(Some(&pool), &ta).unwrap()["total"], 5);

    // Same counts under a project scope across overview / tree / tool summaries.
    let ov_a = store.overview_json_filtered(&pool, None, None, None, Some("proj-a"));
    assert_eq!(ov_a["totals"]["sites"], 1);
    assert_eq!(ov_a["browsers"][0]["sites"][0]["endpoint_count"], 4);
    let mut tp = tree_params("inst", "c.test");
    tp.project_id = Some("proj-a".to_string());
    let tree_a = store.tree_json(Some(&pool), &tp).unwrap();
    assert_eq!(tree_a["total"], 4);
    assert_eq!(ov_a["browsers"][0]["sites"][0]["hidden_count"], tree_a["hidden_count"]);
    let sums = store.site_summaries_filtered(None, None, None, Some("proj-a"));
    assert_eq!(sums.len(), 1);
    assert_eq!(sums[0].endpoints, 4);
    assert_eq!(sums[0].hidden, 2);
    assert_eq!(sums[0].unauthorized, 1);

    // Another project sees nothing.
    let ov_b = store.overview_json_filtered(&pool, None, None, None, Some("proj-b"));
    assert_eq!(ov_b["totals"]["sites"], 0);
}

#[test]
fn cross_project_session_scope_does_not_leak_shared_site() {
    let traffic = Arc::new(TrafficStore::new(TrafficConfig::default()));
    let store = mem_store(&traffic);
    let tag_a = Tag { sid: Some("sess-A"), inst: Some("inst-shared"), tab: Some("t"), owner: Some("main") };
    let tag_b = Tag { sid: Some("sess-B"), inst: Some("inst-shared"), tab: Some("t"), owner: Some("main") };
    let a = ingest_traffic_project(
        &traffic, "sh-a", "GET", "https://shared.test/a", "XHR", "application/json", 200,
        "{}", tag_a, 1000, Some("proj-a"),
    );
    feed_detail(&store, &traffic, a);
    let b = ingest_traffic_project(
        &traffic, "sh-b", "GET", "https://shared.test/b", "XHR", "application/json", 200,
        "{}", tag_b, 1100, Some("proj-b"),
    );
    feed_detail(&store, &traffic, b);
    let pool = in_mem_pool(&traffic);

    // Shared site accumulates both sessions and both projects.
    let ov = store.overview_json(&pool, None, None, None);
    let site = &ov["browsers"][0]["sites"][0];
    let pids: Vec<&str> = site["project_ids"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(pids, vec!["proj-a", "proj-b"]);

    // Matching session + project sees the site.
    let ok = store.overview_json_filtered(&pool, None, Some("sess-A"), None, Some("proj-a"));
    assert_eq!(ok["totals"]["sites"], 1, "{ok}");
    // Cross-project session deep link returns empty instead of leaking the shared site.
    let cross = store.overview_json_filtered(&pool, None, Some("sess-A"), None, Some("proj-b"));
    assert_eq!(cross["totals"]["sites"], 0, "{cross}");
    assert_eq!(cross["browsers"], json!([]));
    assert!(store.site_summaries_filtered(None, Some("sess-A"), None, Some("proj-b")).is_empty());
    assert!(store.resolve_site_key_filtered(None, Some("sess-A"), Some("shared.test"), Some("proj-b")).is_none());
    // Session scope without a project filter still sees the site.
    let sess_only = store.overview_json_filtered(&pool, None, Some("sess-A"), None, None);
    assert_eq!(sess_only["totals"]["sites"], 1);

    // Tree/children accept the session id through `browser_instance`; cross-project scope must
    // likewise be empty there.
    let mut cross_tree = tree_params("sess-A", "shared.test");
    cross_tree.project_id = Some("proj-b".to_string());
    assert_eq!(store.tree_json(Some(&pool), &cross_tree).unwrap()["total"], 0);
    let mut ok_tree = tree_params("sess-A", "shared.test");
    ok_tree.project_id = Some("proj-a".to_string());
    assert_eq!(store.tree_json(Some(&pool), &ok_tree).unwrap()["total"], 2);

    let mut cross_ch = children_params("site", "sess-A", "shared.test");
    cross_ch.project_id = Some("proj-b".to_string());
    assert_eq!(store.children_json(Some(&pool), &cross_ch).unwrap()["total"], 0);
    let mut ok_ch = children_params("site", "sess-A", "shared.test");
    ok_ch.project_id = Some("proj-a".to_string());
    assert_eq!(store.children_json(Some(&pool), &ok_ch).unwrap()["total"], 2);
}

#[test]
fn project_scoped_clear_detaches_shared_site_and_keeps_other_project() {
    let traffic = Arc::new(TrafficStore::new(TrafficConfig::default()));
    let store = mem_store(&traffic);
    let tag = Tag { sid: Some("s1"), inst: Some("inst"), tab: Some("t"), owner: Some("main") };
    let a = ingest_traffic_project(
        &traffic, "ps-a", "GET", "https://ps.test/a", "XHR", "application/json", 200,
        "{}", tag, 1000, Some("proj-a"),
    );
    feed_detail(&store, &traffic, a);
    let b = ingest_traffic_project(
        &traffic, "ps-b", "GET", "https://ps.test/b", "XHR", "application/json", 200,
        "{}", tag, 1100, Some("proj-b"),
    );
    feed_detail(&store, &traffic, b);
    let pool = in_mem_pool(&traffic);
    assert_eq!(store.site_summaries(None, None, None).len(), 1);

    // Shared site: clearing proj-a only detaches the membership; proj-b keeps both endpoints.
    let cleared = store.clear_with_pool_filtered(&pool, None, None, None, Some("proj-a"));
    assert_eq!(cleared, 1, "shared site detachment counted once");
    assert!(store.site_summaries_filtered(None, None, None, Some("proj-a")).is_empty());
    let b_sites = store.site_summaries_filtered(None, None, None, Some("proj-b"));
    assert_eq!(b_sites.len(), 1);
    assert_eq!(b_sites[0].endpoints, 2);
    let ov_b = store.overview_json_filtered(&pool, None, None, None, Some("proj-b"));
    assert_eq!(ov_b["browsers"][0]["sites"][0]["project_ids"], json!(["proj-b"]));

    // Clearing the last owning project removes the site entirely (2 endpoints, no scripts).
    let cleared_b = store.clear_with_pool_filtered(&pool, None, None, None, Some("proj-b"));
    assert_eq!(cleared_b, 2);
    assert!(store.site_summaries(None, None, None).is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn traffic_reset_reconciles_only_removed_project_sites() {
    let dir = TempDir::new("sitemap-traffic-reset");
    let traffic = Arc::new(TrafficStore::new(TrafficConfig::default()));
    let pool = Arc::new(BrowserPool::new(
        BrowserManagerConfig::default(),
        traffic.clone(),
        dir.path().join("profiles"),
        dir.path().join("screenshots"),
    ));
    let store = pool.sitemap_store();
    let tag_a = Tag { sid: Some("sess-A"), inst: Some("inst-A"), tab: Some("t"), owner: Some("main") };
    let tag_b = Tag { sid: Some("sess-B"), inst: Some("inst-B"), tab: Some("t"), owner: Some("main") };
    let doc_a = ingest_traffic_project(
        &traffic, "ra-doc", "GET", "https://a.test/home", "Document", "text/html", 200,
        "<html>", tag_a, 1000, Some("proj-a"),
    );
    let js_a = ingest_traffic_project(
        &traffic, "ra-js", "GET", "https://a.test/app.js", "Script", "application/javascript", 200,
        "fetch('/api/a/only');", tag_a, 1010, Some("proj-a"),
    );
    let doc_b = ingest_traffic_project(
        &traffic, "rb-doc", "GET", "https://b.test/home", "Document", "text/html", 200,
        "<html>", tag_b, 2000, Some("proj-b"),
    );
    let xhr_b = ingest_traffic_project(
        &traffic, "rb-xhr", "GET", "https://b.test/api/b/keep", "XHR", "application/json", 200,
        "{}", tag_b, 2010, Some("proj-b"),
    );
    for id in [doc_a, js_a, doc_b, xhr_b] {
        feed_detail(&store, &traffic, id);
    }
    assert_eq!(store.site_summaries(None, None, None).len(), 2);

    // Project-scoped traffic purge emits `clear` + remaining updates; only proj-a is pruned.
    assert_eq!(traffic.remove_by_project("proj-a"), 2);
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let s = store.site_summaries(None, None, None);
            if s.len() == 1 && s[0].origin == "https://b.test" {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("sitemap reconciled after project traffic purge");
    let b_site = store.site_summaries(None, None, None)[0].clone();
    assert_eq!(b_site.endpoints, 2, "b.test document + xhr survive");
    let eps = store.site_endpoints_snapshot(&b_site.site_key);
    assert!(eps.iter().any(|e| e.path == "/api/b/keep" && e.from_traffic));

    // Detaching proj-b traffic (force delete without purge) must not wipe the roadmap either.
    assert_eq!(traffic.clear_project("proj-b"), 2);
    tokio::time::sleep(Duration::from_millis(250)).await;
    let after_detach = store.site_summaries(None, None, None);
    assert_eq!(after_detach.len(), 1, "detach reset keeps existing sites");
    assert_eq!(after_detach[0].origin, "https://b.test");
    assert_eq!(after_detach[0].endpoints, 2);

    // A full traffic clear still clears the roadmap.
    traffic.clear();
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if store.site_summaries(None, None, None).is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("full traffic clear clears sitemap");
}

#[test]
fn endpoint_traffic_ids_and_detail_samples_are_newest_first() {
    let traffic = Arc::new(TrafficStore::new(TrafficConfig::default()));
    let store = mem_store(&traffic);
    let tag = Tag { sid: Some("s1"), inst: Some("inst"), tab: Some("t"), owner: Some("main") };
    let older = ingest_traffic(
        &traffic, "d-old", "GET", "https://d.test/api/item?id=1", "XHR", "application/json", 200,
        "{}", tag, 1000,
    );
    feed_detail(&store, &traffic, older);
    let newer = ingest_traffic(
        &traffic, "d-new", "POST", "https://d.test/api/item?id=2", "XHR", "application/json", 201,
        "{}", tag, 2000,
    );
    feed_detail(&store, &traffic, newer);
    let pool = in_mem_pool(&traffic);
    let ch = store.children_json(Some(&pool), &children_params("site", "inst", "d.test")).unwrap();
    let node = &ch["nodes"][0];
    assert_eq!(node["endpoint"]["traffic_ids"], json!([newer, older]));
    let det = store.detail_json(&traffic, node["id"].as_str().unwrap()).unwrap();
    let sample_ids: Vec<u64> = det["traffic_samples"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["id"].as_u64().unwrap())
        .collect();
    assert_eq!(sample_ids, vec![newer, older]);
    assert_eq!(det["traffic_samples"][0]["method"], "POST");
    assert_eq!(det["node"]["endpoint"]["traffic_ids"], json!([newer, older]));
}

#[test]
fn session_project_mapping_survives_persist_roundtrip() {
    let dir = TempDir::new("sitemap-session-proj-persist");
    let traffic = Arc::new(TrafficStore::new(TrafficConfig::default()));
    let mut cfg = SitemapConfig::default();
    cfg.persist = true;
    cfg.persist_dir = dir.path().join("snaps");
    std::fs::create_dir_all(&cfg.persist_dir).unwrap();
    {
        let store = SiteMapStore::new(cfg.clone(), traffic.clone());
        let tag = Tag { sid: Some("sess-p"), inst: Some("inst-p"), tab: None, owner: None };
        let a = ingest_traffic_project(
            &traffic, "sp-a", "GET", "https://sp.test/a", "XHR", "application/json", 200,
            "{}", tag, 1000, Some("proj-a"),
        );
        feed_detail(&store, &traffic, a);
        store.persist_now();
    }
    let restored = SiteMapStore::new(cfg, traffic);
    assert_eq!(
        restored.site_summaries_filtered(None, Some("sess-p"), None, Some("proj-a")).len(),
        1,
        "session/project mapping survives reload"
    );
    assert!(
        restored.site_summaries_filtered(None, Some("sess-p"), None, Some("proj-b")).is_empty(),
        "cross-project session scope stays empty after reload"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_clear_validation_project_scope_and_filter_validation() {
    let dir = TempDir::new("sitemap-http-clear-scope");
    let state = make_web_state(&dir, true);
    let cwd = dir.path().join("cwd");
    std::fs::create_dir_all(&cwd).unwrap();
    let cwd_str = cwd.to_string_lossy().into_owned();
    let proj_a = state
        .projects
        .create(&crate::projects::ProjectInput {
            name: "Clear A".into(),
            description: None,
            color: None,
            cwd: Some(cwd_str.clone()),
            scope: None,
        })
        .unwrap();
    let proj_b = state
        .projects
        .create(&crate::projects::ProjectInput {
            name: "Clear B".into(),
            description: None,
            color: None,
            cwd: Some(cwd_str),
            scope: None,
        })
        .unwrap();
    let tag_a = Tag { sid: Some("sa"), inst: Some("inst-a"), tab: Some("t"), owner: Some("main") };
    let tag_b = Tag { sid: Some("sb"), inst: Some("inst-b"), tab: Some("t"), owner: Some("main") };
    ingest_traffic_project(
        &state.traffic, "ca", "GET", "https://a.test/home", "Document", "text/html", 200,
        "<html>", tag_a, 1000, Some(&proj_a.id),
    );
    ingest_traffic_project(
        &state.traffic, "cb", "GET", "https://b.test/home", "Document", "text/html", 200,
        "<html>", tag_b, 2000, Some(&proj_b.id),
    );
    let store = state.browser_pool.sitemap_store();
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let ov = store.overview_json(&state.browser_pool, None, None, None);
            if ov["totals"]["sites"] == json!(2) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("web traffic auto-indexed");
    let app = router(state.clone());

    // Invalid JSON / non-object / wrong field types / unknown project / missing scope -> 400,
    // nothing cleared.
    for (body, needle) in [
        ("{nope", "invalid JSON"),
        ("[]", "JSON object"),
        ("null", "JSON object"),
        ("{}", "refusing to clear"),
        ("", "refusing to clear"),
        (r#"{"all":false}"#, "refusing to clear"),
        (r#"{"browser_instance":"inst-a"}"#, "refusing to clear"),
        (r#"{"site":"a.test"}"#, "refusing to clear"),
        (r#"{"browser_instance":"inst-a","site":"a.test"}"#, "refusing to clear"),
        (r#"{"all":"yes"}"#, "`all` must be a boolean"),
        (r#"{"browser_instance":123}"#, "browser_instance"),
        (r#"{"site":true}"#, "site"),
        (r#"{"project_id":5}"#, "project_id"),
        (r#"{"session_id":5}"#, "session_id"),
        (r#"{"session_id":"bad id!"}"#, "invalid session_id"),
        (r#"{"session_id":"../etc/passwd"}"#, "invalid session_id"),
        (r#"{"all":true,"session_id":"bad id!"}"#, "invalid session_id"),
        (r#"{"project_id":"missing"}"#, "unknown project_id"),
    ] {
        let req = Request::builder()
            .method("POST")
            .uri("/api/sitemap/clear")
            .header("content-type", "application/json")
            .body(Body::from(body))
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{body}");
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let v: Value = serde_json::from_slice(&bytes).unwrap();
        assert!(
            v["error"].as_str().unwrap_or("").contains(needle),
            "{body}: {v}"
        );
    }
    assert_eq!(
        store.overview_json(&state.browser_pool, None, None, None)["totals"]["sites"],
        2,
        "rejected clear must not clear anything"
    );

    // `all: true` combined with any other filter is rejected instead of clearing everything
    // while silently ignoring the filters.
    for body in [
        json!({"all": true, "project_id": proj_a.id}),
        json!({"all": true, "session_id": "sa"}),
        json!({"all": true, "browser_instance": "inst-a"}),
        json!({"all": true, "site": "a.test"}),
        json!({"all": true, "project_id": proj_a.id, "session_id": "sa"}),
    ] {
        let (st, v) = http_json(&app, "POST", "/api/sitemap/clear", Some(body.clone())).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{body}: {v}");
        assert!(
            v["error"].as_str().unwrap_or("").contains("cannot be combined"),
            "{body}: {v}"
        );
    }
    assert_eq!(
        store.overview_json(&state.browser_pool, None, None, None)["totals"]["sites"],
        2,
        "rejected all+filter clear must not clear anything"
    );

    // `browser_instance` / `site` are additional filters: a mismatching filter clears nothing.
    let (st, v) = http_json(
        &app,
        "POST",
        "/api/sitemap/clear",
        Some(json!({"project_id": proj_a.id, "site": "b.test"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(v["cleared"], 0, "{v}");
    assert_eq!(
        store.overview_json(&state.browser_pool, None, None, None)["totals"]["sites"],
        2
    );

    // Project-scoped clear removes only proj-a's site; proj-b keeps its data.
    let (st, cl) = http_json(&app, "POST", "/api/sitemap/clear", Some(json!({"project_id": proj_a.id}))).await;
    assert_eq!(st, StatusCode::OK, "{cl}");
    assert_eq!(cl["ok"], true);
    assert!(cl["cleared"].as_u64().unwrap() > 0);
    let ov = store.overview_json(&state.browser_pool, None, None, None);
    assert_eq!(ov["totals"]["sites"], 1, "{ov}");
    let origins: Vec<&str> = ov["browsers"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|b| b["sites"].as_array().unwrap())
        .map(|s| s["origin"].as_str().unwrap())
        .collect();
    assert_eq!(origins, vec!["https://b.test"]);
    let ov_b = store.overview_json_filtered(&state.browser_pool, None, None, None, Some(&proj_b.id));
    assert_eq!(ov_b["totals"]["sites"], 1);
    assert_eq!(ov_b["browsers"][0]["sites"][0]["project_ids"], json!([proj_b.id]));

    // Matching project_id + browser_instance + site filters clear the remaining site.
    let (st, cl) = http_json(
        &app,
        "POST",
        "/api/sitemap/clear",
        Some(json!({"project_id": proj_b.id, "browser_instance": "inst-b", "site": "b.test"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{cl}");
    assert!(cl["cleared"].as_u64().unwrap() > 0, "{cl}");
    assert_eq!(
        store.overview_json(&state.browser_pool, None, None, None)["totals"]["sites"],
        0
    );

    // Invalid filter parameters -> 400 (instead of silently falling back to defaults).
    for uri in [
        "/api/sitemap/children?parent_kind=site&browser_instance=inst-b&site=b.test&view=bogus",
        "/api/sitemap/children?parent_kind=site&browser_instance=inst-b&site=b.test&source=bogus",
        "/api/sitemap/children?parent_kind=site&browser_instance=inst-b&site=b.test&include_assets=maybe",
        "/api/sitemap/tree?browser_instance=inst-b&site=b.test&sort=bogus",
        "/api/sitemap/tree?browser_instance=inst-b&site=b.test&source=bogus",
        "/api/sitemap/tree?browser_instance=inst-b&site=b.test&flat=maybe",
    ] {
        let (st, v) = http_json(&app, "GET", uri, None).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{uri}: {v}");
        assert!(v["error"].is_string(), "{v}");
    }
}

#[test]
fn agent_traffic_ingests_documents_and_skips_connect_and_subresources() {
    use crate::traffic::{BodyEncoding, NewTrafficExchange, TrafficBody};
    use std::collections::BTreeMap;

    let traffic = Arc::new(TrafficStore::new(TrafficConfig::default()));
    let store = mem_store(&traffic);

    // CONNECT tunnel metadata from the bash capture proxy: never an endpoint/page.
    let connect = traffic
        .record_exchange(NewTrafficExchange {
            owner: Some("main:bash-proxy".into()),
            session_id: Some("sess-agent".into()),
            method: "CONNECT".into(),
            url: "tunnel.test:443".into(),
            status: Some(200),
            status_text: Some("Connection Established".into()),
            resource_type: Some("Other".into()),
            ..NewTrafficExchange::default()
        })
        .expect("connect recorded");
    feed_detail(&store, &traffic, connect.id);

    // Agent sub-resource (bash proxy XHR): not ingested into the sitemap.
    let xhr = traffic
        .record_exchange(NewTrafficExchange {
            owner: Some("main:bash-proxy".into()),
            session_id: Some("sess-agent".into()),
            method: "POST".into(),
            url: "https://agent-site.test/api/sub".into(),
            status: Some(200),
            mime: Some("application/json".into()),
            resource_type: Some("XHR".into()),
            ..NewTrafficExchange::default()
        })
        .expect("xhr recorded");
    feed_detail(&store, &traffic, xhr.id);

    // Agent page Document (web_fetch): contributes a site + page endpoint.
    let doc = traffic
        .record_exchange(NewTrafficExchange {
            owner: Some("main:web-fetch".into()),
            session_id: Some("sess-agent".into()),
            method: "GET".into(),
            url: "https://agent-site.test/docs/page".into(),
            status: Some(200),
            mime: Some("text/html".into()),
            resource_type: Some("Document".into()),
            response: Some(TrafficBody {
                headers: BTreeMap::from([("Content-Type".to_string(), "text/html".to_string())]),
                body: Some("<html><body>agent fetched</body></html>".to_string()),
                body_encoding: BodyEncoding::Text,
                body_truncated: false,
                body_unavailable: false,
                body_partial: false,
            }),
            ..NewTrafficExchange::default()
        })
        .expect("doc recorded");
    feed_detail(&store, &traffic, doc.id);

    let summaries = store.site_summaries(None, None, None);
    assert_eq!(
        summaries.len(),
        1,
        "only the agent Document creates a site: {summaries:?}"
    );
    assert_eq!(summaries[0].origin, "https://agent-site.test");
    assert_eq!(summaries[0].pages, 1);
    let eps = store.site_endpoints_snapshot(&summaries[0].site_key);
    let paths: Vec<&str> = eps.iter().map(|e| e.path.as_str()).collect();
    assert!(paths.contains(&"/docs/page"), "document endpoint ingested: {paths:?}");
    assert!(!paths.contains(&"/api/sub"), "agent XHR skipped: {paths:?}");
    assert!(
        eps.iter().all(|e| !e.resolved_url.contains("tunnel.test")),
        "CONNECT metadata skipped: {paths:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_clear_requires_scope_and_supports_session_filter() {
    let dir = TempDir::new("sitemap-http-clear-session");
    let state = make_web_state(&dir, true);
    let cwd = dir.path().join("cwd");
    std::fs::create_dir_all(&cwd).unwrap();
    let cwd_str = cwd.to_string_lossy().into_owned();
    let proj_a = state
        .projects
        .create(&crate::projects::ProjectInput {
            name: "Session Clear A".into(),
            description: None,
            color: None,
            cwd: Some(cwd_str.clone()),
            scope: None,
        })
        .unwrap();
    let proj_b = state
        .projects
        .create(&crate::projects::ProjectInput {
            name: "Session Clear B".into(),
            description: None,
            color: None,
            cwd: Some(cwd_str),
            scope: None,
        })
        .unwrap();
    let tag_a = Tag { sid: Some("sa"), inst: Some("inst-a"), tab: Some("t"), owner: Some("main") };
    let tag_b = Tag { sid: Some("sb"), inst: Some("inst-b"), tab: Some("t"), owner: Some("main") };
    ingest_traffic_project(
        &state.traffic, "cs-a", "GET", "https://a.test/home", "Document", "text/html", 200,
        "<html>", tag_a, 1000, Some(&proj_a.id),
    );
    ingest_traffic_project(
        &state.traffic, "cs-b", "GET", "https://b.test/home", "Document", "text/html", 200,
        "<html>", tag_b, 2000, Some(&proj_b.id),
    );
    let store = state.browser_pool.sitemap_store();
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let ov = store.overview_json(&state.browser_pool, None, None, None);
            if ov["totals"]["sites"] == json!(2) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("web traffic auto-indexed");
    let app = router(state.clone());

    // No scope at all -> 400 and nothing is cleared.
    for body in [json!({}), json!({"all": false}), json!({"project_id": ""})] {
        let (st, v) = http_json(&app, "POST", "/api/sitemap/clear", Some(body.clone())).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{body}: {v}");
        assert!(v["error"].as_str().unwrap_or("").contains("refusing to clear"), "{body}: {v}");
    }
    assert_eq!(store.overview_json(&state.browser_pool, None, None, None)["totals"]["sites"], 2);

    // Cross-project guard: session `sa` belongs to proj-a (the default project), so pairing it
    // with proj-b is rejected with 403 and leaves both sites intact.
    let (st, v) = http_json(
        &app,
        "POST",
        "/api/sitemap/clear",
        Some(json!({"session_id": "sa", "project_id": proj_b.id})),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{v}");
    assert_eq!(store.overview_json(&state.browser_pool, None, None, None)["totals"]["sites"], 2);

    // Session-scoped clear only detaches session `sa` from its site: the site stays because
    // project `proj_a` still owns it, while `sa` no longer sees it.
    let (st, v) = http_json(
        &app,
        "POST",
        "/api/sitemap/clear",
        Some(json!({"session_id": "sa"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(v["cleared"], 1, "detaching the session association counts as one: {v}");
    let ov = store.overview_json(&state.browser_pool, None, None, None);
    assert_eq!(ov["totals"]["sites"], 2, "project-owned site remains after session detach: {ov}");
    let ov_sa = store.overview_json_filtered(&state.browser_pool, None, Some("sa"), None, None);
    assert_eq!(ov_sa["totals"]["sites"], 0, "detached session no longer sees its site: {ov_sa}");
    let ov_sb = store.overview_json_filtered(&state.browser_pool, None, Some("sb"), None, None);
    assert_eq!(ov_sb["totals"]["sites"], 1, "{ov_sb}");
    assert_eq!(ov_sb["browsers"][0]["sites"][0]["origin"], "https://b.test", "{ov_sb}");

    // `all: true` clears everything that remains.
    let (st, v) = http_json(&app, "POST", "/api/sitemap/clear", Some(json!({"all": true}))).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(
        store.overview_json(&state.browser_pool, None, None, None)["totals"]["sites"],
        0
    );
}

#[tokio::test]
async fn http_clear_session_detaches_shared_site_and_deletes_only_when_unowned() {
    let dir = TempDir::new("sitemap-http-clear-shared-session");
    let state = make_web_state(&dir, true);
    let store = state.browser_pool.sitemap_store();
    // Two sessions share the same browser instance key / origin, without project attribution.
    let tag_s1 = Tag { sid: Some("s1"), inst: Some("shared-inst"), tab: None, owner: Some("main") };
    let tag_s2 = Tag { sid: Some("s2"), inst: Some("shared-inst"), tab: None, owner: Some("main") };
    let t1 = ingest_traffic_project(
        &state.traffic, "sh-1", "GET", "https://shared.test/a", "Document", "text/html", 200,
        "<html>a</html>", tag_s1, 1000, None,
    );
    feed_detail(&store, &state.traffic, t1);
    let t2 = ingest_traffic_project(
        &state.traffic, "sh-2", "GET", "https://shared.test/b", "Document", "text/html", 200,
        "<html>b</html>", tag_s2, 2000, None,
    );
    feed_detail(&store, &state.traffic, t2);
    let overview = || store.overview_json(&state.browser_pool, None, None, None);
    let ov = overview();
    assert_eq!(ov["totals"]["sites"], 1, "both sessions share one site: {ov}");
    assert_eq!(ov["browsers"][0]["sites"][0]["origin"], "https://shared.test", "{ov}");

    let app = router(state.clone());
    // Clearing one session detaches only that session; s2 still owns the site.
    let (st, v) = http_json(
        &app,
        "POST",
        "/api/sitemap/clear",
        Some(json!({"session_id": "s1"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(v["cleared"], 1, "{v}");
    assert_eq!(overview()["totals"]["sites"], 1, "site retained while s2 still uses it");
    let ov_s1 = store.overview_json_filtered(&state.browser_pool, None, Some("s1"), None, None);
    assert_eq!(ov_s1["totals"]["sites"], 0, "{ov_s1}");
    let ov_s2 = store.overview_json_filtered(&state.browser_pool, None, Some("s2"), None, None);
    assert_eq!(ov_s2["totals"]["sites"], 1, "{ov_s2}");
    assert_eq!(ov_s2["browsers"][0]["sites"][0]["origin"], "https://shared.test", "{ov_s2}");

    // Clearing the last owning session leaves no ownership -> the site is deleted.
    let (st, v) = http_json(
        &app,
        "POST",
        "/api/sitemap/clear",
        Some(json!({"session_id": "s2"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert!(v["cleared"].as_u64().unwrap() > 0, "{v}");
    assert_eq!(overview()["totals"]["sites"], 0, "orphan site removed: {}", overview());
}

#[tokio::test]
async fn http_detail_traffic_samples_and_ids_respect_project_and_session_scope() {
    let dir = TempDir::new("sitemap-http-detail-scope");
    let state = make_web_state(&dir, true);
    let store = state.browser_pool.sitemap_store();
    let tag_a = Tag { sid: Some("sa"), inst: Some("inst-shared"), tab: None, owner: Some("main") };
    let tag_b = Tag { sid: Some("sb"), inst: Some("inst-shared"), tab: None, owner: Some("main") };
    let t_a = ingest_traffic_project(
        &state.traffic, "dt-a", "GET", "https://p.test/api/shared?a=1", "XHR", "application/json",
        200, "{\"from\":\"a\"}", tag_a, 1000, Some("proj-a"),
    );
    feed_detail(&store, &state.traffic, t_a);
    let t_b = ingest_traffic_project(
        &state.traffic, "dt-b", "POST", "https://p.test/api/shared?b=2", "XHR", "application/json",
        201, "{\"from\":\"b\"}", tag_b, 2000, Some("proj-b"),
    );
    feed_detail(&store, &state.traffic, t_b);

    let pool = state.browser_pool.clone();
    let ch = store
        .children_json(Some(&pool), &children_params("site", "inst-shared", "p.test"))
        .unwrap();
    let nodes = ch["nodes"].as_array().unwrap();
    assert_eq!(nodes.len(), 1, "both entries merge into one endpoint: {ch}");
    let node_id = nodes[0]["id"].as_str().unwrap().to_string();
    assert_eq!(nodes[0]["endpoint"]["traffic_ids"], json!([t_b, t_a]));

    let app = router(state.clone());
    let sample_ids = |v: &Value| -> Vec<u64> {
        v["traffic_samples"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s["id"].as_u64().unwrap())
            .collect()
    };
    let fetch = |uri: String| {
        let app = app.clone();
        async move { http_json(&app, "GET", &uri, None).await }
    };

    // No scope: existing behavior (all samples + all traffic_ids, newest first).
    let (st, det) = fetch(format!("/api/sitemap/detail?node_id={node_id}")).await;
    assert_eq!(st, StatusCode::OK, "{det}");
    assert_eq!(sample_ids(&det), vec![t_b, t_a], "{det}");
    assert_eq!(det["node"]["endpoint"]["traffic_ids"], json!([t_b, t_a]));

    // project_id scope filters both traffic_samples and node.endpoint.traffic_ids.
    let (st, det_a) = fetch(format!("/api/sitemap/detail?node_id={node_id}&project_id=proj-a")).await;
    assert_eq!(st, StatusCode::OK, "{det_a}");
    assert_eq!(sample_ids(&det_a), vec![t_a], "{det_a}");
    assert_eq!(det_a["node"]["endpoint"]["traffic_ids"], json!([t_a]));
    let (st, det_b) = fetch(format!("/api/sitemap/detail?node_id={node_id}&project_id=proj-b")).await;
    assert_eq!(st, StatusCode::OK, "{det_b}");
    assert_eq!(sample_ids(&det_b), vec![t_b], "{det_b}");
    assert_eq!(det_b["node"]["endpoint"]["traffic_ids"], json!([t_b]));

    // session_id scope filters the same way.
    let (st, det_sa) = fetch(format!("/api/sitemap/detail?node_id={node_id}&session_id=sa")).await;
    assert_eq!(st, StatusCode::OK, "{det_sa}");
    assert_eq!(sample_ids(&det_sa), vec![t_a], "{det_sa}");
    assert_eq!(det_sa["node"]["endpoint"]["traffic_ids"], json!([t_a]));
    let (st, det_sb) = fetch(format!("/api/sitemap/detail?node_id={node_id}&session_id=sb")).await;
    assert_eq!(st, StatusCode::OK, "{det_sb}");
    assert_eq!(sample_ids(&det_sb), vec![t_b], "{det_sb}");
    assert_eq!(det_sb["node"]["endpoint"]["traffic_ids"], json!([t_b]));

    // Combined scope keeps only matching entries; cross-project session is 404 as before.
    let (st, det_both) = fetch(format!(
        "/api/sitemap/detail?node_id={node_id}&project_id=proj-a&session_id=sa"
    ))
    .await;
    assert_eq!(st, StatusCode::OK, "{det_both}");
    assert_eq!(sample_ids(&det_both), vec![t_a], "{det_both}");
    let (st, _) = fetch(format!(
        "/api/sitemap/detail?node_id={node_id}&project_id=proj-a&session_id=sb"
    ))
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_clear_scope_matrix_rejects_conflicts_and_isolates_projects() {
    let dir = TempDir::new("sitemap-http-clear-matrix");
    let state = make_web_state(&dir, true);
    let cwd = dir.path().join("cwd");
    std::fs::create_dir_all(&cwd).unwrap();
    let cwd_str = cwd.to_string_lossy().into_owned();
    let proj_a = state
        .projects
        .create(&crate::projects::ProjectInput {
            name: "Matrix A".into(),
            description: None,
            color: None,
            cwd: Some(cwd_str.clone()),
            scope: None,
        })
        .unwrap();
    let proj_b = state
        .projects
        .create(&crate::projects::ProjectInput {
            name: "Matrix B".into(),
            description: None,
            color: None,
            cwd: Some(cwd_str),
            scope: None,
        })
        .unwrap();
    for (sid, pid) in [("sa", proj_a.id.as_str()), ("sb", proj_b.id.as_str())] {
        let mut meta = crate::session_meta::SessionMeta::fresh(
            sid,
            "sitemap clear session",
            state.session_dir.to_string_lossy().into_owned(),
        );
        meta.project_id = Some(pid.to_string());
        crate::session_meta::save(&state.session_dir, &meta).unwrap();
    }
    let tag_a = Tag { sid: Some("sa"), inst: Some("inst-a"), tab: Some("t"), owner: Some("main") };
    let tag_b = Tag { sid: Some("sb"), inst: Some("inst-b"), tab: Some("t"), owner: Some("main") };
    ingest_traffic_project(
        &state.traffic, "cm-a", "GET", "https://a.test/home", "Document", "text/html", 200,
        "<html>", tag_a, 1000, Some(&proj_a.id),
    );
    ingest_traffic_project(
        &state.traffic, "cm-b", "GET", "https://b.test/home", "Document", "text/html", 200,
        "<html>", tag_b, 2000, Some(&proj_b.id),
    );
    let store = state.browser_pool.sitemap_store();
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if store.overview_json(&state.browser_pool, None, None, None)["totals"]["sites"] == json!(2) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("web traffic auto-indexed");
    let sites = || {
        store.overview_json(&state.browser_pool, None, None, None)["totals"]["sites"]
            .as_u64()
            .unwrap_or(0)
    };
    assert_eq!(sites(), 2);
    let app = router(state.clone());

    // Nothing specified -> 400 and nothing cleared.
    let (st, v) = http_json(&app, "POST", "/api/sitemap/clear", Some(json!({}))).await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{v}");
    assert_eq!(sites(), 2);

    // all=true combined with project_id -> 400 and nothing cleared.
    let (st, v) = http_json(
        &app,
        "POST",
        "/api/sitemap/clear",
        Some(json!({"all": true, "project_id": proj_a.id})),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{v}");
    assert!(v["error"].as_str().unwrap_or("").contains("cannot be combined"), "{v}");
    assert_eq!(sites(), 2);

    // all=true combined with session_id -> 400 and nothing cleared.
    let (st, v) = http_json(
        &app,
        "POST",
        "/api/sitemap/clear",
        Some(json!({"all": true, "session_id": "sa"})),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{v}");
    assert!(v["error"].as_str().unwrap_or("").contains("cannot be combined"), "{v}");
    assert_eq!(sites(), 2);

    // Conflicting project_id/session_id -> 403 and nothing cleared.
    let (st, v) = http_json(
        &app,
        "POST",
        "/api/sitemap/clear",
        Some(json!({"project_id": proj_a.id, "session_id": "sb"})),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{v}");
    assert_eq!(sites(), 2);

    // Project-scoped clear removes only that project's site.
    let (st, v) = http_json(
        &app,
        "POST",
        "/api/sitemap/clear",
        Some(json!({"project_id": proj_a.id})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert!(v["cleared"].as_u64().unwrap_or(0) > 0, "{v}");
    assert_eq!(sites(), 1);
    let ov = store.overview_json(&state.browser_pool, None, None, None);
    assert_eq!(ov["browsers"][0]["sites"][0]["origin"], "https://b.test", "{ov}");

    // all=true alone clears everything that remains.
    let (st, v) = http_json(
        &app,
        "POST",
        "/api/sitemap/clear",
        Some(json!({"all": true})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(sites(), 0);
}

#[tokio::test]
async fn http_overview_rejects_invalid_and_conflicting_scope_identifiers() {
    let dir = TempDir::new("sitemap-overview-scope-validation");
    let state = make_web_state(&dir, true);
    let cwd = dir.path().to_string_lossy().into_owned();
    let proj_a = state
        .projects
        .create(&crate::projects::ProjectInput {
            name: "Overview A".into(),
            description: None,
            color: None,
            cwd: Some(cwd.clone()),
            scope: None,
        })
        .unwrap()
        .id;
    let proj_b = state
        .projects
        .create(&crate::projects::ProjectInput {
            name: "Overview B".into(),
            description: None,
            color: None,
            cwd: Some(cwd),
            scope: None,
        })
        .unwrap()
        .id;
    for (sid, pid) in [("ov-a", proj_a.as_str()), ("ov-b", proj_b.as_str())] {
        let mut meta = crate::session_meta::SessionMeta::fresh(
            sid,
            "sitemap overview session",
            state.session_dir.to_string_lossy().into_owned(),
        );
        meta.project_id = Some(pid.to_string());
        crate::session_meta::save(&state.session_dir, &meta).unwrap();
    }
    let app = router(state.clone());
    for (uri, expected) in [
        ("/api/sitemap/overview?project_id=../evil".to_string(), StatusCode::BAD_REQUEST),
        ("/api/sitemap/overview?project_id=no-such-project".to_string(), StatusCode::BAD_REQUEST),
        ("/api/sitemap/overview?session_id=bad%20id".to_string(), StatusCode::BAD_REQUEST),
        (
            format!("/api/sitemap/overview?project_id={proj_a}&session_id=ov-b"),
            StatusCode::FORBIDDEN,
        ),
    ] {
        let (st, v) = http_json(&app, "GET", &uri, None).await;
        assert_eq!(st, expected, "{uri}: {v}");
    }
    for uri in [
        format!("/api/sitemap/overview?project_id={proj_a}"),
        format!("/api/sitemap/overview?session_id=ov-b"),
        format!("/api/sitemap/overview?project_id={proj_a}&session_id=ov-a"),
    ] {
        let (st, v) = http_json(&app, "GET", &uri, None).await;
        assert_eq!(st, StatusCode::OK, "{uri}: {v}");
    }
}
