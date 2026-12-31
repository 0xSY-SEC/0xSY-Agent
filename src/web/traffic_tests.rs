//! Router tests for `/api/traffic*` and `/api/browser*` / `/api/tool-files/browser/*`.

use super::{WebState, router};
use crate::agents::testing::{ScriptedProvider, TempDir, end_turn_reply, tool_use_reply};
use crate::browser::{BrowserPool, BrowserManagerConfig};
use crate::config::Config;
use crate::mcp::McpManager;
use crate::providers::LlmProvider;
use crate::tools::{BrowserTool, ToolRegistry};
use crate::traffic::{TrafficConfig, TrafficStore};
use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::Duration;
use tower::ServiceExt;

fn test_config(dir: &TempDir) -> Config {
    Config {
        model: "test-model".into(),
        cwd: dir.path().to_path_buf(),
        session_dir: Some(dir.path().join("sessions")),
        wait_background_on_end: false,
        traffic_persist: false,
        sitemap_persist: false,
        // Point browser python at a nonexistent path by default so tests never touch real Python.
        browser_python: Some(dir.path().join("no-such-python").join("bin/python")),
        ..Config::default()
    }
}

fn make_test_pool(cfg: &BrowserManagerConfig, screenshots_root: std::path::PathBuf, profiles_root: std::path::PathBuf) -> Arc<BrowserPool> {
    let traffic = Arc::new(crate::traffic::TrafficStore::new(crate::traffic::TrafficConfig::default()));
    Arc::new(BrowserPool::new(cfg.clone(), traffic, profiles_root, screenshots_root))
}

fn state_with_tools(dir: &TempDir, provider: Arc<dyn LlmProvider>, tools: ToolRegistry) -> Arc<WebState> {
    Arc::new(WebState::new(
        test_config(dir),
        provider,
        Arc::new(tools),
        Arc::new(McpManager::empty()),
        None,
    ))
}

async fn send(app: &Router, req: Request<Body>) -> (StatusCode, String, String) {
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let content_type = res
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    (status, content_type, String::from_utf8_lossy(&bytes).into_owned())
}

fn get(uri: &str) -> Request<Body> {
    Request::builder().uri(uri).body(Body::empty()).unwrap()
}

fn delete(uri: &str) -> Request<Body> {
    Request::builder().method("DELETE").uri(uri).body(Body::empty()).unwrap()
}

fn post_json(uri: &str, body: Value) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri(uri)
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(&body).unwrap()))
        .unwrap()
}

fn feed_sample(store: &TrafficStore) {
    store.handle_notification(&json!({
        "key": "k1", "phase": "request",
        "request": {
            "method": "GET", "url": "http://alpha.test/index.html?p=1",
            "headers": {"Accept": "text/html"}, "body": null, "body_encoding": "text",
            "timestamp_ms": 1_797_000_000_100u64
        }
    }));
    store.handle_notification(&json!({
        "key": "k1", "phase": "response",
        "response": {
            "status": 200, "status_text": "OK", "mime": "text/html",
            "headers": {"Content-Type": "text/html; charset=utf-8"},
            "body": "<html><h1>Hello</h1></html>", "body_encoding": "text",
            "body_truncated": false, "encoded_data_length": 512, "resource_type": "Document",
            "timing": {"ttfb_ms": 3.2, "duration_ms": 18.7, "started_at_ms": 1_797_000_000_100u64}
        }
    }));
    store.handle_notification(&json!({
        "key": "k2", "phase": "request",
        "request": {
            "method": "POST", "url": "https://beta.example.com/api/login",
            "headers": {"Content-Type": "application/json"}, "body": "{\"u\":\"bob\"}", "body_encoding": "text",
            "timestamp_ms": 1_797_000_000_200u64
        }
    }));
    store.handle_notification(&json!({
        "key": "k2", "phase": "response",
        "response": {
            "status": 404, "status_text": "Not Found", "mime": "application/json",
            "headers": {}, "body": "{\"err\":\"no\"}", "body_encoding": "text",
            "body_truncated": false, "encoded_data_length": 0, "resource_type": "XHR",
            "timing": {"ttfb_ms": 10.0, "duration_ms": 20.0, "started_at_ms": 1_797_000_000_200u64}
        }
    }));
    store.handle_notification(&json!({
        "key": "k3", "phase": "request",
        "request": {
            "method": "GET", "url": "http://gamma.test/pic.png",
            "headers": {}, "body": null, "body_encoding": "text", "timestamp_ms": 1_797_000_000_300u64
        }
    }));
    store.handle_notification(&json!({
        "key": "k3", "phase": "failed", "error": "net::ERR_CONNECTION_RESET"
    }));
}

#[tokio::test]
async fn traffic_list_filters_order_next_and_validation() {
    let dir = TempDir::new("traffic-list");
    let state = state_with_tools(&dir, Arc::new(ScriptedProvider::new(Vec::new())), ToolRegistry::new());
    feed_sample(&state.traffic);
    let proj_x = state
        .projects
        .create(&crate::projects::ProjectInput {
            name: "Traffic X".into(),
            description: None,
            color: None,
            cwd: Some(dir.path().to_string_lossy().into_owned()),
            scope: None,
        })
        .unwrap()
        .id;
    let app = router(state.clone());

    let (st, ct, body) = send(&app, get("/api/traffic")).await;
    assert_eq!(st, StatusCode::OK);
    assert!(ct.contains("application/json"), "{ct}");
    let v: Value = serde_json::from_str(&body).unwrap();
    let entries = v["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 3);
    assert_eq!(entries[0]["id"], 3);
    assert_eq!(entries[1]["id"], 2);
    assert_eq!(entries[2]["id"], 1);
    assert_eq!(v["next"], 3);
    // Summary field contract.
    for key in [
        "id", "key", "time", "method", "url", "host", "path", "status", "status_text", "mime",
        "size", "body_bytes", "wire_bytes", "duration_ms", "ttfb_ms", "resource_type", "state",
    ] {
        assert!(entries[2].get(key).is_some(), "summary missing `{key}`: {}", entries[2]);
    }
    assert_eq!(entries[2]["state"], "complete");
    assert_eq!(entries[2]["status"], 200);
    assert_eq!(entries[2]["size"], 512);
    assert_eq!(entries[2]["body_bytes"], 27, "decoded response body length");
    assert_eq!(entries[2]["wire_bytes"], 512, "CDP encoded_data_length");
    // Entry 2: encoded_data_length 0 (unknown) -> wire_bytes and size fall back to body bytes.
    assert_eq!(entries[1]["size"], 12);
    assert_eq!(entries[1]["body_bytes"], 12);
    assert_eq!(entries[1]["wire_bytes"], 12);
    // Entry 3 failed without a body.
    assert_eq!(entries[0]["size"], 0);
    assert_eq!(entries[0]["body_bytes"], 0);
    assert_eq!(entries[0]["wire_bytes"], 0);
    assert_eq!(entries[2]["host"], "alpha.test");
    assert_eq!(entries[2]["path"], "/index.html?p=1");
    assert_eq!(entries[0]["state"], "failed");
    assert_eq!(entries[0]["status"], Value::Null);

    let cases = [
        ("/api/traffic?since=1", 3u64, 2usize),
        ("/api/traffic?since=2", 3, 1),
        ("/api/traffic?limit=1", 3, 1),
        ("/api/traffic?method=post", 2, 1),
        ("/api/traffic?method=gEt", 3, 2),
        ("/api/traffic?status=404", 2, 1),
        ("/api/traffic?status=200", 1, 1),
        ("/api/traffic?host=EXAMPLE", 2, 1),
        ("/api/traffic?host=gamma.test", 3, 1),
        ("/api/traffic?q=LOGIN", 2, 1),
        ("/api/traffic?q=pic.png", 3, 1),
        ("/api/traffic?method=get&status=200&host=alpha", 1, 1),
    ];
    for (uri, first_id, count) in cases {
        let (st, _, b) = send(&app, get(uri)).await;
        assert_eq!(st, StatusCode::OK, "{uri}: {b}");
        let v: Value = serde_json::from_str(&b).unwrap();
        let arr = v["entries"].as_array().unwrap();
        assert_eq!(arr.len(), count, "{uri}: {b}");
        assert_eq!(arr[0]["id"].as_u64().unwrap(), first_id, "{uri}: {b}");
    }
    let (st, _, b) = send(&app, get("/api/traffic?since=99")).await;
    assert_eq!(st, StatusCode::OK);
    let v: Value = serde_json::from_str(&b).unwrap();
    assert_eq!(v["entries"].as_array().unwrap().len(), 0);
    assert_eq!(v["next"], 0);

    // `unassigned=true` selects only entries without a project and takes precedence over
    // `project_id` (matching `GET /api/vulns?unassigned=true`); skipped/total follow that scope.
    state.traffic.handle_notification_for_project(
        &json!({
            "key": "k4", "phase": "request",
            "request": {
                "method": "GET", "url": "http://assigned.test/only",
                "headers": {}, "timestamp_ms": 1_797_000_000_400u64
            }
        }),
        None,
        None,
        Some(proj_x.as_str()),
    );
    let (st, _, b) = send(&app, get("/api/traffic?unassigned=true")).await;
    assert_eq!(st, StatusCode::OK, "{b}");
    let v: Value = serde_json::from_str(&b).unwrap();
    let ids: Vec<u64> = v["entries"].as_array().unwrap().iter().map(|e| e["id"].as_u64().unwrap()).collect();
    assert_eq!(ids, vec![3, 2, 1], "assigned entry excluded");
    assert_eq!(v["total"], 3);
    assert_eq!(v["skipped"], 0);
    assert_eq!(v["has_more"], false);

    let (st, _, b) = send(&app, get("/api/traffic?unassigned=1&limit=2")).await;
    assert_eq!(st, StatusCode::OK, "{b}");
    let v: Value = serde_json::from_str(&b).unwrap();
    assert_eq!(v["entries"].as_array().unwrap().len(), 2);
    assert_eq!(v["total"], 3);
    assert_eq!(v["skipped"], 1);
    assert_eq!(v["has_more"], true);

    let (st, _, b) = send(
        &app,
        get(&format!("/api/traffic?unassigned=true&project_id={proj_x}")),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{b}");
    let v: Value = serde_json::from_str(&b).unwrap();
    assert_eq!(v["entries"].as_array().unwrap().len(), 3, "unassigned overrides project_id");
    let (st, _, b) = send(
        &app,
        get(&format!("/api/traffic?unassigned=false&project_id={proj_x}")),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{b}");
    let v: Value = serde_json::from_str(&b).unwrap();
    assert_eq!(v["entries"].as_array().unwrap().len(), 1);
    assert_eq!(v["entries"][0]["id"], 4);
    let (st, _, b) = send(&app, get("/api/traffic?unassigned=maybe")).await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{b}");
    let v: Value = serde_json::from_str(&b).unwrap();
    assert!(v["error"].as_str().unwrap().contains("unassigned"));

    // Invalid numeric params -> 400 (documented choice; `status` is HTTP code, not state).
    for bad in [
        "/api/traffic?since=abc",
        "/api/traffic?since=-1",
        "/api/traffic?limit=ten",
        "/api/traffic?status=abc",
        "/api/traffic?status=failed",
        "/api/traffic?status=70000",
    ] {
        let (st, _, b) = send(&app, get(bad)).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{bad}: {b}");
        let v: Value = serde_json::from_str(&b).unwrap();
        assert!(v["error"].is_string());
    }
}

#[tokio::test]
async fn traffic_detail_and_delete_endpoints() {
    let dir = TempDir::new("traffic-detail");
    let state = state_with_tools(&dir, Arc::new(ScriptedProvider::new(Vec::new())), ToolRegistry::new());
    feed_sample(&state.traffic);
    let app = router(state.clone());

    let (st, _, body) = send(&app, get("/api/traffic/1")).await;
    assert_eq!(st, StatusCode::OK);
    let d: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(d["id"], 1);
    assert_eq!(d["method"], "GET");
    assert_eq!(d["size"], 512);
    assert_eq!(d["body_bytes"], 27);
    assert_eq!(d["wire_bytes"], 512);
    assert_eq!(d["duration_ms"], 18.7);
    assert_eq!(d["ttfb_ms"], 3.2);
    assert_eq!(d["request"]["headers"]["Accept"], "text/html");
    assert_eq!(d["request"]["body"], Value::Null);
    assert_eq!(d["request"]["body_encoding"], "text");
    assert_eq!(d["request"]["body_truncated"], false);
    assert_eq!(d["request"]["body_unavailable"], false);
    assert_eq!(d["response"]["body"], "<html><h1>Hello</h1></html>");
    assert_eq!(d["response"]["body_unavailable"], false);
    assert_eq!(d["mime"], "text/html");
    assert!(d["response"].get("headers").is_some());
    assert_eq!(d["error"], Value::Null);

    let (st, _, body) = send(&app, get("/api/traffic/3")).await;
    assert_eq!(st, StatusCode::OK);
    let d3: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(d3["error"], "net::ERR_CONNECTION_RESET");
    assert_eq!(d3["state"], "failed");
    assert_eq!(d3["response"], Value::Null);

    let (st, _, body) = send(&app, get("/api/traffic/9999")).await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    let nf: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(nf, json!({"error": "traffic entry not found"}));

    let (st, _, _) = send(&app, get("/api/traffic/abc")).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let (st, _, _) = send(&app, get("/api/traffic/-5")).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // DELETE clears all entries (explicit all=true) and returns ok:true with the removed count.
    let (st, _, body) = send(&app, delete("/api/traffic?all=true")).await;
    assert_eq!(st, StatusCode::OK);
    let deleted: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(deleted["ok"], true);
    assert_eq!(deleted["deleted"], 3);
    let (_, _, b) = send(&app, get("/api/traffic")).await;
    let v: Value = serde_json::from_str(&b).unwrap();
    assert_eq!(v["entries"], json!([]));
    assert_eq!(v["next"], 0);
    assert_eq!(v["has_more"], false);
    assert_eq!(v["skipped"], 0);
    let (st, _, _) = send(&app, get("/api/traffic/1")).await;
    assert_eq!(st, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn traffic_stream_emits_new_update_and_clear_frames() {
    let dir = TempDir::new("traffic-sse");
    let state = state_with_tools(&dir, Arc::new(ScriptedProvider::new(Vec::new())), ToolRegistry::new());
    let app = router(state.clone());

    let response = app.clone().oneshot(get("/api/traffic/stream")).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let ct = response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    assert!(ct.starts_with("text/event-stream"), "{ct}");
    let mut body = response.into_body();

    // Helper reading SSE frames (`data: ...`) with a timeout, skipping keep-alive comments.
    async fn next_data_frame(body: &mut axum::body::Body) -> (String, Value) {
        let mut raw = String::new();
        loop {
            let frame = tokio::time::timeout(Duration::from_secs(5), body.frame())
                .await
                .expect("timed out waiting for SSE frame")
                .expect("stream ended unexpectedly")
                .expect("body error");
            let data = frame.into_data().map(|d| d.to_vec()).unwrap_or_default();
            raw.push_str(&String::from_utf8_lossy(&data));
            // Complete SSE event ends with blank line `\n\n`.
            if let Some(pos) = raw.find("\n\n") {
                let chunk = raw[..pos].to_string();
                let data_lines: Vec<&str> = chunk
                    .lines()
                    .filter_map(|l| l.strip_prefix("data:").map(str::trim_start))
                    .collect();
                if !data_lines.is_empty() {
                    let payload = data_lines.join("\n");
                    let val: Value = serde_json::from_str(&payload).unwrap();
                    return (chunk, val);
                }
                raw.clear();
            }
        }
    }

    // Emit `request` -> expect `new` with summary.
    state.traffic.handle_notification(&json!({
        "key": "sse-1", "phase": "request",
        "request": {"method": "GET", "url": "http://sse.test/a", "headers": {}, "timestamp_ms": 12345}
    }));
    let (raw_new, ev_new) = next_data_frame(&mut body).await;
    assert!(raw_new.starts_with("data:"), "frame starts with data:: {raw_new}");
    assert!(!raw_new.contains("event:"), "unnamed event so EventSource.onmessage fires once: {raw_new}");
    assert_eq!(ev_new["type"], "traffic");
    assert_eq!(ev_new["action"], "new");
    assert_eq!(ev_new["entry"]["id"], 1);
    assert_eq!(ev_new["entry"]["state"], "pending");

    // Emit `response` -> expect `update`.
    state.traffic.handle_notification(&json!({
        "key": "sse-1", "phase": "response",
        "response": {"status": 204, "status_text": "No Content", "headers": {}, "encoded_data_length": 0}
    }));
    let (_, ev_up) = next_data_frame(&mut body).await;
    assert_eq!(ev_up["action"], "update");
    assert_eq!(ev_up["entry"]["status"], 204);
    assert_eq!(ev_up["entry"]["state"], "complete");

    // DELETE -> expect `clear` without entry.
    let (st, _, _) = send(&app, delete("/api/traffic?all=true")).await;
    assert_eq!(st, StatusCode::OK);
    let (_, ev_clear) = next_data_frame(&mut body).await;
    assert_eq!(ev_clear["type"], "traffic");
    assert_eq!(ev_clear["action"], "clear");
    assert!(ev_clear.get("entry").is_none() || ev_clear["entry"].is_null());
}

#[tokio::test]
async fn browser_status_never_launches_and_reports_availability() {
    // Nonexistent python path -> available:false, running:false, instances:[], no launch attempted.
    let dir = TempDir::new("browser-status");
    let cfg = test_config(&dir);
    let base_cfg = BrowserManagerConfig::from_config(&cfg, None);
    let screenshots_root = dir.path().join("shots-root");
    let pool = make_test_pool(&base_cfg, screenshots_root.clone(), dir.path().join("profiles"));
    let state = Arc::new(
        WebState::new(
            cfg.clone(),
            Arc::new(ScriptedProvider::new(Vec::new())),
            Arc::new(ToolRegistry::new()),
            Arc::new(McpManager::empty()),
            None,
        )
        .with_browser_pool(pool.clone()),
    );
    assert_eq!(state.browser_files_dir, pool.screenshots_root(), "one source of truth for screenshot root");
    let app = router(state.clone());

    for _ in 0..2 {
        let (st, ct, body) = send(&app, get("/api/browser/status")).await;
        assert_eq!(st, StatusCode::OK);
        assert!(ct.contains("application/json"));
        let v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["available"], false, "{v}");
        assert_eq!(v["running"], false, "{v}");
        assert_eq!(v["url"], Value::Null);
        assert_eq!(v["title"], Value::Null);
        assert_eq!(v["cdp_url"], Value::Null);
        assert!(v.get("error").is_some());
        assert_eq!(v["instances"], json!([]));
        for key in ["available", "running", "url", "title", "cdp_url", "error", "instances"] {
            assert!(v.get(key).is_some(), "missing {key}");
        }
    }
    assert!(pool.is_empty(), "status never creates pool instances");

    // Available sidecar started in one instance -> status reflects instances + legacy fields.
    let fake = crate::browser::fake::FakeSidecar::new("web-status-live");
    let pool2 = make_test_pool(
        &fake.config(),
        dir.path().join("shots2"),
        dir.path().join("profiles2"),
    );
    let inst = pool2.get_or_create(Some("sess-live"), None);
    inst.manager
        .request("act", json!({"action": "navigate", "url": "http://status.test/page"}), None)
        .await
        .unwrap();
    let state2 = Arc::new(
        WebState::new(
            test_config(&dir),
            Arc::new(ScriptedProvider::new(Vec::new())),
            Arc::new(ToolRegistry::new()),
            Arc::new(McpManager::empty()),
            None,
        )
        .with_browser_pool(pool2.clone()),
    );
    let app2 = router(state2);
    let (st, _, body) = send(&app2, get("/api/browser/status")).await;
    assert_eq!(st, StatusCode::OK);
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["available"], true);
    assert_eq!(v["running"], true);
    assert_eq!(v["url"], "http://status.test/page");
    assert_eq!(v["title"], "Title of http://status.test/page");
    let arr = v["instances"].as_array().unwrap();
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0]["session_id"], "sess-live");
    assert_eq!(arr[0]["key"], "sess-live");
    assert_eq!(arr[0]["control_mode"], "agent");
    assert!(arr[0]["idle_ms"].is_u64());

    // Filter by ?session=sess-live matches; ?session=unknown yields empty instances + running:false.
    let (_, _, filtered_body) = send(&app2, get("/api/browser/status?session=sess-live")).await;
    assert_eq!(serde_json::from_str::<Value>(&filtered_body).unwrap()["instances"].as_array().unwrap().len(), 1);
    let (_, _, unknown_body) = send(&app2, get("/api/browser/status?session=nope")).await;
    let uv: Value = serde_json::from_str(&unknown_body).unwrap();
    assert_eq!(uv["instances"].as_array().unwrap().len(), 0);
    assert_eq!(uv["running"], false);
    assert_eq!(uv["url"], Value::Null);

    inst.manager.stop().await;
}

#[tokio::test]
async fn tool_files_browser_serves_images_with_strict_validation() {
    let dir = TempDir::new("tool-files");
    let files_dir = dir.path().join("screens");
    std::fs::create_dir_all(&files_dir).unwrap();
    std::fs::write(files_dir.join("shot-1.png"), b"\x89PNG\r\n\x1a\nFAKEPNG").unwrap();
    std::fs::write(files_dir.join("a.jpg"), b"JPG").unwrap();
    std::fs::write(files_dir.join("b.jpeg"), b"JPEG").unwrap();
    std::fs::write(files_dir.join("c.webp"), b"WEBP").unwrap();
    std::fs::write(files_dir.join("d.dat"), b"DATA").unwrap();
    std::fs::write(dir.path().join("secret.txt"), b"SECRET").unwrap();

    let cfg = test_config(&dir);
    let state = Arc::new(
        WebState::new(
            cfg,
            Arc::new(ScriptedProvider::new(Vec::new())),
            Arc::new(ToolRegistry::new()),
            Arc::new(McpManager::empty()),
            None,
        )
        .with_browser_files_dir(&files_dir),
    );
    let app = router(state);

    for (name, expected_ct) in [
        ("shot-1.png", "image/png"),
        ("a.jpg", "image/jpeg"),
        ("b.jpeg", "image/jpeg"),
        ("c.webp", "image/webp"),
        ("d.dat", "application/octet-stream"),
    ] {
        let res = app
            .clone()
            .oneshot(get(&format!("/api/tool-files/browser/{name}")))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK, "{name}");
        assert_eq!(
            res.headers().get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()),
            Some(expected_ct),
            "{name}"
        );
        assert_eq!(
            res.headers().get(header::CACHE_CONTROL).and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
    }

    // Missing -> 404.
    let (st, _, _) = send(&app, get("/api/tool-files/browser/missing.png")).await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // Traversal / invalid names -> 400 (never serves secret.txt outside files_dir).
    for bad in [
        "/api/tool-files/browser/..",
        "/api/tool-files/browser/%2E%2E",
        "/api/tool-files/browser/..%2Fsecret.txt",
        "/api/tool-files/browser/..%2F..%2Fsecret.txt",
        "/api/tool-files/browser/..%5Csecret.txt",
        "/api/tool-files/browser/a%2Fb.png",
        "/api/tool-files/browser/bad%20name.png",
        "/api/tool-files/browser/.%2Fshot-1.png",
    ] {
        let (st, _, body) = send(&app, get(bad)).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{bad} should be 400, got {st}: {body}");
        assert!(!body.contains("SECRET"));
    }
    // Overly long filename (>200 chars) -> 400.
    let long_name = format!("/api/tool-files/browser/{}.png", "a".repeat(205));
    let (st, _, _) = send(&app, get(&long_name)).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn browser_tool_via_agent_session_shares_web_state_manager_and_traffic() {
    let dir = TempDir::new("browser-e2e-http");
    let fake = crate::browser::fake::FakeSidecar::new("web-e2e");
    let pool = make_test_pool(
        &fake.config(),
        dir.path().join("pool-screenshots"),
        dir.path().join("pool-profiles"),
    );

    let provider = Arc::new(ScriptedProvider::new(vec![
        tool_use_reply(&[(
            "toolu_b1",
            "browser",
            json!({"action": "navigate", "url": "http://127.0.0.1:45678/index.html"}),
        )]),
        end_turn_reply("Page title is Title of http://127.0.0.1:45678/index.html"),
    ]));
    // Use default `BrowserTool::new()` (like `builtin_tools()`) to verify registry binding works.
    let mut tools = ToolRegistry::new();
    tools.register(Arc::new(BrowserTool::new()));
    let tools_arc = Arc::new(tools);

    let state = Arc::new(
        WebState::new(
            test_config(&dir),
            provider,
            tools_arc,
            Arc::new(McpManager::empty()),
            None,
        )
        .with_browser_pool(pool.clone()),
    );
    let app = router(state.clone());

    // Create session under the default project.
    let res = app
        .clone()
        .oneshot(get("/api/projects"))
        .await
        .unwrap();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    let projects: Value = serde_json::from_slice(&bytes).unwrap();
    let project_id = projects["projects"][0]["id"].as_str().unwrap().to_string();
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/projects/{project_id}/sessions"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    let session: Value = serde_json::from_slice(&bytes).unwrap();
    let session_id = session["id"].as_str().unwrap().to_string();

    // Send prompt (JSON messages endpoint from P1).
    let (st, _, body) = send(
        &app,
        post_json(&format!("/api/sessions/{session_id}/messages"), json!({"content": "open the page"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");

    // Wait for `done` in the P1 session event stream buffer.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    let events = loop {
        let log = state.slot(&session_id).events.replay_since(0);
        if log.iter().any(|e| e["type"] == "done") {
            break log;
        }
        assert!(tokio::time::Instant::now() < deadline, "timed out waiting for done: {log:?}");
        tokio::time::sleep(Duration::from_millis(25)).await;
    };

    let tool_res = events
        .iter()
        .find(|e| e["type"] == "tool_result" && e["name"] == "browser")
        .expect("browser tool_result event emitted");
    assert_eq!(tool_res["is_error"], false, "{tool_res}");
    let content = tool_res["content"].as_str().unwrap();
    assert!(content.contains("Action navigate:"), "{content}");
    assert!(content.contains("url: http://127.0.0.1:45678/index.html"), "{content}");

    // Status reflects cached URL/title from tool run.
    let inst = pool.get_or_create(Some(&session_id), None);
    assert!(inst.manager.is_running(), "tool call started session's pool instance");

    let (_, _, bstatus) = send(&app, get("/api/browser/status")).await;
    let bs: Value = serde_json::from_str(&bstatus).unwrap();
    assert_eq!(bs["running"], true);
    assert_eq!(bs["url"], "http://127.0.0.1:45678/index.html");
    assert_eq!(bs["instances"].as_array().unwrap().len(), 1);

    // Traffic captured by sidecar notifications in the WebState traffic store.
    let t_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let (_, _, tb) = send(&app, get("/api/traffic")).await;
        let tv: Value = serde_json::from_str(&tb).unwrap();
        if let Some(entry) = tv["entries"].as_array().and_then(|a| a.first()) {
            assert_eq!(entry["url"], "http://127.0.0.1:45678/index.html");
            assert_eq!(entry["session_id"], session_id.as_str());
            // Browser traffic is attributed to the session's project.
            assert_eq!(entry["project_id"], project_id.as_str(), "{entry}");
            let id = entry["id"].as_u64().unwrap();
            let (st, _, db) = send(&app, get(&format!("/api/traffic/{id}"))).await;
            assert_eq!(st, StatusCode::OK);
            let dv: Value = serde_json::from_str(&db).unwrap();
            if dv["response"]["body"].as_str().is_some_and(|s| s.contains("fake body")) {
                break;
            }
        }
        assert!(tokio::time::Instant::now() < t_deadline, "traffic not captured via sidecar");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // Screenshot in instance subdir resolves via basename lookup.
    let shot = inst.manager
        .request("act", json!({"action": "screenshot", "full_page": false}), None)
        .await
        .unwrap();
    let path_str = shot["screenshot_path"].as_str().unwrap();
    let filename = path_str.rsplit('/').next().unwrap().to_string();
    assert!(inst.manager.screenshot_dir().parent().unwrap().ends_with("pool-screenshots"));
    let res = app
        .clone()
        .oneshot(get(&format!("/api/tool-files/browser/{filename}")))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(
        res.headers().get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()),
        Some("image/png")
    );
    let png = res.into_body().collect().await.unwrap().to_bytes();
    assert!(png.starts_with(b"\x89PNG"));

    inst.manager.stop().await;
}

#[test]
fn default_traffic_config_matches_spec() {
    let tc = TrafficConfig::default();
    assert!(tc.enabled);
    assert_eq!(tc.max_entries, 2000);
    assert_eq!(tc.max_body_bytes, 262_144);
}
