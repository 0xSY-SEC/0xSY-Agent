//! Batch B router & pool tests: pool isolation, takeover / view / input, extended traffic
//! (session_id filter, WS frames, replay via reqwest & browser, SSRF 403, HAR / curl / python
//! export, JSONL persistence wiring, idle eviction).

use super::{WebState, router};
use crate::agents::testing::{ScriptedProvider, TempDir};
use crate::browser::fake::FakeSidecar;
use crate::browser::{BrowserManagerConfig, BrowserPool, BrowserPolicyConfig};
use crate::config::Config;
use crate::mcp::McpManager;
use crate::tools::{BrowserTool, Tool, ToolContext, ToolRegistry};
use crate::traffic::{TrafficConfig, TrafficFilter, TrafficStore};
use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tower::ServiceExt;

fn base_config(dir: &TempDir) -> Config {
    Config {
        model: "test-model".into(),
        cwd: dir.path().to_path_buf(),
        session_dir: Some(dir.path().join("sessions")),
        traffic_persist: false,
        sitemap_persist: false,
        browser_python: Some(dir.path().join("missing-python").join("python")),
        ..Config::default()
    }
}

fn pool_from_cfg(
    base: &BrowserManagerConfig,
    traffic: Arc<TrafficStore>,
    root: &std::path::Path,
) -> Arc<BrowserPool> {
    Arc::new(BrowserPool::new(
        base.clone(),
        traffic,
        root.join("profiles"),
        root.join("screenshots"),
    ))
}

fn make_pool_state(
    dir: &TempDir,
    fake_cfg: Option<&BrowserManagerConfig>,
    policy: BrowserPolicyConfig,
    traffic: Arc<TrafficStore>,
) -> Arc<WebState> {
    let mut cfg = base_config(dir);
    cfg.browser_block_private = policy.block_private;
    cfg.browser_allow_domains = policy.allow_domains.clone();
    cfg.browser_block_domains = policy.block_domains.clone();

    let mut bcfg = fake_cfg.cloned().unwrap_or_else(|| BrowserManagerConfig::from_config(&cfg, None));
    bcfg.policy = policy;
    let pool = pool_from_cfg(&bcfg, Arc::clone(&traffic), dir.path());
    let traffic_store_for_web = pool.traffic_store();
    let state = Arc::new(
        WebState::new(
            cfg,
            Arc::new(ScriptedProvider::new(Vec::new())),
            Arc::new(ToolRegistry::new()),
            Arc::new(McpManager::empty()),
            None,
        )
        .with_browser_pool(pool.clone()),
    );
    assert!(Arc::ptr_eq(&state.traffic, &traffic_store_for_web));
    state
}

async fn send(app: &Router, req: Request<Body>) -> (StatusCode, Vec<(String, String)>, Vec<u8>) {
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let headers: Vec<(String, String)> = res
        .headers()
        .iter()
        .map(|(k, v)| (k.as_str().to_string(), v.to_str().unwrap_or("").to_string()))
        .collect();
    let bytes = res.into_body().collect().await.unwrap().to_bytes().to_vec();
    (status, headers, bytes)
}

fn get(uri: &str) -> Request<Body> {
    Request::builder().uri(uri).body(Body::empty()).unwrap()
}

fn post(uri: &str, body: &str) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri(uri)
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap()
}

fn post_json(uri: &str, v: Value) -> Request<Body> {
    post(uri, &serde_json::to_string(&v).unwrap())
}

fn header_val<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
}

#[tokio::test]
async fn pool_isolation_sessions_and_browser_session_handles() {
    let dir = TempDir::new("pool-isolation");
    let fake = FakeSidecar::new("pool-iso-fake");
    let traffic = Arc::new(TrafficStore::new(TrafficConfig::default()));
    let pool = pool_from_cfg(&fake.config(), traffic.clone(), dir.path());
    let tools: Arc<ToolRegistry> = Arc::new(ToolRegistry::new());
    // Bind registry -> pool like WebState does.
    let mut state_tools = ToolRegistry::new();
    state_tools.register(Arc::new(BrowserTool::with_pool(pool.clone())));
    let state_tools = Arc::new(state_tools);
    crate::browser::bind_pool_to_tools(&state_tools, &pool);

    let tool = BrowserTool::with_pool(pool.clone());

    let mk_ctx = |sid: &str| ToolContext {
        caller_id: None,
        session_id: Some(sid.to_string()),
        project_id: None,
        cwd: dir.path().to_path_buf(),
        bash_timeout_ms: 5_000,
        max_result_size_chars: 30_000,
        tool_output_dir: dir.path().join("tool-output"),
        parent_agent: None,
        parent_tool_use_id: None,
        subagent_event_tx: None,
        skills: None,
        tasks: None,
        tools: Some(state_tools.clone()),
        traffic: None,
    };
    let _ = tools;

    let r1 = tool
        .call(json!({"action": "navigate", "url": "http://a.test/one"}), &mk_ctx("sess-A"))
        .await
        .unwrap();
    assert!(!r1.is_error, "{}", r1.content);

    let r2 = tool
        .call(json!({"action": "navigate", "url": "http://b.test/two"}), &mk_ctx("sess-B"))
        .await
        .unwrap();
    assert!(!r2.is_error, "{}", r2.content);

    // Two distinct instances for sess-A and sess-B.
    assert_eq!(pool.len(), 2);
    let inst_a = pool.find(Some("sess-A"), None).unwrap();
    let inst_b = pool.find(Some("sess-B"), None).unwrap();
    assert!(!Arc::ptr_eq(&inst_a.manager, &inst_b.manager));
    assert_ne!(inst_a.manager.screenshot_dir(), inst_b.manager.screenshot_dir());
    assert_ne!(inst_a.manager.config().user_data_dir, inst_b.manager.config().user_data_dir);

    // Distinct sidecar child processes (different self_pid) and profile dirs in start params.
    let sa: Value = serde_json::from_str(
        &std::fs::read_to_string(inst_a.manager.screenshot_dir().join("start_params.json")).unwrap(),
    )
    .unwrap();
    let sb: Value = serde_json::from_str(
        &std::fs::read_to_string(inst_b.manager.screenshot_dir().join("start_params.json")).unwrap(),
    )
    .unwrap();
    assert_ne!(sa["self_pid"], sb["self_pid"], "each instance runs its own sidecar process");
    assert_ne!(sa["user_data_dir"], sb["user_data_dir"]);
    assert!(sa["user_data_dir"].as_str().unwrap().starts_with(pool.profiles_root().to_str().unwrap()));
    assert_eq!(sa["instance_key_test_marker"].as_str(), None); // instance_key tag is in traffic below

    // Same session (without browser_session) reuses instance A.
    let r3 = tool.call(json!({"action": "get_state"}), &mk_ctx("sess-A")).await.unwrap();
    assert!(!r3.is_error && r3.content.contains("http://a.test/one"), "sess-A browser state preserved: {}", r3.content);
    assert_eq!(pool.len(), 2);

    // Explicit browser_session handle isolates within sess-A (`sess-A:tab2`).
    let r4 = tool
        .call(json!({"action": "navigate", "url": "http://c.test/three", "browser_session": "tab2"}), &mk_ctx("sess-A"))
        .await
        .unwrap();
    assert!(!r4.is_error);
    assert_eq!(pool.len(), 3);
    let inst_a2 = pool.find(Some("sess-A"), Some("tab2")).unwrap();
    assert_eq!(inst_a2.key, "sess-A:tab2");
    assert!(!Arc::ptr_eq(&inst_a.manager, &inst_a2.manager));

    // sess-A's first instance still has its own URL.
    assert_eq!(inst_a.manager.status().url.as_deref(), Some("http://a.test/one"));

    // Traffic tagged with session_id and instance_key per pool instance.
    tokio::time::sleep(Duration::from_millis(150)).await;
    let s_a_traffic = traffic.query(&TrafficFilter { session_id: Some("sess-A".into()), limit: 100, ..Default::default() });
    assert!(s_a_traffic.iter().any(|e| e.url == "http://a.test/one"), "{s_a_traffic:?}");
    assert!(s_a_traffic.iter().all(|e| e.instance_key.as_deref() == Some("sess-A") || e.instance_key.as_deref() == Some("sess-A:tab2")));
    let s_b_traffic = traffic.query(&TrafficFilter { session_id: Some("sess-B".into()), limit: 100, ..Default::default() });
    assert_eq!(s_b_traffic.len(), 1);
    assert_eq!(s_b_traffic[0].instance_key.as_deref(), Some("sess-B"));

    for inst in pool.all_instances() {
        inst.manager.stop().await;
    }
}

#[tokio::test]
async fn idle_sweep_stops_idle_non_human_instances() {
    let dir = TempDir::new("pool-idle");
    let fake = FakeSidecar::new("pool-idle-fake");
    let traffic = Arc::new(TrafficStore::new(TrafficConfig::default()));
    let pool = pool_from_cfg(&fake.config(), traffic, dir.path());

    let inst_a = pool.get_or_create(Some("idle-a"), None);
    inst_a.manager.request("state", json!({}), None).await.unwrap();
    let inst_h = pool.get_or_create(Some("human-h"), None);
    inst_h.manager.takeover("human").await.unwrap();

    // Both currently not idle enough -> nothing evicted.
    assert_eq!(pool.sweep_idle(0).await, 0, "0 disables sweep");
    tokio::time::sleep(Duration::from_millis(120)).await;
    let removed = pool.sweep_idle(80).await;
    assert_eq!(removed, 1, "only non-human idle instance evicted");
    assert!(pool.find(Some("idle-a"), None).is_none(), "idle agent instance removed from pool");
    assert!(pool.find(Some("human-h"), None).is_some(), "human takeover instance exempt");
    assert!(!inst_a.manager.is_running());

    // Next get_or_create lazy-creates a fresh shell that starts again on use.
    let inst_a2 = pool.get_or_create(Some("idle-a"), None);
    inst_a2.manager.request("state", json!({}), None).await.unwrap();
    assert!(inst_a2.manager.is_running());

    inst_a2.manager.stop().await;
    inst_h.manager.stop().await;
}

#[tokio::test]
async fn takeover_view_input_and_control_mode_enforcement() {
    let dir = TempDir::new("takeover-tests");
    let fake = FakeSidecar::new("takeover-fake");
    let traffic = Arc::new(TrafficStore::new(TrafficConfig::default()));
    let policy = BrowserPolicyConfig { block_private: false, ..Default::default() };
    let state = make_pool_state(&dir, Some(&fake.config()), policy, traffic);
    let app = router(state.clone());
    std::fs::create_dir_all(&state.session_dir).unwrap();
    std::fs::write(state.session_dir.join("t1.jsonl"), "").unwrap();

    // Invalid takeover modes -> 400 (also bad JSON / non-string mode).
    for bad in [
        json!({"session_id": "t1", "mode": "bogus"}),
        json!({"session_id": "t1"}),
        json!({"session_id": "t1", "mode": 123}),
    ] {
        let (st, _, _) = send(&app, post_json("/api/browser/takeover", bad)).await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
    }
    let (st, _, _) = send(&app, post("/api/browser/takeover", "not json")).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // view/input before human mode -> 409 for valid event (instance auto-created via takeover human below).
    let (st, _, _) = send(
        &app,
        post_json("/api/browser/view/input", json!({"session_id": "t1", "event": {"kind": "mouse", "type": "mousePressed", "x": 10, "y": 20}})),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);

    // Invalid event -> 400 regardless.
    for bad_ev in [json!({}), json!({"kind": "teleport"}), json!("x")] {
        let (st, _, _) = send(&app, post_json("/api/browser/view/input", json!({"session_id": "t1", "event": bad_ev}))).await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
    }

    // Takeover human on non-running instance -> starts it and switches to human.
    let (st, _, body) = send(&app, post_json("/api/browser/takeover", json!({"session_id": "t1", "mode": "human"}))).await;
    assert_eq!(st, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let v: Value = serde_json::from_str(&String::from_utf8_lossy(&body)).unwrap();
    assert_eq!(v, json!({"ok": true, "mode": "human", "control_mode": "human"}));

    // status shows control_mode human on instance.
    let (_, _, sb) = send(&app, get("/api/browser/status")).await;
    let sv: Value = serde_json::from_str(&String::from_utf8_lossy(&sb)).unwrap();
    assert_eq!(sv["instances"].as_array().unwrap().len(), 1);
    assert_eq!(sv["instances"][0]["control_mode"], "human");
    assert_eq!(sv["instances"][0]["running"], true);

    // Human mode blocks browser `act` via tool, but get_state allowed.
    let inst = state.browser_pool.find(Some("t1"), None).unwrap();
    let tool = BrowserTool::with_pool(state.browser_pool.clone());
    let ctx = ToolContext {
        caller_id: None,
        session_id: Some("t1".to_string()),
        project_id: None,
        cwd: dir.path().to_path_buf(),
        bash_timeout_ms: 5_000,
        max_result_size_chars: 30_000,
        tool_output_dir: dir.path().join("tool-output"),
        parent_agent: None,
        parent_tool_use_id: None,
        subagent_event_tx: None,
        skills: None,
        tasks: None,
        tools: None,
        traffic: None,
    };
    let act_err = tool.call(json!({"action": "navigate", "url": "http://should-not-go.test"}), &ctx).await.unwrap();
    assert!(act_err.is_error && act_err.content.contains("user control"), "{}", act_err.content);
    let gs = tool.call(json!({"action": "get_state"}), &ctx).await.unwrap();
    assert!(!gs.is_error, "{}", gs.content);

    // Human view/input accepted -> 200 {"ok":true}, params forwarded as event object verbatim.
    let mouse_ev = json!({"kind": "mouse", "type": "mousePressed", "x": 42, "y": 99, "button": "left", "clickCount": 1});
    let (st, _, body) = send(&app, post_json("/api/browser/view/input", json!({"session_id": "t1", "event": mouse_ev}))).await;
    assert_eq!(st, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let input_log = std::fs::read_to_string(inst.manager.screenshot_dir().join("input_events.jsonl")).unwrap();
    let logged: Value = serde_json::from_str(input_log.lines().last().unwrap()).unwrap();
    assert_eq!(logged, mouse_ev, "sidecar `input` params equal event object directly");

    // Switch back to agent -> act works and view/input returns 409.
    let (st, _, body) = send(&app, post_json("/api/browser/takeover", json!({"session_id": "t1", "mode": "agent"}))).await;
    assert_eq!(st, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let v: Value = serde_json::from_str(&String::from_utf8_lossy(&body)).unwrap();
    assert_eq!(v["mode"], "agent");
    assert_eq!(v["control_mode"], "agent");

    let ok_nav = tool.call(json!({"action": "navigate", "url": "http://after-release.test"}), &ctx).await.unwrap();
    assert!(!ok_nav.is_error, "{}", ok_nav.content);

    let (st, _, _) = send(&app, post_json("/api/browser/view/input", json!({"session_id": "t1", "event": mouse_ev}))).await;
    assert_eq!(st, StatusCode::CONFLICT);

    // Manual stop instance endpoint.
    let (st, _, sb) = send(&app, post_json("/api/browser/instances/stop", json!({"session_id": "t1"}))).await;
    assert_eq!(st, StatusCode::OK);
    let sv: Value = serde_json::from_str(&String::from_utf8_lossy(&sb)).unwrap();
    assert_eq!(sv["ok"], true);
    assert_eq!(sv["stopped"], true);
    assert!(!state.browser_pool.find(Some("t1"), None).is_some());
}

#[tokio::test]
async fn browser_view_stream_sse_frames_control_and_stop_on_disconnect() {
    let dir = TempDir::new("view-stream");
    let fake = FakeSidecar::new("view-fake");
    let traffic = Arc::new(TrafficStore::new(TrafficConfig::default()));
    let state = make_pool_state(
        &dir,
        Some(&fake.config()),
        BrowserPolicyConfig { block_private: false, ..Default::default() },
        traffic,
    );
    let app = router(state.clone());
    std::fs::create_dir_all(&state.session_dir).unwrap();
    std::fs::write(state.session_dir.join("vs1.jsonl"), "").unwrap();

    let res = app
        .clone()
        .oneshot(get("/api/browser/view/stream?session_id=vs1"))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK, "view stream must lazy-start instance");
    let ct = res.headers().get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("");
    assert!(ct.starts_with("text/event-stream"), "{ct}");
    let mut body = res.into_body();

    async fn next_json_event(body: &mut axum::body::Body) -> (String, Value) {
        let mut buf = String::new();
        loop {
            let frame = tokio::time::timeout(Duration::from_secs(5), body.frame())
                .await
                .expect("timed out waiting for SSE frame")
                .expect("stream closed")
                .expect("body error");
            let data = frame.into_data().map(|d| d.to_vec()).unwrap_or_default();
            buf.push_str(&String::from_utf8_lossy(&data));
            if let Some(pos) = buf.find("\n\n") {
                let chunk = buf[..pos].to_string();
                let lines: Vec<&str> = chunk.lines().filter(|l| l.starts_with("data:")).map(|l| l[5..].trim()).collect();
                if !lines.is_empty() {
                    let payload = lines.join("\n");
                    let val: Value = serde_json::from_str(&payload).unwrap();
                    return (chunk, val);
                }
                buf.clear();
            }
        }
    }

    // First event: control mode agent.
    let (raw0, ev0) = next_json_event(&mut body).await;
    assert!(raw0.starts_with("data:") && !raw0.contains("event:"), "unnamed data frame: {raw0}");
    assert_eq!(ev0["type"], "control");
    assert_eq!(ev0["mode"], "agent");

    // Frame event follows with base64 jpeg data + dimensions.
    let (_, frame_ev) = loop {
        let (_, ev) = next_json_event(&mut body).await;
        if ev["type"] == "frame" {
            break ((), ev);
        }
    };
    assert!(frame_ev["data"].as_str().is_some_and(|s| !s.is_empty()));
    assert!(frame_ev["width"].as_u64().unwrap_or(0) > 0);
    assert!(frame_ev["height"].as_u64().unwrap_or(0) > 0);

    // Takeover to human emits live control update over open stream.
    let inst = state.browser_pool.find(Some("vs1"), None).unwrap();
    let (st, _, _) = send(&app, post_json("/api/browser/takeover", json!({"session_id": "vs1", "mode": "human"}))).await;
    assert_eq!(st, StatusCode::OK);
    let saw_human_control = loop {
        let (_, ev) = tokio::time::timeout(Duration::from_secs(5), next_json_event(&mut body)).await.unwrap();
        if ev["type"] == "control" {
            assert_eq!(ev["mode"], "human", "unexpected control mode change");
            break true;
        }
    };
    assert!(saw_human_control);

    // Disconnect -> last viewer leaving triggers sidecar `screencast_stop`.
    drop(body);
    let flag = inst.manager.screenshot_dir().join("screencast_stopped.flag");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if flag.exists() {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "screencast_stop not called after last viewer disconnected");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    inst.manager.stop().await;
}

fn seed_extended_traffic(store: &TrafficStore) -> u64 {
    store.handle_notification_tagged(
        &json!({"key":"t1","phase":"request","request":{"method":"POST","url":"https://api.example.com/items?x=1","headers":{"Content-Type":"application/json","X-Keep":"yes"},"body":"{\"a\":1}","body_encoding":"text","timestamp_ms":1700000000000u64}}),
        Some("s-one"), Some("s-one"),
    );
    store.handle_notification_tagged(
        &json!({"key":"t1","phase":"response","response":{"status":200,"status_text":"OK","mime":"application/json","headers":{"Content-Type":"application/json"},"body":"{\"ok\":true}","body_encoding":"text","body_truncated":false,"encoded_data_length":42,"resource_type":"XHR","timing":{"ttfb_ms":8.0,"duration_ms":20.0}}}),
        Some("s-one"), Some("s-one"),
    );
    let first_id = store.query(&TrafficFilter::default())[0].id;

    store.handle_notification_tagged(
        &json!({"key":"t2","phase":"request","request":{"method":"GET","url":"https://other.test/hello","headers":{},"timestamp_ms":1700000001000u64}}),
        Some("s-two"), Some("s-two"),
    );

    store.handle_ws_notification(
        &json!({"socket_key":"sock-1","url":"wss://ws.example.com/live","direction":"sent","opcode":1,"data":"hello-ws","timestamp_ms":1700000002000u64}),
        Some("s-two"), Some("s-two"),
    );
    store.handle_ws_notification(
        &json!({"socket_key":"sock-1","url":"wss://ws.example.com/live","direction":"received","opcode":2,"data":"bin-frame","timestamp_ms":1700000002005u64}),
        Some("s-two"), Some("s-two"),
    );
    first_id
}

#[tokio::test]
async fn traffic_session_filter_ws_and_detail_fields() {
    let dir = TempDir::new("traffic-ext");
    let state = make_pool_state(
        &dir,
        None,
        BrowserPolicyConfig::default(),
        Arc::new(TrafficStore::new(TrafficConfig::default())),
    );
    let first_id = seed_extended_traffic(&state.traffic);
    let app = router(state.clone());

    let (st, _, b) = send(&app, get("/api/traffic?session_id=s-one")).await;
    assert_eq!(st, StatusCode::OK);
    let v: Value = serde_json::from_str(&String::from_utf8_lossy(&b)).unwrap();
    let arr = v["entries"].as_array().unwrap();
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0]["session_id"], "s-one");
    assert_eq!(arr[0]["instance_key"], "s-one");
    assert_eq!(arr[0]["source"], "browser");

    // Non-numeric status values including 2xx / failed -> 400.
    for bad in ["/api/traffic?status=2xx", "/api/traffic?status=abc", "/api/traffic?status=failed"] {
        let (st, _, _) = send(&app, get(bad)).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{bad}");
    }

    // WS entry summary shape + detail frames.
    let (_, _, all_b) = send(&app, get("/api/traffic?limit=50")).await;
    let all: Value = serde_json::from_str(&String::from_utf8_lossy(&all_b)).unwrap();
    let ws_entry = all["entries"].as_array().unwrap().iter().find(|e| e["method"] == "WS").unwrap().clone();
    assert_eq!(ws_entry["resource_type"], "WebSocket");
    assert_eq!(ws_entry["method"], "WS");
    assert!(ws_entry["status"] == 101 || ws_entry["status"].is_null());
    assert_eq!(ws_entry["state"], "complete");
    assert_eq!(ws_entry["source"], "browser");
    assert_eq!(ws_entry["key"], "ws:sock-1");
    let ws_id = ws_entry["id"].as_u64().unwrap();
    let (_, _, d_b) = send(&app, get(&format!("/api/traffic/{ws_id}"))).await;
    let d: Value = serde_json::from_str(&String::from_utf8_lossy(&d_b)).unwrap();
    let frames = d["frames"].as_array().unwrap();
    assert_eq!(frames.len(), 2);
    assert_eq!(frames[0]["direction"], "sent");
    assert_eq!(frames[0]["opcode"], 1);
    assert_eq!(frames[0]["data"], "hello-ws");
    assert!(frames[0]["time"].is_u64());
    assert_eq!(d["frames_truncated"], json!(false), "detail exposes frames_truncated: {d}");

    // Non-WS detail has frames: [], frames_truncated: false, replayed_from: null, source.
    let (_, _, d1_b) = send(&app, get(&format!("/api/traffic/{first_id}"))).await;
    let d1: Value = serde_json::from_str(&String::from_utf8_lossy(&d1_b)).unwrap();
    assert_eq!(d1["frames"], json!([]));
    assert_eq!(d1["frames_truncated"], json!(false));
    assert_eq!(d1["replayed_from"], Value::Null);
    assert_eq!(d1["source"], "browser");
}

#[tokio::test]
async fn traffic_detail_reports_websocket_frames_truncated_flag() {
    use crate::traffic::MAX_WS_FRAMES_PER_ENTRY;

    let dir = TempDir::new("traffic-ws-trunc-detail");
    let state = make_pool_state(
        &dir,
        None,
        BrowserPolicyConfig::default(),
        Arc::new(TrafficStore::new(TrafficConfig::default())),
    );
    let app = router(state.clone());

    // Exactly at the cap: 500 frames kept, not truncated.
    for i in 0..MAX_WS_FRAMES_PER_ENTRY as u64 {
        assert!(state.traffic.handle_ws_notification(
            &json!({"socket_key":"sock-exact","url":"wss://ws.example.com/exact","direction":"received","opcode":1,"data":"x","timestamp_ms":1000 + i}),
            Some("sess-x"), Some("sess-x"),
        ));
    }
    // One frame over the cap: oldest dropped, truncated flag true.
    for i in 0..=(MAX_WS_FRAMES_PER_ENTRY as u64) {
        assert!(state.traffic.handle_ws_notification(
            &json!({"socket_key":"sock-over","url":"wss://ws.example.com/over","direction":"received","opcode":1,"data":"y","timestamp_ms":5000 + i}),
            Some("sess-x"), Some("sess-x"),
        ));
    }

    let (_, _, all_b) = send(&app, get("/api/traffic?session_id=sess-x&limit=50")).await;
    let all: Value = serde_json::from_str(&String::from_utf8_lossy(&all_b)).unwrap();
    let entries = all["entries"].as_array().unwrap();
    let exact_id = entries
        .iter()
        .find(|e| e["key"] == "ws:sock-exact")
        .expect("exact socket entry")["id"]
        .as_u64()
        .unwrap();
    let over_id = entries
        .iter()
        .find(|e| e["key"] == "ws:sock-over")
        .expect("over socket entry")["id"]
        .as_u64()
        .unwrap();

    let (st, _, exact_b) = send(&app, get(&format!("/api/traffic/{exact_id}"))).await;
    assert_eq!(st, StatusCode::OK);
    let exact: Value = serde_json::from_str(&String::from_utf8_lossy(&exact_b)).unwrap();
    assert_eq!(exact["frames"].as_array().unwrap().len(), MAX_WS_FRAMES_PER_ENTRY);
    assert_eq!(exact["frames_truncated"], json!(false), "exactly 500 frames must not be flagged: {exact}");

    let (st, _, over_b) = send(&app, get(&format!("/api/traffic/{over_id}"))).await;
    assert_eq!(st, StatusCode::OK);
    let over: Value = serde_json::from_str(&String::from_utf8_lossy(&over_b)).unwrap();
    let frames = over["frames"].as_array().unwrap();
    assert_eq!(frames.len(), MAX_WS_FRAMES_PER_ENTRY);
    assert_eq!(over["frames_truncated"], json!(true), "501 frames drops the oldest and flags truncation: {over}");
    assert_eq!(frames[0]["time"], json!(5001u64), "oldest frame (ts 5000) was dropped");
    assert_eq!(frames[frames.len() - 1]["time"], json!(5000u64 + MAX_WS_FRAMES_PER_ENTRY as u64));
}

#[tokio::test]
async fn traffic_har_and_curl_python_export_routes() {
    let dir = TempDir::new("export-tests");
    let state = make_pool_state(
        &dir,
        None,
        BrowserPolicyConfig::default(),
        Arc::new(TrafficStore::new(TrafficConfig::default())),
    );
    let id1 = seed_extended_traffic(&state.traffic);
    let app = router(state.clone());

    // Static route /api/traffic/export.har must NOT be swallowed by /api/traffic/{id}.
    let (st, headers, bytes) = send(&app, get("/api/traffic/export.har")).await;
    assert_eq!(st, StatusCode::OK, "HAR route must return 200, body={}", String::from_utf8_lossy(&bytes));
    assert_eq!(header_val(&headers, "content-type"), Some("application/json"));
    let cd = header_val(&headers, "content-disposition").unwrap_or("");
    assert!(cd.contains("attachment") && cd.contains("traffic.har"), "{cd}");
    let har: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(har["log"]["version"], "1.2");
    assert_eq!(har["log"]["creator"]["name"], "0xSY-Agent");
    let entries = har["log"]["entries"].as_array().unwrap();
    assert!(entries.len() >= 2);
    for e in entries {
        for k in ["startedDateTime", "time", "request", "response", "timings"] {
            assert!(e.get(k).is_some(), "HAR entry missing {k}: {e}");
        }
    }

    // Filter HAR by session_id.
    let (_, _, sb) = send(&app, get("/api/traffic/export.har?session_id=s-one")).await;
    let hs: Value = serde_json::from_slice(&sb).unwrap();
    let s_entries = hs["log"]["entries"].as_array().unwrap();
    assert_eq!(s_entries.len(), 1);
    assert_eq!(s_entries[0]["request"]["url"], "https://api.example.com/items?x=1");

    // Single entry exports: all three return {format, content}.
    for fmt in ["curl", "python", "har"] {
        let (st, _, b) = send(&app, get(&format!("/api/traffic/{id1}/export?format={fmt}"))).await;
        assert_eq!(st, StatusCode::OK, "{fmt}: {}", String::from_utf8_lossy(&b));
        let v: Value = serde_json::from_str(&String::from_utf8_lossy(&b)).unwrap();
        assert_eq!(v["format"], fmt);
        let content = v["content"].as_str().expect("content is string");
        assert!(!content.is_empty());
        match fmt {
            "curl" => {
                assert!(content.starts_with("curl -X 'POST'"), "{content}");
                assert!(content.contains("--data-raw"), "{content}");
            }
            "python" => assert!(content.starts_with("import requests") && content.contains("requests.request("), "{content}"),
            "har" => {
                // Single-entry export is a valid HAR 1.2 document with one entry.
                let hv: Value = serde_json::from_str(content).unwrap();
                assert_eq!(hv["log"]["version"], "1.2");
                let entries = hv["log"]["entries"].as_array().unwrap();
                assert_eq!(entries.len(), 1);
                assert!(entries[0].get("request").is_some() && entries[0].get("response").is_some(), "{hv}");
            }
            _ => unreachable!(),
        }
    }

    let (st, _, _) = send(&app, get(&format!("/api/traffic/{id1}/export?format=xml"))).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let (st, _, _) = send(&app, get(&format!("/api/traffic/{id1}/export"))).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let (st, _, _) = send(&app, get("/api/traffic/999999/export?format=curl")).await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    let (st, _, _) = send(&app, get("/api/traffic/abc/export?format=curl")).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn traffic_replay_reqwest_success_ssrf_403_and_store_side_effects() {
    // Local HTTP server returning dynamic bodies so we can verify method/header/body overrides.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server_handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else { break };
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                // Read until headers end (+ optional content-length body).
                loop {
                    let n = stream.read(&mut tmp).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
                        let headers_txt = String::from_utf8_lossy(&buf[..pos]).into_owned();
                        let cl = headers_txt
                            .lines()
                            .filter_map(|l| l.split_once(':'))
                            .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                            .and_then(|(_, v)| v.trim().parse::<usize>().ok())
                            .unwrap_or(0);
                        if buf.len() >= pos + 4 + cl {
                            break;
                        }
                    }
                }
                let text = String::from_utf8_lossy(&buf).into_owned();
                let first_line = text.lines().next().unwrap_or("GET / HTTP/1.1").to_string();
                let method = first_line.split_whitespace().next().unwrap_or("GET").to_string();
                let path = first_line.split_whitespace().nth(1).unwrap_or("/").to_string();

                let (code, reason, ctype, body) = if path == "/redirect" {
                    (302, "Found", "text/plain", "redirecting".to_string())
                } else if path == "/500" {
                    (500, "Internal Server Error", "application/json", "{\"err\":\"boom\"}".to_string())
                } else {
                    let body_part = text.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
                    (200, "OK", "text/plain; charset=utf-8", format!("method={method}; body={body_part}; path={path}"))
                };
                let extra = if code == 302 { "Location: /landing\r\n".to_string() } else { String::new() };
                let resp = format!(
                    "HTTP/1.1 {code} {reason}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\n{extra}Connection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });

    fn find_subslice(hay: &[u8], needle: &[u8]) -> Option<usize> {
        hay.windows(needle.len()).position(|w| w == needle)
    }

    let dir = TempDir::new("replay-api");
    // Start with default block_private=true so local replay is blocked by SSRF, metadata always 403.
    let state = make_pool_state(
        &dir,
        None,
        BrowserPolicyConfig { block_private: true, ..Default::default() },
        Arc::new(TrafficStore::new(TrafficConfig::default())),
    );
    let orig_id = seed_extended_traffic(&state.traffic);
    let app = router(state.clone());

    // Metadata always 403 (default config).
    let (st, _, b) = send(&app, post_json("/api/traffic/replay", json!({"url": "http://169.254.169.254/latest/meta-data/"}))).await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{}", String::from_utf8_lossy(&b));
    assert!(serde_json::from_str::<Value>(&String::from_utf8_lossy(&b)).unwrap()["error"].is_string());

    // Private 127.0.0.1 also blocked under block_private=true -> 403.
    let (st, _, _) = send(&app, post_json("/api/traffic/replay", json!({"url": format!("http://127.0.0.1:{port}/")}))).await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Param errors -> 400 / 404.
    let (st, _, _) = send(&app, post_json("/api/traffic/replay", json!({}))).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let (st, _, _) = send(&app, post_json("/api/traffic/replay", json!({"id": 999999}))).await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    let (st, _, _) = send(&app, post_json("/api/traffic/replay", json!({"url": "http://x.test", "via": "curl"}))).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let (st, _, _) = send(&app, post_json("/api/traffic/replay", json!({"url": "http://x.test", "timeout_ms": "abc"}))).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // Rebuild a state whose pool uses allow_domains=["127.0.0.1"] (exact host exemption) while block_private stays true.
    let state2 = make_pool_state_with_allow(&dir, vec!["127.0.0.1".into()], state.traffic.clone());
    let app2 = router(state2.clone());
    let mut sse2 = state2.traffic.subscribe();

    // Replay by id (override method + body + headers) -> 200 HTTP, new entry in store, SSE new.
    let (st, _, b) = send(
        &app2,
        post_json(
            "/api/traffic/replay",
            json!({
                "id": orig_id,
                "method": "PUT",
                "url": format!("http://127.0.0.1:{port}/replayed"),
                "headers": {"X-Custom": "abc"},
                "body": "replaced-body",
                "timeout_ms": 5000,
            }),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
    let v: Value = serde_json::from_str(&String::from_utf8_lossy(&b)).unwrap();
    let new_id = v["entry_id"].as_u64().expect("entry_id");
    assert_ne!(new_id, orig_id);
    assert_eq!(v["replayed_from"], orig_id);
    let r = &v["response"];
    for k in ["status", "status_text", "headers", "body", "body_encoding", "body_truncated", "duration_ms"] {
        assert!(r.get(k).is_some(), "response missing `{k}`: {r}");
    }
    assert_eq!(r["status"], 200);
    assert_eq!(r["body_encoding"], "text");
    assert_eq!(r["body_truncated"], false);
    assert!(r["body"].as_str().unwrap().contains("method=PUT; body=replaced-body"), "{}", r["body"]);
    assert!(r["duration_ms"].as_f64().unwrap() >= 0.0);

    // Store has new repeater entry with source="repeater", replayed_from, state complete.
    let (_, _, detail_b) = send(&app2, get(&format!("/api/traffic/{new_id}"))).await;
    let d: Value = serde_json::from_str(&String::from_utf8_lossy(&detail_b)).unwrap();
    assert_eq!(d["source"], "repeater");
    assert_eq!(d["replayed_from"], orig_id);
    assert_eq!(d["method"], "PUT");
    assert_eq!(d["state"], "complete");
    assert_eq!(d["response"]["body"], r["body"]);

    // SSE stream emitted a `new` event for that repeater entry.
    let mut saw_new_replay = false;
    for _ in 0..10 {
        let ev = tokio::time::timeout(Duration::from_secs(2), sse2.recv()).await.unwrap().unwrap();
        if ev.action == "new" && ev.entry.as_ref().is_some_and(|e| e.id == new_id && e.source == "repeater") {
            saw_new_replay = true;
            break;
        }
    }
    assert!(saw_new_replay, "expected SSE `new` event for new repeater entry");

    // Non-200 upstream status still returns 200 with response.status = 500.
    let (st, _, b) = send(&app2, post_json("/api/traffic/replay", json!({"url": format!("http://127.0.0.1:{port}/500")}))).await;
    assert_eq!(st, StatusCode::OK);
    let v: Value = serde_json::from_str(&String::from_utf8_lossy(&b)).unwrap();
    assert_eq!(v["response"]["status"], 500);
    assert_eq!(v["replayed_from"], Value::Null);

    // follow_redirects default false -> 302; true -> follows to /landing (200).
    let (_, _, b0) = send(&app2, post_json("/api/traffic/replay", json!({"url": format!("http://127.0.0.1:{port}/redirect")}))).await;
    assert_eq!(serde_json::from_str::<Value>(&String::from_utf8_lossy(&b0)).unwrap()["response"]["status"], 302);
    let (_, _, b1) = send(&app2, post_json("/api/traffic/replay", json!({"url": format!("http://127.0.0.1:{port}/redirect"), "follow_redirects": true}))).await;
    assert_eq!(serde_json::from_str::<Value>(&String::from_utf8_lossy(&b1)).unwrap()["response"]["status"], 200);

    // Metadata STILL 403 even with block_private=false pool!
    let open_policy_pool = pool_from_cfg(
        &BrowserManagerConfig {
            policy: BrowserPolicyConfig { block_private: false, ..Default::default() },
            ..Default::default()
        },
        state2.traffic.clone(),
        dir.path(),
    );
    let state3 = Arc::new(
        WebState::new(
            Config {
                browser_block_private: false,
                traffic_persist: false,
                sitemap_persist: false,
                ..base_config(&dir)
            },
            Arc::new(ScriptedProvider::new(Vec::new())),
            Arc::new(ToolRegistry::new()),
            Arc::new(McpManager::empty()),
            None,
        )
        .with_browser_pool(open_policy_pool),
    );
    let app3 = router(state3);
    let (st, _, _) = send(&app3, post_json("/api/traffic/replay", json!({"url": "http://169.254.169.254/latest/meta-data/"}))).await;
    assert_eq!(st, StatusCode::FORBIDDEN, "169.254 must remain 403 even when block_private=false");

    // Upstream unreachable port -> 502.
    let (st, _, _) = send(&app2, post_json("/api/traffic/replay", json!({"url": "http://127.0.0.1:1/nobody-listening", "timeout_ms": 800}))).await;
    assert_eq!(st, StatusCode::BAD_GATEWAY);

    server_handle.abort();
}

fn make_pool_state_with_allow(
    dir: &TempDir,
    allow: Vec<String>,
    traffic: Arc<TrafficStore>,
) -> Arc<WebState> {
    make_pool_state(
        dir,
        None,
        BrowserPolicyConfig {
            allow_domains: allow,
            block_domains: Vec::new(),
            block_private: true,
            allow_metadata: false,
        },
        traffic,
    )
}

#[tokio::test]
async fn traffic_replay_via_browser_fake_and_error_paths() {
    let dir = TempDir::new("replay-browser");
    let fake = FakeSidecar::new("replay-browser-fake");
    let state = make_pool_state(
        &dir,
        Some(&fake.config()),
        BrowserPolicyConfig { block_private: false, ..Default::default() },
        Arc::new(TrafficStore::new(TrafficConfig::default())),
    );
    let orig_id = seed_extended_traffic(&state.traffic);
    let app = router(state.clone());

    let (st, _, b) = send(
        &app,
        post_json("/api/traffic/replay", json!({"id": orig_id, "via": "browser", "url": "http://ok-fetch.test/api"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
    let v: Value = serde_json::from_str(&String::from_utf8_lossy(&b)).unwrap();
    let new_id = v["entry_id"].as_u64().unwrap();
    assert_ne!(new_id, orig_id);
    assert_eq!(v["replayed_from"], orig_id);
    assert_eq!(v["response"]["status"], 200);
    assert_eq!(v["response"]["body_encoding"], "text");
    assert!(v["response"]["body"].as_str().unwrap().contains("browser-fetch"), "{}", v);

    let d: Value = serde_json::from_str(&String::from_utf8_lossy(
        &send(&app, get(&format!("/api/traffic/{new_id}"))).await.2,
    ))
    .unwrap();
    assert_eq!(d["source"], "repeater");
    assert_eq!(d["replayed_from"], orig_id);

    // In-page fetch rejection -> 502.
    let (st, _, b) = send(
        &app,
        post_json("/api/traffic/replay", json!({"via": "browser", "url": "http://fail-fetch.test/broken"})),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_GATEWAY, "{}", String::from_utf8_lossy(&b));

    for inst in state.browser_pool.all_instances() {
        inst.manager.stop().await;
    }
}

#[tokio::test]
async fn traffic_ws_notifications_via_manager_and_jsonl_web_state_injection() {
    let dir = TempDir::new("ws-and-persist");
    let path = dir.path().join("traffic-store").join("traffic.jsonl");
    let store = Arc::new(
        TrafficStore::new(TrafficConfig { enabled: true, max_entries: 100, max_body_bytes: 262_144, ..TrafficConfig::default() })
            .with_persist_path(&path),
    );

    let fake = FakeSidecar::new("ws-notif-fake");
    let pool = pool_from_cfg(&fake.config(), store.clone(), dir.path());
    let inst = pool.get_or_create(Some("ws-sess"), None);

    // Navigate then trigger ws frames via fake action (sent as non-public action through manager).
    inst.manager
        .request("act", json!({"action": "ws_emit"}), None)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;

    let app = router(Arc::new(
        WebState::new(
            base_config(&dir),
            Arc::new(ScriptedProvider::new(Vec::new())),
            Arc::new(ToolRegistry::new()),
            Arc::new(McpManager::empty()),
            None,
        )
        .with_browser_pool(pool.clone()),
    ));
    let (_, _, wb) = send(&app, get("/api/traffic?session_id=ws-sess")).await;
    let wv: Value = serde_json::from_str(&String::from_utf8_lossy(&wb)).unwrap();
    let entries = wv["entries"].as_array().unwrap();
    let ws_summary = entries.iter().find(|e| e["method"] == "WS").expect("WS summary from sidecar notification present");
    assert_eq!(ws_summary["resource_type"], "WebSocket");
    assert_eq!(ws_summary["session_id"], "ws-sess");
    assert_eq!(ws_summary["instance_key"], "ws-sess");

    inst.manager.stop().await;
    drop(pool);
    drop(app);
    drop(store);

    // Reopen store from same JSONL file -> entries persisted across restart.
    let reopened = TrafficStore::new(TrafficConfig { enabled: true, max_entries: 100, max_body_bytes: 262_144, ..TrafficConfig::default() })
        .with_persist_path(&path);
    let entries = reopened.query(&TrafficFilter { limit: 100, ..Default::default() });
    let ws_restored = entries.iter().find(|e| e.method == "WS").expect("WS entry restored from JSONL");
    let d = reopened.get(ws_restored.id).unwrap();
    assert_eq!(d.frames.len(), 2, "WS frames persisted and restored");
    assert_eq!(ws_restored.session_id.as_deref(), Some("ws-sess"));
    assert!(reopened.get(1).is_some());
}

#[tokio::test]
async fn browser_pool_and_view_action_attribute_traffic_to_project() {
    let dir = TempDir::new("browser-project-tag");
    let fake = FakeSidecar::new("browser-project-fake");
    let state = make_pool_state(
        &dir,
        Some(&fake.config()),
        BrowserPolicyConfig { block_private: false, ..Default::default() },
        Arc::new(TrafficStore::new(TrafficConfig::default())),
    );
    let app = router(state.clone());
    std::fs::create_dir_all(&state.session_dir).unwrap();
    std::fs::write(state.session_dir.join("proj-sess.jsonl"), "").unwrap();
    let (st, _, pbody) = send(&app, post_json("/api/projects", json!({"name": "Proj 1"}))).await;
    assert_eq!(st, StatusCode::OK, "{}", String::from_utf8_lossy(&pbody));
    let proj_id = serde_json::from_slice::<Value>(&pbody).unwrap()["project"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    // Explicit project via the view action creates/retags the instance.
    let (st, _, _) = send(
        &app,
        post_json(
            "/api/browser/view/action",
            json!({"action": "navigate", "session_id": "proj-sess", "url": "https://proj.test/", "project_id": proj_id}),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let inst = state.browser_pool.find(Some("proj-sess"), None).unwrap();
    assert_eq!(inst.manager.project_id().as_deref(), Some(proj_id.as_str()));

    // Sidecar traffic notifications for this instance inherit the project.
    state.traffic.handle_notification_for_project(
        &json!({"key": "p1", "phase": "request", "request": {"method": "GET", "url": "https://proj.test/x", "timestamp_ms": 1}}),
        inst.session_id.as_deref(),
        Some(&inst.key),
        inst.manager.project_id().as_deref(),
    );
    let rows = state.traffic.query(&TrafficFilter { project_id: Some(proj_id.clone()), ..Default::default() });
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].project_id.as_deref(), Some(proj_id.as_str()));

    // Status exposes the instance project id.
    let (_, _, body) = send(&app, get("/api/browser/status")).await;
    let v: Value = serde_json::from_slice(&body).unwrap();
    let inst_row = v["instances"].as_array().unwrap().iter().find(|i| i["key"] == inst.key.as_str()).unwrap();
    assert_eq!(inst_row["project_id"], proj_id.as_str());

    inst.manager.stop().await;
}
