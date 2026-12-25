//! Tests for tab-level multi-agent isolation: `caller_id` propagation, `owner` / `tab_handle`
//! / `state_version` sidecar params, `max_tabs` / `max_instances` limits, traffic `owner`/`tab_id`
//! fields + filter + JSONL legacy compatibility, and `instances[].tabs` in browser status.

use crate::agents::SubagentOptions;
use crate::agents::testing::{ScriptedProvider, end_turn_reply, tool_use_reply};
use crate::browser::fake::FakeSidecar;
use crate::browser::{BrowserManagerConfig, BrowserPool};
use crate::config::Config;
use crate::core::run_agent_loop;
use crate::mcp::McpManager;
use crate::providers::LlmProvider;
use crate::tools::{BrowserTool, Tool, ToolContext, ToolRegistry};
use crate::traffic::{TrafficConfig, TrafficFilter, TrafficStore};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

fn temp_dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("oxsy-tab-test-{tag}-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn tool_ctx(dir: &PathBuf, session_id: Option<&str>, caller_id: Option<&str>) -> ToolContext {
    ToolContext {
        project_id: None,
        cwd: dir.clone(),
        bash_timeout_ms: 5_000,
        max_result_size_chars: 30_000,
        tool_output_dir: dir.join("tool-output"),
        parent_agent: None,
        parent_tool_use_id: None,
        subagent_event_tx: None,
        skills: None,
        tasks: None,
        tools: None,
        session_id: session_id.map(str::to_string),
        caller_id: caller_id.map(str::to_string),
        traffic: None,
    }
}

fn read_jsonl(path: &std::path::Path) -> Vec<Value> {
    std::fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

#[test]
fn caller_id_propagation_main_and_derived_subagents() {
    let dir = temp_dir("caller-prop");
    let cfg = Config {
        cwd: dir.clone(),
        session_dir: Some(dir.join("sessions")),
        ..Config::default()
    };
    let provider = Arc::new(ScriptedProvider::new(Vec::new())) as Arc<dyn LlmProvider>;
    let parent = crate::core::AgentContext::from_config(
        &cfg,
        provider,
        Arc::new(ToolRegistry::new()),
    )
    .with_session_id("sess-root");

    assert_eq!(parent.caller_id, "main");
    assert_eq!(parent.tool_ctx.caller_id.as_deref(), Some("main"));
    assert_eq!(parent.execution_env().tool_ctx.caller_id.as_deref(), Some("main"));

    let agents = crate::agents::AgentRegistry::with_user_dir(&dir, None);
    let snap = crate::agents::ParentAgentState::from_context(&parent);
    let def = agents.get(crate::agents::GENERAL_PURPOSE_AGENT).unwrap().clone();

    let c1 = crate::agents::derive_child_context(&snap, &def, "t1", "agent-alpha");
    let c2 = crate::agents::derive_child_context(&snap, &def, "t2", "agent-beta");
    let c3 = crate::agents::derive_child_context_for_run(
        &snap,
        &def,
        "t3",
        "agent-fork",
        None,
        None,
        crate::agents::SubagentContextMode::Fork,
        None,
    );

    assert_eq!(c1.caller_id, "agent-alpha");
    assert_eq!(c2.caller_id, "agent-beta");
    assert_eq!(c3.caller_id, "agent-fork");
    assert_ne!(c1.caller_id, c2.caller_id);
    assert_ne!(c1.caller_id, parent.caller_id);

    for (c, expected) in [(&c1, "agent-alpha"), (&c2, "agent-beta"), (&c3, "agent-fork")] {
        assert_eq!(c.tool_ctx.caller_id.as_deref(), Some(expected));
        assert_eq!(c.execution_env().tool_ctx.caller_id.as_deref(), Some(expected));
        assert_eq!(
            c.tool_ctx.session_id.as_deref(),
            parent.tool_ctx.session_id.as_deref(),
            "subagents share root session pool key"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn browser_tool_owner_tab_handle_state_version_and_screenshot_owner_params() {
    let fake = FakeSidecar::new("owner-params");
    let mut bcfg = fake.config();
    bcfg.max_tabs = 7; // custom max_tabs -> verify start receives it
    let traffic = Arc::new(TrafficStore::new(TrafficConfig::default()));
    let root = temp_dir("owner-pool");
    let pool = Arc::new(BrowserPool::new(
        bcfg,
        traffic.clone(),
        root.join("profiles"),
        root.join("screenshots"),
    ));
    let tool = BrowserTool::with_pool(pool.clone());

    let ctx_main = tool_ctx(&root, Some("shared-session"), Some("main"));
    let ctx_sub = tool_ctx(&root, Some("shared-session"), Some("sub-alpha"));

    let r_a = tool
        .call(json!({"action": "navigate", "url": "http://owner-a.test/page"}), &ctx_main)
        .await
        .unwrap();
    assert!(!r_a.is_error, "{}", r_a.content);
    let r_b = tool
        .call(json!({"action": "navigate", "url": "http://owner-b.test/page"}), &ctx_sub)
        .await
        .unwrap();
    assert!(!r_b.is_error, "{}", r_b.content);

    // Same session -> ONE shared pool instance / Chrome; two distinct tabs (`tab_id` differ).
    assert_eq!(pool.len(), 1, "same session shares one Chrome instance");
    let tab_id_a = r_a.content.lines().find(|l| l.starts_with("tab_id: ")).unwrap().to_string();
    let tab_id_b = r_b.content.lines().find(|l| l.starts_with("tab_id: ")).unwrap().to_string();
    assert_ne!(tab_id_a, tab_id_b, "each owner gets its own tab: {tab_id_a} vs {tab_id_b}");
    assert!(r_a.content.contains("state_version:"));

    // Owner A get_state still sees A's page (not B's page) and owner is forwarded on `state`.
    let ga = tool.call(json!({"action": "get_state"}), &ctx_main).await.unwrap();
    assert!(ga.content.contains("url: http://owner-a.test/page"), "{}", ga.content);
    let gb = tool.call(json!({"action": "get_state"}), &ctx_sub).await.unwrap();
    assert!(gb.content.contains("url: http://owner-b.test/page"), "{}", gb.content);

    // Explicit shared tab_handle: two different owners passing same tab_handle get same tab_id.
    let r_h1 = tool
        .call(json!({"action": "navigate", "url": "http://shared-handle.test/1", "tab_handle": "h-relay"}), &ctx_main)
        .await
        .unwrap();
    let r_h2 = tool
        .call(json!({"action": "get_state", "tab_handle": "h-relay"}), &ctx_sub)
        .await
        .unwrap();
    assert!(r_h2.content.contains("url: http://shared-handle.test/1"), "tab_handle shares tab across owners: {}", r_h2.content);
    let tid_h1 = r_h1.content.lines().find(|l| l.starts_with("tab_id: ")).unwrap();
    let tid_h2 = r_h2.content.lines().find(|l| l.starts_with("tab_id: ")).unwrap();
    assert_eq!(tid_h1, tid_h2);

    // include_screenshot supplementary screenshot RPC carries same owner + tab_handle.
    let shot_res = tool
        .call(
            json!({
                "action": "click", "index": 0,
                "tab_handle": "h-relay",
                "include_screenshot": true,
            }),
            &ctx_sub,
        )
        .await
        .unwrap();
    assert!(!shot_res.is_error, "{}", shot_res.content);
    assert_eq!(shot_res.images.len(), 1);

    // Read rpc_log from the instance's screenshot_dir.
    let inst = pool.find(Some("shared-session"), None).unwrap();
    let log_path = inst.manager.screenshot_dir().join("rpc_log.jsonl");
    let logs = read_jsonl(&log_path);

    let act_entries: Vec<&Value> = logs.iter().filter(|e| e["method"] == "act").collect();
    assert!(!act_entries.is_empty());
    for e in &act_entries {
        assert!(e["params"]["owner"].is_string(), "every act carries owner: {e}");
    }
    let state_entries: Vec<&Value> = logs.iter().filter(|e| e["method"] == "state").collect();
    assert!(!state_entries.is_empty());
    for e in &state_entries {
        assert!(e["params"]["owner"].is_string(), "state carries owner: {e}");
    }

    // Find navigate for sub-alpha without tab_handle and check exact params.
    let nav_b = act_entries
        .iter()
        .find(|e| e["params"]["url"] == "http://owner-b.test/page")
        .unwrap();
    assert_eq!(nav_b["params"]["owner"], "sub-alpha");
    assert!(nav_b["params"].get("tab_handle").is_none());

    // h-relay get_state params include both owner and tab_handle.
    let h_state = state_entries
        .iter()
        .find(|e| e["params"]["tab_handle"] == "h-relay")
        .unwrap();
    assert_eq!(h_state["params"]["owner"], "sub-alpha");

    // Last screenshot RPC corresponds to our supplementary screenshot with owner sub-alpha + tab_handle h-relay.
    let shot_entries: Vec<&Value> = act_entries
        .iter()
        .copied()
        .filter(|e| e["params"]["action"] == "screenshot")
        .collect();
    assert!(!shot_entries.is_empty(), "supplementary screenshot RPC recorded");
    let last_shot = shot_entries.last().unwrap();
    assert_eq!(last_shot["params"]["owner"], "sub-alpha");
    assert_eq!(last_shot["params"]["tab_handle"], "h-relay");

    // start params include max_tabs=7.
    let start_params: Value = serde_json::from_str(
        &std::fs::read_to_string(inst.manager.screenshot_dir().join("start_params.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(start_params["max_tabs"], 7);

    // state_version pass-through: current version works, stale version returns `stale state` error.
    let cur_state = tool.call(json!({"action": "get_state"}), &ctx_main).await.unwrap();
    let sv_line = cur_state.content.lines().find(|l| l.starts_with("state_version: ")).unwrap();
    let sv: u64 = sv_line.trim_start_matches("state_version: ").trim().parse().unwrap();
    let ok_sv = tool
        .call(json!({"action": "click", "index": 1, "state_version": sv}), &ctx_main)
        .await
        .unwrap();
    assert!(!ok_sv.is_error, "matching state_version should succeed: {}", ok_sv.content);

    let stale = tool
        .call(json!({"action": "click", "index": 1, "state_version": sv + 1000}), &ctx_main)
        .await
        .unwrap();
    assert!(stale.is_error, "stale state_version should error: {}", stale.content);
    assert!(stale.content.contains("stale state"), "{}", stale.content);

    // Traffic notifications from fake sidecar carried params.owner and params.tab_id into TrafficStore.
    tokio::time::sleep(Duration::from_millis(100)).await;
    let tr = traffic.query(&TrafficFilter { limit: 100, ..Default::default() });
    let ta = tr.iter().find(|e| e.url == "http://owner-a.test/page").expect("owner A traffic");
    assert_eq!(ta.owner.as_deref(), Some("main"));
    assert!(ta.tab_id.is_some(), "tab_id recorded from traffic notification");
    let tb = tr.iter().find(|e| e.url == "http://owner-b.test/page").expect("owner B traffic");
    assert_eq!(tb.owner.as_deref(), Some("sub-alpha"));
    assert_ne!(ta.tab_id, tb.tab_id, "different owners' traffic carry different tab_ids");

    inst.manager.stop().await;
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn default_owner_is_default_when_tool_context_caller_none() {
    let fake = FakeSidecar::new("default-owner");
    let manager = fake.manager();
    let tool = BrowserTool::with_manager(manager.clone());
    let dir = temp_dir("default-owner");
    let ctx = tool_ctx(&dir, None, None);
    let r = tool.call(json!({"action": "get_state"}), &ctx).await.unwrap();
    assert!(!r.is_error);
    let logs = read_jsonl(&manager.screenshot_dir().join("rpc_log.jsonl"));
    let st = logs.iter().find(|e| e["method"] == "state").unwrap();
    assert_eq!(st["params"]["owner"], "default");
    manager.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn browser_status_instances_tabs_field_from_cached_bindings() {
    let fake = FakeSidecar::new("status-tabs");
    let traffic = Arc::new(TrafficStore::new(TrafficConfig::default()));
    let root = temp_dir("status-tabs");
    let pool = Arc::new(BrowserPool::new(
        fake.config(),
        traffic,
        root.join("profiles"),
        root.join("screenshots"),
    ));
    let inst = pool.get_or_create(Some("s-tabs"), None);

    // Two different owners navigate on this instance.
    let cfg = Config {
        cwd: root.clone(),
        session_dir: Some(root.join("sessions")),
        browser_block_private: false,
        traffic_persist: false,
        ..Config::default()
    };
    // Use WebState with tool registry binding so browser tool resolves to this pool:
    let mut reg = crate::tools::ToolRegistry::new();
    reg.register(Arc::new(BrowserTool::with_pool(pool.clone())));
    let tools_arc = Arc::new(reg);
    let state = Arc::new(
        crate::web::WebState::new(
            cfg,
            Arc::new(ScriptedProvider::new(Vec::new())),
            tools_arc,
            Arc::new(McpManager::empty()),
            None,
        )
        .with_browser_pool(pool.clone()),
    );

    let c1 = tool_ctx(&root, Some("s-tabs"), Some("main"));
    let c2 = tool_ctx(&root, Some("s-tabs"), Some("sub-worker-1"));
    let t = BrowserTool::with_pool(pool.clone());
    t.call(json!({"action": "navigate", "url": "http://main-tab.test/"}), &c1).await.unwrap();
    t.call(json!({"action": "navigate", "url": "http://sub-tab.test/"}), &c2).await.unwrap();

    let app = crate::web::router(state.clone());
    let res = tower::ServiceExt::oneshot(
        app,
        axum::http::Request::builder().uri("/api/browser/status").body(axum::body::Body::empty()).unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(res.status(), axum::http::StatusCode::OK);
    let body = http_body_util::BodyExt::collect(res.into_body()).await.unwrap().to_bytes();
    let v: Value = serde_json::from_slice(&body).unwrap();
    let insts = v["instances"].as_array().unwrap();
    assert_eq!(insts.len(), 1);
    let entry = &insts[0];
    for k in ["session_id", "browser_session", "key", "url", "title", "cdp_url", "running", "control_mode", "idle_ms", "tabs"] {
        assert!(entry.get(k).is_some(), "instance entry missing `{k}`: {entry}");
    }
    let tabs = entry["tabs"].as_array().unwrap();
    assert!(tabs.len() >= 2, "bindings cached snapshot has tabs for both owners: {tabs:?}");
    for tb in tabs {
        for k in ["target_id", "owner", "url", "title"] {
            assert!(tb.get(k).is_some(), "tab entry missing {k}: {tb}");
        }
    }
    let owners: Vec<&str> = tabs.iter().filter_map(|t| t["owner"].as_str()).collect();
    assert!(owners.contains(&"main") && owners.contains(&"sub-worker-1"), "owners present: {owners:?}");

    inst.manager.stop().await;
    // After stop, running=false -> tabs is [].
    let app2 = crate::web::router(state.clone());
    let res2 = tower::ServiceExt::oneshot(
        app2,
        axum::http::Request::builder().uri("/api/browser/status").body(axum::body::Body::empty()).unwrap(),
    )
    .await
    .unwrap();
    let b2 = http_body_util::BodyExt::collect(res2.into_body()).await.unwrap().to_bytes();
    let v2: Value = serde_json::from_str(&String::from_utf8_lossy(&b2)).unwrap();
    assert_eq!(v2["instances"][0]["tabs"], json!([]));

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn traffic_owner_tab_id_serialization_filter_and_jsonl_legacy_compat() {
    let dir = temp_dir("traffic-owner");
    let path = dir.join("traffic.jsonl");
    let store = TrafficStore::new(TrafficConfig { enabled: true, max_entries: 50, max_body_bytes: 10_000, ..TrafficConfig::default() })
        .with_persist_path(&path);

    // Tagged request/response with owner & tab_id.
    store.handle_notification(&json!({
        "key": "o1", "phase": "request", "owner": "main", "tab_id": "t-main",
        "request": {"method": "GET", "url": "http://a.test/1", "headers": {}, "timestamp_ms": 10}
    }));
    store.handle_notification(&json!({
        "key": "o2", "phase": "request", "owner": "sub-1", "tab_id": "t-sub",
        "request": {"method": "GET", "url": "http://a.test/2", "headers": {}, "timestamp_ms": 20}
    }));
    store.handle_notification(&json!({
        "key": "o3", "phase": "request",
        "request": {"method": "GET", "url": "http://a.test/3", "headers": {}, "timestamp_ms": 30}
    }));
    // WS with owner/tab_id.
    store.handle_ws_notification(
        &json!({"socket_key":"w1","url":"wss://ws.test/","direction":"sent","opcode":1,"data":"hi","timestamp_ms":40,"owner":"sub-1","tab_id":"t-sub"}),
        Some("sess-ws"), Some("sess-ws"),
    );
    // Repeater entry -> also has keys present (null).
    store.record_replay(
        "GET", "http://rep.test/",
        crate::traffic::build_body_for_limit(BTreeMap::new(), None, crate::traffic::BodyEncoding::Text, false, false, false, 1000),
        crate::traffic::build_body_for_limit(BTreeMap::new(), Some("ok".into()), crate::traffic::BodyEncoding::Text, false, false, false, 1000),
        2,
        200, "OK".into(), Some("text/plain".into()), 5.0, Some(1), None, None, None,
    );

    // Summary serialization always includes owner & tab_id keys.
    let summaries = store.query(&TrafficFilter { limit: 100, ..Default::default() });
    assert_eq!(summaries.len(), 5);
    for s in &summaries {
        let v = serde_json::to_value(s).unwrap();
        assert!(v.get("owner").is_some(), "summary must serialize owner key: {v}");
        assert!(v.get("tab_id").is_some(), "summary must serialize tab_id key: {v}");
    }
    let legacy_summary = summaries.iter().find(|s| s.key == "o3").unwrap();
    assert_eq!(serde_json::to_value(legacy_summary).unwrap()["owner"], Value::Null);

    // Exact owner filter.
    let only_main = store.query(&TrafficFilter { owner: Some("main".into()), ..Default::default() });
    assert_eq!(only_main.len(), 1);
    assert_eq!(only_main[0].owner.as_deref(), Some("main"));
    let partial = store.query(&TrafficFilter { owner: Some("mai".into()), ..Default::default() });
    assert!(partial.is_empty(), "owner filter is exact, not substring");
    let case = store.query(&TrafficFilter { owner: Some("MAIN".into()), ..Default::default() });
    assert!(case.is_empty(), "owner filter is case-sensitive exact");

    // Detail has owner & tab_id keys.
    let d = store.get(1).unwrap();
    let dj = serde_json::to_value(&d).unwrap();
    assert_eq!(dj["owner"], "main");
    assert_eq!(dj["tab_id"], "t-main");

    // WS entry carries owner/tab_id.
    let ws = summaries.iter().find(|s| s.method == "WS").unwrap();
    assert_eq!(ws.owner.as_deref(), Some("sub-1"));
    assert_eq!(ws.tab_id.as_deref(), Some("t-sub"));

    // Repeater entry also has fields serialized as null (not omitted).
    let rep = summaries.iter().find(|s| s.source == "repeater").unwrap();
    let rj = serde_json::to_value(rep).unwrap();
    assert_eq!(rj["owner"], Value::Null);
    assert_eq!(rj["tab_id"], Value::Null);

    // Reopen from JSONL -> owner/tab_id persisted and restored.
    let reopened = TrafficStore::new(TrafficConfig::default()).with_persist_path(&path);
    assert_eq!(reopened.get(1).unwrap().owner.as_deref(), Some("main"));
    assert_eq!(reopened.get(1).unwrap().tab_id.as_deref(), Some("t-main"));
    assert_eq!(reopened.get(2).unwrap().owner.as_deref(), Some("sub-1"));

    // Legacy JSONL lines without owner/tab_id (and even without session_id/instance_key/source) load cleanly.
    let legacy_path = dir.join("legacy.jsonl");
    let legacy_line = json!({
        "id": 42, "key": "old-key", "time": 12345, "method": "GET", "url": "http://legacy.test/x",
        "host": "legacy.test", "path": "/x", "status": 200, "status_text": "OK", "mime": "text/plain",
        "size": 2, "duration_ms": 1.0, "ttfb_ms": 0.5, "resource_type": "Document", "state": "complete",
        "request": {"headers": {}, "body": null, "body_encoding": "text", "body_truncated": false},
        "response": null, "error": null
    });
    std::fs::write(&legacy_path, format!("{legacy_line}\n")).unwrap();
    let legacy_store = TrafficStore::new(TrafficConfig::default()).with_persist_path(&legacy_path);
    let ls = legacy_store.query(&TrafficFilter::default());
    assert_eq!(ls.len(), 1);
    assert_eq!(ls[0].id, 42);
    assert_eq!(ls[0].owner, None);
    assert_eq!(ls[0].tab_id, None);
    assert_eq!(ls[0].source, "browser", "legacy default source is browser");
    let lv = serde_json::to_value(&ls[0]).unwrap();
    assert_eq!(lv["owner"], Value::Null);
    assert_eq!(lv["tab_id"], Value::Null);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn owner_filter_via_http_and_traffic_query_tool() {
    let dir = temp_dir("owner-http");
    let store = Arc::new(TrafficStore::new(TrafficConfig::default()));
    for (i, owner) in ["main", "sub-a", "sub-a", "sub-b"].into_iter().enumerate() {
        store.handle_notification(&json!({
            "key": format!("k-{i}-{owner}"), "phase": "request", "owner": owner, "tab_id": format!("t-{owner}"),
            "request": {"method": "GET", "url": format!("http://h.test/{i}"), "headers": {}, "timestamp_ms": 100}
        }));
    }
    // Use a pool sharing this store so traffic_query tool and WebState see the same store.
    let root = dir.clone();
    let base = BrowserManagerConfig { screenshot_dir: root.join("shots"), ..Default::default() };
    let pool = Arc::new(BrowserPool::new(base, store.clone(), root.join("p"), root.join("shots")));
    let cfg = Config {
        cwd: root.clone(), session_dir: Some(root.join("sessions")), traffic_persist: false, ..Config::default()
    };
    let state = Arc::new(
        crate::web::WebState::new(
            cfg, Arc::new(ScriptedProvider::new(Vec::new())), Arc::new(ToolRegistry::new()), Arc::new(McpManager::empty()), None,
        )
        .with_browser_pool(pool.clone()),
    );
    let app = crate::web::router(state);

    for (q, expected) in [
        ("owner=main", 1usize),
        ("owner=sub-a", 2),
        ("owner=sub-b", 1),
        ("owner=nonexistent", 0),
    ] {
        let res = tower::ServiceExt::oneshot(
            app.clone(),
            axum::http::Request::builder().uri(format!("/api/traffic?{q}")).body(axum::body::Body::empty()).unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(res.status(), axum::http::StatusCode::OK);
        let b = http_body_util::BodyExt::collect(res.into_body()).await.unwrap().to_bytes();
        let v: Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(v["entries"].as_array().unwrap().len(), expected, "{q}: {v}");
    }

    // traffic_query tool with owner filter.
    let tq = crate::tools::TrafficQueryTool::with_pool(pool);
    let ctx = tool_ctx(&root, None, Some("main"));
    let r = tq.call(json!({"owner": "sub-a"}), &ctx).await.unwrap();
    assert!(!r.is_error, "{}", r.content);
    assert!(r.content.contains("Found 2"), "{}", r.content);
    assert!(r.content.contains("\"owner\":\"sub-a\""), "compact summary includes owner: {}", r.content);
    assert!(!r.content.contains("\"owner\":\"main\""));

    // Combined owner + session_id/method/status numeric checks.
    let res = tower::ServiceExt::oneshot(
        app.clone(),
        axum::http::Request::builder().uri("/api/traffic?owner=sub-a&status=200").body(axum::body::Body::empty()).unwrap(),
    ).await.unwrap();
    // status 200 didn't complete -> 0 entries (filter combines); status invalid -> 400
    let b = http_body_util::BodyExt::collect(res.into_body()).await.unwrap().to_bytes();
    let v: Value = serde_json::from_slice(&b).unwrap();
    assert_eq!(v["entries"].as_array().unwrap().len(), 0);
    let bad = tower::ServiceExt::oneshot(
        app,
        axum::http::Request::builder().uri("/api/traffic?owner=sub-a&status=abc").body(axum::body::Body::empty()).unwrap(),
    ).await.unwrap();
    assert_eq!(bad.status(), axum::http::StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn pool_max_instances_limit_and_pre_sweep_and_tool_error() {
    let fake = FakeSidecar::new("max-inst");
    let root = temp_dir("max-inst");
    let mut bcfg = fake.config();
    bcfg.pool_max_instances = 2;
    bcfg.pool_idle_timeout_ms = 600_000;
    let traffic = Arc::new(TrafficStore::new(TrafficConfig::default()));
    let pool = Arc::new(BrowserPool::new(bcfg, traffic, root.join("p"), root.join("s")));

    assert!(pool.get_or_create_checked(Some("s1"), None).await.is_ok());
    assert!(pool.get_or_create_checked(Some("s2"), None).await.is_ok());
    // Existing key is always returned even at capacity.
    assert!(pool.get_or_create_checked(Some("s1"), None).await.is_ok());
    assert_eq!(pool.len(), 2);

    // 3rd distinct key rejected with exact clear error.
    let err = pool.get_or_create_checked(Some("s3"), None).await.unwrap_err();
    assert!(err.contains("max browser instances reached, close idle instances first"), "{err}");
    assert_eq!(pool.len(), 2);

    // browser tool returns clean error result (never panics).
    let tool = BrowserTool::with_pool(pool.clone());
    let ctx = tool_ctx(&root, Some("s4"), Some("main"));
    let r = tool.call(json!({"action": "get_state"}), &ctx).await.unwrap();
    assert!(r.is_error && r.content.contains("max browser instances reached"), "{}", r.content);

    // Also HTTP takeover on new session returns 409 with message.
    let cfg = Config {
        cwd: root.clone(), session_dir: Some(root.join("sessions")), traffic_persist: false, ..Config::default()
    };
    let state = Arc::new(
        crate::web::WebState::new(
            cfg, Arc::new(ScriptedProvider::new(Vec::new())), Arc::new(ToolRegistry::new()), Arc::new(McpManager::empty()), None,
        )
        .with_browser_pool(pool.clone()),
    );
    // Browser HTTP endpoints require the referenced chat session to exist.
    std::fs::create_dir_all(root.join("sessions")).unwrap();
    std::fs::write(root.join("sessions").join("s9.jsonl"), "").unwrap();
    let app = crate::web::router(state);
    let req = axum::http::Request::builder()
        .method("POST").uri("/api/browser/takeover")
        .header("content-type", "application/json")
        .body(axum::body::Body::from(json!({"session_id": "s9", "mode": "agent"}).to_string())).unwrap();
    let res = tower::ServiceExt::oneshot(app, req).await.unwrap();
    assert_eq!(res.status(), axum::http::StatusCode::CONFLICT);
    let b = http_body_util::BodyExt::collect(res.into_body()).await.unwrap().to_bytes();
    assert!(String::from_utf8_lossy(&b).contains("max browser instances reached"));

    // Pre-sweep case: short idle timeout -> expired idle instances swept on demand before limit refusal.
    let root2 = temp_dir("max-inst-sweep");
    let mut bcfg2 = fake.config();
    bcfg2.pool_max_instances = 2;
    bcfg2.pool_idle_timeout_ms = 50;
    let pool2 = Arc::new(BrowserPool::new(bcfg2, Arc::new(TrafficStore::new(TrafficConfig::default())), root2.join("p"), root2.join("s")));
    pool2.get_or_create_checked(Some("a1"), None).await.unwrap();
    pool2.get_or_create_checked(Some("a2"), None).await.unwrap();
    tokio::time::sleep(Duration::from_millis(90)).await;
    // a1/a2 have exceeded 50ms idle -> swept during pre-create sweep, so b1 fits!
    let b1 = pool2.get_or_create_checked(Some("b1"), None).await;
    assert!(b1.is_ok(), "expired idle instances should be swept to make room: {b1:?}");
    assert!(pool2.find(Some("b1"), None).is_some());

    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::remove_dir_all(&root2);
}

#[tokio::test]
async fn main_agent_and_sync_subagent_pass_distinct_owners_to_shared_chrome() {
    let fake = FakeSidecar::new("loop-owner");
    let root = temp_dir("loop-owner");
    let bcfg = fake.config();
    let traffic = Arc::new(TrafficStore::new(TrafficConfig::default()));
    let pool = Arc::new(BrowserPool::new(bcfg, traffic, root.join("p"), root.join("s")));

    let mut reg = ToolRegistry::new();
    reg.register(Arc::new(BrowserTool::with_pool(pool.clone())));
    let tools = Arc::new(reg);

    // Main agent run via run_agent_loop.
    let main_llm = Arc::new(ScriptedProvider::new(vec![
        tool_use_reply(&[("toolu_m1", "browser", json!({"action": "navigate", "url": "http://main-loop.test/"}))]),
        end_turn_reply("main done"),
    ])) as Arc<dyn LlmProvider>;
    let cfg = Config {
        cwd: root.clone(), session_dir: Some(root.join("sessions")), browser_block_private: false, traffic_persist: false, ..Config::default()
    };
    let mut main_ctx = crate::core::AgentContext::from_config(&cfg, main_llm, tools.clone()).with_session_id("sess-loop");
    main_ctx.session_dir = root.join("sessions");
    assert_eq!(main_ctx.caller_id, "main");
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    run_agent_loop(&mut main_ctx, tx).await.unwrap();
    drop(rx);

    // Sync subagent via run_subagent with an explicit agent_id -> caller_id = agent_id.
    let sub_llm = Arc::new(ScriptedProvider::new(vec![
        tool_use_reply(&[("toolu_s1", "browser", json!({"action": "navigate", "url": "http://sub-loop.test/"}))]),
        end_turn_reply("sub done"),
    ])) as Arc<dyn LlmProvider>;
    // ParentAgentState snapshots parent's llm — build parent snapshot from a context holding sub_llm.
    let sub_parent_ctx = crate::core::AgentContext::from_config(&cfg, sub_llm, tools.clone())
        .with_session_id("sess-loop");
    let snap = crate::agents::ParentAgentState::from_context(&sub_parent_ctx);
    let agents = crate::agents::AgentRegistry::with_user_dir(&root, None);
    let def = agents.get(crate::agents::GENERAL_PURPOSE_AGENT).unwrap().clone();
    let outcome = crate::agents::run_subagent(
        &snap,
        &def,
        "open your own page",
        SubagentOptions {
            agent_id: Some("subagent-sync-777".to_string()),
            transcript_dir: Some(root.join("transcripts")),
            ..SubagentOptions::default()
        },
    )
    .await
    .expect("sync subagent run ok");
    assert_eq!(outcome.agent_id, "subagent-sync-777");

    // Both main and subagent ran on the SAME pool instance (one sidecar process) with distinct `owner`.
    assert_eq!(pool.len(), 1, "main and subagent share session pool instance");
    let inst = pool.find(Some("sess-loop"), None).unwrap();
    let logs = read_jsonl(&inst.manager.screenshot_dir().join("rpc_log.jsonl"));
    let nav_owners: Vec<&str> = logs
        .iter()
        .filter(|e| e["method"] == "act" && e["params"]["action"] == "navigate")
        .filter_map(|e| e["params"]["owner"].as_str())
        .collect();
    assert!(nav_owners.contains(&"main"), "main agent nav tagged owner=main: {nav_owners:?}");
    assert!(nav_owners.contains(&"subagent-sync-777"), "subagent nav tagged owner=agent_id: {nav_owners:?}");

    inst.manager.stop().await;
    let _ = std::fs::remove_dir_all(&root);
}
