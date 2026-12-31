use super::client::{SidecarClient, SidecarLaunch};
use super::fake::FakeSidecar;
use super::*;
use serde_json::{Value, json};
use std::time::Duration;

#[tokio::test]
async fn pt1_pool_resolution_uses_session_project_and_errors_in_web() {
    let fake = FakeSidecar::new("pt1-pool");
    let dir = std::env::temp_dir().join(format!("oxsy-pt1-pool-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let traffic = Arc::new(crate::traffic::TrafficStore::new(Default::default()));
    let pool = Arc::new(BrowserPool::new(
        fake.config(),
        Arc::clone(&traffic),
        dir.join("profiles"),
        dir.join("shots"),
    ));
    let main_tools = Arc::new(ToolRegistry::new());
    bind_pool_to_tools(&main_tools, &pool);
    bind_pool_to_scope(&pool, Some("sess-shared"), Some("proj-shared"));

    // A subagent uses a different ToolRegistry and a different tool_output_dir; lookup by
    // session/project must still return the WebState's shared pool.
    let child_tools = Arc::new(ToolRegistry::new());
    let child_output = dir.join("subagent-tool-output");
    let resolved = resolve_pool_for_tool_scoped(
        None,
        Some(&child_tools),
        &dir,
        &child_output,
        Some("sess-shared"),
        Some("proj-shared"),
        true,
    )
    .unwrap();
    assert!(Arc::ptr_eq(&resolved, &pool));
    assert!(Arc::ptr_eq(&resolved.traffic_store(), &traffic));
    assert!(Arc::ptr_eq(&resolved.vuln_store(), &pool.vuln_store()));
    assert!(Arc::ptr_eq(&resolved.sitemap_store(), &pool.sitemap_store()));

    // Session-only and project-only lookups also work.
    let by_session = resolve_pool_for_tool_scoped(
        None,
        None,
        &dir,
        &child_output,
        Some("sess-shared"),
        None,
        true,
    )
    .unwrap();
    assert!(Arc::ptr_eq(&by_session, &pool));
    let by_project = resolve_pool_for_tool_scoped(
        None,
        None,
        &dir,
        &child_output,
        None,
        Some("proj-shared"),
        true,
    )
    .unwrap();
    assert!(Arc::ptr_eq(&by_project, &pool));

    // Web mode must error (and never create an isolated fallback pool) if unbound.
    let err = resolve_pool_for_tool_scoped(
        None,
        Some(&child_tools),
        &dir,
        &child_output,
        Some("sess-unbound"),
        Some("proj-unbound"),
        true,
    )
    .unwrap_err();
    assert!(err.to_string().contains("not bound"), "{err}");

    // Standalone/CLI mode keeps the fallback pool behavior.
    let cli = resolve_pool_for_tool_scoped(
        None,
        None,
        &dir,
        &child_output,
        Some("sess-cli"),
        None,
        false,
    )
    .unwrap();
    assert!(!Arc::ptr_eq(&cli, &pool));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn browser_dir_and_python_resolution_order() {
    let base = std::env::temp_dir().join(format!("oxsy-bdir-{}", uuid::Uuid::new_v4()));
    let repo = base.join("repo");
    let cwd = base.join("work");
    std::fs::create_dir_all(repo.join("web/out")).unwrap();
    std::fs::create_dir_all(&cwd).unwrap();

    // 1. Explicit override (absolute & relative).
    assert_eq!(
        resolve_browser_dir(Some(&repo), &cwd, None),
        repo
    );
    assert_eq!(
        resolve_browser_dir(Some(std::path::Path::new("custom-browser")), &cwd, None),
        cwd.join("custom-browser")
    );

    // 4. Fallback `<cwd>/browser` when nothing exists.
    assert_eq!(resolve_browser_dir(None, &cwd, None), cwd.join("browser"));

    // 3. When repo/browser does not exist yet -> falls back to cwd/browser.
    assert_eq!(
        resolve_browser_dir(None, &cwd, Some(&repo.join("web/out"))),
        cwd.join("browser")
    );
    // Web mode static_dir `<repo>/web/out` -> parent of `web` is `<repo>` -> `<repo>/browser`.
    std::fs::create_dir_all(repo.join("browser")).unwrap();
    assert_eq!(
        resolve_browser_dir(None, &cwd, Some(&repo.join("web/out"))),
        repo.join("browser")
    );

    // 2. `<cwd>/browser` wins over static_dir once it exists.
    std::fs::create_dir_all(cwd.join("browser")).unwrap();
    assert_eq!(
        resolve_browser_dir(None, &cwd, Some(&repo.join("web/out"))),
        cwd.join("browser")
    );

    // Python binary resolution.
    assert_eq!(
        resolve_python_bin(Some(std::path::Path::new("/usr/bin/python3")), &cwd),
        std::path::PathBuf::from("/usr/bin/python3")
    );
    assert_eq!(
        resolve_python_bin(None, &cwd),
        cwd.join(".venv").join("bin").join("python")
    );

    let _ = std::fs::remove_dir_all(&base);
}

#[tokio::test]
async fn sidecar_client_correlates_concurrent_requests_and_routes_notifications() {
    let fake = FakeSidecar::new("client-corr");
    let traffic = Arc::new(crate::traffic::TrafficStore::new(Default::default()));
    let traffic_cb = Arc::clone(&traffic);
    let notifications_seen = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let notif_count = Arc::clone(&notifications_seen);
    let exited = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let exited_flag = Arc::clone(&exited);

    let on_notification = Arc::new(move |method: &str, params: &Value| {
        if method == "traffic" {
            traffic_cb.handle_notification(params);
            notif_count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    });
    let on_exit = Arc::new(move |_reason: &str| {
        exited_flag.store(true, std::sync::atomic::Ordering::SeqCst);
    });

    let cfg = fake.config();
    let argv = cfg.launch_argv.clone().unwrap();
    let launch = SidecarLaunch {
        program: argv[0].clone().into(),
        args: argv[1..].to_vec(),
        cwd: Some(fake.path().to_path_buf()),
        extra_env: Vec::new(),
        python_path_prepend: None,
    };
    let client = SidecarClient::spawn(&launch, on_notification, on_exit).unwrap();

    let pong = client.request("ping", json!({}), Duration::from_secs(5)).await.unwrap();
    assert_eq!(pong["pong"], true);

    client
        .request("start", json!({"screenshot_dir": fake.path().join("shots"), "headless": true}), Duration::from_secs(5))
        .await
        .unwrap();

    // Fire concurrent requests with distinct markers; each response must match its own request id.
    let mut handles = Vec::new();
    for i in 0..8u64 {
        let c = client.clone();
        handles.push(tokio::spawn(async move {
            c.request("act", json!({"action": "click", "index": i}), Duration::from_secs(5)).await
        }));
    }
    for (i, h) in handles.into_iter().enumerate() {
        let res = h.await.unwrap().unwrap();
        assert_eq!(res["message"], format!("Clicked element {i}"), "response matched by id");
    }

    // Navigation triggers traffic notifications delivered to callback.
    client
        .request("act", json!({"action": "navigate", "url": "http://traffic.test/page"}), Duration::from_secs(5))
        .await
        .unwrap();
    assert_eq!(notifications_seen.load(std::sync::atomic::Ordering::SeqCst), 2);
    let stored = traffic.query(&crate::traffic::TrafficFilter::default());
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].url, "http://traffic.test/page");
    assert_eq!(stored[0].state, crate::traffic::TrafficState::Complete);

    assert!(exited.load(std::sync::atomic::Ordering::SeqCst) == false);
    client.kill("test done");
}

#[tokio::test]
async fn sidecar_client_stderr_flood_does_not_block_and_timeout_errors() {
    let fake = FakeSidecar::new("client-stderr");
    let on_notification = Arc::new(|_: &str, _: &Value| {});
    let on_exit = Arc::new(|_: &str| {});
    let cfg = fake.config();
    let argv = cfg.launch_argv.clone().unwrap();
    let launch = SidecarLaunch {
        program: argv[0].clone().into(),
        args: argv[1..].to_vec(),
        cwd: Some(fake.path().to_path_buf()),
        extra_env: Vec::new(),
        python_path_prepend: None,
    };
    let client = SidecarClient::spawn(&launch, on_notification, on_exit).unwrap();

    // 4000 lines * 201 bytes > 800 KB of stderr — pipe buffer is typically 64 KB, so this
    // only completes if stderr is continuously drained.
    let flood = tokio::time::timeout(
        Duration::from_secs(15),
        client.request("act", json!({"action": "stderr_flood"}), Duration::from_secs(10)),
    )
    .await
    .expect("stderr flood must not deadlock client")
    .unwrap();
    assert_eq!(flood["message"], "Flooded stderr ok");

    // Timeout test: sidecar sleeps forever; client must return Timeout and stop sidecar.
    client
        .request("start", json!({"screenshot_dir": fake.path().join("shots2")}), Duration::from_secs(5))
        .await
        .unwrap();
    let err = client
        .request("act", json!({"action": "navigate", "url": "hang://forever"}), Duration::from_millis(500))
        .await
        .unwrap_err();
    assert!(matches!(err, BrowserError::Timeout { .. }), "unexpected error: {err}");
    assert!(!client.is_alive(), "timed-out client marked not alive");
    client.kill("done");
}

#[tokio::test]
async fn manager_lazy_start_status_and_traffic_and_headless_cdp_options() {
    let fake = FakeSidecar::new("mgr-status");
    let mut cfg = fake.config();
    cfg.headless = false;
    cfg.cdp_url = Some("http://127.0.0.1:9333".to_string());
    cfg.profiles_root = Some(fake.path().join("profiles-root"));
    let manager = Arc::new(BrowserManager::new(cfg));

    // status() before any tool call must NOT start sidecar / Chrome.
    let s0 = manager.status();
    assert!(s0.available, "fake python is available");
    assert!(!s0.running);
    assert_eq!(s0.url, None);
    assert_eq!(s0.cdp_url, None);
    assert_eq!(s0.error, None);

    let r = manager
        .request("act", json!({"action": "navigate", "url": "http://example.test/"}), None)
        .await
        .unwrap();
    assert_eq!(r["url"], "http://example.test/");
    let s1 = manager.status();
    assert!(s1.running);
    assert_eq!(s1.cdp_url.as_deref(), Some("http://127.0.0.1:9333"), "cdp_url passed through start result");
    assert_eq!(s1.title.as_deref(), Some("Title of http://example.test/"));

    let start_params: Value = serde_json::from_str(
        &std::fs::read_to_string(manager.screenshot_dir().join("start_params.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(start_params["headless"], false);
    assert_eq!(start_params["cdp_url"], "http://127.0.0.1:9333");
    assert_eq!(start_params["capture_traffic"], true);
    assert!(start_params.get("user_data_dir").is_some());
    assert_eq!(
        start_params["profiles_root"],
        json!(fake.path().join("profiles-root").to_string_lossy()),
        "profiles_root is forwarded to the sidecar for legacy-profile marker backfill"
    );
    assert_eq!(start_params["window_size"], json!([1280, 800]));

    manager.shutdown().await;
    assert!(!manager.status().running);
}

#[tokio::test]
async fn manager_crash_auto_restarts_bounded_and_recovers_after_timeout() {
    let fake = FakeSidecar::new("mgr-crash");
    let manager = fake.manager();

    // Crash once -> manager restarts sidecar once in the same call and succeeds on retry.
    let res = manager
        .request("act", json!({"action": "navigate", "url": "crash://once"}), None)
        .await
        .expect("crash once should be recovered by one auto-restart");
    assert_eq!(res["url"], "crash://once");
    assert!(manager.status().running);

    // Always-crash on action -> bounded retry (fails cleanly without infinite restart loop).
    let err = manager
        .request("act", json!({"action": "navigate", "url": "crash://always"}), None)
        .await
        .unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("crash"), "error explains crash: {msg}");
    assert!(msg.contains("restarted"), "error mentions restart attempt: {msg}");
    assert!(!manager.status().running);

    // Next call cleanly restarts sidecar and works again.
    let ok = manager.request("state", json!({}), None).await.unwrap();
    assert_eq!(ok["url"], "about:blank");

    // Timeout on `act` -> Timeout error, hung sidecar stopped, next call restarts cleanly.
    let terr = manager
        .request(
            "act",
            json!({"action": "navigate", "url": "hang://forever"}),
            Some(Duration::from_millis(500)),
        )
        .await
        .unwrap_err();
    assert!(matches!(terr, BrowserError::Timeout { .. }), "got {terr}");
    assert!(!manager.status().running);

    let after_timeout = manager.request("state", json!({}), None).await.unwrap();
    assert_eq!(after_timeout["url"], "about:blank");
    assert!(manager.status().running);
    manager.shutdown().await;
}

#[tokio::test]
async fn manager_missing_python_module_error_has_setup_guidance_and_disabled_config() {
    // Real python binary exists on PATH, but module `oxsy_browser` is not importable from
    // an empty directory -> launch fails cleanly with uv sync hint, never panics.
    if FakeSidecar::python_bin() != "" && binary_on_path(&FakeSidecar::python_bin()) {
        let dir = std::env::temp_dir().join(format!("oxsy-empty-browser-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg = BrowserManagerConfig {
            enabled: true,
            cwd: dir.clone(),
            browser_dir: Some(dir.clone()),
            python_bin: Some(FakeSidecar::python_bin().into()),
            launch_argv: None,
            start_timeout: Duration::from_secs(10),
            screenshot_dir: dir.join("shots"),
            ..BrowserManagerConfig::default()
        };
        let manager = Arc::new(BrowserManager::new(cfg));
        assert!(manager.status().available, "python binary exists so binary check passes");
        let err = manager.request("state", json!({}), None).await.unwrap_err();
        assert!(err.to_string().contains("uv sync"), "{err}");
        assert!(!manager.status().running);
        let _ = std::fs::remove_dir_all(&dir);
    }

    // Disabled via config -> clean error, no spawn.
    let fake = FakeSidecar::new("mgr-disabled");
    let mut cfg = fake.config();
    cfg.enabled = false;
    let manager = Arc::new(BrowserManager::new(cfg));
    let err = manager.request("state", json!({}), None).await.unwrap_err();
    assert!(matches!(err, BrowserError::Unavailable(_)));
    assert!(!manager.status().running);
}

#[test]
fn subagent_tool_context_inherits_root_session_id_for_pool_sharing() {
    // Subagent contexts clone parent's `tool_ctx` and keep `session_id` so they share the
    // main session's pool instance by default (and differ across distinct sessions).
    let dir = std::env::temp_dir().join(format!("oxsy-subagent-sid-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut cfg = crate::config::Config { cwd: dir.clone(), ..Default::default() };
    cfg.session_dir = Some(dir.join("sessions"));
    let parent = crate::core::AgentContext::from_config(
        &cfg,
        std::sync::Arc::new(crate::agents::testing::ScriptedProvider::new(Vec::new())),
        std::sync::Arc::new(crate::tools::ToolRegistry::new()),
    )
    .with_session_id("web-session-42");
    assert_eq!(parent.tool_ctx.session_id.as_deref(), Some("web-session-42"));
    assert_eq!(parent.execution_env().tool_ctx.session_id.as_deref(), Some("web-session-42"));

    let agents = crate::agents::AgentRegistry::with_user_dir(&dir, None);
    let snap = crate::agents::ParentAgentState::from_context(&parent);
    let def = agents.get(crate::agents::EXPLORE_AGENT).unwrap().clone();
    let child = crate::agents::derive_child_context(&snap, &def, "inspect", "a-test1");
    assert_eq!(
        child.execution_env().tool_ctx.session_id.as_deref(),
        Some("web-session-42"),
        "subagent tool_ctx inherits main session_id for pool isolation"
    );
    let _ = std::fs::remove_dir_all(&dir);
}


#[tokio::test]
async fn manager_view_updates_status_and_tabs_without_bindings_rpc() {
    let fake = FakeSidecar::new("mgr-view");
    let manager = fake.manager();
    assert!(!manager.is_running());
    assert!(manager.tabs_snapshot().is_empty());

    let st = manager
        .request("view", json!({"action": "state"}), Some(Duration::from_secs(5)))
        .await
        .unwrap();
    assert_eq!(st["ok"], true);
    assert_eq!(st["running"], true);
    assert_eq!(st["url"], "about:blank");

    // `view` is allowed in human takeover mode and updates status + tabs snapshot.
    manager.takeover("human").await.unwrap();
    assert_eq!(manager.control_mode(), "human");
    let nav = manager
        .request(
            "view",
            json!({"action": "navigate", "url": "http://127.0.0.1:9/view-mgr"}),
            Some(Duration::from_secs(5)),
        )
        .await
        .unwrap();
    assert_eq!(nav["url"], "http://127.0.0.1:9/view-mgr");
    let s = manager.status();
    assert!(s.running);
    assert_eq!(s.url.as_deref(), Some("http://127.0.0.1:9/view-mgr"));
    let snap = manager.tabs_snapshot();
    assert!(!snap.is_empty(), "view must refresh tabs_snapshot");
    assert!(snap.iter().any(|t| t["target_id"].as_str().is_some_and(|x| !x.is_empty())
        && t["url"] == "http://127.0.0.1:9/view-mgr"));

    let log_path = manager.screenshot_dir().join("rpc_log.jsonl");
    let log = std::fs::read_to_string(&log_path).unwrap();
    let lines: Vec<Value> = log.lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    assert!(lines.iter().any(|l| l["method"] == "view"));
    assert!(
        !lines.iter().any(|l| l["method"] == "bindings"),
        "view requests must not issue extra bindings RPC"
    );

    manager.shutdown().await;
}

#[tokio::test]
async fn manager_view_timeout_keeps_browser_alive_and_sends_cancel() {
    let fake = FakeSidecar::new("mgr-view-timeout");
    let manager = fake.manager();
    manager.ensure_running().await.unwrap();

    let err = manager
        .request(
            "view",
            json!({"action": "state", "delay_ms": 700}),
            Some(Duration::from_millis(120)),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, BrowserError::Timeout { .. }), "got {err}");
    assert!(
        manager.is_running(),
        "ordinary view RPC timeout must not terminate the sidecar/Chrome"
    );
    assert_eq!(manager.in_flight_count(), 0);

    // Soft timeout issues a best-effort `cancel` RPC; the sidecar finishes its delayed reply
    // (dropped) and the next view call succeeds on the same process.
    let st = manager
        .request("view", json!({"action": "state"}), Some(Duration::from_secs(5)))
        .await
        .unwrap();
    assert_eq!(st["ok"], true);
    let log = std::fs::read_to_string(manager.screenshot_dir().join("rpc_log.jsonl"))
        .unwrap_or_default();
    assert!(
        log.lines().any(|l| {
            serde_json::from_str::<Value>(l)
                .map(|v| v["method"] == "cancel")
                .unwrap_or(false)
        }),
        "cancel RPC must be issued on view timeout: {log}"
    );
    manager.shutdown().await;
}

#[tokio::test]
async fn sidecar_client_soft_timeout_does_not_kill_view_sidecar() {
    let fake = FakeSidecar::new("client-soft-timeout");
    let on_notification = Arc::new(|_: &str, _: &Value| {});
    let on_exit = Arc::new(|_: &str| {});
    let cfg = fake.config();
    let argv = cfg.launch_argv.clone().unwrap();
    let launch = SidecarLaunch {
        program: argv[0].clone().into(),
        args: argv[1..].to_vec(),
        cwd: Some(fake.path().to_path_buf()),
        extra_env: Vec::new(),
        python_path_prepend: None,
    };
    let client = SidecarClient::spawn(&launch, on_notification, on_exit).unwrap();
    client
        .request("start", json!({"screenshot_dir": fake.path().join("shots")}), Duration::from_secs(5))
        .await
        .unwrap();
    let err = client
        .request(
            "view",
            json!({"action": "state", "delay_ms": 500}),
            Duration::from_millis(80),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, BrowserError::Timeout { .. }), "{err}");
    assert!(client.is_alive(), "view timeout must not kill the sidecar client");
    // Still responsive for later requests after the delayed response drains.
    let ok = client
        .request("ping", json!({}), Duration::from_secs(3))
        .await
        .unwrap();
    assert_eq!(ok["pong"], true);
    client.kill("done");
}

#[tokio::test]
async fn manager_takeover_human_refreshes_view_cache_best_effort() {
    let fake = FakeSidecar::new("mgr-takeover-view");
    let manager = fake.manager();

    manager.ensure_running().await.unwrap();
    assert!(manager.is_running());
    assert_eq!(manager.status().url, None, "start alone does not populate url");

    manager.takeover("human").await.unwrap();
    assert_eq!(manager.control_mode(), "human");
    assert_eq!(manager.status().url.as_deref(), Some("about:blank"));
    assert!(!manager.tabs_snapshot().is_empty());

    let res_agent = manager.takeover("agent").await.unwrap();
    assert_eq!(res_agent["mode"], "agent");
    assert_eq!(manager.control_mode(), "agent");

    manager.shutdown().await;
}

#[tokio::test]
async fn manager_pushes_changed_policy_to_running_sidecar_before_next_request() {
    let fake = FakeSidecar::new("mgr-policy-hot");
    let manager = fake.manager();
    manager.ensure_running().await.unwrap();
    let log_path = manager.screenshot_dir().join("rpc_log.jsonl");
    let start_params: Value = serde_json::from_str(
        &std::fs::read_to_string(manager.screenshot_dir().join("start_params.json"))
            .expect("start_params.json written by fake sidecar"),
    )
    .unwrap();
    assert_eq!(start_params["block_private"], false);
    assert!(!manager.policy_config().block_private);
    let read_log = |path: &std::path::Path| -> Vec<Value> {
        std::fs::read_to_string(path)
            .unwrap_or_default()
            .lines()
            .filter_map(|line| serde_json::from_str::<Value>(line).ok())
            .collect()
    };

    // Change the live policy without restarting: the next request pushes it via set_policy.
    manager.set_policy_config(crate::browser::policy::BrowserPolicyConfig {
        block_private: true,
        ..manager.policy_config()
    });
    manager
        .request("view", json!({"action": "state"}), Some(Duration::from_secs(5)))
        .await
        .unwrap();
    let log = read_log(&log_path);
    let set_policies: Vec<&Value> =
        log.iter().filter(|v| v["method"] == "set_policy").collect();
    assert_eq!(set_policies.len(), 1, "{log:?}");
    assert_eq!(set_policies[0]["params"]["block_private"], true, "{log:?}");

    // Unchanged policy does not resend set_policy.
    manager
        .request("view", json!({"action": "state"}), Some(Duration::from_secs(5)))
        .await
        .unwrap();
    let log = read_log(&log_path);
    let count = log.iter().filter(|v| v["method"] == "set_policy").count();
    assert_eq!(count, 1, "{log:?}");
    manager.shutdown().await;
}
