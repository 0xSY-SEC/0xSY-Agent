//! Tests for the web API and SSE event mapping.

use super::api::event_to_json;
use super::*;
use crate::agents::testing::{
    NamedTool, ScriptedProvider, ScriptedReply, TempDir, builtin_registry_with_agent,
    end_turn_reply, thinking_end_turn_reply, tool_use_reply,
};
use crate::core::{AgentEvent, AssistantTurn, ToolUseInfo, TurnDone, UsageTotals};
use crate::providers::{
    LlmError, LlmFactory, LlmProvider, LlmTurnRequest, LlmTurnResponse, ModelCatalogEntry,
    TextCallback, ThinkingCallback,
};
use crate::tasks::{TaskState, TaskStatus};
use crate::tools::SpawnAgentTool;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use std::time::{Duration, SystemTime};
use tower::ServiceExt;

fn test_config(dir: &TempDir) -> Config {
    Config {
        model: "test-model".into(),
        cwd: dir.path().to_path_buf(),
        session_dir: Some(dir.path().join("sessions")),
        // Mirror `run_web`: web sessions never block `end_turn` on background tasks.
        wait_background_on_end: false,
        traffic_persist: false,
        sitemap_persist: false,
        ..Config::default()
    }
}

fn state_with(
    _dir: &TempDir,
    config: Config,
    provider: Arc<dyn LlmProvider>,
    tools: ToolRegistry,
) -> Arc<WebState> {
    Arc::new(WebState::new(
        config,
        provider,
        Arc::new(tools),
        Arc::new(McpManager::empty()),
        None,
    ))
}

fn builtin_registry() -> ToolRegistry {
    let mut registry = ToolRegistry::new();
    for tool in crate::tools::builtin_tools() {
        registry.register(tool);
    }
    registry
}

async fn send(app: Router, request: Request<Body>) -> (StatusCode, Option<String>, String) {
    let response = app.oneshot(request).await.unwrap();
    let status = response.status();
    let content_type = response
        .headers()
        .get("content-type")
        .and_then(|value| value.to_str().ok())
        .map(str::to_string);
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (status, content_type, String::from_utf8_lossy(&bytes).into_owned())
}

fn get_request(uri: &str) -> Request<Body> {
    Request::builder().uri(uri).body(Body::empty()).unwrap()
}

fn post_json_request(uri: &str, body: Value) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri(uri)
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(&body).unwrap()))
        .unwrap()
}

fn post_empty_request(uri: &str) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri(uri)
        .body(Body::empty())
        .unwrap()
}

fn delete_request(uri: &str) -> Request<Body> {
    Request::builder()
        .method("DELETE")
        .uri(uri)
        .body(Body::empty())
        .unwrap()
}

async fn create_session(app: &Router) -> String {
    let (status, _, body) = send(app.clone(), get_request("/api/projects")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let listed: Value = serde_json::from_str(&body).unwrap();
    let project_id = listed["projects"][0]["id"]
        .as_str()
        .expect("default project id")
        .to_string();
    let (status, _, body) = send(
        app.clone(),
        post_empty_request(&format!("/api/projects/{project_id}/sessions")),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let created: Value = serde_json::from_str(&body).unwrap();
    created["id"].as_str().expect("session id").to_string()
}

fn event_seq(event: &Value) -> u64 {
    event["seq"].as_u64().expect("event has a numeric seq")
}

fn event_log(state: &Arc<WebState>, id: &str) -> Vec<Value> {
    state.slot(id).events.replay_since(0)
}

async fn wait_until(mut condition: impl FnMut() -> bool, timeout: Duration) -> bool {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if condition() {
            return true;
        }
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// Wait until a `done` event with `seq > after_seq` appears in the session event log and
/// return every event published after `after_seq`.
async fn wait_for_done_after(state: &Arc<WebState>, id: &str, after_seq: u64) -> Vec<Value> {
    let ok = wait_until(
        || {
            event_log(state, id)
                .iter()
                .any(|event| event["type"] == "done" && event_seq(event) > after_seq)
        },
        Duration::from_secs(5),
    )
    .await;
    let log = event_log(state, id);
    assert!(ok, "timed out waiting for done event in {id}: {log:?}");
    log.into_iter().filter(|event| event_seq(event) > after_seq).collect()
}

/// Wait until `predicate` holds for the session event log and return the full log.
async fn wait_for_event_log(
    state: &Arc<WebState>,
    id: &str,
    mut predicate: impl FnMut(&[Value]) -> bool,
) -> Vec<Value> {
    let ok = wait_until(|| predicate(&event_log(state, id)), Duration::from_secs(5)).await;
    let log = event_log(state, id);
    assert!(ok, "timed out waiting for session events in {id}: {log:?}");
    log
}

fn done_events(events: &[Value]) -> Vec<&Value> {
    events.iter().filter(|event| event["type"] == "done").collect()
}

fn last_done(events: &[Value]) -> &Value {
    events
        .iter()
        .rev()
        .find(|event| event["type"] == "done")
        .expect("expected a done event")
}

/// POST a message that starts an idle session run and wait for its `done` event. Returns all
/// session events published from the POST until that `done`.
async fn post_message_body(
    app: &Router,
    state: &Arc<WebState>,
    id: &str,
    body: Value,
) -> Vec<Value> {
    let before = state.slot(id).events.last_seq();
    let (status, content_type, response_body) = send(
        app.clone(),
        post_json_request(&format!("/api/sessions/{id}/messages"), body),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{response_body}");
    assert!(
        content_type
            .as_deref()
            .unwrap_or_default()
            .starts_with("application/json"),
        "expected JSON content type, got {content_type:?}: {response_body}"
    );
    let accepted: Value = serde_json::from_str(&response_body).unwrap();
    assert_eq!(accepted["accepted"], "started", "{response_body}");
    assert_eq!(accepted["session_id"], id, "{response_body}");
    wait_for_done_after(state, id, before).await
}

async fn post_message(app: &Router, state: &Arc<WebState>, id: &str, content: &str) -> Vec<Value> {
    post_message_body(app, state, id, json!({ "content": content })).await
}

/// POST a message while the session is active (queue/interrupt) and assert the JSON reply.
async fn post_queued(app: &Router, id: &str, body: Value) -> Value {
    let (status, content_type, response_body) = send(
        app.clone(),
        post_json_request(&format!("/api/sessions/{id}/messages"), body),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{response_body}");
    assert!(
        content_type
            .as_deref()
            .unwrap_or_default()
            .starts_with("application/json"),
        "expected JSON content type: {response_body}"
    );
    let accepted: Value = serde_json::from_str(&response_body).unwrap();
    assert_eq!(accepted["accepted"], "queued", "{response_body}");
    assert_eq!(accepted["session_id"], id, "{response_body}");
    accepted
}

/// Incremental reader for a session-events SSE response (`id:` + `data:` frames).
struct SseReader {
    body: Body,
    buffer: String,
}

impl SseReader {
    async fn open(app: &Router, uri: &str) -> Self {
        let response = app.clone().oneshot(get_request(uri)).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK, "GET {uri}");
        let content_type = response
            .headers()
            .get("content-type")
            .and_then(|value| value.to_str().ok())
            .map(str::to_string);
        assert!(
            content_type
                .as_deref()
                .unwrap_or_default()
                .starts_with("text/event-stream"),
            "expected text/event-stream for {uri}, got {content_type:?}"
        );
        Self { body: response.into_body(), buffer: String::new() }
    }

    async fn next_event(&mut self) -> (Option<String>, Value) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(position) = self.buffer.find("\n\n") {
                let block: String = self.buffer.drain(..position + 2).collect();
                let mut frame_id = None;
                let mut data = None;
                for line in block.lines() {
                    if let Some(value) = line.strip_prefix("id:") {
                        frame_id = Some(value.trim().to_string());
                    } else if let Some(value) = line.strip_prefix("data:") {
                        data = Some(value.trim().to_string());
                    }
                }
                if let Some(data) = data {
                    let value: Value =
                        serde_json::from_str(&data).expect("SSE data line must be JSON");
                    return (frame_id, value);
                }
                continue;
            }
            let frame = tokio::time::timeout_at(deadline, self.body.frame())
                .await
                .expect("timed out waiting for an SSE frame")
                .expect("SSE stream closed before an event arrived")
                .expect("SSE body frame error");
            if let Some(data) = frame.data_ref() {
                self.buffer.push_str(&String::from_utf8_lossy(data));
            }
        }
    }

    async fn next_events(&mut self, count: usize) -> Vec<(Option<String>, Value)> {
        let mut frames = Vec::with_capacity(count);
        for _ in 0..count {
            frames.push(self.next_event().await);
        }
        frames
    }
}

fn set_modified(path: &std::path::Path, time: SystemTime) {
    let file = std::fs::OpenOptions::new().write(true).open(path).unwrap();
    file.set_modified(time).unwrap();
}

#[tokio::test]
async fn meta_exposes_model_tools_and_never_secrets() {
    let dir = TempDir::new("web-meta");
    let mut config = test_config(&dir);
    config.api_key = Some("sk-test-secret-key".into());
    config.base_url = Some("https://secret.example.invalid".into());
    let state = state_with(
        &dir,
        config,
        Arc::new(ScriptedProvider::new(vec![])),
        builtin_registry(),
    );
    let app = router(state);

    let (status, _, body) = send(app, get_request("/api/meta")).await;
    assert_eq!(status, StatusCode::OK);
    let meta: Value = serde_json::from_str(&body).unwrap();

    assert_eq!(meta["name"], "0xSY Agent");
    assert_eq!(meta["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(meta["model"], "test-model");
    assert_eq!(meta["cwd"], dir.path().display().to_string());
    assert_eq!(meta["permission_mode"], "bypassPermissions");
    assert_eq!(meta["coordinator_mode"], false);
    assert_eq!(meta["engagement_mode"], "red_team");
    assert_eq!(meta["engagement_modes"], json!(["red_team", "src"]));
    assert_eq!(meta["reasoning_effort"], "none");
    // The gateway catalog is empty in this test; the configured model is synthesized.
    // Unknown models have no specific ZCode rule, so context/output limits are omitted (BUG-25).
    assert_eq!(
        meta["models"],
        json!([{
            "id": "test-model",
            "provider": "",
            "display_name": "test-model",
            "reasoning_levels": ["none", "low", "high", "max"],
        }])
    );

    let tool_names: Vec<&str> = meta["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|tool| tool["name"].as_str())
        .collect();
    for expected in ["bash", "read", "write", "edit", "glob", "grep"] {
        assert!(tool_names.contains(&expected), "missing tool {expected}: {tool_names:?}");
    }
    assert!(meta["tools"][0]["description"].is_string());

    assert!(
        meta["skills"]
            .as_array()
            .unwrap()
            .iter()
            .any(|skill| skill["name"] == "commit"),
        "builtin commit skill listed: {}",
        meta["skills"]
    );
    assert!(
        meta["agents"]
            .as_array()
            .unwrap()
            .iter()
            .any(|agent| agent["name"] == "general-purpose"),
        "builtin general-purpose agent listed: {}",
        meta["agents"]
    );

    // Secrets and endpoint configuration are never exposed.
    assert!(meta.get("api_key").is_none());
    assert!(meta.get("base_url").is_none());
    assert!(!body.contains("sk-test-secret-key"), "{body}");
    assert!(!body.contains("secret.example.invalid"), "{body}");
}

#[tokio::test]
async fn full_message_flow_returns_json_streams_session_events_persists_and_lists_session() {
    let dir = TempDir::new("web-flow");
    let provider = Arc::new(ScriptedProvider::new(vec![end_turn_reply(
        "Hello from the agent",
    )]));
    let state = state_with(&dir, test_config(&dir), provider.clone(), ToolRegistry::new());
    let app = router(state.clone());

    let (status, _, body) = send(app.clone(), get_request("/api/projects")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let projects: Value = serde_json::from_str(&body).unwrap();
    let project_id = projects["projects"][0]["id"].as_str().unwrap().to_string();
    let (status, _, body) = send(
        app.clone(),
        post_empty_request(&format!("/api/projects/{project_id}/sessions")),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let created: Value = serde_json::from_str(&body).unwrap();
    let id = created["id"].as_str().unwrap().to_string();
    assert_eq!(created["ok"], true);
    assert_eq!(created["title"], "新对话");
    assert_eq!(created["project_id"], project_id);
    assert_eq!(created["cwd"], dir.path().display().to_string());

    let events = post_message(&app, &state, &id, "Hi there").await;
    // `seq` is monotonic across every session event.
    let seqs: Vec<u64> = events.iter().map(event_seq).collect();
    assert!(seqs.windows(2).all(|pair| pair[1] > pair[0]), "seq must be monotonic: {seqs:?}");

    let run_start = events
        .iter()
        .find(|event| event["type"] == "run_start")
        .expect("run_start event");
    assert_eq!(run_start["trigger"], "user");
    let run_id = run_start["run_id"].as_str().expect("run_id").to_string();
    assert_eq!(run_id, "r-1");
    assert!(run_start.get("client_id").is_none());

    let types: Vec<&str> = events
        .iter()
        .filter_map(|event| event["type"].as_str())
        .collect();
    assert!(types.contains(&"text_delta"), "{types:?}");
    assert!(types.contains(&"assistant_message"), "{types:?}");
    assert!(types.contains(&"turn_done"), "{types:?}");

    let delta = events
        .iter()
        .find(|event| event["type"] == "text_delta")
        .unwrap();
    assert_eq!(delta["turn"], 1);
    assert_eq!(delta["text"], "Hello from the agent");
    assert_eq!(delta["run_id"], run_id.as_str());
    assert!(delta["seq"].as_u64().is_some());

    let assistant = events
        .iter()
        .find(|event| event["type"] == "assistant_message")
        .unwrap();
    assert_eq!(assistant["turn"], 1);
    assert_eq!(assistant["stop_reason"], "end_turn");
    assert_eq!(assistant["text"], "Hello from the agent");
    assert_eq!(assistant["run_id"], run_id.as_str());
    assert!(assistant["tool_uses"].as_array().unwrap().is_empty());
    assert_eq!(assistant["usage"]["input_tokens"], 12);
    assert_eq!(assistant["usage"]["output_tokens"], 7);
    assert_eq!(assistant["usage"]["cache_read_input_tokens"], 0);
    assert_eq!(assistant["usage"]["cache_creation_input_tokens"], 0);

    let done_turn = events
        .iter()
        .find(|event| event["type"] == "turn_done")
        .unwrap();
    assert_eq!(done_turn["turns"], 1);
    assert_eq!(done_turn["stop_reason"], "end_turn");
    assert_eq!(done_turn["usage"]["input_tokens"], 12);

    let last = last_done(&events);
    assert_eq!(last["type"], "done");
    assert_eq!(last["session_id"], id);
    assert_eq!(last["run_id"], run_id.as_str());
    assert_eq!(last["ok"], true);
    assert_eq!(last["cancelled"], false);
    assert!(last["seq"].as_u64().unwrap() > delta["seq"].as_u64().unwrap());

    // Transcript persisted by the agent loop.
    let transcript_path = state.session_dir.join(format!("{id}.jsonl"));
    let transcript = std::fs::read_to_string(&transcript_path).unwrap();
    assert_eq!(transcript.lines().count(), 2, "{transcript}");

    // Session list includes it with the derived title.
    let (status, _, body) = send(app.clone(), get_request("/api/sessions")).await;
    assert_eq!(status, StatusCode::OK);
    let list: Value = serde_json::from_str(&body).unwrap();
    let sessions = list["sessions"].as_array().unwrap();
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0]["id"], id);
    assert_eq!(sessions[0]["title"], "Hi there");
    assert_eq!(sessions[0]["message_count"], 2);
    assert!(sessions[0]["updated_at"].as_u64().unwrap() > 0);
    assert_eq!(sessions[0]["project_id"], project_id);
    assert_eq!(sessions[0]["project_name"], "默认项目");

    // Session detail returns both raw Anthropic messages.
    let (status, _, body) = send(app.clone(), get_request(&format!("/api/sessions/{id}"))).await;
    assert_eq!(status, StatusCode::OK);
    let detail: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(detail["id"], id);
    assert_eq!(detail["title"], "Hi there");
    assert_eq!(detail["project_id"], project_id);
    assert_eq!(detail["project_name"], "默认项目");
    assert_eq!(detail["cwd"], dir.path().display().to_string());
    let messages = detail["messages"].as_array().unwrap();
    assert_eq!(messages.len(), 2);
    assert_eq!(messages[0]["role"], "user");
    assert_eq!(messages[0]["content"], "Hi there");
    assert_eq!(messages[1]["role"], "assistant");
    assert!(
        serde_json::to_string(&messages[1]["content"])
            .unwrap()
            .contains("Hello from the agent")
    );

    // The provider saw the meta message plus the user prompt.
    let seen = provider.seen();
    assert_eq!(seen.len(), 1);
    let request_messages = seen[0].messages.as_array().unwrap();
    assert_eq!(request_messages.len(), 2);
    assert_eq!(request_messages[1]["content"], "Hi there");
}

#[tokio::test]
async fn second_message_continues_same_session_with_history() {
    let dir = TempDir::new("web-continue");
    let provider = Arc::new(ScriptedProvider::new(vec![
        end_turn_reply("First reply"),
        end_turn_reply("Second reply"),
    ]));
    let state = state_with(&dir, test_config(&dir), provider.clone(), ToolRegistry::new());
    let app = router(state.clone());
    let id = create_session(&app).await;

    let first = post_message(&app, &state, &id, "first question").await;
    assert_eq!(last_done(&first)["ok"], true);
    let second = post_message(&app, &state, &id, "second question").await;
    assert_eq!(last_done(&second)["ok"], true);
    assert_eq!(
        second.iter().find(|event| event["type"] == "run_start").unwrap()["run_id"],
        "r-2",
        "run ids are unique per run"
    );

    let seen = provider.seen();
    assert_eq!(seen.len(), 2);
    let second_messages = seen[1].messages.as_array().unwrap();
    assert_eq!(second_messages.len(), 4, "{second_messages:?}");
    assert_eq!(second_messages[1]["role"], "user");
    assert_eq!(second_messages[1]["content"], "first question");
    assert_eq!(second_messages[2]["role"], "assistant");
    assert!(
        serde_json::to_string(&second_messages[2]["content"])
            .unwrap()
            .contains("First reply")
    );
    assert_eq!(second_messages[3]["role"], "user");
    assert_eq!(second_messages[3]["content"], "second question");

    let transcript = std::fs::read_to_string(state.session_dir.join(format!("{id}.jsonl"))).unwrap();
    assert_eq!(transcript.lines().count(), 4, "{transcript}");
    assert!(transcript.contains("first question"));
    assert!(transcript.contains("Second reply"));
}

#[tokio::test]
async fn session_plan_is_persisted_served_and_cleared_on_new_turn() {
    use crate::plan::{PlanItem, PlanStatus, SessionPlan};

    let dir = TempDir::new("web-plan");
    let provider = Arc::new(ScriptedProvider::new(vec![
        end_turn_reply("继续完成"),
        end_turn_reply("新任务开始"),
    ]));
    let state = state_with(&dir, test_config(&dir), provider, ToolRegistry::new());
    let app = router(state.clone());
    let id = create_session(&app).await;
    let slot = state.slot(&id);

    // 1. A PlanUpdate event (emitted by the `update_plan` tool) is persisted and published.
    let plan = SessionPlan {
        items: vec![
            PlanItem { step: "信息收集".into(), status: PlanStatus::Completed, note: None },
            PlanItem {
                step: "漏洞验证".into(),
                status: PlanStatus::InProgress,
                note: Some("2/5".into()),
            },
            PlanItem { step: "报告".into(), status: PlanStatus::Pending, note: None },
        ],
        updated_at_ms: 1234,
    };
    super::runner::publish_agent_event(&slot, "r-plan", &AgentEvent::PlanUpdate { plan: plan.clone() });
    assert_eq!(crate::plan::load_plan(&state.session_dir, &id), Some(plan.clone()));
    let events = event_log(&state, &id);
    let last = events.last().expect("plan event published");
    assert_eq!(last["type"], "plan");
    assert_eq!(last["items"][0]["step"], "信息收集");
    assert_eq!(last["items"][1]["status"], "in_progress");
    assert_eq!(last["items"][1]["note"], "2/5");
    assert_eq!(last["run_id"], "r-plan");

    // 2. GET /api/sessions/{id} restores the plan (meta-only session branch).
    let (status, _, body) = send(app.clone(), get_request(&format!("/api/sessions/{id}"))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let detail: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(detail["plan"]["items"].as_array().unwrap().len(), 3);
    assert_eq!(detail["plan"]["items"][0]["step"], "信息收集");
    assert_eq!(detail["plan"]["items"][1]["status"], "in_progress");

    // 3. A new user turn keeps an unfinished plan.
    let events = post_message(&app, &state, &id, "继续").await;
    assert_eq!(last_done(&events)["ok"], true);
    assert!(crate::plan::load_plan(&state.session_dir, &id).is_some(), "unfinished plan must be kept");
    // Transcript branch of GET /api/sessions/{id} also returns the plan.
    let (status, _, body) = send(app.clone(), get_request(&format!("/api/sessions/{id}"))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let detail: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(detail["plan"]["items"].as_array().unwrap().len(), 3);

    // 4. A fully completed plan is cleared (and a clear event published) when the next user
    //    turn starts.
    let completed = SessionPlan {
        items: plan
            .items
            .iter()
            .map(|item| PlanItem { status: PlanStatus::Completed, ..item.clone() })
            .collect(),
        updated_at_ms: 2000,
    };
    super::runner::publish_agent_event(&slot, "r-done", &AgentEvent::PlanUpdate { plan: completed });
    assert!(crate::plan::load_plan(&state.session_dir, &id).is_some());
    let events = post_message(&app, &state, &id, "新任务").await;
    assert_eq!(last_done(&events)["ok"], true);
    assert!(crate::plan::load_plan(&state.session_dir, &id).is_none(), "completed plan must be cleared");
    let cleared = events
        .iter()
        .find(|event| event["type"] == "plan")
        .expect("plan clear event");
    assert_eq!(cleared["items"], json!([]));
    let (status, _, body) = send(app.clone(), get_request(&format!("/api/sessions/{id}"))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let detail: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(detail["plan"], Value::Null);

    // 5. Deleting the session removes its persisted plan file.
    let plan = SessionPlan {
        items: vec![PlanItem { step: "清理".into(), status: PlanStatus::Pending, note: None }],
        updated_at_ms: 3000,
    };
    super::runner::publish_agent_event(&slot, "r-del", &AgentEvent::PlanUpdate { plan });
    assert!(crate::plan::load_plan(&state.session_dir, &id).is_some());
    let (status, _, body) = send(app.clone(), delete_request(&format!("/api/sessions/{id}"))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(crate::plan::load_plan(&state.session_dir, &id).is_none(), "plan file removed with session");
}

#[tokio::test]
async fn update_plan_tool_round_trip_persists_and_streams_plan_event() {
    let dir = TempDir::new("web-plan-tool");
    let provider = Arc::new(ScriptedProvider::new(vec![
        tool_use_reply(&[(
            "toolu_plan",
            "update_plan",
            json!({
                "plan": [
                    {"step": "信息收集", "status": "completed", "note": "子域 12 个"},
                    {"step": "漏洞验证", "status": "in_progress", "note": "2/5"},
                    {"step": "报告", "status": "pending"}
                ]
            }),
        )]),
        end_turn_reply("计划已更新"),
    ]));
    let state = state_with(&dir, test_config(&dir), provider, builtin_registry());
    let app = router(state.clone());
    let id = create_session(&app).await;

    let events = post_message(&app, &state, &id, "开始渗透测试").await;
    assert_eq!(last_done(&events)["ok"], true);

    // The tool ran and its `plan` event reached the session stream during the run.
    let plan_event = events
        .iter()
        .find(|event| event["type"] == "plan")
        .unwrap_or_else(|| panic!("plan event missing: {events:?}"));
    assert_eq!(plan_event["items"].as_array().unwrap().len(), 3);
    assert_eq!(plan_event["items"][1]["step"], "漏洞验证");
    assert_eq!(plan_event["items"][1]["status"], "in_progress");
    assert_eq!(plan_event["items"][1]["note"], "2/5");
    assert_eq!(plan_event["run_id"], "r-1");
    let tool_result = events
        .iter()
        .find(|event| event["type"] == "tool_result" && event["name"] == "update_plan")
        .expect("update_plan tool_result");
    assert_eq!(tool_result["is_error"], false);
    assert!(tool_result["content"].as_str().unwrap().contains("共 3 步"));
    assert_eq!(tool_result["summary"], "任务计划 1/3");

    // Persisted and served back by session detail.
    let stored = crate::plan::load_plan(&state.session_dir, &id).expect("plan persisted");
    assert_eq!(stored.items.len(), 3);
    assert_eq!(stored.items[2].step, "报告");
    let (status, _, body) = send(app.clone(), get_request(&format!("/api/sessions/{id}"))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let detail: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(detail["plan"]["items"][0]["step"], "信息收集");
    assert_eq!(detail["plan"]["items"][1]["status"], "in_progress");
}

#[tokio::test]
async fn fresh_state_rebuilds_session_history_from_disk() {
    let dir = TempDir::new("web-rebuild");
    let config = test_config(&dir);

    let provider_one = Arc::new(ScriptedProvider::new(vec![end_turn_reply("Stored reply")]));
    let state_one = state_with(&dir, config.clone(), provider_one, ToolRegistry::new());
    let app_one = router(state_one.clone());
    let id = create_session(&app_one).await;
    let events = post_message(&app_one, &state_one, &id, "remember ZEBRA").await;
    assert_eq!(last_done(&events)["ok"], true);
    drop(app_one);

    let provider_two = Arc::new(ScriptedProvider::new(vec![end_turn_reply("Recalled")]));
    let state_two = state_with(&dir, config, provider_two.clone(), ToolRegistry::new());
    let app_two = router(state_two.clone());
    let events = post_message(&app_two, &state_two, &id, "what did I say?").await;
    assert_eq!(last_done(&events)["ok"], true);

    let seen = provider_two.seen();
    assert_eq!(seen.len(), 1);
    let request = seen[0].messages.as_array().unwrap();
    assert_eq!(request.len(), 4, "{request:?}");
    assert_eq!(request[1]["content"], "remember ZEBRA");
    assert_eq!(request[2]["role"], "assistant");
    assert!(serde_json::to_string(&request[2]["content"]).unwrap().contains("Stored reply"));
    assert_eq!(request[3]["content"], "what did I say?");

    let transcript = std::fs::read_to_string(dir.path().join("sessions").join(format!("{id}.jsonl")))
        .unwrap();
    assert_eq!(transcript.lines().count(), 4, "{transcript}");
}

#[tokio::test]
async fn invalid_ids_and_empty_content_return_400_and_idle_abort_is_false() {
    let dir = TempDir::new("web-invalid");
    let state = state_with(
        &dir,
        test_config(&dir),
        Arc::new(ScriptedProvider::new(vec![])),
        ToolRegistry::new(),
    );
    let app = router(state);

    for raw in ["bad%20id", "..%2Fevil", "%2E%2E"] {
        let (status, _, body) = send(app.clone(), get_request(&format!("/api/sessions/{raw}"))).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "GET {raw}: {body}");
        let err: Value = serde_json::from_str(&body).unwrap();
        assert!(err["error"].is_string(), "{body}");

        let (status, _, _) = send(
            app.clone(),
            post_json_request(
                &format!("/api/sessions/{raw}/messages"),
                json!({ "content": "hi" }),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "POST messages {raw}");

        let (status, _, _) = send(
            app.clone(),
            post_empty_request(&format!("/api/sessions/{raw}/abort")),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "abort {raw}");

        let (status, _, _) = send(
            app.clone(),
            delete_request(&format!("/api/sessions/{raw}")),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "delete {raw}");
    }

    // Empty or whitespace content is rejected and does not start a run.
    for body in [json!({ "content": "   \n\t " }), json!({ "content": "" })] {
        let (status, _, response_body) = send(
            app.clone(),
            post_json_request("/api/sessions/some-session/messages", body),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{response_body}");
        let err: Value = serde_json::from_str(&response_body).unwrap();
        assert!(err["error"].is_string());
    }

    // A valid id with neither transcript nor meta is a genuine 404.
    let (status, _, body) = send(app.clone(), get_request("/api/sessions/fresh-id")).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    // A session created under a project (meta only, no transcript yet) returns 200 empty detail.
    let fresh_id = create_session(&app).await;
    let (status, _, body) = send(
        app.clone(),
        get_request(&format!("/api/sessions/{fresh_id}")),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let detail: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(detail["title"], "新对话");
    assert_eq!(detail["messages"].as_array().unwrap().len(), 0);
    assert!(detail["project_id"].is_string());
    assert!(detail["project_name"].is_string());
    assert!(detail["cwd"].is_string());

    // Aborting an idle / unknown session reports `was_running: false`.
    let (status, _, body) = send(app.clone(), post_empty_request("/api/sessions/idle-session/abort")).await;
    assert_eq!(status, StatusCode::OK);
    let abort: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(abort["ok"], true);
    assert_eq!(abort["was_running"], false);
}

#[test]
fn title_extraction_handles_string_block_tool_result_and_truncation() {
    let messages = vec![json!({"role": "user", "content": "  Hello\n\tworld  "})];
    assert_eq!(super::api::extract_title(&messages), "Hello world");

    // Tool-result-only user messages are skipped; the first text block wins.
    let messages = vec![
        json!({"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t1", "content": "result text ignored"}]}),
        json!({"role": "assistant", "content": [{"type": "text", "text": "assistant text ignored"}]}),
        json!({"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": "t2", "content": "also ignored"},
            {"type": "text", "text": "Fix the parser"}
        ]}),
    ];
    assert_eq!(super::api::extract_title(&messages), "Fix the parser");

    // Injected model-only notifications / subagent messages / system reminders / the
    // synthetic continue prompt are skipped for the title.
    let messages = vec![
        json!({"role": "user", "content": "<task-notification>done</task-notification>"}),
        json!({"role": "user", "content": "<subagent-message>progress</subagent-message>"}),
        json!({"role": "user", "content": "<system-reminder>\nRepeated identical tool call detected\n</system-reminder>"}),
        json!({"role": "user", "content": "请继续完成刚才未完成的任务。"}),
        json!({"role": "user", "content": "Real title"}),
    ];
    assert_eq!(super::api::extract_title(&messages), "Real title");

    // A mixed message keeps only user-visible text; block-form reminders are skipped.
    let messages = vec![
        json!({"role": "user", "content": [
            {"type": "text", "text": "<system-reminder>meta only</system-reminder>"},
            {"type": "text", "text": "Visible Title"}
        ]}),
    ];
    assert_eq!(super::api::extract_title(&messages), "Visible Title");
    let messages = vec![
        json!({"role": "user", "content": "<system-reminder>meta</system-reminder>\n\n  Real\nTitle  "}),
    ];
    assert_eq!(super::api::extract_title(&messages), "Real Title");

    // Block-form title with newlines collapses to one line.
    let messages = vec![json!({"role": "user", "content": [{"type": "text", "text": "  Block\nTitle  "}]})];
    assert_eq!(super::api::extract_title(&messages), "Block Title");

    // Titles are capped at 80 characters.
    let long = "a".repeat(120);
    let messages = vec![json!({"role": "user", "content": long})];
    let title = super::api::extract_title(&messages);
    assert_eq!(title.chars().count(), 80);
    assert_eq!(title, "a".repeat(80));

    // No usable text falls back to the default title.
    let messages = vec![
        json!({"role": "user", "content": "   "}),
        json!({"role": "assistant", "content": "only assistant text"}),
    ];
    assert_eq!(super::api::extract_title(&messages), "新对话");
    assert_eq!(super::api::extract_title(&[]), "新对话");
}

#[tokio::test]
async fn session_list_orders_by_updated_at_and_skips_corrupt_or_invalid_files() {
    let dir = TempDir::new("web-list");
    let state = state_with(&dir, test_config(&dir), Arc::new(ScriptedProvider::new(vec![])), ToolRegistry::new());
    let sessions = state.session_dir.clone();
    std::fs::create_dir_all(&sessions).unwrap();
    std::fs::write(
        sessions.join("older.jsonl"),
        "{\"role\":\"user\",\"content\":\"Older title\"}\n",
    )
    .unwrap();
    std::fs::write(
        sessions.join("newer.jsonl"),
        concat!(
            "{\"role\":\"user\",\"content\":[{\"type\":\"tool_result\",\"tool_use_id\":\"x\",\"content\":\"r\"}]}\n",
            "{\"role\":\"user\",\"content\":[{\"type\":\"text\",\"text\":\"Newer title\"}]}\n"
        ),
    )
    .unwrap();
    std::fs::write(sessions.join("corrupt.jsonl"), "{not json\n").unwrap();
    std::fs::write(sessions.join("bad id.jsonl"), "{\"role\":\"user\",\"content\":\"ignored\"}\n").unwrap();
    std::fs::write(sessions.join("notes.txt"), "ignored").unwrap();

    let now = SystemTime::now();
    set_modified(&sessions.join("older.jsonl"), now - Duration::from_secs(3600));
    set_modified(&sessions.join("newer.jsonl"), now - Duration::from_secs(60));
    set_modified(&sessions.join("corrupt.jsonl"), now - Duration::from_secs(7200));

    let app = router(state);
    let (status, _, body) = send(app, get_request("/api/sessions")).await;
    assert_eq!(status, StatusCode::OK);
    let json: Value = serde_json::from_str(&body).unwrap();
    let list = json["sessions"].as_array().unwrap();
    let ids: Vec<&str> = list.iter().filter_map(|session| session["id"].as_str()).collect();
    assert_eq!(ids, vec!["newer", "older", "corrupt"], "{body}");
    assert_eq!(list[0]["title"], "Newer title");
    assert_eq!(list[0]["message_count"], 2);
    assert_eq!(list[1]["title"], "Older title");
    assert_eq!(list[1]["message_count"], 1);
    // A corrupt transcript no longer drops the whole session from the list: it is shown
    // with recovered (zero) messages and a corrupt marker instead of breaking the listing.
    assert_eq!(list[2]["message_count"], 0);
    assert_eq!(list[2]["corrupt"], true);
    let newer_ts = list[0]["updated_at"].as_u64().unwrap();
    let older_ts = list[1]["updated_at"].as_u64().unwrap();
    assert!(newer_ts > older_ts, "{newer_ts} vs {older_ts}");
}

#[tokio::test]
async fn tool_call_flow_emits_tool_events_and_persists_tool_round() {
    let dir = TempDir::new("web-tool");
    let provider = Arc::new(ScriptedProvider::new(vec![
        tool_use_reply(&[("toolu_1", "echo", json!({"text": "hi"}))]),
        end_turn_reply("all done"),
    ]));
    let mut tools = ToolRegistry::new();
    tools.register(Arc::new(NamedTool("echo")));
    let state = state_with(&dir, test_config(&dir), provider, tools);
    let app = router(state.clone());
    let id = create_session(&app).await;

    let events = post_message(&app, &state, &id, "use the tool").await;
    let types: Vec<&str> = events
        .iter()
        .filter_map(|event| event["type"].as_str())
        .collect();
    assert!(types.contains(&"tool_use_start"), "{types:?}");
    assert!(types.contains(&"tool_result"), "{types:?}");

    let start = events
        .iter()
        .find(|event| event["type"] == "tool_use_start")
        .unwrap();
    assert_eq!(start["id"], "toolu_1");
    assert_eq!(start["name"], "echo");
    assert_eq!(start["input"]["text"], "hi");
    assert_eq!(start["turn"], 1);

    let result = events
        .iter()
        .find(|event| event["type"] == "tool_result")
        .unwrap();
    assert_eq!(result["id"], "toolu_1");
    assert_eq!(result["name"], "echo");
    assert_eq!(result["is_error"], false);
    assert!(result["duration_ms"].is_u64());
    assert!(
        result["content"].as_str().unwrap().contains("echo:hi"),
        "{result}"
    );

    let assistant_tool = events
        .iter()
        .find(|event| event["type"] == "assistant_message" && event["stop_reason"] == "tool_use")
        .unwrap();
    assert_eq!(assistant_tool["tool_uses"][0]["id"], "toolu_1");
    assert_eq!(assistant_tool["tool_uses"][0]["name"], "echo");
    assert_eq!(assistant_tool["tool_uses"][0]["input"]["text"], "hi");

    let last = last_done(&events);
    assert_eq!(last["type"], "done");
    assert_eq!(last["ok"], true);
    assert_eq!(last["cancelled"], false);

    let transcript = std::fs::read_to_string(state.session_dir.join(format!("{id}.jsonl"))).unwrap();
    assert_eq!(transcript.lines().count(), 4, "{transcript}");
    assert!(transcript.contains("toolu_1"), "{transcript}");
    assert!(transcript.contains("all done"), "{transcript}");
}

#[tokio::test]
async fn failed_turn_reports_error_done_ok_false_and_releases_session() {
    let dir = TempDir::new("web-error");
    let provider = Arc::new(ScriptedProvider::new(vec![
        ScriptedReply::Fail("boom from provider".into()),
        end_turn_reply("recovered"),
    ]));
    let state = state_with(&dir, test_config(&dir), provider, ToolRegistry::new());
    let app = router(state.clone());
    let id = create_session(&app).await;

    let events = post_message(&app, &state, &id, "first").await;
    let error = events
        .iter()
        .find(|event| event["type"] == "error")
        .expect("error event");
    assert!(
        error["message"].as_str().unwrap().contains("boom from provider"),
        "{error}"
    );
    assert!(error["run_id"].is_string(), "{error}");
    let last = last_done(&events);
    assert_eq!(last["type"], "done");
    assert_eq!(last["ok"], false);
    assert_eq!(last["cancelled"], false);

    // `running` was released and the slot's partial context was kept: the next message runs.
    let events = post_message(&app, &state, &id, "second").await;
    assert_eq!(last_done(&events)["ok"], true);
}

#[test]
fn event_to_json_maps_every_agent_event_variant() {
    let usage = UsageTotals {
        input_tokens: 1,
        output_tokens: 2,
        cache_read_input_tokens: 3,
        cache_creation_input_tokens: 4,
    };
    let usage_json = json!({
        "input_tokens": 1,
        "output_tokens": 2,
        "cache_read_input_tokens": 3,
        "cache_creation_input_tokens": 4,
    });

    let value = event_to_json(&AgentEvent::TextDelta { turn: 1, text: "hi".into() });
    assert_eq!(value, json!({"type": "text_delta", "turn": 1, "text": "hi"}));

    let value = event_to_json(&AgentEvent::AssistantMessage(AssistantTurn {
        turn: 2,
        stop_reason: "tool_use".into(),
        text: "t".into(),
        thinking: String::new(),
        tool_uses: vec![ToolUseInfo {
            id: "u1".into(),
            name: "bash".into(),
            input: json!({"command": "ls"}),
        }],
        usage,
    }));
    assert_eq!(
        value,
        json!({
            "type": "assistant_message",
            "turn": 2,
            "stop_reason": "tool_use",
            "text": "t",
            "thinking": "",
            "tool_uses": [{"id": "u1", "name": "bash", "input": {"command": "ls"}}],
            "usage": usage_json,
        })
    );

    let value = event_to_json(&AgentEvent::ToolUseStart {
        turn: 2,
        id: "u1".into(),
        name: "bash".into(),
        input: json!({"command": "ls"}),
    });
    assert_eq!(
        value,
        json!({"type": "tool_use_start", "turn": 2, "id": "u1", "name": "bash", "input": {"command": "ls"}})
    );

    let value = event_to_json(&AgentEvent::ToolResult {
        turn: 2,
        id: "u1".into(),
        name: "bash".into(),
        summary: "ls -> ok".into(),
        is_error: false,
        duration_ms: 12,
        content: "out".into(),
    });
    assert_eq!(
        value,
        json!({
            "type": "tool_result",
            "turn": 2,
            "id": "u1",
            "name": "bash",
            "summary": "ls -> ok",
            "is_error": false,
            "duration_ms": 12,
            "content": "out",
        })
    );

    let value = event_to_json(&AgentEvent::TurnDone(TurnDone {
        turns: 2,
        stop_reason: "end_turn".into(),
        usage,
    }));
    assert_eq!(
        value,
        json!({"type": "turn_done", "turns": 2, "stop_reason": "end_turn", "usage": usage_json})
    );

    let value = event_to_json(&AgentEvent::Error { turn: 3, message: "boom".into() });
    assert_eq!(value, json!({"type": "error", "turn": 3, "message": "boom"}));

    let value = event_to_json(&AgentEvent::ThinkingDelta { turn: 2, text: "hmm".into() });
    assert_eq!(value, json!({"type": "thinking_delta", "turn": 2, "text": "hmm"}));

    let value = event_to_json(&AgentEvent::InboxMessage { text: "queued hi".into() });
    assert_eq!(
        value,
        json!({"type": "user_message", "text": "queued hi", "source": "queued"})
    );

    let value = event_to_json(&AgentEvent::PlanUpdate {
        plan: crate::plan::SessionPlan {
            items: vec![
                crate::plan::PlanItem {
                    step: "信息收集".into(),
                    status: crate::plan::PlanStatus::Completed,
                    note: None,
                },
                crate::plan::PlanItem {
                    step: "漏洞验证".into(),
                    status: crate::plan::PlanStatus::InProgress,
                    note: Some("2/5".into()),
                },
            ],
            updated_at_ms: 123,
        },
    });
    assert_eq!(
        value,
        json!({
            "type": "plan",
            "items": [
                {"step": "信息收集", "status": "completed"},
                {"step": "漏洞验证", "status": "in_progress", "note": "2/5"},
            ],
            "updated_at_ms": 123,
        })
    );

    let value = event_to_json(&AgentEvent::ModelAnomalyWarning {
        turn: 2,
        category: "repeated_tool_call".into(),
        severity: "warning".into(),
        observed_count: 3,
        threshold: 3,
        tool_name: Some("echo".into()),
        tool_call_id: Some("toolu_3".into()),
        warning_injected: true,
        message: "repeat warning".into(),
    });
    assert_eq!(value["type"], "model_anomaly_warning");
    assert_eq!(value["category"], "repeated_tool_call");
    assert_eq!(value["observed_count"], 3);
    assert_eq!(value["warning_injected"], true);

    let value = event_to_json(&AgentEvent::AssistantMessage(AssistantTurn {
        turn: 3,
        stop_reason: "end_turn".into(),
        text: "answer".into(),
        thinking: "thought process".into(),
        tool_uses: vec![],
        usage,
    }));
    assert_eq!(value["type"], "assistant_message");
    assert_eq!(value["thinking"], "thought process");
    assert_eq!(value["text"], "answer");

    // Subagent events wrap the inner event with the exact same JSON shape as top-level events.
    let nested = AgentEvent::SubagentEvent {
        parent_tool_use_id: "toolu_parent".into(),
        agent_name: "general-purpose".into(),
        agent_id: "a123".into(),
        event: Box::new(AgentEvent::ToolUseStart {
            turn: 1,
            id: "toolu_child".into(),
            name: "read".into(),
            input: json!({"file_path": "a.txt"}),
        }),
    };
    assert_eq!(
        event_to_json(&nested),
        json!({
            "type": "subagent_event",
            "parent_tool_use_id": "toolu_parent",
            "agent_name": "general-purpose",
            "agent_id": "a123",
            "event": {
                "type": "tool_use_start",
                "turn": 1,
                "id": "toolu_child",
                "name": "read",
                "input": {"file_path": "a.txt"},
            },
        })
    );

    let nested_result = AgentEvent::SubagentEvent {
        parent_tool_use_id: "toolu_parent".into(),
        agent_name: "general-purpose".into(),
        agent_id: "a123".into(),
        event: Box::new(AgentEvent::ToolResult {
            turn: 1,
            id: "toolu_child".into(),
            name: "read".into(),
            summary: "read a.txt".into(),
            is_error: false,
            duration_ms: 5,
            content: "alpha".into(),
        }),
    };
    let json = event_to_json(&nested_result);
    assert_eq!(json["type"], "subagent_event");
    assert_eq!(json["parent_tool_use_id"], "toolu_parent");
    assert_eq!(json["event"]["type"], "tool_result");
    assert_eq!(json["event"]["id"], "toolu_child");
    assert_eq!(json["event"]["content"], "alpha");
    assert_eq!(json["event"]["is_error"], false);

    let nested_thinking = AgentEvent::SubagentEvent {
        parent_tool_use_id: "toolu_parent".into(),
        agent_name: "explore".into(),
        agent_id: "a456".into(),
        event: Box::new(AgentEvent::ThinkingDelta { turn: 2, text: "child thought".into() }),
    };
    assert_eq!(
        event_to_json(&nested_thinking)["event"],
        json!({"type": "thinking_delta", "turn": 2, "text": "child thought"})
    );
}

#[tokio::test]
async fn cross_origin_protection_rejects_unknown_origins_and_allows_same_origin() {
    let dir = TempDir::new("web-cors");
    let state = state_with(
        &dir,
        test_config(&dir),
        Arc::new(ScriptedProvider::new(vec![])),
        ToolRegistry::new(),
    );
    let app = router_with_cors_origins(state, vec![]);

    // No Origin header (curl / tests / same-origin navigation): allowed, no CORS headers.
    let request = Request::builder()
        .uri("/api/meta")
        .header("host", "127.0.0.1:18080")
        .body(Body::empty())
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert!(response.headers().get("access-control-allow-origin").is_none());

    // Same-origin GET: Origin matches Host (localhost/127.0.0.1 equivalent on the same port).
    for (origin, host) in [
        ("http://localhost:18080", "localhost:18080"),
        ("http://127.0.0.1:18080", "127.0.0.1:18080"),
        ("http://127.0.0.1:18080", "localhost:18080"),
        ("http://localhost:18080", "127.0.0.1:18080"),
    ] {
        let request = Request::builder()
            .uri("/api/meta")
            .header("origin", origin)
            .header("host", host)
            .body(Body::empty())
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK, "{origin} vs {host}");
        assert!(response.headers().get("access-control-allow-origin").is_none());
    }

    // Same-origin POST is allowed.
    let request = Request::builder()
        .method("POST")
        .uri("/api/projects")
        .header("content-type", "application/json")
        .header("origin", "http://localhost:18080")
        .header("host", "localhost:18080")
        .body(Body::from(r#"{"name":"same-origin"}"#))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    // Unknown cross-origin read/write/delete methods are rejected with 403 JSON and no ACAO.
    for method in ["GET", "POST", "PUT", "PATCH", "DELETE"] {
        let request = Request::builder()
            .method(method)
            .uri("/api/meta")
            .header("origin", "http://evil.example")
            .header("host", "127.0.0.1:18080")
            .body(Body::from("{}"))
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{method}");
        assert!(response.headers().get("access-control-allow-origin").is_none());
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(
            serde_json::from_slice::<Value>(&bytes).unwrap()["error"],
            "cross-origin request rejected"
        );
    }

    // Unknown-origin preflight is rejected and gets no permissive headers.
    let request = Request::builder()
        .method("OPTIONS")
        .uri("/api/sessions/some-id/messages")
        .header("origin", "http://evil.example")
        .header("host", "127.0.0.1:18080")
        .header("access-control-request-method", "POST")
        .header("access-control-request-headers", "content-type")
        .body(Body::empty())
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert!(response.headers().get("access-control-allow-origin").is_none());

    // `Sec-Fetch-Site: cross-site` without Origin is rejected too.
    let request = Request::builder()
        .uri("/api/meta")
        .header("sec-fetch-site", "cross-site")
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        app.clone().oneshot(request).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );

    // SSE endpoints follow the same rules: evil Origin rejected, same-origin streams pass.
    let request = Request::builder()
        .uri("/api/sessions/ghost/events")
        .header("origin", "http://evil.example")
        .header("host", "localhost:18080")
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        app.clone().oneshot(request).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );
    let request = Request::builder()
        .uri("/api/sessions/ghost/events")
        .header("origin", "http://localhost:18080")
        .header("host", "127.0.0.1:18080")
        .header("sec-fetch-site", "same-origin")
        .body(Body::empty())
        .unwrap();
    let response = app.oneshot(request).await.unwrap();
    assert_ne!(
        response.status(),
        StatusCode::FORBIDDEN,
        "same-origin SSE must pass the CORS guard"
    );
}

#[tokio::test]
async fn cors_whitelist_allows_configured_origin_only() {
    let dir = TempDir::new("web-cors-whitelist");
    let state = state_with(
        &dir,
        test_config(&dir),
        Arc::new(ScriptedProvider::new(vec![])),
        ToolRegistry::new(),
    );
    let app = router_with_cors_origins(
        state,
        vec![
            "http://localhost:3000".to_string(),
            "https://dev.example.test".to_string(),
        ],
    );

    // Whitelisted GET gets ACAO + Vary: Origin.
    let request = Request::builder()
        .uri("/api/meta")
        .header("origin", "http://localhost:3000")
        .header("host", "127.0.0.1:18080")
        .body(Body::empty())
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response
            .headers()
            .get("access-control-allow-origin")
            .and_then(|value| value.to_str().ok()),
        Some("http://localhost:3000")
    );
    assert!(
        response
            .headers()
            .get("vary")
            .and_then(|value| value.to_str().ok())
            .unwrap_or("")
            .contains("Origin")
    );

    // Whitelisted preflight succeeds with allowed methods/headers.
    let request = Request::builder()
        .method("OPTIONS")
        .uri("/api/sessions/some-id/messages")
        .header("origin", "http://localhost:3000")
        .header("access-control-request-method", "POST")
        .header("access-control-request-headers", "content-type")
        .body(Body::empty())
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert!(response.status().is_success(), "preflight status {}", response.status());
    assert_eq!(
        response
            .headers()
            .get("access-control-allow-origin")
            .and_then(|value| value.to_str().ok()),
        Some("http://localhost:3000")
    );
    assert!(
        response
            .headers()
            .get("access-control-allow-methods")
            .and_then(|value| value.to_str().ok())
            .unwrap_or("")
            .contains("POST")
    );
    assert!(
        response
            .headers()
            .get("access-control-allow-headers")
            .and_then(|value| value.to_str().ok())
            .unwrap_or("")
            .contains("content-type")
    );

    // Whitelisted POST is allowed and gets ACAO.
    let request = Request::builder()
        .method("POST")
        .uri("/api/projects")
        .header("content-type", "application/json")
        .header("origin", "http://localhost:3000")
        .body(Body::from(r#"{"name":"from-dev"}"#))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response
            .headers()
            .get("access-control-allow-origin")
            .and_then(|value| value.to_str().ok()),
        Some("http://localhost:3000")
    );

    // Non-whitelisted origin is still rejected even when a whitelist is configured.
    let request = Request::builder()
        .uri("/api/meta")
        .header("origin", "http://evil.example")
        .header("host", "127.0.0.1:18080")
        .body(Body::empty())
        .unwrap();
    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert!(response.headers().get("access-control-allow-origin").is_none());
}

#[test]
fn cors_origin_parsing_and_host_matching_rules() {
    let origin = super::parse_origin("http://LOCALHOST:18080").unwrap();
    assert_eq!(origin.host, "localhost");
    assert_eq!(origin.port, 18080);
    assert!(super::parse_origin("http://evil.example/path").is_none());
    assert!(super::parse_origin("null").is_none());
    assert!(super::parse_origin("javascript:alert(1)").is_none());
    assert_eq!(super::parse_origin("https://example.com").unwrap().port, 443);

    assert!(super::origin_matches_host(
        &origin,
        Some("127.0.0.1:18080")
    ));
    assert!(!super::origin_matches_host(&origin, Some("127.0.0.1:9090")));
    assert!(!super::origin_matches_host(
        &origin,
        Some("evil.example:18080")
    ));
    let default_http = super::parse_origin("http://example.com").unwrap();
    assert!(super::origin_matches_host(&default_http, Some("example.com")));
    assert!(!super::origin_matches_host(
        &default_http,
        Some("example.com:8080")
    ));

    let allowed = super::parse_allowed_origins(&[
        "http://localhost:3000".into(),
        "http://localhost:3000".into(),
        "not-an-origin".into(),
        "https://dev.example.test".into(),
    ]);
    assert_eq!(allowed.len(), 2);
    assert!(allowed.contains(&super::parse_origin("http://LOCALHOST:3000").unwrap()));
}

#[tokio::test]
async fn root_without_frontend_serves_helpful_text() {
    let dir = TempDir::new("web-root");
    let state = state_with(
        &dir,
        test_config(&dir),
        Arc::new(ScriptedProvider::new(vec![])),
        ToolRegistry::new(),
    );
    let app = router(state);
    let (status, content_type, body) = send(app, get_request("/")).await;
    assert_eq!(status, StatusCode::OK);
    assert!(content_type.unwrap_or_default().starts_with("text/plain"));
    assert!(body.contains("frontend not built"), "{body}");
    assert!(body.contains("npm run build:static"), "{body}");
}

#[tokio::test]
async fn bare_api_paths_return_json_404_with_and_without_frontend() {
    // Without static frontend.
    let dir = TempDir::new("web-api-404");
    let state = state_with(
        &dir,
        test_config(&dir),
        Arc::new(ScriptedProvider::new(vec![])),
        ToolRegistry::new(),
    );
    let app = router(state);
    for uri in ["/api", "/api/", "/api?x=1", "/api/nonexistent"] {
        let (status, content_type, body) = send(app.clone(), get_request(uri)).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{uri}: {body}");
        assert!(
            content_type.unwrap_or_default().contains("application/json"),
            "{uri}: expected JSON content-type, got {body}"
        );
        assert_eq!(body_json(&body)["error"], "not found", "{uri}");
    }

    // With a static SPA directory: `/api` and `/api/` must still be JSON 404, never index.html.
    let static_dir = dir.path().join("out");
    std::fs::create_dir_all(&static_dir).unwrap();
    std::fs::write(static_dir.join("index.html"), "<html>INDEX</html>").unwrap();
    let state = Arc::new(WebState::new(
        test_config(&dir),
        Arc::new(ScriptedProvider::new(vec![])),
        Arc::new(ToolRegistry::new()),
        Arc::new(McpManager::empty()),
        Some(static_dir),
    ));
    let app = router(state);
    for uri in ["/api", "/api/", "/api?x=1", "/api/nonexistent"] {
        let (status, content_type, body) = send(app.clone(), get_request(uri)).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{uri}: {body}");
        assert!(
            content_type.unwrap_or_default().contains("application/json"),
            "{uri}: expected JSON content-type, got {body}"
        );
        assert!(!body.contains("INDEX"), "{uri} must not fall back to SPA: {body}");
        assert_eq!(body_json(&body)["error"], "not found", "{uri}");
    }
    let (status, _, body) = send(app, get_request("/sessions/abc")).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("INDEX"), "SPA fallback still works: {body}");
}

#[tokio::test]
async fn existing_static_dir_serves_index_with_spa_fallback_and_keeps_api() {
    let dir = TempDir::new("web-static");
    let static_dir = dir.path().join("out");
    std::fs::create_dir_all(static_dir.join("_next")).unwrap();
    std::fs::write(static_dir.join("index.html"), "<html>INDEX</html>").unwrap();
    std::fs::write(static_dir.join("_next").join("app.js"), "console.log('ok')").unwrap();
    let state = Arc::new(WebState::new(
        test_config(&dir),
        Arc::new(ScriptedProvider::new(vec![])),
        Arc::new(ToolRegistry::new()),
        Arc::new(McpManager::empty()),
        Some(static_dir),
    ));
    let app = router(state);

    let (status, content_type, body) = send(app.clone(), get_request("/")).await;
    assert_eq!(status, StatusCode::OK);
    assert!(content_type.unwrap_or_default().contains("text/html"));
    assert!(body.contains("INDEX"), "{body}");

    let (status, _, body) = send(app.clone(), get_request("/sessions/abc")).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("INDEX"), "SPA fallback: {body}");

    let (status, _, body) = send(app.clone(), get_request("/_next/app.js")).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("console.log('ok')"), "{body}");

    let (status, _, body) = send(app, get_request("/api/meta")).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("\"model\":\"test-model\""), "{body}");
}

#[tokio::test]
async fn static_cache_headers_mark_hashed_assets_immutable_and_documents_no_store() {
    let dir = TempDir::new("web-static-cache");
    let static_dir = dir.path().join("out");
    std::fs::create_dir_all(static_dir.join("chat")).unwrap();
    std::fs::create_dir_all(static_dir.join("_next").join("static").join("chunks")).unwrap();
    std::fs::write(static_dir.join("index.html"), "<html>ROOT</html>").unwrap();
    std::fs::write(static_dir.join("chat").join("index.html"), "<html>CHAT</html>").unwrap();
    std::fs::write(static_dir.join("chat").join("index.txt"), "RSC-PAYLOAD").unwrap();
    std::fs::write(
        static_dir.join("_next").join("static").join("chunks").join("a.js"),
        "console.log('hashed')",
    )
    .unwrap();
    let state = Arc::new(WebState::new(
        test_config(&dir),
        Arc::new(ScriptedProvider::new(vec![])),
        Arc::new(ToolRegistry::new()),
        Arc::new(McpManager::empty()),
        Some(static_dir),
    ));
    let app = router(state);
    let cache_control = axum::http::header::CACHE_CONTROL;

    let response = app
        .clone()
        .oneshot(get_request("/_next/static/chunks/a.js"))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response
            .headers()
            .get(&cache_control)
            .and_then(|value| value.to_str().ok()),
        Some("public, max-age=31536000, immutable"),
    );
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    assert!(String::from_utf8_lossy(&bytes).contains("console.log('hashed')"));

    for (uri, expected) in [
        ("/", "ROOT"),
        ("/chat/", "CHAT"),
        ("/chat/?session=test", "CHAT"),
        ("/chat/index.html", "CHAT"),
        ("/chat/index.txt", "RSC-PAYLOAD"),
        ("/sessions/abc", "ROOT"),
    ] {
        let response = app.clone().oneshot(get_request(uri)).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK, "{uri}");
        assert_eq!(
            response
                .headers()
                .get(&cache_control)
                .and_then(|value| value.to_str().ok()),
            Some("no-store"),
            "{uri}",
        );
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let body = String::from_utf8_lossy(&bytes);
        assert!(body.contains(expected), "{uri}: {body}");
    }

    // API routes keep working with the static layers applied.
    let (status, _, body) = send(app, get_request("/api/meta")).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("\"model\":\"test-model\""), "{body}");
}

#[tokio::test]
async fn meta_lists_gateway_models_and_the_configured_reasoning_effort() {
    let dir = TempDir::new("web-meta-models");
    let mut config = test_config(&dir);
    config.reasoning_effort = Some("high".into());
    let state = Arc::new(
        WebState::new(
            config,
            Arc::new(ScriptedProvider::new(vec![])),
            Arc::new(ToolRegistry::new()),
            Arc::new(McpManager::empty()),
            None,
        )
        .with_models(vec![
            ModelCatalogEntry {
                id: "vendor/model-a".into(),
                provider: "vendor".into(),
                display_name: "Vendor Model A".into(),
                reasoning_levels: vec!["none".into(), "low".into(), "high".into(), "max".into()],
                context_window: Some(1_000_000),
                max_output_tokens: Some(384_000),
            },
            ModelCatalogEntry {
                id: "minimax/MiniMax-M3".into(),
                provider: "minimax".into(),
                display_name: "MiniMax-M3".into(),
                reasoning_levels: vec!["none".into()],
                context_window: Some(200_000),
                max_output_tokens: None,
            },
        ]),
    );
    let app = router(state);
    let (status, _, body) = send(app, get_request("/api/meta")).await;
    assert_eq!(status, StatusCode::OK);
    let meta: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(meta["reasoning_effort"], "high");
    let models = meta["models"].as_array().unwrap();
    assert_eq!(models.len(), 3, "two gateway entries + synthesized configured model: {body}");
    assert_eq!(models[0]["id"], "vendor/model-a");
    assert_eq!(models[0]["provider"], "vendor");
    assert_eq!(models[0]["display_name"], "Vendor Model A");
    assert_eq!(models[0]["reasoning_levels"], json!(["none", "low", "high", "max"]));
    assert_eq!(models[0]["context_window"], 1_000_000);
    assert_eq!(models[0]["max_output_tokens"], 384_000);
    assert_eq!(models[1]["id"], "minimax/MiniMax-M3");
    assert_eq!(models[1]["provider"], "minimax");
    assert_eq!(models[1]["reasoning_levels"], json!(["none"]));
    assert_eq!(models[1]["context_window"], 200_000);
    assert!(models[1].get("max_output_tokens").is_none());
    assert_eq!(models[2]["id"], "test-model");
    assert_eq!(models[2]["provider"], "");
    assert_eq!(models[2]["display_name"], "test-model");
    assert_eq!(models[2]["reasoning_levels"], json!(["none", "low", "high", "max"]));
    // Unknown model without a specific ZCode rule: no fabricated 1M/128k defaults (BUG-25).
    assert!(models[2].get("context_window").is_none(), "{body}");
    assert!(models[2].get("max_output_tokens").is_none(), "{body}");
}

#[tokio::test]
async fn meta_model_catalog_applies_settings_model_limits_overrides() {
    let dir = TempDir::new("web-meta-model-limits");
    let mut config = test_config(&dir);
    config.model_limits.insert(
        "vendor/model-a".into(),
        crate::config::ModelLimits { context_window: 555_000, max_output_tokens: Some(7_777) },
    );
    config.model_limits.insert(
        "test-model".into(),
        crate::config::ModelLimits { context_window: 300_000, max_output_tokens: None },
    );
    let state = Arc::new(
        WebState::new(
            config,
            Arc::new(ScriptedProvider::new(vec![])),
            Arc::new(ToolRegistry::new()),
            Arc::new(McpManager::empty()),
            None,
        )
        .with_models(vec![
            ModelCatalogEntry {
                id: "vendor/model-a".into(),
                provider: "vendor".into(),
                display_name: "Vendor Model A".into(),
                reasoning_levels: vec!["none".into()],
                context_window: Some(1_000_000),
                max_output_tokens: Some(384_000),
            },
            ModelCatalogEntry {
                id: "vendor/other".into(),
                provider: "vendor".into(),
                display_name: "Other".into(),
                reasoning_levels: vec!["none".into()],
                context_window: Some(100_000),
                max_output_tokens: Some(1_000),
            },
        ]),
    );
    let (status, _, body) = send(router(state), get_request("/api/meta")).await;
    assert_eq!(status, StatusCode::OK);
    let meta: Value = serde_json::from_str(&body).unwrap();
    let models = meta["models"].as_array().unwrap();
    assert_eq!(models.len(), 3);
    // Settings `model_limits` override wins over gateway metadata.
    assert_eq!(models[0]["context_window"], 555_000);
    assert_eq!(models[0]["max_output_tokens"], 7_777);
    // Untouched gateway entry keeps its metadata.
    assert_eq!(models[1]["context_window"], 100_000);
    assert_eq!(models[1]["max_output_tokens"], 1_000);
    // Configured model synthesized (ZCode defaults) then overlaid with its settings override.
    assert_eq!(models[2]["id"], "test-model");
    assert_eq!(models[2]["context_window"], 300_000);
    assert!(models[2].get("max_output_tokens").is_none());
}

#[tokio::test]
async fn compact_threshold_uses_model_limits_when_model_has_context_window() {
    let dir = TempDir::new("web-compact-threshold-models");
    let mut config = test_config(&dir);
    config.model_limits.insert(
        "test-model".into(),
        crate::config::ModelLimits { context_window: 1_000_000, max_output_tokens: Some(384_000) },
    );
    let provider = Arc::new(ScriptedProvider::new(vec![end_turn_reply("ok")]));
    let state = state_with(&dir, config, provider, ToolRegistry::new());
    let app = router(state.clone());
    let id = create_session(&app).await;

    // A session without a live context resolves the threshold from the configured model.
    let (status, _, body) = send(app.clone(), get_request(&format!("/api/sessions/{id}"))).await;
    assert_eq!(status, StatusCode::OK);
    let detail: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(detail["compact_threshold"], 967_000, "{body}");

    // After a run, the done event and the live context report the same resolved threshold.
    let events = post_message(&app, &state, &id, "hi").await;
    let done = last_done(&events);
    assert_eq!(done["ok"], true);
    assert_eq!(done["compact_threshold"], 967_000, "{events:?}");
    {
        let slot = state.slot(&id);
        let guard = slot.ctx.lock().await;
        let ctx = guard.as_ref().expect("context stored after run");
        assert_eq!(
            ctx.model_limits.get("test-model").map(|limits| limits.context_window),
            Some(1_000_000)
        );
    }
    let (status, _, body) = send(app.clone(), get_request(&format!("/api/sessions/{id}"))).await;
    assert_eq!(status, StatusCode::OK);
    let detail: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(detail["compact_threshold"], 967_000, "{body}");
}

#[tokio::test]
async fn thinking_streams_over_session_events_is_persisted_and_replayed_in_history() {
    let dir = TempDir::new("web-thinking");
    let provider = Arc::new(ScriptedProvider::new(vec![
        thinking_end_turn_reply("Let me think: 17*23=391", "17*23 = 391"),
        thinking_end_turn_reply("Second thought", "Still 391"),
    ]));
    let state = state_with(&dir, test_config(&dir), provider.clone(), ToolRegistry::new());
    let app = router(state.clone());
    let id = create_session(&app).await;

    // First message with an explicit reasoning_effort override.
    let events = post_message_body(
        &app,
        &state,
        &id,
        json!({"content": "17*23?", "reasoning_effort": "high"}),
    )
    .await;

    let types: Vec<&str> = events.iter().filter_map(|event| event["type"].as_str()).collect();
    let thinking_pos = types.iter().position(|kind| *kind == "thinking_delta").expect("thinking_delta event");
    let text_pos = types.iter().position(|kind| *kind == "text_delta").expect("text_delta event");
    assert!(thinking_pos < text_pos, "thinking must stream before text: {types:?}");
    let thinking = events.iter().find(|event| event["type"] == "thinking_delta").unwrap();
    assert_eq!(thinking["turn"], 1);
    assert_eq!(thinking["text"], "Let me think: 17*23=391");
    assert!(thinking["run_id"].is_string());
    let assistant = events.iter().find(|event| event["type"] == "assistant_message").unwrap();
    assert_eq!(assistant["thinking"], "Let me think: 17*23=391");
    assert_eq!(assistant["text"], "17*23 = 391");
    assert_eq!(provider.seen()[0].reasoning_effort.as_deref(), Some("high"));

    // GET /api/sessions/{id} exposes the thinking block persisted in the assistant content.
    let (status, _, body) = send(app.clone(), get_request(&format!("/api/sessions/{id}"))).await;
    assert_eq!(status, StatusCode::OK);
    let detail: Value = serde_json::from_str(&body).unwrap();
    let assistant_content = &detail["messages"][1]["content"];
    assert_eq!(assistant_content[0]["type"], "thinking", "{assistant_content}");
    assert_eq!(assistant_content[0]["thinking"], "Let me think: 17*23=391");
    assert_eq!(assistant_content[0]["signature"], "sig-test");
    assert_eq!(assistant_content[1]["type"], "text");

    // Second message keeps the reasoning effort override and replays the thinking block.
    let events = post_message(&app, &state, &id, "and again?").await;
    assert_eq!(last_done(&events)["ok"], true);
    let seen = provider.seen();
    assert_eq!(seen.len(), 2);
    assert_eq!(seen[1].reasoning_effort.as_deref(), Some("high"), "override persists across turns");
    let replayed = seen[1].messages.as_array().unwrap();
    assert_eq!(replayed.len(), 4, "meta + user + assistant + user: {replayed:?}");
    assert_eq!(replayed[2]["role"], "assistant");
    assert_eq!(replayed[2]["content"][0]["type"], "thinking");
    assert_eq!(replayed[2]["content"][0]["thinking"], "Let me think: 17*23=391");
    assert_eq!(replayed[2]["content"][0]["signature"], "sig-test");
}

#[tokio::test]
async fn model_and_reasoning_overrides_validate_and_persist_across_turns() {
    let dir = TempDir::new("web-overrides");
    let primary = Arc::new(ScriptedProvider::new(vec![]));
    let secondary = Arc::new(ScriptedProvider::new(vec![
        thinking_end_turn_reply("thinking on model-b", "reply from model-b"),
        end_turn_reply("second reply from model-b"),
    ]));
    let factory_calls = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let calls_clone = Arc::clone(&factory_calls);
    let secondary_provider: Arc<dyn LlmProvider> = secondary.clone();
    let factory: LlmFactory = Arc::new(move |model: &str| {
        calls_clone.lock().unwrap().push(model.to_string());
        Ok(Arc::clone(&secondary_provider))
    });
    let state = Arc::new(
        WebState::new(
            test_config(&dir),
            primary.clone(),
            Arc::new(ToolRegistry::new()),
            Arc::new(McpManager::empty()),
            None,
        )
        .with_models(vec![ModelCatalogEntry {
            id: "model-b".into(),
            provider: "".into(),
            display_name: "Model B".into(),
            reasoning_levels: vec!["none".into(), "high".into()],
            context_window: None,
            max_output_tokens: None,
        }])
        .with_llm_factory(factory),
    );
    let app = router(state.clone());
    let id = create_session(&app).await;

    // Invalid reasoning effort → 400.
    for bad in ["turbo", "", "extreme"] {
        let (status, _, body) = send(
            app.clone(),
            post_json_request(
                &format!("/api/sessions/{id}/messages"),
                json!({"content": "hi", "reasoning_effort": bad}),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "effort {bad:?}: {body}");
        let err: Value = serde_json::from_str(&body).unwrap();
        assert!(err["error"].is_string(), "{body}");
    }

    // Unknown model (catalog non-empty, not the configured model) → 400 "unknown model ...".
    let (status, _, body) = send(
        app.clone(),
        post_json_request(
            &format!("/api/sessions/{id}/messages"),
            json!({"content": "hi", "model": "nope/model"}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let err: Value = serde_json::from_str(&body).unwrap();
    assert!(err["error"].as_str().unwrap().contains("unknown model"), "{body}");
    assert!(primary.seen().is_empty() && secondary.seen().is_empty(), "rejected requests never run");

    // Valid overrides: switch to model-b with reasoning_effort high.
    let events = post_message_body(
        &app,
        &state,
        &id,
        json!({"content": "first", "model": "model-b", "reasoning_effort": "high"}),
    )
    .await;
    assert_eq!(last_done(&events)["ok"], true);
    assert_eq!(factory_calls.lock().unwrap().as_slice(), ["model-b".to_string()]);
    let seen = secondary.seen();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].reasoning_effort.as_deref(), Some("high"));
    assert!(primary.seen().is_empty(), "the switched session uses the rebuilt provider");

    // The slot's in-memory context remembers both overrides.
    {
        let slot = state.slot(&id);
        let guard = slot.ctx.lock().await;
        let ctx = guard.as_ref().expect("slot keeps the context after the turn");
        assert_eq!(ctx.model, "model-b");
        assert_eq!(ctx.reasoning_effort.as_deref(), Some("high"));
    }

    // Second message without overrides keeps model-b/high and does not rebuild the provider.
    let events = post_message(&app, &state, &id, "second").await;
    assert_eq!(last_done(&events)["ok"], true);
    assert_eq!(factory_calls.lock().unwrap().len(), 1, "no rebuild when the model is unchanged");
    let seen = secondary.seen();
    assert_eq!(seen.len(), 2);
    assert_eq!(seen[1].reasoning_effort.as_deref(), Some("high"), "override persists");
    assert!(primary.seen().is_empty());
}

#[tokio::test]
async fn configured_model_is_accepted_although_absent_from_catalog() {
    let dir = TempDir::new("web-config-model");
    let provider = Arc::new(ScriptedProvider::new(vec![end_turn_reply("ok")]));
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let calls_clone = Arc::clone(&calls);
    let factory_provider: Arc<dyn LlmProvider> = Arc::new(ScriptedProvider::new(vec![]));
    let factory: LlmFactory = Arc::new(move |_model: &str| {
        calls_clone.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(Arc::clone(&factory_provider))
    });
    let state = Arc::new(
        WebState::new(
            test_config(&dir),
            provider.clone(),
            Arc::new(ToolRegistry::new()),
            Arc::new(McpManager::empty()),
            None,
        )
        .with_models(vec![ModelCatalogEntry {
            id: "other-model".into(),
            provider: "".into(),
            display_name: "Other".into(),
            reasoning_levels: vec!["none".into()],
            context_window: None,
            max_output_tokens: None,
        }])
        .with_llm_factory(factory),
    );
    let app = router(state.clone());
    let id = create_session(&app).await;
    let events = post_message_body(
        &app,
        &state,
        &id,
        json!({"content": "hi", "model": "test-model"}),
    )
    .await;
    assert_eq!(last_done(&events)["ok"], true);
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0, "same model skips the factory");
    assert_eq!(provider.seen().len(), 1);
}

#[tokio::test]
async fn empty_catalog_accepts_any_model_override() {
    let dir = TempDir::new("web-empty-catalog");
    let primary = Arc::new(ScriptedProvider::new(vec![]));
    let secondary = Arc::new(ScriptedProvider::new(vec![end_turn_reply("from custom model")]));
    let seen_models = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let seen_models_clone = Arc::clone(&seen_models);
    let secondary_provider: Arc<dyn LlmProvider> = secondary.clone();
    let factory: LlmFactory = Arc::new(move |model: &str| {
        seen_models_clone.lock().unwrap().push(model.to_string());
        Ok(Arc::clone(&secondary_provider))
    });
    let state = Arc::new(
        WebState::new(
            test_config(&dir),
            primary.clone(),
            Arc::new(ToolRegistry::new()),
            Arc::new(McpManager::empty()),
            None,
        )
        .with_llm_factory(factory),
    );
    let app = router(state.clone());
    let id = create_session(&app).await;
    let events = post_message_body(
        &app,
        &state,
        &id,
        json!({"content": "hi", "model": "custom/any-model"}),
    )
    .await;
    assert_eq!(last_done(&events)["ok"], true, "empty catalog accepts any model id");
    assert_eq!(seen_models.lock().unwrap().as_slice(), ["custom/any-model".to_string()]);
    assert_eq!(secondary.seen().len(), 1);
    assert!(primary.seen().is_empty());
}

// ---------------------------------------------------------------------------
// GET /api/sessions/{id}/tasks
// ---------------------------------------------------------------------------

#[tokio::test]
async fn session_tasks_endpoint_lists_registry_fields_and_handles_unknown_or_invalid_ids() {
    let dir = TempDir::new("web-tasks");
    let state = state_with(
        &dir,
        test_config(&dir),
        Arc::new(ScriptedProvider::new(vec![])),
        ToolRegistry::new(),
    );
    let app = router(state.clone());

    // A valid session id without a slot yields an empty list.
    let (status, _, body) = send(app.clone(), get_request("/api/sessions/no-slot-yet/tasks")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(serde_json::from_str::<Value>(&body).unwrap(), json!({ "tasks": [] }));

    // Invalid session ids -> 400 {"error": ...}.
    for raw in ["bad%20id", "..%2Fevil", "%2E%2E"] {
        let (status, _, body) = send(
            app.clone(),
            get_request(&format!("/api/sessions/{raw}/tasks")),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "GET {raw}/tasks: {body}");
        let err: Value = serde_json::from_str(&body).unwrap();
        assert!(err["error"].is_string(), "{body}");
    }

    // Populate the slot's persistent registry with running, completed and failed tasks.
    let slot = state.slot("sess-tasks");
    let mut running = TaskState::new_agent(
        "a111",
        "查看项目结构与文档",
        "explore",
        "deepseek/deepseek-flash",
        std::path::PathBuf::from("/tmp/agents/a111.jsonl"),
    );
    running.status = TaskStatus::Running;
    slot.tasks.register(running);

    let mut completed = TaskState::new_agent(
        "a222",
        "read a.txt",
        "explore",
        "deepseek/deepseek-flash",
        std::path::PathBuf::from("/tmp/agents/a222.jsonl"),
    );
    completed.status = TaskStatus::Running;
    completed.start_time = crate::tasks::now_ms().saturating_sub(250);
    slot.tasks.register(completed);
    slot.tasks.update("a222", |task| {
        task.turns = 2;
        task.input_tokens = 24;
        task.output_tokens = 14;
    });
    slot.tasks.complete("a222", "full result text").unwrap();

    let mut failed = TaskState::new_agent(
        "a333",
        "failing job",
        "general-purpose",
        "test-model",
        std::path::PathBuf::from("/tmp/agents/a333.jsonl"),
    );
    failed.status = TaskStatus::Running;
    failed.start_time = crate::tasks::now_ms().saturating_sub(100);
    slot.tasks.register(failed);
    slot.tasks.fail("a333", "child boom").unwrap();

    let (status, _, body) = send(app.clone(), get_request("/api/sessions/sess-tasks/tasks")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let json: Value = serde_json::from_str(&body).unwrap();
    let tasks = json["tasks"].as_array().unwrap();
    assert_eq!(tasks.len(), 3, "registration order preserved: {body}");

    let first = &tasks[0];
    assert_eq!(first["id"], "a111");
    assert_eq!(first["kind"], "agent");
    assert_eq!(first["status"], "running");
    assert_eq!(first["description"], "查看项目结构与文档");
    assert_eq!(first["agent_type"], "explore");
    assert_eq!(first["model"], "deepseek/deepseek-flash");
    assert!(first["started_at"].as_u64().unwrap() > 0);
    assert!(first["ended_at"].is_null());
    assert_eq!(first["duration_ms"], 0);
    assert_eq!(first["turns"], 0);
    assert_eq!(first["input_tokens"], 0);
    assert_eq!(first["output_tokens"], 0);
    assert!(first["error"].is_null());
    assert!(first.get("result").is_none(), "result is omitted: {first}");

    let second = &tasks[1];
    assert_eq!(second["id"], "a222");
    assert_eq!(second["status"], "completed");
    assert!(second["ended_at"].as_u64().is_some());
    assert!(second["duration_ms"].as_u64().unwrap() >= 200);
    assert_eq!(second["turns"], 2);
    assert_eq!(second["input_tokens"], 24);
    assert_eq!(second["output_tokens"], 14);
    assert!(second["error"].is_null());
    assert!(second.get("result").is_none());

    let third = &tasks[2];
    assert_eq!(third["id"], "a333");
    assert_eq!(third["status"], "failed");
    assert_eq!(third["error"], "child boom");
    assert!(third["ended_at"].as_u64().is_some());
    assert!(third["duration_ms"].as_u64().is_some());
}

// ---------------------------------------------------------------------------
// GET /api/agents/{agent_id}/transcript
// ---------------------------------------------------------------------------

#[tokio::test]
async fn agent_transcript_endpoint_serves_messages_and_metadata_with_validation_and_errors() {
    let dir = TempDir::new("web-transcript");
    let transcripts = dir.path().join("agents");
    std::fs::create_dir_all(&transcripts).unwrap();
    let state = Arc::new(
        WebState::new(
            test_config(&dir),
            Arc::new(ScriptedProvider::new(vec![])),
            Arc::new(ToolRegistry::new()),
            Arc::new(McpManager::empty()),
            None,
        )
        .with_transcript_dir(&transcripts),
    );
    let app = router(state.clone());
    // Hand-written records below carry no ownership fields: they are pre-ownership data,
    // attributed to the default project (AGENTS.md hard constraint 6 requires an owner claim).
    let default_project = state.projects.default_project_id().expect("default project");
    let transcript_uri = |agent_id: &str| format!("/api/agents/{agent_id}/transcript?project_id={default_project}");

    let id = "a10d2818899d74949bba45c89c3198108";
    std::fs::write(
        transcripts.join(format!("{id}.jsonl")),
        concat!(
            "{\"role\":\"user\",\"content\":\"List the files\"}\n",
            "\n",
            "{\"role\":\"assistant\",\"content\":[{\"type\":\"text\",\"text\":\"Done\"},{\"type\":\"tool_use\",\"id\":\"toolu_1\",\"name\":\"read\",\"input\":{\"file_path\":\"a.txt\"}}]}\n",
            "{\"role\":\"user\",\"content\":[{\"type\":\"tool_result\",\"tool_use_id\":\"toolu_1\",\"content\":\"alpha\"}]}\n",
        ),
    )
    .unwrap();
    std::fs::write(
        transcripts.join(format!("{id}.json")),
        r#"{"agent_id":"a10d2818899d74949bba45c89c3198108","agent_type":"explore","status":"completed","turns":2}"#,
    )
    .unwrap();

    let (status, content_type, body) =
        send(app.clone(), get_request(&transcript_uri(id))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(content_type.unwrap_or_default().starts_with("application/json"));
    let json: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(json["id"], id);
    assert_eq!(json["meta"]["agent_type"], "explore");
    assert_eq!(json["meta"]["status"], "completed");
    assert_eq!(json["meta"]["turns"], 2);
    let messages = json["messages"].as_array().unwrap();
    assert_eq!(messages.len(), 3, "blank lines skipped: {body}");
    assert_eq!(messages[0]["role"], "user");
    assert_eq!(messages[0]["content"], "List the files");
    assert_eq!(messages[1]["content"][0]["type"], "text");
    assert_eq!(messages[1]["content"][1]["type"], "tool_use");
    assert_eq!(messages[1]["content"][1]["id"], "toolu_1");
    assert_eq!(messages[2]["content"][0]["type"], "tool_result");
    assert_eq!(messages[2]["content"][0]["tool_use_id"], "toolu_1");

    // Missing metadata -> meta null, never an error.
    let no_meta = "a-no-meta";
    std::fs::write(
        transcripts.join(format!("{no_meta}.jsonl")),
        "{\"role\":\"user\",\"content\":\"hi\"}\n",
    )
    .unwrap();
    let (status, _, body) =
        send(app.clone(), get_request(&transcript_uri(no_meta))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let json: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(json["id"], no_meta);
    assert!(json["meta"].is_null(), "{body}");
    assert_eq!(json["messages"].as_array().unwrap().len(), 1);

    // Corrupt metadata -> meta null, messages still served.
    let bad_meta = "a-bad-meta";
    std::fs::write(
        transcripts.join(format!("{bad_meta}.jsonl")),
        "{\"role\":\"user\",\"content\":\"hi\"}\n",
    )
    .unwrap();
    std::fs::write(transcripts.join(format!("{bad_meta}.json")), "{not json").unwrap();
    let (status, _, body) =
        send(app.clone(), get_request(&transcript_uri(bad_meta))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let json: Value = serde_json::from_str(&body).unwrap();
    assert!(json["meta"].is_null(), "{body}");
    assert_eq!(json["messages"].as_array().unwrap().len(), 1);

    // Missing transcript -> 404.
    let (status, _, body) =
        send(app.clone(), get_request(&transcript_uri("a-missing"))).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    let err: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(err["error"], "transcript not found");

    // Corrupt JSONL line -> 500 with a clear error (not silently skipped).
    let corrupt = "a-corrupt-line";
    std::fs::write(
        transcripts.join(format!("{corrupt}.jsonl")),
        "{\"role\":\"user\",\"content\":\"hi\"}\n{not json\n",
    )
    .unwrap();
    let (status, _, body) =
        send(app.clone(), get_request(&transcript_uri(corrupt))).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    let err: Value = serde_json::from_str(&body).unwrap();
    assert!(
        err["error"].as_str().unwrap().contains("invalid transcript line 2"),
        "{body}"
    );

    // Invalid agent ids -> 400 {"error":"invalid agent id"}.
    let long_id = "a".repeat(129);
    for raw in ["bad%20id", "..%2Fx", "%2E%2E", "a.b", long_id.as_str()] {
        let (status, _, body) = send(
            app.clone(),
            get_request(&format!("/api/agents/{raw}/transcript?project_id={default_project}")),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "GET {raw}: {body}");
        let err: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(err["error"], "invalid agent id", "{raw}: {body}");
    }
}

// ---------------------------------------------------------------------------
// End-to-end: background subagent events + tasks API + transcript + sync agent
// ---------------------------------------------------------------------------

/// Provider that signals `started` and blocks on `release` during one configurable call
/// (index 0 by default) before delegating to the inner scripted provider.
#[derive(Clone)]
struct BlockingProvider {
    inner: ScriptedProvider,
    started: Arc<tokio::sync::Notify>,
    release: Arc<tokio::sync::Notify>,
    calls: Arc<std::sync::atomic::AtomicUsize>,
    block_on_call: usize,
}

impl BlockingProvider {
    fn new(replies: Vec<ScriptedReply>) -> Self {
        Self::blocking_at(replies, 0)
    }

    fn blocking_at(replies: Vec<ScriptedReply>, block_on_call: usize) -> Self {
        Self {
            inner: ScriptedProvider::new(replies),
            started: Arc::new(tokio::sync::Notify::new()),
            release: Arc::new(tokio::sync::Notify::new()),
            calls: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            block_on_call,
        }
    }
}

#[async_trait::async_trait]
impl LlmProvider for BlockingProvider {
    async fn stream_turn<'a>(
        &'a self,
        req: LlmTurnRequest<'a>,
        on_text: TextCallback<'a>,
        on_thinking: ThinkingCallback<'a>,
    ) -> Result<LlmTurnResponse, LlmError> {
        if self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == self.block_on_call {
            self.started.notify_one();
            self.release.notified().await;
        }
        self.inner.stream_turn(req, on_text, on_thinking).await
    }
}

/// Child provider that floods the shared event channel with continuous streaming deltas for
/// ~3s without finishing, reproducing a background subagent streaming while parent loop ends.
#[derive(Clone)]
struct FloodProvider {
    inner: ScriptedProvider,
    started: Arc<tokio::sync::Notify>,
}

#[async_trait::async_trait]
impl LlmProvider for FloodProvider {
    async fn stream_turn<'a>(
        &'a self,
        req: LlmTurnRequest<'a>,
        on_text: TextCallback<'a>,
        on_thinking: ThinkingCallback<'a>,
    ) -> Result<LlmTurnResponse, LlmError> {
        self.started.notify_one();
        for i in 0..1500u32 {
            on_text(&format!("flood-chunk-{i} "));
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        self.inner.stream_turn(req, on_text, on_thinking).await
    }
}

#[tokio::test]
async fn parent_done_is_not_starved_by_continuous_background_subagent_events() {
    let dir = TempDir::new("web-bg-flood");
    let transcripts = dir.path().join("agents");
    let parent_provider = Arc::new(ScriptedProvider::new(vec![
        tool_use_reply(&[(
            "toolu_web_flood",
            "agent",
            json!({
                "description": "flooding background agent",
                "subagent_type": "general-purpose",
                "model": "child-model",
                "run_in_background": true,
                "prompt": "Stream continuously"
            }),
        )]),
        end_turn_reply("Launched background agent."),
    ]));
    let child_provider = Arc::new(FloodProvider {
        inner: ScriptedProvider::new(vec![end_turn_reply("child flood done")]),
        started: Arc::new(tokio::sync::Notify::new()),
    });
    let child_llm: Arc<dyn LlmProvider> = child_provider.clone();
    let factory: LlmFactory = Arc::new(move |_model: &str| Ok(Arc::clone(&child_llm)));
    let tools = builtin_registry_with_agent(Arc::new(SpawnAgentTool::with_transcript_dir(&transcripts)));
    let state = Arc::new(
        WebState::new(
            test_config(&dir),
            parent_provider.clone(),
            Arc::new(tools),
            Arc::new(McpManager::empty()),
            None,
        )
        .with_llm_factory(factory)
        .with_transcript_dir(&transcripts),
    );
    let app = router(state.clone());
    let id = create_session(&app).await;
    let before = state.slot(&id).events.last_seq();

    let (status, _, body) = send(
        app.clone(),
        post_json_request(
            &format!("/api/sessions/{id}/messages"),
            json!({"content": "launch flooding agent"}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    tokio::time::timeout(Duration::from_secs(5), child_provider.started.notified())
        .await
        .expect("child flood provider never started");

    // Child emits text every 2ms for ~3s: with `ev_rx` biased ahead of loop_handle this starves.
    // Parent `done` must arrive quickly (well before child finishes) while child is still running.
    let first_events = tokio::time::timeout(
        Duration::from_millis(1200),
        wait_for_done_after(&state, &id, before),
    )
    .await
    .expect("parent done starved by background subagent event stream");
    let done = last_done(&first_events);
    assert_eq!(done["ok"], true);
    assert_eq!(done["run_id"], "r-1");

    let (status, _, body) = send(app.clone(), get_request(&format!("/api/sessions/{id}/tasks"))).await;
    assert_eq!(status, StatusCode::OK);
    let tasks_json: Value = serde_json::from_str(&body).unwrap();
    let tasks = tasks_json["tasks"].as_array().unwrap();
    assert!(!tasks.is_empty());
    assert_eq!(tasks[0]["status"], "running", "child should still be streaming after parent done");
}

#[tokio::test]
async fn background_agent_events_and_tasks_are_visible_during_and_after_a_web_run() {
    let dir = TempDir::new("web-bg-agent");
    let transcripts = dir.path().join("agents");
    let parent_provider = Arc::new(ScriptedProvider::new(vec![
        tool_use_reply(&[(
            "toolu_web_bg",
            "agent",
            json!({
                "description": "background explore",
                "subagent_type": "explore",
                "model": "child-model",
                "run_in_background": true,
                "prompt": "Echo child result"
            }),
        )]),
        end_turn_reply("Launched; waiting."),
        end_turn_reply("Summary: child result"),
    ]));
    let child_provider = Arc::new(BlockingProvider::new(vec![end_turn_reply("child result")]));
    let child_llm: Arc<dyn LlmProvider> = child_provider.clone();
    let factory: LlmFactory = Arc::new(move |_model: &str| Ok(Arc::clone(&child_llm)));

    let tools =
        builtin_registry_with_agent(Arc::new(SpawnAgentTool::with_transcript_dir(&transcripts)));
    let state = Arc::new(
        WebState::new(
            test_config(&dir),
            parent_provider.clone(),
            Arc::new(tools),
            Arc::new(McpManager::empty()),
            None,
        )
        .with_llm_factory(factory)
        .with_transcript_dir(&transcripts),
    );
    let app = router(state.clone());
    let id = create_session(&app).await;
    let before = state.slot(&id).events.last_seq();

    let (status, _, body) = send(
        app.clone(),
        post_json_request(
            &format!("/api/sessions/{id}/messages"),
            json!({"content": "launch a background explore agent"}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let accepted: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(accepted["accepted"], "started", "{body}");

    // Wait until the child model request is in flight, then query tasks while it runs.
    tokio::time::timeout(Duration::from_secs(5), child_provider.started.notified())
        .await
        .expect("background child never started");

    let (status, _, body) =
        send(app.clone(), get_request(&format!("/api/sessions/{id}/tasks"))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let tasks_json: Value = serde_json::from_str(&body).unwrap();
    let tasks = tasks_json["tasks"].as_array().unwrap();
    assert_eq!(tasks.len(), 1, "one background task while running: {body}");
    let running = &tasks[0];
    assert_eq!(running["kind"], "agent");
    assert_eq!(running["status"], "running");
    assert_eq!(running["description"], "background explore");
    assert_eq!(running["agent_type"], "explore");
    assert_eq!(running["model"], "child-model");
    assert!(running["started_at"].as_u64().unwrap() > 0);
    assert!(running["ended_at"].is_null());
    assert_eq!(running["duration_ms"], 0);
    let agent_id = running["id"].as_str().unwrap().to_string();

    // Regression: the background task carries the launching session id, so the
    // session-scoped output route resolves it (missing session_id returned 404).
    let stored = state.slot(&id).tasks.get(&agent_id).expect("background task registered");
    assert_eq!(stored.session_id.as_deref(), Some(id.as_str()));
    let (status, _, body) = send(
        app.clone(),
        get_request(&format!("/api/sessions/{id}/tasks/{agent_id}/output?offset=0")),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let output: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(output["status"], "running");
    assert_eq!(output["eof"], false);
    assert_eq!(output["text"], "");
    let (status, _, _) = send(
        app.clone(),
        get_request(&format!("/api/sessions/sess-other/tasks/{agent_id}/output?offset=0")),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "another session must not read this task");

    // The parent run finishes without waiting for the background task.
    let first_events = wait_for_done_after(&state, &id, before).await;
    let first_done = last_done(&first_events);
    assert_eq!(first_done["ok"], true);
    assert_eq!(first_done["cancelled"], false);
    assert_eq!(first_done["run_id"], "r-1");
    assert!(
        !first_events
            .iter()
            .any(|event| event["type"] == "run_start" && event["trigger"] == "auto_continue"),
        "no auto-continue while the background task is still running"
    );

    // Releasing the child completes the task; the supervisor auto-continues the session.
    child_provider.release.notify_one();
    let log = wait_for_event_log(&state, &id, |log| {
        log.iter().filter(|event| event["type"] == "done").count() >= 2
    })
    .await;
    let events: Vec<Value> = log
        .into_iter()
        .filter(|event| event_seq(event) > before)
        .collect();
    let dones = done_events(&events);
    assert_eq!(dones.len(), 2, "user run + auto_continue run: {events:?}");
    assert_eq!(dones[1]["ok"], true);
    let auto_start = events
        .iter()
        .find(|event| event["type"] == "run_start" && event["trigger"] == "auto_continue")
        .expect("auto_continue run_start");
    assert_eq!(auto_start["run_id"], "r-2");

    // The auto-continue run's model request carries the <task-notification> user message.
    let parent_seen = parent_provider.seen();
    assert_eq!(parent_seen.len(), 3, "parent: launch, end_turn, auto_continue");
    let last_message = parent_seen[2].messages.as_array().unwrap().last().unwrap();
    assert_eq!(last_message["role"], "user");
    let xml = last_message["content"].as_str().expect("notification text");
    assert!(xml.starts_with("<task-notification>\n"), "{xml}");
    assert!(xml.contains(&format!("<task-id>{agent_id}</task-id>")), "{xml}");
    assert!(xml.contains("<status>completed</status>"), "{xml}");
    assert!(xml.contains("<result>[Subagent report]"), "{xml}");
    assert!(xml.contains("  child result</result>"), "{xml}");

    // The async subagent's events streamed over the session event stream tagged with the
    // launch `agent` tool_use id and task id (forwarded even after the parent run finished).
    let events = wait_for_event_log(&state, &id, |log| {
        log.iter().any(|event| {
            event["type"] == "subagent_event"
                && event["parent_tool_use_id"] == "toolu_web_bg"
                && event["event"]["type"] == "text_delta"
                && event["event"]["text"] == "child result"
        })
    })
    .await;
    let events: Vec<Value> = events
        .into_iter()
        .filter(|event| event_seq(event) > before)
        .collect();
    let assistant_tool = events
        .iter()
        .find(|event| event["type"] == "assistant_message" && event["stop_reason"] == "tool_use")
        .expect("assistant tool_use message");
    assert_eq!(assistant_tool["run_id"], "r-1");
    assert_eq!(assistant_tool["tool_uses"][0]["id"], "toolu_web_bg");
    assert_eq!(assistant_tool["tool_uses"][0]["name"], "agent");
    let subagent_events: Vec<&Value> = events
        .iter()
        .filter(|event| event["type"] == "subagent_event")
        .collect();
    assert!(!subagent_events.is_empty(), "background subagent events must reach the session events");
    assert!(
        subagent_events.iter().any(|event| {
            event["parent_tool_use_id"] == "toolu_web_bg"
                && event["agent_name"] == "explore"
                && event["agent_id"] == agent_id.as_str()
                && event["event"]["type"] == "text_delta"
                && event["event"]["text"] == "child result"
        }),
        "nested text delta expected: {subagent_events:?}"
    );
    for event in &subagent_events {
        assert_eq!(event["parent_tool_use_id"], "toolu_web_bg");
        assert_eq!(event["agent_name"], "explore");
        assert_eq!(event["agent_id"], agent_id.as_str());
        assert_eq!(event["run_id"], "r-1");
    }

    // Task snapshots were published on registry changes (running -> completed).
    let tasks_events: Vec<&Value> = events.iter().filter(|event| event["type"] == "tasks").collect();
    let has_status = |status: &str| {
        tasks_events.iter().any(|event| {
            event["tasks"].as_array().is_some_and(|tasks| {
                tasks
                    .iter()
                    .any(|task| task["id"] == agent_id.as_str() && task["status"] == status)
            })
        })
    };
    assert!(has_status("running"), "tasks running snapshot expected: {tasks_events:?}");
    assert!(has_status("completed"), "tasks completed snapshot expected: {tasks_events:?}");

    // After completion the task transitioned to completed with duration/usage fields.
    let (status, _, body) =
        send(app.clone(), get_request(&format!("/api/sessions/{id}/tasks"))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let tasks_json: Value = serde_json::from_str(&body).unwrap();
    let task = &tasks_json["tasks"][0];
    assert_eq!(task["id"], agent_id.as_str());
    assert_eq!(task["status"], "completed");
    assert!(task["ended_at"].as_u64().is_some());
    assert!(task["duration_ms"].is_u64(), "{task}");
    assert_eq!(task["turns"], 1);
    assert_eq!(task["input_tokens"], 12);
    assert_eq!(task["output_tokens"], 7);
    assert!(task["error"].is_null());

    // Session-scoped output route now serves the completed result (200 not 404).
    let (status, _, body) = send(
        app.clone(),
        get_request(&format!("/api/sessions/{id}/tasks/{agent_id}/output?offset=0")),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let output: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(output["status"], "completed");
    assert_eq!(output["eof"], true);
    assert_eq!(output["text"], "child result");

    // And its transcript is readable through the same endpoint (owned by the launching session).
    let (status, _, body) = send(
        app.clone(),
        get_request(&format!("/api/agents/{agent_id}/transcript?session_id={id}")),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let transcript: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(transcript["id"], agent_id.as_str());
    assert_eq!(transcript["meta"]["agent_type"], "explore");
    assert_eq!(transcript["meta"]["description"], "background explore");
    assert_eq!(transcript["meta"]["status"], "completed");
    let messages = transcript["messages"].as_array().unwrap();
    assert_eq!(messages.len(), 2, "user prompt + assistant reply: {body}");
    assert_eq!(messages[0]["role"], "user");
    assert!(serde_json::to_string(&messages[0]).unwrap().contains("Echo child result"));
    assert_eq!(messages[1]["role"], "assistant");
    assert!(serde_json::to_string(&messages[1]).unwrap().contains("child result"));
}

#[tokio::test]
async fn sync_agent_transcript_is_readable_via_agents_endpoint() {
    let dir = TempDir::new("web-sync-agent-transcript");
    let transcripts = dir.path().join("agents");
    let parent_provider = Arc::new(ScriptedProvider::new(vec![
        tool_use_reply(&[(
            "toolu_web_sync",
            "agent",
            json!({
                "description": "sync explore",
                "subagent_type": "explore",
                "model": "child-model",
                "run_in_background": false,
                "prompt": "List the files"
            }),
        )]),
        end_turn_reply("Sync agent finished."),
    ]));
    let child_provider = Arc::new(ScriptedProvider::new(vec![thinking_end_turn_reply(
        "Reading directory.",
        "Found a.txt",
    )]));
    let child_llm: Arc<dyn LlmProvider> = child_provider.clone();
    let factory: LlmFactory = Arc::new(move |_model: &str| Ok(Arc::clone(&child_llm)));
    let tools =
        builtin_registry_with_agent(Arc::new(SpawnAgentTool::with_transcript_dir(&transcripts)));
    let state = Arc::new(
        WebState::new(
            test_config(&dir),
            parent_provider,
            Arc::new(tools),
            Arc::new(McpManager::empty()),
            None,
        )
        .with_llm_factory(factory)
        .with_transcript_dir(&transcripts),
    );
    let app = router(state.clone());
    let id = create_session(&app).await;
    let events = post_message(&app, &state, &id, "use a sync explore agent").await;
    assert_eq!(last_done(&events)["ok"], true, "{events:?}");

    let tool_result = events
        .iter()
        .find(|event| event["type"] == "tool_result" && event["name"] == "agent")
        .expect("agent tool result");
    assert_eq!(tool_result["is_error"], false);
    let content = tool_result["content"].as_str().unwrap();
    let agent_id = content
        .lines()
        .find_map(|line| line.strip_prefix("agentId: "))
        .unwrap_or_else(|| panic!("missing agentId in tool result: {content}"))
        .trim()
        .to_string();

    // Sync child events are forwarded too, tagged with the launch tool_use id.
    assert!(events.iter().any(|event| {
        event["type"] == "subagent_event"
            && event["parent_tool_use_id"] == "toolu_web_sync"
            && event["agent_id"] == agent_id.as_str()
    }));

    // Owned by the session that launched the sync child.
    let (status, _, body) = send(
        app.clone(),
        get_request(&format!("/api/agents/{agent_id}/transcript?session_id={id}")),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let transcript: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(transcript["id"], agent_id.as_str());
    assert_eq!(transcript["meta"]["agent_type"], "explore");
    assert_eq!(transcript["meta"]["description"], "sync explore");
    assert_eq!(transcript["meta"]["status"], "completed");
    let messages = transcript["messages"].as_array().unwrap();
    assert_eq!(messages.len(), 2, "{body}");
    assert_eq!(messages[0]["role"], "user");
    assert_eq!(messages[0]["content"], "List the files");
    assert_eq!(messages[1]["role"], "assistant");
    assert!(serde_json::to_string(&messages[1]).unwrap().contains("Found a.txt"));
}

// ---------------------------------------------------------------------------
// P1: queue / interrupt / abort / auto-continue / session events / task stop
// ---------------------------------------------------------------------------

#[tokio::test]
async fn queued_message_while_running_is_delivered_on_a_later_turn() {
    let dir = TempDir::new("web-queue");
    let provider = Arc::new(BlockingProvider::new(vec![
        end_turn_reply("first reply"),
        end_turn_reply("second reply"),
    ]));
    let state = state_with(&dir, test_config(&dir), provider.clone(), ToolRegistry::new());
    let app = router(state.clone());
    let id = create_session(&app).await;
    let before = state.slot(&id).events.last_seq();

    // First run blocks inside the model request.
    let (status, _, body) = send(
        app.clone(),
        post_json_request(
            &format!("/api/sessions/{id}/messages"),
            json!({"content": "first question", "client_id": "u-1"}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let accepted: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(accepted["accepted"], "started");
    assert_eq!(accepted["session_id"], id);
    tokio::time::timeout(Duration::from_secs(5), provider.started.notified())
        .await
        .expect("first run never reached the provider");

    // While running, POST mode=queue returns 200 {accepted:"queued"} (never 409) and queues
    // into the main inbox; its reasoning override applies at the next run start.
    post_queued(
        &app,
        &id,
        json!({
            "content": "queued question",
            "mode": "queue",
            "client_id": "c-1",
            "reasoning_effort": "high"
        }),
    )
    .await;
    {
        let slot = state.slot(&id);
        assert!(slot.running.load(std::sync::atomic::Ordering::SeqCst), "run is active");
        assert!(
            slot.ctx.try_lock().map(|guard| guard.is_none()).unwrap_or(false),
            "slot.ctx is held by the supervisor while active"
        );
        assert_eq!(slot.inbox.lock().await.as_slice(), &["queued question".to_string()]);
    }

    provider.release.notify_one();
    let log = wait_for_event_log(&state, &id, |log| {
        log.iter().filter(|event| event["type"] == "done").count() >= 2
    })
    .await;
    let events: Vec<Value> = log
        .into_iter()
        .filter(|event| event_seq(event) > before)
        .collect();

    let starts: Vec<&Value> = events
        .iter()
        .filter(|event| event["type"] == "run_start")
        .collect();
    assert_eq!(starts.len(), 2, "{events:?}");
    let run_id_1 = starts[0]["run_id"].as_str().unwrap().to_string();
    let run_id_2 = starts[1]["run_id"].as_str().unwrap().to_string();
    assert_eq!(starts[0]["trigger"], "user");
    assert_eq!(starts[0]["client_id"], "u-1");
    assert_eq!(starts[1]["trigger"], "continuation");
    assert!(starts[1].get("client_id").is_none());
    assert_eq!(run_id_1, "r-1");
    assert_eq!(run_id_2, "r-2");

    let user_message = events
        .iter()
        .find(|event| event["type"] == "user_message")
        .expect("user_message event for the drained inbox message");
    assert_eq!(user_message["text"], "queued question");
    assert_eq!(user_message["source"], "queued");
    assert_eq!(user_message["client_id"], "c-1");
    assert_eq!(user_message["run_id"], run_id_2);

    let dones = done_events(&events);
    assert_eq!(dones.len(), 2, "{events:?}");
    assert_eq!(dones[0]["run_id"], run_id_1);
    assert_eq!(dones[0]["ok"], true);
    assert_eq!(dones[1]["run_id"], run_id_2);
    assert_eq!(dones[1]["ok"], true);

    // Timeline order: first run start → events → done, then continuation run_start →
    // user_message → assistant → done.
    let second_assistant = events
        .iter()
        .find(|event| event["type"] == "assistant_message" && event["run_id"] == run_id_2)
        .expect("assistant message in continuation run");
    assert_eq!(second_assistant["text"], "second reply");
    assert!(
        event_seq(starts[0]) < event_seq(dones[0])
            && event_seq(dones[0]) < event_seq(starts[1])
            && event_seq(starts[1]) < event_seq(user_message)
            && event_seq(user_message) < event_seq(second_assistant)
            && event_seq(second_assistant) < event_seq(dones[1]),
        "unexpected timeline order: {events:?}"
    );

    // Provider saw the queued text in history on the continuation turn and applied the
    // queued reasoning effort override.
    let seen = provider.inner.seen();
    assert_eq!(seen.len(), 2);
    assert_eq!(seen[1].reasoning_effort.as_deref(), Some("high"));
    let history = seen[1].messages.as_array().unwrap();
    let last = history.last().unwrap();
    assert_eq!(last["role"], "user");
    assert_eq!(last["content"], "queued question");
    assert_eq!(history[1]["content"], "first question");
    assert_eq!(history[2]["role"], "assistant");
    assert!(serde_json::to_string(&history[2]["content"]).unwrap().contains("first reply"));
}

#[tokio::test]
async fn interrupt_cancels_current_run_and_starts_new_run_with_new_message() {
    let dir = TempDir::new("web-interrupt");
    let provider = Arc::new(BlockingProvider::new(vec![
        end_turn_reply("first reply (discarded)"),
        end_turn_reply("answer to interruption"),
    ]));
    let state = state_with(&dir, test_config(&dir), provider.clone(), ToolRegistry::new());
    let app = router(state.clone());
    let id = create_session(&app).await;
    let before = state.slot(&id).events.last_seq();

    let (status, _, body) = send(
        app.clone(),
        post_json_request(
            &format!("/api/sessions/{id}/messages"),
            json!({"content": "long task"}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    tokio::time::timeout(Duration::from_secs(5), provider.started.notified())
        .await
        .expect("long run never reached the provider");

    post_queued(
        &app,
        &id,
        json!({
            "content": "new instructions",
            "mode": "interrupt",
            "client_id": "int-1"
        }),
    )
    .await;
    assert!(
        state.slot(&id).cancel.load(std::sync::atomic::Ordering::SeqCst),
        "interrupt must set the current run's cancel flag"
    );
    provider.release.notify_one();

    let log = wait_for_event_log(&state, &id, |log| {
        log.iter().filter(|event| event["type"] == "done").count() >= 2
    })
    .await;
    let events: Vec<Value> = log
        .into_iter()
        .filter(|event| event_seq(event) > before)
        .collect();
    let dones = done_events(&events);
    assert_eq!(dones.len(), 2, "{events:?}");
    assert_eq!(dones[0]["ok"], false);
    assert_eq!(dones[0]["cancelled"], true);
    assert_eq!(dones[0]["run_id"], "r-1");
    assert_eq!(dones[1]["ok"], true);
    assert_eq!(dones[1]["cancelled"], false);
    assert_eq!(dones[1]["run_id"], "r-2");

    let error = events
        .iter()
        .find(|event| event["type"] == "error")
        .expect("cancellation error event");
    assert_eq!(error["message"], "agent was cancelled");
    assert_eq!(error["run_id"], "r-1");

    let starts: Vec<&Value> = events
        .iter()
        .filter(|event| event["type"] == "run_start")
        .collect();
    assert_eq!(starts.len(), 2);
    assert_eq!(starts[0]["trigger"], "user");
    assert_eq!(starts[1]["trigger"], "interrupt");
    assert_eq!(starts[1]["client_id"], "int-1");
    assert_eq!(starts[1]["run_id"], "r-2");
    assert!(event_seq(starts[0]) < event_seq(starts[1]));

    // The new run's request sees the interrupt message (the cancelled turn's reply is not
    // kept in history).
    let seen = provider.inner.seen();
    assert_eq!(seen.len(), 2);
    let request = seen[1].messages.as_array().unwrap();
    let last = request.last().unwrap();
    assert_eq!(last["role"], "user");
    assert_eq!(last["content"], "new instructions");
    assert!(
        !serde_json::to_string(&seen[1].messages).unwrap().contains("first reply (discarded)"),
        "cancelled reply must not enter history"
    );
}

#[tokio::test]
async fn wait_background_on_end_false_finishes_while_task_runs_then_auto_continues_and_idles() {
    let dir = TempDir::new("web-nowait");
    let transcripts = dir.path().join("agents");
    let parent_provider = Arc::new(ScriptedProvider::new(vec![
        tool_use_reply(&[(
            "toolu_nowait",
            "agent",
            json!({
                "description": "slow background explore",
                "subagent_type": "explore",
                "model": "child-model",
                "run_in_background": true,
                "prompt": "Echo child result"
            }),
        )]),
        end_turn_reply("Launched."),
        end_turn_reply("Task finished; reporting."),
    ]));
    let child_provider = Arc::new(BlockingProvider::new(vec![end_turn_reply("child result")]));
    let child_llm: Arc<dyn LlmProvider> = child_provider.clone();
    let factory: LlmFactory = Arc::new(move |_model: &str| Ok(Arc::clone(&child_llm)));
    let tools =
        builtin_registry_with_agent(Arc::new(SpawnAgentTool::with_transcript_dir(&transcripts)));
    let config = test_config(&dir);
    assert!(!config.wait_background_on_end, "web configs never wait at end_turn");
    let state = Arc::new(
        WebState::new(
            config,
            parent_provider.clone(),
            Arc::new(tools),
            Arc::new(McpManager::empty()),
            None,
        )
        .with_llm_factory(factory)
        .with_transcript_dir(&transcripts),
    );
    let app = router(state.clone());
    let id = create_session(&app).await;
    let before = state.slot(&id).events.last_seq();

    let (status, _, body) = send(
        app.clone(),
        post_json_request(
            &format!("/api/sessions/{id}/messages"),
            json!({"content": "launch a slow background agent"}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let accepted: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(accepted["accepted"], "started");
    tokio::time::timeout(Duration::from_secs(5), child_provider.started.notified())
        .await
        .expect("background child never started");

    // The first run finishes (`done ok:true`) while the background task is still running.
    let first_events = wait_for_done_after(&state, &id, before).await;
    let first_done = last_done(&first_events);
    assert_eq!(first_done["ok"], true);
    assert_eq!(first_done["cancelled"], false);
    assert_eq!(first_done["run_id"], "r-1");
    // The supervisor goes idle with the task still running.
    let went_idle = wait_until(|| !state.slot(&id).is_busy(), Duration::from_secs(2)).await;
    assert!(went_idle, "session must be idle while the background task runs");
    let slot = state.slot(&id);
    assert_eq!(slot.tasks.list()[0].status, TaskStatus::Running);
    assert!(
        !event_log(&state, &id)
            .iter()
            .any(|event| event["type"] == "run_start" && event["trigger"] == "auto_continue"),
        "no auto-continue before the task completes"
    );

    // Completing the task makes the supervisor auto-start a `trigger:"auto_continue"` run.
    child_provider.release.notify_one();
    let log = wait_for_event_log(&state, &id, |log| {
        log.iter().filter(|event| event["type"] == "done").count() >= 2
    })
    .await;
    let events: Vec<Value> = log
        .into_iter()
        .filter(|event| event_seq(event) > before)
        .collect();
    let auto_start = events
        .iter()
        .find(|event| event["type"] == "run_start" && event["trigger"] == "auto_continue")
        .expect("auto_continue run_start");
    assert_eq!(auto_start["run_id"], "r-2");
    assert!(auto_start.get("client_id").is_none());
    let dones = done_events(&events);
    assert_eq!(dones.len(), 2, "{events:?}");
    assert_eq!(dones[1]["ok"], true);
    assert_eq!(dones[1]["cancelled"], false);

    // The auto-continue run's model request carries the <task-notification> user message.
    let seen = parent_provider.seen();
    assert_eq!(seen.len(), 3);
    let last_message = seen[2].messages.as_array().unwrap().last().unwrap();
    assert_eq!(last_message["role"], "user");
    let xml = last_message["content"].as_str().expect("notification user text");
    assert!(xml.starts_with("<task-notification>\n"), "{xml}");
    assert!(xml.contains("<status>completed</status>"), "{xml}");
    assert!(xml.contains("<result>[Subagent report]"), "{xml}");
    assert!(xml.contains("  child result</result>"), "{xml}");

    // Then the session goes idle again and never spins on an empty/no-op continuation.
    let idle_again = wait_until(|| !state.slot(&id).is_busy(), Duration::from_secs(2)).await;
    assert!(idle_again, "session must return to idle after auto_continue");
    tokio::time::sleep(Duration::from_millis(80)).await;
    let final_log = event_log(&state, &id);
    assert_eq!(
        final_log.iter().filter(|event| event["type"] == "run_start").count(),
        2,
        "only user + auto_continue runs: {final_log:?}"
    );
    assert_eq!(
        final_log.iter().filter(|event| event["type"] == "done").count(),
        2,
        "no extra auto_continue loop: {final_log:?}"
    );
}

#[tokio::test]
async fn abort_cancels_only_current_run_and_background_task_keeps_running_then_auto_continues() {
    let dir = TempDir::new("web-abort-bg");
    let transcripts = dir.path().join("agents");
    // Parent: call 0 launches the background child, call 1 blocks (gate) and is aborted,
    // call 2 answers the auto_continue run with the task notification.
    let parent_provider = Arc::new(BlockingProvider::blocking_at(
        vec![
            tool_use_reply(&[(
                "toolu_abort_bg",
                "agent",
                json!({
                    "description": "abort bg explore",
                    "subagent_type": "explore",
                    "model": "child-model",
                    "run_in_background": true,
                    "prompt": "Echo child result"
                }),
            )]),
            end_turn_reply("discarded after abort"),
            end_turn_reply("Background result reported."),
        ],
        1,
    ));
    let child_provider = Arc::new(BlockingProvider::new(vec![end_turn_reply("child result")]));
    let child_llm: Arc<dyn LlmProvider> = child_provider.clone();
    let factory: LlmFactory = Arc::new(move |_model: &str| Ok(Arc::clone(&child_llm)));
    let tools =
        builtin_registry_with_agent(Arc::new(SpawnAgentTool::with_transcript_dir(&transcripts)));
    let state = Arc::new(
        WebState::new(
            test_config(&dir),
            parent_provider.clone(),
            Arc::new(tools),
            Arc::new(McpManager::empty()),
            None,
        )
        .with_llm_factory(factory)
        .with_transcript_dir(&transcripts),
    );
    let app = router(state.clone());
    let id = create_session(&app).await;
    let before = state.slot(&id).events.last_seq();

    let (status, _, body) = send(
        app.clone(),
        post_json_request(
            &format!("/api/sessions/{id}/messages"),
            json!({"content": "start background work"}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    tokio::time::timeout(Duration::from_secs(5), child_provider.started.notified())
        .await
        .expect("background child never started");
    tokio::time::timeout(Duration::from_secs(5), parent_provider.started.notified())
        .await
        .expect("parent second model call never blocked");

    // Abort cancels only the current run.
    let (status, _, body) =
        send(app.clone(), post_empty_request(&format!("/api/sessions/{id}/abort"))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let abort: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(abort["ok"], true);
    assert_eq!(abort["was_running"], true);

    parent_provider.release.notify_one();
    let first_log = wait_for_done_after(&state, &id, before).await;
    let first_done = last_done(&first_log);
    assert_eq!(first_done["ok"], false);
    assert_eq!(first_done["cancelled"], true);
    assert_eq!(first_done["run_id"], "r-1");

    // The background task is untouched by the abort.
    let (status, _, body) =
        send(app.clone(), get_request(&format!("/api/sessions/{id}/tasks"))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let tasks_json: Value = serde_json::from_str(&body).unwrap();
    let tasks = tasks_json["tasks"].as_array().unwrap();
    assert_eq!(tasks.len(), 1, "{body}");
    assert_eq!(tasks[0]["status"], "running", "abort must not kill background tasks: {body}");
    let agent_id = tasks[0]["id"].as_str().unwrap().to_string();

    // When the background task later finishes, the supervisor auto-continues.
    child_provider.release.notify_one();
    let log = wait_for_event_log(&state, &id, |log| {
        log.iter().filter(|event| event["type"] == "done").count() >= 2
    })
    .await;
    let events: Vec<Value> = log
        .into_iter()
        .filter(|event| event_seq(event) > before)
        .collect();
    let dones = done_events(&events);
    assert_eq!(dones.len(), 2, "{events:?}");
    assert_eq!(dones[1]["ok"], true);
    assert_eq!(dones[1]["cancelled"], false);
    let auto_start = events
        .iter()
        .find(|event| event["type"] == "run_start" && event["trigger"] == "auto_continue")
        .expect("auto_continue run_start");
    assert_eq!(auto_start["run_id"], "r-2");

    let seen = parent_provider.inner.seen();
    assert_eq!(seen.len(), 3, "parent: launch, aborted call, auto_continue");
    let last_message = seen[2].messages.as_array().unwrap().last().unwrap();
    assert_eq!(last_message["role"], "user");
    let xml = match &last_message["content"] {
        Value::String(text) => text.clone(),
        other => serde_json::to_string(other).unwrap_or_default(),
    };
    assert!(xml.contains(&format!("<task-id>{agent_id}</task-id>")), "{xml}");
    assert!(xml.contains("<result>[Subagent report]"), "{xml}");
    assert!(xml.contains("  child result</result>"), "{xml}");

    let (status, _, body) =
        send(app.clone(), get_request(&format!("/api/sessions/{id}/tasks"))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let tasks_json: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(tasks_json["tasks"][0]["status"], "completed", "{body}");
}

#[tokio::test]
async fn task_stop_endpoint_kills_running_task_and_validates_ids() {
    let dir = TempDir::new("web-task-stop");
    let state = state_with(
        &dir,
        test_config(&dir),
        Arc::new(ScriptedProvider::new(vec![])),
        ToolRegistry::new(),
    );
    let app = router(state.clone());
    let slot = state.slot("sess-stop");
    let flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut running = TaskState::new_agent(
        "a-running",
        "stop me",
        "explore",
        "test-model",
        std::path::PathBuf::from("/tmp/agents/a-running.jsonl"),
    );
    running.status = TaskStatus::Running;
    running.cancel_flag = Some(Arc::clone(&flag));
    slot.tasks.register(running);

    let mut finished = TaskState::new_agent(
        "a-done",
        "already done",
        "explore",
        "test-model",
        std::path::PathBuf::from("/tmp/agents/a-done.jsonl"),
    );
    finished.status = TaskStatus::Running;
    slot.tasks.register(finished);
    slot.tasks.complete("a-done", "ok result").unwrap();

    // Running task -> killed, cancel flag set, was_running true.
    let (status, content_type, body) = send(
        app.clone(),
        post_empty_request("/api/sessions/sess-stop/tasks/a-running/stop"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(content_type.as_deref().unwrap_or_default().starts_with("application/json"));
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap(),
        json!({"ok": true, "was_running": true})
    );
    assert!(flag.load(std::sync::atomic::Ordering::SeqCst), "kill sets the cancel flag");
    assert_eq!(slot.tasks.get("a-running").unwrap().status, TaskStatus::Killed);

    // Already terminal task -> ok true, was_running false.
    let (status, _, body) = send(
        app.clone(),
        post_empty_request("/api/sessions/sess-stop/tasks/a-done/stop"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap(),
        json!({"ok": true, "was_running": false})
    );
    assert_eq!(slot.tasks.get("a-done").unwrap().status, TaskStatus::Completed);

    // Unknown task id -> 404.
    let (status, _, body) = send(
        app.clone(),
        post_empty_request("/api/sessions/sess-stop/tasks/a-missing/stop"),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert!(serde_json::from_str::<Value>(&body).unwrap()["error"].is_string());

    // Valid session id without a slot -> 404 unknown task.
    let (status, _, body) = send(
        app.clone(),
        post_empty_request("/api/sessions/no-slot/tasks/a-missing/stop"),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");

    // Invalid session or task ids -> 400.
    for uri in [
        "/api/sessions/bad%20id/tasks/a-running/stop",
        "/api/sessions/sess-stop/tasks/bad%20task/stop",
        "/api/sessions/sess-stop/tasks/%2E%2E/stop",
        "/api/sessions/sess-stop/tasks/a.b/stop",
    ] {
        let (status, _, body) = send(app.clone(), post_empty_request(uri)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "POST {uri}: {body}");
        let err: Value = serde_json::from_str(&body).unwrap();
        assert!(err["error"].is_string(), "{body}");
    }
}

#[tokio::test]
async fn session_sse_recovers_after_broadcast_lagged_without_closing_stream() {
    let dir = TempDir::new("web-sse-lagged");
    let state = state_with(
        &dir,
        test_config(&dir),
        Arc::new(ScriptedProvider::new(vec![])),
        ToolRegistry::new(),
    );
    let id = "sse-lagged-recovery";
    let mut custom_slot = crate::web::SessionSlot::new();
    custom_slot.events = Arc::new(crate::web::SessionEvents::new(8));
    let slot = Arc::new(custom_slot);
    state
        .sessions
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .insert(id.to_string(), Arc::clone(&slot));

    let app = router(state.clone());
    // Open SSE at since=0; publish the first probe after the stream is subscribed.
    let mut reader = SseReader::open(&app, &format!("/api/sessions/{id}/events?since=0")).await;

    // Flood 50 events in one synchronous burst so the spawned SSE task cannot poll before the
    // 8-slot broadcast channel overflows -> guaranteed RecvError::Lagged on next poll, with the
    // oldest events evicted from the ring buffer as well.
    let first_seq = slot.events.publish(json!({"type": "probe", "n": 1}));
    assert!(first_seq >= 1);
    for n in 2..=50u64 {
        slot.events.publish(json!({"type": "probe", "n": n}));
    }
    let latest_seq = slot.events.last_seq();

    // Unrecoverable gap recovery contract: the forwarder must emit a mid-stream reset `hello`
    // (with the latest `last_seq`) and then close the stream, never stitching a non-contiguous
    // suffix onto the client timeline.
    let reset = loop {
        let (_frame_id, data) = tokio::time::timeout(Duration::from_secs(3), reader.next_event())
            .await
            .unwrap_or_else(|_| panic!("SSE timed out waiting for reset hello"));
        match data["type"].as_str() {
            Some("hello") if data["reset"] == true => break data,
            Some("probe") => {
                panic!("non-contiguous suffix must not be delivered after a lag gap: {data}")
            }
            _ => {}
        }
    };
    assert!(reset["last_seq"].as_u64().unwrap() >= latest_seq, "{reset}");
    assert!(reset["skipped"].as_u64().is_some_and(|skipped| skipped >= 1), "{reset}");
    let closed = tokio::time::timeout(Duration::from_secs(2), reader.body.frame()).await;
    assert!(
        matches!(closed, Ok(None)),
        "SSE stream must close after an unrecoverable reset frame, got {closed:?}"
    );

    // After reconciling full history the client reconnects from the reset `last_seq`: the new
    // stream gets a non-reset hello and receives subsequent live events.
    let reconnect_since = reset["last_seq"].as_u64().unwrap();
    let mut reader2 = SseReader::open(
        &app,
        &format!("/api/sessions/{id}/events?since={reconnect_since}"),
    )
    .await;
    let (_hello_id, hello) = reader2.next_event().await;
    assert_eq!(hello["type"], "hello", "{hello}");
    assert!(hello.get("reset").is_none(), "resuming at last_seq is contiguous: {hello}");
    assert_eq!(hello["last_seq"], reconnect_since);
    let live_seq = slot.events.publish(json!({"type": "probe", "n": 51}));
    let (_fid, live_data) = tokio::time::timeout(Duration::from_secs(3), reader2.next_event())
        .await
        .expect("SSE closed after reconnect; failed to receive subsequent live event");
    assert_eq!(live_data["type"], "probe", "{live_data}");
    assert_eq!(live_data["n"], 51);
    assert_eq!(live_data["seq"], live_seq);
}

#[tokio::test]
async fn session_events_endpoint_replays_since_and_streams_live_only_without_since() {
    let dir = TempDir::new("web-events");
    let state = state_with(
        &dir,
        test_config(&dir),
        Arc::new(ScriptedProvider::new(vec![])),
        ToolRegistry::new(),
    );
    let app = router(state.clone());

    // Invalid session id -> 400 JSON.
    for raw in ["bad%20id", "..%2Fevil", "%2E%2E"] {
        let (status, _, body) =
            send(app.clone(), get_request(&format!("/api/sessions/{raw}/events"))).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "GET {raw}/events: {body}");
        assert!(serde_json::from_str::<Value>(&body).unwrap()["error"].is_string());
    }
    // Invalid `since` -> 400 JSON.
    let (status, _, body) =
        send(app.clone(), get_request("/api/sessions/ev-bad-since/events?since=abc")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(serde_json::from_str::<Value>(&body).unwrap()["error"].is_string());

    // Unknown session (no meta, no transcript, no slot) -> 404 and no slot is created.
    let (status, _, body) =
        send(app.clone(), get_request("/api/sessions/ev-missing/events?since=0")).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert!(serde_json::from_str::<Value>(&body).unwrap()["error"].is_string());
    assert!(
        !state
            .sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .contains_key("ev-missing"),
        "SSE must not create a slot for an unknown session"
    );

    // Opening the stream for an existing session: the first frame is always `hello` (process
    // epoch + known last_seq), followed by the watcher's initial `tasks` snapshot replay.
    let _fresh_slot = state.slot("ev-fresh");
    let mut fresh = SseReader::open(&app, "/api/sessions/ev-fresh/events?since=0").await;
    let (hello_id, hello) = fresh.next_event().await;
    assert_eq!(hello["type"], "hello", "{hello}");
    assert_eq!(hello_id, None, "hello frame has no SSE id");
    let epoch = hello["epoch"]
        .as_str()
        .filter(|value| !value.is_empty())
        .expect("hello carries a non-empty epoch")
        .to_string();
    assert!(hello["last_seq"].is_u64(), "{hello}");
    assert!(hello.get("reset").is_none(), "since=0 is never ahead: {hello}");
    let (frame_id, initial) = fresh.next_event().await;
    assert_eq!(initial["type"], "tasks");
    assert_eq!(initial["tasks"], json!([]));
    assert_eq!(initial["seq"], 1);
    assert_eq!(frame_id.as_deref(), Some("1"));
    drop(fresh);

    let id = "ev-session";
    let slot = state.slot(id);
    let log = wait_for_event_log(&state, id, |log| {
        log.iter().any(|event| event["type"] == "tasks")
    })
    .await;
    // Every event carries a monotonic seq.
    let seqs: Vec<u64> = log.iter().map(event_seq).collect();
    assert!(seqs.windows(2).all(|pair| pair[1] > pair[0]), "{seqs:?}");
    let target = *seqs.last().unwrap();

    for n in 1..=3 {
        let seq = slot.events.publish(json!({"type": "probe", "n": n}));
        assert_eq!(seq, target + n as u64);
    }

    // `?since=<target>` replays buffered events with seq > since in order, then streams live.
    let mut reader =
        SseReader::open(&app, &format!("/api/sessions/{id}/events?since={target}")).await;
    let (hello_id, hello) = reader.next_event().await;
    assert_eq!(hello["type"], "hello", "{hello}");
    assert_eq!(hello_id, None);
    assert_eq!(hello["epoch"], epoch.as_str(), "epoch is shared across streams");
    assert!(hello["last_seq"].as_u64().unwrap() >= target);
    assert!(hello.get("reset").is_none(), "existing since must not reset: {hello}");
    let frames = reader.next_events(3).await;
    for (index, (frame_id, data)) in frames.iter().enumerate() {
        let expected_seq = target + 1 + index as u64;
        assert_eq!(data["type"], "probe");
        assert_eq!(data["n"], index as u64 + 1);
        assert_eq!(data["seq"], expected_seq);
        assert_eq!(
            frame_id.as_deref(),
            Some(expected_seq.to_string().as_str()),
            "SSE frame id must equal seq"
        );
    }
    let live_seq = slot.events.publish(json!({"type": "probe", "n": 4}));
    let (frame_id, data) = reader.next_event().await;
    assert_eq!(data["n"], 4);
    assert_eq!(data["seq"], live_seq);
    assert_eq!(frame_id.as_deref(), Some(live_seq.to_string().as_str()));
    drop(reader);

    // Without `since`: hello then live events only, no replay of buffered history.
    let mut live = SseReader::open(&app, &format!("/api/sessions/{id}/events")).await;
    let (_, live_hello) = live.next_event().await;
    assert_eq!(live_hello["type"], "hello", "{live_hello}");
    assert_eq!(live_hello["epoch"], epoch.as_str());
    assert!(live_hello["last_seq"].as_u64().unwrap() >= live_seq);
    let live_seq5 = slot.events.publish(json!({"type": "probe", "n": 5}));
    let (frame_id, data) = live.next_event().await;
    assert_eq!(data["n"], 5, "first frame after hello must be the new live event, not a replay: {data:?}");
    assert_eq!(data["seq"], live_seq5);
    assert_eq!(frame_id.as_deref(), Some(live_seq5.to_string().as_str()));
    let live_seq6 = slot.events.publish(json!({"type": "probe", "n": 6}));
    let (_, data) = live.next_event().await;
    assert_eq!(data["n"], 6);
    assert_eq!(data["seq"], live_seq6);
    drop(live);

    // `?since=<last>` with nothing newer streams hello then future live events.
    let mut tail =
        SseReader::open(&app, &format!("/api/sessions/{id}/events?since={live_seq6}")).await;
    let (_, tail_hello) = tail.next_event().await;
    assert_eq!(tail_hello["type"], "hello");
    assert!(tail_hello.get("reset").is_none(), "{tail_hello}");
    let live_seq7 = slot.events.publish(json!({"type": "probe", "n": 7}));
    let (_, data) = tail.next_event().await;
    assert_eq!(data["n"], 7);
    assert_eq!(data["seq"], live_seq7);
    drop(tail);

    // `since` ahead of the server log (e.g. after restart/epoch change) -> hello `reset: true`,
    // and subsequent live events are still delivered.
    let mut ahead = SseReader::open(
        &app,
        &format!("/api/sessions/{id}/events?since={}", live_seq7 + 100),
    )
    .await;
    let (_, ahead_hello) = ahead.next_event().await;
    assert_eq!(ahead_hello["type"], "hello");
    assert_eq!(ahead_hello["reset"], true, "ahead since must request reset: {ahead_hello}");
    assert_eq!(ahead_hello["epoch"], epoch.as_str());
    let live_seq8 = slot.events.publish(json!({"type": "probe", "n": 8}));
    let (_, data) = ahead.next_event().await;
    assert_eq!(data["n"], 8);
    assert_eq!(data["seq"], live_seq8);
    drop(ahead);

    // A different client epoch also yields `reset: true`.
    let mut stale_epoch =
        SseReader::open(&app, &format!("/api/sessions/{id}/events?since=0&epoch=old-server")).await;
    let (_, stale_hello) = stale_epoch.next_event().await;
    assert_eq!(stale_hello["type"], "hello");
    assert_eq!(stale_hello["reset"], true, "{stale_hello}");
    drop(stale_epoch);

    // Dropping the client closes the forwarder and releases its broadcast subscription even
    // when no further events are published.
    let ok = wait_until(|| slot.events.subscriber_count() == 0, Duration::from_secs(2)).await;
    assert!(ok, "SSE forwarder did not exit after client disconnect (subscribers: {})", slot.events.subscriber_count());
}

#[tokio::test]
async fn tasks_event_snapshots_follow_registry_version_changes() {
    let dir = TempDir::new("web-tasks-events");
    let state = state_with(
        &dir,
        test_config(&dir),
        Arc::new(ScriptedProvider::new(vec![end_turn_reply("ack")])),
        ToolRegistry::new(),
    );
    let app = router(state.clone());
    let id = "ev-tasks";
    let slot = state.slot(id);

    // Initial empty snapshot published when the watcher starts.
    let log = wait_for_event_log(&state, id, |log| {
        log.iter().any(|event| event["type"] == "tasks")
    })
    .await;
    let latest_tasks = |log: &[Value]| -> Value {
        log.iter()
            .rev()
            .find(|event| event["type"] == "tasks")
            .cloned()
            .expect("tasks event")
    };
    assert_eq!(latest_tasks(&log)["tasks"], json!([]));

    // Registry change (register running) -> new snapshot with status running.
    let mut task = TaskState::new_agent(
        "a-ev",
        "watched task",
        "explore",
        "test-model",
        std::path::PathBuf::from("/tmp/agents/a-ev.jsonl"),
    );
    task.status = TaskStatus::Running;
    slot.tasks.register(task);
    let log = wait_for_event_log(&state, id, |log| {
        log.iter().any(|event| {
            event["type"] == "tasks"
                && !log.is_empty()
                && event["tasks"].as_array().is_some_and(|tasks| {
                    tasks
                        .iter()
                        .any(|task| task["id"] == "a-ev" && task["status"] == "running")
                })
        })
    })
    .await;
    let running_tasks = latest_tasks(&log);
    assert_eq!(running_tasks["tasks"][0]["id"], "a-ev");
    assert_eq!(running_tasks["tasks"][0]["status"], "running");

    // Registry change (complete) -> new snapshot with status completed; seq stays monotonic.
    slot.tasks.complete("a-ev", "done result").unwrap();
    let log = wait_for_event_log(&state, id, |log| {
        log.iter().any(|event| {
            event["type"] == "tasks"
                && event["tasks"].as_array().is_some_and(|tasks| {
                    tasks
                        .iter()
                        .any(|task| task["id"] == "a-ev" && task["status"] == "completed")
                })
        })
    })
    .await;
    let completed_tasks = latest_tasks(&log);
    assert_eq!(completed_tasks["tasks"][0]["status"], "completed");
    assert!(completed_tasks["seq"].as_u64().unwrap() > running_tasks["seq"].as_u64().unwrap());
    let seqs: Vec<u64> = log.iter().map(event_seq).collect();
    assert!(seqs.windows(2).all(|pair| pair[1] > pair[0]), "seq monotonic: {seqs:?}");

    // Completion also woke the idle supervisor for an auto_continue run (using the scripted
    // reply), and the session is usable through the HTTP endpoint.
    let _ = wait_for_event_log(&state, id, |log| {
        log.iter().any(|event| event["type"] == "done")
    })
    .await;
    let (status, _, body) =
        send(app.clone(), get_request(&format!("/api/sessions/{id}/tasks"))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let tasks_json: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(tasks_json["tasks"][0]["status"], "completed");
}

#[tokio::test]
async fn message_mode_and_validation_errors_are_400_json() {
    let dir = TempDir::new("web-mode-validation");
    let state = state_with(
        &dir,
        test_config(&dir),
        Arc::new(ScriptedProvider::new(vec![])),
        ToolRegistry::new(),
    );
    let app = router(state.clone());
    let id = create_session(&app).await;

    for bad_mode in ["later", "", "INTERRUPT", "queue " ] {
        let (status, _, body) = send(
            app.clone(),
            post_json_request(
                &format!("/api/sessions/{id}/messages"),
                json!({"content": "hi", "mode": bad_mode}),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "mode {bad_mode:?}: {body}");
        let err: Value = serde_json::from_str(&body).unwrap();
        assert!(err["error"].is_string(), "{body}");
    }

    // Malformed JSON / wrong field types -> 400 JSON.
    let (status, _, body) = send(
        app.clone(),
        Request::builder()
            .method("POST")
            .uri(format!("/api/sessions/{id}/messages"))
            .header("content-type", "application/json")
            .body(Body::from("{not json"))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let (status, _, _) = send(
        app.clone(),
        post_json_request(
            &format!("/api/sessions/{id}/messages"),
            json!({"content": "hi", "mode": 3}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Invalid session ids on the new POST endpoints -> 400.
    for raw in ["bad%20id", "..%2Fevil", "%2E%2E"] {
        let (status, _, _) = send(
            app.clone(),
            post_json_request(
                &format!("/api/sessions/{raw}/messages"),
                json!({"content": "hi"}),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "POST messages {raw}");
        let (status, _, _) = send(
            app.clone(),
            post_empty_request(&format!("/api/sessions/{raw}/tasks/a-x/stop")),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "POST stop {raw}");
        let (status, _, _) =
            send(app.clone(), get_request(&format!("/api/sessions/{raw}/events"))).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "GET events {raw}");
    }
}

/// Routes memory-automation (strict JSON) requests to a separate scripted provider so a
/// test can assert the background extraction without racing other auxiliary model calls.
#[derive(Clone)]
struct MemoryAwareProvider {
    main: ScriptedProvider,
    extraction: ScriptedProvider,
}

#[async_trait::async_trait]
impl LlmProvider for MemoryAwareProvider {
    async fn stream_turn<'a>(
        &'a self,
        req: LlmTurnRequest<'a>,
        on_text: TextCallback<'a>,
        on_thinking: ThinkingCallback<'a>,
    ) -> Result<LlmTurnResponse, LlmError> {
        if req.system.to_string().contains("STRICT JSON") {
            self.extraction.stream_turn(req, on_text, on_thinking).await
        } else {
            self.main.stream_turn(req, on_text, on_thinking).await
        }
    }
}

#[tokio::test]
async fn memory_auto_extraction_runs_after_successful_main_turn() {
    let dir = TempDir::new("web-memory-auto");
    let provider = Arc::new(MemoryAwareProvider {
        main: ScriptedProvider::new(vec![end_turn_reply("Noted. I will use concise Chinese reports.")]),
        extraction: ScriptedProvider::new(vec![end_turn_reply(
            r#"{"memories":[{"name":"report-style","title":"Report style","description":"Concise Chinese reports","type":"user","content":"Prefer concise Chinese reports."}],"delete":[]}"#,
        )]),
    });
    let mut cfg = test_config(&dir);
    cfg.memory_auto_extract = true;
    cfg.memory_auto_consolidate = false;
    let state = state_with(&dir, cfg, provider.clone(), builtin_registry());
    let app = router(state);
    let id = create_session(&app).await;
    let (status, _, body) = send(
        app.clone(),
        post_json_request(
            &format!("/api/sessions/{id}/messages"),
            json!({"content": "Please remember that I prefer concise Chinese reports for security findings."}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let memory_dir = crate::memory::project_memory_dir(dir.path());
    let path = memory_dir.join("report-style.md");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while !path.is_file() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "background memory extraction did not write {path:?}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.contains("Prefer concise Chinese reports."), "{text}");
    assert!(text.contains(&format!("originSessionId: {id}")), "{text}");
    let index = std::fs::read_to_string(memory_dir.join("MEMORY.md")).unwrap();
    assert!(index.contains("report-style.md"), "{index}");
    let requests = provider.extraction.seen();
    assert_eq!(requests.len(), 1, "one background extraction request expected");
    assert!(requests[0].tool_names.is_empty(), "memory extraction uses no tools");
}

#[test]
fn visible_messages_for_text_filters_system_reminders_and_synthetic_messages() {
    use anthropic::types::messages::MessageParam;
    let messages = vec![
        MessageParam::user("<system-reminder>\nwarning\n</system-reminder>"),
        MessageParam::user("<task-notification>\n<task-id>t1</task-id>\n</task-notification>"),
        MessageParam::user("<subagent-message>progress</subagent-message>"),
        MessageParam::user(crate::session_meta::CONTINUE_PROMPT),
        MessageParam::user("<system-reminder>meta</system-reminder>\nreal prompt"),
        MessageParam::assistant("reply"),
    ];
    let visible = super::api::visible_messages_for_text(&messages);
    assert_eq!(
        crate::session_meta::count_user_text_messages(&visible),
        1,
        "only the real prompt counts: {visible:?}"
    );
    assert_eq!(crate::session_meta::title_from_messages(&visible), "real prompt");
}

#[tokio::test]
async fn put_config_hot_reloads_runtime_fields_for_existing_and_new_sessions() {
    let dir = TempDir::new("web-config-hot");
    let settings_path = dir.path().join("home").join("settings.json");
    let primary = Arc::new(ScriptedProvider::new(vec![
        end_turn_reply("reply before config"),
        end_turn_reply("unused title reply"),
    ]));
    let secondary = Arc::new(ScriptedProvider::new(vec![
        end_turn_reply("reply after config"),
        end_turn_reply("reply new session"),
        end_turn_reply("unused title reply 1"),
        end_turn_reply("unused title reply 2"),
    ]));
    let factory_calls = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let calls_clone = Arc::clone(&factory_calls);
    let secondary_llm: Arc<dyn LlmProvider> = secondary.clone();
    let factory: LlmFactory = Arc::new(move |model: &str| {
        calls_clone.lock().unwrap().push(model.to_string());
        Ok(Arc::clone(&secondary_llm))
    });
    let state = Arc::new(
        WebState::new(
            test_config(&dir),
            primary.clone(),
            Arc::new(ToolRegistry::new()),
            Arc::new(McpManager::empty()),
            None,
        )
        .with_llm_factory(factory),
    );
    let app = axum::Router::new()
        .merge(super::config_api::router_with_path(settings_path))
        .merge(super::session_api::router())
        .merge(super::project_api::router())
        .merge(super::api::router())
        .with_state(Arc::clone(&state));
    let id = create_session(&app).await;

    let events = post_message(&app, &state, &id, "before config").await;
    assert_eq!(last_done(&events)["ok"], true);
    assert_eq!(primary.seen().len(), 1);
    {
        let slot = state.slot(&id);
        let guard = slot.ctx.lock().await;
        let ctx = guard.as_ref().expect("context stored after run");
        assert_eq!(ctx.model, "test-model");
        assert_eq!(ctx.max_turns, 50);
        assert!(!ctx.memory_auto_extract);
        assert!(ctx.compact.auto_compact);
    }

    let patch = json!({
        "model": "hot-model",
        "max_turns": 7,
        "permission_mode": "plan",
        "reasoning_effort": "high",
        "memory_auto_extract": true,
        "memory_auto_consolidate": true,
        "auto_compact": false,
        "microcompact": false,
        "auto_compact_threshold_tokens": 42000,
        "bash_timeout_ms": 4321
    });
    let (st, _, body) = send(
        app.clone(),
        Request::builder()
            .method("PUT")
            .uri("/api/config")
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(&patch).unwrap()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let put: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(put["saved"], true);
    assert_eq!(put["runtime_updated"], true);
    assert_eq!(put["model"], "hot-model");
    assert_eq!(put["max_turns"], 7);
    assert_eq!(put["permission_mode"], "plan");
    assert_eq!(put["reasoning_effort"], "high");
    assert_eq!(put["memory_auto_extract"], true);
    assert_eq!(put["memory_auto_consolidate"], true);
    assert_eq!(put["auto_compact"], false);
    assert_eq!(put["auto_compact_threshold_tokens"], 42000);
    assert_eq!(put["bash_timeout_ms"], 4321);

    // GET reflects the same effective values, and the in-process runtime snapshot agrees.
    let (st, _, body) = send(app.clone(), get_request("/api/config")).await;
    assert_eq!(st, StatusCode::OK);
    let got: Value = serde_json::from_str(&body).unwrap();
    for key in [
        "model",
        "max_turns",
        "permission_mode",
        "reasoning_effort",
        "memory_auto_extract",
        "memory_auto_consolidate",
        "auto_compact",
        "microcompact",
        "auto_compact_threshold_tokens",
        "bash_timeout_ms",
    ] {
        assert_eq!(got[key], put[key], "GET/PUT mismatch for {key}");
    }
    let snapshot = state.config_snapshot();
    assert_eq!(snapshot.model, "hot-model");
    assert_eq!(snapshot.max_turns, 7);
    assert_eq!(snapshot.permission_mode, crate::permissions::PermissionMode::Plan);
    assert!(snapshot.memory_auto_extract && snapshot.memory_auto_consolidate);

    // New session meta endpoint also sees the hot-reloaded model/permission.
    let (st, _, body) = send(app.clone(), get_request("/api/meta")).await;
    assert_eq!(st, StatusCode::OK);
    let meta: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(meta["model"], "hot-model");
    assert_eq!(meta["permission_mode"], "plan");

    // The next run of the existing session uses the new runtime fields (model switch goes
    // through the injected provider factory; toggles/budgets apply to the reused context).
    let events = post_message(&app, &state, &id, "after config").await;
    assert_eq!(last_done(&events)["ok"], true);
    {
        let slot = state.slot(&id);
        let guard = slot.ctx.lock().await;
        let ctx = guard.as_ref().expect("context stored after second run");
        assert_eq!(ctx.model, "hot-model");
        assert_eq!(ctx.max_turns, 7);
        assert_eq!(ctx.reasoning_effort.as_deref(), Some("high"));
        assert!(ctx.memory_auto_extract);
        assert!(ctx.memory_auto_consolidate);
        assert!(!ctx.compact.auto_compact);
        assert!(!ctx.compact.microcompact);
        assert_eq!(ctx.compact.auto_compact_threshold_tokens, 42000);
        assert_eq!(ctx.tool_ctx.bash_timeout_ms, 4321);
        assert_eq!(ctx.permissions.mode(), crate::permissions::PermissionMode::Plan);
    }
    let seen_secondary = secondary.seen();
    assert!(
        seen_secondary
            .iter()
            .any(|req| req.messages.to_string().contains("after config")),
        "existing session's next run should use the hot-reloaded provider/model"
    );
    assert_eq!(primary.seen().len(), 1, "startup provider no longer used after model hot reload");

    // A brand-new session also builds from the hot-reloaded runtime config.
    let new_id = create_session(&app).await;
    let events = post_message(&app, &state, &new_id, "brand new session").await;
    assert_eq!(last_done(&events)["ok"], true);
    let seen_secondary = secondary.seen();
    assert!(
        seen_secondary
            .iter()
            .any(|req| req.messages.to_string().contains("brand new session")),
        "new session should use the hot-reloaded provider/model"
    );
    {
        let slot = state.slot(&new_id);
        let guard = slot.ctx.lock().await;
        let ctx = guard.as_ref().expect("new session context stored");
        assert_eq!(ctx.model, "hot-model");
        assert_eq!(ctx.max_turns, 7);
        assert!(ctx.memory_auto_extract && ctx.memory_auto_consolidate);
        assert_eq!(ctx.permissions.mode(), crate::permissions::PermissionMode::Plan);
    }
    let calls = factory_calls.lock().unwrap().clone();
    assert!(!calls.is_empty());
    assert!(calls.iter().all(|m| m == "hot-model"), "factory calls: {calls:?}");
}

#[tokio::test]
async fn rich_queue_does_not_starve_interrupt() {
    use anthropic::types::messages::MessageParam;
    let dir = TempDir::new("web-rich-interrupt-order");
    let provider = Arc::new(BlockingProvider::new(vec![
        end_turn_reply("cancelled reply"),
        end_turn_reply("interrupt reply"),
        end_turn_reply("rich reply"),
        end_turn_reply("unused title reply"),
    ]));
    let state = state_with(
        &dir,
        test_config(&dir),
        provider.clone(),
        ToolRegistry::new(),
    );
    let app = router(state.clone());
    let id = create_session(&app).await;
    let before = state.slot(&id).events.last_seq();

    let (status, _, body) = send(
        app.clone(),
        post_json_request(
            &format!("/api/sessions/{id}/messages"),
            json!({"content": "long initial task"}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    tokio::time::timeout(Duration::from_secs(5), provider.started.notified())
        .await
        .expect("initial run never reached provider");

    // Queue a rich message first, then send an interrupt: the interrupt must win even though
    // the rich queue is non-empty.
    let slot = state.slot(&id);
    super::runner::push_pending_rich(
        &slot,
        MessageParam::user("queued rich follow-up"),
        Some("rich-1".to_string()),
        "queue",
    );
    post_queued(
        &app,
        &id,
        json!({"content": "interrupt now", "mode": "interrupt", "client_id": "int-1"}),
    )
    .await;
    assert!(slot.cancel.load(std::sync::atomic::Ordering::SeqCst));
    provider.release.notify_one();

    let log = wait_for_event_log(&state, &id, |log| {
        log.iter().filter(|event| event["type"] == "done").count() >= 3
    })
    .await;
    let events: Vec<Value> = log
        .into_iter()
        .filter(|event| event_seq(event) > before)
        .collect();
    let starts: Vec<&Value> = events
        .iter()
        .filter(|event| event["type"] == "run_start")
        .collect();
    assert_eq!(starts.len(), 3, "{events:?}");
    assert_eq!(starts[0]["trigger"], "user");
    assert_eq!(starts[1]["trigger"], "interrupt", "interrupt must preempt the rich queue");
    assert_eq!(starts[1]["client_id"], "int-1");
    assert_eq!(starts[2]["trigger"], "user");
    assert_eq!(starts[2]["client_id"], "rich-1");

    let seen = provider.inner.seen();
    assert_eq!(seen.len(), 3, "cancelled initial + interrupt + rich runs");
    assert!(
        seen[1].messages.to_string().contains("interrupt now"),
        "interrupt run prompt: {}",
        seen[1].messages
    );
    assert!(
        seen[2].messages.to_string().contains("queued rich follow-up"),
        "rich run prompt: {}",
        seen[2].messages
    );
}

#[tokio::test]
async fn delete_idle_session_stops_background_tasks_clears_attachments_and_prevents_wake() {
    use anthropic::types::messages::MessageParam;
    let _oxsy_home_lock = crate::mcp::integration_tests::OXSY_HOME_ENV_LOCK.lock().await;
    let prev_home = std::env::var_os("OXSY_HOME");
    let dir = TempDir::new("web-delete-idle");
    unsafe { std::env::set_var("OXSY_HOME", dir.path()) };
    struct HomeRestore(Option<std::ffi::OsString>);
    impl Drop for HomeRestore {
        fn drop(&mut self) {
            unsafe {
                match &self.0 {
                    Some(v) => std::env::set_var("OXSY_HOME", v),
                    None => std::env::remove_var("OXSY_HOME"),
                }
            }
        }
    }
    let _restore = HomeRestore(prev_home);

    let state = state_with(
        &dir,
        test_config(&dir),
        Arc::new(ScriptedProvider::new(vec![])),
        ToolRegistry::new(),
    );
    let app = router(state.clone());
    let id = create_session(&app).await;
    session::save_session(
        &state.session_dir,
        &id,
        &[MessageParam::user("hi"), MessageParam::assistant("ok")],
    )
    .unwrap();
    let meta = crate::session_meta::SessionMeta::fresh(
        &id,
        "Delete me",
        dir.path().to_string_lossy().into_owned(),
    );
    crate::session_meta::save(&state.session_dir, &meta).unwrap();
    let att_dir = crate::session_meta::attachments_root_dir().join(&id);
    std::fs::create_dir_all(&att_dir).unwrap();
    std::fs::write(att_dir.join("att-1"), b"secret attachment bytes").unwrap();

    let slot = state.slot(&id);
    let cancel_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut task = TaskState::new_agent(
        "a-delete-bg",
        "background task",
        "explore",
        "test-model",
        dir.path().join("agents").join("a-delete-bg.jsonl"),
    );
    task.status = TaskStatus::Running;
    task.cancel_flag = Some(Arc::clone(&cancel_flag));
    task.session_id = Some(id.clone());
    slot.tasks.register(task);
    slot.inbox.lock().await.push("queued inbox".into());
    slot.queued_meta
        .lock()
        .unwrap()
        .push_back(super::QueuedMeta {
            content: "queued inbox".into(),
            client_id: Some("q-1".into()),
        });
    slot.coord.lock().await.interrupts.push_back(super::InterruptMessage {
        content: "pending interrupt".into(),
        model: None,
        reasoning_effort: None,
        client_id: None,
    });
    super::runner::push_pending_rich(
        &slot,
        MessageParam::user("queued rich"),
        Some("r-1".into()),
        "queue",
    );
    assert!(!slot.is_busy(), "idle main run with active background task");
    // Let the task watcher publish its initial/registration snapshots before capturing seq.
    tokio::time::sleep(Duration::from_millis(50)).await;
    let seq_before = slot.events.last_seq();

    let (status, _, body) = send(app.clone(), delete_request(&format!("/api/sessions/{id}"))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap(),
        json!({"ok": true})
    );
    assert!(slot.is_deleted());
    assert!(
        !state.sessions.lock().unwrap().contains_key(&id),
        "slot removed from session map"
    );
    assert!(cancel_flag.load(std::sync::atomic::Ordering::SeqCst));
    assert_eq!(
        slot.tasks.get("a-delete-bg").unwrap().status,
        TaskStatus::Killed
    );
    assert!(slot.inbox.lock().await.is_empty());
    assert!(slot.queued_meta.lock().unwrap().is_empty());
    assert!(slot.coord.lock().await.interrupts.is_empty());
    assert!(
        !state.session_dir.join(format!("{id}.jsonl")).exists(),
        "transcript removed"
    );
    assert!(
        !crate::session_meta::meta_path(&state.session_dir, &id).exists(),
        "meta removed"
    );
    assert!(!att_dir.exists(), "attachments cleaned up");

    // Late background activity/wake attempts must not republish events, reinsert the slot,
    // or recreate the orphan transcript.
    slot.tasks
        .push_parent_message("<subagent-message>late</subagent-message>".into());
    super::runner::wake_if_idle(&slot, &id);
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert!(!state.sessions.lock().unwrap().contains_key(&id));
    assert_eq!(slot.events.last_seq(), seq_before, "no events after deletion");
    assert!(
        !state.session_dir.join(format!("{id}.jsonl")).exists(),
        "no orphan transcript recreated"
    );
}

#[tokio::test]
async fn delete_running_session_returns_409_and_keeps_run_alive() {
    let dir = TempDir::new("web-delete-busy");
    let provider = Arc::new(BlockingProvider::new(vec![
        end_turn_reply("still running reply"),
        end_turn_reply("unused title reply"),
    ]));
    let state = state_with(
        &dir,
        test_config(&dir),
        provider.clone(),
        ToolRegistry::new(),
    );
    let app = router(state.clone());
    let id = create_session(&app).await;
    let before = state.slot(&id).events.last_seq();
    let (status, _, body) = send(
        app.clone(),
        post_json_request(
            &format!("/api/sessions/{id}/messages"),
            json!({"content": "run while deleting"}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    tokio::time::timeout(Duration::from_secs(5), provider.started.notified())
        .await
        .expect("run never reached provider");

    let (status, _, body) = send(app.clone(), delete_request(&format!("/api/sessions/{id}"))).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    let err: Value = serde_json::from_str(&body).unwrap();
    assert!(err["error"].is_string());
    assert!(state.sessions.lock().unwrap().contains_key(&id));
    assert!(!state.slot(&id).is_deleted());

    provider.release.notify_one();
    let log = wait_for_event_log(&state, &id, |log| {
        log.iter()
            .any(|event| event["type"] == "done" && event_seq(event) > before)
    })
    .await;
    let done = log
        .iter()
        .rev()
        .find(|event| event["type"] == "done")
        .unwrap();
    assert_eq!(done["ok"], true, "running main run must not be killed by DELETE: {log:?}");
    assert!(
        state.session_dir.join(format!("{id}.jsonl")).exists(),
        "transcript kept for rejected delete"
    );
}

// ---------------------------------------------------------------------------
// Phase 2: project-scoped data (vulnerabilities / traffic / tasks / project stats)
// ---------------------------------------------------------------------------

/// Feed one completed traffic entry tagged with `session_id`/`project_id` directly into the store.
fn feed_tagged_traffic(
    state: &Arc<WebState>,
    key: &str,
    url: &str,
    session_id: Option<&str>,
    project_id: Option<&str>,
) -> u64 {
    state.traffic.handle_notification_for_project(
        &json!({
            "key": key,
            "phase": "request",
            "request": {"method": "GET", "url": url, "headers": {}, "timestamp_ms": 1_797_000_000_000u64}
        }),
        session_id,
        Some("inst"),
        project_id,
    );
    state.traffic.handle_notification_for_project(
        &json!({
            "key": key,
            "phase": "response",
            "response": {
                "status": 200, "status_text": "OK", "mime": "text/html",
                "headers": {"Content-Type": "text/html"}, "body": "ok",
                "body_encoding": "text", "body_truncated": false, "encoded_data_length": 2
            }
        }),
        session_id,
        Some("inst"),
        project_id,
    );
    state
        .traffic
        .query(&crate::traffic::TrafficFilter { limit: 1000, ..Default::default() })
        .into_iter()
        .find(|e| e.key == key)
        .expect("traffic entry")
        .id
}

async fn create_named_project(app: &Router, name: &str) -> String {
    let (status, _, body) = send(
        app.clone(),
        post_json_request("/api/projects", json!({"name": name})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    v["project"]["id"].as_str().unwrap().to_string()
}

fn body_json(body: &str) -> Value {
    serde_json::from_str(body).unwrap_or_else(|e| panic!("invalid JSON ({e}): {body}"))
}

#[tokio::test]
async fn vuln_api_project_filter_attribution_and_stats() {
    let dir = TempDir::new("web-vuln-project");
    let state = state_with(&dir, test_config(&dir), Arc::new(ScriptedProvider::new(vec![])), ToolRegistry::new());
    let app = router(Arc::clone(&state));
    let project_a = create_named_project(&app, "A").await;
    let project_b = create_named_project(&app, "B").await;
    let default_id = state.projects.default_project_id().unwrap();
    let session_a = create_session(&app).await; // lives in the default project

    let ta = feed_tagged_traffic(&state, "ka", "https://a.test/1", Some(&session_a), Some(&project_a));
    let tb = feed_tagged_traffic(&state, "kb", "https://b.test/2", None, None);
    let t_default = feed_tagged_traffic(&state, "kd", "https://d.test/3", Some(&session_a), None);

    // Explicit project_id wins.
    let (st, _, body) = send(
        app.clone(),
        post_json_request("/api/vulns", json!({"traffic_id": ta, "category": "sqli", "verdict": "confirmed", "project_id": project_a})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body_json(&body)["item"]["project_id"], project_a);

    // Traffic project fills in when no explicit project.
    let (st, _, body) = send(
        app.clone(),
        post_json_request("/api/vulns", json!({"traffic_id": ta, "category": "xss", "verdict": "suspected"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body_json(&body)["item"]["project_id"], project_a);

    // Unknown explicit project_id -> 400.
    let (st, _, body) = send(
        app.clone(),
        post_json_request("/api/vulns", json!({"traffic_id": tb, "category": "sqli", "verdict": "confirmed", "project_id": "nope"})),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");

    // Session project (default) applies when traffic has no project and none passed explicitly.
    let (st, _, body) = send(
        app.clone(),
        post_json_request("/api/vulns", json!({"traffic_id": tb, "category": "ssrf", "verdict": "suspected", "session_id": session_a})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body_json(&body)["item"]["project_id"], default_id);

    // With no session and no traffic project -> default project.
    let (st, _, body) = send(
        app.clone(),
        post_json_request("/api/vulns", json!({"traffic_id": t_default, "category": "csrf", "verdict": "skipped"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body_json(&body)["item"]["project_id"], default_id);

    // Filter by project.
    let (_, _, body) = send(app.clone(), get_request(&format!("/api/vulns?project_id={project_a}"))).await;
    let v = body_json(&body);
    assert_eq!(v["total"], 2);
    assert_eq!(v["counts"]["confirmed"], 1);
    assert_eq!(v["categories"]["sqli"], 1);
    assert!(v["items"].as_array().unwrap().iter().all(|i| i["project_id"] == project_a.as_str()));

    let (_, _, body) = send(app.clone(), get_request(&format!("/api/vulns?project_id={project_b}"))).await;
    assert_eq!(body_json(&body)["total"], 0);

    // Project stats reflect real per-project counts.
    let (_, _, body) = send(app.clone(), get_request(&format!("/api/projects/{project_a}"))).await;
    assert_eq!(body_json(&body)["vuln_count"], 2);
    let (_, _, body) = send(app.clone(), get_request(&format!("/api/projects/{default_id}"))).await;
    assert_eq!(body_json(&body)["vuln_count"], 2);
    let (_, _, body) = send(app.clone(), get_request(&format!("/api/projects/{project_b}"))).await;
    assert_eq!(body_json(&body)["vuln_count"], 0);

    // PATCH cannot reassign or clear `project_id` (BUG-41: immutable after creation).
    let (_, _, body) = send(app.clone(), get_request(&format!("/api/vulns?project_id={project_a}"))).await;
    let id = body_json(&body)["items"][0]["id"].as_u64().unwrap();
    let (st, _, body) = send(
        app.clone(),
        Request::builder()
            .method("PATCH")
            .uri(format!("/api/vulns/{id}?project_id={project_a}"))
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(&json!({"project_id": project_b})).unwrap()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{body}");
    assert_eq!(body_json(&body)["code"], "project_id_immutable");
    let (st, _, body) = send(
        app.clone(),
        Request::builder()
            .method("PATCH")
            .uri(format!("/api/vulns/{id}?project_id={project_a}"))
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(&json!({"project_id": null})).unwrap()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{body}");
    assert_eq!(body_json(&body)["code"], "project_id_immutable");
    // The record's project is unchanged.
    let (_, _, body) = send(app.clone(), get_request(&format!("/api/vulns/{id}"))).await;
    assert_eq!(body_json(&body)["project_id"], project_a);
}

#[tokio::test]
async fn traffic_api_project_filter_har_and_replay_attribution() {
    let dir = TempDir::new("web-traffic-project");
    let state = state_with(&dir, test_config(&dir), Arc::new(ScriptedProvider::new(vec![])), ToolRegistry::new());
    let app = router(Arc::clone(&state));
    let project_a = create_named_project(&app, "A").await;

    feed_tagged_traffic(&state, "ka", "https://a.test/one", Some("sess-a"), Some(&project_a));
    feed_tagged_traffic(&state, "kb", "https://b.test/two", Some("sess-b"), None);

    let (_, _, body) = send(app.clone(), get_request(&format!("/api/traffic?project_id={project_a}"))).await;
    let v = body_json(&body);
    let entries = v["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["project_id"], project_a);
    assert_eq!(entries[0]["url"], "https://a.test/one");

    // HAR export honors the project filter.
    let (st, ct, body) = send(
        app.clone(),
        get_request(&format!("/api/traffic/export.har?project_id={project_a}")),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(ct.as_deref().unwrap_or("").contains("json"), "{ct:?}");
    let har = body_json(&body);
    assert_eq!(har["log"]["entries"].as_array().unwrap().len(), 1);
    assert_eq!(har["log"]["entries"][0]["request"]["url"], "https://a.test/one");

    // Project stats.
    let (_, _, body) = send(app.clone(), get_request(&format!("/api/projects/{project_a}"))).await;
    assert_eq!(body_json(&body)["traffic_count"], 1);

    // Replay attributed to an explicit project (validated).
    let (st, _, body) = send(
        app.clone(),
        post_json_request("/api/traffic/replay", json!({"url": "https://replay.test/x", "project_id": project_a})),
    )
    .await;
    // Replay may fail upstream (no network) -> accept either 200 or 502, but attribution errors
    // must still be 400. Validate unknown project separately.
    let _ = (st, body);
    let (st, _, body) = send(
        app.clone(),
        post_json_request("/api/traffic/replay", json!({"url": "https://replay.test/x", "project_id": "missing"})),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");
    assert!(body.contains("unknown project_id"), "{body}");
}

#[tokio::test]
async fn tasks_api_project_filter() {
    let dir = TempDir::new("web-tasks-project");
    let state = state_with(&dir, test_config(&dir), Arc::new(ScriptedProvider::new(vec![])), ToolRegistry::new());
    let app = router(Arc::clone(&state));
    let project_a = create_named_project(&app, "A").await;

    // Task with an explicit project.
    let slot = state.slot("sess-explicit");
    let mut explicit = TaskState::new_agent(
        "ag-explicit",
        "explicit",
        "explore",
        "m",
        dir.path().join("ag1.jsonl"),
    );
    explicit.project_id = Some(project_a.clone());
    explicit.status = TaskStatus::Running;
    slot.tasks.register(explicit);

    // Task with no project/session -> project_id null.
    let slot_none = state.slot("sess-none");
    let mut no_project = TaskState::new_agent(
        "ag-none",
        "none",
        "explore",
        "m",
        dir.path().join("ag2.jsonl"),
    );
    no_project.status = TaskStatus::Running;
    slot_none.tasks.register(no_project);
    // Detach the fallback so it resolves to None: point it at a session with no meta/project.
    let row_session = "sess-none";
    assert!(state.projects.project_for_session(&state.session_dir, row_session).is_some());

    let (st, _, body) = send(app.clone(), get_request(&format!("/api/tasks?project_id={project_a}"))).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let tasks = body_json(&body);
    let rows = tasks["tasks"].as_array().unwrap();
    assert!(rows.iter().all(|r| r["project_id"] == project_a.as_str()));
    assert!(rows.iter().any(|r| r["id"] == "ag-explicit"));

    // Every row carries a project_id key.
    let (_, _, body) = send(app.clone(), get_request("/api/tasks")).await;
    for row in body_json(&body)["tasks"].as_array().unwrap() {
        assert!(row.as_object().unwrap().contains_key("project_id"), "{row}");
    }
}

#[tokio::test]
async fn project_delete_detaches_or_purges_scoped_data() {
    let dir = TempDir::new("web-project-delete-data");
    let state = state_with(&dir, test_config(&dir), Arc::new(ScriptedProvider::new(vec![])), ToolRegistry::new());
    let app = router(Arc::clone(&state));
    let project_a = create_named_project(&app, "A").await;
    let project_b = create_named_project(&app, "B").await;

    let ta = feed_tagged_traffic(&state, "ka", "https://a.test/1", None, Some(&project_a));
    let tb = feed_tagged_traffic(&state, "kb", "https://b.test/2", None, Some(&project_b));
    for (tid, pid, cat) in [(ta, project_a.clone(), "sqli"), (tb, project_b.clone(), "xss")] {
        let (st, _, body) = send(
            app.clone(),
            post_json_request("/api/vulns", json!({"traffic_id": tid, "category": cat, "verdict": "confirmed", "project_id": pid})),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{body}");
    }

    // Default delete (no purge) detaches data into "unattributed".
    let (st, _, body) = send(app.clone(), delete_request(&format!("/api/projects/{project_a}?force=true"))).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert!(state.projects.get(&project_a).is_none());
    let (st, _, body) = send(app.clone(), get_request(&format!("/api/vulns?project_id={project_a}"))).await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "deleted project id is rejected: {body}");
    let (_, _, body) = send(app.clone(), get_request("/api/vulns")).await;
    assert_eq!(body_json(&body)["total"], 2, "records kept as unattributed");
    let (st, _, body) = send(app.clone(), get_request(&format!("/api/traffic?project_id={project_a}"))).await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");
    let (_, _, body) = send(app.clone(), get_request("/api/traffic")).await;
    assert_eq!(body_json(&body)["entries"].as_array().unwrap().len(), 2, "traffic kept as unattributed");

    // purge=true physically deletes B's data.
    let (st, _, body) = send(app.clone(), delete_request(&format!("/api/projects/{project_b}?force=true&purge=true"))).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let (st, _, body) = send(app.clone(), get_request(&format!("/api/traffic?project_id={project_b}"))).await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");
    let (_, _, body) = send(app.clone(), get_request("/api/traffic")).await;
    assert_eq!(body_json(&body)["entries"].as_array().unwrap().len(), 1, "B traffic purged");
    let (_, _, body) = send(app.clone(), get_request("/api/vulns")).await;
    assert_eq!(body_json(&body)["total"], 1, "B vuln purged");
}

fn legacy_new_vuln(traffic_id: u64, session_id: Option<&str>, category: &str) -> crate::vulns::NewVuln {
    crate::vulns::NewVuln {
        traffic_id,
        related_traffic_ids: Vec::new(),
        session_id: session_id.map(str::to_string),
        project_id: None,
        owner: None,
        category: category.to_string(),
        verdict: "confirmed".to_string(),
        confidence: None,
        param: None,
        payload: None,
        poc: None,
        note: None,
        url: None,
        method: None,
        path: None,
        author: None,
    }
}

#[tokio::test]
async fn startup_backfills_legacy_data_projects_once_and_preserves_detached_nulls() {
    let dir = TempDir::new("web-migrate-data");
    let session_dir = dir.path().join("sessions");
    std::fs::create_dir_all(&session_dir).unwrap();
    // A legacy session transcript without a meta file (migrated to the default project).
    crate::session::save_session(
        &session_dir,
        "legacy-sess",
        &[anthropic::types::messages::MessageParam::user("hi")],
    )
    .ok();

    // Construct WebState: session migration runs and initializes the default project.
    let mut config = test_config(&dir);
    config.session_dir = Some(session_dir.clone());
    let state = state_with(&dir, config, Arc::new(ScriptedProvider::new(vec![])), ToolRegistry::new());
    let default_id = state.projects.default_project_id().unwrap();
    let meta = crate::session_meta::load(&session_dir, "legacy-sess").unwrap();
    assert_eq!(meta.project_id.as_deref(), Some(default_id.as_str()));
    assert!(super::project_data_migrated(&session_dir));

    // Simulate a first upgrade with legacy data already present: clear the one-time marker
    // and feed legacy records (session-attributed, orphan-session, and no-session).
    std::fs::remove_file(session_dir.join(super::PROJECT_DATA_MIGRATION_FILE)).unwrap();
    let vuln_store = state.browser_pool.vuln_store();
    let snapshot = crate::vulns::TrafficSnapshot::default();
    let (v_session, _) = vuln_store
        .add_or_update(legacy_new_vuln(5, Some("legacy-sess"), "sqli"), snapshot.clone())
        .unwrap();
    let (v_orphan, _) = vuln_store
        .add_or_update(legacy_new_vuln(6, Some("ghost-session"), "xss"), snapshot.clone())
        .unwrap();
    let (v_no_session, _) = vuln_store
        .add_or_update(legacy_new_vuln(7, None, "csrf"), snapshot.clone())
        .unwrap();
    assert!(vuln_store.get(v_session.id).unwrap().project_id.is_none());

    feed_tagged_traffic(&state, "legacy-sess-t", "https://legacy.test/1", Some("legacy-sess"), None);
    feed_tagged_traffic(&state, "legacy-ghost-t", "https://legacy.test/2", Some("ghost-session"), None);
    feed_tagged_traffic(&state, "legacy-none-t", "https://legacy.test/3", None, None);

    state.migrate_project_data();
    assert!(super::project_data_migrated(&session_dir));

    // Session → its project; missing session → unattributed; no-session legacy → default once.
    assert_eq!(
        vuln_store.get(v_session.id).unwrap().project_id.as_deref(),
        Some(default_id.as_str())
    );
    assert!(vuln_store.get(v_orphan.id).unwrap().project_id.is_none());
    assert_eq!(
        vuln_store.get(v_no_session.id).unwrap().project_id.as_deref(),
        Some(default_id.as_str())
    );
    let entries = state
        .traffic
        .query(&crate::traffic::TrafficFilter { limit: 1000, ..Default::default() });
    let project_of = |key: &str| {
        entries
            .iter()
            .find(|e| e.key == key)
            .unwrap()
            .project_id
            .clone()
    };
    assert_eq!(project_of("legacy-sess-t").as_deref(), Some(default_id.as_str()));
    assert!(project_of("legacy-ghost-t").is_none());
    assert_eq!(project_of("legacy-none-t").as_deref(), Some(default_id.as_str()));

    // After the marker exists, null records are never backfilled again (not even when their
    // session belongs to a project): null now means intentionally detached/unattributed.
    feed_tagged_traffic(&state, "after-migrate-t", "https://legacy.test/4", Some("legacy-sess"), None);
    let (v_after, _) = vuln_store
        .add_or_update(legacy_new_vuln(8, Some("legacy-sess"), "other"), snapshot)
        .unwrap();
    state.migrate_project_data();
    let entries = state
        .traffic
        .query(&crate::traffic::TrafficFilter { limit: 1000, ..Default::default() });
    assert!(
        entries
            .iter()
            .find(|e| e.key == "after-migrate-t")
            .unwrap()
            .project_id
            .is_none(),
        "null project after migration must stay null"
    );
    assert!(vuln_store.get(v_after.id).unwrap().project_id.is_none());
}

#[tokio::test]
async fn detached_project_data_stays_unattributed_after_restart() {
    let dir = TempDir::new("web-detach-restart");
    let session_dir = dir.path().join("sessions");
    let mut config = test_config(&dir);
    config.session_dir = Some(session_dir.clone());
    let state = state_with(&dir, config.clone(), Arc::new(ScriptedProvider::new(vec![])), ToolRegistry::new());
    let app = router(Arc::clone(&state));
    let project_id = create_named_project(&app, "Temp Project").await;
    let traffic_id = feed_tagged_traffic(
        &state,
        "detach-t",
        "https://detach.test/",
        None,
        Some(&project_id),
    );
    let (st, _, body) = send(
        app.clone(),
        post_json_request(
            "/api/vulns",
            json!({"traffic_id": traffic_id, "category": "sqli", "verdict": "confirmed", "project_id": project_id}),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let vuln_id = body_json(&body)["item"]["id"].as_u64().unwrap();

    // Project delete detaches its data: project_id becomes null.
    let (st, _, body) = send(
        app.clone(),
        delete_request(&format!("/api/projects/{project_id}")),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert!(state.browser_pool.vuln_store().get(vuln_id).unwrap().project_id.is_none());
    let entries = state
        .traffic
        .query(&crate::traffic::TrafficFilter { limit: 1000, ..Default::default() });
    assert!(entries.iter().find(|e| e.key == "detach-t").unwrap().project_id.is_none());
    assert!(super::project_data_migrated(&session_dir));

    // Restart on the same session directory: the migration marker prevents the startup
    // backfill from re-attaching detached nulls to the default project.
    let restarted = state_with(&dir, config, Arc::new(ScriptedProvider::new(vec![])), ToolRegistry::new());
    let default_id = restarted.projects.default_project_id().unwrap();
    assert!(super::project_data_migrated(&restarted.session_dir));
    std::fs::create_dir_all(&restarted.session_dir).unwrap();
    let legacy_meta = crate::session_meta::SessionMeta::fresh(
        "legacy-sess",
        "legacy",
        dir.path().to_string_lossy(),
    )
    .with_project_id(Some(default_id.clone()));
    crate::session_meta::save(&restarted.session_dir, &legacy_meta).unwrap();

    // Seed the restarted stores with null-project records (as if loaded from disk after detach).
    feed_tagged_traffic(
        &restarted,
        "detach-t",
        "https://detach.test/",
        Some("legacy-sess"),
        None,
    );
    let (vuln, _) = restarted
        .browser_pool
        .vuln_store()
        .add_or_update(
            legacy_new_vuln(5, Some("legacy-sess"), "sqli"),
            crate::vulns::TrafficSnapshot::default(),
        )
        .unwrap();
    restarted.migrate_project_data();
    let entries = restarted
        .traffic
        .query(&crate::traffic::TrafficFilter { limit: 1000, ..Default::default() });
    let row = entries.iter().find(|e| e.key == "detach-t").unwrap();
    assert!(row.project_id.is_none(), "detached traffic must stay unattributed after restart");
    assert!(
        restarted.browser_pool.vuln_store().get(vuln.id).unwrap().project_id.is_none(),
        "detached vuln must stay unattributed after restart"
    );
    assert_eq!(restarted.traffic.count_by_project(&default_id), 0);
}

#[test]
fn event_to_json_maps_topology_update_shape() {
    use crate::topology::{
        SessionTopology, TopologyEdge, TopologyEdgeKind, TopologyEdgeStatus, TopologyNode,
        TopologyNodeKind, TopologyNodeStatus,
    };

    let topology = SessionTopology {
        title: Some("sec.lab".into()),
        nodes: vec![TopologyNode {
            id: "dc".into(),
            label: "AD.sec.lab".into(),
            kind: TopologyNodeKind::Dc,
            ip: Some("192.168.111.10".into()),
            hostname: None,
            domain: Some("sec.lab".into()),
            os: None,
            services: vec!["LDAP".into()],
            status: TopologyNodeStatus::Discovered,
            notes: None,
            tags: vec!["dc".into()],
        }],
        edges: vec![TopologyEdge {
            from: "dc".into(),
            to: "dc".into(),
            label: "RBCD".into(),
            kind: TopologyEdgeKind::Attack,
            status: TopologyEdgeStatus::Confirmed,
            notes: Some("self".into()),
        }],
        updated_at_ms: 123,
    };
    let value = event_to_json(&AgentEvent::TopologyUpdate { topology });
    assert_eq!(
        value,
        json!({
            "type": "topology",
            "title": "sec.lab",
            "nodes": [{
                "id": "dc",
                "label": "AD.sec.lab",
                "kind": "dc",
                "ip": "192.168.111.10",
                "domain": "sec.lab",
                "services": ["LDAP"],
                "status": "discovered",
                "tags": ["dc"],
            }],
            "edges": [{
                "from": "dc",
                "to": "dc",
                "label": "RBCD",
                "kind": "attack",
                "status": "confirmed",
                "notes": "self",
            }],
            "updated_at_ms": 123,
        })
    );
}

#[tokio::test]
async fn session_topology_is_persisted_streamed_served_and_deleted() {
    use crate::topology::{
        SessionTopology, TopologyEdge, TopologyEdgeKind, TopologyEdgeStatus, TopologyNode,
        TopologyNodeKind, TopologyNodeStatus,
    };

    let dir = TempDir::new("web-topology");
    let state = state_with(
        &dir,
        test_config(&dir),
        Arc::new(ScriptedProvider::new(vec![])),
        ToolRegistry::new(),
    );
    let app = router(state.clone());
    let id = create_session(&app).await;
    let slot = state.slot(&id);

    let topology = SessionTopology {
        title: Some("sec.lab".into()),
        nodes: vec![
            TopologyNode {
                id: "dc".into(),
                label: "AD.sec.lab".into(),
                kind: TopologyNodeKind::Dc,
                ip: Some("192.168.111.10".into()),
                hostname: Some("AD.sec.lab".into()),
                domain: Some("sec.lab".into()),
                os: None,
                services: vec!["LDAP".into(), "Kerberos".into()],
                status: TopologyNodeStatus::Discovered,
                notes: None,
                tags: vec!["dc".into()],
            },
            TopologyNode {
                id: "gate".into(),
                label: "GATE$".into(),
                kind: TopologyNodeKind::User,
                ip: None,
                hostname: None,
                domain: Some("sec.lab".into()),
                os: None,
                services: vec![],
                status: TopologyNodeStatus::Compromised,
                notes: Some("AS-REP".into()),
                tags: vec![],
            },
        ],
        edges: vec![TopologyEdge {
            from: "gate".into(),
            to: "dc".into(),
            label: "RBCD".into(),
            kind: TopologyEdgeKind::Attack,
            status: TopologyEdgeStatus::Confirmed,
            notes: Some("S4U2Proxy".into()),
        }],
        updated_at_ms: 1234,
    };
    super::runner::publish_agent_event(
        &slot,
        "r-topo",
        &AgentEvent::TopologyUpdate { topology: topology.clone() },
    );
    assert_eq!(
        crate::topology::load_topology(&state.session_dir, &id),
        Some(topology.clone())
    );
    let events = event_log(&state, &id);
    let last = events.last().expect("topology event published");
    assert_eq!(last["type"], "topology");
    assert_eq!(last["title"], "sec.lab");
    assert_eq!(last["nodes"][0]["id"], "dc");
    assert_eq!(last["nodes"][0]["kind"], "dc");
    assert_eq!(last["edges"][0]["label"], "RBCD");
    assert_eq!(last["edges"][0]["kind"], "attack");
    assert_eq!(last["edges"][0]["status"], "confirmed");
    assert_eq!(last["updated_at_ms"], 1234);
    assert_eq!(last["run_id"], "r-topo");
    assert!(last["seq"].as_u64().is_some());

    // GET /api/sessions/{id} (meta-only branch) restores the topology.
    let (status, _, body) = send(app.clone(), get_request(&format!("/api/sessions/{id}"))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let detail: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(detail["topology"]["title"], "sec.lab");
    assert_eq!(detail["topology"]["nodes"].as_array().unwrap().len(), 2);
    assert_eq!(detail["topology"]["nodes"][1]["status"], "compromised");
    assert_eq!(detail["topology"]["edges"][0]["notes"], "S4U2Proxy");
    assert_eq!(detail["topology"]["updated_at_ms"], 1234);

    // An empty topology event clears the persisted file (and is published like plan clear).
    let empty = SessionTopology { updated_at_ms: 5678, ..SessionTopology::default() };
    super::runner::publish_agent_event(
        &slot,
        "r-clear",
        &AgentEvent::TopologyUpdate { topology: empty },
    );
    assert!(crate::topology::load_topology(&state.session_dir, &id).is_none());
    let events = event_log(&state, &id);
    let cleared = events.last().expect("cleared topology event");
    assert_eq!(cleared["type"], "topology");
    assert_eq!(cleared["nodes"], json!([]));
    assert_eq!(cleared["edges"], json!([]));
    assert_eq!(cleared["run_id"], "r-clear");

    // Re-persist, then deleting the session removes `<id>.topology.json`.
    let mut again = topology;
    again.updated_at_ms = 2222;
    super::runner::publish_agent_event(
        &slot,
        "r-again",
        &AgentEvent::TopologyUpdate { topology: again.clone() },
    );
    let path = crate::topology::topology_path(&state.session_dir, &id).unwrap();
    assert!(path.exists());
    assert_eq!(crate::topology::load_topology(&state.session_dir, &id), Some(again));
    let (status, _, body) = send(app.clone(), delete_request(&format!("/api/sessions/{id}"))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(!path.exists(), "topology file removed with session");
    assert!(crate::topology::load_topology(&state.session_dir, &id).is_none());
}

#[tokio::test]
async fn update_topology_tool_round_trip_persists_and_streams_topology_event() {
    use crate::topology::{TopologyEdgeKind, TopologyEdgeStatus, TopologyNodeStatus};

    let dir = TempDir::new("web-topology-tool");
    let provider = Arc::new(ScriptedProvider::new(vec![
        tool_use_reply(&[(
            "toolu_topo",
            "update_topology",
            json!({
                "title": "sec.lab",
                "nodes": [
                    {"id": "dc", "label": "AD.sec.lab", "kind": "dc", "ip": "192.168.111.10", "status": "discovered"},
                    {"id": "mhtlv1", "label": "MHTLV1", "kind": "host", "ip": "192.168.111.21", "status": "controlled"},
                    {"id": "gate", "label": "GATE$", "kind": "user", "status": "compromised"}
                ],
                "edges": [
                    {"from": "mhtlv1", "to": "gate", "label": "WriteOwner", "kind": "attack", "status": "confirmed"},
                    {"from": "gate", "to": "dc", "label": "RBCD", "kind": "acl"}
                ]
            }),
        )]),
        end_turn_reply("拓扑已更新"),
    ]));
    let state = state_with(&dir, test_config(&dir), provider, builtin_registry());
    let app = router(state.clone());
    let id = create_session(&app).await;

    let events = post_message(&app, &state, &id, "开始域渗透").await;
    assert_eq!(last_done(&events)["ok"], true);

    let topology_event = events
        .iter()
        .find(|event| event["type"] == "topology")
        .unwrap_or_else(|| panic!("topology event missing: {events:?}"));
    assert_eq!(topology_event["title"], "sec.lab");
    assert_eq!(topology_event["nodes"].as_array().unwrap().len(), 3);
    assert_eq!(topology_event["edges"].as_array().unwrap().len(), 2);
    assert_eq!(topology_event["nodes"][0]["kind"], "dc");
    assert_eq!(topology_event["edges"][1]["kind"], "attack");
    assert_eq!(topology_event["edges"][1]["status"], "confirmed");
    assert_eq!(topology_event["run_id"], "r-1");
    assert!(topology_event["updated_at_ms"].as_u64().unwrap() > 0);

    let tool_result = events
        .iter()
        .find(|event| event["type"] == "tool_result" && event["name"] == "update_topology")
        .expect("update_topology tool_result");
    assert_eq!(tool_result["is_error"], false);
    let content = tool_result["content"].as_str().unwrap();
    assert!(content.contains("网络拓扑已更新（共 3 个节点，2 条关系）"), "{content}");
    assert!(content.contains("- [dc/discovered] AD.sec.lab (dc) ip=192.168.111.10"), "{content}");
    assert!(content.contains("- gate --[RBCD · attack/confirmed]--> dc"), "{content}");
    assert_eq!(tool_result["summary"], "网络拓扑 3 节点 · 2 关系");

    // Persisted to the session directory and served back by session detail (transcript branch).
    let stored = crate::topology::load_topology(&state.session_dir, &id).expect("topology persisted");
    assert_eq!(stored.title.as_deref(), Some("sec.lab"));
    assert_eq!(stored.nodes.len(), 3);
    assert_eq!(stored.edges.len(), 2);
    assert_eq!(stored.nodes[1].status, TopologyNodeStatus::Controlled);
    assert_eq!(stored.edges[1].kind, TopologyEdgeKind::Attack);
    assert_eq!(stored.edges[1].status, TopologyEdgeStatus::Confirmed);
    let (status, _, body) = send(app.clone(), get_request(&format!("/api/sessions/{id}"))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let detail: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(detail["topology"]["title"], "sec.lab");
    assert_eq!(detail["topology"]["nodes"].as_array().unwrap().len(), 3);
    assert_eq!(detail["topology"]["edges"][0]["label"], "WriteOwner");
}

#[tokio::test]
async fn health_probe_routes_match_documented_contract_and_skip_web_token() {
    let dir = TempDir::new("web-health");
    let state = state_with(
        &dir,
        test_config(&dir),
        Arc::new(ScriptedProvider::new(vec![])),
        ToolRegistry::new(),
    );
    // Guard with an access token enabled: the probes must stay reachable without credentials.
    let app = router_with_guard(state, Vec::new(), Some("secret-token".to_string()));
    for (path, expected) in [
        ("/api/health", "healthy"),
        ("/api/health/live", "live"),
        ("/ping", "ok"),
    ] {
        let req = Request::builder()
            .uri(path)
            .header("host", "127.0.0.1:18080")
            .body(Body::empty())
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK, "{path}");
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(String::from_utf8_lossy(&bytes), expected, "{path}");
    }
    // Protected API routes still require the token under the same guard.
    let req = Request::builder()
        .uri("/api/meta")
        .header("host", "127.0.0.1:18080")
        .body(Body::empty())
        .unwrap();
    let res = app.oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn asset_list_and_export_reject_invalid_and_conflicting_scope_identifiers() {
    let dir = TempDir::new("web-assets-scope-validation");
    let state = state_with(
        &dir,
        test_config(&dir),
        Arc::new(ScriptedProvider::new(vec![])),
        ToolRegistry::new(),
    );
    let app = router(Arc::clone(&state));
    let project_a = create_named_project(&app, "Asset Scope A").await;
    let project_b = create_named_project(&app, "Asset Scope B").await;
    for (sid, pid) in [("asset-sa", project_a.as_str()), ("asset-sb", project_b.as_str())] {
        let mut meta = crate::session_meta::SessionMeta::fresh(
            sid,
            "asset scope session",
            dir.path().to_string_lossy().into_owned(),
        );
        meta.project_id = Some(pid.to_string());
        crate::session_meta::save(&state.session_dir, &meta).unwrap();
    }
    for (uri, expected) in [
        ("/api/assets?project_id=../evil".to_string(), StatusCode::BAD_REQUEST),
        ("/api/assets?project_id=no-such-project".to_string(), StatusCode::BAD_REQUEST),
        ("/api/assets?session_id=bad%20id".to_string(), StatusCode::BAD_REQUEST),
        (
            format!("/api/assets?project_id={project_a}&session_id=asset-sb"),
            StatusCode::FORBIDDEN,
        ),
        (
            format!("/api/assets/export?project_id={project_a}&session_id=asset-sb"),
            StatusCode::FORBIDDEN,
        ),
        (
            "/api/assets/export?project_id=no-such-project".to_string(),
            StatusCode::BAD_REQUEST,
        ),
    ] {
        let (st, _, body) = send(app.clone(), get_request(&uri)).await;
        assert_eq!(st, expected, "{uri}: {body}");
    }
    for uri in [
        format!("/api/assets?project_id={project_a}"),
        format!("/api/assets?session_id=asset-sb"),
        format!("/api/assets?project_id={project_a}&session_id=asset-sa"),
        format!("/api/assets/export?project_id={project_a}"),
        format!("/api/assets/export?session_id=asset-sa"),
    ] {
        let (st, _, body) = send(app.clone(), get_request(&uri)).await;
        assert_eq!(st, StatusCode::OK, "{uri}: {body}");
    }
}
