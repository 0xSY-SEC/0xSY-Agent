//! Integration tests for Streamable HTTP MCP, concurrent connect, runtime state, hot reload
//! and MCP prompt slash expansion. Uses a real local axum HTTP server bound to `127.0.0.1:0`.

use crate::config::Config;
use crate::mcp::client::McpClient;
use crate::mcp::config::McpServerConfig;
use crate::mcp::manager::McpManager;
use crate::mcp::tool::McpTool;
use crate::tools::ToolRegistry;
use crate::tools::contract::{Tool, ToolContext};
use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::task::JoinHandle;

#[derive(Debug, Clone)]
pub(crate) struct RecordedRequest {
    pub method: String,
    pub headers: HashMap<String, String>,
    pub params: Value,
}

struct MockShared {
    session_counter: AtomicU64,
    current_session: Mutex<Option<String>>,
    init_delay_ms: u64,
    request_delay_ms: u64,
    require_session: bool,
    sse_tools_call: bool,
    has_resources: bool,
    init_fail_status: AtomicU64,
    fail_status: AtomicU64,
    expire_next_session: AtomicBool,
    expire_status: AtomicU64,
    get_stream_list_changed: AtomicBool,
    get_stream_sessions: Mutex<Vec<String>>,
    tools: Mutex<Vec<Value>>,
    prompts: Mutex<Vec<Value>>,
    prompt_reply_template: String,
    requests: Mutex<Vec<RecordedRequest>>,
    prompt_args_seen: Mutex<Vec<HashMap<String, String>>>,
    tools_list_calls: AtomicU64,
    tools_call_count: AtomicU64,
    initialize_count: AtomicU64,
    initialized_notifications: AtomicU64,
}

impl MockShared {
    fn new() -> Self {
        Self {
            session_counter: AtomicU64::new(0),
            current_session: Mutex::new(None),
            init_delay_ms: 0,
            request_delay_ms: 0,
            require_session: true,
            sse_tools_call: false,
            has_resources: false,
            init_fail_status: AtomicU64::new(0),
            fail_status: AtomicU64::new(0),
            expire_next_session: AtomicBool::new(false),
            expire_status: AtomicU64::new(404),
            get_stream_list_changed: AtomicBool::new(false),
            get_stream_sessions: Mutex::new(Vec::new()),
            tools: Mutex::new(default_tools()),
            prompts: Mutex::new(default_prompts()),
            prompt_reply_template: "Explain {topic} in {lang}".to_string(),
            requests: Mutex::new(Vec::new()),
            prompt_args_seen: Mutex::new(Vec::new()),
            tools_list_calls: AtomicU64::new(0),
            tools_call_count: AtomicU64::new(0),
            initialize_count: AtomicU64::new(0),
            initialized_notifications: AtomicU64::new(0),
        }
    }

    fn record(&self, headers: &HeaderMap, body: &Value) {
        let map: HashMap<String, String> = headers
            .iter()
            .filter_map(|(k, v)| v.to_str().ok().map(|v| (k.as_str().to_ascii_lowercase(), v.to_string())))
            .collect();
        self.requests.lock().unwrap().push(RecordedRequest {
            method: body.get("method").and_then(Value::as_str).unwrap_or("").to_string(),
            headers: map,
            params: body.get("params").cloned().unwrap_or(Value::Null),
        });
    }
}

fn default_tools() -> Vec<Value> {
    vec![json!({
        "name": "greet",
        "description": "Greet someone",
        "inputSchema": {"type": "object", "properties": {"name": {"type": "string"}}}
    })]
}

fn default_prompts() -> Vec<Value> {
    vec![json!({
        "name": "explain",
        "description": "Explain a topic",
        "arguments": [
            {"name": "topic", "description": "Topic to explain", "required": true},
            {"name": "lang", "description": "Language", "required": false}
        ]
    })]
}

/// Builder-style options for [`MockMcpServer`].
pub(crate) struct MockMcpOptions {
    pub init_delay_ms: u64,
    pub request_delay_ms: u64,
    pub sse_tools_call: bool,
    pub require_session: bool,
    pub has_resources: bool,
    pub tools: Vec<Value>,
    pub prompts: Vec<Value>,
}

impl Default for MockMcpOptions {
    fn default() -> Self {
        Self {
            init_delay_ms: 0,
            request_delay_ms: 0,
            sse_tools_call: false,
            require_session: true,
            has_resources: false,
            tools: default_tools(),
            prompts: default_prompts(),
        }
    }
}

pub(crate) struct MockMcpServer {
    pub url: String,
    shared: Arc<MockShared>,
    handle: JoinHandle<()>,
}

impl Drop for MockMcpServer {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

impl MockMcpServer {
    pub async fn start(opts: MockMcpOptions) -> Self {
        let mut shared = MockShared::new();
        shared.init_delay_ms = opts.init_delay_ms;
        shared.request_delay_ms = opts.request_delay_ms;
        shared.sse_tools_call = opts.sse_tools_call;
        shared.require_session = opts.require_session;
        shared.has_resources = opts.has_resources;
        shared.tools = Mutex::new(opts.tools);
        shared.prompts = Mutex::new(opts.prompts);
        let shared = Arc::new(shared);

        let app = Router::new()
            .route("/mcp", post(handle_post).get(handle_get))
            .route("/mcp-redirect", post(handle_mcp_redirect))
            .with_state(Arc::clone(&shared));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        Self { url: format!("http://127.0.0.1:{}/mcp", addr.port()), shared, handle }
    }

    pub fn server_config(&self, name: &str) -> McpServerConfig {
        McpServerConfig::http(name, &self.url)
    }

    pub fn set_tools(&self, tools: Vec<Value>) {
        *self.shared.tools.lock().unwrap() = tools;
    }

    pub fn requests(&self) -> Vec<RecordedRequest> {
        self.shared.requests.lock().unwrap().clone()
    }

    pub fn requests_for(&self, method: &str) -> Vec<RecordedRequest> {
        self.requests().into_iter().filter(|r| r.method == method).collect()
    }

    pub fn prompt_args_seen(&self) -> Vec<HashMap<String, String>> {
        self.shared.prompt_args_seen.lock().unwrap().clone()
    }

    pub fn set_prompts(&self, prompts: Vec<Value>) {
        *self.shared.prompts.lock().unwrap() = prompts;
    }

    pub fn get_stream_sessions(&self) -> Vec<String> {
        self.shared.get_stream_sessions.lock().unwrap().clone()
    }

    pub fn expire_next_session_with(&self, status: u16) {
        self.shared.expire_status.store(status as u64, Ordering::SeqCst);
        self.shared.expire_next_session.store(true, Ordering::SeqCst);
    }

    pub fn enable_get_stream(&self) {
        self.shared.get_stream_list_changed.store(true, Ordering::SeqCst);
    }

    pub fn set_fail_status(&self, status: u64) {
        self.shared.fail_status.store(status, Ordering::SeqCst);
    }


    pub fn initialize_count(&self) -> u64 {
        self.shared.initialize_count.load(Ordering::SeqCst)
    }
}

async fn handle_mcp_redirect() -> Response {
    Response::builder()
        .status(StatusCode::TEMPORARY_REDIRECT)
        .header("location", "/mcp")
        .body(Body::empty())
        .unwrap()
}

fn json_response(status: StatusCode, value: &Value, session: Option<&str>) -> Response {
    let mut builder = Response::builder()
        .status(status)
        .header("content-type", "application/json");
    if let Some(session) = session {
        builder = builder.header("mcp-session-id", session);
    }
    builder.body(Body::from(serde_json::to_vec(value).unwrap())).unwrap()
}

/// Minimal HTTP server that answers every POST on `/redirect` with a configured redirect
/// status + `Location` and records the first-hop request headers.
struct Redirector {
    url: String,
    recorded: Arc<Mutex<Vec<HashMap<String, String>>>>,
    handle: JoinHandle<()>,
}

impl Drop for Redirector {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

async fn start_redirector(status: StatusCode, location: String) -> Redirector {
    let recorded: Arc<Mutex<Vec<HashMap<String, String>>>> = Arc::new(Mutex::new(Vec::new()));
    let recs = Arc::clone(&recorded);
    let app = Router::new().route(
        "/redirect",
        post(move |headers: HeaderMap| {
            let recs = Arc::clone(&recs);
            let location = location.clone();
            async move {
                let map: HashMap<String, String> = headers
                    .iter()
                    .filter_map(|(k, v)| v.to_str().ok().map(|v| (k.as_str().to_ascii_lowercase(), v.to_string())))
                    .collect();
                recs.lock().unwrap().push(map);
                Response::builder()
                    .status(status)
                    .header("location", location)
                    .body(Body::empty())
                    .unwrap()
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    Redirector { url: format!("http://{}/redirect", addr), recorded, handle }
}

fn text_response(status: StatusCode, text: &str) -> Response {
    Response::builder()
        .status(status)
        .header("content-type", "text/plain")
        .body(Body::from(text.to_string()))
        .unwrap()
}

async fn handle_get(State(shared): State<Arc<MockShared>>, headers: HeaderMap) -> Response {
    if !shared.get_stream_list_changed.load(Ordering::SeqCst) {
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    }
    let session = headers
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    shared.get_stream_sessions.lock().unwrap().push(session);
    // Emit one list_changed notification over a real SSE GET stream, then close.
    let sse = "event: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/tools/list_changed\"}\n\n";
    Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "text/event-stream")
        .body(Body::from(sse.to_string()))
        .unwrap()
}

async fn handle_post(State(shared): State<Arc<MockShared>>, headers: HeaderMap, body: Bytes) -> Response {
    let value: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(_) => return text_response(StatusCode::BAD_REQUEST, "invalid json"),
    };
    shared.record(&headers, &value);
    let method = value.get("method").and_then(Value::as_str).unwrap_or("").to_string();
    let params = value.get("params").cloned().unwrap_or(Value::Null);
    let id = value.get("id").cloned();

    // JSON-RPC notification (no id).
    if id.is_none() {
        if method == "notifications/initialized" {
            shared.initialized_notifications.fetch_add(1, Ordering::SeqCst);
        }
        return StatusCode::ACCEPTED.into_response();
    }

    if shared.request_delay_ms > 0 {
        tokio::time::sleep(Duration::from_millis(shared.request_delay_ms)).await;
    }

    if method == "initialize" {
        let fail = shared.init_fail_status.load(Ordering::SeqCst);
        if fail > 0 {
            return text_response(StatusCode::from_u16(fail as u16).unwrap(), "init unavailable");
        }
        if shared.init_delay_ms > 0 {
            tokio::time::sleep(Duration::from_millis(shared.init_delay_ms)).await;
        }
        shared.initialize_count.fetch_add(1, Ordering::SeqCst);
        let n = shared.session_counter.fetch_add(1, Ordering::SeqCst) + 1;
        let session = format!("sess-{n}");
        *shared.current_session.lock().unwrap() = Some(session.clone());
        let mut caps = json!({"tools": {"listChanged": true}, "prompts": {}});
        if shared.has_resources {
            caps["resources"] = json!({});
        }
        return json_response(
            StatusCode::OK,
            &json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": caps,
                    "serverInfo": {"name": "mock-http-mcp", "version": "1.0"}
                }
            }),
            Some(&session),
        );
    }

    // Non-initialize requests with an active session.
    if shared.require_session {
        if shared.expire_next_session.swap(false, Ordering::SeqCst) {
            let status = shared.expire_status.load(Ordering::SeqCst) as u16;
            let status = StatusCode::from_u16(status).unwrap_or(StatusCode::NOT_FOUND);
            return text_response(status, "session expired");
        }
        let sent = headers.get("mcp-session-id").and_then(|v| v.to_str().ok());
        let expected = shared.current_session.lock().unwrap().clone();
        if sent != expected.as_deref() {
            return text_response(StatusCode::NOT_FOUND, "unknown or missing session");
        }
    }

    let fail = shared.fail_status.load(Ordering::SeqCst);
    if fail > 0 {
        return text_response(StatusCode::from_u16(fail as u16).unwrap(), "injected failure");
    }

    match method.as_str() {
        "tools/list" => {
            shared.tools_list_calls.fetch_add(1, Ordering::SeqCst);
            let tools = shared.tools.lock().unwrap().clone();
            json_response(
                StatusCode::OK,
                &json!({"jsonrpc": "2.0", "id": id, "result": {"tools": tools}}),
                None,
            )
        }
        "tools/call" => {
            shared.tools_call_count.fetch_add(1, Ordering::SeqCst);
            let name = params.get("name").and_then(Value::as_str).unwrap_or("");
            let tool_result = json!({
                "content": [{"type": "text", "text": format!("result for {name}")}],
                "isError": false
            });
            if shared.sse_tools_call {
                // Real chunked SSE stream: tools + prompts list_changed notifications +
                // unrelated id response + our matching response, with a TCP chunk boundary
                // splitting an event.
                let ev1 = "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/tools/list_changed\"}\r\n\r\n";
                let ev1b = "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/prompts/list_changed\"}\n\n";
                let ev2 = format!(
                    "event: message\ndata: {}\n\n",
                    json!({"jsonrpc": "2.0", "id": 999_999, "result": {"content": [{"type": "text", "text": "WRONG"}]}})
                );
                let ev3 = format!(
                    "data: {}\n\n",
                    json!({"jsonrpc": "2.0", "id": id, "result": tool_result})
                );
                let combined = format!("{ev1}{ev1b}{ev2}{ev3}");
                let split_at = ev1.len() + ev1b.len() + ev2.len() + ev3.len() / 2;
                let part1 = combined.as_bytes()[..split_at].to_vec();
                let part2 = combined.as_bytes()[split_at..].to_vec();

                let (tx, rx) = tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(4);
                tokio::spawn(async move {
                    if tx.send(Ok(Bytes::from(part1))).await.is_err() {
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(25)).await;
                    let _ = tx.send(Ok(Bytes::from(part2))).await;
                });
                return Response::builder()
                    .status(StatusCode::OK)
                    .header("content-type", "text/event-stream")
                    .header("cache-control", "no-cache")
                    .body(Body::from_stream(tokio_stream::wrappers::ReceiverStream::new(rx)))
                    .unwrap();
            }
            json_response(
                StatusCode::OK,
                &json!({"jsonrpc": "2.0", "id": id, "result": tool_result}),
                None,
            )
        }
        "prompts/list" => {
            let prompts = shared.prompts.lock().unwrap().clone();
            json_response(
                StatusCode::OK,
                &json!({"jsonrpc": "2.0", "id": id, "result": {"prompts": prompts}}),
                None,
            )
        }
        "prompts/get" => {
            let prompt_name = params.get("name").and_then(Value::as_str).unwrap_or("");
            let args_value = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
            let mut args: HashMap<String, String> = HashMap::new();
            if let Some(obj) = args_value.as_object() {
                for (k, v) in obj {
                    if let Some(s) = v.as_str() {
                        args.insert(k.clone(), s.to_string());
                    }
                }
            }
            shared.prompt_args_seen.lock().unwrap().push(args.clone());
            let known = shared.prompts.lock().unwrap().iter().any(|p| p.get("name").and_then(Value::as_str) == Some(prompt_name));
            if !known {
                return json_response(
                    StatusCode::OK,
                    &json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32602, "message": format!("unknown prompt: {prompt_name}")}}),
                    None,
                );
            }
            let mut text = shared.prompt_reply_template.clone();
            for (key, value) in &args {
                text = text.replace(&format!("{{{key}}}"), value);
            }
            json_response(
                StatusCode::OK,
                &json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "description": "rendered",
                        "messages": [
                            {"role": "user", "content": {"type": "text", "text": text}},
                            {"role": "assistant", "content": "tail note"}
                        ]
                    }
                }),
                None,
            )
        }
        "resources/list" if shared.has_resources => json_response(
            StatusCode::OK,
            &json!({"jsonrpc": "2.0", "id": id, "result": {"resources": [{"uri": "file:///a", "name": "a"}]}}),
            None,
        ),
        other => json_response(
            StatusCode::OK,
            &json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32601, "message": format!("Method not found: {other}")}}),
            None,
        ),
    }
}

fn tool_ctx() -> ToolContext {
    ToolContext {
        caller_id: None,
        session_id: None,
        project_id: None,
        cwd: PathBuf::from("."),
        bash_timeout_ms: 1_000,
        max_result_size_chars: 30_000,
        tool_output_dir: std::env::temp_dir(),
        parent_agent: None,
        parent_tool_use_id: None,
        subagent_event_tx: None,
        skills: None,
        tasks: None,
        tools: None,
        traffic: None,
    }
}

// ---------------------------------------------------------------------------
// Streamable HTTP client protocol tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn http_initialize_session_headers_json_and_sse_tools_call_list_changed() {
    let mock = MockMcpServer::start(MockMcpOptions {
        sse_tools_call: true,
        has_resources: true,
        ..Default::default()
    })
    .await;
    let mut cfg = mock.server_config("remote");
    cfg.headers.insert("X-Custom".into(), "custom-val".into());

    let client = McpClient::connect_http(&cfg, 5_000).await.unwrap();
    assert_eq!(client.protocol_version(), Some("2025-03-26"));

    // Initialize response gave session id; tools/list (JSON) carries session + protocol + custom headers.
    let tools = client.list_tools().await.unwrap();
    assert_eq!(tools.len(), 1);
    assert_eq!(tools[0].name, "greet");

    let list_reqs = mock.requests_for("tools/list");
    assert!(!list_reqs.is_empty());
    let list_headers = &list_reqs.last().unwrap().headers;
    assert_eq!(list_headers.get("mcp-session-id").map(String::as_str), Some("sess-1"));
    assert_eq!(list_headers.get("mcp-protocol-version").map(String::as_str), Some("2025-03-26"));
    assert_eq!(list_headers.get("x-custom").map(String::as_str), Some("custom-val"));
    assert!(list_headers.get("accept").map(|v| v.contains("application/json") && v.contains("text/event-stream")).unwrap_or(false));
    assert_eq!(mock.shared.initialized_notifications.load(Ordering::SeqCst), 1);

    // tools/call responds over SSE containing list_changed, unrelated id and our result.
    let before_version = client.tools_list_version_now();
    let result = client.call_tool("greet", json!({"name": "Ada"})).await.unwrap();
    assert!(!result.is_error, "unexpected error result: {result:?}");
    assert_eq!(result.content[0]["text"], "result for greet", "must pick matching id, not id 999999");
    assert!(client.tools_list_version_now() > before_version, "SSE list_changed bumped version counter");

    // Stdio-only close is a safe no-op on HTTP; closing stops calls cleanly.
    client.close().await;
    mock.shared.requests.lock().unwrap().clear();
}

#[tokio::test]
async fn http_tools_call_via_mcp_tool_end_to_end() {
    let mock = MockMcpServer::start(MockMcpOptions { sse_tools_call: true, ..Default::default() }).await;
    let client = Arc::new(McpClient::connect_http(&mock.server_config("r"), 5_000).await.unwrap());
    let def = client.list_tools().await.unwrap().remove(0);
    let tool = McpTool::new(client, "r", def);
    let out = tool.call(json!({"name": "bob"}), &tool_ctx()).await.unwrap();
    assert!(!out.is_error, "{out:?}");
    assert_eq!(out.content, "result for greet");
    let calls = mock.requests_for("tools/call");
    assert_eq!(calls.last().unwrap().params["name"], "greet");
    assert_eq!(calls.last().unwrap().params["arguments"], json!({"name": "bob"}));
}

#[tokio::test]
async fn http_404_session_expiry_reinitializes_and_retries_once() {
    let mock = MockMcpServer::start(MockMcpOptions::default()).await;
    let client = McpClient::connect_http(&mock.server_config("r"), 5_000).await.unwrap();
    assert_eq!(mock.initialize_count(), 1);

    mock.shared.expire_next_session.store(true, Ordering::SeqCst);
    let result = client.call_tool("greet", json!({})).await.unwrap();
    assert_eq!(result.content[0]["text"], "result for greet");

    assert_eq!(mock.initialize_count(), 2, "404 must trigger exactly one re-initialize");
    assert_eq!(mock.shared.initialized_notifications.load(Ordering::SeqCst), 2);

    // Two tools/call attempts: original (sess-1 → 404) and retry (sess-2 → 200).
    let calls = mock.requests_for("tools/call");
    assert_eq!(calls.len(), 2, "one failed original + one retried tools/call: {}", calls.len());
    assert_eq!(calls[0].headers.get("mcp-session-id").map(String::as_str), Some("sess-1"));
    assert_eq!(calls[1].headers.get("mcp-session-id").map(String::as_str), Some("sess-2"));
}

#[tokio::test]
async fn http_non_2xx_error_includes_status_and_body_preview() {
    let mock = MockMcpServer::start(MockMcpOptions::default()).await;
    let client = McpClient::connect_http(&mock.server_config("r"), 5_000).await.unwrap();
    mock.shared.fail_status.store(500, Ordering::SeqCst);
    let err = client.list_tools().await.unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("500"), "{msg}");
    assert!(msg.contains("injected failure"), "{msg}");
}

#[tokio::test]
async fn http_header_env_expansion_and_timeout_on_slow_sse() {
    // Env expansion of headers at connect time.
    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _env_guard = ENV_LOCK.lock().unwrap();
    // SAFETY: guarded by ENV_LOCK and removed before returning.
    unsafe { std::env::set_var("OXSY_TEST_MCP_HDR_TOKEN", "expanded-token-xyz") };
    let mut cfg = McpServerConfig::http("h", "http://127.0.0.1:1/mcp");
    cfg.headers.insert("Authorization".into(), "Bearer ${OXSY_TEST_MCP_HDR_TOKEN}".into());
    let expanded = cfg.expanded_headers();
    // SAFETY: same guarded test.
    unsafe { std::env::remove_var("OXSY_TEST_MCP_HDR_TOKEN") };
    assert_eq!(expanded.get("Authorization").map(String::as_str), Some("Bearer expanded-token-xyz"));

    // Timeout: server sleeps 400ms, client timeout 100ms → timeout error, not 400ms wait.
    let mock = MockMcpServer::start(MockMcpOptions { request_delay_ms: 400, ..Default::default() }).await;
    let start = Instant::now();
    let err = McpClient::connect_http(&mock.server_config("slow"), 100).await.err().expect("must time out");
    assert!(start.elapsed() < Duration::from_millis(350), "timeout did not fire promptly: {:?}", start.elapsed());
    assert!(err.to_string().contains("timed out"), "{err}");
}

#[tokio::test]
async fn http_get_notification_listener_bumps_version_without_affecting_calls() {
    let mock = MockMcpServer::start(MockMcpOptions::default()).await;
    mock.shared.get_stream_list_changed.store(true, Ordering::SeqCst);
    let client = McpClient::connect_http(&mock.server_config("r"), 5_000).await.unwrap();
    // Listener runs in background; wait briefly for it to read the one-shot SSE stream.
    for _ in 0..50 {
        if client.tools_list_version_now() > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(client.tools_list_version_now() >= 1, "GET listener should bump tools_list_version");
    assert_eq!(client.list_tools().await.unwrap().len(), 1);
}

// ---------------------------------------------------------------------------
// Concurrent connection, status and runtime management
// ---------------------------------------------------------------------------

#[tokio::test]
async fn concurrent_connect_fast_not_blocked_by_slow_and_failing_servers() {
    let fast = MockMcpServer::start(MockMcpOptions::default()).await;
    let slow = MockMcpServer::start(MockMcpOptions { init_delay_ms: 500, ..Default::default() }).await;
    let slow_fail = MockMcpServer::start(MockMcpOptions { init_delay_ms: 500, ..Default::default() }).await;
    slow_fail.shared.init_fail_status.store(503, Ordering::SeqCst);

    let disabled = McpServerConfig {
        name: "disabled-one".into(),
        url: Some("http://127.0.0.1:1/mcp".into()),
        disabled: true,
        ..Default::default()
    };
    let unreachable = McpServerConfig::http("unreachable", "http://127.0.0.1:1/mcp");

    let config = Config {
        mcp_servers: HashMap::from([
            ("fast".into(), fast.server_config("fast")),
            ("slow".into(), slow.server_config("slow")),
            ("slow-fail".into(), slow_fail.server_config("slow-fail")),
            ("unreachable".into(), unreachable),
            ("disabled-one".into(), disabled),
        ]),
        mcp_timeout_ms: 3_000,
        ..Config::default()
    };

    let start = Instant::now();
    let manager = McpManager::connect_all(&config).await;
    let elapsed = start.elapsed();

    assert!(
        elapsed < Duration::from_millis(900),
        "connect_all took {elapsed:?} — servers were not connected concurrently"
    );

    // Fast server status available immediately from cache without touching network.
    let statuses = manager.server_statuses().await;
    let by_name: HashMap<&str, _> = statuses.iter().map(|s| (s.name.as_str(), s)).collect();
    assert_eq!(by_name["fast"].status, "connected");
    assert_eq!(by_name["fast"].error, None);
    assert_eq!(by_name["fast"].tools_count, 1);
    assert_eq!(by_name["fast"].tools[0].name, "mcp__fast__greet");
    assert!(by_name["fast"].latency_ms.is_some());
    assert_eq!(by_name["slow"].status, "connected");
    assert_eq!(by_name["slow-fail"].status, "failed");
    assert!(by_name["slow-fail"].error.as_deref().unwrap_or("").contains("503"), "{:?}", by_name["slow-fail"].error);
    assert_eq!(by_name["unreachable"].status, "failed");
    assert!(by_name["unreachable"].error.is_some());
    assert_eq!(by_name["disabled-one"].status, "disabled");
    assert!(!by_name["disabled-one"].enabled);

    assert_eq!(manager.disabled_servers(), vec!["disabled-one".to_string()]);
    assert!(manager.failed_servers().iter().any(|(n, _)| n == "slow-fail"));
    assert_eq!(manager.tool_names(), vec!["mcp__fast__greet", "mcp__slow__greet"]);
}

#[tokio::test]
async fn list_changed_triggers_tool_replacement_in_registry() {
    let mock = MockMcpServer::start(MockMcpOptions { sse_tools_call: true, ..Default::default() }).await;
    let manager = Arc::new(
        McpManager::connect_servers(vec![mock.server_config("hot")], 5_000).await,
    );
    let mut initial = ToolRegistry::new();
    crate::mcp::manager::register_mcp_tools(&mut initial, &manager);
    let registry = Arc::new(initial);
    manager.attach_tool_registry(&registry);
    assert!(registry.get("mcp__hot__greet").is_some());
    // Activate the tool so we also verify surviving-tool activation behavior.
    assert!(registry.activate("mcp__hot__brand_new") == false);

    // Server changes tools; a subsequent tools/call returns SSE with list_changed.
    mock.set_tools(vec![
        json!({"name": "brand_new", "description": "New tool", "inputSchema": {"type": "object"}}),
    ]);
    let client = manager.client("hot").unwrap();
    let calls_before = mock.shared.tools_list_calls.load(Ordering::SeqCst);
    client.call_tool("greet", json!({})).await.unwrap();

    // Poll server_statuses (non-blocking, triggers `check_tools_changed`).
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let _ = manager.server_statuses().await;
        if registry.get("mcp__hot__brand_new").is_some() {
            break;
        }
        assert!(Instant::now() < deadline, "tools were not hot-reloaded into registry");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(registry.get("mcp__hot__greet").is_none(), "old tool removed from registry");
    assert!(mock.shared.tools_list_calls.load(Ordering::SeqCst) > calls_before, "list_changed caused a fresh tools/list");
    let infos = manager.server_statuses().await;
    assert_eq!(infos[0].tools_count, 1);
    assert_eq!(infos[0].tools[0].name, "mcp__hot__brand_new");
}

// ---------------------------------------------------------------------------
// MCP prompts & slash expansion
// ---------------------------------------------------------------------------

#[tokio::test]
async fn mcp_prompts_list_get_and_slash_expansion() {
    let mock = MockMcpServer::start(MockMcpOptions::default()).await;
    let manager = Arc::new(McpManager::connect_servers(vec![mock.server_config("test")], 5_000).await);

    let prompts = manager.prompts_for("test").await;
    assert_eq!(prompts.len(), 1);
    assert_eq!(prompts[0].name, "explain");
    assert_eq!(prompts[0].arguments.len(), 2);
    assert!(prompts[0].arguments[0].required);
    assert!(!prompts[0].arguments[1].required);
    assert_eq!(prompts[0].arguments[0].description.as_deref(), Some("Topic to explain"));

    // Positional args map to topic then lang.
    let expanded = manager.expand_mcp_slash_command("/mcp__test__explain rust en").await.unwrap();
    assert!(expanded.starts_with("<mcp-prompt server=\"test\" name=\"explain\">\n"), "{expanded}");
    assert!(expanded.contains("Explain rust in en"), "{expanded}");
    assert!(expanded.ends_with("\n</mcp-prompt>"), "{expanded}");
    assert!(expanded.contains("tail note"), "{expanded}");
    let seen = mock.prompt_args_seen();
    assert_eq!(seen[0].get("topic").map(String::as_str), Some("rust"));
    assert_eq!(seen[0].get("lang").map(String::as_str), Some("en"));

    // Explicit key=value overrides + required-first positional filling.
    let overridden = manager
        .expand_mcp_slash_command("/mcp__test__explain lang=fr rust")
        .await
        .unwrap();
    assert!(overridden.contains("Explain rust in fr"), "{overridden}");
    let seen = mock.prompt_args_seen();
    assert_eq!(seen[1].get("topic").map(String::as_str), Some("rust"));
    assert_eq!(seen[1].get("lang").map(String::as_str), Some("fr"));

    // Non-mcp input and unknown prompts return None.
    assert!(manager.expand_mcp_slash_command("/skill rust").await.is_none());
    assert!(manager.expand_mcp_slash_command("mcp__test__explain rust").await.is_none());
    assert!(manager.expand_mcp_slash_command("/mcp__test__nonexistent").await.is_none());
    assert!(manager.expand_mcp_slash_command("/mcp__unknownsrv__explain rust").await.is_none());

    // Known prompt whose `prompts/get` fails returns an explanatory `error:` text (Some).
    mock.set_fail_status(500);
    let failure = manager.expand_mcp_slash_command("/mcp__test__explain rust en").await;
    assert!(
        failure.as_deref().is_some_and(|s| s.starts_with("error: MCP prompt test__explain failed:") && s.contains("500")),
        "{failure:?}"
    );
    mock.set_fail_status(0);

    // End-to-end through global bridge + `expand_slash_command` (serialized via BRIDGE_TEST_LOCK).
    let _guard = crate::mcp::slash::BRIDGE_TEST_LOCK.lock().await;
    crate::mcp::slash::register_active_manager(Arc::clone(&manager));
    let skills = crate::skills::SkillRegistry::from_skills(Vec::new());
    let via_global = crate::skills::expand_slash_command(&skills, Path::new("."), "/mcp__test__explain rust en").await;
    assert!(via_global.as_deref().unwrap_or("").contains("Explain rust in en"), "{via_global:?}");
    crate::mcp::slash::clear_active_manager();
}

// ---------------------------------------------------------------------------
// Reconnect, toggle and settings persistence
// ---------------------------------------------------------------------------

struct EnvGuard(&'static str);

impl Drop for EnvGuard {
    fn drop(&mut self) {
        // SAFETY: paired with guarded set_var in test.
        unsafe { std::env::remove_var(self.0) };
    }
}

/// Serializes tests that mutate the process-wide `OXSY_HOME` environment variable.
pub(crate) static OXSY_HOME_ENV_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[tokio::test]
async fn reconnect_toggle_and_settings_persistence_merge() {
    let _env_lock = OXSY_HOME_ENV_LOCK.lock().await;

    let mock = MockMcpServer::start(MockMcpOptions::default()).await;
    let home_dir = std::env::temp_dir().join(format!("oxsy-home-{}", uuid::Uuid::new_v4()));
    let cwd_dir = std::env::temp_dir().join(format!("oxsy-cwd-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&home_dir).unwrap();
    std::fs::create_dir_all(&cwd_dir).unwrap();

    // Pre-existing settings with unrelated fields and other servers (must survive merge).
    std::fs::write(
        home_dir.join("settings.json"),
        r#"{
            "model": "keep-me-model",
            "custom_unknown_key": {"nested": [1, 2, 3]},
            "mcp_servers": {
                "srv": {"url": "http://placeholder", "headers": {"X-Keep": "yes"}},
                "other": {"command": "other-cmd", "args": ["--flag"]}
            }
        }"#,
    )
    .unwrap();

    // SAFETY: serialized by HOME_ENV_LOCK within this test; restored via EnvGuard.
    unsafe { std::env::set_var("OXSY_HOME", &home_dir) };
    let _env_guard = EnvGuard("OXSY_HOME");

    let manager = Arc::new(McpManager::connect_servers(vec![mock.server_config("srv")], 5_000).await.with_cwd(&cwd_dir));
    let mut reg = ToolRegistry::new();
    reg.register(crate::tools::builtin_tools().remove(0));
    crate::mcp::manager::register_mcp_tools(&mut reg, &manager);
    let registry = Arc::new(reg);
    manager.attach_tool_registry(&registry);

    assert!(registry.get("mcp__srv__greet").is_some());

    // Disable → status disabled, tools removed from registry, settings written & merged.
    let info = manager.set_server_enabled("srv", false, &registry).await.unwrap();
    assert_eq!(info.status, "disabled");
    assert!(!info.enabled);
    assert!(registry.get("mcp__srv__greet").is_none());
    assert!(manager.client("srv").is_none());

    let persisted: Value = serde_json::from_str(&std::fs::read_to_string(home_dir.join("settings.json")).unwrap()).unwrap();
    assert_eq!(persisted["mcp_servers"]["srv"]["disabled"], json!(true));
    assert_eq!(persisted["model"], json!("keep-me-model"));
    assert_eq!(persisted["custom_unknown_key"]["nested"], json!([1, 2, 3]));
    assert_eq!(persisted["mcp_servers"]["other"]["command"], json!("other-cmd"));
    assert_eq!(persisted["mcp_servers"]["srv"]["headers"]["X-Keep"], json!("yes"));

    // Enable again → status connected, tools back in registry, disabled=false persisted.
    let info = manager.set_server_enabled("srv", true, &registry).await.unwrap();
    assert_eq!(info.status, "connected", "{info:?}");
    assert!(info.enabled);
    assert!(registry.get("mcp__srv__greet").is_some());
    let persisted: Value = serde_json::from_str(&std::fs::read_to_string(home_dir.join("settings.json")).unwrap()).unwrap();
    assert_eq!(persisted["mcp_servers"]["srv"]["disabled"], json!(false));
    assert_eq!(persisted["custom_unknown_key"]["nested"], json!([1, 2, 3]));

    // Reconnect: known server reconnects and returns status info; unknown returns Err.
    let reconnected = manager.reconnect_server("srv", Some(&registry)).await.unwrap();
    assert_eq!(reconnected.status, "connected");
    assert!(manager.reconnect_server("does-not-exist", Some(&registry)).await.is_err());

    let _ = std::fs::remove_dir_all(&home_dir);
    let _ = std::fs::remove_dir_all(&cwd_dir);
}

#[tokio::test]
async fn refresh_once_failure_threshold_triggers_reconnect_and_manual_recovery() {
    let mock = MockMcpServer::start(MockMcpOptions::default()).await;
    let manager = Arc::new(McpManager::connect_servers(vec![mock.server_config("flaky")], 2_000).await);
    let mut reg = ToolRegistry::new();
    crate::mcp::manager::register_mcp_tools(&mut reg, &manager);
    let registry = Arc::new(reg);
    manager.attach_tool_registry(&registry);

    assert_eq!(manager.server_statuses().await[0].status, "connected");
    let init_before = mock.initialize_count();

    // Injected 500s fail tools/list probes (initialize itself stays healthy so we isolate
    // probe-failure counting from handshake failures below).
    mock.set_fail_status(500);
    manager.refresh_once_unthrottled().await;
    assert_eq!(manager.server_statuses().await[0].status, "connected", "1 failure stays connected");
    manager.refresh_once_unthrottled().await;
    assert_eq!(manager.server_statuses().await[0].status, "connected", "2 failures stay connected");
    assert_eq!(mock.initialize_count(), init_before, "no reconnect before threshold");

    // 3rd consecutive failure crosses threshold → throttled reconnect attempted.
    // tools/list still fails (500) so reconnect attempt also fails and marks status failed.
    manager.refresh_once_unthrottled().await;
    assert!(mock.initialize_count() > init_before, "3 consecutive failures triggered a reconnect attempt");
    let after = manager.server_statuses().await.remove(0);
    assert_eq!(after.status, "failed");
    assert!(after.error.is_some());

    // Server recovers; explicit reconnect restores connected status and registry tools.
    mock.set_fail_status(0);
    let recovered = manager.reconnect_server("flaky", Some(&registry)).await.unwrap();
    assert_eq!(recovered.status, "connected", "{recovered:?}");
    assert_eq!(recovered.error, None);
    assert!(registry.get("mcp__flaky__greet").is_some());
}

#[test]
fn project_settings_persistence_prefers_project_file_that_defines_server() {
    let base = std::env::temp_dir().join(format!("oxsy-proj-mcp-{}", uuid::Uuid::new_v4()));
    let cwd = base.join("proj");
    std::fs::create_dir_all(cwd.join(".0xsy")).unwrap();
    std::fs::write(
        cwd.join(".0xsy").join("settings.json"),
        r#"{
            "theme": "dark",
            "mcp_servers": {
                "proj-srv": {"command": "node", "args": ["srv.js"], "env": {"MODE": "dev"}}
            }
        }"#,
    )
    .unwrap();

    let written = crate::mcp::persist_mcp_disabled(&cwd, "proj-srv", true).unwrap();
    assert_eq!(written, cwd.join(".0xsy").join("settings.json"));
    let v: Value = serde_json::from_str(&std::fs::read_to_string(&written).unwrap()).unwrap();
    assert_eq!(v["mcp_servers"]["proj-srv"]["disabled"], json!(true));
    assert_eq!(v["mcp_servers"]["proj-srv"]["env"]["MODE"], json!("dev"));
    assert_eq!(v["theme"], json!("dark"));

    let _ = std::fs::remove_dir_all(&base);
}

// ---------------------------------------------------------------------------
// Redirects, session re-init edge cases, listener restart and prompts hot reload
// ---------------------------------------------------------------------------

#[tokio::test]
async fn http_400_and_401_session_expiry_also_reinitialize_and_retry() {
    for status in [400u16, 401u16] {
        let mock = MockMcpServer::start(MockMcpOptions::default()).await;
        let client = McpClient::connect_http(&mock.server_config("r"), 5_000).await.unwrap();
        assert_eq!(mock.initialize_count(), 1);
        mock.expire_next_session_with(status);
        let result = client.call_tool("greet", json!({})).await.unwrap();
        assert_eq!(result.content[0]["text"], "result for greet", "status {status}");
        assert_eq!(mock.initialize_count(), 2, "HTTP {status} must trigger one re-initialize");
        let calls = mock.requests_for("tools/call");
        assert_eq!(calls.len(), 2, "status {status}: original + retried call");
    }
}

#[tokio::test]
async fn http_same_origin_redirect_keeps_custom_headers_and_session() {
    let mock = MockMcpServer::start(MockMcpOptions::default()).await;
    let base = mock.url.trim_end_matches("/mcp").to_string();
    let mut cfg = McpServerConfig::http("r", format!("{base}/mcp-redirect"));
    cfg.headers.insert("X-Api-Key".into(), "same-origin-key".into());
    let client = McpClient::connect_http(&cfg, 5_000).await.unwrap();
    assert_eq!(client.list_tools().await.unwrap().len(), 1);

    let list_reqs = mock.requests_for("tools/list");
    let headers = &list_reqs.last().unwrap().headers;
    assert_eq!(headers.get("x-api-key").map(String::as_str), Some("same-origin-key"));
    assert_eq!(headers.get("mcp-session-id").map(String::as_str), Some("sess-1"));
    assert_eq!(headers.get("mcp-protocol-version").map(String::as_str), Some("2025-03-26"));
}

#[tokio::test]
async fn http_cross_origin_redirect_strips_custom_headers_session_and_validates_target() {
    let mock = MockMcpServer::start(MockMcpOptions { require_session: false, ..Default::default() }).await;
    let redirector = start_redirector(StatusCode::TEMPORARY_REDIRECT, mock.url.clone()).await;
    let mut cfg = McpServerConfig::http("r", redirector.url.clone());
    cfg.headers.insert("X-Api-Key".into(), "cross-origin-secret".into());
    cfg.headers.insert("Authorization".into(), "Bearer cross-origin-token".into());

    let client = McpClient::connect_http(&cfg, 5_000).await.unwrap();
    assert_eq!(client.list_tools().await.unwrap().len(), 1);

    // The first hop (to the configured redirector) legitimately carried the custom headers.
    let hop_headers = redirector.recorded.lock().unwrap();
    assert!(!hop_headers.is_empty());
    assert_eq!(
        hop_headers[0].get("x-api-key").map(String::as_str),
        Some("cross-origin-secret"),
        "first hop should carry configured headers"
    );

    // Every request that reached the cross-origin target stripped them, including session
    // and protocol headers (initialize + tools/list).
    for req in mock.requests() {
        assert!(!req.headers.contains_key("x-api-key"), "leaked X-Api-Key: {:?}", req.headers);
        assert!(!req.headers.contains_key("authorization"), "leaked Authorization: {:?}", req.headers);
        assert!(!req.headers.contains_key("mcp-session-id"), "leaked session id: {:?}", req.headers);
        assert!(!req.headers.contains_key("mcp-protocol-version"), "leaked protocol header: {:?}", req.headers);
    }

    // Redirects to cloud metadata or a different private host are blocked before any request.
    for location in ["http://169.254.169.254/latest/meta-data/", "http://10.1.2.3/mcp"] {
        let blocked = start_redirector(StatusCode::TEMPORARY_REDIRECT, location.to_string()).await;
        let bad_cfg = McpServerConfig::http("blocked", blocked.url.clone());
        let err = McpClient::connect_http(&bad_cfg, 2_000).await.err().expect("redirect must be blocked");
        let msg = err.to_string();
        assert!(msg.contains("redirect blocked"), "{location}: {msg}");
    }
}

#[tokio::test]
async fn http_reinitialize_restarts_get_listener_with_new_session() {
    let mock = MockMcpServer::start(MockMcpOptions::default()).await;
    mock.enable_get_stream();
    let client = McpClient::connect_http(&mock.server_config("r"), 5_000).await.unwrap();

    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        if mock.get_stream_sessions().iter().any(|s| s == "sess-1") {
            break;
        }
        assert!(Instant::now() < deadline, "listener did not connect with sess-1: {:?}", mock.get_stream_sessions());
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    mock.expire_next_session_with(404);
    assert_eq!(client.list_tools().await.unwrap().len(), 1);
    assert_eq!(mock.initialize_count(), 2);

    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        if mock.get_stream_sessions().iter().any(|s| s == "sess-2") {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "listener was not restarted with the new session: {:?}",
            mock.get_stream_sessions()
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test]
async fn prompts_list_changed_notification_refreshes_cached_prompts() {
    let mock = MockMcpServer::start(MockMcpOptions { sse_tools_call: true, ..Default::default() }).await;
    let manager = Arc::new(McpManager::connect_servers(vec![mock.server_config("p")], 5_000).await);
    assert_eq!(manager.prompts_for("p").await.len(), 1);

    mock.set_prompts(vec![
        json!({"name": "explain", "description": "Explain a topic", "arguments": []}),
        json!({"name": "summarize", "description": "Summarize text", "arguments": []}),
    ]);
    let client = manager.client("p").unwrap();
    // SSE tools/call response carries notifications/prompts/list_changed.
    client.call_tool("greet", json!({})).await.unwrap();

    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let _ = manager.server_statuses().await;
        if manager.prompts_for("p").await.len() == 2 {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "prompts cache was not refreshed after prompts/list_changed: {:?}",
            manager.prompts_for("p").await
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}
