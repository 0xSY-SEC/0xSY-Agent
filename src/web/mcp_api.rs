//! MCP server management HTTP API (design doc §14.5).
//!
//! * `GET /api/mcp/servers` → `200 {"servers": [<ServerJson>...]}` — cached runtime status
//!   (returns immediately without connecting to servers; triggers non-blocking
//!   `tools/list_changed` checks in the background).
//! * `POST /api/mcp/servers/{name}/reconnect` → `200 {"ok": true, "server": <ServerJson>}`
//!   (`404 {"error": "..."}` for an unknown server name).
//! * `POST /api/mcp/servers/{name}/toggle` with JSON body `{"enabled": bool}` →
//!   `200 {"ok": true, "server": <ServerJson>}`; missing/non-boolean `enabled` → `400`,
//!   unknown server name → `404`.
//!
//! `<ServerJson>` always contains every field (`name`, `transport`, `target`, `enabled`,
//! `status`, `error`, `latency_ms`, `tools_count`, `tools` (`mcp__<server>__<tool>` full names),
//! `prompts_count`, `prompts`, `has_resources`). `target` is redacted (HTTP query values → `***`,
//! secret command args → `***`); configured headers (e.g. Authorization tokens) are never
//! serialized into responses or error strings.

use super::WebState;
use crate::mcp::manager::McpServerStatusInfo;
use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Json;
use serde_json::{Value, json};
use std::sync::Arc;

/// `<ServerJson>` is `McpServerStatusInfo` (field names and nullability match spec directly).
pub type ServerJson = McpServerStatusInfo;

/// Routes for `/api/mcp/*` (state attached by [`super::router`]).
pub fn router() -> Router<Arc<WebState>> {
    Router::new()
        .route("/api/mcp/servers", get(list_servers))
        .route("/api/mcp/servers/{name}/reconnect", post(reconnect_server))
        .route("/api/mcp/servers/{name}/toggle", post(toggle_server))
}

fn json_error(status: StatusCode, message: impl Into<String>) -> Response {
    (status, Json(json!({ "error": message.into() }))).into_response()
}

fn is_unknown_server_error(err: &str) -> bool {
    err.starts_with("unknown MCP server") || err.starts_with("unknown mcp server")
}

async fn list_servers(State(state): State<Arc<WebState>>) -> Response {
    state.mcp.attach_tool_registry(&state.tools);
    let servers: Vec<ServerJson> = state.mcp.server_statuses().await;
    (StatusCode::OK, Json(json!({ "servers": servers }))).into_response()
}

async fn reconnect_server(State(state): State<Arc<WebState>>, Path(name): Path<String>) -> Response {
    if !state.mcp.has_server(&name) {
        return json_error(StatusCode::NOT_FOUND, format!("unknown mcp server `{name}`"));
    }
    state.mcp.attach_tool_registry(&state.tools);
    match state.mcp.reconnect_server(&name, Some(state.tools.as_ref())).await {
        Ok(server) => (StatusCode::OK, Json(json!({ "ok": true, "server": server }))).into_response(),
        Err(err) if is_unknown_server_error(&err) => {
            json_error(StatusCode::NOT_FOUND, format!("unknown mcp server `{name}`"))
        }
        Err(err) => json_error(StatusCode::BAD_GATEWAY, err),
    }
}

async fn toggle_server(
    State(state): State<Arc<WebState>>,
    Path(name): Path<String>,
    body: Bytes,
) -> Response {
    // Validate `{"enabled": bool}` explicitly so malformed bodies return 400 (not 422).
    let parsed: Value = match serde_json::from_slice::<Value>(&body) {
        Ok(value) if value.is_object() => value,
        _ => return json_error(StatusCode::BAD_REQUEST, "request body must be JSON like {\"enabled\": true}"),
    };
    let enabled = match parsed.get("enabled").and_then(Value::as_bool) {
        Some(enabled) => enabled,
        None => {
            return json_error(
                StatusCode::BAD_REQUEST,
                "missing or invalid `enabled` field (expected boolean true/false)",
            );
        }
    };

    if !state.mcp.has_server(&name) {
        return json_error(StatusCode::NOT_FOUND, format!("unknown mcp server `{name}`"));
    }

    state.mcp.attach_tool_registry(&state.tools);
    match state.mcp.set_server_enabled(&name, enabled, state.tools.as_ref()).await {
        Ok(server) => (StatusCode::OK, Json(json!({ "ok": true, "server": server }))).into_response(),
        Err(err) if is_unknown_server_error(&err) => {
            json_error(StatusCode::NOT_FOUND, format!("unknown mcp server `{name}`"))
        }
        Err(err) => json_error(StatusCode::BAD_GATEWAY, err),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agents::testing::{ScriptedProvider, TempDir};
    use crate::config::Config;
    use crate::mcp::integration_tests::{MockMcpOptions, MockMcpServer};
    use crate::mcp::{McpManager, McpServerConfig};
    use crate::tools::ToolRegistry;
    use axum::body::Body;
    use axum::http::Request;
    use http_body_util::BodyExt;
    use std::sync::Arc;
    use tower::ServiceExt;

    static HOME_ENV_LOCK: &tokio::sync::Mutex<()> =
        &crate::mcp::integration_tests::OXSY_HOME_ENV_LOCK;

    struct EnvRestore(&'static str);
    impl Drop for EnvRestore {
        fn drop(&mut self) {
            // SAFETY: guarded by HOME_ENV_LOCK in tests.
            unsafe { std::env::remove_var(self.0) };
        }
    }

    async fn send(app: &Router, method: &str, uri: &str, body: Option<Value>) -> (StatusCode, String) {
        let mut builder = Request::builder().method(method).uri(uri);
        if body.is_some() {
            builder = builder.header("content-type", "application/json");
        }
        let payload = body.map(|v| serde_json::to_vec(&v).unwrap()).unwrap_or_default();
        let response = app
            .clone()
            .oneshot(builder.body(Body::from(payload)).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        (status, String::from_utf8_lossy(&bytes).into_owned())
    }

    fn build_state(dir: &TempDir, mcp: Arc<McpManager>, tools: Arc<ToolRegistry>) -> Arc<WebState> {
        let config = Config {
            model: "test-model".into(),
            cwd: dir.path().to_path_buf(),
            session_dir: Some(dir.path().join("sessions")),
            traffic_persist: false,
            browser_python: Some(dir.path().join("no-such-python").join("bin/python")),
            ..Config::default()
        };
        Arc::new(WebState::new(
            config,
            Arc::new(ScriptedProvider::new(Vec::new())),
            tools,
            mcp,
            None,
        ))
    }

    #[tokio::test]
    async fn mcp_servers_status_toggle_reconnect_and_redaction() {
        let _home_lock = HOME_ENV_LOCK.lock().await;
        let dir = TempDir::new("mcp-api");
        let home = dir.path().join("oxsy-home");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::write(
            home.join("settings.json"),
            r#"{
                "model": "preserve-model",
                "mcp_servers": {
                    "http-mcp": {"url": "http://placeholder", "disabled": false},
                    "other-srv": {"command": "keep-cmd"}
                }
            }"#,
        )
        .unwrap();
        // SAFETY: serialized by HOME_ENV_LOCK and restored on scope exit.
        unsafe { std::env::set_var("OXSY_HOME", &home) };
        let _env_restore = EnvRestore("OXSY_HOME");

        let mock = MockMcpServer::start(MockMcpOptions::default()).await;
        let secret = "SECRET_TOKEN";
        // URL contains query token; headers contain Authorization secret.
        let mut http_cfg = McpServerConfig::http("http-mcp", format!("{}/mcp?token={secret}&mode=fast", mock.url.trim_end_matches("/mcp")));
        http_cfg.headers.insert("Authorization".into(), format!("Bearer {secret}"));
        let off_cfg = McpServerConfig {
            name: "off-http".into(),
            url: Some(format!("http://127.0.0.1:1/mcp?token={secret}")),
            disabled: true,
            ..Default::default()
        };

        let mcp = Arc::new(
            McpManager::connect_servers(vec![http_cfg, off_cfg], 3_000)
                .await
                .with_cwd(dir.path()),
        );
        let mut reg = ToolRegistry::new();
        crate::mcp::manager::register_mcp_tools(&mut reg, &mcp);
        let tools = Arc::new(reg);
        assert!(tools.get("mcp__http-mcp__greet").is_some());

        let state = build_state(&dir, Arc::clone(&mcp), Arc::clone(&tools));
        let app = crate::web::router(state);

        // GET /api/mcp/servers — field completeness + no secret leakage.
        let (status, body) = send(&app, "GET", "/api/mcp/servers", None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(!body.contains(secret), "SECRET_TOKEN leaked in response: {body}");
        assert!(!body.contains("mode=fast"), "query value leaked: {body}");

        let parsed: Value = serde_json::from_str(&body).unwrap();
        let servers = parsed["servers"].as_array().expect("servers array");
        assert_eq!(servers.len(), 2);

        let required_fields = [
            "name", "transport", "target", "enabled", "status", "error", "latency_ms",
            "tools_count", "tools", "prompts_count", "prompts", "has_resources",
        ];
        for server in servers {
            let obj = server.as_object().unwrap();
            for field in required_fields {
                assert!(obj.contains_key(field), "missing field `{field}` in {server}");
            }
            assert!(obj["tools_count"].is_u64());
            assert!(obj["prompts_count"].is_u64());
            assert!(obj["has_resources"].is_boolean());
            assert!(obj["enabled"].is_boolean());
            assert!(server["error"].is_null() || server["error"].is_string());
            assert!(server["latency_ms"].is_null() || server["latency_ms"].is_u64());
        }

        let http_srv = servers.iter().find(|s| s["name"] == "http-mcp").unwrap();
        assert_eq!(http_srv["status"], "connected");
        assert_eq!(http_srv["enabled"], true);
        assert_eq!(http_srv["transport"], "streamable-http");
        assert!(http_srv["target"].as_str().unwrap().contains("token=***"), "{http_srv}");
        assert_eq!(http_srv["tools_count"], 1);
        assert_eq!(http_srv["tools"][0]["name"], "mcp__http-mcp__greet");
        assert!(http_srv["tools"][0]["description"].is_string());
        assert_eq!(http_srv["prompts_count"], 1);
        let prompt_arg = &http_srv["prompts"][0]["arguments"][0];
        assert!(prompt_arg["name"].is_string());
        assert!(prompt_arg["description"].is_string() || prompt_arg["description"].is_null());
        assert!(prompt_arg["required"].is_boolean());

        let off_srv = servers.iter().find(|s| s["name"] == "off-http").unwrap();
        assert_eq!(off_srv["status"], "disabled");
        assert_eq!(off_srv["enabled"], false);

        // Unknown non-MCP api route still falls into JSON 404 (mounting did not break catch-all).
        let (status, _) = send(&app, "GET", "/api/nonexistent-xyz", None).await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        // Toggle validation: 400 on missing / non-bool `enabled`.
        for bad_body in [json!({}), json!({"enabled": "true"}), json!({"enabled": 1})] {
            let (status, _) = send(&app, "POST", "/api/mcp/servers/http-mcp/toggle", Some(bad_body)).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "bad body must give 400");
        }
        // Unknown server toggle / reconnect → 404.
        let (status, body) = send(&app, "POST", "/api/mcp/servers/ghost/toggle", Some(json!({"enabled": false}))).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert!(body.contains("unknown mcp server"), "{body}");
        let (status, _) = send(&app, "POST", "/api/mcp/servers/ghost/reconnect", None).await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        // Disable → status disabled, registry tools removed, settings.json persisted+merged.
        let (status, body) = send(&app, "POST", "/api/mcp/servers/http-mcp/toggle", Some(json!({"enabled": false}))).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["ok"], true);
        assert_eq!(v["server"]["status"], "disabled");
        assert_eq!(v["server"]["enabled"], false);
        assert!(!body.contains(secret));
        assert!(tools.get("mcp__http-mcp__greet").is_none(), "registry tool removed on disable");
        assert!(tools.get("list_mcp_resources").is_some(), "non-target tools untouched");

        let settings_text = std::fs::read_to_string(home.join("settings.json")).unwrap();
        let settings: Value = serde_json::from_str(&settings_text).unwrap();
        assert_eq!(settings["mcp_servers"]["http-mcp"]["disabled"], json!(true));
        assert_eq!(settings["model"], json!("preserve-model"));
        assert_eq!(settings["mcp_servers"]["other-srv"]["command"], json!("keep-cmd"));

        // Enable again → connected and registry tools restored.
        let (status, body) = send(&app, "POST", "/api/mcp/servers/http-mcp/toggle", Some(json!({"enabled": true}))).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["server"]["status"], "connected", "{body}");
        assert!(tools.get("mcp__http-mcp__greet").is_some(), "registry tool restored on enable");

        // Reconnect known → 200 ok:true, unknown → 404 (checked above).
        let (status, body) = send(&app, "POST", "/api/mcp/servers/http-mcp/reconnect", None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["ok"], true);
        assert_eq!(v["server"]["status"], "connected");
        assert!(!body.contains(secret));
    }
}
