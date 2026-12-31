//! Attachment HTTP endpoints:
//! - `POST /api/sessions/{id}/attachments?filename=<name>&media_type=<mime>` — raw body upload;
//! - `GET /api/attachments/{session_id}/{file_id}` — download (inline for raster images only;
//!   everything else is forced to `attachment` + `application/octet-stream`);
//! - `GET /api/sessions/{id}/attachments` — list a session's attachments.

use super::api::{
    query_project_id, session_operation_lock, session_slot_deleted,
    validate_session_project_scope,
};
use crate::attachments::{self, MAX_ATTACHMENT_BYTES};
use crate::session;
use crate::session_meta;
use crate::web::WebState;
use axum::body::Bytes;
use axum::extract::rejection::BytesRejection;
use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::json;
use std::collections::HashMap;
use std::sync::Arc;

/// Attachment routes (`Arc<WebState>` is supplied by the caller / merged into the app router).
pub fn router() -> Router<Arc<WebState>> {
    Router::new()
        .route(
            "/api/sessions/{id}/attachments",
            post(upload).get(list_session_attachments),
        )
        .route("/api/attachments/{session_id}/{file_id}", get(download))
        // Align the request body limit with the business limit (`MAX_ATTACHMENT_BYTES`).
        .layer(DefaultBodyLimit::max(MAX_ATTACHMENT_BYTES))
}

#[derive(Debug, Deserialize)]
pub struct UploadQuery {
    pub filename: Option<String>,
    pub media_type: Option<String>,
    /// Optional project ownership scope (400 unknown project, 403 foreign project).
    pub project_id: Option<String>,
}

fn json_error(status: StatusCode, message: impl Into<String>) -> Response {
    (status, Json(json!({ "error": message.into() }))).into_response()
}

/// A session exists when either its metadata file or its transcript is present.
fn session_exists(state: &WebState, session_id: &str) -> bool {
    if session_meta::meta_path(&state.session_dir, session_id).is_file() {
        return true;
    }
    session::transcript_path(&state.session_dir, session_id)
        .map(|path| path.is_file())
        .unwrap_or(false)
}

/// ASCII-only filename fallback for the classic `filename="..."` disposition parameter.
fn ascii_filename(filename: &str) -> String {
    let cleaned: String = filename
        .chars()
        .filter(|c| !c.is_control())
        .map(|c| if c.is_ascii() && c != '"' && c != '\\' { c } else { '_' })
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        "attachment".to_string()
    } else {
        trimmed.chars().take(120).collect()
    }
}

async fn upload(
    State(state): State<Arc<WebState>>,
    Path(session_id): Path<String>,
    Query(q): Query<UploadQuery>,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    if let Err(e) = session::validate_session_id(&session_id) {
        return json_error(StatusCode::BAD_REQUEST, e.to_string());
    }
    if let Err(response) =
        validate_session_project_scope(&state, &session_id, q.project_id.as_deref())
    {
        return response;
    }
    // Serialize with session deletion: either upload wins (then deletion removes the
    // attachment directory after us) or deletion wins (then we observe the removed session /
    // tombstone and answer 404 without recreating the attachment directory).
    let op_lock = session_operation_lock(&state.session_dir, &session_id);
    let _op_guard = op_lock.lock().await;
    if session_slot_deleted(&state, &session_id) || !session_exists(&state, &session_id) {
        return json_error(StatusCode::NOT_FOUND, "session not found");
    }
    let body = match body {
        Ok(body) => body,
        Err(rejection) => {
            let status = rejection.status();
            let message = if status == StatusCode::PAYLOAD_TOO_LARGE {
                "attachment too large (max 20MB)".to_string()
            } else {
                rejection.body_text()
            };
            return json_error(status, message);
        }
    };
    let Some(raw_name) = q
        .filename
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return json_error(StatusCode::BAD_REQUEST, "filename query parameter is required");
    };
    if body.is_empty() {
        return json_error(StatusCode::BAD_REQUEST, "empty attachment");
    }
    if body.len() > MAX_ATTACHMENT_BYTES {
        return json_error(
            StatusCode::PAYLOAD_TOO_LARGE,
            "attachment too large (max 20MB)",
        );
    }
    if attachments::is_dangerous_upload(raw_name, q.media_type.as_deref()) {
        return json_error(StatusCode::BAD_REQUEST, "attachment type not allowed");
    }
    match attachments::store_attachment(
        &attachments::attachments_root(),
        &session_id,
        raw_name,
        q.media_type.as_deref(),
        &body,
    ) {
        Ok((meta, _path)) => (StatusCode::OK, Json(attachments::meta_json(&meta))).into_response(),
        Err(e) => {
            let status = if e == "attachment type not allowed" {
                StatusCode::BAD_REQUEST
            } else if e.starts_with("attachment too large") {
                StatusCode::PAYLOAD_TOO_LARGE
            } else {
                StatusCode::INTERNAL_SERVER_ERROR
            };
            json_error(status, e)
        }
    }
}

async fn download(
    State(state): State<Arc<WebState>>,
    Path((session_id, file_id)): Path<(String, String)>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    if let Err(e) = session::validate_session_id(&session_id) {
        return json_error(StatusCode::BAD_REQUEST, e.to_string());
    }
    if let Err(response) =
        validate_session_project_scope(&state, &session_id, query_project_id(&query).as_deref())
    {
        return response;
    }
    if !attachments::is_valid_file_id(file_id.as_str()) {
        return json_error(StatusCode::BAD_REQUEST, "invalid file_id");
    }
    match attachments::load_attachment(&attachments::attachments_root(), &session_id, &file_id) {
        Ok(None) => json_error(StatusCode::NOT_FOUND, "attachment not found"),
        Err(e) => {
            if e == "invalid file_id" {
                json_error(StatusCode::BAD_REQUEST, e)
            } else {
                json_error(StatusCode::INTERNAL_SERVER_ERROR, e)
            }
        }
        Ok(Some((bytes, media_type, filename))) => {
            let mut headers = HeaderMap::new();
            let inline_mime = if attachments::is_dangerous_upload(&filename, Some(&media_type)) {
                None
            } else {
                attachments::inline_image_media_type(&media_type)
            };
            let (content_type, disposition) = match inline_mime {
                Some(mime) => {
                    let cd = format!(
                        "inline; filename*=UTF-8''{}",
                        attachments::percent_encode_filename(&filename)
                    );
                    let cd_val = HeaderValue::from_str(&cd)
                        .unwrap_or_else(|_| HeaderValue::from_static("inline"));
                    (HeaderValue::from_static(mime), cd_val)
                }
                None => {
                    let cd = format!(
                        "attachment; filename=\"{}\"; filename*=UTF-8''{}",
                        ascii_filename(&filename),
                        attachments::percent_encode_filename(&filename)
                    );
                    let cd_val = HeaderValue::from_str(&cd)
                        .unwrap_or_else(|_| HeaderValue::from_static("attachment"));
                    (
                        HeaderValue::from_static("application/octet-stream"),
                        cd_val,
                    )
                }
            };
            headers.insert(header::CONTENT_TYPE, content_type);
            headers.insert(header::CONTENT_DISPOSITION, disposition);
            headers.insert(
                header::CACHE_CONTROL,
                HeaderValue::from_static("private, max-age=3600"),
            );
            headers.insert(
                HeaderName::from_static("x-content-type-options"),
                HeaderValue::from_static("nosniff"),
            );
            headers.insert(
                HeaderName::from_static("content-security-policy"),
                HeaderValue::from_static("sandbox; default-src 'none'"),
            );
            (StatusCode::OK, headers, bytes).into_response()
        }
    }
}

async fn list_session_attachments(
    State(state): State<Arc<WebState>>,
    Path(session_id): Path<String>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    if let Err(e) = session::validate_session_id(&session_id) {
        return json_error(StatusCode::BAD_REQUEST, e.to_string());
    }
    if let Err(response) =
        validate_session_project_scope(&state, &session_id, query_project_id(&query).as_deref())
    {
        return response;
    }
    match attachments::list_session_attachments(&attachments::attachments_root(), &session_id) {
        Ok(items) => {
            let list: Vec<serde_json::Value> = items
                .iter()
                .map(|(m, _p)| attachments::meta_json(m))
                .collect();
            (StatusCode::OK, Json(json!({ "attachments": list }))).into_response()
        }
        Err(e) => json_error(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agents::testing::{ScriptedProvider, TempDir};
    use crate::config::Config;
    use crate::mcp::McpManager;
    use crate::tools::ToolRegistry;
    use axum::Router as AxumRouter;
    use axum::body::Body;
    use axum::http::Request;
    use http_body_util::BodyExt;
    use std::path::PathBuf;
    use tower::ServiceExt;
    use uuid::Uuid;

    struct SessionCleanup(PathBuf);
    impl Drop for SessionCleanup {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn make_state(dir: &TempDir) -> Arc<WebState> {
        let cfg = Config {
            cwd: dir.path().to_path_buf(),
            session_dir: Some(dir.path().join("sessions")),
            traffic_persist: false,
            sitemap_persist: false,
            browser_python: Some(dir.path().join("no-such-python").join("bin/python")),
            ..Config::default()
        };
        Arc::new(WebState::new(
            cfg,
            Arc::new(ScriptedProvider::new(vec![])),
            Arc::new(ToolRegistry::new()),
            Arc::new(McpManager::empty()),
            None,
        ))
    }

    fn make_app(dir: &TempDir) -> AxumRouter {
        let state = make_state(dir);
        router().with_state(state)
    }

    /// Create session metadata under the test state's session dir so uploads pass the
    /// "session exists" check.
    fn seed_session(dir: &TempDir, id: &str) {
        let session_dir = dir.path().join("sessions");
        let meta = crate::session_meta::SessionMeta::fresh(
            id,
            "attachment test",
            dir.path().to_string_lossy(),
        );
        crate::session_meta::save(&session_dir, &meta).unwrap();
    }

    fn tiny_png() -> Vec<u8> {
        vec![
            0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44,
            0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x02, 0x00, 0x00, 0x00, 0x90,
            0x77, 0x53, 0xDE, 0x00, 0x00, 0x00, 0x0C, 0x49, 0x44, 0x41, 0x54, 0x08, 0xD7, 0x63, 0xF8,
            0xCF, 0xC0, 0x00, 0x00, 0x03, 0x01, 0x01, 0x00, 0x18, 0xDD, 0x8D, 0xB0, 0x00, 0x00, 0x00,
            0x00, 0x49, 0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82,
        ]
    }

    async fn call(
        app: &AxumRouter,
        method: &str,
        uri: &str,
        body: Vec<u8>,
    ) -> (StatusCode, HeaderMap, Vec<u8>) {
        let req = Request::builder()
            .method(method)
            .uri(uri)
            .body(Body::from(body))
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        let status = res.status();
        let headers = res.headers().clone();
        let bytes = res.into_body().collect().await.unwrap().to_bytes().to_vec();
        (status, headers, bytes)
    }

    fn body_json(bytes: &[u8]) -> serde_json::Value {
        serde_json::from_slice(bytes).unwrap_or_else(|e| {
            panic!("expected JSON, got {e}: {}", String::from_utf8_lossy(bytes))
        })
    }

    #[tokio::test]
    async fn upload_download_list_and_validation_flow() {
        let tmp = TempDir::new("att-api");
        let _home = crate::config::test_support::IsolatedOxsyHome::new("att-api").await;
        let app = make_app(&tmp);
        let sid = format!("w1bc-att-{}", Uuid::new_v4().simple());
        seed_session(&tmp, &sid);
        let sdir = attachments::session_dir_in(&attachments::attachments_root(), &sid);
        let _cleanup = SessionCleanup(sdir.clone());

        // Upload a real PNG whose filename attempts path traversal + non-ASCII characters.
        let png = tiny_png();
        let raw_name = "../../子目录/evil 图.png";
        let uri = format!(
            "/api/sessions/{sid}/attachments?filename={}",
            attachments::percent_encode_filename(raw_name)
        );
        let (st, _, body) = call(&app, "POST", &uri, png.clone()).await;
        assert_eq!(st, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
        let up = body_json(&body);
        assert_eq!(up["kind"], "image");
        assert_eq!(up["media_type"], "image/png");
        assert_eq!(up["size"], serde_json::json!(png.len()));
        assert_eq!(up["filename"], "evil 图.png");
        assert!(up.get("path").is_none(), "response must not expose local paths: {up}");
        assert!(
            !String::from_utf8_lossy(&body).contains("attachments"),
            "response must not leak attachment root path: {}",
            String::from_utf8_lossy(&body)
        );
        let id = up["id"].as_str().unwrap().to_string();
        assert!(Uuid::parse_str(&id).is_ok());

        // Exact storage contract on disk (data file is the bare UUID under the session dir).
        assert!(sdir.join(&id).is_file());
        assert_eq!(std::fs::read(sdir.join(&id)).unwrap(), png);
        let meta_val: serde_json::Value = serde_json::from_slice(
            &std::fs::read(sdir.join(format!("{id}.json"))).unwrap(),
        )
        .unwrap();
        assert_eq!(meta_val.as_object().unwrap().len(), 5);
        assert_eq!(meta_val["id"], id.as_str());
        assert_eq!(meta_val["kind"], "image");
        assert_eq!(meta_val["filename"], "evil 图.png");

        // Download returns exact bytes, MIME, inline disposition, sandbox/nosniff, cache header.
        let dl_uri = format!("/api/attachments/{sid}/{id}");
        let (st, headers, bytes) = call(&app, "GET", &dl_uri, Vec::new()).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(bytes, png);
        assert_eq!(
            headers.get(header::CONTENT_TYPE).unwrap().to_str().unwrap(),
            "image/png"
        );
        let cd = headers
            .get(header::CONTENT_DISPOSITION)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(cd.starts_with("inline; filename*=UTF-8''"), "{cd}");
        assert!(cd.contains("%E5%9B%BE"), "{cd}");
        assert_eq!(
            headers.get(header::CACHE_CONTROL).unwrap().to_str().unwrap(),
            "private, max-age=3600"
        );
        assert_eq!(
            headers.get("x-content-type-options").unwrap().to_str().unwrap(),
            "nosniff"
        );
        assert_eq!(
            headers.get("content-security-policy").unwrap().to_str().unwrap(),
            "sandbox; default-src 'none'"
        );

        // Second file: text, inferred media_type and kind=file.
        let uri2 = format!("/api/sessions/{sid}/attachments?filename=notes.txt");
        let (st, _, body2) = call(&app, "POST", &uri2, b"hello attach".to_vec()).await;
        assert_eq!(st, StatusCode::OK);
        let up2 = body_json(&body2);
        assert_eq!(up2["kind"], "file");
        assert_eq!(up2["media_type"], "text/plain");
        assert!(up2.get("path").is_none());
        let id2 = up2["id"].as_str().unwrap().to_string();

        // Non-raster attachments are forced to download + octet-stream with nosniff/CSP.
        let (st, headers, bytes) = call(
            &app,
            "GET",
            &format!("/api/attachments/{sid}/{id2}"),
            Vec::new(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(bytes, b"hello attach");
        assert_eq!(
            headers.get(header::CONTENT_TYPE).unwrap().to_str().unwrap(),
            "application/octet-stream"
        );
        let cd = headers
            .get(header::CONTENT_DISPOSITION)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(cd.starts_with("attachment; filename=\"notes.txt\""), "{cd}");
        assert_eq!(
            headers.get("x-content-type-options").unwrap().to_str().unwrap(),
            "nosniff"
        );
        assert_eq!(
            headers.get("content-security-policy").unwrap().to_str().unwrap(),
            "sandbox; default-src 'none'"
        );

        // List contains both, without any local path field.
        let (st, _, list_body) =
            call(&app, "GET", &format!("/api/sessions/{sid}/attachments"), Vec::new()).await;
        assert_eq!(st, StatusCode::OK);
        let list_val = body_json(&list_body);
        let arr = list_val["attachments"].as_array().unwrap();
        assert_eq!(arr.len(), 2, "{list_val}");
        let ids: Vec<&str> = arr.iter().filter_map(|v| v["id"].as_str()).collect();
        assert!(ids.contains(&id.as_str()) && ids.contains(&id2.as_str()));
        for item in arr {
            for key in ["id", "filename", "media_type", "kind", "size"] {
                assert!(item.get(key).is_some(), "missing {key} in {item}");
            }
            assert!(item.get("path").is_none(), "list must not expose paths: {item}");
            assert_eq!(item.as_object().unwrap().len(), 5, "unexpected keys: {item}");
        }

        // Invalid session id / file id -> 400; missing -> 404.
        for bad_uri in [
            format!("/api/attachments/{sid}/.."),
            format!("/api/attachments/{sid}/%2E%2E"),
            format!("/api/attachments/{sid}/a.b"),
            "/api/attachments/bad%20id/abc".to_string(),
        ] {
            let (st, _, b) = call(&app, "GET", &bad_uri, Vec::new()).await;
            assert_eq!(st, StatusCode::BAD_REQUEST, "{bad_uri}: {}", String::from_utf8_lossy(&b));
        }
        let bad_sess_uri = "/api/attachments/.. /abc".replace(' ', "%20");
        let (st, _, _) = call(&app, "GET", &bad_sess_uri, Vec::new()).await;
        assert_eq!(st, StatusCode::BAD_REQUEST);

        let (st, _, b) = call(
            &app,
            "GET",
            &format!("/api/attachments/{sid}/nonexistent-attachment-id"),
            Vec::new(),
        )
        .await;
        assert_eq!(st, StatusCode::NOT_FOUND);
        assert_eq!(body_json(&b)["error"], "attachment not found");

        let (st, _, b) = call(
            &app,
            "POST",
            &format!("/api/sessions/{sid}/attachments?filename=empty.txt"),
            Vec::new(),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        assert_eq!(body_json(&b)["error"], "empty attachment");

        let (st, _, _) = call(
            &app,
            "POST",
            &format!("/api/sessions/{sid}/attachments"),
            b"data".to_vec(),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);

        // Invalid session on upload -> 400 (no directory created).
        let (st, _, _) = call(
            &app,
            "POST",
            "/api/sessions/bad%20sess/attachments?filename=a.txt",
            b"data".to_vec(),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn upload_over_20mb_returns_413_json() {
        let tmp = TempDir::new("att-api-big");
        let _home = crate::config::test_support::IsolatedOxsyHome::new("att-api").await;
        let app = make_app(&tmp);
        let sid = format!("w1bc-att-big-{}", Uuid::new_v4().simple());
        seed_session(&tmp, &sid);
        let sdir = attachments::session_dir_in(&attachments::attachments_root(), &sid);
        let _cleanup = SessionCleanup(sdir.clone());

        // Pure size check boundary: MAX_ATTACHMENT_BYTES itself passes validation.
        assert_eq!(MAX_ATTACHMENT_BYTES, 20 * 1024 * 1024);
        let oversize = vec![b'x'; MAX_ATTACHMENT_BYTES + 1];
        let (st, _, body) = call(
            &app,
            "POST",
            &format!("/api/sessions/{sid}/attachments?filename=big.bin"),
            oversize,
        )
        .await;
        assert_eq!(st, StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(
            body_json(&body)["error"],
            "attachment too large (max 20MB)"
        );
        assert!(
            !sdir.exists() || std::fs::read_dir(&sdir).unwrap().next().is_none(),
            "oversized upload must not write files"
        );
    }

    #[tokio::test]
    async fn upload_requires_existing_session_and_rejects_dangerous_types() {
        let tmp = TempDir::new("att-api-sec");
        let _home = crate::config::test_support::IsolatedOxsyHome::new("att-api").await;
        let app = make_app(&tmp);
        let sid = format!("w1bc-att-sec-{}", Uuid::new_v4().simple());
        let sdir = attachments::session_dir_in(&attachments::attachments_root(), &sid);
        let _cleanup = SessionCleanup(sdir.clone());

        // Unknown session -> 404 JSON and no files written.
        let (st, _, body) = call(
            &app,
            "POST",
            &format!("/api/sessions/{sid}/attachments?filename=note.txt"),
            b"hi".to_vec(),
        )
        .await;
        assert_eq!(st, StatusCode::NOT_FOUND, "{}", String::from_utf8_lossy(&body));
        assert_eq!(body_json(&body)["error"], "session not found");
        assert!(!sdir.exists());

        // Now the session exists: obvious active/executable types are rejected.
        seed_session(&tmp, &sid);
        for (name, mime) in [
            ("page.html", ""),
            ("page.htm", ""),
            ("logo.svg", ""),
            ("script.js", ""),
            ("payload", "text/html"),
            ("vector", "image/svg+xml"),
        ] {
            let mut uri = format!("/api/sessions/{sid}/attachments?filename={name}");
            if !mime.is_empty() {
                uri.push_str(&format!("&media_type={}", attachments::percent_encode_filename(mime)));
            }
            let (st, _, body) = call(&app, "POST", &uri, b"<html>evil</html>".to_vec()).await;
            assert_eq!(st, StatusCode::BAD_REQUEST, "{name}/{mime}: {}", String::from_utf8_lossy(&body));
            assert_eq!(body_json(&body)["error"], "attachment type not allowed");
        }
        assert!(
            !sdir.exists() || std::fs::read_dir(&sdir).unwrap().next().is_none(),
            "rejected uploads must not write files"
        );

        // Safe upload still works and never exposes a server-side path.
        let (st, _, body) = call(
            &app,
            "POST",
            &format!("/api/sessions/{sid}/attachments?filename=ok.png"),
            tiny_png(),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
        let up = body_json(&body);
        assert!(up.get("path").is_none(), "{up}");
        assert!(!String::from_utf8_lossy(&body).contains("attachments"), "{}", String::from_utf8_lossy(&body));
    }

    #[tokio::test]
    async fn upload_after_delete_or_tombstone_does_not_recreate_directory() {
        let tmp = TempDir::new("att-api-delete-race");
        let _home = crate::config::test_support::IsolatedOxsyHome::new("att-api").await;
        let state = make_state(&tmp);
        let app = crate::web::router(Arc::clone(&state));
        let sid = format!("w1bc-att-del-{}", Uuid::new_v4().simple());
        seed_session(&tmp, &sid);
        let sdir = attachments::session_dir_in(&attachments::attachments_root(), &sid);
        let _cleanup = SessionCleanup(sdir.clone());

        // 1) A deleted tombstone slot with files still on disk -> 404, no directory created.
        let tombstone = Arc::new(crate::web::SessionSlot::new());
        tombstone.deleted.store(true, std::sync::atomic::Ordering::SeqCst);
        state
            .sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(sid.clone(), Arc::clone(&tombstone));
        let uri = format!("/api/sessions/{sid}/attachments?filename=tomb.txt");
        let (st, _, body) = call(&app, "POST", &uri, b"tombstoned".to_vec()).await;
        assert_eq!(st, StatusCode::NOT_FOUND, "{}", String::from_utf8_lossy(&body));
        assert!(!sdir.exists(), "tombstoned upload must not create the attachment directory");
        state
            .sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(&sid);

        // 2) Concurrent delete + upload serialized delete-first via the operation lock:
        // deletion wins, upload answers 404 and never recreates the directory afterwards.
        let op_lock = crate::web::api::session_operation_lock(&state.session_dir, &sid);
        let guard = op_lock.lock().await;

        let app_del = app.clone();
        let sid_del = sid.clone();
        let delete_task = tokio::spawn(async move {
            call(
                &app_del,
                "DELETE",
                &format!("/api/sessions/{sid_del}"),
                Vec::new(),
            )
            .await
        });
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        let app_up = app.clone();
        let sid_up = sid.clone();
        let upload_task = tokio::spawn(async move {
            call(
                &app_up,
                "POST",
                &format!("/api/sessions/{sid_up}/attachments?filename=late.txt"),
                b"late upload".to_vec(),
            )
            .await
        });
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        drop(guard);

        let (delete_status, _, delete_body) = delete_task.await.unwrap();
        assert_eq!(
            delete_status,
            StatusCode::OK,
            "{}",
            String::from_utf8_lossy(&delete_body)
        );
        let (upload_status, _, upload_body) = upload_task.await.unwrap();
        assert_eq!(
            upload_status,
            StatusCode::NOT_FOUND,
            "{}",
            String::from_utf8_lossy(&upload_body)
        );
        assert!(
            !sdir.exists(),
            "upload after deletion must not recreate the attachment directory"
        );
        tokio::time::sleep(std::time::Duration::from_millis(80)).await;
        assert!(!sdir.exists(), "attachment directory must stay deleted");
    }

    #[tokio::test]
    async fn raster_images_are_inline_legacy_active_types_force_attachment() {
        let tmp = TempDir::new("att-api-inline");
        let _home = crate::config::test_support::IsolatedOxsyHome::new("att-api").await;
        let app = make_app(&tmp);
        let sid = format!("w1bc-att-inl-{}", Uuid::new_v4().simple());
        seed_session(&tmp, &sid);
        let sdir = attachments::session_dir_in(&attachments::attachments_root(), &sid);
        let _cleanup = SessionCleanup(sdir.clone());

        // All four raster image types are allowed inline with their canonical MIME type.
        for (name, expected_mime, bytes) in [
            ("a.png", "image/png", tiny_png()),
            ("b.jpg", "image/jpeg", vec![0xFF, 0xD8, 0xFF, 0xE0, 1, 2, 3]),
            ("c.gif", "image/gif", b"GIF89a".to_vec()),
            ("d.webp", "image/webp", b"RIFF....WEBP".to_vec()),
        ] {
            let (st, _, body) = call(
                &app,
                "POST",
                &format!("/api/sessions/{sid}/attachments?filename={name}"),
                bytes.clone(),
            )
            .await;
            assert_eq!(st, StatusCode::OK, "{name}: {}", String::from_utf8_lossy(&body));
            let id = body_json(&body)["id"].as_str().unwrap().to_string();
            let (st, headers, got) =
                call(&app, "GET", &format!("/api/attachments/{sid}/{id}"), Vec::new()).await;
            assert_eq!(st, StatusCode::OK);
            assert_eq!(got, bytes);
            assert_eq!(
                headers.get(header::CONTENT_TYPE).unwrap().to_str().unwrap(),
                expected_mime
            );
            let cd = headers
                .get(header::CONTENT_DISPOSITION)
                .unwrap()
                .to_str()
                .unwrap();
            assert!(cd.starts_with("inline; filename*=UTF-8''"), "{cd}");
            assert_eq!(
                headers.get("x-content-type-options").unwrap().to_str().unwrap(),
                "nosniff"
            );
            assert_eq!(
                headers.get("content-security-policy").unwrap().to_str().unwrap(),
                "sandbox; default-src 'none'"
            );
        }

        // Legacy/pre-existing active content on disk (HTML + SVG) is never served inline,
        // even if its stored media_type claims an image type.
        std::fs::create_dir_all(&sdir).unwrap();
        for (id, name, mime, bytes) in [
            (
                "legacyhtml0001",
                "evil.html",
                "text/html",
                b"<html><script>alert(1)</script></html>".as_slice(),
            ),
            (
                "legacysvg0001",
                "evil.svg",
                "image/svg+xml",
                b"<svg xmlns=\"http://www.w3.org/2000/svg\"><script>alert(1)</script></svg>".as_slice(),
            ),
            (
                "legacysvg0002",
                "sneaky.png",
                "image/svg+xml",
                b"<svg xmlns=\"http://www.w3.org/2000/svg\"></svg>".as_slice(),
            ),
        ] {
            std::fs::write(sdir.join(id), bytes).unwrap();
            let meta = json!({
                "id": id,
                "filename": name,
                "media_type": mime,
                "kind": "file",
                "size": bytes.len(),
            });
            std::fs::write(sdir.join(format!("{id}.json")), serde_json::to_vec(&meta).unwrap())
                .unwrap();
            let (st, headers, got) =
                call(&app, "GET", &format!("/api/attachments/{sid}/{id}"), Vec::new()).await;
            assert_eq!(st, StatusCode::OK, "{name}");
            assert_eq!(got, bytes);
            assert_eq!(
                headers.get(header::CONTENT_TYPE).unwrap().to_str().unwrap(),
                "application/octet-stream",
                "{name}"
            );
            let cd = headers
                .get(header::CONTENT_DISPOSITION)
                .unwrap()
                .to_str()
                .unwrap();
            assert!(cd.starts_with(&format!("attachment; filename=\"{name}\"")), "{cd}");
            assert_eq!(
                headers.get("x-content-type-options").unwrap().to_str().unwrap(),
                "nosniff"
            );
            assert_eq!(
                headers.get("content-security-policy").unwrap().to_str().unwrap(),
                "sandbox; default-src 'none'"
            );
        }
    }
}
