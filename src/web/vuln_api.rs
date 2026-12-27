//! HTTP + SSE routes for vulnerability/finding annotations (`/api/vulns*`).
//!
//! * `GET /api/vulns` — filtered, newest-first list (`?session_id&traffic_id&category&verdict&q&project_id&unassigned&offset&limit`).
//!   `limit` defaults to 200 and is clamped to `0..=500` (0 returns only counts); invalid numeric/known-enum params -> 400
//!   `{"error":"..."}`. Response:
//!   `{"ok":true,"items":[...],"total":N,"offset":0,"limit":200,"counts":{...},"categories":{...}}`
//!   where `total` is the full-filter match count (ignoring `offset`/`limit`) and
//!   `counts`/`categories` are facet counts: `counts` (by verdict) is computed with the
//!   `verdict` filter dropped, and `categories` (all 11 canonical keys, including zeros) with
//!   the `category` filter dropped — both keep every other filter (`session_id`, `project_id`,
//!   `unassigned`, `traffic_id`, `q`) and ignore `offset`/`limit`.
//!   `unassigned` accepts `true`/`false`/`1`/`0`/`yes`/`no`/`on`/`off` (invalid -> 400); when
//!   true it selects records with `project_id = null` and takes precedence over `project_id`
//!   (matching `/api/usage/*`).
//! * `GET /api/vulns/stream` — SSE (`data:` frames, unnamed events): initial
//!   `{"type":"vulns","action":"hello","counts":{...}}`, then `new`/`update`/`delete`/`clear`.
//! * `GET /api/vulns/{id}` — record or 404; non-numeric id -> 400.
//! * `POST /api/vulns` — manual create/upsert keyed by `(traffic_id, category)`. Either give
//!   `traffic_id` of an existing traffic entry, or give `url` (+ optional `method`, default GET,
//!   and optional `path`) to record a finding verified outside the traffic store (synthetic
//!   manual traffic_id). Optional `project_id` (validated; falls back to traffic project →
//!   session project → default project); `poc` is a directly reproducible proof of concept and
//!   is auto-generated from the traffic capture as a raw HTTP/1.1 request packet (curl when the
//!   body is binary/partial), or as a minimal HTTP request packet in manual url mode, when omitted; returns `{"ok":true,"item":{...},"updated":bool}`.
//! * `PATCH /api/vulns/{id}` — partial update (`verdict`, `confidence`, `param`, `payload`,
//!   `poc`, `note`, `related_traffic_ids`, `category`, `project_id`); null clears optional text fields;
//!   returns the updated record or 404. A `category` change that collides with another record
//!   for the same primary `traffic_id` -> 409 `{"error":...,"code":"category_conflict"}`;
//!   changing `category` on a manual (synthetic traffic_id) record -> 409
//!   `{"error":...,"code":"manual_category_locked"}`.
//! * `DELETE /api/vulns/{id}` — `{"ok":true,"deleted":bool}`.
//! * `DELETE /api/vulns` — requires an explicit scope: `?project_id=...` and/or `?session_id=...`
//!   deletes matching records, or `?all=true` clears the whole library; a bare DELETE -> 400.
//!   Returns `{"ok":true,"deleted":N}`.
//! * Text fields (`poc`/`payload`/`note`/`param`) are length-capped (P2-17).

use super::WebState;
use crate::vulns::{
    NewVuln, TrafficSnapshot, VulnFilter, VulnPatch, VulnStreamEvent, VulnUpdateError,
    manual_traffic_id, validate_category, validate_confidence, validate_verdict,
};
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde_json::{Map, Value, json};
use std::collections::HashMap;
use std::convert::Infallible;
use std::sync::Arc;
use tokio::sync::broadcast;
use tokio_stream::wrappers::ReceiverStream;

const DEFAULT_VULN_LIMIT: usize = 200;
const MAX_VULN_LIMIT: usize = 500;
/// P2-17: request body length caps (bytes) so a single record cannot bloat list responses.
const MAX_POC_BYTES: usize = 32 * 1024;
const MAX_PAYLOAD_BYTES: usize = 16 * 1024;
const MAX_NOTE_BYTES: usize = 16 * 1024;
const MAX_PARAM_BYTES: usize = 1024;

fn capped_text(key: &str, value: Option<String>, max: usize) -> Result<Option<String>, String> {
    if let Some(text) = value.as_deref()
        && text.len() > max
    {
        return Err(format!(
            "`{key}` is too large ({} bytes; max {max} bytes)",
            text.len()
        ));
    }
    Ok(value)
}

pub(super) fn router() -> Router<Arc<WebState>> {
    Router::new()
        .route(
            "/api/vulns",
            get(list_vulns).post(create_vuln).delete(clear_vulns),
        )
        .route("/api/vulns/stream", get(vuln_stream))
        .route("/api/vulns/backfill-poc", axum::routing::post(backfill_vuln_pocs))
        .route(
            "/api/vulns/{id}",
            get(get_vuln).patch(patch_vuln).delete(delete_vuln),
        )
}

fn json_error(status: StatusCode, message: impl Into<String>) -> Response {
    (status, Json(json!({ "error": message.into() }))).into_response()
}

fn json_error_code(status: StatusCode, code: &str, message: impl Into<String>) -> Response {
    (
        status,
        Json(json!({ "error": message.into(), "code": code })),
    )
        .into_response()
}

/// Register the pool's configured `sensitive_data` for traffic/body redaction before generating
/// PoCs from possibly pre-registration captures.
fn register_state_secrets(state: &WebState) {
    let extra: Vec<String> = state
        .browser_pool
        .base_config()
        .sensitive_data
        .values()
        .filter(|v| !v.is_empty())
        .cloned()
        .collect();
    if !extra.is_empty() {
        crate::traffic::register_redaction_secrets(extra);
    }
}

/// Parse an optional boolean query param using the same accepted spellings as `/api/usage/*`.
fn parse_query_bool(query: &HashMap<String, String>, key: &str) -> Result<bool, String> {
    match query.get(key).map(|s| s.trim()).filter(|s| !s.is_empty()) {
        None => Ok(false),
        Some(raw) => match raw.to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" | "on" => Ok(true),
            "false" | "0" | "no" | "off" => Ok(false),
            _ => Err(format!(
                "invalid `{key}` `{raw}` (expected `true` or `false`)"
            )),
        },
    }
}

fn clean_str(query: &HashMap<String, String>, key: &str) -> Option<String> {
    query
        .get(key)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn parse_query_usize(
    query: &HashMap<String, String>,
    key: &str,
) -> Result<Option<usize>, String> {
    match query.get(key).map(|s| s.trim()).filter(|s| !s.is_empty()) {
        None => Ok(None),
        Some(raw) => raw
            .parse::<usize>()
            .map(Some)
            .map_err(|_| format!("invalid `{key}` `{raw}` (expected a non-negative integer)")),
    }
}

fn parse_query_u64(query: &HashMap<String, String>, key: &str) -> Result<Option<u64>, String> {
    match query.get(key).map(|s| s.trim()).filter(|s| !s.is_empty()) {
        None => Ok(None),
        Some(raw) => raw
            .parse::<u64>()
            .map(Some)
            .map_err(|_| format!("invalid `{key}` `{raw}` (expected a non-negative integer)")),
    }
}

fn parse_path_id(raw: &str) -> Result<u64, Response> {
    raw.trim().parse::<u64>().map_err(|_| {
        json_error(
            StatusCode::BAD_REQUEST,
            format!("invalid vuln id `{raw}` (expected an unsigned integer)"),
        )
    })
}

fn parse_json_object(body: &Bytes) -> Result<Map<String, Value>, Response> {
    let value: Value = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(e) => {
            return Err(json_error(
                StatusCode::BAD_REQUEST,
                format!("invalid JSON body: {e}"),
            ));
        }
    };
    match value {
        Value::Object(map) => Ok(map),
        _ => Err(json_error(
            StatusCode::BAD_REQUEST,
            "request body must be a JSON object",
        )),
    }
}

fn parse_required_string(obj: &Map<String, Value>, key: &str) -> Result<String, String> {
    match obj.get(key) {
        Some(Value::String(s)) if !s.trim().is_empty() => Ok(s.trim().to_string()),
        Some(Value::String(_)) | None => Err(format!(
            "`{key}` is required and must be a non-empty string"
        )),
        Some(_) => Err(format!("`{key}` must be a string")),
    }
}

fn parse_required_u64(obj: &Map<String, Value>, key: &str) -> Result<u64, String> {
    match obj.get(key) {
        Some(v) => v
            .as_u64()
            .ok_or_else(|| format!("`{key}` is required and must be a non-negative integer")),
        None => Err(format!(
            "`{key}` is required and must be a non-negative integer"
        )),
    }
}

fn parse_optional_string(obj: &Map<String, Value>, key: &str) -> Result<Option<String>, String> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => {
            if s.trim().is_empty() {
                Ok(None)
            } else {
                Ok(Some(s.clone()))
            }
        }
        Some(_) => Err(format!("`{key}` must be a string")),
    }
}

fn parse_related_ids(obj: &Map<String, Value>, key: &str) -> Result<Option<Vec<u64>>, String> {
    match obj.get(key) {
        None => Ok(None),
        Some(Value::Null) => Ok(Some(Vec::new())),
        Some(Value::Array(items)) => {
            let mut ids = Vec::with_capacity(items.len());
            for item in items {
                let id = item.as_u64().ok_or_else(|| {
                    format!("`{key}` must be an array of non-negative integers")
                })?;
                ids.push(id);
            }
            Ok(Some(ids))
        }
        Some(_) => Err(format!("`{key}` must be an array of non-negative integers")),
    }
}

async fn list_vulns(
    State(state): State<Arc<WebState>>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let limit = match query.get("limit").map(|s| s.trim()).filter(|s| !s.is_empty()) {
        None => DEFAULT_VULN_LIMIT,
        Some(raw) => match raw.parse::<usize>() {
            Ok(n) => n.min(MAX_VULN_LIMIT),
            Err(_) => {
                return json_error(
                    StatusCode::BAD_REQUEST,
                    format!("invalid `limit` `{raw}` (expected a non-negative integer)"),
                );
            }
        },
    };
    let offset = match parse_query_usize(&query, "offset") {
        Ok(v) => v.unwrap_or(0),
        Err(e) => return json_error(StatusCode::BAD_REQUEST, e),
    };
    let traffic_id = match parse_query_u64(&query, "traffic_id") {
        Ok(v) => v,
        Err(e) => return json_error(StatusCode::BAD_REQUEST, e),
    };
    let category = match clean_str(&query, "category") {
        Some(raw) => match validate_category(&raw) {
            Ok(cat) => Some(cat),
            Err(e) => return json_error(StatusCode::BAD_REQUEST, e),
        },
        None => None,
    };
    let verdict = match clean_str(&query, "verdict") {
        Some(raw) => match validate_verdict(&raw) {
            Ok(v) => Some(v),
            Err(e) => return json_error(StatusCode::BAD_REQUEST, e),
        },
        None => None,
    };
    let unassigned = match parse_query_bool(&query, "unassigned") {
        Ok(v) => v,
        Err(e) => return json_error(StatusCode::BAD_REQUEST, e),
    };
    let filter = VulnFilter {
        session_id: clean_str(&query, "session_id"),
        project_id: clean_str(&query, "project_id"),
        unassigned,
        traffic_id,
        category,
        verdict,
        q: clean_str(&query, "q"),
        offset,
        limit,
    };
    let store = state.browser_pool.vuln_store();
    let (items, total, counts, categories) = store.list_with_categories(&filter);
    Json(json!({
        "ok": true,
        "items": items,
        "total": total,
        "offset": offset,
        "limit": limit,
        "counts": counts,
        "categories": categories,
    }))
    .into_response()
}

async fn get_vuln(
    State(state): State<Arc<WebState>>,
    Path(raw_id): Path<String>,
) -> Response {
    let id = match parse_path_id(&raw_id) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    match state.browser_pool.vuln_store().get(id) {
        Some(record) => Json(record).into_response(),
        None => json_error(StatusCode::NOT_FOUND, "vuln record not found"),
    }
}

fn path_from_url(url: &str) -> String {
    let trimmed = url.trim();
    let rest = trimmed.split_once("://").map(|(_, r)| r).unwrap_or(trimmed);
    match rest.find('/') {
        Some(idx) => {
            let path = &rest[idx..];
            let path = path.split(['?', '#']).next().unwrap_or(path);
            if path.is_empty() { "/".to_string() } else { path.to_string() }
        }
        None => "/".to_string(),
    }
}

async fn create_vuln(State(state): State<Arc<WebState>>, body: Bytes) -> Response {
    register_state_secrets(&state);
    let obj = match parse_json_object(&body) {
        Ok(obj) => obj,
        Err(resp) => return resp,
    };
    let parsed = (|| -> Result<(NewVuln, Option<u64>), String> {
        let category = validate_category(&parse_required_string(&obj, "category")?)?;
        let verdict = validate_verdict(&parse_required_string(&obj, "verdict")?)?;
        let confidence = match parse_optional_string(&obj, "confidence")? {
            Some(raw) => Some(validate_confidence(&raw)?),
            None => None,
        };
        let param = capped_text("param", parse_optional_string(&obj, "param")?, MAX_PARAM_BYTES)?;
        let payload = capped_text("payload", parse_optional_string(&obj, "payload")?, MAX_PAYLOAD_BYTES)?;
        let poc = capped_text("poc", parse_optional_string(&obj, "poc")?, MAX_POC_BYTES)?;
        let note = capped_text("note", parse_optional_string(&obj, "note")?, MAX_NOTE_BYTES)?;
        let related_traffic_ids = parse_related_ids(&obj, "related_traffic_ids")?.unwrap_or_default();
        let session_id = parse_optional_string(&obj, "session_id")?.map(|s| s.trim().to_string());
        if let Some(raw_sid) = session_id.as_deref()
            && crate::session::validate_session_id(raw_sid).is_err()
        {
            return Err(format!("invalid `session_id` `{raw_sid}`"));
        }
        let owner = parse_optional_string(&obj, "owner")?;
        let author = parse_optional_string(&obj, "author")?;
        let project_id = parse_optional_string(&obj, "project_id")?;

        let traffic_id = match obj.get("traffic_id") {
            None | Some(Value::Null) => None,
            Some(_) => Some(parse_required_u64(&obj, "traffic_id")?),
        };
        let (traffic_id, url, method, path) = match traffic_id {
            Some(traffic_id) => (traffic_id, None, None, None),
            None => {
                let url = parse_optional_string(&obj, "url")?
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        "`traffic_id` or `url` is required (give an existing traffic entry id, or a url for a finding verified outside the traffic store)".to_string()
                    })?;
                let method = parse_optional_string(&obj, "method")?
                    .map(|s| s.trim().to_ascii_uppercase())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "GET".to_string());
                let path = parse_optional_string(&obj, "path")?
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| path_from_url(&url));
                let traffic_id =
                    manual_traffic_id(&method, &url, &category, param.as_deref());
                (traffic_id, Some(url), Some(method), Some(path))
            }
        };
        Ok((
            NewVuln {
                traffic_id,
                related_traffic_ids,
                session_id,
                project_id,
                owner,
                category,
                verdict,
                confidence,
                param,
                payload,
                poc,
                note,
                url,
                method,
                path,
                author: Some(author.unwrap_or_else(|| "manual".to_string())),
            },
            match obj.get("traffic_id") {
                None | Some(Value::Null) => None,
                Some(_) => Some(traffic_id),
            },
        ))
    })();
    let (mut new, traffic_id_opt) = match parsed {
        Ok(v) => v,
        Err(e) => return json_error(StatusCode::BAD_REQUEST, e),
    };
    // Whether `poc` was omitted (auto-generated below) rather than explicitly supplied. An
    // explicit PoC always overwrites on upsert; an auto-generated one only fills a new record
    // or a record whose stored PoC is empty.
    let poc_is_auto = new.poc.is_none();
    let snapshot = if let Some(traffic_id) = traffic_id_opt {
        let Some(detail) = state.traffic.get(traffic_id) else {
            return json_error(
                StatusCode::NOT_FOUND,
                format!("traffic entry {traffic_id} not found"),
            );
        };
        // P1-4: `(project_id, traffic_id)` ownership check — an explicit project_id must match
        // the traffic entry's owning project (otherwise a caller could upsert another project's
        // finding under a forged project).
        let traffic_project = detail
            .summary
            .project_id
            .as_deref()
            .map(str::trim)
            .filter(|p| !p.is_empty());
        if let (Some(explicit), Some(owner)) =
            (new.project_id.as_deref().map(str::trim), traffic_project)
            && !explicit.is_empty()
            && explicit != owner
        {
            return json_error(
                StatusCode::FORBIDDEN,
                format!(
                    "traffic entry {traffic_id} belongs to project `{owner}`; refusing to record it under project `{explicit}`"
                ),
            );
        }
        if new.poc.is_none() {
            new.poc = Some(crate::vulns::repro_poc_from_detail(&detail));
        }
        TrafficSnapshot::from_detail(&detail)
    } else {
        if new.poc.is_none()
            && let Some(url) = new.url.as_deref()
        {
            new.poc = Some(crate::vulns::manual_poc_for(
                new.method.as_deref().unwrap_or("GET"),
                url,
            ));
        }
        TrafficSnapshot {
            url: new.url.clone(),
            method: new.method.clone(),
            path: new.path.clone(),
            session_id: new.session_id.clone(),
            project_id: None,
            owner: None,
        }
    };
    if new.owner.is_none() {
        new.owner = Some(
            snapshot
                .owner
                .clone()
                .unwrap_or_else(|| "manual".to_string()),
        );
    }
    // Attribution priority: explicit `project_id` > traffic project > session project >
    // default project. An explicit/unknown project id is rejected with 400.
    let explicit_project = match new.project_id.clone() {
        Some(raw) => match state.projects.get(&raw) {
            Some(project) => Some(project.id),
            None => {
                return json_error(
                    StatusCode::BAD_REQUEST,
                    format!("unknown project_id `{raw}`"),
                );
            }
        },
        None => None,
    };
    let session_for_project = new
        .session_id
        .clone()
        .or_else(|| snapshot.session_id.clone());
    new.project_id = explicit_project
        .or_else(|| snapshot.project_id.clone())
        .or_else(|| {
            session_for_project
                .as_deref()
                .and_then(|session_id| state.projects.project_for_session(&state.session_dir, session_id))
        })
        .or_else(|| state.projects.default_project_id());
    let store = state.browser_pool.vuln_store();
    let result = if poc_is_auto {
        store.add_or_update_auto_poc(new, snapshot)
    } else {
        store.add_or_update(new, snapshot)
    };
    match result {
        Ok((item, updated)) => {
            Json(json!({ "ok": true, "item": item, "updated": updated })).into_response()
        }
        Err(e) => json_error(StatusCode::BAD_REQUEST, e),
    }
}

async fn patch_vuln(
    State(state): State<Arc<WebState>>,
    Path(raw_id): Path<String>,
    Query(query): Query<HashMap<String, String>>,
    body: Bytes,
) -> Response {
    let id = match parse_path_id(&raw_id) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let obj = match parse_json_object(&body) {
        Ok(obj) => obj,
        Err(resp) => return resp,
    };
    let parsed = (|| -> Result<VulnPatch, String> {
        let mut patch = VulnPatch::default();
        if let Some(v) = obj.get("category") {
            match v {
                Value::String(s) if !s.trim().is_empty() => {
                    patch.category = Some(validate_category(s)?);
                }
                Value::String(_) | Value::Null => {
                    return Err("`category` must be a non-empty string".into());
                }
                _ => return Err("`category` must be a string".into()),
            }
        }
        if let Some(v) = obj.get("verdict") {
            match v {
                Value::String(s) if !s.trim().is_empty() => {
                    patch.verdict = Some(validate_verdict(s)?);
                }
                Value::String(_) | Value::Null => {
                    return Err("`verdict` must be a non-empty string".into());
                }
                _ => return Err("`verdict` must be a string".into()),
            }
        }
        if let Some(v) = obj.get("confidence") {
            match v {
                Value::Null => patch.clear.push("confidence".into()),
                Value::String(s) if s.trim().is_empty() => patch.clear.push("confidence".into()),
                Value::String(s) => {
                    patch.confidence = Some(validate_confidence(s)?);
                }
                _ => return Err("`confidence` must be a string".into()),
            }
        }
        for key in ["param", "payload", "poc", "note"] {
            let max = match key {
                "poc" => MAX_POC_BYTES,
                "payload" => MAX_PAYLOAD_BYTES,
                "note" => MAX_NOTE_BYTES,
                _ => MAX_PARAM_BYTES,
            };
            if let Some(v) = obj.get(key) {
                match v {
                    Value::Null => patch.clear.push(key.to_string()),
                    Value::String(s) if s.trim().is_empty() => patch.clear.push(key.to_string()),
                    Value::String(s) => {
                        if s.len() > max {
                            return Err(format!(
                                "`{key}` is too large ({} bytes; max {max} bytes)",
                                s.len()
                            ));
                        }
                        let value = Some(s.clone());
                        match key {
                            "param" => patch.param = value,
                            "payload" => patch.payload = value,
                            "poc" => patch.poc = value,
                            _ => patch.note = value,
                        }
                    }
                    _ => return Err(format!("`{key}` must be a string")),
                }
            }
        }
        if obj.contains_key("related_traffic_ids") {
            patch.related_traffic_ids = parse_related_ids(&obj, "related_traffic_ids")?;
        }
        if obj.contains_key("project_id") {
            match obj.get("project_id") {
                None | Some(Value::Null) => patch.clear_project = true,
                Some(Value::String(s)) if s.trim().is_empty() => patch.clear_project = true,
                Some(Value::String(s)) => patch.project_id = Some(s.trim().to_string()),
                Some(_) => return Err("`project_id` must be a string or null".into()),
            }
        }
        Ok(patch)
    })();
    let patch = match parsed {
        Ok(p) => p,
        Err(e) => return json_error(StatusCode::BAD_REQUEST, e),
    };
    if let Some(project_id) = patch.project_id.as_deref()
        && state.projects.get(project_id).is_none()
    {
        return json_error(
            StatusCode::BAD_REQUEST,
            format!("unknown project_id `{project_id}`"),
        );
    }
    let store = state.browser_pool.vuln_store();
    // P1-4: when the caller declares a project/session scope (`?project_id=` / `?session_id=`),
    // the record's current and new project must stay inside that scope; cross-scope
    // re-attribution / clearing is rejected. Unscoped local admin calls keep the ability to
    // reassign manual records.
    let scope_project = clean_str(&query, "project_id");
    let scope_session = clean_str(&query, "session_id");
    if scope_project.is_some() || scope_session.is_some() {
        let Some(existing) = store.get(id) else {
            return json_error(StatusCode::NOT_FOUND, "vuln record not found");
        };
        if let Some(scope) = scope_project.as_deref() {
            if existing.project_id.as_deref() != Some(scope) {
                return json_error(
                    StatusCode::FORBIDDEN,
                    format!("vuln record {id} is outside project scope `{scope}`"),
                );
            }
            let new_project = if patch.clear_project {
                None
            } else {
                patch
                    .project_id
                    .as_deref()
                    .or(existing.project_id.as_deref())
            };
            if new_project != Some(scope) {
                return json_error_code(
                    StatusCode::FORBIDDEN,
                    "project_scope_violation",
                    format!(
                        "vuln record {id} cannot be moved/cleared outside project scope `{scope}`"
                    ),
                );
            }
        }
        if let Some(session) = scope_session.as_deref()
            && let Some(record_session) = existing.session_id.as_deref()
            && record_session != session
        {
            return json_error(
                StatusCode::FORBIDDEN,
                format!("vuln record {id} belongs to another session"),
            );
        }
    }
    match store.update(id, patch) {
        Ok(Some(item)) => Json(item).into_response(),
        Ok(None) => json_error(StatusCode::NOT_FOUND, "vuln record not found"),
        Err(err) => match err {
            VulnUpdateError::Invalid(msg) => json_error(StatusCode::BAD_REQUEST, msg),
            VulnUpdateError::CategoryConflict { .. } => json_error_code(
                StatusCode::CONFLICT,
                err.code().unwrap_or("category_conflict"),
                err.to_string(),
            ),
            VulnUpdateError::ManualCategoryLocked => json_error_code(
                StatusCode::CONFLICT,
                err.code().unwrap_or("manual_category_locked"),
                err.to_string(),
            ),
        },
    }
}

async fn delete_vuln(
    State(state): State<Arc<WebState>>,
    Path(raw_id): Path<String>,
) -> Response {
    let id = match parse_path_id(&raw_id) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let deleted = state.browser_pool.vuln_store().delete(id);
    Json(json!({ "ok": true, "deleted": deleted })).into_response()
}

async fn clear_vulns(
    State(state): State<Arc<WebState>>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let all = match parse_query_bool(&query, "all") {
        Ok(v) => v,
        Err(e) => return json_error(StatusCode::BAD_REQUEST, e),
    };
    let store = state.browser_pool.vuln_store();
    if all {
        let deleted = store.clear();
        return Json(json!({ "ok": true, "deleted": deleted })).into_response();
    }
    let project_id = clean_str(&query, "project_id");
    let session_id = clean_str(&query, "session_id");
    if project_id.is_none() && session_id.is_none() {
        return json_error(
            StatusCode::BAD_REQUEST,
            "refusing to delete all vulnerability records: specify `project_id` or `session_id`, or pass `all=true` to confirm",
        );
    }
    if let Some(pid) = project_id.as_deref()
        && state.projects.get(pid).is_none()
    {
        return json_error(
            StatusCode::BAD_REQUEST,
            format!("unknown project_id `{pid}`"),
        );
    }
    if let Some(sid) = session_id.as_deref()
        && crate::session::validate_session_id(sid).is_err()
    {
        return json_error(
            StatusCode::BAD_REQUEST,
            format!("invalid `session_id` `{sid}`"),
        );
    }
    let deleted = store.remove_matching(project_id.as_deref(), session_id.as_deref());
    Json(json!({ "ok": true, "deleted": deleted })).into_response()
}

/// Backfill/upgrade reproducible PoCs on existing records. Records with a linked captured
/// traffic entry get a raw HTTP/1.1 request packet (pasteable into Burp Repeater / Yakit)
/// when the request can be represented as text, otherwise a curl command. Previously
/// auto-generated PoCs (minimal curl / captured curl / raw HTTP packet) are upgraded in place;
/// hand-written PoCs are kept. Records without traffic detail keep their existing PoC, or get
/// a minimal HTTP request packet when empty or still a legacy minimal curl and a `url` is
/// known. Idempotent: a second call updates nothing.
async fn backfill_vuln_pocs(State(state): State<Arc<WebState>>) -> Response {
    register_state_secrets(&state);
    let store = state.browser_pool.vuln_store();
    let traffic = Arc::clone(&state.traffic);
    let mut from_traffic = 0usize;
    let mut minimal = 0usize;
    let mut skipped = 0usize;
    let updated = store.refresh_poc(|record| {
        let raw_poc = record.poc.as_deref().unwrap_or("");
        let existing = record
            .poc
            .as_deref()
            .map(str::trim)
            .filter(|poc| !poc.is_empty());
        let detail = if crate::vulns::is_manual_traffic_id(record.traffic_id) {
            None
        } else {
            traffic.get(record.traffic_id)
        }
        .or_else(|| {
            record
                .related_traffic_ids
                .iter()
                .find_map(|related| traffic.get(*related))
        });
        if let Some(detail) = detail {
            // P2-23: only replace PoCs that are auto-generated AND match this record/detail
            // (a hand-written packet for another request must never be overwritten).
            if existing.is_some_and(|_| {
                !crate::vulns::poc_looks_auto_generated_for(
                    raw_poc,
                    Some(&detail),
                    record.url.as_deref(),
                    record.method.as_deref(),
                    record.path.as_deref(),
                )
            }) {
                skipped += 1;
                return None;
            }
            let poc = crate::vulns::repro_poc_from_detail(&detail);
            if existing == Some(poc.trim()) {
                skipped += 1;
                return None;
            }
            from_traffic += 1;
            return Some(poc);
        }
        // Records without captured traffic: upgrade legacy auto-generated PoCs (minimal curl /
        // minimal HTTP skeleton / captured curl) to the current minimal PoC; hand-written curl
        // commands (with -H/--data) and HTTP packets with extra headers/body are preserved.
        let replaceable = existing.is_none()
            || existing.is_some_and(|_| {
                crate::vulns::poc_looks_auto_generated_for(
                    raw_poc,
                    None,
                    record.url.as_deref(),
                    record.method.as_deref(),
                    record.path.as_deref(),
                )
            });
        if let Some(url) = record.url.as_deref().map(str::trim).filter(|url| !url.is_empty()) {
            if !replaceable {
                skipped += 1;
                return None;
            }
            let poc = crate::vulns::manual_poc_for(record.method.as_deref().unwrap_or("GET"), url);
            if existing == Some(poc.trim()) {
                skipped += 1;
                return None;
            }
            minimal += 1;
            return Some(poc);
        }
        skipped += 1;
        None
    });
    Json(json!({
        "ok": true,
        "updated": updated,
        "from_traffic": from_traffic,
        "minimal": minimal,
        "skipped": skipped,
    }))
    .into_response()
}

async fn vuln_stream(State(state): State<Arc<WebState>>) -> Response {
    let store = state.browser_pool.vuln_store();
    let mut rx = store.subscribe();
    let hello = VulnStreamEvent {
        event_type: "vulns".to_string(),
        action: "hello".to_string(),
        item: None,
        id: None,
        counts: Some(store.counts(&VulnFilter::default())),
    };
    let (out_tx, out_rx) = tokio::sync::mpsc::channel::<Result<Event, Infallible>>(256);
    let reset_store = Arc::clone(&store);
    tokio::spawn(async move {
        if let Ok(text) = serde_json::to_string(&hello)
            && out_tx.send(Ok(Event::default().data(text))).await.is_err()
        {
            return;
        }
        loop {
            match rx.recv().await {
                Ok(ev) => {
                    let Ok(text) = serde_json::to_string(&ev) else {
                        continue;
                    };
                    if out_tx.send(Ok(Event::default().data(text))).await.is_err() {
                        break;
                    }
                }
                Err(broadcast::error::RecvError::Lagged(skipped)) => {
                    // Updates were dropped: emit a reset sequence built from existing stream
                    // actions (`clear` + `update` for every current record). The vuln page
                    // resets and refetches on `clear`; `useTrafficVulns` rebuilds the list from
                    // the following `update` frames; no new action type is needed.
                    tracing::warn!(skipped, "vuln stream lagged; sending full snapshot reset");
                    let reset = VulnStreamEvent {
                        event_type: "vulns".to_string(),
                        action: "clear".to_string(),
                        item: None,
                        id: None,
                        counts: Some(reset_store.counts(&VulnFilter::default())),
                    };
                    let Ok(text) = serde_json::to_string(&reset) else {
                        continue;
                    };
                    if out_tx.send(Ok(Event::default().data(text))).await.is_err() {
                        break;
                    }
                    let (records, _, _) = reset_store.list(&VulnFilter {
                        limit: usize::MAX,
                        ..VulnFilter::default()
                    });
                    let mut client_gone = false;
                    for record in records {
                        let ev = VulnStreamEvent {
                            event_type: "vulns".to_string(),
                            action: "update".to_string(),
                            item: Some(record),
                            id: None,
                            counts: None,
                        };
                        let Ok(text) = serde_json::to_string(&ev) else {
                            continue;
                        };
                        if out_tx.send(Ok(Event::default().data(text))).await.is_err() {
                            client_gone = true;
                            break;
                        }
                    }
                    if client_gone {
                        break;
                    }
                    continue;
                }
                Err(broadcast::error::RecvError::Closed) => break,
            }
        }
    });
    Sse::new(ReceiverStream::new(out_rx))
        .keep_alive(KeepAlive::default())
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agents::testing::{ScriptedProvider, TempDir};
    use crate::config::Config;
    use crate::mcp::McpManager;
    use crate::tools::ToolRegistry;
    use crate::traffic::{TrafficFilter, TrafficStore};
    use crate::web::{WebState, router};
    use axum::Router;
    use axum::body::Body;
    use axum::http::{Request, header};
    use http_body_util::BodyExt;
    use serde_json::Value;
    use std::time::Duration;
    use tower::ServiceExt;

    fn test_config(dir: &TempDir) -> Config {
        Config {
            model: "test-model".into(),
            cwd: dir.path().to_path_buf(),
            session_dir: Some(dir.path().join("sessions")),
            wait_background_on_end: false,
            traffic_persist: false,
            browser_python: Some(dir.path().join("no-such-python").join("bin/python")),
            ..Config::default()
        }
    }

    fn make_state(dir: &TempDir) -> Arc<WebState> {
        Arc::new(WebState::new(
            test_config(dir),
            Arc::new(ScriptedProvider::new(Vec::new())),
            Arc::new(ToolRegistry::new()),
            Arc::new(McpManager::empty()),
            None,
        ))
    }

    fn feed_traffic(
        traffic: &TrafficStore,
        key: &str,
        method: &str,
        url: &str,
        session_id: &str,
        owner: &str,
    ) -> u64 {
        traffic.handle_notification_tagged(
            &json!({
                "key": key,
                "phase": "request",
                "owner": owner,
                "request": {
                    "method": method,
                    "url": url,
                    "headers": {"X-Test": "1"},
                    "timestamp_ms": 1_797_000_000_000u64
                }
            }),
            Some(session_id),
            Some("inst"),
        );
        let id = traffic
            .query(&TrafficFilter { limit: 1000, ..Default::default() })
            .into_iter()
            .find(|e| e.url == url)
            .expect("traffic entry")
            .id;
        traffic.handle_notification(&json!({
            "key": key,
            "phase": "response",
            "response": {
                "status": 200,
                "status_text": "OK",
                "mime": "text/html",
                "headers": {"Content-Type": "text/html"},
                "body": "ok",
                "body_encoding": "text",
                "body_truncated": false,
                "encoded_data_length": 2
            }
        }));
        id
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

    fn json_req(method: &str, uri: &str, body: Value) -> Request<Body> {
        Request::builder()
            .method(method)
            .uri(uri)
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(&body).unwrap()))
            .unwrap()
    }

    fn body_json(body: &str) -> Value {
        serde_json::from_str(body).unwrap_or_else(|e| panic!("invalid JSON ({e}): {body}"))
    }

    #[tokio::test]
    async fn list_create_validation_and_upsert() {
        let dir = TempDir::new("vuln-api-create");
        let state = make_state(&dir);
        let t1 = feed_traffic(&state.traffic, "k1", "POST", "https://alpha.test/login", "sess-1", "main");
        let t2 = feed_traffic(&state.traffic, "k2", "GET", "https://beta.test/item?id=1", "sess-2", "sub");
        let app = router(state.clone());

        // Empty list shape.
        let (st, ct, body) = send(&app, get("/api/vulns")).await;
        assert_eq!(st, StatusCode::OK);
        assert!(ct.contains("application/json"), "{ct}");
        let v = body_json(&body);
        assert_eq!(v["ok"], true);
        assert_eq!(v["items"], json!([]));
        assert_eq!(v["total"], 0);
        assert_eq!(v["offset"], 0);
        assert_eq!(v["limit"], 200);
        assert_eq!(
            v["counts"],
            json!({"total": 0, "confirmed": 0, "suspected": 0, "not_vulnerable": 0, "skipped": 0})
        );
        assert_eq!(v["categories"].as_object().unwrap().len(), 11);
        assert_eq!(v["categories"]["sqli"], 0);

        // Create manual annotation; snapshot fills url/method/path/session/owner from traffic.
        let (st, _, body) = send(
            &app,
            json_req(
                "POST",
                "/api/vulns",
                json!({
                    "traffic_id": t1,
                    "category": "sqli",
                    "verdict": "suspected",
                    "confidence": "medium",
                    "param": "username",
                    "payload": "' OR 1=1--",
                    "note": "error hint",
                    "related_traffic_ids": [t2, t1]
                }),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{body}");
        let created = body_json(&body);
        assert_eq!(created["ok"], true);
        assert_eq!(created["updated"], false);
        let item = &created["item"];
        assert_eq!(item["id"], 1);
        assert_eq!(item["traffic_id"], t1);
        assert_eq!(item["category"], "sqli");
        assert_eq!(item["category_label"], "SQL 注入");
        assert_eq!(item["verdict"], "suspected");
        assert_eq!(item["confidence"], "medium");
        assert_eq!(item["param"], "username");
        assert_eq!(item["payload"], "' OR 1=1--");
        assert_eq!(item["note"], "error hint");
        assert_eq!(item["related_traffic_ids"], json!([t2]));
        assert_eq!(item["url"], "https://alpha.test/login");
        assert_eq!(item["method"], "POST");
        assert_eq!(item["path"], "/login");
        assert_eq!(item["session_id"], "sess-1");
        assert_eq!(item["owner"], "main");
        assert_eq!(item["author"], "manual");
        assert!(item["created_at"].as_u64().unwrap() > 0);
        // Every new record carries a directly reproducible PoC: a raw HTTP/1.1 request packet
        // auto-generated from the traffic capture (Burp Repeater / Yakit pasteable).
        let poc = item["poc"].as_str().expect("generated PoC");
        assert!(poc.starts_with("POST /login HTTP/1.1\r\n"), "{poc:?}");
        assert!(poc.contains("\r\nHost: alpha.test\r\n"), "{poc:?}");
        assert!(poc.contains("\r\nX-Test: 1\r\n"), "{poc:?}");
        assert!(poc.ends_with("\r\n\r\n"), "{poc:?}");

        // Same (traffic_id, category) upserts and preserves id/created_at.
        let (st, _, body) = send(
            &app,
            json_req(
                "POST",
                "/api/vulns",
                json!({
                    "traffic_id": t1,
                    "category": "sqli",
                    "verdict": "confirmed",
                    "note": "proven by UNION"
                }),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{body}");
        let upsert = body_json(&body);
        assert_eq!(upsert["updated"], true);
        assert_eq!(upsert["item"]["id"], 1);
        assert_eq!(upsert["item"]["verdict"], "confirmed");
        assert_eq!(upsert["item"]["note"], "proven by UNION");
        assert_eq!(upsert["item"]["param"], "username", "omitted fields kept");
        assert_eq!(upsert["item"]["author"], "manual");
        assert_eq!(
            upsert["item"]["poc"], item["poc"],
            "omitted poc must not regenerate/overwrite the stored PoC"
        );

        // An explicit `poc` always overwrites; a later upsert without `poc` keeps it.
        let explicit_poc = "curl -X POST 'https://alpha.test/login' --data-raw 'user=admin'";
        let (st, _, body) = send(
            &app,
            json_req(
                "POST",
                "/api/vulns",
                json!({
                    "traffic_id": t1,
                    "category": "sqli",
                    "verdict": "confirmed",
                    "poc": explicit_poc
                }),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{body}");
        assert_eq!(body_json(&body)["item"]["poc"], explicit_poc);
        let (st, _, body) = send(
            &app,
            json_req(
                "POST",
                "/api/vulns",
                json!({
                    "traffic_id": t1,
                    "category": "sqli",
                    "verdict": "confirmed",
                    "note": "second pass"
                }),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{body}");
        let kept = body_json(&body);
        assert_eq!(kept["updated"], true);
        assert_eq!(
            kept["item"]["poc"], explicit_poc,
            "omitted poc must not overwrite an explicit PoC"
        );

        // Another record.
        let (st, _, body) = send(
            &app,
            json_req(
                "POST",
                "/api/vulns",
                json!({"traffic_id": t2, "category": "xss", "verdict": "not_vulnerable", "session_id": "override"}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{body}");
        let second = body_json(&body);
        assert_eq!(second["item"]["id"], 2);
        assert_eq!(second["item"]["category_label"], "XSS");
        assert_eq!(second["item"]["session_id"], "override");
        assert_eq!(second["item"]["owner"], "sub");
        assert_eq!(second["item"]["method"], "GET");
        // Records linked to traffic get a raw HTTP request packet PoC even when `poc` is omitted.
        let second_poc = second["item"]["poc"].as_str().expect("generated PoC");
        assert!(second_poc.starts_with("GET /item?id=1 HTTP/1.1\r\n"), "{second_poc:?}");
        assert!(second_poc.contains("\r\nHost: beta.test\r\n"), "{second_poc:?}");
        assert!(second_poc.contains("\r\nX-Test: 1\r\n"), "{second_poc:?}");
        assert!(second_poc.ends_with("\r\n\r\n"), "{second_poc:?}");

        // Validation errors -> 400 JSON {"error": ...}.
        for bad in [
            json!({"category": "sqli", "verdict": "confirmed"}),
            json!({"traffic_id": t1, "category": "bogus", "verdict": "confirmed"}),
            json!({"traffic_id": t1, "category": "sqli", "verdict": "maybe"}),
            json!({"traffic_id": t1, "category": "sqli", "verdict": "confirmed", "confidence": "extreme"}),
            json!({"traffic_id": t1, "category": "sqli", "verdict": "confirmed", "related_traffic_ids": "x"}),
            json!({"traffic_id": "one", "category": "sqli", "verdict": "confirmed"}),
        ] {
            let (st, _, body) = send(&app, json_req("POST", "/api/vulns", bad.clone())).await;
            assert_eq!(st, StatusCode::BAD_REQUEST, "{bad}: {body}");
            let v = body_json(&body);
            assert!(v.get("error").and_then(Value::as_str).is_some(), "{body}");
        }
        // Unknown traffic entry -> 404.
        let (st, _, body) = send(
            &app,
            json_req("POST", "/api/vulns", json!({"traffic_id": 999, "category": "sqli", "verdict": "confirmed"})),
        )
        .await;
        assert_eq!(st, StatusCode::NOT_FOUND, "{body}");
        assert!(body.contains("traffic entry 999 not found"), "{body}");
        // Malformed JSON -> 400.
        let (st, _, body) = send(
            &app,
            Request::builder()
                .method("POST")
                .uri("/api/vulns")
                .header("content-type", "application/json")
                .body(Body::from("{nope"))
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        assert!(body_json(&body)["error"].is_string());
        assert_eq!(state.browser_pool.vuln_store().len(), 2);
    }

    #[tokio::test]
    async fn create_vuln_url_mode_records_manual_finding_upserts_and_validates() {
        let dir = TempDir::new("vuln-api-url-mode");
        let state = make_state(&dir);
        let default_project = state.projects.default_project_id().unwrap();
        let custom_cwd = dir.path().join("proj-url-mode");
        std::fs::create_dir_all(&custom_cwd).unwrap();
        let custom = state
            .projects
            .create(&crate::projects::ProjectInput {
                name: "UrlModeProj".into(),
                description: None,
                color: None,
                cwd: Some(custom_cwd.to_string_lossy().into_owned()),
                scope: None,
            })
            .unwrap();
        let app = router(state.clone());

        // URL mode create: synthetic traffic_id, GET default, derived path, project attribution.
        let (st, _, body) = send(
            &app,
            json_req(
                "POST",
                "/api/vulns",
                json!({
                    "url": "https://target.test/api/item?id=1",
                    "category": "sqli",
                    "verdict": "confirmed",
                    "param": "id",
                    "payload": "' OR 1=1--",
                    "note": "curl verified",
                    "session_id": "sess-manual"
                }),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{body}");
        let created = body_json(&body);
        assert_eq!(created["ok"], true);
        assert_eq!(created["updated"], false);
        let item = &created["item"];
        let tid = item["traffic_id"].as_u64().unwrap();
        assert!(crate::vulns::is_manual_traffic_id(tid), "synthetic id: {tid}");
        assert_eq!(tid, crate::vulns::manual_traffic_id("GET", "https://target.test/api/item?id=1", "sqli", Some("id")));
        assert_eq!(item["url"], "https://target.test/api/item?id=1");
        assert_eq!(item["method"], "GET");
        assert_eq!(item["path"], "/api/item");
        assert_eq!(item["session_id"], "sess-manual");
        assert_eq!(item["owner"], "manual");
        assert_eq!(item["author"], "manual");
        assert_eq!(item["project_id"], default_project);

        // Explicit method/path and explicit project win.
        let (st, _, body) = send(
            &app,
            json_req(
                "POST",
                "/api/vulns",
                json!({
                    "url": "https://other.test/x?y=1",
                    "method": "post",
                    "path": "/custom",
                    "category": "xss",
                    "verdict": "suspected",
                    "project_id": custom.id,
                    "owner": "curl-sub",
                    "author": "curl-sub"
                }),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{body}");
        let second = body_json(&body);
        assert_eq!(second["item"]["method"], "POST");
        assert_eq!(second["item"]["path"], "/custom");
        assert_eq!(second["item"]["project_id"], custom.id);
        assert_eq!(second["item"]["owner"], "curl-sub");
        assert_eq!(second["item"]["author"], "curl-sub");

        // Same url+category+param upserts (normalized method/param).
        let (st, _, body) = send(
            &app,
            json_req(
                "POST",
                "/api/vulns",
                json!({
                    "url": " https://target.test/api/item?id=1 ",
                    "method": "get",
                    "category": "sqli",
                    "verdict": "confirmed",
                    "param": "id",
                    "note": "re-verified"
                }),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{body}");
        let upsert = body_json(&body);
        assert_eq!(upsert["updated"], true);
        assert_eq!(upsert["item"]["id"], item["id"]);
        assert_eq!(upsert["item"]["note"], "re-verified");
        assert_eq!(state.browser_pool.vuln_store().len(), 2);

        // URL mode: an explicit `poc` overwrites, then an omitted-poc upsert preserves it.
        let explicit_poc = "GET /api/item?id=1 HTTP/1.1\r\nHost: target.test\r\nX-Extra: 1\r\n\r\n";
        let (st, _, body) = send(
            &app,
            json_req(
                "POST",
                "/api/vulns",
                json!({
                    "url": "https://target.test/api/item?id=1",
                    "method": "GET",
                    "category": "sqli",
                    "verdict": "confirmed",
                    "param": "id",
                    "poc": explicit_poc
                }),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{body}");
        assert_eq!(body_json(&body)["item"]["poc"], explicit_poc);
        let (st, _, body) = send(
            &app,
            json_req(
                "POST",
                "/api/vulns",
                json!({
                    "url": "https://target.test/api/item?id=1",
                    "method": "GET",
                    "category": "sqli",
                    "verdict": "suspected",
                    "param": "id"
                }),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{body}");
        assert_eq!(
            body_json(&body)["item"]["poc"], explicit_poc,
            "omitted poc must not overwrite an explicit PoC in url mode"
        );

        // Different url -> new record.
        let (st, _, body) = send(
            &app,
            json_req(
                "POST",
                "/api/vulns",
                json!({"url": "https://target.test/other", "category": "sqli", "verdict": "suspected"}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{body}");
        assert_eq!(body_json(&body)["updated"], false);
        assert_eq!(state.browser_pool.vuln_store().len(), 3);

        // Missing both traffic_id and url -> 400 mentioning both.
        let (st, _, body) = send(
            &app,
            json_req("POST", "/api/vulns", json!({"category": "sqli", "verdict": "confirmed"})),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");
        let err = body_json(&body)["error"].as_str().unwrap().to_string();
        assert!(err.contains("traffic_id") && err.contains("url"), "{err}");

        // Empty url -> 400.
        let (st, _, _) = send(
            &app,
            json_req("POST", "/api/vulns", json!({"url": "  ", "category": "sqli", "verdict": "confirmed"})),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);

        // Unknown project_id still 400 in url mode.
        let (st, _, body) = send(
            &app,
            json_req(
                "POST",
                "/api/vulns",
                json!({"url": "https://target.test/z", "category": "sqli", "verdict": "confirmed", "project_id": "no-such-project"}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");
        assert!(body.contains("unknown project_id"), "{body}");

        // Unknown traffic_id still 404 when traffic_id is given.
        let (st, _, body) = send(
            &app,
            json_req("POST", "/api/vulns", json!({"traffic_id": 999, "category": "sqli", "verdict": "confirmed"})),
        )
        .await;
        assert_eq!(st, StatusCode::NOT_FOUND, "{body}");
        assert!(body.contains("traffic entry 999 not found"), "{body}");
    }

    #[tokio::test]
    async fn list_filters_counts_categories_and_pagination() {
        let dir = TempDir::new("vuln-api-list");
        let state = make_state(&dir);
        let t1 = feed_traffic(&state.traffic, "k1", "POST", "https://alpha.test/login", "sess-1", "main");
        let t2 = feed_traffic(&state.traffic, "k2", "GET", "https://beta.test/item", "sess-2", "sub");
        let app = router(state.clone());
        for body in [
            json!({"traffic_id": t1, "category": "sqli", "verdict": "confirmed", "note": "login error"}),
            json!({"traffic_id": t1, "category": "xss", "verdict": "suspected", "note": "reflected"}),
            json!({"traffic_id": t2, "category": "sqli", "verdict": "not_vulnerable", "related_traffic_ids": [t1]}),
            json!({"traffic_id": t2, "category": "csrf", "verdict": "skipped"}),
        ] {
            let (st, _, b) = send(&app, json_req("POST", "/api/vulns", body)).await;
            assert_eq!(st, StatusCode::OK, "{b}");
        }
        let (_, _, body) = send(&app, get("/api/vulns")).await;
        let v = body_json(&body);
        assert_eq!(v["total"], 4);
        assert_eq!(v["items"].as_array().unwrap().len(), 4);
        assert_eq!(v["counts"]["confirmed"], 1);
        assert_eq!(v["counts"]["suspected"], 1);
        assert_eq!(v["counts"]["not_vulnerable"], 1);
        assert_eq!(v["counts"]["skipped"], 1);
        assert_eq!(v["categories"]["sqli"], 2);
        assert_eq!(v["categories"]["xss"], 1);
        assert_eq!(v["categories"]["ssrf"], 0);

        let (_, _, body) = send(&app, get("/api/vulns?category=sqli")).await;
        let v = body_json(&body);
        assert_eq!(v["total"], 2);
        assert_eq!(v["items"].as_array().unwrap().len(), 2);
        // Verdict facet keeps category: sqli has one confirmed + one not_vulnerable.
        assert_eq!(v["counts"]["total"], 2);
        assert_eq!(v["counts"]["confirmed"], 1);
        assert_eq!(v["counts"]["not_vulnerable"], 1);
        assert_eq!(v["counts"]["suspected"], 0);
        assert_eq!(v["counts"]["skipped"], 0);
        // Category facet drops category: unfiltered distribution stays visible.
        assert_eq!(v["categories"]["sqli"], 2);
        assert_eq!(v["categories"]["xss"], 1);
        assert_eq!(v["categories"]["csrf"], 1);
        assert_eq!(v["categories"]["ssrf"], 0);
        assert_eq!(v["categories"].as_object().unwrap().len(), 11);

        let (_, _, body) = send(&app, get("/api/vulns?verdict=confirmed")).await;
        let v = body_json(&body);
        assert_eq!(v["total"], 1);
        assert_eq!(v["items"].as_array().unwrap().len(), 1);
        // Verdict facet drops verdict: all four buckets over the unfiltered set.
        assert_eq!(v["counts"]["total"], 4);
        assert_eq!(v["counts"]["confirmed"], 1);
        assert_eq!(v["counts"]["suspected"], 1);
        assert_eq!(v["counts"]["not_vulnerable"], 1);
        assert_eq!(v["counts"]["skipped"], 1);
        // Category facet keeps verdict: only the confirmed record contributes.
        assert_eq!(v["categories"]["sqli"], 1);
        assert_eq!(v["categories"]["xss"], 0);
        assert_eq!(v["categories"]["csrf"], 0);
        assert_eq!(v["categories"]["ssrf"], 0);

        let (_, _, body) = send(&app, get("/api/vulns?category=sqli&verdict=confirmed")).await;
        let v = body_json(&body);
        assert_eq!(v["total"], 1);
        assert_eq!(v["items"][0]["category"], "sqli");
        // Verdict facet drops verdict but keeps category=sqli.
        assert_eq!(v["counts"]["total"], 2);
        assert_eq!(v["counts"]["confirmed"], 1);
        assert_eq!(v["counts"]["not_vulnerable"], 1);
        assert_eq!(v["counts"]["suspected"], 0);
        assert_eq!(v["counts"]["skipped"], 0);
        // Category facet drops category but keeps verdict=confirmed.
        assert_eq!(v["categories"]["sqli"], 1);
        assert_eq!(v["categories"]["xss"], 0);
        assert_eq!(v["categories"]["csrf"], 0);
        assert_eq!(v["categories"]["ssrf"], 0);

        let (_, _, body) = send(&app, get("/api/vulns?session_id=sess-2")).await;
        let v = body_json(&body);
        assert_eq!(v["total"], 2);
        assert!(v["items"].as_array().unwrap().iter().all(|i| i["session_id"] == "sess-2"));

        let (_, _, body) = send(&app, get("/api/vulns?q=REFLECTED")).await;
        let v = body_json(&body);
        assert_eq!(v["total"], 1);
        assert_eq!(v["items"][0]["category"], "xss");
        assert_eq!(v["counts"]["total"], 1);
        assert_eq!(v["counts"]["suspected"], 1);
        assert_eq!(v["categories"]["xss"], 1);
        assert_eq!(v["categories"]["sqli"], 0);

        let (_, _, body) = send(&app, get(&format!("/api/vulns?traffic_id={t2}&category=sqli"))).await;
        let v = body_json(&body);
        assert_eq!(v["total"], 1);
        assert_eq!(v["items"][0]["verdict"], "not_vulnerable");
        // Both facets keep traffic_id=t2; category facet drops category -> t2 has sqli + csrf.
        assert_eq!(v["counts"]["total"], 1);
        assert_eq!(v["counts"]["not_vulnerable"], 1);
        assert_eq!(v["categories"]["sqli"], 1);
        assert_eq!(v["categories"]["csrf"], 1);
        assert_eq!(v["categories"]["xss"], 0);

        // Related traffic annotation is found via traffic_id too.
        let (_, _, body) = send(&app, get(&format!("/api/vulns?traffic_id={t1}&category=sqli"))).await;
        let v = body_json(&body);
        assert_eq!(v["total"], 2);
        // Counts facet keeps traffic_id=t1 + category=sqli (confirmed + not_vulnerable).
        assert_eq!(v["counts"]["total"], 2);
        assert_eq!(v["counts"]["confirmed"], 1);
        assert_eq!(v["counts"]["not_vulnerable"], 1);
        // Category facet keeps traffic_id=t1 (primary or related) and drops category.
        assert_eq!(v["categories"]["sqli"], 2);
        assert_eq!(v["categories"]["xss"], 1);
        assert_eq!(v["categories"]["csrf"], 0);

        // Pagination does not change total/counts/categories.
        let (_, _, body) = send(&app, get("/api/vulns?limit=2&offset=1")).await;
        let v = body_json(&body);
        assert_eq!(v["total"], 4);
        assert_eq!(v["offset"], 1);
        assert_eq!(v["limit"], 2);
        assert_eq!(v["items"].as_array().unwrap().len(), 2);
        assert_eq!(v["counts"]["total"], 4);
        assert_eq!(v["categories"]["sqli"], 2);

        // limit clamps to 0..=500; limit=0 returns only counts/total with no items.
        let (_, _, body) = send(&app, get("/api/vulns?limit=9999")).await;
        assert_eq!(body_json(&body)["limit"], 500);
        let (_, _, body) = send(&app, get("/api/vulns?limit=0")).await;
        let zero = body_json(&body);
        assert_eq!(zero["limit"], 0);
        assert_eq!(zero["items"], json!([]));
        assert_eq!(zero["total"], 4);
        assert_eq!(zero["counts"]["total"], 4);
        assert_eq!(zero["categories"]["sqli"], 2);

        // Invalid params -> 400.
        for uri in [
            "/api/vulns?limit=abc",
            "/api/vulns?offset=-1",
            "/api/vulns?traffic_id=abc",
            "/api/vulns?category=bogus",
            "/api/vulns?verdict=bogus",
        ] {
            let (st, _, body) = send(&app, get(uri)).await;
            assert_eq!(st, StatusCode::BAD_REQUEST, "{uri}: {body}");
            assert!(body_json(&body)["error"].is_string());
        }
    }

    #[tokio::test]
    async fn get_patch_delete_and_clear_endpoints() {
        let dir = TempDir::new("vuln-api-detail");
        let state = make_state(&dir);
        let t1 = feed_traffic(&state.traffic, "k1", "POST", "https://alpha.test/login", "sess-1", "main");
        let t2 = feed_traffic(&state.traffic, "k2", "GET", "https://beta.test/item", "sess-2", "sub");
        let app = router(state.clone());
        let (_, _, body) = send(
            &app,
            json_req(
                "POST",
                "/api/vulns",
                json!({
                    "traffic_id": t1,
                    "category": "sqli",
                    "verdict": "suspected",
                    "confidence": "low",
                    "param": "u",
                    "payload": "'",
                    "note": "initial"
                }),
            ),
        )
        .await;
        let created = body_json(&body);
        let id = created["item"]["id"].as_u64().unwrap();

        let (st, _, body) = send(&app, get(&format!("/api/vulns/{id}"))).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(body_json(&body)["id"], id);

        let (st, _, body) = send(&app, get("/api/vulns/999")).await;
        assert_eq!(st, StatusCode::NOT_FOUND);
        assert_eq!(body_json(&body)["error"], "vuln record not found");

        let (st, _, body) = send(&app, get("/api/vulns/abc")).await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        assert!(body_json(&body)["error"].is_string());

        // PATCH updates fields, category label, clears null fields and replaces related.
        let (st, _, body) = send(
            &app,
            json_req(
                "PATCH",
                &format!("/api/vulns/{id}"),
                json!({
                    "category": "xss",
                    "verdict": "confirmed",
                    "confidence": null,
                    "note": "updated evidence",
                    "payload": null,
                    "related_traffic_ids": [t2]
                }),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{body}");
        let item = body_json(&body);
        assert_eq!(item["id"], id);
        assert_eq!(item["category"], "xss");
        assert_eq!(item["category_label"], "XSS");
        assert_eq!(item["verdict"], "confirmed");
        assert_eq!(item["confidence"], Value::Null);
        assert_eq!(item["note"], "updated evidence");
        assert_eq!(item["payload"], Value::Null);
        assert_eq!(item["param"], "u", "omitted param preserved");
        assert_eq!(item["related_traffic_ids"], json!([t2]));

        // PATCH invalid verdict -> 400 and record untouched.
        let (st, _, body) = send(
            &app,
            json_req("PATCH", &format!("/api/vulns/{id}"), json!({"verdict": "bogus"})),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        assert!(body_json(&body)["error"].is_string());
        let (_, _, body) = send(&app, get(&format!("/api/vulns/{id}"))).await;
        assert_eq!(body_json(&body)["verdict"], "confirmed");

        // PATCH unknown id -> 404; bad id -> 400.
        let (st, _, _) = send(
            &app,
            json_req("PATCH", "/api/vulns/999", json!({"verdict": "confirmed"})),
        )
        .await;
        assert_eq!(st, StatusCode::NOT_FOUND);
        let (st, _, _) = send(
            &app,
            json_req("PATCH", "/api/vulns/abc", json!({"verdict": "confirmed"})),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);

        // DELETE individual.
        let (st, _, body) = send(&app, delete(&format!("/api/vulns/{id}"))).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(body_json(&body), json!({"ok": true, "deleted": true}));
        let (st, _, body) = send(&app, delete(&format!("/api/vulns/{id}"))).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(body_json(&body), json!({"ok": true, "deleted": false}));
        let (st, _, _) = send(&app, get(&format!("/api/vulns/{id}"))).await;
        assert_eq!(st, StatusCode::NOT_FOUND);

        // Recreate two records for the collection-level delete tests.
        for category in ["sqli", "xss"] {
            let (st, _, body) = send(
                &app,
                json_req(
                    "POST",
                    "/api/vulns",
                    json!({"traffic_id": t1, "category": category, "verdict": "suspected"}),
                ),
            )
            .await;
            assert_eq!(st, StatusCode::OK, "{body}");
        }

        // Bare DELETE /api/vulns must not wipe the whole library.
        let (st, _, body) = send(&app, delete("/api/vulns")).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");
        assert!(body.contains("all=true"), "{body}");
        let (_, _, body) = send(&app, get("/api/vulns")).await;
        assert_eq!(body_json(&body)["total"], 2);

        // DELETE collection with explicit `all=true` clears everything.
        let (st, _, body) = send(&app, delete("/api/vulns?all=true")).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(body_json(&body), json!({"ok": true, "deleted": 2}));
        let (_, _, body) = send(&app, get("/api/vulns")).await;
        assert_eq!(body_json(&body)["total"], 0);
    }

    #[tokio::test]
    async fn ownership_length_caps_and_scoped_patch_guards() {
        let dir = TempDir::new("vuln-api-guards");
        let state = make_state(&dir);
        let default_project = state.projects.default_project_id().unwrap();
        let custom_cwd = dir.path().join("proj-b-cwd");
        std::fs::create_dir_all(&custom_cwd).unwrap();
        let project_b = state
            .projects
            .create(&crate::projects::ProjectInput {
                name: "Proj B".into(),
                description: None,
                color: None,
                cwd: Some(custom_cwd.to_string_lossy().into_owned()),
                scope: None,
            })
            .unwrap();
        let t_b2 = {
            // Re-ingest a project-tagged flow.
            state.traffic.handle_notification_for_project(
                &json!({
                    "key": "kb2", "phase": "request",
                    "request": {"method": "POST", "url": "https://b.test/owned", "headers": {}, "timestamp_ms": 10}
                }),
                Some("sess-b"),
                Some("inst"),
                Some(project_b.id.as_str()),
            );
            let id = state
                .traffic
                .query(&TrafficFilter { limit: 100, ..Default::default() })
                .into_iter()
                .find(|e| e.url == "https://b.test/owned")
                .unwrap()
                .id;
            state.traffic.handle_notification(&json!({
                "key": "kb2", "phase": "response",
                "response": {"status": 200, "status_text": "OK", "mime": "text/plain", "headers": {}, "body": "ok", "body_encoding": "text", "body_truncated": false}
            }));
            id
        };
        let app = router(state.clone());

        // POST with project_id A + traffic owned by B -> 403 (forged-project upsert denied).
        let (st, _, body) = send(
            &app,
            json_req(
                "POST",
                "/api/vulns",
                json!({"traffic_id": t_b2, "category": "sqli", "verdict": "confirmed", "project_id": default_project}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
        assert!(body.contains("belongs to project"), "{body}");

        // Matching project succeeds and is attributed to B.
        let (st, _, body) = send(
            &app,
            json_req(
                "POST",
                "/api/vulns",
                json!({"traffic_id": t_b2, "category": "sqli", "verdict": "confirmed", "project_id": project_b.id}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{body}");
        let id = body_json(&body)["item"]["id"].as_u64().unwrap();

        // Length caps: oversized poc/payload/note/param -> 400 on both POST and PATCH.
        let big_poc = "A".repeat(MAX_POC_BYTES + 1);
        let (st, _, body) = send(
            &app,
            json_req("POST", "/api/vulns", json!({"traffic_id": t_b2, "category": "xss", "verdict": "suspected", "poc": big_poc})),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");
        assert!(body.contains("poc"), "{body}");
        let (st, _, body) = send(
            &app,
            json_req(
                "POST",
                "/api/vulns",
                json!({"url": "https://b.test/x", "category": "xss", "verdict": "suspected", "payload": "B".repeat(MAX_PAYLOAD_BYTES + 1)}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");
        let big_note = "N".repeat(MAX_NOTE_BYTES + 1);
        let (st, _, body) = send(
            &app,
            json_req("PATCH", &format!("/api/vulns/{id}"), json!({"note": big_note})),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");

        // Scoped PATCH: record belongs to project B; a caller with project B scope cannot move
        // it to the default project or clear the project.
        let (st, _, body) = send(
            &app,
            json_req(
                "PATCH",
                &format!("/api/vulns/{id}?project_id={}", project_b.id),
                json!({"project_id": default_project}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
        assert!(body.contains("project_scope_violation"), "{body}");
        let (st, _, body) = send(
            &app,
            json_req(
                "PATCH",
                &format!("/api/vulns/{id}?project_id={}", project_b.id),
                json!({"project_id": null}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
        // A caller scoped to another project cannot even touch the record.
        let (st, _, body) = send(
            &app,
            json_req(
                "PATCH",
                &format!("/api/vulns/{id}?project_id={default_project}"),
                json!({"verdict": "not_vulnerable"}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
        // Unscoped local admin PATCH still works.
        let (st, _, body) = send(
            &app,
            json_req("PATCH", &format!("/api/vulns/{id}"), json!({"verdict": "confirmed"})),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{body}");

        // DELETE collection scoped by project removes only that project's records.
        let (st, _, body) = send(&app, delete(&format!("/api/vulns?project_id={}", project_b.id))).await;
        assert_eq!(st, StatusCode::OK, "{body}");
        assert_eq!(body_json(&body)["deleted"], 1);
        // Unknown project / invalid session -> 400; session-scoped delete works.
        let (st, _, _) = send(&app, delete("/api/vulns?project_id=nope")).await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        let (st, _, _) = send(&app, delete("/api/vulns?session_id=../bad")).await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn patch_category_conflict_manual_lock_and_unassigned_filter() {
        let dir = TempDir::new("vuln-api-patch-guards");
        let state = make_state(&dir);
        let default_project = state.projects.default_project_id().unwrap();
        let t1 = feed_traffic(&state.traffic, "k1", "POST", "https://alpha.test/login", "sess-1", "main");
        let app = router(state.clone());

        // Two categories on the same traffic entry.
        let (st, _, body) = send(
            &app,
            json_req("POST", "/api/vulns", json!({"traffic_id": t1, "category": "sqli", "verdict": "confirmed"})),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{body}");
        let sqli_id = body_json(&body)["item"]["id"].as_u64().unwrap();
        let (st, _, body) = send(
            &app,
            json_req("POST", "/api/vulns", json!({"traffic_id": t1, "category": "xss", "verdict": "suspected"})),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{body}");
        let xss_id = body_json(&body)["item"]["id"].as_u64().unwrap();

        // PATCH category that would collide with the existing (t1, xss) record -> 409.
        let (st, _, body) = send(
            &app,
            json_req("PATCH", &format!("/api/vulns/{sqli_id}"), json!({"category": "xss"})),
        )
        .await;
        assert_eq!(st, StatusCode::CONFLICT, "{body}");
        let err = body_json(&body);
        assert_eq!(err["code"], "category_conflict");
        assert!(err["error"].as_str().unwrap().contains(&format!("id {xss_id}")), "{err}");
        let (_, _, body) = send(&app, get(&format!("/api/vulns/{sqli_id}"))).await;
        assert_eq!(body_json(&body)["category"], "sqli");
        let (_, _, body) = send(&app, get("/api/vulns")).await;
        assert_eq!(body_json(&body)["total"], 2, "conflict left no duplicate record");

        // A free category still works for captured-traffic records.
        let (st, _, body) = send(
            &app,
            json_req("PATCH", &format!("/api/vulns/{sqli_id}"), json!({"category": "ssrf"})),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{body}");
        assert_eq!(body_json(&body)["category"], "ssrf");

        // Manual (URL mode) record: category change is locked, other edits remain allowed.
        let (st, _, body) = send(
            &app,
            json_req(
                "POST",
                "/api/vulns",
                json!({"url": "https://manual.test/api/item?id=1", "category": "sqli", "verdict": "suspected", "param": "id"}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{body}");
        let manual_id = body_json(&body)["item"]["id"].as_u64().unwrap();
        let (st, _, body) = send(
            &app,
            json_req("PATCH", &format!("/api/vulns/{manual_id}"), json!({"category": "xss"})),
        )
        .await;
        assert_eq!(st, StatusCode::CONFLICT, "{body}");
        assert_eq!(body_json(&body)["code"], "manual_category_locked");
        let (_, _, body) = send(&app, get(&format!("/api/vulns/{manual_id}"))).await;
        assert_eq!(body_json(&body)["category"], "sqli");
        let (st, _, body) = send(
            &app,
            json_req("PATCH", &format!("/api/vulns/{manual_id}"), json!({"verdict": "confirmed"})),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{body}");
        assert_eq!(body_json(&body)["verdict"], "confirmed");

        // Invalid session_id format rejected on create.
        let (st, _, body) = send(
            &app,
            json_req(
                "POST",
                "/api/vulns",
                json!({"url": "https://manual.test/bad-session", "category": "xss", "verdict": "suspected", "session_id": "../escape"}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");
        assert!(body_json(&body)["error"].as_str().unwrap().contains("session_id"));

        // Create another manual record, then detach it from its project -> unassigned bucket.
        let (st, _, body) = send(
            &app,
            json_req(
                "POST",
                "/api/vulns",
                json!({"url": "https://manual.test/unassigned", "category": "xss", "verdict": "suspected"}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{body}");
        let unassigned_id = body_json(&body)["item"]["id"].as_u64().unwrap();
        assert_eq!(body_json(&body)["item"]["project_id"], default_project);
        let (st, _, body) = send(
            &app,
            json_req("PATCH", &format!("/api/vulns/{unassigned_id}"), json!({"project_id": null})),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{body}");
        assert_eq!(body_json(&body)["project_id"], Value::Null);

        // `unassigned=true` selects only records without a project; facets follow the same scope.
        let (st, _, body) = send(&app, get("/api/vulns?unassigned=true")).await;
        assert_eq!(st, StatusCode::OK, "{body}");
        let v = body_json(&body);
        assert_eq!(v["total"], 1);
        assert_eq!(v["items"].as_array().unwrap().len(), 1);
        assert_eq!(v["items"][0]["id"], unassigned_id);
        assert_eq!(v["counts"]["total"], 1);
        assert_eq!(v["counts"]["suspected"], 1);
        assert_eq!(v["counts"]["confirmed"], 0);
        assert_eq!(v["categories"]["xss"], 1);
        assert_eq!(v["categories"]["sqli"], 0);

        // `unassigned=true` takes precedence over project_id (matches usage API).
        let (st, _, body) = send(
            &app,
            get(&format!("/api/vulns?unassigned=true&project_id={default_project}")),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{body}");
        assert_eq!(body_json(&body)["total"], 1);
        assert_eq!(body_json(&body)["items"][0]["id"], unassigned_id);

        // Explicit false / all projects keeps every record.
        let (_, _, body) = send(&app, get("/api/vulns?unassigned=false")).await;
        assert_eq!(body_json(&body)["total"], 4);
        let (_, _, body) = send(&app, get("/api/vulns?unassigned=1")).await;
        assert_eq!(body_json(&body)["total"], 1);
        let (_, _, body) = send(&app, get(&format!("/api/vulns?project_id={default_project}"))).await;
        assert_eq!(body_json(&body)["total"], 3, "assigned records only");

        // Invalid boolean -> 400.
        let (st, _, body) = send(&app, get("/api/vulns?unassigned=maybe")).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");
        assert!(body_json(&body)["error"].as_str().unwrap().contains("unassigned"));
    }

    #[tokio::test]
    async fn stream_sends_hello_then_mutation_events() {
        let dir = TempDir::new("vuln-api-sse");
        let state = make_state(&dir);
        let t1 = feed_traffic(&state.traffic, "k1", "GET", "https://alpha.test/a", "sess-1", "main");
        let app = router(state.clone());

        let response = app.clone().oneshot(get("/api/vulns/stream")).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let ct = response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        assert!(ct.starts_with("text/event-stream"), "{ct}");
        let mut body = response.into_body();

        async fn next_data_frame(body: &mut Body) -> (String, Value) {
            let mut raw = String::new();
            loop {
                let frame = tokio::time::timeout(Duration::from_secs(5), body.frame())
                    .await
                    .expect("timed out waiting for SSE frame")
                    .expect("stream ended unexpectedly")
                    .expect("body error");
                let data = frame.into_data().map(|d| d.to_vec()).unwrap_or_default();
                raw.push_str(&String::from_utf8_lossy(&data));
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

        let (raw_hello, hello) = next_data_frame(&mut body).await;
        assert!(raw_hello.starts_with("data:"), "{raw_hello}");
        assert!(!raw_hello.contains("event:"), "unnamed data event: {raw_hello}");
        assert_eq!(hello["type"], "vulns");
        assert_eq!(hello["action"], "hello");
        assert_eq!(hello["counts"]["total"], 0);

        // Create -> new.
        let (st, _, b) = send(
            &app,
            json_req("POST", "/api/vulns", json!({"traffic_id": t1, "category": "sqli", "verdict": "suspected"})),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{b}");
        let (_, ev) = next_data_frame(&mut body).await;
        assert_eq!(ev["type"], "vulns");
        assert_eq!(ev["action"], "new");
        assert_eq!(ev["item"]["id"], 1);
        assert_eq!(ev["item"]["category"], "sqli");

        // PATCH -> update.
        let (st, _, b) = send(
            &app,
            json_req("PATCH", "/api/vulns/1", json!({"verdict": "confirmed"})),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{b}");
        let (_, ev) = next_data_frame(&mut body).await;
        assert_eq!(ev["action"], "update");
        assert_eq!(ev["item"]["verdict"], "confirmed");

        // DELETE -> delete with id.
        let (st, _, _) = send(&app, delete("/api/vulns/1")).await;
        assert_eq!(st, StatusCode::OK);
        let (_, ev) = next_data_frame(&mut body).await;
        assert_eq!(ev["action"], "delete");
        assert_eq!(ev["id"], 1);
        assert!(ev.get("item").is_none());

        // Clear collection (explicit `all=true` confirmation) -> clear.
        let (st, _, _) = send(&app, delete("/api/vulns?all=true")).await;
        assert_eq!(st, StatusCode::OK);
        let (_, ev) = next_data_frame(&mut body).await;
        assert_eq!(ev["action"], "clear");
        assert!(ev.get("item").is_none() && ev.get("id").is_none());
    }

    #[tokio::test]
    async fn stream_lagged_sends_reset_snapshot() {
        let dir = TempDir::new("vuln-api-sse-lag");
        let state = make_state(&dir);
        let app = router(state.clone());
        let response = app.clone().oneshot(get("/api/vulns/stream")).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let mut body = response.into_body();

        async fn next_data_frame(body: &mut Body) -> Value {
            let mut raw = String::new();
            loop {
                let frame = tokio::time::timeout(Duration::from_secs(5), body.frame())
                    .await
                    .expect("timed out waiting for SSE frame")
                    .expect("stream ended unexpectedly")
                    .expect("body error");
                let data = frame.into_data().map(|d| d.to_vec()).unwrap_or_default();
                raw.push_str(&String::from_utf8_lossy(&data));
                if let Some(pos) = raw.find("\n\n") {
                    let chunk = raw[..pos].to_string();
                    let data_lines: Vec<&str> = chunk
                        .lines()
                        .filter_map(|l| l.strip_prefix("data:").map(str::trim_start))
                        .collect();
                    if !data_lines.is_empty() {
                        let payload = data_lines.join("\n");
                        return serde_json::from_str(&payload).unwrap();
                    }
                    raw.clear();
                }
            }
        }

        let hello = next_data_frame(&mut body).await;
        assert_eq!(hello["action"], "hello");

        // Overflow the broadcast ring before reading any further frame: the stream task is not
        // polled during this synchronous loop, so the next `recv` returns `Lagged`.
        let store = state.browser_pool.vuln_store();
        let total = (crate::vulns::VULN_EVENT_CHANNEL_CAP + 44) as u64;
        for i in 0..total {
            let new = NewVuln {
                traffic_id: 1_000_000 + i,
                category: "sqli".into(),
                verdict: "suspected".into(),
                author: Some("main".into()),
                ..Default::default()
            };
            store.add_or_update(new, TrafficSnapshot::default()).unwrap();
        }

        // First frame after the lag is the reset signal (`clear`), followed by `update` frames
        // rebuilding the full snapshot using only actions the frontend already handles.
        let reset = next_data_frame(&mut body).await;
        assert_eq!(reset["type"], "vulns");
        assert_eq!(reset["action"], "clear", "{reset}");
        assert!(reset.get("item").is_none());
        assert_eq!(reset["counts"]["total"], total, "{reset}");
        let update = next_data_frame(&mut body).await;
        assert_eq!(update["type"], "vulns");
        assert_eq!(update["action"], "update", "{update}");
        assert!(update["item"]["id"].is_number(), "{update}");
        assert_eq!(update["item"]["category"], "sqli");
    }

    #[tokio::test]
    async fn backfill_poc_endpoint_fills_legacy_records_once() {
        let dir = TempDir::new("vuln-api-backfill-poc");
        let state = make_state(&dir);
        let t1 = feed_traffic(&state.traffic, "b1", "POST", "https://alpha.test/login", "sess-b", "main");
        let snapshot = TrafficSnapshot::from_detail(&state.traffic.get(t1).unwrap());
        let t2 = feed_traffic(&state.traffic, "b2", "GET", "https://alpha.test/item?id=2", "sess-b", "main");
        let t3 = feed_traffic(&state.traffic, "b3", "GET", "https://alpha.test/custom", "sess-b", "main");
        let t4 = feed_traffic(&state.traffic, "b4", "POST", "https://alpha.test/upload", "sess-b", "main");
        let store = state.browser_pool.vuln_store();
        // Legacy record linked to captured traffic, stored without a PoC.
        store
            .add_or_update(
                NewVuln {
                    traffic_id: t1,
                    category: "sqli".into(),
                    verdict: "confirmed".into(),
                    author: Some("main".into()),
                    ..Default::default()
                },
                snapshot.clone(),
            )
            .unwrap();
        // Legacy record with an auto-generated minimal curl PoC and captured traffic: upgraded
        // in place to the raw HTTP request packet.
        store
            .add_or_update(
                NewVuln {
                    traffic_id: t2,
                    category: "sqli".into(),
                    verdict: "confirmed".into(),
                    poc: Some("# 手动记录：旧 curl\ncurl -i -sS -X GET 'https://alpha.test/item?id=2'".into()),
                    author: Some("main".into()),
                    ..Default::default()
                },
                snapshot.clone(),
            )
            .unwrap();
        // Hand-written PoC on a traffic-backed record is preserved verbatim.
        let custom_poc = "#!/bin/sh\necho custom-exploit";
        store
            .add_or_update(
                NewVuln {
                    traffic_id: t3,
                    category: "xss".into(),
                    verdict: "confirmed".into(),
                    poc: Some(custom_poc.into()),
                    author: Some("main".into()),
                    ..Default::default()
                },
                snapshot.clone(),
            )
            .unwrap();
        // Hand-written curl with -H/--data on a traffic-backed record is preserved (not auto).
        let handwritten_curl =
            "curl -X POST 'https://alpha.test/upload' -H 'X-Token: abc' --data-raw 'file=1'";
        store
            .add_or_update(
                NewVuln {
                    traffic_id: t4,
                    category: "upload".into(),
                    verdict: "confirmed".into(),
                    poc: Some(handwritten_curl.into()),
                    author: Some("main".into()),
                    ..Default::default()
                },
                snapshot,
            )
            .unwrap();
        // Hand-written curl on a manual (no-traffic) record is preserved.
        let manual_curl_tid = manual_traffic_id("POST", "https://manual.test/handwritten", "sqli", None);
        store
            .add_or_update(
                NewVuln {
                    traffic_id: manual_curl_tid,
                    category: "sqli".into(),
                    verdict: "confirmed".into(),
                    poc: Some(handwritten_curl.into()),
                    url: Some("https://manual.test/handwritten".into()),
                    method: Some("POST".into()),
                    path: Some("/handwritten".into()),
                    author: Some("manual".into()),
                    ..Default::default()
                },
                TrafficSnapshot::default(),
            )
            .unwrap();
        // Hand-written HTTP packet with extra headers/body on a manual record is preserved.
        let handwritten_http = "POST /handwritten-http HTTP/1.1\r\nHost: manual.test\r\nX-Extra: 1\r\nContent-Length: 5\r\n\r\nhello";
        let manual_http_tid = manual_traffic_id("POST", "https://manual.test/handwritten-http", "xss", None);
        store
            .add_or_update(
                NewVuln {
                    traffic_id: manual_http_tid,
                    category: "xss".into(),
                    verdict: "suspected".into(),
                    poc: Some(handwritten_http.into()),
                    url: Some("https://manual.test/handwritten-http".into()),
                    method: Some("POST".into()),
                    path: Some("/handwritten-http".into()),
                    author: Some("manual".into()),
                    ..Default::default()
                },
                TrafficSnapshot::default(),
            )
            .unwrap();
        // Legacy manual record with url but no PoC.
        let manual_tid = manual_traffic_id("GET", "https://legacy.test/x?id=1", "xss", None);
        store
            .add_or_update(
                NewVuln {
                    traffic_id: manual_tid,
                    category: "xss".into(),
                    verdict: "suspected".into(),
                    url: Some("https://legacy.test/x?id=1".into()),
                    method: Some("GET".into()),
                    path: Some("/x".into()),
                    author: Some("manual".into()),
                    ..Default::default()
                },
                TrafficSnapshot::default(),
            )
            .unwrap();
        // Neither captured traffic nor url -> skipped.
        store
            .add_or_update(
                NewVuln {
                    traffic_id: 987_654,
                    category: "other".into(),
                    verdict: "suspected".into(),
                    author: Some("main".into()),
                    ..Default::default()
                },
                TrafficSnapshot::default(),
            )
            .unwrap();

        let app = router(state.clone());
        let (st, _, body) = send(&app, json_req("POST", "/api/vulns/backfill-poc", json!({}))).await;
        assert_eq!(st, StatusCode::OK, "{body}");
        let v = body_json(&body);
        assert_eq!(v["ok"], true);
        assert_eq!(v["updated"], 3);
        assert_eq!(v["from_traffic"], 2);
        assert_eq!(v["minimal"], 1);
        assert_eq!(v["skipped"], 5);

        let items = store.list(&VulnFilter::default()).0;
        let captured = items.iter().find(|r| r.traffic_id == t1).unwrap();
        let poc = captured.poc.as_deref().expect("captured PoC");
        assert!(poc.starts_with("POST /login HTTP/1.1\r\n"), "{poc:?}");
        assert!(poc.contains("\r\nHost: alpha.test\r\n"), "{poc:?}");
        assert!(poc.contains("\r\nX-Test: 1\r\n"), "{poc:?}");
        assert!(poc.ends_with("\r\n\r\n"), "{poc:?}");
        let upgraded = items.iter().find(|r| r.traffic_id == t2).unwrap();
        let upgraded_poc = upgraded.poc.as_deref().expect("upgraded PoC");
        assert!(upgraded_poc.starts_with("GET /item?id=2 HTTP/1.1\r\n"), "{upgraded_poc:?}");
        assert!(upgraded_poc.contains("\r\nHost: alpha.test\r\n"), "{upgraded_poc:?}");
        assert_eq!(items.iter().find(|r| r.traffic_id == t3).unwrap().poc.as_deref(), Some(custom_poc));
        assert_eq!(
            items.iter().find(|r| r.traffic_id == t4).unwrap().poc.as_deref(),
            Some(handwritten_curl),
            "hand-written curl on traffic record must be preserved"
        );
        assert_eq!(
            items.iter().find(|r| r.traffic_id == manual_curl_tid).unwrap().poc.as_deref(),
            Some(handwritten_curl),
            "hand-written curl on manual record must be preserved"
        );
        assert_eq!(
            items.iter().find(|r| r.traffic_id == manual_http_tid).unwrap().poc.as_deref(),
            Some(handwritten_http),
            "hand-written HTTP packet must be preserved"
        );
        let manual = items.iter().find(|r| r.traffic_id == manual_tid).unwrap();
        let manual_poc = manual.poc.as_deref().expect("minimal PoC");
        assert_eq!(
            manual_poc,
            "GET /x?id=1 HTTP/1.1\r\nHost: legacy.test\r\n\r\n",
            "{manual_poc:?}"
        );
        let skipped = items.iter().find(|r| r.traffic_id == 987_654).unwrap();
        assert_eq!(skipped.poc, None);

        // Idempotent: a second run fills nothing.
        let (st, _, body) = send(&app, json_req("POST", "/api/vulns/backfill-poc", json!({}))).await;
        assert_eq!(st, StatusCode::OK, "{body}");
        assert_eq!(body_json(&body)["updated"], 0);
    }

    #[tokio::test]
    async fn backfill_never_overwrites_minimal_packet_for_a_different_request() {
        let dir = TempDir::new("vuln-api-backfill-context");
        let state = make_state(&dir);
        let t1 = feed_traffic(&state.traffic, "c1", "POST", "https://alpha.test/login", "sess-c", "main");
        let t2 = feed_traffic(&state.traffic, "c2", "GET", "https://alpha.test/item?id=2", "sess-c", "main");
        let snapshot = TrafficSnapshot::from_detail(&state.traffic.get(t1).unwrap());
        let store = state.browser_pool.vuln_store();
        // Minimal packet that matches the *shape* but belongs to another request.
        let foreign = "GET /other HTTP/1.1\r\nHost: alpha.test\r\n\r\n";
        store
            .add_or_update(
                NewVuln {
                    traffic_id: t1,
                    category: "sqli".into(),
                    verdict: "confirmed".into(),
                    poc: Some(foreign.into()),
                    author: Some("main".into()),
                    ..Default::default()
                },
                snapshot.clone(),
            )
            .unwrap();
        // Minimal packet that genuinely matches record t2 (auto-generated form).
        let matching = "GET /item?id=2 HTTP/1.1\r\nHost: alpha.test\r\n\r\n";
        store
            .add_or_update(
                NewVuln {
                    traffic_id: t2,
                    category: "xss".into(),
                    verdict: "suspected".into(),
                    poc: Some(matching.into()),
                    author: Some("main".into()),
                    ..Default::default()
                },
                snapshot,
            )
            .unwrap();
        let app = router(state.clone());
        let (st, _, body) = send(&app, json_req("POST", "/api/vulns/backfill-poc", json!({}))).await;
        assert_eq!(st, StatusCode::OK, "{body}");
        let v = body_json(&body);
        assert_eq!(v["updated"], 1, "{v}");
        let records = store.list(&VulnFilter::default()).0;
        let r1 = records.iter().find(|r| r.traffic_id == t1).unwrap();
        assert_eq!(r1.poc.as_deref(), Some(foreign), "hand-written/foreign packet preserved");
        let r2 = records.iter().find(|r| r.traffic_id == t2).unwrap();
        let updated_poc = r2.poc.as_deref().unwrap();
        assert!(updated_poc.contains("\r\nX-Test: 1\r\n"), "matching minimal packet upgraded: {updated_poc:?}");
    }
}
