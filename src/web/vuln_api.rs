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
//!   Accepts the ownership filters `?project_id=&session_id=&unassigned=` (same semantics as
//!   `GET /api/vulns`; invalid `unassigned` -> 400). Live events, the `hello` counts and the
//!   resync snapshot after a broadcast lag are all filtered server-side, so a subscriber never
//!   receives records (urls, params, PoCs, notes) of another project. A `clear` event is always
//!   forwarded because it cannot be attributed to a scope. On lag the stream emits `clear` and
//!   then one `update` per matching record; stale buffered events are discarded first and the
//!   broadcast receiver keeps being drained while the snapshot is sent, so a slow client can
//!   no longer make the forwarder lag again and re-send the snapshot in a loop.
//! * `GET /api/vulns/{id}` — record or 404; non-numeric id -> 400. Optional `?project_id=` /
//!   `?session_id=` scope: when given, the record must belong to it, otherwise 404 (same
//!   "not found" answer as `/api/sitemap/detail`, so another scope's record is indistinguishable
//!   from a missing one).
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
//!   **Requires an explicit scope**: `?project_id=...` and/or `?session_id=...` must be given
//!   (otherwise 400) and the record must belong to it (otherwise 404 `vuln record not found`).
//! * `DELETE /api/vulns/{id}` — `{"ok":true,"deleted":bool}`. Same mandatory scope rule as
//!   `PATCH`: missing `project_id`/`session_id` -> 400, record outside the scope -> 404.
//! * `DELETE /api/vulns` — requires an explicit scope: `?project_id=...` and/or `?session_id=...`
//!   deletes matching records, or `?all=true` clears the whole library; a bare DELETE -> 400.
//!   Returns `{"ok":true,"deleted":N}`.
//! * Text fields (`poc`/`payload`/`note`/`param`) are length-capped (P2-17).

use super::WebState;
use crate::vulns::{
    NewVuln, TrafficSnapshot, VulnFilter, VulnPatch, VulnStreamEvent, VulnUpdateError,
    validate_category, validate_confidence, validate_verdict,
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
    let (project_id, session_id) = match super::api::validate_scope_filter(
        &state,
        clean_str(&query, "project_id").as_deref(),
        clean_str(&query, "session_id").as_deref(),
    ) {
        Ok(values) => values,
        Err(response) => return response,
    };
    let filter = VulnFilter {
        session_id,
        project_id,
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

/// Ownership scope named by the request (`?project_id=` / `?session_id=` / `?unassigned=`).
/// `unassigned = true` selects records without a project and takes precedence over
/// `project_id`, mirroring `VulnFilter` and `GET /api/vulns`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct VulnScope {
    project_id: Option<String>,
    session_id: Option<String>,
    unassigned: bool,
}

impl VulnScope {
    /// Parse the ownership query params. Unknown values for `unassigned` -> `Err`.
    fn from_query(query: &HashMap<String, String>) -> Result<Self, String> {
        let mut scope = Self {
            project_id: clean_str(query, "project_id"),
            session_id: clean_str(query, "session_id"),
            unassigned: parse_query_bool(query, "unassigned")?,
        };
        if scope.unassigned {
            scope.project_id = None;
        }
        Ok(scope)
    }

    fn is_empty(&self) -> bool {
        self.project_id.is_none() && self.session_id.is_none() && !self.unassigned
    }

    /// Whether `record` belongs to this scope. An empty scope matches everything.
    fn matches(&self, record: &crate::vulns::VulnRecord) -> bool {
        if self.unassigned {
            if record.project_id.is_some() {
                return false;
            }
        } else if let Some(pid) = self.project_id.as_deref()
            && record.project_id.as_deref() != Some(pid)
        {
            return false;
        }
        if let Some(sid) = self.session_id.as_deref()
            && record.session_id.as_deref() != Some(sid)
        {
            return false;
        }
        true
    }

    /// The list filter equivalent of this scope (no category/verdict/pagination constraints).
    fn list_filter(&self) -> VulnFilter {
        VulnFilter {
            session_id: self.session_id.clone(),
            project_id: self.project_id.clone(),
            unassigned: self.unassigned,
            ..VulnFilter::default()
        }
    }
}

/// Load `id` and make sure it belongs to `scope` when one was named. `None` covers both
/// "no such record" and "record exists but belongs to another scope": both are reported as 404 so
/// the endpoint does not reveal whether an id outside the caller's scope exists.
fn get_vuln_in_scope(
    store: &crate::vulns::VulnStore,
    id: u64,
    scope: &VulnScope,
) -> Option<crate::vulns::VulnRecord> {
    let record = store.get(id)?;
    if !scope.is_empty() && !scope.matches(&record) {
        return None;
    }
    Some(record)
}

const VULN_NOT_FOUND: &str = "vuln record not found";

/// Error for `PATCH`/`DELETE /api/vulns/{id}` without any ownership scope. These routes mutate a
/// record addressed only by a small sequential integer, so the caller must name the project or
/// session it expects the record to belong to (AGENTS.md hard constraint 6).
const VULN_SCOPE_REQUIRED: &str = "refusing to modify a vulnerability record without an ownership scope: pass `project_id` and/or `session_id` (the record must belong to it)";

async fn get_vuln(
    State(state): State<Arc<WebState>>,
    Path(raw_id): Path<String>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let id = match parse_path_id(&raw_id) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let scope = match VulnScope::from_query(&query) {
        Ok(scope) => scope,
        Err(e) => return json_error(StatusCode::BAD_REQUEST, e),
    };
    match get_vuln_in_scope(state.browser_pool.vuln_store().as_ref(), id, &scope) {
        Some(record) => Json(record).into_response(),
        None => json_error(StatusCode::NOT_FOUND, VULN_NOT_FOUND),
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
                let traffic_id = 0; // replaced below once effective project_id is resolved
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
    // A request session explicitly supplied by the caller is recorded under another project:
    // reject attaching it to a finding in a different project (that would leak the record to
    // the other session's scoped queries). The traffic entry's own session/project pair stays
    // as recorded; only the caller-supplied `session_id` is checked.
    if let (Some(session_id), Some(project_id)) = (
        new.session_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty()),
        explicit_project
            .as_deref()
            .or_else(|| snapshot.project_id.as_deref().map(str::trim).filter(|p| !p.is_empty())),
    ) {
        let owner = crate::session_meta::load(&state.session_dir, session_id)
            .and_then(|meta| meta.project_id)
            .map(|p| p.trim().to_string())
            .filter(|p| !p.is_empty());
        if let Some(owner) = owner
            && owner != project_id
        {
            return json_error(
                StatusCode::FORBIDDEN,
                format!(
                    "session_id `{session_id}` belongs to project `{owner}`, not `{project_id}`"
                ),
            );
        }
    }
    new.project_id = explicit_project
        .or_else(|| snapshot.project_id.clone())
        .or_else(|| {
            session_for_project
                .as_deref()
                .and_then(|session_id| state.projects.project_for_session(&state.session_dir, session_id))
        })
        .or_else(|| state.projects.default_project_id());
    if traffic_id_opt.is_none() {
        let method = new.method.clone().unwrap_or_else(|| "GET".to_string());
        let url = new.url.clone().unwrap_or_default();
        new.traffic_id = crate::vulns::manual_traffic_id_for_project(
            new.project_id.as_deref(),
            &method,
            &url,
            &new.category,
            new.param.as_deref(),
        );
    }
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
        Ok(patch)
    })();
    let patch = match parsed {
        Ok(p) => p,
        Err(e) => return json_error(StatusCode::BAD_REQUEST, e),
    };
    // Mandatory ownership scope (AGENTS.md hard constraint 6): the caller must name the
    // project/session the record belongs to and the record must match it. A record outside the
    // scope answers 404 exactly like a missing one (same as `/api/sitemap/detail`).
    // `project_id` itself is immutable after creation (BUG-41): moving or clearing it is
    // rejected with 409 `project_id_immutable`.
    let scope = match VulnScope::from_query(&query) {
        Ok(scope) => scope,
        Err(e) => return json_error(StatusCode::BAD_REQUEST, e),
    };
    if scope.is_empty() {
        return json_error(StatusCode::BAD_REQUEST, VULN_SCOPE_REQUIRED);
    }
    let store = state.browser_pool.vuln_store();
    if get_vuln_in_scope(store.as_ref(), id, &scope).is_none() {
        return json_error(StatusCode::NOT_FOUND, VULN_NOT_FOUND);
    }
    if obj.contains_key("project_id") {
        return json_error_code(
            StatusCode::CONFLICT,
            "project_id_immutable",
            "project_id is immutable after creation and cannot be changed or cleared; delete and re-create the record under the target project instead",
        );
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
            VulnUpdateError::ProjectIdImmutable => json_error_code(
                StatusCode::CONFLICT,
                err.code().unwrap_or("project_id_immutable"),
                err.to_string(),
            ),
        },
    }
}

async fn delete_vuln(
    State(state): State<Arc<WebState>>,
    Path(raw_id): Path<String>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let id = match parse_path_id(&raw_id) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    // Mandatory ownership scope, same rule as `PATCH /api/vulns/{id}`.
    let scope = match VulnScope::from_query(&query) {
        Ok(scope) => scope,
        Err(e) => return json_error(StatusCode::BAD_REQUEST, e),
    };
    if scope.is_empty() {
        return json_error(StatusCode::BAD_REQUEST, VULN_SCOPE_REQUIRED);
    }
    let store = state.browser_pool.vuln_store();
    if get_vuln_in_scope(store.as_ref(), id, &scope).is_none() {
        return json_error(StatusCode::NOT_FOUND, VULN_NOT_FOUND);
    }
    let deleted = store.delete(id);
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
    let project_id = clean_str(&query, "project_id");
    let session_id = clean_str(&query, "session_id");
    // `all` must stand alone: combining it with a scope silently ignored the scope and wiped
    // every project's vulnerability records.
    if all && (project_id.is_some() || session_id.is_some()) {
        return json_error(
            StatusCode::BAD_REQUEST,
            "`all=true` cannot be combined with `project_id` or `session_id`; pass `all=true` alone for a full clear or use a scoped filter without `all`",
        );
    }
    if !all && project_id.is_none() && session_id.is_none() {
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
    if let (Some(pid), Some(sid)) = (project_id.as_deref(), session_id.as_deref()) {
        let owner = state
            .projects
            .project_for_session(&state.session_dir, sid);
        match owner.as_deref() {
            Some(sp) if sp == pid => {}
            Some(sp) => {
                return json_error(
                    StatusCode::FORBIDDEN,
                    format!("session_id `{sid}` belongs to project `{sp}`, not `{pid}`"),
                );
            }
            None => {
                return json_error(
                    StatusCode::FORBIDDEN,
                    format!("session_id `{sid}` does not belong to project `{pid}`"),
                );
            }
        }
    }
    let deleted = if all {
        store.clear()
    } else {
        store.remove_matching(project_id.as_deref(), session_id.as_deref())
    };
    Json(json!({ "ok": true, "deleted": deleted })).into_response()
}

/// Backfill/upgrade reproducible PoCs on existing records. Records with a linked captured
/// traffic entry get a raw HTTP/1.1 request packet (pasteable into Burp Repeater / Yakit)
/// when the request can be represented as text, otherwise a curl command. Previously
/// auto-generated PoCs (minimal curl / captured curl / raw HTTP packet) are upgraded in place;
/// hand-written PoCs are kept. Records without traffic detail keep their existing PoC, or get
/// a minimal HTTP request packet when empty or still a legacy minimal curl and a `url` is
/// known. Idempotent: a second call updates nothing.
async fn backfill_vuln_pocs(
    State(state): State<Arc<WebState>>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let (project_id, session_id) = match super::api::validate_scope_filter(
        &state,
        clean_str(&query, "project_id").as_deref(),
        clean_str(&query, "session_id").as_deref(),
    ) {
        Ok(values) => values,
        Err(response) => return response,
    };
    let unassigned = match parse_query_bool(&query, "unassigned") {
        Ok(v) => v,
        Err(e) => return json_error(StatusCode::BAD_REQUEST, e),
    };
    if project_id.is_none() && session_id.is_none() && !unassigned {
        return json_error(
            StatusCode::BAD_REQUEST,
            "refusing to backfill vulnerability PoCs without an ownership scope: pass `project_id` and/or `session_id`",
        );
    }
    let scope = VulnScope {
        project_id: if unassigned { None } else { project_id },
        session_id,
        unassigned,
    };
    register_state_secrets(&state);
    let store = state.browser_pool.vuln_store();
    let traffic = Arc::clone(&state.traffic);
    let mut from_traffic = 0usize;
    let mut minimal = 0usize;
    let mut skipped = 0usize;
    let updated = store.refresh_poc(|record| {
        // Only records inside the requested ownership scope are touched.
        if !scope.matches(record) {
            return None;
        }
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

async fn vuln_stream(
    State(state): State<Arc<WebState>>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let scope = match VulnScope::from_query(&query) {
        Ok(scope) => scope,
        Err(e) => return json_error(StatusCode::BAD_REQUEST, e),
    };
    let store = state.browser_pool.vuln_store();
    let rx = store.subscribe();
    // `hello` counts follow the requested scope, like the list endpoint the page loads next.
    let hello = VulnStreamEvent {
        event_type: "vulns".to_string(),
        action: "hello".to_string(),
        item: None,
        id: None,
        counts: Some(store.counts(&scope.list_filter())),
    };
    let (out_tx, out_rx) = tokio::sync::mpsc::channel::<Result<Event, Infallible>>(256);
    tokio::spawn(forward_vuln_events(store, rx, out_tx, hello, scope));
    Sse::new(ReceiverStream::new(out_rx))
        .keep_alive(KeepAlive::default())
        .into_response()
}

/// Send one vuln event as an SSE frame. Returns `false` once the client disconnected.
async fn send_vuln_frame(
    out_tx: &tokio::sync::mpsc::Sender<Result<Event, Infallible>>,
    ev: VulnStreamEvent,
) -> bool {
    if out_tx.is_closed() {
        return false;
    }
    let Ok(text) = serde_json::to_string(&ev) else {
        return true;
    };
    let frame = Ok(Event::default().data(text));
    match out_tx.try_send(frame) {
        Ok(()) => true,
        Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => false,
        Err(tokio::sync::mpsc::error::TrySendError::Full(frame)) => {
            tokio::select! {
                biased;
                _ = out_tx.closed() => false,
                permit = out_tx.reserve() => match permit {
                    Ok(permit) => {
                        permit.send(frame);
                        true
                    }
                    Err(_) => false,
                },
            }
        }
    }
}

/// Whether a live broadcast event is visible to `scope`. Only `new`/`update` frames embed a
/// record (url, params, PoC, note); `delete` carries just the id and `clear` nothing at all,
/// so those two are forwarded unconditionally: removing an id the client does not hold is a
/// no-op on its side and no record content is disclosed.
fn vuln_event_in_scope(ev: &VulnStreamEvent, scope: &VulnScope) -> bool {
    match (ev.action.as_str(), &ev.item) {
        ("new" | "update", Some(record)) => scope.matches(record),
        _ => true,
    }
}

/// Forward vuln broadcast events to one SSE subscriber, applying `scope` server-side.
///
/// * exits promptly when the client disconnects (`out_tx.is_closed()`), even while idle;
/// * forwards only `new`/`update` frames whose record belongs to `scope`;
/// * on `RecvError::Lagged` it first discards every event still buffered from before the gap
///   (the snapshot already reflects them) and then emits `clear` followed by one `update` per
///   matching record. While the snapshot is being sent the broadcast receiver is drained in
///   parallel, so a slow client cannot make the forwarder fall behind and lag again mid-snapshot
///   (that used to re-send the whole library in a loop). The bounded `out_tx` applies
///   backpressure instead of blocking the runtime.
async fn forward_vuln_events(
    store: Arc<crate::vulns::VulnStore>,
    mut rx: broadcast::Receiver<VulnStreamEvent>,
    out_tx: tokio::sync::mpsc::Sender<Result<Event, Infallible>>,
    hello: VulnStreamEvent,
    scope: VulnScope,
) {
    if !send_vuln_frame(&out_tx, hello).await {
        return;
    }
    loop {
        let received = tokio::select! {
            biased;
            _ = out_tx.closed() => return,
            result = rx.recv() => result,
        };
        match received {
            Ok(ev) => {
                if !vuln_event_in_scope(&ev, &scope) {
                    continue;
                }
                if !send_vuln_frame(&out_tx, ev).await {
                    return;
                }
            }
            Err(broadcast::error::RecvError::Lagged(skipped)) => {
                tracing::warn!(skipped, "vuln stream lagged; sending filtered snapshot reset");
                if !resync_vuln_snapshot(&store, &mut rx, &out_tx, &scope).await {
                    return;
                }
            }
            Err(broadcast::error::RecvError::Closed) => return,
        }
    }
}

/// Reset sequence after a lag: drop stale buffered events, emit `clear`, then one `update` per
/// matching record. The broadcast receiver is drained concurrently so the ring cannot overflow
/// again while the (possibly large) snapshot is being pushed through the bounded outbound
/// channel. Returns `false` when the client disconnected.
async fn resync_vuln_snapshot(
    store: &crate::vulns::VulnStore,
    rx: &mut broadcast::Receiver<VulnStreamEvent>,
    out_tx: &tokio::sync::mpsc::Sender<Result<Event, Infallible>>,
    scope: &VulnScope,
) -> bool {
    // Discard events buffered before the gap: the snapshot below already reflects them, and
    // replaying them after the reset could resurrect deleted rows or regress their state.
    loop {
        match rx.try_recv() {
            Ok(_) | Err(broadcast::error::TryRecvError::Lagged(_)) => continue,
            Err(broadcast::error::TryRecvError::Empty | broadcast::error::TryRecvError::Closed) => {
                break
            }
        }
    }
    let clear = VulnStreamEvent {
        event_type: "vulns".to_string(),
        action: "clear".to_string(),
        item: None,
        id: None,
        counts: Some(store.counts(&scope.list_filter())),
    };
    if !send_vuln_frame_draining(out_tx, clear, rx).await {
        return false;
    }
    let (records, _, _) = store.list(&VulnFilter {
        limit: usize::MAX,
        ..scope.list_filter()
    });
    for record in records {
        let ev = VulnStreamEvent {
            event_type: "vulns".to_string(),
            action: "update".to_string(),
            item: Some(record),
            id: None,
            counts: None,
        };
        if !send_vuln_frame_draining(out_tx, ev, rx).await {
            return false;
        }
    }
    true
}

/// Like [`send_vuln_frame`] but, while waiting for outbound capacity, also consumes broadcast
/// events so the forwarder never lags behind the ring during a snapshot replay.
async fn send_vuln_frame_draining(
    out_tx: &tokio::sync::mpsc::Sender<Result<Event, Infallible>>,
    ev: VulnStreamEvent,
    rx: &mut broadcast::Receiver<VulnStreamEvent>,
) -> bool {
    if out_tx.is_closed() {
        return false;
    }
    let Ok(text) = serde_json::to_string(&ev) else {
        return true;
    };
    let frame = Ok(Event::default().data(text));
    match out_tx.try_send(frame) {
        Ok(()) => true,
        Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => false,
        Err(tokio::sync::mpsc::error::TrySendError::Full(frame)) => {
            // Reserve a permit while draining the ring; dropping the frame is fine because the
            // client is gone.
            let permit = loop {
                tokio::select! {
                    biased;
                    _ = out_tx.closed() => return false,
                    _ = rx.recv() => continue,
                    permit = out_tx.reserve() => match permit {
                        Ok(permit) => break permit,
                        Err(_) => return false,
                    },
                }
            };
            permit.send(frame);
            true
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agents::testing::{ScriptedProvider, TempDir};
    use crate::vulns::manual_traffic_id;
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
            sitemap_persist: false,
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
        assert_eq!(
            tid,
            crate::vulns::manual_traffic_id_for_project(
                Some(default_project.as_str()),
                "GET",
                "https://target.test/api/item?id=1",
                "sqli",
                Some("id"),
            )
        );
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
        // Mutations must name the scope the record actually belongs to (read it back from the
        // response instead of assuming the attribution fallback chain).
        let record_project = created["item"]["project_id"].as_str().unwrap().to_string();
        let owned = format!("?project_id={record_project}");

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
                &format!("/api/vulns/{id}{owned}"),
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
            json_req("PATCH", &format!("/api/vulns/{id}{owned}"), json!({"verdict": "bogus"})),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        assert!(body_json(&body)["error"].is_string());
        let (_, _, body) = send(&app, get(&format!("/api/vulns/{id}"))).await;
        assert_eq!(body_json(&body)["verdict"], "confirmed");

        // PATCH unknown id -> 404; bad id -> 400.
        let (st, _, _) = send(
            &app,
            json_req("PATCH", &format!("/api/vulns/999{owned}"), json!({"verdict": "confirmed"})),
        )
        .await;
        assert_eq!(st, StatusCode::NOT_FOUND);
        let (st, _, _) = send(
            &app,
            json_req("PATCH", "/api/vulns/abc", json!({"verdict": "confirmed"})),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);

        // DELETE individual. A second DELETE of the same (now missing) id answers 404 exactly like
        // a record outside the scope, so the route cannot be used to probe which ids exist.
        let (st, _, body) = send(&app, delete(&format!("/api/vulns/{id}{owned}"))).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(body_json(&body), json!({"ok": true, "deleted": true}));
        let (st, _, body) = send(&app, delete(&format!("/api/vulns/{id}{owned}"))).await;
        assert_eq!(st, StatusCode::NOT_FOUND, "{body}");
        assert_eq!(body_json(&body)["error"], "vuln record not found");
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
            json_req(
                "PATCH",
                &format!("/api/vulns/{id}?project_id={}", project_b.id),
                json!({"note": big_note}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");

        // Scoped PATCH: record belongs to project B; `project_id` is immutable (BUG-41), so
        // moving or clearing it is rejected even inside the matching project scope.
        let (st, _, body) = send(
            &app,
            json_req(
                "PATCH",
                &format!("/api/vulns/{id}?project_id={}", project_b.id),
                json!({"project_id": default_project}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::CONFLICT, "{body}");
        assert_eq!(body_json(&body)["code"], "project_id_immutable");
        let (st, _, body) = send(
            &app,
            json_req(
                "PATCH",
                &format!("/api/vulns/{id}?project_id={}", project_b.id),
                json!({"project_id": null}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::CONFLICT, "{body}");
        assert_eq!(body_json(&body)["code"], "project_id_immutable");
        // A caller scoped to another project cannot even touch the record (404, not 403: the
        // record is indistinguishable from a missing one for that scope).
        let (st, _, body) = send(
            &app,
            json_req(
                "PATCH",
                &format!("/api/vulns/{id}?project_id={default_project}"),
                json!({"verdict": "not_vulnerable"}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::NOT_FOUND, "{body}");
        assert_eq!(body_json(&body)["error"], "vuln record not found");
        // Unscoped PATCH is refused: a mutation addressed only by a sequential id must name
        // the project/session the record belongs to.
        let (st, _, body) = send(
            &app,
            json_req("PATCH", &format!("/api/vulns/{id}"), json!({"verdict": "confirmed"})),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");
        assert!(body.contains("project_id"), "{body}");
        // Matching scope PATCH works.
        let (st, _, body) = send(
            &app,
            json_req(
                "PATCH",
                &format!("/api/vulns/{id}?project_id={}", project_b.id),
                json!({"verdict": "confirmed"}),
            ),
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
        // Records below are attributed to the default project; mutations must name a scope.
        let d = format!("?project_id={default_project}");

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
            json_req("PATCH", &format!("/api/vulns/{sqli_id}{d}"), json!({"category": "xss"})),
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
            json_req("PATCH", &format!("/api/vulns/{sqli_id}{d}"), json!({"category": "ssrf"})),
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
            json_req("PATCH", &format!("/api/vulns/{manual_id}{d}"), json!({"category": "xss"})),
        )
        .await;
        assert_eq!(st, StatusCode::CONFLICT, "{body}");
        assert_eq!(body_json(&body)["code"], "manual_category_locked");
        let (_, _, body) = send(&app, get(&format!("/api/vulns/{manual_id}"))).await;
        assert_eq!(body_json(&body)["category"], "sqli");
        let (st, _, body) = send(
            &app,
            json_req("PATCH", &format!("/api/vulns/{manual_id}{d}"), json!({"verdict": "confirmed"})),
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

        // `project_id` is immutable via PATCH (BUG-41): create an unattributed record
        // directly in the store (the state produced by deleting a project / unattributed
        // traffic annotation) to exercise the `unassigned=true` filter.
        let (unassigned_rec, _) = state
            .browser_pool
            .vuln_store()
            .add_or_update(
                NewVuln {
                    traffic_id: 0,
                    related_traffic_ids: Vec::new(),
                    session_id: None,
                    project_id: None,
                    owner: Some("manual".into()),
                    category: "xss".into(),
                    verdict: "suspected".into(),
                    confidence: None,
                    param: None,
                    payload: None,
                    poc: None,
                    note: None,
                    url: Some("https://manual.test/unassigned".into()),
                    method: Some("GET".into()),
                    path: Some("/unassigned".into()),
                    author: Some("manual".into()),
                },
                TrafficSnapshot::default(),
            )
            .expect("insert unattributed record");
        assert_eq!(unassigned_rec.project_id, None);
        let (st, _, body) = send(
            &app,
            json_req("PATCH", &format!("/api/vulns/{}?unassigned=true", unassigned_rec.id), json!({"project_id": "proj-any"})),
        )
        .await;
        assert_eq!(st, StatusCode::CONFLICT, "{body}");
        assert_eq!(body_json(&body)["code"], "project_id_immutable");
        let unassigned_id = unassigned_rec.id;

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
        let d = format!("?project_id={}", state.projects.default_project_id().unwrap());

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
            json_req("PATCH", &format!("/api/vulns/1{d}"), json!({"verdict": "confirmed"})),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{b}");
        let (_, ev) = next_data_frame(&mut body).await;
        assert_eq!(ev["action"], "update");
        assert_eq!(ev["item"]["verdict"], "confirmed");

        // DELETE -> delete with id.
        let (st, _, _) = send(&app, delete(&format!("/api/vulns/1{d}"))).await;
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
        let (st, _, body) = send(&app, json_req("POST", "/api/vulns/backfill-poc?unassigned=true", json!({}))).await;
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
        let (st, _, body) = send(&app, json_req("POST", "/api/vulns/backfill-poc?unassigned=true", json!({}))).await;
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
        let (st, _, body) = send(&app, json_req("POST", "/api/vulns/backfill-poc?unassigned=true", json!({}))).await;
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

    async fn sse_next_json(body: &mut Body) -> Value {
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
                    return serde_json::from_str(&data_lines.join("\n")).unwrap();
                }
                raw.clear();
            }
        }
    }

    /// Open a scoped SSE stream and return the (hello, body) pair after the hello frame.
    async fn open_vuln_stream(app: &Router, query: &str) -> (Value, Body) {
        let uri = if query.is_empty() {
            "/api/vulns/stream".to_string()
        } else {
            format!("/api/vulns/stream?{query}")
        };
        let response = app.clone().oneshot(get(&uri)).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let mut body = response.into_body();
        let hello = sse_next_json(&mut body).await;
        (hello, body)
    }

    fn new_vuln(traffic_id: u64, category: &str, project: Option<&str>, session: Option<&str>) -> NewVuln {
        NewVuln {
            traffic_id,
            category: category.into(),
            verdict: "suspected".into(),
            session_id: session.map(str::to_string),
            project_id: project.map(str::to_string),
            author: Some("main".into()),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn single_record_endpoints_enforce_ownership_scope() {
        let dir = TempDir::new("vuln-api-scope");
        let state = make_state(&dir);
        let store = state.browser_pool.vuln_store();
        let (a1, _) = store
            .add_or_update(new_vuln(1_001, "sqli", Some("proj-a"), Some("sess-a")), TrafficSnapshot::default())
            .unwrap();
        let (b1, _) = store
            .add_or_update(new_vuln(1_002, "xss", Some("proj-b"), Some("sess-b")), TrafficSnapshot::default())
            .unwrap();
        let (loose, _) = store
            .add_or_update(new_vuln(1_003, "ssrf", None, None), TrafficSnapshot::default())
            .unwrap();
        let app = router(state.clone());

        // --- GET /api/vulns/{id}: optional scope, but a wrong scope answers 404 like a missing id.
        let (st, _, body) = send(&app, get(&format!("/api/vulns/{}", a1.id))).await;
        assert_eq!(st, StatusCode::OK, "{body}");
        assert_eq!(body_json(&body)["id"], a1.id);
        for q in ["project_id=proj-a", "session_id=sess-a", "project_id=proj-a&session_id=sess-a"] {
            let (st, _, body) = send(&app, get(&format!("/api/vulns/{}?{q}", a1.id))).await;
            assert_eq!(st, StatusCode::OK, "{q}: {body}");
        }
        for q in [
            "project_id=proj-b",
            "session_id=sess-b",
            "project_id=proj-a&session_id=sess-b",
            "unassigned=true",
        ] {
            let (st, _, body) = send(&app, get(&format!("/api/vulns/{}?{q}", a1.id))).await;
            assert_eq!(st, StatusCode::NOT_FOUND, "{q}: {body}");
            assert_eq!(body_json(&body)["error"], "vuln record not found", "must not reveal existence");
        }
        // Unassigned scope reaches the unattributed record only.
        let (st, _, body) = send(&app, get(&format!("/api/vulns/{}?unassigned=true", loose.id))).await;
        assert_eq!(st, StatusCode::OK, "{body}");
        // Invalid `unassigned` -> 400; missing id -> 404 even with a scope.
        let (st, _, _) = send(&app, get(&format!("/api/vulns/{}?unassigned=maybe", a1.id))).await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        let (st, _, _) = send(&app, get("/api/vulns/99999?project_id=proj-a")).await;
        assert_eq!(st, StatusCode::NOT_FOUND);

        // --- PATCH /api/vulns/{id}: scope is mandatory.
        // (1) no scope -> 400, record untouched.
        let (st, _, body) = send(&app, json_req("PATCH", &format!("/api/vulns/{}", a1.id), json!({"verdict": "confirmed"}))).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");
        assert!(body.contains("project_id") && body.contains("session_id"), "{body}");
        assert_eq!(store.get(a1.id).unwrap().verdict, "suspected");
        // (2) wrong scope -> 404, record untouched (not 403: do not reveal the record exists).
        for q in ["project_id=proj-b", "session_id=sess-b", "unassigned=true"] {
            let (st, _, body) = send(
                &app,
                json_req("PATCH", &format!("/api/vulns/{}?{q}", a1.id), json!({"verdict": "confirmed"})),
            )
            .await;
            assert_eq!(st, StatusCode::NOT_FOUND, "{q}: {body}");
        }
        assert_eq!(store.get(a1.id).unwrap().verdict, "suspected");
        // (3) correct scope -> 200 and the change is applied.
        let (st, _, body) = send(
            &app,
            json_req(
                "PATCH",
                &format!("/api/vulns/{}?project_id=proj-a&session_id=sess-a", a1.id),
                json!({"verdict": "confirmed"}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{body}");
        assert_eq!(body_json(&body)["verdict"], "confirmed");
        assert_eq!(store.get(a1.id).unwrap().verdict, "confirmed");
        // Scope check runs before validation? No: body validation (400) still wins for a valid
        // scope, and a scope mismatch hides the record regardless of the body.
        let (st, _, _) = send(
            &app,
            json_req("PATCH", &format!("/api/vulns/{}?project_id=proj-a", a1.id), json!({"verdict": "bogus"})),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        // The unassigned record is only mutable under `unassigned=true`.
        let (st, _, _) = send(
            &app,
            json_req("PATCH", &format!("/api/vulns/{}", loose.id), json!({"note": "x"})),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        let (st, _, _) = send(
            &app,
            json_req("PATCH", &format!("/api/vulns/{}?project_id=proj-a", loose.id), json!({"note": "x"})),
        )
        .await;
        assert_eq!(st, StatusCode::NOT_FOUND);
        let (st, _, body) = send(
            &app,
            json_req("PATCH", &format!("/api/vulns/{}?unassigned=true", loose.id), json!({"note": "x"})),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{body}");

        // --- DELETE /api/vulns/{id}: same mandatory scope rule.
        let (st, _, body) = send(&app, delete(&format!("/api/vulns/{}", b1.id))).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");
        assert!(store.get(b1.id).is_some(), "unscoped DELETE must not remove anything");
        let (st, _, _) = send(&app, delete(&format!("/api/vulns/{}?project_id=proj-a", b1.id))).await;
        assert_eq!(st, StatusCode::NOT_FOUND);
        assert!(store.get(b1.id).is_some(), "wrong-scope DELETE must not remove anything");
        let (st, _, body) = send(&app, delete(&format!("/api/vulns/{}?project_id=proj-b&session_id=sess-b", b1.id))).await;
        assert_eq!(st, StatusCode::OK, "{body}");
        assert_eq!(body_json(&body), json!({"ok": true, "deleted": true}));
        assert!(store.get(b1.id).is_none());
        // Deleting again (or a missing id) with a correct scope -> 404 instead of `deleted:false`.
        let (st, _, _) = send(&app, delete(&format!("/api/vulns/{}?project_id=proj-b", b1.id))).await;
        assert_eq!(st, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn vuln_stream_filters_by_project_session_and_unassigned() {
        let dir = TempDir::new("vuln-api-sse-filter");
        let state = make_state(&dir);
        let store = state.browser_pool.vuln_store();
        // Seed records across scopes before connecting so `hello` counts and the snapshot are scoped.
        store.add_or_update(new_vuln(2_001, "sqli", Some("proj-a"), Some("sess-a")), TrafficSnapshot::default()).unwrap();
        let sess_b_seed = store
            .add_or_update(new_vuln(2_002, "xss", Some("proj-b"), Some("sess-b")), TrafficSnapshot::default())
            .unwrap()
            .0
            .id;
        store.add_or_update(new_vuln(2_003, "ssrf", None, None), TrafficSnapshot::default()).unwrap();
        let app = router(state.clone());

        // Invalid filter -> 400 JSON, not an SSE stream.
        let (st, ct, body) = send(&app, get("/api/vulns/stream?unassigned=maybe")).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");
        assert!(ct.contains("application/json"), "{ct}");

        // Project-scoped stream: hello counts only proj-a; only proj-a records are pushed.
        let (hello, mut body) = open_vuln_stream(&app, "project_id=proj-a").await;
        assert_eq!(hello["action"], "hello");
        assert_eq!(hello["counts"]["total"], 1, "{hello}");
        let a_new = store.add_or_update(new_vuln(2_010, "sqli", Some("proj-a"), Some("sess-a")), TrafficSnapshot::default()).unwrap().0;
        let secret = store
            .add_or_update(
                NewVuln {
                    note: Some("proj-b secret note".into()),
                    poc: Some("GET /secret HTTP/1.1\r\nHost: b.test\r\n\r\n".into()),
                    ..new_vuln(2_011, "xss", Some("proj-b"), Some("sess-b"))
                },
                TrafficSnapshot::default(),
            )
            .unwrap()
            .0;
        let loose = store.add_or_update(new_vuln(2_012, "ssrf", None, None), TrafficSnapshot::default()).unwrap().0;
        let ev = sse_next_json(&mut body).await;
        assert_eq!(ev["action"], "new", "{ev}");
        assert_eq!(ev["item"]["id"], a_new.id, "only the proj-a record may arrive");
        assert_eq!(ev["item"]["project_id"], "proj-a");
        // The b-secret and unassigned records were skipped: the next matching frame is an
        // update to the proj-a record, proving no foreign frame was queued in between.
        store.update(a_new.id, VulnPatch { note: Some("a-note".into()), ..Default::default() }).unwrap();
        let ev = sse_next_json(&mut body).await;
        assert_eq!(ev["action"], "update", "{ev}");
        assert_eq!(ev["item"]["id"], a_new.id);
        assert_eq!(ev["item"]["note"], "a-note");
        drop(body);

        // Unassigned stream.
        let (hello, mut body) = open_vuln_stream(&app, "unassigned=true").await;
        assert_eq!(hello["counts"]["total"], 2, "{hello}");
        store.update(loose.id, VulnPatch { note: Some("loose".into()), ..Default::default() }).unwrap();
        let ev = sse_next_json(&mut body).await;
        assert_eq!(ev["action"], "update");
        assert_eq!(ev["item"]["id"], loose.id);
        // A proj-b update does not arrive; an unassigned new record does.
        store.update(secret.id, VulnPatch { note: Some("b2".into()), ..Default::default() }).unwrap();
        let loose2 = store.add_or_update(new_vuln(2_013, "ssrf", None, None), TrafficSnapshot::default()).unwrap().0;
        let ev = sse_next_json(&mut body).await;
        assert_eq!(ev["action"], "new", "{ev}");
        assert_eq!(ev["item"]["id"], loose2.id);
        drop(body);

        // Session-scoped stream + scoped resync after a lag.
        let (_hello, mut body) = open_vuln_stream(&app, "session_id=sess-b").await;
        // Flood the ring (cap 256) with proj-a records while this forwarder is not polled.
        for i in 0..(crate::vulns::VULN_EVENT_CHANNEL_CAP as u64 + 40) {
            store.add_or_update(new_vuln(3_000 + i, "sqli", Some("proj-a"), Some("sess-a")), TrafficSnapshot::default()).unwrap();
        }
        let clear = sse_next_json(&mut body).await;
        assert_eq!(clear["action"], "clear", "{clear}");
        // sess-b holds exactly two records: the seeded proj-b/proj-b record and `secret`.
        let sess_b_total = state
            .browser_pool
            .vuln_store()
            .counts(&VulnFilter { session_id: Some("sess-b".into()), ..VulnFilter::default() })
            .total;
        assert_eq!(sess_b_total, 2, "fixture: sess-b must own two records");
        assert_eq!(clear["counts"]["total"], sess_b_total, "counts of the sess-b scope only: {clear}");
        let mut seen = Vec::new();
        for _ in 0..sess_b_total {
            let ev = sse_next_json(&mut body).await;
            assert_eq!(ev["action"], "update", "{ev}");
            assert_eq!(ev["item"]["session_id"], "sess-b", "resync must be filtered: {ev}");
            seen.push(ev["item"]["id"].as_u64().unwrap());
        }
        seen.sort_unstable();
        let mut expected = vec![secret.id, sess_b_seed];
        expected.sort_unstable();
        assert_eq!(seen, expected, "resync must contain exactly the sess-b records");
        // The forwarder is alive: the next sess-b live event still arrives.
        store.update(secret.id, VulnPatch { note: Some("after".into()), ..Default::default() }).unwrap();
        let ev = sse_next_json(&mut body).await;
        assert_eq!(ev["action"], "update", "{ev}");
        assert_eq!(ev["item"]["note"], "after");
    }

    #[tokio::test]
    async fn vuln_stream_lag_resync_survives_slow_client_and_large_library() {
        let dir = TempDir::new("vuln-api-sse-lag-loop");
        let state = make_state(&dir);
        let store = state.browser_pool.vuln_store();
        // More records than the 256-slot outbound channel: the snapshot must flow through it
        // under backpressure instead of stalling the forwarder until the ring overflows again.
        let total = 600u64;
        for i in 0..total {
            store.add_or_update(new_vuln(5_000 + i, "sqli", Some("proj-a"), None), TrafficSnapshot::default()).unwrap();
        }
        let app = router(state.clone());
        let (hello, mut body) = open_vuln_stream(&app, "project_id=proj-a").await;
        assert_eq!(hello["counts"]["total"], total);

        // Burst far past the ring capacity while the forwarder is not being polled.
        for i in 0..(crate::vulns::VULN_EVENT_CHANNEL_CAP as u64 * 3) {
            store.add_or_update(new_vuln(6_000 + i, "sqli", Some("proj-a"), None), TrafficSnapshot::default()).unwrap();
        }
        let expected_total = total + 3 * crate::vulns::VULN_EVENT_CHANNEL_CAP as u64;

        // Exactly one reset, then the full filtered snapshot, then live events resume. The old
        // implementation pushed the whole library into the 256-slot channel without draining
        // the ring, so a slow reader made it lag again mid-snapshot and restart the reset.
        let clear = sse_next_json(&mut body).await;
        assert_eq!(clear["action"], "clear", "{clear}");
        assert_eq!(clear["counts"]["total"], expected_total, "{clear}");
        let mut updates = 0u64;
        let mut ids = std::collections::HashSet::new();
        let mut extra_clears = 0;
        while updates < expected_total {
            let ev = sse_next_json(&mut body).await;
            match ev["action"].as_str().unwrap() {
                "update" => {
                    updates += 1;
                    assert!(ids.insert(ev["item"]["id"].as_u64().unwrap()), "duplicate snapshot row");
                }
                "clear" => {
                    extra_clears += 1;
                    assert!(extra_clears <= 1, "resync must not loop: {extra_clears} extra clears after {updates} rows");
                    // Tolerated at most once (a second lag during the burst); restart counting.
                    ids.clear();
                    updates = 0;
                }
                other => panic!("unexpected frame during resync: {other}"),
            }
        }
        assert_eq!(ids.len() as u64, expected_total);
        assert!(extra_clears <= 1, "resync must not loop: {extra_clears} extra clears");

        // Live delivery continues after the snapshot and stays scoped.
        let live = store.add_or_update(new_vuln(9_001, "xss", Some("proj-a"), None), TrafficSnapshot::default()).unwrap().0;
        let other = store.add_or_update(new_vuln(9_002, "xss", Some("proj-b"), None), TrafficSnapshot::default()).unwrap().0;
        store.update(live.id, VulnPatch { note: Some("live".into()), ..Default::default() }).unwrap();
        let ev = sse_next_json(&mut body).await;
        assert_eq!(ev["action"], "new");
        assert_eq!(ev["item"]["id"], live.id);
        let ev = sse_next_json(&mut body).await;
        assert_eq!(ev["action"], "update");
        assert_eq!(ev["item"]["id"], live.id, "proj-b record {} must not arrive", other.id);
        drop(body);
    }

    #[tokio::test]
    async fn create_vuln_rejects_session_owned_by_another_project() {
        let dir = TempDir::new("vuln-api-session-project-conflict");
        let state = make_state(&dir);
        let cwd = dir.path().join("cwd");
        std::fs::create_dir_all(&cwd).unwrap();
        let proj_a = state
            .projects
            .create(&crate::projects::ProjectInput {
                name: "Vuln A".into(),
                description: None,
                color: None,
                cwd: Some(cwd.to_string_lossy().into_owned()),
                scope: None,
            })
            .unwrap();
        let proj_b = state
            .projects
            .create(&crate::projects::ProjectInput {
                name: "Vuln B".into(),
                description: None,
                color: None,
                cwd: Some(cwd.to_string_lossy().into_owned()),
                scope: None,
            })
            .unwrap();
        let mut meta = crate::session_meta::SessionMeta::fresh(
            "sess-owner-b",
            "B session",
            state.cwd.to_string_lossy().into_owned(),
        );
        meta.project_id = Some(proj_b.id.clone());
        crate::session_meta::save(&state.session_dir, &meta).unwrap();
        let app = router(state.clone());

        let (st, _, body) = send(
            &app,
            json_req(
                "POST",
                "/api/vulns",
                json!({
                    "url": "https://target.test/api/item?id=2",
                    "category": "sqli",
                    "verdict": "confirmed",
                    "project_id": proj_a.id,
                    "session_id": "sess-owner-b"
                }),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
        assert!(body.contains("belongs to project"), "{body}");
        assert!(state.browser_pool.vuln_store().list(&crate::vulns::VulnFilter::default()).0.is_empty());
    }

    #[tokio::test]
    async fn clear_vulns_scope_matrix_rejects_conflicts_and_isolates_projects() {
        let dir = TempDir::new("vuln-clear-scope-matrix");
        let state = make_state(&dir);
        let cwd = dir.path().to_string_lossy().into_owned();
        let proj_a = state
            .projects
            .create(&crate::projects::ProjectInput {
                name: "Vuln Clear A".into(),
                description: None,
                color: None,
                cwd: Some(cwd.clone()),
                scope: None,
            })
            .unwrap();
        let proj_b = state
            .projects
            .create(&crate::projects::ProjectInput {
                name: "Vuln Clear B".into(),
                description: None,
                color: None,
                cwd: Some(cwd),
                scope: None,
            })
            .unwrap();
        for (sid, pid) in [("sess-a", proj_a.id.as_str()), ("sess-b", proj_b.id.as_str())] {
            let mut meta = crate::session_meta::SessionMeta::fresh(
                sid,
                "vuln clear session",
                state.session_dir.to_string_lossy().into_owned(),
            );
            meta.project_id = Some(pid.to_string());
            crate::session_meta::save(&state.session_dir, &meta).unwrap();
        }
        let store = state.browser_pool.vuln_store();
        let (a1, _) = store
            .add_or_update(
                new_vuln(20_001, "sqli", Some(proj_a.id.as_str()), Some("sess-a")),
                TrafficSnapshot::default(),
            )
            .unwrap();
        let (b1, _) = store
            .add_or_update(
                new_vuln(20_002, "xss", Some(proj_b.id.as_str()), Some("sess-b")),
                TrafficSnapshot::default(),
            )
            .unwrap();
        let app = router(state.clone());

        // Nothing specified -> 400 and nothing deleted.
        let (st, _, body) = send(&app, delete("/api/vulns")).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(store.len(), 2);

        // all=true combined with project_id -> 400 and nothing deleted.
        let (st, _, body) = send(
            &app,
            delete(&format!("/api/vulns?all=true&project_id={}", proj_a.id)),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");
        assert!(body.contains("cannot be combined"), "{body}");
        assert_eq!(store.len(), 2);

        // all=true combined with session_id -> 400 and nothing deleted.
        let (st, _, body) = send(&app, delete("/api/vulns?all=true&session_id=sess-a")).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");
        assert!(body.contains("cannot be combined"), "{body}");
        assert_eq!(store.len(), 2);

        // Conflicting project_id/session_id -> 403 and nothing deleted.
        let (st, _, body) = send(
            &app,
            delete(&format!(
                "/api/vulns?project_id={}&session_id=sess-b",
                proj_a.id
            )),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
        assert_eq!(store.len(), 2);

        // Project-scoped clear removes only that project's records.
        let (st, _, body) = send(
            &app,
            delete(&format!("/api/vulns?project_id={}", proj_a.id)),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{body}");
        let v = body_json(&body);
        assert_eq!(v["ok"], true);
        assert_eq!(v["deleted"], 1, "{body}");
        assert_eq!(store.len(), 1);
        assert!(store.get(a1.id).is_none());
        assert!(store.get(b1.id).is_some());

        // all=true alone clears everything that remains.
        let _ = store
            .add_or_update(
                new_vuln(20_003, "cmd_injection", Some(proj_a.id.as_str()), Some("sess-a")),
                TrafficSnapshot::default(),
            )
            .unwrap();
        assert_eq!(store.len(), 2);
        let (st, _, body) = send(&app, delete("/api/vulns?all=true")).await;
        assert_eq!(st, StatusCode::OK, "{body}");
        assert_eq!(body_json(&body)["deleted"], 2, "{body}");
        assert_eq!(store.len(), 0);
    }

    #[tokio::test]
    async fn list_vulns_rejects_invalid_and_conflicting_scope_identifiers() {
        let dir = TempDir::new("vuln-list-scope-validation");
        let state = make_state(&dir);
        let cwd = dir.path().to_string_lossy().into_owned();
        let proj_a = state
            .projects
            .create(&crate::projects::ProjectInput {
                name: "Vuln List A".into(),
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
                name: "Vuln List B".into(),
                description: None,
                color: None,
                cwd: Some(cwd),
                scope: None,
            })
            .unwrap()
            .id;
        for (sid, pid) in [("sess-a", proj_a.as_str()), ("sess-b", proj_b.as_str())] {
            let mut meta = crate::session_meta::SessionMeta::fresh(
                sid,
                "vuln list scope session",
                state.session_dir.to_string_lossy().into_owned(),
            );
            meta.project_id = Some(pid.to_string());
            crate::session_meta::save(&state.session_dir, &meta).unwrap();
        }
        let app = router(state.clone());

        for (uri, expected) in [
            ("/api/vulns?project_id=../evil".to_string(), StatusCode::BAD_REQUEST),
            ("/api/vulns?project_id=no-such-project".to_string(), StatusCode::BAD_REQUEST),
            ("/api/vulns?session_id=bad%20id".to_string(), StatusCode::BAD_REQUEST),
            (
                format!("/api/vulns?project_id={proj_a}&session_id=sess-b"),
                StatusCode::FORBIDDEN,
            ),
        ] {
            let (st, _, body) = send(&app, get(&uri)).await;
            assert_eq!(st, expected, "{uri}: {body}");
        }
        for uri in [
            format!("/api/vulns?project_id={proj_a}"),
            format!("/api/vulns?session_id=sess-b"),
            format!("/api/vulns?project_id={proj_a}&session_id=sess-a"),
        ] {
            let (st, _, body) = send(&app, get(&uri)).await;
            assert_eq!(st, StatusCode::OK, "{uri}: {body}");
        }
    }

    #[tokio::test]
    async fn backfill_poc_requires_scope_and_only_updates_that_project() {
        let dir = TempDir::new("vuln-backfill-scope");
        let state = make_state(&dir);
        let cwd = dir.path().to_string_lossy().into_owned();
        let proj_a = state
            .projects
            .create(&crate::projects::ProjectInput {
                name: "Backfill A".into(),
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
                name: "Backfill B".into(),
                description: None,
                color: None,
                cwd: Some(cwd),
                scope: None,
            })
            .unwrap()
            .id;
        for (sid, pid) in [("sess-a", proj_a.as_str()), ("sess-b", proj_b.as_str())] {
            let mut meta = crate::session_meta::SessionMeta::fresh(
                sid,
                "backfill scope session",
                state.session_dir.to_string_lossy().into_owned(),
            );
            meta.project_id = Some(pid.to_string());
            crate::session_meta::save(&state.session_dir, &meta).unwrap();
        }
        let store = state.browser_pool.vuln_store();
        let add_manual = |url: &str, category: &str, project: Option<&str>| {
            let tid = manual_traffic_id("GET", url, category, None);
            store
                .add_or_update(
                    NewVuln {
                        traffic_id: tid,
                        category: category.into(),
                        verdict: "suspected".into(),
                        url: Some(url.to_string()),
                        method: Some("GET".into()),
                        path: Some("/x".into()),
                        project_id: project.map(str::to_string),
                        author: Some("manual".into()),
                        ..Default::default()
                    },
                    TrafficSnapshot::default(),
                )
                .unwrap();
            tid
        };
        let tid_a = add_manual("https://a.test/a", "sqli", Some(proj_a.as_str()));
        let tid_b = add_manual("https://b.test/b", "sqli", Some(proj_b.as_str()));
        let app = router(state.clone());

        // Missing scope -> 400, no record modified.
        let (st, _, body) = send(&app, json_req("POST", "/api/vulns/backfill-poc", json!({}))).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");
        assert!(
            store.list(&VulnFilter::default()).0.iter().all(|r| r.poc.is_none()),
            "unscoped backfill must not modify any record"
        );
        // Conflicting session/project -> 403, no record modified.
        let (st, _, body) = send(
            &app,
            json_req(
                "POST",
                &format!(
                    "/api/vulns/backfill-poc?project_id={proj_a}&session_id=sess-b"
                ),
                json!({}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
        assert!(
            store.list(&VulnFilter::default()).0.iter().all(|r| r.poc.is_none()),
            "rejected backfill must not modify any record"
        );

        // Project A scope updates only project A's record.
        let (st, _, body) = send(
            &app,
            json_req(
                "POST",
                &format!("/api/vulns/backfill-poc?project_id={proj_a}"),
                json!({}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{body}");
        assert_eq!(body_json(&body)["updated"], 1, "{body}");
        let records = store.list(&VulnFilter::default()).0;
        assert!(
            records
                .iter()
                .find(|r| r.traffic_id == tid_a)
                .and_then(|r| r.poc.as_deref())
                .is_some_and(|poc| poc.contains("Host: a.test")),
            "project A record updated"
        );
        assert!(
            records
                .iter()
                .find(|r| r.traffic_id == tid_b)
                .is_some_and(|r| r.poc.is_none()),
            "project B record must remain untouched"
        );

        // Project B scope updates project B's record only.
        let (st, _, body) = send(
            &app,
            json_req(
                "POST",
                &format!("/api/vulns/backfill-poc?project_id={proj_b}"),
                json!({}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{body}");
        assert_eq!(body_json(&body)["updated"], 1, "{body}");
        let records = store.list(&VulnFilter::default()).0;
        assert!(
            records
                .iter()
                .find(|r| r.traffic_id == tid_b)
                .and_then(|r| r.poc.as_deref())
                .is_some_and(|poc| poc.contains("Host: b.test")),
            "project B record updated"
        );
    }
}
