//! AI tool `site_map`: query the site -> JS -> URL path roadmap built from browser traffic.

use crate::browser::{BrowserPool, resolve_pool_for_tool_scoped};
use crate::sitemap::index::{
    EndpointRecord, SiteSummary, TreeParams, validate_category_tag_filter,
};
use crate::sitemap::normalize::{normalize_path, origin_of, path_from_full_url};
use crate::tools::contract::{Tool, ToolContext, ToolError, ToolResult};
use async_trait::async_trait;
use serde_json::{Value, json};
use std::collections::HashSet;
use std::sync::Arc;

const MAX_RESULT_CHARS: usize = 24_000;

const OVERVIEW_HINT: &str = "Next: site_map(action='list_groups', site='<host>', prefix='/api') for directory-tree browsing; site_map(action='list_endpoints', site='<host>', source='js_only') for JS-only hidden endpoints; endpoint_context for snippets; traffic_replay to verify.";

const DESCRIPTION: &str = "Query the automatically built site/JS path map for visited websites (browser instance -> site -> JS file -> URL path). Reads URL/API paths statically extracted from loaded JS bundles plus actually requested endpoints, with no new network requests. Workflow: browse target with browser -> action='overview' to list sites -> action='list_groups' for a directory tree of endpoint groups (or flat search via q) -> action='list_endpoints' with source='js_only' to find hidden API paths present in JS but never requested -> action='endpoint_context' to see JS call-site snippets and parameters -> traffic_get or traffic_replay to inspect/replay. Filter by site, script, q, status. Results are paginated and compact.";

const ACTIONS: &[&str] = &["overview", "list_groups", "list_endpoints", "list_scripts", "endpoint_context"];

/// `site_map` built-in tool.
pub struct SiteMapTool {
    pool: Option<Arc<BrowserPool>>,
}

impl Default for SiteMapTool {
    fn default() -> Self {
        Self::new()
    }
}

impl SiteMapTool {
    pub fn new() -> Self {
        Self { pool: None }
    }

    pub fn with_pool(pool: Arc<BrowserPool>) -> Self {
        Self { pool: Some(pool) }
    }
}

fn non_empty_str(input: &Value, key: &str) -> Option<String> {
    input
        .get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn check_input(input: &Value) -> Result<(), String> {
    if !input.is_object() {
        return Err("site_map: input must be a JSON object".to_string());
    }
    let action = input.get("action").and_then(Value::as_str).unwrap_or("");
    if !ACTIONS.contains(&action) {
        let shown = input.get("action").map(|v| v.to_string()).unwrap_or_else(|| "null".to_string());
        return Err(format!(
            "invalid action {shown} (expected one of overview, list_groups, list_endpoints, list_scripts, endpoint_context)"
        ));
    }
    for key in ["browser_instance", "session_id", "owner", "site", "script", "q", "path_prefix", "prefix", "project_id", "category_tag"] {
        if let Some(v) = input.get(key).filter(|v| !v.is_null())
            && !v.is_string()
        {
            return Err(format!("site_map: `{key}` must be a string"));
        }
    }
    if let Some(v) = input.get("category_tag").filter(|v| !v.is_null()) {
        let raw = v.as_str().unwrap_or("");
        if let Err(msg) = validate_category_tag_filter(Some(raw)) {
            return Err(format!("site_map: {msg}"));
        }
    }
    if let Some(v) = input.get("source").filter(|v| !v.is_null()) {
        match v.as_str() {
            Some("all" | "js_only" | "requested_only") => {}
            _ => return Err("site_map: `source` must be one of all, js_only, requested_only".to_string()),
        }
    }
    if let Some(v) = input.get("sort").filter(|v| !v.is_null()) {
        match v.as_str() {
            Some("count" | "path") => {}
            _ => return Err("site_map: `sort` must be one of count, path".to_string()),
        }
    }
    if let Some(v) = input.get("status").filter(|v| !v.is_null())
        && v.as_u64().is_none_or(|n| n > 65_535)
    {
        return Err("site_map: `status` must be an HTTP status integer (0..=65535)".to_string());
    }
    for key in ["include_assets", "include_third_party"] {
        if let Some(v) = input.get(key).filter(|v| !v.is_null())
            && !v.is_boolean()
        {
            return Err(format!("site_map: `{key}` must be a boolean"));
        }
    }
    if let Some(v) = input.get("endpoints").filter(|v| !v.is_null()) {
        if !v.is_array() || v.as_array().is_some_and(|arr| arr.iter().any(|item| !item.is_string())) {
            return Err("site_map: `endpoints` must be an array of strings".to_string());
        }
    }
    if let Some(v) = input.get("offset").filter(|v| !v.is_null())
        && v.as_u64().is_none()
    {
        return Err("site_map: `offset` must be a non-negative integer".to_string());
    }
    if let Some(v) = input.get("limit").filter(|v| !v.is_null())
        && v.as_u64().is_none_or(|n| n == 0)
    {
        return Err("site_map: `limit` must be a positive integer".to_string());
    }
    Ok(())
}

fn to_bounded_string(mut v: Value, array_key: &str) -> String {
    loop {
        let s = serde_json::to_string(&v).unwrap_or_else(|_| "{\"ok\":true}".to_string());
        if s.chars().count() <= MAX_RESULT_CHARS {
            return s;
        }
        let len = v
            .get(array_key)
            .and_then(Value::as_array)
            .map(|a| a.len())
            .unwrap_or(0);
        if len == 0 {
            return s;
        }
        let new_len = len / 2;
        if let Some(arr) = v.get_mut(array_key).and_then(Value::as_array_mut) {
            arr.truncate(new_len);
        }
        v["truncated_by_size"] = json!(true);
        if v.get("next_offset").is_some() {
            let offset = v.get("offset").and_then(Value::as_u64).unwrap_or(0);
            v["next_offset"] = json!(offset + new_len as u64);
            v["has_more"] = json!(true);
        }
    }
}

fn ep_methods(e: &EndpointRecord) -> Vec<String> {
    let mut m = e.methods.clone();
    if m.is_empty()
        && let Some(im) = &e.inferred_method
    {
        m.insert(im.clone());
    }
    m.into_iter().collect()
}

fn ep_source_str(e: &EndpointRecord) -> &'static str {
    match (e.from_js, e.from_traffic) {
        (true, true) => "js+traffic",
        (true, false) => "js",
        (false, true) => "traffic",
        (false, false) => "traffic",
    }
}

fn candidate_sites_json(sites: &[SiteSummary]) -> Vec<Value> {
    sites
        .iter()
        .map(|s| {
            json!({
                "site": s.origin,
                "host": s.host,
                "browser_instance": s.browser_instance_key,
                "endpoints": s.endpoints,
                "hidden_unrequested": s.hidden,
            })
        })
        .collect()
}

#[async_trait]
impl Tool for SiteMapTool {
    fn name(&self) -> &str {
        "site_map"
    }

    fn description(&self) -> &str {
        DESCRIPTION
    }

    fn input_schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["overview", "list_groups", "list_endpoints", "list_scripts", "endpoint_context"],
                    "description": "Action to perform on the site/JS path roadmap."
                },
                "browser_instance": { "type": "string", "description": "Pool instance key or session id (optional)." },
                "session_id": { "type": "string", "description": "Session id filter (defaults to caller session_id)." },
                "project_id": { "type": "string", "description": "Project id filter (defaults to caller project_id)." },
                "owner": { "type": "string", "description": "Owner filter: 'self' uses caller_id, or an explicit owner id." },
                "site": { "type": "string", "description": "Site origin or host substring filter." },
                "source": { "type": "string", "enum": ["all", "js_only", "requested_only"], "description": "Endpoint source filter (default all)." },
                "category_tag": {
                    "type": "string",
                    "enum": ["list", "get", "add", "update", "delete", "export", "upload", "auth", "other"],
                    "description": "Semantic endpoint tag filter (list/get/add/update/delete/export/upload/auth/other)."
                },
                "script": { "type": "string", "description": "JS URL, script node id or filename substring filter." },
                "q": { "type": "string", "description": "Case-insensitive substring filter on path / url." },
                "path_prefix": { "type": "string", "description": "Only paths starting with this prefix." },
                "prefix": { "type": "string", "description": "Directory-tree base path for list_groups (default root)." },
                "sort": { "type": "string", "enum": ["count", "path"], "description": "list_groups sort order: count (default) or path." },
                "status": { "type": "integer", "minimum": 0, "maximum": 65535, "description": "Observed HTTP status code filter." },
                "include_assets": { "type": "boolean", "default": false, "description": "Include static asset paths (default false)." },
                "include_third_party": { "type": "boolean", "default": true, "description": "Include third-party scripts in list_scripts (default true)." },
                "endpoints": {
                    "type": "array",
                    "items": { "type": "string" },
                    "maxItems": 20,
                    "description": "Paths or full URLs to look up in endpoint_context (max 20)."
                },
                "offset": { "type": "integer", "minimum": 0, "default": 0, "description": "Pagination offset (default 0)." },
                "limit": { "type": "integer", "minimum": 1, "maximum": 200, "default": 60, "description": "Page size (default 60, list_scripts default 50, max 200)." }
            },
            "required": ["action"]
        })
    }

    fn is_read_only(&self, _input: &Value) -> bool {
        true
    }

    fn is_concurrency_safe(&self, _input: &Value) -> bool {
        true
    }

    fn should_defer(&self) -> bool {
        false
    }

    fn validate_input(&self, input: &Value, _ctx: &ToolContext) -> Result<(), String> {
        check_input(input)
    }

    async fn call(&self, input: Value, ctx: &ToolContext) -> Result<ToolResult, ToolError> {
        if let Err(msg) = check_input(&input) {
            return Ok(ToolResult::error(msg));
        }
        let action = input.get("action").and_then(Value::as_str).unwrap_or("overview").to_string();
        let pool = match resolve_pool_for_tool_scoped(
            self.pool.as_ref(),
            ctx.tools.as_ref(),
            &ctx.cwd,
            &ctx.tool_output_dir,
            ctx.session_id.as_deref(),
            ctx.project_id.as_deref(),
            ctx.traffic.is_some(),
        ) {
            Ok(pool) => pool,
            Err(err) => return Ok(ToolResult::error(format!("site_map: {err}"))),
        };
        let store = pool.sitemap_store();

        let bi = non_empty_str(&input, "browser_instance");
        let caller_project = ctx
            .project_id
            .as_deref()
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .map(str::to_string);
        let caller_session = ctx
            .session_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let explicit_project = non_empty_str(&input, "project_id");
        let explicit_session = non_empty_str(&input, "session_id");
        // Caller scope is a hard filter that the model cannot widen with explicit input
        // parameters (mirrors `traffic_query`/`traffic_get`): a different project/session id
        // is rejected instead of silently overriding the caller's own scope.
        if let (Some(caller), Some(explicit)) = (caller_project.as_deref(), explicit_project.as_deref())
            && caller != explicit
        {
            return Ok(ToolResult::error(format!(
                "site_map: project_id `{explicit}` is outside the caller's project scope (caller project `{caller}`)"
            )));
        }
        if let (Some(caller), Some(explicit)) = (caller_session.as_deref(), explicit_session.as_deref())
            && caller != explicit
        {
            return Ok(ToolResult::error(format!(
                "site_map: session_id `{explicit}` is outside the caller's session scope (caller session `{caller}`)"
            )));
        }
        let session_id = if bi.is_some() {
            // `browser_instance` selects the instance directly (it may be a pool key such as
            // `<session>:<tab>`); the caller's project filter and the explicit-session check
            // above still constrain what can be read.
            caller_session.clone()
        } else {
            caller_session.clone().or_else(|| explicit_session.clone())
        };
        let bi_ref = bi.as_deref();
        let sid_ref = session_id.as_deref();
        let site_param = non_empty_str(&input, "site");
        // Project scope: the caller's project is never dropped; an unscoped caller (CLI
        // without a project) may filter freely with an explicit project_id.
        let project_id = caller_project.clone().or_else(|| explicit_project.clone());
        let project_ref = project_id.as_deref();

        let owner_filter: Option<String> = match non_empty_str(&input, "owner") {
            Some(o) if o == "self" => ctx
                .caller_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string),
            Some(other) => Some(other),
            None => None,
        };

        let offset = input.get("offset").and_then(Value::as_u64).unwrap_or(0).min(1_000_000) as usize;

        if !store.is_enabled() {
            let hint = "sitemap indexing is disabled (enabled=false); set OXSY_SITEMAP_ENABLED=1 and restart/reopen the browser session to enable automatic indexing.";
            let v = match action.as_str() {
                "overview" => json!({ "ok": true, "enabled": false, "sites": [], "hint": hint }),
                "list_endpoints" | "list_scripts" => {
                    let default_limit: u64 = if action == "list_scripts" { 50 } else { 60 };
                    let limit = input.get("limit").and_then(Value::as_u64).unwrap_or(default_limit).clamp(1, 200);
                    json!({
                        "ok": true, "enabled": false, "total": 0, "offset": offset,
                        "limit": limit, "has_more": false, "next_offset": 0, "items": [], "hint": hint
                    })
                }
                "list_groups" => {
                    let limit = input.get("limit").and_then(Value::as_u64).unwrap_or(60).clamp(1, 200);
                    let mode = if non_empty_str(&input, "q").is_some() { "flat" } else { "tree" };
                    let v = json!({
                        "ok": true, "enabled": false, "mode": mode, "prefix": "",
                        "total": 0, "hidden_count": 0, "entry_total": 0, "offset": offset,
                        "limit": limit, "has_more": false, "next_offset": offset, "entries": [], "hint": hint
                    });
                    return Ok(ToolResult::ok(to_bounded_string(v, "entries")));
                }
                _ => json!({ "ok": true, "enabled": false, "items": [], "total": 0, "hint": hint }),
            };
            return Ok(ToolResult::ok(to_bounded_string(v, "items")));
        }

        match action.as_str() {
            "list_groups" => {
                let limit = input.get("limit").and_then(Value::as_u64).unwrap_or(60).clamp(1, 200) as usize;
                let params = TreeParams {
                    browser_instance: bi.or_else(|| session_id.clone()).unwrap_or_default(),
                    site: site_param.unwrap_or_default(),
                    prefix: non_empty_str(&input, "prefix").unwrap_or_default(),
                    script: non_empty_str(&input, "script"),
                    q: non_empty_str(&input, "q"),
                    flat: false,
                    source: non_empty_str(&input, "source").unwrap_or_else(|| "all".to_string()),
                    include_assets: input.get("include_assets").and_then(Value::as_bool).unwrap_or(false),
                    sort: non_empty_str(&input, "sort").unwrap_or_else(|| "count".to_string()),
                    offset,
                    limit,
                    project_id: project_id.clone(),
                };
                match store.tree_json_with_category_tag(
                    Some(pool.as_ref()),
                    &params,
                    non_empty_str(&input, "category_tag").as_deref(),
                ) {
                    Ok(v) => Ok(ToolResult::ok(to_bounded_string(v, "entries"))),
                    Err(msg) => Ok(ToolResult::error(msg)),
                }
            }
            "overview" => {
                let summaries = store.site_summaries_filtered(bi_ref, sid_ref, site_param.as_deref(), project_ref);
                let sites: Vec<Value> = summaries
                    .iter()
                    .map(|s| {
                        json!({
                            "site": s.origin,
                            "host": s.host,
                            "browser_instance": s.browser_instance_key,
                            "pages": s.pages,
                            "scripts": s.scripts,
                            "endpoints": s.endpoints,
                            "hidden_unrequested": s.hidden,
                            "unauthorized": s.unauthorized,
                        })
                    })
                    .collect();
                let v = json!({
                    "ok": true,
                    "enabled": true,
                    "sites": sites,
                    "hint": OVERVIEW_HINT,
                });
                Ok(ToolResult::ok(to_bounded_string(v, "sites")))
            }
            "list_endpoints" | "list_scripts" => {
                let summaries = store.site_summaries_filtered(bi_ref, sid_ref, site_param.as_deref(), project_ref);
                if site_param.is_none() && summaries.len() > 1 {
                    let hint = "Multiple sites are in scope; call again with site='<host>' (see candidate_sites) to list its endpoints/scripts.";
                    let v = json!({
                        "ok": true,
                        "enabled": true,
                        "candidate_sites": candidate_sites_json(&summaries),
                        "hint": hint,
                    });
                    return Ok(ToolResult::ok(to_bounded_string(v, "candidate_sites")));
                }

                let chosen_key = store.resolve_site_key_filtered(bi_ref, sid_ref, site_param.as_deref(), project_ref);
                let default_limit: u64 = if action == "list_scripts" { 50 } else { 60 };
                let limit = input
                    .get("limit")
                    .and_then(Value::as_u64)
                    .unwrap_or(default_limit)
                    .clamp(1, 200) as usize;

                let Some(chosen_key) = chosen_key else {
                    let label = site_param.unwrap_or_default();
                    let hint = "No matching site found in scope; run site_map(action='overview') to list visited sites.";
                    let v = if action == "list_scripts" {
                        json!({
                            "ok": true, "enabled": true, "site": label, "total": 0,
                            "offset": offset, "limit": limit, "has_more": false, "next_offset": 0,
                            "items": [], "hint": hint
                        })
                    } else {
                        json!({
                            "ok": true, "enabled": true, "site": label, "total": 0,
                            "offset": offset, "limit": limit, "has_more": false, "next_offset": 0,
                            "items": [], "hint": hint
                        })
                    };
                    return Ok(ToolResult::ok(serde_json::to_string(&v).unwrap_or_default()));
                };

                let site_origin = store
                    .site_summaries_filtered(bi_ref, sid_ref, None, project_ref)
                    .into_iter()
                    .find(|s| s.site_key == chosen_key)
                    .map(|s| s.origin)
                    .unwrap_or_else(|| site_param.clone().unwrap_or_default());

                if action == "list_scripts" {
                    let include_tp = input
                        .get("include_third_party")
                        .and_then(Value::as_bool)
                        .unwrap_or(true);
                    let q = non_empty_str(&input, "q").map(|s| s.to_ascii_lowercase());
                    let script_q = non_empty_str(&input, "script").map(|s| s.to_ascii_lowercase());
                    let eps = store.site_endpoints_snapshot(&chosen_key);
                    let asset_keys: HashSet<String> =
                        eps.iter().filter(|e| e.asset).map(|e| e.key.clone()).collect();
                    let ep_keys: HashSet<String> = eps.iter().map(|e| e.key.clone()).collect();

                    let mut scripts: Vec<_> = store
                        .site_scripts_snapshot(&chosen_key)
                        .into_iter()
                        .filter(|s| include_tp || !s.third_party)
                        .filter(|s| {
                            q.as_ref().is_none_or(|ql| {
                                s.filename.to_ascii_lowercase().contains(ql.as_str())
                                    || s.script_url.to_ascii_lowercase().contains(ql.as_str())
                            })
                        })
                        .filter(|s| {
                            script_q.as_ref().is_none_or(|sq| {
                                s.script_url.to_ascii_lowercase().contains(sq.as_str())
                                    || s.filename.to_ascii_lowercase().contains(sq.as_str())
                                    || s.node_id.to_ascii_lowercase() == sq.as_str()
                            })
                        })
                        .filter(|s| owner_filter.as_ref().is_none_or(|o| s.owners.contains(o)))
                        .collect();
                    scripts.sort_by(|a, b| b.last_seen.cmp(&a.last_seen).then_with(|| a.script_url.cmp(&b.script_url)));

                    let total = scripts.len();
                    let start = offset.min(total);
                    let end = start.saturating_add(limit).min(total);
                    let items: Vec<Value> = scripts[start..end]
                        .iter()
                        .map(|s| {
                            let endpoint_count = s
                                .owned_ep_keys
                                .iter()
                                .filter(|k| ep_keys.contains(*k) && !asset_keys.contains(*k))
                                .count();
                            json!({
                                "script_url": s.script_url,
                                "filename": s.filename,
                                "size_bytes": s.size_bytes,
                                "endpoint_count": endpoint_count,
                                "truncated": s.truncated,
                                "third_party": s.third_party,
                                "sourcemap": s.sourcemap,
                                "traffic_id": s.traffic_id,
                            })
                        })
                        .collect();
                    let has_more = offset.saturating_add(items.len()) < total;
                    let next_offset = if has_more { offset + items.len() } else { total };
                    let v = json!({
                        "ok": true,
                        "enabled": true,
                        "site": site_origin,
                        "total": total,
                        "offset": offset,
                        "limit": limit,
                        "has_more": has_more,
                        "next_offset": next_offset,
                        "items": items,
                        "hint": "Inspect endpoints of a script via site_map(action='list_endpoints', site=..., script='<filename>') or endpoint_context for snippets."
                    });
                    return Ok(ToolResult::ok(to_bounded_string(v, "items")));
                }

                // list_endpoints
                let source = non_empty_str(&input, "source").unwrap_or_else(|| "all".to_string());
                let include_assets = input
                    .get("include_assets")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let q = non_empty_str(&input, "q").map(|s| s.to_ascii_lowercase());
                let path_prefix = non_empty_str(&input, "path_prefix");
                let status = input.get("status").and_then(Value::as_u64).map(|n| n as u16);
                let script_filter = non_empty_str(&input, "script");
                let category_filter = validate_category_tag_filter(
                    non_empty_str(&input, "category_tag").as_deref(),
                )
                .ok()
                .flatten();
                let endpoint_meta = store.site_endpoint_meta_snapshot(&chosen_key);

                let matching_script_nodes: Option<HashSet<String>> = script_filter.as_deref().map(|sq| {
                    let sql = sq.to_ascii_lowercase();
                    store
                        .site_scripts_snapshot(&chosen_key)
                        .into_iter()
                        .filter(|s| {
                            s.node_id == sq
                                || s.script_url == sq
                                || s.filename.to_ascii_lowercase().contains(&sql)
                                || s.script_url.to_ascii_lowercase().contains(&sql)
                        })
                        .map(|s| s.node_id)
                        .collect()
                });

                let mut eps: Vec<EndpointRecord> = store
                    .site_endpoints_snapshot(&chosen_key)
                    .into_iter()
                    .filter(|e| {
                        if e.asset && !include_assets {
                            return false;
                        }
                        match source.as_str() {
                            "js_only" if !(e.from_js && !e.from_traffic) => return false,
                            "requested_only" if !e.from_traffic => return false,
                            _ => {}
                        }
                        if let Some(ql) = &q
                            && !e.path.to_ascii_lowercase().contains(ql.as_str())
                            && !e.resolved_url.to_ascii_lowercase().contains(ql.as_str())
                        {
                            return false;
                        }
                        if let Some(pref) = &path_prefix
                            && !e.path.starts_with(pref.as_str())
                        {
                            return false;
                        }
                        if let Some(st) = status
                            && e.last_status != Some(st)
                            && !e.statuses.contains(&st)
                        {
                            return false;
                        }
                        if let Some(o) = &owner_filter
                            && !e.owners.contains(o)
                        {
                            return false;
                        }
                        if let Some(nodes) = &matching_script_nodes
                            && !e.js_set.iter().any(|id| nodes.contains(id))
                        {
                            return false;
                        }
                        if let Some(want) = category_filter.as_deref() {
                            let actual = endpoint_meta
                                .get(&e.key)
                                .map(|(tag, _)| tag.as_str())
                                .unwrap_or("other");
                            if actual != want {
                                return false;
                            }
                        }
                        true
                    })
                    .collect();
                eps.sort_by(|a, b| {
                    let ra = if a.from_traffic { 1u8 } else { 0u8 };
                    let rb = if b.from_traffic { 1u8 } else { 0u8 };
                    ra.cmp(&rb)
                        .then_with(|| a.path.cmp(&b.path))
                        .then_with(|| a.resolved_origin.cmp(&b.resolved_origin))
                });

                let total = eps.len();
                let start = offset.min(total);
                let end = start.saturating_add(limit).min(total);
                let items: Vec<Value> = eps[start..end]
                    .iter()
                    .map(|e| {
                        let inferred_from = if e.confidence == "callsite" {
                            Value::String("callsite".to_string())
                        } else {
                            Value::Null
                        };
                        let (category_tag, base_inferred) = endpoint_meta
                            .get(&e.key)
                            .cloned()
                            .unwrap_or_else(|| {
                                let method = e
                                    .methods
                                    .iter()
                                    .next()
                                    .map(String::as_str)
                                    .or(e.inferred_method.as_deref());
                                (
                                    crate::jsintel::eval::category_tag(&e.path, method).to_string(),
                                    false,
                                )
                            });
                        json!({
                            "path": e.path,
                            "url": e.resolved_url,
                            "methods": ep_methods(e),
                            "source": ep_source_str(e),
                            "query_keys": e.query_keys.iter().take(30).cloned().collect::<Vec<_>>(),
                            "last_status": e.last_status,
                            "param_hints": e.param_hints.iter().take(10).cloned().collect::<Vec<_>>(),
                            "inferred_from": inferred_from,
                            "category_tag": category_tag,
                            "base_inferred": base_inferred,
                        })
                    })
                    .collect();
                let has_more = offset.saturating_add(items.len()) < total;
                let next_offset = if has_more { offset + items.len() } else { total };
                let v = json!({
                    "ok": true,
                    "enabled": true,
                    "site": site_origin,
                    "matched_site": site_origin,
                    "total": total,
                    "offset": offset,
                    "limit": limit,
                    "has_more": has_more,
                    "next_offset": next_offset,
                    "items": items,
                    "hint": "source='js_only' lists JS paths never requested. Use site_map(action='endpoint_context', endpoints=[...]) for JS snippets; traffic_get / traffic_replay to inspect or replay."
                });
                Ok(ToolResult::ok(to_bounded_string(v, "items")))
            }
            "endpoint_context" => {
                let limit = input
                    .get("limit")
                    .and_then(Value::as_u64)
                    .unwrap_or(60)
                    .clamp(1, 200) as usize;
                let sites = store.site_summaries_filtered(bi_ref, sid_ref, site_param.as_deref(), project_ref);
                let ep_queries: Vec<String> = input
                    .get("endpoints")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(Value::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .take(20)
                            .map(str::to_string)
                            .collect()
                    })
                    .unwrap_or_default();
                let q_only = non_empty_str(&input, "q");

                let mut ordered: Vec<EndpointRecord> = Vec::new();
                let mut seen_ids: HashSet<String> = HashSet::new();
                let mut pool_eps: Vec<EndpointRecord> = Vec::new();
                for s in &sites {
                    pool_eps.extend(store.site_endpoints_snapshot(&s.site_key));
                }
                if let Some(o) = &owner_filter {
                    pool_eps.retain(|e| e.owners.contains(o));
                }

                if !ep_queries.is_empty() {
                    for eq in &ep_queries {
                        let mut matches: Vec<EndpointRecord> = Vec::new();
                        if eq.starts_with("http://") || eq.starts_with("https://") || eq.starts_with("ws://") || eq.starts_with("wss://") {
                            if let Some(o) = origin_of(eq) {
                                let p = normalize_path(&path_from_full_url(eq));
                                for e in &pool_eps {
                                    if (e.resolved_origin == o && e.path == p) || e.resolved_url == *eq {
                                        matches.push(e.clone());
                                    }
                                }
                            }
                        } else {
                            let clean_q = eq.split(['?', '#']).next().unwrap_or(eq).trim().to_string();
                            let clean_l = clean_q.to_ascii_lowercase();
                            let mut exact: Vec<EndpointRecord> = Vec::new();
                            let mut partial: Vec<EndpointRecord> = Vec::new();
                            for e in &pool_eps {
                                if e.path == clean_q {
                                    exact.push(e.clone());
                                } else if !clean_l.is_empty() && e.path.to_ascii_lowercase().contains(&clean_l) {
                                    partial.push(e.clone());
                                }
                            }
                            partial.sort_by(|a, b| a.path.cmp(&b.path));
                            matches.extend(exact);
                            matches.extend(partial);
                        }
                        for m in matches {
                            if seen_ids.insert(m.node_id.clone()) {
                                ordered.push(m);
                            }
                        }
                    }
                } else if let Some(q) = q_only {
                    let ql = q.to_ascii_lowercase();
                    let mut matched: Vec<EndpointRecord> = pool_eps
                        .into_iter()
                        .filter(|e| {
                            e.path.to_ascii_lowercase().contains(&ql)
                                || e.resolved_url.to_ascii_lowercase().contains(&ql)
                        })
                        .collect();
                    matched.sort_by(|a, b| a.path.cmp(&b.path).then_with(|| a.resolved_origin.cmp(&b.resolved_origin)));
                    for m in matched {
                        if seen_ids.insert(m.node_id.clone()) {
                            ordered.push(m);
                        }
                    }
                }

                let total = ordered.len();
                let start = offset.min(total);
                let end = start.saturating_add(limit).min(total);
                let items: Vec<Value> = ordered[start..end]
                    .iter()
                    .map(|e| {
                        let contexts: Vec<Value> = e
                            .snippets
                            .iter()
                            .take(3)
                            .map(|s| {
                                json!({
                                    "script_url": s.script_url,
                                    "snippet": s.snippet.chars().take(240).collect::<String>(),
                                    "line": s.line,
                                    "inferred_method": s.inferred_method,
                                })
                            })
                            .collect();
                        json!({
                            "path": e.path,
                            "url": e.resolved_url,
                            "methods": ep_methods(e),
                            "contexts": contexts,
                        })
                    })
                    .collect();
                let hint = if items.is_empty() {
                    "No matching endpoints with JS contexts; pass endpoints=[\"/api/...\"] or q='keyword' (endpoints come from list_endpoints)."
                } else {
                    "Each context shows the JS bundle call site snippet and inferred method; use traffic_get or traffic_replay to inspect real requests."
                };
                let v = json!({
                    "ok": true,
                    "enabled": true,
                    "total": total,
                    "items": items,
                    "hint": hint,
                });
                Ok(ToolResult::ok(to_bounded_string(v, "items")))
            }
            _ => Ok(ToolResult::error("invalid action")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agents::testing::TempDir;
    use crate::browser::BrowserManagerConfig;
    use crate::sitemap::ScriptSourceInput;
    use crate::traffic::{TrafficConfig, TrafficStore};
    use std::path::Path;

    fn test_ctx(dir: &Path, session: &str) -> ToolContext {
        ToolContext {
            caller_id: None,
            session_id: Some(session.to_string()),
            project_id: None,
            cwd: dir.to_path_buf(),
            bash_timeout_ms: 1_000,
            max_result_size_chars: 30_000,
            tool_output_dir: dir.join("tool-output"),
            parent_agent: None,
            parent_tool_use_id: None,
            subagent_event_tx: None,
            skills: None,
            tasks: None,
            tools: None,
            traffic: None,
        }
    }

    fn test_pool(dir: &Path) -> Arc<BrowserPool> {
        let traffic = Arc::new(TrafficStore::new(TrafficConfig::default()));
        Arc::new(BrowserPool::new(
            BrowserManagerConfig::default(),
            traffic,
            dir.join("profiles"),
            dir.join("screenshots"),
        ))
    }

    #[tokio::test]
    async fn site_map_category_tag_filters_endpoints_and_groups() {
        let dir = TempDir::new("sitemap-category-tag");
        let pool = test_pool(dir.path());
        let store = pool.sitemap_store();
        let source = r#"
fetch("/api/user/list");
fetch("/api/user/export");
fetch("/api/auth/login");
fetch("/api/user/delete");
"#;
        let touched = store.ingest_script_source(ScriptSourceInput {
            script_url: "https://t.test/app.js".to_string(),
            origin: "https://t.test".to_string(),
            source: source.to_string(),
            session_id: Some("s1".to_string()),
            project_id: None,
            instance_key: "session:s1".to_string(),
            extra_endpoints: Vec::new(),
        });
        assert!(touched >= 4, "touched endpoints: {touched}");

        let tool = SiteMapTool::with_pool(Arc::clone(&pool));
        let ctx = test_ctx(dir.path(), "s1");
        let schema = tool.input_schema();
        assert_eq!(
            schema["properties"]["category_tag"]["enum"],
            json!(["list", "get", "add", "update", "delete", "export", "upload", "auth", "other"])
        );

        // Invalid tags are rejected before execution.
        let bad = json!({
            "action": "list_endpoints",
            "site": "https://t.test",
            "category_tag": "bogus",
        });
        assert!(tool.validate_input(&bad, &ctx).is_err());
        let res = tool.call(bad, &ctx).await.unwrap();
        assert!(res.is_error, "{}", res.content);

        // list_endpoints filtered by semantic tag.
        let res = tool
            .call(
                json!({
                    "action": "list_endpoints",
                    "site": "https://t.test",
                    "source": "js_only",
                    "category_tag": "export",
                }),
                &ctx,
            )
            .await
            .unwrap();
        assert!(!res.is_error, "{}", res.content);
        let value: Value = serde_json::from_str(&res.content).unwrap();
        let items = value["items"].as_array().expect("items");
        assert!(!items.is_empty(), "{}", res.content);
        assert!(
            items.iter().all(|i| i["category_tag"] == "export"),
            "{}",
            res.content
        );
        assert!(items.iter().any(|i| i["path"] == "/api/user/export"));
        assert!(items.iter().all(|i| i["base_inferred"] == false));

        // list_groups (tree_json_with_category_tag), flat mode via q.
        let res = tool
            .call(
                json!({
                    "action": "list_groups",
                    "site": "https://t.test",
                    "source": "js_only",
                    "category_tag": "auth",
                    "q": "login",
                }),
                &ctx,
            )
            .await
            .unwrap();
        assert!(!res.is_error, "{}", res.content);
        let value: Value = serde_json::from_str(&res.content).unwrap();
        let entries = value["entries"].as_array().expect("entries");
        assert!(!entries.is_empty(), "{}", res.content);
        assert!(
            entries
                .iter()
                .all(|e| e["node"]["endpoint"]["category_tag"] == "auth"),
            "{}",
            res.content
        );
        assert!(entries.iter().any(|e| e["path"] == "/api/auth/login"));

        // Old requests without category_tag keep working and see every endpoint.
        let res = tool
            .call(
                json!({
                    "action": "list_endpoints",
                    "site": "https://t.test",
                    "source": "js_only",
                }),
                &ctx,
            )
            .await
            .unwrap();
        assert!(!res.is_error, "{}", res.content);
        let value: Value = serde_json::from_str(&res.content).unwrap();
        assert!(value["total"].as_u64().unwrap_or(0) >= 4, "{}", res.content);
    }
}
