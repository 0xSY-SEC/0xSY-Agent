//! Gateway model catalog: `GET {base_url}/v1/models`.
//!
//! The catalog is fetched once at web startup with a short timeout. Gateway responses carry
//! Anthropic-ish entries (`id`, `display_name`, `reasoning_levels`, ...) plus extra OpenAI-ish
//! fields, so only the fields the UI needs are extracted. Any failure simply yields an empty
//! catalog; startup never fails because of it.

use crate::config::Config;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashSet;
use std::time::Duration;

/// Timeout for the model catalog request.
pub const MODELS_TIMEOUT: Duration = Duration::from_secs(5);
/// Reasoning levels used when a model entry is synthesized for the configured model.
pub const DEFAULT_REASONING_LEVELS: &[&str] = &["none", "low", "high", "max"];
/// Anthropic API base URL used when no gateway base URL is configured.
pub const ANTHROPIC_DEFAULT_BASE_URL: &str = "https://api.anthropic.com";
/// Anthropic API version header sent with the catalog request.
pub const ANTHROPIC_VERSION: &str = "2023-06-01";

/// One entry of the model catalog exposed by `GET /api/meta`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelCatalogEntry {
    pub id: String,
    /// Source channel slug derived from the model id routing prefix (e.g. `deepseek`).
    pub provider: String,
    pub display_name: String,
    pub reasoning_levels: Vec<String>,
}

/// Last `/`-separated segment of a model id (used as the fallback display name).
pub fn last_path_segment(model_id: &str) -> String {
    let trimmed = model_id.trim();
    let segment = trimmed.rsplit('/').next().unwrap_or(trimmed).trim();
    if segment.is_empty() {
        trimmed.to_string()
    } else {
        segment.to_string()
    }
}

/// Derive the source channel slug for a model id.
///
/// Gateway model ids carry a routing prefix (`deepseek/model`, `minimax-cn/model`, ...); the
/// first `/`-separated segment identifies the channel. Ids without a `/` come from plain model
/// endpoints, so `owned_by` identifies the owner when present.
pub fn derive_provider(id: &str, owned_by: Option<&str>) -> String {
    let trimmed = id.trim();
    if let Some((prefix, _)) = trimmed.split_once('/') {
        let prefix = prefix.trim();
        if !prefix.is_empty() {
            return prefix.to_string();
        }
    }
    owned_by
        .map(str::trim)
        .filter(|owner| !owner.is_empty())
        .unwrap_or_default()
        .to_string()
}

/// Synthesize a catalog entry for a model id: display name from the last path segment and
/// the default reasoning levels.
pub fn synthesize_model_entry(model_id: &str) -> ModelCatalogEntry {
    ModelCatalogEntry {
        id: model_id.to_string(),
        provider: derive_provider(model_id, None),
        display_name: last_path_segment(model_id),
        reasoning_levels: DEFAULT_REASONING_LEVELS.iter().map(|level| level.to_string()).collect(),
    }
}

/// Parse a `/v1/models` response body into catalog entries.
///
/// Reasoning levels come from `reasoning_levels` when non-empty, then from
/// `supported_reasoning_levels[].effort`, and fall back to `["none"]`.
pub fn parse_model_catalog(body: &Value) -> Vec<ModelCatalogEntry> {
    let Some(data) = body.get("data").and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut seen = HashSet::new();
    let mut entries = Vec::with_capacity(data.len());
    for item in data {
        let Some(id) = item
            .get("id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|id| !id.is_empty())
        else {
            continue;
        };
        if !seen.insert(id.to_string()) {
            continue;
        }
        let display_name = item
            .get("display_name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| last_path_segment(id));
        let provider = derive_provider(id, item.get("owned_by").and_then(Value::as_str));

        let mut levels: Vec<String> = item
            .get("reasoning_levels")
            .and_then(Value::as_array)
            .map(|list| {
                list.iter()
                    .filter_map(Value::as_str)
                    .map(str::trim)
                    .filter(|level| !level.is_empty())
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        if levels.is_empty() {
            levels = item
                .get("supported_reasoning_levels")
                .and_then(Value::as_array)
                .map(|list| {
                    list.iter()
                        .filter_map(|level| level.get("effort").and_then(Value::as_str))
                        .map(str::trim)
                        .filter(|level| !level.is_empty())
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default();
        }
        if levels.is_empty() {
            levels.push("none".to_string());
        }
        // Keep only the first occurrence of each level, preserving order.
        let mut seen_levels = HashSet::new();
        levels.retain(|level| seen_levels.insert(level.clone()));

        entries.push(ModelCatalogEntry {
            id: id.to_string(),
            provider,
            display_name,
            reasoning_levels: levels,
        });
    }
    entries
}

/// Ensure `configured` is present in the catalog, synthesizing an entry when it is absent.
pub fn ensure_configured_model(entries: &mut Vec<ModelCatalogEntry>, configured: &str) {
    let configured = configured.trim();
    if configured.is_empty() || entries.iter().any(|entry| entry.id == configured) {
        return;
    }
    entries.push(synthesize_model_entry(configured));
}

/// Build the catalog URL from a configured base URL (trailing slashes tolerated; a base that
/// already ends with `/v1` is not doubled).
pub fn models_url(base_url: Option<&str>) -> String {
    let base = base_url
        .map(str::trim)
        .filter(|base| !base.is_empty())
        .unwrap_or(ANTHROPIC_DEFAULT_BASE_URL)
        .trim_end_matches('/');
    if base.ends_with("/v1") {
        format!("{base}/models")
    } else {
        format!("{base}/v1/models")
    }
}

/// Fetch the gateway model catalog (`GET {base_url}/v1/models`).
pub async fn fetch_model_catalog(cfg: &Config) -> Result<Vec<ModelCatalogEntry>, String> {
    let url = models_url(cfg.base_url.as_deref());
    let client = reqwest::Client::builder()
        .timeout(MODELS_TIMEOUT)
        .build()
        .map_err(|err| format!("cannot build HTTP client: {err}"))?;
    let mut request = client
        .get(&url)
        .header("anthropic-version", ANTHROPIC_VERSION)
        .header("accept", "application/json");
    if let Some(api_key) = cfg.api_key.as_deref().map(str::trim).filter(|key| !key.is_empty()) {
        request = request.header("x-api-key", api_key);
    }
    let response = request.send().await.map_err(|err| format!("GET {url} failed: {err}"))?;
    let status = response.status();
    if !status.is_success() {
        return Err(format!("GET {url} returned HTTP {status}"));
    }
    let body: Value = response
        .json()
        .await
        .map_err(|err| format!("GET {url} returned invalid JSON: {err}"))?;
    Ok(parse_model_catalog(&body))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_reasoning_levels_and_falls_back_in_order() {
        let body = json!({
            "data": [
                {
                    "id": "vendor/model-a",
                    "display_name": "Vendor Model A",
                    "reasoning": true,
                    "reasoning_levels": ["none", "low", "high", "max"],
                    "supported_reasoning_levels": [{"effort": "none"}, {"effort": "low"}],
                    "object": "model"
                },
                {
                    "id": "minimax/MiniMax-M4",
                    "reasoning": true,
                    "supported_reasoning_levels": [{"effort": "low"}, {"effort": "high"}]
                },
                {
                    "id": "minimax/MiniMax-M3",
                    "display_name": "MiniMax-M3",
                    "reasoning": true,
                    "reasoning_levels": [],
                    "supported_reasoning_levels": []
                },
                {"id": "plain/model", "display_name": "Plain"},
                {"display_name": "missing id is skipped"}
            ]
        });
        let entries = parse_model_catalog(&body);
        assert_eq!(entries.len(), 4);

        assert_eq!(entries[0].id, "vendor/model-a");
        assert_eq!(entries[0].display_name, "Vendor Model A");
        assert_eq!(entries[0].provider, "vendor");
        assert_eq!(entries[0].reasoning_levels, vec!["none", "low", "high", "max"]);

        // Missing display_name → last path segment; levels from supported_reasoning_levels.
        assert_eq!(entries[1].id, "minimax/MiniMax-M4");
        assert_eq!(entries[1].display_name, "MiniMax-M4");
        assert_eq!(entries[1].provider, "minimax");
        assert_eq!(entries[1].reasoning_levels, vec!["low", "high"]);

        // Empty level lists → ["none"].
        assert_eq!(entries[2].reasoning_levels, vec!["none"]);

        // No reasoning fields at all → ["none"].
        assert_eq!(entries[3].display_name, "Plain");
        assert_eq!(entries[3].reasoning_levels, vec!["none"]);

        assert!(parse_model_catalog(&json!({})).is_empty());
        assert!(parse_model_catalog(&json!({"data": "nope"})).is_empty());
    }

    #[test]
    fn configured_model_is_synthesized_when_absent() {
        let mut entries = vec![ModelCatalogEntry {
            id: "vendor/model-a".into(),
            provider: "vendor".into(),
            display_name: "Vendor Model A".into(),
            reasoning_levels: vec!["none".into(), "low".into()],
        }];
        ensure_configured_model(&mut entries, "team/gw/model-x");
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[1].id, "team/gw/model-x");
        assert_eq!(entries[1].display_name, "model-x");
        assert_eq!(entries[1].provider, "team");
        assert_eq!(entries[1].reasoning_levels, vec!["none", "low", "high", "max"]);

        // Existing entry is not duplicated.
        ensure_configured_model(&mut entries, "vendor/model-a");
        assert_eq!(entries.len(), 2);
        // Blank configured model is ignored.
        ensure_configured_model(&mut entries, "  ");
        assert_eq!(entries.len(), 2);
    }

    #[test]
    fn provider_comes_from_routing_prefix_then_owned_by() {
        let body = json!({
            "data": [
                {"id": "vendor/model-a"},
                {"id": "minimax/MiniMax-M4"},
                {"id": "group/deepseek1017", "owned_by": "remote-magpie"},
                {"id": "plainmodel", "owned_by": "acme"},
                {"id": "noslash"}
            ]
        });
        let entries = parse_model_catalog(&body);
        let providers: Vec<&str> = entries.iter().map(|entry| entry.provider.as_str()).collect();
        assert_eq!(providers, vec!["vendor", "minimax", "group", "acme", ""]);

        // The routing prefix wins over owned_by (group/deepseek1017 is owned by remote-magpie).
        assert_eq!(derive_provider("vendor/model-a", None), "vendor");
        assert_eq!(derive_provider("group/deepseek1017", Some("remote-magpie")), "group");
        assert_eq!(derive_provider("remote-magpie/zhiqi-abc/deepseek/model-x", None), "remote-magpie");
        assert_eq!(derive_provider("plainmodel", Some("acme")), "acme");
        assert_eq!(derive_provider("noslash", None), "");
        assert_eq!(derive_provider("  ", Some("  ")), "");
    }

    #[test]
    fn models_url_handles_default_and_v1_bases() {
        assert_eq!(models_url(None), "https://api.anthropic.com/v1/models");
        assert_eq!(models_url(Some("http://127.0.0.1:4010")), "http://127.0.0.1:4010/v1/models");
        assert_eq!(models_url(Some("http://127.0.0.1:4010/")), "http://127.0.0.1:4010/v1/models");
        assert_eq!(models_url(Some("http://127.0.0.1:4010/v1")), "http://127.0.0.1:4010/v1/models");
    }

    #[tokio::test]
    async fn fetch_sends_the_expected_headers_and_parses_the_response() {
        use axum::extract::State;
        use axum::http::{HeaderMap, StatusCode};
        use axum::routing::get;
        use axum::{Json, Router};

        async fn models(State(expected_key): State<String>, headers: HeaderMap) -> (StatusCode, Json<Value>) {
            let key = headers.get("x-api-key").and_then(|v| v.to_str().ok());
            let version = headers.get("anthropic-version").and_then(|v| v.to_str().ok());
            if key != Some(expected_key.as_str()) || version != Some(ANTHROPIC_VERSION) {
                return (StatusCode::UNAUTHORIZED, Json(json!({"error": "bad headers"})));
            }
            (
                StatusCode::OK,
                Json(json!({"data": [{
                    "id": "vendor/model-a",
                    "display_name": "Vendor Model A",
                    "reasoning_levels": ["none", "low", "high", "max"]
                }]})),
            )
        }

        let app = Router::new()
            .route("/v1/models", get(models))
            .with_state("sk-test-key".to_string());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let cfg = Config {
            base_url: Some(format!("http://{addr}")),
            api_key: Some("sk-test-key".into()),
            ..Config::default()
        };
        let entries = fetch_model_catalog(&cfg).await.unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].id, "vendor/model-a");
        assert_eq!(entries[0].display_name, "Vendor Model A");
        assert_eq!(entries[0].provider, "vendor");
        assert_eq!(entries[0].reasoning_levels, vec!["none", "low", "high", "max"]);

        // Wrong credentials surface as an error (handle: empty catalog, never a crash).
        let bad = Config { api_key: Some("wrong".into()), ..cfg };
        assert!(fetch_model_catalog(&bad).await.is_err());

        server.abort();
    }
}
