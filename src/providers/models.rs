//! Gateway model catalog: `GET {base_url}/v1/models`.
//!
//! The catalog is fetched once at web startup with a short timeout. Gateway responses carry
//! Anthropic-ish entries (`id`, `display_name`, `reasoning_levels`, ...) plus extra OpenAI-ish
//! fields, so only the fields the UI needs are extracted. Any failure simply yields an empty
//! catalog; startup never fails because of it.

use crate::config::{Config, ModelLimits};
use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;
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
    /// Context window in tokens (first positive gateway value among `context_window`,
    /// `context_length` and `max_input_tokens`), falling back to the ZCode built-in table when
    /// the gateway omits it; `None` when neither source provides one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_window: Option<usize>,
    /// Maximum output tokens advertised by the gateway (`max_output_tokens`), falling back to
    /// the ZCode built-in table when absent or invalid; `None` when neither source provides one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_output_tokens: Option<usize>,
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

/// Limits contributed by one or more matching ZCode model rules.
///
/// A field is `Some` only when at least one matching rule provided it; rules that omit a field
/// leave the running value intact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ModelRuleLimits {
    pub context_window: Option<usize>,
    pub max_output_tokens: Option<usize>,
}

/// One compiled entry of the embedded ZCode model capability table.
struct CompiledRule {
    regex: Regex,
    limits: ModelRuleLimits,
}

/// Embedded copy of ZCode's built-in model capability rules (ordered; later matches win).
const ZCODE_MODEL_RULES_JSON: &str = include_str!("zcode_model_rules.json");

/// Parse and compile the embedded ZCode rules once, keeping the original rule order.
///
/// Malformed JSON or an invalid regex logs a warning and skips the affected rule/table rather
/// than panicking: the capability table is a best-effort metadata source.
fn compiled_zcode_rules() -> &'static [CompiledRule] {
    static RULES: OnceLock<Vec<CompiledRule>> = OnceLock::new();
    RULES.get_or_init(|| {
        let raw: Value = match serde_json::from_str(ZCODE_MODEL_RULES_JSON) {
            Ok(value) => value,
            Err(err) => {
                tracing::warn!(%err, "failed to parse embedded ZCode model rules; model limits table is empty");
                return Vec::new();
            }
        };
        let Some(rules) = raw.get("rules").and_then(Value::as_array) else {
            tracing::warn!("embedded ZCode model rules JSON has no `rules` array; model limits table is empty");
            return Vec::new();
        };
        let mut compiled = Vec::with_capacity(rules.len());
        for (index, rule) in rules.iter().enumerate() {
            let Some(pattern) = rule.get("model_match").and_then(Value::as_str) else {
                tracing::warn!(index, "skipping ZCode model rule without a `model_match` string");
                continue;
            };
            let regex = match RegexBuilder::new(&format!("^(?:{pattern})$"))
                .case_insensitive(true)
                .build()
            {
                Ok(regex) => regex,
                Err(err) => {
                    tracing::warn!(index, pattern, %err, "skipping ZCode model rule with an invalid pattern");
                    continue;
                }
            };
            compiled.push(CompiledRule {
                regex,
                limits: ModelRuleLimits {
                    context_window: positive_token_count(rule.get("context_window")),
                    max_output_tokens: positive_token_count(rule.get("max_output_tokens")),
                },
            });
        }
        compiled
    })
}

/// Look up ZCode's built-in capability table for a model id.
///
/// Rules are tested in order with a full match `^(?:pattern)$` (case-insensitive, mirroring
/// ZCode's JS `i` flag); each matching rule overlays the fields it provides onto the running
/// result, so later matching rules win and omitted fields keep earlier values. Blank ids and
/// ids not matched by any specific rule yield `None` — there is deliberately no `.*` catch-all
/// rule, so unknown models never inherit a fabricated 1M context window and autocompact falls
/// back to the flat `auto_compact_threshold_tokens` setting.
pub fn lookup_zcode_model_limits(model_id: &str) -> Option<ModelRuleLimits> {
    let id = model_id.trim();
    if id.is_empty() {
        return None;
    }
    let mut limits = ModelRuleLimits::default();
    for rule in compiled_zcode_rules() {
        if !rule.regex.is_match(id) {
            continue;
        }
        if let Some(context_window) = rule.limits.context_window {
            limits.context_window = Some(context_window);
        }
        if let Some(max_output_tokens) = rule.limits.max_output_tokens {
            limits.max_output_tokens = Some(max_output_tokens);
        }
    }
    (limits.context_window.is_some() || limits.max_output_tokens.is_some()).then_some(limits)
}

/// Synthesize a catalog entry for a model id: display name from the last path segment, the
/// default reasoning levels, and limits from ZCode's built-in capability table when available.
pub fn synthesize_model_entry(model_id: &str) -> ModelCatalogEntry {
    let limits = lookup_zcode_model_limits(model_id);
    ModelCatalogEntry {
        id: model_id.to_string(),
        provider: derive_provider(model_id, None),
        display_name: last_path_segment(model_id),
        reasoning_levels: DEFAULT_REASONING_LEVELS.iter().map(|level| level.to_string()).collect(),
        context_window: limits.and_then(|limits| limits.context_window),
        max_output_tokens: limits.and_then(|limits| limits.max_output_tokens),
    }
}

/// Extract a positive integer token count from a JSON number (`u64` or integral `f64`).
/// Missing, zero, negative, fractional or non-numeric values yield `None`.
fn positive_token_count(value: Option<&Value>) -> Option<usize> {
    let value = value?;
    let count = if let Some(n) = value.as_u64() {
        usize::try_from(n).ok()
    } else if let Some(f) = value.as_f64() {
        (f.is_finite() && f.fract() == 0.0 && (0.0..=usize::MAX as f64).contains(&f))
            .then_some(f as usize)
    } else {
        None
    }?;
    (count > 0).then_some(count)
}

/// Parse a `/v1/models` response body into catalog entries.
///
/// Reasoning levels come from `reasoning_levels` when non-empty, then from
/// `supported_reasoning_levels[].effort`, and fall back to `["none"]`. Missing context-window
/// or max-output metadata is filled from the ZCode built-in table (gateway values win).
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

        let mut context_window = ["context_window", "context_length", "max_input_tokens"]
            .iter()
            .find_map(|key| positive_token_count(item.get(*key)));
        let mut max_output_tokens = positive_token_count(item.get("max_output_tokens"));
        // The gateway may omit metadata for some models (9/115 in the reference catalog);
        // ZCode's built-in catalog supplies defaults for missing fields only, so gateway
        // values always win.
        if (context_window.is_none() || max_output_tokens.is_none())
            && let Some(limits) = lookup_zcode_model_limits(id)
        {
            if context_window.is_none() {
                context_window = limits.context_window;
            }
            if max_output_tokens.is_none() {
                max_output_tokens = limits.max_output_tokens;
            }
        }

        entries.push(ModelCatalogEntry {
            id: id.to_string(),
            provider,
            display_name,
            reasoning_levels: levels,
            context_window,
            max_output_tokens,
        });
    }
    entries
}

/// Merge context-window metadata from catalog entries into `target`, inserting only model ids
/// that are not already present so user settings overrides win. Entries without a positive
/// `context_window` carry no metadata and are skipped.
pub fn merge_catalog_model_limits(
    target: &mut HashMap<String, ModelLimits>,
    entries: &[ModelCatalogEntry],
) {
    for entry in entries {
        let Some(context_window) = entry.context_window.filter(|window| *window > 0) else {
            continue;
        };
        let id = entry.id.trim();
        if id.is_empty() || target.contains_key(id) {
            continue;
        }
        let max_output_tokens = entry.max_output_tokens.filter(|tokens| *tokens > 0);
        target.insert(id.to_string(), ModelLimits { context_window, max_output_tokens });
    }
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
            context_window: Some(200_000),
            max_output_tokens: Some(8_192),
        }];
        ensure_configured_model(&mut entries, "team/gw/model-x");
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[1].id, "team/gw/model-x");
        assert_eq!(entries[1].display_name, "model-x");
        assert_eq!(entries[1].provider, "team");
        assert_eq!(entries[1].reasoning_levels, vec!["none", "low", "high", "max"]);
        // No specific ZCode rule matches `team/gw/model-x`: no fabricated 1M/128k defaults.
        assert_eq!(entries[1].context_window, None);
        assert_eq!(entries[1].max_output_tokens, None);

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
    fn parses_context_window_and_max_output_tokens_with_fallbacks() {
        let body = json!({
            "data": [
                {
                    "id": "vendor/m1",
                    "context_window": 1000000,
                    "max_input_tokens": 900000,
                    "max_output_tokens": 384000
                },
                {"id": "vendor/m2", "context_length": 200000.0, "max_output_tokens": 8192},
                {"id": "vendor/m3", "context_window": 0, "context_length": 128000, "max_output_tokens": 0},
                {"id": "vendor/m4", "context_window": -5, "max_input_tokens": 64000, "max_output_tokens": "nope"},
                {"id": "vendor/m5", "context_window": "bad", "context_length": 0, "max_input_tokens": 0},
                {"id": "vendor/m6", "context_window": 1000.5, "max_output_tokens": -1},
                {"id": "vendor/m7"}
            ]
        });
        let entries = parse_model_catalog(&body);
        assert_eq!(entries.len(), 7);

        assert_eq!(entries[0].context_window, Some(1_000_000));
        assert_eq!(entries[0].max_output_tokens, Some(384_000));

        // `context_length` fallback, including integral float numbers.
        assert_eq!(entries[1].context_window, Some(200_000));
        assert_eq!(entries[1].max_output_tokens, Some(8_192));

        // Zero `context_window` falls through to the next key; unknown model without a
        // specific ZCode rule leaves missing fields as None (no catch-all defaults).
        assert_eq!(entries[2].context_window, Some(128_000));
        assert_eq!(entries[2].max_output_tokens, None);

        // Negative `context_window` falls through to `max_input_tokens`.
        assert_eq!(entries[3].context_window, Some(64_000));
        assert_eq!(entries[3].max_output_tokens, None);

        // Invalid/zero gateway metadata counts as missing; without ZCode rule hits both fields are None.
        assert_eq!(entries[4].context_window, None);
        assert_eq!(entries[4].max_output_tokens, None);
        assert_eq!(entries[5].context_window, None);
        assert_eq!(entries[5].max_output_tokens, None);
        assert_eq!(entries[6].context_window, None);
        assert_eq!(entries[6].max_output_tokens, None);

        // Synthesized entries for unknown models also leave limits None; known ZCode models get table values.
        let synthesized = synthesize_model_entry("vendor/m1");
        assert_eq!(synthesized.context_window, None);
        assert_eq!(synthesized.max_output_tokens, None);
        let known = synthesize_model_entry("glm-5.1");
        assert_eq!(known.context_window, Some(200_000));
        assert_eq!(known.max_output_tokens, Some(64_000));
    }

    #[test]
    fn catalog_metadata_fills_zcode_defaults_and_serializes_only_when_present() {
        let body = json!({
            "data": [
                {"id": "vendor/with-meta", "context_window": 1000000, "max_output_tokens": 384000},
                {"id": "vendor/no-meta"},
                {"id": "glm-5.1"}
            ]
        });
        let entries = parse_model_catalog(&body);
        let serialized = serde_json::to_value(&entries).unwrap();
        assert_eq!(serialized[0]["context_window"], 1_000_000);
        assert_eq!(serialized[0]["max_output_tokens"], 384_000);
        // Model without gateway metadata and without a specific ZCode rule stays None (omitted).
        assert!(serialized[1].get("context_window").is_none(), "{serialized}");
        assert!(serialized[1].get("max_output_tokens").is_none(), "{serialized}");
        // Model matched by a specific ZCode rule still gets that rule's limits.
        assert_eq!(serialized[2]["context_window"], 200_000);
        assert_eq!(serialized[2]["max_output_tokens"], 64_000);

        // Fields stay omitted when an entry truly has no metadata.
        let bare = ModelCatalogEntry {
            id: "vendor/bare".into(),
            provider: String::new(),
            display_name: "bare".into(),
            reasoning_levels: vec!["none".into()],
            context_window: None,
            max_output_tokens: None,
        };
        let bare_json = serde_json::to_value(&bare).unwrap();
        assert!(bare_json.get("context_window").is_none());
        assert!(bare_json.get("max_output_tokens").is_none());
    }

    #[test]
    fn merge_catalog_model_limits_keeps_existing_settings_overrides() {
        let body = json!({
            "data": [
                {"id": "vendor/m1", "context_window": 1000000, "max_output_tokens": 384000},
                {"id": "vendor/m2", "context_window": 200000, "max_output_tokens": 0},
                {"id": "vendor/no-meta"}
            ]
        });
        let entries = parse_model_catalog(&body);
        let mut limits = HashMap::from([(
            "vendor/m1".to_string(),
            ModelLimits { context_window: 200_000, max_output_tokens: Some(8_192) },
        )]);
        merge_catalog_model_limits(&mut limits, &entries);
        assert_eq!(
            limits.get("vendor/m1"),
            Some(&ModelLimits { context_window: 200_000, max_output_tokens: Some(8_192) }),
            "an existing settings override must not be overwritten by catalog metadata"
        );
        assert_eq!(
            limits.get("vendor/m2"),
            Some(&ModelLimits { context_window: 200_000, max_output_tokens: None }),
            "zero gateway max_output_tokens without a specific ZCode rule stays None"
        );
        assert_eq!(
            limits.get("vendor/no-meta"),
            None,
            "gateway entries without metadata and no specific ZCode rule are not inserted"
        );
    }

    #[test]
    fn zcode_model_limits_lookup_follows_rule_order_and_overlays_fields() {
        // Ids that only matched the removed `.*` rule now resolve to None.
        assert_eq!(lookup_zcode_model_limits("group/deepseek1017"), None);
        assert_eq!(
            lookup_zcode_model_limits("remote-magpie/x/deepseek/deepseek-v4.1-flash"),
            Some(ModelRuleLimits {
                context_window: None,
                max_output_tokens: Some(384_000),
            })
        );
        // `.*gpt-5\.4.*` supplies context_window only; max_output_tokens is None (not inherited
        // from a `.*` default).
        assert_eq!(
            lookup_zcode_model_limits("gpt-5.4"),
            Some(ModelRuleLimits {
                context_window: Some(1_050_000),
                max_output_tokens: None,
            })
        );
        assert_eq!(
            lookup_zcode_model_limits("glm-5.1"),
            Some(ModelRuleLimits {
                context_window: Some(200_000),
                max_output_tokens: Some(64_000),
            })
        );
        // Matching is case-insensitive (mirrors ZCode's JS `i` flag).
        assert_eq!(
            lookup_zcode_model_limits("DeepSeek-V4.1-Flash"),
            Some(ModelRuleLimits {
                context_window: None,
                max_output_tokens: Some(384_000),
            })
        );
        // Surrounding whitespace is trimmed; blank ids and unmatched ids have no limits.
        assert_eq!(
            lookup_zcode_model_limits("  gpt-5.4  "),
            lookup_zcode_model_limits("gpt-5.4")
        );
        assert_eq!(lookup_zcode_model_limits(""), None);
        assert_eq!(lookup_zcode_model_limits("   "), None);
        assert_eq!(lookup_zcode_model_limits("totally-unknown-model-12345"), None);
    }

    #[test]
    fn gateway_metadata_wins_over_zcode_table_in_parse_model_catalog() {
        let body = json!({
            "data": [
                {"id": "gpt-5.4", "context_window": 555000, "max_output_tokens": 7777},
                {"id": "gpt-5.4-pro", "context_window": 555000}
            ]
        });
        let entries = parse_model_catalog(&body);
        assert_eq!(entries[0].id, "gpt-5.4");
        assert_eq!(entries[0].context_window, Some(555_000));
        assert_eq!(entries[0].max_output_tokens, Some(7_777));
        // Missing gateway fields are filled from the ZCode table per field only when a rule supplies them.
        assert_eq!(entries[1].id, "gpt-5.4-pro");
        assert_eq!(entries[1].context_window, Some(555_000));
        assert_eq!(entries[1].max_output_tokens, None);
    }

    #[test]
    fn synthesize_model_entry_fills_limits_from_zcode_table() {
        let unknown = synthesize_model_entry("vendor/unknown-model-xyz");
        assert_eq!(unknown.context_window, None);
        assert_eq!(unknown.max_output_tokens, None);
        let known = synthesize_model_entry("glm-5.1");
        assert_eq!(known.context_window, Some(200_000));
        assert_eq!(known.max_output_tokens, Some(64_000));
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
