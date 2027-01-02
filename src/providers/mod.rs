pub mod llm;
pub mod models;
pub mod openai;

pub use llm::{
    LlmClient, LlmError, LlmFactory, LlmProvider, LlmRetryConfig, LlmRetryNotice, LlmTurnRequest,
    LlmTurnResponse, RetryCallback, RetrySleepFn, TextCallback, ThinkingCallback,
    build_message_params, is_context_overflow_error, system_prompt_to_blocks, thinking_budget_for,
};
pub use models::{
    DEFAULT_REASONING_LEVELS, ModelCatalogEntry, ModelRuleLimits, ensure_configured_model,
    fetch_model_catalog, lookup_zcode_model_limits, merge_catalog_model_limits,
    parse_model_catalog, synthesize_model_entry,
};
pub use openai::OpenAiClient;

use crate::config::{Config, oxsy_home_dir};
use anthropic::types::messages::{ContentBlockParam, MessageContentParam, MessageParam};
use std::sync::Arc;

/// Normalize the wire message list produced by `AgentContext::request_messages()`.
///
/// `request_messages()` prepends the user-context meta message (`<system-reminder>` with
/// CLAUDE.md + current date) at index 0, which (a) creates two consecutive `user` messages
/// (rejected by strict Anthropic-compatible gateways such as Bedrock) and (b) puts the
/// volatile date at the start of the conversation, invalidating the whole prompt-cache prefix
/// on a date rollover. The providers call this helper before building the API request:
///
/// * the leading meta message is removed from index 0 when the next message is the user's
///   actual `user` turn;
/// * the meta text is appended to the trailing `user` message (after any `tool_result`
///   blocks, keeping the legal block order) or pushed as a trailing `user` message when the
///   conversation ends with an assistant turn — never producing consecutive `user` messages.
///
/// Messages that do not start with the meta reminder are returned unchanged.
pub fn normalize_request_messages(messages: &[MessageParam]) -> Vec<MessageParam> {
    if messages.len() < 2 || messages[1].kind() != "user" {
        return messages.to_vec();
    }
    let Some(meta_text) = leading_meta_text(&messages[0]) else {
        return messages.to_vec();
    };
    let mut out: Vec<MessageParam> = messages[1..].to_vec();
    match out.last_mut() {
        Some(MessageParam::User(user)) => match &mut user.content {
            MessageContentParam::Text(text) => {
                if text.trim().is_empty() {
                    *text = meta_text;
                } else {
                    text.push_str("\n\n");
                    text.push_str(&meta_text);
                }
            }
            MessageContentParam::Blocks(blocks) => {
                blocks.push(ContentBlockParam::text(meta_text));
            }
            _ => {
                out.push(MessageParam::user(meta_text));
            }
        },
        _ => out.push(MessageParam::user(meta_text)),
    }
    out
}

/// Text of the leading `<system-reminder>` user-context meta message, if `message` is one.
fn leading_meta_text(message: &MessageParam) -> Option<String> {
    if message.kind() != "user" {
        return None;
    }
    let MessageContentParam::Text(text) = message.content()?.as_ref().clone() else {
        return None;
    };
    let trimmed = text.trim();
    if trimmed.starts_with("<system-reminder>\nAs you answer the user's questions, you can use the following context:")
        && trimmed.ends_with("</system-reminder>")
    {
        Some(text)
    } else {
        None
    }
}

/// LLM backend family selected for a configuration / model id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProviderKind {
    Anthropic,
    OpenAI,
}

/// Parse a provider name (`"openai"` / `"anthropic"`, case-insensitive) into a [`ProviderKind`].
/// Unknown or blank names yield `None` (ignored by callers).
pub fn provider_kind_from_name(name: &str) -> Option<ProviderKind> {
    match name.trim().to_ascii_lowercase().as_str() {
        "openai" => Some(ProviderKind::OpenAI),
        "anthropic" => Some(ProviderKind::Anthropic),
        _ => None,
    }
}

/// Extract `"provider"` from a `settings.json` document (pure helper for tests).
pub fn provider_kind_from_settings_text(text: &str) -> Option<ProviderKind> {
    let value: serde_json::Value = serde_json::from_str(text).ok()?;
    let raw = value.get("provider")?.as_str()?;
    provider_kind_from_name(raw)
}

/// Pure core provider selection: `openai/` model prefix (priority 1) beats `env_provider`
/// (`OXSY_PROVIDER`, priority 2); otherwise defaults to Anthropic.
pub fn resolve_provider_kind(model: &str, env_provider: Option<&str>) -> ProviderKind {
    if model.trim().starts_with(openai::OPENAI_MODEL_PREFIX) {
        return ProviderKind::OpenAI;
    }
    if let Some(kind) = env_provider.and_then(provider_kind_from_name) {
        return kind;
    }
    ProviderKind::Anthropic
}

/// Resolve the provider kind for `cfg`:
/// 1. `cfg.model` starting with `openai/` → [`ProviderKind::OpenAI`];
/// 2. `cfg.provider` (merged from project/user settings and `OXSY_PROVIDER` by
///    [`Config::resolve`]) when set to `openai` / `anthropic`;
/// 3. `OXSY_PROVIDER` env (`openai` / `anthropic`, case-insensitive; invalid ignored) — for
///    manually built configs that did not go through [`Config::resolve`];
/// 4. legacy `<oxsy_home>/settings.json` `"provider"` fallback (also for manually built
///    configs that did not resolve settings layers);
/// 5. default [`ProviderKind::Anthropic`].
pub fn provider_kind_for_config(cfg: &Config) -> ProviderKind {
    if cfg.model.trim().starts_with(openai::OPENAI_MODEL_PREFIX) {
        return ProviderKind::OpenAI;
    }
    explicit_provider_kind(cfg).unwrap_or(ProviderKind::Anthropic)
}

/// Provider explicitly selected by settings/env (ignores the configured model's prefix):
/// `cfg.provider`, then `OXSY_PROVIDER`, then legacy `<oxsy_home>/settings.json`.
fn explicit_provider_kind(cfg: &Config) -> Option<ProviderKind> {
    if let Some(kind) = cfg
        .provider
        .as_deref()
        .and_then(provider_kind_from_name)
    {
        return Some(kind);
    }
    if let Ok(env_provider) = std::env::var("OXSY_PROVIDER") {
        if let Some(kind) = provider_kind_from_name(&env_provider) {
            return Some(kind);
        }
    }
    if let Some(home) = oxsy_home_dir() {
        if let Ok(text) = std::fs::read_to_string(home.join("settings.json")) {
            if let Some(kind) = provider_kind_from_settings_text(&text) {
                return Some(kind);
            }
        }
    }
    None
}

/// Provider kind for an explicit model override / fallback candidate routed from `cfg` (A-14).
///
/// The requested model's own `openai/` prefix wins. Otherwise an explicitly configured
/// provider (`cfg.provider`, `OXSY_PROVIDER`, settings.json) decides. When the base
/// configuration relies solely on the main model's `openai/` prefix (no explicit provider),
/// unprefixed override/fallback models inherit OpenAI instead of falling back to the
/// Anthropic default; clearly Anthropic model names (`claude...`) still route to Anthropic so
/// cross-protocol fallbacks keep working. A non-prefixed base model keeps the Anthropic
/// default.
pub fn provider_kind_for_routed_model(cfg: &Config, model: &str) -> ProviderKind {
    let trimmed = model.trim();
    if trimmed.starts_with(openai::OPENAI_MODEL_PREFIX) {
        return ProviderKind::OpenAI;
    }
    if let Some(kind) = explicit_provider_kind(cfg) {
        return kind;
    }
    if cfg.model.trim().starts_with(openai::OPENAI_MODEL_PREFIX) {
        let normalized = trimmed.to_ascii_lowercase();
        if normalized.starts_with("claude") || normalized.contains("claude-") {
            return ProviderKind::Anthropic;
        }
        return ProviderKind::OpenAI;
    }
    ProviderKind::Anthropic
}

/// Build the main `LlmProvider` for `cfg` according to [`provider_kind_for_config`].
pub fn build_llm_client_for_config(cfg: &Config) -> Result<Arc<dyn LlmProvider>, LlmError> {
    match provider_kind_for_config(cfg) {
        ProviderKind::OpenAI => Ok(Arc::new(OpenAiClient::from_config(cfg)?)),
        ProviderKind::Anthropic => Ok(Arc::new(LlmClient::from_config(cfg)?)),
    }
}

/// Build a provider for an explicit model id (subagent override, session model switch), routing
/// each model independently: `openai/<model>` (or OpenAI provider selection) uses
/// [`OpenAiClient`], everything else uses the Anthropic [`LlmClient`]. When the main model is
/// routed to OpenAI only by its `openai/` prefix, unprefixed OpenAI-style overrides inherit
/// that protocol ([`provider_kind_for_routed_model`], A-14).
pub fn routed_provider_for_model(cfg: &Config, model: &str) -> Result<Arc<dyn LlmProvider>, LlmError> {
    let provider_kind = provider_kind_for_routed_model(cfg, model);
    let mut scoped = cfg.clone();
    scoped.model = model.trim().to_string();
    match provider_kind {
        ProviderKind::OpenAI => Ok(Arc::new(OpenAiClient::from_config(&scoped)?)),
        ProviderKind::Anthropic => Ok(Arc::new(LlmClient::from_config(&scoped)?)),
    }
}

/// Build a provider for one explicit model with the model fallback chain disabled.
///
/// Used by the provider clients while walking `llm_fallback_models`: each candidate is routed
/// to the protocol that serves it (`openai/...` → OpenAI, `provider`/env selection, or the
/// main model's `openai/` prefix for unprefixed OpenAI-style overrides) without re-entering
/// another fallback chain.
pub fn routed_provider_for_model_without_fallbacks(
    cfg: &Config,
    model: &str,
) -> Result<Arc<dyn LlmProvider>, LlmError> {
    let provider_kind = provider_kind_for_routed_model(cfg, model);
    let mut scoped = cfg.clone();
    scoped.model = model.trim().to_string();
    scoped.llm_fallback_models.clear();
    match provider_kind {
        ProviderKind::OpenAI => Ok(Arc::new(OpenAiClient::from_config(&scoped)?)),
        ProviderKind::Anthropic => Ok(Arc::new(LlmClient::from_config(&scoped)?)),
    }
}

/// Build an [`LlmFactory`] that routes each requested model to OpenAI or Anthropic via
/// [`routed_provider_for_model`]. Compatible with `AgentContext::llm_factory` and
/// `WebState::llm_factory` (model overrides, subagent model overrides, mixed sessions).
pub fn build_llm_factory_for_config(cfg: &Config) -> LlmFactory {
    let base_cfg = cfg.clone();
    Arc::new(move |model: &str| routed_provider_for_model(&base_cfg, model))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::prompts::SystemPrompt;
    use anthropic::types::messages::MessageParam;

    #[test]
    fn provider_kind_pure_resolution_rules() {
        use ProviderKind::{Anthropic, OpenAI};
        // Priority 1: openai/ model prefix beats env setting.
        assert_eq!(resolve_provider_kind("openai/gpt-4.1", None), OpenAI);
        assert_eq!(resolve_provider_kind("  openai/deepseek-chat  ", Some("anthropic")), OpenAI);
        assert_eq!(resolve_provider_kind("openai/gpt-4.1", Some("invalid")), OpenAI);

        // Priority 2: env OXSY_PROVIDER (case-insensitive).
        assert_eq!(resolve_provider_kind("gpt-4.1", Some("openai")), OpenAI);
        assert_eq!(resolve_provider_kind("gpt-4.1", Some("OpenAI")), OpenAI);
        assert_eq!(resolve_provider_kind("gpt-4.1", Some("OPENAI")), OpenAI);
        assert_eq!(resolve_provider_kind("gpt-4.1", Some(" anthropic ")), Anthropic);

        // Priority default: Anthropic for invalid/absent env and non-prefixed models.
        assert_eq!(resolve_provider_kind("gpt-4.1", Some("invalid")), Anthropic);
        assert_eq!(resolve_provider_kind("gpt-4.1", None), Anthropic);
        assert_eq!(resolve_provider_kind("claude-sonnet-5", None), Anthropic);
    }

    #[test]
    fn normalize_request_messages_moves_meta_to_tail_and_avoids_consecutive_user() {
        use crate::context::user_context::UserContext;
        use anthropic::types::messages::ContentBlockParam;

        let meta = UserContext::date_only("2026-12-21").meta_message();
        // Single user prompt: [meta, user] → one user message with prompt + reminder appended.
        let history = vec![meta.clone(), MessageParam::user("hello")];
        let normalized = normalize_request_messages(&history);
        assert_eq!(normalized.len(), 1, "{normalized:?}");
        assert_eq!(normalized[0].kind(), "user");
        let Some(anthropic::types::messages::MessageContentParam::Text(text)) =
            normalized[0].content().as_deref().cloned()
        else {
            panic!("merged user message must be text");
        };
        assert!(text.starts_with("hello\n\n<system-reminder>"), "{text}");
        assert!(text.contains("# currentDate"), "{text}");
        assert!(text.contains("Today's date is 2026-12-21."), "{text}");
        // The original input is untouched.
        assert_eq!(history.len(), 2);

        // Tool-result turn: [meta, user, assistant(tool_use), user(tool_result)] → the meta
        // reminder is appended after the tool_result block (legal block order), no consecutive
        // user messages, first message is the real prompt.
        let tool_use: ContentBlockParam = serde_json::from_value(serde_json::json!({
            "type": "tool_use", "id": "t1", "name": "bash", "input": {}
        }))
        .unwrap();
        let tool_result: ContentBlockParam = serde_json::from_value(serde_json::json!({
            "type": "tool_result", "tool_use_id": "t1", "content": "ok"
        }))
        .unwrap();
        let history = vec![
            meta.clone(),
            MessageParam::user("do it"),
            MessageParam::assistant(anthropic::types::messages::MessageContentParam::Blocks(vec![tool_use])),
            MessageParam::user(anthropic::types::messages::MessageContentParam::Blocks(vec![tool_result])),
        ];
        let normalized = normalize_request_messages(&history);
        assert_eq!(normalized.len(), 3, "{normalized:?}");
        let roles: Vec<&str> = normalized.iter().map(MessageParam::kind).collect();
        assert_eq!(roles, vec!["user", "assistant", "user"]);
        let last = serde_json::to_value(&normalized[2]).unwrap();
        let blocks = last["content"].as_array().expect("blocks");
        assert_eq!(blocks[0]["type"], "tool_result");
        assert_eq!(blocks.last().unwrap()["type"], "text");
        assert!(
            blocks.last().unwrap()["text"].as_str().unwrap().contains("# currentDate"),
            "{blocks:?}"
        );

        // A conversation ending with an assistant message gets the reminder as a new final
        // user message (still no consecutive user messages).
        let history = vec![meta.clone(), MessageParam::user("q"), MessageParam::assistant("a")];
        let normalized = normalize_request_messages(&history);
        assert_eq!(normalized.len(), 3);
        assert_eq!(normalized[2].kind(), "user");
        assert!(serde_json::to_string(&normalized[2]).unwrap().contains("# currentDate"));

        // Non-meta histories pass through unchanged.
        let plain = vec![MessageParam::user("only")];
        assert_eq!(normalize_request_messages(&plain), plain);
    }

    #[test]
    fn cfg_provider_field_selects_provider_before_legacy_env_and_settings() {
        let cfg = Config {
            model: "some-model".into(),
            provider: Some("openai".into()),
            ..Config::default()
        };
        assert_eq!(provider_kind_for_config(&cfg), ProviderKind::OpenAI);
        let cfg = Config {
            model: "some-model".into(),
            provider: Some("anthropic".into()),
            ..Config::default()
        };
        assert_eq!(provider_kind_for_config(&cfg), ProviderKind::Anthropic);
        // Model prefix still wins over cfg.provider.
        let prefixed = Config {
            model: "openai/gpt-4o".into(),
            provider: Some("anthropic".into()),
            ..Config::default()
        };
        assert_eq!(provider_kind_for_config(&prefixed), ProviderKind::OpenAI);
    }

    #[tokio::test]
    async fn routed_model_inherits_prefix_only_openai_protocol() {
        use ProviderKind::{Anthropic, OpenAI};
        let _guard = crate::mcp::integration_tests::OXSY_HOME_ENV_LOCK.lock().await;
        struct RestoreEnv {
            provider: Option<String>,
            home: Option<String>,
        }
        impl Drop for RestoreEnv {
            fn drop(&mut self) {
                // SAFETY: guarded by OXSY_HOME_ENV_LOCK and restores the previous values.
                unsafe {
                    match &self.provider {
                        Some(value) => std::env::set_var("OXSY_PROVIDER", value),
                        None => std::env::remove_var("OXSY_PROVIDER"),
                    }
                    match &self.home {
                        Some(value) => std::env::set_var("OXSY_HOME", value),
                        None => std::env::remove_var("OXSY_HOME"),
                    }
                }
            }
        }
        let restore = RestoreEnv {
            provider: std::env::var("OXSY_PROVIDER").ok(),
            home: std::env::var("OXSY_HOME").ok(),
        };
        let tmp = std::env::temp_dir().join(format!(
            "oxsy-routed-provider-test-{}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&tmp);
        std::fs::write(tmp.join("settings.json"), "{}").unwrap();
        // SAFETY: guarded by OXSY_HOME_ENV_LOCK above; restored by RestoreEnv::drop.
        unsafe {
            std::env::set_var("OXSY_HOME", &tmp);
            std::env::remove_var("OXSY_PROVIDER");
        }

        let prefix_only = Config {
            model: "openai/gpt-4.1".into(),
            provider: None,
            ..Config::default()
        };
        assert_eq!(provider_kind_for_config(&prefix_only), OpenAI);
        // Unprefixed OpenAI-style overrides/fallbacks inherit the main model's protocol (A-14).
        assert_eq!(provider_kind_for_routed_model(&prefix_only, "gpt-4o-mini"), OpenAI);
        assert_eq!(provider_kind_for_routed_model(&prefix_only, "openai/gpt-4o"), OpenAI);
        // Clearly Anthropic models still route to Anthropic for cross-protocol fallbacks.
        assert_eq!(provider_kind_for_routed_model(&prefix_only, "claude-sonnet-5"), Anthropic);

        // An explicit provider still governs unprefixed overrides.
        let explicit_anthropic = Config {
            model: "openai/main".into(),
            provider: Some("anthropic".into()),
            ..Config::default()
        };
        assert_eq!(provider_kind_for_routed_model(&explicit_anthropic, "gpt-4o-mini"), Anthropic);

        // A non-prefixed Anthropic main model keeps the Anthropic default; `openai/` override
        // still routes to OpenAI.
        let anthropic_base = Config {
            model: "claude-main".into(),
            provider: None,
            ..Config::default()
        };
        assert_eq!(provider_kind_for_routed_model(&anthropic_base, "gpt-4o-mini"), Anthropic);
        assert_eq!(provider_kind_for_routed_model(&anthropic_base, "openai/gpt-4o-mini"), OpenAI);

        // Env-selected OpenAI applies to unprefixed overrides of a non-prefixed base config.
        // SAFETY: guarded by OXSY_HOME_ENV_LOCK above; restored by RestoreEnv::drop.
        unsafe { std::env::set_var("OXSY_PROVIDER", "openai") };
        assert_eq!(provider_kind_for_routed_model(&anthropic_base, "gpt-4o-mini"), OpenAI);

        let _ = std::fs::remove_dir_all(&tmp);
        drop(restore);
    }

    #[test]
    fn provider_kind_from_settings_text_parses_string_field() {
        assert_eq!(
            provider_kind_from_settings_text(r#"{"provider": "openai", "model": "m"}"#),
            Some(ProviderKind::OpenAI)
        );
        assert_eq!(
            provider_kind_from_settings_text(r#"{"provider": "ANTHROPIC"}"#),
            Some(ProviderKind::Anthropic)
        );
        assert_eq!(
            provider_kind_from_settings_text(r#"{"provider": "unknown"}"#),
            None
        );
        assert_eq!(provider_kind_from_settings_text(r#"{"model": "m"}"#), None);
        assert_eq!(provider_kind_from_settings_text("not json"), None);
    }

    /// Single serialized test mutating process env (`OXSY_PROVIDER` / `OXSY_HOME`), restoring
    /// previous values before returning so other tests are unaffected.
    #[tokio::test]
    async fn provider_kind_for_config_env_and_settings_priority() {
        let _guard = crate::mcp::integration_tests::OXSY_HOME_ENV_LOCK.lock().await;

        struct RestoreEnv {
            provider: Option<String>,
            home: Option<String>,
        }
        impl Drop for RestoreEnv {
            fn drop(&mut self) {
                // SAFETY: guarded by ENV_LOCK and restoring original values.
                unsafe {
                    match &self.provider {
                        Some(v) => std::env::set_var("OXSY_PROVIDER", v),
                        None => std::env::remove_var("OXSY_PROVIDER"),
                    }
                    match &self.home {
                        Some(v) => std::env::set_var("OXSY_HOME", v),
                        None => std::env::remove_var("OXSY_HOME"),
                    }
                }
            }
        }

        let restore = RestoreEnv {
            provider: std::env::var("OXSY_PROVIDER").ok(),
            home: std::env::var("OXSY_HOME").ok(),
        };

        let tmp = std::env::temp_dir().join(format!(
            "oxsy-openai-provider-test-{}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&tmp);
        std::fs::write(tmp.join("settings.json"), r#"{"provider":"openai"}"#).unwrap();
        // SAFETY: guarded by ENV_LOCK above; restored by RestoreEnv::drop.
        unsafe {
            std::env::set_var("OXSY_HOME", &tmp);
            std::env::remove_var("OXSY_PROVIDER");
        }

        let base = Config { model: "some-model".into(), ..Config::default() };
        assert_eq!(provider_kind_for_config(&base), ProviderKind::OpenAI);

        // Env OXSY_PROVIDER=anthropic beats settings.json openai.
        unsafe { std::env::set_var("OXSY_PROVIDER", "Anthropic") };
        assert_eq!(provider_kind_for_config(&base), ProviderKind::Anthropic);

        // Model prefix beats env.
        let prefixed = Config { model: "openai/gpt-4.1".into(), ..base.clone() };
        assert_eq!(provider_kind_for_config(&prefixed), ProviderKind::OpenAI);

        // Invalid env falls through to settings.json.
        unsafe { std::env::set_var("OXSY_PROVIDER", "bogus-provider") };
        assert_eq!(provider_kind_for_config(&base), ProviderKind::OpenAI);

        // Absent settings provider defaults to Anthropic.
        unsafe { std::env::remove_var("OXSY_PROVIDER") };
        std::fs::write(tmp.join("settings.json"), r#"{}"#).unwrap();
        assert_eq!(provider_kind_for_config(&base), ProviderKind::Anthropic);

        let _ = std::fs::remove_dir_all(&tmp);
        drop(restore);
    }

    #[tokio::test]
    async fn build_client_and_hybrid_factory_construct_both_provider_kinds() {
        let _env_guard = crate::mcp::integration_tests::OXSY_HOME_ENV_LOCK.lock().await;
        struct RestoreOpenAiEnv {
            base_url: Option<String>,
            api_key: Option<String>,
        }
        impl Drop for RestoreOpenAiEnv {
            fn drop(&mut self) {
                // SAFETY: guarded by OXSY_HOME_ENV_LOCK and restores prior values.
                unsafe {
                    match &self.base_url {
                        Some(v) => std::env::set_var("OPENAI_BASE_URL", v),
                        None => std::env::remove_var("OPENAI_BASE_URL"),
                    }
                    match &self.api_key {
                        Some(v) => std::env::set_var("OPENAI_API_KEY", v),
                        None => std::env::remove_var("OPENAI_API_KEY"),
                    }
                }
            }
        }
        let _restore = RestoreOpenAiEnv {
            base_url: std::env::var("OPENAI_BASE_URL").ok(),
            api_key: std::env::var("OPENAI_API_KEY").ok(),
        };
        // SAFETY: guarded by OXSY_HOME_ENV_LOCK above; restored on drop.
        unsafe {
            std::env::remove_var("OPENAI_BASE_URL");
            std::env::remove_var("OPENAI_API_KEY");
        }

        let cfg = Config {
            model: "claude-test".into(),
            base_url: Some("http://127.0.0.1:1".into()),
            api_key: Some("offline-test-key".into()),
            openai_base_url: Some("http://127.0.0.1:9".into()),
            openai_api_key: Some("sk-openai-offline-test".into()),
            ..Config::default()
        };
        assert_eq!(resolve_provider_kind("claude-test", None), ProviderKind::Anthropic);
        assert_eq!(resolve_provider_kind("openai/claude-test", None), ProviderKind::OpenAI);

        // Anthropic default main client.
        let anthropic_client = build_llm_client_for_config(&cfg).unwrap();
        assert!(Arc::strong_count(&anthropic_client) >= 1);

        // Hybrid factory routes openai/... overrides to OpenAI and leaves others on Anthropic.
        let factory = build_llm_factory_for_config(&cfg);
        let openai_client = factory("openai/test-factory-model").expect("openai factory build");
        let result = openai_client
            .stream_turn(
                LlmTurnRequest {
                    system: &SystemPrompt::from_text("s"),
                    messages: &[MessageParam::user("hi")],
                    tools: Vec::new(),
                    reasoning_effort: None,
                    on_retry: None,
                    usage: None,
                },
                &mut |_| {},
                &mut |_| {},
            )
            .await;
        // It must reach (and fail to connect to) the OpenAI-specific 127.0.0.1:9 endpoint as an
        // OpenAI HTTP call, not the Anthropic 127.0.0.1:1 base_url.
        let err = match result {
            Ok(_) => panic!("offline OpenAI endpoint must fail to connect"),
            Err(err) => err,
        };
        assert!(err.message.contains("127.0.0.1:9"), "{}", err.message);
        assert!(!err.message.contains("127.0.0.1:1"), "{}", err.message);

        let anthropic_override = factory("claude-other-model");
        assert!(anthropic_override.is_ok());

        // Pure routed selection decision check via resolve_provider_kind.
        assert_eq!(resolve_provider_kind("openai/gpt-5", None), ProviderKind::OpenAI);
        assert_eq!(resolve_provider_kind("claude-sonnet-5", None), ProviderKind::Anthropic);
    }
}
