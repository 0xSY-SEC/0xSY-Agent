pub mod llm;
pub mod models;
pub mod openai;

pub use llm::{
    LlmClient, LlmError, LlmFactory, LlmProvider, LlmRetryConfig, LlmRetryNotice, LlmTurnRequest,
    LlmTurnResponse, RetryCallback, RetrySleepFn, TextCallback, ThinkingCallback,
    build_message_params, system_prompt_to_blocks, thinking_budget_for,
};
pub use models::{
    DEFAULT_REASONING_LEVELS, ModelCatalogEntry, ensure_configured_model, fetch_model_catalog,
    parse_model_catalog, synthesize_model_entry,
};
pub use openai::OpenAiClient;

use crate::config::{Config, oxsy_home_dir};
use std::sync::Arc;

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
/// 2. `OXSY_PROVIDER` env (`openai` / `anthropic`, case-insensitive; invalid ignored);
/// 3. `<oxsy_home>/settings.json` `"provider"` field (`"openai"` / `"anthropic"`);
/// 4. default [`ProviderKind::Anthropic`].
pub fn provider_kind_for_config(cfg: &Config) -> ProviderKind {
    if cfg.model.trim().starts_with(openai::OPENAI_MODEL_PREFIX) {
        return ProviderKind::OpenAI;
    }
    if let Ok(env_provider) = std::env::var("OXSY_PROVIDER") {
        if let Some(kind) = provider_kind_from_name(&env_provider) {
            return kind;
        }
    }
    if let Some(home) = oxsy_home_dir() {
        if let Ok(text) = std::fs::read_to_string(home.join("settings.json")) {
            if let Some(kind) = provider_kind_from_settings_text(&text) {
                return kind;
            }
        }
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
/// [`OpenAiClient`], everything else uses the Anthropic [`LlmClient`].
pub fn routed_provider_for_model(cfg: &Config, model: &str) -> Result<Arc<dyn LlmProvider>, LlmError> {
    let mut scoped = cfg.clone();
    scoped.model = model.trim().to_string();
    match provider_kind_for_config(&scoped) {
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
