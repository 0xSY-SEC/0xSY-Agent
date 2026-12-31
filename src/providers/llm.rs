//! LLM provider: thin wrapper over the official `anthropic` Rust SDK.
//!
//! Phase 1 uses streaming for every turn (`create_stream(...).accumulate()`):
//! text deltas are forwarded in real time while the SDK assembles the final message
//! (content blocks, stop reason, usage) that the agent loop puts into history.
//!
//! The optional `thinking` + `output_config.effort` parameters are only sent when a
//! reasoning effort other than `none` is requested (`LlmTurnRequest::reasoning_effort`).

use crate::config::{normalize_reasoning_effort, Config};
use crate::core::events::UsageTotals;
use crate::prompts::SystemPrompt;
use crate::usage::UsageMeta;
use anthropic::types::messages::{
    CacheControl, ContentBlock, ContentBlockDelta, EffortLevel, Message, MessageCreateParams,
    MessageCreateSystem, MessageParam, MessageStreamEvent, OutputConfig, StopReason,
    TextBlockParam, ThinkingConfigParam, ToolUnion,
};
use anthropic::{CallError, Client, ClientBuilder, StreamError};
use async_trait::async_trait;
use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Retry phase: retrying the same model.
pub const RETRY_PHASE_RETRY: &str = "retry";
/// Retry phase: switching to the next fallback model.
pub const RETRY_PHASE_FALLBACK: &str = "fallback";
/// Hard ceiling for a server-supplied `retry-after` delay (60 seconds).
pub const MAX_RETRY_AFTER_MS: u64 = 60_000;

/// One request to the model: the full conversation so far plus system prompt and tools.
pub struct LlmTurnRequest<'a> {
    pub system: &'a SystemPrompt,
    pub messages: &'a [MessageParam],
    pub tools: Vec<ToolUnion>,
    /// Requested reasoning effort (`none` / `low` / `medium` / `high` / `xhigh` / `max`).
    /// `None` or `"none"` sends no thinking parameters at all.
    pub reasoning_effort: Option<&'a str>,
    /// Optional callback invoked before each retry / model fallback (design doc §13.7).
    pub on_retry: Option<RetryCallback<'a>>,
    /// Optional usage-tracking metadata. When `Some`, the provider records exactly one entry
    /// in `meta.store` after this turn succeeds (Token 用量监测方案 §3.1). `None` is a no-op.
    pub usage: Option<&'a UsageMeta>,
}

/// What one model turn produced.
pub struct LlmTurnResponse {
    /// Final assembled message (content blocks, stop reason, usage).
    pub message: Message,
    /// Convenience copy of `message.stop_reason`.
    pub stop_reason: Option<StopReason>,
    /// Tool calls whose model-supplied arguments could not be parsed into a JSON object,
    /// keyed by tool-call id (OpenAI-compatible stream adapter). The paired `tool_use`
    /// block carries an empty object; the agent loop turns each entry into a model-visible
    /// error `tool_result` without executing the tool.
    pub malformed_tool_calls: HashMap<String, String>,
    /// The model that actually produced this response (the successful attempt after any retry
    /// or model fallback).
    pub effective_model: String,
    /// Provider family that produced this response: `"anthropic"` or `"openai"`.
    pub provider: String,
}

/// Record one successful model turn into the usage ledger referenced by `meta`.
///
/// No-op when `meta` is `None`. Providers call this only from the unique success return of a
/// turn (after retries / fallback / empty-completion retry), so each successful turn is recorded
/// once and failed attempts are never recorded.
pub(crate) fn record_success(
    meta: Option<&UsageMeta>,
    effective_model: &str,
    provider: &str,
    message: &Message,
) {
    let Some(meta) = meta else { return };
    let usage = &message.usage;
    let totals = UsageTotals {
        input_tokens: usage.input_tokens,
        output_tokens: usage.output_tokens,
        cache_read_input_tokens: usage.cache_read_input_tokens.unwrap_or(0),
        cache_creation_input_tokens: usage.cache_creation_input_tokens.unwrap_or(0),
    };
    meta.store.record(meta, effective_model, provider, &totals);
}

/// Whether a provider response has no usable payload (no non-empty text/thinking/content
/// block and no tool call) and is not an explicit refusal/truncation/context/pause stop.
/// Such generic empty completions are retried once by the provider adapter.
pub fn is_generic_empty_completion(response: &LlmTurnResponse) -> bool {
    let stop = response
        .stop_reason
        .as_ref()
        .or(response.message.stop_reason.as_ref());
    if matches!(
        stop,
        Some(
            StopReason::Refusal
                | StopReason::MaxTokens
                | StopReason::ModelContextWindowExceeded
                | StopReason::PauseTurn
        )
    ) {
        return false;
    }
    if response.message.tool_uses().next().is_some() {
        return false;
    }
    !response.message.content.iter().any(|block| match block {
        ContentBlock::Text(text) => !text.text.trim().is_empty(),
        ContentBlock::Thinking(thinking) => {
            !thinking.thinking.trim().is_empty() || !thinking.signature.trim().is_empty()
        }
        ContentBlock::RedactedThinking(_) => true,
        _ => true,
    })
}

/// Error raised while talking to the model. The message is already formatted for humans.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LlmError {
    pub message: String,
}

impl LlmError {
    pub fn new(message: impl Into<String>) -> Self {
        Self { message: message.into() }
    }
}

impl fmt::Display for LlmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for LlmError {}

/// Callback invoked for every streamed non-empty text delta.
pub type TextCallback<'a> = &'a mut (dyn for<'s> FnMut(&'s str) + Send);
/// Callback invoked for every streamed non-empty thinking delta.
pub type ThinkingCallback<'a> = &'a mut (dyn for<'s> FnMut(&'s str) + Send);

/// Notice passed to [`RetryCallback`] before a retry or model switch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LlmRetryNotice {
    pub attempt: u32,
    pub max_attempts: u32,
    pub delay_ms: u64,
    pub reason: String,
    pub model: String,
    pub phase: String,
}

/// Callback invoked when the LLM client decides to retry or switch models.
pub type RetryCallback<'a> = &'a mut (dyn for<'s> FnMut(&'s LlmRetryNotice) + Send);

/// Retry / fallback settings (from [`Config`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LlmRetryConfig {
    /// Retries after the first failed attempt on a model (`0` disables retries).
    pub max_retries: usize,
    /// Base exponential backoff delay in ms.
    pub retry_base_ms: u64,
    /// Maximum exponential backoff delay in ms (before jitter).
    pub retry_max_ms: u64,
    /// Fallback model chain tried after the current model's retries are exhausted.
    pub fallback_models: Vec<String>,
    /// Whether a stream that already emitted text/thinking deltas may be retried.
    pub retry_mid_stream: bool,
}

impl Default for LlmRetryConfig {
    fn default() -> Self {
        Self {
            max_retries: crate::config::DEFAULT_LLM_MAX_RETRIES,
            retry_base_ms: crate::config::DEFAULT_LLM_RETRY_BASE_MS,
            retry_max_ms: crate::config::DEFAULT_LLM_RETRY_MAX_MS,
            fallback_models: Vec::new(),
            retry_mid_stream: crate::config::DEFAULT_LLM_RETRY_MID_STREAM,
        }
    }
}

impl LlmRetryConfig {
    pub fn from_config(cfg: &Config) -> Self {
        Self {
            max_retries: cfg.llm_max_retries,
            retry_base_ms: cfg.llm_retry_base_ms,
            retry_max_ms: cfg.llm_retry_max_ms,
            fallback_models: cfg.llm_fallback_models.clone(),
            retry_mid_stream: cfg.llm_retry_mid_stream,
        }
    }
}

/// Injectable backoff sleep function (milliseconds) for tests: replace real sleeps with an
/// immediate or recorded future.
pub type RetrySleepFn =
    Arc<dyn Fn(u64) -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync>;

fn default_retry_sleep() -> RetrySleepFn {
    Arc::new(|delay_ms| {
        Box::pin(async move {
            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
        })
    })
}

/// Minimum `budget_tokens` sent with `thinking: {"type": "enabled"}`. Anthropic's API expects
/// ≥1024; the gateway accepts ≥512, so 1024 is used unless `max_tokens` leaves less room.
pub const MIN_THINKING_BUDGET_TOKENS: i64 = 1024;

/// Error message returned when an in-flight LLM request is cancelled through the cooperative
/// cancellation token passed to [`LlmProvider::stream_turn_cancellable`].
pub const CANCELLED_REQUEST_ERROR: &str = "LLM request cancelled";

/// Whether `cancel` is present and set.
pub(crate) fn is_cancel_requested(cancel: Option<&Arc<AtomicBool>>) -> bool {
    cancel.is_some_and(|flag| flag.load(Ordering::SeqCst))
}

/// Sleep for `delay_ms` while polling `cancel` (about every 10ms) when a cancellation token is
/// supplied. Returns `true` when the full delay elapsed and `false` when cancellation fired.
pub(crate) async fn sleep_with_cancel(
    sleep: &RetrySleepFn,
    delay_ms: u64,
    cancel: Option<&Arc<AtomicBool>>,
) -> bool {
    if is_cancel_requested(cancel) {
        return false;
    }
    if delay_ms == 0 {
        return true;
    }
    let Some(flag) = cancel else {
        (sleep)(delay_ms).await;
        return true;
    };
    let sleep_future = (sleep)(delay_ms);
    tokio::pin!(sleep_future);
    tokio::select! {
        _ = &mut sleep_future => !is_cancel_requested(cancel),
        _ = wait_for_cancel(Arc::clone(flag)) => false,
    }
}

/// Resolve once `flag` becomes `true`, polling at a small interval. Used to race retry/backoff
/// waits and in-flight provider calls against the cooperative cancel flag.
pub(crate) async fn wait_for_cancel(flag: Arc<AtomicBool>) {
    loop {
        if flag.load(Ordering::SeqCst) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Prefix-deduplicating callback guard shared by retry attempts in one `stream_turn` call.
///
/// The first attempt forwards every delta immediately. If that attempt fails after emitting
/// partial text/thinking and the provider retries (opt-in `retry_mid_stream`), the retried
/// response often repeats the already-displayed prefix. This guard holds back deltas while they
/// still match the text already forwarded to the caller and only emits the unseen suffix, so
/// the frontend/CLI never receives duplicated deltas. Once a retry diverges from the sent text
/// it falls back to forwarding every following delta.
#[derive(Default)]
struct ReplayState {
    /// Cumulative text forwarded to the caller across attempts in this turn.
    sent_text: String,
    sent_thinking: String,
    /// Snapshot of the sent text at the start of the current attempt; retry attempts compare
    /// their output against this prefix to avoid re-emitting already-displayed deltas.
    baseline_text: String,
    baseline_thinking: String,
    attempt_text: String,
    attempt_thinking: String,
    /// Once the current attempt moved past / diverged from the baseline, forward deltas 1:1.
    text_diverged: bool,
    thinking_diverged: bool,
    started: bool,
}

pub(crate) struct ReplayGuard {
    state: Mutex<ReplayState>,
}

impl ReplayGuard {
    pub(crate) fn new() -> Self {
        Self { state: Mutex::new(ReplayState::default()) }
    }

    /// Start a new provider attempt: freeze the already-sent text as the replay baseline.
    pub(crate) fn begin_attempt(&self) {
        let mut state = self.state.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let ReplayState {
            sent_text,
            sent_thinking,
            baseline_text,
            baseline_thinking,
            attempt_text,
            attempt_thinking,
            text_diverged,
            thinking_diverged,
            started,
        } = &mut *state;
        baseline_text.clear();
        baseline_text.push_str(sent_text);
        baseline_thinking.clear();
        baseline_thinking.push_str(sent_thinking);
        attempt_text.clear();
        attempt_thinking.clear();
        *text_diverged = false;
        *thinking_diverged = false;
        *started = true;
    }

    pub(crate) fn accept_text(&self, delta: &str) -> String {
        let mut state = self.state.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        accept_replay_delta(delta, &mut state, false)
    }

    pub(crate) fn accept_thinking(&self, delta: &str) -> String {
        let mut state = self.state.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        accept_replay_delta(delta, &mut state, true)
    }
}

fn accept_replay_delta(delta: &str, state: &mut ReplayState, thinking: bool) -> String {
    if delta.is_empty() {
        return String::new();
    }
    let ReplayState {
        sent_text,
        sent_thinking,
        baseline_text,
        baseline_thinking,
        attempt_text,
        attempt_thinking,
        text_diverged,
        thinking_diverged,
        started,
    } = state;
    if !*started {
        // Defensive: callers normally call `begin_attempt` before streaming.
        baseline_text.clone_from(sent_text);
        baseline_thinking.clone_from(sent_thinking);
        *started = true;
    }
    let (sent, baseline, attempt, diverged) = if thinking {
        (sent_thinking, baseline_thinking, attempt_thinking, thinking_diverged)
    } else {
        (sent_text, baseline_text, attempt_text, text_diverged)
    };
    if *diverged {
        sent.push_str(delta);
        return delta.to_string();
    }
    attempt.push_str(delta);
    // Still a prefix of what the caller already has: hold it back.
    if baseline.starts_with(attempt.as_str()) {
        return String::new();
    }
    let common_bytes: usize = baseline
        .chars()
        .zip(attempt.chars())
        .take_while(|(left, right)| left == right)
        .map(|(ch, _)| ch.len_utf8())
        .sum();
    let suffix = attempt[common_bytes..].to_string();
    *diverged = true;
    sent.push_str(&suffix);
    attempt.clear();
    suffix
}

/// Abstraction over "stream one model turn". Implemented by [`LlmClient`] on top of the
/// Anthropic SDK; tests substitute a scripted provider.
#[async_trait]
pub trait LlmProvider: Send + Sync {
    async fn stream_turn<'a>(
        &'a self,
        req: LlmTurnRequest<'a>,
        on_text: TextCallback<'a>,
        on_thinking: ThinkingCallback<'a>,
    ) -> Result<LlmTurnResponse, LlmError>;

    /// Like [`LlmProvider::stream_turn`], but observes the cooperative cancellation token while
    /// retrying, backing off and streaming. Implementations that cannot observe it fall back to
    /// the non-cancellable path (the agent loop also races the call against the flag).
    async fn stream_turn_cancellable<'a>(
        &'a self,
        req: LlmTurnRequest<'a>,
        on_text: TextCallback<'a>,
        on_thinking: ThinkingCallback<'a>,
        cancel: Option<Arc<AtomicBool>>,
    ) -> Result<LlmTurnResponse, LlmError> {
        let _ = cancel;
        self.stream_turn(req, on_text, on_thinking).await
    }

    /// Whether this provider was built from `Config` and its per-request model settings
    /// (`max_tokens`, retry knobs, fallback models) can be rebuilt from the current runtime configuration
    /// when those settings change. Scripted/test providers keep their fixed behavior and return
    /// `false`.
    fn supports_hot_settings(&self) -> bool {
        false
    }
}

/// Builds an [`LlmProvider`] bound to a different model id (used when a subagent overrides
/// the parent's model). `None` on manually constructed contexts means model overrides are
/// ignored and the parent provider is reused.
pub type LlmFactory =
    Arc<dyn Fn(&str) -> Result<Arc<dyn LlmProvider>, LlmError> + Send + Sync>;

/// Streaming Anthropic Messages API client bound to one model (with retry + model
/// fallbacks). Fallback models only apply to the turn that needed them: the shared client's
/// configured model is never overwritten, so one session's fallback cannot leak into other
/// sessions, title generation or memory extraction using the same client.
pub struct LlmClient {
    client: Client,
    /// Configured/pinned model. Fallbacks are resolved per `stream_turn` call and never
    /// written back here (the client is commonly shared across Web sessions).
    model: Mutex<String>,
    max_tokens: i64,
    retry: LlmRetryConfig,
    sleep: RetrySleepFn,
    /// Config snapshot used to route fallback candidates to their own protocol provider
    /// (`None` for manually constructed test clients without a config).
    base_cfg: Option<Config>,
    /// Builds a provider for one fallback candidate model (fallbacks disabled).
    router: Option<LlmFactory>,
}

impl LlmClient {
    /// Build a client from configuration.
    ///
    /// Credentials and endpoint resolution: `oxsy` reads `ANTHROPIC_API_KEY`,
    /// `ANTHROPIC_BASE_URL` / `OXSY_BASE_URL` from the environment (see [`Config`]) and
    /// passes them explicitly; `ClientBuilder::from_env()` also honors the standard SDK
    /// environment variables when nothing was configured.
    ///
    /// The SDK's own retry loop is disabled (`max_retries(0)`): retries, backoff and model
    /// fallback are handled here so they are observable (events / logs) and configurable.
    pub fn from_config(cfg: &Config) -> Result<Self, LlmError> {
        Self::from_config_with_sleep(cfg, default_retry_sleep())
    }

    /// Like [`LlmClient::from_config`] with an injectable backoff sleep function (tests).
    pub fn from_config_with_sleep(cfg: &Config, sleep: RetrySleepFn) -> Result<Self, LlmError> {
        let mut builder = ClientBuilder::from_env();
        if let Some(base_url) = &cfg.base_url {
            builder = builder.base_url(base_url.clone());
        }
        if let Some(api_key) = &cfg.api_key {
            builder = builder.api_key(api_key.clone());
        }
        let client = builder.max_retries(0).build().map_err(|e| {
            LlmError::new(format!(
                "failed to initialize LLM client: {e}. \
                 Set ANTHROPIC_API_KEY and (for a gateway) ANTHROPIC_BASE_URL or OXSY_BASE_URL."
            ))
        })?;
        let mut base_cfg = cfg.clone();
        base_cfg.llm_fallback_models.clear();
        let router_cfg = base_cfg.clone();
        Ok(Self {
            client,
            model: Mutex::new(cfg.model.clone()),
            max_tokens: cfg.max_tokens,
            retry: LlmRetryConfig::from_config(cfg),
            sleep,
            base_cfg: Some(base_cfg),
            router: Some(Arc::new(move |model: &str| {
                crate::providers::routed_provider_for_model(&router_cfg, model)
            })),
        })
    }

    /// Build a client from an already constructed SDK client (tests / custom transports).
    pub fn new_with_client(
        client: Client,
        model: impl Into<String>,
        max_tokens: i64,
        retry: LlmRetryConfig,
        sleep: RetrySleepFn,
    ) -> Self {
        Self {
            client,
            model: Mutex::new(model.into()),
            max_tokens,
            retry,
            sleep,
            base_cfg: None,
            router: None,
        }
    }

    /// Replace the retry / fallback configuration (builder style).
    pub fn with_retry_config(mut self, retry: LlmRetryConfig) -> Self {
        self.retry = retry;
        self
    }

    /// Replace the backoff sleep function (builder style; tests).
    pub fn with_sleep(mut self, sleep: RetrySleepFn) -> Self {
        self.sleep = sleep;
        self
    }

    pub fn retry_config(&self) -> &LlmRetryConfig {
        &self.retry
    }

    /// Current configured/pinned model. A per-turn fallback never mutates this value.
    pub fn model(&self) -> String {
        self.current_model()
    }

    /// Alias for [`LlmClient::model`].
    pub fn last_model(&self) -> String {
        self.current_model()
    }

    pub fn current_model(&self) -> String {
        self.model
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    /// Pin the effective model (e.g. session model override).
    pub fn set_model(&self, model: impl Into<String>) {
        *self.model.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = model.into();
    }

    pub fn max_tokens(&self) -> i64 {
        self.max_tokens
    }

    /// Stream one model turn with retries, exponential backoff + jitter and model fallbacks.
    /// `on_text` / `on_thinking` are called synchronously for every non-empty text / thinking
    /// delta as it arrives, so callers can print in real time.
    pub async fn stream_turn(
        &self,
        req: LlmTurnRequest<'_>,
        on_text: TextCallback<'_>,
        on_thinking: ThinkingCallback<'_>,
    ) -> Result<LlmTurnResponse, LlmError> {
        self.stream_turn_inner(req, on_text, on_thinking, None).await
    }

    /// Cancellable variant of [`LlmClient::stream_turn`]: the cooperative `cancel` flag is
    /// checked before every attempt, between streaming events and during retry backoff.
    pub async fn stream_turn_cancellable(
        &self,
        req: LlmTurnRequest<'_>,
        on_text: TextCallback<'_>,
        on_thinking: ThinkingCallback<'_>,
        cancel: Option<Arc<AtomicBool>>,
    ) -> Result<LlmTurnResponse, LlmError> {
        self.stream_turn_inner(req, on_text, on_thinking, cancel).await
    }

    async fn stream_turn_inner(
        &self,
        req: LlmTurnRequest<'_>,
        on_text: TextCallback<'_>,
        on_thinking: ThinkingCallback<'_>,
        cancel: Option<Arc<AtomicBool>>,
    ) -> Result<LlmTurnResponse, LlmError> {
        let LlmTurnRequest { system, messages, tools, reasoning_effort, mut on_retry, usage } = req;
        let current = self.current_model();
        let mut model_chain = vec![current];
        for candidate in &self.retry.fallback_models {
            let candidate = candidate.trim();
            if !candidate.is_empty() && !model_chain.iter().any(|model| model == candidate) {
                model_chain.push(candidate.to_string());
            }
        }
        let fallback_count = model_chain.len().saturating_sub(1);
        let mut last_error = LlmError::new("LLM request failed without an attempt");
        let replay = ReplayGuard::new();

        for (model_index, model) in model_chain.iter().enumerate() {
            if is_cancel_requested(cancel.as_ref()) {
                return Err(LlmError::new(CANCELLED_REQUEST_ERROR));
            }
            if model_index > 0 {
                let notice = LlmRetryNotice {
                    attempt: model_index as u32,
                    max_attempts: fallback_count as u32,
                    delay_ms: 0,
                    reason: last_error.message.clone(),
                    model: model.clone(),
                    phase: RETRY_PHASE_FALLBACK.to_string(),
                };
                tracing::warn!(
                    model = %model,
                    attempt = notice.attempt,
                    max_attempts = notice.max_attempts,
                    reason = %notice.reason,
                    "LLM retries exhausted; switching to fallback model"
                );
                if let Some(callback) = on_retry.as_deref_mut() {
                    callback(&notice);
                }
            }

            // fallback candidate with a different protocol (e.g. `openai/gpt-4o` while this
            // client talks Anthropic): build the matching provider for that candidate and try
            // it as a whole turn (its own retries run inside that provider).
            if model_index > 0
                && let Some(routed) = self.routed_fallback_provider(model)
            {
                match routed {
                    Err(err) => {
                        last_error = LlmError::new(format!(
                            "cannot build provider for fallback model `{model}`: {err}"
                        ));
                        continue;
                    }
                    Ok(provider) => {
                        let routed_emitted = AtomicBool::new(false);
                        replay.begin_attempt();
                        let result = {
                            let provider_ref: &dyn LlmProvider = provider.as_ref();
                            let mut retry_forward = |notice: &crate::providers::LlmRetryNotice| {
                                if let Some(callback) = on_retry.as_deref_mut() {
                                    callback(notice);
                                }
                            };
                            let mut guarded_text = |delta: &str| {
                                let forwarded = replay.accept_text(delta);
                                if !forwarded.is_empty() {
                                    routed_emitted.store(true, Ordering::SeqCst);
                                    on_text(&forwarded);
                                }
                            };
                            let mut guarded_thinking = |delta: &str| {
                                let forwarded = replay.accept_thinking(delta);
                                if !forwarded.is_empty() {
                                    routed_emitted.store(true, Ordering::SeqCst);
                                    on_thinking(&forwarded);
                                }
                            };
                            let request = LlmTurnRequest {
                                system,
                                messages,
                                tools: tools.clone(),
                                reasoning_effort,
                                on_retry: Some(&mut retry_forward),
                                usage,
                            };
                            provider_ref
                                .stream_turn_cancellable(
                                    request,
                                    &mut guarded_text,
                                    &mut guarded_thinking,
                                    cancel.clone(),
                                )
                                .await
                        };
                        if is_cancel_requested(cancel.as_ref()) {
                            return Err(LlmError::new(CANCELLED_REQUEST_ERROR));
                        }
                        match result {
                            Ok(mut response) => {
                                // Report the configured candidate id (e.g. `openai/gpt-4o`) so
                                // sticky fallback / usage attribution route back to the same model.
                                response.effective_model = model.clone();
                                return Ok(response);
                            }
                            Err(err) => {
                                if routed_emitted.load(Ordering::SeqCst)
                                    && !self.retry.retry_mid_stream
                                {
                                    return Err(err);
                                }
                                last_error = err;
                                continue;
                            }
                        }
                    }
                }
            }

            let mut retries_done: u32 = 0;
            let mut empty_completion_retried = false;
            loop {
                if is_cancel_requested(cancel.as_ref()) {
                    return Err(LlmError::new(CANCELLED_REQUEST_ERROR));
                }
                let outcome = {
                    replay.begin_attempt();
                    let mut guarded_text = |delta: &str| {
                        let forwarded = replay.accept_text(delta);
                        if !forwarded.is_empty() {
                            on_text(&forwarded);
                        }
                    };
                    let mut guarded_thinking = |delta: &str| {
                        let forwarded = replay.accept_thinking(delta);
                        if !forwarded.is_empty() {
                            on_thinking(&forwarded);
                        }
                    };
                    self.attempt_stream(
                        model,
                        system,
                        messages,
                        &tools,
                        reasoning_effort,
                        &mut guarded_text,
                        &mut guarded_thinking,
                        cancel.as_ref(),
                    )
                    .await
                };
                if is_cancel_requested(cancel.as_ref()) {
                    return Err(LlmError::new(CANCELLED_REQUEST_ERROR));
                }
                match outcome {
                    Ok(mut response) => {
                        if !empty_completion_retried && is_generic_empty_completion(&response) {
                            empty_completion_retried = true;
                            let notice = LlmRetryNotice {
                                attempt: 1,
                                max_attempts: 1,
                                delay_ms: 0,
                                reason: "empty completion response".to_string(),
                                model: model.clone(),
                                phase: RETRY_PHASE_RETRY.to_string(),
                            };
                            tracing::warn!(
                                model = %model,
                                reason = %notice.reason,
                                "LLM returned an empty completion; retrying once"
                            );
                            if let Some(callback) = on_retry.as_deref_mut() {
                                callback(&notice);
                            }
                            continue;
                        }
                        // Deliberately do NOT write the fallback model back into
                        // `self.model`: this client may be shared by many Web sessions, and
                        // the fallback is only the effective model for this turn.
                        response.effective_model = model.clone();
                        response.provider = "anthropic".to_string();
                        record_success(
                            usage,
                            &response.effective_model,
                            &response.provider,
                            &response.message,
                        );
                        return Ok(response);
                    }
                    Err(failure) => {
                        if is_cancel_requested(cancel.as_ref()) {
                            return Err(LlmError::new(CANCELLED_REQUEST_ERROR));
                        }
                        // Non-retryable errors (400/401/403/404/422, ...) fail immediately.
                        if !failure.retryable {
                            return Err(LlmError::new(failure.reason));
                        }
                        // A stream that already emitted text/thinking must not be replayed
                        // unless explicitly allowed (and never after tool_use started).
                        if failure.emitted_any_delta
                            && (!self.retry.retry_mid_stream || failure.saw_tool_use)
                        {
                            return Err(LlmError::new(failure.reason));
                        }
                        if retries_done as usize >= self.retry.max_retries {
                            last_error = LlmError::new(failure.reason);
                            break;
                        }
                        retries_done += 1;
                        let delay_ms = compute_retry_delay_ms(
                            &self.retry,
                            retries_done - 1,
                            failure.retry_after_ms,
                            pseudo_random_fraction(),
                        );
                        let notice = LlmRetryNotice {
                            attempt: retries_done,
                            max_attempts: self.retry.max_retries as u32,
                            delay_ms,
                            reason: failure.reason.clone(),
                            model: model.clone(),
                            phase: RETRY_PHASE_RETRY.to_string(),
                        };
                        tracing::warn!(
                            model = %model,
                            attempt = notice.attempt,
                            max_attempts = notice.max_attempts,
                            delay_ms,
                            reason = %notice.reason,
                            "LLM request failed; retrying"
                        );
                        if let Some(callback) = on_retry.as_deref_mut() {
                            callback(&notice);
                        }
                        if !sleep_with_cancel(&self.sleep, delay_ms, cancel.as_ref()).await {
                            return Err(LlmError::new(CANCELLED_REQUEST_ERROR));
                        }
                    }
                }
            }
        }
        Err(last_error)
    }

    /// When `model` belongs to a different provider protocol than this Anthropic client (for
    /// example an `openai/gpt-4o` fallback candidate), return the routed provider for it.
    /// Same-protocol candidates keep using this client (`None`).
    fn routed_fallback_provider(
        &self,
        model: &str,
    ) -> Option<Result<Arc<dyn LlmProvider>, LlmError>> {
        let cfg = self.base_cfg.as_ref()?;
        let mut scoped = cfg.clone();
        scoped.model = model.trim().to_string();
        if crate::providers::provider_kind_for_config(&scoped)
            != crate::providers::ProviderKind::OpenAI
        {
            return None;
        }
        let router = self.router.as_ref()?;
        Some(router(model))
    }

    /// Perform one streaming attempt against `model`, tracking whether any delta or tool-use
    /// content was produced before a failure (needed for safe mid-stream retry decisions).
    async fn attempt_stream(
        &self,
        model: &str,
        system: &SystemPrompt,
        messages: &[MessageParam],
        tools: &[ToolUnion],
        reasoning_effort: Option<&str>,
        on_text: TextCallback<'_>,
        on_thinking: ThinkingCallback<'_>,
        cancel: Option<&Arc<AtomicBool>>,
    ) -> Result<LlmTurnResponse, AttemptFailure> {
        let cancelled = || AttemptFailure {
            reason: CANCELLED_REQUEST_ERROR.to_string(),
            retryable: false,
            retry_after_ms: None,
            emitted_any_delta: false,
            saw_tool_use: false,
        };
        if is_cancel_requested(cancel) {
            return Err(cancelled());
        }
        let params = build_message_params(
            model,
            self.max_tokens,
            system,
            &crate::providers::normalize_request_messages(messages),
            tools.to_vec(),
            reasoning_effort,
        );

        let stream_result = match cancel {
            Some(flag) => {
                tokio::select! {
                    result = self.client.messages().create_stream(params).accumulate() => result,
                    _ = wait_for_cancel(Arc::clone(flag)) => {
                        return Err(AttemptFailure {
                            reason: CANCELLED_REQUEST_ERROR.to_string(),
                            retryable: false,
                            retry_after_ms: None,
                            emitted_any_delta: false,
                            saw_tool_use: false,
                        });
                    }
                }
            }
            None => self.client.messages().create_stream(params).accumulate().await,
        };
        let mut stream = match stream_result {
            Ok(stream) => stream,
            Err(err) => return Err(classify_call_error(&err)),
        };

        let mut emitted_any_delta = false;
        let mut saw_tool_use = false;
        loop {
            if is_cancel_requested(cancel) {
                return Err(AttemptFailure {
                    reason: CANCELLED_REQUEST_ERROR.to_string(),
                    retryable: false,
                    retry_after_ms: None,
                    emitted_any_delta,
                    saw_tool_use,
                });
            }
            let next_result = match cancel {
                Some(flag) => {
                    tokio::select! {
                        result = stream.try_next() => result,
                        _ = wait_for_cancel(Arc::clone(flag)) => {
                            return Err(AttemptFailure {
                                reason: CANCELLED_REQUEST_ERROR.to_string(),
                                retryable: false,
                                retry_after_ms: None,
                                emitted_any_delta,
                                saw_tool_use,
                            });
                        }
                    }
                }
                None => stream.try_next().await,
            };
            let next = match next_result {
                Ok(next) => next,
                Err(err) => {
                    return Err(classify_stream_error(&err, emitted_any_delta, saw_tool_use));
                }
            };
            if is_cancel_requested(cancel) {
                return Err(AttemptFailure {
                    reason: CANCELLED_REQUEST_ERROR.to_string(),
                    retryable: false,
                    retry_after_ms: None,
                    emitted_any_delta,
                    saw_tool_use,
                });
            }
            let Some(event) = next else { break };
            match &event {
                MessageStreamEvent::ContentBlockStart(start) => {
                    if start.content_block.kind() == "tool_use" {
                        saw_tool_use = true;
                    }
                }
                MessageStreamEvent::ContentBlockDelta(block) => match &block.delta {
                    ContentBlockDelta::Text(delta) if !delta.text.is_empty() => {
                        emitted_any_delta = true;
                        on_text(&delta.text);
                    }
                    ContentBlockDelta::Thinking(delta) if !delta.thinking.is_empty() => {
                        emitted_any_delta = true;
                        on_thinking(&delta.thinking);
                    }
                    ContentBlockDelta::InputJson(_) => {
                        saw_tool_use = true;
                    }
                    _ => {}
                },
                _ => {}
            }
        }

        match stream.final_message().await {
            Ok(mut message) => {
                let malformed_tool_calls = extract_malformed_tool_calls(&mut message);
                let stop_reason = message.stop_reason.clone();
                Ok(LlmTurnResponse {
                    message,
                    stop_reason,
                    malformed_tool_calls,
                    effective_model: model.to_string(),
                    provider: "anthropic".to_string(),
                })
            }
            Err(err) => Err(classify_stream_error(&err, emitted_any_delta, saw_tool_use)),
        }
    }
}

/// The Anthropic SDK accumulator represents malformed streamed tool arguments as
/// `{"INVALID_JSON": "<raw>"}` and preserves empty tool names. Normalize those blocks to an
/// empty object (safe to replay in assistant history) and return model-visible error text
/// keyed by tool call id so the agent loop returns a paired error `tool_result` instead of
/// executing the call.
fn extract_malformed_tool_calls(message: &mut Message) -> HashMap<String, String> {
    let mut malformed = HashMap::new();
    for block in &mut message.content {
        let ContentBlock::ToolUse(tool_use) = block else {
            continue;
        };
        let raw_name = tool_use.name.trim().to_string();
        if raw_name.is_empty() {
            malformed.insert(
                tool_use.id.clone(),
                format!(
                    "model returned a tool call with an empty tool name (id `{}`); the call was not executed",
                    tool_use.id
                ),
            );
            tool_use.name = "invalid_tool_call".to_string();
        }
        let raw_invalid_json = tool_use
            .input
            .as_object()
            .and_then(|object| {
                if object.len() == 1 {
                    object.get("INVALID_JSON").and_then(|value| value.as_str())
                } else {
                    None
                }
            })
            .map(str::to_string);
        if let Some(raw) = raw_invalid_json {
            malformed.entry(tool_use.id.clone()).or_insert_with(|| {
                let preview: String = raw.chars().take(500).collect();
                format!(
                    "malformed JSON arguments for tool `{}` (id `{}`); raw arguments: {preview}",
                    tool_use.name, tool_use.id
                )
            });
            tool_use.input = serde_json::json!({});
        } else if !tool_use.input.is_object() {
            // Legal JSON that is not an object (array/string/number/bool/null) cannot satisfy
            // any tool input schema and must be replayed as `{}`; treat it like malformed JSON.
            let raw = tool_use.input.to_string();
            malformed.entry(tool_use.id.clone()).or_insert_with(|| {
                let preview: String = raw.chars().take(500).collect();
                format!(
                    "malformed JSON arguments for tool `{}` (id `{}`): expected a JSON object; raw arguments: {preview}",
                    tool_use.name, tool_use.id
                )
            });
            tool_use.input = serde_json::json!({});
        }
    }
    malformed
}

/// One failed attempt with retry classification and streaming progress flags.
struct AttemptFailure {
    reason: String,
    retryable: bool,
    retry_after_ms: Option<u64>,
    emitted_any_delta: bool,
    saw_tool_use: bool,
}

fn classify_call_error(err: &CallError) -> AttemptFailure {
    let reason = format_call_error(err);
    let retryable = is_retryable_call_error(err, &reason);
    let retry_after_ms = match err {
        CallError::Api(api) => api
            .retry_after()
            .map(|delay| u64::try_from(delay.as_millis()).unwrap_or(u64::MAX)),
        _ => None,
    };
    AttemptFailure {
        reason,
        retryable,
        retry_after_ms,
        emitted_any_delta: false,
        saw_tool_use: false,
    }
}

fn is_retryable_call_error(err: &CallError, reason: &str) -> bool {
    match err {
        CallError::Api(api) => {
            let status = api.status().as_u16();
            if matches!(status, 400 | 401 | 403 | 404 | 422) {
                return false;
            }
            if matches!(status, 429 | 500 | 502 | 503 | 504 | 529) {
                return true;
            }
            let haystack = format!(
                "{} {} {}",
                reason,
                api.message().unwrap_or(""),
                api.raw_body()
            )
            .to_ascii_lowercase();
            haystack.contains("overloaded")
        }
        CallError::Timeout(_) | CallError::Connection(_) | CallError::Decode(_) => true,
        CallError::Request(_) => false,
        other => other.to_string().to_ascii_lowercase().contains("overloaded"),
    }
}

/// Whether an LLM error message indicates the prompt/context exceeded the model's context
/// window (HTTP 400 `prompt is too long`, `context_length_exceeded`, `prompt_too_long`,
/// `model_context_window_exceeded` stream error events, OpenAI `maximum context length`, ...).
///
/// Such 400s are not retryable *unmodified* (`is_retryable_call_error` returns `false`), but
/// the agent loop can recover by locally truncating older history and retrying instead of
/// letting the session permanently die. Timeout/cancellation strings such as `"context
/// deadline exceeded"` never match.
pub fn is_context_overflow_error(message: &str) -> bool {
    let lower = message.to_ascii_lowercase();
    if lower.contains("context canceled")
        || lower.contains("context cancelled")
        || lower.contains("context deadline exceeded")
    {
        return false;
    }
    const PHRASES: &[&str] = &[
        "prompt is too long",
        "prompt_too_long",
        "context_length_exceeded",
        "context window exceeded",
        "context_window_exceeded",
        "model_context_window_exceeded",
        "context length exceeded",
        "maximum context length",
        "context limit exceeded",
        "input is too long",
        "input too long",
        "input length exceeds",
        "too many input tokens",
        "exceeds the context window",
        "exceed the context window",
        "exceeds context window",
        "exceed context window",
        "exceeds the context length",
        "exceed the context length",
        "exceeds model context",
        "reduce the length of the messages",
        "reduce the length of your messages",
    ];
    if PHRASES.iter().any(|p| lower.contains(p)) {
        return true;
    }
    let mentions_context = lower.contains("context window") || lower.contains("context length");
    let mentions_limit = lower.contains("exceed")
        || lower.contains("too long")
        || lower.contains("too large")
        || lower.contains("overflow");
    mentions_context && mentions_limit
}

fn classify_stream_error(
    err: &StreamError,
    emitted_any_delta: bool,
    saw_tool_use: bool,
) -> AttemptFailure {
    let reason = format_stream_error(err);
    let retry_after_ms = match err {
        StreamError::Event(event) => event
            .retry_after()
            .map(|delay| u64::try_from(delay.as_millis()).unwrap_or(u64::MAX)),
        _ => None,
    };
    let retryable = match err {
        StreamError::Event(event) => {
            event.is_retryable() || reason.to_ascii_lowercase().contains("overloaded")
        }
        StreamError::Timeout(_) | StreamError::Connection(_) | StreamError::Decode(_) => true,
        other => {
            let lower = format!("{reason} {other}").to_ascii_lowercase();
            lower.contains("overloaded") || lower.contains("connection lost")
        }
    };
    AttemptFailure {
        reason,
        retryable,
        retry_after_ms,
        emitted_any_delta,
        saw_tool_use,
    }
}

/// Compute the delay before retry number `retry_index + 1`:
/// server `retry-after` (capped at 60s) wins; otherwise `min(max_ms, base * 2^retry_index)`
/// with full jitter (`0.5..=1.0`).
fn compute_retry_delay_ms(
    retry: &LlmRetryConfig,
    retry_index: u32,
    retry_after_ms: Option<u64>,
    jitter_fraction: f64,
) -> u64 {
    if let Some(server_ms) = retry_after_ms.filter(|ms| *ms > 0) {
        return server_ms.min(MAX_RETRY_AFTER_MS);
    }
    let shift = retry_index.min(31);
    let exponential = retry
        .retry_base_ms
        .saturating_mul(1u64.checked_shl(shift).unwrap_or(u64::MAX));
    let capped = exponential.min(retry.retry_max_ms);
    if capped == 0 {
        return 0;
    }
    let jitter = 0.5 + 0.5 * jitter_fraction.clamp(0.0, 1.0);
    ((capped as f64) * jitter)
        .round()
        .clamp(1.0, capped as f64) as u64
}

/// Cheap pseudo-random fraction in `[0, 1)` without a rand dependency.
fn pseudo_random_fraction() -> f64 {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let counter = COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.subsec_nanos() as u64)
        .unwrap_or(0);
    let mut x = nanos ^ counter.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    x ^= x >> 33;
    x = x.wrapping_mul(0xFF51_AFD7_ED55_8CCD);
    x ^= x >> 33;
    x = x.wrapping_mul(0xC4CE_B9FE_1A85_EC53);
    x ^= x >> 33;
    (x as f64) / (u64::MAX as f64)
}

#[async_trait]
impl LlmProvider for LlmClient {
    async fn stream_turn<'a>(
        &'a self,
        req: LlmTurnRequest<'a>,
        on_text: TextCallback<'a>,
        on_thinking: ThinkingCallback<'a>,
    ) -> Result<LlmTurnResponse, LlmError> {
        LlmClient::stream_turn(self, req, on_text, on_thinking).await
    }

    async fn stream_turn_cancellable<'a>(
        &'a self,
        req: LlmTurnRequest<'a>,
        on_text: TextCallback<'a>,
        on_thinking: ThinkingCallback<'a>,
        cancel: Option<Arc<AtomicBool>>,
    ) -> Result<LlmTurnResponse, LlmError> {
        LlmClient::stream_turn_cancellable(self, req, on_text, on_thinking, cancel).await
    }

    fn supports_hot_settings(&self) -> bool {
        true
    }
}

/// Budget (in thinking tokens) requested for a reasoning level. Higher effort levels get a
/// larger cap; the value is always clamped below `max_tokens` (thinking tokens count toward
/// the `max_tokens` limit).
pub fn thinking_budget_for(effort: &str, max_tokens: i64) -> i64 {
    let desired = match effort {
        "low" => 1_024,
        "medium" => 2_048,
        "high" => 4_096,
        "xhigh" => 8_192,
        "max" => 12_000,
        _ => MIN_THINKING_BUDGET_TOKENS,
    };
    let cap = max_tokens.saturating_sub(1).max(1);
    let floor = MIN_THINKING_BUDGET_TOKENS.min(cap);
    desired.min(cap).max(floor)
}

/// Map a normalized reasoning level to the `output_config.effort` enum value (`none` and
/// unknown values yield `None`).
fn effort_level_for(effort: &str) -> Option<EffortLevel> {
    Some(match effort {
        "low" => EffortLevel::Low,
        "medium" => EffortLevel::Medium,
        "high" => EffortLevel::High,
        "xhigh" => EffortLevel::XHigh,
        "max" => EffortLevel::Max,
        _ => return None,
    })
}

/// Build the Messages API request parameters for one turn.
///
/// When `reasoning_effort` is `none` (or absent/unrecognized) no `thinking` / `output_config`
/// fields are sent. Otherwise `thinking: {"type":"enabled","budget_tokens":N}` and
/// `output_config: {"effort":"<level>"}` are attached.
pub fn build_message_params(
    model: &str,
    max_tokens: i64,
    system: &SystemPrompt,
    messages: &[MessageParam],
    tools: Vec<ToolUnion>,
    reasoning_effort: Option<&str>,
) -> MessageCreateParams {
    let mut params = MessageCreateParams::new(
        model.to_string(),
        messages.iter().cloned(),
        max_tokens,
    )
    .system(MessageCreateSystem::Blocks(system_prompt_to_blocks(system)));
    if !tools.is_empty() {
        params = params.tools(tools);
    }
    let level = reasoning_effort
        .and_then(normalize_reasoning_effort)
        .filter(|level| *level != "none");
    if let Some(level) = level
        && let Some(effort) = effort_level_for(level)
    {
        params = params
            .thinking(ThinkingConfigParam::enabled(thinking_budget_for(level, max_tokens)))
            .output_config(OutputConfig::new().effort(effort));
    }
    params
}

fn format_call_error(err: &CallError) -> String {
    match err {
        CallError::Api(e) => format!("API error: {e}"),
        CallError::Timeout(e) => format!("request timed out: {e}"),
        CallError::Connection(e) => format!("connection error: {e}"),
        CallError::Request(e) => format!("request could not be sent: {e}"),
        CallError::Decode(e) => format!("failed to decode API response: {e}"),
        other => format!("LLM call failed: {other}"),
    }
}

fn format_stream_error(err: &StreamError) -> String {
    match err {
        StreamError::Event(e) => format!("API error event in stream: {e}"),
        StreamError::Timeout(e) => format!("stream read timed out: {e}"),
        StreamError::Connection(e) => format!("connection lost while streaming: {e}"),
        StreamError::Decode(e) => format!("failed to decode stream event: {e}"),
        other => format!("stream failed: {other}"),
    }
}

/// Convert a segmented [`SystemPrompt`] into Anthropic `system` text blocks.
///
/// The static sections (before the dynamic boundary) form the cacheable prefix: the **last**
/// static block carries `cache_control: {type: "ephemeral"}`, which creates a cache
/// breakpoint covering every block before it (tools + the whole static prefix). Only that
/// one breakpoint is used — the Messages API accepts at most 4 `cache_control` markers per
/// request, so marking every static section would exceed the limit. Dynamic sections follow
/// without a cache marker so per-session content never invalidates the cached prefix.
/// The boundary sentinel itself is not sent to the model.
pub fn system_prompt_to_blocks(prompt: &SystemPrompt) -> Vec<TextBlockParam> {
    let (static_sections, dynamic_sections) = prompt.split_at_boundary();
    let mut blocks = Vec::with_capacity(static_sections.len() + dynamic_sections.len());

    let last_static = static_sections.len().saturating_sub(1);
    for (index, section) in static_sections.iter().enumerate() {
        let mut block = TextBlockParam::new(section.clone());
        if index == last_static {
            block = block.cache_control(CacheControl::ephemeral());
        }
        blocks.push(block);
    }
    for section in dynamic_sections {
        blocks.push(TextBlockParam::new(section.clone()));
    }
    blocks
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    // ---------- mock gateway (raw HTTP over a local TCP listener) ----------

    #[derive(Clone)]
    enum MockReply {
        Json {
            status: u16,
            body: Value,
            retry_after: Option<&'static str>,
        },
        Sse {
            events: Vec<Value>,
            /// Advertise a bigger body and close early to simulate a mid-stream disconnect.
            truncated: bool,
        },
    }

    struct MockGateway {
        base_url: String,
        requests: Arc<Mutex<Vec<Value>>>,
        task: tokio::task::JoinHandle<()>,
    }

    impl Drop for MockGateway {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    fn find_header_end(buf: &[u8]) -> Option<usize> {
        buf.windows(4).position(|window| window == b"\r\n\r\n").map(|pos| pos + 4)
    }

    async fn read_request_body(socket: &mut TcpStream) -> Option<Value> {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        let header_end = loop {
            let read = socket.read(&mut chunk).await.ok()?;
            if read == 0 {
                return None;
            }
            buf.extend_from_slice(&chunk[..read]);
            if let Some(position) = find_header_end(&buf) {
                break position;
            }
        };
        let headers = String::from_utf8_lossy(&buf[..header_end]).to_string();
        let content_length = headers
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                if name.eq_ignore_ascii_case("content-length") {
                    value.trim().parse::<usize>().ok()
                } else {
                    None
                }
            })
            .unwrap_or(0);
        while buf.len() < header_end + content_length {
            let read = socket.read(&mut chunk).await.ok()?;
            if read == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..read]);
        }
        let end = (header_end + content_length).min(buf.len());
        serde_json::from_slice(&buf[header_end..end]).ok()
    }

    fn status_reason(status: u16) -> &'static str {
        match status {
            200 => "OK",
            400 => "Bad Request",
            401 => "Unauthorized",
            403 => "Forbidden",
            404 => "Not Found",
            429 => "Too Many Requests",
            500 => "Internal Server Error",
            502 => "Bad Gateway",
            503 => "Service Unavailable",
            504 => "Gateway Timeout",
            529 => "Overloaded",
            _ => "Error",
        }
    }

    async fn write_reply(socket: &mut TcpStream, reply: MockReply) {
        match reply {
            MockReply::Json { status, body, retry_after } => {
                let text = body.to_string();
                let mut head = format!(
                    "HTTP/1.1 {status} {}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n",
                    status_reason(status),
                    text.len()
                );
                if let Some(retry_after) = retry_after {
                    head.push_str(&format!("retry-after: {retry_after}\r\n"));
                }
                head.push_str("\r\n");
                let _ = socket.write_all(head.as_bytes()).await;
                let _ = socket.write_all(text.as_bytes()).await;
            }
            MockReply::Sse { events, truncated } => {
                let mut body = String::new();
                for event in &events {
                    if let Some(kind) = event.get("type").and_then(Value::as_str) {
                        body.push_str(&format!("event: {kind}\n"));
                    }
                    body.push_str(&format!("data: {event}\n\n"));
                }
                let declared = if truncated { body.len() + 50_000 } else { body.len() };
                let head = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ncontent-length: {declared}\r\nconnection: close\r\n\r\n"
                );
                let _ = socket.write_all(head.as_bytes()).await;
                let _ = socket.write_all(body.as_bytes()).await;
            }
        }
    }

    async fn spawn_mock_gateway(replies: Vec<MockReply>) -> MockGateway {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&requests);
        let task = tokio::spawn(async move {
            let mut index = 0usize;
            loop {
                let Ok((mut socket, _)) = listener.accept().await else { break };
                if let Some(body) = read_request_body(&mut socket).await {
                    recorded.lock().unwrap().push(body);
                }
                let reply = replies
                    .get(index)
                    .or_else(|| replies.last())
                    .cloned()
                    .unwrap_or(MockReply::Json {
                        status: 500,
                        body: json!({"type": "error", "error": {"type": "api_error", "message": "mock exhausted"}}),
                        retry_after: None,
                    });
                index += 1;
                write_reply(&mut socket, reply).await;
                let _ = socket.shutdown().await;
            }
        });
        MockGateway { base_url: format!("http://{addr}"), requests, task }
    }

    fn sse_text_reply(parts: &[&str]) -> Vec<Value> {
        let mut events = vec![
            json!({
                "type": "message_start",
                "message": {
                    "id": "msg_mock",
                    "type": "message",
                    "role": "assistant",
                    "model": "mock-model",
                    "content": [],
                    "stop_reason": null,
                    "stop_sequence": null,
                    "usage": {
                        "input_tokens": 10,
                        "output_tokens": 0,
                        "cache_read_input_tokens": 0,
                        "cache_creation_input_tokens": 0
                    }
                }
            }),
            json!({"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}}),
        ];
        for part in parts {
            events.push(json!({
                "type": "content_block_delta",
                "index": 0,
                "delta": {"type": "text_delta", "text": part}
            }));
        }
        events.push(json!({"type": "content_block_stop", "index": 0}));
        events.push(json!({
            "type": "message_delta",
            "delta": {"stop_reason": "end_turn", "stop_sequence": null},
            "usage": {"output_tokens": 7}
        }));
        events.push(json!({"type": "message_stop"}));
        events
    }

    fn error_body(kind: &str, message: &str) -> Value {
        json!({"type": "error", "error": {"type": kind, "message": message}})
    }

    fn retry_test_config(base_url: &str) -> Config {
        Config {
            model: "primary-model".into(),
            base_url: Some(base_url.to_string()),
            api_key: Some("sk-test-key".into()),
            llm_max_retries: 4,
            llm_retry_base_ms: 100,
            llm_retry_max_ms: 1_000,
            llm_fallback_models: Vec::new(),
            llm_retry_mid_stream: false,
            ..Config::default()
        }
    }

    fn instant_sleep() -> (RetrySleepFn, Arc<Mutex<Vec<u64>>>) {
        let delays = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&delays);
        let sleep: RetrySleepFn = Arc::new(move |ms| {
            recorded.lock().unwrap().push(ms);
            Box::pin(async {})
        });
        (sleep, delays)
    }

    /// Run one `stream_turn` call and collect emitted text + retry notices.
    async fn collect_stream(
        client: &LlmClient,
        prompt: &str,
    ) -> (Result<LlmTurnResponse, LlmError>, String, Vec<LlmRetryNotice>) {
        let system = SystemPrompt::from_text("test system prompt");
        let messages = vec![MessageParam::user(prompt.to_string())];
        let mut text = String::new();
        let mut thinking = String::new();
        let mut notices = Vec::new();
        let mut on_text = |delta: &str| text.push_str(delta);
        let mut on_thinking = |delta: &str| thinking.push_str(delta);
        let mut on_retry = |notice: &LlmRetryNotice| notices.push(notice.clone());
        let result = {
            let req = LlmTurnRequest {
                system: &system,
                messages: &messages,
                tools: Vec::new(),
                reasoning_effort: None,
                on_retry: Some(&mut on_retry),
                usage: None,
            };
            client.stream_turn(req, &mut on_text, &mut on_thinking).await
        };
        let _ = thinking;
        (result, text, notices)
    }

    #[tokio::test]
    async fn retries_429_with_retry_after_and_backoff_then_succeeds() {
        let server = spawn_mock_gateway(vec![
            MockReply::Json {
                status: 429,
                body: error_body("rate_limit_error", "rate limit exceeded"),
                retry_after: Some("1"),
            },
            MockReply::Json {
                status: 429,
                body: error_body("overloaded_error", "Overloaded"),
                retry_after: None,
            },
            MockReply::Sse { events: sse_text_reply(&["Hello", " world"]), truncated: false },
        ])
        .await;
        let cfg = retry_test_config(&server.base_url);
        let (sleep, delays) = instant_sleep();
        let client = LlmClient::from_config_with_sleep(&cfg, sleep).unwrap();

        let (result, text, notices) = collect_stream(&client, "hi").await;
        let response = result.expect("retry should recover");
        assert_eq!(text, "Hello world");
        assert_eq!(response.message.text(), "Hello world");
        assert_eq!(response.stop_reason, Some(StopReason::EndTurn));

        assert_eq!(notices.len(), 2, "{notices:?}");
        assert_eq!(notices[0].phase, "retry");
        assert_eq!(notices[0].attempt, 1);
        assert_eq!(notices[0].max_attempts, 4);
        assert_eq!(notices[0].delay_ms, 1_000, "Retry-After seconds wins over backoff");
        assert_eq!(notices[0].model, "primary-model");
        assert_eq!(notices[1].attempt, 2);
        assert!(
            (100..=200).contains(&notices[1].delay_ms),
            "second retry uses base*2 with 0.5..1.0 jitter: {}",
            notices[1].delay_ms
        );
        assert_eq!(notices[1].model, "primary-model");

        let recorded_delays = delays.lock().unwrap().clone();
        assert_eq!(recorded_delays, vec![1_000, notices[1].delay_ms]);
        let requests = server.requests.lock().unwrap().clone();
        assert_eq!(requests.len(), 3);
        assert_eq!(requests[0]["model"], "primary-model");
        assert_eq!(requests[1]["model"], "primary-model");
        assert_eq!(requests[2]["model"], "primary-model");
        assert_eq!(client.model(), "primary-model");
    }

    #[tokio::test]
    async fn non_retryable_401_and_400_fail_after_a_single_request() {
        for (status, kind, message) in [
            (401, "authentication_error", "invalid api key"),
            (400, "invalid_request_error", "bad request"),
        ] {
            let server = spawn_mock_gateway(vec![MockReply::Json {
                status,
                body: error_body(kind, message),
                retry_after: None,
            }])
            .await;
            let cfg = retry_test_config(&server.base_url);
            let (sleep, delays) = instant_sleep();
            let client = LlmClient::from_config_with_sleep(&cfg, sleep).unwrap();
            let (result, text, notices) = collect_stream(&client, "hi").await;
            assert!(result.is_err(), "status {status} must fail");
            assert!(text.is_empty());
            assert!(notices.is_empty(), "no retry event for {status}: {notices:?}");
            assert!(delays.lock().unwrap().is_empty());
            assert_eq!(
                server.requests.lock().unwrap().len(),
                1,
                "status {status} must not be retried"
            );
        }
    }

    #[tokio::test]
    async fn exhausted_retries_switch_to_fallback_model_without_polluting_shared_client() {
        let server = spawn_mock_gateway(vec![
            MockReply::Json {
                status: 500,
                body: error_body("api_error", "internal error"),
                retry_after: None,
            },
            MockReply::Json {
                status: 502,
                body: error_body("api_error", "bad gateway"),
                retry_after: None,
            },
            MockReply::Json {
                status: 503,
                body: error_body("overloaded_error", "service overloaded"),
                retry_after: None,
            },
            MockReply::Sse { events: sse_text_reply(&["from backup"]), truncated: false },
            MockReply::Sse { events: sse_text_reply(&["second call"]), truncated: false },
        ])
        .await;
        let mut cfg = retry_test_config(&server.base_url);
        cfg.llm_max_retries = 2;
        cfg.llm_retry_base_ms = 10;
        cfg.llm_retry_max_ms = 100;
        cfg.llm_fallback_models = vec!["backup-a".into(), "backup-b".into()];
        let (sleep, _delays) = instant_sleep();
        let client = LlmClient::from_config_with_sleep(&cfg, sleep).unwrap();

        let (result, text, notices) = collect_stream(&client, "hi").await;
        let response = result.expect("fallback model should succeed");
        assert_eq!(text, "from backup");
        assert_eq!(response.message.text(), "from backup");
        // The fallback is per-turn only: the shared client model stays at its configured value.
        assert_eq!(client.model(), "primary-model");
        assert_eq!(client.last_model(), "primary-model");

        let phases: Vec<&str> = notices.iter().map(|notice| notice.phase.as_str()).collect();
        assert_eq!(phases, vec!["retry", "retry", "fallback"], "{notices:?}");
        assert_eq!(notices[0].attempt, 1);
        assert_eq!(notices[0].max_attempts, 2);
        assert_eq!(notices[1].attempt, 2);
        assert_eq!(notices[1].max_attempts, 2);
        let fallback = notices.last().unwrap();
        assert_eq!(fallback.model, "backup-a");
        assert_eq!(fallback.attempt, 1);
        assert_eq!(fallback.max_attempts, 2, "one of two fallback models");
        assert_eq!(fallback.delay_ms, 0);
        assert!(
            fallback.reason.to_ascii_lowercase().contains("overloaded")
                || fallback.reason.contains("503"),
            "{}",
            fallback.reason
        );

        let requests = server.requests.lock().unwrap().clone();
        assert_eq!(requests.len(), 4, "3 primary attempts + 1 fallback attempt");
        assert_eq!(requests[0]["model"], "primary-model");
        assert_eq!(requests[1]["model"], "primary-model");
        assert_eq!(requests[2]["model"], "primary-model");
        assert_eq!(requests[3]["model"], "backup-a");

        // The next request on the same shared client starts from the configured model again.
        let (result2, text2, notices2) = collect_stream(&client, "again").await;
        assert!(result2.is_ok());
        assert_eq!(text2, "second call");
        assert!(notices2.is_empty(), "{notices2:?}");
        assert_eq!(client.model(), "primary-model");
        let requests = server.requests.lock().unwrap().clone();
        assert_eq!(requests.len(), 5);
        assert_eq!(requests[4]["model"], "primary-model");
    }

    #[tokio::test]
    async fn zero_max_retries_fails_after_one_attempt() {
        let server = spawn_mock_gateway(vec![MockReply::Json {
            status: 500,
            body: error_body("api_error", "boom"),
            retry_after: None,
        }])
        .await;
        let mut cfg = retry_test_config(&server.base_url);
        cfg.llm_max_retries = 0;
        let (sleep, delays) = instant_sleep();
        let client = LlmClient::from_config_with_sleep(&cfg, sleep).unwrap();
        let (result, _text, notices) = collect_stream(&client, "hi").await;
        assert!(result.is_err());
        assert!(notices.is_empty());
        assert!(delays.lock().unwrap().is_empty());
        assert_eq!(server.requests.lock().unwrap().len(), 1);
        assert_eq!(client.model(), "primary-model");
    }

    #[tokio::test]
    async fn mid_stream_disconnect_after_text_is_not_retried_by_default() {
        let mut partial = sse_text_reply(&["partial"]);
        // Drop the stop/done events after the text delta to simulate a broken stream.
        partial.truncate(3); // message_start, content_block_start, one text_delta
        let server = spawn_mock_gateway(vec![
            MockReply::Sse { events: partial, truncated: true },
            MockReply::Sse { events: sse_text_reply(&["should not appear"]), truncated: false },
        ])
        .await;
        let cfg = retry_test_config(&server.base_url);
        let (sleep, _delays) = instant_sleep();
        let client = LlmClient::from_config_with_sleep(&cfg, sleep).unwrap();

        let (result, text, notices) = collect_stream(&client, "hi").await;
        assert!(result.is_err(), "mid-stream failure must surface an error by default");
        assert_eq!(text, "partial", "emitted text must not be duplicated");
        assert!(notices.is_empty(), "no retry notice by default: {notices:?}");
        assert_eq!(server.requests.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn mid_stream_retry_opt_in_retries_when_no_tool_use_was_emitted() {
        let mut partial = sse_text_reply(&["partial"]);
        partial.truncate(3);
        let server = spawn_mock_gateway(vec![
            MockReply::Sse { events: partial, truncated: true },
            MockReply::Sse { events: sse_text_reply(&["complete"]), truncated: false },
        ])
        .await;
        let mut cfg = retry_test_config(&server.base_url);
        cfg.llm_retry_mid_stream = true;
        let (sleep, _delays) = instant_sleep();
        let client = LlmClient::from_config_with_sleep(&cfg, sleep).unwrap();
        let (result, text, notices) = collect_stream(&client, "hi").await;
        let response = result.expect("opt-in mid-stream retry should succeed");
        assert_eq!(response.message.text(), "complete");
        assert_eq!(text, "partialcomplete");
        assert_eq!(notices.len(), 1);
        assert_eq!(notices[0].phase, "retry");
        assert_eq!(server.requests.lock().unwrap().len(), 2);
    }

    #[test]
    fn retry_delay_uses_retry_after_cap_backoff_and_jitter() {
        let retry = LlmRetryConfig {
            max_retries: 4,
            retry_base_ms: 500,
            retry_max_ms: 15_000,
            fallback_models: Vec::new(),
            retry_mid_stream: false,
        };
        assert_eq!(compute_retry_delay_ms(&retry, 0, None, 1.0), 500);
        assert_eq!(compute_retry_delay_ms(&retry, 0, None, 0.0), 250);
        assert_eq!(compute_retry_delay_ms(&retry, 1, None, 1.0), 1_000);
        assert_eq!(compute_retry_delay_ms(&retry, 10, None, 1.0), 15_000);
        assert_eq!(compute_retry_delay_ms(&retry, 0, Some(2_000), 0.0), 2_000);
        assert_eq!(compute_retry_delay_ms(&retry, 0, Some(120_000), 1.0), 60_000);
        assert_eq!(compute_retry_delay_ms(&retry, 0, Some(0), 1.0), 500);

        let zero = LlmRetryConfig { retry_base_ms: 0, retry_max_ms: 0, ..retry };
        assert_eq!(compute_retry_delay_ms(&zero, 0, None, 0.5), 0);
        assert!((0.0..1.0).contains(&pseudo_random_fraction()));
    }

    #[test]
    fn static_sections_get_a_cache_breakpoint_and_dynamic_ones_do_not() {
        let mut prompt = SystemPrompt::new();
        prompt.push_static("static one");
        prompt.push_static("static two");
        prompt.push_dynamic("dynamic one");
        prompt.push_dynamic("dynamic two");

        let blocks = system_prompt_to_blocks(&prompt);
        assert_eq!(blocks.len(), 4, "boundary sentinel is not sent as a block");
        let json: Vec<serde_json::Value> =
            blocks.iter().map(|block| serde_json::to_value(block).unwrap()).collect();

        // Static blocks: text preserved, only the last static block carries the breakpoint.
        assert_eq!(json[0]["type"], "text");
        assert_eq!(json[0]["text"], "static one");
        assert!(json[0].get("cache_control").is_none(), "only one breakpoint: {}", json[0]);
        assert_eq!(json[1]["text"], "static two");
        assert_eq!(json[1]["cache_control"]["type"], "ephemeral");

        // Dynamic blocks: no cache marker.
        assert_eq!(json[2]["text"], "dynamic one");
        assert!(json[2].get("cache_control").is_none(), "{}", json[2]);
        assert_eq!(json[3]["text"], "dynamic two");
        assert!(json[3].get("cache_control").is_none(), "{}", json[3]);

        // The boundary sentinel is never sent to the model.
        assert!(json.iter().all(|b| b["text"] != crate::prompts::SYSTEM_PROMPT_DYNAMIC_BOUNDARY));
    }

    #[test]
    fn single_section_prompt_becomes_one_cached_block() {
        let prompt = SystemPrompt::from_text("test system prompt");
        let blocks = system_prompt_to_blocks(&prompt);
        assert_eq!(blocks.len(), 1);
        let json = serde_json::to_value(&blocks[0]).unwrap();
        assert_eq!(json["text"], "test system prompt");
        assert_eq!(json["cache_control"]["type"], "ephemeral");
    }

    #[test]
    fn prompt_without_static_sections_has_no_cache_marker() {
        let mut prompt = SystemPrompt::new();
        prompt.push_dynamic("only dynamic");
        let blocks = system_prompt_to_blocks(&prompt);
        assert_eq!(blocks.len(), 1);
        let json = serde_json::to_value(&blocks[0]).unwrap();
        assert_eq!(json["text"], "only dynamic");
        assert!(json.get("cache_control").is_none());
    }

    #[test]
    fn full_system_prompt_marks_the_last_static_section() {
        let mut input = crate::prompts::SystemPromptInput::new("/work/project", "2026-12-21");
        input.tool_names = vec!["bash".into()];
        let prompt = crate::prompts::build_system_prompt(&input);
        let blocks = system_prompt_to_blocks(&prompt);
        assert_eq!(blocks.len(), prompt.static_sections().len() + prompt.dynamic_sections().len());
        let json: Vec<serde_json::Value> =
            blocks.iter().map(|block| serde_json::to_value(block).unwrap()).collect();
        let last_static = prompt.static_sections().len() - 1;
        for (index, block) in json.iter().enumerate() {
            if index == last_static {
                assert_eq!(block["cache_control"]["type"], "ephemeral");
            } else {
                assert!(block.get("cache_control").is_none(), "block {index}: {block}");
            }
        }
    }

    fn params_json(reasoning_effort: Option<&str>, max_tokens: i64) -> serde_json::Value {
        let prompt = SystemPrompt::from_text("test system prompt");
        let messages = vec![MessageParam::user("hello")];
        let params = build_message_params(
            "test-model",
            max_tokens,
            &prompt,
            &messages,
            Vec::new(),
            reasoning_effort,
        );
        serde_json::to_value(&params).unwrap()
    }

    #[test]
    fn reasoning_effort_none_or_absent_sends_no_thinking_params() {
        for effort in [None, Some("none"), Some("NONE"), Some("unknown-level")] {
            let json = params_json(effort, 16_000);
            assert!(json.get("thinking").is_none(), "effort {effort:?}: {json}");
            assert!(json.get("output_config").is_none(), "effort {effort:?}: {json}");
            assert_eq!(json["model"], "test-model");
            assert_eq!(json["max_tokens"], 16_000);
        }
    }

    #[test]
    fn reasoning_effort_levels_send_enabled_thinking_and_output_effort() {
        for (effort, expected_budget) in [
            ("low", 1_024),
            ("medium", 2_048),
            ("high", 4_096),
            ("xhigh", 8_192),
            ("max", 12_000),
        ] {
            let json = params_json(Some(effort), 16_000);
            assert_eq!(json["thinking"]["type"], "enabled", "effort {effort}: {json}");
            assert_eq!(json["thinking"]["budget_tokens"], expected_budget, "effort {effort}: {json}");
            assert_eq!(json["output_config"]["effort"], effort, "effort {effort}: {json}");
        }
    }

    #[test]
    fn thinking_budget_is_clamped_below_max_tokens() {
        assert_eq!(thinking_budget_for("low", 16_000), 1_024);
        assert_eq!(thinking_budget_for("max", 16_000), 12_000);
        // Budget must stay below max_tokens (thinking tokens count toward the limit).
        assert_eq!(thinking_budget_for("max", 8_000), 7_999);
        assert_eq!(thinking_budget_for("high", 2_000), 1_999);
        // Degenerate tiny max_tokens: clamp to max_tokens - 1 rather than exceeding it.
        assert_eq!(thinking_budget_for("low", 400), 399);

        let json = params_json(Some("max"), 8_000);
        assert_eq!(json["thinking"]["budget_tokens"], 7_999);
        assert_eq!(json["output_config"]["effort"], "max");
    }

    fn sse_empty_reply() -> Vec<Value> {
        vec![
            json!({
                "type": "message_start",
                "message": {
                    "id": "msg_empty",
                    "type": "message",
                    "role": "assistant",
                    "model": "mock-model",
                    "content": [],
                    "stop_reason": null,
                    "stop_sequence": null,
                    "usage": {
                        "input_tokens": 0,
                        "output_tokens": 0,
                        "cache_read_input_tokens": 0,
                        "cache_creation_input_tokens": 0
                    }
                }
            }),
            json!({
                "type": "message_delta",
                "delta": {"stop_reason": "end_turn", "stop_sequence": null},
                "usage": {"output_tokens": 0}
            }),
            json!({"type": "message_stop"}),
        ]
    }

    #[tokio::test]
    async fn empty_completion_is_retried_once_then_succeeds() {
        let server = spawn_mock_gateway(vec![
            MockReply::Sse { events: sse_empty_reply(), truncated: false },
            MockReply::Sse { events: sse_text_reply(&["recovered"]), truncated: false },
        ])
        .await;
        let cfg = retry_test_config(&server.base_url);
        let (sleep, delays) = instant_sleep();
        let client = LlmClient::from_config_with_sleep(&cfg, sleep).unwrap();

        let (result, text, notices) = collect_stream(&client, "hi").await;
        let response = result.expect("empty completion should be retried and recover");
        assert_eq!(text, "recovered");
        assert_eq!(response.message.text(), "recovered");
        assert_eq!(server.requests.lock().unwrap().len(), 2, "one empty retry only");
        assert_eq!(notices.len(), 1, "{notices:?}");
        assert_eq!(notices[0].reason, "empty completion response");
        assert_eq!(notices[0].attempt, 1);
        assert_eq!(notices[0].max_attempts, 1);
        assert!(delays.lock().unwrap().is_empty(), "empty retry is immediate");
    }

    #[test]
    fn generic_empty_completion_excludes_explicit_refusal_and_limits() {
        let make = |stop: &str| {
            let mut message: Message = serde_json::from_value(json!({
                "id": "msg_empty_test",
                "type": "message",
                "role": "assistant",
                "model": "mock-model",
                "content": [],
                "stop_reason": stop,
                "stop_sequence": null,
                "usage": {
                    "input_tokens": 0,
                    "output_tokens": 0,
                    "cache_read_input_tokens": 0,
                    "cache_creation_input_tokens": 0
                }
            }))
            .unwrap();
            let stop_reason = message.stop_reason.clone();
            let _ = &mut message;
            LlmTurnResponse {
                message,
                stop_reason,
                malformed_tool_calls: HashMap::new(),
                effective_model: "mock-model".into(),
                provider: "anthropic".into(),
            }
        };
        assert!(is_generic_empty_completion(&make("end_turn")));
        assert!(!is_generic_empty_completion(&make("refusal")));
        assert!(!is_generic_empty_completion(&make("max_tokens")));
        assert!(!is_generic_empty_completion(&make("model_context_window_exceeded")));
        assert!(!is_generic_empty_completion(&make("pause_turn")));
    }

    #[tokio::test]
    async fn malformed_streamed_tool_json_is_normalized_for_the_agent_loop() {
        let events = vec![
            json!({
                "type": "message_start",
                "message": {
                    "id": "msg_bad_tool", "type": "message", "role": "assistant", "model": "mock-model",
                    "content": [], "stop_reason": null, "stop_sequence": null,
                    "usage": {"input_tokens": 10, "output_tokens": 0, "cache_read_input_tokens": 0, "cache_creation_input_tokens": 0}
                }
            }),
            json!({
                "type": "content_block_start", "index": 0,
                "content_block": {"type": "tool_use", "id": "call_bad", "name": "bash", "input": {}}
            }),
            json!({
                "type": "content_block_delta", "index": 0,
                "delta": {"type": "input_json_delta", "partial_json": "{not-json"}
            }),
            json!({"type": "content_block_stop", "index": 0}),
            json!({
                "type": "message_delta",
                "delta": {"stop_reason": "tool_use", "stop_sequence": null},
                "usage": {"output_tokens": 4}
            }),
            json!({"type": "message_stop"}),
        ];
        let server = spawn_mock_gateway(vec![MockReply::Sse { events, truncated: false }]).await;
        let cfg = retry_test_config(&server.base_url);
        let (sleep, _delays) = instant_sleep();
        let client = LlmClient::from_config_with_sleep(&cfg, sleep).unwrap();
        let (result, _text, notices) = collect_stream(&client, "hi").await;
        let response = result.expect("malformed tool JSON must not fail the request");
        assert!(notices.is_empty());
        assert_eq!(response.stop_reason, Some(StopReason::ToolUse));
        assert!(response.malformed_tool_calls.contains_key("call_bad"));
        assert!(response.malformed_tool_calls["call_bad"].contains("malformed JSON arguments"));
        let tool = response.message.tool_uses().next().expect("tool_use block");
        assert_eq!(tool.id, "call_bad");
        assert_eq!(tool.name, "bash");
        assert_eq!(tool.input, json!({}));
    }

    #[test]
    fn malformed_non_object_tool_input_is_normalized_and_reported() {
        let mut message: Message = serde_json::from_value(json!({
            "id": "msg_nonobj", "type": "message", "role": "assistant", "model": "m",
            "content": [{"type": "tool_use", "id": "call_nonobj", "name": "bash", "input": [1, 2]}],
            "stop_reason": "tool_use", "stop_sequence": null,
            "usage": {"input_tokens": 1, "output_tokens": 1, "cache_read_input_tokens": 0, "cache_creation_input_tokens": 0}
        }))
        .unwrap();
        let malformed = extract_malformed_tool_calls(&mut message);
        assert!(malformed.contains_key("call_nonobj"), "{malformed:?}");
        assert!(malformed["call_nonobj"].contains("malformed JSON arguments"), "{}", malformed["call_nonobj"]);
        assert!(malformed["call_nonobj"].contains("JSON object"), "{}", malformed["call_nonobj"]);
        let tool = message.tool_uses().next().expect("tool_use block");
        assert_eq!(tool.input, json!({}));
    }

    #[tokio::test]
    async fn mid_stream_retry_does_not_re_emit_already_sent_prefix() {
        let mut partial = sse_text_reply(&["partial"]);
        partial.truncate(3);
        let server = spawn_mock_gateway(vec![
            MockReply::Sse { events: partial, truncated: true },
            MockReply::Sse { events: sse_text_reply(&["partial", " recovered"]), truncated: false },
        ])
        .await;
        let mut cfg = retry_test_config(&server.base_url);
        cfg.llm_retry_mid_stream = true;
        let (sleep, _delays) = instant_sleep();
        let client = LlmClient::from_config_with_sleep(&cfg, sleep).unwrap();
        let (result, text, notices) = collect_stream(&client, "hi").await;
        let response = result.expect("mid-stream retry should recover");
        assert_eq!(response.message.text(), "partial recovered");
        assert_eq!(text, "partial recovered", "already-sent prefix must not be duplicated");
        assert_eq!(notices.len(), 1);
        assert_eq!(server.requests.lock().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn cancellation_during_retry_backoff_returns_promptly() {
        let server = spawn_mock_gateway(vec![MockReply::Json {
            status: 500,
            body: error_body("api_error", "boom"),
            retry_after: None,
        }])
        .await;
        let mut cfg = retry_test_config(&server.base_url);
        cfg.llm_max_retries = 3;
        cfg.llm_retry_base_ms = 10_000;
        cfg.llm_retry_max_ms = 10_000;
        let client = LlmClient::from_config(&cfg).unwrap();
        let system = SystemPrompt::from_text("test system prompt");
        let messages = vec![MessageParam::user("hi".to_string())];
        let flag = Arc::new(AtomicBool::new(false));
        let setter = {
            let flag = Arc::clone(&flag);
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(40)).await;
                flag.store(true, Ordering::SeqCst);
            })
        };
        let mut text = String::new();
        let mut thinking = String::new();
        let mut on_text = |delta: &str| text.push_str(delta);
        let mut on_thinking = |delta: &str| thinking.push_str(delta);
        let started = SystemTime::now();
        let result = tokio::time::timeout(
            Duration::from_secs(2),
            client.stream_turn_cancellable(
                LlmTurnRequest {
                    system: &system,
                    messages: &messages,
                    tools: Vec::new(),
                    reasoning_effort: None,
                    on_retry: None,
                    usage: None,
                },
                &mut on_text,
                &mut on_thinking,
                Some(Arc::clone(&flag)),
            ),
        )
        .await
        .expect("backoff must observe cancellation instead of sleeping 10s");
        setter.abort();
        let err = match result {
            Ok(_) => panic!("cancelled request must fail"),
            Err(err) => err,
        };
        assert!(err.message.contains("cancelled"), "{}", err.message);
        assert!(started.elapsed().unwrap() < Duration::from_secs(1));
        assert!(text.is_empty() && thinking.is_empty());
        assert_eq!(server.requests.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn cancellation_before_first_attempt_makes_no_request() {
        let server = spawn_mock_gateway(vec![MockReply::Sse {
            events: sse_text_reply(&["should not run"]),
            truncated: false,
        }])
        .await;
        let cfg = retry_test_config(&server.base_url);
        let (sleep, _delays) = instant_sleep();
        let client = LlmClient::from_config_with_sleep(&cfg, sleep).unwrap();
        let system = SystemPrompt::from_text("test system prompt");
        let messages = vec![MessageParam::user("hi".to_string())];
        let mut text = String::new();
        let mut on_text = |delta: &str| text.push_str(delta);
        let mut on_thinking = |_delta: &str| {};
        let result = client
            .stream_turn_cancellable(
                LlmTurnRequest {
                    system: &system,
                    messages: &messages,
                    tools: Vec::new(),
                    reasoning_effort: None,
                    on_retry: None,
                    usage: None,
                },
                &mut on_text,
                &mut on_thinking,
                Some(Arc::new(AtomicBool::new(true))),
            )
            .await;
        let err = match result {
            Ok(_) => panic!("pre-cancelled request must fail"),
            Err(err) => err,
        };
        assert!(err.message.contains("cancelled"), "{}", err.message);
        assert!(text.is_empty());
        assert_eq!(server.requests.lock().unwrap().len(), 0);
    }

    fn test_usage_meta(store: &Arc<crate::usage::UsageStore>) -> crate::usage::UsageMeta {
        crate::usage::UsageMeta {
            store: Arc::clone(store),
            source: crate::usage::UsageSource::ChatMain,
            actor_id: None,
            project_id: Some("proj-1".into()),
            project_name: Some("Project One".into()),
            session_id: Some("sess-1".into()),
            session_title: Some("Session One".into()),
            run_id: Some("run-7".into()),
            agent_id: Some("main".into()),
            agent_type: Some("main".into()),
            parent_agent_id: None,
            task_id: None,
            turn: Some(2),
            requested_model: "primary-model".into(),
            provider_hint: Some("anthropic".into()),
        }
    }

    async fn stream_with_usage(
        client: &LlmClient,
        usage: Option<&crate::usage::UsageMeta>,
    ) -> Result<LlmTurnResponse, LlmError> {
        let system = SystemPrompt::from_text("test system prompt");
        let messages = vec![MessageParam::user("hi".to_string())];
        let mut on_text = |_delta: &str| {};
        let mut on_thinking = |_delta: &str| {};
        client
            .stream_turn(
                LlmTurnRequest {
                    system: &system,
                    messages: &messages,
                    tools: Vec::new(),
                    reasoning_effort: None,
                    on_retry: None,
                    usage,
                },
                &mut on_text,
                &mut on_thinking,
            )
            .await
    }

    #[tokio::test]
    async fn usage_meta_records_exactly_one_entry_on_success_and_none_is_noop() {
        let server = spawn_mock_gateway(vec![MockReply::Sse {
            events: sse_text_reply(&["Hello"]),
            truncated: false,
        }])
        .await;
        let cfg = retry_test_config(&server.base_url);
        let (sleep, _) = instant_sleep();
        let client = LlmClient::from_config_with_sleep(&cfg, sleep).unwrap();
        let dir = crate::agents::testing::TempDir::new("llm-usage-record");
        let store = crate::usage::UsageStore::open(dir.path().join("usage.jsonl"));
        let meta = test_usage_meta(&store);

        let response = stream_with_usage(&client, Some(&meta)).await.expect("turn succeeds");
        assert_eq!(response.effective_model, "primary-model");
        assert_eq!(response.provider, "anthropic");

        let records = store.query_all(&crate::usage::UsageFilter::default());
        assert_eq!(records.len(), 1, "exactly one record per successful turn");
        let record = &records[0];
        assert_eq!(record.source, crate::usage::UsageSource::ChatMain);
        assert_eq!(record.model, "primary-model");
        assert_eq!(record.requested_model, "primary-model");
        assert_eq!(record.provider, "anthropic");
        assert_eq!(record.project_id.as_deref(), Some("proj-1"));
        assert_eq!(record.project_name.as_deref(), Some("Project One"));
        assert_eq!(record.session_id.as_deref(), Some("sess-1"));
        assert_eq!(record.session_title.as_deref(), Some("Session One"));
        assert_eq!(record.run_id.as_deref(), Some("run-7"));
        assert_eq!(record.agent_id.as_deref(), Some("main"));
        assert_eq!(record.agent_type.as_deref(), Some("main"));
        assert_eq!(record.turn, Some(2));
        assert_eq!(record.input_tokens, 10);
        assert_eq!(record.output_tokens, 7);
        assert_eq!(record.cache_read_input_tokens, 0);
        assert_eq!(record.cache_creation_input_tokens, 0);
        assert_eq!(record.total_tokens(), 17);

        // `usage: None` leaves the store untouched.
        let response = stream_with_usage(&client, None).await.expect("turn succeeds without usage");
        assert_eq!(response.effective_model, "primary-model");
        assert_eq!(response.provider, "anthropic");
        assert_eq!(store.query_all(&crate::usage::UsageFilter::default()).len(), 1);
        assert_eq!(server.requests.lock().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn usage_records_effective_fallback_model_and_skips_failed_turns() {
        let server = spawn_mock_gateway(vec![
            MockReply::Json {
                status: 500,
                body: error_body("api_error", "internal error"),
                retry_after: None,
            },
            MockReply::Sse { events: sse_text_reply(&["from backup"]), truncated: false },
            MockReply::Json {
                status: 400,
                body: error_body("invalid_request_error", "bad request"),
                retry_after: None,
            },
        ])
        .await;
        let mut cfg = retry_test_config(&server.base_url);
        cfg.llm_max_retries = 0;
        cfg.llm_fallback_models = vec!["backup-a".into()];
        let (sleep, _) = instant_sleep();
        let client = LlmClient::from_config_with_sleep(&cfg, sleep).unwrap();
        let dir = crate::agents::testing::TempDir::new("llm-usage-fallback");
        let store = crate::usage::UsageStore::open(dir.path().join("usage.jsonl"));
        let meta = test_usage_meta(&store);

        let response = stream_with_usage(&client, Some(&meta)).await.expect("fallback succeeds");
        assert_eq!(response.effective_model, "backup-a");
        assert_eq!(response.provider, "anthropic");
        let records = store.query_all(&crate::usage::UsageFilter::default());
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].model, "backup-a", "effective model after fallback");
        assert_eq!(records[0].requested_model, "primary-model");
        assert_eq!(records[0].provider, "anthropic");
        assert_eq!(records[0].input_tokens, 10);
        assert_eq!(records[0].output_tokens, 7);

        // A failed turn (non-retryable 400) records nothing.
        assert!(stream_with_usage(&client, Some(&meta)).await.is_err());
        assert_eq!(store.query_all(&crate::usage::UsageFilter::default()).len(), 1);
    }

    #[tokio::test]
    async fn empty_completion_retry_records_only_the_successful_response() {
        let server = spawn_mock_gateway(vec![
            MockReply::Sse { events: sse_empty_reply(), truncated: false },
            MockReply::Sse { events: sse_text_reply(&["recovered"]), truncated: false },
        ])
        .await;
        let cfg = retry_test_config(&server.base_url);
        let (sleep, _) = instant_sleep();
        let client = LlmClient::from_config_with_sleep(&cfg, sleep).unwrap();
        let dir = crate::agents::testing::TempDir::new("llm-usage-empty-retry");
        let store = crate::usage::UsageStore::open(dir.path().join("usage.jsonl"));
        let meta = test_usage_meta(&store);

        let response = stream_with_usage(&client, Some(&meta)).await.expect("empty retry recovers");
        assert_eq!(response.message.text(), "recovered");
        let records = store.query_all(&crate::usage::UsageFilter::default());
        assert_eq!(records.len(), 1, "the discarded empty completion is not recorded");
        assert_eq!(records[0].output_tokens, 7, "usage comes from the successful retry");
        assert_eq!(records[0].model, "primary-model");
    }

    #[test]
    fn record_success_maps_usage_counters_including_cache() {
        let dir = crate::agents::testing::TempDir::new("llm-usage-helper");
        let store = crate::usage::UsageStore::open(dir.path().join("usage.jsonl"));
        let meta = test_usage_meta(&store);
        let message: Message = serde_json::from_value(json!({
            "id": "msg_usage", "type": "message", "role": "assistant", "model": "mock-model",
            "content": [{"type": "text", "text": "ok"}], "stop_reason": "end_turn", "stop_sequence": null,
            "usage": {
                "input_tokens": 100,
                "output_tokens": 20,
                "cache_read_input_tokens": 300,
                "cache_creation_input_tokens": 40
            }
        }))
        .unwrap();

        record_success(Some(&meta), "effective-x", "openai", &message);
        let records = store.query_all(&crate::usage::UsageFilter::default());
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].model, "effective-x");
        assert_eq!(records[0].provider, "openai");
        assert_eq!(records[0].input_tokens, 100);
        assert_eq!(records[0].output_tokens, 20);
        assert_eq!(records[0].cache_read_input_tokens, 300);
        assert_eq!(records[0].cache_creation_input_tokens, 40);
        assert_eq!(records[0].total_tokens(), 460);
        assert!((records[0].cache_hit_rate() - 300.0 / 440.0).abs() < 1e-12);

        record_success(None, "ignored", "anthropic", &message);
        assert_eq!(store.query_all(&crate::usage::UsageFilter::default()).len(), 1);
    }

    /// Minimal one-connection OpenAI-compatible mock endpoint returning an SSE text reply,
    /// recording `(path, body)` of each request.
    async fn spawn_openai_mock(
        reply: &'static str,
    ) -> (String, Arc<Mutex<Vec<(String, serde_json::Value)>>>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let requests: Arc<Mutex<Vec<(String, serde_json::Value)>>> = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&requests);
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let recorded = Arc::clone(&recorded);
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    let header_end = loop {
                        let Ok(n) = socket.read(&mut chunk).await else { return };
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&chunk[..n]);
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos + 4;
                        }
                    };
                    let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
                    let path = head.split_whitespace().nth(1).unwrap_or("/").to_string();
                    let content_length = head
                        .lines()
                        .find_map(|line| {
                            let (k, v) = line.split_once(':')?;
                            k.eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse::<usize>().ok())?
                        })
                        .unwrap_or(0);
                    while buf.len() < header_end + content_length {
                        let Ok(n) = socket.read(&mut chunk).await else { break };
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&chunk[..n]);
                    }
                    let end = (header_end + content_length).min(buf.len());
                    let body: serde_json::Value =
                        serde_json::from_slice(&buf[header_end..end]).unwrap_or_default();
                    recorded.lock().unwrap().push((path, body));
                    let model = "gpt-4o";
                    let sse = format!(
                        "data: {}\n\ndata: {}\n\ndata: {}\n\ndata: [DONE]\n\n",
                        serde_json::json!({"id":"c1","model":model,"choices":[{"index":0,"delta":{"content":reply},"finish_reason":null}]}),
                        serde_json::json!({"id":"c1","model":model,"choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}),
                        serde_json::json!({"id":"c1","model":model,"choices":[],"usage":{"prompt_tokens":3,"completion_tokens":2}}),
                    );
                    let response = format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                        sse.len(),
                        sse
                    );
                    let _ = socket.write_all(response.as_bytes()).await;
                    let _ = socket.shutdown().await;
                });
            }
        });
        (format!("http://{addr}"), requests)
    }

    #[test]
    fn context_overflow_error_patterns_and_exclusions() {
        for msg in [
            "API error: prompt is too long: 210000 tokens > 200000 maximum",
            "OpenAI API HTTP 400 Bad Request: {\"error\":{\"message\":\"This model's maximum context length is 128000 tokens\",\"code\":\"context_length_exceeded\"}}",
            "API error event in stream: model_context_window_exceeded",
            "invalid_request_error: prompt_too_long",
            "Input is too long for this model",
            "Please reduce the length of the messages.",
            "context window exceeded (limit 131072)",
        ] {
            assert!(is_context_overflow_error(msg), "should match overflow: {msg}");
        }
        for msg in [
            "request timed out: context deadline exceeded",
            "request could not be sent: context canceled",
            "API error (HTTP 400): max_tokens must be a positive integer",
            "API error (HTTP 400): invalid_request_error: tools[0] schema invalid",
            "overloaded_error: service overloaded",
            "context window",
        ] {
            assert!(!is_context_overflow_error(msg), "must not match overflow: {msg}");
        }
    }

    #[tokio::test]
    async fn http_400_prompt_too_long_is_not_blindly_retried_but_detected_for_recovery() {
        let gateway = spawn_mock_gateway(vec![MockReply::Json {
            status: 400,
            body: error_body("invalid_request_error", "prompt is too long: 210000 tokens > 200000 maximum"),
            retry_after: None,
        }])
        .await;
        let mut cfg = retry_test_config(&gateway.base_url);
        cfg.llm_max_retries = 3;
        let (sleep, _) = instant_sleep();
        let client = LlmClient::from_config_with_sleep(&cfg, sleep).unwrap();
        let (result, _text, _notices) = collect_stream(&client, "hi").await;
        let err = match result {
            Ok(_) => panic!("400 prompt-too-long must fail the unmodified request"),
            Err(err) => err,
        };
        assert!(
            is_context_overflow_error(&err.message),
            "provider error message must remain recognizable as context overflow: {}",
            err.message
        );
        assert_eq!(
            gateway.requests.lock().unwrap().len(),
            1,
            "400 must not be blindly retried with identical payload"
        );
    }

    #[tokio::test]
    async fn fallback_to_openai_model_routes_to_openai_protocol() {
        let anthropic = spawn_mock_gateway(vec![MockReply::Json {
            status: 503,
            body: error_body("overloaded_error", "service overloaded"),
            retry_after: None,
        }])
        .await;
        let (openai_base, openai_requests) = spawn_openai_mock("from openai").await;
        let mut cfg = retry_test_config(&anthropic.base_url);
        cfg.llm_max_retries = 0;
        cfg.llm_fallback_models = vec!["openai/gpt-4o".into()];
        cfg.openai_base_url = Some(openai_base);
        cfg.openai_api_key = Some("sk-openai-test".into());
        let (sleep, _) = instant_sleep();
        let client = LlmClient::from_config_with_sleep(&cfg, sleep).unwrap();

        let (result, text, notices) = collect_stream(&client, "hi").await;
        let response = result.expect("openai/ fallback must be routed to the OpenAI provider");
        assert_eq!(text, "from openai");
        assert_eq!(response.message.text(), "from openai");
        assert_eq!(response.provider, "openai");
        assert_eq!(response.effective_model, "openai/gpt-4o");
        assert_eq!(client.model(), "primary-model", "fallback never mutates the shared client");
        assert_eq!(notices.len(), 1, "{notices:?}");
        assert_eq!(notices[0].phase, RETRY_PHASE_FALLBACK);
        assert_eq!(notices[0].model, "openai/gpt-4o");

        // The Anthropic gateway only saw the primary model; the OpenAI mock saw the fallback.
        assert_eq!(anthropic.requests.lock().unwrap().len(), 1);
        let requests = openai_requests.lock().unwrap();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].0, "/v1/chat/completions");
        assert_eq!(requests[0].1["model"], "gpt-4o");
    }
}
