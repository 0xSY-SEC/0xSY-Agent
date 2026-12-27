//! Context window management (design doc §3.6, simplified).
//!
//! * [`estimate_tokens`] — cheap `chars / 4` heuristic over text, `tool_use` input and
//!   `tool_result` content.
//! * [`microcompact`] — clears the content of old `tool_result` blocks (keeps the most recent
//!   N) without touching any other blocks or calling the model.
//! * [`autocompact`] — when the context approaches the configured threshold, asks the same
//!   [`LlmProvider`] (with no tools and a dedicated summarizer system prompt) for a summary
//!   and replaces the history with one `<summary>` user message.
//!
//! The agent loop runs microcompact (only once the context exceeds 3/4 of the autocompact
//! threshold) and then autocompact at the start of every turn. The summarization call is a
//! direct provider call, so it never re-enters the loop and cannot trigger compaction
//! recursively.

use crate::config::Config;
use crate::prompts::SystemPrompt;
use crate::providers::{LlmProvider, LlmTurnRequest, RetryCallback};
use crate::usage::UsageMeta;
use anthropic::types::messages::{
    ContentBlockParam, MessageParam, MessageContentParam, ToolResultBlockParam,
    ToolResultBlockParamContent, ToolResultBlockParamContentItem,
};
use std::sync::OnceLock;

/// Placeholder that replaces the content of cleared old tool results.
pub const CLEARED_TOOL_RESULT_PLACEHOLDER: &str = "[Old tool result content cleared]";

/// Fixed token estimate for one inline image block (base64 payloads are not counted as
/// text tokens: a single screenshot would otherwise look like hundreds of thousands of tokens).
pub const IMAGE_BLOCK_TOKENS: usize = 1200;

/// Upper bound on the transcript characters sent to the summarizer.
pub const MAX_TRANSCRIPT_CHARS: usize = 400_000;

/// Context management settings (from [`Config`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompactSettings {
    /// Summarize the conversation when it approaches the context limit.
    pub auto_compact: bool,
    /// Clear the content of old tool results before each request (no API call).
    pub microcompact: bool,
    /// Token threshold above which autocompact runs.
    pub auto_compact_threshold_tokens: usize,
    /// How many of the most recent tool results microcompact keeps intact.
    pub microcompact_keep_tool_results: usize,
}

impl Default for CompactSettings {
    fn default() -> Self {
        Self {
            auto_compact: crate::config::DEFAULT_AUTO_COMPACT,
            microcompact: crate::config::DEFAULT_MICROCOMPACT,
            auto_compact_threshold_tokens: crate::config::DEFAULT_AUTO_COMPACT_THRESHOLD_TOKENS,
            microcompact_keep_tool_results: crate::config::DEFAULT_MICROCOMPACT_KEEP_TOOL_RESULTS,
        }
    }
}

impl CompactSettings {
    pub fn from_config(cfg: &Config) -> Self {
        Self {
            auto_compact: cfg.auto_compact,
            microcompact: cfg.microcompact,
            auto_compact_threshold_tokens: cfg.auto_compact_threshold_tokens,
            microcompact_keep_tool_results: cfg.microcompact_keep_tool_results,
        }
    }
}

// ---------------------------------------------------------------------------
// Token estimation
// ---------------------------------------------------------------------------

/// Estimate the number of tokens in `messages`. Covers text blocks, `tool_use` input JSON
/// and `tool_result` content (text or nested blocks); each inline image block counts as a
/// fixed [`IMAGE_BLOCK_TOKENS`] instead of its base64 size.
///
/// Text is weighted per character: ASCII characters count as 1/4 token each (the classic
/// `chars / 4` rule), while non-ASCII characters (CJK, emoji, ...) count as a full token
/// each. Tokenizers used by the supported gateway models split Chinese/Japanese/Korean text
/// at roughly 1 token per character, so a flat `chars / 4` rule underestimates Chinese
/// conversations by 3-4x and delays microcompact/autocompact far past the threshold.
pub fn estimate_tokens(messages: &[MessageParam]) -> usize {
    let units = estimate_units(messages);
    let images = count_image_blocks(messages);
    units.div_ceil(4) + images * IMAGE_BLOCK_TOKENS
}

/// Total raw character count of the text content in `messages` (image blocks contribute 0:
/// they are charged as fixed tokens by [`estimate_tokens`]). This is a display/debug metric;
/// [`estimate_tokens`] uses the per-character token weights described above.
pub fn estimate_chars(messages: &[MessageParam]) -> usize {
    messages.iter().map(|message| message_text(message, raw_chars)).sum()
}

/// Rough token units where 4 ASCII characters = 4 units (1 token) and one non-ASCII
/// character = 4 units (1 token). Callers divide the total by 4.
fn estimate_units(messages: &[MessageParam]) -> usize {
    messages.iter().map(|message| message_text(message, token_units)).sum()
}

fn raw_chars(text: &str) -> usize {
    text.chars().count()
}

fn token_units(text: &str) -> usize {
    text.chars().map(|ch| if ch.is_ascii() { 1 } else { 4 }).sum()
}

fn count_image_blocks(messages: &[MessageParam]) -> usize {
    messages.iter().map(message_image_count).sum()
}

fn message_image_count(message: &MessageParam) -> usize {
    match message.content() {
        Some(content) => content_image_count(content.as_ref()),
        None => 0,
    }
}

fn content_image_count(content: &MessageContentParam) -> usize {
    match content {
        MessageContentParam::Blocks(blocks) => blocks.iter().map(block_image_count).sum(),
        _ => 0,
    }
}

fn block_image_count(block: &ContentBlockParam) -> usize {
    match block {
        ContentBlockParam::Image(_) => 1,
        ContentBlockParam::ToolResult(result) => match &result.content {
            Some(ToolResultBlockParamContent::Blocks(items)) => items
                .iter()
                .filter(|item| matches!(item, ToolResultBlockParamContentItem::Image(_)))
                .count(),
            _ => 0,
        },
        _ => 0,
    }
}

fn message_text(message: &MessageParam, weight: fn(&str) -> usize) -> usize {
    match message.content() {
        Some(content) => message_content_text(content.as_ref(), weight),
        None => json_weight(message, weight),
    }
}

fn message_content_text(content: &MessageContentParam, weight: fn(&str) -> usize) -> usize {
    match content {
        MessageContentParam::Text(text) => weight(text),
        MessageContentParam::Blocks(blocks) => blocks.iter().map(|b| block_text(b, weight)).sum(),
        other => json_weight(other, weight),
    }
}

fn block_text(block: &ContentBlockParam, weight: fn(&str) -> usize) -> usize {
    match block {
        ContentBlockParam::Text(text) => weight(&text.text),
        ContentBlockParam::ToolUse(tool_use) => {
            weight(&tool_use.name) + weight(&tool_use.id) + json_weight(&tool_use.input, weight)
        }
        ContentBlockParam::ToolResult(result) => {
            weight(&result.tool_use_id)
                + result
                    .content
                    .as_ref()
                    .map(|content| tool_result_content_text(content, weight))
                    .unwrap_or(0)
        }
        ContentBlockParam::Thinking(thinking) => weight(&thinking.thinking),
        ContentBlockParam::Image(_) => 0,
        other => json_weight(other, weight),
    }
}

fn tool_result_content_text(
    content: &ToolResultBlockParamContent,
    weight: fn(&str) -> usize,
) -> usize {
    match content {
        ToolResultBlockParamContent::Text(text) => weight(text),
        ToolResultBlockParamContent::Blocks(blocks) => {
            blocks.iter().map(|item| tool_result_item_text(item, weight)).sum()
        }
        other => json_weight(other, weight),
    }
}

fn tool_result_item_text(
    item: &ToolResultBlockParamContentItem,
    weight: fn(&str) -> usize,
) -> usize {
    match item {
        ToolResultBlockParamContentItem::Text(text) => weight(&text.text),
        ToolResultBlockParamContentItem::Image(_) => 0,
        other => json_weight(other, weight),
    }
}

fn json_weight<T: serde::Serialize>(value: &T, weight: fn(&str) -> usize) -> usize {
    serde_json::to_string(value).map(|s| weight(&s)).unwrap_or(0)
}

// ---------------------------------------------------------------------------
// Microcompact
// ---------------------------------------------------------------------------

/// What one [`microcompact`] pass did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MicrocompactStats {
    /// Number of `tool_result` blocks found in the history.
    pub examined: usize,
    /// Number of old `tool_result` blocks whose content was replaced by the placeholder.
    pub cleared: usize,
    /// Number of most-recent `tool_result` blocks left intact.
    pub kept: usize,
    /// Characters of tool-result content removed.
    pub chars_freed: usize,
}

/// Clear the content of every `tool_result` block except the `keep_recent` most recent ones.
///
/// Only `tool_result.content` is replaced (with [`CLEARED_TOOL_RESULT_PLACEHOLDER`]);
/// `tool_use_id`, `is_error` and all other blocks (user/assistant text, `tool_use`, ...) are
/// left untouched. Running it twice is a no-op the second time.
pub fn microcompact(messages: &mut [MessageParam], keep_recent: usize) -> MicrocompactStats {
    // Locate every tool_result block as (message index, block index), in history order.
    let mut locations: Vec<(usize, usize)> = Vec::new();
    for (message_index, message) in messages.iter().enumerate() {
        let Some(content) = message.content() else { continue };
        let MessageContentParam::Blocks(blocks) = content.as_ref() else { continue };
        for (block_index, block) in blocks.iter().enumerate() {
            if matches!(block, ContentBlockParam::ToolResult(_)) {
                locations.push((message_index, block_index));
            }
        }
    }

    let examined = locations.len();
    let kept = keep_recent.min(examined);
    let cutoff = examined - kept;
    let mut stats = MicrocompactStats { examined, kept, ..MicrocompactStats::default() };

    for &(message_index, block_index) in &locations[..cutoff] {
        let Some(result) = tool_result_block_mut(messages, message_index, block_index) else {
            continue;
        };
        let freed = match &result.content {
            Some(content) if !is_empty_or_cleared(content) => {
                tool_result_content_text(content, raw_chars)
            }
            _ => continue,
        };
        result.content =
            Some(ToolResultBlockParamContent::Text(CLEARED_TOOL_RESULT_PLACEHOLDER.to_string()));
        stats.cleared += 1;
        stats.chars_freed += freed;
    }

    stats
}

/// Empty content, content that is already the placeholder, or blocks we do not understand
/// are left alone.
fn is_empty_or_cleared(content: &ToolResultBlockParamContent) -> bool {
    match content {
        ToolResultBlockParamContent::Text(text) => {
            text.is_empty() || text == CLEARED_TOOL_RESULT_PLACEHOLDER
        }
        ToolResultBlockParamContent::Blocks(blocks) => blocks.is_empty(),
        // Already the placeholder, or a block shape this version does not understand.
        _ => true,
    }
}

fn tool_result_block_mut(
    messages: &mut [MessageParam],
    message_index: usize,
    block_index: usize,
) -> Option<&mut ToolResultBlockParam> {
    match messages.get_mut(message_index)? {
        MessageParam::User(user) => match &mut user.content {
            MessageContentParam::Blocks(blocks) => match blocks.get_mut(block_index)? {
                ContentBlockParam::ToolResult(result) => Some(result),
                _ => None,
            },
            _ => None,
        },
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Autocompact
// ---------------------------------------------------------------------------

/// Result of one [`autocompact`] attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AutoCompactOutcome {
    /// Not triggered: autocompact is disabled, the history is empty, or the context is below
    /// the threshold.
    Skipped { enabled: bool, effective_tokens: usize, threshold: usize },
    /// The history was summarized and `messages` now holds a single summary user message.
    Compacted { summary: String, tokens_before: usize, tokens_after: usize },
    /// The summarization request failed; `messages` is unchanged and the loop should go on.
    Failed { message: String },
}

/// Effective context size: the larger of the heuristic estimate and the last API-reported
/// usage (input + cache read + cache creation + output tokens).
pub fn effective_context_tokens(
    messages: &[MessageParam],
    last_context_tokens: Option<usize>,
) -> usize {
    estimate_tokens(messages).max(last_context_tokens.unwrap_or(0))
}

/// Whether autocompact should run for the next request.
pub fn should_autocompact(
    messages: &[MessageParam],
    last_context_tokens: Option<usize>,
    settings: &CompactSettings,
) -> bool {
    settings.auto_compact
        && effective_context_tokens(messages, last_context_tokens)
            > settings.auto_compact_threshold_tokens
}

/// Whether microcompact should run for the next request: enabled and the effective context
/// has grown past 3/4 of the autocompact threshold. Below that, clearing old tool results
/// every turn would destroy useful context for no benefit.
pub fn should_microcompact(
    messages: &[MessageParam],
    last_context_tokens: Option<usize>,
    settings: &CompactSettings,
) -> bool {
    settings.microcompact
        && effective_context_tokens(messages, last_context_tokens)
            > settings.auto_compact_threshold_tokens.saturating_mul(3) / 4
}

/// Adjust the last API-reported context size after [`microcompact`] cleared old tool results.
///
/// The API-reported size (`last`) was measured before the cleanup, so it still counts the
/// content that was just replaced by placeholders. Subtract the freed heuristic estimate
/// directly (the cleanup only touched `messages`, not the system prompt or tool schemas that
/// make up the rest of `last`), never dropping below the post-cleanup estimate.
pub fn deduct_microcompact_tokens(
    last_context_tokens: Option<usize>,
    estimate_before: usize,
    estimate_after: usize,
) -> Option<usize> {
    let last = last_context_tokens?;
    let freed_estimate = estimate_before.saturating_sub(estimate_after);
    if freed_estimate == 0 {
        return Some(last);
    }
    Some(last.saturating_sub(freed_estimate).max(estimate_after))
}

/// Character budget for the summarizer transcript, scaled to the configured context
/// threshold so the summary request itself cannot exceed the model window.
fn transcript_char_budget(threshold_tokens: usize) -> usize {
    // Conservative mixed-text ratio (~2 chars per token); floors at 4k chars so tiny
    // thresholds still produce a useful transcript.
    (threshold_tokens / 2).clamp(4_000, MAX_TRANSCRIPT_CHARS)
}

/// Locally and deterministically shrink `messages` until the token estimate is at or below
/// `target_tokens`, keeping the first user message and the most recent complete turns
/// (`assistant tool_use` + paired `user tool_result` stay together). Returns the number of
/// messages dropped. Used only as a fallback when the summarizer request fails.
pub fn local_truncate_messages(messages: &mut Vec<MessageParam>, target_tokens: usize) -> usize {
    if messages.is_empty() || estimate_tokens(messages) <= target_tokens {
        return 0;
    }
    let original_len = messages.len();
    let prefix_len = if messages[0].kind() == "user" && !message_has_tool_result(&messages[0]) {
        1
    } else {
        0
    };
    let mut starts: Vec<usize> = vec![prefix_len];
    for index in prefix_len + 1..messages.len() {
        if is_segment_start(messages[index].kind(), message_has_tool_result(&messages[index])) {
            starts.push(index);
        }
    }
    // Number of segments (including the prefix-side segment) available in `starts`.
    if starts.len() <= 1 {
        // Only one segment (or no clean split point): nothing safe to drop.
        return 0;
    }
    let mut keep_from = 0usize;
    let mut best_dropped = 0usize;
    while keep_from + 1 < starts.len() {
        let tail_start = starts[keep_from + 1];
        let candidate_len = prefix_len + (messages.len() - tail_start);
        if candidate_len == 0 {
            break;
        }
        let estimate = {
            let mut probe: Vec<MessageParam> = Vec::with_capacity(candidate_len);
            probe.extend_from_slice(&messages[..prefix_len]);
            probe.extend_from_slice(&messages[tail_start..]);
            normalize_role_junction(&mut probe, prefix_len);
            estimate_tokens(&probe)
        };
        keep_from += 1;
        best_dropped = original_len - (prefix_len + (messages.len() - tail_start));
        if estimate <= target_tokens {
            break;
        }
    }
    if keep_from == 0 {
        return 0;
    }
    let tail_start = starts[keep_from];
    let mut truncated: Vec<MessageParam> = Vec::with_capacity(prefix_len + (messages.len() - tail_start));
    truncated.extend_from_slice(&messages[..prefix_len]);
    truncated.extend_from_slice(&messages[tail_start..]);
    let dropped = original_len - truncated.len();
    normalize_role_junction(&mut truncated, prefix_len);
    if dropped == 0 && best_dropped == 0 {
        return 0;
    }
    // Tell the model (without invalidating the alternation) that history was truncated.
    if let Some(first) = truncated.first_mut() {
        append_note_block(first, "[Earlier conversation messages were removed locally because automatic summarization failed.]");
    }
    *messages = truncated;
    dropped
}

fn message_has_tool_result(message: &MessageParam) -> bool {
    message
        .content()
        .is_some_and(|content| crate::session_meta::content_has_tool_result(content.as_ref()))
}

fn is_segment_start(kind: &str, has_tool_result: bool) -> bool {
    kind == "assistant" || (kind == "user" && !has_tool_result)
}

/// If the kept first user message and the first kept tail message have the same role (for
/// example a plain user prompt followed by another plain user turn), merge them so the
/// history never contains two consecutive same-role messages.
fn normalize_role_junction(messages: &mut Vec<MessageParam>, prefix_len: usize) {
    if prefix_len == 0 || messages.len() <= prefix_len {
        return;
    }
    if messages[prefix_len - 1].kind() != messages[prefix_len].kind() {
        return;
    }
    let source = messages.remove(prefix_len);
    let role = source.kind().to_string();
    let mut blocks = message_content_blocks(&messages[prefix_len - 1]);
    blocks.extend(message_content_blocks(&source));
    messages[prefix_len - 1] = if role == "assistant" {
        MessageParam::assistant(MessageContentParam::Blocks(blocks))
    } else {
        MessageParam::user(MessageContentParam::Blocks(blocks))
    };
}

fn message_content_blocks(message: &MessageParam) -> Vec<ContentBlockParam> {
    match message.content().as_deref() {
        Some(MessageContentParam::Blocks(blocks)) => blocks.clone(),
        Some(MessageContentParam::Text(text)) => vec![ContentBlockParam::text(text.clone())],
        _ => Vec::new(),
    }
}

fn append_note_block(message: &mut MessageParam, note: &str) {
    let blocks = message_content_blocks(message);
    let mut blocks = blocks;
    blocks.push(ContentBlockParam::text(note.to_string()));
    let role = message.kind().to_string();
    *message = if role == "assistant" {
        MessageParam::assistant(MessageContentParam::Blocks(blocks))
    } else {
        MessageParam::user(MessageContentParam::Blocks(blocks))
    };
}

/// Summarize the conversation when its effective size exceeds the threshold, replacing
/// `messages` with one summary user message.
///
/// The summary request goes directly to `llm` with `tools: []` and a dedicated system
/// prompt; it never re-enters the agent loop. On failure the history is locally truncated
/// deterministically (keeping the first user message and the latest complete turns) so the
/// next main request can still fit the window, and [`AutoCompactOutcome::Failed`] is
/// returned so the caller can log.
pub async fn autocompact(
    messages: &mut Vec<MessageParam>,
    llm: &dyn LlmProvider,
    settings: &CompactSettings,
    last_context_tokens: Option<usize>,
    usage: Option<&UsageMeta>,
) -> AutoCompactOutcome {
    autocompact_with_retry(messages, llm, settings, last_context_tokens, usage, None).await
}

/// [`autocompact`] variant that forwards provider retry notices (so the UI shows progress
/// while a slow summarizer request retries).
pub async fn autocompact_with_retry(
    messages: &mut Vec<MessageParam>,
    llm: &dyn LlmProvider,
    settings: &CompactSettings,
    last_context_tokens: Option<usize>,
    usage: Option<&UsageMeta>,
    mut on_retry: Option<RetryCallback<'_>>,
) -> AutoCompactOutcome {
    let effective_tokens = effective_context_tokens(messages, last_context_tokens);
    let threshold = settings.auto_compact_threshold_tokens;
    if !settings.auto_compact || messages.is_empty() || effective_tokens <= threshold {
        return AutoCompactOutcome::Skipped {
            enabled: settings.auto_compact,
            effective_tokens,
            threshold,
        };
    }

    let char_budget = transcript_char_budget(threshold);
    let transcript = truncate_transcript(render_transcript(messages), char_budget);
    let request = MessageParam::user(format_compact_request(&transcript));
    let mut ignore = |_: &str| {};
    let mut ignore_thinking = |_: &str| {};
    let response = {
        // Reborrow the callback for this call so the request (which ties all its references
        // to one lifetime) borrows it only locally.
        let mut retry_forward = |notice: &crate::providers::LlmRetryNotice| {
            if let Some(callback) = on_retry.as_deref_mut() {
                callback(notice);
            }
        };
        llm.stream_turn(
            LlmTurnRequest {
                system: compact_system_prompt(),
                messages: std::slice::from_ref(&request),
                tools: Vec::new(),
                reasoning_effort: None,
                on_retry: Some(&mut retry_forward),
                usage,
            },
            &mut ignore,
            &mut ignore_thinking,
        )
        .await
    };

    let summary = match response {
        Err(error) => {
            return fail_with_local_truncation(messages, settings, error.to_string());
        }
        Ok(response) => response.message.text().trim().to_string(),
    };
    if summary.is_empty() {
        return fail_with_local_truncation(
            messages,
            settings,
            "summarizer returned an empty summary".to_string(),
        );
    }

    let tokens_before = effective_tokens.max(estimate_tokens(messages));
    *messages = vec![MessageParam::user(format_compact_summary(&summary))];
    let tokens_after = estimate_tokens(messages);
    AutoCompactOutcome::Compacted { summary, tokens_before, tokens_after }
}

/// Build the failure outcome after applying the deterministic local fallback truncation.
fn fail_with_local_truncation(
    messages: &mut Vec<MessageParam>,
    settings: &CompactSettings,
    message: String,
) -> AutoCompactOutcome {
    let target = settings.auto_compact_threshold_tokens.saturating_mul(70) / 100;
    let dropped = local_truncate_messages(messages, target);
    if dropped > 0 {
        AutoCompactOutcome::Failed {
            message: format!(
                "{message}; locally trimmed {dropped} older message(s) to stay under the context budget"
            ),
        }
    } else {
        AutoCompactOutcome::Failed { message }
    }
}

/// Render the conversation as a readable transcript for the summarizer.
pub fn render_transcript(messages: &[MessageParam]) -> String {
    let mut parts: Vec<String> = Vec::with_capacity(messages.len());
    for message in messages {
        let role = message.kind();
        let Some(content) = message.content() else {
            parts.push(format!("{role}: {}", json_text(message)));
            continue;
        };
        let body = match content.as_ref() {
            MessageContentParam::Text(text) => text.clone(),
            MessageContentParam::Blocks(blocks) => {
                blocks.iter().map(render_block).collect::<Vec<_>>().join("\n")
            }
            other => json_text(other),
        };
        if body.trim().is_empty() {
            continue;
        }
        parts.push(format!("{role}: {body}"));
    }
    parts.join("\n\n")
}

fn render_block(block: &ContentBlockParam) -> String {
    match block {
        ContentBlockParam::Text(text) => text.text.clone(),
        ContentBlockParam::Image(_) => "[image]".to_string(),
        ContentBlockParam::ToolUse(tool_use) => format!(
            "[tool_use name={} id={}] {}",
            tool_use.name,
            tool_use.id,
            json_text(&tool_use.input)
        ),
        ContentBlockParam::ToolResult(result) => {
            let content = match &result.content {
                Some(ToolResultBlockParamContent::Text(text)) => text.clone(),
                Some(ToolResultBlockParamContent::Blocks(blocks)) => blocks
                    .iter()
                    .map(|item| match item {
                        ToolResultBlockParamContentItem::Text(text) => text.text.clone(),
                        ToolResultBlockParamContentItem::Image(_) => "[image]".to_string(),
                        other => json_text(other),
                    })
                    .collect::<Vec<_>>()
                    .join("\n"),
                Some(other) => json_text(other),
                None => String::new(),
            };
            format!(
                "[tool_result id={}{}]\n{}",
                result.tool_use_id,
                if result.is_error == Some(true) { " error" } else { "" },
                content
            )
        }
        ContentBlockParam::Thinking(thinking) => format!("[thinking] {}", thinking.thinking),
        other => json_text(other),
    }
}

fn json_text<T: serde::Serialize>(value: &T) -> String {
    serde_json::to_string(value).unwrap_or_default()
}

/// Keep the beginning and the most recent part when a transcript is too large for one
/// summarizer request.
fn truncate_transcript(transcript: String, max_chars: usize) -> String {
    let total = transcript.chars().count();
    if total <= max_chars {
        return transcript;
    }
    let head_budget = max_chars / 4;
    let tail_budget = max_chars.saturating_sub(head_budget + 200);
    let head: String = transcript.chars().take(head_budget).collect();
    let tail: String = transcript.chars().skip(total - tail_budget).collect();
    format!("{head}\n... [transcript truncated to fit the summarizer window] ...\n{tail}")
}

/// System prompt for the summarization call (a static, single-section prompt).
pub fn compact_system_prompt() -> &'static SystemPrompt {
    static PROMPT: OnceLock<SystemPrompt> = OnceLock::new();
    PROMPT.get_or_init(|| SystemPrompt::from_text(COMPACT_SYSTEM_PROMPT))
}

const COMPACT_SYSTEM_PROMPT: &str = "You are a conversation summarizer for an autonomous penetration-testing / security-assessment agent. \
Your only job is to produce a detailed, accurate summary of the conversation transcript you are given, \
so the agent can continue the engagement without the original messages. \
Preserve target endpoints, credentials/authorization scope, discovered hosts and services, vulnerabilities and evidence, pending tasks and exact progress. \
Your response must contain only the summary text in plain text — no preamble, no commentary, and no tool calls.";

fn format_compact_request(transcript: &str) -> String {
    format!(
        "Your task is to create a detailed summary of the conversation so far, paying close attention to the user's explicit requests and your previous actions. \
This summary will replace the conversation history, so it must preserve every detail needed to continue the work without losing context.\n\
\n\
Your summary should include:\n\
1. Primary Request and Intent: all of the user's explicit requests and intents in detail.\n\
2. Key Technical Concepts: important technologies, patterns, and decisions discussed.\n\
3. Files and Code Sections: files examined, modified, or created, with important code snippets and why they matter.\n\
4. Errors and fixes: errors encountered and how they were resolved, including user feedback.\n\
5. Problem Solving: problems solved and ongoing troubleshooting.\n\
6. All user messages: list ALL user messages that are not tool results — they show the user's feedback and changing intent.\n\
7. Pending Tasks: tasks explicitly asked for that are not finished.\n\
8. Current Work: precisely what was being worked on immediately before this summary request.\n\
9. Optional Next Step: the next step directly in line with the user's most recent request, with verbatim quotes if relevant.\n\
\n\
<conversation>\n{transcript}\n</conversation>"
    )
}

/// Wrap a summary in `<summary>` tags (unless the model already did) and add the
/// continuation note that replaces the old history.
pub fn format_compact_summary(summary: &str) -> String {
    let trimmed = summary.trim();
    let wrapped = if trimmed.starts_with("<summary>") && trimmed.ends_with("</summary>") {
        trimmed.to_string()
    } else {
        format!("<summary>\n{trimmed}\n</summary>")
    };
    format!(
        "This session is being continued from a previous conversation that ran out of context. \
The summary below covers the earlier portion of the conversation.\n\
\n\
{wrapped}\n\
\n\
Continue the conversation from where it left off without asking the user any further questions. \
Resume directly — do not acknowledge the summary or preface with \"I'll continue\". \
Pick up the last task as if the break never happened."
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::providers::{LlmError, LlmTurnResponse, TextCallback, ThinkingCallback};
    use anthropic::types::messages::Message;
    use async_trait::async_trait;
    use serde_json::{Value, json};
    use std::collections::VecDeque;
    use std::sync::{Arc, Mutex};

    // ---------- helpers ----------

    fn user_text(text: &str) -> MessageParam {
        MessageParam::user(text.to_string())
    }

    fn assistant_text(text: &str) -> MessageParam {
        MessageParam::assistant(text.to_string())
    }

    fn tool_use(id: &str, name: &str, input: Value) -> ContentBlockParam {
        serde_json::from_value(json!({
            "type": "tool_use",
            "id": id,
            "name": name,
            "input": input,
        }))
        .expect("tool_use fixture")
    }

    fn tool_result(id: &str, content: Option<&str>, is_error: bool) -> ContentBlockParam {
        let mut value = json!({
            "type": "tool_result",
            "tool_use_id": id,
            "is_error": is_error,
        });
        if let Some(content) = content {
            value["content"] = json!(content);
        }
        serde_json::from_value(value).expect("tool_result fixture")
    }

    fn tool_results_message(results: Vec<ContentBlockParam>) -> MessageParam {
        MessageParam::user(MessageContentParam::Blocks(results))
    }

    #[derive(Debug, Clone)]
    struct SeenRequest {
        system: String,
        messages: Value,
        tools: usize,
    }

    struct ScriptedProvider {
        replies: Mutex<VecDeque<Result<String, String>>>,
        seen: Mutex<Vec<SeenRequest>>,
    }

    impl ScriptedProvider {
        fn new(replies: Vec<Result<&str, &str>>) -> Self {
            Self {
                replies: Mutex::new(
                    replies.into_iter().map(|r| r.map(str::to_string).map_err(str::to_string)).collect(),
                ),
                seen: Mutex::new(Vec::new()),
            }
        }
        fn seen(&self) -> Vec<SeenRequest> {
            self.seen.lock().unwrap().clone()
        }
    }

    #[async_trait]
    impl LlmProvider for ScriptedProvider {
        async fn stream_turn<'a>(
            &'a self,
            req: LlmTurnRequest<'a>,
            _on_text: TextCallback<'a>,
            _on_thinking: ThinkingCallback<'a>,
        ) -> Result<LlmTurnResponse, LlmError> {
            self.seen.lock().unwrap().push(SeenRequest {
                system: req.system.to_string(),
                messages: serde_json::to_value(req.messages).unwrap(),
                tools: req.tools.len(),
            });
            let reply = self
                .replies
                .lock()
                .unwrap()
                .pop_front()
                .ok_or_else(|| LlmError::new("scripted replies exhausted"))?;
            let text = reply.map_err(LlmError::new)?;
            let message: Message = serde_json::from_value(json!({
                "id": "msg_summary",
                "type": "message",
                "role": "assistant",
                "model": "test-model",
                "content": [{"type": "text", "text": text}],
                "stop_reason": "end_turn",
                "stop_sequence": null,
                "usage": {"input_tokens": 10, "output_tokens": 5}
            }))
            .map_err(|e| LlmError::new(format!("bad scripted message: {e}")))?;
            let stop_reason = message.stop_reason.clone();
            crate::providers::llm::record_success(req.usage, "test-model", "anthropic", &message);
            Ok(LlmTurnResponse {
                message,
                stop_reason,
                malformed_tool_calls: Default::default(),
                effective_model: "test-model".into(),
                provider: "anthropic".into(),
            })
        }
    }

    // ---------- estimate_tokens ----------

    #[test]
    fn estimate_tokens_covers_text_tool_use_and_tool_results() {
        let plain = vec![user_text(&"a".repeat(400))];
        assert_eq!(estimate_tokens(&plain), 100);
        assert_eq!(estimate_chars(&plain), 400);

        let with_tool_use = vec![MessageParam::assistant(MessageContentParam::Blocks(vec![
            ContentBlockParam::text("short text"),
            tool_use("toolu_1", "bash", json!({"command": "echo hello world"})),
        ]))];
        let with_tool_result = vec![tool_results_message(vec![tool_result(
            "toolu_1",
            Some(&"r".repeat(4000)),
            false,
        )])];

        assert!(estimate_tokens(&with_tool_use) > 10, "tool_use input must be counted");
        // tool_result counts the tool_use_id plus its content.
        assert_eq!(estimate_tokens(&with_tool_result), (4000 + "toolu_1".len()).div_ceil(4));
        assert!(
            estimate_tokens(&with_tool_result) > estimate_tokens(&[user_text("hi")]),
            "long tool results dominate the estimate"
        );
        assert_eq!(estimate_tokens(&[]), 0);
    }

    #[test]
    fn estimate_tokens_counts_image_blocks_as_fixed_tokens_not_base64_bytes() {
        let base64 = "A".repeat(400_000);
        let tool_image_result: ContentBlockParam = serde_json::from_value(json!({
            "type": "tool_result",
            "tool_use_id": "t1",
            "content": [
                {"type": "text", "text": "caption"},
                {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": base64}}
            ]
        }))
        .expect("tool_result image fixture");
        let messages = vec![tool_results_message(vec![tool_image_result])];
        let text_chars = "t1".len() + "caption".len();
        assert_eq!(estimate_chars(&messages), text_chars, "base64 bytes are not counted as text");
        assert_eq!(
            estimate_tokens(&messages),
            text_chars.div_ceil(4) + IMAGE_BLOCK_TOKENS,
            "one image block counts as a fixed token value"
        );

        // A plain user image block is counted the same way.
        let user_image: ContentBlockParam = serde_json::from_value(json!({
            "type": "image",
            "source": {"type": "base64", "media_type": "image/png", "data": "A".repeat(100_000)}
        }))
        .expect("user image fixture");
        let user_messages = vec![MessageParam::user(MessageContentParam::Blocks(vec![user_image]))];
        assert_eq!(estimate_chars(&user_messages), 0);
        assert_eq!(estimate_tokens(&user_messages), IMAGE_BLOCK_TOKENS);
    }

    // ---------- microcompact ----------

    #[test]
    fn estimate_tokens_weights_non_ascii_characters_as_full_tokens() {
        // 400 ASCII chars = 100 tokens (chars / 4).
        assert_eq!(estimate_tokens(&[user_text(&"a".repeat(400))]), 100);
        // 100 CJK characters are ~100 tokens, not 25.
        let chinese = "中".repeat(100);
        assert_eq!(estimate_tokens(&[user_text(&chinese)]), 100);
        assert_eq!(estimate_chars(&[user_text(&chinese)]), 100);
        // Mixed content: 40 ASCII (~10 tokens) + 10 CJK (10 tokens).
        let mixed = format!("{}{}", "a".repeat(40), "中".repeat(10));
        assert_eq!(estimate_tokens(&[user_text(&mixed)]), 20);
    }

    #[test]
    fn deduct_microcompact_tokens_subtracts_the_freed_estimate_absolutely() {
        // No measurement → still None.
        assert_eq!(deduct_microcompact_tokens(None, 10_000, 500), None);
        // Nothing freed → unchanged.
        assert_eq!(deduct_microcompact_tokens(Some(8_000), 10_000, 10_000), Some(8_000));
        // Absolute deduction: the measured size includes system prompt + tools, so the freed
        // heuristic estimate is subtracted directly (not scaled by a messages-only ratio).
        assert_eq!(deduct_microcompact_tokens(Some(20_000), 10_000, 500), Some(10_500));
        // Audit example: system+tools 100k, messages 60k (estimate 50k), last=160k; clearing
        // half the messages (freed 25k) leaves 135k, not the old erroneous 80k.
        assert_eq!(deduct_microcompact_tokens(Some(160_000), 50_000, 25_000), Some(135_000));
        // The result never drops below the post-cleanup estimate.
        assert_eq!(deduct_microcompact_tokens(Some(100), 10_000, 500), Some(500));
        // A measurement below the heuristic never leaves the result below the post-cleanup
        // estimate.
        assert_eq!(deduct_microcompact_tokens(Some(4_000), 10_000, 7_000), Some(7_000));
    }

    #[test]
    fn microcompact_keeps_measured_tokens_over_threshold_so_autocompact_still_runs() {
        // A Chinese-heavy history whose measured prompt is over the threshold: microcompact
        // frees only a small old tool result, so the adjusted measurement must stay above
        // the threshold and autocompact must still trigger on the next check.
        let settings = CompactSettings {
            auto_compact: true,
            microcompact: true,
            auto_compact_threshold_tokens: 1_000,
            microcompact_keep_tool_results: 1,
        };
        let mut messages = vec![
            MessageParam::assistant(MessageContentParam::Blocks(vec![tool_use(
                "t1",
                "bash",
                json!({"command": "echo one"}),
            )])),
            tool_results_message(vec![tool_result("t1", Some(&"中".repeat(200)), false)]),
            MessageParam::assistant(MessageContentParam::Blocks(vec![tool_use(
                "t2",
                "bash",
                json!({"command": "echo two"}),
            )])),
            tool_results_message(vec![tool_result("t2", Some("recent"), false)]),
        ];
        let before = estimate_tokens(&messages);
        let stats = microcompact(&mut messages, 1);
        assert!(stats.cleared >= 1);
        let after = estimate_tokens(&messages);
        let adjusted = deduct_microcompact_tokens(Some(50_000), before, after).unwrap();
        assert!(adjusted > settings.auto_compact_threshold_tokens, "adjusted {adjusted}");
        assert!(should_autocompact(&messages, Some(adjusted), &settings));
    }

    #[test]
    fn microcompact_clears_only_old_tool_results_and_keeps_recent() {
        let mut messages = vec![
            user_text("start of the task"),
            MessageParam::assistant(MessageContentParam::Blocks(vec![
                ContentBlockParam::text("running commands"),
                tool_use("t1", "bash", json!({"command": "one"})),
            ])),
            tool_results_message(vec![
                tool_result("t1", Some("RESULT ONE"), false),
                tool_result("t2", Some("RESULT TWO"), true),
            ]),
            MessageParam::assistant(MessageContentParam::Blocks(vec![
                tool_use("t3", "bash", json!({"command": "three"})),
            ])),
            tool_results_message(vec![
                tool_result("t3", Some("RESULT THREE"), false),
                tool_result("t4", Some("RESULT FOUR"), false),
                tool_result("t5", Some("RESULT FIVE"), false),
            ]),
        ];

        // Keep the 2 most recent tool results (t4, t5); t1..t3 are cleared.
        let stats = microcompact(&mut messages, 2);
        assert_eq!(stats.examined, 5);
        assert_eq!(stats.cleared, 3);
        assert_eq!(stats.kept, 2);
        assert_eq!(stats.chars_freed, "RESULT ONE".len() + "RESULT TWO".len() + "RESULT THREE".len());

        // Old tool results were replaced with the placeholder, keeping id and is_error.
        let first_results = messages[2].content().unwrap();
        let MessageContentParam::Blocks(blocks) = first_results.as_ref() else { panic!("blocks") };
        let ContentBlockParam::ToolResult(r1) = &blocks[0] else { panic!("tool_result") };
        assert_eq!(r1.tool_use_id, "t1");
        assert_eq!(r1.is_error, Some(false));
        assert_eq!(r1.content, Some(ToolResultBlockParamContent::Text(CLEARED_TOOL_RESULT_PLACEHOLDER.into())));
        let ContentBlockParam::ToolResult(r2) = &blocks[1] else { panic!("tool_result") };
        assert_eq!(r2.tool_use_id, "t2");
        assert_eq!(r2.is_error, Some(true), "is_error must be preserved");
        assert_eq!(r2.content, Some(ToolResultBlockParamContent::Text(CLEARED_TOOL_RESULT_PLACEHOLDER.into())));

        // Recent tool results (the 2 most recent: t4, t5) are untouched; t3 was cleared too.
        let second_results = messages[4].content().unwrap();
        let MessageContentParam::Blocks(blocks) = second_results.as_ref() else { panic!("blocks") };
        let ContentBlockParam::ToolResult(r3) = &blocks[0] else { panic!("tool_result") };
        assert_eq!(r3.tool_use_id, "t3");
        assert_eq!(r3.content, Some(ToolResultBlockParamContent::Text(CLEARED_TOOL_RESULT_PLACEHOLDER.into())));
        for (block, expected) in blocks[1..].iter().zip(["RESULT FOUR", "RESULT FIVE"]) {
            let ContentBlockParam::ToolResult(result) = block else { panic!("tool_result") };
            assert_eq!(result.content, Some(ToolResultBlockParamContent::Text(expected.into())));
        }

        // User/assistant text blocks are untouched.
        assert_eq!(messages[0].content().unwrap().as_ref(), &MessageContentParam::Text("start of the task".into()));
        let assistant_blocks = messages[1].content().unwrap();
        let MessageContentParam::Blocks(blocks) = assistant_blocks.as_ref() else { panic!("blocks") };
        assert_eq!(blocks[0], ContentBlockParam::text("running commands"));

        // Idempotent: a second pass finds nothing new to clear.
        let again = microcompact(&mut messages, 2);
        assert_eq!(again.cleared, 0);
        assert_eq!(again.examined, 5);
        assert_eq!(again.kept, 2);
    }

    #[test]
    fn microcompact_skips_empty_results_and_keeps_everything_when_under_limit() {
        let mut messages = vec![
            tool_results_message(vec![
                tool_result("t1", None, false),
                tool_result("t2", Some(""), false),
                tool_result("t3", Some("kept"), false),
            ]),
        ];
        // keep_recent = 0: all three are "old", but only non-empty content is cleared.
        let stats = microcompact(&mut messages, 0);
        assert_eq!(stats.examined, 3);
        assert_eq!(stats.cleared, 1, "only the non-empty result is cleared");
        let content = messages[0].content().unwrap();
        let MessageContentParam::Blocks(blocks) = content.as_ref() else { panic!("blocks") };
        let ContentBlockParam::ToolResult(r1) = &blocks[0] else { panic!() };
        assert_eq!(r1.content, None, "empty content stays None");
        let ContentBlockParam::ToolResult(r3) = &blocks[2] else { panic!() };
        assert_eq!(r3.content, Some(ToolResultBlockParamContent::Text(CLEARED_TOOL_RESULT_PLACEHOLDER.into())));

        // With keep_recent >= total nothing changes at all.
        let mut untouched = vec![tool_results_message(vec![tool_result("a", Some("A"), false)])];
        let before = untouched.clone();
        let stats = microcompact(&mut untouched, 3);
        assert_eq!(stats.cleared, 0);
        assert_eq!(stats.kept, 1);
        assert_eq!(untouched, before);
    }

    #[test]
    fn microcompact_clears_old_tool_result_image_blocks_together_with_text() {
        let rich_result = |id: &str, text: &str| -> ContentBlockParam {
            serde_json::from_value(json!({
                "type": "tool_result",
                "tool_use_id": id,
                "content": [
                    {"type": "text", "text": text},
                    {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": "QUFB"}}
                ]
            }))
            .expect("tool_result with image fixture")
        };
        let mut messages = vec![tool_results_message(vec![
            rich_result("t1", "old screenshot"),
            rich_result("t2", "recent screenshot"),
        ])];

        let stats = microcompact(&mut messages, 1);
        assert_eq!(stats.examined, 2);
        assert_eq!(stats.cleared, 1);
        assert_eq!(stats.kept, 1);

        let json = serde_json::to_value(&messages).unwrap();
        let blocks = json[0]["content"].as_array().unwrap();
        // The old result (text + image) was replaced by the text placeholder.
        assert_eq!(blocks[0]["content"], json!(CLEARED_TOOL_RESULT_PLACEHOLDER));
        // The recent result keeps both its text block and its image block.
        let recent = blocks[1]["content"].as_array().expect("recent content blocks");
        assert_eq!(recent.len(), 2);
        assert_eq!(recent[0]["type"], "text");
        assert_eq!(recent[1]["type"], "image");
        assert_eq!(recent[1]["source"]["data"], "QUFB");
    }

    #[test]
    fn should_microcompact_threshold_is_three_quarters_of_autocompact_threshold() {
        let settings = CompactSettings {
            auto_compact_threshold_tokens: 1_000,
            ..CompactSettings::default()
        };
        let messages = vec![user_text("hi")];
        // Threshold 1000 -> microcompact only above 750 effective tokens.
        assert!(!should_microcompact(&messages, Some(750), &settings));
        assert!(should_microcompact(&messages, Some(751), &settings));
        // The message heuristic estimate participates too: 400 chars ~= 100 tokens.
        let big = vec![user_text(&"a".repeat(3_040))]; // 760 tokens
        assert!(should_microcompact(&big, None, &settings));
        assert!(!should_microcompact(&[user_text(&"a".repeat(3_000))], None, &settings)); // 750
        // Disabled microcompact never runs, whatever the context size.
        let disabled = CompactSettings { microcompact: false, ..settings.clone() };
        assert!(!should_microcompact(&big, Some(999_999), &disabled));
        // Normal/default threshold: tiny history stays untouched until near the limit.
        let defaults = CompactSettings::default();
        assert!(!should_microcompact(&messages, Some(1_000), &defaults));
        assert!(!should_microcompact(&big, None, &defaults));
        assert!(should_microcompact(&big, Some(112_501), &defaults));
        assert!(!should_microcompact(&big, Some(112_500), &defaults));
    }

    // ---------- autocompact ----------

    #[tokio::test]
    async fn autocompact_is_skipped_below_threshold() {
        let provider = ScriptedProvider::new(vec![]);
        let settings = CompactSettings {
            auto_compact_threshold_tokens: 150_000,
            ..CompactSettings::default()
        };
        let mut messages = vec![user_text("hello"), assistant_text("hi")];

        let outcome = autocompact(&mut messages, &provider, &settings, None, None).await;
        match outcome {
            AutoCompactOutcome::Skipped { enabled, effective_tokens, threshold } => {
                assert!(enabled);
                assert!(effective_tokens < threshold);
                assert_eq!(threshold, 150_000);
            }
            other => panic!("expected Skipped, got {other:?}"),
        }
        assert_eq!(messages.len(), 2, "messages must be unchanged");
        assert!(provider.seen().is_empty(), "no summarizer call below the threshold");
        assert!(!should_autocompact(&messages, None, &settings));
    }

    #[tokio::test]
    async fn autocompact_summarizes_over_threshold_and_replaces_messages() {
        let provider = ScriptedProvider::new(vec![Ok("SUMMARY OF THE WORK SO FAR")]);
        let settings = CompactSettings {
            auto_compact_threshold_tokens: 20,
            ..CompactSettings::default()
        };
        let mut messages = vec![
            user_text(&"u".repeat(200)),
            assistant_text(&"a".repeat(200)),
            assistant_text("the last thing I did was run the tests"),
        ];
        let original_len = messages.len();

        let outcome = autocompact(&mut messages, &provider, &settings, None, None).await;
        let AutoCompactOutcome::Compacted { summary, tokens_before, tokens_after } = outcome else {
            panic!("expected Compacted, got {outcome:?}");
        };
        assert_eq!(summary, "SUMMARY OF THE WORK SO FAR");
        assert!(tokens_before > 20);
        assert!(tokens_after < tokens_before);

        // The history is now a single summary user message.
        assert_eq!(messages.len(), 1);
        assert_eq!(messages[0].kind(), "user");
        let summary_content = messages[0].content().unwrap();
        let MessageContentParam::Text(text) = summary_content.as_ref() else {
            panic!("summary must be a text user message");
        };
        assert!(text.contains("<summary>\nSUMMARY OF THE WORK SO FAR\n</summary>"), "{text}");
        assert!(text.contains("This session is being continued from a previous conversation"), "{text}");
        assert!(text.contains("Continue the conversation from where it left off"), "{text}");

        // The summarizer call: dedicated system prompt, no tools, one message with transcript.
        let seen = provider.seen();
        assert_eq!(seen.len(), 1, "exactly one summarizer request");
        assert_eq!(seen[0].tools, 0, "summarizer must be called without tools");
        assert!(seen[0].system.contains("conversation summarizer"), "{}", seen[0].system);
        let request_messages = seen[0].messages.as_array().unwrap();
        assert_eq!(request_messages.len(), 1);
        assert_eq!(request_messages[0]["role"], "user");
        let request_text = request_messages[0]["content"].as_str().unwrap();
        assert!(request_text.contains("<conversation>"));
        assert!(request_text.contains("the last thing I did was run the tests"));
        assert_eq!(original_len, 3);
    }

    #[tokio::test]
    async fn autocompact_records_compaction_call_in_usage_store() {
        let dir = crate::agents::testing::TempDir::new("autocompact-usage");
        let store = crate::usage::UsageStore::open(dir.path().join("usage.jsonl"));
        let meta = UsageMeta {
            store: Arc::clone(&store),
            source: crate::usage::UsageSource::ContextCompact,
            actor_id: None,
            project_id: Some("proj-1".into()),
            project_name: None,
            session_id: Some("sess-1".into()),
            session_title: None,
            run_id: Some("run-7".into()),
            agent_id: Some("main".into()),
            agent_type: Some("main".into()),
            parent_agent_id: None,
            task_id: None,
            turn: Some(2),
            requested_model: "test-model".into(),
            provider_hint: None,
        };
        let provider = ScriptedProvider::new(vec![Ok("compact summary")]);
        let settings = CompactSettings {
            auto_compact_threshold_tokens: 20,
            ..CompactSettings::default()
        };
        let mut messages = vec![user_text(&"u".repeat(200)), assistant_text("reply")];

        let outcome = autocompact(&mut messages, &provider, &settings, None, Some(&meta)).await;
        assert!(matches!(outcome, AutoCompactOutcome::Compacted { .. }), "got {outcome:?}");

        let records = store.query_all(&crate::usage::UsageFilter::default());
        assert_eq!(records.len(), 1, "one record for the summarizer call");
        let record = &records[0];
        assert_eq!(record.source, crate::usage::UsageSource::ContextCompact);
        assert_eq!(record.model, "test-model");
        assert_eq!(record.requested_model, "test-model");
        assert_eq!(record.provider, "anthropic");
        assert_eq!(record.project_id.as_deref(), Some("proj-1"));
        assert_eq!(record.session_id.as_deref(), Some("sess-1"));
        assert_eq!(record.run_id.as_deref(), Some("run-7"));
        assert_eq!(record.agent_id.as_deref(), Some("main"));
        assert_eq!(record.agent_type.as_deref(), Some("main"));
        assert_eq!(record.turn, Some(2));
        assert_eq!(record.input_tokens, 10);
        assert_eq!(record.output_tokens, 5);
    }

    #[tokio::test]
    async fn autocompact_uses_last_api_usage_and_threshold_override() {
        // Tiny messages, but the last API response reported a huge context: triggers.
        let provider = ScriptedProvider::new(vec![Ok("short summary")]);
        let settings = CompactSettings {
            auto_compact_threshold_tokens: 1_000,
            ..CompactSettings::default()
        };
        let mut messages = vec![user_text("hi")];
        assert!(should_autocompact(&messages, Some(1_500), &settings));
        assert!(!should_autocompact(&messages, Some(500), &settings));

        let outcome = autocompact(&mut messages, &provider, &settings, Some(1_500), None).await;
        assert!(matches!(outcome, AutoCompactOutcome::Compacted { .. }), "got {outcome:?}");
        assert_eq!(provider.seen().len(), 1);
    }

    #[tokio::test]
    async fn autocompact_skips_when_disabled() {
        let provider = ScriptedProvider::new(vec![Ok("should not be used")]);
        let settings = CompactSettings { auto_compact: false, ..CompactSettings::default() };
        let mut messages = vec![user_text(&"x".repeat(1_000))];
        let before = messages.clone();

        let outcome = autocompact(&mut messages, &provider, &settings, Some(999_999), None).await;
        assert!(matches!(outcome, AutoCompactOutcome::Skipped { enabled: false, .. }));
        assert_eq!(messages, before);
        assert!(provider.seen().is_empty());
        assert!(!should_autocompact(&messages, Some(999_999), &settings));
    }

    #[tokio::test]
    async fn autocompact_failure_leaves_messages_unchanged() {
        let provider = ScriptedProvider::new(vec![Err("gateway exploded")]);
        let settings = CompactSettings {
            auto_compact_threshold_tokens: 1,
            ..CompactSettings::default()
        };
        let mut messages = vec![user_text("important history"), assistant_text("reply")];
        let before = messages.clone();

        let outcome = autocompact(&mut messages, &provider, &settings, None, None).await;
        match outcome {
            AutoCompactOutcome::Failed { message } => assert!(message.contains("gateway exploded"), "{message}"),
            other => panic!("expected Failed, got {other:?}"),
        }
        assert_eq!(messages, before, "history must survive a failed summarization");
    }

    #[tokio::test]
    async fn empty_summary_is_reported_as_failure() {
        let provider = ScriptedProvider::new(vec![Ok("   ")]);
        let settings = CompactSettings {
            auto_compact_threshold_tokens: 1,
            ..CompactSettings::default()
        };
        let mut messages = vec![user_text("history")];
        let before = messages.clone();
        let outcome = autocompact(&mut messages, &provider, &settings, None, None).await;
        assert!(matches!(outcome, AutoCompactOutcome::Failed { .. }), "got {outcome:?}");
        assert_eq!(messages, before);
    }

    #[test]
    fn compact_settings_come_from_config() {
        let cfg = Config {
            auto_compact: false,
            microcompact: false,
            auto_compact_threshold_tokens: 42,
            microcompact_keep_tool_results: 7,
            ..Config::default()
        };
        let settings = CompactSettings::from_config(&cfg);
        assert_eq!(
            settings,
            CompactSettings {
                auto_compact: false,
                microcompact: false,
                auto_compact_threshold_tokens: 42,
                microcompact_keep_tool_results: 7,
            }
        );
        // Defaults match the documented values.
        let defaults = CompactSettings::default();
        assert!(defaults.auto_compact);
        assert!(defaults.microcompact);
        assert_eq!(defaults.auto_compact_threshold_tokens, 150_000);
        assert_eq!(defaults.microcompact_keep_tool_results, 3);
    }

    #[test]
    fn transcript_rendering_and_truncation() {
        let messages = vec![
            user_text("do the thing"),
            MessageParam::assistant(MessageContentParam::Blocks(vec![
                ContentBlockParam::text("on it"),
                tool_use("t1", "bash", json!({"command": "ls"})),
            ])),
            tool_results_message(vec![tool_result("t1", Some("file.txt"), true)]),
        ];
        let transcript = render_transcript(&messages);
        assert!(transcript.contains("user: do the thing"));
        assert!(transcript.contains("assistant: on it"));
        assert!(transcript.contains("[tool_use name=bash id=t1]"));
        assert!(transcript.contains("[tool_result id=t1 error]"));
        assert!(transcript.contains("file.txt"));

        let long = "x".repeat(1_000);
        let truncated = truncate_transcript(long, 400);
        assert!(truncated.chars().count() <= 400 + 80);
        assert!(truncated.contains("transcript truncated"));
    }

    #[tokio::test]
    async fn autocompact_failure_locally_truncates_old_history_and_keeps_recent_turn() {
        let provider = ScriptedProvider::new(vec![Err("summarizer 400")]);
        let settings = CompactSettings {
            auto_compact_threshold_tokens: 100,
            ..CompactSettings::default()
        };
        let big = "中".repeat(800); // ~800 tokens
        let mut messages = vec![
            user_text("original task"),
            MessageParam::assistant(MessageContentParam::Blocks(vec![tool_use(
                "t1",
                "bash",
                json!({"command": "old"}),
            )])),
            tool_results_message(vec![tool_result("t1", Some(&big), false)]),
            MessageParam::assistant(MessageContentParam::Blocks(vec![tool_use(
                "t2",
                "bash",
                json!({"command": "recent"}),
            )])),
            tool_results_message(vec![tool_result("t2", Some("recent result"), false)]),
            assistant_text("still working"),
            user_text("please continue"),
        ];
        let before_len = messages.len();
        let outcome = autocompact(&mut messages, &provider, &settings, None, None).await;
        let AutoCompactOutcome::Failed { message } = outcome else {
            panic!("expected Failed, got {outcome:?}");
        };
        assert!(message.contains("summarizer 400"), "{message}");
        assert!(message.contains("locally trimmed"), "{message}");
        assert!(messages.len() < before_len, "history must be shrunk locally");
        assert!(
            estimate_tokens(&messages) <= 70,
            "local truncation target is 70% of the threshold (got {})",
            estimate_tokens(&messages)
        );
        // First user message kept, recent turn (assistant t2 + tool_result + last user) kept,
        // and roles stay strictly alternating.
        let serialized = serde_json::to_string(&messages).unwrap();
        assert!(serialized.contains("original task"), "{serialized}");
        assert!(serialized.contains("recent result"), "{serialized}");
        assert!(serialized.contains("please continue"), "{serialized}");
        assert!(!serialized.contains("中中中中中中中中"), "old huge result must be dropped");
        for pair in messages.windows(2) {
            assert_ne!(pair[0].kind(), pair[1].kind(), "consecutive same-role messages: {serialized}");
        }
        // A clean tool_use / tool_result pair is never split across the cut.
        for (index, message) in messages.iter().enumerate() {
            let Some(content) = message.content() else { continue };
            let MessageContentParam::Blocks(blocks) = content.as_ref() else { continue };
            let has_tool_use = blocks
                .iter()
                .any(|block| matches!(block, ContentBlockParam::ToolUse(_)));
            if has_tool_use {
                assert!(
                    messages.get(index + 1).is_some_and(|next| {
                        next.content().is_some_and(|c| {
                            matches!(c.as_ref(), MessageContentParam::Blocks(b) if b.iter().any(|blk| matches!(blk, ContentBlockParam::ToolResult(_))))
                        })
                    }),
                    "orphan tool_use at index {index}: {serialized}"
                );
            }
        }
    }

    struct RetryNotifyingProvider;

    #[async_trait::async_trait]
    impl LlmProvider for RetryNotifyingProvider {
        async fn stream_turn<'a>(
            &'a self,
            mut req: LlmTurnRequest<'a>,
            _on_text: TextCallback<'a>,
            _on_thinking: ThinkingCallback<'a>,
        ) -> Result<LlmTurnResponse, LlmError> {
            if let Some(callback) = req.on_retry.as_deref_mut() {
                callback(&crate::providers::LlmRetryNotice {
                    attempt: 1,
                    max_attempts: 2,
                    delay_ms: 250,
                    reason: "429 overloaded".into(),
                    model: "summarizer-model".into(),
                    phase: "retry".into(),
                });
            }
            let message: Message = serde_json::from_value(json!({
                "id": "msg_summary",
                "type": "message",
                "role": "assistant",
                "model": "test-model",
                "content": [{"type": "text", "text": "compact summary"}],
                "stop_reason": "end_turn",
                "stop_sequence": null,
                "usage": {"input_tokens": 10, "output_tokens": 5}
            }))
            .map_err(|e| LlmError::new(format!("bad fixture: {e}")))?;
            let stop_reason = message.stop_reason.clone();
            Ok(LlmTurnResponse {
                message,
                stop_reason,
                malformed_tool_calls: Default::default(),
                effective_model: "test-model".into(),
                provider: "anthropic".into(),
            })
        }
    }

    #[tokio::test]
    async fn autocompact_forwards_retry_notices() {
        let provider = RetryNotifyingProvider;
        let settings = CompactSettings {
            auto_compact_threshold_tokens: 20,
            ..CompactSettings::default()
        };
        let mut messages = vec![user_text(&"x".repeat(800))];
        let mut notices = Vec::new();
        let mut on_retry = |notice: &crate::providers::LlmRetryNotice| notices.push(notice.clone());
        let outcome = autocompact_with_retry(
            &mut messages,
            &provider,
            &settings,
            None,
            None,
            Some(&mut on_retry),
        )
        .await;
        assert!(matches!(outcome, AutoCompactOutcome::Compacted { .. }), "got {outcome:?}");
        assert_eq!(notices.len(), 1, "{notices:?}");
        assert_eq!(notices[0].attempt, 1);
        assert_eq!(notices[0].model, "summarizer-model");
        assert_eq!(notices[0].phase, "retry");
    }
}
