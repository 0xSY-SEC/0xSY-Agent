//! Context engineering (design doc §3).
//!
//! * [`user_context`] — L2 user context: CLAUDE.md hierarchy + current date, prepended to
//!   each model request as a `<system-reminder>` meta user message (never stored in history).
//! * [`system_context`] — L2 system context: a git status snapshot appended to the system
//!   prompt as the `gitStatus` dynamic section.
//! * [`attachments`] — L6 runtime attachments (e.g. `date_change`), collected before each
//!   model request and appended as meta user messages.
//! * [`compact`] — context budget: token estimation, microcompact (clear old tool results)
//!   and autocompact (summarize the conversation when approaching the threshold).

pub mod attachments;
pub mod compact;
pub mod system_context;
pub mod user_context;

pub use attachments::{
    Attachment, AttachmentCollector, AttachmentProvider, ContextView, DateChangeProvider,
};
pub use compact::{
    AutoCompactOutcome, CLEARED_TOOL_RESULT_PLACEHOLDER, CompactSettings, MicrocompactStats,
    autocompact, compute_model_auto_compact_threshold, deduct_microcompact_tokens,
    effective_context_tokens, estimate_prompt_overhead_tokens, estimate_tokens, microcompact, resolved_auto_compact_threshold,
    should_autocompact, should_microcompact,
};
pub use system_context::{SystemContext, collect_system_context};
pub use user_context::{ClaudeMdFile, ClaudeMdLoader, ClaudeMdScope, UserContext};
