//! L6 runtime attachments (design doc §3.4).
//!
//! Attachments are small, volatile pieces of context that must not live in the system prompt
//! (they would invalidate the cached prefix). Each source implements [`AttachmentProvider`];
//! the agent loop calls [`AttachmentCollector::collect`] before every model request and
//! appends each returned text as a meta user message.

use crate::prompts::today_utc;
use std::path::Path;
use std::sync::Arc;

/// Read-only view of the agent state handed to attachment providers.
#[derive(Debug, Clone, Copy)]
pub struct ContextView<'a> {
    pub cwd: &'a Path,
    pub model: &'a str,
    /// 1-based turn number of the request being prepared.
    pub turn: u32,
    /// Number of messages currently in history (before attachments for this turn).
    pub message_count: usize,
}

/// A source of runtime attachments. `collect` returns `None` when there is nothing to add.
///
/// `Sync` is required because providers live inside `AgentContext`, which the agent loop
/// shares by reference across `.await` points inside a spawned task.
pub trait AttachmentProvider: Send + Sync {
    /// Stable provider name (also used as the attachment `source`).
    fn name(&self) -> &str;
    /// Produce the text of one attachment message, if any.
    fn collect(&mut self, ctx: &ContextView<'_>) -> Option<String>;
}

/// One collected attachment, ready to be appended as a meta user message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attachment {
    /// Name of the provider that produced it.
    pub source: String,
    /// Full user-message text (providers include their own `<system-reminder>` wrapper).
    pub content: String,
}

/// Holds the registered attachment providers and collects from them in registration order.
pub struct AttachmentCollector {
    providers: Vec<Box<dyn AttachmentProvider>>,
}

impl AttachmentCollector {
    /// An empty collector (no providers).
    pub fn new() -> Self {
        Self { providers: Vec::new() }
    }

    /// The default collector: currently just the [`DateChangeProvider`].
    pub fn with_defaults() -> Self {
        let mut collector = Self::new();
        collector.register(Box::new(DateChangeProvider::new()));
        collector
    }

    /// Default collector whose date provider is seeded with the date already announced in
    /// the user context (`# currentDate`), so the first request after a date rollover emits
    /// the reminder instead of silently recording the new date.
    pub fn with_defaults_at(initial_date: impl Into<String>) -> Self {
        let mut collector = Self::new();
        collector.register(Box::new(DateChangeProvider::new().seeded(initial_date)));
        collector
    }

    pub fn register(&mut self, provider: Box<dyn AttachmentProvider>) -> &mut Self {
        self.providers.push(provider);
        self
    }

    pub fn provider_names(&self) -> Vec<&str> {
        self.providers.iter().map(|p| p.name()).collect()
    }

    pub fn is_empty(&self) -> bool {
        self.providers.is_empty()
    }

    /// Run every provider once. Only providers that return `Some` produce an attachment.
    pub fn collect(&mut self, ctx: &ContextView<'_>) -> Vec<Attachment> {
        let mut out = Vec::new();
        for provider in &mut self.providers {
            if let Some(content) = provider.collect(ctx)
                && !content.trim().is_empty()
            {
                out.push(Attachment { source: provider.name().to_string(), content });
            }
        }
        out
    }
}

impl Default for AttachmentCollector {
    fn default() -> Self {
        Self::with_defaults()
    }
}

/// Clock returning today's date as `YYYY-MM-DD`.
pub type DateSource = Arc<dyn Fn() -> String + Send + Sync>;

/// Emits a reminder when the local date rolls over between requests (e.g. coding past
/// midnight). The first `collect` only records the date, mirroring the `currentDate` that
/// was already sent in the user context.
pub struct DateChangeProvider {
    clock: DateSource,
    last_date: Option<String>,
}

impl DateChangeProvider {
    /// Provider backed by the system clock (UTC date).
    pub fn new() -> Self {
        Self::with_clock(today_utc)
    }

    /// Provider with an injectable clock (for tests).
    pub fn with_clock(clock: impl Fn() -> String + Send + Sync + 'static) -> Self {
        Self { clock: Arc::new(clock), last_date: None }
    }

    /// Seed the "last seen" date so the first `collect` compares against `initial_date`
    /// (the date already announced in the user context) instead of just recording it.
    pub fn seeded(mut self, initial_date: impl Into<String>) -> Self {
        self.last_date = Some(initial_date.into());
        self
    }

    pub fn last_date(&self) -> Option<&str> {
        self.last_date.as_deref()
    }
}

impl Default for DateChangeProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl AttachmentProvider for DateChangeProvider {
    fn name(&self) -> &str {
        "date_change"
    }

    fn collect(&mut self, _ctx: &ContextView<'_>) -> Option<String> {
        let today = (self.clock)();
        match &self.last_date {
            None => {
                // First turn: the date is already part of the user context; just record it.
                self.last_date = Some(today);
                None
            }
            Some(previous) if *previous == today => None,
            Some(_) => {
                self.last_date = Some(today.clone());
                Some(format!(
                    "<system-reminder>\nThe date has changed. Today's date is now {today}.\n</system-reminder>"
                ))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn view<'a>(cwd: &'a Path, model: &'a str) -> ContextView<'a> {
        ContextView { cwd, model, turn: 1, message_count: 0 }
    }

    #[test]
    fn date_change_injects_only_after_the_date_rolls_over() {
        let day = Arc::new(AtomicUsize::new(0));
        let dates = ["2026-12-21", "2026-12-21", "2026-12-22", "2026-12-22", "2026-12-23"];
        let clock_day = Arc::clone(&day);
        let mut provider = DateChangeProvider::with_clock(move || {
            dates[clock_day.fetch_add(1, Ordering::SeqCst).min(dates.len() - 1)].to_string()
        });
        let cwd = Path::new("/work/project");
        let ctx = view(cwd, "test-model");

        assert_eq!(provider.name(), "date_change");
        // First collect records the date without emitting anything.
        assert_eq!(provider.collect(&ctx), None);
        // Same date: nothing.
        assert_eq!(provider.collect(&ctx), None);
        // Date rolled over: reminder with the new date.
        let msg = provider.collect(&ctx).expect("date_change reminder");
        assert!(msg.contains("<system-reminder>"), "{msg}");
        assert!(msg.contains("The date has changed. Today's date is now 2026-12-22."), "{msg}");
        assert!(msg.contains("</system-reminder>"), "{msg}");
        // The new date was recorded, so the next request on the same day is quiet.
        assert_eq!(provider.collect(&ctx), None);
        // And the next rollover fires again.
        let msg = provider.collect(&ctx).expect("second date_change reminder");
        assert!(msg.contains("2026-12-23"), "{msg}");
    }

    #[test]
    fn seeded_provider_compares_against_the_announced_date() {
        let mut provider = DateChangeProvider::with_clock(|| "2026-12-22".to_string()).seeded("2026-12-21");
        let cwd = Path::new("/work/project");
        let msg = provider.collect(&view(cwd, "m")).expect("reminder for the rollover");
        assert!(msg.contains("2026-12-22"));
        assert_eq!(provider.collect(&view(cwd, "m")), None);
    }

    #[test]
    fn collector_runs_registered_providers_in_order() {
        struct StaticProvider(&'static str, Option<&'static str>);
        impl AttachmentProvider for StaticProvider {
            fn name(&self) -> &str {
                self.0
            }
            fn collect(&mut self, _ctx: &ContextView<'_>) -> Option<String> {
                self.1.map(str::to_string)
            }
        }

        let mut collector = AttachmentCollector::new();
        collector.register(Box::new(StaticProvider("empty", None)));
        collector.register(Box::new(StaticProvider("date_change", Some("first"))));
        collector.register(Box::new(StaticProvider("other", Some("second"))));
        assert_eq!(collector.provider_names(), vec!["empty", "date_change", "other"]);

        let cwd = Path::new("/work/project");
        let collected = collector.collect(&view(cwd, "m"));
        assert_eq!(
            collected,
            vec![
                Attachment { source: "date_change".into(), content: "first".into() },
                Attachment { source: "other".into(), content: "second".into() },
            ]
        );
    }

    #[test]
    fn default_collector_contains_date_change() {
        let collector = AttachmentCollector::with_defaults();
        assert_eq!(collector.provider_names(), vec!["date_change"]);
        assert!(!collector.is_empty());
    }
}
