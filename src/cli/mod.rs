//! CLI event rendering and the two entry modes (headless `-p` and interactive REPL).

pub mod print;
pub mod repl;

use crate::core::AgentEvent;
use std::io::Write;

/// Renders agent events: assistant text goes to stdout (streamed), tool activity and errors
/// go to stderr so that `oxsy -p` keeps stdout clean.
pub(crate) struct EventPrinter {
    /// True when something was printed to stdout that did not end with a newline.
    pending_newline: bool,
    /// Whether text was streamed for the current turn (guards the fallback text print).
    printed_text_this_turn: bool,
}

impl EventPrinter {
    pub(crate) fn new() -> Self {
        Self { pending_newline: false, printed_text_this_turn: false }
    }

    pub(crate) fn handle(&mut self, event: AgentEvent) {
        match event {
            // Thinking/reasoning is not printed: stdout stays reserved for assistant text.
            AgentEvent::ThinkingDelta { .. } => {}
            AgentEvent::SubagentEvent { .. } => {}
            AgentEvent::InboxMessage { .. } => {}
            AgentEvent::PlanUpdate { plan } => {
                self.end_line();
                let total = plan.items.len();
                let done = plan
                    .items
                    .iter()
                    .filter(|item| item.status == crate::plan::PlanStatus::Completed)
                    .count();
                if total == 0 {
                    eprintln!("[plan] cleared");
                } else if let Some((index, item)) = plan
                    .items
                    .iter()
                    .enumerate()
                    .find(|(_, item)| item.status == crate::plan::PlanStatus::InProgress)
                {
                    eprintln!("[plan] {done}/{total} · in progress {}: {}", index + 1, item.step);
                } else {
                    eprintln!("[plan] {done}/{total}");
                }
            }
            AgentEvent::TopologyUpdate { topology } => {
                self.end_line();
                let nodes = topology.nodes.len();
                let edges = topology.edges.len();
                if nodes == 0 && edges == 0 {
                    eprintln!("[topology] cleared");
                } else {
                    eprintln!("[topology] {nodes} nodes · {edges} edges");
                }
            }
            AgentEvent::LlmRetry { attempt, max_attempts, delay_ms, reason, model, phase } => {
                self.end_line();
                if phase == "fallback" {
                    eprintln!(
                        "[llm] fallback {attempt}/{max_attempts} -> {model} ({reason})"
                    );
                } else {
                    let delay_s = delay_ms as f64 / 1000.0;
                    eprintln!(
                        "[llm] retry {attempt}/{max_attempts} in {delay_s:.1}s ({reason})"
                    );
                }
            }
            AgentEvent::ModelAnomalyWarning {
                category,
                severity,
                observed_count,
                tool_name,
                message,
                ..
            } => {
                self.end_line();
                let tool = tool_name.as_deref().unwrap_or("-");
                eprintln!("[{severity}] {category} (tool={tool}, count={observed_count}): {message}");
            }
            AgentEvent::TextDelta { text, .. } => {
                if text.is_empty() {
                    return;
                }
                print!("{text}");
                let _ = std::io::stdout().flush();
                self.printed_text_this_turn = true;
                self.pending_newline = !text.ends_with('\n');
            }
            AgentEvent::AssistantMessage(turn) => {
                // Fallback for providers/gateways that return text without text_delta events.
                if !self.printed_text_this_turn && !turn.text.is_empty() {
                    print!("{}", turn.text);
                    let _ = std::io::stdout().flush();
                    self.pending_newline = !turn.text.ends_with('\n');
                }
                self.end_line();
                self.printed_text_this_turn = false;
            }
            AgentEvent::ToolUseStart { .. } => {}
            AgentEvent::ToolResult { name, summary, .. } => {
                // e.g. `[bash] echo hello-0xsy → exit 0, 0.01s`
                eprintln!("[{name}] {summary}");
            }
            AgentEvent::TurnDone(_) => self.end_line(),
            AgentEvent::Error { turn, message } => {
                self.end_line();
                eprintln!("error (turn {turn}): {message}");
            }
        }
    }

    /// End a pending stdout line so the next output starts on a fresh line.
    pub(crate) fn end_line(&mut self) {
        if self.pending_newline {
            println!();
            let _ = std::io::stdout().flush();
            self.pending_newline = false;
        }
    }

    pub(crate) fn finish(&mut self) {
        self.end_line();
        let _ = std::io::stdout().flush();
        let _ = std::io::stderr().flush();
    }
}
