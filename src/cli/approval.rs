//! Interactive CLI permission prompter for `Ask` decisions (P1-1).
//!
//! On a TTY the prompt is written to stderr (stdout stays reserved for assistant text):
//! `y` allows once, `a` allows the same tool call key for the rest of this session, and
//! anything else denies. Non-interactive stdin always denies immediately (fail closed).
//!
//! The async execution pipeline runs the blocking stdin read through the default
//! [`PermissionPrompter::decide_async`] (Tokio's blocking pool), so a pending prompt never
//! blocks an async worker thread.

use crate::permissions::{PermissionDecision, PermissionPrompter, PermissionRequest};
use std::collections::HashSet;
use std::io::{BufRead, IsTerminal, Write};
use std::sync::{Arc, Mutex};

/// Parsed answer to the CLI approval prompt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CliAnswer {
    Allow,
    AllowSession,
    Deny,
}

/// Map one line of user input to an approval answer (`y`/`yes`, `a`/`always`/`session`, else deny).
pub(crate) fn parse_cli_answer(raw: &str) -> CliAnswer {
    match raw.trim().to_ascii_lowercase().as_str() {
        "y" | "yes" | "allow" => CliAnswer::Allow,
        "a" | "always" | "session" | "allow_session" => CliAnswer::AllowSession,
        _ => CliAnswer::Deny,
    }
}

/// Shared state of a [`CliPrompter`] (cloneable via the inner `Arc`).
struct CliPrompterInner {
    interactive: bool,
    session_allows: Mutex<HashSet<String>>,
}

/// TTY / non-TTY permission prompter for `oxsy` headless and REPL modes.
pub struct CliPrompter {
    inner: Arc<CliPrompterInner>,
}

impl CliPrompter {
    /// Build a prompter. Pass `std::io::stdin().is_terminal()`: when `false`, every `Ask` is
    /// denied without touching stdin.
    pub fn new(interactive: bool) -> Self {
        Self {
            inner: Arc::new(CliPrompterInner {
                interactive,
                session_allows: Mutex::new(HashSet::new()),
            }),
        }
    }

    /// Build from the current process stdin TTY state.
    pub fn from_stdin() -> Self {
        Self::new(std::io::stdin().is_terminal())
    }

    /// Whether this prompter prompts on the terminal (false = fail-closed denial).
    pub fn is_interactive(&self) -> bool {
        self.inner.interactive
    }

    /// Whether `key` was allowed for the rest of this session.
    pub fn is_session_allowed(&self, key: &str) -> bool {
        self.inner
            .session_allows
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .contains(key)
    }

    fn allow_session_key(&self, key: &str) {
        self.inner
            .session_allows
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(key.to_string());
    }

    /// Prompt using an explicit reader/writer (test seam and stdin/stderr in production).
    pub fn decide_request_with_io<R: BufRead, W: Write>(
        &self,
        request: &PermissionRequest,
        reader: &mut R,
        writer: &mut W,
    ) -> PermissionDecision {
        if self.is_session_allowed(&request.session_key) {
            return PermissionDecision::Allow;
        }
        if !self.inner.interactive {
            return PermissionDecision::Deny(format!(
                "permission required for {}; denied (non-interactive)",
                request.tool_name
            ));
        }
        let prompt = format!(
            "permission required for `{}`\n  reason: {}\n  input: {}\nAllow? [y] yes once / [a] allow for this session / [N] deny: ",
            request.tool_name, request.reason, request.summary
        );
        if writer.write_all(prompt.as_bytes()).is_err() || writer.flush().is_err() {
            return PermissionDecision::Deny(format!(
                "permission required for {}; denied (prompt output failed)",
                request.tool_name
            ));
        }
        let mut line = String::new();
        match reader.read_line(&mut line) {
            Ok(0) | Err(_) => PermissionDecision::Deny(format!(
                "permission required for {}; denied (no answer)",
                request.tool_name
            )),
            Ok(_) => match parse_cli_answer(&line) {
                CliAnswer::Allow => PermissionDecision::Allow,
                CliAnswer::AllowSession => {
                    self.allow_session_key(&request.session_key);
                    PermissionDecision::Allow
                }
                CliAnswer::Deny => PermissionDecision::Deny(format!(
                    "permission required for {}; denied by user",
                    request.tool_name
                )),
            },
        }
    }
}

impl PermissionPrompter for CliPrompter {
    fn decide(&self, tool_name: &str, decision: PermissionDecision) -> PermissionDecision {
        match decision {
            PermissionDecision::Ask(reason) => self.decide_request(PermissionRequest {
                tool_name: tool_name.to_string(),
                reason,
                summary: String::new(),
                session_key: tool_name.to_string(),
            }),
            other => other,
        }
    }

    fn decide_request(&self, request: PermissionRequest) -> PermissionDecision {
        if self.is_session_allowed(&request.session_key) {
            return PermissionDecision::Allow;
        }
        if !self.inner.interactive {
            return PermissionDecision::Deny(format!(
                "permission required for {}; denied (non-interactive)",
                request.tool_name
            ));
        }
        let stdin = std::io::stdin();
        let mut reader = stdin.lock();
        let stderr = std::io::stderr();
        let mut writer = stderr.lock();
        self.decide_request_with_io(&request, &mut reader, &mut writer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn request(key: &str) -> PermissionRequest {
        PermissionRequest {
            tool_name: "bash".to_string(),
            reason: "`bash` requires permission".to_string(),
            summary: "{\"command\":\"echo hi\"}".to_string(),
            session_key: key.to_string(),
        }
    }

    #[test]
    fn parse_cli_answer_accepts_yes_always_and_denies_everything_else() {
        for raw in ["y", "Y\n", " yes ", "allow"] {
            assert_eq!(parse_cli_answer(raw), CliAnswer::Allow, "{raw:?}");
        }
        for raw in ["a", "A\n", "always", " session ", "allow_session"] {
            assert_eq!(parse_cli_answer(raw), CliAnswer::AllowSession, "{raw:?}");
        }
        for raw in ["", "\n", "n", "no", "maybe", "yes please"] {
            assert_eq!(parse_cli_answer(raw), CliAnswer::Deny, "{raw:?}");
        }
    }

    #[test]
    fn non_interactive_prompter_denies_without_reading_or_writing() {
        let prompter = CliPrompter::new(false);
        let mut reader = Cursor::new(b"y\n".to_vec());
        let mut writer = Vec::new();
        let decision = prompter.decide_request_with_io(&request("bash:echo hi"), &mut reader, &mut writer);
        assert_eq!(
            decision,
            PermissionDecision::Deny("permission required for bash; denied (non-interactive)".into())
        );
        assert!(writer.is_empty(), "non-interactive must not print a prompt");
        assert!(!prompter.is_session_allowed("bash:echo hi"));
    }

    #[test]
    fn interactive_prompter_handles_once_session_allow_and_deny() {
        let prompter = CliPrompter::new(true);

        // `y`: allow once, nothing remembered.
        let mut reader = Cursor::new(b"y\n".to_vec());
        let mut writer = Vec::new();
        assert_eq!(
            prompter.decide_request_with_io(&request("bash:echo hi"), &mut reader, &mut writer),
            PermissionDecision::Allow
        );
        assert!(!prompter.is_session_allowed("bash:echo hi"));
        let prompt = String::from_utf8(writer).unwrap();
        assert!(prompt.contains("bash"), "{prompt}");
        assert!(prompt.contains("`bash` requires permission"), "{prompt}");
        assert!(prompt.contains("echo hi"), "{prompt}");
        assert!(prompt.contains("[a] allow for this session"), "{prompt}");

        // `a`: allow and remember the session key.
        let mut reader = Cursor::new(b"a\n".to_vec());
        let mut writer = Vec::new();
        assert_eq!(
            prompter.decide_request_with_io(&request("bash:echo hi"), &mut reader, &mut writer),
            PermissionDecision::Allow
        );
        assert!(prompter.is_session_allowed("bash:echo hi"));

        // Same key: allowed without reading or prompting again.
        let mut reader = Cursor::new(Vec::new());
        let mut writer = Vec::new();
        assert_eq!(
            prompter.decide_request_with_io(&request("bash:echo hi"), &mut reader, &mut writer),
            PermissionDecision::Allow
        );
        assert!(writer.is_empty());

        // Different subject key still prompts; `n` denies.
        let mut reader = Cursor::new(b"n\n".to_vec());
        let mut writer = Vec::new();
        assert_eq!(
            prompter.decide_request_with_io(&request("bash:rm -rf /"), &mut reader, &mut writer),
            PermissionDecision::Deny("permission required for bash; denied by user".into())
        );
        assert!(!prompter.is_session_allowed("bash:rm -rf /"));

        // Empty answer / EOF deny.
        let mut reader = Cursor::new(b"\n".to_vec());
        let mut writer = Vec::new();
        assert_eq!(
            prompter.decide_request_with_io(&request("bash:other"), &mut reader, &mut writer),
            PermissionDecision::Deny("permission required for bash; denied by user".into())
        );
        let mut reader = Cursor::new(Vec::new());
        let mut writer = Vec::new();
        assert_eq!(
            prompter.decide_request_with_io(&request("bash:eof"), &mut reader, &mut writer),
            PermissionDecision::Deny("permission required for bash; denied (no answer)".into())
        );
    }

    #[test]
    fn sync_decide_keeps_non_ask_decisions_and_denies_ask_non_interactively() {
        let prompter = CliPrompter::new(false);
        assert_eq!(
            prompter.decide("bash", PermissionDecision::Allow),
            PermissionDecision::Allow
        );
        assert_eq!(
            prompter.decide("bash", PermissionDecision::Deny("nope".into())),
            PermissionDecision::Deny("nope".into())
        );
        assert_eq!(
            prompter.decide("bash", PermissionDecision::Ask("needs review".into())),
            PermissionDecision::Deny("permission required for bash; denied (non-interactive)".into())
        );
    }
}
