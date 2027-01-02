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
    log_context: Mutex<crate::logs::LogContext>,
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
                log_context: Mutex::new(crate::logs::LogContext::default()),
            }),
        }
    }

    /// Attach the session/project/task context recorded on approval logs.
    pub fn with_log_context(self, context: crate::logs::LogContext) -> Self {
        *self
            .inner
            .log_context
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = context;
        self
    }

    fn log_decision(
        &self,
        request: &PermissionRequest,
        decision: &str,
        approved: bool,
        actor: &str,
        reused: bool,
    ) {
        let context = self
            .inner
            .log_context
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        crate::logs::log_approval(
            &context,
            actor,
            "cli",
            &request.tool_name,
            &request.summary,
            &request.reason,
            decision,
            approved,
            request.risk_request_id.as_deref(),
            reused,
        );
    }

    /// Build from the current process stdin TTY state.
    pub fn from_stdin() -> Self {
        Self::new(std::io::stdin().is_terminal())
    }

    /// Whether this prompter prompts on the terminal (false = fail-closed denial).
    pub fn is_interactive(&self) -> bool {
        self.inner.interactive
    }

    /// Whether `key` was allowed for the rest of this session. Empty/blank keys are never
    /// remembered (dangerous-operation gate hits with variables/globs yield an empty key and
    /// must keep prompting; matches the Web broker's empty-key guard).
    pub fn is_session_allowed(&self, key: &str) -> bool {
        if key.trim().is_empty() {
            return false;
        }
        self.inner
            .session_allows
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .contains(key)
    }

    fn allow_session_key(&self, key: &str) {
        if key.trim().is_empty() {
            return;
        }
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
            self.log_decision(request, "allow_session", true, "user", true);
            return PermissionDecision::Allow;
        }
        if !self.inner.interactive {
            self.log_decision(request, "deny", false, "system", false);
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
            self.log_decision(request, "deny", false, "system", false);
            return PermissionDecision::Deny(format!(
                "permission required for {}; denied (prompt output failed)",
                request.tool_name
            ));
        }
        let mut line = String::new();
        match reader.read_line(&mut line) {
            Ok(0) | Err(_) => {
                self.log_decision(request, "deny", false, "system", false);
                PermissionDecision::Deny(format!(
                    "permission required for {}; denied (no answer)",
                    request.tool_name
                ))
            }
            Ok(_) => match parse_cli_answer(&line) {
                CliAnswer::Allow => {
                    self.log_decision(request, "allow", true, "user", false);
                    PermissionDecision::Allow
                }
                CliAnswer::AllowSession => {
                    self.allow_session_key(&request.session_key);
                    self.log_decision(request, "allow_session", true, "user", false);
                    PermissionDecision::Allow
                }
                CliAnswer::Deny => {
                    self.log_decision(request, "deny", false, "user", false);
                    PermissionDecision::Deny(format!(
                        "permission required for {}; denied by user",
                        request.tool_name
                    ))
                }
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
                risk_request_id: None,
            }),
            other => other,
        }
    }

    fn decide_request(&self, request: PermissionRequest) -> PermissionDecision {
        if self.is_session_allowed(&request.session_key) {
            self.log_decision(&request, "allow_session", true, "user", true);
            return PermissionDecision::Allow;
        }
        if !self.inner.interactive {
            self.log_decision(&request, "deny", false, "system", false);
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
            risk_request_id: None,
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
    fn empty_or_blank_session_keys_are_never_remembered() {
        for key in ["", " ", "   \t\n"] {
            let prompter = CliPrompter::new(true);
            // Even "allow for this session" on an empty key must not store it.
            let mut reader = Cursor::new(b"a\n".to_vec());
            let mut writer = Vec::new();
            assert_eq!(
                prompter.decide_request_with_io(&request(key), &mut reader, &mut writer),
                PermissionDecision::Allow
            );
            assert!(!prompter.is_session_allowed(key), "blank key {key:?} must never be remembered");
            assert!(!prompter.is_session_allowed(""), "blank lookup must stay false");

            // The next request with the same (empty) key must prompt again; EOF denies.
            let mut reader = Cursor::new(Vec::new());
            let mut writer = Vec::new();
            assert_eq!(
                prompter.decide_request_with_io(&request(key), &mut reader, &mut writer),
                PermissionDecision::Deny("permission required for bash; denied (no answer)".into()),
                "blank key {key:?} must not auto-allow later prompts"
            );
            let prompt = String::from_utf8(writer).unwrap();
            assert!(prompt.contains("permission required for `bash`"), "{prompt}");
        }

        // Direct insert/lookup calls reject blank keys too.
        let prompter = CliPrompter::new(true);
        prompter.allow_session_key("");
        prompter.allow_session_key("   ");
        assert!(!prompter.is_session_allowed(""));
        assert!(!prompter.is_session_allowed("   "));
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

    #[tokio::test]
    async fn approval_decisions_are_logged_with_context() {
        let guard = crate::logs::test_support::GlobalLogGuard::new("cli-approval-log").await;
        let prompter = CliPrompter::new(true).with_log_context(crate::logs::LogContext {
            project_id: Some("proj-log".into()),
            session_id: Some("sess-log".into()),
            task_id: Some("task-log".into()),
        });
        let mut reader = Cursor::new(b"y\n".to_vec());
        let mut writer = Vec::new();
        assert_eq!(
            prompter.decide_request_with_io(&request("bash:echo hi"), &mut reader, &mut writer),
            PermissionDecision::Allow
        );
        let records = guard.store().recent();
        let record = records
            .iter()
            .rev()
            .find(|r| r.event == "approval" && r.session_id.as_deref() == Some("sess-log"))
            .expect("approval decision must be logged");
        assert_eq!(record.category, crate::logs::LogCategory::Pentest);
        assert_eq!(record.project_id.as_deref(), Some("proj-log"));
        assert_eq!(record.task_id.as_deref(), Some("task-log"));
        assert_eq!(record.detail["decision"], "allow");
        assert_eq!(record.detail["approved"], true);
        assert_eq!(record.detail["channel"], "cli");
    }

    #[tokio::test]
    async fn reused_session_allow_is_logged_with_reused_flag() {
        let guard =
            crate::logs::test_support::GlobalLogGuard::new("cli-approval-reuse").await;
        let prompter = CliPrompter::new(true).with_log_context(
            crate::logs::LogContext::new()
                .with_project("proj-cli")
                .with_session("sess-cli"),
        );
        let req = PermissionRequest {
            tool_name: "bash".to_string(),
            reason: "危险操作（高风险）：递归删除".to_string(),
            summary: "{\"command\":\"rm -rf /tmp/x\"}".to_string(),
            session_key: "risk:bash:high:delete:xyz".to_string(),
            risk_request_id: Some("risk-cli-1".to_string()),
        };
        let mut reader = Cursor::new(b"a\n".to_vec());
        let mut writer = Vec::new();
        assert_eq!(
            prompter.decide_request_with_io(&req, &mut reader, &mut writer),
            PermissionDecision::Allow
        );
        // Same key via the request-aware async entry point: allowed without prompting and
        // logged as a reused session allow.
        assert_eq!(prompter.decide_request(req), PermissionDecision::Allow);

        let records = guard.store().recent();
        let first = records
            .iter()
            .find(|record| {
                record.event == "approval"
                    && record.detail["request_id"] == "risk-cli-1"
                    && record.detail["decision"] == "allow_session"
                    && record.detail.get("reused").is_none()
            })
            .expect("initial allow_session approval record");
        assert_eq!(first.detail["channel"], "cli");
        assert_eq!(first.detail["risk"], true);
        let reused = records
            .iter()
            .rev()
            .find(|record| {
                record.event == "approval"
                    && record.detail["request_id"] == "risk-cli-1"
                    && record.detail["reused"] == true
            })
            .expect("reused session allow must be logged");
        assert_eq!(reused.detail["decision"], "allow_session");
        assert_eq!(reused.detail["request_id"], "risk-cli-1");
        assert_eq!(reused.detail["risk"], true);
        assert_eq!(reused.detail["actor"], "user");
        assert_eq!(reused.detail["channel"], "cli");
        assert_eq!(reused.project_id.as_deref(), Some("proj-cli"));
        assert_eq!(reused.session_id.as_deref(), Some("sess-cli"));
    }
}
