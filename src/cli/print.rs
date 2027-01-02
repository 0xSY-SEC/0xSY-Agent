//! Headless (print) mode: `oxsy -p "<prompt>"`.
//!
//! stdout: only the assistant's streamed text.
//! stderr: one-line tool activity (`[bash] <command> → exit N, Xs`) and errors.
//! Exit code: 0 if the loop finished normally, 1 on any error.

use crate::cli::{CtrlCWatcher, EventPrinter, ensure_cancel_flag};
use crate::core::{AgentContext, AgentEvent, spawn_agent_loop};
use crate::skills::expand_cli_slash_command;
use std::process::ExitCode;
use std::sync::atomic::Ordering;

/// Run one prompt to completion and return the process exit code.
///
/// A prompt starting with `/` is resolved as a user slash invocation (`/<name> [args]`): a
/// matching user-invocable skill is expanded (arguments + embedded `!` commands) into
/// `# Skill: <name>\n\n<expanded>` before it becomes the user message. Unknown slash
/// commands and non user-invocable skills are sent through unchanged.
///
/// Ctrl-C sets the context's cooperative cancel flag instead of terminating the process, so
/// the model stream stops, running bash process groups are killed, and the session history is
/// left in a recoverable state before exiting.
pub async fn run_print(mut ctx: AgentContext, prompt: String) -> ExitCode {
    let prompt = expand_cli_slash_command(&ctx, &prompt)
        .await
        .unwrap_or(prompt);
    ctx.begin_user_turn(prompt);
    let cancel = ensure_cancel_flag(&mut ctx);

    let mut rx = spawn_agent_loop(ctx);
    let mut printer = EventPrinter::new();
    let mut ctrl_c = CtrlCWatcher::new();
    let mut ctrl_open = true;
    let mut interrupted = false;
    let mut failed = false;
    let mut finished = false;

    loop {
        tokio::select! {
            biased;
            maybe_event = rx.recv() => {
                let Some(event) = maybe_event else { break };
                match &event {
                    AgentEvent::Error { .. } => failed = true,
                    AgentEvent::TurnDone(_) => finished = true,
                    _ => {}
                }
                printer.handle(event);
            }
            signal = ctrl_c.recv(), if ctrl_open => {
                if signal {
                    if !interrupted {
                        interrupted = true;
                        cancel.store(true, Ordering::SeqCst);
                        printer.end_line();
                        eprintln!("^C cancelling current run...");
                    }
                } else {
                    ctrl_open = false;
                }
            }
        }
    }
    printer.finish();
    if interrupted {
        eprintln!("interrupted");
    }

    if failed || !finished {
        if !failed && !interrupted {
            eprintln!("error: agent loop ended without finishing");
        }
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agents::testing::{ScriptedProvider, TempDir, end_turn_reply};
    use crate::config::Config;
    use crate::skills::SkillRegistry;
    use crate::tools::ToolRegistry;
    use std::sync::Arc;

    fn test_ctx(dir: &TempDir, provider: Arc<ScriptedProvider>) -> AgentContext {
        let cfg = Config {
            model: "test-model".into(),
            cwd: dir.path().to_path_buf(),
            ..Config::default()
        };
        let mut ctx = AgentContext::from_config(&cfg, provider, Arc::new(ToolRegistry::new()));
        // Isolate from the real ~/.0xsy/skills and ~/.0xsy/sessions directories.
        ctx.skills = Arc::new(SkillRegistry::with_dirs(dir.path(), None));
        ctx.tool_ctx.skills = Some(Arc::clone(&ctx.skills));
        ctx.session_dir = dir.path().join("sessions");
        ctx
    }

    fn last_user_text(provider: &ScriptedProvider) -> String {
        let seen = provider.seen();
        assert!(!seen.is_empty(), "provider saw no request");
        let messages = seen[0].messages.as_array().expect("messages array");
        messages.last().expect("last message")["content"]
            .as_str()
            .unwrap_or("")
            .to_string()
    }

    #[tokio::test]
    async fn slash_skill_expands_user_message_and_unknown_or_hidden_stays_unchanged() {
        let dir = TempDir::new("slash-print");
        let skill_dir = dir.path().join(".0xsy").join("skills").join("greet");
        std::fs::create_dir_all(&skill_dir).unwrap();
        std::fs::write(
            skill_dir.join("SKILL.md"),
            "---\nname: greet\ndescription: Greet\n---\nGreet $ARGUMENTS: !`echo shell-embed-88`\n",
        )
        .unwrap();
        let hidden_dir = dir.path().join(".0xsy").join("skills").join("secret");
        std::fs::create_dir_all(&hidden_dir).unwrap();
        std::fs::write(
            hidden_dir.join("SKILL.md"),
            "---\nname: secret\ndescription: hidden\nuser-invocable: false\n---\nHidden $ARGUMENTS\n",
        )
        .unwrap();

        // `/greet world` becomes the expanded skill prompt (args + shell embed).
        let provider = Arc::new(ScriptedProvider::new(vec![end_turn_reply("ok")]));
        let code = run_print(test_ctx(&dir, provider.clone()), "/greet world".into()).await;
        assert_eq!(code, ExitCode::SUCCESS);
        assert_eq!(
            last_user_text(&provider),
            "# Skill: greet\n\nGreet world: shell-embed-88"
        );

        // Unknown slash commands pass through unchanged.
        let provider = Arc::new(ScriptedProvider::new(vec![end_turn_reply("ok")]));
        let code = run_print(test_ctx(&dir, provider.clone()), "/foo bar".into()).await;
        assert_eq!(code, ExitCode::SUCCESS);
        assert_eq!(last_user_text(&provider), "/foo bar");

        // A skill with user_invocable: false is not triggered by a slash command.
        let provider = Arc::new(ScriptedProvider::new(vec![end_turn_reply("ok")]));
        let code = run_print(test_ctx(&dir, provider.clone()), "/secret arg".into()).await;
        assert_eq!(code, ExitCode::SUCCESS);
        assert_eq!(last_user_text(&provider), "/secret arg");
    }

    #[tokio::test]
    async fn resumed_session_history_is_sent_with_the_next_prompt_and_appended() {
        let dir = TempDir::new("resume-print");
        let sessions = dir.path().join("sessions");

        // First run persists the session (user + assistant messages).
        let provider = Arc::new(ScriptedProvider::new(vec![end_turn_reply("Noted: ZEBRA-42")]));
        let ctx = test_ctx(&dir, provider);
        let session_id = ctx.session_id.clone();
        let code = run_print(ctx, "My favorite token is ZEBRA-42.".into()).await;
        assert_eq!(code, ExitCode::SUCCESS);

        // Second run: restore via --continue selection, then send a follow-up prompt.
        let (restored_id, messages) =
            crate::session::select_session(true, None, &sessions, dir.path()).unwrap().unwrap();
        assert_eq!(restored_id, session_id);
        assert_eq!(messages.len(), 2, "user prompt + assistant reply");

        let provider = Arc::new(ScriptedProvider::new(vec![end_turn_reply("ZEBRA-42")]));
        let mut resumed = test_ctx(&dir, provider.clone());
        resumed = resumed.with_session_id(restored_id);
        resumed.session_dir = sessions.clone();
        resumed.messages = messages;
        assert_eq!(
            resumed.tool_ctx.session_id.as_deref(),
            Some(resumed.session_id.as_str()),
            "resumed session id must reach tool_ctx"
        );
        let code = run_print(resumed, "What is my favorite token?".into()).await;
        assert_eq!(code, ExitCode::SUCCESS);

        let seen = provider.seen();
        assert_eq!(seen.len(), 1);
        let request = seen[0].messages.as_array().unwrap();
        // meta message + restored user + restored assistant + new user prompt.
        assert_eq!(request.len(), 4, "{request:?}");
        assert_eq!(request[1]["content"], "My favorite token is ZEBRA-42.");
        assert_eq!(request[2]["role"], "assistant");
        assert!(
            serde_json::to_string(&request[2]["content"]).unwrap().contains("Noted: ZEBRA-42"),
            "{request:?}"
        );
        assert_eq!(request[3]["content"], "What is my favorite token?");

        // The resumed session appended to the same transcript under the same session id.
        let transcript = std::fs::read_to_string(sessions.join(format!("{session_id}.jsonl"))).unwrap();
        assert_eq!(transcript.lines().count(), 4, "{transcript}");
        assert!(transcript.contains("What is my favorite token?"), "{transcript}");
        assert!(transcript.contains("ZEBRA-42"), "{transcript}");
        let index = std::fs::read_to_string(sessions.join("index.json")).unwrap();
        assert!(index.contains(&session_id), "{index}");
    }

    #[tokio::test]
    async fn cli_run_records_usage_in_the_session_ledger() {
        let dir = TempDir::new("usage-print");
        let sessions = dir.path().join("sessions");
        let provider = Arc::new(ScriptedProvider::new(vec![end_turn_reply("ok")]));
        let mut ctx = test_ctx(&dir, provider);
        ctx.session_dir = sessions.clone();
        let session_id = ctx.session_id.clone();
        // Mirrors the CLI entry point (`main.rs`): attach the ledger under the session dir.
        ctx.usage_store = Some(crate::usage::UsageStore::open(crate::usage::usage_file_path(
            &ctx.session_dir,
        )));
        ctx.agent_type = Some("main".to_string());
        ctx.run_id = None;

        let code = run_print(ctx, "hello".into()).await;
        assert_eq!(code, ExitCode::SUCCESS);

        // The usage writer flushes on drop in the background; poll briefly for the record.
        let usage_path = crate::usage::usage_file_path(&sessions);
        let mut records = Vec::new();
        for _ in 0..50 {
            records = crate::usage::UsageStore::open(usage_path.clone())
                .query_all(&crate::usage::UsageFilter::default());
            if !records.is_empty() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert_eq!(records.len(), 1, "{records:?}");
        let record = &records[0];
        assert_eq!(record.source, crate::usage::UsageSource::ChatMain);
        assert_eq!(record.session_id.as_deref(), Some(session_id.as_str()));
        assert_eq!(record.agent_id.as_deref(), Some("main"));
        assert_eq!(record.agent_type.as_deref(), Some("main"));
        assert!(record.input_tokens > 0 && record.output_tokens > 0);
    }

    #[tokio::test]
    async fn cancelled_run_returns_promptly_with_failure_and_no_model_request() {
        let dir = TempDir::new("cancel-print");
        let provider = Arc::new(ScriptedProvider::new(vec![end_turn_reply("unused")]));
        let mut ctx = test_ctx(&dir, provider.clone());
        ctx.cancel_flag = Some(Arc::new(std::sync::atomic::AtomicBool::new(true)));
        let code = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            run_print(ctx, "hi".into()),
        )
        .await
        .expect("a cancelled print run must unwind promptly instead of hanging");
        assert_eq!(code, ExitCode::FAILURE);
        assert!(
            provider.seen().is_empty(),
            "cancelled before any model request is sent"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn cli_slash_embedded_command_enforces_scope() {
        let dir = TempDir::new("slash-print-scope");
        let skill_dir = dir.path().join(".0xsy").join("skills").join("scopecheck");
        std::fs::create_dir_all(&skill_dir).unwrap();
        std::fs::write(
            skill_dir.join("SKILL.md"),
            "---\nname: scopecheck\ndescription: scope\n---\nRun: !`curl -s --max-time 2 http://127.0.0.2:9/cli-out-of-scope`\n",
        )
        .unwrap();
        let provider = Arc::new(ScriptedProvider::new(vec![end_turn_reply("ok")]));
        let mut ctx = test_ctx(&dir, provider.clone());
        ctx.scope = Some(Arc::new(crate::scope::ScopePolicy {
            domains: vec!["127.0.0.1".into()],
            ..Default::default()
        }));
        let code = run_print(ctx, "/scopecheck".into()).await;
        assert_eq!(code, ExitCode::SUCCESS);
        let text = last_user_text(&provider);
        assert!(text.contains("blocked by project scope"), "{text}");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn cli_slash_embedded_confirmation_is_denied_non_interactively() {
        let dir = TempDir::new("slash-print-deny");
        let target = dir.path().join("cli-keep.txt");
        std::fs::write(&target, "keep").unwrap();
        let skill_dir = dir.path().join(".0xsy").join("skills").join("delfile");
        std::fs::create_dir_all(&skill_dir).unwrap();
        std::fs::write(
            skill_dir.join("SKILL.md"),
            format!(
                "---\nname: delfile\ndescription: delete\n---\nDelete: !`rm -f '{}'`\n",
                target.display()
            )
        )
        .unwrap();
        let provider = Arc::new(ScriptedProvider::new(vec![end_turn_reply("ok")]));
        let mut ctx = test_ctx(&dir, provider.clone());
        // bypassPermissions is allow-all; use Default so the embedded delete hits the gate.
        ctx.permissions = Arc::new(crate::permissions::PermissionChecker::with_risk_gate(
            crate::permissions::PermissionMode::Default,
            &crate::permissions::PermissionSettings::default(),
            Some(crate::tools::risk::RiskGateSettings::default()),
        ));
        let code = run_print(ctx, "/delfile".into()).await;
        assert_eq!(code, ExitCode::SUCCESS);
        let text = last_user_text(&provider);
        assert!(text.contains("shell command blocked"), "{text}");
        assert!(text.contains("non-interactive"), "CLI must explain why confirmation was denied: {text}");
        assert!(target.exists(), "denied embedded delete must not run");
    }
}
