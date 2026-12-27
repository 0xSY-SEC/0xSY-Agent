//! Interactive REPL: read a line, run one agent round, stream the reply, repeat.
//!
//! Conversation history is kept across lines, so follow-up prompts see earlier turns and
//! tool calls.

use crate::cli::{CtrlCWatcher, EventPrinter, ensure_cancel_flag};
use crate::core::{AgentContext, AgentEvent, run_agent_loop};
use crate::skills::expand_slash_command;
use std::io::{IsTerminal, Write};
use std::process::ExitCode;
use std::sync::atomic::Ordering;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::sync::mpsc;

/// Run the interactive loop until EOF or `/exit` / `/quit`.
///
/// Ctrl-C is handled cooperatively: while a turn is running it sets the context's cancel
/// flag so the current model stream / bash process group stops and the REPL returns to the
/// prompt with the conversation state intact; at the prompt it just clears the line and
/// re-prompts (Ctrl-D or `/exit` quits).
pub async fn run_repl(mut ctx: AgentContext) -> ExitCode {
    let interactive = std::io::stdin().is_terminal();
    eprintln!(
        "0xSY-Agent {} | model: {} | cwd: {} | session: {}",
        env!("CARGO_PKG_VERSION"),
        ctx.model,
        ctx.cwd.display(),
        ctx.session_id
    );
    eprintln!("Type a prompt and press Enter. /exit or Ctrl-D quits.");

    let cancel = ensure_cancel_flag(&mut ctx);
    let mut ctrl_c = CtrlCWatcher::new();
    let mut ctrl_open = true;
    let mut lines = BufReader::new(tokio::io::stdin()).lines();
    loop {
        cancel.store(false, Ordering::SeqCst);
        if interactive {
            print!("oxsy> ");
            let _ = std::io::stdout().flush();
        }
        let line = tokio::select! {
            biased;
            line = lines.next_line() => match line {
                Ok(Some(line)) => line,
                Ok(None) => break,
                Err(err) => {
                    eprintln!("error reading input: {err}");
                    return ExitCode::FAILURE;
                }
            },
            signal = ctrl_c.recv(), if ctrl_open => {
                if signal {
                    eprintln!();
                } else {
                    ctrl_open = false;
                }
                continue;
            }
        };
        let prompt = line.trim();
        if prompt.is_empty() {
            continue;
        }
        if matches!(prompt, "/exit" | "/quit") {
            break;
        }

        // A `/name args` line that names a user-invocable skill expands to its prompt
        // (arguments + embedded `!` commands); anything else is sent as typed.
        let message = expand_slash_command(&ctx.skills, &ctx.cwd, prompt)
            .await
            .unwrap_or_else(|| prompt.to_string());

        // Begin the new turn safely: this repairs any dangling `tool_use` left by a failed
        // round and merges the prompt into a trailing user message instead of dropping it.
        ctx.begin_user_turn(message);
        // Use the message that now carries this turn's prompt: if the prompt was merged into
        // an existing trailing user message, `messages.len()` did not grow.
        let memory_turn_start = ctx.messages.len().saturating_sub(1);

        let (tx, mut rx) = mpsc::unbounded_channel();
        let consumer = tokio::spawn(async move {
            let mut printer = EventPrinter::new();
            let mut failed = false;
            let mut finished = false;
            while let Some(event) = rx.recv().await {
                match &event {
                    AgentEvent::Error { .. } => failed = true,
                    AgentEvent::TurnDone(_) => finished = true,
                    _ => {}
                }
                printer.handle(event);
            }
            printer.finish();
            finished && !failed
        });

        // The loop reports errors through `AgentEvent::Error`; schedule background memory
        // automation only after a successful interactive turn. Ctrl-C during the turn sets
        // the cooperative cancel flag and waits for the loop to unwind gracefully.
        cancel.store(false, Ordering::SeqCst);
        let result = {
            let loop_fut = run_agent_loop(&mut ctx, tx);
            tokio::pin!(loop_fut);
            loop {
                tokio::select! {
                    biased;
                    result = &mut loop_fut => break result,
                    signal = ctrl_c.recv(), if ctrl_open => {
                        if signal {
                            if !cancel.load(Ordering::SeqCst) {
                                cancel.store(true, Ordering::SeqCst);
                                eprintln!("\n^C cancelling current turn...");
                            }
                        } else {
                            ctrl_open = false;
                        }
                    }
                }
            }
        };
        let ok = result.is_ok();
        let _ = consumer.await;
        cancel.store(false, Ordering::SeqCst);
        if ok {
            crate::memory_auto::schedule_from_context(&ctx, memory_turn_start);
        }
    }

    ExitCode::SUCCESS
}
