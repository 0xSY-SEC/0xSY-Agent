//! Interactive REPL: read a line, run one agent round, stream the reply, repeat.
//!
//! Conversation history is kept across lines, so follow-up prompts see earlier turns and
//! tool calls.

use crate::cli::EventPrinter;
use crate::core::{AgentContext, AgentEvent, run_agent_loop};
use crate::skills::expand_slash_command;
use std::io::{IsTerminal, Write};
use std::process::ExitCode;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::sync::mpsc;

/// Run the interactive loop until EOF or `/exit` / `/quit`.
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

    let mut lines = BufReader::new(tokio::io::stdin()).lines();
    loop {
        if interactive {
            print!("oxsy> ");
            let _ = std::io::stdout().flush();
        }
        let line = match lines.next_line().await {
            Ok(Some(line)) => line,
            Ok(None) => break,
            Err(err) => {
                eprintln!("error reading input: {err}");
                return ExitCode::FAILURE;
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
        // automation only after a successful interactive turn.
        let result = run_agent_loop(&mut ctx, tx).await;
        let ok = result.is_ok();
        let _ = consumer.await;
        if ok {
            crate::memory_auto::schedule_from_context(&ctx, memory_turn_start);
        }
    }

    ExitCode::SUCCESS
}
