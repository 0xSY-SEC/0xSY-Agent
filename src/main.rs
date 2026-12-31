//! 0xSY-Agent CLI entry point.
//!
//! `oxsy -p "<prompt>"`  headless one-shot run (streams assistant text to stdout)
//! `oxsy`                interactive REPL
//! `oxsy -c`             continue the most recent session for this working directory
//! `oxsy --resume <id>`  resume a specific persisted session
//! `oxsy web`            serve the web chat UI + HTTP/SSE API

use clap::{Parser, Subcommand};
use oxsy_agent::agents::AgentRegistry;
use oxsy_agent::cli::{print, repl};
use oxsy_agent::config::{Config, tool_output_dir};
use oxsy_agent::core::AgentContext;
use oxsy_agent::engagement::EngagementMode;
use oxsy_agent::mcp::{McpManager, apply_instructions, register_mcp_tools};
use oxsy_agent::providers::{
    LlmProvider, ProviderKind, build_llm_client_for_config, fetch_model_catalog,
    merge_catalog_model_limits, provider_kind_for_config,
};
use oxsy_agent::session;
use oxsy_agent::tools::{builtin_tools, prune_tool_outputs, ToolRegistry};
use oxsy_agent::web::{self, WebArgs};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

#[derive(Subcommand, Debug)]
enum Commands {
    /// Serve the web chat UI and its HTTP/SSE API.
    Web(WebArgs),
}

#[derive(Parser, Debug)]
#[command(
    name = "oxsy",
    version,
    about = "0xSY-Agent — a minimal Rust coding agent (Phase 1)"
)]
struct Cli {
    /// Optional subcommand (`web` starts the web UI server).
    #[command(subcommand)]
    command: Option<Commands>,

    /// Run a single prompt in headless (print) mode and exit. stdout carries only the
    /// assistant text; tool activity goes to stderr.
    #[arg(short = 'p', long = "print", value_name = "PROMPT")]
    prompt: Option<String>,

    /// Model id (overrides settings files and OXSY_MODEL).
    #[arg(long, value_name = "MODEL", global = true)]
    model: Option<String>,

    /// Working directory for the agent and its tools (default: current directory).
    #[arg(long, value_name = "DIR", global = true)]
    cwd: Option<PathBuf>,

    /// Maximum number of model turns per prompt (overrides settings files and OXSY_MAX_TURNS).
    #[arg(long, value_name = "N", global = true)]
    max_turns: Option<u32>,

    /// Continue the most recent session recorded for this working directory.
    #[arg(short = 'c', long = "continue")]
    continue_session: bool,

    /// Resume a specific persisted session by its session id.
    #[arg(long = "resume", value_name = "SESSION_ID")]
    resume: Option<String>,

    /// Run in coordinator mode: the root agent only plans and delegates to background worker
    /// agents (its tools are limited to agent, send_message, task_stop and task_output).
    #[arg(long = "coordinator", global = true)]
    coordinator: bool,

    /// Engagement workflow mode for new sessions: `red_team` (default: full exploitation and
    /// post-exploitation) or `src` (path-by-path security review with coverage tracking and
    /// no post-exploitation).
    #[arg(long = "engagement-mode", value_name = "MODE", global = true)]
    engagement_mode: Option<String>,
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    let cli_engagement_explicit = cli.engagement_mode.is_some();
    init_tracing();

    let cwd = match resolve_cwd(cli.cwd) {
        Ok(cwd) => cwd,
        Err(message) => {
            eprintln!("error: {message}");
            return ExitCode::FAILURE;
        }
    };

    let mut config = match Config::load(&cwd) {
        Ok(config) => config,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::FAILURE;
        }
    };
    if let Some(model) = cli.model {
        config.model = model;
    }
    if let Some(max_turns) = cli.max_turns {
        config.max_turns = max_turns;
    }
    if cli.coordinator {
        config.coordinator_mode = true;
    }
    if let Some(raw) = cli.engagement_mode.as_deref() {
        match raw.parse::<EngagementMode>() {
            Ok(mode) => config.engagement_mode = mode,
            Err(err) => {
                eprintln!("error: {err}");
                return ExitCode::FAILURE;
            }
        }
    }
    if config.model.trim().is_empty() {
        eprintln!("error: model must not be empty");
        return ExitCode::FAILURE;
    }
    if config.max_turns == 0 {
        eprintln!("error: max_turns must be at least 1");
        return ExitCode::FAILURE;
    }
    if config.max_tokens <= 0 {
        eprintln!("error: max_tokens must be at least 1");
        return ExitCode::FAILURE;
    }

    // Startup cleanup of old persisted tool outputs (0 disables; failures are ignored).
    let pruned = prune_tool_outputs(&tool_output_dir(), config.tool_output_keep_files);
    if pruned > 0 {
        tracing::debug!(
            removed = pruned,
            keep = config.tool_output_keep_files,
            "pruned old tool output files"
        );
    }

    // Resolve `--continue` / `--resume` before connecting MCP servers or the model so a bad
    // session id fails fast. `oxsy web` selects sessions through the HTTP API instead.
    let is_web = matches!(&cli.command, Some(Commands::Web(_)));
    let session_dir = config
        .session_dir
        .clone()
        .unwrap_or_else(session::default_session_dir);
    let restored = if is_web {
        None
    } else {
        match session::select_session(
            cli.continue_session,
            cli.resume.as_deref(),
            &session_dir,
            &cwd,
        ) {
            Ok(restored) => restored,
            Err(err) => {
                eprintln!("error: {err}");
                return ExitCode::FAILURE;
            }
        }
    };

    // CLI `--resume` / `-c`: a persisted session keeps its own engagement mode (matching Web's
    // per-session override). An explicit `--engagement-mode` flag still wins.
    if !is_web
        && !cli_engagement_explicit
        && let Some((session_id, _)) = restored.as_ref()
        && let Some(meta) = oxsy_agent::session_meta::load(&session_dir, session_id)
    {
        config.engagement_mode = meta.engagement_mode;
    }

    // CLI (non-web) startup: best-effort merge of the gateway model catalog's context-window
    // metadata into `config.model_limits` (settings overrides win) so autocompact resolves a
    // model-relative threshold for catalog models. `oxsy web` performs the same merge inside
    // `run_web`; the OpenAI-compatible provider has no gateway catalog here.
    if !is_web && provider_kind_for_config(&config) != ProviderKind::OpenAI {
        match fetch_model_catalog(&config).await {
            Ok(models) => merge_catalog_model_limits(&mut config.model_limits, &models),
            Err(err) => {
                tracing::warn!(%err, "failed to fetch the gateway model catalog; continuing with configured model limits");
            }
        }
    }
    // CLI: also synthesize limits for models named by agent definitions so subagent model
    // overrides resolve their own catalog window (BUG-49). Web does this in
    // `WebState::effective_model_limits_for`.
    if !is_web {
        merge_agent_definition_model_limits(&mut config);
    }

    let llm: Arc<dyn LlmProvider> = match build_llm_client_for_config(&config) {
        Ok(client) => client,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::FAILURE;
        }
    };

    let mut registry = ToolRegistry::new();
    for tool in builtin_tools() {
        registry.register(tool);
    }

    // Connect configured MCP servers (failed servers are reported on stderr and skipped),
    // register their tools plus `tool_search` / resource tools, and wrap the whole thing in
    // the agent context. Coordinator mode exposes none of these tools, so it skips MCP.
    let mcp = if config.coordinator_mode {
        Arc::new(McpManager::empty())
    } else {
        let mcp = Arc::new(McpManager::connect_all(&config).await);
        if !mcp.is_empty() {
            tracing::info!("{}", mcp.status_summary());
        }
        for (name, error) in mcp.failed_servers() {
            eprintln!("warning: MCP server `{name}` failed to connect: {error}");
        }
        register_mcp_tools(&mut registry, &mcp);
        oxsy_agent::mcp::slash::register_active_manager(Arc::clone(&mcp));
        mcp
    };

    // Coordinator mode keeps the full builtin registry: the root agent's request only
    // advertises `COORDINATOR_TOOL_NAMES` (see `agent_loop`), while spawned workers still
    // derive their execution tool pool (bash/browser/traffic_*/...) from this registry.

    // `oxsy web`: serve the chat UI and API; sessions are created/restored via HTTP.
    if let Some(Commands::Web(args)) = cli.command {
        return match web::run_web(config, args, llm, Arc::new(registry), mcp).await {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::FAILURE
            }
        };
    }

    let registry = Arc::new(registry);
    if !config.coordinator_mode {
        mcp.attach_tool_registry(&registry);
    }
    let mut ctx = AgentContext::from_config(&config, llm, registry);
    // Server-provided MCP instructions go into the dynamic part of the system prompt.
    if !config.coordinator_mode {
        apply_instructions(&mcp, &mut ctx.system_prompt);
    }

    // Restore a persisted session: keep the same session id (including `tool_ctx.session_id`
    // so tools and subagents stay scoped to it) so the resumed conversation continues to
    // append to the same transcript.
    if let Some((session_id, messages)) = restored {
        ctx = ctx.with_session_id(session_id);
        ctx.messages = messages;
        eprintln!("resumed session {} ({} messages)", ctx.session_id, ctx.messages.len());
    }

    // CLI sessions have no pre-created meta (unlike Web project sessions); persist one so a
    // session started with `--engagement-mode src` reopens with the same mode in Web/CLI.
    if !is_web && oxsy_agent::session_meta::load(&ctx.session_dir, &ctx.session_id).is_none()
    {
        let meta = oxsy_agent::session_meta::SessionMeta::fresh(
            &ctx.session_id,
            "新对话",
            ctx.cwd.to_string_lossy().into_owned(),
        )
        .with_engagement_mode(ctx.engagement_mode);
        if let Err(err) = oxsy_agent::session_meta::save(&ctx.session_dir, &meta) {
            tracing::warn!(session_id = %ctx.session_id, %err, "failed to persist CLI session meta");
        }
    }

    // Attach the CLI usage ledger (`<session_dir>/usage/usage.jsonl`) for both headless `-p`
    // and the REPL. Subagents inherit the store through the derived context.
    let usage_path = oxsy_agent::usage::usage_file_path(&ctx.session_dir);
    ctx.usage_store = Some(oxsy_agent::usage::UsageStore::open(usage_path));
    ctx.agent_type = Some("main".to_string());
    ctx.run_id = None;

    // Interactive permission approvals (P1-1): ask y/n/a on a TTY (stderr) and fail closed
    // (deny) when stdin is not interactive.
    ctx.prompter = Arc::new(
        oxsy_agent::cli::CliPrompter::from_stdin().with_log_context(oxsy_agent::logs::LogContext {
            project_id: ctx.tool_ctx.project_id.clone(),
            session_id: Some(ctx.session_id.clone()),
            task_id: ctx.task_id.clone(),
        }),
    );

    match cli.prompt {
        Some(prompt) => print::run_print(ctx, prompt).await,
        None => repl::run_repl(ctx).await,
    }
}

/// Resolve `--cwd` (or the current directory) to an existing absolute directory.
/// Merge synthesized ZCode catalog limits for models explicitly configured in agent
/// definitions into `config.model_limits` (existing settings/catalog entries win).
fn merge_agent_definition_model_limits(config: &mut Config) {
    let agents = AgentRegistry::new(&config.cwd);
    oxsy_agent::agents::registry::merge_agent_model_limits(&mut config.model_limits, &agents);
}

fn resolve_cwd(arg: Option<PathBuf>) -> Result<PathBuf, String> {
    let current = || {
        std::env::current_dir().map_err(|e| format!("cannot determine current directory: {e}"))
    };
    let path = match arg {
        Some(path) if path.is_absolute() => path,
        Some(path) => current()?.join(path),
        None => current()?,
    };
    if !path.is_dir() {
        return Err(format!("working directory does not exist or is not a directory: {}", path.display()));
    }
    Ok(path)
}

/// Logging goes to stderr only (`OXSY_LOG` or `RUST_LOG`, default `warn`), so stdout stays
/// reserved for assistant text.
fn init_tracing() {
    use tracing_subscriber::EnvFilter;
    let filter = EnvFilter::try_from_env("OXSY_LOG")
        .or_else(|_| EnvFilter::try_from_default_env())
        .unwrap_or_else(|_| EnvFilter::new("warn"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .with_target(false)
        .try_init();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_parses_continue_and_resume_flags() {
        let cli = Cli::try_parse_from(["oxsy", "-c", "-p", "hi"]).unwrap();
        assert!(cli.continue_session);
        assert_eq!(cli.resume, None);
        assert_eq!(cli.prompt.as_deref(), Some("hi"));
        assert_eq!(cli.cwd, None);

        let cli = Cli::try_parse_from(["oxsy", "--resume", "sess-123"]).unwrap();
        assert!(!cli.continue_session);
        assert_eq!(cli.resume.as_deref(), Some("sess-123"));

        let cli = Cli::try_parse_from(["oxsy", "--continue", "--cwd", "/tmp/x"]).unwrap();
        assert!(cli.continue_session);
        assert_eq!(cli.cwd.as_deref(), Some(std::path::Path::new("/tmp/x")));

        // Both flags parse here; the conflict is reported by `session::select_session`
        // (covered in the session tests) and turned into an error exit in `main`.
        let cli = Cli::try_parse_from(["oxsy", "-c", "--resume", "abc"]).unwrap();
        assert!(cli.continue_session);
        assert_eq!(cli.resume.as_deref(), Some("abc"));
        assert!(!cli.coordinator);
    }

    #[test]
    fn cli_parses_coordinator_flag() {
        let cli = Cli::try_parse_from(["oxsy", "--coordinator", "-p", "hi"]).unwrap();
        assert!(cli.coordinator);
        assert_eq!(cli.prompt.as_deref(), Some("hi"));
        let plain = Cli::try_parse_from(["oxsy", "-p", "hi"]).unwrap();
        assert!(!plain.coordinator);
    }

    #[test]
    fn cli_parses_engagement_mode_flag() {
        let cli = Cli::try_parse_from(["oxsy", "--engagement-mode", "src", "-p", "hi"]).unwrap();
        assert_eq!(cli.engagement_mode.as_deref(), Some("src"));
        assert_eq!(cli.prompt.as_deref(), Some("hi"));
        let cli = Cli::try_parse_from(["oxsy", "web", "--engagement-mode", "red_team"]).unwrap();
        assert_eq!(cli.engagement_mode.as_deref(), Some("red_team"));
        let plain = Cli::try_parse_from(["oxsy", "-p", "hi"]).unwrap();
        assert_eq!(plain.engagement_mode, None);
    }

    #[test]
    fn cli_parses_web_subcommand_and_global_flags() {
        let cli = Cli::try_parse_from(["oxsy", "web", "--port", "9000"]).unwrap();
        assert!(cli.command.is_some());
        match cli.command {
            Some(Commands::Web(args)) => {
                assert_eq!(args.port, 9000);
                assert_eq!(args.host, "127.0.0.1");
                assert_eq!(args.static_dir, None);
            }
            other => panic!("expected web subcommand, got {other:?}"),
        }

        // Global flags may appear before the subcommand.
        let cli = Cli::try_parse_from(["oxsy", "--cwd", "/tmp/x", "web"]).unwrap();
        assert_eq!(cli.cwd.as_deref(), Some(std::path::Path::new("/tmp/x")));
        match cli.command {
            Some(Commands::Web(args)) => {
                assert_eq!(args.port, 8080);
                assert_eq!(args.host, "127.0.0.1");
            }
            other => panic!("expected web subcommand, got {other:?}"),
        }

        // Global flags may also appear after the subcommand.
        let cli = Cli::try_parse_from([
            "oxsy",
            "web",
            "--cwd",
            "/tmp/y",
            "--port",
            "9100",
            "--static-dir",
            "/tmp/dist",
            "--model",
            "m1",
            "--max-turns",
            "3",
            "--coordinator",
        ])
        .unwrap();
        assert_eq!(cli.cwd.as_deref(), Some(std::path::Path::new("/tmp/y")));
        assert_eq!(cli.model.as_deref(), Some("m1"));
        assert_eq!(cli.max_turns, Some(3));
        assert!(cli.coordinator);
        match cli.command {
            Some(Commands::Web(args)) => {
                assert_eq!(args.port, 9100);
                assert_eq!(args.static_dir.as_deref(), Some(std::path::Path::new("/tmp/dist")));
            }
            other => panic!("expected web subcommand, got {other:?}"),
        }

        // Plain print / repl invocations still parse with no subcommand.
        let cli = Cli::try_parse_from(["oxsy", "-p", "hi"]).unwrap();
        assert!(cli.command.is_none());
    }

    #[test]
    fn cli_parses_web_require_token_flag() {
        let cli = Cli::try_parse_from(["oxsy", "web", "--require-token"]).unwrap();
        match cli.command {
            Some(Commands::Web(args)) => {
                assert!(args.require_token);
                assert_eq!(args.host, "127.0.0.1");
                assert_eq!(args.port, 8080);
            }
            other => panic!("expected web subcommand, got {other:?}"),
        }
        // Global flags before the subcommand still work alongside --require-token.
        let cli = Cli::try_parse_from([
            "oxsy",
            "--cwd",
            "/tmp/x",
            "web",
            "--port",
            "9001",
            "--require-token",
        ])
        .unwrap();
        match cli.command {
            Some(Commands::Web(args)) => {
                assert!(args.require_token);
                assert_eq!(args.port, 9001);
            }
            other => panic!("expected web subcommand, got {other:?}"),
        }
        let cli = Cli::try_parse_from(["oxsy", "web"]).unwrap();
        match cli.command {
            Some(Commands::Web(args)) => assert!(!args.require_token),
            other => panic!("expected web subcommand, got {other:?}"),
        }
    }

    #[test]
    fn cli_config_merges_agent_definition_model_limits() {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("oxsy-main-agent-limits-{}-{stamp}", std::process::id()));
        let agents_dir = dir.join(".0xsy").join("agents");
        std::fs::create_dir_all(&agents_dir).unwrap();
        std::fs::write(
            agents_dir.join("zcode.md"),
            "---\nname: zcode-worker\ndescription: test\nmodel: glm-5.1\ntools: read\n---\nPrompt.\n",
        )
        .unwrap();
        let expected = oxsy_agent::providers::lookup_zcode_model_limits("glm-5.1").unwrap();

        let mut override_cfg = Config { cwd: dir.clone(), ..Config::default() };
        override_cfg.model_limits.insert(
            "glm-5.1".into(),
            oxsy_agent::config::ModelLimits { context_window: 99_999, max_output_tokens: None },
        );
        merge_agent_definition_model_limits(&mut override_cfg);
        assert_eq!(
            override_cfg.model_limits.get("glm-5.1").map(|limits| limits.context_window),
            Some(99_999),
            "existing settings overrides must not be overwritten"
        );

        let mut cfg = Config { cwd: dir.clone(), ..Config::default() };
        merge_agent_definition_model_limits(&mut cfg);
        assert_eq!(
            cfg.model_limits.get("glm-5.1").map(|limits| limits.context_window),
            expected.context_window
        );
        assert_eq!(
            cfg.model_limits.get("glm-5.1").and_then(|limits| limits.max_output_tokens),
            expected.max_output_tokens
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
