//! 0xSY-Agent library crate.
//!
//! Modules mirror design doc §8.2:
//! - [`config`]: settings files + environment variables
//! - [`providers`]: LLM client over the official `anthropic` SDK (streaming, prompt cache)
//! - [`core`]: agent context, events, and the agent loop
//! - [`prompts`]: segmented system prompt (static + dynamic sections)
//! - [`context`]: context engineering — user/system context, attachments, compaction
//! - [`permissions`]: permission modes, rules, and the permission checker
//! - [`hooks`]: PreToolUse / PostToolUse / PostToolUseFailure shell hooks
//! - [`tools`]: tool contract, registry, execution pipeline, orchestrator, built-in tools
//! - [`agents`]: subagent definitions, registry, and the synchronous + asynchronous subagent runtime
//! - [`skills`]: skill definitions, registry, and prompt expansion
//! - [`tasks`]: background task registry, notifications (`<task-notification>`), inbox
//! - [`mcp`]: MCP client, tool adapter, connection manager (stdio JSON-RPC)
//! - [`session`]: main-session persistence, `--continue` / `--resume`, session memory file
//! - [`projects`]: project container metadata (`<session_dir>/projects.json`) and migration
//! - [`cli`]: headless print mode and interactive REPL
//! - [`web`]: web chat UI backend — static files + HTTP/SSE API over the agent loop
//! - [`browser`]: native browser sidecar client/manager (P2, JSON Lines stdio to `oxsy_browser`)
//! - [`traffic`]: in-memory HTTP traffic ring buffer + broadcast stream for the traffic panel (P3)
//! - [`vulns`]: persistent vulnerability/finding annotations over captured traffic + live stream

pub mod agents;
pub mod assets;
pub mod attachments;
pub mod blackboard;
pub mod browser;
pub mod cli;
pub mod config;
pub mod context;
pub mod core;
pub mod coverage;
pub mod engagement;
pub mod fetch;
pub mod hooks;
pub mod jsintel;
pub mod logs;
pub mod mcp;
pub mod memory;
pub mod memory_auto;
pub mod permissions;
pub mod plan;
pub mod project_env;
pub mod projects;
pub mod prompts;
pub mod providers;
pub mod scope;
pub mod search;
pub mod session;
pub mod session_meta;
pub mod sitemap;
pub mod skills;
pub mod tasks;
pub mod tools;
pub mod topology;
pub mod traffic;
pub mod usage;
pub mod vulns;
pub mod web;
