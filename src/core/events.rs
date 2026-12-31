//! Events emitted by the agent loop (design doc §8.3, simplified for Phase 1).

use serde_json::Value;

/// Token usage accumulated over one or more turns.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UsageTotals {
    pub input_tokens: i64,
    pub output_tokens: i64,
    pub cache_read_input_tokens: i64,
    pub cache_creation_input_tokens: i64,
}

impl UsageTotals {
    pub fn add(&mut self, other: UsageTotals) {
        self.input_tokens += other.input_tokens;
        self.output_tokens += other.output_tokens;
        self.cache_read_input_tokens += other.cache_read_input_tokens;
        self.cache_creation_input_tokens += other.cache_creation_input_tokens;
    }
}

/// Summary of one `tool_use` block requested by the model.
#[derive(Debug, Clone, PartialEq)]
pub struct ToolUseInfo {
    pub id: String,
    pub name: String,
    pub input: Value,
}

/// Summary of one completed assistant message (emitted once the stream has finished).
#[derive(Debug, Clone, PartialEq)]
pub struct AssistantTurn {
    pub turn: u32,
    /// Stop reason label as sent by the API (`end_turn`, `tool_use`, ...).
    pub stop_reason: String,
    /// Concatenated text of all text blocks in the message.
    pub text: String,
    /// Concatenated thinking text of all thinking blocks in the message (empty when the turn
    /// produced no thinking).
    pub thinking: String,
    pub tool_uses: Vec<ToolUseInfo>,
    pub usage: UsageTotals,
}

/// Emitted once when the agent loop finishes successfully.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TurnDone {
    /// Number of model turns consumed.
    pub turns: u32,
    /// Stop reason of the last model turn (e.g. `end_turn`).
    pub stop_reason: String,
    /// Usage summed over all turns.
    pub usage: UsageTotals,
}

/// Events produced by `run_agent_loop`.
#[derive(Debug, Clone, PartialEq)]
pub enum AgentEvent {
    /// A chunk of the model's thinking/reasoning, streamed in real time.
    ThinkingDelta { turn: u32, text: String },
    /// A chunk of assistant text, streamed in real time.
    TextDelta { turn: u32, text: String },
    /// An event produced inside a synchronous subagent run, forwarded to the parent stream and
    /// tagged with the parent `agent` tool_use id that spawned it.
    SubagentEvent {
        parent_tool_use_id: String,
        agent_name: String,
        agent_id: String,
        event: Box<AgentEvent>,
    },
    /// The model turn finished streaming; carries the complete message summary.
    AssistantMessage(AssistantTurn),
    /// The model requested a tool call and execution is about to start.
    ToolUseStart {
        turn: u32,
        id: String,
        name: String,
        input: Value,
    },
    /// A tool call finished. `summary` is a one-line activity description.
    ToolResult {
        turn: u32,
        id: String,
        name: String,
        summary: String,
        is_error: bool,
        duration_ms: u64,
        /// Text that was sent back to the model as the `tool_result` content.
        content: String,
    },
    /// A queued inbox message was drained into the main agent's history at the start of a
    /// round (emitted only for the main agent, `agent_depth == 0`).
    InboxMessage { text: String },
    /// The main agent updated its numbered task plan via the `update_plan` tool. The Web
    /// layer persists it to the session directory and publishes a `plan` session event for
    /// the console checklist next to the subagent list.
    PlanUpdate { plan: crate::plan::SessionPlan },
    /// The main agent updated its network/attack topology via the `update_topology` tool. The
    /// Web layer persists it to `<session_dir>/<session_id>.topology.json` and publishes a
    /// `topology` session event for the Path Map panel's "网络拓扑" view.
    TopologyUpdate { topology: crate::topology::SessionTopology },
    /// The LLM client is about to retry a failed request or switch to a fallback model
    /// (design doc §13.7). `phase` is `"retry"` or `"fallback"`.
    LlmRetry {
        attempt: u32,
        max_attempts: u32,
        delay_ms: u64,
        reason: String,
        model: String,
        phase: String,
    },
    /// A non-fatal model-anomaly guard fired (repeated identical tool calls, provider stop
    /// reason mismatch, malformed tool call, ...). Never fails the turn by itself.
    ModelAnomalyWarning {
        turn: u32,
        /// `repeated_tool_call` / `provider_finish_mismatch` / `malformed_tool_call` /
        /// `target_unavailable`
        category: String,
        /// `info` or `warning`
        severity: String,
        observed_count: u32,
        threshold: u32,
        tool_name: Option<String>,
        tool_call_id: Option<String>,
        /// Whether a `<system-reminder>` was attached to the next model request.
        warning_injected: bool,
        message: String,
    },
    /// The loop finished normally.
    TurnDone(TurnDone),
    /// The loop ended with an error (the event is always followed by the loop exiting).
    Error { turn: u32, message: String },
}
