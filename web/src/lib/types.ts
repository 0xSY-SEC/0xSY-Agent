// Shared types for the 0xSY Agent Web UI. Mirrors the `oxsy web` backend contract.

import type { ProjectEnvState } from "./projects";
import type { SessionTopology } from "./topology";

// ---------------------------------------------------------------------------
// Backend metadata & sessions
// ---------------------------------------------------------------------------

export interface ToolInfo {
  name: string;
  description: string;
}

export interface ModelInfo {
  id: string;
  display_name: string;
  reasoning_levels: string[];
  /** Source channel slug from the gateway model routing prefix (e.g. `deepseek`, `minimax-cn`). */
  provider?: string;
  /** Context window size in tokens, when advertised by the backend model catalog. */
  context_window?: number;
  /** Max output tokens, when advertised by the backend model catalog / model limits table. */
  max_output_tokens?: number;
}

/** Per-model context window / max output override persisted in `settings.json` (`model_limits`). */
export interface ModelLimitOverride {
  context_window: number;
  max_output_tokens?: number | null;
}

/** Response of `GET /api/model-limits?model=<id>`. */
export interface ModelLimitsInfo {
  model: string;
  context_window: number | null;
  max_output_tokens: number | null;
  auto_compact_threshold: number;
  /** Where the values came from: `settings` | `catalog` | `zcode` | `fallback`. */
  source: string;
}

/** Session engagement mode: full red-team workflow vs per-path SRC security review. */
export type EngagementMode = "red_team" | "src";

export interface Meta {
  name: string;
  version: string;
  cwd: string;
  model: string;
  permission_mode: string;
  /** Dangerous-operation gate snapshot (`GET /api/meta`; defaults to enabled on older backends). */
  risk_gate?: { enabled: boolean; level?: string; exempt_paths?: string[] };
  coordinator_mode?: boolean;
  /** Global default engagement mode (`GET /api/meta`; absent on older backends). */
  engagement_mode?: string;
  engagement_modes?: string[];
  tools?: ToolInfo[];
  skills?: ToolInfo[];
  agents?: ToolInfo[];
  /** Normalized: always present (defaults to "none" when the backend omits it). */
  reasoning_effort: string;
  /** Normalized: always includes the configured `model` when non-empty. */
  models: ModelInfo[];
}

// ---------------------------------------------------------------------------
// Projects (GET /api/projects)
// ---------------------------------------------------------------------------

/**
 * Project authorization scope (mirrors the backend `ScopePolicy` JSON contract).
 * Empty `domains` + `cidrs` means hard scope enforcement is disabled (unrestricted).
 */
export interface ScopePolicy {
  /** Authorized domains or origins, e.g. `example.com`, `*.example.com`, `http://127.0.0.1:8787`. */
  domains: string[];
  /** Excluded domains (higher priority than `domains`), e.g. third-party CDNs. */
  exclude_domains: string[];
  /** Single IP entries (field name centrally defined as `SCOPE_IPS_FIELD` in `lib/projects.ts`). */
  ips: string[];
  /** Authorized IPs / CIDRs, e.g. `192.168.111.0/24`, `10.0.0.5`, `::1/128`. */
  cidrs: string[];
  /** Allowed ports (empty = unrestricted). */
  ports: number[];
  /** Whether requests to bare IP literals not explicitly listed are allowed (default false). */
  allow_ip_direct: boolean;
}

/** Alias matching the design doc's name for {@link ScopePolicy}. */
export type ProjectScope = ScopePolicy;

export interface ProjectSummary {
  id: string;
  name: string;
  description: string;
  /** UI color token (e.g. `blue`) or CSS hex color; null/absent falls back to the default color. */
  color: string | null;
  /** Default working directory for new sessions created in this project. */
  cwd: string;
  /** Authorization scope policy; null when unconfigured (older backends omit it). */
  scope?: ScopePolicy | null;
  is_default: boolean;
  created_at_ms: number;
  updated_at_ms: number;
  session_count: number;
  vuln_count: number;
  traffic_count: number;
  /** Project container environment state (optional on older backends / legacy data). */
  env?: ProjectEnvState | null;
}

export interface ProjectInput {
  name: string;
  description?: string;
  color?: string;
  cwd?: string;
  /** Authorization scope policy; null / empty means unrestricted. */
  scope?: ScopePolicy | null;
  /** Whether the new project should get an independent container environment. */
  env_enabled?: boolean;
}

export interface UpdateProjectInput {
  name?: string;
  description?: string;
  /** String sets the color; `null` explicitly clears it (leave undefined to keep unchanged). */
  color?: string | null;
  cwd?: string;
  /**
   * `null` explicitly clears the scope (unrestricted); leave undefined to keep unchanged;
   * a policy object replaces it.
   */
  scope?: ScopePolicy | null;
}

/** Response of `POST /api/projects/{id}/sessions` (session meta created before the first message). */
export interface CreatedProjectSession {
  id: string;
  title: string;
  project_id: string;
  cwd: string;
  engagement_mode?: string;
  /** True when the created session's main agent runs in 「指挥」 commander mode. */
  commander?: boolean;
  /** Optional session-level scope override (backend `SessionMeta.scope`). */
  scope?: ScopePolicy | null;
}

export interface SessionSummary {
  id: string;
  title: string;
  /** Unix timestamp in seconds. */
  updated_at: number;
  message_count: number;
  custom_title?: boolean;
  project_id?: string | null;
  project_name?: string | null;
  engagement_mode?: string;
  /** True when this session's main agent runs in 「指挥」 commander mode. */
  commander?: boolean;
  /** True while this session has an in-flight backend run. */
  running?: boolean;
  /** True when the persisted transcript ends in an interrupted state (not running). */
  interrupted?: boolean;
  /** Backend-derived status: running | interrupted | idle. */
  status?: "running" | "interrupted" | "idle";
  /** Optional session-level scope override. */
  scope?: ScopePolicy | null;
}

/** A raw Anthropic MessageParam content block (we keep it open-ended on purpose). */
export interface RawContentBlock {
  type: string;
  [key: string]: unknown;
}

export type RawMessageContent = string | RawContentBlock[] | null;

export interface RawMessage {
  role: string;
  content: RawMessageContent;
}

export interface SessionDetail {
  id: string;
  title: string;
  updated_at: number;
  messages: RawMessage[];
  context_tokens?: number | null;
  compact_threshold?: number;
  interrupted?: boolean;
  interrupted_reason?: string | null;
  project_id?: string | null;
  project_name?: string | null;
  engagement_mode?: string;
  /** Optional session-level scope override; falls back to the project scope when absent. */
  scope?: ScopePolicy | null;
  cwd?: string | null;
  /** True while the session has an in-flight run (backend `GET /api/sessions/{id}`). */
  running?: boolean;
  /** True when the session has a queued message waiting for the next turn. */
  has_pending?: boolean;
  /** True when the persisted transcript had unreadable/corrupt lines that were skipped. */
  corrupt?: boolean;
  /** Alias of `corrupt` returned by newer backends. */
  transcript_corrupt?: boolean;
  /** User-facing warning attached to the session snapshot (e.g. partial transcript corruption). */
  warning?: string | null;
  /** Main agent's numbered task plan (`GET /api/sessions/{id}`; absent/null when none). */
  plan?: SessionPlan | null;
  /** Session-level structured output JSON Schema (`GET /api/sessions/{id}` `output_schema`). */
  output_schema?: Record<string, unknown> | boolean | null;
  /** Still-pending interactive permission approvals (`GET /api/sessions/{id}` `pending_approvals`). */
  pending_approvals?: PendingApprovalInfo[];
  /** Persisted SRC reviewer（审查者）interruption reports. */
  reviewer_reports?: ReviewerReport[];
  /** Persisted network topology snapshot carried by `GET /api/sessions/{id}` (no extra request needed). */
  topology?: SessionTopology | null;
  /** True when this session's main agent runs in 「指挥」 commander mode. */
  commander?: boolean;
}

/** One still-pending interactive permission request returned by the session snapshot / approvals API. */
export interface PendingApprovalInfo {
  request_id: string;
  session_id?: string;
  tool_name?: string;
  reason?: string;
  summary?: string;
  /** Epoch milliseconds after which the backend auto-denies the request. */
  expires_at_ms?: number;
}

/** Status of one numbered plan step (main agent `update_plan` tool). */
export type PlanItemStatus = "pending" | "in_progress" | "completed";

/** One numbered step of the main agent's session plan. */
export interface PlanItem {
  step: string;
  status: PlanItemStatus;
  /** Optional short progress / result note. */
  note?: string | null;
}

/** Main agent's full ordered task plan for one session. */
export interface SessionPlan {
  items: PlanItem[];
  updated_at_ms?: number;
}

export interface Usage {
  input_tokens?: number;
  output_tokens?: number;
  cache_read_input_tokens?: number;
  cache_creation_input_tokens?: number;
}

// ---------------------------------------------------------------------------
// Background subagent tasks & persisted agent transcripts
// (GET /api/sessions/{id}/tasks, GET /api/agents/{agent_id}/transcript)
// ---------------------------------------------------------------------------

export type AgentTaskStatus = "pending" | "running" | "completed" | "failed" | "killed" | "unknown";

export interface AgentTask {
  id: string;
  kind: string;
  status: AgentTaskStatus;
  description: string;
  agent_type: string;
  model?: string;
  /** Unix epoch milliseconds. */
  started_at?: number;
  /** Unix epoch milliseconds, or null while running. */
  ended_at?: number | null;
  duration_ms?: number;
  turns?: number;
  input_tokens?: number;
  output_tokens?: number;
  error?: string | null;
}

export interface AgentTranscript {
  id: string;
  meta: Record<string, unknown> | null;
  messages: RawMessage[];
}

/** Parsed `<task-notification>` block injected into the main transcript when a background task ends. */
export interface TaskNotification {
  taskId: string;
  status: string;
  summary?: string;
  result?: string;
  durationMs?: number;
  turns?: number;
  inputTokens?: number;
  outputTokens?: number;
}

// ---------------------------------------------------------------------------
// SSE events (`GET /api/sessions/{id}/events` → long-lived text/event-stream)
// Every event on the session stream carries a monotonic `seq`; run events also
// carry the server-side `run_id`.
// ---------------------------------------------------------------------------

export interface ToolUsePayload {
  id: string;
  name: string;
  input?: Record<string, unknown>;
}

export interface TextDeltaEvent {
  type: "text_delta";
  seq?: number;
  run_id?: string;
  turn?: number;
  text?: string;
}

export interface ThinkingDeltaEvent {
  type: "thinking_delta";
  seq?: number;
  run_id?: string;
  turn?: number;
  text?: string;
}

export interface AssistantMessageEvent {
  type: "assistant_message";
  seq?: number;
  run_id?: string;
  turn?: number;
  stop_reason?: string;
  text?: string;
  thinking?: string;
  tool_uses?: ToolUsePayload[];
  usage?: Usage;
}

export interface ToolUseStartEvent {
  type: "tool_use_start";
  seq?: number;
  run_id?: string;
  turn?: number;
  id?: string;
  name?: string;
  input?: Record<string, unknown>;
}

export interface ToolResultEvent {
  type: "tool_result";
  seq?: number;
  run_id?: string;
  turn?: number;
  id?: string;
  name?: string;
  summary?: string;
  is_error?: boolean;
  duration_ms?: number;
  content?: string;
}

export interface TurnDoneEvent {
  type: "turn_done";
  seq?: number;
  run_id?: string;
  turns?: number;
  stop_reason?: string;
  usage?: Usage;
}

export interface ErrorEvent {
  type: "error";
  seq?: number;
  run_id?: string;
  turn?: number;
  message?: string;
  cancelled?: boolean;
}

/** SSE event published by the automated SRC reviewer（审查者）when it interrupts a session. */
export interface ReviewerReportEvent {
  type: "reviewer_report";
  seq?: number;
  run_id?: string;
  session_id?: string;
  report_id?: string;
  reviewer?: string;
  category?: string;
  rule?: string;
  tool_name?: string;
  detail?: string;
  action?: string;
  created_at_ms?: number;
}

/** SSE event published when the SRC reviewer judges a hard block as a false positive. */
export interface ReviewerVerdictEvent {
  type: "reviewer_verdict";
  seq?: number;
  run_id?: string;
  session_id?: string;
  reviewer?: string;
  verdict?: string;
  category?: string;
  rule?: string;
  tool_name?: string;
  detail?: string;
  created_at_ms?: number;
}

/** Persisted SRC reviewer report (returned by `GET /api/sessions/{id}`). */
export interface ReviewerReport {
  id: string;
  session_id: string;
  run_id?: string;
  reviewer?: string;
  category?: string;
  rule?: string;
  tool_name?: string;
  detail?: string;
  action?: string;
  created_at_ms?: number;
}

export interface DoneEvent {
  type: "done";
  seq?: number;
  run_id?: string;
  session_id?: string;
  ok?: boolean;
  cancelled?: boolean;
  context_tokens?: number | null;
  compact_threshold?: number;
  /** Total model rounds consumed by the finished run. */
  turns?: number | null;
  /** Cumulative token usage across all model calls of the run. */
  usage?: Usage | null;
  /** Wall-clock duration of the finished run in milliseconds. */
  duration_ms?: number | null;
}

/** Auto-generated session title pushed by the backend after summarization. */
export interface SessionMetaEvent {
  type: "session_meta";
  seq?: number;
  session_id?: string;
  title?: string;
}

export type RunTrigger = "user" | "interrupt" | "continuation" | "auto_continue";

/** A run began (user send, interrupt message, queued-inbox continuation, or auto-continuation). */
export interface RunStartEvent {
  type: "run_start";
  seq?: number;
  run_id?: string;
  trigger?: RunTrigger | string;
  client_id?: string;
  /** Safe renderable image URLs/data URIs for user `image` blocks (BUG-67 backend parity). */
  images?: string[];
}

/** A queued message was delivered into the conversation (next to the model's following output). */
export interface UserMessageEvent {
  type: "user_message";
  seq?: number;
  run_id?: string;
  text?: string;
  source?: string;
  client_id?: string;
  /** Safe renderable image URLs/data URIs for user `image` blocks (BUG-67). */
  images?: string[];
}

/** Full snapshot of the session's background tasks; published whenever task state changes. */
export interface TasksEvent {
  type: "tasks";
  seq?: number;
  tasks?: unknown[];
}

/** Main agent's numbered task plan snapshot; replaces the previous plan (empty items clears). */
export interface PlanEvent {
  type: "plan";
  seq?: number;
  run_id?: string;
  items?: PlanItem[];
  updated_at_ms?: number;
}

/** Lightweight non-blocking LLM retry / fallback-model notice (not a timeline error bubble). */
export interface LlmRetryEvent {
  type: "llm_retry";
  seq?: number;
  run_id?: string;
  attempt?: number;
  max_attempts?: number;
  delay_ms?: number;
  reason?: string;
  model?: string;
  phase?: "retry" | "fallback" | string;
}

/** Canonical resolution decisions accepted by `POST /api/sessions/{id}/permission`. */
export type PermissionDecision = "allow" | "allow_session" | "deny";

/** Decisions published in `permission_resolved` (user decisions plus timeout / cancellation). */
export type PermissionResolvedDecision = PermissionDecision | "timeout" | "cancelled";

/**
 * A tool call waiting for interactive approval (session-level SSE event, no `run_id`).
 * Published by the backend when a permission check returns `Ask` in a non-bypass mode.
 */
export interface PermissionRequestEvent {
  type: "permission_request";
  seq?: number;
  session_id?: string;
  request_id?: string;
  tool_name?: string;
  reason?: string;
  /** Compact (possibly truncated) JSON summary of the tool input. */
  summary?: string;
  /** Epoch milliseconds after which the backend auto-denies the request. */
  expires_at_ms?: number;
}

/** A pending `permission_request` was resolved (allowed / denied / timed out / cancelled). */
export interface PermissionResolvedEvent {
  type: "permission_resolved";
  seq?: number;
  session_id?: string;
  request_id?: string;
  tool_name?: string;
  decision?: PermissionResolvedDecision | string;
}

/** Non-fatal model-anomaly guard warning (repeated tool call, finish-reason mismatch, ...). */
export interface ModelAnomalyWarningEvent {
  type: "model_anomaly_warning";
  seq?: number;
  run_id?: string;
  turn?: number;
  category?: string;
  severity?: string;
  observed_count?: number;
  threshold?: number;
  tool_name?: string | null;
  tool_call_id?: string | null;
  warning_injected?: boolean;
  message?: string;
}

/** Events forwarded from a synchronous subagent run; same shapes as top-level events, own `turn`. */
export type SubagentInnerEvent =
  | TextDeltaEvent
  | ThinkingDeltaEvent
  | ToolUseStartEvent
  | ToolResultEvent
  | AssistantMessageEvent
  | TurnDoneEvent
  | ErrorEvent
  | DoneEvent;

export interface SubagentEvent {
  type: "subagent_event";
  seq?: number;
  run_id?: string;
  parent_tool_use_id?: string;
  agent_name?: string;
  agent_id?: string;
  event?: SubagentInnerEvent;
}

/** Full network topology snapshot pushed by `update_topology` (also forwarded from subagents). */
export interface TopologySseEvent {
  type: "topology";
  seq?: number;
  run_id?: string;
  title?: string | null;
  nodes?: unknown[];
  edges?: unknown[];
  updated_at_ms?: number;
}

export type SseEvent =
  | TopologySseEvent
  | TextDeltaEvent
  | ThinkingDeltaEvent
  | AssistantMessageEvent
  | ToolUseStartEvent
  | ToolResultEvent
  | TurnDoneEvent
  | SubagentEvent
  | ErrorEvent
  | ReviewerReportEvent
  | ReviewerVerdictEvent
  | DoneEvent
  | RunStartEvent
  | UserMessageEvent
  | TasksEvent
  | PlanEvent
  | LlmRetryEvent
  | ModelAnomalyWarningEvent
  | SessionMetaEvent
  | PermissionRequestEvent
  | PermissionResolvedEvent;

// ---------------------------------------------------------------------------
// UI timeline
// ---------------------------------------------------------------------------

export type ToolStatus = "running" | "done" | "error";

export type UserItemStatus = "sending" | "queued" | "delivered" | "failed";

export interface UserItem {
  kind: "user";
  id: string;
  text: string;
  /** Client-generated id sent with POST /messages and echoed by run_start / user_message. */
  clientId?: string;
  /** Delivery badge for optimistic (live-sent) bubbles; absent for history items. */
  status?: UserItemStatus;
  /** True for the "立即打断并发送" variant (排队中（打断） while pending). */
  queuedInterrupt?: boolean;
  /** True when the message was delivered through the inbox queue (badge 已送达). */
  queuedDelivery?: boolean;
  /** Safe renderable image URLs/data URIs from user `image` blocks (never base64 text in `text`). */
  images?: string[];
  /** Index into `GET /api/sessions/{id}` `messages` that produced this item (history items only). */
  sourceMessageIndex?: number;
}

export interface AssistantTextItem {
  kind: "assistant_text";
  id: string;
  text: string;
  turn?: number;
  /** Local run generation that produced this item (prevents cross-run merging). */
  runId?: number;
  /** Index into `GET /api/sessions/{id}` `messages` that produced this item (history items only). */
  sourceMessageIndex?: number;
}

export interface ThinkingItem {
  kind: "thinking";
  id: string;
  text: string;
  /** True while thinking deltas are actively streaming (drives auto-expand + live indicator). */
  streaming?: boolean;
  /** True when produced by the live SSE stream. */
  live?: boolean;
  /** Model loop turn (restarts at 1 for every user run). */
  turn?: number;
  /** Local run generation — bumped on every `run_start`; scopes live-thinking lookups to the current run. */
  runId?: number;
  /** Index into `GET /api/sessions/{id}` `messages` that produced this item (history items only). */
  sourceMessageIndex?: number;
}

/** A child thinking block inside a subagent's own chronological timeline. */
export interface SubagentChildThinking {
  kind: "thinking";
  id: string;
  text: string;
  turn?: number;
  streaming?: boolean;
}

/** A child assistant text block inside a subagent's own chronological timeline. */
export interface SubagentChildText {
  kind: "text";
  id: string;
  text: string;
  turn?: number;
}

/** One ordered entry in a subagent's conversation (tool items reuse {@link ToolItem}). */
export type SubagentChildItem = SubagentChildThinking | SubagentChildText | ToolItem;

/** Nested subagent activity attached to an `agent` tool call. */
export interface SubagentChildren {
  /** Chronological child timeline: thinking / text / tool steps in arrival order. */
  items: SubagentChildItem[];
  agentName?: string;
  agentId?: string;
  /** Epoch ms when the agent tool started (or the first child event arrived). */
  startedAt?: number;
  /** Epoch ms when the agent tool's result arrived (for elapsed-time fallback). */
  finishedAt?: number;
}

export interface ToolItem {
  kind: "tool";
  id: string;
  name: string;
  input: Record<string, unknown>;
  summary?: string;
  content?: string;
  isError?: boolean;
  durationMs?: number;
  status: ToolStatus;
  /** True when produced by the live SSE stream (drives status icon styling). */
  live?: boolean;
  turn?: number;
  /** Nested subagent chain (from `subagent_event`); absent for ordinary tools / history. */
  children?: SubagentChildren;
  /** Index into `GET /api/sessions/{id}` `messages` that produced this item (history items only). */
  sourceMessageIndex?: number;
}

export interface NoticeItem {
  kind: "notice";
  id: string;
  text: string;
  /** Visual emphasis (defaults to the neutral muted stop-notice style when omitted). */
  severity?: "info" | "warning" | "error";
  /** Extra context shown as a hover tooltip (e.g. anomaly category / observed counts). */
  tooltip?: string;
  /** Local creation time in epoch ms; used to keep fresh non-persisted notices across reconnects. */
  createdAt?: number;
}

export interface ErrorItem {
  kind: "error";
  id: string;
  text: string;
  /** Local creation time in epoch ms; used to keep fresh errors across reconnect reconciles. */
  createdAt?: number;
}

/** Inline reviewer（审查者）interruption report shown in the transcript. */
export interface ReviewerReportItem {
  kind: "reviewer_report";
  id: string;
  reviewer: string;
  category: string;
  rule: string;
  toolName: string;
  detail: string;
  action: string;
  createdAt: number;
}

/** Per-run performance summary shown after an AI response finishes. */
export interface RunStatsItem {
  kind: "run_stats";
  id: string;
  /** Wall-clock duration of the run in milliseconds. */
  durationMs: number;
  /** Number of model turns consumed by the run. */
  turns: number;
  inputTokens: number;
  outputTokens: number;
  /** Output tokens per second over the whole run. */
  tokensPerSec: number;
  /** Local run generation that produced this summary. */
  runId?: number;
  /** Local creation time in epoch ms; preserved across reconnect reconciles. */
  createdAt: number;
}

export type TimelineItem =
  | UserItem
  | AssistantTextItem
  | ThinkingItem
  | ToolItem
  | NoticeItem
  | ErrorItem
  | ReviewerReportItem
  | RunStatsItem;

export interface JsSecretRule {
  id: string;
  kind: string;
  label: string;
  description: string;
  group?: string;
  custom: boolean;
  enabled: boolean;
  masker?: string;
  regex: string;
}

export interface JsSecretRulesResult {
  rules: JsSecretRule[];
  rules_file?: string | null;
}
