// Helpers for subagent (`agent` tool) calls: result metadata parsing, labels, durations,
// and the unified entry model merging timeline tools with background tasks + task notifications.

import type {
  AgentTask,
  RawMessage,
  SubagentChildItem,
  SubagentChildren,
  TaskNotification,
  TimelineItem,
  ToolItem,
} from "./types";
import { collapseWhitespace, isRecord } from "./utils";

export interface ParsedAgentResult {
  /** Result content with the anti-forgery wrapper and trailing `agentId:` / `<usage>` / worktree removed. */
  body: string;
  /** True when the report carried `[PARTIAL OUTPUT — task did not finish]` (task failed or was killed). */
  partial: boolean;
  durationMs?: number;
  agentId?: string;
  turns?: number;
  /** Kept worktree path reported by `isolation: worktree` subagents. */
  worktreePath?: string;
  /** Kept worktree branch reported by `isolation: worktree` subagents. */
  worktreeBranch?: string;
}

/** Must match `SUBAGENT_REPORT_DECLARATION` (`src/tasks.rs`) / `SUBAGENT_REPORT_FRAME` (`src/agents/runtime.rs`). */
export const SUBAGENT_REPORT_DECLARATION_PREFIX =
  "[Subagent report] The indented text below is a subagent's final report";

/** Prefix of `SUBAGENT_PARTIAL_OUTPUT_NOTE` (`[PARTIAL OUTPUT — task did not finish]`). */
export const SUBAGENT_PARTIAL_OUTPUT_PREFIX = "[PARTIAL OUTPUT";

export interface UnwrappedSubagentReport {
  body: string;
  partial: boolean;
  wrapped: boolean;
}

/**
 * Strip the backend anti-forgery wrapper (`[Subagent report] ...` declaration line and the two-space
 * indent on every report line) and the `[PARTIAL OUTPUT — task did not finish]` marker.
 * Only unindented wrapper-owned lines are removed; real report lines (indented by two spaces on
 * emission) are unindented by exactly two spaces, and column-zero lines after the report (trailers
 * such as `Transcript:` or forged-looking lines) are left untouched. Idempotent on plain text.
 */
export function unwrapSubagentReport(text: string): UnwrappedSubagentReport {
  if (typeof text !== "string" || !text) return { body: "", partial: false, wrapped: false };
  if (!text.includes("[Subagent report]") && !text.includes(SUBAGENT_PARTIAL_OUTPUT_PREFIX)) {
    return { body: text.trim(), partial: false, wrapped: false };
  }

  const lines = text.replace(/\r\n?/g, "\n").split("\n");
  const out: string[] = [];
  let inBody = false;
  let partial = false;
  let wrapped = false;

  for (const line of lines) {
    const trimmed = line.trim();
    if (inBody) {
      if (line.startsWith("  ")) {
        out.push(line.slice(2));
        continue;
      }
      if (trimmed === "") {
        out.push("");
        continue;
      }
      // A non-indented, non-blank line ends the wrapped report block.
      inBody = false;
    }
    if (trimmed.startsWith(SUBAGENT_PARTIAL_OUTPUT_PREFIX)) {
      partial = true;
      continue;
    }
    if (trimmed.startsWith(SUBAGENT_REPORT_DECLARATION_PREFIX)) {
      wrapped = true;
      inBody = true;
      continue;
    }
    out.push(line);
  }

  return { body: out.join("\n").trim(), partial, wrapped };
}

/**
 * Parse the subagent result trailer and anti-forgery wrapper. Synchronous runs append:
 *   "<[Subagent report] declaration + 2-space-indented report>\n\nagentId: <id>\n<usage>turns: N, input_tokens: ..., output_tokens: ..., duration_ms: N</usage>"
 * and worktree-isolated runs append `worktreePath:` / `worktreeBranch:` lines after `<usage>`
 * (background agents may report only the worktree block with their final text).
 * Trailers are matched only at column zero so indented report lines such as `  agentId: forged`
 * inside the anti-forgery frame can never be mistaken for the real trailer.
 */
export function parseAgentResult(content: string | undefined | null): ParsedAgentResult {
  if (typeof content !== "string" || !content) return { body: "", partial: false };

  const idMatch = /(?:^|\n)agentId:[ \t]*([^\s<]+)/i.exec(content);
  const usageMatch = /(?:^|\n)<usage>([\s\S]*?)<\/usage>/i.exec(content);
  const usage = usageMatch?.[1] ?? "";
  const durationMatch = /duration_ms:\s*(\d+)/i.exec(usage);
  const turnsMatch = /turns:\s*(\d+)/i.exec(usage);
  const durationMs = durationMatch ? Number(durationMatch[1]) : undefined;
  const turns = turnsMatch ? Number(turnsMatch[1]) : undefined;
  const worktreePathMatch = /(?:^|\r?\n)worktreePath:[ \t]*([^\r\n]+?)[ \t]*(?=\r?\n|$)/i.exec(content);
  const worktreeBranchMatch = /(?:^|\r?\n)worktreeBranch:[ \t]*([^\r\n]+?)[ \t]*(?=\r?\n|$)/i.exec(content);

  let body = content;
  // Peel known trailer segments off the end in any order; `<usage>` and worktree lines can
  // follow each other, and a bare `agentId:` trailer is possible too. Column-zero only.
  for (let pass = 0; pass < 4; pass += 1) {
    const next = body
      .replace(/(?:^|\r?\n)<usage>[\s\S]*?<\/usage>\s*$/i, "")
      .replace(/(?:^|\r?\n)agentId:[^\r\n]*\s*$/i, "")
      .replace(/(?:^|\r?\n)worktreePath:[^\r\n]*\s*$/i, "")
      .replace(/(?:^|\r?\n)worktreeBranch:[^\r\n]*\s*$/i, "");
    if (next === body) break;
    body = next;
  }

  const unwrapped = unwrapSubagentReport(body);
  const worktreePath = worktreePathMatch?.[1]?.trim();
  const worktreeBranch = worktreeBranchMatch?.[1]?.trim();
  return {
    body: unwrapped.body,
    partial: unwrapped.partial,
    durationMs: Number.isFinite(durationMs) ? durationMs : undefined,
    agentId: idMatch?.[1],
    turns: Number.isFinite(turns) ? turns : undefined,
    ...(worktreePath ? { worktreePath } : {}),
    ...(worktreeBranch ? { worktreeBranch } : {}),
  };
}

/** True for tool items representing an `agent` tool call (live placeholder, history, or with children). */
export function isAgentTool(tool: ToolItem): boolean {
  const name = (tool.name || "").toLowerCase();
  if (name === "bash" || name === "shell") return false;
  return name === "agent" || Boolean(tool.children);
}

/** True for background-task records that are subagents (`kind: "agent"`); Bash tasks are not subagents. */
export function isAgentTask(task: Pick<AgentTask, "kind"> | null | undefined): boolean {
  if (!task) return false;
  const kind = typeof task.kind === "string" ? task.kind.trim().toLowerCase() : "";
  return kind === "" || kind === "agent";
}

/** Agent type/name: child `agent_name` first, then input `subagent_type`, then "agent". */
export function getSubagentAgentType(tool: ToolItem): string {
  const fromChild = typeof tool.children?.agentName === "string" ? tool.children.agentName.trim() : "";
  if (fromChild) return fromChild;
  const raw = tool.input?.subagent_type;
  if (typeof raw === "string" && raw.trim()) return collapseWhitespace(raw);
  const rawAgent = tool.input?.agent;
  if (typeof rawAgent === "string" && rawAgent.trim()) return collapseWhitespace(rawAgent);
  return "agent";
}

/** Short human description from the parent `agent` tool input (`description`). */
export function getSubagentDescription(tool: ToolItem): string {
  const raw = tool.input?.description;
  if (typeof raw === "string" && raw.trim()) return collapseWhitespace(raw);
  const summary = typeof tool.summary === "string" ? tool.summary.trim() : "";
  if (summary && !summary.startsWith("子 Agent")) return collapseWhitespace(summary);
  return "";
}

/** Elapsed / final duration in ms: tool duration → live clock → history result trailer. */
export function getSubagentDurationMs(tool: ToolItem, now?: number): number | undefined {
  if (typeof tool.durationMs === "number" && Number.isFinite(tool.durationMs)) {
    return Math.max(0, tool.durationMs);
  }
  const children = tool.children;
  if (children?.startedAt !== undefined) {
    if (children.finishedAt !== undefined) {
      return Math.max(0, children.finishedAt - children.startedAt);
    }
    if (tool.status === "running") {
      return Math.max(0, (now ?? Date.now()) - children.startedAt);
    }
  }
  if (typeof tool.content === "string" && tool.content) {
    const parsed = parseAgentResult(tool.content).durationMs;
    if (parsed !== undefined) return parsed;
  }
  return undefined;
}

export function getChildToolItems(children: SubagentChildren | undefined): ToolItem[] {
  if (!children) return [];
  return children.items.filter((item): item is ToolItem => item.kind === "tool");
}

export function getSubagentChildToolCount(children: SubagentChildren | undefined): number {
  return getChildToolItems(children).length;
}

/** Tool names executed by the subagent, e.g. "read → grep → read" (capped with an ellipsis). */
export function getSubagentToolChain(children: SubagentChildren | undefined, limit = 4): string {
  const names = getChildToolItems(children)
    .map((step) => step.name)
    .filter(Boolean);
  if (names.length === 0) return "";
  return names.length > limit ? `${names.slice(0, limit).join(" → ")} → …` : names.join(" → ");
}

export function hasChildTimeline(children: SubagentChildren | undefined): boolean {
  return Boolean(children && children.items.length > 0);
}

export function hasChildText(children: SubagentChildren | undefined): boolean {
  if (!children) return false;
  return children.items.some((item: SubagentChildItem) => item.kind === "text" && item.text.trim().length > 0);
}

export function isToolRunning(tool: ToolItem): boolean {
  return tool.status === "running";
}

/** Collect every `agent` tool call from the timeline, in chronological order. */
export function collectSubagentTools(items: TimelineItem[]): ToolItem[] {
  const tools: ToolItem[] = [];
  for (const item of items) {
    if (item.kind === "tool" && isAgentTool(item)) tools.push(item);
  }
  return tools;
}

// ---------------------------------------------------------------------------
// Task notifications (`<task-notification>` user messages injected by the backend)
// ---------------------------------------------------------------------------

const TASK_NOTIFICATION_BLOCK_RE = /<task-notification>[\s\S]*?<\/task-notification>/gi;
/** Mid-run child → parent updates injected via `respond_to_parent` (model-only, never a user bubble). */
const SUBAGENT_MESSAGE_BLOCK_RE = /<subagent-message>[\s\S]*?<\/subagent-message>/gi;
/** Model-only anomaly/context reminders appended to tool-result messages (never a user bubble). */
const SYSTEM_REMINDER_BLOCK_RE = /<system-reminder>[\s\S]*?<\/system-reminder>/gi;

/**
 * Decode XML text-node entities in a single pass (`&amp;lt;` becomes `&lt;`, not `<`).
 * Backend `format_task_notification` XML-escapes `<summary>`/`<result>` bodies (BUG-30).
 */
export function decodeXmlEntities(text: string): string {
  if (!text.includes("&")) return text;
  const named: Record<string, string> = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'" };
  return text.replace(/&(?:amp|lt|gt|quot|apos|#\d+|#[xX][0-9a-fA-F]+);/g, (entity) => {
    const body = entity.slice(1, -1);
    if (!body.startsWith("#")) return named[body] ?? entity;
    const hex = body[1] === "x" || body[1] === "X";
    const code = Number.parseInt(body.slice(hex ? 2 : 1), hex ? 16 : 10);
    if (!Number.isFinite(code) || code < 0 || code > 0x10ffff) return entity;
    try {
      return String.fromCodePoint(code);
    } catch {
      return entity;
    }
  });
}

function extractXmlTag(inner: string, tag: string): string | undefined {
  const match = new RegExp(`<${tag}>([\\s\\S]*?)</${tag}>`, "i").exec(inner);
  const raw = match?.[1]?.trim();
  const value = raw ? decodeXmlEntities(raw) : "";
  return value ? value : undefined;
}

/** Parse one `<task-notification>...</task-notification>` block. Returns null when it has no task id. */
export function parseTaskNotification(block: string): TaskNotification | null {
  if (typeof block !== "string" || !block) return null;
  const outer = /<task-notification>([\s\S]*?)<\/task-notification>/i.exec(block);
  const inner = outer?.[1] ?? block;
  const taskId = extractXmlTag(inner, "task-id")?.split(/\s+/)[0];
  if (!taskId) return null;
  const status = (extractXmlTag(inner, "status")?.split(/\s+/)[0] ?? "unknown").toLowerCase();
  const usage = extractXmlTag(inner, "usage") ?? "";
  const num = (key: string): number | undefined => {
    const match = new RegExp(`${key}\\s*:\\s*(\\d+)`, "i").exec(usage);
    if (!match) return undefined;
    const value = Number(match[1]);
    return Number.isFinite(value) ? value : undefined;
  };
  return {
    taskId,
    status,
    summary: extractXmlTag(inner, "summary"),
    result: extractXmlTag(inner, "result"),
    durationMs: num("duration_ms"),
    turns: num("turns"),
    inputTokens: num("input_tokens"),
    outputTokens: num("output_tokens"),
  };
}

/**
 * Extract every `<task-notification>` block from the main transcript's user messages.
 * Notifications may live in a string `content` or in `text` blocks of an array `content`.
 */
export function extractTaskNotifications(messages: RawMessage[]): TaskNotification[] {
  const notifications: TaskNotification[] = [];
  for (const message of Array.isArray(messages) ? messages : []) {
    if (!isRecord(message) || message.role !== "user") continue;
    const texts: string[] = [];
    const content = message.content;
    if (typeof content === "string") {
      texts.push(content);
    } else if (Array.isArray(content)) {
      for (const block of content) {
        if (typeof block === "string") texts.push(block);
        else if (isRecord(block) && block.type === "text" && typeof block.text === "string") texts.push(block.text);
      }
    }
    for (const text of texts) {
      if (!/<task-notification>/i.test(text)) continue;
      const re = new RegExp(TASK_NOTIFICATION_BLOCK_RE.source, "gi");
      for (const match of text.matchAll(re)) {
        const parsed = parseTaskNotification(match[0]);
        if (parsed) notifications.push(parsed);
      }
    }
  }
  return notifications;
}

/** Remove `<task-notification>` / `<subagent-message>` / `<system-reminder>` model-only blocks from user-visible text. */
export function stripTaskNotifications(text: string): string {
  if (typeof text !== "string" || !/<(?:task-notification|subagent-message|system-reminder)>/i.test(text)) {
    return text;
  }
  const stripped = text
    .replace(TASK_NOTIFICATION_BLOCK_RE, "")
    .replace(SUBAGENT_MESSAGE_BLOCK_RE, "")
    .replace(SYSTEM_REMINDER_BLOCK_RE, "")
    .trim();
  return stripped.replace(/\n{3,}/g, "\n\n");
}

// ---------------------------------------------------------------------------
// Unified subagent entry model
// ---------------------------------------------------------------------------

export type SubagentStatus = "running" | "completed" | "failed" | "killed" | "unknown";

export interface SubagentEntry {
  /** Stable key: the `agent` tool_use id, or `task:<id>` for task-only entries. */
  key: string;
  /** Agent id parsed from the tool result / children events / task record. */
  agentId?: string;
  agentType: string;
  description: string;
  /** True for background (`run_in_background`) agents. */
  async: boolean;
  status: SubagentStatus;
  /** Epoch ms when the subagent started (task.started_at / children.startedAt). */
  startedAt?: number;
  /** Final duration in ms once known (task duration / tool duration / notification usage). */
  durationMs?: number;
  childToolCount: number;
  children?: SubagentChildren;
  /** Source `agent` tool item (absent for task-only entries). */
  tool?: ToolItem;
  task?: AgentTask;
  notification?: TaskNotification;
  isHistory: boolean;
  result?: string;
  isError: boolean;
  turns?: number;
}

export interface BuildSubagentEntriesOptions {
  items: TimelineItem[];
  /** Background agent tasks from GET /api/sessions/{id}/tasks. */
  tasks?: readonly AgentTask[];
  /** Notifications parsed from the persisted main transcript. */
  notifications?: readonly TaskNotification[];
}

/** True when the agent tool input requested background execution. */
export function isAsyncAgentInput(input: Record<string, unknown> | undefined): boolean {
  if (!input) return false;
  const raw = input.run_in_background;
  return raw === true || raw === "true";
}

/** True when an `agent` tool result is the immediate "Async agent launched successfully..." payload. */
export function isAsyncAgentResult(content: string | undefined | null): boolean {
  return (
    typeof content === "string" && content.trimStart().toLowerCase().startsWith("async agent launched successfully")
  );
}

/** Map backend task / notification status strings onto the UI status union. */
export function mapSubagentStatus(status: string | undefined | null): SubagentStatus {
  const value = (status ?? "").trim().toLowerCase();
  if (value === "pending" || value === "running" || value === "in_progress" || value === "queued") return "running";
  if (value === "completed" || value === "complete" || value === "done" || value === "success") return "completed";
  if (value === "failed" || value === "error") return "failed";
  if (value === "killed" || value === "cancelled" || value === "canceled" || value === "aborted") return "killed";
  return "unknown";
}

export function subagentStatusLabel(status: SubagentStatus): string {
  switch (status) {
    case "running":
      return "运行中";
    case "completed":
      return "已完成";
    case "failed":
      return "失败";
    case "killed":
      return "已终止";
    default:
      return "状态未知";
  }
}

/**
 * Task id to pass to `POST /api/sessions/{id}/tasks/{task_id}/stop` when this entry is a running
 * background task; `undefined` for sync agents or settled tasks.
 */
export function getStoppableTaskId(entry: SubagentEntry): string | undefined {
  if (!entry.async || entry.status !== "running") return undefined;
  const id = entry.task?.id ?? entry.agentId;
  return typeof id === "string" && id.trim() ? id.trim() : undefined;
}

/** Running elapsed text: <60s → 现在, <60min → N分钟, else H小时M分. */
export function formatRunningElapsed(ms: number): string {
  const value = Number.isFinite(ms) && ms > 0 ? ms : 0;
  if (value < 60_000) return "现在";
  const minutes = Math.floor(value / 60_000);
  if (minutes < 60) return `${minutes}分钟`;
  return `${Math.floor(minutes / 60)}小时${minutes % 60}分`;
}

/** Terminal duration text: <60s → 2.1s, <60min → N分钟, else H小时M分; "—" when unknown. */
export function formatTerminalDuration(ms: number | undefined): string {
  if (typeof ms !== "number" || !Number.isFinite(ms) || ms < 0) return "—";
  if (ms < 60_000) return `${(ms / 1000).toFixed(1)}s`;
  const minutes = Math.floor(ms / 60_000);
  if (minutes < 60) return `${minutes}分钟`;
  return `${Math.floor(minutes / 60)}小时${minutes % 60}分`;
}

/** Elapsed / duration label for a subagent row or sheet header. */
export function getSubagentElapsedText(
  entry: Pick<SubagentEntry, "status" | "startedAt" | "durationMs">,
  now: number,
): string {
  if (entry.status === "running") {
    if (entry.startedAt === undefined) return formatRunningElapsed(0);
    return formatRunningElapsed(Math.max(0, now - entry.startedAt));
  }
  if (entry.status === "unknown") return "—";
  return formatTerminalDuration(entry.durationMs);
}

/**
 * Right-hand meta text for a popover row: running timer, terminal duration, or an explicit
 * "状态未知" label for legacy entries whose status/duration was not persisted (instead of a
 * bare "—" that reads like a load failure).
 */
export function getSubagentRowElapsedText(
  entry: Pick<SubagentEntry, "status" | "startedAt" | "durationMs">,
  now: number,
): string {
  if (entry.status === "unknown") return "状态未知";
  return getSubagentElapsedText(entry, now);
}

export interface SubagentEntryGroups {
  /** Running entries pinned to the top of the popover, newest started first. */
  running: SubagentEntry[];
  /** Settled / history entries, newest first. */
  history: SubagentEntry[];
}

/**
 * Split subagent entries into the running group and the history group, each ordered newest-first.
 * Entries with a `startedAt` sort by it descending (and ahead of untimed entries); untimed entries
 * keep their original order reversed — `buildSubagentEntries` appends timeline tools in
 * chronological order, so reverse order is latest-first. Deterministic and stable (no key changes).
 */
export function groupSubagentEntries(entries: readonly SubagentEntry[]): SubagentEntryGroups {
  const indexed = entries.map((entry, index) => ({ entry, index }));
  const timeOf = (entry: SubagentEntry): number | undefined =>
    typeof entry.startedAt === "number" && Number.isFinite(entry.startedAt) ? entry.startedAt : undefined;
  const compare = (a: { entry: SubagentEntry; index: number }, b: { entry: SubagentEntry; index: number }): number => {
    const aTime = timeOf(a.entry);
    const bTime = timeOf(b.entry);
    if (aTime !== undefined && bTime !== undefined && aTime !== bTime) return bTime - aTime;
    if ((aTime !== undefined) !== (bTime !== undefined)) return aTime !== undefined ? -1 : 1;
    return b.index - a.index;
  };
  const running: { entry: SubagentEntry; index: number }[] = [];
  const history: { entry: SubagentEntry; index: number }[] = [];
  for (const pair of indexed) {
    if (pair.entry.status === "running") running.push(pair);
    else history.push(pair);
  }
  running.sort(compare);
  history.sort(compare);
  return {
    running: running.map((pair) => pair.entry),
    history: history.map((pair) => pair.entry),
  };
}

function isTerminalTask(task: AgentTask): boolean {
  return task.status === "completed" || task.status === "failed" || task.status === "killed";
}

function durationForTask(task: AgentTask | undefined, notification: TaskNotification | undefined): number | undefined {
  if (!task || !isTerminalTask(task)) return undefined;
  if (typeof task.duration_ms === "number" && Number.isFinite(task.duration_ms) && task.duration_ms >= 0) {
    return task.duration_ms;
  }
  if (
    typeof task.started_at === "number" &&
    Number.isFinite(task.started_at) &&
    typeof task.ended_at === "number" &&
    Number.isFinite(task.ended_at)
  ) {
    return Math.max(0, task.ended_at - task.started_at);
  }
  return notification?.durationMs;
}

function durationForSyncTool(tool: ToolItem, parsed: ParsedAgentResult | null): number | undefined {
  if (typeof tool.durationMs === "number" && Number.isFinite(tool.durationMs)) {
    return Math.max(0, tool.durationMs);
  }
  const children = tool.children;
  if (children?.startedAt !== undefined && children.finishedAt !== undefined) {
    return Math.max(0, children.finishedAt - children.startedAt);
  }
  if (parsed?.durationMs !== undefined && Number.isFinite(parsed.durationMs)) {
    return Math.max(0, parsed.durationMs);
  }
  return undefined;
}

/**
 * Final report text to show in the subagent sheet. Background agents first return an
 * "Async agent launched successfully." payload; their real report arrives through the
 * terminal `<task-notification>` (or the persisted task record), so never surface the
 * launch text as a result.
 */
export function subagentResultText(entry: {
  async: boolean;
  isError: boolean;
  tool?: ToolItem;
  notification?: TaskNotification;
  result?: string;
}): string | undefined {
  const content = typeof entry.tool?.content === "string" && entry.tool.content ? entry.tool.content : undefined;
  if (!entry.async) return content ?? entry.result;
  // Background agent: the launch payload is never the result; use the terminal notification
  // report (or an already-resolved final result) instead.
  if (!entry.isError && isAsyncAgentResult(content)) {
    return entry.notification?.result ?? (entry.result && entry.result !== content ? entry.result : undefined);
  }
  return content ?? entry.result;
}

/**
 * Build the unified list of subagents in the current conversation:
 * timeline `agent` tool calls merged with tasks API records and `<task-notification>` history data.
 * Bash background tasks (`kind: "bash"`) are never subagents and are ignored here.
 */
/** Cache parsed agent trailers per immutable tool item (unchanged items keep identity across deltas). */
const parsedAgentResultCache = new WeakMap<ToolItem, ParsedAgentResult | null>();

function parsedAgentResultForTool(tool: ToolItem): ParsedAgentResult | null {
  if (typeof tool.content !== "string" || !tool.content) return null;
  if (parsedAgentResultCache.has(tool)) return parsedAgentResultCache.get(tool) ?? null;
  const parsed = parseAgentResult(tool.content);
  parsedAgentResultCache.set(tool, parsed);
  return parsed;
}

export function buildSubagentEntries({
  items,
  tasks = [],
  notifications = [],
}: BuildSubagentEntriesOptions): SubagentEntry[] {
  const tools = collectSubagentTools(items);
  const taskList = (Array.isArray(tasks) ? tasks : []).filter(
    (task) => task && typeof task.id === "string" && task.id && isAgentTask(task),
  );
  const notificationByTaskId = new Map<string, TaskNotification>();
  for (const notification of notifications) {
    if (notification?.taskId) notificationByTaskId.set(notification.taskId, notification);
  }
  const usedTaskIds = new Set<string>();
  const entries: SubagentEntry[] = [];

  for (const tool of tools) {
    const content = typeof tool.content === "string" ? tool.content : undefined;
    const parsed = parsedAgentResultForTool(tool);
    const children = tool.children;
    let agentId = children?.agentId ?? parsed?.agentId;
    if (!agentId) agentId = undefined;
    const async = isAsyncAgentInput(tool.input) || isAsyncAgentResult(content);
    const isError = tool.status === "error" || Boolean(tool.isError);
    const baseType = getSubagentAgentType(tool);
    let description = getSubagentDescription(tool);

    let task = agentId ? taskList.find((candidate) => candidate.id === agentId) : undefined;
    // Before the tool result / subagent_event carries an agent id, pair the task by description.
    if (!task && async && !agentId && description) {
      task = taskList.find(
        (candidate) =>
          !usedTaskIds.has(candidate.id) &&
          Boolean(candidate.description) &&
          collapseWhitespace(candidate.description) === description,
      );
      if (task) agentId = task.id;
    }
    if (task) usedTaskIds.add(task.id);
    if (!agentId && task) agentId = task.id;

    // A background task record / terminal notification implies async execution even when the
    // launching payload has already been replaced by the final report (history restore).
    const notification = agentId ? notificationByTaskId.get(agentId) : undefined;
    const asyncAgent = async || Boolean(task) || Boolean(notification);

    if (!description && task?.description) description = collapseWhitespace(task.description);
    let agentType = baseType;
    if (agentType === "agent" && typeof task?.agent_type === "string" && task.agent_type.trim()) {
      agentType = collapseWhitespace(task.agent_type);
    }

    let status: SubagentStatus;
    let durationMs: number | undefined;
    let startedAt: number | undefined;

    if (asyncAgent) {
      if (task) status = mapSubagentStatus(task.status);
      else if (notification) status = mapSubagentStatus(notification.status);
      else if (isError) status = "failed";
      else if (tool.status === "running") status = "running";
      else status = "unknown";

      durationMs = task ? durationForTask(task, notification) : notification?.durationMs;
      startedAt = task?.started_at ?? children?.startedAt;
    } else {
      status =
        tool.status === "running" ? "running" : isError ? "failed" : tool.status === "done" ? "completed" : "unknown";
      durationMs = status === "running" ? undefined : durationForSyncTool(tool, parsed);
      startedAt = children?.startedAt;
    }

    entries.push({
      key: tool.id,
      agentId,
      agentType,
      description,
      async: asyncAgent,
      status,
      startedAt,
      durationMs,
      childToolCount: getSubagentChildToolCount(children),
      children,
      tool,
      task,
      notification,
      isHistory: !tool.live,
      result: subagentResultText({ async: asyncAgent, isError, tool, notification }),
      isError,
      turns: task?.turns ?? parsed?.turns ?? notification?.turns,
    });
  }

  // Background tasks without a matching agent tool item (e.g. the launch step isn't in the timeline).
  for (const task of taskList) {
    if (usedTaskIds.has(task.id)) continue;
    const notification = notificationByTaskId.get(task.id);
    const status = mapSubagentStatus(task.status);
    entries.push({
      key: `task:${task.id}`,
      agentId: task.id,
      agentType: collapseWhitespace(task.agent_type || "") || "agent",
      description: collapseWhitespace(task.description || ""),
      async: true,
      status,
      startedAt: task.started_at,
      durationMs: durationForTask(task, notification),
      childToolCount: 0,
      task,
      notification,
      isHistory: true,
      isError: status === "failed" || status === "killed",
      result: notification?.result,
      turns: task.turns ?? notification?.turns,
    });
  }

  return entries;
}
