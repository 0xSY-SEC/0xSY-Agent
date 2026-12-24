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
  /** Result content with the trailing `agentId:` / `<usage>` trailer removed. */
  body: string;
  durationMs?: number;
  agentId?: string;
  turns?: number;
}

/**
 * Parse the synchronous `agent` tool result trailer:
 *   "<final report>\n\nagentId: <id>\n<usage>turns: N, input_tokens: ..., output_tokens: ..., duration_ms: N</usage>"
 */
export function parseAgentResult(content: string | undefined | null): ParsedAgentResult {
  if (typeof content !== "string" || !content) return { body: "" };

  const idMatch = /(?:^|\n)\s*agentId:\s*([^\s<]+)/i.exec(content);
  const usageMatch = /<usage>([\s\S]*?)<\/usage>/i.exec(content);
  const usage = usageMatch?.[1] ?? "";
  const durationMatch = /duration_ms:\s*(\d+)/i.exec(usage);
  const turnsMatch = /turns:\s*(\d+)/i.exec(usage);
  const durationMs = durationMatch ? Number(durationMatch[1]) : undefined;
  const turns = turnsMatch ? Number(turnsMatch[1]) : undefined;

  let body = content;
  const trailer = /\n*(?:agentId:\s*[^\n]*\s*\n*)?<usage>[\s\S]*?<\/usage>\s*$/i.exec(body);
  if (trailer) {
    body = body.slice(0, trailer.index);
  } else {
    body = body.replace(/\n*agentId:\s*[^\n]*\s*$/i, "");
  }

  return {
    body: body.trim(),
    durationMs: Number.isFinite(durationMs) ? durationMs : undefined,
    agentId: idMatch?.[1],
    turns: Number.isFinite(turns) ? turns : undefined,
  };
}

/** True for tool items representing an `agent` tool call (live placeholder, history, or with children). */
export function isAgentTool(tool: ToolItem): boolean {
  return (tool.name || "").toLowerCase() === "agent" || Boolean(tool.children);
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

function extractXmlTag(inner: string, tag: string): string | undefined {
  const match = new RegExp(`<${tag}>([\\s\\S]*?)</${tag}>`, "i").exec(inner);
  const value = match?.[1]?.trim();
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
 * Build the unified list of subagents in the current conversation:
 * timeline `agent` tool calls merged with tasks API records and `<task-notification>` history data.
 */
export function buildSubagentEntries({
  items,
  tasks = [],
  notifications = [],
}: BuildSubagentEntriesOptions): SubagentEntry[] {
  const tools = collectSubagentTools(items);
  const taskList = (Array.isArray(tasks) ? tasks : []).filter((task) => task && typeof task.id === "string" && task.id);
  const notificationByTaskId = new Map<string, TaskNotification>();
  for (const notification of notifications) {
    if (notification?.taskId) notificationByTaskId.set(notification.taskId, notification);
  }
  const usedTaskIds = new Set<string>();
  const entries: SubagentEntry[] = [];

  for (const tool of tools) {
    const content = typeof tool.content === "string" ? tool.content : undefined;
    const parsed = content ? parseAgentResult(content) : null;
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

    const notification = agentId ? notificationByTaskId.get(agentId) : undefined;
    if (!description && task?.description) description = collapseWhitespace(task.description);
    let agentType = baseType;
    if (agentType === "agent" && typeof task?.agent_type === "string" && task.agent_type.trim()) {
      agentType = collapseWhitespace(task.agent_type);
    }

    let status: SubagentStatus;
    let durationMs: number | undefined;
    let startedAt: number | undefined;

    if (async) {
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
      async,
      status,
      startedAt,
      durationMs,
      childToolCount: getSubagentChildToolCount(children),
      children,
      tool,
      task,
      notification,
      isHistory: !tool.live,
      result: content,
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
      turns: task.turns ?? notification?.turns,
    });
  }

  return entries;
}
