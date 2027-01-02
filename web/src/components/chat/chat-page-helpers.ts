import type * as React from "react";
import { ApiError } from "@/lib/api";
import { normalizePathname } from "@/lib/nav";
import type { AgentTask, PendingApprovalInfo, SseEvent } from "@/lib/types";
import { errorMessage, isRecord } from "@/lib/utils";
import type { PendingPermission } from "./permission-approval-card";

/**
 * Run events that imply the MAIN run is active even if its `run_start` happened before we
 * attached. `subagent_event` is deliberately absent: background subagents keep forwarding child
 * events after their launching run ends, and those must never mark the main session running.
 */
export const RUN_ACTIVITY_EVENT_TYPES = new Set<string>([
  "text_delta",
  "thinking_delta",
  "assistant_message",
  "tool_use_start",
  "tool_result",
  "turn_done",
]);

/** Run progress events that clear a previous `llm_retry` banner once the model recovers. */
export const RETRY_CLEAR_EVENT_TYPES = new Set<string>([
  "text_delta",
  "thinking_delta",
  "tool_use_start",
  "tool_result",
  "assistant_message",
  "subagent_event",
  "turn_done",
  "error",
]);

/** Events that indicate main-run activity (used to detect missed `done` / racy open resyncs). */
export const MAIN_RUN_EVENT_TYPES = new Set<string>([...RUN_ACTIVITY_EVENT_TYPES, "run_start", "done", "error"]);

/** Run-state snapshot captured when an open/resync `getSession` request is issued. */
export interface OpenReconcileRunState {
  eventRevision: number;
  running: boolean;
  stopping: boolean;
  currentRunId: string | null;
}

/**
 * True when main-run activity was observed after an open/resync snapshot request began.
 * Such a snapshot may predate a run that started (or replaced an older run) while the request
 * was in flight, so its `running:false` must never clear the live run state.
 */
export function hasMainRunActivitySinceOpenSnapshot(
  requested: OpenReconcileRunState,
  current: OpenReconcileRunState,
): boolean {
  return (
    current.eventRevision !== requested.eventRevision ||
    current.currentRunId !== requested.currentRunId ||
    (!requested.running && !requested.stopping && (current.running || current.stopping))
  );
}

/** Show a slow-reasoning reminder after this many seconds in the thinking phase. */
export const LONG_THINKING_NOTICE_SECONDS = 180;

/** Delay before automatically resuming an interrupted idle session. */
export const AUTO_CONTINUE_COUNTDOWN_SECONDS = 8;

/** Max auto-continue attempts allowed for the same interruption before staying manual. */
export const AUTO_CONTINUE_MAX_ATTEMPTS = 2;

/** Opt-in setting key; auto-continue is disabled by default and only runs when explicitly enabled. */
export const AUTO_CONTINUE_STORAGE_KEY = "oxsy.chat.autoContinue";

export function autoContinueEnabled(): boolean {
  try {
    return window.localStorage.getItem(AUTO_CONTINUE_STORAGE_KEY) === "1";
  } catch {
    return false;
  }
}

/** Time window for coalescing high-frequency streaming deltas into one reducer dispatch. */
export const DELTA_BATCH_WINDOW_MS = 50;

/**
 * Streaming text/thinking deltas (including forwarded subagent deltas) only extend the timeline
 * and can be merged before reaching the reducer. Every other event flushes the pending batch
 * first so ordering is preserved.
 */
export function isBatchableDelta(event: SseEvent): boolean {
  if (event.type === "text_delta" || event.type === "thinking_delta") return true;
  if (event.type !== "subagent_event" || !event.event) return false;
  return event.event.type === "text_delta" || event.event.type === "thinking_delta";
}

/** Client-side preflight ceiling below the backend's ~2MB request-body/content limit. */
export const MAX_MESSAGE_BYTES = 1.5 * 1024 * 1024;
export const LENGTH_ERROR_RE =
  /length limit exceeded|payload too large|content too large|request entity too large|message too long|too many bytes|exceeds? (?:the )?(?:max(?:imum)? )?(?:message )?length|内容过长|消息.{0,6}过长|超过.{0,6}(?:长度|限制)/i;

export function utf8ByteLength(text: string): number {
  if (!text) return 0;
  try {
    return new TextEncoder().encode(text).length;
  } catch {
    return text.length * 3;
  }
}

/** Extract the transcript-corruption warning from `GET /api/sessions/{id}` (`corrupt` / `warning`). */
export function sessionTranscriptWarning(detail: {
  warning?: string | null;
  corrupt?: boolean;
  transcript_corrupt?: boolean;
}): string | null {
  if (typeof detail.warning === "string" && detail.warning.trim()) return detail.warning.trim();
  if (detail.corrupt || detail.transcript_corrupt) return "会话记录部分损坏，已跳过无法解析的行";
  return null;
}

/** Route matching a session's backend `commander` flag (`null` while the flag is unknown). */
export function sessionModePath(commander: boolean | null | undefined): "/commander" | "/chat" | null {
  if (typeof commander !== "boolean") return null;
  return commander ? "/commander" : "/chat";
}

/**
 * Redirect target when the current route's mode contradicts the backend session mode (e.g. a
 * regular session opened under `/commander` or a commander session opened under `/chat`).
 * Returns `null` while the backend flag is still unknown (loading), when the route already
 * matches, or when the live URL is already on the target path (prevents redirect loops).
 * Preserves the query string (`session`, `project`, …) and hash.
 */
export function resolveSessionModeRedirect(input: {
  routeCommander: boolean;
  sessionCommander: boolean | null | undefined;
  href: string;
}): string | null {
  const { routeCommander, sessionCommander, href } = input;
  if (typeof sessionCommander !== "boolean") return null;
  if (routeCommander === sessionCommander) return null;
  const targetPath = sessionCommander ? "/commander" : "/chat";
  try {
    const url = new URL(href, "http://localhost");
    if (normalizePathname(url.pathname) === targetPath) return null;
    url.pathname = targetPath;
    return `${url.pathname}${url.search}${url.hash}`;
  } catch {
    return targetPath;
  }
}

/** Read `?session=` from the live browser URL (null during SSR or when absent). */
export function readUrlSessionId(): string | null {
  if (typeof window === "undefined") return null;
  try {
    const value = new URL(window.location.href).searchParams.get("session");
    const trimmed = value?.trim();
    return trimmed ? trimmed : null;
  } catch {
    return null;
  }
}

/** Map backend send failures (400/413, especially `length limit exceeded`) to readable Chinese. */
export function describeSendError(error: unknown): { title: string; message: string } {
  const status = error instanceof ApiError ? error.status : 0;
  const raw = errorMessage(error);
  if (status === 413 || LENGTH_ERROR_RE.test(raw)) {
    return {
      title: "消息内容过长",
      message: "消息内容过长，请精简后再发送（单条消息上限约 2MB）",
    };
  }
  if (status === 400 && raw && !/[\u4e00-\u9fff]/.test(raw)) {
    return { title: "请求无效", message: "请求无效，请检查消息内容后重试" };
  }
  return { title: status === 400 ? "请求无效" : "发送失败", message: raw };
}

/** Prefer a `client_id` echoed in the POST /messages response; fall back to the locally sent id. */
export function acceptedClientId(result: unknown, fallback: string): string {
  if (!isRecord(result)) return fallback;
  const echoed = result.client_id;
  return typeof echoed === "string" && echoed.trim() ? echoed.trim() : fallback;
}

export function newClientId(): string {
  try {
    if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") return crypto.randomUUID();
  } catch {
    // randomUUID unavailable (insecure context) — fall through to a local id.
  }
  return `c-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 10)}`;
}

export function agentTasksEqual(a: AgentTask, b: AgentTask): boolean {
  return (
    a.id === b.id &&
    a.kind === b.kind &&
    a.status === b.status &&
    a.description === b.description &&
    a.agent_type === b.agent_type &&
    a.model === b.model &&
    a.started_at === b.started_at &&
    a.ended_at === b.ended_at &&
    a.duration_ms === b.duration_ms &&
    a.turns === b.turns &&
    a.input_tokens === b.input_tokens &&
    a.output_tokens === b.output_tokens &&
    a.error === b.error
  );
}

/** Merge task snapshots while preserving object identity for unchanged tasks (and the map itself). */
export function reconcileTaskMap(prev: Record<string, AgentTask>, list: AgentTask[]): Record<string, AgentTask> {
  const prevKeys = Object.keys(prev);
  let unchanged = prevKeys.length === list.length;
  const next: Record<string, AgentTask> = {};
  for (let i = 0; i < list.length; i += 1) {
    const task = list[i];
    const existing = prev[task.id];
    const kept = existing && agentTasksEqual(existing, task) ? existing : task;
    next[task.id] = kept;
    if (kept !== existing || prevKeys[i] !== task.id) unchanged = false;
  }
  if (unchanged && Object.keys(next).length === prevKeys.length) return prev;
  return next;
}

// ---------------------------------------------------------------------------
// Interactive permission approvals (session-level SSE `permission_request` /
// `permission_resolved` → pending cards → POST /api/sessions/{id}/permission)
// ---------------------------------------------------------------------------

/** Delay before a card rejected as expired/resolved (409/404) is removed from the UI. */
export const PERMISSION_DISMISS_DELAY_MS = 1200;

/** Build a pending-approval record from a `permission_request` event (null when malformed). */
export function pendingPermissionFromEvent(event: SseEvent, fallbackSessionId: string): PendingPermission | null {
  if (event.type !== "permission_request") return null;
  const requestId = typeof event.request_id === "string" ? event.request_id.trim() : "";
  if (!requestId) return null;
  const eventSessionId = typeof event.session_id === "string" ? event.session_id.trim() : "";
  const sessionId = eventSessionId || fallbackSessionId;
  if (!sessionId) return null;
  const toolName = typeof event.tool_name === "string" && event.tool_name.trim() ? event.tool_name.trim() : "tool";
  const expiresRaw = event.expires_at_ms;
  const expiresAtMs =
    typeof expiresRaw === "number" && Number.isFinite(expiresRaw) && expiresRaw > 0 ? expiresRaw : null;
  return {
    sessionId,
    requestId,
    toolName,
    reason: typeof event.reason === "string" ? event.reason : "",
    summary: typeof event.summary === "string" ? event.summary : "",
    expiresAtMs,
    receivedAt: Date.now(),
  };
}

/** Build a pending-approval record from a session snapshot entry (`pending_approvals`). */
export function pendingPermissionFromApproval(
  raw: PendingApprovalInfo,
  fallbackSessionId: string,
): PendingPermission | null {
  const requestId = typeof raw.request_id === "string" ? raw.request_id.trim() : "";
  if (!requestId) return null;
  const rawSessionId = typeof raw.session_id === "string" ? raw.session_id.trim() : "";
  const sessionId = rawSessionId || fallbackSessionId;
  if (!sessionId) return null;
  const toolName = typeof raw.tool_name === "string" && raw.tool_name.trim() ? raw.tool_name.trim() : "tool";
  const expiresRaw = raw.expires_at_ms;
  const expiresAtMs =
    typeof expiresRaw === "number" && Number.isFinite(expiresRaw) && expiresRaw > 0 ? expiresRaw : null;
  return {
    sessionId,
    requestId,
    toolName,
    reason: typeof raw.reason === "string" ? raw.reason : "",
    summary: typeof raw.summary === "string" ? raw.summary : "",
    expiresAtMs,
    receivedAt: Date.now(),
  };
}

/** Merge authoritative snapshot pending approvals for one session with SSE-delivered cards. */
export function mergePendingApprovalSnapshot(
  prev: Record<string, PendingPermission[]>,
  sessionId: string,
  approvals: PendingApprovalInfo[],
  snapshotRequestedAt: number,
): Record<string, PendingPermission[]> {
  if (!sessionId) return prev;
  let next = prev;
  const incomingIds = new Set<string>();
  for (const info of approvals) {
    const request = pendingPermissionFromApproval(info, sessionId);
    if (!request || request.sessionId !== sessionId) continue;
    incomingIds.add(request.requestId);
    next = addPendingPermission(next, request, sessionId);
  }
  const current = next[sessionId];
  if (!current || current.length === 0) return next;
  // Drop cards the server no longer lists, but keep a card received by SSE while the snapshot
  // request was in flight (it may be newer than the response).
  const kept = current.filter((item) => incomingIds.has(item.requestId) || item.receivedAt >= snapshotRequestedAt);
  if (kept.length === current.length) return next;
  const copy = { ...next };
  if (kept.length === 0) delete copy[sessionId];
  else copy[sessionId] = kept;
  return copy;
}

/** Add a pending request, deduped by `request_id`; events from another session are ignored. */
export function addPendingPermission(
  prev: Record<string, PendingPermission[]>,
  request: PendingPermission,
  streamSessionId: string,
): Record<string, PendingPermission[]> {
  if (!streamSessionId || request.sessionId !== streamSessionId) return prev;
  const current = prev[request.sessionId] ?? [];
  const existing = current.find((item) => item.requestId === request.requestId);
  if (existing) {
    // Replay / reconnect duplicate: refresh metadata without touching local submit/error state.
    if (
      existing.toolName === request.toolName &&
      existing.reason === request.reason &&
      existing.summary === request.summary &&
      existing.expiresAtMs === request.expiresAtMs
    ) {
      return prev;
    }
    const updated: PendingPermission = {
      ...existing,
      toolName: request.toolName,
      reason: request.reason,
      summary: request.summary,
      expiresAtMs: request.expiresAtMs,
    };
    return {
      ...prev,
      [request.sessionId]: current.map((item) => (item.requestId === request.requestId ? updated : item)),
    };
  }
  return { ...prev, [request.sessionId]: [...current, request] };
}

/** Remove one pending request for a session (drops the session entry when it becomes empty). */
export function removePendingPermission(
  prev: Record<string, PendingPermission[]>,
  sessionId: string,
  requestId: string,
): Record<string, PendingPermission[]> {
  const current = prev[sessionId];
  if (!current || current.length === 0) return prev;
  const next = current.filter((item) => item.requestId !== requestId);
  if (next.length === current.length) return prev;
  const copy = { ...prev };
  if (next.length === 0) delete copy[sessionId];
  else copy[sessionId] = next;
  return copy;
}

/** Patch fields of one pending request (keeps identity when the request is already gone). */
export function patchPendingPermission(
  prev: Record<string, PendingPermission[]>,
  sessionId: string,
  requestId: string,
  patch: Partial<PendingPermission>,
): Record<string, PendingPermission[]> {
  const current = prev[sessionId];
  if (!current || current.length === 0) return prev;
  let changed = false;
  const next = current.map((item) => {
    if (item.requestId !== requestId) return item;
    changed = true;
    return { ...item, ...patch };
  });
  if (!changed) return prev;
  return { ...prev, [sessionId]: next };
}

export function dragHasFiles(event: React.DragEvent): boolean {
  return Array.from(event.dataTransfer?.types ?? []).includes("Files");
}

export function extractDroppedFiles(dataTransfer: DataTransfer | null): File[] {
  if (!dataTransfer) return [];
  const direct = Array.from(dataTransfer.files ?? []);
  if (direct.length > 0) return direct;
  const fromItems: File[] = [];
  for (const item of Array.from(dataTransfer.items ?? [])) {
    if (item.kind !== "file") continue;
    const file = item.getAsFile();
    if (file) fromItems.push(file);
  }
  return fromItems;
}
