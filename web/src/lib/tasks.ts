// Global task board & background command API helpers (design §14.2 / §14.6).
// Talks to GET /api/tasks, GET /api/tasks/{id}/output and POST /api/tasks/{id}/stop.

import { formatTokens } from "./format";
import { isRecord } from "./utils";

export type TaskKind = "agent" | "bash";
export type TaskStatus = "pending" | "running" | "completed" | "failed" | "killed";

export interface TaskItem {
  id: string;
  kind: TaskKind;
  session_id: string | null;
  /** Owning project id (resolved server-side from session_id); null/absent for unscoped tasks. */
  project_id?: string | null;
  status: TaskStatus;
  description: string;
  command: string | null;
  cwd: string | null;
  /** Epoch timestamp from backend (ms; epoch seconds are also tolerated). */
  started_at: number;
  ended_at: number | null;
  duration_ms: number;
  turns: number;
  input_tokens: number;
  output_tokens: number;
  error: string | null;
  /** Optional fields backends may also return (design §14.2 TaskState). */
  pid?: number | null;
  elapsed_ms?: number | null;
  agent_type?: string | null;
}

export interface TaskOutputChunk {
  text: string;
  next_offset: number;
  eof: boolean;
  status: string;
}

export interface TaskListFilter {
  kind?: TaskKind;
  status?: TaskStatus;
  session_id?: string;
  /** Project scope; omit for all projects. */
  project_id?: string;
  /** Select tasks with no project ownership (`unassigned=true`; takes precedence over project_id). */
  unassigned?: boolean;
}

/** Ownership scope accepted by the global task output/stop endpoints (`/api/tasks/{id}/*`). */
export interface TaskOwnerScope {
  project_id?: string;
  session_id?: string;
  unassigned?: true;
}

const TASK_SCOPE_REQUIRED_MESSAGE = "查询或停止任务需要指定项目、会话或 unassigned 范围";

export class TaskApiError extends Error {
  readonly status: number;

  constructor(status: number, message: string) {
    super(message);
    this.name = "TaskApiError";
    this.status = status;
  }
}

const BASE = "/api";

async function request(path: string, init?: RequestInit): Promise<Response> {
  try {
    return await fetch(`${BASE}${path}`, init);
  } catch (error) {
    if (error instanceof Error && error.name === "AbortError") throw error;
    throw new TaskApiError(0, "无法连接后端服务");
  }
}

async function readError(res: Response): Promise<string> {
  try {
    const text = (await res.text()).trim();
    if (text) {
      try {
        const data: unknown = JSON.parse(text);
        if (isRecord(data) && typeof data.error === "string" && data.error.trim()) return data.error.trim();
      } catch {
        // Not JSON — use raw snippet below.
      }
      return text.slice(0, 300);
    }
  } catch {
    // Body already consumed or unreadable.
  }
  return `请求失败（HTTP ${res.status}）`;
}

async function readJson<T>(res: Response): Promise<T> {
  if (!res.ok) throw new TaskApiError(res.status, await readError(res));
  try {
    return (await res.json()) as T;
  } catch {
    throw new TaskApiError(res.status, "后端返回了无法解析的数据");
  }
}

function finiteNumber(value: unknown): number | null {
  if (typeof value === "number" && Number.isFinite(value)) return value;
  if (typeof value === "string" && value.trim() !== "") {
    const n = Number(value);
    if (Number.isFinite(n)) return n;
  }
  return null;
}

function nullableString(value: unknown): string | null {
  return typeof value === "string" && value.trim() !== "" ? value : null;
}

export function parseTaskStatus(raw: unknown): TaskStatus | null {
  const value = typeof raw === "string" ? raw.trim().toLowerCase() : "";
  if (value === "pending" || value === "running" || value === "completed" || value === "failed" || value === "killed") {
    return value;
  }
  if (value === "in_progress" || value === "queued") return "running";
  if (value === "canceled" || value === "cancelled" || value === "aborted") return "killed";
  if (value === "error") return "failed";
  return null;
}

function normalizeTask(raw: unknown): TaskItem | null {
  if (!isRecord(raw)) return null;
  const id = typeof raw.id === "string" ? raw.id.trim() : "";
  if (!id) return null;
  const rawKind = typeof raw.kind === "string" ? raw.kind.trim().toLowerCase() : "agent";
  const pid = finiteNumber(raw.pid);
  const elapsedMs = finiteNumber(raw.elapsed_ms);
  return {
    id,
    kind: rawKind === "bash" || rawKind === "shell" ? "bash" : "agent",
    session_id: nullableString(raw.session_id),
    project_id: typeof raw.project_id === "string" ? raw.project_id : raw.project_id === null ? null : undefined,
    status: parseTaskStatus(raw.status) ?? "pending",
    description: typeof raw.description === "string" ? raw.description : "",
    command: nullableString(raw.command),
    cwd: nullableString(raw.cwd),
    started_at: finiteNumber(raw.started_at) ?? 0,
    ended_at: finiteNumber(raw.ended_at),
    duration_ms: Math.max(0, finiteNumber(raw.duration_ms) ?? 0),
    turns: Math.max(0, finiteNumber(raw.turns) ?? 0),
    input_tokens: Math.max(0, finiteNumber(raw.input_tokens) ?? 0),
    output_tokens: Math.max(0, finiteNumber(raw.output_tokens) ?? 0),
    error: nullableString(raw.error),
    pid: pid !== null && pid > 0 ? Math.trunc(pid) : null,
    elapsed_ms: elapsedMs !== null && elapsedMs >= 0 ? elapsedMs : null,
    agent_type: nullableString(raw.agent_type),
  };
}

/** GET /api/tasks (optional kind / status / session_id filters). Sorted by started_at descending. */
export async function fetchTasks(filter?: TaskListFilter, signal?: AbortSignal): Promise<TaskItem[]> {
  const params = new URLSearchParams();
  if (filter?.kind) params.set("kind", filter.kind);
  if (filter?.status) params.set("status", filter.status);
  const sessionId = filter?.session_id?.trim();
  if (sessionId) params.set("session_id", sessionId);
  const projectId = filter?.project_id?.trim();
  if (filter?.unassigned || projectId === "unassigned") {
    params.set("unassigned", "true");
  } else if (projectId) {
    params.set("project_id", projectId);
  }
  const qs = params.toString();
  const res = await request(`/tasks${qs ? `?${qs}` : ""}`, {
    headers: { Accept: "application/json" },
    cache: "no-store",
    signal,
  });
  const data = await readJson<unknown>(res);
  const rawList = Array.isArray(data) ? data : isRecord(data) && Array.isArray(data.tasks) ? data.tasks : [];
  const tasks: TaskItem[] = [];
  for (const entry of rawList) {
    const task = normalizeTask(entry);
    if (task) tasks.push(task);
  }
  return tasks.sort((a, b) => b.started_at - a.started_at);
}

/**
 * Derive the required ownership scope for a task row from `GET /api/tasks`:
 * include whichever project/session ids the row has, and use `unassigned=true` when it has
 * neither (legacy/global Bash tasks with no project or session owner).
 */
export function taskScopeForTask(task: Pick<TaskItem, "project_id" | "session_id">): TaskOwnerScope {
  const projectId = typeof task.project_id === "string" ? task.project_id.trim() : "";
  const sessionId = typeof task.session_id === "string" ? task.session_id.trim() : "";
  if (projectId || sessionId) {
    return {
      ...(projectId ? { project_id: projectId } : {}),
      ...(sessionId ? { session_id: sessionId } : {}),
    };
  }
  return { unassigned: true };
}

/** Stable key for a task ownership scope (React effect deps / request guards). */
export function taskScopeKey(scope: TaskOwnerScope | null | undefined): string {
  if (!scope) return "";
  const projectId = scope.project_id?.trim() ?? "";
  const sessionId = scope.session_id?.trim() ?? "";
  if (scope.unassigned === true && !projectId && !sessionId) return "unassigned";
  return `p:${projectId}|s:${sessionId}`;
}

/** Build the mandatory scope query for `/api/tasks/{id}/output|stop`. */
export function taskScopeQuery(scope: TaskOwnerScope | null | undefined): URLSearchParams {
  const params = new URLSearchParams();
  const projectId = scope?.project_id?.trim();
  const sessionId = scope?.session_id?.trim();
  const unassigned = scope?.unassigned === true && !projectId && !sessionId;
  if (projectId) params.set("project_id", projectId);
  if (sessionId) params.set("session_id", sessionId);
  if (unassigned) params.set("unassigned", "true");
  if (!projectId && !sessionId && !unassigned) {
    throw new TaskApiError(400, TASK_SCOPE_REQUIRED_MESSAGE);
  }
  return params;
}

/**
 * GET /api/tasks/{id}/output?offset=<u64>&project_id|session_id|unassigned — incremental Bash
 * log bytes or Agent result snapshot. The backend requires an ownership scope for this route.
 */
export async function fetchTaskOutput(
  taskId: string,
  offset: number,
  scope: TaskOwnerScope,
  signal?: AbortSignal,
): Promise<TaskOutputChunk> {
  const safeOffset = Number.isFinite(offset) && offset > 0 ? Math.floor(offset) : 0;
  const params = taskScopeQuery(scope);
  params.set("offset", String(safeOffset));
  const res = await request(`/tasks/${encodeURIComponent(taskId)}/output?${params.toString()}`, {
    headers: { Accept: "application/json" },
    cache: "no-store",
    signal,
  });
  const data = await readJson<Record<string, unknown>>(res);
  return {
    text: typeof data.text === "string" ? data.text : "",
    next_offset: Math.max(0, finiteNumber(data.next_offset) ?? safeOffset),
    eof: Boolean(data.eof),
    status: typeof data.status === "string" ? data.status : "",
  };
}

/**
 * POST /api/tasks/{id}/stop?project_id|session_id|unassigned — stop a background Bash process
 * tree or a background Agent task. The backend requires an ownership scope for this route.
 */
export async function stopTaskById(
  taskId: string,
  scope: TaskOwnerScope,
  signal?: AbortSignal,
): Promise<{ ok: boolean; was_running: boolean }> {
  const params = taskScopeQuery(scope);
  const res = await request(`/tasks/${encodeURIComponent(taskId)}/stop?${params.toString()}`, {
    method: "POST",
    headers: { Accept: "application/json" },
    signal,
  });
  const data = await readJson<{ ok?: boolean; was_running?: boolean }>(res);
  return { ok: Boolean(data.ok), was_running: Boolean(data.was_running) };
}

/** Shallow structural equality across every normalized TaskItem field. */
export function taskItemsEqual(a: TaskItem, b: TaskItem): boolean {
  return (
    a.id === b.id &&
    a.kind === b.kind &&
    a.session_id === b.session_id &&
    (a.project_id ?? null) === (b.project_id ?? null) &&
    a.status === b.status &&
    a.description === b.description &&
    a.command === b.command &&
    a.cwd === b.cwd &&
    a.started_at === b.started_at &&
    a.ended_at === b.ended_at &&
    a.duration_ms === b.duration_ms &&
    a.turns === b.turns &&
    a.input_tokens === b.input_tokens &&
    a.output_tokens === b.output_tokens &&
    a.error === b.error &&
    (a.pid ?? null) === (b.pid ?? null) &&
    (a.elapsed_ms ?? null) === (b.elapsed_ms ?? null) &&
    (a.agent_type ?? null) === (b.agent_type ?? null)
  );
}

/**
 * Reconcile a freshly fetched task list with the previous snapshot: unchanged tasks keep
 * their previous object identity (so memoized rows skip re-rendering) and the previous
 * array identity is preserved when the whole list is unchanged.
 */
export function reconcileTaskList(prev: TaskItem[], next: TaskItem[]): TaskItem[] {
  const prevById = new Map<string, TaskItem>();
  for (const task of prev) prevById.set(task.id, task);
  let arraySame = prev.length === next.length;
  const merged: TaskItem[] = new Array(next.length);
  for (let i = 0; i < next.length; i += 1) {
    const incoming = next[i];
    const existing = prevById.get(incoming.id);
    const kept = existing && taskItemsEqual(existing, incoming) ? existing : incoming;
    merged[i] = kept;
    if (arraySame && prev[i] !== kept) arraySame = false;
  }
  return arraySame ? prev : merged;
}

/** Convert epoch seconds or milliseconds to epoch ms (0 when absent/invalid). */
export function toEpochMs(timestamp: number): number {
  if (!Number.isFinite(timestamp) || timestamp <= 0) return 0;
  // Epoch seconds (~1.8e9) vs epoch milliseconds (~1.8e12): 1e11 ms is year 5138 in seconds terms — safe split.
  return timestamp < 1e11 ? timestamp * 1000 : timestamp;
}

export function isTaskActive(status: TaskStatus): boolean {
  return status === "running" || status === "pending";
}

export function isTaskTerminal(status: TaskStatus): boolean {
  return status === "completed" || status === "failed" || status === "killed";
}

/** Duration label: Xs / Xm Xs / Xh Ym. */
export function formatTaskDuration(ms: number): string {
  if (!Number.isFinite(ms) || ms < 0) return "—";
  const totalSeconds = Math.floor(ms / 1000);
  if (totalSeconds < 60) return `${totalSeconds}s`;
  const minutes = Math.floor(totalSeconds / 60);
  if (minutes < 60) return `${minutes}m ${totalSeconds % 60}s`;
  const hours = Math.floor(minutes / 60);
  return `${hours}h ${minutes % 60}m`;
}

export function getTaskElapsedMs(task: TaskItem, nowMs: number): number {
  if (isTaskActive(task.status)) {
    const startMs = toEpochMs(task.started_at);
    if (startMs > 0) {
      const elapsed = nowMs - startMs;
      // Guard against clock skew or placeholder timestamps so the label never goes negative/absurd.
      if (elapsed >= 0 && elapsed < 366 * 86_400_000) return elapsed;
    }
    if (typeof task.elapsed_ms === "number" && task.elapsed_ms >= 0) return task.elapsed_ms;
    return Math.max(task.duration_ms, 0);
  }
  if (Number.isFinite(task.duration_ms) && task.duration_ms >= 0) return task.duration_ms;
  const startMs = toEpochMs(task.started_at);
  const endMs = task.ended_at ? toEpochMs(task.ended_at) : 0;
  return startMs > 0 && endMs >= startMs ? endMs - startMs : 0;
}

export function formatTaskElapsed(task: TaskItem, nowMs: number): string {
  return formatTaskDuration(getTaskElapsedMs(task, nowMs));
}

/** Agent: "3 轮 · 4.2k tok"; Bash: "—". */
export function formatTaskUsage(task: TaskItem): string {
  if (task.kind !== "agent") return "—";
  const totalTokens = task.input_tokens + task.output_tokens;
  return `${task.turns} 轮 · ${formatTokens(totalTokens)} tok`;
}

export function shortSessionId(sessionId: string): string {
  return sessionId.length > 8 ? sessionId.slice(0, 8) : sessionId;
}

export function taskDisplayTitle(task: TaskItem): string {
  if (task.kind === "bash") return task.command || task.description || task.id;
  return task.description || task.command || task.id;
}
