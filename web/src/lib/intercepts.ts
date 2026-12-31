// Intercept records API client, normalizers and display helpers (`/api/intercepts*`).
// Backend contract: list responses `{items,total,offset,limit,has_more}`, stats
// `{total,pending,allowed,denied,timeout,cancelled,by_level,by_category}`, and export JSONL.

import { ApiError } from "./api";
import { parseAttachmentFilename } from "./download";
import { isRecord, prettyJson, stringifyCompact } from "./utils";

export const INTERCEPT_OUTCOME_OPTIONS = [
  { value: "pending", label: "等待审批" },
  { value: "allowed", label: "已批准" },
  { value: "denied", label: "已拒绝" },
  { value: "timeout", label: "超时" },
  { value: "cancelled", label: "已取消" },
] as const;

export type InterceptOutcome = (typeof INTERCEPT_OUTCOME_OPTIONS)[number]["value"];

export const INTERCEPT_LEVEL_OPTIONS = [
  { value: "high", label: "高风险" },
  { value: "medium", label: "中风险" },
  { value: "uncertain", label: "需确认" },
] as const;

export type InterceptLevel = (typeof INTERCEPT_LEVEL_OPTIONS)[number]["value"];

export const INTERCEPT_CATEGORY_OPTIONS = [
  { value: "delete", label: "删除" },
  { value: "move", label: "移动 / 重命名" },
  { value: "overwrite", label: "覆盖 / 截断" },
  { value: "disk", label: "磁盘 / 分区" },
  { value: "remote_destructive", label: "远程破坏性操作" },
  { value: "sql", label: "数据库语句" },
  { value: "vcs", label: "版本库操作" },
  { value: "permissions", label: "权限 / 所有者" },
  { value: "interpreted", label: "解释执行" },
] as const;

export type InterceptCategory = (typeof INTERCEPT_CATEGORY_OPTIONS)[number]["value"];
export type InterceptCategoryValue = InterceptCategory | "unknown";

export const INTERCEPT_DEFAULT_LIMIT = 100;
export const INTERCEPT_MAX_LIMIT = 1000;

export const INTERCEPT_EMPTY_DESCRIPTION = "还没有拦截记录。Agent 执行删除、移动、覆盖等危险操作时会出现在这里。";

const OUTCOME_ALIASES: Record<string, InterceptOutcome> = {
  pending: "pending",
  awaiting: "pending",
  waiting: "pending",
  等待审批: "pending",
  allowed: "allowed",
  allow: "allowed",
  approved: "allowed",
  approve: "allowed",
  allow_session: "allowed",
  allow_once: "allowed",
  已批准: "allowed",
  批准: "allowed",
  denied: "denied",
  deny: "denied",
  rejected: "denied",
  blocked: "denied",
  block: "denied",
  直接拒绝: "denied",
  已拒绝: "denied",
  rejected_by_plan: "denied",
  timeout: "timeout",
  timed_out: "timeout",
  超时: "timeout",
  cancelled: "cancelled",
  canceled: "cancelled",
  cancel: "cancelled",
  已取消: "cancelled",
};

const LEVEL_ALIASES: Record<string, InterceptLevel> = {
  high: "high",
  critical: "high",
  severe: "high",
  高风险: "high",
  medium: "medium",
  med: "medium",
  middle: "medium",
  中风险: "medium",
  uncertain: "uncertain",
  unknown: "uncertain",
  low: "uncertain",
  需确认: "uncertain",
  低风险: "uncertain",
};

const CATEGORY_ALIASES: Record<string, InterceptCategoryValue> = {
  delete: "delete",
  del: "delete",
  rm: "delete",
  删除: "delete",
  move: "move",
  rename: "move",
  mv: "move",
  移动: "move",
  重命名: "move",
  overwrite: "overwrite",
  truncate: "overwrite",
  覆盖: "overwrite",
  disk: "disk",
  dd: "disk",
  mkfs: "disk",
  磁盘: "disk",
  remote_destructive: "remote_destructive",
  remote: "remote_destructive",
  远程破坏: "remote_destructive",
  sql: "sql",
  database: "sql",
  数据库: "sql",
  vcs: "vcs",
  git: "vcs",
  版本库: "vcs",
  permissions: "permissions",
  permission: "permissions",
  chmod: "permissions",
  权限: "permissions",
  interpreted: "interpreted",
  interpreter: "interpreted",
  script: "interpreted",
  解释执行: "interpreted",
};

function normalizeKey(raw: unknown): string {
  return typeof raw === "string"
    ? raw
        .trim()
        .toLowerCase()
        .replace(/[\s-]+/g, "_")
    : "";
}

export function normalizeInterceptOutcome(raw: unknown): InterceptOutcome {
  return OUTCOME_ALIASES[normalizeKey(raw)] ?? "pending";
}

export function normalizeInterceptLevel(raw: unknown): InterceptLevel {
  return LEVEL_ALIASES[normalizeKey(raw)] ?? "uncertain";
}

export function normalizeInterceptCategory(raw: unknown): InterceptCategoryValue {
  const value = normalizeKey(raw);
  return CATEGORY_ALIASES[value] ?? "unknown";
}

export function interceptOutcomeLabel(outcome: string): string {
  const canonical = normalizeInterceptOutcome(outcome);
  return INTERCEPT_OUTCOME_OPTIONS.find((option) => option.value === canonical)?.label ?? "等待审批";
}

export function interceptLevelLabel(level: string): string {
  const canonical = normalizeInterceptLevel(level);
  return INTERCEPT_LEVEL_OPTIONS.find((option) => option.value === canonical)?.label ?? "需确认";
}

export function interceptCategoryLabel(category: string): string {
  const canonical = normalizeInterceptCategory(category);
  return INTERCEPT_CATEGORY_OPTIONS.find((option) => option.value === canonical)?.label ?? "未知类别";
}

export function interceptActionLabel(action: string | null | undefined): string {
  const value = normalizeKey(action);
  if (value === "denied") return "直接拒绝";
  if (value === "requires_approval") return "转审批";
  if (value === "allowed" || value === "allow") return "批准";
  return action?.trim() || "—";
}

export function normalizeInterceptTime(value: unknown): number | null {
  if (typeof value === "string") {
    const trimmed = value.trim();
    if (!trimmed) return null;
    const numeric = Number(trimmed);
    if (Number.isFinite(numeric)) return normalizeInterceptTime(numeric);
    const parsed = Date.parse(trimmed);
    return Number.isFinite(parsed) ? parsed : null;
  }
  if (typeof value !== "number" || !Number.isFinite(value) || value <= 0) return null;
  return Math.round(value < 1e11 ? value * 1000 : value);
}

function finiteNumber(value: unknown): number | undefined {
  if (typeof value === "number" && Number.isFinite(value)) return value;
  if (typeof value === "string" && value.trim() !== "") {
    const parsed = Number(value.trim());
    if (Number.isFinite(parsed)) return parsed;
  }
  return undefined;
}

function countNumber(value: unknown): number {
  return Math.max(0, Math.round(finiteNumber(value) ?? 0));
}

function optionalString(value: unknown): string | null {
  if (typeof value !== "string") return null;
  const trimmed = value.trim();
  return trimmed || null;
}

function idString(value: unknown): string | null {
  if (typeof value === "string" && value.trim()) return value.trim();
  if (typeof value === "number" && Number.isFinite(value)) return String(value);
  return null;
}

function normalizeReused(value: unknown): boolean {
  if (typeof value === "boolean") return value;
  if (typeof value === "number") return value === 1;
  if (typeof value === "string") {
    const normalized = value.trim().toLowerCase();
    return normalized === "true" || normalized === "1" || normalized === "yes";
  }
  return false;
}

function normalizeOperation(value: unknown): unknown {
  if (value === null || value === undefined) return null;
  if (typeof value === "string") return value.trim() ? value : null;
  return value;
}

export interface InterceptItem {
  id: string;
  /** Epoch milliseconds (null when absent/unparseable). */
  time: number | null;
  project_id: string | null;
  session_id: string | null;
  task_id: string | null;
  tool: string | null;
  operation: unknown;
  target: string | null;
  reason: string | null;
  level: InterceptLevel;
  category: InterceptCategoryValue;
  action: string | null;
  outcome: InterceptOutcome;
  /** Epoch milliseconds (null when not decided yet / absent). */
  decided_at: number | null;
  decision: string | null;
  actor: string | null;
  channel: string | null;
  /** True when the operation was allowed by a previous 「allow for this session」 choice. */
  reused: boolean;
}

export interface InterceptListParams {
  project_id?: string | null;
  session_id?: string | null;
  task_id?: string | null;
  outcome?: string | null;
  level?: string | null;
  category?: string | null;
  q?: string | null;
  /** Epoch milliseconds. */
  since?: number | null;
  /** Epoch milliseconds. */
  until?: number | null;
  offset?: number;
  limit?: number;
  signal?: AbortSignal;
}

export interface InterceptListResponse {
  items: InterceptItem[];
  total: number;
  offset: number;
  limit: number;
  has_more: boolean;
}

export interface InterceptStats {
  total: number;
  pending: number;
  allowed: number;
  denied: number;
  timeout: number;
  cancelled: number;
  by_level: Record<InterceptLevel, number>;
  by_category: Record<string, number>;
}

export interface InterceptDownload {
  blob: Blob;
  filename: string;
}

export function normalizeInterceptItem(raw: unknown, index = 0): InterceptItem | null {
  if (!isRecord(raw)) return null;
  const time = normalizeInterceptTime(raw.time ?? raw.timestamp ?? raw.created_at ?? raw.at);
  const operation = normalizeOperation(raw.operation ?? raw.input ?? raw.command ?? null);
  const tool = optionalString(raw.tool ?? raw.tool_name);
  const target = optionalString(raw.target);
  const reason = optionalString(raw.reason);
  const outcomeRaw = optionalString(raw.outcome);
  const levelRaw = optionalString(raw.level);
  const categoryRaw = optionalString(raw.category);
  const rawId = idString(raw.id) ?? optionalString(raw.request_id);
  const hasContent = Boolean(
    rawId || time !== null || operation !== null || tool || target || reason || outcomeRaw || levelRaw || categoryRaw,
  );
  if (!hasContent) return null;
  const action = optionalString(raw.action);
  const decision = optionalString(raw.decision);
  const actor = optionalString(raw.actor ?? raw.decided_by);
  const channel = optionalString(raw.channel);
  const decidedAt = normalizeInterceptTime(raw.decided_at ?? raw.decided_time ?? raw.approval_time);
  return {
    id: rawId ?? `${time ?? 0}:${tool ?? "unknown"}:${index}`,
    time,
    project_id: optionalString(raw.project_id),
    session_id: optionalString(raw.session_id),
    task_id: optionalString(raw.task_id),
    tool,
    operation,
    target,
    reason,
    level: normalizeInterceptLevel(levelRaw),
    category: normalizeInterceptCategory(categoryRaw),
    action,
    outcome: normalizeInterceptOutcome(outcomeRaw),
    decided_at: decidedAt,
    decision,
    actor,
    channel,
    reused: normalizeReused(raw.reused ?? raw.reuse),
  };
}

export function normalizeInterceptList(raw: unknown): InterceptListResponse {
  const record = isRecord(raw) ? raw : {};
  const rawItems = Array.isArray(raw)
    ? raw
    : Array.isArray(record.items)
      ? record.items
      : Array.isArray(record.intercepts)
        ? record.intercepts
        : Array.isArray(record.records)
          ? record.records
          : [];
  const items: InterceptItem[] = [];
  rawItems.forEach((entry, index) => {
    const item = normalizeInterceptItem(entry, index);
    if (item) items.push(item);
  });
  const offset = Math.max(0, Math.round(finiteNumber(record.offset) ?? 0));
  const limit = Math.max(1, Math.round(finiteNumber(record.limit) ?? Math.max(items.length, INTERCEPT_DEFAULT_LIMIT)));
  const total = Math.max(0, Math.round(finiteNumber(record.total ?? record.count) ?? items.length));
  const hasMore = typeof record.has_more === "boolean" ? record.has_more : offset + items.length < total;
  return { items, total, offset, limit, has_more: hasMore };
}

export function normalizeInterceptStats(raw: unknown): InterceptStats {
  const data = isRecord(raw) ? raw : {};
  const pending = countNumber(data.pending);
  const allowed = countNumber(data.allowed);
  const denied = countNumber(data.denied);
  const timeout = countNumber(data.timeout);
  const cancelled = countNumber(data.cancelled);
  const hasTotal = Object.hasOwn(data, "total") && data.total !== null && data.total !== undefined;
  const total = hasTotal ? countNumber(data.total) : pending + allowed + denied + timeout + cancelled;
  const byLevelRaw = isRecord(data.by_level) ? data.by_level : {};
  const byCategoryRaw = isRecord(data.by_category) ? data.by_category : {};
  const byCategory: Record<string, number> = {};
  for (const [key, value] of Object.entries(byCategoryRaw)) {
    const canonical = normalizeInterceptCategory(key);
    const label = canonical === "unknown" ? key.trim() : canonical;
    if (!label) continue;
    byCategory[label] = countNumber(value);
  }
  return {
    total,
    pending,
    allowed,
    denied,
    timeout,
    cancelled,
    by_level: {
      high: countNumber(byLevelRaw.high),
      medium: countNumber(byLevelRaw.medium),
      uncertain: countNumber(byLevelRaw.uncertain),
    },
    by_category: byCategory,
  };
}

function pickOption<T extends string>(raw: string | null | undefined, values: readonly T[]): T | null {
  const value = normalizeKey(raw);
  if (!value || value === "all") return null;
  return (values as readonly string[]).includes(value) ? (value as T) : null;
}

const OUTCOME_VALUES = INTERCEPT_OUTCOME_OPTIONS.map((option) => option.value);
const LEVEL_VALUES = INTERCEPT_LEVEL_OPTIONS.map((option) => option.value);
const CATEGORY_VALUES = INTERCEPT_CATEGORY_OPTIONS.map((option) => option.value);

/** Serialize intercept filters into a query string (without the leading `?`). */
export function buildInterceptQuery(params: InterceptListParams = {}, includePaging = true): string {
  const search = new URLSearchParams();
  const projectId = params.project_id?.trim();
  if (projectId) search.set("project_id", projectId);
  const sessionId = params.session_id?.trim();
  if (sessionId) search.set("session_id", sessionId);
  const taskId = params.task_id?.trim();
  if (taskId) search.set("task_id", taskId);
  const outcome = pickOption(params.outcome, OUTCOME_VALUES);
  if (outcome) search.set("outcome", outcome);
  const level = pickOption(params.level, LEVEL_VALUES);
  if (level) search.set("level", level);
  const category = pickOption(params.category, CATEGORY_VALUES);
  if (category) search.set("category", category);
  const q = params.q?.trim();
  if (q) search.set("q", q);
  if (typeof params.since === "number" && Number.isFinite(params.since)) {
    search.set("since", String(Math.round(params.since)));
  }
  if (typeof params.until === "number" && Number.isFinite(params.until)) {
    search.set("until", String(Math.round(params.until)));
  }
  if (includePaging) {
    if (typeof params.offset === "number" && Number.isFinite(params.offset)) {
      search.set("offset", String(Math.max(0, Math.round(params.offset))));
    }
    if (typeof params.limit === "number" && Number.isFinite(params.limit)) {
      const limit = Math.min(INTERCEPT_MAX_LIMIT, Math.max(1, Math.round(params.limit)));
      search.set("limit", String(limit));
    }
  }
  return search.toString();
}

async function readErrorMessage(res: Response): Promise<string> {
  let message = `请求失败（HTTP ${res.status}）`;
  try {
    const text = (await res.text()).trim();
    if (text) {
      try {
        const parsed: unknown = JSON.parse(text);
        if (isRecord(parsed) && typeof parsed.error === "string" && parsed.error.trim()) {
          message = parsed.error.trim();
        } else {
          message = text.slice(0, 300);
        }
      } catch {
        message = text.slice(0, 300);
      }
    }
  } catch {
    // Body unreadable — keep status-based message.
  }
  return message;
}

async function requestJson<T>(path: string, init: RequestInit = {}): Promise<T> {
  let res: Response;
  try {
    res = await fetch(path, { cache: "no-store", ...init });
  } catch (error) {
    if (error instanceof Error && error.name === "AbortError") throw error;
    throw new ApiError(0, "无法连接后端服务");
  }
  if (!res.ok) throw new ApiError(res.status, await readErrorMessage(res));
  try {
    return (await res.json()) as T;
  } catch {
    throw new ApiError(res.status, "后端返回了无法解析的数据");
  }
}

/** GET /api/intercepts — filtered, paginated intercept list. */
export async function listIntercepts(params: InterceptListParams = {}): Promise<InterceptListResponse> {
  const query = buildInterceptQuery(params, true);
  const raw = await requestJson<unknown>(`/api/intercepts${query ? `?${query}` : ""}`, {
    headers: { Accept: "application/json" },
    signal: params.signal,
  });
  return normalizeInterceptList(raw);
}

/** GET /api/intercepts/stats — outcome counts for the same filters (no paging). */
export async function getInterceptStats(params: InterceptListParams = {}): Promise<InterceptStats> {
  const query = buildInterceptQuery(params, false);
  const raw = await requestJson<unknown>(`/api/intercepts/stats${query ? `?${query}` : ""}`, {
    headers: { Accept: "application/json" },
    signal: params.signal,
  });
  return normalizeInterceptStats(raw);
}

/** GET /api/intercepts/export — download matching intercept records as JSONL. */
export async function exportIntercepts(params: InterceptListParams = {}): Promise<InterceptDownload> {
  const query = buildInterceptQuery(params, false);
  let res: Response;
  try {
    res = await fetch(`/api/intercepts/export${query ? `?${query}` : ""}`, {
      cache: "no-store",
      headers: { Accept: "application/octet-stream" },
      signal: params.signal,
    });
  } catch (error) {
    if (error instanceof Error && error.name === "AbortError") throw error;
    throw new ApiError(0, "无法连接后端服务");
  }
  if (!res.ok) throw new ApiError(res.status, await readErrorMessage(res));
  let blob: Blob;
  try {
    blob = await res.blob();
  } catch {
    throw new ApiError(res.status, "导出响应读取失败");
  }
  return {
    blob,
    filename: parseAttachmentFilename(res.headers.get("content-disposition"), "intercepts-export.jsonl"),
  };
}

/** Display text for the raw `operation` field: command/path inline, full JSON when expanded. */
export function formatInterceptOperation(operation: unknown, pretty = false): string {
  if (operation === null || operation === undefined) return "—";
  if (typeof operation === "string") return operation.trim() ? operation : "—";
  if (typeof operation === "number" || typeof operation === "boolean") return String(operation);
  if (pretty) return prettyJson(operation);
  if (isRecord(operation)) {
    for (const key of ["command", "cmd", "path", "file_path", "target"]) {
      const value = operation[key];
      if (typeof value === "string" && value.trim()) return value;
    }
  }
  return stringifyCompact(operation) || "—";
}

/** Whether a pentest log stream event should trigger an intercept stats/list refresh. */
export function isInterceptStreamEvent(log: { event: string; detail?: unknown }): boolean {
  const event = log.event.trim().toLowerCase();
  if (event === "risk_block") return true;
  if (event !== "approval" || !isRecord(log.detail)) return false;
  const requestId = log.detail.request_id;
  if (typeof requestId === "string") return requestId.trim() !== "";
  return typeof requestId === "number" && Number.isFinite(requestId);
}

/** Empty-state copy (unfiltered) or filtered-empty copy. */
export function interceptEmptyCopy(hasFilters: boolean): { title: string; description: string } {
  if (!hasFilters) {
    return { title: "暂无拦截记录", description: INTERCEPT_EMPTY_DESCRIPTION };
  }
  return {
    title: "没有符合筛选条件的拦截记录",
    description: "当前项目、会话、处理结果、风险级别、拦截类别、时间范围或关键词下没有记录，可调整或重置筛选条件。",
  };
}
