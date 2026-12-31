// Log center API client, normalizers and SSE stream parser (`/api/logs*`).
// Backend contract: category values are `asset` / `pentest` / `model` / `system`, list responses
// include `offset`, `limit`, `has_more`, and stream frames are `{ type: "log", record }` / `"clear"`.

import { ApiError } from "./api";
import { parseAttachmentFilename } from "./assets";
import { openReconnectingEventSource } from "./event-source";
import { isRecord, prettyJson, stringifyCompact } from "./utils";

export const LOG_CATEGORY_OPTIONS = [
  { value: "asset", label: "资产收集" },
  { value: "pentest", label: "渗透测试" },
  { value: "model", label: "模型调用" },
  { value: "system", label: "系统运行" },
] as const;

export type LogCategory = (typeof LOG_CATEGORY_OPTIONS)[number]["value"];

export const LOG_LEVEL_OPTIONS = [
  { value: "debug", label: "调试" },
  { value: "info", label: "信息" },
  { value: "warn", label: "警告" },
  { value: "error", label: "错误" },
] as const;

export type LogLevel = (typeof LOG_LEVEL_OPTIONS)[number]["value"];

export type LogRange = "all" | "15m" | "1h" | "24h" | "7d" | "custom";

export const LOG_RANGE_OPTIONS: ReadonlyArray<{ value: LogRange; label: string }> = [
  { value: "all", label: "全部时间" },
  { value: "15m", label: "最近 15 分钟" },
  { value: "1h", label: "最近 1 小时" },
  { value: "24h", label: "最近 24 小时" },
  { value: "7d", label: "最近 7 天" },
  { value: "custom", label: "自定义时间" },
];

const PRESET_RANGE_MS: Record<Exclude<LogRange, "all" | "custom">, number> = {
  "15m": 15 * 60 * 1000,
  "1h": 60 * 60 * 1000,
  "24h": 24 * 60 * 60 * 1000,
  "7d": 7 * 24 * 60 * 60 * 1000,
};

/** Parse a `datetime-local` value as local time (milliseconds); null when empty/invalid. */
export function parseLocalDateTime(value: string, endOfMinute = false): number | null {
  const trimmed = value.trim();
  if (!trimmed) return null;
  const ms = new Date(trimmed).getTime();
  if (!Number.isFinite(ms)) return null;
  const hasSeconds = /T\d{2}:\d{2}:\d{2}/.test(trimmed);
  return endOfMinute && !hasSeconds ? ms + 59_999 : ms;
}

export interface LogTimeWindow {
  since: number | null;
  until: number | null;
  error: string | null;
}

/** Resolve the selected time range into `since` / `until` epoch milliseconds. */
export function resolveLogTimeWindow(
  range: LogRange,
  anchorMs: number,
  customFrom: string,
  customTo: string,
): LogTimeWindow {
  if (range === "all") return { since: null, until: null, error: null };
  if (range === "custom") {
    const fromTrimmed = customFrom.trim();
    const toTrimmed = customTo.trim();
    if (!fromTrimmed && !toTrimmed) {
      return { since: null, until: null, error: "请填写自定义开始时间或结束时间" };
    }
    const since = parseLocalDateTime(fromTrimmed, false);
    const until = parseLocalDateTime(toTrimmed, true);
    if (fromTrimmed && since === null) return { since: null, until: null, error: "自定义开始时间格式无效" };
    if (toTrimmed && until === null) return { since: null, until: null, error: "自定义结束时间格式无效" };
    if (since !== null && until !== null && since > until) {
      return { since: null, until: null, error: "开始时间不能晚于结束时间" };
    }
    return { since, until, error: null };
  }
  return { since: anchorMs - PRESET_RANGE_MS[range], until: null, error: null };
}

const CATEGORY_MAP: Record<string, LogCategory> = {
  asset: "asset",
  asset_collection: "asset",
  assets: "asset",
  collection: "asset",
  asset_collect: "asset",
  资产收集: "asset",
  pentest: "pentest",
  penetration: "pentest",
  security: "pentest",
  attack: "pentest",
  渗透测试: "pentest",
  model: "model",
  model_call: "model",
  llm: "model",
  model_request: "model",
  模型调用: "model",
  system: "system",
  runtime: "system",
  sys: "system",
  system_runtime: "system",
  系统运行: "system",
};

/** Known log event names → Chinese display names, scoped by category (task_start differs by category). */
export const LOG_EVENT_LABELS_BY_CATEGORY: Record<LogCategory, Record<string, string>> = {
  asset: {
    source_query: "来源查询",
    platform_raw_response: "测绘平台返回",
    dictionary_extract: "字典提取",
    task_step_start: "收集步骤开始",
    task_step_end: "收集步骤结束",
    task_start: "任务开始",
    task_complete: "任务完成",
    task_fail: "任务失败",
    task_cancel: "任务取消",
  },
  pentest: {
    tool_call: "工具调用",
    scope_reject: "授权范围拒绝",
    risk_block: "危险操作拦截",
    approval: "审批",
  },
  model: {
    llm_request: "模型调用",
  },
  system: {
    service_start: "服务启动",
    service_stop: "服务停止",
    task_start: "后台任务开始",
    task_end: "后台任务结束",
    browser_start_failed: "浏览器启动失败",
  },
};

/**
 * Chinese display name for a log event; `task_start` / `task_end` depend on the log category.
 * Unknown events (and ambiguous events without a category) fall back to the raw English name.
 */
export function logEventLabel(event: string, category?: string | null): string {
  const trimmed = event.trim();
  if (!trimmed) return "—";
  const key = trimmed.toLowerCase();
  if (category) {
    const cat = normalizeLogCategory(category);
    const map = LOG_EVENT_LABELS_BY_CATEGORY[cat as LogCategory];
    if (map) return map[key] ?? map[trimmed] ?? trimmed;
  }
  const matches = new Set<string>();
  for (const map of Object.values(LOG_EVENT_LABELS_BY_CATEGORY)) {
    const label = map[key] ?? map[trimmed];
    if (label) matches.add(label);
  }
  return matches.size === 1 ? [...matches][0] : trimmed;
}

export interface LogDetailFieldSpec {
  /** Raw key in the backend `detail` object. */
  field: string;
  /** Chinese display label shown in the log detail panel. */
  label: string;
  format?: "bool" | "ms" | "action";
}

/**
 * Fixed detail row order + labels for selected events (fields mirror backend `src/logs/mod.rs`).
 * Requested fields come first; extra fields the backend returns stay appended afterwards.
 */
export const LOG_EVENT_DETAIL_ORDERS: Record<string, readonly LogDetailFieldSpec[]> = {
  tool_call: [
    { field: "tool", label: "工具名称" },
    { field: "success", label: "是否成功", format: "bool" },
    { field: "duration_ms", label: "耗时", format: "ms" },
    { field: "params", label: "参数" },
    { field: "result_summary", label: "结果摘要" },
    { field: "error", label: "错误信息" },
  ],
  scope_reject: [
    { field: "command", label: "被拒绝的命令" },
    { field: "reason", label: "拒绝原因" },
    { field: "tool", label: "工具名称" },
  ],
  risk_block: [
    { field: "operation", label: "操作内容" },
    { field: "risk_level", label: "风险级别" },
    { field: "reason", label: "原因" },
    { field: "action", label: "处理方式", format: "action" },
    { field: "tool", label: "工具名称" },
  ],
  llm_request: [
    { field: "model", label: "模型" },
    { field: "duration_ms", label: "耗时", format: "ms" },
    { field: "input_tokens", label: "输入 Token" },
    { field: "output_tokens", label: "输出 Token" },
    { field: "error", label: "错误信息" },
    { field: "cache_read_input_tokens", label: "缓存读取 Token" },
    { field: "cache_creation_input_tokens", label: "缓存写入 Token" },
    { field: "total_tokens", label: "总 Token" },
  ],
};

const LEVEL_MAP: Record<string, LogLevel> = {
  trace: "debug",
  debug: "debug",
  info: "info",
  information: "info",
  notice: "info",
  ok: "info",
  warn: "warn",
  warning: "warn",
  error: "error",
  err: "error",
  fatal: "error",
  critical: "error",
};

export function normalizeLogCategory(raw: unknown): string {
  const value = typeof raw === "string" ? raw.trim().toLowerCase() : "";
  if (!value) return "system";
  return CATEGORY_MAP[value] ?? value;
}

export function normalizeLogLevel(raw: unknown): LogLevel {
  const value = typeof raw === "string" ? raw.trim().toLowerCase() : "";
  return LEVEL_MAP[value] ?? "info";
}

export function logCategoryLabel(category: string): string {
  const canonical = normalizeLogCategory(category);
  return LOG_CATEGORY_OPTIONS.find((option) => option.value === canonical)?.label ?? (category || "未知类别");
}

export function logLevelLabel(level: string): string {
  const canonical = normalizeLogLevel(level);
  return LOG_LEVEL_OPTIONS.find((option) => option.value === canonical)?.label ?? (level || "信息");
}

export interface LogItem {
  id: string;
  /** Epoch milliseconds (null when absent/unparseable). */
  time: number | null;
  category: string;
  level: LogLevel;
  event: string;
  message: string;
  project_id: string | null;
  session_id: string | null;
  task_id: string | null;
  /** Structured detail (object/array/string/null). */
  detail: unknown;
}

export interface LogListParams {
  project_id?: string | null;
  session_id?: string | null;
  task_id?: string | null;
  category?: string | null;
  level?: string | null;
  event?: string | null;
  q?: string | null;
  /** Epoch milliseconds. */
  since?: number | null;
  /** Epoch milliseconds. */
  until?: number | null;
  offset?: number;
  limit?: number;
  signal?: AbortSignal;
}

export interface LogListResponse {
  items: LogItem[];
  total: number;
  offset: number;
  limit: number;
  /** True when older logs remain beyond this page (backend-provided when available). */
  has_more: boolean;
}

export interface LogFacets {
  categories: string[];
  levels: string[];
  events: string[];
}

// ---------------------------------------------------------------------------
// Parsing helpers
// ---------------------------------------------------------------------------

function finiteNumber(value: unknown): number | undefined {
  if (typeof value === "number" && Number.isFinite(value)) return value;
  if (typeof value === "string" && value.trim() !== "") {
    const parsed = Number(value.trim());
    if (Number.isFinite(parsed)) return parsed;
  }
  return undefined;
}

function optionalString(value: unknown): string | null {
  if (typeof value !== "string") return null;
  const trimmed = value.trim();
  return trimmed || null;
}

export function normalizeLogTime(value: unknown): number | null {
  if (typeof value === "string") {
    const trimmed = value.trim();
    if (!trimmed) return null;
    const numeric = Number(trimmed);
    if (Number.isFinite(numeric)) return normalizeLogTime(numeric);
    const parsed = Date.parse(trimmed);
    return Number.isFinite(parsed) ? parsed : null;
  }
  const num = finiteNumber(value);
  if (num === undefined || num <= 0) return null;
  return Math.round(num < 1e11 ? num * 1000 : num);
}

export function normalizeLogItem(raw: unknown, index = 0): LogItem | null {
  if (!isRecord(raw)) return null;
  const event = optionalString(raw.event) ?? optionalString(raw.event_name) ?? optionalString(raw.name) ?? "";
  const message = optionalString(raw.message) ?? optionalString(raw.summary) ?? optionalString(raw.description) ?? "";
  const time = normalizeLogTime(raw.time ?? raw.timestamp ?? raw.created_at ?? raw.at);
  if (!event && !message && time === null) return null;
  const id = optionalString(raw.id) ?? `${time ?? 0}:${event}:${index}`;
  return {
    id,
    time,
    category: normalizeLogCategory(raw.category ?? raw.kind ?? raw.scope),
    level: normalizeLogLevel(raw.level ?? raw.severity),
    event,
    message,
    project_id: optionalString(raw.project_id),
    session_id: optionalString(raw.session_id),
    task_id: optionalString(raw.task_id),
    detail: raw.detail ?? raw.data ?? raw.details ?? null,
  };
}

export function normalizeLogList(raw: unknown): LogListResponse {
  const record = isRecord(raw) ? raw : {};
  const rawItems = Array.isArray(raw)
    ? raw
    : Array.isArray(record.items)
      ? record.items
      : Array.isArray(record.logs)
        ? record.logs
        : Array.isArray(record.entries)
          ? record.entries
          : [];
  const items: LogItem[] = [];
  rawItems.forEach((entry, index) => {
    const item = normalizeLogItem(entry, index);
    if (item) items.push(item);
  });
  const offset = Math.max(0, Math.round(finiteNumber(record.offset) ?? 0));
  const limit = Math.max(1, Math.round(finiteNumber(record.limit) ?? Math.max(items.length, 100)));
  const total = Math.max(0, Math.round(finiteNumber(record.total ?? record.count) ?? items.length));
  const hasMore = typeof record.has_more === "boolean" ? record.has_more : offset + items.length < total;
  return { items, total, offset, limit, has_more: hasMore };
}

export function normalizeLogFacets(raw: unknown): LogFacets {
  const record = isRecord(raw) ? raw : {};
  const list = (value: unknown): string[] => {
    if (Array.isArray(value)) {
      const out: string[] = [];
      for (const entry of value) {
        if (typeof entry === "string" && entry.trim()) out.push(entry.trim());
        else if (isRecord(entry) && typeof entry.value === "string" && entry.value.trim()) out.push(entry.value.trim());
      }
      return out;
    }
    if (isRecord(value)) return Object.keys(value);
    return [];
  };
  return {
    categories: list(record.categories ?? record.category),
    levels: list(record.levels ?? record.level),
    events: list(record.events ?? record.event),
  };
}

/** Flatten a log `detail` payload into key/value rows for the expanded row view. */
export function logDetailEntries(detail: unknown): Array<{ key: string; value: unknown }> {
  if (detail === null || detail === undefined) return [];
  if (typeof detail === "string") {
    const trimmed = detail.trim();
    if (!trimmed) return [];
    try {
      const parsed: unknown = JSON.parse(trimmed);
      if (isRecord(parsed)) return Object.entries(parsed).map(([key, value]) => ({ key, value }));
      if (Array.isArray(parsed)) return parsed.map((entry, index) => ({ key: String(index), value: entry }));
    } catch {
      // Plain text detail — show it as a single value row.
    }
    return [{ key: "detail", value: detail }];
  }
  if (Array.isArray(detail)) {
    return detail.map((entry, index) => ({ key: String(index), value: entry }));
  }
  if (isRecord(detail)) return Object.entries(detail).map(([key, value]) => ({ key, value }));
  return [{ key: "detail", value: detail }];
}

/** Render one log detail value as text (pretty JSON for structured values). */
export function logDetailValueText(value: unknown): string {
  if (value === null || value === undefined) return "—";
  if (typeof value === "string") return value || "—";
  if (typeof value === "number" || typeof value === "boolean") return String(value);
  return prettyJson(value);
}

export interface LogDetailDisplayEntry {
  /** Raw field key in `detail`. */
  key: string;
  /** Display label (Chinese for configured event fields, raw key otherwise). */
  label: string;
  value: unknown;
  /** Formatted value text for rendering. */
  text: string;
}

function formatLogDetailFieldValue(spec: LogDetailFieldSpec, value: unknown): string {
  if (spec.format === "bool") {
    if (value === true || value === "true") return "是";
    if (value === false || value === "false") return "否";
  } else if (spec.format === "ms") {
    const numeric =
      typeof value === "number" ? value : typeof value === "string" && value.trim() ? Number(value.trim()) : Number.NaN;
    if (Number.isFinite(numeric)) return `${Math.round(numeric)} ms`;
  } else if (spec.format === "action") {
    const raw = typeof value === "string" ? value.trim().toLowerCase() : "";
    if (raw === "denied") return "直接拒绝";
    if (raw === "requires_approval") return "转审批";
  }
  return logDetailValueText(value);
}

/**
 * Flatten and display log details with fixed field order/labels for known events
 * (`tool_call`, `scope_reject`, `risk_block`, `llm_request`); other events keep raw keys/order.
 */
export function logEventDetailEntries(event: string, detail: unknown): LogDetailDisplayEntry[] {
  const entries = logDetailEntries(detail);
  const specs = LOG_EVENT_DETAIL_ORDERS[event.trim().toLowerCase()];
  if (!specs) {
    return entries.map((entry) => ({
      key: entry.key,
      label: entry.key,
      value: entry.value,
      text: logDetailValueText(entry.value),
    }));
  }
  const used = new Set<number>();
  const out: LogDetailDisplayEntry[] = [];
  for (const spec of specs) {
    entries.forEach((entry, index) => {
      if (used.has(index) || entry.key !== spec.field) return;
      used.add(index);
      out.push({
        key: entry.key,
        label: spec.label,
        value: entry.value,
        text: formatLogDetailFieldValue(spec, entry.value),
      });
    });
  }
  entries.forEach((entry, index) => {
    if (used.has(index)) return;
    out.push({
      key: entry.key,
      label: entry.key,
      value: entry.value,
      text: logDetailValueText(entry.value),
    });
  });
  return out;
}

// ---------------------------------------------------------------------------
// API functions
// ---------------------------------------------------------------------------

async function requestJson<T>(path: string, init: RequestInit = {}): Promise<T> {
  let res: Response;
  try {
    res = await fetch(path, { cache: "no-store", ...init });
  } catch (error) {
    if (error instanceof Error && error.name === "AbortError") throw error;
    throw new ApiError(0, "无法连接后端服务");
  }
  if (!res.ok) {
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
    throw new ApiError(res.status, message);
  }
  try {
    return (await res.json()) as T;
  } catch {
    throw new ApiError(res.status, "后端返回了无法解析的数据");
  }
}

function appendLogFilters(search: URLSearchParams, params: LogListParams, includePaging: boolean): void {
  const projectId = params.project_id?.trim();
  if (projectId) search.set("project_id", projectId);
  const sessionId = params.session_id?.trim();
  if (sessionId) search.set("session_id", sessionId);
  const taskId = params.task_id?.trim();
  if (taskId) search.set("task_id", taskId);
  const category = params.category?.trim();
  if (category && category !== "all") search.set("category", normalizeLogCategory(category));
  const level = params.level?.trim();
  if (level && level !== "all") search.set("level", normalizeLogLevel(level));
  const event = params.event?.trim();
  if (event) search.set("event", event);
  const q = params.q?.trim();
  if (q) search.set("q", q);
  if (typeof params.since === "number" && Number.isFinite(params.since))
    search.set("since", String(Math.round(params.since)));
  if (typeof params.until === "number" && Number.isFinite(params.until))
    search.set("until", String(Math.round(params.until)));
  if (includePaging) {
    if (params.offset !== undefined && Number.isFinite(params.offset)) {
      search.set("offset", String(Math.max(0, Math.round(params.offset))));
    }
    if (params.limit !== undefined && Number.isFinite(params.limit)) {
      search.set("limit", String(Math.max(1, Math.round(params.limit))));
    }
  }
}

/** GET /api/logs — filtered, paginated log list. */
export async function listLogs(params: LogListParams = {}): Promise<LogListResponse> {
  const search = new URLSearchParams();
  appendLogFilters(search, params, true);
  const query = search.toString();
  const raw = await requestJson<unknown>(`/api/logs${query ? `?${query}` : ""}`, {
    headers: { Accept: "application/json" },
    signal: params.signal,
  });
  return normalizeLogList(raw);
}

/** GET /api/logs/facets — optional facet values (categories / levels / events). */
export async function getLogFacets(params: LogListParams = {}, signal?: AbortSignal): Promise<LogFacets> {
  const search = new URLSearchParams();
  appendLogFilters(search, { ...params, offset: undefined, limit: undefined, signal: undefined }, false);
  const query = search.toString();
  const raw = await requestJson<unknown>(`/api/logs/facets${query ? `?${query}` : ""}`, {
    headers: { Accept: "application/json" },
    signal,
  });
  return normalizeLogFacets(raw);
}

export interface LogDownload {
  blob: Blob;
  filename: string;
}

/** GET /api/logs/export — download logs matching the current filters. */
export async function exportLogs(params: LogListParams = {}): Promise<LogDownload> {
  const search = new URLSearchParams();
  appendLogFilters(search, params, false);
  const query = search.toString();
  let res: Response;
  try {
    res = await fetch(`/api/logs/export${query ? `?${query}` : ""}`, {
      cache: "no-store",
      headers: { Accept: "application/octet-stream" },
      signal: params.signal,
    });
  } catch (error) {
    if (error instanceof Error && error.name === "AbortError") throw error;
    throw new ApiError(0, "无法连接后端服务");
  }
  if (!res.ok) {
    let message = `请求失败（HTTP ${res.status}）`;
    try {
      const text = (await res.text()).trim();
      if (text) {
        try {
          const parsed: unknown = JSON.parse(text);
          message =
            isRecord(parsed) && typeof parsed.error === "string" && parsed.error.trim()
              ? parsed.error.trim()
              : text.slice(0, 300);
        } catch {
          message = text.slice(0, 300);
        }
      }
    } catch {
      // Ignore unreadable error bodies.
    }
    throw new ApiError(res.status, message);
  }
  let blob: Blob;
  try {
    blob = await res.blob();
  } catch {
    throw new ApiError(res.status, "导出响应读取失败");
  }
  return {
    blob,
    filename: parseAttachmentFilename(res.headers.get("content-disposition"), "logs-export.json"),
  };
}

export interface ClearLogsInput {
  project_id?: string | null;
  session_id?: string | null;
  /** Global clear — must not be combined with project_id / session_id. */
  all?: boolean;
  signal?: AbortSignal;
}

export interface ClearLogsResult {
  ok: boolean;
  deleted: number;
}

/** DELETE /api/logs — clear logs by project, session, or explicitly all. */
export async function clearLogs(input: ClearLogsInput): Promise<ClearLogsResult> {
  const projectId = input.project_id?.trim();
  const sessionId = input.session_id?.trim();
  const all = input.all === true;
  if (!projectId && !sessionId && !all) {
    throw new ApiError(400, "清空日志需要指定 project_id、session_id 或 all=true");
  }
  if (all && (projectId || sessionId)) {
    throw new ApiError(400, "all=true 不能与 project_id 或 session_id 同时使用");
  }
  const search = new URLSearchParams();
  if (projectId) search.set("project_id", projectId);
  if (sessionId) search.set("session_id", sessionId);
  if (all) search.set("all", "true");
  const query = search.toString();
  const raw = await requestJson<unknown>(`/api/logs?${query}`, {
    method: "DELETE",
    headers: { Accept: "application/json" },
    signal: input.signal,
  });
  const record = isRecord(raw) ? raw : {};
  return {
    ok: record.ok !== false,
    deleted: Math.max(0, Math.round(finiteNumber(record.deleted) ?? 0)),
  };
}

// ---------------------------------------------------------------------------
// SSE stream (/api/logs/stream)
// ---------------------------------------------------------------------------

export type LogStreamFrame = { type: "log"; log: LogItem } | { type: "clear" };

/** Parse one SSE `data:` payload into a typed frame (`hello` / heartbeats are ignored). */
export function parseLogStreamFrame(data: string): LogStreamFrame | null {
  const trimmed = data.trim();
  if (!trimmed || trimmed === "[DONE]") return null;
  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    return null;
  }
  if (!isRecord(parsed)) return null;
  const type = typeof parsed.type === "string" ? parsed.type.trim().toLowerCase() : "";
  if (type === "hello" || type === "heartbeat" || type === "ping") return null;
  if (type === "clear") return { type: "clear" };
  const candidate =
    parsed.record ?? parsed.log ?? (type === "log" ? (parsed.data ?? parsed.item) : undefined) ?? parsed;
  const log = normalizeLogItem(candidate);
  return log ? { type: "log", log } : null;
}

/** Parse one SSE `data:` payload into a log item (clear / hello frames return null). */
export function parseLogStreamEvent(data: string): LogItem | null {
  const frame = parseLogStreamFrame(data);
  return frame?.type === "log" ? frame.log : null;
}

export interface LogStreamHandlers {
  onEvent: (log: LogItem) => void;
  /** Current scope's logs were cleared on the server. */
  onClear?: () => void;
  onOpen?: () => void;
  onError?: () => void;
}

/** Open `/api/logs/stream` with the shared reconnecting EventSource wrapper. */
export function openLogStream(handlers: LogStreamHandlers, params: LogListParams = {}): () => void {
  const search = new URLSearchParams();
  appendLogFilters(
    search,
    { ...params, since: undefined, until: undefined, offset: undefined, limit: undefined },
    false,
  );
  const query = search.toString();
  return openReconnectingEventSource(`/api/logs/stream${query ? `?${query}` : ""}`, {
    onMessage: (data) => {
      const frame = parseLogStreamFrame(data);
      if (!frame) return;
      if (frame.type === "clear") handlers.onClear?.();
      else handlers.onEvent(frame.log);
    },
    onOpen: handlers.onOpen,
    onError: handlers.onError,
  });
}

/** Compact JSON helper exported for detail previews/tests. */
export function compactLogDetail(value: unknown): string {
  return typeof value === "string" ? value : stringifyCompact(value);
}
