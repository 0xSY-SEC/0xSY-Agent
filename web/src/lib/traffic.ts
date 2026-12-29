// Types, fetch helpers, and native EventSource stream helper for the Burp-style traffic view.

import { ApiError } from "./api";
import { sniffImageMime } from "./traffic-packet";
import { isRecord } from "./utils";

export type { SupportedImageMime } from "./traffic-packet";
export { sniffImageMime } from "./traffic-packet";

export type TrafficState = "pending" | "complete" | "failed";
export type TrafficBodyEncoding = "text" | "base64";
/** Capture origin of a traffic entry. */
export type TrafficSource = "browser" | "agent" | "repeater";
/** Client-side traffic-page source filter (`"all"` = no source filter). */
export type TrafficSourceFilter = "all" | TrafficSource;

export interface TrafficSummary {
  id: number;
  key: string;
  /** Epoch milliseconds. */
  time: number;
  method: string;
  url: string;
  host: string;
  /** Path + query. */
  path: string;
  status: number | null;
  status_text: string | null;
  mime: string | null;
  /** Legacy compatibility size (old backends only send this; prefer body_bytes via trafficBodyBytes). */
  size: number;
  /** Decoded response body bytes (new backend); absent on old responses (fall back to `size`). */
  body_bytes?: number;
  /** Wire / content-encoding transfer bytes (new backend); absent on old responses (fall back to `size`). */
  wire_bytes?: number;
  duration_ms: number | null;
  ttfb_ms: number | null;
  resource_type: string | null;
  state: TrafficState;
  /** Owning chat session id (E2 browser instance pool); null/absent for unscoped entries. */
  session_id?: string | null;
  /**
   * Owning project id. `null` = captured without a project (shown as 未归属 when viewing all
   * projects); `undefined` = backend predates project ownership and omitted the field.
   */
  project_id?: string | null;
  /** Browser instance pool key. */
  instance_key?: string | null;
  /** `"browser"` (default), `"agent"` (web_fetch / bash proxy), or `"repeater"`. */
  source?: TrafficSource;
  /** Caller / agent that produced the traffic: `"main"` for main Agent, subagent id/type, `"{caller_id}:web-fetch"` / `"{caller_id}:bash-proxy"` for Agent tool traffic, or null. */
  owner?: string | null;
  /** Browser tab target id. */
  tab_id?: string | null;
}

export interface TrafficMessageBody {
  headers: Record<string, string>;
  body: string | null;
  body_encoding: TrafficBodyEncoding;
  body_truncated: boolean;
  /** True when the capture backend could not provide the body (e.g. missing request postData). */
  body_unavailable?: boolean;
  /** True when the captured body is incomplete (e.g. CDP omitted multipart file-content bytes). */
  body_partial?: boolean;
}

/** Backend cap on retained WebSocket frames per entry (`MAX_WS_FRAMES_PER_ENTRY`); older frames are dropped. */
export const MAX_WS_FRAMES = 500;

export interface TrafficWsFrame {
  time: number;
  direction: "sent" | "received";
  opcode: number;
  data: string;
  /** True when the frame payload was truncated at capture time. */
  truncated?: boolean;
}

export interface TrafficDetail extends TrafficSummary {
  request: TrafficMessageBody | null;
  response: TrafficMessageBody | null;
  error: string | null;
  /** WebSocket frames (empty array for non-WS entries). */
  frames: TrafficWsFrame[];
  /** Original entry id when this entry was produced by Repeater replay. */
  replayed_from: number | null;
  source: TrafficSource;
}

export type TrafficStreamAction = "new" | "update" | "clear";

export interface TrafficStreamEvent {
  type: "traffic";
  action: TrafficStreamAction;
  entry?: TrafficSummary;
}

export interface TrafficListResponse {
  entries: TrafficSummary[];
  next: number;
  /** Full match count before `limit` (newer backends). */
  total?: number;
  /** True when matching entries were omitted by `limit` (newer backends). */
  hasMore?: boolean;
  /** Number of matching entries omitted by `limit` (newer backends). */
  skipped?: number;
}

/** Server-side traffic filter params shared by `GET /api/traffic` and `/api/traffic/stream`. */
export interface TrafficFilterParams {
  method?: string;
  /** Numeric HTTP status code only (never `2xx` or `failed` — status class filtering is client-side). */
  status?: number;
  host?: string;
  q?: string;
  /** Exact session_id filter. */
  session_id?: string | null;
  /** Exact project scope; omit for all projects. */
  project_id?: string | null;
  /** Select entries without project ownership (`?unassigned=true`; takes precedence over project_id). */
  unassigned?: boolean;
  /** Exact caller / agent owner filter. */
  owner?: string | null;
  /** Exact traffic source filter (`browser` | `agent` | `repeater`). */
  source?: string | null;
}

export interface TrafficListParams extends TrafficFilterParams {
  since?: number;
  limit?: number;
  signal?: AbortSignal;
}

/** Filter params accepted by `GET /api/traffic/stream`. */
export type TrafficStreamParams = TrafficFilterParams;

/**
 * Append the shared traffic filter query params. Both the list snapshot and the SSE stream use
 * this so their scoping semantics (`unassigned` precedence, trimming) can never drift apart.
 */
function appendTrafficFilterParams(search: URLSearchParams, params: TrafficFilterParams): void {
  if (params.method?.trim()) search.set("method", params.method.trim());
  if (params.status !== undefined && Number.isFinite(params.status)) search.set("status", String(params.status));
  if (params.host?.trim()) search.set("host", params.host.trim());
  if (params.q?.trim()) search.set("q", params.q.trim());
  if (params.session_id?.trim()) search.set("session_id", params.session_id.trim());
  const projectId = params.project_id?.trim();
  if (params.unassigned || projectId === "unassigned") {
    search.set("unassigned", "true");
  } else if (projectId) {
    search.set("project_id", projectId);
  }
  if (params.owner?.trim()) search.set("owner", params.owner.trim());
  if (params.source?.trim()) search.set("source", params.source.trim());
}

/** Build the `/api/traffic/stream` URL with the shared filter query params. */
export function trafficStreamUrl(params: TrafficStreamParams = {}): string {
  const search = new URLSearchParams();
  appendTrafficFilterParams(search, params);
  const query = search.toString();
  return query ? `/api/traffic/stream?${query}` : "/api/traffic/stream";
}

async function requestJson<T>(path: string, init?: RequestInit): Promise<T> {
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
            message = text.slice(0, 200);
          }
        } catch {
          message = text.slice(0, 200);
        }
      }
    } catch {
      // Ignore body read failures; keep default message.
    }
    throw new ApiError(res.status, message);
  }
  try {
    return (await res.json()) as T;
  } catch {
    throw new ApiError(res.status, "后端返回了无法解析的数据");
  }
}

function nullableNumber(value: unknown): number | null {
  return typeof value === "number" && Number.isFinite(value) ? value : null;
}

function nullableString(value: unknown): string | null {
  return typeof value === "string" ? value : null;
}

function normalizeState(raw: unknown, status: number | null): TrafficState {
  if (raw === "pending" || raw === "complete" || raw === "failed") return raw;
  if (status === null) return "pending";
  return "complete";
}

/** Normalize a backend `source` value to a known source bucket (missing / unknown → `"browser"`). */
export function normalizeTrafficSource(raw: unknown): TrafficSource {
  const value = typeof raw === "string" ? raw.trim().toLowerCase() : "";
  if (value === "agent") return "agent";
  if (value === "repeater") return "repeater";
  return "browser";
}

export function normalizeTrafficSummary(raw: unknown): TrafficSummary | null {
  if (!isRecord(raw)) return null;
  const id = nullableNumber(raw.id);
  if (id === null) return null;
  const status = nullableNumber(raw.status);
  const bodyBytes = nullableNumber(raw.body_bytes);
  const wireBytes = nullableNumber(raw.wire_bytes);
  const size = nullableNumber(raw.size) ?? bodyBytes ?? 0;
  return {
    id,
    key: typeof raw.key === "string" ? raw.key : String(id),
    time: nullableNumber(raw.time) ?? 0,
    method: typeof raw.method === "string" && raw.method ? raw.method : "GET",
    url: typeof raw.url === "string" ? raw.url : "",
    host: typeof raw.host === "string" ? raw.host : "",
    path: typeof raw.path === "string" ? raw.path : "/",
    status,
    status_text: nullableString(raw.status_text),
    mime: nullableString(raw.mime),
    size,
    body_bytes: bodyBytes ?? size,
    wire_bytes: wireBytes ?? size,
    duration_ms: nullableNumber(raw.duration_ms),
    ttfb_ms: nullableNumber(raw.ttfb_ms),
    resource_type: nullableString(raw.resource_type),
    state: normalizeState(raw.state, status),
    session_id: nullableString(raw.session_id),
    project_id: typeof raw.project_id === "string" ? raw.project_id : raw.project_id === null ? null : undefined,
    instance_key: nullableString(raw.instance_key),
    source: normalizeTrafficSource(raw.source),
    owner: nullableString(raw.owner),
    tab_id: nullableString(raw.tab_id),
  };
}

function normalizeMessageBody(raw: unknown): TrafficMessageBody | null {
  if (!isRecord(raw)) return null;
  const headers: Record<string, string> = {};
  if (isRecord(raw.headers)) {
    for (const [key, value] of Object.entries(raw.headers)) {
      if (typeof value === "string") headers[key] = value;
      else if (value !== undefined && value !== null) headers[key] = String(value);
    }
  }
  return {
    headers,
    body: nullableString(raw.body),
    body_encoding: raw.body_encoding === "base64" || raw.bodyEncoding === "base64" ? "base64" : "text",
    body_truncated: Boolean(raw.body_truncated ?? raw.bodyTruncated),
    body_unavailable: Boolean(raw.body_unavailable ?? raw.bodyUnavailable),
    body_partial: Boolean(raw.body_partial ?? raw.bodyPartial),
  };
}

function normalizeWsFrames(raw: unknown): TrafficWsFrame[] {
  if (!Array.isArray(raw)) return [];
  const frames: TrafficWsFrame[] = [];
  for (const item of raw) {
    if (!isRecord(item)) continue;
    frames.push({
      time: nullableNumber(item.time) ?? 0,
      direction: item.direction === "received" ? "received" : "sent",
      opcode: nullableNumber(item.opcode) ?? 1,
      data: typeof item.data === "string" ? item.data : "",
      truncated: Boolean(item.truncated),
    });
  }
  return frames;
}

export function normalizeTrafficDetail(raw: unknown): TrafficDetail | null {
  const summary = normalizeTrafficSummary(raw);
  if (!summary || !isRecord(raw)) return null;
  return {
    ...summary,
    source: normalizeTrafficSource(summary.source),
    request: normalizeMessageBody(raw.request),
    response: normalizeMessageBody(raw.response),
    error: nullableString(raw.error),
    frames: normalizeWsFrames(raw.frames),
    replayed_from: nullableNumber(raw.replayed_from),
  };
}

/** GET /api/traffic — returns entries sorted by id descending (newest first). */
export async function fetchTraffic(params: TrafficListParams = {}): Promise<TrafficListResponse> {
  const search = new URLSearchParams();
  if (params.since !== undefined && Number.isFinite(params.since)) search.set("since", String(params.since));
  if (params.limit !== undefined && Number.isFinite(params.limit)) search.set("limit", String(params.limit));
  appendTrafficFilterParams(search, params);
  const query = search.toString();
  const path = query ? `/api/traffic?${query}` : "/api/traffic";

  const data = await requestJson<unknown>(path, {
    headers: { Accept: "application/json" },
    signal: params.signal,
  });
  const record = isRecord(data) ? data : {};
  const rawEntries = Array.isArray(record.entries) ? record.entries : [];
  const entries: TrafficSummary[] = [];
  for (const item of rawEntries) {
    const normalized = normalizeTrafficSummary(item);
    if (normalized) entries.push(normalized);
  }
  entries.sort((a, b) => b.id - a.id);
  const next = nullableNumber(record.next) ?? (entries.length > 0 ? entries[0].id : 0);
  const total = nullableNumber(record.total);
  const skipped = nullableNumber(record.skipped);
  const hasMoreRaw = record.has_more ?? record.hasMore;
  const hasMore = typeof hasMoreRaw === "boolean" ? hasMoreRaw : skipped !== null ? skipped > 0 : undefined;
  return {
    entries,
    next,
    ...(total !== null ? { total } : {}),
    ...(skipped !== null ? { skipped } : {}),
    ...(hasMore !== undefined ? { hasMore } : {}),
  };
}

/** Ownership scope for single-entry traffic calls (mirrors the backend query params). */
export interface TrafficEntryScope {
  /** Project the entry must belong to; `"unassigned"` selects entries without a project. */
  project_id?: string | null;
  /** Session the entry must belong to. */
  session_id?: string | null;
}

/** Scope derived from an entry/detail the client already holds, so detail refetches stay inside it. */
export function trafficEntryScope(entry: {
  project_id?: string | null;
  session_id?: string | null;
}): TrafficEntryScope {
  const projectId = entry.project_id?.trim();
  if (projectId) return { project_id: projectId };
  const sessionId = entry.session_id?.trim();
  return sessionId ? { session_id: sessionId } : { project_id: "unassigned" };
}

function trafficScopeQuery(scope?: TrafficEntryScope): string {
  const search = new URLSearchParams();
  const projectId = scope?.project_id?.trim();
  if (projectId === "unassigned") search.set("unassigned", "true");
  else if (projectId) search.set("project_id", projectId);
  const sessionId = scope?.session_id?.trim();
  if (sessionId) search.set("session_id", sessionId);
  const query = search.toString();
  return query ? `?${query}` : "";
}

/**
 * GET /api/traffic/{id} — throws ApiError(404) for unknown ids. With `scope` the backend also
 * answers 404 for an entry outside that project/session (it never reveals that it exists).
 */
export async function fetchTrafficDetail(
  id: number,
  signal?: AbortSignal,
  scope?: TrafficEntryScope,
): Promise<TrafficDetail> {
  const path = `/api/traffic/${encodeURIComponent(String(id))}${trafficScopeQuery(scope)}`;
  const data = await requestJson<unknown>(path, {
    headers: { Accept: "application/json" },
    signal,
  });
  const detail = normalizeTrafficDetail(data);
  if (!detail) throw new ApiError(500, "响应详情格式无效");
  return detail;
}

export interface ClearTrafficParams {
  /** Explicitly clear every captured entry (`?all=true`); takes precedence over scoped fields. */
  all?: boolean;
  /** Restrict deletion to one project (`?project_id=...`). */
  projectId?: string | null;
  /** Snake-case alias for {@link projectId} (mirrors the query param naming). */
  project_id?: string | null;
  /** Restrict deletion to one session (`?session_id=...`). */
  sessionId?: string | null;
  /** Snake-case alias for {@link sessionId}. */
  session_id?: string | null;
  signal?: AbortSignal;
}

export interface ClearTrafficResult {
  ok: boolean;
  /** Number of removed entries reported by the backend (`0` when omitted by older backends). */
  deleted: number;
}

/**
 * DELETE /api/traffic — requires an explicit scope (`all=true`, `project_id`, or `session_id`);
 * the backend rejects an unscoped clear with 400.
 */
export async function clearTraffic(options: ClearTrafficParams = {}): Promise<ClearTrafficResult> {
  const search = new URLSearchParams();
  if (options.all) {
    search.set("all", "true");
  } else {
    const projectId = (options.projectId ?? options.project_id)?.trim();
    const sessionId = (options.sessionId ?? options.session_id)?.trim();
    if (projectId && projectId !== "unassigned") search.set("project_id", projectId);
    if (sessionId) search.set("session_id", sessionId);
  }
  const query = search.toString();
  if (!query) {
    throw new ApiError(400, "清空流量必须指定 projectId、sessionId 或 all=true");
  }
  const data = await requestJson<{ ok?: unknown; deleted?: unknown }>(`/api/traffic?${query}`, {
    method: "DELETE",
    headers: { Accept: "application/json" },
    signal: options.signal,
  });
  const deleted = typeof data?.deleted === "number" && Number.isFinite(data.deleted) ? data.deleted : 0;
  return { ok: Boolean(data?.ok ?? true), deleted };
}

// ---------------------------------------------------------------------------
// Repeater replay & export helpers
// ---------------------------------------------------------------------------

export type TrafficReplayVia = "reqwest" | "browser";

export interface TrafficReplayRequest {
  id?: number;
  method?: string;
  url?: string;
  headers?: Record<string, string>;
  body?: string | null;
  /** Encoding of an explicit `body` string (`"text"` default; `"base64"` decodes to raw bytes). */
  body_encoding?: TrafficBodyEncoding;
  follow_redirects?: boolean;
  timeout_ms?: number;
  insecure_tls?: boolean;
  via?: TrafficReplayVia;
}

export interface TrafficReplayResponse {
  status: number;
  status_text: string | null;
  headers: Record<string, string>;
  body: string | null;
  body_encoding: TrafficBodyEncoding;
  body_truncated: boolean;
  duration_ms: number | null;
}

export interface TrafficReplayResult {
  entry_id: number;
  replayed_from: number | null;
  response: TrafficReplayResponse;
}

/** POST /api/traffic/replay — throws ApiError(403 SSRF / 400 / 404 / 502) with the backend `error` message. */
export async function replayTraffic(payload: TrafficReplayRequest, signal?: AbortSignal): Promise<TrafficReplayResult> {
  const raw = await requestJson<unknown>("/api/traffic/replay", {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json" },
    body: JSON.stringify(payload),
    signal,
  });
  if (!isRecord(raw) || !isRecord(raw.response)) throw new ApiError(500, "重放响应格式无效");
  const r = raw.response;
  const headers: Record<string, string> = {};
  if (isRecord(r.headers)) {
    for (const [k, v] of Object.entries(r.headers)) {
      if (typeof v === "string") headers[k] = v;
      else if (v !== undefined && v !== null) headers[k] = String(v);
    }
  }
  return {
    entry_id: nullableNumber(raw.entry_id) ?? 0,
    replayed_from: nullableNumber(raw.replayed_from),
    response: {
      status: nullableNumber(r.status) ?? 0,
      status_text: nullableString(r.status_text),
      headers,
      body: nullableString(r.body),
      body_encoding: r.body_encoding === "base64" ? "base64" : "text",
      body_truncated: Boolean(r.body_truncated),
      duration_ms: nullableNumber(r.duration_ms),
    },
  };
}

export type TrafficExportFormat = "curl" | "python" | "har";

/**
 * `GET /api/traffic/{id}/export?format=curl|python|har` JSON endpoint URL. Pass `scope` to keep
 * the export inside the caller's project/session (the backend answers 404 outside it).
 */
export function trafficEntryExportUrl(
  id: number,
  format: TrafficExportFormat = "har",
  scope?: TrafficEntryScope,
): string {
  return `/api/traffic/${encodeURIComponent(String(id))}/export?format=${encodeURIComponent(format)}${trafficScopeQuery(scope).replace(/^\?/, "&")}`;
}

/** Single-entry HAR export JSON endpoint URL (`{format, content}`). */
export function trafficEntryHarDownloadUrl(id: number, scope?: TrafficEntryScope): string {
  return trafficEntryExportUrl(id, "har", scope);
}

/** GET /api/traffic/{id}/export?format=curl|python|har */
export async function fetchTrafficExport(
  id: number,
  format: TrafficExportFormat,
  signal?: AbortSignal,
  scope?: TrafficEntryScope,
): Promise<{ format: string; content: string }> {
  const data = await requestJson<{ format?: unknown; content?: unknown }>(trafficEntryExportUrl(id, format, scope), {
    headers: { Accept: "application/json" },
    signal,
  });
  return {
    format: typeof data.format === "string" ? data.format : format,
    content: typeof data.content === "string" ? data.content : "",
  };
}

export interface TrafficHarDownloadParams {
  sessionId?: string | null;
  /** Project scope for the export; omit for all projects. */
  projectId?: string | null;
  /** Export only entries without project ownership (`?unassigned=true`; takes precedence over projectId). */
  unassigned?: boolean;
  owner?: string | null;
  /** Exact traffic source filter (`browser` | `agent` | `repeater`). */
  source?: string | null;
  method?: string | null;
  /** Exact numeric HTTP status code only (`2xx`/`failed` classes are client-side). */
  status?: number | string | null;
  host?: string | null;
  q?: string | null;
}

/**
 * Download URL for HAR export (`/api/traffic/export.har`, `Content-Disposition: attachment`).
 * Accepts either a legacy session id string or a filter params object; only clean values are
 * forwarded as query parameters (`session_id`, `project_id`, `unassigned`, `owner`, `source`,
 * `method`, `status`, `host`, `q`).
 */
export function trafficHarDownloadUrl(opts?: TrafficHarDownloadParams | string | null): string {
  const search = new URLSearchParams();
  if (typeof opts === "string") {
    const sid = opts.trim();
    if (sid) search.set("session_id", sid);
  } else if (opts) {
    const sid = opts.sessionId?.trim();
    if (sid) search.set("session_id", sid);
    const projectId = opts.projectId?.trim();
    if (opts.unassigned || projectId === "unassigned") {
      search.set("unassigned", "true");
    } else if (projectId) {
      search.set("project_id", projectId);
    }
    const owner = opts.owner?.trim();
    if (owner) search.set("owner", owner);
    const method = opts.method?.trim();
    if (method) search.set("method", method);
    const status = opts.status === null || opts.status === undefined ? "" : String(opts.status).trim();
    if (/^\d+$/.test(status)) search.set("status", status);
    const host = opts.host?.trim();
    if (host) search.set("host", host);
    const q = opts.q?.trim();
    if (q) search.set("q", q);
    const source = opts.source?.trim();
    if (source) search.set("source", source);
  }
  const query = search.toString();
  return query ? `/api/traffic/export.har?${query}` : "/api/traffic/export.har";
}

/** Default backend snapshot limit (`GET /api/traffic?limit=...`; backend default/cap is 500/2000). */
export const TRAFFIC_RECENT_LIMIT = 500;

const BODY_EXPECTED_CONTENT_TYPES = [
  "multipart/form-data",
  "application/x-www-form-urlencoded",
  "application/json",
  "application/octet-stream",
];

/**
 * True when a request probably had a body but the captured body is `null` (old record / missing
 * postData) and no explicit `body_unavailable` flag was set. Method-based rules (POST/PUT/PATCH)
 * and body-bearing headers (Content-Type / Content-Length > 0) are treated as hints, not proof.
 */
export function isTrafficRequestBodyLikelyUncaptured(detail: Pick<TrafficDetail, "method" | "request">): boolean {
  const body = detail.request?.body;
  if (body !== null && body !== undefined) return false;
  if (detail.request?.body_unavailable) return false;
  const method = (detail.method || "").toUpperCase();
  if (method === "POST" || method === "PUT" || method === "PATCH") return true;
  const headers = detail.request?.headers;
  if (!headers) return false;
  const contentType = headerValueCI(headers, "content-type")?.toLowerCase() ?? "";
  if (BODY_EXPECTED_CONTENT_TYPES.some((type) => contentType.includes(type)) || contentType.includes("+json")) {
    return true;
  }
  const contentLength = headerValueCI(headers, "content-length");
  if (contentLength) {
    const parsed = Number(contentLength.trim());
    if (Number.isFinite(parsed) && parsed > 0) return true;
  }
  return false;
}

/** Parse one SSE `data:` payload into a typed traffic stream event. */
export function parseTrafficStreamEvent(data: string): TrafficStreamEvent | null {
  const trimmed = data.trim();
  if (!trimmed || trimmed === "[DONE]") return null;
  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    return null;
  }
  if (!isRecord(parsed) || parsed.type !== "traffic") return null;
  const action = parsed.action;
  if (action !== "new" && action !== "update" && action !== "clear") return null;
  const entry = normalizeTrafficSummary(parsed.entry);
  if ((action === "new" || action === "update") && !entry) return null;
  return { type: "traffic", action, ...(entry ? { entry } : {}) };
}

export interface TrafficStreamHandlers {
  onEvent: (event: TrafficStreamEvent) => void;
  onOpen?: () => void;
  onError?: () => void;
}

/**
 * Open `/api/traffic/stream` with native EventSource (same-origin GET, auto-reconnect handled by
 * the browser). Filter params are sent as query parameters so the server scopes live events and
 * resync snapshots; omitting them keeps the legacy global stream. Returns a disposer that closes
 * the EventSource.
 */
export function openTrafficStream(handlers: TrafficStreamHandlers, params: TrafficStreamParams = {}): () => void {
  if (typeof EventSource === "undefined") {
    handlers.onError?.();
    return () => {};
  }
  const source = new EventSource(trafficStreamUrl(params));
  const handleMessage = (event: MessageEvent<string>) => {
    if (typeof event.data !== "string") return;
    const parsed = parseTrafficStreamEvent(event.data);
    if (parsed) handlers.onEvent(parsed);
  };
  source.onopen = () => handlers.onOpen?.();
  source.onerror = () => handlers.onError?.();
  source.onmessage = handleMessage;
  // Tolerate servers that emit named `event: traffic` frames in addition to unnamed ones.
  source.addEventListener("traffic", handleMessage as EventListener);
  return () => {
    source.onopen = null;
    source.onerror = null;
    source.onmessage = null;
    source.removeEventListener("traffic", handleMessage as EventListener);
    source.close();
  };
}

// ---------------------------------------------------------------------------
// Presentation & client-side filtering helpers
// ---------------------------------------------------------------------------

/** Client-side retention cap so very long captures stay responsive. */
export const MAX_TRAFFIC_ENTRIES = 2000;

/**
 * Merge (upsert by id) summaries into the canonical newest-first list, capped at
 * MAX_TRAFFIC_ENTRIES. Use for incremental SSE events only — snapshots / resyncs must use
 * {@link replaceTrafficSummaries} so deleted or out-of-scope records are not kept.
 */
export function upsertTrafficSummaries(prev: TrafficSummary[], incoming: TrafficSummary[]): TrafficSummary[] {
  if (incoming.length === 0) return prev;
  const map = new Map<number, TrafficSummary>();
  for (const entry of prev) map.set(entry.id, entry);
  for (const entry of incoming) map.set(entry.id, entry);
  const list = Array.from(map.values()).sort((a, b) => b.id - a.id);
  return list.length > MAX_TRAFFIC_ENTRIES ? list.slice(0, MAX_TRAFFIC_ENTRIES) : list;
}

/**
 * Replace the list with a server snapshot (deduped by id, newest first, capped). Unlike
 * {@link upsertTrafficSummaries}, records absent from `incoming` are dropped so a resync or
 * scope switch never accumulates a union of old and new data.
 */
export function replaceTrafficSummaries(incoming: TrafficSummary[]): TrafficSummary[] {
  if (incoming.length === 0) return [];
  const map = new Map<number, TrafficSummary>();
  for (const entry of incoming) map.set(entry.id, entry);
  const list = Array.from(map.values()).sort((a, b) => b.id - a.id);
  return list.length > MAX_TRAFFIC_ENTRIES ? list.slice(0, MAX_TRAFFIC_ENTRIES) : list;
}

/** Decoded body byte count; falls back to legacy `size` when `body_bytes` is absent (old backend). */
export function trafficBodyBytes(entry: Pick<TrafficSummary, "body_bytes" | "size">): number {
  const value = entry.body_bytes;
  return typeof value === "number" && Number.isFinite(value) ? value : entry.size;
}

/** Wire / encoded transfer byte count; falls back to legacy `size` when `wire_bytes` is absent. */
export function trafficWireBytes(entry: Pick<TrafficSummary, "wire_bytes" | "size">): number {
  const value = entry.wire_bytes;
  return typeof value === "number" && Number.isFinite(value) ? value : entry.size;
}

/** Human-friendly byte count: `123 B`, `1.5 KB`, `2.3 MB`. */
export function formatBytes(size: number): string {
  if (!Number.isFinite(size) || size < 0) return "—";
  if (size < 1024) return `${Math.round(size)} B`;
  if (size < 1024 * 1024) {
    const kb = size / 1024;
    return `${kb < 10 ? kb.toFixed(1) : Math.round(kb)} KB`;
  }
  const mb = size / (1024 * 1024);
  return `${mb < 10 ? mb.toFixed(1) : Math.round(mb)} MB`;
}

/** Local HH:MM:SS for the Time column. */
export function formatClockTime(ms: number): string {
  if (!Number.isFinite(ms) || ms <= 0) return "—";
  const d = new Date(ms);
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

/** Subtle per-method badge palette. */
export function methodBadgeClass(method: string): string {
  switch ((method || "").toUpperCase()) {
    case "WS":
      return "border-indigo-500/25 bg-indigo-500/10 text-indigo-700 dark:text-indigo-300";
    case "GET":
      return "border-teal-500/25 bg-teal-500/10 text-teal-700 dark:text-teal-300";
    case "POST":
      return "border-blue-500/25 bg-blue-500/10 text-blue-700 dark:text-blue-300";
    case "PUT":
      return "border-amber-500/25 bg-amber-500/10 text-amber-700 dark:text-amber-300";
    case "PATCH":
      return "border-violet-500/25 bg-violet-500/10 text-violet-700 dark:text-violet-300";
    case "DELETE":
      return "border-red-500/25 bg-red-500/10 text-red-700 dark:text-red-300";
    default:
      return "border-border bg-muted/50 text-muted-foreground";
  }
}

/** Status text colour by class (2xx green / 3xx blue / 4xx amber / 5xx red). */
export function statusColorClass(status: number | null): string {
  if (status === null) return "text-muted-foreground";
  if (status === 101) return "text-indigo-600 dark:text-indigo-400";
  if (status >= 200 && status < 300) return "text-emerald-600 dark:text-emerald-400";
  if (status >= 300 && status < 400) return "text-blue-600 dark:text-blue-400";
  if (status >= 400 && status < 500) return "text-amber-600 dark:text-amber-400";
  if (status >= 500) return "text-red-600 dark:text-red-400";
  return "text-muted-foreground";
}

/** Select options for the traffic source filter (All / Browser / Agent / Repeater). */
export const TRAFFIC_SOURCE_FILTER_OPTIONS: ReadonlyArray<{ value: TrafficSourceFilter; label: string }> = [
  { value: "all", label: "全部来源" },
  { value: "browser", label: "浏览器" },
  { value: "agent", label: "Agent" },
  { value: "repeater", label: "Repeater" },
];

/** Human label for a traffic source (`browser` → 浏览器, `agent` → Agent, `repeater` → 重放). */
export function trafficSourceLabel(source?: string | null): string {
  switch (normalizeTrafficSource(source)) {
    case "agent":
      return "Agent";
    case "repeater":
      return "重放";
    default:
      return "浏览器";
  }
}

/** Badge colour classes for a traffic source (browser neutral / agent emerald / repeater amber). */
export function trafficSourceBadgeClass(source?: string | null): string {
  switch (normalizeTrafficSource(source)) {
    case "agent":
      return "border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300";
    case "repeater":
      return "border-amber-500/30 bg-amber-500/10 text-amber-700 dark:text-amber-300";
    default:
      return "border-border bg-muted/50 text-muted-foreground";
  }
}

/** Tooltip description for a traffic source badge. */
export function trafficSourceTitle(source?: string | null, owner?: string | null): string {
  const ownerSuffix = owner ? ` · ${formatTrafficOwnerLabel(owner)}` : "";
  switch (normalizeTrafficSource(source)) {
    case "agent":
      return owner ? `Agent 工具流量${ownerSuffix}` : "Agent 工具流量（web_fetch / bash 代理）";
    case "repeater":
      return "Repeater 重放产生";
    default:
      return `浏览器捕获的流量${ownerSuffix}`;
  }
}

/** Lowercased source/alias search tokens (agent also hints web_fetch / bash proxy from `owner`). */
export function trafficSourceSearchTokens(source?: string | null, owner?: string | null): string[] {
  const kind = normalizeTrafficSource(source);
  const tokens = [typeof source === "string" && source.trim() ? source.trim().toLowerCase() : kind];
  if (kind === "agent") {
    const parsed = owner ? parseTrafficOwner(owner) : null;
    if (parsed?.suffix === "web-fetch") {
      tokens.push("web_fetch", "web-fetch");
    } else if (parsed?.suffix === "bash-proxy") {
      tokens.push("bash", "bash-proxy", "代理");
    } else {
      tokens.push("web_fetch", "web-fetch", "bash", "bash-proxy", "代理");
    }
  } else if (kind === "repeater") {
    tokens.push("repeater", "重放");
  } else {
    tokens.push("browser", "浏览器");
  }
  return Array.from(new Set(tokens));
}

/**
 * Whether a search query matches the entry's source/owner aliases. Matched by token prefix so a
 * query like "ws" cannot match every "browser" entry (mirrors the backend `q` source prefix rule).
 */
export function trafficSourceMatchesQuery(
  source: string | null | undefined,
  owner: string | null | undefined,
  query: string,
): boolean {
  const needle = query.trim().toLowerCase();
  if (!needle) return true;
  return trafficSourceSearchTokens(source, owner).some((token) => token.startsWith(needle));
}

const STATIC_RESOURCE_TYPES = new Set(["image", "stylesheet", "font", "media"]);
const STATIC_EXT_RE =
  /\.(png|jpe?g|gif|webp|ico|svg|bmp|avif|css|woff2?|ttf|otf|eot|mp4|webm|ogg|mp3|wav|m4a|mov)(?:$|\?)/i;

const TRAFFIC_OWNER_TOOL_LABELS = new Map<string, string>([
  ["web-fetch", "web_fetch"],
  ["bash-proxy", "bash 代理"],
]);

function parseTrafficOwner(owner: string): { caller: string; tool: string; suffix: string } | null {
  const separator = owner.lastIndexOf(":");
  if (separator <= 0) return null;
  const suffix = owner.slice(separator + 1);
  const tool = TRAFFIC_OWNER_TOOL_LABELS.get(suffix);
  return tool ? { caller: owner.slice(0, separator), tool, suffix } : null;
}

/** Human label for an `owner` value in dropdowns (`main` → 主 Agent; `main:web-fetch` → 主 Agent · web_fetch). */
export function formatTrafficOwnerLabel(owner: string): string {
  if (owner === "main") return "主 Agent";
  const parsed = parseTrafficOwner(owner);
  if (parsed) return `${parsed.caller === "main" ? "主 Agent" : parsed.caller} · ${parsed.tool}`;
  return owner;
}

/** Short compact owner label for inline badges (`main` stays `main`, long ids shorten). */
export function shortTrafficOwner(owner: string, maxLen = 10): string {
  if (owner === "main") return "main";
  const parsed = parseTrafficOwner(owner);
  if (parsed) return `${parsed.caller}:${parsed.tool}`;
  const chars = Array.from(owner);
  return chars.length > maxLen ? `${chars.slice(0, maxLen).join("")}…` : owner;
}

/** Distinct dot colour per caller source (main Agent vs subagent / other). */
export function trafficOwnerDotClass(owner?: string | null): string {
  if (!owner) return "bg-muted-foreground/40";
  const parsed = parseTrafficOwner(owner);
  if (owner === "main" || parsed?.caller === "main") return "bg-sky-500";
  return "bg-violet-500";
}

/** True for WebSocket connection entries (`resource_type === "WebSocket"` or `method === "WS"`). */
export function isWebSocketTraffic(entry: Pick<TrafficSummary, "resource_type" | "method">): boolean {
  return (
    entry.resource_type?.toLowerCase() === "websocket" ||
    (entry.resource_type == null && entry.method?.toUpperCase() === "WS")
  );
}

/** True for Image / Stylesheet / Font / Media resource types or static file extensions. */
export function isStaticTrafficEntry(entry: TrafficSummary): boolean {
  const type = entry.resource_type?.toLowerCase() ?? "";
  if (STATIC_RESOURCE_TYPES.has(type)) return true;
  const path = entry.path || entry.url;
  const clean = path.split("#")[0];
  return STATIC_EXT_RE.test(clean);
}

// ---------------------------------------------------------------------------
// Traffic body → File (for handing a captured response to the Agent as attachment)
// ---------------------------------------------------------------------------

function headerValueCI(headers: Record<string, string> | undefined, name: string): string | null {
  if (!headers) return null;
  const lower = name.toLowerCase();
  for (const [key, value] of Object.entries(headers)) {
    if (key.toLowerCase() === lower) return value;
  }
  return null;
}

function sanitizeFilename(raw: string): string {
  const base = raw.split(/[\\/]/).filter(Boolean).pop() ?? "";
  const cleaned = Array.from(base)
    .filter((ch) => ch.charCodeAt(0) >= 32 && ch.charCodeAt(0) !== 127 && !'<>:"|?*'.includes(ch))
    .join("")
    .replace(/^\.+/, "")
    .trim();
  return cleaned.slice(0, 120);
}

function extForTrafficMime(mime: string): string {
  const m = mime.split(";")[0].trim().toLowerCase();
  if (m === "application/json" || m.endsWith("+json")) return ".json";
  if (m === "application/pdf") return ".pdf";
  if (m === "image/png") return ".png";
  if (m === "image/jpeg") return ".jpg";
  if (m === "image/gif") return ".gif";
  if (m === "image/webp") return ".webp";
  if (m === "image/svg+xml") return ".svg";
  if (m.includes("html")) return ".html";
  if (m === "text/markdown" || m === "text/x-markdown") return ".md";
  if (m === "text/csv") return ".csv";
  if (m === "application/xml" || m === "text/xml" || m.endsWith("+xml")) return ".xml";
  if (m.startsWith("text/") || m === "application/javascript") return ".txt";
  if (m.includes("zip") || m.includes("compressed")) return ".zip";
  if (m === "application/octet-stream" || !m) return ".bin";
  const sub = m
    .split("/")[1]
    ?.replace(/^x-/, "")
    .replace(/[^a-z0-9]/g, "");
  return sub && sub.length <= 8 ? `.${sub}` : ".bin";
}

function binaryStringToBytes(binary: string): Uint8Array<ArrayBuffer> {
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

/**
 * Normalize a base64 body for `POST /api/traffic/replay` (`body_encoding: "base64"`): ignores
 * whitespace, tolerates missing padding and returns canonical padded base64, or `null` for
 * invalid input. Empty input returns `""`.
 */
export function normalizeBase64ForSend(input: string): string | null {
  const clean = input.replace(/\s+/g, "");
  if (!clean) return "";
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(clean)) return null;
  const padIndex = clean.indexOf("=");
  const data = padIndex === -1 ? clean : clean.slice(0, padIndex);
  if (data.length % 4 === 1) return null;
  return data + "=".repeat((4 - (data.length % 4)) % 4);
}

export function trafficBodyToBytes(body: TrafficMessageBody): Uint8Array<ArrayBuffer> {
  const raw = body.body ?? "";
  if (body.body_encoding === "base64") {
    const clean = raw.replace(/\s+/g, "").replace(/[^A-Za-z0-9+/=]/g, "");
    if (!clean) return new Uint8Array(0);
    // Well-formed base64 (padded or unpadded 2/3 remainder) decodes directly without losing bytes.
    try {
      return binaryStringToBytes(atob(clean));
    } catch {
      // Fall through: storage truncation may leave an incomplete trailing quantum.
    }
    // Cut off anything from the first '=' padding marker, then drop the 1..3 trailing characters
    // that do not form a complete 4-char quantum so `atob` never throws InvalidCharacterError.
    let unpadded = clean;
    const eqIndex = unpadded.indexOf("=");
    if (eqIndex !== -1) unpadded = unpadded.slice(0, eqIndex);
    const remainder = unpadded.length % 4;
    if (remainder !== 0) unpadded = unpadded.slice(0, unpadded.length - remainder);
    if (!unpadded) return new Uint8Array(0);
    try {
      return binaryStringToBytes(atob(unpadded));
    } catch {
      return new Uint8Array(0);
    }
  }
  return new TextEncoder().encode(raw);
}

function parseContentDispositionFilename(disposition: string | null): string | null {
  if (!disposition) return null;
  const star = disposition.match(/filename\*\s*=\s*(?:UTF-8|utf-8)''([^;]+)/i);
  if (star?.[1]) {
    try {
      const decoded = decodeURIComponent(star[1].trim().replace(/^"|"$/g, ""));
      if (decoded.trim()) return decoded.trim();
    } catch {
      // Fall through to plain filename= parsing.
    }
  }
  const plain = disposition.match(/filename\s*=\s*(?:"([^"]*)"|([^;\s]+))/i);
  const value = (plain?.[1] ?? plain?.[2] ?? "").trim();
  return value || null;
}

/** Infer a sensible `{ filename, mediaType }` for a traffic response/request body. */
export function inferTrafficFileName(
  detail: TrafficDetail,
  message: TrafficMessageBody,
): { filename: string; mediaType: string } {
  const rawMime = headerValueCI(message.headers, "content-type") || detail.mime || "application/octet-stream";
  const mediaType = rawMime.split(";")[0].trim() || "application/octet-stream";
  const ext = extForTrafficMime(mediaType);

  const dispositionName = parseContentDispositionFilename(headerValueCI(message.headers, "content-disposition"));
  if (dispositionName) {
    const clean = sanitizeFilename(dispositionName);
    if (clean) {
      return { filename: /\.[A-Za-z0-9]{1,8}$/.test(clean) ? clean : `${clean}${ext}`, mediaType };
    }
  }

  let segment = "";
  try {
    const u = new URL(detail.url || detail.path, "http://localhost");
    const parts = u.pathname.split("/").filter(Boolean);
    if (parts.length > 0) segment = decodeURIComponent(parts[parts.length - 1]);
  } catch {
    segment = (detail.path || "").split("?")[0].split("/").filter(Boolean).pop() ?? "";
  }
  const cleanSegment = sanitizeFilename(segment);
  if (cleanSegment && cleanSegment !== "." && cleanSegment !== "..") {
    return {
      filename: /\.[A-Za-z0-9]{1,8}$/.test(cleanSegment) ? cleanSegment : `${cleanSegment}${ext}`,
      mediaType,
    };
  }

  return { filename: `traffic-${String(detail.id).slice(0, 6)}${ext}`, mediaType };
}

/**
 * Convert a traffic entry's response body (base64-decoded when needed, raw text otherwise) into a
 * `File` suitable for the chat attachment pipeline. Falls back to request body if response is empty.
 *
 * Legacy export kept for compatibility: prefer `extractTrafficResponsePayload` + packet report
 * so truncated / non-standard images are never blindly attached as inline images.
 */
export function trafficDetailToFile(detail: TrafficDetail): File {
  const source =
    detail.response && detail.response.body !== null && detail.response.body !== undefined
      ? detail.response
      : detail.request;
  if (!source || source.body === null || source.body === undefined) {
    throw new Error("该流量条目没有可发送给 Agent 分析的内容");
  }
  const bytes = trafficBodyToBytes(source);
  if (bytes.byteLength === 0) throw new Error("该流量条目的响应内容为空");
  const { filename, mediaType } = inferTrafficFileName(detail, source);
  return new File([bytes], filename, { type: mediaType });
}

export interface TrafficPacketPayload {
  filename: string; // 响应文件名推断（清洗后）
  mediaType: string; // 不含参数的 MIME（如 image/jpeg）
  bytes: Uint8Array<ArrayBuffer>; // 解码后的字节
  bodyEncoding: "text" | "base64";
  bodyTruncated: boolean; // 来自所选 body 的 body_truncated（兼容 bodyTruncated）
  sizeBytes: number; // bytes.byteLength
  /** 原图 size 提示：TrafficSummary 的 size 字段（兼容旧后端的条目记录大小） */
  reportedSize: number | null;
  /** TrafficSummary.body_bytes（解码后的正文字节数；旧后端回退为 reportedSize）。 */
  reportedBodyBytes: number | null;
  /** TrafficSummary.wire_bytes（网络传输字节数；旧后端回退为 reportedSize）。 */
  reportedWireBytes: number | null;
  /** True when response body was empty and request body was selected instead. */
  usedRequestBody: boolean;
  /** Magic-byte sniffed standard image type, if bytes start with a known image signature. */
  sniffedImageMime: "image/png" | "image/jpeg" | "image/gif" | "image/webp" | null;
}

function isMessageBodyTruncated(message: TrafficMessageBody): boolean {
  const raw = message as TrafficMessageBody & { bodyTruncated?: unknown };
  return Boolean(message.body_truncated ?? raw.bodyTruncated);
}

function isMessageBase64(message: TrafficMessageBody): boolean {
  const raw = message as TrafficMessageBody & { bodyEncoding?: unknown };
  return message.body_encoding === "base64" || raw.bodyEncoding === "base64";
}

function hasNonEmptyBody(message: TrafficMessageBody | null | undefined): message is TrafficMessageBody {
  return Boolean(message && message.body !== null && message.body !== undefined && message.body !== "");
}

/**
 * Safely extract response bytes + metadata for packet analysis.
 * Prefers non-empty `response.body`; falls back to non-empty `request.body` (flagged via
 * `usedRequestBody`). Never throws on truncated/unaligned base64; header-only packets (e.g. 204)
 * return a 0-byte payload so their headers/URL context can still be analyzed.
 */
export function extractTrafficResponsePayload(detail: TrafficDetail): TrafficPacketPayload {
  const emptySource: TrafficMessageBody = {
    headers: detail.response?.headers ?? {},
    body: "",
    body_encoding: "text",
    body_truncated: false,
  };
  const useResponse = hasNonEmptyBody(detail.response) || !hasNonEmptyBody(detail.request);
  const source: TrafficMessageBody = useResponse
    ? (detail.response ?? detail.request ?? emptySource)
    : (detail.request ?? detail.response ?? emptySource);
  const usedRequestBody = !useResponse;

  const bodyEncoding: "text" | "base64" = isMessageBase64(source) ? "base64" : "text";
  const normalizedSource: TrafficMessageBody = { ...source, body_encoding: bodyEncoding };
  const bytes = trafficBodyToBytes(normalizedSource);
  const { filename, mediaType } = inferTrafficFileName(detail, normalizedSource);
  const reportedSize = typeof detail.size === "number" && Number.isFinite(detail.size) ? detail.size : null;
  const reportedBodyBytes =
    typeof detail.body_bytes === "number" && Number.isFinite(detail.body_bytes) ? detail.body_bytes : reportedSize;
  const reportedWireBytes =
    typeof detail.wire_bytes === "number" && Number.isFinite(detail.wire_bytes) ? detail.wire_bytes : reportedSize;

  return {
    filename,
    mediaType,
    bytes,
    bodyEncoding,
    bodyTruncated: isMessageBodyTruncated(source),
    sizeBytes: bytes.byteLength,
    reportedSize,
    reportedBodyBytes,
    reportedWireBytes,
    usedRequestBody,
    sniffedImageMime: sniffImageMime(bytes),
  };
}
