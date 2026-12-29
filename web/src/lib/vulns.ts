// Types, fetch helpers, SSE stream helper and presentation helpers for vulnerability annotations.

import { ApiError } from "./api";
import { formatDateTime } from "./format";
import { isRecord } from "./utils";

export type VulnCategory =
  | "sqli"
  | "xss"
  | "ssrf"
  | "idor"
  | "auth_bypass"
  | "cmd_injection"
  | "path_traversal"
  | "upload"
  | "info_leak"
  | "csrf"
  | "other";

export type VulnVerdict = "confirmed" | "suspected" | "not_vulnerable" | "skipped";

export interface VulnRecord {
  id: number;
  traffic_id: number;
  related_traffic_ids: number[];
  session_id: string | null;
  owner: string | null;
  /**
   * Owning project id. `null` means the record is intentionally unassigned; `undefined` means the
   * backend predates project support and did not send the field.
   */
  project_id?: string | null;
  category: string;
  category_label: string;
  verdict: string;
  confidence: string | null;
  param: string | null;
  payload: string | null;
  /** Directly reproducible proof of concept (copy-pasteable curl/HTTP request or script). */
  poc: string | null;
  note: string | null;
  url: string | null;
  method: string | null;
  path: string | null;
  author: string | null;
  created_at: number;
  updated_at: number;
}

export interface VulnCategoryMeta {
  value: VulnCategory;
  label: string;
  shortLabel: string;
}

export interface VulnVerdictMeta {
  value: VulnVerdict;
  label: string;
  shortLabel: string;
}

export const VULN_CATEGORIES: VulnCategoryMeta[] = [
  { value: "sqli", label: "SQL 注入", shortLabel: "SQL 注入" },
  { value: "xss", label: "XSS", shortLabel: "XSS" },
  { value: "ssrf", label: "SSRF", shortLabel: "SSRF" },
  { value: "idor", label: "越权/IDOR", shortLabel: "IDOR" },
  { value: "auth_bypass", label: "认证绕过", shortLabel: "认证绕过" },
  { value: "cmd_injection", label: "命令注入", shortLabel: "命令注入" },
  { value: "path_traversal", label: "路径穿越", shortLabel: "路径穿越" },
  { value: "upload", label: "文件上传", shortLabel: "文件上传" },
  { value: "info_leak", label: "信息泄露", shortLabel: "信息泄露" },
  { value: "csrf", label: "CSRF", shortLabel: "CSRF" },
  { value: "other", label: "其他", shortLabel: "其他" },
];

export const VULN_VERDICTS: VulnVerdictMeta[] = [
  { value: "confirmed", label: "已确认", shortLabel: "确认" },
  { value: "suspected", label: "可疑", shortLabel: "可疑" },
  { value: "not_vulnerable", label: "未发现", shortLabel: "未发现" },
  { value: "skipped", label: "跳过", shortLabel: "跳过" },
];

const CATEGORY_LABEL_MAP = new Map<string, string>(VULN_CATEGORIES.map((c) => [c.value, c.label]));
const CATEGORY_SHORT_LABEL_MAP = new Map<string, string>(VULN_CATEGORIES.map((c) => [c.value, c.shortLabel]));
const VERDICT_LABEL_MAP = new Map<string, string>(VULN_VERDICTS.map((v) => [v.value, v.label]));
const VERDICT_SHORT_LABEL_MAP = new Map<string, string>(VULN_VERDICTS.map((v) => [v.value, v.shortLabel]));

export const VULN_CATEGORY_KEYS: VulnCategory[] = VULN_CATEGORIES.map((c) => c.value);
export const VULN_VERDICT_KEYS: VulnVerdict[] = VULN_VERDICTS.map((v) => v.value);

/** Default snapshot page size for the traffic/chat annotation hook. */
export const VULN_RECENT_LIMIT = 500;

/**
 * Base of the synthetic `traffic_id` range used by records created without a captured request
 * (manual recording outside the traffic library). Mirrors `MANUAL_TRAFFIC_ID_BASE` in `src/vulns.rs`.
 * Such records have no corresponding traffic entry.
 */
export const MANUAL_TRAFFIC_ID_BASE = 1_000_000_000_000;

/** True when `id` is a synthetic manual-record traffic id (no captured traffic behind it). */
export function isManualTrafficId(id: number): boolean {
  return Number.isFinite(id) && id >= MANUAL_TRAFFIC_ID_BASE;
}

export function isVulnCategory(value: unknown): value is VulnCategory {
  return typeof value === "string" && CATEGORY_LABEL_MAP.has(value);
}

export function isVulnVerdict(value: unknown): value is VulnVerdict {
  return typeof value === "string" && VERDICT_LABEL_MAP.has(value);
}

export function vulnCategoryLabel(category: string | null | undefined, fallback?: string | null): string {
  const key = (category ?? "").trim();
  const label = key ? CATEGORY_LABEL_MAP.get(key) : undefined;
  if (label) return label;
  if (typeof fallback === "string" && fallback.trim()) return fallback.trim();
  return key || "其他";
}

export function vulnCategoryShortLabel(category: string | null | undefined, fallback?: string | null): string {
  const key = (category ?? "").trim();
  const label = key ? CATEGORY_SHORT_LABEL_MAP.get(key) : undefined;
  if (label) return label;
  if (typeof fallback === "string" && fallback.trim()) return fallback.trim();
  return CATEGORY_LABEL_MAP.get(key) ?? (key || "其他");
}

export function vulnVerdictLabel(verdict: string | null | undefined): string {
  const key = (verdict ?? "").trim();
  return VERDICT_LABEL_MAP.get(key) ?? (key || "可疑");
}

export function vulnVerdictShortLabel(verdict: string | null | undefined): string {
  const key = (verdict ?? "").trim();
  return VERDICT_SHORT_LABEL_MAP.get(key) ?? VERDICT_LABEL_MAP.get(key) ?? (key || "可疑");
}

// ---------------------------------------------------------------------------
// Badge / chip colour helpers
// ---------------------------------------------------------------------------

/**
 * Group categories into three semantic families so chips stay calm and distinguishable without
 * a 10-colour rainbow; the verdict badge owns the status palette (red/amber/emerald/muted), so
 * category hues intentionally avoid those colours.
 */
function vulnCategoryTone(category: string | null | undefined): "injection" | "access" | "exposure" | "neutral" {
  switch ((category ?? "").trim()) {
    case "sqli":
    case "xss":
    case "cmd_injection":
      return "injection";
    case "idor":
    case "auth_bypass":
    case "csrf":
      return "access";
    case "ssrf":
    case "path_traversal":
    case "upload":
    case "info_leak":
      return "exposure";
    default:
      return "neutral";
  }
}

/** Coloured badge classes for a vulnerability category (semantic family palette). */
export function vulnCategoryBadgeClass(category: string | null | undefined): string {
  switch (vulnCategoryTone(category)) {
    case "injection":
      return "border-violet-500/30 bg-violet-500/10 text-violet-700 dark:text-violet-300";
    case "access":
      return "border-sky-500/30 bg-sky-500/10 text-sky-700 dark:text-sky-300";
    case "exposure":
      return "border-teal-500/30 bg-teal-500/10 text-teal-700 dark:text-teal-300";
    default:
      return "border-border bg-muted/50 text-muted-foreground";
  }
}

/** Small dot colour for category filter chips. */
export function vulnCategoryDotClass(category: string | null | undefined): string {
  switch (vulnCategoryTone(category)) {
    case "injection":
      return "bg-violet-500";
    case "access":
      return "bg-sky-500";
    case "exposure":
      return "bg-teal-500";
    default:
      return "bg-muted-foreground/50";
  }
}

/** Coloured badge classes for a verdict (confirmed red / suspected amber / not_vulnerable green / skipped muted). */
export function vulnVerdictBadgeClass(verdict: string | null | undefined): string {
  switch ((verdict ?? "").trim()) {
    case "confirmed":
      return "border-red-500/30 bg-red-500/10 text-red-700 dark:text-red-300";
    case "suspected":
      return "border-amber-500/30 bg-amber-500/10 text-amber-700 dark:text-amber-300";
    case "not_vulnerable":
      return "border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300";
    case "skipped":
      return "border-border bg-muted/50 text-muted-foreground";
    default:
      return "border-border bg-muted/50 text-muted-foreground";
  }
}

export function vulnVerdictDotClass(verdict: string | null | undefined): string {
  switch ((verdict ?? "").trim()) {
    case "confirmed":
      return "bg-red-500";
    case "suspected":
      return "bg-amber-500";
    case "not_vulnerable":
      return "bg-emerald-500";
    default:
      return "bg-muted-foreground/50";
  }
}

/** Compact chip text for a linked annotation, e.g. `SQL 注入·确认` / `IDOR·未发现`. */
export function vulnChipLabel(record: Pick<VulnRecord, "category" | "category_label" | "verdict">): string {
  return `${vulnCategoryShortLabel(record.category, record.category_label)}·${vulnVerdictShortLabel(record.verdict)}`;
}

function truncateForTitle(text: string, max: number): string {
  const chars = Array.from(text);
  return chars.length > max ? `${chars.slice(0, max).join("")}…` : text;
}

/** Rich tooltip for a linked annotation chip: title + confidence + param / payload / note / updated time. */
export function vulnChipTitle(record: VulnRecord): string {
  const head = `${vulnCategoryLabel(record.category, record.category_label)} · ${vulnVerdictLabel(record.verdict)}`;
  const lines: string[] = [record.confidence ? `${head} · 置信度 ${record.confidence}` : head];
  if (record.param) lines.push(`参数: ${record.param}`);
  if (record.payload) lines.push(`Payload: ${truncateForTitle(record.payload, 2000)}`);
  if (record.poc) lines.push(`PoC: ${truncateForTitle(record.poc, 2000)}`);
  if (record.note) lines.push(`说明: ${truncateForTitle(record.note, 2000)}`);
  if (record.updated_at) lines.push(`更新: ${formatDateTime(record.updated_at)}`);
  return lines.join("\n");
}

// ---------------------------------------------------------------------------
// Normalization & API helpers
// ---------------------------------------------------------------------------

function finiteNumber(value: unknown): number | null {
  return typeof value === "number" && Number.isFinite(value) ? value : null;
}

function nullableString(value: unknown): string | null {
  return typeof value === "string" ? value : null;
}

function normalizeRelatedIds(raw: unknown): number[] {
  if (!Array.isArray(raw)) return [];
  const out: number[] = [];
  const seen = new Set<number>();
  for (const item of raw) {
    const num = typeof item === "string" && item.trim() !== "" ? Number(item) : item;
    const id = finiteNumber(num);
    if (id === null || seen.has(id)) continue;
    seen.add(id);
    out.push(id);
  }
  return out;
}

export function normalizeVulnRecord(raw: unknown): VulnRecord | null {
  if (!isRecord(raw)) return null;
  const id = finiteNumber(raw.id);
  const trafficId = finiteNumber(raw.traffic_id);
  if (id === null || trafficId === null) return null;
  const category = typeof raw.category === "string" && raw.category.trim() ? raw.category.trim() : "other";
  const verdictRaw = typeof raw.verdict === "string" ? raw.verdict.trim() : "";
  const verdict: VulnVerdict = isVulnVerdict(verdictRaw) ? verdictRaw : "suspected";
  const categoryLabel =
    typeof raw.category_label === "string" && raw.category_label.trim()
      ? raw.category_label.trim()
      : vulnCategoryLabel(category);
  const createdAt = finiteNumber(raw.created_at) ?? 0;
  const updatedAt = finiteNumber(raw.updated_at) ?? createdAt;
  return {
    id,
    traffic_id: trafficId,
    related_traffic_ids: normalizeRelatedIds(raw.related_traffic_ids ?? raw.relatedTrafficIds),
    session_id: nullableString(raw.session_id),
    owner: nullableString(raw.owner),
    project_id: typeof raw.project_id === "string" ? raw.project_id : raw.project_id === null ? null : undefined,
    category,
    category_label: categoryLabel,
    verdict,
    confidence: nullableString(raw.confidence),
    param: nullableString(raw.param),
    payload: nullableString(raw.payload),
    poc: nullableString(raw.poc),
    note: nullableString(raw.note),
    url: nullableString(raw.url),
    method: nullableString(raw.method),
    path: nullableString(raw.path),
    author: nullableString(raw.author),
    created_at: createdAt,
    updated_at: updatedAt,
  };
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
  if (res.status === 204) return undefined as T;
  try {
    return (await res.json()) as T;
  } catch {
    throw new ApiError(res.status, "后端返回了无法解析的数据");
  }
}

export interface VulnCounts {
  total: number;
  confirmed: number;
  suspected: number;
  not_vulnerable: number;
  skipped: number;
}

export function emptyVulnCounts(): VulnCounts {
  return { total: 0, confirmed: 0, suspected: 0, not_vulnerable: 0, skipped: 0 };
}

export interface VulnListParams {
  session_id?: string | null;
  /** Project scope; omit for all projects (server-side «全部» semantics). */
  project_id?: string | null;
  /** Select records without project ownership (`?unassigned=true`; takes precedence over project_id). */
  unassigned?: boolean;
  traffic_id?: number | null;
  category?: string | null;
  verdict?: string | null;
  q?: string | null;
  limit?: number;
  offset?: number;
  signal?: AbortSignal;
}

export interface VulnListResponse {
  ok: boolean;
  items: VulnRecord[];
  total: number;
  offset: number;
  limit: number;
  counts: VulnCounts;
  categories: Record<string, number>;
  /** True when an older backend answers 404 for `/api/vulns` (empty result instead of an error). */
  unsupported?: boolean;
}

/**
 * GET /api/vulns?session_id=&project_id=&unassigned=&traffic_id=&category=&verdict=&q=&limit=&offset=
 * Older backends without the endpoint respond 404 — treated as an empty library (`unsupported: true`).
 */
export async function fetchVulns(params: VulnListParams = {}): Promise<VulnListResponse> {
  const search = new URLSearchParams();
  if (params.session_id?.trim()) search.set("session_id", params.session_id.trim());
  const projectId = params.project_id?.trim();
  if (params.unassigned || projectId === "unassigned") {
    search.set("unassigned", "true");
  } else if (projectId) {
    search.set("project_id", projectId);
  }
  if (params.traffic_id !== undefined && params.traffic_id !== null && Number.isFinite(params.traffic_id)) {
    search.set("traffic_id", String(params.traffic_id));
  }
  if (params.category?.trim() && params.category.trim() !== "all") search.set("category", params.category.trim());
  if (params.verdict?.trim() && params.verdict.trim() !== "all") search.set("verdict", params.verdict.trim());
  if (params.q?.trim()) search.set("q", params.q.trim());
  const limit =
    params.limit !== undefined && Number.isFinite(params.limit) ? Math.max(1, Math.floor(params.limit)) : undefined;
  if (limit !== undefined) search.set("limit", String(limit));
  const offset =
    params.offset !== undefined && Number.isFinite(params.offset) ? Math.max(0, Math.floor(params.offset)) : undefined;
  if (offset !== undefined) search.set("offset", String(offset));
  const query = search.toString();
  const path = query ? `/api/vulns?${query}` : "/api/vulns";

  let data: unknown;
  try {
    data = await requestJson<unknown>(path, {
      headers: { Accept: "application/json" },
      signal: params.signal,
    });
  } catch (error) {
    if (error instanceof ApiError && error.status === 404) {
      return {
        ok: true,
        items: [],
        total: 0,
        offset: offset ?? 0,
        limit: limit ?? VULN_RECENT_LIMIT,
        counts: emptyVulnCounts(),
        categories: {},
        unsupported: true,
      };
    }
    throw error;
  }

  const record = isRecord(data) ? data : {};
  const rawItems = Array.isArray(record.items) ? record.items : Array.isArray(data) ? data : [];
  const items: VulnRecord[] = [];
  for (const raw of rawItems) {
    const normalized = normalizeVulnRecord(raw);
    if (normalized) items.push(normalized);
  }

  const countsRaw = isRecord(record.counts) ? record.counts : {};
  const counts: VulnCounts = {
    total: finiteNumber(countsRaw.total) ?? items.length,
    confirmed: finiteNumber(countsRaw.confirmed) ?? 0,
    suspected: finiteNumber(countsRaw.suspected) ?? 0,
    not_vulnerable: finiteNumber(countsRaw.not_vulnerable) ?? 0,
    skipped: finiteNumber(countsRaw.skipped) ?? 0,
  };

  const categories: Record<string, number> = {};
  if (isRecord(record.categories)) {
    for (const [key, value] of Object.entries(record.categories)) {
      const n = finiteNumber(value);
      if (n !== null) categories[key] = n;
    }
  }

  return {
    ok: record.ok !== false,
    items,
    total: finiteNumber(record.total) ?? items.length,
    offset: finiteNumber(record.offset) ?? offset ?? 0,
    limit: finiteNumber(record.limit) ?? limit ?? VULN_RECENT_LIMIT,
    counts,
    categories,
  };
}

/** Ownership scope for single-record calls and the live stream (mirrors the backend query params). */
export interface VulnScopeParams {
  /** Project the record must belong to; `"unassigned"` selects records without a project. */
  project_id?: string | null;
  /** Session the record must belong to. */
  session_id?: string | null;
}

/** Build the `project_id` / `session_id` / `unassigned` query for a vuln scope (empty when unscoped). */
function vulnScopeQuery(scope?: VulnScopeParams): URLSearchParams {
  const search = new URLSearchParams();
  const projectId = scope?.project_id?.trim();
  if (projectId === "unassigned") {
    search.set("unassigned", "true");
  } else if (projectId) {
    search.set("project_id", projectId);
  }
  const sessionId = scope?.session_id?.trim();
  if (sessionId) search.set("session_id", sessionId);
  return search;
}

/** GET /api/vulns/{id} — an explicit scope makes the backend answer 404 for records outside it. */
export async function fetchVuln(id: number, signal?: AbortSignal, scope?: VulnScopeParams): Promise<VulnRecord> {
  const query = vulnScopeQuery(scope).toString();
  const path = `/api/vulns/${encodeURIComponent(String(id))}${query ? `?${query}` : ""}`;
  const data = await requestJson<unknown>(path, {
    headers: { Accept: "application/json" },
    signal,
  });
  const record = normalizeVulnRecord(isRecord(data) && "item" in data ? data.item : data);
  if (!record) throw new ApiError(500, "漏洞记录格式无效");
  return record;
}

export interface VulnPatch {
  verdict?: VulnVerdict;
  note?: string | null;
  payload?: string | null;
  poc?: string | null;
  param?: string | null;
  confidence?: string | null;
  related_traffic_ids?: number[];
}

/**
 * PATCH /api/vulns/{id} — returns the updated record when the backend echoes it, else null.
 * `scope` is mandatory on the backend (400 without it) and must match the record (404 otherwise);
 * callers pass the project/session they are displaying so a stale or foreign id cannot be edited.
 */
export async function patchVuln(
  id: number,
  patch: VulnPatch,
  signal?: AbortSignal,
  scope?: VulnScopeParams,
): Promise<VulnRecord | null> {
  const query = vulnScopeQuery(scope).toString();
  if (!query) throw new ApiError(400, "修改漏洞记录必须指定 project_id 或 session_id");
  const path = `/api/vulns/${encodeURIComponent(String(id))}?${query}`;
  const data = await requestJson<unknown>(path, {
    method: "PATCH",
    headers: { "Content-Type": "application/json", Accept: "application/json" },
    body: JSON.stringify(patch),
    signal,
  });
  if (isRecord(data) && isRecord(data.item)) return normalizeVulnRecord(data.item);
  return normalizeVulnRecord(data);
}

/** DELETE /api/vulns/{id} — same mandatory `scope` rule as {@link patchVuln}. */
export async function deleteVuln(
  id: number,
  signal?: AbortSignal,
  scope?: VulnScopeParams,
): Promise<{ ok: boolean; deleted: boolean }> {
  const query = vulnScopeQuery(scope).toString();
  if (!query) throw new ApiError(400, "删除漏洞记录必须指定 project_id 或 session_id");
  const path = `/api/vulns/${encodeURIComponent(String(id))}?${query}`;
  const data = await requestJson<unknown>(path, {
    method: "DELETE",
    headers: { Accept: "application/json" },
    signal,
  });
  const record = isRecord(data) ? data : {};
  return { ok: record.ok !== false, deleted: Boolean(record.deleted) };
}

// ---------------------------------------------------------------------------
// SSE stream (/api/vulns/stream)
// ---------------------------------------------------------------------------

export type VulnStreamAction = "new" | "update" | "delete" | "clear";

export interface VulnStreamEvent {
  type: "vulns";
  action: VulnStreamAction;
  item?: VulnRecord;
  id?: number;
}

/** Parse one SSE `data:` payload into a typed vuln stream event. `hello` / keepalive frames are ignored. */
export function parseVulnStreamEvent(data: string): VulnStreamEvent | null {
  const trimmed = data.trim();
  if (!trimmed || trimmed === "[DONE]") return null;
  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    return null;
  }
  if (!isRecord(parsed) || parsed.type !== "vulns") return null;
  const action = parsed.action;
  if (action === "hello") return null;
  if (action === "clear") return { type: "vulns", action: "clear" };
  if (action === "new" || action === "update") {
    const item = normalizeVulnRecord(parsed.item);
    if (!item) return null;
    return { type: "vulns", action, item };
  }
  if (action === "delete") {
    const id = finiteNumber(parsed.id) ?? (isRecord(parsed.item) ? finiteNumber(parsed.item.id) : null);
    if (id === null) return null;
    return { type: "vulns", action: "delete", id };
  }
  return null;
}

export interface VulnStreamHandlers {
  onEvent: (event: VulnStreamEvent) => void;
  onOpen?: () => void;
  onError?: () => void;
}

/**
 * Open `/api/vulns/stream` with native EventSource (auto-reconnect handled by the browser).
 * `scope` is applied server-side: the stream only carries records of that project/session
 * (unassigned included via `project_id: "unassigned"`), so foreign records never reach this
 * client. Omitting it subscribes to every record (single-user console "all projects" view).
 * Returns a disposer that closes the EventSource.
 */
export function openVulnStream(handlers: VulnStreamHandlers, scope?: VulnScopeParams): () => void {
  if (typeof EventSource === "undefined") {
    handlers.onError?.();
    return () => {};
  }
  const query = vulnScopeQuery(scope).toString();
  const source = new EventSource(query ? `/api/vulns/stream?${query}` : "/api/vulns/stream");
  const handleMessage = (event: MessageEvent<string>) => {
    if (typeof event.data !== "string") return;
    const parsed = parseVulnStreamEvent(event.data);
    if (parsed) handlers.onEvent(parsed);
  };
  source.onopen = () => handlers.onOpen?.();
  source.onerror = () => handlers.onError?.();
  source.onmessage = handleMessage;
  // Tolerate servers that emit named `event: vulns` frames in addition to unnamed ones.
  source.addEventListener("vulns", handleMessage as EventListener);
  return () => {
    source.onopen = null;
    source.onerror = null;
    source.onmessage = null;
    source.removeEventListener("vulns", handleMessage as EventListener);
    source.close();
  };
}

// ---------------------------------------------------------------------------
// List reconciliation & traffic grouping
// ---------------------------------------------------------------------------

const VERDICT_RANK = new Map<string, number>([
  ["confirmed", 0],
  ["suspected", 1],
  ["not_vulnerable", 2],
  ["skipped", 3],
]);

function verdictRank(verdict: string): number {
  return VERDICT_RANK.get(verdict) ?? 4;
}

/**
 * Merge (upsert by id) records into a newest-first (id desc) list. When the same id exists in
 * both lists the record with the newer `updated_at` wins (equal timestamps favour `incoming`),
 * so a late HTTP response cannot clobber a newer SSE update. Use {@link replaceVulnRecords} for
 * snapshots / resyncs.
 */
export function upsertVulnRecords(prev: VulnRecord[], incoming: VulnRecord[]): VulnRecord[] {
  if (incoming.length === 0) return prev;
  const map = new Map<number, VulnRecord>();
  for (const item of prev) map.set(item.id, item);
  for (const item of incoming) {
    const existing = map.get(item.id);
    if (!existing || item.updated_at >= existing.updated_at) map.set(item.id, item);
  }
  return Array.from(map.values()).sort((a, b) => b.id - a.id);
}

/**
 * Replace the list with a server snapshot (deduped by id, newest first). Records missing from
 * `incoming` are dropped so resync / scope switches never keep a union of stale records.
 */
export function replaceVulnRecords(incoming: VulnRecord[]): VulnRecord[] {
  if (incoming.length === 0) return [];
  const map = new Map<number, VulnRecord>();
  for (const item of incoming) map.set(item.id, item);
  return Array.from(map.values()).sort((a, b) => b.id - a.id);
}

export function removeVulnRecord(prev: VulnRecord[], id: number): VulnRecord[] {
  const next = prev.filter((item) => item.id !== id);
  return next.length === prev.length ? prev : next;
}

/**
 * Apply one `/api/vulns/stream` event to a list without duplicating rows: `new`/`update` replace
 * by id (or remove when `matches` rejects the item), `delete` removes by id, `clear` empties.
 */
export function reduceVulnStreamEvent(
  prev: VulnRecord[],
  event: VulnStreamEvent,
  options?: { matches?: (item: VulnRecord) => boolean },
): VulnRecord[] {
  if (event.action === "clear") return [];
  if (event.action === "delete" && event.id !== undefined) return removeVulnRecord(prev, event.id);
  if ((event.action === "new" || event.action === "update") && event.item) {
    const item = event.item;
    if (options?.matches && !options.matches(item)) return removeVulnRecord(prev, item.id);
    return upsertVulnRecords(prev, [item]);
  }
  return prev;
}

/**
 * Index records under their primary `traffic_id` and every `related_traffic_ids` entry (deduped per
 * traffic). Within each traffic bucket, confirmed findings come first, then newest.
 */
export function groupVulnsByTraffic(items: VulnRecord[]): Map<number, VulnRecord[]> {
  const map = new Map<number, VulnRecord[]>();
  const seen = new Map<number, Set<number>>();
  for (const item of items) {
    const trafficIds = new Set<number>([item.traffic_id, ...item.related_traffic_ids]);
    for (const trafficId of trafficIds) {
      if (!Number.isFinite(trafficId)) continue;
      let ids = seen.get(trafficId);
      if (!ids) {
        ids = new Set<number>();
        seen.set(trafficId, ids);
      }
      if (ids.has(item.id)) continue;
      ids.add(item.id);
      const bucket = map.get(trafficId);
      if (bucket) bucket.push(item);
      else map.set(trafficId, [item]);
    }
  }
  for (const bucket of map.values()) {
    bucket.sort((a, b) => verdictRank(a.verdict) - verdictRank(b.verdict) || b.id - a.id);
  }
  return map;
}

export interface VulnFilterMatch {
  session_id?: string | null;
  /**
   * Exact project scope; drop records from other projects (unassigned records never match).
   * `"unassigned"` mirrors the server `unassigned=true` filter (`project_id === null`).
   */
  project_id?: string | null;
  category?: string | null;
  verdict?: string | null;
  q?: string | null;
}

/** Client-side mirror of the server list filters (used for optimistic SSE inserts on the library page). */
export function vulnMatchesFilters(item: VulnRecord, filters: VulnFilterMatch): boolean {
  const session = filters.session_id?.trim();
  if (session && session !== "all" && item.session_id !== session) return false;
  const project = filters.project_id?.trim();
  if (project === "unassigned") {
    // `undefined` means the backend didn't send project ownership — keep it (server decides).
    if (item.project_id !== undefined && item.project_id !== null) return false;
  } else if (project && item.project_id !== undefined && item.project_id !== project) {
    return false;
  }
  const category = filters.category?.trim();
  if (category && category !== "all" && item.category !== category) return false;
  const verdict = filters.verdict?.trim();
  if (verdict && verdict !== "all" && item.verdict !== verdict) return false;
  const q = filters.q?.trim().toLowerCase();
  if (!q) return true;
  const haystack = [
    item.category,
    item.category_label,
    item.verdict,
    item.param ?? "",
    item.payload ?? "",
    item.poc ?? "",
    item.note ?? "",
    item.url ?? "",
    item.path ?? "",
    item.method ?? "",
    item.session_id ?? "",
    item.author ?? "",
    `#${item.id}`,
    `#${item.traffic_id}`,
  ]
    .join("\n")
    .toLowerCase();
  return haystack.includes(q);
}

/** Short label for a session id (`abcdef1234567890` → `abcdef12…`). */
export function shortVulnSessionId(sessionId: string | null | undefined, maxLen = 12): string {
  const value = (sessionId ?? "").trim();
  if (!value) return "";
  if (value.length <= maxLen) return value;
  return `${value.slice(0, maxLen)}…`;
}
