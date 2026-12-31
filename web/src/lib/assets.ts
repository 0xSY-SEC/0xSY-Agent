// Types, API client, SSE stream helper and normalizers for the assets dashboard
// (`/api/assets`). The contracts here mirror `src/assets/http.rs`:
//
// * `GET /api/assets` → `{ assets, total, offset, limit, has_more }`
// * `GET /api/assets/summary` → `{ ok, total, by_kind }`
// * `GET /api/assets/{id}` (optional `project_id` / `session_id` / `unassigned` scope)
// * `DELETE /api/assets` (`project_id` / `session_id` / `all=true`) → `{ ok, deleted }`
// * `GET /api/assets/stream` → `{ type: "asset", action: "new"|"update"|"delete"|"clear", asset? }`
// * `GET /api/assets/providers/status` → `{ providers: [{ key, label, configured, config_error? }] }`
// * Asset tasks (shared snapshot shape `{id,status,progress,domain,error,created_at,updated_at}`):
//   - domain collect: `POST /api/assets/collect/domain`, task/cancel under `.../collect/domain`
//   - domain brute:   `POST /api/assets/brute/domain`, task/cancel under `.../brute/domain`
//   - host collision: `POST /api/assets/collide/host`, task/cancel under `.../collide/host`
//   - port scan:      `POST /api/assets/scan/port`; task/cancel reuse `.../collect/domain` routes
//   - due diligence:  `POST /api/assets/due-diligence`, task/cancel under `.../due-diligence/tasks`
// * `GET /api/assets/export?format=json|csv&...` — attachment download of matching assets
// * `GET /api/assets/due-diligence/{report_id}` + `.../export` — structured report / Markdown

import { ApiError } from "./api";
import { openReconnectingEventSource } from "./event-source";
import { isRecord, prettyJson, stringifyCompact } from "./utils";

export const ASSET_PAGE_SIZE = 50;

export const ASSET_KINDS = [
  "domain",
  "subdomain",
  "ip",
  "port_service",
  "certificate",
  "company",
  "person",
  "endpoint",
  "virtual_host",
  "due_diligence_report",
] as const;

export type AssetKind = (typeof ASSET_KINDS)[number];

export const ASSET_KIND_LABELS: Record<AssetKind, string> = {
  domain: "域名",
  subdomain: "子域名",
  ip: "IP",
  port_service: "端口与服务",
  certificate: "证书",
  company: "企业",
  person: "人员",
  endpoint: "接口路径",
  virtual_host: "虚拟主机",
  due_diligence_report: "尽调报告",
};

export function normalizeAssetKind(raw: unknown): AssetKind | null {
  if (typeof raw !== "string") return null;
  const value = raw.trim().toLowerCase();
  return (ASSET_KINDS as readonly string[]).includes(value) ? (value as AssetKind) : null;
}

export function assetKindLabel(kind: AssetKind): string {
  return ASSET_KIND_LABELS[kind] ?? kind;
}

// Values serialized by the backend `AssetSource` enum.
const SOURCE_LABELS: Record<string, string> = {
  dns: "DNS 查询",
  certificate_transparency: "证书透明日志",
  mapping_platform: "测绘平台",
  company_info: "风鸟企业信息",
  js_analysis: "JS 分析",
  port_scan: "端口扫描",
  host_collision: "HOST 碰撞",
  whois: "Whois",
  existing_data: "已有数据",
  manual: "手动录入",
  domain_brute: "域名爆破",
  due_diligence: "企业尽调",
  project_scope: "项目范围",
};

function normalizeSourceKey(raw: string): string {
  return raw
    .trim()
    .toLowerCase()
    .replace(/[-\s]+/g, "_");
}

const NORMALIZED_SOURCE_LABELS = new Map(
  Object.entries(SOURCE_LABELS).map(([key, label]) => [normalizeSourceKey(key), label]),
);

export function assetSourceLabel(source: string): string {
  const trimmed = source.trim();
  if (!trimmed) return "未知来源";
  return NORMALIZED_SOURCE_LABELS.get(normalizeSourceKey(trimmed)) ?? trimmed;
}

export interface AssetSourceRecord {
  source: string;
  detail: string | null;
  /** Query time in epoch milliseconds (null when unknown). */
  queried_at: number | null;
  summary: string;
}

export interface AssetRecord {
  /** Backend id (serialized as a number) normalized to a string for React keys / URLs. */
  id: string;
  kind: AssetKind;
  value: string;
  label: string | null;
  attributes: Record<string, unknown>;
  project_id: string | null;
  session_id: string | null;
  /** Epoch milliseconds. */
  first_seen: number | null;
  last_seen: number | null;
  sources: AssetSourceRecord[];
}

export interface AssetsListResponse {
  items: AssetRecord[];
  total: number;
  offset: number;
  limit: number;
  has_more: boolean;
}

export interface AssetsSummary {
  total: number;
  by_kind: Record<AssetKind, number>;
}

export interface AssetListParams {
  kind?: AssetKind | "all" | null;
  q?: string | null;
  project_id?: string | null;
  session_id?: string | null;
  unassigned?: boolean;
  offset?: number;
  limit?: number;
  signal?: AbortSignal;
}

export interface AssetScopeParams {
  project_id?: string | null;
  session_id?: string | null;
  unassigned?: boolean;
  signal?: AbortSignal;
}

// ---------------------------------------------------------------------------
// Small parsing helpers
// ---------------------------------------------------------------------------

function finiteNumber(value: unknown): number | undefined {
  if (typeof value === "number" && Number.isFinite(value)) return value;
  if (typeof value === "string" && value.trim() !== "") {
    const parsed = Number(value.trim());
    if (Number.isFinite(parsed)) return parsed;
  }
  return undefined;
}

function nonNegativeInt(value: unknown): number | undefined {
  const num = finiteNumber(value);
  if (num === undefined || num < 0) return undefined;
  return Math.round(num);
}

function optionalString(value: unknown): string | null {
  if (typeof value !== "string") return null;
  const trimmed = value.trim();
  return trimmed || null;
}

/** Timestamps from the assets API are epoch milliseconds. */
function normalizeTimestamp(value: unknown): number | null {
  const num = finiteNumber(value);
  if (num === undefined || num <= 0) return null;
  return Math.round(num);
}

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
      // Body unreadable — keep the status-based message.
    }
    throw new ApiError(res.status, message);
  }
  try {
    return (await res.json()) as T;
  } catch {
    throw new ApiError(res.status, "后端返回了无法解析的数据");
  }
}

function appendScopeParams(
  search: URLSearchParams,
  params: { project_id?: string | null; session_id?: string | null; unassigned?: boolean },
): void {
  // `unassigned=true` takes precedence over `project_id` on the backend; keep the query explicit.
  if (params.unassigned) {
    search.set("unassigned", "true");
  } else {
    const projectId = params.project_id?.trim();
    if (projectId) search.set("project_id", projectId);
  }
  const sessionId = params.session_id?.trim();
  if (sessionId) search.set("session_id", sessionId);
}

function buildScopeQuery(params: {
  project_id?: string | null;
  session_id?: string | null;
  unassigned?: boolean;
}): string {
  const search = new URLSearchParams();
  appendScopeParams(search, params);
  return search.toString();
}

function buildListQuery(params: AssetListParams): string {
  const search = new URLSearchParams();
  if (params.kind && params.kind !== "all") search.set("kind", params.kind);
  const q = params.q?.trim();
  if (q) search.set("q", q);
  appendScopeParams(search, params);
  if (params.offset !== undefined && Number.isFinite(params.offset)) {
    search.set("offset", String(Math.max(0, Math.round(params.offset))));
  }
  if (params.limit !== undefined && Number.isFinite(params.limit)) {
    search.set("limit", String(Math.max(1, Math.round(params.limit))));
  }
  return search.toString();
}

// ---------------------------------------------------------------------------
// Normalizers
// ---------------------------------------------------------------------------

export function normalizeAssetSource(raw: unknown): AssetSourceRecord | null {
  if (!isRecord(raw)) return null;
  const source = typeof raw.source === "string" ? raw.source.trim() : "";
  if (!source) return null;
  const summaryRaw = raw.summary;
  const summary =
    typeof summaryRaw === "string"
      ? summaryRaw.trim()
      : summaryRaw === null || summaryRaw === undefined
        ? ""
        : stringifyCompact(summaryRaw);
  return {
    source,
    detail: optionalString(raw.detail),
    queried_at: normalizeTimestamp(raw.queried_at),
    summary,
  };
}

function normalizeSources(raw: unknown): AssetSourceRecord[] {
  if (!Array.isArray(raw)) return [];
  const out: AssetSourceRecord[] = [];
  for (const entry of raw) {
    const source = normalizeAssetSource(entry);
    if (source) out.push(source);
  }
  return out;
}

export function normalizeAsset(raw: unknown): AssetRecord | null {
  if (!isRecord(raw)) return null;
  const kind = normalizeAssetKind(raw.kind);
  if (!kind) return null;
  const value = typeof raw.value === "string" ? raw.value.trim() : "";
  if (!value) return null;
  let id = "";
  if (typeof raw.id === "string") id = raw.id.trim();
  else if (typeof raw.id === "number" && Number.isFinite(raw.id)) id = String(raw.id);
  if (!id) return null;
  return {
    id,
    kind,
    value,
    label: optionalString(raw.label),
    attributes: isRecord(raw.attributes) ? raw.attributes : {},
    project_id: optionalString(raw.project_id),
    session_id: optionalString(raw.session_id),
    first_seen: normalizeTimestamp(raw.first_seen),
    last_seen: normalizeTimestamp(raw.last_seen),
    sources: normalizeSources(raw.sources),
  };
}

export function normalizeAssetDetail(raw: unknown): AssetRecord | null {
  return normalizeAsset(raw);
}

export function normalizeAssetList(raw: unknown): AssetsListResponse {
  if (!isRecord(raw) || !Array.isArray(raw.assets)) {
    return { items: [], total: 0, offset: 0, limit: ASSET_PAGE_SIZE, has_more: false };
  }
  const items: AssetRecord[] = [];
  for (const entry of raw.assets) {
    const item = normalizeAsset(entry);
    if (item) items.push(item);
  }
  const offset = nonNegativeInt(raw.offset) ?? 0;
  const explicitLimit = nonNegativeInt(raw.limit);
  const limit = explicitLimit && explicitLimit > 0 ? explicitLimit : Math.max(items.length, ASSET_PAGE_SIZE);
  const total = nonNegativeInt(raw.total) ?? items.length;
  const hasMore = typeof raw.has_more === "boolean" ? raw.has_more : offset + items.length < total;
  return { items, total, offset, limit, has_more: hasMore };
}

export function emptyAssetCounts(): Record<AssetKind, number> {
  return {
    domain: 0,
    subdomain: 0,
    ip: 0,
    port_service: 0,
    certificate: 0,
    company: 0,
    person: 0,
    endpoint: 0,
    virtual_host: 0,
    due_diligence_report: 0,
  };
}

export function normalizeAssetsSummary(raw: unknown): AssetsSummary {
  const counts = emptyAssetCounts();
  if (!isRecord(raw)) return { total: 0, by_kind: counts };
  const byKind = isRecord(raw.by_kind) ? raw.by_kind : {};
  for (const kind of ASSET_KINDS) {
    const count = nonNegativeInt(byKind[kind]);
    if (count !== undefined) counts[kind] = count;
  }
  const totalRaw = nonNegativeInt(raw.total);
  const summed = ASSET_KINDS.reduce((sum, kind) => sum + counts[kind], 0);
  return { total: totalRaw ?? summed, by_kind: counts };
}

// ---------------------------------------------------------------------------
// Provider configuration status
// ---------------------------------------------------------------------------

export type AssetProviderKey = "fofa" | "quake" | "yingtu" | "shodan" | "fengniao";

export interface AssetProviderInfo {
  key: AssetProviderKey;
  label: string;
  description: string;
  configured: boolean;
  config_hint: string;
  config_error: string | null;
}

export interface AssetProviderStatus {
  providers: AssetProviderInfo[];
  any_configured: boolean;
}

const PROVIDER_DEFS: Record<AssetProviderKey, { fallback_label: string; description: string; config_hint: string }> = {
  fofa: {
    fallback_label: "FOFA",
    description: "测绘平台：按证书 / 标题反查域名",
    config_hint: "在「设置 → 测绘平台」填写 FOFA Key 后立即生效（无需重启）。",
  },
  quake: {
    fallback_label: "360 Quake",
    description: "测绘平台：按证书 / 标题反查域名",
    config_hint: "在「设置 → 测绘平台」填写 360 Quake Key 后立即生效（无需重启）。",
  },
  yingtu: {
    fallback_label: "鹰图（Hunter）",
    description: "测绘平台：按证书 / 标题反查域名",
    config_hint: "在「设置 → 测绘平台」填写鹰图 Key 后立即生效（无需重启）。",
  },
  shodan: {
    fallback_label: "Shodan",
    description: "测绘平台：按证书 / 标题反查域名",
    config_hint: "在「设置 → 测绘平台」填写 Shodan Key 后立即生效（无需重启）。",
  },
  fengniao: {
    fallback_label: "风鸟企业信息",
    description: "企业信息：企业、股东、高管、对外投资等",
    config_hint: "在「设置 → 测绘平台」填写风鸟 Key 后即可用于域名收集（无需重启）。",
  },
};

export function normalizeAssetProviderStatus(raw: unknown): AssetProviderStatus {
  const providers: AssetProviderInfo[] = [];
  if (!isRecord(raw) || !Array.isArray(raw.providers)) {
    return { providers, any_configured: false };
  }
  const seen = new Set<string>();
  for (const entry of raw.providers) {
    if (!isRecord(entry)) continue;
    const key = typeof entry.key === "string" ? entry.key.trim().toLowerCase() : "";
    if (!key || seen.has(key) || !(key in PROVIDER_DEFS)) continue;
    seen.add(key);
    const typedKey = key as AssetProviderKey;
    const def = PROVIDER_DEFS[typedKey];
    const backendLabel = optionalString(entry.label);
    providers.push({
      key: typedKey,
      label: backendLabel ?? def.fallback_label,
      description: def.description,
      configured: entry.configured === true,
      config_hint: def.config_hint,
      config_error: optionalString(entry.config_error),
    });
  }
  return { providers, any_configured: providers.some((provider) => provider.configured) };
}

// ---------------------------------------------------------------------------
// Domain collection sources + background task
// ---------------------------------------------------------------------------

/**
 * Registered backend domain sources (`src/assets/domain.rs` built-ins +
 * `src/assets/ce_sources` mapping-platform adapters). The backend has no endpoint that lists
 * domain sources yet, so the ids are centralized here — keep in sync with
 * `all_domain_sources()` if a source is added. Mapping-platform labels come from the provider
 * status endpoint (falling back to {@link PROVIDER_DEFS}) instead of being duplicated here.
 */
export interface DomainCollectSourceOption {
  id: DomainCollectSourceId;
  /** Built-in source label; mapping-platform entries resolve their label from provider status. */
  label: string | null;
  provider_key: AssetProviderKey | null;
  hint: string;
}

export const DOMAIN_COLLECT_SOURCES: readonly DomainCollectSourceOption[] = [
  { id: "dns", label: "DNS (MX/TXT/NS)", provider_key: null, hint: "查询 DNS 记录（MX / TXT / NS）" },
  {
    id: "ct",
    label: "Certificate Transparency (crt.sh)",
    provider_key: null,
    hint: "从公开证书透明日志 crt.sh 提取域名",
  },
  {
    id: "existing",
    label: "Existing JS/traffic data",
    provider_key: null,
    hint: "从已有 JS 提取与流量记录中提取域名",
  },
  {
    id: "fofa",
    label: null,
    provider_key: "fofa",
    hint: "测绘平台（需在「设置 → 测绘平台」配置 Key）",
  },
  {
    id: "quake",
    label: null,
    provider_key: "quake",
    hint: "测绘平台（需在「设置 → 测绘平台」配置 Key）",
  },
  {
    id: "yingtu",
    label: null,
    provider_key: "yingtu",
    hint: "测绘平台（需在「设置 → 测绘平台」配置 Key）",
  },
  {
    id: "shodan",
    label: null,
    provider_key: "shodan",
    hint: "测绘平台（需在「设置 → 测绘平台」配置 Key）",
  },
];

export type DomainCollectSourceId = "dns" | "ct" | "existing" | "fofa" | "quake" | "yingtu" | "shodan";

export function domainCollectSourceLabel(
  option: DomainCollectSourceOption,
  providerStatus?: AssetProviderStatus | null,
): string {
  if (option.label) return option.label;
  if (option.provider_key) {
    const fromStatus = providerStatus?.providers.find((provider) => provider.key === option.provider_key)?.label;
    if (fromStatus?.trim()) return fromStatus.trim();
    return PROVIDER_DEFS[option.provider_key].fallback_label;
  }
  return option.id;
}

export type AssetCollectStatus = "pending" | "running" | "completed" | "failed" | "cancelled";

export interface AssetCollectProgress {
  done: number;
  total: number;
  /** 0-100. */
  percent: number;
  message: string;
}

export interface DueDiligenceCandidate {
  name: string;
  entid: string;
}

export interface AssetCollectTask {
  id: string;
  status: AssetCollectStatus;
  progress: AssetCollectProgress;
  domain: string;
  error: string | null;
  created_at: number | null;
  updated_at: number | null;
  /** Structured candidate companies (due diligence only, when search matched multiple). */
  candidates: DueDiligenceCandidate[];
}

export interface StartDomainCollectInput {
  domain: string;
  sources?: string[];
  status_probe?: boolean;
  whois?: boolean;
  project_id?: string | null;
  session_id?: string | null;
  signal?: AbortSignal;
}

export interface CollectTaskScopeParams {
  project_id?: string | null;
  session_id?: string | null;
  signal?: AbortSignal;
}

export function normalizeCollectStatus(raw: unknown): AssetCollectStatus | null {
  if (typeof raw !== "string") return null;
  const value = raw.trim().toLowerCase();
  if (
    value === "pending" ||
    value === "running" ||
    value === "completed" ||
    value === "failed" ||
    value === "cancelled"
  ) {
    return value;
  }
  return null;
}

function normalizeTaskCandidates(raw: unknown): DueDiligenceCandidate[] {
  if (!Array.isArray(raw)) return [];
  const out: DueDiligenceCandidate[] = [];
  const seen = new Set<string>();
  for (const entry of raw) {
    if (!isRecord(entry)) continue;
    const name = optionalString(entry.name);
    const entid = optionalString(entry.entid);
    if (!name || !entid || seen.has(entid)) continue;
    seen.add(entid);
    out.push({ name, entid });
  }
  return out;
}

export function normalizeCollectTask(raw: unknown, fallbackDomain = ""): AssetCollectTask | null {
  if (!isRecord(raw)) return null;
  const id = typeof raw.id === "string" ? raw.id.trim() : "";
  if (!id) return null;
  const status = normalizeCollectStatus(raw.status);
  if (!status) return null;
  const progressRaw = isRecord(raw.progress) ? raw.progress : {};
  const done = Math.max(0, Math.round(finiteNumber(progressRaw.done) ?? 0));
  const total = nonNegativeInt(progressRaw.total) ?? 0;
  const explicitPercent = finiteNumber(progressRaw.percent);
  const percent =
    explicitPercent !== undefined
      ? Math.min(100, Math.max(0, Math.round(explicitPercent)))
      : total > 0
        ? Math.min(100, Math.max(0, Math.round((done / total) * 100)))
        : 0;
  return {
    id,
    status,
    progress: {
      done,
      total,
      percent,
      message: typeof progressRaw.message === "string" ? progressRaw.message : "",
    },
    domain: optionalString(raw.domain) ?? fallbackDomain,
    error: optionalString(raw.error),
    created_at: normalizeTimestamp(raw.created_at),
    updated_at: normalizeTimestamp(raw.updated_at),
    candidates: normalizeTaskCandidates(raw.candidates),
  };
}

export function isCollectTaskActive(status: AssetCollectStatus): boolean {
  return status === "pending" || status === "running";
}

// ---------------------------------------------------------------------------
// Second batch: task kinds, paths, source/limit metadata
// ---------------------------------------------------------------------------

export const ASSET_TASK_KINDS = [
  "domain_collect",
  "domain_brute",
  "host_collide",
  "port_scan",
  "due_diligence",
] as const;

export type AssetTaskKind = (typeof ASSET_TASK_KINDS)[number];

export const ASSET_TASK_KIND_LABELS: Record<AssetTaskKind, string> = {
  domain_collect: "域名收集",
  domain_brute: "域名爆破",
  host_collide: "HOST 碰撞",
  port_scan: "端口扫描",
  due_diligence: "一键尽调",
};

export function assetTaskKindLabel(kind: AssetTaskKind): string {
  return ASSET_TASK_KIND_LABELS[kind] ?? kind;
}

/**
 * Task start / progress-cancel paths per `src/assets/http.rs`. Port scan only exposes its start
 * route; its task snapshots live in the shared registry and are queried/cancelled through the
 * domain-collect task routes (see the comment above `start_port_scan` in http.rs).
 */
export const ASSET_TASK_PATHS: Record<AssetTaskKind, { start: string; task: string }> = {
  domain_collect: { start: "/api/assets/collect/domain", task: "/api/assets/collect/domain" },
  domain_brute: { start: "/api/assets/brute/domain", task: "/api/assets/brute/domain" },
  host_collide: { start: "/api/assets/collide/host", task: "/api/assets/collide/host" },
  port_scan: { start: "/api/assets/scan/port", task: "/api/assets/collect/domain" },
  due_diligence: { start: "/api/assets/due-diligence", task: "/api/assets/due-diligence/tasks" },
};

export interface AssetTaskScope {
  project_id: string | null;
  session_id: string | null;
}

/** Task launched from this page (the backend has no task-list endpoint yet). */
export interface TrackedAssetTask {
  id: string;
  kind: AssetTaskKind;
  task: AssetCollectTask;
  scope: AssetTaskScope;
  /** Short target display captured when the task started (port scan may show "imported"). */
  target: string;
  /** Optional request summary (mode / sources / flags) shown in the task list. */
  note: string;
  started_at: number;
}

export function taskMatchesScope(task: TrackedAssetTask, projectId: string | null, sessionId: string | null): boolean {
  if (projectId && task.scope.project_id !== projectId) return false;
  if (sessionId && task.scope.session_id !== sessionId) return false;
  return true;
}

export const DOMAIN_BRUTE_SOURCES = [
  { id: "roots", label: "词根（roots）", hint: "从已有子域名与 JS 接口中提取词根" },
  { id: "suffixes", label: "后缀组合（suffixes）", hint: "词根与常用后缀 / 数字组合" },
  { id: "permute", label: "排列组合（permute）", hint: "已知子域名两两组合（- / . 形式）" },
  { id: "company", label: "企业名称（company）", hint: "从已收集企业名称 / 产品名及拼音生成" },
  { id: "builtin", label: "内置字典（builtin）", hint: "内置常用子域前缀补充" },
  { id: "words", label: "自定义词（words）", hint: "使用下方自定义 words 列表；提供 words 时始终参与生成" },
] as const;

export type DomainBruteSourceId = (typeof DOMAIN_BRUTE_SOURCES)[number]["id"];

export const DOMAIN_BRUTE_LIMITS = {
  max_candidates: { min: 1, max: 5_000, default: 300 },
  words_max: 200,
  word_max_length: 200,
} as const;

export const HOST_COLLIDE_DEFAULTS = {
  ports: [80, 443] as const,
  paths: ["/", "/admin", "/login", "/api"] as const,
  max_requests: 600,
  timeout_ms: 8_000,
} as const;

export const HOST_COLLIDE_LIMITS = {
  port: { min: 1, max: 65_535 },
  max_requests: { min: 1, max: 2_000 },
  timeout_ms: { min: 1_000, max: 120_000 },
} as const;

export const PORT_SCAN_MODES = [
  {
    id: "import",
    label: "导入（import）",
    description:
      "调用 naabu -passive 从 Shodan InternetDB 导入公开端口（写入未验证的 port_service 资产），不主动连接目标。",
  },
  {
    id: "verify",
    label: "验证（verify）",
    description: "只对授权范围内的地址主动执行端口验证；范围外地址默认跳过。",
  },
  {
    id: "both",
    label: "导入并验证（both）",
    description: "先导入公开端口，再对授权范围内（或已确认允许的范围外）地址主动验证。",
  },
] as const;

export type PortScanMode = (typeof PORT_SCAN_MODES)[number]["id"];

export const PORT_SCAN_LIMITS = {
  max_hosts: { min: 1, max: 1_024, default: 256 },
} as const;

export interface StartDomainBruteInput {
  domain: string;
  words?: string[];
  sources?: string[];
  status_probe?: boolean;
  max_candidates?: number;
  project_id?: string | null;
  session_id?: string | null;
  signal?: AbortSignal;
}

export interface StartHostCollideInput {
  targets: string[];
  hosts?: string[];
  ports?: number[];
  paths?: string[];
  max_requests?: number;
  timeout_ms?: number;
  project_id?: string | null;
  session_id?: string | null;
  signal?: AbortSignal;
}

export interface StartPortScanInput {
  mode: PortScanMode;
  targets?: string[];
  ports?: string;
  verify_out_of_scope?: boolean;
  max_hosts?: number;
  project_id?: string | null;
  session_id?: string | null;
  signal?: AbortSignal;
}

export const DUE_DILIGENCE_LIMITS = {
  max_queries: { min: 1, max: 100, default: 50 },
  company_max_length: 100,
} as const;

export interface StartDueDiligenceInput {
  company: string;
  entid?: string | null;
  max_queries?: number;
  project_id?: string | null;
  session_id?: string | null;
  signal?: AbortSignal;
}

function requireTaskOwner(
  projectIdRaw: string | null | undefined,
  sessionIdRaw: string | null | undefined,
  actionLabel: string,
): { projectId: string; sessionId: string } {
  const projectId = projectIdRaw?.trim() ?? "";
  const sessionId = sessionIdRaw?.trim() ?? "";
  if (!projectId && !sessionId) {
    throw new ApiError(400, `${actionLabel}需要指定项目或会话范围`);
  }
  return { projectId, sessionId };
}

function taskScopeQuery(scope: { project_id?: string | null; session_id?: string | null }): string {
  const search = new URLSearchParams();
  const projectId = scope.project_id?.trim();
  if (projectId) search.set("project_id", projectId);
  const sessionId = scope.session_id?.trim();
  if (sessionId) search.set("session_id", sessionId);
  if (!projectId && !sessionId) {
    throw new ApiError(400, "进度查询和取消任务需要指定项目或会话范围");
  }
  return search.toString();
}

// ---------------------------------------------------------------------------
// API functions
// ---------------------------------------------------------------------------

/** GET /api/assets — paginated asset list filtered by kind / q / project / session. */
export async function listAssets(params: AssetListParams = {}): Promise<AssetsListResponse> {
  const query = buildListQuery({ ...params, limit: params.limit ?? ASSET_PAGE_SIZE });
  const raw = await requestJson<unknown>(`/api/assets${query ? `?${query}` : ""}`, {
    headers: { Accept: "application/json" },
    signal: params.signal,
  });
  return normalizeAssetList(raw);
}

/** GET /api/assets/summary — per-kind asset counts for the active scope. */
export async function getAssetSummary(params: AssetScopeParams = {}): Promise<AssetsSummary> {
  const query = buildScopeQuery(params);
  const raw = await requestJson<unknown>(`/api/assets/summary${query ? `?${query}` : ""}`, {
    headers: { Accept: "application/json" },
    signal: params.signal,
  });
  return normalizeAssetsSummary(raw);
}

/** GET /api/assets/{id} — single asset detail including source records, scoped by ownership. */
export async function getAssetDetail(id: string, scope: AssetScopeParams = {}): Promise<AssetRecord> {
  const trackId = id.trim();
  if (!trackId) throw new ApiError(400, "缺少资产 ID");
  const query = buildScopeQuery(scope);
  const raw = await requestJson<unknown>(`/api/assets/${encodeURIComponent(trackId)}${query ? `?${query}` : ""}`, {
    headers: { Accept: "application/json" },
    signal: scope.signal,
  });
  const detail = normalizeAssetDetail(raw);
  if (!detail) throw new ApiError(500, "资产详情格式无效");
  return detail;
}

export interface ClearAssetsParams {
  project_id?: string | null;
  session_id?: string | null;
  /** Explicit full wipe; must not be combined with project_id / session_id. */
  all?: boolean;
  signal?: AbortSignal;
}

export interface ClearAssetsResult {
  ok: boolean;
  deleted: number;
}

/**
 * DELETE /api/assets — requires project_id, session_id or all=true (backend rejects unscoped
 * clears with 400 and rejects `all=true` combined with scope filters).
 */
export async function clearAssets(options: ClearAssetsParams = {}): Promise<ClearAssetsResult> {
  const projectId = options.project_id?.trim();
  const sessionId = options.session_id?.trim();
  const search = new URLSearchParams();
  if (options.all) {
    if (projectId || sessionId) {
      throw new ApiError(400, "all=true 不能与 project_id 或 session_id 同时使用");
    }
    search.set("all", "true");
  } else {
    if (!projectId && !sessionId) {
      throw new ApiError(400, "清空资产必须指定 project_id、session_id 或 all=true");
    }
    if (projectId) search.set("project_id", projectId);
    if (sessionId) search.set("session_id", sessionId);
  }
  const raw = await requestJson<unknown>(`/api/assets?${search.toString()}`, {
    method: "DELETE",
    headers: { Accept: "application/json" },
    signal: options.signal,
  });
  const record = isRecord(raw) ? raw : {};
  return { ok: record.ok === true, deleted: nonNegativeInt(record.deleted) ?? 0 };
}

/**
 * GET /api/assets/providers/status — configured/not-configured state for the four survey
 * platforms (fofa / quake / yingtu / shodan) and Fengniao. Only booleans are returned; the
 * frontend never receives or renders credential values.
 */
export async function getAssetProviderStatus(signal?: AbortSignal): Promise<AssetProviderStatus> {
  const raw = await requestJson<unknown>("/api/assets/providers/status", {
    headers: { Accept: "application/json" },
    signal,
  });
  return normalizeAssetProviderStatus(raw);
}

/**
 * POST /api/assets/collect/domain — start a domain collection task. At least one of
 * `project_id` / `session_id` is required by the backend (and checked here so no request is sent
 * without a scope).
 */
export async function startDomainCollect(input: StartDomainCollectInput): Promise<AssetCollectTask> {
  const domain = input.domain.trim();
  if (!domain) throw new ApiError(400, "请输入要收集的域名");
  const projectId = input.project_id?.trim();
  const sessionId = input.session_id?.trim();
  if (!projectId && !sessionId) {
    throw new ApiError(400, "域名收集需要指定项目或会话范围");
  }
  const body: Record<string, unknown> = { domain };
  const sources = (input.sources ?? []).map((source) => source.trim()).filter(Boolean);
  if (sources.length > 0) body.sources = sources;
  if (typeof input.status_probe === "boolean") body.status_probe = input.status_probe;
  if (typeof input.whois === "boolean") body.whois = input.whois;
  if (projectId) body.project_id = projectId;
  if (sessionId) body.session_id = sessionId;
  const raw = await requestJson<unknown>("/api/assets/collect/domain", {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json" },
    body: JSON.stringify(body),
    signal: input.signal,
  });
  const task = normalizeCollectTask(raw, domain);
  if (!task) throw new ApiError(500, "域名收集任务响应格式无效");
  return task;
}

/** POST /api/assets/brute/domain — start a domain brute-force task. */
export async function startDomainBrute(input: StartDomainBruteInput): Promise<AssetCollectTask> {
  const domain = input.domain.trim();
  if (!domain) throw new ApiError(400, "请输入要爆破的域名");
  const { projectId, sessionId } = requireTaskOwner(input.project_id, input.session_id, "域名爆破");
  const body: Record<string, unknown> = { domain };
  const words = (input.words ?? []).map((word) => word.trim()).filter(Boolean);
  if (words.length > 0) body.words = words;
  const sources = (input.sources ?? []).map((source) => source.trim()).filter(Boolean);
  if (sources.length > 0) body.sources = sources;
  if (typeof input.status_probe === "boolean") body.status_probe = input.status_probe;
  if (typeof input.max_candidates === "number" && Number.isFinite(input.max_candidates)) {
    body.max_candidates = Math.round(input.max_candidates);
  }
  if (projectId) body.project_id = projectId;
  if (sessionId) body.session_id = sessionId;
  const raw = await requestJson<unknown>(ASSET_TASK_PATHS.domain_brute.start, {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json" },
    body: JSON.stringify(body),
    signal: input.signal,
  });
  const task = normalizeCollectTask(raw, domain);
  if (!task) throw new ApiError(500, "域名爆破任务响应格式无效");
  return task;
}

/** POST /api/assets/collide/host — start a HOST collision task. */
export async function startHostCollide(input: StartHostCollideInput): Promise<AssetCollectTask> {
  const targets = (input.targets ?? []).map((target) => target.trim()).filter(Boolean);
  if (targets.length === 0) throw new ApiError(400, "HOST 碰撞需要至少一个目标地址");
  const { projectId, sessionId } = requireTaskOwner(input.project_id, input.session_id, "HOST 碰撞");
  const body: Record<string, unknown> = { targets };
  const hosts = (input.hosts ?? []).map((host) => host.trim()).filter(Boolean);
  if (hosts.length > 0) body.hosts = hosts;
  const ports = (input.ports ?? []).filter((port) => Number.isFinite(port));
  if (ports.length > 0) body.ports = ports.map((port) => Math.round(port));
  const paths = (input.paths ?? []).map((path) => path.trim()).filter(Boolean);
  if (paths.length > 0) body.paths = paths;
  if (typeof input.max_requests === "number" && Number.isFinite(input.max_requests)) {
    body.max_requests = Math.round(input.max_requests);
  }
  if (typeof input.timeout_ms === "number" && Number.isFinite(input.timeout_ms)) {
    body.timeout_ms = Math.round(input.timeout_ms);
  }
  if (projectId) body.project_id = projectId;
  if (sessionId) body.session_id = sessionId;
  const raw = await requestJson<unknown>(ASSET_TASK_PATHS.host_collide.start, {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json" },
    body: JSON.stringify(body),
    signal: input.signal,
  });
  const task = normalizeCollectTask(raw, targets.join(","));
  if (!task) throw new ApiError(500, "HOST 碰撞任务响应格式无效");
  return task;
}

/** POST /api/assets/scan/port — start a port scan task (naabu). */
export async function startPortScan(input: StartPortScanInput): Promise<AssetCollectTask> {
  if (!PORT_SCAN_MODES.some((mode) => mode.id === input.mode)) {
    throw new ApiError(400, "端口扫描模式无效（应为 import、verify 或 both）");
  }
  const { projectId, sessionId } = requireTaskOwner(input.project_id, input.session_id, "端口扫描");
  const targets = (input.targets ?? []).map((target) => target.trim()).filter(Boolean);
  const body: Record<string, unknown> = { mode: input.mode };
  if (targets.length > 0) body.targets = targets;
  const ports = typeof input.ports === "string" ? input.ports.trim() : "";
  if (ports) body.ports = ports;
  if (typeof input.verify_out_of_scope === "boolean") body.verify_out_of_scope = input.verify_out_of_scope;
  if (typeof input.max_hosts === "number" && Number.isFinite(input.max_hosts)) {
    body.max_hosts = Math.round(input.max_hosts);
  }
  if (projectId) body.project_id = projectId;
  if (sessionId) body.session_id = sessionId;
  // The confirmation header is only attached when the user explicitly confirmed
  // `verify_out_of_scope` in the UI dialog; false/omitted never carries the header.
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    Accept: "application/json",
  };
  if (input.verify_out_of_scope === true) {
    headers["X-Asset-Confirm-Out-Of-Scope"] = "true";
  }
  const raw = await requestJson<unknown>(ASSET_TASK_PATHS.port_scan.start, {
    method: "POST",
    headers,
    body: JSON.stringify(body),
    signal: input.signal,
  });
  const task = normalizeCollectTask(raw, targets.length > 0 ? targets.join(",") : "imported");
  if (!task) throw new ApiError(500, "端口扫描任务响应格式无效");
  return task;
}

/** GET task snapshot for any asset task kind; scope query params are mandatory. */
export async function getAssetTask(
  kind: AssetTaskKind,
  taskId: string,
  scope: CollectTaskScopeParams = {},
): Promise<AssetCollectTask> {
  const id = taskId.trim();
  if (!id) throw new ApiError(400, "缺少任务 ID");
  const query = taskScopeQuery(scope);
  const base = ASSET_TASK_PATHS[kind].task;
  const raw = await requestJson<unknown>(`${base}/${encodeURIComponent(id)}?${query}`, {
    headers: { Accept: "application/json" },
    signal: scope.signal,
  });
  const task = normalizeCollectTask(raw);
  if (!task) throw new ApiError(500, `${assetTaskKindLabel(kind)}任务状态格式无效`);
  return task;
}

/** POST task cancel for any asset task kind; scope query params are mandatory. */
export async function cancelAssetTask(
  kind: AssetTaskKind,
  taskId: string,
  scope: CollectTaskScopeParams = {},
): Promise<AssetCollectTask> {
  const id = taskId.trim();
  if (!id) throw new ApiError(400, "缺少任务 ID");
  const query = taskScopeQuery(scope);
  const base = ASSET_TASK_PATHS[kind].task;
  const raw = await requestJson<unknown>(`${base}/${encodeURIComponent(id)}/cancel?${query}`, {
    method: "POST",
    headers: { Accept: "application/json" },
    signal: scope.signal,
  });
  const task = normalizeCollectTask(raw);
  if (!task) throw new ApiError(500, `${assetTaskKindLabel(kind)}取消任务响应格式无效`);
  return task;
}

/** GET /api/assets/collect/domain/{task_id} — poll a domain collection task. */
export async function getDomainCollectTask(
  taskId: string,
  scope: CollectTaskScopeParams = {},
): Promise<AssetCollectTask> {
  return getAssetTask("domain_collect", taskId, scope);
}

/** POST /api/assets/collect/domain/{task_id}/cancel — cancel a domain collection task. */
export async function cancelDomainCollectTask(
  taskId: string,
  scope: CollectTaskScopeParams = {},
): Promise<AssetCollectTask> {
  return cancelAssetTask("domain_collect", taskId, scope);
}

// ---------------------------------------------------------------------------
// Due diligence task + report + downloads (batch 3)
// ---------------------------------------------------------------------------

export async function startDueDiligence(input: StartDueDiligenceInput): Promise<AssetCollectTask> {
  const company = input.company.trim();
  if (!company) throw new ApiError(400, "请输入要尽调的企业名称");
  if ([...company].length > DUE_DILIGENCE_LIMITS.company_max_length) {
    throw new ApiError(400, `企业名称最多 ${DUE_DILIGENCE_LIMITS.company_max_length} 个字符`);
  }
  const { projectId, sessionId } = requireTaskOwner(input.project_id, input.session_id, "一键尽调");
  const body: Record<string, unknown> = { company };
  const entid = input.entid?.trim();
  if (entid) body.entid = entid;
  if (typeof input.max_queries === "number" && Number.isFinite(input.max_queries)) {
    body.max_queries = Math.round(input.max_queries);
  }
  if (projectId) body.project_id = projectId;
  if (sessionId) body.session_id = sessionId;
  const raw = await requestJson<unknown>(ASSET_TASK_PATHS.due_diligence.start, {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json" },
    body: JSON.stringify(body),
    signal: input.signal,
  });
  const task = normalizeCollectTask(raw, company);
  if (!task) throw new ApiError(500, "尽调任务响应格式无效");
  return task;
}

export interface DueDiligenceRiskBasis {
  dimension: string;
  label: string;
  queried: boolean;
  record_count: number | null;
  severity: string;
  weight: number;
  contribution: number;
  note: string;
}

export interface DueDiligenceDimensionStatus {
  dimension: string;
  label: string;
  /** `ok` | `no_records` | `failed` | `not_queried`. */
  status: string;
  record_count: number | null;
  error: string | null;
}

export interface DueDiligenceReport {
  ok: boolean;
  report_id: string;
  /** Backend asset id normalized to a string (the endpoint also accepts it as `{id}`). */
  asset_id: string | null;
  project_id: string | null;
  session_id: string | null;
  queried_at: number | null;
  query_date: string;
  company_name: string;
  entid: string;
  credit_code: string | null;
  risk_rating: string;
  risk_score: number;
  rating_rules: string;
  rating_basis: DueDiligenceRiskBasis[];
  rating_basis_summary: string;
  basic_info: Record<string, unknown>;
  equity_structure: Array<Record<string, unknown>>;
  equity_structure_total: number;
  key_personnel: Array<Record<string, unknown>>;
  key_personnel_total: number;
  investments: Array<Record<string, unknown>>;
  investments_total: number;
  recent_changes: Array<Record<string, unknown>>;
  recent_changes_total: number;
  risk_info: Record<string, unknown>;
  comprehensive_judgment: string;
  suggestions: string[];
  dimension_status: DueDiligenceDimensionStatus[];
  queries_used: number;
  queries_limit: number;
  partial: boolean;
  warnings: string[];
  markdown: string;
}

function recordArray(value: unknown): Array<Record<string, unknown>> {
  return Array.isArray(value) ? value.filter(isRecord) : [];
}

function stringArray(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((entry): entry is string => typeof entry === "string") : [];
}

function normalizeDueDiligenceRiskBasis(raw: unknown): DueDiligenceRiskBasis | null {
  if (!isRecord(raw)) return null;
  const dimension = optionalString(raw.dimension) ?? "";
  const label = optionalString(raw.label) ?? dimension;
  return {
    dimension,
    label,
    queried: raw.queried === true,
    record_count: nonNegativeInt(raw.record_count) ?? null,
    severity: optionalString(raw.severity) ?? "",
    weight: nonNegativeInt(raw.weight) ?? 0,
    contribution: nonNegativeInt(raw.contribution) ?? 0,
    note: typeof raw.note === "string" ? raw.note : "",
  };
}

function normalizeDueDiligenceDimension(raw: unknown): DueDiligenceDimensionStatus | null {
  if (!isRecord(raw)) return null;
  const dimension = optionalString(raw.dimension) ?? "";
  if (!dimension) return null;
  return {
    dimension,
    label: optionalString(raw.label) ?? dimension,
    status: optionalString(raw.status) ?? "not_queried",
    record_count: nonNegativeInt(raw.record_count) ?? null,
    error: optionalString(raw.error),
  };
}

export function normalizeDueDiligenceReport(raw: unknown): DueDiligenceReport | null {
  if (!isRecord(raw)) return null;
  const companyName = optionalString(raw.company_name);
  if (!companyName) return null;
  const equity = recordArray(raw.equity_structure);
  const personnel = recordArray(raw.key_personnel);
  const investments = recordArray(raw.investments);
  const changes = recordArray(raw.recent_changes);
  const basis = Array.isArray(raw.rating_basis)
    ? raw.rating_basis
        .map(normalizeDueDiligenceRiskBasis)
        .filter((item): item is DueDiligenceRiskBasis => item !== null)
    : [];
  const dimensions = Array.isArray(raw.dimension_status)
    ? raw.dimension_status
        .map(normalizeDueDiligenceDimension)
        .filter((item): item is DueDiligenceDimensionStatus => item !== null)
    : [];
  const assetIdRaw = raw.asset_id;
  const assetId =
    typeof assetIdRaw === "number" && Number.isFinite(assetIdRaw)
      ? String(Math.round(assetIdRaw))
      : optionalString(assetIdRaw);
  return {
    ok: raw.ok === true,
    report_id: optionalString(raw.report_id) ?? "",
    asset_id: assetId,
    project_id: optionalString(raw.project_id),
    session_id: optionalString(raw.session_id),
    queried_at: normalizeTimestamp(raw.queried_at),
    query_date: optionalString(raw.query_date) ?? "",
    company_name: companyName,
    entid: optionalString(raw.entid) ?? "",
    credit_code: optionalString(raw.credit_code),
    risk_rating: optionalString(raw.risk_rating) ?? "未知",
    risk_score: nonNegativeInt(raw.risk_score) ?? 0,
    rating_rules: typeof raw.rating_rules === "string" ? raw.rating_rules : "",
    rating_basis: basis,
    rating_basis_summary: typeof raw.rating_basis_summary === "string" ? raw.rating_basis_summary : "",
    basic_info: isRecord(raw.basic_info) ? raw.basic_info : {},
    equity_structure: equity,
    equity_structure_total: nonNegativeInt(raw.equity_structure_total) ?? equity.length,
    key_personnel: personnel,
    key_personnel_total: nonNegativeInt(raw.key_personnel_total) ?? personnel.length,
    investments,
    investments_total: nonNegativeInt(raw.investments_total) ?? investments.length,
    recent_changes: changes,
    recent_changes_total: nonNegativeInt(raw.recent_changes_total) ?? changes.length,
    risk_info: isRecord(raw.risk_info) ? raw.risk_info : {},
    comprehensive_judgment: typeof raw.comprehensive_judgment === "string" ? raw.comprehensive_judgment : "",
    suggestions: stringArray(raw.suggestions),
    dimension_status: dimensions,
    queries_used: nonNegativeInt(raw.queries_used) ?? 0,
    queries_limit: nonNegativeInt(raw.queries_limit) ?? 0,
    partial: raw.partial === true,
    warnings: stringArray(raw.warnings),
    markdown: typeof raw.markdown === "string" ? raw.markdown : "",
  };
}

function requireScopeQuery(scope: AssetScopeParams, message: string): string {
  if (!scope.project_id?.trim() && !scope.session_id?.trim() && !scope.unassigned) {
    throw new ApiError(400, message);
  }
  return buildScopeQuery(scope);
}

/** GET /api/assets/due-diligence/{report_id} — structured report (scope is mandatory). */
export async function getDueDiligenceReport(
  reportId: string,
  scope: AssetScopeParams = {},
): Promise<DueDiligenceReport> {
  const id = reportId.trim();
  if (!id) throw new ApiError(400, "缺少报告 ID");
  const query = requireScopeQuery(scope, "获取尽调报告需要指定项目或会话范围");
  const raw = await requestJson<unknown>(
    `/api/assets/due-diligence/${encodeURIComponent(id)}${query ? `?${query}` : ""}`,
    {
      headers: { Accept: "application/json" },
      signal: scope.signal,
    },
  );
  const report = normalizeDueDiligenceReport(raw);
  if (!report) throw new ApiError(500, "尽调报告格式无效");
  return report;
}

export interface AssetDownload {
  blob: Blob;
  filename: string;
}

export function parseAttachmentFilename(header: string | null | undefined, fallback: string): string {
  if (!header) return fallback;
  const star = /filename\*\s*=\s*(?:UTF-8'')?([^;]+)/i.exec(header);
  if (star?.[1]) {
    const raw = star[1].trim().replace(/^"|"$/g, "");
    try {
      return decodeURIComponent(raw) || fallback;
    } catch {
      return raw || fallback;
    }
  }
  const plain = /filename\s*=\s*(?:"([^"]+)"|([^;]+))/i.exec(header);
  const value = (plain?.[1] ?? plain?.[2] ?? "").trim();
  return value || fallback;
}

async function responseErrorMessage(res: Response): Promise<string> {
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
    // Body unreadable — keep the status-based message.
  }
  return message;
}

async function fetchDownload(path: string, init: RequestInit, fallbackFilename: string): Promise<AssetDownload> {
  let res: Response;
  try {
    res = await fetch(path, { cache: "no-store", ...init });
  } catch (error) {
    if (error instanceof Error && error.name === "AbortError") throw error;
    throw new ApiError(0, "无法连接后端服务");
  }
  if (!res.ok) throw new ApiError(res.status, await responseErrorMessage(res));
  let blob: Blob;
  try {
    blob = await res.blob();
  } catch {
    throw new ApiError(res.status, "下载响应读取失败");
  }
  const filename = parseAttachmentFilename(res.headers.get("content-disposition"), fallbackFilename);
  return { blob, filename };
}

/** GET /api/assets/due-diligence/{report_id}/export — download the Markdown report. */
export async function exportDueDiligenceReport(reportId: string, scope: AssetScopeParams = {}): Promise<AssetDownload> {
  const id = reportId.trim();
  if (!id) throw new ApiError(400, "缺少报告 ID");
  const query = requireScopeQuery(scope, "导出尽调报告需要指定项目或会话范围");
  return fetchDownload(
    `/api/assets/due-diligence/${encodeURIComponent(id)}/export?${query}`,
    { headers: { Accept: "text/markdown" }, signal: scope.signal },
    "due-diligence.md",
  );
}

export type AssetExportFormat = "json" | "csv";

export interface ExportAssetsParams extends AssetScopeParams {
  format: AssetExportFormat;
  kind?: AssetKind | "all" | null;
  q?: string | null;
}

/** GET /api/assets/export — download matching assets as JSON or CSV (scope is mandatory). */
export async function exportAssets(params: ExportAssetsParams): Promise<AssetDownload> {
  if (params.format !== "json" && params.format !== "csv") {
    throw new ApiError(400, "导出格式无效（应为 json 或 csv）");
  }
  if (!params.project_id?.trim() && !params.session_id?.trim() && !params.unassigned) {
    throw new ApiError(400, "导出资产需要指定项目或会话范围");
  }
  const search = new URLSearchParams();
  search.set("format", params.format);
  if (params.kind && params.kind !== "all") search.set("kind", params.kind);
  const q = params.q?.trim();
  if (q) search.set("q", q);
  appendScopeParams(search, params);
  return fetchDownload(
    `/api/assets/export?${search.toString()}`,
    {
      headers: { Accept: params.format === "csv" ? "text/csv" : "application/json" },
      signal: params.signal,
    },
    `assets-export.${params.format}`,
  );
}

/** Trigger a browser download for a fetched blob (no-op outside the browser). */
export function triggerBlobDownload(blob: Blob, filename: string): void {
  if (typeof document === "undefined") return;
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  anchor.rel = "noopener";
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

// ---------------------------------------------------------------------------
// Full collection + dictionary (phase 2)
// ---------------------------------------------------------------------------

export const FULL_COLLECT_STEPS = [
  { name: "source_query", label: "来源查询" },
  { name: "dictionary_extraction", label: "字典提取" },
  { name: "domain_brute", label: "域名爆破" },
  { name: "address_resolution", label: "地址解析" },
  { name: "port_scan", label: "端口扫描" },
  { name: "certificate_query", label: "证书查询" },
  { name: "js_endpoint_extraction", label: "JS 接口提取" },
] as const;

export type FullCollectStepName = (typeof FULL_COLLECT_STEPS)[number]["name"];

export type FullCollectStepStatus = "waiting" | "running" | "completed" | "failed" | "skipped" | "cancelled";

export interface FullCollectStep {
  name: string;
  label: string;
  status: FullCollectStepStatus;
  started_at: number | null;
  finished_at: number | null;
  result_count: number | null;
  error: string | null;
  details: unknown;
  round: number;
}

export type FullCollectTaskStatus = "pending" | "running" | "completed" | "failed" | "cancelled";

export interface FullCollectTask {
  id: string;
  status: FullCollectTaskStatus;
  steps: FullCollectStep[];
  error: string | null;
  created_at: number | null;
  updated_at: number | null;
}

export interface FullCollectStepFlags {
  sources?: boolean;
  dictionary?: boolean;
  brute?: boolean;
  resolve?: boolean;
  port_scan?: boolean;
  certificate?: boolean;
  js?: boolean;
}

export interface StartFullCollectInput {
  project_id: string;
  session_id?: string | null;
  /** Domains, IPs and CIDRs; omitted = use the project scope's full targets. */
  targets?: string[];
  steps?: FullCollectStepFlags;
  rate_per_sec?: number;
  concurrency?: number;
  timeout_ms?: number;
  signal?: AbortSignal;
}

export function normalizeFullCollectStepStatus(raw: unknown): FullCollectStepStatus {
  const value = typeof raw === "string" ? raw.trim().toLowerCase() : "";
  if (value === "waiting" || value === "pending" || value === "queued" || value === "idle") return "waiting";
  if (value === "running" || value === "in_progress" || value === "started" || value === "active") return "running";
  if (value === "completed" || value === "complete" || value === "done" || value === "success" || value === "ok") {
    return "completed";
  }
  if (value === "failed" || value === "error") return "failed";
  if (value === "skipped" || value === "skip" || value === "ignored") return "skipped";
  if (value === "cancelled" || value === "canceled" || value === "cancel" || value === "aborted") return "cancelled";
  return "waiting";
}

const FULL_STEP_NAME_ALIASES: Record<string, FullCollectStepName> = {
  source_query: "source_query",
  sources: "source_query",
  source: "source_query",
  dictionary_extraction: "dictionary_extraction",
  dictionary: "dictionary_extraction",
  dict: "dictionary_extraction",
  dictionary_extract: "dictionary_extraction",
  domain_brute: "domain_brute",
  brute: "domain_brute",
  bruteforce: "domain_brute",
  address_resolution: "address_resolution",
  resolve: "address_resolution",
  address_resolve: "address_resolution",
  dns: "address_resolution",
  port_scan: "port_scan",
  port: "port_scan",
  ports: "port_scan",
  scan: "port_scan",
  certificate_query: "certificate_query",
  certificate: "certificate_query",
  cert: "certificate_query",
  cert_query: "certificate_query",
  js_endpoint_extraction: "js_endpoint_extraction",
  js_extract: "js_endpoint_extraction",
  js: "js_endpoint_extraction",
  js_analysis: "js_endpoint_extraction",
  js_endpoints: "js_endpoint_extraction",
};

const FULL_STEP_LABELS: Record<string, string> = Object.fromEntries(
  FULL_COLLECT_STEPS.map((step) => [step.name, step.label]),
);

function canonicalFullStepName(raw: unknown): string | null {
  const value =
    typeof raw === "string"
      ? raw
          .trim()
          .toLowerCase()
          .replace(/[-\s]+/g, "_")
      : "";
  if (!value) return null;
  return FULL_STEP_NAME_ALIASES[value] ?? value;
}

function normalizeFullCollectStep(raw: unknown, index: number): FullCollectStep | null {
  if (!isRecord(raw)) return null;
  const rawName = canonicalFullStepName(raw.name ?? raw.key ?? raw.step ?? raw.id);
  const fallback = FULL_COLLECT_STEPS[index];
  const name = rawName ?? fallback?.name ?? `step_${index}`;
  const label =
    optionalString(raw.label) ?? optionalString(raw.title) ?? FULL_STEP_LABELS[name] ?? fallback?.label ?? name;
  const roundRaw = finiteNumber(raw.round);
  const resultCountRaw = raw.result_count ?? raw.count ?? raw.found;
  return {
    name,
    label,
    status: normalizeFullCollectStepStatus(raw.status ?? raw.state),
    started_at: normalizeTimestamp(raw.started_at),
    finished_at: normalizeTimestamp(raw.finished_at),
    result_count: nonNegativeInt(resultCountRaw) ?? null,
    error: optionalString(raw.error) ?? optionalString(raw.reason),
    details: raw.details ?? null,
    round: roundRaw !== undefined && roundRaw >= 1 ? Math.round(roundRaw) : 1,
  };
}

export function normalizeFullCollectTask(raw: unknown): FullCollectTask | null {
  if (!isRecord(raw)) return null;
  const id = optionalString(raw.id);
  if (!id) return null;
  const status = normalizeCollectStatus(raw.status) ?? "pending";
  const steps: FullCollectStep[] = [];
  if (Array.isArray(raw.steps)) {
    raw.steps.forEach((entry, index) => {
      const step = normalizeFullCollectStep(entry, index);
      if (step) steps.push(step);
    });
  }
  return {
    id,
    status,
    steps,
    error: optionalString(raw.error),
    created_at: normalizeTimestamp(raw.created_at),
    updated_at: normalizeTimestamp(raw.updated_at),
  };
}

/** POST /api/assets/collect/full — start the one-click full collection task. */
export async function startFullCollect(input: StartFullCollectInput): Promise<FullCollectTask> {
  const projectId = input.project_id?.trim();
  if (!projectId) throw new ApiError(400, "一键收集需要指定项目");
  const body: Record<string, unknown> = { project_id: projectId };
  const targets = (input.targets ?? []).map((item) => item.trim()).filter(Boolean);
  if (targets.length > 0) body.targets = targets;
  if (input.steps) {
    const steps: Record<string, boolean> = {};
    for (const key of ["sources", "dictionary", "brute", "resolve", "port_scan", "certificate", "js"] as const) {
      const value = input.steps[key];
      if (typeof value === "boolean") steps[key] = value;
    }
    if (Object.keys(steps).length > 0) body.steps = steps;
  }
  if (typeof input.rate_per_sec === "number" && Number.isFinite(input.rate_per_sec)) {
    body.rate_per_sec = input.rate_per_sec;
  }
  if (typeof input.concurrency === "number" && Number.isFinite(input.concurrency)) {
    body.concurrency = Math.round(input.concurrency);
  }
  if (typeof input.timeout_ms === "number" && Number.isFinite(input.timeout_ms)) {
    body.timeout_ms = Math.round(input.timeout_ms);
  }
  const raw = await requestJson<unknown>("/api/assets/collect/full", {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json" },
    body: JSON.stringify(body),
    signal: input.signal,
  });
  const task = normalizeFullCollectTask(raw);
  if (!task) throw new ApiError(500, "一键收集任务响应格式无效");
  return task;
}

/** GET /api/assets/collect/full/{task_id} — poll the full collection task. */
export async function getFullCollectTask(taskId: string, scope: CollectTaskScopeParams = {}): Promise<FullCollectTask> {
  const id = taskId.trim();
  if (!id) throw new ApiError(400, "缺少任务 ID");
  const query = taskScopeQuery(scope);
  const raw = await requestJson<unknown>(`/api/assets/collect/full/${encodeURIComponent(id)}?${query}`, {
    headers: { Accept: "application/json" },
    signal: scope.signal,
  });
  const task = normalizeFullCollectTask(raw);
  if (!task) throw new ApiError(500, "一键收集任务状态格式无效");
  return task;
}

/** POST /api/assets/collect/full/{task_id}/cancel — cancel the full collection task. */
export async function cancelFullCollectTask(
  taskId: string,
  scope: CollectTaskScopeParams = {},
): Promise<FullCollectTask> {
  const id = taskId.trim();
  if (!id) throw new ApiError(400, "缺少任务 ID");
  const query = taskScopeQuery(scope);
  const raw = await requestJson<unknown>(`/api/assets/collect/full/${encodeURIComponent(id)}/cancel?${query}`, {
    method: "POST",
    headers: { Accept: "application/json" },
    signal: scope.signal,
  });
  const task = normalizeFullCollectTask(raw);
  if (!task) throw new ApiError(500, "一键收集任务取消响应格式无效");
  return task;
}

export type DictionaryScope = "global" | "project" | "all";
export type DictionaryTargetScope = "global" | "project";

export interface DictionarySource {
  project_id: string | null;
  channel: string;
  domain: string;
}

export interface DictionaryEntry {
  word: string;
  count: number;
  first_seen: number | null;
  /** Alias of `last_seen` used by older UI code. */
  last_seen: number | null;
  scope: DictionaryTargetScope | "unknown";
  sources: DictionarySource[];
  source_count: number;
}

export interface DictionaryListResponse {
  items: DictionaryEntry[];
  total: number;
  offset: number;
  limit: number;
}

export interface DictionaryListParams {
  scope?: DictionaryScope;
  project_id?: string | null;
  q?: string | null;
  offset?: number;
  limit?: number;
  signal?: AbortSignal;
}

export interface DictionaryExtractionWord {
  word: string;
  domains: string[];
}

export interface DictionaryExtraction {
  id: string;
  time: number | null;
  project_id: string | null;
  channel: string;
  source_label: string;
  root_domain: string;
  domains_processed: number;
  new_words: number;
  existing_words: number;
  auto_added: boolean;
  words: DictionaryExtractionWord[];
}

export interface DictionaryExtractionListResponse {
  items: DictionaryExtraction[];
  total: number;
  offset: number;
  limit: number;
}

export interface DictionaryExtractionParams {
  project_id?: string | null;
  offset?: number;
  limit?: number;
  signal?: AbortSignal;
}

function normalizeDictionaryScope(raw: unknown): DictionaryTargetScope | "unknown" {
  const value = typeof raw === "string" ? raw.trim().toLowerCase() : "";
  if (value === "global" || value === "shared") return "global";
  if (value === "project" || value === "local") return "project";
  return "unknown";
}

export function normalizeDictionarySource(raw: unknown): DictionarySource | null {
  if (!isRecord(raw)) return null;
  const channel = optionalString(raw.channel) ?? optionalString(raw.source) ?? "";
  const domain = optionalString(raw.domain) ?? optionalString(raw.source_domain) ?? "";
  const projectId = optionalString(raw.project_id);
  if (!channel && !domain) return null;
  return { project_id: projectId, channel, domain };
}

export function normalizeDictionaryEntry(raw: unknown): DictionaryEntry | null {
  if (!isRecord(raw)) return null;
  const word = optionalString(raw.word) ?? optionalString(raw.text) ?? optionalString(raw.term);
  if (!word) return null;
  const countRaw = finiteNumber(raw.count ?? raw.occurrences ?? raw.hits ?? raw.frequency);
  const sources: DictionarySource[] = [];
  if (Array.isArray(raw.sources)) {
    for (const entry of raw.sources) {
      const source = normalizeDictionarySource(entry);
      if (source) sources.push(source);
    }
  }
  const sourceCountRaw = finiteNumber(raw.source_count ?? raw.sources_count ?? raw.sourceCount);
  return {
    word,
    count: Math.max(0, Math.round(countRaw ?? 1)),
    first_seen: normalizeTimestamp(raw.first_seen ?? raw.first_seen_at),
    last_seen: normalizeTimestamp(raw.last_seen ?? raw.last_seen_at ?? raw.updated_at),
    scope: normalizeDictionaryScope(raw.scope ?? raw.dictionary_scope ?? raw.kind),
    sources,
    source_count: Math.max(0, Math.round(sourceCountRaw ?? sources.length)),
  };
}

export function normalizeDictionaryList(raw: unknown): DictionaryListResponse {
  const record = isRecord(raw) ? raw : {};
  const rawItems = Array.isArray(raw)
    ? raw
    : Array.isArray(record.items)
      ? record.items
      : Array.isArray(record.words)
        ? record.words
        : Array.isArray(record.entries)
          ? record.entries
          : Array.isArray(record.dictionary)
            ? record.dictionary
            : [];
  const items: DictionaryEntry[] = [];
  for (const entry of rawItems) {
    const normalized = normalizeDictionaryEntry(entry);
    if (normalized) items.push(normalized);
  }
  const offset = nonNegativeInt(record.offset) ?? 0;
  const limit = nonNegativeInt(record.limit) ?? Math.max(items.length, 100);
  const total = nonNegativeInt(record.total ?? record.count) ?? items.length;
  return { items, total, offset, limit };
}

/** GET /api/assets/dictionary — global/project/all dictionary entries. */
export async function listDictionary(params: DictionaryListParams = {}): Promise<DictionaryListResponse> {
  const search = new URLSearchParams();
  const scope = params.scope ?? "all";
  search.set("scope", scope);
  const projectId = params.project_id?.trim();
  if (scope === "project" && !projectId) {
    throw new ApiError(400, "查看项目字典需要指定项目");
  }
  if (projectId && scope !== "global") search.set("project_id", projectId);
  const q = params.q?.trim();
  if (q) search.set("q", q);
  const offset = nonNegativeInt(params.offset);
  if (offset !== undefined) search.set("offset", String(offset));
  const limit = nonNegativeInt(params.limit);
  if (limit !== undefined && limit > 0) search.set("limit", String(limit));
  const raw = await requestJson<unknown>(`/api/assets/dictionary?${search.toString()}`, {
    headers: { Accept: "application/json" },
    signal: params.signal,
  });
  return normalizeDictionaryList(raw);
}

export interface AddDictionaryWordsInput {
  project_id?: string | null;
  words: string | string[];
  signal?: AbortSignal;
}

export interface AddDictionaryWordsResult {
  ok: boolean;
  added: number;
  updated: number;
  scope: string;
  project_id: string | null;
  total: number;
  items: DictionaryEntry[];
}

/** POST /api/assets/dictionary — add words to the project dictionary (or global when project_id is blank). */
export async function addDictionaryWords(input: AddDictionaryWordsInput): Promise<AddDictionaryWordsResult> {
  let words: string | string[];
  if (typeof input.words === "string") {
    const trimmed = input.words.trim();
    if (!trimmed) throw new ApiError(400, "请输入要添加的词条");
    words = trimmed;
  } else {
    const list = input.words.map((word) => word.trim()).filter(Boolean);
    if (list.length === 0) throw new ApiError(400, "请输入要添加的词条");
    words = list;
  }
  const body: Record<string, unknown> = { words };
  const projectId = input.project_id?.trim();
  if (projectId) body.project_id = projectId;
  const raw = await requestJson<unknown>("/api/assets/dictionary", {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json" },
    body: JSON.stringify(body),
    signal: input.signal,
  });
  const record = isRecord(raw) ? raw : {};
  const rawItems = Array.isArray(record.items) ? record.items : [];
  const items: DictionaryEntry[] = [];
  for (const entry of rawItems) {
    const item = normalizeDictionaryEntry(entry);
    if (item) items.push(item);
  }
  return {
    ok: record.ok !== false,
    added: nonNegativeInt(record.added) ?? 0,
    updated: nonNegativeInt(record.updated) ?? 0,
    scope: optionalString(record.scope) ?? (projectId ? "project" : "global"),
    project_id: optionalString(record.project_id) ?? projectId ?? null,
    total: nonNegativeInt(record.total) ?? items.length,
    items,
  };
}

export type DictionaryDeleteScope = "global" | "project" | "all";

export interface DeleteDictionaryInput {
  /** `global` → `scope=global`, `project` → `project_id=...`, `all` → `all=true` (full clear). */
  scope: DictionaryDeleteScope;
  /** Required when `scope === "project"`. */
  project_id?: string | null;
  /** Delete one word (sent as `?word=` with the scope). */
  word?: string;
  /** Delete multiple words (sent in the JSON body with the scope). */
  words?: string[];
  signal?: AbortSignal;
}

export interface DeleteDictionaryResult {
  ok: boolean;
  deleted: number;
}

/**
 * DELETE /api/assets/dictionary — the single place that builds dictionary delete/clear requests:
 * - clear global dictionary only: `?scope=global`
 * - clear one project dictionary: `?project_id=<id>`
 * - clear global + every project dictionary: `?all=true`
 * - delete one word: `?word=<word>` + `scope=global` or `project_id=<id>`
 * - delete multiple words: JSON body `{ scope|project_id|all, words }`
 */
export async function deleteDictionaryEntries(input: DeleteDictionaryInput): Promise<DeleteDictionaryResult> {
  const scope = input.scope;
  const projectId = input.project_id?.trim();
  const words = (input.words ?? []).map((word) => word.trim()).filter(Boolean);
  const single = input.word?.trim() ?? "";
  if (scope === "project" && !projectId) {
    throw new ApiError(400, "清空或删除项目字典需要指定项目");
  }
  if (scope === "all" && (single || words.length > 0)) {
    throw new ApiError(400, "all=true 只能用于清空全部字典，不能同时删除指定词条");
  }
  const search = new URLSearchParams();
  if (scope === "global") search.set("scope", "global");
  else if (scope === "project") search.set("project_id", projectId as string);
  else search.set("all", "true");

  let body: Record<string, unknown> | null = null;
  if (single) {
    search.set("word", single);
  } else if (words.length === 1) {
    search.set("word", words[0]);
  } else if (words.length > 1) {
    body = {
      ...(scope === "global" ? { scope: "global" } : scope === "project" ? { project_id: projectId } : { all: true }),
      words,
    };
  }
  const init: RequestInit = {
    method: "DELETE",
    headers: {
      Accept: "application/json",
      ...(body ? { "Content-Type": "application/json" } : {}),
    },
    signal: input.signal,
  };
  if (body) init.body = JSON.stringify(body);
  const query = search.toString();
  const raw = await requestJson<unknown>(`/api/assets/dictionary${query ? `?${query}` : ""}`, init);
  const record = isRecord(raw) ? raw : {};
  return { ok: record.ok !== false, deleted: nonNegativeInt(record.deleted) ?? 0 };
}

/** Clear a single dictionary scope: global only (`scope=global`) or one project (`project_id`). */
export function clearDictionary(
  scope: "global" | "project",
  projectId?: string | null,
  signal?: AbortSignal,
): Promise<DeleteDictionaryResult> {
  return deleteDictionaryEntries({ scope, project_id: projectId, signal });
}

/** Delete one word from the global dictionary or a project dictionary (never the other layer). */
export function deleteDictionaryWord(
  scope: "global" | "project",
  projectId: string | null | undefined,
  word: string,
  signal?: AbortSignal,
): Promise<DeleteDictionaryResult> {
  return deleteDictionaryEntries({ scope, project_id: projectId, word, signal });
}

export function normalizeDictionaryExtractionWord(raw: unknown): DictionaryExtractionWord | null {
  if (typeof raw === "string") {
    const word = raw.trim();
    return word ? { word, domains: [] } : null;
  }
  if (!isRecord(raw)) return null;
  const word = optionalString(raw.word) ?? optionalString(raw.text) ?? optionalString(raw.term);
  if (!word) return null;
  const domainsRaw = Array.isArray(raw.domains) ? raw.domains : Array.isArray(raw.domain_list) ? raw.domain_list : [];
  const domains: string[] = [];
  for (const entry of domainsRaw) {
    if (typeof entry === "string" && entry.trim()) domains.push(entry.trim());
  }
  const singleDomain = optionalString(raw.domain);
  if (singleDomain && !domains.includes(singleDomain)) domains.push(singleDomain);
  return { word, domains };
}

export function normalizeDictionaryExtraction(raw: unknown, index = 0): DictionaryExtraction | null {
  if (!isRecord(raw)) return null;
  const time = normalizeTimestamp(raw.time ?? raw.created_at ?? raw.queried_at ?? raw.extracted_at);
  const channel = optionalString(raw.channel) ?? optionalString(raw.source) ?? "unknown";
  const rawWords = Array.isArray(raw.words)
    ? raw.words
    : Array.isArray(raw.items)
      ? raw.items
      : Array.isArray(raw.entries)
        ? raw.entries
        : [];
  const words: DictionaryExtractionWord[] = [];
  const seen = new Set<string>();
  for (const entry of rawWords) {
    const word = normalizeDictionaryExtractionWord(entry);
    if (!word || seen.has(word.word)) continue;
    seen.add(word.word);
    words.push(word);
  }
  const domainsProcessedRaw = finiteNumber(raw.domains_processed ?? raw.domain_count ?? raw.processed_domains);
  const newWordsRaw = finiteNumber(raw.new_words ?? raw.added_count ?? raw.new_count);
  const existingRaw = finiteNumber(raw.existing_words ?? raw.existing_count ?? raw.existing);
  const fallbackId = `${time ?? 0}:${channel}:${words.length}:${index}`;
  return {
    id: optionalString(raw.id) ?? fallbackId,
    time,
    project_id: optionalString(raw.project_id),
    channel,
    source_label: assetSourceLabel(channel),
    root_domain: optionalString(raw.root_domain) ?? "",
    domains_processed: Math.max(0, Math.round(domainsProcessedRaw ?? 0)),
    new_words: Math.max(0, Math.round(newWordsRaw ?? words.length)),
    existing_words: Math.max(0, Math.round(existingRaw ?? 0)),
    auto_added: raw.auto_added !== false,
    words,
  };
}

export function normalizeDictionaryExtractionList(raw: unknown): DictionaryExtractionListResponse {
  const record = isRecord(raw) ? raw : {};
  const rawItems = Array.isArray(raw)
    ? raw
    : Array.isArray(record.items)
      ? record.items
      : Array.isArray(record.extractions)
        ? record.extractions
        : Array.isArray(record.records)
          ? record.records
          : [];
  const items: DictionaryExtraction[] = [];
  rawItems.forEach((entry, index) => {
    const normalized = normalizeDictionaryExtraction(entry, index);
    if (normalized) items.push(normalized);
  });
  const offset = nonNegativeInt(record.offset) ?? 0;
  const limit = nonNegativeInt(record.limit) ?? Math.max(items.length, 100);
  const total = nonNegativeInt(record.total ?? record.count) ?? items.length;
  return { items, total, offset, limit };
}

/** GET /api/assets/dictionary/extractions — extraction history with per-word source domains. */
export async function listDictionaryExtractions(
  params: DictionaryExtractionParams = {},
): Promise<DictionaryExtractionListResponse> {
  const search = new URLSearchParams();
  const projectId = params.project_id?.trim();
  if (projectId) search.set("project_id", projectId);
  const offset = nonNegativeInt(params.offset);
  if (offset !== undefined) search.set("offset", String(offset));
  const limit = nonNegativeInt(params.limit);
  if (limit !== undefined && limit > 0) search.set("limit", String(limit));
  const query = search.toString();
  const raw = await requestJson<unknown>(`/api/assets/dictionary/extractions${query ? `?${query}` : ""}`, {
    headers: { Accept: "application/json" },
    signal: params.signal,
  });
  return normalizeDictionaryExtractionList(raw);
}

export interface ExportDictionaryParams {
  project_id?: string | null;
  scope?: DictionaryScope;
  signal?: AbortSignal;
}

/** GET /api/assets/dictionary/export — download dictionary words as a text file (one word per line). */
export async function exportDictionary(params: ExportDictionaryParams = {}): Promise<AssetDownload> {
  const search = new URLSearchParams();
  const scope = params.scope ?? "all";
  search.set("scope", scope);
  const projectId = params.project_id?.trim();
  if (scope === "project" && !projectId) {
    throw new ApiError(400, "导出项目词典需要指定项目");
  }
  if (projectId && scope !== "global") search.set("project_id", projectId);
  return fetchDownload(
    `/api/assets/dictionary/export?${search.toString()}`,
    { headers: { Accept: "text/plain" }, signal: params.signal },
    "assets-dictionary.txt",
  );
}

// ---------------------------------------------------------------------------
// SSE stream (/api/assets/stream)
// ---------------------------------------------------------------------------

export type AssetStreamAction = "new" | "update" | "delete" | "clear";

export interface AssetStreamEvent {
  type: "asset";
  action: AssetStreamAction;
  /** Present for `new` / `update` / `delete`; absent for `clear`. */
  asset?: AssetRecord;
}

/** Parse one SSE `data:` payload into a typed asset stream event. */
export function parseAssetStreamEvent(data: string): AssetStreamEvent | null {
  const trimmed = data.trim();
  if (!trimmed || trimmed === "[DONE]") return null;
  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    return null;
  }
  if (!isRecord(parsed)) return null;
  if (parsed.type !== "asset") return null;
  const action = typeof parsed.action === "string" ? parsed.action.trim() : "";
  if (action === "hello") return null;
  if (action === "clear") return { type: "asset", action: "clear" };
  if (action === "new" || action === "update" || action === "delete") {
    const asset = normalizeAsset(parsed.asset);
    if (!asset) return null;
    return { type: "asset", action, asset };
  }
  return null;
}

export interface AssetStreamHandlers {
  onEvent: (event: AssetStreamEvent) => void;
  onOpen?: () => void;
  onError?: () => void;
}

/**
 * Open `/api/assets/stream` with the shared reconnecting EventSource wrapper. The ownership
 * scope is applied server-side so only assets of that project/session are pushed.
 */
export function openAssetStream(handlers: AssetStreamHandlers, scope?: AssetScopeParams): () => void {
  const query = scope ? buildScopeQuery(scope) : "";
  return openReconnectingEventSource(query ? `/api/assets/stream?${query}` : "/api/assets/stream", {
    onMessage: (data) => {
      const event = parseAssetStreamEvent(data);
      if (event) handlers.onEvent(event);
    },
    onOpen: handlers.onOpen,
    onError: handlers.onError,
  });
}

// ---------------------------------------------------------------------------
// Presentation helpers
// ---------------------------------------------------------------------------

/** True when a project-scope asset is no longer in the project's current scope. */
export function isOutOfScopeAsset(asset: Pick<AssetRecord, "attributes">): boolean {
  const raw = asset.attributes.out_of_scope;
  if (raw === true || raw === 1) return true;
  return typeof raw === "string" && raw.trim().toLowerCase() === "true";
}

/** Stable display identifier for an asset row. */
export function assetDisplayValue(asset: Pick<AssetRecord, "value" | "label" | "id">): string {
  return asset.value || asset.label || asset.id;
}

/** Human-readable rendering of one attribute value for the detail sheet. */
export function formatAssetAttribute(value: unknown): string {
  if (value === null || value === undefined) return "—";
  if (typeof value === "string") return value || "—";
  if (typeof value === "number" || typeof value === "boolean") return String(value);
  return prettyJson(value);
}

/** True for object/array attribute values (rendered in a block `<pre>`). */
export function isComplexAttribute(value: unknown): boolean {
  return typeof value === "object" && value !== null;
}

/** Upsert an asset into a list (dedupes by id, keeps newest-seen first). */
export function upsertAssetRecords(prev: AssetRecord[], incoming: AssetRecord[]): AssetRecord[] {
  if (incoming.length === 0) return prev;
  const map = new Map<string, AssetRecord>();
  for (const item of prev) map.set(item.id, item);
  for (const item of incoming) map.set(item.id, item);
  return Array.from(map.values()).sort((a, b) => {
    const aTime = a.last_seen ?? a.first_seen ?? 0;
    const bTime = b.last_seen ?? b.first_seen ?? 0;
    if (aTime !== bTime) return bTime - aTime;
    return a.id.localeCompare(b.id);
  });
}
