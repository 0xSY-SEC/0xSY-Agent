// HTTP / SSE client and data types for the browser JS URL sitemap (/api/sitemap).

import { ApiError } from "./api";
import { openReconnectingEventSource } from "./event-source";
import { buildNodeReferenceMarkdown } from "./sitemap-layout";
import { fetchTrafficExport, replayTraffic, type TrafficReplayResult } from "./traffic";
import { isAbortError, isRecord } from "./utils";

export const SITEMAP_DRAG_MIME = "application/x-0xsy-sitemap-ref";
export const SITEMAP_AI_PROMPT = "请分析这些来自路线图的接口入口（鉴权、参数、潜在风险与下一步验证思路）。";
export const SITEMAP_DROP_PROMPT = "请分析这些来自路线图的路径入口（鉴权、参数与潜在风险）。";

export type SitemapNodeKind = "browser" | "site" | "script" | "endpoint";

/** Semantic endpoint tags assigned by the backend (`category_tag`). */
export const SITEMAP_CATEGORY_TAGS = [
  "list",
  "get",
  "add",
  "update",
  "delete",
  "export",
  "upload",
  "auth",
  "other",
] as const;

export type SitemapCategoryTag = (typeof SITEMAP_CATEGORY_TAGS)[number];
export type SitemapCategoryFilter = "all" | SitemapCategoryTag;

export const SITEMAP_CATEGORY_TAG_LABELS: Record<SitemapCategoryTag, string> = {
  list: "查询",
  get: "详情",
  add: "新增",
  update: "修改",
  delete: "删除",
  export: "导出",
  upload: "上传",
  auth: "认证",
  other: "其他",
};

export function normalizeSitemapCategoryTag(raw: unknown): SitemapCategoryTag {
  const value = typeof raw === "string" ? raw.trim().toLowerCase() : "";
  return (SITEMAP_CATEGORY_TAGS as readonly string[]).includes(value) ? (value as SitemapCategoryTag) : "other";
}

export function isSitemapCategoryFilter(raw: unknown): raw is SitemapCategoryFilter {
  if (raw === "all") return true;
  return typeof raw === "string" && (SITEMAP_CATEGORY_TAGS as readonly string[]).includes(raw);
}

export function categoryTagLabel(tag: SitemapCategoryTag): string {
  return SITEMAP_CATEGORY_TAG_LABELS[tag];
}

/** Subtle per-tag palette shared by tree rows, path list, node detail and filter chips. */
export function categoryTagBadgeClass(tag: SitemapCategoryTag): string {
  switch (tag) {
    case "list":
      return "border-sky-500/25 bg-sky-500/10 text-sky-700 dark:text-sky-300";
    case "get":
      return "border-emerald-500/25 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300";
    case "add":
      return "border-teal-500/25 bg-teal-500/10 text-teal-700 dark:text-teal-300";
    case "update":
      return "border-amber-500/25 bg-amber-500/10 text-amber-700 dark:text-amber-300";
    case "delete":
      return "border-red-500/25 bg-red-500/10 text-red-700 dark:text-red-300";
    case "export":
      return "border-violet-500/25 bg-violet-500/10 text-violet-700 dark:text-violet-300";
    case "upload":
      return "border-orange-500/25 bg-orange-500/10 text-orange-700 dark:text-orange-300";
    case "auth":
      return "border-blue-500/25 bg-blue-500/10 text-blue-700 dark:text-blue-300";
    default:
      return "border-border bg-muted/60 text-muted-foreground";
  }
}

export type SitemapCategoryTagCounts = Partial<Record<SitemapCategoryTag, number>>;

function normalizeCategoryTagCounts(raw: unknown): SitemapCategoryTagCounts | undefined {
  if (!isRecord(raw)) return undefined;
  const out: SitemapCategoryTagCounts = {};
  let any = false;
  for (const tag of SITEMAP_CATEGORY_TAGS) {
    const n = Number(raw[tag] ?? 0);
    if (Number.isFinite(n) && n > 0) {
      out[tag] = Math.floor(n);
      any = true;
    }
  }
  return any ? out : undefined;
}

export interface SitemapNodeStats {
  scripts: number;
  endpoints: number;
  hidden: number;
  pages: number;
  unauthorized: number;
  size_bytes: number;
  child_count: number;
  remaining: number;
}

export interface SitemapBrowserMeta {
  instance_key: string;
  session_id: string | null;
  browser_session: string | null;
  running: boolean;
  control_mode: string; // "agent" | "human"
}

export interface SitemapScriptMeta {
  script_id: string;
  traffic_id: number | null;
  size_bytes: number;
  truncated: boolean;
  third_party: boolean;
  sourcemap: string | null;
  endpoint_count: number;
  asset_count: number;
  owners: string[];
}

export interface SitemapEndpointMeta {
  methods: string[];
  sources: string[];
  hidden: boolean;
  query_keys: string[];
  last_status: number | null;
  statuses: number[];
  param_hints: string[];
  confidence: string;
  asset: boolean;
  cross_origin: boolean;
  traffic_ids: number[];
  js_count: number;
  owners: string[];
  category_tag: SitemapCategoryTag;
  base_inferred: boolean;
}

export interface SitemapNode {
  id: string;
  kind: SitemapNodeKind;
  parent_id: string | null;
  label: string;
  title: string;
  url: string | null;
  path: string | null;
  /** Owning projects a site was visited in (`kind === "site"`); empty when unknown. */
  project_ids?: string[];
  /** Endpoint counts per semantic tag (sites from `/overview`). */
  category_tags?: SitemapCategoryTagCounts;
  stats: SitemapNodeStats;
  browser: SitemapBrowserMeta | null;
  script: SitemapScriptMeta | null;
  endpoint: SitemapEndpointMeta | null;
}

export interface SitemapOverviewSite {
  id: string;
  origin: string;
  host: string;
  /** Projects this site was indexed under (new backend); absent on older payloads. */
  project_ids?: string[];
  page_count: number;
  script_count: number;
  third_party_scripts: number;
  endpoint_count: number;
  hidden_count: number;
  unauthorized_count: number;
  category_tags?: SitemapCategoryTagCounts;
  last_seen: number;
}

export interface SitemapOverviewBrowser {
  id: string;
  instance_key: string;
  session_id: string | null;
  browser_session: string | null;
  running: boolean;
  control_mode: string;
  sites: SitemapOverviewSite[];
}

export interface SitemapOverviewTotals {
  browsers: number;
  sites: number;
  scripts: number;
  endpoints: number;
  hidden: number;
}

export interface SitemapOverviewResponse {
  ok: boolean;
  enabled: boolean;
  browsers: SitemapOverviewBrowser[];
  totals: SitemapOverviewTotals;
}

export interface SitemapOverviewTree {
  browsers: SitemapNode[];
  sitesByParent: Map<string, SitemapNode[]>;
  totals: SitemapOverviewTotals;
  enabled: boolean;
  rawSites: SitemapOverviewSite[];
}

export interface SitemapChildrenParams {
  parent_kind: "site" | "script";
  browser_instance: string;
  site: string;
  script?: string;
  /** Project scope; omit for all projects. */
  project_id?: string | null;
  view?: "js" | "paths";
  offset?: number;
  limit?: number;
  q?: string;
  source?: "all" | "js_only" | "requested_only";
  include_assets?: boolean;
  hide_third_party?: boolean;
  /** Semantic tag filter (`all` / empty = no filter). */
  category_tag?: SitemapCategoryFilter | null;
}

export type SitemapTreeSource = "all" | "js_only" | "requested_only";

export type SitemapRiskKey = "write" | "upload" | "export" | "auth" | "admin" | "read" | "other";

export type SitemapRiskCounts = Record<SitemapRiskKey, number>;

export const SITEMAP_RISK_KEYS: readonly SitemapRiskKey[] = [
  "write",
  "upload",
  "export",
  "auth",
  "admin",
  "read",
  "other",
];

export type SitemapTreeEntryKind = "group" | "endpoint";

export interface SitemapTreeEntry {
  kind: SitemapTreeEntryKind;
  path: string;
  name: string;
  count: number;
  hidden_count: number;
  requested_count: number;
  unauthorized_count: number;
  has_children: boolean;
  risk_counts: SitemapRiskCounts;
  primary: SitemapRiskKey;
  node: SitemapNode | null;
}

export interface SitemapTreeParams {
  browser_instance: string;
  site: string;
  prefix?: string;
  script?: string;
  /** Project scope; omit for all projects. */
  project_id?: string | null;
  q?: string;
  flat?: boolean;
  source?: SitemapTreeSource;
  include_assets?: boolean;
  sort?: "count" | "path";
  offset?: number;
  limit?: number;
  /** Semantic tag filter (`all` / empty = no filter). */
  category_tag?: SitemapCategoryFilter | null;
}

export interface SitemapTreeResponse {
  ok: boolean;
  enabled: boolean;
  mode: "tree" | "flat";
  prefix: string;
  total: number;
  hidden_count: number;
  entry_total: number;
  offset: number;
  limit: number;
  has_more: boolean;
  next_offset: number;
  entries: SitemapTreeEntry[];
}

export interface SitemapChildrenResponse {
  ok: boolean;
  enabled: boolean;
  nodes: SitemapNode[];
  total: number;
  offset: number;
  limit: number;
  has_more: boolean;
  next_offset: number;
}

export interface SitemapSourceRef {
  script_id: string;
  script_url: string;
  snippet: string;
  line: number;
  column: number;
  inferred_method: string | null;
}

export interface SitemapTrafficSample {
  id: number;
  method: string;
  url: string;
  status: number | null;
  time: number;
  mime: string | null;
  duration_ms: number | null;
}

export interface SitemapNodeDetail {
  node: SitemapNode;
  resolved_url: string | null;
  raw_samples: string[];
  sources: SitemapSourceRef[];
  traffic_samples: SitemapTrafficSample[];
  total_source_refs: number;
}

const NODE_KINDS = new Set<SitemapNodeKind>(["browser", "site", "script", "endpoint"]);

async function requestJson<T>(path: string, init: RequestInit = {}): Promise<T> {
  let res: Response;
  try {
    res = await fetch(path, { cache: "no-store", ...init });
  } catch (error) {
    if (isAbortError(error)) throw error;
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
      // Keep status message when body cannot be read.
    }
    throw new ApiError(res.status, message);
  }
  try {
    return (await res.json()) as T;
  } catch {
    throw new ApiError(res.status, "后端返回了无法解析的数据");
  }
}

function buildQuery(params: Record<string, string | number | null | undefined>): string {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value === undefined || value === null || value === "") continue;
    search.set(key, String(value));
  }
  const qs = search.toString();
  return qs ? `?${qs}` : "";
}

function str(value: unknown, def = ""): string {
  return typeof value === "string" ? value : def;
}

function nullableStr(value: unknown): string | null {
  return typeof value === "string" && value.trim() ? value : null;
}

function num(value: unknown, def = 0): number {
  const n = typeof value === "number" ? value : typeof value === "string" ? Number(value) : Number.NaN;
  return Number.isFinite(n) ? n : def;
}

function nullableNum(value: unknown): number | null {
  if (value === null || value === undefined) return null;
  const n = num(value, Number.NaN);
  return Number.isFinite(n) ? n : null;
}

function strList(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  const out: string[] = [];
  for (const item of value) {
    if (typeof item === "string" && item.trim() && !out.includes(item)) out.push(item);
  }
  return out;
}

function numList(value: unknown): number[] {
  if (!Array.isArray(value)) return [];
  const out: number[] = [];
  for (const item of value) {
    const n = nullableNum(item);
    if (n !== null && !out.includes(n)) out.push(n);
  }
  return out;
}

function normalizeStats(raw: unknown): SitemapNodeStats {
  const s = isRecord(raw) ? raw : {};
  return {
    scripts: num(s.scripts),
    endpoints: num(s.endpoints),
    hidden: num(s.hidden),
    pages: num(s.pages),
    unauthorized: num(s.unauthorized),
    size_bytes: num(s.size_bytes),
    child_count: num(s.child_count),
    remaining: num(s.remaining),
  };
}

function normalizeBrowserMeta(raw: unknown): SitemapBrowserMeta | null {
  if (!isRecord(raw)) return null;
  return {
    instance_key: str(raw.instance_key),
    session_id: nullableStr(raw.session_id),
    browser_session: nullableStr(raw.browser_session),
    running: Boolean(raw.running),
    control_mode: str(raw.control_mode, "agent"),
  };
}

function normalizeScriptMeta(raw: unknown): SitemapScriptMeta | null {
  if (!isRecord(raw)) return null;
  return {
    script_id: str(raw.script_id),
    traffic_id: nullableNum(raw.traffic_id),
    size_bytes: num(raw.size_bytes),
    truncated: Boolean(raw.truncated),
    third_party: Boolean(raw.third_party),
    sourcemap: nullableStr(raw.sourcemap),
    endpoint_count: num(raw.endpoint_count),
    asset_count: num(raw.asset_count),
    owners: strList(raw.owners),
  };
}

function normalizeEndpointMeta(raw: unknown): SitemapEndpointMeta | null {
  if (!isRecord(raw)) return null;
  return {
    methods: strList(raw.methods),
    sources: strList(raw.sources),
    hidden: Boolean(raw.hidden),
    query_keys: strList(raw.query_keys),
    last_status: nullableNum(raw.last_status),
    statuses: numList(raw.statuses),
    param_hints: strList(raw.param_hints),
    confidence: str(raw.confidence, "string"),
    asset: Boolean(raw.asset),
    cross_origin: Boolean(raw.cross_origin),
    traffic_ids: numList(raw.traffic_ids),
    js_count: num(raw.js_count),
    owners: strList(raw.owners),
    category_tag: normalizeSitemapCategoryTag(raw.category_tag),
    base_inferred: raw.base_inferred === true,
  };
}

export function emptySitemapStats(): SitemapNodeStats {
  return normalizeStats(null);
}

/** Tolerant node normalizer: never throws on partial payloads, returns null only when unusable. */
export function normalizeSitemapNode(raw: unknown): SitemapNode | null {
  if (!isRecord(raw)) return null;
  const id = str(raw.id).trim();
  if (!id) return null;
  const kindRaw = str(raw.kind, "endpoint") as SitemapNodeKind;
  const kind = NODE_KINDS.has(kindRaw) ? kindRaw : "endpoint";
  const projectIds = strList(raw.project_ids);
  const categoryTags = normalizeCategoryTagCounts(raw.category_tags);
  return {
    id,
    kind,
    parent_id: nullableStr(raw.parent_id),
    label: str(raw.label) || str(raw.path) || str(raw.url) || id,
    title: str(raw.title),
    url: nullableStr(raw.url),
    path: nullableStr(raw.path),
    ...(projectIds.length > 0 ? { project_ids: projectIds } : {}),
    ...(categoryTags ? { category_tags: categoryTags } : {}),
    stats: normalizeStats(raw.stats),
    browser: normalizeBrowserMeta(raw.browser),
    script: normalizeScriptMeta(raw.script),
    endpoint: normalizeEndpointMeta(raw.endpoint),
  };
}

export function normalizeSitemapNodes(raw: unknown): SitemapNode[] {
  if (!Array.isArray(raw)) return [];
  const seen = new Set<string>();
  const out: SitemapNode[] = [];
  for (const item of raw) {
    const node = normalizeSitemapNode(item);
    if (!node || seen.has(node.id)) continue;
    seen.add(node.id);
    out.push(node);
  }
  return out;
}

function originHost(origin: string): string {
  try {
    return new URL(origin).host;
  } catch {
    return origin.replace(/^https?:\/\//i, "").split("/")[0] || origin;
  }
}

/** Convert lightweight `/overview` payload into tree nodes (browser -> site), keeping origin in site.url. */
export function overviewToTreeNodes(data: unknown): SitemapOverviewTree {
  const root = isRecord(data) ? data : {};
  const enabled = root.enabled !== false;
  const rawBrowsers = Array.isArray(root.browsers) ? root.browsers : [];
  const browsers: SitemapNode[] = [];
  const sitesByParent = new Map<string, SitemapNode[]>();
  const rawSites: SitemapOverviewSite[] = [];

  for (let bi = 0; bi < rawBrowsers.length; bi++) {
    const b = isRecord(rawBrowsers[bi]) ? (rawBrowsers[bi] as Record<string, unknown>) : {};
    const instanceKey = str(b.instance_key) || str(b.id) || `browser-${bi}`;
    const browserId = str(b.id) || `b_${instanceKey}`;
    const sessionId = nullableStr(b.session_id);
    const browserSession = nullableStr(b.browser_session);
    const running = Boolean(b.running);
    const controlMode = str(b.control_mode, "agent");

    const siteListRaw = Array.isArray(b.sites) ? b.sites : [];
    const siteNodes: SitemapNode[] = [];
    const sums = { scripts: 0, endpoints: 0, hidden: 0, pages: 0, unauthorized: 0 };

    for (let si = 0; si < siteListRaw.length; si++) {
      const s = isRecord(siteListRaw[si]) ? (siteListRaw[si] as Record<string, unknown>) : {};
      const origin = str(s.origin) || str(s.url);
      const host = str(s.host) || originHost(origin);
      const id = str(s.id) || `st_${origin || host || si}`;
      const scriptCount = num(s.script_count);
      const endpointCount = num(s.endpoint_count);
      const hiddenCount = num(s.hidden_count);
      const pageCount = num(s.page_count);
      const unauthorizedCount = num(s.unauthorized_count);
      const siteProjectIds = strList(s.project_ids);
      const siteCategoryTags = normalizeCategoryTagCounts(s.category_tags);

      const siteRecord: SitemapOverviewSite = {
        id,
        origin,
        host,
        ...(siteProjectIds.length > 0 ? { project_ids: siteProjectIds } : {}),
        page_count: pageCount,
        script_count: scriptCount,
        third_party_scripts: num(s.third_party_scripts),
        endpoint_count: endpointCount,
        hidden_count: hiddenCount,
        unauthorized_count: unauthorizedCount,
        ...(siteCategoryTags ? { category_tags: siteCategoryTags } : {}),
        last_seen: num(s.last_seen),
      };
      rawSites.push(siteRecord);
      sums.scripts += scriptCount;
      sums.endpoints += endpointCount;
      sums.hidden += hiddenCount;
      sums.pages += pageCount;
      sums.unauthorized += unauthorizedCount;

      siteNodes.push({
        id,
        kind: "site",
        parent_id: browserId,
        label: host || origin || id,
        title: origin,
        url: origin || null,
        path: null,
        ...(siteProjectIds.length > 0 ? { project_ids: siteProjectIds } : {}),
        ...(siteCategoryTags ? { category_tags: siteCategoryTags } : {}),
        stats: {
          scripts: scriptCount,
          endpoints: endpointCount,
          hidden: hiddenCount,
          pages: pageCount,
          unauthorized: unauthorizedCount,
          size_bytes: 0,
          child_count: scriptCount,
          remaining: 0,
        },
        browser: null,
        script: null,
        endpoint: null,
      });
    }

    sitesByParent.set(browserId, siteNodes);
    browsers.push({
      id: browserId,
      kind: "browser",
      parent_id: null,
      label: instanceKey ? `浏览器 ${instanceKey.slice(0, 8)}` : "浏览器",
      title: `${siteNodes.length} 个网站${sessionId ? ` · 会话 ${sessionId.slice(0, 8)}` : ""}`,
      url: siteNodes[0]?.url ?? null,
      path: null,
      stats: {
        scripts: sums.scripts,
        endpoints: sums.endpoints,
        hidden: sums.hidden,
        pages: sums.pages,
        unauthorized: sums.unauthorized,
        size_bytes: 0,
        child_count: siteNodes.length,
        remaining: 0,
      },
      browser: {
        instance_key: instanceKey,
        session_id: sessionId,
        browser_session: browserSession,
        running,
        control_mode: controlMode,
      },
      script: null,
      endpoint: null,
    });
  }

  const totalsRaw = isRecord(root.totals) ? root.totals : {};
  const allSitesCount = Array.from(sitesByParent.values()).reduce((acc, list) => acc + list.length, 0);
  const totals: SitemapOverviewTotals = {
    browsers: nullableNum(totalsRaw.browsers) ?? browsers.length,
    sites: nullableNum(totalsRaw.sites) ?? allSitesCount,
    scripts: nullableNum(totalsRaw.scripts) ?? 0,
    endpoints: nullableNum(totalsRaw.endpoints) ?? 0,
    hidden: nullableNum(totalsRaw.hidden) ?? 0,
  };

  return { browsers, sitesByParent, totals, enabled, rawSites };
}

export function fetchSitemapOverview(
  params: { session_id?: string | null; browser_instance?: string | null; project_id?: string | null } = {},
  signal?: AbortSignal,
): Promise<SitemapOverviewResponse> {
  const query = buildQuery({
    session_id: params.session_id,
    browser_instance: params.browser_instance,
    project_id: params.project_id,
  });
  return requestJson<SitemapOverviewResponse>(`/api/sitemap/overview${query}`, {
    headers: { Accept: "application/json" },
    signal,
  });
}

export async function fetchSitemapChildren(
  params: SitemapChildrenParams,
  signal?: AbortSignal,
): Promise<SitemapChildrenResponse> {
  const query = buildQuery({
    parent_kind: params.parent_kind,
    browser_instance: params.browser_instance,
    site: params.site,
    script: params.script,
    project_id: params.project_id,
    view: params.view ?? "js",
    offset: params.offset ?? 0,
    limit: params.limit ?? 120,
    q: params.q?.trim() ? params.q.trim() : null,
    source: params.source ?? "all",
    include_assets: params.include_assets ? "1" : "0",
    hide_third_party: params.hide_third_party === false ? "0" : "1",
    category_tag: params.category_tag && params.category_tag !== "all" ? params.category_tag : null,
  });
  const raw = await requestJson<Record<string, unknown>>(`/api/sitemap/children${query}`, {
    headers: { Accept: "application/json" },
    signal,
  });
  const r = isRecord(raw) ? raw : {};
  const nodes = normalizeSitemapNodes(r.nodes);
  const offset = num(r.offset, params.offset ?? 0);
  const limit = num(r.limit, params.limit ?? 120);
  const total = num(r.total, offset + nodes.length);
  return {
    ok: r.ok !== false,
    enabled: r.enabled !== false,
    nodes,
    total,
    offset,
    limit,
    has_more: typeof r.has_more === "boolean" ? r.has_more : offset + nodes.length < total,
    next_offset: num(r.next_offset, offset + nodes.length),
  };
}

const RISK_KEY_SET = new Set<string>(SITEMAP_RISK_KEYS);

function normalizeRiskCounts(raw: unknown): SitemapRiskCounts {
  const r = isRecord(raw) ? raw : {};
  return {
    write: num(r.write),
    upload: num(r.upload),
    export: num(r.export),
    auth: num(r.auth),
    admin: num(r.admin),
    read: num(r.read),
    other: num(r.other),
  };
}

function dominantRiskKey(counts: SitemapRiskCounts): SitemapRiskKey {
  let best: SitemapRiskKey = "other";
  let bestCount = 0;
  for (const key of SITEMAP_RISK_KEYS) {
    if (counts[key] > bestCount) {
      bestCount = counts[key];
      best = key;
    }
  }
  return best;
}

/** Tolerant normalizer for one `/api/sitemap/tree` entry. */
export function normalizeSitemapTreeEntry(raw: unknown): SitemapTreeEntry | null {
  if (!isRecord(raw)) return null;
  const kind: SitemapTreeEntryKind = str(raw.kind) === "group" ? "group" : "endpoint";
  const node = kind === "endpoint" ? normalizeSitemapNode(raw.node) : null;
  const path = str(raw.path) || node?.path || "";
  const name = str(raw.name) || node?.label || path;
  if (!path && !node) return null;
  const riskCounts = normalizeRiskCounts(raw.risk_counts);
  const primaryRaw = str(raw.primary);
  const primary = RISK_KEY_SET.has(primaryRaw) ? (primaryRaw as SitemapRiskKey) : dominantRiskKey(riskCounts);
  const hasChildrenRaw = raw.has_children;
  return {
    kind,
    path,
    name: name || path,
    count: num(raw.count),
    hidden_count: num(raw.hidden_count),
    requested_count: num(raw.requested_count),
    unauthorized_count: num(raw.unauthorized_count),
    has_children: typeof hasChildrenRaw === "boolean" ? hasChildrenRaw : kind === "group",
    risk_counts: riskCounts,
    primary,
    node,
  };
}

export function normalizeSitemapTreeResponse(
  raw: unknown,
  params?: Partial<Pick<SitemapTreeParams, "prefix" | "offset" | "limit" | "flat">>,
): SitemapTreeResponse {
  const r = isRecord(raw) ? raw : {};
  const entries: SitemapTreeEntry[] = [];
  const seen = new Set<string>();
  if (Array.isArray(r.entries)) {
    for (const item of r.entries) {
      const entry = normalizeSitemapTreeEntry(item);
      if (!entry) continue;
      const dedupeKey = `${entry.kind}|${entry.path}`;
      if (seen.has(dedupeKey)) continue;
      seen.add(dedupeKey);
      entries.push(entry);
    }
  }
  const offset = num(r.offset, params?.offset ?? 0);
  const limit = num(r.limit, params?.limit ?? 100);
  const total = num(r.total, offset + entries.length);
  const entryTotal = num(r.entry_total, total);
  const hasMore = typeof r.has_more === "boolean" ? r.has_more : offset + entries.length < Math.max(total, entryTotal);
  return {
    ok: r.ok !== false,
    enabled: r.enabled !== false,
    mode: str(r.mode) === "flat" || params?.flat ? "flat" : "tree",
    prefix: str(r.prefix, params?.prefix ?? ""),
    total,
    hidden_count: num(r.hidden_count),
    entry_total: entryTotal,
    offset,
    limit,
    has_more: hasMore,
    next_offset: num(r.next_offset, offset + entries.length),
    entries,
  };
}

export async function fetchSitemapTree(params: SitemapTreeParams, signal?: AbortSignal): Promise<SitemapTreeResponse> {
  const query = buildQuery({
    browser_instance: params.browser_instance,
    site: params.site,
    prefix: params.prefix ?? "",
    script: params.script,
    project_id: params.project_id,
    q: params.q?.trim() ? params.q.trim() : null,
    flat: params.flat ? "1" : "0",
    source: params.source ?? "all",
    include_assets: params.include_assets ? "1" : "0",
    sort: params.sort,
    offset: params.offset ?? 0,
    limit: params.limit ?? 100,
    category_tag: params.category_tag && params.category_tag !== "all" ? params.category_tag : null,
  });
  const raw = await requestJson<unknown>(`/api/sitemap/tree${query}`, {
    headers: { Accept: "application/json" },
    signal,
  });
  return normalizeSitemapTreeResponse(raw, params);
}

function normalizeDetail(raw: unknown): SitemapNodeDetail {
  const r = isRecord(raw) ? raw : {};
  const node = normalizeSitemapNode(r.node) ?? {
    id: "unknown",
    kind: "endpoint",
    parent_id: null,
    label: "未知节点",
    title: "",
    url: null,
    path: null,
    stats: emptySitemapStats(),
    browser: null,
    script: null,
    endpoint: null,
  };

  const sources: SitemapSourceRef[] = [];
  if (Array.isArray(r.sources)) {
    for (const item of r.sources) {
      if (!isRecord(item)) continue;
      sources.push({
        script_id: str(item.script_id),
        script_url: str(item.script_url),
        snippet: str(item.snippet),
        line: num(item.line),
        column: num(item.column),
        inferred_method: nullableStr(item.inferred_method),
      });
    }
  }

  const trafficSamples: SitemapTrafficSample[] = [];
  if (Array.isArray(r.traffic_samples)) {
    for (const item of r.traffic_samples) {
      if (!isRecord(item)) continue;
      trafficSamples.push({
        id: num(item.id),
        method: str(item.method, "GET"),
        url: str(item.url),
        status: nullableNum(item.status),
        time: num(item.time),
        mime: nullableStr(item.mime),
        duration_ms: nullableNum(item.duration_ms),
      });
    }
  }

  return {
    node,
    resolved_url: nullableStr(r.resolved_url) || node.url,
    raw_samples: strList(r.raw_samples),
    sources,
    traffic_samples: trafficSamples,
    total_source_refs: nullableNum(r.total_source_refs) ?? sources.length,
  };
}

/** Ownership scope forwarded to sitemap detail calls (backend enforces project/session ownership). */
export interface SitemapDetailScope {
  project_id?: string | null;
  session_id?: string | null;
}

export async function fetchSitemapDetail(
  nodeId: string,
  signal?: AbortSignal,
  scope?: SitemapDetailScope,
): Promise<SitemapNodeDetail> {
  const query = buildQuery({
    node_id: nodeId,
    project_id: scope?.project_id,
    session_id: scope?.session_id,
  });
  const raw = await requestJson<unknown>(`/api/sitemap/detail${query}`, {
    headers: { Accept: "application/json" },
    signal,
  });
  return normalizeDetail(raw);
}

/**
 * Clear the sitemap index. Backend contract: either an explicit scope (`project_id` or
 * `session_id`, optionally narrowed by `browser_instance` / `site`) or `all: true` on its own
 * (an `all` combined with filter fields is rejected with 400; browser/site alone cannot clear).
 */
export function clearSitemap(
  params: {
    browser_instance?: string;
    site?: string;
    project_id?: string;
    session_id?: string;
    /** Explicit confirmation to clear every project's sitemap index (must be sent alone). */
    all?: boolean;
  } = {},
  signal?: AbortSignal,
): Promise<{ ok: boolean; cleared: number }> {
  const body: Record<string, unknown> = {};
  if (params.all) {
    // `all` is only valid alone: never combine it with filter fields.
    body.all = true;
  } else {
    if (params.browser_instance) body.browser_instance = params.browser_instance;
    if (params.site) body.site = params.site;
    if (params.project_id) body.project_id = params.project_id;
    if (params.session_id) body.session_id = params.session_id;
  }
  return requestJson<{ ok: boolean; cleared: number }>("/api/sitemap/clear", {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json" },
    body: JSON.stringify(body),
    signal,
  });
}

/** Real Repeater replay (POST /api/traffic/replay) reused from @/lib/traffic. */
export function replaySitemapTraffic(
  trafficId: number,
  signal?: AbortSignal,
  scope?: SitemapDetailScope,
): Promise<TrafficReplayResult> {
  const projectId = scope?.project_id?.trim();
  const sessionId = scope?.session_id?.trim();
  return replayTraffic(
    {
      id: trafficId,
      via: "reqwest",
      ...(projectId ? { project_id: projectId } : {}),
      ...(sessionId ? { session_id: sessionId } : {}),
    },
    signal,
  );
}

/** Real cURL export for an observed traffic entry (GET /api/traffic/{id}/export?format=curl). */
export function exportSitemapCurl(trafficId: number, signal?: AbortSignal): Promise<string> {
  return fetchTrafficExport(trafficId, "curl", signal).then((res) => res.content);
}

export function buildCurlCommand(method: string | null | undefined, url: string): string {
  const m = (method || "GET").toUpperCase();
  const safeUrl = url.replace(/'/g, "'\\''");
  return `curl -i -X ${m} '${safeUrl}'`;
}

/** Subscribe to `/api/sitemap/stream` SSE via EventSource. Returns unsubscribe function. */
export function subscribeSitemapStream(callbacks: {
  onHello?: (revision: number | null) => void;
  onChanged?: (revision: number | null) => void;
  onOpen?: () => void;
  onError?: (error: unknown) => void;
}): () => void {
  return openReconnectingEventSource(
    "/api/sitemap/stream",
    {
      onMessage: (data) => {
        try {
          const parsed: unknown = JSON.parse(data);
          if (!isRecord(parsed) || parsed.type !== "sitemap") return;
          const action = str(parsed.action);
          const revision = nullableNum(parsed.revision);
          if (action === "hello") callbacks.onHello?.(revision);
          else if (action === "changed") callbacks.onChanged?.(revision);
        } catch {
          // Ignore non-JSON keepalive frames.
        }
      },
      onOpen: callbacks.onOpen,
      onError: () => callbacks.onError?.(undefined),
    },
    ["sitemap"],
  );
}

export interface SitemapDragPayload {
  nodeIds: string[];
  nodes?: SitemapNode[];
}

export function serializeSitemapDrag(nodeIds: string[], nodes?: SitemapNode[]): string {
  const payload: SitemapDragPayload = { nodeIds };
  if (nodes && nodes.length > 0) payload.nodes = nodes;
  return JSON.stringify(payload);
}

export function parseSitemapDragPayload(raw: string): { nodeIds: string[]; nodes: SitemapNode[] } {
  if (!raw) return { nodeIds: [], nodes: [] };
  try {
    const parsed: unknown = JSON.parse(raw);
    if (!isRecord(parsed)) return { nodeIds: [], nodes: [] };
    const nodeIds: string[] = [];
    if (Array.isArray(parsed.nodeIds)) {
      for (const id of parsed.nodeIds) {
        if (typeof id === "string" && id.trim() && !nodeIds.includes(id)) nodeIds.push(id.trim());
      }
    }
    const nodes = normalizeSitemapNodes(parsed.nodes);
    for (const n of nodes) {
      if (!nodeIds.includes(n.id)) nodeIds.push(n.id);
    }
    return { nodeIds, nodes };
  } catch {
    return { nodeIds: [], nodes: [] };
  }
}

/** Build rich Markdown for dropped node ids by enriching snapshots with `/detail` (best-effort). */
export async function buildSitemapDropMarkdown(
  nodeIds: string[],
  snapshotNodes: SitemapNode[],
  signal?: AbortSignal,
  scope?: SitemapDetailScope,
): Promise<string> {
  const snapshotMap = new Map<string, SitemapNode>();
  for (const n of snapshotNodes) snapshotMap.set(n.id, n);
  const ids: string[] = [];
  for (const id of [...nodeIds, ...snapshotNodes.map((n) => n.id)]) {
    if (id && !ids.includes(id)) ids.push(id);
  }
  const limitedIds = ids.slice(0, 20);
  const details = await Promise.all(limitedIds.map((id) => fetchSitemapDetail(id, signal, scope).catch(() => null)));
  const nodes: SitemapNode[] = limitedIds.map((id, idx) => {
    const fromDetail = details[idx]?.node;
    if (fromDetail && fromDetail.id !== "unknown") return fromDetail;
    const snap = snapshotMap.get(id);
    if (snap) return snap;
    return {
      id,
      kind: "endpoint",
      parent_id: null,
      label: id,
      title: "拖入的路线图片段节点",
      url: null,
      path: id,
      stats: emptySitemapStats(),
      browser: null,
      script: null,
      endpoint: null,
    };
  });
  return buildNodeReferenceMarkdown(nodes, details);
}
