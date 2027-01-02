// Pure types, validation and display helpers for 0xSY Recon project sync.
// Network calls live in `lib/api.ts` (`listReconProjects` / `syncProjectRecon`).

import { normalizeScopePolicy } from "./projects";
import type { ScopePolicy } from "./types";
import { isRecord } from "./utils";

export const DEFAULT_RECON_BASE_URL = "http://127.0.0.1:18090";

export const RECON_SYNC_MODES = ["merge", "replace"] as const;

export type ReconSyncMode = (typeof RECON_SYNC_MODES)[number];

export const RECON_SYNC_MODE_OPTIONS: readonly {
  value: ReconSyncMode;
  label: string;
  description: string;
}[] = [
  {
    value: "merge",
    label: "合并",
    description: "保留当前项目 scope 中已有的域名 / IP / CIDR，并合并 Recon 的范围。",
  },
  {
    value: "replace",
    label: "替换",
    description: "用 Recon 的域名 / IP / CIDR 覆盖当前项目 scope 中已有的对应列表。",
  },
];

/** Maximum number of skipped-invalid entries rendered in the sync result panel. */
export const RECON_SKIPPED_DISPLAY_LIMIT = 20;

export interface ReconProject {
  id: string;
  name: string;
}

export interface ReconSyncRequestBody {
  recon_project_id: string;
  mode: ReconSyncMode;
  include_assets: boolean;
  include_private_ips: boolean;
  /** Explicitly allow `replace` to clear domains/ips/cidrs (backend default false). */
  allow_empty_scope?: boolean;
}

export interface ReconSyncSynced {
  domains: number;
  ips: number;
  cidrs: number;
}

/** One invalid Recon scope entry skipped by the backend (`skipped_invalid[]`). */
export interface ReconSkippedInvalid {
  field: string;
  value: string;
  reason: string;
}

/** One field that hit the scope entry cap (`over_limit[]`). */
export interface ReconOverLimit {
  field: string;
  count: number;
}

/** IP counts returned by the backend (`ip_counts`). */
export interface ReconIpCounts {
  public: number;
  private_excluded: number;
  unsafe_excluded: number;
}

export interface ReconSyncResult {
  ok: boolean;
  recon_project: ReconProject;
  mode: ReconSyncMode;
  synced: ReconSyncSynced;
  skipped_invalid: ReconSkippedInvalid[];
  skipped_invalid_total: number;
  over_limit: ReconOverLimit[];
  ip_counts: ReconIpCounts | null;
  scope: ScopePolicy | null;
}

export interface ReconSyncSummary {
  reconProjectName: string;
  modeLabel: string;
  domains: number;
  ips: number;
  cidrs: number;
  totalSynced: number;
  skippedInvalid: ReconSkippedInvalid[];
  /** Total number of skipped-invalid entries reported by the backend. */
  skippedCount: number;
  /** Number of skipped-invalid entries actually rendered in the result panel. */
  skippedShownCount: number;
  skippedTruncated: boolean;
  overLimit: ReconOverLimit[];
  ipCounts: ReconIpCounts | null;
}

export interface ReconSyncRequestInput {
  reconProjectId: string;
  mode?: ReconSyncMode | string;
  includeAssets?: boolean;
  includePrivateIps?: boolean;
  allowEmptyScope?: boolean;
}

function trimmedString(value: unknown): string {
  return typeof value === "string" ? value.trim() : "";
}

function hasWhitespaceOrControlChar(value: string): boolean {
  for (const char of value) {
    const code = char.codePointAt(0) ?? 0;
    if (code <= 0x20 || code === 0x7f || /\s/.test(char)) return true;
  }
  return false;
}

function nonNegativeCount(value: unknown): number {
  const num = typeof value === "number" ? value : typeof value === "string" && value.trim() ? Number(value) : NaN;
  if (!Number.isFinite(num) || num < 0) return 0;
  return Math.floor(num);
}

function stringifyEntry(value: unknown): string {
  try {
    return JSON.stringify(value);
  } catch {
    return String(value);
  }
}

function entryText(value: unknown): string {
  if (typeof value === "string") return value.trim();
  if (typeof value === "number" || typeof value === "boolean") return String(value);
  if (value === null || value === undefined) return "";
  return stringifyEntry(value);
}

function normalizeSkippedInvalidEntry(entry: unknown): ReconSkippedInvalid | null {
  if (typeof entry === "string") {
    const value = entry.trim();
    return value ? { field: "", value, reason: "" } : null;
  }
  if (entry === null || entry === undefined) return null;
  if (!isRecord(entry)) {
    return { field: "", value: stringifyEntry(entry), reason: "" };
  }
  // Legacy shape compatibility: unknown objects used to be stringified for display.
  if (!("field" in entry) && !("value" in entry) && !("reason" in entry)) {
    return { field: "", value: stringifyEntry(entry), reason: "" };
  }
  const normalized: ReconSkippedInvalid = {
    field: entryText(entry.field),
    value: entryText(entry.value),
    reason: entryText(entry.reason),
  };
  if (!normalized.field && !normalized.value && !normalized.reason) return null;
  return normalized;
}

function normalizeSkippedInvalid(raw: unknown): ReconSkippedInvalid[] {
  if (!Array.isArray(raw)) return [];
  const out: ReconSkippedInvalid[] = [];
  for (const entry of raw) {
    const normalized = normalizeSkippedInvalidEntry(entry);
    if (normalized) out.push(normalized);
  }
  return out;
}

function normalizeOverLimit(raw: unknown): ReconOverLimit[] {
  if (!Array.isArray(raw)) return [];
  const out: ReconOverLimit[] = [];
  for (const entry of raw) {
    if (!isRecord(entry)) continue;
    const field = entryText(entry.field);
    const count = nonNegativeCount(entry.count);
    if (!field || count <= 0) continue;
    out.push({ field, count });
  }
  return out;
}

function normalizeIpCounts(raw: unknown): ReconIpCounts | null {
  if (!isRecord(raw)) return null;
  const hasAnyKey = ["public", "private_excluded", "unsafe_excluded"].some((key) => Object.hasOwn(raw, key));
  if (!hasAnyKey) return null;
  return {
    public: nonNegativeCount(raw.public),
    private_excluded: nonNegativeCount(raw.private_excluded),
    unsafe_excluded: nonNegativeCount(raw.unsafe_excluded),
  };
}

function normalizeSkippedTotal(raw: unknown, entryCount: number): number {
  if (raw === undefined || raw === null) return entryCount;
  return Math.max(entryCount, nonNegativeCount(raw));
}

export function normalizeReconSyncMode(raw: unknown): ReconSyncMode {
  return raw === "replace" ? "replace" : "merge";
}

export function normalizeReconProject(raw: unknown): ReconProject | null {
  if (!isRecord(raw)) return null;
  const id = trimmedString(raw.id);
  if (!id) return null;
  const name = trimmedString(raw.name) || id;
  return { id, name };
}

/** Normalize `GET /api/recon/projects` (`{projects: [...]}` or a bare array). */
export function normalizeReconProjects(raw: unknown): ReconProject[] {
  const rawList = Array.isArray(raw) ? raw : isRecord(raw) && Array.isArray(raw.projects) ? raw.projects : [];
  const out: ReconProject[] = [];
  const seen = new Set<string>();
  for (const entry of rawList) {
    const project = normalizeReconProject(entry);
    if (!project || seen.has(project.id)) continue;
    seen.add(project.id);
    out.push(project);
  }
  return out;
}

/** Normalize the `POST /api/projects/{id}/recon-sync` response. */
export function normalizeReconSyncResult(raw: unknown): ReconSyncResult {
  const data = isRecord(raw) ? raw : {};
  const syncedRaw = isRecord(data.synced) ? data.synced : {};
  const reconProject = normalizeReconProject(data.recon_project) ?? { id: "", name: "" };
  const skippedInvalid = normalizeSkippedInvalid(data.skipped_invalid);
  return {
    ok: data.ok !== false,
    recon_project: reconProject,
    mode: normalizeReconSyncMode(data.mode),
    synced: {
      domains: nonNegativeCount(syncedRaw.domains),
      ips: nonNegativeCount(syncedRaw.ips),
      cidrs: nonNegativeCount(syncedRaw.cidrs),
    },
    skipped_invalid: skippedInvalid,
    skipped_invalid_total: normalizeSkippedTotal(data.skipped_invalid_total, skippedInvalid.length),
    over_limit: normalizeOverLimit(data.over_limit),
    ip_counts: normalizeIpCounts(data.ip_counts),
    scope: normalizeScopePolicy(data.scope),
  };
}

/** Validate a sync request before sending it to the backend. Returns an error message or null. */
export function validateReconSyncRequest(input: {
  projectId?: string;
  reconProjectId: string;
  mode?: string;
}): string | null {
  if (input.projectId !== undefined && !input.projectId.trim()) return "缺少项目 ID";
  if (!input.reconProjectId.trim()) return "请选择 0xSY Recon 项目";
  if (input.mode !== undefined && input.mode !== "merge" && input.mode !== "replace") return "同步方式无效";
  return null;
}

/**
 * True when a replace sync was rejected with 409 because its effective scope would be empty
 * (the backend only returns 409 for that guarded case on `POST /api/projects/{id}/recon-sync`).
 */
export function isReconEmptyScopeConflict(error: unknown, mode: ReconSyncMode | string | undefined): boolean {
  return normalizeReconSyncMode(mode) === "replace" && isRecord(error) && error.status === 409;
}

/**
 * Build the POST body: trimmed project id, mode (default merge), assets/private IPs default
 * false, and `allow_empty_scope` sent only when explicitly confirmed.
 */
export function buildReconSyncBody(input: ReconSyncRequestInput): ReconSyncRequestBody {
  return {
    recon_project_id: input.reconProjectId.trim(),
    mode: normalizeReconSyncMode(input.mode),
    include_assets: input.includeAssets === true,
    include_private_ips: input.includePrivateIps === true,
    ...(input.allowEmptyScope === true ? { allow_empty_scope: true } : {}),
  };
}

/** Validate the editable Recon service base URL (`recon_base_url` in `/api/config`). */
export function validateReconBaseUrl(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed) return "Recon 服务地址不能为空";
  // Check the raw input before URL parsing: WHATWG URL strips tabs/newlines and percent-encodes spaces.
  if (hasWhitespaceOrControlChar(raw)) return "Recon 服务地址不能包含空白或控制字符";
  let url: URL;
  try {
    url = new URL(trimmed);
  } catch {
    return "Recon 服务地址需为有效的 http(s) URL（例如 http://127.0.0.1:18090）";
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    return "Recon 服务地址需以 http:// 或 https:// 开头";
  }
  if (!url.hostname) return "Recon 服务地址缺少主机名";
  const authority = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\/([^/?#]*)/.exec(trimmed)?.[1] ?? "";
  if (url.username || url.password || authority.includes("@")) {
    return "Recon 服务地址不能包含用户名或密码";
  }
  if (url.search || url.hash || trimmed.includes("?") || trimmed.includes("#")) {
    return "Recon 服务地址不能包含查询参数或片段";
  }
  return null;
}

/** Trim surrounding whitespace and trailing `/` for comparisons and config patches. */
export function stripReconBaseUrlTrailingSlash(raw: string): string {
  return raw.trim().replace(/\/+$/, "");
}

/** Normalize a raw `recon_base_url` config value, handling blank input. */
export function normalizeReconBaseUrl(raw: unknown): string {
  return stripReconBaseUrlTrailingSlash(trimmedString(raw)) || DEFAULT_RECON_BASE_URL;
}

/** Format one skipped-invalid entry as `field: value — reason` (legacy entries degrade gracefully). */
export function formatSkippedInvalid(entry: ReconSkippedInvalid): string {
  const head = entry.field && entry.value ? `${entry.field}: ${entry.value}` : entry.value || entry.field || "";
  if (!entry.reason) return head;
  return head ? `${head} — ${entry.reason}` : entry.reason;
}

/** Human-readable summary derived from a sync result. */
export function reconSyncSummary(result: ReconSyncResult): ReconSyncSummary {
  const skippedInvalid = [...result.skipped_invalid];
  const reconProjectName = result.recon_project.name || result.recon_project.id || "未命名项目";
  const modeLabel = result.mode === "replace" ? "替换" : "合并";
  const { domains, ips, cidrs } = result.synced;
  const skippedShownCount = Math.min(skippedInvalid.length, RECON_SKIPPED_DISPLAY_LIMIT);
  return {
    reconProjectName,
    modeLabel,
    domains,
    ips,
    cidrs,
    totalSynced: domains + ips + cidrs,
    skippedInvalid,
    skippedCount: result.skipped_invalid_total,
    skippedShownCount,
    skippedTruncated: result.skipped_invalid_total > skippedShownCount,
    overLimit: result.over_limit,
    ipCounts: result.ip_counts,
  };
}

/** One-line summary used for toasts / the project form notice. */
export function reconSyncSummaryText(result: ReconSyncResult): string {
  const summary = reconSyncSummary(result);
  const skipped = summary.skippedCount > 0 ? `，跳过非法条目 ${summary.skippedCount} 条` : "";
  return `已从「${summary.reconProjectName}」${summary.modeLabel}同步：域名 ${summary.domains}、IP ${summary.ips}、CIDR ${summary.cidrs}${skipped}`;
}
