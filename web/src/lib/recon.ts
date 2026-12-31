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

export interface ReconProject {
  id: string;
  name: string;
}

export interface ReconSyncRequestBody {
  recon_project_id: string;
  mode: ReconSyncMode;
  include_assets: boolean;
}

export interface ReconSyncSynced {
  domains: number;
  ips: number;
  cidrs: number;
}

export interface ReconSyncResult {
  ok: boolean;
  recon_project: ReconProject;
  mode: ReconSyncMode;
  synced: ReconSyncSynced;
  skipped_invalid: string[];
  scope: ScopePolicy | null;
}

export interface ReconSyncSummary {
  reconProjectName: string;
  modeLabel: string;
  domains: number;
  ips: number;
  cidrs: number;
  totalSynced: number;
  skippedInvalid: string[];
  skippedCount: number;
}

export interface ReconSyncRequestInput {
  reconProjectId: string;
  mode?: ReconSyncMode | string;
  includeAssets?: boolean;
}

function trimmedString(value: unknown): string {
  return typeof value === "string" ? value.trim() : "";
}

function nonNegativeCount(value: unknown): number {
  const num = typeof value === "number" ? value : typeof value === "string" && value.trim() ? Number(value) : NaN;
  if (!Number.isFinite(num) || num < 0) return 0;
  return Math.floor(num);
}

function normalizeSkippedInvalid(raw: unknown): string[] {
  if (!Array.isArray(raw)) return [];
  const out: string[] = [];
  for (const entry of raw) {
    if (typeof entry === "string") {
      const trimmed = entry.trim();
      if (trimmed) out.push(trimmed);
      continue;
    }
    if (entry === null || entry === undefined) continue;
    try {
      out.push(JSON.stringify(entry));
    } catch {
      out.push(String(entry));
    }
  }
  return out;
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
  return {
    ok: data.ok !== false,
    recon_project: reconProject,
    mode: normalizeReconSyncMode(data.mode),
    synced: {
      domains: nonNegativeCount(syncedRaw.domains),
      ips: nonNegativeCount(syncedRaw.ips),
      cidrs: nonNegativeCount(syncedRaw.cidrs),
    },
    skipped_invalid: normalizeSkippedInvalid(data.skipped_invalid),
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

/** Build the POST body: trimmed recon project id, mode (default merge), include_assets (default true). */
export function buildReconSyncBody(input: ReconSyncRequestInput): ReconSyncRequestBody {
  return {
    recon_project_id: input.reconProjectId.trim(),
    mode: normalizeReconSyncMode(input.mode),
    include_assets: input.includeAssets !== false,
  };
}

/** Validate the editable Recon service base URL (`recon_base_url` in `/api/config`). */
export function validateReconBaseUrl(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed) return "Recon 服务地址不能为空";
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
  if (url.search || url.hash) return "Recon 服务地址不能包含查询参数或片段";
  return null;
}

/** Normalize a raw `recon_base_url` config value, handling blank input. */
export function normalizeReconBaseUrl(raw: unknown): string {
  return trimmedString(raw) || DEFAULT_RECON_BASE_URL;
}

/** Human-readable summary derived from a sync result. */
export function reconSyncSummary(result: ReconSyncResult): ReconSyncSummary {
  const skippedInvalid = [...result.skipped_invalid];
  const reconProjectName = result.recon_project.name || result.recon_project.id || "未命名项目";
  const modeLabel = result.mode === "replace" ? "替换" : "合并";
  const { domains, ips, cidrs } = result.synced;
  return {
    reconProjectName,
    modeLabel,
    domains,
    ips,
    cidrs,
    totalSynced: domains + ips + cidrs,
    skippedInvalid,
    skippedCount: skippedInvalid.length,
  };
}

/** One-line summary used for toasts / the project form notice. */
export function reconSyncSummaryText(result: ReconSyncResult): string {
  const summary = reconSyncSummary(result);
  const skipped = summary.skippedCount > 0 ? `，跳过非法条目 ${summary.skippedCount} 条` : "";
  return `已从「${summary.reconProjectName}」${summary.modeLabel}同步：域名 ${summary.domains}、IP ${summary.ips}、CIDR ${summary.cidrs}${skipped}`;
}
