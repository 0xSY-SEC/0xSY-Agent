// Project presentation + URL/localStorage helpers shared by the store, sidebar, and /projects page.

import type { ProjectSummary, ScopePolicy } from "./types";
import { isRecord } from "./utils";

/** localStorage key for the last active project id. */
export const ACTIVE_PROJECT_STORAGE_KEY = "oxsy-active-project";

/** Palette offered in the project form; backend accepts these tokens (or any CSS color string). */
export const PROJECT_COLOR_TOKENS = [
  { value: "blue", label: "蓝色", hex: "#3b82f6" },
  { value: "emerald", label: "绿色", hex: "#10b981" },
  { value: "amber", label: "琥珀", hex: "#f59e0b" },
  { value: "violet", label: "紫色", hex: "#8b5cf6" },
  { value: "rose", label: "玫红", hex: "#f43f5e" },
  { value: "cyan", label: "青色", hex: "#06b6d4" },
  { value: "orange", label: "橙色", hex: "#f97316" },
  { value: "slate", label: "灰蓝", hex: "#64748b" },
] as const;

const TOKEN_HEX: Record<string, string> = Object.fromEntries(
  PROJECT_COLOR_TOKENS.map((entry) => [entry.value, entry.hex]),
);

export const DEFAULT_PROJECT_COLOR = "slate";

/** Resolve a project color token / CSS color into a usable CSS color string. */
export function projectColorHex(color?: string | null): string {
  const raw = (color ?? "").trim();
  if (!raw) return TOKEN_HEX[DEFAULT_PROJECT_COLOR] ?? "#64748b";
  return TOKEN_HEX[raw.toLowerCase()] ?? raw;
}

export function isProjectColorToken(color?: string | null): boolean {
  const raw = (color ?? "").trim().toLowerCase();
  return Boolean(raw && TOKEN_HEX[raw]);
}

/** Single-character avatar for a project (first non-space character, uppercased). */
export function projectInitial(name?: string | null): string {
  const chars = Array.from((name ?? "").trim());
  return chars[0] ? chars[0].toUpperCase() : "项";
}

export function findProjectById(projects: ProjectSummary[], id?: string | null): ProjectSummary | null {
  if (!id) return null;
  return projects.find((project) => project.id === id) ?? null;
}

/** Fallback selection when the active project is unknown/removed: default project first, then newest. */
export function pickFallbackProject(projects: ProjectSummary[]): ProjectSummary | null {
  return projects.find((project) => project.is_default) ?? projects[0] ?? null;
}

/**
 * Decide the initial active project: URL `?project=` wins, then localStorage, then the default
 * project (or the first project when no default is flagged).
 */
export function resolveActiveProjectId(
  projects: ProjectSummary[],
  urlProjectId?: string | null,
  storedProjectId?: string | null,
): string | null {
  for (const candidate of [urlProjectId, storedProjectId]) {
    if (candidate && projects.some((project) => project.id === candidate)) return candidate;
  }
  return pickFallbackProject(projects)?.id ?? null;
}

/** Read `?project=` from the current browser URL (null during SSR or when absent). */
export function readUrlProjectId(): string | null {
  if (typeof window === "undefined") return null;
  try {
    const value = new URL(window.location.href).searchParams.get("project");
    const trimmed = value?.trim();
    return trimmed ? trimmed : null;
  } catch {
    return null;
  }
}

/** Append ?project=<id> to a path while keeping any existing query string. */
export function withProjectQuery(href: string, projectId?: string | null): string {
  if (!projectId) return href;
  const [path, query = ""] = href.split("?");
  const params = new URLSearchParams(query);
  params.set("project", projectId);
  return `${path}?${params.toString()}`;
}

// ---------------------------------------------------------------------------
// Scope policy helpers (mirror backend `src/scope.rs` semantics)
// ---------------------------------------------------------------------------

/**
 * Backend JSON field name for single-IP scope entries (`scope.ips`). The project form, scope
 * normalization and asset collection target seeding all read/write through this single constant
 * so a future field-name change only needs to be made here.
 */
export const SCOPE_IPS_FIELD = "ips" as const;

/** An empty (unrestricted) scope policy. */
export function emptyScopePolicy(): ScopePolicy {
  return {
    domains: [],
    exclude_domains: [],
    cidrs: [],
    [SCOPE_IPS_FIELD]: [],
    ports: [],
    allow_ip_direct: false,
  };
}

function normalizeScopeList(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  const seen = new Set<string>();
  const out: string[] = [];
  for (const entry of value) {
    if (typeof entry !== "string") continue;
    const trimmed = entry.trim();
    if (!trimmed) continue;
    const key = trimmed.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(trimmed);
  }
  return out;
}

function normalizeScopePorts(value: unknown): number[] {
  if (!Array.isArray(value)) return [];
  const seen = new Set<number>();
  const out: number[] = [];
  for (const entry of value) {
    const port =
      typeof entry === "number" ? entry : typeof entry === "string" && entry.trim() ? Number(entry.trim()) : Number.NaN;
    if (!Number.isInteger(port) || port < 1 || port > 65535) continue;
    if (seen.has(port)) continue;
    seen.add(port);
    out.push(port);
  }
  return out;
}

/** Normalize a raw backend `scope` value into a `ScopePolicy`; returns `null` when absent/invalid. */
export function normalizeScopePolicy(raw: unknown): ScopePolicy | null {
  if (!isRecord(raw)) return null;
  return {
    domains: normalizeScopeList(raw.domains),
    exclude_domains: normalizeScopeList(raw.exclude_domains),
    [SCOPE_IPS_FIELD]: normalizeScopeList(raw[SCOPE_IPS_FIELD]),
    cidrs: normalizeScopeList(raw.cidrs),
    ports: normalizeScopePorts(raw.ports),
    allow_ip_direct: Boolean(raw.allow_ip_direct),
  };
}

/** True when every scope field is empty/default (not configured). */
export function isScopeEmpty(scope?: ScopePolicy | null): boolean {
  if (!scope) return true;
  return (
    scope.domains.length === 0 &&
    scope.exclude_domains.length === 0 &&
    (scope[SCOPE_IPS_FIELD]?.length ?? 0) === 0 &&
    scope.cidrs.length === 0 &&
    scope.ports.length === 0 &&
    !scope.allow_ip_direct
  );
}

/** Mirrors backend `ScopePolicy::is_enforced`: only `domains` or `cidrs` enable hard blocking. */
export function isScopeEnforced(scope?: ScopePolicy | null): boolean {
  if (!scope) return false;
  return scope.domains.length > 0 || scope.cidrs.length > 0;
}

export interface ProjectCollectionTargets {
  domains: string[];
  ips: string[];
  cidrs: string[];
}

/** Project scope entries that seed asset collection for the selected project. */
export function projectScopeTargets(scope?: ScopePolicy | null): ProjectCollectionTargets {
  const normalized = normalizeScopePolicy(scope);
  if (!normalized) return { domains: [], ips: [], cidrs: [] };
  return {
    domains: normalized.domains,
    ips: normalized[SCOPE_IPS_FIELD] ?? [],
    cidrs: normalized.cidrs,
  };
}

export interface ScopeBadgeSummary {
  label: string;
  tooltip: string;
}

/**
 * Compact badge label + detailed tooltip for a project scope.
 * Returns `null` when the scope is absent or completely empty (caller omits the badge).
 */
export function scopeBadgeSummary(scope?: ScopePolicy | null): ScopeBadgeSummary | null {
  if (!scope || isScopeEmpty(scope)) return null;
  const labelParts: string[] = [];
  if (scope.domains.length > 0) labelParts.push(`${scope.domains.length} 域`);
  if ((scope[SCOPE_IPS_FIELD]?.length ?? 0) > 0) labelParts.push(`${scope[SCOPE_IPS_FIELD]?.length} IP`);
  if (scope.cidrs.length > 0) labelParts.push(`${scope.cidrs.length} CIDR`);
  const label = labelParts.length > 0 ? `Scope: ${labelParts.join(" · ")}` : "Scope 未启用";

  const lines: string[] = [];
  if (scope.domains.length > 0) lines.push(`授权域名：${scope.domains.join(", ")}`);
  if (scope.exclude_domains.length > 0) lines.push(`排除域名：${scope.exclude_domains.join(", ")}`);
  if ((scope[SCOPE_IPS_FIELD]?.length ?? 0) > 0) lines.push(`单个 IP：${(scope[SCOPE_IPS_FIELD] ?? []).join(", ")}`);
  if (scope.cidrs.length > 0) lines.push(`授权 CIDR/IP：${scope.cidrs.join(", ")}`);
  if (scope.ports.length > 0) lines.push(`端口限制：${scope.ports.join(", ")}`);
  lines.push(`裸 IP 直连：${scope.allow_ip_direct ? "允许" : "禁止"}`);
  if (!isScopeEnforced(scope)) lines.push("未配置授权域名 / CIDR，Scope 不启用硬拦截");
  return { label, tooltip: lines.join("\n") };
}

// ---------------------------------------------------------------------------
// Project container environment (GET /api/projects/{id}/env, project.env)
// ---------------------------------------------------------------------------

export type ProjectEnvStatus = "not_enabled" | "creating" | "running" | "paused" | "failed" | "unavailable";

export const PROJECT_ENV_STATUS_LABELS: Record<ProjectEnvStatus, string> = {
  not_enabled: "未启用",
  creating: "创建中",
  running: "运行中",
  paused: "已暂停",
  failed: "失败",
  unavailable: "不可用",
};

export interface ProjectEnvState {
  project_id: string;
  enabled: boolean;
  status: ProjectEnvStatus;
  /** Failure / unavailable / not-enabled explanation from the backend. */
  reason: string | null;
  /** Container name (`oxsy-project-<id>`), null when no container exists. */
  container_name: string | null;
  /** Epoch milliseconds of the last command executed in the container, when known. */
  last_executed_at_ms: number | null;
}

export function projectEnvStatusLabel(status?: ProjectEnvStatus | null): string {
  return status ? (PROJECT_ENV_STATUS_LABELS[status] ?? status) : "未知";
}

export function normalizeProjectEnvStatus(raw: unknown): ProjectEnvStatus | null {
  if (typeof raw !== "string") return null;
  switch (raw.trim().toLowerCase()) {
    case "not_enabled":
    case "disabled":
      return "not_enabled";
    case "creating":
      return "creating";
    case "running":
      return "running";
    case "paused":
    case "stopped":
      return "paused";
    case "failed":
    case "error":
      return "failed";
    case "unavailable":
      return "unavailable";
    default:
      return null;
  }
}

function optionalTrimmedString(value: unknown): string | null {
  if (typeof value !== "string") return null;
  const trimmed = value.trim();
  return trimmed || null;
}

function optionalTimestamp(value: unknown): number | null {
  if (typeof value === "number" && Number.isFinite(value) && value > 0) return Math.round(value);
  if (typeof value === "string" && value.trim()) {
    const num = Number(value.trim());
    if (Number.isFinite(num) && num > 0) return Math.round(num);
  }
  return null;
}

/** Normalize the backend environment state object (also accepts an `{ env }` wrapper). */
export function normalizeProjectEnvState(raw: unknown): ProjectEnvState | null {
  const record = isRecord(raw) && isRecord(raw.env) ? raw.env : raw;
  if (!isRecord(record)) return null;
  const status = normalizeProjectEnvStatus(record.status);
  if (!status) return null;
  return {
    project_id: optionalTrimmedString(record.project_id) ?? "",
    enabled: typeof record.enabled === "boolean" ? record.enabled : status !== "not_enabled",
    status,
    reason: optionalTrimmedString(record.reason) ?? optionalTrimmedString(record.error),
    container_name: optionalTrimmedString(record.container_name),
    last_executed_at_ms: optionalTimestamp(record.last_executed_at_ms),
  };
}

export interface ProjectEnvActionResponse {
  ok: boolean;
  env: ProjectEnvState;
}

export interface ProjectEnvLogs {
  project_id: string;
  container_name: string | null;
  lines: string[];
  count: number;
}

/** Normalize `{ project_id, container_name, lines, count }` from GET /api/projects/{id}/env/logs. */
export function normalizeProjectEnvLogs(raw: unknown): ProjectEnvLogs {
  const record = isRecord(raw) ? raw : {};
  const lines: string[] = [];
  if (Array.isArray(record.lines)) {
    for (const line of record.lines) {
      if (typeof line === "string") lines.push(line);
    }
  } else if (typeof record.lines === "string") {
    lines.push(...record.lines.split(/\r?\n/));
  }
  const countRaw = Number(record.count);
  return {
    project_id: optionalTrimmedString(record.project_id) ?? "",
    container_name: optionalTrimmedString(record.container_name),
    lines,
    count: Number.isFinite(countRaw) && countRaw >= 0 ? Math.round(countRaw) : lines.length,
  };
}
