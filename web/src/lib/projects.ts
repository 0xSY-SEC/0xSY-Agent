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

/** An empty (unrestricted) scope policy. */
export function emptyScopePolicy(): ScopePolicy {
  return { domains: [], exclude_domains: [], cidrs: [], ports: [], allow_ip_direct: false };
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
  if (scope.cidrs.length > 0) labelParts.push(`${scope.cidrs.length} CIDR`);
  const label = labelParts.length > 0 ? `Scope: ${labelParts.join(" · ")}` : "Scope 未启用";

  const lines: string[] = [];
  if (scope.domains.length > 0) lines.push(`授权域名：${scope.domains.join(", ")}`);
  if (scope.exclude_domains.length > 0) lines.push(`排除域名：${scope.exclude_domains.join(", ")}`);
  if (scope.cidrs.length > 0) lines.push(`授权 CIDR/IP：${scope.cidrs.join(", ")}`);
  if (scope.ports.length > 0) lines.push(`端口限制：${scope.ports.join(", ")}`);
  lines.push(`裸 IP 直连：${scope.allow_ip_direct ? "允许" : "禁止"}`);
  if (!isScopeEnforced(scope)) lines.push("未配置授权域名 / CIDR，Scope 不启用硬拦截");
  return { label, tooltip: lines.join("\n") };
}
