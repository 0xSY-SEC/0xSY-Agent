// Project presentation + URL/localStorage helpers shared by the store, sidebar, and /projects page.

import type { ProjectSummary } from "./types";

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
