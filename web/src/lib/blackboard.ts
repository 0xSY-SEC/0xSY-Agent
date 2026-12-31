// Session shared blackboard (agents post findings here so the main agent and every
// subagent can reuse them). Read-only viewer API for the web console.

import { scopeQueryString } from "./api-scope";
import { isRecord } from "./utils";

export const BLACKBOARD_KINDS = ["note", "finding", "host", "credential", "vuln", "flag", "task", "other"] as const;

export type BlackboardKind = (typeof BLACKBOARD_KINDS)[number];

export interface BlackboardEntry {
  key: string;
  title: string;
  content: string;
  kind: BlackboardKind;
  tags: string[];
  author: string;
  updated_by?: string;
  created_at_ms: number;
  updated_at_ms: number;
}

export interface BlackboardSnapshot {
  version: number;
  updated_at_ms: number;
  entries: BlackboardEntry[];
}

export const EMPTY_BLACKBOARD: BlackboardSnapshot = { version: 0, updated_at_ms: 0, entries: [] };

export const BLACKBOARD_KIND_LABELS: Record<BlackboardKind, string> = {
  note: "笔记",
  finding: "发现",
  host: "主机",
  credential: "凭据",
  vuln: "漏洞",
  flag: "Flag",
  task: "任务",
  other: "其他",
};

export function normalizeBlackboardKind(raw: unknown): BlackboardKind {
  const value = typeof raw === "string" ? raw.trim().toLowerCase() : "";
  return (BLACKBOARD_KINDS as readonly string[]).includes(value) ? (value as BlackboardKind) : "other";
}

function normalizeTags(raw: unknown): string[] {
  if (!Array.isArray(raw)) return [];
  const seen = new Set<string>();
  const tags: string[] = [];
  for (const item of raw) {
    if (typeof item !== "string") continue;
    const tag = item.trim();
    if (!tag || seen.has(tag.toLowerCase())) continue;
    seen.add(tag.toLowerCase());
    tags.push(tag);
    if (tags.length >= 12) break;
  }
  return tags;
}

function normalizeEntry(raw: unknown): BlackboardEntry | null {
  if (!isRecord(raw)) return null;
  const key = typeof raw.key === "string" ? raw.key.trim() : "";
  if (!key) return null;
  const title = typeof raw.title === "string" && raw.title.trim() ? raw.title.trim() : key;
  const content = typeof raw.content === "string" ? raw.content : "";
  const authorRaw = typeof raw.author === "string" ? raw.author.trim() : "";
  const updatedByRaw = typeof raw.updated_by === "string" ? raw.updated_by.trim() : "";
  const created = Number(raw.created_at_ms);
  const updated = Number(raw.updated_at_ms);
  const updatedAt = Number.isFinite(updated) && updated > 0 ? updated : 0;
  const createdAt = Number.isFinite(created) && created > 0 ? created : updatedAt;
  return {
    key,
    title,
    content,
    kind: normalizeBlackboardKind(raw.kind),
    tags: normalizeTags(raw.tags),
    author: authorRaw || "unknown",
    ...(updatedByRaw ? { updated_by: updatedByRaw } : {}),
    created_at_ms: createdAt,
    updated_at_ms: updatedAt,
  };
}

/** Tolerant parser for `GET /api/sessions/{id}/blackboard` (or a partial snapshot). */
export function normalizeBlackboard(raw: unknown): BlackboardSnapshot {
  if (!isRecord(raw)) return EMPTY_BLACKBOARD;
  const versionRaw = Number(raw.version);
  const updatedRaw = Number(raw.updated_at_ms);
  const entries: BlackboardEntry[] = [];
  const seen = new Set<string>();
  if (Array.isArray(raw.entries)) {
    for (const item of raw.entries) {
      const entry = normalizeEntry(item);
      if (!entry || seen.has(entry.key)) continue;
      seen.add(entry.key);
      entries.push(entry);
    }
  }
  entries.sort((a, b) => b.updated_at_ms - a.updated_at_ms || a.key.localeCompare(b.key));
  return {
    version: Number.isFinite(versionRaw) && versionRaw >= 0 ? Math.floor(versionRaw) : 0,
    updated_at_ms: Number.isFinite(updatedRaw) && updatedRaw > 0 ? Math.floor(updatedRaw) : 0,
    entries,
  };
}

/** Fetch the session's shared blackboard (`GET /api/sessions/{id}/blackboard[?project_id=]`). */
export async function fetchSessionBlackboard(
  sessionId: string,
  signal?: AbortSignal,
  projectId?: string | null,
): Promise<BlackboardSnapshot> {
  const query = scopeQueryString({ projectId });
  let res: Response;
  try {
    res = await fetch(`/api/sessions/${encodeURIComponent(sessionId)}/blackboard${query}`, {
      headers: { Accept: "application/json" },
      cache: "no-store",
      signal,
    });
  } catch (error) {
    if (error instanceof Error && error.name === "AbortError") throw error;
    throw new Error("无法连接后端服务");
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
    throw new Error(message);
  }
  try {
    return normalizeBlackboard((await res.json()) as unknown);
  } catch {
    throw new Error("后端返回了无法解析的黑板数据");
  }
}
