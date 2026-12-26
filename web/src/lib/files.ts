// Current project working-directory file browser API helpers (`/api/files/*`).

import { isRecord } from "./utils";

export interface FileEntry {
  name: string;
  /** Relative path from the project cwd, '/'-separated. */
  path: string;
  kind: "dir" | "file";
  size: number;
  modified_ms: number;
  symlink: boolean;
}

export interface FileListResponse {
  ok: boolean;
  project_id: string;
  project_name: string;
  root: string;
  path: string;
  parent: string | null;
  entries: FileEntry[];
}

export interface FileReadResponse {
  ok: boolean;
  root: string;
  path: string;
  name: string;
  size: number;
  modified_ms: number;
  truncated: boolean;
  kind: "text" | "binary";
  content: string;
  limit_bytes: number;
}

function normalizeEntry(raw: unknown): FileEntry | null {
  if (!isRecord(raw)) return null;
  const name = typeof raw.name === "string" ? raw.name : "";
  const path = typeof raw.path === "string" ? raw.path : "";
  if (!name || !path) return null;
  const kind = raw.kind === "dir" ? "dir" : "file";
  return {
    name,
    path,
    kind,
    size: Math.max(0, Math.round(Number(raw.size) || 0)),
    modified_ms: Math.max(0, Math.round(Number(raw.modified_ms) || 0)),
    symlink: Boolean(raw.symlink),
  };
}

function normalizeList(raw: unknown): FileListResponse {
  const data = isRecord(raw) ? raw : {};
  const entries: FileEntry[] = [];
  if (Array.isArray(data.entries)) {
    for (const item of data.entries) {
      const entry = normalizeEntry(item);
      if (entry) entries.push(entry);
    }
  }
  entries.sort((a, b) => {
    if (a.kind !== b.kind) return a.kind === "dir" ? -1 : 1;
    return a.name.localeCompare(b.name, undefined, { sensitivity: "base" });
  });
  const parentRaw = typeof data.parent === "string" ? data.parent : null;
  return {
    ok: data.ok !== false,
    project_id: typeof data.project_id === "string" ? data.project_id : "",
    project_name: typeof data.project_name === "string" ? data.project_name : "",
    root: typeof data.root === "string" ? data.root : "",
    path: typeof data.path === "string" ? data.path : "",
    parent: parentRaw,
    entries,
  };
}

function normalizeRead(raw: unknown): FileReadResponse {
  const data = isRecord(raw) ? raw : {};
  return {
    ok: data.ok !== false,
    root: typeof data.root === "string" ? data.root : "",
    path: typeof data.path === "string" ? data.path : "",
    name: typeof data.name === "string" ? data.name : "",
    size: Math.max(0, Math.round(Number(data.size) || 0)),
    modified_ms: Math.max(0, Math.round(Number(data.modified_ms) || 0)),
    truncated: Boolean(data.truncated),
    kind: data.kind === "binary" ? "binary" : "text",
    content: typeof data.content === "string" ? data.content : "",
    limit_bytes: Math.max(0, Math.round(Number(data.limit_bytes) || 0)),
  };
}

async function readFileError(res: Response): Promise<string> {
  const message = `请求失败（HTTP ${res.status}）`;
  try {
    const text = (await res.text()).trim();
    if (text) {
      try {
        const parsed: unknown = JSON.parse(text);
        if (isRecord(parsed) && typeof parsed.error === "string" && parsed.error.trim()) {
          return parsed.error.trim();
        }
      } catch {
        // Not JSON — show a body snippet instead.
      }
      return text.slice(0, 300);
    }
  } catch {
    // Ignore unreadable body.
  }
  return message;
}

function buildQuery(projectId: string | null, path: string, sessionId?: string): string {
  const params = new URLSearchParams();
  if (projectId) params.set("project_id", projectId);
  if (sessionId) params.set("session_id", sessionId);
  if (path) params.set("path", path);
  const query = params.toString();
  return query ? `?${query}` : "";
}

async function fetchJson<T>(url: string, normalize: (raw: unknown) => T, signal?: AbortSignal): Promise<T> {
  let res: Response;
  try {
    res = await fetch(url, { headers: { Accept: "application/json" }, cache: "no-store", signal });
  } catch (error) {
    if (error instanceof Error && error.name === "AbortError") throw error;
    throw new Error("无法连接后端服务");
  }
  if (!res.ok) throw new Error(await readFileError(res));
  let raw: unknown;
  try {
    raw = await res.json();
  } catch {
    throw new Error("后端返回了无法解析的文件数据");
  }
  return normalize(raw);
}

/** GET /api/files/list — list one directory under the project's (or session's effective) cwd. */
export function fetchFileList(
  projectId: string | null,
  path: string,
  signal?: AbortSignal,
  sessionId?: string,
): Promise<FileListResponse> {
  return fetchJson(`/api/files/list${buildQuery(projectId, path, sessionId)}`, normalizeList, signal);
}

/** GET /api/files/read — read a text file under the project's (or session's effective) cwd. */
export function fetchFileContent(
  projectId: string | null,
  path: string,
  signal?: AbortSignal,
  sessionId?: string,
): Promise<FileReadResponse> {
  return fetchJson(`/api/files/read${buildQuery(projectId, path, sessionId)}`, normalizeRead, signal);
}

export function isMarkdownFile(name: string): boolean {
  const lower = name.toLowerCase();
  return lower.endsWith(".md") || lower.endsWith(".markdown") || lower.endsWith(".mdx");
}

export function fileBasename(path: string): string {
  const parts = path.split("/").filter(Boolean);
  return parts[parts.length - 1] || path;
}

/** Human-readable file size for the browser list/preview. */
export function formatFileSize(size: number): string {
  if (!Number.isFinite(size) || size <= 0) return "0 B";
  const units = ["B", "KB", "MB", "GB"];
  let value = size;
  let index = 0;
  while (value >= 1024 && index < units.length - 1) {
    value /= 1024;
    index += 1;
  }
  if (index === 0) return `${Math.round(value)} B`;
  return `${value >= 100 ? value.toFixed(0) : value.toFixed(1)} ${units[index]}`;
}
