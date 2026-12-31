// Current project working-directory file browser API helpers (`/api/files/*`).

import { ApiError } from "./api";
import { parseAttachmentFilename } from "./download";
import { openReconnectingEventSource } from "./event-source";
import { isRecord } from "./utils";
import { getStoredWebToken } from "./web-auth";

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

export interface FileMutationResult {
  ok: boolean;
  path: string;
  kind?: "file" | "dir";
  deleted?: boolean;
}

export interface FileUploadItemResult {
  name: string;
  ok: boolean;
  size: number;
  path: string | null;
  overwritten: boolean;
  error: string | null;
}

export interface FileUploadResponse {
  ok: boolean;
  project_id: string;
  project_name: string;
  root: string;
  /** Target folder for the upload ("" = project root). */
  path: string;
  uploaded: number;
  failed: number;
  files: FileUploadItemResult[];
}

export interface FileDownload {
  blob: Blob;
  filename: string;
}

export interface FileChangeRecord {
  path: string;
  change: string;
}

/** Parsed change notification from `/api/files/events` (`type: "files_changed"`). */
export interface FileChangeEvent {
  type: "change";
  changes: FileChangeRecord[];
  total: number;
  truncated: boolean;
}

// ---------------------------------------------------------------------------
// Path / name helpers
// ---------------------------------------------------------------------------

/** Normalize a display/request relative path: `/`-separated, no leading/trailing slashes, no `.`. */
export function normalizeRelativePath(raw: string): string {
  const segments: string[] = [];
  for (const part of raw.replace(/\\/g, "/").split("/")) {
    const trimmed = part.trim();
    if (!trimmed || trimmed === ".") continue;
    segments.push(trimmed);
  }
  return segments.join("/");
}

export function joinFilePath(dir: string, name: string): string {
  const base = normalizeRelativePath(dir);
  const leaf = normalizeRelativePath(name);
  if (!base) return leaf;
  return leaf ? `${base}/${leaf}` : base;
}

export function fileParentPath(path: string): string {
  const normalized = normalizeRelativePath(path);
  const index = normalized.lastIndexOf("/");
  return index <= 0 ? "" : normalized.slice(0, index);
}

export function fileExtension(name: string): string {
  const lastSegment = name.split("/").filter(Boolean).pop() ?? name;
  const index = lastSegment.lastIndexOf(".");
  if (index <= 0) return "";
  return lastSegment.slice(index).toLowerCase();
}

const IMAGE_EXTENSIONS = new Set([".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".ico", ".svg", ".avif"]);

export function isImageFile(name: string): boolean {
  return IMAGE_EXTENSIONS.has(fileExtension(name));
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

/** Validate a new single path segment (file/folder name). Returns an error message or null. */
export function validateEntryName(raw: string, kind: "file" | "dir"): string | null {
  const name = raw.trim();
  const noun = kind === "dir" ? "文件夹" : "文件";
  if (!name) return `请输入${noun}名称`;
  if (name === "." || name === "..") return `${noun}名称不能为 . 或 ..`;
  if (/[\\/]/.test(name)) return `${noun}名称不能包含斜杠或反斜杠`;
  if (name.includes("\0")) return `${noun}名称包含无效字符`;
  if (name.length > 255) return `${noun}名称不能超过 255 个字符`;
  return null;
}

/** Whether a change notification lists the currently viewed file (or a parent directory). */
export function fileChangeAffectsPath(event: FileChangeEvent, path: string): boolean {
  const target = normalizeRelativePath(path);
  if (!target) return false;
  if (event.changes.length === 0) return event.truncated;
  return event.changes.some((change) => {
    const changed = normalizeRelativePath(change.path);
    if (!changed) return true;
    if (changed === target) return true;
    // A changed directory may contain the viewed file.
    return target.startsWith(`${changed}/`);
  });
}

// ---------------------------------------------------------------------------
// Normalizers
// ---------------------------------------------------------------------------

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

export function normalizeFileList(raw: unknown): FileListResponse {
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

export function normalizeFileRead(raw: unknown): FileReadResponse {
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

function normalizeMutation(raw: unknown, fallbackPath: string): FileMutationResult {
  const data = isRecord(raw) ? raw : {};
  return {
    ok: data.ok !== false,
    path: typeof data.path === "string" && data.path.trim() ? data.path.trim() : fallbackPath,
    ...(data.kind === "file" || data.kind === "dir" ? { kind: data.kind } : {}),
    ...(typeof data.deleted === "boolean" ? { deleted: data.deleted } : {}),
  };
}

function normalizeUploadResponse(raw: unknown, fallbackPath: string): FileUploadResponse {
  const data = isRecord(raw) ? raw : {};
  const files: FileUploadItemResult[] = [];
  if (Array.isArray(data.files)) {
    for (const entry of data.files) {
      if (!isRecord(entry)) continue;
      const name = typeof entry.name === "string" ? entry.name : "";
      if (!name) continue;
      files.push({
        name,
        ok: entry.ok === true,
        size: Math.max(0, Math.round(Number(entry.size) || 0)),
        path: typeof entry.path === "string" && entry.path.trim() ? entry.path.trim() : null,
        overwritten: entry.overwritten === true,
        error: typeof entry.error === "string" && entry.error.trim() ? entry.error.trim() : null,
      });
    }
  }
  const computedUploaded = files.filter((item) => item.ok).length;
  const computedFailed = files.length - computedUploaded;
  const uploaded =
    typeof data.uploaded === "number" && Number.isFinite(data.uploaded)
      ? Math.max(0, Math.round(data.uploaded))
      : computedUploaded;
  const failed =
    typeof data.failed === "number" && Number.isFinite(data.failed)
      ? Math.max(0, Math.round(data.failed))
      : computedFailed;
  return {
    ok: data.ok !== false && failed === 0,
    project_id: typeof data.project_id === "string" ? data.project_id : "",
    project_name: typeof data.project_name === "string" ? data.project_name : "",
    root: typeof data.root === "string" ? data.root : "",
    path: typeof data.path === "string" ? data.path : fallbackPath,
    uploaded,
    failed,
    files,
  };
}

// ---------------------------------------------------------------------------
// Fetch helpers
// ---------------------------------------------------------------------------

async function readFileError(res: Response): Promise<string> {
  const fallback = `请求失败（HTTP ${res.status}）`;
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
  return fallback;
}

function buildQuery(projectId: string | null, path: string, sessionId?: string): string {
  const params = new URLSearchParams();
  if (projectId) params.set("project_id", projectId);
  if (sessionId) params.set("session_id", sessionId);
  if (path) params.set("path", path);
  const query = params.toString();
  return query ? `?${query}` : "";
}

async function fetchJson<T>(url: string, normalize: (raw: unknown) => T, init: RequestInit = {}): Promise<T> {
  let res: Response;
  try {
    res = await fetch(url, { cache: "no-store", ...init, headers: { Accept: "application/json", ...init.headers } });
  } catch (error) {
    if (error instanceof Error && error.name === "AbortError") throw error;
    throw new ApiError(0, "无法连接后端服务");
  }
  if (!res.ok) throw new ApiError(res.status, await readFileError(res));
  let raw: unknown;
  try {
    raw = await res.json();
  } catch {
    throw new ApiError(res.status, "后端返回了无法解析的文件数据");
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
  return fetchJson(`/api/files/list${buildQuery(projectId, path, sessionId)}`, normalizeFileList, { signal });
}

/** GET /api/files/read — read a text file under the project's (or session's effective) cwd. */
export function fetchFileContent(
  projectId: string | null,
  path: string,
  signal?: AbortSignal,
  sessionId?: string,
): Promise<FileReadResponse> {
  return fetchJson(`/api/files/read${buildQuery(projectId, path, sessionId)}`, normalizeFileRead, { signal });
}

/** URL for downloading a project file (used by the download action and image preview). */
export function fileDownloadUrl(projectId: string, path: string): string {
  return `/api/files/download${buildQuery(projectId, path)}`;
}

/** GET /api/files/download — fetch a file as a blob (downloads and image previews). */
export async function downloadProjectFile(
  projectId: string,
  path: string,
  signal?: AbortSignal,
): Promise<FileDownload> {
  let res: Response;
  try {
    res = await fetch(fileDownloadUrl(projectId, path), { cache: "no-store", signal });
  } catch (error) {
    if (error instanceof Error && error.name === "AbortError") throw error;
    throw new ApiError(0, "无法连接后端服务");
  }
  if (!res.ok) throw new ApiError(res.status, await readFileError(res));
  let blob: Blob;
  try {
    blob = await res.blob();
  } catch {
    throw new ApiError(res.status, "下载响应读取失败");
  }
  const fallbackName = fileBasename(path) || "download";
  return {
    blob,
    filename: parseAttachmentFilename(res.headers.get("content-disposition"), fallbackName),
  };
}

export interface UploadFilesOptions {
  signal?: AbortSignal;
  /** Upload percentage (0–100); 100 means the body was sent and the server is responding. */
  onProgress?: (percent: number) => void;
  sessionId?: string | null;
}

function buildUploadUrl(projectId: string | null, dirPath: string, sessionId?: string | null): string {
  const params = new URLSearchParams();
  if (projectId) params.set("project_id", projectId);
  if (sessionId) params.set("session_id", sessionId);
  const normalized = normalizeRelativePath(dirPath);
  if (normalized) params.set("path", normalized);
  const query = params.toString();
  return `/api/files/upload${query ? `?${query}` : ""}`;
}

/**
 * POST /api/files/upload?project_id=&session_id=&path= — multipart upload (field `files`).
 * Partial failures still return HTTP 200; inspect `files` / `failed` for per-file reasons.
 */
export function uploadProjectFiles(
  projectId: string | null,
  dirPath: string,
  files: File[],
  options: UploadFilesOptions = {},
): Promise<FileUploadResponse> {
  const targetPath = normalizeRelativePath(dirPath);
  const fallbackPath = files.length === 1 ? joinFilePath(targetPath, files[0].name) : targetPath;
  const url = buildUploadUrl(projectId, targetPath, options.sessionId);
  if (files.length === 0) {
    return Promise.resolve({
      ok: false,
      project_id: projectId ?? "",
      project_name: "",
      root: "",
      path: targetPath,
      uploaded: 0,
      failed: 0,
      files: [],
    });
  }
  if (typeof XMLHttpRequest === "undefined") {
    // Non-browser/testing fallback: fetch without upload progress events.
    const form = new FormData();
    for (const file of files) form.append("files", file);
    return fetchJson(url, (raw) => normalizeUploadResponse(raw, fallbackPath), {
      method: "POST",
      body: form,
      signal: options.signal,
    }).then((result) => {
      options.onProgress?.(100);
      return result;
    });
  }
  return new Promise<FileUploadResponse>((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    let settled = false;
    const cleanup = () => options.signal?.removeEventListener("abort", handleAbort);
    const fail = (error: unknown) => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(error);
    };
    const succeed = (result: FileUploadResponse) => {
      if (settled) return;
      settled = true;
      cleanup();
      resolve(result);
    };
    const handleAbort = () => {
      xhr.abort();
      const error = new Error("上传已取消");
      error.name = "AbortError";
      fail(error);
    };
    if (options.signal?.aborted) {
      handleAbort();
      return;
    }
    options.signal?.addEventListener("abort", handleAbort, { once: true });
    xhr.open("POST", url, true);
    xhr.withCredentials = true;
    const token = getStoredWebToken();
    if (token) xhr.setRequestHeader("Authorization", `Bearer ${token}`);
    xhr.upload.onprogress = (event) => {
      if (event.lengthComputable && event.total > 0) {
        options.onProgress?.(Math.min(100, Math.max(0, Math.round((event.loaded / event.total) * 100))));
      }
    };
    xhr.onerror = () => fail(new ApiError(0, "无法连接后端服务"));
    xhr.onload = () => {
      if (xhr.status >= 200 && xhr.status < 300) {
        options.onProgress?.(100);
        let raw: unknown = null;
        try {
          raw = xhr.responseText ? JSON.parse(xhr.responseText) : null;
        } catch {
          raw = null;
        }
        succeed(normalizeUploadResponse(raw, fallbackPath));
        return;
      }
      let message = `请求失败（HTTP ${xhr.status}）`;
      try {
        const parsed: unknown = xhr.responseText ? JSON.parse(xhr.responseText) : null;
        if (isRecord(parsed) && typeof parsed.error === "string" && parsed.error.trim()) {
          message = parsed.error.trim();
        } else if (xhr.responseText.trim()) {
          message = xhr.responseText.trim().slice(0, 300);
        }
      } catch {
        if (xhr.responseText.trim()) message = xhr.responseText.trim().slice(0, 300);
      }
      fail(new ApiError(xhr.status, message));
    };
    const form = new FormData();
    for (const file of files) form.append("files", file);
    xhr.send(form);
  });
}

/** POST /api/files/mkdir — create a folder (or nested folders) under the project root. */
export function createProjectFolder(
  projectId: string,
  path: string,
  sessionId?: string | null,
  signal?: AbortSignal,
): Promise<FileMutationResult> {
  const normalized = normalizeRelativePath(path);
  return fetchJson("/api/files/mkdir", (raw) => normalizeMutation(raw, normalized), {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      project_id: projectId,
      ...(sessionId ? { session_id: sessionId } : {}),
      path: normalized,
    }),
    signal,
  });
}

/** DELETE /api/files?project_id=&session_id=&path=&confirm=true — delete a file or folder recursively. */
export function deleteProjectEntry(
  projectId: string,
  path: string,
  sessionId?: string | null,
  signal?: AbortSignal,
): Promise<FileMutationResult> {
  const normalized = normalizeRelativePath(path);
  const params = new URLSearchParams();
  if (projectId) params.set("project_id", projectId);
  if (sessionId) params.set("session_id", sessionId);
  params.set("path", normalized);
  params.set("confirm", "true");
  return fetchJson(`/api/files?${params.toString()}`, (raw) => normalizeMutation(raw, normalized), {
    method: "DELETE",
    signal,
  });
}

/** POST /api/files/rename — rename a file/folder in place (provisional endpoint, kept in lib). */
export function renameProjectEntry(
  projectId: string,
  path: string,
  newName: string,
  signal?: AbortSignal,
): Promise<FileMutationResult> {
  const normalized = normalizeRelativePath(path);
  const newPath = joinFilePath(fileParentPath(normalized), newName.trim());
  return fetchJson("/api/files/rename", (raw) => normalizeMutation(raw, newPath), {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ project_id: projectId, path: normalized, new_name: newName.trim() }),
    signal,
  });
}

// ---------------------------------------------------------------------------
// Change notifications (`GET /api/files/events?project_id=`)
// ---------------------------------------------------------------------------

function normalizeChangeRecord(change: string | null | undefined): string {
  const value = (change ?? "").trim().toLowerCase();
  return value || "change";
}

function collectEventChanges(data: Record<string, unknown>): FileChangeRecord[] {
  const changes: FileChangeRecord[] = [];
  const seen = new Set<string>();
  const push = (pathRaw: unknown, changeRaw: unknown) => {
    if (typeof pathRaw !== "string") return;
    const path = normalizeRelativePath(pathRaw);
    const change = normalizeChangeRecord(typeof changeRaw === "string" ? changeRaw : null);
    const key = `${change}:${path}`;
    if (seen.has(key)) return;
    seen.add(key);
    changes.push({ path, change });
  };
  if (Array.isArray(data.changes)) {
    for (const entry of data.changes) {
      if (isRecord(entry)) push(entry.path, entry.change);
      else if (typeof entry === "string") push(entry, null);
    }
  }
  // Tolerate simple path/paths frames from older backends/tests.
  if (changes.length === 0) {
    if (Array.isArray(data.paths)) {
      for (const entry of data.paths) push(entry, null);
    }
    push(data.path, data.change);
  }
  return changes;
}

/** Parse one SSE `data:` frame from `/api/files/events`; hello/heartbeats return null. */
export function parseFileEventFrame(data: string): FileChangeEvent | null {
  const trimmed = data.trim();
  if (!trimmed || trimmed === "[DONE]") return null;
  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    return null;
  }
  if (!isRecord(parsed)) return null;
  const type = typeof parsed.type === "string" ? parsed.type.trim().toLowerCase() : "";
  if (type === "hello" || type === "heartbeat" || type === "ping") return null;
  if (
    type &&
    type !== "files_changed" &&
    type !== "files_change" &&
    type !== "change" &&
    !Array.isArray(parsed.changes) &&
    !Array.isArray(parsed.paths) &&
    typeof parsed.path !== "string"
  ) {
    return null;
  }
  const changes = collectEventChanges(parsed);
  const totalRaw = Number(parsed.total);
  const total = Number.isFinite(totalRaw) && totalRaw >= 0 ? Math.round(totalRaw) : changes.length;
  return {
    type: "change",
    changes,
    total: Math.max(total, changes.length),
    truncated: parsed.truncated === true,
  };
}

export interface FileEventHandlers {
  onEvent: (event: FileChangeEvent) => void;
  onOpen?: () => void;
  onError?: () => void;
}

/** Subscribe to `/api/files/events?project_id=&session_id=` with the reconnecting EventSource wrapper. */
export function openFileEvents(
  projectId: string | null,
  handlers: FileEventHandlers,
  signal?: AbortSignal,
  sessionId?: string | null,
): () => void {
  if (!projectId && !sessionId) return () => {};
  const params = new URLSearchParams();
  if (projectId) params.set("project_id", projectId);
  if (sessionId) params.set("session_id", sessionId);
  const query = params.toString();
  let disposed = false;
  let disposeStream = () => {};
  const dispose = () => {
    if (disposed) return;
    disposed = true;
    signal?.removeEventListener("abort", dispose);
    disposeStream();
  };
  if (signal?.aborted) return dispose;
  disposeStream = openReconnectingEventSource(`/api/files/events?${query}`, {
    onMessage: (data) => {
      if (disposed) return;
      const event = parseFileEventFrame(data);
      if (event) handlers.onEvent(event);
    },
    onOpen: () => {
      if (!disposed) handlers.onOpen?.();
    },
    onError: () => {
      if (!disposed) handlers.onError?.();
    },
  });
  signal?.addEventListener("abort", dispose, { once: true });
  return dispose;
}
