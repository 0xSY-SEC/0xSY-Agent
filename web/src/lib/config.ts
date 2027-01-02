// Project container environment runtime status + base image build API helpers (`/api/project-env/*`).

import { ApiError } from "./api";
import { isRecord } from "./utils";

async function readError(res: Response): Promise<string> {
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
    // Body unreadable — keep status-based message.
  }
  return message;
}

async function request(path: string, init: RequestInit = {}): Promise<Response> {
  try {
    return await fetch(path, { cache: "no-store", ...init });
  } catch (error) {
    if (error instanceof Error && error.name === "AbortError") throw error;
    throw new ApiError(0, "无法连接后端服务");
  }
}

// ---------------------------------------------------------------------------
// Project container environment runtime status + base image build
// ---------------------------------------------------------------------------

export const DEFAULT_PROJECT_ENV_IMAGE = "oxsy-agent/project-env";

export const PROJECT_ENV_IMAGE_EMPTY_ERROR = "镜像名称不能为空";
export const PROJECT_ENV_IMAGE_INVALID_ERROR = "镜像名称不能包含空白或控制字符";

/**
 * Validate `project_env_image` with the backend rule (`validate_patch` / `validate_effective`):
 * non-empty after trimming and free of any whitespace or control characters.
 */
export function validateProjectEnvImage(raw: string): string | null {
  const value = raw.trim();
  if (!value) return PROJECT_ENV_IMAGE_EMPTY_ERROR;
  for (const char of value) {
    const code = char.codePointAt(0) ?? 0;
    if (code <= 0x20 || code === 0x7f || (code >= 0x80 && code <= 0x9f) || /\s/.test(char)) {
      return PROJECT_ENV_IMAGE_INVALID_ERROR;
    }
  }
  return null;
}

export interface ProjectEnvRuntimeStatus {
  docker_available: boolean;
  /** Docker unavailable reason (null when available). */
  reason: string | null;
  image: string;
  image_built: boolean;
  enabled_projects: number;
}

export type ProjectEnvBuildStatus = "running" | "succeeded" | "failed";

export interface ProjectEnvBuildTask {
  task_id: string;
  status: ProjectEnvBuildStatus;
  output: string[];
  error: string | null;
  started_at_ms: number | null;
  finished_at_ms: number | null;
}

function normalizeEnvReason(value: unknown): string | null {
  if (typeof value !== "string") return null;
  const trimmed = value.trim();
  return trimmed || null;
}

function normalizeTimestampMs(value: unknown): number | null {
  if (typeof value === "number" && Number.isFinite(value) && value > 0) return Math.round(value);
  if (typeof value === "string" && value.trim()) {
    const parsed = Number(value.trim());
    if (Number.isFinite(parsed) && parsed > 0) return Math.round(parsed);
  }
  return null;
}

export function normalizeProjectEnvRuntimeStatus(raw: unknown): ProjectEnvRuntimeStatus {
  const data = isRecord(raw) ? raw : {};
  const enabledRaw = Number(data.enabled_projects);
  return {
    docker_available: data.docker_available === true,
    reason: normalizeEnvReason(data.reason) ?? normalizeEnvReason(data.error),
    image: typeof data.image === "string" && data.image.trim() ? data.image.trim() : DEFAULT_PROJECT_ENV_IMAGE,
    image_built: data.image_built === true,
    enabled_projects: Number.isFinite(enabledRaw) && enabledRaw >= 0 ? Math.round(enabledRaw) : 0,
  };
}

export function normalizeProjectEnvBuildStatus(raw: unknown): ProjectEnvBuildStatus {
  const value = typeof raw === "string" ? raw.trim().toLowerCase() : "";
  if (value === "succeeded" || value === "success" || value === "done" || value === "completed") return "succeeded";
  if (value === "failed" || value === "error" || value === "failure") return "failed";
  return "running";
}

export function normalizeProjectEnvBuildTask(raw: unknown): ProjectEnvBuildTask | null {
  if (!isRecord(raw)) return null;
  const taskId = typeof raw.task_id === "string" ? raw.task_id.trim() : typeof raw.id === "string" ? raw.id.trim() : "";
  if (!taskId) return null;
  let output: string[] = [];
  if (Array.isArray(raw.output)) {
    output = raw.output.filter((line): line is string => typeof line === "string");
  } else if (typeof raw.output === "string") {
    output = raw.output.split(/\r?\n/);
  }
  return {
    task_id: taskId,
    status: normalizeProjectEnvBuildStatus(raw.status),
    output,
    error: normalizeEnvReason(raw.error),
    started_at_ms: normalizeTimestampMs(raw.started_at_ms),
    finished_at_ms: normalizeTimestampMs(raw.finished_at_ms),
  };
}

async function readJsonResponse(res: Response): Promise<unknown> {
  if (!res.ok) throw new ApiError(res.status, await readError(res));
  try {
    return await res.json();
  } catch {
    throw new ApiError(res.status, "后端返回了无法解析的数据");
  }
}

/** GET /api/project-env/status — Docker availability, image presence and enabled project count. */
export async function getProjectEnvRuntimeStatus(signal?: AbortSignal): Promise<ProjectEnvRuntimeStatus> {
  const res = await request("/api/project-env/status", {
    headers: { Accept: "application/json" },
    signal,
  });
  return normalizeProjectEnvRuntimeStatus(await readJsonResponse(res));
}

/** POST /api/project-env/build — start building the base image (202 + build task). */
export async function startProjectEnvBuild(signal?: AbortSignal): Promise<ProjectEnvBuildTask> {
  const res = await request("/api/project-env/build", {
    method: "POST",
    headers: { Accept: "application/json" },
    signal,
  });
  const task = normalizeProjectEnvBuildTask(await readJsonResponse(res));
  if (!task) throw new ApiError(res.status, "后端返回了无法解析的镜像构建任务");
  return task;
}

/** GET /api/project-env/build/{task_id} — query base image build progress/output. */
export async function getProjectEnvBuildTask(taskId: string, signal?: AbortSignal): Promise<ProjectEnvBuildTask> {
  const id = taskId.trim();
  if (!id) throw new ApiError(400, "缺少构建任务 ID");
  const res = await request(`/api/project-env/build/${encodeURIComponent(id)}`, {
    headers: { Accept: "application/json" },
    signal,
  });
  const task = normalizeProjectEnvBuildTask(await readJsonResponse(res));
  if (!task) throw new ApiError(res.status, "后端返回了无法解析的镜像构建进度");
  return task;
}
