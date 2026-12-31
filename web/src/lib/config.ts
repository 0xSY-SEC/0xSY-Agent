// Provider key configuration API + types for the settings 「测绘平台」 tab.
// Key fields in `GET /api/config` are `{ configured, hint }` (hint = last 4 chars); saves use
// `PUT /api/config` with the raw key value (empty string clears). Full keys are never stored in
// module state, localStorage, logs or error text.

import { ApiError } from "./api";
import { isRecord } from "./utils";

export const CONFIG_PROVIDER_ORDER = ["fofa", "quake", "yingtu", "shodan", "fengniao"] as const;

export type ConfigProviderKey = (typeof CONFIG_PROVIDER_ORDER)[number];

export interface ProviderConfigDef {
  key: ConfigProviderKey;
  label: string;
  field: string;
  description: string;
}

export const PROVIDER_CONFIG_DEFS: Record<ConfigProviderKey, ProviderConfigDef> = {
  fofa: {
    key: "fofa",
    label: "FOFA",
    field: "fofa_key",
    description: "测绘平台：按证书 / 标题反查域名",
  },
  quake: {
    key: "quake",
    label: "360 Quake",
    field: "quake_key",
    description: "测绘平台：按证书 / 标题反查域名",
  },
  yingtu: {
    key: "yingtu",
    label: "鹰图（Hunter）",
    field: "yingtu_key",
    description: "测绘平台：按证书 / 标题反查域名",
  },
  shodan: {
    key: "shodan",
    label: "Shodan",
    field: "shodan_key",
    description: "测绘平台：按证书 / 标题反查域名",
  },
  fengniao: {
    key: "fengniao",
    label: "风鸟",
    field: "fengniao_key",
    description: "在这里保存后即可用于域名收集，保存后立即生效。",
  },
};

export interface ProviderKeyStatus {
  configured: boolean;
  /** Last 4 characters shown by the backend (empty when not configured). */
  hint: string;
}

export type ProviderKeyStatusMap = Record<ConfigProviderKey, ProviderKeyStatus>;

export interface ProviderHashTarget {
  tab: "providers";
  provider: ConfigProviderKey | null;
}

/** Parse `/settings#provider-<key>` / `#providers` hash targets for the provider settings tab. */
export function parseProviderHash(hash: string): ProviderHashTarget | null {
  const cleaned = hash.trim().replace(/^#/, "").toLowerCase();
  if (!cleaned) return null;
  if (cleaned === "providers" || cleaned === "provider" || cleaned === "provider-settings") {
    return { tab: "providers", provider: null };
  }
  if (cleaned.startsWith("provider-")) {
    const key = cleaned.slice("provider-".length);
    return {
      tab: "providers",
      provider: (CONFIG_PROVIDER_ORDER as readonly string[]).includes(key) ? (key as ConfigProviderKey) : null,
    };
  }
  return null;
}

export function emptyProviderKeyStatuses(): ProviderKeyStatusMap {
  return {
    fofa: { configured: false, hint: "" },
    quake: { configured: false, hint: "" },
    yingtu: { configured: false, hint: "" },
    shodan: { configured: false, hint: "" },
    fengniao: { configured: false, hint: "" },
  };
}

function normalizeProviderKeyStatus(raw: unknown): ProviderKeyStatus {
  if (isRecord(raw)) {
    let hint = "";
    for (const key of ["hint", "last4", "suffix", "last_four"]) {
      const value = raw[key];
      if (typeof value === "string" && value.trim()) {
        hint = value.trim();
        break;
      }
    }
    return { configured: raw.configured === true, hint: raw.configured === true ? hint : "" };
  }
  // Legacy backend returned the raw key string; keep only a safe last-4 hint.
  if (typeof raw === "string") {
    const trimmed = raw.trim();
    return trimmed ? { configured: true, hint: trimmed.slice(-4) } : { configured: false, hint: "" };
  }
  if (typeof raw === "boolean") return { configured: raw, hint: "" };
  return { configured: false, hint: "" };
}

export function parseProviderKeyStatuses(raw: unknown): ProviderKeyStatusMap {
  const record = isRecord(raw) ? raw : {};
  const out = emptyProviderKeyStatuses();
  for (const key of CONFIG_PROVIDER_ORDER) {
    const field = PROVIDER_CONFIG_DEFS[key].field;
    if (Object.hasOwn(record, field)) out[key] = normalizeProviderKeyStatus(record[field]);
  }
  return out;
}

function fieldStatusPresent(raw: unknown, field: string): boolean {
  return isRecord(raw) && Object.hasOwn(raw, field) && raw[field] !== undefined;
}

function hasAnyProviderField(raw: unknown): boolean {
  return isRecord(raw) && CONFIG_PROVIDER_ORDER.some((key) => fieldStatusPresent(raw, PROVIDER_CONFIG_DEFS[key].field));
}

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

function redactSecret(message: string, secret: string): string {
  const trimmed = secret.trim();
  if (!trimmed) return message;
  return message.split(trimmed).join("••••");
}

/** GET /api/config — provider key configured flags + last-4 hints. */
export async function getProviderKeyStatuses(signal?: AbortSignal): Promise<ProviderKeyStatusMap> {
  const res = await request("/api/config", {
    headers: { Accept: "application/json" },
    signal,
  });
  if (!res.ok) throw new ApiError(res.status, await readError(res));
  let raw: unknown;
  try {
    raw = await res.json();
  } catch {
    throw new ApiError(res.status, "后端返回了无法解析的数据");
  }
  return parseProviderKeyStatuses(raw);
}

/** PUT /api/config — save (or clear with an empty string) one provider key. */
export async function saveProviderKey(
  key: ConfigProviderKey,
  value: string,
  signal?: AbortSignal,
): Promise<ProviderKeyStatusMap> {
  const def = PROVIDER_CONFIG_DEFS[key];
  if (!def) throw new ApiError(400, "未知的平台标识");
  const secret = value.trim();
  let res: Response;
  try {
    res = await request("/api/config", {
      method: "PUT",
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      body: JSON.stringify({ [def.field]: secret }),
      signal,
    });
  } catch (error) {
    if (error instanceof ApiError) {
      throw new ApiError(error.status, redactSecret(error.message, secret));
    }
    throw error;
  }
  if (!res.ok) throw new ApiError(res.status, redactSecret(await readError(res), secret));
  let raw: unknown = null;
  try {
    raw = await res.json();
  } catch {
    raw = null;
  }
  if (hasAnyProviderField(raw)) {
    const statuses = parseProviderKeyStatuses(raw);
    const allPresent = CONFIG_PROVIDER_ORDER.every((key) => fieldStatusPresent(raw, PROVIDER_CONFIG_DEFS[key].field));
    if (allPresent) return statuses;
    // Partial status echo: merge it over the authoritative statuses so other platforms stay intact.
    const full = await getProviderKeyStatuses(signal);
    for (const key of CONFIG_PROVIDER_ORDER) {
      if (fieldStatusPresent(raw, PROVIDER_CONFIG_DEFS[key].field)) full[key] = statuses[key];
    }
    return full;
  }
  // Backend saved successfully but did not echo statuses — reload the authoritative status.
  return getProviderKeyStatuses(signal);
}

export interface ProviderTestResult {
  ok: boolean;
  latency_ms: number | null;
  error: string | null;
}

/** POST /api/config/providers/{key}/test — test a configured provider key. */
export async function testProviderConnection(
  key: ConfigProviderKey,
  signal?: AbortSignal,
): Promise<ProviderTestResult> {
  if (!PROVIDER_CONFIG_DEFS[key]) throw new ApiError(400, "未知的平台标识");
  const res = await request(`/api/config/providers/${encodeURIComponent(key)}/test`, {
    method: "POST",
    headers: { Accept: "application/json" },
    signal,
  });
  if (!res.ok) throw new ApiError(res.status, await readError(res));
  let raw: unknown;
  try {
    raw = await res.json();
  } catch {
    throw new ApiError(res.status, "后端返回了无法解析的数据");
  }
  const record = isRecord(raw) ? raw : {};
  const latencyRaw =
    typeof record.latency_ms === "number" && Number.isFinite(record.latency_ms) ? record.latency_ms : null;
  return {
    ok: record.ok === true,
    latency_ms: latencyRaw !== null && latencyRaw >= 0 ? Math.round(latencyRaw) : null,
    error: typeof record.error === "string" && record.error.trim() ? record.error.trim() : null,
  };
}

// ---------------------------------------------------------------------------
// Project container environment runtime status + base image build
// ---------------------------------------------------------------------------

export const DEFAULT_PROJECT_ENV_IMAGE = "oxsy-agent/project-env";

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
