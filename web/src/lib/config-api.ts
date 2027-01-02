// Types and same-origin fetch helpers for the editable whitelist configuration (`/api/config`).
// Secrets such as `api_key` are never part of the returned model and are stripped on write.

import { ApiError } from "./api";
import { normalizeReconBaseUrl, stripReconBaseUrlTrailingSlash } from "./recon";
import type { ModelLimitOverride } from "./types";
import { isRecord } from "./utils";

export const RISK_GATE_LEVEL_OPTIONS = [
  { value: "high", label: "只拦高风险" },
  { value: "high_and_medium", label: "拦高和中风险（推荐）" },
  { value: "all_writes", label: "拦截所有写操作" },
] as const;

export type RiskGateLevel = (typeof RISK_GATE_LEVEL_OPTIONS)[number]["value"];

export interface RiskGateConfig {
  enabled: boolean;
  level: RiskGateLevel;
  exempt_paths: string[];
}

export const DEFAULT_RISK_GATE: RiskGateConfig = {
  enabled: true,
  level: "high_and_medium",
  exempt_paths: [],
};

export function normalizeRiskGateLevel(raw: unknown): RiskGateLevel {
  const value =
    typeof raw === "string"
      ? raw
          .trim()
          .toLowerCase()
          .replace(/[^a-z0-9]/g, "")
      : "";
  if (value === "high") return "high";
  if (value === "allwrites" || value === "all") return "all_writes";
  return "high_and_medium";
}

export function normalizeRiskGateConfig(raw: unknown): RiskGateConfig {
  const data = isRecord(raw) ? raw : {};
  const exemptPaths = Array.isArray(data.exempt_paths)
    ? data.exempt_paths
        .filter((entry): entry is string => typeof entry === "string")
        .map((entry) => entry.trim())
        .filter((entry) => entry.length > 0)
    : [];
  return {
    enabled: typeof data.enabled === "boolean" ? data.enabled : DEFAULT_RISK_GATE.enabled,
    level: normalizeRiskGateLevel(data.level),
    exempt_paths: exemptPaths,
  };
}

export interface AppConfig {
  model: string;
  cwd: string;
  permission_mode: string;
  /** Dangerous-operation gate: master switch, strictness and exempt target prefixes. */
  risk_gate: RiskGateConfig;
  reasoning_effort: string;
  max_turns: number;
  subagent_max_turns: number;
  max_tokens: number;
  auto_compact: boolean;
  microcompact: boolean;
  auto_compact_threshold_tokens: number;
  memory_auto_extract: boolean;
  memory_auto_consolidate: boolean;
  bash_timeout_ms: number;
  browser_headless: boolean;
  browser_idle_timeout_ms: number;
  browser_block_private: boolean;
  llm_max_retries: number;
  llm_retry_base_ms: number;
  llm_retry_max_ms: number;
  llm_fallback_models: string[];
  /** Number of days logs are kept before automatic cleanup (positive integer, default 30). */
  log_retention_days: number;
  /** Whether new projects use an independent container environment by default. */
  project_env_enabled: boolean;
  /** Docker image used for project environments. */
  project_env_image: string;
  /** Auto-pause idle project containers after this many minutes (0 = never). */
  project_env_idle_minutes: number;
  /** 0xSY Recon service base URL used by the project recon-sync endpoints. */
  recon_base_url: string;
  /** Per-model context window / max output overrides (persisted in `settings.json`). */
  model_limits?: Record<string, ModelLimitOverride>;
}

export const CONFIG_PATCH_KEYS = [
  "model",
  "permission_mode",
  "risk_gate",
  "reasoning_effort",
  "max_turns",
  "subagent_max_turns",
  "max_tokens",
  "auto_compact",
  "microcompact",
  "auto_compact_threshold_tokens",
  "memory_auto_extract",
  "memory_auto_consolidate",
  "bash_timeout_ms",
  "browser_headless",
  "browser_idle_timeout_ms",
  "browser_block_private",
  "llm_max_retries",
  "llm_retry_base_ms",
  "llm_retry_max_ms",
  "llm_fallback_models",
  "model_limits",
  "log_retention_days",
  "project_env_enabled",
  "project_env_image",
  "project_env_idle_minutes",
  "recon_base_url",
] as const;

export type ConfigPatchKey = (typeof CONFIG_PATCH_KEYS)[number];
export type ConfigPatch = Partial<Pick<AppConfig, ConfigPatchKey>>;

/**
 * Effective configuration returned by `GET` / `PUT /api/config`. `saved`, `runtime_updated` and
 * `restart_required` are extra response metadata (not user-editable settings): the backend
 * reports which changed keys only take effect after `oxsy web` is restarted.
 */
export interface ConfigResponse extends AppConfig {
  saved?: boolean;
  /** True when the change was applied to the live runtime config immediately. */
  runtime_updated?: boolean;
  /** Whitelisted keys whose effect needs a backend restart (providers / browser pool). */
  restart_required?: string[];
}

/** Friendly names for backend `restart_required` keys (long-lived browser pool fields). */
export const RESTART_REQUIRED_LABELS: Record<string, string> = {
  max_tokens: "最大输出 Tokens",
  llm_max_retries: "最大重试次数",
  llm_retry_base_ms: "重试基础间隔",
  llm_retry_max_ms: "重试最大间隔",
  llm_fallback_models: "备用模型链",
  browser_headless: "无头浏览器",
  browser_idle_timeout_ms: "浏览器空闲回收超时",
  browser_block_private: "内网地址拦截",
  log_retention_days: "日志保留天数",
};

/** Keys that apply without restarting; ignore them even if a backend includes them. */
const HOT_CONFIG_KEYS = new Set(["risk_gate", "recon_base_url"]);

export interface ConfigSaveToast {
  title: string;
  description: string;
}

/** Build the save-result toast copy from `PUT /api/config` response metadata. */
export function configSaveToast(
  response: Pick<ConfigResponse, "saved" | "runtime_updated" | "restart_required">,
): ConfigSaveToast {
  const saved = response.saved !== false;
  if (!saved) return { title: "配置未变更", description: "后端未检测到需要写入的变更" };
  const restartLabels = (response.restart_required ?? [])
    .filter((key) => typeof key === "string" && key.trim() !== "" && !HOT_CONFIG_KEYS.has(key))
    .map((key) => RESTART_REQUIRED_LABELS[key] ?? key);
  let description: string;
  if (response.runtime_updated === false) {
    // `runtime_updated=false` can also mean the effective value was unchanged (env or project
    // layer overrides the user setting); only an explicit `restart_required` list means restart.
    description =
      restartLabels.length > 0
        ? `配置已保存；以下项需重启 oxsy web 后生效：${restartLabels.join("、")}`
        : "配置已保存，当前生效值未变化（可能被项目配置或环境变量覆盖）";
  } else if (restartLabels.length > 0) {
    description = `已即时热更新到运行中的会话；${restartLabels.join("、")}需重启 oxsy web 后生效`;
  } else {
    description = "改动已即时热更新到运行中的会话";
  }
  return { title: "配置已保存", description };
}

function str(value: unknown, fallbackValue: string): string {
  return typeof value === "string" ? value : fallbackValue;
}

function num(value: unknown, fallbackValue: number): number {
  return typeof value === "number" && Number.isFinite(value) ? value : fallbackValue;
}

function bool(value: unknown, fallbackValue: boolean): boolean {
  return typeof value === "boolean" ? value : fallbackValue;
}

function modelsList(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  const out: string[] = [];
  for (const item of value) {
    if (typeof item === "string" && item.trim()) out.push(item.trim());
  }
  return out;
}

function positiveInt(value: unknown): number | null {
  return typeof value === "number" && Number.isFinite(value) && value > 0 ? Math.floor(value) : null;
}

function nonNegativeInt(value: unknown): number | null {
  return typeof value === "number" && Number.isFinite(value) && value >= 0 ? Math.floor(value) : null;
}

/**
 * Normalize one `model_limits` entry using backend `merge_model_limits` semantics (integer
 * values, `max_output_tokens` ≤ 0 → `null`). Entries with a missing/invalid `context_window`
 * are kept with `context_window: 0` instead of being dropped, so a malformed hand-edited entry
 * surfaces in the form / a later PUT 400 rather than being silently deleted on the next save.
 */
export function normalizeModelLimitOverride(raw: unknown): ModelLimitOverride {
  if (!isRecord(raw)) return { context_window: 0, max_output_tokens: null };
  return {
    context_window: positiveInt(raw.context_window) ?? 0,
    max_output_tokens: positiveInt(raw.max_output_tokens),
  };
}

/**
 * Normalize the `model_limits` override map: trim keys and integer-normalize values. Only blank
 * model ids are dropped (matching `merge_model_limits`); entries with an invalid `context_window`
 * are preserved with `context_window: 0` so saving never silently wipes hand-edited settings.
 */
export function normalizeModelLimits(raw: unknown): Record<string, ModelLimitOverride> {
  if (!isRecord(raw)) return {};
  const out: Record<string, ModelLimitOverride> = {};
  for (const [rawKey, rawEntry] of Object.entries(raw)) {
    const key = rawKey.trim();
    if (!key) continue;
    out[key] = normalizeModelLimitOverride(rawEntry);
  }
  return out;
}

/** Pick only known whitelist fields from raw backend JSON (never copies `api_key` or unknown fields). */
export function normalizeAppConfig(raw: unknown): AppConfig {
  const data = isRecord(raw) ? raw : {};
  return {
    model: str(data.model, ""),
    cwd: str(data.cwd, ""),
    permission_mode: str(data.permission_mode, "bypassPermissions"),
    risk_gate: normalizeRiskGateConfig(data.risk_gate),
    reasoning_effort: str(data.reasoning_effort, "none"),
    max_turns: num(data.max_turns, 50),
    subagent_max_turns: num(data.subagent_max_turns, 50),
    max_tokens: num(data.max_tokens, 16000),
    auto_compact: bool(data.auto_compact, true),
    microcompact: bool(data.microcompact, false),
    auto_compact_threshold_tokens: num(data.auto_compact_threshold_tokens, 150000),
    memory_auto_extract: bool(data.memory_auto_extract, true),
    memory_auto_consolidate: bool(data.memory_auto_consolidate, true),
    bash_timeout_ms: num(data.bash_timeout_ms, 120000),
    browser_headless: bool(data.browser_headless, true),
    browser_idle_timeout_ms: num(data.browser_idle_timeout_ms, 600000),
    browser_block_private: bool(data.browser_block_private, true),
    llm_max_retries: num(data.llm_max_retries, 4),
    llm_retry_base_ms: num(data.llm_retry_base_ms, 500),
    llm_retry_max_ms: num(data.llm_retry_max_ms, 15000),
    llm_fallback_models: modelsList(data.llm_fallback_models),
    log_retention_days: positiveInt(data.log_retention_days) ?? 30,
    project_env_enabled: bool(data.project_env_enabled, true),
    project_env_image: str(data.project_env_image, "oxsy-agent/project-env").trim() || "oxsy-agent/project-env",
    project_env_idle_minutes: nonNegativeInt(data.project_env_idle_minutes) ?? 30,
    recon_base_url: normalizeReconBaseUrl(data.recon_base_url),
    model_limits: normalizeModelLimits(data.model_limits),
  };
}

/** Pick only whitelisted keys from a partial patch before serializing to the wire. */
export function sanitizeConfigPatch(patch: ConfigPatch): ConfigPatch {
  const source = patch as Record<string, unknown>;
  const body: Record<string, unknown> = {};
  for (const key of CONFIG_PATCH_KEYS) {
    if (Object.hasOwn(source, key) && source[key] !== undefined) {
      // `model_limits` replaces the whole override map, so ship a pruned/integer-normalized copy.
      body[key] =
        key === "model_limits"
          ? normalizeModelLimits(source[key])
          : key === "risk_gate"
            ? normalizeRiskGateConfig(source[key])
            : key === "recon_base_url" && typeof source[key] === "string"
              ? stripReconBaseUrlTrailingSlash(source[key])
              : source[key];
    }
  }
  return body as ConfigPatch;
}

/** Read the extra response metadata next to an effective config payload. */
function configResponseFrom(raw: unknown): ConfigResponse {
  const config = normalizeAppConfig(raw);
  const data = isRecord(raw) ? raw : {};
  const restart = Array.isArray(data.restart_required)
    ? data.restart_required.filter((key): key is string => typeof key === "string" && key.trim() !== "")
    : undefined;
  return {
    ...config,
    ...(typeof data.saved === "boolean" ? { saved: data.saved } : {}),
    ...(typeof data.runtime_updated === "boolean" ? { runtime_updated: data.runtime_updated } : {}),
    ...(restart && restart.length > 0 ? { restart_required: restart } : {}),
  };
}

async function request(path: string, init?: RequestInit): Promise<Response> {
  try {
    return await fetch(`/api${path}`, init);
  } catch (error) {
    if (error instanceof Error && error.name === "AbortError") throw error;
    throw new ApiError(0, "无法连接后端服务");
  }
}

async function readError(res: Response): Promise<string> {
  try {
    const text = (await res.text()).trim();
    if (text) {
      try {
        const data: unknown = JSON.parse(text);
        if (isRecord(data) && typeof data.error === "string" && data.error.trim()) return data.error.trim();
      } catch {
        // Not JSON — fall back to raw body snippet.
      }
      return text.slice(0, 300);
    }
  } catch {
    // Body already consumed or unreadable.
  }
  return `请求失败（HTTP ${res.status}）`;
}

async function readJson(res: Response): Promise<unknown> {
  if (!res.ok) throw new ApiError(res.status, await readError(res));
  try {
    return await res.json();
  } catch {
    throw new ApiError(res.status, "后端返回了无法解析的数据");
  }
}

export async function getConfig(signal?: AbortSignal): Promise<ConfigResponse> {
  const res = await request("/config", {
    headers: { Accept: "application/json" },
    cache: "no-store",
    signal,
  });
  return configResponseFrom(await readJson(res));
}

export const CONFIG_SAVED_EVENT = "oxsy:config-saved";

export async function updateConfig(patch: ConfigPatch, signal?: AbortSignal): Promise<ConfigResponse> {
  const res = await request("/config", {
    method: "PUT",
    headers: { "Content-Type": "application/json", Accept: "application/json" },
    body: JSON.stringify(sanitizeConfigPatch(patch)),
    signal,
  });
  const result = configResponseFrom(await readJson(res));
  // Notify app-store / context meter immediately (do not wait for SettingsPage's async onSaved).
  if (typeof window !== "undefined") {
    window.dispatchEvent(new CustomEvent(CONFIG_SAVED_EVENT));
  }
  return result;
}
