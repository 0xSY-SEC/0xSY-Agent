// Pure draft <-> config conversions, dirty checks, validation and patch building for /settings.

import {
  type AppConfig,
  type ConfigPatch,
  DEFAULT_RISK_GATE,
  normalizeModelLimits,
  RISK_GATE_LEVEL_OPTIONS,
  type RiskGateLevel,
} from "@/lib/config-api";
import { stripReconBaseUrlTrailingSlash, validateReconBaseUrl } from "@/lib/recon";
import type { ModelLimitOverride } from "@/lib/types";

export interface ConfigDraft {
  model: string;
  model_limits: Record<string, ModelLimitOverride>;
  reasoning_effort: string;
  permission_mode: string;
  risk_gate_enabled: boolean;
  risk_gate_level: RiskGateLevel;
  risk_gate_exempt_paths_text: string;
  max_turns: string;
  subagent_max_turns: string;
  max_tokens: string;
  auto_compact: boolean;
  microcompact: boolean;
  auto_compact_threshold_tokens: string;
  memory_auto_extract: boolean;
  memory_auto_consolidate: boolean;
  bash_timeout_ms: string;
  browser_headless: boolean;
  browser_idle_timeout_ms: string;
  browser_block_private: boolean;
  llm_max_retries: string;
  llm_retry_base_ms: string;
  llm_retry_max_ms: string;
  llm_models_text: string;
  log_retention_days: string;
  recon_base_url: string;
}

export const POSITIVE_INT_FIELDS = [
  "max_turns",
  "subagent_max_turns",
  "auto_compact_threshold_tokens",
  "bash_timeout_ms",
  "log_retention_days",
] as const;

export const NONNEG_INT_FIELDS = [
  "max_tokens",
  "browser_idle_timeout_ms",
  "llm_max_retries",
  "llm_retry_base_ms",
  "llm_retry_max_ms",
] as const;

export type PositiveIntKey = (typeof POSITIVE_INT_FIELDS)[number];
export type NonNegIntKey = (typeof NONNEG_INT_FIELDS)[number];
export type NumericFieldKey = PositiveIntKey | NonNegIntKey;

/**
 * Per-field integer bounds used by the form to give inline feedback alongside the main
 * `PUT /api/config` checks (`src/web/config_api.rs::validate_patch`). Not an exhaustive mirror:
 * omitted `max` values mean the form has no upper bound, and cross-field / backend-only rules
 * (such as `llm_retry_base_ms ≤ llm_retry_max_ms`, checked in `validateDraft`) are handled
 * separately or returned as a 400 on save.
 */
export const NUMERIC_FIELD_LIMITS: Record<NumericFieldKey, { min: number; max?: number }> = {
  max_turns: { min: 1, max: 4_294_967_295 },
  subagent_max_turns: { min: 1, max: 500 },
  max_tokens: { min: 256 },
  auto_compact_threshold_tokens: { min: 1000 },
  bash_timeout_ms: { min: 1000 },
  browser_idle_timeout_ms: { min: 0 },
  llm_max_retries: { min: 0, max: 20 },
  llm_retry_base_ms: { min: 0 },
  llm_retry_max_ms: { min: 0 },
  log_retention_days: { min: 1, max: 4_294_967_295 },
};

export const NUMERIC_FIELD_LABELS: Record<NumericFieldKey, string> = {
  max_turns: "最大轮数",
  subagent_max_turns: "子 Agent 最大轮数",
  max_tokens: "最大输出 Tokens",
  auto_compact_threshold_tokens: "自动压缩阈值",
  bash_timeout_ms: "Shell 命令超时",
  browser_idle_timeout_ms: "浏览器空闲回收超时",
  llm_max_retries: "最大重试次数",
  llm_retry_base_ms: "重试基础间隔",
  llm_retry_max_ms: "重试最大间隔",
  log_retention_days: "日志保留天数",
};

/** Per-model override input limits (mirrors the UI/backend validation for `model_limits`). */
export const MODEL_LIMIT_FIELD_LIMITS = {
  context_window: { min: 1000 },
  max_output_tokens: { min: 1 },
} as const;

export const MODEL_LIMIT_ERRORS = {
  context_window: "上下文窗口 Tokens 需为整数，且不小于 1000",
  max_output_tokens: "最大输出 Tokens 需为整数，且不小于 1（留空则不单独覆盖）",
} as const;

export const RISK_GATE_EXEMPT_PATH_ERROR = "免确认路径必须是绝对路径";

/** Split the exempt-path textarea into trimmed, non-empty path lines. */
export function parseExemptPathsText(text: string): string[] {
  return text
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0);
}

export function formatExemptPathsText(paths: readonly string[]): string {
  return paths
    .map((path) => path.trim())
    .filter((path) => path.length > 0)
    .join("\n");
}

function riskGateOf(config: AppConfig) {
  return config.risk_gate ?? DEFAULT_RISK_GATE;
}

function normalizedSnapshotExemptPaths(config: AppConfig): string[] {
  return riskGateOf(config)
    .exempt_paths.map((path) => path.trim())
    .filter((path) => path.length > 0);
}

export function draftFromConfig(config: AppConfig): ConfigDraft {
  const riskGate = riskGateOf(config);
  return {
    model: config.model,
    model_limits: normalizeModelLimits(config.model_limits),
    reasoning_effort: config.reasoning_effort,
    permission_mode: config.permission_mode,
    risk_gate_enabled: riskGate.enabled,
    risk_gate_level: riskGate.level,
    risk_gate_exempt_paths_text: formatExemptPathsText(riskGate.exempt_paths),
    max_turns: String(config.max_turns),
    subagent_max_turns: String(config.subagent_max_turns),
    max_tokens: String(config.max_tokens),
    auto_compact: config.auto_compact,
    microcompact: config.microcompact,
    auto_compact_threshold_tokens: String(config.auto_compact_threshold_tokens),
    memory_auto_extract: config.memory_auto_extract,
    memory_auto_consolidate: config.memory_auto_consolidate,
    bash_timeout_ms: String(config.bash_timeout_ms),
    browser_headless: config.browser_headless,
    browser_idle_timeout_ms: String(config.browser_idle_timeout_ms),
    browser_block_private: config.browser_block_private,
    llm_max_retries: String(config.llm_max_retries),
    llm_retry_base_ms: String(config.llm_retry_base_ms),
    llm_retry_max_ms: String(config.llm_retry_max_ms),
    llm_models_text: config.llm_fallback_models.join(", "),
    log_retention_days: String(config.log_retention_days),
    recon_base_url: config.recon_base_url,
  };
}

export function parseModelsText(text: string): string[] {
  return text
    .split(",")
    .map((item) => item.trim())
    .filter((item) => item.length > 0);
}

export function parseStrictInt(raw: string, min: number, max?: number): number | null {
  const trimmed = raw.trim();
  if (!/^\d+$/.test(trimmed)) return null;
  const value = Number(trimmed);
  if (!Number.isSafeInteger(value) || value < min) return null;
  if (typeof max === "number" && value > max) return null;
  return value;
}

/** Parse a numeric field under its backend-mirroring range (`NUMERIC_FIELD_LIMITS`). */
export function parseNumericField(key: NumericFieldKey, raw: string): number | null {
  const limits = NUMERIC_FIELD_LIMITS[key];
  return parseStrictInt(raw, limits.min, limits.max);
}

export interface ModelLimitInputs {
  /** Non-null only when both inputs are valid. */
  override: ModelLimitOverride | null;
  errors: Partial<Record<"context_window" | "max_output_tokens", string>>;
}

/**
 * Parse the model-limit override inputs: `context_window` is required (integer ≥ 1000);
 * `max_output_tokens` may be blank (persisted as `null`, meaning "no max-output override").
 */
export function parseModelLimitInputs(contextWindowRaw: string, maxOutputRaw: string): ModelLimitInputs {
  const errors: Partial<Record<"context_window" | "max_output_tokens", string>> = {};
  const contextWindow = parseStrictInt(contextWindowRaw, MODEL_LIMIT_FIELD_LIMITS.context_window.min);
  if (contextWindow === null) errors.context_window = MODEL_LIMIT_ERRORS.context_window;
  let maxOutputTokens: number | null = null;
  if (maxOutputRaw.trim() !== "") {
    maxOutputTokens = parseStrictInt(maxOutputRaw, MODEL_LIMIT_FIELD_LIMITS.max_output_tokens.min);
    if (maxOutputTokens === null) errors.max_output_tokens = MODEL_LIMIT_ERRORS.max_output_tokens;
  }
  if (contextWindow === null || errors.max_output_tokens !== undefined) {
    return { override: null, errors };
  }
  return { override: { context_window: contextWindow, max_output_tokens: maxOutputTokens }, errors };
}

/** Mirrors the backend auto-compact threshold: window − min(max_output ?? 20000, 20000) − 13000 (min 1000). */
export function computeAutoCompactThreshold(contextWindow: number, maxOutputTokens?: number | null): number {
  const maxOutput = typeof maxOutputTokens === "number" && maxOutputTokens > 0 ? maxOutputTokens : 20000;
  return Math.max(1000, Math.floor(contextWindow) - Math.min(maxOutput, 20000) - 13000);
}

/** Return a copy of `limits` with `modelId`'s override set (empty model ids are ignored). */
export function setModelLimitOverride(
  limits: Record<string, ModelLimitOverride>,
  modelId: string,
  override: ModelLimitOverride,
): Record<string, ModelLimitOverride> {
  const key = modelId.trim();
  if (!key) return limits;
  return {
    ...limits,
    [key]: { context_window: override.context_window, max_output_tokens: override.max_output_tokens ?? null },
  };
}

/** Return a copy of `limits` with `modelId`'s override removed (no-op when absent). */
export function clearModelLimitOverride(
  limits: Record<string, ModelLimitOverride>,
  modelId: string,
): Record<string, ModelLimitOverride> {
  const key = modelId.trim();
  if (!key || !Object.hasOwn(limits, key)) return limits;
  const next = { ...limits };
  delete next[key];
  return next;
}

/** Order-independent equality for two `model_limits` override maps (after normalizing entries). */
export function modelLimitsEqual(
  a: Record<string, ModelLimitOverride> | undefined,
  b: Record<string, ModelLimitOverride> | undefined,
): boolean {
  const left = normalizeModelLimits(a);
  const right = normalizeModelLimits(b);
  const leftKeys = Object.keys(left);
  if (leftKeys.length !== Object.keys(right).length) return false;
  for (const key of leftKeys) {
    if (!Object.hasOwn(right, key)) return false;
    const l = left[key];
    const r = right[key];
    if (l.context_window !== r.context_window) return false;
    if ((l.max_output_tokens ?? null) !== (r.max_output_tokens ?? null)) return false;
  }
  return true;
}

const NUMERIC_FIELDS: readonly NumericFieldKey[] = [...POSITIVE_INT_FIELDS, ...NONNEG_INT_FIELDS];

/** Cross-field message shared by client-side validation and backend-400 mapping. */
export const RETRY_INTERVAL_CROSS_ERROR = "重试基础间隔需不大于重试最大间隔（llm_retry_base_ms ≤ llm_retry_max_ms）";

/**
 * Best-effort mapping of a backend `PUT /api/config` 400 error string back to the form field it
 * belongs to, so the message appears inline under the offending input (not only in the banner).
 * Handles both `validate_patch` messages (`<key> must be ...`) and `ConfigError::InvalidSetting`
 * messages (`invalid value for <key>: ... (expected ...)` / `invalid effective configuration: ...`).
 */
export function mapBackendConfigErrorToFields(message: string): Partial<Record<string, string>> {
  const trimmed = message.trim();
  if (!trimmed) return {};
  if (trimmed.includes("llm_retry_base_ms") && trimmed.includes("llm_retry_max_ms")) {
    return { llm_retry_base_ms: RETRY_INTERVAL_CROSS_ERROR };
  }
  if (trimmed.includes("model_limits") || trimmed.includes("context_window") || trimmed.includes("max_output_tokens")) {
    return { model_limits: `模型限额配置无效：${trimmed}` };
  }
  if (trimmed.includes("免确认路径") || trimmed.includes("exempt_paths")) {
    return {
      risk_gate_exempt_paths: trimmed.includes("绝对路径") ? RISK_GATE_EXEMPT_PATH_ERROR : trimmed,
    };
  }
  if (trimmed.includes("risk_gate") || /risk gate/i.test(trimmed)) {
    if (/level|严格程度/i.test(trimmed)) {
      return { risk_gate_level: `严格程度无效：${trimmed}` };
    }
    return { risk_gate: `危险操作拦截配置无效：${trimmed}` };
  }
  if (trimmed.includes("recon_base_url")) {
    return { recon_base_url: `Recon 服务地址：${trimmed.replace(/^recon_base_url\s+/, "")}` };
  }
  if (trimmed.includes("project_env_image")) {
    return { project_env_image: `镜像名称：${trimmed.replace(/^project_env_image\s+/, "")}` };
  }

  const knownKeys: string[] = [...Object.keys(NUMERIC_FIELD_LABELS), "model"];
  let bestKey: string | null = null;
  let bestIndex = Number.POSITIVE_INFINITY;
  for (const key of knownKeys) {
    const re = new RegExp(`(?:^|[\\s\`"'(=:])${key}(?=[\\s\`"'(=:,]|$)`);
    const match = re.exec(trimmed);
    if (match && match.index < bestIndex) {
      bestIndex = match.index;
      bestKey = key;
    }
  }
  if (!bestKey) return {};

  const label = bestKey === "model" ? "模型 ID" : NUMERIC_FIELD_LABELS[bestKey as NumericFieldKey];
  // Strip the raw `<key>` prefix repetition when the backend already starts with `<key> must be ...`.
  const withoutPrefix = trimmed.replace(new RegExp(`^${bestKey}\\s+`), "");
  return { [bestKey]: `${label}：${withoutPrefix}` };
}

function isNumericFieldDirty(key: NumericFieldKey, raw: string, base: number): boolean {
  const parsed = parseNumericField(key, raw);
  return parsed !== null ? parsed !== base : raw !== String(base);
}

export function isDraftDirty(draft: ConfigDraft, snapshot: AppConfig): boolean {
  if (draft.model.trim() !== snapshot.model) return true;
  if (!modelLimitsEqual(draft.model_limits, snapshot.model_limits)) return true;
  if (draft.reasoning_effort !== snapshot.reasoning_effort) return true;
  if (draft.permission_mode !== snapshot.permission_mode) return true;
  const riskGate = riskGateOf(snapshot);
  if (draft.risk_gate_enabled !== riskGate.enabled) return true;
  if (draft.risk_gate_level !== riskGate.level) return true;
  if (
    JSON.stringify(parseExemptPathsText(draft.risk_gate_exempt_paths_text)) !==
    JSON.stringify(normalizedSnapshotExemptPaths(snapshot))
  ) {
    return true;
  }
  for (const key of NUMERIC_FIELDS) {
    if (isNumericFieldDirty(key, draft[key], snapshot[key])) return true;
  }
  if (draft.auto_compact !== snapshot.auto_compact) return true;
  if (draft.microcompact !== snapshot.microcompact) return true;
  if (draft.memory_auto_extract !== snapshot.memory_auto_extract) return true;
  if (draft.memory_auto_consolidate !== snapshot.memory_auto_consolidate) return true;
  if (draft.browser_headless !== snapshot.browser_headless) return true;
  if (draft.browser_block_private !== snapshot.browser_block_private) return true;
  if (JSON.stringify(parseModelsText(draft.llm_models_text)) !== JSON.stringify(snapshot.llm_fallback_models)) {
    return true;
  }
  if (
    stripReconBaseUrlTrailingSlash(draft.recon_base_url) !== stripReconBaseUrlTrailingSlash(snapshot.recon_base_url)
  ) {
    return true;
  }
  return false;
}

/** Human range hint for one numeric field, e.g. "≥ 1000" / "0 – 20". */
export function numericRangeLabel(key: NumericFieldKey): string {
  const { min, max } = NUMERIC_FIELD_LIMITS[key];
  return typeof max === "number" ? `${min} – ${max}` : `≥ ${min}`;
}

function numericError(key: NumericFieldKey): string {
  const { min, max } = NUMERIC_FIELD_LIMITS[key];
  const range = typeof max === "number" ? `${min} 到 ${max}` : `不小于 ${min}`;
  return `${NUMERIC_FIELD_LABELS[key]}需为整数，且${range}`;
}

/** Client-side validation: non-empty model, integer ranges, and cross-field retry interval bounds. */
export function validateDraft(draft: ConfigDraft): Partial<Record<string, string>> {
  const errors: Partial<Record<string, string>> = {};
  const model = draft.model.trim();
  if (!model) errors.model = "模型 ID 不能为空";
  if (!RISK_GATE_LEVEL_OPTIONS.some((option) => option.value === draft.risk_gate_level)) {
    errors.risk_gate_level = "严格程度无效";
  }
  const exemptPaths = parseExemptPathsText(draft.risk_gate_exempt_paths_text);
  if (exemptPaths.some((path) => !path.startsWith("/"))) {
    errors.risk_gate_exempt_paths = RISK_GATE_EXEMPT_PATH_ERROR;
  }
  for (const key of POSITIVE_INT_FIELDS) {
    if (parseNumericField(key, draft[key]) === null) errors[key] = numericError(key);
  }
  for (const key of NONNEG_INT_FIELDS) {
    if (parseNumericField(key, draft[key]) === null) errors[key] = numericError(key);
  }
  // Mirrors backend `llm_retry_base_ms <= llm_retry_max_ms` (`src/config.rs` validate_effective).
  const retryBase = parseNumericField("llm_retry_base_ms", draft.llm_retry_base_ms);
  const retryMax = parseNumericField("llm_retry_max_ms", draft.llm_retry_max_ms);
  if (retryBase !== null && retryMax !== null && retryBase > retryMax) {
    errors.llm_retry_base_ms = RETRY_INTERVAL_CROSS_ERROR;
  }
  const reconBaseUrlError = validateReconBaseUrl(draft.recon_base_url);
  if (reconBaseUrlError) errors.recon_base_url = reconBaseUrlError;
  if (model && Object.hasOwn(draft.model_limits, model)) {
    const override = draft.model_limits[model];
    if (
      !Number.isSafeInteger(override.context_window) ||
      override.context_window < MODEL_LIMIT_FIELD_LIMITS.context_window.min
    ) {
      errors.context_window = MODEL_LIMIT_ERRORS.context_window;
    }
    const maxOutput = override.max_output_tokens ?? null;
    if (
      maxOutput !== null &&
      (!Number.isSafeInteger(maxOutput) || maxOutput < MODEL_LIMIT_FIELD_LIMITS.max_output_tokens.min)
    ) {
      errors.max_output_tokens = MODEL_LIMIT_ERRORS.max_output_tokens;
    }
  }
  // Validate overrides for models other than the current one too: they are not visible in the
  // form, but are sent with the save patch and would fail the backend PUT with a raw 400.
  const invalidLimitModels: string[] = [];
  for (const [modelId, override] of Object.entries(draft.model_limits)) {
    if (modelId === model) continue;
    const maxOutput = override.max_output_tokens ?? null;
    const invalidContext =
      !Number.isSafeInteger(override.context_window) ||
      override.context_window < MODEL_LIMIT_FIELD_LIMITS.context_window.min;
    const invalidMaxOutput =
      maxOutput !== null &&
      (!Number.isSafeInteger(maxOutput) || maxOutput < MODEL_LIMIT_FIELD_LIMITS.max_output_tokens.min);
    if (invalidContext || invalidMaxOutput) invalidLimitModels.push(modelId);
  }
  if (invalidLimitModels.length > 0) {
    const shown = invalidLimitModels.slice(0, 3).join("、");
    errors.model_limits = `以下模型的限额配置无效：${shown}${invalidLimitModels.length > 3 ? " 等" : ""}（context_window / max_output_tokens 需为有效正整数）`;
  }
  return errors;
}

/** Build a minimal patch containing only whitelisted fields changed relative to `snapshot`. */
export function buildConfigPatch(draft: ConfigDraft, snapshot: AppConfig): ConfigPatch {
  const patch: ConfigPatch = {};
  const model = draft.model.trim();
  if (model && model !== snapshot.model) patch.model = model;
  if (!modelLimitsEqual(draft.model_limits, snapshot.model_limits)) {
    // Replace semantics: send the whole pruned map so removed keys clear those overrides.
    patch.model_limits = normalizeModelLimits(draft.model_limits);
  }
  if (draft.reasoning_effort !== snapshot.reasoning_effort) patch.reasoning_effort = draft.reasoning_effort;
  if (draft.permission_mode !== snapshot.permission_mode) patch.permission_mode = draft.permission_mode;
  const riskGate = riskGateOf(snapshot);
  const exemptPaths = parseExemptPathsText(draft.risk_gate_exempt_paths_text);
  const riskGateChanged =
    draft.risk_gate_enabled !== riskGate.enabled ||
    draft.risk_gate_level !== riskGate.level ||
    JSON.stringify(exemptPaths) !== JSON.stringify(normalizedSnapshotExemptPaths(snapshot));
  if (riskGateChanged) {
    // The backend replaces the whole `risk_gate` block, so always send all three fields.
    patch.risk_gate = {
      enabled: draft.risk_gate_enabled,
      level: draft.risk_gate_level,
      exempt_paths: exemptPaths,
    };
  }

  for (const key of NUMERIC_FIELDS) {
    const value = parseNumericField(key, draft[key]);
    if (value !== null && value !== snapshot[key]) patch[key] = value;
  }

  if (draft.auto_compact !== snapshot.auto_compact) patch.auto_compact = draft.auto_compact;
  if (draft.microcompact !== snapshot.microcompact) patch.microcompact = draft.microcompact;
  if (draft.memory_auto_extract !== snapshot.memory_auto_extract) {
    patch.memory_auto_extract = draft.memory_auto_extract;
  }
  if (draft.memory_auto_consolidate !== snapshot.memory_auto_consolidate) {
    patch.memory_auto_consolidate = draft.memory_auto_consolidate;
  }
  if (draft.browser_headless !== snapshot.browser_headless) patch.browser_headless = draft.browser_headless;
  if (draft.browser_block_private !== snapshot.browser_block_private) {
    patch.browser_block_private = draft.browser_block_private;
  }

  const models = parseModelsText(draft.llm_models_text);
  if (JSON.stringify(models) !== JSON.stringify(snapshot.llm_fallback_models)) {
    patch.llm_fallback_models = models;
  }

  const reconBaseUrl = stripReconBaseUrlTrailingSlash(draft.recon_base_url);
  if (reconBaseUrl && reconBaseUrl !== stripReconBaseUrlTrailingSlash(snapshot.recon_base_url)) {
    patch.recon_base_url = reconBaseUrl;
  }

  return patch;
}
