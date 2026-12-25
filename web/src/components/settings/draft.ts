// Pure draft <-> config conversions, dirty checks, validation and patch building for /settings.

import type { AppConfig, ConfigPatch } from "@/lib/config-api";

export interface ConfigDraft {
  model: string;
  reasoning_effort: string;
  permission_mode: string;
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
}

export const POSITIVE_INT_FIELDS = [
  "max_turns",
  "subagent_max_turns",
  "auto_compact_threshold_tokens",
  "bash_timeout_ms",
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
 * Per-field integer range mirroring `PUT /api/config` (`src/web/config_api.rs`), so the form
 * never offers a value the backend rejects with 400.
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
};

export function draftFromConfig(config: AppConfig): ConfigDraft {
  return {
    model: config.model,
    reasoning_effort: config.reasoning_effort,
    permission_mode: config.permission_mode,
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

const NUMERIC_FIELDS: readonly NumericFieldKey[] = [...POSITIVE_INT_FIELDS, ...NONNEG_INT_FIELDS];

function isNumericFieldDirty(key: NumericFieldKey, raw: string, base: number): boolean {
  const parsed = parseNumericField(key, raw);
  return parsed !== null ? parsed !== base : raw !== String(base);
}

export function isDraftDirty(draft: ConfigDraft, snapshot: AppConfig): boolean {
  if (draft.model.trim() !== snapshot.model) return true;
  if (draft.reasoning_effort !== snapshot.reasoning_effort) return true;
  if (draft.permission_mode !== snapshot.permission_mode) return true;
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

/** Client-side validation: non-empty model and integer ranges for every numeric input. */
export function validateDraft(draft: ConfigDraft): Partial<Record<string, string>> {
  const errors: Partial<Record<string, string>> = {};
  if (!draft.model.trim()) errors.model = "模型 ID 不能为空";
  for (const key of POSITIVE_INT_FIELDS) {
    if (parseNumericField(key, draft[key]) === null) errors[key] = numericError(key);
  }
  for (const key of NONNEG_INT_FIELDS) {
    if (parseNumericField(key, draft[key]) === null) errors[key] = numericError(key);
  }
  return errors;
}

/** Build a minimal patch containing only whitelisted fields changed relative to `snapshot`. */
export function buildConfigPatch(draft: ConfigDraft, snapshot: AppConfig): ConfigPatch {
  const patch: ConfigPatch = {};
  const model = draft.model.trim();
  if (model && model !== snapshot.model) patch.model = model;
  if (draft.reasoning_effort !== snapshot.reasoning_effort) patch.reasoning_effort = draft.reasoning_effort;
  if (draft.permission_mode !== snapshot.permission_mode) patch.permission_mode = draft.permission_mode;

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

  return patch;
}
