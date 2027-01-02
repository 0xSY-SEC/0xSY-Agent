// AI usage monitoring API client, normalizers, query builders and presentation helpers.
// Talks to GET /api/usage/overview, /api/usage/records, /api/usage/filters and /api/usage/export.csv.

import { ApiError } from "./api";
import { isRecord } from "./utils";

// ---------------------------------------------------------------------------
// Types (snake_case mirrors the backend contract)
// ---------------------------------------------------------------------------

export interface UsageTotals {
  calls: number;
  input_tokens: number;
  output_tokens: number;
  cache_read_input_tokens: number;
  cache_creation_input_tokens: number;
  total_tokens: number;
  cache_hit_rate: number;
}

export interface UsageModelRow extends UsageTotals {
  model: string;
  provider: string;
  last_ts_ms: number;
}

export interface UsageProjectRow extends UsageTotals {
  project_id: string | null;
  project_name: string;
  /** Optional backend hint: false when the project was deleted (name falls back to snapshot). */
  project_exists?: boolean;
  last_ts_ms: number;
}

export interface UsageSessionRow extends UsageTotals {
  session_id: string | null;
  session_title: string;
  project_id: string | null;
  /** Optional backend hints (absent on older backends). */
  session_exists?: boolean;
  project_exists?: boolean;
  models: string[];
  last_ts_ms: number;
}

export interface UsageAgentRow extends UsageTotals {
  agent_id: string;
  agent_type: string;
  parent_agent_id: string | null;
  session_id: string | null;
  project_id: string | null;
  session_exists?: boolean;
  project_exists?: boolean;
  models: string[];
  last_ts_ms: number;
}

export interface UsageSourceRow extends UsageTotals {
  source: string;
}

export interface UsageDayRow {
  day: string;
  calls: number;
  input_tokens: number;
  output_tokens: number;
  cache_read_input_tokens: number;
  cache_creation_input_tokens: number;
  total_tokens: number;
}

export interface UsageOverview {
  totals: UsageTotals;
  by_model: UsageModelRow[];
  by_project: UsageProjectRow[];
  by_session: UsageSessionRow[];
  by_agent: UsageAgentRow[];
  by_source: UsageSourceRow[];
  by_day: UsageDayRow[];
  /** Total group counts before the backend's Top-100 cap (optional on older backends). */
  by_session_total?: number;
  by_agent_total?: number;
}

export interface UsageRecord {
  id: string;
  ts_ms: number;
  source: string;
  actor_id: string | null;
  project_id: string | null;
  project_name: string | null;
  session_id: string | null;
  session_title: string | null;
  run_id: string | null;
  agent_id: string | null;
  agent_type: string | null;
  parent_agent_id: string | null;
  task_id: string | null;
  turn: number | null;
  model: string;
  requested_model: string | null;
  provider: string | null;
  /** Optional backend hints: false when the linked session/project was deleted. */
  session_exists?: boolean;
  project_exists?: boolean;
  input_tokens: number;
  output_tokens: number;
  cache_read_input_tokens: number;
  cache_creation_input_tokens: number;
}

export interface UsageRecordsPage {
  items: UsageRecord[];
  total: number;
  offset: number;
  limit: number;
}

export interface UsageFilterProject {
  id: string;
  name: string;
}

/** Fallback token used when a pinned usage project filter no longer matches any project. */
export const USAGE_PROJECT_FILTER_ALL = "all";
const USAGE_PROJECT_FILTER_PREFIX = "project:";

/**
 * Normalize a usage page project filter token: a pinned `project:<id>` that is no longer in the
 * available project options falls back to «全部项目» so the dropdown and the request agree.
 */
export function normalizeUsageProjectToken(
  token: string,
  projectOptions: readonly Pick<UsageFilterProject, "id">[],
  allToken: string = USAGE_PROJECT_FILTER_ALL,
): string {
  if (!token.startsWith(USAGE_PROJECT_FILTER_PREFIX)) return token;
  const valid = projectOptions.some((project) => project.id && token === `${USAGE_PROJECT_FILTER_PREFIX}${project.id}`);
  return valid ? token : allToken;
}

export interface UsageFilterAgent {
  id: string;
  type: string;
}

export interface UsageFilters {
  projects: UsageFilterProject[];
  models: string[];
  sources: string[];
  agents: UsageFilterAgent[];
}

// ---------------------------------------------------------------------------
// Source labels & presentation helpers
// ---------------------------------------------------------------------------

export const USAGE_SOURCES: { value: string; label: string }[] = [
  { value: "chat.main", label: "主对话" },
  { value: "chat.subagent", label: "子 Agent" },
  { value: "memory.extract", label: "记忆提取" },
  { value: "memory.consolidate", label: "记忆整理" },
  { value: "title.auto", label: "自动标题" },
  { value: "context.compact", label: "上下文压缩" },
  { value: "other", label: "其它" },
];

const SOURCE_LABEL_MAP: Record<string, string> = Object.fromEntries(
  USAGE_SOURCES.map((entry) => [entry.value, entry.label]),
);

/** Chinese label for a usage source key (falls back to the raw key). */
export function usageSourceLabel(source: string | null | undefined): string {
  const key = (source ?? "").trim();
  if (!key) return "未知来源";
  return SOURCE_LABEL_MAP[key] ?? key;
}

/** Badge colour classes for a usage source key. */
export function usageSourceBadgeClass(source: string | null | undefined): string {
  switch ((source ?? "").trim()) {
    case "chat.main":
      return "border-blue-500/30 bg-blue-500/10 text-blue-700 dark:text-blue-300";
    case "chat.subagent":
      return "border-violet-500/30 bg-violet-500/10 text-violet-700 dark:text-violet-300";
    case "memory.extract":
      return "border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300";
    case "memory.consolidate":
      return "border-teal-500/30 bg-teal-500/10 text-teal-700 dark:text-teal-300";
    case "title.auto":
      return "border-amber-500/30 bg-amber-500/10 text-amber-700 dark:text-amber-300";
    case "context.compact":
      return "border-cyan-500/30 bg-cyan-500/10 text-cyan-700 dark:text-cyan-300";
    default:
      return "border-border bg-muted/50 text-muted-foreground";
  }
}

/** Bar/dot colour class for a usage source key. */
export function usageSourceBarClass(source: string | null | undefined): string {
  switch ((source ?? "").trim()) {
    case "chat.main":
      return "bg-blue-500";
    case "chat.subagent":
      return "bg-violet-500";
    case "memory.extract":
      return "bg-emerald-500";
    case "memory.consolidate":
      return "bg-teal-500";
    case "title.auto":
      return "bg-amber-500";
    case "context.compact":
      return "bg-cyan-500";
    default:
      return "bg-muted-foreground/50";
  }
}

/** Thousand-separated integer for exact tooltips / small counts. */
export function formatInteger(value: number): string {
  if (!Number.isFinite(value)) return "0";
  return Math.round(value).toLocaleString("en-US");
}

/** Ratio (0..1, or already 0..100) as a percentage with fixed decimals. */
export function formatPercent(ratio: number, digits = 1): string {
  const safe = Number.isFinite(ratio) ? ratio : 0;
  const pct = safe > 1 && safe <= 100 ? safe : safe * 100;
  return `${Math.max(0, pct).toFixed(digits)}%`;
}

/** Cache hit rate as a percentage (1 decimal place). */
export function formatCacheHitRate(rate: number): string {
  return formatPercent(rate, 1);
}

/** Share of a total as a percentage; tiny non-zero shares render as `<0.1%`. */
export function formatShare(value: number, total: number): string {
  if (!Number.isFinite(value) || !Number.isFinite(total) || total <= 0 || value <= 0) return "0.0%";
  const pct = (value / total) * 100;
  if (pct > 0 && pct < 0.1) return "<0.1%";
  return `${pct.toFixed(1)}%`;
}

/** Percentage (0..100) for share bars; clamps to 0..100. */
export function sharePercent(value: number, total: number): number {
  if (!Number.isFinite(value) || !Number.isFinite(total) || total <= 0 || value <= 0) return 0;
  return Math.min(100, (value / total) * 100);
}

/** Total tokens of one record: input + output + cache read + cache write. */
export function usageRecordTotalTokens(
  record: Pick<
    UsageRecord,
    "input_tokens" | "output_tokens" | "cache_read_input_tokens" | "cache_creation_input_tokens"
  >,
): number {
  return (
    record.input_tokens + record.output_tokens + record.cache_read_input_tokens + record.cache_creation_input_tokens
  );
}

/** Stable short code for ids (full value stays in the title attribute). */
export function shortUsageId(id: string | null | undefined, length = 8): string {
  const value = (id ?? "").trim();
  if (!value) return "";
  return value.length > length ? `${value.slice(0, length)}…` : value;
}

/** Chat deep link for a session (project param is omitted when the record has no project). */
export function usageChatHref(projectId: string | null | undefined, sessionId: string | null | undefined): string {
  const session = (sessionId ?? "").trim();
  const params = new URLSearchParams();
  if (projectId) params.set("project", projectId);
  if (session) params.set("session", session);
  const query = params.toString();
  return query ? `/chat/?${query}` : "/chat/";
}

function stripModelPrefix(value: string, prefix: string): string {
  const normalized = `${prefix.trim().replace(/\/+$/, "")}/`;
  if (normalized.length <= 1) return value;
  if (value.toLowerCase().startsWith(normalized.toLowerCase())) return value.slice(normalized.length);
  return value;
}

/**
 * Compare requested vs. effective model ids, ignoring the benign `openai/` (or matching provider)
 * routing prefix difference. Only genuinely different models count as a fallback.
 */
export function isFallbackModel(
  record: Pick<UsageRecord, "model" | "requested_model"> & { provider?: string | null },
): boolean {
  const requested = (record.requested_model ?? "").trim();
  const model = (record.model ?? "").trim();
  if (!requested || !model || requested === model) return false;
  const provider = (record.provider ?? "").trim();
  let a = stripModelPrefix(requested, "openai");
  let b = stripModelPrefix(model, "openai");
  if (provider) {
    a = stripModelPrefix(a, provider);
    b = stripModelPrefix(b, provider);
  }
  return a !== b;
}

// ---------------------------------------------------------------------------
// Query builder (time range + filters → API query params)
// ---------------------------------------------------------------------------

export type UsageRange = "today" | "7d" | "30d" | "all" | "custom";

export const USAGE_RANGE_OPTIONS: { value: UsageRange; label: string }[] = [
  { value: "today", label: "今日" },
  { value: "7d", label: "近 7 天" },
  { value: "30d", label: "近 30 天" },
  { value: "all", label: "全部" },
  { value: "custom", label: "自定义" },
];

export const USAGE_PAGE_SIZE = 50;
export const USAGE_MAX_PAGE_SIZE = 500;

/** UI filter state fed to the usage hook. */
export interface UsageQueryInput {
  range: UsageRange;
  /** `datetime-local` value for custom range start. */
  customFrom?: string;
  /** `datetime-local` value for custom range end. */
  customTo?: string;
  /** Concrete project id; null means all projects (or unassigned when `unassigned` is set). */
  projectId?: string | null;
  unassigned?: boolean;
  model?: string | null;
  source?: string | null;
  /** Exact session id / agent id keyword (resolved against known agent ids). */
  keyword?: string;
}

/** Resolved query params understood by the backend usage endpoints. */
export interface UsageApiQuery {
  from?: number;
  to?: number;
  project_id?: string;
  unassigned?: boolean;
  session_id?: string;
  agent_id?: string;
  agent_type?: string;
  model?: string;
  source?: string;
}

const MS_PER_DAY = 24 * 60 * 60 * 1000;
/** Fixed UTC+8 offset: aligns preset ranges with the backend's `by_day` buckets. */
export const USAGE_TZ_OFFSET_MS = 8 * 60 * 60 * 1000;

/** Start of the UTC+8 calendar day `daysBack` days before `nowMs` (epoch ms). */
function startOfUsageDay(nowMs: number, daysBack: number): number {
  const shifted = nowMs + USAGE_TZ_OFFSET_MS;
  const dayIndex = Math.floor(shifted / MS_PER_DAY) - daysBack;
  return dayIndex * MS_PER_DAY - USAGE_TZ_OFFSET_MS;
}

/**
 * Parse a `datetime-local` string as a local timestamp (ms), truncated to the start of the chosen
 * minute. Used for range starts (and comparison); range ends add 59,999 ms via
 * {@link customTimeToEndMs} so the whole final minute is included (backend `to` is inclusive).
 */
export function customTimeToMs(value?: string | null): number | undefined {
  const raw = (value ?? "").trim();
  if (!raw) return undefined;
  const parsed = new Date(raw).getTime();
  return Number.isFinite(parsed) ? parsed : undefined;
}

/** End of the chosen `datetime-local` minute (+59,999 ms) for an inclusive upper bound. */
export function customTimeToEndMs(value?: string | null): number | undefined {
  const start = customTimeToMs(value);
  return start === undefined ? undefined : start + 59_999;
}

/** Non-null error message when a custom range has start later than end (never silently swapped). */
export function customTimeRangeError(fromValue?: string | null, toValue?: string | null): string | null {
  const from = customTimeToMs(fromValue);
  const to = customTimeToMs(toValue);
  if (from === undefined || to === undefined) return null;
  return from > to ? "开始时间不能晚于结束时间" : null;
}

interface KeywordFilter {
  agent_id?: string;
  agent_type?: string;
  session_id?: string;
}

/**
 * Resolve the keyword box: exact known agent id → `agent_id`, known agent type → `agent_type`,
 * anything else → `session_id` (the backend only offers exact-match filters here).
 * While filter options are unknown (`agentsKnown === false`) the keyword is ignored rather than
 * guessed as a session id; it starts applying once `/api/usage/filters` succeeds.
 */
function resolveKeywordFilter(
  keywordRaw: string | null | undefined,
  agents: UsageFilterAgent[],
  agentsKnown = true,
): KeywordFilter {
  const keyword = (keywordRaw ?? "").trim();
  if (!keyword || !agentsKnown) return {};
  if (agents.some((agent) => agent.id === keyword)) return { agent_id: keyword };
  if (agents.some((agent) => agent.type && agent.type === keyword)) return { agent_type: keyword };
  return { session_id: keyword };
}

export interface ResolveUsageQueryOptions {
  /** False when `/api/usage/filters` has not loaded yet: keyword is withheld instead of guessed. */
  agentsKnown?: boolean;
}

/**
 * Resolve UI filter state into backend query params.
 * - 今日 / 近 7 天 / 近 30 天 use UTC+8 calendar-day boundaries (inclusive of today), matching
 *   the backend's UTC+8 `by_day` buckets.
 * - Custom ranges keep local wall-clock times; `to` is expanded to the end of its selected minute.
 * - Keyword: an exact match against a known agent id filters by `agent_id`, a known agent type by
 *   `agent_type`, otherwise `session_id` (only when filter options are known).
 */
export function resolveUsageQuery(
  input: UsageQueryInput,
  agents: UsageFilterAgent[] = [],
  nowMs: number = Date.now(),
  options?: ResolveUsageQueryOptions,
): UsageApiQuery {
  const query: UsageApiQuery = {};

  switch (input.range) {
    case "today":
      query.from = startOfUsageDay(nowMs, 0);
      break;
    case "7d":
      query.from = startOfUsageDay(nowMs, 6);
      break;
    case "30d":
      query.from = startOfUsageDay(nowMs, 29);
      break;
    case "custom": {
      const fromMs = customTimeToMs(input.customFrom);
      const toEndMs = customTimeToEndMs(input.customTo);
      if (fromMs !== undefined) query.from = fromMs;
      if (toEndMs !== undefined) query.to = toEndMs;
      break;
    }
    default:
      break;
  }

  if (input.unassigned) {
    query.unassigned = true;
  } else if (input.projectId) {
    query.project_id = input.projectId;
  }

  Object.assign(query, resolveKeywordFilter(input.keyword, agents, options?.agentsKnown ?? true));

  if (input.model) query.model = input.model;
  if (input.source) query.source = input.source;
  return query;
}

/**
 * Stable identity of the resolved filter set (excludes time-relative `from`/`to`, which would
 * change every render). Used to decide when to reload overview + records vs. only pagination.
 */
export function usageQuerySignature(
  input: UsageQueryInput,
  agents: UsageFilterAgent[] = [],
  agentsKnown = true,
): string {
  const keywordFilter = resolveKeywordFilter(input.keyword, agents, agentsKnown);
  let keywordKey = "";
  if (keywordFilter.agent_id) keywordKey = `agent:${keywordFilter.agent_id}`;
  else if (keywordFilter.agent_type) keywordKey = `agent_type:${keywordFilter.agent_type}`;
  else if (keywordFilter.session_id) keywordKey = `session:${keywordFilter.session_id}`;
  return [
    input.range,
    input.range === "custom" ? (input.customFrom ?? "") : "",
    input.range === "custom" ? (input.customTo ?? "") : "",
    input.unassigned ? "unassigned" : (input.projectId ?? ""),
    input.model ?? "",
    input.source ?? "",
    keywordKey,
  ].join("|");
}

/** Serialize an API query (plus extra params like offset/limit) into URLSearchParams. */
export function buildUsageSearchParams(
  query: UsageApiQuery,
  extra?: Record<string, string | number | boolean | undefined>,
): URLSearchParams {
  const params = new URLSearchParams();
  if (query.from !== undefined) params.set("from", String(Math.floor(query.from)));
  if (query.to !== undefined) params.set("to", String(Math.floor(query.to)));
  if (query.project_id) params.set("project_id", query.project_id);
  if (query.unassigned) params.set("unassigned", "true");
  if (query.session_id) params.set("session_id", query.session_id);
  if (query.agent_id) params.set("agent_id", query.agent_id);
  if (query.agent_type) params.set("agent_type", query.agent_type);
  if (query.model) params.set("model", query.model);
  if (query.source) params.set("source", query.source);
  if (extra) {
    for (const [key, value] of Object.entries(extra)) {
      if (value === undefined || value === false || value === "") continue;
      params.set(key, String(value));
    }
  }
  return params;
}

/** Direct download URL for `GET /api/usage/export.csv` under the same filters. */
export function usageExportUrl(query: UsageApiQuery): string {
  const qs = buildUsageSearchParams(query).toString();
  return `/api/usage/export.csv${qs ? `?${qs}` : ""}`;
}

// ---------------------------------------------------------------------------
// Normalizers
// ---------------------------------------------------------------------------

function str(value: unknown): string {
  return typeof value === "string" ? value.trim() : "";
}

function nullableStr(value: unknown): string | null {
  const s = str(value);
  return s ? s : null;
}

function finiteNumber(value: unknown): number | undefined {
  if (typeof value === "number" && Number.isFinite(value)) return value;
  if (typeof value === "string" && value.trim() !== "") {
    const n = Number(value);
    if (Number.isFinite(n)) return n;
  }
  return undefined;
}

function count(value: unknown): number {
  const n = finiteNumber(value);
  return n !== undefined && n > 0 ? Math.round(n) : 0;
}

function timestampMs(value: unknown): number {
  const n = finiteNumber(value);
  return n !== undefined && n > 0 ? Math.round(n) : 0;
}

function stringList(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  const out: string[] = [];
  for (const entry of value) {
    const s = str(entry);
    if (s && !out.includes(s)) out.push(s);
  }
  return out;
}

function tokenFields(raw: Record<string, unknown>): UsageTotals {
  const calls = count(raw.calls);
  const input = count(raw.input_tokens);
  const output = count(raw.output_tokens);
  const cacheRead = count(raw.cache_read_input_tokens);
  const cacheCreation = count(raw.cache_creation_input_tokens);
  const summed = input + output + cacheRead + cacheCreation;
  const declaredTotal = count(raw.total_tokens);
  const total = declaredTotal > 0 ? declaredTotal : summed;

  const denominator = input + cacheRead + cacheCreation;
  const fallback = denominator > 0 ? cacheRead / denominator : 0;
  const rawRate = finiteNumber(raw.cache_hit_rate);
  let rate = fallback;
  if (rawRate !== undefined) {
    const scaled = rawRate > 1 && rawRate <= 100 ? rawRate / 100 : rawRate;
    rate = Math.min(1, Math.max(0, scaled));
  }

  return {
    calls,
    input_tokens: input,
    output_tokens: output,
    cache_read_input_tokens: cacheRead,
    cache_creation_input_tokens: cacheCreation,
    total_tokens: total,
    cache_hit_rate: rate,
  };
}

function recordList(value: unknown): Record<string, unknown>[] {
  return Array.isArray(value) ? value.filter(isRecord) : [];
}

function optionalBool(source: Record<string, unknown>, key: string): boolean | undefined {
  return typeof source[key] === "boolean" ? (source[key] as boolean) : undefined;
}

function optionalNonNegativeInt(source: Record<string, unknown>, key: string): number | undefined {
  const value = finiteNumber(source[key]);
  return value !== undefined && value >= 0 ? Math.round(value) : undefined;
}

function normalizeOverview(raw: unknown): UsageOverview {
  const data = isRecord(raw) ? raw : {};

  const byModel: UsageModelRow[] = recordList(data.by_model).map((entry) => ({
    model: str(entry.model) || "未知模型",
    provider: str(entry.provider),
    ...tokenFields(entry),
    last_ts_ms: timestampMs(entry.last_ts_ms),
  }));

  const byProject: UsageProjectRow[] = recordList(data.by_project).map((entry) => {
    const projectExists = optionalBool(entry, "project_exists");
    return {
      project_id: nullableStr(entry.project_id),
      project_name: str(entry.project_name),
      ...(projectExists !== undefined ? { project_exists: projectExists } : {}),
      ...tokenFields(entry),
      last_ts_ms: timestampMs(entry.last_ts_ms),
    };
  });

  const bySession: UsageSessionRow[] = recordList(data.by_session).map((entry) => {
    const sessionExists = optionalBool(entry, "session_exists");
    const projectExists = optionalBool(entry, "project_exists");
    return {
      session_id: nullableStr(entry.session_id),
      session_title: str(entry.session_title),
      project_id: nullableStr(entry.project_id),
      ...(sessionExists !== undefined ? { session_exists: sessionExists } : {}),
      ...(projectExists !== undefined ? { project_exists: projectExists } : {}),
      ...tokenFields(entry),
      models: stringList(entry.models),
      last_ts_ms: timestampMs(entry.last_ts_ms),
    };
  });

  const byAgent: UsageAgentRow[] = recordList(data.by_agent).map((entry) => {
    const sessionExists = optionalBool(entry, "session_exists");
    const projectExists = optionalBool(entry, "project_exists");
    return {
      agent_id: str(entry.agent_id) || "unknown",
      agent_type: str(entry.agent_type),
      parent_agent_id: nullableStr(entry.parent_agent_id),
      session_id: nullableStr(entry.session_id),
      project_id: nullableStr(entry.project_id),
      ...(sessionExists !== undefined ? { session_exists: sessionExists } : {}),
      ...(projectExists !== undefined ? { project_exists: projectExists } : {}),
      ...tokenFields(entry),
      models: stringList(entry.models),
      last_ts_ms: timestampMs(entry.last_ts_ms),
    };
  });

  const bySource: UsageSourceRow[] = recordList(data.by_source).map((entry) => ({
    source: str(entry.source) || "other",
    ...tokenFields(entry),
  }));

  const byDay: UsageDayRow[] = recordList(data.by_day)
    .map((entry) => {
      const input = count(entry.input_tokens);
      const output = count(entry.output_tokens);
      const cacheRead = count(entry.cache_read_input_tokens);
      const cacheCreation = count(entry.cache_creation_input_tokens);
      const summed = input + output + cacheRead + cacheCreation;
      const declaredTotal = count(entry.total_tokens);
      return {
        day: str(entry.day),
        calls: count(entry.calls),
        input_tokens: input,
        output_tokens: output,
        cache_read_input_tokens: cacheRead,
        cache_creation_input_tokens: cacheCreation,
        total_tokens: declaredTotal > 0 ? declaredTotal : summed,
      };
    })
    .filter((entry) => entry.day !== "")
    .sort((a, b) => a.day.localeCompare(b.day));

  const sessionTotal = optionalNonNegativeInt(data, "by_session_total");
  const agentTotal = optionalNonNegativeInt(data, "by_agent_total");

  return {
    totals: tokenFields(isRecord(data.totals) ? data.totals : {}),
    by_model: byModel,
    by_project: byProject,
    by_session: bySession,
    by_agent: byAgent,
    by_source: bySource,
    by_day: byDay,
    ...(sessionTotal !== undefined ? { by_session_total: sessionTotal } : {}),
    ...(agentTotal !== undefined ? { by_agent_total: agentTotal } : {}),
  };
}

function normalizeRecord(raw: unknown): UsageRecord | null {
  if (!isRecord(raw)) return null;
  const id = str(raw.id);
  if (!id) return null;
  const turnRaw = finiteNumber(raw.turn);
  const sessionExists = optionalBool(raw, "session_exists");
  const projectExists = optionalBool(raw, "project_exists");
  return {
    id,
    ts_ms: timestampMs(raw.ts_ms),
    source: str(raw.source) || "other",
    actor_id: nullableStr(raw.actor_id),
    project_id: nullableStr(raw.project_id),
    project_name: nullableStr(raw.project_name),
    session_id: nullableStr(raw.session_id),
    session_title: nullableStr(raw.session_title),
    run_id: nullableStr(raw.run_id),
    agent_id: nullableStr(raw.agent_id),
    agent_type: nullableStr(raw.agent_type),
    parent_agent_id: nullableStr(raw.parent_agent_id),
    task_id: nullableStr(raw.task_id),
    turn: turnRaw !== undefined ? Math.round(turnRaw) : null,
    model: str(raw.model) || str(raw.requested_model) || "未知模型",
    requested_model: nullableStr(raw.requested_model),
    provider: nullableStr(raw.provider),
    ...(sessionExists !== undefined ? { session_exists: sessionExists } : {}),
    ...(projectExists !== undefined ? { project_exists: projectExists } : {}),
    input_tokens: count(raw.input_tokens),
    output_tokens: count(raw.output_tokens),
    cache_read_input_tokens: count(raw.cache_read_input_tokens),
    cache_creation_input_tokens: count(raw.cache_creation_input_tokens),
  };
}

function normalizeRecordsPage(raw: unknown, fallbackOffset: number, fallbackLimit: number): UsageRecordsPage {
  const data = isRecord(raw) ? raw : {};
  const items: UsageRecord[] = [];
  for (const entry of Array.isArray(data.items) ? data.items : []) {
    const item = normalizeRecord(entry);
    if (item) items.push(item);
  }
  const totalValue = finiteNumber(data.total);
  const offsetValue = finiteNumber(data.offset);
  const limitValue = finiteNumber(data.limit);
  return {
    items,
    total: totalValue !== undefined && totalValue >= 0 ? Math.round(totalValue) : items.length,
    offset: offsetValue !== undefined && offsetValue >= 0 ? Math.round(offsetValue) : fallbackOffset,
    limit: limitValue !== undefined && limitValue > 0 ? Math.round(limitValue) : fallbackLimit,
  };
}

function normalizeFilters(raw: unknown): UsageFilters {
  const data = isRecord(raw) ? raw : {};
  const projects: UsageFilterProject[] = [];
  for (const entry of recordList(data.projects)) {
    const id = str(entry.id);
    const name = str(entry.name) || id;
    if (id && !projects.some((project) => project.id === id)) projects.push({ id, name });
  }
  const agents: UsageFilterAgent[] = [];
  for (const entry of recordList(data.agents)) {
    const id = str(entry.id);
    const type = str(entry.type);
    if (id && !agents.some((agent) => agent.id === id)) agents.push({ id, type });
  }
  return {
    projects,
    models: stringList(data.models),
    sources: stringList(data.sources),
    agents,
  };
}

// ---------------------------------------------------------------------------
// HTTP helpers
// ---------------------------------------------------------------------------

const BASE = "/api";

async function request(path: string, init?: RequestInit): Promise<Response> {
  try {
    return await fetch(`${BASE}${path}`, init);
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
        // Not JSON — fall through to the raw body snippet.
      }
      return text.slice(0, 300);
    }
  } catch {
    // Body already consumed or unreadable.
  }
  return `请求失败（HTTP ${res.status}）`;
}

async function readJson<T>(res: Response): Promise<T> {
  if (!res.ok) throw new ApiError(res.status, await readError(res));
  try {
    return (await res.json()) as T;
  } catch {
    throw new ApiError(res.status, "后端返回了无法解析的数据");
  }
}

export async function fetchUsageOverview(query: UsageApiQuery, signal?: AbortSignal): Promise<UsageOverview> {
  const qs = buildUsageSearchParams(query).toString();
  const res = await request(`/usage/overview${qs ? `?${qs}` : ""}`, {
    headers: { Accept: "application/json" },
    cache: "no-store",
    signal,
  });
  return normalizeOverview(await readJson<unknown>(res));
}

export async function fetchUsageRecords(
  query: UsageApiQuery,
  options?: { offset?: number; limit?: number },
  signal?: AbortSignal,
): Promise<UsageRecordsPage> {
  const offsetRaw = options?.offset;
  const limitRaw = options?.limit;
  const offset = offsetRaw !== undefined && Number.isFinite(offsetRaw) ? Math.max(0, Math.round(offsetRaw)) : 0;
  const requestedLimit = limitRaw !== undefined && Number.isFinite(limitRaw) ? Math.round(limitRaw) : USAGE_PAGE_SIZE;
  const limit = Math.min(USAGE_MAX_PAGE_SIZE, Math.max(1, requestedLimit));
  const qs = buildUsageSearchParams(query, { offset, limit }).toString();
  const res = await request(`/usage/records?${qs}`, {
    headers: { Accept: "application/json" },
    cache: "no-store",
    signal,
  });
  return normalizeRecordsPage(await readJson<unknown>(res), offset, limit);
}

export async function fetchUsageFilters(signal?: AbortSignal): Promise<UsageFilters> {
  const res = await request("/usage/filters", {
    headers: { Accept: "application/json" },
    cache: "no-store",
    signal,
  });
  return normalizeFilters(await readJson<unknown>(res));
}

function pad2(n: number): string {
  return String(n).padStart(2, "0");
}

/** Download the CSV export for the current filters as `usage-YYYYMMDD-HHmm.csv`. */
export async function downloadUsageCsv(query: UsageApiQuery, signal?: AbortSignal): Promise<void> {
  const qs = buildUsageSearchParams(query).toString();
  const res = await request(`/usage/export.csv${qs ? `?${qs}` : ""}`, {
    headers: { Accept: "text/csv" },
    cache: "no-store",
    signal,
  });
  if (!res.ok) throw new ApiError(res.status, await readError(res));
  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  const now = new Date();
  const stamp = `${now.getFullYear()}${pad2(now.getMonth() + 1)}${pad2(now.getDate())}-${pad2(now.getHours())}${pad2(now.getMinutes())}`;
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = `usage-${stamp}.csv`;
  anchor.style.display = "none";
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}
