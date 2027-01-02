// Tolerant client-side contract for `js_analyze` blackboard intelligence (`intel:*` keys).
//
// `src/tools/js_analyze.rs` upserts four pretty-printed JSON documents into the session
// blackboard (read via `GET /api/sessions/{id}/blackboard`):
//   - intel:tech-stack  → TechStackReport { frontend/backend/waf/components: FingerprintHit[], truncated? }
//   - intel:secrets     → { items: SecretCandidate[], truncated }   (masked values only)
//   - intel:config      → { items: ConfigBlock[], truncated }
//   - intel:subdomains  → { domains: DomainIntel[], truncated }
//
// Everything here is pure (no React / DOM) so it can be reused by the sitemap panel and tests.

import { type BlackboardEntry, type BlackboardSnapshot, fetchSessionBlackboard } from "./blackboard";
import { isRecord } from "./utils";

export const JS_INTEL_TECH_KEY = "intel:tech-stack";
export const JS_INTEL_SECRETS_KEY = "intel:secrets";
export const JS_INTEL_CONFIG_KEY = "intel:config";
export const JS_INTEL_SUBDOMAINS_KEY = "intel:subdomains";
export const JS_INTEL_KEY_PREFIX = "intel:";

export const JS_INTEL_CORE_KEYS = [
  JS_INTEL_TECH_KEY,
  JS_INTEL_SECRETS_KEY,
  JS_INTEL_CONFIG_KEY,
  JS_INTEL_SUBDOMAINS_KEY,
] as const;

export const TECH_GROUPS = [
  { key: "frontend", label: "前端框架" },
  { key: "backend", label: "后端与中间件" },
  { key: "waf", label: "WAF" },
  { key: "components", label: "组件版本" },
] as const;

export type TechGroupKey = (typeof TECH_GROUPS)[number]["key"];

export interface FingerprintHit {
  name: string;
  version: string | null;
  confidence: string;
  evidence: string;
  version_source: string;
}

export interface TechStackReport {
  frontend: FingerprintHit[];
  backend: FingerprintHit[];
  waf: FingerprintHit[];
  components: FingerprintHit[];
  truncated: boolean;
}

export interface JsSecretCandidate {
  kind: string;
  key_name: string | null;
  masked_value: string;
  tier: string;
  script_url: string;
  line: number;
  snippet: string;
  traffic_id: number | null;
}

export interface JsSecretList {
  items: JsSecretCandidate[];
  truncated: boolean;
}

export interface JsConfigBlock {
  key: string;
  content: string;
  script_url: string;
}

export interface JsConfigList {
  items: JsConfigBlock[];
  truncated: boolean;
}

export interface JsDomainIntel {
  host: string;
  url: string | null;
  script_url: string;
  in_scope: boolean;
  source: string;
}

export interface JsDomainList {
  domains: JsDomainIntel[];
  truncated: boolean;
}

export interface JsIntelEntryMeta {
  key: string;
  title: string;
  author: string;
  updated_at_ms: number;
  kind: string;
}

export interface JsIntelSection<T> {
  data: T | null;
  meta: JsIntelEntryMeta | null;
  /** True when the entry exists but its content is not valid JSON / expected shape. */
  parseError: boolean;
}

export interface JsIntelSearchHints {
  provided: boolean;
  fofa: string[];
  hunter: string[];
}

export interface JsIntelBundle {
  sessionId: string;
  boardUpdatedAt: number;
  tech: JsIntelSection<TechStackReport>;
  secrets: JsIntelSection<JsSecretList>;
  configs: JsIntelSection<JsConfigList>;
  domains: JsIntelSection<JsDomainList>;
  /** Any other `intel:*` entry (e.g. externally authored FOFA/Hunter suggestions). */
  extras: Array<{ meta: JsIntelEntryMeta; value: unknown }>;
  /** True when the blackboard has at least one `intel:*` key. */
  hasAnyIntel: boolean;
}

export interface JsIntelSearchSuggestions {
  provided: boolean;
  fofa: string[];
  hunter: string[];
  stackSummary: string[];
  domains: string[];
}

// ---------------------------------------------------------------------------
// Small coercion helpers
// ---------------------------------------------------------------------------

function str(value: unknown, fallback = ""): string {
  return typeof value === "string" ? value : fallback;
}

function nullableStr(value: unknown): string | null {
  if (typeof value !== "string") return null;
  const t = value.trim();
  return t ? t : null;
}

function num(value: unknown, fallback = 0): number {
  const n = typeof value === "number" ? value : typeof value === "string" ? Number(value) : Number.NaN;
  return Number.isFinite(n) ? n : fallback;
}

function positiveInt(value: unknown): number | null {
  const n = num(value, Number.NaN);
  return Number.isSafeInteger(n) && n > 0 ? n : null;
}

export function parseBlackboardJson(content: string): unknown {
  if (!content?.trim()) return null;
  try {
    return JSON.parse(content) as unknown;
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------------------
// Section parsers (tolerant: partial / legacy payloads never throw)
// ---------------------------------------------------------------------------

function normalizeFingerprintHit(raw: unknown): FingerprintHit | null {
  if (!isRecord(raw)) return null;
  const name = str(raw.name).trim();
  if (!name) return null;
  return {
    name,
    version: nullableStr(raw.version),
    confidence: str(raw.confidence).trim(),
    evidence: str(raw.evidence).trim(),
    version_source: str(raw.version_source).trim(),
  };
}

function normalizeHits(raw: unknown): FingerprintHit[] {
  if (!Array.isArray(raw)) return [];
  const out: FingerprintHit[] = [];
  const seen = new Set<string>();
  for (const item of raw) {
    const hit = normalizeFingerprintHit(item);
    if (!hit) continue;
    const key = `${hit.name}\u0000${hit.version ?? ""}\u0000${hit.evidence}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(hit);
  }
  return out;
}

export function parseTechStackContent(content: string): TechStackReport | null {
  const parsed = parseBlackboardJson(content);
  if (!isRecord(parsed)) return null;
  return {
    frontend: normalizeHits(parsed.frontend),
    backend: normalizeHits(parsed.backend),
    waf: normalizeHits(parsed.waf),
    components: normalizeHits(parsed.components),
    truncated: parsed.truncated === true,
  };
}

function normalizeSecretItem(raw: unknown): JsSecretCandidate | null {
  if (!isRecord(raw)) return null;
  const masked = str(raw.masked_value).trim();
  if (!masked) return null;
  const tierRaw = str(raw.tier) || str(raw.severity);
  const tier = tierRaw.trim().toUpperCase() || "B";
  return {
    kind: str(raw.kind).trim() || str(raw.type).trim() || "unknown",
    key_name: nullableStr(raw.key_name),
    masked_value: masked,
    tier,
    script_url: str(raw.script_url).trim(),
    line: Math.max(0, Math.floor(num(raw.line))),
    snippet: str(raw.snippet).trim(),
    traffic_id: positiveInt(raw.traffic_id),
  };
}

export function parseSecretListContent(content: string): JsSecretList | null {
  const parsed = parseBlackboardJson(content);
  if (!isRecord(parsed)) return null;
  const items: JsSecretCandidate[] = [];
  if (Array.isArray(parsed.items)) {
    for (const raw of parsed.items) {
      const item = normalizeSecretItem(raw);
      if (item) items.push(item);
    }
  }
  return { items, truncated: parsed.truncated === true };
}

export function parseConfigListContent(content: string): JsConfigList | null {
  const parsed = parseBlackboardJson(content);
  if (!isRecord(parsed)) return null;
  const items: JsConfigBlock[] = [];
  if (Array.isArray(parsed.items)) {
    for (const raw of parsed.items) {
      if (!isRecord(raw)) continue;
      const blockContent = str(raw.content);
      const key = str(raw.key).trim();
      if (!key && !blockContent) continue;
      items.push({
        key: key || "config",
        content: blockContent,
        script_url: str(raw.script_url).trim(),
      });
    }
  }
  return { items, truncated: parsed.truncated === true };
}

function normalizeDomainIntel(raw: unknown): JsDomainIntel | null {
  if (!isRecord(raw)) return null;
  const host = str(raw.host).trim().toLowerCase();
  if (!host) return null;
  return {
    host,
    url: nullableStr(raw.url),
    script_url: str(raw.script_url).trim(),
    in_scope: raw.in_scope === true,
    source: str(raw.source).trim(),
  };
}

export function parseDomainListContent(content: string): JsDomainList | null {
  const parsed = parseBlackboardJson(content);
  if (!isRecord(parsed)) return null;
  const domains: JsDomainIntel[] = [];
  const seen = new Set<string>();
  if (Array.isArray(parsed.domains)) {
    for (const raw of parsed.domains) {
      const domain = normalizeDomainIntel(raw);
      if (!domain || seen.has(domain.host)) continue;
      seen.add(domain.host);
      domains.push(domain);
    }
  }
  return { domains, truncated: parsed.truncated === true };
}

// ---------------------------------------------------------------------------
// Bundle assembly
// ---------------------------------------------------------------------------

function entryMeta(entry: BlackboardEntry): JsIntelEntryMeta {
  return {
    key: entry.key,
    title: entry.title,
    author: entry.author,
    updated_at_ms: entry.updated_at_ms,
    kind: entry.kind,
  };
}

function parseSection<T>(entry: BlackboardEntry | undefined, parser: (content: string) => T | null): JsIntelSection<T> {
  if (!entry) return { data: null, meta: null, parseError: false };
  const data = parser(entry.content);
  return { data, meta: entryMeta(entry), parseError: data === null && entry.content.trim().length > 0 };
}

/** Convert a blackboard snapshot into the structured `intel:*` sections. */
export function buildJsIntelBundle(sessionId: string, snapshot: BlackboardSnapshot): JsIntelBundle {
  const byKey = new Map<string, BlackboardEntry>();
  const extras: Array<{ meta: JsIntelEntryMeta; value: unknown }> = [];
  let hasAnyIntel = false;
  for (const entry of snapshot.entries) {
    if (!entry.key.startsWith(JS_INTEL_KEY_PREFIX)) continue;
    hasAnyIntel = true;
    if (byKey.has(entry.key)) continue;
    byKey.set(entry.key, entry);
    if (!(JS_INTEL_CORE_KEYS as readonly string[]).includes(entry.key)) {
      extras.push({ meta: entryMeta(entry), value: parseBlackboardJson(entry.content) });
    }
  }
  return {
    sessionId,
    boardUpdatedAt: snapshot.updated_at_ms,
    tech: parseSection(byKey.get(JS_INTEL_TECH_KEY), parseTechStackContent),
    secrets: parseSection(byKey.get(JS_INTEL_SECRETS_KEY), parseSecretListContent),
    configs: parseSection(byKey.get(JS_INTEL_CONFIG_KEY), parseConfigListContent),
    domains: parseSection(byKey.get(JS_INTEL_SUBDOMAINS_KEY), parseDomainListContent),
    extras,
    hasAnyIntel,
  };
}

export async function fetchSessionJsIntel(
  sessionId: string,
  signal?: AbortSignal,
  projectId?: string | null,
): Promise<JsIntelBundle> {
  const snapshot = await fetchSessionBlackboard(sessionId, signal, projectId);
  return buildJsIntelBundle(sessionId, snapshot);
}

// ---------------------------------------------------------------------------
// Labels & formatting helpers
// ---------------------------------------------------------------------------

export const SECRET_KIND_LABELS: Record<string, string> = {
  aliyun_ak: "阿里云 AccessKey",
  aws_ak: "AWS AccessKey",
  tencent_ak: "腾讯云 AccessKey",
  jwt: "JWT Token",
  private_key: "私钥",
  webhook: "Webhook",
  password_field: "密码字段",
  weak_password_hint: "弱密码提示",
  key_assignment: "Key 赋值（自定义长正则）",
};

export function secretKindLabel(kind: string): string {
  const key = kind.trim();
  if (!key) return "未知类型";
  return SECRET_KIND_LABELS[key] ?? key;
}

export function confidenceLabel(confidence: string): string {
  switch (confidence.trim().toLowerCase()) {
    case "high":
      return "高";
    case "medium":
      return "中";
    case "low":
      return "低";
    default:
      return confidence.trim() || "未知";
  }
}

export function domainSourceLabel(source: string): string {
  switch (source.trim()) {
    case "multi_env":
      return "多环境配置";
    case "js_url":
      return "JS 引用";
    default:
      return source.trim() || "JS 提取";
  }
}

/** Last path segment of a script URL (tolerates query strings and inline anchors). */
export function scriptFileName(scriptUrl: string): string {
  const raw = scriptUrl.trim();
  if (!raw) return "内联脚本";
  const withoutQuery = raw.split(/[?#]/, 1)[0] ?? raw;
  if (/#inline-\d+$/.test(raw)) {
    const base = raw.replace(/#inline-\d+$/, "");
    const tail = base.slice(base.lastIndexOf("/") + 1);
    const anchor = raw.slice(raw.lastIndexOf("#"));
    return `${tail || base || "inline"}${anchor}`;
  }
  const tail = withoutQuery.slice(withoutQuery.lastIndexOf("/") + 1);
  return tail || withoutQuery || raw;
}

/** Pretty-print a config block when it is JSON; otherwise return the redacted source text. */
export function formatConfigContent(content: string): string {
  const trimmed = content.trim();
  if (!trimmed) return "";
  if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
    try {
      return JSON.stringify(JSON.parse(trimmed), null, 2);
    } catch {
      return content;
    }
  }
  return content;
}

// ---------------------------------------------------------------------------
// FOFA / Hunter query suggestions (text only — never calls external APIs)
// ---------------------------------------------------------------------------

function pushUnique(out: string[], seen: Set<string>, value: string, limit: number): void {
  if (out.length >= limit) return;
  const v = value.trim();
  if (!v) return;
  const key = v.toLowerCase();
  if (seen.has(key)) return;
  seen.add(key);
  out.push(v);
}

function collectStrings(raw: unknown, out: string[]): void {
  if (typeof raw === "string") {
    const v = raw.trim();
    if (v) out.push(v);
    return;
  }
  if (Array.isArray(raw)) {
    for (const item of raw) collectStrings(item, out);
  }
}

function hintListsFromExtras(extras: JsIntelBundle["extras"]): JsIntelSearchHints {
  const fofa: string[] = [];
  const hunter: string[] = [];
  for (const extra of extras) {
    const lowerKey = extra.meta.key.toLowerCase();
    const value = extra.value;
    if (isRecord(value)) {
      const queries = isRecord(value.queries) ? value.queries : null;
      collectStrings(value.fofa, fofa);
      collectStrings(value.fofa_queries, fofa);
      collectStrings(value.fofa_query, fofa);
      collectStrings(queries?.fofa, fofa);
      collectStrings(value.hunter, hunter);
      collectStrings(value.hunter_queries, hunter);
      collectStrings(value.hunter_query, hunter);
      collectStrings(queries?.hunter, hunter);
      if (lowerKey.includes("fofa") && !lowerKey.includes("hunter")) collectStrings(value.queries, fofa);
      if (lowerKey.includes("hunter")) collectStrings(value.queries, hunter);
    } else if (Array.isArray(value)) {
      if (lowerKey.includes("fofa")) collectStrings(value, fofa);
      else if (lowerKey.includes("hunter")) collectStrings(value, hunter);
    } else if (typeof value === "string") {
      if (lowerKey.includes("fofa") && !lowerKey.includes("hunter")) collectStrings(value, fofa);
      if (lowerKey.includes("hunter")) collectStrings(value, hunter);
    }
  }
  const dedupe = (items: string[]) => {
    const out: string[] = [];
    const seen = new Set<string>();
    for (const item of items) pushUnique(out, seen, item, 12);
    return out;
  };
  const fofaOut = dedupe(fofa);
  const hunterOut = dedupe(hunter);
  return { provided: fofaOut.length > 0 || hunterOut.length > 0, fofa: fofaOut, hunter: hunterOut };
}

const KNOWN_QUERY_RULES: Array<{ match: string; fofa?: string; hunter?: string }> = [
  {
    match: "Spring Boot",
    fofa: 'body="Whitelabel Error Page"',
    hunter: 'web.body="Whitelabel Error Page"',
  },
  {
    match: "Shiro",
    fofa: 'header="rememberMe=deleteMe"',
    hunter: 'header="rememberMe=deleteMe"',
  },
  {
    match: "Springfox/Swagger",
    fofa: 'body="swagger-resources"',
    hunter: 'web.body="swagger-resources"',
  },
];

/**
 * Build FOFA / Hunter search syntax hints from blackboard-provided `intel:*` extras (if any)
 * or, failing that, from the tech stack + extracted domains. Pure text, no network calls.
 */
export function buildSearchSuggestions(
  tech: TechStackReport | null,
  domains: JsDomainIntel[],
  extras: JsIntelBundle["extras"],
): JsIntelSearchSuggestions {
  const hints = hintListsFromExtras(extras);
  const fofa: string[] = [];
  const hunter: string[] = [];
  const fofaSeen = new Set<string>();
  const hunterSeen = new Set<string>();
  const LIMIT = 10;
  for (const q of hints.fofa) pushUnique(fofa, fofaSeen, q, LIMIT);
  for (const q of hints.hunter) pushUnique(hunter, hunterSeen, q, LIMIT);

  const stackSummary: string[] = [];
  const stackSeen = new Set<string>();
  const pushStack = (name: string) => {
    if (stackSummary.length >= 12) return;
    const key = name.toLowerCase();
    if (stackSeen.has(key)) return;
    stackSeen.add(key);
    stackSummary.push(name);
  };
  const allHits = tech ? [...tech.frontend, ...tech.backend, ...tech.waf, ...tech.components] : [];
  for (const hit of allHits) pushStack(hit.version ? `${hit.name} ${hit.version}` : hit.name);

  const scopeHosts = domains.filter((d) => d.in_scope).map((d) => d.host);
  const hostPool = scopeHosts.length > 0 ? scopeHosts : domains.map((d) => d.host);
  const pickedHosts: string[] = [];
  const hostSeen = new Set<string>();
  for (const host of hostPool) {
    if (pickedHosts.length >= 3) break;
    if (!host || hostSeen.has(host)) continue;
    hostSeen.add(host);
    pickedHosts.push(host);
  }
  if (!hints.provided) {
    for (const host of pickedHosts) {
      pushUnique(fofa, fofaSeen, `domain="${host}"`, LIMIT);
      pushUnique(hunter, hunterSeen, `domain="${host}"`, LIMIT);
    }
    const matchedNames = new Set<string>();
    for (const rule of KNOWN_QUERY_RULES) {
      const hit = allHits.find((h) => h.name === rule.match || h.name.includes(rule.match));
      if (!hit) continue;
      matchedNames.add(hit.name);
      if (rule.fofa) pushUnique(fofa, fofaSeen, rule.fofa, LIMIT);
      if (rule.hunter) pushUnique(hunter, hunterSeen, rule.hunter, LIMIT);
    }
    // Generic `body="..."` fingerprints for non-WAF hits without a dedicated rule.
    for (const hit of [...(tech?.frontend ?? []), ...(tech?.backend ?? []), ...(tech?.components ?? [])]) {
      if (matchedNames.has(hit.name)) continue;
      if (fofa.length >= LIMIT && hunter.length >= LIMIT) break;
      pushUnique(fofa, fofaSeen, `body="${hit.name}"`, LIMIT);
      pushUnique(hunter, hunterSeen, `web.body="${hit.name}"`, LIMIT);
    }
  }

  return {
    provided: hints.provided,
    fofa,
    hunter,
    stackSummary,
    domains: pickedHosts,
  };
}

// ---------------------------------------------------------------------------
// Convenience selectors used by the intel view
// ---------------------------------------------------------------------------

export function secretScriptLabel(scriptUrl: string): string {
  return scriptFileName(scriptUrl);
}

export function isTrafficLinkableSecret(item: JsSecretCandidate): item is JsSecretCandidate & { traffic_id: number } {
  return item.traffic_id !== null;
}

export function trafficEntryHref(trafficId: number): string {
  return `/traffic/?entry=${trafficId}`;
}
