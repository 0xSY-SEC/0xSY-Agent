// Model catalog + reasoning-effort helpers shared by the API client, store, and chat UI.

export const REASONING_LEVELS = ["none", "low", "medium", "high", "xhigh", "max"] as const;

export type ReasoningLevel = (typeof REASONING_LEVELS)[number];

/** Levels assumed for models/backends that don't advertise their own. */
export const DEFAULT_REASONING_LEVELS: string[] = ["none", "low", "high", "max"];

export const REASONING_LABELS: Record<string, string> = {
  none: "无",
  low: "低",
  medium: "中",
  high: "高",
  xhigh: "超高",
  max: "最高",
};

export const REASONING_STORAGE_KEYS = {
  model: "oxsy-chat-model",
  effort: "oxsy-chat-effort",
} as const;

const VALID_REASONING_LEVELS = new Set<string>(REASONING_LEVELS);

export function isValidReasoningLevel(value: unknown): value is ReasoningLevel {
  return typeof value === "string" && VALID_REASONING_LEVELS.has(value);
}

/** Chinese display label for a reasoning level ("high" → "高", unknown values pass through). */
export function reasoningLabel(level?: string | null): string {
  if (!level) return REASONING_LABELS.none;
  return REASONING_LABELS[level] ?? level;
}

/** Filter/dedupe a backend `reasoning_levels` array, keeping order; fallback to defaults when empty. */
export function normalizeReasoningLevels(raw: unknown): string[] {
  if (!Array.isArray(raw)) return [...DEFAULT_REASONING_LEVELS];
  const seen = new Set<string>();
  const levels: string[] = [];
  for (const value of raw) {
    if (typeof value === "string" && VALID_REASONING_LEVELS.has(value) && !seen.has(value)) {
      seen.add(value);
      levels.push(value);
    }
  }
  return levels.length > 0 ? levels : [...DEFAULT_REASONING_LEVELS];
}

/** Ordering rank of a reasoning level; unknown values rank like "none". */
export function reasoningRank(level: string | null | undefined): number {
  if (!level) return 0;
  const index = (REASONING_LEVELS as readonly string[]).indexOf(level);
  return Math.max(index, 0);
}

/** Keep `current` when the model supports it, else pick the nearest supported level (ties → lower). */
export function clampReasoningLevel(current: string | null | undefined, levels: string[]): string {
  const available = levels.length > 0 ? levels : DEFAULT_REASONING_LEVELS;
  if (current && available.includes(current)) return current;
  const targetRank = reasoningRank(current ?? "none");
  let best = available[0];
  let bestDistance = Number.POSITIVE_INFINITY;
  for (const level of available) {
    const distance = Math.abs(reasoningRank(level) - targetRank);
    if (distance < bestDistance) {
      best = level;
      bestDistance = distance;
    }
  }
  return best;
}

/** Default effort: backend default when valid for the model, otherwise "none" (or its first level). */
export function defaultEffortFor(metaEffort: string | null | undefined, levels: string[]): string {
  const available = levels.length > 0 ? levels : DEFAULT_REASONING_LEVELS;
  if (metaEffort && available.includes(metaEffort)) return metaEffort;
  if (available.includes("none")) return "none";
  return available[0] ?? "none";
}

export function readStorage(key: string): string | null {
  try {
    if (typeof window === "undefined") return null;
    const value = window.localStorage.getItem(key);
    const trimmed = value?.trim();
    return trimmed ? trimmed : null;
  } catch {
    return null;
  }
}

export function writeStorage(key: string, value: string): void {
  try {
    if (typeof window !== "undefined") window.localStorage.setItem(key, value);
  } catch {
    // Storage unavailable (private mode / quota) — selection still lives in memory.
  }
}

/** Derive the source channel slug from a gateway model id: the first `/`-separated segment. */
export function deriveModelProvider(id: string): string {
  const trimmed = String(id ?? "").trim();
  const slash = trimmed.indexOf("/");
  if (slash === -1) return "";
  return trimmed.slice(0, slash).trim();
}

/** Friendly channel names keyed by lowercased provider slug (unknown slugs are humanized). */
export const PROVIDER_LABELS: Record<string, string> = {
  deepseek: "DeepSeek 官方",
  "minimax-cn": "MiniMax (China)",
  minimax: "MiniMax",
  "opencode-go": "OpenCode Go",
  "workbuddy-ai": "WorkBuddy AI",
  workbuddy: "WorkBuddy",
  "qoder-cn": "Qoder (China)",
  qwenwork: "QwenWork",
  devin: "Devin",
  grok: "Grok",
  "trae-cn": "Trae (China)",
  "agy-cli": "AGY CLI",
  raccoon: "Raccoon",
  group: "Group",
  "remote-magpie": "Remote Magpie",
  anthropic: "Anthropic",
  openai: "OpenAI",
  google: "Google",
  "z-ai": "Z.ai",
  moonshotai: "Moonshot AI",
  xai: "xAI",
  zhipu: "Zhipu",
};

/**
 * Human-readable label for a provider slug: mapped friendly names first, otherwise each
 * `-_.`/space-separated word gets its first letter upper-cased (`foo-bar_x` -> `Foo Bar X`).
 */
export function providerLabel(provider?: string | null): string {
  const slug = typeof provider === "string" ? provider.trim() : "";
  if (!slug) return "";
  const key = slug.toLowerCase();
  const mapped = PROVIDER_LABELS[key];
  if (mapped) return mapped;
  const words = slug
    .split(/[-_.\s]+/)
    .filter((part) => part.length > 0)
    .map((part) => part.charAt(0).toUpperCase() + part.slice(1));
  return words.join(" ");
}

/** Friendly source label for a model: explicit `provider` when present, else derived from its id. */
export function modelSourceLabel(model: { id: string; provider?: string | null }): string {
  const p = (model.provider ?? "").trim() || deriveModelProvider(model.id);
  return providerLabel(p);
}

/** `Display Name · Source Label` (falls back to the id's last segment; omits the source when unknown). */
export function formatModelWithSource(model: {
  id: string;
  display_name?: string | null;
  provider?: string | null;
}): string {
  const id = String(model.id ?? "").trim();
  const displayName = typeof model.display_name === "string" ? model.display_name.trim() : "";
  const segmentName = id.split("/").pop()?.trim() || id;
  const name = displayName || segmentName;
  const source = modelSourceLabel({ id, provider: model.provider });
  return source ? `${name} · ${source}` : name;
}
