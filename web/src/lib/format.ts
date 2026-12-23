// Presentation formatting helpers: tool summaries, durations, relative times, token counts.

import { collapseWhitespace, isRecord, stringifyCompact } from "./utils";

function truncateChars(text: string, max: number): string {
  const chars = Array.from(text);
  return chars.length > max ? `${chars.slice(0, max).join("")}…` : text;
}

function browserIndex(input: Record<string, unknown>): string | null {
  const raw = input.index;
  if (typeof raw === "number" && Number.isFinite(raw)) return String(Math.trunc(raw));
  if (typeof raw === "string" && raw.trim() !== "" && Number.isFinite(Number(raw))) {
    return String(Math.trunc(Number(raw)));
  }
  return null;
}

/** Compact one-line summary for the `browser` tool's structured action input. */
function summarizeBrowserInput(input: Record<string, unknown>): string {
  const action = typeof input.action === "string" ? input.action.trim().toLowerCase() : "";
  const index = browserIndex(input);
  switch (action) {
    case "navigate": {
      const url = typeof input.url === "string" ? collapseWhitespace(input.url) : "";
      return url ? `navigate ${truncateChars(url, 96)}` : "navigate";
    }
    case "click":
      return index !== null ? `click [${index}]` : "click";
    case "type": {
      const text = typeof input.text === "string" ? collapseWhitespace(input.text) : "";
      const quoted = text ? ` "${truncateChars(text, 40)}"` : "";
      const target = index !== null ? ` [${index}]` : "";
      const submit = input.submit === true ? " + Enter" : "";
      return `type${target}${quoted}${submit}`;
    }
    case "scroll": {
      const direction = input.direction === "up" ? "up" : "down";
      const amount =
        typeof input.amount === "number" && Number.isFinite(input.amount) ? ` ${Math.round(input.amount)}` : "";
      return `scroll ${direction}${amount}`;
    }
    case "back":
      return "后退";
    case "forward":
      return "前进";
    case "get_state":
      return "获取页面状态";
    case "wait": {
      const seconds = typeof input.seconds === "number" && Number.isFinite(input.seconds) ? input.seconds : null;
      return seconds !== null ? `等待 ${seconds}s` : "等待";
    }
    case "tabs":
      return "标签页列表";
    case "switch_tab":
      return index !== null ? `切换标签页 [${index}]` : "切换标签页";
    case "screenshot":
      return input.full_page === true ? "截图（全页）" : "截图";
    default:
      return action;
  }
}

/**
 * One-line tool-call summary derived from the tool input:
 * bash → command, read/write/edit → file_path, glob/grep → pattern, agent → description,
 * skill → name, browser → action summary, anything else → compact JSON.
 */
export function summarizeInput(name: string, input: unknown): string {
  if (!isRecord(input)) return "";
  const tool = (name || "").toLowerCase();

  const pick = (...keys: string[]): string => {
    for (const key of keys) {
      const value = input[key];
      if (typeof value === "string" && value.trim() !== "") return collapseWhitespace(value);
    }
    return "";
  };

  let summary = "";
  if (tool === "bash") {
    summary = pick("command");
  } else if (tool === "read" || tool === "write" || tool === "edit") {
    summary = pick("file_path", "path");
  } else if (tool === "glob" || tool === "grep") {
    summary = pick("pattern");
  } else if (tool === "agent") {
    summary = pick("description");
  } else if (tool === "skill") {
    summary = pick("name");
  } else if (tool === "browser") {
    summary = summarizeBrowserInput(input);
  }

  if (summary) return summary;
  if (Object.keys(input).length === 0) return "";
  return stringifyCompact(input);
}

/** 12 → "12ms", 300 → "0.3s", 1500 → "1.5s", 65000 → "1m05s". */
export function formatDuration(ms: number): string {
  if (!Number.isFinite(ms) || ms < 0) return "";
  if (ms < 100) return `${Math.round(ms)}ms`;
  if (ms < 60_000) return `${(ms / 1000).toFixed(1)}s`;
  const totalSeconds = Math.round(ms / 1000);
  const minutes = Math.floor(totalSeconds / 60);
  const seconds = totalSeconds % 60;
  if (minutes < 60) return `${minutes}m${String(seconds).padStart(2, "0")}s`;
  const hours = Math.floor(minutes / 60);
  return `${hours}h${String(minutes % 60).padStart(2, "0")}m`;
}

/** Elapsed whole seconds for live timers: 0 → "0s", 83 → "1m23s", 3725 → "1h02m". */
export function formatElapsed(seconds: number): string {
  if (!Number.isFinite(seconds) || seconds < 0) return "0s";
  const total = Math.floor(seconds);
  if (total < 60) return `${total}s`;
  const minutes = Math.floor(total / 60);
  const secs = total % 60;
  if (minutes < 60) return `${minutes}m${String(secs).padStart(2, "0")}s`;
  const hours = Math.floor(minutes / 60);
  return `${hours}h${String(minutes % 60).padStart(2, "0")}m`;
}

/** Compact token count: 1234 → "1.2k", 12000 → "12k", 2_000_000 → "2M". */
export function formatTokens(n: number): string {
  if (!Number.isFinite(n) || n <= 0) return "0";
  const trim = (s: string) => s.replace(/\.0$/, "");
  if (n >= 1_000_000) return `${trim((n / 1_000_000).toFixed(1))}M`;
  if (n >= 1000) return `${trim((n / 1000).toFixed(1))}k`;
  return String(Math.round(n));
}

/**
 * Relative time for sidebar session rows: 刚刚 / N 分钟前 / N 小时前 / 昨天 / N 天前 / 月日 / 年月日.
 * Accepts unix seconds (tolerates milliseconds too).
 */
export function formatRelativeTime(timestamp: number, nowMs: number = Date.now()): string {
  if (!Number.isFinite(timestamp) || timestamp <= 0) return "";
  const ms = timestamp > 1e12 ? timestamp : timestamp * 1000;
  const diff = nowMs - ms;
  if (diff < 60_000) return "刚刚";
  const minutes = Math.floor(diff / 60_000);
  if (minutes < 60) return `${minutes} 分钟前`;

  const then = new Date(ms);
  const now = new Date(nowMs);
  const startOfToday = new Date(now.getFullYear(), now.getMonth(), now.getDate()).getTime();
  const startOfThen = new Date(then.getFullYear(), then.getMonth(), then.getDate()).getTime();
  const dayDiff = Math.round((startOfToday - startOfThen) / 86_400_000);

  if (dayDiff <= 0) return `${Math.floor(minutes / 60)} 小时前`;
  if (dayDiff === 1) return "昨天";
  if (dayDiff < 7) return `${dayDiff} 天前`;
  if (then.getFullYear() === now.getFullYear()) return `${then.getMonth() + 1}月${then.getDate()}日`;
  return `${then.getFullYear()}年${then.getMonth() + 1}月${then.getDate()}日`;
}

/** Absolute local date-time for tooltips: "2026-12-22 08:30:05". */
export function formatDateTime(timestamp: number): string {
  if (!Number.isFinite(timestamp) || timestamp <= 0) return "";
  const ms = timestamp > 1e12 ? timestamp : timestamp * 1000;
  const d = new Date(ms);
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

/** Last path segment of a model id: "anthropic/claude-sonnet-4-5" → "claude-sonnet-4-5". */
export function shortModelName(model?: string | null): string {
  if (!model) return "";
  const trimmed = model.trim().replace(/\/+$/, "");
  if (!trimmed) return "";
  const parts = trimmed.split("/");
  return parts[parts.length - 1] || trimmed;
}
