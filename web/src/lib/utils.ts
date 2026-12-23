// Small framework-agnostic helpers shared across the web UI.

import { type ClassValue, clsx } from "clsx";
import { twMerge } from "tailwind-merge";

let idSeq = 0;

/** Monotonic local id for timeline items (not persisted; unique per browser session). */
export function nextId(prefix: string): string {
  idSeq += 1;
  return `${prefix}-${Date.now().toString(36)}-${idSeq.toString(36)}`;
}

export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/**
 * Merge two adjacent assistant text fragments. Direct concatenation when either side already
 * carries whitespace (streaming history blocks), otherwise a blank line between paragraphs.
 */
export function mergeText(a: string, b: string): string {
  if (!a) return b;
  if (!b) return a;
  if (/\s$/.test(a) || /^\s/.test(b)) return a + b;
  return `${a}\n\n${b}`;
}

export function collapseWhitespace(text: string): string {
  return text.replace(/\s+/g, " ").trim();
}

/** Compact single-line JSON (no pretty-printing); returns "" for empty/failed serialization. */
export function stringifyCompact(value: unknown): string {
  try {
    return JSON.stringify(value) ?? "";
  } catch {
    return "";
  }
}

/** Pretty multi-line JSON for <pre> blocks. */
export function prettyJson(value: unknown): string {
  try {
    return JSON.stringify(value, null, 2) ?? "";
  } catch {
    return String(value);
  }
}

const NETWORK_ERROR_RE = /failed to fetch|fetch failed|load failed|networkerror|network request failed/i;

/** Human-friendly error text, mapping browser network failures to a clear Chinese message. */
export function errorMessage(error: unknown): string {
  if (error instanceof Error) {
    const msg = error.message?.trim();
    if (!msg || NETWORK_ERROR_RE.test(msg)) return "无法连接后端服务";
    return msg;
  }
  if (typeof error === "string" && error.trim()) return error;
  return "未知错误";
}

export function isAbortError(error: unknown): boolean {
  return (
    (typeof DOMException !== "undefined" && error instanceof DOMException && error.name === "AbortError") ||
    (error instanceof Error && error.name === "AbortError")
  );
}

/** Copy text to the clipboard, falling back to execCommand in insecure contexts. */
export async function copyText(text: string): Promise<boolean> {
  try {
    if (typeof navigator !== "undefined" && navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    // Clipboard API unavailable or denied — try the legacy path below.
  }
  try {
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.setAttribute("readonly", "");
    ta.style.position = "fixed";
    ta.style.top = "0";
    ta.style.left = "0";
    ta.style.opacity = "0";
    ta.style.pointerEvents = "none";
    document.body.appendChild(ta);
    ta.focus();
    ta.select();
    const ok = document.execCommand("copy");
    ta.remove();
    return ok;
  } catch {
    return false;
  }
}

export function cn(...inputs: ClassValue[]): string {
  return twMerge(clsx(inputs));
}
