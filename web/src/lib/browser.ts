// Browser tool helpers: status endpoint + screenshot URLs extracted from tool result text.

import { ApiError } from "./api";
import { type BrowserViewTab, normalizeBrowserPageInfo } from "./browser-view-nav";
import { isRecord } from "./utils";

export interface BrowserInstanceInfo {
  session_id: string | null;
  browser_session: string | null;
  key: string;
  url: string | null;
  title: string | null;
  cdp_url: string | null;
  running: boolean;
  control_mode?: string | null;
  idle_ms?: number | null;
  tabs?: BrowserViewTab[];
}

export interface BrowserStatus {
  available: boolean;
  running: boolean;
  url: string | null;
  title: string | null;
  cdp_url: string | null;
  error: string | null;
  instances: BrowserInstanceInfo[];
}

function nullableString(value: unknown): string | null {
  return typeof value === "string" && value ? value : null;
}

function normalizeBrowserInstance(raw: unknown): BrowserInstanceInfo | null {
  if (!isRecord(raw)) return null;
  const key = typeof raw.key === "string" && raw.key ? raw.key : (nullableString(raw.session_id) ?? "");
  if (!key) return null;
  return {
    session_id: nullableString(raw.session_id),
    browser_session: nullableString(raw.browser_session),
    key,
    url: nullableString(raw.url),
    title: nullableString(raw.title),
    cdp_url: nullableString(raw.cdp_url),
    running: Boolean(raw.running),
    control_mode: typeof raw.control_mode === "string" ? raw.control_mode : null,
    idle_ms: typeof raw.idle_ms === "number" && Number.isFinite(raw.idle_ms) ? raw.idle_ms : null,
    ...(Array.isArray(raw.tabs) ? { tabs: normalizeBrowserPageInfo({ tabs: raw.tabs })?.tabs ?? [] } : {}),
  };
}

/** GET /api/browser/status — never launches Chrome; returns `available: false` on old backends. */
export async function getBrowserStatus(
  signal?: AbortSignal,
  params?: { session?: string | null; browser_session?: string | null },
): Promise<BrowserStatus> {
  const search = new URLSearchParams();
  if (params?.session?.trim()) search.set("session", params.session.trim());
  if (params?.browser_session?.trim()) search.set("browser_session", params.browser_session.trim());
  const query = search.toString();

  let res: Response;
  try {
    res = await fetch(`/api/browser/status${query ? `?${query}` : ""}`, {
      headers: { Accept: "application/json" },
      cache: "no-store",
      signal,
    });
  } catch (error) {
    if (error instanceof Error && error.name === "AbortError") throw error;
    throw new ApiError(0, "无法连接后端服务");
  }
  if (!res.ok) throw new ApiError(res.status, `请求失败（HTTP ${res.status}）`);
  const data = (await res.json()) as Partial<BrowserStatus> & { instances?: unknown };
  const rawInstances = Array.isArray(data.instances) ? data.instances : [];
  const instances: BrowserInstanceInfo[] = [];
  for (const entry of rawInstances) {
    const normalized = normalizeBrowserInstance(entry);
    if (normalized) instances.push(normalized);
  }
  return {
    available: Boolean(data.available),
    running: Boolean(data.running),
    url: typeof data.url === "string" ? data.url : null,
    title: typeof data.title === "string" ? data.title : null,
    cdp_url: typeof data.cdp_url === "string" ? data.cdp_url : null,
    error: typeof data.error === "string" ? data.error : null,
    instances,
  };
}

/**
 * Normalize a same-origin relative image URL; returns null for external / dangerous URLs.
 * Protocol-relative (`//host/...`) and non-http schemes (`javascript:` etc.) are rejected.
 */
function normalizeToolImageUrl(raw: string): string | null {
  let url = raw.trim();
  if (!url) return null;
  // Strip surrounding quotes / backticks / markdown angle brackets.
  url = url.replace(/^[`"'<]+/, "").replace(/[`"'<>]+$/, "");
  if (!url || url.startsWith("//") || /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(url)) return null;
  if (url.startsWith("/")) return url;
  const stripped = url.replace(/^\.?\//, "");
  if (!stripped || stripped.startsWith(".") || stripped.startsWith("/")) return null;
  return `/${stripped}`;
}

const SCREENSHOT_URL_RE = /screenshot_url\s*:\s*<?([^\s"'<>\\)`\]]+)>?/gi;
const MARKDOWN_IMAGE_RE = /!\[[^\]]*\]\(\s*<?([^\s)<>]+)>?(?:\s+["'][^"']*["'])?\s*\)/g;

/**
 * Extract screenshot URLs from a tool result:
 *  - `screenshot_url: /api/tool-files/browser/<file>.png` lines
 *  - markdown images `![...](/api/tool-files/...)` (or other relative URLs)
 * Deduplicates while preserving appearance order.
 */
export function extractToolScreenshots(content: string | null | undefined): string[] {
  if (!content || typeof content !== "string") return [];
  const found: string[] = [];
  const seen = new Set<string>();
  const push = (raw: string) => {
    const url = normalizeToolImageUrl(raw);
    if (url && !seen.has(url)) {
      seen.add(url);
      found.push(url);
    }
  };

  for (const match of content.matchAll(SCREENSHOT_URL_RE)) {
    push(match[1]);
  }
  for (const match of content.matchAll(MARKDOWN_IMAGE_RE)) {
    push(match[1]);
  }
  return found;
}
