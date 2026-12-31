// Browser tool helpers: status endpoint + screenshot URLs extracted from tool result text.

import { ApiError } from "./api";
import { type BrowserViewTab, normalizeBrowserPageInfo } from "./browser-view-nav";
import { isRecord } from "./utils";

export interface BrowserInstanceInfo {
  session_id: string | null;
  /** Owning project resolved by the browser pool (may be present without a session id). */
  project_id?: string | null;
  /** Traffic/pool instance key (`<session_id or "default">:<browser_session>`). */
  instance_key?: string | null;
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
  const sessionId = nullableString(raw.session_id);
  const browserSession = nullableString(raw.browser_session);
  const rawKey = nullableString(raw.key);
  const instanceKey = nullableString(raw.instance_key) ?? rawKey;
  const key = rawKey ?? instanceKey ?? sessionId ?? browserSession ?? "";
  if (!key) return null;
  return {
    session_id: sessionId,
    project_id: nullableString(raw.project_id),
    instance_key: instanceKey,
    browser_session: browserSession,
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

/**
 * Whether a browser pool instance belongs to `sessionId`. Matches the explicit session id, the
 * pool/traffic instance key (`<session_id>:<browser_session>` or bare session id), and — only for
 * project-scoped instances with no session binding — the session's project.
 */
export function browserInstanceMatchesSession(
  instance: BrowserInstanceInfo,
  sessionId: string | null | undefined,
  projectId?: string | null,
): boolean {
  const sid = sessionId?.trim();
  if (!sid) return false;
  if (instance.session_id === sid) return true;
  for (const value of [instance.instance_key, instance.key]) {
    if (!value) continue;
    if (value === sid || value.startsWith(`${sid}:`)) return true;
  }
  if (!instance.session_id && projectId && instance.project_id === projectId) return true;
  return false;
}

/**
 * Narrow a global `/api/browser/status` payload down to the instances owned by the active chat
 * session. Returns null when the current session has no browser instance.
 */
export function browserStatusForSession(
  status: BrowserStatus | null,
  sessionId: string | null | undefined,
  projectId?: string | null,
): BrowserStatus | null {
  if (!status || !sessionId) return null;
  const allInstances = Array.isArray(status.instances) ? status.instances : [];
  if (allInstances.length === 0) return null;
  const instances = allInstances.filter((instance) => browserInstanceMatchesSession(instance, sessionId, projectId));
  if (instances.length === 0) return null;
  const running = instances.find((instance) => instance.running) ?? null;
  return {
    ...status,
    running: Boolean(running),
    url: running?.url ?? null,
    title: running?.title ?? null,
    cdp_url: running?.cdp_url ?? null,
    instances,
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
function hasControlChar(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) return true;
  }
  return false;
}

function normalizeToolImageUrl(raw: string): string | null {
  let url = raw.trim();
  if (!url) return null;
  // Strip surrounding quotes / backticks / markdown angle brackets.
  url = url.replace(/^[`"'<]+/, "").replace(/[`"'<>]+$/, "");
  if (!url) return null;
  // Backslashes (and ASCII control chars, which WHATWG URL strips) can turn a relative path into
  // a cross-origin URL: `/\evil.com/x.png` resolves to `//evil.com/x.png`.
  if (url.includes("\\") || hasControlChar(url)) return null;
  if (url.startsWith("//") || /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(url)) return null;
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
