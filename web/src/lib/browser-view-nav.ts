// Pure helpers for browser view URL normalization and page info parsing (zero dependencies).

export interface BrowserViewTab {
  targetId: string;
  url: string;
  title: string;
  active: boolean;
}

export interface BrowserPageInfo {
  running: boolean;
  url: string | null;
  title: string | null;
  tabs: BrowserViewTab[];
  activeTargetId: string | null;
  screencastTarget: string | null;
  canGoBack: boolean;
  canGoForward: boolean;
  warning?: string | null;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function asNullableString(value: unknown): string | null {
  return typeof value === "string" ? value : null;
}

function tabTargetId(item: Record<string, unknown>): string | null {
  for (const key of ["target_id", "id", "tab_id", "targetId"]) {
    const value = item[key];
    if (typeof value === "string" && value.trim().length > 0) return value;
  }
  return null;
}

export function normalizeNavigationUrl(raw: string): string | null {
  if (typeof raw !== "string") return null;
  const s = raw.trim();
  if (!s) return null;

  if (/^https?:\/\//i.test(s)) {
    try {
      const parsed = new URL(s);
      return parsed.hostname ? s : null;
    } catch {
      return null;
    }
  }

  const schemeMatch = /^([a-zA-Z][a-zA-Z0-9+.-]*):/.exec(s);
  if (schemeMatch) {
    const schemeName = (schemeMatch[1] ?? "").toLowerCase();
    // `localhost:8080/...` (and domain:port inputs) look like `scheme:` but are host:port.
    const isHostPort = schemeName === "localhost" || schemeName.includes(".");
    if (!isHostPort) {
      return s.toLowerCase() === "about:blank" ? "about:blank" : null;
    }
  }

  const host = s.split(/[/?#\s]/)[0] ?? "";
  const lowerHost = host.toLowerCase();
  if (
    lowerHost === "localhost" ||
    lowerHost.startsWith("localhost:") ||
    /^\d{1,3}(\.\d{1,3}){3}(:\d+)?$/.test(host) ||
    host.startsWith("[")
  ) {
    return `http://${s}`;
  }
  return `https://${s}`;
}

export function normalizeBrowserPageInfo(raw: unknown): BrowserPageInfo | null {
  if (!isRecord(raw)) return null;
  if (raw.type === "frame" || raw.type === "control") return null;
  if (!("url" in raw || "tabs" in raw || raw.type === "page")) return null;

  const tabs: BrowserViewTab[] = [];
  if (Array.isArray(raw.tabs)) {
    for (const item of raw.tabs) {
      if (!isRecord(item)) continue;
      const targetId = tabTargetId(item);
      if (!targetId) continue;
      tabs.push({
        targetId,
        url: typeof item.url === "string" ? item.url : "",
        title: typeof item.title === "string" ? item.title : "",
        active: Boolean(item.active),
      });
    }
  }

  return {
    running: raw.running !== false,
    url: asNullableString(raw.url),
    title: asNullableString(raw.title),
    tabs,
    activeTargetId: asNullableString(raw.active_target_id) ?? asNullableString(raw.activeTargetId),
    screencastTarget: asNullableString(raw.screencast_target) ?? asNullableString(raw.screencastTarget),
    canGoBack: (raw.can_go_back ?? raw.canGoBack) === true,
    canGoForward: (raw.can_go_forward ?? raw.canGoForward) === true,
    ...(typeof raw.warning === "string" ? { warning: raw.warning } : {}),
  };
}
