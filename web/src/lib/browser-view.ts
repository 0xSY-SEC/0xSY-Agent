// Browser takeover / screencast view API helpers (E4 human-in-the-loop control).

import { ApiError, parseSseMessage } from "./api";
import { type BrowserPageInfo, normalizeBrowserPageInfo } from "./browser-view-nav";
import { isAbortError, isRecord } from "./utils";

export { keyEventPayload, virtualKeyCodeFor } from "./browser-view-keys";
export type { BrowserPageInfo, BrowserViewTab } from "./browser-view-nav";
export { normalizeBrowserPageInfo, normalizeNavigationUrl } from "./browser-view-nav";

export type BrowserControlMode = "agent" | "human";

export interface TakeoverResult {
  ok: boolean;
  mode: string;
  control_mode: string;
}

export type BrowserMouseEventType = "mouseMoved" | "mousePressed" | "mouseReleased" | "mouseWheel";

export type BrowserInputEvent =
  | {
      kind: "mouse";
      type: BrowserMouseEventType;
      x: number;
      y: number;
      button?: "left" | "right" | "middle" | "none";
      clickCount?: number;
      deltaX?: number;
      deltaY?: number;
      modifiers?: number;
    }
  | {
      kind: "key";
      type: "keyDown" | "keyUp";
      key: string;
      code?: string;
      modifiers?: number;
      windowsVirtualKeyCode?: number;
      nativeVirtualKeyCode?: number;
      text?: string;
      isKeypad?: boolean;
    }
  | { kind: "text"; text: string };

export interface BrowserViewTarget {
  session_id?: string | null;
  project_id?: string | null;
  browser_session?: string | null;
}

export interface BrowserViewFrameMessage {
  type: "frame";
  data: string;
  width: number;
  height: number;
}

export interface BrowserViewControlMessage {
  type: "control";
  mode: "human" | "agent";
}

export interface BrowserViewPageMessage extends BrowserPageInfo {
  type: "page";
}

export type BrowserViewStreamMessage = BrowserViewFrameMessage | BrowserViewControlMessage | BrowserViewPageMessage;

/** CDP modifier bitmask: Alt=1, Ctrl=2, Meta=4, Shift=8. */
export function inputModifiers(e: { altKey: boolean; ctrlKey: boolean; metaKey: boolean; shiftKey: boolean }): number {
  return (e.altKey ? 1 : 0) | (e.ctrlKey ? 2 : 0) | (e.metaKey ? 4 : 0) | (e.shiftKey ? 8 : 0);
}

async function requestJson<T>(path: string, init: RequestInit): Promise<T> {
  let res: Response;
  try {
    res = await fetch(path, { cache: "no-store", ...init });
  } catch (error) {
    if (isAbortError(error)) throw error;
    throw new ApiError(0, "无法连接后端服务");
  }
  if (!res.ok) {
    let message = `请求失败（HTTP ${res.status}）`;
    try {
      const text = (await res.text()).trim();
      if (text) {
        try {
          const parsed: unknown = JSON.parse(text);
          if (isRecord(parsed) && typeof parsed.error === "string" && parsed.error.trim()) {
            message = parsed.error.trim();
          } else {
            message = text.slice(0, 200);
          }
        } catch {
          message = text.slice(0, 200);
        }
      }
    } catch {
      // Body read failed — keep HTTP status message.
    }
    throw new ApiError(res.status, message);
  }
  try {
    return (await res.json()) as T;
  } catch {
    throw new ApiError(res.status, "后端返回了无法解析的数据");
  }
}

/** POST /api/browser/takeover — switch control_mode between `"human"` and `"agent"`. */
export async function postBrowserTakeover(
  target: BrowserViewTarget & { mode: BrowserControlMode },
  signal?: AbortSignal,
): Promise<TakeoverResult> {
  const body: Record<string, unknown> = { mode: target.mode };
  if (target.session_id) body.session_id = target.session_id;
  if (target.project_id) body.project_id = target.project_id;
  if (target.browser_session) body.browser_session = target.browser_session;
  const data = await requestJson<Partial<TakeoverResult>>("/api/browser/takeover", {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json" },
    body: JSON.stringify(body),
    signal,
  });
  return {
    ok: data.ok !== false,
    mode: typeof data.mode === "string" ? data.mode : target.mode,
    control_mode: typeof data.control_mode === "string" ? data.control_mode : target.mode,
  };
}

/** POST /api/browser/view/input — forwards a mouse/key/text event. Throws ApiError(409) outside human mode. */
export async function postBrowserViewInput(
  target: BrowserViewTarget & { event: BrowserInputEvent },
  signal?: AbortSignal,
): Promise<{ ok: boolean }> {
  const body: Record<string, unknown> = { event: target.event };
  if (target.session_id) body.session_id = target.session_id;
  if (target.project_id) body.project_id = target.project_id;
  if (target.browser_session) body.browser_session = target.browser_session;
  const data = await requestJson<{ ok?: unknown }>("/api/browser/view/input", {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json" },
    body: JSON.stringify(body),
    signal,
  });
  return { ok: data.ok !== false };
}

export interface BrowserViewActionParams {
  session_id?: string | null;
  project_id?: string | null;
  browser_session?: string | null;
  action: "state" | "navigate" | "back" | "forward" | "reload" | "new_tab" | "activate_tab" | "close_tab";
  url?: string | null;
  tab_id?: string | null;
  ignore_cache?: boolean;
}

/** POST /api/browser/view/action — URL navigation, history, reload and tab operations. */
export async function postBrowserViewAction(
  params: BrowserViewActionParams,
  signal?: AbortSignal,
): Promise<BrowserPageInfo & { ok: boolean }> {
  const body: Record<string, unknown> = { action: params.action };
  if (params.session_id?.trim()) body.session_id = params.session_id.trim();
  if (params.project_id?.trim()) body.project_id = params.project_id.trim();
  if (params.browser_session?.trim()) body.browser_session = params.browser_session.trim();
  if (params.url !== null && params.url !== undefined) body.url = params.url;
  if (params.tab_id !== null && params.tab_id !== undefined) body.tab_id = params.tab_id;
  if (typeof params.ignore_cache === "boolean") body.ignore_cache = params.ignore_cache;

  const raw = await requestJson<unknown>("/api/browser/view/action", {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json" },
    body: JSON.stringify(body),
    signal,
  });
  const data = isRecord(raw) ? raw : {};
  const info = normalizeBrowserPageInfo(data) ?? {
    running: data.running !== false,
    url: null,
    title: null,
    tabs: [],
    activeTargetId: null,
    screencastTarget: null,
    canGoBack: false,
    canGoForward: false,
  };
  return { ok: data.ok !== false, ...info };
}

/** Parse one SSE `data:` payload from `/api/browser/view/stream`. */
export function parseBrowserViewStreamData(data: string): BrowserViewStreamMessage | null {
  const trimmed = data.trim();
  if (!trimmed) return null;
  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    return null;
  }
  if (!isRecord(parsed)) return null;
  if (parsed.type === "frame" && typeof parsed.data === "string" && parsed.data.length > 0) {
    const width =
      typeof parsed.width === "number" && Number.isFinite(parsed.width) && parsed.width > 0 ? parsed.width : 0;
    const height =
      typeof parsed.height === "number" && Number.isFinite(parsed.height) && parsed.height > 0 ? parsed.height : 0;
    return { type: "frame", data: parsed.data, width, height };
  }
  if (parsed.type === "control" && (parsed.mode === "human" || parsed.mode === "agent")) {
    return { type: "control", mode: parsed.mode };
  }
  if (parsed.type === "page") {
    const info = normalizeBrowserPageInfo(parsed);
    if (info) return { type: "page", ...info };
  }
  return null;
}

export interface BrowserViewStreamOptions {
  session_id?: string | null;
  browser_session?: string | null;
  signal?: AbortSignal;
  onMessage: (msg: BrowserViewStreamMessage) => void;
  onOpen?: () => void;
}

/**
 * Open `GET /api/browser/view/stream?...` via fetch + ReadableStream SSE parsing.
 * Resolves when the server closes the stream cleanly or `signal` aborts; rejects on HTTP/network errors.
 */
export async function openBrowserViewStream(options: BrowserViewStreamOptions): Promise<void> {
  const { signal, onMessage, onOpen } = options;
  const search = new URLSearchParams();
  if (options.session_id?.trim()) search.set("session_id", options.session_id.trim());
  if (options.browser_session?.trim()) search.set("browser_session", options.browser_session.trim());
  const query = search.toString();
  const url = `/api/browser/view/stream${query ? `?${query}` : ""}`;

  const res = await fetch(url, {
    method: "GET",
    headers: { Accept: "text/event-stream" },
    cache: "no-store",
    signal,
  });
  if (!res.ok) {
    let message = `请求失败（HTTP ${res.status}）`;
    try {
      const text = (await res.text()).trim();
      if (text) {
        try {
          const parsed: unknown = JSON.parse(text);
          if (isRecord(parsed) && typeof parsed.error === "string" && parsed.error.trim())
            message = parsed.error.trim();
          else message = text.slice(0, 200);
        } catch {
          message = text.slice(0, 200);
        }
      }
    } catch {
      // Keep default message.
    }
    throw new ApiError(res.status, message);
  }
  if (!res.body) throw new ApiError(0, "实时画面流不可用");

  onOpen?.();

  const reader = res.body.getReader();
  const decoder = new TextDecoder("utf-8");
  let buffer = "";

  const emitFrame = (frame: string) => {
    const sse = parseSseMessage(frame);
    if (!sse) return;
    const msg = parseBrowserViewStreamData(sse.data);
    if (msg) onMessage(msg);
  };

  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      if (value) buffer += decoder.decode(value, { stream: true });
      buffer = buffer.replace(/\r\n/g, "\n");
      let sep = buffer.indexOf("\n\n");
      while (sep !== -1) {
        emitFrame(buffer.slice(0, sep));
        buffer = buffer.slice(sep + 2);
        sep = buffer.indexOf("\n\n");
      }
    }
    buffer += decoder.decode();
    buffer = buffer.replace(/\r\n/g, "\n");
    if (buffer.trim()) emitFrame(buffer);
  } catch (error) {
    if (signal?.aborted || isAbortError(error)) return;
    throw error;
  } finally {
    try {
      await reader.cancel();
    } catch {
      // Already closed.
    }
    reader.releaseLock();
  }
}
