import type { BrowserTrafficEntry } from "@zcode/shared";

/**
 * AI 受控浏览器（IAB guest）的 CDP Network 观测器。
 *
 * 每个受控 tab attach 成功后由 BrowserGuestManager 挂一个 recorder：
 * 同一个 webContents.debugger 会话上 Network.enable，然后从 "message" 事件里
 * 分流 Network.* 事件，归一化为 BrowserTrafficEntry 快照（每次更新发全量快照，
 * renderer 侧按 id last-write-wins 合并）。body 不随事件走，由 store 按 id 反查
 * 本 recorder 用 Network.getResponseBody / getRequestPostData 拉取。
 */

const SMALL_BODY_LIMIT = 8 * 1024;

interface GuestDebuggerLike {
  sendCommand(method: string, params?: unknown, sessionId?: string): Promise<unknown>;
  on(
    event: "message",
    listener: (event: unknown, method: string, params: unknown, sessionId?: string) => void,
  ): void;
  removeListener(
    event: "message",
    listener: (event: unknown, method: string, params: unknown, sessionId?: string) => void,
  ): void;
}

/** requestWillBeSent 只取 CDP 字段子集；undefined 字段不落入条目。 */
interface RequestWillBeSentParams {
  requestId: string;
  request?: {
    url?: string;
    method?: string;
    headers?: Record<string, string>;
    postData?: string;
    hasPostData?: boolean;
  };
  type?: string;
  timestamp?: number;
  redirectResponse?: { status?: number };
  wallTime?: number;
}

interface ResponseReceivedParams {
  requestId: string;
  response?: {
    url?: string;
    status?: number;
    statusText?: string;
    headers?: Record<string, string>;
    remoteIPAddress?: string;
    fromDiskCache?: boolean;
    fromServiceWorker?: boolean;
    encodedDataLength?: number;
  };
  type?: string;
  timestamp?: number;
  wallTime?: number;
}

interface LoadingFinishedParams {
  requestId: string;
  timestamp?: number;
  encodedDataLength?: number;
}

interface LoadingFailedParams {
  requestId: string;
  errorText?: string;
  canceled?: boolean;
  timestamp?: number;
}

interface WebSocketCreatedParams {
  requestId: string;
  url: string;
}

function parseUrlParts(url: string): { host: string; path: string } {
  try {
    const parsed = new URL(url);
    return { host: parsed.host, path: parsed.pathname + parsed.search };
  } catch {
    return { host: "", path: url };
  }
}

function truncatePreview(value: string): string | undefined {
  if (!value) return undefined;
  return value.length <= SMALL_BODY_LIMIT ? value : value.slice(0, SMALL_BODY_LIMIT);
}

interface TrackedRequest {
  sessionId: string;
  entry: BrowserTrafficEntry;
  /** requestWillBeSent.wallTime，用于 totalMs 计算（CDP timestamp 单位是秒）。 */
  startWallTime?: number;
}

export interface BrowserTrafficRecorder {
  /** store 按 TrafficEntry.id 反查；recorder 内部解析 requestId/sessionId。 */
  fetchBody(id: string): Promise<{
    ok: boolean;
    reason?: "not-found" | "evicted" | "fetch-failed";
    requestBody?: string;
    responseBody?: string;
    responseBase64Encoded?: boolean;
  }>;
  dispose(): void;
}

export function attachBrowserTrafficRecorder(options: {
  tabId: string;
  debugger: GuestDebuggerLike;
  /** 条目每次更新都回调（含首次创建与终态），由 store 决定批处理与推送。 */
  emit: (entry: BrowserTrafficEntry) => void;
  log?: (message: string) => void;
}): BrowserTrafficRecorder {
  const { tabId, debugger: guestDebugger, emit, log } = options;
  const tracked = new Map<string, TrackedRequest>();

  const onMessage = (
    _event: unknown,
    method: string,
    params: unknown,
    sessionId?: string,
  ): void => {
    const scope = sessionId ?? "";
    switch (method) {
      case "Network.requestWillBeSent": {
        const data = (params ?? {}) as RequestWillBeSentParams;
        if (!data.requestId || !data.request?.url) return;
        const url = data.request.url;
        const { host, path: urlPath } = parseUrlParts(url);
        const entry: BrowserTrafficEntry = {
          id: `${tabId}::${data.requestId}`,
          tabId,
          url,
          host,
          path: urlPath,
          method: data.request.method ?? "GET",
          resourceType: data.type,
          requestHeaders: data.request.headers ?? {},
          ...(data.request.postData !== undefined
            ? {
                requestBodyPreview: truncatePreview(data.request.postData),
                requestBodySize: data.request.postData.length,
              }
            : {}),
          ...(data.redirectResponse?.status !== undefined
            ? { redirectResponseStatus: data.redirectResponse.status }
            : {}),
          startAt: (data.wallTime ?? Date.now() / 1000) * 1000,
          finished: false,
        };
        const existing = tracked.get(`${scope}:${data.requestId}`);
        if (existing) {
          // 重定向链会复用 requestId：保留首跳 startAt，状态归零等待新响应。
          entry.startAt = existing.entry.startAt;
          entry.redirectResponseStatus =
            data.redirectResponse?.status ?? existing.entry.redirectResponseStatus;
        }
        tracked.set(`${scope}:${data.requestId}`, {
          sessionId: scope,
          entry,
          startWallTime: data.wallTime,
        });
        emit(entry);
        return;
      }
      case "Network.responseReceived": {
        const data = (params ?? {}) as ResponseReceivedParams;
        const current = tracked.get(`${scope}:${data.requestId}`);
        if (!current) return;
        const response = data.response ?? {};
        current.entry = {
          ...current.entry,
          ...(response.status !== undefined ? { status: response.status } : {}),
          ...(response.statusText !== undefined ? { statusText: response.statusText } : {}),
          ...(response.headers !== undefined ? { responseHeaders: response.headers } : {}),
          ...(response.remoteIPAddress !== undefined ? { remoteIP: response.remoteIPAddress } : {}),
          ...(response.fromDiskCache !== undefined ? { fromCache: response.fromDiskCache } : {}),
          ...(response.fromServiceWorker !== undefined
            ? { fromServiceWorker: response.fromServiceWorker }
            : {}),
          ...(data.type !== undefined ? { resourceType: data.type } : {}),
        };
        emit(current.entry);
        return;
      }
      case "Network.loadingFinished": {
        const data = (params ?? {}) as LoadingFinishedParams;
        const current = tracked.get(`${scope}:${data.requestId}`);
        if (!current) return;
        const totalMs =
          current.startWallTime !== undefined && data.timestamp !== undefined
            ? Math.max(0, Math.round((data.timestamp - current.startWallTime) * 1000))
            : undefined;
        current.entry = {
          ...current.entry,
          finished: true,
          ...(totalMs !== undefined ? { totalMs } : {}),
          ...(data.encodedDataLength !== undefined && data.encodedDataLength > 0
            ? { responseBodySize: data.encodedDataLength }
            : {}),
        };
        emit(current.entry);
        return;
      }
      case "Network.loadingFailed": {
        const data = (params ?? {}) as LoadingFailedParams;
        const current = tracked.get(`${scope}:${data.requestId}`);
        if (!current) return;
        current.entry = {
          ...current.entry,
          finished: true,
          failure: {
            errorText: data.errorText ?? "unknown",
            canceled: Boolean(data.canceled),
          },
        };
        emit(current.entry);
        return;
      }
      case "Network.webSocketCreated": {
        const data = (params ?? {}) as WebSocketCreatedParams;
        if (!data.requestId || !data.url) return;
        const { host, path: urlPath } = parseUrlParts(data.url);
        const entry: BrowserTrafficEntry = {
          id: `${tabId}::${data.requestId}`,
          tabId,
          url: data.url,
          host,
          path: urlPath,
          method: "GET",
          resourceType: "WebSocket",
          requestHeaders: {},
          isWebSocket: true,
          startAt: Date.now(),
          finished: true,
        };
        tracked.set(`${scope}:${data.requestId}`, { sessionId: scope, entry });
        emit(entry);
        return;
      }
      default:
        return;
    }
  };

  guestDebugger.on("message", onMessage);
  void guestDebugger
    .sendCommand("Network.enable", {
      maxResourceBufferSize: 10 * 1024 * 1024,
      maxTotalBufferSize: 20 * 1024 * 1024,
    })
    .catch((error: unknown) => {
      log?.(
        `[browser-traffic] Network.enable failed tabId=${tabId}: ${
          error instanceof Error ? error.message : String(error)
        }`,
      );
    });

  return {
    async fetchBody(id: string) {
      const suffix = id.startsWith(`${tabId}::`) ? id.slice(tabId.length + 2) : null;
      if (suffix === null) return { ok: false, reason: "not-found" as const };
      let matched: TrackedRequest | undefined;
      for (const item of tracked.values()) {
        if (item.entry.id === id) {
          matched = item;
          break;
        }
      }
      if (!matched) return { ok: false, reason: "not-found" as const };
      const sessionId = matched.sessionId || undefined;
      const result: {
        ok: boolean;
        reason?: "not-found" | "evicted" | "fetch-failed";
        requestBody?: string;
        responseBody?: string;
        responseBase64Encoded?: boolean;
      } = { ok: true };
      if (matched.entry.requestBodyPreview === undefined && matched.entry.method !== "GET") {
        try {
          const body = (await guestDebugger.sendCommand(
            "Network.getRequestPostData",
            { requestId: suffix },
            sessionId,
          )) as { postData?: string } | undefined;
          if (body?.postData !== undefined) result.requestBody = body.postData;
        } catch {
          // 请求体不可再取（截断/已逐出）不是致命失败，继续取响应体。
        }
      } else if (matched.entry.requestBodyPreview !== undefined) {
        result.requestBody = matched.entry.requestBodyPreview;
      }
      if (!matched.entry.isWebSocket) {
        try {
          const body = (await guestDebugger.sendCommand(
            "Network.getResponseBody",
            { requestId: suffix },
            sessionId,
          )) as { body?: string; base64Encoded?: boolean } | undefined;
          if (body?.body !== undefined) {
            result.responseBody = body.body;
            result.responseBase64Encoded = Boolean(body.base64Encoded);
          }
        } catch {
          result.reason = "evicted" as const;
        }
      }
      return result;
    },
    dispose() {
      guestDebugger.removeListener("message", onMessage);
      tracked.clear();
    },
  };
}
