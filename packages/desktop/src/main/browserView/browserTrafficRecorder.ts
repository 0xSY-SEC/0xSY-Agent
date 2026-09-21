import type { BrowserTrafficEntry, BrowserTrafficScope } from "@zcode/shared";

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
  /** Electron 实际派发 (event, method, params, sessionId)；用 rest 形参兼容较窄的声明类型。 */
  on(event: "message", listener: (...args: unknown[]) => void): void;
  removeListener(event: "message", listener: (...args: unknown[]) => void): void;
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

/** ExtraInfo 事件携带浏览器实际发送/接收的最终头（含 Cookie/Set-Cookie 全量与伪头）。 */
interface ExtraInfoParams {
  requestId: string;
  headers?: Record<string, string>;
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

/** 主事件前先到的 ExtraInfo 暂存；requestWillBeSent 创建条目时消费合并。 */
interface PendingExtraInfo {
  requestHeaders?: Record<string, string>;
  responseHeaders?: Record<string, string>;
}

/** ExtraInfo 是真实最终头，覆盖主事件同名头；伪头（:method 等）保留并置顶。 */
function mergeFinalHeaders(
  base: Record<string, string> | undefined,
  extra: Record<string, string> | undefined,
): Record<string, string> | undefined {
  if (!extra || Object.keys(extra).length === 0) return base;
  const pseudo: Record<string, string> = {};
  const normal: Record<string, string> = { ...base };
  for (const [name, value] of Object.entries(extra)) {
    if (name.startsWith(":")) {
      pseudo[name] = value;
    } else {
      normal[name] = value;
    }
  }
  const merged = { ...pseudo, ...normal };
  return Object.keys(merged).length === 0 ? undefined : merged;
}

export interface BrowserTrafficRecorder {
  /** store 按 TrafficEntry.id 反查；recorder 内部解析 requestId/sessionId。 */
  fetchBody(id: string): Promise<{
    ok: boolean;
    reason?: "not-found" | "evicted" | "fetch-failed";
    requestBody?: string;
    responseBody?: string;
    responseBase64Encoded?: boolean;
    contentType?: string;
  }>;
  dispose(): void;
}

export function attachBrowserTrafficRecorder(options: {
  tabId: string;
  debugger: GuestDebuggerLike;
  /** 产生该流量的受控 tab 的会话归属；每个条目继承此 scope，供 AI 查询隔离。 */
  scope?: BrowserTrafficScope;
  /** 条目每次更新都回调（含首次创建与终态），由 store 决定批处理与推送。 */
  emit: (entry: BrowserTrafficEntry) => void;
  log?: (message: string) => void;
}): BrowserTrafficRecorder {
  const { tabId, debugger: guestDebugger, scope, emit, log } = options;
  const tracked = new Map<string, TrackedRequest>();
  const pendingExtraInfo = new Map<string, PendingExtraInfo>();

  const onMessage = (...args: unknown[]): void => {
    const method = String(args[1] ?? "");
    const params = args[2];
    const sessionId = typeof args[3] === "string" ? args[3] : undefined;
    const scope = sessionId ?? "";
    switch (method) {
      case "Network.requestWillBeSent": {
        const data = (params ?? {}) as RequestWillBeSentParams;
        if (!data.requestId || !data.request?.url) return;
        const url = data.request.url;
        const { host, path: urlPath } = parseUrlParts(url);
        // ExtraInfo 可能先于主事件到达：创建条目时消费暂存的真实请求头。
        const pendingExtraKey = `${scope}:${data.requestId}`;
        const pendingExtra = pendingExtraInfo.get(pendingExtraKey);
        pendingExtraInfo.delete(pendingExtraKey);
        const entry: BrowserTrafficEntry = {
          id: `${tabId}::${data.requestId}`,
          // 占位序号：全局递增 seq 由 main browserTrafficStore 统一分配（首见时覆盖）。
          seq: 0,
          tabId,
          ...(scope ? { scope } : {}),
          url,
          host,
          path: urlPath,
          method: data.request.method ?? "GET",
          resourceType: data.type,
          requestHeaders: mergeFinalHeaders(
            data.request.headers ?? {},
            pendingExtra?.requestHeaders,
          ) ?? {},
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
      case "Network.requestWillBeSentExtraInfo":
      case "Network.responseReceivedExtraInfo": {
        const data = (params ?? {}) as ExtraInfoParams;
        if (!data.requestId) return;
        const key = `${scope}:${data.requestId}`;
        const current = tracked.get(key);
        if (!current) {
          // 先到的 ExtraInfo 暂存（重定向链/极端时序），requestWillBeSent 时消费。
          const cached = pendingExtraInfo.get(key) ?? {};
          if (method === "Network.requestWillBeSentExtraInfo") {
            cached.requestHeaders = mergeFinalHeaders(cached.requestHeaders, data.headers);
          } else {
            cached.responseHeaders = mergeFinalHeaders(cached.responseHeaders, data.headers);
          }
          pendingExtraInfo.set(key, cached);
          return;
        }
        if (method === "Network.requestWillBeSentExtraInfo") {
          current.entry = {
            ...current.entry,
            requestHeaders:
              mergeFinalHeaders(current.entry.requestHeaders, data.headers) ??
              current.entry.requestHeaders,
          };
        } else {
          current.entry = {
            ...current.entry,
            responseHeaders:
              mergeFinalHeaders(current.entry.responseHeaders, data.headers) ??
              current.entry.responseHeaders,
          };
        }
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
          seq: 0,
          tabId,
          ...(scope ? { scope } : {}),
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
        contentType?: string;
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
      const responseHeaders = matched.entry.responseHeaders;
      const contentType =
        responseHeaders?.["content-type"] ?? responseHeaders?.["Content-Type"];
      if (contentType !== undefined) {
        result.contentType = contentType;
      }
      return result;
    },
    dispose() {
      guestDebugger.removeListener("message", onMessage);
      tracked.clear();
      pendingExtraInfo.clear();
    },
  };
}
