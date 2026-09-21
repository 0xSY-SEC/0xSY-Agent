import { BrowserWindow, ipcMain } from "electron";
import {
  PlatformChannels,
  type BrowserTrafficEntry,
  type BrowserTrafficScope,
} from "@zcode/shared";
import type { BrowserTrafficRecorder } from "./browserTrafficRecorder.js";

/**
 * AI 浏览器流量的 main 侧唯一 owner：环形缓冲 + 批量推送 + 面板控制/body 拉取。
 *
 * 条目来自各 tab 的 browserTrafficRecorder（事件级快照，id last-write-wins）。
 * 推送按 100ms 窗口合并，目标为本进程全部 BrowserWindow —— 流量面板是全局观测面，
 * 不按 workspace 收窄；窗口销毁期间 send 抛错按可恢复处理。
 */

const RING_BUFFER_LIMIT = 2000;
const FLUSH_INTERVAL_MS = 100;

interface WindowLike {
  isDestroyed(): boolean;
  webContents: { isDestroyed(): boolean; send(channel: string, payload: unknown): void };
}

const recorders = new Map<string, BrowserTrafficRecorder>();
const entries = new Map<string, BrowserTrafficEntry>();
const order: string[] = [];
const pending = new Map<string, BrowserTrafficEntry>();
let totalRecorded = 0;
let paused = false;
// setTimeout 防抖句柄：数据到达后开一个 100ms 合并窗口，到点整批发出。
// 不能用 setInterval——回调里置 null 却不 clear 会造成 interval 永不清除，
// 随后 scheduleFlush 再建新 timer，泄漏的空转 interval 无限累积。
let flushTimer: ReturnType<typeof setTimeout> | null = null;
let log: ((message: string) => void) | undefined;

function scheduleFlush(): void {
  if (flushTimer !== null || paused) return;
  flushTimer = setTimeout(() => {
    flushTimer = null;
    flushPending();
  }, FLUSH_INTERVAL_MS);
  // main 侧定时器不参与事件循环保活语义，显式 unref 避免测试/无窗口场景悬挂退出。
  (flushTimer as unknown as { unref?: () => void }).unref?.();
}

function flushPending(): void {
  if (pending.size === 0) return;
  const batch = [...pending.values()];
  pending.clear();
  broadcast(PlatformChannels.BrowserViewTrafficUpdated, {
    entries: batch,
    totalRecorded,
  });
}

function broadcast(channel: string, payload: unknown): void {
  for (const win of BrowserWindow.getAllWindows() as unknown as WindowLike[]) {
    if (win.isDestroyed() || win.webContents.isDestroyed()) continue;
    try {
      win.webContents.send(channel, payload);
    } catch {
      // 窗口关闭竞态下 send 可能同步抛错；流量推送是尽力而为，不反抛进 recorder。
    }
  }
}

export function recordBrowserTrafficEntry(incoming: BrowserTrafficEntry): void {
  const existing = entries.get(incoming.id);
  // seq 是本 store 的唯一职责：新条目分配递增序号，后续事件快照沿用首见序号，
  // 保证面板/AI 在任意时刻引用同一条流量都拿到稳定编号（clear 归零后重新计数）。
  const entry = existing ? { ...incoming, seq: existing.seq } : { ...incoming, seq: totalRecorded + 1 };
  if (!existing) {
    order.push(entry.id);
    totalRecorded += 1;
    if (order.length > RING_BUFFER_LIMIT) {
      const evictedId = order.shift();
      if (evictedId !== undefined) entries.delete(evictedId);
    }
  }
  entries.set(entry.id, entry);
  // 暂停 = 停发不停录：条目照常进环形缓冲（供 body 反查），但不进推送队列；
  // resume 时以全量快照补发，避免 pending 在长暂停下无上限增长。
  if (paused) return;
  pending.set(entry.id, entry);
  scheduleFlush();
}

export function registerBrowserTrafficTab(tabId: string, recorder: BrowserTrafficRecorder): void {
  recorders.set(tabId, recorder);
}

export function unregisterBrowserTrafficTab(tabId: string): void {
  const recorder = recorders.get(tabId);
  recorders.delete(tabId);
  recorder?.dispose();
}

export function controlBrowserTraffic(
  action: "pause" | "resume" | "clear",
): void {
  if (action === "pause") {
    paused = true;
    if (flushTimer !== null) {
      clearTimeout(flushTimer);
      flushTimer = null;
    }
    return;
  }
  if (action === "resume") {
    paused = false;
    // 暂停期间累积的条目按当前环形缓冲全量快照补发（受 RING_BUFFER_LIMIT 约束，
    // 一次结构化克隆 ≤ 2000 条），renderer 侧 last-write-wins 合并后视图完整恢复。
    pending.clear();
    for (const [id, entry] of entries) {
      pending.set(id, entry);
    }
    scheduleFlush();
    return;
  }
  // clear：缓冲与水位全部归零，并推一个空批次让面板立即清空。
  entries.clear();
  order.length = 0;
  pending.clear();
  totalRecorded = 0;
  broadcast(PlatformChannels.BrowserViewTrafficUpdated, { entries: [], totalRecorded: 0 });
}

export async function getBrowserTrafficBody(id: string): Promise<{
  ok: boolean;
  reason?: "not-found" | "evicted" | "fetch-failed";
  requestBody?: string;
  responseBody?: string;
  responseBase64Encoded?: boolean;
  contentType?: string;
}> {
  const entry = entries.get(id);
  if (!entry) return { ok: false, reason: "not-found" as const };
  const recorder = recorders.get(entry.tabId);
  if (!recorder) return { ok: false, reason: "not-found" as const };
  return recorder.fetchBody(id);
}

export function setBrowserTrafficLogger(logger: (message: string) => void): void {
  log = logger;
}

/** trafficList 命令的摘要条目：剥掉 headers/body，单条体积可控，供 AI 批量扫描。 */
export interface BrowserTrafficSummaryEntry {
  id: string;
  seq: number;
  tabId: string;
  url: string;
  host: string;
  method: string;
  status?: number;
  resourceType?: string;
  requestBodySize?: number;
  responseBodySize?: number;
  totalMs?: number;
  isWebSocket?: boolean;
  finished: boolean;
  failure?: { errorText: string; canceled: boolean };
}

export interface BrowserTrafficSnapshot {
  total: number;
  entries: BrowserTrafficSummaryEntry[];
}

/** scope 三元组匹配（remoteSessionId 缺省归一为空串），与 browser-use 面板路由语义一致。 */
function trafficScopeMatches(
  entryScope: BrowserTrafficScope | undefined,
  filter: BrowserTrafficScope,
): boolean {
  if (!entryScope) return false;
  return (
    entryScope.workspaceKey === filter.workspaceKey &&
    (entryScope.remoteSessionId ?? "") === (filter.remoteSessionId ?? "") &&
    entryScope.sessionId === filter.sessionId
  );
}

/** AI trafficList 命令的读接口：倒序（最新在前）+ 服务器端过滤；带 scope 时仅返回该会话条目。 */
export function listBrowserTrafficSnapshot(options?: {
  limit?: number;
  since?: number;
  host?: string;
  httpMethod?: string;
  statusClass?: "2xx" | "3xx" | "4xx" | "5xx" | "error";
  scope?: BrowserTrafficScope;
}): BrowserTrafficSnapshot {
  const limit = Math.max(1, Math.min(options?.limit ?? 50, 200));
  const hostFilter = options?.host?.toLowerCase();
  const methodFilter = options?.httpMethod?.toUpperCase();
  const results: BrowserTrafficSummaryEntry[] = [];
  for (let index = order.length - 1; index >= 0 && results.length < limit; index -= 1) {
    const entry = entries.get(order[index] as string);
    if (!entry) continue;
    if (options?.scope !== undefined && !trafficScopeMatches(entry.scope, options.scope)) continue;
    if (options?.since !== undefined && entry.startAt < options.since) continue;
    if (hostFilter !== undefined && !entry.host.toLowerCase().includes(hostFilter)) continue;
    if (methodFilter !== undefined && entry.method.toUpperCase() !== methodFilter) continue;
    const statusClass = options?.statusClass;
    if (statusClass !== undefined) {
      if (statusClass === "error") {
        if (!entry.failure && (entry.status ?? 0) < 400) continue;
      } else {
        const band = Number(statusClass[0]);
        const status = entry.status ?? -1;
        if (status < band * 100 || status >= (band + 1) * 100) continue;
      }
    }
    results.push({
      id: entry.id,
      seq: entry.seq,
      tabId: entry.tabId,
      url: entry.url,
      host: entry.host,
      method: entry.method,
      ...(entry.status !== undefined ? { status: entry.status } : {}),
      ...(entry.resourceType !== undefined ? { resourceType: entry.resourceType } : {}),
      ...(entry.requestBodySize !== undefined
        ? { requestBodySize: entry.requestBodySize }
        : {}),
      ...(entry.responseBodySize !== undefined
        ? { responseBodySize: entry.responseBodySize }
        : {}),
      ...(entry.totalMs !== undefined ? { totalMs: entry.totalMs } : {}),
      ...(entry.isWebSocket !== undefined ? { isWebSocket: entry.isWebSocket } : {}),
      finished: entry.finished,
      ...(entry.failure !== undefined ? { failure: entry.failure } : {}),
    });
  }
  return { total: totalRecorded, entries: results };
}

/**
 * AI trafficClear 的按 scope 清空：只删该会话自己的条目（其他会话与 human tab 不动），
 * 并广播 removedIds 让面板同步移除；水位（totalRecorded）与已分配 seq 不回收。
 */
export function clearBrowserTrafficForScope(scope: BrowserTrafficScope): void {
  const removedIds: string[] = [];
  for (let index = order.length - 1; index >= 0; index -= 1) {
    const id = order[index] as string;
    const entry = entries.get(id);
    if (entry && trafficScopeMatches(entry.scope, scope)) {
      removedIds.push(id);
      entries.delete(id);
      order.splice(index, 1);
      pending.delete(id);
    }
  }
  if (removedIds.length === 0) return;
  broadcast(PlatformChannels.BrowserViewTrafficUpdated, {
    entries: [],
    removedIds,
    totalRecorded,
  });
}

/** AI trafficGet 命令的读接口：全量条目 + 按需 body（复用 recorder 的 CDP 反查）。 */
export async function getBrowserTrafficEntryDetail(id: string, includeBody: boolean): Promise<
  | {
      entry: BrowserTrafficEntry;
      body?: Awaited<ReturnType<typeof getBrowserTrafficBody>>;
    }
  | null
> {
  const entry = entries.get(id);
  if (!entry) return null;
  if (!includeBody) return { entry };
  const body = await getBrowserTrafficBody(id);
  return { entry, body };
}

/** AI trafficGet 的 scope 校验：条目必须属于调用方会话（human/他组会话条目一律 not-found）。 */
export function browserTrafficEntryMatchesScope(
  id: string,
  scope: BrowserTrafficScope,
): boolean {
  const entry = entries.get(id);
  return entry !== undefined && trafficScopeMatches(entry.scope, scope);
}

/** 注册流量面板的 Renderer → Main IPC；幂等，供 desktop main 启动时调用。 */
export function registerBrowserTrafficIpc(): void {
  ipcMain.handle(
    PlatformChannels.BrowserViewTrafficGetBody,
    (_event, id: unknown) => getBrowserTrafficBody(typeof id === "string" ? id : ""),
  );
  ipcMain.on(PlatformChannels.BrowserViewTrafficControl, (_event, action: unknown) => {
    if (action === "pause" || action === "resume" || action === "clear") {
      controlBrowserTraffic(action);
      log?.(`[browser-traffic] control ${action}`);
    }
  });
}
