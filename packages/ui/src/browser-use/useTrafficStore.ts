import { create } from "zustand";
import type {
  BrowserTrafficEntry,
  BrowserViewTrafficBodyPayload,
  BrowserViewTrafficUpdatedPayload,
  IPlatformService,
} from "@zcode/shared";

/**
 * AI 浏览器流量面板的 renderer 侧状态。
 *
 * 数据来源是 platform.onBrowserViewTrafficUpdated 的权威批量增量（main 侧
 * browserTrafficStore 每 100ms 合并推送）；本 store 只做 last-write-wins 合并、
 * 客户端环形裁剪和选中/body 缓存，不自行抓取。清空走 main authority
 * （browserViewTrafficControl("clear")），收到空批次后同步清本地。
 */

const CLIENT_ENTRY_LIMIT = 3000;

interface BrowserTrafficState {
  entryMap: Record<string, BrowserTrafficEntry>;
  /** 插入序 id 列表；列表渲染时倒序（最新在前）。 */
  orderedIds: string[];
  totalRecorded: number;
  paused: boolean;
  /** 敏感头（Authorization/Cookie/Set-Cookie）默认脱敏，仅 UI 展示态。 */
  redactSensitive: boolean;
  /** 详情区布局：上下（stacked）或左右分栏（split，Burp 式左请求右响应）。 */
  detailLayout: "stacked" | "split";
  selectedId: string | null;
  bodies: Record<string, BrowserViewTrafficBodyPayload>;
  applyUpdate: (payload: BrowserViewTrafficUpdatedPayload) => void;
  select: (id: string | null) => void;
  setPaused: (paused: boolean) => void;
  setRedactSensitive: (redactSensitive: boolean) => void;
  setDetailLayout: (layout: "stacked" | "split") => void;
  clearLocal: () => void;
  setBody: (id: string, payload: BrowserViewTrafficBodyPayload) => void;
}

export const useTrafficStore = create<BrowserTrafficState>((set) => ({
  entryMap: {},
  orderedIds: [],
  totalRecorded: 0,
  paused: false,
  redactSensitive: true,
  detailLayout: "stacked",
  selectedId: null,
  bodies: {},
  applyUpdate: ({ entries, removedIds, totalRecorded }) => {
    if (entries.length === 0 && (removedIds === undefined || removedIds.length === 0)) {
      // main 侧 clear 推送的空批次：本地同步归零。
      set((current) => {
        if (current.orderedIds.length === 0) return current;
        return { ...current, entryMap: {}, orderedIds: [], bodies: {}, selectedId: null };
      });
      return;
    }
    set((current) => {
      let entryMap = { ...current.entryMap };
      let orderedIds = [...current.orderedIds];
      let bodies = current.bodies;
      if (removedIds !== undefined && removedIds.length > 0) {
        // AI 按 scope 清空：面板同步移除对应条目（水位不回收，seq 不复用）。
        const removed = new Set(removedIds);
        orderedIds = orderedIds.filter((id) => !removed.has(id));
        for (const id of removedIds) {
          delete entryMap[id];
          if (bodies === current.bodies) bodies = { ...current.bodies };
          delete bodies[id];
        }
      }
      for (const entry of entries) {
        if (entryMap[entry.id] === undefined) {
          orderedIds.push(entry.id);
        }
        entryMap[entry.id] = entry;
      }
      if (orderedIds.length > CLIENT_ENTRY_LIMIT) {
        const evictedIds = new Set(orderedIds.splice(0, orderedIds.length - CLIENT_ENTRY_LIMIT));
        for (const id of evictedIds) {
          delete entryMap[id];
          if (bodies === current.bodies) bodies = { ...current.bodies };
          delete bodies[id];
        }
      }
      return { ...current, entryMap, orderedIds, bodies, totalRecorded };
    });
  },
  select: (id) => set({ selectedId: id }),
  setPaused: (paused) => set({ paused }),
  setRedactSensitive: (redactSensitive) => set({ redactSensitive }),
  setDetailLayout: (detailLayout) => set({ detailLayout }),
  clearLocal: () =>
    set({ entryMap: {}, orderedIds: [], bodies: {}, selectedId: null, totalRecorded: 0 }),
  setBody: (id, payload) =>
    set((current) => ({ ...current, bodies: { ...current.bodies, [id]: payload } })),
}));

/**
 * 全局订阅 main 权威流量事件（幂等，只挂一次）。
 *
 * 订阅必须挂在面板可见性之外：BrowserViewTrafficUpdated 是 main 的权威转发，
 * 流量 tab 关闭/未打开期间的事件不能丢——面板 mount 时才订阅会让关闭窗口丢整段流量
 * （同 useAppPanels 对 Browser View 订阅可见性的约束）。由 App 层调用一次。
 */
let trafficSubscriptionDisposer: (() => void) | null = null;

export function initBrowserTrafficSubscription(
  platform: Pick<IPlatformService, "onBrowserViewTrafficUpdated"> | null | undefined,
): void {
  if (trafficSubscriptionDisposer !== null || !platform?.onBrowserViewTrafficUpdated) return;
  trafficSubscriptionDisposer = platform.onBrowserViewTrafficUpdated((payload) => {
    useTrafficStore.getState().applyUpdate(payload);
  });
}
