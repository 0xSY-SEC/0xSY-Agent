// Lightweight client UI store for the sitemap workbench (no external state libraries).

import * as React from "react";
import { toast } from "sonner";
import { fetchSitemapDetail, SITEMAP_AI_PROMPT, type SitemapNode, type SitemapNodeDetail } from "./sitemap";
import { buildNodeReferenceMarkdown, sitemapRefFileName } from "./sitemap-layout";
import { copyText } from "./utils";

export interface SitemapFloatPos {
  x: number;
  y: number;
}

export interface SitemapFloatSize {
  w: number;
  h: number;
}

export interface SitemapUiState {
  floatingOpen: boolean;
  minimized: boolean;
  floatPos: SitemapFloatPos | null;
  floatSize: SitemapFloatSize;
  dockRequestNonce: number;
}

export interface AiTraceInfo {
  count: number;
  directCount: number;
  lastTurn: number | null;
  lastTool: string;
  updatedAt: number;
  agentLabel?: string | null;
}

export const SITEMAP_MIN_W = 560;
export const SITEMAP_MIN_H = 380;
/** Below this viewport width the floating workbench fills (almost) the whole screen. */
export const SITEMAP_COMPACT_BREAKPOINT = 640;

const STORAGE_KEY = "rm_float_pos_v1";
const PINNED_STORAGE_KEY = "rm_pinned_v1";
const DEFAULT_SIZE: SitemapFloatSize = { w: 980, h: 680 };

function clamp(n: number, min: number, max: number): number {
  if (max < min) return min;
  return Math.min(max, Math.max(min, n));
}

/** Minimum size never exceeds the viewport, so narrow phones get a near-fullscreen panel. */
function minFloatSize(): SitemapFloatSize {
  if (typeof window === "undefined") return { w: SITEMAP_MIN_W, h: SITEMAP_MIN_H };
  return {
    w: Math.min(SITEMAP_MIN_W, Math.max(280, window.innerWidth - 16)),
    h: Math.min(SITEMAP_MIN_H, Math.max(240, window.innerHeight - 16)),
  };
}

function clampSize(size: SitemapFloatSize): SitemapFloatSize {
  if (typeof window === "undefined") return { w: Math.round(size.w), h: Math.round(size.h) };
  const min = minFloatSize();
  const maxW = Math.max(min.w, window.innerWidth - 16);
  const maxH = Math.max(min.h, window.innerHeight - 16);
  return {
    w: Math.round(clamp(size.w, min.w, maxW)),
    h: Math.round(clamp(size.h, min.h, maxH)),
  };
}

function clampPos(pos: SitemapFloatPos, size: SitemapFloatSize): SitemapFloatPos {
  if (typeof window === "undefined") return pos;
  return {
    x: Math.round(clamp(pos.x, -size.w + 140, window.innerWidth - 120)),
    y: Math.round(clamp(pos.y, 0, Math.max(0, window.innerHeight - 48))),
  };
}

const INITIAL_SERVER_STATE: SitemapUiState = {
  floatingOpen: false,
  minimized: false,
  floatPos: null,
  floatSize: DEFAULT_SIZE,
  dockRequestNonce: 0,
};

function loadInitialState(): SitemapUiState {
  if (typeof window === "undefined") return INITIAL_SERVER_STATE;
  try {
    const raw = window.localStorage.getItem(STORAGE_KEY);
    if (!raw) return INITIAL_SERVER_STATE;
    const parsed: unknown = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object") return INITIAL_SERVER_STATE;
    const p = parsed as Record<string, unknown>;
    const sizeRaw = p.floatSize as Record<string, unknown> | undefined;
    const size =
      sizeRaw && typeof sizeRaw.w === "number" && typeof sizeRaw.h === "number"
        ? clampSize({ w: sizeRaw.w, h: sizeRaw.h })
        : clampSize(DEFAULT_SIZE);
    const posRaw = p.floatPos as Record<string, unknown> | undefined;
    const pos =
      posRaw &&
      typeof posRaw.x === "number" &&
      typeof posRaw.y === "number" &&
      Number.isFinite(posRaw.x) &&
      Number.isFinite(posRaw.y)
        ? clampPos({ x: posRaw.x, y: posRaw.y }, size)
        : null;
    return {
      floatingOpen: false,
      minimized: p.minimized === true,
      floatPos: pos,
      floatSize: size,
      dockRequestNonce: 0,
    };
  } catch {
    return INITIAL_SERVER_STATE;
  }
}

let state: SitemapUiState = loadInitialState();
const listeners = new Set<() => void>();
let persistTimer: ReturnType<typeof setTimeout> | null = null;

function persistNow(): void {
  if (typeof window === "undefined") return;
  try {
    window.localStorage.setItem(
      STORAGE_KEY,
      JSON.stringify({ minimized: state.minimized, floatPos: state.floatPos, floatSize: state.floatSize }),
    );
  } catch {
    // Ignore storage quota / private mode errors.
  }
}

function persistDebounced(): void {
  if (persistTimer !== null) clearTimeout(persistTimer);
  persistTimer = setTimeout(() => {
    persistTimer = null;
    persistNow();
  }, 180);
}

function setState(patch: Partial<SitemapUiState>, persist = false): void {
  state = { ...state, ...patch };
  if (persist) persistDebounced();
  for (const listener of listeners) listener();
}

function subscribe(listener: () => void): () => void {
  listeners.add(listener);
  return () => listeners.delete(listener);
}

function getSnapshot(): SitemapUiState {
  return state;
}

function getServerSnapshot(): SitemapUiState {
  return INITIAL_SERVER_STATE;
}

export function useSitemapUi(): SitemapUiState {
  return React.useSyncExternalStore(subscribe, getSnapshot, getServerSnapshot);
}

function openStatePatch(): Partial<SitemapUiState> {
  const size = clampSize(state.floatSize);
  const pos = state.floatPos ? clampVisiblePos(state.floatPos, size) : defaultSitemapFloatPos(size);
  return { floatingOpen: true, minimized: false, floatSize: size, floatPos: pos };
}

export const sitemapUiActions = {
  setFloatingOpen(open: boolean): void {
    if (open) setState(openStatePatch(), true);
    else setState({ floatingOpen: false });
  },
  toggleFloating(): void {
    if (state.floatingOpen) setState({ floatingOpen: false });
    else setState(openStatePatch(), true);
  },
  setMinimized(minimized: boolean): void {
    setState({ minimized }, true);
  },
  setFloatPos(pos: SitemapFloatPos): void {
    if (!Number.isFinite(pos.x) || !Number.isFinite(pos.y)) return;
    setState({ floatPos: clampPos(pos, state.floatSize) }, true);
  },
  setFloatSize(size: SitemapFloatSize): void {
    if (!Number.isFinite(size.w) || !Number.isFinite(size.h)) return;
    setState({ floatSize: clampSize(size) }, true);
  },
  ensureInViewport(): void {
    const size = clampSize(state.floatSize);
    let changed = size.w !== state.floatSize.w || size.h !== state.floatSize.h;
    let nextPos = state.floatPos;
    if (nextPos) {
      const pos = state.floatingOpen ? clampVisiblePos(nextPos, size) : clampPos(nextPos, size);
      if (pos.x !== nextPos.x || pos.y !== nextPos.y) {
        nextPos = pos;
        changed = true;
      }
    }
    if (changed) setState({ floatSize: size, floatPos: nextPos }, true);
  },
  requestDockToSidebar(): void {
    setState({ dockRequestNonce: state.dockRequestNonce + 1, floatingOpen: false, minimized: false });
  },
};

/** Clamp a floating window position so the whole panel stays on screen when it fits. */
function clampVisiblePos(pos: SitemapFloatPos, size: SitemapFloatSize): SitemapFloatPos {
  if (typeof window === "undefined") return pos;
  const maxX = Math.max(8, window.innerWidth - size.w - 8);
  const maxY = Math.max(8, window.innerHeight - size.h - 8);
  return {
    x: Math.round(clamp(pos.x, 8, maxX)),
    y: Math.round(clamp(pos.y, 8, maxY)),
  };
}

export function defaultSitemapFloatPos(size: SitemapFloatSize): SitemapFloatPos {
  if (typeof window === "undefined") return { x: 120, y: 80 };
  const maxX = Math.max(8, window.innerWidth - size.w - 16);
  const maxY = Math.max(8, window.innerHeight - size.h - 16);
  return {
    x: Math.round(clamp(window.innerWidth - size.w - 24, 8, maxX)),
    y: Math.round(clamp(60, 8, maxY)),
  };
}

export function loadSitemapPinned(): Record<string, SitemapFloatPos> {
  if (typeof window === "undefined") return {};
  try {
    const raw = window.localStorage.getItem(PINNED_STORAGE_KEY);
    if (!raw) return {};
    const parsed: unknown = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return {};
    const out: Record<string, SitemapFloatPos> = {};
    for (const [k, v] of Object.entries(parsed as Record<string, unknown>)) {
      if (v && typeof v === "object") {
        const p = v as Record<string, unknown>;
        if (typeof p.x === "number" && typeof p.y === "number" && Number.isFinite(p.x) && Number.isFinite(p.y)) {
          out[k] = { x: p.x, y: p.y };
        }
      }
    }
    return out;
  } catch {
    return {};
  }
}

export function saveSitemapPinned(pinned: Record<string, SitemapFloatPos>): void {
  if (typeof window === "undefined") return;
  try {
    if (Object.keys(pinned).length === 0) window.localStorage.removeItem(PINNED_STORAGE_KEY);
    else window.localStorage.setItem(PINNED_STORAGE_KEY, JSON.stringify(pinned));
  } catch {
    // Ignore localStorage write failures.
  }
}

// ---------------------------------------------------------------------------
// Chat handoff bridge (registered by chat-page so AI context lands in composer)
// ---------------------------------------------------------------------------

export type SitemapChatHandoff = (files: File[], draftPrompt: string) => void;

let chatHandoff: SitemapChatHandoff | null = null;

export function registerSitemapChatHandoff(fn: SitemapChatHandoff | null): void {
  chatHandoff = fn;
}

export function getSitemapChatHandoff(): SitemapChatHandoff | null {
  return chatHandoff;
}

/**
 * Build a Markdown attachment for one or more nodes and hand it to chat composer via handoff.
 * When handoff is unavailable (e.g. embedded outside chat page), copies Markdown to clipboard.
 */
export async function sendSitemapNodesToAi(
  nodes: SitemapNode[],
  presetDetail?: { nodeId: string; detail: SitemapNodeDetail } | null,
  signal?: AbortSignal,
): Promise<"handoff" | "clipboard"> {
  const usable = nodes.filter((n) => Boolean(n?.id));
  const list = usable.length > 0 ? usable.slice(0, 20) : [];
  if (list.length === 0) throw new Error("请先选择要发送的节点");

  const details = await Promise.all(
    list.slice(0, 12).map((node) => {
      if (presetDetail && presetDetail.nodeId === node.id) return Promise.resolve(presetDetail.detail);
      return fetchSitemapDetail(node.id, signal).catch(() => null);
    }),
  );
  const aligned: Array<SitemapNodeDetail | null> = list.map((_, i) => details[i] ?? null);
  const md = buildNodeReferenceMarkdown(list, aligned);
  const file = new File([md], sitemapRefFileName(list.length), { type: "text/markdown" });
  const handoff = chatHandoff;
  if (handoff) {
    handoff([file], SITEMAP_AI_PROMPT);
    return "handoff";
  }
  const ok = await copyText(md);
  if (!ok) throw new Error("聊天输入框未就绪，且复制剪贴板失败");
  toast.success("已复制分析上下文到剪贴板");
  return "clipboard";
}
