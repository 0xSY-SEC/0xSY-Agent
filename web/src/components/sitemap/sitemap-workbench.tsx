"use client";

import { GripVertical, Minus, Waypoints, X } from "lucide-react";
import * as React from "react";
import { createPortal } from "react-dom";
import { Button } from "@/components/ui/button";
import {
  defaultSitemapFloatPos,
  SITEMAP_COMPACT_BREAKPOINT,
  SITEMAP_MIN_H,
  SITEMAP_MIN_W,
  sitemapUiActions,
  useSitemapUi,
} from "@/lib/sitemap-store";
import { SitemapPanel } from "./sitemap-panel";

function clampNum(n: number, min: number, max: number): number {
  if (max < min) return min;
  return Math.min(max, Math.max(min, n));
}

const FOCUSABLE_SELECTOR = [
  "a[href]",
  "button:not([disabled])",
  "textarea:not([disabled])",
  "input:not([disabled])",
  "select:not([disabled])",
  '[tabindex]:not([tabindex="-1"])',
].join(",");

/** Viewport size (tracks resize) + compact flag (< 640px → near-fullscreen sheet-like window). */
function useViewport() {
  const [viewport, setViewport] = React.useState(() => ({
    w: typeof window === "undefined" ? 1280 : window.innerWidth,
    h: typeof window === "undefined" ? 800 : window.innerHeight,
  }));
  React.useEffect(() => {
    const onResize = () => setViewport({ w: window.innerWidth, h: window.innerHeight });
    onResize();
    window.addEventListener("resize", onResize);
    return () => window.removeEventListener("resize", onResize);
  }, []);
  return viewport;
}

export function SitemapWorkbench({ sessionId }: { sessionId: string | null }) {
  const { floatingOpen, minimized, floatPos, floatSize } = useSitemapUi();
  const cleanupDragRef = React.useRef<(() => void) | null>(null);
  const dialogRef = React.useRef<HTMLDivElement>(null);
  // Portal target only exists on the client (Next static export renders on the server first).
  const [portalReady, setPortalReady] = React.useState(false);
  const viewport = useViewport();
  const compact = viewport.w < SITEMAP_COMPACT_BREAKPOINT;

  const handleRequestDock = React.useCallback(() => {
    sitemapUiActions.requestDockToSidebar();
  }, []);

  React.useEffect(() => {
    setPortalReady(true);
  }, []);

  React.useEffect(() => {
    const onResize = () => sitemapUiActions.ensureInViewport();
    window.addEventListener("resize", onResize);
    return () => {
      window.removeEventListener("resize", onResize);
      cleanupDragRef.current?.();
      cleanupDragRef.current = null;
    };
  }, []);

  // Escape to close, simple Tab focus trap and focus restoration to the previously focused control.
  React.useEffect(() => {
    if (!floatingOpen || minimized) return;
    const previous = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    const dialog = dialogRef.current;
    dialog?.focus({ preventScroll: true });

    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        event.preventDefault();
        event.stopPropagation();
        sitemapUiActions.setFloatingOpen(false);
        return;
      }
      if (event.key !== "Tab") return;
      const container = dialogRef.current;
      if (!container) return;
      const focusables = Array.from(container.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR)).filter(
        (node) => node.offsetParent !== null || node === document.activeElement,
      );
      if (focusables.length === 0) {
        event.preventDefault();
        container.focus({ preventScroll: true });
        return;
      }
      const first = focusables[0];
      const last = focusables[focusables.length - 1];
      const active = document.activeElement;
      const inside = Boolean(active && container.contains(active));
      if (event.shiftKey) {
        if (!inside || active === first || active === container) {
          event.preventDefault();
          last.focus();
        }
      } else if (!inside || active === last) {
        event.preventDefault();
        first.focus();
      }
    };

    document.addEventListener("keydown", onKeyDown, true);
    return () => {
      document.removeEventListener("keydown", onKeyDown, true);
      if (previous && document.contains(previous)) previous.focus({ preventScroll: true });
    };
  }, [floatingOpen, minimized]);

  if (!portalReady || !floatingOpen || typeof document === "undefined") return null;

  if (minimized) {
    return createPortal(
      <div className="fixed right-4 bottom-4 z-[70] sm:right-5 sm:bottom-5">
        <button
          type="button"
          data-testid="sitemap-minimized-pill"
          title="展开路径路线图工作台"
          onClick={() => sitemapUiActions.setMinimized(false)}
          className="glass-strong flex items-center gap-2 rounded-full px-4 py-2.5 text-xs font-medium text-foreground transition-colors hover:ring-2 hover:ring-ring/30"
        >
          <Waypoints className="size-4 text-sky-500" aria-hidden="true" />
          <span>路径路线图</span>
        </button>
      </div>,
      document.body,
    );
  }

  const compactSize = { w: Math.max(280, viewport.w - 16), h: Math.max(240, viewport.h - 16) };
  const pos = compact ? { x: 8, y: 8 } : (floatPos ?? defaultSitemapFloatPos(floatSize));
  const size = compact ? compactSize : floatSize;
  const windowStyle: React.CSSProperties = {
    left: pos.x,
    top: pos.y,
    width: size.w,
    height: size.h,
  };

  const startHeaderDrag = (e: React.PointerEvent<HTMLDivElement>) => {
    if (compact || e.button !== 0) return;
    const target = e.target as HTMLElement | null;
    if (target?.closest("button")) return;
    e.preventDefault();
    cleanupDragRef.current?.();

    const startX = e.clientX;
    const startY = e.clientY;
    const baseX = pos.x;
    const baseY = pos.y;
    const w = size.w;

    const onMove = (ev: PointerEvent) => {
      ev.preventDefault();
      const nx = clampNum(baseX + (ev.clientX - startX), -w + 140, window.innerWidth - 120);
      const ny = clampNum(baseY + (ev.clientY - startY), 0, Math.max(0, window.innerHeight - 48));
      sitemapUiActions.setFloatPos({ x: Math.round(nx), y: Math.round(ny) });
    };
    const onUp = () => {
      window.removeEventListener("pointermove", onMove);
      window.removeEventListener("pointerup", onUp);
      window.removeEventListener("pointercancel", onUp);
      cleanupDragRef.current = null;
    };
    window.addEventListener("pointermove", onMove);
    window.addEventListener("pointerup", onUp);
    window.addEventListener("pointercancel", onUp);
    cleanupDragRef.current = onUp;
  };

  const startResize = (e: React.PointerEvent<HTMLDivElement>) => {
    if (compact || e.button !== 0) return;
    e.preventDefault();
    e.stopPropagation();
    cleanupDragRef.current?.();

    const startX = e.clientX;
    const startY = e.clientY;
    const baseW = size.w;
    const baseH = size.h;
    const minW = Math.min(SITEMAP_MIN_W, Math.max(280, window.innerWidth - 16));
    const minH = Math.min(SITEMAP_MIN_H, Math.max(240, window.innerHeight - 16));

    const onMove = (ev: PointerEvent) => {
      ev.preventDefault();
      const w = clampNum(baseW + (ev.clientX - startX), minW, Math.max(minW, window.innerWidth - pos.x));
      const h = clampNum(baseH + (ev.clientY - startY), minH, Math.max(minH, window.innerHeight - pos.y));
      sitemapUiActions.setFloatSize({ w: Math.round(w), h: Math.round(h) });
    };
    const onUp = () => {
      window.removeEventListener("pointermove", onMove);
      window.removeEventListener("pointerup", onUp);
      window.removeEventListener("pointercancel", onUp);
      cleanupDragRef.current = null;
    };
    window.addEventListener("pointermove", onMove);
    window.addEventListener("pointerup", onUp);
    window.addEventListener("pointercancel", onUp);
    cleanupDragRef.current = onUp;
  };

  // Render into <body>: the app shell's `.glass` backdrop-filter makes it a fixed-containing
  // block and its `overflow-hidden` clips a viewport-positioned fixed child (see app-shell).
  return createPortal(
    <div
      ref={dialogRef}
      data-testid="sitemap-workbench"
      data-compact={compact ? "true" : "false"}
      style={windowStyle}
      className="glass-strong fixed z-[70] flex flex-col overflow-hidden rounded-[18px] text-foreground outline-none"
      role="dialog"
      aria-modal="true"
      aria-label="路径路线图工作台"
      tabIndex={-1}
    >
      <div
        data-testid="sitemap-workbench-header"
        onPointerDown={compact ? undefined : startHeaderDrag}
        className={
          compact
            ? "glass-bar flex h-11 shrink-0 items-center justify-between border-b px-3 select-none"
            : "glass-bar flex h-11 shrink-0 cursor-move touch-none items-center justify-between border-b px-3 select-none"
        }
      >
        <div className="flex min-w-0 items-center gap-1.5">
          {compact ? null : <GripVertical className="size-3.5 shrink-0 text-muted-foreground/60" aria-hidden="true" />}
          <Waypoints className="size-4 shrink-0 text-sky-500" aria-hidden="true" />
          <span className="truncate text-xs font-semibold">路径路线图</span>
          <span className="hidden text-[11px] text-muted-foreground sm:inline">JS 路径 · 网络拓扑 · JS 情报</span>
        </div>
        <div className="flex shrink-0 items-center gap-1">
          <Button
            type="button"
            variant="ghost"
            size="icon-sm"
            className="size-8 cursor-default"
            title="最小化为屏幕右下角胶囊"
            aria-label="最小化路径图"
            data-testid="sitemap-minimize-btn"
            onClick={() => sitemapUiActions.setMinimized(true)}
          >
            <Minus />
          </Button>
          <Button
            type="button"
            variant="ghost"
            size="icon-sm"
            className="size-8 cursor-default"
            title={compact ? "关闭浮窗（Esc）" : "关闭浮窗"}
            aria-label="关闭路径图"
            data-testid="sitemap-close-btn"
            onClick={() => sitemapUiActions.setFloatingOpen(false)}
          >
            <X />
          </Button>
        </div>
      </div>

      <div className="relative flex min-h-0 flex-1 flex-col">
        <SitemapPanel sessionId={sessionId} onRequestDock={handleRequestDock} />
      </div>

      {compact ? null : (
        <div
          data-testid="sitemap-resize-handle"
          title="拖动调整浮窗大小"
          onPointerDown={startResize}
          className="absolute right-0 bottom-0 h-5 w-5 cursor-nwse-resize touch-none"
          aria-hidden="true"
        >
          <div className="pointer-events-none absolute right-1.5 bottom-1.5 size-2.5 border-r-2 border-b-2 border-muted-foreground/45" />
        </div>
      )}
    </div>,
    document.body,
  );
}

export default SitemapWorkbench;
