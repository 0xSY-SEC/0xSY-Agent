"use client";

import { GripVertical, Minus, Waypoints, X } from "lucide-react";
import * as React from "react";
import { createPortal } from "react-dom";
import { Button } from "@/components/ui/button";
import {
  defaultSitemapFloatPos,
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

export function SitemapWorkbench({ sessionId }: { sessionId: string | null }) {
  const { floatingOpen, minimized, floatPos, floatSize } = useSitemapUi();
  const cleanupDragRef = React.useRef<(() => void) | null>(null);
  // Portal target only exists on the client (Next static export renders on the server first).
  const [portalReady, setPortalReady] = React.useState(false);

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

  if (!portalReady || !floatingOpen || typeof document === "undefined") return null;

  if (minimized) {
    return createPortal(
      <div className="fixed right-5 bottom-5 z-[70]">
        <button
          type="button"
          data-testid="sitemap-minimized-pill"
          title="展开路径路线图工作台"
          onClick={() => sitemapUiActions.setMinimized(false)}
          className="flex items-center gap-2 rounded-full border bg-background px-4 py-2 text-xs font-medium text-foreground shadow-xl transition-colors hover:bg-muted"
        >
          <Waypoints className="size-4 text-sky-500" aria-hidden="true" />
          <span>路径路线图</span>
        </button>
      </div>,
      document.body,
    );
  }

  const pos = floatPos ?? defaultSitemapFloatPos(floatSize);
  const size = floatSize;
  const windowStyle: React.CSSProperties = {
    left: pos.x,
    top: pos.y,
    width: size.w,
    height: size.h,
  };

  const startHeaderDrag = (e: React.PointerEvent<HTMLDivElement>) => {
    if (e.button !== 0) return;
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
    if (e.button !== 0) return;
    e.preventDefault();
    e.stopPropagation();
    cleanupDragRef.current?.();

    const startX = e.clientX;
    const startY = e.clientY;
    const baseW = size.w;
    const baseH = size.h;

    const onMove = (ev: PointerEvent) => {
      ev.preventDefault();
      const w = clampNum(
        baseW + (ev.clientX - startX),
        SITEMAP_MIN_W,
        Math.max(SITEMAP_MIN_W, window.innerWidth - pos.x),
      );
      const h = clampNum(
        baseH + (ev.clientY - startY),
        SITEMAP_MIN_H,
        Math.max(SITEMAP_MIN_H, window.innerHeight - pos.y),
      );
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
      data-testid="sitemap-workbench"
      style={windowStyle}
      className="fixed z-[70] flex flex-col overflow-hidden rounded-xl border bg-background text-foreground shadow-2xl"
      role="dialog"
      aria-label="路径路线图工作台"
    >
      <div
        data-testid="sitemap-workbench-header"
        onPointerDown={startHeaderDrag}
        className="flex h-10 shrink-0 cursor-move touch-none items-center justify-between border-b bg-muted/40 px-3 select-none"
      >
        <div className="flex min-w-0 items-center gap-1.5">
          <GripVertical className="size-3.5 shrink-0 text-muted-foreground/60" aria-hidden="true" />
          <Waypoints className="size-4 shrink-0 text-sky-500" aria-hidden="true" />
          <span className="truncate text-xs font-semibold">路径路线图</span>
          <span className="hidden text-[11px] text-muted-foreground md:inline">JS 路径 · 网络拓扑</span>
        </div>
        <div className="flex shrink-0 items-center gap-0.5">
          <Button
            type="button"
            variant="ghost"
            size="icon-xs"
            className="cursor-default"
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
            size="icon-xs"
            className="cursor-default"
            title="关闭浮窗"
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

      <div
        data-testid="sitemap-resize-handle"
        title="拖动调整浮窗大小"
        onPointerDown={startResize}
        className="absolute right-0 bottom-0 h-4 w-4 cursor-nwse-resize touch-none"
        aria-hidden="true"
      >
        <div className="pointer-events-none absolute right-1 bottom-1 size-2.5 border-r-2 border-b-2 border-muted-foreground/45" />
      </div>
    </div>,
    document.body,
  );
}

export default SitemapWorkbench;
