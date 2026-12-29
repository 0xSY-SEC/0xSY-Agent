"use client";

import * as React from "react";

/** Persisted custom width of the docked right panel (px); absent = responsive CSS default. */
const CHAT_SIDE_PANEL_WIDTH_KEY = "oxsy.chat.sidePanelWidth";
export const CHAT_SIDE_PANEL_MIN_PX = 300;
export const CHAT_SIDE_PANEL_MAX_PX = 960;
/** Minimum width kept for the center conversation column while resizing the right panel. */
const CHAT_MAIN_MIN_PX = 360;
/** Max share of the split row the docked panel may occupy (keeps wide screens compact). */
const CHAT_SIDE_PANEL_MAX_RATIO = 0.5;
/** Fallback kept in sync with the responsive CSS default classes (w-[400px] xl:w-[440px] 2xl:w-[460px]). */
const CHAT_SIDE_PANEL_DEFAULT_BASE_PX = 400;
const CHAT_SIDE_PANEL_DEFAULT_XL_PX = 440;
const CHAT_SIDE_PANEL_DEFAULT_2XL_PX = 460;
const XL_BREAKPOINT_PX = 1280;
const XXL_BREAKPOINT_PX = 1536;

function round4(n: number): number {
  return Math.round(n / 4) * 4;
}

/** Dynamic upper bound: never crush the chat column and never exceed ~half of the row. */
export function computeChatSidePanelMaxWidth(rowWidth: number): number {
  const raw = Math.max(
    CHAT_SIDE_PANEL_MIN_PX,
    Math.min(CHAT_SIDE_PANEL_MAX_PX, rowWidth - CHAT_MAIN_MIN_PX, Math.floor(rowWidth * CHAT_SIDE_PANEL_MAX_RATIO)),
  );
  return Math.max(CHAT_SIDE_PANEL_MIN_PX, Math.floor(raw / 4) * 4);
}

export function clampChatSidePanelWidth(width: number, rowWidth: number): number {
  const maxWidth = computeChatSidePanelMaxWidth(rowWidth);
  const clamped = Math.min(maxWidth, Math.max(CHAT_SIDE_PANEL_MIN_PX, width));
  return Math.min(maxWidth, Math.max(CHAT_SIDE_PANEL_MIN_PX, round4(clamped)));
}

function defaultResponsiveWidth(viewportWidth: number): number {
  if (viewportWidth >= XXL_BREAKPOINT_PX) return CHAT_SIDE_PANEL_DEFAULT_2XL_PX;
  if (viewportWidth >= XL_BREAKPOINT_PX) return CHAT_SIDE_PANEL_DEFAULT_XL_PX;
  return CHAT_SIDE_PANEL_DEFAULT_BASE_PX;
}

export function useChatSidePanel() {
  const chatSplitRowRef = React.useRef<HTMLDivElement>(null);
  const chatSideAsideRef = React.useRef<HTMLElement>(null);
  const sidePanelDragCleanupRef = React.useRef<(() => void) | null>(null);
  const [sidePanelWidth, setSidePanelWidth] = React.useState<number | null>(null);
  const [sidePanelResizing, setSidePanelResizing] = React.useState(false);
  const [sidePanelMaxWidth, setSidePanelMaxWidth] = React.useState(CHAT_SIDE_PANEL_MAX_PX);
  const [sidePanelDefaultWidth, setSidePanelDefaultWidth] = React.useState<number | null>(null);
  const [sidePanelAutoWidth, setSidePanelAutoWidth] = React.useState<number | null>(null);

  const rowWidthNow = React.useCallback((): number => {
    return chatSplitRowRef.current?.clientWidth ?? (typeof window !== "undefined" ? window.innerWidth : 1440);
  }, []);

  const clampSidePanelWidth = React.useCallback(
    (width: number, rowWidthOverride?: number): number => {
      const rowWidth = rowWidthOverride ?? rowWidthNow();
      return clampChatSidePanelWidth(width, rowWidth);
    },
    [rowWidthNow],
  );

  // Restore saved right-panel width after mount (keeps SSR markup on the default classes).
  React.useEffect(() => {
    try {
      const raw = window.localStorage.getItem(CHAT_SIDE_PANEL_WIDTH_KEY);
      if (raw !== null) {
        const parsed = Number(raw);
        if (Number.isFinite(parsed) && parsed > 0) setSidePanelWidth(clampSidePanelWidth(parsed));
      }
    } catch {
      // localStorage unavailable — keep default width.
    }
  }, [clampSidePanelWidth]);

  // Re-clamp custom right-panel width whenever the split row shrinks (viewport resize, left
  // sidebar widened, or sidebar collapsed/expanded) so the center chat never gets crushed.
  // Also tracks the dynamic max + responsive default width for the separator aria values.
  React.useEffect(() => {
    const row = chatSplitRowRef.current;
    const sync = () => {
      const rowWidth = row?.clientWidth ?? (typeof window !== "undefined" ? window.innerWidth : 1440);
      setSidePanelMaxWidth(computeChatSidePanelMaxWidth(rowWidth));
      const defaultPx =
        typeof window !== "undefined" ? defaultResponsiveWidth(window.innerWidth) : CHAT_SIDE_PANEL_DEFAULT_BASE_PX;
      setSidePanelDefaultWidth(defaultPx);
      // Keep the rendered responsive default on the same 4px grid as the dynamic max clamp.
      setSidePanelAutoWidth(clampChatSidePanelWidth(defaultPx, rowWidth));
      setSidePanelWidth((prev) => (prev === null ? prev : clampChatSidePanelWidth(prev, rowWidth)));
    };
    sync();
    window.addEventListener("resize", sync);
    const observer = typeof ResizeObserver !== "undefined" && row ? new ResizeObserver(sync) : null;
    if (row && observer) observer.observe(row);
    return () => {
      window.removeEventListener("resize", sync);
      observer?.disconnect();
    };
  }, []);

  React.useEffect(() => {
    return () => {
      sidePanelDragCleanupRef.current?.();
      sidePanelDragCleanupRef.current = null;
    };
  }, []);

  const resetSidePanelWidth = React.useCallback(() => {
    setSidePanelWidth(null);
    if (typeof window !== "undefined" && chatSideAsideRef.current) {
      const auto = clampChatSidePanelWidth(defaultResponsiveWidth(window.innerWidth), rowWidthNow());
      setSidePanelAutoWidth(auto);
      chatSideAsideRef.current.style.width = `${auto}px`;
    }
    try {
      window.localStorage.removeItem(CHAT_SIDE_PANEL_WIDTH_KEY);
    } catch {
      // Ignore storage failures.
    }
  }, [rowWidthNow]);

  const startSidePanelResize = React.useCallback(
    (e: React.PointerEvent<HTMLDivElement>) => {
      if (e.button !== 0) return;
      e.preventDefault();
      e.stopPropagation();
      sidePanelDragCleanupRef.current?.();

      const aside = chatSideAsideRef.current;
      const row = chatSplitRowRef.current;
      const handle = e.currentTarget;
      const pointerId = e.pointerId;
      try {
        handle.setPointerCapture(pointerId);
      } catch {
        // Window listeners still track the gesture if pointer capture is unavailable.
      }
      const startX = e.clientX;
      const startWidth = aside ? aside.getBoundingClientRect().width : (sidePanelWidth ?? 420);
      const prevBodyCursor = document.body.style.cursor;
      const prevBodyUserSelect = document.body.style.userSelect;
      let currentWidth = startWidth;
      let moved = false;

      const cleanup = () => {
        window.removeEventListener("pointermove", onMove);
        window.removeEventListener("pointerup", onEnd);
        window.removeEventListener("pointercancel", onEnd);
        if (row) delete row.dataset.chatPanelResizing;
        document.body.style.cursor = prevBodyCursor;
        document.body.style.userSelect = prevBodyUserSelect;
        try {
          if (handle.hasPointerCapture(pointerId)) handle.releasePointerCapture(pointerId);
        } catch {
          // Ignore capture release errors.
        }
        sidePanelDragCleanupRef.current = null;
      };

      const onMove = (ev: PointerEvent) => {
        ev.preventDefault();
        const next = clampSidePanelWidth(startWidth + (startX - ev.clientX));
        currentWidth = next;
        if (!moved) {
          moved = true;
          setSidePanelResizing(true);
          if (row) row.dataset.chatPanelResizing = "true";
          document.body.style.cursor = "col-resize";
          document.body.style.userSelect = "none";
        }
        // Write width directly to the DOM during the gesture so ChatPage doesn't re-render per frame.
        if (aside) aside.style.width = `${next}px`;
      };

      const onEnd = () => {
        const wasMoved = moved;
        cleanup();
        setSidePanelResizing(false);
        if (!wasMoved) return;
        setSidePanelWidth(currentWidth);
        try {
          window.localStorage.setItem(CHAT_SIDE_PANEL_WIDTH_KEY, String(currentWidth));
        } catch {
          // Ignore storage failures.
        }
      };

      window.addEventListener("pointermove", onMove);
      window.addEventListener("pointerup", onEnd);
      window.addEventListener("pointercancel", onEnd);
      sidePanelDragCleanupRef.current = cleanup;
    },
    [clampSidePanelWidth, sidePanelWidth],
  );

  const handleSidePanelResizeKeyDown = React.useCallback(
    (e: React.KeyboardEvent<HTMLDivElement>) => {
      const step = e.shiftKey ? 48 : 16;
      if (e.key === "ArrowLeft" || e.key === "ArrowRight") {
        e.preventDefault();
        const base =
          sidePanelWidth ?? (chatSideAsideRef.current ? chatSideAsideRef.current.getBoundingClientRect().width : 400);
        // The dock sits on the right: ArrowLeft widens it, ArrowRight narrows it.
        const delta = e.key === "ArrowLeft" ? step : -step;
        const next = clampSidePanelWidth(base + delta);
        setSidePanelWidth(next);
        try {
          window.localStorage.setItem(CHAT_SIDE_PANEL_WIDTH_KEY, String(next));
        } catch {
          // Ignore storage failures.
        }
      } else if (e.key === "Home") {
        e.preventDefault();
        resetSidePanelWidth();
      }
    },
    [clampSidePanelWidth, resetSidePanelWidth, sidePanelWidth],
  );

  // Effective rendered width: custom width, or the 4px-snapped responsive default clamped to the row max.
  const sidePanelRenderWidth = sidePanelWidth !== null ? sidePanelWidth : sidePanelAutoWidth;
  const effectiveSidePanelWidth =
    sidePanelRenderWidth !== null
      ? Math.min(sidePanelRenderWidth, sidePanelMaxWidth)
      : Math.min(sidePanelDefaultWidth ?? CHAT_SIDE_PANEL_DEFAULT_BASE_PX, sidePanelMaxWidth);

  return {
    chatSplitRowRef,
    chatSideAsideRef,
    sidePanelWidth,
    sidePanelRenderWidth,
    sidePanelMaxWidth,
    sidePanelEffectiveWidth: Math.round(effectiveSidePanelWidth),
    sidePanelResizing,
    startSidePanelResize,
    handleSidePanelResizeKeyDown,
    resetSidePanelWidth,
  };
}
