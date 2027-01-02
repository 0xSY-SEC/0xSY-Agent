"use client";

import * as React from "react";
import { type BrowserStatus, browserStatusForSession, getBrowserStatus } from "@/lib/browser";
import type { TimelineItem } from "@/lib/types";

export interface UseChatBrowserStatusParams {
  activeId: string | null;
  items: TimelineItem[];
  sessionBrowserProjectId: string | null;
  browserViewOpen: boolean;
  /** False on commander sessions, which have no browser view/side panel integration. */
  enabled?: boolean;
}

export function useChatBrowserStatus({
  activeId,
  items,
  sessionBrowserProjectId,
  browserViewOpen,
  enabled = true,
}: UseChatBrowserStatusParams) {
  const [browserStatus, setBrowserStatus] = React.useState<BrowserStatus | null>(null);

  // Low-key browser sidecar indicator: one lightweight fetch on session open, then a slow poll
  // only if a `browser` tool has actually run in this conversation.
  const hasBrowserTool = React.useMemo(
    () => items.some((item) => item.kind === "tool" && item.name.toLowerCase() === "browser"),
    [items],
  );
  // biome-ignore lint/correctness/useExhaustiveDependencies: activeId intentionally refreshes browser status on session switch
  React.useEffect(() => {
    setBrowserStatus(null);
    if (!enabled) return;
    const controller = new AbortController();
    void getBrowserStatus(controller.signal)
      .then((status) => {
        if (!controller.signal.aborted) setBrowserStatus(status);
      })
      .catch(() => {
        // Older backend without /api/browser/status (404) — simply never show the chip.
      });
    return () => controller.abort();
  }, [activeId, enabled]);

  React.useEffect(() => {
    if (!enabled || !hasBrowserTool) return;
    const controller = new AbortController();
    const poll = () => {
      if (typeof document !== "undefined" && document.visibilityState === "hidden") return;
      void getBrowserStatus(controller.signal)
        .then((status) => {
          if (!controller.signal.aborted) setBrowserStatus(status);
        })
        .catch(() => {
          // Transient failure — keep showing the last known status.
        });
    };
    const timer = window.setInterval(poll, 15_000);
    return () => {
      controller.abort();
      window.clearInterval(timer);
    };
  }, [hasBrowserTool, enabled]);

  // The status endpoint is global; narrow it to instances owned by the currently open session so
  // the header chip never reflects another conversation's browser.
  const scopedBrowserStatus = React.useMemo(
    () => browserStatusForSession(browserStatus, activeId, sessionBrowserProjectId),
    [browserStatus, activeId, sessionBrowserProjectId],
  );
  // Refresh the header chip once when the live-view drawer closes (human takeover may have started Chrome).
  const prevBrowserViewOpenRef = React.useRef(false);
  React.useEffect(() => {
    const prev = prevBrowserViewOpenRef.current;
    prevBrowserViewOpenRef.current = browserViewOpen;
    if (enabled && prev && !browserViewOpen) {
      void getBrowserStatus()
        .then((status) => setBrowserStatus(status))
        .catch(() => {});
    }
  }, [browserViewOpen, enabled]);

  return { scopedBrowserStatus };
}
