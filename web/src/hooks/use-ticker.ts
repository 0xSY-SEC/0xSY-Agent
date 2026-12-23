"use client";

import * as React from "react";

/** Returns the current epoch ms, refreshed every `intervalMs` while `active` is true. */
export function useTicker(active: boolean, intervalMs = 1000): number {
  const [now, setNow] = React.useState<number>(() => Date.now());

  React.useEffect(() => {
    if (!active) return;
    setNow(Date.now());
    const id = window.setInterval(() => setNow(Date.now()), intervalMs);
    return () => window.clearInterval(id);
  }, [active, intervalMs]);

  // While ticking, read the clock during render so the first frame after activation is fresh
  // (avoids a one-frame stale "现在" flash when a popover opens on a long-running task).
  return active && typeof window !== "undefined" ? Date.now() : now;
}

/**
 * Whole seconds elapsed since `startedAt` (epoch ms), ticking once per second while `active`.
 * When `startedAt` is absent, falls back to the moment `active` first became true.
 */
export function useElapsedSeconds(startedAt: number | null | undefined, active: boolean): number {
  const now = useTicker(active, 1000);
  const fallbackStartRef = React.useRef<number | null>(null);
  const hasStart = typeof startedAt === "number" && Number.isFinite(startedAt);

  if (!active) {
    fallbackStartRef.current = null;
  } else if (!hasStart && fallbackStartRef.current === null) {
    fallbackStartRef.current = Date.now();
  }

  if (!active) return 0;
  const anchor = hasStart ? (startedAt as number) : fallbackStartRef.current;
  if (anchor === null) return 0;
  return Math.max(0, Math.floor((now - anchor) / 1000));
}
