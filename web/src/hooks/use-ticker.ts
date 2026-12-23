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
