"use client";

import * as React from "react";

const TICK_MS = 40;

/**
 * Display-only smooth text reveal (Alma `useSmoothStreamContent` idea, simplified).
 *
 * - Never re-types text already present at mount (history / mid-run snapshot rule).
 * - Non-append rewrites (reconcile / snapshot replacement) snap immediately to full text.
 * - Stops the model lag from feeling like burst-then-freeze by draining newly arrived bursts
 *   smoothly on a ~40ms cadence (one active streaming message only).
 * - When `streaming` turns false, returns the exact final `text` synchronously.
 * - Does not touch SSE state or `lib/stream.ts`.
 */
export function useSmoothReveal(text: string, streaming: boolean): string {
  const [len, setLen] = React.useState(text.length);
  const lenRef = React.useRef(text.length);
  const prevFullRef = React.useRef(text);
  const lastArrivalRef = React.useRef(0);
  const avgGapRef = React.useRef(140);

  React.useEffect(() => {
    if (!streaming) {
      prevFullRef.current = text;
      lenRef.current = text.length;
      setLen((prev) => (prev === text.length ? prev : text.length));
      return;
    }

    const prevFull = prevFullRef.current;
    if (!text.startsWith(prevFull) || len > text.length) {
      // Replaced or rewound text (snapshot reconcile etc.): never re-animate old text.
      prevFullRef.current = text;
      lenRef.current = text.length;
      setLen((prev) => (prev === text.length ? prev : text.length));
      return;
    }

    if (text !== prevFull) {
      const now = Date.now();
      const gap = now - lastArrivalRef.current;
      if (lastArrivalRef.current > 0 && gap > 0 && gap < 1000) {
        avgGapRef.current = (avgGapRef.current * 2 + gap) / 3;
      }
      lastArrivalRef.current = now;
      prevFullRef.current = text;
    }

    const currentLen = lenRef.current;
    if (currentLen >= text.length) return;

    // Drain backlog smoothly over the moving-average burst gap, bounded to [110, 200]ms catch-up.
    const drainWindow = Math.min(Math.max(avgGapRef.current, 110), 200);
    const backlog = text.length - currentLen;
    const step = Math.max(1, Math.ceil((backlog * TICK_MS) / drainWindow));
    const nextLen = Math.min(text.length, currentLen + step);

    const timer = window.setTimeout(() => {
      lenRef.current = nextLen;
      setLen(nextLen);
    }, TICK_MS);

    return () => window.clearTimeout(timer);
  }, [text, streaming, len]);

  return streaming ? text.slice(0, Math.min(len, text.length)) : text;
}
