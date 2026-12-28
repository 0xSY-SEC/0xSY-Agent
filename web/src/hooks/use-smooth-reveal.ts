"use client";

import * as React from "react";

const TICK_MS = 40;

interface RevealLoop {
  ensure: () => void;
  stop: () => void;
}

/**
 * Display-only smooth text reveal (Alma `useSmoothStreamContent` idea, simplified).
 *
 * - Scheduling is decoupled from text arrivals: incoming `text` updates only update refs and
 *   call `loop.ensure()`, which never cancels an already-scheduled tick. Rapid deltas arriving
 *   faster than `TICK_MS` therefore never starve the loop.
 * - Never re-types text already present at mount (history / mid-run snapshot rule).
 * - Non-append rewrites (reconcile / snapshot replacement) snap immediately to full text.
 * - When `streaming` turns false, returns the exact final `text` synchronously and stops timers.
 * - Idle at rest: no timer runs once the displayed cursor catches up with `text`.
 * - Does not touch SSE state or `lib/stream.ts`.
 */
export function useSmoothReveal(text: string, streaming: boolean): string {
  const [len, setLen] = React.useState(text.length);
  const textRef = React.useRef(text);
  textRef.current = text;
  const lenRef = React.useRef(text.length);
  const prevFullRef = React.useRef(text);
  const streamingRef = React.useRef(streaming);
  streamingRef.current = streaming;
  const lastArrivalRef = React.useRef(0);
  const avgGapRef = React.useRef(140);

  const loopRef = React.useRef<RevealLoop | null>(null);
  if (loopRef.current === null) {
    let timer: number | null = null;
    const stop = () => {
      if (timer !== null) {
        window.clearTimeout(timer);
        timer = null;
      }
    };
    const tick = () => {
      timer = null;
      if (!streamingRef.current) return;
      const target = textRef.current.length;
      const current = lenRef.current;
      if (current < target) {
        const drainWindow = Math.min(Math.max(avgGapRef.current, 110), 200);
        const step = Math.max(1, Math.ceil(((target - current) * TICK_MS) / drainWindow));
        const next = Math.min(target, current + step);
        lenRef.current = next;
        setLen(next);
      }
      if (streamingRef.current && lenRef.current < textRef.current.length) {
        timer = window.setTimeout(tick, TICK_MS);
      }
    };
    const ensure = () => {
      if (timer !== null || !streamingRef.current) return;
      if (lenRef.current >= textRef.current.length) return;
      timer = window.setTimeout(tick, TICK_MS);
    };
    loopRef.current = { ensure, stop };
  }

  // Keep textRef synced synchronously with committed props before any timer can fire.
  React.useLayoutEffect(() => {
    textRef.current = text;
  }, [text]);

  // Main lifecycle effect: runs only when streaming turns on/off, and stops timers on cleanup/unmount.
  React.useEffect(() => {
    const loop = loopRef.current as RevealLoop;
    const currentText = textRef.current;
    if (!streaming) {
      loop.stop();
      prevFullRef.current = currentText;
      lenRef.current = currentText.length;
      setLen((prev) => (prev === currentText.length ? prev : currentText.length));
    } else {
      loop.ensure();
    }
    return () => {
      loop.stop();
    };
  }, [streaming]);

  // Arrival effect: never clears an in-flight tick timer.
  React.useEffect(() => {
    const loop = loopRef.current as RevealLoop;
    if (!streaming) return;
    const prevFull = prevFullRef.current;
    if (!text.startsWith(prevFull) || lenRef.current > text.length) {
      // Replaced or rewound text (snapshot reconcile etc.): snap to full text immediately.
      prevFullRef.current = text;
      lenRef.current = text.length;
      setLen((prev) => (prev === text.length ? prev : text.length));
      loop.stop();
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
    loop.ensure();
  }, [text, streaming]);

  return streaming ? text.slice(0, Math.min(len, text.length)) : text;
}
