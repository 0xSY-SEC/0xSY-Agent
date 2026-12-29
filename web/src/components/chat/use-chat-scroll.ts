"use client";

import * as React from "react";
import type { RunState } from "@/lib/stream";

export interface UseChatScrollParams {
  run: RunState;
  loadingSession: boolean;
  loadError: string | null;
}

export function useChatScroll({ run, loadingSession, loadError }: UseChatScrollParams) {
  const scrollRef = React.useRef<HTMLDivElement>(null);
  const stickRef = React.useRef(true);
  const [showScrollDown, setShowScrollDown] = React.useState(false);
  const resetScroll = React.useCallback(() => {
    stickRef.current = true;
    setShowScrollDown(false);
  }, []);
  const scrollToBottom = React.useCallback((behavior: ScrollBehavior = "auto") => {
    const el = scrollRef.current;
    if (!el) return;
    el.scrollTo({ top: el.scrollHeight, behavior });
    stickRef.current = true;
    setShowScrollDown(false);
  }, []);

  const handleScroll = React.useCallback(() => {
    const el = scrollRef.current;
    if (!el) return;
    const distance = el.scrollHeight - el.scrollTop - el.clientHeight;
    const nearBottom = distance < 72;
    stickRef.current = nearBottom;
    setShowScrollDown(!nearBottom);
  }, []);

  // Auto-stick to the bottom as messages stream in, unless the user scrolled up.
  // biome-ignore lint/correctness/useExhaustiveDependencies: run state is the trigger for pinning to the bottom
  React.useLayoutEffect(() => {
    if (!stickRef.current) return;
    const el = scrollRef.current;
    if (!el) return;
    const raf = requestAnimationFrame(() => {
      if (!stickRef.current) return;
      const node = scrollRef.current;
      if (node) node.scrollTop = node.scrollHeight;
    });
    return () => cancelAnimationFrame(raf);
  }, [run.items, run.phase, loadingSession, loadError]);

  return { scrollRef, showScrollDown, resetScroll, scrollToBottom, handleScroll };
}
