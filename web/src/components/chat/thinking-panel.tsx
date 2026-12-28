"use client";

import { Brain, ChevronDown } from "lucide-react";
import * as React from "react";
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/components/ui/collapsible";
import { useElapsedSeconds } from "@/hooks/use-ticker";
import { formatElapsed } from "@/lib/format";
import { cn, nextCharCount } from "@/lib/utils";
import { ShimmerLabel } from "./motion";

/** Subtle slow-reasoning hint threshold (seconds) while thinking deltas stream. */
const THINKING_SLOW_HINT_SECONDS = 120;
/** Alma w5ReasonAutoClose: wait 1s after thinking ends before folding, with animated collapse. */
const THINKING_AUTO_CLOSE_DELAY_MS = 1000;

export interface ThinkingPanelProps {
  text: string;
  /** True while thinking deltas are actively streaming: auto-expands, shows live indicator, auto-scrolls. */
  streaming?: boolean;
  /** Smaller variant used inside nested subagent steps. */
  compact?: boolean;
  className?: string;
}

/**
 * Alma-style reasoning row: borderless trigger with shimmer while streaming, left hairline
 * body guide, 1s delayed auto-collapse, remembered duration, smooth Radix height transition.
 * Manual toggle always overrides the auto state.
 */
function ThinkingPanelInner({ text, streaming = false, compact = false, className }: ThinkingPanelProps) {
  const [manualOpen, setManualOpen] = React.useState<boolean | null>(null);
  const manualRef = React.useRef<boolean | null>(null);
  manualRef.current = manualOpen;
  const [autoOpen, setAutoOpen] = React.useState(streaming);
  const closeTimerRef = React.useRef<number | null>(null);

  React.useEffect(() => {
    if (closeTimerRef.current !== null) {
      window.clearTimeout(closeTimerRef.current);
      closeTimerRef.current = null;
    }
    if (streaming) {
      setAutoOpen(true);
    } else {
      closeTimerRef.current = window.setTimeout(() => {
        closeTimerRef.current = null;
        if (manualRef.current === null) setAutoOpen(false);
      }, THINKING_AUTO_CLOSE_DELAY_MS);
    }
    return () => {
      if (closeTimerRef.current !== null) {
        window.clearTimeout(closeTimerRef.current);
        closeTimerRef.current = null;
      }
    };
  }, [streaming]);

  const open = manualOpen ?? autoOpen;
  const bodyRef = React.useRef<HTMLDivElement>(null);
  // Incremental code-point count: streaming appends only scan the newly arrived suffix.
  const countCacheRef = React.useRef<{ text: string; count: number }>({ text: "", count: 0 });
  const charCount = React.useMemo(() => {
    const prev = countCacheRef.current;
    const count = nextCharCount(prev.text, prev.count, text);
    countCacheRef.current = { text, count };
    return count;
  }, [text]);

  const [streamingSince, setStreamingSince] = React.useState<number | null>(() => (streaming ? Date.now() : null));
  const [finishedSeconds, setFinishedSeconds] = React.useState<number | null>(null);
  const startedAtRef = React.useRef<number | null>(streaming ? Date.now() : null);
  React.useEffect(() => {
    if (streaming) {
      if (startedAtRef.current === null) startedAtRef.current = Date.now();
      setStreamingSince((prev) => prev ?? startedAtRef.current ?? Date.now());
      setFinishedSeconds(null);
    } else {
      if (startedAtRef.current !== null) {
        setFinishedSeconds(Math.max(1, Math.round((Date.now() - startedAtRef.current) / 1000)));
      }
      startedAtRef.current = null;
      setStreamingSince(null);
    }
  }, [streaming]);
  const elapsedSeconds = useElapsedSeconds(streamingSince, streaming);
  const showSlowHint = streaming && elapsedSeconds >= THINKING_SLOW_HINT_SECONDS;

  // Keep the thinking body pinned to the bottom while deltas stream in (if it overflows).
  // biome-ignore lint/correctness/useExhaustiveDependencies: text is the trigger for pinning to the bottom
  React.useLayoutEffect(() => {
    if (!streaming || !open) return;
    const raf = requestAnimationFrame(() => {
      const el = bodyRef.current;
      if (el) el.scrollTop = el.scrollHeight;
    });
    return () => cancelAnimationFrame(raf);
  }, [text, streaming, open]);

  return (
    <Collapsible
      open={open}
      onOpenChange={(next) => {
        if (closeTimerRef.current !== null) {
          window.clearTimeout(closeTimerRef.current);
          closeTimerRef.current = null;
        }
        setManualOpen(next);
      }}
      data-testid="thinking-panel"
      data-streaming={streaming ? "true" : "false"}
      className={cn("group/thinking min-w-0", className)}
    >
      <CollapsibleTrigger asChild>
        <button
          type="button"
          className={cn(
            "group/think-btn flex w-full items-center gap-2 rounded-md text-left text-muted-foreground/75 outline-none transition-colors duration-150 hover:bg-muted/40 hover:text-muted-foreground focus-visible:ring-2 focus-visible:ring-ring/40",
            compact ? "px-1.5 py-1" : "px-1.5 py-1.5 -mx-1.5",
          )}
        >
          <Brain
            className={cn("shrink-0 text-muted-foreground/70", compact ? "size-3" : "size-3.5")}
            aria-hidden="true"
          />
          <ShimmerLabel active={streaming} className={cn("shrink-0 font-medium", compact ? "text-[11px]" : "text-xs")}>
            思考过程
          </ShimmerLabel>
          {charCount > 0 ? (
            <span
              className={cn("shrink-0 tabular-nums text-muted-foreground/50", compact ? "text-[10px]" : "text-[11px]")}
            >
              {charCount} 字
            </span>
          ) : null}
          {!streaming && finishedSeconds !== null ? (
            <span
              className={cn("shrink-0 tabular-nums text-muted-foreground/50", compact ? "text-[10px]" : "text-[11px]")}
            >
              · {finishedSeconds}s
            </span>
          ) : null}
          <span className="min-w-0 flex-1" />
          {streaming ? (
            <span
              className="inline-flex shrink-0 items-center gap-1.5 text-[11px] text-muted-foreground/70"
              role="status"
              aria-label="思考中"
            >
              <ShimmerLabel active={true}>思考中</ShimmerLabel>
              <span
                className="font-mono text-[10px] tabular-nums text-muted-foreground/60"
                data-testid="thinking-panel-elapsed"
              >
                {formatElapsed(elapsedSeconds)}
              </span>
            </span>
          ) : null}
          <ChevronDown
            className={cn(
              "shrink-0 text-muted-foreground/50 transition-all duration-200 ease-out",
              compact ? "size-3" : "size-3",
              open ? "rotate-180 opacity-100" : "opacity-0 group-hover/think-btn:opacity-100",
            )}
            aria-hidden="true"
          />
        </button>
      </CollapsibleTrigger>
      {showSlowHint ? (
        <div
          className={cn(
            "mt-1 rounded-md border border-amber-500/25 bg-amber-500/10 py-1 text-[11px] text-amber-700 dark:text-amber-300",
            compact ? "px-2" : "px-2.5",
          )}
          data-testid="thinking-panel-slow-hint"
          role="status"
        >
          模型仍在推理，已耗时 {formatElapsed(elapsedSeconds)}
        </div>
      ) : null}
      <CollapsibleContent className="oxsy-collapse">
        <div
          ref={bodyRef}
          className={cn(
            "scrollbar-thin overflow-y-auto border-l border-border/70 py-0.5 text-muted-foreground whitespace-pre-wrap break-words",
            compact
              ? "mt-1 ml-1.5 max-h-48 pl-2.5 text-[11.5px] leading-[1.55]"
              : "mt-1.5 mb-2 ml-2 max-h-64 pl-3.5 text-[12.5px] leading-[1.6]",
          )}
        >
          {text}
        </div>
      </CollapsibleContent>
    </Collapsible>
  );
}

export const ThinkingPanel = React.memo(ThinkingPanelInner);
