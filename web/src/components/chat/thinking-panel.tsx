"use client";

import { Brain, ChevronDown } from "lucide-react";
import * as React from "react";
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/components/ui/collapsible";
import { useElapsedSeconds } from "@/hooks/use-ticker";
import { formatElapsed } from "@/lib/format";
import { cn, nextCharCount } from "@/lib/utils";

/** Subtle slow-reasoning hint threshold (seconds) while thinking deltas stream. */
const THINKING_SLOW_HINT_SECONDS = 120;

export interface ThinkingPanelProps {
  text: string;
  /** True while thinking deltas are actively arriving: auto-expands, shows live indicator, auto-scrolls. */
  streaming?: boolean;
  /** Smaller variant used inside nested subagent steps. */
  compact?: boolean;
  className?: string;
}

/**
 * Collapsible "思考过程" panel: auto-expanded while streaming and auto-collapsed when streaming ends
 * (or the turn's text starts); a manual toggle always wins so users can re-expand / pin it open.
 */
function ThinkingPanelInner({ text, streaming = false, compact = false, className }: ThinkingPanelProps) {
  const [manualOpen, setManualOpen] = React.useState<boolean | null>(null);
  const open = manualOpen ?? streaming;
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
  React.useEffect(() => {
    if (streaming) setStreamingSince((prev) => prev ?? Date.now());
    else setStreamingSince(null);
  }, [streaming]);
  const elapsedSeconds = useElapsedSeconds(streamingSince, streaming);
  const showSlowHint = streaming && elapsedSeconds >= THINKING_SLOW_HINT_SECONDS;

  // Keep the thinking body pinned to the bottom while deltas stream in (if it overflows).
  // rAF coalesces rapid deltas into at most one layout write per frame.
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
      onOpenChange={setManualOpen}
      data-testid="thinking-panel"
      data-streaming={streaming ? "true" : "false"}
      className={cn(
        "group/thinking min-w-0 overflow-hidden rounded-lg border border-dashed border-border/80 bg-muted/25",
        compact && "rounded-md bg-muted/20",
        className,
      )}
    >
      <CollapsibleTrigger asChild>
        <button
          type="button"
          className={cn(
            "flex w-full items-center gap-2 text-left outline-none transition-colors hover:bg-accent/35 focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring/50",
            compact ? "px-2.5 py-1.5" : "px-3 py-2",
          )}
        >
          <Brain
            className={cn(
              "shrink-0 text-muted-foreground",
              compact ? "size-3" : "size-3.5",
              streaming && "animate-pulse",
            )}
            aria-hidden="true"
          />
          <span className={cn("shrink-0 font-medium text-muted-foreground", compact ? "text-[11px]" : "text-xs")}>
            思考过程
          </span>
          <span
            className={cn("shrink-0 tabular-nums text-muted-foreground/70", compact ? "text-[10px]" : "text-[11px]")}
          >
            {charCount} 字
          </span>
          <span className="min-w-0 flex-1" />
          {streaming ? (
            <span
              className="inline-flex shrink-0 items-center gap-1.5 text-[11px] text-muted-foreground"
              role="status"
              aria-label="思考中"
            >
              <span className="inline-flex items-center gap-0.5">
                <span className="oxsy-dot" />
                <span className="oxsy-dot" />
                <span className="oxsy-dot" />
              </span>
              思考中
              <span
                className="font-mono text-[10px] tabular-nums text-muted-foreground/75"
                data-testid="thinking-panel-elapsed"
              >
                {formatElapsed(elapsedSeconds)}
              </span>
            </span>
          ) : null}
          <ChevronDown
            className={cn(
              "shrink-0 text-muted-foreground transition-transform duration-200",
              compact ? "size-3" : "size-3.5",
              open && "rotate-180",
            )}
            aria-hidden="true"
          />
        </button>
      </CollapsibleTrigger>
      {showSlowHint ? (
        <div
          className={cn(
            "border-t border-dashed border-amber-500/30 bg-amber-500/10 py-1 text-[11px] text-amber-700 dark:text-amber-300",
            compact ? "px-2.5" : "px-3",
          )}
          data-testid="thinking-panel-slow-hint"
          role="status"
        >
          模型仍在推理，已耗时 {formatElapsed(elapsedSeconds)}
        </div>
      ) : null}
      <CollapsibleContent>
        <div
          ref={bodyRef}
          className={cn(
            "scrollbar-thin overflow-y-auto border-t border-dashed border-border/70 px-3 py-2 leading-relaxed break-words whitespace-pre-wrap text-muted-foreground",
            compact ? "max-h-48 text-[11.5px]" : "max-h-64 text-xs",
          )}
        >
          {text}
        </div>
      </CollapsibleContent>
    </Collapsible>
  );
}

export const ThinkingPanel = React.memo(ThinkingPanelInner);
