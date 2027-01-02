import { cn } from "@/lib/utils";

export interface ContextMeterProps {
  contextTokens?: number | null;
  compactThreshold?: number;
  contextWindow?: number | null;
  /** Narrow variant used inside the mobile composer footer. */
  compact?: boolean;
}

/** Compact token count formatting: 23400 → "23.4k", 1500000 → "1.5M", 512 → "512". */
export function formatContextTokens(n: number): string {
  if (!Number.isFinite(n) || n <= 0) return "0";
  const trimZero = (value: string) => value.replace(/\.0$/, "");
  if (n >= 1_000_000) return `${trimZero((n / 1_000_000).toFixed(1))}M`;
  if (n >= 1_000) return `${trimZero((n / 1_000).toFixed(1))}k`;
  return String(Math.round(n));
}

/**
 * Fill percentage (0–100) of the context meter. Primarily relative to the auto-compact
 * threshold; falls back to `contextWindow` when no positive threshold is available.
 */
export function contextMeterPercent(tokens: number, threshold: number, contextWindow?: number | null): number {
  if (!Number.isFinite(tokens) || tokens <= 0) return 0;
  let base = 0;
  if (Number.isFinite(threshold) && threshold > 0) base = threshold;
  else if (typeof contextWindow === "number" && Number.isFinite(contextWindow) && contextWindow > 0)
    base = contextWindow;
  if (base <= 0) return 0;
  return Math.min(100, Math.max(0, (tokens / base) * 100));
}

function formatInt(n: number): string {
  return Math.round(n).toLocaleString("en-US");
}

export function ContextMeter({ contextTokens, compactThreshold, contextWindow, compact = false }: ContextMeterProps) {
  if (contextTokens == null || !Number.isFinite(contextTokens)) return null;

  const tokens = Math.max(0, contextTokens);
  const threshold = typeof compactThreshold === "number" && Number.isFinite(compactThreshold) ? compactThreshold : 0;
  const windowTokens =
    typeof contextWindow === "number" && Number.isFinite(contextWindow) && contextWindow > 0 ? contextWindow : null;

  const ratioBase = threshold > 0 ? threshold : (windowTokens ?? 0);
  const ratio = ratioBase > 0 ? tokens / ratioBase : 0;
  const percent = contextMeterPercent(tokens, threshold, windowTokens);
  // The bar fills at 100%, but the label and tooltip report the real percentage so an
  // over-threshold context is not hidden behind a misleading "100%".
  const rawPercent = ratio * 100;
  const baseLabel = threshold > 0 ? "自动压缩阈值" : "模型窗口";

  const barClass = ratio >= 0.9 ? "bg-destructive" : ratio >= 0.7 ? "bg-amber-500" : "bg-primary/70";

  let tooltip = `当前上下文 ${formatInt(tokens)} tokens`;
  if (threshold > 0) {
    tooltip += ` · 占${baseLabel} ${formatInt(threshold)} tokens 的 ${rawPercent.toFixed(1)}%`;
  } else if (windowTokens) {
    tooltip += ` · 占模型窗口 ${formatInt(windowTokens)} tokens 的 ${rawPercent.toFixed(1)}%`;
  }
  if (windowTokens && threshold > 0) {
    tooltip += ` · 模型窗口 ${formatInt(windowTokens)} tokens`;
  }

  return (
    // biome-ignore lint/a11y/useSemanticElements: compact inline meter rendered as text + bar; native <meter>/<progress> cannot show the paired textual labels
    <div
      data-slot="context-meter"
      data-compact={compact ? "true" : undefined}
      role="meter"
      aria-label="上下文用量"
      aria-valuemin={0}
      aria-valuemax={100}
      aria-valuenow={Math.round(percent)}
      aria-valuetext={tooltip}
      className={cn(
        "inline-flex h-control-sm shrink-0 items-center gap-1.5 rounded-full border border-border/60 bg-muted/35 px-2.5 text-2xs text-muted-foreground tabular-nums select-none",
        compact && "h-control-xs gap-1 px-2",
      )}
      title={tooltip}
    >
      {compact ? (
        <span className="hidden whitespace-nowrap font-medium text-foreground/65 min-[420px]:inline">上下文</span>
      ) : (
        <span className="whitespace-nowrap font-medium text-foreground/65">上下文</span>
      )}
      {compact ? null : <span className="whitespace-nowrap text-foreground/80">{formatContextTokens(tokens)}</span>}
      <div className={cn("overflow-hidden rounded-full bg-border/70", compact ? "h-1 w-10" : "h-1.5 w-14")}>
        <div
          data-slot="context-meter-bar"
          className={cn("h-full rounded-full transition-all", barClass)}
          style={{ width: `${percent}%` }}
        />
      </div>
      <span className="whitespace-nowrap font-medium text-foreground/70">
        {ratioBase > 0 ? `${Math.round(rawPercent)}%` : "0%"}
      </span>
    </div>
  );
}
