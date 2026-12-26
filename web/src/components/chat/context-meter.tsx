import { cn } from "@/lib/utils";

export interface ContextMeterProps {
  contextTokens?: number | null;
  compactThreshold?: number;
  contextWindow?: number | null;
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

export function ContextMeter({ contextTokens, compactThreshold, contextWindow }: ContextMeterProps) {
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

  const barClass = ratio >= 0.9 ? "bg-destructive" : ratio >= 0.7 ? "bg-amber-500" : "bg-primary/70";

  let tooltip = `上下文 ${formatInt(tokens)} tokens`;
  if (threshold > 0) {
    const pctText = `${rawPercent.toFixed(1)}%`;
    tooltip += ` · 自动压缩阈值 ${formatInt(threshold)} tokens（占阈值 ${pctText}）`;
  } else if (windowTokens) {
    const pctText = `${rawPercent.toFixed(1)}%`;
    tooltip += ` · 模型窗口 ${formatInt(windowTokens)} tokens（占窗口 ${pctText}）`;
  }
  if (windowTokens && threshold > 0) {
    tooltip += ` · 模型窗口 ${formatInt(windowTokens)}`;
  }

  return (
    <div
      data-slot="context-meter"
      className="inline-flex h-5 items-center gap-2 text-[11px] text-muted-foreground tabular-nums select-none"
      title={tooltip}
    >
      <span>上下文 {formatContextTokens(tokens)}</span>
      <div className="h-1.5 w-24 overflow-hidden rounded-full bg-muted">
        <div
          data-slot="context-meter-bar"
          className={cn("h-full rounded-full transition-all", barClass)}
          style={{ width: `${percent}%` }}
        />
      </div>
      <span>{ratioBase > 0 ? `${Math.round(rawPercent)}%` : "0%"}</span>
    </div>
  );
}
