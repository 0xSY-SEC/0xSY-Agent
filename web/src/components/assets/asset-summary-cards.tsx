"use client";

import { CircleAlert, Database, RefreshCw } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import { ASSET_KINDS, type AssetKind, type AssetsSummary, assetKindLabel } from "@/lib/assets";
import { cn } from "@/lib/utils";
import { AssetTypeIcon } from "./asset-badges";

function formatCount(value: number): string {
  return Math.max(0, Math.round(value)).toLocaleString("zh-CN");
}

export interface AssetSummaryCardsProps {
  summary: AssetsSummary | null;
  loading: boolean;
  error: string | null;
  activeKind: AssetKind | "all";
  onSelectKind: (kind: AssetKind | "all") => void;
  onRetry: () => void;
}

/** Per-kind asset count overview; clicking a card filters the list by that kind. */
export function AssetSummaryCards({
  summary,
  loading,
  error,
  activeKind,
  onSelectKind,
  onRetry,
}: AssetSummaryCardsProps) {
  if (loading && !summary) {
    return (
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-5" role="status" aria-label="正在加载资产统计">
        {["s1", "s2", "s3", "s4", "s5", "s6", "s7", "s8", "s9", "s10", "s11"].map((key) => (
          <Skeleton key={key} className="h-20 w-full rounded-lg" />
        ))}
      </div>
    );
  }

  if (error && !summary) {
    return (
      <div
        className="flex flex-wrap items-center gap-2 rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-800 dark:text-amber-200"
        role="status"
        data-testid="asset-summary-error"
      >
        <CircleAlert className="size-icon shrink-0" aria-hidden="true" />
        <span className="min-w-0 flex-1 break-words">资产数量统计加载失败：{error}</span>
        <Button type="button" variant="outline" size="xs" onClick={onRetry}>
          <RefreshCw className="size-icon" aria-hidden="true" />
          重试
        </Button>
      </div>
    );
  }

  if (!summary) return null;

  return (
    <div className="space-y-2">
      {error ? (
        <p className="flex items-center gap-1 text-[11px] text-amber-700 dark:text-amber-300" role="status">
          <CircleAlert className="size-icon shrink-0" aria-hidden="true" />
          统计刷新失败，显示的是上次结果：{error}
        </p>
      ) : null}
      <fieldset
        className="m-0 grid grid-cols-2 gap-3 border-0 p-0 sm:grid-cols-3 lg:grid-cols-5"
        aria-label="资产数量概览（按类型筛选）"
      >
        <legend className="sr-only">资产数量概览（按类型筛选）</legend>
        <button
          type="button"
          onClick={() => onSelectKind("all")}
          aria-pressed={activeKind === "all"}
          data-testid="asset-summary-total"
          className={cn(
            "flex min-w-0 flex-col items-start gap-1 rounded-lg border px-3 py-3 text-left transition-colors outline-none focus-visible:ring-2 focus-visible:ring-ring/50",
            activeKind === "all"
              ? "border-primary/50 bg-primary/5 text-foreground"
              : "border-border/60 bg-card/60 text-foreground hover:bg-accent/50",
          )}
        >
          <span className="flex items-center gap-2 text-[11px] font-medium text-muted-foreground">
            <Database className="size-icon shrink-0 text-sky-500" aria-hidden="true" />
            全部资产
          </span>
          <span className="text-xl font-semibold tabular-nums tracking-tight" data-testid="asset-summary-total-count">
            {formatCount(summary.total)}
          </span>
        </button>
        {ASSET_KINDS.map((kind) => {
          const count = summary.by_kind[kind] ?? 0;
          const active = activeKind === kind;
          return (
            <button
              key={kind}
              type="button"
              onClick={() => onSelectKind(kind)}
              aria-pressed={active}
              data-testid={`asset-summary-type-${kind}`}
              className={cn(
                "flex min-w-0 flex-col items-start gap-1 rounded-lg border px-3 py-3 text-left transition-colors outline-none focus-visible:ring-2 focus-visible:ring-ring/50",
                active
                  ? "border-primary/50 bg-primary/5 text-foreground"
                  : "border-border/60 bg-card/60 text-foreground hover:bg-accent/50",
              )}
            >
              <span className="flex max-w-full items-center gap-2 text-[11px] font-medium text-muted-foreground">
                <AssetTypeIcon kind={kind} />
                <span className="truncate">{assetKindLabel(kind)}</span>
              </span>
              <span className="text-xl font-semibold tabular-nums tracking-tight" data-testid={`asset-count-${kind}`}>
                {formatCount(count)}
              </span>
            </button>
          );
        })}
      </fieldset>
    </div>
  );
}
