"use client";

import { Skeleton } from "@/components/ui/skeleton";
import type { InterceptStats } from "@/lib/intercepts";
import { cn } from "@/lib/utils";

type StatKey = "total" | "pending" | "allowed" | "denied" | "timeout" | "cancelled";

const STAT_ITEMS: ReadonlyArray<{
  key: StatKey;
  label: string;
  valueClass: string;
  dotClass: string;
}> = [
  { key: "total", label: "总数", valueClass: "text-foreground", dotClass: "bg-sky-500" },
  { key: "pending", label: "等待审批", valueClass: "text-amber-700 dark:text-amber-300", dotClass: "bg-amber-500" },
  {
    key: "allowed",
    label: "已批准",
    valueClass: "text-emerald-700 dark:text-emerald-300",
    dotClass: "bg-emerald-500",
  },
  { key: "denied", label: "已拒绝", valueClass: "text-destructive", dotClass: "bg-destructive" },
  { key: "timeout", label: "超时", valueClass: "text-rose-700 dark:text-rose-300", dotClass: "bg-rose-500" },
  { key: "cancelled", label: "已取消", valueClass: "text-muted-foreground", dotClass: "bg-muted-foreground/50" },
];

export function InterceptsStatsBar({ stats, loading = false }: { stats: InterceptStats | null; loading?: boolean }) {
  return (
    <section
      className={cn(
        "grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6",
        loading && stats ? "opacity-70 transition-opacity" : undefined,
      )}
      data-testid="intercepts-stats"
      aria-label="拦截统计"
      aria-busy={!stats}
    >
      {STAT_ITEMS.map((item) => (
        <div
          key={item.key}
          className="rounded-lg border border-border/60 bg-card px-4 py-3 shadow-xs"
          data-testid={`intercepts-stat-${item.key}`}
        >
          <div className="flex items-center justify-between gap-2">
            <span className="text-[11px] text-muted-foreground">{item.label}</span>
            <span className={cn("size-2 shrink-0 rounded-full", item.dotClass)} aria-hidden="true" />
          </div>
          {stats ? (
            <p className={cn("mt-1 text-2xl font-semibold tabular-nums", item.valueClass)}>
              {stats[item.key].toLocaleString("zh-CN")}
            </p>
          ) : (
            <Skeleton className="mt-2 h-6 w-12" />
          )}
        </div>
      ))}
    </section>
  );
}
