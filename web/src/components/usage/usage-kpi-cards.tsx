"use client";

import {
  Activity,
  ArrowDownToLine,
  ArrowUpFromLine,
  Coins,
  Database,
  HardDrive,
  type LucideIcon,
  Percent,
} from "lucide-react";
import { Card } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { formatTokens } from "@/lib/format";
import { formatCacheHitRate, formatInteger, type UsageTotals } from "@/lib/usage";
import { cn } from "@/lib/utils";

interface KpiCardSpec {
  key: string;
  label: string;
  value: string;
  hint: string;
  title: string;
  icon: LucideIcon;
  iconClass: string;
  valueClass?: string;
}

function buildCards(totals: UsageTotals): KpiCardSpec[] {
  return [
    {
      key: "total",
      label: "总 Token",
      value: formatTokens(totals.total_tokens),
      hint: `精确 ${formatInteger(totals.total_tokens)} tokens`,
      title: `${formatInteger(totals.total_tokens)} tokens`,
      icon: Coins,
      iconClass: "border-blue-500/25 bg-blue-500/10 text-blue-600 dark:text-blue-400",
    },
    {
      key: "input",
      label: "输入（未缓存）",
      value: formatTokens(totals.input_tokens),
      hint: `精确 ${formatInteger(totals.input_tokens)} tokens`,
      title: `${formatInteger(totals.input_tokens)} tokens`,
      icon: ArrowDownToLine,
      iconClass: "border-sky-500/25 bg-sky-500/10 text-sky-600 dark:text-sky-400",
    },
    {
      key: "output",
      label: "输出",
      value: formatTokens(totals.output_tokens),
      hint: `精确 ${formatInteger(totals.output_tokens)} tokens`,
      title: `${formatInteger(totals.output_tokens)} tokens`,
      icon: ArrowUpFromLine,
      iconClass: "border-amber-500/25 bg-amber-500/10 text-amber-600 dark:text-amber-400",
    },
    {
      key: "cache-read",
      label: "缓存读",
      value: formatTokens(totals.cache_read_input_tokens),
      hint: `精确 ${formatInteger(totals.cache_read_input_tokens)} tokens`,
      title: `${formatInteger(totals.cache_read_input_tokens)} tokens`,
      icon: Database,
      iconClass: "border-emerald-500/25 bg-emerald-500/10 text-emerald-600 dark:text-emerald-400",
    },
    {
      key: "cache-write",
      label: "缓存写",
      value: formatTokens(totals.cache_creation_input_tokens),
      hint: `精确 ${formatInteger(totals.cache_creation_input_tokens)} tokens`,
      title: `${formatInteger(totals.cache_creation_input_tokens)} tokens`,
      icon: HardDrive,
      iconClass: "border-violet-500/25 bg-violet-500/10 text-violet-600 dark:text-violet-400",
    },
    {
      key: "calls",
      label: "调用次数",
      value: formatInteger(totals.calls),
      hint: "成功模型响应次数",
      title: `${formatInteger(totals.calls)} 次调用`,
      icon: Activity,
      iconClass: "border-border bg-muted/60 text-foreground",
    },
    {
      key: "cache-hit-rate",
      label: "缓存命中率",
      value: formatCacheHitRate(totals.cache_hit_rate),
      hint: "缓存读 / 全部输入 Token",
      title: `缓存命中率 ${formatCacheHitRate(totals.cache_hit_rate)}`,
      icon: Percent,
      iconClass: "border-teal-500/25 bg-teal-500/10 text-teal-600 dark:text-teal-400",
      valueClass: "text-teal-700 dark:text-teal-300",
    },
  ];
}

export function UsageKpiCards({ totals, loading }: { totals: UsageTotals | null; loading: boolean }) {
  const cards = totals
    ? buildCards(totals)
    : buildCards({
        calls: 0,
        input_tokens: 0,
        output_tokens: 0,
        cache_read_input_tokens: 0,
        cache_creation_input_tokens: 0,
        total_tokens: 0,
        cache_hit_rate: 0,
      });

  return (
    <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-4 xl:grid-cols-7" data-testid="usage-kpi-cards">
      {cards.map((card) => {
        const Icon = card.icon;
        return (
          <Card key={card.key} className="gap-0 rounded-xl py-0 shadow-xs" data-testid={`usage-kpi-${card.key}`}>
            <div className="flex items-center justify-between gap-2 px-4 pt-3.5">
              <span className="truncate text-xs font-medium text-muted-foreground">{card.label}</span>
              <span
                className={cn("flex size-7 shrink-0 items-center justify-center rounded-lg border", card.iconClass)}
              >
                <Icon className="size-3.5" aria-hidden="true" />
              </span>
            </div>
            <div className="px-4 pb-3.5">
              <div
                className={cn("text-2xl font-semibold tabular-nums tracking-tight", card.valueClass)}
                title={loading ? undefined : card.title}
                data-testid={`usage-kpi-value-${card.key}`}
              >
                {loading ? <Skeleton className="h-7 w-16" /> : card.value}
              </div>
              <div className="mt-1 truncate text-[11px] text-muted-foreground" title={loading ? undefined : card.hint}>
                {loading ? <Skeleton className="h-3.5 w-24" /> : card.hint}
              </div>
            </div>
          </Card>
        );
      })}
    </div>
  );
}
