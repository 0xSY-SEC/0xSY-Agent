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
  /** Hero cards span two columns so labels and exact token counts never truncate. */
  wide?: boolean;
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
      wide: true,
    },
    {
      key: "input",
      label: "输入（未缓存）",
      value: formatTokens(totals.input_tokens),
      hint: `精确 ${formatInteger(totals.input_tokens)} tokens`,
      title: `${formatInteger(totals.input_tokens)} tokens`,
      icon: ArrowDownToLine,
    },
    {
      key: "output",
      label: "输出",
      value: formatTokens(totals.output_tokens),
      hint: `精确 ${formatInteger(totals.output_tokens)} tokens`,
      title: `${formatInteger(totals.output_tokens)} tokens`,
      icon: ArrowUpFromLine,
    },
    {
      key: "cache-read",
      label: "缓存读",
      value: formatTokens(totals.cache_read_input_tokens),
      hint: `精确 ${formatInteger(totals.cache_read_input_tokens)} tokens`,
      title: `${formatInteger(totals.cache_read_input_tokens)} tokens`,
      icon: Database,
    },
    {
      key: "cache-write",
      label: "缓存写",
      value: formatTokens(totals.cache_creation_input_tokens),
      hint: `精确 ${formatInteger(totals.cache_creation_input_tokens)} tokens`,
      title: `${formatInteger(totals.cache_creation_input_tokens)} tokens`,
      icon: HardDrive,
    },
    {
      key: "calls",
      label: "调用次数",
      value: formatInteger(totals.calls),
      hint: "成功模型响应次数",
      title: `${formatInteger(totals.calls)} 次调用`,
      icon: Activity,
    },
    {
      key: "cache-hit-rate",
      label: "缓存命中率",
      value: formatCacheHitRate(totals.cache_hit_rate),
      hint: "缓存读 / 全部输入 Token",
      title: `缓存命中率 ${formatCacheHitRate(totals.cache_hit_rate)}`,
      icon: Percent,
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
    <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-4" data-testid="usage-kpi-cards">
      {cards.map((card) => {
        const Icon = card.icon;
        return (
          <Card
            key={card.key}
            className={cn("min-w-0 gap-0 py-0 shadow-xs", card.wide && "col-span-2")}
            data-testid={`usage-kpi-${card.key}`}
          >
            <div className="flex items-center justify-between gap-2 px-4 pt-4">
              <span className="min-w-0 truncate text-xs font-medium text-muted-foreground">{card.label}</span>
              <span className="flex size-icon-lg shrink-0 items-center justify-center rounded-sm border border-border bg-muted/50 text-foreground">
                <Icon className="size-icon" aria-hidden="true" />
              </span>
            </div>
            <div className="min-w-0 px-4 pb-4">
              <div
                className="text-xl leading-tight font-semibold tracking-tight break-words tabular-nums sm:text-2xl"
                title={loading ? undefined : card.title}
                data-testid={`usage-kpi-value-${card.key}`}
              >
                {loading ? <Skeleton className="h-control-sm w-16" /> : card.value}
              </div>
              <div
                className="mt-1 text-[11px] leading-snug break-words text-muted-foreground"
                title={loading ? undefined : card.hint}
              >
                {loading ? <Skeleton className="h-4 w-24" /> : card.hint}
              </div>
            </div>
          </Card>
        );
      })}
    </div>
  );
}
