"use client";

import * as React from "react";
import { Card } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { formatTokens } from "@/lib/format";
import { formatInteger, type UsageDayRow } from "@/lib/usage";
import { cn } from "@/lib/utils";

interface TrendSegment {
  key: string;
  label: string;
  value: number;
  barClass: string;
  dotClass: string;
}

const Y_LEVELS = [0, 25, 50, 75, 100] as const;

function dayTotal(day: UsageDayRow): number {
  return day.input_tokens + day.output_tokens + day.cache_read_input_tokens + day.cache_creation_input_tokens;
}

function segmentsFor(day: UsageDayRow): TrendSegment[] {
  return [
    {
      key: "output",
      label: "输出",
      value: day.output_tokens,
      barClass: "bg-amber-500/90 dark:bg-amber-400/80",
      dotClass: "bg-amber-500",
    },
    {
      key: "cache-write",
      label: "缓存写",
      value: day.cache_creation_input_tokens,
      barClass: "bg-violet-500/90 dark:bg-violet-400/80",
      dotClass: "bg-violet-500",
    },
    {
      key: "cache-read",
      label: "缓存读",
      value: day.cache_read_input_tokens,
      barClass: "bg-emerald-500/90 dark:bg-emerald-400/80",
      dotClass: "bg-emerald-500",
    },
    {
      key: "input",
      label: "输入",
      value: day.input_tokens,
      barClass: "bg-sky-500/90 dark:bg-sky-400/80",
      dotClass: "bg-sky-500",
    },
  ].filter((segment) => segment.value > 0);
}

function shortDay(day: string): string {
  return day.length >= 10 ? day.slice(5) : day;
}

function dayAriaLabel(day: UsageDayRow): string {
  return `${day.day}：总 ${formatInteger(dayTotal(day))} tokens，输入 ${formatInteger(day.input_tokens)}，缓存读 ${formatInteger(day.cache_read_input_tokens)}，缓存写 ${formatInteger(day.cache_creation_input_tokens)}，输出 ${formatInteger(day.output_tokens)}，调用 ${formatInteger(day.calls)} 次`;
}

export function UsageTrendChart({ days, loading }: { days: UsageDayRow[]; loading: boolean }) {
  const [hoveredDay, setHoveredDay] = React.useState<string | null>(null);
  const [pinnedDay, setPinnedDay] = React.useState<string | null>(null);

  const maxTotal = React.useMemo(() => Math.max(1, ...days.map((day) => dayTotal(day))), [days]);
  const hasCacheWrite = React.useMemo(() => days.some((day) => day.cache_creation_input_tokens > 0), [days]);

  // A pinned day that disappears from the new date range must not keep the fixed badge on the
  // fallback day.
  React.useEffect(() => {
    if (pinnedDay && !days.some((day) => day.day === pinnedDay)) setPinnedDay(null);
  }, [days, pinnedDay]);
  const selectedDay = hoveredDay ?? pinnedDay;
  const active = days.find((day) => day.day === selectedDay) ?? days[days.length - 1] ?? null;
  const labelEvery = days.length <= 14 ? 1 : Math.ceil(days.length / 10);

  const yTicks = React.useMemo(
    () =>
      Y_LEVELS.map((level) => ({
        level,
        label: level === 0 ? "0" : formatTokens(Math.round((maxTotal * level) / 100)),
      })),
    [maxTotal],
  );

  const legend: { key: string; label: string; dotClass: string }[] = [
    { key: "input", label: "输入（未缓存）", dotClass: "bg-sky-500" },
    { key: "cache-read", label: "缓存读", dotClass: "bg-emerald-500" },
    ...(hasCacheWrite ? [{ key: "cache-write", label: "缓存写", dotClass: "bg-violet-500" }] : []),
    { key: "output", label: "输出", dotClass: "bg-amber-500" },
  ];

  return (
    <Card className="gap-0 overflow-hidden py-0 shadow-xs" data-testid="usage-trend-card">
      <div className="flex flex-col gap-3 border-b px-4 py-3">
        <div className="flex flex-wrap items-start justify-between gap-2">
          <div className="min-w-0">
            <h2 className="text-sm font-semibold">每日趋势</h2>
            <p className="text-xs text-muted-foreground">
              按天堆叠输入（未缓存）、缓存读、缓存写与输出 Token，悬停或点击柱子查看当天明细。
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-muted-foreground">
            {legend.map((item) => (
              <span key={item.key} className="inline-flex items-center gap-2">
                <span className={cn("size-2 rounded-full", item.dotClass)} aria-hidden="true" />
                {item.label}
              </span>
            ))}
          </div>
        </div>
        {!loading && active ? (
          <div
            className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs"
            data-testid="usage-trend-detail"
            aria-live="polite"
          >
            <span className="font-medium tabular-nums">{active.day}</span>
            {pinnedDay && pinnedDay === active.day && !hoveredDay ? (
              <span className="rounded-xs border border-border bg-muted/50 px-2 py-1 text-[10px] text-muted-foreground">
                已固定 · 再次点击取消
              </span>
            ) : null}
            <span className="text-muted-foreground">
              总计{" "}
              <span
                className="font-medium text-foreground tabular-nums"
                title={`${formatInteger(dayTotal(active))} tokens`}
              >
                {formatTokens(dayTotal(active))}
              </span>
            </span>
            <span className="text-muted-foreground">
              输入 <span className="tabular-nums text-foreground">{formatTokens(active.input_tokens)}</span>
            </span>
            <span className="text-muted-foreground">
              缓存读{" "}
              <span className="tabular-nums text-foreground">{formatTokens(active.cache_read_input_tokens)}</span>
            </span>
            <span className="text-muted-foreground">
              缓存写{" "}
              <span className="tabular-nums text-foreground">{formatTokens(active.cache_creation_input_tokens)}</span>
            </span>
            <span className="text-muted-foreground">
              输出 <span className="tabular-nums text-foreground">{formatTokens(active.output_tokens)}</span>
            </span>
            <span className="text-muted-foreground">
              调用 <span className="tabular-nums text-foreground">{formatInteger(active.calls)}</span>
            </span>
          </div>
        ) : null}
      </div>

      {loading ? (
        <div className="p-4">
          <Skeleton className="h-[228px] w-full" />
        </div>
      ) : days.length === 0 ? (
        <div className="flex h-[228px] items-center justify-center px-4 text-xs text-muted-foreground">
          所选时间范围内暂无每日趋势数据
        </div>
      ) : (
        <div className="px-4 pt-4 pb-3">
          <div className="overflow-x-auto">
            <div className="flex min-w-[580px] gap-2 py-2">
              <div className="relative h-[228px] w-11 shrink-0" aria-hidden="true">
                {yTicks.map((tick) => (
                  <span
                    key={tick.level}
                    data-testid={`usage-trend-y-${tick.level}`}
                    className="absolute right-0 translate-y-1/2 text-[10px] leading-none tabular-nums text-muted-foreground"
                    style={{ bottom: `${tick.level}%` }}
                  >
                    {tick.label}
                  </span>
                ))}
              </div>
              <div className="relative h-[228px] min-w-0 flex-1">
                <div className="pointer-events-none absolute inset-x-0 top-0 bottom-5">
                  {[0, 25, 50, 75].map((level) => (
                    <div
                      key={level}
                      className="absolute inset-x-0 border-t border-dashed border-border/60"
                      style={{ bottom: `${level}%` }}
                      aria-hidden="true"
                    />
                  ))}
                </div>
                <div className="relative flex h-full items-stretch gap-1">
                  {days.map((day, index) => {
                    const total = dayTotal(day);
                    const heightPct = total > 0 ? Math.max((total / maxTotal) * 100, 1.5) : 0;
                    const segments = segmentsFor(day);
                    const isActive = selectedDay === day.day;
                    const isPinned = pinnedDay === day.day;
                    const showLabel = index % labelEvery === 0 || index === days.length - 1;
                    return (
                      <button
                        key={day.day}
                        type="button"
                        onMouseEnter={() => setHoveredDay(day.day)}
                        onMouseLeave={() => setHoveredDay((current) => (current === day.day ? null : current))}
                        onFocus={() => setHoveredDay(day.day)}
                        onBlur={() => setHoveredDay((current) => (current === day.day ? null : current))}
                        onClick={() => setPinnedDay((current) => (current === day.day ? null : day.day))}
                        aria-pressed={isPinned}
                        aria-label={dayAriaLabel(day)}
                        title={dayAriaLabel(day)}
                        data-testid={`usage-trend-col-${day.day}`}
                        data-active={isActive ? "true" : undefined}
                        className={cn(
                          "group flex h-full min-w-0 flex-1 flex-col items-center gap-1 rounded-sm px-1 pt-1 outline-none focus-visible:ring-2 focus-visible:ring-ring/40 transition-colors",
                          isActive ? "bg-accent/60" : "hover:bg-accent/30",
                        )}
                      >
                        <span className="relative flex min-h-0 w-full flex-1 items-end justify-center">
                          <span
                            className={cn(
                              "absolute bottom-0 left-1/2 flex w-full max-w-10 -translate-x-1/2 flex-col overflow-hidden rounded-t-xs transition-opacity",
                              isActive ? "opacity-100" : "opacity-85 group-hover:opacity-100",
                            )}
                            style={{ height: `${heightPct}%` }}
                          >
                            {segments.map((segment) => (
                              <span
                                key={segment.key}
                                className={cn("block w-full shrink-0", segment.barClass)}
                                style={{ flexGrow: segment.value, flexBasis: 0, minHeight: 1 }}
                              />
                            ))}
                          </span>
                        </span>
                        <span className="flex h-4 items-center justify-center text-[10px] tabular-nums text-muted-foreground">
                          {showLabel ? shortDay(day.day) : ""}
                        </span>
                      </button>
                    );
                  })}
                </div>
              </div>
            </div>
          </div>
        </div>
      )}
    </Card>
  );
}
