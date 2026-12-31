"use client";

import { ChevronRight } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { formatDateTime } from "@/lib/format";
import {
  formatInterceptOperation,
  type InterceptItem,
  type InterceptLevel,
  type InterceptOutcome,
  interceptActionLabel,
  interceptCategoryLabel,
  interceptLevelLabel,
  interceptOutcomeLabel,
} from "@/lib/intercepts";
import { cn } from "@/lib/utils";

const OUTCOME_BADGE_CLASSES: Record<InterceptOutcome, string> = {
  pending: "border-amber-500/30 bg-amber-500/10 text-amber-700 dark:text-amber-300",
  allowed: "border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300",
  denied: "border-destructive/30 bg-destructive/10 text-destructive",
  timeout: "border-rose-500/30 bg-rose-500/10 text-rose-700 dark:text-rose-300",
  cancelled: "border-border/60 bg-muted/40 text-muted-foreground",
};

const LEVEL_BADGE_CLASSES: Record<InterceptLevel, string> = {
  high: "border-destructive/30 bg-destructive/10 text-destructive",
  medium: "border-amber-500/30 bg-amber-500/10 text-amber-800 dark:text-amber-200",
  uncertain: "border-sky-500/30 bg-sky-500/10 text-sky-700 dark:text-sky-300",
};

export function InterceptRow({
  item,
  expanded,
  onToggle,
}: {
  item: InterceptItem;
  expanded: boolean;
  onToggle: () => void;
}) {
  const details: Array<{ label: string; value: string; mono?: boolean }> = [
    { label: "工具名", value: item.tool ?? "—", mono: true },
    { label: "会话", value: item.session_id ?? "—", mono: true },
    { label: "任务", value: item.task_id ?? "—", mono: true },
    { label: "决定人", value: item.actor ?? "—" },
    {
      label: "决定时间",
      value: item.decided_at !== null ? formatDateTime(item.decided_at) : "—",
      mono: true,
    },
  ];
  if (item.channel) details.push({ label: "渠道", value: item.channel, mono: true });
  if (item.action) details.push({ label: "处理方式", value: interceptActionLabel(item.action) });
  if (item.decision) details.push({ label: "审批决定", value: item.decision, mono: true });

  return (
    <li data-testid={`intercept-row-${item.id}`} className={cn(expanded && "bg-muted/10")}>
      <button
        type="button"
        onClick={onToggle}
        aria-expanded={expanded}
        data-testid={`intercept-row-toggle-${item.id}`}
        className="flex w-full items-start gap-2 px-4 py-3 text-left transition-colors hover:bg-muted/25 focus-visible:bg-muted/30 focus-visible:outline-none"
      >
        <ChevronRight
          className={cn(
            "mt-0.5 size-icon shrink-0 text-muted-foreground transition-transform",
            expanded && "rotate-90",
          )}
          aria-hidden="true"
        />
        <div className="min-w-0 flex-1 space-y-1.5">
          <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
            <span
              className="font-mono text-[11px] whitespace-nowrap text-muted-foreground"
              data-testid={`intercept-time-${item.id}`}
            >
              {item.time !== null ? formatDateTime(item.time) : "—"}
            </span>
            <Badge
              variant="outline"
              className={cn("shrink-0 px-1.5 py-0 text-[10px] font-normal", LEVEL_BADGE_CLASSES[item.level])}
              data-testid={`intercept-level-${item.id}`}
              data-level={item.level}
            >
              {interceptLevelLabel(item.level)}
            </Badge>
            <Badge
              variant="outline"
              className="shrink-0 border-border/60 bg-background/60 px-1.5 py-0 text-[10px] font-normal text-muted-foreground"
              data-testid={`intercept-category-${item.id}`}
            >
              {interceptCategoryLabel(item.category)}
            </Badge>
            <Badge
              variant="outline"
              className={cn("shrink-0 px-1.5 py-0 text-[10px] font-medium", OUTCOME_BADGE_CLASSES[item.outcome])}
              data-testid={`intercept-outcome-${item.id}`}
              data-outcome={item.outcome}
            >
              {interceptOutcomeLabel(item.outcome)}
            </Badge>
            {item.reused ? (
              <Badge
                variant="outline"
                className="shrink-0 border-emerald-500/30 bg-emerald-500/5 px-1.5 py-0 text-[10px] font-normal text-emerald-700 dark:text-emerald-300"
                data-testid={`intercept-reused-${item.id}`}
                title="沿用本会话之前的允许，不再弹出确认卡片"
              >
                沿用本会话允许
              </Badge>
            ) : null}
          </div>
          <p
            className="line-clamp-2 font-mono text-xs font-medium break-all whitespace-pre-wrap text-foreground"
            data-testid={`intercept-operation-${item.id}`}
          >
            {formatInterceptOperation(item.operation, false)}
          </p>
          <div className="flex flex-wrap gap-x-4 gap-y-1 text-[11px] text-muted-foreground">
            <span className="min-w-0 break-all" data-testid={`intercept-target-${item.id}`}>
              <span className="text-muted-foreground/80">目标：</span>
              <span className="font-mono text-foreground/80">{item.target || "—"}</span>
            </span>
            <span className="min-w-0 break-words" data-testid={`intercept-reason-${item.id}`}>
              <span className="text-muted-foreground/80">原因：</span>
              <span className="text-foreground/80">{item.reason || "—"}</span>
            </span>
          </div>
        </div>
      </button>
      {expanded ? (
        <div
          className="border-t border-border/40 bg-muted/10 px-4 py-3 pl-10"
          data-testid={`intercept-detail-${item.id}`}
        >
          <dl className="grid grid-cols-1 gap-x-6 gap-y-3 text-xs sm:grid-cols-2">
            <div className="min-w-0 space-y-1 sm:col-span-2">
              <dt className="text-muted-foreground">完整操作内容</dt>
              <dd className="min-w-0">
                <pre
                  className="scrollbar-thin max-h-80 overflow-auto rounded-sm bg-background/60 px-2.5 py-2 font-mono text-[11px] leading-relaxed break-words whitespace-pre-wrap text-foreground"
                  data-testid={`intercept-full-operation-${item.id}`}
                >
                  {formatInterceptOperation(item.operation, true)}
                </pre>
              </dd>
            </div>
            {details.map((field) => (
              <div key={field.label} className="min-w-0 space-y-0.5">
                <dt className="text-muted-foreground">{field.label}</dt>
                <dd
                  className={cn(
                    "break-words text-foreground/90",
                    field.mono && "font-mono text-[11px] break-all",
                    field.value === "—" && "text-muted-foreground",
                  )}
                >
                  {field.value}
                </dd>
              </div>
            ))}
          </dl>
        </div>
      ) : null}
    </li>
  );
}
