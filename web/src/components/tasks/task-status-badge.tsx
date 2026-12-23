"use client";

import { Circle, CircleCheck, CircleSlash, CircleX, Clock, Loader2 } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import type { TaskStatus } from "@/lib/tasks";
import { cn } from "@/lib/utils";

export function taskStatusLabel(status: TaskStatus): string {
  switch (status) {
    case "running":
      return "运行中";
    case "completed":
      return "已完成";
    case "failed":
      return "失败";
    case "killed":
      return "已停止";
    default:
      return "排队中";
  }
}

export function TaskStatusIcon({ status, className }: { status: TaskStatus; className?: string }) {
  switch (status) {
    case "running":
      return (
        <Loader2
          className={cn("shrink-0 animate-spin text-blue-500 dark:text-blue-400", className)}
          aria-label="运行中"
        />
      );
    case "completed":
      return (
        <CircleCheck className={cn("shrink-0 text-emerald-600 dark:text-emerald-400", className)} aria-label="已完成" />
      );
    case "failed":
      return <CircleX className={cn("shrink-0 text-red-500 dark:text-red-400", className)} aria-label="失败" />;
    case "killed":
      return (
        <CircleSlash className={cn("shrink-0 text-amber-600 dark:text-amber-400", className)} aria-label="已停止" />
      );
    default:
      return <Circle className={cn("shrink-0 text-muted-foreground/60", className)} aria-label="排队中" />;
  }
}

const badgeTone: Record<TaskStatus, string> = {
  running: "border-blue-500/30 bg-blue-500/10 text-blue-600 dark:border-blue-400/30 dark:text-blue-400",
  completed:
    "border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:border-emerald-400/25 dark:text-emerald-400",
  failed: "border-red-500/30 bg-red-500/10 text-red-600 dark:border-red-500/30 dark:text-red-400",
  killed: "border-amber-500/30 bg-amber-500/10 text-amber-700 dark:border-amber-500/25 dark:text-amber-400",
  pending: "border-border bg-muted/60 text-muted-foreground",
};

export function TaskStatusBadge({ status, className }: { status: TaskStatus; className?: string }) {
  return (
    <Badge
      variant="outline"
      className={cn(
        "h-5 gap-1 rounded-full px-2 text-[11px] font-medium whitespace-nowrap",
        badgeTone[status],
        className,
      )}
      data-testid={`task-status-badge-${status}`}
    >
      {status === "pending" ? (
        <Clock className="size-3 shrink-0" aria-hidden="true" />
      ) : (
        <TaskStatusIcon status={status} className="size-3" />
      )}
      {taskStatusLabel(status)}
    </Badge>
  );
}
