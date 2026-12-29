"use client";

import { Bot, CircleCheckBig, ListChecks, Terminal } from "lucide-react";
import { Card } from "@/components/ui/card";
import { type TaskItem, toEpochMs } from "@/lib/tasks";

export function TaskStatsBar({ tasks }: { tasks: TaskItem[] }) {
  const startOfToday = (() => {
    const d = new Date();
    return new Date(d.getFullYear(), d.getMonth(), d.getDate()).getTime();
  })();

  let runningAgents = 0;
  let runningBash = 0;
  let totalAgents = 0;
  let totalBash = 0;
  let todayCompleted = 0;
  let todayFailed = 0;
  const sessionIds = new Set<string>();

  for (const task of tasks) {
    if (task.session_id) sessionIds.add(task.session_id);
    if (task.kind === "agent") totalAgents += 1;
    else totalBash += 1;

    if (task.status === "running" && task.kind === "agent") runningAgents += 1;
    if (task.status === "running" && task.kind === "bash") runningBash += 1;

    if (task.status === "completed" || task.status === "failed") {
      const ts = task.ended_at ? toEpochMs(task.ended_at) : toEpochMs(task.started_at);
      if (ts >= startOfToday) {
        if (task.status === "completed") todayCompleted += 1;
        else todayFailed += 1;
      }
    }
  }

  const cards = [
    {
      key: "running-agents",
      label: "运行中子 Agent",
      value: runningAgents,
      hint: `共 ${totalAgents} 个子 Agent 任务`,
      icon: Bot,
      iconClass: "border-blue-500/25 bg-blue-500/10 text-blue-600 dark:text-blue-400",
      valueClass: runningAgents > 0 ? "text-blue-600 dark:text-blue-400" : "text-foreground",
    },
    {
      key: "running-bash",
      label: "运行中后台命令",
      value: runningBash,
      hint: `共 ${totalBash} 个后台 Bash 命令`,
      icon: Terminal,
      iconClass: "border-amber-500/25 bg-amber-500/10 text-amber-600 dark:text-amber-400",
      valueClass: runningBash > 0 ? "text-amber-600 dark:text-amber-400" : "text-foreground",
    },
    {
      key: "today-finished",
      label: "今日完成/失败",
      value: todayCompleted + todayFailed,
      hint: `完成 ${todayCompleted} · 失败 ${todayFailed}`,
      icon: CircleCheckBig,
      iconClass: "border-emerald-500/25 bg-emerald-500/10 text-emerald-600 dark:text-emerald-400",
      valueClass: "text-foreground",
    },
    {
      key: "total",
      label: "全部任务数",
      value: tasks.length,
      hint: `来自 ${sessionIds.size} 个会话`,
      icon: ListChecks,
      iconClass: "border-border bg-muted/60 text-foreground",
      valueClass: "text-foreground",
    },
  ];

  return (
    <div className="grid grid-cols-2 gap-3 lg:grid-cols-4" data-testid="tasks-stats-bar">
      {cards.map((card) => {
        const Icon = card.icon;
        return (
          <Card key={card.key} className="gap-0 py-0 shadow-xs" data-testid={`tasks-stat-card-${card.key}`}>
            <div className="flex items-center justify-between gap-2 px-4 pt-4">
              <span className="truncate text-xs font-medium text-muted-foreground">{card.label}</span>
              <span
                className={`flex size-icon-lg shrink-0 items-center justify-center rounded-sm border ${card.iconClass}`}
              >
                <Icon className="size-icon" aria-hidden="true" />
              </span>
            </div>
            <div className="px-4 pb-4">
              <div
                className={`text-2xl font-semibold tabular-nums tracking-tight ${card.valueClass}`}
                data-testid={`tasks-stat-${card.key}`}
              >
                {card.value}
              </div>
              <p className="mt-1 truncate text-[11px] text-muted-foreground">{card.hint}</p>
            </div>
          </Card>
        );
      })}
    </div>
  );
}
