"use client";

import {
  Bot,
  ChevronDown,
  CircleAlert,
  ExternalLink,
  ListChecks,
  Loader2,
  ScrollText,
  SearchX,
  Square,
  Terminal,
} from "lucide-react";
import Link from "next/link";
import * as React from "react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Empty, EmptyContent, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from "@/components/ui/empty";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { formatTaskElapsed, formatTaskUsage, isTaskActive, shortSessionId, type TaskItem } from "@/lib/tasks";
import { cn } from "@/lib/utils";
import { TaskStatusBadge } from "./task-status-badge";

export interface TaskListTableProps {
  tasks: TaskItem[];
  totalCount: number;
  now: number;
  stoppingIds: Record<string, boolean>;
  hasActiveFilters: boolean;
  onClearFilters: () => void;
  onOpenLog: (task: TaskItem) => void;
  onStopTask: (task: TaskItem) => void;
}

export function TaskListTable({
  tasks,
  totalCount,
  now,
  stoppingIds,
  hasActiveFilters,
  onClearFilters,
  onOpenLog,
  onStopTask,
}: TaskListTableProps) {
  const [expandedErrors, setExpandedErrors] = React.useState<Record<string, boolean>>({});

  if (tasks.length === 0) {
    if (totalCount > 0 || hasActiveFilters) {
      return (
        <Empty className="p-8 md:p-12" data-testid="tasks-empty-filtered">
          <EmptyHeader>
            <EmptyMedia variant="icon">
              <SearchX />
            </EmptyMedia>
            <EmptyTitle>没有符合筛选条件的任务</EmptyTitle>
            <EmptyDescription>试试调整类型、状态筛选条件或搜索关键词。</EmptyDescription>
          </EmptyHeader>
          <EmptyContent className="items-center">
            <Button type="button" variant="outline" size="sm" onClick={onClearFilters}>
              清除筛选条件
            </Button>
          </EmptyContent>
        </Empty>
      );
    }

    return (
      <Empty className="p-8 md:p-14" data-testid="tasks-empty">
        <EmptyHeader className="max-w-md">
          <EmptyMedia variant="icon">
            <ListChecks />
          </EmptyMedia>
          <EmptyTitle>当前没有后台任务</EmptyTitle>
          <EmptyDescription>
            在对话里让 Agent 后台启动 explore 子 Agent，或让它用 bash
            后台运行服务（run_in_background=true）即可在这里看到
          </EmptyDescription>
        </EmptyHeader>
        <EmptyContent className="items-center">
          <Button variant="outline" size="sm" asChild>
            <Link prefetch={false} href="/chat/">
              去对话发起任务
            </Link>
          </Button>
        </EmptyContent>
      </Empty>
    );
  }

  const toggleError = (id: string) => {
    setExpandedErrors((prev) => ({ ...prev, [id]: !prev[id] }));
  };

  return (
    <Table className="min-w-[980px] table-fixed" data-testid="tasks-table">
      <TableHeader>
        <TableRow className="hover:bg-transparent">
          <TableHead className="h-9 w-[92px] px-3 text-xs text-muted-foreground">类型</TableHead>
          <TableHead className="h-9 px-3 text-xs text-muted-foreground">描述 / 命令</TableHead>
          <TableHead className="h-9 w-[176px] px-3 text-xs text-muted-foreground">所属会话</TableHead>
          <TableHead className="h-9 w-[104px] px-3 text-xs text-muted-foreground">状态</TableHead>
          <TableHead className="h-9 w-[92px] px-3 text-right text-xs text-muted-foreground">运行时长</TableHead>
          <TableHead className="h-9 w-[136px] px-3 text-xs text-muted-foreground">轮次 / Tokens</TableHead>
          <TableHead className="h-9 w-[204px] px-3 text-right text-xs text-muted-foreground">操作</TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        {tasks.map((task) => {
          const active = isTaskActive(task.status);
          const stopping = Boolean(stoppingIds[task.id]);
          const errorExpanded = Boolean(expandedErrors[task.id]);
          const hasError = Boolean(task.error);
          const primaryText =
            task.kind === "bash" ? task.command || task.description || task.id : task.description || task.id;
          const secondaryText =
            task.kind === "bash" && task.description && task.description !== task.command
              ? task.description
              : task.cwd || task.id;

          return (
            <React.Fragment key={task.id}>
              <TableRow data-testid={`task-row-${task.id}`} data-task-kind={task.kind} data-task-status={task.status}>
                <TableCell className="px-3 py-2.5">
                  {task.kind === "bash" ? (
                    <Badge
                      variant="outline"
                      className="h-5 gap-1 rounded-md border-amber-500/25 bg-amber-500/[0.07] px-1.5 font-mono text-[11px] font-medium text-amber-700 dark:text-amber-400"
                    >
                      <Terminal className="size-3" aria-hidden="true" />
                      Bash
                    </Badge>
                  ) : (
                    <Badge
                      variant="outline"
                      className="h-5 gap-1 rounded-md border-blue-500/25 bg-blue-500/[0.07] px-1.5 text-[11px] font-medium text-blue-600 dark:text-blue-400"
                    >
                      <Bot className="size-3" aria-hidden="true" />
                      Agent
                    </Badge>
                  )}
                </TableCell>
                <TableCell className="whitespace-normal px-3 py-2.5">
                  <button
                    type="button"
                    onClick={() => onOpenLog(task)}
                    title={`点击查看详情与日志：${primaryText}`}
                    className="flex w-full items-center rounded-sm text-left outline-none hover:underline hover:decoration-dotted hover:underline-offset-4 focus-visible:ring-2 focus-visible:ring-ring/40"
                    data-testid={`task-open-${task.id}`}
                  >
                    {task.kind === "bash" ? (
                      <>
                        <span className="mr-1.5 shrink-0 font-mono text-xs text-muted-foreground/60 select-none">
                          $
                        </span>
                        <span className="min-w-0 flex-1 truncate font-mono text-xs text-foreground">{primaryText}</span>
                      </>
                    ) : (
                      <span className="min-w-0 flex-1 truncate text-[13px] text-foreground">{primaryText}</span>
                    )}
                  </button>
                  <div className="mt-0.5 flex items-center gap-2 text-[10px] text-muted-foreground/80">
                    <span className="max-w-full truncate">{secondaryText}</span>
                    {task.kind === "agent" && task.agent_type ? (
                      <span className="shrink-0 rounded border bg-muted/50 px-1 py-px text-[10px] text-muted-foreground">
                        {task.agent_type}
                      </span>
                    ) : null}
                  </div>
                  {hasError && task.error ? (
                    <button
                      type="button"
                      onClick={() => toggleError(task.id)}
                      aria-expanded={errorExpanded}
                      data-testid={`task-error-toggle-${task.id}`}
                      title="点击展开/收起完整错误信息"
                      className="mt-1 flex max-w-full items-center gap-1 text-left text-[11px] text-red-600 hover:underline dark:text-red-400"
                    >
                      <CircleAlert className="size-3 shrink-0" aria-hidden="true" />
                      <span className="min-w-0 truncate font-mono">{task.error}</span>
                      <ChevronDown
                        className={cn("size-3 shrink-0 transition-transform", errorExpanded && "rotate-180")}
                        aria-hidden="true"
                      />
                    </button>
                  ) : null}
                </TableCell>
                <TableCell className="px-3 py-2.5">
                  {task.session_id ? (
                    <div className="flex items-center gap-2">
                      <span className="font-mono text-xs text-muted-foreground" title={task.session_id}>
                        {shortSessionId(task.session_id)}
                      </span>
                      <Link
                        prefetch={false}
                        href={`/chat/?session=${encodeURIComponent(task.session_id)}`}
                        className="inline-flex items-center gap-0.5 text-xs text-primary hover:underline"
                        data-testid={`task-chat-link-${task.id}`}
                      >
                        去对话
                        <ExternalLink className="size-2.5" aria-hidden="true" />
                      </Link>
                    </div>
                  ) : (
                    <span className="text-xs text-muted-foreground/80">来自当前进程会话</span>
                  )}
                </TableCell>
                <TableCell className="px-3 py-2.5">
                  <TaskStatusBadge status={task.status} />
                </TableCell>
                <TableCell className="px-3 py-2.5 text-right">
                  <span className="font-mono text-xs tabular-nums" data-testid={`task-duration-${task.id}`}>
                    {formatTaskElapsed(task, now)}
                  </span>
                </TableCell>
                <TableCell className="px-3 py-2.5">
                  <span
                    className={cn(
                      "text-xs tabular-nums",
                      task.kind === "agent" ? "text-foreground/85" : "text-muted-foreground",
                    )}
                    data-testid={`task-usage-${task.id}`}
                  >
                    {formatTaskUsage(task)}
                  </span>
                </TableCell>
                <TableCell className="px-3 py-2.5 text-right">
                  <div className="flex items-center justify-end gap-1.5">
                    <Button
                      type="button"
                      variant="outline"
                      size="xs"
                      onClick={() => onOpenLog(task)}
                      data-testid={`task-log-btn-${task.id}`}
                      className="h-7 px-2.5 text-xs"
                    >
                      <ScrollText className="size-3" aria-hidden="true" />
                      日志/详情
                    </Button>
                    <Button
                      type="button"
                      variant="ghost"
                      size="xs"
                      disabled={!active || stopping}
                      onClick={() => onStopTask(task)}
                      title={active ? "停止该任务 / 进程" : "任务已结束，无需停止"}
                      data-testid={`task-stop-btn-${task.id}`}
                      className="h-7 px-2 text-xs text-muted-foreground hover:bg-destructive/10 hover:text-destructive disabled:opacity-40"
                    >
                      {stopping ? (
                        <Loader2 className="size-3 animate-spin" aria-hidden="true" />
                      ) : (
                        <Square className="size-2.5 fill-current" aria-hidden="true" />
                      )}
                      停止
                    </Button>
                  </div>
                </TableCell>
              </TableRow>
              {hasError && errorExpanded && task.error ? (
                <TableRow
                  key={`${task.id}-error`}
                  className="hover:bg-red-500/[0.06]"
                  data-testid={`task-error-row-${task.id}`}
                >
                  <TableCell colSpan={7} className="whitespace-normal bg-red-500/[0.04] px-4 py-2.5">
                    <pre className="font-mono text-xs leading-relaxed break-words whitespace-pre-wrap text-red-600 dark:text-red-400">
                      {task.error}
                    </pre>
                  </TableCell>
                </TableRow>
              ) : null}
            </React.Fragment>
          );
        })}
      </TableBody>
    </Table>
  );
}
