"use client";

import {
  ArrowDown,
  ArrowUp,
  ArrowUpDown,
  Bot,
  ChevronDown,
  ChevronLeft,
  ChevronRight,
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
import { ProjectTag } from "@/components/projects/project-filter";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Empty, EmptyContent, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from "@/components/ui/empty";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { useTicker } from "@/hooks/use-ticker";
import {
  formatTaskElapsed,
  formatTaskUsage,
  getTaskElapsedMs,
  isTaskActive,
  shortSessionId,
  type TaskItem,
  type TaskKind,
  type TaskStatus,
} from "@/lib/tasks";
import { cn } from "@/lib/utils";
import { TaskStatusBadge } from "./task-status-badge";

export interface TaskListTableProps {
  tasks: TaskItem[];
  totalCount: number;
  stoppingIds: Record<string, boolean>;
  hasActiveFilters: boolean;
  /** 全部项目 view: show the owning project (or 未归属) under the session column. */
  showProjectTags?: boolean;
  onClearFilters: () => void;
  onOpenLog: (task: TaskItem) => void;
  onStopTask: (task: TaskItem) => void;
}

/** Rows per page; keeps large boards (80+ tasks) light in the DOM. */
const PAGE_SIZE = 20;

type TaskSortKey = "default" | "kind" | "status" | "duration" | "usage";
type SortDir = "asc" | "desc";

const STATUS_ORDER: Record<TaskStatus, number> = {
  running: 0,
  pending: 1,
  failed: 2,
  killed: 3,
  completed: 4,
};

const SORT_LABELS: Record<TaskSortKey, string> = {
  default: "默认顺序",
  kind: "类型",
  status: "状态",
  duration: "运行时长",
  usage: "轮次 / Tokens",
};

const MOBILE_LAYOUT_QUERY = "(max-width: 1023px)";

/** Below `lg` (sidebar becomes a drawer) the table switches to a card list so stop/log stay reachable. */
function useNarrowTaskLayout(): boolean {
  const [narrow, setNarrow] = React.useState(false);
  React.useEffect(() => {
    const mql = window.matchMedia(MOBILE_LAYOUT_QUERY);
    const onChange = () => setNarrow(mql.matches);
    mql.addEventListener("change", onChange);
    setNarrow(mql.matches);
    return () => mql.removeEventListener("change", onChange);
  }, []);
  return narrow;
}

function taskPrimaryText(task: TaskItem): string {
  return task.kind === "bash" ? task.command || task.description || task.id : task.description || task.id;
}

function taskSecondaryText(task: TaskItem): string {
  return task.kind === "bash" && task.description && task.description !== task.command
    ? task.description
    : task.cwd || task.id;
}

function taskUsageScore(task: TaskItem): number {
  return (task.turns || 0) * 1_000_000_000 + task.input_tokens + task.output_tokens;
}

function compareTasks(a: TaskItem, b: TaskItem, key: TaskSortKey, dir: SortDir, nowMs: number): number {
  const sign = dir === "asc" ? 1 : -1;
  switch (key) {
    case "kind":
      return sign * a.kind.localeCompare(b.kind);
    case "status":
      return sign * (STATUS_ORDER[a.status] - STATUS_ORDER[b.status]);
    case "duration":
      return sign * (getTaskElapsedMs(a, nowMs) - getTaskElapsedMs(b, nowMs));
    case "usage":
      return sign * (taskUsageScore(a) - taskUsageScore(b));
    default:
      return 0;
  }
}

function KindBadge({ kind }: { kind: TaskKind }) {
  return kind === "bash" ? (
    <Badge
      variant="outline"
      className="border-amber-500/25 bg-amber-500/[0.07] font-mono text-[11px] font-medium text-amber-700 dark:text-amber-400"
    >
      <Terminal className="size-icon" aria-hidden="true" />
      Bash
    </Badge>
  ) : (
    <Badge
      variant="outline"
      className="border-blue-500/25 bg-blue-500/[0.07] text-[11px] font-medium text-blue-600 dark:text-blue-400"
    >
      <Bot className="size-icon" aria-hidden="true" />
      Agent
    </Badge>
  );
}

function SessionInfo({ task, showProjectTag }: { task: TaskItem; showProjectTag: boolean }) {
  return (
    <>
      {task.session_id ? (
        <div className="flex min-w-0 items-center gap-2">
          <span className="font-mono text-xs text-muted-foreground" title={task.session_id}>
            {shortSessionId(task.session_id)}
          </span>
          <Link
            prefetch={false}
            href={`/chat/?session=${encodeURIComponent(task.session_id)}`}
            className="inline-flex items-center gap-1 text-xs text-primary hover:underline"
            data-testid={`task-chat-link-${task.id}`}
            onClick={(event) => event.stopPropagation()}
          >
            去对话
            <ExternalLink className="size-icon shrink-0" aria-hidden="true" />
          </Link>
        </div>
      ) : (
        <span className="text-xs text-muted-foreground/80">来自当前进程会话</span>
      )}
      {showProjectTag ? <ProjectTag projectId={task.project_id} className="mt-1 text-[10px]" /> : null}
    </>
  );
}

function TaskErrorToggle({ task, expanded, onToggle }: { task: TaskItem; expanded: boolean; onToggle: () => void }) {
  if (!task.error) return null;
  return (
    <button
      type="button"
      onClick={(event) => {
        event.stopPropagation();
        onToggle();
      }}
      aria-expanded={expanded}
      data-testid={`task-error-toggle-${task.id}`}
      title="点击展开/收起完整错误信息"
      className="mt-1 flex max-w-full items-center gap-1 text-left text-[11px] text-red-600 hover:underline dark:text-red-400"
    >
      <CircleAlert className="size-icon shrink-0" aria-hidden="true" />
      <span className="min-w-0 truncate font-mono">{task.error}</span>
      <ChevronDown
        className={cn("size-icon shrink-0 transition-transform", expanded && "rotate-180")}
        aria-hidden="true"
      />
    </button>
  );
}

function TaskActions({
  task,
  active,
  stopping,
  onOpenLog,
  onStopTask,
}: {
  task: TaskItem;
  active: boolean;
  stopping: boolean;
  onOpenLog: (task: TaskItem) => void;
  onStopTask: (task: TaskItem) => void;
}) {
  return (
    <>
      <Button
        type="button"
        variant="outline"
        size="xs"
        onClick={(event) => {
          event.stopPropagation();
          onOpenLog(task);
        }}
        data-testid={`task-log-btn-${task.id}`}
        className="h-control-sm gap-1 px-3 text-xs"
      >
        <ScrollText className="size-icon" aria-hidden="true" />
        日志/详情
      </Button>
      <Link
        href={`/logs?task_id=${encodeURIComponent(task.id)}&task_name=${encodeURIComponent(taskPrimaryText(task))}`}
        prefetch={false}
        onClick={(event) => event.stopPropagation()}
        title="在日志中心查看该任务日志"
        aria-label="在日志中心查看该任务日志"
        data-testid={`task-log-center-link-${task.id}`}
        className="inline-flex h-control-sm shrink-0 items-center justify-center gap-1 rounded-md px-2 text-xs text-muted-foreground transition-colors hover:bg-accent hover:text-foreground"
      >
        <ExternalLink className="size-icon" aria-hidden="true" />
        任务日志
      </Link>
      <Button
        type="button"
        variant="ghost"
        size="xs"
        disabled={!active || stopping}
        onClick={(event) => {
          event.stopPropagation();
          onStopTask(task);
        }}
        title={active ? "停止该任务 / 进程" : "任务已结束，无需停止"}
        data-testid={`task-stop-btn-${task.id}`}
        className="h-control-sm px-2 text-xs text-muted-foreground hover:bg-destructive/10 hover:text-destructive disabled:opacity-40"
      >
        {stopping ? (
          <Loader2 className="size-icon animate-spin" aria-hidden="true" />
        ) : (
          <Square className="size-icon fill-current" aria-hidden="true" />
        )}
        停止
      </Button>
    </>
  );
}

interface TaskRowProps {
  task: TaskItem;
  stopping: boolean;
  errorExpanded: boolean;
  showProjectTag: boolean;
  onToggleError: (id: string) => void;
  onOpenLog: (task: TaskItem) => void;
  onStopTask: (task: TaskItem) => void;
}

function rowActivationGuard(event: React.MouseEvent | React.KeyboardEvent): boolean {
  const target = event.target as HTMLElement | null;
  return Boolean(target?.closest("button, a, input, select, textarea"));
}

const TaskTableRow = React.memo(function TaskTableRow({
  task,
  stopping,
  errorExpanded,
  showProjectTag,
  onToggleError,
  onOpenLog,
  onStopTask,
}: TaskRowProps) {
  const active = isTaskActive(task.status);
  // Only active rows tick once per second; terminal rows freeze their elapsed label.
  const now = useTicker(active);
  const hasError = Boolean(task.error);
  const primaryText = taskPrimaryText(task);
  const secondaryText = taskSecondaryText(task);

  return (
    <React.Fragment>
      <TableRow
        data-testid={`task-row-${task.id}`}
        data-task-kind={task.kind}
        data-task-status={task.status}
        data-project-id={task.project_id ?? undefined}
        onClick={(event) => {
          if (rowActivationGuard(event)) return;
          onOpenLog(task);
        }}
        className="cursor-pointer"
        title="点击行打开日志与详情"
      >
        <TableCell className="px-3 py-3">
          <KindBadge kind={task.kind} />
        </TableCell>
        <TableCell className="whitespace-normal px-3 py-3">
          <button
            type="button"
            onClick={(event) => {
              event.stopPropagation();
              onOpenLog(task);
            }}
            title={`点击查看详情与日志：${primaryText}`}
            className="flex w-full items-center gap-2 rounded-sm text-left outline-none hover:underline hover:decoration-dotted hover:underline-offset-4 focus-visible:ring-2 focus-visible:ring-ring/40"
            data-testid={`task-open-${task.id}`}
          >
            {task.kind === "bash" ? (
              <>
                <span className="shrink-0 font-mono text-xs text-muted-foreground/60 select-none">$</span>
                <span className="min-w-0 flex-1 truncate font-mono text-xs text-foreground">{primaryText}</span>
              </>
            ) : (
              <span className="min-w-0 flex-1 truncate text-[13px] text-foreground">{primaryText}</span>
            )}
          </button>
          <div className="mt-1 flex items-center gap-2 text-[10px] text-muted-foreground/80">
            <span className="max-w-full truncate">{secondaryText}</span>
            {task.kind === "agent" && task.agent_type ? (
              <span className="shrink-0 rounded-xs border bg-muted/50 px-1 py-px text-[10px] text-muted-foreground">
                {task.agent_type}
              </span>
            ) : null}
          </div>
          <TaskErrorToggle task={task} expanded={errorExpanded} onToggle={() => onToggleError(task.id)} />
        </TableCell>
        <TableCell className="px-3 py-3">
          <SessionInfo task={task} showProjectTag={showProjectTag} />
        </TableCell>
        <TableCell className="px-3 py-3">
          <TaskStatusBadge status={task.status} />
        </TableCell>
        <TableCell className="px-3 py-3 text-right">
          <span className="font-mono text-xs tabular-nums" data-testid={`task-duration-${task.id}`}>
            {formatTaskElapsed(task, now)}
          </span>
        </TableCell>
        <TableCell className="px-3 py-3 text-right">
          <span
            className={cn(
              "font-mono text-xs tabular-nums whitespace-nowrap",
              task.kind === "agent" ? "text-foreground/85" : "text-muted-foreground",
            )}
            data-testid={`task-usage-${task.id}`}
          >
            {formatTaskUsage(task)}
          </span>
        </TableCell>
        <TableCell className="sticky right-0 z-10 bg-background/95 px-3 py-3 text-right shadow-[-8px_0_12px_-12px_rgba(0,0,0,0.45)] backdrop-blur-sm">
          <div className="flex items-center justify-end gap-2">
            <TaskActions
              task={task}
              active={active}
              stopping={stopping}
              onOpenLog={onOpenLog}
              onStopTask={onStopTask}
            />
          </div>
        </TableCell>
      </TableRow>
      {hasError && errorExpanded && task.error ? (
        <TableRow
          key={`${task.id}-error`}
          className="hover:bg-red-500/[0.06]"
          data-testid={`task-error-row-${task.id}`}
        >
          <TableCell colSpan={7} className="whitespace-normal bg-red-500/[0.04] px-4 py-3">
            <pre className="font-mono text-xs leading-relaxed break-words whitespace-pre-wrap text-red-600 dark:text-red-400">
              {task.error}
            </pre>
          </TableCell>
        </TableRow>
      ) : null}
    </React.Fragment>
  );
});

const TaskCard = React.memo(function TaskCard({
  task,
  stopping,
  errorExpanded,
  showProjectTag,
  onToggleError,
  onOpenLog,
  onStopTask,
}: TaskRowProps) {
  const active = isTaskActive(task.status);
  const now = useTicker(active);
  const primaryText = taskPrimaryText(task);
  const secondaryText = taskSecondaryText(task);
  const hasError = Boolean(task.error);

  return (
    // biome-ignore lint/a11y/useSemanticElements: card is clickable as a whole and contains nested action buttons
    <div
      data-testid={`task-row-${task.id}`}
      data-task-kind={task.kind}
      data-task-status={task.status}
      data-project-id={task.project_id ?? undefined}
      role="button"
      tabIndex={0}
      onClick={(event) => {
        if (rowActivationGuard(event)) return;
        onOpenLog(task);
      }}
      onKeyDown={(event) => {
        if (event.target !== event.currentTarget) return;
        if (event.key !== "Enter" && event.key !== " ") return;
        event.preventDefault();
        onOpenLog(task);
      }}
      className="cursor-pointer space-y-2 px-3 py-3 outline-none transition-colors hover:bg-accent/30 focus-visible:bg-accent/40"
      title="点击卡片打开日志与详情"
    >
      <div className="flex flex-wrap items-center gap-2">
        <KindBadge kind={task.kind} />
        <TaskStatusBadge status={task.status} />
        <span
          className="ml-auto font-mono text-xs tabular-nums text-muted-foreground"
          data-testid={`task-duration-${task.id}`}
        >
          {formatTaskElapsed(task, now)}
        </span>
      </div>

      <div className="min-w-0">
        <button
          type="button"
          onClick={(event) => {
            event.stopPropagation();
            onOpenLog(task);
          }}
          title={`点击查看详情与日志：${primaryText}`}
          className="flex w-full items-start gap-2 rounded-sm text-left outline-none focus-visible:ring-2 focus-visible:ring-ring/40"
          data-testid={`task-open-${task.id}`}
        >
          {task.kind === "bash" ? (
            <>
              <span className="shrink-0 font-mono text-xs leading-relaxed text-muted-foreground/60 select-none">$</span>
              <span className="min-w-0 flex-1 font-mono text-xs leading-relaxed break-words text-foreground">
                {primaryText}
              </span>
            </>
          ) : (
            <span className="min-w-0 flex-1 text-[13px] leading-relaxed break-words text-foreground">
              {primaryText}
            </span>
          )}
        </button>
        <div className="mt-1 flex flex-wrap items-center gap-x-2 gap-y-1 text-[11px] text-muted-foreground">
          <span className="min-w-0 max-w-full truncate">{secondaryText}</span>
          {task.kind === "agent" && task.agent_type ? (
            <span className="shrink-0 rounded-xs border bg-muted/50 px-1 py-px text-[10px] text-muted-foreground">
              {task.agent_type}
            </span>
          ) : null}
        </div>
        <TaskErrorToggle task={task} expanded={errorExpanded} onToggle={() => onToggleError(task.id)} />
      </div>

      <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-2">
        <div className="flex min-w-0 flex-wrap items-center gap-x-3 gap-y-1">
          <span
            className={cn(
              "font-mono text-xs tabular-nums whitespace-nowrap",
              task.kind === "agent" ? "text-foreground/85" : "text-muted-foreground",
            )}
            data-testid={`task-usage-${task.id}`}
          >
            {formatTaskUsage(task)}
          </span>
          <div className="min-w-0">
            <SessionInfo task={task} showProjectTag={showProjectTag} />
          </div>
        </div>
        <div className="flex items-center gap-2">
          <TaskActions task={task} active={active} stopping={stopping} onOpenLog={onOpenLog} onStopTask={onStopTask} />
        </div>
      </div>

      {hasError && errorExpanded && task.error ? (
        <pre
          className="rounded-sm border border-red-500/25 bg-red-500/[0.05] p-3 font-mono text-xs leading-relaxed break-words whitespace-pre-wrap text-red-600 dark:text-red-400"
          data-testid={`task-error-row-${task.id}`}
        >
          {task.error}
        </pre>
      ) : null}
    </div>
  );
});

function TaskSortHead({
  label,
  className,
  align,
  active,
  sortDir,
  onToggle,
}: {
  label: string;
  className: string;
  align?: "right";
  active: boolean;
  sortDir: SortDir;
  onToggle: () => void;
}) {
  const Icon = active ? (sortDir === "asc" ? ArrowUp : ArrowDown) : ArrowUpDown;
  return (
    <TableHead
      className={cn("h-control text-xs text-muted-foreground", className)}
      aria-sort={active ? (sortDir === "asc" ? "ascending" : "descending") : "none"}
    >
      <button
        type="button"
        onClick={onToggle}
        title={`按${label}排序`}
        className={cn(
          "flex w-full items-center gap-1 rounded-sm text-left outline-none transition-colors hover:text-foreground focus-visible:ring-1 focus-visible:ring-ring",
          align === "right" && "justify-end",
          active && "font-semibold text-foreground",
        )}
      >
        <span>{label}</span>
        <Icon className={cn("size-icon shrink-0", active ? "opacity-100" : "opacity-45")} aria-hidden="true" />
      </button>
    </TableHead>
  );
}

function TaskListTableInner({
  tasks,
  totalCount,
  stoppingIds,
  hasActiveFilters,
  showProjectTags = false,
  onClearFilters,
  onOpenLog,
  onStopTask,
}: TaskListTableProps) {
  const [expandedErrors, setExpandedErrors] = React.useState<Record<string, boolean>>({});
  const [sortKey, setSortKey] = React.useState<TaskSortKey>("default");
  const [sortDir, setSortDir] = React.useState<SortDir>("desc");
  const [page, setPage] = React.useState(0);
  const narrow = useNarrowTaskLayout();

  const toggleError = React.useCallback((id: string) => {
    setExpandedErrors((prev) => ({ ...prev, [id]: !prev[id] }));
  }, []);

  const toggleSort = React.useCallback((key: Exclude<TaskSortKey, "default">) => {
    setSortKey((prevKey) => {
      if (prevKey === key) {
        setSortDir((prevDir) => (prevDir === "asc" ? "desc" : "asc"));
        return prevKey;
      }
      setSortDir(key === "kind" ? "asc" : "desc");
      return key;
    });
    setPage(0);
  }, []);

  // Reset pagination only when the task membership/order changes (filter changes), not on every
  // 2s status refresh.
  const membershipSig = React.useMemo(() => tasks.map((task) => task.id).join("|"), [tasks]);
  const [prevMembershipSig, setPrevMembershipSig] = React.useState(membershipSig);
  if (prevMembershipSig !== membershipSig) {
    setPrevMembershipSig(membershipSig);
    setPage(0);
  }

  const sortedTasks = React.useMemo(() => {
    if (sortKey === "default") return tasks;
    const nowMs = Date.now();
    return [...tasks].sort((a, b) => compareTasks(a, b, sortKey, sortDir, nowMs));
  }, [tasks, sortKey, sortDir]);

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

  const pageCount = Math.max(1, Math.ceil(sortedTasks.length / PAGE_SIZE));
  const safePage = Math.min(page, pageCount - 1);
  const pageStart = safePage * PAGE_SIZE;
  const pageTasks = sortedTasks.slice(pageStart, pageStart + PAGE_SIZE);
  const rangeStart = sortedTasks.length > 0 ? pageStart + 1 : 0;
  const rangeEnd = Math.min(pageStart + PAGE_SIZE, sortedTasks.length);
  const goToPage = (next: number) => setPage(Math.max(0, Math.min(pageCount - 1, next)));

  const pagination =
    pageCount > 1 ? (
      <div
        className="flex flex-wrap items-center justify-between gap-2 border-t bg-muted/20 px-3 py-2 text-[11px] text-muted-foreground"
        data-testid="tasks-pagination"
      >
        <span className="font-mono tabular-nums" data-testid="tasks-pagination-info">
          第 {safePage + 1} / {pageCount} 页 · 显示 {rangeStart}–{rangeEnd} / 共 {sortedTasks.length} 条
        </span>
        <div className="flex items-center gap-1">
          <Button
            type="button"
            variant="outline"
            size="xs"
            className="h-control-sm gap-1 px-2 text-[11px]"
            disabled={safePage <= 0}
            onClick={() => goToPage(safePage - 1)}
            aria-label="上一页"
            data-testid="tasks-page-prev"
          >
            <ChevronLeft className="size-icon" aria-hidden="true" />
            上一页
          </Button>
          <Button
            type="button"
            variant="outline"
            size="xs"
            className="h-control-sm gap-1 px-2 text-[11px]"
            disabled={safePage >= pageCount - 1}
            onClick={() => goToPage(safePage + 1)}
            aria-label="下一页"
            data-testid="tasks-page-next"
          >
            下一页
            <ChevronRight className="size-icon" aria-hidden="true" />
          </Button>
        </div>
      </div>
    ) : null;

  if (narrow) {
    return (
      <div data-testid="tasks-card-list">
        <div className="flex flex-wrap items-center gap-2 border-b bg-muted/20 px-3 py-2 text-[11px] text-muted-foreground">
          <span className="shrink-0">排序</span>
          <select
            value={sortKey}
            onChange={(event) => {
              setSortKey(event.target.value as TaskSortKey);
              setSortDir(event.target.value === "kind" ? "asc" : "desc");
              setPage(0);
            }}
            aria-label="任务排序字段"
            data-testid="tasks-mobile-sort-select"
            className="h-control-sm rounded-sm border bg-background px-2 text-[11px] text-foreground outline-none focus-visible:border-ring"
          >
            {(Object.keys(SORT_LABELS) as TaskSortKey[]).map((key) => (
              <option key={key} value={key}>
                {SORT_LABELS[key]}
              </option>
            ))}
          </select>
          <Button
            type="button"
            variant="outline"
            size="xs"
            className="h-control-sm gap-1 px-2 text-[11px]"
            disabled={sortKey === "default"}
            onClick={() => setSortDir((prev) => (prev === "asc" ? "desc" : "asc"))}
            aria-label={sortDir === "asc" ? "当前升序，点击切换为降序" : "当前降序，点击切换为升序"}
            data-testid="tasks-mobile-sort-dir"
          >
            {sortDir === "asc" ? <ArrowUp className="size-icon" /> : <ArrowDown className="size-icon" />}
            {sortDir === "asc" ? "升序" : "降序"}
          </Button>
          <span className="ml-auto font-mono tabular-nums">
            {rangeStart}–{rangeEnd} / {sortedTasks.length}
          </span>
        </div>
        <div className="divide-y divide-border/60">
          {pageTasks.map((task) => (
            <TaskCard
              key={task.id}
              task={task}
              stopping={Boolean(stoppingIds[task.id])}
              errorExpanded={Boolean(expandedErrors[task.id])}
              showProjectTag={showProjectTags}
              onToggleError={toggleError}
              onOpenLog={onOpenLog}
              onStopTask={onStopTask}
            />
          ))}
        </div>
        {pagination}
      </div>
    );
  }

  return (
    <>
      <Table className="min-w-[900px] table-fixed" data-testid="tasks-table">
        <TableHeader>
          <TableRow className="hover:bg-transparent">
            <TaskSortHead
              label="类型"
              className="w-[84px] px-3"
              active={sortKey === "kind"}
              sortDir={sortDir}
              onToggle={() => toggleSort("kind")}
            />
            <TableHead className="h-control px-3 text-xs text-muted-foreground">描述 / 命令</TableHead>
            <TableHead className="h-control w-[164px] px-3 text-xs text-muted-foreground">所属会话</TableHead>
            <TaskSortHead
              label="状态"
              className="w-[100px] px-3"
              active={sortKey === "status"}
              sortDir={sortDir}
              onToggle={() => toggleSort("status")}
            />
            <TaskSortHead
              label="运行时长"
              align="right"
              className="w-[92px] px-3"
              active={sortKey === "duration"}
              sortDir={sortDir}
              onToggle={() => toggleSort("duration")}
            />
            <TaskSortHead
              label="轮次 / Tokens"
              align="right"
              className="w-[132px] px-3"
              active={sortKey === "usage"}
              sortDir={sortDir}
              onToggle={() => toggleSort("usage")}
            />
            <TableHead className="sticky right-0 z-20 h-control w-[176px] bg-background/95 px-3 text-right text-xs text-muted-foreground shadow-[-8px_0_12px_-12px_rgba(0,0,0,0.45)] backdrop-blur-sm">
              操作
            </TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {pageTasks.map((task) => (
            <TaskTableRow
              key={task.id}
              task={task}
              stopping={Boolean(stoppingIds[task.id])}
              errorExpanded={Boolean(expandedErrors[task.id])}
              showProjectTag={showProjectTags}
              onToggleError={toggleError}
              onOpenLog={onOpenLog}
              onStopTask={onStopTask}
            />
          ))}
        </TableBody>
      </Table>
      {pagination}
    </>
  );
}

export const TaskListTable = React.memo(TaskListTableInner);
