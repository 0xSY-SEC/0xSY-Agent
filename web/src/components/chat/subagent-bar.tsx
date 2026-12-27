"use client";

import {
  ChevronDown,
  Circle,
  CircleCheck,
  CircleSlash,
  CircleX,
  ListTodo,
  ListTree,
  Loader2,
  Square,
  Terminal,
} from "lucide-react";
import Link from "next/link";
import * as React from "react";
import { useAppStore } from "@/components/app-store";
import { TaskLogSheet } from "@/components/tasks/task-log-sheet";
import { TaskStatusIcon } from "@/components/tasks/task-status-badge";
import { Button } from "@/components/ui/button";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { Separator } from "@/components/ui/separator";
import { useTicker } from "@/hooks/use-ticker";
import { planProgress } from "@/lib/plan";
import {
  getStoppableTaskId,
  getSubagentElapsedText,
  type SubagentEntry,
  type SubagentStatus,
  subagentStatusLabel,
} from "@/lib/subagent";
import { fetchTasks, formatTaskElapsed, isTaskActive, TaskApiError, type TaskItem } from "@/lib/tasks";
import type { PlanItem, SessionPlan } from "@/lib/types";
import { cn, isAbortError } from "@/lib/utils";

export function SubagentStatusIcon({ status, className }: { status: SubagentStatus; className?: string }) {
  switch (status) {
    case "running":
      return (
        <Loader2
          className={cn("shrink-0 animate-spin text-amber-500 dark:text-amber-400", className)}
          aria-label="运行中"
        />
      );
    case "completed":
      return (
        <CircleCheck className={cn("shrink-0 text-emerald-600 dark:text-emerald-500", className)} aria-label="已完成" />
      );
    case "failed":
      return <CircleX className={cn("shrink-0 text-destructive", className)} aria-label="失败" />;
    case "killed":
      return <CircleSlash className={cn("shrink-0 text-muted-foreground", className)} aria-label="已终止" />;
    default:
      return <Circle className={cn("shrink-0 text-muted-foreground/60", className)} aria-label="状态未知" />;
  }
}

function entryTitle(entry: SubagentEntry): string {
  return entry.description || entry.agentType || "子 Agent";
}

function PlanStatusIcon({ status, className }: { status: PlanItem["status"]; className?: string }) {
  switch (status) {
    case "completed":
      return (
        <CircleCheck className={cn("shrink-0 text-emerald-600 dark:text-emerald-500", className)} aria-label="已完成" />
      );
    case "in_progress":
      return (
        <Loader2
          className={cn("shrink-0 animate-spin text-amber-500 dark:text-amber-400", className)}
          aria-label="进行中"
        />
      );
    default:
      return <Circle className={cn("shrink-0 text-muted-foreground/60", className)} aria-label="待办" />;
  }
}

/**
 * 「任务计划」 section: the main agent's numbered checklist (1, 2, 3 ...) with per-step status,
 * optional progress note and an overall completion bar. Rendered in the subagent popover above
 * the subagent rows.
 */
function PlanSection({ plan }: { plan: SessionPlan }) {
  const progress = planProgress(plan);
  const current = progress.currentIndex >= 0 ? plan.items[progress.currentIndex] : null;
  // Stable keys/numbers without using the array index as a React key (steps may repeat).
  const rows = React.useMemo(() => {
    const counts = new Map<string, number>();
    return plan.items.map((item, index) => {
      const occurrence = (counts.get(item.step) ?? 0) + 1;
      counts.set(item.step, occurrence);
      return { item, number: index + 1, key: `${item.step}#${occurrence}` };
    });
  }, [plan.items]);
  return (
    <div data-testid="plan-section" className="px-1 pt-0.5 pb-1">
      <div className="flex items-center justify-between gap-2 px-1 py-1">
        <span className="flex min-w-0 items-center gap-1.5 text-[11px] font-medium text-muted-foreground">
          <ListTodo className="size-3 shrink-0" aria-hidden="true" />
          <span className="shrink-0">任务计划</span>
          {current ? (
            <span className="truncate font-normal text-muted-foreground/80">
              · 第 {progress.currentIndex + 1} 步进行中
            </span>
          ) : progress.completed === progress.total ? (
            <span className="shrink-0 font-normal text-emerald-600 dark:text-emerald-500">· 全部完成</span>
          ) : null}
        </span>
        <span className="shrink-0 text-[11px] tabular-nums text-muted-foreground" data-testid="plan-progress">
          {progress.completed}/{progress.total} 已完成
        </span>
      </div>
      <div
        className="mx-1 mb-1.5 h-1 overflow-hidden rounded-full bg-muted"
        role="progressbar"
        aria-label="任务计划进度"
        aria-valuemin={0}
        aria-valuemax={progress.total}
        aria-valuenow={progress.completed}
        data-testid="plan-progress-bar"
      >
        <div
          className="h-full rounded-full bg-primary/70 transition-[width] duration-300"
          style={{ width: `${progress.percent}%` }}
        />
      </div>
      <ol className="flex flex-col" data-testid="plan-items">
        {rows.map(({ item, number, key }) => (
          <li
            key={key}
            data-testid={`plan-item-${number - 1}`}
            data-status={item.status}
            className={cn(
              "flex items-start gap-2 rounded-lg px-2 py-1.5",
              item.status === "in_progress" && "bg-accent/60",
            )}
          >
            <PlanStatusIcon status={item.status} className="mt-0.5 size-3.5" />
            <span className="mt-px w-4 shrink-0 text-right text-[11px] leading-5 font-medium tabular-nums text-muted-foreground">
              {number}.
            </span>
            <div className="min-w-0 flex-1">
              <div
                className={cn(
                  "text-[13px] leading-5 break-words",
                  item.status === "completed"
                    ? "text-muted-foreground line-through decoration-muted-foreground/50"
                    : "text-foreground",
                  item.status === "in_progress" && "font-medium",
                )}
              >
                {item.step}
              </div>
              {item.note ? (
                <div
                  className="mt-0.5 text-[11px] leading-4 break-words text-muted-foreground"
                  data-testid={`plan-item-note-${number - 1}`}
                >
                  {item.note}
                </div>
              ) : null}
            </div>
          </li>
        ))}
      </ol>
    </div>
  );
}

function SubagentRow({
  entry,
  now,
  active,
  onSelect,
  onStop,
  stopping,
}: {
  entry: SubagentEntry;
  now: number;
  active: boolean;
  onSelect: () => void;
  onStop?: (entry: SubagentEntry) => void;
  stopping?: boolean;
}) {
  const elapsed = getSubagentElapsedText(entry, now);
  const title = entryTitle(entry);
  const typeSuffix = entry.agentType && entry.agentType !== "agent" ? ` · ${entry.agentType}` : "";
  const statusLabel = subagentStatusLabel(entry.status);
  const stoppable = Boolean(onStop && getStoppableTaskId(entry));
  return (
    <div
      className={cn(
        "flex items-center gap-1 rounded-lg pr-1 transition-colors hover:bg-accent focus-within:bg-accent",
        active && "bg-accent/70",
      )}
    >
      <button
        type="button"
        onClick={onSelect}
        data-testid={`subagent-row-${entry.key}`}
        title={`${title}${typeSuffix} · ${statusLabel} · ${elapsed}`}
        aria-label={`打开子智能体对话：${title}${typeSuffix}，${statusLabel}，${elapsed}`}
        className="flex min-w-0 flex-1 items-center gap-2.5 rounded-lg px-2 py-2 text-left outline-none focus-visible:bg-accent focus-visible:ring-2 focus-visible:ring-ring/40"
      >
        <SubagentStatusIcon status={entry.status} className="size-4" />
        <span className="min-w-0 flex-1 truncate text-[13px] leading-5 text-foreground">
          {title}
          {typeSuffix && entry.description ? (
            <span className="ml-1.5 font-mono text-[11px] text-muted-foreground">{typeSuffix.replace(/^ · /, "")}</span>
          ) : null}
        </span>
        <span
          className="shrink-0 text-xs tabular-nums text-muted-foreground"
          data-testid={`subagent-row-elapsed-${entry.key}`}
        >
          {elapsed}
        </span>
      </button>
      {stoppable && onStop ? (
        <Button
          type="button"
          variant="ghost"
          size="icon-sm"
          disabled={stopping}
          onClick={() => onStop(entry)}
          aria-label={`停止子智能体：${title}`}
          title="停止该子智能体"
          data-testid={`subagent-stop-${entry.key}`}
          className="relative size-7 shrink-0 text-muted-foreground after:absolute after:-inset-1 after:content-[''] hover:bg-destructive/10 hover:text-destructive"
        >
          {stopping ? <Loader2 className="animate-spin" /> : <Square className="fill-current" />}
        </Button>
      ) : null}
    </div>
  );
}

export interface SubagentBarProps {
  entries: SubagentEntry[];
  /** Main agent's numbered task plan (`plan` SSE event / session detail `plan`). */
  plan?: SessionPlan | null;
  activeKey?: string | null;
  onSelect: (key: string) => void;
  /** Stop a running background subagent task (POST /sessions/{id}/tasks/{task_id}/stop). */
  onStopTask?: (entry: SubagentEntry) => void;
  stoppingTaskId?: string | null;
  /** Optional explicit session id for the 后台命令 section (defaults to active chat store / ?session= URL). */
  sessionId?: string | null;
}

/**
 * Centered pill directly above the composer listing the main agent's task plan and every
 * subagent in the conversation. Clicking it opens a popover (upward) with the numbered plan
 * checklist (progress, statuses, notes), one row per subagent and the background commands.
 */
function SubagentBarInner({
  entries,
  plan = null,
  activeKey = null,
  onSelect,
  onStopTask,
  stoppingTaskId = null,
  sessionId = null,
}: SubagentBarProps) {
  const [open, setOpen] = React.useState(false);
  const [logTask, setLogTask] = React.useState<TaskItem | null>(null);
  const [logOpen, setLogOpen] = React.useState(false);
  const runningCount = entries.filter((entry) => entry.status === "running").length;
  const now = useTicker(Boolean(open && runningCount > 0));
  const hasPlan = Boolean(plan && plan.items.length > 0);
  const progress = planProgress(plan);

  if (entries.length === 0 && !hasPlan) return null;

  const pillLabel = hasPlan
    ? `查看任务计划与子智能体列表（任务 ${progress.completed}/${progress.total}，${entries.length} 个子智能体）`
    : `查看子智能体列表（共 ${entries.length} 个）`;
  return (
    <>
      <div className="flex w-full justify-center" data-testid="subagent-bar">
        <Popover open={open} onOpenChange={setOpen}>
          <PopoverTrigger asChild>
            <button
              type="button"
              data-testid="subagent-pill"
              aria-label={pillLabel}
              className="glass inline-flex h-8 max-w-full items-center gap-1.5 rounded-full px-3 text-xs text-muted-foreground transition-colors outline-none hover:text-foreground focus-visible:border-ring focus-visible:ring-[3px] focus-visible:ring-ring/50 data-[state=open]:ring-2 data-[state=open]:ring-ring/40"
            >
              {hasPlan ? (
                <ListTodo className="size-3.5 shrink-0" aria-hidden="true" />
              ) : (
                <ListTree className="size-3.5 shrink-0" aria-hidden="true" />
              )}
              {hasPlan ? (
                <span className="shrink-0 tabular-nums" data-testid="subagent-pill-plan">
                  任务 {progress.completed}/{progress.total}
                </span>
              ) : null}
              {hasPlan && entries.length > 0 ? (
                <span className="text-muted-foreground/50" aria-hidden="true">
                  ·
                </span>
              ) : null}
              {entries.length > 0 ? (
                <span className="truncate tabular-nums">
                  {entries.length} 个子智能体
                  {runningCount > 0 ? (
                    <>
                      <span className="mx-1 text-muted-foreground/50">·</span>
                      {runningCount} 个运行中
                    </>
                  ) : null}
                </span>
              ) : null}
              <ChevronDown
                className={cn("size-3 shrink-0 transition-transform duration-200", open && "rotate-180")}
                aria-hidden="true"
              />
            </button>
          </PopoverTrigger>
          <PopoverContent
            side="top"
            align="center"
            sideOffset={8}
            collisionPadding={8}
            aria-label={hasPlan ? "任务计划与子智能体列表" : "子智能体列表"}
            data-testid="subagent-popover"
            className="glass-strong w-[min(92vw,380px)] rounded-xl p-1.5 text-popover-foreground"
          >
            <div className="scrollbar-thin max-h-[min(60vh,380px)] overflow-y-auto">
              {hasPlan && plan ? (
                <>
                  <PlanSection plan={plan} />
                  {entries.length > 0 ? <Separator className="my-1.5" /> : null}
                </>
              ) : null}
              {entries.length > 0 ? (
                <div className="flex flex-col">
                  {entries.map((entry) => {
                    const taskId = getStoppableTaskId(entry);
                    return (
                      <SubagentRow
                        key={entry.key}
                        entry={entry}
                        now={now}
                        active={entry.key === activeKey}
                        onSelect={() => {
                          setOpen(false);
                          onSelect(entry.key);
                        }}
                        onStop={onStopTask}
                        stopping={Boolean(taskId && stoppingTaskId === taskId)}
                      />
                    );
                  })}
                </div>
              ) : null}
              <BackgroundTasksSection
                open={open}
                sessionId={sessionId}
                onOpenTask={(task) => {
                  setOpen(false);
                  setLogTask(task);
                  setLogOpen(true);
                }}
              />
            </div>
          </PopoverContent>
        </Popover>
      </div>
      {/* Rendered outside Popover so closing the popover never unmounts the log sheet. */}
      <TaskLogSheet task={logTask} open={logOpen} onOpenChange={setLogOpen} />
    </>
  );
}

export const SubagentBar = React.memo(SubagentBarInner);

function readUrlSessionId(): string | null {
  if (typeof window === "undefined") return null;
  try {
    const value = new URLSearchParams(window.location.search).get("session");
    return value?.trim() ? value : null;
  } catch {
    return null;
  }
}

export interface BackgroundTasksSectionProps {
  /** Parent popover visibility — GET /api/tasks?kind=bash polling runs ONLY while true. */
  open: boolean;
  /** Optional explicit session id; falls back to active chat store then ?session= in URL. */
  sessionId?: string | null;
  /** Show muted 暂无后台命令 line when empty (default true). */
  showEmptyHint?: boolean;
  /** Custom click handler (e.g. parent opens a TaskLogSheet outside its popover). */
  onOpenTask?: (task: TaskItem) => void;
  /** Close hosting popover (used in standalone mode). */
  onRequestClose?: () => void;
}

/**
 * 「后台命令」 popover section listing current-session background Bash tasks from GET /api/tasks?kind=bash.
 * Session id resolution: explicit prop → useAppStore().activeChatSessionId → window.location ?session=.
 */
export function BackgroundTasksSection({
  open,
  sessionId = null,
  showEmptyHint = true,
  onOpenTask,
  onRequestClose,
}: BackgroundTasksSectionProps) {
  const { activeChatSessionId } = useAppStore();
  const [urlSessionId, setUrlSessionId] = React.useState<string | null>(() => readUrlSessionId());
  const [bashTasks, setBashTasks] = React.useState<TaskItem[]>([]);
  const [unsupported, setUnsupported] = React.useState(false);
  const [localTask, setLocalTask] = React.useState<TaskItem | null>(null);
  const [localOpen, setLocalOpen] = React.useState(false);

  const propSessionId = sessionId?.trim() ? sessionId : null;
  const effectiveSessionId = propSessionId || activeChatSessionId || urlSessionId;

  // biome-ignore lint/correctness/useExhaustiveDependencies: urlSessionId is a deliberate trigger when the URL session changes (popstate)
  React.useEffect(() => {
    if (!open) return;
    const syncedUrlSessionId = readUrlSessionId();
    setUrlSessionId(syncedUrlSessionId);
    const targetSessionId = propSessionId || activeChatSessionId || syncedUrlSessionId;
    if (!targetSessionId) {
      // Draft / no session: never surface global unowned Bash tasks in the chat popover.
      setBashTasks([]);
      return;
    }

    let disposed = false;
    let inFlight = false;
    let controller: AbortController | null = null;

    const load = async () => {
      if (inFlight || disposed) return;
      inFlight = true;
      controller = new AbortController();
      try {
        // Server-side session scope: only this conversation's background Bash tasks.
        const list = await fetchTasks({ kind: "bash", session_id: targetSessionId }, controller.signal);
        if (disposed) return;
        setBashTasks(list);
        setUnsupported(false);
      } catch (error) {
        if (disposed || isAbortError(error)) return;
        if (error instanceof TaskApiError && error.status === 404) setUnsupported(true);
      } finally {
        inFlight = false;
        controller = null;
      }
    };

    void load();
    const intervalId = window.setInterval(() => {
      if (disposed) return;
      if (document.visibilityState === "hidden") return;
      void load();
    }, 3000);
    const handlePopState = () => setUrlSessionId(readUrlSessionId());
    window.addEventListener("popstate", handlePopState);

    return () => {
      disposed = true;
      window.clearInterval(intervalId);
      window.removeEventListener("popstate", handlePopState);
      controller?.abort();
    };
  }, [open, propSessionId, activeChatSessionId, urlSessionId]);

  const sessionBashTasks = effectiveSessionId ? bashTasks.filter((task) => task.session_id === effectiveSessionId) : [];
  const hasRunning = sessionBashTasks.some((task) => isTaskActive(task.status));
  const now = useTicker(Boolean(open && hasRunning));

  if (!open || unsupported) return null;

  const handleRowClick = (task: TaskItem) => {
    if (onOpenTask) {
      onOpenTask(task);
      return;
    }
    onRequestClose?.();
    setLocalTask(task);
    setLocalOpen(true);
  };

  const visibleTasks = sessionBashTasks.slice(0, 8);

  return (
    <>
      <div data-testid="background-tasks-section">
        <Separator className="my-1.5" />
        <div className="flex items-center justify-between px-2 py-1">
          <span className="flex items-center gap-1.5 text-[11px] font-medium text-muted-foreground">
            <Terminal className="size-3" aria-hidden="true" />
            后台命令
            {sessionBashTasks.length > 0 ? (
              <span className="tabular-nums text-muted-foreground/70">({sessionBashTasks.length})</span>
            ) : null}
          </span>
          <Link
            prefetch={false}
            href="/tasks/?kind=bash"
            onClick={() => onRequestClose?.()}
            className="text-[10px] text-muted-foreground transition-colors hover:text-foreground hover:underline"
          >
            任务看板
          </Link>
        </div>

        {sessionBashTasks.length === 0 ? (
          showEmptyHint ? (
            <p className="px-2 py-1.5 text-[11px] text-muted-foreground/75" data-testid="background-tasks-empty">
              暂无后台命令
            </p>
          ) : null
        ) : (
          <div className="flex flex-col">
            {visibleTasks.map((task) => {
              const commandText = (task.command || task.description || task.id).replace(/\s+/g, " ").trim();
              return (
                <button
                  key={task.id}
                  type="button"
                  onClick={() => handleRowClick(task)}
                  data-testid={`bash-task-row-${task.id}`}
                  title={`${commandText} · 点击查看日志`}
                  className="flex w-full items-center gap-2.5 rounded-lg px-2 py-2 text-left transition-colors outline-none hover:bg-accent focus-visible:bg-accent focus-visible:ring-2 focus-visible:ring-ring/40"
                >
                  <TaskStatusIcon status={task.status} className="size-3.5" />
                  <span className="min-w-0 flex-1 truncate font-mono text-xs leading-5 text-foreground">
                    {commandText}
                  </span>
                  <span
                    className="shrink-0 text-xs tabular-nums text-muted-foreground"
                    data-testid={`bash-task-elapsed-${task.id}`}
                  >
                    {formatTaskElapsed(task, now)}
                  </span>
                </button>
              );
            })}
            {sessionBashTasks.length > visibleTasks.length ? (
              <Link
                prefetch={false}
                href="/tasks/?kind=bash"
                onClick={() => onRequestClose?.()}
                className="px-2 py-1.5 text-center text-[11px] text-muted-foreground hover:text-foreground hover:underline"
              >
                查看全部 {sessionBashTasks.length} 个后台命令 →
              </Link>
            ) : null}
          </div>
        )}
      </div>
      {onOpenTask ? null : <TaskLogSheet task={localTask} open={localOpen} onOpenChange={setLocalOpen} />}
    </>
  );
}

export interface SubagentChipProps {
  entry: SubagentEntry;
  /** Current epoch ms (ticking while any subagent is running). */
  now: number;
  active?: boolean;
  onSelect: () => void;
}

/** Compact pill used in the sheet's in-sheet switcher. */
export function SubagentChip({ entry, now, active = false, onSelect }: SubagentChipProps) {
  const elapsed = getSubagentElapsedText(entry, now);
  const statusLabel = subagentStatusLabel(entry.status);
  return (
    <button
      type="button"
      onClick={onSelect}
      aria-pressed={active}
      data-testid={`subagent-chip-${entry.key}`}
      title={`${statusLabel} · ${entry.agentType}${entry.description ? ` · ${entry.description}` : ""} · ${elapsed}`}
      aria-label={`打开子 Agent 对话：${entry.agentType}${entry.description ? ` · ${entry.description}` : ""}`}
      className={cn(
        "glass inline-flex max-w-[260px] shrink-0 items-center gap-1.5 rounded-full px-2.5 py-1 text-left text-[11px] transition-colors outline-none focus-visible:ring-2 focus-visible:ring-ring/50",
        active ? "border-primary/60 text-foreground ring-2 ring-primary/20" : "text-foreground/90",
        entry.status === "failed" && !active && "border-destructive/40",
      )}
    >
      <SubagentStatusIcon status={entry.status} className="size-2.5" />
      <span className="shrink-0 font-mono text-[11px] font-semibold">{entry.agentType}</span>
      {entry.description ? (
        <span className="max-w-[130px] min-w-0 truncate text-[11px] text-muted-foreground">{entry.description}</span>
      ) : null}
      <span
        className={cn(
          "shrink-0 font-mono text-[10px] tabular-nums",
          entry.status === "running" ? "text-foreground" : "text-muted-foreground",
        )}
      >
        {elapsed}
      </span>
    </button>
  );
}
