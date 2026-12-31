"use client";

import {
  ChevronDown,
  Circle,
  CircleCheck,
  CircleSlash,
  CircleX,
  History,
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
import { isStaleScopeError } from "@/lib/api-scope";
import { planProgress } from "@/lib/plan";
import {
  getStoppableTaskId,
  getSubagentElapsedText,
  getSubagentRowElapsedText,
  groupSubagentEntries,
  type SubagentEntry,
  type SubagentStatus,
  subagentStatusLabel,
} from "@/lib/subagent";
import { fetchTasks, formatTaskElapsed, isTaskActive, TaskApiError, type TaskItem } from "@/lib/tasks";
import type { PlanItem, SessionPlan } from "@/lib/types";
import { cn, errorMessage, isAbortError } from "@/lib/utils";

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
      return <History className={cn("shrink-0 text-muted-foreground", className)} aria-label="状态未知（历史记录）" />;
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
    <div data-testid="plan-section" className="pt-1 pb-1">
      <div className="flex items-center justify-between gap-2 px-2 py-1">
        <span className="flex min-w-0 items-center gap-2 text-[11px] font-medium text-muted-foreground">
          <ListTodo className="size-icon shrink-0" aria-hidden="true" />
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
        className="mx-2 mb-2 h-1 overflow-hidden rounded-full bg-muted"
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
              "flex items-start gap-2 rounded-lg px-2 py-2",
              item.status === "in_progress" && "bg-accent/60",
            )}
          >
            <PlanStatusIcon status={item.status} className="size-icon icon-first-line" />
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
                  className="mt-1 text-[11px] leading-4 break-words text-muted-foreground"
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

/** One `h-control` (40px) row slot, so the list cap can be a clean multiple of the row height. */
const SUBAGENT_ROW_HEIGHT = 40;
/** Default popover list cap: 10 full rows (10 × 40px) with no half-row clipping at scrollTop 0. */
const SUBAGENT_LIST_MAX_HEIGHT = SUBAGENT_ROW_HEIGHT * 10;

function SubagentGroupHeader({
  label,
  count,
  testId,
  divided = false,
}: {
  label: string;
  count: number;
  testId: string;
  divided?: boolean;
}) {
  return (
    <div
      data-testid={testId}
      className={cn(
        "flex h-control items-center justify-between gap-2 px-2 text-[11px] font-medium text-muted-foreground",
        divided && "border-t border-border",
      )}
    >
      <span className="truncate">{label}</span>
      <span className="shrink-0 tabular-nums text-muted-foreground/80">{count}</span>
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
  const statusLabel = subagentStatusLabel(entry.status);
  const isRunning = entry.status === "running";
  const isUnknown = entry.status === "unknown";
  // Every row pairs the status icon with its status word, so a row never reads as a bare
  // "hollow circle + —". The trailing column is the duration/elapsed; `unknown` rows carry
  // the explanation in the status word instead of repeating it in the duration slot.
  const elapsed = isUnknown ? getSubagentElapsedText(entry, now) : getSubagentRowElapsedText(entry, now);
  const title = entryTitle(entry);
  const agentType = entry.agentType && entry.agentType !== "agent" ? entry.agentType : "";
  const showType = Boolean(agentType && entry.description);
  const typeSuffix = showType ? ` · ${agentType}` : "";
  const tooltip = isUnknown
    ? `${title}${typeSuffix} · 历史记录：状态与耗时未保存`
    : `${title}${typeSuffix} · ${statusLabel} · ${elapsed}`;
  const ariaLabel = isUnknown
    ? `打开子智能体对话：${title}${typeSuffix}，状态未知（历史记录，状态与耗时未保存）`
    : `打开子智能体对话：${title}${typeSuffix}，${statusLabel}，${elapsed}`;
  const stoppable = Boolean(onStop && getStoppableTaskId(entry));
  return (
    <div
      className={cn(
        "flex h-control items-center gap-2 rounded-lg pr-2 transition-colors hover:bg-accent focus-within:bg-accent",
        active && "bg-accent/70",
      )}
    >
      <button
        type="button"
        onClick={onSelect}
        data-testid={`subagent-row-${entry.key}`}
        title={tooltip}
        aria-label={ariaLabel}
        className="flex h-full min-w-0 flex-1 items-center gap-2 rounded-lg px-2 text-left outline-none focus-visible:bg-accent focus-visible:ring-2 focus-visible:ring-ring/40"
      >
        <SubagentStatusIcon status={entry.status} className="size-icon shrink-0" />
        <span
          className={cn(
            "shrink-0 text-[11px] leading-4",
            isRunning ? "font-medium text-foreground" : "text-muted-foreground",
          )}
          data-testid={`subagent-status-${entry.key}`}
        >
          {statusLabel}
        </span>
        <span className="min-w-0 flex-1 truncate text-[13px] leading-5 text-foreground">{title}</span>
        {showType ? (
          // Type name yields to the title instead of being clipped at a narrow fixed cap; the
          // `title` attribute still carries the full text for pathologically long custom names.
          <span
            className="max-w-40 min-w-0 shrink truncate font-mono text-[11px] leading-4 text-muted-foreground"
            data-testid={`subagent-type-${entry.key}`}
            title={agentType}
          >
            {agentType}
          </span>
        ) : null}
        <span
          className={cn(
            "min-w-12 shrink-0 text-right text-xs tabular-nums",
            isUnknown
              ? "text-muted-foreground/80"
              : isRunning
                ? "font-medium text-foreground"
                : "text-muted-foreground",
          )}
          data-testid={`subagent-row-elapsed-${entry.key}`}
          title={isUnknown ? "历史记录：状态与耗时未保存" : undefined}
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
          className="relative shrink-0 text-muted-foreground after:absolute after:-inset-1 after:content-[''] hover:bg-destructive/10 hover:text-destructive"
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
  const grouped = React.useMemo(() => groupSubagentEntries(entries), [entries]);
  const runningEntries = grouped.running;
  const historyEntries = grouped.history;
  const runningCount = runningEntries.length;
  const now = useTicker(Boolean(open && runningCount > 0));
  const hasPlan = Boolean(plan && plan.items.length > 0);
  const progress = planProgress(plan);
  // Callback-ref state: Radix mounts PopoverContent after open flips, so track the scroll node in state
  // to re-run the row-snap layout effect as soon as the portal exists.
  const [scrollEl, setScrollEl] = React.useState<HTMLDivElement | null>(null);

  // Keep the scroll box bottom on a clean boundary so nothing is ever cut in half at the popover
  // bottom: either N whole subagent rows, or (N-1) rows plus the whole trailing
  // 「后台命令」 section (separator + heading + hint). Both candidates stay under the cap; the taller
  // one wins. Only layout metrics are used (offsetTop/offsetHeight): the Radix open animation
  // scales the portal and transformed rects would make the prefix drift mid-animation.
  const snapListHeight = React.useCallback(() => {
    const scroll = scrollEl;
    if (!scroll) return;
    const cap = Math.floor(Math.min(window.innerHeight * 0.6, SUBAGENT_LIST_MAX_HEIGHT));
    const firstRow = scroll.querySelector<HTMLElement>('button[data-testid^="subagent-row-"]');
    if (!firstRow) {
      scroll.style.maxHeight = "";
      return;
    }
    // Content fits under the cap: let the CSS max-height stand, nothing is clipped.
    if (scroll.scrollHeight <= cap) {
      scroll.style.maxHeight = "";
      return;
    }
    // The scroll box, the list wrapper and the background section all share one offsetParent
    // (the positioned popover), so their `offsetTop` values are directly comparable and immune to
    // the Radix open animation (which only changes transforms, never layout offsets).
    const list = scroll.querySelector<HTMLElement>('[data-testid="subagent-list"]');
    const prefix = list ? Math.max(0, list.offsetTop - scroll.offsetTop) : 0;
    const rowHeight = firstRow.offsetHeight || SUBAGENT_ROW_HEIGHT;
    // Trailing block after the last row (the background-commands section): the gap between the
    // list wrapper's bottom edge and the popover content edge, so the box may also end exactly
    // at the content edge with the whole section visible.
    const trailing = scroll.querySelector<HTMLElement>('[data-testid="background-tasks-section"]');
    let trailingHeight = 0;
    if (list && trailing) {
      trailingHeight = Math.max(0, trailing.offsetTop + trailing.offsetHeight - (list.offsetTop + list.offsetHeight));
    }
    const budget = cap - prefix;
    const rowsOnly = Math.max(1, Math.floor(budget / rowHeight)) * rowHeight;
    const withTrailing =
      budget - trailingHeight >= rowHeight
        ? Math.floor((budget - trailingHeight) / rowHeight) * rowHeight + trailingHeight
        : 0;
    scroll.style.maxHeight = `${prefix + Math.max(rowsOnly, withTrailing)}px`;
  }, [scrollEl]);

  // biome-ignore lint/correctness/useExhaustiveDependencies: plan/entry/group changes resize the list and must re-run the row snap
  React.useLayoutEffect(() => {
    if (!open || !scrollEl) return;
    snapListHeight();
    const handleResize = () => snapListHeight();
    window.addEventListener("resize", handleResize);
    const content = scrollEl.firstElementChild;
    const observer = content && typeof ResizeObserver !== "undefined" ? new ResizeObserver(handleResize) : null;
    if (content && observer) observer.observe(content);
    return () => {
      window.removeEventListener("resize", handleResize);
      observer?.disconnect();
    };
  }, [open, scrollEl, snapListHeight, hasPlan, entries.length, runningCount, historyEntries.length]);

  if (entries.length === 0 && !hasPlan) return null;

  const pillLabel = hasPlan
    ? `查看任务计划与子智能体列表（任务 ${progress.completed}/${progress.total}，${entries.length} 个子智能体）`
    : `查看子智能体列表（共 ${entries.length} 个）`;
  const renderSubagentRow = (entry: SubagentEntry) => {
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
  };
  return (
    <>
      <div className="flex w-full justify-center" data-testid="subagent-bar">
        <Popover open={open} onOpenChange={setOpen}>
          <PopoverTrigger asChild>
            <button
              type="button"
              data-testid="subagent-pill"
              aria-label={pillLabel}
              className="glass inline-flex h-control-sm max-w-full items-center gap-2 rounded-full px-3 text-xs text-muted-foreground transition-colors outline-none hover:text-foreground focus-visible:border-ring focus-visible:ring-[3px] focus-visible:ring-ring/50 data-[state=open]:ring-2 data-[state=open]:ring-ring/40"
            >
              {hasPlan ? (
                <ListTodo className="size-icon shrink-0" aria-hidden="true" />
              ) : (
                <ListTree className="size-icon shrink-0" aria-hidden="true" />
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
                className={cn("size-icon shrink-0 transition-transform duration-200", open && "rotate-180")}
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
            className="glass-strong w-[min(92vw,440px)] rounded-xl p-2 text-popover-foreground"
          >
            <div
              ref={setScrollEl}
              data-testid="subagent-popover-scroll"
              className="scrollbar-thin max-h-[min(60vh,400px)] overflow-y-auto pb-1"
            >
              <div className="flex flex-col">
                {hasPlan && plan ? (
                  <>
                    <PlanSection plan={plan} />
                    {entries.length > 0 ? <Separator className="my-2" /> : null}
                  </>
                ) : null}
                {entries.length > 0 ? (
                  <div className="flex flex-col" data-testid="subagent-list">
                    {runningEntries.length > 0 && historyEntries.length > 0 ? (
                      <SubagentGroupHeader
                        label="运行中"
                        count={runningEntries.length}
                        testId="subagent-group-running"
                      />
                    ) : null}
                    {runningEntries.map(renderSubagentRow)}
                    {historyEntries.length > 0 && runningEntries.length > 0 ? (
                      <SubagentGroupHeader
                        label="历史记录"
                        count={historyEntries.length}
                        testId="subagent-group-history"
                        divided
                      />
                    ) : null}
                    {historyEntries.map(renderSubagentRow)}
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
  const { activeChatSessionId, activeProjectId, sessions } = useAppStore();
  const [urlSessionId, setUrlSessionId] = React.useState<string | null>(() => readUrlSessionId());
  const [bashTasks, setBashTasks] = React.useState<TaskItem[]>([]);
  const [unsupported, setUnsupported] = React.useState(false);
  const [loadError, setLoadError] = React.useState<string | null>(null);
  const [localTask, setLocalTask] = React.useState<TaskItem | null>(null);
  const [localOpen, setLocalOpen] = React.useState(false);

  const propSessionId = sessionId?.trim() ? sessionId : null;
  const effectiveSessionId = propSessionId || activeChatSessionId || urlSessionId;
  const sessionProjectId = React.useMemo(() => {
    if (!effectiveSessionId) return null;
    const listed = sessions.find((session) => session.id === effectiveSessionId)?.project_id?.trim();
    if (listed) return listed;
    return effectiveSessionId === activeChatSessionId ? (activeProjectId ?? null) : null;
  }, [sessions, effectiveSessionId, activeChatSessionId, activeProjectId]);
  const sessionProjectIdRef = React.useRef<string | null>(sessionProjectId);
  sessionProjectIdRef.current = sessionProjectId;

  // biome-ignore lint/correctness/useExhaustiveDependencies: urlSessionId is a deliberate trigger when the URL session changes (popstate); sessionProjectId scopes the request
  React.useEffect(() => {
    if (!open) return;
    const syncedUrlSessionId = readUrlSessionId();
    setUrlSessionId(syncedUrlSessionId);
    const targetSessionId = propSessionId || activeChatSessionId || syncedUrlSessionId;
    if (!targetSessionId) {
      // Draft / no session: never surface global unowned Bash tasks in the chat popover.
      setBashTasks([]);
      setLoadError(null);
      return;
    }
    const requestedProjectId = sessionProjectId;

    let disposed = false;
    let inFlight = false;
    let controller: AbortController | null = null;
    setLoadError(null);

    const load = async () => {
      if (inFlight || disposed) return;
      inFlight = true;
      controller = new AbortController();
      try {
        // Server-side session + owning-project scope: only this conversation's background Bash
        // tasks, validated against the session's project on the backend.
        const list = await fetchTasks(
          {
            kind: "bash",
            session_id: targetSessionId,
            ...(requestedProjectId ? { project_id: requestedProjectId } : {}),
          },
          controller.signal,
        );
        if (disposed) return;
        setBashTasks(list);
        setLoadError(null);
        setUnsupported(false);
      } catch (error) {
        if (disposed || controller?.signal.aborted || isAbortError(error)) return;
        if (error instanceof TaskApiError && error.status === 404) {
          setUnsupported(true);
          return;
        }
        // A 403 caused by switching project while the request was in flight is not an error.
        if (
          isStaleScopeError(
            error,
            { projectId: requestedProjectId, sessionId: targetSessionId },
            { projectId: sessionProjectIdRef.current, sessionId: targetSessionId },
          )
        ) {
          return;
        }
        setLoadError(errorMessage(error));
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
  }, [open, propSessionId, activeChatSessionId, urlSessionId, sessionProjectId]);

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
        <Separator className="my-2" />
        <div className="flex items-center justify-between px-2 py-1">
          <span className="flex items-center gap-2 text-[11px] font-medium text-muted-foreground">
            <Terminal className="size-icon" aria-hidden="true" />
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

        {loadError ? (
          <p className="px-2 py-2 text-[11px] text-destructive" role="alert" data-testid="background-tasks-error">
            加载后台命令失败：{loadError}
          </p>
        ) : sessionBashTasks.length === 0 ? (
          showEmptyHint ? (
            <p className="px-2 py-2 text-[11px] text-muted-foreground/75" data-testid="background-tasks-empty">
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
                  className="flex w-full items-center gap-3 rounded-lg px-2 py-2 text-left transition-colors outline-none hover:bg-accent focus-visible:bg-accent focus-visible:ring-2 focus-visible:ring-ring/40"
                >
                  <TaskStatusIcon status={task.status} className="size-icon" />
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
                className="px-2 py-2 text-center text-[11px] text-muted-foreground hover:text-foreground hover:underline"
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
        "glass inline-flex max-w-65 shrink-0 items-center gap-2 rounded-full px-3 py-1 text-left text-[11px] transition-colors outline-none focus-visible:ring-2 focus-visible:ring-ring/50",
        active ? "border-primary/60 text-foreground ring-2 ring-primary/20" : "text-foreground/90",
        entry.status === "failed" && !active && "border-destructive/40",
      )}
    >
      <SubagentStatusIcon status={entry.status} className="size-icon" />
      <span className="shrink-0 font-mono text-[11px] font-semibold">{entry.agentType}</span>
      {entry.description ? (
        <span className="max-w-33 min-w-0 truncate text-[11px] text-muted-foreground">{entry.description}</span>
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
