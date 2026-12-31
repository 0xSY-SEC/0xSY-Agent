"use client";

import {
  ArrowDown,
  Bot,
  Check,
  CircleAlert,
  Copy,
  Eraser,
  Loader2,
  RefreshCw,
  ScrollText,
  Square,
  Terminal,
  X,
} from "lucide-react";
import * as React from "react";
import { toast } from "sonner";
import { AppLink } from "@/components/app-link";
import { Button } from "@/components/ui/button";
import { Sheet, SheetClose, SheetContent, SheetDescription, SheetTitle } from "@/components/ui/sheet";
import { useTicker } from "@/hooks/use-ticker";
import { formatDateTime, formatTokens } from "@/lib/format";
import {
  fetchTaskOutput,
  formatTaskElapsed,
  isTaskActive,
  isTaskTerminal,
  parseTaskStatus,
  stopTaskById,
  TaskApiError,
  type TaskItem,
  type TaskStatus,
  taskDisplayTitle,
  taskScopeForTask,
  toEpochMs,
} from "@/lib/tasks";
import { cn, copyText, errorMessage, isAbortError } from "@/lib/utils";
import { TaskStatusBadge } from "./task-status-badge";

const POLL_INTERVAL_MS = 1000;
/** Number of extra pulls after the first empty `eof: true` response before stopping the tail. */
const EOF_EXTRA_CONFIRMATIONS = 2;

type TailPhase = "streaming" | "confirming" | "done";

export interface TaskLogSheetProps {
  /** Task snapshot (kept non-null by parent during close animation). */
  task: TaskItem | null;
  open: boolean;
  onOpenChange: (open: boolean) => void;
  /** Notify the caller that task state may have changed (e.g. after stop) so lists can refresh. */
  onRefreshRequest?: () => void;
}

function TaskLogSheetInner({ task, open, onOpenChange, onRefreshRequest }: TaskLogSheetProps) {
  const taskId = task?.id ?? null;
  const taskKind = task?.kind ?? "bash";
  const isAgentTask = taskKind === "agent";
  const taskProjectId = task?.project_id ?? null;
  const taskSessionId = task?.session_id ?? null;
  const ownerScope = React.useMemo(
    () => taskScopeForTask({ project_id: taskProjectId, session_id: taskSessionId }),
    [taskProjectId, taskSessionId],
  );

  const [output, setOutput] = React.useState("");
  const [committedOffset, setCommittedOffset] = React.useState(0);
  const [tailPhase, setTailPhase] = React.useState<TailPhase>("streaming");
  const [fetchError, setFetchError] = React.useState<string | null>(null);
  const [terminalError, setTerminalError] = React.useState<string | null>(null);
  const [initialLoading, setInitialLoading] = React.useState(true);
  const [liveStatus, setLiveStatus] = React.useState<TaskStatus>(task?.status ?? "pending");
  const [reloadNonce, setReloadNonce] = React.useState(0);
  const [stopping, setStopping] = React.useState(false);
  const [endedNotice, setEndedNotice] = React.useState(false);
  const [clearedNotice, setClearedNotice] = React.useState(false);
  const [showJump, setShowJump] = React.useState(false);
  const [copiedAll, setCopiedAll] = React.useState(false);
  const copyTimerRef = React.useRef<number | null>(null);

  const scrollRef = React.useRef<HTMLDivElement>(null);
  const stickRef = React.useRef(true);
  const pullNowRef = React.useRef<() => void>(() => {});

  React.useEffect(
    () => () => {
      if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
    },
    [],
  );

  // Sync status with board/list polling updates of the task record.
  React.useEffect(() => {
    if (task) setLiveStatus(task.status);
  }, [task]);

  // A different task (or reopening the sheet) clears the previous "already ended" notice.
  // biome-ignore lint/correctness/useExhaustiveDependencies: taskId is a deliberate trigger for switching tasks
  React.useEffect(() => {
    if (!open) return;
    setEndedNotice(false);
  }, [open, taskId]);

  const now = useTicker(Boolean(open && taskId && isTaskActive(liveStatus) && !endedNotice && !terminalError));

  // Incremental output tail loop. Single sequential in-flight request at a time (scheduled with setTimeout
  // after each response settles), plus cursor monotonicity checks so stale/duplicate responses never overwrite text.
  // biome-ignore lint/correctness/useExhaustiveDependencies: reloadNonce is a deliberate manual-refresh trigger
  React.useEffect(() => {
    if (!open || !taskId) return;

    let disposed = false;
    let offset = 0;
    let started = false;
    let lastSnapshot = "";
    let eofEmptyCount = 0;
    let timer: ReturnType<typeof setTimeout> | null = null;
    let controller: AbortController | null = null;
    let inFlight = false;
    let pendingImmediate = false;
    let terminal = false;

    setOutput("");
    setCommittedOffset(0);
    setTailPhase("streaming");
    setFetchError(null);
    setTerminalError(null);
    setInitialLoading(true);
    setClearedNotice(false);
    stickRef.current = true;
    setShowJump(false);

    const scheduleNext = (delayMs: number) => {
      if (disposed || terminal) return;
      if (timer !== null) clearTimeout(timer);
      timer = setTimeout(() => {
        timer = null;
        void tick();
      }, delayMs);
    };

    const tick = async (): Promise<void> => {
      if (disposed) return;
      if (inFlight) {
        pendingImmediate = true;
        return;
      }
      inFlight = true;
      controller = new AbortController();
      try {
        const chunk = await fetchTaskOutput(taskId, offset, ownerScope, controller.signal);
        if (disposed) return;

        const nextOffset =
          Number.isFinite(chunk.next_offset) && chunk.next_offset >= 0 ? Math.floor(chunk.next_offset) : offset;

        // Cursor regression: the backend restarts from offset 0 when the log file was truncated or
        // replaced underneath the cursor (`read_file_slice`). Treat it as a fresh log: replace the
        // local output with the new slice and continue from its cursor (never ignore it forever).
        const rewound = started && nextOffset < offset;
        if (rewound) {
          offset = 0;
          lastSnapshot = "";
          eofEmptyCount = 0;
        }

        setFetchError(null);
        setInitialLoading(false);

        const isFirst = !started;
        const prevOffset = offset;
        started = true;
        let appendedNew = false;

        if (taskKind === "agent" && nextOffset === 0) {
          // Agent tasks return their result snapshot with next_offset = 0; replace instead of appending
          // so repeated polls never duplicate the result text. Skip no-op snapshots (e.g. after 清空屏幕).
          if (chunk.text && chunk.text !== lastSnapshot) {
            appendedNew = chunk.text.length > lastSnapshot.length;
            lastSnapshot = chunk.text;
            setOutput(chunk.text);
          }
        } else if (rewound) {
          if (chunk.text) {
            appendedNew = true;
            setOutput(chunk.text);
          } else {
            setOutput("");
          }
          offset = nextOffset;
          setCommittedOffset(nextOffset);
        } else if (isFirst || nextOffset > prevOffset) {
          // Byte-cursor mode (Bash): only append when the cursor advanced past what we already committed.
          // If nextOffset === prevOffset the cursor did not move, so chunk.text is a duplicate of bytes we have.
          if (chunk.text) {
            appendedNew = true;
            setOutput((prev) => prev + chunk.text);
          }
          offset = nextOffset;
          setCommittedOffset(nextOffset);
        }

        const chunkStatus = parseTaskStatus(chunk.status);
        if (chunkStatus) setLiveStatus(chunkStatus);

        if (chunk.eof && chunkStatus && isTaskTerminal(chunkStatus)) {
          // Historical / already-finished task: the returned slice covers the whole log, so stop
          // immediately instead of spending extra EOF confirmation polls.
          setTailPhase("done");
          return;
        }

        if (chunk.eof && !appendedNew) {
          // Process finished and no new payload in this pull: confirm 1–2 more times, then stop polling.
          eofEmptyCount += 1;
          if (eofEmptyCount > EOF_EXTRA_CONFIRMATIONS) {
            setTailPhase("done");
            return;
          }
          setTailPhase("confirming");
          scheduleNext(POLL_INTERVAL_MS);
        } else {
          eofEmptyCount = 0;
          setTailPhase("streaming");
          scheduleNext(POLL_INTERVAL_MS);
        }
      } catch (error) {
        if (disposed || isAbortError(error)) return;
        setInitialLoading(false);
        const status = error instanceof TaskApiError ? error.status : 0;
        if (status === 404) {
          // Persisted task/output missing: never spin in a 404 retry loop — stop with a terminal error.
          terminal = true;
          setFetchError(null);
          setTerminalError("任务不存在或日志已被清理（HTTP 404），无法读取输出");
          setTailPhase("done");
          return;
        }
        setTerminalError(null);
        setFetchError(errorMessage(error));
        // Keep tailing across transient errors, retrying a bit slower.
        scheduleNext(2000);
      } finally {
        inFlight = false;
        controller = null;
        if (!disposed && pendingImmediate) {
          pendingImmediate = false;
          scheduleNext(0);
        }
      }
    };

    pullNowRef.current = () => {
      if (disposed) return;
      eofEmptyCount = 0;
      setTailPhase("streaming");
      if (timer !== null) {
        clearTimeout(timer);
        timer = null;
      }
      void tick();
    };

    void tick();

    return () => {
      disposed = true;
      pullNowRef.current = () => {};
      if (timer !== null) clearTimeout(timer);
      controller?.abort();
    };
  }, [open, taskId, taskKind, ownerScope, reloadNonce]);

  // Stick to bottom on new content unless the user scrolled up.
  // biome-ignore lint/correctness/useExhaustiveDependencies: output and initialLoading are triggers for pinning to bottom
  React.useEffect(() => {
    if (!open || !stickRef.current) return;
    const el = scrollRef.current;
    if (el) el.scrollTop = el.scrollHeight;
  }, [output, open, initialLoading]);

  const handleScroll = React.useCallback(() => {
    const el = scrollRef.current;
    if (!el) return;
    const distance = el.scrollHeight - el.scrollTop - el.clientHeight;
    const nearBottom = distance < 56;
    stickRef.current = nearBottom;
    setShowJump(!nearBottom);
  }, []);

  const scrollToBottom = React.useCallback(() => {
    const el = scrollRef.current;
    if (!el) return;
    stickRef.current = true;
    el.scrollTo({ top: el.scrollHeight, behavior: "auto" });
    setShowJump(false);
  }, []);

  const handleRefresh = React.useCallback(() => {
    stickRef.current = true;
    setReloadNonce((n) => n + 1);
    if (taskId) onRefreshRequest?.();
  }, [taskId, onRefreshRequest]);

  const handleClearScreen = React.useCallback(() => {
    setOutput("");
    setClearedNotice(true);
  }, []);

  const handleCopyAll = React.useCallback(async () => {
    if (!output) return;
    const ok = await copyText(output);
    if (!ok) {
      toast.error("复制失败", { description: "无法访问剪贴板" });
      return;
    }
    setCopiedAll(true);
    if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
    copyTimerRef.current = window.setTimeout(() => setCopiedAll(false), 1600);
    toast.success(isAgentTask ? "已复制全部结果" : "已复制全部日志", {
      description: `${output.length.toLocaleString()} 字符`,
    });
  }, [isAgentTask, output]);

  const handleStop = React.useCallback(async () => {
    if (!task || stopping || endedNotice || !isTaskActive(liveStatus)) return;
    const isAgent = task.kind === "agent";
    setStopping(true);
    try {
      const res = await stopTaskById(task.id, taskScopeForTask(task));
      toast.success(res.was_running ? (isAgent ? "已发送停止子 Agent 指令" : "已发送停止指令") : "任务已不在运行中", {
        description: res.was_running
          ? isAgent
            ? "正在终止子 Agent 并同步最新结果…"
            : "正在终止后台进程并拉取剩余输出…"
          : "已同步最新输出与状态",
      });
      pullNowRef.current();
      onRefreshRequest?.();
    } catch (error) {
      if (error instanceof TaskApiError && error.status === 409) {
        // Historical / already-finished task: read-only log, stop is no longer possible.
        setEndedNotice(true);
        toast.info("任务已结束", { description: "该任务已不在运行中，无法停止" });
        pullNowRef.current();
        onRefreshRequest?.();
      } else if (error instanceof TaskApiError && error.status === 404) {
        setTerminalError("任务不存在或已被清理（HTTP 404），无法读取输出");
        toast.error("任务不存在", { description: "该任务可能已被清理" });
        onRefreshRequest?.();
      } else {
        toast.error("停止任务失败", { description: errorMessage(error) });
      }
    } finally {
      setStopping(false);
    }
  }, [task, stopping, liveStatus, endedNotice, onRefreshRequest]);

  const canStop = Boolean(task && isTaskActive(liveStatus) && !endedNotice && !terminalError);
  const titleText = task ? taskDisplayTitle(task) : "";
  const startMs = task ? toEpochMs(task.started_at) : 0;
  const tailLabel =
    tailPhase === "done"
      ? isAgentTask
        ? "结果已结束（已停止轮询）"
        : "输出已结束（已停止轮询）"
      : tailPhase === "confirming"
        ? isAgentTask
          ? "结果收尾确认中…"
          : "输出结束，确认收尾中…"
        : isTaskActive(liveStatus)
          ? isAgentTask
            ? "子 Agent 运行中 · 每 1s 刷新结果"
            : "实时 tail · 每 1s 增量刷新"
          : isAgentTask
            ? "正在读取结果…"
            : "正在读取输出…";
  const tailStatusText = terminalError
    ? terminalError
    : fetchError
      ? `拉取失败：${fetchError}（自动重试中）`
      : tailLabel;

  return (
    <Sheet open={open && Boolean(task)} onOpenChange={onOpenChange}>
      <SheetContent
        side="right"
        showCloseButton={false}
        className="flex w-full flex-col gap-0 p-0 sm:max-w-[640px]"
        data-testid="task-log-sheet"
      >
        {task ? (
          <>
            <div className="flex shrink-0 items-start gap-3 border-b px-4 py-4 md:px-5">
              <div
                className={cn(
                  "flex size-icon-xl shrink-0 items-center justify-center rounded-md border bg-muted/40",
                  liveStatus === "failed"
                    ? "border-red-500/30 text-red-500"
                    : liveStatus === "running"
                      ? "border-blue-500/30 text-blue-500 dark:text-blue-400"
                      : "text-foreground",
                )}
              >
                {task.kind === "bash" ? (
                  <Terminal className="size-icon-md" aria-hidden="true" />
                ) : (
                  <Bot className="size-icon-md" aria-hidden="true" />
                )}
              </div>
              <div className="min-w-0 flex-1 space-y-2">
                <div className="flex flex-wrap items-center gap-2 pr-1">
                  <SheetTitle className="min-w-0 max-w-full truncate text-sm leading-5 font-semibold" title={titleText}>
                    {task.kind === "bash" && task.command
                      ? task.description || "后台命令"
                      : titleText || (task.kind === "bash" ? "后台命令" : "子 Agent 详情")}
                  </SheetTitle>
                  <TaskStatusBadge status={liveStatus} />
                  {endedNotice || isTaskTerminal(liveStatus) ? (
                    <span
                      className="text-[11px] text-muted-foreground"
                      data-testid="task-log-ended"
                      title="任务已结束，日志为只读"
                    >
                      任务已结束
                    </span>
                  ) : null}
                </div>

                {task.kind === "bash" || task.command ? (
                  <code
                    className="block max-h-24 overflow-y-auto rounded-sm border bg-muted/40 px-3 py-2 font-mono text-xs leading-relaxed break-all whitespace-pre-wrap text-foreground scrollbar-thin"
                    data-testid="task-log-command"
                    title={task.command ?? undefined}
                  >
                    {task.kind === "bash" ? "$ " : ""}
                    {task.command || task.description || task.id}
                  </code>
                ) : null}

                <SheetDescription className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-muted-foreground">
                  {isAgentTask ? (
                    <>
                      <span data-testid="task-log-turns">
                        轮次 <span className="font-mono tabular-nums text-foreground/85">{task.turns}</span>
                      </span>
                      <span
                        data-testid="task-log-tokens"
                        title={`输入 ${task.input_tokens} · 输出 ${task.output_tokens} tokens`}
                      >
                        Tokens{" "}
                        <span className="font-mono tabular-nums text-foreground/85">
                          输入 {formatTokens(task.input_tokens)} · 输出 {formatTokens(task.output_tokens)}
                        </span>
                      </span>
                    </>
                  ) : (
                    <span className="font-mono tabular-nums" data-testid="task-log-pid">
                      PID: {task.pid ? task.pid : "—"}
                    </span>
                  )}
                  <span>
                    运行时间{" "}
                    <span className="font-mono tabular-nums text-foreground/85" data-testid="task-log-elapsed">
                      {formatTaskElapsed({ ...task, status: liveStatus }, now)}
                    </span>
                  </span>
                  <span>
                    开始时间{" "}
                    <span className="font-mono text-foreground/85" data-testid="task-log-started-at">
                      {startMs > 0 ? formatDateTime(startMs) : "—"}
                    </span>
                  </span>
                  <span className="max-w-full truncate font-mono text-muted-foreground/80" title={task.id}>
                    ID: {task.id}
                  </span>
                </SheetDescription>
                {task.cwd ? (
                  <p className="truncate font-mono text-[10px] text-muted-foreground/75" title={task.cwd}>
                    cwd: {task.cwd}
                  </p>
                ) : null}
              </div>

              {canStop ? (
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  disabled={stopping}
                  onClick={() => void handleStop()}
                  aria-label={isAgentTask ? `停止子 Agent：${titleText}` : `停止进程：${titleText}`}
                  title={isAgentTask ? "停止该后台子 Agent 任务" : "终止该后台进程 / 任务"}
                  data-testid="task-log-stop"
                  className="h-control-sm shrink-0 gap-1 px-3 text-xs text-muted-foreground hover:border-destructive/40 hover:bg-destructive/10 hover:text-destructive"
                >
                  {stopping ? (
                    <Loader2 className="size-icon animate-spin" aria-hidden="true" />
                  ) : (
                    <Square className="size-icon fill-current" aria-hidden="true" />
                  )}
                  {isAgentTask ? "停止子 Agent" : "停止进程"}
                </Button>
              ) : null}
              <SheetClose asChild>
                <Button
                  type="button"
                  variant="ghost"
                  size="icon-sm"
                  aria-label="关闭日志抽屉"
                  title="关闭"
                  data-testid="task-log-close"
                  className="shrink-0 text-muted-foreground hover:text-foreground"
                >
                  <X className="size-icon" />
                </Button>
              </SheetClose>
            </div>

            <div className="flex shrink-0 flex-wrap items-center justify-between gap-2 border-b bg-muted/20 px-4 py-2 md:px-5">
              <div className="flex min-w-0 items-center gap-2 text-[11px] text-muted-foreground" role="status">
                <span
                  className={cn(
                    "size-2 shrink-0 rounded-full",
                    terminalError
                      ? "bg-destructive"
                      : tailPhase === "done"
                        ? "bg-emerald-500"
                        : "animate-pulse bg-blue-500",
                  )}
                  aria-hidden="true"
                />
                <span data-testid="task-log-tail-state">{tailStatusText}</span>
              </div>
              <div className="flex items-center gap-2">
                <Button
                  type="button"
                  variant="outline"
                  size="xs"
                  disabled={!output}
                  onClick={() => void handleCopyAll()}
                  title={isAgentTask ? "复制全部结果文本" : "复制当前全部日志文本"}
                  aria-label={isAgentTask ? "复制全部结果" : "复制全部日志"}
                  data-testid="task-log-copy-all"
                  className="h-control-sm gap-1 text-xs"
                >
                  {copiedAll ? (
                    <Check className="size-icon text-emerald-600" aria-hidden="true" />
                  ) : (
                    <Copy className="size-icon" aria-hidden="true" />
                  )}
                  复制全部
                </Button>
                {!isAgentTask ? (
                  <Button
                    type="button"
                    variant="ghost"
                    size="xs"
                    onClick={handleClearScreen}
                    title="只清空当前窗口显示，不会删除服务端日志文件"
                    data-testid="task-log-clear"
                    className="h-control-sm text-xs text-muted-foreground hover:text-foreground"
                  >
                    <Eraser className="size-icon" aria-hidden="true" />
                    清空屏幕
                  </Button>
                ) : null}
                <Button
                  type="button"
                  variant="outline"
                  size="xs"
                  onClick={handleRefresh}
                  title={isAgentTask ? "重新加载子 Agent 结果" : "从 offset=0 重新加载完整输出"}
                  data-testid="task-log-refresh"
                  className="h-control-sm text-xs"
                >
                  <RefreshCw className="size-icon" aria-hidden="true" />
                  刷新
                </Button>
                {taskId ? (
                  <Button asChild variant="outline" size="xs" className="h-control-sm text-xs">
                    <AppLink
                      href={`/logs?task_id=${encodeURIComponent(taskId)}&task_name=${encodeURIComponent(titleText || taskId)}`}
                      data-testid="task-log-center-link"
                      title="在日志中心查看该任务的日志"
                    >
                      <ScrollText className="size-icon" aria-hidden="true" />
                      任务日志
                    </AppLink>
                  </Button>
                ) : null}
              </div>
            </div>

            {task.error ? (
              <div
                className="mx-4 mt-3 shrink-0 rounded-sm border border-red-500/30 bg-red-500/10 px-3 py-2 font-mono text-xs break-words whitespace-pre-wrap text-red-600 md:mx-5 dark:text-red-400"
                data-testid="task-log-error"
              >
                {task.error}
              </div>
            ) : null}

            <div className="relative min-h-0 flex-1 bg-muted/30 text-foreground dark:bg-zinc-950 dark:text-zinc-100">
              <div
                ref={scrollRef}
                onScroll={handleScroll}
                className="scrollbar-thin h-full overflow-auto"
                data-testid="task-log-scroll"
              >
                <pre
                  className="min-h-full p-4 font-mono text-xs leading-relaxed break-words whitespace-pre-wrap"
                  data-testid="task-log-pre"
                >
                  {output}
                </pre>
                {!output ? (
                  <div className="pointer-events-none absolute inset-0 flex items-center justify-center px-6 text-center font-mono text-xs text-muted-foreground dark:text-zinc-500">
                    {initialLoading
                      ? isAgentTask
                        ? "正在读取结果…"
                        : "正在读取输出…"
                      : terminalError
                        ? terminalError
                        : clearedNotice
                          ? "屏幕已清空（仅清除本地显示，服务端日志保留；点击「刷新」重新加载）"
                          : isTaskActive(liveStatus)
                            ? isAgentTask
                              ? "子 Agent 运行中，完成后显示结果"
                              : "进程正在运行，等待输出…"
                            : task.kind === "agent"
                              ? "（暂无结果文本）"
                              : "（无输出内容）"}
                  </div>
                ) : null}
              </div>
              {showJump ? (
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={scrollToBottom}
                  aria-label="回到底部"
                  title="回到底部"
                  data-testid="task-log-jump-bottom"
                  className="absolute right-4 bottom-4 z-10 gap-1 rounded-full border bg-background/95 text-foreground shadow-md hover:bg-accent hover:text-accent-foreground"
                >
                  <ArrowDown className="size-icon" aria-hidden="true" />
                  回到底部
                </Button>
              ) : null}
            </div>

            <div className="flex shrink-0 flex-wrap items-center justify-between gap-2 border-t bg-muted/20 px-4 py-3 text-[11px] text-muted-foreground md:px-5">
              <div className="flex min-w-0 flex-wrap items-center gap-x-3 gap-y-1">
                {!isAgentTask ? (
                  <span className="font-mono tabular-nums" data-testid="task-log-offset">
                    offset: {committedOffset}
                  </span>
                ) : null}
                <span className="tabular-nums">
                  {isAgentTask ? "结果 " : ""}
                  {output.length.toLocaleString()} 字符
                </span>
              </div>
              {!isAgentTask ? (
                <span className="flex items-center gap-1 text-[10px] text-muted-foreground/80">
                  <CircleAlert className="size-icon shrink-0" aria-hidden="true" />
                  清空屏幕只清除本地显示，不影响服务端日志
                </span>
              ) : null}
            </div>
          </>
        ) : null}
      </SheetContent>
    </Sheet>
  );
}

export const TaskLogSheet = React.memo(TaskLogSheetInner);
