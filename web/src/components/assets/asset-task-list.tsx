"use client";

import { ChevronRight, CircleAlert, Loader2, Square } from "lucide-react";
import * as React from "react";
import { toast } from "sonner";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  type AssetCollectStatus,
  type AssetCollectTask,
  assetTaskKindLabel,
  cancelAssetTask,
  type DueDiligenceCandidate,
  getAssetTask,
  isCollectTaskActive,
  type TrackedAssetTask,
} from "@/lib/assets";
import { cn, errorMessage, isAbortError } from "@/lib/utils";

const POLL_INTERVAL_MS = 1500;

const STATUS_META: Record<AssetCollectStatus, { label: string; className: string }> = {
  pending: { label: "排队中", className: "border-border bg-muted text-muted-foreground" },
  running: {
    label: "进行中",
    className: "border-sky-500/30 bg-sky-500/10 text-sky-700 dark:text-sky-300",
  },
  completed: {
    label: "已完成",
    className: "border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300",
  },
  failed: { label: "失败", className: "border-destructive/30 bg-destructive/10 text-destructive" },
  cancelled: { label: "已取消", className: "border-border bg-muted text-muted-foreground" },
};

function shortTaskId(id: string): string {
  return id.length > 14 ? `${id.slice(0, 14)}…` : id;
}

function AssetTaskItem({
  tracked,
  onUpdate,
  onRetryDueDiligence,
}: {
  tracked: TrackedAssetTask;
  onUpdate: (taskId: string, next: AssetCollectTask) => void;
  onRetryDueDiligence?: (tracked: TrackedAssetTask, candidate: DueDiligenceCandidate) => Promise<void>;
}) {
  const task = tracked.task;
  const taskId = tracked.id;
  const active = isCollectTaskActive(task.status);
  const [pollError, setPollError] = React.useState<string | null>(null);
  const [cancelling, setCancelling] = React.useState(false);
  const [retryingEntid, setRetryingEntid] = React.useState<string | null>(null);
  const [candidateError, setCandidateError] = React.useState<string | null>(null);

  const candidates = tracked.kind === "due_diligence" ? task.candidates : [];

  const handlePickCandidate = async (candidate: DueDiligenceCandidate) => {
    if (!onRetryDueDiligence || retryingEntid) return;
    setCandidateError(null);
    setRetryingEntid(candidate.entid);
    try {
      await onRetryDueDiligence(tracked, candidate);
    } catch (error) {
      const message = errorMessage(error);
      setCandidateError(message);
      toast.error("重新发起尽调失败", { description: message });
    } finally {
      setRetryingEntid(null);
    }
  };

  React.useEffect(() => {
    if (!active) {
      setPollError(null);
      return;
    }
    let disposed = false;
    let inFlight = false;
    const controller = new AbortController();
    const poll = async () => {
      if (disposed || inFlight) return;
      inFlight = true;
      try {
        const next = await getAssetTask(tracked.kind, taskId, {
          project_id: tracked.scope.project_id,
          session_id: tracked.scope.session_id,
          signal: controller.signal,
        });
        if (disposed) return;
        setPollError(null);
        onUpdate(taskId, next);
      } catch (error) {
        if (disposed || isAbortError(error)) return;
        setPollError(errorMessage(error));
      } finally {
        inFlight = false;
      }
    };
    const timer = window.setInterval(() => {
      if (typeof document !== "undefined" && document.visibilityState === "hidden") return;
      void poll();
    }, POLL_INTERVAL_MS);
    void poll();
    return () => {
      disposed = true;
      window.clearInterval(timer);
      controller.abort();
    };
  }, [active, tracked.kind, taskId, tracked.scope.project_id, tracked.scope.session_id, onUpdate]);

  const handleCancel = async () => {
    if (!active || cancelling) return;
    setCancelling(true);
    setPollError(null);
    try {
      const next = await cancelAssetTask(tracked.kind, taskId, {
        project_id: tracked.scope.project_id,
        session_id: tracked.scope.session_id,
      });
      onUpdate(taskId, next);
      toast.success("已发送取消请求", {
        description: next.status === "cancelled" ? "任务已取消" : "任务正在停止…",
      });
    } catch (error) {
      const message = errorMessage(error);
      setPollError(message);
      toast.error("取消任务失败", { description: message });
    } finally {
      setCancelling(false);
    }
  };

  const statusMeta = STATUS_META[task.status];

  return (
    <div
      className="space-y-2 rounded-md border border-border/60 bg-muted/20 p-3"
      data-testid={`asset-task-item-${taskId}`}
      data-task-kind={tracked.kind}
      data-task-status={task.status}
    >
      <div className="flex flex-wrap items-center gap-2 text-xs">
        <Badge variant="secondary" className="font-normal" data-testid={`asset-task-kind-${taskId}`}>
          {assetTaskKindLabel(tracked.kind)}
        </Badge>
        <span className="min-w-0 max-w-full truncate font-mono font-medium text-foreground" title={tracked.target}>
          {tracked.target || task.domain || "资产任务"}
        </span>
        <Badge
          variant="outline"
          className={cn("gap-1 font-normal", statusMeta.className)}
          data-testid={`asset-task-status-${taskId}`}
        >
          {active ? <Loader2 className="size-icon animate-spin" aria-hidden="true" /> : null}
          {statusMeta.label}
        </Badge>
        <div className="ml-auto flex items-center gap-2">
          <span className="font-mono text-[10px] text-muted-foreground" title={`任务 ID：${taskId}`}>
            #{shortTaskId(taskId)}
          </span>
          {active ? (
            <Button
              type="button"
              variant="outline"
              size="xs"
              onClick={() => void handleCancel()}
              disabled={cancelling}
              data-testid={`asset-task-cancel-${taskId}`}
              className="h-control-xs gap-1 text-[11px]"
            >
              {cancelling ? (
                <Loader2 className="size-icon animate-spin" aria-hidden="true" />
              ) : (
                <Square className="size-icon" aria-hidden="true" />
              )}
              {cancelling ? "取消中…" : "取消任务"}
            </Button>
          ) : null}
        </div>
      </div>

      {tracked.note ? (
        <p
          className="break-words text-[11px] leading-relaxed text-muted-foreground"
          data-testid={`asset-task-note-${taskId}`}
        >
          {tracked.note}
        </p>
      ) : null}

      <div className="space-y-1">
        <div
          className="h-2 overflow-hidden rounded-full bg-muted"
          role="progressbar"
          aria-label={`${assetTaskKindLabel(tracked.kind)}进度`}
          aria-valuemin={0}
          aria-valuemax={100}
          aria-valuenow={task.progress.percent}
          data-testid={`asset-task-progress-${taskId}`}
        >
          <div
            className={cn(
              "h-full rounded-full transition-[width] duration-300",
              task.status === "failed"
                ? "bg-destructive"
                : task.status === "completed"
                  ? "bg-emerald-500"
                  : "bg-sky-500",
            )}
            style={{ width: `${task.progress.percent}%` }}
          />
        </div>
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-muted-foreground">
          <span className="tabular-nums" data-testid={`asset-task-counts-${taskId}`}>
            {task.progress.done}
            {task.progress.total > 0 ? ` / ${task.progress.total}` : ""} · {task.progress.percent}%
          </span>
          {task.progress.message ? (
            <span className="min-w-0 break-words" data-testid={`asset-task-message-${taskId}`}>
              {task.progress.message}
            </span>
          ) : null}
        </div>
      </div>

      {task.error ? (
        <p
          className="flex items-start gap-2 rounded-md border border-destructive/30 bg-destructive/5 px-2 py-1.5 text-[11px] leading-relaxed break-words whitespace-pre-wrap text-destructive"
          role="alert"
          data-testid={`asset-task-error-${taskId}`}
        >
          <CircleAlert className="size-icon shrink-0 icon-first-line" aria-hidden="true" />
          <span className="min-w-0 flex-1">{task.error}</span>
        </p>
      ) : null}

      {candidates.length > 0 ? (
        <div
          className="space-y-1.5 rounded-md border border-amber-500/30 bg-amber-500/10 p-2.5"
          data-testid={`asset-dd-candidates-${taskId}`}
        >
          <p className="text-[11px] font-medium text-amber-900 dark:text-amber-100">
            企业搜索返回多个候选，请选择要尽调的企业（点击后自动带上标识重新发起）：
          </p>
          <div className="flex flex-col gap-1">
            {candidates.map((candidate) => (
              <button
                key={candidate.entid}
                type="button"
                disabled={Boolean(retryingEntid)}
                onClick={() => void handlePickCandidate(candidate)}
                data-testid={`asset-dd-candidate-${candidate.entid}`}
                className="flex min-w-0 items-center gap-2 rounded-sm border border-border/60 bg-background/70 px-2 py-1.5 text-left text-xs transition-colors hover:bg-background disabled:pointer-events-none disabled:opacity-60"
              >
                <span className="min-w-0 flex-1 truncate font-medium text-foreground" title={candidate.name}>
                  {candidate.name}
                </span>
                <span
                  className="max-w-[45%] shrink-0 truncate font-mono text-[10px] text-muted-foreground"
                  title={candidate.entid}
                >
                  {candidate.entid}
                </span>
                {retryingEntid === candidate.entid ? (
                  <Loader2 className="size-icon shrink-0 animate-spin text-muted-foreground" aria-hidden="true" />
                ) : (
                  <ChevronRight className="size-icon shrink-0 text-muted-foreground" aria-hidden="true" />
                )}
              </button>
            ))}
          </div>
          {candidateError ? (
            <p className="break-words text-[11px] text-destructive" role="alert">
              重新发起失败：{candidateError}
            </p>
          ) : null}
        </div>
      ) : null}

      {pollError ? (
        <p className="break-words text-[11px] text-amber-700 dark:text-amber-300" role="status">
          进度刷新失败（将自动重试）：{pollError}
        </p>
      ) : null}

      {task.status === "completed" ? (
        <p className="text-[11px] text-emerald-700 dark:text-emerald-300" role="status">
          {assetTaskKindLabel(tracked.kind)}完成，结果已写入资产列表。
        </p>
      ) : null}
      {task.status === "cancelled" ? (
        <p className="text-[11px] text-muted-foreground" role="status">
          任务已取消，已产生的部分结果会保留在资产列表中。
        </p>
      ) : null}
    </div>
  );
}

export interface AssetTaskListProps {
  tasks: TrackedAssetTask[];
  onUpdate: (taskId: string, next: AssetCollectTask) => void;
  onRetryDueDiligence?: (tracked: TrackedAssetTask, candidate: DueDiligenceCandidate) => Promise<void>;
}

export function AssetTaskList({ tasks, onUpdate, onRetryDueDiligence }: AssetTaskListProps) {
  if (tasks.length === 0) {
    return (
      <p className="text-[11px] leading-relaxed text-muted-foreground" data-testid="asset-task-empty">
        当前范围内暂无本次打开页面后启动的任务。启动后的任务会在这里显示进度、状态与错误信息。
      </p>
    );
  }
  return (
    <ul className="flex flex-col gap-2" data-testid="asset-task-list">
      {tasks.map((tracked) => (
        <li key={tracked.id}>
          <AssetTaskItem tracked={tracked} onUpdate={onUpdate} onRetryDueDiligence={onRetryDueDiligence} />
        </li>
      ))}
    </ul>
  );
}
