"use client";

import { CircleAlert, Loader2, Pause, Play, RefreshCw, RotateCw, ScrollText, Server } from "lucide-react";
import * as React from "react";
import { toast } from "sonner";
import { useAppStore } from "@/components/app-store";
import { ProjectEnvStatusBadge } from "@/components/projects/project-env-status-badge";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Skeleton } from "@/components/ui/skeleton";
import { getProjectEnv, getProjectEnvLogs, restartProjectEnv, startProjectEnv, stopProjectEnv } from "@/lib/api";
import { formatDateTime } from "@/lib/format";
import type { ProjectEnvLogs, ProjectEnvState } from "@/lib/projects";
import type { ProjectSummary } from "@/lib/types";
import { cn, errorMessage, isAbortError } from "@/lib/utils";

const POLL_INTERVAL_MS = 2000;

function EnvLogsDialog({
  project,
  open,
  onOpenChange,
}: {
  project: ProjectSummary | null;
  open: boolean;
  onOpenChange: (open: boolean) => void;
}) {
  const projectId = project?.id ?? null;
  const [logs, setLogs] = React.useState<ProjectEnvLogs | null>(null);
  const [loading, setLoading] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);
  const [reloadNonce, setReloadNonce] = React.useState(0);
  const [refreshing, setRefreshing] = React.useState(false);

  // biome-ignore lint/correctness/useExhaustiveDependencies: reloadNonce is a deliberate retry/refresh trigger
  React.useEffect(() => {
    if (!open || !projectId) {
      setLogs(null);
      setLoading(false);
      setRefreshing(false);
      setError(null);
      return;
    }
    const controller = new AbortController();
    let disposed = false;
    if (logs) setRefreshing(true);
    else setLoading(true);
    setError(null);
    getProjectEnvLogs(projectId, controller.signal)
      .then((data) => {
        if (disposed || controller.signal.aborted) return;
        setLogs(data);
      })
      .catch((err: unknown) => {
        if (disposed || controller.signal.aborted || isAbortError(err)) return;
        setError(errorMessage(err));
      })
      .finally(() => {
        if (!disposed && !controller.signal.aborted) {
          setLoading(false);
          setRefreshing(false);
        }
      });
    return () => {
      disposed = true;
      controller.abort();
    };
  }, [open, projectId, reloadNonce]);

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent data-testid="project-env-logs-dialog" showCloseButton={false} className="sm:max-w-2xl">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2 text-base">
            <ScrollText className="size-icon text-muted-foreground" aria-hidden="true" />
            容器日志{project ? ` · ${project.name}` : ""}
          </DialogTitle>
          <DialogDescription className="text-xs">
            {logs?.container_name ? `容器 ${logs.container_name} · ` : ""}
            最近 {logs?.count ?? logs?.lines.length ?? 0} 行输出
          </DialogDescription>
        </DialogHeader>
        {loading && !logs ? (
          <div className="space-y-2" role="status" aria-label="正在加载容器日志">
            <Skeleton className="h-4 w-2/3" />
            <Skeleton className="h-4 w-full" />
            <Skeleton className="h-4 w-5/6" />
            <Skeleton className="h-32 w-full rounded-md" />
          </div>
        ) : error && !logs ? (
          <div
            className="flex flex-col items-center gap-3 rounded-md border border-destructive/30 bg-destructive/5 px-4 py-6 text-center"
            role="alert"
            data-testid="project-env-logs-error"
          >
            <CircleAlert className="size-icon-md text-destructive" aria-hidden="true" />
            <p className="text-xs break-words text-destructive">加载容器日志失败：{error}</p>
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => setReloadNonce((value) => value + 1)}
              className="h-control-sm gap-1 text-xs"
            >
              <RefreshCw className="size-icon" aria-hidden="true" />
              重试
            </Button>
          </div>
        ) : logs ? (
          <div className="min-h-0 space-y-2">
            {error ? (
              <p role="status" className="text-[11px] text-amber-700 dark:text-amber-300">
                刷新失败，显示的是上次日志：{error}
              </p>
            ) : null}
            {logs.lines.length === 0 ? (
              <p
                className="rounded-md border border-dashed border-border/70 px-4 py-8 text-center text-xs text-muted-foreground"
                data-testid="project-env-logs-empty"
              >
                容器暂无日志输出
              </p>
            ) : (
              <pre
                className="scrollbar-thin max-h-[60vh] overflow-auto rounded-md border border-border/60 bg-muted/30 p-3 font-mono text-[11px] leading-relaxed break-words whitespace-pre-wrap text-foreground"
                data-testid="project-env-logs-content"
              >
                {logs.lines.join("\n")}
              </pre>
            )}
          </div>
        ) : null}
        <DialogFooter className="gap-2">
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={() => setReloadNonce((value) => value + 1)}
            disabled={!projectId || loading || refreshing}
            data-testid="project-env-logs-refresh"
            className="h-control-sm gap-1 text-xs"
          >
            <RefreshCw className={cn("size-icon", refreshing && "animate-spin")} aria-hidden="true" />
            刷新日志
          </Button>
          <Button
            type="button"
            size="sm"
            onClick={() => onOpenChange(false)}
            data-testid="project-env-logs-close"
            className="h-control-sm text-xs"
          >
            关闭
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

export interface ProjectEnvDialogProps {
  project: ProjectSummary | null;
  open: boolean;
  onOpenChange: (open: boolean) => void;
}

/** Project environment details: live status, start/pause/restart actions and recent container logs. */
export function ProjectEnvDialog({ project, open, onOpenChange }: ProjectEnvDialogProps) {
  const { refreshProjects } = useAppStore();
  const projectId = project?.id ?? null;
  const [localEnv, setLocalEnv] = React.useState<ProjectEnvState | null>(null);
  const [loading, setLoading] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);
  const [reloadNonce, setReloadNonce] = React.useState(0);
  const [busy, setBusy] = React.useState<"start" | "stop" | "restart" | null>(null);
  const [actionError, setActionError] = React.useState<string | null>(null);
  const [logsOpen, setLogsOpen] = React.useState(false);
  const actionAbortRef = React.useRef<AbortController | null>(null);

  const env = localEnv ?? project?.env ?? null;

  // Reset local state when the dialog opens for a (possibly different) project.
  // biome-ignore lint/correctness/useExhaustiveDependencies: reloadNonce is a deliberate retry trigger
  React.useEffect(() => {
    if (!open || !projectId) {
      setLocalEnv(null);
      setLoading(false);
      setError(null);
      setActionError(null);
      setBusy(null);
      setLogsOpen(false);
      actionAbortRef.current?.abort();
      actionAbortRef.current = null;
      return;
    }
    const controller = new AbortController();
    let disposed = false;
    setLocalEnv(null);
    setLoading(true);
    setError(null);
    setActionError(null);
    getProjectEnv(projectId, controller.signal)
      .then((next) => {
        if (disposed || controller.signal.aborted) return;
        setLocalEnv(next);
      })
      .catch((err: unknown) => {
        if (disposed || controller.signal.aborted || isAbortError(err)) return;
        setError(errorMessage(err));
      })
      .finally(() => {
        if (!disposed && !controller.signal.aborted) setLoading(false);
      });
    return () => {
      disposed = true;
      controller.abort();
    };
  }, [open, projectId, reloadNonce]);

  React.useEffect(
    () => () => {
      actionAbortRef.current?.abort();
      actionAbortRef.current = null;
    },
    [],
  );

  // Poll while the container is being created.
  React.useEffect(() => {
    if (!open || !projectId || env?.status !== "creating") return;
    let disposed = false;
    let inFlight = false;
    const timer = window.setInterval(() => {
      if (disposed || inFlight) return;
      if (typeof document !== "undefined" && document.visibilityState === "hidden") return;
      inFlight = true;
      getProjectEnv(projectId)
        .then((next) => {
          if (disposed) return;
          setLocalEnv(next);
          void refreshProjects();
        })
        .catch(() => {
          // Transient poll failures are ignored; manual refresh remains available.
        })
        .finally(() => {
          inFlight = false;
        });
    }, POLL_INTERVAL_MS);
    return () => {
      disposed = true;
      window.clearInterval(timer);
    };
  }, [open, projectId, env?.status, refreshProjects]);

  const handleAction = async (action: "start" | "stop" | "restart") => {
    if (!projectId || busy) return;
    actionAbortRef.current?.abort();
    const controller = new AbortController();
    actionAbortRef.current = controller;
    setBusy(action);
    setActionError(null);
    try {
      const result =
        action === "start"
          ? await startProjectEnv(projectId, controller.signal)
          : action === "stop"
            ? await stopProjectEnv(projectId, controller.signal)
            : await restartProjectEnv(projectId, controller.signal);
      if (controller.signal.aborted) return;
      setLocalEnv(result.env);
      void refreshProjects();
      toast.success(action === "start" ? "已启动项目环境" : action === "stop" ? "已暂停项目环境" : "已重启项目环境", {
        description: project?.name,
      });
    } catch (err) {
      if (controller.signal.aborted || isAbortError(err)) return;
      setActionError(errorMessage(err));
    } finally {
      if (!controller.signal.aborted) setBusy(null);
    }
  };

  const status = env?.status ?? null;
  const actionsDisabled = Boolean(loading || busy || !env);
  const canStart = !actionsDisabled && env?.enabled === true && (status === "paused" || status === "failed");
  const canStop = !actionsDisabled && status === "running";
  const canRestart =
    !actionsDisabled && env?.enabled === true && (status === "running" || status === "paused" || status === "failed");
  const canViewLogs = Boolean(env?.enabled && status !== "not_enabled" && status !== "unavailable");
  const showStatusReason = Boolean(env?.reason);

  return (
    <>
      <Dialog
        open={open && Boolean(project)}
        onOpenChange={(next) => {
          if (!next && busy) return;
          if (!next) setActionError(null);
          onOpenChange(next);
        }}
      >
        <DialogContent data-testid="project-env-dialog" className="sm:max-w-lg">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2 text-base">
              <Server className="size-icon text-muted-foreground" aria-hidden="true" />
              项目环境{project ? ` · ${project.name}` : ""}
            </DialogTitle>
            <DialogDescription className="text-xs leading-relaxed">
              查看独立容器环境的当前状态，并执行启动、暂停、重启或查看容器日志。
            </DialogDescription>
          </DialogHeader>

          {loading && !env ? (
            <div className="space-y-2" role="status" aria-label="正在加载项目环境状态">
              <Skeleton className="h-5 w-32" />
              <Skeleton className="h-4 w-full" />
              <Skeleton className="h-16 w-full rounded-md" />
            </div>
          ) : error && !env ? (
            <div
              className="flex flex-col items-center gap-3 rounded-md border border-destructive/30 bg-destructive/5 px-4 py-5 text-center"
              role="alert"
              data-testid="project-env-dialog-error"
            >
              <CircleAlert className="size-icon-md text-destructive" aria-hidden="true" />
              <p className="text-xs break-words text-destructive">加载项目环境状态失败：{error}</p>
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={() => setReloadNonce((value) => value + 1)}
                className="h-control-sm gap-1 text-xs"
              >
                <RefreshCw className="size-icon" aria-hidden="true" />
                重试
              </Button>
            </div>
          ) : env ? (
            <div className="space-y-3">
              {error ? (
                <p role="status" className="text-[11px] text-amber-700 dark:text-amber-300">
                  刷新失败，显示的是上次状态：{error}
                </p>
              ) : null}
              <div className="flex flex-wrap items-center gap-2">
                <span className="text-xs text-muted-foreground">当前状态</span>
                <ProjectEnvStatusBadge status={env.status} />
                {loading ? (
                  <Loader2 className="size-icon animate-spin text-muted-foreground" aria-hidden="true" />
                ) : null}
              </div>
              {showStatusReason && env.reason ? (
                <p
                  className={cn(
                    "rounded-md border px-3 py-2 text-[11px] leading-relaxed break-words",
                    env.status === "failed"
                      ? "border-destructive/30 bg-destructive/5 text-destructive"
                      : "border-amber-500/30 bg-amber-500/10 text-amber-800 dark:text-amber-200",
                  )}
                  data-testid="project-env-dialog-reason"
                >
                  {env.reason}
                </p>
              ) : null}
              <dl className="grid grid-cols-1 gap-2 rounded-md border border-border/60 bg-muted/20 p-3 text-xs sm:grid-cols-2">
                <div className="min-w-0 space-y-1">
                  <dt className="text-[11px] text-muted-foreground">容器名称</dt>
                  <dd className="font-mono text-[11px] break-all" data-testid="project-env-container-name">
                    {env.container_name || "—"}
                  </dd>
                </div>
                <div className="min-w-0 space-y-1">
                  <dt className="text-[11px] text-muted-foreground">最近执行时间</dt>
                  <dd className="font-mono text-[11px]" data-testid="project-env-last-executed">
                    {env.last_executed_at_ms ? formatDateTime(env.last_executed_at_ms) : "—"}
                  </dd>
                </div>
              </dl>
              {actionError ? (
                <p
                  role="alert"
                  className="rounded-md border border-destructive/30 bg-destructive/5 px-3 py-2 text-[11px] leading-relaxed break-words text-destructive"
                  data-testid="project-env-action-error"
                >
                  操作失败：{actionError}
                </p>
              ) : null}
              <div className="flex flex-wrap items-center gap-2">
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={() => void handleAction("start")}
                  disabled={!canStart}
                  data-testid="project-env-start-btn"
                  className="h-control-sm gap-1 text-xs"
                  title={canStart ? "启动或恢复项目容器" : "仅在已暂停或失败状态可启动"}
                >
                  {busy === "start" ? (
                    <Loader2 className="size-icon animate-spin" aria-hidden="true" />
                  ) : (
                    <Play className="size-icon" aria-hidden="true" />
                  )}
                  启动
                </Button>
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={() => void handleAction("stop")}
                  disabled={!canStop}
                  data-testid="project-env-stop-btn"
                  className="h-control-sm gap-1 text-xs"
                  title={canStop ? "暂停项目容器" : "仅在运行中状态可暂停"}
                >
                  {busy === "stop" ? (
                    <Loader2 className="size-icon animate-spin" aria-hidden="true" />
                  ) : (
                    <Pause className="size-icon" aria-hidden="true" />
                  )}
                  暂停
                </Button>
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={() => void handleAction("restart")}
                  disabled={!canRestart}
                  data-testid="project-env-restart-btn"
                  className="h-control-sm gap-1 text-xs"
                  title={canRestart ? "重启项目容器" : "仅在运行中、已暂停或失败状态可重启"}
                >
                  {busy === "restart" ? (
                    <Loader2 className="size-icon animate-spin" aria-hidden="true" />
                  ) : (
                    <RotateCw className="size-icon" aria-hidden="true" />
                  )}
                  重启
                </Button>
              </div>
              {!env.enabled ? (
                <p className="text-[11px] leading-relaxed text-muted-foreground">
                  该项目未启用独立环境，Agent 的命令仍在宿主机工作目录执行。
                </p>
              ) : null}
            </div>
          ) : null}

          <DialogFooter className="flex-wrap gap-2">
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => setLogsOpen(true)}
              disabled={!canViewLogs}
              data-testid="project-env-logs-btn"
              className="h-control-sm gap-1 text-xs"
              title={canViewLogs ? "查看容器最近日志" : "当前状态不可查看容器日志"}
            >
              <ScrollText className="size-icon" aria-hidden="true" />
              查看容器日志
            </Button>
            <Button
              type="button"
              size="sm"
              onClick={() => onOpenChange(false)}
              disabled={Boolean(busy)}
              data-testid="project-env-close-btn"
              className="h-control-sm text-xs"
            >
              关闭
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <EnvLogsDialog project={project} open={logsOpen && open} onOpenChange={setLogsOpen} />
    </>
  );
}
