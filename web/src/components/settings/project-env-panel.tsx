"use client";

import { CheckCircle2, CircleAlert, Clock, Loader2, RefreshCw, Server, Wrench, XCircle } from "lucide-react";
import * as React from "react";
import { toast } from "sonner";
import { ProjectEnvConfigCard } from "@/components/settings/project-env-config-card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import {
  getProjectEnvBuildTask,
  getProjectEnvRuntimeStatus,
  type ProjectEnvBuildTask,
  type ProjectEnvRuntimeStatus,
  startProjectEnvBuild,
} from "@/lib/config";
import { cn, errorMessage, isAbortError } from "@/lib/utils";

const BUILD_POLL_INTERVAL_MS = 2000;
const MAX_OUTPUT_LINES = 12;
function BuildStatusBadge({ status }: { status: ProjectEnvBuildTask["status"] }) {
  if (status === "running") {
    return (
      <Badge
        variant="outline"
        className="shrink-0 gap-1 border-sky-500/30 bg-sky-500/10 px-2 py-0 font-normal text-sky-700 dark:text-sky-300"
        data-testid="project-env-build-status"
        data-status={status}
      >
        <Loader2 className="size-icon animate-spin" aria-hidden="true" />
        构建中
      </Badge>
    );
  }
  if (status === "succeeded") {
    return (
      <Badge
        variant="outline"
        className="shrink-0 gap-1 border-emerald-500/30 bg-emerald-500/10 px-2 py-0 font-normal text-emerald-700 dark:text-emerald-300"
        data-testid="project-env-build-status"
        data-status={status}
      >
        <CheckCircle2 className="size-icon" aria-hidden="true" />
        构建成功
      </Badge>
    );
  }
  return (
    <Badge
      variant="outline"
      className="shrink-0 gap-1 border-destructive/30 bg-destructive/10 px-2 py-0 font-normal text-destructive"
      data-testid="project-env-build-status"
      data-status={status}
    >
      <XCircle className="size-icon" aria-hidden="true" />
      构建失败
    </Badge>
  );
}

/** Settings 「项目环境」 area: Docker/image status, base image build progress, and env config. */
export function ProjectEnvSettingsPanel() {
  const [runtime, setRuntime] = React.useState<ProjectEnvRuntimeStatus | null>(null);
  const [runtimeLoading, setRuntimeLoading] = React.useState(true);
  const [runtimeError, setRuntimeError] = React.useState<string | null>(null);
  const [runtimeNonce, setRuntimeNonce] = React.useState(0);
  const [runtimeRefreshing, setRuntimeRefreshing] = React.useState(false);

  const [buildTask, setBuildTask] = React.useState<ProjectEnvBuildTask | null>(null);
  const [startingBuild, setStartingBuild] = React.useState(false);
  const [buildError, setBuildError] = React.useState<string | null>(null);

  const mountedRef = React.useRef(true);
  const runtimeSeenRef = React.useRef(false);
  const buildAbortRef = React.useRef<AbortController | null>(null);

  React.useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      buildAbortRef.current?.abort();
      buildAbortRef.current = null;
    };
  }, []);

  // Load Docker / image status (and refresh after a build completes).
  // biome-ignore lint/correctness/useExhaustiveDependencies: runtimeNonce is a deliberate refresh trigger
  React.useEffect(() => {
    const controller = new AbortController();
    let disposed = false;
    if (runtimeSeenRef.current) setRuntimeRefreshing(true);
    else setRuntimeLoading(true);
    setRuntimeError(null);
    getProjectEnvRuntimeStatus(controller.signal)
      .then((next) => {
        if (disposed || controller.signal.aborted) return;
        runtimeSeenRef.current = true;
        setRuntime(next);
      })
      .catch((err: unknown) => {
        if (disposed || controller.signal.aborted || isAbortError(err)) return;
        setRuntimeError(errorMessage(err));
      })
      .finally(() => {
        if (!disposed && !controller.signal.aborted) {
          setRuntimeLoading(false);
          setRuntimeRefreshing(false);
        }
      });
    return () => {
      disposed = true;
      controller.abort();
    };
  }, [runtimeNonce]);

  const runningBuildTaskId = buildTask?.status === "running" ? buildTask.task_id : null;

  // Poll build progress every 2 seconds while running; stop on unmount/terminal state.
  React.useEffect(() => {
    if (!runningBuildTaskId) return;
    const taskId = runningBuildTaskId;
    let disposed = false;
    let inFlight = false;
    let activeController: AbortController | null = null;

    const poll = async () => {
      if (disposed || inFlight) return;
      if (typeof document !== "undefined" && document.visibilityState === "hidden") return;
      inFlight = true;
      const controller = new AbortController();
      activeController = controller;
      try {
        const next = await getProjectEnvBuildTask(taskId, controller.signal);
        if (disposed || controller.signal.aborted) return;
        setBuildTask(next);
        if (next.status !== "running") {
          setRuntimeNonce((value) => value + 1);
          if (next.status === "succeeded") {
            toast.success("基础镜像构建成功", { description: next.task_id });
          } else {
            toast.error("基础镜像构建失败", { description: next.error || "请查看构建输出" });
          }
        }
      } catch (err) {
        if (disposed || controller.signal.aborted || isAbortError(err)) return;
        setBuildError(errorMessage(err));
        if ((err as { status?: number }).status === 404) {
          // Build task disappeared (e.g. server restarted): stop polling and surface the failure.
          setBuildTask((prev) =>
            prev ? { ...prev, status: "failed", error: errorMessage(err), finished_at_ms: Date.now() } : prev,
          );
          setRuntimeNonce((value) => value + 1);
        }
      } finally {
        inFlight = false;
        if (activeController === controller) activeController = null;
      }
    };

    const timer = window.setInterval(() => {
      void poll();
    }, BUILD_POLL_INTERVAL_MS);
    return () => {
      disposed = true;
      window.clearInterval(timer);
      activeController?.abort();
    };
  }, [runningBuildTaskId]);

  const buildRunning = buildTask?.status === "running" || startingBuild;
  const imageBuilt = runtime?.image_built === true;
  const buildDisabled = startingBuild || buildRunning || !runtime || !runtime.docker_available || imageBuilt;

  const handleStartBuild = async () => {
    if (buildDisabled) return;
    setStartingBuild(true);
    setBuildError(null);
    buildAbortRef.current?.abort();
    const controller = new AbortController();
    buildAbortRef.current = controller;
    try {
      const task = await startProjectEnvBuild(controller.signal);
      if (!mountedRef.current || controller.signal.aborted) return;
      setBuildTask(task);
      if (task.status !== "running") {
        setRuntimeNonce((value) => value + 1);
        if (task.status === "succeeded") toast.success("基础镜像构建成功", { description: task.task_id });
        else toast.error("基础镜像构建失败", { description: task.error || "请查看构建输出" });
      }
    } catch (err) {
      if (controller.signal.aborted || isAbortError(err)) return;
      setBuildError(errorMessage(err));
    } finally {
      if (mountedRef.current && !controller.signal.aborted) setStartingBuild(false);
    }
  };

  const outputTail = buildTask ? buildTask.output.slice(-MAX_OUTPUT_LINES) : [];

  return (
    <div className="space-y-4" data-testid="project-env-settings">
      <Card className="gap-0 py-0" data-testid="project-env-runtime-card">
        <CardHeader className="border-b px-5 py-4 [.border-b]:pb-4">
          <div className="flex flex-wrap items-start justify-between gap-2">
            <div className="min-w-0 space-y-1">
              <CardTitle className="flex items-center gap-2 text-base">
                <Server className="size-icon text-muted-foreground" aria-hidden="true" />
                项目环境
              </CardTitle>
              <CardDescription className="text-xs leading-relaxed">
                Docker 与基础镜像状态；新建并启用独立环境的项目会在独立容器中运行 Agent 命令。
              </CardDescription>
            </div>
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => setRuntimeNonce((value) => value + 1)}
              disabled={runtimeLoading || runtimeRefreshing}
              data-testid="project-env-runtime-refresh"
              className="h-control-sm gap-1 text-xs"
            >
              <RefreshCw
                className={cn("size-icon", (runtimeLoading || runtimeRefreshing) && "animate-spin")}
                aria-hidden="true"
              />
              刷新状态
            </Button>
          </div>
        </CardHeader>
        <CardContent className="space-y-4 px-5 py-4">
          {runtimeLoading && !runtime ? (
            <div className="space-y-2" role="status" aria-label="正在检查 Docker 与基础镜像状态">
              <Skeleton className="h-5 w-48" />
              <Skeleton className="h-5 w-64" />
              <Skeleton className="h-9 w-36" />
            </div>
          ) : runtimeError && !runtime ? (
            <div
              className="flex flex-wrap items-center gap-2 rounded-md border border-destructive/30 bg-destructive/5 px-3 py-2 text-xs text-destructive"
              role="alert"
              data-testid="project-env-runtime-error"
            >
              <CircleAlert className="size-icon shrink-0" aria-hidden="true" />
              <span className="min-w-0 flex-1 break-words">读取项目环境状态失败：{runtimeError}</span>
              <Button
                type="button"
                variant="outline"
                size="xs"
                onClick={() => setRuntimeNonce((value) => value + 1)}
                className="h-control-xs px-2 text-[11px]"
              >
                重试
              </Button>
            </div>
          ) : runtime ? (
            <div className="space-y-4">
              {runtimeError ? (
                <p role="status" className="text-[11px] text-amber-700 dark:text-amber-300">
                  刷新失败，显示的是上次状态：{runtimeError}
                </p>
              ) : null}
              <dl className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                <div className="min-w-0 space-y-2 rounded-md border border-border/60 bg-muted/20 p-3">
                  <dt className="text-[11px] text-muted-foreground">Docker</dt>
                  <dd className="space-y-2">
                    <Badge
                      variant="outline"
                      className={cn(
                        "font-normal",
                        runtime.docker_available
                          ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300"
                          : "border-destructive/30 bg-destructive/10 text-destructive",
                      )}
                      data-testid="project-env-docker-status"
                      data-available={runtime.docker_available ? "true" : "false"}
                    >
                      {runtime.docker_available ? "可用" : "不可用"}
                    </Badge>
                    {!runtime.docker_available && runtime.reason ? (
                      <p className="text-[11px] leading-relaxed break-words text-destructive">{runtime.reason}</p>
                    ) : null}
                  </dd>
                </div>
                <div className="min-w-0 space-y-2 rounded-md border border-border/60 bg-muted/20 p-3">
                  <dt className="text-[11px] text-muted-foreground">基础镜像</dt>
                  <dd className="space-y-2">
                    <Badge
                      variant="outline"
                      className={cn(
                        "font-normal",
                        runtime.image_built
                          ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300"
                          : "border-amber-500/30 bg-amber-500/10 text-amber-800 dark:text-amber-200",
                      )}
                      data-testid="project-env-image-status"
                      data-built={runtime.image_built ? "true" : "false"}
                    >
                      {runtime.image_built ? "已构建" : "未构建"}
                    </Badge>
                    <p className="font-mono text-[11px] break-all text-muted-foreground">{runtime.image}</p>
                  </dd>
                </div>
                <div className="min-w-0 space-y-2 rounded-md border border-border/60 bg-muted/20 p-3">
                  <dt className="text-[11px] text-muted-foreground">已启用项目</dt>
                  <dd className="text-sm font-semibold tabular-nums">{runtime.enabled_projects}</dd>
                </div>
              </dl>

              <div className="space-y-3 border-t border-border/60 pt-4">
                <div className="flex flex-wrap items-center gap-2">
                  <Button
                    type="button"
                    size="sm"
                    onClick={() => void handleStartBuild()}
                    disabled={buildDisabled}
                    data-testid="project-env-build-btn"
                    className="h-control-sm gap-1 text-xs"
                    title={
                      imageBuilt
                        ? "基础镜像已构建"
                        : !runtime.docker_available
                          ? "Docker 不可用，无法构建镜像"
                          : "构建基础镜像"
                    }
                  >
                    {startingBuild || buildRunning ? (
                      <Loader2 className="size-icon animate-spin" aria-hidden="true" />
                    ) : (
                      <Wrench className="size-icon" aria-hidden="true" />
                    )}
                    {imageBuilt ? "基础镜像已构建" : "构建基础镜像"}
                  </Button>
                  {buildRunning ? <BuildStatusBadge status="running" /> : null}
                </div>
                {buildError ? (
                  <p
                    role="alert"
                    className="rounded-md border border-destructive/30 bg-destructive/5 px-3 py-2 text-[11px] leading-relaxed break-words text-destructive"
                    data-testid="project-env-build-error"
                  >
                    构建请求失败：{buildError}
                  </p>
                ) : null}
                {buildTask ? (
                  <div className="space-y-2" data-testid="project-env-build-panel">
                    <div className="flex flex-wrap items-center gap-2 text-[11px] text-muted-foreground">
                      <BuildStatusBadge status={buildTask.status} />
                      <span className="font-mono" title={buildTask.task_id}>
                        任务 {buildTask.task_id}
                      </span>
                      {buildTask.status === "running" ? (
                        <span className="inline-flex items-center gap-1">
                          <Clock className="size-icon" aria-hidden="true" />
                          正在构建，通常需要 10 到 20 分钟
                        </span>
                      ) : null}
                    </div>
                    {buildTask.error ? (
                      <p
                        role="alert"
                        className="rounded-md border border-destructive/30 bg-destructive/5 px-3 py-2 text-[11px] leading-relaxed break-words text-destructive"
                        data-testid="project-env-build-task-error"
                      >
                        构建失败：{buildTask.error}
                      </p>
                    ) : null}
                    {buildTask.status === "succeeded" ? (
                      <p
                        className="rounded-md border border-emerald-500/30 bg-emerald-500/10 px-3 py-2 text-[11px] text-emerald-700 dark:text-emerald-300"
                        data-testid="project-env-build-success"
                      >
                        基础镜像构建完成，新建项目已可启用独立环境。
                      </p>
                    ) : null}
                    {outputTail.length > 0 ? (
                      <pre
                        className="scrollbar-thin max-h-56 overflow-auto rounded-md border border-border/60 bg-muted/30 p-3 font-mono text-[11px] leading-relaxed break-words whitespace-pre-wrap text-foreground"
                        data-testid="project-env-build-output"
                      >
                        {outputTail.join("\n")}
                      </pre>
                    ) : buildTask.status === "running" ? (
                      <p className="text-[11px] text-muted-foreground">等待构建输出…</p>
                    ) : null}
                  </div>
                ) : null}
              </div>
            </div>
          ) : null}
        </CardContent>
      </Card>

      <ProjectEnvConfigCard />
    </div>
  );
}
