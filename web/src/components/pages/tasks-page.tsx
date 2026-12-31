"use client";

import { CircleAlert, ListChecks, RefreshCw, Search, X } from "lucide-react";
import * as React from "react";
import { toast } from "sonner";
import { useAppStore } from "@/components/app-store";
import { PageContainer, PageHeader } from "@/components/page-chrome";
import {
  PROJECT_FILTER_ACTIVE,
  PROJECT_FILTER_ALL,
  ProjectFilter,
  projectFilterMatches,
  resolveProjectFilterId,
} from "@/components/projects/project-filter";
import { TaskListTable } from "@/components/tasks/task-list-table";
import { TaskLogSheet } from "@/components/tasks/task-log-sheet";
import { TaskStatsBar } from "@/components/tasks/task-stats-bar";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Empty, EmptyContent, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from "@/components/ui/empty";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Skeleton } from "@/components/ui/skeleton";
import { isStaleScopeError } from "@/lib/api-scope";
import {
  fetchTasks,
  isTaskActive,
  reconcileTaskList,
  shortSessionId,
  stopTaskById,
  TaskApiError,
  type TaskItem,
  type TaskKind,
  type TaskStatus,
  taskScopeForTask,
} from "@/lib/tasks";
import { cn, errorMessage, isAbortError } from "@/lib/utils";

type KindFilter = "all" | TaskKind;
type StatusFilter = "all" | TaskStatus;

const POLL_INTERVAL_MS = 2000;
/** Idle boards (no running/pending tasks) poll far less often; manual refresh stays available. */
const IDLE_POLL_INTERVAL_MS = 12_000;
const PROJECT_FILTER_PREFIX = "project:";

/**
 * Normalize a project filter token inside the tasks page: pinned tokens for deleted/unknown
 * projects degrade to «全部项目» so the UI and the server scope never disagree.
 */
function normalizeProjectFilterToken(
  value: string,
  projects: ReadonlyArray<{ id: string }>,
  projectsLoading: boolean,
): string {
  if (value === PROJECT_FILTER_ACTIVE || value === PROJECT_FILTER_ALL) return value;
  if (value.startsWith(PROJECT_FILTER_PREFIX)) {
    if (projectsLoading) return value;
    const id = value.slice(PROJECT_FILTER_PREFIX.length).trim();
    return id && projects.some((project) => project.id === id) ? value : PROJECT_FILTER_ALL;
  }
  return PROJECT_FILTER_ALL;
}

export function TasksPage() {
  const { activeProjectId, projects, projectsLoading } = useAppStore();
  const [tasks, setTasks] = React.useState<TaskItem[]>([]);
  const [initialLoading, setInitialLoading] = React.useState(true);
  const [manualRefreshing, setManualRefreshing] = React.useState(false);
  const [loadError, setLoadError] = React.useState<{ status: number; message: string } | null>(null);
  const [lastUpdatedAt, setLastUpdatedAt] = React.useState<number | null>(null);

  const [kindFilter, setKindFilter] = React.useState<KindFilter>("all");
  const [statusFilter, setStatusFilter] = React.useState<StatusFilter>("all");
  const [sessionFilter, setSessionFilter] = React.useState<string>("all");
  const [projectFilter, setProjectFilter] = React.useState(PROJECT_FILTER_ACTIVE);
  const [query, setQuery] = React.useState("");

  const [stoppingIds, setStoppingIds] = React.useState<Record<string, boolean>>({});
  const [logOpen, setLogOpen] = React.useState(false);
  const [selectedTaskId, setSelectedTaskId] = React.useState<string | null>(null);
  const [selectedSnapshot, setSelectedSnapshot] = React.useState<TaskItem | null>(null);

  const mountedRef = React.useRef(true);
  const inFlightRef = React.useRef(false);
  const unsupportedRef = React.useRef(false);
  const hasActiveTasksRef = React.useRef(false);
  const loadSeqRef = React.useRef(0);
  const loadAbortRef = React.useRef<AbortController | null>(null);
  const lastFetchAtRef = React.useRef(0);
  const projectFilterRef = React.useRef(projectFilter);
  projectFilterRef.current = projectFilter;
  const activeProjectIdRef = React.useRef(activeProjectId);
  activeProjectIdRef.current = activeProjectId;

  React.useEffect(() => {
    hasActiveTasksRef.current = tasks.some((t) => isTaskActive(t.status));
  }, [tasks]);

  const loadTasks = React.useCallback(async (options?: { manual?: boolean; projectId?: string | null }) => {
    const manual = Boolean(options?.manual);
    if (!manual && inFlightRef.current) return;
    // Project scope: explicit override (filter change) or the current filter token.
    const scope =
      options?.projectId !== undefined
        ? options.projectId
        : resolveProjectFilterId(projectFilterRef.current, activeProjectIdRef.current);
    const requestedScope = { projectId: scope ?? null };
    const currentProjectId = () => resolveProjectFilterId(projectFilterRef.current, activeProjectIdRef.current);
    // Only the newest request may commit; superseded requests are aborted and ignored by seq.
    const seq = ++loadSeqRef.current;
    loadAbortRef.current?.abort();
    const controller = new AbortController();
    loadAbortRef.current = controller;
    inFlightRef.current = true;
    lastFetchAtRef.current = Date.now();
    try {
      const list = await fetchTasks(scope ? { project_id: scope } : undefined, controller.signal);
      if (!mountedRef.current || seq !== loadSeqRef.current || controller.signal.aborted) return;
      // A response for a project the user already left must never overwrite the new scope.
      if (currentProjectId() !== requestedScope.projectId) return;
      setTasks((prev) => reconcileTaskList(prev, list));
      setLoadError(null);
      unsupportedRef.current = false;
      setLastUpdatedAt(Date.now());
      setInitialLoading(false);
    } catch (error) {
      if (!mountedRef.current || seq !== loadSeqRef.current || controller.signal.aborted || isAbortError(error)) {
        return;
      }
      // A 403 for a superseded project scope is expected after a project switch: drop silently.
      if (isStaleScopeError(error, requestedScope, { projectId: currentProjectId() })) return;
      const status = error instanceof TaskApiError ? error.status : 0;
      if (status === 404) unsupportedRef.current = true;
      setLoadError({ status, message: errorMessage(error) });
      setInitialLoading(false);
    } finally {
      if (seq === loadSeqRef.current) {
        inFlightRef.current = false;
        if (loadAbortRef.current === controller) loadAbortRef.current = null;
      }
    }
  }, []);

  // Optional initial filter from URL (?kind=agent|bash), read client-side to avoid useSearchParams Suspense.
  React.useEffect(() => {
    try {
      const kind = new URLSearchParams(window.location.search).get("kind");
      if (kind === "agent" || kind === "bash") setKindFilter(kind);
    } catch {
      // Invalid URL query — keep default filter.
    }
  }, []);

  // Initial load + adaptive polling: 2s while a task is running/pending, then a slow idle cadence
  // (12s) until something changes; manual refresh is always available. Stops on unmount.
  React.useEffect(() => {
    mountedRef.current = true;
    lastFetchAtRef.current = 0;
    void loadTasks();

    const intervalId = window.setInterval(() => {
      if (unsupportedRef.current) return;
      const active = hasActiveTasksRef.current;
      if (document.visibilityState === "hidden" && !active) return;
      if (!active && Date.now() - lastFetchAtRef.current < IDLE_POLL_INTERVAL_MS) return;
      void loadTasks();
    }, POLL_INTERVAL_MS);

    const handleVisibility = () => {
      if (document.visibilityState === "visible" && !unsupportedRef.current) void loadTasks({ manual: true });
    };
    document.addEventListener("visibilitychange", handleVisibility);

    return () => {
      mountedRef.current = false;
      window.clearInterval(intervalId);
      document.removeEventListener("visibilitychange", handleVisibility);
      loadSeqRef.current += 1;
      loadAbortRef.current?.abort();
      loadAbortRef.current = null;
      inFlightRef.current = false;
    };
  }, [loadTasks]);

  const handleManualRefresh = React.useCallback(async () => {
    setManualRefreshing(true);
    unsupportedRef.current = false;
    try {
      await loadTasks({ manual: true });
    } finally {
      if (mountedRef.current) setManualRefreshing(false);
    }
  }, [loadTasks]);

  const handleStopTask = React.useCallback(
    async (task: TaskItem) => {
      if (!isTaskActive(task.status)) return;
      setStoppingIds((prev) => ({ ...prev, [task.id]: true }));
      try {
        const res = await stopTaskById(task.id, taskScopeForTask(task));
        toast.success(res.was_running ? "已发送停止指令" : "任务已不在运行中", {
          description: task.kind === "bash" ? "正在终止后台进程，列表即将刷新" : "正在终止子 Agent 任务，列表即将刷新",
        });
        await loadTasks({ manual: true });
        window.setTimeout(() => {
          if (mountedRef.current) void loadTasks();
        }, 1200);
      } catch (error) {
        if (error instanceof TaskApiError && error.status === 409) {
          // Task ended between list poll and click: show a benign notice and refresh the board.
          toast.info("任务已结束", { description: "该任务已不在运行中，列表即将刷新" });
          await loadTasks({ manual: true });
        } else if (error instanceof TaskApiError && error.status === 404) {
          toast.info("任务不存在", { description: "该任务可能已被清理，列表即将刷新" });
          await loadTasks({ manual: true });
        } else {
          toast.error("停止任务失败", { description: errorMessage(error) });
        }
      } finally {
        if (mountedRef.current) {
          setStoppingIds((prev) => {
            const next = { ...prev };
            delete next[task.id];
            return next;
          });
        }
      }
    },
    [loadTasks],
  );

  const openLog = React.useCallback((task: TaskItem) => {
    setSelectedTaskId(task.id);
    setSelectedSnapshot(task);
    setLogOpen(true);
  }, []);

  // Stable wrapper so memoized rows skip re-rendering when the page state updates.
  const handleStopTaskClick = React.useCallback(
    (task: TaskItem) => {
      void handleStopTask(task);
    },
    [handleStopTask],
  );

  const handleLogRefreshRequest = React.useCallback(() => {
    void loadTasks({ manual: true });
  }, [loadTasks]);

  const hasActiveFilters =
    kindFilter !== "all" ||
    statusFilter !== "all" ||
    sessionFilter !== "all" ||
    projectFilter !== PROJECT_FILTER_ACTIVE ||
    query.trim() !== "";

  const clearFilters = React.useCallback(() => {
    const scopeChanged = projectFilterRef.current !== PROJECT_FILTER_ACTIVE;
    projectFilterRef.current = PROJECT_FILTER_ACTIVE;
    setKindFilter("all");
    setStatusFilter("all");
    setSessionFilter("all");
    setProjectFilter(PROJECT_FILTER_ACTIVE);
    setQuery("");
    if (scopeChanged) {
      // Re-scope the polling fetch back to the active project right away.
      void loadTasks({ manual: true, projectId: activeProjectIdRef.current });
    }
  }, [loadTasks]);

  const sessionIds = React.useMemo(() => {
    const ids: string[] = [];
    for (const task of tasks) {
      if (task.session_id && !ids.includes(task.session_id)) ids.push(task.session_id);
    }
    return ids;
  }, [tasks]);

  // Scope filters other than kind/status (project + session + search), used for both the table
  // and the facet counts so numbers and visible rows always agree.
  const scopedTasks = React.useMemo(() => {
    const keyword = query.trim().toLowerCase();
    return tasks.filter((task) => {
      if (sessionFilter !== "all" && task.session_id !== sessionFilter) return false;
      if (!projectFilterMatches(task.project_id, projectFilter, activeProjectId)) return false;
      if (keyword) {
        const haystack =
          `${task.description}\n${task.command ?? ""}\n${task.id}\n${task.session_id ?? ""}`.toLowerCase();
        if (!haystack.includes(keyword)) return false;
      }
      return true;
    });
  }, [tasks, sessionFilter, projectFilter, activeProjectId, query]);

  // Facet semantics: kind counts ignore the kind filter but honor every other filter (status
  // included); status-derived stats ignore the status filter but honor the kind filter.
  const kindFacetTasks = React.useMemo(
    () => (statusFilter === "all" ? scopedTasks : scopedTasks.filter((task) => task.status === statusFilter)),
    [scopedTasks, statusFilter],
  );
  const statusFacetTasks = React.useMemo(
    () => (kindFilter === "all" ? scopedTasks : scopedTasks.filter((task) => task.kind === kindFilter)),
    [scopedTasks, kindFilter],
  );

  const allCount = kindFacetTasks.length;
  const agentCount = kindFacetTasks.reduce((sum, t) => sum + (t.kind === "agent" ? 1 : 0), 0);
  const bashCount = allCount - agentCount;

  const filteredTasks = React.useMemo(
    () =>
      scopedTasks.filter((task) => {
        if (kindFilter !== "all" && task.kind !== kindFilter) return false;
        if (statusFilter !== "all" && task.status !== statusFilter) return false;
        return true;
      }),
    [scopedTasks, kindFilter, statusFilter],
  );

  // Drop a session filter that no longer exists in the currently loaded scope.
  React.useEffect(() => {
    if (sessionFilter === "all") return;
    if (tasks.some((task) => task.session_id === sessionFilter)) return;
    setSessionFilter("all");
  }, [tasks, sessionFilter]);

  // 全部项目 (or a page without an active project) shows a project chip on each task row.
  const showProjectTags = projectFilter !== PROJECT_FILTER_ACTIVE || !activeProjectId;

  // Following «当前项目»: a sidebar project switch refetches the list under the new project.
  const prevActiveProjectRef = React.useRef(activeProjectId);
  React.useEffect(() => {
    if (prevActiveProjectRef.current === activeProjectId) return;
    prevActiveProjectRef.current = activeProjectId;
    if (projectFilterRef.current !== PROJECT_FILTER_ACTIVE) return;
    // Sessions belong to the previous project — drop any stale session filter for the new scope.
    setSessionFilter("all");
    void loadTasks({ manual: true, projectId: activeProjectId });
  }, [activeProjectId, loadTasks]);

  // Normalize pinned project tokens once the project catalog is loaded (deleted/unknown → all).
  React.useEffect(() => {
    const normalized = normalizeProjectFilterToken(projectFilter, projects, projectsLoading);
    if (normalized === projectFilter) return;
    projectFilterRef.current = normalized;
    setProjectFilter(normalized);
    setSessionFilter("all");
    void loadTasks({ manual: true, projectId: resolveProjectFilterId(normalized, activeProjectIdRef.current) });
  }, [projectFilter, projects, projectsLoading, loadTasks]);

  const handleProjectFilterChange = React.useCallback(
    (value: string) => {
      const normalized = normalizeProjectFilterToken(value, projects, projectsLoading);
      projectFilterRef.current = normalized;
      setProjectFilter(normalized);
      setSessionFilter("all");
      // The server list is project-scoped; refetch immediately with the new scope so counts and
      // rows match (the 2s poll would otherwise lag one tick behind).
      void loadTasks({ manual: true, projectId: resolveProjectFilterId(normalized, activeProjectIdRef.current) });
    },
    [loadTasks, projects, projectsLoading],
  );

  const activeLogTask = selectedTaskId
    ? (tasks.find((t) => t.id === selectedTaskId) ?? selectedSnapshot)
    : selectedSnapshot;

  const isUnsupported = loadError?.status === 404;
  const isInitialBlockingError = Boolean(loadError && !isUnsupported && tasks.length === 0);
  const kindOptions: Array<{ value: KindFilter; label: string; count: number }> = [
    { value: "all", label: "全部", count: allCount },
    { value: "agent", label: "子 Agent", count: agentCount },
    { value: "bash", label: "后台命令", count: bashCount },
  ];

  return (
    <PageContainer className="max-w-7xl" data-testid="tasks-page">
      <PageHeader
        title="任务"
        description="跨会话的子 Agent 与后台 Bash 进程看板，支持实时日志 tail 与进程停止。"
        badge={
          isUnsupported ? (
            <Badge variant="outline" className="border-amber-500/30 font-normal text-amber-600 dark:text-amber-400">
              后端接口未就绪
            </Badge>
          ) : (
            <Badge variant="outline" className="gap-2 font-normal text-muted-foreground">
              <span
                className={cn("size-2 rounded-full", loadError ? "bg-amber-500" : "animate-pulse bg-emerald-500")}
              />
              {loadError ? "连接异常" : "实时同步中"}
            </Badge>
          )
        }
        actions={
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={() => void handleManualRefresh()}
            disabled={manualRefreshing}
            data-testid="tasks-refresh-btn"
          >
            <RefreshCw className={cn(manualRefreshing && "animate-spin")} />
            刷新
          </Button>
        }
      />

      <TaskStatsBar tasks={statusFacetTasks} />

      <div className="flex flex-wrap items-center gap-3" data-testid="tasks-filter-bar">
        <ProjectFilter
          value={projectFilter}
          onChange={handleProjectFilterChange}
          testId="tasks-project-filter"
          triggerClassName="w-44"
        />
        <fieldset
          className="m-0 inline-flex min-w-0 items-center rounded-md border bg-muted/40 p-1"
          aria-label="按类型筛选"
          data-testid="tasks-kind-segment"
        >
          {kindOptions.map((opt) => {
            const selected = kindFilter === opt.value;
            return (
              <button
                key={opt.value}
                type="button"
                aria-pressed={selected}
                onClick={() => setKindFilter(opt.value)}
                data-testid={`tasks-kind-${opt.value}`}
                className={cn(
                  "inline-flex h-control-xs items-center gap-1 rounded-sm px-3 text-xs font-medium transition-colors outline-none focus-visible:ring-2 focus-visible:ring-ring/40",
                  selected ? "bg-background text-foreground shadow-xs" : "text-muted-foreground hover:text-foreground",
                )}
              >
                {opt.label}
                <span className="tabular-nums text-muted-foreground">{opt.count}</span>
              </button>
            );
          })}
        </fieldset>

        <Select value={statusFilter} onValueChange={(value) => setStatusFilter(value as StatusFilter)}>
          <SelectTrigger
            size="sm"
            aria-label="按状态筛选"
            data-testid="tasks-status-select"
            className="h-control-sm w-32 text-xs"
          >
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">全部状态</SelectItem>
            <SelectItem value="running">运行中</SelectItem>
            <SelectItem value="completed">已完成</SelectItem>
            <SelectItem value="failed">失败</SelectItem>
            <SelectItem value="killed">已停止</SelectItem>
            <SelectItem value="pending">排队中</SelectItem>
          </SelectContent>
        </Select>

        {sessionIds.length > 0 ? (
          <Select value={sessionFilter} onValueChange={setSessionFilter}>
            <SelectTrigger
              size="sm"
              aria-label="按会话筛选"
              data-testid="tasks-session-select"
              className="h-control-sm w-38 text-xs"
            >
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="all">全部会话</SelectItem>
              {sessionIds.map((id) => (
                <SelectItem key={id} value={id}>
                  <span className="font-mono text-xs" title={id}>
                    会话 {shortSessionId(id)}
                  </span>
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        ) : null}

        <div className="relative min-w-50 flex-1 sm:max-w-xs">
          <Search
            className="pointer-events-none absolute top-1/2 left-3 size-icon -translate-y-1/2 text-muted-foreground"
            aria-hidden="true"
          />
          <Input
            value={query}
            onChange={(event) => setQuery(event.target.value)}
            placeholder="搜索描述、命令或会话 ID…"
            aria-label="搜索任务"
            data-testid="tasks-search-input"
            className="h-control-sm pr-8 pl-8 text-xs"
          />
          {query ? (
            <button
              type="button"
              onClick={() => setQuery("")}
              aria-label="清空搜索"
              className="absolute top-1/2 right-0 flex size-control-sm -translate-y-1/2 items-center justify-center rounded-sm text-muted-foreground hover:text-foreground"
            >
              <X className="size-icon" />
            </button>
          ) : null}
        </div>

        {hasActiveFilters ? (
          <Button type="button" variant="ghost" size="sm" onClick={clearFilters} className="h-control-sm px-2 text-xs">
            重置筛选
          </Button>
        ) : null}
      </div>

      {isUnsupported ? (
        <Card className="border-dashed bg-muted/20 py-0" data-testid="tasks-unsupported-card">
          <Empty className="p-8 md:p-12">
            <EmptyHeader className="max-w-md">
              <EmptyMedia variant="icon">
                <CircleAlert />
              </EmptyMedia>
              <EmptyTitle>当前后端不支持全局任务接口（HTTP 404）</EmptyTitle>
              <EmptyDescription>
                GET /api/tasks 返回了 404。请确认 oxy web 后端已升级到包含任务看板接口的版本并重启服务，然后点击重试。
              </EmptyDescription>
            </EmptyHeader>
            <EmptyContent className="items-center">
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={() => void handleManualRefresh()}
                data-testid="tasks-retry-btn"
              >
                <RefreshCw />
                重试
              </Button>
            </EmptyContent>
          </Empty>
        </Card>
      ) : initialLoading && tasks.length === 0 ? (
        <Card className="gap-0 overflow-hidden py-0">
          <div className="flex items-center justify-between gap-2 border-b px-3 py-3">
            <Skeleton className="h-control-xs w-40" />
            <Skeleton className="h-control-xs w-24" />
          </div>
          <div className="space-y-2 p-3" role="status" aria-label="正在加载后台任务">
            <span className="sr-only">正在加载后台任务…</span>
            {["r1", "r2", "r3", "r4", "r5", "r6"].map((key) => (
              <div key={key} className="flex items-center gap-3">
                <Skeleton className="h-control-sm w-16 shrink-0" />
                <Skeleton className="h-control-sm flex-1" />
                <Skeleton className="h-control-sm w-20 shrink-0" />
                <Skeleton className="h-control-xs w-16 shrink-0" />
              </div>
            ))}
          </div>
        </Card>
      ) : isInitialBlockingError ? (
        <Card className="py-0" data-testid="tasks-error-card">
          <Empty className="p-8 md:p-12">
            <EmptyHeader className="max-w-md">
              <EmptyMedia variant="icon">
                <CircleAlert />
              </EmptyMedia>
              <EmptyTitle>无法加载后台任务列表</EmptyTitle>
              <EmptyDescription>{loadError?.message || "无法连接后端服务，请确认 oxy web 已启动。"}</EmptyDescription>
            </EmptyHeader>
            <EmptyContent className="items-center">
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={() => void handleManualRefresh()}
                data-testid="tasks-retry-btn"
              >
                <RefreshCw />
                重试
              </Button>
            </EmptyContent>
          </Empty>
        </Card>
      ) : (
        <>
          {loadError ? (
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-amber-500/30 bg-amber-500/5 px-4 py-3 text-xs text-amber-800 dark:text-amber-300">
              <span className="flex items-start gap-2">
                <CircleAlert className="size-icon shrink-0 icon-first-line" />
                任务列表刷新失败：{loadError.message}（当前展示上次获取的数据）
              </span>
              <Button type="button" variant="outline" size="xs" onClick={() => void handleManualRefresh()}>
                重试
              </Button>
            </div>
          ) : null}
          <Card className="gap-0 overflow-hidden py-0 shadow-xs">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b px-3 py-3 text-xs text-muted-foreground">
              <span className="flex items-center gap-2">
                <ListChecks className="size-icon" aria-hidden="true" />
                任务列表
                <span className="text-muted-foreground/50">·</span>
                <span className="tabular-nums" data-testid="tasks-filter-count">
                  显示 {filteredTasks.length} / 共 {tasks.length} 个
                </span>
              </span>
              <span className="font-mono text-2xs text-muted-foreground/80" data-testid="tasks-last-updated">
                {lastUpdatedAt
                  ? `更新于 ${new Date(lastUpdatedAt).toLocaleTimeString("zh-CN", { hour12: false })}`
                  : "尚未同步"}
              </span>
            </div>
            <TaskListTable
              tasks={filteredTasks}
              totalCount={tasks.length}
              stoppingIds={stoppingIds}
              hasActiveFilters={hasActiveFilters}
              showProjectTags={showProjectTags}
              onClearFilters={clearFilters}
              onOpenLog={openLog}
              onStopTask={handleStopTaskClick}
            />
          </Card>
        </>
      )}

      <TaskLogSheet
        task={activeLogTask}
        open={logOpen}
        onOpenChange={setLogOpen}
        onRefreshRequest={handleLogRefreshRequest}
      />
    </PageContainer>
  );
}
