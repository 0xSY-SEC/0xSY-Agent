"use client";

import { FolderKanban, Plus, RefreshCw } from "lucide-react";
import * as React from "react";
import { useAppNavigate } from "@/components/app-link";
import { useAppStore } from "@/components/app-store";
import { ErrorState, PageContainer, PageHeader } from "@/components/page-chrome";
import { ProjectCard } from "@/components/projects/project-card";
import { ProjectDeleteDialog } from "@/components/projects/project-delete-dialog";
import { ProjectFormDialog } from "@/components/projects/project-form-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Empty, EmptyContent, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from "@/components/ui/empty";
import { Skeleton } from "@/components/ui/skeleton";
import type { ProjectSummary } from "@/lib/types";
import { cn } from "@/lib/utils";

/** Read `?project=<id>` from the live URL (no useSearchParams Suspense boundary needed). */
function readUrlProjectId(): string | null {
  if (typeof window === "undefined") return null;
  try {
    const value = new URL(window.location.href).searchParams.get("project")?.trim();
    return value ? value : null;
  } catch {
    return null;
  }
}

export function ProjectsPage() {
  const navigate = useAppNavigate();
  const { projects, activeProjectId, loading, projectsLoading, error, refreshProjects, setActiveProject } =
    useAppStore();

  const [createOpen, setCreateOpen] = React.useState(false);
  const [editTarget, setEditTarget] = React.useState<ProjectSummary | null>(null);
  const [deleteTarget, setDeleteTarget] = React.useState<ProjectSummary | null>(null);
  /** Project id to locate/highlight from `?project=` (e.g. links on the usage page).
   *  Start null on both server and client so hydration markup matches; the effect below
   *  reads the live URL right after mount. */
  const [focusProjectId, setFocusProjectId] = React.useState<string | null>(null);
  const gridRef = React.useRef<HTMLDivElement>(null);
  const scrolledFocusRef = React.useRef<string | null>(null);
  const initialLoading = loading || (projectsLoading && projects.length === 0);

  // Follow `?project=` changes (back/forward, same-route links) via the live URL.
  React.useEffect(() => {
    const sync = () => {
      const next = readUrlProjectId();
      setFocusProjectId((prev) => (prev === next ? prev : next));
      scrolledFocusRef.current = null;
    };
    sync();
    window.addEventListener("popstate", sync);
    return () => window.removeEventListener("popstate", sync);
  }, []);

  const clearFocusProject = React.useCallback(() => {
    setFocusProjectId(null);
    scrolledFocusRef.current = null;
    try {
      const url = new URL(window.location.href);
      if (url.searchParams.has("project")) {
        url.searchParams.delete("project");
        window.history.replaceState(window.history.state, "", `${url.pathname}${url.search}${url.hash}`);
      }
    } catch {
      // History API unavailable — ignore.
    }
  }, []);

  // Scroll the located project card into view once it is rendered.
  React.useEffect(() => {
    if (!focusProjectId || initialLoading) return;
    const exists = projects.some((project) => project.id === focusProjectId);
    if (!exists || scrolledFocusRef.current === focusProjectId) return;
    const grid = gridRef.current;
    const escapedId = focusProjectId.replace(/["\\]/g, "\\$&");
    const card = grid?.querySelector<HTMLElement>(`[data-project-id="${escapedId}"]`);
    if (!card) return;
    scrolledFocusRef.current = focusProjectId;
    card.scrollIntoView({ block: "center", behavior: "smooth" });
  }, [focusProjectId, projects, initialLoading]);

  // Project cards show dynamically computed session/vuln/traffic counts; refresh on entering
  // the page and when the tab regains focus so counts never stay stale after chat/traffic
  // changes made on another page.
  React.useEffect(() => {
    void refreshProjects();
  }, [refreshProjects]);
  React.useEffect(() => {
    if (typeof window === "undefined") return;
    const onFocus = () => {
      void refreshProjects();
    };
    window.addEventListener("focus", onFocus);
    return () => window.removeEventListener("focus", onFocus);
  }, [refreshProjects]);

  // Poll while any project container is still being created so "创建中" transitions to 运行中.
  const hasCreatingEnv = projects.some((project) => project.env?.status === "creating");
  React.useEffect(() => {
    if (!hasCreatingEnv) return;
    const timer = window.setInterval(() => {
      if (typeof document !== "undefined" && document.visibilityState === "hidden") return;
      void refreshProjects();
    }, 2500);
    return () => window.clearInterval(timer);
  }, [hasCreatingEnv, refreshProjects]);

  const enterProject = React.useCallback(
    (project: ProjectSummary) => {
      setActiveProject(project.id, { syncUrl: false });
      navigate(`/chat?project=${encodeURIComponent(project.id)}`);
    },
    [navigate, setActiveProject],
  );

  const editOpen = editTarget !== null;
  const deleteOpen = deleteTarget !== null;
  const focusedProject = focusProjectId ? (projects.find((project) => project.id === focusProjectId) ?? null) : null;
  const focusMissing = Boolean(focusProjectId) && !initialLoading && !focusedProject;

  return (
    <PageContainer className="max-w-7xl">
      <PageHeader
        title="项目"
        description="项目是会话、漏洞、流量与任务的容器。进入项目后，侧栏只显示该项目的会话。"
        badge={
          !initialLoading && projects.length > 0 ? (
            <Badge variant="secondary" className="font-normal tabular-nums">
              共 {projects.length} 个项目
            </Badge>
          ) : null
        }
        actions={
          <>
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => void refreshProjects()}
              disabled={projectsLoading}
              aria-label="刷新项目列表"
            >
              <RefreshCw className={projectsLoading ? "animate-spin" : undefined} />
              刷新
            </Button>
            <Button type="button" size="sm" onClick={() => setCreateOpen(true)} data-testid="project-create-open">
              <Plus />
              新建项目
            </Button>
          </>
        }
      />

      {focusProjectId ? (
        <div
          className="flex flex-wrap items-center justify-between gap-2 rounded-lg border bg-muted/30 px-3 py-2 text-xs text-muted-foreground"
          role="status"
          data-testid="projects-focus-banner"
          data-project-id={focusProjectId}
        >
          <span className="min-w-0">
            {focusedProject ? (
              <>
                已定位到项目：
                <span className="font-medium text-foreground">{focusedProject.name}</span>
              </>
            ) : initialLoading ? (
              "正在定位项目…"
            ) : focusMissing ? (
              "未找到对应的项目（可能已删除）"
            ) : (
              "正在加载项目列表…"
            )}
          </span>
          <Button
            type="button"
            variant="ghost"
            size="xs"
            onClick={clearFocusProject}
            data-testid="projects-focus-clear"
            className="h-control-xs shrink-0 px-2 text-2xs"
          >
            取消定位
          </Button>
        </div>
      ) : null}

      {initialLoading ? (
        <div className="grid grid-cols-[repeat(auto-fill,minmax(min(100%,300px),1fr))] gap-4">
          {[0, 1, 2].map((index) => (
            <Card key={index} className="gap-4 py-5">
              <div className="space-y-3 px-5">
                <div className="flex items-center gap-3">
                  <Skeleton className="size-avatar-lg rounded-full" />
                  <div className="space-y-2">
                    <Skeleton className="h-4 w-28" />
                    <Skeleton className="h-3 w-20" />
                  </div>
                </div>
                <Skeleton className="h-4 w-full" />
                <Skeleton className="h-control-sm w-full" />
                <div className="grid grid-cols-3 gap-2">
                  <Skeleton className="h-12 rounded-md" />
                  <Skeleton className="h-12 rounded-md" />
                  <Skeleton className="h-12 rounded-md" />
                </div>
              </div>
            </Card>
          ))}
        </div>
      ) : error && projects.length === 0 ? (
        <ErrorState
          title="无法加载项目列表"
          description="请确认 0xSY Agent 后端（oxsy web）已启动并完成项目初始化，然后重试。"
          onRetry={() => void refreshProjects()}
        />
      ) : projects.length === 0 ? (
        <Card className="py-0">
          <Empty className="p-10">
            <EmptyHeader>
              <EmptyMedia variant="icon">
                <FolderKanban />
              </EmptyMedia>
              <EmptyTitle>还没有项目</EmptyTitle>
              <EmptyDescription>
                创建一个项目来组织会话与测试数据。项目可以设置独立的工作目录（cwd），用于隔离文件与项目记忆。
              </EmptyDescription>
            </EmptyHeader>
            <EmptyContent className="items-center">
              <Button type="button" onClick={() => setCreateOpen(true)} data-testid="project-create-empty">
                <Plus />
                新建项目
              </Button>
            </EmptyContent>
          </Empty>
        </Card>
      ) : (
        <div
          ref={gridRef}
          className="grid grid-cols-[repeat(auto-fill,minmax(min(100%,300px),1fr))] gap-4"
          data-testid="projects-grid"
        >
          {projects.map((project) => {
            const focused = focusProjectId === project.id;
            return (
              <div
                key={project.id}
                data-project-focus={focused ? "true" : undefined}
                className={cn(
                  "h-full rounded-lg transition-shadow",
                  focused && "ring-2 ring-primary ring-offset-2 ring-offset-background",
                )}
              >
                <ProjectCard
                  project={project}
                  isActive={project.id === activeProjectId}
                  onEnter={enterProject}
                  onEdit={setEditTarget}
                  onDelete={setDeleteTarget}
                />
              </div>
            );
          })}
        </div>
      )}

      <ProjectFormDialog open={createOpen} onOpenChange={setCreateOpen} mode="create" />
      <ProjectFormDialog
        open={editOpen}
        onOpenChange={(open) => {
          if (!open) setEditTarget(null);
        }}
        mode="edit"
        project={editTarget}
      />
      <ProjectDeleteDialog
        open={deleteOpen}
        onOpenChange={(open) => {
          if (!open) setDeleteTarget(null);
        }}
        project={deleteTarget}
      />
    </PageContainer>
  );
}
