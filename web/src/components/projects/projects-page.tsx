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

export function ProjectsPage() {
  const navigate = useAppNavigate();
  const { projects, activeProjectId, loading, projectsLoading, error, refreshProjects, setActiveProject } =
    useAppStore();

  const [createOpen, setCreateOpen] = React.useState(false);
  const [editTarget, setEditTarget] = React.useState<ProjectSummary | null>(null);
  const [deleteTarget, setDeleteTarget] = React.useState<ProjectSummary | null>(null);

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

  const initialLoading = loading || (projectsLoading && projects.length === 0);

  const enterProject = React.useCallback(
    (project: ProjectSummary) => {
      setActiveProject(project.id, { syncUrl: false });
      navigate(`/chat?project=${encodeURIComponent(project.id)}`);
    },
    [navigate, setActiveProject],
  );

  const editOpen = editTarget !== null;
  const deleteOpen = deleteTarget !== null;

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

      {initialLoading ? (
        <div className="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-3">
          {[0, 1, 2].map((index) => (
            <Card key={index} className="gap-4 py-5">
              <div className="space-y-3 px-5">
                <div className="flex items-center gap-3">
                  <Skeleton className="size-10 rounded-lg" />
                  <div className="space-y-1.5">
                    <Skeleton className="h-4 w-28" />
                    <Skeleton className="h-3 w-20" />
                  </div>
                </div>
                <Skeleton className="h-3.5 w-full" />
                <Skeleton className="h-8 w-full" />
                <div className="grid grid-cols-3 gap-2">
                  <Skeleton className="h-12 rounded-lg" />
                  <Skeleton className="h-12 rounded-lg" />
                  <Skeleton className="h-12 rounded-lg" />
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
        <div className="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-3" data-testid="projects-grid">
          {projects.map((project) => (
            <ProjectCard
              key={project.id}
              project={project}
              isActive={project.id === activeProjectId}
              onEnter={enterProject}
              onEdit={setEditTarget}
              onDelete={setDeleteTarget}
            />
          ))}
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
