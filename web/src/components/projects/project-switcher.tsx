"use client";

import { Check, ChevronsUpDown, FolderKanban, FolderPlus, Settings2 } from "lucide-react";
import { usePathname } from "next/navigation";
import * as React from "react";
import { useAppNavigate } from "@/components/app-link";
import { useAppStore } from "@/components/app-store";
import { ProjectFormDialog } from "@/components/projects/project-form-dialog";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { SidebarMenu, SidebarMenuButton, SidebarMenuItem } from "@/components/ui/sidebar";
import { normalizePathname } from "@/lib/nav";
import { projectColorHex, projectInitial } from "@/lib/projects";
import type { ProjectSummary } from "@/lib/types";

/**
 * Sidebar project switcher: shows the active project's color + name (or initial when collapsed),
 * lists projects for switching, and opens create / manage entry points.
 */
export function ProjectSwitcher({ onNavigate }: { onNavigate?: () => void }) {
  const pathname = usePathname();
  const navigate = useAppNavigate();
  const { projects, activeProjectId, activeProject, projectsLoading, setActiveProject } = useAppStore();
  const [createOpen, setCreateOpen] = React.useState(false);
  const path = normalizePathname(pathname);

  const handleSwitch = React.useCallback(
    (projectId: string) => {
      if (projectId !== activeProjectId) {
        setActiveProject(projectId, { syncUrl: true });
        if (path !== "/chat") {
          onNavigate?.();
          navigate(`/chat?project=${encodeURIComponent(projectId)}`);
        } else {
          onNavigate?.();
        }
        return;
      }
      onNavigate?.();
      if (path !== "/chat") navigate(`/chat?project=${encodeURIComponent(projectId)}`);
    },
    [activeProjectId, navigate, onNavigate, path, setActiveProject],
  );

  const handleNewSaved = React.useCallback(
    (project: ProjectSummary) => {
      setActiveProject(project.id, { syncUrl: false });
      onNavigate?.();
      navigate(`/chat?project=${encodeURIComponent(project.id)}`);
    },
    [navigate, onNavigate, setActiveProject],
  );

  const triggerLabel = activeProject?.name ?? (projectsLoading ? "加载项目…" : "选择项目");

  return (
    <>
      <SidebarMenu>
        <SidebarMenuItem>
          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <SidebarMenuButton
                size="lg"
                tooltip={activeProject ? `当前项目：${activeProject.name}` : "选择项目"}
                className="border border-sidebar-border/70 bg-sidebar-accent/40 data-[state=open]:bg-sidebar-accent data-[state=open]:text-sidebar-accent-foreground"
                data-testid="project-switcher-trigger"
              >
                {activeProject ? (
                  <span
                    className="flex size-avatar-md shrink-0 items-center justify-center rounded-full text-xs font-semibold text-white shadow-xs"
                    style={{ backgroundColor: projectColorHex(activeProject.color) }}
                    aria-hidden="true"
                  >
                    {projectInitial(activeProject.name)}
                  </span>
                ) : (
                  <span className="flex size-avatar-md shrink-0 items-center justify-center rounded-full bg-sidebar-primary text-sidebar-primary-foreground">
                    <FolderKanban className="size-icon" />
                  </span>
                )}
                <span className="grid min-w-0 flex-1 text-left text-sm leading-tight group-data-[collapsible=icon]:hidden">
                  <span className="truncate text-[10px] font-normal tracking-wide text-muted-foreground uppercase">
                    当前项目
                  </span>
                  <span className="truncate font-medium">{triggerLabel}</span>
                </span>
                <ChevronsUpDown className="ml-auto size-icon shrink-0 text-muted-foreground group-data-[collapsible=icon]:hidden" />
              </SidebarMenuButton>
            </DropdownMenuTrigger>
            <DropdownMenuContent side="right" align="start" sideOffset={8} className="w-64">
              <DropdownMenuLabel className="text-xs font-normal text-muted-foreground">切换项目</DropdownMenuLabel>
              {projects.length === 0 ? (
                <div className="px-2 py-2 text-xs text-muted-foreground">
                  {projectsLoading ? "正在加载项目…" : "暂无项目，请先新建项目"}
                </div>
              ) : (
                projects.map((project) => {
                  const isActive = project.id === activeProjectId;
                  return (
                    <DropdownMenuItem
                      key={project.id}
                      onSelect={() => handleSwitch(project.id)}
                      data-testid={`project-switch-item-${project.id}`}
                      className="gap-2"
                    >
                      <span
                        className="flex size-avatar-sm shrink-0 items-center justify-center rounded-full text-[10px] font-semibold text-white"
                        style={{ backgroundColor: projectColorHex(project.color) }}
                        aria-hidden="true"
                      >
                        {projectInitial(project.name)}
                      </span>
                      <span className="min-w-0 flex-1 truncate">{project.name}</span>
                      {project.is_default ? (
                        <span className="shrink-0 text-[10px] text-muted-foreground">默认</span>
                      ) : null}
                      {isActive ? <Check className="size-icon shrink-0 text-primary" aria-hidden="true" /> : null}
                    </DropdownMenuItem>
                  );
                })
              )}
              <DropdownMenuSeparator />
              <DropdownMenuItem onSelect={() => setCreateOpen(true)} data-testid="project-switcher-create">
                <FolderPlus />
                新建项目…
              </DropdownMenuItem>
              <DropdownMenuItem
                onSelect={() => {
                  onNavigate?.();
                  navigate("/projects");
                }}
                data-testid="project-switcher-manage"
              >
                <Settings2 />
                项目管理
              </DropdownMenuItem>
            </DropdownMenuContent>
          </DropdownMenu>
        </SidebarMenuItem>
      </SidebarMenu>

      <ProjectFormDialog open={createOpen} onOpenChange={setCreateOpen} mode="create" onSaved={handleNewSaved} />
    </>
  );
}
