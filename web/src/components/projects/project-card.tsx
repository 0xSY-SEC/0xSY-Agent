"use client";

import {
  ArrowUpRight,
  Check,
  Folder,
  MessageSquare,
  MoreHorizontal,
  Network,
  Pencil,
  Server,
  ShieldAlert,
  Trash2,
} from "lucide-react";
import * as React from "react";
import { toast } from "sonner";
import { useAppStore } from "@/components/app-store";
import { ProjectEnvDialog } from "@/components/projects/project-env-dialog";
import { ProjectEnvStatusBadge } from "@/components/projects/project-env-status-badge";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardFooter, CardHeader } from "@/components/ui/card";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { formatDateTime, formatRelativeTime } from "@/lib/format";
import { projectColorHex, projectInitial } from "@/lib/projects";
import type { ProjectSummary } from "@/lib/types";
import { cn } from "@/lib/utils";

function StatBlock({
  icon: Icon,
  label,
  value,
}: {
  icon: React.ComponentType<{ className?: string }>;
  label: string;
  value: number;
}) {
  return (
    <div className="flex min-w-0 flex-col items-center gap-1 rounded-md border bg-muted/30 px-2 py-2 text-center">
      <span className="flex items-center gap-1 text-2xs whitespace-nowrap text-muted-foreground">
        <Icon className="size-icon shrink-0" aria-hidden="true" />
        {label}
      </span>
      <span className="text-base leading-tight font-semibold tabular-nums">{value}</span>
    </div>
  );
}

export interface ProjectCardProps {
  project: ProjectSummary;
  isActive: boolean;
  onEnter: (project: ProjectSummary) => void;
  onEdit: (project: ProjectSummary) => void;
  onDelete: (project: ProjectSummary) => void;
}

export function ProjectCard({ project, isActive, onEnter, onEdit, onDelete }: ProjectCardProps) {
  const { setActiveProject } = useAppStore();
  const [envDialogOpen, setEnvDialogOpen] = React.useState(false);
  const env = project.env ?? null;
  const envStatus = env?.status ?? "not_enabled";

  const handleSetActive = () => {
    setActiveProject(project.id, { syncUrl: false });
    toast.success("已设为当前项目", { description: `${project.name}（仅切换全局当前项目，未离开本页）` });
  };

  return (
    <>
      <Card
        className={cn(
          "@container flex min-w-0 flex-col gap-4 py-5 transition-colors hover:border-foreground/20",
          isActive && "border-foreground/25 bg-muted/30",
        )}
        data-testid="project-card"
        data-project-id={project.id}
        data-active={isActive ? "true" : "false"}
      >
        <CardHeader className="px-5">
          <div className="flex items-start gap-3">
            <span
              className="flex size-avatar-lg shrink-0 items-center justify-center rounded-full text-sm font-semibold text-white shadow-xs"
              style={{ backgroundColor: projectColorHex(project.color) }}
              aria-hidden="true"
            >
              {projectInitial(project.name)}
            </span>
            <div className="min-w-0 flex-1">
              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  onClick={() => onEnter(project)}
                  className="max-w-full truncate text-left text-base font-semibold hover:underline focus-visible:underline focus-visible:outline-none"
                  title={`进入项目：${project.name}`}
                  data-testid="project-card-enter-title"
                >
                  {project.name}
                </button>
                {project.is_default ? (
                  <Badge variant="secondary" className="px-2 text-2xs font-normal">
                    默认
                  </Badge>
                ) : null}
                {isActive ? (
                  <Badge className="px-2 text-2xs font-medium" data-testid="project-card-active-badge">
                    当前项目
                  </Badge>
                ) : null}
              </div>
              <p className="mt-1 line-clamp-2 min-h-9 text-xs leading-relaxed text-muted-foreground">
                {project.description || "暂无描述"}
              </p>
            </div>
            <DropdownMenu>
              <DropdownMenuTrigger asChild>
                <Button
                  type="button"
                  variant="ghost"
                  size="icon-sm"
                  className="-mt-1 -mr-2 size-control-sm shrink-0 text-muted-foreground"
                  aria-label={`项目 ${project.name} 的操作`}
                  data-testid={`project-card-menu-${project.id}`}
                >
                  <MoreHorizontal />
                </Button>
              </DropdownMenuTrigger>
              <DropdownMenuContent align="end" className="w-40">
                {!isActive ? (
                  <DropdownMenuItem onSelect={handleSetActive} data-testid="project-card-set-active">
                    <Check />
                    设为当前项目
                  </DropdownMenuItem>
                ) : null}
                <DropdownMenuItem onSelect={() => onEdit(project)} data-testid="project-card-edit">
                  <Pencil />
                  编辑项目
                </DropdownMenuItem>
                <DropdownMenuSeparator />
                <DropdownMenuItem
                  variant="destructive"
                  onSelect={() => onDelete(project)}
                  data-testid="project-card-delete"
                >
                  <Trash2 />
                  删除项目
                </DropdownMenuItem>
              </DropdownMenuContent>
            </DropdownMenu>
          </div>
        </CardHeader>

        <CardContent className="flex flex-col gap-3 px-5">
          <div
            className="flex items-center gap-2 rounded-md border bg-muted/20 px-3 py-2 text-xs text-muted-foreground"
            title={project.cwd || "使用后端服务的默认工作目录"}
          >
            <Folder className="size-icon shrink-0" aria-hidden="true" />
            <span className="min-w-0 flex-1 truncate font-mono text-2xs">{project.cwd || "使用服务默认工作目录"}</span>
          </div>
          <div
            className="min-w-0 space-y-2 rounded-md border bg-muted/20 px-3 py-2"
            data-testid={`project-env-block-${project.id}`}
            data-env-status={envStatus}
          >
            <div className="flex min-w-0 items-center gap-2 text-xs">
              <Server className="size-icon shrink-0 text-muted-foreground" aria-hidden="true" />
              <span className="shrink-0 text-muted-foreground">环境</span>
              <ProjectEnvStatusBadge status={envStatus} />
              <Button
                type="button"
                variant="ghost"
                size="xs"
                className="ml-auto h-control-xs shrink-0 px-2 text-2xs text-muted-foreground hover:text-foreground"
                onClick={() => setEnvDialogOpen(true)}
                data-testid={`project-env-open-${project.id}`}
                aria-label={`查看项目 ${project.name} 的环境详情`}
              >
                环境详情
              </Button>
            </div>
            {env?.reason && envStatus !== "not_enabled" ? (
              <p
                className={cn(
                  "truncate text-2xs leading-relaxed",
                  env.status === "failed" ? "text-destructive" : "text-muted-foreground",
                )}
                title={env.reason}
                data-testid={`project-env-reason-${project.id}`}
              >
                {env.reason}
              </p>
            ) : null}
          </div>
          <div className="grid grid-cols-3 gap-2">
            <StatBlock icon={MessageSquare} label="会话" value={project.session_count} />
            <StatBlock icon={ShieldAlert} label="漏洞" value={project.vuln_count} />
            <StatBlock icon={Network} label="流量" value={project.traffic_count} />
          </div>
        </CardContent>

        <CardFooter className="mt-auto flex-row items-center justify-between gap-2 px-5 pt-0">
          <span className="truncate text-2xs text-muted-foreground" title={formatDateTime(project.updated_at_ms)}>
            更新于 {formatRelativeTime(project.updated_at_ms) || "—"}
          </span>
          <Button
            type="button"
            variant="ghost"
            size="sm"
            className="h-control-xs shrink-0 gap-1 px-2 text-xs text-muted-foreground hover:text-foreground"
            onClick={() => onEnter(project)}
            title={isActive ? "进入当前项目的对话" : "进入项目：设为当前项目并打开该项目的对话"}
            data-testid="project-card-enter"
          >
            进入项目
            <ArrowUpRight className="size-icon" aria-hidden="true" />
          </Button>
        </CardFooter>
      </Card>
      <ProjectEnvDialog project={project} open={envDialogOpen} onOpenChange={setEnvDialogOpen} />
    </>
  );
}
