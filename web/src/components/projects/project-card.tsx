"use client";

import { Folder, MessageSquare, Network, Pencil, ShieldAlert, Trash2 } from "lucide-react";
import type * as React from "react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardFooter, CardHeader } from "@/components/ui/card";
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
    <div className="flex flex-col items-center gap-0.5 rounded-lg border bg-muted/30 px-2 py-2 text-center">
      <span className="flex items-center gap-1 text-[11px] text-muted-foreground">
        <Icon className="size-3" aria-hidden="true" />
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
  return (
    <Card
      className={cn(
        "gap-4 py-5 transition-colors hover:border-foreground/20",
        isActive && "border-primary/50 ring-1 ring-primary/25",
      )}
      data-testid="project-card"
      data-project-id={project.id}
      data-active={isActive ? "true" : "false"}
    >
      <CardHeader className="px-5">
        <div className="flex items-start gap-3">
          <span
            className="flex size-10 shrink-0 items-center justify-center rounded-lg text-sm font-semibold text-white shadow-xs"
            style={{ backgroundColor: projectColorHex(project.color) }}
            aria-hidden="true"
          >
            {projectInitial(project.name)}
          </span>
          <div className="min-w-0 flex-1">
            <div className="flex flex-wrap items-center gap-1.5">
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
                <Badge variant="secondary" className="px-1.5 text-[10px] font-normal">
                  默认
                </Badge>
              ) : null}
              {isActive ? (
                <Badge variant="outline" className="border-primary/40 px-1.5 text-[10px] font-normal text-primary">
                  当前项目
                </Badge>
              ) : null}
            </div>
            <p className="mt-1 line-clamp-2 min-h-[2.25rem] text-xs leading-relaxed text-muted-foreground">
              {project.description || "暂无描述"}
            </p>
          </div>
        </div>
      </CardHeader>

      <CardContent className="flex flex-col gap-3 px-5">
        <div
          className="flex items-center gap-1.5 rounded-md border bg-muted/20 px-2.5 py-1.5 text-xs text-muted-foreground"
          title={project.cwd || "使用后端服务的默认工作目录"}
        >
          <Folder className="size-3.5 shrink-0" aria-hidden="true" />
          <span className="min-w-0 flex-1 truncate font-mono text-[11px]">{project.cwd || "使用服务默认工作目录"}</span>
        </div>
        <div className="grid grid-cols-3 gap-2">
          <StatBlock icon={MessageSquare} label="会话" value={project.session_count} />
          <StatBlock icon={ShieldAlert} label="漏洞" value={project.vuln_count} />
          <StatBlock icon={Network} label="流量" value={project.traffic_count} />
        </div>
      </CardContent>

      <CardFooter className="mt-auto flex-col items-stretch gap-2 px-5 pt-0 sm:flex-row sm:items-center sm:justify-between">
        <span className="truncate text-[11px] text-muted-foreground" title={formatDateTime(project.updated_at_ms)}>
          更新于 {formatRelativeTime(project.updated_at_ms) || "—"}
        </span>
        <div className="flex items-center gap-1.5">
          <Button
            type="button"
            size="sm"
            className="h-7 px-2.5 text-xs"
            onClick={() => onEnter(project)}
            data-testid="project-card-enter"
          >
            进入项目
          </Button>
          <Button
            type="button"
            variant="outline"
            size="icon-sm"
            className="size-7"
            onClick={() => onEdit(project)}
            aria-label={`编辑项目 ${project.name}`}
            title="编辑项目"
            data-testid="project-card-edit"
          >
            <Pencil />
          </Button>
          <Button
            type="button"
            variant="ghost"
            size="icon-sm"
            className="size-7 text-muted-foreground hover:text-destructive"
            onClick={() => onDelete(project)}
            aria-label={`删除项目 ${project.name}`}
            title="删除项目"
            data-testid="project-card-delete"
          >
            <Trash2 />
          </Button>
        </div>
      </CardFooter>
    </Card>
  );
}
