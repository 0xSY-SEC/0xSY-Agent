"use client";

import { Badge } from "@/components/ui/badge";
import { PROJECT_ENV_STATUS_LABELS, type ProjectEnvStatus } from "@/lib/projects";
import { cn } from "@/lib/utils";

const ENV_STATUS_CLASSES: Record<ProjectEnvStatus, string> = {
  not_enabled: "border-border/60 bg-muted/40 text-muted-foreground",
  creating: "border-sky-500/30 bg-sky-500/10 text-sky-700 dark:text-sky-300",
  running: "border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300",
  paused: "border-amber-500/30 bg-amber-500/10 text-amber-800 dark:text-amber-200",
  failed: "border-destructive/30 bg-destructive/10 text-destructive",
  unavailable: "border-amber-500/30 bg-amber-500/10 text-amber-800 dark:text-amber-200",
};

export interface ProjectEnvStatusBadgeProps {
  status: ProjectEnvStatus;
  className?: string;
}

export function ProjectEnvStatusBadge({ status, className }: ProjectEnvStatusBadgeProps) {
  return (
    <Badge
      variant="outline"
      className={cn("shrink-0 px-2 py-0 text-[10px] font-normal", ENV_STATUS_CLASSES[status], className)}
      data-testid="project-env-status-badge"
      data-status={status}
    >
      {PROJECT_ENV_STATUS_LABELS[status]}
    </Badge>
  );
}
