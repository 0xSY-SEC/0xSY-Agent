"use client";

import * as React from "react";
import { useAppStore } from "@/components/app-store";
import { ProjectBadge } from "@/components/projects/project-badge";
import { Badge } from "@/components/ui/badge";
import { Select, SelectContent, SelectItem, SelectSeparator, SelectTrigger, SelectValue } from "@/components/ui/select";
import { findProjectById, projectColorHex } from "@/lib/projects";
import type { ProjectSummary } from "@/lib/types";
import { cn } from "@/lib/utils";

/**
 * Project scope token used by data pages (`/vulns/`, `/traffic/`, `/tasks/`, sitemap panel):
 * - `"active"` follows the sidebar's active project (and keeps following when it changes);
 * - `"all"` shows every project (cross-project badges are rendered by the pages);
 * - `"unassigned"` shows records without project ownership (traffic/vulns only);
 * - `"project:<id>"` pins one specific project.
 */
export const PROJECT_FILTER_ACTIVE = "active";
export const PROJECT_FILTER_ALL = "all";
export const PROJECT_FILTER_UNASSIGNED = "unassigned";
const PROJECT_PREFIX = "project:";

export function projectFilterToken(projectId: string): string {
  return `${PROJECT_PREFIX}${projectId}`;
}

export function isUnassignedFilter(value: string): boolean {
  return value === PROJECT_FILTER_UNASSIGNED;
}

/** Concrete project id for a token, or null for «全部项目» / «未归属» / no active project. */
export function resolveProjectFilterId(value: string, activeProjectId: string | null): string | null {
  if (value === PROJECT_FILTER_ACTIVE) return activeProjectId;
  if (value.startsWith(PROJECT_PREFIX)) {
    const id = value.slice(PROJECT_PREFIX.length).trim();
    return id || null;
  }
  return null;
}

/** True when the token asks for every project (an unresolved «当前项目» degrades to «全部»). */
export function isProjectFilterAll(value: string, activeProjectId: string | null): boolean {
  return value === PROJECT_FILTER_ALL || (value === PROJECT_FILTER_ACTIVE && !activeProjectId);
}

/**
 * Client-side mirror of the server project filter. `projectId === undefined` means the backend did
 * not report ownership, so the record is kept (the server already filtered the snapshot).
 */
export function projectFilterMatches(
  projectId: string | null | undefined,
  value: string,
  activeProjectId: string | null,
): boolean {
  if (isUnassignedFilter(value)) return projectId === null;
  if (isProjectFilterAll(value, activeProjectId)) return true;
  if (projectId === undefined) return true;
  const target = resolveProjectFilterId(value, activeProjectId);
  return !target || projectId === target;
}

export function projectFilterDisplayName(
  value: string,
  projects: ProjectSummary[],
  activeProjectId: string | null,
): string {
  if (value === PROJECT_FILTER_ACTIVE) {
    const active = findProjectById(projects, activeProjectId);
    return active ? `当前项目（${active.name}）` : "全部项目";
  }
  if (isUnassignedFilter(value)) return "未归属";
  if (value.startsWith(PROJECT_PREFIX)) {
    const project = findProjectById(projects, value.slice(PROJECT_PREFIX.length));
    return project?.name ?? "全部项目";
  }
  return "全部项目";
}

export interface ProjectFilterProps {
  /** Controlled token (see {@link PROJECT_FILTER_ACTIVE}). */
  value: string;
  onChange: (value: string) => void;
  /** Offer the «未归属» option (traffic / vulns where `project_id` may be null). */
  includeUnassigned?: boolean;
  triggerClassName?: string;
  disabled?: boolean;
  testId?: string;
  ariaLabel?: string;
}

/**
 * Compact project dropdown shared by the data pages. «当前项目（名称）» is the default and keeps
 * following the sidebar's active project; picking «全部项目» / a specific project is sticky until
 * the user changes it again.
 */
export function ProjectFilter({
  value,
  onChange,
  includeUnassigned = false,
  triggerClassName,
  disabled = false,
  testId = "project-filter",
  ariaLabel = "按项目筛选",
}: ProjectFilterProps) {
  const { projects, activeProjectId } = useAppStore();
  const activeProject = findProjectById(projects, activeProjectId);
  // Unknown pinned project (deleted / stale URL): fall back to "all" so the trigger is never blank.
  const normalizedValue =
    value.startsWith(PROJECT_PREFIX) && !findProjectById(projects, value.slice(PROJECT_PREFIX.length))
      ? PROJECT_FILTER_ALL
      : value;
  // Notify the owner when an unknown/stale pinned project is normalized, so pages that build
  // server queries from `value` do not keep querying a deleted project while showing "全部项目".
  React.useEffect(() => {
    if (normalizedValue !== value) onChange(PROJECT_FILTER_ALL);
  }, [normalizedValue, value, onChange]);
  const others = React.useMemo(
    () => projects.filter((project) => project.id !== activeProjectId),
    [projects, activeProjectId],
  );
  const label = projectFilterDisplayName(normalizedValue, projects, activeProjectId);

  return (
    <Select value={normalizedValue} onValueChange={onChange} disabled={disabled}>
      <SelectTrigger
        size="sm"
        aria-label={ariaLabel}
        title={`按项目筛选 · 当前：${label}`}
        data-testid={testId}
        data-project-scope={normalizedValue}
        className={cn("h-control-sm w-44 text-xs", triggerClassName)}
      >
        <SelectValue placeholder={label} />
      </SelectTrigger>
      <SelectContent>
        {activeProject ? (
          <SelectItem value={PROJECT_FILTER_ACTIVE} data-testid={`${testId}-active`}>
            <span className="inline-flex min-w-0 items-center gap-2">
              <span
                className="size-2 shrink-0 rounded-full"
                style={{ backgroundColor: projectColorHex(activeProject.color) }}
                aria-hidden="true"
              />
              <span className="truncate">当前项目（{activeProject.name}）</span>
            </span>
          </SelectItem>
        ) : (
          <SelectItem value={PROJECT_FILTER_ACTIVE} data-testid={`${testId}-active`}>
            当前项目（未选择）
          </SelectItem>
        )}
        <SelectItem value={PROJECT_FILTER_ALL} data-testid={`${testId}-all`}>
          全部项目
        </SelectItem>
        {includeUnassigned ? (
          <SelectItem value={PROJECT_FILTER_UNASSIGNED} data-testid={`${testId}-unassigned`}>
            未归属
          </SelectItem>
        ) : null}
        {others.length > 0 ? <SelectSeparator /> : null}
        {others.map((project) => (
          <SelectItem key={project.id} value={projectFilterToken(project.id)} data-testid={`${testId}-${project.id}`}>
            <span className="inline-flex min-w-0 items-center gap-2">
              <span
                className="size-2 shrink-0 rounded-full"
                style={{ backgroundColor: projectColorHex(project.color) }}
                aria-hidden="true"
              />
              <span className="truncate">{project.name}</span>
              {project.is_default ? <span className="shrink-0 text-[10px] text-muted-foreground">默认</span> : null}
            </span>
          </SelectItem>
        ))}
      </SelectContent>
    </Select>
  );
}

/**
 * Project chip for cross-project list rows: known project → colored {@link ProjectBadge},
 * `null` ownership → muted «未归属», `undefined` (backend omitted the field) → nothing.
 * Projects come from the app store so callers only pass the record's ownership.
 */
export function ProjectTag({ projectId, className }: { projectId: string | null | undefined; className?: string }) {
  const { projects } = useAppStore();
  if (projectId === undefined) return null;
  if (projectId === null) {
    return (
      <Badge
        variant="outline"
        className={cn(
          "gap-1 border-dashed border-border/80 bg-background/60 px-2 font-normal text-muted-foreground",
          className,
        )}
        title="未归属任何项目"
      >
        <span className="size-2 shrink-0 rounded-full bg-muted-foreground/40" aria-hidden="true" />
        未归属
      </Badge>
    );
  }
  const project = findProjectById(projects, projectId);
  if (!project) {
    return (
      <Badge
        variant="outline"
        className={cn(
          "border-dashed border-border/80 bg-background/60 px-2 font-normal text-muted-foreground",
          className,
        )}
        title={projectId}
      >
        未知项目
      </Badge>
    );
  }
  return <ProjectBadge project={project} className={className} />;
}
