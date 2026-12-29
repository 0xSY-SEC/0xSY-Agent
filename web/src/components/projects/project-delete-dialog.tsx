"use client";

import { AlertTriangle, Loader2 } from "lucide-react";
import * as React from "react";
import { toast } from "sonner";
import { useAppStore } from "@/components/app-store";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { ApiError } from "@/lib/api";
import type { ProjectSummary } from "@/lib/types";
import { errorMessage } from "@/lib/utils";

export interface ProjectDeleteDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  project: ProjectSummary | null;
  onDeleted?: (project: ProjectSummary) => void;
}

/** Backend 409 message when one of the project's sessions is still running (`force` cannot override). */
const RUNNING_CONFLICT_PATTERN = /session is already running/i;

/**
 * Delete-project confirmation. Non-empty projects (or a 409 response from the backend) require an
 * explicit second confirmation that sends `force=true`; related vulns/traffic/sites are detached
 * to「未归属」rather than purged.
 */
export function ProjectDeleteDialog({ open, onOpenChange, project, onDeleted }: ProjectDeleteDialogProps) {
  const { deleteProject, refreshProjects } = useAppStore();
  const [force, setForce] = React.useState(false);
  const [submitting, setSubmitting] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);
  const projectId = project?.id ?? null;

  // biome-ignore lint/correctness/useExhaustiveDependencies: reset the warning state whenever the dialog opens for a (new) project
  React.useEffect(() => {
    if (!open) return;
    setForce(false);
    setError(null);
  }, [open, projectId]);

  if (!project) {
    return null;
  }

  const sessionCount = project.session_count;
  const nonEmpty = sessionCount > 0;
  const needsForce = nonEmpty || force;
  const relatedCount = project.vuln_count + project.traffic_count;

  const handleConfirm = async () => {
    if (submitting) return;
    setSubmitting(true);
    setError(null);
    try {
      await deleteProject(project.id, needsForce ? { force: true } : undefined);
      toast.success("项目已删除", { description: project.name });
      onOpenChange(false);
      onDeleted?.(project);
    } catch (err) {
      if (err instanceof ApiError && err.status === 409) {
        const message = errorMessage(err);
        if (RUNNING_CONFLICT_PATTERN.test(message)) {
          // A running session blocks deletion regardless of force — do NOT treat it as a force confirmation.
          setError(`有会话运行中，请先停止会话后再删除项目。（${message}）`);
        } else {
          // Backend reports a non-empty project: reveal the force confirmation instead of failing silently.
          setForce(true);
          setError(`项目非空，需要二次确认为强制删除（force=true）；请确认后再次点击删除。（${message}）`);
        }
        void refreshProjects();
      } else {
        setError(errorMessage(err));
      }
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <Dialog
      open={open}
      onOpenChange={(next) => {
        if (!next && submitting) return;
        onOpenChange(next);
      }}
    >
      <DialogContent className="sm:max-w-md" data-testid="project-delete-dialog">
        <DialogHeader>
          <DialogTitle>删除项目</DialogTitle>
          <DialogDescription>确定要删除项目「{project.name}」吗？此操作不可恢复。</DialogDescription>
        </DialogHeader>

        {project.is_default && !needsForce && sessionCount === 0 && relatedCount === 0 ? (
          <div className="flex items-start gap-2 rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive">
            <AlertTriangle className="size-icon shrink-0 icon-first-line" aria-hidden="true" />
            <span>这是默认项目；删除后如果没有其他项目，侧栏将提示先创建项目再开始对话。</span>
          </div>
        ) : needsForce ? (
          <div className="space-y-2 rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs leading-relaxed text-amber-800 dark:text-amber-200">
            <p className="flex items-start gap-2 font-medium">
              <AlertTriangle className="size-icon shrink-0 icon-first-line" aria-hidden="true" />
              <span>
                {sessionCount > 0
                  ? `该项目包含 ${sessionCount} 个会话，删除将同时强制删除这些会话及其附件（force=true）。`
                  : "后端报告该项目非空，强制删除将同时清理其会话与附件（force=true）。"}
              </span>
            </p>
            <p className="pl-6 text-amber-700/90 dark:text-amber-200/80">
              会话记录、附件与后台任务也会一并清理；请确认后再继续。
              {relatedCount > 0
                ? `项目的 ${project.vuln_count} 条漏洞、${project.traffic_count} 条流量不会被物理删除，将转为「未归属」。`
                : "项目的漏洞/流量/站点数据不会被物理删除，将转为「未归属」。"}
            </p>
          </div>
        ) : (
          <div className="space-y-2 rounded-md border bg-muted/40 px-3 py-2 text-xs leading-relaxed text-muted-foreground">
            <p>项目为空，将直接删除。</p>
            {relatedCount > 0 ? (
              <p>
                关联的 {project.vuln_count} 条漏洞、{project.traffic_count} 条流量不会被物理删除，将转为「未归属」。
              </p>
            ) : null}
          </div>
        )}

        {error ? (
          <p
            className="rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive"
            role="alert"
            data-testid="project-delete-error"
          >
            {error}
          </p>
        ) : null}

        <DialogFooter>
          <Button type="button" variant="outline" disabled={submitting} onClick={() => onOpenChange(false)}>
            取消
          </Button>
          <Button
            type="button"
            variant="destructive"
            disabled={submitting}
            onClick={() => void handleConfirm()}
            data-testid="project-delete-confirm"
          >
            {submitting ? <Loader2 className="animate-spin" /> : null}
            {needsForce ? (sessionCount > 0 ? `强制删除项目及 ${sessionCount} 个会话` : "强制删除项目") : "确认删除"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
