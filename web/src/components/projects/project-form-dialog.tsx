"use client";

import { Loader2 } from "lucide-react";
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
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import { PROJECT_COLOR_TOKENS, projectColorHex } from "@/lib/projects";
import type { ProjectInput, ProjectSummary, UpdateProjectInput } from "@/lib/types";
import { errorMessage } from "@/lib/utils";

const DEFAULT_COLOR_VALUE = "__default__";
const NAME_MAX_CHARS = 80;
const DESCRIPTION_MAX_CHARS = 500;

/** Length in Unicode code points (matches backend Rust `str::chars().count()`). */
function codePointLength(value: string): number {
  return Array.from(value).length;
}

interface FormState {
  name: string;
  description: string;
  color: string;
  cwd: string;
}

function initialFormState(mode: "create" | "edit", project?: ProjectSummary | null): FormState {
  if (mode === "edit" && project) {
    return {
      name: project.name,
      description: project.description,
      color: project.color?.trim() || DEFAULT_COLOR_VALUE,
      cwd: project.cwd,
    };
  }
  return { name: "", description: "", color: DEFAULT_COLOR_VALUE, cwd: "" };
}

export interface ProjectFormDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  mode: "create" | "edit";
  project?: ProjectSummary | null;
  onSaved?: (project: ProjectSummary) => void;
}

/** Create / edit project dialog (name, description, color, working directory). */
export function ProjectFormDialog({ open, onOpenChange, mode, project, onSaved }: ProjectFormDialogProps) {
  const { createProject, updateProject } = useAppStore();
  const [state, setState] = React.useState<FormState>(() => initialFormState(mode, project));
  const [submitting, setSubmitting] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);
  const projectId = project?.id ?? null;

  // biome-ignore lint/correctness/useExhaustiveDependencies: only reset the form when the dialog opens or the target project changes
  React.useEffect(() => {
    if (!open) return;
    setState(initialFormState(mode, project));
    setError(null);
  }, [open, mode, projectId]);

  const colorTrimmed = state.color.trim();
  const isCustomColor =
    colorTrimmed !== "" &&
    colorTrimmed !== DEFAULT_COLOR_VALUE &&
    !PROJECT_COLOR_TOKENS.some((token) => token.value === colorTrimmed);
  const editTarget = mode === "edit" ? project : null;
  const isEdit = Boolean(editTarget);
  const trimmedName = state.name.trim();

  const handleSubmit = React.useCallback(
    async (event: React.FormEvent<HTMLFormElement>) => {
      event.preventDefault();
      if (submitting) return;
      if (!trimmedName) {
        setError("请输入项目名称");
        return;
      }
      if (codePointLength(trimmedName) > NAME_MAX_CHARS) {
        setError(`项目名称不能超过 ${NAME_MAX_CHARS} 个字符`);
        return;
      }
      if (codePointLength(state.description) > DESCRIPTION_MAX_CHARS) {
        setError(`项目描述不能超过 ${DESCRIPTION_MAX_CHARS} 个字符`);
        return;
      }
      const hasColor = Boolean(colorTrimmed && colorTrimmed !== DEFAULT_COLOR_VALUE);
      const color = hasColor ? colorTrimmed : null;
      const cwd = state.cwd.trim();
      setSubmitting(true);
      setError(null);
      try {
        const saved = editTarget
          ? await updateProject(editTarget.id, {
              name: trimmedName,
              description: state.description.trim(),
              // Explicit null clears the custom color; the backend treats an omitted key as "unchanged".
              color,
              ...(cwd ? { cwd } : {}),
            } satisfies UpdateProjectInput)
          : await createProject({
              name: trimmedName,
              description: state.description.trim(),
              ...(color ? { color } : {}),
              ...(cwd ? { cwd } : {}),
            } satisfies ProjectInput);
        toast.success(isEdit ? "项目已更新" : "项目已创建", { description: saved.name });
        onOpenChange(false);
        onSaved?.(saved);
      } catch (err) {
        setError(errorMessage(err));
      } finally {
        setSubmitting(false);
      }
    },
    [
      colorTrimmed,
      createProject,
      editTarget,
      isEdit,
      onOpenChange,
      onSaved,
      state.cwd,
      state.description,
      submitting,
      trimmedName,
      updateProject,
    ],
  );

  return (
    <Dialog
      open={open}
      onOpenChange={(next) => {
        if (!next && submitting) return;
        if (!next) setError(null);
        onOpenChange(next);
      }}
    >
      <DialogContent className="sm:max-w-lg" data-testid="project-form-dialog">
        <DialogHeader>
          <DialogTitle>{isEdit ? "编辑项目" : "新建项目"}</DialogTitle>
          <DialogDescription>
            {isEdit
              ? "修改项目名称、描述、颜色或工作目录。修改工作目录仅影响之后新建的会话。"
              : "项目是会话与数据的容器，创建后即可在项目下开始新对话。"}
          </DialogDescription>
        </DialogHeader>
        <form onSubmit={(event) => void handleSubmit(event)} className="space-y-4">
          <div className="space-y-1.5">
            <Label htmlFor="project-name">项目名称</Label>
            <Input
              id="project-name"
              value={state.name}
              onChange={(event) => setState((prev) => ({ ...prev, name: event.target.value }))}
              autoFocus
              placeholder="例如：订单系统渗透测试"
              aria-label="项目名称"
              aria-invalid={Boolean(error) || undefined}
              aria-describedby={error ? "project-form-error" : undefined}
              data-testid="project-name-input"
              onKeyDown={(event) => {
                if (event.key === "Enter" && (event.nativeEvent.isComposing || event.keyCode === 229)) {
                  event.preventDefault();
                }
              }}
            />
          </div>

          <div className="space-y-1.5">
            <Label htmlFor="project-description">描述</Label>
            <Textarea
              id="project-description"
              value={state.description}
              onChange={(event) => setState((prev) => ({ ...prev, description: event.target.value }))}
              rows={3}
              placeholder="可选：项目目标、范围或备注"
              aria-label="项目描述"
              aria-invalid={Boolean(error) || undefined}
              aria-describedby={error ? "project-form-error" : undefined}
              data-testid="project-description-input"
              className="max-h-32 text-sm"
            />
            <p className="text-right text-[11px] text-muted-foreground tabular-nums">
              {codePointLength(state.description)}/{DESCRIPTION_MAX_CHARS}
            </p>
          </div>

          <div className="grid grid-cols-1 gap-4 sm:grid-cols-[1fr_auto]">
            <div className="space-y-1.5">
              <Label htmlFor="project-color">颜色标识</Label>
              <Select
                value={colorTrimmed || DEFAULT_COLOR_VALUE}
                onValueChange={(value) => setState((prev) => ({ ...prev, color: value }))}
              >
                <SelectTrigger id="project-color" className="w-full" data-testid="project-color-select">
                  <SelectValue placeholder="选择颜色" />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value={DEFAULT_COLOR_VALUE}>{isEdit ? "默认颜色（清除）" : "默认颜色"}</SelectItem>
                  {PROJECT_COLOR_TOKENS.map((token) => (
                    <SelectItem key={token.value} value={token.value}>
                      <span
                        className="size-3 shrink-0 rounded-full"
                        style={{ backgroundColor: token.hex }}
                        aria-hidden="true"
                      />
                      {token.label}
                    </SelectItem>
                  ))}
                  {isCustomColor ? (
                    <SelectItem value={colorTrimmed}>
                      <span
                        className="size-3 shrink-0 rounded-full"
                        style={{ backgroundColor: projectColorHex(colorTrimmed) }}
                        aria-hidden="true"
                      />
                      当前颜色
                    </SelectItem>
                  ) : null}
                </SelectContent>
              </Select>
            </div>
            <div className="space-y-1.5">
              <span className="text-sm leading-none font-medium">预览</span>
              <div className="flex h-9 items-center gap-2">
                <span
                  className="flex size-9 items-center justify-center rounded-lg text-sm font-semibold text-white shadow-xs"
                  style={{
                    backgroundColor:
                      colorTrimmed && colorTrimmed !== DEFAULT_COLOR_VALUE
                        ? projectColorHex(colorTrimmed)
                        : projectColorHex(null),
                  }}
                  aria-hidden="true"
                >
                  {Array.from(trimmedName || "项")[0]?.toUpperCase()}
                </span>
                <span className="max-w-28 truncate text-xs text-muted-foreground">{trimmedName || "项目名称"}</span>
              </div>
            </div>
          </div>

          <div className="space-y-1.5">
            <Label htmlFor="project-cwd">工作目录（cwd）</Label>
            <Input
              id="project-cwd"
              value={state.cwd}
              onChange={(event) => setState((prev) => ({ ...prev, cwd: event.target.value }))}
              placeholder={isEdit ? "留空保持当前工作目录" : "留空使用后端默认服务工作目录"}
              aria-label="工作目录"
              aria-invalid={Boolean(error) || undefined}
              aria-describedby={error ? "project-form-error" : "project-cwd-hint"}
              data-testid="project-cwd-input"
              className="font-mono text-xs"
            />
            <p id="project-cwd-hint" className="text-xs leading-relaxed text-muted-foreground">
              {isEdit
                ? "修改工作目录仅影响之后新建的会话，已有会话保持原目录；留空表示保持不变（暂不支持恢复为服务默认目录）。"
                : "留空将使用后端服务的默认工作目录；填写需为已存在的绝对路径。项目会话会继承此目录，用于隔离文件与项目记忆。"}
            </p>
          </div>

          {error ? (
            <p
              id="project-form-error"
              className="rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive"
              role="alert"
              data-testid="project-form-error"
            >
              {error}
            </p>
          ) : null}

          <DialogFooter>
            <Button type="button" variant="outline" disabled={submitting} onClick={() => onOpenChange(false)}>
              取消
            </Button>
            <Button type="submit" disabled={submitting || !trimmedName} data-testid="project-form-save">
              {submitting ? <Loader2 className="animate-spin" /> : null}
              {isEdit ? "保存修改" : "创建项目"}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
