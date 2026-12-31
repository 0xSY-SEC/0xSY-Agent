"use client";

import { FolderPlus, Loader2, Trash2 } from "lucide-react";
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
import type { FileEntry } from "@/lib/files";

export interface NewFolderDialogProps {
  open: boolean;
  currentLabel: string;
  name: string;
  error: string | null;
  busy: boolean;
  onOpenChange: (open: boolean) => void;
  onNameChange: (value: string) => void;
  onConfirm: () => void;
}

export function NewFolderDialog({
  open,
  currentLabel,
  name,
  error,
  busy,
  onOpenChange,
  onNameChange,
  onConfirm,
}: NewFolderDialogProps) {
  return (
    <Dialog
      open={open}
      onOpenChange={(next) => {
        if (!next && busy) return;
        onOpenChange(next);
      }}
    >
      <DialogContent data-testid="file-new-folder-dialog" showCloseButton={false} className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2 text-base">
            <FolderPlus className="size-icon text-muted-foreground" aria-hidden="true" />
            新建文件夹
          </DialogTitle>
          <DialogDescription className="text-xs leading-relaxed">
            将在当前目录 <span className="font-mono">{currentLabel}</span> 中创建文件夹（中间路径会自动创建）。
          </DialogDescription>
        </DialogHeader>
        <div className="space-y-2">
          <Label htmlFor="file-new-folder-name" className="text-xs">
            文件夹名称
          </Label>
          <Input
            id="file-new-folder-name"
            value={name}
            autoFocus
            disabled={busy}
            onChange={(event) => onNameChange(event.target.value)}
            onKeyDown={(event) => {
              if (event.key === "Enter" && !event.nativeEvent.isComposing) {
                event.preventDefault();
                onConfirm();
              }
            }}
            placeholder="例如：reports"
            aria-label="新文件夹名称"
            aria-invalid={Boolean(error)}
            data-testid="file-new-folder-input"
          />
          {error ? (
            <p role="alert" className="text-[11px] break-words text-destructive" data-testid="file-new-folder-error">
              {error}
            </p>
          ) : null}
        </div>
        <DialogFooter>
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={() => onOpenChange(false)}
            disabled={busy}
            data-testid="file-new-folder-cancel"
            className="h-control-sm text-xs"
          >
            取消
          </Button>
          <Button
            type="button"
            size="sm"
            onClick={onConfirm}
            disabled={busy || !name.trim()}
            data-testid="file-new-folder-confirm"
            className="h-control-sm gap-1 text-xs"
          >
            {busy ? <Loader2 className="size-icon animate-spin" aria-hidden="true" /> : null}
            {busy ? "创建中…" : "创建"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

export interface RenameDialogProps {
  target: FileEntry | null;
  name: string;
  error: string | null;
  busy: boolean;
  onOpenChange: (open: boolean) => void;
  onNameChange: (value: string) => void;
  onConfirm: () => void;
}

export function RenameDialog({ target, name, error, busy, onOpenChange, onNameChange, onConfirm }: RenameDialogProps) {
  return (
    <Dialog
      open={target !== null}
      onOpenChange={(next) => {
        if (!next && busy) return;
        onOpenChange(next);
      }}
    >
      <DialogContent data-testid="file-rename-dialog" showCloseButton={false} className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle className="text-base">重命名{target?.kind === "dir" ? "文件夹" : "文件"}</DialogTitle>
          <DialogDescription className="text-xs break-all">
            当前路径：<span className="font-mono">{target?.path}</span>
          </DialogDescription>
        </DialogHeader>
        <div className="space-y-2">
          <Label htmlFor="file-rename-name" className="text-xs">
            新名称
          </Label>
          <Input
            id="file-rename-name"
            value={name}
            autoFocus
            disabled={busy}
            onChange={(event) => onNameChange(event.target.value)}
            onKeyDown={(event) => {
              if (event.key === "Enter" && !event.nativeEvent.isComposing) {
                event.preventDefault();
                onConfirm();
              }
            }}
            aria-label="新名称"
            aria-invalid={Boolean(error)}
            data-testid="file-rename-input"
          />
          {error ? (
            <p role="alert" className="text-[11px] break-words text-destructive" data-testid="file-rename-error">
              {error}
            </p>
          ) : null}
        </div>
        <DialogFooter>
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={() => onOpenChange(false)}
            disabled={busy}
            data-testid="file-rename-cancel"
            className="h-control-sm text-xs"
          >
            取消
          </Button>
          <Button
            type="button"
            size="sm"
            onClick={onConfirm}
            disabled={busy || !name.trim()}
            data-testid="file-rename-confirm"
            className="h-control-sm gap-1 text-xs"
          >
            {busy ? <Loader2 className="size-icon animate-spin" aria-hidden="true" /> : null}
            {busy ? "重命名中…" : "确认重命名"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

export interface DeleteDialogProps {
  target: FileEntry | null;
  error: string | null;
  busy: boolean;
  onOpenChange: (open: boolean) => void;
  onConfirm: () => void;
}

export function DeleteDialog({ target, error, busy, onOpenChange, onConfirm }: DeleteDialogProps) {
  return (
    <Dialog
      open={target !== null}
      onOpenChange={(next) => {
        if (!next && busy) return;
        onOpenChange(next);
      }}
    >
      <DialogContent data-testid="file-delete-dialog" showCloseButton={false} className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2 text-base">
            <Trash2 className="size-icon text-destructive" aria-hidden="true" />
            删除{target?.kind === "dir" ? "文件夹" : "文件"}？
          </DialogTitle>
          <DialogDescription className="space-y-2 text-xs leading-relaxed">
            <span className="block break-all font-mono text-foreground">{target?.path}</span>
            <span className="block">
              {target?.kind === "dir"
                ? "若文件夹不为空，其中的所有文件与子文件夹将一并删除，且不可恢复。"
                : "删除后不可恢复。"}
            </span>
          </DialogDescription>
        </DialogHeader>
        {error ? (
          <p
            role="alert"
            className="rounded-md border border-destructive/30 bg-destructive/5 px-3 py-2 text-[11px] leading-relaxed break-words text-destructive"
            data-testid="file-delete-error"
          >
            删除失败：{error}
          </p>
        ) : null}
        <DialogFooter>
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={() => onOpenChange(false)}
            disabled={busy}
            data-testid="file-delete-cancel"
            className="h-control-sm text-xs"
          >
            取消
          </Button>
          <Button
            type="button"
            variant="destructive"
            size="sm"
            onClick={onConfirm}
            disabled={busy}
            data-testid="file-delete-confirm"
            className="h-control-sm gap-1 text-xs"
          >
            {busy ? (
              <Loader2 className="size-icon animate-spin" aria-hidden="true" />
            ) : (
              <Trash2 className="size-icon" aria-hidden="true" />
            )}
            {busy ? "删除中…" : "确认删除"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
