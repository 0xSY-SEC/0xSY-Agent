"use client";

import { CircleAlert, FolderOpen, FolderPlus, Loader2, RefreshCw, Upload, X } from "lucide-react";
import * as React from "react";
import { Button } from "@/components/ui/button";
import type { FileUploadResponse } from "@/lib/files";
import { cn } from "@/lib/utils";

export interface FilesUploadState {
  names: string[];
  percent: number;
}

export interface FilesPanelToolbarProps {
  projectId: string | null;
  projectLabel: string;
  currentLabel: string;
  refreshing: boolean;
  uploading: FilesUploadState | null;
  uploadResult: FileUploadResponse | null;
  uploadError: string | null;
  onRefresh: () => void;
  onUploadFiles: (files: File[]) => void;
  onNewFolder: () => void;
  onDismissUploadResult: () => void;
}

/** Header toolbar for the chat file panel: title, refresh/upload/new-folder, upload status. */
export function FilesPanelToolbar({
  projectId,
  projectLabel,
  currentLabel,
  refreshing,
  uploading,
  uploadResult,
  uploadError,
  onRefresh,
  onUploadFiles,
  onNewFolder,
  onDismissUploadResult,
}: FilesPanelToolbarProps) {
  const uploadInputRef = React.useRef<HTMLInputElement>(null);
  const failedUploadFiles = uploadResult?.files.filter((item) => !item.ok) ?? [];

  return (
    <div className="shrink-0 space-y-2 border-b px-4 py-2" data-testid="files-panel-toolbar">
      <div className="flex min-w-0 items-center gap-2">
        <FolderOpen className="size-icon shrink-0 text-sky-500" aria-hidden="true" />
        <span className="shrink-0 text-xs font-semibold">文件</span>
        <span
          className="min-w-0 flex-1 truncate text-[11px] text-muted-foreground"
          title={projectLabel}
          data-testid="files-panel-project-name"
        >
          {projectLabel}
        </span>
        <Button
          type="button"
          variant="ghost"
          size="icon-xs"
          onClick={onRefresh}
          disabled={!projectId || refreshing}
          aria-label="刷新文件树"
          title="刷新文件树"
          data-testid="files-panel-refresh"
          className="text-muted-foreground hover:text-foreground"
        >
          <RefreshCw className={cn("size-icon", refreshing && "animate-spin")} aria-hidden="true" />
        </Button>
        <Button
          type="button"
          variant="ghost"
          size="icon-xs"
          onClick={() => uploadInputRef.current?.click()}
          disabled={!projectId || uploading !== null}
          aria-label="上传文件"
          title={`上传文件到当前文件夹（${currentLabel}）`}
          data-testid="files-panel-upload"
          className="text-muted-foreground hover:text-foreground"
        >
          {uploading ? (
            <Loader2 className="size-icon animate-spin" aria-hidden="true" />
          ) : (
            <Upload className="size-icon" aria-hidden="true" />
          )}
        </Button>
        <Button
          type="button"
          variant="ghost"
          size="icon-xs"
          onClick={onNewFolder}
          disabled={!projectId}
          aria-label="新建文件夹"
          title={`在当前文件夹新建文件夹（${currentLabel}）`}
          data-testid="files-panel-new-folder"
          className="text-muted-foreground hover:text-foreground"
        >
          <FolderPlus className="size-icon" aria-hidden="true" />
        </Button>
        <input
          ref={uploadInputRef}
          type="file"
          multiple
          className="hidden"
          onChange={(event) => {
            const files = Array.from(event.target.files ?? []);
            event.target.value = "";
            if (files.length > 0) onUploadFiles(files);
          }}
          data-testid="files-panel-upload-input"
          aria-label="选择要上传的文件"
          tabIndex={-1}
        />
      </div>

      {projectId ? (
        <div className="flex min-w-0 items-center gap-1 text-[11px] text-muted-foreground">
          <span className="shrink-0">当前目录</span>
          <span className="min-w-0 truncate font-mono" title={currentLabel} data-testid="files-panel-current-dir">
            {currentLabel}
          </span>
        </div>
      ) : null}

      {uploading ? (
        <div className="space-y-1" role="status" data-testid="files-upload-status">
          <div className="flex items-center gap-2 text-[11px] text-muted-foreground">
            <Loader2 className="size-icon animate-spin" aria-hidden="true" />
            <span className="min-w-0 flex-1 truncate">
              正在上传 {uploading.names.length} 个文件{uploading.names.length === 1 ? `：${uploading.names[0]}` : ""}
            </span>
            <span className="shrink-0 font-mono tabular-nums">{uploading.percent}%</span>
          </div>
          <div className="h-1 w-full overflow-hidden rounded-full bg-muted">
            <div className="h-full rounded-full bg-primary transition-all" style={{ width: `${uploading.percent}%` }} />
          </div>
        </div>
      ) : null}

      {uploadError ? (
        <div
          className="flex items-start gap-2 rounded-md border border-destructive/30 bg-destructive/5 px-2 py-1 text-[11px] text-destructive"
          role="alert"
          data-testid="files-upload-error"
        >
          <CircleAlert className="size-icon shrink-0 icon-first-line" aria-hidden="true" />
          <span className="min-w-0 flex-1 break-words">上传失败：{uploadError}</span>
        </div>
      ) : null}

      {uploadResult ? (
        <div
          className={cn(
            "space-y-1 rounded-md border px-2 py-2 text-[11px]",
            uploadResult.failed > 0
              ? "border-amber-500/30 bg-amber-500/10 text-amber-800 dark:text-amber-200"
              : "border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300",
          )}
          role="status"
          data-testid="files-upload-result"
        >
          <div className="flex items-center gap-2">
            <span className="min-w-0 flex-1">
              上传完成：成功 {uploadResult.uploaded} 个，失败 {uploadResult.failed} 个
            </span>
            <button
              type="button"
              onClick={onDismissUploadResult}
              aria-label="关闭上传结果"
              className="shrink-0 rounded-sm p-1 hover:bg-background/40"
            >
              <X className="size-icon" aria-hidden="true" />
            </button>
          </div>
          {failedUploadFiles.length > 0 ? (
            <ul className="space-y-1">
              {failedUploadFiles.map((item) => (
                <li key={item.name} className="break-words">
                  {item.name}：{item.error || "上传失败"}
                </li>
              ))}
            </ul>
          ) : null}
        </div>
      ) : null}
    </div>
  );
}
