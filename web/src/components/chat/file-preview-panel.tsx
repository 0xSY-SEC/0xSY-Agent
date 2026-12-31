"use client";

import {
  ArrowLeft,
  CircleAlert,
  Download,
  File as FileIcon,
  FileImage,
  FileText,
  Loader2,
  RefreshCw,
} from "lucide-react";
import * as React from "react";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import {
  downloadProjectFile,
  type FileEntry,
  type FileReadResponse,
  fetchFileContent,
  formatFileSize,
  isImageFile,
} from "@/lib/files";
import { formatDateTime } from "@/lib/format";
import { cn, errorMessage, isAbortError } from "@/lib/utils";

export interface FilePreviewPanelProps {
  projectId: string;
  entry: FileEntry;
  stale: boolean;
  reloadNonce: number;
  downloading: boolean;
  onReload: () => void;
  onBack: () => void;
  onDownload: (entry: FileEntry) => void;
}

/** In-panel preview: text content, image preview, or binary size + download fallback. */
export function FilePreviewPanel({
  projectId,
  entry,
  stale,
  reloadNonce,
  downloading,
  onReload,
  onBack,
  onDownload,
}: FilePreviewPanelProps) {
  const image = isImageFile(entry.name);
  const [read, setRead] = React.useState<FileReadResponse | null>(null);
  const [imageUrl, setImageUrl] = React.useState<string | null>(null);
  const [loading, setLoading] = React.useState(true);
  const [error, setError] = React.useState<string | null>(null);

  // biome-ignore lint/correctness/useExhaustiveDependencies: reloadNonce is a deliberate reload trigger
  React.useEffect(() => {
    let disposed = false;
    let objectUrl: string | null = null;
    const controller = new AbortController();
    setLoading(true);
    setError(null);
    setRead(null);
    setImageUrl(null);
    if (image) {
      downloadProjectFile(projectId, entry.path, controller.signal)
        .then((file) => {
          if (disposed || controller.signal.aborted) return;
          objectUrl = URL.createObjectURL(file.blob);
          setImageUrl(objectUrl);
          setLoading(false);
        })
        .catch((err: unknown) => {
          if (disposed || controller.signal.aborted || isAbortError(err)) return;
          setError(errorMessage(err));
          setLoading(false);
        });
    } else {
      fetchFileContent(projectId, entry.path, controller.signal)
        .then((data) => {
          if (disposed || controller.signal.aborted) return;
          setRead(data);
          setLoading(false);
        })
        .catch((err: unknown) => {
          if (disposed || controller.signal.aborted || isAbortError(err)) return;
          setError(errorMessage(err));
          setLoading(false);
        });
    }
    return () => {
      disposed = true;
      controller.abort();
      if (objectUrl) URL.revokeObjectURL(objectUrl);
    };
  }, [projectId, entry.path, image, reloadNonce]);

  const binary = !image && read?.kind === "binary";

  return (
    <div className="flex min-h-0 flex-1 flex-col" data-testid="file-preview-panel">
      <div className="flex shrink-0 flex-wrap items-start justify-between gap-2 border-b px-4 py-3">
        <div className="flex min-w-0 flex-1 items-start gap-2">
          <Button
            type="button"
            variant="ghost"
            size="xs"
            onClick={onBack}
            aria-label="返回文件树"
            title="返回文件树"
            data-testid="file-preview-back-btn"
            className="h-control-xs shrink-0 gap-1 px-2 text-[11px] text-muted-foreground hover:text-foreground"
          >
            <ArrowLeft className="size-icon" aria-hidden="true" />
            返回文件树
          </Button>
          <div className="min-w-0 flex-1">
            <div className="flex min-w-0 items-center gap-2">
              {image ? (
                <FileImage className="size-icon shrink-0 text-violet-600 dark:text-violet-400" aria-hidden="true" />
              ) : (
                <FileText className="size-icon shrink-0 text-muted-foreground" aria-hidden="true" />
              )}
              <h2 className="truncate text-sm font-semibold" title={entry.path}>
                {entry.name}
              </h2>
            </div>
            <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-[11px] text-muted-foreground">
              <span className="max-w-full truncate font-mono text-[10px]" title={entry.path}>
                {entry.path}
              </span>
              <span className="font-mono tabular-nums">{formatFileSize(read?.size ?? entry.size)}</span>
              {(read?.modified_ms ?? entry.modified_ms) > 0 ? (
                <span className="font-mono">{formatDateTime(read?.modified_ms ?? entry.modified_ms)}</span>
              ) : null}
            </div>
          </div>
        </div>
        <Button
          type="button"
          variant="outline"
          size="xs"
          onClick={() => onDownload(entry)}
          disabled={downloading}
          aria-label={`下载文件 ${entry.name}`}
          title="下载文件"
          data-testid="file-preview-download-btn"
          className="h-control-xs shrink-0 gap-1 px-2 text-[11px]"
        >
          {downloading ? (
            <Loader2 className="size-icon animate-spin" aria-hidden="true" />
          ) : (
            <Download className="size-icon" aria-hidden="true" />
          )}
          下载
        </Button>
      </div>

      {stale ? (
        <div
          className="mx-4 mt-3 flex shrink-0 flex-wrap items-center justify-between gap-2 rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-[11px] text-amber-800 dark:text-amber-200"
          role="status"
          data-testid="file-preview-stale"
        >
          <span className="flex min-w-0 items-center gap-2">
            <CircleAlert className="size-icon shrink-0" aria-hidden="true" />
            文件已更新
          </span>
          <Button
            type="button"
            variant="outline"
            size="xs"
            onClick={onReload}
            data-testid="file-preview-reload-btn"
            className="h-control-xs gap-1 px-2 text-[11px]"
          >
            <RefreshCw className="size-icon" aria-hidden="true" />
            重新加载
          </Button>
        </div>
      ) : null}

      {loading ? (
        <div className="flex flex-1 flex-col gap-3 p-4" role="status" aria-label="正在读取文件">
          <div className="flex items-center gap-2 text-xs text-muted-foreground">
            <Loader2 className="size-icon animate-spin" aria-hidden="true" />
            正在读取文件…
          </div>
          <Skeleton className="h-4 w-2/3" />
          <Skeleton className="h-4 w-full" />
          <Skeleton className="h-4 w-5/6" />
          <Skeleton className="h-4 w-1/2" />
        </div>
      ) : error ? (
        <div
          className="flex flex-1 flex-col items-center justify-center gap-3 p-6 text-center"
          role="alert"
          data-testid="file-preview-error"
        >
          <CircleAlert className="size-icon-md text-destructive" aria-hidden="true" />
          <p className="text-sm font-medium text-foreground">无法读取文件</p>
          <p className="max-w-full text-xs break-words text-muted-foreground">{error}</p>
          <Button type="button" size="sm" variant="outline" onClick={onReload} className="h-control-sm gap-1 text-xs">
            <RefreshCw className="size-icon" aria-hidden="true" />
            重试
          </Button>
        </div>
      ) : image ? (
        <div
          className="scrollbar-thin flex min-h-0 flex-1 items-center justify-center overflow-auto p-4"
          data-testid="file-preview-image"
        >
          {imageUrl ? (
            // biome-ignore lint/performance/noImgElement: same-origin project file blob preview
            <img
              src={imageUrl}
              alt={entry.name}
              className={cn("max-h-[60vh] max-w-full rounded-sm border border-border/60 bg-muted/20 object-contain")}
            />
          ) : null}
        </div>
      ) : binary ? (
        <div
          className="flex flex-1 flex-col items-center justify-center gap-3 p-6 text-center"
          data-testid="file-preview-binary"
        >
          <FileIcon className="size-icon-lg text-muted-foreground/60" aria-hidden="true" />
          <p className="text-sm font-medium text-foreground">该文件不是文本或图片格式，无法直接预览</p>
          <p className="text-xs text-muted-foreground">
            {entry.name} · {formatFileSize(read?.size ?? entry.size)}
          </p>
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={() => onDownload(entry)}
            disabled={downloading}
            className="h-control-sm gap-1 text-xs"
          >
            {downloading ? (
              <Loader2 className="size-icon animate-spin" aria-hidden="true" />
            ) : (
              <Download className="size-icon" aria-hidden="true" />
            )}
            下载文件
          </Button>
        </div>
      ) : (
        <>
          {read?.truncated ? (
            <div
              className="mx-4 mt-3 shrink-0 rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-[11px] leading-relaxed text-amber-800 dark:text-amber-200"
              data-testid="file-preview-truncated"
            >
              文件过大，仅显示前 {formatFileSize(read.limit_bytes || read.content.length)} 内容。
            </div>
          ) : null}
          <div className="scrollbar-thin min-h-0 flex-1 overflow-auto" data-testid="file-preview-text">
            <pre className="min-h-full p-4 font-mono text-[12px] leading-relaxed break-words whitespace-pre-wrap">
              {read?.content || "（空文件）"}
            </pre>
          </div>
        </>
      )}
    </div>
  );
}
