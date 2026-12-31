"use client";

import {
  ChevronRight,
  CircleAlert,
  Download,
  FileCode2,
  File as FileIcon,
  FileImage,
  FileText,
  Folder,
  FolderOpen,
  Loader2,
  Pencil,
  RefreshCw,
  Trash2,
} from "lucide-react";
import * as React from "react";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import type { FileDirState } from "@/hooks/use-project-file-tree";
import { type FileEntry, fileExtension, formatFileSize, isImageFile } from "@/lib/files";
import { formatDateTime } from "@/lib/format";
import { cn } from "@/lib/utils";

const RENDER_BATCH_SIZE = 100;

const CODE_EXTENSIONS = new Set([
  ".rs",
  ".ts",
  ".tsx",
  ".js",
  ".jsx",
  ".mjs",
  ".cjs",
  ".json",
  ".toml",
  ".yaml",
  ".yml",
  ".css",
  ".html",
  ".py",
  ".sh",
  ".ps1",
  ".bat",
  ".sql",
  ".go",
  ".java",
  ".c",
  ".h",
  ".cpp",
  ".lock",
  ".xml",
  ".env",
]);

function EntryIcon({ entry }: { entry: FileEntry }) {
  if (entry.kind === "dir") {
    return <Folder className="size-icon shrink-0 text-sky-600 dark:text-sky-400" aria-hidden="true" />;
  }
  const ext = fileExtension(entry.name);
  if (isImageFile(entry.name)) {
    return <FileImage className="size-icon shrink-0 text-violet-600 dark:text-violet-400" aria-hidden="true" />;
  }
  if (ext === ".md" || ext === ".markdown" || ext === ".mdx" || ext === ".txt") {
    return <FileText className="size-icon shrink-0 text-emerald-600 dark:text-emerald-400" aria-hidden="true" />;
  }
  if (CODE_EXTENSIONS.has(ext)) {
    return <FileCode2 className="size-icon shrink-0 text-amber-600 dark:text-amber-400" aria-hidden="true" />;
  }
  return <FileIcon className="size-icon shrink-0 text-muted-foreground" aria-hidden="true" />;
}

export interface FileTreeProps {
  dirs: Record<string, FileDirState>;
  expanded: Set<string>;
  currentDir: string;
  downloadingPath: string | null;
  onToggleDir: (entry: FileEntry) => void;
  onOpenFile: (entry: FileEntry) => void;
  onDownload: (entry: FileEntry) => void;
  onRename: (entry: FileEntry) => void;
  onDelete: (entry: FileEntry) => void;
  onRetryDir: (path: string) => void;
}

interface DirChildrenProps extends FileTreeProps {
  path: string;
  depth: number;
}

function DirChildren({ path, depth, dirs, expanded, currentDir, ...actions }: DirChildrenProps) {
  const state = dirs[path];
  const [visibleCount, setVisibleCount] = React.useState(RENDER_BATCH_SIZE);
  const entries = state?.entries ?? [];

  if (!state || (state.loading && !state.loaded)) {
    return (
      <div className="space-y-1 p-2" role="status" aria-label={path ? `正在加载文件夹 ${path}` : "正在加载文件树"}>
        {[0, 1, 2, 3].map((index) => (
          <Skeleton key={index} className="h-6 w-full rounded-sm" />
        ))}
      </div>
    );
  }

  if (state.error && entries.length === 0) {
    return (
      <div
        className="flex flex-col items-start gap-2 px-2 py-3 text-[11px] text-destructive"
        role="alert"
        data-testid={`file-tree-error-${path || "root"}`}
      >
        <span className="flex items-start gap-2 break-words">
          <CircleAlert className="size-icon shrink-0 icon-first-line" aria-hidden="true" />
          <span className="min-w-0">读取失败：{state.error}</span>
        </span>
        <Button
          type="button"
          variant="outline"
          size="xs"
          onClick={() => actions.onRetryDir(path)}
          className="h-control-xs gap-1 px-2 text-[11px]"
        >
          <RefreshCw className="size-icon" aria-hidden="true" />
          重试
        </Button>
      </div>
    );
  }

  if (entries.length === 0) {
    return (
      <div
        className="flex flex-col items-center gap-2 px-4 py-8 text-center"
        data-testid={`file-tree-empty-${path || "root"}`}
      >
        <FolderOpen className="size-icon-lg text-muted-foreground/60" aria-hidden="true" />
        <p className="text-xs font-medium">{path ? "空文件夹" : "当前目录为空"}</p>
        <p className="text-[11px] leading-relaxed text-muted-foreground">
          {path ? "这个文件夹里还没有文件。" : "可使用上方按钮上传文件或新建文件夹。"}
        </p>
      </div>
    );
  }

  const visibleEntries = entries.slice(0, visibleCount);
  const remaining = entries.length - visibleEntries.length;

  return (
    <div className="min-w-0">
      {state.error ? (
        <div className="flex flex-wrap items-center gap-2 px-2 py-1 text-[11px] text-amber-700 dark:text-amber-300">
          <span className="min-w-0 flex-1 break-words">刷新失败，显示的是上次结果：{state.error}</span>
          <button
            type="button"
            onClick={() => actions.onRetryDir(path)}
            className="shrink-0 underline hover:no-underline"
          >
            重试
          </button>
        </div>
      ) : null}
      <ul className="min-w-0 space-y-1">
        {visibleEntries.map((entry) => {
          const isDir = entry.kind === "dir";
          const isExpanded = isDir && expanded.has(entry.path);
          const isCurrentDir = isDir && currentDir === entry.path;
          const downloading = actions.downloadingPath === entry.path;
          return (
            <li key={entry.path} className="min-w-0">
              <div
                className={cn(
                  "group flex min-w-0 items-center gap-1 rounded-sm pr-1 transition-colors hover:bg-accent/50",
                  isCurrentDir && "bg-accent/40",
                )}
                data-testid={`file-tree-entry-${entry.path}`}
              >
                <button
                  type="button"
                  onClick={() => (isDir ? actions.onToggleDir(entry) : actions.onOpenFile(entry))}
                  aria-expanded={isDir ? isExpanded : undefined}
                  title={entry.path}
                  data-testid={isDir ? `file-folder-${entry.path}` : `file-open-${entry.path}`}
                  className="flex min-w-0 flex-1 items-center gap-2 rounded-sm px-2 py-1 text-left text-xs outline-none focus-visible:ring-2 focus-visible:ring-ring/50"
                >
                  {isDir ? (
                    <ChevronRight
                      className={cn(
                        "size-icon shrink-0 text-muted-foreground transition-transform",
                        isExpanded && "rotate-90",
                      )}
                      aria-hidden="true"
                    />
                  ) : null}
                  <EntryIcon entry={entry} />
                  <span className="min-w-0 flex-1">
                    <span className="block truncate font-medium">{entry.name}</span>
                    {!isDir ? (
                      <span className="block truncate text-[10px] text-muted-foreground">
                        {formatFileSize(entry.size)}
                        {entry.modified_ms > 0 ? ` · ${formatDateTime(entry.modified_ms)}` : ""}
                        {entry.symlink ? " · 链接" : ""}
                      </span>
                    ) : null}
                  </span>
                </button>
                <div className="flex shrink-0 items-center">
                  {!isDir ? (
                    <Button
                      type="button"
                      variant="ghost"
                      size="icon-xs"
                      onClick={() => actions.onDownload(entry)}
                      disabled={downloading}
                      aria-label={`下载文件 ${entry.name}`}
                      title="下载文件"
                      data-testid={`file-download-${entry.path}`}
                      className="text-muted-foreground hover:text-foreground"
                    >
                      {downloading ? (
                        <Loader2 className="size-icon animate-spin" aria-hidden="true" />
                      ) : (
                        <Download className="size-icon" aria-hidden="true" />
                      )}
                    </Button>
                  ) : null}
                  <Button
                    type="button"
                    variant="ghost"
                    size="icon-xs"
                    onClick={() => actions.onRename(entry)}
                    aria-label={`${isDir ? "重命名文件夹" : "重命名文件"} ${entry.name}`}
                    title="重命名"
                    data-testid={`file-rename-${entry.path}`}
                    className="text-muted-foreground hover:text-foreground"
                  >
                    <Pencil className="size-icon" aria-hidden="true" />
                  </Button>
                  <Button
                    type="button"
                    variant="ghost"
                    size="icon-xs"
                    onClick={() => actions.onDelete(entry)}
                    aria-label={`${isDir ? "删除文件夹" : "删除文件"} ${entry.name}`}
                    title="删除"
                    data-testid={`file-delete-${entry.path}`}
                    className="text-muted-foreground hover:bg-destructive/10 hover:text-destructive"
                  >
                    <Trash2 className="size-icon" aria-hidden="true" />
                  </Button>
                </div>
              </div>
              {isDir && isExpanded ? (
                <div className="ml-3 border-l border-border/60 pl-2">
                  <DirChildren
                    path={entry.path}
                    depth={depth + 1}
                    dirs={dirs}
                    expanded={expanded}
                    currentDir={currentDir}
                    {...actions}
                  />
                </div>
              ) : null}
            </li>
          );
        })}
      </ul>
      {remaining > 0 ? (
        <div className="flex items-center justify-between gap-2 px-2 pt-2 text-[11px] text-muted-foreground">
          <span>
            已显示 {visibleEntries.length} / {entries.length} 项
          </span>
          <Button
            type="button"
            variant="outline"
            size="xs"
            onClick={() => setVisibleCount((count) => count + RENDER_BATCH_SIZE)}
            data-testid={`file-tree-more-${path || "root"}`}
            className="h-control-xs px-2 text-[11px]"
          >
            显示更多
          </Button>
        </div>
      ) : null}
    </div>
  );
}

/** Expandable project file tree with per-directory lazy loading and batched rendering. */
export function FileTree(props: FileTreeProps) {
  return <DirChildren path="" depth={0} {...props} />;
}
