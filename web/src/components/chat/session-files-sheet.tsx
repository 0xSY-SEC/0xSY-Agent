"use client";

import {
  ArrowUp,
  Check,
  Copy,
  FileCode2,
  File as FileIcon,
  FileImage,
  FileText,
  Folder,
  FolderOpen,
  Loader2,
  RefreshCw,
  Search,
} from "lucide-react";
import * as React from "react";
import { toast } from "sonner";
import { Markdown } from "@/components/chat/markdown";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import {
  type FileEntry,
  type FileListResponse,
  type FileReadResponse,
  fetchFileContent,
  fetchFileList,
  fileBasename,
  formatFileSize,
  isMarkdownFile,
} from "@/lib/files";
import { cn, copyText, errorMessage, isAbortError } from "@/lib/utils";

const IMAGE_EXTENSIONS = new Set([".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".ico", ".svg", ".avif"]);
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

function extensionOf(name: string): string {
  const index = name.lastIndexOf(".");
  if (index <= 0) return "";
  return name.slice(index).toLowerCase();
}

function EntryIcon({ entry }: { entry: FileEntry }) {
  if (entry.kind === "dir") {
    return <Folder className="size-icon shrink-0 text-sky-600 dark:text-sky-400" aria-hidden="true" />;
  }
  const ext = extensionOf(entry.name);
  if (IMAGE_EXTENSIONS.has(ext)) {
    return <FileImage className="size-icon shrink-0 text-violet-600 dark:text-violet-400" aria-hidden="true" />;
  }
  if (ext === ".md" || ext === ".markdown" || ext === ".txt") {
    return <FileText className="size-icon shrink-0 text-emerald-600 dark:text-emerald-400" aria-hidden="true" />;
  }
  if (CODE_EXTENSIONS.has(ext)) {
    return <FileCode2 className="size-icon shrink-0 text-amber-600 dark:text-amber-400" aria-hidden="true" />;
  }
  return <FileIcon className="size-icon shrink-0 text-muted-foreground" aria-hidden="true" />;
}

/**
 * In-chat working-directory browser: lists the active session's effective cwd (session meta
 * cwd → project cwd → global cwd) and previews text/markdown files without leaving the chat.
 */
export function SessionFilesSheet({
  open,
  onOpenChange,
  projectId,
  sessionId,
  rootHint,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  projectId: string | null;
  sessionId: string | null;
  rootHint?: string;
}) {
  const [path, setPath] = React.useState("");
  const [list, setList] = React.useState<FileListResponse | null>(null);
  const [listLoading, setListLoading] = React.useState(false);
  const [listError, setListError] = React.useState<string | null>(null);
  const [listNonce, setListNonce] = React.useState(0);
  const [query, setQuery] = React.useState("");

  const [selectedPath, setSelectedPath] = React.useState<string | null>(null);
  const [file, setFile] = React.useState<FileReadResponse | null>(null);
  const [fileLoading, setFileLoading] = React.useState(false);
  const [fileError, setFileError] = React.useState<string | null>(null);
  const [fileNonce, setFileNonce] = React.useState(0);
  const [copied, setCopied] = React.useState(false);

  const targetKey = `${sessionId ?? ""}|${projectId ?? ""}`;

  // Reset navigation whenever the sheet opens or the active session/project changes.
  // biome-ignore lint/correctness/useExhaustiveDependencies: targetKey is the deliberate reset trigger
  React.useEffect(() => {
    if (!open) return;
    setPath("");
    setSelectedPath(null);
    setQuery("");
    setList(null);
    setFile(null);
    setListError(null);
    setFileError(null);
  }, [open, targetKey]);

  // Load the current directory listing (session_id wins so session meta cwd is honoured).
  // biome-ignore lint/correctness/useExhaustiveDependencies: listNonce is a deliberate manual-refresh trigger
  React.useEffect(() => {
    if (!open || (!projectId && !sessionId)) {
      setListLoading(false);
      return;
    }
    const controller = new AbortController();
    let cancelled = false;
    setListLoading(true);
    setListError(null);
    fetchFileList(projectId, path, controller.signal, sessionId ?? undefined)
      .then((data) => {
        if (cancelled || controller.signal.aborted) return;
        setList(data);
        if (data.path !== path) setPath(data.path);
        setListLoading(false);
      })
      .catch((error: unknown) => {
        if (cancelled || controller.signal.aborted || isAbortError(error)) return;
        setListError(errorMessage(error));
        setListLoading(false);
      });
    return () => {
      cancelled = true;
      controller.abort();
    };
  }, [open, projectId, sessionId, path, listNonce]);

  // Load the selected file preview.
  // biome-ignore lint/correctness/useExhaustiveDependencies: fileNonce is a deliberate manual-refresh trigger
  React.useEffect(() => {
    if (!open || !selectedPath || (!projectId && !sessionId)) {
      setFile(null);
      setFileError(null);
      setFileLoading(false);
      return;
    }
    const controller = new AbortController();
    let cancelled = false;
    setFile(null);
    setFileLoading(true);
    setFileError(null);
    fetchFileContent(projectId, selectedPath, controller.signal, sessionId ?? undefined)
      .then((data) => {
        if (cancelled || controller.signal.aborted) return;
        setFile(data);
        setFileLoading(false);
      })
      .catch((error: unknown) => {
        if (cancelled || controller.signal.aborted || isAbortError(error)) return;
        setFile(null);
        setFileError(errorMessage(error));
        setFileLoading(false);
      });
    return () => {
      cancelled = true;
      controller.abort();
    };
  }, [open, projectId, sessionId, selectedPath, fileNonce]);

  const navigateTo = React.useCallback((nextPath: string) => {
    setPath(nextPath);
    setSelectedPath(null);
    setQuery("");
  }, []);

  const root = list?.root || rootHint || "";
  const entries = list?.entries ?? [];
  const needle = query.trim().toLowerCase();
  const filteredEntries = React.useMemo(
    () => (needle ? entries.filter((entry) => entry.name.toLowerCase().includes(needle)) : entries),
    [entries, needle],
  );
  const previewName = file?.name || (selectedPath ? fileBasename(selectedPath) : "");
  const isMarkdown = previewName ? isMarkdownFile(previewName) : false;

  const handleCopyPath = React.useCallback(async () => {
    const absolute = selectedPath ? `${root.replace(/\/+$/, "")}/${selectedPath}` : root;
    const ok = await copyText(absolute);
    if (!ok) {
      toast.error("复制失败", { description: "无法访问剪贴板" });
      return;
    }
    setCopied(true);
    window.setTimeout(() => setCopied(false), 1500);
  }, [root, selectedPath]);

  return (
    <Sheet open={open} onOpenChange={onOpenChange}>
      <SheetContent side="right" className="w-full gap-0 p-0 sm:max-w-4xl" data-testid="chat-files-sheet">
        <SheetHeader className="border-b px-4 py-3 pr-12">
          <SheetTitle className="flex items-center gap-2 text-sm">
            <FolderOpen className="size-icon text-sky-600 dark:text-sky-400" aria-hidden="true" />
            工作目录文件
            <span className="truncate font-mono text-[11px] font-normal text-muted-foreground">
              {path ? `/${path}` : "/"}
            </span>
          </SheetTitle>
          <SheetDescription className="flex items-center gap-2">
            <span className="min-w-0 flex-1 truncate font-mono text-[11px]" title={root || undefined}>
              {root || "加载中…"}
            </span>
            <button
              type="button"
              onClick={() => void handleCopyPath()}
              className="inline-flex shrink-0 items-center gap-1 rounded-sm px-2 py-1 text-[11px] text-muted-foreground hover:bg-accent/60 hover:text-foreground"
              title="复制路径"
            >
              {copied ? (
                <Check className="size-icon" aria-hidden="true" />
              ) : (
                <Copy className="size-icon" aria-hidden="true" />
              )}
              {copied ? "已复制" : "复制路径"}
            </button>
          </SheetDescription>
        </SheetHeader>

        <div className="flex min-h-0 flex-1 flex-col sm:flex-row">
          <div className="flex min-h-0 flex-1 flex-col border-b sm:w-72 sm:flex-none sm:border-r sm:border-b-0">
            <div className="flex items-center gap-2 border-b px-4 py-2">
              <Button
                type="button"
                variant="outline"
                size="xs"
                onClick={() => navigateTo(list?.parent ?? (path ? "" : path))}
                disabled={!path || listLoading}
                aria-label="上级目录"
                title="上级目录"
              >
                <ArrowUp />
              </Button>
              <div className="relative min-w-0 flex-1">
                <Search
                  className="pointer-events-none absolute top-1/2 left-2 size-icon -translate-y-1/2 text-muted-foreground"
                  aria-hidden="true"
                />
                <Input
                  value={query}
                  onChange={(event) => setQuery(event.target.value)}
                  placeholder="筛选文件…"
                  aria-label="筛选当前目录文件"
                  className="h-control-sm pl-8 text-xs"
                />
              </div>
              <Button
                type="button"
                variant="outline"
                size="xs"
                onClick={() => {
                  setListNonce((n) => n + 1);
                  if (selectedPath) setFileNonce((n) => n + 1);
                }}
                disabled={listLoading}
                aria-label="刷新"
                title="刷新"
              >
                <RefreshCw className={cn(listLoading && "animate-spin")} />
              </Button>
            </div>
            <div className="min-h-0 flex-1 overflow-y-auto p-2">
              {listLoading && !list ? (
                <div className="flex items-center justify-center gap-2 py-10 text-xs text-muted-foreground">
                  <Loader2 className="size-icon animate-spin" /> 加载中…
                </div>
              ) : listError ? (
                <div className="px-2 py-6 text-center text-xs text-destructive">{listError}</div>
              ) : filteredEntries.length === 0 ? (
                <div className="px-2 py-8 text-center text-xs text-muted-foreground">
                  {needle ? "没有匹配的文件" : "空目录"}
                </div>
              ) : (
                <ul className="space-y-1">
                  {filteredEntries.map((entry) => {
                    const active = entry.kind === "file" && selectedPath === entry.path;
                    return (
                      <li key={entry.path}>
                        <button
                          type="button"
                          onClick={() => {
                            if (entry.kind === "dir") navigateTo(entry.path);
                            else setSelectedPath(entry.path);
                          }}
                          className={cn(
                            "flex w-full items-center gap-2 rounded-sm px-2 py-1 text-left text-xs outline-none hover:bg-accent/60 focus-visible:ring-2 focus-visible:ring-ring",
                            active && "bg-accent text-accent-foreground",
                          )}
                          title={entry.path}
                          data-testid={`chat-files-entry-${entry.path}`}
                        >
                          {entry.kind === "dir" ? (
                            <Folder className="size-icon shrink-0 text-sky-600 dark:text-sky-400" aria-hidden="true" />
                          ) : (
                            <EntryIcon entry={entry} />
                          )}
                          <span className="min-w-0 flex-1 truncate">{entry.name}</span>
                          {entry.kind === "file" ? (
                            <span className="shrink-0 font-mono text-[10px] text-muted-foreground tabular-nums">
                              {formatFileSize(entry.size)}
                            </span>
                          ) : null}
                        </button>
                      </li>
                    );
                  })}
                </ul>
              )}
            </div>
          </div>

          <div className="flex min-h-0 min-w-0 flex-1 flex-col">
            {selectedPath ? (
              <>
                <div className="flex items-center gap-2 border-b px-4 py-2">
                  <Button
                    type="button"
                    variant="ghost"
                    size="xs"
                    onClick={() => setSelectedPath(null)}
                    className="sm:hidden"
                  >
                    ← 列表
                  </Button>
                  <span className="min-w-0 flex-1 truncate font-mono text-xs" title={selectedPath}>
                    {selectedPath}
                  </span>
                  {file ? (
                    <span className="shrink-0 font-mono text-[10px] text-muted-foreground tabular-nums">
                      {formatFileSize(file.size)}
                      {file.truncated ? "（已截断）" : ""}
                    </span>
                  ) : null}
                </div>
                <div className="min-h-0 flex-1 overflow-auto">
                  {fileLoading ? (
                    <div className="flex items-center justify-center gap-2 py-12 text-xs text-muted-foreground">
                      <Loader2 className="size-icon animate-spin" /> 读取文件…
                    </div>
                  ) : fileError ? (
                    <div className="px-4 py-8 text-center text-xs text-destructive">{fileError}</div>
                  ) : file?.kind === "binary" ? (
                    <div className="px-4 py-8 text-center text-xs text-muted-foreground">
                      二进制文件，暂不支持预览（{formatFileSize(file.size)}）
                    </div>
                  ) : file ? (
                    isMarkdown ? (
                      <div className="p-4">
                        <Markdown text={file.content} />
                      </div>
                    ) : (
                      <pre className="p-4 font-mono text-[12px] leading-relaxed break-words whitespace-pre-wrap">
                        {file.content || "（空文件）"}
                      </pre>
                    )
                  ) : null}
                </div>
              </>
            ) : (
              <div className="flex flex-1 flex-col items-center justify-center gap-2 px-6 py-10 text-center text-xs text-muted-foreground">
                <FolderOpen className="size-icon-lg opacity-60" aria-hidden="true" />
                <p>点击左侧文件夹进入目录，点击文件即可在此预览。</p>
              </div>
            )}
          </div>
        </div>
      </SheetContent>
    </Sheet>
  );
}
