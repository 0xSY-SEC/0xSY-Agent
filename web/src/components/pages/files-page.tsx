"use client";

import {
  ArrowUp,
  Check,
  ChevronRight,
  CircleAlert,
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
  SearchX,
} from "lucide-react";
import * as React from "react";
import { toast } from "sonner";
import { useAppStore } from "@/components/app-store";
import { Markdown } from "@/components/chat/markdown";
import { PageContainer, PageHeader } from "@/components/page-chrome";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Empty, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from "@/components/ui/empty";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Skeleton } from "@/components/ui/skeleton";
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
import { formatDateTime } from "@/lib/format";
import { cn, copyText, errorMessage, isAbortError } from "@/lib/utils";

const IMAGE_EXTENSIONS = new Set([".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".ico", ".svg"]);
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

function splitBreadcrumbs(path: string): Array<{ name: string; path: string }> {
  const parts = path.split("/").filter(Boolean);
  const crumbs: Array<{ name: string; path: string }> = [];
  let current = "";
  for (const part of parts) {
    current = current ? `${current}/${part}` : part;
    crumbs.push({ name: part, path: current });
  }
  return crumbs;
}

export function FilesPage() {
  const { activeProjectId, activeProject, projects, projectsLoading, setActiveProject } = useAppStore();

  const [path, setPath] = React.useState("");
  const [list, setList] = React.useState<FileListResponse | null>(null);
  const [listLoading, setListLoading] = React.useState(true);
  const [listError, setListError] = React.useState<string | null>(null);
  const [listNonce, setListNonce] = React.useState(0);
  const [query, setQuery] = React.useState("");

  const [selectedPath, setSelectedPath] = React.useState<string | null>(null);
  const [file, setFile] = React.useState<FileReadResponse | null>(null);
  const [fileLoading, setFileLoading] = React.useState(false);
  const [fileError, setFileError] = React.useState<string | null>(null);
  const [fileNonce, setFileNonce] = React.useState(0);
  const [copiedPath, setCopiedPath] = React.useState(false);
  const copyTimerRef = React.useRef<number | null>(null);

  // Bootstrap the active project if the store has not chosen one yet.
  React.useEffect(() => {
    if (activeProjectId || projectsLoading || projects.length === 0) return;
    const fallback = projects.find((project) => project.is_default) ?? projects[0];
    setActiveProject(fallback.id);
  }, [activeProjectId, projects, projectsLoading, setActiveProject]);

  // Switching projects resets the directory and preview selection.
  const prevProjectRef = React.useRef<string | null>(activeProjectId);
  React.useEffect(() => {
    if (prevProjectRef.current === activeProjectId) return;
    prevProjectRef.current = activeProjectId;
    setPath("");
    setSelectedPath(null);
    setQuery("");
    setList(null);
    setFile(null);
  }, [activeProjectId]);

  // Load the current directory listing.
  // biome-ignore lint/correctness/useExhaustiveDependencies: listNonce is a deliberate manual-refresh trigger
  React.useEffect(() => {
    if (!activeProjectId) {
      setList(null);
      setListLoading(false);
      return;
    }
    const controller = new AbortController();
    let cancelled = false;
    setListLoading(true);
    setListError(null);
    fetchFileList(activeProjectId, path, controller.signal)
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
  }, [activeProjectId, path, listNonce]);

  // Load the selected file preview.
  // biome-ignore lint/correctness/useExhaustiveDependencies: fileNonce is a deliberate manual-refresh trigger
  React.useEffect(() => {
    if (!activeProjectId || !selectedPath) {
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
    fetchFileContent(activeProjectId, selectedPath, controller.signal)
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
  }, [activeProjectId, selectedPath, fileNonce]);

  React.useEffect(
    () => () => {
      if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
    },
    [],
  );

  const navigateTo = React.useCallback(
    (nextPath: string) => {
      if (nextPath === path) {
        setSelectedPath(null);
        setQuery("");
        return;
      }
      setPath(nextPath);
      setSelectedPath(null);
      setQuery("");
      // Drop the previous directory listing while the new one loads so stale entries are not
      // clickable (and a failed navigation cannot leave the old parent in the up button).
      setList(null);
      setListError(null);
      setListLoading(true);
    },
    [path],
  );

  const refreshAll = React.useCallback(() => {
    setListNonce((value) => value + 1);
    if (selectedPath) setFileNonce((value) => value + 1);
  }, [selectedPath]);

  const handleCopyPath = React.useCallback(async () => {
    if (!file) return;
    const ok = await copyText(file.path);
    if (!ok) {
      toast.error("复制失败", { description: "无法访问剪贴板" });
      return;
    }
    setCopiedPath(true);
    if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
    copyTimerRef.current = window.setTimeout(() => setCopiedPath(false), 1600);
  }, [file]);

  const root = list?.root || activeProject?.cwd || "";
  const entries = list?.entries ?? [];
  const needle = query.trim().toLowerCase();
  const filteredEntries = React.useMemo(
    () => (needle ? entries.filter((entry) => entry.name.toLowerCase().includes(needle)) : entries),
    [entries, needle],
  );
  const crumbs = React.useMemo(() => splitBreadcrumbs(path), [path]);
  const parentPath = path.includes("/") ? path.slice(0, path.lastIndexOf("/")) : "";
  const rootLabel = activeProject?.name || list?.project_name || "项目根目录";
  const selectedEntry = selectedPath ? entries.find((entry) => entry.path === selectedPath) : undefined;
  const previewName = file?.name || (selectedPath ? fileBasename(selectedPath) : "");
  const isMarkdown = previewName ? isMarkdownFile(previewName) : false;

  return (
    <PageContainer className="max-w-7xl">
      <PageHeader
        title="文件"
        description="浏览当前项目工作目录中的文件，支持目录导航、筛选与文本内容预览。"
        badge={
          <Badge variant="outline" className="max-w-[min(60vw,420px)] gap-2 font-normal text-muted-foreground">
            <FolderOpen className="size-icon shrink-0" aria-hidden="true" />
            <span className="truncate font-mono text-[10px]" title={root || undefined}>
              {root || "未设置工作目录"}
            </span>
          </Badge>
        }
        actions={
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={refreshAll}
            disabled={!activeProjectId || listLoading}
            data-testid="files-refresh-btn"
          >
            <RefreshCw className={cn(listLoading && "animate-spin")} />
            刷新
          </Button>
        }
      />

      <div className="flex flex-wrap items-center gap-3" data-testid="files-toolbar">
        {projects.length > 0 ? (
          <Select
            value={activeProjectId ?? undefined}
            onValueChange={(value) => setActiveProject(value)}
            disabled={projectsLoading}
          >
            <SelectTrigger
              size="sm"
              aria-label="选择项目"
              title="选择项目"
              data-testid="files-project-select"
              className="h-control-sm w-48 text-xs"
            >
              <SelectValue placeholder="选择项目" />
            </SelectTrigger>
            <SelectContent>
              {projects.map((project) => (
                <SelectItem key={project.id} value={project.id}>
                  <span className="inline-flex min-w-0 items-center gap-2">
                    <Folder className="size-icon shrink-0 text-muted-foreground" aria-hidden="true" />
                    <span className="truncate">{project.name}</span>
                    {project.is_default ? (
                      <span className="shrink-0 text-[10px] text-muted-foreground">默认</span>
                    ) : null}
                  </span>
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        ) : null}

        <Button
          type="button"
          variant="outline"
          size="sm"
          onClick={() => navigateTo(list?.parent ?? parentPath)}
          disabled={!path || listLoading}
          aria-label="上级目录"
          title="上级目录"
          data-testid="files-up-btn"
          className="h-control-sm"
        >
          <ArrowUp />
          上一级
        </Button>

        <div className="relative min-w-45 flex-1">
          <Search
            className="pointer-events-none absolute top-1/2 left-3 size-icon -translate-y-1/2 text-muted-foreground"
            aria-hidden="true"
          />
          <Input
            value={query}
            onChange={(event) => setQuery(event.target.value)}
            placeholder="筛选当前目录文件…"
            aria-label="筛选当前目录文件"
            data-testid="files-search-input"
            className="h-control-sm pl-8 text-xs"
          />
        </div>
      </div>

      <Card className="gap-0 overflow-hidden py-0" data-testid="files-browser">
        <nav
          className="flex shrink-0 flex-wrap items-center gap-1 border-b bg-muted/20 px-2 py-2 text-xs"
          aria-label="当前路径"
          data-testid="files-breadcrumb"
        >
          <button
            type="button"
            onClick={() => navigateTo("")}
            className={cn(
              "rounded-sm px-2 py-1 font-medium transition-colors hover:bg-accent hover:text-accent-foreground",
              path ? "text-muted-foreground" : "text-foreground",
            )}
            data-testid="files-breadcrumb-root"
          >
            {rootLabel}
          </button>
          {crumbs.map((crumb, index) => {
            const isLast = index === crumbs.length - 1;
            return (
              <React.Fragment key={crumb.path}>
                <ChevronRight className="size-icon shrink-0 text-muted-foreground/70" aria-hidden="true" />
                <button
                  type="button"
                  onClick={() => navigateTo(crumb.path)}
                  disabled={isLast}
                  className={cn(
                    "max-w-55 truncate rounded-sm px-2 py-1 font-mono text-[11px] transition-colors",
                    isLast
                      ? "font-medium text-foreground"
                      : "text-muted-foreground hover:bg-accent hover:text-accent-foreground",
                  )}
                  title={crumb.path}
                >
                  {crumb.name}
                </button>
              </React.Fragment>
            );
          })}
          {path ? (
            <span
              className="ml-auto hidden truncate font-mono text-[10px] text-muted-foreground/80 sm:inline"
              title={path}
            >
              {path}
            </span>
          ) : null}
        </nav>

        <div className="grid min-h-135 md:grid-cols-[320px_minmax(0,1fr)]">
          <section
            className="flex max-h-[70vh] min-h-60 flex-col border-b md:border-r md:border-b-0"
            aria-label="目录内容"
            data-testid="files-list-panel"
          >
            {listLoading && entries.length === 0 ? (
              <div className="flex flex-col gap-2 p-3" role="status" data-testid="files-list-loading">
                <Skeleton className="h-8 w-full" />
                <Skeleton className="h-8 w-5/6" />
                <Skeleton className="h-8 w-4/6" />
                <Skeleton className="h-8 w-3/4" />
              </div>
            ) : listError ? (
              <div
                className="flex flex-1 flex-col items-center justify-center gap-3 p-6 text-center"
                data-testid="files-list-error"
              >
                <CircleAlert className="size-icon-md text-destructive" aria-hidden="true" />
                <p className="text-sm font-medium text-foreground">无法读取目录</p>
                <p className="max-w-full text-xs break-words text-muted-foreground">{listError}</p>
                <div className="flex items-center gap-2">
                  <Button type="button" size="sm" variant="outline" onClick={() => setListNonce((value) => value + 1)}>
                    重试
                  </Button>
                  {path ? (
                    <Button type="button" size="sm" variant="ghost" onClick={() => navigateTo("")}>
                      返回根目录
                    </Button>
                  ) : null}
                </div>
              </div>
            ) : filteredEntries.length === 0 ? (
              <div
                className="flex flex-1 flex-col items-center justify-center gap-2 p-6 text-center"
                data-testid="files-list-empty"
              >
                {needle ? (
                  <SearchX className="size-icon-md text-muted-foreground" aria-hidden="true" />
                ) : (
                  <FolderOpen className="size-icon-md text-muted-foreground" aria-hidden="true" />
                )}
                <p className="text-xs text-muted-foreground">{needle ? "没有匹配的文件或目录" : "当前目录为空"}</p>
              </div>
            ) : (
              <div className="scrollbar-thin flex-1 overflow-y-auto p-2" data-testid="files-entry-list">
                {filteredEntries.map((entry) => {
                  const selected = entry.path === selectedPath;
                  return (
                    <button
                      key={entry.path}
                      type="button"
                      onClick={() => {
                        if (entry.kind === "dir") navigateTo(entry.path);
                        else setSelectedPath(entry.path);
                      }}
                      aria-current={selected ? "true" : undefined}
                      title={entry.path}
                      data-testid={`files-entry-${entry.path}`}
                      className={cn(
                        "flex w-full min-w-0 items-center gap-2 rounded-sm px-2 py-2 text-left text-xs transition-colors outline-none hover:bg-accent/70 focus-visible:ring-2 focus-visible:ring-ring/40",
                        selected && "bg-accent text-accent-foreground",
                      )}
                    >
                      <EntryIcon entry={entry} />
                      <span className="min-w-0 flex-1 truncate font-medium">{entry.name}</span>
                      {entry.symlink ? (
                        <span className="shrink-0 rounded-full border px-1 text-[9px] text-muted-foreground">链接</span>
                      ) : null}
                      {entry.kind === "file" ? (
                        <span className="shrink-0 font-mono text-[10px] tabular-nums text-muted-foreground">
                          {formatFileSize(entry.size)}
                        </span>
                      ) : (
                        <ChevronRight className="size-icon shrink-0 text-muted-foreground/60" aria-hidden="true" />
                      )}
                    </button>
                  );
                })}
              </div>
            )}
          </section>

          <section
            className="flex max-h-[70vh] min-h-75 min-w-0 flex-col"
            aria-label="文件预览"
            data-testid="files-preview-panel"
          >
            {!selectedPath ? (
              <Empty className="flex-1 p-6" data-testid="files-preview-empty">
                <EmptyHeader>
                  <EmptyMedia variant="icon">
                    <FileText />
                  </EmptyMedia>
                  <EmptyTitle>选择文件预览</EmptyTitle>
                  <EmptyDescription>
                    {entries.length > 0
                      ? "点击左侧文件查看内容；文本与 Markdown 可直接阅读。"
                      : "当前目录没有可预览的文件。"}
                  </EmptyDescription>
                </EmptyHeader>
              </Empty>
            ) : fileLoading && !file ? (
              <div className="flex flex-1 flex-col gap-3 p-4" role="status" data-testid="files-preview-loading">
                <div className="flex items-center gap-2 text-xs text-muted-foreground">
                  <Loader2 className="size-icon animate-spin" aria-hidden="true" />
                  正在读取文件…
                </div>
                <Skeleton className="h-4 w-2/3" />
                <Skeleton className="h-4 w-full" />
                <Skeleton className="h-4 w-5/6" />
                <Skeleton className="h-4 w-1/2" />
              </div>
            ) : fileError ? (
              <div
                className="flex flex-1 flex-col items-center justify-center gap-3 p-6 text-center"
                data-testid="files-preview-error"
              >
                <CircleAlert className="size-icon-md text-destructive" aria-hidden="true" />
                <p className="text-sm font-medium text-foreground">无法读取文件</p>
                <p className="max-w-full text-xs break-words text-muted-foreground">{fileError}</p>
                <Button type="button" size="sm" variant="outline" onClick={() => setFileNonce((value) => value + 1)}>
                  重试
                </Button>
              </div>
            ) : file ? (
              <>
                <div className="flex shrink-0 flex-wrap items-start justify-between gap-2 border-b px-4 py-3">
                  <div className="min-w-0 space-y-1">
                    <div className="flex min-w-0 items-center gap-2">
                      <FileText className="size-icon shrink-0 text-muted-foreground" aria-hidden="true" />
                      <h2 className="truncate text-sm font-semibold" title={file.name}>
                        {file.name}
                      </h2>
                      {file.kind === "binary" ? (
                        <Badge variant="secondary" className="h-control-xs rounded-full px-2 text-[10px]">
                          二进制
                        </Badge>
                      ) : null}
                    </div>
                    <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-muted-foreground">
                      <span className="max-w-full truncate font-mono text-[10px]" title={file.path}>
                        {file.path}
                      </span>
                      <span className="font-mono tabular-nums">{formatFileSize(file.size)}</span>
                      {file.modified_ms > 0 ? (
                        <span title={formatDateTime(file.modified_ms)}>
                          {formatDateTime(file.modified_ms).split(" ")[0]}
                        </span>
                      ) : null}
                    </div>
                  </div>
                  <div className="flex shrink-0 items-center gap-2">
                    <Button
                      type="button"
                      variant="ghost"
                      size="xs"
                      onClick={() => void handleCopyPath()}
                      aria-label="复制文件路径"
                      title="复制相对路径"
                      data-testid="files-copy-path-btn"
                      className="h-control-sm gap-1 text-[11px] text-muted-foreground hover:text-foreground"
                    >
                      {copiedPath ? <Check className="text-emerald-600 dark:text-emerald-500" /> : <Copy />}
                      {copiedPath ? "已复制" : "复制路径"}
                    </Button>
                  </div>
                </div>

                {file.truncated ? (
                  <div
                    className="mx-4 mt-3 shrink-0 rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-[11px] leading-relaxed text-amber-700 dark:text-amber-400"
                    data-testid="files-preview-truncated"
                  >
                    文件过大，仅显示前 {formatFileSize(file.limit_bytes || file.content.length)} 内容。
                  </div>
                ) : null}

                {file.kind === "binary" ? (
                  <div
                    className="flex flex-1 flex-col items-center justify-center gap-2 p-6 text-center"
                    data-testid="files-preview-binary"
                  >
                    <FileImage className="size-icon-md text-muted-foreground" aria-hidden="true" />
                    <p className="text-sm font-medium text-foreground">二进制文件，无法预览</p>
                    <p className="text-xs text-muted-foreground">
                      {file.name} · {formatFileSize(file.size)}
                    </p>
                  </div>
                ) : (
                  <div className="scrollbar-thin min-h-0 flex-1 overflow-auto" data-testid="files-preview-content">
                    {isMarkdown ? (
                      <div className="p-4">
                        <Markdown text={file.content} />
                      </div>
                    ) : (
                      <pre className="min-h-full p-4 font-mono text-[12px] leading-relaxed break-words whitespace-pre-wrap">
                        {file.content || "（空文件）"}
                      </pre>
                    )}
                  </div>
                )}
              </>
            ) : selectedEntry ? (
              <div className="flex flex-1 items-center justify-center p-6 text-xs text-muted-foreground">
                正在准备预览…
              </div>
            ) : null}
          </section>
        </div>
      </Card>
    </PageContainer>
  );
}
