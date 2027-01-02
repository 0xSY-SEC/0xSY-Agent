"use client";

import {
  AlertTriangle,
  Ellipsis,
  FolderKanban,
  Loader2,
  MessageSquare,
  Pencil,
  Search,
  SquarePen,
  Trash2,
  X,
} from "lucide-react";
import * as React from "react";
import { toast } from "sonner";
import { AppLink, useAppNavigate } from "@/components/app-link";
import { useAppStore } from "@/components/app-store";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { Input } from "@/components/ui/input";
import {
  SidebarGroup,
  SidebarGroupAction,
  SidebarGroupContent,
  SidebarGroupLabel,
  SidebarMenu,
  SidebarMenuAction,
  SidebarMenuButton,
  SidebarMenuItem,
  SidebarMenuSkeleton,
} from "@/components/ui/sidebar";
import { ApiError, deleteSession, renameSession, type SessionSearchResult, searchSessions } from "@/lib/api";
import { isStaleScopeError } from "@/lib/api-scope";
import {
  engagementModeBadgeClass,
  engagementModeDescription,
  engagementModeLabel,
  engagementModeShortLabel,
  normalizeEngagementMode,
} from "@/lib/engagement";
import { formatRelativeTime } from "@/lib/format";
import { normalizePathname } from "@/lib/nav";
import { cn, errorMessage, isAbortError } from "@/lib/utils";

const MAX_SESSIONS = 15;

interface RenameTarget {
  id: string;
  title: string;
}

interface SessionMenuProps {
  id: string;
  title: string;
  href: string;
  isRunning: boolean;
  onNavigate?: () => void;
  onOpenRename: (target: RenameTarget) => void;
  onDelete: (target: { id: string; title: string }) => void;
}

function SessionActionMenu({ id, title, href, isRunning, onNavigate, onOpenRename, onDelete }: SessionMenuProps) {
  const navigate = useAppNavigate();
  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <SidebarMenuAction showOnHover aria-label={`${title} 的操作`}>
          <Ellipsis />
          <span className="sr-only">会话操作</span>
        </SidebarMenuAction>
      </DropdownMenuTrigger>
      <DropdownMenuContent side="right" align="start" className="w-40">
        <DropdownMenuItem
          onSelect={() => {
            onNavigate?.();
            navigate(href);
          }}
        >
          <MessageSquare />
          打开
        </DropdownMenuItem>
        <DropdownMenuItem data-testid={`rename-session-menu-item-${id}`} onSelect={() => onOpenRename({ id, title })}>
          <Pencil />
          重命名
        </DropdownMenuItem>
        <DropdownMenuSeparator />
        <DropdownMenuItem variant="destructive" disabled={isRunning} onSelect={() => onDelete({ id, title })}>
          <Trash2 />
          {isRunning ? "运行中…" : "删除"}
        </DropdownMenuItem>
      </DropdownMenuContent>
    </DropdownMenu>
  );
}

type SessionRuntimeStatus = "running" | "interrupted" | "idle";

function sessionRuntimeStatus(
  localRunning: boolean,
  session: { running?: boolean; interrupted?: boolean; status?: "running" | "interrupted" | "idle" },
): SessionRuntimeStatus {
  if (localRunning || session.running === true || session.status === "running") return "running";
  if (session.interrupted === true || session.status === "interrupted") return "interrupted";
  return "idle";
}

function SessionStatusBadge({ status }: { status: SessionRuntimeStatus }) {
  const running = status === "running";
  const interrupted = status === "interrupted";
  const label = running ? "运行中" : interrupted ? "已中断" : "空闲";
  const tone = running
    ? "text-emerald-700 dark:text-emerald-300"
    : interrupted
      ? "text-amber-700 dark:text-amber-300"
      : "text-muted-foreground/65";
  const dot = running
    ? "bg-emerald-500 animate-pulse"
    : interrupted
      ? "bg-amber-500"
      : "bg-muted-foreground/35";
  return (
    <span
      className={cn("inline-flex shrink-0 items-center gap-1 whitespace-nowrap text-2xs", tone)}
      data-testid="session-status-badge"
      data-status={status}
      title={`会话状态：${label}`}
    >
      <span className={cn("size-2 shrink-0 rounded-full", dot)} aria-hidden="true" />
      {label}
    </span>
  );
}

export function NavSessions({ pathname, onNavigate }: { pathname: string; onNavigate?: () => void }) {
  const {
    sessions,
    loading,
    sessionsLoading,
    error,
    sessionsErrorDetail,
    refreshSessions,
    updateSessionTitle,
    activeChatSessionId,
    setActiveChatSessionId,
    runningSessionId,
    setRunningSessionId,
    activeProjectId,
    activeProject,
  } = useAppStore();
  const navigate = useAppNavigate();
  const path = normalizePathname(pathname);
  const commanderRoute = path === "/commander";
  const basePath = commanderRoute ? "/commander" : "/chat";
  const onChat = path === "/chat" || commanderRoute;
  const draftActive = onChat && !activeChatSessionId && Boolean(activeProjectId);
  // `/commander` lists only commander sessions; `/chat` lists only regular (non-commander) ones.
  const matchesRouteMode = React.useCallback(
    (sessionCommander: boolean | undefined) => (commanderRoute ? sessionCommander === true : sessionCommander !== true),
    [commanderRoute],
  );
  const visible = React.useMemo(() => {
    const scoped = activeProjectId
      ? sessions.filter(
          (session) =>
            (!session.project_id || session.project_id === activeProjectId) && matchesRouteMode(session.commander),
        )
      : [];
    return scoped.slice(0, MAX_SESSIONS);
  }, [sessions, activeProjectId, matchesRouteMode]);

  const sessionHref = React.useCallback(
    (sessionId: string, projectId?: string | null) => {
      const pid = projectId ?? activeProjectId;
      const query = new URLSearchParams({ session: sessionId });
      if (pid) query.set("project", pid);
      return `${basePath}?${query.toString()}`;
    },
    [activeProjectId, basePath],
  );

  // Draft-style new chat: open /chat in draft mode (no session is created until the first send).
  const handleNewChat = React.useCallback(() => {
    onNavigate?.();
    if (!activeProjectId) {
      navigate("/projects");
      return;
    }
    navigate(`${basePath}?${new URLSearchParams({ project: activeProjectId }).toString()}`);
  }, [activeProjectId, basePath, navigate, onNavigate]);

  const [query, setQuery] = React.useState("");
  const [searchResults, setSearchResults] = React.useState<SessionSearchResult[]>([]);
  const visibleSearchResults = React.useMemo(
    () => searchResults.filter((result) => matchesRouteMode(result.commander)),
    [searchResults, matchesRouteMode],
  );
  const [searchLoading, setSearchLoading] = React.useState(false);
  const [searchError, setSearchError] = React.useState<string | null>(null);
  const searchAbortRef = React.useRef<AbortController | null>(null);
  const searchSeqRef = React.useRef(0);

  const [renameTarget, setRenameTarget] = React.useState<RenameTarget | null>(null);
  const [renameValue, setRenameValue] = React.useState("");
  const [renaming, setRenaming] = React.useState(false);
  const activeProjectIdRef = React.useRef<string | null>(activeProjectId);
  activeProjectIdRef.current = activeProjectId;

  const projectIdForSession = React.useCallback(
    (id: string): string | null => {
      const listed = sessions.find((session) => session.id === id)?.project_id?.trim();
      if (listed) return listed;
      const found = searchResults.find((result) => result.id === id)?.project_id?.trim();
      return found || activeProjectId;
    },
    [sessions, searchResults, activeProjectId],
  );

  const [deleteTarget, setDeleteTarget] = React.useState<{ id: string; title: string } | null>(null);
  const [deleting, setDeleting] = React.useState(false);
  const [deleteError, setDeleteError] = React.useState<string | null>(null);

  const searching = Boolean(activeProjectId) && query.trim().length > 0;

  // Switching projects resets the (project-scoped) search box.
  // biome-ignore lint/correctness/useExhaustiveDependencies: activeProjectId is the trigger for clearing the search query
  React.useEffect(() => {
    setQuery("");
  }, [activeProjectId]);

  // Keep sidebar status (running / interrupted / idle) fresh for background sessions started
  // elsewhere (ULab dispatcher, another tab, subagent supervisor) without requiring a reload.
  React.useEffect(() => {
    if (!activeProjectId) return;
    const timer = window.setInterval(() => {
      if (document.visibilityState === "visible") void refreshSessions();
    }, 8000);
    return () => window.clearInterval(timer);
  }, [activeProjectId, refreshSessions]);

  // Debounced full-text session search scoped to the active project (250 ms, AbortController cancels stale).
  React.useEffect(() => {
    const q = query.trim();
    searchAbortRef.current?.abort();
    if (!q || !activeProjectId) {
      searchSeqRef.current += 1;
      setSearchResults([]);
      setSearchLoading(false);
      setSearchError(null);
      return;
    }

    setSearchLoading(true);
    const timer = window.setTimeout(() => {
      const controller = new AbortController();
      searchAbortRef.current = controller;
      const seq = ++searchSeqRef.current;
      const requestedProjectId = activeProjectId;
      searchSessions(q, 30, controller.signal, requestedProjectId)
        .then((results) => {
          if (controller.signal.aborted || seq !== searchSeqRef.current) return;
          // The project changed while the request was in flight: discard the old scope's rows.
          if (activeProjectIdRef.current !== requestedProjectId) return;
          setSearchResults(results);
          setSearchError(null);
          setSearchLoading(false);
        })
        .catch((err: unknown) => {
          if (controller.signal.aborted || isAbortError(err) || seq !== searchSeqRef.current) return;
          // A 403 for a project the user already left is stale: drop it silently.
          if (isStaleScopeError(err, { projectId: requestedProjectId }, { projectId: activeProjectIdRef.current })) {
            return;
          }
          setSearchResults([]);
          setSearchError(errorMessage(err));
          setSearchLoading(false);
        });
    }, 250);

    return () => {
      window.clearTimeout(timer);
      searchAbortRef.current?.abort();
    };
  }, [query, activeProjectId]);

  const openRename = React.useCallback((target: RenameTarget) => {
    setRenameTarget(target);
    setRenameValue(target.title);
  }, []);

  const handleRenameSubmit = React.useCallback(
    async (event: React.FormEvent<HTMLFormElement>) => {
      event.preventDefault();
      if (!renameTarget || renaming) return;
      const title = renameValue.trim();
      if (!title) return;
      setRenaming(true);
      try {
        const res = await renameSession(renameTarget.id, title, projectIdForSession(renameTarget.id));
        const nextTitle = res.title || title;
        updateSessionTitle(renameTarget.id, nextTitle);
        setSearchResults((prev) => prev.map((r) => (r.id === renameTarget.id ? { ...r, title: nextTitle } : r)));
        toast.success("已重命名会话", { description: nextTitle });
        setRenameTarget(null);
      } catch (err) {
        toast.error("重命名失败", { description: errorMessage(err) });
      } finally {
        setRenaming(false);
      }
    },
    [renameTarget, renameValue, renaming, updateSessionTitle, projectIdForSession],
  );

  const openDeleteConfirm = React.useCallback(
    (target: { id: string; title: string }) => {
      if (runningSessionId === target.id) {
        toast.error("无法删除会话", { description: "会话正在运行中，请先停止生成" });
        return;
      }
      setDeleteError(null);
      setDeleteTarget(target);
    },
    [runningSessionId],
  );

  const confirmDelete = React.useCallback(async () => {
    if (!deleteTarget || deleting) return;
    const target = deleteTarget;
    const sessionId = target.id;
    const draftHref = activeProjectId ? `${basePath}?project=${encodeURIComponent(activeProjectId)}` : basePath;
    if (runningSessionId === sessionId) {
      toast.error("无法删除会话", { description: "会话正在运行中，请先停止生成" });
      setDeleteTarget(null);
      return;
    }
    setDeleting(true);
    setDeleteError(null);
    try {
      await deleteSession(sessionId, projectIdForSession(sessionId));
      toast.success("对话已删除", { description: target.title });
      setSearchResults((prev) => prev.filter((r) => r.id !== sessionId));
      if (activeChatSessionId === sessionId) {
        setActiveChatSessionId(null);
        setRunningSessionId((current) => (current === sessionId ? null : current));
        navigate(draftHref);
      }
      setDeleteTarget(null);
      void refreshSessions();
    } catch (err) {
      if (err instanceof ApiError && err.status === 409) {
        const message = "会话正在运行中，请先停止生成";
        setDeleteError(message);
        toast.error("无法删除会话", { description: message });
      } else if (err instanceof ApiError && err.status === 404) {
        toast.info("会话已不存在");
        setSearchResults((prev) => prev.filter((r) => r.id !== sessionId));
        if (activeChatSessionId === sessionId) {
          setActiveChatSessionId(null);
          navigate(draftHref);
        }
        setDeleteTarget(null);
      } else {
        const message = errorMessage(err);
        setDeleteError(message);
        toast.error("删除失败", { description: message });
      }
      void refreshSessions();
    } finally {
      setDeleting(false);
    }
  }, [
    activeChatSessionId,
    activeProjectId,
    deleteTarget,
    deleting,
    navigate,
    projectIdForSession,
    refreshSessions,
    runningSessionId,
    setActiveChatSessionId,
    setRunningSessionId,
    basePath,
  ]);

  const scopedTotal = activeProjectId
    ? sessions.filter(
        (session) =>
          (!session.project_id || session.project_id === activeProjectId) && matchesRouteMode(session.commander),
      ).length
    : 0;
  const listBusy = loading || (Boolean(activeProjectId) && sessionsLoading && visible.length === 0);

  return (
    <>
      <SidebarGroup className="min-h-0">
        <SidebarGroupLabel>最近会话</SidebarGroupLabel>
        <SidebarGroupAction asChild>
          {activeProjectId ? (
            <button
              type="button"
              onClick={handleNewChat}
              title="在当前项目中新建对话"
              aria-label="新建对话"
              data-testid="nav-sessions-new-chat-action"
            >
              <SquarePen />
            </button>
          ) : (
            <AppLink href="/projects" onClick={onNavigate} title="先创建项目" aria-label="先创建项目">
              <FolderKanban />
            </AppLink>
          )}
        </SidebarGroupAction>
        <SidebarGroupContent>
          <SidebarMenu>
            {activeProjectId ? (
              <SidebarMenuItem>
                <SidebarMenuButton
                  type="button"
                  isActive={draftActive}
                  tooltip={activeProject ? `在「${activeProject.name}」中新建对话` : "新建对话"}
                  onClick={handleNewChat}
                  data-testid="nav-sessions-new-chat"
                >
                  <SquarePen />
                  <span>新建对话</span>
                </SidebarMenuButton>
              </SidebarMenuItem>
            ) : (
              <SidebarMenuItem>
                <SidebarMenuButton asChild isActive={path === "/projects"} tooltip="先创建项目">
                  <AppLink href="/projects" onClick={onNavigate}>
                    <FolderKanban />
                    <span>先创建项目</span>
                  </AppLink>
                </SidebarMenuButton>
              </SidebarMenuItem>
            )}
          </SidebarMenu>

          {activeProjectId ? (
            <div className="px-1 pt-2 group-data-[collapsible=icon]:hidden">
              <div className="relative">
                <Search className="pointer-events-none absolute top-1/2 left-2 size-icon -translate-y-1/2 text-muted-foreground" />
                <Input
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  placeholder="搜索当前项目会话…"
                  aria-label="搜索会话内容"
                  data-testid="session-search-input"
                  className="h-control-sm bg-background/60 pr-8 pl-7 text-xs"
                />
                {query ? (
                  <button
                    type="button"
                    onClick={() => setQuery("")}
                    aria-label="清除搜索"
                    title="清除搜索"
                    data-testid="session-search-clear"
                    className="absolute top-1/2 right-2 flex size-control-xs -translate-y-1/2 items-center justify-center rounded-sm text-muted-foreground transition-colors hover:bg-sidebar-accent hover:text-foreground"
                  >
                    <X className="size-icon" />
                  </button>
                ) : null}
              </div>
            </div>
          ) : null}

          {searching ? (
            <div className="mt-2 pr-1 group-data-[collapsible=icon]:hidden" data-testid="session-search-results">
              {searchLoading && visibleSearchResults.length === 0 ? (
                <p className="flex items-center gap-2 px-2 py-3 text-xs text-sidebar-foreground/60" role="status">
                  <Loader2 className="size-icon animate-spin" />
                  正在搜索…
                </p>
              ) : searchError ? (
                <p className="px-2 py-3 text-xs text-destructive/85" role="status" data-testid="session-search-error">
                  搜索失败：{searchError}
                </p>
              ) : visibleSearchResults.length === 0 ? (
                <p className="px-2 py-3 text-xs text-sidebar-foreground/60" data-testid="session-search-empty">
                  未找到匹配会话
                </p>
              ) : (
                <div className="scrollbar-thin max-h-[min(46vh,380px)] overflow-x-hidden overflow-y-auto py-1">
                  <SidebarMenu className="gap-1">
                    {visibleSearchResults.map((result) => {
                      const active = onChat && activeChatSessionId === result.id;
                      const isRunning = runningSessionId === result.id;
                      const href = sessionHref(result.id, result.project_id ?? activeProjectId);
                      return (
                        <SidebarMenuItem key={result.id} data-session-id={result.id}>
                          <AppLink
                            href={href}
                            onClick={onNavigate}
                            title={result.title}
                            data-testid="session-search-result"
                            data-session-id={result.id}
                            className={cn(
                              "flex w-full min-w-0 flex-col gap-1 rounded-sm px-2 py-2 pr-8 text-left transition-colors hover:bg-sidebar-accent hover:text-sidebar-accent-foreground",
                              active && "bg-sidebar-accent text-sidebar-accent-foreground",
                            )}
                          >
                            <div className="flex w-full min-w-0 items-center gap-2">
                              <span className="min-w-0 flex-1 truncate text-xs font-medium">{result.title}</span>
                              {result.match_count > 1 ? (
                                <span className="shrink-0 rounded-full bg-muted px-1 text-2xs leading-4 text-muted-foreground">
                                  · {result.match_count} 处
                                </span>
                              ) : null}
                            </div>
                            {result.snippet ? (
                              <p className="line-clamp-2 w-full text-2xs leading-snug text-muted-foreground">
                                {result.snippet}
                              </p>
                            ) : null}
                          </AppLink>
                          <SessionActionMenu
                            id={result.id}
                            title={result.title}
                            href={href}
                            isRunning={isRunning}
                            onNavigate={onNavigate}
                            onOpenRename={openRename}
                            onDelete={openDeleteConfirm}
                          />
                        </SidebarMenuItem>
                      );
                    })}
                  </SidebarMenu>
                </div>
              )}
            </div>
          ) : listBusy ? (
            <SidebarMenu className="mt-1 gap-1">
              {[0, 1, 2].map((index) => (
                <SidebarMenuItem key={index}>
                  <SidebarMenuSkeleton showIcon />
                </SidebarMenuItem>
              ))}
            </SidebarMenu>
          ) : !activeProjectId ? (
            <div
              className="mt-1 space-y-2 px-2 py-3 text-xs leading-relaxed text-sidebar-foreground/60 group-data-[collapsible=icon]:hidden"
              data-testid="sessions-no-project"
            >
              <p>请先创建或选择一个项目，会话将归属于当前项目。</p>
              <AppLink
                href="/projects"
                onClick={onNavigate}
                className="inline-flex items-center gap-1 font-medium text-sidebar-foreground underline-offset-4 hover:underline"
              >
                <FolderKanban className="size-icon shrink-0" />
                前往项目管理
              </AppLink>
            </div>
          ) : visible.length === 0 ? (
            <p
              className="px-2 py-3 text-xs leading-relaxed text-sidebar-foreground/60 group-data-[collapsible=icon]:hidden"
              data-testid="sessions-empty"
            >
              {error
                ? sessionsErrorDetail
                  ? `会话列表加载失败：${sessionsErrorDetail}`
                  : "后端未连接，暂无会话"
                : activeProject
                  ? `「${activeProject.name}」暂无会话，点击「新建对话」开始`
                  : "该项目暂无会话，点击「新建对话」开始"}
            </p>
          ) : (
            <>
              <div className="scrollbar-thin mt-2 max-h-[min(42vh,340px)] overflow-x-hidden overflow-y-auto py-1 pr-1 group-data-[collapsible=icon]:max-h-none group-data-[collapsible=icon]:overflow-visible group-data-[collapsible=icon]:py-0 group-data-[collapsible=icon]:pr-0">
                <SidebarMenu className="gap-1">
                  {visible.map((session) => {
                    const active = onChat && activeChatSessionId === session.id;
                    const isRunning = runningSessionId === session.id;
                    const runtimeStatus = sessionRuntimeStatus(isRunning, session);
                    const runningNow = runtimeStatus === "running";
                    const href = sessionHref(session.id, session.project_id ?? activeProjectId);
                    const mode = normalizeEngagementMode(session.engagement_mode);
                    return (
                      <SidebarMenuItem
                        key={session.id}
                        data-testid="session-list-item"
                        data-session-id={session.id}
                        data-runtime-status={runtimeStatus}
                      >
                        <SidebarMenuButton
                          asChild
                          isActive={active}
                          tooltip={session.title}
                          className="h-auto min-h-control-lg items-start py-2 pr-8"
                        >
                          <AppLink href={href} onClick={onNavigate} data-session-id={session.id}>
                            <MessageSquare className="mt-0.5 text-muted-foreground" />
                            <div className="flex min-w-0 flex-1 flex-col gap-1 group-data-[collapsible=icon]:hidden">
                              <span className="min-w-0 truncate text-xs font-medium">{session.title}</span>
                              <div className="flex min-w-0 items-center gap-2 text-2xs font-normal">
                                <SessionStatusBadge status={runtimeStatus} />
                                <Badge
                                  variant="outline"
                                  className={cn(
                                    "shrink-0 px-1 text-2xs font-normal",
                                    mode === "src"
                                      ? engagementModeBadgeClass(mode)
                                      : "border-border/70 bg-transparent text-muted-foreground",
                                  )}
                                  title={`${engagementModeLabel(mode)}：${engagementModeDescription(mode)}`}
                                  data-testid="session-engagement-mode-badge"
                                  data-mode={mode}
                                >
                                  {engagementModeShortLabel(mode)}
                                </Badge>
                                <span className="ml-auto shrink-0 tabular-nums text-muted-foreground">
                                  {formatRelativeTime(session.updated_at)}
                                </span>
                              </div>
                            </div>
                          </AppLink>
                        </SidebarMenuButton>
                        <SessionActionMenu
                          id={session.id}
                          title={session.title}
                          href={href}
                          isRunning={runningNow}
                          onNavigate={onNavigate}
                          onOpenRename={openRename}
                          onDelete={openDeleteConfirm}
                        />
                      </SidebarMenuItem>
                    );
                  })}
                </SidebarMenu>
              </div>
              {scopedTotal > MAX_SESSIONS ? (
                <p className="px-2 pt-2 text-2xs text-sidebar-foreground/50 group-data-[collapsible=icon]:hidden">
                  仅显示最近 {MAX_SESSIONS} 条会话
                </p>
              ) : null}
            </>
          )}
        </SidebarGroupContent>
      </SidebarGroup>

      <Dialog
        open={renameTarget !== null}
        onOpenChange={(open) => {
          if (!open && !renaming) setRenameTarget(null);
        }}
      >
        <DialogContent className="sm:max-w-sm" data-testid="rename-session-dialog">
          <DialogHeader>
            <DialogTitle>重命名会话</DialogTitle>
            <DialogDescription className="sr-only">输入新的会话标题，按 Enter 保存，Esc 取消</DialogDescription>
          </DialogHeader>
          <form onSubmit={(event) => void handleRenameSubmit(event)} className="space-y-4">
            <Input
              value={renameValue}
              onChange={(e) => setRenameValue(e.target.value)}
              autoFocus
              maxLength={200}
              placeholder="会话标题"
              aria-label="会话标题"
              data-testid="rename-session-input"
              onKeyDown={(e) => {
                if (e.key === "Enter" && (e.nativeEvent.isComposing || e.keyCode === 229)) e.preventDefault();
              }}
            />
            <DialogFooter>
              <Button type="button" variant="outline" disabled={renaming} onClick={() => setRenameTarget(null)}>
                取消
              </Button>
              <Button type="submit" disabled={renaming || !renameValue.trim()} data-testid="rename-session-save">
                {renaming ? <Loader2 className="animate-spin" /> : null}
                保存
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      <Dialog
        open={deleteTarget !== null}
        onOpenChange={(open) => {
          if (open || deleting) return;
          setDeleteTarget(null);
          setDeleteError(null);
        }}
      >
        <DialogContent className="sm:max-w-md" data-testid="delete-session-dialog">
          <DialogHeader>
            <DialogTitle>删除会话</DialogTitle>
            <DialogDescription>确定要删除会话「{deleteTarget?.title}」吗？此操作不可恢复。</DialogDescription>
          </DialogHeader>
          <div className="flex items-start gap-2 rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs leading-relaxed text-destructive">
            <AlertTriangle className="size-icon shrink-0 icon-first-line" aria-hidden="true" />
            <span>该会话的对话记录、附件与相关记忆将被一并删除，且无法恢复。</span>
          </div>
          {deleteError ? (
            <p
              role="alert"
              data-testid="delete-session-error"
              className="rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive"
            >
              {deleteError}
            </p>
          ) : null}
          <DialogFooter>
            <Button
              type="button"
              variant="outline"
              disabled={deleting}
              onClick={() => {
                setDeleteTarget(null);
                setDeleteError(null);
              }}
            >
              取消
            </Button>
            <Button
              type="button"
              variant="destructive"
              disabled={deleting || !deleteTarget}
              onClick={() => void confirmDelete()}
              data-testid="delete-session-confirm"
            >
              {deleting ? <Loader2 className="animate-spin" /> : null}
              确认删除
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </>
  );
}
