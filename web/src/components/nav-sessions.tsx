"use client";

import { Ellipsis, Loader2, MessageSquare, Pencil, Search, SquarePen, Trash2, X } from "lucide-react";
import * as React from "react";
import { toast } from "sonner";
import { AppLink, useAppNavigate } from "@/components/app-link";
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

export function NavSessions({ pathname, onNavigate }: { pathname: string; onNavigate?: () => void }) {
  const {
    sessions,
    loading,
    error,
    refreshSessions,
    updateSessionTitle,
    activeChatSessionId,
    setActiveChatSessionId,
    runningSessionId,
    setRunningSessionId,
  } = useAppStore();
  const navigate = useAppNavigate();
  const path = normalizePathname(pathname);
  const onChat = path === "/chat";
  const draftActive = onChat && !activeChatSessionId;
  const visible = React.useMemo(() => sessions.slice(0, MAX_SESSIONS), [sessions]);

  const [query, setQuery] = React.useState("");
  const [searchResults, setSearchResults] = React.useState<SessionSearchResult[]>([]);
  const [searchLoading, setSearchLoading] = React.useState(false);
  const [searchError, setSearchError] = React.useState<string | null>(null);
  const searchAbortRef = React.useRef<AbortController | null>(null);
  const searchSeqRef = React.useRef(0);

  const [renameTarget, setRenameTarget] = React.useState<RenameTarget | null>(null);
  const [renameValue, setRenameValue] = React.useState("");
  const [renaming, setRenaming] = React.useState(false);

  const searching = query.trim().length > 0;

  // Debounced full-text session search (250 ms, AbortController cancels stale requests).
  React.useEffect(() => {
    const q = query.trim();
    searchAbortRef.current?.abort();
    if (!q) {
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
      searchSessions(q, 30, controller.signal)
        .then((results) => {
          if (controller.signal.aborted || seq !== searchSeqRef.current) return;
          setSearchResults(results);
          setSearchError(null);
          setSearchLoading(false);
        })
        .catch((err: unknown) => {
          if (controller.signal.aborted || isAbortError(err) || seq !== searchSeqRef.current) return;
          setSearchResults([]);
          setSearchError(errorMessage(err));
          setSearchLoading(false);
        });
    }, 250);

    return () => {
      window.clearTimeout(timer);
      searchAbortRef.current?.abort();
    };
  }, [query]);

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
        const res = await renameSession(renameTarget.id, title);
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
    [renameTarget, renameValue, renaming, updateSessionTitle],
  );

  const handleDelete = React.useCallback(
    async (target: { id: string; title: string }) => {
      const sessionId = target.id;
      if (runningSessionId === sessionId) {
        toast.error("无法删除会话", { description: "会话正在运行中，请先停止生成" });
        return;
      }
      try {
        await deleteSession(sessionId);
        toast.success("对话已删除", { description: target.title });
        setSearchResults((prev) => prev.filter((r) => r.id !== sessionId));
        if (activeChatSessionId === sessionId) {
          setActiveChatSessionId(null);
          setRunningSessionId((current) => (current === sessionId ? null : current));
          navigate("/chat");
        }
        void refreshSessions();
      } catch (err) {
        if (err instanceof ApiError && err.status === 409) {
          toast.error("无法删除会话", { description: "会话正在运行中，请先停止生成" });
        } else if (err instanceof ApiError && err.status === 404) {
          toast.info("会话已不存在");
          setSearchResults((prev) => prev.filter((r) => r.id !== sessionId));
          if (activeChatSessionId === sessionId) {
            setActiveChatSessionId(null);
            navigate("/chat");
          }
        } else {
          toast.error("删除失败", { description: errorMessage(err) });
        }
        void refreshSessions();
      }
    },
    [activeChatSessionId, navigate, refreshSessions, runningSessionId, setActiveChatSessionId, setRunningSessionId],
  );

  return (
    <>
      <SidebarGroup className="min-h-0">
        <SidebarGroupLabel>最近会话</SidebarGroupLabel>
        <SidebarGroupAction asChild>
          <AppLink href="/chat" onClick={onNavigate} title="新建对话" aria-label="新建对话">
            <SquarePen />
          </AppLink>
        </SidebarGroupAction>
        <SidebarGroupContent>
          <SidebarMenu>
            <SidebarMenuItem>
              <SidebarMenuButton asChild isActive={draftActive} tooltip="新建对话">
                <AppLink href="/chat" onClick={onNavigate}>
                  <SquarePen />
                  <span>新建对话</span>
                </AppLink>
              </SidebarMenuButton>
            </SidebarMenuItem>
          </SidebarMenu>

          <div className="px-1 pt-2 group-data-[collapsible=icon]:hidden">
            <div className="relative">
              <Search className="pointer-events-none absolute top-1/2 left-2 size-3.5 -translate-y-1/2 text-muted-foreground" />
              <Input
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="搜索会话内容…"
                aria-label="搜索会话内容"
                data-testid="session-search-input"
                className="h-8 bg-background/60 pr-7 pl-7 text-xs"
              />
              {query ? (
                <button
                  type="button"
                  onClick={() => setQuery("")}
                  aria-label="清除搜索"
                  title="清除搜索"
                  data-testid="session-search-clear"
                  className="absolute top-1/2 right-1.5 flex size-5 -translate-y-1/2 items-center justify-center rounded text-muted-foreground transition-colors hover:bg-sidebar-accent hover:text-foreground"
                >
                  <X className="size-3.5" />
                </button>
              ) : null}
            </div>
          </div>

          {searching ? (
            <div className="mt-1.5 pr-1 group-data-[collapsible=icon]:hidden" data-testid="session-search-results">
              {searchLoading && searchResults.length === 0 ? (
                <p className="flex items-center gap-1.5 px-2 py-3 text-xs text-sidebar-foreground/60" role="status">
                  <Loader2 className="size-3 animate-spin" />
                  正在搜索…
                </p>
              ) : searchError ? (
                <p className="px-2 py-3 text-xs text-destructive/85" role="status" data-testid="session-search-error">
                  搜索失败：{searchError}
                </p>
              ) : searchResults.length === 0 ? (
                <p className="px-2 py-3 text-xs text-sidebar-foreground/60" data-testid="session-search-empty">
                  未找到匹配会话
                </p>
              ) : (
                <div className="scrollbar-thin max-h-[min(46vh,380px)] overflow-x-hidden overflow-y-auto py-0.5">
                  <SidebarMenu className="gap-0.5">
                    {searchResults.map((result) => {
                      const active = onChat && activeChatSessionId === result.id;
                      const isRunning = runningSessionId === result.id;
                      const href = `/chat?session=${encodeURIComponent(result.id)}`;
                      return (
                        <SidebarMenuItem key={result.id} data-session-id={result.id}>
                          <AppLink
                            href={href}
                            onClick={onNavigate}
                            title={result.title}
                            data-testid="session-search-result"
                            data-session-id={result.id}
                            className={cn(
                              "flex w-full min-w-0 flex-col gap-0.5 rounded-md px-2 py-1.5 pr-8 text-left transition-colors hover:bg-sidebar-accent hover:text-sidebar-accent-foreground",
                              active && "bg-sidebar-accent text-sidebar-accent-foreground",
                            )}
                          >
                            <div className="flex w-full min-w-0 items-center gap-1.5">
                              <span className="min-w-0 flex-1 truncate text-xs font-medium">{result.title}</span>
                              {result.match_count > 1 ? (
                                <span className="shrink-0 rounded bg-muted px-1 text-[10px] leading-4 text-muted-foreground">
                                  · {result.match_count} 处
                                </span>
                              ) : null}
                            </div>
                            {result.snippet ? (
                              <p className="line-clamp-2 w-full text-[11px] leading-snug text-muted-foreground">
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
                            onDelete={(target) => void handleDelete(target)}
                          />
                        </SidebarMenuItem>
                      );
                    })}
                  </SidebarMenu>
                </div>
              )}
            </div>
          ) : loading ? (
            <SidebarMenu className="mt-1 gap-1">
              {[0, 1, 2].map((index) => (
                <SidebarMenuItem key={index}>
                  <SidebarMenuSkeleton showIcon />
                </SidebarMenuItem>
              ))}
            </SidebarMenu>
          ) : visible.length === 0 ? (
            <p className="px-2 py-3 text-xs leading-relaxed text-sidebar-foreground/60 group-data-[collapsible=icon]:hidden">
              {error ? "后端未连接，暂无会话" : "暂无会话，开始一段新对话吧"}
            </p>
          ) : (
            <>
              <div className="scrollbar-thin mt-1.5 max-h-[min(42vh,340px)] overflow-x-hidden overflow-y-auto py-0.5 pr-1 group-data-[collapsible=icon]:max-h-none group-data-[collapsible=icon]:overflow-visible group-data-[collapsible=icon]:py-0 group-data-[collapsible=icon]:pr-0">
                <SidebarMenu className="gap-0.5">
                  {visible.map((session) => {
                    const active = onChat && activeChatSessionId === session.id;
                    const isRunning = runningSessionId === session.id;
                    const href = `/chat?session=${encodeURIComponent(session.id)}`;
                    return (
                      <SidebarMenuItem key={session.id} data-testid="session-list-item" data-session-id={session.id}>
                        <SidebarMenuButton asChild isActive={active} tooltip={session.title} className="pr-8">
                          <AppLink href={href} onClick={onNavigate} data-session-id={session.id}>
                            <MessageSquare className="text-muted-foreground" />
                            <span className="min-w-0 flex-1 truncate">{session.title}</span>
                            <span className="shrink-0 text-[10px] font-normal tabular-nums text-muted-foreground group-data-[collapsible=icon]:hidden">
                              {formatRelativeTime(session.updated_at)}
                            </span>
                          </AppLink>
                        </SidebarMenuButton>
                        <SessionActionMenu
                          id={session.id}
                          title={session.title}
                          href={href}
                          isRunning={isRunning}
                          onNavigate={onNavigate}
                          onOpenRename={openRename}
                          onDelete={(target) => void handleDelete(target)}
                        />
                      </SidebarMenuItem>
                    );
                  })}
                </SidebarMenu>
              </div>
              {sessions.length > MAX_SESSIONS ? (
                <p className="px-2 pt-2 text-[11px] text-sidebar-foreground/50 group-data-[collapsible=icon]:hidden">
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
              maxLength={120}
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
    </>
  );
}
