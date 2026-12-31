"use client";

import { FolderKanban, Loader2, MessageSquare, Plus, SunMoon } from "lucide-react";
import { useTheme } from "next-themes";
import * as React from "react";
import { useAppNavigate } from "@/components/app-link";
import { useAppStore } from "@/components/app-store";
import { ProjectBadge } from "@/components/projects/project-badge";
import {
  CommandDialog,
  CommandEmpty,
  CommandGroup,
  CommandInput,
  CommandItem,
  CommandList,
  CommandSeparator,
  CommandShortcut,
} from "@/components/ui/command";
import { type SessionSearchResult, searchSessions } from "@/lib/api";
import { isStaleScopeError } from "@/lib/api-scope";
import { formatRelativeTime } from "@/lib/format";
import { NAV_ITEMS } from "@/lib/nav";
import { errorMessage, isAbortError } from "@/lib/utils";

const KBD_CLASS =
  "inline-flex h-icon min-w-icon items-center justify-center rounded-xs border bg-muted px-1 font-mono text-[10px] leading-none text-muted-foreground";

export function CommandPalette({ open, onOpenChange }: { open: boolean; onOpenChange: (open: boolean) => void }) {
  const navigate = useAppNavigate();
  const { sessions, projects, activeProjectId, activeProject, setActiveProject } = useAppStore();
  const { resolvedTheme, setTheme } = useTheme();
  const [query, setQuery] = React.useState("");
  const [retryNonce, setRetryNonce] = React.useState(0);
  const [searchResults, setSearchResults] = React.useState<SessionSearchResult[]>([]);
  const [searchLoading, setSearchLoading] = React.useState(false);
  const [searchError, setSearchError] = React.useState<string | null>(null);
  const searchAbortRef = React.useRef<AbortController | null>(null);
  const searchSeqRef = React.useRef(0);
  const activeProjectIdRef = React.useRef<string | null>(activeProjectId);
  activeProjectIdRef.current = activeProjectId;

  const searchQuery = query.trim();

  // Reset the search state when the palette closes.
  React.useEffect(() => {
    if (open) return;
    searchAbortRef.current?.abort();
    searchSeqRef.current += 1;
    setQuery("");
    setRetryNonce(0);
    setSearchResults([]);
    setSearchLoading(false);
    setSearchError(null);
  }, [open]);

  // Full-text session search scoped to the active project (`project_id`), so results stay
  // inside the caller's project. `retryNonce` re-runs the same query after a failure when the
  // user activates the retry row.
  // biome-ignore lint/correctness/useExhaustiveDependencies: retryNonce intentionally re-runs the same query after a failure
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
    const requestedProjectId = activeProjectId;
    const timer = window.setTimeout(() => {
      const controller = new AbortController();
      searchAbortRef.current = controller;
      const seq = ++searchSeqRef.current;
      searchSessions(q, 20, controller.signal, requestedProjectId)
        .then((results) => {
          if (controller.signal.aborted || seq !== searchSeqRef.current) return;
          if (activeProjectIdRef.current !== requestedProjectId) return;
          setSearchResults(results);
          setSearchError(null);
          setSearchLoading(false);
        })
        .catch((err: unknown) => {
          if (controller.signal.aborted || isAbortError(err) || seq !== searchSeqRef.current) return;
          // A 403 for a project the user already left is stale: discard it silently.
          if (isStaleScopeError(err, { projectId: requestedProjectId }, { projectId: activeProjectIdRef.current })) {
            return;
          }
          setSearchResults([]);
          setSearchError(errorMessage(err));
          setSearchLoading(false);
        });
    }, 200);
    return () => {
      window.clearTimeout(timer);
      searchAbortRef.current?.abort();
    };
  }, [query, retryNonce, activeProjectId]);

  const go = React.useCallback(
    (href: string) => {
      onOpenChange(false);
      navigate(href);
    },
    [navigate, onOpenChange],
  );

  const recent = React.useMemo(() => sessions.slice(0, 8), [sessions]);

  const projectInfo = React.useCallback(
    (projectId?: string | null, projectName?: string | null) => {
      if (projectId) {
        const found = projects.find((project) => project.id === projectId);
        if (found) return { name: found.name, color: found.color };
      }
      if (projectName) return { name: projectName, color: null };
      if (projectId) return { name: "未知项目", color: null };
      return null;
    },
    [projects],
  );

  const openSession = React.useCallback(
    (id: string, projectId?: string | null) => {
      // Navigate directly with both params; ChatPage adopts the session's project from
      // `GET /api/sessions/{id}` once the route commits. Switching the active project here first
      // would make ChatPage's project-switch effect reset the current session (and overwrite its
      // history entry) while Next is still fetching the RSC payload for this navigation.
      const params = new URLSearchParams({ session: id });
      if (projectId) params.set("project", projectId);
      go(`/chat?${params.toString()}`);
    },
    [go],
  );

  // Draft-style new chat: open /chat in draft mode (the ChatPage creates the session on first send).
  const startNewChat = React.useCallback(() => {
    if (!activeProjectId) {
      go("/projects");
      return;
    }
    go(`/chat?${new URLSearchParams({ project: activeProjectId }).toString()}`);
  }, [activeProjectId, go]);

  const activeProjectBadge = projectInfo(activeProjectId, activeProject?.name);

  return (
    <CommandDialog
      open={open}
      onOpenChange={onOpenChange}
      title="命令面板"
      description="搜索页面、会话，或执行快捷操作"
      showCloseButton={false}
      className="sm:max-w-lg"
    >
      <CommandInput placeholder="搜索页面、会话或操作…" value={query} onValueChange={setQuery} />
      <CommandList className="max-h-[min(60vh,420px)]">
        <CommandEmpty>没有找到结果</CommandEmpty>
        <CommandGroup heading="快捷操作">
          <CommandItem
            value="新建对话 new chat 创建"
            keywords={["new", "chat", "创建"]}
            onSelect={() => startNewChat()}
            data-testid="command-new-chat"
          >
            <MessageSquare />
            新建对话
            <CommandShortcut>{activeProject ? activeProject.name : "对话"}</CommandShortcut>
          </CommandItem>
          <CommandItem
            value="项目管理 projects 新建项目"
            keywords={["project", "projects", "项目", "新建项目"]}
            onSelect={() => go("/projects")}
          >
            <FolderKanban />
            项目管理 / 新建项目
            <CommandShortcut>项目</CommandShortcut>
          </CommandItem>
          <CommandItem
            value="切换主题 theme dark light"
            keywords={["theme", "dark", "light", "外观"]}
            onSelect={() => {
              setTheme(resolvedTheme === "dark" ? "light" : "dark");
              onOpenChange(false);
            }}
          >
            <SunMoon />
            切换主题（浅色 / 深色）
          </CommandItem>
        </CommandGroup>
        {projects.length > 1 ? (
          <>
            <CommandSeparator />
            <CommandGroup heading="切换项目">
              {projects.map((project) => (
                <CommandItem
                  key={project.id}
                  value={`切换项目 ${project.name} ${project.id}`}
                  keywords={["switch", "project", "项目", project.name]}
                  onSelect={() => {
                    setActiveProject(project.id, { syncUrl: false });
                    go(`/chat?${new URLSearchParams({ project: project.id }).toString()}`);
                  }}
                  data-testid="command-project-result"
                  data-project-id={project.id}
                >
                  <FolderKanban />
                  <span className="min-w-0 flex-1 truncate">{project.name}</span>
                  {project.id === activeProjectId ? (
                    <span className="shrink-0 text-xs text-muted-foreground">当前</span>
                  ) : null}
                </CommandItem>
              ))}
            </CommandGroup>
          </>
        ) : null}
        <CommandSeparator />
        <CommandGroup heading="页面">
          {NAV_ITEMS.map((item) => (
            <CommandItem
              key={item.href}
              value={`${item.title} ${item.href}`}
              keywords={[item.description, item.href]}
              onSelect={() => go(item.href)}
            >
              <item.icon />
              <span>{item.title}</span>
              <span className="ml-auto truncate text-xs text-muted-foreground">{item.description}</span>
            </CommandItem>
          ))}
        </CommandGroup>
        {searchQuery ? (
          <>
            <CommandSeparator />
            <CommandGroup heading={activeProjectId ? "会话搜索（当前项目）" : "会话搜索"}>
              {searchLoading && searchResults.length === 0 ? (
                <CommandItem value={`${searchQuery} searching`} disabled>
                  <Loader2 className="animate-spin" />
                  正在搜索会话…
                </CommandItem>
              ) : searchError ? (
                <CommandItem
                  value={`${searchQuery} retry 重试`}
                  keywords={["retry", "重试", searchQuery]}
                  onSelect={() => setRetryNonce((n) => n + 1)}
                  data-testid="command-search-retry"
                >
                  <MessageSquare />
                  <span className="min-w-0 flex-1 truncate">搜索失败：{searchError}</span>
                  <span className="shrink-0 text-xs text-sky-600 dark:text-sky-400">重试</span>
                </CommandItem>
              ) : (
                searchResults.map((result) => {
                  const badgeProject = projectInfo(result.project_id, result.project_name);
                  return (
                    <CommandItem
                      key={result.id}
                      value={`${searchQuery} ${result.title} ${result.snippet} ${result.id}`}
                      keywords={["session", "会话", "对话", result.id]}
                      onSelect={() => openSession(result.id, result.project_id)}
                      data-testid="command-session-result"
                      data-project-id={result.project_id ?? undefined}
                    >
                      <MessageSquare />
                      <span className="min-w-0 flex-1 truncate">{result.title}</span>
                      {badgeProject ? <ProjectBadge project={badgeProject} className="max-w-32 shrink-0" /> : null}
                      <span className="shrink-0 text-xs text-muted-foreground">
                        {formatRelativeTime(result.updated_at)}
                      </span>
                    </CommandItem>
                  );
                })
              )}
            </CommandGroup>
          </>
        ) : recent.length > 0 ? (
          <>
            <CommandSeparator />
            <CommandGroup heading="最近会话">
              {recent.map((session) => {
                const badgeProject = projectInfo(session.project_id, session.project_name) ?? activeProjectBadge;
                const projectId = session.project_id ?? activeProjectId;
                return (
                  <CommandItem
                    key={session.id}
                    value={`${session.title} ${session.id}`}
                    keywords={["session", "会话", "对话"]}
                    onSelect={() => openSession(session.id, projectId)}
                  >
                    <MessageSquare />
                    <span className="min-w-0 flex-1 truncate">{session.title}</span>
                    {badgeProject ? <ProjectBadge project={badgeProject} className="max-w-32 shrink-0" /> : null}
                    <span className="shrink-0 text-xs text-muted-foreground">
                      {formatRelativeTime(session.updated_at)}
                    </span>
                  </CommandItem>
                );
              })}
            </CommandGroup>
          </>
        ) : null}
        {activeProjectId ? null : (
          <CommandGroup heading="提示">
            <CommandItem value="先创建项目" keywords={["project", "项目"]} onSelect={() => go("/projects")}>
              <Plus />
              还没有项目，前往创建项目后开始对话
            </CommandItem>
          </CommandGroup>
        )}
      </CommandList>
      <div
        className="flex shrink-0 flex-wrap items-center gap-x-3 gap-y-1 border-t px-3 py-2 text-[11px] text-muted-foreground"
        data-testid="command-palette-hints"
      >
        <span className="inline-flex items-center gap-1">
          <kbd className={KBD_CLASS}>↑</kbd>
          <kbd className={KBD_CLASS}>↓</kbd>
          选择
        </span>
        <span className="inline-flex items-center gap-1">
          <kbd className={KBD_CLASS}>↵</kbd>
          打开
        </span>
        <span className="inline-flex items-center gap-1">
          <kbd className={KBD_CLASS}>esc</kbd>
          关闭
        </span>
        <span className="ml-auto hidden truncate tabular-nums sm:inline">
          {searchQuery
            ? searchLoading
              ? "搜索中…"
              : searchError
                ? "搜索失败"
                : `${searchResults.length} 条会话结果`
            : `${recent.length} 个最近会话`}
        </span>
      </div>
    </CommandDialog>
  );
}
