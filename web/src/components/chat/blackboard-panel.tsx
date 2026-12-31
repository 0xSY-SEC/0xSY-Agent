"use client";

import { ClipboardList, Loader2, RefreshCw, Search, X } from "lucide-react";
import * as React from "react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { isStaleScopeError } from "@/lib/api-scope";
import {
  BLACKBOARD_KIND_LABELS,
  BLACKBOARD_KINDS,
  type BlackboardEntry,
  type BlackboardKind,
  type BlackboardSnapshot,
  EMPTY_BLACKBOARD,
  fetchSessionBlackboard,
} from "@/lib/blackboard";
import { formatRelativeTime } from "@/lib/format";
import { cn, errorMessage, isAbortError } from "@/lib/utils";
import { Markdown } from "./markdown";

const POLL_INTERVAL_MS = 2500;

const KIND_BADGE_CLASS: Record<BlackboardKind, string> = {
  note: "border-slate-500/30 bg-slate-500/10 text-slate-700 dark:text-slate-300",
  finding: "border-sky-500/30 bg-sky-500/10 text-sky-700 dark:text-sky-300",
  host: "border-blue-500/30 bg-blue-500/10 text-blue-700 dark:text-blue-300",
  credential: "border-orange-500/30 bg-orange-500/10 text-orange-700 dark:text-orange-300",
  vuln: "border-red-500/30 bg-red-500/10 text-red-700 dark:text-red-300",
  flag: "border-amber-500/30 bg-amber-500/10 text-amber-700 dark:text-amber-300",
  task: "border-violet-500/30 bg-violet-500/10 text-violet-700 dark:text-violet-300",
  other: "border-border bg-muted text-muted-foreground",
};

function matchesQuery(entry: BlackboardEntry, query: string): boolean {
  const q = query.trim().toLowerCase();
  if (!q) return true;
  return (
    entry.key.toLowerCase().includes(q) ||
    entry.title.toLowerCase().includes(q) ||
    entry.content.toLowerCase().includes(q) ||
    BLACKBOARD_KIND_LABELS[entry.kind].toLowerCase().includes(q) ||
    entry.kind.includes(q) ||
    entry.author.toLowerCase().includes(q) ||
    entry.tags.some((tag) => tag.toLowerCase().includes(q))
  );
}

/**
 * Read-only viewer for the session's shared blackboard. Agents (main + every subagent) post
 * findings to the same board; the panel polls GET /api/sessions/{id}/blackboard while visible.
 */
export function BlackboardPanel({
  sessionId,
  projectId = null,
}: {
  sessionId: string | null;
  /** Owning project of the session (optional backend ownership check). */
  projectId?: string | null;
}) {
  const [board, setBoard] = React.useState<BlackboardSnapshot>(EMPTY_BLACKBOARD);
  const [loading, setLoading] = React.useState(false);
  const [refreshing, setRefreshing] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);
  const [query, setQuery] = React.useState("");
  const [kindFilter, setKindFilter] = React.useState<BlackboardKind | "all">("all");
  const [selectedKey, setSelectedKey] = React.useState<string | null>(null);
  const reqSeqRef = React.useRef(0);
  const abortRef = React.useRef<AbortController | null>(null);
  const projectIdRef = React.useRef<string | null>(projectId);
  projectIdRef.current = projectId;

  const load = React.useCallback(async (session: string, requestedProjectId: string | null, manual = false) => {
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;
    const seq = ++reqSeqRef.current;
    if (manual) setRefreshing(true);
    try {
      const next = await fetchSessionBlackboard(session, controller.signal, requestedProjectId);
      if (controller.signal.aborted || seq !== reqSeqRef.current) return;
      setBoard(next);
      setError(null);
    } catch (err) {
      if (controller.signal.aborted || isAbortError(err) || seq !== reqSeqRef.current) return;
      // 403 after a project/session scope switch belongs to the superseded request: drop silently.
      if (
        isStaleScopeError(
          err,
          { projectId: requestedProjectId, sessionId: session },
          { projectId: projectIdRef.current, sessionId: session },
        )
      ) {
        return;
      }
      setError(errorMessage(err));
    } finally {
      if (seq === reqSeqRef.current) {
        setLoading(false);
        if (manual) setRefreshing(false);
      }
    }
  }, []);

  React.useEffect(() => {
    abortRef.current?.abort();
    reqSeqRef.current += 1;
    setBoard(EMPTY_BLACKBOARD);
    setSelectedKey(null);
    setError(null);
    setQuery("");
    setKindFilter("all");
    setRefreshing(false);
    if (!sessionId) {
      setLoading(false);
      return;
    }
    setLoading(true);
    void load(sessionId, projectId);
    const timer = window.setInterval(() => {
      void load(sessionId, projectId);
    }, POLL_INTERVAL_MS);
    return () => {
      window.clearInterval(timer);
      abortRef.current?.abort();
    };
  }, [sessionId, projectId, load]);

  const entries = board.entries;

  const filtered = React.useMemo(
    () => entries.filter((entry) => (kindFilter === "all" || entry.kind === kindFilter) && matchesQuery(entry, query)),
    [entries, kindFilter, query],
  );

  const selected = React.useMemo(
    () => filtered.find((entry) => entry.key === selectedKey) ?? filtered[0] ?? null,
    [filtered, selectedKey],
  );

  const presentKinds = React.useMemo(() => {
    const set = new Set<BlackboardKind>();
    for (const entry of entries) set.add(entry.kind);
    return BLACKBOARD_KINDS.filter((kind) => set.has(kind));
  }, [entries]);

  return (
    <div className="flex min-h-0 flex-1 flex-col bg-background text-foreground" data-testid="blackboard-panel">
      <div className="shrink-0 space-y-2 border-b px-4 py-2" data-testid="blackboard-toolbar">
        <div className="flex items-center gap-2">
          <ClipboardList className="size-icon text-sky-500" aria-hidden="true" />
          <span className="text-xs font-semibold">共享黑板</span>
          <span
            className="rounded-xs bg-muted px-2 py-1 font-mono text-[10px] text-muted-foreground"
            data-testid="blackboard-version"
            title="黑板版本（每次写入 +1）"
          >
            v{board.version}
          </span>
          <span className="text-[11px] text-muted-foreground" data-testid="blackboard-count">
            {entries.length} 条
          </span>
          <Button
            type="button"
            variant="ghost"
            size="icon-xs"
            className="ml-auto text-muted-foreground"
            data-testid="blackboard-refresh-btn"
            title="立即刷新黑板"
            aria-label="刷新黑板"
            disabled={!sessionId || refreshing}
            onClick={() => {
              if (sessionId) void load(sessionId, projectId, true);
            }}
          >
            <RefreshCw className={cn("size-icon", refreshing && "animate-spin")} />
          </Button>
        </div>
        <div className="flex items-center gap-2">
          <div className="relative min-w-0 flex-1">
            <Search className="pointer-events-none absolute top-1/2 left-2 size-icon -translate-y-1/2 text-muted-foreground" />
            <Input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="筛选 key / 标题 / 内容 / 标签…"
              aria-label="筛选黑板条目"
              data-testid="blackboard-search-input"
              className="h-control-sm rounded-sm pr-8 pl-8 text-[11px]"
            />
            {query ? (
              <button
                type="button"
                aria-label="清空搜索"
                className="absolute top-1/2 right-1 flex size-control-xs -translate-y-1/2 items-center justify-center rounded-sm text-muted-foreground hover:text-foreground"
                onClick={() => setQuery("")}
              >
                <X className="size-icon" />
              </button>
            ) : null}
          </div>
          <select
            value={kindFilter}
            onChange={(e) => setKindFilter(e.target.value as BlackboardKind | "all")}
            aria-label="筛选黑板类型"
            data-testid="blackboard-kind-filter"
            className="h-control-sm max-w-24 rounded-sm border bg-background px-2 text-[11px] text-foreground outline-none focus-visible:border-ring"
          >
            <option value="all">全部类型</option>
            {presentKinds.map((kind) => (
              <option key={kind} value={kind}>
                {BLACKBOARD_KIND_LABELS[kind]}
              </option>
            ))}
          </select>
        </div>
      </div>

      <div className="relative flex min-h-0 flex-1 flex-col overflow-hidden">
        {!sessionId ? (
          <div
            className="flex flex-1 items-center justify-center px-4 text-center text-xs text-muted-foreground"
            data-testid="blackboard-no-session"
          >
            请先打开一个会话
          </div>
        ) : loading && entries.length === 0 && !error ? (
          <div
            className="flex flex-1 items-center justify-center gap-2 text-xs text-muted-foreground"
            data-testid="blackboard-loading"
          >
            <Loader2 className="size-icon animate-spin" />
            正在加载共享黑板…
          </div>
        ) : error && entries.length === 0 ? (
          <div
            className="flex flex-1 flex-col items-center justify-center gap-2 px-4 text-center"
            data-testid="blackboard-error"
          >
            <p className="text-xs font-medium text-destructive">黑板加载失败</p>
            <p className="text-[11px] break-all text-muted-foreground">{error}</p>
            <Button
              type="button"
              size="xs"
              variant="outline"
              data-testid="blackboard-retry-btn"
              onClick={() => sessionId && void load(sessionId, projectId, true)}
            >
              <RefreshCw className="size-icon" />
              重试
            </Button>
          </div>
        ) : entries.length === 0 ? (
          <div
            className="flex flex-1 flex-col items-center justify-center gap-2 px-6 text-center"
            data-testid="blackboard-empty"
          >
            <ClipboardList className="size-icon-lg text-muted-foreground/60" aria-hidden="true" />
            <p className="text-sm font-medium">黑板还是空的</p>
            <p className="text-xs leading-relaxed text-muted-foreground">
              主 Agent 与子 Agent
              会把发现的主机、凭据、漏洞、Flag、文件路径和阶段结论写入这里，互相共享成果、避免重复劳动。
            </p>
          </div>
        ) : (
          <>
            <div
              className="scrollbar-thin max-h-[42%] shrink-0 overflow-y-auto border-b p-2"
              data-testid="blackboard-entry-list"
            >
              {filtered.length === 0 ? (
                <p
                  className="px-2 py-4 text-center text-[11px] text-muted-foreground"
                  data-testid="blackboard-no-match"
                >
                  没有匹配的黑板条目
                </p>
              ) : (
                <ul className="space-y-1">
                  {filtered.map((entry) => {
                    const active = selected?.key === entry.key;
                    return (
                      <li key={entry.key}>
                        <button
                          type="button"
                          data-testid="blackboard-entry"
                          data-key={entry.key}
                          data-kind={entry.kind}
                          aria-pressed={active}
                          onClick={() => setSelectedKey(entry.key)}
                          className={cn(
                            "flex w-full flex-col gap-1 rounded-sm border px-2 py-2 text-left transition-colors",
                            active ? "border-primary/40 bg-primary/5" : "border-transparent hover:bg-muted/60",
                          )}
                        >
                          <div className="flex min-w-0 items-center gap-2">
                            <span
                              className={cn(
                                "shrink-0 rounded-full border px-2 text-[10px] leading-4",
                                KIND_BADGE_CLASS[entry.kind],
                              )}
                            >
                              {BLACKBOARD_KIND_LABELS[entry.kind]}
                            </span>
                            <span className="min-w-0 flex-1 truncate text-xs font-medium">{entry.title}</span>
                            <span className="shrink-0 text-[10px] text-muted-foreground">
                              {entry.updated_at_ms > 0
                                ? formatRelativeTime(Math.floor(entry.updated_at_ms / 1000))
                                : ""}
                            </span>
                          </div>
                          <div className="flex min-w-0 items-center justify-between gap-2 text-[10px] text-muted-foreground">
                            <span className="truncate font-mono">{entry.key}</span>
                            <span className="shrink-0">· {entry.author}</span>
                          </div>
                        </button>
                      </li>
                    );
                  })}
                </ul>
              )}
            </div>
            {selected ? (
              <div
                className="scrollbar-thin min-h-0 flex-1 overflow-y-auto px-4 py-3"
                data-testid="blackboard-entry-detail"
              >
                <div className="flex flex-wrap items-center gap-2">
                  <span
                    className={cn(
                      "rounded-full border px-2 py-1 text-[10px] font-medium",
                      KIND_BADGE_CLASS[selected.kind],
                    )}
                  >
                    {BLACKBOARD_KIND_LABELS[selected.kind]}
                  </span>
                  <h3 className="min-w-0 flex-1 break-words text-sm font-semibold">{selected.title}</h3>
                </div>
                <div className="mt-1 flex flex-wrap items-center gap-x-2 gap-y-1 text-[11px] text-muted-foreground">
                  <span className="font-mono">{selected.key}</span>
                  <span>· 作者 {selected.author}</span>
                  {selected.updated_by && selected.updated_by !== selected.author ? (
                    <span>· 更新 {selected.updated_by}</span>
                  ) : null}
                  {selected.updated_at_ms > 0 ? (
                    <span>· {formatRelativeTime(Math.floor(selected.updated_at_ms / 1000))}</span>
                  ) : null}
                </div>
                {selected.tags.length > 0 ? (
                  <div className="mt-2 flex flex-wrap gap-1">
                    {selected.tags.map((tag) => (
                      <span key={tag} className="rounded-full bg-muted px-2 py-1 text-[10px] text-muted-foreground">
                        #{tag}
                      </span>
                    ))}
                  </div>
                ) : null}
                <div className="mt-2 border-t pt-2" data-testid="blackboard-entry-content">
                  {selected.content.trim() ? (
                    <Markdown text={selected.content} />
                  ) : (
                    <p className="text-xs text-muted-foreground">（无内容）</p>
                  )}
                </div>
              </div>
            ) : null}
          </>
        )}
      </div>

      <div
        className="flex shrink-0 flex-wrap items-center justify-between gap-2 border-t bg-muted/20 px-4 py-1 text-[10px] text-muted-foreground"
        data-testid="blackboard-footer"
      >
        <span>
          v{board.version} · {entries.length} 条{filtered.length !== entries.length ? ` · 显示 ${filtered.length}` : ""}
          {error ? ` · 刷新失败：${error}` : ""}
        </span>
        <span>主 Agent 与子 Agent 实时共享 · 每 {POLL_INTERVAL_MS / 1000}s 自动刷新</span>
      </div>
    </div>
  );
}
