"use client";

import {
  ArrowLeft,
  ChevronDown,
  ChevronRight,
  CircleAlert,
  Download,
  Loader2,
  Radio,
  RefreshCw,
  Search,
  Trash2,
  X,
} from "lucide-react";
import * as React from "react";
import { toast } from "sonner";
import { AppLink } from "@/components/app-link";
import { useAppStore } from "@/components/app-store";
import { PageContainer, PageHeader } from "@/components/page-chrome";
import { PROJECT_FILTER_ALL, ProjectFilter, resolveProjectFilterId } from "@/components/projects/project-filter";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Empty, EmptyContent, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from "@/components/ui/empty";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Skeleton } from "@/components/ui/skeleton";
import { triggerBlobDownload } from "@/lib/assets";
import { formatDateTime } from "@/lib/format";
import {
  clearLogs,
  compactLogDetail,
  exportLogs,
  LOG_CATEGORY_OPTIONS,
  LOG_LEVEL_OPTIONS,
  LOG_RANGE_OPTIONS,
  type LogItem,
  type LogLevel,
  type LogListParams,
  type LogRange,
  listLogs,
  logCategoryLabel,
  logEventDetailEntries,
  logEventLabel,
  logLevelLabel,
  normalizeLogCategory,
  normalizeLogLevel,
  openLogStream,
  resolveLogTimeWindow,
} from "@/lib/logs";
import { cn, errorMessage, isAbortError } from "@/lib/utils";

const LOG_PAGE_SIZE = 50;
const SEARCH_DEBOUNCE_MS = 300;
const LONG_VALUE_CHARS = 240;
const LONG_VALUE_LINES = 6;
const MAX_BUFFERED_LOGS = 200;

const LEVEL_BADGE_CLASSES: Record<LogLevel, string> = {
  debug: "border-border/60 bg-muted/40 text-muted-foreground",
  info: "border-sky-500/30 bg-sky-500/10 text-sky-700 dark:text-sky-300",
  warn: "border-amber-500/30 bg-amber-500/10 text-amber-800 dark:text-amber-200",
  error: "border-destructive/30 bg-destructive/10 text-destructive",
};

function shortId(id: string): string {
  return id.length > 10 ? `${id.slice(0, 10)}…` : id;
}

function logMatchesFilters(
  log: LogItem,
  filters: {
    taskId: string | null;
    projectId: string | null;
    sessionId: string | null;
    category: string;
    level: string;
    keyword: string;
    since: number | null;
    until: number | null;
  },
): boolean {
  if (filters.taskId && log.task_id !== filters.taskId) return false;
  if (filters.projectId && log.project_id !== filters.projectId) return false;
  if (filters.sessionId && log.session_id !== filters.sessionId) return false;
  if (filters.category !== "all" && normalizeLogCategory(log.category) !== normalizeLogCategory(filters.category)) {
    return false;
  }
  if (filters.level !== "all" && normalizeLogLevel(log.level) !== normalizeLogLevel(filters.level)) return false;
  if (filters.keyword) {
    const needle = filters.keyword.toLowerCase();
    const haystack = `${log.event}\n${log.message}\n${compactLogDetail(log.detail)}`.toLowerCase();
    if (!haystack.includes(needle)) return false;
  }
  if (filters.since !== null && (log.time === null || log.time < filters.since)) return false;
  if (filters.until !== null && (log.time === null || log.time > filters.until)) return false;
  return true;
}

function LogDetailValue({ text, testId }: { text: string; testId?: string }) {
  const [expanded, setExpanded] = React.useState(false);
  const lineCount = text.split("\n").length;
  const isLong = text.length > LONG_VALUE_CHARS || lineCount > LONG_VALUE_LINES;
  const preview = isLong && !expanded ? `${text.slice(0, LONG_VALUE_CHARS)}…` : text;
  return (
    <div className="min-w-0 space-y-1">
      <div
        className="scrollbar-thin max-h-96 overflow-auto rounded-sm bg-background/50 px-2 py-1 font-mono text-[11px] leading-relaxed break-words whitespace-pre-wrap text-foreground"
        data-testid={testId}
        data-expanded={isLong ? (expanded ? "true" : "false") : undefined}
      >
        {preview}
      </div>
      {isLong ? (
        <button
          type="button"
          onClick={() => setExpanded((value) => !value)}
          aria-expanded={expanded}
          data-testid={testId ? `${testId}-toggle` : undefined}
          className="inline-flex items-center gap-1 text-[11px] font-medium text-primary hover:underline"
        >
          {expanded ? (
            <>
              <ChevronDown className="size-icon" aria-hidden="true" />
              收起
            </>
          ) : (
            <>
              <ChevronRight className="size-icon" aria-hidden="true" />
              展开全部（{text.length.toLocaleString()} 字符）
            </>
          )}
        </button>
      ) : null}
    </div>
  );
}

function LogRow({ log, expanded, onToggle }: { log: LogItem; expanded: boolean; onToggle: () => void }) {
  const entries = expanded ? logEventDetailEntries(log.event, log.detail) : [];
  const keyCounts = new Map<string, number>();
  const keyedEntries = entries.map((entry, index) => {
    const occurrence = keyCounts.get(entry.key) ?? 0;
    keyCounts.set(entry.key, occurrence + 1);
    return { entry, index, reactKey: occurrence === 0 ? entry.key : `${entry.key}#${occurrence}` };
  });
  return (
    <li data-testid={`log-row-${log.id}`}>
      <button
        type="button"
        onClick={onToggle}
        aria-expanded={expanded}
        data-testid={`log-row-toggle-${log.id}`}
        className="flex w-full items-start gap-2 px-4 py-2.5 text-left transition-colors hover:bg-muted/25 focus-visible:bg-muted/30 focus-visible:outline-none"
      >
        <ChevronRight
          className={cn(
            "mt-0.5 size-icon shrink-0 text-muted-foreground transition-transform",
            expanded && "rotate-90",
          )}
          aria-hidden="true"
        />
        <div className="min-w-0 flex-1 space-y-1">
          <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
            <span
              className="font-mono text-[11px] whitespace-nowrap text-muted-foreground"
              data-testid={`log-time-${log.id}`}
            >
              {log.time !== null ? formatDateTime(log.time) : "—"}
            </span>
            <Badge
              variant="outline"
              className={cn(
                "shrink-0 px-1.5 py-0 text-[10px] font-normal",
                LEVEL_BADGE_CLASSES[normalizeLogLevel(log.level)],
              )}
              data-testid={`log-level-${log.id}`}
              data-level={normalizeLogLevel(log.level)}
            >
              {logLevelLabel(log.level)}
            </Badge>
            <Badge
              variant="outline"
              className="shrink-0 border-border/60 bg-background/60 px-1.5 py-0 text-[10px] font-normal text-muted-foreground"
              data-testid={`log-category-${log.id}`}
            >
              {logCategoryLabel(log.category)}
            </Badge>
            <span
              className="min-w-0 font-mono text-[11px] font-medium break-all text-foreground"
              data-testid={`log-event-${log.id}`}
              title={log.event ? `${logEventLabel(log.event, log.category)}（${log.event}）` : undefined}
            >
              {logEventLabel(log.event, log.category)}
            </span>
          </div>
          <p
            className="text-xs leading-relaxed break-words whitespace-pre-wrap text-foreground/90"
            data-testid={`log-message-${log.id}`}
          >
            {log.message || "—"}
          </p>
        </div>
      </button>
      {expanded ? (
        <div className="border-t border-border/40 bg-muted/10 px-4 py-3 pl-10" data-testid={`log-detail-${log.id}`}>
          {entries.length === 0 ? (
            <p className="text-[11px] text-muted-foreground">该日志没有附加详情</p>
          ) : (
            <dl className="space-y-2">
              {keyedEntries.map(({ entry, index, reactKey }) => (
                <div
                  key={reactKey}
                  className="grid grid-cols-1 gap-1 sm:grid-cols-[minmax(0,160px)_minmax(0,1fr)] sm:gap-3"
                >
                  <dt className="font-mono text-[11px] break-all text-muted-foreground" title={entry.key}>
                    {entry.label}
                  </dt>
                  <dd className="min-w-0">
                    <LogDetailValue text={entry.text} testId={`log-detail-value-${log.id}-${index}`} />
                  </dd>
                </div>
              ))}
            </dl>
          )}
        </div>
      ) : null}
    </li>
  );
}

interface TaskView {
  taskId: string;
  taskName: string;
}

export function LogsPage() {
  const { activeProjectId, projects, sessions } = useAppStore();

  const [urlReady, setUrlReady] = React.useState(false);
  const [taskView, setTaskView] = React.useState<TaskView | null>(null);

  React.useEffect(() => {
    try {
      const params = new URLSearchParams(window.location.search);
      const taskId = (params.get("task_id") ?? "").trim();
      const taskName = (params.get("task_name") ?? "").trim().slice(0, 200);
      setTaskView(taskId ? { taskId, taskName } : null);
    } catch {
      setTaskView(null);
    }
    setUrlReady(true);
  }, []);

  const [projectToken, setProjectToken] = React.useState(PROJECT_FILTER_ALL);
  const [sessionFilter, setSessionFilter] = React.useState("all");
  const [categoryFilter, setCategoryFilter] = React.useState("all");
  const [levelFilter, setLevelFilter] = React.useState("all");
  const [range, setRange] = React.useState<LogRange>("all");
  const [customFrom, setCustomFrom] = React.useState("");
  const [customTo, setCustomTo] = React.useState("");
  const [timeAnchor, setTimeAnchor] = React.useState(() => Date.now());
  const [keywordInput, setKeywordInput] = React.useState("");
  const [keyword, setKeyword] = React.useState("");
  const [reloadNonce, setReloadNonce] = React.useState(0);

  const [items, setItems] = React.useState<LogItem[]>([]);
  const [total, setTotal] = React.useState(0);
  const [initialLoading, setInitialLoading] = React.useState(true);
  const [loading, setLoading] = React.useState(false);
  const [loadingMore, setLoadingMore] = React.useState(false);
  const [loadError, setLoadError] = React.useState<string | null>(null);
  const [loadMoreError, setLoadMoreError] = React.useState<string | null>(null);
  const [expandedIds, setExpandedIds] = React.useState<Set<string>>(new Set());
  const [pendingNewLogs, setPendingNewLogs] = React.useState<LogItem[]>([]);
  const [streamState, setStreamState] = React.useState<"connecting" | "open">("connecting");
  const [knownSessionIds, setKnownSessionIds] = React.useState<string[]>([]);
  const [exporting, setExporting] = React.useState(false);
  const [hasMore, setHasMore] = React.useState(false);
  const [clearDialogOpen, setClearDialogOpen] = React.useState(false);
  const [clearCount, setClearCount] = React.useState<number | null>(null);
  const [clearCountLoading, setClearCountLoading] = React.useState(false);
  const [clearCountError, setClearCountError] = React.useState<string | null>(null);
  const [clearing, setClearing] = React.useState(false);

  const mountedRef = React.useRef(true);
  const itemsRef = React.useRef<LogItem[]>(items);
  itemsRef.current = items;
  const pendingNewRef = React.useRef<LogItem[]>([]);
  const liveItemsRef = React.useRef<LogItem[]>([]);
  const atTopRef = React.useRef(true);
  const listScrollRef = React.useRef<HTMLDivElement | null>(null);
  const fetchSeqRef = React.useRef(0);
  const fetchAbortRef = React.useRef<AbortController | null>(null);
  const clearCountSeqRef = React.useRef(0);

  const taskId = taskView?.taskId ?? null;
  const projectId = taskId ? null : resolveProjectFilterId(projectToken, activeProjectId);
  const sessionId = taskId ? null : sessionFilter !== "all" ? sessionFilter : null;
  const effectiveCategory = categoryFilter !== "all" ? categoryFilter : null;
  const effectiveLevel = levelFilter !== "all" ? levelFilter : null;

  const timeWindow = React.useMemo(
    () => resolveLogTimeWindow(range, timeAnchor, customFrom, customTo),
    [range, timeAnchor, customFrom, customTo],
  );
  const customError = timeWindow.error;

  React.useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      fetchAbortRef.current?.abort();
    };
  }, []);

  // Debounce keyword input.
  React.useEffect(() => {
    const trimmed = keywordInput.trim();
    if (trimmed === keyword) return;
    const timer = window.setTimeout(() => setKeyword(trimmed), SEARCH_DEBOUNCE_MS);
    return () => window.clearTimeout(timer);
  }, [keywordInput, keyword]);

  const queryParams = React.useMemo<LogListParams>(
    () => ({
      project_id: projectId,
      session_id: sessionId,
      task_id: taskId,
      category: effectiveCategory,
      level: effectiveLevel,
      q: keyword || null,
      since: timeWindow.since,
      until: timeWindow.until,
    }),
    [projectId, sessionId, taskId, effectiveCategory, effectiveLevel, keyword, timeWindow.since, timeWindow.until],
  );
  const queryKey = React.useMemo(() => JSON.stringify([urlReady, queryParams]), [urlReady, queryParams]);
  const queryKeyRef = React.useRef(queryKey);
  const queryParamsRef = React.useRef(queryParams);
  queryParamsRef.current = queryParams;

  const rememberSessions = React.useCallback((list: LogItem[]) => {
    const ids = Array.from(new Set(list.map((item) => item.session_id).filter((id): id is string => Boolean(id))));
    if (ids.length === 0) return;
    setKnownSessionIds((prev) => {
      const seen = new Set(prev);
      let changed = false;
      for (const id of ids) {
        if (!seen.has(id)) {
          seen.add(id);
          changed = true;
        }
      }
      return changed ? Array.from(seen) : prev;
    });
  }, []);

  const updatePendingLogs = React.useCallback((next: LogItem[]) => {
    pendingNewRef.current = next.slice(0, MAX_BUFFERED_LOGS);
    setPendingNewLogs(pendingNewRef.current);
  }, []);

  const flushPendingLogs = React.useCallback(() => {
    const pending = pendingNewRef.current;
    if (pending.length === 0) return;
    updatePendingLogs([]);
    setItems((prev) => {
      const pendingIds = new Set(pending.map((item) => item.id));
      const next = [...pending, ...prev.filter((item) => !pendingIds.has(item.id))];
      itemsRef.current = next;
      return next;
    });
    atTopRef.current = true;
    const el = listScrollRef.current;
    if (el && typeof el.scrollTo === "function") el.scrollTo({ top: 0, behavior: "auto" });
  }, [updatePendingLogs]);

  // Fetch the current filter window (newest first).
  // biome-ignore lint/correctness/useExhaustiveDependencies: reloadNonce is a deliberate manual-refresh trigger
  React.useEffect(() => {
    if (!urlReady) return;
    if (customError) {
      fetchAbortRef.current?.abort();
      itemsRef.current = [];
      setItems([]);
      setTotal(0);
      setHasMore(false);
      setLoading(false);
      setLoadingMore(false);
      setInitialLoading(false);
      setLoadError(null);
      updatePendingLogs([]);
      return;
    }
    const previousKey = queryKeyRef.current;
    queryKeyRef.current = queryKey;
    if (previousKey !== queryKey) {
      liveItemsRef.current = [];
      pendingNewRef.current = [];
      setPendingNewLogs([]);
      setExpandedIds(new Set());
      itemsRef.current = [];
      setItems([]);
      setTotal(0);
      setHasMore(false);
      setLoadError(null);
      setLoadMoreError(null);
      setLoadingMore(false);
      setInitialLoading(true);
      atTopRef.current = true;
      const el = listScrollRef.current;
      if (el && typeof el.scrollTo === "function") el.scrollTo({ top: 0, behavior: "auto" });
    }

    const seq = ++fetchSeqRef.current;
    fetchAbortRef.current?.abort();
    const controller = new AbortController();
    fetchAbortRef.current = controller;
    setLoading(true);
    listLogs({ ...queryParams, offset: 0, limit: LOG_PAGE_SIZE, signal: controller.signal })
      .then((res) => {
        if (!mountedRef.current || seq !== fetchSeqRef.current || controller.signal.aborted) return;
        const live = liveItemsRef.current;
        const liveIds = new Set(live.map((item) => item.id));
        const merged = live.length > 0 ? [...live, ...res.items.filter((item) => !liveIds.has(item.id))] : res.items;
        itemsRef.current = merged;
        setItems(merged);
        setTotal(res.total);
        setHasMore(res.has_more);
        setLoadError(null);
        setInitialLoading(false);
        rememberSessions(merged);
      })
      .catch((error: unknown) => {
        if (!mountedRef.current || seq !== fetchSeqRef.current || controller.signal.aborted || isAbortError(error)) {
          return;
        }
        setLoadError(errorMessage(error));
        setInitialLoading(false);
      })
      .finally(() => {
        if (mountedRef.current && seq === fetchSeqRef.current && !controller.signal.aborted) {
          setLoading(false);
        }
      });
    return () => {
      controller.abort();
    };
  }, [urlReady, queryKey, queryParams, customError, reloadNonce, rememberSessions, updatePendingLogs]);

  // Live log stream: new matching logs arrive at the top without moving a scrolled-up reader.
  React.useEffect(() => {
    if (!urlReady || customError) {
      setStreamState("connecting");
      return;
    }
    let disposed = false;
    let openedOnce = false;
    setStreamState("connecting");
    const filters = {
      taskId,
      projectId,
      sessionId,
      category: categoryFilter,
      level: levelFilter,
      keyword,
      since: timeWindow.since,
      until: timeWindow.until,
    };
    const matches = (log: LogItem) => logMatchesFilters(log, filters);
    const disposeStream = openLogStream(
      {
        onOpen: () => {
          if (disposed) return;
          setStreamState("open");
          if (openedOnce && atTopRef.current) setReloadNonce((value) => value + 1);
          openedOnce = true;
        },
        onError: () => {
          if (!disposed) setStreamState("connecting");
        },
        onClear: () => {
          if (disposed) return;
          liveItemsRef.current = [];
          pendingNewRef.current = [];
          setPendingNewLogs([]);
          itemsRef.current = [];
          setItems([]);
          setTotal(0);
          setHasMore(false);
          setLoadMoreError(null);
        },
        onEvent: (log) => {
          if (disposed || !matches(log)) return;
          rememberSessions([log]);
          const live = liveItemsRef.current;
          const liveIdx = live.findIndex((item) => item.id === log.id);
          if (liveIdx >= 0) live[liveIdx] = log;
          else {
            live.unshift(log);
            if (live.length > MAX_BUFFERED_LOGS) live.length = MAX_BUFFERED_LOGS;
          }
          const knownInItems = itemsRef.current.some((item) => item.id === log.id);
          const knownInPending = pendingNewRef.current.some((item) => item.id === log.id);
          if (knownInItems) {
            setItems((prev) => {
              const index = prev.findIndex((item) => item.id === log.id);
              if (index < 0) return prev;
              const next = [...prev];
              next[index] = log;
              itemsRef.current = next;
              return next;
            });
            return;
          }
          if (knownInPending) {
            updatePendingLogs(pendingNewRef.current.map((item) => (item.id === log.id ? log : item)));
            return;
          }
          if (liveIdx >= 0) return; // Already cached for the in-flight fetch merge.
          if (atTopRef.current) {
            setItems((prev) => {
              if (prev.some((item) => item.id === log.id)) return prev;
              const next = [log, ...prev];
              itemsRef.current = next;
              return next;
            });
          } else {
            updatePendingLogs([log, ...pendingNewRef.current]);
          }
          setTotal((value) => value + 1);
        },
      },
      {
        task_id: taskId,
        project_id: projectId,
        session_id: sessionId,
        category: effectiveCategory,
        level: effectiveLevel,
        q: keyword || null,
      },
    );
    return () => {
      disposed = true;
      disposeStream();
    };
  }, [
    urlReady,
    customError,
    taskId,
    projectId,
    sessionId,
    categoryFilter,
    effectiveCategory,
    levelFilter,
    effectiveLevel,
    keyword,
    timeWindow.since,
    timeWindow.until,
    rememberSessions,
    updatePendingLogs,
  ]);

  const handleProjectChange = React.useCallback((value: string) => {
    setProjectToken(value);
    setSessionFilter("all");
  }, []);

  const handleRangeChange = React.useCallback((value: LogRange) => {
    setRange(value);
    setTimeAnchor(Date.now());
  }, []);

  const handleResetFilters = React.useCallback(() => {
    setProjectToken(PROJECT_FILTER_ALL);
    setSessionFilter("all");
    setCategoryFilter("all");
    setLevelFilter("all");
    setRange("all");
    setCustomFrom("");
    setCustomTo("");
    setKeywordInput("");
    setKeyword("");
    setTimeAnchor(Date.now());
  }, []);

  const handleRefresh = React.useCallback(() => {
    if (customError) return;
    setTimeAnchor(Date.now());
    setReloadNonce((value) => value + 1);
  }, [customError]);

  const handleLoadMore = React.useCallback(async () => {
    if (loadingMore || loading) return;
    const requestKey = queryKeyRef.current;
    const offset = itemsRef.current.length;
    if (offset <= 0) return;
    setLoadingMore(true);
    setLoadMoreError(null);
    try {
      const res = await listLogs({ ...queryParamsRef.current, offset, limit: LOG_PAGE_SIZE });
      if (!mountedRef.current || queryKeyRef.current !== requestKey) return;
      setItems((prev) => {
        const seen = new Set(prev.map((item) => item.id));
        const next = [...prev, ...res.items.filter((item) => !seen.has(item.id))];
        itemsRef.current = next;
        return next;
      });
      setTotal(res.total);
      setHasMore(res.has_more);
      rememberSessions(res.items);
    } catch (error) {
      if (!mountedRef.current || isAbortError(error)) return;
      setLoadMoreError(errorMessage(error));
    } finally {
      if (mountedRef.current) setLoadingMore(false);
    }
  }, [loadingMore, loading, rememberSessions]);

  const handleExport = React.useCallback(async () => {
    if (exporting || customError) return;
    setExporting(true);
    try {
      const file = await exportLogs({ ...queryParamsRef.current });
      triggerBlobDownload(file.blob, file.filename);
      toast.success("日志已导出", { description: file.filename });
    } catch (error) {
      toast.error("导出日志失败", { description: errorMessage(error) });
    } finally {
      if (mountedRef.current) setExporting(false);
    }
  }, [exporting, customError]);

  const loadClearCount = React.useCallback(async () => {
    if (!projectId) return;
    const seq = ++clearCountSeqRef.current;
    setClearCountLoading(true);
    setClearCountError(null);
    setClearCount(null);
    try {
      const res = await listLogs({ project_id: projectId, offset: 0, limit: 1 });
      if (!mountedRef.current || seq !== clearCountSeqRef.current) return;
      setClearCount(res.total);
    } catch (error) {
      if (!mountedRef.current || seq !== clearCountSeqRef.current || isAbortError(error)) return;
      setClearCountError(errorMessage(error));
    } finally {
      if (mountedRef.current && seq === clearCountSeqRef.current) setClearCountLoading(false);
    }
  }, [projectId]);

  const handleOpenClearDialog = React.useCallback(() => {
    if (!projectId) return;
    setClearDialogOpen(true);
    void loadClearCount();
  }, [projectId, loadClearCount]);

  const handleConfirmClear = React.useCallback(async () => {
    if (clearing || !projectId) return;
    setClearing(true);
    try {
      const res = await clearLogs({ project_id: projectId });
      if (!mountedRef.current) return;
      setClearDialogOpen(false);
      liveItemsRef.current = [];
      pendingNewRef.current = [];
      setPendingNewLogs([]);
      itemsRef.current = [];
      setItems([]);
      setTotal(0);
      setHasMore(false);
      toast.success("已清空项目日志", {
        description: res.deleted > 0 ? `共删除 ${res.deleted} 条日志` : "没有可删除的日志",
      });
      setReloadNonce((value) => value + 1);
    } catch (error) {
      toast.error("清空日志失败", { description: errorMessage(error) });
    } finally {
      if (mountedRef.current) setClearing(false);
    }
  }, [clearing, projectId]);

  const handleScroll = React.useCallback(() => {
    const el = listScrollRef.current;
    if (!el) return;
    const atTop = el.scrollTop <= 24;
    const wasAtTop = atTopRef.current;
    atTopRef.current = atTop;
    if (!wasAtTop && atTop && pendingNewRef.current.length > 0) flushPendingLogs();
  }, [flushPendingLogs]);

  const toggleExpanded = React.useCallback((id: string) => {
    setExpandedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }, []);

  const sessionOptions = React.useMemo(() => {
    const map = new Map<string, string>();
    for (const session of sessions) {
      if (projectId && session.project_id && session.project_id !== projectId) continue;
      map.set(session.id, session.title?.trim() || shortId(session.id));
    }
    for (const id of knownSessionIds) {
      if (!map.has(id)) map.set(id, shortId(id));
    }
    if (sessionFilter !== "all" && !map.has(sessionFilter)) map.set(sessionFilter, shortId(sessionFilter));
    return Array.from(map.entries());
  }, [sessions, projectId, knownSessionIds, sessionFilter]);

  const hasFilters =
    projectToken !== PROJECT_FILTER_ALL ||
    (taskId ? false : sessionFilter !== "all") ||
    categoryFilter !== "all" ||
    levelFilter !== "all" ||
    range !== "all" ||
    Boolean(keywordInput.trim());

  const taskTitle = taskView ? taskView.taskName || `任务 ${shortId(taskView.taskId)}` : "";
  const pageTitle = taskView ? taskTitle : "日志";
  const pageDescription = taskView
    ? `仅显示该任务产生的日志 · 任务 ID：${taskView.taskId}`
    : "按项目、会话、类别、级别、时间范围与关键词查看资产收集、渗透测试、模型调用和系统运行日志";
  const clearProjectName = projectId
    ? (projects.find((project) => project.id === projectId)?.name ?? shortId(projectId))
    : "";
  const clearConfirmDisabled =
    clearing || clearCountLoading || clearCount === null || Boolean(clearCountError) || clearCount === 0;

  return (
    <PageContainer className="max-w-7xl" data-testid="logs-page">
      <PageHeader
        title={pageTitle}
        description={pageDescription}
        badge={
          <div className="flex flex-wrap items-center gap-2">
            {taskView ? (
              <Badge variant="outline" className="font-normal" data-testid="logs-task-badge">
                任务日志
              </Badge>
            ) : null}
            <Badge
              variant="outline"
              className="gap-1.5 font-normal text-muted-foreground"
              data-testid="logs-stream-status"
              data-state={streamState}
              title="新日志会通过日志流实时出现在列表顶部"
            >
              {streamState === "open" ? (
                <Radio className="size-icon text-emerald-500" aria-hidden="true" />
              ) : (
                <Loader2 className="size-icon animate-spin" aria-hidden="true" />
              )}
              {streamState === "open" ? "实时接收中" : "正在连接实时日志…"}
            </Badge>
          </div>
        }
        actions={
          <>
            {taskView ? (
              <Button asChild variant="outline" size="sm" className="h-control-sm text-xs">
                <AppLink href="/tasks" data-testid="logs-task-back">
                  <ArrowLeft className="size-icon" aria-hidden="true" />
                  返回任务列表
                </AppLink>
              </Button>
            ) : null}
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={handleRefresh}
              disabled={loading || Boolean(customError)}
              data-testid="logs-refresh-btn"
              className="h-control-sm gap-1 text-xs"
            >
              <RefreshCw className={cn("size-icon", loading && "animate-spin")} aria-hidden="true" />
              刷新
            </Button>
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => void handleExport()}
              disabled={exporting || Boolean(customError)}
              data-testid="logs-export-btn"
              className="h-control-sm gap-1 text-xs"
              title="按当前筛选条件导出日志"
            >
              {exporting ? (
                <Loader2 className="size-icon animate-spin" aria-hidden="true" />
              ) : (
                <Download className="size-icon" aria-hidden="true" />
              )}
              {exporting ? "导出中…" : "导出日志"}
            </Button>
            {!taskView && projectId ? (
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={handleOpenClearDialog}
                data-testid="logs-clear-btn"
                className="h-control-sm gap-1 text-xs text-destructive hover:bg-destructive/10 hover:text-destructive"
                title="清空当前项目的日志"
              >
                <Trash2 className="size-icon" aria-hidden="true" />
                清空日志
              </Button>
            ) : null}
          </>
        }
      />

      <div className="flex flex-wrap items-center gap-2" data-testid="logs-filters">
        {!taskView ? (
          <ProjectFilter
            value={projectToken}
            onChange={handleProjectChange}
            testId="logs-project-filter"
            ariaLabel="按项目筛选日志"
          />
        ) : (
          <span
            className="inline-flex h-control-sm max-w-full items-center gap-1 rounded-sm border border-border/70 bg-muted/20 px-2 font-mono text-[11px] text-muted-foreground"
            data-testid="logs-task-id"
            title={taskId ?? undefined}
          >
            任务 ID：{shortId(taskId ?? "")}
          </span>
        )}
        {!taskView ? (
          <Select value={sessionFilter} onValueChange={setSessionFilter}>
            <SelectTrigger
              size="sm"
              aria-label="按会话筛选日志"
              data-testid="logs-session-filter"
              className="h-control-sm w-44 text-xs"
            >
              <SelectValue placeholder="全部会话" />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="all">全部会话</SelectItem>
              {sessionOptions.map(([id, label]) => (
                <SelectItem key={id} value={id} title={id}>
                  <span className="truncate">{label}</span>
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        ) : null}
        <Select value={categoryFilter} onValueChange={setCategoryFilter}>
          <SelectTrigger
            size="sm"
            aria-label="按日志类别筛选"
            data-testid="logs-category-filter"
            className="h-control-sm w-32 text-xs"
          >
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">全部类别</SelectItem>
            {LOG_CATEGORY_OPTIONS.map((option) => (
              <SelectItem key={option.value} value={option.value}>
                {option.label}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        <Select value={levelFilter} onValueChange={setLevelFilter}>
          <SelectTrigger
            size="sm"
            aria-label="按日志级别筛选"
            data-testid="logs-level-filter"
            className="h-control-sm w-28 text-xs"
          >
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">全部级别</SelectItem>
            {LOG_LEVEL_OPTIONS.map((option) => (
              <SelectItem key={option.value} value={option.value}>
                {option.label}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        <Select value={range} onValueChange={(value) => handleRangeChange(value as LogRange)}>
          <SelectTrigger
            size="sm"
            aria-label="按时间范围筛选日志"
            data-testid="logs-range-filter"
            className="h-control-sm w-36 text-xs"
          >
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            {LOG_RANGE_OPTIONS.map((option) => (
              <SelectItem key={option.value} value={option.value}>
                {option.label}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        {range === "custom" ? (
          <div className="flex flex-wrap items-center gap-1.5" data-testid="logs-custom-range">
            <Input
              type="datetime-local"
              value={customFrom}
              onChange={(event) => setCustomFrom(event.target.value)}
              aria-label="自定义开始时间"
              aria-invalid={Boolean(customError)}
              data-testid="logs-custom-from"
              className="h-control-sm w-[190px] text-xs"
            />
            <span className="text-[11px] text-muted-foreground">至</span>
            <Input
              type="datetime-local"
              value={customTo}
              onChange={(event) => setCustomTo(event.target.value)}
              aria-label="自定义结束时间"
              aria-invalid={Boolean(customError)}
              data-testid="logs-custom-to"
              className="h-control-sm w-[190px] text-xs"
            />
          </div>
        ) : null}
        <div className="relative">
          <Search
            className="pointer-events-none absolute top-1/2 left-2 size-icon -translate-y-1/2 text-muted-foreground"
            aria-hidden="true"
          />
          <Input
            value={keywordInput}
            onChange={(event) => setKeywordInput(event.target.value)}
            placeholder="搜索事件或消息"
            aria-label="搜索日志关键词"
            data-testid="logs-keyword-input"
            className="h-control-sm w-56 pl-7 text-xs"
          />
          {keywordInput ? (
            <button
              type="button"
              onClick={() => setKeywordInput("")}
              aria-label="清除关键词"
              className="absolute top-1/2 right-1.5 -translate-y-1/2 rounded p-0.5 text-muted-foreground hover:text-foreground"
            >
              <X className="size-icon" aria-hidden="true" />
            </button>
          ) : null}
        </div>
        {hasFilters ? (
          <Button
            type="button"
            variant="ghost"
            size="sm"
            onClick={handleResetFilters}
            data-testid="logs-reset-filters"
            className="h-control-sm text-xs"
          >
            重置筛选
          </Button>
        ) : null}
        {loading ? (
          <span className="inline-flex items-center gap-1 text-[11px] text-muted-foreground" role="status">
            <Loader2 className="size-icon animate-spin" aria-hidden="true" />
            正在加载…
          </span>
        ) : null}
      </div>

      {customError ? (
        <p
          className="flex items-center gap-2 rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-[11px] text-amber-800 dark:text-amber-200"
          role="alert"
          data-testid="logs-custom-range-error"
        >
          <CircleAlert className="size-icon shrink-0" aria-hidden="true" />
          {customError}
        </p>
      ) : null}

      <Card className="gap-0 overflow-hidden py-0" data-testid="logs-list-card">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b px-4 py-2.5 text-[11px] text-muted-foreground">
          <span data-testid="logs-count">
            共 {total.toLocaleString("zh-CN")} 条日志
            {items.length > 0 ? ` · 已加载 ${items.length.toLocaleString("zh-CN")} 条` : ""}
          </span>
          <span>按时间倒序 · 点击任意日志行展开键值详情</span>
        </div>

        {loadError && items.length > 0 ? (
          <div
            className="flex flex-wrap items-center gap-2 border-b border-amber-500/20 bg-amber-500/10 px-4 py-2 text-[11px] text-amber-800 dark:text-amber-200"
            role="status"
            data-testid="logs-inline-error"
          >
            <CircleAlert className="size-icon shrink-0" aria-hidden="true" />
            <span className="min-w-0 flex-1 break-words">刷新日志失败，显示的是上次结果：{loadError}</span>
            <Button type="button" variant="outline" size="xs" onClick={handleRefresh} className="h-control-sm text-xs">
              重试
            </Button>
          </div>
        ) : null}

        <div className="relative">
          {pendingNewLogs.length > 0 ? (
            <Button
              type="button"
              size="sm"
              onClick={flushPendingLogs}
              data-testid="logs-pending-new-btn"
              className="absolute top-2 left-1/2 z-20 h-control-sm -translate-x-1/2 gap-1 rounded-full px-3 text-xs shadow-md"
            >
              <ChevronDown className="size-icon" aria-hidden="true" />有 {pendingNewLogs.length} 条新日志，点击查看
            </Button>
          ) : null}
          <div
            ref={listScrollRef}
            onScroll={handleScroll}
            className="scrollbar-thin max-h-[65vh] min-h-40 overflow-y-auto"
            data-testid="logs-scroll"
          >
            {!urlReady || (initialLoading && items.length === 0) ? (
              <div className="space-y-3 px-4 py-4" role="status" aria-label="正在加载日志">
                {[0, 1, 2, 3, 4].map((index) => (
                  <div key={index} className="space-y-1.5">
                    <div className="flex gap-2">
                      <Skeleton className="h-4 w-32 rounded-sm" />
                      <Skeleton className="h-4 w-12 rounded-sm" />
                      <Skeleton className="h-4 w-16 rounded-sm" />
                      <Skeleton className="h-4 w-28 rounded-sm" />
                    </div>
                    <Skeleton className="h-4 w-2/3 rounded-sm" />
                  </div>
                ))}
              </div>
            ) : customError ? (
              <p className="px-4 py-10 text-center text-xs text-muted-foreground">请修正上方自定义时间范围后查看日志</p>
            ) : loadError && items.length === 0 ? (
              <Empty className="p-8 md:p-10" data-testid="logs-error">
                <EmptyHeader>
                  <EmptyMedia variant="icon">
                    <CircleAlert />
                  </EmptyMedia>
                  <EmptyTitle>加载日志失败</EmptyTitle>
                  <EmptyDescription>{loadError}</EmptyDescription>
                </EmptyHeader>
                <EmptyContent className="items-center">
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    onClick={handleRefresh}
                    className="h-control-sm gap-1 text-xs"
                  >
                    <RefreshCw className="size-icon" aria-hidden="true" />
                    重试
                  </Button>
                </EmptyContent>
              </Empty>
            ) : items.length === 0 ? (
              <Empty className="p-8 md:p-10" data-testid="logs-empty">
                <EmptyHeader>
                  <EmptyMedia variant="icon">
                    <CircleAlert />
                  </EmptyMedia>
                  <EmptyTitle>{hasFilters ? "没有符合筛选条件的日志" : "暂无日志"}</EmptyTitle>
                  <EmptyDescription>
                    {hasFilters
                      ? "当前项目、会话、类别、级别、时间范围或关键词下没有日志记录，可调整或重置筛选条件。"
                      : "资产收集、渗透测试、模型调用与系统运行产生的日志会实时出现在这里。"}
                  </EmptyDescription>
                </EmptyHeader>
                {hasFilters ? (
                  <EmptyContent className="items-center">
                    <Button
                      type="button"
                      variant="outline"
                      size="sm"
                      onClick={handleResetFilters}
                      className="h-control-sm text-xs"
                    >
                      重置筛选
                    </Button>
                  </EmptyContent>
                ) : null}
              </Empty>
            ) : (
              <>
                <ul className="divide-y divide-border/50" data-testid="logs-list">
                  {items.map((log) => (
                    <LogRow
                      key={log.id}
                      log={log}
                      expanded={expandedIds.has(log.id)}
                      onToggle={() => toggleExpanded(log.id)}
                    />
                  ))}
                </ul>
                {hasMore ? (
                  <div className="flex flex-col items-center gap-2 border-t px-4 py-3">
                    {loadMoreError ? (
                      <p className="text-[11px] text-destructive" role="alert">
                        加载更早日志失败：{loadMoreError}
                      </p>
                    ) : null}
                    <Button
                      type="button"
                      variant="outline"
                      size="sm"
                      onClick={() => void handleLoadMore()}
                      disabled={loadingMore || loading}
                      data-testid="logs-load-more-btn"
                      className="h-control-sm gap-1 text-xs"
                    >
                      {loadingMore ? (
                        <Loader2 className="size-icon animate-spin" aria-hidden="true" />
                      ) : (
                        <ChevronDown className="size-icon" aria-hidden="true" />
                      )}
                      {loadingMore ? "加载中…" : "加载更早日志"}
                    </Button>
                    <span className="text-[10px] text-muted-foreground">
                      已加载 {items.length.toLocaleString("zh-CN")} / {total.toLocaleString("zh-CN")} 条
                    </span>
                  </div>
                ) : null}
              </>
            )}
          </div>
        </div>
      </Card>

      <Dialog
        open={clearDialogOpen}
        onOpenChange={(open) => {
          if (!clearing) setClearDialogOpen(open);
        }}
      >
        <DialogContent data-testid="logs-clear-dialog" showCloseButton={false} className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2 text-base">
              <Trash2 className="size-icon text-destructive" aria-hidden="true" />
              清空项目日志？
            </DialogTitle>
            <DialogDescription className="space-y-1.5 text-xs leading-relaxed">
              <span className="block">
                将删除项目「{clearProjectName}」下的全部日志（不受当前类别、级别、时间范围或关键词筛选影响）。
              </span>
              {clearCountLoading ? (
                <span className="flex items-center gap-1.5 text-muted-foreground">
                  <Loader2 className="size-icon animate-spin" aria-hidden="true" />
                  正在统计日志数量…
                </span>
              ) : clearCountError ? (
                <span className="block text-destructive">统计日志数量失败：{clearCountError}</span>
              ) : clearCount !== null ? (
                <span className="block font-medium text-foreground" data-testid="logs-clear-count">
                  {clearCount > 0
                    ? `共 ${clearCount.toLocaleString("zh-CN")} 条日志将被删除，删除后不可恢复。`
                    : "该项目下暂无可清空的日志。"}
                </span>
              ) : null}
            </DialogDescription>
          </DialogHeader>
          {clearCountError ? (
            <div className="flex justify-start">
              <Button
                type="button"
                variant="outline"
                size="xs"
                onClick={() => void loadClearCount()}
                data-testid="logs-clear-recount"
                className="h-control-sm text-xs"
              >
                重新统计
              </Button>
            </div>
          ) : null}
          <DialogFooter>
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => setClearDialogOpen(false)}
              disabled={clearing}
              data-testid="logs-clear-cancel"
              className="h-control-sm text-xs"
            >
              取消
            </Button>
            <Button
              type="button"
              variant="destructive"
              size="sm"
              onClick={() => void handleConfirmClear()}
              disabled={clearConfirmDisabled}
              data-testid="logs-clear-confirm"
              className="h-control-sm gap-1 text-xs"
            >
              {clearing ? (
                <Loader2 className="size-icon animate-spin" aria-hidden="true" />
              ) : (
                <Trash2 className="size-icon" aria-hidden="true" />
              )}
              {clearing ? "清空中…" : "确认清空"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </PageContainer>
  );
}
