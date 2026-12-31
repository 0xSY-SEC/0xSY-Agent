"use client";

import * as React from "react";
import { toast } from "sonner";
import { useAppStore } from "@/components/app-store";
import { InterceptRow } from "@/components/intercepts/intercept-row";
import { InterceptsFilterBar } from "@/components/intercepts/intercepts-filter-bar";
import {
  InterceptsEmptyState,
  InterceptsErrorState,
  InterceptsListFooter,
  InterceptsListShell,
  InterceptsLoadingState,
} from "@/components/intercepts/intercepts-list-states";
import { InterceptsPageHeader } from "@/components/intercepts/intercepts-page-header";
import { InterceptsStatsBar } from "@/components/intercepts/intercepts-stats";
import { PageContainer } from "@/components/page-chrome";
import { PROJECT_FILTER_ACTIVE, resolveProjectFilterId } from "@/components/projects/project-filter";
import { triggerBlobDownload } from "@/lib/download";
import {
  exportIntercepts,
  getInterceptStats,
  type InterceptItem,
  type InterceptListParams,
  type InterceptStats,
  interceptEmptyCopy,
  isInterceptStreamEvent,
  listIntercepts,
} from "@/lib/intercepts";
import { type LogRange, openLogStream, resolveLogTimeWindow } from "@/lib/logs";
import { errorMessage, isAbortError } from "@/lib/utils";

const INTERCEPT_PAGE_SIZE = 50;
const SEARCH_DEBOUNCE_MS = 300;
const LIVE_REFRESH_DEBOUNCE_MS = 200;

function shortId(id: string): string {
  return id.length > 10 ? `${id.slice(0, 10)}…` : id;
}

export function InterceptsPage() {
  const { activeProjectId, sessions } = useAppStore();

  const [projectToken, setProjectToken] = React.useState(PROJECT_FILTER_ACTIVE);
  const [sessionFilter, setSessionFilter] = React.useState("all");
  const [outcomeFilter, setOutcomeFilter] = React.useState("all");
  const [levelFilter, setLevelFilter] = React.useState("all");
  const [categoryFilter, setCategoryFilter] = React.useState("all");
  const [range, setRange] = React.useState<LogRange>("all");
  const [customFrom, setCustomFrom] = React.useState("");
  const [customTo, setCustomTo] = React.useState("");
  const [timeAnchor, setTimeAnchor] = React.useState(() => Date.now());
  const [keywordInput, setKeywordInput] = React.useState("");
  const [keyword, setKeyword] = React.useState("");
  const [reloadNonce, setReloadNonce] = React.useState(0);

  const [items, setItems] = React.useState<InterceptItem[]>([]);
  const [total, setTotal] = React.useState(0);
  const [stats, setStats] = React.useState<InterceptStats | null>(null);
  const [hasMore, setHasMore] = React.useState(false);
  const [initialLoading, setInitialLoading] = React.useState(true);
  const [loading, setLoading] = React.useState(false);
  const [loadingMore, setLoadingMore] = React.useState(false);
  const [loadError, setLoadError] = React.useState<string | null>(null);
  const [loadMoreError, setLoadMoreError] = React.useState<string | null>(null);
  const [expandedIds, setExpandedIds] = React.useState<Set<string>>(new Set());
  const [streamState, setStreamState] = React.useState<"connecting" | "open">("connecting");
  const [knownSessionIds, setKnownSessionIds] = React.useState<string[]>([]);
  const [exporting, setExporting] = React.useState(false);

  const projectId = resolveProjectFilterId(projectToken, activeProjectId);
  const [sessionProjectId, setSessionProjectId] = React.useState<string | null>(projectId);
  // Drop a stale session selection as soon as the project scope changes (avoids cross-project 403).
  const activeSessionFilter = sessionFilter !== "all" && sessionProjectId === projectId ? sessionFilter : "all";
  const sessionId = activeSessionFilter !== "all" ? activeSessionFilter : null;
  const effectiveOutcome = outcomeFilter !== "all" ? outcomeFilter : null;
  const effectiveLevel = levelFilter !== "all" ? levelFilter : null;
  const effectiveCategory = categoryFilter !== "all" ? categoryFilter : null;

  const timeWindow = React.useMemo(
    () => resolveLogTimeWindow(range, timeAnchor, customFrom, customTo),
    [range, timeAnchor, customFrom, customTo],
  );
  const customError = timeWindow.error;

  const mountedRef = React.useRef(true);
  const itemsRef = React.useRef<InterceptItem[]>(items);
  itemsRef.current = items;
  const fetchSeqRef = React.useRef(0);
  const fetchAbortRef = React.useRef<AbortController | null>(null);
  const queryKeyRef = React.useRef("");

  React.useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      fetchAbortRef.current?.abort();
    };
  }, []);

  React.useEffect(() => {
    setSessionFilter("all");
    setSessionProjectId(projectId);
  }, [projectId]);

  // Debounce keyword input.
  React.useEffect(() => {
    const trimmed = keywordInput.trim();
    if (trimmed === keyword) return;
    const timer = window.setTimeout(() => setKeyword(trimmed), SEARCH_DEBOUNCE_MS);
    return () => window.clearTimeout(timer);
  }, [keywordInput, keyword]);

  const queryParams = React.useMemo<InterceptListParams>(
    () => ({
      project_id: projectId,
      session_id: sessionId,
      outcome: effectiveOutcome,
      level: effectiveLevel,
      category: effectiveCategory,
      q: keyword || null,
      since: timeWindow.since,
      until: timeWindow.until,
    }),
    [
      projectId,
      sessionId,
      effectiveOutcome,
      effectiveLevel,
      effectiveCategory,
      keyword,
      timeWindow.since,
      timeWindow.until,
    ],
  );
  const queryKey = React.useMemo(() => JSON.stringify(queryParams), [queryParams]);
  const queryParamsRef = React.useRef(queryParams);
  queryParamsRef.current = queryParams;

  const rememberSessions = React.useCallback((list: InterceptItem[]) => {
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

  // Fetch list + stats for the current filter window; stats always use the same filters.
  // biome-ignore lint/correctness/useExhaustiveDependencies: reloadNonce is a deliberate refresh trigger
  React.useEffect(() => {
    if (customError) {
      fetchAbortRef.current?.abort();
      itemsRef.current = [];
      setItems([]);
      setTotal(0);
      setStats(null);
      setHasMore(false);
      setLoading(false);
      setLoadingMore(false);
      setInitialLoading(false);
      setLoadError(null);
      setLoadMoreError(null);
      return;
    }
    const previousKey = queryKeyRef.current;
    queryKeyRef.current = queryKey;
    if (previousKey !== queryKey) {
      setExpandedIds(new Set());
      itemsRef.current = [];
      setItems([]);
      setTotal(0);
      setStats(null);
      setHasMore(false);
      setLoadError(null);
      setLoadMoreError(null);
      setLoadingMore(false);
      setInitialLoading(true);
    }

    const seq = ++fetchSeqRef.current;
    fetchAbortRef.current?.abort();
    const controller = new AbortController();
    fetchAbortRef.current = controller;
    setLoading(true);
    Promise.all([
      listIntercepts({ ...queryParams, offset: 0, limit: INTERCEPT_PAGE_SIZE, signal: controller.signal }),
      getInterceptStats({ ...queryParams, signal: controller.signal }),
    ])
      .then(([res, nextStats]) => {
        if (!mountedRef.current || seq !== fetchSeqRef.current || controller.signal.aborted) return;
        itemsRef.current = res.items;
        setItems(res.items);
        setTotal(res.total);
        setHasMore(res.has_more);
        setStats(nextStats);
        setLoadError(null);
        setInitialLoading(false);
        rememberSessions(res.items);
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
  }, [queryKey, queryParams, customError, reloadNonce, rememberSessions]);

  // Live refresh on pentest log-stream risk_block / approval-with-request_id events.
  React.useEffect(() => {
    let disposed = false;
    let openedOnce = false;
    let refreshTimer: number | null = null;
    setStreamState("connecting");
    const scheduleRefresh = () => {
      if (disposed) return;
      if (refreshTimer !== null) window.clearTimeout(refreshTimer);
      refreshTimer = window.setTimeout(() => {
        refreshTimer = null;
        if (!disposed) setReloadNonce((value) => value + 1);
      }, LIVE_REFRESH_DEBOUNCE_MS);
    };
    const disposeStream = openLogStream(
      {
        onOpen: () => {
          if (disposed) return;
          setStreamState("open");
          if (openedOnce) scheduleRefresh();
          openedOnce = true;
        },
        onError: () => {
          if (!disposed) setStreamState("connecting");
        },
        onEvent: (log) => {
          if (disposed || !isInterceptStreamEvent(log)) return;
          scheduleRefresh();
        },
      },
      { category: "pentest", project_id: projectId, session_id: sessionId },
    );
    return () => {
      disposed = true;
      if (refreshTimer !== null) window.clearTimeout(refreshTimer);
      disposeStream();
    };
  }, [projectId, sessionId]);

  const handleProjectChange = React.useCallback((value: string) => {
    setProjectToken(value);
    setSessionFilter("all");
  }, []);

  const handleSessionFilterChange = React.useCallback(
    (value: string) => {
      setSessionFilter(value);
      setSessionProjectId(projectId);
    },
    [projectId],
  );

  const handleRangeChange = React.useCallback((value: LogRange) => {
    setRange(value);
    setTimeAnchor(Date.now());
  }, []);

  const handleResetFilters = React.useCallback(() => {
    setProjectToken(PROJECT_FILTER_ACTIVE);
    setSessionFilter("all");
    setSessionProjectId(resolveProjectFilterId(PROJECT_FILTER_ACTIVE, activeProjectId));
    setOutcomeFilter("all");
    setLevelFilter("all");
    setCategoryFilter("all");
    setRange("all");
    setCustomFrom("");
    setCustomTo("");
    setKeywordInput("");
    setKeyword("");
    setTimeAnchor(Date.now());
  }, [activeProjectId]);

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
      const res = await listIntercepts({ ...queryParamsRef.current, offset, limit: INTERCEPT_PAGE_SIZE });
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
      const file = await exportIntercepts({ ...queryParamsRef.current });
      triggerBlobDownload(file.blob, file.filename);
      toast.success("拦截记录已导出", { description: file.filename });
    } catch (error) {
      toast.error("导出拦截记录失败", { description: errorMessage(error) });
    } finally {
      if (mountedRef.current) setExporting(false);
    }
  }, [exporting, customError]);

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
    if (activeSessionFilter !== "all" && !map.has(activeSessionFilter)) {
      map.set(activeSessionFilter, shortId(activeSessionFilter));
    }
    return Array.from(map.entries());
  }, [sessions, projectId, knownSessionIds, activeSessionFilter]);

  const hasFilters =
    projectToken !== PROJECT_FILTER_ACTIVE ||
    activeSessionFilter !== "all" ||
    outcomeFilter !== "all" ||
    levelFilter !== "all" ||
    categoryFilter !== "all" ||
    range !== "all" ||
    Boolean(keywordInput.trim());
  const emptyCopy = interceptEmptyCopy(hasFilters);

  return (
    <PageContainer className="max-w-7xl" data-testid="intercepts-page">
      <InterceptsPageHeader
        streamState={streamState}
        loading={loading}
        exporting={exporting}
        customRangeError={Boolean(customError)}
        onRefresh={handleRefresh}
        onExport={() => void handleExport()}
      />

      <InterceptsStatsBar stats={stats} loading={loading && stats !== null} />

      <InterceptsFilterBar
        projectToken={projectToken}
        onProjectChange={handleProjectChange}
        sessionFilter={activeSessionFilter}
        onSessionFilterChange={handleSessionFilterChange}
        sessionOptions={sessionOptions}
        outcomeFilter={outcomeFilter}
        onOutcomeFilterChange={setOutcomeFilter}
        levelFilter={levelFilter}
        onLevelFilterChange={setLevelFilter}
        categoryFilter={categoryFilter}
        onCategoryFilterChange={setCategoryFilter}
        range={range}
        onRangeChange={handleRangeChange}
        customFrom={customFrom}
        customTo={customTo}
        onCustomFromChange={setCustomFrom}
        onCustomToChange={setCustomTo}
        customError={customError}
        keywordInput={keywordInput}
        onKeywordInputChange={setKeywordInput}
        hasFilters={hasFilters}
        onReset={handleResetFilters}
        loading={loading}
      />

      <InterceptsListShell total={total} loadedCount={items.length} error={loadError} onRetry={handleRefresh}>
        {initialLoading && items.length === 0 ? (
          <InterceptsLoadingState />
        ) : customError ? (
          <p className="px-4 py-10 text-center text-xs text-muted-foreground">请修正上方自定义时间范围后查看拦截记录</p>
        ) : loadError && items.length === 0 ? (
          <InterceptsErrorState message={loadError} onRetry={handleRefresh} />
        ) : items.length === 0 ? (
          <InterceptsEmptyState
            title={emptyCopy.title}
            description={emptyCopy.description}
            hasFilters={hasFilters}
            onReset={handleResetFilters}
          />
        ) : (
          <>
            <ul className="divide-y divide-border/50" data-testid="intercepts-list">
              {items.map((item) => (
                <InterceptRow
                  key={item.id}
                  item={item}
                  expanded={expandedIds.has(item.id)}
                  onToggle={() => toggleExpanded(item.id)}
                />
              ))}
            </ul>
            <InterceptsListFooter
              hasMore={hasMore}
              loadedCount={items.length}
              total={total}
              loadingMore={loadingMore}
              loadMoreError={loadMoreError}
              onLoadMore={() => void handleLoadMore()}
            />
          </>
        )}
      </InterceptsListShell>
    </PageContainer>
  );
}
