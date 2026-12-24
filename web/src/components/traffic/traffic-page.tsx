"use client";

import { Loader2, Trash2 } from "lucide-react";
import { useSearchParams } from "next/navigation";
import * as React from "react";
import { toast } from "sonner";
import { useAppStore } from "@/components/app-store";
import {
  PROJECT_FILTER_ACTIVE,
  projectFilterMatches,
  resolveProjectFilterId,
} from "@/components/projects/project-filter";
import { TrafficDetailPanel, type TrafficDetailTab } from "@/components/traffic/traffic-detail";
import { type TrafficSortDir, type TrafficSortKey, TrafficTable } from "@/components/traffic/traffic-table";
import {
  type TrafficConnectionState,
  type TrafficStatusFilter,
  TrafficToolbar,
  type TrafficVulnFilter,
} from "@/components/traffic/traffic-toolbar";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { useTrafficVulns } from "@/hooks/use-vulns";
import { ApiError } from "@/lib/api";
import { type BrowserStatus, getBrowserStatus } from "@/lib/browser";
import {
  clearTraffic,
  fetchTraffic,
  fetchTrafficDetail,
  isStaticTrafficEntry,
  isWebSocketTraffic as isWebSocketEntry,
  openTrafficStream,
  TRAFFIC_RECENT_LIMIT,
  type TrafficDetail,
  type TrafficStreamEvent,
  type TrafficSummary,
  trafficBodyBytes,
  upsertTrafficSummaries,
} from "@/lib/traffic";
import { cn, errorMessage, isAbortError } from "@/lib/utils";
import { groupVulnsByTraffic } from "@/lib/vulns";

const INITIAL_LIMIT = TRAFFIC_RECENT_LIMIT;
const DETAIL_REFRESH_DEBOUNCE_MS = 200;
const DETAIL_CACHE_MAX = 50;

function compareTraffic(a: TrafficSummary, b: TrafficSummary, key: TrafficSortKey, dir: TrafficSortDir): number {
  const mult = dir === "asc" ? 1 : -1;
  let cmp = 0;
  switch (key) {
    case "id":
      cmp = a.id - b.id;
      break;
    case "time":
      cmp = a.time - b.time;
      break;
    case "size":
      // Sort by decoded body bytes (new backend), falling back to legacy `size`.
      cmp = trafficBodyBytes(a) - trafficBodyBytes(b);
      break;
    case "status":
      cmp = (a.status ?? -1) - (b.status ?? -1);
      break;
    case "duration_ms":
      cmp = (a.duration_ms ?? -1) - (b.duration_ms ?? -1);
      break;
    case "method":
      cmp = a.method.localeCompare(b.method);
      break;
    case "host":
      cmp = a.host.localeCompare(b.host);
      break;
    case "path":
      cmp = (a.path || a.url).localeCompare(b.path || b.url);
      break;
    case "mime":
      cmp = (a.mime ?? "").localeCompare(b.mime ?? "");
      break;
  }
  if (cmp === 0) cmp = a.id - b.id;
  return cmp * mult;
}

function cacheDetail(cache: Map<number, TrafficDetail>, detail: TrafficDetail) {
  cache.delete(detail.id);
  cache.set(detail.id, detail);
  while (cache.size > DETAIL_CACHE_MAX) {
    const oldestKey = cache.keys().next().value;
    if (oldestKey === undefined) break;
    cache.delete(oldestKey);
  }
}

export function TrafficPage() {
  const { activeProjectId } = useAppStore();
  const searchParams = useSearchParams();
  const urlSessionParam = searchParams.get("session_id");
  const initialUrlSession = urlSessionParam?.trim() || "";

  const [entries, setEntries] = React.useState<TrafficSummary[]>([]);
  const [initialLoading, setInitialLoading] = React.useState(true);
  const [loadError, setLoadError] = React.useState<string | null>(null);
  const [connectionState, setConnectionState] = React.useState<TrafficConnectionState>("connecting");

  const [paused, setPaused] = React.useState(false);
  const [bufferedCount, setBufferedCount] = React.useState(0);

  const [selectedId, setSelectedId] = React.useState<number | null>(null);
  const [detail, setDetail] = React.useState<TrafficDetail | null>(null);
  const [detailLoading, setDetailLoading] = React.useState(false);
  const [detailError, setDetailError] = React.useState<string | null>(null);

  const [query, setQuery] = React.useState("");
  const [methodFilter, setMethodFilter] = React.useState("all");
  const [statusFilter, setStatusFilter] = React.useState<TrafficStatusFilter>("all");
  const [sessionFilter, setSessionFilter] = React.useState(() => initialUrlSession || "all");
  const [projectFilter, setProjectFilter] = React.useState(PROJECT_FILTER_ACTIVE);
  const [ownerFilter, setOwnerFilter] = React.useState("all");
  const [vulnFilter, setVulnFilter] = React.useState<TrafficVulnFilter>("all");
  const [vulnCategoryFilter, setVulnCategoryFilter] = React.useState("all");
  const [browserStatus, setBrowserStatus] = React.useState<BrowserStatus | null>(null);
  const [hideStatic, setHideStatic] = React.useState(false);
  const [sortKey, setSortKey] = React.useState<TrafficSortKey>("id");
  const [sortDir, setSortDir] = React.useState<TrafficSortDir>("desc");
  const [clearing, setClearing] = React.useState(false);
  const [clearDialogOpen, setClearDialogOpen] = React.useState(false);
  const [detailTab, setDetailTab] = React.useState<TrafficDetailTab>("request");
  const projectId = resolveProjectFilterId(projectFilter, activeProjectId);
  const { items: vulnItems } = useTrafficVulns({ projectId });
  const vulnsByTraffic = React.useMemo(() => groupVulnsByTraffic(vulnItems), [vulnItems]);

  const pausedRef = React.useRef(false);
  const sessionFilterRef = React.useRef(initialUrlSession || "all");
  const projectFilterRef = React.useRef(projectFilter);
  const activeProjectIdRef = React.useRef(activeProjectId);
  activeProjectIdRef.current = activeProjectId;
  projectFilterRef.current = projectFilter;
  const ownerFilterRef = React.useRef("all");
  const lastUrlSessionRef = React.useRef(initialUrlSession);
  const pendingEventsRef = React.useRef<TrafficStreamEvent[]>([]);
  const selectedIdRef = React.useRef<number | null>(null);
  const detailCacheRef = React.useRef<Map<number, TrafficDetail>>(new Map());
  const detailAbortRef = React.useRef<AbortController | null>(null);
  const detailSeqRef = React.useRef(0);
  const detailRefreshTimerRef = React.useRef<number | null>(null);
  const initialLoadedRef = React.useRef(false);

  const fetchDetailIntoState = React.useCallback(async (id: number, silent: boolean) => {
    detailAbortRef.current?.abort();
    const controller = new AbortController();
    detailAbortRef.current = controller;
    const seq = ++detailSeqRef.current;

    try {
      const data = await fetchTrafficDetail(id, controller.signal);
      if (seq !== detailSeqRef.current || controller.signal.aborted) return;
      cacheDetail(detailCacheRef.current, data);
      if (selectedIdRef.current === id) {
        setDetail(data);
        setDetailError(null);
      }
    } catch (error) {
      if (isAbortError(error) || controller.signal.aborted || seq !== detailSeqRef.current) return;
      if (!silent && selectedIdRef.current === id) {
        setDetail(null);
        setDetailError(errorMessage(error));
      }
    } finally {
      if (seq === detailSeqRef.current && !controller.signal.aborted) setDetailLoading(false);
    }
  }, []);

  const scheduleSelectedDetailRefresh = React.useCallback(() => {
    if (detailRefreshTimerRef.current !== null) window.clearTimeout(detailRefreshTimerRef.current);
    detailRefreshTimerRef.current = window.setTimeout(() => {
      detailRefreshTimerRef.current = null;
      const id = selectedIdRef.current;
      if (id !== null) void fetchDetailIntoState(id, true);
    }, DETAIL_REFRESH_DEBOUNCE_MS);
  }, [fetchDetailIntoState]);

  const applyStreamEvents = React.useCallback(
    (events: TrafficStreamEvent[]) => {
      if (events.length === 0) return;
      let clearAll = false;
      const upserts = new Map<number, TrafficSummary>();
      // Live events arrive for every project; keep only entries inside the current project scope.
      const scopeValue = projectFilterRef.current;
      for (const ev of events) {
        if (ev.action === "clear") {
          clearAll = true;
          upserts.clear();
        } else if (ev.entry) {
          if (!projectFilterMatches(ev.entry.project_id, scopeValue, activeProjectIdRef.current)) continue;
          upserts.set(ev.entry.id, ev.entry);
        }
      }

      if (clearAll) {
        setEntries(upsertTrafficSummaries([], Array.from(upserts.values())));
        selectedIdRef.current = null;
        setSelectedId(null);
        setDetail(null);
        setDetailLoading(false);
        setDetailError(null);
        detailCacheRef.current.clear();
        detailSeqRef.current += 1;
        detailAbortRef.current?.abort();
        if (detailRefreshTimerRef.current !== null) {
          window.clearTimeout(detailRefreshTimerRef.current);
          detailRefreshTimerRef.current = null;
        }
        return;
      }

      const batch = Array.from(upserts.values());
      if (batch.length === 0) return;
      setEntries((prev) => upsertTrafficSummaries(prev, batch));

      const selId = selectedIdRef.current;
      if (selId !== null && upserts.has(selId)) {
        const updated = upserts.get(selId);
        if (updated) {
          const cached = detailCacheRef.current.get(selId);
          if (cached) cacheDetail(detailCacheRef.current, { ...cached, ...updated });
          setDetail((prev) => (prev && prev.id === selId ? { ...prev, ...updated } : prev));
          scheduleSelectedDetailRefresh();
        }
      }
    },
    [scheduleSelectedDetailRefresh],
  );

  // Supplement session filter options from browser pool instances (best-effort, once on mount).
  React.useEffect(() => {
    const controller = new AbortController();
    void getBrowserStatus(controller.signal)
      .then((status) => {
        if (!controller.signal.aborted) setBrowserStatus(status);
      })
      .catch(() => {
        // Older backend without instances — dropdown still aggregates session_ids from entries.
      });
    return () => controller.abort();
  }, []);

  // Initial REST snapshot + native EventSource stream (with reconnect resync).
  React.useEffect(() => {
    let disposed = false;
    let openedOnce = false;
    let sawError = false;

    const loadSnapshot = async (isResync: boolean) => {
      try {
        const activeSession = sessionFilterRef.current !== "all" ? sessionFilterRef.current : undefined;
        const activeOwner = ownerFilterRef.current !== "all" ? ownerFilterRef.current : undefined;
        const activeProject = resolveProjectFilterId(projectFilterRef.current, activeProjectIdRef.current);
        const data = await fetchTraffic({
          limit: INITIAL_LIMIT,
          session_id: activeSession,
          project_id: activeProject ?? undefined,
          owner: activeOwner,
        });
        if (disposed) return;
        setEntries((prev) => upsertTrafficSummaries(isResync ? prev : data.entries, isResync ? data.entries : prev));
        setLoadError(null);
      } catch (error) {
        if (disposed || isAbortError(error)) return;
        setLoadError(errorMessage(error));
        if (!isResync) {
          toast.error("加载流量失败", { description: errorMessage(error) });
        }
      } finally {
        if (!disposed && !initialLoadedRef.current) {
          initialLoadedRef.current = true;
          setInitialLoading(false);
        }
      }
    };

    void loadSnapshot(false);

    const disposeStream = openTrafficStream({
      onOpen: () => {
        if (disposed) return;
        setConnectionState("connected");
        // Resync after any reconnect (or first open after an initial connection failure).
        if (openedOnce || sawError) void loadSnapshot(true);
        openedOnce = true;
        sawError = false;
      },
      onError: () => {
        if (disposed) return;
        sawError = true;
        setConnectionState("reconnecting");
      },
      onEvent: (event) => {
        if (disposed) return;
        if (pausedRef.current) {
          pendingEventsRef.current.push(event);
          setBufferedCount(pendingEventsRef.current.length);
          return;
        }
        applyStreamEvents([event]);
      },
    });

    return () => {
      disposed = true;
      disposeStream();
      detailAbortRef.current?.abort();
      detailSeqRef.current += 1;
      if (detailRefreshTimerRef.current !== null) {
        window.clearTimeout(detailRefreshTimerRef.current);
        detailRefreshTimerRef.current = null;
      }
    };
  }, [applyStreamEvents]);

  const handleSelect = React.useCallback(
    (id: number) => {
      selectedIdRef.current = id;
      setSelectedId(id);
      if (detailRefreshTimerRef.current !== null) {
        window.clearTimeout(detailRefreshTimerRef.current);
        detailRefreshTimerRef.current = null;
      }
      const cached = detailCacheRef.current.get(id);
      if (cached) {
        setDetail(cached);
        setDetailError(null);
      } else {
        setDetail(null);
        setDetailError(null);
      }
      setDetailLoading(true);
      void fetchDetailIntoState(id, Boolean(cached));
    },
    [fetchDetailIntoState],
  );

  const handleCloseDetail = React.useCallback(() => {
    selectedIdRef.current = null;
    setSelectedId(null);
    setDetail(null);
    setDetailError(null);
    setDetailLoading(false);
    detailSeqRef.current += 1;
    detailAbortRef.current?.abort();
  }, []);

  const handleTogglePause = React.useCallback(() => {
    if (!pausedRef.current) {
      pausedRef.current = true;
      setPaused(true);
    } else {
      pausedRef.current = false;
      const buffered = pendingEventsRef.current.splice(0, pendingEventsRef.current.length);
      setBufferedCount(0);
      setPaused(false);
      if (buffered.length > 0) applyStreamEvents(buffered);
    }
  }, [applyStreamEvents]);

  const handleClear = React.useCallback(async () => {
    if (clearing) return;
    setClearing(true);
    try {
      await clearTraffic();
      pendingEventsRef.current = [];
      setBufferedCount(0);
      setEntries([]);
      selectedIdRef.current = null;
      setSelectedId(null);
      setDetail(null);
      setDetailError(null);
      setDetailLoading(false);
      detailCacheRef.current.clear();
      detailSeqRef.current += 1;
      detailAbortRef.current?.abort();
      setClearDialogOpen(false);
      toast.success("已清空流量记录");
    } catch (error) {
      if (error instanceof ApiError && error.status === 404) {
        toast.error("后端暂不支持清空流量接口", { description: error.message });
      } else {
        toast.error("清空失败", { description: errorMessage(error) });
      }
    } finally {
      setClearing(false);
    }
  }, [clearing]);

  const handleToggleSort = React.useCallback(
    (key: TrafficSortKey) => {
      if (key === sortKey) {
        setSortDir((dir) => (dir === "asc" ? "desc" : "asc"));
        return;
      }
      setSortKey(key);
      const numericKeys: TrafficSortKey[] = ["id", "time", "status", "size", "duration_ms"];
      setSortDir(numericKeys.includes(key) ? "desc" : "asc");
    },
    [sortKey],
  );

  const handleSessionFilterChange = React.useCallback((value: string) => {
    sessionFilterRef.current = value;
    setSessionFilter(value);
    // Pull matching entries from the backend with session_id (status stays client-side only).
    const activeOwner = ownerFilterRef.current !== "all" ? ownerFilterRef.current : undefined;
    const activeProject = resolveProjectFilterId(projectFilterRef.current, activeProjectIdRef.current);
    void fetchTraffic({
      limit: INITIAL_LIMIT,
      session_id: value !== "all" ? value : undefined,
      project_id: activeProject ?? undefined,
      owner: activeOwner,
    })
      .then((data) => {
        if (sessionFilterRef.current !== value) return;
        setEntries((prev) => upsertTrafficSummaries(prev, data.entries));
      })
      .catch(() => {
        // Local filtering still applies immediately to already-loaded entries.
      });
  }, []);

  const handleOwnerFilterChange = React.useCallback((value: string) => {
    ownerFilterRef.current = value;
    setOwnerFilter(value);
    const activeSession = sessionFilterRef.current !== "all" ? sessionFilterRef.current : undefined;
    const activeProject = resolveProjectFilterId(projectFilterRef.current, activeProjectIdRef.current);
    void fetchTraffic({
      limit: INITIAL_LIMIT,
      session_id: activeSession,
      project_id: activeProject ?? undefined,
      owner: value !== "all" ? value : undefined,
    })
      .then((data) => {
        if (ownerFilterRef.current !== value) return;
        setEntries((prev) => upsertTrafficSummaries(prev, data.entries));
      })
      .catch(() => {
        // Local filtering already applied.
      });
  }, []);

  // Project scope change: drop entries outside the new scope, clear the selection, and refetch.
  const handleProjectFilterChange = React.useCallback((value: string) => {
    projectFilterRef.current = value;
    setProjectFilter(value);
    // Prune rows that no longer match immediately (keeps in-scope rows until the snapshot lands,
    // avoiding an empty-state flash); the server snapshot below replaces them.
    setEntries((prev) =>
      prev.filter((entry) => projectFilterMatches(entry.project_id, value, activeProjectIdRef.current)),
    );
    selectedIdRef.current = null;
    setSelectedId(null);
    setDetail(null);
    setDetailError(null);
    detailCacheRef.current.clear();
    detailSeqRef.current += 1;
    detailAbortRef.current?.abort();
    void (async () => {
      const activeSession = sessionFilterRef.current !== "all" ? sessionFilterRef.current : undefined;
      const activeOwner = ownerFilterRef.current !== "all" ? ownerFilterRef.current : undefined;
      const activeProject = resolveProjectFilterId(value, activeProjectIdRef.current);
      try {
        const data = await fetchTraffic({
          limit: INITIAL_LIMIT,
          session_id: activeSession,
          project_id: activeProject ?? undefined,
          owner: activeOwner,
        });
        if (projectFilterRef.current !== value) return;
        setEntries((prev) => upsertTrafficSummaries(prev, data.entries));
        setLoadError(null);
      } catch (error) {
        if (projectFilterRef.current !== value || isAbortError(error)) return;
        setLoadError(errorMessage(error));
        toast.error("切换项目失败", { description: errorMessage(error) });
      }
    })();
  }, []);

  // Follow sidebar project switches while the filter token is «当前项目»: refetch the snapshot
  // under the new project (the SSE connection itself stays open and is filtered client-side).
  const prevActiveProjectRef = React.useRef(activeProjectId);
  React.useEffect(() => {
    if (prevActiveProjectRef.current === activeProjectId) return;
    prevActiveProjectRef.current = activeProjectId;
    if (projectFilterRef.current !== PROJECT_FILTER_ACTIVE) return;
    handleProjectFilterChange(PROJECT_FILTER_ACTIVE);
  }, [activeProjectId, handleProjectFilterChange]);

  // Apply URL `?session_id=` changes (initial value handled by state initializer above).
  React.useEffect(() => {
    const next = urlSessionParam?.trim() || "";
    if (next && next !== lastUrlSessionRef.current) {
      lastUrlSessionRef.current = next;
      handleSessionFilterChange(next);
    }
  }, [urlSessionParam, handleSessionFilterChange]);

  const resetFilters = React.useCallback(() => {
    setQuery("");
    setMethodFilter("all");
    setStatusFilter("all");
    setVulnFilter("all");
    setVulnCategoryFilter("all");
    setHideStatic(false);
    ownerFilterRef.current = "all";
    setOwnerFilter("all");
    if (projectFilterRef.current !== PROJECT_FILTER_ACTIVE) handleProjectFilterChange(PROJECT_FILTER_ACTIVE);
    handleSessionFilterChange("all");
  }, [handleProjectFilterChange, handleSessionFilterChange]);

  const sessionOptions = React.useMemo(() => {
    const set = new Set<string>();
    for (const entry of entries) {
      if (entry.session_id?.trim()) set.add(entry.session_id);
    }
    for (const inst of browserStatus?.instances ?? []) {
      if (inst.session_id?.trim()) set.add(inst.session_id);
    }
    if (sessionFilter !== "all") set.add(sessionFilter);
    return Array.from(set).sort();
  }, [entries, browserStatus, sessionFilter]);

  const ownerOptions = React.useMemo(() => {
    const set = new Set<string>();
    for (const entry of entries) {
      if (entry.owner?.trim()) set.add(entry.owner);
    }
    if (ownerFilter !== "all") set.add(ownerFilter);
    return Array.from(set).sort((a, b) => {
      if (a === "main") return -1;
      if (b === "main") return 1;
      return a.localeCompare(b);
    });
  }, [entries, ownerFilter]);

  const filteredEntries = React.useMemo(() => {
    const q = query.trim().toLowerCase();
    const list = entries.filter((entry) => {
      if (sessionFilter !== "all" && entry.session_id !== sessionFilter) return false;
      if (!projectFilterMatches(entry.project_id, projectFilter, activeProjectId)) return false;
      if (ownerFilter !== "all" && entry.owner !== ownerFilter) return false;
      if (q) {
        const wsTag = isWebSocketEntry(entry) ? " ws websocket" : "";
        const haystack = `${entry.url}\n${entry.path}\n${entry.method}${wsTag}\n${entry.host}`.toLowerCase();
        if (!haystack.includes(q)) return false;
      }
      if (methodFilter !== "all" && entry.method.toUpperCase() !== methodFilter) return false;
      if (statusFilter === "failed") {
        if (entry.state !== "failed") return false;
      } else if (statusFilter !== "all") {
        if (entry.state === "failed" || entry.status === null) return false;
        const classStart = Number(statusFilter[0]) * 100;
        if (entry.status < classStart || entry.status >= classStart + 100) return false;
      }
      if (hideStatic && isStaticTrafficEntry(entry)) return false;
      const linkedVulns = vulnsByTraffic.get(entry.id);
      if (vulnFilter === "untested") {
        if (linkedVulns && linkedVulns.length > 0) return false;
      } else if (vulnFilter !== "all") {
        if (!linkedVulns?.some((vuln) => vuln.verdict === vulnFilter)) return false;
      }
      if (vulnCategoryFilter !== "all") {
        if (!linkedVulns?.some((vuln) => vuln.category === vulnCategoryFilter)) return false;
      }
      return true;
    });
    list.sort((a, b) => compareTraffic(a, b, sortKey, sortDir));
    return list;
  }, [
    entries,
    query,
    methodFilter,
    statusFilter,
    sessionFilter,
    projectFilter,
    activeProjectId,
    ownerFilter,
    hideStatic,
    vulnFilter,
    vulnCategoryFilter,
    vulnsByTraffic,
    sortKey,
    sortDir,
  ]);

  const tableResetKey = `${query}\u0000${methodFilter}\u0000${statusFilter}\u0000${sessionFilter}\u0000${projectFilter}\u0000${activeProjectId ?? ""}\u0000${ownerFilter}\u0000${hideStatic}\u0000${vulnFilter}\u0000${vulnCategoryFilter}`;

  const clearSessionCount = React.useMemo(() => {
    const set = new Set<string>();
    for (const entry of entries) {
      if (entry.session_id?.trim()) set.add(entry.session_id.trim());
    }
    return set.size;
  }, [entries]);

  // 全部项目 / 未归属 views (and a page without an active project) show a project chip per row.
  const showProjectTags = projectFilter !== PROJECT_FILTER_ACTIVE || !activeProjectId;

  return (
    <div className="flex h-full min-h-0 flex-1 flex-col" data-testid="traffic-page">
      <TrafficToolbar
        totalCount={entries.length}
        filteredCount={filteredEntries.length}
        connectionState={connectionState}
        paused={paused}
        bufferedCount={bufferedCount}
        methodFilter={methodFilter}
        statusFilter={statusFilter}
        sessionFilter={sessionFilter}
        sessionOptions={sessionOptions}
        projectFilter={projectFilter}
        onProjectChange={handleProjectFilterChange}
        activeProjectId={activeProjectId}
        ownerFilter={ownerFilter}
        ownerOptions={ownerOptions}
        vulnFilter={vulnFilter}
        vulnCategoryFilter={vulnCategoryFilter}
        query={query}
        hideStatic={hideStatic}
        clearing={clearing}
        onMethodChange={setMethodFilter}
        onStatusChange={setStatusFilter}
        onSessionChange={handleSessionFilterChange}
        onOwnerChange={handleOwnerFilterChange}
        onVulnFilterChange={setVulnFilter}
        onVulnCategoryFilterChange={setVulnCategoryFilter}
        onQueryChange={setQuery}
        onHideStaticChange={setHideStatic}
        onTogglePause={handleTogglePause}
        onClear={() => setClearDialogOpen(true)}
      />

      {loadError && entries.length === 0 ? (
        <div
          className="shrink-0 border-b border-amber-500/25 bg-amber-500/10 px-4 py-1.5 text-xs text-amber-700 dark:text-amber-300"
          role="status"
          data-testid="traffic-load-warning"
        >
          加载历史流量失败：{loadError}（实时流仍在监听）
        </div>
      ) : null}

      <div className="flex min-h-0 flex-1 flex-col lg:flex-row">
        <div
          className={
            selectedId !== null
              ? "flex min-h-0 min-w-0 flex-none basis-[50%] flex-col max-lg:h-1/2 lg:flex-1 lg:basis-auto"
              : "flex min-h-0 min-w-0 flex-1 flex-col"
          }
        >
          <TrafficTable
            entries={filteredEntries}
            totalCount={entries.length}
            loading={initialLoading}
            selectedId={selectedId}
            sortKey={sortKey}
            sortDir={sortDir}
            resetKey={tableResetKey}
            vulnsByTraffic={vulnsByTraffic}
            showProjectTags={showProjectTags}
            onToggleSort={handleToggleSort}
            onSelect={handleSelect}
            onResetFilters={resetFilters}
          />
        </div>

        <div
          data-testid="traffic-detail-pane"
          className={
            selectedId !== null
              ? cn(
                  "flex min-h-0 min-w-0 flex-1 flex-col border-t bg-background lg:flex-none lg:border-t-0 lg:border-l",
                  detailTab === "repeater" ? "lg:w-[52%] xl:w-[56%]" : "lg:w-[38%] xl:w-[40%]",
                )
              : "hidden min-h-0 min-w-0 flex-col border-t bg-background lg:flex lg:w-[38%] lg:flex-none lg:border-t-0 lg:border-l xl:w-[40%]"
          }
        >
          <TrafficDetailPanel
            detail={detail}
            loading={detailLoading && !detail}
            error={detailError}
            vulns={detail ? vulnsByTraffic.get(detail.id) : undefined}
            onClose={handleCloseDetail}
            onOpenEntry={handleSelect}
            onTabChange={setDetailTab}
          />
        </div>
      </div>

      <Dialog
        open={clearDialogOpen}
        onOpenChange={(open) => {
          if (!clearing) setClearDialogOpen(open);
        }}
      >
        <DialogContent data-testid="traffic-clear-dialog" showCloseButton={false} className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2 text-base">
              <Trash2 className="size-4 text-destructive" aria-hidden="true" />
              清空全部流量？
            </DialogTitle>
            <DialogDescription className="space-y-2 text-xs leading-relaxed">
              <span className="block">
                此操作会
                <strong className="font-semibold text-destructive">永久清空所有会话</strong>
                的流量记录与 Repeater 重放记录（包括未在当前列表加载的历史记录），且
                <strong className="font-semibold">不可撤销</strong>。
              </span>
              <span className="block" data-testid="traffic-clear-summary">
                当前已加载 {entries.length} 条流量
                {clearSessionCount > 0 ? `（${clearSessionCount} 个会话）` : ""}。
              </span>
            </DialogDescription>
          </DialogHeader>
          <DialogFooter>
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => setClearDialogOpen(false)}
              disabled={clearing}
              data-testid="traffic-clear-cancel"
              className="h-8 text-xs"
            >
              取消
            </Button>
            <Button
              type="button"
              variant="destructive"
              size="sm"
              onClick={() => void handleClear()}
              disabled={clearing}
              data-testid="traffic-clear-confirm"
              className="h-8 gap-1.5 text-xs"
            >
              {clearing ? <Loader2 className="size-3.5 animate-spin" /> : <Trash2 className="size-3.5" />}
              {clearing ? "清空中…" : "确认清空"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
