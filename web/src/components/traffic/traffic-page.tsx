"use client";

import { Loader2, Trash2 } from "lucide-react";
import { useSearchParams } from "next/navigation";
import * as React from "react";
import { toast } from "sonner";
import { useAppStore } from "@/components/app-store";
import {
  isUnassignedFilter,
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
  normalizeTrafficSource,
  openTrafficStream,
  replaceTrafficSummaries,
  TRAFFIC_RECENT_LIMIT,
  type TrafficDetail,
  type TrafficListResponse,
  type TrafficSourceFilter,
  type TrafficStreamEvent,
  type TrafficStreamParams,
  type TrafficSummary,
  trafficBodyBytes,
  trafficEntryScope,
  trafficSourceMatchesQuery,
  upsertTrafficSummaries,
} from "@/lib/traffic";
import { cn, errorMessage, isAbortError } from "@/lib/utils";
import { groupVulnsByTraffic } from "@/lib/vulns";

const INITIAL_LIMIT = TRAFFIC_RECENT_LIMIT;
const DETAIL_REFRESH_DEBOUNCE_MS = 200;
const DETAIL_CACHE_MAX = 50;
const LIVE_EVENT_LOG_LIMIT = 2000;
/** Max SSE frames buffered while paused (overflow triggers a snapshot resync on resume). */
const MAX_PAUSED_EVENTS = 2000;
/** Grace after the last list change before a selected entry missing from the resync is dropped. */
const SELECTION_MISSING_GRACE_MS = 2500;

interface LoggedTrafficEvent {
  seq: number;
  clear?: boolean;
  entry?: TrafficSummary;
}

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
  const urlEntryParam = searchParams.get("entry");
  const urlEntryId = React.useMemo(() => {
    const raw = urlEntryParam?.trim() ?? "";
    if (!/^\d+$/.test(raw)) return null;
    const value = Number(raw);
    return Number.isSafeInteger(value) && value > 0 ? value : null;
  }, [urlEntryParam]);

  const [entries, setEntries] = React.useState<TrafficSummary[]>([]);
  // Latest list snapshot for resolving the ownership scope of a selected entry without
  // re-creating callbacks that only receive an id.
  const entriesScopeRef = React.useRef<TrafficSummary[]>(entries);
  entriesScopeRef.current = entries;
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
  // An explicit `?entry=` deep link wins over `?session_id=`: do not apply a conflicting session
  // filter that could hide the target entry (the detail pane + list head still show it).
  const [sessionFilter, setSessionFilter] = React.useState(() =>
    urlEntryId !== null ? "all" : initialUrlSession || "all",
  );
  const [projectFilter, setProjectFilter] = React.useState(PROJECT_FILTER_ACTIVE);
  const [ownerFilter, setOwnerFilter] = React.useState("all");
  const [sourceFilter, setSourceFilter] = React.useState<TrafficSourceFilter>("all");
  const [vulnFilter, setVulnFilter] = React.useState<TrafficVulnFilter>("all");
  const [vulnCategoryFilter, setVulnCategoryFilter] = React.useState("all");
  const [browserStatus, setBrowserStatus] = React.useState<BrowserStatus | null>(null);
  const [hideStatic, setHideStatic] = React.useState(false);
  const [sortKey, setSortKey] = React.useState<TrafficSortKey>("id");
  const [sortDir, setSortDir] = React.useState<TrafficSortDir>("desc");
  const [clearing, setClearing] = React.useState(false);
  const [clearDialogOpen, setClearDialogOpen] = React.useState(false);
  const [skippedCount, setSkippedCount] = React.useState(0);
  const [serverTotal, setServerTotal] = React.useState<number | null>(null);
  const [hasMoreServer, setHasMoreServer] = React.useState(false);
  const [knownSessions, setKnownSessions] = React.useState<Set<string>>(() => new Set());
  const [knownOwners, setKnownOwners] = React.useState<Set<string>>(() => new Set());
  const [detailTab, setDetailTab] = React.useState<TrafficDetailTab>("request");
  const projectId = resolveProjectFilterId(projectFilter, activeProjectId);
  const { items: vulnItems, error: vulnError } = useTrafficVulns({
    projectId: isUnassignedFilter(projectFilter) ? "unassigned" : projectId,
    sessionId: sessionFilter !== "all" ? sessionFilter : null,
  });
  const vulnsByTraffic = React.useMemo(() => groupVulnsByTraffic(vulnItems), [vulnItems]);

  const pausedRef = React.useRef(false);
  const sessionFilterRef = React.useRef(urlEntryId !== null ? "all" : initialUrlSession || "all");
  const projectFilterRef = React.useRef(projectFilter);
  const activeProjectIdRef = React.useRef(activeProjectId);
  activeProjectIdRef.current = activeProjectId;
  projectFilterRef.current = projectFilter;
  const ownerFilterRef = React.useRef("all");
  const sourceFilterRef = React.useRef<TrafficSourceFilter>("all");
  const lastUrlSessionRef = React.useRef(urlEntryId !== null ? "" : initialUrlSession);
  /** Last `?entry=` id applied to the selection (the address bar and `useSearchParams` may lag). */
  const entryHandledRef = React.useRef<number | null>(null);
  /** Id of an out-of-list deep-linked entry temporarily prepended to `entries` (removed on close). */
  const injectedDeepLinkRef = React.useRef<number | null>(null);
  const pendingEventsRef = React.useRef<TrafficStreamEvent[]>([]);
  const pendingOverflowRef = React.useRef(false);
  const resyncRef = React.useRef<(() => void) | null>(null);
  const selectedIdRef = React.useRef<number | null>(null);
  /** True when the current selection came from the loaded list (not an out-of-list deep link). */
  const selectedFromListRef = React.useRef(false);
  const detailCacheRef = React.useRef<Map<number, TrafficDetail>>(new Map());
  const detailAbortRef = React.useRef<AbortController | null>(null);
  const detailSeqRef = React.useRef(0);
  const detailInFlightRef = React.useRef<{ id: number; silent: boolean } | null>(null);
  const detailRefreshTimerRef = React.useRef<number | null>(null);
  const initialLoadedRef = React.useRef(false);
  const snapshotOkRef = React.useRef(false);
  const liveSeqRef = React.useRef(0);
  const liveLogRef = React.useRef<LoggedTrafficEvent[]>([]);

  /** Effective server-side scope key (session / owner / project); stale responses are dropped. */
  const currentScopeKey = React.useCallback(() => {
    const projectValue = projectFilterRef.current;
    const activeProject =
      projectValue === PROJECT_FILTER_ACTIVE
        ? activeProjectIdRef.current
        : resolveProjectFilterId(projectValue, activeProjectIdRef.current);
    return `${sessionFilterRef.current}\u0000${ownerFilterRef.current}\u0000${sourceFilterRef.current}\u0000${projectValue}\u0000${activeProject ?? ""}`;
  }, []);

  /** Server-side filter params shared by the snapshot fetch and the SSE stream subscription. */
  const streamScopeParams = React.useMemo<TrafficStreamParams>(() => {
    const params: TrafficStreamParams = {};
    if (sessionFilter !== "all") params.session_id = sessionFilter;
    if (ownerFilter !== "all") params.owner = ownerFilter;
    if (sourceFilter !== "all") params.source = sourceFilter;
    if (isUnassignedFilter(projectFilter)) {
      params.unassigned = true;
    } else {
      const scopedProject = resolveProjectFilterId(projectFilter, activeProjectId);
      if (scopedProject) params.project_id = scopedProject;
    }
    return params;
  }, [activeProjectId, ownerFilter, projectFilter, sessionFilter, sourceFilter]);

  const logLiveEvent = React.useCallback((item: { clear?: boolean; entry?: TrafficSummary }) => {
    liveLogRef.current.push({ seq: ++liveSeqRef.current, ...item });
    if (liveLogRef.current.length > LIVE_EVENT_LOG_LIMIT) {
      liveLogRef.current.splice(0, liveLogRef.current.length - LIVE_EVENT_LOG_LIMIT);
    }
  }, []);

  /**
   * Remember session / owner ids observed in any snapshot or live event so the filter dropdowns
   * keep offering values that are not present in the currently filtered list.
   */
  const rememberEntries = React.useCallback((list: TrafficSummary[]) => {
    setKnownSessions((prev) => {
      let next: Set<string> | null = null;
      for (const entry of list) {
        const sid = entry.session_id?.trim();
        if (!sid || prev.has(sid)) continue;
        if (!next) next = new Set(prev);
        next.add(sid);
      }
      return next ?? prev;
    });
    setKnownOwners((prev) => {
      let next: Set<string> | null = null;
      for (const entry of list) {
        const owner = entry.owner?.trim();
        if (!owner || prev.has(owner)) continue;
        if (!next) next = new Set(prev);
        next.add(owner);
      }
      return next ?? prev;
    });
  }, []);

  /**
   * Replace the list with a server snapshot and replay live SSE events that arrived while the
   * request was in flight. Replacing (not unioning) guarantees cleared / out-of-scope entries
   * cannot linger across resyncs or filter switches.
   */
  const replayLiveAfter = React.useCallback((base: TrafficSummary[], sinceSeq: number) => {
    let list = replaceTrafficSummaries(base);
    for (const logged of liveLogRef.current) {
      if (logged.seq <= sinceSeq) continue;
      if (logged.clear) {
        list = [];
      } else if (logged.entry) {
        list = upsertTrafficSummaries(list, [logged.entry]);
      }
    }
    return list;
  }, []);

  const applySnapshotData = React.useCallback(
    (data: TrafficListResponse, sinceSeq: number) => {
      const clearedAfterStart = liveLogRef.current.some((logged) => logged.seq > sinceSeq && logged.clear);
      // The backend scopes project / unassigned / session / owner; keep the snapshot as-is.
      const scoped = replayLiveAfter(data.entries, sinceSeq);
      rememberEntries(scoped);
      setEntries(scoped);
      if (clearedAfterStart) {
        setSkippedCount(0);
        setServerTotal(null);
        setHasMoreServer(false);
      } else {
        setSkippedCount(data.skipped ?? 0);
        setServerTotal(
          data.total ??
            (data.skipped !== undefined || data.hasMore !== undefined
              ? data.entries.length + (data.skipped ?? 0)
              : null),
        );
        setHasMoreServer(data.hasMore ?? (data.skipped ?? 0) > 0);
      }
      setLoadError(null);
      snapshotOkRef.current = true;
      // A snapshot (plus live events replayed after its start cursor) supersedes every paused
      // frame buffered so far: drop them so resuming cannot resurrect entries cleared meanwhile.
      if (pendingEventsRef.current.length > 0) {
        pendingEventsRef.current = [];
        setBufferedCount(0);
      }
    },
    [rememberEntries, replayLiveAfter],
  );

  const fetchDetailIntoState = React.useCallback(async (id: number, silent: boolean) => {
    // Never let a background (silent) refresh abort the in-flight initial/non-silent load of the
    // same entry: the initial response is authoritative and a silent failure keeps no error state.
    const inFlight = detailInFlightRef.current;
    if (silent && inFlight && !inFlight.silent && inFlight.id === id) {
      return;
    }
    detailAbortRef.current?.abort();
    const controller = new AbortController();
    detailAbortRef.current = controller;
    const seq = ++detailSeqRef.current;
    detailInFlightRef.current = { id, silent };

    try {
      // Scope the detail request to the entry's own project/session (backend enforces ownership).
      const summary = entriesScopeRef.current.find((e) => e.id === id);
      const scope = summary ? trafficEntryScope(summary) : undefined;
      const data = await fetchTrafficDetail(id, controller.signal, scope);
      if (seq !== detailSeqRef.current || controller.signal.aborted) return;
      cacheDetail(detailCacheRef.current, data);
      if (selectedIdRef.current === id) {
        setDetail(data);
        setDetailError(null);
      }
    } catch (error) {
      if (isAbortError(error) || controller.signal.aborted || seq !== detailSeqRef.current) return;
      if (selectedIdRef.current === id) {
        if (!silent) {
          setDetail(null);
          setDetailError(errorMessage(error));
        } else if (!detailCacheRef.current.has(id)) {
          // Silent refresh failed and there is no detail to fall back to: surface the error
          // instead of leaving a blank pane with a selected row.
          setDetailError(errorMessage(error));
        }
      }
    } finally {
      if (seq === detailSeqRef.current) {
        detailInFlightRef.current = null;
        if (!controller.signal.aborted) setDetailLoading(false);
      }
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

  /** Clear the selected entry + detail pane (aborting in-flight detail work). */
  const clearSelectedDetail = React.useCallback((opts?: { clearCache?: boolean }) => {
    selectedIdRef.current = null;
    selectedFromListRef.current = false;
    detailInFlightRef.current = null;
    setSelectedId(null);
    setDetail(null);
    setDetailError(null);
    setDetailLoading(false);
    detailSeqRef.current += 1;
    detailAbortRef.current?.abort();
    if (detailRefreshTimerRef.current !== null) {
      window.clearTimeout(detailRefreshTimerRef.current);
      detailRefreshTimerRef.current = null;
    }
    if (opts?.clearCache) detailCacheRef.current.clear();
  }, []);

  /**
   * Keep `?entry=<id>` in the live URL in sync with the current selection (without triggering a
   * Next navigation). Deep links therefore survive refresh / sharing, manual row selections
   * replace the param, and `null` removes it when the detail is explicitly closed or scoped out.
   */
  const syncEntryParam = React.useCallback((id: number | null) => {
    entryHandledRef.current = id;
    try {
      const url = new URL(window.location.href);
      const currentRaw = url.searchParams.get("entry");
      if (id === null) {
        if (currentRaw === null) return;
        url.searchParams.delete("entry");
      } else {
        const nextRaw = String(id);
        if (currentRaw === nextRaw) return;
        url.searchParams.set("entry", nextRaw);
      }
      const next = `${url.pathname}${url.search}${url.hash}`;
      const current = `${window.location.pathname}${window.location.search}${window.location.hash}`;
      if (next !== current) window.history.replaceState(window.history.state, "", next);
    } catch {
      // History API unavailable — ignore.
    }
  }, []);

  /**
   * Scope live events to the active filters and append them to the replay log. `log: false`
   * replays already-recorded frames that were buffered while paused.
   */
  const collectStreamEvents = React.useCallback(
    (events: TrafficStreamEvent[], log: boolean) => {
      let clearAll = false;
      const upserts = new Map<number, TrafficSummary>();
      // Live events arrive for every session/project/owner; keep only entries inside the current scope.
      const scopeValue = projectFilterRef.current;
      const sessionScope = sessionFilterRef.current;
      const ownerScope = ownerFilterRef.current;
      const sourceScope = sourceFilterRef.current;
      const projectScoped: TrafficSummary[] = [];
      for (const ev of events) {
        if (ev.action === "clear") {
          clearAll = true;
          upserts.clear();
          if (log) logLiveEvent({ clear: true });
        } else if (ev.entry) {
          const entry = ev.entry;
          if (!projectFilterMatches(entry.project_id, scopeValue, activeProjectIdRef.current)) continue;
          projectScoped.push(entry);
          if (sessionScope !== "all" && entry.session_id !== sessionScope) continue;
          if (ownerScope !== "all" && entry.owner !== ownerScope) continue;
          if (sourceScope !== "all" && normalizeTrafficSource(entry.source) !== sourceScope) continue;
          upserts.set(entry.id, entry);
          if (log) logLiveEvent({ entry });
        }
      }
      if (projectScoped.length > 0) rememberEntries(projectScoped);
      return { clearAll, upserts };
    },
    [logLiveEvent, rememberEntries],
  );

  const applyStreamEvents = React.useCallback(
    (events: TrafficStreamEvent[], opts?: { alreadyLogged?: boolean }) => {
      if (events.length === 0) return;
      const { clearAll, upserts } = collectStreamEvents(events, !opts?.alreadyLogged);

      if (clearAll) {
        // A `clear` frame is also emitted for scoped deletes and lagged-stream resync (`clear`
        // followed by per-entry `update` frames for the remaining snapshot). Treat it as a list
        // reset only: keep the selection/detail/cache/?entry= so an in-scope selection survives
        // the resync. A truly deleted entry is dropped by the delayed missing-selection check.
        setKnownSessions(new Set());
        setKnownOwners(new Set());
        setEntries(replaceTrafficSummaries(Array.from(upserts.values())));
        setSkippedCount(0);
        setServerTotal(null);
        setHasMoreServer(false);
        setLoadError(null);
        snapshotOkRef.current = true;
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
    [collectStreamEvents, scheduleSelectedDetailRefresh],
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

  // Initial REST snapshot + native EventSource stream (with reconnect resync). Re-runs whenever
  // the server-side scope changes so the stream is rebuilt with the same filter params.
  React.useEffect(() => {
    setConnectionState("connecting");
    // A fresh scope must not inherit the previous scope's snapshot/error state: otherwise a
    // failing initial snapshot for the new scope would skip the next-open resync and keep a
    // stale error banner forever.
    snapshotOkRef.current = false;
    pendingOverflowRef.current = false;
    setLoadError(null);
    // New scope: drop any buffered replay frames from the previous scope.
    if (pendingEventsRef.current.length > 0) {
      pendingEventsRef.current = [];
      setBufferedCount(0);
    }
    liveSeqRef.current = 0;
    liveLogRef.current = [];
    const snapshotController = new AbortController();
    let disposed = false;
    let openedOnce = false;
    let sawError = false;

    const loadSnapshot = async (isResync: boolean) => {
      const scopeKey = currentScopeKey();
      const sinceSeq = liveSeqRef.current;
      try {
        const data = await fetchTraffic({
          limit: INITIAL_LIMIT,
          ...streamScopeParams,
          signal: snapshotController.signal,
        });
        if (disposed || snapshotController.signal.aborted || currentScopeKey() !== scopeKey) return;
        applySnapshotData(data, sinceSeq);
      } catch (error) {
        if (disposed || snapshotController.signal.aborted || isAbortError(error) || currentScopeKey() !== scopeKey) {
          return;
        }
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

    const resync = () => {
      void loadSnapshot(true);
    };
    resyncRef.current = resync;
    void loadSnapshot(false);

    const disposeStream = openTrafficStream(
      {
        onOpen: () => {
          if (disposed) return;
          setConnectionState("connected");
          // Resync after any reconnect (or first open when the initial snapshot failed / is pending).
          if (openedOnce || sawError || !snapshotOkRef.current) void loadSnapshot(true);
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
            // Log the frame (scope-filtered) even though visible state stays frozen, so a
            // reconnect snapshot + replay supersedes it instead of letting a later resume
            // resurrect entries cleared while disconnected. The visible buffer is bounded;
            // overflow marks the resume path to resync from a snapshot instead.
            collectStreamEvents([event], true);
            if (!pendingOverflowRef.current) {
              if (pendingEventsRef.current.length < MAX_PAUSED_EVENTS) {
                pendingEventsRef.current.push(event);
                setBufferedCount(pendingEventsRef.current.length);
              } else {
                pendingEventsRef.current = [];
                pendingOverflowRef.current = true;
                setBufferedCount(0);
              }
            }
            return;
          }
          applyStreamEvents([event]);
        },
      },
      streamScopeParams,
    );

    return () => {
      disposed = true;
      snapshotController.abort();
      if (resyncRef.current === resync) resyncRef.current = null;
      disposeStream();
    };
  }, [applySnapshotData, applyStreamEvents, collectStreamEvents, currentScopeKey, streamScopeParams]);

  // Abort in-flight detail work only when leaving the page; the snapshot/stream effect above
  // intentionally re-runs on filter changes without disturbing the selected detail pane.
  React.useEffect(() => {
    return () => {
      detailAbortRef.current?.abort();
      detailSeqRef.current += 1;
      detailInFlightRef.current = null;
      if (detailRefreshTimerRef.current !== null) {
        window.clearTimeout(detailRefreshTimerRef.current);
        detailRefreshTimerRef.current = null;
      }
    };
  }, []);

  // A `clear` SSE frame (and a scoped list resync) clears the list while per-entry `update`
  // frames stream in afterwards. Drop a list-sourced selection only after it has stayed absent
  // from the list for a grace period after the last update, so a transient empty list during
  // resync never destroys the open detail / `?entry=` deep link. Selections injected from an
  // out-of-list `?entry=` deep link are kept until explicitly closed.
  React.useEffect(() => {
    const id = selectedId;
    if (id === null) return;
    if (!selectedFromListRef.current) return;
    if (entries.some((entry) => entry.id === id)) return;
    const timer = window.setTimeout(() => {
      if (selectedIdRef.current !== id || !selectedFromListRef.current) return;
      if (entriesScopeRef.current.some((entry) => entry.id === id)) return;
      clearSelectedDetail();
      syncEntryParam(null);
    }, SELECTION_MISSING_GRACE_MS);
    return () => window.clearTimeout(timer);
  }, [entries, selectedId, clearSelectedDetail, syncEntryParam]);

  const handleSelect = React.useCallback(
    (id: number) => {
      selectedIdRef.current = id;
      selectedFromListRef.current = entriesScopeRef.current.some((entry) => entry.id === id);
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
      syncEntryParam(id);
      void fetchDetailIntoState(id, Boolean(cached));
    },
    [fetchDetailIntoState, syncEntryParam],
  );

  const handleCloseDetail = React.useCallback(() => {
    clearSelectedDetail();
    syncEntryParam(null);
  }, [clearSelectedDetail, syncEntryParam]);

  const handleTogglePause = React.useCallback(() => {
    if (!pausedRef.current) {
      pausedRef.current = true;
      setPaused(true);
    } else {
      pausedRef.current = false;
      const buffered = pendingEventsRef.current.splice(0, pendingEventsRef.current.length);
      const overflow = pendingOverflowRef.current;
      pendingOverflowRef.current = false;
      setBufferedCount(0);
      setPaused(false);
      if (overflow) {
        // The paused frame buffer overflowed: resync from a server snapshot instead of applying
        // a partial frame list.
        resyncRef.current?.();
      } else if (buffered.length > 0) {
        // These frames were already recorded in the live log when they arrived while paused.
        applyStreamEvents(buffered, { alreadyLogged: true });
      }
    }
  }, [applyStreamEvents]);

  const handleClear = React.useCallback(async () => {
    if (clearing) return;
    setClearing(true);
    try {
      // The confirmation dialog promises a global clear that ignores current filters (BUG-08).
      await clearTraffic({ all: true });
      // Record the clear in the live log so an in-flight snapshot cannot resurrect cleared rows.
      logLiveEvent({ clear: true });
      pendingEventsRef.current = [];
      pendingOverflowRef.current = false;
      setBufferedCount(0);
      setEntries([]);
      setSkippedCount(0);
      setServerTotal(null);
      setHasMoreServer(false);
      setKnownSessions(new Set());
      setKnownOwners(new Set());
      setLoadError(null);
      snapshotOkRef.current = true;
      clearSelectedDetail({ clearCache: true });
      syncEntryParam(null);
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
  }, [clearSelectedDetail, clearing, logLiveEvent, syncEntryParam]);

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

  const handleSessionFilterChange = React.useCallback(
    (value: string) => {
      sessionFilterRef.current = value;
      setSessionFilter(value);
      // Drop out-of-scope rows immediately (keeps the count badge honest); the scoped main
      // effect rebuilds the stream and loads the matching snapshot.
      setEntries((prev) => (value === "all" ? prev : prev.filter((entry) => entry.session_id === value)));
      clearSelectedDetail();
      syncEntryParam(null);
    },
    [clearSelectedDetail, syncEntryParam],
  );

  const handleOwnerFilterChange = React.useCallback(
    (value: string) => {
      ownerFilterRef.current = value;
      setOwnerFilter(value);
      setEntries((prev) => (value === "all" ? prev : prev.filter((entry) => entry.owner === value)));
      clearSelectedDetail();
      syncEntryParam(null);
    },
    [clearSelectedDetail, syncEntryParam],
  );

  const handleSourceFilterChange = React.useCallback(
    (value: TrafficSourceFilter) => {
      sourceFilterRef.current = value;
      setSourceFilter(value);
      setEntries((prev) =>
        value === "all" ? prev : prev.filter((entry) => normalizeTrafficSource(entry.source) === value),
      );
      clearSelectedDetail();
      syncEntryParam(null);
    },
    [clearSelectedDetail, syncEntryParam],
  );

  // Project scope change: drop entries outside the new scope and clear the selection; the scoped
  // main effect rebuilds the stream and refetches the snapshot under the new project.
  const handleProjectFilterChange = React.useCallback(
    (value: string, opts?: { keepSelection?: boolean }) => {
      projectFilterRef.current = value;
      setProjectFilter(value);
      // Prune rows that no longer match immediately (keeps in-scope rows until the snapshot lands,
      // avoiding an empty-state flash); the server snapshot below replaces them.
      setEntries((prev) =>
        prev.filter((entry) => projectFilterMatches(entry.project_id, value, activeProjectIdRef.current)),
      );
      if (!opts?.keepSelection) {
        clearSelectedDetail({ clearCache: true });
        syncEntryParam(null);
      }
    },
    [clearSelectedDetail, syncEntryParam],
  );

  // Follow sidebar project switches while the filter token is «当前项目»: the scoped stream effect
  // rebuilds the SSE connection and snapshot under the new project.
  const prevActiveProjectRef = React.useRef(activeProjectId);
  React.useEffect(() => {
    const previous = prevActiveProjectRef.current;
    if (previous === activeProjectId) return;
    prevActiveProjectRef.current = activeProjectId;
    if (projectFilterRef.current !== PROJECT_FILTER_ACTIVE) return;
    // The store resolves the active project asynchronously on a cold page load: keep a
    // `?entry=` deep-link selection made before that resolution completed.
    let hasEntryParam = false;
    try {
      hasEntryParam = new URL(window.location.href).searchParams.has("entry");
    } catch {
      // History API unavailable — ignore.
    }
    const keepSelection = previous === null && (entryHandledRef.current !== null || hasEntryParam);
    handleProjectFilterChange(PROJECT_FILTER_ACTIVE, { keepSelection });
  }, [activeProjectId, handleProjectFilterChange]);

  // Apply URL `?session_id=` changes (initial value handled by state initializer above).
  React.useEffect(() => {
    // While an explicit `?entry=` deep link is active, a `?session_id=` filter must not hide it.
    if (urlEntryId !== null) return;
    const next = urlSessionParam?.trim() || "";
    if (next && next !== lastUrlSessionRef.current) {
      lastUrlSessionRef.current = next;
      handleSessionFilterChange(next);
    }
  }, [urlSessionParam, urlEntryId, handleSessionFilterChange]);

  // Deep link `?entry=<id>` (from the vulns page / JS intel): fetch and select that entry directly, even
  // when it is not part of the loaded page or current session filter.
  React.useEffect(() => {
    if (urlEntryId === null) {
      entryHandledRef.current = null;
      return;
    }
    if (entryHandledRef.current === urlEntryId) return;
    entryHandledRef.current = urlEntryId;
    handleSelect(urlEntryId);
  }, [urlEntryId, handleSelect]);

  // Keep the deep-linked entry at the head of the list only while it is the active selection and
  // absent from the server list. Closing the detail / clearing `?entry=` removes the injected row
  // again; an entry outside the active project scope is hidden from the filtered list and count.
  React.useEffect(() => {
    const shouldInject =
      urlEntryId !== null && selectedId === urlEntryId && detail !== null && detail.id === urlEntryId;
    const prevInjected = injectedDeepLinkRef.current;
    if (!shouldInject) {
      if (prevInjected !== null) {
        injectedDeepLinkRef.current = null;
        setEntries((list) =>
          list.some((entry) => entry.id === prevInjected) ? list.filter((entry) => entry.id !== prevInjected) : list,
        );
      }
      return;
    }
    if (entries.some((entry) => entry.id === detail.id)) {
      injectedDeepLinkRef.current = null;
      return;
    }
    injectedDeepLinkRef.current = detail.id;
    setEntries((prev) => (prev.some((entry) => entry.id === detail.id) ? prev : [detail, ...prev]));
  }, [urlEntryId, selectedId, detail, entries]);

  const resetFilters = React.useCallback(() => {
    setQuery("");
    setMethodFilter("all");
    setStatusFilter("all");
    sourceFilterRef.current = "all";
    setSourceFilter("all");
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
    for (const sid of knownSessions) set.add(sid);
    for (const entry of entries) {
      if (entry.session_id?.trim()) set.add(entry.session_id);
    }
    for (const inst of browserStatus?.instances ?? []) {
      if (inst.session_id?.trim()) set.add(inst.session_id);
    }
    if (sessionFilter !== "all") set.add(sessionFilter);
    return Array.from(set).sort();
  }, [entries, browserStatus, knownSessions, sessionFilter]);

  const ownerOptions = React.useMemo(() => {
    const set = new Set<string>();
    for (const owner of knownOwners) set.add(owner);
    for (const entry of entries) {
      if (entry.owner?.trim()) set.add(entry.owner);
    }
    if (ownerFilter !== "all") set.add(ownerFilter);
    return Array.from(set).sort((a, b) => {
      if (a === "main") return -1;
      if (b === "main") return 1;
      return a.localeCompare(b);
    });
  }, [entries, knownOwners, ownerFilter]);

  const hiddenDeepLinkId = React.useMemo(() => {
    const id = injectedDeepLinkRef.current;
    if (id === null) return null;
    const entry = entries.find((candidate) => candidate.id === id);
    if (!entry) return null;
    return projectFilterMatches(entry.project_id, projectFilter, activeProjectId) ? null : id;
  }, [entries, projectFilter, activeProjectId]);
  const listedTotalCount = entries.length - (hiddenDeepLinkId !== null ? 1 : 0);

  const filteredEntries = React.useMemo(() => {
    const q = query.trim().toLowerCase();
    const list = entries.filter((entry) => {
      if (entry.id === hiddenDeepLinkId) return false;
      if (sessionFilter !== "all" && entry.session_id !== sessionFilter) return false;
      if (ownerFilter !== "all" && entry.owner !== ownerFilter) return false;
      if (sourceFilter !== "all" && normalizeTrafficSource(entry.source) !== sourceFilter) return false;
      if (q) {
        const wsTag = isWebSocketEntry(entry) ? " ws websocket" : "";
        const haystack =
          `${entry.url}\n${entry.path}\n${entry.method}${wsTag}\n${entry.host}\n${entry.owner ?? ""}`.toLowerCase();
        if (!haystack.includes(q) && !trafficSourceMatchesQuery(entry.source, entry.owner, q)) return false;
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
    ownerFilter,
    sourceFilter,
    hideStatic,
    vulnFilter,
    vulnCategoryFilter,
    vulnsByTraffic,
    sortKey,
    sortDir,
    hiddenDeepLinkId,
  ]);

  const tableResetKey = `${query}\u0000${methodFilter}\u0000${statusFilter}\u0000${sessionFilter}\u0000${projectFilter}\u0000${activeProjectId ?? ""}\u0000${ownerFilter}\u0000${sourceFilter}\u0000${hideStatic}\u0000${vulnFilter}\u0000${vulnCategoryFilter}`;

  const clearSessionCount = React.useMemo(() => {
    const set = new Set<string>();
    for (const entry of entries) {
      if (entry.session_id?.trim()) set.add(entry.session_id.trim());
    }
    return set.size;
  }, [entries]);

  // 全部项目 / 未归属 views (and a page without an active project) show a project chip per row.
  const showProjectTags = projectFilter !== PROJECT_FILTER_ACTIVE || !activeProjectId;
  const hideDetailPane = listedTotalCount === 0 && selectedId === null && !initialLoading;

  return (
    <div className="flex h-full min-h-0 flex-1 flex-col" data-testid="traffic-page">
      <TrafficToolbar
        totalCount={listedTotalCount}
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
        sourceFilter={sourceFilter}
        vulnFilter={vulnFilter}
        vulnCategoryFilter={vulnCategoryFilter}
        query={query}
        hideStatic={hideStatic}
        clearing={clearing}
        skippedCount={skippedCount}
        serverTotal={serverTotal}
        hasMore={hasMoreServer}
        onMethodChange={setMethodFilter}
        onStatusChange={setStatusFilter}
        onSessionChange={handleSessionFilterChange}
        onOwnerChange={handleOwnerFilterChange}
        onSourceChange={handleSourceFilterChange}
        onVulnFilterChange={setVulnFilter}
        onVulnCategoryFilterChange={setVulnCategoryFilter}
        onQueryChange={setQuery}
        onHideStaticChange={setHideStatic}
        onTogglePause={handleTogglePause}
        onClear={() => setClearDialogOpen(true)}
      />

      {vulnError ? (
        <div
          className="shrink-0 border-b border-amber-500/25 bg-amber-500/10 px-4 py-2 text-xs text-amber-700 dark:text-amber-300"
          role="status"
          data-testid="traffic-vuln-error"
        >
          漏洞标注加载失败：{vulnError}
        </div>
      ) : null}

      {loadError ? (
        <div
          className="shrink-0 border-b border-amber-500/25 bg-amber-500/10 px-4 py-2 text-xs text-amber-700 dark:text-amber-300"
          role="status"
          data-testid="traffic-load-warning"
        >
          加载历史流量失败：{loadError}（实时流仍在监听{entries.length > 0 ? "；当前显示上次加载的数据" : ""}）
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
            totalCount={listedTotalCount}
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
            hideDetailPane
              ? "hidden"
              : selectedId !== null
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
              <Trash2 className="size-icon text-destructive" aria-hidden="true" />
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
                当前列表已加载 {entries.length} 条流量
                {clearSessionCount > 0 ? `（${clearSessionCount} 个会话）` : ""}
                {`；清空范围是后端全部会话（含未加载的历史记录），不受当前筛选影响。`}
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
              className="h-control-sm text-xs"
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
              className="h-control-sm gap-2 text-xs"
            >
              {clearing ? <Loader2 className="size-icon animate-spin" /> : <Trash2 className="size-icon" />}
              {clearing ? "清空中…" : "确认清空"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
