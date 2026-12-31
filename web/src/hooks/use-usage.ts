"use client";

import * as React from "react";
import { isStaleScopeError } from "@/lib/api-scope";
import {
  fetchUsageFilters,
  fetchUsageOverview,
  fetchUsageRecords,
  resolveUsageQuery,
  type UsageFilters,
  type UsageOverview,
  type UsageQueryInput,
  type UsageRecordsPage,
  usageQuerySignature,
} from "@/lib/usage";
import { errorMessage, isAbortError } from "@/lib/utils";

/** Auto-refresh cadence while the page is visible (paused when the tab is hidden). */
export const USAGE_POLL_INTERVAL_MS = 15_000;

type LoadMode = "initial" | "query" | "records" | "background" | "manual";

export interface UseUsageOptions {
  input: UsageQueryInput;
  offset: number;
  limit: number;
  /** When false, requests are paused (e.g. invalid custom range) and the last data is kept. */
  enabled?: boolean;
  /** Called when the records offset should be rolled back/clamped to keep pagination consistent. */
  onOffsetRollback?: (offset: number) => void;
}

export interface UseUsageResult {
  overview: UsageOverview | null;
  records: UsageRecordsPage | null;
  filters: UsageFilters | null;
  /** True during the first load and whenever query-level filters change (drives skeletons). */
  loading: boolean;
  /** True while the records list is being fetched (pagination included). */
  recordsLoading: boolean;
  /** True while a manual refresh is in flight. */
  refreshing: boolean;
  /** Overview-level error (initial load / refresh). */
  error: string | null;
  /** Records-list error, kept separate so overview success + records failure stays visible. */
  recordsError: string | null;
  /** Non-null when `/api/usage/filters` failed to load (filter options degraded / keyword withheld). */
  filtersError: string | null;
  filtersLoading: boolean;
  /** Retry loading `/api/usage/filters` without reloading the usage data. */
  retryFilters: () => void;
  lastUpdatedAt: number | null;
  refresh: () => void;
}

export function useUsage({ input, offset, limit, enabled = true, onOffsetRollback }: UseUsageOptions): UseUsageResult {
  const [filters, setFilters] = React.useState<UsageFilters | null>(null);
  const [overview, setOverview] = React.useState<UsageOverview | null>(null);
  const [records, setRecords] = React.useState<UsageRecordsPage | null>(null);
  const [loading, setLoading] = React.useState(true);
  const [recordsLoading, setRecordsLoading] = React.useState(true);
  const [refreshing, setRefreshing] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);
  const [recordsError, setRecordsError] = React.useState<string | null>(null);
  const [filtersError, setFiltersError] = React.useState<string | null>(null);
  const [filtersLoading, setFiltersLoading] = React.useState(true);
  const [lastUpdatedAt, setLastUpdatedAt] = React.useState<number | null>(null);

  const inputRef = React.useRef(input);
  inputRef.current = input;
  const offsetRef = React.useRef(offset);
  offsetRef.current = offset;
  const limitRef = React.useRef(limit);
  limitRef.current = limit;
  const enabledRef = React.useRef(enabled);
  enabledRef.current = enabled;
  const onOffsetRollbackRef = React.useRef(onOffsetRollback);
  onOffsetRollbackRef.current = onOffsetRollback;

  const filtersRef = React.useRef<UsageFilters | null>(null);
  const mountedRef = React.useRef(true);
  const inFlightRef = React.useRef(false);
  const loadTokenRef = React.useRef(0);
  const overviewSeqRef = React.useRef(0);
  const recordsSeqRef = React.useRef(0);
  const filtersSeqRef = React.useRef(0);
  const lastGoodRecordsOffsetRef = React.useRef<number | null>(null);
  const overviewAbortRef = React.useRef<AbortController | null>(null);
  const recordsAbortRef = React.useRef<AbortController | null>(null);

  const querySig = usageQuerySignature(input, filters?.agents ?? [], filters !== null);
  const prevQuerySigRef = React.useRef<string | null>(null);
  const pausedRef = React.useRef(false);

  const runRef = React.useRef<(mode: LoadMode) => Promise<void>>(async () => {});

  const fetchFilters = React.useCallback(async (signal?: AbortSignal): Promise<void> => {
    const seq = ++filtersSeqRef.current;
    setFiltersLoading(true);
    try {
      const data = await fetchUsageFilters(signal);
      if (!mountedRef.current || seq !== filtersSeqRef.current || signal?.aborted) return;
      filtersRef.current = data;
      setFilters(data);
      setFiltersError(null);
    } catch (err) {
      if (!mountedRef.current || seq !== filtersSeqRef.current || signal?.aborted || isAbortError(err)) return;
      setFiltersError(errorMessage(err));
    } finally {
      if (mountedRef.current && seq === filtersSeqRef.current) setFiltersLoading(false);
    }
  }, []);

  runRef.current = async (mode: LoadMode) => {
    if (!enabledRef.current) return;
    const manual = mode === "manual";
    const background = mode === "background";
    const recordsOnly = mode === "records";

    if (background && (inFlightRef.current || document.visibilityState === "hidden")) return;
    if (manual) setRefreshing(true);

    const token = ++loadTokenRef.current;
    inFlightRef.current = true;

    if (mode === "initial" || mode === "query") {
      setLoading(true);
      setRecordsLoading(true);
    } else if (recordsOnly) {
      setRecordsLoading(true);
    }

    const currentFilters = filtersRef.current;
    const query = resolveUsageQuery(inputRef.current, currentFilters?.agents ?? [], Date.now(), {
      agentsKnown: currentFilters !== null,
    });
    const requestedScope = {
      projectId: query.project_id ?? null,
      sessionId: query.session_id ?? null,
      unassigned: query.unassigned === true,
    };
    const currentScope = () => {
      const latest = resolveUsageQuery(inputRef.current, filtersRef.current?.agents ?? [], Date.now(), {
        agentsKnown: filtersRef.current !== null,
      });
      return {
        projectId: latest.project_id ?? null,
        sessionId: latest.session_id ?? null,
        unassigned: latest.unassigned === true,
      };
    };
    const isStaleUsageError = (err: unknown): boolean => isStaleScopeError(err, requestedScope, currentScope());
    const requestOffset = offsetRef.current;
    const requestLimit = limitRef.current;
    if (mode === "initial" || mode === "query") {
      // Page changed alongside the query: no known-good offset until this query returns.
      lastGoodRecordsOffsetRef.current = null;
    }

    const loadOverview = async (): Promise<string | null> => {
      const seq = ++overviewSeqRef.current;
      overviewAbortRef.current?.abort();
      const controller = new AbortController();
      overviewAbortRef.current = controller;
      const shouldLoadFilters = mode === "initial" || manual || background || filtersRef.current === null;
      const filtersPromise = shouldLoadFilters ? fetchFilters(controller.signal) : Promise.resolve();
      try {
        const [data] = await Promise.all([fetchUsageOverview(query, controller.signal), filtersPromise]);
        if (!mountedRef.current || seq !== overviewSeqRef.current || controller.signal.aborted) return null;
        setOverview(data);
        return null;
      } catch (err) {
        if (!mountedRef.current || seq !== overviewSeqRef.current || controller.signal.aborted || isAbortError(err)) {
          return null;
        }
        // 403 from a superseded project/session scope: discard silently.
        if (isStaleUsageError(err)) return null;
        return errorMessage(err);
      }
    };

    const loadRecords = async (rollbackOnFailure: boolean): Promise<string | null> => {
      const seq = ++recordsSeqRef.current;
      recordsAbortRef.current?.abort();
      const controller = new AbortController();
      recordsAbortRef.current = controller;
      try {
        const data = await fetchUsageRecords(query, { offset: requestOffset, limit: requestLimit }, controller.signal);
        if (!mountedRef.current || seq !== recordsSeqRef.current || controller.signal.aborted) return null;
        setRecords(data);
        const safeLimit = Math.max(1, requestLimit);
        const maxOffset = data.total <= 0 ? 0 : Math.floor((data.total - 1) / safeLimit) * safeLimit;
        const effectiveOffset = Math.min(requestOffset, maxOffset);
        lastGoodRecordsOffsetRef.current = effectiveOffset;
        if (effectiveOffset !== requestOffset) {
          // The total shrank (e.g. the time window advanced): clamp to the last valid page.
          onOffsetRollbackRef.current?.(effectiveOffset);
        }
        return null;
      } catch (err) {
        if (!mountedRef.current || seq !== recordsSeqRef.current || controller.signal.aborted || isAbortError(err)) {
          return null;
        }
        // 403 from a superseded project/session scope: discard silently.
        if (isStaleUsageError(err)) return null;
        if (rollbackOnFailure) {
          // Keep the page that was actually rendered: roll back the offset the user just moved to.
          const lastGood = lastGoodRecordsOffsetRef.current ?? 0;
          if (lastGood !== requestOffset) {
            onOffsetRollbackRef.current?.(lastGood);
          }
        }
        return errorMessage(err);
      }
    };

    if (recordsOnly) {
      setRecordsError(null);
      const recordError = await loadRecords(true);
      if (!mountedRef.current || token !== loadTokenRef.current) return;
      inFlightRef.current = false;
      setRecordsError(recordError);
      if (!recordError) setLastUpdatedAt(Date.now());
      setRecordsLoading(false);
      setRefreshing(false);
      return;
    }

    const [overviewError, recordError] = await Promise.all([loadOverview(), loadRecords(false)]);
    if (!mountedRef.current || token !== loadTokenRef.current) return;
    inFlightRef.current = false;
    setError(overviewError);
    setRecordsError(recordError);
    if (!overviewError && !recordError) setLastUpdatedAt(Date.now());
    setLoading(false);
    setRecordsLoading(false);
    setRefreshing(false);
  };

  // Lifecycle: mount flag, 15s polling while visible, pause while hidden, abort on unmount.
  React.useEffect(() => {
    mountedRef.current = true;
    const tick = () => {
      if (document.visibilityState === "hidden" || !enabledRef.current) return;
      void runRef.current("background");
    };
    const intervalId = window.setInterval(tick, USAGE_POLL_INTERVAL_MS);
    const handleVisibility = () => {
      if (document.visibilityState === "visible") tick();
    };
    document.addEventListener("visibilitychange", handleVisibility);
    return () => {
      mountedRef.current = false;
      prevQuerySigRef.current = null;
      window.clearInterval(intervalId);
      document.removeEventListener("visibilitychange", handleVisibility);
      overviewAbortRef.current?.abort();
      recordsAbortRef.current?.abort();
    };
  }, []);

  // Query / pagination / enabled changes: a filter or time-range change reloads overview + records;
  // a page change only reloads records. The time window (from/to) is resolved fresh on each request.
  React.useEffect(() => {
    if (!enabled) {
      pausedRef.current = true;
      prevQuerySigRef.current = querySig;
      loadTokenRef.current += 1;
      inFlightRef.current = false;
      overviewSeqRef.current += 1;
      recordsSeqRef.current += 1;
      overviewAbortRef.current?.abort();
      recordsAbortRef.current?.abort();
      setLoading(false);
      setRecordsLoading(false);
      setRefreshing(false);
      setFiltersLoading(false);
      return;
    }
    const wasPaused = pausedRef.current;
    pausedRef.current = false;
    const prev = prevQuerySigRef.current;
    prevQuerySigRef.current = querySig;
    void offset;
    void limit;
    if (prev === null) void runRef.current("initial");
    else if (wasPaused || prev !== querySig) void runRef.current("query");
    else void runRef.current("records");
  }, [enabled, querySig, offset, limit]);

  const refresh = React.useCallback(() => {
    void runRef.current("manual");
  }, []);

  const retryFilters = React.useCallback(() => {
    void fetchFilters();
  }, [fetchFilters]);

  return {
    overview,
    records,
    filters,
    loading,
    recordsLoading,
    refreshing,
    error,
    recordsError,
    filtersError,
    filtersLoading,
    retryFilters,
    lastUpdatedAt,
    refresh,
  };
}
