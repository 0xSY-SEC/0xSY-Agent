"use client";

import * as React from "react";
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
  error: string | null;
  lastUpdatedAt: number | null;
  refresh: () => void;
}

export function useUsage({ input, offset, limit }: UseUsageOptions): UseUsageResult {
  const [filters, setFilters] = React.useState<UsageFilters | null>(null);
  const [overview, setOverview] = React.useState<UsageOverview | null>(null);
  const [records, setRecords] = React.useState<UsageRecordsPage | null>(null);
  const [loading, setLoading] = React.useState(true);
  const [recordsLoading, setRecordsLoading] = React.useState(true);
  const [refreshing, setRefreshing] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);
  const [lastUpdatedAt, setLastUpdatedAt] = React.useState<number | null>(null);

  const inputRef = React.useRef(input);
  inputRef.current = input;
  const offsetRef = React.useRef(offset);
  offsetRef.current = offset;
  const limitRef = React.useRef(limit);
  limitRef.current = limit;

  const filtersRef = React.useRef<UsageFilters | null>(null);
  const mountedRef = React.useRef(true);
  const inFlightRef = React.useRef(false);
  const loadTokenRef = React.useRef(0);
  const overviewSeqRef = React.useRef(0);
  const recordsSeqRef = React.useRef(0);
  const overviewAbortRef = React.useRef<AbortController | null>(null);
  const recordsAbortRef = React.useRef<AbortController | null>(null);

  const querySig = usageQuerySignature(input, filters?.agents ?? []);
  const prevQuerySigRef = React.useRef<string | null>(null);

  const runRef = React.useRef<(mode: LoadMode) => Promise<void>>(async () => {});

  runRef.current = async (mode: LoadMode) => {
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

    const query = resolveUsageQuery(inputRef.current, filtersRef.current?.agents ?? [], Date.now());
    const requestOffset = offsetRef.current;
    const requestLimit = limitRef.current;

    const loadFilters = async (signal: AbortSignal, seq: number): Promise<void> => {
      try {
        const data = await fetchUsageFilters(signal);
        if (!mountedRef.current || seq !== overviewSeqRef.current || signal.aborted) return;
        filtersRef.current = data;
        setFilters(data);
      } catch {
        // Non-fatal: dropdown options still work from overview/records data.
      }
    };

    const loadOverview = async (): Promise<string | null> => {
      const seq = ++overviewSeqRef.current;
      overviewAbortRef.current?.abort();
      const controller = new AbortController();
      overviewAbortRef.current = controller;
      const filtersPromise =
        mode === "initial" || manual || background ? loadFilters(controller.signal, seq) : Promise.resolve();
      try {
        const [data] = await Promise.all([fetchUsageOverview(query, controller.signal), filtersPromise]);
        if (!mountedRef.current || seq !== overviewSeqRef.current || controller.signal.aborted) return null;
        setOverview(data);
        return null;
      } catch (err) {
        if (!mountedRef.current || seq !== overviewSeqRef.current || controller.signal.aborted || isAbortError(err)) {
          return null;
        }
        return errorMessage(err);
      }
    };

    const loadRecords = async (): Promise<string | null> => {
      const seq = ++recordsSeqRef.current;
      recordsAbortRef.current?.abort();
      const controller = new AbortController();
      recordsAbortRef.current = controller;
      try {
        const data = await fetchUsageRecords(query, { offset: requestOffset, limit: requestLimit }, controller.signal);
        if (!mountedRef.current || seq !== recordsSeqRef.current || controller.signal.aborted) return null;
        setRecords(data);
        return null;
      } catch (err) {
        if (!mountedRef.current || seq !== recordsSeqRef.current || controller.signal.aborted || isAbortError(err)) {
          return null;
        }
        return errorMessage(err);
      }
    };

    if (recordsOnly) {
      const recordError = await loadRecords();
      if (!mountedRef.current || token !== loadTokenRef.current) return;
      inFlightRef.current = false;
      setError(recordError);
      if (!recordError) setLastUpdatedAt(Date.now());
      setRecordsLoading(false);
      setRefreshing(false);
      return;
    }

    const [overviewError, recordError] = await Promise.all([loadOverview(), loadRecords()]);
    if (!mountedRef.current || token !== loadTokenRef.current) return;
    inFlightRef.current = false;
    const nextError = overviewError ?? recordError;
    setError(nextError);
    if (!nextError) setLastUpdatedAt(Date.now());
    setLoading(false);
    setRecordsLoading(false);
    setRefreshing(false);
  };

  // Lifecycle: mount flag, 15s polling while visible, pause while hidden, abort on unmount.
  React.useEffect(() => {
    mountedRef.current = true;
    const tick = () => {
      if (document.visibilityState === "hidden") return;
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

  // Query / pagination changes: filter or time-range change reloads overview + records; a page
  // change only reloads records. The time window (from/to) is resolved fresh on every request.
  React.useEffect(() => {
    const prev = prevQuerySigRef.current;
    prevQuerySigRef.current = querySig;
    void offset;
    void limit;
    if (prev === null) void runRef.current("initial");
    else if (prev !== querySig) void runRef.current("query");
    else void runRef.current("records");
  }, [querySig, offset, limit]);

  const refresh = React.useCallback(() => {
    void runRef.current("manual");
  }, []);

  return {
    overview,
    records,
    filters,
    loading,
    recordsLoading,
    refreshing,
    error,
    lastUpdatedAt,
    refresh,
  };
}
