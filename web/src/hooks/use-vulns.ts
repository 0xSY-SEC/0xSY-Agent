"use client";

import * as React from "react";
import { errorMessage, isAbortError } from "@/lib/utils";
import {
  fetchVulns,
  openVulnStream,
  reduceVulnStreamEvent,
  replaceVulnRecords,
  VULN_RECENT_LIMIT,
  type VulnRecord,
  type VulnStreamEvent,
} from "@/lib/vulns";

export type VulnConnState = "connecting" | "connected" | "reconnecting";

export interface UseTrafficVulnsOptions {
  /** Project scope for the snapshot + live events; `null`/omitted keeps every project. */
  projectId?: string | null;
}

export interface UseTrafficVulnsResult {
  items: VulnRecord[];
  connState: VulnConnState;
  loading: boolean;
  error: string | null;
  refresh: () => void;
}

/** Keep only live items that belong to the selected project (unknown ownership is kept). */
function streamItemMatches(item: VulnRecord, projectId: string | null): boolean {
  if (!projectId) return true;
  if (projectId === "unassigned") return item.project_id === undefined || item.project_id === null;
  return item.project_id === undefined || item.project_id === projectId;
}

interface LoggedVulnEvent {
  seq: number;
  event: VulnStreamEvent;
}

const LIVE_EVENT_LOG_LIMIT = 2000;

/**
 * Shared vulnerability annotations for the traffic page / chat traffic panel:
 * initial `GET /api/vulns?limit=500[&project_id=]` snapshot + `/api/vulns/stream` SSE subscription.
 * Reconciled by id; reconnects replace the snapshot (never union with stale rows) and replay any
 * live events that arrived while the snapshot request was in flight. Older backends (404) yield
 * an empty list. The SSE connection is shared across projects; events are filtered client-side
 * by `project_id`.
 */
export function useTrafficVulns(options?: UseTrafficVulnsOptions): UseTrafficVulnsResult {
  const projectId = options?.projectId?.trim() || null;
  const projectIdRef = React.useRef<string | null>(projectId);
  projectIdRef.current = projectId;

  const [items, setItems] = React.useState<VulnRecord[]>([]);
  const [connState, setConnState] = React.useState<VulnConnState>("connecting");
  const [loading, setLoading] = React.useState(true);
  const [error, setError] = React.useState<string | null>(null);
  const reloadRef = React.useRef<() => Promise<void>>(async () => {});
  const liveSeqRef = React.useRef(0);
  const liveLogRef = React.useRef<LoggedVulnEvent[]>([]);

  React.useEffect(() => {
    let disposed = false;
    let openedOnce = false;
    let sawError = false;
    let snapshotOk = false;

    const loadSnapshot = async () => {
      const scope = projectIdRef.current;
      const sinceSeq = liveSeqRef.current;
      try {
        const data = await fetchVulns({ limit: VULN_RECENT_LIMIT, project_id: scope ?? undefined });
        if (disposed || projectIdRef.current !== scope) return;
        // Always replace with the authoritative snapshot, then replay live events that arrived
        // after the request started so nothing is lost and deleted/expired rows cannot linger.
        let next = replaceVulnRecords(data.items);
        for (const logged of liveLogRef.current) {
          if (logged.seq <= sinceSeq) continue;
          next = reduceVulnStreamEvent(next, logged.event, {
            matches: (item) => streamItemMatches(item, scope),
          });
        }
        setItems(next);
        setError(null);
        snapshotOk = true;
      } catch (err) {
        if (disposed || isAbortError(err) || projectIdRef.current !== scope) return;
        setError(errorMessage(err));
      } finally {
        if (!disposed) setLoading(false);
      }
    };

    reloadRef.current = loadSnapshot;
    void loadSnapshot();

    const applyEvent = (event: VulnStreamEvent) => {
      if (disposed) return;
      liveLogRef.current.push({ seq: ++liveSeqRef.current, event });
      if (liveLogRef.current.length > LIVE_EVENT_LOG_LIMIT) {
        liveLogRef.current.splice(0, liveLogRef.current.length - LIVE_EVENT_LOG_LIMIT);
      }
      setItems((prev) =>
        reduceVulnStreamEvent(prev, event, {
          matches: (item) => streamItemMatches(item, projectIdRef.current),
        }),
      );
    };

    const disposeStream = openVulnStream({
      onOpen: () => {
        if (disposed) return;
        setConnState("connected");
        // Resync after any reconnect (or first open when the initial snapshot failed / is pending).
        if (openedOnce || sawError || !snapshotOk) void loadSnapshot();
        openedOnce = true;
        sawError = false;
      },
      onError: () => {
        if (disposed) return;
        sawError = true;
        setConnState("reconnecting");
      },
      onEvent: applyEvent,
    });

    return () => {
      disposed = true;
      reloadRef.current = async () => {};
      disposeStream();
    };
  }, []);

  // Project scope changes: drop stale rows and refetch the snapshot for the new scope.
  const firstProjectRunRef = React.useRef(true);
  React.useEffect(() => {
    // `projectId` is read through the ref inside the reload; reference it here so the effect reruns
    // (and the snapshot is refetched) whenever the scope changes.
    void projectId;
    if (firstProjectRunRef.current) {
      firstProjectRunRef.current = false;
      return;
    }
    liveLogRef.current = [];
    setLoading(true);
    setItems([]);
    void reloadRef.current();
  }, [projectId]);

  const refresh = React.useCallback(() => {
    void reloadRef.current();
  }, []);

  return { items, connState, loading, error, refresh };
}
