"use client";

import * as React from "react";
import { isStaleScopeError } from "@/lib/api-scope";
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
  /** Session scope for the snapshot + live events; `null`/omitted keeps every session. */
  sessionId?: string | null;
}

export interface UseTrafficVulnsResult {
  items: VulnRecord[];
  connState: VulnConnState;
  loading: boolean;
  error: string | null;
  refresh: () => void;
}

/** Keep only live items that belong to the selected project/session. */
function streamItemMatches(item: VulnRecord, projectId: string | null, sessionId: string | null): boolean {
  if (sessionId && item.session_id !== sessionId) return false;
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
 * an empty list. The stream is opened with the same project scope as the snapshot so the backend
 * filters live events server-side; the client-side `matches` check stays as a second guard.
 */
export function useTrafficVulns(options?: UseTrafficVulnsOptions): UseTrafficVulnsResult {
  const projectId = options?.projectId?.trim() || null;
  const sessionId = options?.sessionId?.trim() || null;
  const projectIdRef = React.useRef<string | null>(projectId);
  projectIdRef.current = projectId;
  const sessionIdRef = React.useRef<string | null>(sessionId);
  sessionIdRef.current = sessionId;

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
    // The effect re-runs whenever the project scope changes: drop rows / buffered live events of
    // the previous scope so they cannot flash or be replayed into the new snapshot.
    liveLogRef.current = [];
    setLoading(true);
    setItems([]);
    setError(null);

    const loadSnapshot = async () => {
      const scope = projectIdRef.current;
      const sessionScope = sessionIdRef.current;
      const sinceSeq = liveSeqRef.current;
      try {
        const data = await fetchVulns({
          limit: VULN_RECENT_LIMIT,
          project_id: scope ?? undefined,
          session_id: sessionScope ?? undefined,
        });
        if (disposed || projectIdRef.current !== scope || sessionIdRef.current !== sessionScope) return;
        // Always replace with the authoritative snapshot, then replay live events that arrived
        // after the request started so nothing is lost and deleted/expired rows cannot linger.
        let next = replaceVulnRecords(data.items);
        for (const logged of liveLogRef.current) {
          if (logged.seq <= sinceSeq) continue;
          next = reduceVulnStreamEvent(next, logged.event, {
            matches: (item) => streamItemMatches(item, scope, sessionScope),
          });
        }
        setItems(next);
        setError(null);
        snapshotOk = true;
      } catch (err) {
        if (disposed || isAbortError(err) || projectIdRef.current !== scope || sessionIdRef.current !== sessionScope) {
          return;
        }
        // 403 from a superseded project/session scope: discard silently.
        if (
          isStaleScopeError(
            err,
            { projectId: scope, sessionId: sessionScope },
            { projectId: projectIdRef.current, sessionId: sessionIdRef.current },
          )
        ) {
          return;
        }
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
          matches: (item) => streamItemMatches(item, projectIdRef.current, sessionIdRef.current),
        }),
      );
    };

    const disposeStream = openVulnStream(
      {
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
      },
      { project_id: projectId, session_id: sessionId },
    );

    return () => {
      disposed = true;
      reloadRef.current = async () => {};
      disposeStream();
    };
  }, [projectId, sessionId]);

  const refresh = React.useCallback(() => {
    void reloadRef.current();
  }, []);

  return { items, connState, loading, error, refresh };
}
