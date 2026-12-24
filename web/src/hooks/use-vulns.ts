"use client";

import * as React from "react";
import { errorMessage, isAbortError } from "@/lib/utils";
import {
  fetchVulns,
  openVulnStream,
  removeVulnRecord,
  upsertVulnRecords,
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
  return item.project_id === undefined || item.project_id === projectId;
}

/**
 * Shared vulnerability annotations for the traffic page / chat traffic panel:
 * initial `GET /api/vulns?limit=500[&project_id=]` snapshot + `/api/vulns/stream` SSE subscription.
 * Reconciled by id; reconnects resync the snapshot. Older backends (404) yield an empty list.
 * The SSE connection is shared across projects; events are filtered client-side by `project_id`.
 */
export function useTrafficVulns(options?: UseTrafficVulnsOptions): UseTrafficVulnsResult {
  const projectId = options?.projectId?.trim() || null;
  const projectIdRef = React.useRef<string | null>(projectId);
  projectIdRef.current = projectId;

  const [items, setItems] = React.useState<VulnRecord[]>([]);
  const [connState, setConnState] = React.useState<VulnConnState>("connecting");
  const [loading, setLoading] = React.useState(true);
  const [error, setError] = React.useState<string | null>(null);
  const reloadRef = React.useRef<(isResync: boolean) => Promise<void>>(async () => {});

  React.useEffect(() => {
    let disposed = false;
    let openedOnce = false;
    let sawError = false;

    const loadSnapshot = async (isResync: boolean) => {
      const scope = projectIdRef.current;
      try {
        const data = await fetchVulns({ limit: VULN_RECENT_LIMIT, project_id: scope ?? undefined });
        if (disposed || projectIdRef.current !== scope) return;
        setItems((prev) => upsertVulnRecords(isResync ? prev : data.items, isResync ? data.items : prev));
        setError(null);
      } catch (err) {
        if (disposed || isAbortError(err)) return;
        setError(errorMessage(err));
      } finally {
        if (!disposed) setLoading(false);
      }
    };

    reloadRef.current = loadSnapshot;
    void loadSnapshot(false);

    const applyEvent = (event: VulnStreamEvent) => {
      if (disposed) return;
      if (event.action === "clear") {
        setItems([]);
        return;
      }
      if (event.action === "delete" && event.id !== undefined) {
        setItems((prev) => removeVulnRecord(prev, event.id as number));
        return;
      }
      if ((event.action === "new" || event.action === "update") && event.item) {
        const item = event.item as VulnRecord;
        const scope = projectIdRef.current;
        if (!streamItemMatches(item, scope)) {
          // A record from another project changed; drop it if it was visible before.
          setItems((prev) => removeVulnRecord(prev, item.id));
          return;
        }
        setItems((prev) => upsertVulnRecords(prev, [item]));
      }
    };

    const disposeStream = openVulnStream({
      onOpen: () => {
        if (disposed) return;
        setConnState("connected");
        // Resync after any reconnect (or first open after an initial failure).
        if (openedOnce || sawError) void loadSnapshot(true);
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
    setLoading(true);
    setItems([]);
    void reloadRef.current(false);
  }, [projectId]);

  const refresh = React.useCallback(() => {
    void reloadRef.current(false);
  }, []);

  return { items, connState, loading, error, refresh };
}
