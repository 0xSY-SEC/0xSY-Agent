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

export interface UseTrafficVulnsResult {
  items: VulnRecord[];
  connState: VulnConnState;
  loading: boolean;
  error: string | null;
  refresh: () => void;
}

/**
 * Shared vulnerability annotations for the traffic page / chat traffic panel:
 * initial `GET /api/vulns?limit=500` snapshot + `/api/vulns/stream` SSE subscription.
 * Reconciled by id; reconnects resync the snapshot. Older backends (404) yield an empty list.
 */
export function useTrafficVulns(): UseTrafficVulnsResult {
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
      try {
        const data = await fetchVulns({ limit: VULN_RECENT_LIMIT });
        if (disposed) return;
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
        setItems((prev) => upsertVulnRecords(prev, [event.item as VulnRecord]));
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

  const refresh = React.useCallback(() => {
    void reloadRef.current(false);
  }, []);

  return { items, connState, loading, error, refresh };
}
