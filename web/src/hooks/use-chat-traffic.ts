"use client";

import * as React from "react";
import {
  fetchTraffic,
  openTrafficStream,
  replaceTrafficSummaries,
  type TrafficStreamEvent,
  type TrafficStreamParams,
  type TrafficSummary,
  trafficStreamUrl,
  upsertTrafficSummaries,
} from "@/lib/traffic";
import { errorMessage, isAbortError } from "@/lib/utils";

export type ChatTrafficConnState = "connecting" | "connected" | "reconnecting";

interface LoggedTrafficEvent {
  seq: number;
  event: TrafficStreamEvent;
}

const LIVE_EVENT_LOG_LIMIT = 2000;

/**
 * Scope for the chat traffic stream: either a bare session id or explicit `/api/traffic/stream`
 * filter params. An empty scope does not connect (the backend's unfiltered stream would leak
 * other sessions'/projects' traffic summaries).
 */
export type ChatTrafficScope = TrafficStreamParams | string | null | undefined;

function normalizeChatTrafficScope(scope: ChatTrafficScope): TrafficStreamParams {
  if (typeof scope === "string") {
    const sessionId = scope.trim();
    return sessionId ? { session_id: sessionId } : {};
  }
  return scope ?? {};
}

/**
 * Page-level shared traffic stream + list for the chat page: one dedicated
 * `/api/traffic/stream` EventSource per chat page (independent of the session `/events` stream),
 * scoped server-side to the current session/filter params. The stream only runs while the traffic
 * panel is open or already-known traffic exists, so a chat page without traffic does not hold an
 * extra same-origin SSE connection. Session/filter changes rebuild the stream for the new scope.
 */
export function useChatTraffic(
  enabled = true,
  scope?: ChatTrafficScope,
): { entries: TrafficSummary[]; connState: ChatTrafficConnState; error: string | null } {
  const [entries, setEntries] = React.useState<TrafficSummary[]>([]);
  const [connState, setConnState] = React.useState<ChatTrafficConnState>("connecting");
  const [error, setError] = React.useState<string | null>(null);
  const [keepAlive, setKeepAlive] = React.useState(false);
  const liveSeqRef = React.useRef(0);
  const liveLogRef = React.useRef<LoggedTrafficEvent[]>([]);

  const { session_id, project_id, unassigned, owner, source, q, method, status, host } =
    normalizeChatTrafficScope(scope);
  const streamParams = React.useMemo<TrafficStreamParams>(
    () => ({ session_id, project_id, unassigned, owner, source, q, method, status, host }),
    [session_id, project_id, unassigned, owner, source, q, method, status, host],
  );
  const hasScope = trafficStreamUrl(streamParams) !== "/api/traffic/stream";
  const scopeKey = trafficStreamUrl(streamParams);
  const scopeKeyRef = React.useRef(scopeKey);
  scopeKeyRef.current = scopeKey;
  const shouldConnect = (enabled || keepAlive) && hasScope;

  // Keep the stream alive after the panel closes while traffic entries exist, so the header
  // count badge keeps updating; drop it once traffic is cleared and the panel is closed.
  React.useEffect(() => {
    setKeepAlive(entries.length > 0);
  }, [entries.length]);

  // No scope (e.g. a brand-new chat without a session id): never attach to the legacy global
  // stream; drop entries from the previous scope.
  React.useEffect(() => {
    if (hasScope) return;
    liveSeqRef.current = 0;
    liveLogRef.current = [];
    setEntries([]);
    setError(null);
  }, [hasScope]);

  React.useEffect(() => {
    if (!shouldConnect) return;
    setConnState("connecting");
    setError(null);
    const requestedScopeKey = scopeKey;
    // Scope changed: discard the previous scope's replay log so events cannot leak across scopes.
    liveSeqRef.current = 0;
    liveLogRef.current = [];
    let disposed = false;
    let openedOnce = false;
    let sawError = false;
    let snapshotOk = false;

    const loadSnapshot = async () => {
      const sinceSeq = liveSeqRef.current;
      try {
        const data = await fetchTraffic({ ...streamParams, limit: 500 });
        if (disposed) return;
        // Replace (never union) so cleared / expired entries disappear, then replay live events
        // that arrived while the snapshot request was in flight.
        let next = replaceTrafficSummaries(data.entries);
        for (const logged of liveLogRef.current) {
          if (logged.seq <= sinceSeq) continue;
          const ev = logged.event;
          if (ev.action === "clear") {
            next = [];
            continue;
          }
          if (ev.entry) next = upsertTrafficSummaries(next, [ev.entry]);
        }
        setEntries(next);
        setError(null);
        snapshotOk = true;
      } catch (err) {
        // Stream still delivers live entries even if initial snapshot fails; surface a current
        // scope's 400/403 reason instead of silently showing an empty list.
        if (disposed || isAbortError(err) || scopeKeyRef.current !== requestedScopeKey) return;
        setError(errorMessage(err));
      }
    };

    void loadSnapshot();

    const applyEvents = (events: TrafficStreamEvent[]) => {
      if (disposed || events.length === 0) return;
      let clearAll = false;
      const upserts = new Map<number, TrafficSummary>();
      for (const ev of events) {
        liveLogRef.current.push({ seq: ++liveSeqRef.current, event: ev });
        if (ev.action === "clear") {
          clearAll = true;
          upserts.clear();
        } else if (ev.entry) {
          upserts.set(ev.entry.id, ev.entry);
        }
      }
      if (liveLogRef.current.length > LIVE_EVENT_LOG_LIMIT) {
        liveLogRef.current.splice(0, liveLogRef.current.length - LIVE_EVENT_LOG_LIMIT);
      }
      if (clearAll) {
        setEntries(replaceTrafficSummaries(Array.from(upserts.values())));
        return;
      }
      if (upserts.size > 0) setEntries((prev) => upsertTrafficSummaries(prev, Array.from(upserts.values())));
    };

    const disposeStream = openTrafficStream(
      {
        onOpen: () => {
          if (disposed) return;
          setConnState("connected");
          if (openedOnce || sawError || !snapshotOk) void loadSnapshot();
          openedOnce = true;
          sawError = false;
        },
        onError: () => {
          if (disposed) return;
          sawError = true;
          setConnState("reconnecting");
        },
        onEvent: (event) => {
          if (disposed) return;
          applyEvents([event]);
        },
      },
      streamParams,
    );

    return () => {
      disposed = true;
      disposeStream();
    };
  }, [shouldConnect, streamParams, scopeKey]);

  return { entries, connState, error };
}
