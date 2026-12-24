"use client";

import * as React from "react";
import {
  fetchTraffic,
  openTrafficStream,
  replaceTrafficSummaries,
  type TrafficStreamEvent,
  type TrafficSummary,
  upsertTrafficSummaries,
} from "@/lib/traffic";

export type ChatTrafficConnState = "connecting" | "connected" | "reconnecting";

interface LoggedTrafficEvent {
  seq: number;
  event: TrafficStreamEvent;
}

const LIVE_EVENT_LOG_LIMIT = 2000;

/**
 * Page-level shared traffic stream + list for the chat page: one dedicated
 * `/api/traffic/stream` EventSource per chat page (independent of the session `/events` stream),
 * kept alive while the panel is closed so the header count badge updates in real time.
 */
export function useChatTraffic(): { entries: TrafficSummary[]; connState: ChatTrafficConnState } {
  const [entries, setEntries] = React.useState<TrafficSummary[]>([]);
  const [connState, setConnState] = React.useState<ChatTrafficConnState>("connecting");
  const liveSeqRef = React.useRef(0);
  const liveLogRef = React.useRef<LoggedTrafficEvent[]>([]);

  React.useEffect(() => {
    let disposed = false;
    let openedOnce = false;
    let sawError = false;
    let snapshotOk = false;

    const loadSnapshot = async () => {
      const sinceSeq = liveSeqRef.current;
      try {
        const data = await fetchTraffic({ limit: 500 });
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
        snapshotOk = true;
      } catch {
        // Stream still delivers live entries even if initial snapshot fails.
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

    const disposeStream = openTrafficStream({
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
    });

    return () => {
      disposed = true;
      disposeStream();
    };
  }, []);

  return { entries, connState };
}
