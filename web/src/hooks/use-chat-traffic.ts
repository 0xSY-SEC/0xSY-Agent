"use client";

import * as React from "react";
import {
  fetchTraffic,
  openTrafficStream,
  type TrafficStreamEvent,
  type TrafficSummary,
  upsertTrafficSummaries,
} from "@/lib/traffic";

export type ChatTrafficConnState = "connecting" | "connected" | "reconnecting";

/**
 * Page-level shared traffic stream + list for the chat page: one dedicated
 * `/api/traffic/stream` EventSource per chat page (independent of the session `/events` stream),
 * kept alive while the panel is closed so the header count badge updates in real time.
 */
export function useChatTraffic(): { entries: TrafficSummary[]; connState: ChatTrafficConnState } {
  const [entries, setEntries] = React.useState<TrafficSummary[]>([]);
  const [connState, setConnState] = React.useState<ChatTrafficConnState>("connecting");

  React.useEffect(() => {
    let disposed = false;
    let openedOnce = false;
    let sawError = false;

    const loadSnapshot = async (isResync: boolean) => {
      try {
        const data = await fetchTraffic({ limit: 500 });
        if (disposed) return;
        setEntries((prev) => upsertTrafficSummaries(isResync ? prev : data.entries, isResync ? data.entries : prev));
      } catch {
        // Stream still delivers live entries even if initial snapshot fails.
      }
    };

    void loadSnapshot(false);

    const applyEvents = (events: TrafficStreamEvent[]) => {
      if (disposed || events.length === 0) return;
      let clearAll = false;
      const upserts = new Map<number, TrafficSummary>();
      for (const ev of events) {
        if (ev.action === "clear") {
          clearAll = true;
          upserts.clear();
        } else if (ev.entry) {
          upserts.set(ev.entry.id, ev.entry);
        }
      }
      if (clearAll) {
        setEntries(upsertTrafficSummaries([], Array.from(upserts.values())));
        return;
      }
      if (upserts.size > 0) setEntries((prev) => upsertTrafficSummaries(prev, Array.from(upserts.values())));
    };

    const disposeStream = openTrafficStream({
      onOpen: () => {
        if (disposed) return;
        setConnState("connected");
        if (openedOnce || sawError) void loadSnapshot(true);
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
