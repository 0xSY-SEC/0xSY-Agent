"use client";

import * as React from "react";
import { openSessionEvents } from "@/lib/api";
import type { SseEvent } from "@/lib/types";
import { isAbortError } from "@/lib/utils";

export type EventsConnectionState = "idle" | "connecting" | "connected" | "reconnecting";

export interface UseSessionEventsOptions {
  /** Active session id; `null` disconnects (draft / no session). */
  sessionId: string | null;
  /**
   * Cursor for the FIRST connection of a session: `0` replays all buffered events (freshly
   * created session), `null` connects live-only (existing session). Automatic reconnects always
   * resume from the last sequence number seen, so no event is lost or applied twice.
   */
  initialSince: number | null;
  /** Bump to force a fresh connection even when sessionId / initialSince are unchanged (retry). */
  generation?: number;
  onEvent: (event: SseEvent) => void;
  /** Called on every open — including reconnects. */
  onOpen?: () => void;
  onError?: (error: unknown) => void;
}

const RECONNECT_BASE_MS = 600;
const RECONNECT_MAX_MS = 8000;

function abortableSleep(ms: number, signal: AbortSignal): Promise<void> {
  return new Promise((resolve) => {
    if (signal.aborted) {
      resolve();
      return;
    }
    let timer = 0;
    const onAbort = () => {
      window.clearTimeout(timer);
      resolve();
    };
    timer = window.setTimeout(() => {
      signal.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    signal.addEventListener("abort", onAbort, { once: true });
  });
}

/**
 * Owns the single session-level event stream: connects when `sessionId` is known, disconnects on
 * session change / unmount, and transparently reconnects with exponential backoff using
 * `?since=<lastSeq>` so dropped connections replay missed events exactly once.
 */
export function useSessionEvents({
  sessionId,
  initialSince,
  generation = 0,
  onEvent,
  onOpen,
  onError,
}: UseSessionEventsOptions): { state: EventsConnectionState } {
  const [state, setState] = React.useState<EventsConnectionState>(sessionId ? "connecting" : "idle");
  const onEventRef = React.useRef(onEvent);
  const onOpenRef = React.useRef(onOpen);
  const onErrorRef = React.useRef(onError);
  onEventRef.current = onEvent;
  onOpenRef.current = onOpen;
  onErrorRef.current = onError;

  React.useEffect(() => {
    // `generation` is a deliberate extra trigger: bumping it forces a fresh connection.
    void generation;
    if (!sessionId) {
      setState("idle");
      return;
    }

    const controller = new AbortController();
    let cancelled = false;
    let attempt = 0;
    let cursor: number | null =
      initialSince !== null && Number.isFinite(initialSince) ? Math.max(0, Math.floor(initialSince)) : null;
    setState("connecting");

    const connect = async (): Promise<void> => {
      while (!cancelled && !controller.signal.aborted) {
        try {
          await openSessionEvents(sessionId, {
            since: cursor,
            signal: controller.signal,
            onOpen: () => {
              if (cancelled) return;
              attempt = 0;
              setState("connected");
              onOpenRef.current?.();
            },
            onEvent: (event, seq) => {
              if (cancelled) return;
              const nextSeq =
                typeof seq === "number" && Number.isFinite(seq)
                  ? seq
                  : typeof event.seq === "number" && Number.isFinite(event.seq)
                    ? event.seq
                    : null;
              if (nextSeq !== null) {
                // Replay overlap guard: never apply an event at or below the resume cursor twice.
                if (cursor !== null && nextSeq <= cursor) return;
                cursor = nextSeq;
              }
              onEventRef.current(event);
            },
          });
        } catch (error) {
          if (cancelled || controller.signal.aborted || isAbortError(error)) return;
          onErrorRef.current?.(error);
        }
        if (cancelled || controller.signal.aborted) return;

        // Stream closed or failed: reconnect with exponential backoff from the last seen seq.
        attempt += 1;
        setState("reconnecting");
        const delay = Math.min(RECONNECT_BASE_MS * 2 ** Math.min(attempt - 1, 4), RECONNECT_MAX_MS);
        await abortableSleep(delay, controller.signal);
      }
    };

    void connect();

    return () => {
      cancelled = true;
      controller.abort();
    };
  }, [sessionId, initialSince, generation]);

  return { state };
}
