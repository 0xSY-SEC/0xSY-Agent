"use client";

import * as React from "react";
import { openSessionEvents } from "@/lib/api";
import type { SseEvent } from "@/lib/types";
import { isAbortError, isRecord } from "@/lib/utils";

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

/** Server greeting frame: identifies the event-log epoch and the seq cursor to resume from. */
export interface HelloFrameInfo {
  epoch: string | null;
  lastSeq: number | null;
  reset: boolean;
}

function parseHelloFrame(event: unknown): HelloFrameInfo | null {
  if (!isRecord(event) || event.type !== "hello") return null;
  const rawEpoch = event.epoch;
  const epoch = typeof rawEpoch === "string" && rawEpoch.trim() ? rawEpoch.trim() : null;
  let lastSeq: number | null = null;
  for (const key of ["last_seq", "lastSeq", "seq"]) {
    const value = event[key];
    const numeric =
      typeof value === "number" ? value : typeof value === "string" && value.trim() !== "" ? Number(value) : Number.NaN;
    if (Number.isFinite(numeric) && numeric >= 0) {
      lastSeq = Math.floor(numeric);
      break;
    }
  }
  return { epoch, lastSeq, reset: event.reset === true };
}

/**
 * Pure cursor bookkeeping for the session event stream. Tracks the server `epoch` alongside the
 * resume `seq` so a backend restart (new epoch) or an explicit `hello.reset` rewinds the cursor to
 * the greeting's `last_seq` instead of dropping all new-epoch events as "already seen".
 */
export interface EventCursorState {
  cursor: number | null;
  epoch: string | null;
  cursorEpoch: string | null;
}

export function createEventCursor(initialSince: number | null): EventCursorState {
  const initial = initialSince !== null && Number.isFinite(initialSince) ? Math.max(0, Math.floor(initialSince)) : null;
  return { cursor: initial, epoch: null, cursorEpoch: null };
}

/** Apply a `hello` greeting: returns true when the frame was a greeting (never forwarded). */
export function applyHelloFrame(state: EventCursorState, hello: HelloFrameInfo, liveOnly: boolean): boolean {
  const epochChanged = hello.epoch !== null && state.epoch !== null && hello.epoch !== state.epoch;
  const reset = hello.reset || epochChanged;
  if (hello.epoch !== null) state.epoch = hello.epoch;
  if (reset) {
    // New epoch / expired `since`: drop the stale cursor to the start of the log. Rewinding to
    // `last_seq` instead would swallow the replayed frames that follow this greeting (their
    // seq <= last_seq) as "already seen". The hook additionally reconnects with `since=0` on an
    // epoch change so the whole new-epoch log is replayed rather than filtered by the old cursor.
    state.cursor = 0;
    state.cursorEpoch = hello.epoch ?? state.epoch;
    return true;
  }
  if (state.cursorEpoch === null) state.cursorEpoch = hello.epoch ?? state.epoch;
  if (liveOnly && state.cursor === null && hello.lastSeq !== null) {
    // Live-only first connect: start deduping at the server's current tip so a reconnect resumes
    // with `?since=<last_seq>` and replays events missed while disconnected.
    state.cursor = hello.lastSeq;
    state.cursorEpoch = hello.epoch ?? state.epoch;
  }
  return true;
}

/** Returns true when `seq` is new for the current epoch (and advances the cursor). */
export function acceptEventSeq(state: EventCursorState, seq: number): boolean {
  // Dedupe only within the same epoch; after an epoch change/reset the cursor was rewound already.
  const sameEpoch = state.cursorEpoch === null || state.epoch === null || state.cursorEpoch === state.epoch;
  if (state.cursor !== null && seq <= state.cursor && sameEpoch) return false;
  state.cursor = seq;
  state.cursorEpoch = state.epoch;
  return true;
}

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
    const liveOnly = initialSince === null;
    const cursorState = createEventCursor(initialSince);
    setState("connecting");

    const connect = async (): Promise<void> => {
      while (!cancelled && !controller.signal.aborted) {
        // Per-attempt abort: lets a `hello` with a new backend epoch end this stream and
        // immediately reconnect from `since=0` with the new epoch.
        const attemptController = new AbortController();
        const onEffectAbort = () => attemptController.abort();
        controller.signal.addEventListener("abort", onEffectAbort, { once: true });
        let restartFromStart = false;
        try {
          await openSessionEvents(sessionId, {
            since: cursorState.cursor,
            epoch: cursorState.epoch,
            signal: attemptController.signal,
            onOpen: () => {
              if (cancelled || attemptController.signal.aborted) return;
              attempt = 0;
              setState("connected");
              onOpenRef.current?.();
            },
            onEvent: (event, seq) => {
              if (cancelled || attemptController.signal.aborted) return;
              const hello = parseHelloFrame(event);
              if (hello) {
                const previousEpoch = cursorState.epoch;
                const epochChanged = hello.epoch !== null && previousEpoch !== null && hello.epoch !== previousEpoch;
                applyHelloFrame(cursorState, hello, liveOnly);
                if (epochChanged) {
                  // The backend restarted (new epoch): our `since` belongs to the old event log.
                  // Reconnect from seq 0 so every new-epoch event is replayed, not just those
                  // after the stale cursor (and not skipped before replay starts).
                  restartFromStart = true;
                  setState("connecting");
                  attemptController.abort();
                }
                return;
              }
              const nextSeq =
                typeof seq === "number" && Number.isFinite(seq)
                  ? seq
                  : typeof event.seq === "number" && Number.isFinite(event.seq)
                    ? event.seq
                    : null;
              if (nextSeq !== null) {
                // Replay overlap guard: never apply an event at or below the resume cursor twice.
                if (!acceptEventSeq(cursorState, nextSeq)) return;
              }
              onEventRef.current(event);
            },
          });
        } catch (error) {
          if (cancelled || controller.signal.aborted) return;
          if (!restartFromStart) {
            if (isAbortError(error)) return;
            onErrorRef.current?.(error);
          }
        } finally {
          controller.signal.removeEventListener("abort", onEffectAbort);
        }
        if (cancelled || controller.signal.aborted) return;
        if (restartFromStart) continue;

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
