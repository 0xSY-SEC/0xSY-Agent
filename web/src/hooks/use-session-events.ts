"use client";

import * as React from "react";
import { openSessionEvents } from "@/lib/api";
import type { SseEvent } from "@/lib/types";
import { isAbortError, isRecord } from "@/lib/utils";

export type EventsConnectionState = "idle" | "connecting" | "connected" | "reconnecting";

/** Details of a mid-stream `hello { reset: true }` greeting requiring a full-history reconcile. */
export interface SessionResetInfo {
  sessionId: string;
  epoch: string | null;
  lastSeq: number | null;
}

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
  /**
   * Event callback. The hook captures the stream's own session id per connection and passes it
   * alongside the event so a stale stream from a previous session can be rejected by the page.
   */
  onEvent: (event: SseEvent, sessionId: string) => void;
  /** Called on every open — including reconnects — with the stream's session id. */
  onOpen?: (sessionId: string) => void;
  /**
   * Called when a `hello` frame with `reset: true` arrives after the first greeting of this
   * hook instance (broadcast lag / replay gap, or a non-contiguous resumed log). The consumer
   * should reconcile full session history; subsequent events are buffered until the returned
   * promise settles. Events at or below the greeting's `lastSeq` are treated as already covered
   * by the reconciled history and dropped; resolve `false` (or throw / omit the callback) to
   * fall back to applying every buffered event.
   */
  onReset?: (info: SessionResetInfo) => boolean | undefined | Promise<boolean | undefined>;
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
  onReset,
  onError,
}: UseSessionEventsOptions): { state: EventsConnectionState } {
  const [state, setState] = React.useState<EventsConnectionState>(sessionId ? "connecting" : "idle");
  const onEventRef = React.useRef(onEvent);
  const onOpenRef = React.useRef(onOpen);
  const onResetRef = React.useRef(onReset);
  const onErrorRef = React.useRef(onError);
  onEventRef.current = onEvent;
  onOpenRef.current = onOpen;
  onResetRef.current = onReset;
  onErrorRef.current = onError;

  React.useEffect(() => {
    // `generation` is a deliberate extra trigger: bumping it forces a fresh connection.
    void generation;
    if (!sessionId) {
      setState("idle");
      return;
    }

    const streamSessionId = sessionId;
    const controller = new AbortController();
    let cancelled = false;
    let attempt = 0;
    const liveOnly = initialSince === null;
    const cursorState = createEventCursor(initialSince);
    /** Greetings seen by this effect instance; the first one is a normal connect handshake. */
    let helloCount = 0;
    /** True while a mid-stream reset is being reconciled: events are queued, not forwarded. */
    let resetBuffering = false;
    let pendingReset: Promise<void> | null = null;
    /** Guards against a detached reset reconcile committing after an epoch restart/session end. */
    let resetGeneration = 0;
    const resetBuffer: Array<{ event: SseEvent; seq: number | null }> = [];
    setState("connecting");

    const dispatchAccepted = (event: SseEvent, seq: number | null): void => {
      if (cancelled) return;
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
      onEventRef.current(event, streamSessionId);
    };

    const runResetReconcile = async (hello: HelloFrameInfo, generation: number): Promise<void> => {
      let reconciled: boolean | undefined;
      if (!onResetRef.current) {
        reconciled = false;
      } else {
        try {
          reconciled = await onResetRef.current({
            sessionId: streamSessionId,
            epoch: hello.epoch ?? cursorState.epoch,
            lastSeq: hello.lastSeq,
          });
        } catch {
          reconciled = false;
        }
      }
      if (cancelled || generation !== resetGeneration) return;
      const resumeEpoch = hello.epoch ?? cursorState.epoch;
      if (reconciled === false) {
        // Reconcile unavailable / failed: fall back to splicing the recovered suffix onto the
        // existing timeline rather than dropping it (legacy behaviour).
        cursorState.cursor = 0;
        cursorState.cursorEpoch = resumeEpoch;
      } else if (hello.lastSeq !== null) {
        // The reconciled history snapshot already covers everything up to the greeting's tip;
        // only forward frames published after the reset.
        cursorState.cursor = hello.lastSeq;
        cursorState.cursorEpoch = resumeEpoch;
      } else {
        cursorState.cursor = 0;
        cursorState.cursorEpoch = resumeEpoch;
      }
      resetBuffering = false;
      const buffered = resetBuffer.splice(0, resetBuffer.length);
      for (const entry of buffered) {
        if (cancelled || generation !== resetGeneration) break;
        dispatchAccepted(entry.event, entry.seq);
      }
    };

    const connect = async (): Promise<void> => {
      while (!cancelled && !controller.signal.aborted) {
        // Per-attempt abort: lets a `hello` with a new backend epoch end this stream and
        // immediately reconnect from `since=0` with the new epoch.
        const attemptController = new AbortController();
        const onEffectAbort = () => attemptController.abort();
        controller.signal.addEventListener("abort", onEffectAbort, { once: true });
        let restartFromStart = false;
        try {
          await openSessionEvents(streamSessionId, {
            since: cursorState.cursor,
            epoch: cursorState.epoch,
            signal: attemptController.signal,
            onOpen: () => {
              if (cancelled || attemptController.signal.aborted) return;
              attempt = 0;
              setState("connected");
              onOpenRef.current?.(streamSessionId);
            },
            onEvent: (event, seq) => {
              if (cancelled || attemptController.signal.aborted) return;
              const hello = parseHelloFrame(event);
              if (hello) {
                const isFirstHello = helloCount === 0;
                helloCount += 1;
                const previousEpoch = cursorState.epoch;
                const epochChanged = hello.epoch !== null && previousEpoch !== null && hello.epoch !== previousEpoch;
                if (epochChanged) {
                  // The backend restarted (new epoch): our `since` belongs to the old event log.
                  // Reconnect from seq 0 so every new-epoch event is replayed, not just those
                  // after the stale cursor (and not skipped before replay starts).
                  applyHelloFrame(cursorState, hello, liveOnly);
                  restartFromStart = true;
                  resetGeneration += 1;
                  resetBuffering = false;
                  resetBuffer.length = 0;
                  pendingReset = null;
                  setState("connecting");
                  attemptController.abort();
                  return;
                }
                // A repeated greeting while a reset reconcile is running carries no new info.
                if (resetBuffering) return;
                if (!isFirstHello && hello.reset) {
                  // Mid-stream reset (receiver lagged past the ring buffer): the frames that
                  // follow are only a suffix — never splice them onto a timeline with a gap.
                  // Reconcile full history instead and buffer events until that settles.
                  applyHelloFrame(cursorState, hello, liveOnly);
                  resetBuffering = true;
                  const generation = ++resetGeneration;
                  const task = runResetReconcile(hello, generation);
                  let tracked: Promise<void> | null = null;
                  tracked = task.finally(() => {
                    if (pendingReset === tracked) pendingReset = null;
                  });
                  pendingReset = tracked;
                  return;
                }
                applyHelloFrame(cursorState, hello, liveOnly);
                return;
              }
              if (resetBuffering) {
                resetBuffer.push({ event, seq });
                return;
              }
              dispatchAccepted(event, seq);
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
        if (pendingReset) {
          // The backend may close the stream right after a reset greeting; let the reconcile
          // finish committing the resume cursor before reconnecting.
          await pendingReset;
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
