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
  /** Owning project id of the session (sent as `?project_id=` on the events stream). */
  projectId?: string | null;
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
/** Bounds for events buffered while a mid-stream reset reconcile is in flight. */
const RESET_BUFFER_MAX_EVENTS = 1000;
const RESET_BUFFER_MAX_BYTES = 4 * 1024 * 1024;
/** Consecutive snapshot reconciles allowed after buffer overflow before applying the tail. */
const RESET_RECONCILE_MAX_PASSES = 3;

/**
 * Events that carry state no later snapshot can rebuild incrementally: permission cards, run
 * start/end, errors. While a reset reconcile is in flight they are kept even when the bulk
 * delta buffer overflows, so a lagging stream never loses a `done` behind a burst of text.
 */
const RESET_PINNED_EVENT_TYPES = new Set<string>([
  "permission_request",
  "permission_resolved",
  "run_start",
  "done",
  "error",
]);

/** Bounded number of pinned (non-delta) events kept across an overflow; newest win. */
const RESET_PINNED_MAX_EVENTS = 200;

function isResetPinnedEvent(event: SseEvent): boolean {
  return RESET_PINNED_EVENT_TYPES.has(event.type);
}

function estimateEventBytes(event: SseEvent): number {
  try {
    return JSON.stringify(event).length * 2;
  } catch {
    return 1024;
  }
}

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

function resolveEventSeq(event: SseEvent, seq: number | null): number | null {
  if (typeof seq === "number" && Number.isFinite(seq)) return seq;
  const inline = (event as { seq?: unknown }).seq;
  return typeof inline === "number" && Number.isFinite(inline) ? inline : null;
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

export interface SessionEventStreamParams {
  sessionId: string;
  projectId?: string | null;
  initialSince: number | null;
  /** Transport; `openSessionEvents` from `lib/api` in the app, a scripted one in tests. */
  openSessionEvents: typeof openSessionEvents;
  setState: (state: EventsConnectionState) => void;
  /** Callbacks are read through getters so the stream always uses the latest render's handlers. */
  onEvent: () => UseSessionEventsOptions["onEvent"];
  onOpen: () => UseSessionEventsOptions["onOpen"];
  onReset: () => UseSessionEventsOptions["onReset"];
  onError: () => UseSessionEventsOptions["onError"];
}

/**
 * React-free core of `useSessionEvents`: opens the session event stream, applies the hello /
 * epoch / reset bookkeeping and reconnects with back-off until the returned disposer is called.
 * Split out so the protocol logic can be unit-tested without a DOM.
 */
export function createSessionEventStream(params: SessionEventStreamParams): () => void {
  const streamSessionId = params.sessionId;
  const initialSince = params.initialSince;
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
  /** Non-delta control events kept across overflows (permission / run lifecycle / errors). */
  const resetPinned: Array<{ event: SseEvent; seq: number | null }> = [];
  let resetBufferBytes = 0;
  let resetBufferOverflow = false;
  /** Highest event seq observed while buffering a reset, used to resume after an overflow retry. */
  let maxBufferedSeq: number | null = null;
  /** Set when a backend restart invalidated the local state: the next connect must reconcile. */
  let needsReconcileAfterRestart = false;
  params.setState("connecting");

  const clearResetBuffers = () => {
    resetBuffer.length = 0;
    resetPinned.length = 0;
    resetBufferBytes = 0;
    resetBufferOverflow = false;
    maxBufferedSeq = null;
  };

  const dispatchAccepted = (event: SseEvent, seq: number | null): void => {
    if (cancelled) return;
    const nextSeq = resolveEventSeq(event, seq);
    if (nextSeq !== null) {
      // Replay overlap guard: never apply an event at or below the resume cursor twice.
      if (!acceptEventSeq(cursorState, nextSeq)) return;
    }
    params.onEvent()(event, streamSessionId);
  };

  const runResetReconcile = async (initialHello: HelloFrameInfo, generation: number): Promise<void> => {
    const hello = initialHello;
    let pass = 0;
    /**
     * Cursor floor for events dropped by an overflow. It is only committed after a snapshot
     * taken *after* that overflow succeeds (the snapshot of the overflowed pass predates them).
     */
    let overflowCursorFloor: number | null = null;
    for (;;) {
      pass += 1;
      resetBufferOverflow = false;
      resetBuffer.length = 0;
      resetBufferBytes = 0;
      let reconciled: boolean | undefined;
      if (!params.onReset()) {
        reconciled = false;
      } else {
        try {
          reconciled = await params.onReset()?.({
            sessionId: streamSessionId,
            epoch: hello.epoch ?? cursorState.epoch,
            lastSeq: hello.lastSeq,
          });
        } catch {
          reconciled = false;
        }
      }
      if (cancelled || generation !== resetGeneration) return;
      const snapshotSucceeded = reconciled !== false;
      if (resetBufferOverflow) {
        // Events overflowed the bounded buffer while the snapshot was in flight. Remember how
        // far the dropped stream reached; the cursor may only advance past it once a later
        // snapshot taken after the overflow succeeds. Pinned control events arrived after that
        // snapshot, so the floor stops before the oldest of them — otherwise dedupe drops them.
        const overflowSeq = maxBufferedSeq ?? 0;
        const firstPinnedSeq = resetPinned.length > 0 ? resetPinned[0].seq : null;
        const limit = firstPinnedSeq !== null ? Math.min(overflowSeq, firstPinnedSeq - 1) : overflowSeq;
        overflowCursorFloor = Math.max(overflowCursorFloor ?? 0, limit);
        if (pass < RESET_RECONCILE_MAX_PASSES) continue;
        // Last allowed pass still overflowed: do not jump ahead with events still in the
        // buffer — they could include a `done` / `permission_request` the snapshot in hand
        // predates. Force one final snapshot after every buffered event; only its success
        // authorizes advancing the cursor over them.
        const finalCoveredSeq = maxBufferedSeq ?? 0;
        let finalSucceeded = false;
        const onReset = params.onReset();
        if (onReset) {
          try {
            finalSucceeded =
              (await onReset({
                sessionId: streamSessionId,
                epoch: hello.epoch ?? cursorState.epoch,
                lastSeq: finalCoveredSeq,
              })) !== false;
          } catch {
            finalSucceeded = false;
          }
        }
        if (cancelled || generation !== resetGeneration) return;
        const resumeEpoch = hello.epoch ?? cursorState.epoch;
        cursorState.cursor = finalSucceeded
          ? Math.max(finalCoveredSeq, hello.lastSeq ?? 0, overflowCursorFloor ?? 0)
          : 0;
        cursorState.cursorEpoch = resumeEpoch;
        break;
      }
      const resumeEpoch = hello.epoch ?? cursorState.epoch;
      if (!snapshotSucceeded) {
        // Reconcile unavailable / failed: never skip buffered events; replay from the start and
        // let each accepted event advance the cursor to the highest actually applied seq.
        cursorState.cursor = 0;
        cursorState.cursorEpoch = resumeEpoch;
      } else if (overflowCursorFloor !== null) {
        // This snapshot started after the previous pass overflowed, so it covers the dropped
        // events up to the recorded floor (plus everything up to the greeting's archived tip).
        cursorState.cursor = Math.max(overflowCursorFloor, hello.lastSeq ?? 0);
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
      break;
    }
    resetBuffering = false;
    const buffered = resetBuffer.splice(0, resetBuffer.length);
    resetBufferBytes = 0;
    // Control events rescued from an overflow are forwarded after the tail (ordered by seq).
    const pinned = resetPinned.splice(0, resetPinned.length);
    for (const entry of [...buffered, ...pinned]) {
      if (cancelled || generation !== resetGeneration) break;
      dispatchAccepted(entry.event, entry.seq);
    }
  };

  const startResetReconcile = (hello: HelloFrameInfo): void => {
    resetBuffering = true;
    clearResetBuffers();
    const generation = ++resetGeneration;
    const tracked: Promise<void> = runResetReconcile(hello, generation).finally(() => {
      if (pendingReset === tracked) pendingReset = null;
    });
    pendingReset = tracked;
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
        await params.openSessionEvents(streamSessionId, {
          projectId: params.projectId,
          since: cursorState.cursor,
          epoch: cursorState.epoch,
          signal: attemptController.signal,
          onOpen: () => {
            if (cancelled || attemptController.signal.aborted) return;
            attempt = 0;
            params.setState("connected");
            params.onOpen?.()?.(streamSessionId);
          },
          onEvent: (event, seq) => {
            if (cancelled || attemptController.signal.aborted) return;
            const hello = parseHelloFrame(event);
            if (hello) {
              const isFirstHello = helloCount === 0;
              helloCount += 1;
              const previousEpoch = cursorState.epoch;
              const epochChanged = hello.epoch !== null && previousEpoch !== null && hello.epoch !== previousEpoch;
              if (isFirstHello) {
                if (needsReconcileAfterRestart || hello.reset) {
                  // Greeting that invalidates the local cursor: after a backend restart
                  // (detected by the epoch comparison of an earlier connection) or when the
                  // server itself flags the resume position as unusable. Align the page with
                  // the current process state (running flag, approvals, timeline) first.
                  needsReconcileAfterRestart = false;
                  applyHelloFrame(cursorState, hello, liveOnly);
                  startResetReconcile(hello);
                  return;
                }
                // Normal connect handshake.
                applyHelloFrame(cursorState, hello, liveOnly);
                return;
              }
              // The backend restarted (new epoch): our `since` belongs to the old event log.
              // Reconnect from seq 0 so every new-epoch event is replayed, not just those
              // after the stale cursor (and not skipped before replay starts).
              if (epochChanged) {
                applyHelloFrame(cursorState, hello, liveOnly);
                restartFromStart = true;
                // A restart empties the in-memory run/task/approval state of every session:
                // the snapshot taken after reconnecting is the only authority for "is the
                // session running" and for pending approval cards, so always reconcile.
                needsReconcileAfterRestart = true;
                resetGeneration += 1;
                resetBuffering = false;
                clearResetBuffers();
                pendingReset = null;
                params.setState("connecting");
                attemptController.abort();
                return;
              }
              // A repeated greeting while a reset reconcile is running carries no new info.
              if (resetBuffering) return;
              if (hello.reset) {
                // Mid-stream reset (receiver lagged past the ring buffer): the frames that
                // follow are only a suffix — never splice them onto a timeline with a gap.
                // Reconcile full history instead and buffer events until that settles.
                applyHelloFrame(cursorState, hello, liveOnly);
                startResetReconcile(hello);
                return;
              }
              applyHelloFrame(cursorState, hello, liveOnly);
            }
            if (resetBuffering) {
              const eventSeq = resolveEventSeq(event, seq);
              if (eventSeq !== null && (maxBufferedSeq === null || eventSeq > maxBufferedSeq)) {
                maxBufferedSeq = eventSeq;
              }
              if (isResetPinnedEvent(event)) {
                // Control events survive an overflow: the snapshot may predate them, and a
                // lost `done` / `permission_request` cannot be rebuilt from the tail.
                if (resetPinned.length >= RESET_PINNED_MAX_EVENTS) resetPinned.shift();
                resetPinned.push({ event, seq });
                return;
              }
              const size = estimateEventBytes(event);
              if (
                resetBuffer.length + 1 > RESET_BUFFER_MAX_EVENTS ||
                resetBufferBytes + size > RESET_BUFFER_MAX_BYTES
              ) {
                // Bound memory during a slow reconcile: drop the partial tail and remember that
                // another snapshot reconcile is required before forwarding events.
                resetBufferOverflow = true;
                resetBuffer.length = 0;
                resetBufferBytes = 0;
                return;
              }
              resetBuffer.push({ event, seq });
              resetBufferBytes += size;
              return;
            }
            dispatchAccepted(event, seq);
          },
        });
      } catch (error) {
        if (cancelled || controller.signal.aborted) return;
        if (!restartFromStart) {
          if (isAbortError(error)) return;
          params.onError?.()?.(error);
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
      params.setState("reconnecting");
      const delay = Math.min(RECONNECT_BASE_MS * 2 ** Math.min(attempt - 1, 4), RECONNECT_MAX_MS);
      await abortableSleep(delay, controller.signal);
    }
  };

  void connect();

  return () => {
    cancelled = true;
    controller.abort();
  };
}

/**
 * Owns the single session-level event stream: connects when `sessionId` is known, disconnects on
 * session change / unmount, and transparently reconnects with exponential backoff using
 * `?since=<lastSeq>` so dropped connections replay missed events exactly once.
 */
export function useSessionEvents({
  sessionId,
  projectId,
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

    return createSessionEventStream({
      sessionId,
      projectId,
      initialSince,
      openSessionEvents,
      setState,
      onEvent: () => onEventRef.current,
      onOpen: () => onOpenRef.current,
      onReset: () => onResetRef.current,
      onError: () => onErrorRef.current,
    });
  }, [sessionId, projectId, initialSince, generation]);

  return { state };
}
