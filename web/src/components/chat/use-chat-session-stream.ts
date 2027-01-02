"use client";

import * as React from "react";
import { type SessionResetInfo, useSessionEvents } from "@/hooks/use-session-events";
import { getSession } from "@/lib/api";
import { historyToTimeline } from "@/lib/history";
import type { RetryNotice, RunAction } from "@/lib/stream";
import { extractTaskNotifications } from "@/lib/subagent";
import { setTopologyStreamProvider, setTopologyStreamProviderConnected } from "@/lib/topology-store";
import type { SessionPlan, SseEvent, TaskNotification, TimelineItem } from "@/lib/types";
import {
  hasMainRunActivitySinceOpenSnapshot,
  mergePendingApprovalSnapshot,
  sessionTranscriptWarning,
} from "./chat-page-helpers";
import type { PendingPermission } from "./permission-approval-card";

export interface UseChatSessionStreamParams {
  activeId: string | null;
  /** Owning project id of the active session (value used for the SSE connection). */
  sessionProjectId: string | null;
  eventsSince: number | null;
  eventsGen: number;
  activeIdRef: React.RefObject<string | null>;
  activeSessionProjectRef: React.RefObject<string | null>;
  loadSeqRef: React.RefObject<number>;
  loadingIdRef: React.RefObject<string | null>;
  bufferingRef: React.RefObject<{ sessionId: string; events: SseEvent[] } | null>;
  eventRevisionRef: React.RefObject<number>;
  postingRef: React.RefObject<boolean>;
  branchBusyRef: React.RefObject<boolean>;
  openCheckSeqRef: React.RefObject<number>;
  eventsConnectedSessionRef: React.RefObject<string | null>;
  runningRef: React.RefObject<boolean>;
  stoppingRef: React.RefObject<boolean>;
  currentRunIdRef: React.RefObject<string | null>;
  resumedRunSessionRef: React.RefObject<string | null>;
  discardDeltaBatch: () => void;
  processEvent: (event: SseEvent, sourceSessionId?: string | null) => void;
  refreshTasks: (sessionId: string) => Promise<void>;
  syncKnownToolIds: (items: TimelineItem[]) => void;
  dispatch: React.Dispatch<RunAction>;
  setLoadError: React.Dispatch<React.SetStateAction<string | null>>;
  setTranscriptWarning: React.Dispatch<React.SetStateAction<string | null>>;
  setDetailOutputSchema: React.Dispatch<React.SetStateAction<Record<string, unknown> | boolean | null>>;
  setPendingPermissions: React.Dispatch<React.SetStateAction<Record<string, PendingPermission[]>>>;
  setPendingQueuedState: (value: boolean) => void;
  setNotifications: React.Dispatch<React.SetStateAction<TaskNotification[]>>;
  setPlan: React.Dispatch<React.SetStateAction<SessionPlan | null>>;
  setDetailTitle: React.Dispatch<React.SetStateAction<string>>;
  setContextTokens: React.Dispatch<React.SetStateAction<number | null>>;
  setCompactThreshold: React.Dispatch<React.SetStateAction<number | undefined>>;
  setDetailEngagementMode: React.Dispatch<React.SetStateAction<string | null>>;
  setRunning: React.Dispatch<React.SetStateAction<boolean>>;
  setStopping: React.Dispatch<React.SetStateAction<boolean>>;
  setRunStartedAt: React.Dispatch<React.SetStateAction<number | null>>;
  setRunningSessionId: React.Dispatch<React.SetStateAction<string | null>>;
  setInterrupted: React.Dispatch<React.SetStateAction<{ reason: string | null; at: number } | null>>;
  setRetryNotice: React.Dispatch<React.SetStateAction<RetryNotice | null>>;
}

export function useChatSessionStream({
  activeId,
  sessionProjectId,
  eventsSince,
  eventsGen,
  activeIdRef,
  activeSessionProjectRef,
  loadSeqRef,
  loadingIdRef,
  bufferingRef,
  eventRevisionRef,
  postingRef,
  branchBusyRef,
  openCheckSeqRef,
  eventsConnectedSessionRef,
  runningRef,
  stoppingRef,
  currentRunIdRef,
  resumedRunSessionRef,
  discardDeltaBatch,
  processEvent,
  refreshTasks,
  syncKnownToolIds,
  dispatch,
  setLoadError,
  setTranscriptWarning,
  setDetailOutputSchema,
  setPendingPermissions,
  setPendingQueuedState,
  setNotifications,
  setPlan,
  setDetailTitle,
  setContextTokens,
  setCompactThreshold,
  setDetailEngagementMode,
  setRunning,
  setStopping,
  setRunStartedAt,
  setRunningSessionId,
  setInterrupted,
  setRetryNotice,
}: UseChatSessionStreamParams) {
  // While an existing session's history is loading, live stream events are buffered so they can
  // be applied right after the history reset (never wiped by it and never out of order).
  // biome-ignore lint/correctness/useExhaustiveDependencies: hook params are stable refs/setters from ChatPage; dependency lists are preserved verbatim from the original component.
  const handleSessionEvent = React.useCallback(
    (event: SseEvent, sourceSessionId: string) => {
      const active = activeIdRef.current;
      // Reject frames from a stream whose session is no longer active.
      if (!active || sourceSessionId !== active) return;
      const buffering = bufferingRef.current;
      if (buffering && buffering.sessionId === active) {
        buffering.events.push(event);
        return;
      }
      processEvent(event, sourceSessionId);
    },
    [processEvent],
  );
  /**
   * Reconnect / open consistency check: ask the server whether the session is still running.
   * If a `done` was missed while disconnected, reset the local run state and reconcile the
   * persisted history; if the server is running while the UI thinks it is idle, adopt it.
   *
   * The server's idle state is authoritative and applied unconditionally (only an in-flight
   * local send / branch POST is excluded, because the server may not have started that run
   * yet): live events that arrived meanwhile cannot prove the run is still going, and a
   * `done` dropped while the stream was lagging is never re-published.
   */
  // biome-ignore lint/correctness/useExhaustiveDependencies: hook params are stable refs/setters from ChatPage; dependency lists are preserved verbatim from the original component.
  const reconcileOnOpen = React.useCallback(
    async (sessionId: string) => {
      if (activeIdRef.current !== sessionId) return;
      if (loadingIdRef.current === sessionId || bufferingRef.current?.sessionId === sessionId) return;
      const seq = loadSeqRef.current;
      const revision = eventRevisionRef.current;
      const runStateAtRequest = {
        eventRevision: revision,
        running: runningRef.current,
        stopping: stoppingRef.current,
        currentRunId: currentRunIdRef.current,
      };
      const check = ++openCheckSeqRef.current;
      const pendingRequestedAt = Date.now();
      try {
        const projectId = activeSessionProjectRef.current;
        const detail = await getSession(sessionId, projectId);
        if (check !== openCheckSeqRef.current) return;
        if (loadSeqRef.current !== seq || activeIdRef.current !== sessionId) return;
        if (loadingIdRef.current === sessionId || bufferingRef.current?.sessionId === sessionId) return;
        const serverRunning = detail.running === true;
        const localSendInFlight = postingRef.current || branchBusyRef.current;
        // A run that started (or replaced an older run) while this snapshot was in flight is
        // newer than the snapshot and must win over its `running: false`.
        const runActivitySinceRequest = hasMainRunActivitySinceOpenSnapshot(runStateAtRequest, {
          eventRevision: eventRevisionRef.current,
          running: runningRef.current,
          stopping: stoppingRef.current,
          currentRunId: currentRunIdRef.current,
        });
        if (!serverRunning && !localSendInFlight && !runActivitySinceRequest) {
          // Server is idle now: this outranks any locally remembered run state. Correct it
          // before the guards below, which only protect newer live data for the *timeline*.
          const wasLocallyRunning = runningRef.current || stoppingRef.current;
          runningRef.current = false;
          stoppingRef.current = false;
          currentRunIdRef.current = null;
          resumedRunSessionRef.current = null;
          if (wasLocallyRunning) {
            setRunning(false);
            setStopping(false);
            setRunStartedAt(null);
            setRetryNotice(null);
            setRunningSessionId(null);
          }
        }
        // A successful snapshot also recovers a session whose initial openSession load failed.
        setLoadError(null);
        setTranscriptWarning(sessionTranscriptWarning(detail));
        setDetailOutputSchema(detail.output_schema ?? null);
        if (detail.pending_approvals) {
          setPendingPermissions((prev) =>
            mergePendingApprovalSnapshot(prev, sessionId, detail.pending_approvals ?? [], pendingRequestedAt),
          );
        }
        if (serverRunning) {
          setPendingQueuedState(detail.has_pending === true);
          if (!runningRef.current) {
            // Adopted an in-flight run (missed `run_start`, or the initial history load failed):
            // pick up the persisted snapshot so the timeline is not empty while it streams.
            const items = historyToTimeline(detail.messages);
            syncKnownToolIds(items);
            dispatch({ type: "reconcile", items, historyUpdatedAt: detail.updated_at * 1000 || undefined });
            setNotifications(extractTaskNotifications(detail.messages));
            setPlan(detail.plan ?? null);
            if (detail.title) setDetailTitle(detail.title);
            setContextTokens(detail.context_tokens ?? null);
            setDetailEngagementMode(detail.engagement_mode ?? null);
            resumedRunSessionRef.current = sessionId;
            runningRef.current = true;
            stoppingRef.current = false;
            currentRunIdRef.current = null;
            setRunning(true);
            setStopping(false);
            setRunStartedAt((prev) => prev ?? Date.now());
            setRunningSessionId(sessionId);
            setInterrupted(null);
          }
          return;
        }
        if (localSendInFlight) return;
        // Live events arrived while the snapshot was in flight: they are newer than the
        // snapshot, so trust them for the timeline and let the normal reducers handle it.
        if (eventRevisionRef.current !== revision) return;
        const items = historyToTimeline(detail.messages);
        syncKnownToolIds(items);
        dispatch({ type: "reconcile", items, historyUpdatedAt: detail.updated_at * 1000 || undefined });
        setNotifications(extractTaskNotifications(detail.messages));
        setPlan(detail.plan ?? null);
        if (detail.title) setDetailTitle(detail.title);
        setContextTokens(detail.context_tokens ?? null);
        setCompactThreshold(
          typeof detail.compact_threshold === "number" && detail.compact_threshold > 0
            ? detail.compact_threshold
            : undefined,
        );
        setDetailEngagementMode(detail.engagement_mode ?? null);
        setPendingQueuedState(detail.has_pending === true);
        // Keep an already-shown interruption signature so a reconnect never re-arms the
        // auto-continue countdown for the same interruption.
        setInterrupted((prev) =>
          detail.interrupted ? (prev ?? { reason: detail.interrupted_reason ?? null, at: Date.now() }) : null,
        );
      } catch {
        // Best-effort: keep the live timeline when the snapshot cannot be fetched.
      }
    },
    [setPendingQueuedState, setRunningSessionId, syncKnownToolIds],
  );

  /**
   * Mid-stream `hello { reset: true }` (replay gap / receiver lag): reconcile full history
   * instead of splicing the recovered suffix onto a timeline with a hole. Returning `true`
   * tells the hook to skip buffered events up to the greeting's `lastSeq` (already covered);
   * `false` makes it fall back to applying them.
   */
  // biome-ignore lint/correctness/useExhaustiveDependencies: hook params are stable refs/setters from ChatPage; dependency lists are preserved verbatim from the original component.
  const handleEventsReset = React.useCallback(
    async (info: SessionResetInfo): Promise<boolean> => {
      const id = activeIdRef.current;
      if (!id || id !== info.sessionId) return false;
      // History is still being loaded for this session: the loader owns the timeline and will
      // apply the buffered stream afterwards. Decline so the hook forwards events normally
      // (the page buffers them) instead of reconciling into a timeline about to be replaced.
      if (loadingIdRef.current === id || bufferingRef.current?.sessionId === id) return false;
      const seq = loadSeqRef.current;
      const check = ++openCheckSeqRef.current;
      const pendingRequestedAt = Date.now();
      try {
        const projectId = activeSessionProjectRef.current;
        const detail = await getSession(info.sessionId, projectId);
        if (check !== openCheckSeqRef.current) return false;
        if (loadSeqRef.current !== seq || activeIdRef.current !== info.sessionId) return false;
        discardDeltaBatch();
        const items = historyToTimeline(detail.messages);
        syncKnownToolIds(items);
        dispatch({ type: "reconcile", items, historyUpdatedAt: detail.updated_at * 1000 || undefined });
        setNotifications(extractTaskNotifications(detail.messages));
        setPlan(detail.plan ?? null);
        setTranscriptWarning(sessionTranscriptWarning(detail));
        setDetailOutputSchema(detail.output_schema ?? null);
        if (detail.pending_approvals) {
          setPendingPermissions((prev) =>
            mergePendingApprovalSnapshot(prev, info.sessionId, detail.pending_approvals ?? [], pendingRequestedAt),
          );
        }
        if (detail.title) setDetailTitle(detail.title);
        setContextTokens(detail.context_tokens ?? null);
        setCompactThreshold(
          typeof detail.compact_threshold === "number" && detail.compact_threshold > 0
            ? detail.compact_threshold
            : undefined,
        );
        setDetailEngagementMode(detail.engagement_mode ?? null);
        setPendingQueuedState(detail.has_pending === true);
        setLoadError(null);
        const serverRunning = detail.running === true;
        resumedRunSessionRef.current = serverRunning ? info.sessionId : null;
        if (serverRunning) {
          runningRef.current = true;
          stoppingRef.current = false;
          currentRunIdRef.current = null;
          setRunning(true);
          setStopping(false);
          setRunStartedAt((prev) => prev ?? Date.now());
          setRunningSessionId(info.sessionId);
          setInterrupted(null);
        } else {
          runningRef.current = false;
          stoppingRef.current = false;
          currentRunIdRef.current = null;
          setRunning(false);
          setStopping(false);
          setRunStartedAt(null);
          setRetryNotice(null);
          setRunningSessionId(null);
          setInterrupted((prev) =>
            detail.interrupted ? (prev ?? { reason: detail.interrupted_reason ?? null, at: Date.now() }) : null,
          );
        }
        return true;
      } catch {
        return false;
      }
    },
    [discardDeltaBatch, setPendingQueuedState, setRunningSessionId, syncKnownToolIds],
  );

  // biome-ignore lint/correctness/useExhaustiveDependencies: hook params are stable refs/setters from ChatPage; dependency lists are preserved verbatim from the original component.
  const handleEventsOpen = React.useCallback(
    (sourceSessionId: string) => {
      const id = activeIdRef.current;
      if (!id || id !== sourceSessionId) return;
      eventsConnectedSessionRef.current = sourceSessionId;
      // One GET /tasks snapshot on every (re)connect; live updates then come from `tasks` events.
      void refreshTasks(id);
      // Verify `running` on every open so a `done` missed while disconnected cannot stick.
      void reconcileOnOpen(id);
    },
    [reconcileOnOpen, refreshTasks],
  );

  const { state: eventsState } = useSessionEvents({
    sessionId: activeId,
    projectId: sessionProjectId,
    initialSince: eventsSince,
    generation: eventsGen,
    onEvent: handleSessionEvent,
    onOpen: handleEventsOpen,
    onReset: handleEventsReset,
  });

  // Register this page's session SSE stream as the shared topology provider for the active
  // session, so the topology panel does not open a second SSE. Cleanup on session switch/unmount
  // unregisters the provider and (when the count reaches zero) clears `providerConnected`.
  // biome-ignore lint/correctness/useExhaustiveDependencies: hook params are stable refs/setters from ChatPage; dependency lists are preserved verbatim from the original component.
  React.useEffect(() => {
    if (!activeId) return;
    setTopologyStreamProvider(activeId, true);
    return () => {
      if (eventsConnectedSessionRef.current === activeId) eventsConnectedSessionRef.current = null;
      setTopologyStreamProvider(activeId, false);
    };
  }, [activeId]);

  // biome-ignore lint/correctness/useExhaustiveDependencies: hook params are stable refs/setters from ChatPage; dependency lists are preserved verbatim from the original component.
  React.useEffect(() => {
    if (!activeId) return;
    setTopologyStreamProviderConnected(
      activeId,
      eventsState === "connected" && eventsConnectedSessionRef.current === activeId,
    );
  }, [activeId, eventsState]);

  return { eventsState };
}
