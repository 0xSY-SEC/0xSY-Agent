"use client";

import * as React from "react";
import { toast } from "sonner";
import { ApiError, getSession, getSessionTasks, normalizeTaskList } from "@/lib/api";
import { historyToTimeline, isContinuePromptText } from "@/lib/history";
import { normalizePlan } from "@/lib/plan";
import { type RetryNotice, type RunAction, retryNoticeFromEvent } from "@/lib/stream";
import { extractTaskNotifications, isAsyncAgentResult } from "@/lib/subagent";
import { applyTopologyEvent } from "@/lib/topology-store";
import type { AgentTask, SessionPlan, SessionSummary, SseEvent, TaskNotification, TimelineItem } from "@/lib/types";
import {
  addPendingPermission,
  DELTA_BATCH_WINDOW_MS,
  isBatchableDelta,
  MAIN_RUN_EVENT_TYPES,
  mergePendingApprovalSnapshot,
  pendingPermissionFromEvent,
  RETRY_CLEAR_EVENT_TYPES,
  RUN_ACTIVITY_EVENT_TYPES,
  reconcileTaskMap,
  removePendingPermission,
  sessionTranscriptWarning,
} from "./chat-page-helpers";
import type { PendingPermission } from "./permission-approval-card";

export interface UseChatEventProcessorParams {
  activeIdRef: React.RefObject<string | null>;
  activeSessionProjectRef: React.RefObject<string | null>;
  dispatch: React.Dispatch<RunAction>;
  knownToolIdsRef: React.RefObject<Set<string>>;
  runningRef: React.RefObject<boolean>;
  stoppingRef: React.RefObject<boolean>;
  postingRef: React.RefObject<boolean>;
  currentRunIdRef: React.RefObject<string | null>;
  resumedRunSessionRef: React.RefObject<string | null>;
  loadSeqRef: React.RefObject<number>;
  tasksReqSeqRef: React.RefObject<number>;
  eventRevisionRef: React.RefObject<number>;
  pendingQueuedRef: React.RefObject<boolean>;
  userStopRef: React.RefObject<string | null>;
  autoContinueStartedSigRef: React.RefObject<string | null>;
  autoContinueAttemptsRef: React.RefObject<{ sig: string | null; count: number }>;
  autoContinueCancelledSigRef: React.RefObject<string | null>;
  autoContinueFailedSigRef: React.RefObject<string | null>;
  permissionSubmittingRef: React.RefObject<Set<string>>;
  setTasksById: React.Dispatch<React.SetStateAction<Record<string, AgentTask>>>;
  setTasksSupported: React.Dispatch<React.SetStateAction<boolean>>;
  setPlan: React.Dispatch<React.SetStateAction<SessionPlan | null>>;
  setNotifications: React.Dispatch<React.SetStateAction<TaskNotification[]>>;
  setRetryNotice: React.Dispatch<React.SetStateAction<RetryNotice | null>>;
  setPendingPermissions: React.Dispatch<React.SetStateAction<Record<string, PendingPermission[]>>>;
  setContextTokens: React.Dispatch<React.SetStateAction<number | null>>;
  setCompactThreshold: React.Dispatch<React.SetStateAction<number | undefined>>;
  setDetailTitle: React.Dispatch<React.SetStateAction<string>>;
  setDetailEngagementMode: React.Dispatch<React.SetStateAction<string | null>>;
  setDetailOutputSchema: React.Dispatch<React.SetStateAction<Record<string, unknown> | boolean | null>>;
  setTranscriptWarning: React.Dispatch<React.SetStateAction<string | null>>;
  setPendingQueuedState: (value: boolean) => void;
  setInterrupted: React.Dispatch<React.SetStateAction<{ reason: string | null; at: number } | null>>;
  setAutoContinue: React.Dispatch<React.SetStateAction<{ sig: string; secondsLeft: number } | null>>;
  setRunStartedAt: React.Dispatch<React.SetStateAction<number | null>>;
  setRunning: React.Dispatch<React.SetStateAction<boolean>>;
  setStopping: React.Dispatch<React.SetStateAction<boolean>>;
  setRunningSessionId: React.Dispatch<React.SetStateAction<string | null>>;
  updateSessionTitle: (id: string, title: string) => void;
  refreshSessions: () => Promise<SessionSummary[] | null>;
}

export function useChatEventProcessor({
  activeIdRef,
  activeSessionProjectRef,
  dispatch,
  knownToolIdsRef,
  runningRef,
  stoppingRef,
  postingRef,
  currentRunIdRef,
  resumedRunSessionRef,
  loadSeqRef,
  tasksReqSeqRef,
  eventRevisionRef,
  pendingQueuedRef,
  userStopRef,
  autoContinueStartedSigRef,
  autoContinueAttemptsRef,
  autoContinueCancelledSigRef,
  autoContinueFailedSigRef,
  permissionSubmittingRef,
  setTasksById,
  setTasksSupported,
  setPlan,
  setNotifications,
  setRetryNotice,
  setPendingPermissions,
  setContextTokens,
  setCompactThreshold,
  setDetailTitle,
  setDetailEngagementMode,
  setDetailOutputSchema,
  setTranscriptWarning,
  setPendingQueuedState,
  setInterrupted,
  setAutoContinue,
  setRunStartedAt,
  setRunning,
  setStopping,
  setRunningSessionId,
  updateSessionTitle,
  refreshSessions,
}: UseChatEventProcessorParams) {
  /** Rebuild the known-tool id set from a timeline (history load / session reset). */
  // biome-ignore lint/correctness/useExhaustiveDependencies: hook params are stable refs/setters from ChatPage; dependency lists are preserved verbatim from the original component.
  const syncKnownToolIds = React.useCallback((items: TimelineItem[]) => {
    const ids = new Set<string>();
    for (const item of items) if (item.kind === "tool") ids.add(item.id);
    knownToolIdsRef.current = ids;
  }, []);
  // Streaming deltas are coalesced over a short window and applied as one reducer batch
  // (`{ type: "events" }`) to avoid one React render per token. Non-delta events flush first.
  const pendingDeltasRef = React.useRef<SseEvent[]>([]);
  const deltaBatchTimerRef = React.useRef<number | null>(null);

  const discardDeltaBatch = React.useCallback(() => {
    if (deltaBatchTimerRef.current !== null) {
      window.clearTimeout(deltaBatchTimerRef.current);
      deltaBatchTimerRef.current = null;
    }
    pendingDeltasRef.current = [];
  }, []);

  // biome-ignore lint/correctness/useExhaustiveDependencies: hook params are stable refs/setters from ChatPage; dependency lists are preserved verbatim from the original component.
  const flushDeltaBatch = React.useCallback(() => {
    if (deltaBatchTimerRef.current !== null) {
      window.clearTimeout(deltaBatchTimerRef.current);
      deltaBatchTimerRef.current = null;
    }
    const batch = pendingDeltasRef.current;
    if (batch.length === 0) return;
    pendingDeltasRef.current = [];
    dispatch({ type: "events", events: batch });
  }, []);

  const queueDeltaEvent = React.useCallback(
    (event: SseEvent) => {
      pendingDeltasRef.current.push(event);
      if (deltaBatchTimerRef.current !== null) return;
      deltaBatchTimerRef.current = window.setTimeout(() => {
        deltaBatchTimerRef.current = null;
        flushDeltaBatch();
      }, DELTA_BATCH_WINDOW_MS);
    },
    [flushDeltaBatch],
  );
  // biome-ignore lint/correctness/useExhaustiveDependencies: hook params are stable refs/setters from ChatPage; dependency lists are preserved verbatim from the original component.
  const refreshTasks = React.useCallback(async (sessionId: string) => {
    if (!sessionId || activeIdRef.current !== sessionId) return;
    const seq = ++tasksReqSeqRef.current;
    try {
      const projectId = activeSessionProjectRef.current;
      const list = await getSessionTasks(sessionId, undefined, projectId);
      if (seq !== tasksReqSeqRef.current || activeIdRef.current !== sessionId) return;
      setTasksById((prev) => reconcileTaskMap(prev, list));
      setTasksSupported(true);
    } catch (error) {
      if (seq !== tasksReqSeqRef.current || activeIdRef.current !== sessionId) return;
      if (error instanceof ApiError && error.status === 404) {
        // Old backend without the tasks endpoint: stop polling quietly for this session.
        setTasksById((prev) => (Object.keys(prev).length === 0 ? prev : {}));
        setTasksSupported(false);
      }
      // Network / transient errors are ignored silently; polling keeps retrying while needed.
    }
  }, []);
  /**
   * Authoritative resync after a run that was already in flight when the page loaded finishes:
   * the live-only stream lacks events emitted before the refresh, so persisted history is fetched
   * and replaces the timeline (optimistic local user bubbles are preserved by the reducer).
   * Any new run / session switch started in the meantime wins and skips the replacement.
   */
  // biome-ignore lint/correctness/useExhaustiveDependencies: hook params are stable refs/setters from ChatPage; dependency lists are preserved verbatim from the original component.
  const reconcileResumedRun = React.useCallback(
    async (sessionId: string, seqAtDone: number) => {
      const pendingRequestedAt = Date.now();
      try {
        const projectId = activeSessionProjectRef.current;
        const detail = await getSession(sessionId, projectId);
        if (seqAtDone !== loadSeqRef.current || activeIdRef.current !== sessionId) return;
        if (detail.running === true || runningRef.current || postingRef.current || currentRunIdRef.current !== null) {
          // A following run already owns the live timeline; never clobber its events.
          return;
        }
        const items = historyToTimeline(detail.messages);
        syncKnownToolIds(items);
        dispatch({ type: "reconcile", items, historyUpdatedAt: detail.updated_at * 1000 || undefined });
        setNotifications(extractTaskNotifications(detail.messages));
        setPlan(detail.plan ?? null);
        setTranscriptWarning(sessionTranscriptWarning(detail));
        setDetailEngagementMode(detail.engagement_mode ?? null);
        setDetailOutputSchema(detail.output_schema ?? null);
        setPendingQueuedState(detail.has_pending === true);
        if (detail.pending_approvals) {
          setPendingPermissions((prev) =>
            mergePendingApprovalSnapshot(prev, sessionId, detail.pending_approvals ?? [], pendingRequestedAt),
          );
        }
      } catch {
        // Best-effort resync: the live timeline stays as-is when the snapshot cannot be fetched.
      }
    },
    [setPendingQueuedState, syncKnownToolIds],
  );
  /** Re-read `has_pending` after a run settles / on reconnect so restored queue notices stay honest. */
  // biome-ignore lint/correctness/useExhaustiveDependencies: hook params are stable refs/setters from ChatPage; dependency lists are preserved verbatim from the original component.
  const refreshPendingQueue = React.useCallback(
    async (sessionId: string) => {
      const pendingRequestedAt = Date.now();
      try {
        const projectId = activeSessionProjectRef.current;
        const detail = await getSession(sessionId, projectId);
        if (activeIdRef.current !== sessionId) return;
        setPendingQueuedState(detail.has_pending === true);
        if (detail.pending_approvals) {
          setPendingPermissions((prev) =>
            mergePendingApprovalSnapshot(prev, sessionId, detail.pending_approvals ?? [], pendingRequestedAt),
          );
        }
      } catch {
        // Best-effort: keep the last known queue indicator.
      }
    },
    [setPendingQueuedState],
  );
  // Apply one session-stream event: timeline reducer + page-level run/task side effects.
  // biome-ignore lint/correctness/useExhaustiveDependencies: hook params are stable refs/setters from ChatPage; dependency lists are preserved verbatim from the original component.
  const processEvent = React.useCallback(
    (event: SseEvent, sourceSessionId: string | null = activeIdRef.current) => {
      const sessionId = sourceSessionId;
      // Never apply a frame from a superseded stream (or after the session was reset): the
      // stream effect's cleanup/abort runs after the switch, so this closes the race window.
      if (!sessionId || activeIdRef.current !== sessionId) return;
      // Any non-delta event must observe (and stay ordered after) every earlier delta.
      if (!isBatchableDelta(event)) flushDeltaBatch();
      if (MAIN_RUN_EVENT_TYPES.has(event.type)) eventRevisionRef.current += 1;

      if (event.type === "tasks") {
        const list = normalizeTaskList(event.tasks);
        setTasksById((prev) => reconcileTaskMap(prev, list));
        setTasksSupported(true);
        return;
      }

      if (event.type === "plan") {
        // Full plan snapshot: replaces the previous plan; an empty list clears it.
        setPlan(normalizePlan({ items: event.items, updated_at_ms: event.updated_at_ms }));
        return;
      }

      if (event.type === "topology") {
        // Share live topology events with the topology panel through the per-session store, so
        // the panel does not need to open a second SSE stream.
        applyTopologyEvent(sessionId, event);
        return;
      }

      if (event.type === "session_meta") {
        const sid = typeof event.session_id === "string" && event.session_id ? event.session_id : sessionId;
        const nextTitle = typeof event.title === "string" ? event.title.trim() : "";
        if (sid && nextTitle) {
          updateSessionTitle(sid, nextTitle);
          if (sessionId && sid === sessionId) setDetailTitle(nextTitle);
        }
        return;
      }

      if (event.type === "llm_retry") {
        // Transient banner above composer — never an error bubble or run-state change.
        setRetryNotice(retryNoticeFromEvent(event));
        return;
      }

      if (event.type === "reviewer_report") {
        // Automated SRC reviewer（审查者）report: surface it as a prominent toast and timeline
        // card; the backend already cancelled the run, and a `done` (cancelled) event follows.
        const reviewer = typeof event.reviewer === "string" && event.reviewer ? event.reviewer : "审查者";
        const detail = typeof event.detail === "string" ? event.detail : "";
        const tool = typeof event.tool_name === "string" && event.tool_name ? event.tool_name : "";
        toast.error(`${reviewer}已中断会话`, {
          description: [tool, detail].filter(Boolean).join(" · ").slice(0, 300),
          duration: 12000,
        });
        setAutoContinue(null);
        dispatch({ type: "event", event });
        return;
      }

      if (event.type === "permission_request") {
        // Session-level interactive approval request (main or subagent tool call): queue a card.
        const request = pendingPermissionFromEvent(event, sessionId);
        if (request) setPendingPermissions((prev) => addPendingPermission(prev, request, sessionId));
        return;
      }

      if (event.type === "permission_resolved") {
        // Resolved elsewhere / timed out / cancelled: drop the matching card.
        const requestId = typeof event.request_id === "string" ? event.request_id.trim() : "";
        const resolvedSession = typeof event.session_id === "string" ? event.session_id.trim() : "";
        if (requestId && (!resolvedSession || resolvedSession === sessionId)) {
          permissionSubmittingRef.current.delete(requestId);
          setPendingPermissions((prev) => removePendingPermission(prev, sessionId, requestId));
        }
        return;
      }

      if (event.type === "user_message" && typeof event.text === "string" && isContinuePromptText(event.text)) {
        // Auto-continue bookkeeping prompt — never a user bubble nor run activity.
        return;
      }

      if (event.type === "run_start") {
        setRetryNotice(null);
        setInterrupted(null);
        setAutoContinue(null);
        setRunStartedAt(Date.now());
        autoContinueStartedSigRef.current = null;
        userStopRef.current = null;
        currentRunIdRef.current = event.run_id ?? null;
        // Note: `knownToolIdsRef` is intentionally NOT cleared — tool panels from earlier runs
        // stay in the timeline, and their still-running background subagents keep forwarding
        // child events into the new run.
        runningRef.current = true;
        setRunning(true);
        stoppingRef.current = false;
        setStopping(false);
        if (sessionId) setRunningSessionId(sessionId);
        dispatch({ type: "event", event });
        return;
      }

      const runId = typeof event.run_id === "string" && event.run_id ? event.run_id : null;

      if (event.type === "assistant_message" && event.usage) {
        // Keep the context meter live during long agentic runs: every model turn reports the
        // real prompt size (input + cache read + cache creation + output), matching the
        // backend's `context_tokens` formula, instead of waiting for the run's `done` event.
        const usage = event.usage;
        const total =
          (usage.input_tokens ?? 0) +
          (usage.cache_read_input_tokens ?? 0) +
          (usage.cache_creation_input_tokens ?? 0) +
          (usage.output_tokens ?? 0);
        if (Number.isFinite(total) && total > 0) setContextTokens(total);
      }

      if (event.type === "done") {
        const activeRun = currentRunIdRef.current;
        if (runId && activeRun && runId !== activeRun) return; // done of a superseded run
        if (typeof event.context_tokens === "number" && Number.isFinite(event.context_tokens)) {
          setContextTokens(event.context_tokens);
        }
        if (
          typeof event.compact_threshold === "number" &&
          Number.isFinite(event.compact_threshold) &&
          event.compact_threshold > 0
        ) {
          setCompactThreshold(event.compact_threshold);
        }
        setRetryNotice(null);
        setRunStartedAt(null);
        setAutoContinue(null);
        if (!event.cancelled && event.ok !== false) {
          // A completed run resets the auto-continue attempt budget for future interruptions.
          autoContinueAttemptsRef.current = { sig: null, count: 0 };
          autoContinueCancelledSigRef.current = null;
          autoContinueFailedSigRef.current = null;
          autoContinueStartedSigRef.current = null;
          userStopRef.current = null;
        }
        currentRunIdRef.current = null;
        dispatch({ type: "event", event });
        if (runningRef.current || stoppingRef.current) {
          runningRef.current = false;
          stoppingRef.current = false;
          setRunning(false);
          setStopping(false);
        }
        setRunningSessionId(null);
        if (sessionId) void refreshSessions();
        if (sessionId && pendingQueuedRef.current) void refreshPendingQueue(sessionId);
        if (sessionId && resumedRunSessionRef.current === sessionId) {
          resumedRunSessionRef.current = null;
          void reconcileResumedRun(sessionId, loadSeqRef.current);
        }
        return;
      }

      // Ignore late frames from a superseded run (e.g. after an interrupt started a new run).
      // `subagent_event` frames forwarded from background subagents are exempt: they may arrive
      // after the run that launched them ended (or into a later run) and still belong to a
      // live child, so their run_id alone must neither revive nor filter the main session.
      const isSubagentEvent = event.type === "subagent_event";
      if (!isSubagentEvent) {
        if (runId && currentRunIdRef.current && runId !== currentRunIdRef.current) return;
        if (runId && !currentRunIdRef.current) currentRunIdRef.current = runId; // attached mid-run
      }

      if (RETRY_CLEAR_EVENT_TYPES.has(event.type)) setRetryNotice(null);

      if (RUN_ACTIVITY_EVENT_TYPES.has(event.type) && !isSubagentEvent) {
        setInterrupted(null);
        if (!runningRef.current) {
          runningRef.current = true;
          setRunning(true);
          setRunStartedAt((prev) => prev ?? Date.now());
          stoppingRef.current = false;
          setStopping(false);
          if (sessionId) setRunningSessionId(sessionId);
        }
      }

      if (event.type === "subagent_event") {
        // Background subagent still streaming: keep the interrupted banner cleared while its
        // parent panel exists in the timeline, but never mark the main session as running.
        const parentId =
          typeof event.parent_tool_use_id === "string" && event.parent_tool_use_id ? event.parent_tool_use_id : "";
        const known = Boolean(parentId) && knownToolIdsRef.current.has(parentId);
        // Frames may race the parent's `tool_use_start` within the same run; adopt the id so the
        // reducer can create the node. A frame for an unknown parent while the session is idle is
        // late forwarding from a finished run and must not create a phantom running node.
        if (!known) {
          if (!parentId || !runningRef.current) return;
          knownToolIdsRef.current.add(parentId);
        }
        setInterrupted(null);
      }

      if (event.type === "tool_use_start" && typeof event.id === "string" && event.id) {
        knownToolIdsRef.current.add(event.id);
      }

      if (isBatchableDelta(event)) queueDeltaEvent(event);
      else dispatch({ type: "event", event });

      if (event.type === "tool_result" && isAsyncAgentResult(event.content) && sessionId) {
        // Background agent launched: pick up its task record right away.
        void refreshTasks(sessionId);
      }
    },
    [
      flushDeltaBatch,
      queueDeltaEvent,
      reconcileResumedRun,
      refreshPendingQueue,
      refreshSessions,
      refreshTasks,
      setRunningSessionId,
      updateSessionTitle,
    ],
  );

  return { discardDeltaBatch, refreshTasks, processEvent, syncKnownToolIds };
}
