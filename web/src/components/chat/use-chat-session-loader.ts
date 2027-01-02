"use client";

import * as React from "react";
import { toast } from "sonner";
import type { SetActiveProjectOptions } from "@/components/app-store";
import { ApiError, getSession } from "@/lib/api";
import { isStaleScopeError } from "@/lib/api-scope";
import { type PendingAttachment, revokePendingAttachmentPreview } from "@/lib/attachments";
import { historyToTimeline } from "@/lib/history";
import { readUrlProjectId } from "@/lib/projects";
import type { RetryNotice, RunAction } from "@/lib/stream";
import { extractTaskNotifications } from "@/lib/subagent";
import type {
  AgentTask,
  SessionPlan,
  SessionSummary,
  SseEvent,
  TaskNotification,
  TimelineItem,
  UserItem,
} from "@/lib/types";
import { errorMessage } from "@/lib/utils";
import { mergePendingApprovalSnapshot, readUrlSessionId, sessionTranscriptWarning } from "./chat-page-helpers";
import type { PendingPermission } from "./permission-approval-card";

export interface UseChatSessionLoaderParams {
  activeProjectId: string | null;
  paramSession: string | null;
  activeIdRef: React.RefObject<string | null>;
  loadedIdRef: React.RefObject<string | null>;
  loadingIdRef: React.RefObject<string | null>;
  bufferingRef: React.RefObject<{ sessionId: string; events: SseEvent[] } | null>;
  resumedRunSessionRef: React.RefObject<string | null>;
  loadSeqRef: React.RefObject<number>;
  sendSeqRef: React.RefObject<number>;
  tasksReqSeqRef: React.RefObject<number>;
  openCheckSeqRef: React.RefObject<number>;
  activeSessionProjectRef: React.RefObject<string | null>;
  activeProjectIdRef: React.RefObject<string | null>;
  sessionsRef: React.RefObject<SessionSummary[]>;
  previousProjectIdRef: React.RefObject<string | null>;
  previousParamRef: React.RefObject<string | null | undefined>;
  runningRef: React.RefObject<boolean>;
  stoppingRef: React.RefObject<boolean>;
  postingRef: React.RefObject<boolean>;
  stoppingTaskIdRef: React.RefObject<string | null>;
  currentRunIdRef: React.RefObject<string | null>;
  knownToolIdsRef: React.RefObject<Set<string>>;
  branchBusyRef: React.RefObject<boolean>;
  continuingRef: React.RefObject<boolean>;
  autoContinueInFlightRef: React.RefObject<boolean>;
  autoContinueAttemptsRef: React.RefObject<{ sig: string | null; count: number }>;
  autoContinueCancelledSigRef: React.RefObject<string | null>;
  autoContinueFailedSigRef: React.RefObject<string | null>;
  autoContinueStartedSigRef: React.RefObject<string | null>;
  interruptedSigRef: React.RefObject<string | null>;
  pendingClearOutputSchemaRef: React.RefObject<boolean>;
  pendingRef: React.RefObject<PendingAttachment[]>;
  handoffDraftRef: React.RefObject<string | null>;
  permissionSubmittingRef: React.RefObject<Set<string>>;
  permissionDismissTimersRef: React.RefObject<Set<number>>;
  clearPendingAttachments: () => void;
  discardDeltaBatch: () => void;
  clearPendingPermissions: (sessionId?: string) => void;
  resetScroll: () => void;
  syncKnownToolIds: (items: TimelineItem[]) => void;
  processEvent: (event: SseEvent, sourceSessionId?: string | null) => void;
  refreshTasks: (sessionId: string) => Promise<void>;
  refreshSessions: () => Promise<SessionSummary[] | null>;
  setActiveId: React.Dispatch<React.SetStateAction<string | null>>;
  setEventsSince: React.Dispatch<React.SetStateAction<number | null>>;
  setEventsGen: React.Dispatch<React.SetStateAction<number>>;
  setDetailTitle: React.Dispatch<React.SetStateAction<string>>;
  setDetailEngagementMode: React.Dispatch<React.SetStateAction<string | null>>;
  setDetailCommander: React.Dispatch<React.SetStateAction<boolean | null>>;
  setDetailCwd: React.Dispatch<React.SetStateAction<string>>;
  setPendingClearOutputSchema: React.Dispatch<React.SetStateAction<boolean>>;
  setClearOutputSchemaDialogOpen: React.Dispatch<React.SetStateAction<boolean>>;
  setLoadError: React.Dispatch<React.SetStateAction<string | null>>;
  setTranscriptWarning: React.Dispatch<React.SetStateAction<string | null>>;
  setTranscriptWarningDismissed: React.Dispatch<React.SetStateAction<boolean>>;
  setLoadingSession: React.Dispatch<React.SetStateAction<boolean>>;
  setSubagentKey: React.Dispatch<React.SetStateAction<string | null>>;
  setTasksById: React.Dispatch<React.SetStateAction<Record<string, AgentTask>>>;
  setTasksSupported: React.Dispatch<React.SetStateAction<boolean>>;
  setPlan: React.Dispatch<React.SetStateAction<SessionPlan | null>>;
  setNotifications: React.Dispatch<React.SetStateAction<TaskNotification[]>>;
  setDetailOutputSchema: React.Dispatch<React.SetStateAction<Record<string, unknown> | boolean | null>>;
  setPendingPermissions: React.Dispatch<React.SetStateAction<Record<string, PendingPermission[]>>>;
  setPendingQueuedState: (value: boolean) => void;
  setContextTokens: React.Dispatch<React.SetStateAction<number | null>>;
  setCompactThreshold: React.Dispatch<React.SetStateAction<number | undefined>>;
  setRunning: React.Dispatch<React.SetStateAction<boolean>>;
  setStopping: React.Dispatch<React.SetStateAction<boolean>>;
  setPosting: React.Dispatch<React.SetStateAction<boolean>>;
  setStoppingTaskId: React.Dispatch<React.SetStateAction<string | null>>;
  setRetryNotice: React.Dispatch<React.SetStateAction<RetryNotice | null>>;
  setInterrupted: React.Dispatch<React.SetStateAction<{ reason: string | null; at: number } | null>>;
  setContinuing: React.Dispatch<React.SetStateAction<boolean>>;
  setAutoContinuing: React.Dispatch<React.SetStateAction<boolean>>;
  setAutoContinue: React.Dispatch<React.SetStateAction<{ sig: string; secondsLeft: number } | null>>;
  setRunStartedAt: React.Dispatch<React.SetStateAction<number | null>>;
  setDragActive: React.Dispatch<React.SetStateAction<boolean>>;
  setBranchBusy: React.Dispatch<React.SetStateAction<boolean>>;
  setEditTarget: React.Dispatch<React.SetStateAction<UserItem | null>>;
  setInput: React.Dispatch<React.SetStateAction<string>>;
  setFocusNonce: React.Dispatch<React.SetStateAction<number>>;
  setActiveChatSessionId: React.Dispatch<React.SetStateAction<string | null>>;
  setActiveProject: (id: string | null, options?: SetActiveProjectOptions) => void;
  setRunningSessionId: React.Dispatch<React.SetStateAction<string | null>>;
  setOpenMobile: (open: boolean) => void;
  dispatch: React.Dispatch<RunAction>;
}

export function useChatSessionLoader({
  activeProjectId,
  paramSession,
  activeIdRef,
  loadedIdRef,
  loadingIdRef,
  bufferingRef,
  resumedRunSessionRef,
  loadSeqRef,
  sendSeqRef,
  tasksReqSeqRef,
  openCheckSeqRef,
  activeSessionProjectRef,
  activeProjectIdRef,
  sessionsRef,
  previousProjectIdRef,
  previousParamRef,
  runningRef,
  stoppingRef,
  postingRef,
  stoppingTaskIdRef,
  currentRunIdRef,
  knownToolIdsRef,
  branchBusyRef,
  continuingRef,
  autoContinueInFlightRef,
  autoContinueAttemptsRef,
  autoContinueCancelledSigRef,
  autoContinueFailedSigRef,
  autoContinueStartedSigRef,
  interruptedSigRef,
  pendingClearOutputSchemaRef,
  pendingRef,
  handoffDraftRef,
  permissionSubmittingRef,
  permissionDismissTimersRef,
  clearPendingAttachments,
  discardDeltaBatch,
  clearPendingPermissions,
  resetScroll,
  syncKnownToolIds,
  processEvent,
  refreshTasks,
  refreshSessions,
  setActiveId,
  setEventsSince,
  setEventsGen,
  setDetailTitle,
  setDetailEngagementMode,
  setDetailCommander,
  setDetailCwd,
  setPendingClearOutputSchema,
  setClearOutputSchemaDialogOpen,
  setLoadError,
  setTranscriptWarning,
  setTranscriptWarningDismissed,
  setLoadingSession,
  setSubagentKey,
  setTasksById,
  setTasksSupported,
  setPlan,
  setNotifications,
  setDetailOutputSchema,
  setPendingPermissions,
  setPendingQueuedState,
  setContextTokens,
  setCompactThreshold,
  setRunning,
  setStopping,
  setPosting,
  setStoppingTaskId,
  setRetryNotice,
  setInterrupted,
  setContinuing,
  setAutoContinuing,
  setAutoContinue,
  setRunStartedAt,
  setDragActive,
  setBranchBusy,
  setEditTarget,
  setInput,
  setFocusNonce,
  setActiveChatSessionId,
  setActiveProject,
  setRunningSessionId,
  setOpenMobile,
  dispatch,
}: UseChatSessionLoaderParams) {
  const replaceUrl = React.useCallback((id: string | null, projectId?: string | null) => {
    try {
      const url = new URL(window.location.href);
      if (id) url.searchParams.set("session", id);
      else url.searchParams.delete("session");
      // Only touch `?project=` when the caller knows it; undefined leaves an existing param intact
      // (important before the store's async URL project resolution has run).
      if (projectId !== undefined) {
        if (projectId) url.searchParams.set("project", projectId);
        else url.searchParams.delete("project");
      }
      const next = `${url.pathname}${url.search}${url.hash}`;
      const current = `${window.location.pathname}${window.location.search}${window.location.hash}`;
      if (next !== current) window.history.replaceState(window.history.state, "", next);
    } catch {
      // History API unavailable — ignore.
    }
  }, []);
  // Drop local run state when switching sessions / starting a new chat. Disconnecting the events
  // stream does NOT cancel the server run (background work keeps going).
  // biome-ignore lint/correctness/useExhaustiveDependencies: hook params are stable refs/setters from ChatPage; dependency lists are preserved verbatim from the original component.
  const resetRunState = React.useCallback(
    (opts?: { keepAttachments?: boolean }) => {
      discardDeltaBatch();
      sendSeqRef.current += 1;
      runningRef.current = false;
      stoppingRef.current = false;
      postingRef.current = false;
      currentRunIdRef.current = null;
      resumedRunSessionRef.current = null;
      knownToolIdsRef.current = new Set();
      stoppingTaskIdRef.current = null;
      continuingRef.current = false;
      autoContinueInFlightRef.current = false;
      autoContinueAttemptsRef.current = { sig: null, count: 0 };
      autoContinueCancelledSigRef.current = null;
      autoContinueFailedSigRef.current = null;
      autoContinueStartedSigRef.current = null;
      interruptedSigRef.current = null;
      branchBusyRef.current = false;
      openCheckSeqRef.current += 1;
      setRunning(false);
      setStopping(false);
      setPosting(false);
      setStoppingTaskId(null);
      setRetryNotice(null);
      setRunningSessionId(null);
      setPlan(null);
      setContextTokens(null);
      setCompactThreshold(undefined);
      setDetailOutputSchema(null);
      pendingClearOutputSchemaRef.current = false;
      setPendingClearOutputSchema(false);
      setClearOutputSchemaDialogOpen(false);
      setInterrupted(null);
      setContinuing(false);
      setAutoContinuing(false);
      setAutoContinue(null);
      setRunStartedAt(null);
      setDragActive(false);
      setBranchBusy(false);
      setEditTarget(null);
      setPendingQueuedState(false);
      if (!opts?.keepAttachments) clearPendingAttachments();
    },
    [clearPendingAttachments, discardDeltaBatch, setPendingQueuedState, setRunningSessionId],
  );
  // biome-ignore lint/correctness/useExhaustiveDependencies: hook params are stable refs/setters from ChatPage; dependency lists are preserved verbatim from the original component.
  const resetToDraft = React.useCallback(
    (opts?: { keepAttachments?: boolean }) => {
      const leavingSessionId = activeIdRef.current;
      loadSeqRef.current += 1;
      tasksReqSeqRef.current += 1;
      openCheckSeqRef.current += 1;
      loadingIdRef.current = null;
      activeIdRef.current = null;
      loadedIdRef.current = null;
      loadingIdRef.current = null;
      bufferingRef.current = null;
      activeSessionProjectRef.current = null;
      setActiveId(null);
      setEventsSince(null);
      setDetailTitle("");
      setDetailEngagementMode(null);
      setDetailCommander(null);
      setDetailCwd("");
      setLoadError(null);
      setTranscriptWarning(null);
      setTranscriptWarningDismissed(false);
      setLoadingSession(false);
      setSubagentKey(null);
      setTasksById({});
      setTasksSupported(true);
      setNotifications([]);
      // Only drop cards of the session being left; other sessions' pending approvals stay intact.
      if (leavingSessionId) clearPendingPermissions(leavingSessionId);
      resetRunState(opts);
      dispatch({ type: "reset", items: [] });
      replaceUrl(null, activeProjectIdRef.current ?? undefined);
      setActiveChatSessionId(null);
      resetScroll();
    },
    [clearPendingPermissions, replaceUrl, resetScroll, resetRunState, setActiveChatSessionId],
  );
  // biome-ignore lint/correctness/useExhaustiveDependencies: hook params are stable refs/setters from ChatPage; dependency lists are preserved verbatim from the original component.
  const openSession = React.useCallback(
    async (id: string, force = false) => {
      const listed = sessionsRef.current.find((session) => session.id === id);
      const listedProject = listed?.project_id ?? null;
      const alreadyActive = activeIdRef.current === id && (loadedIdRef.current === id || loadingIdRef.current === id);
      if (alreadyActive && !force) {
        setActiveChatSessionId(id);
        replaceUrl(id, activeSessionProjectRef.current ?? activeProjectIdRef.current ?? undefined);
        return;
      }

      resetRunState();
      const seq = ++loadSeqRef.current;
      tasksReqSeqRef.current += 1;
      openCheckSeqRef.current += 1;
      activeIdRef.current = id;
      loadingIdRef.current = id;
      loadedIdRef.current = null;
      // Project scope for session endpoints: the list summary's project, else an explicit
      // cross-project `?project=` navigation target. Do not guess the active project for a
      // session that is not in the current project's list (legacy `/chat?session=` deep links):
      // the detail response below adopts its real project.
      const requestedProjectId = listedProject ?? readUrlProjectId() ?? null;
      activeSessionProjectRef.current = requestedProjectId;
      bufferingRef.current = { sessionId: id, events: [] };
      setActiveId(id);
      // Existing session: history + tasks + live-only events stream (no `since`).
      setEventsSince(null);
      setEventsGen((n) => n + 1);
      setActiveChatSessionId(id);
      setDetailTitle("");
      // Seed the mode from the loaded list when available so the header badge does not flash
      // red-team while the session detail request is in flight.
      setDetailEngagementMode(listed?.engagement_mode ?? null);
      setDetailCommander(typeof listed?.commander === "boolean" ? listed.commander : null);
      setDetailCwd("");
      setLoadError(null);
      setTranscriptWarning(null);
      setTranscriptWarningDismissed(false);
      setLoadingSession(true);
      setSubagentKey(null);
      setTasksById({});
      setTasksSupported(true);
      setNotifications([]);
      replaceUrl(id);
      dispatch({ type: "reset", items: [] });
      resetScroll();
      setOpenMobile(false);
      void refreshTasks(id);

      const pendingRequestedAt = Date.now();
      try {
        const detail = await getSession(id, requestedProjectId);
        if (seq !== loadSeqRef.current) return;
        const detailRunning = detail.running === true;
        const items: TimelineItem[] = historyToTimeline(detail.messages);
        for (const report of detail.reviewer_reports ?? []) {
          if (!report?.id) continue;
          items.push({
            kind: "reviewer_report",
            id: report.id,
            reviewer: report.reviewer || "审查者",
            category: report.category || "",
            rule: report.rule || "",
            toolName: report.tool_name || "",
            detail: report.detail || "",
            action: report.action || "interrupted",
            createdAt:
              typeof report.created_at_ms === "number" && Number.isFinite(report.created_at_ms)
                ? report.created_at_ms
                : Date.now(),
          });
        }
        syncKnownToolIds(items);
        dispatch({ type: "reset", items });
        setNotifications(extractTaskNotifications(detail.messages));
        setPlan(detail.plan ?? null);
        setDetailTitle(detail.title);
        setDetailEngagementMode(detail.engagement_mode ?? null);
        setDetailCommander(typeof detail.commander === "boolean" ? detail.commander : null);
        setDetailCwd(detail.cwd ?? "");
        setTranscriptWarning(sessionTranscriptWarning(detail));
        setTranscriptWarningDismissed(false);
        setDetailOutputSchema(detail.output_schema ?? null);
        if (detail.pending_approvals) {
          setPendingPermissions((prev) =>
            mergePendingApprovalSnapshot(prev, id, detail.pending_approvals ?? [], pendingRequestedAt),
          );
        }
        setContextTokens(detail.context_tokens ?? null);
        setCompactThreshold(
          typeof detail.compact_threshold === "number" && detail.compact_threshold > 0
            ? detail.compact_threshold
            : undefined,
        );
        setInterrupted(detail.interrupted ? { reason: detail.interrupted_reason ?? null, at: Date.now() } : null);
        // Messages queued server-side are not in the persisted transcript yet; surface a notice
        // (they are restored as bubbles when their `user_message` event drains).
        setPendingQueuedState(detail.has_pending === true);
        // Session snapshot may already be mid-run (e.g. switched back while a long run is active):
        // restore running state immediately instead of waiting for the next live event.
        if (detailRunning) {
          resumedRunSessionRef.current = id;
          runningRef.current = true;
          stoppingRef.current = false;
          setRunning(true);
          setStopping(false);
          setRunStartedAt((prev) => prev ?? Date.now());
          setRunningSessionId(id);
          setInterrupted(null);
        }
        // Adopt the session's project (legacy `/chat/?session=<id>` deep links without `?project=`).
        const detailProjectId = detail.project_id ?? null;
        if (detailProjectId) {
          activeSessionProjectRef.current = detailProjectId;
          if (activeProjectIdRef.current !== detailProjectId) {
            setActiveProject(detailProjectId, { syncUrl: false });
          }
          replaceUrl(id, detailProjectId);
        } else if (activeProjectIdRef.current) {
          replaceUrl(id, activeProjectIdRef.current);
        }
        loadedIdRef.current = id;
        loadingIdRef.current = null;
        // Apply live events that arrived while history was loading (after the history reset above).
        const buffered = bufferingRef.current;
        bufferingRef.current = null;
        if (buffered && buffered.sessionId === id) {
          for (const event of buffered.events) processEvent(event, id);
        }
        if (runningRef.current) setInterrupted(null);
      } catch (error) {
        if (seq !== loadSeqRef.current) return;
        loadingIdRef.current = null;
        bufferingRef.current = null;
        // A 403 from a superseded project scope (user switched project while loading): drop it
        // silently instead of showing an error for the session we already left.
        if (
          isStaleScopeError(
            error,
            { projectId: requestedProjectId, sessionId: id },
            { projectId: activeSessionProjectRef.current, sessionId: id },
          )
        ) {
          return;
        }
        if (error instanceof ApiError && error.status === 404) {
          // Stale ?session= or deleted elsewhere: fall back to a clean draft.
          resetToDraft();
          toast.error("对话不存在或已被删除", { id: `missing-session-${id}` });
          void refreshSessions();
        } else {
          setLoadError(errorMessage(error));
        }
      } finally {
        if (seq === loadSeqRef.current) setLoadingSession(false);
      }
    },
    [
      processEvent,
      refreshSessions,
      refreshTasks,
      replaceUrl,
      resetScroll,
      resetRunState,
      resetToDraft,
      syncKnownToolIds,
      setActiveChatSessionId,
      setActiveProject,
      setOpenMobile,
      setPendingQueuedState,
      setRunningSessionId,
    ],
  );
  // biome-ignore lint/correctness/useExhaustiveDependencies: hook params are stable refs/setters from ChatPage; dependency lists are preserved verbatim from the original component.
  const newChat = React.useCallback(
    (shouldFocus = true) => {
      resetToDraft();
      setInput("");
      if (shouldFocus) setFocusNonce((n) => n + 1);
    },
    [resetToDraft],
  );
  // React to project switches (switcher, URL navigation): close the old session and return to
  // a fresh draft in the new project. An in-flight run keeps running on the server.
  // biome-ignore lint/correctness/useExhaustiveDependencies: hook params are stable refs/setters from ChatPage; dependency lists are preserved verbatim from the original component.
  React.useEffect(() => {
    const previous = previousProjectIdRef.current;
    previousProjectIdRef.current = activeProjectId;
    if (previous === activeProjectId || activeProjectId === null) return;
    // URL is navigating to a different session (e.g. command palette picked a session in another
    // project): let the `?session=` effect below open it instead of resetting here.
    if (paramSession && paramSession !== activeIdRef.current) return;
    // Next's searchParams can lag behind `window.location` (popstate, RSC navigation commit):
    // read the live URL so a pending session target is never reset or deleted.
    const urlSession = readUrlSessionId();
    if (urlSession && urlSession !== activeIdRef.current) return;
    const openId = activeIdRef.current;
    const loadingId = loadingIdRef.current;
    const sessionBelongs = Boolean(openId || loadingId) && activeSessionProjectRef.current === activeProjectId;
    if (previous === null) {
      // Initial project resolution after page load: keep a loading/opened session if it belongs here.
      if (sessionBelongs && openId) replaceUrl(openId, activeProjectId);
      else if (!openId && !loadingId && !urlSession) replaceUrl(null, activeProjectId);
      return;
    }
    if (sessionBelongs) {
      if (openId) replaceUrl(openId, activeProjectId);
      return;
    }
    if (!openId && !loadingId) {
      // A first send may still be creating the session in the old project (`activeId` is not
      // set until creation returns); invalidate it so it cannot be adopted into the new project.
      if (postingRef.current) {
        sendSeqRef.current += 1;
        resetToDraft();
        setInput("");
        clearPendingAttachments();
      }
      return;
    }
    // The live URL still targets a session (e.g. a cross-project navigation is still waiting for
    // its RSC payload, or a project switch is followed by an explicit navigation): leave the
    // session and its history entry untouched; the `?session=` effect / navigation owns it.
    if (urlSession) return;
    if (runningRef.current || postingRef.current) {
      toast.info("已切换项目", {
        id: "project-switch-running",
        description: "原会话仍在后台运行，未终止；已在新项目中打开新对话",
      });
    }
    sendSeqRef.current += 1;
    // A traffic/sitemap handoff ("发给 Agent 分析") may have just pre-filled the composer while
    // the target project was resolving asynchronously: keep those files and the draft prompt.
    const keepHandoff = handoffDraftRef.current !== null || pendingRef.current.length > 0;
    resetToDraft({ keepAttachments: keepHandoff });
    if (!keepHandoff) {
      setInput("");
      clearPendingAttachments();
    }
  }, [activeProjectId, paramSession, replaceUrl, resetToDraft, clearPendingAttachments]);
  // On unmount (navigating away) disconnect the events stream and clear transient refs; the run
  // itself keeps going on the server.
  // biome-ignore lint/correctness/useExhaustiveDependencies: hook params are stable refs/setters from ChatPage; dependency lists are preserved verbatim from the original component.
  React.useEffect(() => {
    return () => {
      loadSeqRef.current += 1;
      sendSeqRef.current += 1;
      tasksReqSeqRef.current += 1;
      openCheckSeqRef.current += 1;
      loadingIdRef.current = null;
      loadedIdRef.current = null;
      bufferingRef.current = null;
      resumedRunSessionRef.current = null;
      runningRef.current = false;
      stoppingRef.current = false;
      postingRef.current = false;
      stoppingTaskIdRef.current = null;
      autoContinueInFlightRef.current = false;
      discardDeltaBatch();
      for (const timer of permissionDismissTimersRef.current) window.clearTimeout(timer);
      permissionDismissTimersRef.current.clear();
      permissionSubmittingRef.current.clear();
      for (const item of pendingRef.current) revokePendingAttachmentPreview(item);
      pendingRef.current = [];
      setRunningSessionId(null);
    };
  }, [setRunningSessionId]);
  // Sync the active session with ?session=<id> in the URL.
  // biome-ignore lint/correctness/useExhaustiveDependencies: hook params are stable refs/setters from ChatPage; dependency lists are preserved verbatim from the original component.
  React.useEffect(() => {
    const previous = previousParamRef.current;
    previousParamRef.current = paramSession;
    if (paramSession) {
      void openSession(paramSession);
    } else {
      // Next's searchParams may lag behind a popstate/history URL that still carries `?session=`;
      // never let a draft reset delete that param — open the live URL's session instead.
      const urlSession = readUrlSessionId();
      if (urlSession) {
        if (activeIdRef.current !== urlSession) void openSession(urlSession);
        return;
      }
      // Navigating to /chat from an existing session clears the draft and focuses the composer.
      newChat(previous != null);
    }
  }, [paramSession, openSession, newChat]);

  return { replaceUrl, resetToDraft, openSession };
}
