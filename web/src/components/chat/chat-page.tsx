"use client";

import { Loader2, Paperclip } from "lucide-react";
import { useRouter, useSearchParams } from "next/navigation";
import * as React from "react";
import { toast } from "sonner";
import { useAppStore } from "@/components/app-store";
import { BrowserViewSheet } from "@/components/browser-view-sheet";
import { BlackboardPanel } from "@/components/chat/blackboard-panel";
import { ChatComposer } from "@/components/chat/chat-composer";
import { ChatComposerNotices, ChatInterruptedBanner } from "@/components/chat/chat-composer-notices";
import { ClearOutputSchemaDialog, EditResendDialog } from "@/components/chat/chat-dialogs";
import { ChatEmpty } from "@/components/chat/chat-empty";
import { ChatFilesPanel } from "@/components/chat/chat-files-panel";
import { ChatHeaderBar } from "@/components/chat/chat-header-bar";
import { LONG_THINKING_NOTICE_SECONDS, resolveSessionModeRedirect } from "@/components/chat/chat-page-helpers";
import {
  ChatLoadError,
  ChatReconnectingBanner,
  ScrollToBottomButton,
  TranscriptCorruptWarning,
} from "@/components/chat/chat-status-banners";
import { ChatTrafficPanel } from "@/components/chat/chat-traffic-panel";
import { ChatTranscript } from "@/components/chat/chat-transcript";
import { PermissionApprovalQueue } from "@/components/chat/permission-approval-card";
import { SubagentBar } from "@/components/chat/subagent-bar";
import { SubagentSheet } from "@/components/chat/subagent-sheet";
import { useChatAutoContinue } from "@/components/chat/use-chat-auto-continue";
import { useChatBranchActions } from "@/components/chat/use-chat-branch-actions";
import { useChatBrowserStatus } from "@/components/chat/use-chat-browser-status";
import { useChatEventProcessor } from "@/components/chat/use-chat-event-processor";
import { useChatHandoff } from "@/components/chat/use-chat-handoff";
import { useChatPermissions } from "@/components/chat/use-chat-permissions";
import { useChatRunControl } from "@/components/chat/use-chat-run-control";
import { useChatScroll } from "@/components/chat/use-chat-scroll";
import { useChatSend } from "@/components/chat/use-chat-send";
import { useChatSessionLoader } from "@/components/chat/use-chat-session-loader";
import { useChatSessionStream } from "@/components/chat/use-chat-session-stream";
import { CHAT_SIDE_PANEL_MIN_PX, useChatSidePanel } from "@/components/chat/use-chat-side-panel";
import { SitemapPanel } from "@/components/sitemap/sitemap-panel";
import { SitemapWorkbench } from "@/components/sitemap/sitemap-workbench";
import { Button } from "@/components/ui/button";
import { Sheet, SheetContent, SheetDescription, SheetTitle } from "@/components/ui/sheet";
import { useSidebar } from "@/components/ui/sidebar";
import { useChatTraffic } from "@/hooks/use-chat-traffic";
import { useDesktopSplit } from "@/hooks/use-desktop-split";
import { useModelContextWindow } from "@/hooks/use-model-context-window";
import { useElapsedSeconds } from "@/hooks/use-ticker";
import {
  buildPendingAttachment,
  MAX_ATTACHMENT_BYTES,
  MAX_ATTACHMENTS,
  type PendingAttachment,
  revokePendingAttachmentPreview,
} from "@/lib/attachments";
import { normalizeEngagementMode } from "@/lib/engagement";
import { formatTokens } from "@/lib/format";
import { scopeBadgeSummary } from "@/lib/projects";
import { sitemapUiActions, useSitemapUi } from "@/lib/sitemap-store";
import { initialRunState, type RetryNotice, runReducer } from "@/lib/stream";
import { buildSubagentEntries, type SubagentStatus } from "@/lib/subagent";
import type {
  AgentTask,
  EngagementMode,
  SessionPlan,
  SessionSummary,
  SseEvent,
  TaskNotification,
  UserItem,
} from "@/lib/types";
import { cn } from "@/lib/utils";

export function ChatPage({ commander = false }: { commander?: boolean } = {}) {
  const router = useRouter();
  const searchParams = useSearchParams();
  const paramSession = searchParams.get("session");
  const {
    meta,
    sessions,
    refreshSessions,
    updateSessionTitle,
    setActiveChatSessionId,
    setRunningSessionId,
    selectedModel,
    selectedModelInfo,
    selectedEffort,
    modelExplicit,
    effortExplicit,
    engagementModes,
    engagementMode,
    selectEngagementMode,
    pendingChatFiles,
    clearPendingChatFiles,
    pendingChatDraft,
    setPendingChatDraft,
    activeProjectId,
    activeProject,
    setActiveProject,
  } = useAppStore();
  const { setOpenMobile } = useSidebar();

  const [activeId, setActiveId] = React.useState<string | null>(null);
  const [detailTitle, setDetailTitle] = React.useState("");
  /** Session detail's engagement mode (from GET /api/sessions/{id}); null while unknown. */
  const [detailEngagementMode, setDetailEngagementMode] = React.useState<string | null>(null);
  /** Session detail's commander flag (from GET /api/sessions/{id}); null while unknown/loading. */
  const [detailCommander, setDetailCommander] = React.useState<boolean | null>(null);
  /** Effective working directory of the active session (from GET /api/sessions/{id}). */
  const [detailCwd, setDetailCwd] = React.useState("");
  const [detailOutputSchema, setDetailOutputSchema] = React.useState<Record<string, unknown> | boolean | null>(null);
  const [pendingClearOutputSchema, setPendingClearOutputSchema] = React.useState(false);
  const pendingClearOutputSchemaRef = React.useRef(false);
  const [clearOutputSchemaDialogOpen, setClearOutputSchemaDialogOpen] = React.useState(false);
  const [loadingSession, setLoadingSession] = React.useState<boolean>(() => Boolean(paramSession));
  const [loadError, setLoadError] = React.useState<string | null>(null);
  const [transcriptWarning, setTranscriptWarning] = React.useState<string | null>(null);
  const [transcriptWarningDismissed, setTranscriptWarningDismissed] = React.useState(false);

  const [run, dispatch] = React.useReducer(runReducer, initialRunState);
  const [running, setRunning] = React.useState(false);
  const [stopping, setStopping] = React.useState(false);
  const [posting, setPosting] = React.useState(false);
  const [input, setInput] = React.useState("");
  const inputRef = React.useRef(input);
  inputRef.current = input;
  const lastPrefilledDraftRef = React.useRef<string | null>(null);
  const handoffDraftRef = React.useRef<string | null>(null);
  const pendingComposerFocusRef = React.useRef(false);
  const [focusNonce, setFocusNonce] = React.useState(0);
  const [subagentKey, setSubagentKey] = React.useState<string | null>(null);
  // Background task records keyed by task id (= agentId); driven by `tasks` events + GET /tasks.
  const [tasksById, setTasksById] = React.useState<Record<string, AgentTask>>({});
  const [tasksSupported, setTasksSupported] = React.useState(true);
  // Main agent's numbered task plan (from `plan` SSE events / session detail `plan`).
  const [plan, setPlan] = React.useState<SessionPlan | null>(null);
  // `<task-notification>` blocks parsed from the persisted main transcript (history restore).
  const [notifications, setNotifications] = React.useState<TaskNotification[]>([]);
  // Events connection lifecycle: `eventsSince` is 0 for a freshly created session (replay all
  // buffered events) and null for an existing session (live-only). `eventsGen` forces a reconnect.
  const [eventsSince, setEventsSince] = React.useState<number | null>(null);
  const [eventsGen, setEventsGen] = React.useState(0);
  const [stoppingTaskId, setStoppingTaskId] = React.useState<string | null>(null);
  const [retryNotice, setRetryNotice] = React.useState<RetryNotice | null>(null);

  // Refs mirror state for use inside async flows and stable callbacks.
  const activeIdRef = React.useRef<string | null>(null);
  const loadedIdRef = React.useRef<string | null>(null);
  const loadingIdRef = React.useRef<string | null>(null);
  const runningRef = React.useRef(false);
  const stoppingRef = React.useRef(false);
  const postingRef = React.useRef(false);
  const stoppingTaskIdRef = React.useRef<string | null>(null);
  const currentRunIdRef = React.useRef<string | null>(null);
  /**
   * Ids of tool calls present in this session's timeline (history + live `tool_use_start`).
   * `subagent_event` frames are matched against this set so a late child event never creates a
   * phantom running subagent node, and buffered replays are not lost to stale render state.
   */
  const knownToolIdsRef = React.useRef<Set<string>>(new Set());
  const bufferingRef = React.useRef<{ sessionId: string; events: SseEvent[] } | null>(null);
  /**
   * Session id whose loaded snapshot was `running: true` (page refreshed mid-run). Its live-only
   * SSE stream missed everything emitted before the refresh, so when this run's `done` arrives
   * the page re-fetches the persisted session and reconciles the timeline.
   */
  const resumedRunSessionRef = React.useRef<string | null>(null);
  const loadSeqRef = React.useRef(0);
  const sendSeqRef = React.useRef(0);
  const previousParamRef = React.useRef<string | null | undefined>(undefined);
  const tasksReqSeqRef = React.useRef(0);
  /** Incremented for every live event applied to the active session (guards open-resync races). */
  const eventRevisionRef = React.useRef(0);
  /** Sequence of the latest reconnect `getSession` check so an older response never wins. */
  const openCheckSeqRef = React.useRef(0);
  /** Latest active project id (mirrored for async flows). */
  const activeProjectIdRef = React.useRef<string | null>(activeProjectId);
  activeProjectIdRef.current = activeProjectId;
  /** Latest project-scoped session list (mirrored so openSession stays identity-stable). */
  const sessionsRef = React.useRef<SessionSummary[]>(sessions);
  sessionsRef.current = sessions;
  /** Project id of the session currently open/loading (from list summary or detail). */
  const activeSessionProjectRef = React.useRef<string | null>(null);
  /** Previous active project id, to detect user-initiated project switches. */
  const previousProjectIdRef = React.useRef<string | null>(activeProjectId);
  /**
   * Session whose event stream last reported `connected`. Guards against a stale `connected`
   * state from the previous session briefly marking the new session's topology provider connected.
   */
  const eventsConnectedSessionRef = React.useRef<string | null>(null);

  const activeSession = React.useMemo(
    () => (activeId ? (sessions.find((session) => session.id === activeId) ?? null) : null),
    [activeId, sessions],
  );
  /**
   * Backend-reported session mode: the loaded detail first, then the project session list
   * summary. `undefined` while loading or for drafts; the route prop is only the fallback
   * until the backend answers, so the badge/panels can never contradict the session meta.
   */
  const activeSessionCommander = activeId
    ? detailCommander !== null
      ? detailCommander
      : typeof activeSession?.commander === "boolean"
        ? activeSession.commander
        : undefined
    : undefined;
  /** Effective UI mode: backend session mode wins over the route prop; drafts use the route. */
  const effectiveCommander = typeof activeSessionCommander === "boolean" ? activeSessionCommander : commander;
  /**
   * Session's owning project: summary/detail project first, else the loader's scoped project.
   * An active session whose project is still unknown must not borrow an unrelated active project
   * (that would be rejected with 403); drafts use the active project directly.
   */
  const activeSessionProjectId =
    activeSession?.project_id ?? activeSessionProjectRef.current ?? (activeId ? null : activeProjectId) ?? null;

  /** Last route redirect issued for a session-mode mismatch (guards duplicate/looping replace). */
  const modeRedirectRef = React.useRef<string | null>(null);
  React.useEffect(() => {
    if (!activeId || loadingSession || loadError) return;
    const sessionCommander = detailCommander ?? activeSession?.commander;
    if (typeof sessionCommander !== "boolean") return;
    if (typeof window === "undefined") return;
    const target = resolveSessionModeRedirect({
      routeCommander: commander,
      sessionCommander,
      href: window.location.href,
    });
    if (!target) {
      modeRedirectRef.current = null;
      return;
    }
    if (modeRedirectRef.current === target) return;
    modeRedirectRef.current = target;
    router.replace(target);
  }, [activeId, loadingSession, loadError, detailCommander, activeSession?.commander, commander, router]);

  const {
    setPendingPermissions,
    activePendingPermissions,
    clearPendingPermissions,
    handlePermissionDecide,
    handlePermissionDismiss,
    permissionSubmittingRef,
    permissionDismissTimersRef,
  } = useChatPermissions({ activeId, activeSessionProjectRef });
  /** Server queue still holds messages persisted nowhere (from `SessionDetail.has_pending`). */
  const [pendingQueued, setPendingQueued] = React.useState(false);
  const pendingQueuedRef = React.useRef(false);
  const setPendingQueuedState = React.useCallback((value: boolean) => {
    pendingQueuedRef.current = value;
    setPendingQueued(value);
  }, []);
  const [browserViewOpen, setBrowserViewOpen] = React.useState(false);
  const [trafficOpen, setTrafficOpen] = React.useState(false);
  const [sideTab, setSideTab] = React.useState<"traffic" | "sitemap" | "blackboard" | "files">("traffic");
  const [trafficScope, setTrafficScope] = React.useState<"session" | "all">("session");
  const sitemapUi = useSitemapUi();
  const chatTrafficStreamScope = React.useMemo(() => {
    if (trafficScope === "all") return activeProjectId ? { project_id: activeProjectId } : null;
    if (!activeId) return null;
    return {
      session_id: activeId,
      ...(activeSessionProjectId ? { project_id: activeSessionProjectId } : {}),
    };
  }, [trafficScope, activeProjectId, activeId, activeSessionProjectId]);
  const {
    entries: trafficEntries,
    connState: trafficConnState,
    error: trafficListError,
  } = useChatTraffic(!effectiveCommander && trafficOpen, effectiveCommander ? null : chatTrafficStreamScope);
  const isDesktopSplit = useDesktopSplit();
  const modelContextWindow = useModelContextWindow(selectedModel);

  // Context usage meter + interrupted-run recovery banner.
  const [contextTokens, setContextTokens] = React.useState<number | null>(null);
  const [compactThreshold, setCompactThreshold] = React.useState<number | undefined>(undefined);
  const [interrupted, setInterrupted] = React.useState<{ reason: string | null; at: number } | null>(null);
  const [continuing, setContinuing] = React.useState(false);
  const [autoContinuing, setAutoContinuing] = React.useState(false);
  const [autoContinue, setAutoContinue] = React.useState<{ sig: string; secondsLeft: number } | null>(null);
  const [runStartedAt, setRunStartedAt] = React.useState<number | null>(null);
  const continuingRef = React.useRef(false);
  /** Session id that the user explicitly stopped (suppresses auto-continue until a new user run). */
  const userStopRef = React.useRef<string | null>(null);
  const autoContinueInFlightRef = React.useRef(false);
  const autoContinueAttemptsRef = React.useRef<{ sig: string | null; count: number }>({ sig: null, count: 0 });
  const autoContinueCancelledSigRef = React.useRef<string | null>(null);
  const autoContinueFailedSigRef = React.useRef<string | null>(null);
  const autoContinueStartedSigRef = React.useRef<string | null>(null);
  const interruptedSigRef = React.useRef<string | null>(null);

  // Pending local attachments (uploaded on send, allowing new-draft paste before a session exists).
  const [pendingAttachments, setPendingAttachments] = React.useState<PendingAttachment[]>([]);
  const pendingRef = React.useRef<PendingAttachment[]>([]);
  const [dragActive, setDragActive] = React.useState(false);

  // Fork / Retry / Edit & Resend.
  const [branchBusy, setBranchBusy] = React.useState(false);
  const branchBusyRef = React.useRef(false);
  const [editTarget, setEditTarget] = React.useState<UserItem | null>(null);
  const [editText, setEditText] = React.useState("");

  const currentSessionTrafficCount = React.useMemo(
    () => (activeId ? trafficEntries.filter((e) => e.session_id === activeId).length : 0),
    [trafficEntries, activeId],
  );

  const { discardDeltaBatch, refreshTasks, processEvent, syncKnownToolIds } = useChatEventProcessor({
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
  });

  const { eventsState } = useChatSessionStream({
    activeId,
    sessionProjectId: activeSessionProjectId,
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
  });

  const { scrollRef, showScrollDown, resetScroll, scrollToBottom, handleScroll } = useChatScroll({
    run,
    loadingSession,
    loadError,
  });

  // Stable signature for one interruption instance (session + moment detected); reset per session switch.
  const interruptionSig = interrupted && activeId ? `${activeId}:${interrupted.at}` : null;
  interruptedSigRef.current = interruptionSig;
  const longThinkingActive = running && run.phase === "thinking";
  const thinkingElapsedSeconds = useElapsedSeconds(runStartedAt, longThinkingActive);
  const showLongThinkingNotice = longThinkingActive && thinkingElapsedSeconds >= LONG_THINKING_NOTICE_SECONDS;

  const commitPending = React.useCallback((next: PendingAttachment[]) => {
    pendingRef.current = next;
    setPendingAttachments(next);
  }, []);

  const clearPendingAttachments = React.useCallback(() => {
    for (const item of pendingRef.current) revokePendingAttachmentPreview(item);
    commitPending([]);
  }, [commitPending]);

  const addPendingFiles = React.useCallback(
    (files: File[]) => {
      if (!files || files.length === 0) return;
      const next = [...pendingRef.current];
      for (const file of files) {
        if (!file) continue;
        if (file.size === 0) {
          toast.error("已跳过空文件", { description: `${file.name || "未命名文件"} 大小为 0 字节` });
          continue;
        }
        if (file.size > MAX_ATTACHMENT_BYTES) {
          toast.error("文件超过 20MB 限制", {
            description: `${file.name}（${(file.size / (1024 * 1024)).toFixed(1)} MB）`,
          });
          continue;
        }
        if (next.length >= MAX_ATTACHMENTS) {
          toast.error("附件数量已达上限", { description: `一次最多添加 ${MAX_ATTACHMENTS} 个附件` });
          break;
        }
        next.push(buildPendingAttachment(file));
      }
      commitPending(next);
    },
    [commitPending],
  );

  const removePendingAttachment = React.useCallback(
    (localId: string) => {
      const target = pendingRef.current.find((p) => p.localId === localId);
      if (target) revokePendingAttachmentPreview(target);
      commitPending(pendingRef.current.filter((p) => p.localId !== localId));
    },
    [commitPending],
  );

  /** Prefill composer without clobbering user-typed text (replaces empty or previous prefill). */
  const applyDraftPrompt = React.useCallback((draftPrompt: string): boolean => {
    if (!draftPrompt.trim()) return false;
    const prev = inputRef.current;
    const previousPrefill = lastPrefilledDraftRef.current;
    const isEmptyOrOldPrefill = !prev.trim() || (previousPrefill !== null && prev === previousPrefill);
    let next = draftPrompt;
    let appended = false;
    if (!isEmptyOrOldPrefill) {
      if (prev.includes(draftPrompt)) {
        next = prev;
      } else {
        next = `${prev.replace(/\s+$/, "")}\n\n${draftPrompt}`;
        appended = true;
      }
    }
    lastPrefilledDraftRef.current = draftPrompt;
    inputRef.current = next;
    setInput(next);
    return appended;
  }, []);

  const { replaceUrl, resetToDraft, openSession } = useChatSessionLoader({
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
  });

  // Consume files handed off via global store (e.g. "发给 Agent 分析" from the /traffic page).
  // Declared AFTER the ?session= sync effect so mount-time session/draft resets run first
  // and never wipe files handed off during navigation.
  React.useEffect(() => {
    if (!pendingChatFiles || pendingChatFiles.length === 0) return;
    const files = pendingChatFiles.slice();
    clearPendingChatFiles();
    addPendingFiles(files);
  }, [pendingChatFiles, clearPendingChatFiles, addPendingFiles]);

  // Consume prompt draft handed off via global store (paired with pendingChatFiles from /traffic/).
  React.useEffect(() => {
    if (pendingChatDraft === null || !pendingChatDraft.trim()) return;
    const draft = pendingChatDraft;
    setPendingChatDraft(null);
    handoffDraftRef.current = draft;
    const appended = applyDraftPrompt(draft);
    toast.success("已放入输入框，确认后按 Enter 发送", {
      id: "traffic-agent-handoff",
      ...(appended ? { description: "输入框原有文字已保留，分析提示词已追加在下方" } : {}),
    });
    pendingComposerFocusRef.current = true;
  }, [pendingChatDraft, setPendingChatDraft, applyDraftPrompt]);

  // Once async session loading settles (openSession / ?session= transitions), make sure a pending
  // handoff draft was not wiped by a late reset, and focus the composer after it becomes enabled.
  React.useEffect(() => {
    if (loadingSession) return;
    const pending = handoffDraftRef.current;
    if (pending !== null) {
      handoffDraftRef.current = null;
      if (!inputRef.current.trim()) {
        lastPrefilledDraftRef.current = pending;
        inputRef.current = pending;
        setInput(pending);
      }
    }
    if (loadError) {
      pendingComposerFocusRef.current = false;
      return;
    }
    if (!pendingComposerFocusRef.current) return;
    pendingComposerFocusRef.current = false;
    setFocusNonce((n) => n + 1);
    const focusTimer = window.setTimeout(() => {
      const textarea = document.querySelector<HTMLTextAreaElement>('textarea[aria-label="消息输入框"]:not([disabled])');
      textarea?.focus();
    }, 60);
    return () => window.clearTimeout(focusTimer);
  }, [loadingSession, loadError]);

  const { send } = useChatSend({
    activeIdRef,
    activeProjectIdRef,
    activeSessionProjectRef,
    loadedIdRef,
    loadingIdRef,
    bufferingRef,
    tasksReqSeqRef,
    sendSeqRef,
    postingRef,
    runningRef,
    pendingClearOutputSchemaRef,
    inputRef,
    pendingRef,
    sessionsRef,
    userStopRef,
    resumedRunSessionRef,
    autoContinueAttemptsRef,
    autoContinueCancelledSigRef,
    autoContinueFailedSigRef,
    autoContinueStartedSigRef,
    commitPending,
    resetToDraft,
    resetScroll,
    replaceUrl,
    refreshSessions,
    setOpenMobile,
    setActiveChatSessionId,
    setActiveId,
    setEventsSince,
    setEventsGen,
    setDetailTitle,
    setDetailEngagementMode,
    setPendingClearOutputSchema,
    setDetailOutputSchema,
    setPosting,
    setRunning,
    setRunningSessionId,
    setLoadError,
    setInput,
    setAutoContinue,
    setTasksById,
    setTasksSupported,
    dispatch,
    selectedModel,
    selectedEffort,
    modelExplicit,
    effortExplicit,
    engagementMode,
    commander: effectiveCommander,
  });

  const { handleContinue, handleCancelAutoContinue } = useChatAutoContinue({
    activeId,
    activeIdRef,
    activeSessionProjectRef,
    interruptionSig,
    interruptedSigRef,
    running,
    loadingSession,
    continuing,
    setContinuing,
    autoContinuing,
    setAutoContinuing,
    autoContinue,
    setAutoContinue,
    setInterrupted,
    continuingRef,
    userStopRef,
    autoContinueInFlightRef,
    autoContinueAttemptsRef,
    autoContinueCancelledSigRef,
    autoContinueFailedSigRef,
    autoContinueStartedSigRef,
  });

  const { handleForkMessage, handleRetryMessage, handleOpenEditResend, handleSubmitEditResend } = useChatBranchActions({
    activeIdRef,
    activeSessionProjectRef,
    branchBusyRef,
    setBranchBusy,
    openSession,
    refreshSessions,
    setDetailEngagementMode,
    send,
    editTarget,
    editText,
    setEditTarget,
    setEditText,
  });

  const {
    handleTrafficSendToAgent,
    handleDragEnter,
    handleDragOver,
    handleDragLeave,
    handleDrop,
    handleSitemapDragOverCapture,
    handleSitemapDropCapture,
  } = useChatHandoff({
    addPendingFiles,
    applyDraftPrompt,
    handoffDraftRef,
    pendingComposerFocusRef,
    setFocusNonce,
    setDragActive,
    sitemapUi,
    activeProjectId,
    activeId,
    setTrafficOpen,
    setSideTab,
  });

  const { stop, handleStopTask } = useChatRunControl({
    activeIdRef,
    activeSessionProjectRef,
    userStopRef,
    resumedRunSessionRef,
    interruptedSigRef,
    autoContinueCancelledSigRef,
    setAutoContinue,
    stoppingRef,
    setStopping,
    clearPendingPermissions,
    stoppingTaskIdRef,
    setStoppingTaskId,
    refreshTasks,
  });

  const title = activeId ? activeSession?.title || detailTitle || "新对话" : "新对话";
  /** Active session's mode (detail first, then list summary); drafts use the mode chosen for the next session. */
  const sessionEngagementMode: EngagementMode = activeId
    ? normalizeEngagementMode(detailEngagementMode ?? activeSession?.engagement_mode)
    : engagementMode;
  /** Effective working directory: session meta cwd > project cwd > backend default cwd. */
  const effectiveCwd = (detailCwd || activeProject?.cwd || meta?.cwd || "").trim();
  /** Current project authorization scope badge (null when unconfigured / older backend). */
  const scopeBadge = scopeBadgeSummary(activeProject?.scope);
  const outputSchemaSummary = React.useMemo(() => {
    if (detailOutputSchema === null || detailOutputSchema === undefined) return "";
    try {
      const text = JSON.stringify(detailOutputSchema);
      return text.length > 240 ? `${text.slice(0, 240)}…` : text;
    } catch {
      return "自定义 JSON Schema";
    }
  }, [detailOutputSchema]);

  React.useEffect(() => {
    document.title = activeId
      ? `${title} · 0xSY Agent`
      : effectiveCommander
        ? "指挥 · 0xSY Agent"
        : "对话 · 0xSY Agent";
  }, [activeId, title, effectiveCommander]);

  const usage = run.usage;
  const hasUsage = Boolean(
    usage && (typeof usage.input_tokens === "number" || typeof usage.output_tokens === "number"),
  );
  const usageText = hasUsage
    ? `输入 ${formatTokens(usage?.input_tokens ?? 0)} · 输出 ${formatTokens(usage?.output_tokens ?? 0)}`
    : undefined;

  const hasItems = run.items.length > 0;
  const showTranscript = !loadingSession && !loadError && hasItems;

  const subagents = React.useMemo(
    () => buildSubagentEntries({ items: run.items, tasks: Object.values(tasksById), notifications }),
    [run.items, tasksById, notifications],
  );
  // Agent tool call id → live subagent task status, kept identity-stable across text deltas.
  const subagentToolStatusKey = React.useMemo(
    () =>
      subagents
        .filter((entry) => entry.tool)
        .map((entry) => `${entry.tool?.id}:${entry.status}`)
        .join("|"),
    [subagents],
  );
  // biome-ignore lint/correctness/useExhaustiveDependencies: subagentToolStatusKey is a deliberate memo trigger
  const subagentStatusByToolId = React.useMemo(() => {
    const map: Record<string, SubagentStatus> = {};
    for (const entry of subagents) {
      if (entry.tool) map[entry.tool.id] = entry.status;
    }
    return map;
  }, [subagentToolStatusKey]);
  const activeSubagent = React.useMemo(
    () => (subagentKey ? (subagents.find((entry) => entry.key === subagentKey) ?? null) : null),
    [subagentKey, subagents],
  );

  // Close the drawer if the selected subagent disappears (session switch / reset).
  React.useEffect(() => {
    if (subagentKey && !activeSubagent) setSubagentKey(null);
  }, [subagentKey, activeSubagent]);

  // Poll background tasks ONLY as a fallback while the events stream is not connected.
  // While connected, `tasks` events drive the snapshot (plus one GET /tasks per (re)connect).
  const hasActiveAsync = React.useMemo(
    () => subagents.some((entry) => entry.async && (entry.status === "running" || entry.status === "unknown")),
    [subagents],
  );
  const eventsConnected = eventsState === "connected";
  React.useEffect(() => {
    const id = activeId;
    if (!id || !hasActiveAsync || !tasksSupported || eventsConnected) return;
    const tick = () => {
      // Pause polling while the tab is hidden; the SSE reconnect / visibility flick will catch up.
      if (typeof document !== "undefined" && document.visibilityState === "hidden") return;
      if (activeIdRef.current === id) void refreshTasks(id);
    };
    tick();
    const timer = window.setInterval(tick, 1200);
    return () => window.clearInterval(timer);
  }, [activeId, hasActiveAsync, tasksSupported, eventsConnected, refreshTasks]);

  const showReconnecting = Boolean(activeId) && eventsState === "reconnecting";
  const showAutoContinueCountdown =
    interrupted && activeId && !running && autoContinue && interruptionSig && autoContinue.sig === interruptionSig
      ? autoContinue.secondsLeft
      : null;

  const { scopedBrowserStatus } = useChatBrowserStatus({
    activeId,
    items: run.items,
    sessionBrowserProjectId: activeSession?.project_id ?? activeProjectId,
    browserViewOpen,
    enabled: !effectiveCommander,
  });

  const {
    chatSplitRowRef,
    chatSideAsideRef,
    sidePanelWidth,
    sidePanelRenderWidth,
    sidePanelMaxWidth,
    sidePanelEffectiveWidth,
    sidePanelResizing,
    startSidePanelResize,
    handleSidePanelResizeKeyDown,
    resetSidePanelWidth,
  } = useChatSidePanel();

  const chatSideTabsBar = effectiveCommander ? null : (
    <div className="flex shrink-0 items-center gap-2 border-b px-3 py-2" data-testid="chat-side-tabs">
      <Button
        type="button"
        variant={sideTab === "traffic" ? "secondary" : "ghost"}
        size="xs"
        onClick={() => setSideTab("traffic")}
        aria-pressed={sideTab === "traffic"}
        data-testid="chat-side-tab-traffic"
        className="text-2xs"
      >
        流量
      </Button>
      <Button
        type="button"
        variant={sideTab === "sitemap" ? "secondary" : "ghost"}
        size="xs"
        onClick={() => setSideTab("sitemap")}
        aria-pressed={sideTab === "sitemap"}
        data-testid="chat-side-tab-sitemap"
        className="text-2xs"
      >
        路径图
      </Button>
      <Button
        type="button"
        variant={sideTab === "blackboard" ? "secondary" : "ghost"}
        size="xs"
        onClick={() => setSideTab("blackboard")}
        aria-pressed={sideTab === "blackboard"}
        data-testid="chat-side-tab-blackboard"
        className="text-2xs"
      >
        黑板
      </Button>
      <Button
        type="button"
        variant={sideTab === "files" ? "secondary" : "ghost"}
        size="xs"
        onClick={() => setSideTab("files")}
        aria-pressed={sideTab === "files"}
        data-testid="chat-side-tab-files"
        className="text-2xs"
      >
        文件
      </Button>
    </div>
  );

  const canChat = Boolean(activeProjectId || activeId);
  const chatSidePanelContent =
    sideTab === "traffic" ? (
      <ChatTrafficPanel
        key={activeId ?? "draft"}
        sessionId={activeId}
        projectId={activeSessionProjectId}
        entries={trafficEntries}
        connState={trafficConnState}
        listError={trafficListError}
        scope={trafficScope}
        onScopeChange={setTrafficScope}
        onClose={() => setTrafficOpen(false)}
        onSendToAgent={handleTrafficSendToAgent}
      />
    ) : sideTab === "blackboard" ? (
      <BlackboardPanel sessionId={activeId} projectId={activeSessionProjectId} />
    ) : sideTab === "files" ? (
      <ChatFilesPanel
        projectId={activeProjectId ?? activeSession?.project_id ?? null}
        projectName={activeProject?.name ?? activeSession?.project_name ?? null}
      />
    ) : (
      <SitemapPanel
        sessionId={activeId}
        embedded
        onRequestFloat={() => {
          sitemapUiActions.setFloatingOpen(true);
        }}
        onClose={() => {
          if (sideTab === "sitemap") setSideTab("traffic");
        }}
      />
    );

  return (
    // biome-ignore lint/a11y/noStaticElementInteractions: full-pane drag-and-drop file drop zone (pointer file drops only)
    <div
      className="relative flex h-full min-h-0 flex-1 flex-col"
      onDragEnter={handleDragEnter}
      onDragOver={handleDragOver}
      onDragLeave={handleDragLeave}
      onDrop={handleDrop}
    >
      {dragActive ? (
        <div
          className="glass-overlay pointer-events-none absolute inset-0 z-30 flex items-center justify-center p-4"
          data-testid="attachment-drop-overlay"
          aria-hidden="true"
        >
          <div className="flex flex-col items-center gap-2 rounded-xl border-2 border-dashed border-primary/50 bg-card/95 px-8 py-6 text-sm font-medium text-foreground shadow-sm">
            <Paperclip className="size-icon-md text-primary" />
            <span>松开以上传文件 / 图片</span>
          </div>
        </div>
      ) : null}
      {meta ? (
        <ChatHeaderBar
          commander={effectiveCommander}
          activeProject={activeProject}
          effectiveCwd={effectiveCwd}
          scopeBadge={scopeBadge}
          sessionEngagementMode={sessionEngagementMode}
          activeId={activeId}
          detailOutputSchema={detailOutputSchema}
          pendingClearOutputSchema={pendingClearOutputSchema}
          outputSchemaSummary={outputSchemaSummary}
          onOpenClearOutputSchema={() => setClearOutputSchemaDialogOpen(true)}
          onOpenFiles={() => {
            setSideTab("files");
            setTrafficOpen(true);
          }}
          trafficOpen={trafficOpen}
          onToggleTraffic={() => setTrafficOpen((v) => !v)}
          sitemapFloatingOpen={sitemapUi.floatingOpen}
          onToggleSitemap={() => sitemapUiActions.toggleFloating()}
          currentSessionTrafficCount={currentSessionTrafficCount}
          onOpenBrowserView={() => setBrowserViewOpen(true)}
          browserStatus={scopedBrowserStatus}
        />
      ) : null}
      <ChatReconnectingBanner show={showReconnecting} />

      <div ref={chatSplitRowRef} className="flex min-h-0 flex-1 flex-row">
        <div className="flex min-w-0 flex-1 flex-col">
          <div className="relative min-h-0 flex-1">
            <div ref={scrollRef} onScroll={handleScroll} className="scrollbar-thin h-full overflow-y-auto">
              {transcriptWarning && activeId && !loadingSession && !transcriptWarningDismissed ? (
                <TranscriptCorruptWarning
                  warning={transcriptWarning}
                  onDismiss={() => setTranscriptWarningDismissed(true)}
                />
              ) : null}
              {loadingSession ? (
                <div
                  className="flex h-full flex-col items-center justify-center gap-3 text-muted-foreground"
                  role="status"
                >
                  <Loader2 className="size-icon-md animate-spin" />
                  <span className="text-xs">正在加载对话…</span>
                </div>
              ) : loadError ? (
                <ChatLoadError
                  error={loadError}
                  onRetry={() => {
                    if (activeId) void openSession(activeId, true);
                  }}
                />
              ) : !hasItems ? (
                <ChatEmpty
                  commander={effectiveCommander}
                  onPick={(prompt) => void send(prompt)}
                  disabled={running || posting || !canChat}
                  project={activeProject}
                  engagementMode={sessionEngagementMode}
                  availableModes={engagementModes}
                  onEngagementModeChange={activeId ? undefined : selectEngagementMode}
                />
              ) : (
                <ChatTranscript
                  items={run.items}
                  phase={run.phase}
                  running={running}
                  runStartedAt={runStartedAt}
                  onOpenSubagent={setSubagentKey}
                  subagentStatusByToolId={subagentStatusByToolId}
                  onFork={handleForkMessage}
                  onRetry={handleRetryMessage}
                  onEditResend={handleOpenEditResend}
                  branchDisabled={branchBusy || loadingSession}
                />
              )}
            </div>
            {showTranscript ? (
              <ScrollToBottomButton
                showScrollDown={showScrollDown}
                running={running}
                onClick={() => scrollToBottom("smooth")}
              />
            ) : null}
          </div>

          <div className="shrink-0 bg-transparent px-4 pt-2 pb-[max(0.75rem,env(safe-area-inset-bottom))] md:px-6 md:pb-4">
            <div className="chat-measure flex flex-col gap-2">
              <ChatComposerNotices
                retryNotice={retryNotice}
                pendingQueued={pendingQueued}
                activeId={activeId}
                loadingSession={loadingSession}
                showLongThinkingNotice={showLongThinkingNotice}
                thinkingElapsedSeconds={thinkingElapsedSeconds}
              />
              <SubagentBar
                entries={subagents}
                plan={plan}
                sessionId={activeId}
                activeKey={subagentKey}
                onSelect={setSubagentKey}
                onStopTask={(entry) => void handleStopTask(entry)}
                stoppingTaskId={stoppingTaskId}
              />
              <ChatInterruptedBanner
                interrupted={interrupted}
                activeId={activeId}
                running={running}
                showAutoContinueCountdown={showAutoContinueCountdown}
                autoContinuing={autoContinuing}
                continuing={continuing}
                onContinue={handleContinue}
                onCancelAutoContinue={handleCancelAutoContinue}
              />
              <PermissionApprovalQueue
                requests={activePendingPermissions}
                onDecide={(request, decision) => void handlePermissionDecide(request, decision)}
                onDismiss={handlePermissionDismiss}
              />
              <div onDragOverCapture={handleSitemapDragOverCapture} onDropCapture={handleSitemapDropCapture}>
                <ChatComposer
                  value={input}
                  onChange={setInput}
                  onSend={() => void send(input)}
                  onInterrupt={() => void send(input, true)}
                  running={running}
                  stopping={stopping}
                  posting={posting}
                  onStop={() => void stop()}
                  usageText={usageText}
                  disabled={loadingSession || Boolean(loadError) || !canChat}
                  focusNonce={focusNonce}
                  contextTokens={contextTokens}
                  compactThreshold={compactThreshold}
                  contextWindow={modelContextWindow ?? selectedModelInfo?.context_window}
                  attachments={pendingAttachments}
                  onAddFiles={addPendingFiles}
                  onRemoveAttachment={removePendingAttachment}
                />
              </div>
            </div>
          </div>
        </div>

        {!effectiveCommander && trafficOpen && isDesktopSplit ? (
          <>
            {/* biome-ignore lint/a11y/useSemanticElements: interactive window splitter carries aria-valuemin/max/now, not a thematic <hr> */}
            <div
              role="separator"
              aria-orientation="vertical"
              aria-label="调整右侧面板宽度"
              aria-valuemin={CHAT_SIDE_PANEL_MIN_PX}
              aria-valuemax={sidePanelMaxWidth}
              aria-valuenow={sidePanelEffectiveWidth}
              title="拖动调整右侧面板宽度（双击恢复默认，方向键微调）"
              tabIndex={0}
              data-testid="chat-side-panel-resizer"
              data-resizing={sidePanelResizing ? "true" : "false"}
              onPointerDown={startSidePanelResize}
              onDragStart={(e) => e.preventDefault()}
              onKeyDown={handleSidePanelResizeKeyDown}
              onDoubleClick={resetSidePanelWidth}
              className="group/side-resizer relative z-20 -mx-1 flex w-2 shrink-0 cursor-col-resize touch-none items-stretch justify-center outline-none focus-visible:bg-primary/10"
            >
              <div
                className={cn(
                  "h-full w-1 transition-colors",
                  sidePanelResizing
                    ? "bg-primary/70"
                    : "bg-transparent group-hover/side-resizer:bg-primary/40 group-focus-visible/side-resizer:bg-primary/50",
                )}
              />
            </div>
            <aside
              ref={chatSideAsideRef}
              style={sidePanelRenderWidth !== null ? { width: sidePanelRenderWidth } : undefined}
              className={cn(
                "glass-bar flex min-h-0 min-w-[300px] max-w-[min(50%,calc(100%_-_360px))] shrink-0 flex-col border-l",
                sidePanelWidth === null && "w-[400px] xl:w-[440px] 2xl:w-[460px]",
              )}
              data-testid="chat-traffic-aside"
            >
              {chatSideTabsBar}
              <div className="@container flex min-h-0 flex-1 flex-col">{chatSidePanelContent}</div>
            </aside>
          </>
        ) : null}
      </div>

      {!effectiveCommander && !isDesktopSplit ? (
        <Sheet open={trafficOpen} onOpenChange={setTrafficOpen}>
          <SheetContent
            side="right"
            showCloseButton={false}
            className="flex w-[92vw] max-w-none flex-col gap-0 p-0 sm:max-w-none"
            data-testid="chat-traffic-sheet"
          >
            <SheetTitle className="sr-only">会话流量</SheetTitle>
            <SheetDescription className="sr-only">当前会话实时 HTTP 流量列表与请求详情</SheetDescription>
            {chatSideTabsBar}
            <div className="@container flex min-h-0 flex-1 flex-col">{chatSidePanelContent}</div>
          </SheetContent>
        </Sheet>
      ) : null}

      <SubagentSheet
        open={Boolean(subagentKey && activeSubagent)}
        onOpenChange={(next) => {
          if (!next) setSubagentKey(null);
        }}
        entries={subagents}
        activeKey={subagentKey}
        onSelect={setSubagentKey}
        sessionId={activeId}
        projectId={activeSessionProjectId}
        onStopTask={(entry) => void handleStopTask(entry)}
        stoppingTaskId={stoppingTaskId}
      />

      <EditResendDialog
        editTarget={editTarget}
        editText={editText}
        branchBusy={branchBusy}
        onEditTextChange={setEditText}
        onClose={() => setEditTarget(null)}
        onSubmit={() => void handleSubmitEditResend()}
      />

      <ClearOutputSchemaDialog
        open={clearOutputSchemaDialogOpen}
        outputSchemaSummary={outputSchemaSummary}
        onOpenChange={setClearOutputSchemaDialogOpen}
        onConfirm={() => {
          pendingClearOutputSchemaRef.current = true;
          setPendingClearOutputSchema(true);
          setClearOutputSchemaDialogOpen(false);
          toast.success("已标记清除结构化输出格式", { description: "将在下一条消息发送成功后生效" });
        }}
      />

      {!effectiveCommander ? (
        <>
          <BrowserViewSheet
            open={browserViewOpen}
            onOpenChange={setBrowserViewOpen}
            sessionId={activeId}
            projectId={activeSessionProjectId}
          />
          <SitemapWorkbench sessionId={activeId} />
        </>
      ) : null}
    </div>
  );
}
