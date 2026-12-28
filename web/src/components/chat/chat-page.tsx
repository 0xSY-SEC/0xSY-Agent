"use client";

import {
  AlertTriangle,
  ArrowDown,
  CircleAlert,
  FolderGit2,
  GitBranch,
  Globe,
  Loader2,
  Monitor,
  Network,
  Paperclip,
  RefreshCw,
  ShieldCheck,
  Waypoints,
} from "lucide-react";
import { useSearchParams } from "next/navigation";
import * as React from "react";
import { toast } from "sonner";
import { useAppStore } from "@/components/app-store";
import { BLANK_BROWSER_PAGE_TITLE, BrowserViewSheet, normalizeBrowserPageTitle } from "@/components/browser-view-sheet";
import { BlackboardPanel } from "@/components/chat/blackboard-panel";
import { EngagementModeBadge } from "@/components/engagement-mode-badge";
import { ProjectBadge } from "@/components/projects/project-badge";
import { SitemapPanel } from "@/components/sitemap/sitemap-panel";
import { SitemapWorkbench } from "@/components/sitemap/sitemap-workbench";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Sheet, SheetContent, SheetDescription, SheetTitle } from "@/components/ui/sheet";
import { useSidebar } from "@/components/ui/sidebar";
import { Textarea } from "@/components/ui/textarea";
import { useChatTraffic } from "@/hooks/use-chat-traffic";
import { type SessionResetInfo, useSessionEvents } from "@/hooks/use-session-events";
import { useElapsedSeconds } from "@/hooks/use-ticker";
import {
  ApiError,
  abortSession,
  continueSession,
  createProjectSession,
  deleteSession,
  forkSession,
  getSession,
  getSessionTasks,
  isPermissionGoneError,
  type MessageAttachment,
  normalizeTaskList,
  postMessage,
  postPermissionDecision,
  stopTask,
  uploadAttachment,
} from "@/lib/api";
import {
  buildPendingAttachment,
  fileToDataUrl,
  imagesToPendingAttachments,
  isImageFile,
  MAX_ATTACHMENT_BYTES,
  MAX_ATTACHMENTS,
  MAX_OPTIMISTIC_IMAGE_BYTES,
  type PendingAttachment,
  revokePendingAttachmentPreview,
} from "@/lib/attachments";
import { type BrowserStatus, browserStatusForSession, getBrowserStatus } from "@/lib/browser";
import { normalizeEngagementMode } from "@/lib/engagement";
import { formatElapsed, formatTokens } from "@/lib/format";
import { historyToTimeline, isContinuePromptText, resolveMessageIndex } from "@/lib/history";
import { normalizePlan } from "@/lib/plan";
import { scopeBadgeSummary } from "@/lib/projects";
import {
  buildSitemapDropMarkdown,
  parseSitemapDragPayload,
  SITEMAP_DRAG_MIME,
  SITEMAP_DROP_PROMPT,
} from "@/lib/sitemap";
import { sitemapRefFileName } from "@/lib/sitemap-layout";
import { registerSitemapChatHandoff, sitemapUiActions, useSitemapUi } from "@/lib/sitemap-store";
import { initialRunState, type RetryNotice, retryNoticeFromEvent, runReducer, type SendIntent } from "@/lib/stream";
import {
  buildSubagentEntries,
  extractTaskNotifications,
  isAsyncAgentResult,
  type SubagentEntry,
  type SubagentStatus,
} from "@/lib/subagent";
import type {
  AgentTask,
  EngagementMode,
  PermissionDecision,
  SessionPlan,
  SessionSummary,
  SseEvent,
  TaskNotification,
  TimelineItem,
  UserItem,
} from "@/lib/types";
import { cn, errorMessage, isRecord } from "@/lib/utils";
import { ChatComposer } from "./chat-composer";
import { ChatEmpty } from "./chat-empty";
import { ChatTrafficPanel } from "./chat-traffic-panel";
import { ChatTranscript } from "./chat-transcript";
import { ChatModelBadges } from "./model-selector";
import { type PendingPermission, PermissionApprovalQueue } from "./permission-approval-card";
import { SessionFilesSheet } from "./session-files-sheet";
import { SubagentBar } from "./subagent-bar";
import { SubagentSheet } from "./subagent-sheet";

/**
 * Run events that imply the MAIN run is active even if its `run_start` happened before we
 * attached. `subagent_event` is deliberately absent: background subagents keep forwarding child
 * events after their launching run ends, and those must never mark the main session running.
 */
const RUN_ACTIVITY_EVENT_TYPES = new Set<string>([
  "text_delta",
  "thinking_delta",
  "assistant_message",
  "tool_use_start",
  "tool_result",
  "turn_done",
  "user_message",
]);

/** Run progress events that clear a previous `llm_retry` banner once the model recovers. */
const RETRY_CLEAR_EVENT_TYPES = new Set<string>([
  "text_delta",
  "thinking_delta",
  "tool_use_start",
  "tool_result",
  "assistant_message",
  "subagent_event",
  "turn_done",
  "error",
]);

/** Events that indicate main-run activity (used to detect missed `done` / racy open resyncs). */
const MAIN_RUN_EVENT_TYPES = new Set<string>([...RUN_ACTIVITY_EVENT_TYPES, "run_start", "done", "error"]);

/** Show a slow-reasoning reminder after this many seconds in the thinking phase. */
const LONG_THINKING_NOTICE_SECONDS = 180;

/** Delay before automatically resuming an interrupted idle session. */
const AUTO_CONTINUE_COUNTDOWN_SECONDS = 8;

/** Max auto-continue attempts allowed for the same interruption before staying manual. */
const AUTO_CONTINUE_MAX_ATTEMPTS = 2;

/** Persisted custom width of the docked right panel (px); absent = responsive CSS default. */
const CHAT_SIDE_PANEL_WIDTH_KEY = "oxsy.chat.sidePanelWidth";
const CHAT_SIDE_PANEL_MIN_PX = 300;
const CHAT_SIDE_PANEL_MAX_PX = 960;
/** Minimum width kept for the center conversation column while resizing the right panel. */
const CHAT_MAIN_MIN_PX = 360;

/** Time window for coalescing high-frequency streaming deltas into one reducer dispatch. */
const DELTA_BATCH_WINDOW_MS = 50;

/**
 * Streaming text/thinking deltas (including forwarded subagent deltas) only extend the timeline
 * and can be merged before reaching the reducer. Every other event flushes the pending batch
 * first so ordering is preserved.
 */
function isBatchableDelta(event: SseEvent): boolean {
  if (event.type === "text_delta" || event.type === "thinking_delta") return true;
  if (event.type !== "subagent_event" || !event.event) return false;
  return event.event.type === "text_delta" || event.event.type === "thinking_delta";
}

/** Client-side preflight ceiling below the backend's ~2MB request-body/content limit. */
const MAX_MESSAGE_BYTES = 1.5 * 1024 * 1024;
const LENGTH_ERROR_RE =
  /length limit exceeded|payload too large|content too large|request entity too large|message too long|too many bytes|exceeds? (?:the )?(?:max(?:imum)? )?(?:message )?length|内容过长|消息.{0,6}过长|超过.{0,6}(?:长度|限制)/i;

function utf8ByteLength(text: string): number {
  if (!text) return 0;
  try {
    return new TextEncoder().encode(text).length;
  } catch {
    return text.length * 3;
  }
}

/** Read `?session=` from the live browser URL (null during SSR or when absent). */
function readUrlSessionId(): string | null {
  if (typeof window === "undefined") return null;
  try {
    const value = new URL(window.location.href).searchParams.get("session");
    const trimmed = value?.trim();
    return trimmed ? trimmed : null;
  } catch {
    return null;
  }
}

/** Map backend send failures (400/413, especially `length limit exceeded`) to readable Chinese. */
function describeSendError(error: unknown): { title: string; message: string } {
  const status = error instanceof ApiError ? error.status : 0;
  const raw = errorMessage(error);
  if (status === 413 || LENGTH_ERROR_RE.test(raw)) {
    return {
      title: "消息内容过长",
      message: "消息内容过长，请精简后再发送（单条消息上限约 2MB）",
    };
  }
  if (status === 400 && raw && !/[\u4e00-\u9fff]/.test(raw)) {
    return { title: "请求无效", message: "请求无效，请检查消息内容后重试" };
  }
  return { title: status === 400 ? "请求无效" : "发送失败", message: raw };
}

/** Prefer a `client_id` echoed in the POST /messages response; fall back to the locally sent id. */
function acceptedClientId(result: unknown, fallback: string): string {
  if (!isRecord(result)) return fallback;
  const echoed = result.client_id;
  return typeof echoed === "string" && echoed.trim() ? echoed.trim() : fallback;
}

function newClientId(): string {
  try {
    if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") return crypto.randomUUID();
  } catch {
    // randomUUID unavailable (insecure context) — fall through to a local id.
  }
  return `c-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 10)}`;
}

function agentTasksEqual(a: AgentTask, b: AgentTask): boolean {
  return (
    a.id === b.id &&
    a.kind === b.kind &&
    a.status === b.status &&
    a.description === b.description &&
    a.agent_type === b.agent_type &&
    a.model === b.model &&
    a.started_at === b.started_at &&
    a.ended_at === b.ended_at &&
    a.duration_ms === b.duration_ms &&
    a.turns === b.turns &&
    a.input_tokens === b.input_tokens &&
    a.output_tokens === b.output_tokens &&
    a.error === b.error
  );
}

/** Merge task snapshots while preserving object identity for unchanged tasks (and the map itself). */
function reconcileTaskMap(prev: Record<string, AgentTask>, list: AgentTask[]): Record<string, AgentTask> {
  const prevKeys = Object.keys(prev);
  let unchanged = prevKeys.length === list.length;
  const next: Record<string, AgentTask> = {};
  for (let i = 0; i < list.length; i += 1) {
    const task = list[i];
    const existing = prev[task.id];
    const kept = existing && agentTasksEqual(existing, task) ? existing : task;
    next[task.id] = kept;
    if (kept !== existing || prevKeys[i] !== task.id) unchanged = false;
  }
  if (unchanged && Object.keys(next).length === prevKeys.length) return prev;
  return next;
}

// ---------------------------------------------------------------------------
// Interactive permission approvals (session-level SSE `permission_request` /
// `permission_resolved` → pending cards → POST /api/sessions/{id}/permission)
// ---------------------------------------------------------------------------

/** Delay before a card rejected as expired/resolved (409/404) is removed from the UI. */
const PERMISSION_DISMISS_DELAY_MS = 1200;

/** Build a pending-approval record from a `permission_request` event (null when malformed). */
function pendingPermissionFromEvent(event: SseEvent, fallbackSessionId: string): PendingPermission | null {
  if (event.type !== "permission_request") return null;
  const requestId = typeof event.request_id === "string" ? event.request_id.trim() : "";
  if (!requestId) return null;
  const eventSessionId = typeof event.session_id === "string" ? event.session_id.trim() : "";
  const sessionId = eventSessionId || fallbackSessionId;
  if (!sessionId) return null;
  const toolName = typeof event.tool_name === "string" && event.tool_name.trim() ? event.tool_name.trim() : "tool";
  const expiresRaw = event.expires_at_ms;
  const expiresAtMs =
    typeof expiresRaw === "number" && Number.isFinite(expiresRaw) && expiresRaw > 0 ? expiresRaw : null;
  return {
    sessionId,
    requestId,
    toolName,
    reason: typeof event.reason === "string" ? event.reason : "",
    summary: typeof event.summary === "string" ? event.summary : "",
    expiresAtMs,
    receivedAt: Date.now(),
  };
}

/** Add a pending request, deduped by `request_id`; events from another session are ignored. */
function addPendingPermission(
  prev: Record<string, PendingPermission[]>,
  request: PendingPermission,
  streamSessionId: string,
): Record<string, PendingPermission[]> {
  if (!streamSessionId || request.sessionId !== streamSessionId) return prev;
  const current = prev[request.sessionId] ?? [];
  const existing = current.find((item) => item.requestId === request.requestId);
  if (existing) {
    // Replay / reconnect duplicate: refresh metadata without touching local submit/error state.
    if (
      existing.toolName === request.toolName &&
      existing.reason === request.reason &&
      existing.summary === request.summary &&
      existing.expiresAtMs === request.expiresAtMs
    ) {
      return prev;
    }
    const updated: PendingPermission = {
      ...existing,
      toolName: request.toolName,
      reason: request.reason,
      summary: request.summary,
      expiresAtMs: request.expiresAtMs,
    };
    return {
      ...prev,
      [request.sessionId]: current.map((item) => (item.requestId === request.requestId ? updated : item)),
    };
  }
  return { ...prev, [request.sessionId]: [...current, request] };
}

/** Remove one pending request for a session (drops the session entry when it becomes empty). */
function removePendingPermission(
  prev: Record<string, PendingPermission[]>,
  sessionId: string,
  requestId: string,
): Record<string, PendingPermission[]> {
  const current = prev[sessionId];
  if (!current || current.length === 0) return prev;
  const next = current.filter((item) => item.requestId !== requestId);
  if (next.length === current.length) return prev;
  const copy = { ...prev };
  if (next.length === 0) delete copy[sessionId];
  else copy[sessionId] = next;
  return copy;
}

/** Patch fields of one pending request (keeps identity when the request is already gone). */
function patchPendingPermission(
  prev: Record<string, PendingPermission[]>,
  sessionId: string,
  requestId: string,
  patch: Partial<PendingPermission>,
): Record<string, PendingPermission[]> {
  const current = prev[sessionId];
  if (!current || current.length === 0) return prev;
  let changed = false;
  const next = current.map((item) => {
    if (item.requestId !== requestId) return item;
    changed = true;
    return { ...item, ...patch };
  });
  if (!changed) return prev;
  return { ...prev, [sessionId]: next };
}

function dragHasFiles(event: React.DragEvent): boolean {
  return Array.from(event.dataTransfer?.types ?? []).includes("Files");
}

function extractDroppedFiles(dataTransfer: DataTransfer | null): File[] {
  if (!dataTransfer) return [];
  const direct = Array.from(dataTransfer.files ?? []);
  if (direct.length > 0) return direct;
  const fromItems: File[] = [];
  for (const item of Array.from(dataTransfer.items ?? [])) {
    if (item.kind !== "file") continue;
    const file = item.getAsFile();
    if (file) fromItems.push(file);
  }
  return fromItems;
}

/** `true` on `lg` (>=1024px) and wider, where the traffic panel docks inline instead of a drawer. */
function useDesktopSplit(): boolean {
  const [isDesktop, setIsDesktop] = React.useState(false);
  React.useEffect(() => {
    const mq = window.matchMedia("(min-width: 1024px)");
    const update = () => setIsDesktop(mq.matches);
    update();
    mq.addEventListener("change", update);
    return () => mq.removeEventListener("change", update);
  }, []);
  return isDesktop;
}

export function ChatPage() {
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
  /** Effective working directory of the active session (from GET /api/sessions/{id}). */
  const [detailCwd, setDetailCwd] = React.useState("");
  const [loadingSession, setLoadingSession] = React.useState<boolean>(() => Boolean(paramSession));
  const [loadError, setLoadError] = React.useState<string | null>(null);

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
  const [browserStatus, setBrowserStatus] = React.useState<BrowserStatus | null>(null);
  const [retryNotice, setRetryNotice] = React.useState<RetryNotice | null>(null);
  // Pending interactive tool-permission approvals keyed by session id; only the active session renders.
  const [pendingPermissions, setPendingPermissions] = React.useState<Record<string, PendingPermission[]>>({});
  /** Server queue still holds messages persisted nowhere (from `SessionDetail.has_pending`). */
  const [pendingQueued, setPendingQueued] = React.useState(false);
  const pendingQueuedRef = React.useRef(false);
  const setPendingQueuedState = React.useCallback((value: boolean) => {
    pendingQueuedRef.current = value;
    setPendingQueued(value);
  }, []);
  const [browserViewOpen, setBrowserViewOpen] = React.useState(false);
  const [trafficOpen, setTrafficOpen] = React.useState(false);
  const [filesOpen, setFilesOpen] = React.useState(false);
  const [sideTab, setSideTab] = React.useState<"traffic" | "sitemap" | "blackboard">("traffic");
  const chatSplitRowRef = React.useRef<HTMLDivElement>(null);
  const chatSideAsideRef = React.useRef<HTMLElement>(null);
  const sidePanelDragCleanupRef = React.useRef<(() => void) | null>(null);
  const [sidePanelWidth, setSidePanelWidth] = React.useState<number | null>(null);
  const [sidePanelResizing, setSidePanelResizing] = React.useState(false);
  const sitemapUi = useSitemapUi();
  const prevSitemapDockNonceRef = React.useRef<number | null>(null);
  const { entries: trafficEntries, connState: trafficConnState } = useChatTraffic();
  const isDesktopSplit = useDesktopSplit();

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

  /** Rebuild the known-tool id set from a timeline (history load / session reset). */
  const syncKnownToolIds = React.useCallback((items: TimelineItem[]) => {
    const ids = new Set<string>();
    for (const item of items) if (item.kind === "tool") ids.add(item.id);
    knownToolIdsRef.current = ids;
  }, []);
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
  /** Request ids with an in-flight `POST /permission` (double-submit guard). */
  const permissionSubmittingRef = React.useRef<Set<string>>(new Set());
  /** Timeout ids scheduled to remove locally-expired permission cards after a 409/404. */
  const permissionDismissTimersRef = React.useRef<Set<number>>(new Set());
  /** Latest pending-permission map mirrored for async decision handlers. */
  const pendingPermissionsRef = React.useRef<Record<string, PendingPermission[]>>(pendingPermissions);
  pendingPermissionsRef.current = pendingPermissions;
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

  const scrollRef = React.useRef<HTMLDivElement>(null);
  const stickRef = React.useRef(true);
  const [showScrollDown, setShowScrollDown] = React.useState(false);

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

  const resetScroll = React.useCallback(() => {
    stickRef.current = true;
    setShowScrollDown(false);
  }, []);

  // Drop local run state when switching sessions / starting a new chat. Disconnecting the events
  // stream does NOT cancel the server run (background work keeps going).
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

  const refreshTasks = React.useCallback(async (sessionId: string) => {
    if (!sessionId || activeIdRef.current !== sessionId) return;
    const seq = ++tasksReqSeqRef.current;
    try {
      const list = await getSessionTasks(sessionId);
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
  const reconcileResumedRun = React.useCallback(
    async (sessionId: string, seqAtDone: number) => {
      try {
        const detail = await getSession(sessionId);
        if (seqAtDone !== loadSeqRef.current || activeIdRef.current !== sessionId) return;
        if (detail.running === true || runningRef.current || postingRef.current || currentRunIdRef.current !== null) {
          // A following run already owns the live timeline; never clobber its events.
          return;
        }
        const items = historyToTimeline(detail.messages);
        syncKnownToolIds(items);
        dispatch({ type: "reconcile", items });
        setNotifications(extractTaskNotifications(detail.messages));
        setPlan(detail.plan ?? null);
        setDetailEngagementMode(detail.engagement_mode ?? null);
        setPendingQueuedState(detail.has_pending === true);
      } catch {
        // Best-effort resync: the live timeline stays as-is when the snapshot cannot be fetched.
      }
    },
    [setPendingQueuedState, syncKnownToolIds],
  );

  /** Re-read `has_pending` after a run settles / on reconnect so restored queue notices stay honest. */
  const refreshPendingQueue = React.useCallback(
    async (sessionId: string) => {
      try {
        const detail = await getSession(sessionId);
        if (activeIdRef.current !== sessionId) return;
        setPendingQueuedState(detail.has_pending === true);
      } catch {
        // Best-effort: keep the last known queue indicator.
      }
    },
    [setPendingQueuedState],
  );

  /** Drop pending permission cards (all sessions, or one session) and cancel their removal timers. */
  const clearPendingPermissions = React.useCallback((sessionId?: string) => {
    if (sessionId) {
      setPendingPermissions((prev) => {
        if (!(sessionId in prev)) return prev;
        const copy = { ...prev };
        delete copy[sessionId];
        return copy;
      });
      return;
    }
    for (const timer of permissionDismissTimersRef.current) window.clearTimeout(timer);
    permissionDismissTimersRef.current.clear();
    setPendingPermissions((prev) => (Object.keys(prev).length === 0 ? prev : {}));
  }, []);

  const activePendingPermissions = React.useMemo(
    () => (activeId ? (pendingPermissions[activeId] ?? []).filter((item) => item.sessionId === activeId) : []),
    [pendingPermissions, activeId],
  );

  const handlePermissionDecide = React.useCallback(async (request: PendingPermission, decision: PermissionDecision) => {
    const { sessionId, requestId } = request;
    if (!sessionId || !requestId) return;
    if (permissionSubmittingRef.current.has(requestId)) return;
    permissionSubmittingRef.current.add(requestId);
    setPendingPermissions((prev) =>
      patchPendingPermission(prev, sessionId, requestId, {
        submitting: true,
        submittingDecision: decision,
        error: undefined,
      }),
    );
    try {
      await postPermissionDecision(sessionId, requestId, decision);
      permissionSubmittingRef.current.delete(requestId);
      // The matching `permission_resolved` event may already have removed the card.
      setPendingPermissions((prev) => removePendingPermission(prev, sessionId, requestId));
    } catch (error) {
      permissionSubmittingRef.current.delete(requestId);
      // The card was already removed (abort, timeout or another tab resolved it): skip stale errors.
      const stillPresent = (pendingPermissionsRef.current[sessionId] ?? []).some(
        (item) => item.requestId === requestId,
      );
      if (!stillPresent) return;
      if (isPermissionGoneError(error)) {
        // 409 (expired / already resolved) or 404 (unknown request): show 已过期, then close.
        toast.error("权限请求已过期", {
          id: `permission-gone-${requestId}`,
          description: "该请求已超时、被取消或已处理，卡片将自动关闭",
        });
        setPendingPermissions((prev) =>
          patchPendingPermission(prev, sessionId, requestId, {
            submitting: false,
            submittingDecision: undefined,
            error: undefined,
            expired: true,
          }),
        );
        const timer = window.setTimeout(() => {
          permissionDismissTimersRef.current.delete(timer);
          setPendingPermissions((prev) => removePendingPermission(prev, sessionId, requestId));
        }, PERMISSION_DISMISS_DELAY_MS);
        permissionDismissTimersRef.current.add(timer);
      } else {
        const message = errorMessage(error);
        setPendingPermissions((prev) =>
          patchPendingPermission(prev, sessionId, requestId, {
            submitting: false,
            submittingDecision: undefined,
            error: `提交失败：${message}`,
          }),
        );
        toast.error("提交权限决定失败", { description: message });
      }
    }
  }, []);

  const handlePermissionDismiss = React.useCallback((request: PendingPermission) => {
    permissionSubmittingRef.current.delete(request.requestId);
    setPendingPermissions((prev) => removePendingPermission(prev, request.sessionId, request.requestId));
  }, []);

  // Apply one session-stream event: timeline reducer + page-level run/task side effects.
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

  // While an existing session's history is loading, live stream events are buffered so they can
  // be applied right after the history reset (never wiped by it and never out of order).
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
   * Skipped whenever live events arrived meanwhile or local sends/branches are in flight.
   */
  const reconcileOnOpen = React.useCallback(
    async (sessionId: string) => {
      if (activeIdRef.current !== sessionId) return;
      if (loadingIdRef.current === sessionId || bufferingRef.current?.sessionId === sessionId) return;
      const seq = loadSeqRef.current;
      const revision = eventRevisionRef.current;
      const check = ++openCheckSeqRef.current;
      try {
        const detail = await getSession(sessionId);
        if (check !== openCheckSeqRef.current) return;
        if (loadSeqRef.current !== seq || activeIdRef.current !== sessionId) return;
        if (loadingIdRef.current === sessionId || bufferingRef.current?.sessionId === sessionId) return;
        // Live events arrived while the snapshot was in flight: they are newer than the
        // snapshot, so trust them and let normal reducers/reconcileResumedRun handle the state.
        if (eventRevisionRef.current !== revision) return;
        if (postingRef.current || branchBusyRef.current) return;
        const serverRunning = detail.running === true;
        // A successful snapshot also recovers a session whose initial openSession load failed.
        setLoadError(null);
        if (serverRunning) {
          setPendingQueuedState(detail.has_pending === true);
          if (!runningRef.current) {
            // Adopted an in-flight run (missed `run_start`, or the initial history load failed):
            // pick up the persisted snapshot so the timeline is not empty while it streams.
            const items = historyToTimeline(detail.messages);
            syncKnownToolIds(items);
            dispatch({ type: "reconcile", items });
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
        // Server is idle now.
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
        const items = historyToTimeline(detail.messages);
        syncKnownToolIds(items);
        dispatch({ type: "reconcile", items });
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
  const handleEventsReset = React.useCallback(
    async (info: SessionResetInfo): Promise<boolean> => {
      const id = activeIdRef.current;
      if (!id || id !== info.sessionId) return false;
      const seq = loadSeqRef.current;
      const check = ++openCheckSeqRef.current;
      try {
        const detail = await getSession(info.sessionId);
        if (check !== openCheckSeqRef.current) return false;
        if (loadSeqRef.current !== seq || activeIdRef.current !== info.sessionId) return false;
        discardDeltaBatch();
        const items = historyToTimeline(detail.messages);
        syncKnownToolIds(items);
        dispatch({ type: "reconcile", items });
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

  const handleEventsOpen = React.useCallback(
    (sourceSessionId: string) => {
      const id = activeIdRef.current;
      if (!id || id !== sourceSessionId) return;
      // One GET /tasks snapshot on every (re)connect; live updates then come from `tasks` events.
      void refreshTasks(id);
      // Verify `running` on every open so a `done` missed while disconnected cannot stick.
      void reconcileOnOpen(id);
    },
    [reconcileOnOpen, refreshTasks],
  );

  const { state: eventsState } = useSessionEvents({
    sessionId: activeId,
    initialSince: eventsSince,
    generation: eventsGen,
    onEvent: handleSessionEvent,
    onOpen: handleEventsOpen,
    onReset: handleEventsReset,
  });

  const resetToDraft = React.useCallback(
    (opts?: { keepAttachments?: boolean }) => {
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
      setDetailCwd("");
      setLoadError(null);
      setLoadingSession(false);
      setSubagentKey(null);
      setTasksById({});
      setTasksSupported(true);
      setNotifications([]);
      clearPendingPermissions();
      resetRunState(opts);
      dispatch({ type: "reset", items: [] });
      replaceUrl(null, activeProjectIdRef.current ?? undefined);
      setActiveChatSessionId(null);
      resetScroll();
    },
    [clearPendingPermissions, replaceUrl, resetScroll, resetRunState, setActiveChatSessionId],
  );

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
      activeSessionProjectRef.current = listedProject;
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
      setDetailCwd("");
      setLoadError(null);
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

      try {
        const detail = await getSession(id);
        if (seq !== loadSeqRef.current) return;
        const detailRunning = detail.running === true;
        const items: TimelineItem[] = historyToTimeline(detail.messages);
        syncKnownToolIds(items);
        dispatch({ type: "reset", items });
        setNotifications(extractTaskNotifications(detail.messages));
        setPlan(detail.plan ?? null);
        setDetailTitle(detail.title);
        setDetailEngagementMode(detail.engagement_mode ?? null);
        setDetailCwd(detail.cwd ?? "");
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
      if (deltaBatchTimerRef.current !== null) {
        window.clearTimeout(deltaBatchTimerRef.current);
        deltaBatchTimerRef.current = null;
      }
      pendingDeltasRef.current = [];
      for (const timer of permissionDismissTimersRef.current) window.clearTimeout(timer);
      permissionDismissTimersRef.current.clear();
      permissionSubmittingRef.current.clear();
      for (const item of pendingRef.current) revokePendingAttachmentPreview(item);
      pendingRef.current = [];
      setRunningSessionId(null);
    };
  }, [setRunningSessionId]);

  // Sync the active session with ?session=<id> in the URL.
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

  /** Adopt a freshly created session (`POST /api/projects/{id}/sessions`) as the current active session. */
  const adoptCreatedSession = React.useCallback(
    (session: SessionSummary): string => {
      const id = session.id;
      const projectId = session.project_id ?? activeProjectIdRef.current;
      activeSessionProjectRef.current = projectId;
      activeIdRef.current = id;
      loadedIdRef.current = id;
      loadingIdRef.current = null;
      bufferingRef.current = null;
      setActiveId(id);
      // Freshly created session: replay buffered events from seq 0 so racing run events aren't lost.
      setEventsSince(0);
      setEventsGen((n) => n + 1);
      setDetailTitle(session.title);
      setDetailEngagementMode(session.engagement_mode ?? null);
      setActiveChatSessionId(id);
      replaceUrl(id, projectId ?? undefined);
      void refreshSessions();
      tasksReqSeqRef.current += 1;
      setTasksById({});
      setTasksSupported(true);
      return id;
    },
    [refreshSessions, replaceUrl, setActiveChatSessionId],
  );

  /**
   * Send a text message (+ optional pending attachments) to the active session or an explicit
   * `options.sessionId`. Returns `true` when accepted by the backend.
   */
  const send = React.useCallback(
    async (
      raw: string,
      requestedInterrupt?: boolean,
      options?: { sessionId?: string | null; attachments?: PendingAttachment[] },
    ): Promise<boolean> => {
      const text = raw.trim();
      const items = options?.attachments ?? (options?.sessionId ? [] : pendingRef.current);
      if ((!text && items.length === 0) || postingRef.current) return false;
      if (!options?.sessionId && !activeIdRef.current && !activeProjectIdRef.current) {
        toast.error("请先创建或选择项目", { description: "会话需要归属于某个项目，才能开始新对话" });
        return false;
      }
      // Preflight the backend's ~2MB message cap BEFORE creating a session or clearing the input.
      const textBytes = utf8ByteLength(text);
      if (textBytes > MAX_MESSAGE_BYTES) {
        toast.error("消息内容过长", {
          description: `消息约 ${(textBytes / (1024 * 1024)).toFixed(1)} MB，超过单条消息上限（约 2MB），请精简后再发送`,
        });
        return false;
      }

      // An explicit user send resets auto-continue tracking and the manual-stop guard.
      userStopRef.current = null;
      // A new user message supersedes the refreshed-run resync (a fresh run owns the timeline).
      resumedRunSessionRef.current = null;
      autoContinueAttemptsRef.current = { sig: null, count: 0 };
      autoContinueCancelledSigRef.current = null;
      autoContinueFailedSigRef.current = null;
      autoContinueStartedSigRef.current = null;
      setAutoContinue(null);

      const targetOverride = options?.sessionId && options.sessionId !== activeIdRef.current ? options.sessionId : null;
      const isRunning = targetOverride ? false : runningRef.current;
      const intent: SendIntent = isRunning ? (requestedInterrupt ? "interrupt" : "queue") : "send";
      const mode = intent === "queue" ? "queue" : intent === "interrupt" ? "interrupt" : undefined;
      const clientId = newClientId();
      const seq = sendSeqRef.current;
      // Only forward model/reasoning overrides when the user explicitly picked them; otherwise
      // omit both so the backend applies the current global settings (which may have changed).
      const explicitModel = modelExplicit ? selectedModel.trim() || undefined : undefined;
      const explicitEffort = effortExplicit ? selectedEffort.trim() || undefined : undefined;

      postingRef.current = true;
      setPosting(true);
      setLoadError(null);
      setOpenMobile(false);

      /** Session created on demand for this send; rolled back if the first message fails. */
      let createdSessionId: string | null = null;

      const restoreSentInput = () => {
        if (!text || inputRef.current.trim()) return false;
        inputRef.current = text;
        setInput(text);
        return true;
      };

      const restorePendingAttachments = (snapshot: PendingAttachment[]) => {
        if (snapshot.length === 0) return;
        const seen = new Set<string>();
        const unique = snapshot.filter((item) => {
          if (seen.has(item.localId)) return false;
          seen.add(item.localId);
          return true;
        });
        const rebuilt = unique.map((item) => {
          const next = buildPendingAttachment(item.file);
          return item.status === "error" ? { ...next, status: "error" as const, error: item.error } : next;
        });
        commitPending(rebuilt);
      };

      /** Restore the composer text / attachments after the send was invalidated by a switch. */
      const restoreAbandonedDraft = (opts: { text?: boolean; attachments?: boolean }): boolean => {
        let restored = false;
        if (opts.text && restoreSentInput()) restored = true;
        if (opts.attachments && items.length > 0 && pendingRef.current.length === 0) {
          restorePendingAttachments(items);
          restored = true;
        }
        return restored;
      };

      /** Session switch / reset invalidated this send before it reached the server. */
      const notifyStaleSend = (opts: { text?: boolean; attachments?: boolean }): void => {
        const restored = restoreAbandonedDraft(opts);
        toast.info("已切换会话，消息未发送", {
          id: "send-stale-draft",
          description: restored
            ? "发送过程中切换了会话，未发送的消息已恢复到输入框。"
            : "发送过程中切换了会话，消息未发送。",
        });
      };

      /** Session switch raced a failed POST: restore the draft and report the failure. */
      const notifyStaleSendFailure = (error: unknown, opts: { text?: boolean; attachments?: boolean }): void => {
        const info = describeSendError(error);
        const restored = restoreAbandonedDraft(opts);
        toast.error(info.title, {
          id: "send-stale-failure",
          description: restored ? `${info.message}（发送过程中切换了会话，草稿已恢复到输入框）` : info.message,
        });
      };

      /** The POST already landed in a session the user has since navigated away from. */
      const notifyLandedInOtherSession = (sessionId: string): void => {
        const title = sessionsRef.current.find((session) => session.id === sessionId)?.title?.trim();
        void refreshSessions();
        toast.info("消息已发送到原会话", {
          id: "send-landed-other-session",
          description: title
            ? `发送过程中切换了会话，消息已成功发送到「${title}」，请到原会话中查看。`
            : "发送过程中切换了会话，消息已成功发送到原会话，请到会话列表中查看。",
        });
      };

      /** Delete a session created for this failed send and return the UI to the draft. */
      const discardCreatedSession = async (restore?: () => void): Promise<boolean> => {
        const created = createdSessionId;
        if (!created) return false;
        createdSessionId = null;
        resetToDraft();
        restore?.();
        try {
          await deleteSession(created);
        } catch {
          // Best-effort cleanup — never block the composer on a failed rollback DELETE.
        }
        void refreshSessions();
        return true;
      };

      const abandonCreatedSessionQuietly = () => {
        const created = createdSessionId;
        createdSessionId = null;
        if (created) void deleteSession(created).catch(() => {});
      };

      const ensureTargetSessionId = async (): Promise<string | null> => {
        if (options?.sessionId) return options.sessionId;
        if (activeIdRef.current) return activeIdRef.current;
        // First send in a draft: create a project-scoped session meta (`POST /projects/{id}/sessions`),
        // then attach the events stream with since=0 so run events are replayed even if they race.
        const projectId = activeProjectIdRef.current;
        if (!projectId) throw new ApiError(400, "请先创建或选择项目，再开始对话");
        const created = await createProjectSession(projectId, engagementMode);
        if (sendSeqRef.current !== seq || activeProjectIdRef.current !== projectId) {
          // Session switched, project changed or composer reset while creating — discard the
          // orphan so it cannot be adopted into another project's draft.
          if (created.id) void deleteSession(created.id).catch(() => {});
          return null;
        }
        if (!created.id) throw new ApiError(0, "后端未返回会话 ID");
        const adoptedId = adoptCreatedSession({
          id: created.id,
          title: created.title || "新对话",
          updated_at: Math.floor(Date.now() / 1000),
          message_count: 0,
          project_id: created.project_id || projectId,
          // Trust only what the backend confirmed (old backends omit the field → red_team).
          engagement_mode: created.engagement_mode,
        });
        createdSessionId = adoptedId;
        return adoptedId;
      };

      // Pure text (no attachments): preserve the immediate optimistic-bubble flow.
      if (items.length === 0) {
        inputRef.current = "";
        setInput("");
        resetScroll();
        dispatch({ type: "send", text, clientId, intent });

        let sessionId = options?.sessionId ?? activeIdRef.current;
        const draftCreation = !sessionId;
        try {
          if (!sessionId) sessionId = await ensureTargetSessionId();
          if (!sessionId || sendSeqRef.current !== seq) {
            if (sendSeqRef.current !== seq) {
              abandonCreatedSessionQuietly();
              notifyStaleSend({ text: true });
            }
            return false;
          }
          const result = await postMessage(sessionId, {
            content: text,
            model: explicitModel,
            reasoning_effort: explicitEffort,
            mode,
            client_id: clientId,
          });
          if (sendSeqRef.current !== seq) {
            // The POST already reached the server: the message landed in the original session.
            // Keep that session (do not delete it) and tell the user where the message went.
            createdSessionId = null;
            notifyLandedInOtherSession(sessionId);
            return false;
          }
          // Message landed — the session now has content and must be kept.
          createdSessionId = null;
          dispatch({ type: "accepted", clientId: acceptedClientId(result, clientId), accepted: result.accepted });
          // The session meta now has transcript content and will appear in the project session list.
          void refreshSessions();
          return true;
        } catch (error) {
          if (sendSeqRef.current !== seq) {
            abandonCreatedSessionQuietly();
            notifyStaleSendFailure(error, { text: true });
            return false;
          }
          const info = describeSendError(error);
          if (await discardCreatedSession(restoreSentInput)) {
            toast.error(info.title, { description: info.message });
            return false;
          }
          if (draftCreation) {
            // Session creation failed before any session existed: restore the text, drop the
            // optimistic failed bubble and return to the empty state (mode selector stays usable).
            restoreSentInput();
            dispatch({ type: "reset", items: [] });
            toast.error("创建对话失败", { description: info.message });
            return false;
          }
          dispatch({ type: "fail", message: info.message, clientId });
          const fallbackTitle = sessionId ? "发送失败" : "创建对话失败";
          toast.error(info.title === "发送失败" ? fallbackTitle : info.title, { description: info.message });
          return false;
        } finally {
          if (sendSeqRef.current === seq) {
            postingRef.current = false;
            setPosting(false);
          }
        }
      }

      // Attachments flow: upload raw bytes first (keeping text + cards on failure), then post.
      let optimisticAdded = false;
      let targetSessionId = options?.sessionId ?? activeIdRef.current;
      try {
        const sessionId = await ensureTargetSessionId();
        if (!sessionId || sendSeqRef.current !== seq) {
          if (sendSeqRef.current !== seq) {
            abandonCreatedSessionQuietly();
            notifyStaleSend({ text: true, attachments: true });
          }
          return false;
        }
        targetSessionId = sessionId;

        const sentIds = new Set(items.map((it) => it.localId));
        commitPending(
          pendingRef.current.map((p) =>
            sentIds.has(p.localId) && !p.uploaded ? { ...p, status: "uploading" as const, error: undefined } : p,
          ),
        );

        const uploadResults = await Promise.all(
          items.map(async (item) => {
            if (item.uploaded) return { localId: item.localId, ok: true as const, info: item.uploaded };
            try {
              const info = await uploadAttachment(sessionId, item.file, item.file.name, item.file.type || undefined);
              return { localId: item.localId, ok: true as const, info };
            } catch (err) {
              return { localId: item.localId, ok: false as const, error: errorMessage(err) };
            }
          }),
        );
        if (sendSeqRef.current !== seq) {
          abandonCreatedSessionQuietly();
          notifyStaleSend({ text: true, attachments: true });
          return false;
        }

        // Cache successful uploads on still-present cards so retrying never re-uploads them.
        const byLocal = new Map(uploadResults.map((r) => [r.localId, r]));
        commitPending(
          pendingRef.current.map((p) => {
            const r = byLocal.get(p.localId);
            if (!r) return p;
            if (r.ok) return { ...p, status: "ready" as const, uploaded: r.info, error: undefined };
            return { ...p, status: "error" as const, error: r.error, uploaded: undefined };
          }),
        );

        const failed = uploadResults.filter((r) => !r.ok);
        if (failed.length > 0) {
          const firstFailed = failed[0];
          const detailMsg = firstFailed && !firstFailed.ok ? firstFailed.error : "请移除失败的附件后重试";
          if (createdSessionId) {
            // Uploads failed before the first message could be sent — don't leave an empty session.
            const pendingSnapshot = pendingRef.current.slice();
            await discardCreatedSession(() => restorePendingAttachments(pendingSnapshot));
          }
          toast.error("附件上传失败", { description: detailMsg });
          return false;
        }

        const messageAttachments: MessageAttachment[] = [];
        for (const r of uploadResults) {
          if (!r.ok) continue;
          messageAttachments.push({
            id: r.info.id,
            filename: r.info.filename || undefined,
            media_type: r.info.media_type || undefined,
            kind: r.info.kind,
          });
        }

        // Data URLs for optimistic bubble images (survive revoking composer object URLs).
        const imagePromises = items
          .filter((it) => isImageFile(it.file) && it.file.size <= MAX_OPTIMISTIC_IMAGE_BYTES)
          .map((it) => fileToDataUrl(it.file).catch(() => it.previewUrl || ""));
        const resolvedImages = await Promise.all(imagePromises);
        if (sendSeqRef.current !== seq) {
          abandonCreatedSessionQuietly();
          notifyStaleSend({ text: true, attachments: true });
          return false;
        }
        const optimisticImages = resolvedImages.filter((src) => Boolean(src));

        // Clear sent cards (revoke their object URLs now that data URLs are ready) + unchanged input.
        for (const p of pendingRef.current) if (sentIds.has(p.localId)) revokePendingAttachmentPreview(p);
        commitPending(pendingRef.current.filter((p) => !sentIds.has(p.localId)));
        if (inputRef.current.trim() === text) {
          inputRef.current = "";
          setInput("");
        }
        resetScroll();
        dispatch({
          type: "send",
          text,
          clientId,
          intent,
          ...(optimisticImages.length > 0 ? { images: optimisticImages } : {}),
        });
        optimisticAdded = true;

        const result = await postMessage(sessionId, {
          content: text,
          model: explicitModel,
          reasoning_effort: explicitEffort,
          mode,
          client_id: clientId,
          attachments: messageAttachments,
        });
        if (sendSeqRef.current !== seq) {
          // The POST already reached the server: the message + attachments landed in `sessionId`.
          createdSessionId = null;
          notifyLandedInOtherSession(sessionId);
          return false;
        }
        createdSessionId = null;
        dispatch({ type: "accepted", clientId: acceptedClientId(result, clientId), accepted: result.accepted });
        void refreshSessions();
        return true;
      } catch (error) {
        if (sendSeqRef.current !== seq) {
          abandonCreatedSessionQuietly();
          notifyStaleSendFailure(error, { text: true, attachments: true });
          return false;
        }
        const info = describeSendError(error);
        const remainingPending = pendingRef.current.slice();
        if (
          await discardCreatedSession(() => {
            restorePendingAttachments([...items, ...remainingPending]);
            restoreSentInput();
          })
        ) {
          toast.error(info.title, { description: info.message });
          return false;
        }
        if (optimisticAdded) dispatch({ type: "fail", message: info.message, clientId });
        toast.error(info.title === "发送失败" ? (targetSessionId ? "发送失败" : "创建对话失败") : info.title, {
          description: info.message,
        });
        return false;
      } finally {
        if (sendSeqRef.current === seq) {
          postingRef.current = false;
          setPosting(false);
        }
      }
    },
    [
      adoptCreatedSession,
      commitPending,
      refreshSessions,
      resetScroll,
      resetToDraft,
      setOpenMobile,
      selectedModel,
      selectedEffort,
      modelExplicit,
      effortExplicit,
      engagementMode,
    ],
  );

  const continueRun = React.useCallback(async (auto: boolean) => {
    const id = activeIdRef.current;
    if (!id || continuingRef.current) return;
    continuingRef.current = true;
    if (auto) setAutoContinuing(true);
    else setContinuing(true);
    try {
      await continueSession(id);
      if (activeIdRef.current !== id) return;
      // `run_start` on the SSE stream will also clear this and mark the session running.
      setInterrupted(null);
    } catch (error) {
      if (activeIdRef.current !== id) return;
      if (auto) {
        // Stop the auto path on failure: keep the manual banner (and its toast) instead.
        const sig = interruptedSigRef.current;
        if (sig) autoContinueFailedSigRef.current = sig;
        setAutoContinue(null);
      }
      toast.error(auto ? "自动续跑失败" : "继续运行失败", { description: errorMessage(error) });
    } finally {
      continuingRef.current = false;
      if (activeIdRef.current === id) {
        if (auto) setAutoContinuing(false);
        else setContinuing(false);
      }
    }
  }, []);

  const handleContinue = React.useCallback(() => {
    // Manual action takes over: cancel any pending countdown and do not re-arm it for this interruption.
    const sig = interruptedSigRef.current;
    if (sig) autoContinueCancelledSigRef.current = sig;
    setAutoContinue(null);
    void continueRun(false);
  }, [continueRun]);

  const handleCancelAutoContinue = React.useCallback(() => {
    const sig = interruptedSigRef.current;
    if (sig) autoContinueCancelledSigRef.current = sig;
    setAutoContinue(null);
  }, []);

  // Start an auto-continue countdown once per interruption when the session is idle and eligible.
  React.useEffect(() => {
    if (!interruptionSig || !activeId || running || loadingSession) return;
    if (continuing || autoContinuing || continuingRef.current || autoContinueInFlightRef.current) return;
    if (userStopRef.current === activeId) return;
    if (autoContinueStartedSigRef.current === interruptionSig) return;
    if (autoContinueCancelledSigRef.current === interruptionSig) return;
    if (autoContinueFailedSigRef.current === interruptionSig) return;
    const attempts = autoContinueAttemptsRef.current;
    if (attempts.sig === interruptionSig && attempts.count >= AUTO_CONTINUE_MAX_ATTEMPTS) return;
    autoContinueStartedSigRef.current = interruptionSig;
    setAutoContinue({ sig: interruptionSig, secondsLeft: AUTO_CONTINUE_COUNTDOWN_SECONDS });
  }, [interruptionSig, activeId, running, loadingSession, continuing, autoContinuing]);

  // Drop any stale countdown once the interruption resolves or the session changes.
  React.useEffect(() => {
    if (!interruptionSig) setAutoContinue(null);
  }, [interruptionSig]);

  const autoContinueCounting = Boolean(
    autoContinue && interruptionSig && autoContinue.sig === interruptionSig && !running,
  );
  React.useEffect(() => {
    if (!autoContinueCounting) return;
    const timer = window.setInterval(() => {
      setAutoContinue((prev) => {
        if (!prev) return prev;
        return prev.secondsLeft > 0 ? { ...prev, secondsLeft: prev.secondsLeft - 1 } : prev;
      });
    }, 1000);
    return () => window.clearInterval(timer);
  }, [autoContinueCounting]);

  React.useEffect(() => {
    if (!autoContinue || autoContinue.secondsLeft > 0) return;
    if (autoContinue.sig !== interruptionSig) {
      setAutoContinue(null);
      return;
    }
    if (running || continuingRef.current || autoContinueInFlightRef.current) return;
    if (userStopRef.current && userStopRef.current === activeIdRef.current) {
      setAutoContinue(null);
      return;
    }
    const sig = autoContinue.sig;
    const attempts = autoContinueAttemptsRef.current;
    const count = attempts.sig === sig ? attempts.count : 0;
    if (count >= AUTO_CONTINUE_MAX_ATTEMPTS) {
      autoContinueFailedSigRef.current = sig;
      setAutoContinue(null);
      return;
    }
    autoContinueAttemptsRef.current = { sig, count: count + 1 };
    autoContinueInFlightRef.current = true;
    setAutoContinue(null);
    void continueRun(true).finally(() => {
      autoContinueInFlightRef.current = false;
    });
  }, [autoContinue, interruptionSig, running, continueRun]);

  /** Fork a session at a message index (resolving exact raw `messages` index from fresh detail). */
  const runBranchAction = React.useCallback(
    async (mode: "fork" | "retry" | "edit", item: TimelineItem, overrideText?: string) => {
      const sessionId = activeIdRef.current;
      if (!sessionId || branchBusyRef.current) return;
      branchBusyRef.current = true;
      setBranchBusy(true);
      try {
        // 1. Fetch authoritative `messages` right now and map the bubble to its exact array index.
        const detail = await getSession(sessionId);
        if (activeIdRef.current !== sessionId) return;
        const messageIndex = resolveMessageIndex(item, detail.messages);
        const includeMessage = mode === "fork";

        // 2. Create the forked branch on the server.
        const forked = await forkSession(sessionId, {
          message_index: messageIndex,
          include_message: includeMessage,
        });
        if (activeIdRef.current !== sessionId) return;
        const newId = forked.session_id;
        void refreshSessions();

        // 3. Open the new branch (sets activeIdRef, ?session=<newId>, and activeChatSessionId).
        await openSession(newId, true);
        if (activeIdRef.current !== newId) return;
        if (forked.engagement_mode) setDetailEngagementMode(forked.engagement_mode);

        if (mode === "fork") {
          toast.success("已创建分支会话", forked.title ? { description: forked.title } : undefined);
          return;
        }

        // 4. Retry / Edit & Resend: explicitly pass the new session id (avoids stale closure ids).
        const textToSend = overrideText !== undefined ? overrideText : item.kind === "user" ? item.text : "";
        // Restore the original bubble's images as uploadable attachments (pure-image messages
        // are allowed to be re-sent with an empty text body).
        const imageSources = item.kind === "user" ? (item.images ?? []) : [];
        const attachments = imageSources.length > 0 ? await imagesToPendingAttachments(imageSources) : [];
        if (activeIdRef.current !== newId) return;
        if (imageSources.length > 0 && attachments.length === 0 && !textToSend.trim()) {
          toast.error("无法恢复原消息中的图片附件", {
            description: "请使用「编辑并重发」重新添加图片后再发送",
          });
          return;
        }
        if (imageSources.length > 0 && attachments.length < imageSources.length) {
          toast.warning("部分原消息图片未能恢复为附件", {
            description: `已恢复 ${attachments.length}/${imageSources.length} 张图片`,
          });
        }
        await send(textToSend, false, { sessionId: newId, attachments });
      } catch (error) {
        toast.error("创建分支失败", { description: errorMessage(error) });
      } finally {
        branchBusyRef.current = false;
        setBranchBusy(false);
      }
    },
    [openSession, refreshSessions, send],
  );

  const handleForkMessage = React.useCallback(
    (item: TimelineItem) => {
      void runBranchAction("fork", item);
    },
    [runBranchAction],
  );

  const handleRetryMessage = React.useCallback(
    (item: UserItem) => {
      if (!item.text.trim() && (item.images?.length ?? 0) === 0) {
        toast.info("该消息没有可重试的内容");
        return;
      }
      void runBranchAction("retry", item);
    },
    [runBranchAction],
  );

  const handleOpenEditResend = React.useCallback((item: UserItem) => {
    setEditTarget(item);
    setEditText(item.text);
  }, []);

  const handleSubmitEditResend = React.useCallback(async () => {
    const target = editTarget;
    const text = editText.trim();
    const hasImages = (target?.images?.length ?? 0) > 0;
    if (!target || (!text && !hasImages) || branchBusyRef.current) return;
    setEditTarget(null);
    await runBranchAction("edit", target, text);
  }, [editTarget, editText, runBranchAction]);

  const handleTrafficSendToAgent = React.useCallback(
    (files: File[], draftPrompt: string) => {
      addPendingFiles(files);
      const appended = applyDraftPrompt(draftPrompt);
      toast.success("已放入输入框，确认后按 Enter 发送", {
        id: "traffic-agent-handoff",
        ...(appended ? { description: "输入框原有文字已保留，分析提示词已追加在下方" } : {}),
      });
      handoffDraftRef.current = draftPrompt;
      pendingComposerFocusRef.current = true;
      setFocusNonce((n) => n + 1);
      window.setTimeout(() => {
        const textarea = document.querySelector<HTMLTextAreaElement>(
          'textarea[aria-label="消息输入框"]:not([disabled])',
        );
        textarea?.focus();
      }, 60);
    },
    [addPendingFiles, applyDraftPrompt],
  );

  React.useEffect(() => {
    registerSitemapChatHandoff((files, draftPrompt) => handleTrafficSendToAgent(files, draftPrompt));
    return () => registerSitemapChatHandoff(null);
  }, [handleTrafficSendToAgent]);

  React.useEffect(() => {
    const nonce = sitemapUi.dockRequestNonce;
    if (prevSitemapDockNonceRef.current === null) {
      prevSitemapDockNonceRef.current = nonce;
      return;
    }
    if (prevSitemapDockNonceRef.current !== nonce) {
      prevSitemapDockNonceRef.current = nonce;
      setTrafficOpen(true);
      setSideTab("sitemap");
      sitemapUiActions.setFloatingOpen(false);
    }
  }, [sitemapUi.dockRequestNonce]);

  const handleDragEnter = React.useCallback((e: React.DragEvent<HTMLDivElement>) => {
    if (!dragHasFiles(e)) return;
    e.preventDefault();
    setDragActive(true);
  }, []);

  const handleDragOver = React.useCallback((e: React.DragEvent<HTMLDivElement>) => {
    if (!dragHasFiles(e)) return;
    e.preventDefault();
    e.dataTransfer.dropEffect = "copy";
    setDragActive(true);
  }, []);

  const handleDragLeave = React.useCallback((e: React.DragEvent<HTMLDivElement>) => {
    if (!dragHasFiles(e)) return;
    const nextTarget = e.relatedTarget as Node | null;
    // Ignore dragleave moving between children inside the drop zone (prevents flicker).
    if (nextTarget && e.currentTarget.contains(nextTarget)) return;
    setDragActive(false);
  }, []);

  const handleDrop = React.useCallback(
    (e: React.DragEvent<HTMLDivElement>) => {
      if (!dragHasFiles(e)) return;
      e.preventDefault();
      setDragActive(false);
      const files = extractDroppedFiles(e.dataTransfer);
      if (files.length > 0) addPendingFiles(files);
    },
    [addPendingFiles],
  );

  const handleSitemapDragOverCapture = React.useCallback((e: React.DragEvent<HTMLDivElement>) => {
    if (!Array.from(e.dataTransfer?.types ?? []).includes(SITEMAP_DRAG_MIME)) return;
    e.preventDefault();
    e.stopPropagation();
    e.dataTransfer.dropEffect = "copy";
  }, []);

  const handleSitemapDropCapture = React.useCallback(
    (e: React.DragEvent<HTMLDivElement>) => {
      if (!Array.from(e.dataTransfer?.types ?? []).includes(SITEMAP_DRAG_MIME)) return;
      e.preventDefault();
      e.stopPropagation();
      const raw = e.dataTransfer.getData(SITEMAP_DRAG_MIME);
      if (!raw) return;
      const { nodeIds, nodes } = parseSitemapDragPayload(raw);
      if (nodeIds.length === 0 && nodes.length === 0) return;
      void buildSitemapDropMarkdown(nodeIds, nodes)
        .then((mdText) => {
          const count = nodeIds.length > 0 ? nodeIds.length : nodes.length;
          const file = new File([mdText], sitemapRefFileName(count), { type: "text/markdown" });
          handleTrafficSendToAgent([file], SITEMAP_DROP_PROMPT);
        })
        .catch((err: unknown) => {
          toast.error("生成路径图引用失败", { description: errorMessage(err) });
        });
    },
    [handleTrafficSendToAgent],
  );

  const stop = React.useCallback(async () => {
    const id = activeIdRef.current;
    if (!id || stoppingRef.current) return;
    // Explicit user stop suppresses auto-continue for this session until a new user run.
    userStopRef.current = id;
    resumedRunSessionRef.current = null;
    const sig = interruptedSigRef.current;
    if (sig) autoContinueCancelledSigRef.current = sig;
    setAutoContinue(null);
    stoppingRef.current = true;
    setStopping(true);
    try {
      const res = await abortSession(id);
      // Abort cancels every pending approval waiter for this session on the backend.
      clearPendingPermissions(id);
      if (activeIdRef.current !== id) return;
      if (!res.was_running) {
        // Nothing to cancel on the server: don't leave the stop button stuck.
        stoppingRef.current = false;
        setStopping(false);
      }
      // Otherwise keep stop disabled until the `done` (cancelled) event closes the run.
    } catch (error) {
      if (activeIdRef.current !== id) return;
      stoppingRef.current = false;
      setStopping(false);
      toast.error("停止失败", { description: errorMessage(error) });
    }
  }, [clearPendingPermissions]);

  const handleStopTask = React.useCallback(
    async (entry: SubagentEntry) => {
      const sessionId = activeIdRef.current;
      const taskId = entry.task?.id ?? entry.agentId;
      if (!sessionId || !taskId || stoppingTaskIdRef.current) return;
      stoppingTaskIdRef.current = taskId;
      setStoppingTaskId(taskId);
      try {
        await stopTask(sessionId, taskId);
        if (activeIdRef.current === sessionId) void refreshTasks(sessionId);
      } catch (error) {
        toast.error("停止子智能体失败", { description: errorMessage(error) });
      } finally {
        if (stoppingTaskIdRef.current === taskId) {
          stoppingTaskIdRef.current = null;
          setStoppingTaskId(null);
        }
      }
    },
    [refreshTasks],
  );

  const scrollToBottom = React.useCallback((behavior: ScrollBehavior = "auto") => {
    const el = scrollRef.current;
    if (!el) return;
    el.scrollTo({ top: el.scrollHeight, behavior });
    stickRef.current = true;
    setShowScrollDown(false);
  }, []);

  const handleScroll = React.useCallback(() => {
    const el = scrollRef.current;
    if (!el) return;
    const distance = el.scrollHeight - el.scrollTop - el.clientHeight;
    const nearBottom = distance < 72;
    stickRef.current = nearBottom;
    setShowScrollDown(!nearBottom);
  }, []);

  // Auto-stick to the bottom as messages stream in, unless the user scrolled up.
  // biome-ignore lint/correctness/useExhaustiveDependencies: run state is the trigger for pinning to the bottom
  React.useLayoutEffect(() => {
    if (!stickRef.current) return;
    const el = scrollRef.current;
    if (!el) return;
    const raf = requestAnimationFrame(() => {
      if (!stickRef.current) return;
      const node = scrollRef.current;
      if (node) node.scrollTop = node.scrollHeight;
    });
    return () => cancelAnimationFrame(raf);
  }, [run.items, run.phase, loadingSession, loadError]);

  const activeSession = React.useMemo(
    () => (activeId ? (sessions.find((session) => session.id === activeId) ?? null) : null),
    [activeId, sessions],
  );
  const title = activeId ? activeSession?.title || detailTitle || "新对话" : "新对话";
  /** Active session's mode (detail first, then list summary); drafts use the mode chosen for the next session. */
  const sessionEngagementMode: EngagementMode = activeId
    ? normalizeEngagementMode(detailEngagementMode ?? activeSession?.engagement_mode)
    : engagementMode;
  /** Effective working directory: session meta cwd > project cwd > backend default cwd. */
  const effectiveCwd = (detailCwd || activeProject?.cwd || meta?.cwd || "").trim();
  /** Current project authorization scope badge (null when unconfigured / older backend). */
  const scopeBadge = scopeBadgeSummary(activeProject?.scope);

  React.useEffect(() => {
    document.title = activeId ? `${title} · 0xSY Agent` : "对话 · 0xSY Agent";
  }, [activeId, title]);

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

  // Low-key browser sidecar indicator: one lightweight fetch on session open, then a slow poll
  // only if a `browser` tool has actually run in this conversation.
  const hasBrowserTool = React.useMemo(
    () => run.items.some((item) => item.kind === "tool" && item.name.toLowerCase() === "browser"),
    [run.items],
  );
  // biome-ignore lint/correctness/useExhaustiveDependencies: activeId intentionally refreshes browser status on session switch
  React.useEffect(() => {
    setBrowserStatus(null);
    const controller = new AbortController();
    void getBrowserStatus(controller.signal)
      .then((status) => {
        if (!controller.signal.aborted) setBrowserStatus(status);
      })
      .catch(() => {
        // Older backend without /api/browser/status (404) — simply never show the chip.
      });
    return () => controller.abort();
  }, [activeId]);

  React.useEffect(() => {
    if (!hasBrowserTool) return;
    const controller = new AbortController();
    const poll = () => {
      if (typeof document !== "undefined" && document.visibilityState === "hidden") return;
      void getBrowserStatus(controller.signal)
        .then((status) => {
          if (!controller.signal.aborted) setBrowserStatus(status);
        })
        .catch(() => {
          // Transient failure — keep showing the last known status.
        });
    };
    const timer = window.setInterval(poll, 15_000);
    return () => {
      controller.abort();
      window.clearInterval(timer);
    };
  }, [hasBrowserTool]);

  // The status endpoint is global; narrow it to instances owned by the currently open session so
  // the header chip never reflects another conversation's browser.
  const sessionBrowserProjectId = activeSession?.project_id ?? activeProjectId;
  const scopedBrowserStatus = React.useMemo(
    () => browserStatusForSession(browserStatus, activeId, sessionBrowserProjectId),
    [browserStatus, activeId, sessionBrowserProjectId],
  );

  const browserChip = React.useMemo(() => {
    if (!scopedBrowserStatus?.running) return null;
    const normalizedTitle = normalizeBrowserPageTitle(scopedBrowserStatus.title);
    const placeholderTitle = Boolean(scopedBrowserStatus.title && !normalizedTitle);
    const titleLabel = normalizedTitle ?? (placeholderTitle ? BLANK_BROWSER_PAGE_TITLE : "");
    let label = titleLabel || "运行中";
    if (scopedBrowserStatus.url) {
      try {
        label = new URL(scopedBrowserStatus.url).host || scopedBrowserStatus.url;
      } catch {
        label = scopedBrowserStatus.url;
      }
    }
    const tooltip = `${[titleLabel, scopedBrowserStatus.url].filter(Boolean).join("\n") || "浏览器正在运行"}\n点击查看 / 接管实时画面`;
    return (
      <button
        type="button"
        onClick={() => setBrowserViewOpen(true)}
        title={tooltip}
        data-testid="browser-status-chip"
        aria-label={`浏览器: ${label}（打开实时画面）`}
        className="inline-flex max-w-[14rem] items-center rounded-md outline-none focus-visible:ring-2 focus-visible:ring-ring/50"
      >
        <Badge
          variant="outline"
          className="h-5 max-w-full gap-1 rounded-md px-2 text-[11px] font-normal text-muted-foreground transition-colors hover:bg-accent hover:text-foreground"
        >
          <Globe className="size-3 shrink-0 text-sky-500" aria-hidden="true" />
          <span className="shrink-0">浏览器:</span>
          <span className="truncate font-mono">{label}</span>
        </Badge>
      </button>
    );
  }, [scopedBrowserStatus]);

  // Refresh the header chip once when the live-view drawer closes (human takeover may have started Chrome).
  const prevBrowserViewOpenRef = React.useRef(false);
  React.useEffect(() => {
    const prev = prevBrowserViewOpenRef.current;
    prevBrowserViewOpenRef.current = browserViewOpen;
    if (prev && !browserViewOpen) {
      void getBrowserStatus()
        .then((status) => setBrowserStatus(status))
        .catch(() => {});
    }
  }, [browserViewOpen]);

  const clampSidePanelWidth = React.useCallback((width: number): number => {
    const rowWidth = chatSplitRowRef.current?.clientWidth ?? (typeof window !== "undefined" ? window.innerWidth : 1440);
    const maxWidth = Math.max(CHAT_SIDE_PANEL_MIN_PX, Math.min(CHAT_SIDE_PANEL_MAX_PX, rowWidth - CHAT_MAIN_MIN_PX));
    return Math.round(Math.min(maxWidth, Math.max(CHAT_SIDE_PANEL_MIN_PX, width)));
  }, []);

  // Restore saved right-panel width after mount (keeps SSR markup on the default classes).
  React.useEffect(() => {
    try {
      const raw = window.localStorage.getItem(CHAT_SIDE_PANEL_WIDTH_KEY);
      if (raw !== null) {
        const parsed = Number(raw);
        if (Number.isFinite(parsed) && parsed > 0) setSidePanelWidth(clampSidePanelWidth(parsed));
      }
    } catch {
      // localStorage unavailable — keep default width.
    }
  }, [clampSidePanelWidth]);

  // Re-clamp custom right-panel width whenever the split row shrinks (viewport resize, left
  // sidebar widened, or sidebar collapsed/expanded) so the center chat never gets crushed.
  React.useEffect(() => {
    const row = chatSplitRowRef.current;
    const onResize = () => {
      setSidePanelWidth((prev) => (prev === null ? prev : clampSidePanelWidth(prev)));
    };
    window.addEventListener("resize", onResize);
    const observer = typeof ResizeObserver !== "undefined" && row ? new ResizeObserver(onResize) : null;
    if (row && observer) observer.observe(row);
    return () => {
      window.removeEventListener("resize", onResize);
      observer?.disconnect();
    };
  }, [clampSidePanelWidth]);

  React.useEffect(() => {
    return () => {
      sidePanelDragCleanupRef.current?.();
      sidePanelDragCleanupRef.current = null;
    };
  }, []);

  const resetSidePanelWidth = React.useCallback(() => {
    if (chatSideAsideRef.current) chatSideAsideRef.current.style.width = "";
    setSidePanelWidth(null);
    try {
      window.localStorage.removeItem(CHAT_SIDE_PANEL_WIDTH_KEY);
    } catch {
      // Ignore storage failures.
    }
  }, []);

  const startSidePanelResize = React.useCallback(
    (e: React.PointerEvent<HTMLDivElement>) => {
      if (e.button !== 0) return;
      e.preventDefault();
      e.stopPropagation();
      sidePanelDragCleanupRef.current?.();

      const aside = chatSideAsideRef.current;
      const row = chatSplitRowRef.current;
      const handle = e.currentTarget;
      const pointerId = e.pointerId;
      try {
        handle.setPointerCapture(pointerId);
      } catch {
        // Window listeners still track the gesture if pointer capture is unavailable.
      }
      const startX = e.clientX;
      const startWidth = aside ? aside.getBoundingClientRect().width : (sidePanelWidth ?? 420);
      const prevBodyCursor = document.body.style.cursor;
      const prevBodyUserSelect = document.body.style.userSelect;
      let currentWidth = startWidth;
      let moved = false;

      const cleanup = () => {
        window.removeEventListener("pointermove", onMove);
        window.removeEventListener("pointerup", onEnd);
        window.removeEventListener("pointercancel", onEnd);
        if (row) delete row.dataset.chatPanelResizing;
        document.body.style.cursor = prevBodyCursor;
        document.body.style.userSelect = prevBodyUserSelect;
        try {
          if (handle.hasPointerCapture(pointerId)) handle.releasePointerCapture(pointerId);
        } catch {
          // Ignore capture release errors.
        }
        sidePanelDragCleanupRef.current = null;
      };

      const onMove = (ev: PointerEvent) => {
        ev.preventDefault();
        const next = clampSidePanelWidth(startWidth + (startX - ev.clientX));
        currentWidth = next;
        if (!moved) {
          moved = true;
          setSidePanelResizing(true);
          if (row) row.dataset.chatPanelResizing = "true";
          document.body.style.cursor = "col-resize";
          document.body.style.userSelect = "none";
        }
        // Write width directly to the DOM during the gesture so ChatPage doesn't re-render per frame.
        if (aside) aside.style.width = `${next}px`;
      };

      const onEnd = () => {
        const wasMoved = moved;
        cleanup();
        setSidePanelResizing(false);
        if (!wasMoved) return;
        setSidePanelWidth(currentWidth);
        try {
          window.localStorage.setItem(CHAT_SIDE_PANEL_WIDTH_KEY, String(currentWidth));
        } catch {
          // Ignore storage failures.
        }
      };

      window.addEventListener("pointermove", onMove);
      window.addEventListener("pointerup", onEnd);
      window.addEventListener("pointercancel", onEnd);
      sidePanelDragCleanupRef.current = cleanup;
    },
    [clampSidePanelWidth, sidePanelWidth],
  );

  const handleSidePanelResizeKeyDown = React.useCallback(
    (e: React.KeyboardEvent<HTMLDivElement>) => {
      const step = e.shiftKey ? 48 : 16;
      if (e.key === "ArrowLeft" || e.key === "ArrowRight") {
        e.preventDefault();
        const base =
          sidePanelWidth ?? (chatSideAsideRef.current ? chatSideAsideRef.current.getBoundingClientRect().width : 420);
        // The dock sits on the right: ArrowLeft widens it, ArrowRight narrows it.
        const delta = e.key === "ArrowLeft" ? step : -step;
        const next = clampSidePanelWidth(base + delta);
        setSidePanelWidth(next);
        try {
          window.localStorage.setItem(CHAT_SIDE_PANEL_WIDTH_KEY, String(next));
        } catch {
          // Ignore storage failures.
        }
      } else if (e.key === "Home") {
        e.preventDefault();
        resetSidePanelWidth();
      }
    },
    [clampSidePanelWidth, resetSidePanelWidth, sidePanelWidth],
  );

  const chatSideTabsBar = (
    <div className="flex shrink-0 items-center gap-1 border-b px-2 py-1.5" data-testid="chat-side-tabs">
      <Button
        type="button"
        variant={sideTab === "traffic" ? "secondary" : "ghost"}
        size="xs"
        onClick={() => setSideTab("traffic")}
        aria-pressed={sideTab === "traffic"}
        data-testid="chat-side-tab-traffic"
        className="h-6 rounded-md px-2.5 text-[11px]"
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
        className="h-6 rounded-md px-2.5 text-[11px]"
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
        className="h-6 rounded-md px-2.5 text-[11px]"
      >
        黑板
      </Button>
    </div>
  );

  const canChat = Boolean(activeProjectId || activeId);
  const chatSidePanelContent =
    sideTab === "traffic" ? (
      <ChatTrafficPanel
        key={activeId ?? "draft"}
        sessionId={activeId}
        entries={trafficEntries}
        connState={trafficConnState}
        onClose={() => setTrafficOpen(false)}
        onSendToAgent={handleTrafficSendToAgent}
      />
    ) : sideTab === "blackboard" ? (
      <BlackboardPanel sessionId={activeId} />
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
          className="pointer-events-none absolute inset-0 z-30 flex items-center justify-center bg-background/70 p-4 backdrop-blur-[1px]"
          data-testid="attachment-drop-overlay"
          aria-hidden="true"
        >
          <div className="flex flex-col items-center gap-2 rounded-2xl border-2 border-dashed border-primary/50 bg-card/95 px-8 py-6 text-sm font-medium text-foreground shadow-sm">
            <Paperclip className="size-6 text-primary" />
            <span>松开以上传文件 / 图片</span>
          </div>
        </div>
      ) : null}
      {meta ? (
        <div className="glass-bar flex shrink-0 items-center border-b px-4 py-1.5 md:px-6">
          <div className="chat-measure flex items-center gap-2">
            <ChatModelBadges />
            <ProjectBadge
              project={activeProject}
              className="max-w-28 shrink-0 bg-background/70 sm:max-w-40"
              title={effectiveCwd ? `当前对话工作目录：${effectiveCwd}` : undefined}
            />
            {scopeBadge ? (
              <Badge
                variant="outline"
                className="h-5 max-w-28 min-w-0 shrink gap-1 rounded-md border-border/80 bg-background/60 px-2 text-[10px] font-normal text-muted-foreground sm:max-w-48"
                title={scopeBadge.tooltip}
                data-testid="chat-scope-badge"
              >
                <ShieldCheck className="size-3 shrink-0" aria-hidden="true" />
                <span className="min-w-0 truncate">{scopeBadge.label}</span>
              </Badge>
            ) : null}
            <EngagementModeBadge mode={sessionEngagementMode} className="shrink-0" />
            {effectiveCwd ? (
              <button
                type="button"
                onClick={() => setFilesOpen(true)}
                className="hidden h-5 min-w-0 shrink items-center gap-1 rounded-md border border-border/70 bg-background/70 px-1.5 font-mono text-[10px] font-normal text-muted-foreground outline-none hover:bg-accent/60 hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring sm:inline-flex"
                title={`当前对话工作目录：${effectiveCwd}（点击查看文件）`}
                data-testid="chat-cwd-chip"
              >
                <FolderGit2 className="size-3 shrink-0" aria-hidden="true" />
                <span className="max-w-36 truncate lg:max-w-64">{effectiveCwd}</span>
              </button>
            ) : null}
            <div className="ml-auto flex shrink-0 items-center gap-1.5">
              <Button
                type="button"
                variant={trafficOpen ? "default" : "outline"}
                size="xs"
                onClick={() => setTrafficOpen((v) => !v)}
                aria-pressed={trafficOpen}
                aria-label="流量"
                title="查看当前会话实时流量"
                data-testid="toggle-chat-traffic-btn"
                className={cn(
                  "h-6 gap-1 rounded-md px-2 text-[11px] font-normal",
                  !trafficOpen && "text-muted-foreground hover:text-foreground",
                )}
              >
                <Network className={cn("size-3", trafficOpen ? "" : "text-sky-500")} aria-hidden="true" />
                <span className="hidden sm:inline">流量</span>
                {currentSessionTrafficCount > 0 ? (
                  <span
                    data-testid="chat-traffic-count-badge"
                    className={cn(
                      "inline-flex min-w-4 items-center justify-center rounded-full px-1 font-mono text-[10px] leading-4 tabular-nums",
                      trafficOpen
                        ? "bg-primary-foreground/20 text-primary-foreground"
                        : "bg-sky-500/15 text-sky-700 dark:text-sky-300",
                    )}
                  >
                    {currentSessionTrafficCount > 99 ? "99+" : currentSessionTrafficCount}
                  </span>
                ) : null}
              </Button>
              <Button
                type="button"
                variant={sitemapUi.floatingOpen ? "default" : "outline"}
                size="xs"
                onClick={() => sitemapUiActions.toggleFloating()}
                aria-pressed={sitemapUi.floatingOpen}
                aria-label="路径图"
                title="打开 JS URL 路径路线图（可拖动浮窗）"
                data-testid="sitemap-open-btn"
                className={cn(
                  "h-6 gap-1 rounded-md px-2 text-[11px] font-normal",
                  !sitemapUi.floatingOpen && "text-muted-foreground hover:text-foreground",
                )}
              >
                <Waypoints className={cn("size-3", sitemapUi.floatingOpen ? "" : "text-sky-500")} aria-hidden="true" />
                <span className="hidden sm:inline">路径图</span>
              </Button>
              <Button
                type="button"
                variant="outline"
                size="xs"
                onClick={() => setBrowserViewOpen(true)}
                title="浏览器实时画面（查看 / 人机接管）"
                aria-label="浏览器画面"
                data-testid="open-browser-view-btn"
                className="h-6 gap-1 rounded-md px-2 text-[11px] font-normal text-muted-foreground hover:text-foreground"
              >
                <Monitor className="size-3 text-sky-500" aria-hidden="true" />
                <span className="hidden sm:inline">浏览器画面</span>
              </Button>
              {browserChip}
            </div>
          </div>
        </div>
      ) : null}
      {showReconnecting ? (
        <div
          className="flex shrink-0 items-center justify-center gap-1.5 border-b bg-amber-500/10 px-4 py-1 text-[11px] text-amber-700 dark:text-amber-300"
          role="status"
          data-testid="events-reconnecting"
        >
          <Loader2 className="size-3 animate-spin" aria-hidden="true" />
          <span>实时连接已断开，正在重连…</span>
        </div>
      ) : null}

      <div ref={chatSplitRowRef} className="flex min-h-0 flex-1 flex-row">
        <div className="flex min-w-0 flex-1 flex-col">
          <div className="relative min-h-0 flex-1">
            <div ref={scrollRef} onScroll={handleScroll} className="scrollbar-thin h-full overflow-y-auto">
              {loadingSession ? (
                <div
                  className="flex h-full flex-col items-center justify-center gap-3 text-muted-foreground"
                  role="status"
                >
                  <Loader2 className="size-5 animate-spin" />
                  <span className="text-xs">正在加载对话…</span>
                </div>
              ) : loadError ? (
                <div className="flex h-full flex-col items-center justify-center gap-4 px-6 text-center">
                  <div className="flex size-11 items-center justify-center rounded-xl border border-destructive/30 bg-destructive/10 text-destructive">
                    <CircleAlert className="size-5" />
                  </div>
                  <div className="space-y-1">
                    <p className="text-sm font-medium">加载对话失败</p>
                    <p className="max-w-sm text-xs leading-relaxed text-muted-foreground">{loadError}</p>
                  </div>
                  <Button
                    variant="outline"
                    size="sm"
                    onClick={() => {
                      if (activeId) void openSession(activeId, true);
                    }}
                  >
                    <RefreshCw />
                    重试
                  </Button>
                </div>
              ) : !hasItems ? (
                <ChatEmpty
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
              <div className="pointer-events-none absolute inset-x-0 bottom-3 z-10 flex justify-center">
                <button
                  type="button"
                  onClick={() => scrollToBottom("smooth")}
                  aria-label="回到底部"
                  title="回到底部"
                  aria-hidden={!showScrollDown}
                  tabIndex={showScrollDown ? 0 : -1}
                  data-testid="scroll-to-bottom-btn"
                  className={cn(
                    "flex size-9 items-center justify-center rounded-full border border-border/70 bg-popover/95 text-foreground/80 shadow-lg transition-all duration-200 ease-out hover:scale-105 hover:text-foreground",
                    showScrollDown
                      ? "pointer-events-auto translate-y-0 scale-100 opacity-100"
                      : "pointer-events-none translate-y-2 scale-95 opacity-0",
                  )}
                >
                  {running ? (
                    <Loader2 className="size-3.5 animate-spin" aria-hidden="true" />
                  ) : (
                    <ArrowDown className="size-4" aria-hidden="true" />
                  )}
                </button>
              </div>
            ) : null}
          </div>

          <div className="shrink-0 bg-transparent px-4 pt-2 pb-[max(0.75rem,env(safe-area-inset-bottom))] md:px-6 md:pb-4">
            <div className="chat-measure flex flex-col gap-2">
              {retryNotice ? (
                <div
                  className="flex items-center gap-2 rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-1.5 text-xs text-amber-700 dark:text-amber-300"
                  role="status"
                  data-testid="llm-retry-notice"
                  data-phase={retryNotice.phase}
                  data-notice-kind={retryNotice.fallback ? "fallback" : "retry"}
                >
                  <RefreshCw className="size-3.5 shrink-0 animate-spin" aria-hidden="true" />
                  <span className="min-w-0 flex-1 truncate" title={retryNotice.reason || undefined}>
                    {retryNotice.fallback
                      ? `正在切换到备用模型${retryNotice.model ? ` ${retryNotice.model}` : ""}…`
                      : `模型繁忙，正在重试 ${retryNotice.attempt}${retryNotice.maxAttempts > 0 ? `/${retryNotice.maxAttempts}` : ""}…`}
                    {retryNotice.reason ? (
                      <span className="ml-1.5 text-amber-600/85 dark:text-amber-300/80">
                        （{Array.from(retryNotice.reason).slice(0, 48).join("")}
                        {Array.from(retryNotice.reason).length > 48 ? "…" : ""}）
                      </span>
                    ) : null}
                  </span>
                </div>
              ) : null}
              {pendingQueued && activeId && !loadingSession ? (
                <div
                  className="flex items-center gap-2 rounded-lg border bg-muted/40 px-3 py-1.5 text-xs text-muted-foreground"
                  role="status"
                  data-testid="pending-queue-notice"
                >
                  <Loader2 className="size-3.5 shrink-0 animate-spin" aria-hidden="true" />
                  <span className="min-w-0 flex-1 break-words">
                    服务端队列中还有待发送消息，将在当前轮次结束后自动送达（其内容尚未落盘，送达后会恢复显示）
                  </span>
                </div>
              ) : null}
              {showLongThinkingNotice ? (
                <div
                  className="flex items-center gap-2 rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-1.5 text-xs text-amber-700 dark:text-amber-300"
                  role="status"
                  data-testid="long-thinking-notice"
                  data-elapsed={thinkingElapsedSeconds}
                >
                  <AlertTriangle className="size-3.5 shrink-0" aria-hidden="true" />
                  <span className="min-w-0 flex-1 break-words">
                    上游模型推理较慢，已耗时 {formatElapsed(thinkingElapsedSeconds)}，可继续等待或中断后继续
                  </span>
                </div>
              ) : null}
              <SubagentBar
                entries={subagents}
                plan={plan}
                sessionId={activeId}
                activeKey={subagentKey}
                onSelect={setSubagentKey}
                onStopTask={(entry) => void handleStopTask(entry)}
                stoppingTaskId={stoppingTaskId}
              />
              {interrupted && activeId && !running ? (
                <div
                  className="flex flex-wrap items-center gap-2 rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-700 dark:text-amber-300"
                  role="alert"
                  data-testid="interrupted-banner"
                  data-auto-continue={
                    showAutoContinueCountdown !== null ? "counting" : autoContinuing ? "running" : "manual"
                  }
                >
                  <AlertTriangle className="size-4 shrink-0" aria-hidden="true" />
                  <span className="min-w-0 flex-1 break-words">
                    检测到上次运行中断：{interrupted.reason || "上次运行未正常结束"}
                    {showAutoContinueCountdown !== null ? (
                      <>
                        {" · "}
                        <span data-testid="auto-continue-countdown" className="font-mono tabular-nums">
                          {showAutoContinueCountdown} 秒后自动继续…
                        </span>
                      </>
                    ) : null}
                    {autoContinuing ? (
                      <span
                        className="ml-1.5 inline-flex items-center gap-1 font-medium"
                        data-testid="auto-continue-running"
                      >
                        <Loader2 className="size-3 animate-spin" aria-hidden="true" />
                        正在自动续跑…
                      </span>
                    ) : null}
                  </span>
                  {showAutoContinueCountdown !== null ? (
                    <Button
                      type="button"
                      variant="ghost"
                      size="xs"
                      onClick={handleCancelAutoContinue}
                      data-testid="auto-continue-cancel"
                      className="h-7 shrink-0 text-amber-800 hover:bg-amber-500/15 dark:text-amber-200 dark:hover:bg-amber-500/20"
                    >
                      取消自动续跑
                    </Button>
                  ) : null}
                  <Button
                    type="button"
                    variant="outline"
                    size="xs"
                    onClick={() => void handleContinue()}
                    disabled={continuing || autoContinuing}
                    data-testid="continue-run-button"
                    className="h-7 shrink-0 gap-1 border-amber-500/40 bg-background/70 text-amber-800 hover:bg-amber-500/15 dark:text-amber-200 dark:hover:bg-amber-500/20"
                  >
                    {continuing || autoContinuing ? <Loader2 className="size-3 animate-spin" /> : null}
                    {continuing || autoContinuing ? "正在继续…" : "继续运行"}
                  </Button>
                </div>
              ) : null}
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
                  contextWindow={selectedModelInfo?.context_window}
                  attachments={pendingAttachments}
                  onAddFiles={addPendingFiles}
                  onRemoveAttachment={removePendingAttachment}
                />
              </div>
            </div>
          </div>
        </div>

        {trafficOpen && isDesktopSplit ? (
          <>
            {/* biome-ignore lint/a11y/useSemanticElements: interactive window splitter carries aria-valuemin/max/now, not a thematic <hr> */}
            <div
              role="separator"
              aria-orientation="vertical"
              aria-label="调整右侧面板宽度"
              aria-valuemin={CHAT_SIDE_PANEL_MIN_PX}
              aria-valuemax={CHAT_SIDE_PANEL_MAX_PX}
              aria-valuenow={Math.round(sidePanelWidth ?? 420)}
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
                  "h-full w-0.5 transition-colors",
                  sidePanelResizing
                    ? "bg-primary/70"
                    : "bg-transparent group-hover/side-resizer:bg-primary/40 group-focus-visible/side-resizer:bg-primary/50",
                )}
              />
            </div>
            <aside
              ref={chatSideAsideRef}
              style={sidePanelWidth !== null ? { width: sidePanelWidth } : undefined}
              className={cn(
                "glass-bar flex min-h-0 shrink-0 flex-col border-l",
                sidePanelWidth === null && "w-[400px] xl:w-[440px] 2xl:w-[460px]",
              )}
              data-testid="chat-traffic-aside"
            >
              {chatSideTabsBar}
              <div className="flex min-h-0 flex-1 flex-col">{chatSidePanelContent}</div>
            </aside>
          </>
        ) : null}
      </div>

      <SessionFilesSheet
        open={filesOpen}
        onOpenChange={setFilesOpen}
        projectId={activeProjectId}
        sessionId={activeId}
        rootHint={effectiveCwd}
      />

      {!isDesktopSplit ? (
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
            <div className="flex min-h-0 flex-1 flex-col">{chatSidePanelContent}</div>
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
        onStopTask={(entry) => void handleStopTask(entry)}
        stoppingTaskId={stoppingTaskId}
      />

      <Dialog
        open={editTarget !== null}
        onOpenChange={(open) => {
          if (!open && !branchBusy) setEditTarget(null);
        }}
      >
        <DialogContent className="sm:max-w-lg" data-testid="edit-resend-dialog">
          <DialogHeader>
            <DialogTitle>编辑并重发</DialogTitle>
            <DialogDescription>将在新分支会话中发送修改后的内容，原会话历史保持不变。</DialogDescription>
          </DialogHeader>
          <Textarea
            value={editText}
            onChange={(e) => setEditText(e.target.value)}
            rows={6}
            aria-label="编辑消息内容"
            data-testid="edit-resend-textarea"
            className="max-h-64 text-sm"
          />
          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => setEditTarget(null)} disabled={branchBusy}>
              取消
            </Button>
            <Button
              type="button"
              onClick={() => void handleSubmitEditResend()}
              disabled={(!editText.trim() && (editTarget?.images?.length ?? 0) === 0) || branchBusy}
              data-testid="edit-resend-submit"
            >
              {branchBusy ? <Loader2 className="animate-spin" /> : <GitBranch />}
              重发
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <BrowserViewSheet open={browserViewOpen} onOpenChange={setBrowserViewOpen} sessionId={activeId} />
      <SitemapWorkbench sessionId={activeId} />
    </div>
  );
}
