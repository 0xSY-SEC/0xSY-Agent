"use client";

import {
  ArrowLeft,
  ArrowRight,
  ClipboardPaste,
  Globe,
  Hand,
  Loader2,
  Monitor,
  MonitorOff,
  Play,
  Plus,
  RotateCw,
  Send,
  X,
} from "lucide-react";
import * as React from "react";
import { toast } from "sonner";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Sheet, SheetContent, SheetDescription, SheetTitle } from "@/components/ui/sheet";
import { ApiError } from "@/lib/api";
import { isStaleScopeError } from "@/lib/api-scope";
import { type BrowserStatus, getBrowserStatus } from "@/lib/browser";
import {
  type BrowserControlMode,
  type BrowserInputEvent,
  type BrowserViewActionParams,
  type BrowserViewFrameMessage,
  inputModifiers,
  keyEventPayload,
  openBrowserViewStream,
  postBrowserTakeover,
  postBrowserViewAction,
  postBrowserViewInput,
} from "@/lib/browser-view";
import { type BrowserPageInfo, type BrowserViewTab, normalizeNavigationUrl } from "@/lib/browser-view-nav";
import { cn, errorMessage, isAbortError } from "@/lib/utils";

export interface BrowserViewSheetProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  /** Active chat session id passed to takeover / input / view stream endpoints. */
  sessionId: string | null;
  /** Owning project id of the active session (required alongside session_id by the backend). */
  projectId?: string | null;
  /** Optional explicit browser_session handle. */
  browserSession?: string | null;
}

type StreamConnState = "connecting" | "connected" | "reconnecting";

const PASTE_CHUNK_CHARS = 5000;
const PASTE_MAX_CHARS = 50000;

/** Display label for browser-use's about:blank screensaver tab / page. */
export const BLANK_BROWSER_PAGE_TITLE = "空白起始页";
const BROWSER_USE_START_TITLE_RE = /^\s*Starting agent\b/i;
const BLANK_PAGE_TITLE_RE = /^(?:about:blank|空白页?|空白起始页?|新标签页?|new tab)$/i;

export function isBrowserUseStartTitle(title: string | null | undefined): boolean {
  return typeof title === "string" && BROWSER_USE_START_TITLE_RE.test(title);
}

export function isBlankBrowserUrl(url: string | null | undefined): boolean {
  if (typeof url !== "string") return true;
  const trimmed = url.trim().toLowerCase();
  return trimmed === "" || trimmed === "about:blank";
}

/** Normalize a live page title, discarding browser-use `Starting agent …` placeholder titles. */
export function normalizeBrowserPageTitle(title: string | null | undefined): string | null {
  if (typeof title !== "string") return null;
  const trimmed = title.trim();
  if (!trimmed || isBrowserUseStartTitle(trimmed) || BLANK_PAGE_TITLE_RE.test(trimmed)) return null;
  return trimmed;
}

/**
 * Human-readable label for a browser tab: hides the browser-use `Starting agent <id>...`
 * start-page title and replaces blank / about:blank start pages with a stable label.
 */
export function normalizeBrowserTabTitle(tab: Pick<BrowserViewTab, "title" | "url">): string {
  if (isBrowserUseStartTitle(tab.title)) return BLANK_BROWSER_PAGE_TITLE;
  const title = typeof tab.title === "string" ? tab.title.trim() : "";
  if (title && !BLANK_PAGE_TITLE_RE.test(title)) return title;
  const url = typeof tab.url === "string" ? tab.url.trim() : "";
  if (url && !isBlankBrowserUrl(url)) return url;
  return BLANK_BROWSER_PAGE_TITLE;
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

function buttonName(button: number): "left" | "right" | "middle" | "none" {
  if (button === 0) return "left";
  if (button === 1) return "middle";
  if (button === 2) return "right";
  return "none";
}

type FrameSink = ((frame: BrowserViewFrameMessage | null) => void) | null;

/**
 * Isolated frame viewport: only this subtree re-renders when a new screencast frame is painted,
 * keeping the surrounding sheet (toolbar, address bar, hints) untouched while frames stream in.
 */
function BrowserFrameViewport({
  watching,
  sidecarMissing,
  mode,
  imgRef,
  sinkRef,
  onResumeWatching,
}: {
  watching: boolean;
  sidecarMissing: boolean;
  mode: BrowserControlMode;
  imgRef: React.RefObject<HTMLImageElement | null>;
  sinkRef: { current: FrameSink };
  onResumeWatching: () => void;
}) {
  const [frameSrc, setFrameSrc] = React.useState<string | null>(null);

  React.useEffect(() => {
    sinkRef.current = (frame) => {
      setFrameSrc(frame ? `data:image/jpeg;base64,${frame.data}` : null);
    };
    return () => {
      sinkRef.current = null;
    };
  }, [sinkRef]);

  if (watching && frameSrc) {
    return (
      // biome-ignore lint/performance/noImgElement: live base64 JPEG screencast stream
      <img
        ref={imgRef}
        src={frameSrc}
        alt="浏览器实时画面"
        data-testid="browser-view-frame"
        draggable={false}
        className={cn(
          "block h-auto max-h-full w-auto max-w-full select-none object-contain",
          mode === "human" ? "cursor-crosshair ring-2 ring-amber-500/70" : "cursor-default",
        )}
      />
    );
  }

  return (
    <div className="flex flex-col items-center justify-center gap-2 p-8 text-center text-xs text-zinc-400">
      {!watching ? (
        <>
          <MonitorOff className="size-icon-lg opacity-60" aria-hidden="true" />
          <p>已停止查看实时画面</p>
          <Button
            type="button"
            size="sm"
            variant="outline"
            onClick={onResumeWatching}
            className="mt-1 border-zinc-700 bg-zinc-900 text-zinc-100 hover:bg-zinc-800"
          >
            继续查看
          </Button>
        </>
      ) : (
        <>
          <Loader2 className="size-icon-md animate-spin" aria-hidden="true" />
          <p>{sidecarMissing ? "等待浏览器环境准备…" : "正在等待浏览器画面帧…"}</p>
          <p className="text-[11px] text-zinc-500">可在上方点击「接管浏览器」拉起实例并接管鼠标键盘</p>
        </>
      )}
    </div>
  );
}

function BrowserViewSheetInner({
  open,
  onOpenChange,
  sessionId,
  projectId = null,
  browserSession = null,
}: BrowserViewSheetProps) {
  const [mode, setMode] = React.useState<BrowserControlMode>("agent");
  const [watching, setWatching] = React.useState(true);
  const [connState, setConnState] = React.useState<StreamConnState>("connecting");
  const [pageVisible, setPageVisible] = React.useState<boolean>(() =>
    typeof document === "undefined" ? true : document.visibilityState !== "hidden",
  );
  const [status, setStatus] = React.useState<BrowserStatus | null>(null);
  const [statusFailed, setStatusFailed] = React.useState(false);
  const [pendingAction, setPendingAction] = React.useState<BrowserControlMode | null>(null);
  const [streamEpoch, setStreamEpoch] = React.useState(0);
  const [pasteNotice, setPasteNotice] = React.useState<string | null>(null);
  const [pasteBusy, setPasteBusy] = React.useState(false);
  const [canvasFocused, setCanvasFocused] = React.useState(false);
  const [pageInfo, setPageInfo] = React.useState<BrowserPageInfo | null>(null);
  const [liveRunning, setLiveRunning] = React.useState<boolean | null>(null);
  const [urlInput, setUrlInput] = React.useState("");
  const [urlFocused, setUrlFocused] = React.useState(false);
  const [navBusy, setNavBusy] = React.useState<BrowserViewActionParams["action"] | null>(null);

  const modeRef = React.useRef<BrowserControlMode>("agent");
  const frameDimsRef = React.useRef<{ width: number; height: number }>({ width: 1280, height: 800 });
  const imgRef = React.useRef<HTMLImageElement | null>(null);
  const canvasWrapRef = React.useRef<HTMLDivElement | null>(null);
  const lastMoveSentRef = React.useRef(0);
  const moveTimerRef = React.useRef<number | null>(null);
  const pendingMoveRef = React.useRef<BrowserInputEvent | null>(null);
  const sentKeyCodesRef = React.useRef<Set<string>>(new Set());
  const swallowedKeysRef = React.useRef<Set<string>>(new Set());
  const lastErrorToastRef = React.useRef(0);
  const pasteNoticeTimerRef = React.useRef<number | null>(null);
  const urlInputRef = React.useRef<HTMLInputElement | null>(null);
  const urlInputFocusedRef = React.useRef(false);
  const urlDirtyRef = React.useRef(false);
  const displayUrlRef = React.useRef("");
  const navBusyRef = React.useRef<BrowserViewActionParams["action"] | null>(null);
  const sessionIdRef = React.useRef(sessionId);
  sessionIdRef.current = sessionId;
  const browserSessionRef = React.useRef(browserSession);
  browserSessionRef.current = browserSession;
  const projectIdRef = React.useRef(projectId);
  projectIdRef.current = projectId;
  /** Response sequence for status refreshes (stale responses are dropped). */
  const statusSeqRef = React.useRef(0);
  /** Bumped on open/session change; async action responses captured for an older epoch are dropped. */
  const viewEpochRef = React.useRef(0);

  // Latest screencast frame + rAF paint scheduler: frames arriving between paints overwrite the
  // ref (stale frames are dropped, never queued), so at most one <img> update runs per animation frame.
  const latestFrameRef = React.useRef<BrowserViewFrameMessage | null>(null);
  const frameRafRef = React.useRef<number | null>(null);
  const frameSinkRef = React.useRef<FrameSink>(null);

  const scheduleFramePaint = React.useCallback(() => {
    if (frameRafRef.current !== null) return;
    frameRafRef.current = requestAnimationFrame(() => {
      frameRafRef.current = null;
      frameSinkRef.current?.(latestFrameRef.current);
    });
  }, []);

  const clearFrame = React.useCallback(() => {
    latestFrameRef.current = null;
    if (frameRafRef.current !== null) {
      cancelAnimationFrame(frameRafRef.current);
      frameRafRef.current = null;
    }
    frameSinkRef.current?.(null);
  }, []);

  const resumeWatching = React.useCallback(() => setWatching(true), []);

  // Pause the screencast subscription while the tab is hidden (the stream effect reconnects on return).
  React.useEffect(() => {
    const onVisibilityChange = () => setPageVisible(document.visibilityState !== "hidden");
    document.addEventListener("visibilitychange", onVisibilityChange);
    return () => document.removeEventListener("visibilitychange", onVisibilityChange);
  }, []);

  const applyMode = React.useCallback((next: BrowserControlMode) => {
    modeRef.current = next;
    setMode(next);
    if (next !== "human") {
      if (moveTimerRef.current !== null) {
        window.clearTimeout(moveTimerRef.current);
        moveTimerRef.current = null;
      }
      pendingMoveRef.current = null;
      sentKeyCodesRef.current.clear();
      swallowedKeysRef.current.clear();
      setPasteNotice(null);
      if (pasteNoticeTimerRef.current !== null) {
        window.clearTimeout(pasteNoticeTimerRef.current);
        pasteNoticeTimerRef.current = null;
      }
    }
  }, []);

  const refreshStatus = React.useCallback(
    async (signal?: AbortSignal) => {
      const seq = ++statusSeqRef.current;
      const targetSession = sessionId;
      const targetBrowserSession = browserSession;
      try {
        const next = await getBrowserStatus(signal, { session: targetSession, browser_session: targetBrowserSession });
        if (
          signal?.aborted ||
          seq !== statusSeqRef.current ||
          sessionIdRef.current !== targetSession ||
          browserSessionRef.current !== targetBrowserSession
        ) {
          return null;
        }
        setStatus(next);
        setStatusFailed(false);
        const matched =
          (targetSession ? next.instances.find((i) => i.session_id === targetSession) : undefined) ??
          (targetBrowserSession ? next.instances.find((i) => i.browser_session === targetBrowserSession) : undefined) ??
          next.instances[0];
        setLiveRunning(matched ? matched.running : next.running);
        return next;
      } catch (error) {
        if (
          isAbortError(error) ||
          signal?.aborted ||
          seq !== statusSeqRef.current ||
          sessionIdRef.current !== targetSession ||
          browserSessionRef.current !== targetBrowserSession
        ) {
          return null;
        }
        setStatusFailed(true);
        return null;
      }
    },
    [sessionId, browserSession],
  );

  // Reset per-session/per-open state and load browser status once.
  React.useEffect(() => {
    viewEpochRef.current += 1;
    statusSeqRef.current += 1;
    setPageInfo(null);
    setLiveRunning(null);
    setUrlInput("");
    setUrlFocused(false);
    urlInputFocusedRef.current = false;
    urlDirtyRef.current = false;
    // Never keep showing the previous session's tab/stage status while the new fetch runs (or if
    // it fails); `watching` is also re-armed for the newly selected session.
    setStatus(null);
    setStatusFailed(false);
    setWatching(true);
    setPendingAction(null);
    if (!open) {
      clearFrame();
      applyMode("agent");
      return;
    }
    clearFrame();
    applyMode("agent");
    const controller = new AbortController();
    void refreshStatus(controller.signal);
    void postBrowserViewAction(
      { session_id: sessionId, project_id: projectId, browser_session: browserSession, action: "state" },
      controller.signal,
    )
      .then((info) => {
        if (controller.signal.aborted) return;
        setPageInfo(info);
        setLiveRunning(info.running);
      })
      .catch(() => {
        // Optional initial state probe; SSE page messages and status remain authoritative.
      });
    return () => {
      controller.abort();
      statusSeqRef.current += 1;
      viewEpochRef.current += 1;
    };
  }, [open, sessionId, projectId, browserSession, applyMode, refreshStatus, clearFrame]);

  // Screencast stream lifecycle (fetch SSE + manual reconnect with backoff).
  React.useEffect(() => {
    // streamEpoch is a deliberate extra trigger: bumping it reconnects after takeover.
    void streamEpoch;
    if (!open || !watching || !pageVisible) {
      setConnState("connecting");
      return;
    }
    const controller = new AbortController();
    let cancelled = false;
    let attempt = 0;
    setConnState("connecting");

    const run = async () => {
      while (!cancelled && !controller.signal.aborted) {
        try {
          await openBrowserViewStream({
            session_id: sessionId,
            browser_session: browserSession,
            signal: controller.signal,
            onOpen: () => {
              if (cancelled) return;
              attempt = 0;
              setConnState("connected");
            },
            onMessage: (msg) => {
              if (cancelled) return;
              if (msg.type === "frame") {
                frameDimsRef.current = {
                  width: msg.width || frameDimsRef.current.width,
                  height: msg.height || frameDimsRef.current.height,
                };
                latestFrameRef.current = msg;
                scheduleFramePaint();
              } else if (msg.type === "control") {
                applyMode(msg.mode);
              } else if (msg.type === "page") {
                setPageInfo(msg);
                setLiveRunning(msg.running);
              }
            },
          });
        } catch (error) {
          if (cancelled || controller.signal.aborted || isAbortError(error)) return;
        }
        if (cancelled || controller.signal.aborted) return;
        attempt += 1;
        setConnState("reconnecting");
        const delay = Math.min(800 * 2 ** Math.min(attempt - 1, 4), 5000);
        await abortableSleep(delay, controller.signal);
      }
    };
    void run();

    return () => {
      cancelled = true;
      controller.abort();
    };
  }, [open, watching, pageVisible, sessionId, browserSession, streamEpoch, applyMode, scheduleFramePaint]);

  // Clean up pending timers on unmount.
  React.useEffect(() => {
    return () => {
      if (moveTimerRef.current !== null) window.clearTimeout(moveTimerRef.current);
      if (pasteNoticeTimerRef.current !== null) window.clearTimeout(pasteNoticeTimerRef.current);
      if (frameRafRef.current !== null) cancelAnimationFrame(frameRafRef.current);
      swallowedKeysRef.current.clear();
    };
  }, []);

  const handleInputError = React.useCallback(
    async (error: unknown, requestedProjectId: string | null) => {
      if (error instanceof ApiError && error.status === 409) {
        // Mode changed on the backend — sync local control mode and stop forwarding.
        const epoch = viewEpochRef.current;
        let nextMode: BrowserControlMode = "agent";
        try {
          const s = await getBrowserStatus(undefined, {
            session: sessionIdRef.current,
            browser_session: browserSessionRef.current,
          });
          if (viewEpochRef.current !== epoch) return;
          setStatus(s);
          const inst = sessionIdRef.current
            ? s.instances.find((i) => i.session_id === sessionIdRef.current)
            : s.instances[0];
          if (inst?.control_mode === "human") nextMode = "human";
        } catch {
          if (viewEpochRef.current !== epoch) return;
          // Fall back to agent mode below.
        }
        if (viewEpochRef.current !== epoch) return;
        applyMode(nextMode);
        toast.warning("控制模式已变更", {
          id: "browser-view-mode-409",
          description: "输入被拒绝（409：当前非人工接管状态），已同步为当前控制模式。",
        });
        return;
      }
      const now = Date.now();
      if (now - lastErrorToastRef.current > 4000) {
        lastErrorToastRef.current = now;
        // 403 from a superseded project scope (user switched project): drop silently.
        if (
          isStaleScopeError(
            error,
            { projectId: requestedProjectId, sessionId: sessionIdRef.current },
            { projectId: projectIdRef.current, sessionId: sessionIdRef.current },
          )
        ) {
          return;
        }
        toast.error("画面输入发送失败", { description: errorMessage(error) });
      }
    },
    [applyMode],
  );

  const sendInput = React.useCallback(
    (event: BrowserInputEvent) => {
      if (modeRef.current !== "human") return;
      const requestedProjectId = projectId;
      void postBrowserViewInput({
        session_id: sessionId,
        project_id: projectId,
        browser_session: browserSession,
        event,
      }).catch((error) => handleInputError(error, requestedProjectId));
    },
    [sessionId, projectId, browserSession, handleInputError],
  );

  const showPasteNotice = React.useCallback((message: string) => {
    setPasteNotice(message);
    if (pasteNoticeTimerRef.current !== null) window.clearTimeout(pasteNoticeTimerRef.current);
    pasteNoticeTimerRef.current = window.setTimeout(() => {
      pasteNoticeTimerRef.current = null;
      setPasteNotice(null);
    }, 2600);
  }, []);

  const sendPastedText = React.useCallback(
    (rawText: string) => {
      if (modeRef.current !== "human" || !rawText) return;
      const truncated = rawText.length > PASTE_MAX_CHARS;
      const text = truncated ? rawText.slice(0, PASTE_MAX_CHARS) : rawText;

      const chunks: string[] = [];
      let offset = 0;
      while (offset < text.length) {
        let end = Math.min(text.length, offset + PASTE_CHUNK_CHARS);
        // Never split a UTF-16 surrogate pair across two insertText calls.
        if (end < text.length) {
          const prev = text.charCodeAt(end - 1);
          if (prev >= 0xd800 && prev <= 0xdbff) end -= 1;
        }
        chunks.push(text.slice(offset, end));
        offset = end;
      }
      if (chunks.length === 0) return;

      // Send chunks sequentially so order is preserved over concurrent HTTP connections.
      const run = async () => {
        const requestedProjectId = projectId;
        for (const chunk of chunks) {
          if (modeRef.current !== "human") return;
          try {
            await postBrowserViewInput({
              session_id: sessionId,
              project_id: projectId,
              browser_session: browserSession,
              event: { kind: "text", text: chunk },
            });
          } catch (error) {
            await handleInputError(error, requestedProjectId);
            return;
          }
        }
      };
      void run();

      const label = truncated ? `${text.length} 字（超长已截断）` : `${text.length} 字`;
      showPasteNotice(`已粘贴 ${label}到浏览器`);
      toast.success(`已粘贴 ${text.length} 字到浏览器`, {
        id: "browser-view-paste",
        duration: 1500,
      });
    },
    [sessionId, projectId, browserSession, handleInputError, showPasteNotice],
  );

  const coordsFromClient = React.useCallback((clientX: number, clientY: number): { x: number; y: number } | null => {
    const img = imgRef.current;
    if (!img) return null;
    const rect = img.getBoundingClientRect();
    if (rect.width <= 0 || rect.height <= 0) return null;
    const naturalW = img.naturalWidth || frameDimsRef.current.width || rect.width;
    const naturalH = img.naturalHeight || frameDimsRef.current.height || rect.height;
    const x = Math.round(((clientX - rect.left) * naturalW) / rect.width);
    const y = Math.round(((clientY - rect.top) * naturalH) / rect.height);
    return {
      x: Math.max(0, Math.min(Math.round(naturalW), x)),
      y: Math.max(0, Math.min(Math.round(naturalH), y)),
    };
  }, []);

  const coordsRef = React.useRef(coordsFromClient);
  coordsRef.current = coordsFromClient;
  const sendInputRef = React.useRef(sendInput);
  sendInputRef.current = sendInput;
  const wheelCleanupRef = React.useRef<(() => void) | null>(null);

  // Callback ref attaches the non-passive wheel listener at the exact moment Radix Presence
  // mounts the portal content (plain useEffect([open]) runs before Radix mounts children).
  const setCanvasNode = React.useCallback((node: HTMLDivElement | null) => {
    if (wheelCleanupRef.current) {
      wheelCleanupRef.current();
      wheelCleanupRef.current = null;
    }
    canvasWrapRef.current = node;
    if (node) {
      const onWheel = (ev: WheelEvent) => {
        if (modeRef.current !== "human") return;
        ev.preventDefault();
        const pos = coordsRef.current(ev.clientX, ev.clientY);
        if (!pos) return;
        sendInputRef.current({
          kind: "mouse",
          type: "mouseWheel",
          x: pos.x,
          y: pos.y,
          deltaX: ev.deltaX,
          deltaY: ev.deltaY,
          modifiers: inputModifiers(ev),
        });
      };
      node.addEventListener("wheel", onWheel, { passive: false });
      wheelCleanupRef.current = () => node.removeEventListener("wheel", onWheel);
    }
  }, []);

  const handleTakeover = React.useCallback(
    async (nextMode: BrowserControlMode) => {
      if (pendingAction) return;
      setPendingAction(nextMode);
      const epoch = viewEpochRef.current;
      const requestedProjectId = projectId;
      try {
        const res = await postBrowserTakeover({
          session_id: sessionId,
          project_id: projectId,
          browser_session: browserSession,
          mode: nextMode,
        });
        if (viewEpochRef.current !== epoch) return;
        applyMode(res.control_mode === "human" ? "human" : res.control_mode === "agent" ? "agent" : nextMode);
        if (nextMode === "human") {
          setLiveRunning(true);
          toast.success("已接管浏览器", { description: "现在可直接点击画面并输入键盘内容" });
          // Browser may have just been launched by takeover — reconnect view stream promptly.
          if (!watching) setWatching(true);
          else setStreamEpoch((n) => n + 1);
        } else {
          toast.success("已交还 Agent 控制");
        }
        void refreshStatus();
      } catch (error) {
        if (viewEpochRef.current !== epoch) return;
        if (
          isStaleScopeError(
            error,
            { projectId: requestedProjectId, sessionId },
            { projectId: projectIdRef.current, sessionId: sessionIdRef.current },
          )
        ) {
          return;
        }
        toast.error(nextMode === "human" ? "接管失败" : "交还控制失败", { description: errorMessage(error) });
      } finally {
        setPendingAction(null);
      }
    },
    [pendingAction, sessionId, projectId, browserSession, applyMode, watching, refreshStatus],
  );

  const handleMouseMove = (e: React.MouseEvent<HTMLDivElement>) => {
    if (modeRef.current !== "human") return;
    const pos = coordsFromClient(e.clientX, e.clientY);
    if (!pos) return;
    pendingMoveRef.current = {
      kind: "mouse",
      type: "mouseMoved",
      x: pos.x,
      y: pos.y,
      modifiers: inputModifiers(e),
    };
    const flush = () => {
      const pending = pendingMoveRef.current;
      pendingMoveRef.current = null;
      if (pending && modeRef.current === "human") sendInput(pending);
      lastMoveSentRef.current = Date.now();
    };
    const elapsed = Date.now() - lastMoveSentRef.current;
    if (elapsed >= 30) {
      if (moveTimerRef.current !== null) {
        window.clearTimeout(moveTimerRef.current);
        moveTimerRef.current = null;
      }
      flush();
    } else if (moveTimerRef.current === null) {
      moveTimerRef.current = window.setTimeout(() => {
        moveTimerRef.current = null;
        flush();
      }, 30 - elapsed);
    }
  };

  const handleMouseDown = (e: React.MouseEvent<HTMLDivElement>) => {
    if (modeRef.current !== "human") return;
    e.preventDefault();
    canvasWrapRef.current?.focus({ preventScroll: true });
    const pos = coordsFromClient(e.clientX, e.clientY);
    if (!pos) return;
    sendInput({
      kind: "mouse",
      type: "mousePressed",
      x: pos.x,
      y: pos.y,
      button: buttonName(e.button),
      clickCount: Math.max(1, e.detail || 1),
      modifiers: inputModifiers(e),
    });
  };

  const handleMouseUp = (e: React.MouseEvent<HTMLDivElement>) => {
    if (modeRef.current !== "human") return;
    e.preventDefault();
    const pos = coordsFromClient(e.clientX, e.clientY);
    if (!pos) return;
    sendInput({
      kind: "mouse",
      type: "mouseReleased",
      x: pos.x,
      y: pos.y,
      button: buttonName(e.button),
      clickCount: Math.max(1, e.detail || 1),
      modifiers: inputModifiers(e),
    });
  };

  const isPlainModifier = (key: string) =>
    key === "Shift" || key === "Control" || key === "Alt" || key === "Meta" || key === "CapsLock" || key === "NumLock";

  const handlePaste = (e: React.ClipboardEvent<HTMLDivElement>) => {
    if (modeRef.current !== "human") return;
    const clipboard = e.clipboardData;
    const text = clipboard?.getData("text/plain") || "";
    if (text) {
      e.preventDefault();
      e.stopPropagation();
      sendPastedText(text);
      return;
    }
    const items = clipboard?.items;
    let hasImage = false;
    if (items) {
      for (let i = 0; i < items.length; i += 1) {
        if (items[i]?.type.startsWith("image/")) {
          hasImage = true;
          break;
        }
      }
    }
    if (hasImage) {
      e.preventDefault();
      e.stopPropagation();
      const tip = "浏览器接管暂支持文本粘贴；图片请下载后通过对话附件发送";
      showPasteNotice(tip);
      toast.info(tip, { id: "browser-view-paste-image", duration: 2000 });
    }
  };

  const handlePasteClipboard = React.useCallback(async () => {
    if (modeRef.current !== "human" || pasteBusy) return;
    canvasWrapRef.current?.focus({ preventScroll: true });
    setPasteBusy(true);
    try {
      if (!navigator.clipboard || typeof navigator.clipboard.readText !== "function") {
        throw new Error("Clipboard API unavailable");
      }
      const text = await navigator.clipboard.readText();
      canvasWrapRef.current?.focus({ preventScroll: true });
      if (text) {
        sendPastedText(text);
      } else {
        showPasteNotice("剪贴板为空，没有可粘贴的文字");
      }
    } catch {
      toast.info("浏览器限制直接读剪贴板，请点击画面后按 Ctrl+V 粘贴", {
        id: "browser-view-clipboard-denied",
        duration: 3000,
      });
    } finally {
      setPasteBusy(false);
    }
  }, [pasteBusy, sendPastedText, showPasteNotice]);

  const runViewAction = React.useCallback(
    async (
      action: BrowserViewActionParams["action"],
      extra?: { url?: string; tab_id?: string; ignore_cache?: boolean },
    ): Promise<(BrowserPageInfo & { ok: boolean }) | null> => {
      if (navBusyRef.current !== null) return null;
      if (action !== "state" && pendingAction !== null) return null;
      navBusyRef.current = action;
      setNavBusy(action);
      const epoch = viewEpochRef.current;

      const errorTitle = action === "navigate" ? "打开网址失败" : "浏览器操作失败";
      try {
        if (action !== "state" && modeRef.current !== "human") {
          try {
            const res = await postBrowserTakeover({
              session_id: sessionId,
              project_id: projectId,
              browser_session: browserSession,
              mode: "human",
            });
            if (viewEpochRef.current !== epoch) return null;
            if (res.ok === false) throw new Error("接管浏览器未成功");
            applyMode(res.control_mode === "agent" ? "agent" : "human");
            if (res.control_mode !== "agent") setLiveRunning(true);
            if (!watching) setWatching(true);
            else setStreamEpoch((n) => n + 1);
          } catch (error) {
            if (viewEpochRef.current === epoch) {
              toast.error("接管浏览器失败", { description: errorMessage(error) });
            }
            return null;
          }
        }

        const result = await postBrowserViewAction({
          session_id: sessionId,
          project_id: projectId,
          browser_session: browserSession,
          action,
          ...extra,
        });
        if (viewEpochRef.current !== epoch) return null;

        if (!result.ok) {
          toast.error(errorTitle, { description: result.warning || "操作未完成，请稍后重试" });
          return null;
        }

        setPageInfo(result);
        setLiveRunning(result.running);
        if (result.warning) {
          toast.warning("导航可能未成功", { description: result.warning });
        }
        return result;
      } catch (error) {
        if (viewEpochRef.current !== epoch) return null;
        if (
          isStaleScopeError(
            error,
            { projectId, sessionId },
            { projectId: projectIdRef.current, sessionId: sessionIdRef.current },
          )
        ) {
          return null;
        }
        if (error instanceof ApiError && error.status === 409) {
          void refreshStatus();
        }
        toast.error(errorTitle, { description: errorMessage(error) });
        return null;
      } finally {
        navBusyRef.current = null;
        setNavBusy(null);
        if (viewEpochRef.current === epoch) void refreshStatus();
      }
    },
    [sessionId, projectId, browserSession, pendingAction, applyMode, watching, refreshStatus],
  );

  const handleNavigateSubmit = React.useCallback(async () => {
    const raw = urlInputRef.current ? urlInputRef.current.value : urlInput;
    const s = raw.trim();
    if (!s) return;
    const normalized = normalizeNavigationUrl(s);
    if (!normalized) {
      toast.error("网址格式不支持", { description: "仅支持 http:// 或 https:// 地址（可省略 http://）" });
      return;
    }
    const result = await runViewAction("navigate", { url: normalized });
    if (result?.ok) {
      const targetUrl = result.url || normalized;
      const nextDisplay = targetUrl === "about:blank" ? "" : targetUrl;
      displayUrlRef.current = nextDisplay;
      urlDirtyRef.current = false;
      urlInputFocusedRef.current = false;
      setUrlFocused(false);
      setUrlInput(nextDisplay);
      urlInputRef.current?.blur();
      canvasWrapRef.current?.focus({ preventScroll: true });
    }
  }, [urlInput, runViewAction]);

  const handleKeyDown = (e: React.KeyboardEvent<HTMLDivElement>) => {
    if (modeRef.current !== "human") return;
    const isFocusUrlKey = e.key.toLowerCase() === "l" && (e.ctrlKey || e.metaKey) && !e.altKey && !e.shiftKey;
    const isReloadKey = e.key === "F5";
    const isBackKey = e.altKey && e.key === "ArrowLeft";
    const isForwardKey = e.altKey && e.key === "ArrowRight";
    if (isFocusUrlKey || isReloadKey || isBackKey || isForwardKey) {
      e.preventDefault();
      e.stopPropagation();
      swallowedKeysRef.current.add(e.code || e.key);
      if (isFocusUrlKey) {
        urlInputRef.current?.focus({ preventScroll: true });
        urlInputRef.current?.select();
      } else if (isReloadKey) {
        void runViewAction("reload", { ignore_cache: e.shiftKey });
      } else if (isBackKey) {
        void runViewAction("back");
      } else {
        void runViewAction("forward");
      }
      return;
    }
    // Let Ctrl/Cmd+V trigger the native paste event (handled by onPaste via insertText).
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "v") return;
    if (e.nativeEvent.isComposing || e.key === "Process" || e.key === "Unidentified" || isPlainModifier(e.key)) return;
    e.preventDefault();
    e.stopPropagation();
    if (e.key.length === 1 && !e.ctrlKey && !e.metaKey && !e.altKey) {
      sendInput({ kind: "text", text: e.key });
    } else {
      const code = e.code || e.key;
      swallowedKeysRef.current.delete(code);
      sentKeyCodesRef.current.add(code);
      sendInput(keyEventPayload(e, "keyDown"));
    }
  };

  const handleKeyUp = (e: React.KeyboardEvent<HTMLDivElement>) => {
    const code = e.code || e.key;
    if (swallowedKeysRef.current.has(code)) {
      swallowedKeysRef.current.delete(code);
      e.preventDefault();
      e.stopPropagation();
      return;
    }
    if (modeRef.current !== "human") return;
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "v") {
      sentKeyCodesRef.current.delete(e.code || e.key);
      return;
    }
    if (isPlainModifier(e.key)) return;
    if (!sentKeyCodesRef.current.has(code)) return;
    sentKeyCodesRef.current.delete(code);
    e.preventDefault();
    e.stopPropagation();
    sendInput(keyEventPayload(e, "keyUp"));
  };

  const activeInstance = React.useMemo(() => {
    if (!status) return null;
    if (sessionId) return status.instances.find((inst) => inst.session_id === sessionId) ?? null;
    if (browserSession) {
      return status.instances.find((inst) => inst.browser_session === browserSession) ?? status.instances[0] ?? null;
    }
    return status.instances[0] ?? null;
  }, [status, sessionId, browserSession]);
  const statusRunning = activeInstance ? activeInstance.running : Boolean(status?.running);
  const isRunning = liveRunning ?? statusRunning;
  const currentUrl = pageInfo ? pageInfo.url || null : activeInstance?.url || status?.url || null;
  const activeTab = pageInfo?.tabs.find((tab) =>
    pageInfo.screencastTarget
      ? tab.targetId === pageInfo.screencastTarget
      : pageInfo.activeTargetId
        ? tab.targetId === pageInfo.activeTargetId
        : tab.active,
  );
  const rawPageTitle = pageInfo
    ? pageInfo.title || activeTab?.title || null
    : activeInstance?.title || status?.title || null;
  const currentPageTitle = normalizeBrowserPageTitle(rawPageTitle);
  const currentTitleIsPlaceholder = isBrowserUseStartTitle(rawPageTitle);
  const currentUrlIsBlank = isBlankBrowserUrl(currentUrl);
  const displayUrl = currentUrl && !currentUrlIsBlank ? currentUrl : "";
  displayUrlRef.current = displayUrl;
  const sidecarMissing = Boolean(status && !status.available);
  const showBlankHint = isRunning && (currentUrlIsBlank || currentTitleIsPlaceholder);
  const pageHeaderTitle = currentPageTitle ?? (currentUrlIsBlank ? BLANK_BROWSER_PAGE_TITLE : "当前页面");
  const pageHeaderTooltip = currentUrl ? `${pageHeaderTitle} · ${currentUrl}` : pageHeaderTitle;

  React.useEffect(() => {
    if (!urlFocused && !urlInputFocusedRef.current) {
      urlDirtyRef.current = false;
      setUrlInput(displayUrl);
    }
  }, [displayUrl, urlFocused]);

  const connLabel = !watching
    ? "已停止查看"
    : connState === "connected"
      ? "画面流已连接"
      : connState === "reconnecting"
        ? "画面流重连中…"
        : "正在连接画面…";

  return (
    <Sheet open={open} onOpenChange={onOpenChange}>
      <SheetContent
        side="right"
        showCloseButton={false}
        className="flex w-full max-w-none flex-col gap-0 p-0 sm:w-[calc(100vw-2rem)] sm:max-w-[880px]"
        data-testid="browser-view-sheet"
      >
        <div className="shrink-0 space-y-3 border-b p-4">
          <div className="flex items-start justify-between gap-3">
            <div className="min-w-0 space-y-1">
              <div className="flex flex-wrap items-center gap-2">
                <Monitor className="size-icon shrink-0 text-sky-500" aria-hidden="true" />
                <SheetTitle className="text-sm font-semibold">浏览器实时画面</SheetTitle>
                <Badge
                  variant={mode === "human" ? "default" : "secondary"}
                  className={cn(
                    "text-[11px] font-medium",
                    mode === "human" && "bg-amber-500 text-amber-950 hover:bg-amber-500",
                  )}
                  data-testid="browser-control-mode-badge"
                  data-mode={mode}
                >
                  {mode === "human" ? "人接管中" : "Agent 控制中"}
                </Badge>
                <span
                  className={cn(
                    "inline-flex items-center gap-1 text-[11px]",
                    watching && connState === "connected"
                      ? "text-emerald-600 dark:text-emerald-400"
                      : "text-muted-foreground",
                  )}
                  data-testid="browser-view-conn-state"
                  data-state={watching ? connState : "stopped"}
                  role="status"
                >
                  {(connState === "reconnecting" || (watching && connState === "connecting")) && (
                    <Loader2 className="size-icon animate-spin" aria-hidden="true" />
                  )}
                  {connLabel}
                </span>
              </div>
              <SheetDescription className="truncate text-xs text-muted-foreground" title={pageHeaderTooltip}>
                {!isRunning ? (
                  "浏览器尚未启动（输入网址回车可自动拉起并接管）"
                ) : currentUrlIsBlank ? (
                  `${BLANK_BROWSER_PAGE_TITLE} · about:blank`
                ) : (
                  <>
                    <span className="font-medium text-foreground/80">{pageHeaderTitle}</span> · {currentUrl}
                  </>
                )}
              </SheetDescription>
            </div>
            <Button
              type="button"
              variant="ghost"
              size="icon-sm"
              onClick={() => onOpenChange(false)}
              aria-label="关闭浏览器画面"
              title="关闭"
              className="-mt-1 -mr-1 shrink-0 text-muted-foreground hover:text-foreground"
            >
              <X className="size-icon" />
            </Button>
          </div>

          <div className="flex items-center gap-2">
            <Button
              type="button"
              variant="ghost"
              size="icon-sm"
              data-testid="browser-nav-back"
              title="后退"
              aria-label="后退"
              disabled={!pageInfo?.canGoBack || navBusy !== null}
              onClick={() => void runViewAction("back")}
              className="shrink-0"
            >
              <ArrowLeft className="size-icon" />
            </Button>
            <Button
              type="button"
              variant="ghost"
              size="icon-sm"
              data-testid="browser-nav-forward"
              title="前进"
              aria-label="前进"
              disabled={!pageInfo?.canGoForward || navBusy !== null}
              onClick={() => void runViewAction("forward")}
              className="shrink-0"
            >
              <ArrowRight className="size-icon" />
            </Button>
            <Button
              type="button"
              variant="ghost"
              size="icon-sm"
              data-testid="browser-nav-reload"
              title="刷新页面（Shift+点击强制刷新）"
              aria-label="刷新页面"
              disabled={!isRunning || navBusy !== null}
              onClick={(e) => void runViewAction("reload", { ignore_cache: e.shiftKey })}
              className="shrink-0"
            >
              {navBusy === "reload" ? (
                <Loader2 className="size-icon animate-spin" />
              ) : (
                <RotateCw className="size-icon" />
              )}
            </Button>
            <Globe className="size-icon shrink-0 text-muted-foreground" aria-hidden="true" />
            <Input
              ref={urlInputRef}
              type="text"
              data-testid="browser-url-input"
              aria-label="浏览器地址栏"
              value={urlInput}
              placeholder="输入网址后回车访问，例如 example.com 或 192.168.1.10:8080"
              autoComplete="off"
              autoCorrect="off"
              autoCapitalize="off"
              spellCheck={false}
              onChange={(e) => {
                urlDirtyRef.current = true;
                setUrlInput(e.target.value);
              }}
              onFocus={(e) => {
                urlInputFocusedRef.current = true;
                urlDirtyRef.current = false;
                setUrlFocused(true);
                e.currentTarget.select();
              }}
              onBlur={() => {
                urlInputFocusedRef.current = false;
                urlDirtyRef.current = false;
                setUrlFocused(false);
                setUrlInput(displayUrlRef.current);
              }}
              onKeyDown={(e) => {
                if (e.key === "Enter") {
                  e.preventDefault();
                  e.stopPropagation();
                  void handleNavigateSubmit();
                  return;
                }
                if (e.key === "Escape") {
                  e.preventDefault();
                  e.stopPropagation();
                  urlDirtyRef.current = false;
                  setUrlInput(displayUrlRef.current);
                  urlInputRef.current?.blur();
                  return;
                }
                if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "l") {
                  e.preventDefault();
                }
                e.stopPropagation();
              }}
              onKeyUp={(e) => {
                swallowedKeysRef.current.delete(e.code || e.key);
                e.stopPropagation();
              }}
              className="h-control-sm min-w-0 flex-1 text-xs"
            />
            <Button
              type="button"
              size="sm"
              data-testid="browser-url-go-btn"
              disabled={navBusy !== null}
              onMouseDown={(e) => e.preventDefault()}
              onClick={() => void handleNavigateSubmit()}
              className="shrink-0 gap-1 px-3 text-xs"
            >
              {navBusy !== null ? <Loader2 className="size-icon animate-spin" /> : null}
              前往
            </Button>
            <Button
              type="button"
              variant="ghost"
              size="icon-sm"
              data-testid="browser-tab-new"
              title="新建标签页"
              aria-label="新建标签页"
              disabled={navBusy !== null || (status ? !status.available : sidecarMissing)}
              onClick={() => void runViewAction("new_tab")}
              className="shrink-0"
            >
              <Plus className="size-icon" />
            </Button>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <Button
              type="button"
              size="sm"
              variant={mode === "human" ? "secondary" : "default"}
              disabled={mode === "human" || pendingAction !== null || sidecarMissing}
              onClick={() => void handleTakeover("human")}
              data-testid="browser-takeover-btn"
              className="gap-2 text-xs"
            >
              {pendingAction === "human" ? (
                <Loader2 className="size-icon animate-spin" />
              ) : (
                <Hand className="size-icon" />
              )}
              接管浏览器
            </Button>
            <Button
              type="button"
              size="sm"
              variant="outline"
              disabled={mode !== "human" || pendingAction !== null || pasteBusy}
              onClick={() => void handlePasteClipboard()}
              data-testid="browser-paste-btn"
              title="读取本地剪贴板文字并粘贴到浏览器页面（也可在画面聚焦后按 Ctrl+V）"
              className="gap-2 text-xs"
            >
              {pasteBusy ? <Loader2 className="size-icon animate-spin" /> : <ClipboardPaste className="size-icon" />}
              粘贴剪贴板
            </Button>
            <Button
              type="button"
              size="sm"
              variant="outline"
              disabled={mode !== "human" || pendingAction !== null}
              onClick={() => void handleTakeover("agent")}
              data-testid="browser-release-btn"
              className="gap-2 text-xs"
            >
              {pendingAction === "agent" ? <Send className="size-icon animate-spin" /> : null}
              交还 Agent
            </Button>
            <Button
              type="button"
              size="sm"
              variant="outline"
              onClick={() => setWatching((w) => !w)}
              data-testid="browser-toggle-view-btn"
              className="gap-2 text-xs text-muted-foreground hover:text-foreground"
            >
              {watching ? <MonitorOff className="size-icon" /> : <Play className="size-icon" />}
              {watching ? "停止查看" : "继续查看"}
            </Button>
            {statusFailed ? (
              <Button
                type="button"
                size="sm"
                variant="ghost"
                onClick={() => void refreshStatus()}
                className="text-xs text-muted-foreground"
              >
                刷新状态
              </Button>
            ) : null}
          </div>
        </div>

        {pageInfo?.tabs && pageInfo.tabs.length > 0 ? (
          <div
            data-testid="browser-tab-strip"
            className="scrollbar-thin flex shrink-0 items-center gap-1 overflow-x-auto border-b px-3 py-2"
          >
            {pageInfo.tabs.map((tab) => {
              const isActive = pageInfo.screencastTarget
                ? tab.targetId === pageInfo.screencastTarget
                : pageInfo.activeTargetId
                  ? tab.targetId === pageInfo.activeTargetId
                  : tab.active;
              const label = normalizeBrowserTabTitle(tab);
              const tabUrl = isBlankBrowserUrl(tab.url) ? "" : tab.url.trim();
              return (
                <div
                  key={tab.targetId}
                  data-testid="browser-tab-item"
                  data-tab-id={tab.targetId}
                  data-active={isActive ? "true" : "false"}
                  className={cn(
                    "flex shrink-0 items-center gap-1 rounded-sm border px-2 py-1 text-xs",
                    isActive
                      ? "border-border bg-accent text-foreground"
                      : "border-transparent text-muted-foreground hover:bg-muted/60",
                  )}
                >
                  <button
                    type="button"
                    disabled={navBusy !== null}
                    aria-current={isActive ? "page" : undefined}
                    title={tabUrl ? `${label}\n${tabUrl}` : label}
                    onClick={() => void runViewAction("activate_tab", { tab_id: tab.targetId })}
                    className="max-w-[180px] truncate text-left outline-none"
                  >
                    {label}
                  </button>
                  <button
                    type="button"
                    aria-label="关闭标签页"
                    title="关闭标签页"
                    data-testid="browser-tab-close"
                    disabled={navBusy !== null}
                    onClick={(e) => {
                      e.stopPropagation();
                      void runViewAction("close_tab", { tab_id: tab.targetId });
                    }}
                    className="relative rounded-sm p-1 text-muted-foreground outline-none after:absolute after:-inset-2 after:content-[''] hover:bg-muted hover:text-foreground"
                  >
                    <X className="size-icon" />
                  </button>
                </div>
              );
            })}
          </div>
        ) : null}

        {sidecarMissing ? (
          <div
            className="m-4 rounded-sm border bg-muted/30 p-4 text-xs leading-relaxed"
            data-testid="browser-sidecar-missing"
          >
            <p className="font-medium text-foreground">未检测到浏览器 sidecar（available=false）</p>
            <p className="mt-1 text-muted-foreground">
              请确认运行环境中已安装浏览器 sidecar 与 Chrome/Chromium，或让 Agent 先调用一次 browser 工具完成环境准备。
            </p>
          </div>
        ) : null}

        {!sidecarMissing && (status !== null || liveRunning !== null) && !isRunning ? (
          <div
            className="flex flex-wrap items-center justify-between gap-2 border-b border-amber-500/25 bg-amber-500/10 px-4 py-2 text-xs text-amber-800 dark:text-amber-200"
            data-testid="browser-not-running"
          >
            <span>浏览器尚未启动{!watching ? "（实时查看已停止）" : ""}</span>
            <Button
              type="button"
              size="sm"
              onClick={() => void handleTakeover("human")}
              disabled={pendingAction !== null}
              data-testid="browser-start-takeover-btn"
              className="gap-2 bg-amber-500 px-3 text-xs text-amber-950 hover:bg-amber-400 dark:bg-amber-400 dark:text-amber-950 dark:hover:bg-amber-300"
            >
              <Hand className="size-icon" />
              启动浏览器并接管
            </Button>
          </div>
        ) : null}

        {showBlankHint ? (
          <div
            className="shrink-0 border-b border-sky-500/20 bg-sky-500/10 px-4 py-2 text-xs text-sky-700 dark:text-sky-300"
            data-testid="browser-blank-hint"
            role="status"
          >
            当前是空白起始页（黑底旋转动画是 browser-use 的 about:blank
            待机屏保，不是故障）。在上方地址栏输入目标网址回车，即可打开网页。
          </div>
        ) : null}

        {mode === "human" ? (
          <div
            className="flex shrink-0 flex-wrap items-center justify-between gap-2 border-b border-amber-600/40 bg-amber-500/15 px-4 py-2 text-xs font-medium text-amber-950 dark:border-amber-400/30 dark:bg-amber-500/15 dark:text-amber-100"
            data-testid="browser-human-banner"
            role="status"
          >
            <span className="flex min-w-0 items-center gap-2">
              <span className="relative flex size-2 shrink-0" aria-hidden="true">
                <span className="absolute inline-flex size-full animate-ping rounded-full bg-amber-500 opacity-60" />
                <span className="relative inline-flex size-2 rounded-full bg-amber-500" />
              </span>
              人工接管中 · Agent 已暂停，完成验证/操作后请交还控制权
            </span>
            <Button
              type="button"
              size="sm"
              onClick={() => void handleTakeover("agent")}
              disabled={pendingAction !== null}
              data-testid="browser-human-banner-release"
              className="gap-2 bg-amber-500 px-3 text-xs text-amber-950 hover:bg-amber-400 dark:bg-amber-400 dark:text-amber-950 dark:hover:bg-amber-300"
            >
              {pendingAction === "agent" ? (
                <Loader2 className="size-icon animate-spin" />
              ) : (
                <Send className="size-icon" />
              )}
              交还 Agent
            </Button>
          </div>
        ) : null}

        <div
          ref={setCanvasNode}
          // biome-ignore lint/a11y/noNoninteractiveTabindex: viewport container must be focusable to forward keyboard input to the remote browser
          tabIndex={0}
          role="application"
          aria-label="浏览器画面交互区"
          data-mode={mode}
          data-focused={canvasFocused ? "true" : "false"}
          data-testid="browser-view-canvas"
          onFocus={() => setCanvasFocused(true)}
          onBlur={(e) => {
            if (!e.currentTarget.contains(e.relatedTarget as Node | null)) setCanvasFocused(false);
          }}
          onPaste={handlePaste}
          onMouseMove={handleMouseMove}
          onMouseDown={handleMouseDown}
          onMouseUp={handleMouseUp}
          onContextMenu={(e) => {
            if (modeRef.current === "human") e.preventDefault();
          }}
          onKeyDown={handleKeyDown}
          onKeyUp={handleKeyUp}
          className={cn(
            "scrollbar-thin relative flex min-h-0 flex-1 items-center justify-center overflow-auto bg-zinc-950 p-2 outline-none",
            canvasFocused && mode === "human"
              ? "ring-2 ring-amber-500/70 ring-inset"
              : "focus-visible:ring-2 focus-visible:ring-sky-500/50 focus-visible:ring-inset",
          )}
        >
          <BrowserFrameViewport
            watching={watching}
            sidecarMissing={sidecarMissing}
            mode={mode}
            imgRef={imgRef}
            sinkRef={frameSinkRef}
            onResumeWatching={resumeWatching}
          />
        </div>

        <div className="shrink-0 border-t bg-background px-4 py-3 text-xs leading-relaxed text-muted-foreground">
          {mode === "human" ? (
            <p data-testid="browser-view-hint">
              <span className="font-medium text-amber-600 dark:text-amber-400">人接管中：</span>
              上方地址栏可输入 URL
              回车跳转（支持前进/后退/刷新与标签页切换）；点击画面后可打字、Backspace/Enter/方向键，Ctrl+V
              或「粘贴剪贴板」粘贴文字，完成后点「交还 Agent」。
            </p>
          ) : (
            <p data-testid="browser-view-hint">
              当前为只观看模式（Agent
              控制中）——在上方地址栏输入网址或在画面点击「接管浏览器」即可人工操作（扫码/滑块/验证码）。
            </p>
          )}
          {pasteNotice ? (
            <p
              className="mt-1 text-[11px] text-sky-600 dark:text-sky-400"
              role="status"
              data-testid="browser-view-paste-notice"
            >
              {pasteNotice}
            </p>
          ) : null}
        </div>
      </SheetContent>
    </Sheet>
  );
}

export const BrowserViewSheet = React.memo(BrowserViewSheetInner);
