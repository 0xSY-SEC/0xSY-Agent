"use client";

import * as React from "react";
import { toast } from "sonner";
import {
  ApiError,
  createProjectSession,
  deleteSession,
  type MessageAttachment,
  postMessage,
  uploadAttachment,
} from "@/lib/api";
import { isStaleScopeError } from "@/lib/api-scope";
import {
  buildPendingAttachment,
  fileToDataUrl,
  isImageFile,
  MAX_OPTIMISTIC_IMAGE_BYTES,
  type PendingAttachment,
  revokePendingAttachmentPreview,
} from "@/lib/attachments";
import type { RunAction, SendIntent } from "@/lib/stream";
import type { AgentTask, EngagementMode, SessionSummary, SseEvent } from "@/lib/types";
import { errorMessage } from "@/lib/utils";
import {
  acceptedClientId,
  describeSendError,
  MAX_MESSAGE_BYTES,
  newClientId,
  utf8ByteLength,
} from "./chat-page-helpers";

export interface UseChatSendParams {
  activeIdRef: React.RefObject<string | null>;
  activeProjectIdRef: React.RefObject<string | null>;
  activeSessionProjectRef: React.RefObject<string | null>;
  loadedIdRef: React.RefObject<string | null>;
  loadingIdRef: React.RefObject<string | null>;
  bufferingRef: React.RefObject<{ sessionId: string; events: SseEvent[] } | null>;
  tasksReqSeqRef: React.RefObject<number>;
  sendSeqRef: React.RefObject<number>;
  postingRef: React.RefObject<boolean>;
  runningRef: React.RefObject<boolean>;
  pendingClearOutputSchemaRef: React.RefObject<boolean>;
  inputRef: React.RefObject<string>;
  pendingRef: React.RefObject<PendingAttachment[]>;
  sessionsRef: React.RefObject<SessionSummary[]>;
  userStopRef: React.RefObject<string | null>;
  resumedRunSessionRef: React.RefObject<string | null>;
  autoContinueAttemptsRef: React.RefObject<{ sig: string | null; count: number }>;
  autoContinueCancelledSigRef: React.RefObject<string | null>;
  autoContinueFailedSigRef: React.RefObject<string | null>;
  autoContinueStartedSigRef: React.RefObject<string | null>;
  commitPending: (next: PendingAttachment[]) => void;
  resetToDraft: (opts?: { keepAttachments?: boolean }) => void;
  resetScroll: () => void;
  replaceUrl: (id: string | null, projectId?: string | null) => void;
  refreshSessions: () => Promise<SessionSummary[] | null>;
  setOpenMobile: (open: boolean) => void;
  setActiveChatSessionId: React.Dispatch<React.SetStateAction<string | null>>;
  setActiveId: React.Dispatch<React.SetStateAction<string | null>>;
  setEventsSince: React.Dispatch<React.SetStateAction<number | null>>;
  setEventsGen: React.Dispatch<React.SetStateAction<number>>;
  setDetailTitle: React.Dispatch<React.SetStateAction<string>>;
  setDetailEngagementMode: React.Dispatch<React.SetStateAction<string | null>>;
  setPendingClearOutputSchema: React.Dispatch<React.SetStateAction<boolean>>;
  setDetailOutputSchema: React.Dispatch<React.SetStateAction<Record<string, unknown> | boolean | null>>;
  setPosting: React.Dispatch<React.SetStateAction<boolean>>;
  setRunning: React.Dispatch<React.SetStateAction<boolean>>;
  setRunningSessionId: React.Dispatch<React.SetStateAction<string | null>>;
  setLoadError: React.Dispatch<React.SetStateAction<string | null>>;
  setInput: React.Dispatch<React.SetStateAction<string>>;
  setAutoContinue: React.Dispatch<React.SetStateAction<{ sig: string; secondsLeft: number } | null>>;
  setTasksById: React.Dispatch<React.SetStateAction<Record<string, AgentTask>>>;
  setTasksSupported: React.Dispatch<React.SetStateAction<boolean>>;
  dispatch: React.Dispatch<RunAction>;
  selectedModel: string;
  selectedEffort: string;
  modelExplicit: boolean;
  effortExplicit: boolean;
  engagementMode: EngagementMode;
  /** Create draft sessions as 「指挥」 commander sessions (conversational main controller). */
  commander?: boolean;
}

export function useChatSend({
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
  commander = false,
}: UseChatSendParams) {
  /** Adopt a freshly created session (`POST /api/projects/{id}/sessions`) as the current active session. */
  // biome-ignore lint/correctness/useExhaustiveDependencies: hook params are stable refs/setters from ChatPage; dependency lists are preserved verbatim from the original component.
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
  // biome-ignore lint/correctness/useExhaustiveDependencies: hook params are stable refs/setters from ChatPage; dependency lists are preserved verbatim from the original component.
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
      /** Owning project of a session handled by this send (session's own project first). */
      const projectForSession = (sessionId: string | null | undefined): string | null => {
        if (!sessionId) return activeProjectIdRef.current;
        if (sessionId === activeIdRef.current) return activeSessionProjectRef.current;
        const listed = sessionsRef.current.find((session) => session.id === sessionId)?.project_id?.trim();
        return listed || activeSessionProjectRef.current || null;
      };
      // Only forward model/reasoning overrides when the user explicitly picked them; otherwise
      // omit both so the backend applies the current global settings (which may have changed).
      const explicitModel = modelExplicit ? selectedModel.trim() || undefined : undefined;
      const explicitEffort = effortExplicit ? selectedEffort.trim() || undefined : undefined;
      // A pending "clear output schema" is applied through the next message POST (the backend
      // accepts `clear_output_schema` only on `/messages`). Never leak it into an explicit
      // retry/edit sent to a different session.
      const clearOutputSchemaOnSend = targetOverride ? false : pendingClearOutputSchemaRef.current;
      const clearFailureNote = clearOutputSchemaOnSend ? "（结构化输出格式未清除）" : "";
      const revertPendingClearOutputSchema = () => {
        if (!clearOutputSchemaOnSend || !pendingClearOutputSchemaRef.current) return;
        pendingClearOutputSchemaRef.current = false;
        setPendingClearOutputSchema(false);
      };

      postingRef.current = true;
      setPosting(true);
      setLoadError(null);
      setOpenMobile(false);

      /**
       * The backend answered `accepted: "started"`: the run has begun on the server even though
       * its `run_start` frame has not reached this stream yet. Mark the session running now so a
       * message sent in that window is judged "queued" (not a second "send"), and so the stop
       * button reflects the real server state. Idempotent with the later `run_start`.
       */
      const markStarted = (accepted: unknown) => {
        // `targetOverride` sends land in another session: never flip the active session's state.
        if (accepted !== "started" || targetOverride) return;
        if (sendSeqRef.current !== seq) return;
        runningRef.current = true;
        setRunning(true);
        setRunningSessionId(activeIdRef.current);
      };

      /** Session created on demand for this send; rolled back if the first message fails. */
      let createdSessionId: string | null = null;
      /** Owning project of the on-demand-created session (used for scoped cleanup DELETE). */
      let createdSessionProjectId: string | null = null;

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
        const createdProjectId = createdSessionProjectId ?? projectForSession(created);
        createdSessionId = null;
        createdSessionProjectId = null;
        resetToDraft();
        restore?.();
        try {
          await deleteSession(created, createdProjectId);
        } catch {
          // Best-effort cleanup — never block the composer on a failed rollback DELETE.
        }
        void refreshSessions();
        return true;
      };

      const abandonCreatedSessionQuietly = () => {
        const created = createdSessionId;
        const createdProjectId = createdSessionProjectId ?? projectForSession(created);
        createdSessionId = null;
        createdSessionProjectId = null;
        if (created) void deleteSession(created, createdProjectId).catch(() => {});
      };

      const ensureTargetSessionId = async (): Promise<string | null> => {
        if (options?.sessionId) return options.sessionId;
        if (activeIdRef.current) return activeIdRef.current;
        // First send in a draft: create a project-scoped session meta (`POST /projects/{id}/sessions`),
        // then attach the events stream with since=0 so run events are replayed even if they race.
        const projectId = activeProjectIdRef.current;
        if (!projectId) throw new ApiError(400, "请先创建或选择项目，再开始对话");
        const created = await createProjectSession(projectId, engagementMode, { commander });
        if (sendSeqRef.current !== seq || activeProjectIdRef.current !== projectId) {
          // Session switched, project changed or composer reset while creating — discard the
          // orphan so it cannot be adopted into another project's draft.
          if (created.id) void deleteSession(created.id, created.project_id || projectId).catch(() => {});
          return null;
        }
        if (!created.id) throw new ApiError(0, "后端未返回会话 ID");
        const createdProjectId = created.project_id || projectId;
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
        createdSessionProjectId = createdProjectId;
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
        let messageProjectId: string | null = null;
        try {
          if (!sessionId) sessionId = await ensureTargetSessionId();
          if (!sessionId || sendSeqRef.current !== seq) {
            if (sendSeqRef.current !== seq) {
              abandonCreatedSessionQuietly();
              notifyStaleSend({ text: true });
            }
            return false;
          }
          messageProjectId = projectForSession(sessionId);
          const result = await postMessage(sessionId, {
            projectId: messageProjectId,
            content: text,
            model: explicitModel,
            reasoning_effort: explicitEffort,
            mode,
            client_id: clientId,
            ...(clearOutputSchemaOnSend ? { clearOutputSchema: true } : {}),
          });
          if (sendSeqRef.current !== seq) {
            // The POST already reached the server: the message landed in the original session.
            // Keep that session (do not delete it) and tell the user where the message went.
            createdSessionId = null;
            createdSessionProjectId = null;
            notifyLandedInOtherSession(sessionId);
            return false;
          }
          // Message landed — the session now has content and must be kept.
          createdSessionId = null;
          createdSessionProjectId = null;
          if (clearOutputSchemaOnSend) {
            pendingClearOutputSchemaRef.current = false;
            setPendingClearOutputSchema(false);
            setDetailOutputSchema(null);
          }
          dispatch({ type: "accepted", clientId: acceptedClientId(result, clientId), accepted: result.accepted });
          markStarted(result.accepted);
          // The session meta now has transcript content and will appear in the project session list.
          void refreshSessions();
          return true;
        } catch (error) {
          if (sendSeqRef.current !== seq) {
            abandonCreatedSessionQuietly();
            // 403 for a superseded project/session scope (project switched mid-send): drop silently.
            if (
              messageProjectId &&
              isStaleScopeError(
                error,
                { projectId: messageProjectId, sessionId },
                { projectId: activeSessionProjectRef.current ?? activeProjectIdRef.current, sessionId },
              )
            ) {
              return false;
            }
            notifyStaleSendFailure(error, { text: true });
            return false;
          }
          revertPendingClearOutputSchema();
          const info = describeSendError(error);
          if (await discardCreatedSession(restoreSentInput)) {
            toast.error(info.title, { description: `${info.message}${clearFailureNote}` });
            return false;
          }
          if (draftCreation) {
            // Session creation failed before any session existed: restore the text, drop the
            // optimistic failed bubble and return to the empty state (mode selector stays usable).
            restoreSentInput();
            dispatch({ type: "reset", items: [] });
            toast.error("创建对话失败", { description: `${info.message}${clearFailureNote}` });
            return false;
          }
          dispatch({ type: "fail", message: info.message, clientId });
          const fallbackTitle = sessionId ? "发送失败" : "创建对话失败";
          toast.error(info.title === "发送失败" ? fallbackTitle : info.title, {
            description: `${info.message}${clearFailureNote}`,
          });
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
      let messageProjectId: string | null = null;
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
              const info = await uploadAttachment(
                sessionId,
                item.file,
                item.file.name,
                item.file.type || undefined,
                projectForSession(sessionId),
              );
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
          revertPendingClearOutputSchema();
          toast.error("附件上传失败", { description: `${detailMsg}${clearFailureNote}` });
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

        messageProjectId = projectForSession(sessionId);
        const result = await postMessage(sessionId, {
          projectId: messageProjectId,
          content: text,
          model: explicitModel,
          reasoning_effort: explicitEffort,
          mode,
          client_id: clientId,
          attachments: messageAttachments,
          ...(clearOutputSchemaOnSend ? { clearOutputSchema: true } : {}),
        });
        if (sendSeqRef.current !== seq) {
          // The POST already reached the server: the message + attachments landed in `sessionId`.
          createdSessionId = null;
          createdSessionProjectId = null;
          notifyLandedInOtherSession(sessionId);
          return false;
        }
        createdSessionId = null;
        createdSessionProjectId = null;
        if (clearOutputSchemaOnSend) {
          pendingClearOutputSchemaRef.current = false;
          setPendingClearOutputSchema(false);
          setDetailOutputSchema(null);
        }
        dispatch({ type: "accepted", clientId: acceptedClientId(result, clientId), accepted: result.accepted });
        markStarted(result.accepted);
        void refreshSessions();
        return true;
      } catch (error) {
        if (sendSeqRef.current !== seq) {
          abandonCreatedSessionQuietly();
          // 403 for a superseded project/session scope (project switched mid-send): drop silently.
          if (
            messageProjectId &&
            isStaleScopeError(
              error,
              { projectId: messageProjectId, sessionId: targetSessionId },
              { projectId: activeSessionProjectRef.current ?? activeProjectIdRef.current, sessionId: targetSessionId },
            )
          ) {
            return false;
          }
          notifyStaleSendFailure(error, { text: true, attachments: true });
          return false;
        }
        revertPendingClearOutputSchema();
        const info = describeSendError(error);
        const remainingPending = pendingRef.current.slice();
        if (
          await discardCreatedSession(() => {
            restorePendingAttachments([...items, ...remainingPending]);
            restoreSentInput();
          })
        ) {
          toast.error(info.title, { description: `${info.message}${clearFailureNote}` });
          return false;
        }
        if (optimisticAdded) dispatch({ type: "fail", message: info.message, clientId });
        toast.error(info.title === "发送失败" ? (targetSessionId ? "发送失败" : "创建对话失败") : info.title, {
          description: `${info.message}${clearFailureNote}`,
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

  return { send };
}
