"use client";

import * as React from "react";
import { toast } from "sonner";
import { forkSession, getSession } from "@/lib/api";
import { isStaleScopeError } from "@/lib/api-scope";
import { imagesToPendingAttachments, type PendingAttachment } from "@/lib/attachments";
import { resolveMessageIndex } from "@/lib/history";
import type { SessionSummary, TimelineItem, UserItem } from "@/lib/types";
import { errorMessage } from "@/lib/utils";

export interface UseChatBranchActionsParams {
  activeIdRef: React.RefObject<string | null>;
  activeSessionProjectRef: React.RefObject<string | null>;
  branchBusyRef: React.RefObject<boolean>;
  setBranchBusy: React.Dispatch<React.SetStateAction<boolean>>;
  openSession: (id: string, force?: boolean) => Promise<void>;
  refreshSessions: () => Promise<SessionSummary[] | null>;
  setDetailEngagementMode: React.Dispatch<React.SetStateAction<string | null>>;
  send: (
    raw: string,
    requestedInterrupt?: boolean,
    options?: { sessionId?: string | null; attachments?: PendingAttachment[] },
  ) => Promise<boolean>;
  editTarget: UserItem | null;
  editText: string;
  setEditTarget: React.Dispatch<React.SetStateAction<UserItem | null>>;
  setEditText: React.Dispatch<React.SetStateAction<string>>;
}

export function useChatBranchActions({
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
}: UseChatBranchActionsParams) {
  /** Fork a session at a message index (resolving exact raw `messages` index from fresh detail). */
  // biome-ignore lint/correctness/useExhaustiveDependencies: hook params are stable refs/setters from ChatPage; dependency lists are preserved verbatim from the original component.
  const runBranchAction = React.useCallback(
    async (mode: "fork" | "retry" | "edit", item: TimelineItem, overrideText?: string) => {
      const sessionId = activeIdRef.current;
      if (!sessionId || branchBusyRef.current) return;
      branchBusyRef.current = true;
      setBranchBusy(true);
      const requestedProjectId = activeSessionProjectRef.current;
      try {
        // 1. Fetch authoritative `messages` right now and map the bubble to its exact array index.
        const detail = await getSession(sessionId, requestedProjectId);
        if (activeIdRef.current !== sessionId) return;
        const messageIndex = resolveMessageIndex(item, detail.messages);
        const includeMessage = mode === "fork";

        // 2. Create the forked branch on the server.
        const forked = await forkSession(
          sessionId,
          {
            message_index: messageIndex,
            include_message: includeMessage,
          },
          requestedProjectId,
        );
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
        if (activeIdRef.current !== sessionId) return;
        // A 403 for a superseded project scope (user switched project mid-request): drop silently.
        if (
          isStaleScopeError(
            error,
            { projectId: requestedProjectId, sessionId },
            { projectId: activeSessionProjectRef.current, sessionId },
          )
        ) {
          return;
        }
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

  // biome-ignore lint/correctness/useExhaustiveDependencies: hook params are stable refs/setters from ChatPage; dependency lists are preserved verbatim from the original component.
  const handleOpenEditResend = React.useCallback((item: UserItem) => {
    setEditTarget(item);
    setEditText(item.text);
  }, []);

  // biome-ignore lint/correctness/useExhaustiveDependencies: hook params are stable refs/setters from ChatPage; dependency lists are preserved verbatim from the original component.
  const handleSubmitEditResend = React.useCallback(async () => {
    const target = editTarget;
    const text = editText.trim();
    const hasImages = (target?.images?.length ?? 0) > 0;
    if (!target || (!text && !hasImages) || branchBusyRef.current) return;
    setEditTarget(null);
    await runBranchAction("edit", target, text);
  }, [editTarget, editText, runBranchAction]);

  return { handleForkMessage, handleRetryMessage, handleOpenEditResend, handleSubmitEditResend };
}
