"use client";

import * as React from "react";
import { toast } from "sonner";
import {
  buildSitemapDropMarkdown,
  parseSitemapDragPayload,
  SITEMAP_DRAG_MIME,
  SITEMAP_DROP_PROMPT,
} from "@/lib/sitemap";
import { sitemapRefFileName } from "@/lib/sitemap-layout";
import { registerSitemapChatHandoff, sitemapUiActions } from "@/lib/sitemap-store";
import { errorMessage } from "@/lib/utils";
import { dragHasFiles, extractDroppedFiles } from "./chat-page-helpers";

export interface UseChatHandoffParams {
  addPendingFiles: (files: File[]) => void;
  applyDraftPrompt: (draftPrompt: string) => boolean;
  handoffDraftRef: React.RefObject<string | null>;
  pendingComposerFocusRef: React.RefObject<boolean>;
  setFocusNonce: React.Dispatch<React.SetStateAction<number>>;
  setDragActive: React.Dispatch<React.SetStateAction<boolean>>;
  sitemapUi: { dockRequestNonce: number };
  /** Current chat scope forwarded to sitemap detail enrichment (ownership scope). */
  activeProjectId: string | null;
  activeId: string | null;
  setTrafficOpen: React.Dispatch<React.SetStateAction<boolean>>;
  setSideTab: React.Dispatch<React.SetStateAction<"traffic" | "sitemap" | "blackboard" | "files">>;
}

export function useChatHandoff({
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
}: UseChatHandoffParams) {
  const prevSitemapDockNonceRef = React.useRef<number | null>(null);

  // biome-ignore lint/correctness/useExhaustiveDependencies: hook params are stable refs/setters from ChatPage; dependency lists are preserved verbatim from the original component.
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
  // biome-ignore lint/correctness/useExhaustiveDependencies: hook params are stable refs/setters from ChatPage; dependency lists are preserved verbatim from the original component.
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
  // biome-ignore lint/correctness/useExhaustiveDependencies: hook params are stable refs/setters from ChatPage; dependency lists are preserved verbatim from the original component.
  const handleDragEnter = React.useCallback((e: React.DragEvent<HTMLDivElement>) => {
    if (!dragHasFiles(e)) return;
    e.preventDefault();
    setDragActive(true);
  }, []);

  // biome-ignore lint/correctness/useExhaustiveDependencies: hook params are stable refs/setters from ChatPage; dependency lists are preserved verbatim from the original component.
  const handleDragOver = React.useCallback((e: React.DragEvent<HTMLDivElement>) => {
    if (!dragHasFiles(e)) return;
    e.preventDefault();
    e.dataTransfer.dropEffect = "copy";
    setDragActive(true);
  }, []);

  // biome-ignore lint/correctness/useExhaustiveDependencies: hook params are stable refs/setters from ChatPage; dependency lists are preserved verbatim from the original component.
  const handleDragLeave = React.useCallback((e: React.DragEvent<HTMLDivElement>) => {
    if (!dragHasFiles(e)) return;
    const nextTarget = e.relatedTarget as Node | null;
    // Ignore dragleave moving between children inside the drop zone (prevents flicker).
    if (nextTarget && e.currentTarget.contains(nextTarget)) return;
    setDragActive(false);
  }, []);

  // biome-ignore lint/correctness/useExhaustiveDependencies: hook params are stable refs/setters from ChatPage; dependency lists are preserved verbatim from the original component.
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
      void buildSitemapDropMarkdown(nodeIds, nodes, undefined, {
        project_id: activeProjectId,
        session_id: activeId,
      })
        .then((mdText) => {
          const count = nodeIds.length > 0 ? nodeIds.length : nodes.length;
          const file = new File([mdText], sitemapRefFileName(count), { type: "text/markdown" });
          handleTrafficSendToAgent([file], SITEMAP_DROP_PROMPT);
        })
        .catch((err: unknown) => {
          toast.error("生成路径图引用失败", { description: errorMessage(err) });
        });
    },
    [handleTrafficSendToAgent, activeProjectId, activeId],
  );

  return {
    handleTrafficSendToAgent,
    handleDragEnter,
    handleDragOver,
    handleDragLeave,
    handleDrop,
    handleSitemapDragOverCapture,
    handleSitemapDropCapture,
  };
}
