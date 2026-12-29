"use client";

import { Loader2, Sparkles } from "lucide-react";
import * as React from "react";
import { toast } from "sonner";
import { useAppNavigate } from "@/components/app-link";
import { useAppStore } from "@/components/app-store";
import { Button } from "@/components/ui/button";
import {
  extractTrafficResponsePayload,
  fetchTrafficDetail,
  type TrafficDetail,
  trafficEntryScope,
} from "@/lib/traffic";
import { buildTrafficDraftPrompt, buildTrafficPacketReport, decideTrafficPacket } from "@/lib/traffic-packet";
import { cn, errorMessage } from "@/lib/utils";

const MAX_TRAFFIC_ATTACHMENT_BYTES = 20 * 1024 * 1024;

export interface SendTrafficToAgentButtonProps {
  detail: TrafficDetail | null;
  /**
   * When provided (inline chat traffic panel), adds the report (+ safe full image) files to the
   * current composer and prefills the draft prompt. Never auto-sends.
   */
  onLocalSend?: (files: File[], draftPrompt: string) => void;
  className?: string;
}

export function SendTrafficToAgentButton({ detail, onLocalSend, className }: SendTrafficToAgentButtonProps) {
  const { addPendingChatFiles, setPendingChatDraft } = useAppStore();
  const navigate = useAppNavigate();
  const [sending, setSending] = React.useState(false);

  const handleClick = async () => {
    if (!detail || sending) return;
    setSending(true);
    try {
      // Re-fetch detail on click so we get the complete latest stored response body.
      let full: TrafficDetail = detail;
      try {
        full = await fetchTrafficDetail(detail.id, undefined, trafficEntryScope(detail));
      } catch {
        // Keep the already-loaded detail if a background refresh fails.
      }

      const payload = extractTrafficResponsePayload(full);
      const decision = decideTrafficPacket(full, payload);
      const reportMarkdown = buildTrafficPacketReport(full, payload, decision.imageMode);
      const reportFile = new File([reportMarkdown], decision.reportFilename, { type: "text/markdown" });

      const files: File[] = [reportFile];
      if (decision.imageMode === "inline-image" && decision.inlineImageMime && decision.imageFilename) {
        // Force a sniffed standard MIME + matching extension so downstream attachment metadata
        // can only be image/png | image/jpeg | image/gif | image/webp for verified bytes.
        const imageFile = new File([payload.bytes], decision.imageFilename, {
          type: decision.inlineImageMime,
        });
        files.push(imageFile);
      }

      for (const file of files) {
        if (file.size > MAX_TRAFFIC_ATTACHMENT_BYTES) {
          toast.error("内容过大，无法作为附件发送", { description: `${file.name} 超过 20MB 限制` });
          return;
        }
      }

      const draftPrompt = buildTrafficDraftPrompt(full, payload, decision);
      if (onLocalSend) {
        onLocalSend(files, draftPrompt);
      } else {
        addPendingChatFiles(files);
        setPendingChatDraft(draftPrompt);
        // Carry both the session and its project so ChatPage switches project in the same
        // navigation (otherwise the async project switch can wipe the handed-off attachments).
        const params = new URLSearchParams();
        if (full.session_id) params.set("session", full.session_id);
        if (full.project_id) params.set("project", full.project_id);
        const query = params.toString();
        navigate(query ? `/chat/?${query}` : "/chat/");
      }
    } catch (err) {
      toast.error("无法准备数据包分析内容", { description: errorMessage(err) });
    } finally {
      setSending(false);
    }
  };

  return (
    <Button
      type="button"
      variant="outline"
      size="xs"
      disabled={!detail || sending}
      onClick={() => void handleClick()}
      title="生成数据包上下文报告（截断/非标准图片不内嵌）放入输入框，确认后再发送"
      aria-label="发给 Agent 分析"
      data-testid="traffic-send-to-agent"
      className={cn("h-control-xs shrink-0 gap-1 px-2 text-[11px]", className)}
    >
      {sending ? <Loader2 className="size-icon animate-spin" /> : <Sparkles className="size-icon text-sky-500" />}
      发给 Agent 分析
    </Button>
  );
}
