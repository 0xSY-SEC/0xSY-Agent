"use client";

import { CircleAlert, CircleStop, GitBranch, Pencil, RotateCcw } from "lucide-react";
import * as React from "react";
import { BrandMark } from "@/components/brand-mark";
import { Dialog, DialogContent, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { useElapsedSeconds } from "@/hooks/use-ticker";
import { formatElapsed } from "@/lib/format";
import type { Phase } from "@/lib/stream";
import type { SubagentStatus } from "@/lib/subagent";
import type {
  AssistantTextItem,
  ErrorItem,
  NoticeItem,
  ThinkingItem,
  TimelineItem,
  ToolItem,
  UserItem,
} from "@/lib/types";
import { cn } from "@/lib/utils";
import { Markdown } from "./markdown";
import { ThinkingPanel } from "./thinking-panel";
import { ToolChain } from "./tool-call-card";

/** Small muted delivery badge for optimistic user bubbles (absent for history items). */
function userStatusBadge(item: UserItem): { label: string; className: string } | null {
  switch (item.status) {
    case "sending":
      return { label: "发送中…", className: "text-muted-foreground/80" };
    case "queued":
      return {
        label: item.queuedInterrupt ? "排队中（打断）" : "排队中",
        className: "text-amber-600 dark:text-amber-400",
      };
    case "delivered":
      return { label: item.queuedDelivery ? "已送达" : "已发送", className: "text-muted-foreground/70" };
    case "failed":
      return { label: "发送失败", className: "text-destructive/80" };
    default:
      return null;
  }
}

function AssistantAvatar({ className }: { className?: string }) {
  return (
    <div
      className={cn(
        "flex size-7 shrink-0 items-center justify-center rounded-lg border bg-card text-foreground shadow-xs",
        className,
      )}
    >
      <BrandMark className="size-3.5" />
    </div>
  );
}

function ThinkingRow({ startedAt }: { startedAt?: number | null }) {
  const elapsedSeconds = useElapsedSeconds(startedAt, true);
  return (
    <div className="flex items-center gap-3" role="status" aria-live="polite">
      <AssistantAvatar />
      <div className="flex items-center gap-2 text-xs text-muted-foreground">
        <span className="inline-flex items-center gap-1">
          <span className="oxsy-dot" />
          <span className="oxsy-dot" />
          <span className="oxsy-dot" />
        </span>
        <span>思考中…</span>
        <span className="font-mono text-[11px] tabular-nums text-muted-foreground/70" data-testid="thinking-elapsed">
          {formatElapsed(elapsedSeconds)}
        </span>
      </div>
    </div>
  );
}

type TranscriptBlock =
  | { kind: "single"; item: Exclude<TimelineItem, ToolItem>; index: number }
  | { kind: "chain"; tools: ToolItem[]; index: number };

/** Group consecutive tool items so they render as one numbered call chain. */
function buildBlocks(items: TimelineItem[]): TranscriptBlock[] {
  const blocks: TranscriptBlock[] = [];
  let i = 0;
  while (i < items.length) {
    const item = items[i];
    if (item.kind === "tool") {
      const start = i;
      const tools: ToolItem[] = [];
      while (i < items.length && items[i].kind === "tool") {
        tools.push(items[i] as ToolItem);
        i += 1;
      }
      blocks.push({ kind: "chain", tools, index: start });
      continue;
    }
    blocks.push({ kind: "single", item, index: i });
    i += 1;
  }
  return blocks;
}

const actionButtonClass =
  "inline-flex size-6 items-center justify-center rounded-md text-muted-foreground/70 transition-colors hover:bg-accent hover:text-foreground focus-visible:bg-accent focus-visible:text-foreground focus-visible:outline-none disabled:pointer-events-none disabled:opacity-40";

const UserMessageBlock = React.memo(function UserMessageBlock({
  item,
  onImageClick,
  onEditResend,
  onRetry,
  branchDisabled,
}: {
  item: UserItem;
  onImageClick: (src: string) => void;
  onEditResend?: (item: UserItem) => void;
  onRetry?: (item: UserItem) => void;
  branchDisabled: boolean;
}) {
  const badge = userStatusBadge(item);
  const images = item.images ?? [];
  const hasText = item.text.trim().length > 0;
  const showActions = (onEditResend || onRetry) && item.status !== "sending";
  return (
    <div className="group/msg flex flex-col items-end gap-1" data-testid="user-message-group" data-item-id={item.id}>
      {images.length > 0 ? (
        <div className="flex max-w-[88%] flex-wrap justify-end gap-2 sm:max-w-[80%]" data-testid="user-message-images">
          {images.map((src) => (
            <button
              key={src}
              type="button"
              onClick={() => onImageClick(src)}
              title="点击查看大图"
              aria-label="查看图片大图"
              className="rounded-md outline-none focus-visible:ring-2 focus-visible:ring-ring"
            >
              {/* biome-ignore lint/performance/noImgElement: user-provided inline data URI */}
              <img
                src={src}
                alt="用户图片"
                className="max-h-40 w-auto max-w-[220px] rounded-md border object-cover shadow-xs transition-opacity hover:opacity-90"
              />
            </button>
          ))}
        </div>
      ) : null}
      {hasText ? (
        <div
          className="max-w-[88%] rounded-2xl rounded-br-md bg-primary px-4 py-2.5 text-sm leading-relaxed break-words whitespace-pre-wrap text-primary-foreground shadow-xs sm:max-w-[80%]"
          data-testid="user-message"
          data-client-id={item.clientId}
          data-status={item.status}
        >
          {item.text}
        </div>
      ) : null}
      {badge ? (
        <span
          className={cn("pr-1 text-[10px] leading-none tabular-nums", badge.className)}
          data-testid="user-message-status"
          data-status={item.status}
          role="status"
        >
          {badge.label}
        </span>
      ) : null}
      {showActions ? (
        <div className="flex items-center gap-0.5 pr-1 opacity-55 transition-opacity focus-within:opacity-100 hover:opacity-100 group-hover/msg:opacity-100">
          {onEditResend ? (
            <button
              type="button"
              onClick={() => onEditResend(item)}
              disabled={branchDisabled}
              aria-label="编辑并重发"
              title="编辑并重发"
              data-testid="edit-resend-button"
              className={actionButtonClass}
            >
              <Pencil className="size-3.5" aria-hidden="true" />
            </button>
          ) : null}
          {onRetry ? (
            <button
              type="button"
              onClick={() => onRetry(item)}
              disabled={branchDisabled}
              aria-label="重试"
              title="重试（在新分支会话中重新生成）"
              data-testid="retry-message-button"
              className={actionButtonClass}
            >
              <RotateCcw className="size-3.5" aria-hidden="true" />
            </button>
          ) : null}
        </div>
      ) : null}
    </div>
  );
});

const ThinkingBlock = React.memo(function ThinkingBlock({ item }: { item: ThinkingItem }) {
  return (
    <div className="min-w-0 sm:pl-10">
      <ThinkingPanel text={item.text} streaming={Boolean(item.streaming)} />
    </div>
  );
});

const AssistantTextBlock = React.memo(function AssistantTextBlock({
  item,
  isStreaming,
  onFork,
  branchDisabled,
}: {
  item: AssistantTextItem;
  isStreaming: boolean;
  onFork?: (item: TimelineItem) => void;
  branchDisabled: boolean;
}) {
  return (
    <div className="group/msg flex flex-col gap-1" data-item-id={item.id}>
      <div className="flex gap-3" data-testid="assistant-text">
        <AssistantAvatar className="mt-0.5" />
        <div className="min-w-0 flex-1 pt-0.5">
          <Markdown text={item.text} streaming={isStreaming} />
        </div>
      </div>
      {onFork && !isStreaming ? (
        <div className="flex items-center pl-10 opacity-55 transition-opacity focus-within:opacity-100 hover:opacity-100 group-hover/msg:opacity-100">
          <button
            type="button"
            onClick={() => onFork(item)}
            disabled={branchDisabled}
            aria-label="从这里分支"
            title="Fork 分支会话"
            data-testid="fork-message-button"
            className={actionButtonClass}
          >
            <GitBranch className="size-3.5" aria-hidden="true" />
          </button>
        </div>
      ) : null}
    </div>
  );
});

const NoticeBlock = React.memo(function NoticeBlock({ item }: { item: NoticeItem }) {
  return (
    <div className="flex justify-center">
      <span className="inline-flex items-center gap-1.5 rounded-full border bg-muted/50 px-3 py-1 text-xs text-muted-foreground">
        <CircleStop className="size-3.5" />
        {item.text}
      </span>
    </div>
  );
});

const ErrorBlock = React.memo(function ErrorBlock({ item }: { item: ErrorItem }) {
  return (
    <div className="flex gap-3">
      <div className="mt-0.5 flex size-7 shrink-0 items-center justify-center rounded-lg border border-destructive/30 bg-destructive/10 text-destructive">
        <CircleAlert className="size-3.5" />
      </div>
      <div className="min-w-0 flex-1 rounded-xl rounded-tl-md border border-destructive/30 bg-destructive/5 px-4 py-3 text-sm leading-relaxed break-words whitespace-pre-wrap text-destructive">
        {item.text}
      </div>
    </div>
  );
});

function sameToolList(a: ToolItem[], b: ToolItem[]): boolean {
  if (a === b) return true;
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i += 1) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

const ChainBlock = React.memo(
  function ChainBlock({
    tools,
    onOpenSubagent,
    subagentStatusByToolId,
  }: {
    tools: ToolItem[];
    onOpenSubagent?: (id: string) => void;
    subagentStatusByToolId?: Readonly<Record<string, SubagentStatus>>;
  }) {
    return (
      <div className="min-w-0 sm:pl-10">
        <ToolChain tools={tools} onOpenSubagent={onOpenSubagent} subagentStatusByToolId={subagentStatusByToolId} />
      </div>
    );
  },
  (prev, next) =>
    prev.onOpenSubagent === next.onOpenSubagent &&
    prev.subagentStatusByToolId === next.subagentStatusByToolId &&
    sameToolList(prev.tools, next.tools),
);

export const ChatTranscript = React.memo(function ChatTranscript({
  items,
  phase,
  running,
  runStartedAt,
  onOpenSubagent,
  onFork,
  onRetry,
  onEditResend,
  branchDisabled = false,
  subagentStatusByToolId,
}: {
  items: TimelineItem[];
  phase: Phase;
  running: boolean;
  /** Epoch ms when the active run started (drives the live thinking elapsed timer). */
  runStartedAt?: number | null;
  onOpenSubagent?: (id: string) => void;
  onFork?: (item: TimelineItem) => void;
  onRetry?: (item: UserItem) => void;
  onEditResend?: (item: UserItem) => void;
  branchDisabled?: boolean;
  /** Live status of background subagent tasks keyed by launching `agent` tool call id. */
  subagentStatusByToolId?: Readonly<Record<string, SubagentStatus>>;
}) {
  const blocks = React.useMemo(() => buildBlocks(items), [items]);
  // Long transcripts: let the browser skip layout/paint for off-screen blocks (CSS containment
  // virtualization) instead of a heavyweight windowing library; the DOM stays stable for
  // scroll position, find-in-page and tests.
  const virtualizeBlocks = blocks.length > 80;
  const blockStyle: React.CSSProperties | undefined = virtualizeBlocks
    ? { contentVisibility: "auto", containIntrinsicSize: "auto 96px" }
    : undefined;
  const [lightboxSrc, setLightboxSrc] = React.useState<string | null>(null);
  const handleImageClick = React.useCallback((src: string) => {
    setLightboxSrc(src);
  }, []);
  const lastItem = items[items.length - 1];
  const lastToolRunning = lastItem?.kind === "tool" && lastItem.status === "running";
  const lastThinkingStreaming = lastItem?.kind === "thinking" && Boolean(lastItem.streaming);
  const showThinking = running && phase === "thinking" && !lastToolRunning && !lastThinkingStreaming;

  return (
    <>
      <div
        className="mx-auto flex w-full max-w-3xl flex-col gap-5 px-4 py-6 md:px-6 md:py-8"
        data-testid="chat-transcript"
        data-virtualized={virtualizeBlocks ? "true" : undefined}
      >
        {blocks.map((block) => {
          if (block.kind === "chain") {
            return (
              <div
                key={`chain-${block.index}-${block.tools[0]?.id ?? "tools"}`}
                style={blockStyle}
                data-transcript-block
              >
                <ChainBlock
                  tools={block.tools}
                  onOpenSubagent={onOpenSubagent}
                  subagentStatusByToolId={subagentStatusByToolId}
                />
              </div>
            );
          }

          const item = block.item;
          let content: React.ReactNode;
          switch (item.kind) {
            case "user":
              content = (
                <UserMessageBlock
                  item={item}
                  onImageClick={handleImageClick}
                  onEditResend={onEditResend}
                  onRetry={onRetry}
                  branchDisabled={branchDisabled}
                />
              );
              break;

            case "thinking":
              content = <ThinkingBlock item={item} />;
              break;

            case "assistant_text": {
              const isStreaming = running && phase === "streaming" && block.index === items.length - 1;
              content = (
                <AssistantTextBlock
                  item={item}
                  isStreaming={isStreaming}
                  onFork={onFork}
                  branchDisabled={branchDisabled}
                />
              );
              break;
            }

            case "notice":
              content = <NoticeBlock item={item} />;
              break;

            case "error":
              content = <ErrorBlock item={item} />;
              break;

            default:
              content = null;
          }
          return (
            <div key={item.id} style={blockStyle} data-transcript-block>
              {content}
            </div>
          );
        })}
        {showThinking ? <ThinkingRow startedAt={runStartedAt} /> : null}
      </div>

      <Dialog
        open={lightboxSrc !== null}
        onOpenChange={(open) => {
          if (!open) setLightboxSrc(null);
        }}
      >
        <DialogContent className="sm:max-w-3xl" data-testid="image-lightbox">
          <DialogHeader>
            <DialogTitle className="text-sm">图片预览</DialogTitle>
          </DialogHeader>
          {lightboxSrc ? (
            /* biome-ignore lint/performance/noImgElement: user-provided data URI lightbox */
            <img
              src={lightboxSrc}
              alt="用户图片大图"
              data-testid="image-lightbox-img"
              className="max-h-[75vh] w-full rounded-md border bg-muted/20 object-contain"
            />
          ) : null}
        </DialogContent>
      </Dialog>
    </>
  );
});
