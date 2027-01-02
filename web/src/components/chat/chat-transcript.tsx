"use client";

import { AlertTriangle, CircleAlert, CircleStop, Gauge, GitBranch, Info, Pencil, RotateCcw, ShieldAlert } from "lucide-react";
import * as React from "react";
import { Dialog, DialogContent, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { useElapsedSeconds } from "@/hooks/use-ticker";
import { formatDuration, formatElapsed, formatTokens } from "@/lib/format";
import type { Phase } from "@/lib/stream";
import type { SubagentStatus } from "@/lib/subagent";
import type {
  AssistantTextItem,
  ErrorItem,
  NoticeItem,
  ReviewerReportItem,
  RunStatsItem,
  ThinkingItem,
  TimelineItem,
  ToolItem,
  UserItem,
} from "@/lib/types";
import { cn } from "@/lib/utils";
import { Markdown } from "./markdown";
import { LoadingOrb, ShimmerLabel } from "./motion";
import { ThinkingPanel } from "./thinking-panel";
import { CopyIconButton, ToolChain } from "./tool-call-card";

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
      return { label: item.queuedDelivery ? "已送达" : "已发送", className: "text-muted-foreground" };
    case "failed":
      return { label: "发送失败", className: "text-soft-red" };
    default:
      return null;
  }
}

/** Prominent interruption report from the automated SRC reviewer（审查者）. */
function ReviewerReportBlock({ item }: { item: ReviewerReportItem }) {
  return (
    <div
      className="rounded-lg border border-destructive/40 bg-destructive/[0.06] px-4 py-3"
      data-testid="reviewer-report"
      data-reviewer={item.reviewer}
      data-rule={item.rule}
      role="alert"
    >
      <div className="flex items-start gap-3">
        <span className="flex size-icon-lg shrink-0 items-center justify-center rounded-full border border-destructive/40 bg-destructive/10 text-destructive">
          <ShieldAlert className="size-icon" aria-hidden="true" />
        </span>
        <div className="min-w-0 flex-1 space-y-1.5">
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-sm font-semibold text-destructive">{item.reviewer}报告</span>
            <span className="rounded-full border border-destructive/35 bg-destructive/10 px-2 py-0.5 text-2xs font-medium text-destructive">
              {item.action === "interrupted" ? "已中断会话" : item.action}
            </span>
            {item.toolName ? (
              <span className="font-mono text-2xs text-muted-foreground">{item.toolName}</span>
            ) : null}
          </div>
          {item.detail ? (
            <p className="text-xs leading-relaxed break-words text-foreground/85">{item.detail}</p>
          ) : null}
          <p className="text-2xs text-muted-foreground">
            触发 {item.rule || item.category || "SRC 红线"} · {item.reviewer}已自动中断本轮运行并上报
          </p>
        </div>
      </div>
    </div>
  );
}

/** Compact performance footer appended after a completed AI run. */
function RunStatsBlock({ item }: { item: RunStatsItem }) {
  const tps = Number.isFinite(item.tokensPerSec) ? item.tokensPerSec : 0;
  const tpsLabel = tps >= 100 ? tps.toFixed(0) : tps >= 10 ? tps.toFixed(1) : tps.toFixed(2);
  return (
    <div
      className="flex flex-wrap items-center gap-x-2 gap-y-1 px-1 py-0.5 text-2xs text-muted-foreground/75 tabular-nums"
      data-testid="run-stats"
      title={`输出 ${formatTokens(item.outputTokens)} tokens · 输入 ${formatTokens(item.inputTokens)} tokens`}
    >
      <Gauge className="size-icon shrink-0 text-muted-foreground/55" aria-hidden="true" />
      <span className="font-medium text-foreground/70">{tpsLabel} tok/s</span>
      <span aria-hidden="true" className="text-muted-foreground/30">
        ·
      </span>
      <span>{item.turns} 轮</span>
      <span aria-hidden="true" className="text-muted-foreground/30">
        ·
      </span>
      <span>{formatDuration(item.durationMs)}</span>
      <span className="ml-auto text-muted-foreground/50">
        {formatTokens(item.outputTokens)} / {formatTokens(item.inputTokens)} tokens
      </span>
    </div>
  );
}

function ThinkingRow({ startedAt }: { startedAt?: number | null }) {
  const elapsedSeconds = useElapsedSeconds(startedAt, true);
  return (
    <div className="oxsy-live-enter flex items-center gap-3 px-1 py-1" role="status" aria-live="polite">
      <LoadingOrb size={20} />
      <ShimmerLabel active className="text-xs font-medium">
        正在思考
      </ShimmerLabel>
      <span className="font-mono text-2xs tabular-nums text-muted-foreground/60" data-testid="thinking-elapsed">
        {formatElapsed(elapsedSeconds)}
      </span>
    </div>
  );
}

type TranscriptBlock =
  | { kind: "single"; item: Exclude<TimelineItem, ToolItem>; index: number }
  | { kind: "chain"; tools: ToolItem[]; index: number };

/** Tools from the same model turn / source assistant message form one activity segment. */
function toolGroupKey(tool: ToolItem): string {
  if (typeof tool.turn === "number" && tool.turn > 0) return `turn:${tool.turn}`;
  if (typeof tool.sourceMessageIndex === "number") return `msg:${tool.sourceMessageIndex}`;
  return "ungrouped";
}

/** Group consecutive tool items from the same turn into activity segments (Alma groupPartsForRendering). */
function buildBlocks(items: TimelineItem[]): TranscriptBlock[] {
  const blocks: TranscriptBlock[] = [];
  let i = 0;
  while (i < items.length) {
    const item = items[i];
    if (item.kind === "tool") {
      const start = i;
      const key = toolGroupKey(item);
      const tools: ToolItem[] = [];
      while (i < items.length && items[i].kind === "tool" && toolGroupKey(items[i] as ToolItem) === key) {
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
  "inline-flex size-control-xs items-center justify-center rounded-sm text-muted-foreground transition-colors hover:bg-accent hover:text-foreground focus-visible:bg-accent focus-visible:text-foreground focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-1 focus-visible:ring-offset-background focus-visible:outline-none disabled:pointer-events-none disabled:opacity-40";

const hoverActionsClass =
  "opacity-0 transition-opacity duration-150 ease-out motion-reduce:transition-none focus-within:opacity-100 group-hover/msg:opacity-100 [@media(hover:none)]:opacity-100";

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
  // Pure initial-value latch (StrictMode-safe): only locally sent optimistic/live items float in
  // on mount; history items and reconcile replacements (status undefined) never replay.
  const [animateEntry] = React.useState(() => item.sourceMessageIndex === undefined && item.status !== undefined);

  return (
    <div
      className={cn("group/msg flex flex-col items-end gap-1", animateEntry && "oxsy-user-enter")}
      data-testid="user-message-group"
      data-item-id={item.id}
    >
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
                className="max-h-40 w-auto max-w-55 rounded-md border object-cover shadow-xs transition-opacity hover:opacity-90"
              />
            </button>
          ))}
        </div>
      ) : null}
      {hasText ? (
        <div
          className={cn(
            "oxsy-user-bubble max-w-[88%] rounded-tl-xl rounded-tr-xs rounded-br-xl rounded-bl-xl bg-chat-user-bg px-4 py-3 text-sm leading-[1.6] break-words whitespace-pre-wrap text-chat-user-fg sm:max-w-[80%]",
            animateEntry && "oxsy-user-sheen",
          )}
          data-testid="user-message"
          data-client-id={item.clientId}
          data-status={item.status}
        >
          {item.text}
        </div>
      ) : null}
      {badge ? (
        <span
          className={cn("pr-1 text-2xs leading-none tabular-nums", badge.className)}
          data-testid="user-message-status"
          data-status={item.status}
          role="status"
        >
          {badge.label}
        </span>
      ) : null}
      {showActions ? (
        <div className={cn("flex items-center gap-1 pr-1", hoverActionsClass)}>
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
              <Pencil className="size-icon" aria-hidden="true" />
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
              <RotateCcw className="size-icon" aria-hidden="true" />
            </button>
          ) : null}
        </div>
      ) : null}
    </div>
  );
});

const ThinkingBlock = React.memo(function ThinkingBlock({ item }: { item: ThinkingItem }) {
  return (
    <div className="min-w-0">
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
    <div className="group/msg flex min-w-0 flex-col gap-1" data-testid="assistant-text" data-item-id={item.id}>
      <div className="min-w-0">
        <Markdown text={item.text} streaming={isStreaming} />
      </div>
      {!isStreaming ? (
        <div className={cn("-ml-1 flex items-center gap-1 [&_button]:text-muted-foreground", hoverActionsClass)}>
          <CopyIconButton text={item.text} label="复制回答" />
          {onFork ? (
            <button
              type="button"
              onClick={() => onFork(item)}
              disabled={branchDisabled}
              aria-label="从这里分支"
              title="Fork 分支会话"
              data-testid="fork-message-button"
              className={actionButtonClass}
            >
              <GitBranch className="size-icon" aria-hidden="true" />
            </button>
          ) : null}
        </div>
      ) : null}
    </div>
  );
});

const NoticeBlock = React.memo(function NoticeBlock({ item }: { item: NoticeItem }) {
  const Icon =
    item.severity === "warning"
      ? AlertTriangle
      : item.severity === "error"
        ? CircleAlert
        : item.severity === "info"
          ? Info
          : CircleStop;
  const tone =
    item.severity === "warning"
      ? "border-amber-500/30 bg-amber-500/10 text-amber-700 dark:text-amber-300"
      : item.severity === "error"
        ? "border-soft-red/30 bg-soft-red/10 text-soft-red"
        : "border-border/60 bg-muted/40 text-muted-foreground";
  return (
    <div className="flex justify-center">
      <span
        title={item.tooltip}
        data-severity={item.severity ?? "neutral"}
        data-testid={item.severity ? "chat-anomaly-notice" : undefined}
        className={cn("inline-flex max-w-full items-center gap-2 rounded-full border px-3 py-1 text-xs", tone)}
      >
        <Icon className="size-icon shrink-0" aria-hidden="true" />
        <span className="min-w-0 break-words">{item.text}</span>
      </span>
    </div>
  );
});

const ErrorBlock = React.memo(function ErrorBlock({ item }: { item: ErrorItem }) {
  return (
    <div className="flex items-start gap-3">
      <CircleAlert className="size-icon shrink-0 icon-first-line text-soft-red" aria-hidden="true" />
      <div className="min-w-0 flex-1 text-sm leading-relaxed break-words whitespace-pre-wrap text-soft-red">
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
    live,
    onOpenSubagent,
    subagentStatusByToolId,
  }: {
    tools: ToolItem[];
    live: boolean;
    onOpenSubagent?: (id: string) => void;
    subagentStatusByToolId?: Readonly<Record<string, SubagentStatus>>;
  }) {
    return (
      <div className="min-w-0">
        <ToolChain
          tools={tools}
          live={live}
          onOpenSubagent={onOpenSubagent}
          subagentStatusByToolId={subagentStatusByToolId}
        />
      </div>
    );
  },
  (prev, next) =>
    prev.live === next.live &&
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
        className="chat-measure flex flex-col gap-4 px-4 py-6 md:px-6 md:py-8"
        data-testid="chat-transcript"
        data-virtualized={virtualizeBlocks ? "true" : undefined}
      >
        {blocks.map((block, blockPos) => {
          const isLastBlock = blockPos === blocks.length - 1;
          if (block.kind === "chain") {
            return (
              <div
                key={`chain-${block.index}-${block.tools[0]?.id ?? "tools"}`}
                style={blockStyle}
                data-transcript-block
              >
                <ChainBlock
                  tools={block.tools}
                  live={running && isLastBlock}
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
              const isStreaming = running && phase === "streaming" && isLastBlock;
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

            case "reviewer_report":
              content = <ReviewerReportBlock item={item} />;
              break;

            case "run_stats":
              content = <RunStatsBlock item={item} />;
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
              className="max-h-[75vh] w-full border bg-muted/20 object-contain"
            />
          ) : null}
        </DialogContent>
      </Dialog>
    </>
  );
});
