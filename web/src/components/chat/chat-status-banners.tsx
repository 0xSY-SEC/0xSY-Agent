"use client";

import { AlertTriangle, ArrowDown, CircleAlert, Loader2, RefreshCw, X } from "lucide-react";
import { Button } from "@/components/ui/button";
import { cn } from "@/lib/utils";

export function ChatReconnectingBanner({ show }: { show: boolean }) {
  return (
    <>
      {show ? (
        <div
          className="flex shrink-0 items-center justify-center gap-2 border-b bg-amber-500/10 px-4 py-1 text-[11px] text-amber-700 dark:text-amber-300"
          role="status"
          data-testid="events-reconnecting"
        >
          <Loader2 className="size-icon animate-spin" aria-hidden="true" />
          <span>实时连接已断开，正在重连…</span>
        </div>
      ) : null}
    </>
  );
}

export function TranscriptCorruptWarning({ warning, onDismiss }: { warning: string; onDismiss: () => void }) {
  return (
    <div className="mx-auto w-full max-w-3xl px-4 pt-4 md:px-6">
      <div
        role="alert"
        data-testid="transcript-corrupt-warning"
        className="flex items-start gap-3 rounded-lg border border-amber-500/40 bg-amber-500/10 px-4 py-3 text-xs leading-relaxed text-amber-800 dark:text-amber-200"
      >
        <AlertTriangle className="size-icon shrink-0 icon-first-line" aria-hidden="true" />
        <div className="min-w-0 flex-1 space-y-1">
          <p className="font-medium break-words">{warning}</p>
          <p className="text-amber-700/90 dark:text-amber-300/85">
            部分历史可能未加载，建议 fork 当前会话或新建会话后再继续，避免将残缺上下文带入后续对话。
          </p>
        </div>
        <button
          type="button"
          aria-label="关闭损坏提示"
          title="关闭提示"
          onClick={onDismiss}
          className="flex size-control-xs shrink-0 items-center justify-center rounded-sm text-amber-700/70 transition-colors hover:bg-amber-500/15 hover:text-amber-900 dark:text-amber-300/70 dark:hover:text-amber-100"
        >
          <X className="size-icon" aria-hidden="true" />
        </button>
      </div>
    </div>
  );
}

export function ChatLoadError({ error, onRetry }: { error: string; onRetry: () => void }) {
  return (
    <div className="flex h-full flex-col items-center justify-center gap-4 px-6 text-center">
      <div className="flex size-icon-xl items-center justify-center rounded-md border border-destructive/30 bg-destructive/10 text-destructive">
        <CircleAlert className="size-icon-md" />
      </div>
      <div className="space-y-1">
        <p className="text-sm font-medium">加载对话失败</p>
        <p className="max-w-sm text-xs leading-relaxed text-muted-foreground">{error}</p>
      </div>
      <Button variant="outline" size="sm" onClick={onRetry}>
        <RefreshCw />
        重试
      </Button>
    </div>
  );
}

export function ScrollToBottomButton({
  showScrollDown,
  running,
  onClick,
}: {
  showScrollDown: boolean;
  running: boolean;
  onClick: () => void;
}) {
  return (
    <div className="pointer-events-none absolute inset-x-0 bottom-3 z-10 flex justify-center">
      <button
        type="button"
        onClick={onClick}
        aria-label="回到底部"
        title="回到底部"
        aria-hidden={!showScrollDown}
        tabIndex={showScrollDown ? 0 : -1}
        data-testid="scroll-to-bottom-btn"
        className={cn(
          "flex size-control items-center justify-center rounded-full border border-border/70 bg-popover/95 text-foreground/80 shadow-lg transition-all duration-200 ease-out hover:scale-105 hover:text-foreground",
          showScrollDown
            ? "pointer-events-auto translate-y-0 scale-100 opacity-100"
            : "pointer-events-none translate-y-2 scale-95 opacity-0",
        )}
      >
        {running ? (
          <Loader2 className="size-icon animate-spin" aria-hidden="true" />
        ) : (
          <ArrowDown className="size-icon" aria-hidden="true" />
        )}
      </button>
    </div>
  );
}
