"use client";

import { AlertTriangle, Loader2, RefreshCw } from "lucide-react";
import { Button } from "@/components/ui/button";
import { formatElapsed } from "@/lib/format";
import type { RetryNotice } from "@/lib/stream";

export interface ChatComposerNoticesProps {
  retryNotice: RetryNotice | null;
  pendingQueued: boolean;
  activeId: string | null;
  loadingSession: boolean;
  showLongThinkingNotice: boolean;
  thinkingElapsedSeconds: number;
}

export function ChatComposerNotices({
  retryNotice,
  pendingQueued,
  activeId,
  loadingSession,
  showLongThinkingNotice,
  thinkingElapsedSeconds,
}: ChatComposerNoticesProps) {
  return (
    <>
      {retryNotice ? (
        <div
          className="flex items-center gap-2 rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-700 dark:text-amber-300"
          role="status"
          data-testid="llm-retry-notice"
          data-phase={retryNotice.phase}
          data-notice-kind={retryNotice.fallback ? "fallback" : "retry"}
        >
          <RefreshCw className="size-icon shrink-0 animate-spin" aria-hidden="true" />
          <span className="min-w-0 flex-1 truncate" title={retryNotice.reason || undefined}>
            {retryNotice.fallback
              ? `正在切换到备用模型${retryNotice.model ? ` ${retryNotice.model}` : ""}…`
              : `模型繁忙，正在重试 ${retryNotice.attempt}${retryNotice.maxAttempts > 0 ? `/${retryNotice.maxAttempts}` : ""}…`}
            {retryNotice.reason ? (
              <span className="ml-2 text-amber-600/85 dark:text-amber-300/80">
                （{Array.from(retryNotice.reason).slice(0, 48).join("")}
                {Array.from(retryNotice.reason).length > 48 ? "…" : ""}）
              </span>
            ) : null}
          </span>
        </div>
      ) : null}
      {pendingQueued && activeId && !loadingSession ? (
        <div
          className="flex items-center gap-2 rounded-lg border bg-muted/40 px-3 py-2 text-xs text-muted-foreground"
          role="status"
          data-testid="pending-queue-notice"
        >
          <Loader2 className="size-icon shrink-0 animate-spin" aria-hidden="true" />
          <span className="min-w-0 flex-1 break-words">
            服务端队列中还有待发送消息，将在当前轮次结束后自动送达（其内容尚未落盘，送达后会恢复显示）
          </span>
        </div>
      ) : null}
      {showLongThinkingNotice ? (
        <div
          className="flex items-center gap-2 rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-700 dark:text-amber-300"
          role="status"
          data-testid="long-thinking-notice"
          data-elapsed={thinkingElapsedSeconds}
        >
          <AlertTriangle className="size-icon shrink-0" aria-hidden="true" />
          <span className="min-w-0 flex-1 break-words">
            上游模型推理较慢，已耗时 {formatElapsed(thinkingElapsedSeconds)}，可继续等待或中断后继续
          </span>
        </div>
      ) : null}
    </>
  );
}

export interface ChatInterruptedBannerProps {
  interrupted: { reason: string | null; at: number } | null;
  activeId: string | null;
  running: boolean;
  showAutoContinueCountdown: number | null;
  autoContinuing: boolean;
  continuing: boolean;
  onContinue: () => void;
  onCancelAutoContinue: () => void;
}

export function ChatInterruptedBanner({
  interrupted,
  activeId,
  running,
  showAutoContinueCountdown,
  autoContinuing,
  continuing,
  onContinue,
  onCancelAutoContinue,
}: ChatInterruptedBannerProps) {
  return (
    <>
      {interrupted && activeId && !running ? (
        <div
          className="flex flex-wrap items-center gap-2 rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-700 dark:text-amber-300"
          role="alert"
          data-testid="interrupted-banner"
          data-auto-continue={showAutoContinueCountdown !== null ? "counting" : autoContinuing ? "running" : "manual"}
        >
          <AlertTriangle className="size-icon shrink-0" aria-hidden="true" />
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
              <span className="ml-2 inline-flex items-center gap-1 font-medium" data-testid="auto-continue-running">
                <Loader2 className="size-icon animate-spin" aria-hidden="true" />
                正在自动续跑…
              </span>
            ) : null}
          </span>
          {showAutoContinueCountdown !== null ? (
            <Button
              type="button"
              variant="ghost"
              size="xs"
              onClick={onCancelAutoContinue}
              data-testid="auto-continue-cancel"
              className="h-control-sm shrink-0 text-amber-800 hover:bg-amber-500/15 dark:text-amber-200 dark:hover:bg-amber-500/20"
            >
              取消自动续跑
            </Button>
          ) : null}
          <Button
            type="button"
            variant="outline"
            size="xs"
            onClick={() => void onContinue()}
            disabled={continuing || autoContinuing}
            data-testid="continue-run-button"
            className="h-control-sm shrink-0 gap-1 border-amber-500/40 bg-background/70 text-amber-800 hover:bg-amber-500/15 dark:text-amber-200 dark:hover:bg-amber-500/20"
          >
            {continuing || autoContinuing ? <Loader2 className="size-icon animate-spin" /> : null}
            {continuing || autoContinuing ? "正在继续…" : "继续运行"}
          </Button>
        </div>
      ) : null}
    </>
  );
}
