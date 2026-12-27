"use client";

import {
  Ban,
  Check,
  CheckCheck,
  ChevronDown,
  ChevronRight,
  CircleAlert,
  Clock,
  Loader2,
  ShieldAlert,
  X,
} from "lucide-react";
import * as React from "react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/components/ui/collapsible";
import type { PermissionDecision } from "@/lib/types";
import { cn, prettyJson } from "@/lib/utils";

/** A pending `permission_request` tracked by ChatPage (scoped to one session). */
export interface PendingPermission {
  sessionId: string;
  requestId: string;
  toolName: string;
  reason: string;
  summary: string;
  /** Epoch ms after which the backend auto-denies the request; null when unknown. */
  expiresAtMs: number | null;
  /** Local arrival time (keeps queue order stable). */
  receivedAt: number;
  /** True while a decision POST for this request is in flight. */
  submitting?: boolean;
  /** Decision currently being submitted (drives the button spinner). */
  submittingDecision?: PermissionDecision;
  /** Inline error from the last failed decision POST. */
  error?: string;
  /** Locally marked when the backend reports the request as expired/resolved (409/404). */
  expired?: boolean;
}

/** `mm:ss` countdown label for the remaining lifetime of a request. */
export function formatPermissionRemaining(remainingMs: number): string {
  const totalSeconds = Math.max(0, Math.ceil(remainingMs / 1000));
  const minutes = Math.floor(totalSeconds / 60);
  const seconds = totalSeconds % 60;
  return `${String(minutes).padStart(2, "0")}:${String(seconds).padStart(2, "0")}`;
}

/** Pretty-print a JSON summary when it parses; otherwise fall back to the raw (truncated) text. */
function parseSummary(summary: string): { display: string; pretty: boolean } {
  const raw = summary.trim();
  if (!raw) return { display: "", pretty: false };
  try {
    const parsed: unknown = JSON.parse(raw);
    if (parsed !== null && typeof parsed === "object") {
      return { display: prettyJson(parsed), pretty: true };
    }
  } catch {
    // Truncated or non-JSON summaries render verbatim.
  }
  return { display: summary, pretty: false };
}

export interface PermissionApprovalCardProps {
  request: PendingPermission;
  /** 1-based queue position metadata (`index` is 0-based). */
  position?: { index: number; total: number };
  onDecide: (request: PendingPermission, decision: PermissionDecision) => void;
  onDismiss: (request: PendingPermission) => void;
}

/** One frosted-glass approval card with a live countdown and the three approval actions. */
export function PermissionApprovalCard({ request, position, onDecide, onDismiss }: PermissionApprovalCardProps) {
  const titleId = React.useId();
  const reasonId = React.useId();
  const [summaryOpen, setSummaryOpen] = React.useState(true);

  const expiresAt =
    typeof request.expiresAtMs === "number" && Number.isFinite(request.expiresAtMs) ? request.expiresAtMs : null;
  const [now, setNow] = React.useState<number>(() => Date.now());

  React.useEffect(() => {
    if (expiresAt === null) return;
    let timer: number | undefined;
    const tick = () => {
      const current = Date.now();
      setNow(current);
      if (current >= expiresAt) return;
      timer = window.setTimeout(tick, 1000);
    };
    tick();
    return () => {
      if (timer !== undefined) window.clearTimeout(timer);
    };
  }, [expiresAt]);

  const remainingMs = expiresAt === null ? null : expiresAt - now;
  const timeExpired = remainingMs !== null && remainingMs <= 0;
  const expired = timeExpired || Boolean(request.expired);
  const submitting = Boolean(request.submitting);
  const locked = expired || submitting;
  const urgent = !expired && remainingMs !== null && remainingMs <= 15_000;
  const toolName = request.toolName || "tool";

  const summary = React.useMemo(() => parseSummary(request.summary), [request.summary]);
  const summaryPreview = React.useMemo(() => request.summary.replace(/\s+/g, " ").trim(), [request.summary]);

  const liveStatus = expired
    ? `权限请求已过期：${toolName}`
    : submitting
      ? `正在提交权限决定：${toolName}`
      : `等待审批：${toolName}`;

  const queueLabel = position && position.total > 1 ? ` · ${position.index + 1}/${position.total}` : "";

  return (
    <section
      aria-labelledby={titleId}
      aria-describedby={request.reason ? reasonId : undefined}
      aria-busy={submitting}
      data-testid="permission-approval-card"
      data-request-id={request.requestId}
      data-tool={toolName}
      data-expired={expired ? "true" : "false"}
      className={cn(
        "glass-strong min-w-0 overflow-hidden rounded-[18px] px-3 py-2.5 text-xs transition-opacity sm:px-4 sm:py-3",
        expired && "opacity-60",
      )}
    >
      <span className="sr-only" role="status" aria-live="polite">
        {liveStatus}
      </span>
      <div className="flex min-w-0 items-start gap-2.5">
        <div
          className={cn(
            "mt-0.5 flex size-7 shrink-0 items-center justify-center rounded-lg border border-border/70 bg-background/60 text-foreground",
            expired && "text-muted-foreground",
          )}
          aria-hidden="true"
        >
          <ShieldAlert className="size-4" />
        </div>
        <div className="min-w-0 flex-1 space-y-1.5">
          <div className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1">
            <h3 id={titleId} className="text-[11px] font-medium tracking-wide text-muted-foreground">
              工具权限审批{queueLabel}
            </h3>
            <Badge
              variant="outline"
              className="h-5 max-w-full min-w-0 gap-1 rounded-md border-border/80 bg-background/60 px-1.5 font-mono text-[11px] font-medium"
            >
              <span className="truncate">{toolName}</span>
            </Badge>
            <span
              className={cn(
                "ml-auto inline-flex shrink-0 items-center gap-1 rounded-md border px-1.5 py-0.5 font-mono text-[10px] tabular-nums",
                expired
                  ? "border-border/70 text-muted-foreground"
                  : urgent
                    ? "border-foreground/30 bg-foreground/10 font-medium text-foreground"
                    : "border-border/70 text-muted-foreground",
              )}
              title={expiresAt !== null ? `请求将于 ${new Date(expiresAt).toLocaleTimeString()} 过期` : undefined}
              aria-hidden="true"
            >
              <Clock className="size-3 shrink-0" />
              {expired
                ? "已过期"
                : remainingMs !== null
                  ? `剩余 ${formatPermissionRemaining(remainingMs)}`
                  : "等待审批"}
            </span>
          </div>

          {request.reason ? (
            <p id={reasonId} className="break-words text-xs leading-relaxed text-foreground">
              {request.reason}
            </p>
          ) : null}

          {summary.display ? (
            <Collapsible
              open={summaryOpen}
              onOpenChange={setSummaryOpen}
              className="min-w-0 rounded-lg border border-border/70 bg-background/55"
            >
              <CollapsibleTrigger asChild>
                <button
                  type="button"
                  data-testid="permission-summary-toggle"
                  className="flex min-h-8 w-full min-w-0 items-center gap-1.5 rounded-lg px-2 py-1 text-left text-[11px] text-muted-foreground outline-none transition-colors hover:bg-accent/60 hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring/50"
                >
                  {summaryOpen ? (
                    <ChevronDown className="size-3 shrink-0" aria-hidden="true" />
                  ) : (
                    <ChevronRight className="size-3 shrink-0" aria-hidden="true" />
                  )}
                  <span className="shrink-0 font-medium">调用参数{summary.pretty ? "（JSON）" : ""}</span>
                  {!summaryOpen ? (
                    <span className="min-w-0 flex-1 truncate font-mono text-[11px] font-normal">{summaryPreview}</span>
                  ) : null}
                </button>
              </CollapsibleTrigger>
              <CollapsibleContent>
                <pre className="scrollbar-thin m-0 max-h-40 overflow-auto border-t border-border/60 px-2.5 py-1.5 font-mono text-[11px] leading-relaxed break-words whitespace-pre-wrap text-foreground/90">
                  {summary.display}
                </pre>
              </CollapsibleContent>
            </Collapsible>
          ) : null}

          {request.error ? (
            <p
              role="alert"
              className="flex items-start gap-1.5 rounded-md border border-destructive/30 bg-destructive/10 px-2 py-1 text-[11px] break-words text-destructive"
            >
              <CircleAlert className="mt-0.5 size-3 shrink-0" aria-hidden="true" />
              <span className="min-w-0 flex-1">{request.error}</span>
            </p>
          ) : null}

          {expired ? (
            <div className="flex items-center gap-2 pt-0.5">
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={() => onDismiss(request)}
                disabled={submitting}
                data-testid="permission-dismiss"
                className="h-8 w-full min-w-0 gap-1 bg-background/60 px-3 text-xs sm:w-auto"
              >
                <X className="size-3.5" aria-hidden="true" />
                关闭
              </Button>
            </div>
          ) : (
            <div className="grid grid-cols-1 gap-2 pt-0.5 min-[420px]:grid-cols-3 sm:flex sm:flex-wrap sm:items-center">
              <Button
                type="button"
                size="sm"
                onClick={() => onDecide(request, "allow")}
                disabled={locked}
                title="仅允许本次工具调用"
                data-testid="permission-allow"
                className="h-8 w-full min-w-0 gap-1 px-3 text-xs sm:w-auto"
              >
                {submitting && request.submittingDecision === "allow" ? (
                  <Loader2 className="size-3.5 animate-spin" aria-hidden="true" />
                ) : (
                  <Check className="size-3.5" aria-hidden="true" />
                )}
                允许一次
              </Button>
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={() => onDecide(request, "allow_session")}
                disabled={locked}
                title="本会话内相同工具与参数不再询问"
                data-testid="permission-allow-session"
                className="h-8 w-full min-w-0 gap-1 bg-background/60 px-3 text-xs sm:w-auto"
              >
                {submitting && request.submittingDecision === "allow_session" ? (
                  <Loader2 className="size-3.5 animate-spin" aria-hidden="true" />
                ) : (
                  <CheckCheck className="size-3.5" aria-hidden="true" />
                )}
                本会话允许
              </Button>
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={() => onDecide(request, "deny")}
                disabled={locked}
                title="拒绝本次工具调用"
                data-testid="permission-deny"
                className="h-8 w-full min-w-0 gap-1 bg-background/60 px-3 text-xs text-muted-foreground hover:bg-destructive/10 hover:text-destructive sm:w-auto"
              >
                {submitting && request.submittingDecision === "deny" ? (
                  <Loader2 className="size-3.5 animate-spin" aria-hidden="true" />
                ) : (
                  <Ban className="size-3.5" aria-hidden="true" />
                )}
                拒绝
              </Button>
            </div>
          )}
        </div>
      </div>
    </section>
  );
}

export interface PermissionApprovalQueueProps {
  requests: PendingPermission[];
  onDecide: (request: PendingPermission, decision: PermissionDecision) => void;
  onDismiss: (request: PendingPermission) => void;
}

/** Pending approval cards for the active session; renders nothing when there are no pending requests. */
export function PermissionApprovalQueue({ requests, onDecide, onDismiss }: PermissionApprovalQueueProps) {
  if (requests.length === 0) return null;
  return (
    <section
      aria-label={`待审批的工具权限请求（${requests.length}）`}
      data-testid="permission-approval-queue"
      data-count={requests.length}
      className={cn(
        "flex min-w-0 flex-col gap-2",
        requests.length > 2 && "scrollbar-thin max-h-[min(52vh,26rem)] overflow-y-auto pr-0.5",
      )}
    >
      {requests.map((request, index) => (
        <PermissionApprovalCard
          key={`${request.sessionId}:${request.requestId}`}
          request={request}
          position={{ index, total: requests.length }}
          onDecide={onDecide}
          onDismiss={onDismiss}
        />
      ))}
    </section>
  );
}
