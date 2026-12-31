"use client";

import { ArrowDown, Bot, FileText, Loader2, Square, Wrench, X } from "lucide-react";
import * as React from "react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Sheet, SheetClose, SheetContent, SheetDescription, SheetTitle } from "@/components/ui/sheet";
import { Skeleton } from "@/components/ui/skeleton";
import { useTicker } from "@/hooks/use-ticker";
import { ApiError, getAgentTranscript } from "@/lib/api";
import { isStaleScopeError } from "@/lib/api-scope";
import { formatDateTime, formatDuration } from "@/lib/format";
import { historyToTimeline } from "@/lib/history";
import {
  getStoppableTaskId,
  getSubagentChildToolCount,
  getSubagentElapsedText,
  hasChildText,
  parseAgentResult,
  type SubagentEntry,
  subagentResultText,
  subagentStatusLabel,
} from "@/lib/subagent";
import type { RawMessage, SubagentChildItem, SubagentChildren, TimelineItem, ToolItem } from "@/lib/types";
import { cn, errorMessage, isAbortError } from "@/lib/utils";
import { Markdown } from "./markdown";
import { SubagentChip, SubagentStatusIcon } from "./subagent-bar";
import { ThinkingPanel } from "./thinking-panel";
import { CopyIconButton, ToolChain } from "./tool-call-card";

const EMPTY_CHILD_ITEMS: SubagentChildItem[] = [];
/** Refresh interval for the persisted transcript while a subagent is still running. */
const TRANSCRIPT_POLL_MS = 2000;

type ChildBlock =
  | { kind: "single"; item: Exclude<SubagentChildItem, ToolItem>; index: number }
  | { kind: "chain"; tools: ToolItem[]; index: number };

/** Group consecutive child tool calls into one numbered chain; keep thinking/text in order. */
function buildChildBlocks(items: SubagentChildItem[]): ChildBlock[] {
  const blocks: ChildBlock[] = [];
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

function ChildConversation({ subagentChildren, running }: { subagentChildren: SubagentChildren; running: boolean }) {
  const items = subagentChildren.items;
  const blocks = React.useMemo(() => buildChildBlocks(items), [items]);

  return (
    <div className="flex min-w-0 flex-col gap-4" data-testid="subagent-conversation">
      {blocks.map((block) => {
        if (block.kind === "chain") {
          return (
            <ToolChain key={`child-chain-${block.index}-${block.tools[0]?.id ?? "tools"}`} tools={block.tools} nested />
          );
        }
        const item = block.item;
        if (item.kind === "thinking") {
          return (
            <ThinkingPanel
              key={item.id}
              text={item.text}
              streaming={Boolean(item.streaming)}
              compact
              className="rounded-sm"
            />
          );
        }
        if (item.kind === "text") {
          const streaming = running && block.index === items.length - 1;
          return (
            <div key={item.id} className="flex items-start gap-2" data-testid="subagent-child-text">
              <Bot className="size-icon shrink-0 icon-first-line text-muted-foreground/60" aria-hidden="true" />
              <div className="min-w-0 flex-1">
                <Markdown text={item.text} streaming={streaming} />
              </div>
            </div>
          );
        }
        return null;
      })}
    </div>
  );
}

type TranscriptBlock =
  | { kind: "single"; item: Exclude<TimelineItem, ToolItem>; index: number }
  | { kind: "chain"; tools: ToolItem[]; index: number };

/** Group consecutive tool calls so the persisted transcript renders like the main chat. */
function buildTranscriptBlocks(items: TimelineItem[]): TranscriptBlock[] {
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

/** Full persisted subagent conversation: user prompt, thinking, markdown text and tool chains. */
const TranscriptConversation = React.memo(function TranscriptConversation({ timeline }: { timeline: TimelineItem[] }) {
  const blocks = React.useMemo(() => buildTranscriptBlocks(timeline), [timeline]);

  return (
    <div className="flex min-w-0 flex-col gap-4" data-testid="subagent-transcript">
      {blocks.map((block) => {
        if (block.kind === "chain") {
          return (
            <ToolChain
              key={`transcript-chain-${block.index}-${block.tools[0]?.id ?? "tools"}`}
              tools={block.tools}
              nested
            />
          );
        }
        const item = block.item;
        switch (item.kind) {
          case "user":
            return (
              <div key={item.id} className="flex justify-end">
                <div
                  className="max-w-[88%] rounded-tl-xl rounded-tr-xs rounded-br-xl rounded-bl-xl bg-chat-user-bg px-4 py-2 text-[13px] leading-relaxed break-words whitespace-pre-wrap text-chat-user-fg"
                  data-testid="subagent-transcript-user"
                >
                  {item.text}
                </div>
              </div>
            );
          case "thinking":
            return <ThinkingPanel key={item.id} text={item.text} streaming={false} compact className="rounded-sm" />;
          case "assistant_text":
            return (
              <div key={item.id} className="flex items-start gap-2" data-testid="subagent-transcript-text">
                <Bot className="size-icon shrink-0 icon-first-line text-muted-foreground/60" aria-hidden="true" />
                <div className="min-w-0 flex-1">
                  <Markdown text={item.text} />
                </div>
              </div>
            );
          case "error":
            return (
              <div
                key={item.id}
                className="rounded-sm border border-destructive/30 bg-destructive/5 px-3 py-2 text-xs leading-relaxed break-words whitespace-pre-wrap text-destructive"
              >
                {item.text}
              </div>
            );
          case "notice":
            return (
              <div key={item.id} className="flex justify-center">
                <span className="inline-flex items-center rounded-full border bg-muted/50 px-3 py-1 text-[11px] text-muted-foreground">
                  {item.text}
                </span>
              </div>
            );
          default:
            return null;
        }
      })}
    </div>
  );
});

function TranscriptSkeleton() {
  return (
    <div className="flex flex-col gap-4" data-testid="subagent-transcript-loading" role="status">
      <div className="flex items-center gap-2 text-xs text-muted-foreground">
        <Loader2 className="size-icon animate-spin" aria-hidden="true" />
        正在加载完整对话…
      </div>
      <div className="flex flex-col gap-2">
        <Skeleton className="self-end h-control w-3/4" />
        <Skeleton className="h-4 w-full" />
        <Skeleton className="h-4 w-11/12" />
        <Skeleton className="h-4 w-2/3" />
      </div>
      <div className="flex flex-col gap-2">
        <Skeleton className="h-14 w-full" />
        <Skeleton className="h-control w-full" />
      </div>
      <Skeleton className="h-4 w-4/5" />
    </div>
  );
}

function ResultSection({ content, isError, note }: { content: string; isError: boolean; note?: string }) {
  const parsed = React.useMemo(() => parseAgentResult(content), [content]);
  const body = parsed.body;
  const metaParts: string[] = [];
  if (parsed.turns !== undefined) metaParts.push(`${parsed.turns} 轮`);
  if (parsed.durationMs !== undefined) metaParts.push(formatDuration(parsed.durationMs));

  return (
    <section className="space-y-2" data-testid="subagent-result">
      <div className="flex items-center justify-between gap-2">
        <span className="flex flex-wrap items-center gap-2 text-[11px] font-medium text-muted-foreground">
          <FileText className="size-icon" aria-hidden="true" />
          结果
          {parsed.partial ? (
            <Badge
              variant="outline"
              data-testid="subagent-partial-badge"
              className="border-amber-500/40 bg-amber-500/10 text-[10px] font-normal text-amber-700 dark:text-amber-300"
            >
              部分输出（任务未完成）
            </Badge>
          ) : isError ? (
            <Badge variant="destructive" className="text-[10px]">
              错误
            </Badge>
          ) : null}
        </span>
        <CopyIconButton text={body} label="复制结果" />
      </div>
      {note ? (
        <p className="rounded-sm border border-dashed bg-muted/25 px-3 py-2 text-[11px] leading-relaxed text-muted-foreground">
          {note}
        </p>
      ) : null}
      {(parsed.worktreeBranch || parsed.worktreePath) && !isError ? (
        <p
          className="rounded-sm border border-dashed bg-muted/25 px-3 py-2 font-mono text-[11px] leading-relaxed break-all text-muted-foreground"
          data-testid="subagent-worktree"
        >
          worktree {parsed.worktreeBranch ? `分支 ${parsed.worktreeBranch}` : ""}
          {parsed.worktreeBranch && parsed.worktreePath ? " · " : ""}
          {parsed.worktreePath ?? ""}
        </p>
      ) : null}
      {isError && !parsed.partial ? (
        <pre className="scrollbar-thin max-h-80 overflow-auto rounded-sm border border-destructive/30 bg-destructive/5 p-3 font-mono text-[11.5px] leading-relaxed break-words whitespace-pre-wrap text-destructive">
          {body || "（无输出）"}
        </pre>
      ) : (
        <div className="glass min-w-0 rounded-sm px-4 py-3">
          <Markdown text={body} />
        </div>
      )}
      {metaParts.length > 0 ? (
        <div className="flex flex-wrap items-center gap-x-3 text-[11px] text-muted-foreground">
          {metaParts.map((part) => (
            <span key={part}>{part}</span>
          ))}
        </div>
      ) : null}
    </section>
  );
}

type TranscriptState =
  | { agentId: string; status: "loading" }
  | { agentId: string; status: "ready"; messages: RawMessage[] }
  | { agentId: string; status: "error"; notFound: boolean; message: string };

function OverviewMeta({
  label,
  children,
  mono = false,
  className,
}: {
  label: string;
  children: React.ReactNode;
  mono?: boolean;
  className?: string;
}) {
  return (
    <div className={cn("min-w-0 space-y-1", className)}>
      <dt className="text-[10px] text-muted-foreground">{label}</dt>
      <dd className={cn("min-w-0 break-all text-foreground", mono && "font-mono tabular-nums")}>{children}</dd>
    </div>
  );
}

export interface SubagentSheetProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  /** Every subagent in the current conversation (drives the in-sheet switcher). */
  entries: SubagentEntry[];
  activeKey: string | null;
  onSelect: (key: string) => void;
  /** Conversation the sheet belongs to; scopes the transcript request to the caller's session. */
  sessionId: string | null;
  /** Owning project of the conversation; sent alongside session_id for transcript ownership checks. */
  projectId?: string | null;
  /** Stop a running background subagent task (POST /sessions/{id}/tasks/{task_id}/stop). */
  onStopTask?: (entry: SubagentEntry) => void;
  stoppingTaskId?: string | null;
}

/**
 * Right-side drawer showing one subagent's conversation:
 * live forwarded child timeline when available, otherwise the persisted transcript
 * (`/api/agents/{id}/transcript`), falling back to the agent tool result on old backends.
 */
function SubagentSheetInner({
  open,
  onOpenChange,
  entries,
  activeKey,
  onSelect,
  sessionId,
  projectId = null,
  onStopTask,
  stoppingTaskId = null,
}: SubagentSheetProps) {
  const activeEntry = activeKey ? (entries.find((entry) => entry.key === activeKey) ?? null) : null;
  const projectIdRef = React.useRef<string | null>(projectId);
  projectIdRef.current = projectId;
  const running = activeEntry?.status === "running";
  const anyRunning = entries.some((entry) => entry.status === "running");
  const now = useTicker(Boolean(open && anyRunning));
  const stopTaskId = activeEntry ? getStoppableTaskId(activeEntry) : undefined;
  const stoppingThisTask = Boolean(stopTaskId && stoppingTaskId === stopTaskId);

  const agentId = activeEntry?.agentId ?? activeEntry?.task?.id ?? undefined;
  const activeChildren = activeEntry?.children;
  const childItems = activeChildren?.items ?? EMPTY_CHILD_ITEMS;
  const hasLiveTimeline = childItems.length > 0;
  const activeStatus = activeEntry?.status;
  const activeResult = activeEntry ? subagentResultText(activeEntry) : undefined;
  const hasResult = typeof activeResult === "string" && activeResult.length > 0;
  const isError = activeEntry ? activeEntry.status === "failed" || activeEntry.isError : false;
  const childCount = activeEntry ? getSubagentChildToolCount(activeChildren) : 0;
  // Changes when live child tool calls appear or settle; triggers a transcript refresh mid-run.
  const childToolSignature = React.useMemo(() => {
    if (!activeChildren) return "";
    const parts: string[] = [];
    for (const item of activeChildren.items) {
      if (item.kind === "tool") parts.push(`${item.id}:${item.status}`);
    }
    return parts.join("|");
  }, [activeChildren]);

  const [transcript, setTranscript] = React.useState<TranscriptState | null>(null);

  // Fetch the persisted (partial while running, final on completion) transcript even when live child
  // events exist, so a refresh / late attach still shows the full subagent conversation. Prefer the
  // transcript when it is ready and non-empty; fallback to the live timeline otherwise.
  // Refetch as live child tool calls change, poll modestly while running, and once more on terminal status.
  // biome-ignore lint/correctness/useExhaustiveDependencies: activeStatus / childToolSignature are deliberate refetch triggers
  React.useEffect(() => {
    if (!open || !activeKey || !agentId) {
      setTranscript(null);
      return;
    }
    let disposed = false;
    let inFlight = false;
    let intervalId: number | null = null;
    const controller = new AbortController();

    setTranscript((prev) =>
      prev && prev.agentId === agentId && prev.status === "ready" ? prev : { agentId, status: "loading" },
    );

    const load = async (): Promise<void> => {
      if (disposed || inFlight) return;
      inFlight = true;
      try {
        const data = await getAgentTranscript(agentId, sessionId ?? undefined, controller.signal, projectId);
        if (disposed || controller.signal.aborted) return;
        setTranscript({ agentId, status: "ready", messages: data.messages });
      } catch (error) {
        if (disposed || controller.signal.aborted || isAbortError(error)) return;
        // 403 from a superseded project scope (project switched): drop silently.
        if (
          isStaleScopeError(
            error,
            { projectId, sessionId: sessionId ?? undefined },
            { projectId: projectIdRef.current, sessionId: sessionId ?? undefined },
          )
        ) {
          return;
        }
        const notFound = error instanceof ApiError && error.status === 404;
        setTranscript((prev) => {
          // Keep the last good transcript if a background refresh fails transiently.
          if (prev && prev.agentId === agentId && prev.status === "ready") return prev;
          return { agentId, status: "error", notFound, message: errorMessage(error) };
        });
      } finally {
        inFlight = false;
      }
    };

    void load();
    if (activeStatus === "running") {
      intervalId = window.setInterval(() => {
        if (typeof document !== "undefined" && document.visibilityState === "hidden") return;
        void load();
      }, TRANSCRIPT_POLL_MS);
    }

    return () => {
      disposed = true;
      if (intervalId !== null) window.clearInterval(intervalId);
      controller.abort();
    };
  }, [open, activeKey, agentId, sessionId, projectId, activeStatus, childToolSignature]);

  const transcriptForActive = transcript && transcript.agentId === agentId ? transcript : null;
  const transcriptMessages = transcriptForActive?.status === "ready" ? transcriptForActive.messages : null;
  const transcriptTimeline = React.useMemo(
    () => (transcriptMessages ? historyToTimeline(transcriptMessages) : []),
    [transcriptMessages],
  );
  const transcriptToolCount = React.useMemo(
    () => transcriptTimeline.filter((item) => item.kind === "tool").length,
    [transcriptTimeline],
  );

  const scrollRef = React.useRef<HTMLDivElement>(null);
  const stickRef = React.useRef(true);
  const prevActiveRef = React.useRef<string | null>(null);
  const [showJump, setShowJump] = React.useState(false);
  const [tab, setTab] = React.useState<"overview" | "tools" | "transcript">("transcript");

  React.useEffect(() => {
    const el = scrollRef.current;
    if (el) el.scrollTop = 0;
    stickRef.current = tab === "transcript";
    setShowJump(false);
  }, [tab]);

  // Auto-scroll to the bottom while the subagent updates, unless the user scrolled up.
  // biome-ignore lint/correctness/useExhaustiveDependencies: these fields are triggers for pinning to the bottom
  React.useLayoutEffect(() => {
    if (prevActiveRef.current !== activeKey) {
      prevActiveRef.current = activeKey;
      stickRef.current = true;
      setShowJump(false);
    }
    if (!open || !stickRef.current) return;
    const el = scrollRef.current;
    if (el) el.scrollTop = el.scrollHeight;
  }, [open, activeKey, activeStatus, activeResult, childItems, transcriptForActive]);

  const handleScroll = React.useCallback(() => {
    const el = scrollRef.current;
    if (!el) return;
    const distance = el.scrollHeight - el.scrollTop - el.clientHeight;
    const nearBottom = distance < 72;
    stickRef.current = nearBottom;
    setShowJump(!nearBottom);
  }, []);

  const scrollToBottom = React.useCallback(() => {
    const el = scrollRef.current;
    if (!el) return;
    el.scrollTo({ top: el.scrollHeight, behavior: "smooth" });
    stickRef.current = true;
    setShowJump(false);
  }, []);

  const hasLiveConversation = Boolean(activeEntry && hasLiveTimeline && activeChildren);
  const transcriptReady = Boolean(
    activeEntry && agentId && transcriptForActive?.status === "ready" && transcriptTimeline.length > 0,
  );
  // Prefer the full persisted transcript when available; fallback to live child events otherwise.
  const showTranscript = transcriptReady;
  const showLive = Boolean(hasLiveConversation && !showTranscript);
  const transcriptHasAssistantText = React.useMemo(
    () => transcriptTimeline.some((item) => item.kind === "assistant_text" && item.text.trim().length > 0),
    [transcriptTimeline],
  );
  const showLiveResult = Boolean(
    activeEntry &&
      hasLiveConversation &&
      hasResult &&
      (isError ||
        (activeEntry.async
          ? activeEntry.status !== "running"
          : !transcriptHasAssistantText && activeChildren && !hasChildText(activeChildren))),
  );
  const transcriptLoading = Boolean(
    activeEntry &&
      agentId &&
      !showTranscript &&
      !hasLiveConversation &&
      (!transcriptForActive || transcriptForActive.status === "loading"),
  );
  const transcriptUnavailable = Boolean(activeEntry && !showTranscript && !transcriptLoading && !hasLiveConversation);
  const transcriptError = transcriptForActive?.status === "error" ? transcriptForActive : null;
  const taskError = activeEntry?.status === "failed" && activeEntry.task?.error ? activeEntry.task.error : undefined;

  const fallbackNote = (() => {
    if (transcriptError) {
      if (!hasResult) {
        return transcriptError.notFound
          ? "该子智能体的完整对话尚未持久化或不可用。"
          : `加载完整对话失败（${transcriptError.message}）。`;
      }
      return transcriptError.notFound
        ? "该子智能体的完整对话尚未持久化或不可用，仅显示最终结果。"
        : `加载完整对话失败（${transcriptError.message}），仅显示最终结果。`;
    }
    if (transcriptForActive?.status === "ready") {
      return hasResult ? "完整对话为空，仅显示最终结果。" : "完整对话为空。";
    }
    if (activeEntry?.isHistory) {
      return hasResult ? "这是历史记录：只保存了子 Agent 的最终结果，内部思考与工具调用步骤未持久化。" : undefined;
    }
    return hasResult ? "未收到子 Agent 的内部事件，仅显示最终结果。" : undefined;
  })();

  const elapsedText = activeEntry ? getSubagentElapsedText(activeEntry, now) : "";
  const toolCount = Math.max(childCount, transcriptToolCount);
  const toolItems = React.useMemo<ToolItem[]>(() => {
    if (showTranscript) {
      return transcriptTimeline.filter((item): item is ToolItem => item.kind === "tool");
    }
    if (activeChildren) {
      return activeChildren.items.filter((item): item is ToolItem => item.kind === "tool");
    }
    return [];
  }, [showTranscript, transcriptTimeline, activeChildren]);
  const tabs: Array<{ id: "overview" | "tools" | "transcript"; label: string; count?: number }> = [
    { id: "overview", label: "概览" },
    { id: "tools", label: "工具调用", count: toolItems.length },
    { id: "transcript", label: "完整对话" },
  ];
  const detailTitle = activeEntry
    ? `${activeEntry.agentType}${activeEntry.description ? ` · ${activeEntry.description}` : ""}`
    : "";

  return (
    <Sheet open={open && Boolean(activeEntry)} onOpenChange={onOpenChange}>
      <SheetContent
        side="right"
        showCloseButton={false}
        className="flex w-full flex-col gap-0 p-0 sm:max-w-[540px]"
        data-testid="subagent-sheet"
      >
        {activeEntry ? (
          <>
            <div className="flex shrink-0 items-start gap-3 border-b px-4 py-4 md:px-5">
              <div
                className={cn(
                  "flex size-icon-xl shrink-0 items-center justify-center rounded-md border bg-muted/40",
                  activeEntry.status === "failed"
                    ? "border-destructive/30 text-destructive"
                    : activeEntry.status === "running"
                      ? "border-amber-500/30 text-amber-600 dark:text-amber-400"
                      : "text-foreground",
                )}
              >
                <Bot className="size-icon-md" aria-hidden="true" />
              </div>
              <div className="min-w-0 flex-1 space-y-1">
                <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
                  <SheetTitle
                    className="min-w-0 max-w-full truncate text-sm leading-5 font-semibold"
                    title={detailTitle}
                  >
                    <span className="font-mono">{activeEntry.agentType}</span>
                    {activeEntry.description ? (
                      <>
                        <span className="mx-2 text-muted-foreground">·</span>
                        <span className="font-medium">{activeEntry.description}</span>
                      </>
                    ) : null}
                  </SheetTitle>
                  <Badge
                    variant={activeEntry.status === "failed" ? "destructive" : "outline"}
                    className={cn(
                      "text-[10px] font-normal",
                      activeEntry.status === "running" && "border-amber-500/40 text-foreground",
                      (activeEntry.status === "killed" || activeEntry.status === "unknown") && "text-muted-foreground",
                    )}
                    data-testid="subagent-sheet-status"
                  >
                    <SubagentStatusIcon status={activeEntry.status} className="size-icon" />
                    {subagentStatusLabel(activeEntry.status)}
                  </Badge>
                  <span
                    className="font-mono text-[11px] tabular-nums text-muted-foreground"
                    data-testid="subagent-sheet-elapsed"
                  >
                    {elapsedText}
                  </span>
                </div>
                <SheetDescription className="text-xs leading-relaxed text-muted-foreground">
                  子 Agent 执行记录 · 概览 / 工具调用 / 完整对话
                </SheetDescription>
                <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-muted-foreground">
                  {agentId ? (
                    <span className="max-w-full truncate font-mono" title={agentId}>
                      ID: {agentId}
                    </span>
                  ) : null}
                  {toolCount > 0 ? <span>{toolCount} 次工具调用</span> : null}
                  {activeEntry.turns !== undefined ? <span>{activeEntry.turns} 轮</span> : null}
                  {activeEntry.async ? <span>后台运行</span> : <span>同步运行</span>}
                </div>
              </div>
              {stopTaskId && onStopTask ? (
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  disabled={stoppingThisTask}
                  onClick={() => onStopTask(activeEntry)}
                  aria-label={`停止子智能体：${activeEntry.agentType}`}
                  title="停止该后台子智能体"
                  data-testid="subagent-sheet-stop"
                  className="shrink-0 px-3 text-xs text-muted-foreground hover:border-destructive/40 hover:bg-destructive/10 hover:text-destructive"
                >
                  {stoppingThisTask ? (
                    <Loader2 className="size-icon animate-spin" aria-hidden="true" />
                  ) : (
                    <Square className="size-icon fill-current" aria-hidden="true" />
                  )}
                  停止
                </Button>
              ) : null}
              <SheetClose asChild>
                <Button
                  type="button"
                  variant="ghost"
                  size="icon-sm"
                  aria-label="关闭子 Agent 对话"
                  title="关闭"
                  className="shrink-0 text-muted-foreground hover:text-foreground"
                >
                  <X className="size-icon" />
                </Button>
              </SheetClose>
            </div>

            {entries.length > 1 ? (
              <div
                className="scrollbar-thin flex shrink-0 items-center gap-2 overflow-x-auto border-b bg-muted/20 px-4 py-2 md:px-5"
                data-testid="subagent-sheet-switcher"
              >
                <span className="shrink-0 text-[10px] font-medium text-muted-foreground">切换</span>
                {entries.map((entry) => (
                  <SubagentChip
                    key={entry.key}
                    entry={entry}
                    now={now}
                    active={entry.key === activeEntry.key}
                    onSelect={() => onSelect(entry.key)}
                  />
                ))}
              </div>
            ) : null}

            <div
              className="scrollbar-thin flex shrink-0 items-center gap-2 overflow-x-auto border-b bg-muted/20 px-4 py-2 md:px-5"
              role="tablist"
              aria-label="子 Agent 详情视图"
              data-testid="subagent-sheet-tabs"
            >
              {tabs.map((item) => {
                const selected = tab === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    role="tab"
                    id={`subagent-tab-${item.id}`}
                    aria-selected={selected}
                    aria-controls="subagent-tabpanel"
                    data-testid={`subagent-tab-${item.id}`}
                    onClick={() => setTab(item.id)}
                    className={cn(
                      "inline-flex h-control-sm shrink-0 items-center gap-2 rounded-sm px-3 text-xs font-medium whitespace-nowrap transition-colors outline-none focus-visible:ring-2 focus-visible:ring-ring/40",
                      selected
                        ? "bg-background text-foreground shadow-xs"
                        : "text-muted-foreground hover:bg-accent/60 hover:text-foreground",
                    )}
                  >
                    {item.label}
                    {item.count !== undefined && item.count > 0 ? (
                      <span className="rounded-full bg-muted px-2 font-mono text-[10px] tabular-nums text-muted-foreground">
                        {item.count}
                      </span>
                    ) : null}
                  </button>
                );
              })}
            </div>

            <div className="relative min-h-0 flex-1">
              <div
                ref={scrollRef}
                onScroll={handleScroll}
                role="tabpanel"
                id="subagent-tabpanel"
                aria-labelledby={`subagent-tab-${tab}`}
                className="scrollbar-thin h-full overflow-y-auto px-4 py-4 md:px-5"
                data-testid="subagent-sheet-body"
                data-tab={tab}
              >
                <div className="flex min-w-0 flex-col gap-4">
                  {tab === "overview" ? (
                    <div className="space-y-4" data-testid="subagent-overview">
                      <dl className="grid grid-cols-2 gap-x-3 gap-y-3 rounded-sm border bg-muted/20 p-3 text-[11px] sm:grid-cols-3">
                        <OverviewMeta label="类型" mono>
                          {activeEntry.agentType}
                        </OverviewMeta>
                        <OverviewMeta label="状态">{subagentStatusLabel(activeEntry.status)}</OverviewMeta>
                        <OverviewMeta label="运行耗时" mono>
                          {elapsedText || "—"}
                        </OverviewMeta>
                        <OverviewMeta label="工具调用">
                          {toolCount > 0 ? (
                            <button
                              type="button"
                              onClick={() => setTab("tools")}
                              title="点击查看工具调用明细"
                              data-testid="subagent-overview-tools-jump"
                              className="rounded-sm text-left outline-none transition-colors hover:text-primary hover:underline focus-visible:ring-2 focus-visible:ring-ring/50"
                            >
                              {toolCount} 次
                            </button>
                          ) : (
                            `${toolCount} 次`
                          )}
                        </OverviewMeta>
                        <OverviewMeta label="轮次">
                          {activeEntry.turns !== undefined
                            ? String(activeEntry.turns)
                            : typeof activeEntry.task?.turns === "number"
                              ? String(activeEntry.task.turns)
                              : "—"}
                        </OverviewMeta>
                        <OverviewMeta label="运行方式">{activeEntry.async ? "后台运行" : "同步运行"}</OverviewMeta>
                        <OverviewMeta label="开始时间" mono>
                          {activeEntry.startedAt ? formatDateTime(activeEntry.startedAt) : "—"}
                        </OverviewMeta>
                        <OverviewMeta label="Agent ID" mono className="col-span-2">
                          {agentId || "—"}
                        </OverviewMeta>
                      </dl>
                      {taskError ? (
                        <div
                          className="rounded-sm border border-destructive/30 bg-destructive/5 px-3 py-2 text-xs leading-relaxed break-words whitespace-pre-wrap text-destructive"
                          data-testid="subagent-task-error"
                        >
                          {taskError}
                        </div>
                      ) : null}
                      {hasResult && typeof activeResult === "string" ? (
                        <ResultSection content={activeResult} isError={isError} note={fallbackNote} />
                      ) : transcriptLoading ? (
                        <TranscriptSkeleton />
                      ) : (
                        <div
                          className="flex flex-col items-center justify-center gap-2 rounded-sm border border-dashed bg-muted/20 px-4 py-8 text-center text-xs leading-relaxed text-muted-foreground"
                          role="status"
                          data-testid="subagent-overview-pending"
                        >
                          {running ? (
                            <>
                              <Loader2 className="size-icon animate-spin" aria-hidden="true" />子 Agent
                              正在运行，等待最终结果…
                            </>
                          ) : (
                            fallbackNote || "（暂无结果文本）"
                          )}
                        </div>
                      )}
                    </div>
                  ) : null}

                  {tab === "tools" ? (
                    <div className="space-y-3" data-testid="subagent-tools-tab">
                      {toolItems.length > 0 ? (
                        <>
                          <p className="text-[11px] text-muted-foreground">
                            共 {toolItems.length} 次工具调用
                            {showTranscript ? "（来自完整对话记录）" : "（来自实时事件）"}
                          </p>
                          <ToolChain tools={toolItems} nested />
                        </>
                      ) : transcriptLoading ? (
                        <TranscriptSkeleton />
                      ) : (
                        <div
                          className="flex flex-col items-center justify-center gap-2 rounded-sm border border-dashed bg-muted/20 px-4 py-10 text-center text-xs text-muted-foreground"
                          data-testid="subagent-tools-empty"
                        >
                          <Wrench className="size-icon-md" aria-hidden="true" />
                          {running ? "子 Agent 运行中，暂未记录到工具调用…" : "暂无工具调用记录"}
                        </div>
                      )}
                    </div>
                  ) : null}

                  {tab === "transcript" ? (
                    <>
                      {showTranscript ? <TranscriptConversation timeline={transcriptTimeline} /> : null}

                      {showLive && activeChildren ? (
                        <ChildConversation subagentChildren={activeChildren} running={Boolean(running)} />
                      ) : null}

                      {transcriptLoading ? <TranscriptSkeleton /> : null}

                      {showLiveResult && hasResult && typeof activeResult === "string" ? (
                        <ResultSection content={activeResult} isError={isError} />
                      ) : null}

                      {transcriptUnavailable ? (
                        <>
                          {taskError ? (
                            <div
                              className="rounded-sm border border-destructive/30 bg-destructive/5 px-3 py-2 text-xs leading-relaxed break-words whitespace-pre-wrap text-destructive"
                              data-testid="subagent-task-error"
                            >
                              {taskError}
                            </div>
                          ) : null}
                          {running ? (
                            <div
                              className="flex flex-col items-center justify-center gap-2 py-10 text-xs text-muted-foreground"
                              role="status"
                            >
                              <Loader2 className="size-icon animate-spin" aria-hidden="true" />子 Agent
                              正在运行，等待输出…
                            </div>
                          ) : hasResult && typeof activeResult === "string" ? (
                            <ResultSection content={activeResult} isError={isError} note={fallbackNote} />
                          ) : (
                            <div className="flex items-center justify-center px-4 py-10 text-center text-xs leading-relaxed text-muted-foreground">
                              {fallbackNote ? <p>{fallbackNote}</p> : "（无输出）"}
                            </div>
                          )}
                        </>
                      ) : null}
                    </>
                  ) : null}
                </div>
              </div>
              {tab === "transcript" && showJump ? (
                <Button
                  type="button"
                  variant="outline"
                  size="icon-sm"
                  onClick={scrollToBottom}
                  aria-label="回到底部"
                  title="回到底部"
                  className="absolute right-4 bottom-4 z-10 rounded-full shadow-sm"
                >
                  <ArrowDown />
                </Button>
              ) : null}
            </div>
          </>
        ) : null}
      </SheetContent>
    </Sheet>
  );
}

export const SubagentSheet = React.memo(SubagentSheetInner);
