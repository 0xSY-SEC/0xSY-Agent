"use client";

import {
  Bot,
  Check,
  ChevronDown,
  CircleCheck,
  CircleX,
  Copy,
  GitFork,
  Loader2,
  MessageSquare,
  Workflow,
} from "lucide-react";
import * as React from "react";
import { toast } from "sonner";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/components/ui/collapsible";
import { formatDuration, summarizeInput } from "@/lib/format";
import {
  getSubagentAgentType,
  getSubagentChildToolCount,
  getSubagentToolChain,
  hasChildTimeline,
  type SubagentStatus,
} from "@/lib/subagent";
import { toolVisual } from "@/lib/tool-meta";
import type { SubagentChildren, ToolItem } from "@/lib/types";
import { cn, copyText, countChars, prettyJson } from "@/lib/utils";
import { ToolScreenshotStrip } from "./tool-screenshots";

export function CopyIconButton({ text, label }: { text: string; label: string }) {
  const [copied, setCopied] = React.useState(false);
  const timerRef = React.useRef<number | null>(null);

  React.useEffect(
    () => () => {
      if (timerRef.current !== null) window.clearTimeout(timerRef.current);
    },
    [],
  );

  const handleCopy = async () => {
    const ok = await copyText(text);
    if (!ok) {
      toast.error("复制失败", { description: "无法访问剪贴板" });
      return;
    }
    setCopied(true);
    if (timerRef.current !== null) window.clearTimeout(timerRef.current);
    timerRef.current = window.setTimeout(() => setCopied(false), 1600);
  };

  return (
    <Button
      type="button"
      variant="ghost"
      size="icon-sm"
      onClick={() => void handleCopy()}
      aria-label={label}
      title={label}
      className="relative size-7 text-muted-foreground after:absolute after:-inset-1 after:content-[''] hover:text-foreground"
    >
      {copied ? <Check className="text-emerald-600 dark:text-emerald-500" /> : <Copy />}
    </Button>
  );
}

interface ParallelBatch {
  key: string;
  size: number;
}

/** Consecutive same-turn tool-call batches that can run in parallel. */
function getParallelBatches(tools: ToolItem[]): ParallelBatch[] {
  const batches: ParallelBatch[] = [];
  let i = 0;
  while (i < tools.length) {
    const turn = tools[i].turn;
    let j = i + 1;
    while (j < tools.length && tools[j].turn === turn) j += 1;
    if (typeof turn === "number" && turn > 0 && j - i > 1) {
      batches.push({ key: `parallel-${turn}-${i}`, size: j - i });
    }
    i = j;
  }
  return batches;
}

interface AgentRowSummary {
  agentType: string;
  detail: string;
  thinking: boolean;
}

function summarizeAgentRow(item: ToolItem, children: SubagentChildren | undefined): AgentRowSummary | null {
  if (!children || !hasChildTimeline(children)) return null;
  const agentType = getSubagentAgentType(item);
  const count = getSubagentChildToolCount(children);
  const chain = count > 0 ? getSubagentToolChain(children) : "";
  const thinking = children.items.some((child) => child.kind === "thinking" && Boolean(child.streaming));
  const parts: string[] = [];
  if (count > 0) {
    parts.push(`${count} 个子调用`);
    if (chain) parts.push(chain);
  } else {
    let thinkingCount = 0;
    let textCount = 0;
    for (const child of children.items) {
      if (child.kind === "thinking") thinkingCount += countChars(child.text);
      else if (child.kind === "text") textCount += countChars(child.text);
    }
    if (thinkingCount > 0) parts.push(`思考 ${thinkingCount} 字`);
    if (textCount > 0) parts.push(`输出 ${textCount} 字`);
  }
  return { agentType, detail: parts.join(" · "), thinking };
}

export interface ToolCallCardProps {
  item: ToolItem;
  /** Step index inside a chain (1-based); omitted for standalone rendering. */
  step?: number;
  /** Draw the chain connector from this step's badge down to the next step. */
  connectBelow?: boolean;
  /** Compact variant for nested subagent tool steps inside the subagent sheet. */
  nested?: boolean;
  /** Open the subagent conversation sheet for an `agent` tool call. */
  onOpenSubagent?: (id: string) => void;
  /** Live status of the background subagent task this agent tool launched (from the tasks snapshot). */
  subagentStatus?: SubagentStatus;
}

function ToolCallCardInner({
  item,
  step,
  connectBelow = false,
  nested = false,
  onOpenSubagent,
  subagentStatus,
}: ToolCallCardProps) {
  const isError = item.status === "error" || Boolean(item.isError);
  // An async `agent` tool call returns its launch receipt immediately, so the tool item itself is
  // already `done` while the background subagent is still running. Reflect the live task status.
  const subagentRunning = subagentStatus === "running" && item.status !== "running" && !isError;
  const running = item.status === "running" || subagentRunning;
  const isBrowser = item.name.toLowerCase() === "browser";
  const { icon: ToolIcon, category: toolCategory } = toolVisual(item.name);
  const children = item.children;
  const agentSummary = summarizeAgentRow(item, children);

  // Live errors auto-expand. Any manual toggle wins until the user changes it again.
  const [manualOpen, setManualOpen] = React.useState<boolean | null>(null);
  const prevStatusRef = React.useRef(item.status);
  React.useEffect(() => {
    const prev = prevStatusRef.current;
    prevStatusRef.current = item.status;
    if (item.live && item.status === "error" && prev !== "error") setManualOpen(true);
  }, [item.live, item.status]);

  const autoOpen = Boolean(item.live && item.status === "error");
  const open = manualOpen ?? autoOpen;

  const summary = item.summary || summarizeInput(item.name, item.input) || "调用工具";
  const inputText = React.useMemo(
    () => (item.input && Object.keys(item.input).length > 0 ? prettyJson(item.input) : "{}"),
    [item.input],
  );
  const hasResult = item.content !== undefined && item.content !== null;
  const openSheet = onOpenSubagent ? () => onOpenSubagent(item.id) : undefined;
  const typeLabel = agentSummary?.agentType && agentSummary.agentType !== "agent" ? ` · ${agentSummary.agentType}` : "";
  const agentRowTitle = agentSummary
    ? `子 Agent${typeLabel}${agentSummary.detail ? ` · ${agentSummary.detail}` : ""}`
    : "";

  return (
    <div className="relative flex min-w-0 gap-2.5">
      {step !== undefined ? (
        <div className="relative flex w-5 shrink-0 justify-center">
          <span
            className={cn(
              "relative z-10 mt-2.5 flex size-5 shrink-0 items-center justify-center rounded-full border bg-background/80 font-mono text-[10px] font-medium tabular-nums shadow-xs backdrop-blur-sm",
              isError
                ? "border-destructive/40 text-destructive"
                : running
                  ? "border-foreground/25 text-foreground"
                  : "border-border text-muted-foreground",
            )}
          >
            {step}
          </span>
          {connectBelow ? (
            <span
              aria-hidden="true"
              className={cn(
                "absolute top-[34px] left-1/2 w-px -translate-x-1/2 bg-border",
                nested ? "-bottom-4" : "-bottom-5",
              )}
            />
          ) : null}
        </div>
      ) : null}

      <Collapsible
        open={open}
        onOpenChange={setManualOpen}
        data-testid={`tool-card-${item.id}`}
        className={cn(
          "glass group/tool min-w-0 flex-1 overflow-hidden transition-colors",
          nested ? "rounded-lg" : "rounded-xl",
          isError ? "border-destructive/35" : running ? "border-foreground/20" : null,
        )}
      >
        <CollapsibleTrigger asChild>
          <button
            type="button"
            className={cn(
              "flex w-full items-center gap-2.5 text-left outline-none transition-colors hover:bg-accent/40 focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring/50",
              nested ? "px-2.5 py-2" : "px-3 py-2.5",
            )}
          >
            <span
              className={cn(
                "flex shrink-0 items-center justify-center rounded-lg border bg-muted/40",
                nested ? "size-6" : "size-7",
                isError
                  ? "border-destructive/30 text-destructive"
                  : isBrowser
                    ? "border-sky-500/25 bg-sky-500/10 text-sky-600 dark:text-sky-400"
                    : "text-foreground",
              )}
            >
              <ToolIcon className={nested ? "size-3" : "size-3.5"} />
            </span>
            <span className="flex min-w-0 flex-1 flex-col gap-0.5">
              <span className="flex min-w-0 items-center gap-2">
                <span className="shrink-0 font-mono text-xs font-semibold">{item.name}</span>
                <span
                  className={cn(
                    "min-w-0 flex-1 truncate font-mono text-xs",
                    isError ? "text-destructive/90" : "text-muted-foreground",
                  )}
                  title={summary}
                >
                  {summary}
                </span>
              </span>
            </span>
            {typeof item.durationMs === "number" ? (
              <span className="hidden shrink-0 font-mono text-[11px] tabular-nums text-muted-foreground sm:inline">
                {formatDuration(item.durationMs)}
              </span>
            ) : null}
            {running ? (
              <Loader2
                className="size-3.5 shrink-0 animate-spin text-muted-foreground"
                aria-label={subagentRunning ? "子 Agent 运行中" : "执行中"}
              />
            ) : isError ? (
              <CircleX className="size-3.5 shrink-0 text-destructive" aria-label="执行失败" />
            ) : (
              <CircleCheck className="size-3.5 shrink-0 text-emerald-600 dark:text-emerald-500" aria-label="已完成" />
            )}
            <ChevronDown
              className={cn(
                "size-3.5 shrink-0 text-muted-foreground transition-transform duration-200",
                open && "rotate-180",
              )}
            />
          </button>
        </CollapsibleTrigger>

        <ToolScreenshotStrip content={item.content} nested={nested} />

        {agentSummary && openSheet ? (
          <div className="flex items-center gap-1.5 border-t border-border/70 bg-muted/20 py-1.5 pr-1.5 pl-2.5 text-[11px] text-muted-foreground">
            <button
              type="button"
              onClick={openSheet}
              data-testid={`agent-open-${item.id}`}
              title={`${agentRowTitle} · 点击查看子 Agent 对话`}
              aria-label={`查看子 Agent 对话：${agentRowTitle}`}
              className="flex min-w-0 flex-1 items-center gap-1.5 rounded-md px-1 py-1 text-left outline-none transition-colors hover:bg-accent/60 hover:text-foreground focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring/50"
            >
              {running ? (
                <Loader2
                  className="size-3 shrink-0 animate-spin text-muted-foreground"
                  aria-label={subagentRunning ? "子 Agent 运行中" : "子 Agent 执行中"}
                />
              ) : (
                <Bot className="size-3 shrink-0" aria-hidden="true" />
              )}
              <span className="min-w-0 truncate">
                <span className="font-medium text-foreground/90">子 Agent</span>
                {agentSummary.agentType && agentSummary.agentType !== "agent" ? (
                  <span> · {agentSummary.agentType}</span>
                ) : null}
                {agentSummary.detail ? (
                  <span className="text-muted-foreground/80"> · {agentSummary.detail}</span>
                ) : null}
              </span>
              {agentSummary.thinking ? (
                <span className="inline-flex shrink-0 items-center gap-1 text-[10px] text-muted-foreground">
                  <span className="oxsy-dot" />
                  <span className="oxsy-dot" />
                  <span className="oxsy-dot" />
                </span>
              ) : null}
            </button>
            <Button
              type="button"
              variant="ghost"
              size="xs"
              onClick={openSheet}
              className="h-8 shrink-0 gap-1 px-2 text-[11px] font-normal text-muted-foreground hover:text-foreground"
              aria-label={`查看对话：${agentRowTitle}`}
            >
              <MessageSquare className="size-3" />
              查看对话
            </Button>
          </div>
        ) : null}

        <CollapsibleContent>
          <div className={cn("space-y-3 border-t", nested ? "px-2.5 py-2.5" : "px-3 py-3")}>
            <section className="space-y-1.5">
              <div className="flex items-center justify-between gap-2">
                <span className="flex items-center gap-1.5 text-[11px] font-medium text-muted-foreground">
                  输入
                  <span className="font-mono font-normal text-muted-foreground/70">{toolCategory}</span>
                </span>
                <CopyIconButton text={inputText} label="复制输入" />
              </div>
              <pre className="scrollbar-thin max-h-64 overflow-auto rounded-lg border bg-muted/35 p-3 font-mono text-[11.5px] leading-relaxed">
                {inputText}
              </pre>
            </section>

            <section className="space-y-1.5">
              <div className="flex items-center justify-between gap-2">
                <span className="flex items-center gap-1.5 text-[11px] font-medium text-muted-foreground">
                  结果
                  {isError ? (
                    <Badge variant="destructive" className="h-4 rounded-sm px-1.5 text-[10px]">
                      错误
                    </Badge>
                  ) : null}
                </span>
                {hasResult ? <CopyIconButton text={item.content ?? ""} label="复制结果" /> : null}
              </div>
              {hasResult ? (
                <pre
                  className={cn(
                    "scrollbar-thin max-h-80 overflow-auto rounded-lg border p-3 font-mono text-[11.5px] leading-relaxed break-words whitespace-pre-wrap",
                    isError ? "border-destructive/30 bg-destructive/5 text-destructive" : "bg-muted/35 text-foreground",
                  )}
                >
                  {item.content || "（无输出）"}
                </pre>
              ) : (
                <div className="flex items-center gap-2 rounded-lg border border-dashed bg-muted/20 px-3 py-2.5 text-xs text-muted-foreground">
                  {running ? (
                    <>
                      <Loader2 className="size-3.5 animate-spin" />
                      {subagentRunning ? "子 Agent 运行中，等待返回结果…" : "工具执行中，等待返回结果…"}
                    </>
                  ) : (
                    "（无输出）"
                  )}
                </div>
              )}
            </section>
          </div>
        </CollapsibleContent>
      </Collapsible>
    </div>
  );
}

export const ToolCallCard = React.memo(ToolCallCardInner);

function sameToolList(a: ToolItem[], b: ToolItem[]): boolean {
  if (a === b) return true;
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i += 1) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

export interface ToolChainProps {
  tools: ToolItem[];
  nested?: boolean;
  onOpenSubagent?: (id: string) => void;
  /** Live status of background subagent tasks keyed by launching `agent` tool call id. */
  subagentStatusByToolId?: Readonly<Record<string, SubagentStatus>>;
}

/** Vertical stepped tool-call chain: numbered steps, connector rail, parallel-batch tags. */
function ToolChainInner({ tools, nested = false, onOpenSubagent, subagentStatusByToolId }: ToolChainProps) {
  const parallelBatches = React.useMemo(() => getParallelBatches(tools), [tools]);
  const steps = React.useMemo(
    () =>
      tools.map((tool, index) => ({
        key: `${tool.id}-${index}`,
        tool,
        step: index + 1,
        connectBelow: index < tools.length - 1,
      })),
    [tools],
  );

  return (
    <div className="min-w-0">
      {!nested ? (
        <div className="mb-1.5 flex flex-wrap items-center gap-1.5 text-[11px] text-muted-foreground">
          <Workflow className="size-3.5 shrink-0" aria-hidden="true" />
          <span className="font-medium">调用链</span>
          <span className="tabular-nums text-muted-foreground/70">· {tools.length} 步</span>
          {parallelBatches.map((batch) => (
            <Badge
              key={batch.key}
              variant="outline"
              className="h-4 gap-1 rounded-sm border-dashed px-1.5 text-[10px] font-normal text-muted-foreground"
            >
              <GitFork className="size-2.5" aria-hidden="true" />
              并行 ×{batch.size}
            </Badge>
          ))}
        </div>
      ) : null}
      <div className={cn("relative flex min-w-0 flex-col", nested ? "gap-2" : "gap-2.5")}>
        {steps.map((entry) => (
          <ToolCallCard
            key={entry.key}
            item={entry.tool}
            step={entry.step}
            connectBelow={entry.connectBelow}
            nested={nested}
            onOpenSubagent={nested ? undefined : onOpenSubagent}
            subagentStatus={subagentStatusByToolId?.[entry.tool.id]}
          />
        ))}
      </div>
    </div>
  );
}

export const ToolChain = React.memo(ToolChainInner, (prev, next) => {
  if (
    prev.nested !== next.nested ||
    prev.onOpenSubagent !== next.onOpenSubagent ||
    prev.subagentStatusByToolId !== next.subagentStatusByToolId
  ) {
    return false;
  }
  return sameToolList(prev.tools, next.tools);
});
