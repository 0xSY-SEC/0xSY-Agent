"use client";

import {
  Bot,
  ChevronDown,
  CircleAlert,
  CircleX,
  FilePenLine,
  Globe,
  MessageSquare,
  Search,
  SquareTerminal,
  Wrench,
} from "lucide-react";
import * as React from "react";
import { Button } from "@/components/ui/button";
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/components/ui/collapsible";
import { useElapsedSeconds } from "@/hooks/use-ticker";
import { formatDuration, formatElapsed } from "@/lib/format";
import {
  getSubagentAgentType,
  getSubagentChildToolCount,
  getSubagentToolChain,
  hasChildTimeline,
  type SubagentStatus,
} from "@/lib/subagent";
import { describeTool, summarizeToolGroup, type ToolPhase } from "@/lib/tool-summary";
import type { SubagentChildren, ToolItem } from "@/lib/types";
import { cn, countChars } from "@/lib/utils";
import { DotWave, RollText, ShimmerLabel } from "./motion";
import { CopyIconButton, ToolDetailBody } from "./tool-detail";
import { ToolScreenshotStrip } from "./tool-screenshots";

export { CopyIconButton };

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

function lastRunningTool(tools: ToolItem[]): ToolItem | undefined {
  for (let i = tools.length - 1; i >= 0; i -= 1) {
    if (tools[i].status === "running") return tools[i];
  }
  return undefined;
}

function phaseIcon(phase: ToolPhase) {
  switch (phase) {
    case "exploring":
      return Search;
    case "making":
      return FilePenLine;
    case "running":
      return SquareTerminal;
    case "browser":
      return Globe;
    case "agent":
      return Bot;
    default:
      return Wrench;
  }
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
  /** Step index (kept for interface compatibility; Alma-style rows do not draw numbered badges). */
  step?: number;
  /** Kept for interface compatibility. */
  connectBelow?: boolean;
  /** Compact variant for nested subagent tool steps inside the subagent sheet. */
  nested?: boolean;
  /** Open the subagent conversation sheet for an `agent` tool call. */
  onOpenSubagent?: (id: string) => void;
  /** Live status of the background subagent task this agent tool launched (from the tasks snapshot). */
  subagentStatus?: SubagentStatus;
}

function ToolCallCardInner({ item, onOpenSubagent, subagentStatus }: ToolCallCardProps) {
  const isError = item.status === "error" || Boolean(item.isError);
  const subagentRunning = subagentStatus === "running" && item.status !== "running" && !isError;
  const running = item.status === "running" || subagentRunning;
  const info = describeTool(item, { running });
  const agentSummary = summarizeAgentRow(item, item.children);

  // Live errors auto-expand once. Any manual toggle wins afterwards.
  const [manualOpen, setManualOpen] = React.useState<boolean | null>(null);
  const prevStatusRef = React.useRef(item.status);
  React.useEffect(() => {
    const prev = prevStatusRef.current;
    prevStatusRef.current = item.status;
    if (item.live && item.status === "error" && prev !== "error") setManualOpen(true);
  }, [item.live, item.status]);

  const autoOpen = Boolean(item.live && item.status === "error");
  const open = manualOpen ?? autoOpen;

  const openSheet = onOpenSubagent ? () => onOpenSubagent(item.id) : undefined;
  const typeLabel = agentSummary?.agentType && agentSummary.agentType !== "agent" ? ` · ${agentSummary.agentType}` : "";
  const agentRowTitle = agentSummary
    ? `子 Agent${typeLabel}${agentSummary.detail ? ` · ${agentSummary.detail}` : ""}`
    : "";
  const fullTitle = `${info.verb} ${info.object}`;

  return (
    <Collapsible
      open={open}
      onOpenChange={setManualOpen}
      data-testid={`tool-card-${item.id}`}
      className="group/arow min-w-0"
    >
      <CollapsibleTrigger asChild>
        <button
          type="button"
          title={fullTitle}
          className="group/rowbtn -mx-1.5 flex w-[calc(100%+0.75rem)] items-center gap-1.5 rounded-md px-1.5 py-1 text-left outline-none transition-colors duration-150 hover:bg-muted/60 focus-visible:ring-2 focus-visible:ring-ring/40"
        >
          <span className="inline-flex size-3 shrink-0 items-center justify-center">
            {running ? (
              <span
                className="size-[5px] rounded-full bg-oxsy-amber animate-pulse motion-reduce:animate-none"
                style={{ animationDuration: "2s" }}
                role="status"
                aria-label={subagentRunning ? "子 Agent 运行中" : "执行中"}
              />
            ) : isError ? (
              <CircleX className="size-3 text-soft-red" aria-label="执行失败" />
            ) : null}
          </span>
          <span
            key={info.verb}
            className={cn(
              "oxsy-label-swap shrink-0 text-[12.5px] font-medium whitespace-nowrap",
              isError ? "text-soft-red" : "text-foreground/85",
            )}
          >
            {info.verb}
          </span>
          <span
            className={cn(
              "min-w-0 flex-1 truncate text-[11.5px] sm:text-[12px]",
              info.mono && "font-mono",
              isError ? "text-soft-red/85" : "text-muted-foreground",
            )}
          >
            {info.object || "…"}
          </span>
          {info.hasDiff ? (
            <span className="shrink-0 font-mono text-[11px] tabular-nums">
              {info.plus > 0 ? <span className="mr-1.5 text-soft-green">+{info.plus}</span> : null}
              {info.minus > 0 ? <span className="text-soft-red">-{info.minus}</span> : null}
            </span>
          ) : null}
          {typeof item.durationMs === "number" && !running ? (
            <span className="hidden shrink-0 font-mono text-[10.5px] tabular-nums text-muted-foreground/50 sm:inline">
              {formatDuration(item.durationMs)}
            </span>
          ) : null}
          <ChevronDown
            className={cn(
              "size-3 shrink-0 text-muted-foreground/50 transition-all duration-200 ease-out",
              open ? "rotate-180 opacity-100" : "opacity-0 group-hover/rowbtn:opacity-100",
            )}
            aria-hidden="true"
          />
        </button>
      </CollapsibleTrigger>

      <ToolScreenshotStrip content={item.content} nested />

      {agentSummary ? (
        <div className="ml-5 flex items-center gap-1 py-0.5 pr-1 text-[11px] text-muted-foreground">
          {openSheet ? (
            <button
              type="button"
              onClick={openSheet}
              data-testid={`agent-open-${item.id}`}
              title={`${agentRowTitle} · 点击查看子 Agent 对话`}
              aria-label={`查看子 Agent 对话：${agentRowTitle}`}
              className="flex min-w-0 flex-1 items-center gap-1.5 rounded-md px-1.5 py-1 text-left outline-none transition-colors duration-150 hover:bg-muted/50 hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring/40"
            >
              {running ? (
                <DotWave className="text-foreground/80" />
              ) : (
                <Bot className="size-3 shrink-0 text-muted-foreground/70" aria-hidden="true" />
              )}
              <span className="min-w-0 truncate">
                <span className="font-medium text-foreground/85">子 Agent</span>
                {agentSummary.agentType && agentSummary.agentType !== "agent" ? (
                  <span className="text-muted-foreground"> · {agentSummary.agentType}</span>
                ) : null}
                {agentSummary.detail ? (
                  <span className="text-muted-foreground/75"> · {agentSummary.detail}</span>
                ) : null}
              </span>
              {agentSummary.thinking ? <DotWave className="text-muted-foreground/60" /> : null}
            </button>
          ) : (
            <div className="flex min-w-0 flex-1 items-center gap-1.5 px-1.5 py-1">
              <Bot className="size-3 shrink-0 text-muted-foreground/70" aria-hidden="true" />
              <span className="min-w-0 truncate">{agentRowTitle}</span>
            </div>
          )}
          {openSheet ? (
            <Button
              type="button"
              variant="ghost"
              size="xs"
              onClick={openSheet}
              className="h-6 shrink-0 gap-1 rounded-md px-1.5 text-[11px] font-normal text-muted-foreground hover:text-foreground"
              aria-label={`查看对话：${agentRowTitle}`}
            >
              <MessageSquare className="size-3" aria-hidden="true" />
              查看对话
            </Button>
          ) : null}
        </div>
      ) : null}

      <CollapsibleContent className="oxsy-collapse">
        <div className="pt-1.5 pb-2.5 pl-5 pr-1">
          <ToolDetailBody item={item} />
        </div>
      </CollapsibleContent>
    </Collapsible>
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
  /** True when this chain is the trailing active chain of a running turn (Alma holdOpen). */
  live?: boolean;
}

function LiveSegmentLabel({ tools, liveSince }: { tools: ToolItem[]; liveSince: number | null }) {
  const elapsedSeconds = useElapsedSeconds(liveSince, liveSince !== null);
  const activeTool = lastRunningTool(tools) ?? tools[tools.length - 1];
  const info = describeTool(activeTool, { running: true });
  return (
    <span className="flex min-w-0 flex-1 items-center gap-2">
      <ShimmerLabel active={true} className="shrink-0 text-xs font-medium">
        {info.verb}
      </ShimmerLabel>
      <span className="min-w-0 flex-1 truncate text-xs text-muted-foreground">{info.object}</span>
      {liveSince !== null ? (
        <RollText
          text={formatElapsed(elapsedSeconds)}
          className="shrink-0 font-mono text-[11px] text-muted-foreground/65"
        />
      ) : null}
    </span>
  );
}

/** Alma ActivitySegment: one summary header line + a hairline rail of compact tool rows. */
function ToolChainInner({
  tools,
  nested = false,
  onOpenSubagent,
  subagentStatusByToolId,
  live = false,
}: ToolChainProps) {
  const parallelBatches = React.useMemo(() => getParallelBatches(tools), [tools]);
  const anyRunning = tools.some((t) => t.status === "running" || subagentStatusByToolId?.[t.id] === "running");
  const autoOpen = live || anyRunning;
  const [manualOpen, setManualOpen] = React.useState<boolean | null>(null);
  const open = manualOpen ?? autoOpen;

  const [liveSince, setLiveSince] = React.useState<number | null>(live ? Date.now() : null);
  React.useEffect(() => {
    if (live || anyRunning) {
      setLiveSince((prev) => prev ?? Date.now());
    } else {
      setLiveSince(null);
    }
  }, [live, anyRunning]);

  const steps = tools.map((tool, index) => ({
    key: `${tool.id}-${index}`,
    tool,
  }));

  // Single tool calls render as one row directly (no redundant wrapper header).
  if (tools.length === 1 && !nested) {
    const tool = tools[0];
    return (
      <div className="min-w-0">
        <ToolCallCard item={tool} onOpenSubagent={onOpenSubagent} subagentStatus={subagentStatusByToolId?.[tool.id]} />
      </div>
    );
  }

  // Inside the subagent sheet the user explicitly opened the conversation: show the rail directly.
  if (nested) {
    return (
      <div className="ml-1.5 flex min-w-0 flex-col gap-0.5 border-l border-border/60 py-0.5 pl-3">
        {steps.map((entry) => (
          <ToolCallCard
            key={entry.key}
            item={entry.tool}
            nested
            subagentStatus={subagentStatusByToolId?.[entry.tool.id]}
          />
        ))}
      </div>
    );
  }

  const activeTool = lastRunningTool(tools) ?? tools[tools.length - 1];
  const activeInfo = describeTool(activeTool, { running: live || activeTool.status === "running" });
  const HeaderIcon = live || anyRunning ? phaseIcon(activeInfo.phase) : Wrench;
  const { label: groupLabel, errorCount } = summarizeToolGroup(tools);

  return (
    <Collapsible open={open} onOpenChange={setManualOpen} className="group/seg min-w-0">
      <CollapsibleTrigger asChild>
        <button
          type="button"
          title={open ? "收起活动" : "展开活动"}
          className="-mx-1.5 flex h-7 w-[calc(100%+0.75rem)] items-center gap-2 rounded-md px-1.5 text-left outline-none transition-colors duration-150 hover:bg-muted/40 focus-visible:ring-2 focus-visible:ring-ring/40"
        >
          <HeaderIcon className="size-3.5 shrink-0 text-muted-foreground/75" aria-hidden="true" />
          {live ? (
            <LiveSegmentLabel tools={tools} liveSince={liveSince} />
          ) : (
            <span className="flex min-w-0 flex-1 items-center gap-2">
              <span className="min-w-0 flex-1 truncate text-xs font-medium text-muted-foreground transition-colors duration-150 group-hover/seg:text-foreground group-data-[state=open]/seg:text-foreground">
                {groupLabel}
              </span>
              {errorCount > 0 ? (
                <span className="inline-flex shrink-0 items-center gap-1 rounded-full bg-soft-red/10 px-1.5 py-0.5 text-[10px] font-medium text-soft-red">
                  <CircleAlert className="size-2.5" aria-hidden="true" />
                  {errorCount} 失败
                </span>
              ) : null}
              {parallelBatches.length > 0 ? (
                <span className="hidden shrink-0 text-[10.5px] text-muted-foreground/60 sm:inline">
                  并行 ×{Math.max(...parallelBatches.map((b) => b.size))}
                </span>
              ) : null}
            </span>
          )}
          <ChevronDown
            className={cn(
              "size-3 shrink-0 text-muted-foreground/55 transition-all duration-200 ease-out",
              open ? "rotate-180 opacity-100" : "opacity-0 group-hover/seg:opacity-100",
            )}
            aria-hidden="true"
          />
        </button>
      </CollapsibleTrigger>
      <CollapsibleContent className="oxsy-collapse">
        <div className="mt-1 mb-1.5 ml-[7px] flex flex-col gap-0.5 border-l border-border/70 py-1 pl-3">
          {steps.map((entry) => (
            <ToolCallCard
              key={entry.key}
              item={entry.tool}
              onOpenSubagent={onOpenSubagent}
              subagentStatus={subagentStatusByToolId?.[entry.tool.id]}
            />
          ))}
        </div>
      </CollapsibleContent>
    </Collapsible>
  );
}

export const ToolChain = React.memo(ToolChainInner, (prev, next) => {
  if (
    prev.nested !== next.nested ||
    prev.live !== next.live ||
    prev.onOpenSubagent !== next.onOpenSubagent ||
    prev.subagentStatusByToolId !== next.subagentStatusByToolId
  ) {
    return false;
  }
  return sameToolList(prev.tools, next.tools);
});
