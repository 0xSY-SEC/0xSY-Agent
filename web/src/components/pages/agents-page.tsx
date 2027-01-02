"use client";

import {
  BookOpen,
  Bot,
  Check,
  CircleAlert,
  Copy,
  Info,
  MessageSquarePlus,
  RefreshCw,
  Search,
  SearchX,
  ShieldCheck,
  Wrench,
  X,
} from "lucide-react";
import Link from "next/link";
import * as React from "react";
import { toast } from "sonner";
import { useAppStore } from "@/components/app-store";
import { ErrorState, PageContainer, PageHeader } from "@/components/page-chrome";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardFooter, CardHeader, CardTitle } from "@/components/ui/card";
import { Empty, EmptyContent, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from "@/components/ui/empty";
import { Input } from "@/components/ui/input";
import { Sheet, SheetClose, SheetContent, SheetDescription, SheetTitle } from "@/components/ui/sheet";
import { Skeleton } from "@/components/ui/skeleton";
import type { ToolInfo } from "@/lib/types";
import { cn, copyText } from "@/lib/utils";

interface BuiltinAgentMeta {
  label: string;
  toolMode: string;
  tools: string[];
  maxTurns: string;
  summary: string;
  backgroundDefault: boolean;
}

type AgentWithBuiltin = ToolInfo & { builtin?: boolean };

/** Metadata mirroring `src/agents/registry.rs` built-ins (display only; the API drives builtin status). */
const BUILTIN_AGENT_META: Record<string, BuiltinAgentMeta> = {
  "general-purpose": {
    label: "通用子 Agent",
    toolMode: "全部工具",
    tools: [],
    maxTurns: "跟随 subagent_max_turns 配置",
    summary: "适合复杂多步任务、大范围检索或会产生大量中间输出的独立工作；默认在后台运行。",
    backgroundDefault: true,
  },
  explore: {
    label: "只读检索 Agent",
    toolMode: "只读白名单（read / glob / grep）",
    tools: ["read", "glob", "grep"],
    maxTurns: "跟随 subagent_max_turns 配置",
    summary: "只读代码库检索：按模式找文件、正则搜代码并汇报路径与行号，无写入和 shell 权限；默认后台运行。",
    backgroundDefault: true,
  },
  research: {
    label: "Web 调研 Agent",
    toolMode: "调研工具白名单（无文件写入与 shell）",
    tools: [
      "web_search",
      "web_fetch",
      "browser",
      "traffic_query",
      "traffic_get",
      "traffic_replay",
      "traffic_annotate",
      "site_map",
      "read",
      "grep",
      "blackboard",
    ],
    maxTurns: "40 轮",
    summary: "多来源在线调研：深度检索、对比产品/框架、收集社区观点并输出带引用的调研报告；默认后台运行。",
    backgroundDefault: true,
  },
  "指挥": {
    label: "主控 Agent（指挥）",
    toolMode: "资产平台与协作工具白名单（无 shell）",
    tools: ["recon_platform", "blackboard", "update_topology", "read", "glob", "grep"],
    maxTurns: "50 轮",
    summary:
      "主控 Agent「指挥」：接入 0xSY Recon 资产平台，列项目/查 Scope、下发域名爆破/空间搜索/IP 段/端口扫描/JS 提取任务、等待或取消任务并拉取资产/站点/统计，把结果写入黑板/拓扑并汇报；默认后台运行，无 bash 权限。",
    backgroundDefault: true,
  },
  recon: {
    label: "攻击面测绘 Agent",
    toolMode: "测绘工具白名单（无 shell）",
    tools: [
      "browser",
      "web_fetch",
      "traffic_query",
      "traffic_get",
      "traffic_replay",
      "traffic_annotate",
      "site_map",
      "js_analyze",
      "blackboard",
      "read",
      "glob",
      "grep",
    ],
    maxTurns: "60 轮",
    summary:
      "攻击面测绘：从 JS/抓包提取接口与隐藏路径、识别前后端与 WAF 指纹、提取凭据候选与配置，并在授权 scope 内做限速探测与子域横向；默认后台运行，无 bash 权限。",
    backgroundDefault: true,
  },
};

/** Fallback for older backends that do not return the `builtin` flag. */
const FALLBACK_BUILTIN_AGENTS = new Set(["general-purpose", "explore", "research", "recon", "指挥"]);

type SourceFilter = "all" | "builtin" | "custom";

function isBuiltinAgent(agent: ToolInfo): boolean {
  const flag = (agent as AgentWithBuiltin).builtin;
  return typeof flag === "boolean" ? flag : FALLBACK_BUILTIN_AGENTS.has(agent.name);
}

function builtinAgentMeta(agent: ToolInfo): BuiltinAgentMeta | undefined {
  return isBuiltinAgent(agent) ? BUILTIN_AGENT_META[agent.name] : undefined;
}

function AgentDetailSheet({
  agent,
  open,
  onOpenChange,
}: {
  agent: ToolInfo | null;
  open: boolean;
  onOpenChange: (open: boolean) => void;
}) {
  const [copied, setCopied] = React.useState(false);
  const timerRef = React.useRef<number | null>(null);
  React.useEffect(
    () => () => {
      if (timerRef.current !== null) window.clearTimeout(timerRef.current);
    },
    [],
  );

  if (!agent) return null;
  const builtin = isBuiltinAgent(agent);
  const meta = builtinAgentMeta(agent);
  const invocation = JSON.stringify({ subagent_type: agent.name, prompt: "…", run_in_background: true }, null, 2);

  const handleCopy = async () => {
    const ok = await copyText(invocation);
    if (!ok) {
      toast.error("复制失败", { description: "无法访问剪贴板" });
      return;
    }
    setCopied(true);
    if (timerRef.current !== null) window.clearTimeout(timerRef.current);
    timerRef.current = window.setTimeout(() => setCopied(false), 1600);
    toast.success("已复制 agent 工具调用示例");
  };

  return (
    <Sheet open={open} onOpenChange={onOpenChange}>
      <SheetContent side="right" showCloseButton={false} className="flex w-full flex-col gap-0 p-0 sm:max-w-120">
        <div className="flex shrink-0 items-start gap-3 border-b px-4 py-4 md:px-5">
          <div className="flex size-icon-xl shrink-0 items-center justify-center rounded-md border bg-muted/40 text-foreground">
            <Bot className="size-icon" aria-hidden="true" />
          </div>
          <div className="min-w-0 flex-1 space-y-1">
            <div className="flex flex-wrap items-center gap-2">
              <SheetTitle className="min-w-0 truncate font-mono text-sm font-semibold" title={agent.name}>
                {agent.name}
              </SheetTitle>
              <Badge
                variant={builtin ? "default" : "outline"}
                className={cn("h-control-xs px-2 text-2xs font-normal", !builtin && "text-muted-foreground")}
              >
                {builtin ? "内置" : "自定义"}
              </Badge>
            </div>
            <SheetDescription className="text-xs text-muted-foreground">
              {meta
                ? `${meta.label} · 子 Agent`
                : builtin
                  ? "内置子 Agent（后端 AgentRegistry）"
                  : "子 Agent（后端 AgentRegistry）"}
            </SheetDescription>
          </div>
          <SheetClose asChild>
            <Button
              type="button"
              variant="ghost"
              size="icon-sm"
              aria-label="关闭 Agent 详情"
              title="关闭"
              className="shrink-0 text-muted-foreground hover:text-foreground"
            >
              <X className="size-icon" />
            </Button>
          </SheetClose>
        </div>

        <div className="scrollbar-thin min-h-0 flex-1 space-y-5 overflow-y-auto px-4 py-4 md:px-5">
          <section className="space-y-2">
            <h3 className="flex items-center gap-2 text-xs font-medium text-muted-foreground">
              <BookOpen className="size-icon" aria-hidden="true" />
              描述
            </h3>
            <p className="text-sm leading-relaxed text-foreground">{agent.description || "后端未提供描述"}</p>
            {meta ? <p className="text-xs leading-relaxed text-muted-foreground">{meta.summary}</p> : null}
          </section>

          <section className="space-y-2">
            <h3 className="flex items-center gap-2 text-xs font-medium text-muted-foreground">
              <Wrench className="size-icon" aria-hidden="true" />
              工具权限与限制
            </h3>
            {meta ? (
              <div className="space-y-2 rounded-md border bg-muted/25 p-3 text-xs">
                <div className="flex flex-wrap items-start gap-2">
                  <ShieldCheck
                    className="size-icon shrink-0 icon-first-line text-muted-foreground"
                    aria-hidden="true"
                  />
                  <span className="font-medium text-foreground">{meta.toolMode}</span>
                </div>
                {meta.tools.length > 0 ? (
                  <div className="flex flex-wrap gap-1">
                    {meta.tools.map((tool) => (
                      <code key={tool} className="rounded-xs border bg-muted/40 px-1 py-1 font-mono text-2xs">
                        {tool}
                      </code>
                    ))}
                  </div>
                ) : null}
                <div className="flex flex-wrap items-center gap-x-3 gap-y-1 border-t pt-2 text-muted-foreground">
                  <span>
                    最大轮次：<span className="text-foreground">{meta.maxTurns}</span>
                  </span>
                  <span>
                    默认运行方式：<span className="text-foreground">{meta.backgroundDefault ? "后台" : "同步"}</span>
                  </span>
                </div>
              </div>
            ) : builtin ? (
              <p className="rounded-md border border-dashed bg-muted/20 p-3 text-xs leading-relaxed text-muted-foreground">
                内置子 Agent 由后端注册；当前 <code className="font-mono">/api/meta</code>{" "}
                仅返回名称、描述与内置标记，未暴露工具白名单与 max_turns。
              </p>
            ) : (
              <p className="rounded-md border border-dashed bg-muted/20 p-3 text-xs leading-relaxed text-muted-foreground">
                自定义 Agent 由后端从用户/项目配置加载；当前 <code className="font-mono">/api/meta</code>{" "}
                仅返回名称与描述，未暴露 system prompt、工具白名单与 max_turns。
              </p>
            )}
          </section>

          <section className="space-y-2">
            <h3 className="flex items-center gap-2 text-xs font-medium text-muted-foreground">
              <Info className="size-icon" aria-hidden="true" />
              调用方式
            </h3>
            <div className="rounded-md border bg-muted/25 p-3">
              <div className="flex items-start justify-between gap-2">
                <div className="min-w-0 space-y-2">
                  <p className="text-xs font-medium text-foreground">让主 Agent 通过 agent 工具委派</p>
                  <pre className="overflow-x-auto font-mono text-2xs leading-relaxed text-muted-foreground">
                    {invocation}
                  </pre>
                </div>
                <Button
                  type="button"
                  variant="outline"
                  size="xs"
                  className="h-control-sm shrink-0 gap-1 px-2 text-2xs"
                  onClick={() => void handleCopy()}
                  data-testid="agent-detail-copy"
                >
                  {copied ? (
                    <Check className="size-icon text-emerald-600 dark:text-emerald-400" />
                  ) : (
                    <Copy className="size-icon" />
                  )}
                  复制
                </Button>
              </div>
              <p className="mt-2 border-t pt-2 text-2xs leading-relaxed text-muted-foreground">
                在对话里直接描述任务并指定「用 {agent.name} 子 Agent」即可；也可在 agent 工具参数中填写{" "}
                <code className="font-mono">subagent_type: "{agent.name}"</code>。
              </p>
            </div>
          </section>

          <div className="flex flex-wrap gap-2 border-t pt-4">
            <Button asChild size="sm" className="h-control gap-2 text-xs">
              <Link prefetch={false} href="/chat/">
                <MessageSquarePlus className="size-icon" />
                打开对话委派任务
              </Link>
            </Button>
            <Button asChild variant="outline" size="sm" className="h-control gap-2 text-xs">
              <Link prefetch={false} href="/tasks/">
                查看子 Agent 任务
              </Link>
            </Button>
          </div>
        </div>
      </SheetContent>
    </Sheet>
  );
}

export function AgentsPage() {
  const { meta, loading, metaError, metaErrorDetail, refreshMeta } = useAppStore();
  const agents = React.useMemo(() => meta?.agents ?? [], [meta?.agents]);
  const [query, setQuery] = React.useState("");
  const [sourceFilter, setSourceFilter] = React.useState<SourceFilter>("all");
  const [activeAgentName, setActiveAgentName] = React.useState<string | null>(null);
  const [copiedName, setCopiedName] = React.useState<string | null>(null);
  const copyTimerRef = React.useRef<number | null>(null);

  React.useEffect(
    () => () => {
      if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
    },
    [],
  );

  const builtinCount = React.useMemo(() => agents.filter(isBuiltinAgent).length, [agents]);
  const customCount = agents.length - builtinCount;
  const trimmedQuery = query.trim().toLowerCase();
  const filtered = React.useMemo(() => {
    return agents.filter((agent) => {
      if (sourceFilter === "builtin" && !isBuiltinAgent(agent)) return false;
      if (sourceFilter === "custom" && isBuiltinAgent(agent)) return false;
      if (!trimmedQuery) return true;
      return (
        agent.name.toLowerCase().includes(trimmedQuery) ||
        (agent.description ?? "").toLowerCase().includes(trimmedQuery) ||
        (builtinAgentMeta(agent)?.label ?? "").toLowerCase().includes(trimmedQuery)
      );
    });
  }, [agents, sourceFilter, trimmedQuery]);

  const activeAgent = activeAgentName ? (agents.find((agent) => agent.name === activeAgentName) ?? null) : null;
  const hasFilters = trimmedQuery !== "" || sourceFilter !== "all";

  const resetFilters = () => {
    setQuery("");
    setSourceFilter("all");
  };

  const handleQuickCopy = async (agent: ToolInfo) => {
    const ok = await copyText(`{"subagent_type":"${agent.name}","prompt":"…"}`);
    if (!ok) {
      toast.error("复制失败", { description: "无法访问剪贴板" });
      return;
    }
    setCopiedName(agent.name);
    toast.success("已复制委派参数", { description: `subagent_type: ${agent.name}` });
    if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
    copyTimerRef.current = window.setTimeout(() => setCopiedName(null), 1600);
  };

  const filterOptions: Array<{ value: SourceFilter; label: string; count: number }> = [
    { value: "all", label: "全部", count: agents.length },
    { value: "builtin", label: "内置", count: builtinCount },
    { value: "custom", label: "自定义", count: customCount },
  ];

  return (
    <PageContainer>
      <PageHeader
        title="Agents"
        description="可调度的子 Agent，主 Agent 可通过 agent 工具把子任务委派给它们。"
        badge={
          !loading && meta ? (
            <Badge variant="secondary" className="font-normal tabular-nums">
              共 {agents.length} 个
            </Badge>
          ) : null
        }
        actions={
          <Button type="button" variant="outline" size="sm" onClick={() => void refreshMeta()} disabled={loading}>
            <RefreshCw className={loading ? "animate-spin" : undefined} />
            刷新
          </Button>
        }
      />

      {metaError && agents.length > 0 ? (
        <div className="flex flex-col gap-2 rounded-lg border border-destructive/30 bg-destructive/5 px-4 py-3 text-xs text-muted-foreground sm:flex-row sm:items-center sm:justify-between">
          <span className="flex items-start gap-2">
            <CircleAlert className="size-icon shrink-0 icon-first-line text-destructive" />
            Agent 列表刷新失败{metaErrorDetail ? `：${metaErrorDetail}` : ""}（当前展示最近一次成功获取的结果）
          </span>
          <button
            type="button"
            onClick={() => void refreshMeta()}
            className="shrink-0 self-start font-medium text-foreground hover:underline sm:self-auto"
          >
            重试
          </button>
        </div>
      ) : null}

      {loading ? (
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-3">
          {[0, 1, 2].map((index) => (
            <Card key={index} className="gap-4 py-5">
              <CardHeader className="px-5">
                <div className="flex items-center gap-3">
                  <Skeleton className="size-icon-xl rounded-md" />
                  <div className="space-y-2">
                    <Skeleton className="h-4 w-28" />
                    <Skeleton className="h-3 w-14" />
                  </div>
                </div>
              </CardHeader>
              <CardContent className="space-y-2 px-5">
                <Skeleton className="h-4 w-full" />
                <Skeleton className="h-4 w-4/5" />
                <Skeleton className="h-4 w-2/3" />
              </CardContent>
            </Card>
          ))}
        </div>
      ) : metaError && !meta ? (
        <ErrorState
          title="无法加载 Agents 列表"
          description={metaErrorDetail || "请确认 0xSY Agent 后端（oxsy web）已启动，然后点击重试。"}
          onRetry={() => void refreshMeta()}
        />
      ) : agents.length === 0 ? (
        <Card className="py-0">
          <Empty className="p-10">
            <EmptyHeader>
              <EmptyMedia variant="icon">
                <Bot />
              </EmptyMedia>
              <EmptyTitle>暂无可用 Agents</EmptyTitle>
              <EmptyDescription>后端当前没有返回任何子 Agent 配置。</EmptyDescription>
            </EmptyHeader>
          </Empty>
        </Card>
      ) : (
        <>
          <div className="flex flex-wrap items-center gap-2" data-testid="agents-toolbar">
            <div className="relative min-w-45 flex-1 sm:max-w-xs">
              <Search
                className="pointer-events-none absolute top-1/2 left-3 size-icon -translate-y-1/2 text-muted-foreground"
                aria-hidden="true"
              />
              <Input
                value={query}
                onChange={(event) => setQuery(event.target.value)}
                placeholder="搜索 Agent 名称或描述…"
                aria-label="搜索 Agent"
                data-testid="agents-search"
                className="h-control-sm pr-8 pl-8 text-xs"
              />
              {query ? (
                <button
                  type="button"
                  onClick={() => setQuery("")}
                  aria-label="清空搜索"
                  className="absolute top-1/2 right-0 flex size-control-sm -translate-y-1/2 items-center justify-center rounded-sm text-muted-foreground hover:text-foreground"
                >
                  <X className="size-icon" />
                </button>
              ) : null}
            </div>
            {/* biome-ignore lint/a11y/useSemanticElements: compact segmented filter control wrapping buttons */}
            <div
              className="inline-flex items-center rounded-md border bg-muted/40 p-1"
              role="group"
              aria-label="按来源筛选 Agent"
            >
              {filterOptions.map((option) => {
                const selected = sourceFilter === option.value;
                return (
                  <button
                    key={option.value}
                    type="button"
                    aria-pressed={selected}
                    onClick={() => setSourceFilter(option.value)}
                    data-testid={`agents-source-${option.value}`}
                    className={cn(
                      "inline-flex h-control-xs items-center gap-1 rounded-sm px-3 text-xs font-medium transition-colors outline-none focus-visible:ring-2 focus-visible:ring-ring/40",
                      selected
                        ? "bg-background text-foreground shadow-xs"
                        : "text-muted-foreground hover:text-foreground",
                    )}
                  >
                    {option.label}
                    <span className="tabular-nums text-muted-foreground">{option.count}</span>
                  </button>
                );
              })}
            </div>
            <span className="text-xs text-muted-foreground tabular-nums">
              显示 {filtered.length} / {agents.length}
            </span>
            {hasFilters ? (
              <Button
                type="button"
                variant="ghost"
                size="sm"
                onClick={resetFilters}
                className="h-control-sm px-2 text-xs"
              >
                重置筛选
              </Button>
            ) : null}
          </div>

          {filtered.length === 0 ? (
            <Card className="py-0">
              <Empty className="p-8" data-testid="agents-empty-filtered">
                <EmptyHeader>
                  <EmptyMedia variant="icon">
                    <SearchX />
                  </EmptyMedia>
                  <EmptyTitle>没有匹配的 Agent</EmptyTitle>
                  <EmptyDescription>试试更短的关键词，或切换来源筛选条件。</EmptyDescription>
                </EmptyHeader>
                <EmptyContent className="items-center">
                  <Button type="button" variant="outline" size="sm" onClick={resetFilters}>
                    清除筛选条件
                  </Button>
                </EmptyContent>
              </Empty>
            </Card>
          ) : (
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-3" data-testid="agents-grid">
              {filtered.map((agent) => {
                const builtin = isBuiltinAgent(agent);
                const meta = builtinAgentMeta(agent);
                return (
                  <Card
                    key={agent.name}
                    className="gap-4 py-5 transition-colors hover:border-foreground/20"
                    data-testid={`agent-card-${agent.name}`}
                  >
                    <CardHeader className="px-5">
                      <div className="flex items-start gap-3">
                        <div className="flex size-icon-xl shrink-0 items-center justify-center rounded-md border bg-muted/40 text-foreground">
                          <Bot className="size-icon" />
                        </div>
                        <div className="min-w-0 flex-1 space-y-1">
                          <CardTitle className="truncate font-mono text-sm font-semibold" title={agent.name}>
                            {agent.name}
                          </CardTitle>
                          <CardDescription className="text-xs">
                            {meta ? `${meta.label} · 子 Agent` : builtin ? "内置子 Agent" : "子 Agent"}
                          </CardDescription>
                        </div>
                        <Badge
                          variant={builtin ? "default" : "outline"}
                          className={cn("shrink-0 text-2xs font-normal", !builtin && "text-muted-foreground")}
                        >
                          {builtin ? "内置" : "自定义"}
                        </Badge>
                      </div>
                    </CardHeader>
                    <CardContent className="flex-1 space-y-3 px-5">
                      <p className="line-clamp-3 text-sm leading-relaxed text-muted-foreground">
                        {agent.description || "暂无描述"}
                      </p>
                      <div className="flex flex-wrap items-center gap-2 text-2xs text-muted-foreground">
                        {meta ? (
                          <>
                            <span className="rounded-full border bg-muted/40 px-2 py-1">{meta.toolMode}</span>
                            <span className="rounded-full border bg-muted/40 px-2 py-1">{meta.maxTurns}</span>
                          </>
                        ) : builtin ? (
                          <span className="rounded-full border bg-muted/40 px-2 py-1">内置子 Agent</span>
                        ) : (
                          <span className="rounded-full border bg-muted/40 px-2 py-1">由后端配置定义</span>
                        )}
                      </div>
                    </CardContent>
                    <CardFooter className="flex-wrap gap-2 px-5 pt-0">
                      <Button
                        type="button"
                        size="sm"
                        className="h-control-sm flex-1 gap-2 text-xs"
                        onClick={() => setActiveAgentName(agent.name)}
                        data-testid={`agent-open-${agent.name}`}
                      >
                        <BookOpen className="size-icon" />
                        查看详情
                      </Button>
                      <Button
                        type="button"
                        variant="outline"
                        size="icon-sm"
                        className="size-control-sm"
                        onClick={() => void handleQuickCopy(agent)}
                        aria-label={`复制 ${agent.name} 的委派参数`}
                        title="复制 agent 工具委派参数"
                        data-testid={`agent-copy-${agent.name}`}
                      >
                        {copiedName === agent.name ? (
                          <Check className="text-emerald-600 dark:text-emerald-400" />
                        ) : (
                          <Copy />
                        )}
                      </Button>
                      <Button
                        asChild
                        variant="outline"
                        size="icon-sm"
                        className="size-control-sm"
                        title="打开对话委派任务"
                      >
                        <Link prefetch={false} href="/chat/" aria-label={`在对话中委派 ${agent.name}`}>
                          <MessageSquarePlus />
                        </Link>
                      </Button>
                    </CardFooter>
                  </Card>
                );
              })}
            </div>
          )}
        </>
      )}

      <AgentDetailSheet
        agent={activeAgent}
        open={activeAgent !== null}
        onOpenChange={(open) => {
          if (!open) setActiveAgentName(null);
        }}
      />
    </PageContainer>
  );
}
