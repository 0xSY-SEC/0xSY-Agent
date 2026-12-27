"use client";

import {
  BookOpen,
  Check,
  Copy,
  FolderGit2,
  MessageSquarePlus,
  Search,
  SearchX,
  Sparkles,
  Terminal,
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

interface BuiltinSkillMeta {
  label: string;
  allowedTools: string[];
  note: string;
}

/** Static hints for skills shipped inside the agent binary (`src/skills/registry.rs`). */
const BUILTIN_SKILL_META: Record<string, BuiltinSkillMeta> = {
  commit: {
    label: "Git 提交",
    allowedTools: ["bash"],
    note: "内置技能：检查当前改动并生成规范的 git commit。",
  },
  "web-research": {
    label: "Web 调研",
    allowedTools: [
      "web_search",
      "web_fetch",
      "browser",
      "traffic_query",
      "traffic_get",
      "traffic_replay",
      "traffic_annotate",
      "agent",
    ],
    note: "内置技能：多来源在线调研并整理带引用的结论。",
  },
};

type SourceFilter = "all" | "builtin" | "custom";

function isBuiltinSkill(skill: ToolInfo): boolean {
  return skill.name in BUILTIN_SKILL_META;
}

function skillSourceLabel(skill: ToolInfo): string {
  return isBuiltinSkill(skill) ? "内置" : "自定义";
}

function SkillDetailSheet({
  skill,
  open,
  onOpenChange,
}: {
  skill: ToolInfo | null;
  open: boolean;
  onOpenChange: (open: boolean) => void;
}) {
  const [copied, setCopied] = React.useState<"slash" | "tool" | null>(null);
  const timerRef = React.useRef<number | null>(null);
  React.useEffect(
    () => () => {
      if (timerRef.current !== null) window.clearTimeout(timerRef.current);
    },
    [],
  );

  if (!skill) return null;
  const builtin = BUILTIN_SKILL_META[skill.name];
  const slashCommand = `/${skill.name}`;
  const toolInput = JSON.stringify({ name: skill.name }, null, 2);

  const handleCopy = async (kind: "slash" | "tool", text: string) => {
    const ok = await copyText(text);
    if (!ok) {
      toast.error("复制失败", { description: "无法访问剪贴板" });
      return;
    }
    setCopied(kind);
    if (timerRef.current !== null) window.clearTimeout(timerRef.current);
    timerRef.current = window.setTimeout(() => setCopied(null), 1600);
    toast.success(kind === "slash" ? "已复制斜杠命令" : "已复制 skill 工具参数");
  };

  return (
    <Sheet open={open} onOpenChange={onOpenChange}>
      <SheetContent side="right" showCloseButton={false} className="flex w-full flex-col gap-0 p-0 sm:max-w-[480px]">
        <div className="flex shrink-0 items-start gap-3 border-b px-4 py-3.5 md:px-5">
          <div className="mt-0.5 flex size-9 shrink-0 items-center justify-center rounded-xl border bg-muted/40 text-foreground">
            <Sparkles className="size-4" aria-hidden="true" />
          </div>
          <div className="min-w-0 flex-1 space-y-1">
            <div className="flex flex-wrap items-center gap-2">
              <SheetTitle className="min-w-0 truncate font-mono text-sm font-semibold" title={skill.name}>
                {skill.name}
              </SheetTitle>
              <Badge
                variant={builtin ? "default" : "outline"}
                className={cn("h-5 px-2 text-[10px] font-normal", !builtin && "text-muted-foreground")}
              >
                {builtin ? "内置" : "自定义"}
              </Badge>
            </div>
            <SheetDescription className="text-xs text-muted-foreground">
              {builtin?.label ? `${builtin.label} · 技能包` : "技能包（来自后端 SkillRegistry）"}
            </SheetDescription>
          </div>
          <SheetClose asChild>
            <Button
              type="button"
              variant="ghost"
              size="icon-sm"
              aria-label="关闭技能详情"
              title="关闭"
              className="-mt-1 -mr-1 shrink-0 text-muted-foreground hover:text-foreground"
            >
              <X className="size-4" />
            </Button>
          </SheetClose>
        </div>

        <div className="scrollbar-thin min-h-0 flex-1 space-y-5 overflow-y-auto px-4 py-4 md:px-5">
          <section className="space-y-1.5">
            <h3 className="flex items-center gap-1.5 text-xs font-medium text-muted-foreground">
              <BookOpen className="size-3.5" aria-hidden="true" />
              描述
            </h3>
            <p className="text-sm leading-relaxed text-foreground">{skill.description || "后端未提供描述"}</p>
            {builtin ? <p className="text-xs leading-relaxed text-muted-foreground">{builtin.note}</p> : null}
          </section>

          <section className="space-y-1.5">
            <h3 className="flex items-center gap-1.5 text-xs font-medium text-muted-foreground">
              <Terminal className="size-3.5" aria-hidden="true" />
              使用方式
            </h3>
            <div className="space-y-2 rounded-lg border bg-muted/25 p-3 text-xs">
              <div className="flex items-center justify-between gap-2">
                <div className="min-w-0">
                  <p className="font-medium text-foreground">1. 斜杠命令（对话输入框）</p>
                  <code className="mt-1 block font-mono text-[11px] break-all text-muted-foreground">
                    {slashCommand} 你的补充说明
                  </code>
                </div>
                <Button
                  type="button"
                  variant="outline"
                  size="xs"
                  className="h-8 shrink-0 gap-1 px-2 text-[11px]"
                  onClick={() => void handleCopy("slash", slashCommand)}
                  data-testid="skill-detail-copy-slash"
                >
                  {copied === "slash" ? <Check className="size-3 text-emerald-600" /> : <Copy className="size-3" />}
                  复制
                </Button>
              </div>
              <div className="border-t pt-2">
                <div className="flex items-center justify-between gap-2">
                  <div className="min-w-0">
                    <p className="font-medium text-foreground">2. 让 Agent 调用 skill 工具</p>
                    <pre className="mt-1 overflow-x-auto font-mono text-[11px] leading-relaxed text-muted-foreground">
                      {toolInput}
                    </pre>
                  </div>
                  <Button
                    type="button"
                    variant="outline"
                    size="xs"
                    className="h-8 shrink-0 gap-1 px-2 text-[11px]"
                    onClick={() => void handleCopy("tool", toolInput)}
                    data-testid="skill-detail-copy-tool"
                  >
                    {copied === "tool" ? <Check className="size-3 text-emerald-600" /> : <Copy className="size-3" />}
                    复制
                  </Button>
                </div>
              </div>
            </div>
          </section>

          <section className="space-y-1.5">
            <h3 className="flex items-center gap-1.5 text-xs font-medium text-muted-foreground">
              <FolderGit2 className="size-3.5" aria-hidden="true" />
              来源与加载
            </h3>
            {builtin ? (
              <p className="text-xs leading-relaxed text-muted-foreground">
                内置技能，随 Agent 后端一同发布，无需额外文件。
                {builtin.allowedTools.length > 0 ? (
                  <>
                    {" "}
                    允许使用的工具：
                    <span className="mt-1 flex flex-wrap gap-1">
                      {builtin.allowedTools.map((tool) => (
                        <code key={tool} className="rounded border bg-muted/40 px-1 py-0.5 font-mono text-[10px]">
                          {tool}
                        </code>
                      ))}
                    </span>
                  </>
                ) : null}
              </p>
            ) : (
              <p className="text-xs leading-relaxed text-muted-foreground">
                自定义技能由后端从用户目录 <code className="font-mono">{"~/.0xsy/skills/**/SKILL.md"}</code> 或项目目录{" "}
                <code className="font-mono">{".0xsy/skills/**/SKILL.md"}</code> 加载。当前{" "}
                <code className="font-mono">/api/meta</code> 仅返回名称与描述，未暴露来源路径、正文及允许工具列表。
              </p>
            )}
          </section>

          <div className="flex flex-wrap gap-2 border-t pt-4">
            <Button asChild size="sm" className="h-9 gap-1.5 text-xs">
              <Link prefetch={false} href="/chat/">
                <MessageSquarePlus className="size-3.5" />
                打开对话使用
              </Link>
            </Button>
            <Button
              type="button"
              variant="outline"
              size="sm"
              className="h-9 gap-1.5 text-xs"
              onClick={() => void handleCopy("slash", slashCommand)}
            >
              {copied === "slash" ? <Check className="size-3.5 text-emerald-600" /> : <Copy className="size-3.5" />}
              复制 {slashCommand}
            </Button>
          </div>
        </div>
      </SheetContent>
    </Sheet>
  );
}

export function SkillsPage() {
  const { meta, loading, error, refreshMeta } = useAppStore();
  const skills = React.useMemo(() => meta?.skills ?? [], [meta?.skills]);
  const [query, setQuery] = React.useState("");
  const [sourceFilter, setSourceFilter] = React.useState<SourceFilter>("all");
  const [activeSkillName, setActiveSkillName] = React.useState<string | null>(null);
  const [copiedName, setCopiedName] = React.useState<string | null>(null);
  const copyTimerRef = React.useRef<number | null>(null);

  React.useEffect(
    () => () => {
      if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
    },
    [],
  );

  const builtinCount = React.useMemo(() => skills.filter(isBuiltinSkill).length, [skills]);
  const customCount = skills.length - builtinCount;
  const trimmedQuery = query.trim().toLowerCase();
  const filtered = React.useMemo(() => {
    return skills.filter((skill) => {
      if (sourceFilter === "builtin" && !isBuiltinSkill(skill)) return false;
      if (sourceFilter === "custom" && isBuiltinSkill(skill)) return false;
      if (!trimmedQuery) return true;
      return (
        skill.name.toLowerCase().includes(trimmedQuery) ||
        (skill.description ?? "").toLowerCase().includes(trimmedQuery) ||
        (BUILTIN_SKILL_META[skill.name]?.label ?? "").toLowerCase().includes(trimmedQuery)
      );
    });
  }, [skills, sourceFilter, trimmedQuery]);

  const activeSkill = activeSkillName ? (skills.find((skill) => skill.name === activeSkillName) ?? null) : null;
  const hasFilters = trimmedQuery !== "" || sourceFilter !== "all";

  const resetFilters = () => {
    setQuery("");
    setSourceFilter("all");
  };

  const handleQuickCopy = async (skill: ToolInfo) => {
    const ok = await copyText(`/${skill.name}`);
    if (!ok) {
      toast.error("复制失败", { description: "无法访问剪贴板" });
      return;
    }
    setCopiedName(skill.name);
    toast.success("已复制斜杠命令", { description: `/${skill.name}（粘贴到对话输入框即可调用）` });
    if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
    copyTimerRef.current = window.setTimeout(() => setCopiedName(null), 1600);
  };

  const filterOptions: Array<{ value: SourceFilter; label: string; count: number }> = [
    { value: "all", label: "全部", count: skills.length },
    { value: "builtin", label: "内置", count: builtinCount },
    { value: "custom", label: "自定义", count: customCount },
  ];

  return (
    <PageContainer>
      <PageHeader
        title="技能"
        description="可复用的技能包。可在对话中用 /名称 斜杠命令直接调用，或让 Agent 通过 skill 工具按需加载。"
        badge={
          !loading && meta ? (
            <Badge variant="secondary" className="font-normal tabular-nums">
              共 {skills.length} 个
            </Badge>
          ) : null
        }
      />

      {loading ? (
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-3">
          {[0, 1].map((index) => (
            <Card key={index} className="gap-4 py-5">
              <CardHeader className="px-5">
                <div className="flex items-center gap-3">
                  <Skeleton className="size-9 rounded-lg" />
                  <div className="space-y-1.5">
                    <Skeleton className="h-4 w-24" />
                    <Skeleton className="h-3 w-14" />
                  </div>
                </div>
              </CardHeader>
              <CardContent className="space-y-2 px-5">
                <Skeleton className="h-3.5 w-full" />
                <Skeleton className="h-3.5 w-3/5" />
              </CardContent>
            </Card>
          ))}
        </div>
      ) : error && !meta ? (
        <ErrorState onRetry={() => void refreshMeta()} />
      ) : skills.length === 0 ? (
        <Card className="py-0">
          <Empty className="p-10">
            <EmptyHeader>
              <EmptyMedia variant="icon">
                <Sparkles />
              </EmptyMedia>
              <EmptyTitle>暂无可用技能</EmptyTitle>
              <EmptyDescription>
                后端当前没有返回任何技能。可在 ~/.0xsy/skills 或项目 .0xsy/skills 下添加 SKILL.md 后刷新。
              </EmptyDescription>
            </EmptyHeader>
          </Empty>
        </Card>
      ) : (
        <>
          <div className="flex flex-wrap items-center gap-2" data-testid="skills-toolbar">
            <div className="relative min-w-[180px] flex-1 sm:max-w-xs">
              <Search
                className="pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-muted-foreground"
                aria-hidden="true"
              />
              <Input
                value={query}
                onChange={(event) => setQuery(event.target.value)}
                placeholder="搜索技能名称或描述…"
                aria-label="搜索技能"
                data-testid="skills-search"
                className="h-8 pr-8 pl-8 text-xs"
              />
              {query ? (
                <button
                  type="button"
                  onClick={() => setQuery("")}
                  aria-label="清空搜索"
                  className="absolute top-1/2 right-1 -translate-y-1/2 rounded-sm p-1.5 text-muted-foreground hover:text-foreground"
                >
                  <X className="size-3.5" />
                </button>
              ) : null}
            </div>
            {/* biome-ignore lint/a11y/useSemanticElements: compact segmented filter control wrapping buttons */}
            <div
              className="inline-flex items-center rounded-lg border bg-muted/40 p-0.5"
              role="group"
              aria-label="按来源筛选技能"
            >
              {filterOptions.map((option) => {
                const selected = sourceFilter === option.value;
                return (
                  <button
                    key={option.value}
                    type="button"
                    aria-pressed={selected}
                    onClick={() => setSourceFilter(option.value)}
                    data-testid={`skills-source-${option.value}`}
                    className={cn(
                      "h-7 rounded-md px-2.5 text-xs font-medium transition-colors outline-none focus-visible:ring-2 focus-visible:ring-ring/40",
                      selected
                        ? "bg-background text-foreground shadow-xs"
                        : "text-muted-foreground hover:text-foreground",
                    )}
                  >
                    {option.label}
                    <span className="ml-1.5 tabular-nums text-muted-foreground">{option.count}</span>
                  </button>
                );
              })}
            </div>
            <span className="text-xs text-muted-foreground tabular-nums">
              显示 {filtered.length} / {skills.length}
            </span>
            {hasFilters ? (
              <Button type="button" variant="ghost" size="sm" onClick={resetFilters} className="h-8 px-2 text-xs">
                重置筛选
              </Button>
            ) : null}
          </div>

          {filtered.length === 0 ? (
            <Card className="py-0">
              <Empty className="p-8" data-testid="skills-empty-filtered">
                <EmptyHeader>
                  <EmptyMedia variant="icon">
                    <SearchX />
                  </EmptyMedia>
                  <EmptyTitle>没有匹配的技能</EmptyTitle>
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
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-3" data-testid="skills-grid">
              {filtered.map((skill) => {
                const builtin = BUILTIN_SKILL_META[skill.name];
                return (
                  <Card
                    key={skill.name}
                    className="gap-4 py-5 transition-colors hover:border-foreground/20"
                    data-testid={`skill-card-${skill.name}`}
                  >
                    <CardHeader className="px-5">
                      <div className="flex items-start gap-3">
                        <div className="flex size-9 shrink-0 items-center justify-center rounded-lg border bg-muted/40 text-foreground">
                          <Sparkles className="size-4" />
                        </div>
                        <div className="min-w-0 flex-1">
                          <CardTitle className="truncate font-mono text-sm font-semibold" title={skill.name}>
                            {skill.name}
                          </CardTitle>
                          <CardDescription className="mt-1 text-xs">
                            {builtin ? `${builtin.label} · 技能包` : "技能包"}
                          </CardDescription>
                        </div>
                        <Badge
                          variant={builtin ? "default" : "outline"}
                          className={cn("shrink-0 text-[11px] font-normal", !builtin && "text-muted-foreground")}
                        >
                          {skillSourceLabel(skill)}
                        </Badge>
                      </div>
                    </CardHeader>
                    <CardContent className="flex-1 px-5">
                      <p className="line-clamp-3 text-sm leading-relaxed text-muted-foreground">
                        {skill.description || "暂无描述"}
                      </p>
                      <div className="mt-3 flex flex-wrap items-center gap-1.5 text-[11px] text-muted-foreground">
                        <span className="rounded border bg-muted/40 px-1.5 py-0.5 font-mono">/{skill.name}</span>
                        <span>斜杠命令调用</span>
                      </div>
                    </CardContent>
                    <CardFooter className="flex-wrap gap-1.5 px-5 pt-0">
                      <Button
                        type="button"
                        size="sm"
                        className="h-8 flex-1 gap-1.5 text-xs"
                        onClick={() => setActiveSkillName(skill.name)}
                        data-testid={`skill-open-${skill.name}`}
                      >
                        <BookOpen className="size-3.5" />
                        查看详情
                      </Button>
                      <Button
                        type="button"
                        variant="outline"
                        size="icon-sm"
                        className="size-8"
                        onClick={() => void handleQuickCopy(skill)}
                        aria-label={`复制调用命令 /${skill.name}`}
                        title={`复制 /${skill.name}`}
                        data-testid={`skill-copy-${skill.name}`}
                      >
                        {copiedName === skill.name ? <Check className="text-emerald-600" /> : <Copy />}
                      </Button>
                      <Button asChild variant="outline" size="icon-sm" className="size-8" title="打开对话使用">
                        <Link prefetch={false} href="/chat/" aria-label={`在对话中使用 ${skill.name}`}>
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

      <SkillDetailSheet
        skill={activeSkill}
        open={activeSkill !== null}
        onOpenChange={(open) => {
          if (!open) setActiveSkillName(null);
        }}
      />
    </PageContainer>
  );
}
