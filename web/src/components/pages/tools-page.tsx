"use client";

import { Check, ChevronDown, Code2, Copy, Search, SearchX, Wrench, X } from "lucide-react";
import * as React from "react";
import { toast } from "sonner";
import { useAppStore } from "@/components/app-store";
import { ErrorState, PageContainer, PageHeader } from "@/components/page-chrome";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Empty, EmptyContent, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from "@/components/ui/empty";
import { Input } from "@/components/ui/input";
import { Skeleton } from "@/components/ui/skeleton";
import { toolVisual } from "@/lib/tool-meta";
import type { ToolInfo } from "@/lib/types";
import { cn, copyText } from "@/lib/utils";

type SortMode = "default" | "name" | "category";

function ToolRow({
  tool,
  expanded,
  copied,
  onToggle,
  onCopy,
}: {
  tool: ToolInfo;
  expanded: boolean;
  copied: boolean;
  onToggle: () => void;
  onCopy: () => void;
}) {
  const { icon: Icon, category } = toolVisual(tool.name);
  const detailId = `tool-detail-${tool.name}`;
  return (
    <div data-testid={`tool-row-${tool.name}`} className="border-b border-border/60 last:border-b-0">
      <div className="flex items-start gap-2 px-3 py-3 sm:px-5">
        <button
          type="button"
          onClick={onToggle}
          aria-expanded={expanded}
          aria-controls={detailId}
          data-testid={`tool-expand-${tool.name}`}
          className="flex min-w-0 flex-1 items-start gap-3 rounded-sm text-left outline-none focus-visible:ring-2 focus-visible:ring-ring/40"
          title={expanded ? "收起工具详情" : "展开工具详情与参数 Schema"}
        >
          <span className="flex size-icon-lg shrink-0 items-center justify-center rounded-md border bg-muted/40 text-foreground">
            <Icon className="size-icon" aria-hidden="true" />
          </span>
          <span className="flex min-w-0 flex-1 flex-col gap-1">
            <span className="flex flex-wrap items-center gap-2">
              <span className="truncate font-mono text-sm font-medium" title={tool.name}>
                {tool.name}
              </span>
              <Badge variant="outline" className="text-2xs font-normal text-muted-foreground">
                {category}
              </Badge>
            </span>
            <span
              className={cn(
                "block text-xs leading-relaxed break-words text-muted-foreground",
                !expanded && "line-clamp-1",
              )}
            >
              {tool.description || "暂无说明"}
            </span>
          </span>
          <ChevronDown
            className={cn(
              "size-icon shrink-0 icon-first-line text-muted-foreground transition-transform",
              expanded && "rotate-180",
            )}
            aria-hidden="true"
          />
        </button>
        <Button
          type="button"
          variant="ghost"
          size="icon-sm"
          className="size-control-sm shrink-0 text-muted-foreground hover:text-foreground"
          onClick={onCopy}
          aria-label={`复制工具名 ${tool.name}`}
          title="复制工具名"
          data-testid={`tool-copy-${tool.name}`}
        >
          {copied ? <Check className="text-emerald-600 dark:text-emerald-400" /> : <Copy />}
        </Button>
      </div>

      {expanded ? (
        <div id={detailId} className="space-y-3 border-t border-border/60 bg-muted/20 px-3 py-3 sm:px-5">
          <section className="space-y-1">
            <h3 className="text-2xs font-medium text-muted-foreground">完整说明</h3>
            <p className="text-xs leading-relaxed break-words whitespace-pre-wrap text-foreground">
              {tool.description || "暂无说明"}
            </p>
          </section>
          <section className="space-y-1">
            <h3 className="flex items-center gap-2 text-2xs font-medium text-muted-foreground">
              <Code2 className="size-icon" aria-hidden="true" />
              参数 Schema
            </h3>
            <div className="rounded-md border border-dashed bg-background/60 px-3 py-2 text-xs leading-relaxed text-muted-foreground">
              参数 Schema 可由此处查看
              <span className="font-medium text-foreground">
                （当前后端 /api/meta 仅返回 name 与 description，未暴露 input schema）
              </span>
              。调用时由模型按工具定义传入 JSON 参数；MCP 外部工具的说明可在「MCP 服务器」页查看。
            </div>
          </section>
          <div className="flex flex-wrap items-center gap-2 text-2xs text-muted-foreground">
            <span>分类：</span>
            <span className="text-foreground">{category}</span>
            <span className="text-muted-foreground/50">·</span>
            <span>调用方式：Agent 在对话中自动选择工具调用，或指定「使用 {tool.name} 工具」。</span>
          </div>
        </div>
      ) : null}
    </div>
  );
}

export function ToolsPage() {
  const { meta, loading, error, refreshMeta } = useAppStore();
  const tools = React.useMemo(() => meta?.tools ?? [], [meta?.tools]);
  const [query, setQuery] = React.useState("");
  const [category, setCategory] = React.useState<string>("all");
  const [sortMode, setSortMode] = React.useState<SortMode>("default");
  const [expandedName, setExpandedName] = React.useState<string | null>(null);
  const [copiedName, setCopiedName] = React.useState<string | null>(null);
  const copyTimerRef = React.useRef<number | null>(null);

  React.useEffect(
    () => () => {
      if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
    },
    [],
  );

  const categoryCounts = React.useMemo(() => {
    const map = new Map<string, number>();
    for (const tool of tools) {
      const { category: cat } = toolVisual(tool.name);
      map.set(cat, (map.get(cat) ?? 0) + 1);
    }
    return [...map.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0], "zh-CN"));
  }, [tools]);

  const trimmedQuery = query.trim().toLowerCase();
  const filtered = React.useMemo(() => {
    const list = tools.filter((tool) => {
      const { category: cat } = toolVisual(tool.name);
      if (category !== "all" && cat !== category) return false;
      if (!trimmedQuery) return true;
      return (
        tool.name.toLowerCase().includes(trimmedQuery) ||
        (tool.description ?? "").toLowerCase().includes(trimmedQuery) ||
        cat.toLowerCase().includes(trimmedQuery)
      );
    });
    if (sortMode === "name") return [...list].sort((a, b) => a.name.localeCompare(b.name));
    if (sortMode === "category") {
      return [...list].sort((a, b) => {
        const catA = toolVisual(a.name).category;
        const catB = toolVisual(b.name).category;
        return catA.localeCompare(catB, "zh-CN") || a.name.localeCompare(b.name);
      });
    }
    return list;
  }, [tools, category, trimmedQuery, sortMode]);

  const hasFilters = trimmedQuery !== "" || category !== "all" || sortMode !== "default";
  const resetFilters = () => {
    setQuery("");
    setCategory("all");
    setSortMode("default");
  };

  const handleCopy = async (tool: ToolInfo) => {
    const ok = await copyText(tool.name);
    if (!ok) {
      toast.error("复制失败", { description: "无法访问剪贴板" });
      return;
    }
    setCopiedName(tool.name);
    toast.success("已复制工具名", { description: tool.name });
    if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
    copyTimerRef.current = window.setTimeout(() => setCopiedName(null), 1600);
  };

  return (
    <PageContainer>
      <PageHeader
        title="工具"
        description="Agent 在当前环境中可以调用的全部工具。点击任意工具可展开完整说明与参数 Schema 区域。"
        badge={
          !loading && meta ? (
            <Badge variant="secondary" className="font-normal tabular-nums">
              共 {tools.length} 个
            </Badge>
          ) : null
        }
      />

      {loading ? (
        <Card className="gap-0 overflow-hidden py-0">
          <div className="space-y-4 p-5">
            {[0, 1, 2, 3, 4, 5].map((index) => (
              <div key={index} className="flex items-center gap-4">
                <Skeleton className="size-icon-lg shrink-0 rounded-md" />
                <Skeleton className="h-4 w-24 shrink-0" />
                <Skeleton className="h-4 w-14 shrink-0" />
                <Skeleton className="h-4 min-w-0 flex-1" />
              </div>
            ))}
          </div>
        </Card>
      ) : error && !meta ? (
        <ErrorState onRetry={() => void refreshMeta()} />
      ) : tools.length === 0 ? (
        <Card className="py-0">
          <Empty className="p-10">
            <EmptyHeader>
              <EmptyMedia variant="icon">
                <Wrench />
              </EmptyMedia>
              <EmptyTitle>暂无可用工具</EmptyTitle>
              <EmptyDescription>后端当前没有返回任何工具。</EmptyDescription>
            </EmptyHeader>
          </Empty>
        </Card>
      ) : (
        <>
          <div className="space-y-2" data-testid="tools-toolbar">
            <div className="flex flex-wrap items-center gap-2">
              <div className="relative min-w-45 flex-1 sm:max-w-xs">
                <Search
                  className="pointer-events-none absolute top-1/2 left-3 size-icon -translate-y-1/2 text-muted-foreground"
                  aria-hidden="true"
                />
                <Input
                  value={query}
                  onChange={(event) => setQuery(event.target.value)}
                  placeholder="搜索工具名、分类或说明…"
                  aria-label="搜索工具"
                  data-testid="tools-search"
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
              <select
                value={sortMode}
                onChange={(event) => setSortMode(event.target.value as SortMode)}
                aria-label="工具排序方式"
                data-testid="tools-sort"
                className="h-control-sm rounded-sm border bg-background px-2 text-xs text-foreground outline-none focus-visible:border-ring"
              >
                <option value="default">默认顺序</option>
                <option value="name">按名称 A→Z</option>
                <option value="category">按分类</option>
              </select>
              <span className="text-xs text-muted-foreground tabular-nums">
                显示 {filtered.length} / {tools.length}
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
            {/* biome-ignore lint/a11y/useSemanticElements: compact segmented filter control wrapping buttons */}
            <div className="flex flex-wrap items-center gap-2" role="group" aria-label="按分类筛选工具">
              <button
                type="button"
                aria-pressed={category === "all"}
                onClick={() => setCategory("all")}
                data-testid="tools-category-all"
                className={cn(
                  "inline-flex h-control-sm items-center gap-1 rounded-sm border px-2 text-2xs font-medium transition-colors outline-none focus-visible:ring-2 focus-visible:ring-ring/40",
                  category === "all"
                    ? "border-primary/40 bg-primary/10 text-primary"
                    : "border-border bg-background text-muted-foreground hover:bg-muted/60 hover:text-foreground",
                )}
              >
                全部
                <span className="tabular-nums text-muted-foreground">{tools.length}</span>
              </button>
              {categoryCounts.map(([cat, count]) => {
                const selected = category === cat;
                return (
                  <button
                    key={cat}
                    type="button"
                    aria-pressed={selected}
                    onClick={() => setCategory(cat)}
                    data-testid={`tools-category-${cat}`}
                    className={cn(
                      "inline-flex h-control-sm items-center gap-1 rounded-sm border px-2 text-2xs font-medium transition-colors outline-none focus-visible:ring-2 focus-visible:ring-ring/40",
                      selected
                        ? "border-primary/40 bg-primary/10 text-primary"
                        : "border-border bg-background text-muted-foreground hover:bg-muted/60 hover:text-foreground",
                    )}
                  >
                    {cat}
                    <span className="tabular-nums text-muted-foreground">{count}</span>
                  </button>
                );
              })}
            </div>
          </div>

          {filtered.length === 0 ? (
            <Card className="py-0">
              <Empty className="p-8" data-testid="tools-empty-filtered">
                <EmptyHeader>
                  <EmptyMedia variant="icon">
                    <SearchX />
                  </EmptyMedia>
                  <EmptyTitle>没有匹配的工具</EmptyTitle>
                  <EmptyDescription>试试更短的关键词，或切换分类筛选条件。</EmptyDescription>
                </EmptyHeader>
                <EmptyContent className="items-center">
                  <Button type="button" variant="outline" size="sm" onClick={resetFilters}>
                    清除筛选条件
                  </Button>
                </EmptyContent>
              </Empty>
            </Card>
          ) : (
            <Card className="gap-0 overflow-hidden py-0" data-testid="tools-list">
              {filtered.map((tool) => (
                <ToolRow
                  key={tool.name}
                  tool={tool}
                  expanded={expandedName === tool.name}
                  copied={copiedName === tool.name}
                  onToggle={() => setExpandedName((prev) => (prev === tool.name ? null : tool.name))}
                  onCopy={() => void handleCopy(tool)}
                />
              ))}
            </Card>
          )}
        </>
      )}
    </PageContainer>
  );
}
