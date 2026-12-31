"use client";

import {
  ArrowDown,
  ArrowUp,
  ArrowUpDown,
  ChevronLeft,
  ChevronRight,
  CircleAlert,
  ExternalLink,
  Loader2,
  RefreshCw,
} from "lucide-react";
import * as React from "react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Empty, EmptyContent, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from "@/components/ui/empty";
import { Skeleton } from "@/components/ui/skeleton";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { type AssetRecord, assetDisplayValue, assetKindLabel, isOutOfScopeAsset } from "@/lib/assets";
import { formatDateTime } from "@/lib/format";
import { cn } from "@/lib/utils";
import { AssetTypeBadge } from "./asset-badges";

type SortKey = "kind" | "value" | "source_count" | "first_seen" | "last_seen";
type SortDir = "asc" | "desc";

function shortId(id: string): string {
  return id.length > 10 ? `${id.slice(0, 10)}…` : id;
}

function compareAssets(a: AssetRecord, b: AssetRecord, key: SortKey, dir: SortDir): number {
  const mult = dir === "asc" ? 1 : -1;
  let cmp = 0;
  if (key === "kind") {
    cmp = assetKindLabel(a.kind).localeCompare(assetKindLabel(b.kind), "zh-CN");
  } else if (key === "value") {
    cmp = assetDisplayValue(a).localeCompare(assetDisplayValue(b), "zh-CN");
  } else if (key === "source_count") {
    cmp = a.sources.length - b.sources.length;
  } else {
    const aTime = a[key] ?? 0;
    const bTime = b[key] ?? 0;
    cmp = aTime - bTime;
  }
  if (cmp === 0) cmp = a.id.localeCompare(b.id);
  return cmp * mult;
}

export interface AssetTableProps {
  items: AssetRecord[];
  total: number;
  offset: number;
  limit: number;
  /** Any list request currently in flight. */
  loading: boolean;
  /** First load / new scope with no rows yet — shows skeleton rows. */
  initialLoading: boolean;
  error: { status: number; message: string } | null;
  hasFilters: boolean;
  projectNames: ReadonlyMap<string, string>;
  sessionTitles: ReadonlyMap<string, string>;
  onRetry: () => void;
  onResetFilters: () => void;
  onSelect: (id: string) => void;
  onOffsetChange: (offset: number) => void;
}

function SortableHead({
  label,
  column,
  sortKey,
  sortDir,
  onSort,
  className,
}: {
  label: string;
  column: SortKey;
  sortKey: SortKey;
  sortDir: SortDir;
  onSort: (key: SortKey) => void;
  className?: string;
}) {
  const active = sortKey === column;
  const Icon = active ? (sortDir === "asc" ? ArrowUp : ArrowDown) : ArrowUpDown;
  return (
    <TableHead className={className} aria-sort={active ? (sortDir === "asc" ? "ascending" : "descending") : "none"}>
      <button
        type="button"
        onClick={() => onSort(column)}
        title={`按${label}排序（当前页）`}
        className="inline-flex items-center gap-1 text-xs font-medium text-muted-foreground transition-colors hover:text-foreground"
      >
        {label}
        <Icon className={cn("size-icon", active ? "text-foreground" : "opacity-60")} aria-hidden="true" />
      </button>
    </TableHead>
  );
}

/** Asset list table: sortable current page, project/session labels, pagination and states. */
export function AssetTable({
  items,
  total,
  offset,
  limit,
  loading,
  initialLoading,
  error,
  hasFilters,
  projectNames,
  sessionTitles,
  onRetry,
  onResetFilters,
  onSelect,
  onOffsetChange,
}: AssetTableProps) {
  const [sortKey, setSortKey] = React.useState<SortKey>("last_seen");
  const [sortDir, setSortDir] = React.useState<SortDir>("desc");

  const handleSort = React.useCallback((key: SortKey) => {
    setSortKey((prevKey) => {
      if (prevKey === key) {
        setSortDir((dir) => (dir === "asc" ? "desc" : "asc"));
        return prevKey;
      }
      setSortDir(key === "value" || key === "kind" ? "asc" : "desc");
      return key;
    });
  }, []);

  const sortedItems = React.useMemo(
    () => [...items].sort((a, b) => compareAssets(a, b, sortKey, sortDir)),
    [items, sortKey, sortDir],
  );

  const pageStart = total > 0 && items.length > 0 ? offset + 1 : 0;
  const pageEnd = items.length > 0 ? offset + items.length : 0;
  const pageCount = Math.max(1, Math.ceil(total / Math.max(1, limit)));
  const currentPage = Math.min(pageCount, Math.floor(offset / Math.max(1, limit)) + 1);
  const canPrev = offset > 0 && !loading;
  const canNext = offset + items.length < total && !loading;

  return (
    <Card className="gap-0 overflow-hidden py-0" data-testid="asset-table-card">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b px-4 py-3">
        <div className="flex min-w-0 items-center gap-2">
          <h2 className="text-sm font-semibold">资产列表</h2>
          <span className="font-mono text-[11px] text-muted-foreground tabular-nums" data-testid="asset-table-total">
            {loading ? "…" : total.toLocaleString("zh-CN")} 条
          </span>
          {loading && items.length > 0 ? (
            <span className="inline-flex items-center gap-1 text-[11px] text-muted-foreground" role="status">
              <Loader2 className="size-icon animate-spin" aria-hidden="true" />
              刷新中…
            </span>
          ) : null}
        </div>
        <span className="text-[10px] text-muted-foreground">点击表头对当前页排序</span>
      </div>

      {error && items.length > 0 ? (
        <div
          className="flex flex-wrap items-center gap-2 border-b border-amber-500/30 bg-amber-500/10 px-4 py-2 text-[11px] text-amber-800 dark:text-amber-200"
          role="status"
          data-testid="asset-table-error-banner"
        >
          <CircleAlert className="size-icon shrink-0" aria-hidden="true" />
          <span className="min-w-0 flex-1 break-words">资产列表刷新失败：{error.message}（当前显示的是上次结果）</span>
          <Button type="button" variant="outline" size="xs" onClick={onRetry}>
            <RefreshCw className="size-icon" aria-hidden="true" />
            重试
          </Button>
        </div>
      ) : null}

      {(initialLoading || loading) && items.length === 0 && !error ? (
        <div className="space-y-2 p-4" role="status" aria-label="正在加载资产列表" data-testid="asset-table-loading">
          {["r1", "r2", "r3", "r4", "r5", "r6"].map((key) => (
            <Skeleton key={key} className="h-10 w-full rounded-md" />
          ))}
        </div>
      ) : error && items.length === 0 ? (
        <Empty className="p-8 md:p-10" data-testid="asset-table-error">
          <EmptyHeader>
            <EmptyMedia variant="icon">
              <CircleAlert />
            </EmptyMedia>
            <EmptyTitle>{error.status === 404 ? "资产接口暂不可用" : "加载资产列表失败"}</EmptyTitle>
            <EmptyDescription>
              {error.status === 404 ? `后端尚未提供 /api/assets 接口或接口不可用：${error.message}` : error.message}
            </EmptyDescription>
          </EmptyHeader>
          <EmptyContent className="items-center">
            <Button type="button" variant="outline" size="sm" onClick={onRetry}>
              <RefreshCw className="size-icon" aria-hidden="true" />
              重试
            </Button>
          </EmptyContent>
        </Empty>
      ) : items.length === 0 ? (
        <Empty className="p-8 md:p-10" data-testid="asset-table-empty">
          <EmptyHeader>
            <EmptyMedia variant="icon">
              <CircleAlert />
            </EmptyMedia>
            <EmptyTitle>{hasFilters ? "没有符合筛选条件的资产" : "暂无资产数据"}</EmptyTitle>
            <EmptyDescription>
              {hasFilters
                ? "当前类型 / 会话筛选下没有资产记录，可调整筛选条件后重试。"
                : "在上方启动域名收集，或让 Agent 使用资产查询 / 域名收集工具后，资产会实时出现在这里。"}
            </EmptyDescription>
          </EmptyHeader>
          {hasFilters ? (
            <EmptyContent className="items-center">
              <Button type="button" variant="outline" size="sm" onClick={onResetFilters}>
                重置筛选
              </Button>
            </EmptyContent>
          ) : null}
        </Empty>
      ) : (
        <Table data-testid="asset-table">
          <TableHeader>
            <TableRow>
              <SortableHead label="类型" column="kind" sortKey={sortKey} sortDir={sortDir} onSort={handleSort} />
              <SortableHead label="标识值" column="value" sortKey={sortKey} sortDir={sortDir} onSort={handleSort} />
              <TableHead className="hidden md:table-cell">
                <span className="text-xs font-medium text-muted-foreground">项目 / 会话</span>
              </TableHead>
              <SortableHead
                label="来源"
                column="source_count"
                sortKey={sortKey}
                sortDir={sortDir}
                onSort={handleSort}
                className="w-[72px]"
              />
              <SortableHead
                label="首次发现"
                column="first_seen"
                sortKey={sortKey}
                sortDir={sortDir}
                onSort={handleSort}
                className="hidden lg:table-cell"
              />
              <SortableHead
                label="最后更新"
                column="last_seen"
                sortKey={sortKey}
                sortDir={sortDir}
                onSort={handleSort}
                className="hidden sm:table-cell"
              />
              <TableHead className="w-[56px] text-right">
                <span className="sr-only">操作</span>
              </TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {sortedItems.map((item) => {
              const value = assetDisplayValue(item);
              const projectLabel = item.project_id
                ? (projectNames.get(item.project_id) ?? shortId(item.project_id))
                : "未归属";
              const sessionLabel = item.session_id
                ? (sessionTitles.get(item.session_id) ?? shortId(item.session_id))
                : "—";
              return (
                <TableRow
                  key={item.id}
                  data-testid={`asset-row-${item.id}`}
                  tabIndex={0}
                  className="cursor-pointer outline-none focus-visible:bg-accent/60"
                  onClick={() => onSelect(item.id)}
                  onKeyDown={(event) => {
                    if (event.key === "Enter" || event.key === " ") {
                      event.preventDefault();
                      onSelect(item.id);
                    }
                  }}
                >
                  <TableCell className="align-top py-2">
                    <AssetTypeBadge kind={item.kind} />
                  </TableCell>
                  <TableCell className="max-w-[320px] align-top py-2">
                    <span className="block truncate font-mono text-xs text-foreground" title={value}>
                      {value}
                    </span>
                    {isOutOfScopeAsset(item) ? (
                      <Badge
                        variant="outline"
                        className="mt-1 border-amber-500/30 bg-amber-500/10 px-1.5 py-0 text-[10px] font-normal text-amber-800 dark:text-amber-200"
                        data-testid={`asset-out-of-scope-${item.id}`}
                        title="该资产来自项目范围，但已不在项目当前授权范围内"
                      >
                        已不在范围内
                      </Badge>
                    ) : null}
                    {item.label ? (
                      <span className="block truncate text-[10px] text-muted-foreground" title={item.label}>
                        {item.label}
                      </span>
                    ) : null}
                  </TableCell>
                  <TableCell className="hidden max-w-[220px] align-top py-2 md:table-cell">
                    <div className="flex min-w-0 flex-col gap-1 text-[11px]">
                      <span className="flex min-w-0 items-center gap-1">
                        <span className="shrink-0 text-muted-foreground">项目</span>
                        <span className="truncate" title={item.project_id ?? "未归属"}>
                          {projectLabel}
                        </span>
                      </span>
                      <span className="flex min-w-0 items-center gap-1">
                        <span className="shrink-0 text-muted-foreground">会话</span>
                        <span className="truncate font-mono text-muted-foreground" title={item.session_id ?? undefined}>
                          {sessionLabel}
                        </span>
                      </span>
                    </div>
                  </TableCell>
                  <TableCell className="align-top py-2">
                    <span
                      className="inline-flex min-w-6 items-center justify-center rounded-full bg-muted px-2 font-mono text-[11px] text-muted-foreground tabular-nums"
                      title={`${item.sources.length} 条来源记录`}
                    >
                      {item.sources.length}
                    </span>
                  </TableCell>
                  <TableCell className="hidden align-top py-2 font-mono text-[11px] whitespace-nowrap text-muted-foreground lg:table-cell">
                    {item.first_seen ? formatDateTime(item.first_seen) : "—"}
                  </TableCell>
                  <TableCell className="hidden align-top py-2 font-mono text-[11px] whitespace-nowrap text-muted-foreground sm:table-cell">
                    {item.last_seen ? formatDateTime(item.last_seen) : "—"}
                  </TableCell>
                  <TableCell className="align-top py-2 text-right">
                    <Button
                      type="button"
                      variant="ghost"
                      size="icon-xs"
                      aria-label={`查看资产详情：${value}`}
                      title="查看资产详情"
                      data-testid={`asset-open-${item.id}`}
                      className="text-muted-foreground"
                      onClick={(event) => {
                        event.stopPropagation();
                        onSelect(item.id);
                      }}
                    >
                      <ExternalLink className="size-icon" aria-hidden="true" />
                    </Button>
                  </TableCell>
                </TableRow>
              );
            })}
          </TableBody>
        </Table>
      )}

      {total > 0 ? (
        <div
          className="flex flex-wrap items-center justify-between gap-2 border-t px-4 py-2 text-[11px] text-muted-foreground"
          data-testid="asset-pagination"
        >
          <span className="font-mono tabular-nums">
            第 {pageStart}-{pageEnd} 条 · 共 {total.toLocaleString("zh-CN")} 条 · 第 {currentPage}/{pageCount} 页
          </span>
          <div className="flex items-center gap-1">
            <Button
              type="button"
              variant="outline"
              size="xs"
              disabled={!canPrev}
              onClick={() => onOffsetChange(Math.max(0, offset - limit))}
              aria-label="上一页"
              data-testid="asset-page-prev"
              className="h-control-sm gap-1 text-[11px]"
            >
              <ChevronLeft className="size-icon" aria-hidden="true" />
              上一页
            </Button>
            <Button
              type="button"
              variant="outline"
              size="xs"
              disabled={!canNext}
              onClick={() => onOffsetChange(offset + limit)}
              aria-label="下一页"
              data-testid="asset-page-next"
              className="h-control-sm gap-1 text-[11px]"
            >
              下一页
              <ChevronRight className="size-icon" aria-hidden="true" />
            </Button>
          </div>
        </div>
      ) : null}
    </Card>
  );
}
