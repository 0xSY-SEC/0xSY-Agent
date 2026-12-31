"use client";

import { ChevronDown, CircleAlert, Loader2, RefreshCw, ShieldAlert } from "lucide-react";
import type { ReactNode } from "react";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Empty, EmptyContent, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from "@/components/ui/empty";
import { Skeleton } from "@/components/ui/skeleton";

export function InterceptsListShell({
  total,
  loadedCount,
  error,
  onRetry,
  children,
}: {
  total: number;
  loadedCount: number;
  error: string | null;
  onRetry: () => void;
  children: ReactNode;
}) {
  return (
    <Card className="gap-0 overflow-hidden py-0" data-testid="intercepts-list-card">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b px-4 py-2.5 text-[11px] text-muted-foreground">
        <span data-testid="intercepts-count">
          共 {total.toLocaleString("zh-CN")} 条拦截记录
          {loadedCount > 0 ? ` · 已加载 ${loadedCount.toLocaleString("zh-CN")} 条` : ""}
        </span>
        <span>按时间倒序 · 点击任意记录展开完整操作内容与审批详情</span>
      </div>

      {error && loadedCount > 0 ? (
        <div
          className="flex flex-wrap items-center gap-2 border-b border-amber-500/20 bg-amber-500/10 px-4 py-2 text-[11px] text-amber-800 dark:text-amber-200"
          role="status"
          data-testid="intercepts-inline-error"
        >
          <CircleAlert className="size-icon shrink-0" aria-hidden="true" />
          <span className="min-w-0 flex-1 break-words">刷新拦截记录失败，显示的是上次结果：{error}</span>
          <Button type="button" variant="outline" size="xs" onClick={onRetry} className="h-control-sm text-xs">
            重试
          </Button>
        </div>
      ) : null}

      <div className="scrollbar-thin max-h-[65vh] min-h-40 overflow-y-auto" data-testid="intercepts-scroll">
        {children}
      </div>
    </Card>
  );
}

export function InterceptsLoadingState() {
  return (
    <div className="space-y-3 px-4 py-4" role="status" aria-label="正在加载拦截记录">
      {[0, 1, 2, 3, 4].map((index) => (
        <div key={index} className="space-y-1.5">
          <div className="flex gap-2">
            <Skeleton className="h-4 w-32 rounded-sm" />
            <Skeleton className="h-4 w-12 rounded-sm" />
            <Skeleton className="h-4 w-16 rounded-sm" />
            <Skeleton className="h-4 w-14 rounded-sm" />
          </div>
          <Skeleton className="h-4 w-2/3 rounded-sm" />
          <Skeleton className="h-3 w-1/2 rounded-sm" />
        </div>
      ))}
    </div>
  );
}

export function InterceptsErrorState({ message, onRetry }: { message: string; onRetry: () => void }) {
  return (
    <Empty className="p-8 md:p-10" data-testid="intercepts-error">
      <EmptyHeader>
        <EmptyMedia variant="icon">
          <CircleAlert />
        </EmptyMedia>
        <EmptyTitle>加载拦截记录失败</EmptyTitle>
        <EmptyDescription>{message}</EmptyDescription>
      </EmptyHeader>
      <EmptyContent className="items-center">
        <Button
          type="button"
          variant="outline"
          size="sm"
          onClick={onRetry}
          data-testid="intercepts-retry-btn"
          className="h-control-sm gap-1 text-xs"
        >
          <RefreshCw className="size-icon" aria-hidden="true" />
          重试
        </Button>
      </EmptyContent>
    </Empty>
  );
}

export function InterceptsEmptyState({
  title,
  description,
  hasFilters,
  onReset,
}: {
  title: string;
  description: string;
  hasFilters: boolean;
  onReset: () => void;
}) {
  return (
    <Empty className="p-8 md:p-10" data-testid="intercepts-empty">
      <EmptyHeader>
        <EmptyMedia variant="icon">
          <ShieldAlert />
        </EmptyMedia>
        <EmptyTitle>{title}</EmptyTitle>
        <EmptyDescription>{description}</EmptyDescription>
      </EmptyHeader>
      {hasFilters ? (
        <EmptyContent className="items-center">
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={onReset}
            data-testid="intercepts-empty-reset"
            className="h-control-sm text-xs"
          >
            重置筛选
          </Button>
        </EmptyContent>
      ) : null}
    </Empty>
  );
}

export function InterceptsListFooter({
  hasMore,
  loadedCount,
  total,
  loadingMore,
  loadMoreError,
  onLoadMore,
}: {
  hasMore: boolean;
  loadedCount: number;
  total: number;
  loadingMore: boolean;
  loadMoreError: string | null;
  onLoadMore: () => void;
}) {
  if (!hasMore) {
    return (
      <div className="border-t px-4 py-2.5 text-center text-[11px] text-muted-foreground">
        已加载全部 {total.toLocaleString("zh-CN")} 条记录
      </div>
    );
  }
  return (
    <div className="flex flex-col items-center gap-2 border-t px-4 py-3">
      {loadMoreError ? (
        <p className="text-[11px] text-destructive" role="alert">
          加载更早记录失败：{loadMoreError}
        </p>
      ) : null}
      <Button
        type="button"
        variant="outline"
        size="sm"
        onClick={onLoadMore}
        disabled={loadingMore}
        data-testid="intercepts-load-more-btn"
        className="h-control-sm gap-1 text-xs"
      >
        {loadingMore ? (
          <Loader2 className="size-icon animate-spin" aria-hidden="true" />
        ) : (
          <ChevronDown className="size-icon" aria-hidden="true" />
        )}
        {loadingMore ? "加载中…" : "加载更早记录"}
      </Button>
      <span className="text-[10px] text-muted-foreground">
        已加载 {loadedCount.toLocaleString("zh-CN")} / {total.toLocaleString("zh-CN")} 条
      </span>
    </div>
  );
}
