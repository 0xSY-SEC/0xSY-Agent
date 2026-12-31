"use client";

import { ChevronDown, CircleAlert, Inbox, Loader2, RefreshCw } from "lucide-react";
import * as React from "react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Empty, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from "@/components/ui/empty";
import { Skeleton } from "@/components/ui/skeleton";
import { isStaleScopeError } from "@/lib/api-scope";
import {
  type AssetKind,
  type AssetRecord,
  type AssetsSummary,
  assetKindLabel,
  assetSourceLabel,
  isOutOfScopeAsset,
  listAssets,
} from "@/lib/assets";
import { formatDateTime } from "@/lib/format";
import { cn, errorMessage } from "@/lib/utils";
import { AssetTypeBadge } from "./asset-badges";

export interface AssetCategoryGroup {
  key: string;
  label: string;
  kinds: readonly AssetKind[];
}

export const ASSET_CATEGORY_GROUPS: readonly AssetCategoryGroup[] = [
  { key: "domains", label: "域名与子域名", kinds: ["domain", "subdomain"] },
  { key: "ip_ports", label: "IP 与端口", kinds: ["ip", "port_service"] },
  { key: "certificates", label: "证书", kinds: ["certificate"] },
  { key: "endpoints", label: "接口", kinds: ["endpoint"] },
  { key: "company_people", label: "企业与人员", kinds: ["company", "person"] },
  { key: "virtual_hosts", label: "虚拟主机", kinds: ["virtual_host"] },
  { key: "due_diligence", label: "尽职调查报告", kinds: ["due_diligence_report"] },
];

interface GroupState {
  items: AssetRecord[];
  total: number;
  loading: boolean;
  loaded: boolean;
  error: string | null;
}

export interface AssetCategoryViewProps {
  projectId: string;
  sessionId: string | null;
  summary: AssetsSummary | null;
  loading: boolean;
  error: string | null;
  onRetry: () => void;
  refreshNonce: number;
  hideOutOfScope: boolean;
  onSelect: (id: string) => void;
}

/** Grouped asset overview: each category shows its count and can expand into a table. */
export function AssetCategoryView({
  projectId,
  sessionId,
  summary,
  loading,
  error,
  onRetry,
  refreshNonce,
  hideOutOfScope,
  onSelect,
}: AssetCategoryViewProps) {
  const [expanded, setExpanded] = React.useState<Record<string, boolean>>({});
  const [groups, setGroups] = React.useState<Record<string, GroupState>>({});
  const seqRef = React.useRef<Record<string, number>>({});
  const expandedRef = React.useRef(expanded);
  expandedRef.current = expanded;
  const projectIdRef = React.useRef(projectId);
  projectIdRef.current = projectId;
  const sessionIdRef = React.useRef<string | null>(sessionId);
  sessionIdRef.current = sessionId;

  // Project/session scope changed: drop previous-scope category rows/results immediately.
  // biome-ignore lint/correctness/useExhaustiveDependencies: projectId/sessionId are the scope triggers
  React.useEffect(() => {
    seqRef.current = {};
    expandedRef.current = {};
    setExpanded({});
    setGroups({});
  }, [projectId, sessionId]);

  const loadGroup = React.useCallback(
    async (key: string) => {
      const group = ASSET_CATEGORY_GROUPS.find((item) => item.key === key);
      if (!group) return;
      const seq = (seqRef.current[key] ?? 0) + 1;
      seqRef.current[key] = seq;
      setGroups((prev) => ({
        ...prev,
        [key]: {
          items: prev[key]?.items ?? [],
          total: prev[key]?.total ?? 0,
          loading: true,
          loaded: false,
          error: null,
        },
      }));
      try {
        const results = await Promise.all(
          group.kinds.map((kind) =>
            listAssets({
              kind,
              project_id: projectId,
              session_id: sessionId,
              offset: 0,
              limit: 100,
            }),
          ),
        );
        if (seqRef.current[key] !== seq) return;
        const items = results.flatMap((result) => result.items);
        const total = results.reduce((sum, result) => sum + result.total, 0);
        setGroups((prev) => ({
          ...prev,
          [key]: { items, total, loading: false, loaded: true, error: null },
        }));
      } catch (err) {
        if (seqRef.current[key] !== seq) return;
        // 403 for a superseded project/session scope (scope switched while loading): drop silently.
        if (
          isStaleScopeError(
            err,
            { projectId, sessionId },
            { projectId: projectIdRef.current, sessionId: sessionIdRef.current },
          )
        ) {
          return;
        }
        setGroups((prev) => ({
          ...prev,
          [key]: {
            items: prev[key]?.items ?? [],
            total: prev[key]?.total ?? 0,
            loading: false,
            loaded: false,
            error: errorMessage(err),
          },
        }));
      }
    },
    [projectId, sessionId],
  );

  // Refresh already-expanded categories when the parent signals new data (SSE / full collect).
  // biome-ignore lint/correctness/useExhaustiveDependencies: refreshNonce is a deliberate refresh trigger
  React.useEffect(() => {
    for (const [key, open] of Object.entries(expandedRef.current)) {
      if (open) void loadGroup(key);
    }
  }, [refreshNonce, loadGroup]);

  const toggleGroup = (key: string) => {
    setExpanded((prev) => ({ ...prev, [key]: !prev[key] }));
    if (!expanded[key] && !groups[key]?.loaded && !groups[key]?.loading) {
      void loadGroup(key);
    }
  };

  if (loading && !summary) {
    return (
      <div className="space-y-2" role="status" aria-label="正在加载资产分类">
        {ASSET_CATEGORY_GROUPS.map((group) => (
          <Skeleton key={group.key} className="h-12 w-full rounded-md" />
        ))}
      </div>
    );
  }

  if (error && !summary) {
    return (
      <div
        className="flex flex-wrap items-center gap-2 rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-800 dark:text-amber-200"
        role="status"
        data-testid="asset-category-error"
      >
        <CircleAlert className="size-icon shrink-0" aria-hidden="true" />
        <span className="min-w-0 flex-1 break-words">资产分类统计加载失败：{error}</span>
        <Button type="button" variant="outline" size="xs" onClick={onRetry}>
          <RefreshCw className="size-icon" aria-hidden="true" />
          重试
        </Button>
      </div>
    );
  }

  if (!summary) return null;

  return (
    <div className="space-y-2" data-testid="asset-category-view">
      {error ? (
        <p className="flex items-center gap-1 text-2xs text-amber-700 dark:text-amber-300" role="status">
          <CircleAlert className="size-icon shrink-0" aria-hidden="true" />
          统计刷新失败，显示的是上次结果：{error}
        </p>
      ) : null}
      {ASSET_CATEGORY_GROUPS.map((group) => {
        const count = group.kinds.reduce((sum, kind) => sum + (summary.by_kind[kind] ?? 0), 0);
        const open = Boolean(expanded[group.key]);
        const state = groups[group.key];
        const visibleItems = (state?.items ?? []).filter((item) => !hideOutOfScope || !isOutOfScopeAsset(item));
        return (
          <div
            key={group.key}
            className="overflow-hidden rounded-md border border-border/60 bg-card/40"
            data-testid={`asset-category-${group.key}`}
          >
            <button
              type="button"
              onClick={() => toggleGroup(group.key)}
              aria-expanded={open}
              data-testid={`asset-category-toggle-${group.key}`}
              className="flex w-full items-center gap-2 px-3 py-3 text-left transition-colors hover:bg-accent/40 focus-visible:bg-accent/50 focus-visible:outline-none"
            >
              <ChevronDown
                className={cn("size-icon shrink-0 text-muted-foreground transition-transform", open && "rotate-180")}
                aria-hidden="true"
              />
              <span className="min-w-0 flex-1 truncate text-sm font-medium text-foreground">{group.label}</span>
              <Badge
                variant="secondary"
                className="shrink-0 font-mono text-2xs font-normal tabular-nums"
                data-testid={`asset-category-count-${group.key}`}
              >
                {count.toLocaleString("zh-CN")}
              </Badge>
            </button>
            {open ? (
              <div className="border-t border-border/50 px-3 py-2" data-testid={`asset-category-body-${group.key}`}>
                {state?.loading ? (
                  <div className="flex items-center gap-2 py-3 text-2xs text-muted-foreground" role="status">
                    <Loader2 className="size-icon animate-spin" aria-hidden="true" />
                    正在加载…
                  </div>
                ) : state?.error ? (
                  <div className="flex flex-wrap items-center gap-2 py-1 text-2xs text-destructive" role="alert">
                    <span className="min-w-0 flex-1 break-words">加载失败：{state.error}</span>
                    <Button
                      type="button"
                      variant="outline"
                      size="xs"
                      onClick={() => void loadGroup(group.key)}
                      className="h-control-xs text-2xs"
                    >
                      重试
                    </Button>
                  </div>
                ) : visibleItems.length === 0 ? (
                  <Empty className="gap-2 p-4 md:p-4" data-testid={`asset-category-empty-${group.key}`}>
                    <EmptyHeader className="max-w-full gap-1">
                      <EmptyMedia variant="icon" className="mb-1 size-icon-lg">
                        <Inbox className="size-icon" />
                      </EmptyMedia>
                      <EmptyTitle className="text-sm">该分类暂无资产</EmptyTitle>
                      <EmptyDescription className="text-xs leading-relaxed">
                        当前项目范围内还没有该分类的资产记录，可先执行资产收集或等待 Agent 写入结果。
                      </EmptyDescription>
                    </EmptyHeader>
                  </Empty>
                ) : (
                  <div className="space-y-2">
                    <div className="overflow-x-auto rounded-sm border border-border/50">
                      <table className="w-full text-left text-2xs">
                        <thead className="bg-muted/40 text-2xs text-muted-foreground">
                          <tr>
                            <th className="px-2 py-2 font-medium">类型</th>
                            <th className="px-2 py-2 font-medium">标识值</th>
                            <th className="px-2 py-2 font-medium">来源</th>
                            <th className="px-2 py-2 font-medium">最后更新</th>
                          </tr>
                        </thead>
                        <tbody>
                          {visibleItems.map((item) => (
                            <tr
                              key={item.id}
                              tabIndex={0}
                              onClick={() => onSelect(item.id)}
                              onKeyDown={(event) => {
                                if (event.key === "Enter" || event.key === " ") {
                                  event.preventDefault();
                                  onSelect(item.id);
                                }
                              }}
                              data-testid={`asset-category-row-${item.id}`}
                              className="cursor-pointer border-t border-border/50 align-top outline-none hover:bg-accent/50 focus-visible:bg-accent/60"
                            >
                              <td className="px-2 py-2 whitespace-nowrap">
                                <AssetTypeBadge kind={item.kind} />
                              </td>
                              <td className="max-w-[260px] px-2 py-2">
                                <span className="block truncate font-mono text-foreground" title={item.value}>
                                  {item.value}
                                </span>
                                <span className="flex flex-wrap items-center gap-1">
                                  {item.label && item.label !== item.value ? (
                                    <span className="truncate text-2xs text-muted-foreground">{item.label}</span>
                                  ) : null}
                                  {isOutOfScopeAsset(item) ? (
                                    <Badge
                                      variant="outline"
                                      className="border-dashed px-2 py-0 text-2xs font-normal text-muted-foreground"
                                    >
                                      已不在范围内
                                    </Badge>
                                  ) : null}
                                </span>
                              </td>
                              <td className="max-w-[180px] px-2 py-2">
                                <span
                                  className="block truncate text-muted-foreground"
                                  title={item.sources.map((s) => assetSourceLabel(s.source)).join("、")}
                                >
                                  {item.sources.length > 0
                                    ? item.sources.map((s) => assetSourceLabel(s.source)).join("、")
                                    : "—"}
                                </span>
                              </td>
                              <td className="px-2 py-2 font-mono whitespace-nowrap text-muted-foreground">
                                {item.last_seen ? formatDateTime(item.last_seen) : "—"}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                    {state && state.total > state.items.length ? (
                      <p className="text-2xs text-muted-foreground">
                        仅展示前 {state.items.length} 条，共 {state.total} 条。
                      </p>
                    ) : null}
                  </div>
                )}
              </div>
            ) : null}
          </div>
        );
      })}
    </div>
  );
}

/** Label for a kind inside category tables (kept for compatibility with callers). */
export function assetCategoryKindLabel(kind: AssetKind): string {
  return assetKindLabel(kind);
}
