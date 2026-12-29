"use client";

import {
  ChevronDown,
  ChevronLeft,
  ChevronRight,
  CircleAlert,
  Eye,
  FileCode2,
  Folder,
  FolderOpen,
  Globe,
  ListTree,
  Loader2,
  RefreshCw,
  Route,
  Send,
  Sparkles,
} from "lucide-react";
import * as React from "react";
import { Button } from "@/components/ui/button";
import {
  categoryTagBadgeClass,
  categoryTagLabel,
  fetchSitemapChildren,
  fetchSitemapTree,
  SITEMAP_RISK_KEYS,
  type SitemapCategoryFilter,
  type SitemapEndpointMeta,
  type SitemapNode,
  type SitemapRiskKey,
  type SitemapTreeEntry,
  type SitemapTreeResponse,
  type SitemapTreeSource,
} from "@/lib/sitemap";
import { formatByteSize } from "@/lib/sitemap-layout";
import type { AiTraceInfo } from "@/lib/sitemap-store";
import { statusColorClass } from "@/lib/traffic";
import { cn, errorMessage, isAbortError } from "@/lib/utils";

const TREE_PAGE_SIZE = 100;
const SCRIPT_PAGE_SIZE = 500;
const LIST_PAGE_SIZE = 100;
const MAX_TREE_DEPTH = 40;

const RISK_LABELS: Record<SitemapRiskKey, string> = {
  write: "写入",
  upload: "上传",
  export: "导出",
  auth: "鉴权",
  admin: "管理",
  read: "读取",
  other: "其他",
};

const RISK_CHIP_CLASS: Record<SitemapRiskKey, string> = {
  write: "border-red-500/30 bg-red-500/10 text-red-700 dark:text-red-300",
  upload: "border-orange-500/30 bg-orange-500/10 text-orange-700 dark:text-orange-300",
  export: "border-violet-500/30 bg-violet-500/10 text-violet-700 dark:text-violet-300",
  auth: "border-blue-500/30 bg-blue-500/10 text-blue-700 dark:text-blue-300",
  admin: "border-fuchsia-500/30 bg-fuchsia-500/10 text-fuchsia-700 dark:text-fuchsia-300",
  read: "border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300",
  other: "border-border bg-muted/60 text-muted-foreground",
};

export interface SitemapTreeSelectionProps {
  selectedIds: string[];
  onOpenDetail: (node: SitemapNode) => void;
  onToggleSelect: (node: SitemapNode) => void;
  onNodesLoaded?: (nodes: SitemapNode[]) => void;
  selectedCount?: number;
  sending?: boolean;
  onSendSelected?: () => void;
  onClearSelection?: () => void;
  showAiTrace?: boolean;
  aiTrace?: Record<string, AiTraceInfo>;
  overviewLoading?: boolean;
}

export interface SitemapTreeViewProps extends SitemapTreeSelectionProps {
  browserInstance: string;
  siteOrigin: string;
  query: string;
  onlyHidden: boolean;
  includeAssets: boolean;
  /** Resolved project scope forwarded to `/api/sitemap/tree|children` (`null` = all projects). */
  projectId?: string | null;
  refreshKey?: number | string;
  /** Hide third-party CDN scripts in the "按 JS 文件" tree (default true). */
  hideThirdParty?: boolean;
  /** Semantic endpoint tag filter forwarded to `/api/sitemap/tree|children` (`all` = no filter). */
  categoryTag?: SitemapCategoryFilter;
  /** Reports the active sub-view ("按目录" / "按 JS 文件") so the parent can show matching filters. */
  onTreeByChange?: (treeBy: "dir" | "js") => void;
}

export interface SitemapPathListProps extends SitemapTreeSelectionProps {
  browserInstance: string;
  siteOrigin: string;
  query: string;
  onlyHidden: boolean;
  includeAssets: boolean;
  /** Resolved project scope forwarded to `/api/sitemap/tree` (`null` = all projects). */
  projectId?: string | null;
  refreshKey?: number | string;
  /** Semantic endpoint tag filter forwarded to `/api/sitemap/tree` (`all` = no filter). */
  categoryTag?: SitemapCategoryFilter;
}

interface PageMeta {
  total: number;
  entryTotal: number;
  hiddenCount: number;
  offset: number;
  limit: number;
  hasMore: boolean;
  nextOffset: number;
  enabled: boolean;
}

interface TreeLevelPage {
  entries: SitemapTreeEntry[];
  meta: PageMeta;
}

interface ScriptsPage {
  nodes: SitemapNode[];
  total: number;
  offset: number;
  limit: number;
  hasMore: boolean;
  nextOffset: number;
}

function treeLevelKey(script: string | undefined, prefix: string): string {
  return `${script ?? ""}::${prefix}`;
}

function metaFromResponse(res: SitemapTreeResponse, entryCount: number): PageMeta {
  const fallbackNext = res.offset + entryCount;
  return {
    total: res.total,
    entryTotal: res.entry_total,
    hiddenCount: res.hidden_count,
    offset: res.offset,
    limit: res.limit,
    hasMore: res.has_more,
    nextOffset: res.next_offset > res.offset ? res.next_offset : fallbackNext,
    enabled: res.enabled,
  };
}

function mergeTreeEntries(existing: SitemapTreeEntry[], incoming: SitemapTreeEntry[]): SitemapTreeEntry[] {
  const indexByKey = new Map<string, number>();
  const out: SitemapTreeEntry[] = [];
  for (const entry of existing) {
    const key = `${entry.kind}|${entry.path}`;
    if (indexByKey.has(key)) continue;
    indexByKey.set(key, out.length);
    out.push(entry);
  }
  for (const entry of incoming) {
    const key = `${entry.kind}|${entry.path}`;
    const idx = indexByKey.get(key);
    if (idx === undefined) {
      indexByKey.set(key, out.length);
      out.push(entry);
    } else {
      out[idx] = entry;
    }
  }
  return out;
}

function mergeNodesById(existing: SitemapNode[], incoming: SitemapNode[]): SitemapNode[] {
  const seen = new Set<string>();
  const out: SitemapNode[] = [];
  for (const node of [...existing, ...incoming]) {
    if (!node?.id || seen.has(node.id)) continue;
    seen.add(node.id);
    out.push(node);
  }
  return out;
}

function riskEntries(entry: SitemapTreeEntry, max = 3): Array<{ key: SitemapRiskKey; count: number }> {
  const counts = entry.risk_counts;
  const ordered: SitemapRiskKey[] = [];
  const push = (key: SitemapRiskKey) => {
    if (!ordered.includes(key)) ordered.push(key);
  };
  if ((counts[entry.primary] ?? 0) > 0) push(entry.primary);
  const byCount = [...SITEMAP_RISK_KEYS].sort((a, b) => (counts[b] ?? 0) - (counts[a] ?? 0));
  for (const key of byCount) {
    if ((counts[key] ?? 0) <= 0) break;
    push(key);
  }
  return ordered.slice(0, max).map((key) => ({ key, count: counts[key] ?? 0 }));
}

function RiskChips({ entry, max = 3 }: { entry: SitemapTreeEntry; max?: number }) {
  const chips = riskEntries(entry, max);
  if (chips.length === 0) return null;
  return (
    <>
      {chips.map(({ key, count }, index) => (
        <span
          key={key}
          title={`${RISK_LABELS[key]}风险 ${count} 次`}
          className={cn(
            "rounded-full border px-2 py-1 font-mono text-[10px] leading-4",
            index === 0 ? "hidden @sm:inline" : index === 1 ? "hidden @[520px]:inline" : "hidden @[640px]:inline",
            RISK_CHIP_CLASS[key],
          )}
        >
          {RISK_LABELS[key]} {count}
        </span>
      ))}
    </>
  );
}

function loadMoreLabel(meta: PageMeta, loadedCount: number): string {
  const remaining = Math.max(0, meta.entryTotal - loadedCount);
  return remaining > 0 ? `还有 ${remaining} 项，点击加载更多` : "点击加载更多";
}

function scriptFileName(node: SitemapNode): string {
  const raw = node.url || node.label || node.id;
  const clean = raw.split("?")[0].split("#")[0];
  const parts = clean.split("/").filter(Boolean);
  const base = parts[parts.length - 1];
  if (base) return base;
  return node.label || raw;
}

function countTreeRows(
  pageKey: string,
  script: string | undefined,
  pagesMap: Record<string, TreeLevelPage>,
  expandedMap: Record<string, boolean>,
): number {
  const page = pagesMap[pageKey];
  if (!page) return 0;
  let total = page.entries.length;
  for (const entry of page.entries) {
    if (entry.kind !== "group" && !entry.has_children) continue;
    const childKey = treeLevelKey(script, entry.path);
    if (expandedMap[childKey]) total += countTreeRows(childKey, script, pagesMap, expandedMap);
  }
  return total;
}

function PanelMessage(props: {
  icon?: React.ReactNode;
  title: string;
  description?: string;
  testId?: string;
  children?: React.ReactNode;
}) {
  return (
    <div data-testid={props.testId} className="flex flex-col items-center justify-center gap-2 px-4 py-10 text-center">
      {props.icon}
      <p className="text-xs font-medium text-foreground">{props.title}</p>
      {props.description ? (
        <p className="max-w-xs text-[11px] leading-relaxed text-muted-foreground">{props.description}</p>
      ) : null}
      {props.children}
    </div>
  );
}

function SelectionBar(props: {
  count: number;
  sending?: boolean;
  onSend?: () => void;
  onClear?: () => void;
  sendTestId: string;
  clearTestId?: string;
}) {
  if (props.count <= 0) return null;
  return (
    <div className="flex shrink-0 items-center justify-between gap-2 border-t bg-primary/5 px-3 py-2 text-[11px]">
      <span className="text-muted-foreground">
        已选 <span className="font-semibold text-foreground">{props.count}</span> 个端点
      </span>
      <div className="flex items-center gap-2">
        {props.onClear ? (
          <button
            type="button"
            data-testid={props.clearTestId}
            onClick={props.onClear}
            className="inline-flex h-control-xs items-center rounded-sm px-2 text-muted-foreground transition-colors hover:bg-muted hover:text-foreground"
          >
            取消选择
          </button>
        ) : null}
        {props.onSend ? (
          <Button
            type="button"
            size="xs"
            className="h-control-xs gap-1 text-[11px]"
            disabled={props.sending}
            data-testid={props.sendTestId}
            onClick={props.onSend}
          >
            {props.sending ? <Loader2 className="size-icon shrink-0 animate-spin" /> : <Send className="size-icon" />}
            发给 AI（{props.count}）
          </Button>
        ) : null}
      </div>
    </div>
  );
}

interface TreeRowProps {
  entry: SitemapTreeEntry;
  depth: number;
  selected: boolean;
  expanded: boolean;
  loading: boolean;
  hideToggle?: boolean;
  trace?: AiTraceInfo | null;
  showAiTrace?: boolean;
  onToggle?: () => void;
  onActivate: (additive: boolean) => void;
  onToggleSelect: () => void;
}

/** Compact semantic tag + `base_inferred` markers shown next to endpoint paths. */
function EndpointTagBadges({ endpoint, className }: { endpoint: SitemapEndpointMeta | null; className?: string }) {
  if (!endpoint) return null;
  const showTag = endpoint.category_tag !== "other";
  if (!showTag && !endpoint.base_inferred) return null;
  return (
    <span className={cn("inline-flex shrink-0 items-center gap-1", className)}>
      {showTag ? (
        <span
          data-testid="sitemap-category-badge"
          data-category={endpoint.category_tag}
          title={`语义标签：${categoryTagLabel(endpoint.category_tag)} (${endpoint.category_tag})`}
          className={cn(
            "rounded-full border px-2 py-1 font-mono text-[9px] leading-4",
            categoryTagBadgeClass(endpoint.category_tag),
          )}
        >
          {categoryTagLabel(endpoint.category_tag)}
        </span>
      ) : null}
      {endpoint.base_inferred ? (
        <span
          data-testid="sitemap-base-inferred-badge"
          title="路径由 JS 中推断的 baseURL 拼接得到"
          className="rounded-full border border-dashed border-border px-2 py-1 font-mono text-[9px] leading-4 text-muted-foreground"
        >
          base 推断
        </span>
      ) : null}
    </span>
  );
}

function TreeRow(props: TreeRowProps) {
  const { entry } = props;
  const isGroup = entry.kind === "group";
  const canToggle = !props.hideToggle && (isGroup || entry.has_children);
  const node = entry.node;
  const hasCheckbox = entry.kind === "endpoint" && Boolean(node);
  const label = entry.name || entry.path || "(根)";
  const showPath = Boolean(entry.path && entry.path !== label && entry.path !== `/${label}`);
  const trace = props.showAiTrace ? props.trace : null;

  const handleKeyDown = (event: React.KeyboardEvent<HTMLDivElement>) => {
    if (event.target !== event.currentTarget) return;
    if (event.key !== "Enter" && event.key !== " ") return;
    event.preventDefault();
    props.onActivate(event.ctrlKey || event.metaKey);
  };

  return (
    // biome-ignore lint/a11y/useAriaPropsSupportedByRole: interactive tree row shows selected state
    // biome-ignore lint/a11y/useSemanticElements: row contains nested expand and checkbox buttons
    <div
      role="button"
      tabIndex={0}
      data-testid="sitemap-tree-row"
      data-path={entry.path}
      data-kind={entry.kind}
      data-depth={props.depth}
      data-category={!isGroup ? node?.endpoint?.category_tag : undefined}
      aria-expanded={canToggle ? props.expanded : undefined}
      aria-selected={hasCheckbox ? props.selected : undefined}
      onClick={(event) => {
        if ((event.target as HTMLElement).closest("button,input")) return;
        props.onActivate(event.ctrlKey || event.metaKey);
      }}
      onKeyDown={handleKeyDown}
      className={cn(
        "group flex h-control-sm cursor-pointer items-center gap-2 rounded-sm pr-2 text-xs transition-colors hover:bg-muted/60",
        props.selected && "bg-primary/10 ring-1 ring-primary/30 ring-inset hover:bg-primary/15",
      )}
      style={{ paddingLeft: props.depth * 16 + 4 }}
    >
      {canToggle ? (
        <button
          type="button"
          data-testid="sitemap-tree-toggle"
          aria-label={props.expanded ? "折叠目录" : "展开目录"}
          aria-expanded={props.expanded}
          title={props.expanded ? "折叠" : "展开"}
          onClick={(event) => {
            event.stopPropagation();
            props.onToggle?.();
          }}
          className="flex size-control-xs shrink-0 items-center justify-center rounded-sm text-muted-foreground transition-colors hover:bg-muted hover:text-foreground"
        >
          {props.loading ? (
            <Loader2 className="size-icon shrink-0 animate-spin" />
          ) : props.expanded ? (
            <ChevronDown className="size-icon" />
          ) : (
            <ChevronRight className="size-icon" />
          )}
        </button>
      ) : (
        <span className="size-control-xs shrink-0" />
      )}

      {hasCheckbox ? (
        <input
          type="checkbox"
          checked={props.selected}
          readOnly
          data-testid="sitemap-tree-row-check"
          aria-label={`选择 ${entry.path}`}
          onClick={(event) => {
            event.stopPropagation();
            props.onToggleSelect();
          }}
          className={cn(
            "size-icon shrink-0 cursor-pointer accent-primary transition-opacity",
            props.selected ? "opacity-100" : "opacity-0 group-hover:opacity-100 group-focus-visible:opacity-100",
          )}
        />
      ) : null}

      {isGroup ? (
        props.expanded ? (
          <FolderOpen className="size-icon shrink-0 text-amber-500" />
        ) : (
          <Folder className="size-icon shrink-0 text-amber-500" />
        )
      ) : (
        <Route className="size-icon shrink-0 text-violet-500" />
      )}

      <span className="flex min-w-0 flex-1 items-center gap-2">
        <span
          className={cn(
            "max-w-[58%] shrink-0 truncate font-medium text-foreground",
            !isGroup && "font-mono text-[11px]",
          )}
          title={label}
        >
          {label}
        </span>
        {showPath ? (
          <span className="min-w-0 truncate font-mono text-[10px] text-muted-foreground" title={entry.path}>
            {entry.path}
          </span>
        ) : null}
        {!isGroup ? (
          <EndpointTagBadges endpoint={node?.endpoint ?? null} className="hidden @[520px]:inline-flex" />
        ) : null}
      </span>

      <span className="flex min-w-0 shrink-0 items-center gap-1">
        {trace && trace.count > 0 ? (
          <span
            title={`AI 触达 ${trace.count} 次`}
            className="hidden items-center gap-1 rounded-full border border-amber-500/30 bg-amber-500/10 px-2 py-1 text-[10px] text-amber-700 @sm:inline-flex dark:text-amber-300"
          >
            <Sparkles className="size-icon shrink-0" />
            {trace.count}
          </span>
        ) : null}
        <RiskChips entry={entry} max={props.hideToggle ? 2 : 3} />
        {entry.count > 0 ? (
          <span
            className="rounded-full bg-muted px-2 py-1 font-mono text-[10px] tabular-nums text-foreground/80"
            title={`${entry.count} 条路径 · 已请求 ${entry.requested_count} · 隐藏 ${entry.hidden_count}`}
          >
            {entry.count}
          </span>
        ) : null}
        {entry.unauthorized_count > 0 ? (
          <span
            className="hidden rounded-full border border-red-500/30 bg-red-500/10 px-2 py-1 font-mono text-[10px] text-red-700 @[520px]:inline dark:text-red-300"
            title="401/403 未授权响应数"
          >
            401/403 {entry.unauthorized_count}
          </span>
        ) : null}
        {entry.hidden_count > 0 ? (
          <span
            className="hidden rounded-full border border-purple-500/30 bg-purple-500/10 px-2 py-1 font-mono text-[10px] text-purple-700 @[520px]:inline dark:text-purple-300"
            title="仅 JS 提取、尚未实际请求的入口"
          >
            隐藏 {entry.hidden_count}
          </span>
        ) : null}
      </span>
    </div>
  );
}

interface SearchFeed {
  entries: SitemapTreeEntry[];
  meta: PageMeta | null;
  loading: boolean;
  loadingMore: boolean;
  error: string | null;
  loadMoreError: string | null;
  loadMore: () => Promise<void>;
  retry: () => void;
}

function useFlatSearchFeed(args: {
  enabled: boolean;
  browserInstance: string;
  siteOrigin: string;
  query: string;
  source: SitemapTreeSource;
  includeAssets: boolean;
  projectId: string | null;
  categoryTag: SitemapCategoryFilter;
  refreshKey: number | string;
  limit: number;
}): SearchFeed {
  const {
    enabled,
    browserInstance,
    siteOrigin,
    query,
    source,
    includeAssets,
    projectId,
    categoryTag,
    refreshKey,
    limit,
  } = args;
  const [entries, setEntries] = React.useState<SitemapTreeEntry[]>([]);
  const [meta, setMeta] = React.useState<PageMeta | null>(null);
  const [loading, setLoading] = React.useState(false);
  const [loadingMore, setLoadingMore] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);
  const [loadMoreError, setLoadMoreError] = React.useState<string | null>(null);
  const [retryNonce, setRetryNonce] = React.useState(0);

  const genRef = React.useRef(0);
  const mountedRef = React.useRef(true);
  const metaRef = React.useRef<PageMeta | null>(null);
  const loadingMoreRef = React.useRef(false);

  React.useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      genRef.current += 1;
    };
  }, []);

  React.useEffect(() => {
    void refreshKey;
    void retryNonce;
    genRef.current += 1;
    const gen = genRef.current;
    loadingMoreRef.current = false;
    setLoadingMore(false);
    setLoadMoreError(null);
    if (!enabled || !browserInstance || !siteOrigin) {
      metaRef.current = null;
      setEntries([]);
      setMeta(null);
      setError(null);
      setLoading(false);
      return;
    }
    const controller = new AbortController();
    metaRef.current = null;
    setEntries([]);
    setMeta(null);
    setError(null);
    setLoading(true);
    fetchSitemapTree(
      {
        browser_instance: browserInstance,
        site: siteOrigin,
        prefix: "",
        q: query.trim() || undefined,
        flat: true,
        source,
        include_assets: includeAssets,
        project_id: projectId,
        offset: 0,
        limit,
        category_tag: categoryTag === "all" ? undefined : categoryTag,
      },
      controller.signal,
    )
      .then((res) => {
        if (!mountedRef.current || gen !== genRef.current || controller.signal.aborted) return;
        const nextMeta = metaFromResponse(res, res.entries.length);
        metaRef.current = nextMeta;
        setEntries(res.entries);
        setMeta(nextMeta);
      })
      .catch((err) => {
        if (!mountedRef.current || gen !== genRef.current || controller.signal.aborted || isAbortError(err)) return;
        setError(errorMessage(err));
      })
      .finally(() => {
        if (!mountedRef.current || gen !== genRef.current || controller.signal.aborted) return;
        setLoading(false);
      });
    return () => {
      controller.abort();
    };
  }, [
    enabled,
    browserInstance,
    siteOrigin,
    query,
    source,
    includeAssets,
    projectId,
    categoryTag,
    refreshKey,
    limit,
    retryNonce,
  ]);

  const loadMore = React.useCallback(async () => {
    const current = metaRef.current;
    if (!enabled || !browserInstance || !siteOrigin || !current?.hasMore || loadingMoreRef.current) return;
    const gen = genRef.current;
    loadingMoreRef.current = true;
    setLoadingMore(true);
    setLoadMoreError(null);
    try {
      const res = await fetchSitemapTree({
        browser_instance: browserInstance,
        site: siteOrigin,
        prefix: "",
        q: query.trim() || undefined,
        flat: true,
        source,
        include_assets: includeAssets,
        project_id: projectId,
        offset: current.nextOffset,
        limit,
        category_tag: categoryTag === "all" ? undefined : categoryTag,
      });
      if (!mountedRef.current || gen !== genRef.current) return;
      const nextMeta = metaFromResponse(res, res.entries.length);
      metaRef.current = nextMeta;
      setEntries((prev) => mergeTreeEntries(prev, res.entries));
      setMeta(nextMeta);
    } catch (err) {
      if (!mountedRef.current || gen !== genRef.current || isAbortError(err)) return;
      setLoadMoreError(errorMessage(err));
    } finally {
      if (gen === genRef.current) {
        loadingMoreRef.current = false;
        if (mountedRef.current) setLoadingMore(false);
      }
    }
  }, [enabled, browserInstance, siteOrigin, query, source, includeAssets, projectId, categoryTag, limit]);

  const retry = React.useCallback(() => {
    setRetryNonce((n) => n + 1);
  }, []);

  return { entries, meta, loading, loadingMore, error, loadMoreError, loadMore, retry };
}

function usePagedFlatFeed(args: {
  enabled: boolean;
  browserInstance: string;
  siteOrigin: string;
  query: string;
  source: SitemapTreeSource;
  includeAssets: boolean;
  projectId: string | null;
  categoryTag: SitemapCategoryFilter;
  refreshKey: number | string;
  offset: number;
  limit: number;
}) {
  const {
    enabled,
    browserInstance,
    siteOrigin,
    query,
    source,
    includeAssets,
    projectId,
    categoryTag,
    refreshKey,
    offset,
    limit,
  } = args;
  const [entries, setEntries] = React.useState<SitemapTreeEntry[]>([]);
  const [meta, setMeta] = React.useState<PageMeta | null>(null);
  const [loading, setLoading] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);
  const [retryNonce, setRetryNonce] = React.useState(0);
  const genRef = React.useRef(0);
  const mountedRef = React.useRef(true);

  React.useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      genRef.current += 1;
    };
  }, []);

  React.useEffect(() => {
    void refreshKey;
    void retryNonce;
    genRef.current += 1;
    const gen = genRef.current;
    if (!enabled || !browserInstance || !siteOrigin) {
      setEntries([]);
      setMeta(null);
      setError(null);
      setLoading(false);
      return;
    }
    const controller = new AbortController();
    setLoading(true);
    setError(null);
    setEntries([]);
    setMeta(null);
    fetchSitemapTree(
      {
        browser_instance: browserInstance,
        site: siteOrigin,
        prefix: "",
        q: query.trim() || undefined,
        flat: true,
        source,
        include_assets: includeAssets,
        project_id: projectId,
        offset,
        limit,
        category_tag: categoryTag === "all" ? undefined : categoryTag,
      },
      controller.signal,
    )
      .then((res) => {
        if (!mountedRef.current || gen !== genRef.current || controller.signal.aborted) return;
        setEntries(res.entries);
        setMeta(metaFromResponse(res, res.entries.length));
      })
      .catch((err) => {
        if (!mountedRef.current || gen !== genRef.current || controller.signal.aborted || isAbortError(err)) return;
        setError(errorMessage(err));
      })
      .finally(() => {
        if (!mountedRef.current || gen !== genRef.current || controller.signal.aborted) return;
        setLoading(false);
      });
    return () => {
      controller.abort();
    };
  }, [
    enabled,
    browserInstance,
    siteOrigin,
    query,
    source,
    includeAssets,
    projectId,
    categoryTag,
    refreshKey,
    offset,
    limit,
    retryNonce,
  ]);

  const retry = React.useCallback(() => {
    setRetryNonce((n) => n + 1);
  }, []);

  return { entries, meta, loading, error, retry };
}

export function SitemapTreeView(props: SitemapTreeViewProps) {
  const {
    browserInstance,
    siteOrigin,
    query,
    onlyHidden,
    includeAssets,
    hideThirdParty = true,
    projectId = null,
    categoryTag = "all",
    refreshKey = 0,
    selectedIds,
    onOpenDetail,
    onToggleSelect,
    onNodesLoaded,
    onTreeByChange,
    selectedCount = 0,
    sending = false,
    onSendSelected,
    onClearSelection,
    showAiTrace = false,
    aiTrace,
    overviewLoading = false,
  } = props;

  const source: SitemapTreeSource = onlyHidden ? "js_only" : "all";
  const trimmedQuery = query.trim();
  const queryActive = trimmedQuery.length > 0;

  const [treeBy, setTreeBy] = React.useState<"dir" | "js">("dir");
  const [pages, setPages] = React.useState<Record<string, TreeLevelPage>>({});
  const [expandedDirs, setExpandedDirs] = React.useState<Record<string, boolean>>({});
  const [expandedScripts, setExpandedScripts] = React.useState<Record<string, boolean>>({});
  const [loadingKeys, setLoadingKeys] = React.useState<Record<string, boolean>>({});
  const [errors, setErrors] = React.useState<Record<string, string>>({});
  const [scriptsPage, setScriptsPage] = React.useState<ScriptsPage | null>(null);
  const [scriptsLoading, setScriptsLoading] = React.useState(false);
  const [scriptsLoadingMore, setScriptsLoadingMore] = React.useState(false);
  const [scriptsError, setScriptsError] = React.useState<string | null>(null);

  React.useEffect(() => {
    onTreeByChange?.(treeBy);
  }, [treeBy, onTreeByChange]);

  const genRef = React.useRef(0);
  const mountedRef = React.useRef(true);
  const pagesRef = React.useRef<Record<string, TreeLevelPage>>({});
  const expandedDirsRef = React.useRef<Record<string, boolean>>({});
  const expandedScriptsRef = React.useRef<Record<string, boolean>>({});
  const loadingRef = React.useRef<Set<string>>(new Set());
  const controllersRef = React.useRef<Map<string, AbortController>>(new Map());
  const scriptsRef = React.useRef<ScriptsPage | null>(null);
  const scriptsLoadingRef = React.useRef(false);

  React.useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      genRef.current += 1;
      for (const controller of controllersRef.current.values()) controller.abort();
      controllersRef.current.clear();
      loadingRef.current.clear();
    };
  }, []);

  const reportNodeList = React.useCallback(
    (nodes: SitemapNode[]) => {
      if (!onNodesLoaded || nodes.length === 0) return;
      const usable = nodes.filter((node) => Boolean(node?.id) && node.kind !== "browser");
      if (usable.length > 0) onNodesLoaded(usable);
    },
    [onNodesLoaded],
  );

  const reportNodes = React.useCallback(
    (entries: SitemapTreeEntry[]) => {
      const nodes: SitemapNode[] = [];
      for (const entry of entries) {
        if (entry.node) nodes.push(entry.node);
      }
      reportNodeList(nodes);
    },
    [reportNodeList],
  );

  const updatePages = React.useCallback(
    (updater: (prev: Record<string, TreeLevelPage>) => Record<string, TreeLevelPage>) => {
      const next = updater(pagesRef.current);
      pagesRef.current = next;
      setPages(next);
    },
    [],
  );

  const loadLevel = React.useCallback(
    async (opts: { key: string; prefix: string; script?: string; append?: boolean }): Promise<void> => {
      const { key, prefix, script, append = false } = opts;
      if (!browserInstance || !siteOrigin) return;
      if (loadingRef.current.has(key)) return;
      if (!append && pagesRef.current[key]) return;
      const gen = genRef.current;
      const existing = pagesRef.current[key];
      const offset = append ? (existing?.meta.nextOffset ?? 0) : 0;
      const controller = new AbortController();
      controllersRef.current.set(key, controller);
      loadingRef.current.add(key);
      setLoadingKeys((prev) => ({ ...prev, [key]: true }));
      setErrors((prev) => {
        if (!(key in prev)) return prev;
        const next = { ...prev };
        delete next[key];
        return next;
      });
      try {
        const res = await fetchSitemapTree(
          {
            browser_instance: browserInstance,
            site: siteOrigin,
            prefix,
            script,
            flat: false,
            source,
            include_assets: includeAssets,
            project_id: projectId,
            offset,
            limit: TREE_PAGE_SIZE,
            category_tag: categoryTag === "all" ? undefined : categoryTag,
          },
          controller.signal,
        );
        if (!mountedRef.current || gen !== genRef.current || controller.signal.aborted) return;
        const prevPage = pagesRef.current[key];
        const entries = append && prevPage ? mergeTreeEntries(prevPage.entries, res.entries) : res.entries;
        const meta = metaFromResponse(res, entries.length);
        updatePages((prev) => ({ ...prev, [key]: { entries, meta } }));
        reportNodes(res.entries);
      } catch (err) {
        if (!mountedRef.current || gen !== genRef.current || controller.signal.aborted || isAbortError(err)) return;
        setErrors((prev) => ({ ...prev, [key]: errorMessage(err) }));
      } finally {
        if (gen === genRef.current) {
          loadingRef.current.delete(key);
          controllersRef.current.delete(key);
          if (mountedRef.current) {
            setLoadingKeys((prev) => {
              if (!prev[key]) return prev;
              const next = { ...prev };
              delete next[key];
              return next;
            });
          }
        }
      }
    },
    [browserInstance, siteOrigin, source, includeAssets, projectId, categoryTag, updatePages, reportNodes],
  );

  const loadScripts = React.useCallback(
    async (append: boolean): Promise<void> => {
      if (!browserInstance || !siteOrigin) return;
      if (scriptsLoadingRef.current) return;
      if (!append && scriptsRef.current) return;
      const gen = genRef.current;
      const existing = scriptsRef.current;
      const offset = append ? (existing?.nextOffset ?? 0) : 0;
      scriptsLoadingRef.current = true;
      if (append) setScriptsLoadingMore(true);
      else setScriptsLoading(true);
      setScriptsError(null);
      try {
        const res = await fetchSitemapChildren({
          parent_kind: "site",
          browser_instance: browserInstance,
          site: siteOrigin,
          view: "js",
          offset,
          limit: SCRIPT_PAGE_SIZE,
          source,
          include_assets: includeAssets,
          hide_third_party: hideThirdParty,
          project_id: projectId,
        });
        if (!mountedRef.current || gen !== genRef.current) return;
        const prev = scriptsRef.current;
        const nodes = append && prev ? mergeNodesById(prev.nodes, res.nodes) : res.nodes;
        const nextPage: ScriptsPage = {
          nodes,
          total: res.total,
          offset: res.offset,
          limit: res.limit,
          hasMore: res.has_more,
          // Use the received page's offset + page node count (not the accumulated merged list
          // length) when the backend omits next_offset, otherwise pagination skips items.
          nextOffset: res.next_offset > res.offset ? res.next_offset : res.offset + res.nodes.length,
        };
        scriptsRef.current = nextPage;
        setScriptsPage(nextPage);
        reportNodeList(res.nodes);
      } catch (err) {
        if (!mountedRef.current || gen !== genRef.current || isAbortError(err)) return;
        setScriptsError(errorMessage(err));
      } finally {
        if (gen === genRef.current) {
          scriptsLoadingRef.current = false;
          if (mountedRef.current) {
            setScriptsLoading(false);
            setScriptsLoadingMore(false);
          }
        }
      }
    },
    [browserInstance, siteOrigin, source, includeAssets, hideThirdParty, projectId, reportNodeList],
  );

  React.useEffect(() => {
    void refreshKey;
    genRef.current += 1;
    for (const controller of controllersRef.current.values()) controller.abort();
    controllersRef.current.clear();
    loadingRef.current.clear();
    pagesRef.current = {};
    expandedDirsRef.current = {};
    expandedScriptsRef.current = {};
    scriptsRef.current = null;
    scriptsLoadingRef.current = false;
    setPages({});
    setExpandedDirs({});
    setExpandedScripts({});
    setLoadingKeys({});
    setErrors({});
    setScriptsPage(null);
    setScriptsLoading(false);
    setScriptsLoadingMore(false);
    setScriptsError(null);
    if (!browserInstance || !siteOrigin) return;
    if (treeBy === "js") void loadScripts(false);
    else void loadLevel({ key: treeLevelKey(undefined, ""), prefix: "" });
  }, [browserInstance, siteOrigin, refreshKey, treeBy, loadLevel, loadScripts]);

  const searchFeed = useFlatSearchFeed({
    enabled: queryActive,
    browserInstance,
    siteOrigin,
    query: trimmedQuery,
    source,
    includeAssets,
    projectId,
    categoryTag,
    refreshKey,
    limit: TREE_PAGE_SIZE,
  });

  // Report loaded search entries so the detail panel and AI trace can resolve endpoint nodes.
  React.useEffect(() => {
    if (!queryActive || searchFeed.entries.length === 0) return;
    reportNodes(searchFeed.entries);
  }, [queryActive, searchFeed.entries, reportNodes]);

  const rootKey = treeLevelKey(undefined, "");
  const rootPage = pages[rootKey];
  const rootLoading = Boolean(loadingKeys[rootKey]);
  const rootError = errors[rootKey] ?? null;

  const scripts = React.useMemo(() => scriptsPage?.nodes ?? [], [scriptsPage]);
  const selectedSet = React.useMemo(() => new Set(selectedIds), [selectedIds]);

  const visibleTreeRows = React.useMemo(() => {
    if (treeBy === "js") {
      let total = scripts.length;
      for (const node of scripts) {
        if (expandedScripts[node.id]) {
          total += countTreeRows(treeLevelKey(node.id, ""), node.id, pages, expandedDirs);
        }
      }
      return total;
    }
    return countTreeRows(rootKey, undefined, pages, expandedDirs);
  }, [treeBy, scripts, expandedScripts, pages, expandedDirs, rootKey]);

  const toggleDir = (key: string, prefix: string, script: string | undefined) => {
    const open = !expandedDirsRef.current[key];
    const next = { ...expandedDirsRef.current, [key]: open };
    expandedDirsRef.current = next;
    setExpandedDirs(next);
    if (open && !pagesRef.current[key]) {
      void loadLevel({ key, prefix, script });
    }
  };

  const toggleScript = (node: SitemapNode) => {
    const open = !expandedScriptsRef.current[node.id];
    const next = { ...expandedScriptsRef.current, [node.id]: open };
    expandedScriptsRef.current = next;
    setExpandedScripts(next);
    if (open) {
      const key = treeLevelKey(node.id, "");
      if (!pagesRef.current[key]) {
        void loadLevel({ key, prefix: "", script: node.id });
      }
    }
  };

  const renderLevel = (key: string, prefix: string, script: string | undefined, depth: number): React.ReactNode[] => {
    if (depth > MAX_TREE_DEPTH) return [];
    const page = pages[key];
    const err = errors[key];
    const isLoading = Boolean(loadingKeys[key]);
    const out: React.ReactNode[] = [];

    if (!page) {
      if (isLoading) {
        out.push(
          <div
            key={`${key}|loading`}
            data-testid="sitemap-tree-loading"
            className="flex items-center gap-2 py-2 text-[11px] text-muted-foreground"
            style={{ paddingLeft: depth * 16 + 32 }}
          >
            <Loader2 className="size-icon shrink-0 animate-spin" />
            正在加载目录…
          </div>,
        );
      } else if (err) {
        out.push(
          <div
            key={`${key}|error`}
            className="flex items-center gap-2 py-2 text-[11px] text-destructive"
            style={{ paddingLeft: depth * 16 + 32 }}
          >
            <CircleAlert className="size-icon shrink-0" />
            <span className="min-w-0 flex-1 break-all">{err}</span>
            <button
              type="button"
              className="inline-flex h-control-xs items-center rounded-sm border px-2 text-[10px] text-foreground transition-colors hover:bg-muted"
              onClick={() => void loadLevel({ key, prefix, script })}
            >
              重试
            </button>
          </div>,
        );
      }
      return out;
    }

    if (page.entries.length === 0 && !err) {
      out.push(
        <div
          key={`${key}|empty`}
          className="py-2 text-[11px] text-muted-foreground"
          style={{ paddingLeft: depth * 16 + 32 }}
        >
          此目录下暂无匹配项
        </div>,
      );
    }

    for (const entry of page.entries) {
      const childKey = treeLevelKey(script, entry.path);
      const canExpand = entry.kind === "group" || entry.has_children;
      const expanded = canExpand ? Boolean(expandedDirs[childKey]) : false;
      const node = entry.node;
      out.push(
        <TreeRow
          key={`${key}|${entry.kind}|${entry.path}`}
          entry={entry}
          depth={depth}
          selected={Boolean(node && selectedSet.has(node.id))}
          expanded={expanded}
          loading={Boolean(loadingKeys[childKey])}
          trace={node && aiTrace ? aiTrace[node.id] : null}
          showAiTrace={showAiTrace}
          onToggle={() => toggleDir(childKey, entry.path, script)}
          onActivate={(additive) => {
            if (entry.kind === "group") {
              toggleDir(childKey, entry.path, script);
              return;
            }
            if (!node) return;
            if (additive) onToggleSelect(node);
            else onOpenDetail(node);
          }}
          onToggleSelect={() => {
            if (node) onToggleSelect(node);
          }}
        />,
      );
      if (expanded) {
        out.push(...renderLevel(childKey, entry.path, script, depth + 1));
      }
    }

    if (err) {
      out.push(
        <div
          key={`${key}|error-append`}
          className="flex items-center gap-2 py-2 text-[11px] text-destructive"
          style={{ paddingLeft: depth * 16 + 32 }}
        >
          <CircleAlert className="size-icon shrink-0" />
          <span className="min-w-0 flex-1 break-all">{err}</span>
          <button
            type="button"
            className="inline-flex h-control-xs items-center rounded-sm border px-2 text-[10px] text-foreground transition-colors hover:bg-muted"
            onClick={() => void loadLevel({ key, prefix, script, append: true })}
          >
            重试
          </button>
        </div>,
      );
    }

    if (page.meta.hasMore) {
      out.push(
        <button
          key={`${key}|more`}
          type="button"
          data-testid="sitemap-tree-load-more"
          data-kind="load-more"
          data-depth={depth}
          data-path={prefix}
          disabled={isLoading}
          onClick={() => void loadLevel({ key, prefix, script, append: true })}
          className="flex w-full items-center gap-2 rounded-sm py-2 text-left text-[11px] text-muted-foreground transition-colors hover:bg-muted/50 hover:text-foreground disabled:opacity-60"
          style={{ paddingLeft: depth * 16 + 32 }}
        >
          {isLoading ? <Loader2 className="size-icon shrink-0 animate-spin" /> : <ChevronDown className="size-icon" />}
          {isLoading ? "正在加载更多…" : loadMoreLabel(page.meta, page.entries.length)}
        </button>,
      );
    }
    return out;
  };

  const renderScriptRow = (node: SitemapNode) => {
    const expanded = Boolean(expandedScripts[node.id]);
    const key = treeLevelKey(node.id, "");
    const loading = Boolean(loadingKeys[key]);
    const size = node.script?.size_bytes ?? node.stats.size_bytes;
    const filename = scriptFileName(node);
    return (
      <React.Fragment key={node.id}>
        {/* biome-ignore lint/a11y/useSemanticElements: JS row contains nested detail and expand buttons */}
        <div
          role="button"
          tabIndex={0}
          data-testid="sitemap-tree-row"
          data-kind="script"
          data-path={node.url || node.label || node.id}
          data-depth={0}
          aria-expanded={expanded}
          onClick={(event) => {
            if ((event.target as HTMLElement).closest("button")) return;
            toggleScript(node);
          }}
          onKeyDown={(event) => {
            if (event.target !== event.currentTarget) return;
            if (event.key !== "Enter" && event.key !== " ") return;
            event.preventDefault();
            toggleScript(node);
          }}
          className="group flex h-control-sm cursor-pointer items-center gap-2 rounded-sm pr-2 pl-1 text-xs transition-colors hover:bg-muted/60"
        >
          <button
            type="button"
            data-testid="sitemap-tree-toggle"
            aria-label={expanded ? "折叠 JS 目录" : "展开 JS 目录"}
            aria-expanded={expanded}
            onClick={(event) => {
              event.stopPropagation();
              toggleScript(node);
            }}
            className="flex size-control-xs shrink-0 items-center justify-center rounded-sm text-muted-foreground transition-colors hover:bg-muted hover:text-foreground"
          >
            {loading ? (
              <Loader2 className="size-icon shrink-0 animate-spin" />
            ) : expanded ? (
              <ChevronDown className="size-icon" />
            ) : (
              <ChevronRight className="size-icon" />
            )}
          </button>
          <FileCode2 className="size-icon shrink-0 text-teal-500" />
          <span
            className="min-w-0 flex-1 truncate font-mono text-[11px] font-medium text-foreground"
            title={node.url || node.label}
          >
            {filename}
          </span>
          <span className="flex min-w-0 shrink items-center gap-1">
            {node.script?.third_party ? (
              <span className="hidden rounded-full border border-border bg-muted/50 px-2 py-1 text-[9px] text-muted-foreground @sm:inline">
                第三方
              </span>
            ) : null}
            {size > 0 ? (
              <span className="hidden font-mono text-[10px] text-muted-foreground @sm:inline">
                {formatByteSize(size)}
              </span>
            ) : null}
            <span
              className="rounded-full bg-muted px-2 py-1 font-mono text-[10px] tabular-nums text-foreground/80"
              title={`提取 ${node.stats.endpoints} 条路径`}
            >
              {node.stats.endpoints}
            </span>
            {node.stats.hidden > 0 ? (
              <span
                className="hidden rounded-full border border-purple-500/30 bg-purple-500/10 px-2 py-1 font-mono text-[10px] text-purple-700 @[520px]:inline dark:text-purple-300"
                title="隐藏入口数"
              >
                隐藏 {node.stats.hidden}
              </span>
            ) : null}
            <button
              type="button"
              data-testid="sitemap-tree-script-detail"
              title="查看 JS 详情"
              aria-label={`查看 ${filename} 详情`}
              onClick={(event) => {
                event.stopPropagation();
                onOpenDetail(node);
              }}
              className="flex size-control-xs items-center justify-center rounded-sm text-muted-foreground opacity-0 transition-opacity hover:bg-muted hover:text-foreground group-hover:opacity-100 focus-visible:opacity-100"
            >
              <Eye className="size-icon" />
            </button>
          </span>
        </div>
        {expanded ? renderLevel(key, "", node.id, 1) : null}
      </React.Fragment>
    );
  };

  const enabled =
    queryActive && searchFeed.meta
      ? searchFeed.meta.enabled
      : treeBy === "dir" && rootPage
        ? rootPage.meta.enabled
        : true;

  const rowCount = queryActive ? searchFeed.entries.length : visibleTreeRows;
  const jsTotalEndpoints = scripts.reduce((acc, node) => acc + node.stats.endpoints, 0);
  const jsTotalHidden = scripts.reduce((acc, node) => acc + node.stats.hidden, 0);

  return (
    <div
      data-testid="sitemap-tree-panel"
      data-mode={queryActive ? "search" : treeBy}
      data-browser-instance={browserInstance}
      data-site={siteOrigin}
      data-rows={rowCount}
      className="flex h-full min-h-0 flex-col"
    >
      <div className="flex shrink-0 flex-wrap items-center gap-2 border-b bg-muted/20 px-3 py-2 text-[11px]">
        <Globe className="size-icon shrink-0 text-emerald-500" />
        <span
          className="min-w-0 max-w-[220px] truncate font-mono text-[11px] font-medium text-foreground"
          title={siteOrigin}
        >
          {siteOrigin || "未选择网站"}
        </span>
        {queryActive ? (
          <span className="rounded-full border border-amber-500/30 bg-amber-500/10 px-2 py-1 text-[10px] text-amber-700 dark:text-amber-300">
            搜索 {trimmedQuery}
          </span>
        ) : (
          <div className="inline-flex items-center rounded-md border bg-background p-1">
            <button
              type="button"
              aria-pressed={treeBy === "dir"}
              data-testid="sitemap-tree-by-dir"
              onClick={() => setTreeBy("dir")}
              className={cn(
                "h-control-xs rounded-sm px-2 text-[10px] font-medium transition-colors",
                treeBy === "dir" ? "bg-muted text-foreground shadow-xs" : "text-muted-foreground hover:text-foreground",
              )}
            >
              按目录
            </button>
            <button
              type="button"
              aria-pressed={treeBy === "js"}
              data-testid="sitemap-tree-by-js"
              onClick={() => setTreeBy("js")}
              className={cn(
                "h-control-xs rounded-sm px-2 text-[10px] font-medium transition-colors",
                treeBy === "js" ? "bg-muted text-foreground shadow-xs" : "text-muted-foreground hover:text-foreground",
              )}
            >
              按 JS 文件
            </button>
          </div>
        )}
        {categoryTag !== "all" ? (
          <span
            data-testid="sitemap-tree-category-chip"
            className={cn("rounded-full border px-2 py-1 text-[10px]", categoryTagBadgeClass(categoryTag))}
          >
            语义 {categoryTagLabel(categoryTag)}
          </span>
        ) : null}
        <span className="ml-auto flex min-w-0 flex-wrap items-center justify-end gap-2 text-[10px] text-muted-foreground">
          {queryActive && searchFeed.meta ? (
            <>
              <span>
                匹配 <span className="font-mono font-medium text-foreground">{searchFeed.meta.total}</span> 条
              </span>
              {searchFeed.meta.hiddenCount > 0 ? (
                <span className="rounded-full border border-purple-500/30 bg-purple-500/10 px-2 py-1 font-mono text-purple-700 dark:text-purple-300">
                  隐藏 {searchFeed.meta.hiddenCount}
                </span>
              ) : null}
            </>
          ) : null}
          {!queryActive && treeBy === "dir" && rootPage ? (
            <>
              <span>
                共 <span className="font-mono font-medium text-foreground">{rootPage.meta.total}</span> 条
              </span>
              {rootPage.meta.hiddenCount > 0 ? (
                <span className="rounded-full border border-purple-500/30 bg-purple-500/10 px-2 py-1 font-mono text-purple-700 dark:text-purple-300">
                  隐藏 {rootPage.meta.hiddenCount}
                </span>
              ) : null}
            </>
          ) : null}
          {!queryActive && treeBy === "js" && scriptsPage ? (
            <>
              <span>
                <span className="font-mono font-medium text-foreground">{scriptsPage.total}</span> 个 JS
              </span>
              <span>
                提取 <span className="font-mono font-medium text-foreground">{jsTotalEndpoints}</span> 条
              </span>
              {jsTotalHidden > 0 ? (
                <span className="rounded-full border border-purple-500/30 bg-purple-500/10 px-2 py-1 font-mono text-purple-700 dark:text-purple-300">
                  隐藏 {jsTotalHidden}
                </span>
              ) : null}
            </>
          ) : null}
        </span>
      </div>

      {enabled === false ? (
        <div className="shrink-0 border-b border-amber-500/30 bg-amber-500/10 px-3 py-1 text-[10px] text-amber-800 dark:text-amber-200">
          网站路径采集当前未在后端启用，请在服务端开启后刷新。
        </div>
      ) : null}

      {queryActive ? (
        <div
          data-testid="sitemap-tree-search"
          className="mx-auto min-h-0 w-full max-w-[760px] flex-1 overflow-y-auto px-1 py-1"
        >
          {searchFeed.loading ? (
            <div className="flex items-center justify-center gap-2 py-10 text-xs text-muted-foreground">
              <Loader2 className="size-icon shrink-0 animate-spin" />
              正在搜索路径…
            </div>
          ) : searchFeed.error ? (
            <PanelMessage
              icon={<CircleAlert className="size-icon-md shrink-0 text-destructive" />}
              title="搜索失败"
              description={searchFeed.error}
              testId="sitemap-tree-search-error"
            >
              <Button type="button" size="sm" variant="outline" onClick={searchFeed.retry}>
                <RefreshCw />
                重试
              </Button>
            </PanelMessage>
          ) : (
            <>
              <div className="flex items-center justify-between px-2 py-1 text-[11px] text-muted-foreground">
                <span>
                  找到{" "}
                  <span className="font-mono font-medium text-foreground">
                    {searchFeed.meta?.total ?? searchFeed.entries.length}
                  </span>{" "}
                  条匹配
                </span>
                <span>展示 {searchFeed.entries.length} 条</span>
              </div>
              {searchFeed.entries.length === 0 ? (
                <PanelMessage
                  icon={<Route className="size-icon-md shrink-0 text-violet-500" />}
                  title="未找到匹配的路径"
                  description={`没有路径包含 “${trimmedQuery}”。可尝试更短的关键词或关闭筛选条件。`}
                  testId="sitemap-tree-search-empty"
                />
              ) : (
                <>
                  {searchFeed.entries.map((entry) => {
                    const node = entry.node;
                    return (
                      <TreeRow
                        key={`${entry.kind}|${entry.path}|${entry.node?.id ?? ""}`}
                        entry={entry}
                        depth={0}
                        hideToggle
                        selected={Boolean(node && selectedSet.has(node.id))}
                        expanded={false}
                        loading={false}
                        trace={node && aiTrace ? aiTrace[node.id] : null}
                        showAiTrace={showAiTrace}
                        onActivate={(additive) => {
                          if (!node) return;
                          if (additive) onToggleSelect(node);
                          else onOpenDetail(node);
                        }}
                        onToggleSelect={() => {
                          if (node) onToggleSelect(node);
                        }}
                      />
                    );
                  })}
                  {searchFeed.loadMoreError ? (
                    <div className="flex items-center gap-2 px-2 py-2 text-[11px] text-destructive">
                      <CircleAlert className="size-icon shrink-0" />
                      <span className="min-w-0 flex-1 break-all">{searchFeed.loadMoreError}</span>
                      <button
                        type="button"
                        className="inline-flex h-control-xs items-center rounded-sm border px-2 text-[10px] text-foreground transition-colors hover:bg-muted"
                        onClick={() => void searchFeed.loadMore()}
                      >
                        重试
                      </button>
                    </div>
                  ) : null}
                  {searchFeed.meta?.hasMore ? (
                    <button
                      type="button"
                      data-testid="sitemap-tree-load-more"
                      data-kind="load-more"
                      data-depth="0"
                      disabled={searchFeed.loadingMore}
                      onClick={() => void searchFeed.loadMore()}
                      className="flex w-full items-center gap-2 rounded-sm px-2 py-2 text-left text-[11px] text-muted-foreground transition-colors hover:bg-muted/50 hover:text-foreground disabled:opacity-60"
                    >
                      {searchFeed.loadingMore ? (
                        <Loader2 className="size-icon shrink-0 animate-spin" />
                      ) : (
                        <ChevronDown className="size-icon" />
                      )}
                      {searchFeed.loadingMore
                        ? "正在加载更多…"
                        : loadMoreLabel(searchFeed.meta, searchFeed.entries.length)}
                    </button>
                  ) : null}
                </>
              )}
            </>
          )}
        </div>
      ) : (
        <div className="mx-auto min-h-0 w-full max-w-[760px] flex-1 overflow-y-auto px-1 py-1">
          {!browserInstance || !siteOrigin ? (
            overviewLoading ? (
              <div className="flex items-center justify-center gap-2 py-10 text-xs text-muted-foreground">
                <Loader2 className="size-icon shrink-0 animate-spin" />
                正在加载站点信息…
              </div>
            ) : (
              <PanelMessage
                icon={<Globe className="size-icon-md shrink-0 text-muted-foreground" />}
                title="暂无可用网站"
                description="请先让 AI 浏览器访问目标网站，或在上方选择有索引的浏览器实例。"
                testId="sitemap-tree-no-site"
              />
            )
          ) : treeBy === "js" ? (
            scriptsLoading && !scriptsPage ? (
              <div
                data-testid="sitemap-tree-scripts-loading"
                className="flex items-center justify-center gap-2 py-10 text-xs text-muted-foreground"
              >
                <Loader2 className="size-icon shrink-0 animate-spin" />
                正在加载 JS 文件…
              </div>
            ) : scriptsError && !scriptsPage ? (
              <PanelMessage
                icon={<CircleAlert className="size-icon-md shrink-0 text-destructive" />}
                title="加载 JS 文件失败"
                description={scriptsError}
                testId="sitemap-tree-scripts-error"
              >
                <Button type="button" size="sm" variant="outline" onClick={() => void loadScripts(false)}>
                  <RefreshCw />
                  重试
                </Button>
              </PanelMessage>
            ) : scripts.length === 0 ? (
              <PanelMessage
                icon={<FileCode2 className="size-icon-md shrink-0 text-teal-500" />}
                title="暂无 JS 文件"
                description="当前筛选条件下没有收录到脚本文件。可尝试关闭“只看隐藏”或开启“含静态资源”。"
                testId="sitemap-tree-scripts-empty"
              />
            ) : (
              <>
                {scripts.map((node) => renderScriptRow(node))}
                {scriptsError ? (
                  <div className="flex items-center gap-2 px-2 py-2 text-[11px] text-destructive">
                    <CircleAlert className="size-icon shrink-0" />
                    <span className="min-w-0 flex-1 break-all">{scriptsError}</span>
                    <button
                      type="button"
                      className="inline-flex h-control-xs items-center rounded-sm border px-2 text-[10px] text-foreground transition-colors hover:bg-muted"
                      onClick={() => void loadScripts(true)}
                    >
                      重试
                    </button>
                  </div>
                ) : null}
                {scriptsPage?.hasMore ? (
                  <button
                    type="button"
                    data-testid="sitemap-tree-scripts-load-more"
                    disabled={scriptsLoadingMore}
                    onClick={() => void loadScripts(true)}
                    className="flex w-full items-center gap-2 rounded-sm px-2 py-2 text-left text-[11px] text-muted-foreground transition-colors hover:bg-muted/50 hover:text-foreground disabled:opacity-60"
                  >
                    {scriptsLoadingMore ? (
                      <Loader2 className="size-icon shrink-0 animate-spin" />
                    ) : (
                      <ChevronDown className="size-icon" />
                    )}
                    {scriptsLoadingMore
                      ? "正在加载更多…"
                      : `还有 ${Math.max(0, scriptsPage.total - scripts.length)} 个 JS，点击加载更多`}
                  </button>
                ) : null}
              </>
            )
          ) : rootLoading && !rootPage ? (
            <div data-testid="sitemap-tree-loading-root" className="space-y-1 p-1">
              {["s1", "s2", "s3", "s4", "s5", "s6"].map((key) => (
                <div
                  key={key}
                  className="flex h-control-sm animate-pulse items-center gap-2 rounded-sm bg-muted/40 px-2"
                >
                  <span className="size-icon rounded-sm bg-muted" />
                  <span className="h-3 w-24 rounded-sm bg-muted" />
                  <span className="ml-auto h-3 w-10 rounded-sm bg-muted" />
                </div>
              ))}
            </div>
          ) : rootError && !rootPage ? (
            <PanelMessage
              icon={<CircleAlert className="size-icon-md shrink-0 text-destructive" />}
              title="加载目录树失败"
              description={rootError}
              testId="sitemap-tree-error"
            >
              <Button
                type="button"
                size="sm"
                variant="outline"
                onClick={() => void loadLevel({ key: rootKey, prefix: "" })}
              >
                <RefreshCw />
                重试
              </Button>
            </PanelMessage>
          ) : !rootPage || rootPage.entries.length === 0 ? (
            <PanelMessage
              icon={<ListTree className="size-icon-md shrink-0 text-violet-500" />}
              title="暂无路径入口"
              description="当前筛选条件下没有可展示的目录或接口路径。可尝试切换“只看隐藏”或“含静态资源”。"
              testId="sitemap-tree-empty"
            />
          ) : (
            renderLevel(rootKey, "", undefined, 0)
          )}
        </div>
      )}

      <SelectionBar
        count={selectedCount}
        sending={sending}
        onSend={onSendSelected}
        onClear={onClearSelection}
        sendTestId="sitemap-tree-send-selected"
        clearTestId="sitemap-tree-clear-selection"
      />
    </div>
  );
}

function PathListRow(props: {
  entry: SitemapTreeEntry;
  selected: boolean;
  trace?: AiTraceInfo | null;
  showAiTrace?: boolean;
  onActivate: (additive: boolean) => void;
  onToggleSelect: () => void;
}) {
  const { entry } = props;
  const ep = entry.node?.endpoint ?? null;
  const categoryTag = ep?.category_tag ?? "other";
  const lastStatus = ep?.last_status ?? null;
  const hiddenOnly = (entry.hidden_count > 0 || Boolean(ep?.hidden)) && entry.requested_count <= 0;
  const requested = entry.requested_count > 0 || Boolean(ep && !ep.hidden);
  const trace = props.showAiTrace ? props.trace : null;

  let statusNode: React.ReactNode;
  if (hiddenOnly) {
    statusNode = <span className="text-purple-600 dark:text-purple-400">仅 JS 提取</span>;
  } else if (lastStatus !== null) {
    statusNode = <span className={cn("font-mono font-semibold", statusColorClass(lastStatus))}>{lastStatus}</span>;
  } else if (requested) {
    statusNode = <span className="text-emerald-600 dark:text-emerald-400">已请求</span>;
  } else {
    statusNode = <span className="text-muted-foreground">—</span>;
  }

  return (
    // biome-ignore lint/a11y/useAriaPropsSupportedByRole: interactive list row shows selected state
    // biome-ignore lint/a11y/useSemanticElements: list row contains nested checkbox
    <div
      role="button"
      tabIndex={0}
      data-testid="sitemap-list-row"
      data-path={entry.path}
      data-kind={entry.kind}
      data-depth={0}
      data-category={categoryTag}
      aria-selected={props.selected}
      onClick={(event) => {
        if ((event.target as HTMLElement).closest("button,input")) return;
        props.onActivate(event.ctrlKey || event.metaKey);
      }}
      onKeyDown={(event) => {
        if (event.target !== event.currentTarget) return;
        if (event.key !== "Enter" && event.key !== " ") return;
        event.preventDefault();
        props.onActivate(event.ctrlKey || event.metaKey);
      }}
      className={cn(
        "group grid grid-cols-[minmax(0,1fr)_auto] items-center gap-2 px-3 py-2 text-[11px] transition-colors hover:bg-muted/50 @[560px]:grid-cols-[minmax(160px,1fr)_132px_104px_112px]",
        props.selected && "bg-primary/10 hover:bg-primary/15",
      )}
    >
      <div className="flex min-w-0 items-center gap-2">
        {entry.node ? (
          <input
            type="checkbox"
            checked={props.selected}
            readOnly
            data-testid="sitemap-list-row-check"
            aria-label={`选择 ${entry.path}`}
            onClick={(event) => {
              event.stopPropagation();
              props.onToggleSelect();
            }}
            className={cn(
              "size-icon shrink-0 cursor-pointer accent-primary transition-opacity",
              props.selected ? "opacity-100" : "opacity-0 group-hover:opacity-100 group-focus-visible:opacity-100",
            )}
          />
        ) : (
          <span className="size-icon shrink-0" />
        )}
        <div className="min-w-0 flex-1">
          <p className="truncate font-mono text-[11px] text-foreground" title={entry.path}>
            {entry.path || entry.name}
          </p>
          {entry.name && entry.name !== entry.path ? (
            <p className="truncate text-[10px] text-muted-foreground">{entry.name}</p>
          ) : null}
        </div>
        <EndpointTagBadges endpoint={ep} className="hidden @sm:inline-flex" />
        {trace && trace.count > 0 ? (
          <span
            title={`AI 触达 ${trace.count} 次`}
            className="hidden shrink-0 items-center gap-1 rounded-full border border-amber-500/30 bg-amber-500/10 px-2 py-1 text-[10px] text-amber-700 @sm:inline-flex dark:text-amber-300"
          >
            <Sparkles className="size-icon shrink-0" />
            {trace.count}
          </span>
        ) : null}
      </div>
      <div className="hidden min-w-0 flex-wrap items-center gap-1 overflow-hidden @[560px]:flex">
        <RiskChips entry={entry} max={2} />
      </div>
      <div className="flex min-w-0 items-center gap-1 text-[10px]">
        {statusNode}
        {entry.unauthorized_count > 0 ? (
          <span
            className="rounded-full border border-red-500/30 bg-red-500/10 px-2 py-1 font-mono text-[9px] text-red-700 dark:text-red-300"
            title="401/403 未授权响应数"
          >
            {entry.unauthorized_count}
          </span>
        ) : null}
      </div>
      <div className="hidden min-w-0 items-center gap-1 overflow-hidden text-[10px] @[560px]:flex">
        {entry.hidden_count > 0 ? (
          <span
            className="rounded-full border border-purple-500/30 bg-purple-500/10 px-2 py-1 font-mono text-[9px] text-purple-700 dark:text-purple-300"
            title="来自 JS 静态提取的来源数"
          >
            JS {entry.hidden_count}
          </span>
        ) : null}
        {entry.requested_count > 0 ? (
          <span
            className="rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2 py-1 font-mono text-[9px] text-emerald-700 dark:text-emerald-300"
            title="真实流量观测次数"
          >
            流量 {entry.requested_count}
          </span>
        ) : null}
        {entry.hidden_count === 0 && entry.requested_count === 0 ? (
          <span className="truncate text-muted-foreground">—</span>
        ) : null}
      </div>
    </div>
  );
}

export function SitemapPathList(props: SitemapPathListProps) {
  const {
    browserInstance,
    siteOrigin,
    query,
    onlyHidden,
    includeAssets,
    projectId = null,
    categoryTag = "all",
    refreshKey = 0,
    selectedIds,
    onOpenDetail,
    onToggleSelect,
    onNodesLoaded,
    selectedCount = 0,
    sending = false,
    onSendSelected,
    onClearSelection,
    showAiTrace = false,
    aiTrace,
    overviewLoading = false,
  } = props;

  const source: SitemapTreeSource = onlyHidden ? "js_only" : "all";
  const trimmedQuery = query.trim();
  const sig = [
    browserInstance,
    siteOrigin,
    projectId ?? "all",
    trimmedQuery,
    source,
    includeAssets ? "1" : "0",
    categoryTag,
    String(refreshKey),
  ].join("|");
  const [paging, setPaging] = React.useState<{ sig: string; offset: number }>({ sig: "", offset: 0 });
  const offset = paging.sig === sig ? paging.offset : 0;

  const feed = usePagedFlatFeed({
    enabled: Boolean(browserInstance && siteOrigin),
    browserInstance,
    siteOrigin,
    query: trimmedQuery,
    source,
    includeAssets,
    projectId,
    categoryTag,
    refreshKey,
    offset,
    limit: LIST_PAGE_SIZE,
  });
  const { entries, meta, loading, error, retry } = feed;

  const selectedSet = React.useMemo(() => new Set(selectedIds), [selectedIds]);

  React.useEffect(() => {
    if (entries.length === 0 || !onNodesLoaded) return;
    const nodes: SitemapNode[] = [];
    for (const entry of entries) {
      if (entry.node) nodes.push(entry.node);
    }
    if (nodes.length > 0) onNodesLoaded(nodes);
  }, [entries, onNodesLoaded]);

  const currentOffset = meta?.offset ?? offset;

  const setPageOffset = (next: number) => {
    setPaging({ sig, offset: Math.max(0, next) });
  };

  const handlePrev = () => {
    setPageOffset(Math.max(0, currentOffset - LIST_PAGE_SIZE));
  };

  const handleNext = () => {
    if (!meta) return;
    setPageOffset(meta.nextOffset > currentOffset ? meta.nextOffset : currentOffset + LIST_PAGE_SIZE);
  };

  const canPrev = !loading && currentOffset > 0;
  const canNext = !loading && Boolean(meta?.hasMore);
  const rangeStart = entries.length > 0 ? currentOffset + 1 : 0;
  const rangeEnd = currentOffset + entries.length;

  return (
    <div
      data-testid="sitemap-list-panel"
      data-browser-instance={browserInstance}
      data-site={siteOrigin}
      data-rows={entries.length}
      data-offset={currentOffset}
      className="flex h-full min-h-0 flex-col"
    >
      <div className="flex shrink-0 flex-wrap items-center gap-2 border-b bg-muted/20 px-3 py-2 text-[11px]">
        <Globe className="size-icon shrink-0 text-emerald-500" />
        <span
          className="min-w-0 max-w-[220px] truncate font-mono text-[11px] font-medium text-foreground"
          title={siteOrigin}
        >
          {siteOrigin || "未选择网站"}
        </span>
        {trimmedQuery ? (
          <span className="rounded-full border border-amber-500/30 bg-amber-500/10 px-2 py-1 text-[10px] text-amber-700 dark:text-amber-300">
            筛选 {trimmedQuery}
          </span>
        ) : null}
        {categoryTag !== "all" ? (
          <span
            data-testid="sitemap-list-category-chip"
            className={cn("rounded-full border px-2 py-1 text-[10px]", categoryTagBadgeClass(categoryTag))}
          >
            语义 {categoryTagLabel(categoryTag)}
          </span>
        ) : null}
        <span className="ml-auto flex min-w-0 flex-wrap items-center justify-end gap-2 text-[10px] text-muted-foreground">
          {meta ? (
            <>
              <span>
                共 <span className="font-mono font-medium text-foreground">{meta.total}</span> 条
              </span>
              {meta.hiddenCount > 0 ? (
                <span className="rounded-full border border-purple-500/30 bg-purple-500/10 px-2 py-1 font-mono text-purple-700 dark:text-purple-300">
                  隐藏 {meta.hiddenCount}
                </span>
              ) : null}
            </>
          ) : null}
        </span>
      </div>

      {!browserInstance || !siteOrigin ? (
        overviewLoading ? (
          <div className="flex flex-1 items-center justify-center gap-2 text-xs text-muted-foreground">
            <Loader2 className="size-icon shrink-0 animate-spin" />
            正在加载站点信息…
          </div>
        ) : (
          <PanelMessage
            icon={<Globe className="size-icon-md shrink-0 text-muted-foreground" />}
            title="暂无可用网站"
            description="请先让 AI 浏览器访问目标网站，或在上方选择有索引的浏览器实例。"
            testId="sitemap-list-no-site"
          />
        )
      ) : loading ? (
        <div className="flex flex-1 items-center justify-center gap-2 text-xs text-muted-foreground">
          <Loader2 className="size-icon shrink-0 animate-spin" />
          正在加载路径列表…
        </div>
      ) : error ? (
        <PanelMessage
          icon={<CircleAlert className="size-icon-md shrink-0 text-destructive" />}
          title="加载路径列表失败"
          description={error}
          testId="sitemap-list-error"
        >
          <Button type="button" size="sm" variant="outline" onClick={retry}>
            <RefreshCw />
            重试
          </Button>
        </PanelMessage>
      ) : entries.length === 0 ? (
        <PanelMessage
          icon={<ListTree className="size-icon-md shrink-0 text-violet-500" />}
          title="暂无路径入口"
          description="当前筛选条件下没有匹配的接口路径。可尝试调整关键词或筛选条件。"
          testId="sitemap-list-empty"
        />
      ) : (
        <div className="mx-auto min-h-0 w-full max-w-[760px] flex-1 overflow-auto">
          <div className="w-full">
            <div className="sticky top-0 z-[1] grid grid-cols-[minmax(0,1fr)_auto] items-center gap-2 border-b bg-muted/30 px-3 py-2 text-[10px] font-medium text-muted-foreground @[560px]:grid-cols-[minmax(160px,1fr)_132px_104px_112px]">
              <span>路径</span>
              <span className="hidden @[560px]:inline">风险标签</span>
              <span>状态</span>
              <span className="hidden @[560px]:inline">来源</span>
            </div>
            <div className="divide-y divide-border/60">
              {entries.map((entry) => {
                const node = entry.node;
                return (
                  <PathListRow
                    key={`${entry.kind}|${entry.path}|${node?.id ?? ""}`}
                    entry={entry}
                    selected={Boolean(node && selectedSet.has(node.id))}
                    trace={node && aiTrace ? aiTrace[node.id] : null}
                    showAiTrace={showAiTrace}
                    onActivate={(additive) => {
                      if (!node) return;
                      if (additive) onToggleSelect(node);
                      else onOpenDetail(node);
                    }}
                    onToggleSelect={() => {
                      if (node) onToggleSelect(node);
                    }}
                  />
                );
              })}
            </div>
          </div>
        </div>
      )}

      <SelectionBar
        count={selectedCount}
        sending={sending}
        onSend={onSendSelected}
        onClear={onClearSelection}
        sendTestId="sitemap-list-send-selected"
        clearTestId="sitemap-list-clear-selection"
      />

      <div className="flex shrink-0 items-center justify-between gap-2 border-t bg-muted/20 px-3 py-2 text-[11px]">
        <span data-testid="sitemap-list-info" className="font-mono text-[10px] text-muted-foreground">
          {meta ? `${rangeStart}–${rangeEnd} / 共 ${meta.total} 条` : "—"}
        </span>
        <div className="flex items-center gap-1">
          <Button
            type="button"
            variant="outline"
            size="xs"
            className="h-control-xs gap-1 px-2 text-[10px] font-normal"
            data-testid="sitemap-list-prev"
            disabled={!canPrev}
            onClick={handlePrev}
          >
            <ChevronLeft className="size-icon" />
            上一页
          </Button>
          <Button
            type="button"
            variant="outline"
            size="xs"
            className="h-control-xs gap-1 px-2 text-[10px] font-normal"
            data-testid="sitemap-list-next"
            disabled={!canNext}
            onClick={handleNext}
          >
            下一页
            <ChevronRight className="size-icon" />
          </Button>
        </div>
      </div>
    </div>
  );
}
