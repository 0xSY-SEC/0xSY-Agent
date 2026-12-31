"use client";

import { ChevronDown, Download, FileJson, FileSpreadsheet, Loader2, RefreshCw, Search, Trash2 } from "lucide-react";
import * as React from "react";
import { toast } from "sonner";
import { useAppStore } from "@/components/app-store";
import { AssetCategoryView } from "@/components/assets/asset-category-view";
import { AssetCollectPanel } from "@/components/assets/asset-collect-panel";
import { AssetDetailSheet } from "@/components/assets/asset-detail-sheet";
import { AssetProviderStatusPanel } from "@/components/assets/asset-provider-status";
import { AssetTable } from "@/components/assets/asset-table";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { ApiError } from "@/lib/api";
import { isStaleScopeError } from "@/lib/api-scope";
import {
  ASSET_KINDS,
  ASSET_PAGE_SIZE,
  type AssetExportFormat,
  type AssetKind,
  type AssetProviderStatus,
  type AssetRecord,
  type AssetsSummary,
  assetKindLabel,
  clearAssets,
  exportAssets,
  getAssetProviderStatus,
  getAssetSummary,
  isOutOfScopeAsset,
  listAssets,
  openAssetStream,
  triggerBlobDownload,
  upsertAssetRecords,
} from "@/lib/assets";
import type { ProjectSummary } from "@/lib/types";
import { cn, errorMessage, isAbortError } from "@/lib/utils";

const SEARCH_DEBOUNCE_MS = 300;

function shortId(id: string): string {
  return id.length > 10 ? `${id.slice(0, 10)}…` : id;
}

function matchesSearch(item: Pick<AssetRecord, "value" | "label">, q: string): boolean {
  if (!q) return true;
  const needle = q.toLowerCase();
  return item.value.toLowerCase().includes(needle) || (item.label ?? "").toLowerCase().includes(needle);
}

interface ListError {
  status: number;
  message: string;
}

export interface AssetDataTabProps {
  project: ProjectSummary;
  /** Incremented by the workspace during full collection to refresh assets live. */
  refreshNonce?: number;
}

export function AssetDataTab({ project, refreshNonce = 0 }: AssetDataTabProps) {
  const { sessions } = useAppStore();
  const projectId = project.id;

  const [sessionFilter, setSessionFilter] = React.useState("all");
  const [kindFilter, setKindFilter] = React.useState<AssetKind | "all">("all");
  const [searchInput, setSearchInput] = React.useState("");
  const [q, setQ] = React.useState("");
  const [offset, setOffset] = React.useState(0);
  const [hideOutOfScope, setHideOutOfScope] = React.useState(true);
  const [reloadNonce, setReloadNonce] = React.useState(0);

  const [items, setItems] = React.useState<AssetRecord[]>([]);
  const [total, setTotal] = React.useState(0);
  const [listLoading, setListLoading] = React.useState(false);
  const [initialLoading, setInitialLoading] = React.useState(true);
  const [listError, setListError] = React.useState<ListError | null>(null);

  const [summary, setSummary] = React.useState<AssetsSummary | null>(null);
  const [summaryLoading, setSummaryLoading] = React.useState(false);
  const [summaryError, setSummaryError] = React.useState<string | null>(null);

  const [providerStatus, setProviderStatus] = React.useState<AssetProviderStatus | null>(null);
  const [providerLoading, setProviderLoading] = React.useState(false);
  const [providerError, setProviderError] = React.useState<string | null>(null);

  const [selectedId, setSelectedId] = React.useState<string | null>(null);
  const [detailNonce, setDetailNonce] = React.useState(0);
  const [clearDialogOpen, setClearDialogOpen] = React.useState(false);
  const [clearing, setClearing] = React.useState(false);
  const [knownSessionIds, setKnownSessionIds] = React.useState<string[]>([]);
  const [refreshing, setRefreshing] = React.useState(false);
  const [exporting, setExporting] = React.useState<AssetExportFormat | null>(null);

  const sessionScope = sessionFilter !== "all" ? sessionFilter : null;

  const mountedRef = React.useRef(true);
  const itemsRef = React.useRef<AssetRecord[]>(items);
  itemsRef.current = items;
  const selectedIdRef = React.useRef<string | null>(selectedId);
  selectedIdRef.current = selectedId;
  const filtersRef = React.useRef({ kindFilter, projectId, sessionScope, q });
  filtersRef.current = { kindFilter, projectId, sessionScope, q };

  const listSeqRef = React.useRef(0);
  const listAbortRef = React.useRef<AbortController | null>(null);
  const lastListScopeKeyRef = React.useRef<string | null>(null);
  const summarySeqRef = React.useRef(0);
  const summaryAbortRef = React.useRef<AbortController | null>(null);
  const providersSeqRef = React.useRef(0);
  const providersAbortRef = React.useRef<AbortController | null>(null);

  React.useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      listAbortRef.current?.abort();
      summaryAbortRef.current?.abort();
      providersAbortRef.current?.abort();
    };
  }, []);

  // Debounce the search box before sending `q` to the backend.
  React.useEffect(() => {
    const trimmed = searchInput.trim();
    if (trimmed === q) return;
    const timer = window.setTimeout(() => {
      setQ(trimmed);
      setOffset(0);
      setSelectedId(null);
    }, SEARCH_DEBOUNCE_MS);
    return () => window.clearTimeout(timer);
  }, [searchInput, q]);

  const rememberSessions = React.useCallback((list: AssetRecord[]) => {
    const ids = Array.from(new Set(list.map((item) => item.session_id).filter((id): id is string => Boolean(id))));
    if (ids.length === 0) return;
    setKnownSessionIds((prev) => {
      const seen = new Set(prev);
      let changed = false;
      for (const id of ids) {
        if (!seen.has(id)) {
          seen.add(id);
          changed = true;
        }
      }
      return changed ? Array.from(seen) : prev;
    });
  }, []);

  const fetchList = React.useCallback(async (): Promise<void> => {
    const scopeKey = `${kindFilter}\u0000${projectId}\u0000${sessionScope ?? ""}\u0000${q}`;
    if (lastListScopeKeyRef.current !== null && lastListScopeKeyRef.current !== scopeKey) {
      itemsRef.current = [];
      setItems([]);
      setTotal(0);
      setListError(null);
      setSelectedId(null);
    }
    lastListScopeKeyRef.current = scopeKey;

    const seq = ++listSeqRef.current;
    listAbortRef.current?.abort();
    const controller = new AbortController();
    listAbortRef.current = controller;
    setListLoading(true);
    const requestedScope = { projectId, sessionId: sessionScope };
    try {
      const res = await listAssets({
        kind: kindFilter === "all" ? undefined : kindFilter,
        q: q || undefined,
        project_id: projectId,
        session_id: sessionScope,
        offset,
        limit: ASSET_PAGE_SIZE,
        signal: controller.signal,
      });
      if (!mountedRef.current || seq !== listSeqRef.current || controller.signal.aborted) return;
      itemsRef.current = res.items;
      setItems(res.items);
      setTotal(res.total);
      setListError(null);
      setInitialLoading(false);
      rememberSessions(res.items);
      if (res.items.length === 0 && res.total > 0 && offset > 0) {
        const lastOffset = Math.floor((res.total - 1) / ASSET_PAGE_SIZE) * ASSET_PAGE_SIZE;
        if (lastOffset !== offset) setOffset(lastOffset);
      }
    } catch (error) {
      if (!mountedRef.current || seq !== listSeqRef.current || controller.signal.aborted || isAbortError(error)) {
        return;
      }
      if (
        isStaleScopeError(error, requestedScope, {
          projectId: filtersRef.current.projectId,
          sessionId: filtersRef.current.sessionScope,
        })
      ) {
        return;
      }
      setListError({
        status: error instanceof ApiError ? error.status : 0,
        message: errorMessage(error),
      });
      setInitialLoading(false);
    } finally {
      if (mountedRef.current && seq === listSeqRef.current && !controller.signal.aborted) {
        setListLoading(false);
      }
    }
  }, [kindFilter, projectId, sessionScope, q, offset, rememberSessions]);

  const fetchSummary = React.useCallback(async (): Promise<void> => {
    const seq = ++summarySeqRef.current;
    summaryAbortRef.current?.abort();
    const controller = new AbortController();
    summaryAbortRef.current = controller;
    setSummaryLoading(true);
    const requestedScope = { projectId, sessionId: sessionScope };
    try {
      const data = await getAssetSummary({
        project_id: projectId,
        session_id: sessionScope,
        signal: controller.signal,
      });
      if (!mountedRef.current || seq !== summarySeqRef.current || controller.signal.aborted) return;
      setSummary(data);
      setSummaryError(null);
    } catch (error) {
      if (!mountedRef.current || seq !== summarySeqRef.current || controller.signal.aborted || isAbortError(error)) {
        return;
      }
      if (
        isStaleScopeError(error, requestedScope, {
          projectId: filtersRef.current.projectId,
          sessionId: filtersRef.current.sessionScope,
        })
      ) {
        return;
      }
      setSummaryError(errorMessage(error));
    } finally {
      if (mountedRef.current && seq === summarySeqRef.current && !controller.signal.aborted) {
        setSummaryLoading(false);
      }
    }
  }, [projectId, sessionScope]);

  const fetchProviders = React.useCallback(async (): Promise<void> => {
    const seq = ++providersSeqRef.current;
    providersAbortRef.current?.abort();
    const controller = new AbortController();
    providersAbortRef.current = controller;
    setProviderLoading(true);
    try {
      const data = await getAssetProviderStatus(controller.signal);
      if (!mountedRef.current || seq !== providersSeqRef.current || controller.signal.aborted) return;
      setProviderStatus(data);
      setProviderError(null);
    } catch (error) {
      if (!mountedRef.current || seq !== providersSeqRef.current || controller.signal.aborted || isAbortError(error)) {
        return;
      }
      setProviderError(errorMessage(error));
    } finally {
      if (mountedRef.current && seq === providersSeqRef.current && !controller.signal.aborted) {
        setProviderLoading(false);
      }
    }
  }, []);

  const fetchListRef = React.useRef(fetchList);
  fetchListRef.current = fetchList;
  const fetchSummaryRef = React.useRef(fetchSummary);
  fetchSummaryRef.current = fetchSummary;
  const fetchProvidersRef = React.useRef(fetchProviders);
  fetchProvidersRef.current = fetchProviders;

  React.useEffect(() => {
    void fetchList();
    return () => {
      listAbortRef.current?.abort();
    };
  }, [fetchList]);

  React.useEffect(() => {
    void fetchSummary();
    return () => {
      summaryAbortRef.current?.abort();
    };
  }, [fetchSummary]);

  React.useEffect(() => {
    void fetchProviders();
    return () => {
      providersAbortRef.current?.abort();
    };
  }, [fetchProviders]);

  // External full-collection progress ticks refresh the dashboard.
  const prevExternalNonceRef = React.useRef(refreshNonce);
  React.useEffect(() => {
    if (prevExternalNonceRef.current === refreshNonce) return;
    prevExternalNonceRef.current = refreshNonce;
    void fetchListRef.current();
    void fetchSummaryRef.current();
    setReloadNonce((value) => value + 1);
  }, [refreshNonce]);

  // Reset session scope + pagination when switching projects.
  const prevProjectIdRef = React.useRef(projectId);
  React.useEffect(() => {
    if (prevProjectIdRef.current === projectId) return;
    prevProjectIdRef.current = projectId;
    setSessionFilter("all");
    setKindFilter("all");
    setSearchInput("");
    setQ("");
    setOffset(0);
    setSelectedId(null);
    setSummary(null);
    setProviderStatus(null);
    setKnownSessionIds([]);
  }, [projectId]);

  // Live asset stream for the current project/session scope.
  React.useEffect(() => {
    let disposed = false;
    let openedOnce = false;
    let refreshTimer: number | null = null;
    const scheduleRefresh = (delayMs = 350) => {
      if (disposed) return;
      if (refreshTimer !== null) window.clearTimeout(refreshTimer);
      refreshTimer = window.setTimeout(() => {
        refreshTimer = null;
        if (disposed) return;
        void fetchListRef.current();
        void fetchSummaryRef.current();
        setReloadNonce((value) => value + 1);
      }, delayMs);
    };
    const disposeStream = openAssetStream(
      {
        onOpen: () => {
          if (disposed) return;
          if (openedOnce) scheduleRefresh(0);
          openedOnce = true;
        },
        onError: () => {
          // Shared wrapper reconnects automatically; list/summary resync on reopen.
        },
        onEvent: (event) => {
          if (disposed) return;
          const filters = filtersRef.current;
          if (event.action === "clear") {
            itemsRef.current = [];
            setItems([]);
            setTotal(0);
            setSelectedId(null);
            scheduleRefresh(0);
            return;
          }
          const asset = event.asset;
          if (!asset) return;
          if (event.action === "delete") {
            const deletedId = asset.id;
            setItems((prev) => {
              const next = prev.filter((item) => item.id !== deletedId);
              itemsRef.current = next;
              return next;
            });
            if (selectedIdRef.current === deletedId) setSelectedId(null);
            scheduleRefresh();
            return;
          }
          rememberSessions([asset]);
          const matchesProject = !filters.projectId || asset.project_id === filters.projectId;
          const matchesSession = !filters.sessionScope || asset.session_id === filters.sessionScope;
          const matchesKind = filters.kindFilter === "all" || asset.kind === filters.kindFilter;
          const matchesQ = matchesSearch(asset, filters.q);
          if (matchesProject && matchesSession && matchesKind && matchesQ) {
            setItems((prev) => {
              const next = upsertAssetRecords(prev, [asset]);
              itemsRef.current = next;
              return next;
            });
          }
          if (selectedIdRef.current === asset.id) setDetailNonce((value) => value + 1);
          scheduleRefresh();
        },
      },
      { project_id: projectId, session_id: sessionScope },
    );
    return () => {
      disposed = true;
      if (refreshTimer !== null) window.clearTimeout(refreshTimer);
      disposeStream();
    };
  }, [projectId, sessionScope, rememberSessions]);

  const handleSessionFilterChange = React.useCallback((value: string) => {
    setSessionFilter(value);
    setOffset(0);
    setSelectedId(null);
  }, []);

  const handleSelectKind = React.useCallback((kind: AssetKind | "all") => {
    setKindFilter(kind);
    setOffset(0);
    setSelectedId(null);
  }, []);

  const handleResetFilters = React.useCallback(() => {
    setKindFilter("all");
    setSearchInput("");
    setQ("");
    setSessionFilter("all");
    setHideOutOfScope(true);
    setOffset(0);
    setSelectedId(null);
  }, []);

  const handleRefresh = React.useCallback(async () => {
    if (refreshing) return;
    setRefreshing(true);
    try {
      await Promise.all([fetchListRef.current(), fetchSummaryRef.current(), fetchProvidersRef.current()]);
      setReloadNonce((value) => value + 1);
    } finally {
      if (mountedRef.current) setRefreshing(false);
    }
  }, [refreshing]);

  const handleExport = React.useCallback(
    async (format: AssetExportFormat) => {
      if (exporting) return;
      setExporting(format);
      try {
        const file = await exportAssets({
          format,
          project_id: projectId,
          session_id: sessionScope,
          kind: kindFilter === "all" ? undefined : kindFilter,
          q: q || undefined,
        });
        triggerBlobDownload(file.blob, file.filename);
        toast.success(`已导出为 ${format.toUpperCase()}`, { description: file.filename });
      } catch (error) {
        toast.error("导出资产失败", { description: errorMessage(error) });
      } finally {
        if (mountedRef.current) setExporting(null);
      }
    },
    [exporting, projectId, sessionScope, kindFilter, q],
  );

  const handleCollectFinished = React.useCallback(() => {
    void fetchListRef.current();
    void fetchSummaryRef.current();
    setReloadNonce((value) => value + 1);
  }, []);

  const sessionTitles = React.useMemo(
    () => new Map(sessions.map((session) => [session.id, session.title?.trim() || shortId(session.id)])),
    [sessions],
  );
  const sessionOptions = React.useMemo(() => {
    const map = new Map<string, string>();
    for (const session of sessions) {
      if (session.project_id && session.project_id !== projectId) continue;
      map.set(session.id, session.title?.trim() || shortId(session.id));
    }
    for (const id of knownSessionIds) {
      if (!map.has(id)) map.set(id, shortId(id));
    }
    if (sessionFilter !== "all" && !map.has(sessionFilter)) map.set(sessionFilter, shortId(sessionFilter));
    return Array.from(map.entries());
  }, [sessions, knownSessionIds, projectId, sessionFilter]);

  const hasFilters = kindFilter !== "all" || sessionFilter !== "all" || Boolean(q);
  const hiddenOutOfScopeCount = hideOutOfScope ? items.filter(isOutOfScopeAsset).length : 0;
  const displayItems = hideOutOfScope ? items.filter((item) => !isOutOfScopeAsset(item)) : items;

  const clearScope = React.useMemo(() => {
    const projectName = project.name;
    const sessionName = sessionScope ? (sessionTitles.get(sessionScope) ?? shortId(sessionScope)) : "";
    if (projectId && sessionScope) {
      return {
        title: "清空当前项目下当前会话的资产？",
        description: `此操作会永久清空项目「${projectName}」下会话「${sessionName}」的资产数据；只清空该项目下当前会话的数据，其它会话和其它项目不受影响，且不可撤销。`,
      };
    }
    return {
      title: "清空当前项目下所有会话的资产？",
      description: `此操作会永久清空项目「${projectName}」下所有会话的资产数据（含未在当前列表加载的记录），其它项目不受影响，且不可撤销。`,
    };
  }, [projectId, project.name, sessionScope, sessionTitles]);

  const handleConfirmClear = async () => {
    if (clearing) return;
    setClearing(true);
    try {
      const res = await clearAssets({ project_id: projectId, session_id: sessionScope });
      setClearDialogOpen(false);
      setSelectedId(null);
      itemsRef.current = [];
      setItems([]);
      setTotal(0);
      toast.success("已清空资产", {
        description: res.deleted > 0 ? `共清理 ${res.deleted} 条资产记录` : "没有可清理的资产记录",
      });
      if (offset !== 0) setOffset(0);
      else void fetchListRef.current();
      void fetchSummaryRef.current();
      setReloadNonce((value) => value + 1);
    } catch (error) {
      toast.error("清空资产失败", { description: errorMessage(error) });
    } finally {
      setClearing(false);
    }
  };

  const combinedReloadNonce = reloadNonce + refreshNonce;

  return (
    <div className="space-y-4" data-testid="asset-data-tab">
      <div className="grid gap-4 xl:grid-cols-[minmax(0,1.7fr)_minmax(0,1fr)] xl:items-start">
        <AssetCollectPanel
          projectId={projectId}
          sessionId={null}
          providerStatus={providerStatus}
          onTaskFinished={handleCollectFinished}
        />
        <AssetProviderStatusPanel
          status={providerStatus}
          loading={providerLoading}
          error={providerError}
          onRetry={() => void fetchProvidersRef.current()}
        />
      </div>

      <section aria-label="资产分类" className="space-y-2">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-sm font-semibold">资产分类</h2>
          <span className="text-[11px] text-muted-foreground">点击分类展开资产表格，点击行查看详情</span>
        </div>
        <AssetCategoryView
          projectId={projectId}
          sessionId={sessionScope}
          summary={summary}
          loading={summaryLoading}
          error={summaryError}
          onRetry={() => void fetchSummaryRef.current()}
          refreshNonce={combinedReloadNonce}
          hideOutOfScope={hideOutOfScope}
          onSelect={setSelectedId}
        />
      </section>

      <div className="flex flex-wrap items-center gap-2" data-testid="assets-filters">
        <Button
          type="button"
          variant="outline"
          size="sm"
          onClick={() => void handleRefresh()}
          disabled={refreshing}
          data-testid="assets-refresh-btn"
          className="h-control-sm gap-1 text-xs"
        >
          <RefreshCw className={cn("size-icon", refreshing && "animate-spin")} aria-hidden="true" />
          刷新
        </Button>
        <Select value={kindFilter} onValueChange={(value) => handleSelectKind(value as AssetKind | "all")}>
          <SelectTrigger
            size="sm"
            aria-label="按资产类型筛选"
            title="按资产类型筛选"
            data-testid="assets-type-filter"
            className="h-control-sm w-36 text-xs"
          >
            <SelectValue placeholder="全部类型" />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">全部类型</SelectItem>
            {ASSET_KINDS.map((kind) => (
              <SelectItem key={kind} value={kind}>
                {assetKindLabel(kind)}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        <div className="relative">
          <Search
            className="pointer-events-none absolute top-1/2 left-2 size-icon -translate-y-1/2 text-muted-foreground"
            aria-hidden="true"
          />
          <Input
            value={searchInput}
            onChange={(event) => setSearchInput(event.target.value)}
            placeholder="搜索标识值或标签"
            aria-label="搜索资产"
            data-testid="assets-search-input"
            className="h-control-sm w-56 pl-7 text-xs"
          />
        </div>
        <Select value={sessionFilter} onValueChange={handleSessionFilterChange}>
          <SelectTrigger
            size="sm"
            aria-label="按会话筛选"
            title="按会话筛选"
            data-testid="assets-session-filter"
            className="h-control-sm w-48 text-xs"
          >
            <SelectValue placeholder="全部会话" />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">全部会话</SelectItem>
            {sessionOptions.map(([id, label]) => (
              <SelectItem key={id} value={id} title={id}>
                <span className="truncate">{label}</span>
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        <label
          className="inline-flex h-control-sm items-center gap-1.5 rounded-sm border border-border/70 px-2 text-[11px] text-muted-foreground"
          title="隐藏已不在项目当前授权范围内的资产（out_of_scope=true）"
        >
          <input
            type="checkbox"
            checked={hideOutOfScope}
            onChange={(event) => setHideOutOfScope(event.target.checked)}
            data-testid="assets-hide-out-of-scope"
            className="size-3 accent-primary"
          />
          隐藏已不在范围内
        </label>
        <DropdownMenu>
          <DropdownMenuTrigger asChild>
            <Button
              type="button"
              variant="outline"
              size="sm"
              disabled={exporting !== null}
              title="按当前筛选范围导出资产"
              data-testid="assets-export-btn"
              className="h-control-sm gap-1 text-xs"
            >
              {exporting ? (
                <Loader2 className="size-icon animate-spin" aria-hidden="true" />
              ) : (
                <Download className="size-icon" aria-hidden="true" />
              )}
              导出
              <ChevronDown className="size-icon opacity-60" aria-hidden="true" />
            </Button>
          </DropdownMenuTrigger>
          <DropdownMenuContent align="start" className="min-w-36">
            <DropdownMenuItem
              onSelect={() => void handleExport("json")}
              disabled={exporting !== null}
              data-testid="assets-export-json"
            >
              <FileJson className="size-icon" aria-hidden="true" />
              导出为 JSON
            </DropdownMenuItem>
            <DropdownMenuItem
              onSelect={() => void handleExport("csv")}
              disabled={exporting !== null}
              data-testid="assets-export-csv"
            >
              <FileSpreadsheet className="size-icon" aria-hidden="true" />
              导出为 CSV
            </DropdownMenuItem>
          </DropdownMenuContent>
        </DropdownMenu>
        <Button
          type="button"
          variant="outline"
          size="sm"
          onClick={() => setClearDialogOpen(true)}
          data-testid="assets-clear-btn"
          className="h-control-sm gap-1 text-xs text-destructive hover:bg-destructive/10 hover:text-destructive"
        >
          <Trash2 className="size-icon" aria-hidden="true" />
          清空资产
        </Button>
        {hasFilters ? (
          <Button
            type="button"
            variant="ghost"
            size="sm"
            onClick={handleResetFilters}
            data-testid="assets-reset-filters"
            className="h-control-sm text-xs"
          >
            重置筛选
          </Button>
        ) : null}
        {listLoading ? (
          <span className="inline-flex items-center gap-1 text-[11px] text-muted-foreground" role="status">
            <Loader2 className="size-icon animate-spin" aria-hidden="true" />
            正在加载…
          </span>
        ) : null}
      </div>

      {hiddenOutOfScopeCount > 0 ? (
        <p className="text-[11px] text-muted-foreground" data-testid="assets-hidden-out-of-scope-note">
          已隐藏 {hiddenOutOfScopeCount} 条「已不在范围内」的资产；取消勾选可查看。
        </p>
      ) : null}

      <AssetTable
        items={displayItems}
        total={total}
        offset={offset}
        limit={ASSET_PAGE_SIZE}
        loading={listLoading}
        initialLoading={initialLoading}
        error={listError}
        hasFilters={hasFilters}
        projectNames={new Map([[project.id, project.name]])}
        sessionTitles={sessionTitles}
        onRetry={() => void fetchListRef.current()}
        onResetFilters={handleResetFilters}
        onSelect={setSelectedId}
        onOffsetChange={setOffset}
      />

      <AssetDetailSheet
        open={selectedId !== null}
        assetId={selectedId}
        projectId={projectId}
        sessionId={sessionScope}
        refreshNonce={detailNonce}
        onOpenChange={(open) => {
          if (!open) setSelectedId(null);
        }}
      />

      <Dialog
        open={clearDialogOpen}
        onOpenChange={(open) => {
          if (!clearing) setClearDialogOpen(open);
        }}
      >
        <DialogContent data-testid="assets-clear-dialog" showCloseButton={false} className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2 text-base">
              <Trash2 className="size-icon text-destructive" aria-hidden="true" />
              {clearScope.title}
            </DialogTitle>
            <DialogDescription className="space-y-2 text-xs leading-relaxed">
              <span className="block">{clearScope.description}</span>
              <span className="block text-muted-foreground" data-testid="assets-clear-scope">
                当前列表已加载 {items.length} 条资产；实际清空范围由后端的项目 / 会话范围决定（含未加载的历史记录）。
              </span>
            </DialogDescription>
          </DialogHeader>
          <DialogFooter>
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => setClearDialogOpen(false)}
              disabled={clearing}
              data-testid="assets-clear-cancel"
              className="h-control-sm text-xs"
            >
              取消
            </Button>
            <Button
              type="button"
              variant="destructive"
              size="sm"
              onClick={() => void handleConfirmClear()}
              disabled={clearing}
              data-testid="assets-clear-confirm"
              className="h-control-sm gap-2 text-xs"
            >
              {clearing ? (
                <Loader2 className="size-icon animate-spin" aria-hidden="true" />
              ) : (
                <Trash2 className="size-icon" aria-hidden="true" />
              )}
              {clearing ? "清空中…" : "确认清空"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
