"use client";

import {
  ChevronLeft,
  ChevronRight,
  ExternalLink,
  Loader2,
  RefreshCw,
  Search,
  SearchX,
  ShieldAlert,
  Trash2,
  X,
} from "lucide-react";
import * as React from "react";
import { toast } from "sonner";
import { AppLink } from "@/components/app-link";
import { useAppStore } from "@/components/app-store";
import { CopyIconButton } from "@/components/chat/tool-call-card";
import { ErrorState, PageContainer, PageHeader } from "@/components/page-chrome";
import {
  isUnassignedFilter,
  PROJECT_FILTER_ACTIVE,
  ProjectFilter,
  ProjectTag,
  resolveProjectFilterId,
} from "@/components/projects/project-filter";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Empty, EmptyContent, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from "@/components/ui/empty";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Skeleton } from "@/components/ui/skeleton";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { isStaleScopeError } from "@/lib/api-scope";
import { formatDateTime, formatRelativeTime } from "@/lib/format";
import { methodBadgeClass } from "@/lib/traffic";
import { cn, errorMessage, isAbortError } from "@/lib/utils";
import {
  deleteVuln,
  emptyVulnCounts,
  fetchVulns,
  isManualTrafficId,
  openVulnStream,
  patchVuln,
  removeVulnRecord,
  shortVulnSessionId,
  upsertVulnRecords,
  VULN_CATEGORIES,
  VULN_VERDICTS,
  type VulnCategory,
  type VulnCounts,
  type VulnRecord,
  type VulnScopeParams,
  type VulnStreamEvent,
  type VulnVerdict,
  vulnCategoryLabel,
  vulnMatchesFilters,
  vulnVerdictBadgeClass,
  vulnVerdictLabel,
} from "@/lib/vulns";

type VerdictFilter = VulnVerdict | "all";
type ConnState = "connecting" | "connected" | "reconnecting";

/** Rows per page for the server-side `offset`/`limit` pagination of `GET /api/vulns`. */
const VULNS_PAGE_SIZE = 50;

/** Single-colour type badge (only verdict badges keep semantic colours). */
const CATEGORY_BADGE_CLASS =
  "inline-flex h-control-xs shrink-0 items-center rounded-full border border-border bg-muted/50 px-2 text-[11px] leading-none font-medium whitespace-nowrap text-muted-foreground";

interface ListFilters {
  verdict: VerdictFilter;
  category: string;
  session: string;
  /** Project scope token (`active` / `all` / `unassigned` / `project:<id>`). */
  project: string;
  activeProjectId: string | null;
  q: string;
  /** Zero-based row offset of the current page. */
  offset: number;
}

const VERDICT_OPTIONS: { value: VerdictFilter; label: string }[] = [
  { value: "all", label: "全部" },
  ...VULN_VERDICTS.map((v) => ({ value: v.value as VerdictFilter, label: v.label })),
];

const SEARCH_DEBOUNCE_MS = 280;
const SSE_RELOAD_DEBOUNCE_MS = 350;
const LIVE_TOAST_GRACE_MS = 1200;

/**
 * Client-side project scope mirror for `vulnMatchesFilters`: `"unassigned"` for the «未归属»
 * view, a concrete project id for active/pinned scopes, or `undefined` for «全部».
 */
function vulnProjectParam(projectToken: string, activeProjectId: string | null): string | undefined {
  if (isUnassignedFilter(projectToken)) return "unassigned";
  return resolveProjectFilterId(projectToken, activeProjectId) ?? undefined;
}

/** Server query params for `/api/vulns` (backend accepts `unassigned=true`). */
function vulnProjectListQuery(
  projectToken: string,
  activeProjectId: string | null,
): { project_id?: string; unassigned?: boolean } {
  if (isUnassignedFilter(projectToken)) return { unassigned: true };
  const projectId = resolveProjectFilterId(projectToken, activeProjectId) ?? undefined;
  return projectId ? { project_id: projectId } : {};
}

/**
 * Ownership scope for `PATCH`/`DELETE /api/vulns/{id}` (mandatory on the backend). Derived from
 * the record itself so the mutation is checked against the project/session the row belongs to;
 * a record without a project is only mutable under the `unassigned` scope.
 */
function vulnRecordScope(record: Pick<VulnRecord, "project_id" | "session_id">): VulnScopeParams {
  const projectId = record.project_id?.trim();
  if (projectId) return { project_id: projectId };
  const sessionId = record.session_id?.trim();
  return sessionId ? { session_id: sessionId } : { project_id: "unassigned" };
}

function StatTile({
  label,
  value,
  tone,
  valueClass,
  loading,
  testId,
}: {
  label: string;
  value: number;
  tone: string;
  valueClass?: string;
  loading: boolean;
  testId: string;
}) {
  return (
    <Card className="gap-1 py-3 sm:gap-2 sm:py-4" data-testid={`${testId}-card`}>
      <CardHeader className="px-2 sm:px-4">
        <CardDescription className="flex items-center justify-between gap-1 text-[10px] font-medium sm:gap-2 sm:text-xs">
          <span className="truncate">{label}</span>
          <span className={cn("hidden size-2 shrink-0 rounded-full sm:inline-block", tone)} aria-hidden="true" />
        </CardDescription>
        <CardTitle
          className={cn("text-lg font-semibold tracking-tight tabular-nums sm:text-2xl", valueClass)}
          data-testid={testId}
        >
          {loading ? <Skeleton className="h-5 w-8 sm:h-7 sm:w-10" /> : value}
        </CardTitle>
      </CardHeader>
    </Card>
  );
}

function DetailField({ label, children, className }: { label: string; children: React.ReactNode; className?: string }) {
  return (
    <div className={cn("min-w-0 space-y-1", className)}>
      <dt className="text-[11px] font-medium text-muted-foreground">{label}</dt>
      <dd className="min-w-0 text-xs">{children}</dd>
    </div>
  );
}

function TrafficLinkButton({ id }: { id: number }) {
  // Deep-link straight to the traffic entry (no session filter: related traffic may belong to
  // another session or fall outside the most recent page).
  const href = `/traffic/?entry=${id}`;
  return (
    <AppLink
      href={href}
      data-testid={`vulns-related-${id}`}
      className="inline-flex h-control-xs items-center gap-1 rounded-sm border bg-background px-2 font-mono text-[11px] font-medium text-foreground shadow-xs transition-colors hover:bg-accent"
      title={`在流量页定位并查看流量 #${id}`}
    >
      #{id}
      <ExternalLink className="size-icon shrink-0 text-muted-foreground" aria-hidden="true" />
    </AppLink>
  );
}

const CHIP_CLASS =
  "inline-flex h-control-xs shrink-0 items-center gap-2 rounded-full border px-2 text-[11px] font-medium transition-colors outline-none focus-visible:ring-2 focus-visible:ring-ring/40";

function filterChipClass(selected: boolean): string {
  return cn(
    CHIP_CLASS,
    selected
      ? "border-foreground/25 bg-accent text-foreground"
      : "border-border bg-background text-muted-foreground hover:border-foreground/20 hover:text-foreground",
  );
}

export function VulnsPage() {
  const { activeProjectId } = useAppStore();
  const [items, setItems] = React.useState<VulnRecord[]>([]);
  const [total, setTotal] = React.useState(0);
  const [counts, setCounts] = React.useState<VulnCounts>(() => emptyVulnCounts());
  const [categories, setCategories] = React.useState<Record<string, number>>({});
  const [initialLoading, setInitialLoading] = React.useState(true);
  const [listLoading, setListLoading] = React.useState(false);
  const [refreshing, setRefreshing] = React.useState(false);
  const [loadError, setLoadError] = React.useState<string | null>(null);
  const [unsupported, setUnsupported] = React.useState(false);
  const [connState, setConnState] = React.useState<ConnState>("connecting");

  const [verdictFilter, setVerdictFilter] = React.useState<VerdictFilter>("all");
  const [categoryFilter, setCategoryFilter] = React.useState("all");
  const [sessionFilter, setSessionFilter] = React.useState("all");
  const [projectFilter, setProjectFilter] = React.useState(PROJECT_FILTER_ACTIVE);
  const [offset, setOffset] = React.useState(0);
  const [query, setQuery] = React.useState("");
  const [debouncedQuery, setDebouncedQuery] = React.useState("");
  const [sessionOptions, setSessionOptions] = React.useState<string[]>([]);
  const [urlInitialized, setUrlInitialized] = React.useState(false);

  const [selectedId, setSelectedId] = React.useState<number | null>(null);
  const [selectedSnapshot, setSelectedSnapshot] = React.useState<VulnRecord | null>(null);
  const [detailOpen, setDetailOpen] = React.useState(false);
  const [verdictSaving, setVerdictSaving] = React.useState<VulnVerdict | null>(null);
  const [deleteDialogOpen, setDeleteDialogOpen] = React.useState(false);
  const [deleting, setDeleting] = React.useState(false);
  /** Scope (filters excluding pagination offset) of the currently displayed list. */
  const listScopeKeyRef = React.useRef<string | null>(null);

  const selectedIdRef = React.useRef<number | null>(null);
  selectedIdRef.current = selectedId;

  const filtersRef = React.useRef({
    verdict: "all" as VerdictFilter,
    category: "all",
    session: "all",
    project: PROJECT_FILTER_ACTIVE,
    activeProjectId: null as string | null,
    q: "",
    offset: 0,
  });
  filtersRef.current = {
    verdict: verdictFilter,
    category: categoryFilter,
    session: sessionFilter,
    project: projectFilter,
    activeProjectId,
    q: debouncedQuery,
    offset,
  };

  const itemsRef = React.useRef<VulnRecord[]>([]);
  itemsRef.current = items;
  const totalRef = React.useRef(0);
  totalRef.current = total;
  /** Ids whose delete already adjusted `total` (dedupes local delete + SSE delete). */
  const deletedIdsRef = React.useRef<Set<number>>(new Set());

  /**
   * Commit a list update and mirror it into `itemsRef` synchronously. Several SSE frames or
   * optimistic mutations can land before React re-renders; reading `itemsRef` must never observe
   * a stale list (that skewed `total` / visibility checks).
   */
  const applyItems = React.useCallback((updater: (prev: VulnRecord[]) => VulnRecord[]): VulnRecord[] => {
    const prev = itemsRef.current;
    const next = updater(prev);
    if (next !== prev) {
      itemsRef.current = next;
      setItems(next);
    }
    return next;
  }, []);

  /** Commit a `total` update while keeping `totalRef` in lockstep with the state. */
  const applyTotal = React.useCallback((updater: (prev: number) => number): number => {
    const prev = totalRef.current;
    const next = Math.max(0, updater(prev));
    if (next !== prev) {
      totalRef.current = next;
      setTotal(next);
    }
    return next;
  }, []);

  /** Reset to the first page whenever a filter dimension changes. */
  const resetPage = React.useCallback(() => {
    filtersRef.current = { ...filtersRef.current, offset: 0 };
    setOffset(0);
  }, []);

  const selectVerdictFilter = React.useCallback(
    (value: VerdictFilter) => {
      setVerdictFilter(value);
      resetPage();
    },
    [resetPage],
  );
  const selectCategoryFilter = React.useCallback(
    (value: string) => {
      setCategoryFilter(value);
      resetPage();
    },
    [resetPage],
  );
  const selectSessionFilter = React.useCallback(
    (value: string) => {
      setSessionFilter(value);
      resetPage();
    },
    [resetPage],
  );
  const selectProjectFilter = React.useCallback(
    (value: string) => {
      setProjectFilter(value);
      resetPage();
    },
    [resetPage],
  );
  const changeQuery = React.useCallback((value: string) => {
    setQuery(value);
    filtersRef.current = { ...filtersRef.current, offset: 0 };
    setOffset(0);
  }, []);
  const changePage = React.useCallback((next: number) => {
    const safe = Math.max(0, Math.floor(next));
    filtersRef.current = { ...filtersRef.current, offset: safe };
    setOffset(safe);
  }, []);

  const matchesCurrentFilters = React.useCallback((item: VulnRecord) => {
    const f = filtersRef.current;
    return vulnMatchesFilters(item, {
      session_id: f.session,
      project_id: vulnProjectParam(f.project, f.activeProjectId),
      category: f.category,
      verdict: f.verdict,
      q: f.q,
    });
  }, []);

  const fetchSeqRef = React.useRef(0);
  const fetchAbortRef = React.useRef<AbortController | null>(null);
  const loadListRef = React.useRef<(opts?: { manual?: boolean }) => Promise<void>>(async () => {});

  const loadList = React.useCallback(async (f: ListFilters, opts?: { manual?: boolean }) => {
    const manual = Boolean(opts?.manual);
    fetchAbortRef.current?.abort();
    const controller = new AbortController();
    fetchAbortRef.current = controller;
    const seq = ++fetchSeqRef.current;
    if (manual) setRefreshing(true);
    else setListLoading(true);
    const requestedScope = {
      projectId: vulnProjectParam(f.project, f.activeProjectId),
      sessionId: f.session !== "all" ? f.session : null,
    };
    try {
      const data = await fetchVulns({
        verdict: f.verdict !== "all" ? f.verdict : undefined,
        category: f.category !== "all" ? f.category : undefined,
        session_id: f.session !== "all" ? f.session : undefined,
        ...vulnProjectListQuery(f.project, f.activeProjectId),
        q: f.q || undefined,
        limit: VULNS_PAGE_SIZE,
        offset: f.offset,
        signal: controller.signal,
      });
      if (seq !== fetchSeqRef.current || controller.signal.aborted) return;
      itemsRef.current = data.items;
      totalRef.current = data.total;
      deletedIdsRef.current.clear();
      setItems(data.items);
      setTotal(data.total);
      setCounts(data.counts);
      setCategories(data.categories);
      setUnsupported(Boolean(data.unsupported));
      setLoadError(null);
      if (data.items.length === 0 && data.total > 0 && f.offset > 0) {
        // The page fell past the end (records deleted or filter shrank the result): jump to the
        // last page instead of showing an empty table with a non-zero total.
        const lastOffset = Math.floor((data.total - 1) / VULNS_PAGE_SIZE) * VULNS_PAGE_SIZE;
        const safe = Math.min(f.offset - 1, Math.max(0, lastOffset));
        if (safe !== f.offset) {
          filtersRef.current = { ...filtersRef.current, offset: safe };
          setOffset(safe);
        }
      }
      if (data.items.length > 0) {
        setSessionOptions((prev) => {
          const set = new Set(prev);
          for (const item of data.items) {
            if (item.session_id?.trim()) set.add(item.session_id.trim());
          }
          return set.size === prev.length ? prev : Array.from(set).sort();
        });
      }
    } catch (error) {
      if (seq !== fetchSeqRef.current || controller.signal.aborted || isAbortError(error)) return;
      // A 403 for a superseded project/session scope (user switched project): drop silently.
      const current = filtersRef.current;
      if (
        isStaleScopeError(error, requestedScope, {
          projectId: vulnProjectParam(current.project, current.activeProjectId),
          sessionId: current.session !== "all" ? current.session : null,
        })
      ) {
        return;
      }
      setLoadError(errorMessage(error));
      if (manual) toast.error("刷新漏洞库失败", { description: errorMessage(error) });
    } finally {
      if (seq === fetchSeqRef.current && !controller.signal.aborted) {
        setInitialLoading(false);
        setListLoading(false);
        setRefreshing(false);
      }
    }
  }, []);

  loadListRef.current = (opts) => loadList(filtersRef.current, opts);

  // Read optional initial `?session_id=` filter client-side (no useSearchParams Suspense).
  React.useEffect(() => {
    let sid = "";
    try {
      sid = new URLSearchParams(window.location.search).get("session_id")?.trim() ?? "";
    } catch {
      sid = "";
    }
    if (sid) {
      setSessionFilter(sid);
      setSessionOptions((prev) => (prev.includes(sid) ? prev : [sid]));
    }
    setUrlInitialized(true);
  }, []);

  // Debounce search input.
  React.useEffect(() => {
    const timer = window.setTimeout(() => setDebouncedQuery(query.trim()), SEARCH_DEBOUNCE_MS);
    return () => window.clearTimeout(timer);
  }, [query]);

  // Fetch snapshot whenever a server-side filter or the page offset changes.
  React.useEffect(() => {
    if (!urlInitialized) return;
    const scopeKey = [
      verdictFilter,
      categoryFilter,
      sessionFilter,
      projectFilter,
      activeProjectId ?? "",
      debouncedQuery,
    ].join("\u0000");
    if (listScopeKeyRef.current !== null && listScopeKeyRef.current !== scopeKey) {
      // Scope changed: drop the previous scope's rows/counts/selection immediately so they are
      // never shown under the new project/filter while the new request is in flight (or fails).
      itemsRef.current = [];
      totalRef.current = 0;
      deletedIdsRef.current.clear();
      setItems([]);
      setTotal(0);
      setCounts(emptyVulnCounts());
      setCategories({});
      setSelectedId(null);
      setSelectedSnapshot(null);
      setDetailOpen(false);
      setDeleteDialogOpen(false);
      setLoadError(null);
    }
    listScopeKeyRef.current = scopeKey;
    void loadList({
      verdict: verdictFilter,
      category: categoryFilter,
      session: sessionFilter,
      project: projectFilter,
      activeProjectId,
      q: debouncedQuery,
      offset,
    });
    return () => {
      fetchAbortRef.current?.abort();
    };
  }, [
    urlInitialized,
    verdictFilter,
    categoryFilter,
    sessionFilter,
    projectFilter,
    activeProjectId,
    debouncedQuery,
    offset,
    loadList,
  ]);

  // Live SSE subscription: optimistic list updates + debounced refetch to sync total / counts.
  React.useEffect(() => {
    let disposed = false;
    let openedOnce = false;
    let sawError = false;
    let connectedAt = 0;
    let reloadTimer: number | null = null;

    const scheduleReload = () => {
      if (disposed) return;
      if (reloadTimer !== null) window.clearTimeout(reloadTimer);
      reloadTimer = window.setTimeout(() => {
        reloadTimer = null;
        void loadListRef.current();
      }, SSE_RELOAD_DEBOUNCE_MS);
    };

    const applyEvent = (event: VulnStreamEvent) => {
      if (disposed) return;
      if (event.action === "clear") {
        deletedIdsRef.current.clear();
        itemsRef.current = [];
        totalRef.current = 0;
        setItems([]);
        setTotal(0);
        setCounts(emptyVulnCounts());
        setCategories({});
        setSelectedId(null);
        setSelectedSnapshot(null);
        setDetailOpen(false);
        setDeleteDialogOpen(false);
        changePage(0);
        scheduleReload();
        return;
      }
      if (event.action === "delete" && event.id !== undefined) {
        const deletedId = event.id;
        const wasVisible = itemsRef.current.some((item) => item.id === deletedId);
        applyItems((prev) => removeVulnRecord(prev, deletedId));
        if (wasVisible && !deletedIdsRef.current.has(deletedId)) {
          deletedIdsRef.current.add(deletedId);
          applyTotal((prev) => prev - 1);
        }
        if (selectedIdRef.current === deletedId) {
          setSelectedId(null);
          setSelectedSnapshot(null);
          setDetailOpen(false);
          setDeleteDialogOpen(false);
        }
        scheduleReload();
        return;
      }
      if ((event.action === "new" || event.action === "update") && event.item) {
        const item = event.item;
        const matches = matchesCurrentFilters(item);
        const wasVisible = itemsRef.current.some((existing) => existing.id === item.id);
        const pageOffset = filtersRef.current.offset;
        if (matches) {
          if (wasVisible || pageOffset === 0) {
            applyItems((prev) => upsertVulnRecords(prev, [item]));
            // A brand-new matching record adds one row to the filtered total (only the first
            // page renders it directly; the debounced refetch reconciles pagination either way).
            if (event.action === "new" && !wasVisible) applyTotal((prev) => prev + 1);
          } else if (event.action === "new") {
            applyTotal((prev) => prev + 1);
          }
        } else if (wasVisible) {
          applyItems((prev) => removeVulnRecord(prev, item.id));
          applyTotal((prev) => prev - 1);
        }
        const sid = item.session_id?.trim();
        if (sid) {
          setSessionOptions((prev) => (prev.includes(sid) ? prev : [...prev, sid].sort()));
        }
        if (selectedIdRef.current === item.id) {
          // Never let a stale SSE frame roll back a newer snapshot / optimistic verdict.
          setSelectedSnapshot((prev) =>
            prev && prev.id === item.id && prev.updated_at > item.updated_at ? prev : item,
          );
        }
        if (event.action === "new" && openedOnce && Date.now() - connectedAt > LIVE_TOAST_GRACE_MS) {
          toast.success("收到新的漏洞标注", {
            description: `${vulnCategoryLabel(item.category, item.category_label)} · ${vulnVerdictLabel(item.verdict)}`,
          });
        }
        scheduleReload();
      }
    };

    // Server-side ownership filter for the live stream: same project + session scope as the
    // list request so records of other projects/sessions are never pushed to this page.
    const streamScope: VulnScopeParams = {};
    const streamProject = vulnProjectParam(projectFilter, activeProjectId);
    if (streamProject) streamScope.project_id = streamProject;
    if (sessionFilter !== "all") streamScope.session_id = sessionFilter;
    const disposeStream = openVulnStream(
      {
        onOpen: () => {
          if (disposed) return;
          setConnState("connected");
          if (openedOnce || sawError) void loadListRef.current();
          openedOnce = true;
          sawError = false;
          connectedAt = Date.now();
        },
        onError: () => {
          if (disposed) return;
          sawError = true;
          setConnState("reconnecting");
        },
        onEvent: applyEvent,
      },
      streamScope,
    );

    return () => {
      disposed = true;
      if (reloadTimer !== null) window.clearTimeout(reloadTimer);
      disposeStream();
    };
  }, [applyItems, applyTotal, changePage, matchesCurrentFilters, projectFilter, activeProjectId, sessionFilter]);

  React.useEffect(() => {
    return () => {
      fetchAbortRef.current?.abort();
      fetchSeqRef.current += 1;
    };
  }, []);

  const hasActiveFilters =
    verdictFilter !== "all" ||
    categoryFilter !== "all" ||
    sessionFilter !== "all" ||
    projectFilter !== PROJECT_FILTER_ACTIVE ||
    query.trim() !== "" ||
    debouncedQuery !== "";

  const resetFilters = React.useCallback(() => {
    setVerdictFilter("all");
    setCategoryFilter("all");
    setSessionFilter("all");
    setProjectFilter(PROJECT_FILTER_ACTIVE);
    setQuery("");
    setDebouncedQuery("");
    resetPage();
  }, [resetPage]);

  const handleRefresh = React.useCallback(() => {
    void loadListRef.current({ manual: true });
  }, []);

  const openDetail = React.useCallback((item: VulnRecord) => {
    setSelectedId(item.id);
    setSelectedSnapshot(item);
    setDetailOpen(true);
  }, []);

  const handleDetailOpenChange = React.useCallback((open: boolean) => {
    setDetailOpen(open);
    if (!open) {
      setDeleteDialogOpen(false);
      setSelectedId(null);
      setSelectedSnapshot(null);
    }
  }, []);

  const selectedRecord = React.useMemo(() => {
    if (selectedId === null) return null;
    const fresh = items.find((item) => item.id === selectedId);
    if (fresh) return fresh;
    return selectedSnapshot && selectedSnapshot.id === selectedId ? selectedSnapshot : null;
  }, [items, selectedId, selectedSnapshot]);

  const handleSetVerdict = React.useCallback(
    async (nextVerdict: VulnVerdict) => {
      if (!selectedRecord || verdictSaving !== null || selectedRecord.verdict === nextVerdict) return;
      const target = selectedRecord;
      // Bump `updated_at` optimistically (backend stores seconds) so an older in-flight SSE
      // `update` frame cannot win `upsertVulnRecords` and flash the previous verdict back.
      const optimisticUpdatedAt = Math.max(target.updated_at + 1, Math.floor(Date.now() / 1000));
      const optimistic: VulnRecord = { ...target, verdict: nextVerdict, updated_at: optimisticUpdatedAt };
      const wasVisible = itemsRef.current.some((item) => item.id === target.id);
      const willVisible = matchesCurrentFilters(optimistic);
      const totalDelta = !willVisible && wasVisible ? -1 : 0;
      setVerdictSaving(nextVerdict);
      // Optimistic update; reconciled by the PATCH response + SSE + refetch, rolled back on failure.
      setSelectedSnapshot(optimistic);
      applyItems((prev) =>
        willVisible ? upsertVulnRecords(prev, [optimistic]) : removeVulnRecord(prev, optimistic.id),
      );
      if (totalDelta !== 0) applyTotal((prev) => prev + totalDelta);
      try {
        const updated = await patchVuln(target.id, { verdict: nextVerdict }, undefined, vulnRecordScope(target));
        const record: VulnRecord = {
          ...(updated ?? { ...target, verdict: nextVerdict }),
          verdict: nextVerdict,
          // Keep the optimistic timestamp floor so a server clock skew cannot regress the row.
          updated_at: Math.max(updated?.updated_at ?? 0, optimisticUpdatedAt),
        };
        const matches = matchesCurrentFilters(record);
        setSelectedSnapshot(record);
        applyItems((prev) => (matches ? upsertVulnRecords(prev, [record]) : removeVulnRecord(prev, record.id)));
        toast.success("已更新漏洞结论", {
          description: `${vulnCategoryLabel(record.category, record.category_label)} · ${vulnVerdictLabel(nextVerdict)}`,
        });
        void loadListRef.current();
      } catch (error) {
        // Roll back the optimistic verdict and re-sync facets from the server.
        setSelectedSnapshot((prev) => (prev && prev.id === target.id && prev.verdict === nextVerdict ? target : prev));
        applyItems((prev) =>
          matchesCurrentFilters(target) ? upsertVulnRecords(prev, [target]) : removeVulnRecord(prev, target.id),
        );
        if (totalDelta !== 0) applyTotal((prev) => prev - totalDelta);
        toast.error("更新结论失败", { description: errorMessage(error) });
        void loadListRef.current();
      } finally {
        setVerdictSaving(null);
      }
    },
    [selectedRecord, verdictSaving, matchesCurrentFilters, applyItems, applyTotal],
  );

  const handleConfirmDelete = React.useCallback(async () => {
    if (!selectedRecord || deleting) return;
    const target = selectedRecord;
    setDeleting(true);
    try {
      await deleteVuln(target.id, undefined, vulnRecordScope(target));
      const wasVisible = itemsRef.current.some((item) => item.id === target.id);
      applyItems((prev) => removeVulnRecord(prev, target.id));
      if (wasVisible && !deletedIdsRef.current.has(target.id)) {
        deletedIdsRef.current.add(target.id);
        applyTotal((prev) => prev - 1);
      }
      setDeleteDialogOpen(false);
      setDetailOpen(false);
      setSelectedId(null);
      setSelectedSnapshot(null);
      toast.success("已删除漏洞记录", {
        description: `#${target.id} · ${vulnCategoryLabel(target.category, target.category_label)}`,
      });
      void loadListRef.current();
    } catch (error) {
      toast.error("删除失败", { description: errorMessage(error) });
    } finally {
      setDeleting(false);
    }
  }, [selectedRecord, deleting, applyItems, applyTotal]);

  const allSessionOptions = React.useMemo(() => {
    if (sessionFilter !== "all" && !sessionOptions.includes(sessionFilter)) {
      return [sessionFilter, ...sessionOptions].sort();
    }
    return sessionOptions;
  }, [sessionOptions, sessionFilter]);

  // "全部类型" chip uses the category facet total: category counts are computed with the
  // category filter dropped (other filters kept), so their sum is the unfiltered-by-category
  // total rather than the full-filter `total`.
  const allCategoryCount = Object.values(categories).reduce((sum, n) => sum + n, 0);

  const totalPages = Math.max(1, Math.ceil(total / VULNS_PAGE_SIZE));
  const currentPage = Math.min(totalPages, Math.floor(Math.max(0, offset) / VULNS_PAGE_SIZE) + 1);
  const pageStart = total > 0 && items.length > 0 ? offset + 1 : 0;
  const pageEnd = items.length > 0 ? offset + items.length : 0;
  const canPrevPage = offset > 0 && !listLoading;
  const canNextPage = offset + VULNS_PAGE_SIZE < total && !listLoading;

  // Cross-project views (全部项目 / 未归属 / a pinned project, or no active project) render a
  // project chip on every row; the single-active-project view stays compact.
  const showProjectTags = projectFilter !== PROJECT_FILTER_ACTIVE || !activeProjectId;

  const selectedProjectTag = selectedRecord ? <ProjectTag projectId={selectedRecord.project_id} /> : null;

  const connected = connState === "connected";
  const liveLabel = unsupported
    ? "后端未就绪"
    : connected
      ? "实时同步"
      : connState === "reconnecting"
        ? "重连中…"
        : "连接中…";

  return (
    <div className="flex min-h-0 flex-1 flex-col" data-testid="vulns-page">
      <PageContainer className="max-w-7xl">
        <PageHeader
          title="漏洞库"
          description="AI 测试流量后写入的漏洞与测试结论，实时汇总已确认、可疑与未发现项。"
          badge={
            <Badge
              variant="outline"
              className={cn(
                "gap-2 font-normal",
                unsupported
                  ? "text-muted-foreground"
                  : connected
                    ? "border-emerald-500/30 text-emerald-700 dark:text-emerald-300"
                    : "border-amber-500/30 text-amber-700 dark:text-amber-300",
              )}
              data-testid="vulns-live-status"
              data-state={unsupported ? "unsupported" : connState}
              title={unsupported ? "后端 GET /api/vulns 返回 404" : "SSE /api/vulns/stream 实时同步状态"}
            >
              <span
                className={cn(
                  "size-2 rounded-full",
                  unsupported ? "bg-muted-foreground/50" : connected ? "bg-emerald-500" : "animate-pulse bg-amber-500",
                )}
                aria-hidden="true"
              />
              {liveLabel}
            </Badge>
          }
          actions={
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={handleRefresh}
              disabled={refreshing}
              data-testid="vulns-refresh-btn"
            >
              <RefreshCw className={cn(refreshing && "animate-spin")} />
              刷新
            </Button>
          }
        />

        {unsupported ? (
          <Card className="border-dashed bg-muted/10 py-0" data-testid="vulns-unsupported">
            <Empty className="p-8 md:p-12">
              <EmptyHeader className="max-w-md">
                <EmptyMedia variant="icon">
                  <ShieldAlert />
                </EmptyMedia>
                <EmptyTitle>当前后端暂未提供漏洞库接口（HTTP 404）</EmptyTitle>
                <EmptyDescription>
                  GET /api/vulns 返回了 404。请升级并重启 0xSY Agent 后端后重新加载或点击重试，届时 AI 通过
                  traffic_annotate 写入的漏洞与测试结论会显示在这里。
                </EmptyDescription>
              </EmptyHeader>
              <EmptyContent className="items-center">
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={handleRefresh}
                  disabled={refreshing}
                  data-testid="vulns-unsupported-retry"
                >
                  <RefreshCw className={cn(refreshing && "animate-spin")} />
                  重试
                </Button>
              </EmptyContent>
            </Empty>
          </Card>
        ) : (
          <>
            <div className="grid grid-cols-5 gap-2 sm:gap-3" data-testid="vulns-stats">
              <StatTile
                label="总记录"
                value={counts.total}
                tone="bg-muted-foreground/40"
                loading={initialLoading}
                testId="vulns-stat-total"
              />
              <StatTile
                label="已确认"
                value={counts.confirmed}
                tone="bg-red-500"
                valueClass="text-red-600 dark:text-red-400"
                loading={initialLoading}
                testId="vulns-stat-confirmed"
              />
              <StatTile
                label="可疑"
                value={counts.suspected}
                tone="bg-amber-500"
                valueClass="text-amber-600 dark:text-amber-400"
                loading={initialLoading}
                testId="vulns-stat-suspected"
              />
              <StatTile
                label="未发现"
                value={counts.not_vulnerable}
                tone="bg-emerald-500"
                valueClass="text-emerald-600 dark:text-emerald-400"
                loading={initialLoading}
                testId="vulns-stat-not_vulnerable"
              />
              <StatTile
                label="跳过"
                value={counts.skipped}
                tone="bg-muted-foreground/40"
                valueClass="text-muted-foreground"
                loading={initialLoading}
                testId="vulns-stat-skipped"
              />
            </div>

            <div className="flex flex-wrap items-center gap-2" data-testid="vulns-filters">
              <ProjectFilter
                value={projectFilter}
                onChange={selectProjectFilter}
                includeUnassigned
                testId="vulns-project-filter"
                triggerClassName="w-45"
              />
              <fieldset
                className="m-0 inline-flex min-w-0 flex-wrap items-center rounded-md border bg-muted/40 p-1"
                aria-label="按漏洞结论筛选"
                data-testid="vulns-verdict-filter"
              >
                {VERDICT_OPTIONS.map((opt) => {
                  const selected = verdictFilter === opt.value;
                  const count = opt.value === "all" ? counts.total : counts[opt.value];
                  return (
                    <button
                      key={opt.value}
                      type="button"
                      aria-pressed={selected}
                      onClick={() => selectVerdictFilter(opt.value)}
                      data-testid={`vulns-verdict-${opt.value}`}
                      className={cn(
                        "inline-flex h-control-xs items-center gap-1 rounded-sm px-3 text-xs font-medium transition-colors outline-none focus-visible:ring-2 focus-visible:ring-ring/40",
                        selected
                          ? "bg-background text-foreground shadow-xs"
                          : "text-muted-foreground hover:text-foreground",
                      )}
                    >
                      {opt.label}
                      <span className="tabular-nums text-muted-foreground">{initialLoading ? "…" : count}</span>
                    </button>
                  );
                })}
              </fieldset>

              <Select value={categoryFilter} onValueChange={selectCategoryFilter}>
                <SelectTrigger
                  size="sm"
                  aria-label="按漏洞类型筛选"
                  title="按漏洞类型筛选"
                  data-testid="vulns-category-filter"
                  className="h-control-sm w-35 text-xs"
                >
                  <SelectValue placeholder="全部类型" />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">全部类型</SelectItem>
                  {VULN_CATEGORIES.map((category) => (
                    <SelectItem key={category.value} value={category.value}>
                      {category.label}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>

              <Select value={sessionFilter} onValueChange={selectSessionFilter}>
                <SelectTrigger
                  size="sm"
                  aria-label="按会话筛选"
                  title="按会话筛选（session_id）"
                  data-testid="vulns-session-filter"
                  className="h-control-sm w-44 font-mono text-xs"
                >
                  <SelectValue placeholder="全部会话" />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">全部会话</SelectItem>
                  {allSessionOptions.map((sid) => (
                    <SelectItem key={sid} value={sid} title={sid}>
                      <span className="font-mono text-xs">{shortVulnSessionId(sid, 20)}</span>
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>

              <div className="relative min-w-50 flex-1 sm:max-w-xs">
                <Search
                  className="pointer-events-none absolute top-1/2 left-3 size-icon -translate-y-1/2 text-muted-foreground"
                  aria-hidden="true"
                />
                <Input
                  value={query}
                  onChange={(event) => changeQuery(event.target.value)}
                  placeholder="搜索参数、Payload、说明或 URL…"
                  aria-label="搜索漏洞记录"
                  data-testid="vulns-search"
                  className="h-control-sm pr-8 pl-8 text-xs"
                />
                {query ? (
                  <button
                    type="button"
                    onClick={() => changeQuery("")}
                    aria-label="清空搜索"
                    data-testid="vulns-search-clear"
                    className="absolute top-1/2 right-0 flex size-control-sm -translate-y-1/2 items-center justify-center rounded-sm text-muted-foreground hover:text-foreground"
                  >
                    <X className="size-icon" />
                  </button>
                ) : null}
              </div>

              {hasActiveFilters ? (
                <Button
                  type="button"
                  variant="ghost"
                  size="sm"
                  onClick={resetFilters}
                  data-testid="vulns-reset-filters"
                  className="h-control-sm px-2 text-xs"
                >
                  重置筛选
                </Button>
              ) : null}
            </div>

            <fieldset
              className="scrollbar-thin m-0 flex min-w-0 flex-wrap items-center gap-2 border-0 p-0 max-sm:flex-nowrap max-sm:overflow-x-auto max-sm:pb-1"
              data-testid="vulns-category-chips"
            >
              <legend className="sr-only">按漏洞类型快速筛选</legend>
              <button
                type="button"
                aria-pressed={categoryFilter === "all"}
                onClick={() => selectCategoryFilter("all")}
                data-testid="vulns-chip-all"
                className={filterChipClass(categoryFilter === "all")}
              >
                <span className="inline-flex size-2 rounded-full bg-muted-foreground/40" aria-hidden="true" />
                全部类型
                <span className="tabular-nums text-muted-foreground">{initialLoading ? "…" : allCategoryCount}</span>
              </button>
              {VULN_CATEGORIES.map((category) => {
                const selected = categoryFilter === category.value;
                const count = categories[category.value] ?? 0;
                return (
                  <button
                    key={category.value}
                    type="button"
                    aria-pressed={selected}
                    onClick={() => selectCategoryFilter(selected ? "all" : (category.value as VulnCategory))}
                    data-testid={`vulns-chip-${category.value}`}
                    title={`${category.label}：${count} 条`}
                    className={filterChipClass(selected)}
                  >
                    <span className="inline-flex size-2 rounded-full bg-muted-foreground/40" aria-hidden="true" />
                    {category.label}
                    <span className="tabular-nums text-muted-foreground">{initialLoading ? "…" : count}</span>
                  </button>
                );
              })}
            </fieldset>

            <div
              className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground"
              data-testid="vulns-summary"
            >
              <span>
                共{" "}
                <span data-testid="vulns-total" className="font-mono font-medium tabular-nums text-foreground">
                  {initialLoading ? "…" : total}
                </span>{" "}
                条漏洞记录
                {hasActiveFilters ? "（筛选后）" : ""}
                {!initialLoading && total > 0 && items.length > 0
                  ? ` · 第 ${pageStart}–${pageEnd} 条（第 ${currentPage}/${totalPages} 页）`
                  : ""}
              </span>
              {listLoading ? (
                <Loader2
                  className="size-icon shrink-0 animate-spin text-muted-foreground"
                  aria-label="加载中"
                  data-testid="vulns-list-loading"
                />
              ) : null}
            </div>

            {loadError && items.length > 0 ? (
              <div
                className="rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-700 dark:text-amber-300"
                role="status"
                data-testid="vulns-load-warning"
              >
                刷新漏洞库失败：{loadError}（当前显示上次加载的数据）
              </div>
            ) : null}

            {initialLoading || (listLoading && items.length === 0) ? (
              <Card className="py-0" data-testid="vulns-loading">
                <div
                  className="flex items-center justify-center gap-2 py-16 text-sm text-muted-foreground"
                  role="status"
                >
                  <Loader2 className="size-icon animate-spin" />
                  正在加载漏洞库…
                </div>
              </Card>
            ) : loadError && items.length === 0 ? (
              <div data-testid="vulns-error">
                <ErrorState
                  title="无法加载漏洞库"
                  description={loadError}
                  onRetry={() => void loadListRef.current({ manual: true })}
                />
              </div>
            ) : items.length === 0 ? (
              hasActiveFilters ? (
                <Card className="border-dashed bg-muted/10 py-0" data-testid="vulns-no-match">
                  <Empty className="p-8 md:p-12">
                    <EmptyHeader className="max-w-md">
                      <EmptyMedia variant="icon">
                        <SearchX />
                      </EmptyMedia>
                      <EmptyTitle>没有匹配的漏洞记录</EmptyTitle>
                      <EmptyDescription>当前筛选或搜索条件过滤掉了所有漏洞记录，请调整条件后重试。</EmptyDescription>
                    </EmptyHeader>
                    <EmptyContent className="items-center">
                      <Button
                        type="button"
                        variant="outline"
                        size="sm"
                        onClick={resetFilters}
                        data-testid="vulns-no-match-reset"
                      >
                        重置筛选
                      </Button>
                    </EmptyContent>
                  </Empty>
                </Card>
              ) : (
                <Card className="border-dashed bg-muted/10 py-0" data-testid="vulns-empty">
                  <Empty className="p-8 md:p-12">
                    <EmptyHeader className="max-w-md">
                      <EmptyMedia variant="icon">
                        <ShieldAlert />
                      </EmptyMedia>
                      <EmptyTitle>漏洞库还是空的</EmptyTitle>
                      <EmptyDescription>
                        AI 在使用浏览器、web_fetch、bash 命令或 Repeater 测试流量后，会通过 traffic_annotate
                        工具写入漏洞与测试结论；写入后会实时出现在这里。也可以先到「流量」页查看 AI 测试记录与漏洞标注。
                      </EmptyDescription>
                    </EmptyHeader>
                    <EmptyContent className="items-center">
                      <div className="flex flex-wrap items-center justify-center gap-2">
                        <Button asChild variant="outline" size="sm">
                          <AppLink href="/traffic" data-testid="vulns-empty-go-traffic">
                            去流量页
                          </AppLink>
                        </Button>
                        <Button asChild size="sm">
                          <AppLink href="/chat" data-testid="vulns-empty-go-chat">
                            去对话
                          </AppLink>
                        </Button>
                      </div>
                    </EmptyContent>
                  </Empty>
                </Card>
              )
            ) : (
              <>
                <Card className="gap-0 overflow-hidden py-0" data-testid="vulns-list-card">
                  <CardHeader className="border-b px-4 py-3 [.border-b]:pb-3">
                    <CardTitle className="text-base">漏洞记录</CardTitle>
                    <CardDescription className="text-xs">点击任意记录查看完整证据、Payload 与关联流量</CardDescription>
                  </CardHeader>
                  <CardContent className="px-0">
                    <Table className="min-w-160" data-testid="vulns-table">
                      <TableHeader>
                        <TableRow className="hover:bg-transparent">
                          <TableHead className="h-control pl-4 text-xs font-medium text-muted-foreground">
                            类型
                          </TableHead>
                          <TableHead className="h-control text-xs font-medium text-muted-foreground">结论</TableHead>
                          <TableHead className="h-control text-xs font-medium text-muted-foreground">目标</TableHead>
                          <TableHead className="hidden h-control text-xs font-medium text-muted-foreground md:table-cell">
                            参数 / Payload
                          </TableHead>
                          <TableHead className="hidden h-control text-xs font-medium text-muted-foreground lg:table-cell">
                            说明
                          </TableHead>
                          <TableHead className="hidden h-control text-xs font-medium text-muted-foreground sm:table-cell">
                            会话
                          </TableHead>
                          <TableHead className="h-control text-xs font-medium text-muted-foreground">
                            更新时间
                          </TableHead>
                          <TableHead className="h-control w-10 pr-4">
                            <span className="sr-only">查看详情</span>
                          </TableHead>
                        </TableRow>
                      </TableHeader>
                      <TableBody>
                        {items.map((item) => {
                          const categoryText = item.category_label || vulnCategoryLabel(item.category);
                          const targetPath = item.path || item.url || "—";
                          return (
                            <TableRow
                              key={item.id}
                              tabIndex={0}
                              data-testid={`vulns-row-${item.id}`}
                              data-category={item.category}
                              data-verdict={item.verdict}
                              data-project-id={item.project_id ?? undefined}
                              onClick={() => openDetail(item)}
                              onKeyDown={(event) => {
                                if (event.target !== event.currentTarget) return;
                                if (event.key === "Enter" || event.key === " ") {
                                  event.preventDefault();
                                  openDetail(item);
                                }
                              }}
                              className="cursor-pointer outline-none focus-visible:bg-accent/50"
                            >
                              <TableCell className="py-3 pl-4 align-top">
                                <span className={CATEGORY_BADGE_CLASS} data-testid={`vulns-cell-category-${item.id}`}>
                                  {categoryText}
                                </span>
                                <div className="mt-1 font-mono text-[10px] text-muted-foreground">
                                  #{item.id} ·{" "}
                                  {isManualTrafficId(item.traffic_id) ? "手动记录" : `traffic #${item.traffic_id}`}
                                </div>
                                {showProjectTags ? <ProjectTag projectId={item.project_id} className="mt-1" /> : null}
                              </TableCell>
                              <TableCell className="py-3 align-top">
                                <span
                                  className={cn(
                                    "inline-flex h-control-xs items-center rounded-full border px-2 text-[11px] leading-none font-medium whitespace-nowrap",
                                    vulnVerdictBadgeClass(item.verdict),
                                  )}
                                  data-testid={`vulns-cell-verdict-${item.id}`}
                                >
                                  {vulnVerdictLabel(item.verdict)}
                                </span>
                                {item.confidence ? (
                                  <div className="mt-1 text-[10px] text-muted-foreground">置信度 {item.confidence}</div>
                                ) : null}
                              </TableCell>
                              <TableCell className="max-w-60 py-3 align-top">
                                <div className="flex min-w-0 items-center gap-2">
                                  {item.method ? (
                                    <span
                                      className={cn(
                                        "inline-flex shrink-0 items-center rounded-xs border px-1 py-1 font-mono text-[10px] leading-none font-semibold",
                                        methodBadgeClass(item.method),
                                      )}
                                    >
                                      {item.method}
                                    </span>
                                  ) : null}
                                  <span
                                    className="min-w-0 truncate font-mono text-[11.5px]"
                                    title={`${item.method ?? ""} ${item.url || item.path || ""}`.trim()}
                                    data-testid={`vulns-cell-target-${item.id}`}
                                  >
                                    {targetPath}
                                  </span>
                                </div>
                                {item.url && item.url !== targetPath ? (
                                  <div
                                    className="mt-1 truncate font-mono text-[10px] text-muted-foreground"
                                    title={item.url}
                                  >
                                    {item.url}
                                  </div>
                                ) : null}
                              </TableCell>
                              <TableCell className="hidden max-w-60 py-3 align-top md:table-cell">
                                {item.param || item.payload || item.poc ? (
                                  <div className="space-y-1">
                                    {item.param ? (
                                      <div
                                        className="truncate font-mono text-[11px]"
                                        title={item.param}
                                        data-testid={`vulns-cell-param-${item.id}`}
                                      >
                                        {item.param}
                                      </div>
                                    ) : null}
                                    {item.payload ? (
                                      <div
                                        className="truncate font-mono text-[11px] text-muted-foreground"
                                        title={item.payload}
                                        data-testid={`vulns-cell-payload-${item.id}`}
                                      >
                                        {item.payload}
                                      </div>
                                    ) : null}
                                    {item.poc ? (
                                      <div
                                        className="truncate font-mono text-[10px] text-muted-foreground"
                                        title={item.poc}
                                        data-testid={`vulns-cell-poc-${item.id}`}
                                      >
                                        含可复现 PoC
                                      </div>
                                    ) : null}
                                  </div>
                                ) : (
                                  <span className="text-xs text-muted-foreground">—</span>
                                )}
                              </TableCell>
                              <TableCell className="hidden max-w-55 py-3 align-top lg:table-cell">
                                {item.note ? (
                                  <p
                                    className="line-clamp-2 text-xs leading-relaxed break-words text-muted-foreground"
                                    title={item.note}
                                    data-testid={`vulns-cell-note-${item.id}`}
                                  >
                                    {item.note}
                                  </p>
                                ) : (
                                  <span className="text-xs text-muted-foreground">—</span>
                                )}
                              </TableCell>
                              <TableCell className="hidden py-3 align-top sm:table-cell">
                                {item.session_id ? (
                                  <AppLink
                                    href={`/chat?session=${encodeURIComponent(item.session_id)}`}
                                    onClick={(event) => event.stopPropagation()}
                                    onKeyDown={(event) => {
                                      if (event.key === "Enter" || event.key === " ") {
                                        event.stopPropagation();
                                      }
                                    }}
                                    title={`在对话页打开会话 ${item.session_id}`}
                                    data-testid={`vulns-cell-session-${item.id}`}
                                    className="inline-flex max-w-30 items-center gap-1 truncate font-mono text-[11px] text-sky-600 hover:underline dark:text-sky-400"
                                  >
                                    {shortVulnSessionId(item.session_id)}
                                  </AppLink>
                                ) : (
                                  <span className="text-xs text-muted-foreground">—</span>
                                )}
                              </TableCell>
                              <TableCell
                                className="py-3 align-top text-xs whitespace-nowrap text-muted-foreground"
                                title={formatDateTime(item.updated_at)}
                              >
                                {formatRelativeTime(item.updated_at) || "—"}
                              </TableCell>
                              <TableCell className="py-3 pr-4 text-right align-top text-muted-foreground">
                                <span className="inline-flex items-center gap-1 text-[11px]">
                                  <span className="sr-only">查看详情</span>
                                  <ChevronRight className="ml-auto size-icon" aria-hidden="true" />
                                </span>
                              </TableCell>
                            </TableRow>
                          );
                        })}
                      </TableBody>
                    </Table>
                  </CardContent>
                </Card>
                {!initialLoading && total > 0 ? (
                  <div
                    className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-muted-foreground"
                    data-testid="vulns-pagination"
                  >
                    <span className="tabular-nums" data-testid="vulns-pagination-info">
                      第 {currentPage} / {totalPages} 页 · 每页 {VULNS_PAGE_SIZE} 条
                    </span>
                    <div className="flex items-center gap-1">
                      <Button
                        type="button"
                        variant="outline"
                        size="xs"
                        onClick={() => changePage(Math.max(0, offset - VULNS_PAGE_SIZE))}
                        disabled={!canPrevPage}
                        aria-label="上一页"
                        title="上一页"
                        data-testid="vulns-page-prev"
                        className="h-control-sm gap-1 px-2 text-[11px]"
                      >
                        <ChevronLeft className="size-icon" aria-hidden="true" />
                        上一页
                      </Button>
                      <Button
                        type="button"
                        variant="outline"
                        size="xs"
                        onClick={() => changePage(offset + VULNS_PAGE_SIZE)}
                        disabled={!canNextPage}
                        aria-label="下一页"
                        title="下一页"
                        data-testid="vulns-page-next"
                        className="h-control-sm gap-1 px-2 text-[11px]"
                      >
                        下一页
                        <ChevronRight className="size-icon" aria-hidden="true" />
                      </Button>
                    </div>
                  </div>
                ) : null}
              </>
            )}
          </>
        )}
      </PageContainer>

      <Sheet open={detailOpen && selectedRecord !== null} onOpenChange={handleDetailOpenChange}>
        <SheetContent
          side="right"
          showCloseButton={false}
          className="w-full gap-0 p-0 sm:max-w-2xl"
          data-testid="vulns-detail"
        >
          {selectedRecord ? (
            <>
              <SheetHeader className="shrink-0 space-y-2 border-b px-4 py-4 text-left">
                <div className="flex items-start justify-between gap-2">
                  <div className="min-w-0 space-y-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <Badge variant="secondary" className="h-control-xs rounded-full px-2 font-mono text-[11px]">
                        #{selectedRecord.id}
                      </Badge>
                      <span className={CATEGORY_BADGE_CLASS}>
                        {selectedRecord.category_label || vulnCategoryLabel(selectedRecord.category)}
                      </span>
                      <span
                        className={cn(
                          "inline-flex h-control-xs items-center rounded-full border px-2 text-[11px] leading-none font-medium",
                          vulnVerdictBadgeClass(selectedRecord.verdict),
                        )}
                        data-testid="vulns-detail-verdict"
                      >
                        {vulnVerdictLabel(selectedRecord.verdict)}
                      </span>
                      {selectedRecord.confidence ? (
                        <span className="inline-flex h-control-xs items-center rounded-full bg-muted/60 px-2 text-[11px] text-muted-foreground">
                          置信度 {selectedRecord.confidence}
                        </span>
                      ) : null}
                      {selectedProjectTag}
                    </div>
                    <SheetTitle className="text-base">
                      {selectedRecord.category_label || vulnCategoryLabel(selectedRecord.category)} · 漏洞记录 #
                      {selectedRecord.id}
                    </SheetTitle>
                    <SheetDescription className="text-xs">
                      由 {selectedRecord.author || "AI"} 写入 · 更新于{" "}
                      {formatDateTime(selectedRecord.updated_at) || "—"}
                    </SheetDescription>
                  </div>
                  <Button
                    type="button"
                    variant="ghost"
                    size="icon-xs"
                    onClick={() => handleDetailOpenChange(false)}
                    aria-label="关闭漏洞详情"
                    title="关闭"
                    data-testid="vulns-detail-close"
                    className="shrink-0 text-muted-foreground hover:text-foreground"
                  >
                    <X />
                  </Button>
                </div>
              </SheetHeader>

              <div className="scrollbar-thin min-h-0 flex-1 space-y-4 overflow-y-auto px-4 py-4">
                <dl className="grid grid-cols-1 gap-3 rounded-sm border bg-muted/15 p-3 sm:grid-cols-2">
                  <DetailField label="作者">{selectedRecord.author || "AI"}</DetailField>
                  <DetailField label="项目">
                    {selectedRecord.project_id === undefined ? (
                      <span className="text-muted-foreground">—</span>
                    ) : (
                      <ProjectTag projectId={selectedRecord.project_id} />
                    )}
                  </DetailField>
                  <DetailField label="会话">
                    {selectedRecord.session_id ? (
                      <AppLink
                        href={`/chat?session=${encodeURIComponent(selectedRecord.session_id)}`}
                        title={selectedRecord.session_id}
                        data-testid="vulns-detail-session"
                        className="inline-flex max-w-full items-center gap-1 font-mono text-xs text-sky-600 hover:underline dark:text-sky-400"
                      >
                        <span className="truncate">{shortVulnSessionId(selectedRecord.session_id, 24)}</span>
                        <ExternalLink className="size-icon shrink-0" aria-hidden="true" />
                      </AppLink>
                    ) : (
                      <span className="text-muted-foreground">—</span>
                    )}
                  </DetailField>
                  <DetailField label="创建时间">
                    <span className="font-mono text-[11px]" title={formatDateTime(selectedRecord.created_at)}>
                      {formatDateTime(selectedRecord.created_at) || "—"}
                    </span>
                  </DetailField>
                  <DetailField label="更新时间">
                    <span className="font-mono text-[11px]" title={formatRelativeTime(selectedRecord.updated_at)}>
                      {formatDateTime(selectedRecord.updated_at) || "—"}
                    </span>
                  </DetailField>
                  <DetailField label="目标请求" className="sm:col-span-2">
                    <div className="flex flex-wrap items-center gap-2">
                      {selectedRecord.method ? (
                        <span
                          className={cn(
                            "inline-flex shrink-0 items-center rounded-xs border px-1 py-1 font-mono text-[10px] leading-none font-semibold",
                            methodBadgeClass(selectedRecord.method),
                          )}
                        >
                          {selectedRecord.method}
                        </span>
                      ) : null}
                      <span className="min-w-0 font-mono text-xs break-all">{selectedRecord.path || "—"}</span>
                    </div>
                    {selectedRecord.url ? (
                      <div className="mt-1 flex items-start gap-1">
                        <span
                          className="min-w-0 flex-1 font-mono text-[11px] break-all text-muted-foreground"
                          data-testid="vulns-detail-url"
                        >
                          {selectedRecord.url}
                        </span>
                        <CopyIconButton text={selectedRecord.url} label="复制 URL" />
                      </div>
                    ) : null}
                  </DetailField>
                </dl>

                <section className="space-y-2">
                  <h3 className="text-xs font-medium text-muted-foreground">参数</h3>
                  {selectedRecord.param ? (
                    <span
                      className="inline-flex max-w-full rounded-xs border bg-muted/40 px-2 py-1 font-mono text-[11.5px] break-all"
                      data-testid="vulns-detail-param"
                    >
                      {selectedRecord.param}
                    </span>
                  ) : (
                    <p className="text-xs text-muted-foreground">（未记录参数）</p>
                  )}
                </section>

                <section className="space-y-2">
                  <div className="flex items-center justify-between gap-2">
                    <h3 className="text-xs font-medium text-muted-foreground">
                      PoC（HTTP 报文 / curl，可直接粘贴到 Burp / Yakit 重放）
                    </h3>
                    {selectedRecord.poc ? <CopyIconButton text={selectedRecord.poc} label="复制 PoC" /> : null}
                  </div>
                  {selectedRecord.poc ? (
                    <pre
                      className="scrollbar-thin max-h-80 overflow-auto rounded-sm border bg-muted/30 p-3 font-mono text-[11.5px] leading-relaxed whitespace-pre select-text"
                      data-testid="vulns-detail-poc"
                    >
                      {selectedRecord.poc}
                    </pre>
                  ) : (
                    <p className="text-xs text-muted-foreground">（未记录 PoC）</p>
                  )}
                </section>

                <section className="space-y-2">
                  <div className="flex items-center justify-between gap-2">
                    <h3 className="text-xs font-medium text-muted-foreground">Payload</h3>
                    {selectedRecord.payload ? (
                      <CopyIconButton text={selectedRecord.payload} label="复制 Payload" />
                    ) : null}
                  </div>
                  {selectedRecord.payload ? (
                    <pre
                      className="scrollbar-thin max-h-72 overflow-auto rounded-sm border bg-muted/30 p-3 font-mono text-[11.5px] leading-relaxed break-words whitespace-pre-wrap select-text"
                      data-testid="vulns-detail-payload"
                    >
                      {selectedRecord.payload}
                    </pre>
                  ) : (
                    <p className="text-xs text-muted-foreground">（未记录 Payload）</p>
                  )}
                </section>

                <section className="space-y-2">
                  <h3 className="text-xs font-medium text-muted-foreground">说明 / 证据</h3>
                  {selectedRecord.note ? (
                    <p
                      className="rounded-sm border bg-muted/20 p-3 text-xs leading-relaxed break-words whitespace-pre-wrap select-text"
                      data-testid="vulns-detail-note"
                    >
                      {selectedRecord.note}
                    </p>
                  ) : (
                    <p className="text-xs text-muted-foreground">（无说明）</p>
                  )}
                </section>

                <section className="space-y-2">
                  <h3 className="text-xs font-medium text-muted-foreground">关联流量</h3>
                  <div className="flex flex-wrap items-center gap-2" data-testid="vulns-detail-related">
                    {isManualTrafficId(selectedRecord.traffic_id) ? (
                      <span className="text-[11px] text-muted-foreground" data-testid="vulns-detail-manual">
                        手动记录 · 无关联抓包（由 curl/bash 等抓包库之外的测试记录）
                      </span>
                    ) : (
                      <>
                        <span className="text-[11px] text-muted-foreground">主流量</span>
                        <TrafficLinkButton id={selectedRecord.traffic_id} />
                      </>
                    )}
                    {selectedRecord.related_traffic_ids.length > 0 ? (
                      <span className="text-[11px] text-muted-foreground">关联</span>
                    ) : null}
                    {selectedRecord.related_traffic_ids.map((id) => (
                      <TrafficLinkButton key={id} id={id} />
                    ))}
                  </div>
                  {isManualTrafficId(selectedRecord.traffic_id) ? null : (
                    <p className="text-[10px] leading-relaxed text-muted-foreground">
                      点击流量编号在流量页直接定位并查看该请求详情；流量详情面板会展示本条 AI 测试标注。
                    </p>
                  )}
                </section>
              </div>

              <div className="glass-bar flex shrink-0 flex-col gap-2 border-t px-4 py-3">
                <div className="flex flex-wrap items-center gap-1" data-testid="vulns-verdict-edit">
                  <span className="text-[11px] text-muted-foreground">标记为</span>
                  {VULN_VERDICTS.map((verdict) => {
                    const active = selectedRecord.verdict === verdict.value;
                    return (
                      <Button
                        key={verdict.value}
                        type="button"
                        variant={active ? "default" : "outline"}
                        size="xs"
                        disabled={verdictSaving !== null || active}
                        aria-pressed={active}
                        onClick={() => void handleSetVerdict(verdict.value)}
                        data-testid={`vulns-verdict-set-${verdict.value}`}
                        className="h-control-sm flex-1 px-2 text-[11px] sm:h-control-xs sm:flex-none"
                      >
                        {verdictSaving === verdict.value ? <Loader2 className="size-icon animate-spin" /> : null}
                        {verdict.label}
                      </Button>
                    );
                  })}
                </div>
                <div className="flex items-center justify-end border-t border-border/60 pt-2">
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    onClick={() => setDeleteDialogOpen(true)}
                    disabled={deleting}
                    data-testid="vulns-detail-delete"
                    className="h-control-sm gap-2 text-xs text-destructive hover:border-destructive/40 hover:bg-destructive/10 hover:text-destructive"
                  >
                    <Trash2 className="size-icon" />
                    删除
                  </Button>
                </div>
              </div>
            </>
          ) : null}
        </SheetContent>
      </Sheet>

      <Dialog
        open={deleteDialogOpen}
        onOpenChange={(open) => {
          if (!deleting) setDeleteDialogOpen(open);
        }}
      >
        <DialogContent data-testid="vulns-delete-dialog" showCloseButton={false} className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2 text-base">
              <Trash2 className="size-icon text-destructive" aria-hidden="true" />
              删除这条漏洞标注？
            </DialogTitle>
            <DialogDescription className="text-xs leading-relaxed">
              {selectedRecord
                ? `将永久删除 #${selectedRecord.id}（${vulnCategoryLabel(selectedRecord.category, selectedRecord.category_label)} · ${vulnVerdictLabel(selectedRecord.verdict)}），此操作不可撤销。`
                : "此操作不可撤销。"}
            </DialogDescription>
          </DialogHeader>
          <DialogFooter>
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => setDeleteDialogOpen(false)}
              disabled={deleting}
              data-testid="vulns-delete-cancel"
              className="h-control-sm text-xs"
            >
              取消
            </Button>
            <Button
              type="button"
              variant="destructive"
              size="sm"
              onClick={() => void handleConfirmDelete()}
              disabled={deleting}
              data-testid="vulns-delete-confirm"
              className="h-control-sm gap-2 text-xs"
            >
              {deleting ? <Loader2 className="size-icon animate-spin" /> : <Trash2 className="size-icon" />}
              {deleting ? "删除中…" : "确认删除"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
