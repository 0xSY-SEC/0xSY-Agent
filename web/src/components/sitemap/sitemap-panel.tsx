"use client";

import {
  ArrowLeftRight,
  ChevronsDown,
  ChevronsUp,
  FileSearch,
  GripVertical,
  List,
  ListTree,
  Loader2,
  Maximize2,
  Network,
  PanelRightClose,
  PanelRightOpen,
  RefreshCw,
  RotateCcw,
  Search,
  Send,
  Sparkles,
  Trash2,
  Waypoints,
  X,
} from "lucide-react";
import dynamic from "next/dynamic";
import * as React from "react";
import { toast } from "sonner";
import { useAppStore } from "@/components/app-store";
import { PROJECT_FILTER_ACTIVE, ProjectFilter, resolveProjectFilterId } from "@/components/projects/project-filter";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { openSessionEvents } from "@/lib/api";
import {
  clearSitemap,
  fetchSitemapChildren,
  fetchSitemapOverview,
  isSitemapCategoryFilter,
  overviewToTreeNodes,
  SITEMAP_CATEGORY_TAG_LABELS,
  SITEMAP_CATEGORY_TAGS,
  type SitemapBrowserMeta,
  type SitemapCategoryFilter,
  type SitemapNode,
  type SitemapOverviewTotals,
  subscribeSitemapStream,
} from "@/lib/sitemap";
import {
  extractToolActionFromEvent,
  extractUrlsFromToolInput,
  layoutSitemapTree,
  matchToolCandidatesToTree,
  mergeChildrenById,
  type SitemapLayoutItem,
  type SitemapMatchItem,
} from "@/lib/sitemap-layout";
import {
  type AiTraceInfo,
  loadSitemapPinned,
  type SitemapFloatPos,
  saveSitemapPinned,
  sendSitemapNodesToAi,
} from "@/lib/sitemap-store";
import { cn, errorMessage, isAbortError } from "@/lib/utils";
import type { SitemapFlowNode, SitemapFlowNodeData, SitemapNodeChangeEvent } from "./sitemap-canvas";
import { SitemapIntelView } from "./sitemap-intel-view";
import { SitemapNodeDetailPanel } from "./sitemap-node-detail";
import { SitemapPathList, SitemapTreeView } from "./sitemap-tree-view";
import { TopologyPanel, useSessionTopology } from "./topology-panel";

const SitemapCanvas = dynamic(() => import("./sitemap-canvas").then((mod) => mod.SitemapCanvas), {
  ssr: false,
  loading: () => (
    <div className="flex h-full w-full items-center justify-center gap-2 text-xs text-muted-foreground">
      <Loader2 className="size-icon shrink-0 animate-spin" />
      正在加载画布…
    </div>
  ),
});

export interface SitemapPanelProps {
  sessionId: string | null;
  embedded?: boolean;
  onRequestFloat?: () => void;
  onRequestDock?: () => void;
  onClose?: () => void;
}

interface ChildPageMeta {
  total: number;
  nextOffset: number;
  hasMore: boolean;
}

interface NodeContextInfo {
  browserInstance: string;
  siteOrigin: string;
  ownerBrowser: SitemapBrowserMeta | null;
}

interface FilterState {
  view: "js" | "paths";
  query: string;
  onlyHidden: boolean;
  includeAssets: boolean;
  hideThirdParty: boolean;
  /** Resolved project scope (`null` = 全部项目). */
  projectId: string | null;
  categoryTag: SitemapCategoryFilter;
  querySig: string;
}

const PAGE_SIZE = 120;
/** Tools whose inputs represent actual network targets; file-edit/bash text URLs must not light up AI traces. */
const AI_TRACE_TOOLS = new Set([
  "browser",
  "browser_open",
  "web_fetch",
  "web_search",
  "site_map",
  "traffic_replay",
  "http_request",
]);

function abortableDelay(ms: number, signal: AbortSignal): Promise<void> {
  return new Promise((resolve) => {
    if (signal.aborted) {
      resolve();
      return;
    }
    const timer = setTimeout(() => {
      signal.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    const onAbort = () => {
      clearTimeout(timer);
      signal.removeEventListener("abort", onAbort);
      resolve();
    };
    signal.addEventListener("abort", onAbort, { once: true });
  });
}

function FilterChip(props: {
  active: boolean;
  onClick: () => void;
  testId?: string;
  title?: string;
  activeClassName?: string;
  icon?: React.ReactNode;
  children: React.ReactNode;
}) {
  return (
    <button
      type="button"
      aria-pressed={props.active}
      data-testid={props.testId}
      title={props.title}
      onClick={props.onClick}
      className={cn(
        "inline-flex h-control-sm shrink-0 items-center gap-1 rounded-sm border px-2 text-[11px] font-medium transition-colors",
        props.active
          ? (props.activeClassName ?? "border-primary/40 bg-primary/10 text-primary")
          : "border-border bg-background/60 text-muted-foreground hover:bg-muted/60 hover:text-foreground",
      )}
    >
      {props.icon}
      {props.children}
    </button>
  );
}

function PanelModeSwitch({
  mode,
  topologyNodeCount,
  onChange,
}: {
  mode: "web" | "topology" | "intel";
  topologyNodeCount: number;
  onChange: (mode: "web" | "topology" | "intel") => void;
}) {
  return (
    // biome-ignore lint/a11y/useSemanticElements: compact segmented toolbar control wrapping buttons
    <div
      className="inline-flex max-w-full flex-wrap items-center rounded-md border bg-muted/30 p-1"
      role="group"
      aria-label="路径图视图"
    >
      <button
        type="button"
        aria-pressed={mode === "web"}
        data-testid="sitemap-panel-mode-web"
        onClick={() => onChange("web")}
        className={cn(
          "inline-flex h-control-xs items-center gap-1 rounded-sm px-1.5 text-[11px] font-medium transition-colors @sm:px-2",
          mode === "web" ? "bg-background text-foreground shadow-xs" : "text-muted-foreground hover:text-foreground",
        )}
      >
        <Waypoints className="hidden size-icon @sm:block" aria-hidden="true" />
        网站路径
      </button>
      <button
        type="button"
        aria-pressed={mode === "topology"}
        data-testid="sitemap-panel-mode-topology"
        onClick={() => onChange("topology")}
        className={cn(
          "inline-flex h-control-xs items-center gap-1 rounded-sm px-1.5 text-[11px] font-medium transition-colors @sm:px-2",
          mode === "topology"
            ? "bg-background text-foreground shadow-xs"
            : "text-muted-foreground hover:text-foreground",
        )}
      >
        <Network className="hidden size-icon @sm:block" aria-hidden="true" />
        网络拓扑
        {topologyNodeCount > 0 ? (
          <span className="rounded-full bg-muted px-2 text-[10px] tabular-nums opacity-80">{topologyNodeCount}</span>
        ) : null}
      </button>
      <button
        type="button"
        aria-pressed={mode === "intel"}
        data-testid="sitemap-panel-mode-intel"
        onClick={() => onChange("intel")}
        className={cn(
          "inline-flex h-control-xs items-center gap-1 rounded-sm px-1.5 text-[11px] font-medium transition-colors @sm:px-2",
          mode === "intel" ? "bg-background text-foreground shadow-xs" : "text-muted-foreground hover:text-foreground",
        )}
      >
        <FileSearch className="hidden size-icon @sm:block" aria-hidden="true" />
        JS 情报
      </button>
    </div>
  );
}

function SitemapPanelInner(props: SitemapPanelProps) {
  const { sessionId, embedded = false, onRequestFloat, onRequestDock, onClose } = props;

  const { projects, sessions, activeProjectId } = useAppStore();
  // Scope & filter state
  const [scope, setScope] = React.useState<"session" | "all">(sessionId ? "session" : "all");
  const activeSessionId = scope === "session" && sessionId ? sessionId : null;
  const [projectFilter, setProjectFilter] = React.useState(PROJECT_FILTER_ACTIVE);
  const filterProjectId = resolveProjectFilterId(projectFilter, activeProjectId);
  /** The session's own project (not the sitemap filter token) for session-scoped endpoints. */
  const sessionProjectId = React.useMemo(() => {
    if (!sessionId) return activeProjectId;
    const listed = sessions.find((session) => session.id === sessionId)?.project_id?.trim();
    return listed || activeProjectId || null;
  }, [sessions, sessionId, activeProjectId]);
  const [displayMode, setDisplayMode] = React.useState<"tree" | "list" | "graph">("tree");
  const [treeBy, setTreeBy] = React.useState<"dir" | "js">("dir");
  const [browserFilter, setBrowserFilter] = React.useState("");
  const [treeSiteSel, setTreeSiteSel] = React.useState("");
  const [extraNodes, setExtraNodes] = React.useState<Record<string, SitemapNode>>({});
  const [treeRefreshKey, setTreeRefreshKey] = React.useState(0);
  const [view, setView] = React.useState<"js" | "paths">("js");
  const [direction, setDirection] = React.useState<"LR" | "TB">("LR");
  const [searchInput, setSearchInput] = React.useState("");
  const [query, setQuery] = React.useState("");
  const [onlyHidden, setOnlyHidden] = React.useState(false);
  const [includeAssets, setIncludeAssets] = React.useState(false);
  const [hideThirdParty, setHideThirdParty] = React.useState(true);
  const [categoryTag, setCategoryTag] = React.useState<SitemapCategoryFilter>("all");
  const [showAiTrace, setShowAiTrace] = React.useState(true);
  const [panelModeState, setPanelModeState] = React.useState<{
    sessionId: string | null;
    mode: "web" | "topology" | "intel";
  }>({
    sessionId,
    mode: "web",
  });
  const panelMode = panelModeState.sessionId === sessionId ? panelModeState.mode : "web";
  const modeSessionRef = React.useRef<string | null>(sessionId);
  const manualModeRef = React.useRef(false);
  // Live network/attack topology for the current session: the shared topology store loads the
  // lightweight `/topology` snapshot once per session (also providing the node count for
  // auto-selection) and only keeps the SSE stream open while the topology view is visible,
  // avoiding a second long-lived SSE competing with the AI trace stream.
  const topologyState = useSessionTopology(sessionId, panelMode === "topology", sessionProjectId);
  const topologyNodeCount = topologyState.topology?.nodes.length ?? 0;

  // Overview & lazy tree state
  const [browsers, setBrowsers] = React.useState<SitemapNode[]>([]);
  const [sitesByBrowser, setSitesByBrowser] = React.useState<Record<string, SitemapNode[]>>({});
  const [totals, setTotals] = React.useState<SitemapOverviewTotals>({
    browsers: 0,
    sites: 0,
    scripts: 0,
    endpoints: 0,
    hidden: 0,
  });
  const [overviewEnabled, setOverviewEnabled] = React.useState(true);
  const [overviewLoading, setOverviewLoading] = React.useState(false);
  const [overviewError, setOverviewError] = React.useState<string | null>(null);
  /** Scope key (`session|project`) whose overview data is currently loaded; null while loading. */
  const [overviewScopeKey, setOverviewScopeKey] = React.useState<string | null>(null);
  const overviewScopeKeyNow = `${activeSessionId ?? "all"}|${filterProjectId ?? "all"}`;
  const overviewScopeKeyRef = React.useRef(overviewScopeKeyNow);
  overviewScopeKeyRef.current = overviewScopeKeyNow;
  const [expanded, setExpanded] = React.useState<Record<string, boolean>>({});
  const [childrenByParent, setChildrenByParent] = React.useState<Record<string, SitemapNode[]>>({});
  const [childMeta, setChildMeta] = React.useState<Record<string, ChildPageMeta>>({});
  const [loadingParents, setLoadingParents] = React.useState<Record<string, boolean>>({});
  const [pinnedPositions, setPinnedPositions] = React.useState<Record<string, SitemapFloatPos>>(() =>
    loadSitemapPinned(),
  );
  const [selectedNodeIds, setSelectedNodeIds] = React.useState<string[]>([]);
  const [detailNodeId, setDetailNodeId] = React.useState<string | null>(null);
  const [fitSignal, setFitSignal] = React.useState(1);
  const [fitFocusIds, setFitFocusIds] = React.useState<string[]>([]);
  const [batchBusy, setBatchBusy] = React.useState(false);
  const [clearBusy, setClearBusy] = React.useState(false);
  const [manualBusy, setManualBusy] = React.useState(false);
  const [aiTrace, setAiTrace] = React.useState<Record<string, AiTraceInfo>>({});
  const [aiTraceConnected, setAiTraceConnected] = React.useState(false);

  // Refs for concurrency guards, caches, and async callbacks
  const mountedRef = React.useRef(true);
  const mountCtrlRef = React.useRef<AbortController | null>(null);
  const loadingParentsRef = React.useRef<Set<string>>(new Set());
  const childMetaRef = React.useRef<Record<string, ChildPageMeta>>({});
  const childrenByParentRef = React.useRef<Record<string, SitemapNode[]>>({});
  const expandedRef = React.useRef<Record<string, boolean>>({});
  const ctxByNodeRef = React.useRef<Map<string, NodeContextInfo>>(new Map());
  const logicalParentRef = React.useRef<Map<string, string | null>>(new Map());
  const sigStateRef = React.useRef<{ attempted: Map<string, string>; loaded: Map<string, string> }>({
    attempted: new Map(),
    loaded: new Map(),
  });
  const overviewReqRef = React.useRef(0);
  const overviewCtrlRef = React.useRef<AbortController | null>(null);
  const overviewScopeIdRef = React.useRef<string>("");
  const fitTimerRef = React.useRef<number | null>(null);
  const refreshSeqRef = React.useRef(0);
  const autoExpandKeyRef = React.useRef<string>("");
  const autoExpandedOnceRef = React.useRef(false);
  const pendingAutoFitRef = React.useRef(false);
  const pendingFitParentRef = React.useRef<string | null>(null);
  const renderedSiteScriptIdsRef = React.useRef<Set<string>>(new Set());
  const matchItemsRef = React.useRef<SitemapMatchItem[]>([]);
  const nodeIndexRef = React.useRef<Map<string, SitemapNode>>(new Map());
  const incrementalRef = React.useRef<() => Promise<void>>(async () => {});

  const filterState = React.useMemo<FilterState>(() => {
    return {
      view,
      query,
      onlyHidden,
      includeAssets,
      hideThirdParty,
      projectId: filterProjectId,
      categoryTag,
      querySig: [
        activeSessionId ?? "all",
        filterProjectId ?? "all",
        browserFilter,
        view,
        query,
        onlyHidden ? "1" : "0",
        includeAssets ? "1" : "0",
        hideThirdParty ? "1" : "0",
        categoryTag,
      ].join("|"),
    };
  }, [
    view,
    query,
    onlyHidden,
    includeAssets,
    hideThirdParty,
    activeSessionId,
    filterProjectId,
    browserFilter,
    categoryTag,
  ]);
  const filterRef = React.useRef<FilterState>(filterState);
  React.useEffect(() => {
    filterRef.current = filterState;
  }, [filterState]);

  React.useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      mountCtrlRef.current?.abort();
      mountCtrlRef.current = null;
      overviewCtrlRef.current?.abort();
      overviewCtrlRef.current = null;
      if (fitTimerRef.current !== null) {
        window.clearTimeout(fitTimerRef.current);
        fitTimerRef.current = null;
      }
    };
  }, []);

  React.useEffect(() => {
    if (!sessionId && scope === "session") setScope("all");
  }, [sessionId, scope]);

  // Project scope changes (dropdown or sidebar active project) invalidate the browser instance
  // filter and transient selection — browsers belong to the previous project scope.
  const prevFilterProjectIdRef = React.useRef<string | null>(filterProjectId);
  React.useEffect(() => {
    if (prevFilterProjectIdRef.current === filterProjectId) return;
    prevFilterProjectIdRef.current = filterProjectId;
    setBrowserFilter("");
    setTreeSiteSel("");
    setDetailNodeId(null);
    setSelectedNodeIds([]);
    setExtraNodes({});
    setTreeRefreshKey((k) => k + 1);
  }, [filterProjectId]);

  React.useEffect(() => {
    const timer = window.setTimeout(() => setQuery(searchInput.trim()), 300);
    return () => window.clearTimeout(timer);
  }, [searchInput]);

  React.useEffect(() => {
    saveSitemapPinned(pinnedPositions);
  }, [pinnedPositions]);

  const applyExpanded = React.useCallback((updater: (prev: Record<string, boolean>) => Record<string, boolean>) => {
    setExpanded((prev) => {
      const next = updater(prev);
      expandedRef.current = next;
      return next;
    });
  }, []);

  const loadChildren = React.useCallback(
    async (
      parent: SitemapNode,
      opts?: { mode?: "replace" | "merge" | "append"; offset?: number; limit?: number },
    ): Promise<void> => {
      if (parent.kind !== "site" && parent.kind !== "script") return;
      const mode = opts?.mode ?? "replace";
      // Single-flight per parent prevents replace/append/merge races on the same node.
      if (loadingParentsRef.current.has(parent.id)) return;

      if (!mountCtrlRef.current) mountCtrlRef.current = new AbortController();
      const signal = mountCtrlRef.current.signal;
      const filters = filterRef.current;
      const isScript = parent.kind === "script";
      const ctx = ctxByNodeRef.current.get(parent.id);
      const browserInstance = ctx?.browserInstance || ctx?.ownerBrowser?.instance_key || "";
      const siteOrigin = ctx?.siteOrigin || (parent.kind === "site" ? parent.url || parent.title || "" : "");
      const offset = mode === "append" ? (childMetaRef.current[parent.id]?.nextOffset ?? 0) : (opts?.offset ?? 0);
      const limit = opts?.limit ?? PAGE_SIZE;
      const reqSig = filters.querySig;

      if (mode === "replace") sigStateRef.current.attempted.set(parent.id, reqSig);

      loadingParentsRef.current.add(parent.id);
      setLoadingParents((prev) => ({ ...prev, [parent.id]: true }));

      try {
        const res = await fetchSitemapChildren(
          {
            parent_kind: isScript ? "script" : "site",
            browser_instance: browserInstance,
            site: siteOrigin,
            script: isScript ? parent.id : undefined,
            project_id: filters.projectId,
            view: isScript ? "js" : filters.view,
            offset,
            limit,
            q: filters.query || undefined,
            source: filters.onlyHidden ? "js_only" : "all",
            include_assets: filters.includeAssets,
            hide_third_party: filters.hideThirdParty,
            category_tag: filters.categoryTag === "all" ? undefined : filters.categoryTag,
          },
          signal,
        );

        if (!mountedRef.current || signal.aborted) return;
        if (filterRef.current.querySig !== reqSig) {
          // Filters/scope changed while this request (replace, merge or append) was in flight:
          // never apply stale children from the previous filter signature.
          return;
        }
        sigStateRef.current.loaded.set(parent.id, reqSig);

        const parentCtx = ctxByNodeRef.current.get(parent.id);
        for (const child of res.nodes) {
          logicalParentRef.current.set(child.id, parent.id);
          if (parentCtx) ctxByNodeRef.current.set(child.id, { ...parentCtx });
        }

        const prevList = childrenByParentRef.current[parent.id] ?? [];
        const nextList =
          mode === "replace"
            ? mergeChildrenById([], res.nodes, { replace: true })
            : mergeChildrenById(prevList, res.nodes);
        childrenByParentRef.current[parent.id] = nextList;
        setChildrenByParent((prev) => ({ ...prev, [parent.id]: nextList }));

        const prevMeta = childMetaRef.current[parent.id];
        const totalCount = Math.max(res.total, nextList.length);
        const nextMeta: ChildPageMeta = {
          total: totalCount,
          nextOffset:
            mode === "merge"
              ? Math.max(prevMeta?.nextOffset ?? 0, res.next_offset)
              : Math.max(res.next_offset, offset + res.nodes.length),
          hasMore: mode === "replace" ? res.has_more || nextList.length < totalCount : nextList.length < totalCount,
        };
        childMetaRef.current[parent.id] = nextMeta;
        setChildMeta((prev) => ({ ...prev, [parent.id]: nextMeta }));
        if (pendingFitParentRef.current === parent.id) {
          pendingFitParentRef.current = null;
          const endpointChildren = nextList.some((c) => c.kind === "endpoint");
          if (endpointChildren) {
            pendingAutoFitRef.current = false;
            const focus = [parent.id, ...nextList.slice(0, 6).map((c) => c.id)];
            if (fitTimerRef.current !== null) window.clearTimeout(fitTimerRef.current);
            fitTimerRef.current = window.setTimeout(() => {
              fitTimerRef.current = null;
              if (!mountedRef.current) return;
              setFitFocusIds(focus);
              setFitSignal((s) => s + 1);
            }, 160);
          } else {
            pendingAutoFitRef.current = true;
          }
        }
      } catch (err) {
        if (!mountedRef.current || signal.aborted || isAbortError(err)) return;
        // Filters/scope changed while this children request was in flight: never surface its error.
        if (filterRef.current.querySig !== reqSig) return;
        if (mode !== "merge") {
          toast.error("加载子节点失败", { description: errorMessage(err) });
        }
      } finally {
        // A clear/scope switch rotates the controller: an aborted request must not touch the
        // loading lock or state owned by requests started after it.
        if (signal === mountCtrlRef.current?.signal) {
          loadingParentsRef.current.delete(parent.id);
          if (mountedRef.current) {
            setLoadingParents((prev) => ({ ...prev, [parent.id]: false }));
            const currentSig = filterRef.current.querySig;
            // Self-heal when filters changed during a single-flight request: the effect could not
            // start the new request while this parent was busy, so issue it now.
            if (
              currentSig !== reqSig &&
              expandedRef.current[parent.id] &&
              sigStateRef.current.loaded.get(parent.id) !== currentSig &&
              sigStateRef.current.attempted.get(parent.id) !== currentSig
            ) {
              void loadChildren(parent, { mode: "replace" });
            }
          }
        }
      }
    },
    [],
  );

  const loadOverview = React.useCallback(
    async (opts?: { silent?: boolean }): Promise<boolean> => {
      const silent = opts?.silent === true;
      const scopeKey = `${activeSessionId ?? "all"}|${filterProjectId ?? "all"}`;
      const reqId = ++overviewReqRef.current;
      overviewCtrlRef.current?.abort();
      const controller = new AbortController();
      overviewCtrlRef.current = controller;
      if (!silent) setOverviewLoading(true);
      try {
        const raw = await fetchSitemapOverview(
          { session_id: activeSessionId, project_id: filterProjectId },
          controller.signal,
        );
        if (!mountedRef.current || reqId !== overviewReqRef.current || controller.signal.aborted) return false;
        // Scope changed while this overview request was in flight: discard the stale result.
        if (overviewScopeKeyRef.current !== scopeKey) return false;
        const tree = overviewToTreeNodes(raw);
        setBrowsers(tree.browsers);
        const siteObj: Record<string, SitemapNode[]> = {};
        for (const [k, v] of tree.sitesByParent.entries()) siteObj[k] = v;
        setSitesByBrowser(siteObj);
        setTotals(tree.totals);
        setOverviewEnabled(tree.enabled);
        setOverviewError(null);
        setOverviewScopeKey(scopeKey);

        for (const b of tree.browsers) {
          const bCtx: NodeContextInfo = {
            browserInstance: b.browser?.instance_key || b.id,
            siteOrigin: "",
            ownerBrowser: b.browser,
          };
          ctxByNodeRef.current.set(b.id, bCtx);
          logicalParentRef.current.set(b.id, null);
          for (const s of tree.sitesByParent.get(b.id) ?? []) {
            ctxByNodeRef.current.set(s.id, { ...bCtx, siteOrigin: s.url || s.title || "" });
            logicalParentRef.current.set(s.id, b.id);
          }
        }

        const autoKey = `${activeSessionId ?? "all"}::${browserFilter}::${filterProjectId ?? "all"}`;
        if (autoExpandKeyRef.current !== autoKey) {
          autoExpandKeyRef.current = autoKey;
          const nextExpanded: Record<string, boolean> = {};
          let firstSite: SitemapNode | null = null;
          let firstNonEmptyBrowser: SitemapNode | null = null;
          for (const b of tree.browsers) {
            const list = tree.sitesByParent.get(b.id) ?? [];
            if (!firstNonEmptyBrowser && list.length > 0) firstNonEmptyBrowser = b;
            if (!firstSite && list.length > 0) firstSite = list[0];
          }
          const targetBrowser = firstNonEmptyBrowser ?? tree.browsers[0];
          if (targetBrowser) nextExpanded[targetBrowser.id] = true;
          // Default view is compact: browser → site only. Sites and scripts stay collapsed until
          // the user expands them (or uses the toolbar 展开网站 / 收起全部 controls).
          autoExpandedOnceRef.current = Boolean(firstSite);
          pendingAutoFitRef.current = true;
          applyExpanded(() => nextExpanded);
        }
        // Cold-start backfill race: the first overview may arrive before any site is indexed;
        // expand the browser once the site shows up via SSE refresh (site itself stays collapsed).
        if (!autoExpandedOnceRef.current) {
          const nonEmptyBrowser = tree.browsers.find((b) => (tree.sitesByParent.get(b.id) ?? []).length > 0);
          if (nonEmptyBrowser) {
            autoExpandedOnceRef.current = true;
            pendingAutoFitRef.current = true;
            applyExpanded((prev) => ({ ...prev, [nonEmptyBrowser.id]: true }));
          }
        }
        return true;
      } catch (err) {
        if (!mountedRef.current || reqId !== overviewReqRef.current || isAbortError(err)) return false;
        // A 403 (or any failure) from a superseded session/project scope is discarded silently.
        if (overviewScopeKeyRef.current !== scopeKey) return false;
        if (!silent) setOverviewError(errorMessage(err));
        return false;
      } finally {
        if (mountedRef.current && reqId === overviewReqRef.current) setOverviewLoading(false);
      }
    },
    [activeSessionId, filterProjectId, browserFilter, applyExpanded],
  );

  const sitemapOverviewEmpty = browsers.length === 0;

  // Initial load + reload on scope or browser instance filter change. Scope changes also drop the
  // lazy child-node cache so children from the previous session/project/browser never linger.
  React.useEffect(() => {
    if (fitTimerRef.current !== null) {
      window.clearTimeout(fitTimerRef.current);
      fitTimerRef.current = null;
    }
    const scopeId = `${activeSessionId ?? "all"}|${filterProjectId ?? "all"}`;
    if (overviewScopeIdRef.current !== scopeId) {
      // Scope changed: drop the previous session/project's overview data immediately so it is
      // never shown or interacted with while the new overview is loading (or if it fails).
      overviewScopeIdRef.current = scopeId;
      setBrowsers([]);
      setSitesByBrowser({});
      setTotals({ browsers: 0, sites: 0, scripts: 0, endpoints: 0, hidden: 0 });
      setOverviewError(null);
      setOverviewScopeKey(null);
    }
    childrenByParentRef.current = {};
    childMetaRef.current = {};
    sigStateRef.current.attempted.clear();
    sigStateRef.current.loaded.clear();
    logicalParentRef.current.clear();
    ctxByNodeRef.current.clear();
    loadingParentsRef.current.clear();
    setChildrenByParent({});
    setChildMeta({});
    setLoadingParents({});
    setExtraNodes({});
    setDetailNodeId(null);
    setSelectedNodeIds([]);
    applyExpanded(() => ({}));
    autoExpandKeyRef.current = "";
    autoExpandedOnceRef.current = false;
    void loadOverview();
  }, [activeSessionId, filterProjectId, loadOverview, applyExpanded]);

  const handleSelectPanelMode = React.useCallback(
    (mode: "web" | "topology" | "intel") => {
      manualModeRef.current = true;
      setPanelModeState({ sessionId, mode });
    },
    [sessionId],
  );

  // Switching sessions resets the manual-mode guard and lets auto-selection run again.
  React.useEffect(() => {
    if (modeSessionRef.current === sessionId) return;
    modeSessionRef.current = sessionId;
    manualModeRef.current = false;
    setPanelModeState({ sessionId, mode: "web" });
  }, [sessionId]);

  // Auto-select "网络拓扑" when this session has topology nodes but the sitemap overview is
  // empty, unless the user explicitly picked a mode in this session. (When overview has any
  // browser data we stay on the website paths view.)
  React.useEffect(() => {
    if (manualModeRef.current) return;
    if (!sessionId) return;
    if (overviewScopeKey !== overviewScopeKeyNow) return;
    if (overviewLoading || overviewError || !sitemapOverviewEmpty) return;
    if (topologyNodeCount === 0) return;
    setPanelModeState({ sessionId, mode: "topology" });
  }, [
    sessionId,
    sitemapOverviewEmpty,
    overviewLoading,
    overviewError,
    overviewScopeKey,
    overviewScopeKeyNow,
    topologyNodeCount,
  ]);

  // Switching views resets transient detail/selection so tree/list and graph selections stay coherent.
  const prevDisplayModeRef = React.useRef(displayMode);
  React.useEffect(() => {
    if (prevDisplayModeRef.current === displayMode) return;
    prevDisplayModeRef.current = displayMode;
    setDetailNodeId(null);
    setSelectedNodeIds([]);
  }, [displayMode]);

  const visibleBrowserNodes = React.useMemo(() => {
    if (!browserFilter) return browsers;
    return browsers.filter((b) => (b.browser?.instance_key || b.id) === browserFilter || b.id === browserFilter);
  }, [browsers, browserFilter]);

  const activeBrowserNode = React.useMemo(() => {
    if (visibleBrowserNodes.length === 0) return null;
    return visibleBrowserNodes.find((b) => (sitesByBrowser[b.id] ?? []).length > 0) ?? visibleBrowserNodes[0];
  }, [visibleBrowserNodes, sitesByBrowser]);

  const treeBrowserInstance = activeBrowserNode ? activeBrowserNode.browser?.instance_key || activeBrowserNode.id : "";
  // Client-side project scope guard for site nodes: the server filters by `project_id`, but when
  // the backend only reports `project_ids` on a site we hide non-matching ones from the selector.
  const treeSites = React.useMemo(() => {
    const all = activeBrowserNode ? (sitesByBrowser[activeBrowserNode.id] ?? []) : [];
    if (!filterProjectId) return all;
    return all.filter((site) => {
      const ids = site.project_ids;
      if (!ids || ids.length === 0) return true;
      return ids.includes(filterProjectId);
    });
  }, [activeBrowserNode, sitesByBrowser, filterProjectId]);
  const activeSiteNode = treeSites.find((s) => (s.url || s.title || s.label) === treeSiteSel) ?? treeSites[0] ?? null;
  const treeSiteOrigin = activeSiteNode ? activeSiteNode.url || activeSiteNode.title || activeSiteNode.label : "";
  const activeTreeOwnerBrowser = activeBrowserNode?.browser ?? null;

  const nodeIndex = React.useMemo(() => {
    const map = new Map<string, SitemapNode>();
    for (const b of browsers) map.set(b.id, b);
    for (const list of Object.values(sitesByBrowser)) {
      for (const s of list) map.set(s.id, s);
    }
    for (const list of Object.values(childrenByParent)) {
      for (const c of list) map.set(c.id, c);
    }
    for (const n of Object.values(extraNodes)) map.set(n.id, n);
    return map;
  }, [browsers, sitesByBrowser, childrenByParent, extraNodes]);

  React.useEffect(() => {
    nodeIndexRef.current = nodeIndex;
  }, [nodeIndex]);

  const getNodeById = React.useCallback((id: string) => nodeIndexRef.current.get(id), []);

  const handleTreeOpenDetail = React.useCallback((node: SitemapNode) => {
    setExtraNodes((prev) => (prev[node.id] === node ? prev : { ...prev, [node.id]: node }));
    setDetailNodeId(node.id);
  }, []);

  const handleTreeToggleSelect = React.useCallback((node: SitemapNode) => {
    setExtraNodes((prev) => (prev[node.id] === node ? prev : { ...prev, [node.id]: node }));
    setSelectedNodeIds((prev) => (prev.includes(node.id) ? prev.filter((id) => id !== node.id) : [...prev, node.id]));
  }, []);

  const handleTreeNodesLoaded = React.useCallback((nodes: SitemapNode[]) => {
    setExtraNodes((prev) => {
      let next = prev;
      for (const node of nodes) {
        if (!node?.id || node.kind === "browser") continue;
        if (next[node.id] === node) continue;
        if (next === prev) next = { ...prev };
        next[node.id] = node;
      }
      return next;
    });
  }, []);

  const handleTreeClearSelection = React.useCallback(() => {
    setSelectedNodeIds([]);
  }, []);

  // Tree model -> records & layout items
  const treeModel = React.useMemo(() => {
    const records: Array<{
      id: string;
      kind: SitemapFlowNodeData["kind"];
      node: SitemapNode | null;
      treeParentId: string | null;
      canExpand: boolean;
      remaining?: number;
    }> = [];
    const renderedParents: SitemapNode[] = [];
    const visibleBrowsers = browserFilter
      ? browsers.filter((b) => (b.browser?.instance_key || b.id) === browserFilter || b.id === browserFilter)
      : browsers;

    for (const b of visibleBrowsers) {
      const sites = sitesByBrowser[b.id] ?? [];
      records.push({
        id: b.id,
        kind: "browser",
        node: b,
        treeParentId: null,
        canExpand: sites.length > 0,
      });
      if (!expanded[b.id]) continue;
      for (const s of sites) {
        records.push({
          id: s.id,
          kind: "site",
          node: s,
          treeParentId: b.id,
          canExpand: true,
        });
        renderedParents.push(s);
        if (!expanded[s.id]) continue;
        const siteKids = childrenByParent[s.id] ?? [];
        for (const js of siteKids) {
          records.push({
            id: js.id,
            kind: js.kind,
            node: js,
            treeParentId: s.id,
            canExpand: js.kind === "script",
          });
          if (js.kind !== "script") continue;
          renderedParents.push(js);
          if (!expanded[js.id]) continue;
          const epKids = childrenByParent[js.id] ?? [];
          for (const ep of epKids) {
            records.push({
              id: ep.id,
              kind: ep.kind,
              node: ep,
              treeParentId: js.id,
              canExpand: false,
            });
          }
          const jsMeta = childMeta[js.id];
          if (jsMeta?.hasMore) {
            records.push({
              id: `lm:${js.id}`,
              kind: "loadMore",
              node: null,
              treeParentId: js.id,
              canExpand: false,
              remaining: Math.max(1, jsMeta.total - epKids.length),
            });
          }
        }
        const sMeta = childMeta[s.id];
        if (sMeta?.hasMore) {
          records.push({
            id: `lm:${s.id}`,
            kind: "loadMore",
            node: null,
            treeParentId: s.id,
            canExpand: false,
            remaining: Math.max(1, sMeta.total - siteKids.length),
          });
        }
      }
    }

    const items: SitemapLayoutItem[] = records.map((rec) => ({
      id: rec.id,
      parentId: rec.treeParentId,
      childrenIds: [],
      width: rec.kind === "browser" ? 232 : rec.kind === "endpoint" ? 304 : rec.kind === "loadMore" ? 224 : 268,
      height: rec.kind === "browser" ? 92 : rec.kind === "site" ? 88 : rec.kind === "loadMore" ? 40 : 80,
    }));

    return { items, records, renderedParents };
  }, [browsers, sitesByBrowser, expanded, childrenByParent, childMeta, browserFilter]);

  React.useEffect(() => {
    renderedSiteScriptIdsRef.current = new Set(treeModel.renderedParents.map((p) => p.id));
  }, [treeModel.renderedParents]);

  // Auto-load children for expanded rendered site/script nodes whose filter signature changed.
  React.useEffect(() => {
    const sig = filterState.querySig;
    for (const parent of treeModel.renderedParents) {
      if (!expanded[parent.id]) continue;
      if (sigStateRef.current.loaded.get(parent.id) === sig) continue;
      if (sigStateRef.current.attempted.get(parent.id) === sig) continue;
      void loadChildren(parent, { mode: "replace" });
    }
  }, [treeModel.renderedParents, expanded, filterState.querySig, loadChildren]);

  // Auto-expand a site when typing a new search query and no site is currently expanded.
  const prevQueryForExpandRef = React.useRef("");
  React.useEffect(() => {
    if (query === prevQueryForExpandRef.current) return;
    prevQueryForExpandRef.current = query;
    if (!query.trim()) return;
    const hasExpandedSite = treeModel.renderedParents.some((p) => p.kind === "site" && expanded[p.id]);
    if (hasExpandedSite) return;
    const firstSite = treeModel.renderedParents.find((p) => p.kind === "site");
    if (!firstSite) return;
    applyExpanded((prev) => {
      const next = { ...prev, [firstSite.id]: true };
      if (firstSite.parent_id) next[firstSite.parent_id] = true;
      return next;
    });
  }, [query, treeModel.renderedParents, expanded, applyExpanded]);

  const computedPositions = React.useMemo(
    () => layoutSitemapTree(treeModel.items, direction, pinnedPositions),
    [treeModel.items, direction, pinnedPositions],
  );

  React.useEffect(() => {
    if (!pendingAutoFitRef.current || treeModel.records.length === 0) return;
    pendingAutoFitRef.current = false;
    pendingFitParentRef.current = null;
    const timer = window.setTimeout(() => {
      if (mountedRef.current) setFitSignal((s) => s + 1);
    }, 180);
    return () => window.clearTimeout(timer);
  }, [treeModel.records.length]);

  const handleToggleExpand = React.useCallback(
    (nodeId: string) => {
      const target = nodeIndexRef.current.get(nodeId);
      if (!target || target.kind === "endpoint") return;
      if (target.kind === "browser") {
        applyExpanded((prev) => ({ ...prev, [nodeId]: !prev[nodeId] }));
        return;
      }
      const isOpen = Boolean(expandedRef.current[nodeId]);
      if (!isOpen) {
        pendingAutoFitRef.current = true;
        const sig = filterRef.current.querySig;
        sigStateRef.current.attempted.delete(nodeId);
        const hasLoaded = sigStateRef.current.loaded.get(nodeId) === sig;
        if (!hasLoaded) {
          pendingFitParentRef.current = nodeId;
          void loadChildren(target, { mode: "replace" });
        } else {
          // Already loaded (expand with no request): do not leave a stale pending parent that a
          // later SSE merge / load-more would mistake for a fresh expansion.
          pendingFitParentRef.current = null;
        }
      }
      applyExpanded((prev) => ({ ...prev, [nodeId]: !isOpen }));
    },
    [loadChildren, applyExpanded],
  );

  const handleLoadMore = React.useCallback(
    (parentId: string) => {
      const target = nodeIndexRef.current.get(parentId);
      if (target && (target.kind === "site" || target.kind === "script")) {
        void loadChildren(target, { mode: "append" });
      }
    },
    [loadChildren],
  );

  const handleCollapseAll = React.useCallback(() => {
    pendingAutoFitRef.current = false;
    pendingFitParentRef.current = null;
    setFitFocusIds([]);
    applyExpanded(() => ({}));
    setDetailNodeId(null);
    setSelectedNodeIds([]);
    setFitSignal((s) => s + 1);
  }, [applyExpanded]);

  const handleExpandSites = React.useCallback(() => {
    pendingAutoFitRef.current = true;
    pendingFitParentRef.current = null;
    setFitFocusIds([]);
    applyExpanded((prev) => {
      const next = { ...prev };
      for (const b of browsers) next[b.id] = true;
      for (const list of Object.values(sitesByBrowser)) {
        for (const s of list) next[s.id] = true;
      }
      return next;
    });
  }, [browsers, sitesByBrowser, applyExpanded]);

  const incrementalRefresh = React.useCallback(async () => {
    const seq = ++refreshSeqRef.current;
    const ok = await loadOverview({ silent: true });
    if (!ok || !mountedRef.current || seq !== refreshSeqRef.current) return;
    const expandedMap = expandedRef.current;
    const visibleSet = renderedSiteScriptIdsRef.current;
    const tasks: Promise<void>[] = [];
    for (const pid of visibleSet) {
      if (!expandedMap[pid]) continue;
      const node = nodeIndexRef.current.get(pid);
      if (!node || (node.kind !== "site" && node.kind !== "script")) continue;
      const loaded = childrenByParentRef.current[pid]?.length ?? 0;
      tasks.push(loadChildren(node, { mode: "merge", offset: 0, limit: Math.max(PAGE_SIZE, loaded) }));
    }
    await Promise.all(tasks);
  }, [loadOverview, loadChildren]);

  React.useEffect(() => {
    incrementalRef.current = incrementalRefresh;
  }, [incrementalRefresh]);

  // Sitemap SSE subscription with 500ms debounce.
  React.useEffect(() => {
    let timer: ReturnType<typeof setTimeout> | null = null;
    let helloCount = 0;
    const schedule = () => {
      if (timer !== null) clearTimeout(timer);
      timer = setTimeout(() => {
        timer = null;
        setTreeRefreshKey((k) => k + 1);
        void incrementalRef.current();
      }, 500);
    };
    const unsubscribe = subscribeSitemapStream({
      onChanged: schedule,
      onHello: (revision) => {
        helloCount += 1;
        // First connect: refresh when the server already has indexed data (covers cold-start
        // backfill racing the initial overview request); reconnects always resync.
        if (helloCount > 1 || (revision !== null && revision > 0)) schedule();
      },
    });
    return () => {
      if (timer !== null) clearTimeout(timer);
      unsubscribe();
    };
  }, []);

  // Build AI trace match items across all loaded nodes (including collapsed subtrees).
  const matchItems = React.useMemo<SitemapMatchItem[]>(() => {
    return Array.from(nodeIndex.values()).map((n) => ({
      id: n.id,
      kind: n.kind,
      url: n.url,
      path: n.path,
      label: n.label,
      parentId: logicalParentRef.current.get(n.id) ?? n.parent_id ?? null,
    }));
  }, [nodeIndex]);

  React.useEffect(() => {
    matchItemsRef.current = matchItems;
  }, [matchItems]);

  const [prevTraceSessionId, setPrevTraceSessionId] = React.useState(sessionId);
  if (prevTraceSessionId !== sessionId) {
    setPrevTraceSessionId(sessionId);
    setAiTrace({});
  }

  // AI trace session SSE subscription (live-only stream, recursive subagent events). Only one of
  // the AI-trace / topology SSE streams is kept open at a time (topology view owns the stream
  // there), keeping concurrent EventSource connections below the HTTP/1.1 per-origin limit.
  React.useEffect(() => {
    if (!sessionId || !showAiTrace || panelMode !== "web") {
      setAiTraceConnected(false);
      return;
    }
    const controller = new AbortController();
    let cancelled = false;
    let lastSeq: number | null = null;
    setAiTraceConnected(false);

    const handleEvent = (ev: unknown, seq: number | null) => {
      if (cancelled || controller.signal.aborted) return;
      // Deduplicate replayed events on reconnect using the backend's monotonic `seq`.
      if (seq !== null && Number.isFinite(seq)) {
        if (lastSeq !== null && seq <= lastSeq) return;
        lastSeq = seq;
      }
      const action = extractToolActionFromEvent(ev);
      if (!action) return;
      // Only tools that actually target network resources count as AI touch; URLs embedded in
      // `write`/`bash`/file-edit payloads must not light up paths.
      if (!AI_TRACE_TOOLS.has(action.name)) return;
      const candidates = extractUrlsFromToolInput(action.name, action.input);
      if (candidates.length === 0) return;
      const items = matchItemsRef.current;
      if (items.length === 0) return;
      const matched = matchToolCandidatesToTree(candidates, items);
      if (matched.all.length === 0) return;

      const now = Date.now();
      const directSet = new Set(matched.direct);
      setAiTrace((prev) => {
        const next: Record<string, AiTraceInfo> = { ...prev };
        for (const id of matched.all) {
          const isDirect = directSet.has(id);
          const old = next[id];
          next[id] = {
            count: (old?.count ?? 0) + 1,
            directCount: (old?.directCount ?? 0) + (isDirect ? 1 : 0),
            lastTurn: action.turn ?? old?.lastTurn ?? null,
            lastTool: action.name,
            updatedAt: now,
            agentLabel: action.agentLabel ?? old?.agentLabel ?? null,
          };
        }
        const keys = Object.keys(next);
        if (keys.length > 320) {
          keys.sort((a, b) => (next[a]?.updatedAt ?? 0) - (next[b]?.updatedAt ?? 0));
          for (const k of keys.slice(0, keys.length - 300)) delete next[k];
        }
        return next;
      });
    };

    const run = async () => {
      while (!controller.signal.aborted) {
        try {
          await openSessionEvents(sessionId, {
            projectId: sessionProjectId,
            signal: controller.signal,
            onOpen: () => {
              if (!controller.signal.aborted) setAiTraceConnected(true);
            },
            onEvent: (event, seq) => handleEvent(event, seq),
            onError: () => {
              if (!controller.signal.aborted) setAiTraceConnected(false);
            },
          });
        } catch {
          // Stream errors are retried after a short pause below.
        }
        if (controller.signal.aborted) break;
        setAiTraceConnected(false);
        await abortableDelay(3000, controller.signal);
      }
    };
    void run();
    return () => {
      cancelled = true;
      controller.abort();
    };
  }, [sessionId, showAiTrace, panelMode, sessionProjectId]);

  // Recompute node positions/traces object periodically? Keep trace glow edges fresh with a lightweight tick.
  const [traceTick, setTraceTick] = React.useState(0);
  React.useEffect(() => {
    if (!showAiTrace || Object.keys(aiTrace).length === 0) return;
    const timer = window.setInterval(() => setTraceTick((t) => (t + 1) % 100000), 3000);
    return () => window.clearInterval(timer);
  }, [showAiTrace, aiTrace]);

  const canvasNodes = React.useMemo<SitemapFlowNode[]>(() => {
    void traceTick;
    return treeModel.records.map((rec) => {
      const pos = computedPositions[rec.id] ?? { x: 0, y: 0 };
      const nodeId = rec.node?.id ?? "";
      const isLoadingChildren = nodeId ? Boolean(loadingParents[nodeId]) : false;
      const loadMoreParentLoading =
        rec.kind === "loadMore" && rec.treeParentId ? Boolean(loadingParents[rec.treeParentId]) : false;
      const data: SitemapFlowNodeData = {
        kind: rec.kind,
        direction,
        node: rec.node,
        treeParentId: rec.treeParentId,
        expanded: nodeId ? Boolean(expanded[nodeId]) : false,
        canExpand: rec.canExpand,
        loading: isLoadingChildren || loadMoreParentLoading,
        trace: showAiTrace && nodeId ? aiTrace[nodeId] : undefined,
        remaining: rec.remaining,
        onToggleExpand: handleToggleExpand,
        onLoadMore: handleLoadMore,
      };
      return {
        id: rec.id,
        type: rec.kind,
        position: { x: pos.x, y: pos.y },
        selected: nodeId ? selectedNodeIds.includes(nodeId) : false,
        draggable: rec.kind !== "loadMore",
        selectable: rec.kind !== "loadMore",
        data,
      };
    });
  }, [
    treeModel.records,
    computedPositions,
    direction,
    loadingParents,
    expanded,
    showAiTrace,
    aiTrace,
    selectedNodeIds,
    handleToggleExpand,
    handleLoadMore,
    traceTick,
  ]);

  const handleNodesChange = React.useCallback((changes: SitemapNodeChangeEvent[]) => {
    const selectDeltas = changes.filter(
      (c): c is { type: "select"; id: string; selected: boolean } => c.type === "select",
    );
    if (selectDeltas.length === 0) return;
    setSelectedNodeIds((prev) => {
      let next = prev;
      for (const d of selectDeltas) {
        if (d.selected && !next.includes(d.id)) next = [...next, d.id];
        else if (!d.selected && next.includes(d.id)) next = next.filter((id) => id !== d.id);
      }
      return next;
    });
  }, []);

  const handleDragStopPositions = React.useCallback(
    (positions: Array<{ id: string; position: { x: number; y: number } }>) => {
      setPinnedPositions((prev) => {
        const next = { ...prev };
        for (const p of positions) {
          if (p.id.startsWith("lm:")) continue;
          next[p.id] = { x: Math.round(p.position.x), y: Math.round(p.position.y) };
        }
        return next;
      });
    },
    [],
  );

  const handleNodeActivate = React.useCallback((nodeId: string, _additive: boolean) => {
    setDetailNodeId(nodeId);
  }, []);

  const handlePaneActivate = React.useCallback(() => {
    setSelectedNodeIds([]);
  }, []);

  const detailNode = detailNodeId ? (nodeIndex.get(detailNodeId) ?? null) : null;
  const selectedRealNodes = React.useMemo(() => {
    const out: SitemapNode[] = [];
    for (const id of selectedNodeIds) {
      const n = nodeIndex.get(id);
      if (n && n.kind !== "browser") out.push(n);
    }
    return out;
  }, [selectedNodeIds, nodeIndex]);

  const detailOwnerBrowser = React.useMemo<SitemapBrowserMeta | null>(() => {
    if (!detailNode) return null;
    if (extraNodes[detailNode.id] && activeTreeOwnerBrowser) return activeTreeOwnerBrowser;
    const fromCtx = ctxByNodeRef.current.get(detailNode.id)?.ownerBrowser;
    if (fromCtx) return fromCtx;
    let curId: string | null | undefined = logicalParentRef.current.get(detailNode.id) ?? detailNode.parent_id;
    const seen = new Set<string>();
    while (curId && !seen.has(curId)) {
      seen.add(curId);
      const pNode = nodeIndex.get(curId);
      if (!pNode) break;
      if (pNode.kind === "browser") return pNode.browser;
      curId = logicalParentRef.current.get(pNode.id) ?? pNode.parent_id;
    }
    return null;
  }, [detailNode, nodeIndex, extraNodes, activeTreeOwnerBrowser]);

  const handleSendSelected = async () => {
    if (batchBusy || selectedRealNodes.length === 0) return;
    setBatchBusy(true);
    try {
      await sendSitemapNodesToAi(selectedRealNodes, undefined, undefined, {
        project_id: filterProjectId,
        session_id: activeSessionId,
      });
    } catch (err) {
      toast.error("发送给 AI 失败", { description: errorMessage(err) });
    } finally {
      setBatchBusy(false);
    }
  };

  const handleResetLayout = () => {
    setPinnedPositions({});
    setFitFocusIds([]);
    setFitSignal((s) => s + 1);
    toast.success("已重置为自动树布局");
  };

  const handleClear = async () => {
    if (clearBusy) return;
    const scopedProjectId = filterProjectId ?? undefined;
    // The panel shows the intersection of the active session and project scopes, so forward
    // BOTH when present (backend clears the intersection). A browser filter alone is not a valid
    // backend scope (it can only narrow a project/session clear).
    const scopedSessionId = activeSessionId ?? undefined;
    if (!scopedProjectId && !scopedSessionId && browserFilter) {
      toast.error("无法按浏览器实例清空", {
        description: "请先选择项目或会话范围，或清除浏览器过滤后再清空全部项目",
      });
      return;
    }
    const browserPart = browserFilter ? `（浏览器实例 ${browserFilter}）` : "";
    let confirmText: string;
    if (scopedProjectId && scopedSessionId) {
      confirmText = `确定清空当前项目下当前会话${browserPart}的路径图索引数据吗？不会删除原始抓包记录，只清空该项目下当前会话的数据，该项目下其它会话不受影响。`;
    } else if (scopedProjectId) {
      confirmText = `确定清空当前项目下所有会话${browserPart}的路径图索引数据吗？不会删除原始抓包记录，会清空该项目下所有会话的数据，其它项目不受影响。`;
    } else if (scopedSessionId) {
      confirmText = `确定清空当前会话${browserPart}的路径图索引数据吗？不会删除原始抓包记录，其它会话的数据不受影响。`;
    } else {
      confirmText = "确定清空全部项目的路径图索引数据吗？不会删除原始抓包记录。";
    }
    if (!window.confirm(confirmText)) return;
    setClearBusy(true);
    try {
      const params: { browser_instance?: string; project_id?: string; session_id?: string; all?: boolean } = {};
      if (scopedProjectId) params.project_id = scopedProjectId;
      if (scopedSessionId) params.session_id = scopedSessionId;
      if (browserFilter) params.browser_instance = browserFilter;
      if (!scopedProjectId && !scopedSessionId) {
        // No project/session/browser scope selected: explicit confirmation clears all projects.
        params.all = true;
      }
      const res = await clearSitemap(params);
      // Abort in-flight children requests and rotate the controller so a pre-clear response can
      // never write the cleared children back after this point.
      mountCtrlRef.current?.abort();
      mountCtrlRef.current = new AbortController();
      loadingParentsRef.current.clear();
      setLoadingParents({});
      if (fitTimerRef.current !== null) {
        window.clearTimeout(fitTimerRef.current);
        fitTimerRef.current = null;
      }
      childrenByParentRef.current = {};
      childMetaRef.current = {};
      setChildrenByParent({});
      setChildMeta({});
      applyExpanded(() => ({}));
      sigStateRef.current.attempted.clear();
      sigStateRef.current.loaded.clear();
      ctxByNodeRef.current.clear();
      logicalParentRef.current.clear();
      autoExpandKeyRef.current = "";
      autoExpandedOnceRef.current = false;
      pendingAutoFitRef.current = false;
      pendingFitParentRef.current = null;
      setDetailNodeId(null);
      setSelectedNodeIds([]);
      setExtraNodes({});
      setTreeRefreshKey((k) => k + 1);
      toast.success("已清空路径图索引", { description: `共清理 ${res.cleared ?? 0} 项索引数据` });
      await loadOverview();
    } catch (err) {
      toast.error("清空失败", { description: errorMessage(err) });
    } finally {
      setClearBusy(false);
    }
  };

  const visibleBrowserCount = browserFilter ? visibleBrowserNodes.length : browsers.length;
  const anyExpanded = Object.values(expanded).some(Boolean);
  const hasExpandableSites = Object.values(sitesByBrowser).some((list) => list.length > 0);

  return (
    <div
      className="flex min-h-0 min-w-0 flex-1 flex-col text-foreground"
      data-testid="sitemap-panel"
      data-embedded={embedded ? "true" : "false"}
    >
      {panelMode === "intel" ? (
        <>
          <div
            className="flex shrink-0 flex-wrap items-center gap-2 border-b px-3 py-2"
            data-testid="sitemap-intel-topbar"
          >
            <PanelModeSwitch mode={panelMode} topologyNodeCount={topologyNodeCount} onChange={handleSelectPanelMode} />
            <div className="ml-auto flex items-center gap-1">
              {embedded && onRequestFloat ? (
                <Button
                  type="button"
                  variant="ghost"
                  size="xs"
                  className="h-control-sm gap-1 text-[11px] font-normal text-muted-foreground"
                  data-testid="sitemap-float-btn"
                  title="弹出为独立可拖动浮窗"
                  onClick={onRequestFloat}
                >
                  <PanelRightOpen className="size-icon" />
                  弹出浮窗
                </Button>
              ) : null}
              {onRequestDock ? (
                <Button
                  type="button"
                  variant="ghost"
                  size="xs"
                  className="h-control-sm gap-1 text-[11px] font-normal text-muted-foreground"
                  data-testid="sitemap-dock-btn"
                  title="停靠到聊天右侧栏"
                  onClick={onRequestDock}
                >
                  <PanelRightClose className="size-icon" />
                  停靠
                </Button>
              ) : null}
              {!embedded && onClose ? (
                <Button type="button" variant="ghost" size="icon-xs" aria-label="关闭路径图面板" onClick={onClose}>
                  <X />
                </Button>
              ) : null}
            </div>
          </div>
          <SitemapIntelView sessionId={sessionId} projectId={filterProjectId} />
        </>
      ) : panelMode === "topology" ? (
        <>
          <div
            className="flex shrink-0 flex-wrap items-center gap-2 border-b px-3 py-2"
            data-testid="sitemap-topology-topbar"
          >
            <PanelModeSwitch mode={panelMode} topologyNodeCount={topologyNodeCount} onChange={handleSelectPanelMode} />
            <div className="ml-auto flex items-center gap-1">
              {embedded && onRequestFloat ? (
                <Button
                  type="button"
                  variant="ghost"
                  size="xs"
                  className="h-control-sm gap-1 text-[11px] font-normal text-muted-foreground"
                  data-testid="sitemap-float-btn"
                  title="弹出为独立可拖动浮窗"
                  onClick={onRequestFloat}
                >
                  <PanelRightOpen className="size-icon" />
                  弹出浮窗
                </Button>
              ) : null}
              {onRequestDock ? (
                <Button
                  type="button"
                  variant="ghost"
                  size="xs"
                  className="h-control-sm gap-1 text-[11px] font-normal text-muted-foreground"
                  data-testid="sitemap-dock-btn"
                  title="停靠到聊天右侧栏"
                  onClick={onRequestDock}
                >
                  <PanelRightClose className="size-icon" />
                  停靠
                </Button>
              ) : null}
              {!embedded && onClose ? (
                <Button type="button" variant="ghost" size="icon-xs" aria-label="关闭路径图面板" onClick={onClose}>
                  <X />
                </Button>
              ) : null}
            </div>
          </div>
          <TopologyPanel sessionId={sessionId} state={topologyState} />
        </>
      ) : (
        <>
          {/* Toolbar */}
          <div className="shrink-0 space-y-2 border-b px-3 py-2" data-testid="sitemap-toolbar">
            <div className="flex flex-wrap items-center gap-2">
              <PanelModeSwitch
                mode={panelMode}
                topologyNodeCount={topologyNodeCount}
                onChange={handleSelectPanelMode}
              />
              <div className="inline-flex items-center rounded-md border bg-muted/30 p-1">
                <button
                  type="button"
                  disabled={!sessionId}
                  aria-pressed={scope === "session"}
                  data-testid="sitemap-scope-session"
                  onClick={() => setScope("session")}
                  className={cn(
                    "h-control-xs rounded-sm px-2 text-[11px] font-medium transition-colors disabled:opacity-40",
                    scope === "session"
                      ? "bg-background text-foreground shadow-xs"
                      : "text-muted-foreground hover:text-foreground",
                  )}
                  title={sessionId ? "只看当前会话产生的路径图" : "当前没有选中的会话"}
                >
                  当前会话
                </button>
                <button
                  type="button"
                  aria-pressed={scope === "all"}
                  data-testid="sitemap-scope-all"
                  onClick={() => setScope("all")}
                  className={cn(
                    "h-control-xs rounded-sm px-2 text-[11px] font-medium transition-colors",
                    scope === "all"
                      ? "bg-background text-foreground shadow-xs"
                      : "text-muted-foreground hover:text-foreground",
                  )}
                >
                  全部会话
                </button>
              </div>

              {/* biome-ignore lint/a11y/useSemanticElements: compact segmented toolbar control wrapping buttons */}
              <div
                className="inline-flex items-center rounded-md border bg-muted/30 p-1"
                role="group"
                aria-label="显示模式"
              >
                <button
                  type="button"
                  aria-pressed={displayMode === "tree"}
                  data-testid="sitemap-mode-tree"
                  onClick={() => setDisplayMode("tree")}
                  className={cn(
                    "inline-flex h-control-xs items-center gap-1 rounded-sm px-2 text-[11px] font-medium transition-colors",
                    displayMode === "tree"
                      ? "bg-background text-foreground shadow-xs"
                      : "text-muted-foreground hover:text-foreground",
                  )}
                >
                  <ListTree className="size-icon" />
                  目录树
                </button>
                <button
                  type="button"
                  aria-pressed={displayMode === "list"}
                  data-testid="sitemap-mode-list"
                  onClick={() => setDisplayMode("list")}
                  className={cn(
                    "inline-flex h-control-xs items-center gap-1 rounded-sm px-2 text-[11px] font-medium transition-colors",
                    displayMode === "list"
                      ? "bg-background text-foreground shadow-xs"
                      : "text-muted-foreground hover:text-foreground",
                  )}
                >
                  <List className="size-icon" />
                  路径列表
                </button>
                <button
                  type="button"
                  aria-pressed={displayMode === "graph"}
                  data-testid="sitemap-mode-graph"
                  onClick={() => setDisplayMode("graph")}
                  className={cn(
                    "inline-flex h-control-xs items-center gap-1 rounded-sm px-2 text-[11px] font-medium transition-colors",
                    displayMode === "graph"
                      ? "bg-background text-foreground shadow-xs"
                      : "text-muted-foreground hover:text-foreground",
                  )}
                >
                  <Waypoints className="size-icon" />
                  关系图
                </button>
              </div>

              <ProjectFilter
                value={projectFilter}
                onChange={(value) => {
                  setProjectFilter(value);
                  // Scope changed: reset lazy tree caches so sites/children refetch under the new project.
                  setBrowserFilter("");
                  setTreeRefreshKey((k) => k + 1);
                  setTreeSiteSel("");
                  setDetailNodeId(null);
                  setSelectedNodeIds([]);
                }}
                testId="sitemap-project-filter"
                triggerClassName="h-control-sm w-[168px] text-[11px]"
              />

              <select
                value={browserFilter}
                onChange={(e) => setBrowserFilter(e.target.value)}
                data-testid="sitemap-browser-select"
                aria-label="筛选浏览器实例"
                className="h-control-sm max-w-[152px] rounded-sm border bg-background px-2 text-[11px] text-foreground outline-none focus-visible:border-ring"
              >
                <option value="">全部浏览器</option>
                {browsers.map((b) => {
                  const key = b.browser?.instance_key || b.id;
                  return (
                    <option key={b.id} value={key}>
                      {b.label}
                      {b.browser?.control_mode === "human" ? " · 人" : ""}
                    </option>
                  );
                })}
              </select>

              <select
                value={categoryTag}
                onChange={(e) => {
                  const next = e.target.value;
                  setCategoryTag(isSitemapCategoryFilter(next) ? next : "all");
                }}
                data-testid="sitemap-category-select"
                aria-label="按语义标签筛选"
                title="按端点语义标签筛选（透传 category_tag 到 /api/sitemap/tree 与 /api/sitemap/children）"
                className="h-control-sm max-w-[136px] rounded-sm border bg-background px-2 text-[11px] text-foreground outline-none focus-visible:border-ring"
              >
                <option value="all">全部语义</option>
                {SITEMAP_CATEGORY_TAGS.map((tag) => (
                  <option key={tag} value={tag}>
                    {SITEMAP_CATEGORY_TAG_LABELS[tag]} {tag}
                  </option>
                ))}
              </select>

              {displayMode !== "graph" && treeSites.length > 1 ? (
                <select
                  value={treeSiteOrigin}
                  onChange={(e) => setTreeSiteSel(e.target.value)}
                  data-testid="sitemap-tree-site-select"
                  aria-label="选择网站"
                  className="h-control-sm max-w-[172px] rounded-sm border bg-background px-2 text-[11px] text-foreground outline-none focus-visible:border-ring"
                >
                  {treeSites.map((site) => {
                    const origin = site.url || site.title || site.label;
                    // 全部项目 view: annotate the site with its owning project when known.
                    const projectName =
                      !filterProjectId && site.project_ids?.length === 1
                        ? projects.find((p) => p.id === site.project_ids?.[0])?.name
                        : null;
                    return (
                      <option key={site.id} value={origin}>
                        {site.label || origin}
                        {projectName
                          ? ` · ${projectName}`
                          : !filterProjectId && site.project_ids?.length === 0
                            ? " · 未归属"
                            : ""}
                      </option>
                    );
                  })}
                </select>
              ) : null}

              {displayMode === "graph" ? (
                <>
                  <div className="inline-flex items-center rounded-md border bg-muted/30 p-1">
                    <button
                      type="button"
                      aria-pressed={view === "js"}
                      data-testid="sitemap-view-js"
                      onClick={() => {
                        pendingAutoFitRef.current = true;
                        pendingFitParentRef.current = null;
                        setFitFocusIds([]);
                        setView("js");
                        setFitSignal((s) => s + 1);
                      }}
                      className={cn(
                        "h-control-xs rounded-sm px-2 text-[11px] font-medium transition-colors",
                        view === "js"
                          ? "bg-background text-foreground shadow-xs"
                          : "text-muted-foreground hover:text-foreground",
                      )}
                    >
                      按 JS 来源
                    </button>
                    <button
                      type="button"
                      aria-pressed={view === "paths"}
                      data-testid="sitemap-view-paths"
                      onClick={() => {
                        pendingAutoFitRef.current = true;
                        pendingFitParentRef.current = null;
                        setFitFocusIds([]);
                        setView("paths");
                        setFitSignal((s) => s + 1);
                      }}
                      className={cn(
                        "h-control-xs rounded-sm px-2 text-[11px] font-medium transition-colors",
                        view === "paths"
                          ? "bg-background text-foreground shadow-xs"
                          : "text-muted-foreground hover:text-foreground",
                      )}
                    >
                      按网站聚合
                    </button>
                  </div>

                  <Button
                    type="button"
                    variant="outline"
                    size="xs"
                    className="h-control-sm gap-1 text-[11px] font-normal"
                    data-testid="sitemap-direction-btn"
                    title="切换自动布局方向（左→右 / 上→下）"
                    onClick={() => {
                      setDirection((d) => (d === "LR" ? "TB" : "LR"));
                      setFitFocusIds([]);
                      setFitSignal((s) => s + 1);
                    }}
                  >
                    {direction === "LR" ? "左→右" : "上→下"}
                    <ArrowLeftRight className="size-icon" />
                  </Button>
                </>
              ) : null}
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <div className="relative w-40 min-w-[120px] flex-1 @[560px]:max-w-52 @[560px]:flex-none">
                <Search className="pointer-events-none absolute top-1/2 left-2 size-icon -translate-y-1/2 text-muted-foreground" />
                <Input
                  value={searchInput}
                  onChange={(e) => setSearchInput(e.target.value)}
                  placeholder="筛选路径 / JS 名…"
                  data-testid="sitemap-search-input"
                  aria-label="筛选路径或 JS 名称"
                  className="h-control-sm rounded-sm pr-8 pl-6 text-[11px]"
                />
                {searchInput ? (
                  <button
                    type="button"
                    aria-label="清空搜索"
                    className="absolute top-1/2 right-2 flex size-control-xs -translate-y-1/2 items-center justify-center rounded-sm text-muted-foreground hover:text-foreground"
                    onClick={() => setSearchInput("")}
                  >
                    <X className="size-icon" />
                  </button>
                ) : null}
              </div>

              <FilterChip
                active={onlyHidden}
                onClick={() => setOnlyHidden((v) => !v)}
                testId="sitemap-filter-hidden"
                title="只显示从 JS 静态提取但尚未实际请求的路径（隐藏入口）"
                activeClassName="border-purple-500/40 bg-purple-500/10 text-purple-700 dark:text-purple-300"
              >
                只看隐藏
              </FilterChip>
              <FilterChip
                active={includeAssets}
                onClick={() => setIncludeAssets((v) => !v)}
                testId="sitemap-filter-assets"
                title="包含图片、字体、CSS 等静态资源端点"
              >
                含静态资源
              </FilterChip>
              {displayMode === "graph" || (displayMode === "tree" && treeBy === "js") ? (
                <FilterChip
                  active={hideThirdParty}
                  onClick={() => setHideThirdParty((v) => !v)}
                  testId="sitemap-filter-3p"
                  title="隐藏第三方 CDN / 公共库脚本（默认开启；作用于关系图与「按 JS 文件」树）"
                >
                  隐藏第三方库
                </FilterChip>
              ) : null}
              <FilterChip
                active={showAiTrace}
                onClick={() => setShowAiTrace((v) => !v)}
                testId="sitemap-layer-ai-trace"
                title="高亮显示 AI 工具调用实时触达的网站与接口路径"
                activeClassName="border-amber-500/40 bg-amber-500/15 text-amber-700 dark:text-amber-300"
                icon={<Sparkles className="size-icon shrink-0" />}
              >
                AI 轨迹
              </FilterChip>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              {displayMode === "graph" && selectedRealNodes.length > 0 ? (
                <Button
                  type="button"
                  size="xs"
                  className="h-control-sm gap-1 text-[11px]"
                  disabled={batchBusy}
                  data-testid="sitemap-send-selected"
                  onClick={() => void handleSendSelected()}
                  title="将选中的节点（含来源代码与 URL）打包发给 AI 分析"
                >
                  {batchBusy ? <Loader2 className="size-icon animate-spin" /> : <Send className="size-icon" />}
                  发给 AI（{selectedRealNodes.length}）
                </Button>
              ) : null}

              {displayMode === "graph" ? (
                <>
                  <Button
                    type="button"
                    variant="outline"
                    size="xs"
                    className="h-control-sm gap-1 text-[11px] font-normal"
                    data-testid="sitemap-reset-layout"
                    title="清空手动摆放位置并重新自动布局"
                    onClick={handleResetLayout}
                  >
                    <RotateCcw className="size-icon" />
                    重置布局
                  </Button>
                  <Button
                    type="button"
                    variant="outline"
                    size="xs"
                    className="h-control-sm gap-1 text-[11px] font-normal"
                    data-testid="sitemap-expand-sites"
                    title={
                      view === "paths"
                        ? "展开所有浏览器和网站，把提取出的路径直接放进路径图"
                        : "展开所有浏览器和网站，显示全部 JS 节点（点击 JS 右上角按钮展开其路径）"
                    }
                    disabled={!hasExpandableSites}
                    onClick={handleExpandSites}
                  >
                    <ChevronsUp className="size-icon" />
                    {view === "paths" ? "展开路径" : "展开网站"}
                  </Button>
                  <Button
                    type="button"
                    variant="outline"
                    size="xs"
                    className="h-control-sm gap-1 text-[11px] font-normal"
                    data-testid="sitemap-collapse-all"
                    title="收起所有已展开节点，只保留浏览器根节点"
                    disabled={!anyExpanded}
                    onClick={handleCollapseAll}
                  >
                    <ChevronsDown className="size-icon" />
                    收起全部
                  </Button>
                  <Button
                    type="button"
                    variant="ghost"
                    size="xs"
                    className="h-control-sm px-2 text-muted-foreground"
                    data-testid="sitemap-fit-view"
                    title="适配视图"
                    aria-label="适配视图"
                    onClick={() => {
                      setFitFocusIds([]);
                      setFitSignal((s) => s + 1);
                    }}
                  >
                    <Maximize2 className="size-icon" />
                  </Button>
                </>
              ) : null}
              <Button
                type="button"
                variant="ghost"
                size="xs"
                className="h-control-sm px-2 text-muted-foreground"
                data-testid="sitemap-refresh-btn"
                title={displayMode === "graph" ? "手动刷新统计数据与已展开的子节点" : "手动刷新站点统计与当前视图"}
                aria-label="刷新路径图"
                disabled={manualBusy}
                onClick={() => {
                  if (manualBusy) return;
                  setManualBusy(true);
                  if (displayMode === "graph") {
                    void incrementalRef.current().finally(() => setManualBusy(false));
                  } else {
                    setTreeRefreshKey((k) => k + 1);
                    void loadOverview({ silent: true }).finally(() => setManualBusy(false));
                  }
                }}
              >
                <RefreshCw className={cn("size-icon", (manualBusy || overviewLoading) && "animate-spin")} />
              </Button>
              <Button
                type="button"
                variant="ghost"
                size="xs"
                className="h-control-sm gap-1 px-2 text-[11px] font-normal text-muted-foreground hover:text-destructive"
                data-testid="sitemap-clear"
                title="清空路径图索引数据（不删除抓包记录）"
                disabled={clearBusy}
                onClick={() => void handleClear()}
              >
                {clearBusy ? <Loader2 className="size-icon animate-spin" /> : <Trash2 className="size-icon" />}
                清空图数据
              </Button>

              <div className="ml-auto flex items-center gap-1">
                {embedded && onRequestFloat ? (
                  <Button
                    type="button"
                    variant="ghost"
                    size="xs"
                    className="h-control-sm gap-1 text-[11px] font-normal text-muted-foreground"
                    data-testid="sitemap-float-btn"
                    title="弹出为独立可拖动浮窗"
                    onClick={onRequestFloat}
                  >
                    <PanelRightOpen className="size-icon" />
                    弹出浮窗
                  </Button>
                ) : null}
                {onRequestDock ? (
                  <Button
                    type="button"
                    variant="ghost"
                    size="xs"
                    className="h-control-sm gap-1 text-[11px] font-normal text-muted-foreground"
                    data-testid="sitemap-dock-btn"
                    title="停靠到聊天右侧栏"
                    onClick={onRequestDock}
                  >
                    <PanelRightClose className="size-icon" />
                    停靠
                  </Button>
                ) : null}
                {!embedded && onClose ? (
                  <Button type="button" variant="ghost" size="icon-xs" aria-label="关闭路径图面板" onClick={onClose}>
                    <X />
                  </Button>
                ) : null}
              </div>
            </div>
          </div>

          {/* Main area: directory tree (default) / flat path list / relation graph */}
          <div className="relative min-h-0 flex-1 overflow-hidden">
            {displayMode === "tree" ? (
              <SitemapTreeView
                browserInstance={treeBrowserInstance}
                siteOrigin={treeSiteOrigin}
                projectId={filterProjectId}
                query={query}
                onlyHidden={onlyHidden}
                includeAssets={includeAssets}
                hideThirdParty={hideThirdParty}
                categoryTag={categoryTag}
                refreshKey={treeRefreshKey}
                selectedIds={selectedNodeIds}
                onOpenDetail={handleTreeOpenDetail}
                onToggleSelect={handleTreeToggleSelect}
                onNodesLoaded={handleTreeNodesLoaded}
                onTreeByChange={setTreeBy}
                selectedCount={selectedRealNodes.length}
                sending={batchBusy}
                onSendSelected={() => void handleSendSelected()}
                onClearSelection={handleTreeClearSelection}
                showAiTrace={showAiTrace}
                aiTrace={aiTrace}
                overviewLoading={overviewLoading}
              />
            ) : displayMode === "list" ? (
              <SitemapPathList
                browserInstance={treeBrowserInstance}
                siteOrigin={treeSiteOrigin}
                projectId={filterProjectId}
                query={query}
                onlyHidden={onlyHidden}
                includeAssets={includeAssets}
                categoryTag={categoryTag}
                refreshKey={treeRefreshKey}
                selectedIds={selectedNodeIds}
                onOpenDetail={handleTreeOpenDetail}
                onToggleSelect={handleTreeToggleSelect}
                onNodesLoaded={handleTreeNodesLoaded}
                selectedCount={selectedRealNodes.length}
                sending={batchBusy}
                onSendSelected={() => void handleSendSelected()}
                onClearSelection={handleTreeClearSelection}
                showAiTrace={showAiTrace}
                aiTrace={aiTrace}
                overviewLoading={overviewLoading}
              />
            ) : (
              <>
                <SitemapCanvas
                  nodes={canvasNodes}
                  direction={direction}
                  fitSignal={fitSignal}
                  fitFocusIds={fitFocusIds}
                  showAiTrace={showAiTrace}
                  onNodeChanges={handleNodesChange}
                  onDragStopPositions={handleDragStopPositions}
                  onNodeActivate={handleNodeActivate}
                  onPaneActivate={handlePaneActivate}
                />

                {!overviewEnabled ? (
                  <div className="pointer-events-none absolute top-3 left-3 z-10 max-w-md rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-[11px] text-amber-800 dark:text-amber-200">
                    网站路径采集当前未在后端启用，请在服务端开启后点击刷新。
                  </div>
                ) : null}

                {overviewLoading && browsers.length === 0 && !overviewError ? (
                  <div className="pointer-events-none absolute top-1/2 left-1/2 z-10 -translate-x-1/2 -translate-y-1/2">
                    <div className="flex items-center gap-2 rounded-full border bg-background/90 px-4 py-2 text-xs text-muted-foreground shadow">
                      <Loader2 className="size-icon shrink-0 animate-spin" />
                      正在加载路径图…
                    </div>
                  </div>
                ) : null}

                {!overviewLoading && !overviewError && browsers.length === 0 ? (
                  <div className="pointer-events-none absolute top-1/2 left-1/2 z-10 w-80 -translate-x-1/2 -translate-y-1/2 px-4">
                    <div className="flex flex-col items-center gap-2 rounded-lg border bg-background/85 p-5 text-center shadow-sm backdrop-blur">
                      <Waypoints className="size-icon-lg shrink-0 text-sky-500" />
                      <p className="text-sm font-medium">暂无收录的路径节点</p>
                      <p className="text-xs leading-relaxed text-muted-foreground">
                        让 AI 用浏览器访问目标网站后，加载的 JS 与提取出的接口路径会自动出现在这张图上。
                      </p>
                    </div>
                  </div>
                ) : null}
              </>
            )}

            {overviewError ? (
              <div className="pointer-events-auto absolute top-1/2 left-1/2 z-10 w-72 -translate-x-1/2 -translate-y-1/2 space-y-2 rounded-xl border bg-background/95 p-4 text-center shadow-lg">
                <p className="text-xs font-medium text-destructive">路径图加载失败</p>
                <p className="text-[11px] break-all text-muted-foreground">{overviewError}</p>
                <Button type="button" size="sm" variant="outline" onClick={() => void loadOverview()}>
                  <RefreshCw />
                  重试
                </Button>
              </div>
            ) : null}

            {detailNode ? (
              <SitemapNodeDetailPanel
                node={detailNode}
                sessionId={sessionId}
                projectId={filterProjectId}
                scopeSessionId={activeSessionId}
                ownerBrowser={detailOwnerBrowser}
                trace={showAiTrace ? (aiTrace[detailNode.id] ?? null) : null}
                selectedIds={selectedNodeIds}
                getNodeById={getNodeById}
                onClose={() => setDetailNodeId(null)}
              />
            ) : null}
          </div>

          {/* Footer */}
          <div className="flex shrink-0 flex-wrap items-center justify-between gap-2 border-t bg-muted/20 px-3 py-1 text-[10px] text-muted-foreground">
            <div className="flex flex-wrap items-center gap-2 font-mono">
              <span>
                {browserFilter ? visibleBrowserCount : totals.browsers} 浏览器 · {totals.sites} 网站 ·{" "}
                {totals.endpoints} 接口（隐藏 {totals.hidden}）
              </span>
              {selectedRealNodes.length > 0 ? <span>· 已选 {selectedRealNodes.length} 项</span> : null}
            </div>
            <div className="flex flex-wrap items-center gap-2">
              {showAiTrace ? (
                <span className="inline-flex items-center gap-1" title="AI 工具轨迹监听状态">
                  <span
                    className={cn(
                      "size-2 rounded-full",
                      sessionId && aiTraceConnected ? "bg-amber-500" : "bg-muted-foreground/40",
                    )}
                  />
                  {sessionId ? (aiTraceConnected ? "AI 轨迹已连接" : "AI 轨迹连接中…") : "会话内开启 AI 轨迹"}
                </span>
              ) : null}
              <span className="hidden items-center gap-1 @[560px]:inline-flex">
                <GripVertical className="size-icon" />
                {displayMode === "graph"
                  ? "点卡看详情 · Ctrl+点击多选 · 拖手柄引用"
                  : displayMode === "tree"
                    ? "点目录展开 · 点路径看详情 · Ctrl+点击多选"
                    : "分页浏览路径 · 点路径看详情 · Ctrl+点击多选"}
              </span>
            </div>
          </div>
        </>
      )}
    </div>
  );
}

export const SitemapPanel = React.memo(SitemapPanelInner);
