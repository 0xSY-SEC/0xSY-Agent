"use client";

import { ChevronLeft, ChevronRight, ExternalLink, Loader2, Repeat, Search, X } from "lucide-react";
import * as React from "react";
import { toast } from "sonner";
import { AppLink } from "@/components/app-link";
import { CopyIconButton } from "@/components/chat/tool-call-card";
import { SendTrafficToAgentButton } from "@/components/traffic/send-to-agent-button";
import { BodySection, REQUEST_BODY_UNCAPTURED_LABEL } from "@/components/traffic/traffic-detail";
import { TrafficVulnSection } from "@/components/traffic/traffic-vuln-section";
import { VulnChips } from "@/components/traffic/vuln-chips";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import type { ChatTrafficConnState } from "@/hooks/use-chat-traffic";
import { useTrafficVulns } from "@/hooks/use-vulns";
import { ApiError } from "@/lib/api";
import { isStaleScopeError } from "@/lib/api-scope";
import {
  fetchTrafficDetail,
  formatBytes,
  formatTrafficOwnerLabel,
  isTrafficRequestBodyLikelyUncaptured,
  isWebSocketTraffic,
  methodBadgeClass,
  normalizeTrafficSource,
  replayTraffic,
  shortTrafficOwner,
  statusColorClass,
  TRAFFIC_SOURCE_FILTER_OPTIONS,
  type TrafficDetail,
  type TrafficSourceFilter,
  type TrafficSummary,
  trafficBodyBytes,
  trafficEntryScope,
  trafficOwnerDotClass,
  trafficSourceBadgeClass,
  trafficSourceLabel,
  trafficSourceMatchesQuery,
  trafficSourceTitle,
  trafficWireBytes,
} from "@/lib/traffic";
import { cn, errorMessage } from "@/lib/utils";
import { groupVulnsByTraffic, type VulnRecord } from "@/lib/vulns";

const DETAIL_CACHE_MAX = 50;
/** Rows per page (matches TrafficTable) so 2000-entry captures stay light in the DOM. */
const CHAT_TRAFFIC_PAGE_SIZE = 100;
/** Grace after the last list change before a list-sourced selection missing from a resync is dropped. */
const SELECTION_MISSING_GRACE_MS = 2500;

export interface ChatTrafficPanelProps {
  sessionId: string | null;
  /** Owning project of the active session (scopes vuln annotations + detail fetches). */
  projectId?: string | null;
  entries: TrafficSummary[];
  connState: ChatTrafficConnState;
  /** Backend error from the scoped traffic snapshot request (400/403 etc.). */
  listError?: string | null;
  onClose: () => void;
  /** Panel list scope: current session only, or all sessions in the active project. */
  scope?: "session" | "all";
  onScopeChange?: (scope: "session" | "all") => void;
  /** Add traffic packet report (+ safe full image) files and prefill composer draft; never auto-sends. */
  onSendToAgent?: (files: File[], draftPrompt: string) => void;
}

function StatusInline({ entry }: { entry: TrafficSummary }) {
  if (entry.state === "failed") {
    return <span className="font-mono text-[11px] font-semibold text-red-600 dark:text-red-400">ERR</span>;
  }
  if (isWebSocketTraffic(entry) && entry.status !== null) {
    return (
      <span className={cn("font-mono text-[11px] font-semibold tabular-nums", statusColorClass(entry.status))}>
        {entry.status}
      </span>
    );
  }
  if (entry.state === "pending") {
    return <Loader2 className="size-icon animate-spin text-muted-foreground" aria-label="pending" />;
  }
  if (entry.status !== null) {
    return (
      <span className={cn("font-mono text-[11px] font-semibold tabular-nums", statusColorClass(entry.status))}>
        {entry.status}
      </span>
    );
  }
  return <span className="font-mono text-[11px] text-muted-foreground">—</span>;
}

function CompactHeaders({ headers }: { headers: Record<string, string> | undefined }) {
  const rows = Object.entries(headers ?? {});
  return (
    <details open className="overflow-hidden rounded-md border text-xs" data-testid="chat-traffic-headers">
      <summary className="cursor-pointer bg-muted/30 px-2 py-1 text-[11px] font-medium text-muted-foreground select-none">
        Headers（{rows.length}）
      </summary>
      <div className="border-t px-2 py-2">
        {rows.length === 0 ? (
          <p className="text-[11px] text-muted-foreground">（无）</p>
        ) : (
          rows.map(([k, v]) => (
            <div
              key={k}
              className="flex gap-2 py-1 font-mono text-[11px] leading-relaxed"
              data-testid="chat-traffic-header-row"
            >
              <span className="shrink-0 text-muted-foreground">{k}:</span>
              <span className="min-w-0 break-all">{v}</span>
            </div>
          ))
        )}
      </div>
    </details>
  );
}

const TrafficRow = React.memo(function TrafficRow({
  entry,
  selected,
  vulns,
  onSelect,
}: {
  entry: TrafficSummary;
  selected: boolean;
  vulns: VulnRecord[] | undefined;
  onSelect: (id: number) => void;
}) {
  const isWs = isWebSocketTraffic(entry);
  const source = normalizeTrafficSource(entry.source);
  const bodyBytes = trafficBodyBytes(entry);
  const wireBytes = trafficWireBytes(entry);
  return (
    <button
      type="button"
      onClick={() => onSelect(entry.id)}
      aria-pressed={selected}
      data-testid={`chat-traffic-row-${entry.id}`}
      data-owner={entry.owner ?? undefined}
      className={cn(
        "flex w-full flex-col gap-1 border-b border-border/50 px-3 py-2 text-left outline-none transition-colors hover:bg-accent/40 focus-visible:bg-accent/50",
        selected && "bg-accent/60 hover:bg-accent/60",
      )}
    >
      <div className="flex min-w-0 items-center gap-2">
        <span
          className={cn(
            "inline-flex shrink-0 items-center rounded-full border px-2 py-1 font-mono text-[10px] leading-none font-semibold",
            methodBadgeClass(isWs ? "WS" : entry.method),
          )}
        >
          {isWs ? "WS" : entry.method}
        </span>
        <span className="min-w-0 flex-1 truncate font-mono text-xs" title={entry.host || entry.url}>
          {entry.host || entry.url}
        </span>
        <StatusInline entry={entry} />
      </div>
      <div className="flex min-w-0 items-center gap-2 text-[11px]">
        <span className="min-w-0 flex-1 truncate font-mono text-muted-foreground" title={entry.url || entry.path}>
          {entry.path || entry.url}
        </span>
        <VulnChips entryId={entry.id} vulns={vulns} max={2} testIdPrefix="chat-traffic-vuln-chip" />
        <span
          className={cn(
            "shrink-0 rounded-full border px-2 py-1 text-[10px] leading-none font-medium",
            trafficSourceBadgeClass(source),
          )}
          data-testid={`chat-traffic-source-badge-${entry.id}`}
          data-source={source}
          title={trafficSourceTitle(source, entry.owner)}
        >
          {trafficSourceLabel(source)}
        </span>
        {entry.owner ? (
          <span
            className="inline-flex max-w-24 shrink-0 items-center gap-1 truncate font-mono text-[10px] text-muted-foreground"
            title={`owner: ${entry.owner}`}
          >
            <span className={cn("size-2 shrink-0 rounded-full", trafficOwnerDotClass(entry.owner))} />
            <span className="truncate">{shortTrafficOwner(entry.owner, 8)}</span>
          </span>
        ) : null}
        <span
          className="shrink-0 font-mono text-[10px] tabular-nums text-muted-foreground/80"
          title={`正文 ${formatBytes(bodyBytes)} · 网络传输 ${formatBytes(wireBytes)}`}
        >
          {formatBytes(bodyBytes)}
          {entry.duration_ms !== null ? ` · ${Math.round(entry.duration_ms)}ms` : ""}
        </span>
      </div>
    </button>
  );
});

export function ChatTrafficPanel({
  sessionId,
  projectId = null,
  entries,
  connState,
  listError = null,
  onClose,
  scope: scopeProp,
  onScopeChange,
  onSendToAgent,
}: ChatTrafficPanelProps) {
  const [scopeState, setScopeState] = React.useState<"session" | "all">("session");
  const scope = scopeProp ?? scopeState;
  const setScope = React.useCallback(
    (next: "session" | "all") => {
      if (onScopeChange) onScopeChange(next);
      else setScopeState(next);
    },
    [onScopeChange],
  );
  const entriesRef = React.useRef(entries);
  entriesRef.current = entries;
  const projectIdRef = React.useRef<string | null>(projectId);
  projectIdRef.current = projectId;
  const [ownerFilter, setOwnerFilter] = React.useState("all");
  const [sourceFilter, setSourceFilter] = React.useState<TrafficSourceFilter>("all");
  const [query, setQuery] = React.useState("");
  const [page, setPage] = React.useState(0);
  const listScrollRef = React.useRef<HTMLDivElement | null>(null);

  const [selectedId, setSelectedId] = React.useState<number | null>(null);
  const [detail, setDetail] = React.useState<TrafficDetail | null>(null);
  const [detailLoading, setDetailLoading] = React.useState(false);
  const [detailError, setDetailError] = React.useState<string | null>(null);
  const [tab, setTab] = React.useState<"request" | "response">("request");
  const [replaying, setReplaying] = React.useState(false);
  const [replayInfo, setReplayInfo] = React.useState<{ ok: boolean; text: string; entryId?: number } | null>(null);

  const detailAbortRef = React.useRef<AbortController | null>(null);
  const detailSeqRef = React.useRef(0);
  const detailInFlightRef = React.useRef<{ id: number; silent: boolean } | null>(null);
  /** True when the current selection came from the loaded list (not an out-of-list related link). */
  const selectedFromListRef = React.useRef(false);
  const detailCacheRef = React.useRef<Map<number, TrafficDetail>>(new Map());
  const replaySeqRef = React.useRef(0);

  const cacheDetail = React.useCallback((data: TrafficDetail) => {
    detailCacheRef.current.delete(data.id);
    detailCacheRef.current.set(data.id, data);
    while (detailCacheRef.current.size > DETAIL_CACHE_MAX) {
      const oldest = detailCacheRef.current.keys().next().value;
      if (oldest === undefined) break;
      detailCacheRef.current.delete(oldest);
    }
  }, []);

  /** Cancel any in-flight detail fetch and clear selection / replay state (e.g. on session switch). */
  const resetSelection = React.useCallback(() => {
    detailSeqRef.current += 1;
    detailAbortRef.current?.abort();
    detailAbortRef.current = null;
    detailInFlightRef.current = null;
    selectedFromListRef.current = false;
    replaySeqRef.current += 1;
    setSelectedId(null);
    setDetail(null);
    setDetailLoading(false);
    setDetailError(null);
    setReplaying(false);
    setReplayInfo(null);
    setTab("request");
  }, []);

  // Switching chat sessions must not leave the previous session's selected detail / replay state.
  const prevSessionIdRef = React.useRef(sessionId);
  React.useEffect(() => {
    if (prevSessionIdRef.current === sessionId) return;
    prevSessionIdRef.current = sessionId;
    detailCacheRef.current.clear();
    resetSelection();
  }, [sessionId, resetSelection]);

  const { items: vulnItems, error: vulnError } = useTrafficVulns({
    projectId,
    sessionId: scope === "session" ? sessionId : null,
  });
  const vulnsByTraffic = React.useMemo(() => groupVulnsByTraffic(vulnItems), [vulnItems]);
  const selectedVulns = selectedId !== null ? vulnsByTraffic.get(selectedId) : undefined;

  const loadDetail = React.useCallback(
    async (id: number, silent: boolean) => {
      // Never let a background (silent) refresh abort the in-flight initial/non-silent load of the
      // same entry; the initial response is authoritative and a silent failure keeps no error.
      const inFlight = detailInFlightRef.current;
      if (silent && inFlight && !inFlight.silent && inFlight.id === id) {
        return;
      }
      detailAbortRef.current?.abort();
      const controller = new AbortController();
      detailAbortRef.current = controller;
      const seq = ++detailSeqRef.current;
      detailInFlightRef.current = { id, silent };
      if (!silent) {
        setDetailLoading(true);
        setDetailError(null);
      }
      const summary = entriesRef.current.find((entry) => entry.id === id);
      const requestedScope = summary
        ? trafficEntryScope(summary)
        : projectId
          ? { project_id: projectId }
          : sessionId
            ? { session_id: sessionId }
            : undefined;
      const scopeForGuard = {
        projectId: requestedScope?.project_id ?? null,
        sessionId: requestedScope?.session_id ?? (summary ? null : sessionId),
      };
      try {
        const data = await fetchTrafficDetail(id, controller.signal, requestedScope);
        if (seq !== detailSeqRef.current || controller.signal.aborted) return;
        cacheDetail(data);
        setDetail(data);
        setDetailError(null);
      } catch (error) {
        if (controller.signal.aborted || seq !== detailSeqRef.current) return;
        if (
          isStaleScopeError(error, scopeForGuard, {
            projectId: projectIdRef.current,
            sessionId: scopeForGuard.sessionId,
          })
        ) {
          return;
        }
        if (!silent) {
          setDetail(null);
          setDetailError(errorMessage(error));
        } else if (!detailCacheRef.current.has(id)) {
          // Silent refresh failed with no cached fallback: surface the error instead of a blank pane.
          setDetailError(errorMessage(error));
        }
      } finally {
        if (seq === detailSeqRef.current) {
          detailInFlightRef.current = null;
          if (!controller.signal.aborted) setDetailLoading(false);
        }
      }
    },
    [cacheDetail, projectId, sessionId],
  );

  React.useEffect(() => {
    return () => {
      detailSeqRef.current += 1;
      detailAbortRef.current?.abort();
      detailInFlightRef.current = null;
    };
  }, []);

  const selectedSummary = React.useMemo(
    () => (selectedId !== null ? (entries.find((e) => e.id === selectedId) ?? null) : null),
    [entries, selectedId],
  );

  // A `clear` SSE frame is also used for scoped deletes and lagged-stream resync (`clear` + a
  // stream of per-entry `update` frames), so an empty/partial list is transient. Drop a
  // list-sourced selection only after the selected entry stays absent for a grace period after
  // the last list change. Out-of-list selections (related-traffic links) are kept until closed.
  React.useEffect(() => {
    if (selectedId === null) return;
    const inScope = entries.some(
      (e) => e.id === selectedId && (scope === "all" || !sessionId || e.session_id === sessionId),
    );
    if (inScope) return;
    if (!selectedFromListRef.current) return;
    if (entries.some((e) => e.id === selectedId)) {
      // Present in the list but outside the active scope/filter: drop immediately.
      resetSelection();
      return;
    }
    const timer = window.setTimeout(() => {
      if (!selectedFromListRef.current) return;
      const current = entriesRef.current;
      const stillInScope = current.some(
        (e) => e.id === selectedId && (scope === "all" || !sessionId || e.session_id === sessionId),
      );
      if (stillInScope || current.some((e) => e.id === selectedId)) return;
      resetSelection();
    }, SELECTION_MISSING_GRACE_MS);
    return () => window.clearTimeout(timer);
  }, [entries, selectedId, sessionId, scope, resetSelection]);
  const prevSelectedKeyRef = React.useRef<string | null>(null);
  const selectedSignal = selectedSummary
    ? `${selectedSummary.id}:${selectedSummary.status}:${selectedSummary.size}:${selectedSummary.body_bytes ?? ""}:${selectedSummary.wire_bytes ?? ""}:${selectedSummary.duration_ms}:${selectedSummary.state}`
    : null;
  React.useEffect(() => {
    if (selectedId === null || !selectedSignal) {
      prevSelectedKeyRef.current = null;
      return;
    }
    const prev = prevSelectedKeyRef.current;
    prevSelectedKeyRef.current = selectedSignal;
    // Silent refresh when summary updates while already viewing (avoid duplicate on initial select).
    if (prev !== null && prev !== selectedSignal && prev.split(":")[0] === String(selectedId)) {
      void loadDetail(selectedId, true);
    }
  }, [selectedId, selectedSignal, loadDetail]);

  const handleSelectRow = React.useCallback(
    (id: number) => {
      replaySeqRef.current += 1;
      setReplaying(false);
      selectedFromListRef.current = entriesRef.current.some((entry) => entry.id === id);
      setSelectedId(id);
      setReplayInfo(null);
      setTab("request");
      setDetailError(null);
      const cached = detailCacheRef.current.get(id);
      if (cached) {
        cacheDetail(cached);
        setDetail(cached);
      } else {
        setDetail(null);
      }
      void loadDetail(id, Boolean(cached));
    },
    [cacheDetail, loadDetail],
  );

  const handleReplay = async () => {
    if (!detail || replaying || detail.request?.body_unavailable || detail.request?.body_partial) return;
    const token = ++replaySeqRef.current;
    setReplaying(true);
    setReplayInfo(null);
    try {
      const projectId = detail.project_id?.trim();
      const sessionId = detail.session_id?.trim();
      const res = await replayTraffic({
        id: detail.id,
        via: "reqwest",
        ...(projectId ? { project_id: projectId } : {}),
        ...(sessionId ? { session_id: sessionId } : {}),
      });
      if (token !== replaySeqRef.current) return;
      const ms = res.response.duration_ms !== null ? `${Math.round(res.response.duration_ms)} ms` : "—";
      const text = `重放 ${res.response.status} ${res.response.status_text || ""} · ${ms}`.trim();
      setReplayInfo({ ok: true, text, entryId: res.entry_id });
      toast.success("重放完成", { description: `状态码 ${res.response.status}，耗时 ${ms}，已加入流量列表` });
    } catch (error) {
      if (token !== replaySeqRef.current) return;
      const status = error instanceof ApiError ? error.status : 0;
      const text =
        status > 0 ? `重放失败（HTTP ${status}）：${errorMessage(error)}` : `重放失败：${errorMessage(error)}`;
      setReplayInfo({ ok: false, text });
      toast.error("重放失败", { description: errorMessage(error) });
    } finally {
      if (token === replaySeqRef.current) setReplaying(false);
    }
  };

  const scopedEntries = React.useMemo(() => {
    if (scope === "all") return entries;
    if (!sessionId) return [];
    return entries.filter((e) => e.session_id === sessionId);
  }, [entries, scope, sessionId]);

  const ownerOptions = React.useMemo(() => {
    const set = new Set<string>();
    for (const e of scopedEntries) {
      if (e.owner?.trim()) set.add(e.owner);
    }
    if (ownerFilter !== "all") set.add(ownerFilter);
    return Array.from(set).sort((a, b) => {
      if (a === "main") return -1;
      if (b === "main") return 1;
      return a.localeCompare(b);
    });
  }, [scopedEntries, ownerFilter]);

  // Entries arrive newest-first from the traffic hook; only sort when that invariant is violated
  // (checking an already-ordered list is O(n), avoiding a full sort on every SSE event).
  const orderedScopedEntries = React.useMemo(() => {
    for (let i = 1; i < scopedEntries.length; i += 1) {
      if (scopedEntries[i - 1].id < scopedEntries[i].id) {
        return [...scopedEntries].sort((a, b) => b.id - a.id);
      }
    }
    return scopedEntries;
  }, [scopedEntries]);

  const filteredEntries = React.useMemo(() => {
    const q = query.trim().toLowerCase();
    return orderedScopedEntries.filter((e) => {
      if (ownerFilter !== "all" && e.owner !== ownerFilter) return false;
      if (sourceFilter !== "all" && normalizeTrafficSource(e.source) !== sourceFilter) return false;
      if (q) {
        const hay = `${e.url}\n${e.path}\n${e.method}\n${e.host}\n${e.owner ?? ""}`.toLowerCase();
        if (!hay.includes(q) && !trafficSourceMatchesQuery(e.source, e.owner, q)) return false;
      }
      return true;
    });
  }, [orderedScopedEntries, ownerFilter, sourceFilter, query]);

  const pageCount = Math.max(1, Math.ceil(filteredEntries.length / CHAT_TRAFFIC_PAGE_SIZE));
  const safePage = Math.min(page, pageCount - 1);
  const pageStart = safePage * CHAT_TRAFFIC_PAGE_SIZE;
  const pageEntries = filteredEntries.slice(pageStart, pageStart + CHAT_TRAFFIC_PAGE_SIZE);
  const rangeStart = filteredEntries.length > 0 ? pageStart + 1 : 0;
  const rangeEnd = Math.min(pageStart + CHAT_TRAFFIC_PAGE_SIZE, filteredEntries.length);
  const safePageRef = React.useRef(safePage);
  safePageRef.current = safePage;
  const prevSelectedIdRef = React.useRef<number | null>(null);

  // Reset to page 1 whenever filters or scope change (adjust-state-during-render pattern).
  const filterSignature = `${scope}\u0000${ownerFilter}\u0000${sourceFilter}\u0000${query.trim().toLowerCase()}`;
  const [prevFilterSignature, setPrevFilterSignature] = React.useState(filterSignature);
  if (prevFilterSignature !== filterSignature) {
    setPrevFilterSignature(filterSignature);
    setPage(0);
  }

  // Keep the stored page in range when entries shrink (clear / filters / live updates).
  React.useEffect(() => {
    if (page > pageCount - 1) setPage(pageCount - 1);
  }, [page, pageCount]);

  // Jump to the page containing a newly selected entry (e.g. linked from the vuln panel).
  React.useEffect(() => {
    if (selectedId === null) {
      prevSelectedIdRef.current = null;
      return;
    }
    if (prevSelectedIdRef.current === selectedId) return;
    prevSelectedIdRef.current = selectedId;
    const index = filteredEntries.findIndex((entry) => entry.id === selectedId);
    if (index < 0) return;
    const targetPage = Math.floor(index / CHAT_TRAFFIC_PAGE_SIZE);
    if (targetPage !== safePageRef.current) {
      setPage(targetPage);
      listScrollRef.current?.scrollTo({ top: 0 });
    }
  }, [selectedId, filteredEntries]);

  const goToPage = (next: number) => {
    const clamped = Math.max(0, Math.min(pageCount - 1, next));
    if (clamped === safePage) return;
    setPage(clamped);
    listScrollRef.current?.scrollTo({ top: 0 });
  };

  const fullPageHref =
    scope === "session" && sessionId ? `/traffic/?session_id=${encodeURIComponent(sessionId)}` : "/traffic/";

  const filtersActive = Boolean(query.trim()) || ownerFilter !== "all" || sourceFilter !== "all";

  return (
    <div className="flex h-full min-h-0 w-full flex-1 flex-col bg-transparent" data-testid="chat-traffic-panel">
      <div className="shrink-0 space-y-2 border-b px-3 py-3">
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <h2 className="text-sm font-semibold">流量</h2>
            <Badge variant="secondary" className="font-mono text-[11px] tabular-nums" data-testid="chat-traffic-count">
              {filteredEntries.length === scopedEntries.length
                ? filteredEntries.length
                : `${filteredEntries.length}/${scopedEntries.length}`}
            </Badge>
            <span
              className="inline-flex items-center"
              title={connState === "connected" ? "实时流已连接" : "实时流连接中/重连中"}
            >
              <span
                className={cn(
                  "size-2 rounded-full",
                  connState === "connected" ? "bg-emerald-500" : "animate-pulse bg-amber-500",
                )}
              />
            </span>
          </div>
          <Button
            type="button"
            variant="ghost"
            size="icon-xs"
            onClick={onClose}
            aria-label="关闭流量面板"
            title="关闭流量面板"
            data-testid="chat-traffic-close"
            className="text-muted-foreground hover:text-foreground"
          >
            <X />
          </Button>
        </div>

        <div className="flex items-center rounded-md border bg-muted/30 p-1">
          <button
            type="button"
            onClick={() => setScope("session")}
            aria-pressed={scope === "session"}
            data-testid="chat-traffic-scope-session"
            className={cn(
              "flex-1 rounded-sm px-2 py-1 text-xs transition-colors",
              scope === "session"
                ? "bg-background font-medium text-foreground shadow-xs"
                : "text-muted-foreground hover:text-foreground",
            )}
          >
            当前会话
          </button>
          <button
            type="button"
            onClick={() => setScope("all")}
            aria-pressed={scope === "all"}
            data-testid="chat-traffic-scope-all"
            className={cn(
              "flex-1 rounded-sm px-2 py-1 text-xs transition-colors",
              scope === "all"
                ? "bg-background font-medium text-foreground shadow-xs"
                : "text-muted-foreground hover:text-foreground",
            )}
          >
            全部会话
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <Select value={ownerFilter} onValueChange={setOwnerFilter}>
            <SelectTrigger
              size="sm"
              aria-label="Owner 筛选"
              title="按流量来源 owner 筛选（主 Agent / 子 Agent / web_fetch / bash 代理）"
              data-testid="chat-traffic-owner-filter"
              className="w-27 shrink-0 text-xs"
            >
              <SelectValue placeholder="全部 Owner" />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="all">全部 Owner</SelectItem>
              {ownerOptions.map((owner) => (
                <SelectItem key={owner} value={owner} title={owner}>
                  {formatTrafficOwnerLabel(owner)}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
          <Select value={sourceFilter} onValueChange={(value) => setSourceFilter(value as TrafficSourceFilter)}>
            <SelectTrigger
              size="sm"
              aria-label="流量来源筛选"
              title="按流量来源筛选（浏览器 / Agent / Repeater）"
              data-testid="chat-traffic-source-filter"
              className="w-26 shrink-0 text-xs"
            >
              <SelectValue placeholder="全部来源" />
            </SelectTrigger>
            <SelectContent>
              {TRAFFIC_SOURCE_FILTER_OPTIONS.map((option) => (
                <SelectItem key={option.value} value={option.value}>
                  {option.label}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
          <div className="relative min-w-30 flex-1">
            <Search className="pointer-events-none absolute top-1/2 left-2 size-icon -translate-y-1/2 text-muted-foreground" />
            <Input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="搜索 URL / Method / 来源"
              aria-label="搜索面板流量"
              data-testid="chat-traffic-search"
              className="h-control-sm pl-8 text-xs"
            />
          </div>
        </div>
      </div>

      {listError ? (
        <div
          className="shrink-0 border-b border-amber-500/25 bg-amber-500/10 px-3 py-1.5 text-[11px] text-amber-700 dark:text-amber-300"
          role="status"
          data-testid="chat-traffic-list-error"
        >
          加载流量失败：{listError}
        </div>
      ) : null}

      {vulnError ? (
        <div
          className="shrink-0 border-b border-amber-500/25 bg-amber-500/10 px-3 py-1.5 text-[11px] text-amber-700 dark:text-amber-300"
          role="status"
          data-testid="chat-traffic-vuln-error"
        >
          漏洞标注加载失败：{vulnError}
        </div>
      ) : null}

      <div
        className={cn("flex min-h-0 flex-col", selectedId !== null ? "h-[38%] shrink-0 border-b" : "min-h-0 flex-1")}
      >
        <div
          ref={listScrollRef}
          className="scrollbar-thin min-h-0 flex-1 overflow-y-auto"
          data-testid="chat-traffic-list"
        >
          {filteredEntries.length === 0 ? (
            <div className="flex h-full min-h-38 flex-col items-center justify-center gap-3 px-5 py-6 text-center">
              {scope === "session" && !sessionId ? (
                <>
                  <p className="text-xs leading-relaxed text-muted-foreground" data-testid="chat-traffic-empty-draft">
                    发送消息或产生浏览器 / Agent 流量后，这里会实时显示当前会话的请求
                  </p>
                  <Button
                    type="button"
                    variant="outline"
                    size="xs"
                    onClick={() => setScope("all")}
                    data-testid="chat-traffic-switch-all"
                  >
                    查看全部会话流量
                  </Button>
                </>
              ) : filtersActive && scopedEntries.length > 0 ? (
                <>
                  <p className="text-xs text-muted-foreground">没有匹配的流量请求</p>
                  <Button
                    type="button"
                    variant="outline"
                    size="xs"
                    onClick={() => {
                      setQuery("");
                      setOwnerFilter("all");
                      setSourceFilter("all");
                    }}
                  >
                    重置筛选
                  </Button>
                </>
              ) : (
                <p className="text-xs leading-relaxed text-muted-foreground" data-testid="chat-traffic-empty">
                  执行浏览器操作、web_fetch 或 bash 命令后，流量会实时出现在这里（不影响你继续对话）
                </p>
              )}
            </div>
          ) : (
            pageEntries.map((entry) => (
              <TrafficRow
                key={entry.id}
                entry={entry}
                selected={entry.id === selectedId}
                vulns={vulnsByTraffic.get(entry.id)}
                onSelect={handleSelectRow}
              />
            ))
          )}
        </div>
        {filteredEntries.length > 0 ? (
          <div
            className="flex shrink-0 flex-wrap items-center justify-between gap-x-2 gap-y-1 border-t px-3 py-2 text-[11px] text-muted-foreground"
            data-testid="chat-traffic-pagination"
          >
            <span className="font-mono tabular-nums" data-testid="chat-traffic-pagination-info">
              第 {safePage + 1} / {pageCount} 页 · 显示 {rangeStart}–{rangeEnd} / 共 {filteredEntries.length} 条
            </span>
            <div className="flex items-center gap-1">
              <Button
                type="button"
                variant="outline"
                size="xs"
                onClick={() => goToPage(safePage - 1)}
                disabled={safePage <= 0}
                aria-label="上一页"
                title="上一页"
                data-testid="chat-traffic-page-prev"
                className="text-[11px]"
              >
                <ChevronLeft className="size-icon" aria-hidden="true" />
                上一页
              </Button>
              <Button
                type="button"
                variant="outline"
                size="xs"
                onClick={() => goToPage(safePage + 1)}
                disabled={safePage >= pageCount - 1}
                aria-label="下一页"
                title="下一页"
                data-testid="chat-traffic-page-next"
                className="text-[11px]"
              >
                下一页
                <ChevronRight className="size-icon" aria-hidden="true" />
              </Button>
            </div>
          </div>
        ) : null}
      </div>

      {selectedId !== null ? (
        <div className="flex min-h-0 flex-1 flex-col bg-transparent" data-testid="chat-traffic-detail">
          <div className="flex shrink-0 flex-wrap items-center justify-between gap-2 border-b px-3 py-2">
            <div className="flex min-w-0 flex-wrap items-center gap-2 text-[11px]">
              <span className="font-mono font-semibold">#{selectedId}</span>
              {detail ? (
                <span
                  className={cn(
                    "shrink-0 rounded-full border px-2 py-1 text-[10px] leading-none font-medium",
                    trafficSourceBadgeClass(detail.source),
                  )}
                  data-testid="chat-traffic-detail-source"
                  data-source={normalizeTrafficSource(detail.source)}
                  title={
                    detail.source === "repeater" && detail.replayed_from !== null
                      ? `由 #${detail.replayed_from} 重放产生`
                      : trafficSourceTitle(detail.source, detail.owner)
                  }
                >
                  {trafficSourceLabel(detail.source)}
                  {normalizeTrafficSource(detail.source) === "repeater" && detail.replayed_from !== null
                    ? ` #${detail.replayed_from}`
                    : ""}
                </span>
              ) : null}
              {detail?.owner ? (
                <span
                  className="max-w-30 truncate rounded-full bg-sky-500/10 px-2 py-1 text-[10px] text-sky-700 dark:text-sky-300"
                  title={`owner: ${detail.owner}${detail.tab_id ? `\ntab_id: ${detail.tab_id}` : ""}`}
                  data-testid="chat-traffic-detail-owner"
                >
                  {formatTrafficOwnerLabel(detail.owner)}
                </span>
              ) : null}
              {detail?.tab_id ? (
                <span
                  className="max-w-23 truncate font-mono text-[10px] text-muted-foreground"
                  title={`tab_id: ${detail.tab_id}`}
                >
                  tab:{detail.tab_id}
                </span>
              ) : null}
            </div>
            <div className="flex items-center gap-1">
              <SendTrafficToAgentButton detail={detail} onLocalSend={onSendToAgent} />
              <Button
                type="button"
                variant="outline"
                size="xs"
                disabled={
                  replaying || !detail || Boolean(detail.request?.body_unavailable || detail.request?.body_partial)
                }
                title={
                  detail?.request?.body_unavailable
                    ? "请求体不可用（抓包时未返回 postData），不可原样重放"
                    : detail?.request?.body_partial
                      ? "请求体不完整（部分内容未捕获），不可原样重放"
                      : undefined
                }
                onClick={() => void handleReplay()}
                data-testid="chat-traffic-replay-btn"
                className="text-[11px]"
              >
                {replaying ? <Loader2 className="size-icon animate-spin" /> : <Repeat className="size-icon" />}
                重放
              </Button>
              <Button
                type="button"
                variant="ghost"
                size="icon-xs"
                onClick={resetSelection}
                aria-label="收起请求详情"
                title="收起详情"
                data-testid="chat-traffic-detail-close"
                className="text-muted-foreground hover:text-foreground"
              >
                <X />
              </Button>
            </div>
          </div>

          {detailLoading && !detail ? (
            <div className="flex items-center gap-2 p-4 text-xs text-muted-foreground" role="status">
              <Loader2 className="size-icon animate-spin" />
              正在加载详情…
            </div>
          ) : detailError && !detail ? (
            <p className="p-3 text-xs text-destructive">{detailError}</p>
          ) : detail ? (
            <>
              <div className="flex shrink-0 items-center gap-2 border-b bg-muted/15 px-3 py-1">
                <button
                  type="button"
                  onClick={() => setTab("request")}
                  aria-pressed={tab === "request"}
                  data-testid="chat-traffic-tab-request"
                  className={cn(
                    "rounded-sm px-2 py-1 text-xs transition-colors",
                    tab === "request"
                      ? "bg-background font-medium shadow-xs ring-1 ring-border"
                      : "text-muted-foreground",
                  )}
                >
                  Request
                </button>
                <button
                  type="button"
                  onClick={() => setTab("response")}
                  aria-pressed={tab === "response"}
                  data-testid="chat-traffic-tab-response"
                  className={cn(
                    "rounded-sm px-2 py-1 text-xs transition-colors",
                    tab === "response"
                      ? "bg-background font-medium shadow-xs ring-1 ring-border"
                      : "text-muted-foreground",
                  )}
                >
                  Response
                </button>
                <CopyIconButton text={detail.url || detail.path} label="复制请求 URL" />
              </div>

              <div className="scrollbar-thin min-h-0 flex-1 space-y-3 overflow-y-auto p-3">
                <TrafficVulnSection vulns={selectedVulns} currentTrafficId={selectedId} onOpenEntry={handleSelectRow} />
                {replayInfo ? (
                  <div
                    className={cn(
                      "rounded-md border px-3 py-2 text-xs break-all",
                      replayInfo.ok
                        ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300"
                        : "border-destructive/30 bg-destructive/5 text-destructive",
                    )}
                    data-testid="chat-traffic-replay-result"
                    data-ok={replayInfo.ok ? "true" : "false"}
                    role="status"
                  >
                    {replayInfo.text}
                  </div>
                ) : null}

                {tab === "request" ? (
                  <>
                    <div
                      className="rounded-md border bg-muted/35 px-3 py-2 font-mono text-[11px] break-all"
                      data-testid="chat-traffic-start-line"
                    >
                      {detail.method} {detail.path || "/"} HTTP/1.1
                    </div>
                    <CompactHeaders headers={detail.request?.headers} />
                    <BodySection
                      body={detail.request}
                      mime={
                        detail.request?.headers["Content-Type"] ??
                        detail.request?.headers["content-type"] ??
                        detail.mime
                      }
                      emptyHint="（无请求体）"
                      bodyUncapturedLabel={
                        isTrafficRequestBodyLikelyUncaptured(detail) ? REQUEST_BODY_UNCAPTURED_LABEL : undefined
                      }
                      bodyUncapturedTestId="traffic-request-body-uncaptured"
                    />
                  </>
                ) : (
                  <>
                    <div
                      className="rounded-md border bg-muted/35 px-3 py-2 font-mono text-xs"
                      data-testid="chat-traffic-status-line"
                    >
                      {detail.status !== null ? (
                        <>
                          <span className={cn("font-semibold", statusColorClass(detail.status))}>{detail.status}</span>{" "}
                          <span>{detail.status_text || ""}</span>
                        </>
                      ) : (
                        <span className="text-muted-foreground">{detail.state === "failed" ? "ERR" : "—"}</span>
                      )}
                    </div>
                    {detail.state === "failed" ? (
                      <p className="rounded-md border border-destructive/30 bg-destructive/5 px-3 py-2 text-xs text-destructive">
                        {detail.error || "请求失败"}
                      </p>
                    ) : detail.state === "pending" ? (
                      <p className="text-xs text-muted-foreground">等待响应…</p>
                    ) : null}
                    <CompactHeaders headers={detail.response?.headers} />
                    <BodySection
                      body={detail.response}
                      mime={
                        detail.response?.headers["Content-Type"] ??
                        detail.response?.headers["content-type"] ??
                        detail.mime
                      }
                      emptyHint="（无响应体）"
                      bodyUnavailableLabel="响应体不可用（未捕获到响应正文）"
                    />
                  </>
                )}
              </div>
            </>
          ) : null}
        </div>
      ) : null}

      <div className="glass-bar flex shrink-0 items-center justify-between gap-2 border-t px-3 py-2 text-xs">
        <span className="truncate text-[11px] text-muted-foreground" title={sessionId || undefined}>
          {scope === "session" ? (sessionId ? `会话 ${sessionId}` : "尚未创建会话") : "全部会话流量"}
        </span>
        <AppLink
          href={fullPageHref}
          data-testid="chat-traffic-open-full"
          className="inline-flex shrink-0 items-center gap-1 font-medium text-sky-600 hover:underline dark:text-sky-400"
        >
          <ExternalLink className="size-icon" />
          打开完整流量页
        </AppLink>
      </div>
    </div>
  );
}
