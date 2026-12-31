"use client";

import {
  ArrowLeftRight,
  GripVertical,
  Loader2,
  Maximize2,
  Network,
  RefreshCw,
  RotateCcw,
  Search,
  X,
} from "lucide-react";
import dynamic from "next/dynamic";
import * as React from "react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { openSessionEvents } from "@/lib/api";
import {
  buildTopologyFlowDiagram,
  EDGE_KIND_META,
  EDGE_STATUS_META,
  filterFlowTopology,
  KIND_META,
  layoutTopology,
  NODE_STATUS_META,
  readStoredTopologyViewMode,
  type SessionTopology,
  TOPOLOGY_EDGE_KINDS,
  TOPOLOGY_NODE_KINDS,
  TOPOLOGY_VIEW_MODES,
  type TopologyEdge,
  type TopologyEdgeKind,
  type TopologyEdgeStatus,
  type TopologyNode,
  type TopologyNodeKind,
  type TopologyViewMode,
  topologyStats,
  writeStoredTopologyViewMode,
} from "@/lib/topology";
import {
  applyTopologyEvent,
  ensureSessionTopology,
  getSessionTopologySnapshot,
  resetTopologyEventSeq,
  subscribeSessionTopologyStore,
} from "@/lib/topology-store";
import { cn, isRecord } from "@/lib/utils";
import type { TopologyFlowEdge, TopologyFlowEdgeData, TopologyFlowNode, TopologyFlowNodeData } from "./topology-canvas";
import { TopologyFlowDiagram } from "./topology-flow-diagram";

const TopologyCanvas = dynamic(() => import("./topology-canvas"), {
  ssr: false,
  loading: () => (
    <div className="flex h-full w-full items-center justify-center gap-2 text-xs text-muted-foreground">
      <Loader2 className="size-icon shrink-0 animate-spin" />
      正在加载拓扑画布…
    </div>
  ),
});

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

export interface UseSessionTopologyResult {
  topology: SessionTopology | null;
  loading: boolean;
  error: string | null;
  connected: boolean;
  refresh: () => void;
}

interface TopologyStreamCursor {
  cursor: number | null;
  epoch: string | null;
  cursorEpoch: string | null;
}

interface TopologyHello {
  epoch: string | null;
  lastSeq: number | null;
  reset: boolean;
}

const TOPOLOGY_RECONNECT_BASE_MS = 600;
const TOPOLOGY_RECONNECT_MAX_MS = 8000;
const topologyStreamCursors = new Map<string, TopologyStreamCursor>();

function getTopologyStreamCursor(sessionId: string): TopologyStreamCursor {
  let cursor = topologyStreamCursors.get(sessionId);
  if (!cursor) {
    cursor = { cursor: null, epoch: null, cursorEpoch: null };
    topologyStreamCursors.set(sessionId, cursor);
    if (topologyStreamCursors.size > 30) {
      for (const key of topologyStreamCursors.keys()) {
        if (key === sessionId) continue;
        topologyStreamCursors.delete(key);
        break;
      }
    }
  }
  return cursor;
}

function parseTopologyHello(raw: unknown): TopologyHello | null {
  if (!isRecord(raw) || raw.type !== "hello") return null;
  const rawEpoch = raw.epoch;
  const epoch = typeof rawEpoch === "string" && rawEpoch.trim() ? rawEpoch.trim() : null;
  let lastSeq: number | null = null;
  for (const key of ["last_seq", "lastSeq", "seq"]) {
    const value = raw[key];
    const numeric =
      typeof value === "number" ? value : typeof value === "string" && value.trim() !== "" ? Number(value) : Number.NaN;
    if (Number.isFinite(numeric) && numeric >= 0) {
      lastSeq = Math.floor(numeric);
      break;
    }
  }
  return { epoch, lastSeq, reset: raw.reset === true };
}

/**
 * Load the session's persisted topology through the shared per-session store (one lightweight
 * `GET /api/sessions/{id}/topology` per session, deduped in-flight) and keep it live via the
 * session SSE stream (`topology` events). `live` only gates the SSE effect: switching tabs or
 * reconnecting never re-fetches the full session payload. When a shared stream provider (the
 * chat page's `useSessionEvents`) is registered for the session, its `topology` events feed the
 * store and no second SSE is opened here.
 */
export function useSessionTopology(
  sessionId: string | null,
  live = true,
  projectId?: string | null,
): UseSessionTopologyResult {
  const subscribe = React.useCallback((listener: () => void) => subscribeSessionTopologyStore(listener), []);
  const getSnapshot = React.useCallback(() => getSessionTopologySnapshot(sessionId), [sessionId]);
  const getServerSnapshot = React.useCallback(() => getSessionTopologySnapshot(null), []);
  const snapshot = React.useSyncExternalStore(subscribe, getSnapshot, getServerSnapshot);
  const [ownConnection, setOwnConnection] = React.useState<{ sessionId: string | null; connected: boolean }>({
    sessionId: null,
    connected: false,
  });

  // Persisted snapshot: loaded once per session (shared across tabs / remounts). Never refetched
  // when `live` toggles or the SSE reconnects; `refresh()` forces an explicit reload.
  React.useEffect(() => {
    if (!sessionId) return;
    void ensureSessionTopology(sessionId, { projectId });
  }, [sessionId, projectId]);

  const refresh = React.useCallback(() => {
    if (!sessionId) return;
    void ensureSessionTopology(sessionId, { force: true, projectId });
  }, [sessionId, projectId]);

  const providerCount = snapshot.providerCount;

  // Live SSE stream: open only while the topology view is visible and no shared provider is
  // feeding the store. Reconnects resume from the last seq/epoch; a `hello.reset` / epoch change
  // reconciles a fresh persisted snapshot and resumes from the greeting tip.
  React.useEffect(() => {
    if (!sessionId || !live || providerCount > 0) {
      setOwnConnection((prev) => (prev.connected ? { sessionId: prev.sessionId, connected: false } : prev));
      return;
    }
    const activeSessionId = sessionId;
    const controller = new AbortController();
    let cancelled = false;
    let attempt = 0;
    const cursor = getTopologyStreamCursor(activeSessionId);
    const setConnected = (connected: boolean) => {
      if (cancelled) return;
      setOwnConnection((prev) =>
        prev.sessionId === activeSessionId && prev.connected === connected
          ? prev
          : { sessionId: activeSessionId, connected },
      );
    };
    setConnected(false);

    const run = async () => {
      while (!cancelled && !controller.signal.aborted) {
        let reconnectImmediately = false;
        try {
          await openSessionEvents(activeSessionId, {
            projectId,
            since: cursor.cursor,
            epoch: cursor.epoch,
            signal: controller.signal,
            onOpen: () => {
              if (cancelled) return;
              attempt = 0;
              setConnected(true);
            },
            onEvent: (event, seq) => {
              if (cancelled) return;
              const rawEvent: unknown = event;
              const hello = parseTopologyHello(rawEvent);
              if (hello) {
                const epochChanged = hello.epoch !== null && cursor.epoch !== null && hello.epoch !== cursor.epoch;
                const isReset = hello.reset || epochChanged;
                if (hello.epoch !== null) cursor.epoch = hello.epoch;
                if (isReset) {
                  // Backend restart / replay gap: reconcile the persisted topology and resume from
                  // the greeting tip (the server closes the stream after a reset greeting).
                  cursor.cursor = hello.lastSeq ?? 0;
                  cursor.cursorEpoch = hello.epoch ?? cursor.epoch;
                  resetTopologyEventSeq(activeSessionId);
                  void ensureSessionTopology(activeSessionId, { force: true, projectId });
                  reconnectImmediately = true;
                } else {
                  if (cursor.cursorEpoch === null) cursor.cursorEpoch = hello.epoch ?? cursor.epoch;
                  if (cursor.cursor === null && hello.lastSeq !== null) {
                    // Live-only first connect: start deduping at the tip so a reconnect resumes
                    // with `?since=<last_seq>` instead of replaying the whole event log.
                    cursor.cursor = hello.lastSeq;
                    cursor.cursorEpoch = hello.epoch ?? cursor.epoch;
                  }
                }
                return;
              }
              let effectiveSeq = seq;
              if (
                effectiveSeq === null &&
                isRecord(rawEvent) &&
                typeof rawEvent.seq === "number" &&
                Number.isFinite(rawEvent.seq)
              ) {
                effectiveSeq = Math.floor(rawEvent.seq);
              }
              if (effectiveSeq !== null) {
                const sameEpoch =
                  cursor.cursorEpoch === null || cursor.epoch === null || cursor.cursorEpoch === cursor.epoch;
                if (cursor.cursor !== null && effectiveSeq <= cursor.cursor && sameEpoch) return;
                cursor.cursor = effectiveSeq;
                cursor.cursorEpoch = cursor.epoch;
              }
              if (isRecord(rawEvent) && rawEvent.type === "topology") {
                applyTopologyEvent(activeSessionId, rawEvent);
              }
            },
            onError: () => {
              if (!cancelled) setConnected(false);
            },
          });
        } catch {
          // Stream failures are retried with backoff below.
        }
        if (cancelled || controller.signal.aborted) break;
        setConnected(false);
        if (reconnectImmediately) continue;
        attempt += 1;
        const delay = Math.min(TOPOLOGY_RECONNECT_BASE_MS * 2 ** Math.min(attempt - 1, 4), TOPOLOGY_RECONNECT_MAX_MS);
        await abortableDelay(delay, controller.signal);
      }
    };
    void run();
    return () => {
      cancelled = true;
      controller.abort();
    };
  }, [sessionId, live, providerCount, projectId]);

  const loading = snapshot.loading || (sessionId !== null && !snapshot.loaded && !snapshot.error);
  const connected =
    sessionId === null
      ? false
      : providerCount > 0
        ? snapshot.providerConnected
        : ownConnection.sessionId === sessionId
          ? ownConnection.connected
          : false;
  return {
    topology: sessionId ? snapshot.topology : null,
    loading,
    error: sessionId ? snapshot.error : null,
    connected,
    refresh,
  };
}

function nodeMatchesSearch(node: TopologyNode, query: string): boolean {
  const fields: Array<string | null | undefined> = [
    node.id,
    node.label,
    node.ip,
    node.hostname,
    node.domain,
    node.notes,
    ...node.tags,
  ];
  return fields.some((field) => typeof field === "string" && field.toLowerCase().includes(query));
}

const EDGE_KIND_PRIORITY: Record<TopologyEdgeKind, number> = {
  attack: 0,
  membership: 1,
  trust: 2,
  network: 3,
  other: 4,
};

const EDGE_STATUS_PRIORITY: Record<TopologyEdgeStatus, number> = {
  confirmed: 0,
  potential: 1,
  attempted: 2,
  failed: 3,
};

const MAX_CANVAS_EDGE_LABEL_CHARS = 18;

/** Lower is more representative: confirmed before tentative, attack before network/other. */
function edgeStylePriority(edge: TopologyEdge): number {
  return (EDGE_STATUS_PRIORITY[edge.status] ?? 9) * 10 + (EDGE_KIND_PRIORITY[edge.kind] ?? 9);
}

function compactEdgeLabel(label: string): string {
  const trimmed = label.trim().replace(/\s+/g, " ");
  if (!trimmed) return "";
  const chars = Array.from(trimmed);
  if (chars.length <= MAX_CANVAS_EDGE_LABEL_CHARS) return trimmed;
  return `${chars.slice(0, MAX_CANVAS_EDGE_LABEL_CHARS - 1).join("")}…`;
}

const FOCUSABLE_SELECTOR = [
  "a[href]",
  "button:not([disabled])",
  "textarea:not([disabled])",
  "input:not([disabled])",
  "select:not([disabled])",
  '[tabindex]:not([tabindex="-1"])',
].join(",");

function TopologyLegend({ className }: { className?: string }) {
  return (
    <div className={cn("flex flex-wrap items-center gap-x-2 gap-y-1 text-[10px] text-muted-foreground", className)}>
      {TOPOLOGY_EDGE_KINDS.map((kind) => {
        const meta = EDGE_KIND_META[kind] ?? EDGE_KIND_META.other;
        return (
          <span key={kind} className="inline-flex items-center gap-1" title={`${meta.label}关系边`}>
            <span
              className="inline-block w-4 border-t-2"
              style={{
                borderColor: meta.stroke,
                borderTopStyle: meta.dashed ? "dashed" : "solid",
              }}
              aria-hidden="true"
            />
            {meta.label}
          </span>
        );
      })}
      <span className="text-muted-foreground/80">
        {`实线=${EDGE_STATUS_META.confirmed.label} · 虚线=${EDGE_STATUS_META.potential.label}/${EDGE_STATUS_META.attempted.label}/${EDGE_STATUS_META.failed.label}`}
      </span>
    </div>
  );
}

function DetailField({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="grid grid-cols-[52px_1fr] gap-2">
      <dt className="text-muted-foreground">{label}</dt>
      <dd className="min-w-0 break-words text-foreground/90">{children}</dd>
    </div>
  );
}

function RelationRow({
  direction,
  edge,
  other,
  onSelect,
}: {
  direction: "out" | "in";
  edge: TopologyEdge;
  other: TopologyNode;
  onSelect: (nodeId: string) => void;
}) {
  const kindMeta = EDGE_KIND_META[edge.kind] ?? EDGE_KIND_META.other;
  const statusMeta = EDGE_STATUS_META[edge.status] ?? EDGE_STATUS_META.confirmed;
  return (
    <button
      type="button"
      data-testid="topology-relation"
      title={`${direction === "out" ? "出边" : "入边"} · ${kindMeta.label} · ${statusMeta.label}`}
      onClick={() => onSelect(other.id)}
      className="block w-full rounded-md border bg-muted/20 px-2 py-2 text-left transition-colors hover:bg-muted/50"
    >
      <div className="flex items-start gap-2">
        <span className="shrink-0 text-muted-foreground" aria-hidden="true">
          {direction === "out" ? "→" : "←"}
        </span>
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-1">
            <span className="truncate text-[11px] font-medium text-foreground">{other.label}</span>
            <span className="inline-flex items-center gap-1 rounded-full bg-muted px-2 py-0 text-[9px] text-muted-foreground">
              <span className="size-2 rounded-full" style={{ backgroundColor: kindMeta.stroke }} aria-hidden="true" />
              {kindMeta.label} · {statusMeta.label}
            </span>
          </div>
          {edge.label ? <div className="mt-1 break-words text-[10px] text-foreground/80">{edge.label}</div> : null}
          {edge.notes ? <div className="mt-1 break-words text-[10px] text-muted-foreground">{edge.notes}</div> : null}
        </div>
      </div>
    </button>
  );
}

function TopologyNodeDetail({
  node,
  topology,
  onClose,
  onSelect,
}: {
  node: TopologyNode;
  topology: SessionTopology;
  onClose: () => void;
  onSelect: (nodeId: string) => void;
}) {
  const meta = KIND_META[node.kind] ?? KIND_META.other;
  const Icon = meta.icon;
  const statusMeta = NODE_STATUS_META[node.status];
  const nodeById = React.useMemo(() => new Map(topology.nodes.map((entry) => [entry.id, entry])), [topology.nodes]);
  const outgoing = React.useMemo(
    () => topology.edges.filter((edge) => edge.from === node.id),
    [topology.edges, node.id],
  );
  const incoming = React.useMemo(() => topology.edges.filter((edge) => edge.to === node.id), [topology.edges, node.id]);
  const dialogRef = React.useRef<HTMLElement>(null);
  const closeButtonRef = React.useRef<HTMLButtonElement>(null);
  const onCloseRef = React.useRef(onClose);
  onCloseRef.current = onClose;

  // Modal-like focus management: focus the close button on open, keep Tab inside the dialog,
  // close on Escape and restore focus to the previously focused node/control on close.
  React.useEffect(() => {
    const previous = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    closeButtonRef.current?.focus({ preventScroll: true });
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        event.preventDefault();
        event.stopPropagation();
        onCloseRef.current();
        return;
      }
      if (event.key !== "Tab") return;
      const container = dialogRef.current;
      if (!container) return;
      const focusables = Array.from(container.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR)).filter(
        (entry) => entry.offsetParent !== null || entry === document.activeElement,
      );
      if (focusables.length === 0) {
        event.preventDefault();
        container.focus({ preventScroll: true });
        return;
      }
      const first = focusables[0];
      const last = focusables[focusables.length - 1];
      const active = document.activeElement;
      const inside = Boolean(active && container.contains(active));
      if (event.shiftKey) {
        if (!inside || active === first || active === container) {
          event.preventDefault();
          last?.focus();
        }
      } else if (!inside || active === last) {
        event.preventDefault();
        first?.focus();
      }
    };
    document.addEventListener("keydown", onKeyDown, true);
    return () => {
      document.removeEventListener("keydown", onKeyDown, true);
      if (previous && document.contains(previous)) previous.focus({ preventScroll: true });
    };
  }, []);

  return (
    <aside
      ref={dialogRef}
      data-testid="topology-node-detail"
      role="dialog"
      aria-modal="true"
      aria-label={`节点详情：${node.label}`}
      tabIndex={-1}
      className="absolute z-10 flex max-h-[48%] flex-col overflow-hidden rounded-xl border bg-background/95 shadow-lg backdrop-blur inset-x-2 top-auto bottom-2 @[640px]:inset-x-auto @[640px]:top-3 @[640px]:right-3 @[640px]:bottom-[140px] @[640px]:left-auto @[640px]:w-[320px] @[640px]:max-h-none @[640px]:max-w-[calc(100%-24px)]"
    >
      <div className="flex shrink-0 items-start gap-2 border-b px-3 py-3">
        <span className={cn("flex size-icon-lg shrink-0 items-center justify-center rounded-md border", meta.badge)}>
          <Icon className="size-icon" aria-hidden="true" />
        </span>
        <div className="min-w-0 flex-1">
          <div className="flex items-center gap-2">
            <h3 className="min-w-0 flex-1 truncate text-sm font-semibold" title={node.label}>
              {node.label}
            </h3>
            <span className={cn("shrink-0 rounded-full px-2 py-1 text-[10px] font-medium", statusMeta.badge)}>
              {statusMeta.label}
            </span>
          </div>
          <div className="mt-1 truncate font-mono text-[10px] text-muted-foreground" title={node.id}>
            {node.id}
          </div>
        </div>
        <Button
          ref={closeButtonRef}
          type="button"
          variant="ghost"
          size="icon-xs"
          data-testid="topology-node-detail-close"
          title="关闭节点详情"
          aria-label="关闭节点详情"
          onClick={onClose}
        >
          <X />
        </Button>
      </div>

      <div className="min-h-0 flex-1 space-y-3 overflow-y-auto px-3 py-3 text-[11px]">
        <dl className="space-y-2">
          <DetailField label="类型">
            <span
              className={cn(
                "inline-flex items-center gap-1 rounded-full border px-2 py-1 text-[10px] font-medium",
                meta.badge,
              )}
            >
              <Icon className="size-icon" aria-hidden="true" />
              {meta.label}
              <span className="font-mono text-[9px] opacity-70">{node.kind}</span>
            </span>
          </DetailField>
          <DetailField label="状态">
            <span
              className={cn(
                "inline-flex items-center gap-1 rounded-full px-2 py-1 text-[10px] font-medium",
                statusMeta.badge,
              )}
              title={node.status}
            >
              {statusMeta.label}
              <span className="font-mono text-[9px] opacity-70">{node.status}</span>
            </span>
          </DetailField>
          {node.ip ? <DetailField label="IP">{node.ip}</DetailField> : null}
          {node.hostname ? <DetailField label="主机名">{node.hostname}</DetailField> : null}
          {node.domain ? <DetailField label="域">{node.domain}</DetailField> : null}
          {node.os ? <DetailField label="OS">{node.os}</DetailField> : null}
          {node.services.length > 0 ? (
            <DetailField label="服务">
              <div className="flex flex-wrap gap-1">
                {node.services.map((service) => (
                  <span
                    key={service}
                    className="rounded-full bg-muted px-2 py-1 font-mono text-[10px] text-foreground/85"
                  >
                    {service}
                  </span>
                ))}
              </div>
            </DetailField>
          ) : null}
          {node.tags.length > 0 ? (
            <DetailField label="标签">
              <div className="flex flex-wrap gap-1">
                {node.tags.map((tag) => (
                  <span
                    key={tag}
                    className="rounded-full border border-border bg-muted/40 px-2 py-1 text-[10px] text-muted-foreground"
                  >
                    {tag}
                  </span>
                ))}
              </div>
            </DetailField>
          ) : null}
          {node.notes ? (
            <DetailField label="备注">
              <p className="whitespace-pre-wrap break-words">{node.notes}</p>
            </DetailField>
          ) : null}
        </dl>

        <div className="space-y-2 border-t pt-3">
          <div className="text-[10px] font-medium tracking-wide text-muted-foreground uppercase">关联关系</div>
          {outgoing.length === 0 && incoming.length === 0 ? (
            <p className="text-[11px] text-muted-foreground">暂无关联关系</p>
          ) : null}
          {outgoing.length > 0 ? (
            <div className="space-y-1">
              <div className="text-[10px] text-muted-foreground">出边（{outgoing.length}）</div>
              {outgoing.map((edge) => {
                const other = nodeById.get(edge.to);
                if (!other) return null;
                return (
                  <RelationRow
                    key={`out:${edge.to}:${edge.label.toLowerCase()}`}
                    direction="out"
                    edge={edge}
                    other={other}
                    onSelect={onSelect}
                  />
                );
              })}
            </div>
          ) : null}
          {incoming.length > 0 ? (
            <div className="space-y-1">
              <div className="text-[10px] text-muted-foreground">入边（{incoming.length}）</div>
              {incoming.map((edge) => {
                const other = nodeById.get(edge.from);
                if (!other) return null;
                return (
                  <RelationRow
                    key={`in:${edge.from}:${edge.label.toLowerCase()}`}
                    direction="in"
                    edge={edge}
                    other={other}
                    onSelect={onSelect}
                  />
                );
              })}
            </div>
          ) : null}
        </div>
      </div>
    </aside>
  );
}

type TopologyDirection = "LR" | "TB";
type ManualPositionsByDirection = Record<TopologyDirection, Record<string, { x: number; y: number }>>;

const EMPTY_MANUAL_POSITIONS: ManualPositionsByDirection = { LR: {}, TB: {} };

export function TopologyPanel({
  sessionId,
  state,
}: {
  sessionId: string | null;
  state: ReturnType<typeof useSessionTopology>;
}) {
  const topology = state.topology;
  const [searchInput, setSearchInput] = React.useState("");
  const [viewMode, setViewMode] = React.useState<TopologyViewMode>("flow");
  const [direction, setDirection] = React.useState<TopologyDirection>("LR");
  const [hiddenKinds, setHiddenKinds] = React.useState<TopologyNodeKind[]>([]);
  const [manualPositions, setManualPositions] = React.useState<ManualPositionsByDirection>(EMPTY_MANUAL_POSITIONS);
  const [selectedNodeId, setSelectedNodeId] = React.useState<string | null>(null);
  const [fitSignal, setFitSignal] = React.useState(1);
  const [flowFitSignal, setFlowFitSignal] = React.useState(0);
  const [flowResetSignal, setFlowResetSignal] = React.useState(0);
  const [legendOpen, setLegendOpen] = React.useState(false);
  const legendRegionRef = React.useRef<HTMLDivElement>(null);

  // Restore the persisted view mode after mount (SSR safe: the first render always uses `flow`).
  const viewModeHydratedRef = React.useRef(false);
  React.useEffect(() => {
    if (viewModeHydratedRef.current) return;
    viewModeHydratedRef.current = true;
    const stored = readStoredTopologyViewMode();
    if (stored === "flow") return;
    setViewMode(stored);
    setManualPositions(EMPTY_MANUAL_POSITIONS);
    setSelectedNodeId(null);
    setFitSignal((signal) => signal + 1);
    setFlowFitSignal((signal) => signal + 1);
    setFlowResetSignal((signal) => signal + 1);
  }, []);

  React.useEffect(() => {
    if (!legendOpen) return;
    const onPointerDown = (event: PointerEvent) => {
      if (event.target instanceof Node && legendRegionRef.current?.contains(event.target)) return;
      setLegendOpen(false);
    };
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") setLegendOpen(false);
    };
    document.addEventListener("pointerdown", onPointerDown);
    document.addEventListener("keydown", onKeyDown);
    return () => {
      document.removeEventListener("pointerdown", onPointerDown);
      document.removeEventListener("keydown", onKeyDown);
    };
  }, [legendOpen]);

  const prevSessionRef = React.useRef(sessionId);
  React.useEffect(() => {
    if (prevSessionRef.current === sessionId) return;
    prevSessionRef.current = sessionId;
    setSearchInput("");
    setDirection("LR");
    setHiddenKinds([]);
    setManualPositions(EMPTY_MANUAL_POSITIONS);
    setSelectedNodeId(null);
    setLegendOpen(false);
    setFitSignal((signal) => signal + 1);
    setFlowFitSignal((signal) => signal + 1);
    setFlowResetSignal((signal) => signal + 1);
  }, [sessionId]);

  // Prune manual positions and selection whenever the topology (or session) changes.
  React.useEffect(() => {
    if (!topology) {
      setManualPositions((prev) =>
        Object.keys(prev.LR).length === 0 && Object.keys(prev.TB).length === 0 ? prev : EMPTY_MANUAL_POSITIONS,
      );
      setSelectedNodeId((prev) => (prev === null ? prev : null));
      return;
    }
    const ids = new Set(topology.nodes.map((node) => node.id));
    setManualPositions((prev) => {
      const prune = (positions: Record<string, { x: number; y: number }>) => {
        let changed = false;
        const next: Record<string, { x: number; y: number }> = {};
        for (const [id, position] of Object.entries(positions)) {
          if (ids.has(id)) next[id] = position;
          else changed = true;
        }
        return changed ? next : positions;
      };
      const lr = prune(prev.LR);
      const tb = prune(prev.TB);
      if (lr === prev.LR && tb === prev.TB) return prev;
      return { LR: lr, TB: tb };
    });
    setSelectedNodeId((prev) => (prev && !ids.has(prev) ? null : prev));
  }, [topology]);

  // Auto-fit when the topology first appears or the node/edge counts change, including on
  // session switch (the key includes the session id).
  const prevFitKeyRef = React.useRef("");
  React.useEffect(() => {
    const nodeCount = topology?.nodes.length ?? 0;
    const edgeCount = topology?.edges.length ?? 0;
    const key = `${sessionId ?? ""}|${nodeCount}|${edgeCount}`;
    if (prevFitKeyRef.current === key) return;
    prevFitKeyRef.current = key;
    if (!topology || nodeCount === 0) return;
    setFitSignal((signal) => signal + 1);
    setFlowFitSignal((signal) => signal + 1);
    setFlowResetSignal((signal) => signal + 1);
  }, [sessionId, topology]);

  const query = searchInput.trim().toLowerCase();
  const hiddenKindSet = React.useMemo(() => new Set(hiddenKinds), [hiddenKinds]);
  const stats = React.useMemo(() => topologyStats(topology), [topology]);

  // View base: the default flow view keeps only attack-flow participants/relations; the all view
  // keeps the complete topology. hiddenKinds/search only filter rendering, never the layout base.
  const viewSubset = React.useMemo(() => {
    if (!topology) return { nodes: [] as TopologyNode[], edges: [] as TopologyEdge[] };
    if (viewMode === "flow") return filterFlowTopology(topology);
    return { nodes: topology.nodes, edges: topology.edges };
  }, [topology, viewMode]);
  const baseNodes = viewSubset.nodes;
  const baseEdges = viewSubset.edges;
  const flowDiagram = React.useMemo(
    () => (viewMode === "flow" ? buildTopologyFlowDiagram({ nodes: baseNodes, edges: baseEdges }) : null),
    [viewMode, baseNodes, baseEdges],
  );

  const presentKinds = React.useMemo(() => {
    const counts = new Map<TopologyNodeKind, number>();
    for (const node of baseNodes) {
      counts.set(node.kind, (counts.get(node.kind) ?? 0) + 1);
    }
    return TOPOLOGY_NODE_KINDS.filter((kind) => counts.has(kind)).map((kind) => ({
      kind,
      count: counts.get(kind) ?? 0,
    }));
  }, [baseNodes]);

  const visibleNodes = React.useMemo(
    () => baseNodes.filter((node) => !hiddenKindSet.has(node.kind)),
    [baseNodes, hiddenKindSet],
  );
  const visibleNodeIds = React.useMemo(() => new Set(visibleNodes.map((node) => node.id)), [visibleNodes]);
  // The fishbone flow view hides a station's whole column (station + bones) when its station kind
  // is filtered out, so compute the actually rendered node set from the extracted diagram.
  const flowShownNodeIds = React.useMemo(() => {
    if (!flowDiagram) return null;
    const shown = new Set<string>();
    for (const chain of flowDiagram.chains) {
      for (const station of chain.stations) {
        if (hiddenKindSet.has(station.node.kind)) continue;
        shown.add(station.node.id);
        for (const bone of [...station.incoming, ...station.outgoing]) {
          if (!hiddenKindSet.has(bone.node.kind)) shown.add(bone.node.id);
        }
      }
    }
    return shown;
  }, [flowDiagram, hiddenKindSet]);
  const effectiveVisibleNodeIds = flowShownNodeIds ?? visibleNodeIds;
  const searchableNodes = React.useMemo(
    () => (flowShownNodeIds ? baseNodes.filter((node) => flowShownNodeIds.has(node.id)) : visibleNodes),
    [flowShownNodeIds, baseNodes, visibleNodes],
  );
  const visibleEdges = React.useMemo(
    () => baseEdges.filter((edge) => visibleNodeIds.has(edge.from) && visibleNodeIds.has(edge.to)),
    [baseEdges, visibleNodeIds],
  );
  // Clear the selection when the selected node leaves the visible node set (view switch, kind
  // filter or a live topology update removing it from the current view).
  React.useEffect(() => {
    setSelectedNodeId((prev) => (prev !== null && !effectiveVisibleNodeIds.has(prev) ? null : prev));
  }, [effectiveVisibleNodeIds]);
  const matchedIds = React.useMemo(() => {
    const out = new Set<string>();
    if (!query) {
      for (const node of searchableNodes) out.add(node.id);
      return out;
    }
    for (const node of searchableNodes) {
      if (nodeMatchesSearch(node, query)) out.add(node.id);
    }
    return out;
  }, [searchableNodes, query]);
  const matchedCount = matchedIds.size;
  const displayedNodeCount = searchableNodes.length;

  const autoPositions = React.useMemo(
    () => layoutTopology(baseNodes, baseEdges, direction),
    [baseNodes, baseEdges, direction],
  );

  const nodeDataCacheRef = React.useRef(new Map<string, TopologyFlowNodeData>());

  const canvasNodes = React.useMemo<TopologyFlowNode[]>(() => {
    const cache = nodeDataCacheRef.current;
    const nextCache = new Map<string, TopologyFlowNodeData>();
    const directionPositions = manualPositions[direction] ?? {};
    const nodes = visibleNodes.map((node): TopologyFlowNode => {
      const auto = autoPositions[node.id] ?? { x: 0, y: 0 };
      const position = directionPositions[node.id] ?? auto;
      const dimmed = query.length > 0 && !matchedIds.has(node.id);
      const dataKey = [
        node.id,
        node.kind,
        node.status,
        node.label,
        direction,
        node.ip ?? "",
        node.hostname ?? "",
        node.domain ?? "",
      ].join("\u0000");
      let data = cache.get(dataKey);
      if (!data) data = { node, direction };
      nextCache.set(dataKey, data);
      return {
        id: node.id,
        type: "topology",
        position: { x: position.x, y: position.y },
        selected: selectedNodeId === node.id,
        draggable: true,
        selectable: true,
        className: dimmed ? "opacity-25 saturate-50" : undefined,
        data,
      };
    });
    nodeDataCacheRef.current = nextCache;
    return nodes;
  }, [visibleNodes, autoPositions, manualPositions, direction, query, matchedIds, selectedNodeId]);

  const canvasEdges = React.useMemo<TopologyFlowEdge[]>(() => {
    // Merge parallel edges sharing the same directed (from, to) pair into one visual edge.
    const groups = new Map<string, TopologyEdge[]>();
    for (const edge of visibleEdges) {
      const key = `${edge.from}\u0000${edge.to}`;
      const group = groups.get(key);
      if (group) group.push(edge);
      else groups.set(key, [edge]);
    }
    const labelById = new Map(visibleNodes.map((node) => [node.id, node.label]));
    const selectionActive = selectedNodeId !== null && visibleNodeIds.has(selectedNodeId);
    const out: TopologyFlowEdge[] = [];
    for (const group of groups.values()) {
      // Primary edge drives the visual style; Array.prototype.sort is stable so ties keep original order.
      const merged = [...group].sort((a, b) => edgeStylePriority(a) - edgeStylePriority(b));
      const primary = merged[0];
      if (!primary) continue;
      const { from, to } = primary;
      const kindMeta = EDGE_KIND_META[primary.kind] ?? EDGE_KIND_META.other;
      const label =
        merged.length > 1 ? `${kindMeta.label} ×${merged.length}` : compactEdgeLabel(primary.label) || kindMeta.label;
      const detailLines = merged.map((edge) => {
        const statusMeta = EDGE_STATUS_META[edge.status] ?? EDGE_STATUS_META.confirmed;
        const edgeKindMeta = EDGE_KIND_META[edge.kind] ?? EDGE_KIND_META.other;
        const text = edge.label.trim();
        const head = `${edgeKindMeta.label} · ${statusMeta.label}${text ? ` · ${text}` : ""}`;
        const notes = edge.notes?.trim();
        return notes ? `• ${head}\n  ${notes}` : `• ${head}`;
      });
      const tooltip = `${labelById.get(from) ?? from} → ${labelById.get(to) ?? to}\n${detailLines.join("\n")}`;
      const searchDimmed = query.length > 0 && (!matchedIds.has(from) || !matchedIds.has(to));
      const highlighted = selectionActive && (from === selectedNodeId || to === selectedNodeId);
      const dimmed = searchDimmed || (selectionActive && !highlighted);
      const data: TopologyFlowEdgeData = {
        edge: primary,
        edges: merged,
        label,
        tooltip,
        dimmed,
        highlighted,
      };
      out.push({
        id: `e:${from}->${to}`,
        source: from,
        target: to,
        type: "topology",
        data,
      });
    }
    return out;
  }, [visibleEdges, visibleNodes, query, matchedIds, selectedNodeId, visibleNodeIds]);

  const selectedNode = React.useMemo(() => {
    if (!selectedNodeId || !effectiveVisibleNodeIds.has(selectedNodeId)) return null;
    return baseNodes.find((node) => node.id === selectedNodeId) ?? null;
  }, [selectedNodeId, effectiveVisibleNodeIds, baseNodes]);

  const handleNodeClick = React.useCallback(
    (nodeId: string) => {
      if (!effectiveVisibleNodeIds.has(nodeId)) return;
      setSelectedNodeId(nodeId);
    },
    [effectiveVisibleNodeIds],
  );
  const handlePaneClick = React.useCallback(() => {
    setSelectedNodeId(null);
  }, []);
  const handleNodeDragStop = React.useCallback(
    (positions: Array<{ id: string; position: { x: number; y: number } }>) => {
      if (positions.length === 0) return;
      setManualPositions((prev) => {
        const current = prev[direction] ?? {};
        const nextCurrent = { ...current };
        for (const entry of positions) {
          nextCurrent[entry.id] = {
            x: Math.round(entry.position.x),
            y: Math.round(entry.position.y),
          };
        }
        return { ...prev, [direction]: nextCurrent };
      });
    },
    [direction],
  );
  const handleToggleKind = React.useCallback((kind: TopologyNodeKind) => {
    setHiddenKinds((prev) => (prev.includes(kind) ? prev.filter((entry) => entry !== kind) : [...prev, kind]));
  }, []);
  const handleViewModeChange = React.useCallback(
    (next: TopologyViewMode) => {
      if (next === viewMode) return;
      writeStoredTopologyViewMode(next);
      setViewMode(next);
      // Old coordinates belong to the previous view's node set: clear them and refit the new layout.
      setManualPositions(EMPTY_MANUAL_POSITIONS);
      setFitSignal((signal) => signal + 1);
      if (next === "flow") setFlowFitSignal((signal) => signal + 1);
      setFlowResetSignal((signal) => signal + 1);
    },
    [viewMode],
  );
  const handleDirectionToggle = React.useCallback(() => {
    setDirection((current) => (current === "LR" ? "TB" : "LR"));
    // Manual positions are stored per direction: toggling re-lays out only nodes the user has not
    // manually positioned in the target direction.
    setFitSignal((signal) => signal + 1);
    setFlowFitSignal((signal) => signal + 1);
    setFlowResetSignal((signal) => signal + 1);
  }, []);
  const handleFitView = React.useCallback(() => {
    setFitSignal((signal) => signal + 1);
    setFlowFitSignal((signal) => signal + 1);
  }, []);
  const handleResetLayout = React.useCallback(() => {
    setManualPositions(EMPTY_MANUAL_POSITIONS);
    setFitSignal((signal) => signal + 1);
    setFlowFitSignal((signal) => signal + 1);
    setFlowResetSignal((signal) => signal + 1);
  }, []);

  let body: React.ReactNode;
  if (!sessionId) {
    body = (
      <div data-testid="topology-no-session" className="flex h-full w-full items-center justify-center p-4">
        <div className="flex max-w-sm flex-col items-center gap-2 rounded-lg border bg-background/85 p-5 text-center shadow-sm">
          <GripVertical className="size-icon-md shrink-0 text-muted-foreground/60" aria-hidden="true" />
          <p className="text-sm font-medium">请先打开一个会话</p>
          <p className="text-xs leading-relaxed text-muted-foreground">
            网络拓扑按会话保存，打开一个会话后即可查看它的域名、主机与攻击路径。
          </p>
        </div>
      </div>
    );
  } else if (state.loading && !topology) {
    body = (
      <div className="flex h-full w-full items-center justify-center p-4">
        <div className="inline-flex items-center gap-2 rounded-full border bg-background/90 px-4 py-2 text-xs text-muted-foreground shadow-sm">
          <Loader2 className="size-icon shrink-0 animate-spin" />
          正在加载网络拓扑…
        </div>
      </div>
    );
  } else if (state.error && !topology) {
    body = (
      <div className="flex h-full w-full items-center justify-center p-4">
        <div
          data-testid="topology-error"
          className="w-72 space-y-2 rounded-xl border bg-background/95 p-4 text-center shadow-lg"
        >
          <p className="text-xs font-medium text-destructive">网络拓扑加载失败</p>
          <p className="text-[11px] break-all text-muted-foreground">{state.error}</p>
          <Button
            type="button"
            size="sm"
            variant="outline"
            data-testid="topology-retry-btn"
            onClick={() => state.refresh()}
          >
            <RefreshCw />
            重试
          </Button>
        </div>
      </div>
    );
  } else if (!topology) {
    body = (
      <div className="flex h-full w-full items-center justify-center p-4">
        <div
          data-testid="topology-empty"
          className="flex max-w-md flex-col items-center gap-2 rounded-lg border bg-background/85 p-5 text-center shadow-sm"
        >
          <Network className="size-icon-lg shrink-0 text-sky-500" aria-hidden="true" />
          <p className="text-sm font-medium">暂无网络拓扑</p>
          <p className="text-xs leading-relaxed text-muted-foreground">
            让 AI 在渗透过程中调用 update_topology 记录域名/域控/主机/账号/凭据与攻击路径（例如
            WriteOwner、AS-REP、RBCD、S4U2Proxy），拓扑会实时显示在这里。
          </p>
        </div>
      </div>
    );
  } else {
    body = (
      <>
        {viewMode === "flow" ? (
          <TopologyFlowDiagram
            nodes={baseNodes}
            edges={baseEdges}
            direction={direction}
            hiddenKinds={hiddenKinds}
            query={query}
            matchedIds={matchedIds}
            selectedNodeId={selectedNodeId}
            fitSignal={flowFitSignal}
            resetSignal={flowResetSignal}
            onNodeClick={handleNodeClick}
            onPaneClick={handlePaneClick}
          />
        ) : (
          <TopologyCanvas
            nodes={canvasNodes}
            edges={canvasEdges}
            direction={direction}
            fitSignal={fitSignal}
            onNodeClick={handleNodeClick}
            onPaneClick={handlePaneClick}
            onNodeDragStop={handleNodeDragStop}
          />
        )}
        {viewMode === "flow" && baseNodes.length === 0 ? (
          <div
            data-testid="topology-flow-empty"
            className="pointer-events-none absolute inset-0 z-10 flex items-center justify-center p-4"
          >
            <div className="pointer-events-auto flex max-w-sm flex-col items-center gap-2 rounded-lg border bg-background/95 p-5 text-center shadow-sm">
              <Network className="size-icon-md shrink-0 text-sky-500" aria-hidden="true" />
              <p className="text-sm font-medium">当前流程视图没有可展示的关系</p>
              <p className="text-xs leading-relaxed text-muted-foreground">
                网段、域与孤立节点已在流程视图中隐藏；切换到「全部」查看全部节点与关系。
              </p>
              <Button
                type="button"
                size="sm"
                variant="outline"
                data-testid="topology-flow-empty-switch-all"
                onClick={() => handleViewModeChange("all")}
              >
                查看全部
              </Button>
            </div>
          </div>
        ) : null}
        {baseNodes.length > 0 && visibleNodes.length === 0 ? (
          <div
            data-testid="topology-filter-empty"
            className="pointer-events-none absolute top-1/2 left-1/2 z-10 -translate-x-1/2 -translate-y-1/2 rounded-xl border bg-background/90 px-4 py-3 text-center text-xs text-muted-foreground shadow-sm"
          >
            当前类型筛选已隐藏全部节点
          </div>
        ) : null}
        {state.error ? (
          <div
            data-testid="topology-refresh-error"
            role="status"
            className="pointer-events-none absolute top-3 left-1/2 z-10 w-[min(90%,28rem)] -translate-x-1/2 rounded-lg border border-destructive/30 bg-background/95 px-3 py-2 text-center text-[11px] break-all text-destructive shadow-sm"
          >
            拓扑刷新失败：{state.error}
          </div>
        ) : null}
      </>
    );
  }

  return (
    <div className="flex min-h-0 flex-1 flex-col text-foreground" data-testid="topology-panel">
      {/* Toolbar */}
      <div className="relative shrink-0 space-y-2 border-b px-3 py-2" data-testid="topology-toolbar">
        <div className="flex flex-wrap items-center gap-2">
          <div className="relative min-w-[140px] flex-1 @[560px]:w-52 @[560px]:flex-none">
            <Search className="pointer-events-none absolute top-1/2 left-2 size-icon -translate-y-1/2 text-muted-foreground" />
            <Input
              value={searchInput}
              onChange={(event) => setSearchInput(event.target.value)}
              placeholder="搜索节点 / IP / 账号…"
              data-testid="topology-search-input"
              aria-label="搜索网络拓扑节点"
              disabled={!topology}
              className="h-control-sm rounded-sm pr-8 pl-6 text-[11px]"
            />
            {searchInput ? (
              <button
                type="button"
                aria-label="清空搜索"
                data-testid="topology-search-clear"
                className="absolute top-1/2 right-2 flex size-control-xs -translate-y-1/2 items-center justify-center rounded-sm text-muted-foreground hover:text-foreground"
                onClick={() => setSearchInput("")}
              >
                <X className="size-icon" />
              </button>
            ) : null}
          </div>

          <fieldset
            aria-label="拓扑视图模式"
            data-testid="topology-view-mode"
            className="m-0 inline-flex h-control-sm min-w-0 shrink-0 items-center rounded-sm border bg-muted/30 p-0.5"
          >
            {TOPOLOGY_VIEW_MODES.map((mode) => {
              const active = viewMode === mode;
              const label = mode === "flow" ? "流程" : "全部";
              const title =
                mode === "flow"
                  ? "流程视图：以鱼骨流程树展示「打进哪台机器 → 干了什么 → 得到什么」；隐藏网段/域/孤立节点及非主机间网络边，保留主机↔主机网络边；可切到「全部」查看完整拓扑"
                  : "全部视图：显示全部节点与关系（含网段、域、孤立节点与网络关系）";
              return (
                <button
                  key={mode}
                  type="button"
                  aria-pressed={active}
                  aria-label={title}
                  data-testid={`topology-view-mode-${mode}`}
                  title={title}
                  disabled={!topology}
                  onClick={() => handleViewModeChange(mode)}
                  className={cn(
                    "inline-flex h-full items-center rounded-sm px-2 text-[11px] font-medium transition-colors disabled:pointer-events-none disabled:opacity-50",
                    active ? "bg-background text-foreground shadow-xs" : "text-muted-foreground hover:text-foreground",
                  )}
                >
                  {label}
                </button>
              );
            })}
          </fieldset>

          <Button
            type="button"
            variant="outline"
            size="xs"
            className="h-control-sm shrink-0 gap-1 px-2 text-[11px] font-normal"
            data-testid="topology-direction-btn"
            title={`切换自动布局方向（当前：${direction === "LR" ? "左→右" : "上→下"}）`}
            aria-label={`切换自动布局方向（当前：${direction === "LR" ? "左→右" : "上→下"}）`}
            disabled={!topology}
            onClick={handleDirectionToggle}
          >
            <span className="hidden @[560px]:inline">{direction === "LR" ? "左→右" : "上→下"}</span>
            <ArrowLeftRight className="size-icon" />
          </Button>

          <Button
            type="button"
            variant="ghost"
            size="xs"
            className="h-control-sm shrink-0 px-2 text-muted-foreground"
            data-testid="topology-fit-view"
            title="适配视图"
            aria-label="适配视图"
            disabled={!topology}
            onClick={handleFitView}
          >
            <Maximize2 className="size-icon" />
          </Button>

          <Button
            type="button"
            variant="outline"
            size="xs"
            className="h-control-sm shrink-0 gap-1 px-2 text-[11px] font-normal"
            data-testid="topology-reset-layout"
            title={viewMode === "flow" ? "重置流程视图缩放与滚动位置" : "清空手动摆放位置并重新自动布局"}
            aria-label="重置布局"
            disabled={!topology}
            onClick={handleResetLayout}
          >
            <RotateCcw className="size-icon" />
            <span className="hidden @[560px]:inline">重置布局</span>
          </Button>

          <Button
            type="button"
            variant="ghost"
            size="xs"
            className="h-control-sm shrink-0 px-2 text-muted-foreground"
            data-testid="topology-refresh-btn"
            title="刷新网络拓扑"
            aria-label="刷新网络拓扑"
            disabled={!sessionId}
            onClick={() => state.refresh()}
          >
            <RefreshCw className={cn("size-icon", state.loading && "animate-spin")} />
          </Button>

          {topology?.title ? (
            <span
              className="ml-auto hidden max-w-[220px] truncate text-[11px] font-medium text-muted-foreground @[680px]:inline-block"
              title={topology.title}
            >
              {topology.title}
            </span>
          ) : null}
        </div>

        {topology ? (
          <div className="flex items-center gap-2">
            <div className="flex min-w-0 flex-1 flex-wrap items-center gap-1">
              {presentKinds.map(({ kind, count }) => {
                const meta = KIND_META[kind] ?? KIND_META.other;
                const Icon = meta.icon;
                const hidden = hiddenKindSet.has(kind);
                return (
                  <button
                    key={kind}
                    type="button"
                    aria-pressed={!hidden}
                    data-testid={`topology-kind-filter-${kind}`}
                    title={`${meta.label} ${hidden ? "已隐藏（点击显示）" : "显示中（点击隐藏）"}`}
                    onClick={() => handleToggleKind(kind)}
                    className={cn(
                      "inline-flex h-control-xs shrink-0 items-center gap-1 rounded-sm border px-2 text-[10px] font-medium transition-colors",
                      hidden ? "border-border bg-muted/30 text-muted-foreground line-through opacity-60" : meta.badge,
                    )}
                  >
                    <Icon className="size-icon" aria-hidden="true" />
                    {meta.label}
                    <span className="tabular-nums opacity-70">{count}</span>
                  </button>
                );
              })}
            </div>

            <div ref={legendRegionRef} className="relative shrink-0 @[640px]:hidden">
              <button
                type="button"
                aria-expanded={legendOpen}
                aria-label="显示边图例"
                data-testid="topology-legend-toggle"
                onClick={() => setLegendOpen((open) => !open)}
                className={cn(
                  "inline-flex h-control-xs items-center rounded-sm border px-2 text-[10px] font-medium transition-colors",
                  legendOpen
                    ? "bg-background text-foreground shadow-xs"
                    : "text-muted-foreground hover:text-foreground",
                )}
              >
                图例
              </button>
              {legendOpen ? (
                <div className="absolute top-full right-0 z-20 mt-1 w-max max-w-[min(320px,calc(100cqw_-_24px))] rounded-xl border bg-background/95 p-2 shadow-lg backdrop-blur">
                  <TopologyLegend />
                </div>
              ) : null}
            </div>

            <TopologyLegend className="ml-auto hidden @[640px]:flex" />
          </div>
        ) : null}
      </div>

      {/* Canvas + state cards + node detail */}
      <div className="relative min-h-0 flex-1 overflow-hidden">
        {body}
        {selectedNode && topology ? (
          <TopologyNodeDetail
            node={selectedNode}
            topology={topology}
            onClose={() => setSelectedNodeId(null)}
            onSelect={handleNodeClick}
          />
        ) : null}
      </div>

      {/* Footer */}
      {topology ? (
        <div
          className="flex shrink-0 flex-wrap items-center justify-between gap-2 border-t bg-muted/20 px-3 py-1 text-[10px] text-muted-foreground"
          data-testid="topology-footer"
        >
          <div className="flex flex-wrap items-center gap-2 font-mono">
            <span>
              {stats.totalNodes} 个节点 · {stats.totalEdges} 条关系
            </span>
            {viewMode === "flow" ? (
              <span>
                · 流程视图 {baseNodes.length} 节点 / {baseEdges.length} 关系
              </span>
            ) : null}
            {displayedNodeCount !== baseNodes.length ? <span>· 显示 {displayedNodeCount}</span> : null}
            {query ? <span>· 匹配 {matchedCount}</span> : null}
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <span className="inline-flex items-center gap-1" title="拓扑事件流监听状态">
              <span
                className={cn("size-2 rounded-full", state.connected ? "bg-emerald-500" : "bg-muted-foreground/40")}
              />
              {state.connected ? "实时已连接" : "连接中…"}
            </span>
            {viewMode === "flow" ? (
              <span className="hidden items-center gap-1 @[560px]:inline-flex">
                <GripVertical className="size-icon" />
                鱼骨流程树 · 点击站点/骨刺看详情 · 可滚动查看
              </span>
            ) : (
              <span className="hidden items-center gap-1 @[560px]:inline-flex">
                <GripVertical className="size-icon" />
                拖动节点调整布局 · 点击节点看详情
              </span>
            )}
          </div>
        </div>
      ) : null}
    </div>
  );
}

export default TopologyPanel;
