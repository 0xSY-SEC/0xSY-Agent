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
  EDGE_KIND_META,
  EDGE_STATUS_META,
  fetchSessionTopology,
  KIND_META,
  layoutTopology,
  NODE_STATUS_META,
  normalizeTopologyEvent,
  type SessionTopology,
  TOPOLOGY_EDGE_KINDS,
  TOPOLOGY_NODE_KINDS,
  type TopologyEdge,
  type TopologyEdgeKind,
  type TopologyEdgeStatus,
  type TopologyNode,
  type TopologyNodeKind,
  topologyStats,
} from "@/lib/topology";
import { cn, errorMessage, isAbortError, isRecord } from "@/lib/utils";
import type { TopologyFlowEdge, TopologyFlowEdgeData, TopologyFlowNode, TopologyFlowNodeData } from "./topology-canvas";

const TopologyCanvas = dynamic(() => import("./topology-canvas"), {
  ssr: false,
  loading: () => (
    <div className="flex h-full w-full items-center justify-center gap-2 text-xs text-muted-foreground">
      <Loader2 className="size-4 animate-spin" />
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

interface TopologyHookState {
  sessionId: string | null;
  topology: SessionTopology | null;
  loading: boolean;
  error: string | null;
  connected: boolean;
}

const EMPTY_HOOK_STATE: TopologyHookState = {
  sessionId: null,
  topology: null,
  loading: false,
  error: null,
  connected: false,
};

/**
 * Load the session's persisted topology and keep it live via the session SSE stream
 * (`topology` events). The stream always runs for a non-null `sessionId` and reconnects
 * with a 3s backoff; each (re)connect performs a silent GET resync to catch missed events.
 */
export function useSessionTopology(sessionId: string | null, live = true): UseSessionTopologyResult {
  const [refreshNonce, setRefreshNonce] = React.useState(0);
  const [stored, setStored] = React.useState<TopologyHookState>(EMPTY_HOOK_STATE);
  const refresh = React.useCallback(() => setRefreshNonce((nonce) => nonce + 1), []);

  // biome-ignore lint/correctness/useExhaustiveDependencies: refreshNonce intentionally retriggers the fetch + SSE reconnect
  React.useEffect(() => {
    if (!sessionId) {
      setStored(EMPTY_HOOK_STATE);
      return;
    }
    const activeSessionId = sessionId;
    const controller = new AbortController();
    const { signal } = controller;
    let sseTopologyEvents = 0;

    setStored((prev) =>
      prev.sessionId === activeSessionId
        ? { ...prev, loading: true, error: null, connected: false }
        : {
            sessionId: activeSessionId,
            topology: null,
            loading: true,
            error: null,
            connected: false,
          },
    );

    const patch = (update: Partial<Omit<TopologyHookState, "sessionId">>) => {
      setStored((prev) => {
        if (prev.sessionId !== activeSessionId) return prev;
        return { ...prev, ...update };
      });
    };

    const applyFetched = async (silent: boolean) => {
      const eventsAtStart = sseTopologyEvents;
      try {
        const fetched = await fetchSessionTopology(activeSessionId, signal);
        if (signal.aborted) return;
        setStored((prev) => {
          if (prev.sessionId !== activeSessionId) return prev;
          let nextTopology: SessionTopology | null;
          if (eventsAtStart !== sseTopologyEvents) {
            // A live topology event arrived while this GET was in flight; it is newer than the
            // fetched snapshot (which may even predate a clear), so trust the event stream.
            nextTopology = prev.topology;
          } else if (!fetched) {
            nextTopology = null;
          } else if (prev.topology && prev.topology.updated_at_ms > fetched.updated_at_ms) {
            nextTopology = prev.topology;
          } else {
            nextTopology = fetched;
          }
          return { ...prev, topology: nextTopology, error: null, loading: false };
        });
      } catch (err) {
        if (signal.aborted || isAbortError(err)) return;
        if (!silent) {
          patch({ error: errorMessage(err), loading: false });
        }
      }
    };

    const runStream = async () => {
      while (!signal.aborted) {
        try {
          await openSessionEvents(activeSessionId, {
            signal,
            onOpen: () => {
              if (signal.aborted) return;
              patch({ connected: true });
              // Catch anything published between the initial GET and the stream opening.
              void applyFetched(true);
            },
            onEvent: (event) => {
              if (signal.aborted) return;
              const rawEvent: unknown = event;
              if (!isRecord(rawEvent) || rawEvent.type !== "topology") return;
              sseTopologyEvents += 1;
              const next = normalizeTopologyEvent(rawEvent);
              patch({ topology: next, error: null, loading: false });
            },
            onError: (err) => {
              if (signal.aborted) return;
              patch({ connected: false });
              setStored((prev) => {
                if (prev.sessionId !== activeSessionId || prev.topology) return prev;
                return { ...prev, error: errorMessage(err) };
              });
            },
          });
        } catch {
          // Stream failures are retried after a short pause below.
        }
        if (signal.aborted) break;
        patch({ connected: false });
        await abortableDelay(3000, signal);
      }
    };

    void applyFetched(false);
    // Only hold the session SSE stream open while the topology view is visible; otherwise a
    // lightweight GET still keeps the node count fresh for auto-selection.
    if (live) void runStream();
    return () => controller.abort();
  }, [sessionId, refreshNonce, live]);

  const current: TopologyHookState =
    stored.sessionId === sessionId
      ? stored
      : {
          sessionId,
          topology: null,
          loading: Boolean(sessionId),
          error: null,
          connected: false,
        };
  return {
    topology: current.topology,
    loading: current.loading,
    error: current.error,
    connected: current.connected,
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
      title={`${direction === "out" ? "出边" : "入边"} · ${edge.kind} / ${edge.status}`}
      onClick={() => onSelect(other.id)}
      className="block w-full rounded-lg border bg-muted/20 px-2 py-1.5 text-left transition-colors hover:bg-muted/50"
    >
      <div className="flex items-start gap-1.5">
        <span className="mt-0.5 shrink-0 text-muted-foreground" aria-hidden="true">
          {direction === "out" ? "→" : "←"}
        </span>
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-1">
            <span className="truncate text-[11px] font-medium text-foreground">{other.label}</span>
            <span className="inline-flex items-center gap-1 rounded bg-muted px-1 py-0 text-[9px] text-muted-foreground">
              <span className="size-1.5 rounded-full" style={{ backgroundColor: kindMeta.stroke }} aria-hidden="true" />
              {kindMeta.label} · {statusMeta.label}
            </span>
          </div>
          {edge.label ? <div className="mt-0.5 break-words text-[10px] text-foreground/80">{edge.label}</div> : null}
          {edge.notes ? <div className="mt-0.5 break-words text-[10px] text-muted-foreground">{edge.notes}</div> : null}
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

  return (
    <aside
      data-testid="topology-node-detail"
      className="absolute top-3 right-3 bottom-3 z-10 flex w-[320px] max-w-[calc(100%-1.5rem)] flex-col overflow-hidden rounded-xl border bg-background/95 shadow-lg backdrop-blur"
    >
      <div className="flex shrink-0 items-start gap-2 border-b px-3 py-2.5">
        <span className={cn("flex size-8 shrink-0 items-center justify-center rounded-md border", meta.badge)}>
          <Icon className="size-4" aria-hidden="true" />
        </span>
        <div className="min-w-0 flex-1">
          <div className="flex items-center gap-1.5">
            <h3 className="min-w-0 flex-1 truncate text-sm font-semibold" title={node.label}>
              {node.label}
            </h3>
            <span className={cn("shrink-0 rounded px-1.5 py-0.5 text-[10px] font-medium", statusMeta.badge)}>
              {statusMeta.label}
            </span>
          </div>
          <div className="mt-0.5 truncate font-mono text-[10px] text-muted-foreground" title={node.id}>
            {node.id}
          </div>
        </div>
        <Button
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

      <div className="min-h-0 flex-1 space-y-3 overflow-y-auto px-3 py-2.5 text-[11px]">
        <dl className="space-y-1.5">
          <DetailField label="类型">
            <span
              className={cn(
                "inline-flex items-center gap-1 rounded border px-1.5 py-0.5 text-[10px] font-medium",
                meta.badge,
              )}
            >
              <Icon className="size-3" aria-hidden="true" />
              {meta.label}
              <span className="font-mono text-[9px] opacity-70">{node.kind}</span>
            </span>
          </DetailField>
          <DetailField label="状态">
            <span
              className={cn("inline-flex rounded px-1.5 py-0.5 text-[10px] font-medium", statusMeta.badge)}
              title={node.status}
            >
              {statusMeta.label}
              <span className="ml-1 font-mono text-[9px] opacity-70">{node.status}</span>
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
                    className="rounded bg-muted px-1.5 py-0.5 font-mono text-[10px] text-foreground/85"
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
                    className="rounded border border-border bg-muted/40 px-1.5 py-0.5 text-[10px] text-muted-foreground"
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

        <div className="space-y-2 border-t pt-2.5">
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

export function TopologyPanel({
  sessionId,
  state,
}: {
  sessionId: string | null;
  state: ReturnType<typeof useSessionTopology>;
}) {
  const topology = state.topology;
  const [searchInput, setSearchInput] = React.useState("");
  const [direction, setDirection] = React.useState<"LR" | "TB">("LR");
  const [hiddenKinds, setHiddenKinds] = React.useState<TopologyNodeKind[]>([]);
  const [manualPositions, setManualPositions] = React.useState<Record<string, { x: number; y: number }>>({});
  const [selectedNodeId, setSelectedNodeId] = React.useState<string | null>(null);
  const [fitSignal, setFitSignal] = React.useState(1);

  const prevSessionRef = React.useRef(sessionId);
  React.useEffect(() => {
    if (prevSessionRef.current === sessionId) return;
    prevSessionRef.current = sessionId;
    setSearchInput("");
    setDirection("LR");
    setHiddenKinds([]);
    setManualPositions({});
    setSelectedNodeId(null);
    setFitSignal((signal) => signal + 1);
  }, [sessionId]);

  // Prune manual positions and selection whenever the topology (or session) changes.
  React.useEffect(() => {
    if (!topology) {
      setManualPositions((prev) => (Object.keys(prev).length === 0 ? prev : {}));
      setSelectedNodeId((prev) => (prev === null ? prev : null));
      return;
    }
    const ids = new Set(topology.nodes.map((node) => node.id));
    setManualPositions((prev) => {
      let changed = false;
      const next: Record<string, { x: number; y: number }> = {};
      for (const [id, position] of Object.entries(prev)) {
        if (ids.has(id)) next[id] = position;
        else changed = true;
      }
      return changed ? next : prev;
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
  }, [sessionId, topology]);

  const query = searchInput.trim().toLowerCase();
  const hiddenKindSet = React.useMemo(() => new Set(hiddenKinds), [hiddenKinds]);
  const stats = React.useMemo(() => topologyStats(topology), [topology]);

  const presentKinds = React.useMemo(() => {
    const counts = new Map<TopologyNodeKind, number>();
    for (const node of topology?.nodes ?? []) {
      counts.set(node.kind, (counts.get(node.kind) ?? 0) + 1);
    }
    return TOPOLOGY_NODE_KINDS.filter((kind) => counts.has(kind)).map((kind) => ({
      kind,
      count: counts.get(kind) ?? 0,
    }));
  }, [topology]);

  const visibleNodes = React.useMemo(
    () => (topology?.nodes ?? []).filter((node) => !hiddenKindSet.has(node.kind)),
    [topology, hiddenKindSet],
  );
  const visibleNodeIds = React.useMemo(() => new Set(visibleNodes.map((node) => node.id)), [visibleNodes]);
  const visibleEdges = React.useMemo(
    () => (topology?.edges ?? []).filter((edge) => visibleNodeIds.has(edge.from) && visibleNodeIds.has(edge.to)),
    [topology, visibleNodeIds],
  );
  const matchedIds = React.useMemo(() => {
    const out = new Set<string>();
    if (!query) {
      for (const node of visibleNodes) out.add(node.id);
      return out;
    }
    for (const node of visibleNodes) {
      if (nodeMatchesSearch(node, query)) out.add(node.id);
    }
    return out;
  }, [visibleNodes, query]);
  const matchedCount = matchedIds.size;

  const autoPositions = React.useMemo(
    () => layoutTopology(topology?.nodes ?? [], topology?.edges ?? [], direction),
    [topology, direction],
  );

  const canvasNodes = React.useMemo<TopologyFlowNode[]>(() => {
    return visibleNodes.map((node) => {
      const auto = autoPositions[node.id] ?? { x: 0, y: 0 };
      const position = manualPositions[node.id] ?? auto;
      const dimmed = query.length > 0 && !matchedIds.has(node.id);
      const data: TopologyFlowNodeData = { node, direction, dimmed };
      return {
        id: node.id,
        type: "topology",
        position: { x: position.x, y: position.y },
        selected: selectedNodeId === node.id,
        draggable: true,
        selectable: true,
        data,
      };
    });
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
    if (!selectedNodeId || !topology) return null;
    return topology.nodes.find((node) => node.id === selectedNodeId) ?? null;
  }, [selectedNodeId, topology]);

  const handleNodeClick = React.useCallback((nodeId: string) => {
    setSelectedNodeId(nodeId);
  }, []);
  const handlePaneClick = React.useCallback(() => {
    setSelectedNodeId(null);
  }, []);
  const handleNodeDragStop = React.useCallback(
    (positions: Array<{ id: string; position: { x: number; y: number } }>) => {
      setManualPositions((prev) => {
        const next = { ...prev };
        for (const entry of positions) {
          next[entry.id] = {
            x: Math.round(entry.position.x),
            y: Math.round(entry.position.y),
          };
        }
        return next;
      });
    },
    [],
  );
  const handleToggleKind = React.useCallback((kind: TopologyNodeKind) => {
    setHiddenKinds((prev) => (prev.includes(kind) ? prev.filter((entry) => entry !== kind) : [...prev, kind]));
  }, []);
  const handleDirectionToggle = React.useCallback(() => {
    setDirection((current) => (current === "LR" ? "TB" : "LR"));
    setManualPositions({});
    setFitSignal((signal) => signal + 1);
  }, []);
  const handleFitView = React.useCallback(() => {
    setFitSignal((signal) => signal + 1);
  }, []);
  const handleResetLayout = React.useCallback(() => {
    setManualPositions({});
    setFitSignal((signal) => signal + 1);
  }, []);

  let body: React.ReactNode;
  if (!sessionId) {
    body = (
      <div data-testid="topology-no-session" className="flex h-full w-full items-center justify-center p-4">
        <div className="flex max-w-sm flex-col items-center gap-2 rounded-2xl border bg-background/85 p-5 text-center shadow-sm">
          <GripVertical className="size-6 text-muted-foreground/60" aria-hidden="true" />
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
          <Loader2 className="size-3.5 animate-spin" />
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
          className="flex max-w-md flex-col items-center gap-2 rounded-2xl border bg-background/85 p-5 text-center shadow-sm"
        >
          <Network className="size-7 text-sky-500" aria-hidden="true" />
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
        <TopologyCanvas
          nodes={canvasNodes}
          edges={canvasEdges}
          direction={direction}
          fitSignal={fitSignal}
          onNodeClick={handleNodeClick}
          onPaneClick={handlePaneClick}
          onNodeDragStop={handleNodeDragStop}
        />
        {visibleNodes.length === 0 && topology.nodes.length > 0 ? (
          <div className="pointer-events-none absolute top-1/2 left-1/2 z-10 -translate-x-1/2 -translate-y-1/2 rounded-xl border bg-background/90 px-4 py-3 text-center text-xs text-muted-foreground shadow-sm">
            当前类型筛选已隐藏全部节点
          </div>
        ) : null}
      </>
    );
  }

  return (
    <div className="flex min-h-0 flex-1 flex-col text-foreground" data-testid="topology-panel">
      {/* Toolbar */}
      <div className="shrink-0 space-y-1.5 border-b px-2.5 py-2" data-testid="topology-toolbar">
        <div className="flex flex-wrap items-center gap-1.5">
          <div className="relative w-40 min-w-[120px] flex-1 sm:max-w-52 sm:flex-none">
            <Search className="pointer-events-none absolute top-1/2 left-2 size-3 -translate-y-1/2 text-muted-foreground" />
            <Input
              value={searchInput}
              onChange={(event) => setSearchInput(event.target.value)}
              placeholder="搜索节点 / IP / 账号…"
              data-testid="topology-search-input"
              aria-label="搜索网络拓扑节点"
              disabled={!topology}
              className="h-7 rounded-md pr-6 pl-6 text-[11px]"
            />
            {searchInput ? (
              <button
                type="button"
                aria-label="清空搜索"
                data-testid="topology-search-clear"
                className="absolute top-1/2 right-1.5 -translate-y-1/2 rounded p-0.5 text-muted-foreground hover:text-foreground"
                onClick={() => setSearchInput("")}
              >
                <X className="size-3" />
              </button>
            ) : null}
          </div>

          <Button
            type="button"
            variant="outline"
            size="xs"
            className="h-7 gap-1 text-[11px] font-normal"
            data-testid="topology-direction-btn"
            title="切换自动布局方向（左→右 / 上→下）"
            disabled={!topology}
            onClick={handleDirectionToggle}
          >
            {direction === "LR" ? "左→右" : "上→下"}
            <ArrowLeftRight className="size-3" />
          </Button>

          <Button
            type="button"
            variant="ghost"
            size="xs"
            className="h-7 px-1.5 text-muted-foreground"
            data-testid="topology-fit-view"
            title="适配视图"
            aria-label="适配视图"
            disabled={!topology}
            onClick={handleFitView}
          >
            <Maximize2 className="size-3.5" />
          </Button>

          <Button
            type="button"
            variant="outline"
            size="xs"
            className="h-7 gap-1 text-[11px] font-normal"
            data-testid="topology-reset-layout"
            title="清空手动摆放位置并重新自动布局"
            disabled={!topology}
            onClick={handleResetLayout}
          >
            <RotateCcw className="size-3" />
            重置布局
          </Button>

          <Button
            type="button"
            variant="ghost"
            size="xs"
            className="h-7 px-1.5 text-muted-foreground"
            data-testid="topology-refresh-btn"
            title="刷新网络拓扑"
            aria-label="刷新网络拓扑"
            disabled={!sessionId}
            onClick={() => state.refresh()}
          >
            <RefreshCw className={cn("size-3.5", state.loading && "animate-spin")} />
          </Button>

          {topology?.title ? (
            <span
              className="ml-auto max-w-[220px] truncate text-[11px] font-medium text-muted-foreground"
              title={topology.title}
            >
              {topology.title}
            </span>
          ) : null}
        </div>

        {topology ? (
          <div className="flex flex-wrap items-center gap-1.5">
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
                    "inline-flex h-6 items-center gap-1 rounded-md border px-1.5 text-[10px] font-medium transition-colors",
                    hidden ? "border-border bg-muted/30 text-muted-foreground line-through opacity-60" : meta.badge,
                  )}
                >
                  <Icon className="size-3" aria-hidden="true" />
                  {meta.label}
                  <span className="tabular-nums opacity-70">{count}</span>
                </button>
              );
            })}

            <div className="ml-auto flex flex-wrap items-center gap-x-2 gap-y-1 text-[10px] text-muted-foreground">
              {TOPOLOGY_EDGE_KINDS.map((kind) => {
                const meta = EDGE_KIND_META[kind] ?? EDGE_KIND_META.other;
                return (
                  <span key={kind} className="inline-flex items-center gap-1" title={`${kind}（${meta.label}）`}>
                    <span
                      className="inline-block w-4 border-t-2"
                      style={{
                        borderColor: meta.stroke,
                        borderTopStyle: meta.dashed ? "dashed" : "solid",
                      }}
                      aria-hidden="true"
                    />
                    {kind}
                  </span>
                );
              })}
              <span className="text-muted-foreground/80">实线=confirmed · 虚线=potential/attempted/failed</span>
            </div>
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
            onSelect={setSelectedNodeId}
          />
        ) : null}
      </div>

      {/* Footer */}
      {topology ? (
        <div
          className="flex shrink-0 flex-wrap items-center justify-between gap-2 border-t bg-muted/20 px-2.5 py-1 text-[10px] text-muted-foreground"
          data-testid="topology-footer"
        >
          <div className="flex flex-wrap items-center gap-1.5 font-mono">
            <span>
              {stats.totalNodes} 个节点 · {stats.totalEdges} 条关系
            </span>
            {visibleNodes.length !== stats.totalNodes ? <span>· 显示 {visibleNodes.length}</span> : null}
            {query ? <span>· 匹配 {matchedCount}</span> : null}
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <span className="inline-flex items-center gap-1" title="拓扑事件流监听状态">
              <span
                className={cn("size-1.5 rounded-full", state.connected ? "bg-emerald-500" : "bg-muted-foreground/40")}
              />
              {state.connected ? "实时已连接" : "连接中…"}
            </span>
            <span className="hidden items-center gap-1 sm:inline-flex">
              <GripVertical className="size-3" />
              拖动节点调整布局 · 点击节点看详情
            </span>
          </div>
        </div>
      ) : null}
    </div>
  );
}

export default TopologyPanel;
