"use client";

import "@xyflow/react/dist/style.css";

import type { Edge, EdgeProps, Node, NodeChangeset, NodeProps, OnNodesChange } from "@xyflow/react";
import {
  Background,
  BackgroundVariant,
  BaseEdge,
  Controls,
  EdgeLabelRenderer,
  getSmoothStepPath,
  Handle,
  MarkerType,
  MiniMap,
  Position,
  ReactFlow,
  ReactFlowProvider,
  useReactFlow,
} from "@xyflow/react";
import { useTheme } from "next-themes";
import * as React from "react";
import {
  EDGE_KIND_META,
  EDGE_STATUS_META,
  KIND_META,
  NODE_STATUS_META,
  nodeSubtitle,
  TOPOLOGY_NODE_HEIGHT,
  TOPOLOGY_NODE_WIDTH,
  type TopologyEdge,
  type TopologyNode,
  type TopologyNodeKind,
} from "@/lib/topology";
import { computeTopologyRoutes, type TopologyEdgeRoute } from "@/lib/topology-route";
import { cn } from "@/lib/utils";

export type TopologyFlowNodeData = {
  node: TopologyNode;
  direction: "LR" | "TB";
};

export type TopologyFlowNode = Node<TopologyFlowNodeData, "topology">;

export type TopologyFlowEdgeData = {
  /** Primary edge (chosen by status/kind priority) — drives color/dash/width. */
  edge: TopologyEdge;
  /** Every edge merged into this visual edge (parallel edges between the same endpoints). */
  edges: TopologyEdge[];
  /** Compact label shown when the edge is selected/hovered. */
  label: string;
  /** Full details for all merged edges (native tooltip title). */
  tooltip: string;
  dimmed: boolean;
  /** Incident to the currently selected node. */
  highlighted: boolean;
  /** Toggled by the canvas: labels only appear for selected-node incident or hovered edges. */
  showLabel?: boolean;
  /** Obstacle-aware orthogonal route computed from the current (dragged) node positions. */
  route?: TopologyEdgeRoute;
};

export type TopologyFlowEdge = Edge<TopologyFlowEdgeData, "topology">;

export interface TopologyCanvasProps {
  nodes: TopologyFlowNode[];
  edges: TopologyFlowEdge[];
  direction: "LR" | "TB";
  fitSignal: number;
  onNodeClick: (nodeId: string) => void;
  onPaneClick: () => void;
  onNodeDragStop: (positions: Array<{ id: string; position: { x: number; y: number } }>) => void;
}

// React Flow treats numeric padding as pixels (4px grid): leave room for outer wrap-around
// lanes, edge labels and the floating controls without clipping the node bounding box.
const FIT_VIEW_OPTIONS = { padding: 40, minZoom: 0.25, maxZoom: 1.1 };
const MIN_ZOOM = 0.25;
const MAX_ZOOM = 1.6;
const PRO_OPTIONS = { hideAttribution: true };
const HANDLE_CLASS = "!size-2 !border-0 !bg-slate-400/60";
const DIM_OPACITY = 0.15;
const EDGE_INTERACTION_WIDTH = 24;

const KIND_MINIMAP_COLORS_LIGHT: Record<TopologyNodeKind, string> = {
  domain: "#a855f7",
  dc: "#f43f5e",
  host: "#3b82f6",
  network: "#06b6d4",
  user: "#10b981",
  group: "#f59e0b",
  credential: "#f97316",
  vuln: "#ef4444",
  flag: "#eab308",
  other: "#94a3b8",
};

// 深色主题下提高明度，避免缩略图节点在暗底上发闷。
const KIND_MINIMAP_COLORS_DARK: Record<TopologyNodeKind, string> = {
  domain: "#c084fc",
  dc: "#fb7185",
  host: "#60a5fa",
  network: "#22d3ee",
  user: "#34d399",
  group: "#fbbf24",
  credential: "#fb923c",
  vuln: "#f87171",
  flag: "#facc15",
  other: "#cbd5e1",
};

function minimapNodeColor(node: TopologyFlowNode, dark: boolean): string {
  const palette = dark ? KIND_MINIMAP_COLORS_DARK : KIND_MINIMAP_COLORS_LIGHT;
  return palette[node.data.node.kind] ?? palette.other;
}

function TopologyHandles({ direction }: { direction: "LR" | "TB" }) {
  const isLr = direction === "LR";
  return (
    <>
      <Handle
        type="target"
        position={isLr ? Position.Left : Position.Top}
        className={HANDLE_CLASS}
        isConnectable={false}
      />
      <Handle
        type="source"
        position={isLr ? Position.Right : Position.Bottom}
        className={HANDLE_CLASS}
        isConnectable={false}
      />
    </>
  );
}

const TopologyNodeActivateContext = React.createContext<((nodeId: string) => void) | null>(null);

const TopologyCardNode = React.memo(function TopologyCardNode({ data, selected }: NodeProps<TopologyFlowNode>) {
  const { node, direction } = data;
  const activateNode = React.useContext(TopologyNodeActivateContext);
  const meta = KIND_META[node.kind] ?? KIND_META.other;
  const statusMeta = NODE_STATUS_META[node.status];
  const Icon = meta.icon;
  const subtitle = nodeSubtitle(node);

  const handleKeyDown = (event: React.KeyboardEvent<HTMLDivElement>) => {
    if (event.key !== "Enter" && event.key !== " ") return;
    event.preventDefault();
    event.stopPropagation();
    activateNode?.(node.id);
  };

  return (
    // biome-ignore lint/a11y/useSemanticElements: React Flow renders custom nodes as divs; a native button would fight node dragging
    <div
      data-testid="topology-node-card"
      data-node-id={node.id}
      data-kind={node.kind}
      data-status={node.status}
      role="button"
      tabIndex={0}
      aria-label={`节点：${node.label}，类型 ${meta.label}，状态 ${statusMeta.label}`}
      onKeyDown={handleKeyDown}
      style={{ width: TOPOLOGY_NODE_WIDTH, height: TOPOLOGY_NODE_HEIGHT }}
      className={cn(
        "relative rounded-lg border bg-background text-foreground shadow-sm transition-[box-shadow,opacity] hover:shadow-md focus-visible:ring-2 focus-visible:ring-primary/60 focus-visible:outline-none",
        selected && "border-primary ring-2 ring-primary/50",
      )}
    >
      <TopologyHandles direction={direction} />
      <div className={cn("absolute inset-y-0 left-0 w-1 rounded-l-lg", meta.bar)} aria-hidden="true" />
      <div className="flex h-full items-center gap-2 pr-3 pl-3">
        <span className={cn("flex size-icon-md shrink-0 items-center justify-center rounded-md border", meta.badge)}>
          <Icon className="size-icon" aria-hidden="true" />
        </span>
        <div className="min-w-0 flex-1">
          <div className="flex items-center gap-2">
            <span className="min-w-0 flex-1 truncate text-xs font-semibold" title={node.label}>
              {node.label}
            </span>
            {node.status !== "unknown" ? (
              <span
                className={cn("shrink-0 rounded-full px-2 py-1 text-2xs leading-none font-medium", statusMeta.badge)}
              >
                {statusMeta.label}
              </span>
            ) : null}
          </div>
          <div className="mt-1 flex min-w-0 items-center gap-1 text-2xs text-muted-foreground">
            <span className={cn("shrink-0", meta.accent)}>{meta.label}</span>
            {subtitle ? (
              <>
                <span aria-hidden="true">·</span>
                <span className="min-w-0 truncate font-mono" title={subtitle}>
                  {subtitle}
                </span>
              </>
            ) : null}
          </div>
        </div>
      </div>
    </div>
  );
});

const nodeTypes = {
  topology: TopologyCardNode,
};

function TopologyEdgeView({
  id,
  sourceX,
  sourceY,
  targetX,
  targetY,
  sourcePosition,
  targetPosition,
  style,
  markerEnd,
  data,
}: EdgeProps<TopologyFlowEdge>) {
  if (!data) return null;
  const fallback = data.route
    ? null
    : getSmoothStepPath({
        sourceX,
        sourceY,
        sourcePosition,
        targetX,
        targetY,
        targetPosition,
      });
  const edgePath = data.route?.path ?? fallback?.[0] ?? "";
  const labelX = data.route?.labelX ?? fallback?.[1] ?? sourceX;
  const labelY = data.route?.labelY ?? fallback?.[2] ?? sourceY;
  const kindMeta = EDGE_KIND_META[data.edge.kind] ?? EDGE_KIND_META.other;
  const statusMeta = EDGE_STATUS_META[data.edge.status] ?? EDGE_STATUS_META.confirmed;
  const accent = statusMeta.color ?? kindMeta.stroke;
  return (
    <>
      <g>
        <title>{data.tooltip}</title>
        <BaseEdge
          id={id}
          path={edgePath}
          style={style}
          markerEnd={markerEnd}
          interactionWidth={EDGE_INTERACTION_WIDTH}
        />
      </g>
      {data.showLabel ? (
        <EdgeLabelRenderer>
          <div
            className={cn(
              "nodrag nopan pointer-events-none absolute rounded-sm border bg-background/95 px-2 py-1 text-2xs leading-none font-medium whitespace-nowrap text-foreground shadow-sm",
              data.dimmed && "opacity-50",
            )}
            style={{
              transform: `translate(-50%, -50%) translate(${labelX}px, ${labelY}px)`,
              borderColor: accent,
            }}
          >
            {data.label}
          </div>
        </EdgeLabelRenderer>
      ) : null}
    </>
  );
}

const edgeTypes = {
  topology: TopologyEdgeView,
};

function nextNodesChanged(prev: TopologyFlowNode[], next: TopologyFlowNode[]): boolean {
  if (prev.length !== next.length) return true;
  for (let index = 0; index < next.length; index += 1) {
    if (prev[index]?.id !== next[index]?.id) return true;
  }
  return false;
}

function edgeStyleInfo(data: TopologyFlowEdgeData, hovered: boolean) {
  const edge = data.edge;
  const kindMeta = EDGE_KIND_META[edge.kind] ?? EDGE_KIND_META.other;
  const statusMeta = EDGE_STATUS_META[edge.status] ?? EDGE_STATUS_META.confirmed;
  const color = statusMeta.color ?? kindMeta.stroke;
  const dash = statusMeta.dash ?? (kindMeta.dashed ? (kindMeta.dash ?? "5 4") : undefined);
  const baseWidth = edge.kind === "attack" ? 2.4 : 1.8;
  let strokeWidth = edge.status === "confirmed" ? baseWidth : Math.max(1.4, baseWidth - 0.4);
  if (data.highlighted) strokeWidth += 0.7;
  else if (hovered) strokeWidth += 0.4;
  const opacity = data.dimmed ? (hovered ? 0.6 : DIM_OPACITY) : statusMeta.opacity;
  return {
    color,
    strokeWidth,
    dash,
    opacity,
  };
}

class TopologyCanvasBoundary extends React.Component<{ children: React.ReactNode }, { error: Error | null }> {
  state: { error: Error | null } = { error: null };

  static getDerivedStateFromError(error: Error): { error: Error } {
    return { error };
  }

  componentDidCatch(error: Error) {
    console.error("topology canvas render error", error);
  }

  render() {
    if (this.state.error) {
      return (
        <div
          data-testid="topology-canvas-error"
          className="flex h-full w-full flex-col items-center justify-center gap-2 p-4 text-center text-xs text-muted-foreground"
        >
          <div className="font-medium text-foreground">拓扑画布渲染出错</div>
          <div className="max-w-md break-all">{this.state.error.message}</div>
          <button
            type="button"
            className="h-control-xs rounded-sm border px-3 py-1 text-2xs text-foreground hover:bg-muted"
            onClick={() => this.setState({ error: null })}
          >
            重试
          </button>
        </div>
      );
    }
    return this.props.children;
  }
}

function styleEdge(incoming: TopologyFlowEdge, hovered: boolean, route?: TopologyEdgeRoute): TopologyFlowEdge {
  const data = incoming.data;
  if (!data) return incoming;
  const style = edgeStyleInfo(data, hovered);
  return {
    ...incoming,
    type: "topology",
    animated: false,
    data: { ...data, showLabel: Boolean(data.highlighted) || hovered, route: route ?? data.route },
    style: {
      stroke: style.color,
      strokeWidth: style.strokeWidth,
      opacity: style.opacity,
      strokeDasharray: style.dash,
    },
    markerEnd: {
      type: MarkerType.ArrowClosed,
      width: 16,
      height: 16,
      color: style.color,
    },
  };
}

function TopologyCanvasInner(props: TopologyCanvasProps) {
  const { nodes, edges, direction, fitSignal } = props;
  const { resolvedTheme } = useTheme();
  const minimapColor = React.useCallback(
    (node: TopologyFlowNode) => minimapNodeColor(node, resolvedTheme === "dark"),
    [resolvedTheme],
  );
  const { fitView } = useReactFlow<TopologyFlowNode, TopologyFlowEdge>();
  const lastFitRef = React.useRef<number>(-1);
  const [hoveredEdgeId, setHoveredEdgeId] = React.useState<string | null>(null);
  const hoveredEdgeIdRef = React.useRef<string | null>(null);
  const hoverFrameRef = React.useRef<number | null>(null);

  // Throttle hover state to at most one update per animation frame so sweeping the pointer across
  // edges never triggers a burst of full edge-list renders.
  const scheduleHoveredEdge = React.useCallback((edgeId: string | null) => {
    if (hoveredEdgeIdRef.current === edgeId) return;
    hoveredEdgeIdRef.current = edgeId;
    if (hoverFrameRef.current !== null) return;
    hoverFrameRef.current = window.requestAnimationFrame(() => {
      hoverFrameRef.current = null;
      setHoveredEdgeId(hoveredEdgeIdRef.current);
    });
  }, []);
  React.useEffect(() => {
    return () => {
      if (hoverFrameRef.current !== null) window.cancelAnimationFrame(hoverFrameRef.current);
    };
  }, []);

  const activateNode = React.useCallback((nodeId: string) => props.onNodeClick(nodeId), [props.onNodeClick]);

  // Local React Flow node state keeps dragging smooth (position changes stay inside the canvas
  // and are only lifted to the panel when the drag stops).
  const [flowNodes, setFlowNodes] = React.useState<TopologyFlowNode[]>(nodes);
  const draggingIdsRef = React.useRef<Set<string>>(new Set());

  React.useEffect(() => {
    setFlowNodes((prev) => {
      const prevById = new Map(prev.map((node) => [node.id, node]));
      let changed = nextNodesChanged(prev, nodes);
      const next = nodes.map((incoming) => {
        const old = prevById.get(incoming.id);
        if (!old) {
          changed = true;
          return incoming;
        }
        const keepPosition = draggingIdsRef.current.has(incoming.id);
        const merged: TopologyFlowNode = {
          ...old,
          ...incoming,
          position: keepPosition ? old.position : incoming.position,
          selected: incoming.selected,
        };
        if (
          old.position.x === merged.position.x &&
          old.position.y === merged.position.y &&
          old.data === merged.data &&
          old.selected === merged.selected &&
          old.className === merged.className
        ) {
          return old;
        }
        changed = true;
        return merged;
      });
      return changed ? next : prev;
    });
  }, [nodes]);

  // Routes follow the local flowNodes state so dragged nodes keep their edges attached and the
  // obstacle-aware channels are recomputed for the current positions.
  const routes = React.useMemo(() => {
    const routeNodes = flowNodes.map((node) => ({ id: node.id, x: node.position.x, y: node.position.y }));
    const routeEdges = edges.map((edge) => ({ id: edge.id, source: edge.source, target: edge.target }));
    return computeTopologyRoutes(routeNodes, routeEdges, direction);
  }, [flowNodes, edges, direction]);

  // Non-hovered presentation is computed once per edges/routes change; hovering only recomputes
  // the one edge under the pointer instead of restyling all edges.
  const baseEdges = React.useMemo<TopologyFlowEdge[]>(() => {
    return edges.map((incoming) => styleEdge(incoming, false, routes.get(incoming.id)));
  }, [edges, routes]);

  const styledEdges = React.useMemo<TopologyFlowEdge[]>(() => {
    if (!hoveredEdgeId) return baseEdges;
    let changed = false;
    const next = baseEdges.map((incoming) => {
      if (incoming.id !== hoveredEdgeId) return incoming;
      changed = true;
      return styleEdge(incoming, true);
    });
    return changed ? next : baseEdges;
  }, [baseEdges, hoveredEdgeId]);

  React.useEffect(() => {
    if (lastFitRef.current === fitSignal) return;
    lastFitRef.current = fitSignal;
    const timer = window.setTimeout(() => {
      void fitView({ ...FIT_VIEW_OPTIONS, duration: 260 });
    }, 60);
    return () => window.clearTimeout(timer);
  }, [fitSignal, fitView]);

  const handleNodesChange: OnNodesChange<TopologyFlowNode> = React.useCallback(
    (changes: NodeChangeset<TopologyFlowNode>) => {
      setFlowNodes((prev) => changes.applyTo(prev));
    },
    [],
  );

  return (
    <div className="relative h-full w-full" data-testid="topology-canvas" data-direction={direction}>
      <TopologyNodeActivateContext.Provider value={activateNode}>
        <ReactFlow<TopologyFlowNode, TopologyFlowEdge>
          nodes={flowNodes}
          edges={styledEdges}
          nodeTypes={nodeTypes}
          edgeTypes={edgeTypes}
          onNodesChange={handleNodesChange}
          onNodeClick={(_event, node) => props.onNodeClick(node.id)}
          onNodeDragStart={(_event, node, draggedNodes) => {
            const list = draggedNodes && draggedNodes.length > 0 ? draggedNodes : [node];
            for (const dragged of list) draggingIdsRef.current.add(dragged.id);
          }}
          onNodeDragStop={(_event, node, draggedNodes) => {
            const list = draggedNodes && draggedNodes.length > 0 ? draggedNodes : [node];
            for (const dragged of list) draggingIdsRef.current.delete(dragged.id);
            props.onNodeDragStop(
              list.map((dragged) => ({
                id: dragged.id,
                position: { x: Math.round(dragged.position.x), y: Math.round(dragged.position.y) },
              })),
            );
          }}
          onEdgeMouseEnter={(_event, edge) => scheduleHoveredEdge(edge.id)}
          onEdgeMouseLeave={() => scheduleHoveredEdge(null)}
          onPaneClick={() => props.onPaneClick()}
          nodesConnectable={false}
          nodesDraggable={true}
          elementsSelectable={true}
          multiSelectionKeyCode={null}
          selectionKeyCode={null}
          deleteKeyCode={null}
          fitView
          fitViewOptions={FIT_VIEW_OPTIONS}
          proOptions={PRO_OPTIONS}
          minZoom={MIN_ZOOM}
          maxZoom={MAX_ZOOM}
        >
          <Background variant={BackgroundVariant.Dots} gap={20} size={1} />
          <Controls position="top-left" showInteractive={false} />
          <MiniMap<TopologyFlowNode>
            position="bottom-right"
            pannable
            zoomable
            ariaLabel="拓扑缩略图"
            nodeColor={minimapColor}
            nodeStrokeColor="transparent"
            nodeStrokeWidth={0}
            nodeBorderRadius={4}
            bgColor="var(--card)"
            maskColor="color-mix(in oklab, var(--background) 72%, transparent)"
            maskStrokeColor="var(--muted-foreground)"
            maskStrokeWidth={1}
            width={168}
            height={112}
            className="hidden rounded-lg border shadow-sm md:block"
          />
        </ReactFlow>
      </TopologyNodeActivateContext.Provider>
    </div>
  );
}

export function TopologyCanvas(props: TopologyCanvasProps) {
  return (
    <TopologyCanvasBoundary>
      <ReactFlowProvider>
        <TopologyCanvasInner {...props} />
      </ReactFlowProvider>
    </TopologyCanvasBoundary>
  );
}

export default TopologyCanvas;
