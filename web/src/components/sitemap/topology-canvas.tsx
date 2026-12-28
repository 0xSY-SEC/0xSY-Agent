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
import * as React from "react";
import {
  EDGE_KIND_META,
  EDGE_STATUS_META,
  KIND_META,
  NODE_STATUS_META,
  nodeSubtitle,
  type TopologyEdge,
  type TopologyNode,
  type TopologyNodeKind,
} from "@/lib/topology";
import { cn } from "@/lib/utils";

export type TopologyFlowNodeData = {
  node: TopologyNode;
  direction: "LR" | "TB";
  dimmed: boolean;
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

const FIT_VIEW_OPTIONS = { padding: 0.16, minZoom: 0.25, maxZoom: 1.1 };
const MIN_ZOOM = 0.25;
const MAX_ZOOM = 1.6;
const PRO_OPTIONS = { hideAttribution: true };
const HANDLE_CLASS = "!size-1.5 !border-0 !bg-slate-400/60";
const DIM_OPACITY = 0.15;
const EDGE_INTERACTION_WIDTH = 22;

const KIND_MINIMAP_COLORS: Record<TopologyNodeKind, string> = {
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

function minimapNodeColor(node: TopologyFlowNode): string {
  return KIND_MINIMAP_COLORS[node.data.node.kind] ?? KIND_MINIMAP_COLORS.other;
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

function TopologyCardNode({ data, selected }: NodeProps<TopologyFlowNode>) {
  const { node, direction, dimmed } = data;
  const meta = KIND_META[node.kind] ?? KIND_META.other;
  const statusMeta = NODE_STATUS_META[node.status];
  const Icon = meta.icon;
  const subtitle = nodeSubtitle(node);

  return (
    <div
      data-testid="topology-node-card"
      data-node-id={node.id}
      data-kind={node.kind}
      data-status={node.status}
      data-dimmed={dimmed ? "true" : "false"}
      className={cn(
        "relative w-[220px] rounded-xl border bg-background text-foreground shadow-sm transition-[box-shadow,opacity] hover:shadow-md",
        selected && "border-primary ring-2 ring-primary/50",
        dimmed && "opacity-25 saturate-50",
      )}
    >
      <TopologyHandles direction={direction} />
      <div className={cn("absolute inset-y-0 left-0 w-1 rounded-l-xl", meta.bar)} aria-hidden="true" />
      <div className="flex items-center gap-2 py-2 pr-2.5 pl-3">
        <span className={cn("flex size-7 shrink-0 items-center justify-center rounded-md border", meta.badge)}>
          <Icon className="size-3.5" aria-hidden="true" />
        </span>
        <div className="min-w-0 flex-1">
          <div className="flex items-center gap-1.5">
            <span className="min-w-0 flex-1 truncate text-xs font-semibold" title={node.label}>
              {node.label}
            </span>
            {node.status !== "unknown" ? (
              <span
                className={cn("shrink-0 rounded px-1 py-0.5 text-[9px] leading-none font-medium", statusMeta.badge)}
              >
                {statusMeta.label}
              </span>
            ) : null}
          </div>
          <div className="mt-0.5 flex min-w-0 items-center gap-1 text-[10px] text-muted-foreground">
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
}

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
  const [edgePath, labelX, labelY] = getSmoothStepPath({
    sourceX,
    sourceY,
    sourcePosition,
    targetX,
    targetY,
    targetPosition,
  });
  if (!data) return null;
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
              "nodrag nopan pointer-events-none absolute rounded-md border bg-background/95 px-1.5 py-0.5 text-[11px] leading-none font-medium whitespace-nowrap text-foreground shadow-sm",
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
            className="rounded-md border px-2.5 py-1 text-[11px] text-foreground hover:bg-muted"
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

function TopologyCanvasInner(props: TopologyCanvasProps) {
  const { nodes, edges, direction, fitSignal } = props;
  const { fitView } = useReactFlow<TopologyFlowNode, TopologyFlowEdge>();
  const lastFitRef = React.useRef<number>(-1);
  const [hoveredEdgeId, setHoveredEdgeId] = React.useState<string | null>(null);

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
          old.selected === merged.selected
        ) {
          return old;
        }
        changed = true;
        return merged;
      });
      return changed ? next : prev;
    });
  }, [nodes]);

  const styledEdges = React.useMemo<TopologyFlowEdge[]>(() => {
    return edges.map((incoming) => {
      const data = incoming.data;
      if (!data) return incoming;
      const hovered = hoveredEdgeId === incoming.id;
      const style = edgeStyleInfo(data, hovered);
      return {
        ...incoming,
        type: "topology",
        animated: false,
        data: { ...data, showLabel: Boolean(data.highlighted) || hovered },
        style: {
          stroke: style.color,
          strokeWidth: style.strokeWidth,
          opacity: style.opacity,
          strokeDasharray: style.dash,
        },
        markerEnd: {
          type: MarkerType.ArrowClosed,
          width: 15,
          height: 15,
          color: style.color,
        },
      };
    });
  }, [edges, hoveredEdgeId]);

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
        onEdgeMouseEnter={(_event, edge) => setHoveredEdgeId(edge.id)}
        onEdgeMouseLeave={() => setHoveredEdgeId(null)}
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
        <Background variant={BackgroundVariant.Dots} gap={18} size={1} />
        <Controls position="bottom-left" showInteractive={false} />
        <MiniMap<TopologyFlowNode>
          position="bottom-right"
          pannable
          zoomable
          ariaLabel="拓扑缩略图"
          nodeColor={minimapNodeColor}
          nodeStrokeColor="transparent"
          nodeStrokeWidth={0}
          nodeBorderRadius={3}
          bgColor="var(--card)"
          maskColor="color-mix(in oklab, var(--background) 72%, transparent)"
          maskStrokeColor="var(--muted-foreground)"
          maskStrokeWidth={1}
          width={168}
          height={112}
          className="rounded-lg border shadow-sm"
        />
      </ReactFlow>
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
