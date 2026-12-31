"use client";

import "@xyflow/react/dist/style.css";

import type { Edge, Node, NodeChangeset, NodeProps, OnNodesChange } from "@xyflow/react";
import {
  Background,
  BackgroundVariant,
  Controls,
  Handle,
  MiniMap,
  Position,
  ReactFlow,
  ReactFlowProvider,
  useReactFlow,
} from "@xyflow/react";
import { ChevronDown, ChevronRight, FileCode2, Globe, GripVertical, Loader2, Monitor, Sparkles } from "lucide-react";
import { useTheme } from "next-themes";
import * as React from "react";
import { SITEMAP_DRAG_MIME, type SitemapNode, type SitemapNodeKind, serializeSitemapDrag } from "@/lib/sitemap";
import { formatByteSize } from "@/lib/sitemap-layout";
import type { AiTraceInfo } from "@/lib/sitemap-store";
import { cn } from "@/lib/utils";

export type SitemapFlowNodeData = {
  kind: SitemapNodeKind | "loadMore";
  direction: "LR" | "TB";
  node: SitemapNode | null;
  treeParentId: string | null;
  expanded: boolean;
  canExpand: boolean;
  loading: boolean;
  trace?: AiTraceInfo;
  remaining?: number;
  onToggleExpand?: (nodeId: string) => void;
  onLoadMore?: (parentId: string) => void;
};

export type SitemapFlowNode = Node<SitemapFlowNodeData>;

export type SitemapNodeChangeEvent =
  | { type: "position"; id: string; position: { x: number; y: number } }
  | { type: "select"; id: string; selected: boolean };

export interface SitemapCanvasProps {
  nodes: SitemapFlowNode[];
  direction: "LR" | "TB";
  fitSignal: number;
  fitFocusIds?: string[];
  showAiTrace: boolean;
  onNodeChanges: (changes: SitemapNodeChangeEvent[]) => void;
  onDragStopPositions: (positions: Array<{ id: string; position: { x: number; y: number } }>) => void;
  onNodeActivate: (nodeId: string, additive: boolean) => void;
  onPaneActivate: () => void;
}

const DEFAULT_EDGE_STYLE: React.CSSProperties = { stroke: "#94a3b8", strokeWidth: 1.4 };
const AI_EDGE_STYLE: React.CSSProperties = { stroke: "#f59e0b", strokeWidth: 2.2 };
const FIT_VIEW_OPTIONS = { padding: 0.14, maxZoom: 1.05 };
const HANDLE_CLASS = "!size-2 !border-0 !bg-slate-400/60";
const RECENT_TRACE_MS = 15000;

function methodBadgeColor(method: string): string {
  switch (method.toUpperCase()) {
    case "GET":
      return "bg-sky-500/12 text-sky-700 dark:text-sky-300 border-sky-500/25";
    case "POST":
      return "bg-emerald-500/12 text-emerald-700 dark:text-emerald-300 border-emerald-500/25";
    case "PUT":
    case "PATCH":
      return "bg-amber-500/12 text-amber-700 dark:text-amber-300 border-amber-500/25";
    case "DELETE":
      return "bg-red-500/12 text-red-700 dark:text-red-300 border-red-500/25";
    default:
      return "bg-muted text-muted-foreground border-border";
  }
}

function statusPillClass(status: number | null, hasTrafficSource: boolean): { text: string; cls: string } | null {
  if (status !== null && status > 0) {
    if (status >= 200 && status < 300) {
      return { text: String(status), cls: "bg-emerald-500/12 text-emerald-700 dark:text-emerald-300" };
    }
    if (status === 401 || status === 403) {
      return { text: String(status), cls: "bg-orange-500/15 text-orange-700 dark:text-orange-300" };
    }
    if (status === 404) return { text: "404", cls: "bg-muted text-muted-foreground" };
    if (status >= 500) return { text: String(status), cls: "bg-red-500/15 text-red-700 dark:text-red-300" };
    return { text: String(status), cls: "bg-slate-500/12 text-slate-700 dark:text-slate-300" };
  }
  if (hasTrafficSource) {
    return { text: "已请求", cls: "bg-emerald-500/12 text-emerald-700 dark:text-emerald-300" };
  }
  return null;
}

function AiBadge({ trace }: { trace?: AiTraceInfo }) {
  if (!trace || trace.count <= 0) return null;
  const direct = trace.directCount > 0;
  const label = trace.lastTurn !== null && trace.lastTurn !== undefined ? `第${trace.lastTurn}轮` : "AI";
  const title = `AI 操作轨迹：调用工具 ${trace.lastTool}（直接触达 ${trace.directCount} 次，含下级共 ${trace.count} 次）${
    trace.agentLabel ? ` · 来源 ${trace.agentLabel}` : ""
  }`;
  return (
    <span
      className="inline-flex shrink-0 items-center gap-1 rounded-full border border-amber-500/35 bg-amber-500/15 px-2 py-0 text-2xs font-medium text-amber-700 dark:text-amber-300"
      title={title}
      data-testid="sitemap-ai-badge"
    >
      <span className="relative flex size-2">
        <span className="absolute inline-flex size-full animate-ping rounded-full bg-amber-400 opacity-75" />
        <span className="relative inline-flex size-2 rounded-full bg-amber-500" />
      </span>
      {direct ? (
        <span className="inline-flex items-center gap-1">
          <Sparkles className="size-icon" aria-hidden="true" />
          {label}
        </span>
      ) : (
        <span>下级</span>
      )}
    </span>
  );
}

function DragHandle({ node, className }: { node: SitemapNode; className?: string }) {
  return (
    // biome-ignore lint/a11y/noStaticElementInteractions: HTML5 drag handle starts custom MIME reference drag only
    <div
      draggable
      role="presentation"
      data-testid="sitemap-drag-handle"
      title="按住拖到聊天输入框生成引用卡片（点卡片其他区域拖动节点）"
      className={cn(
        "nodrag flex size-control-xs shrink-0 cursor-grab items-center justify-center rounded-sm text-muted-foreground/55 hover:bg-muted hover:text-foreground active:cursor-grabbing",
        className,
      )}
      onMouseDown={(e) => e.stopPropagation()}
      onClick={(e) => e.stopPropagation()}
      onDragStart={(e) => {
        e.stopPropagation();
        e.dataTransfer.setData(SITEMAP_DRAG_MIME, serializeSitemapDrag([node.id], [node]));
        e.dataTransfer.effectAllowed = "copy";
      }}
    >
      <GripVertical className="size-icon" aria-hidden="true" />
    </div>
  );
}

function TreeHandles({ direction, isLeaf }: { direction: "LR" | "TB"; isLeaf: boolean }) {
  const isLr = direction === "LR";
  return (
    <>
      <Handle type="target" position={isLr ? Position.Left : Position.Top} className={HANDLE_CLASS} />
      {!isLeaf ? (
        <Handle type="source" position={isLr ? Position.Right : Position.Bottom} className={HANDLE_CLASS} />
      ) : null}
    </>
  );
}

function CardShell({
  id,
  widthClass,
  selected,
  showTrace,
  hasTrace,
  direction,
  isLeaf,
  children,
}: {
  id: string;
  widthClass: string;
  selected?: boolean;
  showTrace: boolean;
  hasTrace: boolean;
  direction: "LR" | "TB";
  isLeaf: boolean;
  children: React.ReactNode;
}) {
  return (
    <div
      data-testid="sitemap-node-card"
      data-node-id={id}
      className={cn(
        "relative rounded-lg border bg-background text-foreground shadow-sm transition-shadow hover:shadow-md",
        widthClass,
        selected && "border-primary ring-2 ring-primary/60",
        showTrace && hasTrace && "border-amber-500/50",
      )}
    >
      <TreeHandles direction={direction} isLeaf={isLeaf} />
      {children}
    </div>
  );
}

function SitemapCardNode(props: NodeProps<SitemapFlowNode>) {
  const { id, data, selected } = props;
  const { kind, node, direction, expanded, canExpand, loading, trace, onToggleExpand } = data;
  const showTrace = Boolean(trace);

  if (kind === "loadMore") {
    return (
      <div className="w-[224px]" data-testid="sitemap-node-load-more">
        <TreeHandles direction={direction} isLeaf={true} />
        <button
          type="button"
          className="nodrag flex w-full items-center justify-center gap-2 rounded-lg border border-dashed border-sky-500/45 bg-sky-500/8 px-3 py-2 text-xs font-medium text-sky-700 transition-colors hover:bg-sky-500/15 dark:text-sky-300"
          data-testid="sitemap-load-more"
          onMouseDown={(e) => e.stopPropagation()}
          onClick={(e) => {
            e.stopPropagation();
            const pid = data.treeParentId;
            if (pid) data.onLoadMore?.(pid);
          }}
          disabled={loading}
        >
          {loading ? <Loader2 className="size-icon animate-spin" /> : null}
          {loading ? "正在加载…" : `还有 ${Math.max(1, data.remaining ?? 1)} 条，点击加载`}
        </button>
      </div>
    );
  }

  if (!node) return null;
  const toggleBtn = canExpand ? (
    <button
      type="button"
      className="nodrag flex size-control-xs shrink-0 items-center justify-center rounded-sm text-muted-foreground hover:bg-muted hover:text-foreground"
      data-testid="sitemap-toggle-expand"
      title={expanded ? "折叠下级" : "展开下级"}
      aria-label={expanded ? "折叠下级" : "展开下级"}
      aria-expanded={expanded}
      onMouseDown={(e) => e.stopPropagation()}
      onClick={(e) => {
        e.stopPropagation();
        onToggleExpand?.(id);
      }}
    >
      {loading ? (
        <Loader2 className="size-icon animate-spin" />
      ) : expanded ? (
        <ChevronDown className="size-icon" />
      ) : (
        <ChevronRight className="size-icon" />
      )}
    </button>
  ) : null;

  if (kind === "browser") {
    const meta = node.browser;
    return (
      <CardShell
        id={id}
        widthClass="w-[232px]"
        selected={selected}
        showTrace={showTrace}
        hasTrace={Boolean(trace && trace.count > 0)}
        direction={direction}
        isLeaf={false}
      >
        <div className="flex items-center gap-2 border-b bg-muted/25 px-2 py-2">
          <DragHandle node={node} />
          <Monitor className="size-icon shrink-0 text-sky-500" aria-hidden="true" />
          <span className="min-w-0 flex-1 truncate text-xs font-semibold" title={node.title || node.label}>
            {node.label}
          </span>
          <span
            className={cn("size-2 shrink-0 rounded-full", meta?.running ? "bg-emerald-500" : "bg-muted-foreground/35")}
            title={meta?.running ? "运行中" : "未运行"}
          />
          <AiBadge trace={showTrace ? trace : undefined} />
          {toggleBtn}
        </div>
        <div className="space-y-1 px-3 py-2 text-2xs text-muted-foreground">
          <div className="flex flex-wrap items-center gap-1">
            <span
              className={cn(
                "rounded-full px-2 py-1 text-2xs font-medium",
                meta?.control_mode === "human"
                  ? "bg-amber-500/15 text-amber-700 dark:text-amber-300"
                  : "bg-sky-500/12 text-sky-700 dark:text-sky-300",
              )}
            >
              {meta?.control_mode === "human" ? "人接管中" : "Agent 控制中"}
            </span>
            <span className="text-2xs">{meta?.running ? "运行中" : "已关闭"}</span>
          </div>
          <div className="truncate font-mono text-2xs">
            {node.stats.child_count} 站 · {node.stats.scripts} JS · {node.stats.endpoints} 接口
          </div>
        </div>
      </CardShell>
    );
  }

  if (kind === "site") {
    return (
      <CardShell
        id={id}
        widthClass="w-[268px]"
        selected={selected}
        showTrace={showTrace}
        hasTrace={Boolean(trace && trace.count > 0)}
        direction={direction}
        isLeaf={false}
      >
        <div className="flex items-center gap-2 border-b bg-muted/20 px-2 py-2">
          <DragHandle node={node} />
          <Globe className="size-icon shrink-0 text-emerald-500" aria-hidden="true" />
          <span className="min-w-0 flex-1 truncate text-xs font-semibold" title={node.url || node.title || node.label}>
            {node.label}
          </span>
          <AiBadge trace={showTrace ? trace : undefined} />
          {toggleBtn}
        </div>
        <div className="space-y-1 px-3 py-2 text-2xs text-muted-foreground">
          <div className="font-mono text-2xs text-foreground/85">
            {node.stats.scripts} 个 JS · {node.stats.endpoints} 个接口
          </div>
          {node.stats.hidden > 0 || node.stats.unauthorized > 0 ? (
            <div className="flex flex-wrap items-center gap-1">
              {node.stats.hidden > 0 ? (
                <span className="rounded-full bg-purple-500/12 px-2 py-1 text-2xs font-medium text-purple-700 dark:text-purple-300">
                  隐藏 {node.stats.hidden}
                </span>
              ) : null}
              {node.stats.unauthorized > 0 ? (
                <span className="rounded-full bg-orange-500/15 px-2 py-1 text-2xs font-medium text-orange-700 dark:text-orange-300">
                  401/403: {node.stats.unauthorized}
                </span>
              ) : null}
            </div>
          ) : null}
        </div>
      </CardShell>
    );
  }

  if (kind === "script") {
    const sm = node.script;
    const thirdParty = Boolean(sm?.third_party);
    return (
      <CardShell
        id={id}
        widthClass="w-[268px]"
        selected={selected}
        showTrace={showTrace}
        hasTrace={Boolean(trace && trace.count > 0)}
        direction={direction}
        isLeaf={false}
      >
        <div className="flex items-center gap-2 border-b bg-muted/15 px-2 py-2">
          <DragHandle node={node} />
          <FileCode2 className="size-icon shrink-0 text-teal-500" aria-hidden="true" />
          <span
            className="min-w-0 flex-1 truncate font-mono text-xs font-medium"
            title={node.url || node.title || node.label}
          >
            {node.label}
          </span>
          <AiBadge trace={showTrace ? trace : undefined} />
          {toggleBtn}
        </div>
        <div className="space-y-1 px-3 py-2 text-2xs text-muted-foreground">
          <div className="flex flex-wrap items-center gap-1">
            <span
              className={cn(
                "rounded-full px-2 py-1 text-2xs font-medium",
                thirdParty ? "bg-muted text-muted-foreground" : "bg-teal-500/12 text-teal-700 dark:text-teal-300",
              )}
            >
              {thirdParty ? "第三方CDN" : "主包·本站"}
            </span>
            {sm?.truncated ? (
              <span className="rounded-full bg-amber-500/15 px-2 py-1 text-2xs text-amber-700 dark:text-amber-300">
                截断
              </span>
            ) : null}
            <span className="ml-auto font-mono text-2xs">
              {formatByteSize(sm?.size_bytes ?? node.stats.size_bytes)}
            </span>
          </div>
          <div className="font-mono text-2xs">提取 {sm?.endpoint_count ?? node.stats.endpoints} 条路径</div>
        </div>
      </CardShell>
    );
  }

  // endpoint
  const ep = node.endpoint;
  const methods = ep?.methods ?? [];
  const shownMethods = methods.slice(0, 2);
  const hasTrafficSource = (ep?.sources ?? []).includes("traffic") || (ep?.traffic_ids.length ?? 0) > 0;
  const statusPill = ep?.hidden ? null : statusPillClass(ep?.last_status ?? null, hasTrafficSource);
  const displayPath = node.path || node.label;

  return (
    <CardShell
      id={id}
      widthClass="w-[304px]"
      selected={selected}
      showTrace={showTrace}
      hasTrace={Boolean(trace && trace.count > 0)}
      direction={direction}
      isLeaf={true}
    >
      <div className="flex items-center gap-2 px-2 pt-2 pb-1">
        <DragHandle node={node} />
        <div className="flex min-w-0 flex-1 items-center gap-1" title={node.url || displayPath}>
          {shownMethods.length > 0 ? (
            shownMethods.map((m) => (
              <span
                key={m}
                className={cn(
                  "shrink-0 rounded-full border px-2 py-1 font-mono text-2xs font-semibold leading-4",
                  methodBadgeColor(m),
                )}
              >
                {m}
              </span>
            ))
          ) : (
            <span className="shrink-0 rounded-full border bg-muted px-2 py-1 font-mono text-2xs leading-4 text-muted-foreground">
              ?
            </span>
          )}
          <span className="min-w-0 flex-1 truncate font-mono text-xs font-medium text-foreground">{displayPath}</span>
        </div>
        <AiBadge trace={showTrace ? trace : undefined} />
      </div>
      <div className="flex flex-wrap items-center gap-1 px-3 pb-2 pl-8 text-2xs">
        {ep?.hidden ? (
          <span className="rounded-full bg-purple-500/12 px-2 py-1 font-medium text-purple-700 dark:text-purple-300">
            仅JS · 未请求
          </span>
        ) : statusPill ? (
          <span className={cn("rounded-full px-2 py-1 font-medium tabular-nums", statusPill.cls)}>
            {statusPill.text}
          </span>
        ) : null}
        {ep?.cross_origin ? (
          <span className="rounded-full bg-blue-500/12 px-2 py-1 font-medium text-blue-700 dark:text-blue-300">
            跨域
          </span>
        ) : null}
        {ep?.confidence === "callsite" ? (
          <span className="rounded-full bg-indigo-500/10 px-2 py-1 text-indigo-700 dark:text-indigo-300">调用点</span>
        ) : null}
        {ep?.asset ? <span className="rounded-full bg-muted px-2 py-1 text-muted-foreground">静态资源</span> : null}
        {ep && ep.query_keys.length > 0 ? (
          <span className="truncate font-mono text-2xs text-muted-foreground" title={ep.query_keys.join(", ")}>
            ?{ep.query_keys.slice(0, 3).join(",")}
            {ep.query_keys.length > 3 ? "…" : ""}
          </span>
        ) : null}
      </div>
    </CardShell>
  );
}

const nodeTypes = {
  browser: SitemapCardNode,
  site: SitemapCardNode,
  script: SitemapCardNode,
  endpoint: SitemapCardNode,
  loadMore: SitemapCardNode,
};

const MINIMAP_COLORS_LIGHT: Record<string, string> = {
  browser: "#0ea5e9",
  site: "#10b981",
  script: "#14b8a6",
  endpoint: "#8b5cf6",
  other: "#94a3b8",
};

// 深色主题下提高明度，避免缩略图节点在暗底上发闷。
const MINIMAP_COLORS_DARK: Record<string, string> = {
  browser: "#38bdf8",
  site: "#34d399",
  script: "#2dd4bf",
  endpoint: "#a78bfa",
  other: "#cbd5e1",
};

function minimapNodeColor(n: Node, dark: boolean): string {
  const kind = typeof n.data?.kind === "string" ? n.data.kind : "";
  const palette = dark ? MINIMAP_COLORS_DARK : MINIMAP_COLORS_LIGHT;
  return palette[kind] ?? palette.other;
}

function nextNodesChanged(prev: SitemapFlowNode[], next: SitemapFlowNode[]): boolean {
  if (prev.length !== next.length) return true;
  for (let i = 0; i < next.length; i += 1) {
    if (prev[i]?.id !== next[i]?.id) return true;
  }
  return false;
}

class SitemapCanvasBoundary extends React.Component<{ children: React.ReactNode }, { error: Error | null }> {
  state: { error: Error | null } = { error: null };

  static getDerivedStateFromError(error: Error): { error: Error } {
    return { error };
  }

  componentDidCatch(error: Error) {
    console.error("sitemap canvas render error", error);
  }

  render() {
    if (this.state.error) {
      return (
        <div
          data-testid="sitemap-canvas-error"
          className="flex h-full w-full flex-col items-center justify-center gap-2 p-4 text-center text-xs text-muted-foreground"
        >
          <div className="font-medium text-foreground">路径画布渲染出错</div>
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

function SitemapCanvasInner(props: SitemapCanvasProps) {
  const { fitView } = useReactFlow<SitemapFlowNode>();
  const { resolvedTheme } = useTheme();
  const minimapColor = React.useCallback((n: Node) => minimapNodeColor(n, resolvedTheme === "dark"), [resolvedTheme]);
  const { nodes, fitSignal, fitFocusIds, direction, showAiTrace } = props;
  const lastFitRef = React.useRef<number>(-1);
  const onNodeChangesRef = React.useRef(props.onNodeChanges);
  React.useEffect(() => {
    onNodeChangesRef.current = props.onNodeChanges;
  }, [props.onNodeChanges]);

  // Local React Flow node state: dragging updates only this component (60+ position events/sec),
  // instead of lifting every drag frame into the panel and re-rendering the whole workbench.
  const [flowNodes, setFlowNodes] = React.useState<SitemapFlowNode[]>(props.nodes);
  const draggingIdsRef = React.useRef<Set<string>>(new Set());
  React.useEffect(() => {
    setFlowNodes((prev) => {
      const prevById = new Map(prev.map((n) => [n.id, n]));
      let changed = nextNodesChanged(prev, props.nodes);
      const next = props.nodes.map((incoming) => {
        const old = prevById.get(incoming.id);
        if (!old) {
          changed = true;
          return incoming;
        }
        const keepPosition = draggingIdsRef.current.has(incoming.id);
        const merged: SitemapFlowNode = {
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
  }, [props.nodes]);

  const edges = React.useMemo<Edge[]>(() => {
    const ids = new Set(nodes.map((n) => n.id));
    const now = Date.now();
    const out: Edge[] = [];
    for (const n of nodes) {
      const pid = n.data.treeParentId;
      if (!pid || !ids.has(pid)) continue;
      const tr = showAiTrace ? n.data.trace : undefined;
      const hot = Boolean(tr && now - tr.updatedAt < RECENT_TRACE_MS);
      out.push({
        id: `e_${pid}_${n.id}`,
        source: pid,
        target: n.id,
        animated: hot,
        style: hot ? AI_EDGE_STYLE : DEFAULT_EDGE_STYLE,
      });
    }
    return out;
  }, [nodes, showAiTrace]);

  React.useEffect(() => {
    void direction;
    if (lastFitRef.current === fitSignal) return;
    lastFitRef.current = fitSignal;
    const timer = window.setTimeout(() => {
      const focus = fitFocusIds && fitFocusIds.length > 0 ? fitFocusIds.map((id) => ({ id })) : null;
      if (focus) {
        void fitView({ nodes: focus, padding: 0.22, maxZoom: 0.9, minZoom: 0.12, duration: 260 });
      } else {
        void fitView({ padding: 0.14, maxZoom: 1.05, minZoom: 0.12, duration: 260 });
      }
    }, 60);
    return () => window.clearTimeout(timer);
  }, [fitSignal, fitFocusIds, direction, fitView]);

  const handleNodesChange: OnNodesChange<SitemapFlowNode> = React.useCallback(
    (changes: NodeChangeset<SitemapFlowNode>) => {
      const mapped: SitemapNodeChangeEvent[] = [];
      for (const change of changes.toArray()) {
        if (change.type === "select") {
          mapped.push({ type: "select", id: change.id, selected: change.selected });
        }
      }
      setFlowNodes((prev) => changes.applyTo(prev));
      if (mapped.length > 0) onNodeChangesRef.current(mapped);
    },
    [],
  );

  return (
    <div className="relative h-full w-full" data-testid="sitemap-canvas" data-direction={direction}>
      <ReactFlow<SitemapFlowNode>
        nodes={flowNodes}
        edges={edges}
        nodeTypes={nodeTypes}
        onNodesChange={handleNodesChange}
        onNodeClick={(event, node) => {
          if (node.data.kind === "loadMore") return;
          props.onNodeActivate(node.id, Boolean(event.ctrlKey || event.metaKey));
        }}
        onNodeDragStart={(_event, node, draggedNodes) => {
          const list = draggedNodes && draggedNodes.length > 0 ? draggedNodes : [node];
          for (const n of list) draggingIdsRef.current.add(n.id);
        }}
        onNodeDragStop={(_event, node, draggedNodes) => {
          const list = draggedNodes.length > 0 ? draggedNodes : [node];
          for (const n of list) draggingIdsRef.current.delete(n.id);
          props.onDragStopPositions(list.map((n) => ({ id: n.id, position: { x: n.position.x, y: n.position.y } })));
        }}
        onPaneClick={() => props.onPaneActivate()}
        multiSelectionKeyCode={["Control", "Meta"]}
        selectionKeyCode="Shift"
        deleteKeyCode={null}
        nodesConnectable={false}
        nodesDraggable={true}
        elementsSelectable={true}
        fitView
        fitViewOptions={FIT_VIEW_OPTIONS}
        minZoom={0.12}
        maxZoom={2.5}
      >
        <Background variant={BackgroundVariant.Dots} gap={20} size={1} />
        <Controls position="bottom-left" showInteractive={false} />
        <MiniMap
          position="bottom-right"
          pannable
          zoomable
          nodeColor={minimapColor}
          bgColor="var(--card)"
          maskColor="color-mix(in oklab, var(--background) 72%, transparent)"
          className="!h-24 !w-36 opacity-85"
        />
      </ReactFlow>
    </div>
  );
}

export function SitemapCanvas(props: SitemapCanvasProps) {
  return (
    <SitemapCanvasBoundary>
      <ReactFlowProvider>
        <SitemapCanvasInner {...props} />
      </ReactFlowProvider>
    </SitemapCanvasBoundary>
  );
}

export default SitemapCanvas;
