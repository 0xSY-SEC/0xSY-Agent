"use client";

import * as React from "react";
import {
  buildTopologyFlowDiagram,
  EDGE_KIND_META,
  EDGE_STATUS_META,
  KIND_META,
  NODE_STATUS_META,
  nodeSubtitle,
  type TopologyEdge,
  type TopologyFlowBone,
  type TopologyFlowChain,
  type TopologyFlowEdgeGroup,
  type TopologyFlowStation,
  type TopologyNode,
  type TopologyNodeKind,
} from "@/lib/topology";
import { cn } from "@/lib/utils";

// Fixed 4px-grid geometry shared by layout and connector SVGs. Station cards grow with their
// label (`STATION_W` is the minimum; `stationWidth` derives the per-column width) so long names
// such as `DC.de1ay.com (10.10.10.10)` are shown in full instead of being truncated.
const STATION_W = 240;
const STATION_MAX_W = 360;
const STATION_H = 56;
const COL_W = 288;
const BONE_W = 256;
const BONE_H = 56;
const BONE_GAP = 8;
const SECTION_LABEL_H = 20;
const ARROW_LR_W = 280;
const ARROW_TB_H = 120;
const TB_SIDE_W = 288;
/** Explicit "fit view" may still zoom out to see the whole diagram. */
const FIT_MIN_ZOOM = 0.35;
const FIT_MAX_ZOOM = 1;
/**
 * Readability floor: card text is `text-xs`/`text-[10px]`, which becomes illegible below ~0.75.
 * Any fit result under this floor is clamped back up and the overflow scrolls instead.
 */
const READABLE_MIN_ZOOM = 0.75;
/** Rough text advance for the station title (`text-xs` semibold) in layout px. */
const STATION_TITLE_CHAR_W = 6.8;
/** Icon badge + gaps + paddings + status badge (fixed chrome around the title). */
const STATION_CHROME_W = 24 + 8 + 8 + 12 + 48 + 8 + 12;

function stationWidth(label: string): number {
  const chars = Array.from(label).reduce((sum, ch) => sum + (ch.charCodeAt(0) > 0x2e7f ? 2 : 1), 0);
  const natural = STATION_CHROME_W + Math.ceil(chars * STATION_TITLE_CHAR_W);
  // Snap to the 8px grid so columns and connectors stay aligned.
  return Math.min(STATION_MAX_W, Math.max(STATION_W, Math.ceil(natural / 8) * 8));
}

export type TopologyFlowDirection = "LR" | "TB";

export interface TopologyFlowDiagramProps {
  /** Flow-base nodes (domain/network/isolated already removed by `filterFlowTopology`). */
  nodes: TopologyNode[];
  /** Flow-base edges. */
  edges: TopologyEdge[];
  direction: TopologyFlowDirection;
  hiddenKinds: TopologyNodeKind[];
  query: string;
  matchedIds: ReadonlySet<string>;
  selectedNodeId: string | null;
  /** Incremented when the user explicitly clicks "fit view". */
  fitSignal: number;
  /** Incremented when the layout/direction/session changes or "reset layout" is clicked. */
  resetSignal: number;
  onNodeClick: (nodeId: string) => void;
  onPaneClick: () => void;
}

interface FlowColumn {
  station: TopologyFlowStation;
  incoming: TopologyFlowBone[];
  outgoing: TopologyFlowBone[];
}

interface VisibleChain {
  chain: TopologyFlowChain;
  columns: FlowColumn[];
  arrowByPair: Map<string, TopologyFlowChain["arrows"][number]>;
}

function bonesContentHeight(count: number): number {
  if (count <= 0) return 0;
  return SECTION_LABEL_H + count * BONE_H + (count - 1) * BONE_GAP;
}

function boneCenterY(index: number): number {
  return SECTION_LABEL_H + BONE_H / 2 + index * (BONE_H + BONE_GAP);
}

function groupLineStyle(group: TopologyFlowEdgeGroup) {
  const kindMeta = EDGE_KIND_META[group.kind] ?? EDGE_KIND_META.other;
  const statusMeta = EDGE_STATUS_META[group.status] ?? EDGE_STATUS_META.confirmed;
  return {
    color: statusMeta.color ?? kindMeta.stroke,
    dash: statusMeta.dash ?? (kindMeta.dashed ? (kindMeta.dash ?? "5 4") : undefined),
    opacity: statusMeta.opacity,
    width: group.kind === "attack" ? 2.5 : 2,
  };
}

function activateOnKeyDown(event: React.KeyboardEvent<HTMLElement>, nodeId: string, onNodeClick: (id: string) => void) {
  if (event.key !== "Enter" && event.key !== " ") return;
  event.preventDefault();
  event.stopPropagation();
  onNodeClick(nodeId);
}

function FlowStationCard({
  node,
  index,
  width,
  incomingCount,
  outgoingCount,
  selected,
  dimmed,
  onNodeClick,
}: {
  node: TopologyNode;
  index: number;
  width: number;
  incomingCount: number;
  outgoingCount: number;
  selected: boolean;
  dimmed: boolean;
  onNodeClick: (nodeId: string) => void;
}) {
  const meta = KIND_META[node.kind] ?? KIND_META.other;
  const statusMeta = NODE_STATUS_META[node.status];
  const Icon = meta.icon;
  const subtitle = nodeSubtitle(node);
  return (
    // biome-ignore lint/a11y/useSemanticElements: diagram card is a positioned node; native button would fight layout/click semantics
    <div
      data-testid="topology-flow-station"
      data-node-id={node.id}
      data-kind={node.kind}
      data-status={node.status}
      data-station-index={index}
      role="button"
      tabIndex={0}
      aria-label={`站点 ${index + 1}：${node.label}，类型 ${meta.label}，状态 ${statusMeta.label}，打入 ${incomingCount} 条关系，产出 ${outgoingCount} 条关系`}
      title={`${node.label}\n${meta.label} · ${statusMeta.label}${subtitle ? ` · ${subtitle}` : ""}\n打入 ${incomingCount} 条 · 产出 ${outgoingCount} 条`}
      onClick={(event) => {
        event.stopPropagation();
        onNodeClick(node.id);
      }}
      onKeyDown={(event) => activateOnKeyDown(event, node.id, onNodeClick)}
      style={{ width, height: STATION_H }}
      className={cn(
        "relative shrink-0 cursor-pointer rounded-lg border-2 bg-background text-foreground shadow-sm transition-[box-shadow,opacity,border-color] hover:shadow-md focus-visible:ring-2 focus-visible:ring-primary/60 focus-visible:outline-none",
        selected ? "border-primary ring-2 ring-primary/40" : "border-border",
        dimmed && "opacity-25 saturate-50",
      )}
    >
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
            <span
              className={cn("shrink-0 rounded-full px-2 py-1 text-[9px] leading-none font-medium", statusMeta.badge)}
            >
              {statusMeta.label}
            </span>
          </div>
          <div className="mt-1 flex min-w-0 items-center gap-1 text-[10px] leading-none text-muted-foreground">
            <span className={cn("shrink-0 font-medium", meta.accent)}>{meta.label}</span>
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

function FlowBoneCard({
  bone,
  selected,
  dimmed,
  onNodeClick,
}: {
  bone: TopologyFlowBone;
  selected: boolean;
  dimmed: boolean;
  onNodeClick: (nodeId: string) => void;
}) {
  const { node, group } = bone;
  const meta = KIND_META[node.kind] ?? KIND_META.other;
  const statusMeta = NODE_STATUS_META[node.status];
  const Icon = meta.icon;
  const edgeKindMeta = EDGE_KIND_META[group.kind] ?? EDGE_KIND_META.other;
  const edgeStatusMeta = EDGE_STATUS_META[group.status] ?? EDGE_STATUS_META.confirmed;
  const roleLabel = bone.role === "in" ? "打入手段" : "产出后续";
  return (
    // biome-ignore lint/a11y/useSemanticElements: diagram card is a positioned node; native button would fight layout/click semantics
    <div
      data-testid="topology-flow-bone"
      data-node-id={node.id}
      data-direction={bone.role}
      data-kind={node.kind}
      data-status={node.status}
      data-branch={bone.isBranchStation ? "true" : undefined}
      role="button"
      tabIndex={0}
      aria-label={`${roleLabel}：${node.label}，类型 ${meta.label}，状态 ${statusMeta.label}，关系 ${edgeKindMeta.label} ${edgeStatusMeta.label} ${group.label}`}
      title={`${node.label}\n${meta.label} · ${statusMeta.label}\n${edgeKindMeta.label} · ${edgeStatusMeta.label}${group.label ? ` · ${group.label}` : ""}\n\n${group.tooltip}`}
      onClick={(event) => {
        event.stopPropagation();
        onNodeClick(node.id);
      }}
      onKeyDown={(event) => activateOnKeyDown(event, node.id, onNodeClick)}
      style={{ width: BONE_W, height: BONE_H }}
      className={cn(
        "relative flex cursor-pointer items-center rounded-lg border bg-background px-3 text-foreground shadow-sm transition-[box-shadow,opacity,border-color] hover:shadow-md focus-visible:ring-2 focus-visible:ring-primary/60 focus-visible:outline-none",
        selected ? "border-primary ring-2 ring-primary/40" : "border-border",
        dimmed && "opacity-25 saturate-50",
      )}
    >
      <div className={cn("absolute inset-y-0 left-0 w-1 rounded-l-lg", meta.bar)} aria-hidden="true" />
      <div className="flex w-full min-w-0 items-center gap-2">
        <span className={cn("flex size-icon-md shrink-0 items-center justify-center rounded-md border", meta.badge)}>
          <Icon className="size-icon" aria-hidden="true" />
        </span>
        <div className="min-w-0 flex-1">
          <div className="flex min-w-0 items-center gap-1">
            <span className="min-w-0 flex-1 truncate text-[11px] leading-4 font-semibold" title={node.label}>
              {node.label}
            </span>
            {group.edgeCount > 1 ? (
              <span className="shrink-0 rounded-sm bg-muted px-1 text-[9px] leading-4 text-muted-foreground tabular-nums">
                ×{group.edgeCount}
              </span>
            ) : null}
          </div>
          <div className="flex min-w-0 items-center gap-1 text-[10px] leading-4 text-muted-foreground">
            <span className={cn("shrink-0 font-medium", meta.accent)}>{meta.label}</span>
            <span aria-hidden="true">·</span>
            <span className="shrink-0">{statusMeta.label}</span>
          </div>
          <div className="flex min-w-0 items-center gap-1 text-[10px] leading-4">
            <span
              className="size-2 shrink-0 rounded-full"
              style={{ backgroundColor: edgeStatusMeta.color ?? edgeKindMeta.stroke }}
              aria-hidden="true"
            />
            <span className="shrink-0 text-muted-foreground">
              {edgeKindMeta.label} · {edgeStatusMeta.label}
            </span>
            {group.label ? (
              <>
                <span className="text-muted-foreground/70" aria-hidden="true">
                  ·
                </span>
                <span className="min-w-0 truncate text-foreground/85" title={group.label}>
                  {group.label}
                </span>
              </>
            ) : null}
          </div>
        </div>
      </div>
    </div>
  );
}

function FlowArrowCaption({
  arrow,
  highlighted,
  className,
}: {
  arrow: TopologyFlowChain["arrows"][number];
  highlighted: boolean;
  className?: string;
}) {
  const { group } = arrow;
  const kindMeta = EDGE_KIND_META[group.kind] ?? EDGE_KIND_META.other;
  const statusMeta = EDGE_STATUS_META[group.status] ?? EDGE_STATUS_META.confirmed;
  const accent = statusMeta.color ?? kindMeta.stroke;
  const secondary = group.otherLabels.slice(0, 2);
  const hiddenCount = group.otherLabels.length - secondary.length;
  return (
    <div
      data-testid="topology-flow-arrow-label"
      data-from={arrow.from}
      data-to={arrow.to}
      title={group.tooltip}
      style={{ borderColor: accent }}
      className={cn(
        "pointer-events-auto rounded-md border bg-background px-2 py-1 text-center shadow-sm",
        highlighted && "ring-2 ring-primary/40",
        className,
      )}
    >
      <div className="flex items-center justify-center gap-1 text-[10px] leading-4 text-muted-foreground">
        <span className="size-2 shrink-0 rounded-full" style={{ backgroundColor: accent }} aria-hidden="true" />
        <span className="font-medium">
          {kindMeta.label} · {statusMeta.label}
        </span>
        {group.edgeCount > 1 ? (
          <span className="shrink-0 rounded-sm bg-muted px-1 text-[9px] leading-4 tabular-nums">
            ×{group.edgeCount}
          </span>
        ) : null}
      </div>
      <div className="mt-1 line-clamp-2 break-words text-[11px] leading-4 font-medium text-foreground">
        {group.label}
      </div>
      {secondary.length > 0 ? (
        <div className="mt-1 space-y-1 border-t border-border/60 pt-1">
          {secondary.map((label) => (
            <div key={label} className="truncate text-[10px] leading-4 text-muted-foreground" title={label}>
              {label}
            </div>
          ))}
          {hiddenCount > 0 ? (
            <div className="text-[10px] leading-4 text-muted-foreground">+{hiddenCount} 条关系</div>
          ) : null}
        </div>
      ) : null}
    </div>
  );
}

interface BoneTreeProps {
  boneRole: "in" | "out";
  bones: TopologyFlowBone[];
  selectedNodeId: string | null;
  queryActive: boolean;
  matchedIds: ReadonlySet<string>;
  onNodeClick: (nodeId: string) => void;
}

function LrBoneTree({ boneRole, bones, selectedNodeId, queryActive, matchedIds, onNodeClick }: BoneTreeProps) {
  if (bones.length === 0) return null;
  const contentHeight = bonesContentHeight(bones.length);
  const lastCenter = boneCenterY(bones.length - 1);
  return (
    <div className="relative w-full" style={{ height: contentHeight }}>
      <div className="absolute top-0 left-6 text-[10px] leading-4 font-medium text-muted-foreground">
        {boneRole === "in" ? `打入手段 · ${bones.length}` : `产出 / 后续 · ${bones.length}`}
      </div>
      {bones.map((bone, index) => (
        <div
          key={bone.key}
          className="absolute"
          style={{ left: 24, top: SECTION_LABEL_H + index * (BONE_H + BONE_GAP) }}
        >
          <FlowBoneCard
            bone={bone}
            selected={selectedNodeId === bone.node.id}
            dimmed={queryActive && !matchedIds.has(bone.node.id)}
            onNodeClick={onNodeClick}
          />
        </div>
      ))}
      <svg
        className="pointer-events-none absolute top-0 left-0 overflow-visible"
        width={COL_W}
        height={contentHeight}
        aria-hidden="true"
      >
        {boneRole === "in" ? (
          <path
            d={`M 12 ${boneCenterY(0)} V ${contentHeight} H 36`}
            fill="none"
            stroke="currentColor"
            strokeWidth={2}
            className="text-muted-foreground/45"
          />
        ) : (
          <path
            d={`M 36 0 H 12 V ${lastCenter}`}
            fill="none"
            stroke="currentColor"
            strokeWidth={2}
            className="text-muted-foreground/45"
          />
        )}
        {bones.map((bone, index) => {
          const line = groupLineStyle(bone.group);
          const dimmed = queryActive && !matchedIds.has(bone.node.id);
          return (
            <line
              key={bone.key}
              x1={12}
              y1={boneCenterY(index)}
              x2={24}
              y2={boneCenterY(index)}
              stroke={line.color}
              strokeWidth={selectedNodeId === bone.node.id ? Math.max(2.5, line.width) : line.width}
              strokeDasharray={line.dash}
              opacity={dimmed ? 0.25 : line.opacity}
            />
          );
        })}
      </svg>
    </div>
  );
}

function TbBoneTree({ boneRole, bones, selectedNodeId, queryActive, matchedIds, onNodeClick }: BoneTreeProps) {
  if (bones.length === 0) return null;
  const contentHeight = bonesContentHeight(bones.length);
  const lastCenter = boneCenterY(bones.length - 1);
  const isIncoming = boneRole === "in";
  const cardLeft = isIncoming ? 0 : 32;
  const railX = isIncoming ? 268 : 20;
  const stubFrom = isIncoming ? 256 : 20;
  const stubTo = isIncoming ? 268 : 32;
  return (
    <div className="relative" style={{ width: TB_SIDE_W, height: contentHeight }}>
      <div
        className="absolute top-0 text-[10px] leading-4 font-medium text-muted-foreground"
        style={{ left: cardLeft }}
      >
        {isIncoming ? `打入手段 · ${bones.length}` : `产出 / 后续 · ${bones.length}`}
      </div>
      {bones.map((bone, index) => (
        <div
          key={bone.key}
          className="absolute"
          style={{ left: cardLeft, top: SECTION_LABEL_H + index * (BONE_H + BONE_GAP) }}
        >
          <FlowBoneCard
            bone={bone}
            selected={selectedNodeId === bone.node.id}
            dimmed={queryActive && !matchedIds.has(bone.node.id)}
            onNodeClick={onNodeClick}
          />
        </div>
      ))}
      <svg
        className="pointer-events-none absolute top-0 left-0 overflow-visible"
        width={TB_SIDE_W}
        height={contentHeight}
        aria-hidden="true"
      >
        {isIncoming ? (
          <path
            d={`M ${railX} ${lastCenter} V 28 H ${TB_SIDE_W}`}
            fill="none"
            stroke="currentColor"
            strokeWidth={2}
            className="text-muted-foreground/45"
          />
        ) : (
          <path
            d={`M 0 28 H ${railX} V ${lastCenter}`}
            fill="none"
            stroke="currentColor"
            strokeWidth={2}
            className="text-muted-foreground/45"
          />
        )}
        {bones.map((bone, index) => {
          const line = groupLineStyle(bone.group);
          const dimmed = queryActive && !matchedIds.has(bone.node.id);
          return (
            <line
              key={bone.key}
              x1={stubFrom}
              y1={boneCenterY(index)}
              x2={stubTo}
              y2={boneCenterY(index)}
              stroke={line.color}
              strokeWidth={selectedNodeId === bone.node.id ? Math.max(2.5, line.width) : line.width}
              strokeDasharray={line.dash}
              opacity={dimmed ? 0.25 : line.opacity}
            />
          );
        })}
      </svg>
    </div>
  );
}

function FlowChainHeader({
  chain,
  columns,
  index,
}: {
  chain: TopologyFlowChain;
  columns: FlowColumn[];
  index: number;
}) {
  const path = columns.map((column) => column.station.node.label).join(" → ");
  return (
    <div
      data-testid="topology-flow-chain-title"
      data-chain-id={chain.id}
      className="flex min-w-0 flex-wrap items-center gap-2 text-[11px] leading-4 text-muted-foreground"
    >
      <span className="shrink-0 rounded-sm border bg-muted/40 px-2 py-1 text-[10px] font-medium text-foreground/80">
        流程 {index + 1}
      </span>
      <span className="min-w-0 break-words">{path}</span>
    </div>
  );
}

interface ChainRenderProps {
  entry: VisibleChain;
  index: number;
  selectedNodeId: string | null;
  queryActive: boolean;
  matchedIds: ReadonlySet<string>;
  onNodeClick: (nodeId: string) => void;
}

function LrChain({ entry, index, selectedNodeId, queryActive, matchedIds, onNodeClick }: ChainRenderProps) {
  const { chain, columns, arrowByPair } = entry;
  const maxIncoming = Math.max(0, ...columns.map((column) => bonesContentHeight(column.incoming.length)));
  const maxOutgoing = Math.max(0, ...columns.map((column) => bonesContentHeight(column.outgoing.length)));
  // Column width follows the widest station label in this chain (min 240 / max 360) so long names
  // are not truncated; one shared width keeps the spine straight in both directions.
  const stationW = Math.max(...columns.map((column) => stationWidth(column.station.node.label)));
  const columnWidths = columns.map(() => Math.max(COL_W, stationW + 48));
  const width = columnWidths.reduce((sum, value) => sum + value, 0) + Math.max(0, columns.length - 1) * ARROW_LR_W;
  const selectionActive = selectedNodeId !== null;
  return (
    <section
      data-testid="topology-flow-chain"
      data-chain-id={chain.id}
      className="flex flex-col gap-2"
      style={{ width }}
    >
      <FlowChainHeader chain={chain} columns={columns} index={index} />
      <div className="flex items-start">
        {columns.map((column, columnIndex) => {
          const previous = columnIndex > 0 ? columns[columnIndex - 1] : undefined;
          const arrow = previous
            ? arrowByPair.get(`${previous.station.node.id}\u0000${column.station.node.id}`)
            : undefined;
          const stationNode = column.station.node;
          return (
            <React.Fragment key={stationNode.id}>
              {previous ? (
                arrow ? (
                  <LrArrow
                    arrow={arrow}
                    offsetTop={maxIncoming}
                    selectedNodeId={selectedNodeId}
                    queryActive={queryActive}
                    matchedIds={matchedIds}
                    selectionActive={selectionActive}
                  />
                ) : (
                  <div
                    data-testid="topology-flow-arrow-gap"
                    className="relative shrink-0"
                    style={{ width: ARROW_LR_W, height: STATION_H, marginTop: maxIncoming }}
                    aria-hidden="true"
                  >
                    <div className="absolute top-1/2 right-0 left-0 border-t-2 border-dashed border-border" />
                  </div>
                )
              ) : null}
              <div className="flex shrink-0 flex-col" style={{ width: columnWidths[columnIndex] }}>
                {maxIncoming > 0 ? (
                  <div className="relative w-full" style={{ height: maxIncoming }}>
                    {column.incoming.length > 0 ? (
                      <div
                        className="absolute bottom-0 left-0 w-full"
                        style={{ height: bonesContentHeight(column.incoming.length) }}
                      >
                        <LrBoneTree
                          boneRole="in"
                          bones={column.incoming}
                          selectedNodeId={selectedNodeId}
                          queryActive={queryActive}
                          matchedIds={matchedIds}
                          onNodeClick={onNodeClick}
                        />
                      </div>
                    ) : null}
                  </div>
                ) : null}
                {/* Station stays left-aligned at the bone-tree rail (24px) so the tree bus meets the card edge. */}
                <div className="ml-6 flex shrink-0">
                  <FlowStationCard
                    node={stationNode}
                    index={columnIndex}
                    width={stationW}
                    incomingCount={column.incoming.length}
                    outgoingCount={column.outgoing.length}
                    selected={selectedNodeId === stationNode.id}
                    dimmed={queryActive && !matchedIds.has(stationNode.id)}
                    onNodeClick={onNodeClick}
                  />
                </div>
                {maxOutgoing > 0 ? (
                  <div className="relative w-full" style={{ height: maxOutgoing }}>
                    {column.outgoing.length > 0 ? (
                      <div
                        className="absolute top-0 left-0 w-full"
                        style={{ height: bonesContentHeight(column.outgoing.length) }}
                      >
                        <LrBoneTree
                          boneRole="out"
                          bones={column.outgoing}
                          selectedNodeId={selectedNodeId}
                          queryActive={queryActive}
                          matchedIds={matchedIds}
                          onNodeClick={onNodeClick}
                        />
                      </div>
                    ) : null}
                  </div>
                ) : null}
              </div>
            </React.Fragment>
          );
        })}
      </div>
    </section>
  );
}

function LrArrow({
  arrow,
  offsetTop,
  selectedNodeId,
  queryActive,
  matchedIds,
  selectionActive,
}: {
  arrow: TopologyFlowChain["arrows"][number];
  offsetTop: number;
  selectedNodeId: string | null;
  queryActive: boolean;
  matchedIds: ReadonlySet<string>;
  selectionActive: boolean;
}) {
  const { group } = arrow;
  const line = groupLineStyle(group);
  const searchDimmed = queryActive && (!matchedIds.has(arrow.from) || !matchedIds.has(arrow.to));
  const highlighted = selectionActive && (arrow.from === selectedNodeId || arrow.to === selectedNodeId);
  const svgWidth = ARROW_LR_W + 48;
  const lineEnd = svgWidth - 12;
  const midY = STATION_H / 2;
  return (
    <div
      data-testid="topology-flow-arrow"
      data-from={arrow.from}
      data-to={arrow.to}
      data-edge-key={group.key}
      className={cn("relative shrink-0", searchDimmed && "opacity-25 saturate-50")}
      style={{ width: ARROW_LR_W, height: STATION_H, marginTop: offsetTop }}
    >
      <svg
        className="pointer-events-none absolute top-0 overflow-visible"
        style={{ left: -24 }}
        width={svgWidth}
        height={STATION_H}
        aria-hidden="true"
      >
        <line
          x1={0}
          y1={midY}
          x2={lineEnd}
          y2={midY}
          stroke={line.color}
          strokeWidth={line.width}
          strokeDasharray={line.dash}
          opacity={line.opacity}
        />
        <polygon
          points={`${lineEnd - 2},${midY - 6} ${svgWidth},${midY} ${lineEnd - 2},${midY + 6}`}
          fill={line.color}
          opacity={line.opacity}
        />
      </svg>
      <FlowArrowCaption
        arrow={arrow}
        highlighted={highlighted}
        className="absolute top-1/2 left-1/2 w-[240px] -translate-x-1/2 -translate-y-1/2"
      />
    </div>
  );
}

function TbChain({ entry, index, selectedNodeId, queryActive, matchedIds, onNodeClick }: ChainRenderProps) {
  const { chain, columns, arrowByPair } = entry;
  const selectionActive = selectedNodeId !== null;
  // Same chain-wide station width as LR so long labels are shown in full and the spine stays straight.
  const stationW = Math.max(...columns.map((column) => stationWidth(column.station.node.label)));
  const rowW = TB_SIDE_W + stationW + TB_SIDE_W;
  return (
    <section
      data-testid="topology-flow-chain"
      data-chain-id={chain.id}
      className="flex flex-col"
      style={{ width: rowW }}
    >
      <div className="pb-1">
        <FlowChainHeader chain={chain} columns={columns} index={index} />
      </div>
      {columns.map((column, columnIndex) => {
        const stationNode = column.station.node;
        const next = columnIndex < columns.length - 1 ? columns[columnIndex + 1] : undefined;
        const arrow = next ? arrowByPair.get(`${stationNode.id}\u0000${next.station.node.id}`) : undefined;
        const incomingHeight = bonesContentHeight(column.incoming.length);
        const outgoingHeight = bonesContentHeight(column.outgoing.length);
        const rowHeight = Math.max(STATION_H, incomingHeight, outgoingHeight);
        return (
          <React.Fragment key={stationNode.id}>
            <div className="flex items-start" style={{ width: rowW, height: rowHeight }}>
              <div className="shrink-0" style={{ width: TB_SIDE_W }}>
                <TbBoneTree
                  boneRole="in"
                  bones={column.incoming}
                  selectedNodeId={selectedNodeId}
                  queryActive={queryActive}
                  matchedIds={matchedIds}
                  onNodeClick={onNodeClick}
                />
              </div>
              <div className="shrink-0" style={{ width: stationW }}>
                <FlowStationCard
                  node={stationNode}
                  index={columnIndex}
                  width={stationW}
                  incomingCount={column.incoming.length}
                  outgoingCount={column.outgoing.length}
                  selected={selectedNodeId === stationNode.id}
                  dimmed={queryActive && !matchedIds.has(stationNode.id)}
                  onNodeClick={onNodeClick}
                />
              </div>
              <div className="shrink-0" style={{ width: TB_SIDE_W }}>
                <TbBoneTree
                  boneRole="out"
                  bones={column.outgoing}
                  selectedNodeId={selectedNodeId}
                  queryActive={queryActive}
                  matchedIds={matchedIds}
                  onNodeClick={onNodeClick}
                />
              </div>
            </div>
            {next ? (
              arrow ? (
                <TbArrow
                  arrow={arrow}
                  rowHeight={rowHeight}
                  stationW={stationW}
                  selectedNodeId={selectedNodeId}
                  queryActive={queryActive}
                  matchedIds={matchedIds}
                  selectionActive={selectionActive}
                />
              ) : (
                <div
                  data-testid="topology-flow-arrow-gap"
                  className="relative"
                  style={{ width: rowW, height: ARROW_TB_H }}
                  aria-hidden="true"
                >
                  <div
                    className="absolute top-0 bottom-0 border-l-2 border-dashed border-border"
                    style={{ left: TB_SIDE_W + stationW / 2 }}
                  />
                </div>
              )
            ) : null}
          </React.Fragment>
        );
      })}
    </section>
  );
}

function TbArrow({
  arrow,
  rowHeight,
  stationW,
  selectedNodeId,
  queryActive,
  matchedIds,
  selectionActive,
}: {
  arrow: TopologyFlowChain["arrows"][number];
  rowHeight: number;
  /** Chain-wide station card width (keeps the arrow centered under the card). */
  stationW: number;
  selectedNodeId: string | null;
  queryActive: boolean;
  matchedIds: ReadonlySet<string>;
  selectionActive: boolean;
}) {
  const { group } = arrow;
  const line = groupLineStyle(group);
  const searchDimmed = queryActive && (!matchedIds.has(arrow.from) || !matchedIds.has(arrow.to));
  const highlighted = selectionActive && (arrow.from === selectedNodeId || arrow.to === selectedNodeId);
  const centerX = TB_SIDE_W + stationW / 2;
  const offsetTop = STATION_H - rowHeight;
  const svgHeight = rowHeight - STATION_H + ARROW_TB_H;
  const lineEnd = svgHeight - 12;
  return (
    <div
      data-testid="topology-flow-arrow"
      data-from={arrow.from}
      data-to={arrow.to}
      data-edge-key={group.key}
      className={cn("relative", searchDimmed && "opacity-25 saturate-50")}
      style={{ width: TB_SIDE_W + stationW + TB_SIDE_W, height: ARROW_TB_H }}
    >
      <svg
        className="pointer-events-none absolute overflow-visible"
        style={{ top: offsetTop, left: 0 }}
        width={TB_SIDE_W + stationW + TB_SIDE_W}
        height={svgHeight}
        aria-hidden="true"
      >
        <line
          x1={centerX}
          y1={0}
          x2={centerX}
          y2={lineEnd}
          stroke={line.color}
          strokeWidth={line.width}
          strokeDasharray={line.dash}
          opacity={line.opacity}
        />
        <polygon
          points={`${centerX - 6},${lineEnd - 2} ${centerX},${svgHeight} ${centerX + 6},${lineEnd - 2}`}
          fill={line.color}
          opacity={line.opacity}
        />
      </svg>
      <FlowArrowCaption
        arrow={arrow}
        highlighted={highlighted}
        className="absolute top-1/2 left-1/2 w-[280px] -translate-x-1/2 -translate-y-1/2"
      />
    </div>
  );
}

export function TopologyFlowDiagram({
  nodes,
  edges,
  direction,
  hiddenKinds,
  query,
  matchedIds,
  selectedNodeId,
  fitSignal,
  resetSignal,
  onNodeClick,
  onPaneClick,
}: TopologyFlowDiagramProps) {
  const diagram = React.useMemo(() => buildTopologyFlowDiagram({ nodes, edges }), [nodes, edges]);
  const hiddenKindSet = React.useMemo(() => new Set(hiddenKinds), [hiddenKinds]);
  const queryActive = query.trim().length > 0;

  const visibleChains = React.useMemo<VisibleChain[]>(() => {
    const out: VisibleChain[] = [];
    for (const chain of diagram.chains) {
      const columns: FlowColumn[] = [];
      for (const station of chain.stations) {
        if (hiddenKindSet.has(station.node.kind)) continue;
        columns.push({
          station,
          incoming: station.incoming.filter((bone) => !hiddenKindSet.has(bone.node.kind)),
          outgoing: station.outgoing.filter((bone) => !hiddenKindSet.has(bone.node.kind)),
        });
      }
      if (columns.length === 0) continue;
      const visibleStationIds = new Set(columns.map((column) => column.station.node.id));
      const arrowByPair = new Map<string, TopologyFlowChain["arrows"][number]>();
      for (const arrow of chain.arrows) {
        if (!visibleStationIds.has(arrow.from) || !visibleStationIds.has(arrow.to)) continue;
        arrowByPair.set(`${arrow.from}\u0000${arrow.to}`, arrow);
      }
      out.push({ chain, columns, arrowByPair });
    }
    return out;
  }, [diagram, hiddenKindSet]);

  const viewportRef = React.useRef<HTMLDivElement>(null);
  const contentRef = React.useRef<HTMLDivElement>(null);
  const [zoom, setZoom] = React.useState(1);
  const [contentSize, setContentSize] = React.useState({ width: 0, height: 0 });
  const fitActiveRef = React.useRef(false);
  const lastResetSignalRef = React.useRef(resetSignal);
  // `null` so the first mount always performs the initial fit, even when the parent bumps the
  // fit signal in the same render that mounts the diagram.
  const lastFitSignalRef = React.useRef<number | null>(null);

  // Track the unscaled content box so the scroll sizer matches the CSS-scaled diagram.
  React.useEffect(() => {
    const element = contentRef.current;
    if (!element) return;
    const update = () => {
      const width = element.offsetWidth;
      const height = element.offsetHeight;
      setContentSize((prev) => (prev.width === width && prev.height === height ? prev : { width, height }));
    };
    update();
    if (typeof ResizeObserver === "undefined") return;
    const observer = new ResizeObserver(update);
    observer.observe(element);
    return () => observer.disconnect();
  }, []);

  // Fit-to-view. `floor` is the lowest zoom allowed: an explicit "fit view" click may zoom out to
  // FIT_MIN_ZOOM for a whole-diagram overview; automatic re-fits (viewport resize after a fit)
  // keep the readable floor so card text never shrinks to ~half size on its own.
  const applyFit = React.useCallback((floor: number = READABLE_MIN_ZOOM) => {
    const viewport = viewportRef.current;
    const content = contentRef.current;
    if (!viewport || !content) return;
    const contentWidth = content.offsetWidth;
    const contentHeight = content.offsetHeight;
    const viewportWidth = viewport.clientWidth;
    const viewportHeight = viewport.clientHeight;
    if (contentWidth <= 0 || contentHeight <= 0 || viewportWidth <= 0 || viewportHeight <= 0) return;
    const raw = Math.min(viewportWidth / contentWidth, viewportHeight / contentHeight);
    const next = Math.max(Math.min(floor, FIT_MAX_ZOOM), Math.min(FIT_MAX_ZOOM, Math.floor(raw * 100) / 100));
    fitActiveRef.current = true;
    setZoom(next);
    viewport.scrollTo({ left: 0, top: 0 });
  }, []);

  const resetViewport = React.useCallback(() => {
    fitActiveRef.current = false;
    setZoom(1);
    viewportRef.current?.scrollTo({ left: 0, top: 0 });
  }, []);

  React.useEffect(() => {
    if (lastResetSignalRef.current === resetSignal) return;
    lastResetSignalRef.current = resetSignal;
    resetViewport();
  }, [resetSignal, resetViewport]);

  React.useEffect(() => {
    if (lastFitSignalRef.current === fitSignal) return;
    lastFitSignalRef.current = fitSignal;
    // Explicit user action: allow the full overview range.
    const frame = window.requestAnimationFrame(() => applyFit(FIT_MIN_ZOOM));
    return () => window.cancelAnimationFrame(frame);
  }, [fitSignal, applyFit]);

  React.useEffect(() => {
    const viewport = viewportRef.current;
    if (!viewport || typeof ResizeObserver === "undefined") return;
    const observer = new ResizeObserver(() => {
      // Automatic re-fit keeps the readable floor.
      if (fitActiveRef.current) applyFit(READABLE_MIN_ZOOM);
    });
    observer.observe(viewport);
    return () => observer.disconnect();
  }, [applyFit]);

  const handleViewportClick = (event: React.MouseEvent<HTMLDivElement>) => {
    const target = event.target as HTMLElement | null;
    if (target?.closest('[data-testid="topology-flow-station"], [data-testid="topology-flow-bone"]')) return;
    onPaneClick();
  };

  return (
    // biome-ignore lint/a11y/noStaticElementInteractions: clicking empty canvas clears selection (mirrors React Flow pane click)
    // biome-ignore lint/a11y/useKeyWithClickEvents: Escape closes the node detail; cards handle Enter/Space themselves
    <div
      ref={viewportRef}
      data-testid="topology-flow-diagram"
      data-direction={direction}
      data-zoom={zoom}
      onClick={handleViewportClick}
      className="relative h-full w-full overflow-auto scrollbar-thin bg-background"
    >
      <div
        className="relative"
        style={{
          width: contentSize.width > 0 ? contentSize.width * zoom : undefined,
          height: contentSize.height > 0 ? contentSize.height * zoom : undefined,
        }}
      >
        <div
          ref={contentRef}
          className="absolute top-0 left-0 inline-flex flex-col gap-4 p-4"
          style={{ transform: `scale(${zoom})`, transformOrigin: "top left" }}
        >
          {visibleChains.length === 0 ? (
            <div
              data-testid="topology-flow-filtered-empty"
              className="w-[280px] rounded-lg border bg-muted/20 p-3 text-xs leading-4 text-muted-foreground"
            >
              当前筛选下没有可展示的流程节点
            </div>
          ) : null}
          {visibleChains.map((entry, index) =>
            direction === "LR" ? (
              <LrChain
                key={entry.chain.id}
                entry={entry}
                index={index}
                selectedNodeId={selectedNodeId}
                queryActive={queryActive}
                matchedIds={matchedIds}
                onNodeClick={onNodeClick}
              />
            ) : (
              <TbChain
                key={entry.chain.id}
                entry={entry}
                index={index}
                selectedNodeId={selectedNodeId}
                queryActive={queryActive}
                matchedIds={matchedIds}
                onNodeClick={onNodeClick}
              />
            ),
          )}
        </div>
      </div>
    </div>
  );
}

export default TopologyFlowDiagram;
