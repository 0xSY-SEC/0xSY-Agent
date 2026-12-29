// Obstacle-aware orthogonal edge routing for the network topology canvas.
//
// The router works in axis-relative coordinates `(u, v)` where `u` is the main layout axis
// (`x` for LR, `y` for TB) and `v` is the cross axis. Nodes are clustered into columns (bands
// along `u`, i.e. layers); the gaps between columns become routing channels. Forward edges leave
// the source's forward side, travel along the column channels and cross intermediate columns only
// through free bands that keep at least `SAFETY_MARGIN` away from every node card, then enter the
// target's back side. Backward/same-column edges wrap around the outside of the graph through
// dedicated outer lanes. Channel lanes and outer lanes are shared via interval coloring so that
// distinct edges never overlap collinearly. All coordinates live in React Flow flow space.

import { TOPOLOGY_NODE_HEIGHT, TOPOLOGY_NODE_WIDTH } from "./topology";

export type TopologyRouteDirection = "LR" | "TB";

export interface TopologyRouteNode {
  id: string;
  x: number;
  y: number;
}

export interface TopologyRouteEdge {
  id: string;
  source: string;
  target: string;
}

export interface TopologyEdgeRoute {
  /** SVG path (`d`) in React Flow coordinates. */
  path: string;
  /** Label anchor in React Flow coordinates (always inside a corridor or free band). */
  labelX: number;
  labelY: number;
}

/** Margin between a port and the node side's corners (4px grid). */
const PORT_MARGIN = 8;
/** Preferred distance between adjacent ports on the same node side. */
const PORT_STEP = 12;
/** Corner rounding radius of the orthogonal polyline. */
const CORNER_RADIUS = 8;
/** Minimum clearance between a routing segment and any non-endpoint node card. */
const SAFETY_MARGIN = 8;
/** Default spacing between distinct lanes in a channel / outer corridor. */
const LANE_STEP = 12;
/** Minimum gap between two collinear segments sharing one channel lane. */
const LANE_CLEARANCE = 8;
/** Minimum centerline spacing for lanes squeezed into an interior free band. */
const INNER_LANE_MIN_GAP = 8;
/** Clearance from the outermost node edge to the first outer band lane. */
const OUTER_BAND_CLEARANCE = 16;
/** Clearance from the global node bounds to the first wrap-around outer lane. */
const OUTER_ROUTE_CLEARANCE = 24;
/** Clearance from the global node bounds to the first outer channel lane. */
const OUTER_CHANNEL_CLEARANCE = 24;
/** Margin kept inside every column gap by channel lanes. */
const GAP_EDGE_MARGIN = 8;
/** Lanes and spacing snap to the 4px grid whenever there is room. */
const GRID = 4;

interface Point {
  u: number;
  v: number;
}

interface NodeGeom {
  id: string;
  u0: number;
  u1: number;
  v0: number;
  v1: number;
  vCenter: number;
  column: number;
}

interface Column {
  u0: number;
  u1: number;
  vMin: number;
  vMax: number;
  nodes: NodeGeom[];
}

interface ChannelSegment {
  edgeId: string;
  v0: number;
  v1: number;
}

interface ChannelAllocation {
  lanes: Map<string, number>;
  laneCount: number;
}

interface BandState {
  minV: number;
  maxV: number;
  interiorLanes: number[];
  usedInterior: Set<number>;
  usedTop: Set<number>;
  usedBottom: Set<number>;
}

type EdgePlan =
  | {
      kind: "forward";
      edgeId: string;
      source: NodeGeom;
      target: NodeGeom;
      sourceColumn: number;
      targetColumn: number;
      sourcePortV: number;
      targetPortV: number;
      /** Channel indices from `sourceColumn + 1` through `targetColumn`. */
      channels: number[];
      /** Free-band `v` coordinate chosen for each crossed intermediate column. */
      bands: Map<number, number>;
    }
  | {
      kind: "outer";
      edgeId: string;
      source: NodeGeom;
      target: NodeGeom;
      sourcePortV: number;
      targetPortV: number;
      afterChannel: number;
      beforeChannel: number;
      outerV: number;
    };

function compareStrings(a: string, b: string): number {
  if (a === b) return 0;
  return a < b ? -1 : 1;
}

function clamp(value: number, min: number, max: number): number {
  if (max < min) return (min + max) / 2;
  return Math.min(max, Math.max(min, value));
}

function toAxes(x: number, y: number, isLr: boolean): Point {
  return isLr ? { u: x, v: y } : { u: y, v: x };
}

function fromAxes(point: Point, isLr: boolean): { x: number; y: number } {
  return isLr ? { x: point.u, y: point.v } : { x: point.v, y: point.u };
}

function buildNodeGeoms(nodes: TopologyRouteNode[], isLr: boolean): Map<string, NodeGeom> {
  const uSize = isLr ? TOPOLOGY_NODE_WIDTH : TOPOLOGY_NODE_HEIGHT;
  const vSize = isLr ? TOPOLOGY_NODE_HEIGHT : TOPOLOGY_NODE_WIDTH;
  const out = new Map<string, NodeGeom>();
  for (const node of nodes) {
    if (out.has(node.id)) continue;
    const { u, v } = toAxes(node.x, node.y, isLr);
    out.set(node.id, {
      id: node.id,
      u0: u,
      u1: u + uSize,
      v0: v,
      v1: v + vSize,
      vCenter: v + vSize / 2,
      column: 0,
    });
  }
  return out;
}

/** Cluster nodes into columns by overlapping `u` intervals (same layer in the auto layout). */
function buildColumns(nodeGeoms: NodeGeom[]): Column[] {
  const sorted = [...nodeGeoms].sort((a, b) => a.u0 - b.u0 || compareStrings(a.id, b.id));
  const columns: Column[] = [];
  for (const node of sorted) {
    const current = columns[columns.length - 1];
    if (current && node.u0 <= current.u1 + 0.001) {
      current.u1 = Math.max(current.u1, node.u1);
      current.vMin = Math.min(current.vMin, node.v0);
      current.vMax = Math.max(current.vMax, node.v1);
      current.nodes.push(node);
    } else {
      columns.push({ u0: node.u0, u1: node.u1, vMin: node.v0, vMax: node.v1, nodes: [node] });
    }
  }
  for (let index = 0; index < columns.length; index += 1) {
    const column = columns[index];
    if (!column) continue;
    for (const node of column.nodes) node.column = index;
  }
  return columns;
}

/**
 * Spread the outgoing edges along each node's forward side and incoming edges along its back side
 * (LR: vertical 56px sides, TB: horizontal 220px sides), ordered by the opposite endpoint so the
 * fan-out does not cross unnecessarily. A single edge stays centered.
 */
function assignPorts(
  edges: TopologyRouteEdge[],
  nodeById: Map<string, NodeGeom>,
  isLr: boolean,
): { sourcePorts: Map<string, number>; targetPorts: Map<string, number> } {
  interface PortJob {
    edgeId: string;
    otherV: number;
  }
  const outGroups = new Map<string, PortJob[]>();
  const inGroups = new Map<string, PortJob[]>();
  for (const edge of edges) {
    const source = nodeById.get(edge.source);
    const target = nodeById.get(edge.target);
    if (!source || !target) continue;
    const outList = outGroups.get(source.id);
    if (outList) outList.push({ edgeId: edge.id, otherV: target.vCenter });
    else outGroups.set(source.id, [{ edgeId: edge.id, otherV: target.vCenter }]);
    const inList = inGroups.get(target.id);
    if (inList) inList.push({ edgeId: edge.id, otherV: source.vCenter });
    else inGroups.set(target.id, [{ edgeId: edge.id, otherV: source.vCenter }]);
  }

  const sideLength = isLr ? TOPOLOGY_NODE_HEIGHT : TOPOLOGY_NODE_WIDTH;
  const usable = sideLength - PORT_MARGIN * 2;
  const sourcePorts = new Map<string, number>();
  const targetPorts = new Map<string, number>();
  const assignGroup = (nodeId: string, jobs: PortJob[], target: Map<string, number>) => {
    const node = nodeById.get(nodeId);
    if (!node) return;
    jobs.sort((a, b) => a.otherV - b.otherV || compareStrings(a.edgeId, b.edgeId));
    const count = jobs.length;
    const spacing = count > 1 ? Math.min(PORT_STEP, usable / (count - 1)) : 0;
    const center = node.v0 + sideLength / 2;
    for (let index = 0; index < count; index += 1) {
      const job = jobs[index];
      if (!job) continue;
      const value = center + (index - (count - 1) / 2) * spacing;
      target.set(job.edgeId, clamp(value, node.v0 + PORT_MARGIN, node.v1 - PORT_MARGIN));
    }
  };
  for (const [nodeId, jobs] of outGroups) assignGroup(nodeId, jobs, sourcePorts);
  for (const [nodeId, jobs] of inGroups) assignGroup(nodeId, jobs, targetPorts);
  return { sourcePorts, targetPorts };
}

/**
 * Precompute free horizontal bands across one column: every lane keeps at least
 * `SAFETY_MARGIN` away from all node cards of that column. Interior bands are split into evenly
 * spaced lanes, while the unbounded top/bottom bands generate staggered lanes on demand.
 */
function buildBandState(column: Column): BandState {
  const blocked = column.nodes
    .map((node) => ({ lo: node.v0 - SAFETY_MARGIN, hi: node.v1 + SAFETY_MARGIN }))
    .sort((a, b) => a.lo - b.lo);
  const merged: Array<{ lo: number; hi: number }> = [];
  for (const interval of blocked) {
    const last = merged[merged.length - 1];
    if (last && interval.lo <= last.hi) last.hi = Math.max(last.hi, interval.hi);
    else merged.push({ ...interval });
  }
  const interiorLanes: number[] = [];
  for (let index = 0; index < merged.length - 1; index += 1) {
    const current = merged[index];
    const next = merged[index + 1];
    if (!current || !next) continue;
    const lo = current.hi;
    const hi = next.lo;
    const width = hi - lo;
    if (width < -0.001) continue;
    const capacity = width >= INNER_LANE_MIN_GAP ? Math.floor(width / INNER_LANE_MIN_GAP) + 1 : 1;
    if (capacity <= 1) {
      interiorLanes.push((lo + hi) / 2);
      continue;
    }
    const step = width / (capacity - 1);
    for (let lane = 0; lane < capacity; lane += 1) interiorLanes.push(lo + lane * step);
  }
  return {
    minV: column.vMin,
    maxV: column.vMax,
    interiorLanes,
    usedInterior: new Set<number>(),
    usedTop: new Set<number>(),
    usedBottom: new Set<number>(),
  };
}

/** Find the free outer lane closest to `desiredV`, growing outward from `base`. */
function nearestOuterLane(
  base: number,
  direction: 1 | -1,
  desiredV: number,
  used: Set<number>,
): { index: number; value: number } {
  const rawIndex = direction === 1 ? (desiredV - base) / LANE_STEP : (base - desiredV) / LANE_STEP;
  const center = Math.max(0, Math.round(rawIndex));
  let bestIndex = -1;
  let bestValue = 0;
  let bestDistance = Number.POSITIVE_INFINITY;
  const maxOffset = used.size + 2;
  for (let offset = 0; offset <= maxOffset; offset += 1) {
    if (bestIndex >= 0 && (offset - 0.5) * LANE_STEP > bestDistance) break;
    const candidates = offset === 0 ? [center] : [center - offset, center + offset];
    for (const index of candidates) {
      if (index < 0 || used.has(index)) continue;
      const value = base + direction * index * LANE_STEP;
      const distance = Math.abs(value - desiredV);
      if (distance < bestDistance - 1e-9) {
        bestDistance = distance;
        bestIndex = index;
        bestValue = value;
      }
    }
  }
  if (bestIndex < 0) {
    // Fallback (unreachable in practice because the outer band is unbounded): grow past the used set.
    let index = 0;
    while (used.has(index)) index += 1;
    bestIndex = index;
    bestValue = base + direction * index * LANE_STEP;
  }
  used.add(bestIndex);
  return { index: bestIndex, value: bestValue };
}

function allocateBandValue(state: BandState, desiredV: number): number {
  let bestValue = 0;
  let bestDistance = Number.POSITIVE_INFINITY;
  let bestPriority = Number.POSITIVE_INFINITY;
  const consider = (value: number, priority: number) => {
    const distance = Math.abs(value - desiredV);
    if (distance < bestDistance - 1e-9) {
      bestDistance = distance;
      bestValue = value;
      bestPriority = priority;
    } else if (Math.abs(distance - bestDistance) <= 1e-9 && priority < bestPriority) {
      bestValue = value;
      bestPriority = priority;
    }
  };
  for (let index = 0; index < state.interiorLanes.length; index += 1) {
    if (state.usedInterior.has(index)) continue;
    const lane = state.interiorLanes[index];
    if (lane !== undefined) consider(lane, 0);
  }
  // Reserve a tentative lane on each side only after comparing; we mark the winner below.
  const topBase = state.minV - OUTER_BAND_CLEARANCE;
  const bottomBase = state.maxV + OUTER_BAND_CLEARANCE;
  const top = nearestOuterLane(topBase, -1, desiredV, new Set(state.usedTop));
  const bottom = nearestOuterLane(bottomBase, 1, desiredV, new Set(state.usedBottom));
  consider(top.value, 1);
  consider(bottom.value, 2);

  if (Math.abs(bestValue - top.value) <= 1e-9 && Math.abs(bestDistance - Math.abs(top.value - desiredV)) <= 1e-9) {
    state.usedTop.add(top.index);
    return top.value;
  }
  if (
    Math.abs(bestValue - bottom.value) <= 1e-9 &&
    Math.abs(bestDistance - Math.abs(bottom.value - desiredV)) <= 1e-9
  ) {
    state.usedBottom.add(bottom.index);
    return bottom.value;
  }
  // Interior winner: mark the matching interior lane as used.
  for (let index = 0; index < state.interiorLanes.length; index += 1) {
    if (state.usedInterior.has(index)) continue;
    const lane = state.interiorLanes[index];
    if (lane !== undefined && Math.abs(lane - bestValue) <= 1e-9) {
      state.usedInterior.add(index);
      return lane;
    }
  }
  return bestValue;
}

/**
 * Allocate channel lanes via interval coloring: two vertical segments in the same gap may share a
 * lane when their `v` extents are separated by at least `LANE_CLEARANCE`.
 */
function allocateChannels(segmentsByChannel: Map<number, ChannelSegment[]>): Map<number, ChannelAllocation> {
  const result = new Map<number, ChannelAllocation>();
  for (const [channel, segments] of segmentsByChannel) {
    const sorted = [...segments].sort((a, b) => a.v0 - b.v0 || compareStrings(a.edgeId, b.edgeId));
    const laneEnds: number[] = [];
    const lanes = new Map<string, number>();
    for (const segment of sorted) {
      let laneIndex = -1;
      for (let index = 0; index < laneEnds.length; index += 1) {
        const end = laneEnds[index];
        if (end !== undefined && end + LANE_CLEARANCE <= segment.v0) {
          laneIndex = index;
          break;
        }
      }
      if (laneIndex === -1) {
        laneIndex = laneEnds.length;
        laneEnds.push(segment.v1);
      } else {
        laneEnds[laneIndex] = segment.v1;
      }
      lanes.set(segment.edgeId, laneIndex);
    }
    result.set(channel, { lanes, laneCount: laneEnds.length });
  }
  return result;
}

function channelLaneCoordinate(channelIndex: number, laneIndex: number, laneCount: number, columns: Column[]): number {
  const first = columns[0];
  const last = columns[columns.length - 1];
  if (!first || !last) return 0;
  if (channelIndex <= 0) {
    return first.u0 - OUTER_CHANNEL_CLEARANCE - laneIndex * LANE_STEP;
  }
  if (channelIndex >= columns.length) {
    return last.u1 + OUTER_CHANNEL_CLEARANCE + laneIndex * LANE_STEP;
  }
  const left = columns[channelIndex - 1];
  const right = columns[channelIndex];
  if (!left || !right) return 0;
  const gapLo = left.u1;
  const gapHi = right.u0;
  const mid = (gapLo + gapHi) / 2;
  if (laneCount <= 1) return mid;
  const usable = Math.max(0, gapHi - gapLo - GAP_EDGE_MARGIN * 2);
  let step = LANE_STEP;
  const maxStep = usable / (laneCount - 1);
  if (maxStep < LANE_STEP) {
    step = maxStep >= GRID ? Math.floor(maxStep / GRID) * GRID : Math.max(0, maxStep);
  }
  return mid + (laneIndex - (laneCount - 1) / 2) * step;
}

function outerSideFor(plan: Extract<EdgePlan, { kind: "outer" }>): "min" | "max" {
  return plan.target.vCenter < plan.source.vCenter ? "min" : "max";
}

function simplifyOrthogonal(points: Point[]): Point[] {
  const deduped: Point[] = [];
  for (const point of points) {
    const last = deduped[deduped.length - 1];
    if (!last || Math.abs(last.u - point.u) > 0.01 || Math.abs(last.v - point.v) > 0.01) {
      deduped.push(point);
    }
  }
  if (deduped.length <= 2) return deduped;
  const out: Point[] = [];
  for (const point of deduped) {
    while (out.length >= 2) {
      const a = out[out.length - 2];
      const b = out[out.length - 1];
      if (!a || !b) break;
      const sameU = Math.abs(a.u - b.u) < 0.01 && Math.abs(b.u - point.u) < 0.01;
      const sameV = Math.abs(a.v - b.v) < 0.01 && Math.abs(b.v - point.v) < 0.01;
      if (sameU || sameV) out.pop();
      else break;
    }
    out.push(point);
  }
  return out;
}

function formatNumber(value: number): string {
  const rounded = Math.round(value * 100) / 100;
  return Object.is(rounded, -0) ? "0" : String(rounded);
}

function roundedOrthogonalPath(flowPoints: Array<{ x: number; y: number }>): string {
  if (flowPoints.length === 0) return "";
  if (flowPoints.length === 1) {
    const only = flowPoints[0];
    return only ? `M ${formatNumber(only.x)} ${formatNumber(only.y)}` : "";
  }
  const first = flowPoints[0];
  if (!first) return "";
  let d = `M ${formatNumber(first.x)} ${formatNumber(first.y)}`;
  for (let index = 1; index < flowPoints.length - 1; index += 1) {
    const previous = flowPoints[index - 1];
    const current = flowPoints[index];
    const next = flowPoints[index + 1];
    if (!previous || !current || !next) continue;
    const inDx = current.x - previous.x;
    const inDy = current.y - previous.y;
    const outDx = next.x - current.x;
    const outDy = next.y - current.y;
    const inLength = Math.hypot(inDx, inDy);
    const outLength = Math.hypot(outDx, outDy);
    if (inLength < 1e-6 || outLength < 1e-6) continue;
    const radius = Math.min(CORNER_RADIUS, inLength / 2, outLength / 2);
    const beforeX = current.x - (inDx / inLength) * radius;
    const beforeY = current.y - (inDy / inLength) * radius;
    const afterX = current.x + (outDx / outLength) * radius;
    const afterY = current.y + (outDy / outLength) * radius;
    d += ` L ${formatNumber(beforeX)} ${formatNumber(beforeY)}`;
    d += ` Q ${formatNumber(current.x)} ${formatNumber(current.y)} ${formatNumber(afterX)} ${formatNumber(afterY)}`;
  }
  const last = flowPoints[flowPoints.length - 1];
  if (last) d += ` L ${formatNumber(last.x)} ${formatNumber(last.y)}`;
  return d;
}

function buildFlowPath(points: Point[], isLr: boolean): string {
  const simplified = simplifyOrthogonal(points);
  const flowPoints = simplified.map((point) => fromAxes(point, isLr));
  return roundedOrthogonalPath(flowPoints);
}

/**
 * Compute obstacle-aware orthogonal routes for every edge. Pure and deterministic: depends only on
 * node top-left positions, edge endpoints and direction. Returns a map keyed by edge id.
 */
export function computeTopologyRoutes(
  nodes: TopologyRouteNode[],
  edges: TopologyRouteEdge[],
  direction: TopologyRouteDirection,
): Map<string, TopologyEdgeRoute> {
  const result = new Map<string, TopologyEdgeRoute>();
  const isLr = direction === "LR";
  const nodeById = buildNodeGeoms(nodes, isLr);
  if (nodeById.size === 0 || edges.length === 0) return result;

  const columns = buildColumns([...nodeById.values()]);
  if (columns.length === 0) return result;
  const globalMinV = Math.min(...columns.map((column) => column.vMin));
  const globalMaxV = Math.max(...columns.map((column) => column.vMax));
  const { sourcePorts, targetPorts } = assignPorts(edges, nodeById, isLr);

  const plans = new Map<string, EdgePlan>();
  const forwardPlans: Array<Extract<EdgePlan, { kind: "forward" }>> = [];
  const outerPlans: Array<Extract<EdgePlan, { kind: "outer" }>> = [];

  for (const edge of edges) {
    const source = nodeById.get(edge.source);
    const target = nodeById.get(edge.target);
    if (!source || !target) continue;
    const sourcePortV = sourcePorts.get(edge.id);
    const targetPortV = targetPorts.get(edge.id);
    if (sourcePortV === undefined || targetPortV === undefined) continue;
    const sourceColumn = source.column;
    const targetColumn = target.column;
    if (targetColumn > sourceColumn) {
      const channels: number[] = [];
      for (let channel = sourceColumn + 1; channel <= targetColumn; channel += 1) channels.push(channel);
      const plan: Extract<EdgePlan, { kind: "forward" }> = {
        kind: "forward",
        edgeId: edge.id,
        source,
        target,
        sourceColumn,
        targetColumn,
        sourcePortV,
        targetPortV,
        channels,
        bands: new Map<number, number>(),
      };
      forwardPlans.push(plan);
      plans.set(edge.id, plan);
    } else {
      const plan: Extract<EdgePlan, { kind: "outer" }> = {
        kind: "outer",
        edgeId: edge.id,
        source,
        target,
        sourcePortV,
        targetPortV,
        afterChannel: sourceColumn + 1,
        beforeChannel: targetColumn,
        outerV: 0,
      };
      outerPlans.push(plan);
      plans.set(edge.id, plan);
    }
  }

  // 1) Long forward edges choose a free band in every intermediate column they cross.
  const crossingJobs = new Map<number, Array<{ edgeId: string; desiredV: number }>>();
  for (const plan of forwardPlans) {
    if (plan.targetColumn - plan.sourceColumn < 2) continue;
    const spanStart = plan.source.u1;
    const spanEnd = plan.target.u0;
    const spanLength = Math.max(1, spanEnd - spanStart);
    for (let columnIndex = plan.sourceColumn + 1; columnIndex < plan.targetColumn; columnIndex += 1) {
      const column = columns[columnIndex];
      if (!column) continue;
      const columnCenter = (column.u0 + column.u1) / 2;
      const t = clamp((columnCenter - spanStart) / spanLength, 0, 1);
      const desiredV = plan.sourcePortV + (plan.targetPortV - plan.sourcePortV) * t;
      const jobs = crossingJobs.get(columnIndex);
      if (jobs) jobs.push({ edgeId: plan.edgeId, desiredV });
      else crossingJobs.set(columnIndex, [{ edgeId: plan.edgeId, desiredV }]);
    }
  }
  const bandStates = new Map<number, BandState>();
  for (const [columnIndex, jobs] of crossingJobs) {
    const column = columns[columnIndex];
    if (!column) continue;
    let state = bandStates.get(columnIndex);
    if (!state) {
      state = buildBandState(column);
      bandStates.set(columnIndex, state);
    }
    const sortedJobs = [...jobs].sort((a, b) => a.desiredV - b.desiredV || compareStrings(a.edgeId, b.edgeId));
    for (const job of sortedJobs) {
      const bandV = allocateBandValue(state, job.desiredV);
      const plan = plans.get(job.edgeId);
      if (plan && plan.kind === "forward") plan.bands.set(columnIndex, bandV);
    }
  }

  // 2) Backward / same-column edges get wrap-around outer lanes (interval-colored per side).
  for (const side of ["min", "max"] as const) {
    const sidePlans = outerPlans.filter((plan) => outerSideFor(plan) === side);
    sidePlans.sort(
      (a, b) =>
        Math.min(a.afterChannel, a.beforeChannel) - Math.min(b.afterChannel, b.beforeChannel) ||
        Math.max(a.afterChannel, a.beforeChannel) - Math.max(b.afterChannel, b.beforeChannel) ||
        compareStrings(a.edgeId, b.edgeId),
    );
    const laneEnds: number[] = [];
    for (const plan of sidePlans) {
      const lo = Math.min(plan.afterChannel, plan.beforeChannel);
      const hi = Math.max(plan.afterChannel, plan.beforeChannel);
      let laneIndex = -1;
      for (let index = 0; index < laneEnds.length; index += 1) {
        const end = laneEnds[index];
        if (end !== undefined && end < lo) {
          laneIndex = index;
          break;
        }
      }
      if (laneIndex === -1) {
        laneIndex = laneEnds.length;
        laneEnds.push(hi);
      } else {
        laneEnds[laneIndex] = hi;
      }
      plan.outerV =
        side === "min"
          ? globalMinV - OUTER_ROUTE_CLEARANCE - laneIndex * LANE_STEP
          : globalMaxV + OUTER_ROUTE_CLEARANCE + laneIndex * LANE_STEP;
    }
  }

  // 3) Collect vertical segments per channel and allocate non-overlapping lanes.
  const segmentsByChannel = new Map<number, ChannelSegment[]>();
  const addChannelSegment = (channel: number, edgeId: string, vA: number, vB: number) => {
    const segment: ChannelSegment = { edgeId, v0: Math.min(vA, vB), v1: Math.max(vA, vB) };
    const list = segmentsByChannel.get(channel);
    if (list) list.push(segment);
    else segmentsByChannel.set(channel, [segment]);
  };
  for (const plan of forwardPlans) {
    for (const channel of plan.channels) {
      const vFrom = channel === plan.sourceColumn + 1 ? plan.sourcePortV : plan.bands.get(channel - 1);
      const vTo = channel === plan.targetColumn ? plan.targetPortV : plan.bands.get(channel);
      if (vFrom === undefined || vTo === undefined) continue;
      addChannelSegment(channel, plan.edgeId, vFrom, vTo);
    }
  }
  for (const plan of outerPlans) {
    addChannelSegment(plan.afterChannel, plan.edgeId, plan.sourcePortV, plan.outerV);
    addChannelSegment(plan.beforeChannel, plan.edgeId, plan.outerV, plan.targetPortV);
  }
  const channelAllocations = allocateChannels(segmentsByChannel);
  const laneU = (channel: number, edgeId: string): number => {
    const allocation = channelAllocations.get(channel);
    const laneIndex = allocation?.lanes.get(edgeId) ?? 0;
    return channelLaneCoordinate(channel, laneIndex, allocation?.laneCount ?? 1, columns);
  };

  // 4) Materialize polylines, label anchors and SVG paths.
  for (const edge of edges) {
    const plan = plans.get(edge.id);
    if (!plan) continue;
    let points: Point[];
    let labelPoint: Point;
    if (plan.kind === "forward") {
      points = [{ u: plan.source.u1, v: plan.sourcePortV }];
      const labelIndex = Math.max(0, Math.floor((plan.channels.length - 1) / 2));
      const labelChannel = plan.channels[labelIndex] ?? plan.sourceColumn + 1;
      let labelFrom = plan.sourcePortV;
      let labelTo = plan.targetPortV;
      for (const channel of plan.channels) {
        const u = laneU(channel, edge.id);
        const vFrom =
          channel === plan.sourceColumn + 1 ? plan.sourcePortV : (plan.bands.get(channel - 1) ?? plan.sourcePortV);
        const vTo = channel === plan.targetColumn ? plan.targetPortV : (plan.bands.get(channel) ?? plan.targetPortV);
        points.push({ u, v: vFrom });
        points.push({ u, v: vTo });
        if (channel === labelChannel) {
          labelFrom = vFrom;
          labelTo = vTo;
        }
      }
      points.push({ u: plan.target.u0, v: plan.targetPortV });
      const labelU = laneU(labelChannel, edge.id);
      labelPoint = { u: labelU, v: (labelFrom + labelTo) / 2 };
    } else {
      const afterU = laneU(plan.afterChannel, edge.id);
      const beforeU = laneU(plan.beforeChannel, edge.id);
      points = [
        { u: plan.source.u1, v: plan.sourcePortV },
        { u: afterU, v: plan.sourcePortV },
        { u: afterU, v: plan.outerV },
        { u: beforeU, v: plan.outerV },
        { u: beforeU, v: plan.targetPortV },
        { u: plan.target.u0, v: plan.targetPortV },
      ];
      labelPoint = { u: (afterU + beforeU) / 2, v: plan.outerV };
    }
    const labelXY = fromAxes(labelPoint, isLr);
    result.set(edge.id, {
      path: buildFlowPath(points, isLr),
      labelX: labelXY.x,
      labelY: labelXY.y,
    });
  }
  return result;
}
