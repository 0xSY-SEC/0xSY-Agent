// Helpers for the main agent's network/attack topology (`update_topology` tool / `topology` SSE event).

import { Box, Bug, Flag, Globe, KeyRound, type LucideIcon, Monitor, Network, Shield, User, Users } from "lucide-react";
import { isRecord } from "./utils";

export const MAX_TOPOLOGY_NODES = 200;
export const MAX_TOPOLOGY_EDGES = 400;
const MAX_NODE_ID_CHARS = 80;
const MAX_NODE_LABEL_CHARS = 120;
const MAX_NODE_ATTR_CHARS = 120;
const MAX_NOTE_CHARS = 600;
const MAX_SERVICES = 30;
const MAX_SERVICE_CHARS = 80;
const MAX_TAGS = 20;
const MAX_TAG_CHARS = 80;
const MAX_TITLE_CHARS = 200;
const MAX_EDGE_LABEL_CHARS = 140;
const MAX_EDGE_NOTE_CHARS = 300;

export const TOPOLOGY_NODE_KINDS = [
  "domain",
  "dc",
  "host",
  "network",
  "user",
  "group",
  "credential",
  "vuln",
  "flag",
  "other",
] as const;
export type TopologyNodeKind = (typeof TOPOLOGY_NODE_KINDS)[number];

export const TOPOLOGY_NODE_STATUSES = ["unknown", "discovered", "compromised", "controlled", "blocked"] as const;
export type TopologyNodeStatus = (typeof TOPOLOGY_NODE_STATUSES)[number];

export const TOPOLOGY_EDGE_KINDS = ["attack", "network", "membership", "trust", "other"] as const;
export type TopologyEdgeKind = (typeof TOPOLOGY_EDGE_KINDS)[number];

export const TOPOLOGY_EDGE_STATUSES = ["confirmed", "potential", "attempted", "failed"] as const;
export type TopologyEdgeStatus = (typeof TOPOLOGY_EDGE_STATUSES)[number];

export interface TopologyNode {
  id: string;
  label: string;
  kind: TopologyNodeKind;
  ip?: string | null;
  hostname?: string | null;
  domain?: string | null;
  os?: string | null;
  services: string[];
  status: TopologyNodeStatus;
  notes?: string | null;
  tags: string[];
}

export interface TopologyEdge {
  from: string;
  to: string;
  label: string;
  kind: TopologyEdgeKind;
  status: TopologyEdgeStatus;
  notes?: string | null;
}

export interface SessionTopology {
  title: string | null;
  nodes: TopologyNode[];
  edges: TopologyEdge[];
  updated_at_ms: number;
}

export interface TopologyEvent {
  type: "topology";
  title?: string | null;
  nodes?: TopologyNode[];
  edges?: TopologyEdge[];
  updated_at_ms?: number;
  seq?: number;
  run_id?: string;
}

export interface KindMeta {
  label: string;
  icon: LucideIcon;
  /** Icon / text accent color classes. */
  accent: string;
  /** Colored badge (border + background + text) classes. */
  badge: string;
  /** Solid color bar classes. */
  bar: string;
}

export const KIND_META: Record<TopologyNodeKind, KindMeta> = {
  domain: {
    label: "域",
    icon: Globe,
    accent: "text-purple-600 dark:text-purple-300",
    badge: "border-purple-500/25 bg-purple-500/12 text-purple-700 dark:text-purple-300",
    bar: "bg-purple-500",
  },
  dc: {
    label: "域控",
    icon: Shield,
    accent: "text-rose-600 dark:text-rose-300",
    badge: "border-rose-500/25 bg-rose-500/12 text-rose-700 dark:text-rose-300",
    bar: "bg-rose-500",
  },
  host: {
    label: "主机",
    icon: Monitor,
    accent: "text-blue-600 dark:text-blue-300",
    badge: "border-blue-500/25 bg-blue-500/12 text-blue-700 dark:text-blue-300",
    bar: "bg-blue-500",
  },
  network: {
    label: "网段",
    icon: Network,
    accent: "text-cyan-600 dark:text-cyan-300",
    badge: "border-cyan-500/25 bg-cyan-500/12 text-cyan-700 dark:text-cyan-300",
    bar: "bg-cyan-500",
  },
  user: {
    label: "用户",
    icon: User,
    accent: "text-emerald-600 dark:text-emerald-300",
    badge: "border-emerald-500/25 bg-emerald-500/12 text-emerald-700 dark:text-emerald-300",
    bar: "bg-emerald-500",
  },
  group: {
    label: "组",
    icon: Users,
    accent: "text-amber-600 dark:text-amber-300",
    badge: "border-amber-500/30 bg-amber-500/12 text-amber-700 dark:text-amber-300",
    bar: "bg-amber-500",
  },
  credential: {
    label: "凭据",
    icon: KeyRound,
    accent: "text-orange-600 dark:text-orange-300",
    badge: "border-orange-500/30 bg-orange-500/12 text-orange-700 dark:text-orange-300",
    bar: "bg-orange-500",
  },
  vuln: {
    label: "漏洞",
    icon: Bug,
    accent: "text-red-600 dark:text-red-300",
    badge: "border-red-500/25 bg-red-500/12 text-red-700 dark:text-red-300",
    bar: "bg-red-500",
  },
  flag: {
    label: "Flag",
    icon: Flag,
    accent: "text-yellow-600 dark:text-yellow-300",
    badge: "border-yellow-500/35 bg-yellow-500/12 text-yellow-700 dark:text-yellow-300",
    bar: "bg-yellow-500",
  },
  other: {
    label: "其他",
    icon: Box,
    accent: "text-slate-600 dark:text-slate-300",
    badge: "border-slate-500/25 bg-slate-500/10 text-slate-700 dark:text-slate-300",
    bar: "bg-slate-400",
  },
};

export interface NodeStatusMeta {
  label: string;
  badge: string;
}

export const NODE_STATUS_META: Record<TopologyNodeStatus, NodeStatusMeta> = {
  unknown: { label: "未知", badge: "bg-muted text-muted-foreground" },
  discovered: {
    label: "已发现",
    badge: "bg-sky-500/12 text-sky-700 dark:text-sky-300",
  },
  compromised: {
    label: "已攻陷",
    badge: "bg-orange-500/15 text-orange-700 dark:text-orange-300",
  },
  controlled: {
    label: "已控制",
    badge: "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300",
  },
  blocked: {
    label: "受阻",
    badge: "bg-slate-500/15 text-slate-700 dark:text-slate-300",
  },
};

export interface EdgeKindMeta {
  label: string;
  stroke: string;
  dashed: boolean;
  dash?: string;
}

export const EDGE_KIND_META: Record<TopologyEdgeKind, EdgeKindMeta> = {
  attack: { label: "攻击", stroke: "#f97316", dashed: false },
  network: { label: "网络", stroke: "#64748b", dashed: true, dash: "5 4" },
  membership: { label: "成员", stroke: "#8b5cf6", dashed: true, dash: "4 4" },
  trust: { label: "信任", stroke: "#f59e0b", dashed: false },
  other: { label: "其他", stroke: "#94a3b8", dashed: false },
};

export interface EdgeStatusMeta {
  label: string;
  opacity: number;
  dash?: string;
  color?: string;
}

export const EDGE_STATUS_META: Record<TopologyEdgeStatus, EdgeStatusMeta> = {
  confirmed: { label: "已确认", opacity: 1 },
  potential: { label: "可能", opacity: 0.92, dash: "6 4" },
  attempted: { label: "尝试", opacity: 0.78, dash: "3 3" },
  failed: { label: "失败", opacity: 0.5, dash: "2 4", color: "#94a3b8" },
};

function normalizeToken(raw: unknown): string {
  if (typeof raw !== "string") return "";
  return raw
    .trim()
    .toLowerCase()
    .replace(/[-\s]+/g, "_");
}

export function normalizeNodeKind(raw: unknown): TopologyNodeKind {
  switch (normalizeToken(raw)) {
    case "domain":
      return "domain";
    case "dc":
    case "domaincontroller":
    case "domain_controller":
      return "dc";
    case "host":
    case "server":
    case "computer":
    case "machine":
    case "workstation":
    case "device":
    case "service":
      return "host";
    case "network":
    case "subnet":
    case "cidr":
    case "segment":
      return "network";
    case "user":
    case "account":
    case "principal":
    case "identity":
      return "user";
    case "group":
      return "group";
    case "credential":
    case "secret":
    case "hash":
    case "ticket":
    case "key":
      return "credential";
    case "vuln":
    case "vulnerability":
    case "finding":
      return "vuln";
    case "flag":
      return "flag";
    default:
      return "other";
  }
}

export function normalizeNodeStatus(raw: unknown): TopologyNodeStatus {
  switch (normalizeToken(raw)) {
    case "discovered":
    case "found":
    case "seen":
    case "open":
      return "discovered";
    case "compromised":
    case "exploited":
    case "pwned":
    case "owned":
    case "admin":
    case "taken":
      return "compromised";
    case "controlled":
    case "full_control":
    case "root":
    case "domain_admin":
      return "controlled";
    case "blocked":
    case "denied":
    case "unreachable":
    case "closed":
      return "blocked";
    default:
      return "unknown";
  }
}

export function normalizeEdgeKind(raw: unknown): TopologyEdgeKind {
  const token = normalizeToken(raw);
  if (
    token === "network" ||
    token === "connect" ||
    token === "connection" ||
    token === "link" ||
    token === "reachable"
  ) {
    return "network";
  }
  if (token === "membership" || token === "member" || token === "members") return "membership";
  if (token === "trust" || token === "delegate" || token === "delegation") return "trust";
  if (token === "other") return "other";
  return "attack";
}

export function normalizeEdgeStatus(raw: unknown): TopologyEdgeStatus {
  const token = normalizeToken(raw);
  if (token === "potential" || token === "suspected" || token === "possible" || token === "hypothesis") {
    return "potential";
  }
  if (token === "attempted" || token === "tried") return "attempted";
  if (token === "failed" || token === "blocked" || token === "denied" || token === "error") {
    return "failed";
  }
  return "confirmed";
}

function hasControlChars(text: string): boolean {
  for (let index = 0; index < text.length; index += 1) {
    const code = text.charCodeAt(index);
    if (code <= 0x1f || code === 0x7f) return true;
  }
  return false;
}

function truncateChars(text: string, max: number): string {
  const chars = Array.from(text);
  if (chars.length <= max) return text;
  if (max <= 0) return "";
  return `${chars.slice(0, max - 1).join("")}…`;
}

function cleanString(raw: unknown, maxChars: number): string | undefined {
  if (typeof raw !== "string") return undefined;
  const trimmed = raw.trim();
  if (!trimmed) return undefined;
  return truncateChars(trimmed, maxChars);
}

function normalizeStringList(raw: unknown, maxItems: number, maxItemChars: number): string[] {
  const parts: string[] = [];
  if (typeof raw === "string") {
    parts.push(...raw.split(/[,\n\r，]/));
  } else if (Array.isArray(raw)) {
    for (const entry of raw) {
      if (typeof entry === "string") parts.push(entry);
    }
  }
  const out: string[] = [];
  const seen = new Set<string>();
  for (const part of parts) {
    if (out.length >= maxItems) break;
    const trimmed = part.trim();
    if (!trimmed) continue;
    const item = truncateChars(trimmed, maxItemChars);
    const key = item.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(item);
  }
  return out;
}

function normalizeNode(raw: unknown): TopologyNode | null {
  if (!isRecord(raw)) return null;
  const rawId = raw.id ?? raw.key;
  if (typeof rawId !== "string") return null;
  const trimmedId = rawId.trim();
  if (!trimmedId || hasControlChars(trimmedId)) return null;
  const id = truncateChars(trimmedId, MAX_NODE_ID_CHARS);
  const node: TopologyNode = {
    id,
    label: cleanString(raw.label, MAX_NODE_LABEL_CHARS) ?? id,
    kind: normalizeNodeKind(raw.kind),
    services: normalizeStringList(raw.services, MAX_SERVICES, MAX_SERVICE_CHARS),
    status: normalizeNodeStatus(raw.status),
    tags: normalizeStringList(raw.tags, MAX_TAGS, MAX_TAG_CHARS),
  };
  const ip = cleanString(raw.ip, MAX_NODE_ATTR_CHARS);
  if (ip) node.ip = ip;
  const hostname = cleanString(raw.hostname, MAX_NODE_ATTR_CHARS);
  if (hostname) node.hostname = hostname;
  const domain = cleanString(raw.domain, MAX_NODE_ATTR_CHARS);
  if (domain) node.domain = domain;
  const os = cleanString(raw.os, MAX_NODE_ATTR_CHARS);
  if (os) node.os = os;
  const notes = cleanString(raw.notes, MAX_NOTE_CHARS);
  if (notes) node.notes = notes;
  return node;
}

interface EndpointIndex {
  exactIds: Set<string>;
  lowerIds: Map<string, string[]>;
  lowerLabels: Map<string, string[]>;
  lowerHostnames: Map<string, string[]>;
  lowerIps: Map<string, string[]>;
}

function buildEndpointIndex(nodes: TopologyNode[]): EndpointIndex {
  const index: EndpointIndex = {
    exactIds: new Set(),
    lowerIds: new Map(),
    lowerLabels: new Map(),
    lowerHostnames: new Map(),
    lowerIps: new Map(),
  };
  const push = (map: Map<string, string[]>, key: string, id: string) => {
    if (!key) return;
    const list = map.get(key);
    if (!list) {
      map.set(key, [id]);
      return;
    }
    if (!list.includes(id)) list.push(id);
  };
  for (const node of nodes) {
    index.exactIds.add(node.id);
    push(index.lowerIds, node.id.toLowerCase(), node.id);
    push(index.lowerLabels, node.label.toLowerCase(), node.id);
    if (node.hostname) push(index.lowerHostnames, node.hostname.toLowerCase(), node.id);
    if (node.ip) push(index.lowerIps, node.ip.toLowerCase(), node.id);
  }
  return index;
}

type LookupResult = { kind: "none" } | { kind: "ambiguous" } | { kind: "found"; id: string };

function lookupUnique(map: Map<string, string[]>, key: string): LookupResult {
  if (!key) return { kind: "none" };
  const list = map.get(key);
  if (!list || list.length === 0) return { kind: "none" };
  if (list.length > 1) return { kind: "ambiguous" };
  return { kind: "found", id: list[0] };
}

function resolveEndpoint(raw: unknown, index: EndpointIndex): string | null {
  if (typeof raw !== "string") return null;
  const needle = raw.trim();
  if (!needle) return null;
  if (index.exactIds.has(needle)) return needle;
  const lower = needle.toLowerCase();
  for (const map of [index.lowerIds, index.lowerLabels, index.lowerHostnames, index.lowerIps]) {
    const result = lookupUnique(map, lower);
    if (result.kind === "found") return result.id;
    if (result.kind === "ambiguous") return null;
  }
  return null;
}

function normalizeEdge(raw: unknown, index: EndpointIndex): TopologyEdge | null {
  if (!isRecord(raw)) return null;
  const from = resolveEndpoint(raw.from ?? raw.source, index);
  const to = resolveEndpoint(raw.to ?? raw.target, index);
  if (!from || !to) return null;
  const rawLabel = raw.label ?? raw.technique ?? raw.action;
  const edge: TopologyEdge = {
    from,
    to,
    label: cleanString(rawLabel, MAX_EDGE_LABEL_CHARS) ?? "",
    kind: normalizeEdgeKind(raw.kind),
    status: normalizeEdgeStatus(raw.status),
  };
  const notes = cleanString(raw.notes, MAX_EDGE_NOTE_CHARS);
  if (notes) edge.notes = notes;
  return edge;
}

/**
 * Normalize a raw topology (`{title?, nodes?, edges?, updated_at_ms?}`) using the same
 * tolerant rules as the backend: invalid nodes are dropped, duplicate ids keep the first
 * entry, endpoints resolve id → label/hostname/ip (case-insensitive) and unresolved or
 * ambiguous edges are dropped. Returns `null` when no nodes and no edges remain.
 */
export function normalizeTopology(raw: unknown): SessionTopology | null {
  const source = Array.isArray(raw) ? { nodes: raw } : isRecord(raw) ? raw : null;
  if (!source) return null;
  const rawNodes = Array.isArray(source.nodes) ? source.nodes : [];
  const nodes: TopologyNode[] = [];
  const seenIds = new Set<string>();
  for (const entry of rawNodes) {
    if (nodes.length >= MAX_TOPOLOGY_NODES) break;
    const node = normalizeNode(entry);
    if (!node || seenIds.has(node.id)) continue;
    seenIds.add(node.id);
    nodes.push(node);
  }

  const index = buildEndpointIndex(nodes);
  const rawEdges = Array.isArray(source.edges) ? source.edges : [];
  const edges: TopologyEdge[] = [];
  const seenEdges = new Set<string>();
  for (const entry of rawEdges) {
    if (edges.length >= MAX_TOPOLOGY_EDGES) break;
    const edge = normalizeEdge(entry, index);
    if (!edge) continue;
    const key = `${edge.from}\u0000${edge.to}\u0000${edge.label.toLowerCase()}`;
    if (seenEdges.has(key)) continue;
    seenEdges.add(key);
    edges.push(edge);
  }
  if (nodes.length === 0 && edges.length === 0) return null;

  const title = cleanString(source.title, MAX_TITLE_CHARS) ?? null;
  const rawUpdated = source.updated_at_ms;
  const updatedAt =
    typeof rawUpdated === "number" && Number.isFinite(rawUpdated) && rawUpdated >= 0 ? Math.floor(rawUpdated) : 0;
  return { title, nodes, edges, updated_at_ms: updatedAt };
}

/** Normalize a `topology` SSE event payload; returns `null` for other event types or an empty graph. */
export function normalizeTopologyEvent(raw: unknown): SessionTopology | null {
  if (!isRecord(raw) || raw.type !== "topology") return null;
  return normalizeTopology(raw);
}

async function readErrorMessage(res: Response): Promise<string> {
  try {
    const text = (await res.text()).trim();
    if (text) {
      try {
        const data: unknown = JSON.parse(text);
        if (isRecord(data) && typeof data.error === "string" && data.error.trim()) {
          return data.error.trim();
        }
      } catch {
        // Not JSON — fall through to the raw text snippet.
      }
      return text.slice(0, 300);
    }
  } catch {
    // Ignore body read failures and use the status fallback.
  }
  return `HTTP ${res.status}`;
}

/** Fetch `GET /api/sessions/{id}` and extract/normalize its `topology` field. */
export async function fetchSessionTopology(sessionId: string, signal?: AbortSignal): Promise<SessionTopology | null> {
  if (!sessionId.trim()) throw new Error("缺少会话 ID");
  const res = await fetch(`/api/sessions/${encodeURIComponent(sessionId)}`, {
    headers: { Accept: "application/json" },
    cache: "no-store",
    signal,
  });
  if (!res.ok) throw new Error(await readErrorMessage(res));
  const data: unknown = await res.json();
  if (!isRecord(data)) return null;
  return normalizeTopology(data.topology);
}

export interface TopologyLayoutPoint {
  x: number;
  y: number;
}

/** Spacing constants are based on the real node card size (w-[220px], ~52px tall). */
const LAYOUT_NODE_W = 220;
const LAYOUT_NODE_H = 54;
/** LR: horizontal room between columns leaves space for edge labels; vertical gap keeps cards tight. */
const LAYOUT_LR_COL_GAP = 96;
const LAYOUT_LR_ROW_GAP = 24;
/** TB: vertical room between rows leaves space for edge labels; horizontal gap keeps cards tight. */
const LAYOUT_TB_COL_GAP = 32;
const LAYOUT_TB_ROW_GAP = 84;
const LAYOUT_COMPONENT_GAP = 56;
const LAYOUT_ISOLATED_GAP_X = 24;
const LAYOUT_ISOLATED_GAP_Y = 16;
const LAYOUT_MARGIN = 24;
const LAYOUT_ORDER_SWEEPS = 3;

interface LayoutBlock {
  positions: Record<string, TopologyLayoutPoint>;
  width: number;
  height: number;
}

const NODE_KIND_RANK = new Map<TopologyNodeKind, number>(TOPOLOGY_NODE_KINDS.map((kind, index) => [kind, index]));

/** Best-effort /24 (IPv4) or /64 (IPv6) prefix used to keep related hosts adjacent. */
function nodeSubnet(node: TopologyNode | undefined): string {
  const ip = node?.ip?.trim() ?? "";
  if (!ip) return "";
  const ipv4 = /^(\d{1,3}\.\d{1,3}\.\d{1,3})\.\d{1,3}$/.exec(ip);
  if (ipv4?.[1]) return ipv4[1];
  const parts = ip.split(":");
  if (parts.length >= 4) return parts.slice(0, 4).join(":").toLowerCase();
  return "";
}

function compareNodeGroup(a: TopologyNode | undefined, b: TopologyNode | undefined): number {
  const rankA = a ? (NODE_KIND_RANK.get(a.kind) ?? TOPOLOGY_NODE_KINDS.length) : TOPOLOGY_NODE_KINDS.length;
  const rankB = b ? (NODE_KIND_RANK.get(b.kind) ?? TOPOLOGY_NODE_KINDS.length) : TOPOLOGY_NODE_KINDS.length;
  if (rankA !== rankB) return rankA - rankB;
  const subnetA = nodeSubnet(a);
  const subnetB = nodeSubnet(b);
  if (subnetA === subnetB) return 0;
  return subnetA < subnetB ? -1 : 1;
}

/**
 * Lay out one connected component: Kahn longest-path layer assignment (cycles broken
 * deterministically by lowest remaining in-degree, then original order), initial ordering grouped
 * by kind/subnet, then several barycenter sweeps to reduce edge crossings.
 */
function layoutComponent(
  memberIds: string[],
  order: Map<string, number>,
  nodeById: Map<string, TopologyNode>,
  adjacency: Map<string, string[]>,
  predecessors: Map<string, string[]>,
  neighbors: Map<string, string[]>,
  direction: "LR" | "TB",
): LayoutBlock {
  const layerOf = new Map<string, number>();
  const remainingInDegree = new Map<string, number>();
  for (const id of memberIds) {
    remainingInDegree.set(id, (predecessors.get(id) ?? []).length);
  }
  const processed = new Set<string>();
  const queue: string[] = [];
  for (const id of memberIds) {
    if ((remainingInDegree.get(id) ?? 0) === 0) queue.push(id);
  }
  let head = 0;
  const assignLayer = (id: string) => {
    let value = 0;
    for (const pred of predecessors.get(id) ?? []) {
      const predLayer = layerOf.get(pred);
      if (predLayer !== undefined) value = Math.max(value, predLayer + 1);
    }
    layerOf.set(id, value);
  };
  const processNode = (id: string) => {
    if (processed.has(id)) return;
    processed.add(id);
    assignLayer(id);
    for (const next of adjacency.get(id) ?? []) {
      const remaining = (remainingInDegree.get(next) ?? 0) - 1;
      remainingInDegree.set(next, remaining);
      if (remaining === 0) queue.push(next);
    }
  };
  const drainQueue = () => {
    while (head < queue.length) {
      const id = queue[head];
      head += 1;
      if (id !== undefined) processNode(id);
    }
  };
  drainQueue();

  // Cycle members (and anything downstream of them) are never released by Kahn's algorithm.
  // Break cycles deterministically: pick the unprocessed node with the fewest unprocessed
  // predecessors (ties by original order), assign its layer from processed predecessors, then
  // release newly-unblocked successors through the normal queue.
  while (processed.size < memberIds.length) {
    let candidate: string | null = null;
    let bestRemaining = Number.POSITIVE_INFINITY;
    let bestOrder = Number.POSITIVE_INFINITY;
    for (const id of memberIds) {
      if (processed.has(id)) continue;
      const remaining = remainingInDegree.get(id) ?? 0;
      const index = order.get(id) ?? 0;
      if (remaining < bestRemaining || (remaining === bestRemaining && index < bestOrder)) {
        candidate = id;
        bestRemaining = remaining;
        bestOrder = index;
      }
    }
    if (!candidate) break;
    processNode(candidate);
    drainQueue();
  }

  let maxLayer = 0;
  for (const value of layerOf.values()) maxLayer = Math.max(maxLayer, value);
  const layers: string[][] = Array.from({ length: maxLayer + 1 }, () => []);
  for (const id of memberIds) {
    const layerIndex = layerOf.get(id) ?? 0;
    layers[layerIndex]?.push(id);
  }
  // Seed each layer with kind/subnet grouping (stable via original order).
  for (const list of layers) {
    list.sort((a, b) => {
      const group = compareNodeGroup(nodeById.get(a), nodeById.get(b));
      if (group !== 0) return group;
      return (order.get(a) ?? 0) - (order.get(b) ?? 0);
    });
  }

  // Deterministic barycenter sweeps (forward then backward) to reduce edge crossings.
  const crossPos = new Map<string, number>();
  const syncPositions = (layer: string[]) => {
    layer.forEach((id, index) => {
      crossPos.set(id, index);
    });
  };
  for (const list of layers) syncPositions(list);
  const orderLayer = (layer: string[], referenceLayer: string[]) => {
    const reference = new Set(referenceLayer);
    const entries = layer.map((id, index) => {
      let sum = 0;
      let count = 0;
      for (const neighbor of neighbors.get(id) ?? []) {
        if (!reference.has(neighbor)) continue;
        const pos = crossPos.get(neighbor);
        if (pos === undefined) continue;
        sum += pos;
        count += 1;
      }
      return { id, index, barycenter: count > 0 ? sum / count : index };
    });
    entries.sort((a, b) => a.barycenter - b.barycenter || a.index - b.index);
    entries.forEach((entry, index) => {
      layer[index] = entry.id;
    });
    syncPositions(layer);
  };
  for (let sweep = 0; sweep < LAYOUT_ORDER_SWEEPS; sweep += 1) {
    for (let index = 1; index < layers.length; index += 1) {
      const layer = layers[index];
      const reference = layers[index - 1];
      if (layer && reference) orderLayer(layer, reference);
    }
    for (let index = layers.length - 2; index >= 0; index -= 1) {
      const layer = layers[index];
      const reference = layers[index + 1];
      if (layer && reference) orderLayer(layer, reference);
    }
  }

  const maxCount = Math.max(1, ...layers.map((list) => list.length));
  const isLr = direction === "LR";
  const mainNode = isLr ? LAYOUT_NODE_W : LAYOUT_NODE_H;
  const crossNode = isLr ? LAYOUT_NODE_H : LAYOUT_NODE_W;
  const mainGap = isLr ? LAYOUT_LR_COL_GAP : LAYOUT_TB_ROW_GAP;
  const crossGap = isLr ? LAYOUT_LR_ROW_GAP : LAYOUT_TB_COL_GAP;
  const mainStep = mainNode + mainGap;
  const crossStep = crossNode + crossGap;
  const crossTotal = maxCount * crossNode + (maxCount - 1) * crossGap;
  const mainTotal = layers.length * mainNode + (layers.length - 1) * mainGap;
  const positions: Record<string, TopologyLayoutPoint> = {};
  layers.forEach((list, layerIndex) => {
    const layerCross = list.length * crossNode + (list.length - 1) * crossGap;
    const startCross = (crossTotal - layerCross) / 2;
    const main = layerIndex * mainStep;
    list.forEach((id, crossIndex) => {
      const cross = startCross + crossIndex * crossStep;
      positions[id] = isLr
        ? { x: Math.round(main), y: Math.round(cross) }
        : { x: Math.round(cross), y: Math.round(main) };
    });
  });
  return {
    positions,
    width: isLr ? mainTotal : crossTotal,
    height: isLr ? crossTotal : mainTotal,
  };
}

/** Isolated nodes are packed into a compact grid block instead of one giant layer. */
function layoutIsolatedBlock(ids: string[], direction: "LR" | "TB"): LayoutBlock {
  const positions: Record<string, TopologyLayoutPoint> = {};
  if (ids.length === 0) return { positions, width: 0, height: 0 };
  const cellW = LAYOUT_NODE_W + LAYOUT_ISOLATED_GAP_X;
  const cellH = LAYOUT_NODE_H + LAYOUT_ISOLATED_GAP_Y;
  const targetAspect = direction === "LR" ? 1.8 : 1.4;
  const cols = Math.min(ids.length, Math.max(1, Math.ceil(Math.sqrt((ids.length * cellH * targetAspect) / cellW))));
  const rows = Math.ceil(ids.length / cols);
  ids.forEach((id, index) => {
    const col = index % cols;
    const row = Math.floor(index / cols);
    positions[id] = { x: Math.round(col * cellW), y: Math.round(row * cellH) };
  });
  return {
    positions,
    width: cols * LAYOUT_NODE_W + (cols - 1) * LAYOUT_ISOLATED_GAP_X,
    height: rows * LAYOUT_NODE_H + (rows - 1) * LAYOUT_ISOLATED_GAP_Y,
  };
}

/** Shelf-pack component blocks into rows, roughly matching the viewport aspect ratio. */
function packLayoutBlocks(blocks: LayoutBlock[], direction: "LR" | "TB"): Record<string, TopologyLayoutPoint> {
  const positions: Record<string, TopologyLayoutPoint> = {};
  if (blocks.length === 0) return positions;
  const gap = LAYOUT_COMPONENT_GAP;
  const aspect = direction === "LR" ? 1.8 : 1.4;
  let maxWidth = 0;
  let totalArea = 0;
  for (const block of blocks) {
    maxWidth = Math.max(maxWidth, block.width);
    totalArea += (block.width + gap) * (block.height + gap);
  }
  const rowLimit = Math.max(maxWidth, Math.sqrt(totalArea * aspect));
  let cursorX = 0;
  let cursorY = 0;
  let rowHeight = 0;
  for (const block of blocks) {
    if (cursorX > 0 && cursorX + block.width > rowLimit) {
      cursorX = 0;
      cursorY += rowHeight + gap;
      rowHeight = 0;
    }
    for (const [id, point] of Object.entries(block.positions)) {
      positions[id] = {
        x: Math.round(LAYOUT_MARGIN + cursorX + point.x),
        y: Math.round(LAYOUT_MARGIN + cursorY + point.y),
      };
    }
    cursorX += block.width + gap;
    rowHeight = Math.max(rowHeight, block.height);
  }
  return positions;
}

/**
 * Deterministic layered layout. Undirected connected components are laid out independently
 * (Kahn longest-path layers within each component, cycle members broken deterministically by
 * lowest remaining in-degree then original order, barycenter sweeps within each layer to reduce
 * crossings), then packed compactly; isolated nodes are arranged in a compact grid. `direction`
 * controls the main axis (LR: layers flow left→right, TB: top→bottom).
 */
export function layoutTopology(
  nodes: TopologyNode[],
  edges: TopologyEdge[],
  direction: "LR" | "TB",
): Record<string, TopologyLayoutPoint> {
  const order = new Map<string, number>();
  const nodeById = new Map<string, TopologyNode>();
  for (const node of nodes) {
    if (order.has(node.id)) continue;
    order.set(node.id, order.size);
    nodeById.set(node.id, node);
  }
  if (order.size === 0) return {};

  const adjacency = new Map<string, string[]>();
  const predecessors = new Map<string, string[]>();
  const neighbors = new Map<string, string[]>();
  for (const id of order.keys()) {
    adjacency.set(id, []);
    predecessors.set(id, []);
    neighbors.set(id, []);
  }
  const seenDirected = new Set<string>();
  const seenUndirected = new Set<string>();
  for (const edge of edges) {
    if (edge.from === edge.to || !order.has(edge.from) || !order.has(edge.to)) continue;
    const directedKey = `${edge.from}\u0000${edge.to}`;
    if (!seenDirected.has(directedKey)) {
      seenDirected.add(directedKey);
      adjacency.get(edge.from)?.push(edge.to);
      predecessors.get(edge.to)?.push(edge.from);
    }
    const undirectedKey = edge.from < edge.to ? directedKey : `${edge.to}\u0000${edge.from}`;
    if (!seenUndirected.has(undirectedKey)) {
      seenUndirected.add(undirectedKey);
      neighbors.get(edge.from)?.push(edge.to);
      neighbors.get(edge.to)?.push(edge.from);
    }
  }

  // Undirected connected components (deterministic: iterate in original node order).
  const visited = new Set<string>();
  const blocks: LayoutBlock[] = [];
  const isolatedIds: string[] = [];
  for (const start of order.keys()) {
    if (visited.has(start)) continue;
    const stack: string[] = [start];
    visited.add(start);
    const members: string[] = [];
    while (stack.length > 0) {
      const id = stack.pop();
      if (id === undefined) continue;
      members.push(id);
      for (const next of neighbors.get(id) ?? []) {
        if (visited.has(next)) continue;
        visited.add(next);
        stack.push(next);
      }
    }
    members.sort((a, b) => (order.get(a) ?? 0) - (order.get(b) ?? 0));
    if (members.length === 1) {
      isolatedIds.push(start);
      continue;
    }
    blocks.push(layoutComponent(members, order, nodeById, adjacency, predecessors, neighbors, direction));
  }

  if (isolatedIds.length > 0) {
    isolatedIds.sort((a, b) => {
      const group = compareNodeGroup(nodeById.get(a), nodeById.get(b));
      if (group !== 0) return group;
      return (order.get(a) ?? 0) - (order.get(b) ?? 0);
    });
    blocks.push(layoutIsolatedBlock(isolatedIds, direction));
  }

  return packLayoutBlocks(blocks, direction);
}

export interface TopologyStats {
  totalNodes: number;
  totalEdges: number;
  byKind: Record<TopologyNodeKind, number>;
  byNodeStatus: Record<TopologyNodeStatus, number>;
  byEdgeKind: Record<TopologyEdgeKind, number>;
  byEdgeStatus: Record<TopologyEdgeStatus, number>;
}

function zeroRecord<K extends string>(keys: readonly K[]): Record<K, number> {
  const out = {} as Record<K, number>;
  for (const key of keys) out[key] = 0;
  return out;
}

/** Aggregate counts by node kind/status and edge kind/status. */
export function topologyStats(topology: SessionTopology | null | undefined): TopologyStats {
  const byKind = zeroRecord(TOPOLOGY_NODE_KINDS);
  const byNodeStatus = zeroRecord(TOPOLOGY_NODE_STATUSES);
  const byEdgeKind = zeroRecord(TOPOLOGY_EDGE_KINDS);
  const byEdgeStatus = zeroRecord(TOPOLOGY_EDGE_STATUSES);
  const nodes = topology?.nodes ?? [];
  const edges = topology?.edges ?? [];
  for (const node of nodes) {
    byKind[node.kind] += 1;
    byNodeStatus[node.status] += 1;
  }
  for (const edge of edges) {
    byEdgeKind[edge.kind] += 1;
    byEdgeStatus[edge.status] += 1;
  }
  return {
    totalNodes: nodes.length,
    totalEdges: edges.length,
    byKind,
    byNodeStatus,
    byEdgeKind,
    byEdgeStatus,
  };
}

/** Short secondary line for a node card: IP first, then hostname, then domain. */
export function nodeSubtitle(node: TopologyNode): string {
  return node.ip?.trim() || node.hostname?.trim() || node.domain?.trim() || "";
}
