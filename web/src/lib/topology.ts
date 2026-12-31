// Helpers for the main agent's network/attack topology (`update_topology` tool / `topology` SSE event).

import { Box, Bug, Flag, Globe, KeyRound, type LucideIcon, Monitor, Network, Shield, User, Users } from "lucide-react";
import { scopeQueryString } from "./api-scope";
import { readStorage, writeStorage } from "./models";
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

export type TopologyViewMode = "flow" | "all";
export const TOPOLOGY_VIEW_MODES: readonly TopologyViewMode[] = ["flow", "all"];
export const TOPOLOGY_VIEW_MODE_STORAGE_KEY = "oxsy.topology.view-mode";

/** Infrastructure node kinds hidden in the default flow view. */
const FLOW_EXCLUDED_NODE_KINDS = new Set<TopologyNodeKind>(["domain", "network"]);
/** Asset endpoints for host↔host network links that stay visible in the flow view. */
const FLOW_HOST_LIKE_KINDS = new Set<TopologyNodeKind>(["host", "dc"]);

export interface TopologyViewSubset {
  nodes: TopologyNode[];
  edges: TopologyEdge[];
}

/**
 * Default "flow" view subset: drop domain/network nodes and every edge with an excluded
 * endpoint; drop `network` edges unless both endpoints are host-like (host/dc) so direct
 * host↔host links such as a reachable DC / portproxy chain survive; then drop nodes left
 * without any remaining incident edge (isolated nodes and hosts that only connect through
 * network/domain links). Order is preserved for determinism.
 */
export function filterFlowTopology(
  topology: Pick<SessionTopology, "nodes" | "edges"> | null | undefined,
): TopologyViewSubset {
  const nodes = topology?.nodes ?? [];
  const edges = topology?.edges ?? [];
  const nodeById = new Map<string, TopologyNode>();
  for (const node of nodes) nodeById.set(node.id, node);
  const candidateIds = new Set<string>();
  for (const node of nodes) {
    if (FLOW_EXCLUDED_NODE_KINDS.has(node.kind)) continue;
    candidateIds.add(node.id);
  }
  const isHostLike = (id: string): boolean => {
    const node = nodeById.get(id);
    return node ? FLOW_HOST_LIKE_KINDS.has(node.kind) : false;
  };
  const flowEdges: TopologyEdge[] = [];
  const connectedIds = new Set<string>();
  for (const edge of edges) {
    if (!candidateIds.has(edge.from) || !candidateIds.has(edge.to)) continue;
    if (edge.kind === "network" && !(isHostLike(edge.from) && isHostLike(edge.to))) continue;
    flowEdges.push(edge);
    connectedIds.add(edge.from);
    connectedIds.add(edge.to);
  }
  const flowNodes = nodes.filter((node) => candidateIds.has(node.id) && connectedIds.has(node.id));
  return { nodes: flowNodes, edges: flowEdges };
}

/** Normalize a persisted/stored view mode; unknown values fall back to `flow`. */
export function normalizeTopologyViewMode(raw: unknown): TopologyViewMode {
  return typeof raw === "string" && raw.trim().toLowerCase() === "all" ? "all" : "flow";
}

export function readStoredTopologyViewMode(): TopologyViewMode {
  return normalizeTopologyViewMode(readStorage(TOPOLOGY_VIEW_MODE_STORAGE_KEY));
}

export function writeStoredTopologyViewMode(mode: TopologyViewMode): void {
  writeStorage(TOPOLOGY_VIEW_MODE_STORAGE_KEY, mode);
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

/**
 * Fetch the lightweight persisted topology (`GET /api/sessions/{id}/topology`, response
 * `{"topology": ...}`). Falls back to the full session detail endpoint on older backends that
 * do not expose the lightweight route (404/405) so the transcript is not re-downloaded on
 * normal operation.
 */
export async function fetchSessionTopology(
  sessionId: string,
  signal?: AbortSignal,
  projectId?: string | null,
): Promise<SessionTopology | null> {
  const id = sessionId.trim();
  if (!id) throw new Error("缺少会话 ID");
  const encoded = encodeURIComponent(id);
  const query = scopeQueryString({ projectId });
  const init: RequestInit = {
    headers: { Accept: "application/json" },
    cache: "no-store",
    signal,
  };
  let res = await fetch(`/api/sessions/${encoded}/topology${query}`, init);
  if ((res.status === 404 || res.status === 405) && !signal?.aborted) {
    // Older backend without the lightweight endpoint: fall back to the session detail payload.
    res = await fetch(`/api/sessions/${encoded}${query}`, init);
  }
  if (!res.ok) throw new Error(await readErrorMessage(res));
  const data: unknown = await res.json();
  if (!isRecord(data)) return null;
  // Tolerate both the documented `{ topology }` wrapper and a bare topology object.
  return normalizeTopology("topology" in data ? data.topology : data);
}

export interface TopologyLayoutPoint {
  x: number;
  y: number;
}

/** Real node card size (kept in sync with the canvas card and used for port/routing geometry). */
export const TOPOLOGY_NODE_WIDTH = 220;
export const TOPOLOGY_NODE_HEIGHT = 56;
const LAYOUT_NODE_W = TOPOLOGY_NODE_WIDTH;
const LAYOUT_NODE_H = TOPOLOGY_NODE_HEIGHT;
/** LR: horizontal room between columns is the routing corridor (and holds edge labels). */
const LAYOUT_LR_COL_GAP = 128;
const LAYOUT_LR_ROW_GAP = 24;
/** TB: vertical room between rows is the routing corridor (and holds edge labels). */
const LAYOUT_TB_COL_GAP = 32;
const LAYOUT_TB_ROW_GAP = 96;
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

/** Edge-kind priority for barycenter ordering: attack paths dominate, network links barely pull. */
const EDGE_KIND_WEIGHT: Record<TopologyEdgeKind, number> = {
  attack: 8,
  trust: 4,
  other: 3,
  membership: 2,
  network: 1,
};

interface WeightedNeighbor {
  id: string;
  weight: number;
}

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
 * deterministically by lowest remaining in-degree, then original order), latest-layer tightening
 * (pull nodes toward their earliest forward successor while keeping every forward edge strictly
 * increasing, then compress empty layers), initial ordering grouped by kind/subnet, then several
 * weighted barycenter sweeps (through dummy chains for long edges) to reduce edge crossings.
 */
function layoutComponent(
  memberIds: string[],
  order: Map<string, number>,
  nodeById: Map<string, TopologyNode>,
  adjacency: Map<string, WeightedNeighbor[]>,
  predecessors: Map<string, string[]>,
  neighbors: Map<string, WeightedNeighbor[]>,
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
      const nextId = next.id;
      const remaining = (remainingInDegree.get(nextId) ?? 0) - 1;
      remainingInDegree.set(nextId, remaining);
      if (remaining === 0) queue.push(nextId);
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

  let maxEarliestLayer = 0;
  for (const value of layerOf.values()) maxEarliestLayer = Math.max(maxEarliestLayer, value);
  const earliestLayers: string[][] = Array.from({ length: maxEarliestLayer + 1 }, () => []);
  for (const id of memberIds) {
    const layerIndex = layerOf.get(id) ?? 0;
    earliestLayers[layerIndex]?.push(id);
  }

  // Latest-layer tightening: process layers from the back. A node moves to just before its earliest
  // forward successor (`min(latest[succ] - 1)` over successors whose earliest layer is later);
  // nodes without such a successor stay at their earliest layer. Backward/cycle-breaking edges
  // (successor earliest <= node earliest) are ignored so cycle edges never get pulled the wrong
  // way, and the result is clamped to the earliest layer. Empty layers are compressed afterwards.
  const latestLayerOf = new Map<string, number>();
  for (let layerIndex = maxEarliestLayer; layerIndex >= 0; layerIndex -= 1) {
    for (const id of earliestLayers[layerIndex] ?? []) {
      let latest: number | null = null;
      for (const successor of adjacency.get(id) ?? []) {
        const successorEarliest = layerOf.get(successor.id);
        if (successorEarliest === undefined || successorEarliest <= layerIndex) continue;
        const successorLatest = latestLayerOf.get(successor.id);
        if (successorLatest === undefined) continue;
        const candidate = successorLatest - 1;
        latest = latest === null ? candidate : Math.min(latest, candidate);
      }
      latestLayerOf.set(id, Math.max(layerIndex, latest ?? layerIndex));
    }
  }
  const usedLayerValues = [...new Set(latestLayerOf.values())].sort((a, b) => a - b);
  const compressedLayer = new Map<number, number>();
  for (let index = 0; index < usedLayerValues.length; index += 1) {
    const value = usedLayerValues[index];
    if (value !== undefined) compressedLayer.set(value, index);
  }
  const finalLayerOf = new Map<string, number>();
  for (const id of memberIds) {
    finalLayerOf.set(id, compressedLayer.get(latestLayerOf.get(id) ?? 0) ?? 0);
  }
  const layers: string[][] = usedLayerValues.map(() => []);
  for (const id of memberIds) {
    const layerIndex = finalLayerOf.get(id) ?? 0;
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

  // Insert dummy entries for long edges (spanning two or more layers) so the barycenter sweeps
  // account for edges that skip layers instead of only direct neighbours. Each hop keeps the
  // original edge's weight so attack paths pull their dummy chain as strongly as direct edges.
  const realIds = new Set(memberIds);
  const entryLayer = new Map<string, number>();
  const entryNeighbors = new Map<string, WeightedNeighbor[]>();
  const addEntryNeighbor = (a: string, b: string, weight: number) => {
    const listA = entryNeighbors.get(a);
    if (listA) listA.push({ id: b, weight });
    else entryNeighbors.set(a, [{ id: b, weight }]);
    const listB = entryNeighbors.get(b);
    if (listB) listB.push({ id: a, weight });
    else entryNeighbors.set(b, [{ id: a, weight }]);
  };
  for (let layerIndex = 0; layerIndex < layers.length; layerIndex += 1) {
    for (const id of layers[layerIndex] ?? []) {
      entryLayer.set(id, layerIndex);
      if (!entryNeighbors.has(id)) entryNeighbors.set(id, []);
    }
  }
  const dummyPrefix = "\u0000topology-dummy:";
  let dummySequence = 0;
  const createDummyId = () => {
    let id = `${dummyPrefix}${dummySequence}`;
    dummySequence += 1;
    while (realIds.has(id) || entryLayer.has(id)) {
      id = `${dummyPrefix}${dummySequence}`;
      dummySequence += 1;
    }
    return id;
  };
  for (const id of memberIds) {
    for (const neighbor of neighbors.get(id) ?? []) {
      // Deduplicate each undirected pair via original node order.
      if ((order.get(id) ?? 0) >= (order.get(neighbor.id) ?? 0)) continue;
      const layerA = entryLayer.get(id);
      const layerB = entryLayer.get(neighbor.id);
      if (layerA === undefined || layerB === undefined) continue;
      const weight = neighbor.weight;
      addEntryNeighbor(id, neighbor.id, weight);
      if (Math.abs(layerB - layerA) < 2) continue;
      const low = layerA < layerB ? id : neighbor.id;
      const high = layerA < layerB ? neighbor.id : id;
      const lowLayer = Math.min(layerA, layerB);
      const highLayer = Math.max(layerA, layerB);
      let previous = low;
      for (let layerIndex = lowLayer + 1; layerIndex < highLayer; layerIndex += 1) {
        const dummyId = createDummyId();
        entryLayer.set(dummyId, layerIndex);
        entryNeighbors.set(dummyId, []);
        addEntryNeighbor(previous, dummyId, weight);
        layers[layerIndex]?.push(dummyId);
        previous = dummyId;
      }
      addEntryNeighbor(previous, high, weight);
    }
  }

  // Deterministic weighted barycenter sweeps (forward then backward) to reduce weighted edge
  // crossings. Long edges participate through their dummy chains, each hop acting as a unit edge.
  const crossPos = new Map<string, number>();
  const syncPositions = (layer: string[]) => {
    layer.forEach((id, index) => {
      crossPos.set(id, index);
    });
  };
  for (const list of layers) syncPositions(list);
  const orderLayer = (layer: string[], referenceLayer: string[]) => {
    const reference = new Set(referenceLayer);
    // Entries without a neighbour in the reference layer keep their relative slot, rescaled to
    // the reference layer's coordinate space so the barycenter comparison stays meaningful.
    const fallbackScale =
      layer.length > 1 && referenceLayer.length > 1 ? (referenceLayer.length - 1) / (layer.length - 1) : 0;
    const entries = layer.map((id, index) => {
      let weightedSum = 0;
      let totalWeight = 0;
      for (const neighbor of entryNeighbors.get(id) ?? []) {
        if (!reference.has(neighbor.id)) continue;
        const pos = crossPos.get(neighbor.id);
        if (pos === undefined) continue;
        weightedSum += pos * neighbor.weight;
        totalWeight += neighbor.weight;
      }
      return { id, index, barycenter: totalWeight > 0 ? weightedSum / totalWeight : index * fallbackScale };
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
  // Dummy entries only guided the ordering; placement uses the real nodes in their final order.
  const orderedLayers = layers.map((list) => list.filter((id) => realIds.has(id)));

  const maxCount = Math.max(1, ...orderedLayers.map((list) => list.length));
  const isLr = direction === "LR";
  const mainNode = isLr ? LAYOUT_NODE_W : LAYOUT_NODE_H;
  const crossNode = isLr ? LAYOUT_NODE_H : LAYOUT_NODE_W;
  const mainGap = isLr ? LAYOUT_LR_COL_GAP : LAYOUT_TB_ROW_GAP;
  const crossGap = isLr ? LAYOUT_LR_ROW_GAP : LAYOUT_TB_COL_GAP;
  const mainStep = mainNode + mainGap;
  const crossStep = crossNode + crossGap;
  const crossTotal = maxCount * crossNode + (maxCount - 1) * crossGap;
  const mainTotal = orderedLayers.length * mainNode + (orderedLayers.length - 1) * mainGap;
  const positions: Record<string, TopologyLayoutPoint> = {};
  orderedLayers.forEach((list, layerIndex) => {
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
 * lowest remaining in-degree then original order, latest-layer tightening toward forward
 * successors, weighted barycenter sweeps through dummy chains for long edges to keep attack paths
 * straight and reduce crossings), then packed compactly; isolated nodes are arranged in a compact
 * grid. `direction` controls the main axis (LR: layers flow left→right, TB: top→bottom).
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

  const adjacency = new Map<string, WeightedNeighbor[]>();
  const predecessors = new Map<string, string[]>();
  const neighbors = new Map<string, WeightedNeighbor[]>();
  for (const id of order.keys()) {
    adjacency.set(id, []);
    predecessors.set(id, []);
    neighbors.set(id, []);
  }
  // Deduplicate directed/undirected pairs deterministically while keeping the strongest edge kind
  // (e.g. an attack edge wins over a parallel network edge between the same endpoints).
  const directedOrder: string[] = [];
  const directedWeights = new Map<string, number>();
  const undirectedOrder: string[] = [];
  const undirectedWeights = new Map<string, number>();
  for (const edge of edges) {
    if (edge.from === edge.to || !order.has(edge.from) || !order.has(edge.to)) continue;
    const weight = EDGE_KIND_WEIGHT[edge.kind] ?? EDGE_KIND_WEIGHT.other;
    const directedKey = `${edge.from}\u0000${edge.to}`;
    const existingDirected = directedWeights.get(directedKey);
    if (existingDirected === undefined) {
      directedWeights.set(directedKey, weight);
      directedOrder.push(directedKey);
    } else if (weight > existingDirected) {
      directedWeights.set(directedKey, weight);
    }
    let low = edge.from;
    let high = edge.to;
    if (low > high) {
      const swapped = low;
      low = high;
      high = swapped;
    }
    const undirectedKey = `${low}\u0000${high}`;
    const existingUndirected = undirectedWeights.get(undirectedKey);
    if (existingUndirected === undefined) {
      undirectedWeights.set(undirectedKey, weight);
      undirectedOrder.push(undirectedKey);
    } else if (weight > existingUndirected) {
      undirectedWeights.set(undirectedKey, weight);
    }
  }
  for (const key of directedOrder) {
    const separator = key.indexOf("\u0000");
    const from = key.slice(0, separator);
    const to = key.slice(separator + 1);
    adjacency.get(from)?.push({ id: to, weight: directedWeights.get(key) ?? 1 });
    predecessors.get(to)?.push(from);
  }
  for (const key of undirectedOrder) {
    const separator = key.indexOf("\u0000");
    const a = key.slice(0, separator);
    const b = key.slice(separator + 1);
    const weight = undirectedWeights.get(key) ?? 1;
    neighbors.get(a)?.push({ id: b, weight });
    neighbors.get(b)?.push({ id: a, weight });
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
        if (visited.has(next.id)) continue;
        visited.add(next.id);
        stack.push(next.id);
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

// ---------------------------------------------------------------------------
// Flow diagram (fishbone / process tree) extraction
// ---------------------------------------------------------------------------

/** Node kinds promoted to a step card on the process spine. */
const FLOW_STATION_KINDS = new Set<TopologyNodeKind>(["host", "dc", "flag"]);

/** Edge-kind weight for choosing the spine path: attack paths dominate, network links barely pull. */
const FLOW_KIND_WEIGHT: Record<TopologyEdgeKind, number> = {
  attack: 8,
  trust: 4,
  other: 3,
  membership: 2,
  network: 1,
};

const FLOW_STATUS_FACTOR: Record<TopologyEdgeStatus, number> = {
  confirmed: 1,
  potential: 0.6,
  attempted: 0.5,
  failed: 0.2,
};

/** Lower is more representative: confirmed before tentative, attack before network/other. */
const FLOW_EDGE_KIND_PRIORITY: Record<TopologyEdgeKind, number> = {
  attack: 0,
  membership: 1,
  trust: 2,
  network: 3,
  other: 4,
};

const FLOW_EDGE_STATUS_PRIORITY: Record<TopologyEdgeStatus, number> = {
  confirmed: 0,
  potential: 1,
  attempted: 2,
  failed: 3,
};

const FLOW_NODE_STATUS_RANK: Record<TopologyNodeStatus, number> = {
  controlled: 0,
  compromised: 1,
  discovered: 2,
  unknown: 3,
  blocked: 4,
};

/** Bone ordering: attack-relevant evidence first for incoming bones, results first for outgoing. */
const FLOW_BONE_KIND_RANK_IN: Record<TopologyNodeKind, number> = {
  vuln: 0,
  credential: 1,
  user: 2,
  group: 3,
  other: 4,
  host: 5,
  dc: 5,
  flag: 6,
  domain: 7,
  network: 7,
};

const FLOW_BONE_KIND_RANK_OUT: Record<TopologyNodeKind, number> = {
  credential: 0,
  other: 1,
  host: 2,
  dc: 2,
  flag: 3,
  vuln: 4,
  user: 5,
  group: 6,
  domain: 7,
  network: 7,
};

export interface TopologyFlowEdgeGroup {
  /** Stable key `from->to` for the directed pair. */
  key: string;
  from: string;
  to: string;
  /** Every base edge merged into this directed pair (primary first by style priority). */
  edges: TopologyEdge[];
  primary: TopologyEdge;
  kind: TopologyEdgeKind;
  status: TopologyEdgeStatus;
  /** Primary edge label, falling back to the edge-kind label. */
  label: string;
  /** Distinct labels of the merged secondary edges (shown as supporting lines / tooltip). */
  otherLabels: string[];
  edgeCount: number;
  tooltip: string;
}

export interface TopologyFlowBone {
  /** Unique per rendered card (the same node may appear on several station columns). */
  key: string;
  node: TopologyNode;
  /** `in` = evidence / means hitting the station; `out` = result / next step produced by it. */
  role: "in" | "out";
  group: TopologyFlowEdgeGroup;
  /** Off-spine station attached as a branch bone (e.g. attacker-win hanging off wsl). */
  isBranchStation: boolean;
}

export interface TopologyFlowStation {
  node: TopologyNode;
  incoming: TopologyFlowBone[];
  outgoing: TopologyFlowBone[];
}

export interface TopologyFlowArrow {
  from: string;
  to: string;
  group: TopologyFlowEdgeGroup;
}

export interface TopologyFlowChain {
  id: string;
  stations: TopologyFlowStation[];
  arrows: TopologyFlowArrow[];
}

export interface TopologyFlowDiagram {
  chains: TopologyFlowChain[];
  /** Every base node represented in the diagram (stations + bones). */
  placedNodeIds: string[];
}

function flowEdgeStylePriority(edge: TopologyEdge): number {
  return (FLOW_EDGE_STATUS_PRIORITY[edge.status] ?? 9) * 10 + (FLOW_EDGE_KIND_PRIORITY[edge.kind] ?? 9);
}

function flowGroupStylePriority(group: TopologyFlowEdgeGroup): number {
  return (FLOW_EDGE_STATUS_PRIORITY[group.status] ?? 9) * 10 + (FLOW_EDGE_KIND_PRIORITY[group.kind] ?? 9);
}

function flowGroupWeight(group: TopologyFlowEdgeGroup): number {
  const kindWeight = FLOW_KIND_WEIGHT[group.kind] ?? FLOW_KIND_WEIGHT.other;
  const statusFactor = FLOW_STATUS_FACTOR[group.status] ?? FLOW_STATUS_FACTOR.confirmed;
  return kindWeight * statusFactor;
}

function flowNodeStartScore(node: TopologyNode | undefined): number {
  if (!node) return 9;
  if (node.tags.some((tag) => tag.trim().toLowerCase() === "attacker")) return 0;
  if (node.status === "controlled") return 1;
  if (node.status === "compromised") return 2;
  if (node.kind === "host") return 3;
  if (node.kind === "dc") return 4;
  if (node.kind === "flag") return 5;
  return 6;
}

function flowNodeEndScore(node: TopologyNode | undefined): number {
  if (!node) return 9;
  if (node.kind === "flag") return 0;
  if (node.kind === "dc") return 1;
  if (node.kind === "host") return 2;
  return 3;
}

function buildFlowEdgeGroups(edges: TopologyEdge[], labelById: Map<string, string>): TopologyFlowEdgeGroup[] {
  const grouped = new Map<string, TopologyEdge[]>();
  const groupOrder: string[] = [];
  for (const edge of edges) {
    if (edge.from === edge.to) continue;
    const key = `${edge.from}\u0000${edge.to}`;
    const list = grouped.get(key);
    if (list) list.push(edge);
    else {
      grouped.set(key, [edge]);
      groupOrder.push(key);
    }
  }
  const out: TopologyFlowEdgeGroup[] = [];
  for (const key of groupOrder) {
    const list = grouped.get(key) ?? [];
    if (list.length === 0) continue;
    // Array.prototype.sort is stable so equal priorities keep their original order.
    const sorted = [...list].sort((a, b) => flowEdgeStylePriority(a) - flowEdgeStylePriority(b));
    const primary = sorted[0];
    if (!primary) continue;
    const kindMeta = EDGE_KIND_META[primary.kind] ?? EDGE_KIND_META.other;
    const primaryLabel = primary.label.trim();
    const label = primaryLabel || kindMeta.label;
    const seenLabels = new Set<string>([label.toLowerCase()]);
    const otherLabels: string[] = [];
    for (const edge of sorted.slice(1)) {
      const trimmed = edge.label.trim();
      if (!trimmed) continue;
      const lower = trimmed.toLowerCase();
      if (seenLabels.has(lower)) continue;
      seenLabels.add(lower);
      otherLabels.push(trimmed);
    }
    const detailLines = sorted.map((edge) => {
      const edgeKindMeta = EDGE_KIND_META[edge.kind] ?? EDGE_KIND_META.other;
      const edgeStatusMeta = EDGE_STATUS_META[edge.status] ?? EDGE_STATUS_META.confirmed;
      const text = edge.label.trim();
      const head = `${edgeKindMeta.label} · ${edgeStatusMeta.label}${text ? ` · ${text}` : ""}`;
      const notes = edge.notes?.trim();
      return notes ? `• ${head}\n  ${notes}` : `• ${head}`;
    });
    const fromLabel = labelById.get(primary.from) ?? primary.from;
    const toLabel = labelById.get(primary.to) ?? primary.to;
    out.push({
      key: `${primary.from}->${primary.to}`,
      from: primary.from,
      to: primary.to,
      edges: sorted,
      primary,
      kind: primary.kind,
      status: primary.status,
      label,
      otherLabels,
      edgeCount: sorted.length,
      tooltip: `${fromLabel} → ${toLabel}\n${detailLines.join("\n")}`,
    });
  }
  return out;
}

/**
 * Deterministic topological order of one station component. Zero in-degree stations come first
 * (preferring attacker / controlled / compromised hosts, then original order); cycles are broken
 * by picking the best-ranked remaining station so the spine still starts at a sensible source.
 */
function orderFlowStations(
  memberIds: string[],
  stationGroups: TopologyFlowEdgeGroup[],
  nodeById: Map<string, TopologyNode>,
  order: Map<string, number>,
): string[] {
  const memberSet = new Set(memberIds);
  const outgoing = new Map<string, string[]>();
  const remainingIn = new Map<string, number>();
  for (const id of memberIds) {
    outgoing.set(id, []);
    remainingIn.set(id, 0);
  }
  for (const group of stationGroups) {
    if (group.from === group.to) continue;
    if (!memberSet.has(group.from) || !memberSet.has(group.to)) continue;
    outgoing.get(group.from)?.push(group.to);
    remainingIn.set(group.to, (remainingIn.get(group.to) ?? 0) + 1);
  }
  const remaining = new Set(memberIds);
  const result: string[] = [];
  while (remaining.size > 0) {
    const zeroInDegree: string[] = [];
    for (const id of remaining) {
      if ((remainingIn.get(id) ?? 0) === 0) zeroInDegree.push(id);
    }
    const pool = zeroInDegree.length > 0 ? zeroInDegree : [...remaining];
    pool.sort((a, b) => {
      const scoreA = flowNodeStartScore(nodeById.get(a));
      const scoreB = flowNodeStartScore(nodeById.get(b));
      if (scoreA !== scoreB) return scoreA - scoreB;
      return (order.get(a) ?? 0) - (order.get(b) ?? 0);
    });
    const pick = pool[0];
    if (!pick) break;
    remaining.delete(pick);
    result.push(pick);
    for (const nextId of outgoing.get(pick) ?? []) {
      if (!remaining.has(nextId)) continue;
      remainingIn.set(nextId, Math.max(0, (remainingIn.get(nextId) ?? 0) - 1));
    }
  }
  return result;
}

/** Weighted longest path over the DAG induced by the deterministic station order. */
function longestFlowStationPath(
  topoOrder: string[],
  componentGroups: TopologyFlowEdgeGroup[],
  nodeById: Map<string, TopologyNode>,
  order: Map<string, number>,
): { pathIds: string[]; groups: TopologyFlowEdgeGroup[] } {
  const indexOf = new Map<string, number>();
  for (let index = 0; index < topoOrder.length; index += 1) {
    const id = topoOrder[index];
    if (id !== undefined) indexOf.set(id, index);
  }
  const forward = new Map<string, Array<{ to: string; group: TopologyFlowEdgeGroup }>>();
  for (const id of topoOrder) forward.set(id, []);
  for (const group of componentGroups) {
    const fromIndex = indexOf.get(group.from);
    const toIndex = indexOf.get(group.to);
    if (fromIndex === undefined || toIndex === undefined || fromIndex >= toIndex) continue;
    forward.get(group.from)?.push({ to: group.to, group });
  }
  const best = new Map<string, { weight: number; prevId: string | null; prevGroup: TopologyFlowEdgeGroup | null }>();
  for (const id of topoOrder) best.set(id, { weight: 0, prevId: null, prevGroup: null });
  for (const id of topoOrder) {
    const current = best.get(id);
    if (!current) continue;
    for (const edge of forward.get(id) ?? []) {
      const target = best.get(edge.to);
      if (!target) continue;
      const candidate = current.weight + flowGroupWeight(edge.group);
      if (candidate > target.weight + 1e-9) {
        target.weight = candidate;
        target.prevId = id;
        target.prevGroup = edge.group;
      }
    }
  }
  let bestEnd: string | null = null;
  for (const id of topoOrder) {
    if (bestEnd === null) {
      bestEnd = id;
      continue;
    }
    const entry = best.get(id);
    const current = best.get(bestEnd);
    if (!entry || !current) continue;
    if (entry.weight > current.weight + 1e-9) {
      bestEnd = id;
    } else if (Math.abs(entry.weight - current.weight) <= 1e-9) {
      const endScoreA = flowNodeEndScore(nodeById.get(id));
      const endScoreB = flowNodeEndScore(nodeById.get(bestEnd));
      if (endScoreA !== endScoreB) {
        if (endScoreA < endScoreB) bestEnd = id;
      } else if ((order.get(id) ?? 0) < (order.get(bestEnd) ?? 0)) {
        bestEnd = id;
      }
    }
  }
  if (!bestEnd) return { pathIds: topoOrder.slice(0, 1), groups: [] };
  const pathIds: string[] = [];
  const groups: TopologyFlowEdgeGroup[] = [];
  let cursor: string | null = bestEnd;
  const guard = new Set<string>();
  while (cursor && !guard.has(cursor)) {
    guard.add(cursor);
    pathIds.push(cursor);
    const entry = best.get(cursor);
    if (entry?.prevId && entry.prevGroup) {
      groups.push(entry.prevGroup);
      cursor = entry.prevId;
    } else {
      cursor = null;
    }
  }
  pathIds.reverse();
  groups.reverse();
  return { pathIds, groups };
}

function compareFlowBones(
  role: "in" | "out",
  a: TopologyFlowBone,
  b: TopologyFlowBone,
  order: Map<string, number>,
): number {
  const rankMap = role === "in" ? FLOW_BONE_KIND_RANK_IN : FLOW_BONE_KIND_RANK_OUT;
  const kindA = rankMap[a.node.kind] ?? 9;
  const kindB = rankMap[b.node.kind] ?? 9;
  if (kindA !== kindB) return kindA - kindB;
  const statusA = FLOW_NODE_STATUS_RANK[a.node.status] ?? 9;
  const statusB = FLOW_NODE_STATUS_RANK[b.node.status] ?? 9;
  if (statusA !== statusB) return statusA - statusB;
  const styleA = flowGroupStylePriority(a.group);
  const styleB = flowGroupStylePriority(b.group);
  if (styleA !== styleB) return styleA - styleB;
  const orderA = order.get(a.node.id) ?? 0;
  const orderB = order.get(b.node.id) ?? 0;
  if (orderA !== orderB) return orderA - orderB;
  return a.key < b.key ? -1 : a.key > b.key ? 1 : 0;
}

function compareFlowChains(a: TopologyFlowChain, b: TopologyFlowChain, order: Map<string, number>): number {
  const aNode = a.stations[0]?.node;
  const bNode = b.stations[0]?.node;
  if (!aNode || !bNode) return aNode ? -1 : bNode ? 1 : 0;
  const scoreA = flowNodeStartScore(aNode);
  const scoreB = flowNodeStartScore(bNode);
  if (scoreA !== scoreB) return scoreA - scoreB;
  const orderA = order.get(aNode.id) ?? 0;
  const orderB = order.get(bNode.id) ?? 0;
  if (orderA !== orderB) return orderA - orderB;
  return a.id < b.id ? -1 : a.id > b.id ? 1 : 0;
}

function pseudoRootKindRank(kind: TopologyNodeKind | undefined): number {
  switch (kind) {
    case "host":
    case "dc":
      return 0;
    case "flag":
      return 1;
    case "credential":
      return 2;
    case "vuln":
      return 3;
    case "user":
      return 4;
    case "group":
      return 5;
    default:
      return 6;
  }
}

interface UndirectedLink {
  other: string;
  group: TopologyFlowEdgeGroup;
}

/**
 * Extract the fishbone / process-tree structure from a topology (runs `filterFlowTopology` first):
 * - stations = host/dc/flag nodes; the spine is the deterministic weighted longest path between
 *   stations (attack edges weigh most, confirmed statuses weigh most), one chain per component;
 * - stations outside the spine attach to their closest spine station as branch bones;
 * - every remaining node becomes an incoming/outgoing bone of its station, carrying the merged
 *   edge group (kind/status/label/tooltip). Nodes connected to several stations appear under each
 *   station with that station's own edge label; station-less components are anchored on a pseudo
 *   station so every flow-base node is represented exactly once per station column.
 */
export function buildTopologyFlowDiagram(
  topology: Pick<SessionTopology, "nodes" | "edges"> | null | undefined,
): TopologyFlowDiagram {
  const base = filterFlowTopology(topology);
  const nodeById = new Map<string, TopologyNode>();
  const order = new Map<string, number>();
  const labelById = new Map<string, string>();
  for (const node of base.nodes) {
    if (nodeById.has(node.id)) continue;
    nodeById.set(node.id, node);
    order.set(node.id, order.size);
    labelById.set(node.id, node.label);
  }
  const allGroups = buildFlowEdgeGroups(base.edges, labelById);
  const stationIds = base.nodes.filter((node) => FLOW_STATION_KINDS.has(node.kind)).map((node) => node.id);
  const stationSet = new Set(stationIds);
  const stationGroups = allGroups.filter(
    (group) => stationSet.has(group.from) && stationSet.has(group.to) && group.from !== group.to,
  );

  const stationAdj = new Map<string, Set<string>>();
  for (const id of stationIds) stationAdj.set(id, new Set());
  for (const group of stationGroups) {
    stationAdj.get(group.from)?.add(group.to);
    stationAdj.get(group.to)?.add(group.from);
  }
  const stationGroupByPair = new Map<string, TopologyFlowEdgeGroup>();
  for (const group of stationGroups) stationGroupByPair.set(`${group.from}\u0000${group.to}`, group);

  interface ChainBuilder {
    stations: TopologyFlowStation[];
    stationById: Map<string, TopologyFlowStation>;
    arrows: TopologyFlowArrow[];
  }
  const chains: ChainBuilder[] = [];
  const stationColumn = new Map<string, { chain: ChainBuilder; station: TopologyFlowStation }>();

  // 1. Build one spine chain per station connected component.
  const visitedStations = new Set<string>();
  const stationComponents: Array<{ componentIds: string[]; pathIds: string[]; pathGroups: TopologyFlowEdgeGroup[] }> =
    [];
  for (const start of stationIds) {
    if (visitedStations.has(start)) continue;
    const stack = [start];
    visitedStations.add(start);
    const componentIds: string[] = [];
    while (stack.length > 0) {
      const id = stack.pop();
      if (id === undefined) continue;
      componentIds.push(id);
      for (const next of stationAdj.get(id) ?? []) {
        if (visitedStations.has(next)) continue;
        visitedStations.add(next);
        stack.push(next);
      }
    }
    componentIds.sort((a, b) => (order.get(a) ?? 0) - (order.get(b) ?? 0));
    const componentSet = new Set(componentIds);
    const componentGroups = stationGroups.filter((group) => componentSet.has(group.from) && componentSet.has(group.to));
    const topoOrder = orderFlowStations(componentIds, stationGroups, nodeById, order);
    const { pathIds, groups } = longestFlowStationPath(topoOrder, componentGroups, nodeById, order);
    stationComponents.push({ componentIds, pathIds, pathGroups: groups });
  }

  // Sort chains so the attacker / entry spine comes first; deterministic by original node order.
  stationComponents.sort((a, b) => {
    const aFirst = a.pathIds[0];
    const bFirst = b.pathIds[0];
    const scoreA = flowNodeStartScore(aFirst ? nodeById.get(aFirst) : undefined);
    const scoreB = flowNodeStartScore(bFirst ? nodeById.get(bFirst) : undefined);
    if (scoreA !== scoreB) return scoreA - scoreB;
    return (order.get(aFirst ?? "") ?? 0) - (order.get(bFirst ?? "") ?? 0);
  });

  const placedIds = new Set<string>();

  for (const component of stationComponents) {
    const { componentIds, pathIds, pathGroups } = component;
    const pathSet = new Set(pathIds);
    const componentSet = new Set(componentIds);
    const stations: TopologyFlowStation[] = [];
    const stationById = new Map<string, TopologyFlowStation>();
    for (const id of pathIds) {
      const node = nodeById.get(id);
      if (!node) continue;
      const station: TopologyFlowStation = { node, incoming: [], outgoing: [] };
      stations.push(station);
      stationById.set(id, station);
      placedIds.add(id);
    }
    const chain: ChainBuilder = { stations, stationById, arrows: [] };
    for (const station of stations) {
      stationColumn.set(station.node.id, { chain, station });
    }
    // Arrows along the spine (merged groups chosen by the longest-path DP).
    for (let index = 0; index < pathIds.length - 1; index += 1) {
      const from = pathIds[index];
      const to = pathIds[index + 1];
      if (!from || !to) continue;
      const group = pathGroups[index] ?? stationGroupByPair.get(`${from}\u0000${to}`);
      if (group) chain.arrows.push({ from, to, group });
    }

    // Branch stations: non-spine stations attach to the nearest spine station as branch bones.
    const branchTargets = new Map<
      string,
      { targetStationId: string; group: TopologyFlowEdgeGroup; role: "in" | "out" }
    >();
    for (const id of componentIds) {
      if (pathSet.has(id)) continue;
      const incident = stationGroups.filter((group) => group.from === id || group.to === id);
      const direct = incident.filter((group) => pathSet.has(group.from === id ? group.to : group.from));
      if (direct.length > 0) {
        const sorted = [...direct].sort((a, b) => {
          const style = flowGroupStylePriority(a) - flowGroupStylePriority(b);
          if (style !== 0) return style;
          const weight = flowGroupWeight(b) - flowGroupWeight(a);
          if (weight !== 0) return weight;
          const indexA = allGroups.indexOf(a);
          const indexB = allGroups.indexOf(b);
          return indexA - indexB;
        });
        const group = sorted[0];
        if (group) {
          const targetStationId = group.from === id ? group.to : group.from;
          branchTargets.set(id, {
            targetStationId,
            group,
            role: group.from === id ? "in" : "out",
          });
        }
        continue;
      }
      // Fallback: BFS through the station graph to the nearest spine station.
      const queue = [id];
      const seen = new Set<string>([id]);
      const parent = new Map<string, string>();
      let target: string | null = null;
      while (queue.length > 0) {
        const current = queue.shift();
        if (current === undefined) continue;
        if (current !== id && pathSet.has(current)) {
          target = current;
          break;
        }
        for (const next of stationAdj.get(current) ?? []) {
          if (!componentSet.has(next) || seen.has(next)) continue;
          seen.add(next);
          parent.set(next, current);
          queue.push(next);
        }
      }
      if (!target) continue;
      let hop = target;
      const guard = new Set<string>();
      while (guard.size <= componentIds.length) {
        const prev = parent.get(hop);
        if (!prev || prev === id) break;
        if (guard.has(hop)) break;
        guard.add(hop);
        hop = prev;
      }
      const hopGroup =
        stationGroups.find((group) => group.from === id && group.to === hop) ??
        stationGroups.find((group) => group.from === hop && group.to === id);
      if (!hopGroup) continue;
      branchTargets.set(id, {
        targetStationId: target,
        group: hopGroup,
        role: hopGroup.from === id ? "in" : "out",
      });
    }

    // 2. Distribute base edge groups incident to a station into station bone columns.
    for (const group of allGroups) {
      const fromIsStation = stationSet.has(group.from);
      const toIsStation = stationSet.has(group.to);
      if (fromIsStation && toIsStation) continue;
      if (!fromIsStation && !toIsStation) continue;
      const endpointStationId = fromIsStation ? group.from : group.to;
      const otherId = fromIsStation ? group.to : group.from;
      const otherNode = nodeById.get(otherId);
      if (!otherNode) continue;
      const targetStationId = pathSet.has(endpointStationId)
        ? endpointStationId
        : (branchTargets.get(endpointStationId)?.targetStationId ?? null);
      if (!targetStationId) continue;
      const station = stationById.get(targetStationId);
      if (!station) continue;
      const role: "in" | "out" = group.from === endpointStationId ? "out" : "in";
      const bone: TopologyFlowBone = {
        key: `bone:${targetStationId}:${endpointStationId}:${otherId}:${role}:${group.key}`,
        node: otherNode,
        role,
        group,
        isBranchStation: false,
      };
      if (role === "in") station.incoming.push(bone);
      else station.outgoing.push(bone);
      placedIds.add(otherId);
    }

    // 3. Add branch station bones (and their attachments) to the target station column.
    for (const [branchId, target] of branchTargets) {
      const branchNode = nodeById.get(branchId);
      const station = stationById.get(target.targetStationId);
      if (!branchNode || !station) continue;
      const bone: TopologyFlowBone = {
        key: `branch:${target.targetStationId}:${branchId}:${target.role}`,
        node: branchNode,
        role: target.role,
        group: target.group,
        isBranchStation: true,
      };
      if (target.role === "in") station.incoming.push(bone);
      else station.outgoing.push(bone);
      placedIds.add(branchId);
    }

    chains.push(chain);
  }

  // 4. Global undirected adjacency for leftovers / station-less components.
  const undirected = new Map<string, UndirectedLink[]>();
  for (const id of nodeById.keys()) undirected.set(id, []);
  for (const group of allGroups) {
    undirected.get(group.from)?.push({ other: group.to, group });
    undirected.get(group.to)?.push({ other: group.from, group });
  }

  const placeLeftoverOnStation = (
    nodeId: string,
    station: TopologyFlowStation,
    group: TopologyFlowEdgeGroup,
    role: "in" | "out",
  ) => {
    const node = nodeById.get(nodeId);
    if (!node) return;
    const bone: TopologyFlowBone = {
      key: `leftover:${station.node.id}:${nodeId}:${role}`,
      node,
      role,
      group,
      isBranchStation: false,
    };
    if (role === "in") station.incoming.push(bone);
    else station.outgoing.push(bone);
    placedIds.add(nodeId);
  };

  for (const start of nodeById.keys()) {
    if (placedIds.has(start)) continue;
    // BFS: first try to reach a spine station; otherwise collect the station-less component.
    const queue = [start];
    const seen = new Set<string>([start]);
    const firstHop = new Map<string, { prev: string; group: TopologyFlowEdgeGroup }>();
    let found: string | null = null;
    while (queue.length > 0) {
      const current = queue.shift();
      if (current === undefined) continue;
      if (current !== start && stationColumn.has(current)) {
        found = current;
        break;
      }
      for (const link of undirected.get(current) ?? []) {
        if (seen.has(link.other)) continue;
        seen.add(link.other);
        const priorFirst = firstHop.get(current)?.group;
        firstHop.set(link.other, { prev: current, group: current === start ? link.group : (priorFirst ?? link.group) });
        queue.push(link.other);
      }
    }
    if (found) {
      const station = stationColumn.get(found)?.station;
      const hopGroup = firstHop.get(found)?.group;
      if (!station || !hopGroup) continue;
      const role: "in" | "out" = hopGroup.from === start ? "in" : "out";
      placeLeftoverOnStation(start, station, hopGroup, role);
      continue;
    }
    // Station-less component: promote one anchor node to a pseudo station so nothing disappears.
    const componentIds = [...seen].sort((a, b) => (order.get(a) ?? 0) - (order.get(b) ?? 0));
    const degreeOf = (id: string) => undirected.get(id)?.length ?? 0;
    const rootId = [...componentIds].sort((a, b) => {
      const rankA = pseudoRootKindRank(nodeById.get(a)?.kind);
      const rankB = pseudoRootKindRank(nodeById.get(b)?.kind);
      if (rankA !== rankB) return rankA - rankB;
      const degreeA = degreeOf(a);
      const degreeB = degreeOf(b);
      if (degreeA !== degreeB) return degreeB - degreeA;
      return (order.get(a) ?? 0) - (order.get(b) ?? 0);
    })[0];
    const rootNode = rootId ? nodeById.get(rootId) : undefined;
    if (!rootId || !rootNode) continue;
    const rootStation: TopologyFlowStation = { node: rootNode, incoming: [], outgoing: [] };
    placedIds.add(rootId);
    for (const group of allGroups) {
      if (group.from !== rootId && group.to !== rootId) continue;
      const otherId = group.from === rootId ? group.to : group.from;
      if (otherId === rootId) continue;
      const otherNode = nodeById.get(otherId);
      if (!otherNode) continue;
      const role: "in" | "out" = group.from === rootId ? "out" : "in";
      const bone: TopologyFlowBone = {
        key: `pseudo:${rootId}:${otherId}:${role}:${group.key}`,
        node: otherNode,
        role,
        group,
        isBranchStation: false,
      };
      if (role === "in") rootStation.incoming.push(bone);
      else rootStation.outgoing.push(bone);
      placedIds.add(otherId);
    }
    // Remaining nodes of the component connect transitively: attach to the root via first-hop edge.
    for (const nodeId of componentIds) {
      if (placedIds.has(nodeId)) continue;
      const queue2 = [nodeId];
      const seen2 = new Set<string>([nodeId]);
      const firstHop2 = new Map<string, TopologyFlowEdgeGroup>();
      let hitRoot = false;
      while (queue2.length > 0 && !hitRoot) {
        const current = queue2.shift();
        if (current === undefined) continue;
        for (const link of undirected.get(current) ?? []) {
          if (seen2.has(link.other)) continue;
          seen2.add(link.other);
          firstHop2.set(link.other, current === nodeId ? link.group : (firstHop2.get(current) ?? link.group));
          if (link.other === rootId) {
            hitRoot = true;
            break;
          }
          queue2.push(link.other);
        }
      }
      const group = firstHop2.get(rootId);
      if (!group) continue;
      const role: "in" | "out" = group.from === nodeId ? "in" : "out";
      placeLeftoverOnStation(nodeId, rootStation, group, role);
    }
    const pseudoChain: ChainBuilder = {
      stations: [rootStation],
      stationById: new Map([[rootId, rootStation]]),
      arrows: [],
    };
    chains.push(pseudoChain);
  }

  // 5. Sort bones per station and finalize deterministic chain ids / order.
  for (const chain of chains) {
    for (const station of chain.stations) {
      station.incoming.sort((a, b) => compareFlowBones("in", a, b, order));
      station.outgoing.sort((a, b) => compareFlowBones("out", a, b, order));
    }
  }
  const finalized: TopologyFlowChain[] = chains.map((chain) => ({
    id: chain.stations[0]?.node.id ?? "chain",
    stations: chain.stations,
    arrows: chain.arrows,
  }));
  finalized.sort((a, b) => compareFlowChains(a, b, order));
  const usedIds = new Map<string, number>();
  const withIds = finalized.map((chain) => {
    const count = usedIds.get(chain.id) ?? 0;
    usedIds.set(chain.id, count + 1);
    return count === 0 ? chain : { ...chain, id: `${chain.id}#${count}` };
  });
  const placedNodeIds: string[] = [];
  const placedSeen = new Set<string>();
  for (const chain of withIds) {
    for (const station of chain.stations) {
      if (!placedSeen.has(station.node.id)) {
        placedSeen.add(station.node.id);
        placedNodeIds.push(station.node.id);
      }
      for (const bone of [...station.incoming, ...station.outgoing]) {
        if (!placedSeen.has(bone.node.id)) {
          placedSeen.add(bone.node.id);
          placedNodeIds.push(bone.node.id);
        }
      }
    }
  }
  return { chains: withIds, placedNodeIds };
}
