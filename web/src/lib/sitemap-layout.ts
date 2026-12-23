// Pure tree layout, reference formatting and AI trace matching helpers (zero React / DOM deps).

export interface SitemapLayoutItem {
  id: string;
  parentId: string | null;
  childrenIds: string[];
  width: number;
  height: number;
}

export interface SitemapLayoutPoint {
  x: number;
  y: number;
}

const MAX_DEPTH = 12;
const LR_STEP_X = 320;
const LR_STEP_Y = 112;
const TB_STEP_Y = 140;
const TB_STEP_X = 330;
const LEAF_GRID_MIN = 8;
const LEAF_GRID_TARGET_ASPECT = 1.3;

/**
 * Deterministic non-overlapping tidy tree layout with pinned-position override.
 * Coordinates returned are top-left positions, compatible with React Flow node positions.
 */
export function layoutSitemapTree(
  nodes: SitemapLayoutItem[],
  direction: "LR" | "TB",
  pinned: Record<string, SitemapLayoutPoint>,
): Record<string, SitemapLayoutPoint> {
  const map = new Map<string, SitemapLayoutItem>();
  for (const item of nodes) {
    if (item?.id && !map.has(item.id)) map.set(item.id, item);
  }

  const childrenOf = new Map<string, string[]>();
  for (const item of map.values()) {
    const list: string[] = [];
    const seen = new Set<string>();
    for (const cid of item.childrenIds ?? []) {
      if (cid && cid !== item.id && map.has(cid) && !seen.has(cid)) {
        seen.add(cid);
        list.push(cid);
      }
    }
    for (const other of map.values()) {
      if (other.parentId === item.id && other.id !== item.id && !seen.has(other.id)) {
        seen.add(other.id);
        list.push(other.id);
      }
    }
    childrenOf.set(item.id, list);
  }

  const roots: string[] = [];
  for (const item of map.values()) {
    if (!item.parentId || !map.has(item.parentId)) roots.push(item.id);
  }

  const result: Record<string, SitemapLayoutPoint> = {};
  const visited = new Set<string>();
  const crossStep = direction === "LR" ? LR_STEP_Y : TB_STEP_X;
  const mainStep = direction === "LR" ? LR_STEP_X : TB_STEP_Y;
  let cursor = 0;

  const isLeafNode = (id: string): boolean => {
    const kids = childrenOf.get(id) ?? [];
    return kids.every((k) => k === id || !map.has(k));
  };

  const place = (id: string, depth: number, onStack: Set<string>): number => {
    const item = map.get(id);
    if (!item) return 0;
    visited.add(id);
    onStack.add(id);

    const kids = depth < MAX_DEPTH ? (childrenOf.get(id) ?? []) : [];
    const leafKids: string[] = [];
    const branchKids: string[] = [];
    for (const kid of kids) {
      if (visited.has(kid) || onStack.has(kid)) continue;
      if (isLeafNode(kid)) leafKids.push(kid);
      else branchKids.push(kid);
    }

    const childCenters: number[] = [];
    const totalKids = leafKids.length + branchKids.length;

    // Many sibling leaves (e.g. a site with dozens of JS bundles) would form one very tall
    // single column and force fitView to a tiny zoom. Lay them out as a wrapped grid instead.
    if (leafKids.length >= LEAF_GRID_MIN && totalKids >= LEAF_GRID_MIN) {
      const grid = leafKids;
      const n = grid.length;
      const ratio = crossStep / mainStep;
      const cols = Math.max(
        1,
        Math.round(
          Math.sqrt(direction === "LR" ? LEAF_GRID_TARGET_ASPECT * n * ratio : (n * ratio) / LEAF_GRID_TARGET_ASPECT),
        ),
      );
      const rows = Math.max(1, Math.ceil(n / cols));
      const base = cursor * crossStep;
      cursor += rows;
      const rowsPerCol = Math.ceil(n / cols);
      for (let idx = 0; idx < n; idx += 1) {
        const kid = grid[idx];
        const kidItem = map.get(kid);
        if (!kidItem) continue;
        const col = Math.floor(idx / rowsPerCol);
        const row = idx % rowsPerCol;
        const kidDepth = depth + 1 + col;
        const center = base + row * crossStep + crossStep / 2;
        const w = Number.isFinite(kidItem.width) && kidItem.width > 0 ? kidItem.width : 280;
        const h = Number.isFinite(kidItem.height) && kidItem.height > 0 ? kidItem.height : 76;
        if (direction === "LR") {
          result[kid] = { x: Math.round(kidDepth * mainStep), y: Math.round(center - h / 2) };
        } else {
          result[kid] = { x: Math.round(center - w / 2), y: Math.round(kidDepth * mainStep) };
        }
        visited.add(kid);
        childCenters.push(center);
      }
      // Center the parent across the grid block.
      if (rows > 0 && n > 0) {
        const blockCenter = base + ((rows - 1) * crossStep + crossStep) / 2;
        childCenters.length = 0;
        childCenters.push(blockCenter);
      }
    } else {
      for (const kid of leafKids) {
        if (visited.has(kid) || onStack.has(kid)) continue;
        childCenters.push(place(kid, depth + 1, onStack));
      }
    }

    for (const kid of branchKids) {
      if (visited.has(kid) || onStack.has(kid)) continue;
      childCenters.push(place(kid, depth + 1, onStack));
    }
    onStack.delete(id);

    let center: number;
    if (childCenters.length > 0) {
      center = (Math.min(...childCenters) + Math.max(...childCenters)) / 2;
    } else {
      center = cursor * crossStep + crossStep / 2;
      cursor += 1;
    }

    const w = Number.isFinite(item.width) && item.width > 0 ? item.width : 280;
    const h = Number.isFinite(item.height) && item.height > 0 ? item.height : 76;
    if (direction === "LR") {
      result[id] = { x: Math.round(depth * mainStep), y: Math.round(center - h / 2) };
    } else {
      result[id] = { x: Math.round(center - w / 2), y: Math.round(depth * mainStep) };
    }
    return center;
  };

  const stack = new Set<string>();
  for (const rootId of roots) {
    if (!visited.has(rootId)) place(rootId, 0, stack);
  }
  // Any nodes only reachable through cycles still get a deterministic slot.
  for (const id of map.keys()) {
    if (!visited.has(id)) place(id, 0, stack);
  }

  for (const [id, pos] of Object.entries(pinned ?? {})) {
    if (!map.has(id) || !pos) continue;
    if (Number.isFinite(pos.x) && Number.isFinite(pos.y)) {
      result[id] = { x: pos.x, y: pos.y };
    }
  }

  return result;
}

interface MergeableChild {
  id: string;
}

/**
 * Merge children by id: keeps original order, updates fields of existing entries, appends new ones.
 * With `replace: true`, returns deduplicated incoming list only.
 */
export function mergeChildrenById<T extends MergeableChild>(
  existing: T[],
  incoming: T[],
  options?: { replace?: boolean },
): T[] {
  if (options?.replace) {
    const seen = new Set<string>();
    const out: T[] = [];
    for (const item of incoming) {
      if (!item?.id || seen.has(item.id)) continue;
      seen.add(item.id);
      out.push(item);
    }
    return out;
  }

  const incomingMap = new Map<string, T>();
  const incomingOrder: string[] = [];
  for (const item of incoming) {
    if (!item?.id) continue;
    if (!incomingMap.has(item.id)) incomingOrder.push(item.id);
    incomingMap.set(item.id, item);
  }

  const existingIds = new Set<string>();
  const out: T[] = [];
  for (const item of existing) {
    if (!item?.id || existingIds.has(item.id)) continue;
    existingIds.add(item.id);
    out.push(incomingMap.get(item.id) ?? item);
  }
  for (const id of incomingOrder) {
    if (!existingIds.has(id)) {
      existingIds.add(id);
      const item = incomingMap.get(id);
      if (item) out.push(item);
    }
  }
  return out;
}

// ---------------------------------------------------------------------------
// Markdown reference formatting
// ---------------------------------------------------------------------------

interface RefEndpointMeta {
  methods?: string[];
  hidden?: boolean;
  query_keys?: string[];
  param_hints?: string[];
  last_status?: number | null;
  statuses?: number[];
  confidence?: string;
  cross_origin?: boolean;
  sources?: string[];
}

interface RefScriptMeta {
  size_bytes?: number;
  truncated?: boolean;
  third_party?: boolean;
  endpoint_count?: number;
}

export interface SitemapRefNode {
  id: string;
  kind: string;
  label: string;
  title?: string;
  url: string | null;
  path?: string | null;
  endpoint?: RefEndpointMeta | null;
  script?: RefScriptMeta | null;
}

export interface SitemapRefDetailInput {
  resolved_url?: string | null;
  raw_samples?: string[];
  sources?: Array<{
    script_url: string;
    snippet: string;
    line?: number;
    column?: number;
    inferred_method?: string | null;
  }>;
  traffic_samples?: Array<{ method?: string; url?: string; status?: number | null }>;
}

export function sitemapRefFileName(count: number): string {
  const n = Number.isFinite(count) ? Math.max(1, Math.floor(count)) : 1;
  return `路线图引用-${n}项.md`;
}

function kindLabel(kind: string): string {
  if (kind === "endpoint") return "接口路径";
  if (kind === "script") return "JS 文件";
  if (kind === "site") return "网站";
  if (kind === "browser") return "浏览器实例";
  return "节点";
}

function confidenceLabel(confidence: string): string {
  if (confidence === "callsite") return "调用点提取";
  if (confidence === "traffic") return "真实流量观测";
  return "字符串字面量";
}

export function buildNodeReferenceMarkdown(
  nodes: SitemapRefNode[],
  details?: Array<SitemapRefDetailInput | null>,
): string {
  const count = nodes.length;
  const lines: string[] = [
    `# 路径图入口引用（${count} 项）`,
    "",
    "来源：0xSY 路径路线图（浏览器 → 网站 → JS → URL 路径）",
    "",
  ];

  nodes.forEach((node, index) => {
    const detail = details?.[index] ?? null;
    const ep = node.endpoint ?? null;
    const resolved = detail?.resolved_url || node.url || "";
    lines.push(`## ${node.label || node.id}`);
    lines.push(`- 类型: ${kindLabel(node.kind)}`);
    lines.push(`- 节点 ID: ${node.id}`);
    if (resolved) lines.push(`- 完整地址: ${resolved}`);
    if (node.path && node.path !== resolved) lines.push(`- 路径: ${node.path}`);

    if (ep) {
      const inferred = detail?.sources?.find((s) => s.inferred_method)?.inferred_method;
      const methodsText = ep.methods && ep.methods.length > 0 ? ep.methods.join(" / ") : inferred || "未知（静态提取）";
      lines.push(`- 方法: ${methodsText}`);
      if (ep.hidden) {
        lines.push("- 状态: 仅 JS 提取（未请求）");
      } else if (ep.last_status !== null && ep.last_status !== undefined) {
        const history = ep.statuses && ep.statuses.length > 0 ? `（历史: ${ep.statuses.join(", ")}）` : "";
        lines.push(`- 状态: 已观测 ${ep.last_status}${history}`);
      } else {
        lines.push("- 状态: 已观测请求（状态码未知）");
      }
      if (ep.query_keys && ep.query_keys.length > 0) lines.push(`- Query 参数: ${ep.query_keys.join(", ")}`);
      if (ep.param_hints && ep.param_hints.length > 0) lines.push(`- 模板参数提示: ${ep.param_hints.join(", ")}`);
      if (ep.confidence) lines.push(`- 置信度: ${confidenceLabel(ep.confidence)}`);
      if (ep.cross_origin) lines.push("- 跨域: 是（指向不同于当前网站的外部域）");
    } else {
      if (node.script) {
        if (node.script.size_bytes) lines.push(`- 大小: ${formatByteSize(node.script.size_bytes)}`);
        if (node.script.third_party) lines.push("- 来源属性: 第三方脚本");
        if (node.script.truncated) lines.push("- 注意: 原响应已被截断");
        if (node.script.endpoint_count !== undefined) lines.push(`- 提取路径数: ${node.script.endpoint_count}`);
      }
      lines.push("- 状态: 资源/聚合节点（非单一接口路径）");
    }

    const sources = detail?.sources ?? [];
    if (sources.length > 0) {
      lines.push(`- 来源 JS（${sources.length} 处代码证据）:`);
      for (const src of sources.slice(0, 8)) {
        const loc = src.line ? `（第 ${src.line} 行${src.column ? `，第 ${src.column} 列` : ""}）` : "";
        lines.push(`  - ${src.script_url}${loc}${src.inferred_method ? ` 推断方法 ${src.inferred_method}` : ""}:`);
        const safeSnippet = (src.snippet || "").trim().replace(/```/g, "` ` `");
        lines.push("    ```js");
        for (const snippetLine of safeSnippet.split("\n")) lines.push(`    ${snippetLine}`);
        lines.push("    ```");
      }
    }

    const raws = (detail?.raw_samples ?? []).filter((s) => s && s !== node.path).slice(0, 5);
    if (raws.length > 0) lines.push(`- 原始提取字符串: ${raws.map((s) => `\`${s}\``).join("；")}`);

    const samples = (detail?.traffic_samples ?? []).slice(0, 5);
    if (samples.length > 0) {
      lines.push("- 已观测请求样本:");
      for (const t of samples) lines.push(`  - ${t.method || "GET"} ${t.url || ""} → ${t.status ?? "未知状态"}`);
    }

    lines.push("");
  });

  return lines.join("\n");
}

export function formatByteSize(size: number): string {
  if (!Number.isFinite(size) || size < 0) return "—";
  if (size < 1024) return `${Math.round(size)} B`;
  if (size < 1024 * 1024) {
    const kb = size / 1024;
    return `${kb < 10 ? kb.toFixed(1) : Math.round(kb)} KB`;
  }
  const mb = size / (1024 * 1024);
  return `${mb < 10 ? mb.toFixed(1) : Math.round(mb)} MB`;
}

// ---------------------------------------------------------------------------
// AI tool trace extraction & matching
// ---------------------------------------------------------------------------

const URL_SCAN_RE = /https?:\/\/[^\s"'`<>\\)\]}]+/g;
const TRAILING_URL_PUNCT_RE = /[.,;:!?]+$/g;

function isObj(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function cleanCandidate(raw: string): string {
  return raw.trim().replace(TRAILING_URL_PUNCT_RE, "");
}

/** Pull URL strings and host strings out of a tool call's input payload (curl/bash included). */
export function extractUrlsFromToolInput(name: string, input: unknown): string[] {
  const out: string[] = [];
  const seen = new Set<string>();
  const add = (v: unknown) => {
    if (typeof v !== "string") return;
    const cleaned = cleanCandidate(v);
    if (cleaned.length < 2 || seen.has(cleaned)) return;
    seen.add(cleaned);
    out.push(cleaned);
  };
  const addMany = (v: unknown) => {
    if (Array.isArray(v)) for (const item of v) add(item);
    else add(v);
  };

  if (isObj(input)) {
    for (const key of ["url", "uri", "href", "base_url"]) addMany(input[key]);
    addMany(input.urls);
    if (name === "site_map" || name === "browser_open" || name === "http_request") {
      add(input.site);
      add(input.host);
      add(input.origin);
    } else {
      // Host keys only when they actually look like hosts (not arbitrary long prose).
      for (const key of ["site", "host", "origin"]) {
        const val = input[key];
        if (typeof val === "string" && val.length <= 120 && !/\s/.test(val.trim())) add(val);
      }
    }
  }

  let serialized = "";
  try {
    serialized = JSON.stringify(input ?? "");
  } catch {
    serialized = "";
  }
  const matches = serialized.match(URL_SCAN_RE) ?? [];
  for (const m of matches) add(m);

  return out;
}

export interface SitemapToolAction {
  name: string;
  input: Record<string, unknown>;
  turn: number | null;
  agentLabel: string | null;
}

/** Extract a tool_use_start action from top-level or (nested) subagent_event envelopes. */
export function extractToolActionFromEvent(event: unknown): SitemapToolAction | null {
  const walk = (
    ev: unknown,
    outerTurn: number | null,
    agentLabel: string | null,
    depth: number,
  ): SitemapToolAction | null => {
    if (!isObj(ev) || depth > 6) return null;
    if (ev.type === "tool_use_start") {
      const name = typeof ev.name === "string" ? ev.name.trim() : "";
      if (!name) return null;
      return {
        name,
        input: isObj(ev.input) ? ev.input : {},
        turn: typeof ev.turn === "number" ? ev.turn : outerTurn,
        agentLabel,
      };
    }
    if (ev.type === "subagent_event") {
      const label =
        (typeof ev.agent_name === "string" && ev.agent_name) ||
        (typeof ev.agent_id === "string" && ev.agent_id) ||
        agentLabel;
      const ownTurn = typeof ev.turn === "number" ? ev.turn : outerTurn;
      return walk(ev.event, ownTurn, label || null, depth + 1);
    }
    return null;
  };
  return walk(event, null, null, 0);
}

export interface SitemapMatchItem {
  id: string;
  kind: string;
  url: string | null;
  path: string | null;
  label: string;
  parentId: string | null;
}

function normPath(p: string): string {
  if (!p) return "";
  const withSlash = p.startsWith("/") ? p : `/${p}`;
  const noQuery = withSlash.split("?")[0].split("#")[0];
  if (noQuery.length > 1 && noQuery.endsWith("/")) return noQuery.slice(0, -1);
  return noQuery;
}

function safeUrl(u: string): URL | null {
  try {
    return new URL(u);
  } catch {
    return null;
  }
}

/**
 * Match candidate URLs / hosts / paths from AI tool inputs against known sitemap items.
 * Returns `direct` matches plus `all` (direct matches + their ancestor chain up to browser).
 */
export function matchToolCandidatesToTree(
  candidates: string[],
  items: SitemapMatchItem[],
): { direct: string[]; all: string[] } {
  const prepared = items.map((item) => {
    const parsed = item.url ? safeUrl(item.url) : null;
    const host = (parsed?.host || "").toLowerCase();
    const hostname = (parsed?.hostname || "").toLowerCase();
    const origin = parsed?.origin || (item.url && item.kind === "site" ? item.url.replace(/\/+$/, "") : "");
    const path = normPath(item.path || parsed?.pathname || "");
    return { item, host, hostname, origin, path };
  });
  const parentById = new Map<string, string | null>();
  const knownIds = new Set<string>();
  for (const item of items) {
    parentById.set(item.id, item.parentId);
    knownIds.add(item.id);
  }

  const directSet = new Set<string>();

  for (const rawCandidate of candidates) {
    const candidate = cleanCandidate(rawCandidate);
    if (!candidate) continue;

    if (/^https?:\/\//i.test(candidate)) {
      const cu = safeUrl(candidate);
      if (!cu) continue;
      const cHost = cu.host.toLowerCase();
      const cHostname = cu.hostname.toLowerCase();
      const cOrigin = cu.origin;
      const cPath = normPath(cu.pathname);
      const strippedCand = candidate.replace(/\/+$/, "");

      for (const p of prepared) {
        const { item } = p;
        const sameHost = !p.host || p.host === cHost || (p.hostname && p.hostname === cHostname);
        if (item.kind === "endpoint") {
          const exactUrl = item.url ? item.url.replace(/\/+$/, "") === strippedCand : false;
          const pathHit = Boolean(cPath && cPath !== "/" && p.path && p.path === cPath && sameHost);
          const rootHit = Boolean(cPath === "/" && item.path === "/" && sameHost);
          if (exactUrl || pathHit || rootHit) directSet.add(item.id);
        } else if (item.kind === "site") {
          const isRoot = cPath === "" || cPath === "/";
          const originHit = p.origin ? p.origin === cOrigin || p.origin.replace(/\/+$/, "") === strippedCand : false;
          const hostHit = Boolean(p.host && p.host === cHost);
          if (isRoot && (originHit || hostHit)) {
            directSet.add(item.id);
          }
        } else if (item.kind === "script") {
          const exactUrl = item.url ? item.url.replace(/\/+$/, "") === strippedCand : false;
          const scriptPath = Boolean(cPath.endsWith(".js") && p.path && p.path === cPath && sameHost);
          if (exactUrl || scriptPath) directSet.add(item.id);
        }
      }
    } else if (candidate.startsWith("/")) {
      const cPath = normPath(candidate);
      if (!cPath) continue;
      for (const p of prepared) {
        if (p.item.kind === "endpoint" && p.path === cPath) directSet.add(p.item.id);
      }
    } else {
      const withoutProto = candidate.replace(/^[a-z][a-z0-9+.-]*:\/\//i, "");
      const hostPart = (withoutProto.split(/[\s/?#]/)[0] || "").toLowerCase();
      if (!hostPart || hostPart.length < 2) continue;
      const hostNoPort = hostPart.replace(/:\d+$/, "");
      for (const p of prepared) {
        if (p.item.kind !== "site") continue;
        const labelLower = p.item.label.toLowerCase();
        if (p.host === hostPart || p.hostname === hostNoPort || labelLower === hostPart || labelLower === hostNoPort) {
          directSet.add(p.item.id);
        }
      }
    }
  }

  const allSet = new Set<string>(directSet);
  for (const id of directSet) {
    let cur: string | null | undefined = parentById.get(id);
    const seen = new Set<string>([id]);
    let hops = 0;
    while (cur && knownIds.has(cur) && !seen.has(cur) && hops < 16) {
      allSet.add(cur);
      seen.add(cur);
      cur = parentById.get(cur);
      hops += 1;
    }
  }

  return { direct: Array.from(directSet), all: Array.from(allSet) };
}
