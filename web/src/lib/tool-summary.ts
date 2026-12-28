import { summarizeInput } from "./format";
import type { ToolItem } from "./types";

export type ToolPhase = "exploring" | "making" | "running" | "browser" | "agent" | "thinking" | "generic";

export interface ToolRowInfo {
  /** Present-progressive verb while running, past/neutral verb when settled. */
  verb: string;
  /** Short human-readable target (file, pattern, command, URL...). */
  object: string;
  /** Whether the object reads better in monospace (commands, paths, URLs). */
  mono: boolean;
  plus: number;
  minus: number;
  hasDiff: boolean;
  phase: ToolPhase;
  /** Coarse bucket used to summarize a folded group. */
  bucket: "bash" | "read" | "search" | "edit" | "browser" | "agent" | "skill" | "other";
}

const lineCount = (value: unknown): number =>
  typeof value === "string" && value.length > 0 ? value.split("\n").length : 0;

/** Collapse whitespace and clip by code points for one-line row labels. */
export function clipOneLine(value: string, maxChars = 96): string {
  const clean = value.replace(/\s+/g, " ").trim();
  const chars = Array.from(clean);
  if (chars.length <= maxChars) return clean;
  return `${chars.slice(0, maxChars).join("")}…`;
}

/** Keep the last three path segments so long workdir prefixes don't hide the filename. */
export function shortenPath(value: string): string {
  const norm = value.replace(/\\/g, "/").replace(/\/+$/, "");
  const parts = norm.split("/").filter(Boolean);
  if (parts.length <= 3) return norm || value;
  return `…/${parts.slice(-3).join("/")}`;
}

/** Split identifier names like `mcp__web__fetch` into readable words. */
export function prettyToolName(name: string): string {
  const trimmed = (name || "").trim();
  if (!trimmed) return "工具";
  if (trimmed.includes(" ")) return clipOneLine(trimmed, 40);
  const stripped = trimmed.startsWith("mcp__") ? trimmed.slice(5).split("__").pop() || trimmed : trimmed;
  return stripped.replace(/_/g, " ").replace(/-/g, " ").trim();
}

function str(input: Record<string, unknown>, ...keys: string[]): string {
  for (const key of keys) {
    const v = input[key];
    if (typeof v === "string" && v.trim() !== "") return v;
  }
  return "";
}

function firstScalarText(input: Record<string, unknown>): string {
  for (const value of Object.values(input)) {
    if (typeof value === "string" && value.trim() !== "") {
      const clean = value.replace(/\s+/g, " ").trim();
      if (clean.length < 120) return clean;
    }
    if (typeof value === "number" || typeof value === "boolean") return String(value);
  }
  return "";
}

function browserVerb(
  input: Record<string, unknown>,
  running: boolean,
): { verb: string; object: string; mono: boolean } {
  const action = str(input, "action").toLowerCase();
  const url = str(input, "url");
  const rawIndex = input.index;
  const index =
    typeof rawIndex === "number" && Number.isFinite(rawIndex)
      ? String(Math.trunc(rawIndex))
      : typeof rawIndex === "string" && rawIndex.trim() !== "" && Number.isFinite(Number(rawIndex))
        ? String(Math.trunc(Number(rawIndex)))
        : null;
  const switchIndex = index !== null ? `元素 #${index}` : "页面元素";
  switch (action) {
    case "navigate":
      return { verb: running ? "正在打开" : "打开", object: url || "页面", mono: true };
    case "click":
      return { verb: running ? "正在点击" : "点击", object: switchIndex, mono: false };
    case "type": {
      const secret = str(input, "secret");
      const text = clipOneLine(str(input, "text"), 36);
      const valuePart = secret ? `密钥 ${secret}` : text ? `"${text}"` : "";
      const obj = [switchIndex, valuePart].filter(Boolean).join(" · ") + (input.submit === true ? " ↵" : "");
      return { verb: running ? "正在输入" : "输入", object: obj || switchIndex, mono: false };
    }
    case "screenshot":
      return {
        verb: running ? "正在截图" : "截图",
        object: input.full_page === true ? "全页截图" : "页面截图",
        mono: false,
      };
    case "get_state":
    case "tabs":
      return { verb: running ? "正在读取" : "读取", object: "页面状态", mono: false };
    case "evaluate_js":
      return { verb: running ? "正在执行" : "执行", object: "页面脚本", mono: false };
    case "scroll": {
      const dir = input.direction === "up" ? "向上" : "向下";
      const amt =
        typeof input.amount === "number" && Number.isFinite(input.amount) ? ` ${Math.round(input.amount)}px` : "";
      return { verb: running ? "正在滚动" : "滚动", object: `${dir}${amt}`.trim() || "页面", mono: false };
    }
    case "back":
    case "forward":
      return {
        verb: action === "forward" ? (running ? "正在前进" : "前进") : running ? "正在后退" : "后退",
        object: action === "forward" ? "下一页" : "上一页",
        mono: false,
      };
    default: {
      const raw = summarizeInput("browser", input);
      const stripped = action && raw.startsWith(action) ? raw.slice(action.length).trim() : raw;
      return { verb: running ? "正在操作" : "浏览器操作", object: stripped || action || "浏览器", mono: Boolean(url) };
    }
  }
}

/** Alma-style verb + object description for one tool call (Chinese verbs aligned with Alma's zh locale). */
export function describeTool(item: ToolItem, opts?: { running?: boolean }): ToolRowInfo {
  const running = opts?.running ?? item.status === "running";
  const input = item.input && typeof item.input === "object" ? item.input : {};
  const tool = (item.name || "").toLowerCase();
  const base = { plus: 0, minus: 0, hasDiff: false };

  if (tool === "bash" || tool === "shell") {
    const desc = str(input, "description");
    const cmd = str(input, "command");
    const obj = clipOneLine(desc || cmd || item.summary || "…", 100);
    return {
      ...base,
      verb: running ? "正在运行" : "执行",
      object: obj || "…",
      mono: !desc,
      phase: "running",
      bucket: "bash",
    };
  }
  if (tool === "read") {
    const file = shortenPath(str(input, "file_path", "path") || item.summary || "…");
    return {
      ...base,
      verb: running ? "正在读取" : "读取",
      object: file,
      mono: true,
      phase: "exploring",
      bucket: "read",
    };
  }
  if (tool === "glob") {
    return {
      ...base,
      verb: running ? "正在查找" : "匹配",
      object: clipOneLine(str(input, "pattern") || item.summary || "…"),
      mono: true,
      phase: "exploring",
      bucket: "search",
    };
  }
  if (tool === "grep" || tool === "search" || tool === "web_search" || tool === "tool_search") {
    return {
      ...base,
      verb: running ? "正在搜索" : "搜索",
      object: clipOneLine(str(input, "pattern", "query", "q") || item.summary || "…"),
      mono: true,
      phase: "exploring",
      bucket: "search",
    };
  }
  if (tool === "write") {
    const plus = lineCount(input.content);
    return {
      ...base,
      verb: running ? "正在写入" : "写入",
      object: shortenPath(str(input, "file_path", "path") || item.summary || "…"),
      mono: true,
      plus,
      hasDiff: plus > 0,
      phase: "making",
      bucket: "edit",
    };
  }
  if (tool === "edit" || tool === "multiedit" || tool === "multi_edit") {
    const minus = lineCount(input.old_string);
    const plus = lineCount(input.new_string);
    return {
      ...base,
      verb: running ? "正在编辑" : "编辑",
      object: shortenPath(str(input, "file_path", "path") || item.summary || "…"),
      mono: true,
      plus,
      minus,
      hasDiff: plus > 0 || minus > 0,
      phase: "making",
      bucket: "edit",
    };
  }
  if (tool === "browser") {
    const b = browserVerb(input, running);
    return {
      ...base,
      verb: b.verb,
      object: clipOneLine(b.object, 96),
      mono: b.mono,
      phase: "browser",
      bucket: "browser",
    };
  }
  if (tool === "agent") {
    const obj = str(input, "description", "subagent_type", "agent_type") || item.summary || "";
    return {
      ...base,
      verb: running ? "正在调度子 Agent" : "调度子 Agent",
      object: clipOneLine(obj || "子任务", 90),
      mono: false,
      phase: "agent",
      bucket: "agent",
    };
  }
  if (tool === "skill") {
    return {
      ...base,
      verb: running ? "正在使用技能" : "使用技能",
      object: clipOneLine(str(input, "skill", "name") || "…"),
      mono: false,
      phase: "generic",
      bucket: "skill",
    };
  }

  const fallback = str(input, "description") ? clipOneLine(str(input, "description"), 90) : "";
  const summary =
    fallback || clipOneLine(summarizeInput(item.name, input) || firstScalarText(input) || item.summary || "", 96);
  return {
    ...base,
    verb: running ? `正在使用 ${prettyToolName(item.name)}` : prettyToolName(item.name),
    object: summary,
    mono: false,
    phase: "generic",
    bucket: "other",
  };
}

/** Concise human summary for a collapsed run of tools, e.g. "执行 3 条命令、读取 2 个文件". */
export function summarizeToolGroup(tools: ToolItem[]): { label: string; errorCount: number } {
  let errorCount = 0;
  for (const t of tools) {
    if (t.status === "error" || t.isError) errorCount += 1;
  }
  const counts: Record<string, number> = {};
  const order: string[] = [];
  let otherCount = 0;
  for (const t of tools) {
    const info = describeTool(t, { running: false });
    if (info.bucket === "other") {
      otherCount += 1;
      continue;
    }
    if (!(info.bucket in counts)) {
      counts[info.bucket] = 0;
      order.push(info.bucket);
    }
    counts[info.bucket] += 1;
  }

  const phraseFor = (key: string, n: number): string => {
    switch (key) {
      case "bash":
        return `执行 ${n} 条命令`;
      case "read":
        return `读取 ${n} 个文件`;
      case "search":
        return `搜索 ${n} 次`;
      case "edit":
        return `修改 ${n} 个文件`;
      case "browser":
        return `浏览器操作 ${n} 次`;
      case "agent":
        return `调度 ${n} 个子 Agent`;
      case "skill":
        return `使用 ${n} 次技能`;
      default:
        return "";
    }
  };

  if (order.length === 0) {
    return { label: `用了 ${tools.length} 个工具`, errorCount };
  }
  const phrases = order.map((k) => phraseFor(k, counts[k]));
  if (order.length === 1 && otherCount === 0) {
    return { label: phrases[0], errorCount };
  }
  const head = phrases.slice(0, 2).join("、");
  const hasMore = order.length > 2 || otherCount > 0;
  return {
    label: hasMore ? `${head} 等` : head,
    errorCount,
  };
}

export interface DiffLine {
  type: "same" | "add" | "del";
  text: string;
}

export interface LineDiffResult {
  lines: DiffLine[];
  truncated: boolean;
}

/** Lightweight line diff (LCS when small enough, prefix/suffix trim + block replace otherwise). */
export function computeLineDiff(oldText: string, newText: string, maxLines = 200): LineDiffResult {
  const a = oldText ? oldText.split("\n") : [];
  const b = newText ? newText.split("\n") : [];
  const out: DiffLine[] = [];

  if (a.length * b.length <= 80_000) {
    const n = a.length;
    const m = b.length;
    // LCS table as Uint32Array rows: (n+1) * (m+1)
    const width = m + 1;
    const dp = new Uint32Array((n + 1) * width);
    for (let i = n - 1; i >= 0; i -= 1) {
      for (let j = m - 1; j >= 0; j -= 1) {
        dp[i * width + j] =
          a[i] === b[j]
            ? dp[(i + 1) * width + (j + 1)] + 1
            : Math.max(dp[(i + 1) * width + j], dp[i * width + (j + 1)]);
      }
    }
    let i = 0;
    let j = 0;
    while (i < n || j < m) {
      if (i < n && j < m && a[i] === b[j]) {
        out.push({ type: "same", text: a[i] });
        i += 1;
        j += 1;
      } else if (i < n && (j === m || dp[(i + 1) * width + j] >= dp[i * width + (j + 1)])) {
        out.push({ type: "del", text: a[i] });
        i += 1;
      } else {
        out.push({ type: "add", text: b[j] });
        j += 1;
      }
    }
  } else {
    let start = 0;
    while (start < a.length && start < b.length && a[start] === b[start]) start += 1;
    let endA = a.length;
    let endB = b.length;
    while (endA > start && endB > start && a[endA - 1] === b[endB - 1]) {
      endA -= 1;
      endB -= 1;
    }
    for (let i = 0; i < start; i += 1) out.push({ type: "same", text: a[i] });
    for (let i = start; i < endA; i += 1) out.push({ type: "del", text: a[i] });
    for (let j = start; j < endB; j += 1) out.push({ type: "add", text: b[j] });
    for (let i = endA; i < a.length; i += 1) out.push({ type: "same", text: a[i] });
  }

  if (out.length <= maxLines) return { lines: out, truncated: false };
  // Keep context around the first changes rather than only unchanged head lines.
  const firstChange = Math.max(
    0,
    out.findIndex((l) => l.type !== "same"),
  );
  const from = Math.max(0, Math.min(firstChange - 12, out.length - maxLines));
  const slice = out.slice(from, from + maxLines);
  return { lines: slice, truncated: true };
}
