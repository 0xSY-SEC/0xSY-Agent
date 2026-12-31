"use client";

import {
  Check,
  CircleAlert,
  Copy,
  ExternalLink,
  FileCode2,
  Globe,
  GripVertical,
  Loader2,
  Monitor,
  RefreshCw,
  Repeat,
  Route,
  Send,
  Sparkles,
  X,
} from "lucide-react";
import * as React from "react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { postBrowserViewAction } from "@/lib/browser-view";
import {
  buildCurlCommand,
  categoryTagBadgeClass,
  categoryTagLabel,
  exportSitemapCurl,
  fetchSitemapDetail,
  replaySitemapTraffic,
  SITEMAP_CATEGORY_TAGS,
  SITEMAP_DRAG_MIME,
  type SitemapBrowserMeta,
  type SitemapCategoryTag,
  type SitemapNode,
  type SitemapNodeDetail,
  serializeSitemapDrag,
} from "@/lib/sitemap";
import { buildNodeReferenceMarkdown, formatByteSize } from "@/lib/sitemap-layout";
import { type AiTraceInfo, sendSitemapNodesToAi } from "@/lib/sitemap-store";
import { formatClockTime, methodBadgeClass, statusColorClass } from "@/lib/traffic";
import { cn, copyText, errorMessage, isAbortError } from "@/lib/utils";

export interface SitemapNodeDetailProps {
  node: SitemapNode;
  sessionId: string | null;
  /** Current sitemap project scope (`null` = all projects / unset). */
  projectId?: string | null;
  /** Current sitemap session scope (`null` = all sessions / unset). */
  scopeSessionId?: string | null;
  ownerBrowser?: SitemapBrowserMeta | null;
  trace?: AiTraceInfo | null;
  selectedIds: string[];
  getNodeById: (id: string) => SitemapNode | undefined;
  onClose: () => void;
}

function kindText(kind: SitemapNode["kind"]): string {
  if (kind === "browser") return "浏览器实例";
  if (kind === "site") return "网站";
  if (kind === "script") return "JS 文件";
  return "URL 路径";
}

function KindIcon({ kind }: { kind: SitemapNode["kind"] }) {
  if (kind === "browser") return <Monitor className="size-icon shrink-0 text-sky-500" />;
  if (kind === "site") return <Globe className="size-icon shrink-0 text-emerald-500" />;
  if (kind === "script") return <FileCode2 className="size-icon shrink-0 text-teal-500" />;
  return <Route className="size-icon shrink-0 text-violet-500" />;
}

function scriptBasename(scriptUrl: string): string {
  try {
    const parts = new URL(scriptUrl).pathname.split("/");
    return parts[parts.length - 1] || scriptUrl;
  } catch {
    const clean = scriptUrl.split("?")[0];
    const parts = clean.split("/");
    return parts[parts.length - 1] || scriptUrl;
  }
}

function FieldRow({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="grid grid-cols-3 gap-2 py-1 text-[11px] leading-relaxed">
      <span className="text-muted-foreground">{label}</span>
      <div className="col-span-2 min-w-0 break-all text-foreground">{children}</div>
    </div>
  );
}

export function SitemapNodeDetailPanel(props: SitemapNodeDetailProps) {
  const {
    node,
    sessionId,
    projectId = null,
    scopeSessionId = null,
    ownerBrowser,
    trace,
    selectedIds,
    getNodeById,
    onClose,
  } = props;
  const [detailState, setDetailState] = React.useState<{ nodeId: string; detail: SitemapNodeDetail } | null>(null);
  // Render-time guard: only expose detail fetched for the node currently shown, so switching
  // nodes never flashes the previous node's URL/sources/traffic samples under the new header.
  const detail = detailState && detailState.nodeId === node.id ? detailState.detail : null;
  const [loading, setLoading] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);
  const [refreshNonce, setRefreshNonce] = React.useState(0);
  const [openBusy, setOpenBusy] = React.useState(false);
  const [replayBusy, setReplayBusy] = React.useState(false);
  const [sendBusy, setSendBusy] = React.useState(false);
  const [copiedKey, setCopiedKey] = React.useState<string | null>(null);
  const [replayInfo, setReplayInfo] = React.useState<{
    ok: boolean;
    text: string;
    body?: string;
    entryId?: number;
  } | null>(null);
  const copyTimerRef = React.useRef<ReturnType<typeof setTimeout> | null>(null);
  const nodeIdRef = React.useRef(node.id);
  nodeIdRef.current = node.id;

  const [prevNodeIdForReplay, setPrevNodeIdForReplay] = React.useState(node.id);
  if (prevNodeIdForReplay !== node.id) {
    setPrevNodeIdForReplay(node.id);
    setReplayInfo(null);
  }

  React.useEffect(() => {
    void refreshNonce;
    const targetNodeId = node.id;
    const controller = new AbortController();
    setLoading(true);
    setError(null);
    fetchSitemapDetail(targetNodeId, controller.signal, {
      project_id: projectId,
      session_id: scopeSessionId,
    })
      .then((res) => {
        if (!controller.signal.aborted) setDetailState({ nodeId: targetNodeId, detail: res });
      })
      .catch((err) => {
        if (!controller.signal.aborted && !isAbortError(err)) setError(errorMessage(err));
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoading(false);
      });
    return () => controller.abort();
  }, [node.id, projectId, scopeSessionId, refreshNonce]);

  React.useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) clearTimeout(copyTimerRef.current);
    };
  }, []);

  const flashCopied = React.useCallback((key: string) => {
    setCopiedKey(key);
    if (copyTimerRef.current !== null) clearTimeout(copyTimerRef.current);
    copyTimerRef.current = setTimeout(() => setCopiedKey(null), 1500);
  }, []);

  const resolvedUrl = detail?.resolved_url || node.url || "";
  const isHttpUrl = /^https?:\/\//i.test(resolvedUrl);
  const ep = node.endpoint ?? detail?.node.endpoint ?? null;
  const sm = node.script ?? detail?.node.script ?? null;

  const siteCategoryTags = React.useMemo(() => {
    const raw = node.category_tags ?? detail?.node.category_tags;
    if (!raw) return [];
    const out: Array<{ tag: SitemapCategoryTag; count: number }> = [];
    for (const tag of SITEMAP_CATEGORY_TAGS) {
      const count = raw[tag] ?? 0;
      if (count > 0) out.push({ tag, count });
    }
    return out;
  }, [node.category_tags, detail?.node.category_tags]);

  const trafficIds = React.useMemo(() => {
    const out: number[] = [];
    const push = (v: number | null | undefined) => {
      if (typeof v === "number" && Number.isFinite(v) && v > 0 && !out.includes(v)) out.push(v);
    };
    for (const id of ep?.traffic_ids ?? []) push(id);
    push(sm?.traffic_id);
    for (const t of detail?.traffic_samples ?? []) push(t.id);
    return out;
  }, [ep, sm, detail]);

  const collectTargetNodes = React.useCallback((): SitemapNode[] => {
    const list: SitemapNode[] = [node];
    for (const id of selectedIds) {
      if (id === node.id) continue;
      const other = getNodeById(id);
      if (other) list.push(other);
    }
    const nonBrowser = list.filter((n) => n.kind !== "browser");
    return (nonBrowser.length > 0 ? nonBrowser : list).slice(0, 20);
  }, [node, selectedIds, getNodeById]);

  const handleCopy = React.useCallback(
    async (key: string, text: string, toastText: string) => {
      const ok = await copyText(text);
      if (ok) {
        flashCopied(key);
        toast.success(toastText);
      } else {
        toast.error("复制失败，请手动选择文本复制");
      }
    },
    [flashCopied],
  );

  const handleCopyCurl = React.useCallback(async () => {
    let command = "";
    if (trafficIds.length > 0) {
      try {
        command = await exportSitemapCurl(trafficIds[0]);
      } catch {
        command = "";
      }
    }
    if (!command) {
      const method = ep?.methods?.[0] || (resolvedUrl ? "GET" : "GET");
      command = buildCurlCommand(method, resolvedUrl || node.label);
    }
    await handleCopy("curl", command, "已复制 cURL 命令");
  }, [trafficIds, ep, resolvedUrl, node.label, handleCopy]);

  const handleOpenInBrowser = React.useCallback(async () => {
    if (!isHttpUrl || openBusy) return;
    setOpenBusy(true);
    try {
      await postBrowserViewAction({
        session_id: ownerBrowser?.session_id || sessionId || null,
        project_id: projectId,
        browser_session: ownerBrowser?.browser_session || null,
        action: "navigate",
        url: resolvedUrl,
      });
      toast.success("已在浏览器打开", { description: resolvedUrl });
    } catch (err) {
      toast.error("在浏览器打开失败", { description: errorMessage(err) });
    } finally {
      setOpenBusy(false);
    }
  }, [isHttpUrl, openBusy, ownerBrowser, sessionId, projectId, resolvedUrl]);

  const handleReplay = React.useCallback(async () => {
    if (trafficIds.length === 0 || replayBusy) return;
    const startedNodeId = node.id;
    setReplayBusy(true);
    try {
      // Traffic samples don't carry per-entry ownership; forward the current sitemap scope (the
      // caller scope the backend replay endpoint expects) when one is selected.
      const res = await replaySitemapTraffic(trafficIds[0], undefined, {
        project_id: projectId,
        session_id: scopeSessionId,
      });
      if (nodeIdRef.current !== startedNodeId) return;
      const r = res.response;
      const ms = r.duration_ms !== null ? `${Math.round(r.duration_ms)} ms` : "—";
      const rawBody = r.body_encoding === "base64" ? "[base64 编码响应体]" : (r.body ?? "");
      setReplayInfo({
        ok: true,
        text: `状态 ${r.status}${r.status_text ? ` ${r.status_text}` : ""} · ${ms} · 已写入流量列表`,
        body: rawBody.slice(0, 1500),
        entryId: res.entry_id,
      });
      toast.success("重放完成", { description: `状态码 ${r.status}，耗时 ${ms}` });
    } catch (err) {
      if (nodeIdRef.current !== startedNodeId) return;
      setReplayInfo({ ok: false, text: `重放失败：${errorMessage(err)}` });
      toast.error("重放失败", { description: errorMessage(err) });
    } finally {
      setReplayBusy(false);
    }
  }, [trafficIds, replayBusy, node.id, projectId, scopeSessionId]);

  const handleSendAi = React.useCallback(async () => {
    if (sendBusy) return;
    setSendBusy(true);
    try {
      const targets = collectTargetNodes();
      const preset = detail && detail.node.id === node.id ? { nodeId: node.id, detail } : null;
      await sendSitemapNodesToAi(targets, preset, undefined, {
        project_id: projectId,
        session_id: scopeSessionId,
      });
    } catch (err) {
      toast.error("发送给 AI 失败", { description: errorMessage(err) });
    } finally {
      setSendBusy(false);
    }
  }, [sendBusy, collectTargetNodes, detail, node.id, projectId, scopeSessionId]);

  const targetNodes = collectTargetNodes();
  const dragNodes = targetNodes.length > 0 ? targetNodes : [node];
  const dragIds = dragNodes.map((n) => n.id);
  const selectedHintCount = dragNodes.length;

  const handleCopyMarkdown = React.useCallback(async () => {
    const md = buildNodeReferenceMarkdown(dragNodes);
    await handleCopy("md", md, "已复制引用 Markdown");
  }, [dragNodes, handleCopy]);

  const sources = detail?.sources ?? [];
  const uniqueSources = React.useMemo(() => {
    const seen = new Set<string>();
    const out: typeof sources = [];
    for (const s of sources) {
      const k = `${s.script_id || s.script_url}|${s.line}|${s.column}`;
      if (seen.has(k)) continue;
      seen.add(k);
      out.push(s);
    }
    return out;
  }, [sources]);

  const uniqueRawSamples = React.useMemo(() => Array.from(new Set(detail?.raw_samples ?? [])), [detail]);

  const TypeIcon = KindIcon;

  return (
    <aside
      data-testid="sitemap-detail"
      className="absolute top-3 right-3 bottom-3 z-10 flex w-80 max-w-[calc(100%-24px)] flex-col overflow-hidden rounded-xl border bg-background/95 shadow-xl backdrop-blur"
      aria-label="节点详情"
    >
      <div className="flex shrink-0 items-center justify-between gap-2 border-b px-3 py-2">
        <div className="flex min-w-0 items-center gap-2 text-xs font-medium">
          <TypeIcon kind={node.kind} />
          <span className="shrink-0 text-muted-foreground">{kindText(node.kind)}</span>
          <span className="truncate font-semibold" title={node.label}>
            {node.label}
          </span>
        </div>
        <div className="flex shrink-0 items-center gap-1">
          <Button
            type="button"
            variant="ghost"
            size="icon-xs"
            title="刷新详情"
            aria-label="刷新详情"
            data-testid="sitemap-detail-refresh"
            onClick={() => setRefreshNonce((n) => n + 1)}
            disabled={loading}
          >
            <RefreshCw className={cn(loading && "animate-spin")} />
          </Button>
          <Button
            type="button"
            variant="ghost"
            size="icon-xs"
            title="关闭详情"
            aria-label="关闭详情"
            data-testid="sitemap-detail-close"
            onClick={onClose}
          >
            <X />
          </Button>
        </div>
      </div>

      <div className="min-h-0 flex-1 space-y-3 overflow-y-auto p-3 text-xs">
        <div className="space-y-1">
          <p className="break-all font-semibold leading-snug text-foreground">{node.label}</p>
          {node.title && node.title !== node.label ? (
            <p className="break-all text-[11px] text-muted-foreground">{node.title}</p>
          ) : null}
        </div>

        {error ? (
          <div className="flex flex-col gap-2 rounded-md border border-destructive/30 bg-destructive/5 p-2 text-[11px] text-destructive">
            <div className="flex items-start gap-2">
              <CircleAlert className="size-icon shrink-0 icon-first-line" />
              <span className="break-all">{error}</span>
            </div>
            <Button
              type="button"
              size="xs"
              variant="outline"
              className="self-start"
              data-testid="sitemap-detail-retry"
              onClick={() => setRefreshNonce((n) => n + 1)}
            >
              重试加载详情
            </Button>
          </div>
        ) : null}

        {loading && !detail ? (
          <div className="flex items-center gap-2 text-[11px] text-muted-foreground">
            <Loader2 className="size-icon shrink-0 animate-spin" />
            正在加载来源代码与流量样本…
          </div>
        ) : null}

        <div className="space-y-1 rounded-md border bg-muted/20 p-3">
          {resolvedUrl ? (
            <div className="space-y-1 pb-1">
              <div className="flex items-center justify-between text-[11px] text-muted-foreground">
                <span>完整地址</span>
                <button
                  type="button"
                  className="inline-flex h-control-xs items-center gap-1 rounded-sm px-2 hover:bg-muted hover:text-foreground"
                  data-testid="sitemap-copy-url"
                  onClick={() => void handleCopy("url", resolvedUrl, "已复制完整地址")}
                >
                  {copiedKey === "url" ? (
                    <Check className="size-icon shrink-0 text-emerald-500" />
                  ) : (
                    <Copy className="size-icon shrink-0" />
                  )}
                  {copiedKey === "url" ? "已复制" : "复制"}
                </button>
              </div>
              <p className="font-mono text-[11px] break-all select-all text-foreground">{resolvedUrl}</p>
            </div>
          ) : null}

          {ep ? (
            <>
              <FieldRow label="方法">{ep.methods.length > 0 ? ep.methods.join(", ") : "未知（静态路径）"}</FieldRow>
              {ep.category_tag !== "other" || ep.base_inferred ? (
                <FieldRow label="语义标签">
                  <div className="flex flex-wrap items-center gap-1">
                    {ep.category_tag !== "other" ? (
                      <span
                        data-testid="sitemap-detail-category-badge"
                        data-category={ep.category_tag}
                        title={`语义标签：${categoryTagLabel(ep.category_tag)} (${ep.category_tag})`}
                        className={cn(
                          "rounded-full border px-2 py-1 font-mono text-[10px]",
                          categoryTagBadgeClass(ep.category_tag),
                        )}
                      >
                        {categoryTagLabel(ep.category_tag)}
                      </span>
                    ) : null}
                    {ep.base_inferred ? (
                      <span
                        data-testid="sitemap-detail-base-inferred"
                        title="路径由 JS 中推断的 baseURL 拼接得到"
                        className="rounded-full border border-dashed border-border px-2 py-1 font-mono text-[10px] text-muted-foreground"
                      >
                        base 推断
                      </span>
                    ) : null}
                  </div>
                </FieldRow>
              ) : null}
              <FieldRow label="请求状态">
                <span
                  className={
                    ep.hidden ? "text-purple-600 dark:text-purple-400" : "text-emerald-600 dark:text-emerald-400"
                  }
                >
                  {ep.hidden ? "仅 JS 提取（尚未请求）" : "已实际请求"}
                </span>
              </FieldRow>
              {ep.last_status !== null ? (
                <FieldRow label="最近状态码">
                  <span className={cn("font-mono font-semibold", statusColorClass(ep.last_status))}>
                    {ep.last_status}
                  </span>
                </FieldRow>
              ) : null}
              {ep.statuses.length > 0 ? <FieldRow label="历史状态码">{ep.statuses.join(", ")}</FieldRow> : null}
              {ep.query_keys.length > 0 ? (
                <FieldRow label="Query 参数">
                  <div className="flex flex-wrap gap-1">
                    {ep.query_keys.map((k) => (
                      <code
                        key={k}
                        className="rounded-xs bg-background px-1 py-1 font-mono text-[10px] ring-1 ring-border"
                      >
                        {k}
                      </code>
                    ))}
                  </div>
                </FieldRow>
              ) : null}
              {ep.param_hints.length > 0 ? (
                <FieldRow label="模板参数提示">
                  <div className="flex flex-wrap gap-1">
                    {ep.param_hints.map((k) => (
                      <code
                        key={k}
                        className="rounded-xs bg-amber-500/10 px-1 py-1 font-mono text-[10px] text-amber-700 dark:text-amber-300"
                      >
                        {k}
                      </code>
                    ))}
                  </div>
                </FieldRow>
              ) : null}
              <FieldRow label="置信度">
                {ep.confidence === "callsite"
                  ? "调用点提取"
                  : ep.confidence === "traffic"
                    ? "真实流量观测"
                    : "字符串字面量"}
              </FieldRow>
              {ep.cross_origin ? (
                <p className="mt-1 rounded-sm bg-blue-500/10 px-2 py-1 text-[11px] text-blue-700 dark:text-blue-300">
                  跨域接口：指向不同于当前网站的域
                </p>
              ) : null}
            </>
          ) : null}

          {sm ? (
            <>
              <FieldRow label="文件大小">
                <span className="font-mono">{formatByteSize(sm.size_bytes)}</span>
              </FieldRow>
              <FieldRow label="第三方库">{sm.third_party ? "是（第三方 CDN/库）" : "否（本站脚本）"}</FieldRow>
              <FieldRow label="原响应截断">{sm.truncated ? "是（可能不完整）" : "否"}</FieldRow>
              {sm.endpoint_count !== undefined ? <FieldRow label="提取路径">{sm.endpoint_count} 条</FieldRow> : null}
              {sm.sourcemap ? (
                <FieldRow label="SourceMap">
                  <span className="font-mono text-[10px]">{sm.sourcemap}</span>
                </FieldRow>
              ) : null}
              {sm.traffic_id !== null ? <FieldRow label="抓包 ID">#{sm.traffic_id}</FieldRow> : null}
            </>
          ) : null}

          {node.kind === "site" || node.kind === "browser" ? (
            <>
              <FieldRow label="网站数">{node.stats.child_count}</FieldRow>
              <FieldRow label="JS / 接口">
                {node.stats.scripts} / {node.stats.endpoints}
              </FieldRow>
              <FieldRow label="隐藏路径">{node.stats.hidden}</FieldRow>
              {node.stats.unauthorized > 0 ? <FieldRow label="401/403 数">{node.stats.unauthorized}</FieldRow> : null}
              {siteCategoryTags.length > 0 ? (
                <FieldRow label="语义标签分布">
                  <div className="flex flex-wrap gap-1">
                    {siteCategoryTags.map(({ tag, count }) => (
                      <span
                        key={tag}
                        className={cn(
                          "rounded-full border px-2 py-1 font-mono text-[10px]",
                          categoryTagBadgeClass(tag),
                        )}
                      >
                        {categoryTagLabel(tag)} {count}
                      </span>
                    ))}
                  </div>
                </FieldRow>
              ) : null}
              {node.browser ? (
                <>
                  <FieldRow label="控制模式">
                    {node.browser.control_mode === "human" ? "人接管中" : "Agent 控制中"}
                  </FieldRow>
                  <FieldRow label="实例 Key">
                    <span className="font-mono text-[10px]">{node.browser.instance_key}</span>
                  </FieldRow>
                </>
              ) : null}
            </>
          ) : null}
        </div>

        {trace && trace.count > 0 ? (
          <div
            className="space-y-1 rounded-md border border-amber-500/30 bg-amber-500/10 p-3 text-[11px] text-amber-800 dark:text-amber-200"
            data-testid="sitemap-ai-trace-info"
          >
            <div className="flex items-center gap-2 font-medium">
              <Sparkles className="size-icon shrink-0" />
              AI 触碰记录
            </div>
            <p>
              AI 共通过工具直接触达 {trace.directCount} 次
              {trace.count !== trace.directCount ? `（含下级活动共 ${trace.count} 次）` : ""}
              {trace.lastTurn !== null && trace.lastTurn !== undefined ? `，最近在第 ${trace.lastTurn} 轮` : "，最近"}
              调用 <code className="font-mono font-semibold">{trace.lastTool}</code>。
            </p>
            {trace.agentLabel ? <p className="text-[10px] opacity-80">来源：{trace.agentLabel}</p> : null}
          </div>
        ) : null}

        <div className="flex flex-wrap gap-2">
          <Button
            type="button"
            size="sm"
            variant="outline"
            className="h-control-sm text-xs"
            disabled={!isHttpUrl || openBusy}
            title={isHttpUrl ? "在对应浏览器实例导航到此地址" : "当前节点没有可打开的 http(s) 地址"}
            data-testid="sitemap-open-in-browser"
            onClick={() => void handleOpenInBrowser()}
          >
            {openBusy ? <Loader2 className="animate-spin" /> : <ExternalLink />}
            在浏览器打开
          </Button>
          {trafficIds.length > 0 ? (
            <Button
              type="button"
              size="sm"
              variant="outline"
              className="h-control-sm text-xs"
              disabled={replayBusy}
              title="复用最近一次真实抓包请求重放（Repeater）"
              data-testid="sitemap-send-replay"
              onClick={() => void handleReplay()}
            >
              {replayBusy ? <Loader2 className="animate-spin" /> : <Repeat />}
              重放最近请求
            </Button>
          ) : null}
          <Button
            type="button"
            size="sm"
            variant="outline"
            className="h-control-sm text-xs"
            data-testid="sitemap-copy-curl"
            onClick={() => void handleCopyCurl()}
          >
            {copiedKey === "curl" ? <Check className="text-emerald-500" /> : <Copy />}
            复制 cURL
          </Button>
          <Button
            type="button"
            size="sm"
            className="h-control-sm text-xs"
            disabled={sendBusy}
            data-testid="sitemap-send-ai"
            onClick={() => void handleSendAi()}
          >
            {sendBusy ? <Loader2 className="animate-spin" /> : <Send />}
            发给 AI 分析{selectedHintCount > 1 ? `（${selectedHintCount}）` : ""}
          </Button>
        </div>

        {replayInfo ? (
          <div
            className={cn(
              "space-y-2 rounded-md border p-3 text-[11px]",
              replayInfo.ok
                ? "border-emerald-500/30 bg-emerald-500/5 text-emerald-900 dark:text-emerald-200"
                : "border-destructive/40 bg-destructive/5 text-destructive",
            )}
            data-testid="sitemap-replay-result"
          >
            <p className="font-medium">{replayInfo.text}</p>
            {replayInfo.entryId ? (
              <p className="text-[10px] text-muted-foreground">
                新抓包条目 #{replayInfo.entryId}（可到流量面板查看完整报文）
              </p>
            ) : null}
            {replayInfo.body ? (
              <pre className="max-h-36 overflow-auto whitespace-pre-wrap break-all bg-background/80 p-2 font-mono text-[10px] text-foreground">
                {replayInfo.body}
              </pre>
            ) : null}
          </div>
        ) : null}

        {/* Drag reference block */}
        <button
          type="button"
          draggable
          data-testid="sitemap-detail-drag"
          title="按住拖到聊天输入框生成 .md 引用附件；单击复制 Markdown 引用文本"
          onDragStart={(e) => {
            e.stopPropagation();
            e.dataTransfer.setData(SITEMAP_DRAG_MIME, serializeSitemapDrag(dragIds, dragNodes));
            e.dataTransfer.effectAllowed = "copy";
          }}
          onClick={() => void handleCopyMarkdown()}
          className="flex h-control-sm w-full cursor-grab items-center justify-center gap-2 rounded-md border border-dashed border-primary/40 bg-primary/5 px-3 text-[11px] font-medium text-foreground transition-colors hover:bg-primary/10 active:cursor-grabbing"
        >
          <GripVertical className="size-icon shrink-0 text-muted-foreground" />
          按住拖到聊天输入框{selectedHintCount > 1 ? `（已选 ${selectedHintCount} 项）` : ""}
        </button>

        {sources.length > 0 ? (
          <div className="space-y-2">
            <p className="text-[11px] font-semibold text-muted-foreground">
              来源 JS 与代码片段（{detail?.total_source_refs || sources.length} 处引用）
            </p>
            {uniqueSources.slice(0, 20).map((s) => {
              const cardKey = `${s.script_id || s.script_url}|${s.line}|${s.column}`;
              return (
                <div key={cardKey} className="space-y-2 rounded-md border bg-muted/15 p-2">
                  <div className="flex items-center justify-between gap-1">
                    <button
                      type="button"
                      className="min-w-0 flex-1 truncate text-left font-mono text-[11px] font-semibold text-foreground hover:underline"
                      title={`${s.script_url}（点击复制脚本 URL）`}
                      onClick={() => void handleCopy("src", s.script_url, "已复制脚本 URL")}
                    >
                      {scriptBasename(s.script_url)}
                    </button>
                    {s.inferred_method ? (
                      <span
                        className={cn(
                          "rounded-full border px-2 py-1 font-mono text-[10px]",
                          methodBadgeClass(s.inferred_method),
                        )}
                      >
                        {s.inferred_method}
                      </span>
                    ) : null}
                  </div>
                  <div className="text-[10px] text-muted-foreground">
                    {s.line > 0 ? `第 ${s.line} 行` : "位置未知"}
                    {s.column > 0 ? ` · 第 ${s.column} 列` : ""}
                  </div>
                  {s.snippet ? (
                    <pre className="max-h-36 overflow-auto whitespace-pre-wrap break-all rounded-xs bg-muted/60 p-2 font-mono text-[11px] leading-relaxed text-foreground">
                      {s.snippet}
                    </pre>
                  ) : null}
                </div>
              );
            })}
            {uniqueSources.length > 20 ? (
              <p className="text-[10px] text-muted-foreground">仅展示前 20 处来源，完整列表可发给 AI 查看。</p>
            ) : null}
          </div>
        ) : null}

        {detail && detail.traffic_samples.length > 0 ? (
          <div className="space-y-2">
            <p className="text-[11px] font-semibold text-muted-foreground">
              已观测请求（{detail.traffic_samples.length}）
            </p>
            {detail.traffic_samples.slice(0, 25).map((t) => (
              <div key={t.id} className="flex flex-col gap-1 rounded-md border p-2 text-[11px]">
                <div className="flex items-center gap-2">
                  <span
                    className={cn("rounded-full border px-2 py-1 font-mono text-[10px]", methodBadgeClass(t.method))}
                  >
                    {t.method}
                  </span>
                  <span className={cn("font-mono font-semibold tabular-nums", statusColorClass(t.status))}>
                    {t.status ?? "—"}
                  </span>
                  <span className="ml-auto font-mono text-[10px] text-muted-foreground">
                    {formatClockTime(t.time)}
                    {t.duration_ms !== null ? ` · ${Math.round(t.duration_ms)}ms` : ""}
                  </span>
                  <button
                    type="button"
                    className="inline-flex h-control-xs items-center rounded-sm px-2 text-[10px] text-muted-foreground hover:bg-muted hover:text-foreground"
                    data-testid="sitemap-sample-curl"
                    title="复制该次请求的 cURL"
                    onClick={() =>
                      void handleCopy(`curl-${t.id}`, buildCurlCommand(t.method, t.url), "已复制该请求 cURL")
                    }
                  >
                    cURL
                  </button>
                </div>
                <p className="truncate font-mono text-[10px] text-muted-foreground" title={t.url}>
                  {t.url}
                </p>
              </div>
            ))}
          </div>
        ) : null}

        {uniqueRawSamples.filter((s) => s && s !== node.path).length > 0 ? (
          <div className="space-y-1">
            <p className="text-[11px] font-semibold text-muted-foreground">原始提取字符串</p>
            <div className="space-y-1">
              {uniqueRawSamples
                .filter((s) => s && s !== node.path)
                .slice(0, 5)
                .map((raw) => (
                  <code key={raw} className="block break-all rounded-sm bg-muted/50 px-2 py-1 font-mono text-[10px]">
                    {raw}
                  </code>
                ))}
            </div>
          </div>
        ) : null}
      </div>
    </aside>
  );
}
