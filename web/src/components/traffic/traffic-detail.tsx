"use client";

import { Bot, Download, FileJson, Globe, Loader2, Monitor, MousePointerClick, Repeat, X } from "lucide-react";
import * as React from "react";
import { toast } from "sonner";
import { CopyIconButton } from "@/components/chat/tool-call-card";
import { ProjectTag } from "@/components/projects/project-filter";
import { SendTrafficToAgentButton } from "@/components/traffic/send-to-agent-button";
import { TrafficRepeaterPanel } from "@/components/traffic/traffic-repeater";
import { TrafficVulnSection } from "@/components/traffic/traffic-vuln-section";
import { WsFramesPanel } from "@/components/traffic/traffic-ws-frames";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  fetchTrafficExport,
  formatBytes,
  formatTrafficOwnerLabel,
  isTrafficRequestBodyLikelyUncaptured,
  isWebSocketTraffic,
  methodBadgeClass,
  normalizeTrafficSource,
  statusColorClass,
  type TrafficDetail,
  type TrafficMessageBody,
  trafficBodyBytes,
  trafficEntryScope,
  trafficHarDownloadUrl,
  trafficSourceBadgeClass,
  trafficSourceLabel,
  trafficSourceTitle,
  trafficWireBytes,
} from "@/lib/traffic";
import { cn, copyText, errorMessage, isAbortError } from "@/lib/utils";
import type { VulnRecord } from "@/lib/vulns";

export type TrafficDetailTab = "request" | "response" | "ws" | "repeater";

export interface TrafficDetailPanelProps {
  detail: TrafficDetail | null;
  loading: boolean;
  error: string | null;
  /** Vulnerability annotations linked to `detail.id` (rendered above all tabs). */
  vulns?: VulnRecord[];
  onClose: () => void;
  onOpenEntry?: (id: number) => void;
  onTabChange?: (tab: TrafficDetailTab) => void;
}

function headersToRows(headers: Record<string, string> | undefined, fallbackHost?: string): [string, string][] {
  const rows = headers ? Object.entries(headers) : [];
  if (fallbackHost && !rows.some(([key]) => key.toLowerCase() === "host")) {
    return [["Host", fallbackHost], ...rows];
  }
  return rows;
}

function formatBodyText(text: string): { display: string; isJson: boolean } {
  const trimmed = text.trim();
  if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
    try {
      return { display: JSON.stringify(JSON.parse(trimmed), null, 2) ?? text, isJson: true };
    } catch {
      // Malformed JSON — display raw text below.
    }
  }
  return { display: text, isJson: false };
}

function looksLikeHtml(body: string, mime: string | null): boolean {
  if (mime?.toLowerCase().includes("html")) return true;
  return /<\s*(!doctype|html|head|body)\b/i.test(body);
}

const PREVIEW_CSP =
  "default-src 'none'; img-src data:; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-src 'none'";
const PREVIEW_CSP_META = `<meta http-equiv="Content-Security-Policy" content="${PREVIEW_CSP}">`;

/**
 * Inject a restrictive CSP `<meta>` into an HTML response before previewing it in a sandboxed
 * iframe so captured pages cannot fetch external subresources (scripts/images/frames/beacons).
 * Uses DOMParser so the meta lands in the real `<head>` element (a regex over the raw string can
 * be fooled by a `<head>` inside a comment/attribute) and drops `<meta http-equiv="refresh">`
 * navigation.
 */
function withPreviewCsp(html: string): string {
  if (typeof DOMParser === "undefined") return `${PREVIEW_CSP_META}${html}`;
  try {
    const doc = new DOMParser().parseFromString(html, "text/html");
    for (const meta of Array.from(doc.querySelectorAll("meta[http-equiv]"))) {
      const equiv = (meta.getAttribute("http-equiv") ?? "").trim().toLowerCase();
      if (equiv === "refresh") meta.remove();
    }
    const csp = doc.createElement("meta");
    csp.setAttribute("http-equiv", "Content-Security-Policy");
    csp.setAttribute("content", PREVIEW_CSP);
    doc.head.insertBefore(csp, doc.head.firstChild);
    const doctype = doc.doctype ? `<!DOCTYPE ${doc.doctype.name}>` : "";
    return `${doctype}${doc.documentElement.outerHTML}`;
  } catch {
    return `${PREVIEW_CSP_META}${html}`;
  }
}

function base64ByteLength(base64: string): number {
  const clean = base64.replace(/\s+/g, "");
  if (!clean) return 0;
  const padding = clean.endsWith("==") ? 2 : clean.endsWith("=") ? 1 : 0;
  return Math.max(0, Math.floor((clean.length * 3) / 4) - padding);
}

function extForMime(mime: string | null): string {
  const m = (mime || "").toLowerCase().split(";")[0].trim();
  if (m === "image/png") return "png";
  if (m === "image/jpeg") return "jpg";
  if (m === "image/gif") return "gif";
  if (m === "image/webp") return "webp";
  if (m === "image/svg+xml") return "svg";
  if (m.includes("pdf")) return "pdf";
  if (m.includes("zip")) return "zip";
  return "bin";
}

function downloadBase64(base64: string, mime: string | null) {
  try {
    const clean = base64.replace(/\s+/g, "");
    const binary = atob(clean);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
    const blob = new Blob([bytes], { type: mime || "application/octet-stream" });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = `traffic-body.${extForMime(mime)}`;
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    window.setTimeout(() => URL.revokeObjectURL(url), 2000);
  } catch {
    toast.error("下载失败", { description: "Base64 内容无法解码" });
  }
}

function triggerTextDownload(filename: string, content: string, mime = "application/json") {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 2000);
}

function HeadersTable({ rows }: { rows: [string, string][] }) {
  if (rows.length === 0) {
    return <p className="text-xs text-muted-foreground">（无 Headers）</p>;
  }
  return (
    <div className="overflow-hidden rounded-sm border">
      <table className="w-full text-xs">
        <tbody>
          {rows.map(([key, value]) => (
            <tr
              key={key}
              className="border-b border-border/60 last:border-b-0 odd:bg-muted/20"
              data-testid="traffic-header-row"
            >
              <td className="w-1/3 max-w-[180px] py-2 pr-3 pl-3 align-top font-mono text-[11.5px] break-all text-muted-foreground select-text">
                {key}
              </td>
              <td className="py-2 pr-3 align-top font-mono text-[11.5px] break-all text-foreground select-text">
                {value}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

const REQUEST_BODY_UNAVAILABLE_LABEL = "请求体不可用（抓包时未返回 postData），不可原样重放";
export const REQUEST_BODY_UNCAPTURED_LABEL =
  "请求体未捕获（可能缺失）：抓包时未返回 postData 或为旧记录，重放可能缺失请求体";

function BodyUnavailableBanner({ label }: { label: string }) {
  return (
    <div
      className="rounded-sm border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-700 dark:text-amber-300"
      data-testid="body-unavailable-banner"
      role="status"
    >
      {label}
    </div>
  );
}

const BODY_PARTIAL_LABEL = "请求体不完整：部分字节未捕获（如 multipart 文件内容），直接重放可能缺失";

export function BodySection({
  body,
  mime,
  emptyHint = "（无 Body）",
  bodyUnavailableLabel = REQUEST_BODY_UNAVAILABLE_LABEL,
  bodyUncapturedLabel,
  bodyUncapturedTestId = "traffic-body-uncaptured",
  bodyPartialTestId = "traffic-body-partial",
}: {
  body: TrafficMessageBody | null;
  mime: string | null;
  emptyHint?: string;
  bodyUnavailableLabel?: string;
  /** Inferred warning when the body is null but the request likely had one (old/multipart capture). */
  bodyUncapturedLabel?: string;
  bodyUncapturedTestId?: string;
  bodyPartialTestId?: string;
}) {
  const [mode, setMode] = React.useState<"default" | "base64" | "preview">("default");
  const unavailable = Boolean(body?.body_unavailable);
  const unavailableBanner = unavailable ? <BodyUnavailableBanner label={bodyUnavailableLabel} /> : null;
  const partialBanner = body?.body_partial ? (
    <div
      className="rounded-sm border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-700 dark:text-amber-300"
      data-testid={bodyPartialTestId}
      role="status"
    >
      {BODY_PARTIAL_LABEL}
    </div>
  ) : null;

  if (!body || body.body === null || body.body === undefined) {
    return (
      <div className="space-y-2">
        {unavailableBanner}
        {partialBanner}
        {!unavailable && bodyUncapturedLabel ? (
          <div
            className="rounded-sm border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-700 dark:text-amber-300"
            data-testid={bodyUncapturedTestId}
            role="status"
          >
            {bodyUncapturedLabel}
          </div>
        ) : null}
        <p className="text-xs text-muted-foreground">{emptyHint}</p>
      </div>
    );
  }

  const raw = body.body;
  if (raw === "") {
    return (
      <div className="space-y-2">
        {unavailableBanner}
        {partialBanner}
        {body.body_truncated ? <TruncatedBanner /> : null}
        <p className="text-xs text-muted-foreground">（空 Body，0 B）</p>
      </div>
    );
  }

  if (body.body_encoding === "base64") {
    const clean = raw.replace(/\s+/g, "");
    const isImage = Boolean(mime?.toLowerCase().startsWith("image/"));
    const bytes = base64ByteLength(clean);
    const dataUri = `data:${mime || "application/octet-stream"};base64,${clean}`;
    const showImage = isImage && mode !== "base64";

    return (
      <div className="space-y-3" data-testid="traffic-body-base64">
        {unavailableBanner}
        {partialBanner}
        {body.body_truncated ? <TruncatedBanner /> : null}
        <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-muted-foreground">
          <span className="font-mono text-[11px]">
            {isImage ? mime : "Base64 二进制内容"} · {formatBytes(bytes)}
            {body.body_truncated ? "（部分）" : ""}
          </span>
          <div className="flex items-center gap-2">
            {isImage ? (
              <div className="flex items-center rounded-sm border p-1">
                <button
                  type="button"
                  onClick={() => setMode("default")}
                  aria-pressed={showImage}
                  className={cn(
                    "rounded-xs px-2 py-1 text-[11px] transition-colors",
                    showImage ? "bg-accent text-foreground" : "text-muted-foreground hover:text-foreground",
                  )}
                >
                  预览
                </button>
                <button
                  type="button"
                  onClick={() => setMode("base64")}
                  aria-pressed={!showImage}
                  className={cn(
                    "rounded-xs px-2 py-1 text-[11px] transition-colors",
                    !showImage ? "bg-accent text-foreground" : "text-muted-foreground hover:text-foreground",
                  )}
                >
                  Base64
                </button>
              </div>
            ) : null}
            <Button
              type="button"
              variant="outline"
              size="xs"
              onClick={() => downloadBase64(raw, mime)}
              className="h-control-xs gap-1 text-[11px]"
            >
              <Download className="size-icon" />
              下载
            </Button>
            <CopyIconButton text={clean} label="复制 Base64" />
          </div>
        </div>

        {showImage ? (
          <div className="overflow-auto rounded-sm border bg-muted/20 p-3">
            {/* biome-ignore lint/performance/noImgElement: inline base64 data URI preview */}
            <img
              src={dataUri}
              alt="响应图片预览"
              data-testid="traffic-body-image"
              className="max-h-80 max-w-full object-contain"
            />
          </div>
        ) : (
          <pre className="scrollbar-thin max-h-72 overflow-auto rounded-sm border bg-muted/30 p-3 font-mono text-[11px] leading-relaxed break-all whitespace-pre-wrap">
            {raw}
          </pre>
        )}
      </div>
    );
  }

  const { display, isJson } = formatBodyText(raw);
  const isHtml = !isJson && looksLikeHtml(raw, mime);
  const textBytes = new TextEncoder().encode(raw).length;
  const showPreview = isHtml && mode === "preview";

  return (
    <div className="space-y-2" data-testid="traffic-body-text-wrap">
      {unavailableBanner}
      {partialBanner}
      {body.body_truncated ? <TruncatedBanner /> : null}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2 text-[11px] text-muted-foreground">
          <span className="font-mono tabular-nums">{formatBytes(textBytes)}</span>
          {isJson ? (
            <Badge variant="secondary" className="gap-1 font-mono text-[10px] font-normal">
              <FileJson className="size-icon" />
              JSON
            </Badge>
          ) : null}
        </div>
        <div className="flex items-center gap-2">
          {isHtml ? (
            <div className="flex items-center rounded-sm border p-1" data-testid="traffic-html-mode-switch">
              <button
                type="button"
                onClick={() => setMode("default")}
                aria-pressed={!showPreview}
                className={cn(
                  "rounded-xs px-2 py-1 text-[11px] transition-colors",
                  !showPreview ? "bg-accent text-foreground" : "text-muted-foreground hover:text-foreground",
                )}
              >
                Raw
              </button>
              <button
                type="button"
                onClick={() => setMode("preview")}
                aria-pressed={showPreview}
                className={cn(
                  "rounded-xs px-2 py-1 text-[11px] transition-colors",
                  showPreview ? "bg-accent text-foreground" : "text-muted-foreground hover:text-foreground",
                )}
              >
                预览
              </button>
            </div>
          ) : null}
          <CopyIconButton text={display} label="复制 Body" />
        </div>
      </div>
      {showPreview ? (
        <iframe
          sandbox=""
          referrerPolicy="no-referrer"
          srcDoc={withPreviewCsp(raw)}
          title="HTML 响应预览"
          data-testid="traffic-html-preview"
          className="h-80 w-full rounded-sm border bg-white"
        />
      ) : (
        <pre
          data-testid="traffic-body-text"
          className="scrollbar-thin max-h-[460px] overflow-auto rounded-sm border bg-muted/30 p-3 font-mono text-xs leading-relaxed break-words whitespace-pre-wrap select-text"
        >
          {display}
        </pre>
      )}
    </div>
  );
}

function TruncatedBanner() {
  return (
    <div
      className="rounded-sm border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-700 dark:text-amber-300"
      data-testid="body-truncated-banner"
      role="status"
    >
      内容已截断（仅显示前 256KB）
    </div>
  );
}

export function TrafficDetailPanel({
  detail,
  loading,
  error,
  vulns,
  onClose,
  onOpenEntry,
  onTabChange,
}: TrafficDetailPanelProps) {
  const [tab, setTab] = React.useState<TrafficDetailTab>("request");
  const [exportingFormat, setExportingFormat] = React.useState<"curl" | "python" | "har" | null>(null);
  const lastDetailIdRef = React.useRef<number | null>(null);
  const detailId = detail?.id ?? null;
  const detailIdRef = React.useRef<number | null>(null);
  detailIdRef.current = detailId;
  const exportAbortRef = React.useRef<AbortController | null>(null);
  const isWsDetail = Boolean(detail && isWebSocketTraffic(detail));

  React.useEffect(() => {
    if (detailId === lastDetailIdRef.current) return;
    lastDetailIdRef.current = detailId;
    if (detailId === null) return;
    setTab((prev) => {
      if (isWsDetail) return prev === "repeater" ? "repeater" : "ws";
      return prev === "ws" ? "request" : prev;
    });
  }, [detailId, isWsDetail]);

  // Abort in-flight exports when the selected entry changes or the panel unmounts.
  // biome-ignore lint/correctness/useExhaustiveDependencies: detailId is a deliberate cleanup trigger on entry change
  React.useEffect(() => {
    return () => {
      exportAbortRef.current?.abort();
      exportAbortRef.current = null;
      setExportingFormat(null);
    };
  }, [detailId]);

  React.useEffect(() => {
    onTabChange?.(tab);
  }, [tab, onTabChange]);

  const runExport = async (
    format: "curl" | "python" | "har",
    action: (content: string, controller: AbortController) => Promise<void> | void,
  ) => {
    if (!detail || exportingFormat !== null) return;
    const targetId = detail.id;
    const controller = new AbortController();
    exportAbortRef.current?.abort();
    exportAbortRef.current = controller;
    setExportingFormat(format);
    try {
      const res = await fetchTrafficExport(targetId, format, controller.signal, trafficEntryScope(detail));
      if (controller.signal.aborted || detailIdRef.current !== targetId) return;
      await action(res.content, controller);
    } catch (err) {
      if (controller.signal.aborted || isAbortError(err) || detailIdRef.current !== targetId) return;
      toast.error("导出失败", { description: errorMessage(err) });
    } finally {
      if (exportAbortRef.current === controller) {
        exportAbortRef.current = null;
        setExportingFormat(null);
      }
    }
  };

  const copyExport = (format: "curl" | "python") =>
    runExport(format, async (content, controller) => {
      const ok = await copyText(content);
      if (controller.signal.aborted) return;
      if (!ok) {
        toast.error("复制失败", { description: "无法访问剪贴板" });
        return;
      }
      toast.success(format === "curl" ? "已复制 cURL 命令" : "已复制 Python 请求脚本");
    });

  const downloadSingleHar = () =>
    runExport("har", (content) => {
      const targetId = detailIdRef.current;
      if (targetId === null) return;
      const filename = `traffic-${targetId}.har`;
      triggerTextDownload(filename, content, "application/json");
      toast.success("已导出单条 HAR", { description: filename });
    });

  if (!detail) {
    return (
      <div className="flex h-full min-h-0 flex-col" data-testid="traffic-detail-empty-panel">
        <div className="flex flex-1 flex-col items-center justify-center gap-3 px-6 text-center text-muted-foreground">
          {loading ? (
            <>
              <Loader2 className="size-icon-md animate-spin" />
              <p className="text-xs">正在加载详情…</p>
            </>
          ) : error ? (
            <div className="max-w-sm space-y-2" data-testid="traffic-detail-error">
              <p className="text-sm font-medium text-destructive">加载详情失败</p>
              <p className="text-xs leading-relaxed text-muted-foreground">{error}</p>
            </div>
          ) : (
            <>
              <div className="flex size-icon-xl items-center justify-center rounded-md border bg-muted/30">
                <MousePointerClick className="size-icon-md opacity-70" aria-hidden="true" />
              </div>
              <p className="text-xs" data-testid="traffic-detail-placeholder">
                选择一条请求查看详情
              </p>
            </>
          )}
        </div>
      </div>
    );
  }

  const headerRows =
    tab === "request"
      ? headersToRows(detail.request?.headers, detail.host)
      : Object.entries(detail.response?.headers ?? {});
  const isPending = detail.state === "pending" && !isWsDetail;
  const isFailed = detail.state === "failed";
  const showWsTab = isWsDetail || detail.frames.length > 0;
  const bodyBytes = trafficBodyBytes(detail);
  const wireBytes = trafficWireBytes(detail);
  const sizeTitle = `正文 ${formatBytes(bodyBytes)} · 网络传输 ${formatBytes(wireBytes)}`;
  const requestBodyLikelyUncaptured = isTrafficRequestBodyLikelyUncaptured(detail);
  const source = normalizeTrafficSource(detail.source);
  const sourceTitle =
    source === "repeater" && detail.replayed_from !== null
      ? `由 #${detail.replayed_from} 重放产生`
      : trafficSourceTitle(source, detail.owner);

  return (
    <div className="flex h-full min-h-0 flex-col" data-testid="traffic-detail" data-entry-id={detail.id}>
      <div className="shrink-0 space-y-2 border-b px-3 py-3">
        <div className="flex items-center justify-between gap-2">
          <div className="flex min-w-0 flex-wrap items-center gap-x-3 gap-y-1 text-xs">
            <span
              className={cn(
                "inline-flex items-center rounded-xs border px-2 py-1 font-mono text-[11px] leading-none font-semibold",
                methodBadgeClass(isWsDetail ? "WS" : detail.method),
              )}
            >
              {isWsDetail ? "WS" : detail.method}
            </span>
            {isPending ? (
              <span className="inline-flex items-center gap-1 text-muted-foreground">
                <Loader2 className="size-icon animate-spin" />
                pending
              </span>
            ) : isFailed ? (
              <span className="font-mono font-semibold text-red-600 dark:text-red-400">ERR</span>
            ) : (
              <span className={cn("font-mono font-semibold", statusColorClass(detail.status))}>
                {detail.status !== null
                  ? `${detail.status} ${detail.status_text ?? ""}`
                  : isWsDetail
                    ? "WebSocket"
                    : "—"}
              </span>
            )}
            <span className="font-mono text-[11px] text-muted-foreground">
              {detail.duration_ms !== null ? `${Math.round(detail.duration_ms)} ms` : "—"}
            </span>
            <span
              className="font-mono text-[11px] text-muted-foreground"
              title={sizeTitle}
              data-testid="traffic-detail-size"
            >
              {wireBytes !== bodyBytes
                ? `正文 ${formatBytes(bodyBytes)} · 传输 ${formatBytes(wireBytes)}`
                : formatBytes(bodyBytes)}
            </span>
          </div>
          <Button
            type="button"
            variant="ghost"
            size="icon-xs"
            onClick={onClose}
            aria-label="关闭详情"
            title="关闭详情"
            data-testid="traffic-detail-close"
            className="shrink-0 text-muted-foreground hover:text-foreground"
          >
            <X />
          </Button>
        </div>
        <div className="flex min-w-0 items-center gap-2">
          <Globe className="size-icon shrink-0 text-muted-foreground" aria-hidden="true" />
          <span
            className="min-w-0 flex-1 truncate font-mono text-xs"
            title={detail.url}
            data-testid="traffic-detail-url"
          >
            {detail.url || detail.path}
          </span>
          <CopyIconButton text={detail.url || detail.path} label="复制完整 URL" />
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
          <div className="flex min-w-0 flex-wrap items-center gap-2">
            <Badge
              variant="outline"
              className={cn("gap-1 text-[10px] font-medium", trafficSourceBadgeClass(source))}
              data-testid={`detail-badge-${source}`}
              data-source={source}
              title={sourceTitle}
            >
              {source === "repeater" ? (
                <Repeat className="size-icon" />
              ) : source === "agent" ? (
                <Bot className="size-icon" />
              ) : (
                <Monitor className="size-icon" />
              )}
              {trafficSourceLabel(source)}
              {source === "repeater" && detail.replayed_from !== null ? ` #${detail.replayed_from}` : ""}
            </Badge>
            {isWsDetail ? (
              <Badge
                variant="outline"
                className="border-indigo-500/30 bg-indigo-500/10 text-[10px] font-medium text-indigo-700 dark:text-indigo-300"
                data-testid="detail-badge-ws"
              >
                WebSocket
              </Badge>
            ) : null}
            {detail.session_id ? (
              <span
                className="max-w-[180px] truncate rounded-xs bg-muted/60 px-2 py-1 font-mono text-[10px] text-muted-foreground"
                title={`session_id: ${detail.session_id}`}
              >
                {detail.session_id}
              </span>
            ) : null}
            <ProjectTag projectId={detail.project_id} className="text-[10px]" />
            {detail.owner ? (
              <Badge
                variant="outline"
                className="gap-1 border-sky-500/30 bg-sky-500/10 text-[10px] font-medium text-sky-700 dark:text-sky-300"
                data-testid="detail-badge-owner"
                title={`owner: ${detail.owner}${detail.tab_id ? `\ntab_id: ${detail.tab_id}` : ""}`}
              >
                来源: {formatTrafficOwnerLabel(detail.owner)}
              </Badge>
            ) : null}
            {detail.tab_id ? (
              <span
                className="max-w-[140px] truncate rounded-xs bg-muted/60 px-2 py-1 font-mono text-[10px] text-muted-foreground"
                title={`tab_id: ${detail.tab_id}${detail.owner ? `\nowner: ${detail.owner}` : ""}`}
                data-testid="detail-tab-id"
              >
                tab: {detail.tab_id}
              </span>
            ) : null}
          </div>

          <div className="flex flex-wrap items-center gap-1" data-testid="traffic-export-group">
            <SendTrafficToAgentButton detail={detail} />
            <Button
              type="button"
              variant="outline"
              size="xs"
              disabled={exportingFormat !== null}
              onClick={() => void copyExport("curl")}
              data-testid="traffic-export-curl"
              className="h-control-xs px-2 text-[11px]"
            >
              {exportingFormat === "curl" ? <Loader2 className="size-icon animate-spin" /> : null}
              复制 cURL
            </Button>
            <Button
              type="button"
              variant="outline"
              size="xs"
              disabled={exportingFormat !== null}
              onClick={() => void copyExport("python")}
              data-testid="traffic-export-python"
              className="h-control-xs px-2 text-[11px]"
            >
              {exportingFormat === "python" ? <Loader2 className="size-icon animate-spin" /> : null}
              复制 Python
            </Button>
            {detail.session_id ? (
              <Button asChild variant="outline" size="xs" className="h-control-xs gap-1 px-2 text-[11px]">
                <a
                  href={trafficHarDownloadUrl({
                    sessionId: detail.session_id,
                    projectId: detail.project_id,
                    unassigned: detail.project_id === null,
                  })}
                  download={`traffic-session-${detail.session_id.replace(/[^A-Za-z0-9._-]/g, "_")}.har`}
                  data-testid="traffic-export-har"
                  title={`仅导出当前会话 HAR（session_id: ${detail.session_id}${
                    detail.project_id
                      ? `，项目 ${detail.project_id}`
                      : detail.project_id === null
                        ? "，未归属"
                        : "，全部项目"
                  }），不包含其它会话流量`}
                >
                  <Download className="size-icon" />
                  导出当前会话 HAR
                </a>
              </Button>
            ) : (
              <Button
                type="button"
                variant="outline"
                size="xs"
                disabled
                data-testid="traffic-export-har"
                title="当前条目没有 session_id，无法按会话导出；请使用「导出单条 HAR」"
                className="h-control-xs gap-1 px-2 text-[11px]"
              >
                <Download className="size-icon" />
                导出当前会话 HAR
              </Button>
            )}
            <Button
              type="button"
              variant="outline"
              size="xs"
              disabled={exportingFormat !== null}
              onClick={() => void downloadSingleHar()}
              data-testid="traffic-export-har-single"
              title={`仅导出当前单条请求 #${detail.id} 的 HAR（/api/traffic/${detail.id}/export?format=har），不包含其它请求`}
              className="h-control-xs gap-1 px-2 text-[11px]"
            >
              {exportingFormat === "har" ? (
                <Loader2 className="size-icon animate-spin" />
              ) : (
                <Download className="size-icon" />
              )}
              导出单条 HAR
            </Button>
          </div>
        </div>
      </div>

      <div className="scrollbar-thin flex shrink-0 items-center gap-1 overflow-x-auto border-b bg-muted/20 px-3 py-2">
        {(
          [
            { id: "request", label: "Request", testid: "traffic-tab-request" },
            { id: "response", label: "Response", testid: "traffic-tab-response" },
            ...(showWsTab
              ? [{ id: "ws" as const, label: `WS 帧 (${detail.frames.length})`, testid: "traffic-tab-ws" }]
              : []),
            { id: "repeater", label: "Repeater", testid: "traffic-tab-repeater" },
          ] as { id: TrafficDetailTab; label: string; testid: string }[]
        ).map((t) => (
          <button
            key={t.id}
            type="button"
            onClick={() => setTab(t.id)}
            aria-pressed={tab === t.id}
            data-testid={t.testid}
            className={cn(
              "shrink-0 rounded-sm px-3 py-1 text-xs font-medium whitespace-nowrap transition-colors",
              tab === t.id
                ? "bg-background text-foreground shadow-xs ring-1 ring-border"
                : "text-muted-foreground hover:text-foreground",
            )}
          >
            {t.label}
          </button>
        ))}
      </div>

      <div className="scrollbar-thin min-h-0 flex-1 space-y-4 overflow-auto p-3">
        <TrafficVulnSection vulns={vulns} currentTrafficId={detail.id} onOpenEntry={onOpenEntry} />
        {tab === "request" ? (
          <>
            <section className="space-y-2">
              <div className="text-[11px] font-medium text-muted-foreground">请求行</div>
              <div
                className="rounded-sm border bg-muted/35 px-3 py-2 font-mono text-xs break-all select-text"
                data-testid="traffic-request-line"
              >
                {detail.method} {detail.path || "/"} HTTP/1.1
              </div>
            </section>
            <section className="space-y-2">
              <div className="flex items-center justify-between text-[11px] font-medium text-muted-foreground">
                <span>Headers</span>
                <span className="font-mono font-normal">{headerRows.length}</span>
              </div>
              <HeadersTable rows={headerRows} />
            </section>
            <section className="space-y-2">
              <div className="text-[11px] font-medium text-muted-foreground">Body</div>
              <BodySection
                key={`req-${detail.id}`}
                body={detail.request}
                mime={detail.request?.headers["Content-Type"] ?? detail.request?.headers["content-type"] ?? detail.mime}
                emptyHint="（无请求体）"
                bodyUncapturedLabel={requestBodyLikelyUncaptured ? REQUEST_BODY_UNCAPTURED_LABEL : undefined}
                bodyUncapturedTestId="traffic-request-body-uncaptured"
              />
            </section>
          </>
        ) : tab === "response" ? (
          <>
            {isFailed ? (
              <div
                className="space-y-1 rounded-sm border border-destructive/30 bg-destructive/5 px-3 py-3 text-xs text-destructive"
                data-testid="traffic-response-error"
                role="alert"
              >
                <p className="font-medium">请求失败</p>
                <p className="leading-relaxed break-words whitespace-pre-wrap">
                  {detail.error || detail.status_text || "未知网络错误"}
                </p>
              </div>
            ) : isPending ? (
              <div
                className="flex items-center gap-2 rounded-sm border border-dashed bg-muted/20 px-3 py-3 text-xs text-muted-foreground"
                data-testid="traffic-response-pending"
                role="status"
              >
                <Loader2 className="size-icon animate-spin" />
                等待响应…
              </div>
            ) : null}

            <section className="space-y-2">
              <div className="text-[11px] font-medium text-muted-foreground">状态行</div>
              <div
                className="rounded-sm border bg-muted/35 px-3 py-2 font-mono text-xs"
                data-testid="traffic-status-line"
              >
                {detail.status !== null ? (
                  <>
                    <span className={cn("font-semibold", statusColorClass(detail.status))}>{detail.status}</span>{" "}
                    <span>{detail.status_text || ""}</span>
                  </>
                ) : (
                  <span className="text-muted-foreground">{isFailed ? "ERR" : "—"}</span>
                )}
              </div>
            </section>

            {detail.response ? (
              <>
                <section className="space-y-2">
                  <div className="flex items-center justify-between text-[11px] font-medium text-muted-foreground">
                    <span>Headers</span>
                    <span className="font-mono font-normal">{headerRows.length}</span>
                  </div>
                  <HeadersTable rows={headerRows} />
                </section>
                <section className="space-y-2">
                  <div className="text-[11px] font-medium text-muted-foreground">Body</div>
                  <BodySection
                    key={`res-${detail.id}`}
                    body={detail.response}
                    mime={
                      detail.response.headers["Content-Type"] ?? detail.response.headers["content-type"] ?? detail.mime
                    }
                    emptyHint={isPending ? "等待响应…" : isFailed ? "（无响应体）" : "（无响应体）"}
                    bodyUnavailableLabel="响应体不可用（未捕获到响应正文）"
                  />
                </section>
              </>
            ) : null}
          </>
        ) : tab === "ws" ? (
          <WsFramesPanel key={detail.id} frames={detail.frames} truncated={detail.frames_truncated} />
        ) : (
          <TrafficRepeaterPanel key={detail.id} detail={detail} onOpenEntry={onOpenEntry} />
        )}
      </div>
    </div>
  );
}
