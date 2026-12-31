"use client";

import { ArrowRight, Loader2, Plus, Send, Trash2 } from "lucide-react";
import * as React from "react";
import { toast } from "sonner";
import { CopyIconButton } from "@/components/chat/tool-call-card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import { ApiError } from "@/lib/api";
import {
  formatBytes,
  isTrafficRequestBodyLikelyUncaptured,
  normalizeBase64ForSend,
  replayTraffic,
  statusColorClass,
  type TrafficDetail,
  type TrafficReplayRequest,
  type TrafficReplayResult,
  type TrafficReplayVia,
} from "@/lib/traffic";
import { cn, errorMessage } from "@/lib/utils";

export interface TrafficRepeaterPanelProps {
  detail: TrafficDetail;
  onOpenEntry?: (id: number) => void;
}

interface HeaderRow {
  localId: string;
  key: string;
  value: string;
}

let headerRowSeq = 0;
function nextHeaderRowId(): string {
  headerRowSeq += 1;
  return `hr-${headerRowSeq}`;
}

interface RepeaterPrefill {
  method: string;
  url: string;
  headers: Array<{ key: string; value: string }>;
  body: string;
  bodyMode: "base64" | "text";
}

function prefillFromDetail(detail: TrafficDetail): RepeaterPrefill {
  return {
    method: detail.method === "WS" ? "GET" : detail.method || "GET",
    url: detail.url,
    headers: Object.entries(detail.request?.headers ?? {}).map(([key, value]) => ({ key, value })),
    body: detail.request?.body ?? "",
    bodyMode: detail.request?.body_encoding === "base64" ? "base64" : "text",
  };
}

function headerRowsMatch(rows: HeaderRow[], headers: Array<{ key: string; value: string }>): boolean {
  if (rows.length !== headers.length) return false;
  for (let i = 0; i < rows.length; i += 1) {
    if (rows[i].key !== headers[i].key || rows[i].value !== headers[i].value) return false;
  }
  return true;
}

function prettyMaybeJson(text: string | null): string {
  if (!text) return "";
  const trimmed = text.trim();
  if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
    try {
      return JSON.stringify(JSON.parse(trimmed), null, 2) ?? text;
    } catch {
      // Not JSON — return raw.
    }
  }
  return text;
}

function textByteSize(text: string): number {
  return new TextEncoder().encode(text).length;
}

/**
 * Count lines that differ between the original and new response bodies.
 * Returns `null` when either body is too large to compare cheaply (not "identical").
 */
function countDiffLines(origText: string, newText: string): number | null {
  if (origText.length > 200_000 || newText.length > 200_000) return null;
  const origLines = origText.split("\n");
  const newLines = newText.split("\n");
  if (origLines.length > 1000 || newLines.length > 1000) return null;
  const max = Math.max(origLines.length, newLines.length);
  let diff = 0;
  for (let i = 0; i < max; i++) {
    if ((origLines[i] ?? "") !== (newLines[i] ?? "")) diff += 1;
  }
  return diff;
}

type ResponseDiffStatus = "binary" | "too_large" | "different" | "same";

function ReplayResponseCard({
  title,
  status,
  statusText,
  headers,
  bodyText,
  bodyEncoding,
  durationMs,
  metaExtra,
  bodyTestId,
  otherBodyText,
  otherBodyEncoding,
  children,
}: {
  title: string;
  status: number | null;
  statusText?: string | null;
  headers: Record<string, string>;
  bodyText: string | null;
  bodyEncoding: "text" | "base64";
  durationMs: number | null;
  metaExtra?: React.ReactNode;
  bodyTestId: string;
  otherBodyText?: string;
  otherBodyEncoding?: "text" | "base64";
  children?: React.ReactNode;
}) {
  const displayBody = bodyEncoding === "base64" ? bodyText || "" : prettyMaybeJson(bodyText);
  const headerEntries = Object.entries(headers);
  const hasComparison = otherBodyText !== undefined;
  const binaryComparison = hasComparison && (bodyEncoding === "base64" || otherBodyEncoding === "base64");
  const diffCount = hasComparison && !binaryComparison ? countDiffLines(otherBodyText, displayBody) : null;
  const diffStatus: ResponseDiffStatus | null = !hasComparison
    ? null
    : binaryComparison
      ? "binary"
      : diffCount === null
        ? "too_large"
        : diffCount > 0
          ? "different"
          : "same";
  const diffLabel =
    diffStatus === "binary"
      ? "二进制响应未比较"
      : diffStatus === "too_large"
        ? "响应过大未比较"
        : diffStatus === "different"
          ? `${diffCount ?? 0} 行不同`
          : diffStatus === "same"
            ? "内容一致"
            : null;

  return (
    <div
      className="flex min-w-0 flex-col rounded-lg border bg-card"
      data-testid={title === "原响应" ? "repeater-original-response" : "repeater-new-response"}
    >
      <div className="space-y-2 border-b bg-muted/20 px-3 py-2">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <span className="text-xs font-semibold">{title}</span>
          {children}
        </div>
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px]">
          {status !== null ? (
            <span className={cn("font-mono font-semibold", statusColorClass(status))}>
              {status} {statusText || ""}
            </span>
          ) : (
            <span className="font-mono text-muted-foreground">—</span>
          )}
          <span className="font-mono text-muted-foreground">
            {durationMs !== null ? `${Math.round(durationMs)} ms` : "—"}
          </span>
          <span className="font-mono text-muted-foreground">
            {bodyEncoding === "base64"
              ? `base64 · ${bodyText?.length ?? 0} chars`
              : formatBytes(textByteSize(displayBody))}
          </span>
          {metaExtra}
          {diffStatus && diffLabel ? (
            <span
              data-testid="repeater-diff-status"
              data-diff={diffStatus}
              title={
                diffStatus === "binary"
                  ? "响应为 Base64/二进制内容，未进行行级对比"
                  : diffStatus === "too_large"
                    ? "响应超过 200KB 或 1000 行，未进行行级对比"
                    : diffStatus === "different"
                      ? "对比原响应与新响应（已格式化）的逐行差异"
                      : "与原响应正文一致"
              }
              className={cn(
                "rounded-xs px-2 py-1",
                diffStatus === "different"
                  ? "bg-emerald-500/10 text-emerald-700 dark:text-emerald-400"
                  : diffStatus === "same"
                    ? "text-muted-foreground/70"
                    : "bg-amber-500/10 text-amber-700 dark:text-amber-300",
              )}
            >
              {diffLabel}
            </span>
          ) : null}
        </div>
      </div>

      <div className="space-y-3 p-3">
        <details className="group rounded-xs border bg-muted/10">
          <summary className="cursor-pointer px-3 py-2 text-[11px] font-medium text-muted-foreground select-none hover:text-foreground">
            Headers（{headerEntries.length}）
          </summary>
          <div className="border-t px-3 py-2">
            {headerEntries.length === 0 ? (
              <p className="text-[11px] text-muted-foreground">（无）</p>
            ) : (
              headerEntries.map(([k, v]) => (
                <div key={k} className="flex gap-2 py-1 font-mono text-[11px] leading-relaxed">
                  <span className="shrink-0 text-muted-foreground">{k}:</span>
                  <span className="min-w-0 break-all">{v}</span>
                </div>
              ))
            )}
          </div>
        </details>

        {bodyText === null || bodyText === "" ? (
          <p className="text-xs text-muted-foreground">（空响应体）</p>
        ) : (
          <pre
            data-testid={bodyTestId}
            className="scrollbar-thin max-h-72 overflow-auto rounded-xs border bg-muted/30 p-2 font-mono text-[11px] leading-relaxed break-all whitespace-pre-wrap select-text"
          >
            {displayBody}
          </pre>
        )}
        {bodyText ? (
          <div className="flex justify-end">
            <CopyIconButton text={displayBody} label={`复制${title} Body`} />
          </div>
        ) : null}
      </div>
    </div>
  );
}

export function TrafficRepeaterPanel({ detail, onOpenEntry }: TrafficRepeaterPanelProps) {
  const originalRequestBody = detail.request?.body ?? "";
  const originalBodyIsBase64 = detail.request?.body_encoding === "base64";
  const [method, setMethod] = React.useState(() => (detail.method === "WS" ? "GET" : detail.method || "GET"));
  const [url, setUrl] = React.useState(detail.url);
  const [rows, setRows] = React.useState<HeaderRow[]>(() =>
    Object.entries(detail.request?.headers ?? {}).map(([key, value]) => ({ localId: nextHeaderRowId(), key, value })),
  );
  const [body, setBody] = React.useState(originalRequestBody);
  // Captured request bodies marked `base64` hold raw bytes; decode before sending instead of
  // forwarding the base64 text as if it were the body. Users can still switch to plain text.
  const [bodyMode, setBodyMode] = React.useState<"base64" | "text">(originalBodyIsBase64 ? "base64" : "text");
  const [bodyInputError, setBodyInputError] = React.useState<string | null>(null);
  const [via, setVia] = React.useState<TrafficReplayVia>("reqwest");
  const [followRedirects, setFollowRedirects] = React.useState(false);
  const [insecureTls, setInsecureTls] = React.useState(false);

  const [sending, setSending] = React.useState(false);
  const [result, setResult] = React.useState<TrafficReplayResult | null>(null);
  const [replayError, setReplayError] = React.useState<{ status: number; message: string } | null>(null);
  const abortRef = React.useRef<AbortController | null>(null);

  React.useEffect(() => {
    return () => abortRef.current?.abort();
  }, []);

  // Same-entry detail refreshes (pending → complete / SSE silent refresh) may fill in fields
  // that were missing when the panel was opened. Update the prefill only while the user has not
  // edited any field; manual edits always win.
  const lastPrefillRef = React.useRef<RepeaterPrefill | null>(null);
  // Only detail changes should trigger a prefill sync; state reads are intentional snapshots.
  // biome-ignore lint/correctness/useExhaustiveDependencies: prefill sync runs on detail updates only
  React.useEffect(() => {
    const next = prefillFromDetail(detail);
    const prev = lastPrefillRef.current;
    lastPrefillRef.current = next;
    if (prev === null) return;
    const changed =
      next.method !== prev.method ||
      next.url !== prev.url ||
      next.body !== prev.body ||
      next.bodyMode !== prev.bodyMode ||
      !headerRowsMatch(
        next.headers.map((h, i) => ({ localId: String(i), ...h })),
        prev.headers,
      );
    if (!changed) return;
    const userEdited =
      method !== prev.method ||
      url !== prev.url ||
      body !== prev.body ||
      bodyMode !== prev.bodyMode ||
      !headerRowsMatch(rows, prev.headers);
    if (userEdited) return;
    setMethod(next.method);
    setUrl(next.url);
    setRows(next.headers.map((h) => ({ localId: nextHeaderRowId(), key: h.key, value: h.value })));
    setBody(next.body);
    setBodyMode(next.bodyMode);
    setBodyInputError(null);
  }, [detail]);

  const updateRow = (localId: string, patch: Partial<Omit<HeaderRow, "localId">>) => {
    setRows((prev) => prev.map((row) => (row.localId === localId ? { ...row, ...patch } : row)));
  };
  const removeRow = (localId: string) => {
    setRows((prev) => prev.filter((row) => row.localId !== localId));
  };
  const addRow = () => {
    setRows((prev) => [...prev, { localId: nextHeaderRowId(), key: "", value: "" }]);
  };

  const requestBodyUnavailable = Boolean(detail.request?.body_unavailable);
  const requestBodyUncaptured = isTrafficRequestBodyLikelyUncaptured(detail);
  const requestBodyPartial = Boolean(detail.request?.body_partial);
  const bodyMissing = (requestBodyUnavailable || requestBodyUncaptured) && body.length === 0;
  const bodyUnchangedPartial = requestBodyPartial && body === (detail.request?.body ?? "");
  const sendDisabledTitle = requestBodyUnavailable
    ? "请求体不可用（抓包时未返回 postData），不可原样重放；请先填写 Body"
    : requestBodyUncaptured
      ? "原请求体未捕获/可能缺失（旧记录或未返回 postData）；请确认并填写 Body 后再发送"
      : bodyUnchangedPartial
        ? "请求体不完整（部分内容如 multipart 文件内容未捕获），不可原样重放；请填写完整 Body 或重新抓包后再发送"
        : undefined;

  const handleSend = async () => {
    if (sending || !url.trim() || bodyMissing || bodyUnchangedPartial) return;
    setBodyInputError(null);
    const headers: Record<string, string> = {};
    for (const row of rows) {
      const k = row.key.trim();
      if (k) headers[k] = row.value;
    }

    // Resolve the body to send. Captured base64 bodies are sent as explicit `body` +
    // `body_encoding: "base64"` so the backend decodes the raw bytes (binary-safe) instead of
    // forwarding the base64 text as the request body.
    let replayBody: string | null;
    let replayBodyEncoding: "text" | "base64" | undefined;
    if (body.length === 0) {
      replayBody = null;
    } else if (originalBodyIsBase64 && bodyMode === "base64") {
      const normalized = normalizeBase64ForSend(body);
      if (normalized === null) {
        setBodyInputError(
          "Base64 解码失败：Body 不是合法的 Base64 文本。请修正 Base64，或切换到「纯文本」模式按文本发送。",
        );
        return;
      }
      replayBody = normalized;
      replayBodyEncoding = "base64";
    } else {
      replayBody = body;
      replayBodyEncoding = "text";
    }

    const controller = new AbortController();
    abortRef.current?.abort();
    abortRef.current = controller;

    setSending(true);
    setReplayError(null);
    try {
      const detailProjectId = detail.project_id?.trim();
      const detailSessionId = detail.session_id?.trim();
      const payload: TrafficReplayRequest = {
        id: detail.id,
        method: (method.trim() || "GET").toUpperCase(),
        url: url.trim(),
        headers,
        body: replayBody,
        ...(replayBodyEncoding ? { body_encoding: replayBodyEncoding } : {}),
        follow_redirects: followRedirects,
        insecure_tls: insecureTls,
        timeout_ms: 15000,
        via,
        ...(detailProjectId ? { project_id: detailProjectId } : {}),
        ...(detailSessionId ? { session_id: detailSessionId } : {}),
      };
      const res = await replayTraffic(payload, controller.signal);
      if (controller.signal.aborted) return;
      setResult(res);
      toast.success("重放完成", { description: `新响应 ${res.response.status} · 已写入流量列表 #${res.entry_id}` });
    } catch (error) {
      if (controller.signal.aborted) return;
      setResult(null);
      setReplayError({
        status: error instanceof ApiError ? error.status : 0,
        message: errorMessage(error),
      });
    } finally {
      if (!controller.signal.aborted) setSending(false);
    }
  };

  const originalBodyText = prettyMaybeJson(detail.response?.body ?? null);
  // `via: "browser"` uses an in-page fetch with `redirect: "manual"`; the browser cannot expose
  // redirect targets for per-hop SSRF/domain checks, so the backend answers 403 and points to reqwest.
  const browserRedirectBlocked =
    replayError?.status === 403 &&
    /redirect blocked|use via=reqwest|browser replay cannot validate redirect targets/i.test(replayError.message);
  const errorTitle =
    replayError?.status === 403
      ? browserRedirectBlocked
        ? "浏览器内重放遇到重定向，无法校验跳转目标（HTTP 403）"
        : "请求被 SSRF / 安全策略拦截（HTTP 403）"
      : replayError?.status === 404
        ? "原请求条目不存在（HTTP 404）"
        : replayError?.status === 400
          ? "重放参数错误（HTTP 400）"
          : replayError?.status === 502
            ? "上游连接失败（HTTP 502）"
            : `重放失败${replayError && replayError.status > 0 ? `（HTTP ${replayError.status}）` : ""}`;

  return (
    <div className="space-y-4" data-testid="traffic-repeater" data-source-id={detail.id}>
      <section className="space-y-3 rounded-lg border bg-muted/10 p-3">
        <div className="flex items-center justify-between gap-2">
          <span className="text-xs font-semibold">Repeater 改包重放</span>
          <span className="text-[11px] text-muted-foreground">基于 #{detail.id} 预填，发送前可修改</span>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <Input
            value={method}
            onChange={(e) => setMethod(e.target.value)}
            aria-label="重放方法"
            data-testid="repeater-method"
            className="h-control-sm w-24 font-mono text-xs font-semibold uppercase"
          />
          <Input
            value={url}
            onChange={(e) => setUrl(e.target.value)}
            aria-label="重放 URL"
            data-testid="repeater-url"
            placeholder="https://example.com/api"
            className="h-control-sm min-w-[200px] flex-1 font-mono text-xs"
          />
        </div>

        <div className="space-y-2">
          <span className="text-[11px] font-medium text-muted-foreground">发送方式</span>
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => setVia("reqwest")}
              aria-pressed={via === "reqwest"}
              data-testid="repeater-via-reqwest"
              className={cn(
                "rounded-sm border px-3 py-2 text-xs transition-colors",
                via === "reqwest"
                  ? "border-primary/40 bg-primary text-primary-foreground"
                  : "bg-background text-muted-foreground hover:text-foreground",
              )}
            >
              reqwest 直接发
            </button>
            <button
              type="button"
              onClick={() => setVia("browser")}
              aria-pressed={via === "browser"}
              data-testid="repeater-via-browser"
              className={cn(
                "rounded-sm border px-3 py-2 text-xs transition-colors",
                via === "browser"
                  ? "border-primary/40 bg-primary text-primary-foreground"
                  : "bg-background text-muted-foreground hover:text-foreground",
              )}
            >
              browser 浏览器内发（带 Cookie）
            </button>
          </div>
          {via === "browser" ? (
            <p className="text-[11px] leading-relaxed text-muted-foreground" data-testid="repeater-via-browser-hint">
              浏览器内 fetch 会自动携带 Cookie，但无法逐跳校验重定向目标，遇到重定向会返回
              403；如需跟随重定向，请改用「reqwest 直接发」并打开「跟随重定向」。
            </p>
          ) : null}
        </div>

        <div className="flex flex-wrap items-center gap-x-5 gap-y-2">
          <div className="flex items-center gap-2">
            <Switch
              id="repeater-follow-redirects"
              checked={followRedirects}
              onCheckedChange={setFollowRedirects}
              disabled={via === "browser"}
              data-testid="repeater-follow-redirects"
              className="data-[state=unchecked]:bg-muted-foreground/25"
            />
            <Label
              htmlFor="repeater-follow-redirects"
              className="cursor-pointer text-xs font-normal"
              title={via === "browser" ? "浏览器内重放不支持跟随重定向，请改用 reqwest 直接发" : undefined}
            >
              跟随重定向
            </Label>
          </div>
          <div className="flex items-center gap-2">
            <Switch
              id="repeater-insecure-tls"
              checked={insecureTls}
              onCheckedChange={setInsecureTls}
              data-testid="repeater-insecure-tls"
              className="data-[state=unchecked]:bg-muted-foreground/25"
            />
            <Label htmlFor="repeater-insecure-tls" className="cursor-pointer text-xs font-normal">
              忽略 TLS 证书错误
            </Label>
          </div>
          <span className="text-[11px] text-muted-foreground">超时 15s</span>
        </div>

        <div className="space-y-2">
          <div className="flex items-center justify-between">
            <span className="text-[11px] font-medium text-muted-foreground">Headers（{rows.length}）</span>
            <Button
              type="button"
              variant="ghost"
              size="xs"
              onClick={addRow}
              data-testid="repeater-add-header"
              className="h-control-xs gap-1 text-[11px]"
            >
              <Plus className="size-icon" />
              添加 Header
            </Button>
          </div>
          <div className="space-y-2">
            {rows.map((row, index) => (
              <div key={row.localId} className="flex items-center gap-2" data-testid={`repeater-header-row-${index}`}>
                <Input
                  value={row.key}
                  onChange={(e) => updateRow(row.localId, { key: e.target.value })}
                  placeholder="Header"
                  aria-label={`Header 名称 ${index}`}
                  data-testid={`repeater-header-key-${index}`}
                  className="h-control-sm w-1/3 min-w-0 font-mono text-xs"
                />
                <Input
                  value={row.value}
                  onChange={(e) => updateRow(row.localId, { value: e.target.value })}
                  placeholder="Value"
                  aria-label={`Header 值 ${index}`}
                  data-testid={`repeater-header-value-${index}`}
                  className="h-control-sm min-w-0 flex-1 font-mono text-xs"
                />
                <Button
                  type="button"
                  variant="ghost"
                  size="icon-xs"
                  onClick={() => removeRow(row.localId)}
                  aria-label={`删除 Header ${row.key || index}`}
                  data-testid={`repeater-header-remove-${index}`}
                  className="shrink-0 text-muted-foreground hover:text-destructive"
                >
                  <Trash2 className="size-icon" />
                </Button>
              </div>
            ))}
          </div>
        </div>

        <div className="space-y-2">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-[11px] font-medium text-muted-foreground">Body</span>
            {originalBodyIsBase64 ? (
              <div className="flex items-center gap-2">
                <span className="text-[10px] text-amber-600 dark:text-amber-400">原请求体为 Base64</span>
                <div className="flex items-center rounded-sm border p-1" data-testid="repeater-body-mode">
                  <button
                    type="button"
                    onClick={() => {
                      setBodyMode("base64");
                      setBodyInputError(null);
                    }}
                    aria-pressed={bodyMode === "base64"}
                    data-testid="repeater-body-mode-base64"
                    className={cn(
                      "rounded-xs px-2 py-1 text-[10px] transition-colors",
                      bodyMode === "base64"
                        ? "bg-accent text-foreground"
                        : "text-muted-foreground hover:text-foreground",
                    )}
                  >
                    Base64 解码发送
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setBodyMode("text");
                      setBodyInputError(null);
                    }}
                    aria-pressed={bodyMode === "text"}
                    data-testid="repeater-body-mode-text"
                    className={cn(
                      "rounded-xs px-2 py-1 text-[10px] transition-colors",
                      bodyMode === "text" ? "bg-accent text-foreground" : "text-muted-foreground hover:text-foreground",
                    )}
                  >
                    纯文本
                  </button>
                </div>
              </div>
            ) : null}
          </div>
          <Textarea
            value={body}
            onChange={(e) => {
              setBody(e.target.value);
              setBodyInputError(null);
            }}
            rows={5}
            spellCheck={false}
            aria-label="重放请求体"
            data-testid="repeater-body"
            className="min-h-24 font-mono text-xs leading-relaxed"
          />
          {originalBodyIsBase64 ? (
            <p className="text-[10px] leading-relaxed text-muted-foreground" data-testid="repeater-body-mode-hint">
              {bodyMode === "base64"
                ? "发送时会携带 body_encoding=base64，由后端先解码为原始字节再发出（不会把 Base64 文本当请求体）；编辑后仍按 Base64 解析。"
                : "当前按纯文本发送：编辑框内容会作为 UTF-8 文本请求体原样发送（不再解码 Base64）。"}
            </p>
          ) : null}
          {bodyInputError ? (
            <div
              className="rounded-xs border border-destructive/30 bg-destructive/5 px-3 py-2 text-[11px] text-destructive"
              data-testid="repeater-body-error"
              role="alert"
            >
              {bodyInputError}
            </div>
          ) : null}
          {requestBodyUnavailable ? (
            <div
              className="rounded-xs border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-[11px] text-amber-700 dark:text-amber-300"
              data-testid="repeater-body-unavailable"
              role="status"
            >
              请求体不可用（抓包时未返回 postData），不可原样重放
              {body.length > 0 ? "；已手动填写 Body，将以新 Body 发送" : "；请先手动填写 Body 再发送"}
            </div>
          ) : null}
          {requestBodyUncaptured ? (
            <div
              className="rounded-xs border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-[11px] text-amber-700 dark:text-amber-300"
              data-testid="repeater-body-uncaptured"
              role="status"
            >
              原请求体未捕获（可能缺失；旧记录或抓包时未返回 postData），直接重放可能缺失请求体
              {body.length > 0 ? "；已手动填写 Body，将以新 Body 发送" : "；请确认并填写 Body 后再发送"}
            </div>
          ) : null}
          {requestBodyPartial ? (
            <div
              className="rounded-xs border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-[11px] text-amber-700 dark:text-amber-300"
              data-testid="repeater-body-partial"
              role="status"
            >
              请求体不完整（部分内容如 multipart 文件内容未捕获），不可原样重放；请填写完整 Body 或重新抓包后再发送
            </div>
          ) : null}
          {detail.request?.body_truncated ? (
            <div
              className="rounded-xs border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-[11px] text-amber-700 dark:text-amber-300"
              data-testid="repeater-body-truncated"
              role="status"
            >
              原请求体在抓包时已截断（仅捕获部分内容），直接发送可能缺失字节；请确认或填写完整 Body
            </div>
          ) : null}
        </div>

        <Button
          type="button"
          onClick={() => void handleSend()}
          disabled={sending || !url.trim() || bodyMissing || bodyUnchangedPartial}
          title={bodyMissing || bodyUnchangedPartial ? sendDisabledTitle : undefined}
          data-testid="repeater-send"
          className="w-full gap-2 sm:w-auto"
        >
          {sending ? <Loader2 className="size-icon animate-spin" /> : <Send className="size-icon" />}
          {sending ? "发送中…" : "发送（Send）"}
        </Button>
      </section>

      {replayError ? (
        <div
          className="space-y-1 rounded-sm border border-destructive/30 bg-destructive/5 px-3 py-3 text-xs text-destructive"
          data-testid="repeater-error"
          data-status={replayError.status}
          role="alert"
        >
          <p className="font-medium">{errorTitle}</p>
          <p className="leading-relaxed break-words whitespace-pre-wrap">{replayError.message}</p>
          {browserRedirectBlocked ? (
            <div className="flex flex-wrap items-center gap-2 pt-1" data-testid="repeater-redirect-hint">
              <span className="leading-relaxed">
                浏览器内 fetch 无法逐跳校验重定向目标；请切换到「reqwest
                直接发」重试（如需跟随重定向，请同时打开「跟随重定向」，由后端按安全策略逐跳校验）。
              </span>
              <Button
                type="button"
                variant="outline"
                size="xs"
                onClick={() => {
                  setVia("reqwest");
                  setReplayError(null);
                }}
                data-testid="repeater-switch-reqwest"
              >
                改用 reqwest 直接发
              </Button>
            </div>
          ) : null}
        </div>
      ) : null}

      <section className="space-y-2">
        <div className="flex items-center gap-2 text-xs font-medium text-muted-foreground">
          <ArrowRight className="size-icon" aria-hidden="true" />
          响应对比（原响应 vs 新响应）
        </div>
        <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
          <ReplayResponseCard
            title="原响应"
            bodyTestId="repeater-original-body"
            status={detail.status}
            statusText={detail.status_text}
            headers={detail.response?.headers ?? {}}
            bodyText={detail.response?.body ?? null}
            bodyEncoding={detail.response?.body_encoding ?? "text"}
            durationMs={detail.duration_ms}
          >
            <Badge variant="outline" className="font-mono text-[10px] font-normal">
              #{detail.id}
            </Badge>
          </ReplayResponseCard>

          {result ? (
            <ReplayResponseCard
              title="新响应"
              bodyTestId="repeater-new-body"
              status={result.response.status}
              statusText={result.response.status_text}
              headers={result.response.headers}
              bodyText={result.response.body}
              bodyEncoding={result.response.body_encoding}
              durationMs={result.response.duration_ms}
              otherBodyText={originalBodyText}
              otherBodyEncoding={detail.response?.body_encoding ?? "text"}
              metaExtra={
                result.replayed_from !== null ? (
                  <span className="font-mono text-muted-foreground/80">(原 #{result.replayed_from})</span>
                ) : undefined
              }
            >
              {result.entry_id > 0 && onOpenEntry ? (
                <Button
                  type="button"
                  variant="outline"
                  size="xs"
                  onClick={() => onOpenEntry(result.entry_id)}
                  data-testid="repeater-open-entry"
                  className="h-control-xs px-2 font-mono text-[10px]"
                >
                  条目 #{result.entry_id}
                </Button>
              ) : null}
            </ReplayResponseCard>
          ) : (
            <div
              className="flex min-h-36 flex-col items-center justify-center gap-2 rounded-lg border border-dashed bg-muted/10 p-4 text-center text-xs text-muted-foreground"
              data-testid="repeater-new-response-placeholder"
            >
              {sending ? (
                <>
                  <Loader2 className="size-icon animate-spin" />
                  <span>正在通过 {via} 发送重放请求…</span>
                </>
              ) : (
                <span>点击「发送」后在这里查看新响应，与原响应并排对比</span>
              )}
            </div>
          )}
        </div>
      </section>
    </div>
  );
}
