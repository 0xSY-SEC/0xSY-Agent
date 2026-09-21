import { useMemo, useState } from "react";
import type { BrowserTrafficEntry } from "@zcode/shared";
import { useZCodeIntl } from "@/i18n/IntlProvider.js";

/**
 * 流量面板的 body 预览与工具函数：Burp 式原始报文视图、JSON 着色、表单体解码、
 * 图片/HTML 预览、curl 生成、敏感头脱敏。纯展示与纯函数，不接触 store/IPC。
 *
 * 字号规范（DESIGN.md）：技术内容（报文/headers/body/JSON）全部 font-mono；
 * 原始报文视图用 text-ui-sm（用户指定的可读档），其余紧凑区 text-ui-xs；
 * 着色只用 icon-blue（技术强调）与前景层级，不借语义反馈色当装饰。
 */

const SENSITIVE_HEADER_NAMES = new Set([
  "authorization",
  "proxy-authorization",
  "cookie",
  "set-cookie",
]);

export function isSensitiveHeader(name: string): boolean {
  return SENSITIVE_HEADER_NAMES.has(name.trim().toLowerCase());
}

/** 状态码语义色（列表与详情共用）：2xx success / 3xx icon-blue / 4xx、5xx destructive。 */
export function statusClassName(status: number | undefined, finished: boolean): string {
  if (status === undefined) return finished ? "text-destructive" : "text-foreground-subtlest";
  if (status >= 500) return "text-destructive";
  if (status >= 400) return "text-destructive";
  if (status >= 300) return "text-icon-blue";
  if (status >= 200) return "text-success";
  return "text-foreground-subtlest";
}

export function redactHeaderValue(value: string): string {
  if (value.length <= 12) return "••••••";
  return `${value.slice(0, 6)}••••••${value.slice(-4)}`;
}

interface RawHeaderLine {
  kind: "header";
  name: string;
  value: string;
}
interface RawPlainLine {
  kind: "request" | "status" | "plain" | "blank";
  text: string;
}
type RawLine = RawHeaderLine | RawPlainLine;

/** 把 headers Map 归一为报文行；伪头吸收进 Host，敏感头按需脱敏。 */
function headerLines(
  headers: Record<string, string> | undefined,
  redact: boolean,
  fallbackHost: string,
): RawLine[] {
  const raw = Object.entries(headers ?? {});
  const authority =
    raw.find(([name]) => name === ":authority")?.[1] ??
    raw.find(([name]) => name === ":host")?.[1];
  const hasHost = raw.some(([name]) => name.toLowerCase() === "host");
  const lines: RawLine[] = [];
  if (!hasHost) {
    lines.push({
      kind: "header",
      name: "Host",
      value: authority ?? fallbackHost,
    });
  }
  for (const [name, value] of raw) {
    if (name.startsWith(":")) continue;
    lines.push({
      kind: "header",
      name,
      value: redact && isSensitiveHeader(name) ? redactHeaderValue(value) : value,
    });
  }
  return lines;
}

function bodyLines(body: string | undefined, isBase64: boolean, contentType?: string): RawLine[] {
  if (body === undefined || body === "") return [];
  if (isBase64) {
    return [
      {
        kind: "plain",
        text: `[${contentType ?? "binary"} · base64 ${body.length} chars]`,
      },
    ];
  }
  return body.split("\n").map<RawLine>((line) => ({ kind: "plain", text: line }));
}

export interface RawMessageViewProps {
  entry: BrowserTrafficEntry;
  requestBody?: string;
  responseBody?: string;
  responseBase64Encoded?: boolean;
  responseContentType?: string;
  redact: boolean;
  /** stacked：上下连读；split：左请求右响应（Burp 式）。 */
  layout: "stacked" | "split";
}

/** Burp 式原始报文：请求行 → 头 → 空行 → body → 分隔 → 状态行 → 头 → 空行 → body。 */
export function RawMessageView({
  entry,
  requestBody,
  responseBody,
  responseBase64Encoded,
  responseContentType,
  redact,
  layout,
}: RawMessageViewProps) {
  const requestLines: RawLine[] = [
    { kind: "request", text: `${entry.method} ${entry.path} HTTP/1.1` },
    ...headerLines(entry.requestHeaders, redact, entry.host),
    { kind: "blank", text: "" },
    ...bodyLines(requestBody ?? entry.requestBodyPreview, false),
  ];
  const responseLines: RawLine[] =
    entry.status === undefined
      ? [{ kind: "plain", text: entry.failure ? `<< ${entry.failure.errorText} >>` : "…" }]
      : [
          {
            kind: "status",
            text: `HTTP/1.1 ${entry.status}${entry.statusText ? ` ${entry.statusText}` : ""}`,
          },
          ...headerLines(entry.responseHeaders, redact, entry.host),
          { kind: "blank", text: "" },
          ...bodyLines(responseBody, Boolean(responseBase64Encoded), responseContentType),
        ];

  const renderLine = (line: RawLine, index: number) => {
    if (line.kind === "header") {
      return (
        <div key={index}>
          <span className="text-foreground-subtlest">{line.name}: </span>
          <span className="text-foreground">{line.value}</span>
        </div>
      );
    }
    if (line.kind === "request" || line.kind === "status") {
      return (
        <div key={index} className="font-medium text-icon-blue">
          {line.text}
        </div>
      );
    }
    return <div key={index}>{line.text || "\u00a0"}</div>;
  };

  return (
    <div
      className={
        layout === "split"
          ? "flex min-h-0 flex-1 flex-row overflow-hidden"
          : "flex min-h-0 flex-1 flex-col overflow-y-auto"
      }
    >
      <pre
        className={
          layout === "split"
            ? "min-w-0 flex-1 overflow-auto px-3 py-2 font-mono text-ui-sm leading-relaxed whitespace-pre-wrap break-all"
            : "px-3 py-2 font-mono text-ui-sm leading-relaxed whitespace-pre-wrap break-all"
        }
      >
        {requestLines.map(renderLine)}
      </pre>
      <div className={layout === "split" ? "w-px shrink-0 bg-border" : "mx-3 h-px shrink-0 bg-border"} />
      <pre
        className={
          layout === "split"
            ? "min-w-0 flex-1 overflow-auto px-3 py-2 font-mono text-ui-sm leading-relaxed whitespace-pre-wrap break-all"
            : "px-3 py-2 font-mono text-ui-sm leading-relaxed whitespace-pre-wrap break-all"
        }
      >
        {responseLines.map(renderLine)}
      </pre>
    </div>
  );
}

function shellQuote(value: string): string {
  return `'${value.replaceAll("'", `'\\''`)}'`;
}

/** 从条目生成可直接重放的 curl 命令；伪头（:method 等）由 curl 自行处理，跳过。 */
export function buildCurlCommand(entry: BrowserTrafficEntry, requestBody?: string): string {
  const parts: string[] = [`curl ${shellQuote(entry.url)}`];
  if (entry.method !== "GET") {
    parts.push(`-X ${entry.method}`);
  }
  for (const [name, value] of Object.entries(entry.requestHeaders ?? {})) {
    if (name.startsWith(":")) continue;
    parts.push(`-H ${shellQuote(`${name}: ${value}`)}`);
  }
  const body = requestBody ?? entry.requestBodyPreview;
  if (body !== undefined && body !== "") {
    parts.push(`--data-raw ${shellQuote(body)}`);
  }
  parts.push("--compressed");
  return parts.join(" \\\n  ");
}

type JsonToken = { text: string; className: string };

const JSON_TOKEN_PATTERN =
  /("(?:\\.|[^"\\])*"\s*:)|("(?:\\.|[^"\\])*")|(\b-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?\b)|(\btrue\b|\bfalse\b|\bnull\b)/g;

function tokenizeJson(text: string): JsonToken[] {
  const tokens: JsonToken[] = [];
  let lastIndex = 0;
  for (const match of text.matchAll(JSON_TOKEN_PATTERN)) {
    const index = match.index ?? 0;
    if (index > lastIndex) {
      tokens.push({ text: text.slice(lastIndex, index), className: "text-foreground-subtlest" });
    }
    const [full, key, string, number, literal] = match;
    if (key !== undefined) {
      tokens.push({ text: full, className: "text-icon-blue" });
    } else if (string !== undefined) {
      tokens.push({ text: full, className: "text-foreground" });
    } else if (number !== undefined) {
      tokens.push({ text: full, className: "text-foreground-subtle" });
    } else {
      tokens.push({ text: full, className: literal !== undefined ? "text-foreground-subtle" : "" });
    }
    lastIndex = index + full.length;
  }
  if (lastIndex < text.length) {
    tokens.push({ text: text.slice(lastIndex), className: "text-foreground-subtlest" });
  }
  return tokens;
}

function PrettyJson({ text }: { text: string }) {
  const tokens = useMemo(() => tokenizeJson(text), [text]);
  return (
    <pre className="max-h-60 overflow-auto px-3 py-2 font-mono text-ui-sm whitespace-pre-wrap break-all">
      {tokens.map((token, index) => (
        <span key={index} className={token.className || undefined}>
          {token.text}
        </span>
      ))}
    </pre>
  );
}

function parseFormEncoded(body: string): Array<[string, string]> | null {
  if (!body.includes("=")) return null;
  const pairs: Array<[string, string]> = [];
  for (const pair of body.split("&")) {
    if (!pair) continue;
    const equals = pair.indexOf("=");
    if (equals === -1) return null;
    try {
      pairs.push([
        decodeURIComponent(pair.slice(0, equals).replaceAll("+", " ")),
        decodeURIComponent(pair.slice(equals + 1).replaceAll("+", " ")),
      ]);
    } catch {
      return null;
    }
  }
  return pairs.length > 0 ? pairs : null;
}

function FormEncodedTable({ body }: { body: string }) {
  const { intl } = useZCodeIntl();
  const pairs = useMemo(() => parseFormEncoded(body), [body]);
  if (!pairs) return null;
  return (
    <div className="flex flex-col">
      <div className="grid grid-cols-[minmax(96px,auto)_1fr] gap-x-2 gap-y-0.5 px-3 py-2">
        {pairs.map(([name, value], index) => (
          <div key={`${name}-${index}`} className="col-span-2 grid grid-cols-subgrid">
            <div className="truncate font-mono text-ui-xs text-foreground-subtlest">{name}</div>
            <div className="min-w-0 break-all font-mono text-ui-xs text-foreground">{value}</div>
          </div>
        ))}
      </div>
      <details className="border-t border-border px-3 py-1.5">
        <summary className="cursor-pointer text-ui-xs text-foreground-subtlest">
          {intl.formatMessage({ id: "browserTraffic.rawFormBody" })}
        </summary>
        <pre className="mt-1 overflow-auto font-mono text-ui-sm whitespace-pre-wrap break-all">
          {body}
        </pre>
      </details>
    </div>
  );
}

function HtmlPreview({ html }: { html: string }) {
  const { intl } = useZCodeIntl();
  const [mode, setMode] = useState<"rendered" | "source">("rendered");
  return (
    <div className="flex flex-col">
      <div className="flex items-center justify-end gap-1 border-b border-border px-2 py-1">
        {(["rendered", "source"] as const).map((candidate) => (
          <button
            key={candidate}
            type="button"
            onClick={() => setMode(candidate)}
            className={
              mode === candidate
                ? "rounded-md bg-selected px-2 py-0.5 text-ui-xs text-foreground"
                : "rounded-md px-2 py-0.5 text-ui-xs text-foreground-subtlest hover:bg-surface-hover"
            }
          >
            {intl.formatMessage({
              id: candidate === "rendered" ? "browserTraffic.rendered" : "browserTraffic.source",
            })}
          </button>
        ))}
      </div>
      {mode === "rendered" ? (
        <iframe
          title="browser-traffic-html-preview"
          sandbox=""
          srcDoc={html}
          className="h-48 w-full border-0 bg-background"
        />
      ) : (
        <pre className="max-h-60 overflow-auto px-3 py-2 font-mono text-ui-sm whitespace-pre-wrap break-all">
          {html}
        </pre>
      )}
    </div>
  );
}

/** 行数组转纯文本（发给 AI / 复制用）。 */
function rawLinesToText(lines: RawLine[]): string {
  return lines
    .map((line) => (line.kind === "header" ? `${line.name}: ${line.value}` : line.text))
    .join("\n");
}

export interface BuildRawMessageTextParams {
  entry: BrowserTrafficEntry;
  requestBody?: string;
  responseBody?: string;
  responseBase64Encoded?: boolean;
  responseContentType?: string;
  redact: boolean;
}

/** 构造完整原始报文纯文本（请求段 + 分隔线 + 响应段），与 RawMessageView 同一数据逻辑。 */
export function buildRawMessageText(params: BuildRawMessageTextParams): string {
  const { entry, requestBody, responseBody, responseBase64Encoded, responseContentType, redact } =
    params;
  const requestText = rawLinesToText([
    { kind: "request", text: `${entry.method} ${entry.path} HTTP/1.1` },
    ...headerLines(entry.requestHeaders, redact, entry.host),
    { kind: "blank", text: "" },
    ...bodyLines(requestBody ?? entry.requestBodyPreview, false),
  ]);
  const responseText =
    entry.status === undefined
      ? entry.failure
        ? `<< ${entry.failure.errorText} >>`
        : "…"
      : rawLinesToText([
          {
            kind: "status",
            text: `HTTP/1.1 ${entry.status}${entry.statusText ? ` ${entry.statusText}` : ""}`,
          },
          ...headerLines(entry.responseHeaders, redact, entry.host),
          { kind: "blank", text: "" },
          ...bodyLines(responseBody, Boolean(responseBase64Encoded), responseContentType),
        ]);
  return `${requestText}\n\n────────────────\n\n${responseText}`;
}

export interface TrafficBodyPreviewProps {
  text: string;
  contentType?: string;
  base64Encoded?: boolean;
}

export function TrafficBodyPreview({ text, contentType, base64Encoded }: TrafficBodyPreviewProps) {
  const { intl } = useZCodeIntl();
  const normalizedType = (contentType ?? "").toLowerCase();

  if (base64Encoded) {
    if (normalizedType.startsWith("image/")) {
      return (
        <div className="flex items-center justify-center p-3">
          <img
            src={`data:${contentType};base64,${text}`}
            alt=""
            className="max-h-48 max-w-full rounded-md border border-border object-contain"
          />
        </div>
      );
    }
    return (
      <div className="px-3 py-2 text-ui-sm text-foreground-subtlest">
        {intl.formatMessage({ id: "browserTraffic.bodyBinary" })} ({contentType ?? "?"})
      </div>
    );
  }

  if (normalizedType.includes("json")) {
    try {
      return <PrettyJson text={JSON.stringify(JSON.parse(text), null, 2)} />;
    } catch {
      return (
        <pre className="max-h-60 overflow-auto px-3 py-2 font-mono text-ui-sm whitespace-pre-wrap break-all">
          {text}
        </pre>
      );
    }
  }

  if (normalizedType.includes("html") || /^\s*<(!doctype|html)/i.test(text)) {
    return <HtmlPreview html={text} />;
  }

  if (normalizedType.includes("x-www-form-urlencoded")) {
    return <FormEncodedTable body={text} />;
  }

  if (!normalizedType && /^[{[]/.test(text.trim())) {
    try {
      return <PrettyJson text={JSON.stringify(JSON.parse(text), null, 2)} />;
    } catch {
      /* 无 content-type 且不是合法 JSON 时按纯文本渲染 */
    }
  }

  return (
    <pre className="max-h-60 overflow-auto px-3 py-2 font-mono text-ui-sm whitespace-pre-wrap break-all">
      {text}
    </pre>
  );
}
