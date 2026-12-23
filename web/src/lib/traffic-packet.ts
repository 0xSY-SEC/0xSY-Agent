// Pure helpers for turning a captured HTTP packet into a safe Agent handoff.
// Intentionally free of runtime imports and DOM-only globals so it can be unit-tested in plain Node.

import type { TrafficDetail, TrafficMessageBody, TrafficPacketPayload } from "./traffic";

export type SupportedImageMime = "image/png" | "image/jpeg" | "image/gif" | "image/webp";
export type TrafficImageMode = "inline-image" | "file-only" | "text-only";
export type TrafficNonInlineReason = "truncated" | "too-large" | "unsupported-format" | "empty-image" | null;

export const MAX_INLINE_IMAGE_BYTES = 5 * 1024 * 1024;
export const REQUEST_BODY_PREVIEW_MAX_CHARS = 20_000;
export const RESPONSE_TEXT_PREVIEW_MAX_CHARS = 40_000;

const IMAGE_EXT_BY_MIME: Record<SupportedImageMime, string> = {
  "image/png": ".png",
  "image/jpeg": ".jpg",
  "image/gif": ".gif",
  "image/webp": ".webp",
};

/** Detect only PNG / JPEG / GIF / WebP by real magic bytes (never by extension or header MIME). */
export function sniffImageMime(bytes: Uint8Array): SupportedImageMime | null {
  if (
    bytes.length >= 8 &&
    bytes[0] === 0x89 &&
    bytes[1] === 0x50 &&
    bytes[2] === 0x4e &&
    bytes[3] === 0x47 &&
    bytes[4] === 0x0d &&
    bytes[5] === 0x0a &&
    bytes[6] === 0x1a &&
    bytes[7] === 0x0a
  ) {
    return "image/png";
  }
  if (bytes.length >= 3 && bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff) {
    return "image/jpeg";
  }
  if (bytes.length >= 4 && bytes[0] === 0x47 && bytes[1] === 0x49 && bytes[2] === 0x46 && bytes[3] === 0x38) {
    return "image/gif";
  }
  if (
    bytes.length >= 12 &&
    bytes[0] === 0x52 &&
    bytes[1] === 0x49 &&
    bytes[2] === 0x46 &&
    bytes[3] === 0x46 &&
    bytes[8] === 0x57 &&
    bytes[9] === 0x45 &&
    bytes[10] === 0x42 &&
    bytes[11] === 0x50
  ) {
    return "image/webp";
  }
  return null;
}

export function imageExtensionForMime(mime: SupportedImageMime): string {
  return IMAGE_EXT_BY_MIME[mime];
}

export function isTextLikeTrafficBody(mediaType: string, bodyEncoding: "text" | "base64"): boolean {
  if (bodyEncoding === "text") return true;
  const m = (mediaType || "").split(";")[0].trim().toLowerCase();
  if (!m) return false;
  if (m.startsWith("text/")) return true;
  if (m.includes("json") || m.includes("xml")) return true;
  return (
    m === "application/javascript" ||
    m === "application/x-javascript" ||
    m === "application/x-www-form-urlencoded" ||
    m === "application/graphql" ||
    m === "application/sql" ||
    m === "application/yaml" ||
    m === "application/toml" ||
    m === "application/rtf"
  );
}

function isImageLikePayload(payload: TrafficPacketPayload): boolean {
  if (payload.mediaType.toLowerCase().startsWith("image/")) return true;
  if (payload.sniffedImageMime !== null || sniffImageMime(payload.bytes) !== null) return true;
  return /\.(?:png|jpe?g|gif|webp|ico|svg|bmp|avif|jfif|tiff?)$/i.test(payload.filename);
}

export interface TrafficPacketDecision {
  imageMode: TrafficImageMode;
  inlineImageMime: SupportedImageMime | null;
  inlineImageExt: string | null;
  nonInlineReason: TrafficNonInlineReason;
  reportFilename: string;
  imageFilename: string | null;
}

/** Decide whether a packet may inline its image to the model or must stay file/report-only. */
export function decideTrafficPacket(detail: TrafficDetail, payload: TrafficPacketPayload): TrafficPacketDecision {
  const idPart = String(detail.id ?? "entry").replace(/[^A-Za-z0-9_-]/g, "") || "entry";
  const reportFilename = `packet-${idPart}.md`;

  if (isImageLikePayload(payload)) {
    const sniffed = sniffImageMime(payload.bytes);
    if (
      payload.bodyEncoding === "base64" &&
      !payload.bodyTruncated &&
      payload.bytes.byteLength > 0 &&
      payload.bytes.byteLength <= MAX_INLINE_IMAGE_BYTES &&
      sniffed !== null
    ) {
      const ext = imageExtensionForMime(sniffed);
      const stem = (payload.filename || "").replace(/\.[^./\\]+$/, "").trim() || "traffic-image";
      return {
        imageMode: "inline-image",
        inlineImageMime: sniffed,
        inlineImageExt: ext,
        nonInlineReason: null,
        reportFilename,
        imageFilename: `${stem}${ext}`,
      };
    }
    let reason: TrafficNonInlineReason = "unsupported-format";
    if (payload.bodyTruncated) reason = "truncated";
    else if (payload.bytes.byteLength === 0) reason = "empty-image";
    else if (payload.bytes.byteLength > MAX_INLINE_IMAGE_BYTES) reason = "too-large";

    return {
      imageMode: "file-only",
      inlineImageMime: null,
      inlineImageExt: null,
      nonInlineReason: reason,
      reportFilename,
      imageFilename: null,
    };
  }

  if (isTextLikeTrafficBody(payload.mediaType, payload.bodyEncoding)) {
    return {
      imageMode: "text-only",
      inlineImageMime: null,
      inlineImageExt: null,
      nonInlineReason: null,
      reportFilename,
      imageFilename: null,
    };
  }

  return {
    imageMode: "file-only",
    inlineImageMime: null,
    inlineImageExt: null,
    nonInlineReason: payload.bodyTruncated ? "truncated" : "unsupported-format",
    reportFilename,
    imageFilename: null,
  };
}

export function buildTrafficDraftPrompt(
  detail: TrafficDetail,
  payload: TrafficPacketPayload,
  decision: TrafficPacketDecision,
): string {
  const method = detail.method || "GET";
  const url = detail.url || detail.path || "";
  const status = detail.status !== null && detail.status !== undefined ? String(detail.status) : "未知";
  const mediaType = payload.mediaType || "application/octet-stream";
  const sizeBytes = payload.sizeBytes;
  const reportedSizeText = payload.reportedSize !== null ? String(payload.reportedSize) : "未知";
  const reportedBodyText = payload.reportedBodyBytes !== null ? String(payload.reportedBodyBytes) : "未知";
  const reportedWireText = payload.reportedWireBytes !== null ? String(payload.reportedWireBytes) : "未知";
  const reportRef = `（${decision.reportFilename}）`;
  const requestBodyNote = payload.usedRequestBody
    ? "\n注：该条目的响应体为空，本报告「当前分析的是请求体（响应体为空）」。"
    : "";

  if (decision.imageMode === "inline-image") {
    return (
      `请分析这个数据包（${method} ${url}，状态 ${status}，${mediaType}）：\n` +
      `- 我附上了一份完整的数据包上下文报告（${decision.reportFilename}，含请求/响应头、URL 参数等，可用 read 工具读取），以及该响应返回的完整图片（可直接查看）。\n` +
      `- 请说明这张图片/响应的内容与用途，并结合请求参数看看是否有异常、敏感信息或值得测试的点。${requestBodyNote}`
    );
  }

  if (decision.imageMode === "file-only" && decision.nonInlineReason === "truncated") {
    return (
      `请分析这个图片/二进制响应数据包（${method} ${url}，状态 ${status}，原始记录大小约 ${reportedSizeText} 字节；正文 body_bytes ${reportedBodyText} 字节 / 网络传输 wire_bytes ${reportedWireText} 字节）。\n` +
      `注意：抓包存储的响应体已被截断（仅存了前 ${sizeBytes} 字节的不完整数据），所以我**没有**把残缺图片直接作为图片发给你（避免解码报错/误判）。完整上下文见附加的报告文件${reportRef}。\n` +
      `请结合 URL 与参数分析它是什么资源、接口用途与潜在测试点；如果你需要查看完整原图或完整字节，请通过可用工具（如按原 URL 用 browser/web_fetch 获取并保存到本地再用 read 工具查看，或在需要携带会话 Cookie 时用 traffic_replay 重放该请求，或用 traffic_get 按抓包条目 ID ${detail.id} 查看存储内容）获取完整内容后再分析。${requestBodyNote}`
    );
  }

  if (decision.imageMode === "file-only") {
    let reasonText: string;
    if (decision.nonInlineReason === "too-large") {
      reasonText = `图片大小 ${sizeBytes} 字节超过 ${MAX_INLINE_IMAGE_BYTES} 字节的内嵌安全上限`;
    } else if (decision.nonInlineReason === "empty-image") {
      reasonText = "响应体字节为空";
    } else {
      const sniffed = sniffImageMime(payload.bytes);
      reasonText =
        `格式不属于模型 API 支持内嵌的四种图片格式（当前 MIME 为 ${mediaType}，魔数嗅探为 ${sniffed ?? "非 PNG/JPEG/GIF/WebP"}，` +
        `常见如 .ico / image/x-icon、.svg / image/svg+xml、.bmp / image/bmp 等都不能直接内嵌给模型看图）`;
    }
    return (
      `请分析这个数据包（${method} ${url}，状态 ${status}，${mediaType}）。\n` +
      `注意：${reasonText}，所以我**没有**把该文件直接作为内嵌图片发给你（避免模型 API 报 400 Could not process image 或识别误判）。完整上下文、请求/响应头以及字节 hex/ASCII 预览见附加的报告文件${reportRef}。\n` +
      `请先读取报告文件并结合 URL 与参数分析它是什么资源、用途与潜在测试点；如果你需要查看完整原图或完整文件，可用工具按原 URL 获取（如 traffic_replay 重放该请求、traffic_get 查看抓包条目 ID ${detail.id}，或用 browser/web_fetch 获取保存到本地后再用 read 或转换工具查看）。${requestBodyNote}`
    );
  }

  return (
    `请分析这个数据包（${method} ${url}，状态 ${status}，${mediaType}）。\n` +
    `完整请求头、URL 参数、响应头与响应内容预览都在附加的数据包报告文件${reportRef}里，请先读取该报告（用 read 工具），然后从接口功能、参数含义与潜在渗透测试点（如越权、注入、敏感信息泄露）角度给我分析。` +
    (payload.bodyTruncated
      ? `\n注意：抓包存储的响应体已被截断（仅存前 ${sizeBytes} 字节），报告中的响应文本不完整；如需完整响应可用 traffic_get（抓包条目 ID ${detail.id}）查看存储元信息或用 traffic_replay 重放原请求。`
      : "") +
    requestBodyNote
  );
}

// ---------------------------------------------------------------------------
// Report helpers (pure string / byte transforms)
// ---------------------------------------------------------------------------

const BASE64_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/** Pure-JS forgiving base64 decoder (never throws on truncated / non-multiple-of-4 strings). */
export function decodeBase64Safe(raw: string): Uint8Array {
  const clean = raw.replace(/\s+/g, "").replace(/-/g, "+").replace(/_/g, "/");
  const bytes: number[] = [];
  let acc = 0;
  let bits = 0;
  for (let i = 0; i < clean.length; i++) {
    const ch = clean.charAt(i);
    if (ch === "=") break;
    const value = BASE64_ALPHABET.indexOf(ch);
    if (value === -1) continue;
    acc = (acc << 6) | value;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      bytes.push((acc >> bits) & 0xff);
    }
  }
  return new Uint8Array(bytes);
}

function getHeaderCI(headers: Record<string, string> | undefined, name: string): string | null {
  if (!headers) return null;
  const lower = name.toLowerCase();
  for (const [key, value] of Object.entries(headers)) {
    if (key.toLowerCase() === lower) return value;
  }
  return null;
}

function renderHeaders(headers: Record<string, string> | undefined, fallbackHost?: string): string {
  const entries = Object.entries(headers ?? {});
  const lines: string[] = [];
  if (fallbackHost && !entries.some(([key]) => key.toLowerCase() === "host")) {
    lines.push(`Host: ${fallbackHost}`);
  }
  for (const [k, v] of entries) lines.push(`${k}: ${v}`);
  if (lines.length === 0) return "（无）";
  return fenceBlock(lines.join("\n"), "text");
}

function fenceBlock(content: string, lang = ""): string {
  let longest = 0;
  const matches = content.match(/`+/g);
  if (matches) {
    for (const m of matches) longest = Math.max(longest, m.length);
  }
  const fence = "`".repeat(Math.max(3, longest + 1));
  return `${fence}${lang}\n${content}\n${fence}`;
}

function formatHexPreview(bytes: Uint8Array, limit = 64): string {
  const slice = bytes.subarray(0, Math.min(limit, bytes.length));
  const hex: string[] = [];
  for (let i = 0; i < slice.length; i++) hex.push(slice[i].toString(16).padStart(2, "0"));
  return hex.length > 0 ? hex.join(" ") : "（空）";
}

function formatAsciiPreview(bytes: Uint8Array, limit = 64): string {
  const slice = bytes.subarray(0, Math.min(limit, bytes.length));
  let out = "";
  for (let i = 0; i < slice.length; i++) {
    const b = slice[i];
    out += b >= 0x20 && b <= 0x7e ? String.fromCharCode(b) : ".";
  }
  return out || "（空）";
}

function encodeBase64Head(bytes: Uint8Array, limit = 64): string {
  const slice = bytes.subarray(0, Math.min(limit, bytes.length));
  let out = "";
  for (let i = 0; i < slice.length; i += 3) {
    const b0 = slice[i];
    const b1 = i + 1 < slice.length ? slice[i + 1] : 0;
    const b2 = i + 2 < slice.length ? slice[i + 2] : 0;
    out += BASE64_ALPHABET[b0 >> 2];
    out += BASE64_ALPHABET[((b0 & 0x03) << 4) | (b1 >> 4)];
    out += i + 1 < slice.length ? BASE64_ALPHABET[((b1 & 0x0f) << 2) | (b2 >> 6)] : "=";
    out += i + 2 < slice.length ? BASE64_ALPHABET[b2 & 0x3f] : "=";
  }
  return out;
}

function looksMostlyBinary(bytes: Uint8Array): boolean {
  const sampleLen = Math.min(bytes.length, 1024);
  if (sampleLen === 0) return false;
  let control = 0;
  for (let i = 0; i < sampleLen; i++) {
    const b = bytes[i];
    if (b === 0) return true;
    if (b < 0x09 || (b > 0x0d && b < 0x20)) control++;
  }
  return control / sampleLen > 0.1;
}

function decodeUtf8(bytes: Uint8Array): string {
  try {
    return new TextDecoder("utf-8", { fatal: false }).decode(bytes);
  } catch {
    let out = "";
    for (let i = 0; i < bytes.length; i++) out += String.fromCharCode(bytes[i]);
    return out;
  }
}

interface RequestBodyRender {
  textBlock: string;
  metaLines: string[];
}

const REQUEST_BODY_UNAVAILABLE_NOTE = "请求体不可用（抓包时未返回 postData），不可原样重放";
const RESPONSE_BODY_UNAVAILABLE_NOTE = "响应体不可用（未捕获到响应正文）";

function renderRequestBody(body: TrafficMessageBody | null | undefined): RequestBodyRender {
  if (!body || body.body === null || body.body === undefined || body.body === "") {
    if (body?.body_unavailable) {
      return {
        textBlock: `> 警告：${REQUEST_BODY_UNAVAILABLE_NOTE}。`,
        metaLines: [`- 请求体不可用 (body_unavailable): **是（${REQUEST_BODY_UNAVAILABLE_NOTE}）**`],
      };
    }
    return { textBlock: "（无请求体）", metaLines: [] };
  }
  const isBase64 = body.body_encoding === "base64";
  const bytes = isBase64 ? decodeBase64Safe(body.body) : new TextEncoder().encode(body.body);
  const metaLines = [
    ...(body.body_unavailable
      ? [`- 请求体不可用标记 (body_unavailable): **是（${REQUEST_BODY_UNAVAILABLE_NOTE}）**`]
      : []),
    `- 请求体编码: \`${isBase64 ? "base64" : "text"}\``,
    `- 解码后字节数: ${bytes.byteLength}`,
    `- 存储时是否截断: ${body.body_truncated ? "是（不完整）" : "否"}`,
  ];

  let text: string;
  let codeLang = "text";
  if (isBase64) {
    if (looksMostlyBinary(bytes)) {
      text = `（二进制请求体，共 ${bytes.byteLength} 字节，前 64 字节 hex 如下）\n${formatHexPreview(bytes, 64)}`;
      return {
        textBlock: `${metaLines.join("\n")}\n\n${fenceBlock(text, "text")}`,
        metaLines,
      };
    }
    text = decodeUtf8(bytes);
  } else {
    text = body.body;
  }

  const trimmed = text.trim();
  if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
    try {
      text = JSON.stringify(JSON.parse(trimmed), null, 2) ?? text;
      codeLang = "json";
    } catch {
      // Not valid JSON — keep raw text.
    }
  }

  let truncatedNote = "";
  if (text.length > REQUEST_BODY_PREVIEW_MAX_CHARS) {
    const originalLength = text.length;
    text = text.slice(0, REQUEST_BODY_PREVIEW_MAX_CHARS);
    truncatedNote = `\n\n[请求体预览已截断到 ${REQUEST_BODY_PREVIEW_MAX_CHARS} 字符（完整解码文本共 ${originalLength} 字符）]`;
  }
  return {
    textBlock: `${metaLines.join("\n")}\n\n${fenceBlock(text, codeLang)}${truncatedNote}`,
    metaLines,
  };
}

function renderResponseBodySummary(
  payload: TrafficPacketPayload,
  imageMode: TrafficImageMode,
  responseBodyUnavailable = false,
): string {
  const reportedBodyBytes = payload.reportedBodyBytes ?? payload.reportedSize;
  const reportedWireBytes = payload.reportedWireBytes ?? payload.reportedSize;
  const lines: string[] = [
    `- 实际分析对象: ${payload.usedRequestBody ? "请求体（响应体为空，已回退）" : "响应体"}`,
    `- Body 编码: \`${payload.bodyEncoding}\``,
    `- 解码后实际字节数: ${payload.sizeBytes} 字节`,
    `- 条目正文字节数 (body_bytes): ${reportedBodyBytes !== null ? `${reportedBodyBytes} 字节` : "未提供"}`,
    `- 条目网络传输字节数 (wire_bytes): ${reportedWireBytes !== null ? `${reportedWireBytes} 字节` : "未提供"}`,
    `- 条目记录大小 (size，兼容旧字段): ${payload.reportedSize !== null ? `${payload.reportedSize} 字节` : "未提供"}`,
    ...(responseBodyUnavailable
      ? [`- 响应体不可用 (body_unavailable): **是（${RESPONSE_BODY_UNAVAILABLE_NOTE}）**`]
      : []),
    `- 抓包存储是否截断 (body_truncated): ${payload.bodyTruncated ? "**是（仅存了部分字节，数据不完整！）**" : "否"}`,
    `- 魔数嗅探图片格式: ${sniffImageMime(payload.bytes) ?? "未识别为 PNG/JPEG/GIF/WebP"}`,
  ];

  if (payload.bodyTruncated) {
    lines.push("");
    lines.push(
      "> 警告：该响应体在抓包存储时已被截断（默认上限如 256KB），下方内容只是不完整片段，切勿当成完整文件或完整 JSON 下结论。",
    );
  }

  if (payload.bytes.byteLength === 0) {
    lines.push("");
    lines.push("（Body 为空，0 字节；可结合状态码与 Headers 判断，例如 204 No Content / 304 Not Modified。）");
    return lines.join("\n");
  }

  const isTextLike = isTextLikeTrafficBody(payload.mediaType, payload.bodyEncoding);
  if (isTextLike) {
    let text = decodeUtf8(payload.bytes);
    const m = payload.mediaType.toLowerCase();
    let lang = m.includes("html") ? "html" : "text";
    let pretty = false;
    const trimmed = text.trim();
    if (m.includes("json") || trimmed.startsWith("{") || trimmed.startsWith("[")) {
      try {
        text = JSON.stringify(JSON.parse(trimmed), null, 2) ?? text;
        lang = "json";
        pretty = true;
      } catch {
        // Keep original text when malformed / truncated JSON.
      }
    }
    const fullLength = text.length;
    let cut = false;
    if (text.length > RESPONSE_TEXT_PREVIEW_MAX_CHARS) {
      text = text.slice(0, RESPONSE_TEXT_PREVIEW_MAX_CHARS);
      cut = true;
    }
    lines.push("");
    lines.push(`#### ${pretty ? "响应 JSON（已格式化美化）" : "响应文本预览"}`);
    if (cut) {
      lines.push(`（预览已截断到 ${RESPONSE_TEXT_PREVIEW_MAX_CHARS} 字符，完整解码文本共 ${fullLength} 字符）`);
    }
    lines.push("");
    lines.push(fenceBlock(`${text}${cut ? `\n…\n[预览已截断到 ${RESPONSE_TEXT_PREVIEW_MAX_CHARS} 字符]` : ""}`, lang));
    return lines.join("\n");
  }

  const modeLabel =
    imageMode === "inline-image"
      ? "完整图片已同时作为图片附件附上，可直接查看；下方字节摘要供核对文件头。"
      : "未内嵌为图片附件（仅报告文件），以下为头部字节预览。";
  lines.push("");
  lines.push(`二进制/图片响应摘要：${modeLabel}`);
  lines.push(`- 前 ${Math.min(64, payload.bytes.byteLength)} 字节 hex：`);
  lines.push(fenceBlock(formatHexPreview(payload.bytes, 64), "text"));
  lines.push("- 前 64 字节可打印 ASCII（非可打印字符用 `.` 代替）：");
  lines.push(fenceBlock(formatAsciiPreview(payload.bytes, 64), "text"));
  lines.push("- 前 64 字节 base64 片段：");
  lines.push(fenceBlock(encodeBase64Head(payload.bytes, 64), "text"));
  return lines.join("\n");
}

/**
 * Build a self-contained Markdown packet report preserving full pentest context
 * (URL + query, headers including Cookie/Authorization, bodies/previews, truncation flags).
 */
export function buildTrafficPacketReport(
  detail: TrafficDetail,
  payload: TrafficPacketPayload,
  imageMode: TrafficImageMode,
): string {
  const statusText =
    detail.status !== null && detail.status !== undefined ? `${detail.status} ${detail.status_text ?? ""}`.trim() : "—";
  const rawContentType =
    getHeaderCI(detail.response?.headers, "content-type") ||
    getHeaderCI(detail.request?.headers, "content-type") ||
    detail.mime ||
    "";
  const contentDisposition = getHeaderCI(detail.response?.headers, "content-disposition");
  const host =
    detail.host ||
    (() => {
      try {
        return new URL(detail.url).host;
      } catch {
        return "";
      }
    })();

  const requestBodyUnavailable = Boolean(detail.request?.body_unavailable);
  const responseBodyUnavailable = Boolean(detail.response?.body_unavailable);
  const reportedBodyBytes = payload.reportedBodyBytes ?? payload.reportedSize;
  const reportedWireBytes = payload.reportedWireBytes ?? payload.reportedSize;

  const basicLines = [
    `- Method: ${detail.method || "GET"}`,
    `- URL: ${detail.url || detail.path || "（无 URL）"}`,
    `- Path（含 query）: ${detail.path || "/"}`,
    `- Status: ${statusText}`,
    `- MIME: ${payload.mediaType || "application/octet-stream"}`,
    `- 原始 Content-Type: ${rawContentType || "（未提供）"}`,
    ...(contentDisposition ? [`- Content-Disposition: ${contentDisposition}`] : []),
    `- 耗时: ${detail.duration_ms !== null && detail.duration_ms !== undefined ? `${Math.round(detail.duration_ms)} ms` : "—"}`,
    `- 条目正文字节数 (body_bytes): ${reportedBodyBytes !== null ? `${reportedBodyBytes} 字节` : "—"}`,
    `- 条目网络传输字节数 (wire_bytes): ${reportedWireBytes !== null ? `${reportedWireBytes} 字节` : "—"}`,
    `- 条目记录大小 (size，兼容旧字段): ${payload.reportedSize !== null ? `${payload.reportedSize} 字节` : "—"}`,
    ...(requestBodyUnavailable
      ? [`- 请求体不可用 (body_unavailable): **是（${REQUEST_BODY_UNAVAILABLE_NOTE}）**`]
      : []),
    ...(responseBodyUnavailable
      ? [`- 响应体不可用 (body_unavailable): **是（${RESPONSE_BODY_UNAVAILABLE_NOTE}）**`]
      : []),
    `- 来源会话 (session_id): ${detail.session_id || "未知"}`,
    `- 抓包条目 ID: ${detail.id}`,
    `- 抓包来源: ${detail.source || "browser"}${detail.owner ? ` / owner=${detail.owner}` : ""}`,
    ...(host ? [`- Host: ${host}`] : []),
  ];

  const modeExplain =
    imageMode === "inline-image"
      ? "已确认响应体完整未截断且魔数为 PNG/JPEG/GIF/WebP 标准图片：报告附件（本文件）+ 完整图片附件已一并附上。"
      : imageMode === "file-only"
        ? "二进制/图片响应未内嵌为模型图片附件（截断、超大或非 PNG/JPEG/GIF/WebP 格式），仅提供本报告供读取与上下文分析。"
        : "文本/JSON 类响应：完整请求上下文与格式化后的响应预览已包含在本报告内（无需重复附带原始 body 文件）。";

  const requestLine = `${detail.method || "GET"} ${detail.path || detail.url || "/"} HTTP/1.1`;
  const reqBody = renderRequestBody(detail.request);

  const sections: string[] = [
    "# 抓包数据包分析报告输入",
    "",
    modeExplain,
    ...(payload.usedRequestBody ? ["", "> 注意：当前分析的是请求体（响应体为空）。"] : []),
    ...(requestBodyUnavailable ? ["", `> 警告：${REQUEST_BODY_UNAVAILABLE_NOTE}。`] : []),
    ...(responseBodyUnavailable ? ["", `> 警告：${RESPONSE_BODY_UNAVAILABLE_NOTE}。`] : []),
    "",
    "## 基本信息",
    "",
    ...basicLines,
    "",
    "## 请求信息",
    "",
    `### 请求行`,
    fenceBlock(requestLine, "http"),
    "",
    `### 请求 Headers（${Object.keys(detail.request?.headers ?? {}).length}）`,
    renderHeaders(detail.request?.headers, host || undefined),
    "",
    "### 请求 Body",
    reqBody.textBlock,
    "",
    "## 响应信息",
    "",
    `### 状态行`,
    fenceBlock(`HTTP/1.1 ${statusText}`, "http"),
    "",
    `### 响应 Headers（${Object.keys(detail.response?.headers ?? {}).length}）`,
    renderHeaders(detail.response?.headers),
    "",
    "### 响应 Body 摘要",
    renderResponseBodySummary(payload, imageMode, responseBodyUnavailable),
    "",
  ];

  return sections.join("\n");
}
