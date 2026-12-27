// Pending composer attachment model and small file helpers (paste, preview, data URLs).

import type { AttachmentInfo } from "./api";
import { nextId } from "./utils";

export const MAX_ATTACHMENT_BYTES = 20 * 1024 * 1024; // 20 MB
export const MAX_ATTACHMENTS = 10;
/** Only convert reasonably sized images to data URLs for optimistic bubbles. */
export const MAX_OPTIMISTIC_IMAGE_BYTES = 6 * 1024 * 1024;

export type PendingAttachmentStatus = "ready" | "uploading" | "error";

export interface PendingAttachment {
  localId: string;
  file: File;
  /** Object URL for composer thumbnail previews (revoked on remove/clear). */
  previewUrl?: string;
  status: PendingAttachmentStatus;
  error?: string;
  /** Cached successful upload result so retrying after a partial failure skips re-uploading it. */
  uploaded?: AttachmentInfo;
}

export function formatFileSize(size: number): string {
  if (!Number.isFinite(size) || size < 0) return "0 B";
  if (size < 1024) return `${Math.round(size)} B`;
  if (size < 1024 * 1024) {
    const kb = size / 1024;
    return `${kb < 10 ? kb.toFixed(1) : Math.round(kb)} KB`;
  }
  const mb = size / (1024 * 1024);
  return `${mb < 10 ? mb.toFixed(1) : Math.round(mb)} MB`;
}

function extensionForMime(mime: string, fallbackName?: string): string {
  const clean = (mime || "").toLowerCase().split(";")[0].trim();
  const known: Record<string, string> = {
    "image/png": "png",
    "image/jpeg": "jpg",
    "image/jpg": "jpg",
    "image/webp": "webp",
    "image/gif": "gif",
    "image/bmp": "bmp",
    "image/svg+xml": "svg",
    "application/pdf": "pdf",
    "text/plain": "txt",
    "text/markdown": "md",
    "application/json": "json",
    "text/csv": "csv",
  };
  if (known[clean]) return known[clean];
  const fromName = fallbackName?.match(/\.([A-Za-z0-9]{1,8})$/)?.[1];
  if (fromName) return fromName.toLowerCase();
  const sub = clean.split("/")[1];
  if (sub && /^[a-z0-9]{1,8}$/.test(sub)) return sub.replace("x-", "");
  return "bin";
}

/** Generate `pasted-<HHmmss>.<ext>` for clipboard screenshots / unnamed pasted blobs. */
export function friendlyPastedName(mime: string, originalName?: string, now: Date = new Date()): string {
  const pad = (n: number) => String(n).padStart(2, "0");
  const stamp = `${pad(now.getHours())}${pad(now.getMinutes())}${pad(now.getSeconds())}`;
  return `pasted-${stamp}.${extensionForMime(mime, originalName)}`;
}

/**
 * Give clipboard-provided files a meaningful filename: screenshots pasted from browsers/OS
 * typically arrive named `image.png` or `blob`, which are renamed to `pasted-<HHmmss>.<ext>`.
 * Real filenames (e.g. copying a file from Explorer) are preserved.
 */
export function normalizePastedFile(file: File): File {
  const rawName = (file.name || "").trim();
  const isGeneric = !rawName || /^image\.(png|jpe?g|webp|gif)$/i.test(rawName) || /^blob/i.test(rawName);
  if (!isGeneric) return file;
  const name = friendlyPastedName(file.type, rawName);
  try {
    return new File([file], name, { type: file.type || "image/png", lastModified: file.lastModified || Date.now() });
  } catch {
    return file;
  }
}

export function isImageFile(file: File, info?: AttachmentInfo): boolean {
  if (info) return info.kind === "image";
  return (file.type || "").toLowerCase().startsWith("image/");
}

export function buildPendingAttachment(file: File): PendingAttachment {
  const previewUrl = isImageFile(file) ? URL.createObjectURL(file) : undefined;
  return {
    localId: nextId("att"),
    file,
    ...(previewUrl ? { previewUrl } : {}),
    status: "ready",
  };
}

export function revokePendingAttachmentPreview(item: PendingAttachment): void {
  if (item.previewUrl) {
    try {
      URL.revokeObjectURL(item.previewUrl);
    } catch {
      // Ignore revoke failures in non-browser environments.
    }
  }
}

/** Read a File/Blob as a `data:<mime>;base64,...` URL (stable for optimistic bubbles). */
export function fileToDataUrl(file: Blob): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => {
      if (typeof reader.result === "string") resolve(reader.result);
      else reject(new Error("无法读取文件内容"));
    };
    reader.onerror = () => reject(reader.error ?? new Error("读取文件失败"));
    reader.readAsDataURL(file);
  });
}

const IMAGE_DATA_URL_RE = /^data:(image\/[a-z0-9.+-]+);base64,([\s\S]+)$/i;
const IMAGE_MIME_EXT = new Map<string, string>([
  ["image/png", "png"],
  ["image/jpeg", "jpg"],
  ["image/webp", "webp"],
  ["image/gif", "gif"],
]);

function imageAttachmentFilename(mime: string, index: number): string {
  const ext = IMAGE_MIME_EXT.get(mime.trim().toLowerCase()) ?? "png";
  return `image-${index + 1}.${ext}`;
}

/**
 * Decode a `data:image/...;base64,...` URI back into a File so a user bubble's optimistic
 * image can be re-uploaded as an attachment (Retry / Edit & Resend). Returns null when the URI
 * is not a supported base64 image or exceeds the attachment size limit.
 */
export function dataUrlImageToFile(src: string, index: number): File | null {
  const match = IMAGE_DATA_URL_RE.exec(src.trim());
  if (!match) return null;
  const mime = match[1].toLowerCase();
  const base64 = match[2].replace(/\s+/g, "");
  if (!base64) return null;
  try {
    const binary = atob(base64);
    if (binary.length === 0 || binary.length > MAX_ATTACHMENT_BYTES) return null;
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
    return new File([bytes], imageAttachmentFilename(mime, index), { type: mime });
  } catch {
    return null;
  }
}

/**
 * Resolve a user message image source (data URI, same-origin attachment URL, or absolute http(s)
 * URL) into a File. Returns null on unsupported schemes, fetch failures, or oversized payloads.
 */
export async function imageSrcToFile(src: string, index: number): Promise<File | null> {
  const trimmed = src.trim();
  if (!trimmed) return null;
  if (trimmed.startsWith("data:")) return dataUrlImageToFile(trimmed, index);
  // Only fetch same-origin paths or absolute http(s) URLs (never javascript:/blob: etc.).
  if (!/^(?:https?:\/\/|\/(?!\/))/i.test(trimmed)) return null;
  try {
    const res = await fetch(trimmed, { cache: "no-store" });
    if (!res.ok) return null;
    const blob = await res.blob();
    if (blob.size === 0 || blob.size > MAX_ATTACHMENT_BYTES) return null;
    const mime = blob.type || "image/png";
    return new File([blob], imageAttachmentFilename(mime, index), { type: mime });
  } catch {
    return null;
  }
}

/** Build composer-style pending attachments from user bubble image sources (capped at MAX_ATTACHMENTS). */
export async function imagesToPendingAttachments(sources: readonly string[]): Promise<PendingAttachment[]> {
  const out: PendingAttachment[] = [];
  for (const src of sources) {
    if (out.length >= MAX_ATTACHMENTS) break;
    const file = await imageSrcToFile(src, out.length);
    if (file) out.push(buildPendingAttachment(file));
  }
  return out;
}
