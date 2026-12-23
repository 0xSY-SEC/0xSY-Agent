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
