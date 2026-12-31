// Convert raw Anthropic MessageParam history (GET /api/sessions/{id}) into the UI timeline.

import { summarizeInput } from "./format";
import { parseAgentResult, stripTaskNotifications } from "./subagent";
import type { RawMessage, TimelineItem, ToolItem, UserItem } from "./types";
import { collapseWhitespace, isRecord, mergeText, nextId, stringifyCompact } from "./utils";

const IMAGE_MEDIA_TYPE_RE = /^image\/(png|jpe?g|webp|gif)$/i;
const BASE64_RE = /^[A-Za-z0-9+/=\r\n]+$/;

/** Prompt the backend injects to auto-continue an interrupted run (never a real user message). */
export const CONTINUE_PROMPT_TEXT = "请继续完成刚才未完成的任务。";

/** True when `text` is the backend's auto-continue prompt (trimmed equality). */
export function isContinuePromptText(text: string): boolean {
  return typeof text === "string" && text.trim() === CONTINUE_PROMPT_TEXT;
}

/** Strip bookkeeping blocks and drop the auto-continue prompt from user-visible text. */
function visibleUserText(text: string): string {
  const cleaned = stripTaskNotifications(text);
  return isContinuePromptText(cleaned) ? "" : cleaned;
}

function isImageBlock(block: Record<string, unknown>): boolean {
  return block.type === "image" || block.type === "image_url";
}

function hasControlChar(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) return true;
  }
  return false;
}

/**
 * Same-origin absolute-path URL check. Rejects scheme-relative (`//host`), backslashes (WHATWG URL
 * treats `\` as `/`, so `/\host` resolves like `//host`) and ASCII control chars (stripped by the
 * URL parser, so `/\t/host` also becomes `//host`).
 */
function isSafeRelativeUrl(raw: string): boolean {
  if (!raw.startsWith("/") || raw.startsWith("//")) return false;
  if (raw.includes("\\") || hasControlChar(raw)) return false;
  return true;
}

/**
 * Convert an Anthropic / MCP `image` content block into a safe renderable image URL
 * (data URI with an allowlisted image MIME, or a safe URL). Returns null when the block
 * cannot be rendered — callers must never fall back to serializing its base64 data.
 */
export function imageBlockToSrc(block: Record<string, unknown>): string | null {
  if (block.type === "image_url") {
    const iu = isRecord(block.image_url) ? block.image_url : null;
    const url = typeof iu?.url === "string" ? iu.url : typeof block.image_url === "string" ? block.image_url : "";
    if (url.startsWith("data:image/") && url.includes(";base64,")) {
      const mime = url.slice(5, url.indexOf(";")).toLowerCase();
      return IMAGE_MEDIA_TYPE_RE.test(mime) ? url : null;
    }
    if (isSafeRelativeUrl(url)) return url;
    return null;
  }
  if (block.type !== "image") return null;

  const source = isRecord(block.source) ? block.source : null;
  if (source) {
    const mediaType = typeof source.media_type === "string" ? source.media_type : "";
    if ((source.type === "base64" || typeof source.data === "string") && IMAGE_MEDIA_TYPE_RE.test(mediaType)) {
      const data = typeof source.data === "string" ? source.data : "";
      if (data.length > 0 && BASE64_RE.test(data)) {
        return `data:${mediaType.toLowerCase()};base64,${data.replace(/\s+/g, "")}`;
      }
      return null;
    }
    if (source.type === "url" && typeof source.url === "string") {
      const u = source.url.trim();
      if (isSafeRelativeUrl(u) || u.startsWith("https://")) return u;
      return null;
    }
  }

  // MCP-style flat image block: { type: "image", data: "<base64>", mimeType: "image/png" }
  if (typeof block.data === "string") {
    const mime =
      typeof block.mimeType === "string"
        ? block.mimeType
        : typeof block.media_type === "string"
          ? block.media_type
          : "";
    if (IMAGE_MEDIA_TYPE_RE.test(mime) && block.data.length > 0 && BASE64_RE.test(block.data)) {
      return `data:${mime.toLowerCase()};base64,${block.data.replace(/\s+/g, "")}`;
    }
  }
  return null;
}

/**
 * Extract plain text from a tool_result `content` (string, or array of text blocks).
 * Multimodal `image` blocks are NEVER serialized into text (avoids dumping base64 into
 * tool cards); image-only results return a short placeholder instead.
 */
export function toolResultText(content: unknown): string {
  if (typeof content === "string") return content;
  if (Array.isArray(content)) {
    const parts: string[] = [];
    let hasOther = false;
    let hasImage = false;
    for (const block of content) {
      if (typeof block === "string") {
        parts.push(block);
      } else if (isRecord(block)) {
        if (block.type === "text" && typeof block.text === "string") {
          parts.push(block.text);
        } else if (isImageBlock(block)) {
          hasImage = true;
        } else {
          hasOther = true;
        }
      }
    }
    if (parts.length > 0) return parts.join("\n");
    if (hasImage) return "[图片已发送给模型]";
    if (hasOther) return stringifyCompact(content);
    return "";
  }
  if (content == null) return "";
  return stringifyCompact(content);
}

/**
 * Walk raw messages in order:
 *  - user string / text blocks            → user item (consecutive text blocks merged)
 *  - assistant text blocks (or string)    → assistant_text item (consecutive blocks merged)
 *  - assistant tool_use                   → tool item (status "done", summary derived from input)
 *  - user tool_result                     → patches the matching tool item by tool_use_id
 */
export function historyToTimeline(messages: RawMessage[]): TimelineItem[] {
  const items: TimelineItem[] = [];
  const toolsById = new Map<string, ToolItem>();

  const appendAssistantText = (text: string, messageIndex: number): void => {
    if (!text.trim()) return;
    const last = items[items.length - 1];
    if (last && last.kind === "assistant_text") {
      last.text = mergeText(last.text, text);
      last.sourceMessageIndex ??= messageIndex;
      return;
    }
    items.push({ kind: "assistant_text", id: nextId("h-text"), text, sourceMessageIndex: messageIndex });
  };

  const appendUserItem = (text: string, images: string[], messageIndex: number): void => {
    if (!text.trim() && images.length === 0) return;
    const uniqueImages = Array.from(new Set(images));
    items.push({
      kind: "user",
      id: nextId("h-user"),
      text,
      ...(uniqueImages.length > 0 ? { images: uniqueImages } : {}),
      sourceMessageIndex: messageIndex,
    });
  };

  const appendThinking = (thinking: string, messageIndex: number): void => {
    if (!thinking.trim()) return;
    const last = items[items.length - 1];
    if (last && last.kind === "thinking" && !last.live) {
      last.text = mergeText(last.text, thinking);
      last.sourceMessageIndex ??= messageIndex;
      return;
    }
    items.push({
      kind: "thinking",
      id: nextId("h-thinking"),
      text: thinking,
      live: false,
      sourceMessageIndex: messageIndex,
    });
  };

  const list = Array.isArray(messages) ? messages : [];
  for (let i = 0; i < list.length; i += 1) {
    const message = list[i];
    if (!isRecord(message)) continue;
    const role = typeof message.role === "string" ? message.role : "";
    const content = message.content;

    if (role === "assistant") {
      if (typeof content === "string") {
        appendAssistantText(content, i);
        continue;
      }
      if (!Array.isArray(content)) continue;
      for (const block of content) {
        if (!isRecord(block)) continue;
        if (block.type === "thinking" && typeof block.thinking === "string") {
          appendThinking(block.thinking, i);
        } else if (block.type === "text" && typeof block.text === "string") {
          appendAssistantText(block.text, i);
        } else if (block.type === "tool_use") {
          const id = typeof block.id === "string" && block.id ? block.id : nextId("h-tool");
          const name = typeof block.name === "string" && block.name ? block.name : "tool";
          const input = isRecord(block.input) ? block.input : {};
          const item: ToolItem = {
            kind: "tool",
            id,
            name,
            input,
            summary: summarizeInput(name, input) || undefined,
            status: "done",
            live: false,
            sourceMessageIndex: i,
          };
          items.push(item);
          toolsById.set(id, item);
        }
      }
      continue;
    }

    if (role === "user") {
      if (typeof content === "string") {
        // `<task-notification>` / `<subagent-message>` blocks are backend bookkeeping, never user-visible bubbles.
        appendUserItem(visibleUserText(content), [], i);
        continue;
      }
      if (!Array.isArray(content)) continue;
      const textParts: string[] = [];
      const images: string[] = [];
      for (const block of content) {
        if (typeof block === "string") {
          const cleaned = visibleUserText(block);
          if (cleaned.trim()) textParts.push(cleaned);
          continue;
        }
        if (!isRecord(block)) continue;
        if (block.type === "text" && typeof block.text === "string") {
          const cleaned = visibleUserText(block.text);
          if (cleaned.trim()) textParts.push(cleaned);
        } else if (isImageBlock(block)) {
          const src = imageBlockToSrc(block);
          if (src) images.push(src);
          else textParts.push("[图片]");
        } else if (block.type === "tool_result") {
          const toolUseId = typeof block.tool_use_id === "string" ? block.tool_use_id : "";
          const isError = Boolean(block.is_error);
          const resultText = toolResultText(block.content);
          const existing = toolsById.get(toolUseId);
          if (existing) {
            existing.content = resultText;
            existing.isError = isError;
            existing.status = isError ? "error" : "done";
            if ((existing.name || "").toLowerCase() === "agent") {
              const parsed = parseAgentResult(resultText);
              if (parsed.durationMs !== undefined) existing.durationMs = parsed.durationMs;
              if (parsed.agentId) {
                existing.children = { ...(existing.children ?? { items: [] }), agentId: parsed.agentId };
              }
            }
          } else {
            // Orphan result (no preceding tool_use in history) — keep it visible rather than dropping data.
            const item: ToolItem = {
              kind: "tool",
              id: toolUseId || nextId("h-tool"),
              name: "tool_result",
              input: {},
              content: resultText,
              isError,
              status: isError ? "error" : "done",
              live: false,
              sourceMessageIndex: i,
            };
            items.push(item);
            if (toolUseId) toolsById.set(toolUseId, item);
          }
        }
      }
      const joined = textParts.reduce((acc, part) => (acc ? mergeText(acc, part) : part), "");
      appendUserItem(joined, images, i);
    }
  }

  return items;
}

// ---------------------------------------------------------------------------
// Source message index resolution for Fork / Retry / Edit & Resend
// ---------------------------------------------------------------------------

/** Extract plain user-visible text from an Anthropic MessageParam (string or text blocks). */
export function rawMessageText(message: RawMessage | undefined): string {
  if (!isRecord(message)) return "";
  const content = message.content;
  if (typeof content === "string") return visibleUserText(content).trim();
  if (!Array.isArray(content)) return "";
  const parts: string[] = [];
  for (const block of content) {
    if (typeof block === "string") {
      const cleaned = visibleUserText(block);
      if (cleaned.trim()) parts.push(cleaned);
    } else if (isRecord(block) && block.type === "text" && typeof block.text === "string") {
      const cleaned = visibleUserText(block.text);
      if (cleaned.trim()) parts.push(cleaned);
    }
  }
  return parts.join("\n").trim();
}

function rawThinkingText(message: RawMessage): string {
  if (!isRecord(message) || !Array.isArray(message.content)) return "";
  const parts: string[] = [];
  for (const block of message.content) {
    if (isRecord(block) && block.type === "thinking" && typeof block.thinking === "string") {
      if (block.thinking.trim()) parts.push(block.thinking);
    }
  }
  return parts.join("\n").trim();
}

/**
 * User message that carries no user-visible text (tool results only, or only backend bookkeeping
 * blocks such as `<system-reminder>` / `<task-notification>`). Text is stripped before the
 * emptiness check so a reminder-only message is never treated as a user prompt candidate.
 */
function isToolResultOnlyUserMessage(message: RawMessage): boolean {
  if (message.role !== "user" || !Array.isArray(message.content)) return false;
  let hasToolResult = false;
  const rawBlocks: unknown[] = message.content;
  for (const block of rawBlocks) {
    if (isRecord(block)) {
      if (block.type === "tool_result") {
        hasToolResult = true;
        continue;
      }
      if (block.type === "text" && typeof block.text === "string" && visibleUserText(block.text).trim()) {
        return false;
      }
      if (isImageBlock(block)) return false;
    } else if (typeof block === "string" && visibleUserText(block).trim()) {
      return false;
    }
  }
  return hasToolResult;
}

/** User message whose visible text (after stripping bookkeeping blocks) is empty. */
function hasNoUserVisibleText(message: RawMessage): boolean {
  if (message.role !== "user") return false;
  if (typeof message.content === "string") return !visibleUserText(message.content).trim();
  if (!Array.isArray(message.content)) return true;
  for (const block of message.content) {
    if (typeof block === "string") {
      if (visibleUserText(block).trim()) return false;
    } else if (isRecord(block)) {
      if (block.type === "text" && typeof block.text === "string" && visibleUserText(block.text).trim()) {
        return false;
      }
      if (isImageBlock(block)) return false;
    }
  }
  return true;
}

function messageHasToolUse(message: RawMessage, toolUseId: string): boolean {
  if (!toolUseId || !Array.isArray(message.content)) return false;
  return message.content.some((block) => isRecord(block) && block.type === "tool_use" && block.id === toolUseId);
}

function messageHasImage(message: RawMessage): boolean {
  if (!Array.isArray(message.content)) return false;
  return message.content.some((block) => isRecord(block) && isImageBlock(block));
}

function textLooselyMatches(needle: string, haystack: string): boolean {
  if (!needle || !haystack) return false;
  if (needle === haystack) return true;
  const shorter = needle.length <= haystack.length ? needle : haystack;
  const longer = needle.length <= haystack.length ? haystack : needle;
  // Prefix match covers backend-appended attachment footers (`[附件] ...`) and merged blocks;
  // substring fallback tolerates minor prefix wrappers (e.g. slash-command expansion).
  return longer.startsWith(shorter) || (shorter.length >= 20 && longer.includes(shorter));
}

/**
 * Resolve the authoritative `messages` array index in `GET /api/sessions/{id}` for a timeline item.
 *
 * Strategy (called after fetching a fresh `GET /api/sessions/{id}` at click time):
 *  1. Prefer the item's `sourceMessageIndex` recorded by `historyToTimeline` when that slot still
 *     holds a message of the expected role and its text/tool id is compatible (immune to extra
 *     tool_result-only user messages that shift raw indices relative to visible bubbles).
 *  2. Otherwise (e.g. live-streamed bubbles that never went through `historyToTimeline`) scan
 *     `serverMessages` from the end backwards for a message of the same role whose normalized text
 *     (or tool_use id / image presence) matches — newest match handles repeated prompts correctly.
 *  3. Last resort: newest non-tool-result message of the same role (then the final array element).
 */
export function resolveMessageIndex(item: TimelineItem, serverMessages: RawMessage[]): number {
  const list = Array.isArray(serverMessages) ? serverMessages : [];
  if (list.length === 0) return 0;

  const role = item.kind === "user" ? "user" : "assistant";
  const itemText =
    item.kind === "user" || item.kind === "assistant_text" || item.kind === "thinking"
      ? collapseWhitespace(item.text)
      : "";

  const isCandidateSlot = (msg: RawMessage | undefined): msg is RawMessage => {
    if (!isRecord(msg) || msg.role !== role) return false;
    if (role === "user" && (isToolResultOnlyUserMessage(msg) || hasNoUserVisibleText(msg))) return false;
    return true;
  };

  const known = (item as UserItem).sourceMessageIndex;
  if (typeof known === "number" && Number.isInteger(known) && known >= 0 && known < list.length) {
    const msg = list[known];
    if (isCandidateSlot(msg)) {
      if (item.kind === "tool") {
        if (messageHasToolUse(msg, item.id)) return known;
      } else if (item.kind === "thinking") {
        const think = collapseWhitespace(rawThinkingText(msg));
        if (!itemText || (think && textLooselyMatches(itemText, think))) return known;
      } else if (!itemText || textLooselyMatches(itemText, collapseWhitespace(rawMessageText(msg)))) {
        return known;
      }
    }
  }

  for (let i = list.length - 1; i >= 0; i -= 1) {
    const msg = list[i];
    if (!isCandidateSlot(msg)) continue;
    if (item.kind === "tool") {
      if (messageHasToolUse(msg, item.id)) return i;
      continue;
    }
    if (item.kind === "thinking") {
      const think = collapseWhitespace(rawThinkingText(msg));
      if (itemText && think && textLooselyMatches(itemText, think)) return i;
      continue;
    }
    if (!itemText) {
      if (role === "user" && messageHasImage(msg)) return i;
      continue;
    }
    if (textLooselyMatches(itemText, collapseWhitespace(rawMessageText(msg)))) return i;
  }

  for (let i = list.length - 1; i >= 0; i -= 1) {
    if (isCandidateSlot(list[i])) return i;
  }
  return list.length - 1;
}
