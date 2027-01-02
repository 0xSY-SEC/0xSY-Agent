// Pure reducer translating SSE events into the chat timeline + streaming phase.

import { summarizeInput } from "./format";
import { isContinuePromptText, toolResultText } from "./history";
import { parseAgentResult } from "./subagent";
import type {
  AssistantTextItem,
  LlmRetryEvent,
  SseEvent,
  SubagentChildItem,
  SubagentChildren,
  SubagentChildText,
  SubagentChildThinking,
  SubagentInnerEvent,
  ThinkingItem,
  TimelineItem,
  ToolItem,
  ToolStatus,
  Usage,
  UserItem,
} from "./types";
import { isRecord, mergeText, nextId } from "./utils";

/** "thinking" = waiting for the first token (or after a tool result); "streaming" = text deltas arriving. */
export type Phase = "idle" | "thinking" | "streaming";

/** Page-level non-blocking LLM retry banner derived from a session `llm_retry` event. */
export interface RetryNotice {
  attempt: number;
  maxAttempts: number;
  reason: string;
  model?: string;
  delayMs?: number;
  phase: string;
  fallback: boolean;
}

/** Build the banner model from an `llm_retry` event (`phase: "retry"` vs `"fallback"` or other non-retry phases). */
export function retryNoticeFromEvent(event: LlmRetryEvent): RetryNotice {
  const phase = typeof event.phase === "string" && event.phase.trim() ? event.phase.trim() : "retry";
  const maxAttempts =
    typeof event.max_attempts === "number" && Number.isFinite(event.max_attempts) ? event.max_attempts : 0;
  const attempt = typeof event.attempt === "number" && Number.isFinite(event.attempt) ? event.attempt : 1;
  return {
    attempt,
    maxAttempts,
    reason: typeof event.reason === "string" ? event.reason : "",
    model: typeof event.model === "string" && event.model.trim() ? event.model.trim() : undefined,
    delayMs: typeof event.delay_ms === "number" && Number.isFinite(event.delay_ms) ? event.delay_ms : undefined,
    phase,
    fallback: phase.toLowerCase() !== "retry",
  };
}

export interface RunState {
  items: TimelineItem[];
  phase: Phase;
  /** Token usage of the most recent model call (input/output shown under the composer). */
  usage: Usage | null;
  /** Cumulative token usage summed across all turns of the current run (`turn_done.usage`). */
  runUsage: Usage | null;
  /** Cumulative model turns reported by the latest `turn_done` of the current run. */
  runTurns: number;
  /** Turn numbers for which at least one text_delta was received (avoids duplicating full text). */
  deltaTurns: number[];
  /** Turn numbers for which at least one thinking_delta was received (avoids duplicating full thinking). */
  thinkingTurns: number[];
  /** Whether the "已停止生成" notice was already appended for the current run. */
  cancelledNoted: boolean;
  /** Generation counter incremented on every `run_start`; scopes live items to this run. */
  runId: number;
}

export const initialRunState: RunState = {
  items: [],
  phase: "idle",
  usage: null,
  runUsage: null,
  runTurns: 0,
  deltaTurns: [],
  thinkingTurns: [],
  cancelledNoted: false,
  runId: 0,
};

/** How a locally sent message should be presented while awaiting server confirmation. */
export type SendIntent = "send" | "queue" | "interrupt";

export type RunAction =
  | { type: "reset"; items: TimelineItem[] }
  | { type: "send"; text: string; clientId?: string; intent?: SendIntent; images?: string[] }
  /** `clientId` is optional: when a response omits `client_id`, fall back to the newest pending bubble. */
  | { type: "accepted"; clientId?: string; accepted: "started" | "queued" }
  | { type: "event"; event: SseEvent }
  /** Apply several events in order (used to flush a coalesced delta batch in one render). */
  | { type: "events"; events: SseEvent[] }
  | { type: "fail"; message: string; clientId?: string }
  /** Replace the timeline with authoritative history, keeping unconfirmed local user bubbles and fresh local errors/notices. */
  | { type: "reconcile"; items: TimelineItem[]; historyUpdatedAt?: number }
  | { type: "idle" };

/**
 * Exact cancellation messages emitted by the backend (`agent was cancelled`, provider
 * `LLM request cancelled`) or user-facing compatibility aliases. Deliberately NOT a substring
 * match: "operation was canceled" and similar are real errors and must stay visible.
 */
const CANCELLED_MESSAGE_RE = /^(?:agent was cancelled|llm request cancelled|cancelled by user|canceled by user)$/i;

function turnKey(turn: unknown): number {
  return typeof turn === "number" && Number.isFinite(turn) ? turn : 0;
}

function normalizeUsage(raw: unknown): Usage | null {
  if (!isRecord(raw)) return null;
  const num = (key: string): number | undefined => {
    const value = raw[key];
    return typeof value === "number" && Number.isFinite(value) ? value : undefined;
  };
  const usage: Usage = {
    input_tokens: num("input_tokens"),
    output_tokens: num("output_tokens"),
    cache_read_input_tokens: num("cache_read_input_tokens"),
    cache_creation_input_tokens: num("cache_creation_input_tokens"),
  };
  return Object.values(usage).some((v) => typeof v === "number") ? usage : null;
}

function appendAssistantText(
  items: TimelineItem[],
  text: string,
  merge: boolean,
  turn = 0,
  runId?: number,
): TimelineItem[] {
  const last = items[items.length - 1];
  // Never merge across run generations or turns: a turn that interleaves thinking with text
  // (`text A → thinking → text B`) produces separate blocks and must not concatenate them.
  if (last && last.kind === "assistant_text" && last.runId === runId && (last.turn ?? 0) === turn) {
    const updated: AssistantTextItem = {
      ...last,
      text: merge ? mergeText(last.text, text) : last.text + text,
    };
    const next = items.slice();
    next[next.length - 1] = updated;
    return next;
  }
  return [
    ...items,
    { kind: "assistant_text", id: nextId("text"), text, turn, ...(runId !== undefined ? { runId } : {}) },
  ];
}

/** Whether an existing text block could be this turn's partially/fully persisted text. */
function textsCompatible(existing: string, canonical: string): boolean {
  if (!existing || !canonical) return false;
  return (
    existing === canonical ||
    canonical.startsWith(existing) ||
    existing.startsWith(canonical) ||
    existing.endsWith(canonical) ||
    canonical.endsWith(existing)
  );
}

function findLastAssistantTextIndex(items: TimelineItem[]): number {
  for (let i = items.length - 1; i >= 0; i -= 1) {
    if (items[i].kind === "assistant_text") return i;
  }
  return -1;
}

/**
 * Reconcile the live assistant text blocks of one turn with the canonical full turn text from
 * `assistant_message`. A turn can interleave text and thinking (`text A → thinking → text B`),
 * so overwriting the last block with the full text would duplicate `A`. Align the full text
 * against the existing blocks in order instead: append a missing tail, or canonicalize a
 * single block after a reconnect that only delivered a suffix.
 */
function alignAssistantTurnText(items: TimelineItem[], fullText: string, turn: number, runId: number): TimelineItem[] {
  let working = items;
  let indices: number[] = [];
  for (let i = 0; i < working.length; i += 1) {
    const item = working[i];
    if (item.kind === "assistant_text" && item.runId === runId && (item.turn ?? 0) === turn) indices.push(i);
  }
  if (indices.length === 0) {
    // A reconcile may have replaced the live block with a history block that has no runId/turn.
    // Adopt the last assistant text block by position when it is compatible with this turn's
    // canonical text, so the snapshot text and the canonical `assistant_message` never render twice.
    const candidateIndex = findLastAssistantTextIndex(working);
    if (candidateIndex >= 0) {
      const candidate = working[candidateIndex] as AssistantTextItem;
      if ((candidate.runId === undefined || candidate.runId === runId) && textsCompatible(candidate.text, fullText)) {
        const tagged: AssistantTextItem = { ...candidate, runId, turn };
        working = working.slice();
        working[candidateIndex] = tagged;
        indices = [candidateIndex];
      }
    }
  }
  if (indices.length === 0) {
    return [...working, { kind: "assistant_text", id: nextId("text"), text: fullText, turn, runId }];
  }
  const blocks = indices.map((index) => working[index] as AssistantTextItem);
  const combined = blocks.map((block) => block.text).join("");
  if (combined === fullText) return working;
  // Normal streaming case: canonical text extends exactly what deltas already produced.
  if (fullText.startsWith(combined)) {
    const tail = fullText.slice(combined.length);
    if (!tail) return working;
    const next = working.slice();
    const lastIndex = indices[indices.length - 1];
    const lastBlock = next[lastIndex] as AssistantTextItem;
    next[lastIndex] = { ...lastBlock, text: lastBlock.text + tail };
    return next;
  }
  if (indices.length === 1) {
    // Single block: authoritative full text replaces any partial / suffix-only delta text.
    const next = working.slice();
    next[indices[0]] = { ...blocks[0], text: fullText };
    return next;
  }
  // Multiple blocks after a reconnect: align from the end using the last block's suffix.
  const lastBlock = blocks[blocks.length - 1];
  if (lastBlock.text && fullText.endsWith(lastBlock.text)) {
    const prefix = fullText.slice(0, fullText.length - lastBlock.text.length);
    const next = working.slice();
    // Earlier blocks together cover `prefix`; keep the first block for it and clear the
    // intermediate text blocks so no segment is rendered twice around the interleaved thinking.
    const firstIndex = indices[0];
    next[firstIndex] = { ...(next[firstIndex] as AssistantTextItem), text: prefix };
    for (let k = 1; k < indices.length - 1; k += 1) {
      const idx = indices[k];
      next[idx] = { ...(next[idx] as AssistantTextItem), text: "" };
    }
    return next;
  }
  // Fallback: keep the full canonical text in the first block and clear the rest (never duplicate).
  const next = working.slice();
  next[indices[0]] = { ...(next[indices[0]] as AssistantTextItem), text: fullText };
  for (let k = 1; k < indices.length; k += 1) {
    const idx = indices[k];
    next[idx] = { ...(next[idx] as AssistantTextItem), text: "" };
  }
  return next;
}

function findToolIndex(items: TimelineItem[], id: string): number {
  for (let i = items.length - 1; i >= 0; i -= 1) {
    const item = items[i];
    if (item.kind === "tool" && item.id === id) return i;
  }
  return -1;
}

// ---------------------------------------------------------------------------
// Settling / finalizing
// ---------------------------------------------------------------------------

function settleChildItems(items: SubagentChildItem[]): SubagentChildItem[] {
  let changed = false;
  const next = items.map((item) => {
    if (item.kind === "thinking") {
      if (!item.streaming) return item;
      changed = true;
      return { ...item, streaming: false };
    }
    if (item.kind === "tool") {
      if (!item.live) return item;
      changed = true;
      return { ...item, live: false };
    }
    return item;
  });
  return changed ? next : items;
}

function settleChildren(children: SubagentChildren): SubagentChildren {
  const items = settleChildItems(children.items);
  return items === children.items ? children : { ...children, items };
}

/**
 * Demote everything from previous runs to non-live / non-streaming. Called on `run_start` so new-run
 * thinking_delta / tool events can never merge into an older run's items (each run restarts the
 * agent loop's turn counter at 1).
 */
function settleItems(items: TimelineItem[]): TimelineItem[] {
  let changed = false;
  const next = items.map((item) => {
    if (item.kind === "thinking") {
      if (!item.live && !item.streaming) return item;
      changed = true;
      return { ...item, live: false, streaming: false };
    }
    if (item.kind === "tool") {
      const children = item.children ? settleChildren(item.children) : undefined;
      if (!item.live && children === item.children) return item;
      changed = true;
      return { ...item, live: false, children: children ?? item.children };
    }
    return item;
  });
  return changed ? next : items;
}

function finalizeChildItems(items: SubagentChildItem[], parentStatus?: ToolStatus): SubagentChildItem[] {
  let changed = false;
  const next = items.map((item) => {
    if (item.kind === "thinking") {
      if (!item.streaming) return item;
      changed = true;
      return { ...item, streaming: false };
    }
    if (item.kind === "tool" && item.status === "running" && parentStatus !== undefined) {
      changed = true;
      const status: ToolStatus = parentStatus === "error" ? "error" : "done";
      return { ...item, status };
    }
    return item;
  });
  return changed ? next : items;
}

function finalizeChildren(children: SubagentChildren, parentStatus?: ToolStatus): SubagentChildren {
  const items = finalizeChildItems(children.items, parentStatus);
  return items === children.items ? children : { ...children, items };
}

/** End all in-flight streaming markers (thinking panels, nested child thinking) when a run settles. */
function finalizeStreaming(items: TimelineItem[]): TimelineItem[] {
  let changed = false;
  const next = items.map((item) => {
    if (item.kind === "thinking" && item.streaming) {
      changed = true;
      return { ...item, streaming: false };
    }
    if (item.kind === "tool" && item.children) {
      const children = finalizeChildren(item.children);
      if (children !== item.children) {
        changed = true;
        return { ...item, children };
      }
    }
    return item;
  });
  return changed ? next : items;
}

// ---------------------------------------------------------------------------
// Top-level thinking helpers (scoped to the current run generation + turn)
// ---------------------------------------------------------------------------

/** End streaming on top-level thinking items of the current run (optionally scoped to one turn). */
function stopTurnThinking(items: TimelineItem[], turn: number, runId: number): TimelineItem[] {
  // Fast path (called for every text_delta): only the trailing text blocks of the current run +
  // turn (and at most a handful of current-run streaming thinking blocks) can be affected, so
  // walk backwards instead of mapping the entire (possibly very long) timeline on every token.
  let index = items.length - 1;
  while (index >= 0) {
    const item = items[index];
    if (item.kind === "assistant_text" && item.runId === runId && (item.turn ?? 0) === turn) {
      index -= 1;
      continue;
    }
    if (item.kind === "thinking" && item.streaming) {
      if (item.runId !== runId) return items;
      if (turn !== 0 && item.turn !== undefined && item.turn !== turn) {
        index -= 1;
        continue;
      }
      const next = items.slice();
      next[index] = { ...item, streaming: false };
      return next;
    }
    return items;
  }
  return items;
}

/** Place a new thinking item before any trailing assistant text of the same run + turn. */
function insertThinkingAtTurnStart(
  items: TimelineItem[],
  item: ThinkingItem,
  turn: number,
  runId?: number,
): TimelineItem[] {
  let index = items.length;
  while (index > 0) {
    const prev = items[index - 1];
    if (prev.kind === "assistant_text" && prev.turn === turn && prev.runId === runId) index -= 1;
    else break;
  }
  return [...items.slice(0, index), item, ...items.slice(index)];
}

function applyThinkingDelta(items: TimelineItem[], text: string, turn: number, runId: number): TimelineItem[] {
  for (let i = items.length - 1; i >= 0; i -= 1) {
    const item = items[i];
    if (item.kind === "thinking" && item.live && item.runId === runId && item.turn === turn) {
      const updated: ThinkingItem = { ...item, text: item.text + text, streaming: true };
      const next = items.slice();
      next[i] = updated;
      return next;
    }
  }
  const item: ThinkingItem = {
    kind: "thinking",
    id: nextId("thinking"),
    text,
    streaming: true,
    live: true,
    turn,
    runId,
  };
  return insertThinkingAtTurnStart(items, item, turn, runId);
}

function findLiveThinkingIndex(items: TimelineItem[], turn: number, runId: number): number {
  for (let i = items.length - 1; i >= 0; i -= 1) {
    const item = items[i];
    if (item.kind === "thinking" && item.live && item.runId === runId && item.turn === turn) return i;
  }
  return -1;
}

// ---------------------------------------------------------------------------
// Subagent child timeline helpers
// ---------------------------------------------------------------------------

function emptyChildren(agentName?: string, agentId?: string, startedAt?: number): SubagentChildren {
  return {
    items: [],
    ...(agentName ? { agentName } : {}),
    ...(agentId ? { agentId } : {}),
    ...(startedAt !== undefined ? { startedAt } : {}),
  };
}

const CHILD_EVENT_TYPES = new Set([
  "text_delta",
  "thinking_delta",
  "assistant_message",
  "tool_use_start",
  "tool_result",
]);

function stopChildThinkingStreaming(items: SubagentChildItem[]): SubagentChildItem[] {
  let changed = false;
  const next = items.map((item) => {
    if (item.kind !== "thinking" || !item.streaming) return item;
    changed = true;
    return { ...item, streaming: false };
  });
  return changed ? next : items;
}

function findChildToolIndex(items: SubagentChildItem[], id: string): number {
  for (let i = items.length - 1; i >= 0; i -= 1) {
    const item = items[i];
    if (item.kind === "tool" && item.id === id) return i;
  }
  return -1;
}

function alignChildTurnText(items: SubagentChildItem[], fullText: string, turn: number): SubagentChildItem[] {
  const indices: number[] = [];
  for (let i = 0; i < items.length; i += 1) {
    const item = items[i];
    if (item.kind === "text" && (item.turn ?? 0) === turn) indices.push(i);
  }
  if (indices.length === 0) {
    return [...items, { kind: "text", id: nextId("ctext"), text: fullText, turn }];
  }
  const blocks = indices.map((index) => items[index] as SubagentChildText);
  const combined = blocks.map((block) => block.text).join("");
  if (combined === fullText) return items;
  const next = items.slice();
  if (fullText.startsWith(combined)) {
    const tail = fullText.slice(combined.length);
    if (!tail) return items;
    const lastIndex = indices[indices.length - 1];
    const lastBlock = blocks[blocks.length - 1];
    next[lastIndex] = { ...lastBlock, text: lastBlock.text + tail };
    return next;
  }
  if (indices.length === 1) {
    next[indices[0]] = { ...blocks[0], text: fullText };
    return next;
  }
  const lastBlock = blocks[blocks.length - 1];
  if (lastBlock.text && fullText.endsWith(lastBlock.text)) {
    const prefix = fullText.slice(0, fullText.length - lastBlock.text.length);
    next[indices[0]] = { ...blocks[0], text: prefix };
    for (let k = 1; k < indices.length - 1; k += 1) {
      next[indices[k]] = { ...blocks[k], text: "" };
    }
    return next;
  }
  next[indices[0]] = { ...blocks[0], text: fullText };
  for (let k = 1; k < indices.length; k += 1) {
    next[indices[k]] = { ...blocks[k], text: "" };
  }
  return next;
}

/** Place a new child thinking item before any trailing child text of the same turn. */
function insertChildThinking(
  items: SubagentChildItem[],
  thinking: SubagentChildThinking,
  turn: number,
): SubagentChildItem[] {
  let index = items.length;
  while (index > 0) {
    const prev = items[index - 1];
    if (prev.kind === "text" && prev.turn === turn) index -= 1;
    else break;
  }
  return [...items.slice(0, index), thinking, ...items.slice(index)];
}

function applyChildEvent(children: SubagentChildren, inner: SubagentInnerEvent): SubagentChildren {
  switch (inner.type) {
    case "text_delta": {
      const text = typeof inner.text === "string" ? inner.text : "";
      if (!text) return children;
      const turn = turnKey(inner.turn);
      let items = children.items;
      let copied = false;
      for (let i = 0; i < items.length; i += 1) {
        const item = items[i];
        if (item.kind === "thinking" && item.streaming) {
          if (!copied) {
            items = items.slice();
            copied = true;
          }
          items[i] = { ...item, streaming: false };
        }
      }
      const last = items[items.length - 1];
      if (!copied) {
        items = items.slice();
        copied = true;
      }
      if (last && last.kind === "text" && last.turn === turn) {
        const updated: SubagentChildText = { ...last, text: last.text + text };
        items[items.length - 1] = updated;
      } else {
        items.push({ kind: "text", id: nextId("ctext"), text, turn });
      }
      return { ...children, items };
    }

    case "thinking_delta": {
      const text = typeof inner.text === "string" ? inner.text : "";
      if (!text) return children;
      const turn = turnKey(inner.turn);
      let matched = -1;
      for (let i = children.items.length - 1; i >= 0; i -= 1) {
        const item = children.items[i];
        if (item.kind === "tool") break;
        if (item.kind === "thinking" && item.turn === turn) {
          matched = i;
          break;
        }
      }
      if (matched >= 0) {
        let items = children.items;
        let copied = false;
        for (let i = 0; i < items.length; i += 1) {
          const item = items[i];
          if (i === matched && item.kind === "thinking") {
            if (!copied) {
              items = items.slice();
              copied = true;
            }
            items[i] = { ...item, text: item.text + text, streaming: true };
          } else if (item.kind === "thinking" && item.streaming) {
            if (!copied) {
              items = items.slice();
              copied = true;
            }
            items[i] = { ...item, streaming: false };
          }
        }
        return copied ? { ...children, items } : children;
      }
      const items = stopChildThinkingStreaming(children.items);
      const thinking: SubagentChildThinking = {
        kind: "thinking",
        id: nextId("cthinking"),
        text,
        turn,
        streaming: true,
      };
      return { ...children, items: insertChildThinking(items, thinking, turn) };
    }

    case "assistant_message": {
      // Non-streaming gateways deliver the child's text/thinking only in `assistant_message`.
      // Canonicalize any delta-built blocks instead of appending the full text a second time.
      const turn = turnKey(inner.turn);
      const text = typeof inner.text === "string" ? inner.text : "";
      const thinking = typeof inner.thinking === "string" ? inner.thinking : "";
      let items = stopChildThinkingStreaming(children.items);
      if (thinking.trim()) {
        let thinkingIndex = -1;
        for (let i = items.length - 1; i >= 0; i -= 1) {
          const item = items[i];
          if (item.kind === "thinking" && item.turn === turn) {
            thinkingIndex = i;
            break;
          }
        }
        if (thinkingIndex >= 0) {
          const prev = items[thinkingIndex] as SubagentChildThinking;
          if (prev.text !== thinking || prev.streaming) {
            items = items.slice();
            items[thinkingIndex] = { ...prev, text: thinking, streaming: false };
          }
        } else {
          const thinkingItem: SubagentChildThinking = {
            kind: "thinking",
            id: nextId("cthinking"),
            text: thinking,
            turn,
            streaming: false,
          };
          items = insertChildThinking(items, thinkingItem, turn);
        }
      }
      if (text) items = alignChildTurnText(items, text, turn);
      return items === children.items ? children : { ...children, items };
    }

    case "tool_use_start": {
      const id = typeof inner.id === "string" && inner.id ? inner.id : nextId("ctool");
      const rawName = typeof inner.name === "string" ? inner.name : "";
      const input = isRecord(inner.input) ? inner.input : {};
      const derived = summarizeInput(rawName || "tool", input) || undefined;
      const turn = turnKey(inner.turn);
      const items = [...stopChildThinkingStreaming(children.items)];
      const index = findChildToolIndex(items, id);
      if (index >= 0) {
        const prev = items[index] as ToolItem;
        items[index] = {
          ...prev,
          name: rawName || prev.name,
          input,
          summary: derived ?? prev.summary,
          status: "running",
          live: true,
          turn: prev.turn ?? turn,
        };
      } else {
        items.push({
          kind: "tool",
          id,
          name: rawName || "tool",
          input,
          summary: derived,
          status: "running",
          live: true,
          turn,
        });
      }
      return { ...children, items };
    }

    case "tool_result": {
      const id = typeof inner.id === "string" ? inner.id : "";
      const rawName = typeof inner.name === "string" ? inner.name : "";
      const isError = Boolean(inner.is_error);
      const status: ToolStatus = isError ? "error" : "done";
      const summaryText = typeof inner.summary === "string" ? inner.summary.trim() : "";
      const summary = summaryText || undefined;
      const content = inner.content == null ? undefined : toolResultText(inner.content);
      const durationMs =
        typeof inner.duration_ms === "number" && Number.isFinite(inner.duration_ms) ? inner.duration_ms : undefined;
      const turn = turnKey(inner.turn);
      const items = [...stopChildThinkingStreaming(children.items)];
      const index = id ? findChildToolIndex(items, id) : -1;
      if (index >= 0) {
        const prev = items[index] as ToolItem;
        const keepPrevName = prev.name && prev.name !== "tool";
        items[index] = {
          ...prev,
          name: keepPrevName ? prev.name : rawName || prev.name,
          summary: summary ?? prev.summary,
          content: content ?? prev.content,
          isError,
          durationMs: durationMs ?? prev.durationMs,
          status,
          live: true,
        };
      } else {
        items.push({
          kind: "tool",
          id: id || nextId("ctool"),
          name: rawName || "tool",
          input: {},
          summary,
          content,
          isError,
          durationMs,
          status,
          live: true,
          turn,
        });
      }
      return { ...children, items };
    }

    default:
      return children;
  }
}

// ---------------------------------------------------------------------------
// User bubble delivery helpers (optimistic bubbles ↔ server events)
// ---------------------------------------------------------------------------

interface DeliverUserOptions {
  clientId?: string;
  text?: string;
  /** True when the message was delivered through the inbox queue (badge 已送达). */
  viaQueue: boolean;
  /** Append a delivered bubble when no local optimistic bubble matches (user_message only). */
  appendIfMissing: boolean;
  /** Optional image attachments carried by the event (kept on restored / appended bubbles). */
  images?: string[];
}

/** Pull an optional `images: string[]` field off an SSE event without widening the typed union. */
function extractEventImages(event: unknown): string[] | undefined {
  if (!isRecord(event) || !Array.isArray(event.images)) return undefined;
  const images = event.images.filter((value): value is string => typeof value === "string" && value.length > 0);
  return images.length > 0 ? images : undefined;
}

function deliverUserBubble(items: TimelineItem[], opts: DeliverUserOptions): TimelineItem[] {
  const { clientId, text, viaQueue, appendIfMissing, images } = opts;
  const markDelivered = (index: number): TimelineItem[] => {
    const current = items[index] as UserItem;
    const queuedDelivery = viaQueue || Boolean(current.queuedDelivery);
    const needsImages = Boolean(images && images.length > 0 && !(current.images && current.images.length > 0));
    if (current.status === "delivered" && Boolean(current.queuedDelivery) === queuedDelivery && !needsImages)
      return items;
    const updated: UserItem = {
      ...current,
      status: "delivered",
      queuedDelivery,
      ...(needsImages && images ? { images } : {}),
    };
    return [...items.slice(0, index), updated, ...items.slice(index + 1)];
  };

  // 1. Exact match by client_id (pending or already delivered → idempotent).
  if (clientId) {
    const index = items.findIndex((item) => item.kind === "user" && item.clientId === clientId);
    if (index >= 0) return markDelivered(index);
  }
  if (text !== undefined) {
    // 2. Fallback: oldest pending optimistic bubble with the same text (FIFO). Each `user_message`
    // event is a distinct delivery, so an already-delivered bubble with the same text (e.g. an
    // earlier "继续") must never swallow a new one — only pending optimistic bubbles match here.
    const pending = items.findIndex(
      (item) => item.kind === "user" && item.status !== undefined && item.status !== "delivered" && item.text === text,
    );
    if (pending >= 0) return markDelivered(pending);
  }
  if (!appendIfMissing || !text?.trim()) return items;
  // 3. No local bubble (sent from another tab, or a queued message restored after a refresh):
  // append a delivered bubble, preserving any image attachments carried by the event.
  return [
    ...items,
    {
      kind: "user",
      id: nextId("user"),
      text,
      status: "delivered",
      queuedDelivery: viaQueue,
      ...(clientId ? { clientId } : {}),
      ...(images && images.length > 0 ? { images } : {}),
    },
  ];
}

// ---------------------------------------------------------------------------
// Event reducer
// ---------------------------------------------------------------------------

function applyEvent(state: RunState, event: SseEvent): RunState {
  switch (event.type) {
    case "run_start": {
      // A new run generation begins (user send, interrupt, queued continuation, auto-continue).
      // Keep the existing timeline; only demote previous runs' live markers and reset per-run state.
      const clientId = typeof event.client_id === "string" && event.client_id ? event.client_id : undefined;
      const viaQueue = event.trigger === "continuation" || event.trigger === "auto_continue";
      const images = extractEventImages(event);
      const delivered = clientId
        ? deliverUserBubble(state.items, { clientId, viaQueue, appendIfMissing: false, images })
        : state.items;
      return {
        ...state,
        runId: state.runId + 1,
        items: settleItems(delivered),
        phase: "thinking",
        runTurns: 0,
        deltaTurns: [],
        thinkingTurns: [],
        cancelledNoted: false,
      };
    }

    case "user_message": {
      const text = typeof event.text === "string" ? event.text : "";
      // Backend-generated auto-continue prompt is bookkeeping, never a user bubble (also a safety
      // net for older backends that still publish it as a `user_message` event).
      if (isContinuePromptText(text)) return state;
      const clientId = typeof event.client_id === "string" && event.client_id ? event.client_id : undefined;
      // Only inbox-queued deliveries (`source: "queued"`) earn the 已送达 badge; other sources
      // are ordinary delivered messages.
      const viaQueue = event.source === "queued";
      const images = extractEventImages(event);
      const items = deliverUserBubble(state.items, { clientId, text, viaQueue, appendIfMissing: true, images });
      return items === state.items ? state : { ...state, items };
    }

    case "tasks":
      // Task snapshots are handled by the chat page (subagent entries map), not the timeline reducer.
      return state;

    case "plan":
      // The main agent's numbered task plan is handled by ChatPage / SubagentBar, not the timeline.
      return state;

    case "session_meta":
      // Session title metadata is handled by ChatPage / AppStore, not the timeline reducer.
      return state;

    case "thinking_delta": {
      const text = typeof event.text === "string" ? event.text : "";
      if (!text) return state;
      const turn = turnKey(event.turn);
      const thinkingTurns = state.thinkingTurns.includes(turn) ? state.thinkingTurns : [...state.thinkingTurns, turn];
      const items = applyThinkingDelta(state.items, text, turn, state.runId);
      return { ...state, items, thinkingTurns, phase: "thinking" };
    }

    case "text_delta": {
      const text = typeof event.text === "string" ? event.text : "";
      if (!text) return state;
      const turn = turnKey(event.turn);
      const deltaTurns = state.deltaTurns.includes(turn) ? state.deltaTurns : [...state.deltaTurns, turn];
      const items = appendAssistantText(
        stopTurnThinking(state.items, turn, state.runId),
        text,
        false,
        turn,
        state.runId,
      );
      return { ...state, items, phase: "streaming", deltaTurns };
    }

    case "assistant_message": {
      const turn = turnKey(event.turn);
      const hadDelta = state.deltaTurns.includes(turn);
      const text = typeof event.text === "string" ? event.text : "";
      const thinking = typeof event.thinking === "string" ? event.thinking : "";
      const hasTools = Array.isArray(event.tool_uses) && event.tool_uses.length > 0;
      let items = state.items;
      let thinkingTurns = state.thinkingTurns;
      if (thinking.trim()) {
        const liveThinking = findLiveThinkingIndex(items, turn, state.runId);
        if (liveThinking >= 0) {
          // A resumed live stream may have delivered only the tail of the thinking deltas:
          // canonicalize the live block to the full text carried by assistant_message.
          const prev = items[liveThinking] as ThinkingItem;
          if (prev.text !== thinking) {
            const updated: ThinkingItem = { ...prev, text: thinking };
            items = [...items.slice(0, liveThinking), updated, ...items.slice(liveThinking + 1)];
          }
        } else if (!thinkingTurns.includes(turn)) {
          // Non-streaming gateway: full thinking arrives only on assistant_message — add it once.
          const item: ThinkingItem = {
            kind: "thinking",
            id: nextId("thinking"),
            text: thinking,
            streaming: false,
            live: true,
            turn,
            runId: state.runId,
          };
          items = insertThinkingAtTurnStart(items, item, turn, state.runId);
          thinkingTurns = [...thinkingTurns, turn];
        }
      }
      items = stopTurnThinking(items, turn, state.runId);
      if (text) {
        items = alignAssistantTurnText(items, text, turn, state.runId);
      }
      const usage = normalizeUsage(event.usage) ?? state.usage;
      let phase: Phase = state.phase;
      if (hasTools) phase = "thinking";
      else if (!hadDelta && text) phase = "streaming";
      return { ...state, items, thinkingTurns, usage, phase };
    }

    case "tool_use_start": {
      const id = typeof event.id === "string" && event.id ? event.id : nextId("tool");
      const rawName = typeof event.name === "string" ? event.name : "";
      const input = isRecord(event.input) ? event.input : {};
      const derived = summarizeInput(rawName || "tool", input);
      const turn = turnKey(event.turn);
      const items = [...stopTurnThinking(state.items, turn, state.runId)];
      const index = findToolIndex(items, id);
      if (index >= 0) {
        const prev = items[index] as ToolItem;
        const name = rawName || prev.name;
        const isAgent = name.toLowerCase() === "agent";
        const children = isAgent && !prev.children ? emptyChildren(undefined, undefined, Date.now()) : prev.children;
        items[index] = {
          ...prev,
          name,
          input,
          summary: derived || prev.summary,
          status: "running",
          live: true,
          turn: prev.turn ?? turn,
          children,
        };
      } else {
        const isAgent = rawName.toLowerCase() === "agent";
        items.push({
          kind: "tool",
          id,
          name: rawName || "tool",
          input,
          summary: derived || undefined,
          status: "running",
          live: true,
          turn,
          ...(isAgent ? { children: emptyChildren(undefined, undefined, Date.now()) } : {}),
        });
      }
      return { ...state, items, phase: "thinking" };
    }

    case "tool_result": {
      const now = Date.now();
      const id = typeof event.id === "string" ? event.id : "";
      const rawName = typeof event.name === "string" ? event.name : "";
      const isError = Boolean(event.is_error);
      const status: ToolStatus = isError ? "error" : "done";
      const summaryText = typeof event.summary === "string" ? event.summary.trim() : "";
      const summary = summaryText || undefined;
      const content = event.content == null ? undefined : toolResultText(event.content);
      const durationMs =
        typeof event.duration_ms === "number" && Number.isFinite(event.duration_ms) ? event.duration_ms : undefined;
      const items = [...(state.items as TimelineItem[])];
      const index = id ? findToolIndex(items, id) : -1;
      if (index >= 0) {
        const prev = items[index] as ToolItem;
        const keepPrevName = prev.name && prev.name !== "tool";
        const name = keepPrevName ? prev.name : rawName || prev.name;
        const isAgent = name.toLowerCase() === "agent" || Boolean(prev.children);
        const parsed = isAgent ? parseAgentResult(content ?? prev.content) : null;
        let children = prev.children;
        if (children) {
          const finalized = finalizeChildren(children, status);
          children = {
            ...finalized,
            agentId: finalized.agentId ?? parsed?.agentId,
            finishedAt: finalized.finishedAt ?? now,
          };
        } else if (isAgent) {
          children = emptyChildren(undefined, parsed?.agentId, undefined);
          children.finishedAt = now;
        }
        items[index] = {
          ...prev,
          name,
          summary: summary ?? prev.summary,
          content: content ?? prev.content,
          isError,
          durationMs: durationMs ?? parsed?.durationMs ?? prev.durationMs,
          status,
          live: true,
          children,
        };
      } else {
        const isAgent = rawName.toLowerCase() === "agent";
        const parsed = isAgent ? parseAgentResult(content) : null;
        items.push({
          kind: "tool",
          id: id || nextId("tool"),
          name: rawName || "tool",
          input: {},
          summary,
          content,
          isError,
          durationMs: durationMs ?? parsed?.durationMs,
          status,
          live: true,
          turn: turnKey(event.turn),
          ...(isAgent
            ? {
                children: {
                  ...emptyChildren(undefined, parsed?.agentId, undefined),
                  finishedAt: now,
                },
              }
            : {}),
        });
      }
      return { ...state, items, phase: "thinking" };
    }

    case "subagent_event": {
      const parentId =
        typeof event.parent_tool_use_id === "string" && event.parent_tool_use_id ? event.parent_tool_use_id : "";
      const inner = isRecord(event.event) ? (event.event as unknown as SubagentInnerEvent) : null;
      if (!parentId || !inner || typeof inner.type !== "string" || !CHILD_EVENT_TYPES.has(inner.type)) {
        return state;
      }
      if (
        (inner.type === "text_delta" || inner.type === "thinking_delta") &&
        (typeof inner.text !== "string" || !inner.text)
      ) {
        return state;
      }
      const now = Date.now();
      const agentName = typeof event.agent_name === "string" && event.agent_name ? event.agent_name : undefined;
      const agentId = typeof event.agent_id === "string" && event.agent_id ? event.agent_id : undefined;
      const index = findToolIndex(state.items, parentId);
      if (index >= 0) {
        const prev = state.items[index] as ToolItem;
        const base = prev.children ?? emptyChildren(undefined, undefined, now);
        const applied = applyChildEvent(base, inner);
        const needsMeta =
          (agentName !== undefined && agentName !== base.agentName) ||
          (agentId !== undefined && agentId !== base.agentId) ||
          base.startedAt === undefined;
        const nextChildren: SubagentChildren = needsMeta
          ? {
              ...applied,
              agentName: agentName ?? applied.agentName,
              agentId: agentId ?? applied.agentId,
              startedAt: applied.startedAt ?? now,
            }
          : applied;
        if (nextChildren === prev.children) return state;
        const items = state.items.slice();
        items[index] = { ...prev, children: nextChildren };
        return { ...state, items };
      }
      // Child frames may race the parent's `tool_use_start` inside the same run (parallel tool
      // batches); create the node by id so early events are kept. The chat page already drops
      // late frames for unknown parents while idle, so this placeholder is always run-scoped.
      const base = emptyChildren(agentName, agentId, now);
      const items = state.items.slice();
      items.push({
        kind: "tool",
        id: parentId,
        name: "agent",
        input: {},
        status: "running",
        live: true,
        children: applyChildEvent(base, inner),
      });
      return { ...state, items };
    }

    case "turn_done": {
      // `turn_done.usage` is the cumulative total across every model call of the run; keep the
      // latest single-call usage (from `assistant_message`) for the composer meter and store the
      // cumulative total separately in `runUsage`.
      const runUsage = normalizeUsage(event.usage) ?? state.runUsage;
      const usage = state.usage ?? runUsage;
      const runTurns =
        typeof event.turns === "number" && Number.isFinite(event.turns) ? Math.max(0, event.turns) : state.runTurns;
      return { ...state, items: finalizeStreaming(state.items), usage, runUsage, runTurns, phase: "thinking" };
    }

    case "error": {
      const raw = typeof event.message === "string" && event.message.trim() ? event.message.trim() : "发生未知错误";
      const cancelled = Boolean(event.cancelled) || CANCELLED_MESSAGE_RE.test(raw);
      const now = Date.now();
      const items = finalizeStreaming(state.items);
      // Informational backend notices (e.g. auto-continue limit paused) are published as `error`
      // events with `notice: true`; show them as a neutral timeline notice, not a red error bubble.
      if ((event as { notice?: unknown }).notice === true) {
        return {
          ...state,
          items: [...items, { kind: "notice", id: nextId("notice"), text: raw, severity: "info", createdAt: now }],
          phase: "idle",
        };
      }
      if (cancelled) {
        if (state.cancelledNoted) return { ...state, items, phase: "idle" };
        return {
          ...state,
          items: [...items, { kind: "notice", id: nextId("notice"), text: "已停止生成", createdAt: now }],
          phase: "idle",
          cancelledNoted: true,
        };
      }
      return {
        ...state,
        items: [...items, { kind: "error", id: nextId("error"), text: raw, createdAt: now }],
        phase: "idle",
      };
    }

    case "done": {
      let items = finalizeStreaming(state.items);
      let cancelledNoted = state.cancelledNoted;
      if (event.cancelled && !cancelledNoted) {
        items = [...items, { kind: "notice", id: nextId("notice"), text: "已停止生成", createdAt: Date.now() }];
        cancelledNoted = true;
      }
      const eventUsage = normalizeUsage(event.usage);
      const runUsage = eventUsage ?? state.runUsage;
      const turns =
        typeof event.turns === "number" && Number.isFinite(event.turns) ? Math.max(0, event.turns) : state.runTurns;
      const durationMs =
        typeof event.duration_ms === "number" && Number.isFinite(event.duration_ms) && event.duration_ms > 0
          ? event.duration_ms
          : undefined;
      if (
        !event.cancelled &&
        event.ok !== false &&
        eventUsage &&
        durationMs !== undefined &&
        (turns > 0 || (eventUsage.output_tokens ?? 0) > 0)
      ) {
        const id = `run-stats-${event.run_id ?? state.runId}`;
        if (!items.some((item) => item.kind === "run_stats" && item.id === id)) {
          const outputTokens = Math.max(0, eventUsage.output_tokens ?? 0);
          const inputTokens = Math.max(0, eventUsage.input_tokens ?? 0);
          items = [
            ...items,
            {
              kind: "run_stats",
              id,
              durationMs,
              turns,
              inputTokens,
              outputTokens,
              tokensPerSec: outputTokens / (durationMs / 1000),
              runId: state.runId,
              createdAt: Date.now(),
            },
          ];
        }
      }
      return { ...state, items, cancelledNoted, phase: "idle", runUsage, runTurns: turns };
    }

    case "reviewer_report": {
      // Automated SRC reviewer（审查者）interruption report; live-only + persisted separately,
      // so it is preserved across reconcile just like run_stats / errors / notices.
      const id =
        typeof event.report_id === "string" && event.report_id
          ? event.report_id
          : `reviewer-${typeof event.run_id === "string" && event.run_id ? event.run_id : state.runId}`;
      const items = finalizeStreaming(state.items);
      if (items.some((item) => item.kind === "reviewer_report" && item.id === id)) return state;
      const report = {
        kind: "reviewer_report" as const,
        id,
        reviewer: typeof event.reviewer === "string" && event.reviewer ? event.reviewer : "审查者",
        category: typeof event.category === "string" ? event.category : "",
        rule: typeof event.rule === "string" ? event.rule : "",
        toolName: typeof event.tool_name === "string" ? event.tool_name : "",
        detail: typeof event.detail === "string" ? event.detail : "",
        action: typeof event.action === "string" && event.action ? event.action : "interrupted",
        createdAt:
          typeof event.created_at_ms === "number" && Number.isFinite(event.created_at_ms)
            ? event.created_at_ms
            : Date.now(),
      };
      return { ...state, items: [...items, report], phase: "idle" };
    }

    case "reviewer_verdict": {
      // Hard block reviewed and dismissed as a false positive (non-blocking): show a neutral
      // timeline notice and keep the session running.
      const detail =
        typeof event.detail === "string" && event.detail.trim()
          ? event.detail.trim()
          : "审查者复核：判定非真实违规，会话继续";
      const item: TimelineItem = {
        kind: "notice",
        id: nextId("notice"),
        text: detail,
        severity: "info",
        createdAt: Date.now(),
      };
      return { ...state, items: [...state.items, item] };
    }

    case "model_anomaly_warning": {
      // Non-fatal guard notice: shown on the timeline, never drives `running` / `phase`.
      const severity = mapAnomalyNoticeSeverity(event.severity);
      const text =
        typeof event.message === "string" && event.message.trim()
          ? event.message.trim()
          : `模型异常提示${typeof event.category === "string" && event.category ? `（${event.category}）` : ""}`;
      const tooltip = anomalyNoticeTooltip(event);
      const item: TimelineItem = {
        kind: "notice",
        id: nextId("notice"),
        text,
        severity,
        ...(tooltip ? { tooltip } : {}),
        createdAt: Date.now(),
      };
      return { ...state, items: [...state.items, item] };
    }

    case "llm_retry":
      // Handled by ChatPage as a transient banner — never appended to the timeline.
      return state;

    case "permission_request":
    case "permission_resolved":
      // Interactive approval frames drive ChatPage's pending-permission cards, never the timeline.
      return state;

    default: {
      // Explicit `cancelled` event type from newer/alternate backends: show the stop notice,
      // never an error bubble.
      if ((event as { type?: unknown }).type === "cancelled") {
        const items = finalizeStreaming(state.items);
        if (state.cancelledNoted) return { ...state, items, phase: "idle" };
        return {
          ...state,
          items: [...items, { kind: "notice", id: nextId("notice"), text: "已停止生成", createdAt: Date.now() }],
          phase: "idle",
          cancelledNoted: true,
        };
      }
      // Unknown / future event types are ignored for forward compatibility.
      return state;
    }
  }
}

// ---------------------------------------------------------------------------
// Delta batching helpers
// ---------------------------------------------------------------------------

function eventText(event: SseEvent): string {
  if (event.type === "thinking_delta" || event.type === "text_delta") {
    return typeof event.text === "string" ? event.text : "";
  }
  if (
    event.type === "subagent_event" &&
    event.event &&
    (event.event.type === "thinking_delta" || event.event.type === "text_delta")
  ) {
    return typeof event.event.text === "string" ? event.event.text : "";
  }
  return "";
}

function deltaMergeKey(event: SseEvent): string | null {
  if (event.type === "thinking_delta" || event.type === "text_delta") {
    const runId = typeof event.run_id === "string" ? event.run_id : "";
    return `${event.type}:${runId}:${turnKey(event.turn)}`;
  }
  if (event.type === "subagent_event" && event.event) {
    const inner = event.event;
    if (inner.type === "thinking_delta" || inner.type === "text_delta") {
      const runId = typeof event.run_id === "string" ? event.run_id : "";
      const parentId = typeof event.parent_tool_use_id === "string" ? event.parent_tool_use_id : "";
      return `subagent:${runId}:${parentId}:${inner.type}:${turnKey(inner.turn)}`;
    }
  }
  return null;
}

function mergeDeltaEvent(prev: SseEvent, next: SseEvent): SseEvent {
  const text = eventText(prev) + eventText(next);
  if ((prev.type === "thinking_delta" || prev.type === "text_delta") && prev.type === next.type) {
    return { ...prev, text };
  }
  if (prev.type === "subagent_event" && next.type === "subagent_event" && prev.event && next.event) {
    return {
      ...prev,
      agent_name: next.agent_name ?? prev.agent_name,
      agent_id: next.agent_id ?? prev.agent_id,
      event: { ...prev.event, text } as SubagentInnerEvent,
    };
  }
  return next;
}

/** Coalesce adjacent same-target text/thinking deltas so a batch applies as one reducer step. */
export function coalesceDeltaEvents(events: SseEvent[]): SseEvent[] {
  if (events.length <= 1) return events;
  const out: SseEvent[] = [];
  for (const event of events) {
    const prev = out[out.length - 1];
    const key = deltaMergeKey(event);
    if (prev && key !== null && deltaMergeKey(prev) === key) {
      out[out.length - 1] = mergeDeltaEvent(prev, event);
    } else {
      out.push(event);
    }
  }
  return out;
}

/**
 * Keep local optimistic user bubbles (those with a `status`) that the authoritative history does
 * not contain yet — sending/queued messages, a delivered message whose transcript write has not
 * landed, or a failed send — in their original relative order after the history items. History
 * bubbles are matched FIFO by exact text, then by prefix (attachment messages append `[附件]`
 * notes to the stored text). Also keeps local `error` / `notice` items (never persisted to the
 * transcript) that were created after the last persisted history update.
 */
function mapAnomalyNoticeSeverity(raw: unknown): "info" | "warning" | "error" {
  const value = typeof raw === "string" ? raw.trim().toLowerCase() : "";
  if (value === "error" || value === "critical" || value === "high" || value === "severe") return "error";
  if (value === "warning" || value === "warn" || value === "medium") return "warning";
  return "info";
}

function anomalyNoticeTooltip(event: Extract<SseEvent, { type: "model_anomaly_warning" }>): string | undefined {
  const lines: string[] = [];
  if (typeof event.category === "string" && event.category.trim()) lines.push(`类别：${event.category.trim()}`);
  if (typeof event.observed_count === "number" && Number.isFinite(event.observed_count)) {
    const threshold =
      typeof event.threshold === "number" && Number.isFinite(event.threshold) ? ` / 阈值 ${event.threshold}` : "";
    lines.push(`触发次数：${event.observed_count}${threshold}`);
  } else if (typeof event.threshold === "number" && Number.isFinite(event.threshold)) {
    lines.push(`告警阈值：${event.threshold}`);
  }
  if (typeof event.tool_name === "string" && event.tool_name.trim()) lines.push(`工具：${event.tool_name.trim()}`);
  if (typeof event.turn === "number" && Number.isFinite(event.turn) && event.turn > 0)
    lines.push(`轮次：${event.turn}`);
  if (event.warning_injected === true) lines.push("已自动注入纠正提醒");
  return lines.length > 0 ? lines.join("\n") : undefined;
}

/** Tolerate clock rounding (history `updated_at` is in seconds) when filtering fresh local notices. */
const RECONCILE_NOTICE_SKEW_MS = 2000;

function mergeSubagentChildren(local?: SubagentChildren, history?: SubagentChildren): SubagentChildren | undefined {
  if (!local) return history;
  if (!history) return local;
  return {
    ...history,
    ...local,
    items: local.items.length > 0 ? local.items : history.items,
    agentId: local.agentId ?? history.agentId,
    agentName: local.agentName ?? history.agentName,
    startedAt: local.startedAt ?? history.startedAt,
    finishedAt: local.finishedAt ?? history.finishedAt,
  };
}

/** Preserve live tool progress (running status, nested subagent children) over a stale snapshot. */
function mergeLiveToolItem(historyItem: ToolItem, localItem: ToolItem): ToolItem {
  const hasHistoryResult = historyItem.content !== undefined || historyItem.isError === true;
  const children = mergeSubagentChildren(localItem.children, historyItem.children);
  const keepRunning = localItem.status === "running" && !hasHistoryResult;
  if (!keepRunning && children === historyItem.children) return historyItem;
  return {
    ...historyItem,
    ...(keepRunning
      ? {
          status: "running" as const,
          live: true,
          summary: historyItem.summary ?? localItem.summary,
          ...(localItem.turn !== undefined ? { turn: localItem.turn } : {}),
        }
      : {}),
    ...(children ? { children } : {}),
  };
}

function textOverlaps(text: string, candidates: string[]): boolean {
  if (!text) return true;
  return candidates.some((candidate) => textsCompatible(text, candidate));
}

/**
 * Tag the snapshot's trailing assistant text blocks with the live run/turn they represent.
 *
 * One turn can interleave text and thinking (`text A → thinking → text B`). Live deltas merge
 * that into a single text block, but the persisted history renders it as separate blocks split
 * by the thinking block. Every one of those blocks belongs to the live turn, so all of them are
 * tagged — not just the last. Otherwise a canonical `assistant_message` arriving after a
 * reconnect would only find `B`, replace it with the full `A + B`, and leave `A` in place.
 */
function tagReconciledAssistantText(items: TimelineItem[], state: RunState): TimelineItem[] {
  let liveBlock: AssistantTextItem | null = null;
  for (let i = state.items.length - 1; i >= 0; i -= 1) {
    const item = state.items[i];
    if (item.kind === "assistant_text" && item.runId === state.runId) {
      liveBlock = item;
      break;
    }
  }
  if (!liveBlock) return items;
  const index = findLastAssistantTextIndex(items);
  if (index < 0) return items;
  const candidate = items[index] as AssistantTextItem;
  if (candidate.runId !== undefined) return items;
  if (!textsCompatible(candidate.text, liveBlock.text)) return items;
  const lastTurn =
    liveBlock.turn ??
    (state.deltaTurns.length > 0 ? state.deltaTurns[state.deltaTurns.length - 1] : undefined) ??
    (state.thinkingTurns.length > 0 ? state.thinkingTurns[state.thinkingTurns.length - 1] : undefined);
  // Walk backwards over the snapshot collecting the text blocks of this turn: blocks separated
  // only by thinking whose running concatenation is still a prefix of the live turn text.
  const taggedIndices: number[] = [index];
  let joined = candidate.text;
  for (let i = index - 1; i >= 0; i -= 1) {
    const item = items[i];
    if (item.kind === "thinking") {
      // Thinking inside the turn; the live thinking (if streamed) is rendered before the text.
      if (taggedIndices.length > 0 && items[i + 1]?.kind === "assistant_text") continue;
      break;
    }
    if (item.kind !== "assistant_text" || item.runId !== undefined) break;
    const previous = items[i - 1];
    // A text block directly followed by another text block would have been merged by the history
    // loader, so `i` must be followed by thinking to belong to a split turn.
    if (previous === undefined || previous.kind !== "thinking") {
      // Leading text of the turn (text before the first thinking): accept if it completes the prefix.
      if (joined.length >= liveBlock.text.length) break;
    }
    const nextJoined = item.text + joined;
    if (!liveBlock.text.startsWith(nextJoined)) break;
    joined = nextJoined;
    taggedIndices.push(i);
    // Stop at the start of the turn: the block before the leading text is not text+thinking.
    if (previous === undefined || previous.kind !== "thinking") break;
  }
  const next = items.slice();
  for (const taggedIndex of taggedIndices) {
    next[taggedIndex] = {
      ...(next[taggedIndex] as AssistantTextItem),
      runId: state.runId,
      ...(lastTurn !== undefined ? { turn: lastTurn } : {}),
    };
  }
  return next;
}

function mergeReconciledItems(
  history: TimelineItem[],
  local: TimelineItem[],
  historyUpdatedAt?: number,
  runId?: number,
): TimelineItem[] {
  const historyUserIndices: number[] = [];
  for (let i = 0; i < history.length; i += 1) {
    const item = history[i];
    if (item.kind === "user" && item.status === undefined) historyUserIndices.push(i);
  }
  const used = new Set<number>();
  const pending: UserItem[] = [];
  for (const item of local) {
    if (item.kind !== "user" || item.status === undefined) continue;
    let matched = -1;
    for (const idx of historyUserIndices) {
      if (used.has(idx)) continue;
      if ((history[idx] as UserItem).text === item.text) {
        matched = idx;
        break;
      }
    }
    const trimmed = item.text.trim();
    if (matched < 0 && trimmed) {
      for (const idx of historyUserIndices) {
        if (used.has(idx)) continue;
        if ((history[idx] as UserItem).text.startsWith(trimmed)) {
          matched = idx;
          break;
        }
      }
    }
    if (matched < 0 && !trimmed) {
      // Attachment-only optimistic bubbles have empty text; the backend stores them as
      // `请查看附件…` (plus `[附件]` notes for non-inline files).
      for (const idx of historyUserIndices) {
        if (used.has(idx)) continue;
        if ((history[idx] as UserItem).text.trim().startsWith("请查看附件")) {
          matched = idx;
          break;
        }
      }
    }
    if (matched >= 0) used.add(matched);
    else pending.push(item);
  }

  // Preserve in-flight tool progress and background-subagent live children that the persisted
  // snapshot cannot carry (subagent_event is live-only and never replayed).
  const localTools = new Map<string, ToolItem>();
  for (const item of local) {
    if (item.kind === "tool") localTools.set(item.id, item);
  }
  const historyToolIds = new Set<string>();
  let mergedHistory = history;
  for (let i = 0; i < history.length; i += 1) {
    const item = history[i];
    if (item.kind !== "tool") continue;
    historyToolIds.add(item.id);
    const localTool = localTools.get(item.id);
    if (!localTool) continue;
    const merged = mergeLiveToolItem(item, localTool);
    if (merged === item) continue;
    if (mergedHistory === history) mergedHistory = history.slice();
    mergedHistory[i] = merged;
  }

  // Keep live streaming text/thinking and tools that are not in the snapshot yet.
  const historyAssistantTexts: string[] = [];
  const historyThinkingTexts: string[] = [];
  for (const item of history) {
    if (item.kind === "assistant_text") historyAssistantTexts.push(item.text);
    else if (item.kind === "thinking") historyThinkingTexts.push(item.text);
  }
  const extraLocal: TimelineItem[] = [];
  const hasRun = typeof runId === "number";
  for (const item of local) {
    if (item.kind === "tool") {
      if (historyToolIds.has(item.id)) continue;
      if (item.status === "running" || item.live === true || item.children) extraLocal.push(item);
      continue;
    }
    if (!hasRun) continue;
    if (item.kind === "assistant_text") {
      if (item.runId !== runId || !item.text) continue;
      if (textOverlaps(item.text, historyAssistantTexts)) continue;
      extraLocal.push(item);
    } else if (item.kind === "thinking") {
      if (item.runId !== runId || !item.text) continue;
      if (!item.live && !item.streaming) continue;
      if (textOverlaps(item.text, historyThinkingTexts)) continue;
      extraLocal.push(item);
    }
  }

  // Errors ("模型报错…") and stop notices ("已停止生成") are not written to the persisted
  // transcript. Preserve the ones that happened after the last persisted history write so an
  // SSE reconnect (which replaces the timeline with `history`) does not erase them.
  // Per-run performance summaries are also live-only and always stay attached to the timeline.
  const preserved: TimelineItem[] = [];
  for (const item of local) {
    if (item.kind === "run_stats" || item.kind === "reviewer_report") {
      preserved.push(item);
      continue;
    }
    if (item.kind !== "error" && item.kind !== "notice") continue;
    if (typeof historyUpdatedAt !== "number" || !Number.isFinite(historyUpdatedAt) || historyUpdatedAt <= 0) continue;
    const createdAt = typeof item.createdAt === "number" && Number.isFinite(item.createdAt) ? item.createdAt : 0;
    if (createdAt >= historyUpdatedAt - RECONCILE_NOTICE_SKEW_MS) preserved.push(item);
  }

  if (extraLocal.length === 0 && preserved.length === 0 && pending.length === 0) {
    return mergedHistory === history ? history : mergedHistory;
  }
  return [...mergedHistory, ...extraLocal, ...preserved, ...pending];
}

function applyEvents(state: RunState, events: SseEvent[]): RunState {
  let next = state;
  for (const event of coalesceDeltaEvents(events)) next = applyEvent(next, event);
  return next;
}

export function runReducer(state: RunState, action: RunAction): RunState {
  switch (action.type) {
    case "reset":
      return { ...initialRunState, items: action.items };
    case "reconcile": {
      // Authoritative server history after a resumed run / SSE reset settles; keep local
      // optimistic user bubbles, fresh non-persisted errors/stop notices, and live progress
      // (streaming text, running tools, background subagent children).
      const historyItems = tagReconciledAssistantText(action.items, state);
      return {
        ...state,
        items: mergeReconciledItems(historyItems, state.items, action.historyUpdatedAt, state.runId),
        phase: "idle",
        cancelledNoted: false,
        deltaTurns: [],
        thinkingTurns: [],
      };
    }
    case "send": {
      // Optimistic bubble only: run generation / phase are driven by the server's `run_start`.
      const intent = action.intent ?? "send";
      const images = Array.isArray(action.images) && action.images.length > 0 ? action.images : undefined;
      const item: UserItem = {
        kind: "user",
        id: nextId("user"),
        text: action.text,
        ...(action.clientId ? { clientId: action.clientId } : {}),
        status: intent === "send" ? "sending" : "queued",
        ...(intent === "interrupt" ? { queuedInterrupt: true } : {}),
        ...(images ? { images } : {}),
      };
      return { ...state, items: [...state.items, item] };
    }
    case "accepted": {
      const items = state.items;
      let index = -1;
      if (action.clientId) {
        index = items.findIndex((item) => item.kind === "user" && item.clientId === action.clientId);
      }
      if (index < 0 && !action.clientId) {
        // No client id echoed: target the newest optimistic bubble still awaiting delivery.
        for (let i = items.length - 1; i >= 0; i -= 1) {
          const item = items[i];
          if (item.kind !== "user" || item.status === undefined) continue;
          if (item.status === "sending" || (action.accepted === "started" && item.status === "queued")) {
            index = i;
            break;
          }
        }
      }
      if (index < 0) return state;
      const current = items[index] as UserItem;
      if (action.accepted === "queued") {
        if (current.status !== "sending") return state;
        const updated: UserItem = { ...current, status: "queued" };
        return { ...state, items: [...items.slice(0, index), updated, ...items.slice(index + 1)] };
      }
      // `started`: the server began the run immediately (idle session, or an interrupt replaced
      // the active run). Mark the bubble delivered right away so it never sticks at 发送中 when
      // the matching `run_start` event is missed (e.g. a live-only stream attached after it fired).
      if (current.status === "delivered") return state;
      if (current.status !== "sending" && current.status !== "queued") return state;
      const updated: UserItem = { ...current, status: "delivered", queuedDelivery: false };
      return { ...state, items: [...items.slice(0, index), updated, ...items.slice(index + 1)] };
    }
    case "fail": {
      let items = state.items;
      if (action.clientId) {
        const index = items.findIndex((item) => item.kind === "user" && item.clientId === action.clientId);
        if (index >= 0) {
          const current = items[index] as UserItem;
          if (current.status !== undefined && current.status !== "delivered" && current.status !== "failed") {
            items = [...items.slice(0, index), { ...current, status: "failed" }, ...items.slice(index + 1)];
          }
        }
      }
      // A failed POST (e.g. a queued message rejected) must not disturb an active run's phase.
      return {
        ...state,
        items: [...items, { kind: "error", id: nextId("error"), text: action.message, createdAt: Date.now() }],
      };
    }
    case "idle": {
      const items = finalizeStreaming(state.items);
      return state.phase === "idle" && items === state.items ? state : { ...state, items, phase: "idle" };
    }
    case "event":
      return applyEvent(state, action.event);
    case "events":
      return applyEvents(state, action.events);
    default:
      return state;
  }
}
