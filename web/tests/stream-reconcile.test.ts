// Reducer-level regression tests for `lib/stream.ts` reconcile alignment.
// Run: cd web && node --import ./tests/register.mjs --test tests/stream-reconcile.test.ts
import assert from "node:assert/strict";
import test from "node:test";
import { hasMainRunActivitySinceOpenSnapshot } from "@/components/chat/chat-page-helpers";
import { initialRunState, runReducer } from "@/lib/stream";
import type { AssistantTextItem, TimelineItem } from "@/lib/types";

const textBlocks = (items: TimelineItem[]): AssistantTextItem[] =>
  items.filter((item): item is AssistantTextItem => item.kind === "assistant_text");

/** A persisted turn rendered by `historyToTimeline`: `text A`, `thinking`, `text B` as separate items. */
function snapshotWithInterleavedThinking(): TimelineItem[] {
  return [
    { kind: "assistant_text", id: "h-text-1", text: "A", sourceMessageIndex: 0 },
    { kind: "thinking", id: "h-thinking-1", text: "…", live: false, sourceMessageIndex: 0 },
    { kind: "assistant_text", id: "h-text-2", text: "B", sourceMessageIndex: 0 },
  ];
}

test("interleaved text/thinking turn: canonical assistant_message after a reconcile does not duplicate text A", () => {
  // Live stream before the reconnect: text A → thinking → text B. Deltas of one turn merge into a
  // single live text block (thinking is rendered ahead of it), so the live timeline is `AB`.
  let state = runReducer(initialRunState, { type: "reset", items: [] });
  state = runReducer(state, { type: "event", event: { type: "run_start" } });
  state = runReducer(state, { type: "event", event: { type: "text_delta", text: "A", turn: 1 } });
  state = runReducer(state, { type: "event", event: { type: "thinking_delta", text: "…", turn: 1 } });
  state = runReducer(state, { type: "event", event: { type: "text_delta", text: "B", turn: 1 } });
  assert.deepEqual(
    textBlocks(state.items).map((block) => block.text),
    ["AB"],
    "live deltas of one turn are a single merged block",
  );

  // Reconnect: the persisted history splits the same turn into `A`, thinking, `B` (no runId/turn).
  state = runReducer(state, { type: "reconcile", items: snapshotWithInterleavedThinking() });

  // The canonical full turn text arrives afterwards.
  state = runReducer(state, { type: "event", event: { type: "assistant_message", text: "AB", turn: 1 } });

  const blocks = textBlocks(state.items);
  const rendered = blocks.map((block) => block.text).join("");
  assert.equal(rendered, "AB", `text must appear exactly once, got: ${JSON.stringify(blocks.map((b) => b.text))}`);
});

test("reconcile tags every text block of the live turn so a later delta continues the last block", () => {
  let state = runReducer(initialRunState, { type: "reset", items: [] });
  state = runReducer(state, { type: "event", event: { type: "run_start" } });
  state = runReducer(state, { type: "event", event: { type: "text_delta", text: "A", turn: 1 } });
  state = runReducer(state, { type: "event", event: { type: "thinking_delta", text: "…", turn: 1 } });
  state = runReducer(state, { type: "event", event: { type: "text_delta", text: "B", turn: 1 } });

  state = runReducer(state, { type: "reconcile", items: snapshotWithInterleavedThinking() });
  state = runReducer(state, { type: "event", event: { type: "text_delta", text: "C", turn: 1 } });

  const blocks = textBlocks(state.items);
  assert.deepEqual(
    blocks.map((block) => block.text),
    ["A", "BC"],
    "the new delta extends B (same live turn) instead of opening a third block",
  );
});

test("reconcile never tags history text from an earlier turn", () => {
  // Run 1 turn 1 finished ("done"), run 2 turn 1 is streaming text B.
  let state = runReducer(initialRunState, { type: "reset", items: [] });
  state = runReducer(state, { type: "event", event: { type: "run_start" } });
  state = runReducer(state, { type: "event", event: { type: "text_delta", text: "earlier", turn: 1 } });
  state = runReducer(state, { type: "event", event: { type: "done" } });
  state = runReducer(state, { type: "event", event: { type: "run_start" } });
  state = runReducer(state, { type: "event", event: { type: "text_delta", text: "B", turn: 1 } });

  const history: TimelineItem[] = [
    { kind: "assistant_text", id: "h-text-0", text: "earlier", sourceMessageIndex: 0 },
    { kind: "assistant_text", id: "h-text-1", text: "B", sourceMessageIndex: 1 },
  ];
  state = runReducer(state, { type: "reconcile", items: history });
  state = runReducer(state, { type: "event", event: { type: "assistant_message", text: "B", turn: 1 } });

  const blocks = textBlocks(state.items);
  assert.deepEqual(
    blocks.map((block) => block.text),
    ["earlier", "B"],
  );
});

test("open snapshot request: a new run started while the request was in flight blocks the idle snapshot", () => {
  // Reconnect while run A is running. While getSession is in flight, A finishes (`done`) and a
  // new run B starts (`run_start`): both bump the revision and switch currentRunId. The stale
  // `running:false` snapshot must not clear B's live run state.
  const whileRunA = { eventRevision: 4, running: true, stopping: false, currentRunId: "run-a" };
  const runBStarted = { eventRevision: 6, running: true, stopping: false, currentRunId: "run-b" };
  assert.equal(hasMainRunActivitySinceOpenSnapshot(whileRunA, runBStarted), true);

  // Idle at request time, the POST-accepted path marks the session running before `run_start`
  // arrives (same revision, currentRunId still null): still a newer live run state.
  const idleAtRequest = { eventRevision: 4, running: false, stopping: false, currentRunId: null };
  assert.equal(
    hasMainRunActivitySinceOpenSnapshot(idleAtRequest, {
      eventRevision: 4,
      running: true,
      stopping: false,
      currentRunId: null,
    }),
    true,
  );

  // No main-run activity since the request: an authoritative idle snapshot may clear stale state.
  assert.equal(
    hasMainRunActivitySinceOpenSnapshot(idleAtRequest, {
      eventRevision: 4,
      running: false,
      stopping: false,
      currentRunId: null,
    }),
    false,
  );
});

test("send while the server has started a run: the second bubble is queued, not a second send", () => {
  // First message: POST answered `accepted: "started"` (the hook marks the session running before
  // `run_start` arrives). A second message typed in that window must be judged "queued".
  let state = runReducer(initialRunState, { type: "reset", items: [] });
  state = runReducer(state, { type: "send", text: "第一条", clientId: "c1", intent: "send" });
  state = runReducer(state, { type: "accepted", clientId: "c1", accepted: "started" });
  state = runReducer(state, { type: "send", text: "第一条", clientId: "c2", intent: "queue" });
  state = runReducer(state, { type: "accepted", clientId: "c2", accepted: "queued" });

  const bubbles = state.items.filter((item) => item.kind === "user");
  assert.deepEqual(
    bubbles.map((bubble) => [bubble.clientId, bubble.status]),
    [
      ["c1", "delivered"],
      ["c2", "queued"],
    ],
    "identical text never mixes up the two bubbles' delivery state (matched by clientId)",
  );
});
