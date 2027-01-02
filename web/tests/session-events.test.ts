// Tests for the React-free session event stream core (`createSessionEventStream`): backend
// restart, server-initiated reset, and reset-buffer overflow handling.
// Run from `web/`:
//   node --import ./tests/register.mjs --test tests/session-events.test.ts
import assert from "node:assert/strict";
import test from "node:test";
import {
  createSessionEventStream,
  type EventsConnectionState,
  type SessionEventStreamParams,
  type SessionResetInfo,
} from "@/hooks/use-session-events";
import type { SessionEventsOptions } from "@/lib/api";
import type { SseEvent } from "@/lib/types";

// Reconnect back-off is scheduled through `window.setTimeout`.
if (typeof globalThis.window === "undefined") Object.assign(globalThis, { window: globalThis });

const SESSION = "sess-1";
const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

async function waitFor(predicate: () => boolean, timeoutMs = 1500): Promise<void> {
  const startedAt = Date.now();
  while (!predicate()) {
    if (Date.now() - startedAt > timeoutMs) throw new Error("timed out waiting for condition");
    await sleep(5);
  }
}

/** A raw frame as it arrives from the wire (greetings are classified by the stream core). */
type WireFrame =
  | SseEvent
  | { type: "hello"; seq?: number; epoch?: string | null; last_seq?: number; reset?: boolean; skipped?: number };

/** One scripted connection; tests push frames into it and may close it like a server would. */
interface ScriptedConnection {
  /** Resume cursor the client asked for on this connection. */
  since: number | null;
  /** Epoch the client last saw (null on the very first connection). */
  epoch: string | null;
  send: (frame: WireFrame, seq?: number) => void;
  close: () => void;
}

type TransportScript = (connection: ScriptedConnection) => void;
type OpenTransport = SessionEventStreamParams["openSessionEvents"];

/** Scripted SSE transport: each connection is answered by `script(conn)` and stays open until closed. */
function scriptedTransport(): {
  connections: ScriptedConnection[];
  openSessionEvents: OpenTransport;
  script: TransportScript | null;
} {
  const connections: ScriptedConnection[] = [];
  const transport: {
    connections: ScriptedConnection[];
    openSessionEvents: OpenTransport;
    script: TransportScript | null;
  } = {
    connections,
    script: null,
    openSessionEvents: async (_sessionId: string, options: SessionEventsOptions) => {
      const { since, epoch, signal, onEvent, onOpen } = options;
      let closed = false;
      let resolveClosed: () => void = () => {};
      const closedPromise = new Promise<void>((resolve) => {
        resolveClosed = resolve;
      });
      const connection: ScriptedConnection = {
        since: since ?? null,
        epoch: epoch ?? null,
        send: (frame, seq) => {
          if (closed || signal?.aborted) return;
          onEvent(frame as SseEvent, seq ?? (typeof frame.seq === "number" ? frame.seq : null));
        },
        close: () => {
          if (closed) return;
          closed = true;
          resolveClosed();
        },
      };
      signal?.addEventListener("abort", () => connection.close(), { once: true });
      connections.push(connection);
      onOpen?.();
      transport.script?.(connection);
      await closedPromise;
    },
  };
  return transport;
}

interface Seen {
  events: SseEvent[];
  opens: number;
  resets: SessionResetInfo[];
  states: EventsConnectionState[];
}

interface StartOptions {
  initialSince?: number | null;
  onReset?: (info: SessionResetInfo) => Promise<boolean>;
}

/** Drive the stream core and collect what it forwards / reconciles. */
function start(
  transport: { openSessionEvents: OpenTransport },
  options: StartOptions = {},
): { seen: Seen; dispose: () => void } {
  const seen: Seen = { events: [], opens: 0, resets: [], states: [] };
  const dispose = createSessionEventStream({
    sessionId: SESSION,
    initialSince: options.initialSince ?? null,
    openSessionEvents: transport.openSessionEvents,
    setState: (state) => seen.states.push(state),
    onEvent: () => (event) => seen.events.push(event),
    onOpen: () => () => {
      seen.opens += 1;
    },
    onReset: () => async (info) => {
      seen.resets.push(info);
      return options.onReset ? options.onReset(info) : true;
    },
    onError: () => undefined,
  });
  return { seen, dispose };
}

test("backend restart: the new epoch forces a snapshot reconcile before the new log is replayed", async () => {
  const transport = scriptedTransport();
  // Old process: greeting + a run starts. New process: different epoch, `reset: true`, empty log.
  transport.script = (conn) => {
    if (conn.epoch === null) {
      conn.send({ type: "hello", epoch: "old-1", last_seq: 0 });
      conn.send({ type: "run_start", seq: 1, run_id: "r1" });
      return;
    }
    conn.send({ type: "hello", epoch: "new-2", last_seq: 0, reset: true });
  };
  const { seen, dispose } = start(transport);
  try {
    await sleep(30);
    assert.deepEqual(
      seen.events.map((event) => event.type),
      ["run_start"],
    );
    assert.equal(seen.resets.length, 0, "no reconcile during the first (old-process) connection");
    // The old process dies -> the client reconnects carrying the stale epoch (connection 2). The
    // server answers with the new epoch, so the stream restarts from seq 0 (connection 3) and
    // reconciles the session snapshot before the new log is replayed.
    transport.connections[0].close();
    await sleep(900); // back-off (600 ms) + reconnect
    assert.equal(transport.connections.length, 3);
    assert.equal(
      transport.connections[1].epoch,
      "old-1",
      "reconnect forwards the stale epoch so the server flags the reset",
    );
    assert.equal(transport.connections[2].since, 0, "the new-epoch log is replayed from the start");
    assert.equal(seen.resets.length, 1, "restart must reconcile the session snapshot via onReset");
    assert.equal(seen.resets[0].epoch, "new-2");
  } finally {
    dispose();
  }
});

test("first greeting with reset:true (server restarted before this page connected) reconciles too", async () => {
  const transport = scriptedTransport();
  transport.script = (conn) => conn.send({ type: "hello", epoch: "e9", last_seq: 4, reset: true });
  const { seen, dispose } = start(transport, { initialSince: 12 });
  try {
    await sleep(30);
    assert.equal(seen.resets.length, 1);
    assert.equal(seen.resets[0].lastSeq, 4);
  } finally {
    dispose();
  }
});

test("events buffered during a reconcile are applied after it and only above the greeting's last_seq", async () => {
  const transport = scriptedTransport();
  let release: () => void = () => {};
  const gate = new Promise<void>((resolve) => {
    release = resolve;
  });
  transport.script = (conn) => {
    if (conn.epoch === null) {
      conn.send({ type: "hello", epoch: "e1", last_seq: 0 });
      // Mid-stream reset: the server flags an unrecoverable gap.
      conn.send({ type: "hello", epoch: "e1", last_seq: 5, reset: true, skipped: 10 });
      conn.send({ type: "text_delta", seq: 4, text: "covered-by-snapshot", turn: 1 });
      conn.send({ type: "text_delta", seq: 6, text: "new", turn: 1 });
      return;
    }
    conn.send({ type: "hello", epoch: "e1", last_seq: 6 });
  };
  const { seen, dispose } = start(transport, {
    onReset: async () => {
      await gate;
      return true;
    },
  });
  try {
    await sleep(20);
    assert.equal(seen.events.length, 0, "events are held while the snapshot is in flight");
    release();
    await sleep(50);
    assert.deepEqual(
      seen.events.map((event) => ("text" in event ? event.text : event.type)),
      ["new"],
      "frames up to last_seq are covered by the snapshot; later ones are forwarded",
    );
  } finally {
    dispose();
  }
});

test("reset buffer overflow keeps control events (done / permission) instead of dropping them with the deltas", async () => {
  const transport = scriptedTransport();
  let release: () => void = () => {};
  const gate = new Promise<void>((resolve) => {
    release = resolve;
  });
  transport.script = (conn) => {
    if (conn.epoch !== null) {
      conn.send({ type: "hello", epoch: "e1", last_seq: 0 });
      return;
    }
    conn.send({ type: "hello", epoch: "e1", last_seq: 0 });
    conn.send({ type: "hello", epoch: "e1", last_seq: 0, reset: true, skipped: 10 });
  };
  const { seen, dispose } = start(transport, {
    onReset: async () => {
      await gate;
      return true;
    },
  });
  try {
    await sleep(20);
    const conn = transport.connections[0];
    // Far more than the 1000-event buffer, ending with the control events that must survive.
    for (let i = 1; i <= 2500; i += 1) conn.send({ type: "text_delta", seq: i, text: "x", turn: 1 });
    conn.send({ type: "done", seq: 2501, run_id: "r1" });
    conn.send({ type: "permission_request", seq: 2502, request_id: "p1" });
    release();
    await sleep(80);
    const types = seen.events.map((event) => event.type);
    assert.ok(types.includes("done"), `done must survive the overflow; got: ${[...new Set(types)].join(",")}`);
    assert.ok(types.includes("permission_request"), "permission_request must survive the overflow");
  } finally {
    dispose();
  }
});

test("overflow retry with a failed post-overflow snapshot replays from 0 instead of skipping dropped events", async () => {
  const transport = scriptedTransport();
  let resetCalls = 0;
  let releaseFirst: () => void = () => {};
  const firstGate = new Promise<void>((resolve) => {
    releaseFirst = resolve;
  });
  transport.script = (conn) => {
    if (conn.epoch === null) {
      conn.send({ type: "hello", epoch: "e1", last_seq: 0 });
      conn.send({ type: "hello", epoch: "e1", last_seq: 0, reset: true, skipped: 10 });
      return;
    }
    conn.send({ type: "hello", epoch: "e1", last_seq: 0 });
  };
  const { seen, dispose } = start(transport, {
    onReset: async () => {
      resetCalls += 1;
      if (resetCalls === 1) {
        await firstGate;
        return true;
      }
      return false;
    },
  });
  try {
    await sleep(20);
    const conn = transport.connections[0];
    for (let i = 1; i <= 1500; i += 1) conn.send({ type: "text_delta", seq: i, text: "x", turn: 1 });
    releaseFirst();
    await waitFor(() => resetCalls === 2);
    await sleep(20);
    assert.equal(seen.resets.length, 2, "a retry snapshot is requested after the overflow");
    conn.close();
    await waitFor(() => transport.connections.length === 2);
    assert.equal(
      transport.connections[1].since,
      0,
      "a failed post-overflow snapshot must not advance the cursor past uncovered events",
    );
  } finally {
    dispose();
  }
});

async function runLastPassOverflow(finalResult: boolean) {
  const transport = scriptedTransport();
  let releaseReset: (() => void) | null = null;
  let resetCalls = 0;
  const finalInfoRef: { current: SessionResetInfo | null } = { current: null };
  transport.script = (conn) => {
    if (conn.epoch === null) {
      conn.send({ type: "hello", epoch: "e1", last_seq: 0 });
      conn.send({ type: "hello", epoch: "e1", last_seq: 0, reset: true, skipped: 10 });
      return;
    }
    conn.send({ type: "hello", epoch: "e1", last_seq: 0 });
  };
  const { seen, dispose } = start(transport, {
    onReset: async (info) => {
      resetCalls += 1;
      if (resetCalls <= 3) {
        await new Promise<void>((resolve) => {
          releaseReset = resolve;
        });
        return true;
      }
      finalInfoRef.current = info;
      return finalResult;
    },
  });
  try {
    await sleep(20);
    const conn = transport.connections[0];
    let nextSeq = 1;
    for (let pass = 1; pass <= 3; pass += 1) {
      await waitFor(() => seen.resets.length === pass && releaseReset !== null);
      // 1100 events per pass overflow the 1000-event buffer but leave a tail shorter than the
      // old final-snapshot threshold, proving the last overflow pass always forces one.
      for (let i = 0; i < 1100; i += 1) {
        conn.send({ type: "text_delta", seq: nextSeq, text: "x", turn: 1 });
        nextSeq += 1;
      }
      const release = releaseReset as (() => void) | null;
      if (!release) throw new Error("reset gate missing");
      releaseReset = null;
      release();
    }
    await waitFor(() => seen.resets.length === 4);
    await waitFor(() => finalInfoRef.current !== null);
    await sleep(30);
    return { transport, seen, conn, finalInfo: finalInfoRef.current as SessionResetInfo | null, dispose };
  } catch (error) {
    dispose();
    throw error;
  }
}

test("last overflow pass forces a final snapshot after the buffered tail and advances only on success", async () => {
  const ok = await runLastPassOverflow(true);
  try {
    assert.equal(ok.seen.resets.length, 4, "the last overflow pass triggers an extra final snapshot");
    assert.equal(ok.finalInfo?.lastSeq, 3300, "the final snapshot covers through the last buffered seq");
    assert.equal(ok.seen.events.length, 0, "events covered by the successful final snapshot are dropped");
    ok.conn.close();
    await waitFor(() => ok.transport.connections.length === 2);
    assert.equal(ok.transport.connections[1].since, 3300, "the cursor advances only after the final snapshot succeeds");
  } finally {
    ok.dispose();
  }
});

test("failed final snapshot does not advance the cursor ahead of the replayed tail", async () => {
  const failed = await runLastPassOverflow(false);
  try {
    assert.equal(failed.seen.resets.length, 4, "the final snapshot is still attempted on the last overflow pass");
    assert.equal(failed.finalInfo?.lastSeq, 3300);
    const seqs = failed.seen.events.map((event) => event.seq);
    assert.equal(failed.seen.events.length, 99, "the uncovered 99-event tail is replayed, not skipped");
    assert.equal(seqs[0], 3202, "replay starts at the tail after the final overflow");
    assert.equal(seqs[seqs.length - 1], 3300);
  } finally {
    failed.dispose();
  }
});
