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
