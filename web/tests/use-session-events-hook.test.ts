// Hook-level regression test for `useSessionEvents`: switching sessions or unmounting must abort
// the previous session's event stream (the effect must return `createSessionEventStream`'s disposer).
// Run: cd web && npm test
import assert from "node:assert/strict";
import test from "node:test";
import * as React from "react";
import { useSessionEvents } from "@/hooks/use-session-events";
import { installDomShim } from "./dom-shim";

installDomShim();
const { createRoot } = await import("react-dom/client");

interface FetchCall {
  url: string;
  signal: AbortSignal | null;
}

/** Mock `fetch` with a never-ending SSE response; records each request + its abort signal. */
function installFetchRecorder(): FetchCall[] {
  const calls: FetchCall[] = [];
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
    const signal = init?.signal ?? null;
    calls.push({ url, signal });
    const encoder = new TextEncoder();
    const body = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(encoder.encode('data: {"type":"hello","epoch":"e1","last_seq":0}\n\n'));
        signal?.addEventListener(
          "abort",
          () => {
            try {
              controller.error(new DOMException("Aborted", "AbortError"));
            } catch {
              // Stream already closed.
            }
          },
          { once: true },
        );
      },
    });
    return new Response(body, { status: 200, headers: { "Content-Type": "text/event-stream" } });
  }) as typeof fetch;
  return calls;
}

function Harness({ sessionId }: { sessionId: string | null }) {
  useSessionEvents({ sessionId, initialSince: null, onEvent: () => {} });
  return React.createElement("div", null, sessionId ?? "draft");
}

async function mountHarness(sessionId: string | null) {
  const container = document.createElement("div");
  document.body.appendChild(container);
  const root = createRoot(container);
  await React.act(async () => {
    root.render(React.createElement(Harness, { sessionId }));
  });
  return {
    rerender: async (next: string | null) => {
      await React.act(async () => {
        root.render(React.createElement(Harness, { sessionId: next }));
      });
    },
    unmount: async () => {
      await React.act(async () => {
        root.unmount();
      });
    },
  };
}

test("useSessionEvents aborts the old stream when switching sessions and on unmount", async () => {
  const calls = installFetchRecorder();
  const view = await mountHarness("sess-A");
  assert.equal(calls.length, 1, "mount opens one stream");
  assert.match(calls[0].url, /\/api\/sessions\/sess-A\/events/);
  assert.equal(calls[0].signal?.aborted, false, "initial stream is live");

  await view.rerender("sess-B");
  assert.equal(calls[0].signal?.aborted, true, "old session stream must be aborted on session switch");
  assert.equal(calls.length, 2, "new session opens exactly one stream");
  assert.match(calls[1].url, /\/api\/sessions\/sess-B\/events/);
  assert.equal(calls[1].signal?.aborted, false, "new session stream stays live");

  await view.unmount();
  assert.equal(calls[1].signal?.aborted, true, "stream must be aborted on unmount");
});

test("useSessionEvents aborts the stream when switching back to a draft (no session)", async () => {
  const calls = installFetchRecorder();
  const view = await mountHarness("sess-A");
  assert.equal(calls.length, 1);
  await view.rerender(null);
  assert.equal(calls[0].signal?.aborted, true, "draft switch aborts the open stream");
  assert.equal(calls.length, 1, "draft does not open another stream");
  await view.unmount();
});
