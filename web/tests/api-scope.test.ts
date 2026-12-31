// Ownership-scope query/body helpers and API request parameter tests.
// Run: cd web && npm test
import assert from "node:assert/strict";
import test from "node:test";
import {
  attachmentDownloadUrl,
  getAgentTranscript,
  getSession,
  listSessions,
  openSessionEvents,
  postMessage,
  uploadAttachment,
} from "@/lib/api";
import {
  appendScopeParams,
  cleanScopeId,
  isForbiddenScopeError,
  isStaleScopeError,
  sameScopeIdentity,
  scopeBody,
  scopeQueryString,
  scopeValues,
  withScopeQuery,
} from "@/lib/api-scope";
import { postBrowserTakeover, postBrowserViewAction, postBrowserViewInput } from "@/lib/browser-view";
import {
  fetchTaskOutput,
  stopTaskById,
  TaskApiError,
  taskScopeForTask,
  taskScopeKey,
  taskScopeQuery,
} from "@/lib/tasks";

interface FetchCall {
  url: string;
  init?: RequestInit;
}

function jsonResponse(payload: unknown, status = 200): Response {
  return new Response(JSON.stringify(payload), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

function stubFetch(handler: (url: string) => unknown, calls: FetchCall[]): void {
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    calls.push({ url, init });
    return jsonResponse(handler(url));
  }) as typeof fetch;
}

function parseUrl(raw: string): URL {
  return new URL(raw, "http://localhost");
}

function jsonBody(init: RequestInit | undefined): Record<string, unknown> {
  if (typeof init?.body !== "string") throw new Error("expected JSON string body");
  return JSON.parse(init.body) as Record<string, unknown>;
}

test("api-scope normalizes, trims and serializes project/session/unassigned values", () => {
  assert.equal(cleanScopeId("  p1  "), "p1");
  assert.equal(cleanScopeId("   "), null);
  assert.equal(cleanScopeId(null), null);
  assert.deepEqual(scopeValues({ projectId: " p1 ", sessionId: " s1 " }), {
    project_id: "p1",
    session_id: "s1",
  });
  assert.deepEqual(scopeValues({ projectId: "p1", unassigned: true }), { project_id: "p1" });
  assert.deepEqual(scopeValues({ unassigned: true }), { unassigned: "true" });
  assert.deepEqual(scopeValues({ sessionId: "s1", unassigned: true }), { session_id: "s1" });

  const params = new URLSearchParams();
  appendScopeParams(params, { projectId: "p1", sessionId: "s1" });
  assert.equal(params.get("project_id"), "p1");
  assert.equal(params.get("session_id"), "s1");
  assert.equal(scopeQueryString({ projectId: "p1", sessionId: "s1" }), "?project_id=p1&session_id=s1");
  assert.equal(scopeQueryString({}), "");
  assert.equal(withScopeQuery("/x?a=1", { projectId: "p1" }), "/x?a=1&project_id=p1");
  assert.equal(withScopeQuery("/x", { projectId: "p1" }), "/x?project_id=p1");
  assert.deepEqual(scopeBody({ projectId: "p1", sessionId: "s1", unassigned: true }), {
    project_id: "p1",
    session_id: "s1",
  });
});

test("stale scope detection only suppresses a 403 whose project/session scope changed", () => {
  const forbidden = { status: 403 };
  const badRequest = { status: 400 };
  assert.equal(isForbiddenScopeError(forbidden), true);
  assert.equal(isForbiddenScopeError(badRequest), false);
  assert.equal(sameScopeIdentity({ projectId: "p1" }, { projectId: " p1 " }), true);
  assert.equal(sameScopeIdentity({ projectId: "p1" }, { projectId: "p2" }), false);
  assert.equal(isStaleScopeError(forbidden, { projectId: "p1" }, { projectId: "p2" }), true);
  assert.equal(isStaleScopeError(forbidden, { projectId: "p1" }, { projectId: "p1" }), false);
  assert.equal(isStaleScopeError(badRequest, { projectId: "p1" }, { projectId: "p2" }), false);
  assert.equal(
    isStaleScopeError(forbidden, { projectId: "p1", sessionId: "s1" }, { projectId: "p2", sessionId: "s1" }),
    true,
  );
});

test("task scope uses project/session ids and falls back to unassigned=true", () => {
  assert.deepEqual(taskScopeForTask({ project_id: "p1", session_id: "s1" }), {
    project_id: "p1",
    session_id: "s1",
  });
  assert.deepEqual(taskScopeForTask({ project_id: "p1", session_id: null }), { project_id: "p1" });
  assert.deepEqual(taskScopeForTask({ project_id: null, session_id: "s1" }), { session_id: "s1" });
  assert.deepEqual(taskScopeForTask({ project_id: null, session_id: null }), { unassigned: true });
  assert.equal(taskScopeKey({ project_id: "p1", session_id: "s1" }), "p:p1|s:s1");
  assert.equal(taskScopeKey({ unassigned: true }), "unassigned");

  const q = taskScopeQuery({ project_id: "p1", session_id: "s1" });
  assert.equal(q.get("project_id"), "p1");
  assert.equal(q.get("session_id"), "s1");
  assert.equal(taskScopeQuery({ unassigned: true }).get("unassigned"), "true");
  assert.throws(() => taskScopeQuery({}), TaskApiError);
});

test("global task output/stop requests carry the required scope query", async () => {
  const originalFetch = globalThis.fetch;
  const calls: FetchCall[] = [];
  try {
    stubFetch(
      () => ({ ok: true, text: "", next_offset: 0, eof: true, status: "completed", was_running: false }),
      calls,
    );
    await fetchTaskOutput("t1", 42, { project_id: "p1", session_id: "s1" });
    const outputUrl = parseUrl(calls[0].url);
    assert.equal(outputUrl.pathname, "/api/tasks/t1/output");
    assert.equal(outputUrl.searchParams.get("project_id"), "p1");
    assert.equal(outputUrl.searchParams.get("session_id"), "s1");
    assert.equal(outputUrl.searchParams.get("offset"), "42");
    assert.equal(outputUrl.searchParams.has("unassigned"), false);

    await fetchTaskOutput("t2", 0, { unassigned: true });
    const unassignedUrl = parseUrl(calls[1].url);
    assert.equal(unassignedUrl.searchParams.get("unassigned"), "true");
    assert.equal(unassignedUrl.searchParams.has("project_id"), false);

    await stopTaskById("t3", { project_id: "p9" });
    const stopUrl = parseUrl(calls[2].url);
    assert.equal(calls[2].init?.method, "POST");
    assert.equal(stopUrl.pathname, "/api/tasks/t3/stop");
    assert.equal(stopUrl.searchParams.get("project_id"), "p9");

    await assert.rejects(() => fetchTaskOutput("t4", 0, {}), TaskApiError);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("session API helpers send optional project_id (and messages send it in query + body)", async () => {
  const originalFetch = globalThis.fetch;
  const calls: FetchCall[] = [];
  try {
    stubFetch((url) => {
      if (url.includes("/messages")) return { accepted: "started", session_id: "s1" };
      if (url.includes("/fork")) return { session_id: "s2", title: "branch", copied_messages: 1 };
      if (url.includes("/upload") || url.includes("/attachments")) return { id: "f1", filename: "a.txt" };
      if (url.includes("/transcript")) return { id: "a1", messages: [] };
      if (url.includes("/sessions?")) return { sessions: [] };
      if (url.includes("/rename")) return { ok: true, id: "s1", title: "T" };
      if (url.includes("/continue")) return { ok: true, session_id: "s1" };
      if (url.includes("/events")) return {};
      return { ok: true };
    }, calls);

    await listSessions("p1");
    const listUrl = parseUrl(calls[0].url);
    assert.equal(listUrl.searchParams.get("project_id"), "p1");
    assert.equal(listUrl.searchParams.has("session_id"), false);

    await listSessions("p1", { sessionId: "s1" });
    const scopedListUrl = parseUrl(calls[1].url);
    assert.equal(scopedListUrl.searchParams.get("project_id"), "p1");
    assert.equal(scopedListUrl.searchParams.get("session_id"), "s1");

    await getSession("s1", "p1");
    assert.equal(parseUrl(calls[2].url).pathname, "/api/sessions/s1");
    assert.equal(parseUrl(calls[2].url).searchParams.get("project_id"), "p1");

    await postMessage("s1", { content: "hi", projectId: "p1" });
    const msgUrl = parseUrl(calls[3].url);
    assert.equal(msgUrl.pathname, "/api/sessions/s1/messages");
    assert.equal(msgUrl.searchParams.get("project_id"), "p1");
    assert.equal(jsonBody(calls[3].init).project_id, "p1");

    await getAgentTranscript("a1", "s1", undefined, "p1");
    const transcriptUrl = parseUrl(calls[4].url);
    assert.equal(transcriptUrl.pathname, "/api/agents/a1/transcript");
    assert.equal(transcriptUrl.searchParams.get("session_id"), "s1");
    assert.equal(transcriptUrl.searchParams.get("project_id"), "p1");

    await uploadAttachment("s1", new Blob(["x"]), "a.txt", "text/plain", "p1");
    const uploadUrl = parseUrl(calls[5].url);
    assert.equal(uploadUrl.pathname, "/api/sessions/s1/attachments");
    assert.equal(uploadUrl.searchParams.get("project_id"), "p1");
    assert.equal(uploadUrl.searchParams.get("filename"), "a.txt");

    const download = attachmentDownloadUrl("s1", "f1", "p1");
    assert.equal(download, "/api/attachments/s1/f1?project_id=p1");

    await openSessionEvents("s1", { projectId: "p1", onEvent: () => {} });
    const eventsUrl = parseUrl(calls[6].url);
    assert.equal(eventsUrl.pathname, "/api/sessions/s1/events");
    assert.equal(eventsUrl.searchParams.get("project_id"), "p1");
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("browser takeover/input/action bodies include project_id", async () => {
  const originalFetch = globalThis.fetch;
  const calls: FetchCall[] = [];
  try {
    stubFetch((url) => {
      if (url.includes("/takeover")) return { ok: true, mode: "human", control_mode: "human" };
      if (url.includes("/input")) return { ok: true };
      return { ok: true, running: false };
    }, calls);

    await postBrowserTakeover({ session_id: "s1", project_id: "p1", mode: "human" });
    assert.deepEqual(jsonBody(calls[0].init), {
      mode: "human",
      session_id: "s1",
      project_id: "p1",
    });

    await postBrowserViewInput({ session_id: "s1", project_id: "p1", event: { kind: "text", text: "a" } });
    assert.equal(jsonBody(calls[1].init).project_id, "p1");

    await postBrowserViewAction({ session_id: "s1", project_id: "p1", action: "state" });
    assert.equal(jsonBody(calls[2].init).project_id, "p1");
  } finally {
    globalThis.fetch = originalFetch;
  }
});
