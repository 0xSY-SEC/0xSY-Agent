// Session commander-mode routing helper + API commander parsing tests.
// Run: cd web && npm test
import assert from "node:assert/strict";
import test from "node:test";
import { resolveSessionModeRedirect, sessionModePath } from "@/components/chat/chat-page-helpers";
import { getSession, listSessions, searchSessions } from "@/lib/api";

function jsonResponse(payload: unknown, status = 200): Response {
  return new Response(JSON.stringify(payload), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

test("sessionModePath maps backend commander flags and stays null while unknown", () => {
  assert.equal(sessionModePath(true), "/commander");
  assert.equal(sessionModePath(false), "/chat");
  assert.equal(sessionModePath(undefined), null);
  assert.equal(sessionModePath(null), null);
});

test("resolveSessionModeRedirect redirects mismatched routes preserving session/project query", () => {
  assert.equal(
    resolveSessionModeRedirect({
      routeCommander: true,
      sessionCommander: false,
      href: "http://localhost/commander?session=s1&project=p1",
    }),
    "/chat?session=s1&project=p1",
  );
  assert.equal(
    resolveSessionModeRedirect({
      routeCommander: false,
      sessionCommander: true,
      href: "http://localhost/chat/?session=s2&project=p2#top",
    }),
    "/commander?session=s2&project=p2#top",
  );
});

test("resolveSessionModeRedirect never acts on loading/unknown mode or matching routes", () => {
  for (const sessionCommander of [undefined, null]) {
    assert.equal(
      resolveSessionModeRedirect({
        routeCommander: true,
        sessionCommander,
        href: "http://localhost/commander?session=s1",
      }),
      null,
    );
  }
  assert.equal(
    resolveSessionModeRedirect({
      routeCommander: true,
      sessionCommander: true,
      href: "http://localhost/commander?session=s1",
    }),
    null,
  );
  assert.equal(
    resolveSessionModeRedirect({
      routeCommander: false,
      sessionCommander: false,
      href: "http://localhost/chat?session=s1",
    }),
    null,
  );
});

test("resolveSessionModeRedirect does not loop when the URL already targets the right route", () => {
  assert.equal(
    resolveSessionModeRedirect({
      routeCommander: false,
      sessionCommander: true,
      href: "http://localhost/commander?session=s1&project=p1",
    }),
    null,
  );
  assert.equal(
    resolveSessionModeRedirect({
      routeCommander: true,
      sessionCommander: false,
      href: "http://localhost/chat/?session=s1&project=p1",
    }),
    null,
  );
});

test("session API parsers keep explicit commander=false and commander=true", async () => {
  globalThis.fetch = (async (input: RequestInfo | URL) => {
    const url = String(input);
    if (url.startsWith("/api/sessions/search")) {
      return jsonResponse({
        results: [
          { id: "cmd", title: "指挥", snippet: "", updated_at: 2, match_count: 1, commander: true },
          { id: "normal", title: "普通", snippet: "", updated_at: 1, match_count: 1, commander: false },
        ],
      });
    }
    if (url.startsWith("/api/sessions/s1")) {
      return jsonResponse({
        id: "s1",
        title: "普通会话",
        updated_at: 1,
        messages: [],
        commander: false,
      });
    }
    if (url.startsWith("/api/sessions/s2")) {
      return jsonResponse({
        id: "s2",
        title: "指挥会话",
        updated_at: 1,
        messages: [],
        commander: true,
      });
    }
    return jsonResponse({
      sessions: [
        { id: "cmd", title: "指挥", updated_at: 2, message_count: 0, commander: true },
        { id: "normal", title: "普通", updated_at: 1, message_count: 0, commander: false },
      ],
    });
  }) as typeof fetch;

  const list = await listSessions("p1");
  assert.equal(list.find((s) => s.id === "cmd")?.commander, true);
  assert.equal(list.find((s) => s.id === "normal")?.commander, false);
  assert.equal((await getSession("s1")).commander, false);
  assert.equal((await getSession("s2")).commander, true);
  const results = await searchSessions("q", 10, undefined, "p1");
  assert.equal(results.find((r) => r.id === "cmd")?.commander, true);
  assert.equal(results.find((r) => r.id === "normal")?.commander, false);
});
