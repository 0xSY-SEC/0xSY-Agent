// MCP config redaction / secret patch semantics / access-token error tests.
// Run: cd web && npm test
import assert from "node:assert/strict";
import test from "node:test";
import { ApiError } from "@/lib/api";
import {
  buildMcpSecretCreate,
  buildMcpSecretPatch,
  createMcpServer,
  formatMcpError,
  getMcpServerConfig,
  isMcpAccessTokenRequiredError,
  mcpSecretRowsError,
  normalizeMcpSecretStatuses,
  normalizeMcpStoredConfig,
  reconnectMcpServer,
  secretRowsFromStatuses,
  updateMcpServer,
} from "@/lib/mcp-admin";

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

function stubFetch(payload: unknown, calls: FetchCall[], status = 200): void {
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    calls.push({ url: String(input), init });
    return jsonResponse(payload, status);
  }) as typeof fetch;
}

function jsonBody(init: RequestInit | undefined): Record<string, unknown> {
  if (typeof init?.body !== "string") throw new Error("expected JSON string body");
  return JSON.parse(init.body) as Record<string, unknown>;
}

test("redacted env/headers arrays normalize to sorted status lists without secret values", () => {
  assert.deepEqual(
    normalizeMcpSecretStatuses([
      { name: "Z_TOKEN", is_set: true },
      { name: "A_KEY", is_set: false },
      { name: "A_KEY", is_set: true },
    ]),
    [
      { name: "A_KEY", is_set: true },
      { name: "Z_TOKEN", is_set: true },
    ],
  );
  // Legacy object maps are tolerated but only the key + set flag are kept.
  assert.deepEqual(normalizeMcpSecretStatuses({ B: "secret-value", A: "" }), [
    { name: "A", is_set: false },
    { name: "B", is_set: true },
  ]);

  const config = normalizeMcpStoredConfig(
    {
      name: "remote",
      transport: "streamable-http",
      url: "https://example.com/mcp",
      cwd: " /work/dir ",
      headers: [{ name: "Authorization", is_set: true }],
      env: [{ name: "TOP_SECRET", is_set: true }],
      disabled: false,
    },
    "remote",
  );
  assert.equal(config.cwd, "/work/dir");
  assert.deepEqual(config.env, [{ name: "TOP_SECRET", is_set: true }]);
  assert.deepEqual(config.headers, [{ name: "Authorization", is_set: true }]);
  assert.equal(JSON.stringify(config).includes("secret-value"), false);
  assert.deepEqual(secretRowsFromStatuses(config.env), [{ key: "TOP_SECRET", value: "", existing: true, isSet: true }]);
});

test("getMcpServerConfig reads redacted status arrays and cwd, never exposing secret values", async () => {
  const originalFetch = globalThis.fetch;
  const calls: FetchCall[] = [];
  const secret = "super-secret-token-value";
  try {
    stubFetch(
      {
        ok: true,
        name: "remote",
        scope: "user",
        config: {
          name: "remote",
          transport: "streamable-http",
          url: "https://example.com/mcp",
          cwd: "/srv/mcp",
          args: [],
          env: [{ name: "API_TOKEN", is_set: true }],
          headers: [{ name: "Authorization", is_set: true }],
          disabled: false,
        },
        server: null,
      },
      calls,
    );
    const detail = await getMcpServerConfig("remote");
    assert.equal(calls[0].url, "/api/mcp/servers/remote");
    assert.equal(detail.config.cwd, "/srv/mcp");
    assert.deepEqual(detail.config.env, [{ name: "API_TOKEN", is_set: true }]);
    assert.deepEqual(detail.config.headers, [{ name: "Authorization", is_set: true }]);
    assert.equal(JSON.stringify(detail).includes(secret), false);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("secret row helpers implement keep/set/delete/clear-all PATCH semantics", () => {
  const original = [
    { name: "KEEP", is_set: true },
    { name: "CHANGE", is_set: true },
    { name: "DELETE", is_set: true },
  ];
  assert.equal(mcpSecretRowsError([{ key: "", value: "v" }]), "存在未填写键名的行");
  assert.equal(mcpSecretRowsError([{ key: " ", value: "" }]), null);

  assert.deepEqual(
    buildMcpSecretCreate([
      { key: " A ", value: "1" },
      { key: "B", value: "" },
      { key: "", value: "x" },
    ]),
    {
      A: "1",
    },
  );
  assert.equal(buildMcpSecretCreate([{ key: "A", value: "" }]), undefined);

  // Untouched rows only: no change -> omit the field entirely.
  assert.equal(
    buildMcpSecretPatch(original, [
      { key: "KEEP", value: "", existing: true, isSet: true },
      { key: "CHANGE", value: "", existing: true, isSet: true },
      { key: "DELETE", value: "", existing: true, isSet: true },
    ]),
    undefined,
  );

  // Untouched existing rows submit "" (keep stored value), edits submit the new value,
  // deletions submit null, and new rows submit their value.
  assert.deepEqual(
    buildMcpSecretPatch(original, [
      { key: "KEEP", value: "", existing: true, isSet: true },
      { key: "CHANGE", value: "new-value", existing: true, isSet: true },
      { key: "NEW", value: "added" },
    ]),
    { DELETE: null, KEEP: "", CHANGE: "new-value", NEW: "added" },
  );

  // Deleting every entry sends null for the whole field (clear all).
  assert.equal(buildMcpSecretPatch(original, []), null);

  // Adding to an originally empty map sends only the new key.
  assert.deepEqual(buildMcpSecretPatch([], [{ key: "NEW", value: "added" }]), { NEW: "added" });
  assert.equal(buildMcpSecretPatch([], [{ key: "NEW", value: "" }]), undefined);
});

test("MCP create/update payloads carry the documented object shapes and cwd", async () => {
  const originalFetch = globalThis.fetch;
  const calls: FetchCall[] = [];
  try {
    stubFetch({ ok: true, server: { name: "srv", transport: "stdio", enabled: true, status: "disconnected" } }, calls);
    await createMcpServer({
      name: "srv",
      transport: "stdio",
      command: "npx",
      args: ["-y", "pkg"],
      cwd: "/work",
      env: { API_TOKEN: "value" },
      disabled: false,
    });
    assert.equal(calls[0].url, "/api/mcp/servers");
    assert.equal(calls[0].init?.method, "POST");
    assert.deepEqual(jsonBody(calls[0].init), {
      name: "srv",
      transport: "stdio",
      command: "npx",
      args: ["-y", "pkg"],
      cwd: "/work",
      env: { API_TOKEN: "value" },
      disabled: false,
    });

    await updateMcpServer("srv", {
      cwd: null,
      env: { KEEP: "", CHANGE: "new", DELETE: null },
      headers: { AUTH: "Bearer token", OLD: null },
    });
    assert.equal(calls[1].url, "/api/mcp/servers/srv");
    assert.equal(calls[1].init?.method, "PATCH");
    assert.deepEqual(jsonBody(calls[1].init), {
      cwd: null,
      env: { KEEP: "", CHANGE: "new", DELETE: null },
      headers: { AUTH: "Bearer token", OLD: null },
    });
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("MCP access-token 403 surfaces the backend reason and configuration guidance", async () => {
  const originalFetch = globalThis.fetch;
  const calls: FetchCall[] = [];
  const backendReason =
    "MCP 管理接口需要访问令牌，但平台尚未配置访问令牌；请先配置访问令牌（OXSY_WEB_TOKEN 或 <OXSY_HOME>/web-token）后再调用";
  try {
    stubFetch({ error: backendReason }, calls, 403);
    await assert.rejects(
      () => reconnectMcpServer("srv"),
      (error: unknown) => {
        assert.ok(error instanceof ApiError);
        assert.equal(error.status, 403);
        assert.equal(error.message, backendReason);
        assert.equal(isMcpAccessTokenRequiredError(error), true);
        assert.equal(formatMcpError(error), backendReason);
        return true;
      },
    );
    await assert.rejects(() => createMcpServer({ name: "srv", command: "x" }), /平台尚未配置访问令牌/);
  } finally {
    globalThis.fetch = originalFetch;
  }

  const shortForbidden = new ApiError(403, "forbidden");
  assert.equal(isMcpAccessTokenRequiredError(shortForbidden), true);
  assert.match(formatMcpError(shortForbidden), /访问令牌/);
  assert.doesNotMatch(formatMcpError(shortForbidden), /OXSY_WEB_TOKEN|web-token/);
  assert.equal(formatMcpError(new ApiError(409, "conflict")), "conflict");
});
