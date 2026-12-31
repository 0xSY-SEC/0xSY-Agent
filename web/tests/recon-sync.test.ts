// 0xSY Recon sync helpers, API request construction and recon_base_url config tests.
// Run: cd web && npm test
import assert from "node:assert/strict";
import test from "node:test";
import { buildConfigPatch, draftFromConfig, isDraftDirty, validateDraft } from "@/components/settings/draft";
import { ApiError, listReconProjects, syncProjectRecon } from "@/lib/api";
import { normalizeAppConfig, sanitizeConfigPatch } from "@/lib/config-api";
import {
  buildReconSyncBody,
  DEFAULT_RECON_BASE_URL,
  normalizeReconProjects,
  normalizeReconSyncResult,
  reconSyncSummary,
  reconSyncSummaryText,
  validateReconBaseUrl,
  validateReconSyncRequest,
} from "@/lib/recon";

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

function stubFetchQueue(responses: Array<{ status?: number; body: unknown }>, calls: FetchCall[]): void {
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    calls.push({ url: String(input), init });
    const next = responses.shift();
    if (!next) throw new Error("unexpected fetch call");
    return jsonResponse(next.body, next.status ?? 200);
  }) as typeof fetch;
}

function parseBody(init: RequestInit | undefined): Record<string, unknown> {
  if (typeof init?.body !== "string") throw new Error("expected JSON string body");
  return JSON.parse(init.body) as Record<string, unknown>;
}

test("recon helpers normalize project lists, requests, results and summaries", () => {
  assert.deepEqual(
    normalizeReconProjects({
      projects: [
        { id: " r1 ", name: " 项目 A " },
        { id: "", name: "缺少 ID" },
        { id: "r2" },
        { id: "r1", name: "重复 ID" },
        null,
      ],
    }),
    [
      { id: "r1", name: "项目 A" },
      { id: "r2", name: "r2" },
    ],
  );
  assert.deepEqual(normalizeReconProjects([{ id: "r3", name: "项目 B" }]), [{ id: "r3", name: "项目 B" }]);
  assert.deepEqual(normalizeReconProjects("bad"), []);

  assert.equal(validateReconSyncRequest({ projectId: "p1", reconProjectId: " r1 ", mode: "merge" }), null);
  assert.equal(validateReconSyncRequest({ projectId: "p1", reconProjectId: "  " }), "请选择 0xSY Recon 项目");
  assert.equal(validateReconSyncRequest({ projectId: "  ", reconProjectId: "r1" }), "缺少项目 ID");
  assert.equal(validateReconSyncRequest({ projectId: "p1", reconProjectId: "r1", mode: "append" }), "同步方式无效");

  assert.deepEqual(buildReconSyncBody({ reconProjectId: " r1 " }), {
    recon_project_id: "r1",
    mode: "merge",
    include_assets: true,
  });
  assert.deepEqual(buildReconSyncBody({ reconProjectId: "r1", mode: "replace", includeAssets: false }), {
    recon_project_id: "r1",
    mode: "replace",
    include_assets: false,
  });

  const normalized = normalizeReconSyncResult({
    ok: true,
    recon_project: { id: "r1", name: " Recon 项目 A " },
    mode: "replace",
    synced: { domains: 3, ips: 2, cidrs: 1 },
    skipped_invalid: ["bad domain", " ", { raw: "x" }],
    scope: {
      domains: ["a.example.com"],
      exclude_domains: ["cdn.example.com"],
      ips: ["10.0.0.5"],
      cidrs: ["10.0.0.0/24"],
      ports: [443],
      allow_ip_direct: false,
    },
  });
  assert.equal(normalized.ok, true);
  assert.deepEqual(normalized.recon_project, { id: "r1", name: "Recon 项目 A" });
  assert.equal(normalized.mode, "replace");
  assert.deepEqual(normalized.synced, { domains: 3, ips: 2, cidrs: 1 });
  assert.deepEqual(normalized.skipped_invalid, ["bad domain", '{"raw":"x"}']);
  assert.deepEqual(normalized.scope?.domains, ["a.example.com"]);
  assert.deepEqual(normalized.scope?.ips, ["10.0.0.5"]);
  assert.deepEqual(normalized.scope?.ports, [443]);

  const defaulted = normalizeReconSyncResult({ ok: false, mode: "unknown", synced: { domains: -1 } });
  assert.equal(defaulted.ok, false);
  assert.equal(defaulted.mode, "merge");
  assert.deepEqual(defaulted.synced, { domains: 0, ips: 0, cidrs: 0 });
  assert.equal(defaulted.scope, null);

  const summary = reconSyncSummary(normalized);
  assert.equal(summary.reconProjectName, "Recon 项目 A");
  assert.equal(summary.modeLabel, "替换");
  assert.equal(summary.totalSynced, 6);
  assert.equal(summary.skippedCount, 2);
  assert.match(
    reconSyncSummaryText(normalized),
    /已从「Recon 项目 A」替换同步：域名 3、IP 2、CIDR 1，跳过非法条目 2 条/,
  );
});

test("recon API constructs list/sync requests and surfaces backend errors", async () => {
  const originalFetch = globalThis.fetch;
  const calls: FetchCall[] = [];
  try {
    stubFetchQueue(
      [
        { body: { projects: [{ id: "r1", name: "Recon A" }] } },
        {
          body: {
            ok: true,
            recon_project: { id: "r1", name: "Recon A" },
            mode: "merge",
            synced: { domains: 2, ips: 1, cidrs: 0 },
            skipped_invalid: ["bad"],
            scope: {
              domains: ["a.example.com", "b.example.com"],
              exclude_domains: [],
              ips: ["10.0.0.5"],
              cidrs: [],
              ports: [],
              allow_ip_direct: false,
            },
          },
        },
        { status: 502, body: { error: "0xSY Recon 不可达：connection refused" } },
        { status: 400, body: { error: "recon_project_id 无效" } },
        { status: 404, body: { error: "项目不存在" } },
      ],
      calls,
    );

    const projects = await listReconProjects();
    assert.deepEqual(projects, [{ id: "r1", name: "Recon A" }]);
    assert.equal(calls[0].url, "/api/recon/projects");
    assert.equal(calls[0].init?.method, undefined);

    const result = await syncProjectRecon("p1", {
      reconProjectId: " r1 ",
      mode: "merge",
      includeAssets: true,
    });
    assert.equal(calls[1].url, "/api/projects/p1/recon-sync");
    assert.equal(calls[1].init?.method, "POST");
    assert.deepEqual(parseBody(calls[1].init), {
      recon_project_id: "r1",
      mode: "merge",
      include_assets: true,
    });
    assert.deepEqual(result.synced, { domains: 2, ips: 1, cidrs: 0 });
    assert.equal(result.scope?.domains.length, 2);

    await assert.rejects(
      () => listReconProjects(),
      (error: unknown) =>
        error instanceof ApiError && error.status === 502 && error.message === "0xSY Recon 不可达：connection refused",
    );
    await assert.rejects(
      () => syncProjectRecon("p1", { reconProjectId: "r1" }),
      (error: unknown) =>
        error instanceof ApiError && error.status === 400 && error.message === "recon_project_id 无效",
    );
    await assert.rejects(
      () => syncProjectRecon("missing", { reconProjectId: "r1" }),
      (error: unknown) => error instanceof ApiError && error.status === 404 && error.message === "项目不存在",
    );

    const callCount = calls.length;
    await assert.rejects(
      () => syncProjectRecon("p1", { reconProjectId: "  " }),
      (error: unknown) =>
        error instanceof ApiError && error.status === 400 && error.message === "请选择 0xSY Recon 项目",
    );
    assert.equal(calls.length, callCount);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("recon_base_url normalizes, validates and is whitelisted in config patches", () => {
  assert.equal(validateReconBaseUrl(""), "Recon 服务地址不能为空");
  assert.ok(validateReconBaseUrl("not a url"));
  assert.ok(validateReconBaseUrl("ftp://127.0.0.1:18090"));
  assert.ok(validateReconBaseUrl("http://127.0.0.1:18090?x=1"));
  assert.equal(validateReconBaseUrl("http://127.0.0.1:18090"), null);
  assert.equal(validateReconBaseUrl("https://recon.example.com/base"), null);

  assert.equal(normalizeAppConfig({}).recon_base_url, DEFAULT_RECON_BASE_URL);
  assert.equal(normalizeAppConfig({ recon_base_url: "  " }).recon_base_url, DEFAULT_RECON_BASE_URL);
  assert.equal(
    normalizeAppConfig({ recon_base_url: " http://recon.local:18090 " }).recon_base_url,
    "http://recon.local:18090",
  );
  assert.deepEqual(sanitizeConfigPatch({ recon_base_url: " http://recon.local:18090 " }), {
    recon_base_url: "http://recon.local:18090",
  });

  const snapshot = normalizeAppConfig({ model: "test-model", recon_base_url: "http://127.0.0.1:18090" });
  const draft = draftFromConfig(snapshot);
  assert.equal(draft.recon_base_url, "http://127.0.0.1:18090");
  assert.equal(isDraftDirty(draft, snapshot), false);
  assert.deepEqual(validateDraft(draft), {});

  const edited = { ...draft, recon_base_url: " http://recon.local:19090/ " };
  assert.equal(isDraftDirty(edited, snapshot), true);
  assert.deepEqual(buildConfigPatch(edited, snapshot), { recon_base_url: "http://recon.local:19090/" });

  const invalid = { ...draft, recon_base_url: "ftp://recon.local" };
  assert.ok(validateDraft(invalid).recon_base_url);
});
