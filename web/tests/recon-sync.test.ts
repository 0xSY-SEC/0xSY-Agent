// 0xSY Recon sync helpers, API request construction and recon_base_url config tests.
// Run: cd web && npm test
import assert from "node:assert/strict";
import test from "node:test";
import {
  buildConfigPatch,
  draftFromConfig,
  isDraftDirty,
  mapBackendConfigErrorToFields,
  validateDraft,
} from "@/components/settings/draft";
import { ApiError, listReconProjects, syncProjectRecon } from "@/lib/api";
import { configSaveToast, normalizeAppConfig, sanitizeConfigPatch } from "@/lib/config-api";
import {
  buildReconSyncBody,
  DEFAULT_RECON_BASE_URL,
  formatSkippedInvalid,
  isReconEmptyScopeConflict,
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
    include_assets: false,
    include_private_ips: false,
  });
  assert.deepEqual(
    buildReconSyncBody({ reconProjectId: "r1", mode: "replace", includeAssets: true, includePrivateIps: true }),
    {
      recon_project_id: "r1",
      mode: "replace",
      include_assets: true,
      include_private_ips: true,
    },
  );

  const normalized = normalizeReconSyncResult({
    ok: true,
    recon_project: { id: "r1", name: " Recon 项目 A " },
    mode: "replace",
    synced: { domains: 3, ips: 2, cidrs: 1 },
    ip_counts: { public: 4, private_excluded: 2, unsafe_excluded: 1 },
    over_limit: [
      { field: "domains", count: 12 },
      { field: "", count: 3 },
    ],
    skipped_invalid: [
      { field: "domains", value: "bad domain", reason: "invalid domain" },
      { field: "ips", value: "999.1.1.1", reason: "invalid ip" },
      " legacy-bad ",
      " ",
      { raw: "x" },
    ],
    skipped_invalid_total: 42,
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
  assert.deepEqual(normalized.ip_counts, { public: 4, private_excluded: 2, unsafe_excluded: 1 });
  assert.deepEqual(normalized.over_limit, [{ field: "domains", count: 12 }]);
  assert.deepEqual(normalized.skipped_invalid, [
    { field: "domains", value: "bad domain", reason: "invalid domain" },
    { field: "ips", value: "999.1.1.1", reason: "invalid ip" },
    { field: "", value: "legacy-bad", reason: "" },
    { field: "", value: '{"raw":"x"}', reason: "" },
  ]);
  assert.equal(normalized.skipped_invalid_total, 42);
  assert.deepEqual(normalized.scope?.domains, ["a.example.com"]);
  assert.deepEqual(normalized.scope?.ips, ["10.0.0.5"]);
  assert.deepEqual(normalized.scope?.ports, [443]);

  assert.equal(formatSkippedInvalid(normalized.skipped_invalid[0]), "domains: bad domain — invalid domain");
  assert.equal(formatSkippedInvalid(normalized.skipped_invalid[2]), "legacy-bad");

  const defaulted = normalizeReconSyncResult({ ok: false, mode: "unknown", synced: { domains: -1 } });
  assert.equal(defaulted.ok, false);
  assert.equal(defaulted.mode, "merge");
  assert.deepEqual(defaulted.synced, { domains: 0, ips: 0, cidrs: 0 });
  assert.deepEqual(defaulted.skipped_invalid, []);
  assert.equal(defaulted.skipped_invalid_total, 0);
  assert.deepEqual(defaulted.over_limit, []);
  assert.equal(defaulted.ip_counts, null);
  assert.equal(defaulted.scope, null);

  const legacyOnly = normalizeReconSyncResult({ skipped_invalid: ["legacy bad"] });
  assert.equal(legacyOnly.skipped_invalid_total, 1);

  const summary = reconSyncSummary(normalized);
  assert.equal(summary.reconProjectName, "Recon 项目 A");
  assert.equal(summary.modeLabel, "替换");
  assert.equal(summary.totalSynced, 6);
  assert.equal(summary.skippedCount, 42);
  assert.equal(summary.skippedShownCount, 4);
  assert.equal(summary.skippedTruncated, true);
  assert.deepEqual(summary.overLimit, [{ field: "domains", count: 12 }]);
  assert.deepEqual(summary.ipCounts, { public: 4, private_excluded: 2, unsafe_excluded: 1 });
  assert.match(
    reconSyncSummaryText(normalized),
    /已从「Recon 项目 A」替换同步：域名 3、IP 2、CIDR 1，跳过非法条目 42 条/,
  );

  const manySkipped = Array.from({ length: 25 }, (_, index) => ({
    field: "domains",
    value: `bad-${index}.example`,
    reason: "invalid domain",
  }));
  const capped = reconSyncSummary(
    normalizeReconSyncResult({ skipped_invalid: manySkipped, skipped_invalid_total: 25 }),
  );
  assert.equal(capped.skippedShownCount, 20);
  assert.equal(capped.skippedTruncated, true);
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
            ip_counts: { public: 2, private_excluded: 1, unsafe_excluded: 0 },
            over_limit: [],
            skipped_invalid: [{ field: "domains", value: "bad", reason: "invalid domain" }],
            skipped_invalid_total: 3,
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
        { status: 409, body: { error: "replace 模式同步结果为空，已拒绝覆盖当前 Scope" } },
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
      includePrivateIps: true,
    });
    assert.equal(calls[1].url, "/api/projects/p1/recon-sync");
    assert.equal(calls[1].init?.method, "POST");
    assert.deepEqual(parseBody(calls[1].init), {
      recon_project_id: "r1",
      mode: "merge",
      include_assets: true,
      include_private_ips: true,
    });
    assert.deepEqual(result.synced, { domains: 2, ips: 1, cidrs: 0 });
    assert.deepEqual(result.ip_counts, { public: 2, private_excluded: 1, unsafe_excluded: 0 });
    assert.equal(result.skipped_invalid_total, 3);
    assert.deepEqual(result.skipped_invalid, [{ field: "domains", value: "bad", reason: "invalid domain" }]);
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
    assert.deepEqual(parseBody(calls[3].init), {
      recon_project_id: "r1",
      mode: "merge",
      include_assets: false,
      include_private_ips: false,
    });
    await assert.rejects(
      () => syncProjectRecon("missing", { reconProjectId: "r1" }),
      (error: unknown) => error instanceof ApiError && error.status === 404 && error.message === "项目不存在",
    );
    await assert.rejects(
      () => syncProjectRecon("p1", { reconProjectId: "r1", mode: "replace", includeAssets: false }),
      (error: unknown) =>
        error instanceof ApiError &&
        error.status === 409 &&
        error.message === "replace 模式同步结果为空，已拒绝覆盖当前 Scope",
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
  assert.ok(validateReconBaseUrl("http://127.0.0.1:18090?"));
  assert.ok(validateReconBaseUrl("http://127.0.0.1:18090#"));
  assert.ok(validateReconBaseUrl("http://user:pass@127.0.0.1:18090"));
  assert.ok(validateReconBaseUrl("http://user@recon.local:18090"));
  assert.ok(validateReconBaseUrl("http://@recon.local:18090"));
  assert.ok(validateReconBaseUrl("http://recon.local:18090/a b"));
  assert.ok(validateReconBaseUrl("http://recon.local:18090/\t"));
  assert.ok(validateReconBaseUrl("http://recon.local:18090/\n"));
  assert.equal(validateReconBaseUrl("http://127.0.0.1:18090"), null);
  assert.equal(validateReconBaseUrl("http://127.0.0.1:18090/"), null);
  assert.equal(validateReconBaseUrl("https://recon.example.com/base"), null);

  assert.equal(normalizeAppConfig({}).recon_base_url, DEFAULT_RECON_BASE_URL);
  assert.equal(normalizeAppConfig({ recon_base_url: "  " }).recon_base_url, DEFAULT_RECON_BASE_URL);
  assert.equal(
    normalizeAppConfig({ recon_base_url: " http://recon.local:18090 " }).recon_base_url,
    "http://recon.local:18090",
  );
  assert.equal(
    normalizeAppConfig({ recon_base_url: "http://recon.local:18090/" }).recon_base_url,
    "http://recon.local:18090",
  );
  assert.deepEqual(sanitizeConfigPatch({ recon_base_url: " http://recon.local:18090/ " }), {
    recon_base_url: "http://recon.local:18090",
  });

  const snapshot = normalizeAppConfig({ model: "test-model", recon_base_url: "http://127.0.0.1:18090" });
  const draft = draftFromConfig(snapshot);
  assert.equal(draft.recon_base_url, "http://127.0.0.1:18090");
  assert.equal(isDraftDirty(draft, snapshot), false);
  assert.deepEqual(validateDraft(draft), {});

  const slashOnly = { ...draft, recon_base_url: "http://127.0.0.1:18090/" };
  assert.equal(isDraftDirty(slashOnly, snapshot), false);
  assert.deepEqual(buildConfigPatch(slashOnly, snapshot), {});

  const edited = { ...draft, recon_base_url: "http://recon.local:19090/" };
  assert.equal(isDraftDirty(edited, snapshot), true);
  assert.deepEqual(buildConfigPatch(edited, snapshot), { recon_base_url: "http://recon.local:19090" });

  const invalid = { ...draft, recon_base_url: "ftp://recon.local" };
  assert.ok(validateDraft(invalid).recon_base_url);
  const credential = { ...draft, recon_base_url: "http://user@recon.local" };
  assert.ok(validateDraft(credential).recon_base_url);

  assert.ok(mapBackendConfigErrorToFields("recon_base_url must not include credentials").recon_base_url);
  assert.deepEqual(mapBackendConfigErrorToFields("recon unreachable: connection refused"), {});
  assert.deepEqual(mapBackendConfigErrorToFields("recon project not found"), {});

  assert.deepEqual(configSaveToast({ saved: true, runtime_updated: true, restart_required: ["recon_base_url"] }), {
    title: "配置已保存",
    description: "改动已即时热更新到运行中的会话",
  });
  assert.deepEqual(configSaveToast({ saved: true, runtime_updated: false }), {
    title: "配置已保存",
    description: "配置已保存，当前生效值未变化（可能被项目配置或环境变量覆盖）",
  });
  assert.deepEqual(configSaveToast({ saved: true, runtime_updated: false, restart_required: ["browser_headless"] }), {
    title: "配置已保存",
    description: "配置已保存；以下项需重启 oxsy web 后生效：无头浏览器",
  });
  assert.match(
    configSaveToast({ saved: true, runtime_updated: true, restart_required: ["browser_headless"] }).description,
    /无头浏览器需重启 oxsy web 后生效/,
  );
  assert.deepEqual(configSaveToast({ saved: false, runtime_updated: true }), {
    title: "配置未变更",
    description: "后端未检测到需要写入的变更",
  });
});

test("recon sync result keeps backend object shape, over_limit, ip_counts and truncation totals", () => {
  const result = normalizeReconSyncResult({
    ok: true,
    recon_project: { id: "r1", name: "Recon" },
    mode: "merge",
    synced: { domains: 1, ips: 2, cidrs: 3 },
    ip_counts: { public: 5, private_excluded: 7, unsafe_excluded: 9 },
    over_limit: [
      { field: "ips", count: 15 },
      { field: "domains", count: 0 },
    ],
    skipped_invalid: [{ field: "cidrs", value: "10.0.0.0/99", reason: "prefix too long" }],
    skipped_invalid_total: 12,
  });
  assert.deepEqual(result.skipped_invalid, [{ field: "cidrs", value: "10.0.0.0/99", reason: "prefix too long" }]);
  assert.equal(result.skipped_invalid_total, 12);
  assert.deepEqual(result.over_limit, [{ field: "ips", count: 15 }]);
  assert.deepEqual(result.ip_counts, { public: 5, private_excluded: 7, unsafe_excluded: 9 });
  assert.equal(formatSkippedInvalid(result.skipped_invalid[0]), "cidrs: 10.0.0.0/99 — prefix too long");
  const summary = reconSyncSummary(result);
  assert.equal(summary.skippedCount, 12);
  assert.equal(summary.skippedShownCount, 1);
  assert.equal(summary.skippedTruncated, true);
  assert.deepEqual(summary.ipCounts, result.ip_counts);
});

test("recon sync body defaults assets and private IPs to false", () => {
  assert.deepEqual(buildReconSyncBody({ reconProjectId: "r1" }), {
    recon_project_id: "r1",
    mode: "merge",
    include_assets: false,
    include_private_ips: false,
  });
  assert.deepEqual(buildReconSyncBody({ reconProjectId: "r1", includeAssets: true }), {
    recon_project_id: "r1",
    mode: "merge",
    include_assets: true,
    include_private_ips: false,
  });
  assert.deepEqual(buildReconSyncBody({ reconProjectId: "r1", mode: "replace", allowEmptyScope: false }), {
    recon_project_id: "r1",
    mode: "replace",
    include_assets: false,
    include_private_ips: false,
  });
  assert.deepEqual(buildReconSyncBody({ reconProjectId: "r1", mode: "replace", allowEmptyScope: true }), {
    recon_project_id: "r1",
    mode: "replace",
    include_assets: false,
    include_private_ips: false,
    allow_empty_scope: true,
  });

  assert.equal(isReconEmptyScopeConflict(new ApiError(409, "empty replace"), "replace"), true);
  assert.equal(isReconEmptyScopeConflict(new ApiError(409, "empty replace"), "merge"), false);
  assert.equal(isReconEmptyScopeConflict(new ApiError(400, "bad request"), "replace"), false);
  assert.equal(isReconEmptyScopeConflict(new Error("conflict"), "replace"), false);
});

test("recon API resubmits replace with allow_empty_scope: true after confirmation", async () => {
  const originalFetch = globalThis.fetch;
  const calls: FetchCall[] = [];
  try {
    stubFetchQueue(
      [
        { status: 409, body: { error: "Recon 项目 scope/资产为空，替换会清空授权范围，已中止" } },
        {
          body: {
            ok: true,
            recon_project: { id: "r1", name: "Recon A" },
            mode: "replace",
            synced: { domains: 0, ips: 0, cidrs: 0 },
            skipped_invalid: [],
            skipped_invalid_total: 0,
            over_limit: [],
            ip_counts: null,
            scope: {
              domains: [],
              exclude_domains: [],
              ips: [],
              cidrs: [],
              ports: [],
              allow_ip_direct: false,
            },
          },
        },
      ],
      calls,
    );

    await assert.rejects(
      () => syncProjectRecon("p1", { reconProjectId: "r1", mode: "replace" }),
      (error: unknown) => isReconEmptyScopeConflict(error, "replace"),
    );
    assert.equal(parseBody(calls[0].init).allow_empty_scope, undefined);

    const result = await syncProjectRecon("p1", {
      reconProjectId: "r1",
      mode: "replace",
      allowEmptyScope: true,
    });
    assert.deepEqual(parseBody(calls[1].init), {
      recon_project_id: "r1",
      mode: "replace",
      include_assets: false,
      include_private_ips: false,
      allow_empty_scope: true,
    });
    assert.deepEqual(result.synced, { domains: 0, ips: 0, cidrs: 0 });
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("recon_base_url rejects credentials, whitespace/control and query/fragment; trailing slash is not dirty", () => {
  for (const bad of [
    "http://user:pass@127.0.0.1:18090",
    "http://user@recon.local:18090",
    "http://@recon.local:18090",
    "http://recon.local:18090/a b",
    "http://recon.local:18090/\t",
    "http://recon.local:18090/\n",
    "http://recon.local:18090?",
    "http://recon.local:18090#",
  ]) {
    assert.ok(validateReconBaseUrl(bad), `expected rejection: ${JSON.stringify(bad)}`);
  }
  assert.equal(validateReconBaseUrl("https://recon.example.com/base/"), null);
  const snapshot = normalizeAppConfig({ model: "test-model", recon_base_url: "http://127.0.0.1:18090" });
  const draft = draftFromConfig(snapshot);
  for (const same of ["http://127.0.0.1:18090/", "http://127.0.0.1:18090///"]) {
    const candidate = { ...draft, recon_base_url: same };
    assert.equal(isDraftDirty(candidate, snapshot), false);
    assert.deepEqual(buildConfigPatch(candidate, snapshot), {});
  }
  const changed = { ...draft, recon_base_url: "http://127.0.0.1:18090/base/" };
  assert.equal(isDraftDirty(changed, snapshot), true);
  assert.deepEqual(buildConfigPatch(changed, snapshot), { recon_base_url: "http://127.0.0.1:18090/base" });
});

test("configSaveToast only says restart is required when restart_required is non-empty", () => {
  assert.deepEqual(configSaveToast({ saved: true, runtime_updated: true, restart_required: ["recon_base_url"] }), {
    title: "配置已保存",
    description: "改动已即时热更新到运行中的会话",
  });
  assert.deepEqual(configSaveToast({ saved: true, runtime_updated: false }), {
    title: "配置已保存",
    description: "配置已保存，当前生效值未变化（可能被项目配置或环境变量覆盖）",
  });
  assert.deepEqual(configSaveToast({ saved: true, runtime_updated: false, restart_required: [] }), {
    title: "配置已保存",
    description: "配置已保存，当前生效值未变化（可能被项目配置或环境变量覆盖）",
  });
  assert.deepEqual(configSaveToast({ saved: true, runtime_updated: false, restart_required: ["recon_base_url"] }), {
    title: "配置已保存",
    description: "配置已保存，当前生效值未变化（可能被项目配置或环境变量覆盖）",
  });
  assert.deepEqual(configSaveToast({ saved: true, runtime_updated: false, restart_required: ["browser_headless"] }), {
    title: "配置已保存",
    description: "配置已保存；以下项需重启 oxsy web 后生效：无头浏览器",
  });
  assert.match(
    configSaveToast({ saved: true, runtime_updated: true, restart_required: ["browser_headless"] }).description,
    /^已即时热更新到运行中的会话；无头浏览器需重启 oxsy web 后生效$/,
  );
});
