// Normalizer / parser / API client tests for the assets dashboard (`lib/assets.ts`).
// Run: cd web && npm test
import assert from "node:assert/strict";
import test from "node:test";
import {
  cancelDomainCollectTask,
  clearAssets,
  DOMAIN_COLLECT_SOURCES,
  domainCollectSourceLabel,
  getAssetDetail,
  getAssetProviderStatus,
  getDomainCollectTask,
  listAssets,
  normalizeAssetDetail,
  normalizeAssetList,
  normalizeAssetProviderStatus,
  normalizeAssetsSummary,
  normalizeCollectTask,
  parseAssetStreamEvent,
  startDomainCollect,
} from "@/lib/assets";

interface FetchCall {
  url: string;
  init?: RequestInit;
}

function stubFetch(payload: unknown, calls: FetchCall[], status = 200): void {
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    calls.push({ url: String(input), init });
    return new Response(JSON.stringify(payload), {
      status,
      headers: { "Content-Type": "application/json" },
    });
  }) as typeof fetch;
}

function parseUrl(raw: string): URL {
  return new URL(raw, "http://localhost");
}

test("normalizeAssetList maps the finalized backend asset shape and pagination", () => {
  const res = normalizeAssetList({
    assets: [
      {
        id: 7,
        kind: "subdomain",
        value: "api.example.com",
        label: "API",
        project_id: "proj-1",
        session_id: "sess-1",
        first_seen: 1700000000000,
        last_seen: 1700000100000,
        sources: [
          { source: "certificate_transparency", detail: "ct", queried_at: 1700000005000, summary: "cert entry" },
          { source: "mapping_platform", detail: "fofa", queried_at: 1700000006000, summary: "fofa hit" },
        ],
        attributes: { ip: "1.2.3.4" },
      },
      { id: "8", kind: "port_service", value: "1.2.3.4:443", label: null, sources: [] },
      { id: 9, kind: "bogus", value: "ignored" },
      { id: 10, kind: "domain" },
    ],
    total: 12,
    offset: 0,
    limit: 100,
    has_more: true,
  });
  assert.equal(res.items.length, 2);
  assert.equal(res.total, 12);
  assert.equal(res.offset, 0);
  assert.equal(res.limit, 100);
  assert.equal(res.has_more, true);
  const [first, second] = res.items;
  assert.equal(first.id, "7");
  assert.equal(first.kind, "subdomain");
  assert.equal(first.value, "api.example.com");
  assert.equal(first.label, "API");
  assert.equal(first.first_seen, 1700000000000);
  assert.equal(first.last_seen, 1700000100000);
  assert.equal(first.sources.length, 2);
  assert.equal(first.sources[0].detail, "ct");
  assert.equal(first.sources[0].queried_at, 1700000005000);
  assert.deepEqual(first.attributes, { ip: "1.2.3.4" });
  assert.equal(second.id, "8");
  assert.equal(second.kind, "port_service");
  assert.equal(second.label, null);
  assert.equal(second.project_id, null);
});

test("normalizeAssetsSummary reads by_kind and fills every known kind", () => {
  const summary = normalizeAssetsSummary({
    ok: true,
    total: 10,
    by_kind: { domain: 2, ip: 3, port_service: 1, certificate: 1, unknown_kind: 99 },
  });
  assert.equal(summary.total, 10);
  assert.equal(summary.by_kind.domain, 2);
  assert.equal(summary.by_kind.ip, 3);
  assert.equal(summary.by_kind.port_service, 1);
  assert.equal(summary.by_kind.subdomain, 0);
  assert.equal(summary.by_kind.certificate, 1);
  assert.equal(summary.by_kind.endpoint, 0);
});

test("normalizeAssetDetail returns the single asset object with source records", () => {
  const detail = normalizeAssetDetail({
    id: 15,
    kind: "domain",
    value: "example.com",
    label: null,
    attributes: { note: "x" },
    project_id: "p1",
    session_id: "s1",
    first_seen: 1700000000000,
    last_seen: 1700000000000,
    sources: [{ source: "dns", detail: "mx", queried_at: 1700000000000, summary: "A 1.2.3.4" }],
  });
  assert.ok(detail);
  assert.equal(detail.id, "15");
  assert.equal(detail.kind, "domain");
  assert.equal(detail.sources.length, 1);
  assert.equal(detail.sources[0].source, "dns");
  assert.equal(detail.sources[0].detail, "mx");
});

test("normalizeAssetProviderStatus prefers backend labels and keeps config_error", () => {
  const status = normalizeAssetProviderStatus({
    providers: [
      { key: "fofa", label: "FOFA（自定义）", configured: true, config_error: null },
      { key: "quake", label: "360 Quake", configured: false, config_error: null },
      { key: "yingtu", label: "", configured: false, config_error: "配置文件读取失败，沿用上次值" },
      { key: "shodan", configured: true },
      { key: "fengniao", label: "风鸟企业信息", configured: false, config_error: null, api_key: "secret" },
      { key: "unknown", label: "Unknown", configured: true },
    ],
  });
  const byKey = new Map(status.providers.map((provider) => [provider.key, provider]));
  assert.equal(status.providers.length, 5);
  assert.equal(byKey.get("fofa")?.label, "FOFA（自定义）");
  assert.equal(byKey.get("fofa")?.configured, true);
  assert.equal(byKey.get("fofa")?.config_error, null);
  assert.equal(byKey.get("yingtu")?.label, "鹰图（Hunter）");
  assert.equal(byKey.get("yingtu")?.config_error, "配置文件读取失败，沿用上次值");
  assert.equal(byKey.get("shodan")?.label, "Shodan");
  assert.equal(byKey.get("shodan")?.configured, true);
  assert.equal(byKey.get("fengniao")?.configured, false);
  assert.equal(status.any_configured, true);
  assert.ok(!JSON.stringify(status).includes("secret"));
});

test("domainCollectSourceLabel uses backend provider labels and fallback", () => {
  const yingtu = DOMAIN_COLLECT_SOURCES.find((source) => source.id === "yingtu");
  assert.ok(yingtu);
  assert.equal(domainCollectSourceLabel(yingtu), "鹰图（Hunter）");
  assert.equal(
    domainCollectSourceLabel(
      yingtu,
      normalizeAssetProviderStatus({ providers: [{ key: "yingtu", label: "鹰图（后端）" }] }),
    ),
    "鹰图（后端）",
  );
  const dns = DOMAIN_COLLECT_SOURCES.find((source) => source.id === "dns");
  assert.ok(dns);
  assert.equal(domainCollectSourceLabel(dns), "DNS (MX/TXT/NS)");
  assert.deepEqual(
    DOMAIN_COLLECT_SOURCES.map((source) => source.id),
    ["dns", "ct", "existing", "fofa", "quake", "yingtu", "shodan"],
  );
});

test("normalizeCollectTask parses the task snapshot and rejects unknown status", () => {
  const running = normalizeCollectTask({
    id: "t-1",
    status: "running",
    progress: { done: 2, total: 8, percent: 25, message: "查询证书透明日志" },
    domain: "example.com",
    error: null,
    created_at: 1700000000000,
    updated_at: 1700000010000,
  });
  assert.ok(running);
  assert.equal(running.status, "running");
  assert.equal(running.progress.done, 2);
  assert.equal(running.progress.total, 8);
  assert.equal(running.progress.percent, 25);
  assert.equal(running.progress.message, "查询证书透明日志");
  assert.equal(running.domain, "example.com");
  assert.equal(running.error, null);
  assert.equal(running.created_at, 1700000000000);

  assert.equal(normalizeCollectTask({ id: "t-2", status: "in_progress" }), null);
});

test("parseAssetStreamEvent handles finalized asset frames only", () => {
  assert.equal(parseAssetStreamEvent('{"type":"asset","action":"hello"}'), null);
  assert.equal(parseAssetStreamEvent("not-json"), null);
  assert.equal(
    parseAssetStreamEvent('{"type":"assets","action":"new","asset":{"id":1,"kind":"ip","value":"1.2.3.4"}}'),
    null,
  );
  assert.equal(
    parseAssetStreamEvent('{"type":"asset","action":"created","asset":{"id":1,"kind":"ip","value":"1.2.3.4"}}'),
    null,
  );

  const created = parseAssetStreamEvent(
    JSON.stringify({ type: "asset", action: "new", asset: { id: 1, kind: "ip", value: "1.2.3.4" } }),
  );
  assert.equal(created?.type, "asset");
  assert.equal(created?.action, "new");
  assert.equal(created?.asset?.id, "1");
  assert.equal(created?.asset?.kind, "ip");

  const updated = parseAssetStreamEvent(
    JSON.stringify({ type: "asset", action: "update", asset: { id: 2, kind: "domain", value: "a.example.com" } }),
  );
  assert.equal(updated?.action, "update");
  assert.equal(updated?.asset?.value, "a.example.com");

  const deleted = parseAssetStreamEvent(
    JSON.stringify({ type: "asset", action: "delete", asset: { id: 3, kind: "domain", value: "b.example.com" } }),
  );
  assert.equal(deleted?.action, "delete");
  assert.equal(deleted?.asset?.id, "3");

  assert.deepEqual(parseAssetStreamEvent('{"type":"asset","action":"clear"}'), {
    type: "asset",
    action: "clear",
  });
});

test("listAssets sends kind/q/scope pagination query params", async () => {
  const originalFetch = globalThis.fetch;
  const calls: FetchCall[] = [];
  try {
    stubFetch(
      {
        assets: [{ id: 1, kind: "port_service", value: "1.2.3.4:443", sources: [] }],
        total: 1,
        offset: 20,
        limit: 100,
        has_more: false,
      },
      calls,
    );
    const res = await listAssets({
      kind: "port_service",
      q: "API",
      project_id: "p1",
      session_id: "s1",
      offset: 20,
      limit: 100,
    });
    assert.equal(res.items.length, 1);
    assert.equal(calls.length, 1);
    const url = parseUrl(calls[0].url);
    assert.equal(url.pathname, "/api/assets");
    assert.equal(url.searchParams.get("kind"), "port_service");
    assert.equal(url.searchParams.get("q"), "API");
    assert.equal(url.searchParams.get("project_id"), "p1");
    assert.equal(url.searchParams.get("session_id"), "s1");
    assert.equal(url.searchParams.get("offset"), "20");
    assert.equal(url.searchParams.get("limit"), "100");

    await listAssets({ unassigned: true, project_id: "p1" });
    const second = parseUrl(calls[1].url);
    assert.equal(second.searchParams.get("unassigned"), "true");
    assert.equal(second.searchParams.get("project_id"), null);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("getAssetDetail sends ownership scope and getAssetProviderStatus parses config status", async () => {
  const originalFetch = globalThis.fetch;
  const calls: FetchCall[] = [];
  try {
    stubFetch({ id: 7, kind: "domain", value: "example.com", sources: [] }, calls);
    const detail = await getAssetDetail("7", { project_id: "p1", session_id: "s1" });
    assert.equal(detail.id, "7");
    const detailUrl = parseUrl(calls[0].url);
    assert.equal(detailUrl.pathname, "/api/assets/7");
    assert.equal(detailUrl.searchParams.get("project_id"), "p1");
    assert.equal(detailUrl.searchParams.get("session_id"), "s1");

    stubFetch({ providers: [{ key: "fofa", label: "FOFA", configured: true, config_error: null }] }, calls);
    const status = await getAssetProviderStatus();
    assert.equal(status.providers[0].key, "fofa");
    assert.equal(parseUrl(calls[1].url).pathname, "/api/assets/providers/status");
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("clearAssets reads deleted and validates scope before sending", async () => {
  const originalFetch = globalThis.fetch;
  const calls: FetchCall[] = [];
  try {
    stubFetch({ ok: true, deleted: 3 }, calls);
    const res = await clearAssets({ project_id: "p1", session_id: "s1" });
    assert.deepEqual(res, { ok: true, deleted: 3 });
    const url = parseUrl(calls[0].url);
    assert.equal(calls[0].init?.method, "DELETE");
    assert.equal(url.searchParams.get("project_id"), "p1");
    assert.equal(url.searchParams.get("session_id"), "s1");

    await assert.rejects(() => clearAssets({}), /project_id/);
    await assert.rejects(() => clearAssets({ all: true, project_id: "p1" }), /all=true/);
    assert.equal(calls.length, 1);

    await clearAssets({ all: true });
    const allUrl = parseUrl(calls[1].url);
    assert.equal(allUrl.searchParams.get("all"), "true");
    assert.equal(allUrl.searchParams.get("project_id"), null);
    assert.equal(allUrl.searchParams.get("session_id"), null);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("domain collect start/get/cancel send sources, flags and scope params", async () => {
  const originalFetch = globalThis.fetch;
  const calls: FetchCall[] = [];
  const snapshot = {
    id: "task-1",
    status: "pending",
    progress: { done: 0, total: 7, percent: 0, message: "等待开始" },
    domain: "example.com",
    error: null,
    created_at: 1700000000000,
    updated_at: 1700000000000,
  };
  try {
    stubFetch(snapshot, calls);
    const started = await startDomainCollect({
      domain: " example.com ",
      sources: ["dns", "ct", "yingtu"],
      status_probe: false,
      whois: true,
      project_id: "p1",
      session_id: "s1",
    });
    assert.equal(started.id, "task-1");
    const startCall = calls[0];
    assert.equal(startCall.init?.method, "POST");
    assert.equal(parseUrl(startCall.url).pathname, "/api/assets/collect/domain");
    const body = JSON.parse(String(startCall.init?.body));
    assert.deepEqual(body, {
      domain: "example.com",
      sources: ["dns", "ct", "yingtu"],
      status_probe: false,
      whois: true,
      project_id: "p1",
      session_id: "s1",
    });

    await assert.rejects(() => startDomainCollect({ domain: "example.com" }), /项目或会话范围/);
    assert.equal(calls.length, 1);

    stubFetch(snapshot, calls);
    await getDomainCollectTask("task-1", { project_id: "p1", session_id: "s1" });
    const pollCall = calls[1];
    assert.equal(pollCall.init?.method, undefined);
    const pollUrl = parseUrl(pollCall.url);
    assert.equal(pollUrl.pathname, "/api/assets/collect/domain/task-1");
    assert.equal(pollUrl.searchParams.get("project_id"), "p1");
    assert.equal(pollUrl.searchParams.get("session_id"), "s1");

    await assert.rejects(() => getDomainCollectTask("task-1", {}), /项目或会话范围/);
    assert.equal(calls.length, 2);

    stubFetch({ ...snapshot, status: "cancelled" }, calls);
    const cancelled = await cancelDomainCollectTask("task-1", { session_id: "s1" });
    assert.equal(cancelled.status, "cancelled");
    const cancelCall = calls[2];
    assert.equal(cancelCall.init?.method, "POST");
    const cancelUrl = parseUrl(cancelCall.url);
    assert.equal(cancelUrl.pathname, "/api/assets/collect/domain/task-1/cancel");
    assert.equal(cancelUrl.searchParams.get("session_id"), "s1");
    assert.equal(cancelUrl.searchParams.get("project_id"), null);

    await assert.rejects(() => cancelDomainCollectTask("task-1", {}), /项目或会话范围/);
    assert.equal(calls.length, 3);
  } finally {
    globalThis.fetch = originalFetch;
  }
});
