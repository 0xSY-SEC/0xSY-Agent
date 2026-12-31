// Phase 2 asset tests: project single-IP scope, one-click full collection and dictionary APIs.
// Run: cd web && npm test
import assert from "node:assert/strict";
import test from "node:test";
import {
  addDictionaryWords,
  cancelFullCollectTask,
  deleteDictionaryEntries,
  exportDictionary,
  getFullCollectTask,
  isOutOfScopeAsset,
  listDictionary,
  listDictionaryExtractions,
  normalizeDictionaryEntry,
  normalizeDictionaryExtraction,
  normalizeDictionaryExtractionList,
  normalizeDictionaryList,
  normalizeFullCollectStepStatus,
  normalizeFullCollectTask,
  startFullCollect,
} from "@/lib/assets";
import {
  emptyScopePolicy,
  isScopeEmpty,
  normalizeScopePolicy,
  projectScopeTargets,
  SCOPE_IPS_FIELD,
  scopeBadgeSummary,
} from "@/lib/projects";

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

function stubResponse(build: (input: RequestInfo | URL, init?: RequestInit) => Response, calls: FetchCall[]): void {
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    calls.push({ url: String(input), init });
    return build(input, init);
  }) as typeof fetch;
}

function parseUrl(raw: string): URL {
  return new URL(raw, "http://localhost");
}

function jsonBody(init: RequestInit | undefined): Record<string, unknown> {
  const body = init?.body;
  if (typeof body !== "string") throw new Error("expected a JSON string body");
  return JSON.parse(body) as Record<string, unknown>;
}

test("project scope exposes single IP entries via the centralized field name", () => {
  assert.equal(SCOPE_IPS_FIELD, "ips");
  const empty = emptyScopePolicy();
  assert.deepEqual(empty[SCOPE_IPS_FIELD], []);
  assert.equal(isScopeEmpty(empty), true);

  const scope = normalizeScopePolicy({
    domains: ["example.com", "example.com"],
    ips: ["10.0.0.5", " 10.0.0.5 ", "2001:db8::1"],
    cidrs: ["10.0.1.0/24"],
    ports: ["443", 443, 70000],
    allow_ip_direct: true,
  });
  assert.ok(scope);
  assert.deepEqual(scope[SCOPE_IPS_FIELD], ["10.0.0.5", "2001:db8::1"]);
  assert.deepEqual(scope.ports, [443]);
  assert.equal(isScopeEmpty(scope), false);

  const targets = projectScopeTargets(scope);
  assert.deepEqual(targets, {
    domains: ["example.com"],
    ips: ["10.0.0.5", "2001:db8::1"],
    cidrs: ["10.0.1.0/24"],
  });
  assert.deepEqual(projectScopeTargets(null), { domains: [], ips: [], cidrs: [] });

  const summary = scopeBadgeSummary(scope);
  assert.ok(summary);
  assert.match(summary.label, /1 域/);
  assert.match(summary.label, /2 IP/);
  assert.match(summary.tooltip, /单个 IP：10\.0\.0\.5, 2001:db8::1/);
});

test("normalizeFullCollectStepStatus maps backend statuses including pending to waiting", () => {
  assert.equal(normalizeFullCollectStepStatus("pending"), "waiting");
  assert.equal(normalizeFullCollectStepStatus("running"), "running");
  assert.equal(normalizeFullCollectStepStatus("completed"), "completed");
  assert.equal(normalizeFullCollectStepStatus("failed"), "failed");
  assert.equal(normalizeFullCollectStepStatus("skipped"), "skipped");
  assert.equal(normalizeFullCollectStepStatus("cancelled"), "cancelled");
  assert.equal(normalizeFullCollectStepStatus("canceled"), "cancelled");
  assert.equal(normalizeFullCollectStepStatus("CANCELED"), "cancelled");
  assert.equal(normalizeFullCollectStepStatus("unknown"), "waiting");
});

test("normalizeFullCollectTask keeps every round and step details", () => {
  const task = normalizeFullCollectTask({
    id: "full-1",
    status: "running",
    error: null,
    created_at: 1_700_000_000_000,
    updated_at: 1_700_000_010_000,
    steps: [
      {
        name: "source_query",
        label: "来源查询",
        status: "completed",
        started_at: 1_700_000_001_000,
        finished_at: 1_700_000_002_000,
        result_count: 12,
        error: null,
        details: { platforms: ["fofa"], queries: 3 },
        round: 1,
      },
      {
        name: "certificate_query",
        label: "证书查询",
        status: "completed",
        result_count: 4,
        round: 1,
      },
      {
        name: "source_query",
        label: "来源查询",
        status: "running",
        started_at: null,
        finished_at: null,
        result_count: null,
        error: null,
        details: null,
        round: 2,
      },
      {
        name: "dictionary_extraction",
        label: "字典提取",
        status: "pending",
        round: 2,
      },
    ],
  });
  assert.ok(task);
  assert.equal(task.id, "full-1");
  assert.equal(task.status, "running");
  assert.equal(task.created_at, 1_700_000_000_000);
  assert.equal(task.steps.length, 4);
  assert.equal(task.steps[0].result_count, 12);
  assert.deepEqual(task.steps[0].details, { platforms: ["fofa"], queries: 3 });
  assert.equal(task.steps[0].started_at, 1_700_000_001_000);
  assert.equal(task.steps[2].round, 2);
  assert.equal(task.steps[3].status, "waiting");

  assert.equal(normalizeFullCollectTask({ status: "running" }), null);
});

test("startFullCollect sends actual body contract and omits empty optional fields", async () => {
  const originalFetch = globalThis.fetch;
  const calls: FetchCall[] = [];
  const snapshot = { id: "full-1", status: "pending", steps: [] };
  try {
    stubFetch(snapshot, calls);
    const task = await startFullCollect({
      project_id: "p1",
      session_id: "ignored-session",
      targets: ["example.com", " 10.0.0.5 ", ""],
      steps: { sources: true, dictionary: false, brute: true },
      rate_per_sec: 10,
      concurrency: 4,
      timeout_ms: 30_000,
    });
    assert.equal(task.id, "full-1");
    assert.equal(calls.length, 1);
    assert.equal(parseUrl(calls[0].url).pathname, "/api/assets/collect/full");
    assert.equal(calls[0].init?.method, "POST");
    const body = jsonBody(calls[0].init);
    assert.equal(body.project_id, "p1");
    assert.deepEqual(body.targets, ["example.com", "10.0.0.5"]);
    assert.deepEqual(body.steps, { sources: true, dictionary: false, brute: true });
    assert.equal(body.rate_per_sec, 10);
    assert.equal(body.concurrency, 4);
    assert.equal(body.timeout_ms, 30_000);
    assert.equal("session_id" in body, false);

    await startFullCollect({ project_id: "p1", targets: [] });
    const secondBody = jsonBody(calls[1].init);
    assert.deepEqual(secondBody, { project_id: "p1" });

    await assert.rejects(() => startFullCollect({ project_id: "  " }), /需要指定项目/);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("getFullCollectTask and cancelFullCollectTask pass task scope query", async () => {
  const originalFetch = globalThis.fetch;
  const calls: FetchCall[] = [];
  try {
    stubFetch({ id: "full-1", status: "cancelled", steps: [] }, calls);
    await getFullCollectTask("full-1", { project_id: "p1", session_id: "s1" });
    const getUrl = parseUrl(calls[0].url);
    assert.equal(getUrl.pathname, "/api/assets/collect/full/full-1");
    assert.equal(getUrl.searchParams.get("project_id"), "p1");
    assert.equal(getUrl.searchParams.get("session_id"), "s1");

    const cancelled = await cancelFullCollectTask("full-1", { project_id: "p1" });
    assert.equal(cancelled.status, "cancelled");
    const cancelUrl = parseUrl(calls[1].url);
    assert.equal(cancelUrl.pathname, "/api/assets/collect/full/full-1/cancel");
    assert.equal(cancelUrl.searchParams.get("project_id"), "p1");
    assert.equal(calls[1].init?.method, "POST");
    await assert.rejects(() => getFullCollectTask("  "), /缺少任务 ID/);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("out_of_scope attribute marks assets that left the project scope", () => {
  assert.equal(isOutOfScopeAsset({ attributes: { out_of_scope: true } }), true);
  assert.equal(isOutOfScopeAsset({ attributes: { out_of_scope: "true" } }), true);
  assert.equal(isOutOfScopeAsset({ attributes: { out_of_scope: false } }), false);
  assert.equal(isOutOfScopeAsset({ attributes: {} }), false);
});

const DICTIONARY_LIST_RESPONSE = {
  items: [
    {
      word: "api",
      count: 5,
      first_seen: 1_700_000_000_000,
      last_seen: 1_700_000_100_000,
      scope: "project",
      sources: [{ project_id: "p1", channel: "js_analysis", domain: "example.com" }],
    },
    {
      word: "admin",
      count: 2,
      first_seen: 1_700_000_000_000,
      last_seen: 1_700_000_050_000,
      scope: "global",
      sources: [],
      source_count: 3,
    },
  ],
  total: 2,
  offset: 0,
  limit: 100,
};

test("dictionary normalizers accept the actual list and extraction shapes", () => {
  const list = normalizeDictionaryList(DICTIONARY_LIST_RESPONSE);
  assert.equal(list.total, 2);
  assert.equal(list.items[0].word, "api");
  assert.equal(list.items[0].count, 5);
  assert.equal(list.items[0].scope, "project");
  assert.equal(list.items[0].source_count, 1);
  assert.equal(list.items[0].last_seen, 1_700_000_100_000);
  assert.equal(list.items[1].source_count, 3);
  assert.equal(list.items[1].scope, "global");

  const entry = normalizeDictionaryEntry({ word: "dev", count: 1, scope: "weird" });
  assert.ok(entry);
  assert.equal(entry.scope, "unknown");

  const extraction = normalizeDictionaryExtraction({
    id: "ext-1",
    time: 1_700_000_000_000,
    project_id: "p1",
    channel: "domain_brute",
    root_domain: "example.com",
    domains_processed: 3,
    new_words: 2,
    existing_words: 1,
    auto_added: false,
    words: [
      { word: "api", domains: ["api.example.com", "dev.example.com"] },
      { word: "dev", domains: ["dev.example.com"] },
    ],
  });
  assert.ok(extraction);
  assert.equal(extraction.auto_added, false);
  assert.equal(extraction.time, 1_700_000_000_000);
  assert.equal(extraction.source_label, "域名爆破");
  assert.equal(extraction.words.length, 2);
  assert.deepEqual(extraction.words[0].domains, ["api.example.com", "dev.example.com"]);

  const extractionList = normalizeDictionaryExtractionList({
    items: [{ id: "ext-1", time: 1, channel: "js_analysis", words: ["token"] }],
    total: 1,
    offset: 0,
    limit: 100,
  });
  assert.equal(extractionList.total, 1);
  assert.equal(extractionList.items[0].auto_added, true);
  assert.deepEqual(extractionList.items[0].words, [{ word: "token", domains: [] }]);
});

test("listDictionary builds actual query params and validates project scope", async () => {
  const originalFetch = globalThis.fetch;
  const calls: FetchCall[] = [];
  try {
    stubFetch(DICTIONARY_LIST_RESPONSE, calls);
    const res = await listDictionary({ scope: "project", project_id: "p1", q: "api", offset: 10, limit: 20 });
    assert.equal(res.items.length, 2);
    const url = parseUrl(calls[0].url);
    assert.equal(url.pathname, "/api/assets/dictionary");
    assert.equal(url.searchParams.get("scope"), "project");
    assert.equal(url.searchParams.get("project_id"), "p1");
    assert.equal(url.searchParams.get("q"), "api");
    assert.equal(url.searchParams.get("offset"), "10");
    assert.equal(url.searchParams.get("limit"), "20");

    await listDictionary({ scope: "global", project_id: "p1" });
    const globalUrl = parseUrl(calls[1].url);
    assert.equal(globalUrl.searchParams.get("scope"), "global");
    assert.equal(globalUrl.searchParams.has("project_id"), false);

    await assert.rejects(() => listDictionary({ scope: "project" }), /需要指定项目/);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("addDictionaryWords writes global when project_id is empty and accepts word arrays", async () => {
  const originalFetch = globalThis.fetch;
  const calls: FetchCall[] = [];
  try {
    stubFetch({ ok: true, added: 2, updated: 1, scope: "global", project_id: null, total: 3, items: [] }, calls);
    const res = await addDictionaryWords({ words: ["dev", "api", "dev"] });
    assert.equal(res.added, 2);
    assert.equal(res.updated, 1);
    assert.equal(res.scope, "global");
    assert.equal(res.total, 3);
    const body = jsonBody(calls[0].init);
    assert.deepEqual(body, { words: ["dev", "api", "dev"] });
    assert.equal(calls[0].init?.method, "POST");

    await addDictionaryWords({ project_id: "p1", words: "one, two" });
    const secondBody = jsonBody(calls[1].init);
    assert.equal(secondBody.project_id, "p1");
    assert.equal(secondBody.words, "one, two");

    await assert.rejects(() => addDictionaryWords({ words: "   " }), /请输入要添加的词条/);
    await assert.rejects(() => addDictionaryWords({ words: [] }), /请输入要添加的词条/);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("deleteDictionaryEntries targets one dictionary layer with the new scope params", async () => {
  const originalFetch = globalThis.fetch;
  const calls: FetchCall[] = [];
  try {
    stubFetch({ ok: true, deleted: 1 }, calls);
    await deleteDictionaryEntries({ scope: "project", project_id: "p1", word: "api" });
    const singleUrl = parseUrl(calls[0].url);
    assert.equal(singleUrl.pathname, "/api/assets/dictionary");
    assert.equal(singleUrl.searchParams.get("project_id"), "p1");
    assert.equal(singleUrl.searchParams.get("word"), "api");
    assert.equal(singleUrl.searchParams.has("all"), false);
    assert.equal(singleUrl.searchParams.has("scope"), false);
    assert.equal(calls[0].init?.method, "DELETE");
    assert.equal(calls[0].init?.body, undefined);

    await deleteDictionaryEntries({ scope: "global", word: "api" });
    const globalWordUrl = parseUrl(calls[1].url);
    assert.equal(globalWordUrl.searchParams.get("scope"), "global");
    assert.equal(globalWordUrl.searchParams.get("word"), "api");
    assert.equal(globalWordUrl.searchParams.has("project_id"), false);
    assert.equal(globalWordUrl.searchParams.has("all"), false);

    await deleteDictionaryEntries({ scope: "global" });
    const clearGlobalUrl = parseUrl(calls[2].url);
    assert.equal(clearGlobalUrl.searchParams.get("scope"), "global");
    assert.equal(clearGlobalUrl.searchParams.has("all"), false);
    assert.equal(clearGlobalUrl.searchParams.has("project_id"), false);

    await deleteDictionaryEntries({ scope: "project", project_id: "p1" });
    const clearProjectUrl = parseUrl(calls[3].url);
    assert.equal(clearProjectUrl.searchParams.get("project_id"), "p1");
    assert.equal(clearProjectUrl.searchParams.has("all"), false);
    assert.equal(clearProjectUrl.searchParams.has("scope"), false);

    await deleteDictionaryEntries({ scope: "all" });
    const clearAllUrl = parseUrl(calls[4].url);
    assert.equal(clearAllUrl.searchParams.get("all"), "true");
    assert.equal(clearAllUrl.searchParams.has("scope"), false);

    await deleteDictionaryEntries({ scope: "global", words: ["a", "b"] });
    const multiUrl = parseUrl(calls[5].url);
    assert.equal(multiUrl.searchParams.get("scope"), "global");
    assert.equal(multiUrl.searchParams.has("word"), false);
    assert.deepEqual(jsonBody(calls[5].init), { scope: "global", words: ["a", "b"] });

    await assert.rejects(() => deleteDictionaryEntries({ scope: "project" }), /需要指定项目/);
    await assert.rejects(() => deleteDictionaryEntries({ scope: "all", word: "api" }), /all=true 只能用于清空全部字典/);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("dictionary extraction list and export hit the actual endpoints", async () => {
  const originalFetch = globalThis.fetch;
  const calls: FetchCall[] = [];
  try {
    stubFetch({ items: [], total: 0, offset: 0, limit: 100 }, calls);
    await listDictionaryExtractions({ project_id: "p1", offset: 20, limit: 10 });
    const listUrl = parseUrl(calls[0].url);
    assert.equal(listUrl.pathname, "/api/assets/dictionary/extractions");
    assert.equal(listUrl.searchParams.get("project_id"), "p1");
    assert.equal(listUrl.searchParams.get("offset"), "20");
    assert.equal(listUrl.searchParams.get("limit"), "10");

    stubResponse(
      () =>
        new Response("api\ndev\n", {
          status: 200,
          headers: {
            "Content-Type": "text/plain",
            "Content-Disposition": 'attachment; filename="dictionary.txt"',
          },
        }),
      calls,
    );
    const file = await exportDictionary({ project_id: "p1", scope: "all" });
    assert.equal(file.filename, "dictionary.txt");
    assert.equal(await file.blob.text(), "api\ndev\n");
    const exportUrl = parseUrl(calls[1].url);
    assert.equal(exportUrl.pathname, "/api/assets/dictionary/export");
    assert.equal(exportUrl.searchParams.get("project_id"), "p1");
    assert.equal(exportUrl.searchParams.get("scope"), "all");

    await assert.rejects(() => exportDictionary({ scope: "project" }), /需要指定项目/);
  } finally {
    globalThis.fetch = originalFetch;
  }
});
