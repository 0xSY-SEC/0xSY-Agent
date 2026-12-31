// Intercept records API/normalizers + risk-gate settings draft tests.
// Run: cd web && npm test
import assert from "node:assert/strict";
import test from "node:test";
import {
  buildConfigPatch,
  draftFromConfig,
  isDraftDirty,
  mapBackendConfigErrorToFields,
  parseExemptPathsText,
  RISK_GATE_EXEMPT_PATH_ERROR,
  validateDraft,
} from "@/components/settings/draft";
import { normalizeAppConfig, sanitizeConfigPatch } from "@/lib/config-api";
import {
  buildInterceptQuery,
  exportIntercepts,
  formatInterceptOperation,
  getInterceptStats,
  INTERCEPT_EMPTY_DESCRIPTION,
  interceptCategoryLabel,
  interceptEmptyCopy,
  interceptLevelLabel,
  interceptOutcomeLabel,
  isInterceptStreamEvent,
  listIntercepts,
  normalizeInterceptItem,
  normalizeInterceptList,
  normalizeInterceptStats,
} from "@/lib/intercepts";
import { NAV_ITEMS } from "@/lib/nav";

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

test("normalizeInterceptItem normalizes fields, aliases and defaults", () => {
  const item = normalizeInterceptItem({
    id: "log-1",
    time: 1760000000000,
    project_id: " p1 ",
    session_id: "s1",
    task_id: null,
    tool: "bash",
    operation: { command: "rm -rf /tmp/x" },
    target: "/tmp/x",
    reason: " 递归删除 ",
    level: "HIGH",
    category: "Delete",
    action: "requires_approval",
    outcome: "allow_session",
    decided_at: 1760000004000,
    decision: "allow_session",
    actor: "user",
    channel: "web",
    reused: true,
  });
  assert.ok(item);
  assert.equal(item.id, "log-1");
  assert.equal(item.time, 1760000000000);
  assert.equal(item.project_id, "p1");
  assert.equal(item.session_id, "s1");
  assert.equal(item.task_id, null);
  assert.equal(item.tool, "bash");
  assert.deepEqual(item.operation, { command: "rm -rf /tmp/x" });
  assert.equal(item.target, "/tmp/x");
  assert.equal(item.reason, "递归删除");
  assert.equal(item.level, "high");
  assert.equal(item.category, "delete");
  assert.equal(item.action, "requires_approval");
  assert.equal(item.outcome, "allowed");
  assert.equal(item.decided_at, 1760000004000);
  assert.equal(item.decision, "allow_session");
  assert.equal(item.actor, "user");
  assert.equal(item.channel, "web");
  assert.equal(item.reused, true);

  assert.equal(normalizeInterceptItem("not-an-object"), null);
  assert.equal(normalizeInterceptItem({}), null);

  const fallback = normalizeInterceptItem(
    {
      outcome: "canceled",
      level: "weird",
      category: "remote-destructive",
      time: 1760000000,
      reused: "true",
    },
    3,
  );
  assert.ok(fallback);
  assert.equal(fallback.outcome, "cancelled");
  assert.equal(fallback.level, "uncertain");
  assert.equal(fallback.category, "remote_destructive");
  assert.equal(fallback.time, 1760000000000);
  assert.equal(fallback.reused, true);
  assert.equal(fallback.id.endsWith(":3"), true);
});

test("normalizeInterceptList normalizes pagination and has_more", () => {
  const list = normalizeInterceptList({
    items: [{ id: "i1", time: 1760000000000, outcome: "allowed", level: "high", category: "delete" }],
    total: 3,
    offset: 1,
    limit: 1,
    has_more: true,
  });
  assert.equal(list.items.length, 1);
  assert.equal(list.total, 3);
  assert.equal(list.offset, 1);
  assert.equal(list.limit, 1);
  assert.equal(list.has_more, true);

  const inferred = normalizeInterceptList({
    items: [{ id: "a", time: 1 }],
    total: 5,
    offset: 0,
    limit: 2,
  });
  assert.equal(inferred.has_more, true);

  const empty = normalizeInterceptList(null);
  assert.deepEqual(empty, { items: [], total: 0, offset: 0, limit: 100, has_more: false });
});

test("normalizeInterceptStats parses counts, by_level and by_category", () => {
  const stats = normalizeInterceptStats({
    total: "12",
    pending: 1,
    allowed: 7,
    denied: 3,
    timeout: 1,
    cancelled: "0",
    by_level: { high: 9, medium: "2" },
    by_category: { delete: 8, "remote-destructive": 1, move: 2 },
  });
  assert.deepEqual(stats, {
    total: 12,
    pending: 1,
    allowed: 7,
    denied: 3,
    timeout: 1,
    cancelled: 0,
    by_level: { high: 9, medium: 2, uncertain: 0 },
    by_category: { delete: 8, remote_destructive: 1, move: 2 },
  });
  assert.equal(normalizeInterceptStats({ pending: 1, allowed: 2 }).total, 3);
  assert.deepEqual(normalizeInterceptStats(null).by_level, { high: 0, medium: 0, uncertain: 0 });
});

test("buildInterceptQuery serializes filters, skips all/blank and clamps paging", () => {
  const query = buildInterceptQuery({
    project_id: " p1 ",
    session_id: "s1",
    task_id: " ",
    outcome: "allowed",
    level: "high",
    category: "delete",
    q: " rm -rf /tmp ",
    since: 1000.4,
    until: 2000.6,
    offset: 50.2,
    limit: 25.8,
  });
  const search = new URLSearchParams(query);
  assert.equal(search.get("project_id"), "p1");
  assert.equal(search.get("session_id"), "s1");
  assert.equal(search.has("task_id"), false);
  assert.equal(search.get("outcome"), "allowed");
  assert.equal(search.get("level"), "high");
  assert.equal(search.get("category"), "delete");
  assert.equal(search.get("q"), "rm -rf /tmp");
  assert.equal(search.get("since"), "1000");
  assert.equal(search.get("until"), "2001");
  assert.equal(search.get("offset"), "50");
  assert.equal(search.get("limit"), "26");

  assert.equal(buildInterceptQuery({ outcome: "all", level: "all", category: "all", q: " " }, false), "");
  assert.equal(buildInterceptQuery({ outcome: "pending", offset: 10, limit: 20 }, false), "outcome=pending");
  assert.equal(buildInterceptQuery({ limit: 5000 }, true), "limit=1000");
});

test("intercept API functions call endpoints and surface backend errors", async () => {
  const originalFetch = globalThis.fetch;
  const calls: FetchCall[] = [];
  try {
    stubFetch(
      {
        items: [
          {
            id: "i1",
            time: 1760000000000,
            outcome: "allowed",
            level: "high",
            category: "delete",
            reused: true,
            operation: { command: "rm -rf /tmp/x" },
          },
        ],
        total: 1,
        offset: 0,
        limit: 100,
        has_more: false,
      },
      calls,
    );
    const list = await listIntercepts({ project_id: "p1", outcome: "allowed", offset: 0, limit: 100 });
    const listUrl = parseUrl(calls[0].url);
    assert.equal(listUrl.pathname, "/api/intercepts");
    assert.equal(listUrl.searchParams.get("project_id"), "p1");
    assert.equal(listUrl.searchParams.get("outcome"), "allowed");
    assert.equal(list.items[0].id, "i1");
    assert.equal(list.items[0].reused, true);
    assert.equal(formatInterceptOperation(list.items[0].operation), "rm -rf /tmp/x");

    stubFetch({ error: "bad filter" }, calls, 400);
    await assert.rejects(() => listIntercepts({ outcome: "allowed" }), /bad filter/);

    stubFetch(
      {
        total: 1,
        pending: 0,
        allowed: 1,
        denied: 0,
        timeout: 0,
        cancelled: 0,
        by_level: { high: 1 },
        by_category: { delete: 1 },
      },
      calls,
    );
    const stats = await getInterceptStats({ project_id: "p1", outcome: "allowed", offset: 10, limit: 5 });
    const statsUrl = parseUrl(calls[calls.length - 1].url);
    assert.equal(statsUrl.pathname, "/api/intercepts/stats");
    assert.equal(statsUrl.searchParams.get("project_id"), "p1");
    assert.equal(statsUrl.searchParams.get("outcome"), "allowed");
    assert.equal(statsUrl.searchParams.has("offset"), false);
    assert.equal(statsUrl.searchParams.has("limit"), false);
    assert.equal(stats.total, 1);

    stubResponse(
      () =>
        new Response('{"id":"i1"}\n', {
          status: 200,
          headers: {
            "Content-Type": "application/x-ndjson",
            "Content-Disposition": 'attachment; filename="intercepts-2026.jsonl"',
          },
        }),
      calls,
    );
    const file = await exportIntercepts({ project_id: "p1", level: "high" });
    const exportUrl = parseUrl(calls[calls.length - 1].url);
    assert.equal(exportUrl.pathname, "/api/intercepts/export");
    assert.equal(exportUrl.searchParams.get("project_id"), "p1");
    assert.equal(exportUrl.searchParams.get("level"), "high");
    assert.equal(exportUrl.searchParams.has("offset"), false);
    assert.equal(file.filename, "intercepts-2026.jsonl");
    assert.match(await file.blob.text(), /"i1"/);

    stubFetch({ error: "export failed" }, calls, 500);
    await assert.rejects(() => exportIntercepts({}), /export failed/);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("outcome / level / category labels map canonical values and aliases", () => {
  assert.equal(interceptOutcomeLabel("pending"), "等待审批");
  assert.equal(interceptOutcomeLabel("allowed"), "已批准");
  assert.equal(interceptOutcomeLabel("denied"), "已拒绝");
  assert.equal(interceptOutcomeLabel("timeout"), "超时");
  assert.equal(interceptOutcomeLabel("cancelled"), "已取消");
  assert.equal(interceptOutcomeLabel("allow_session"), "已批准");
  assert.equal(interceptOutcomeLabel("canceled"), "已取消");
  assert.equal(interceptLevelLabel("high"), "高风险");
  assert.equal(interceptLevelLabel("medium"), "中风险");
  assert.equal(interceptLevelLabel("uncertain"), "需确认");
  assert.equal(interceptCategoryLabel("delete"), "删除");
  assert.equal(interceptCategoryLabel("remote_destructive"), "远程破坏性操作");
  assert.equal(interceptCategoryLabel("interpreted"), "解释执行");
});

test("empty state copy, operation formatting and live refresh event detection", () => {
  const unfiltered = interceptEmptyCopy(false);
  assert.equal(unfiltered.title, "暂无拦截记录");
  assert.equal(unfiltered.description, "还没有拦截记录。Agent 执行删除、移动、覆盖等危险操作时会出现在这里。");
  assert.equal(unfiltered.description, INTERCEPT_EMPTY_DESCRIPTION);
  const filtered = interceptEmptyCopy(true);
  assert.match(filtered.title, /没有符合筛选条件/);
  assert.match(filtered.description, /重置筛选/);

  assert.equal(formatInterceptOperation({ command: "rm -rf /tmp/x" }), "rm -rf /tmp/x");
  assert.equal(formatInterceptOperation({ command: "rm -rf /tmp/x" }, true), '{\n  "command": "rm -rf /tmp/x"\n}');
  assert.equal(formatInterceptOperation("echo hi"), "echo hi");
  assert.equal(formatInterceptOperation(null), "—");

  assert.equal(isInterceptStreamEvent({ event: "risk_block", detail: {} }), true);
  assert.equal(isInterceptStreamEvent({ event: "approval", detail: { request_id: "r1" } }), true);
  assert.equal(isInterceptStreamEvent({ event: "approval", detail: { request_id: 1 } }), true);
  assert.equal(isInterceptStreamEvent({ event: "approval", detail: { request_id: "" } }), false);
  assert.equal(isInterceptStreamEvent({ event: "approval", detail: { reason: "ask" } }), false);
  assert.equal(isInterceptStreamEvent({ event: "tool_call", detail: { request_id: "r1" } }), false);
});

test("navigation places 拦截记录 right after 日志", () => {
  const titles = NAV_ITEMS.map((item) => item.title);
  const logsIndex = titles.indexOf("日志");
  assert.ok(logsIndex >= 0);
  assert.equal(titles[logsIndex + 1], "拦截记录");
  assert.equal(NAV_ITEMS[logsIndex + 1].href, "/intercepts");
});

test("risk_gate config normalizes and draft validates / builds a whole-block patch", () => {
  assert.deepEqual(normalizeAppConfig({}).risk_gate, {
    enabled: true,
    level: "high_and_medium",
    exempt_paths: [],
  });
  const configured = normalizeAppConfig({
    model: "test-model",
    risk_gate: { enabled: false, level: "all_writes", exempt_paths: [" /tmp/a ", "", "/var/b/"] },
  });
  assert.deepEqual(configured.risk_gate, {
    enabled: false,
    level: "all_writes",
    exempt_paths: ["/tmp/a", "/var/b/"],
  });
  assert.deepEqual(sanitizeConfigPatch({ risk_gate: { enabled: false, level: "high", exempt_paths: ["/data"] } }), {
    risk_gate: { enabled: false, level: "high", exempt_paths: ["/data"] },
  });

  const snapshot = normalizeAppConfig({
    model: "test-model",
    risk_gate: { enabled: true, level: "high_and_medium", exempt_paths: ["/tmp/scratch/"] },
  });
  const draft = draftFromConfig(snapshot);
  assert.equal(draft.risk_gate_enabled, true);
  assert.equal(draft.risk_gate_level, "high_and_medium");
  assert.equal(draft.risk_gate_exempt_paths_text, "/tmp/scratch/");
  assert.equal(isDraftDirty(draft, snapshot), false);
  assert.deepEqual(validateDraft(draft), {});

  assert.deepEqual(parseExemptPathsText(" /tmp/a \r\n\n/var/b/ "), ["/tmp/a", "/var/b/"]);
  const onlyDisabled = { ...draft, risk_gate_enabled: false };
  assert.equal(isDraftDirty(onlyDisabled, snapshot), true);
  assert.deepEqual(buildConfigPatch(onlyDisabled, snapshot), {
    risk_gate: { enabled: false, level: "high_and_medium", exempt_paths: ["/tmp/scratch/"] },
  });

  const edited = {
    ...draft,
    risk_gate_enabled: false,
    risk_gate_level: "high" as const,
    risk_gate_exempt_paths_text: " /tmp/a \n\n/var/b/ ",
  };
  assert.deepEqual(buildConfigPatch(edited, snapshot), {
    risk_gate: { enabled: false, level: "high", exempt_paths: ["/tmp/a", "/var/b/"] },
  });

  const invalid = { ...draft, risk_gate_exempt_paths_text: "/tmp/ok\nrelative/path" };
  assert.equal(validateDraft(invalid).risk_gate_exempt_paths, RISK_GATE_EXEMPT_PATH_ERROR);
  assert.deepEqual(mapBackendConfigErrorToFields("免确认路径必须是绝对路径"), {
    risk_gate_exempt_paths: RISK_GATE_EXEMPT_PATH_ERROR,
  });
  assert.ok(mapBackendConfigErrorToFields('invalid risk gate level "foo"').risk_gate_level);
});
