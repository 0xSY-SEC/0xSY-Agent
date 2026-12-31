// Log center + editable config tests.
// Run: cd web && npm test
import assert from "node:assert/strict";
import test from "node:test";
import { normalizeAppConfig, sanitizeConfigPatch } from "@/lib/config-api";
import {
  clearLogs,
  compactLogDetail,
  exportLogs,
  getLogFacets,
  LOG_CATEGORY_OPTIONS,
  listLogs,
  logCategoryLabel,
  logDetailEntries,
  logDetailValueText,
  logEventDetailEntries,
  logEventLabel,
  logLevelLabel,
  normalizeLogFacets,
  normalizeLogItem,
  normalizeLogList,
  normalizeLogTime,
  openLogStream,
  parseLocalDateTime,
  parseLogStreamEvent,
  parseLogStreamFrame,
  resolveLogTimeWindow,
} from "@/lib/logs";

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

test("log normalizers map time, category, level and detail fields", () => {
  assert.equal(normalizeLogTime(1_700_000_000), 1_700_000_000_000);
  assert.equal(normalizeLogTime(1_700_000_000_123), 1_700_000_000_123);
  assert.equal(normalizeLogTime("2026-01-02T03:04:05Z"), Date.parse("2026-01-02T03:04:05Z"));
  assert.equal(normalizeLogTime(0), null);
  assert.equal(normalizeLogTime("bad"), null);

  const log = normalizeLogItem({
    id: "log-1",
    time: 1_700_000_000,
    category: "pentest",
    level: "warning",
    event: "tool_call",
    message: "工具调用完成",
    project_id: "p1",
    session_id: "s1",
    task_id: "t1",
    detail: { count: 3 },
  });
  assert.ok(log);
  assert.equal(log.id, "log-1");
  assert.equal(log.time, 1_700_000_000_000);
  assert.equal(log.category, "pentest");
  assert.equal(log.level, "warn");
  assert.equal(log.event, "tool_call");
  assert.deepEqual(log.detail, { count: 3 });
  assert.deepEqual(
    LOG_CATEGORY_OPTIONS.map((option) => option.value),
    ["pentest", "model", "system"],
  );
  assert.equal(logCategoryLabel("model"), "模型调用");
  assert.equal(logCategoryLabel("penetration"), "渗透测试");
  assert.equal(logLevelLabel("fatal"), "错误");
  assert.equal(logEventLabel("tool_call", "pentest"), "工具调用");
  assert.equal(logEventLabel("scope_reject", "pentest"), "授权范围拒绝");
  assert.equal(logEventLabel("risk_block", "pentest"), "危险操作拦截");
  assert.equal(logEventLabel("approval", "pentest"), "审批");
  assert.equal(logEventLabel("llm_request", "model"), "模型调用");
  assert.equal(logEventLabel("service_start", "system"), "服务启动");
  assert.equal(logEventLabel("service_stop", "system"), "服务停止");
  assert.equal(logEventLabel("task_start", "system"), "后台任务开始");
  assert.equal(logEventLabel("task_end", "system"), "后台任务结束");
  assert.equal(logEventLabel("browser_start_failed", "system"), "浏览器启动失败");
  assert.equal(logEventLabel("task_start"), "后台任务开始");
  assert.equal(logEventLabel("new_custom_event", "pentest"), "new_custom_event");

  const fallback = normalizeLogItem({ message: "only message" }, 4);
  assert.ok(fallback);
  assert.equal(fallback.id, "0::4");
  assert.equal(fallback.category, "system");
  assert.equal(fallback.level, "info");
  assert.equal(normalizeLogItem(null), null);

  const list = normalizeLogList({ items: [log, { bad: true }], total: 9, offset: 0, limit: 100 });
  assert.equal(list.items.length, 1);
  assert.equal(list.total, 9);
  assert.equal(list.offset, 0);
  assert.equal(list.limit, 100);
  assert.equal(list.has_more, true);
  const lastPage = normalizeLogList({ items: [log], total: 1, offset: 0, limit: 100, has_more: false });
  assert.equal(lastPage.has_more, false);

  const facets = normalizeLogFacets({
    categories: ["pentest", { value: "system" }],
    levels: { info: 3, error: 1 },
    events: ["tool_call"],
  });
  assert.deepEqual(facets, {
    categories: ["pentest", "system"],
    levels: ["info", "error"],
    events: ["tool_call"],
  });
});

test("log detail entries flatten objects, JSON strings and primitives; long values render full text", () => {
  assert.deepEqual(logDetailEntries({ a: 1, b: { c: 2 } }), [
    { key: "a", value: 1 },
    { key: "b", value: { c: 2 } },
  ]);
  assert.deepEqual(logDetailEntries('{"x":"y"}'), [{ key: "x", value: "y" }]);
  assert.deepEqual(logDetailEntries("plain text"), [{ key: "detail", value: "plain text" }]);
  assert.deepEqual(logDetailEntries([1, 2]), [
    { key: "0", value: 1 },
    { key: "1", value: 2 },
  ]);
  assert.deepEqual(logDetailEntries(null), []);
  assert.equal(logDetailValueText({ a: 1 }), '{\n  "a": 1\n}');
  assert.equal(logDetailValueText(null), "—");
  assert.equal(compactLogDetail("raw"), "raw");
  assert.match(compactLogDetail({ a: 1 }), /"a":1/);
});

test("logEventDetailEntries fixes order, labels and formatting for tool_call/scope_reject/risk_block/llm_request", () => {
  const toolCall = logEventDetailEntries("tool_call", {
    error: "permission denied",
    result_summary: "failed to run",
    params: { command: "id" },
    duration_ms: 1234.6,
    success: false,
    tool: "bash",
  });
  assert.deepEqual(
    toolCall.map((entry) => entry.key),
    ["tool", "success", "duration_ms", "params", "result_summary", "error"],
  );
  assert.deepEqual(
    toolCall.map((entry) => entry.label),
    ["工具名称", "是否成功", "耗时", "参数", "结果摘要", "错误信息"],
  );
  assert.equal(toolCall[0].text, "bash");
  assert.equal(toolCall[1].text, "否");
  assert.equal(toolCall[2].text, "1235 ms");
  assert.match(toolCall[3].text, /"command": "id"/);
  assert.equal(toolCall[4].text, "failed to run");
  assert.equal(toolCall[5].text, "permission denied");

  const scopeReject = logEventDetailEntries("scope_reject", {
    tool: "bash",
    reason: "命令包含范围外目标",
    command: "curl https://evil.example",
  });
  assert.deepEqual(
    scopeReject.map((entry) => entry.key),
    ["command", "reason", "tool"],
  );
  assert.deepEqual(
    scopeReject.map((entry) => entry.label),
    ["被拒绝的命令", "拒绝原因", "工具名称"],
  );
  assert.equal(scopeReject[0].text, "curl https://evil.example");
  assert.equal(scopeReject[1].text, "命令包含范围外目标");

  const riskBlock = logEventDetailEntries("risk_block", {
    tool: "bash",
    action: "requires_approval",
    risk_level: "high",
    reason: "destructive command",
    operation: "rm -rf /tmp/demo",
  });
  assert.deepEqual(
    riskBlock.map((entry) => entry.key),
    ["operation", "risk_level", "reason", "action", "tool"],
  );
  assert.deepEqual(
    riskBlock.map((entry) => entry.label),
    ["操作内容", "风险级别", "原因", "处理方式", "工具名称"],
  );
  assert.equal(riskBlock[3].text, "转审批");
  assert.equal(logEventDetailEntries("risk_block", { action: "denied" })[0].text, "直接拒绝");

  const llm = logEventDetailEntries("llm_request", {
    model: "claude-opus",
    input_tokens: 100,
    output_tokens: 25,
    cache_read_input_tokens: 80,
    cache_creation_input_tokens: 10,
    total_tokens: 215,
    duration_ms: 500,
    error: null,
  });
  assert.deepEqual(
    llm.map((entry) => entry.key),
    [
      "model",
      "duration_ms",
      "input_tokens",
      "output_tokens",
      "error",
      "cache_read_input_tokens",
      "cache_creation_input_tokens",
      "total_tokens",
    ],
  );
  assert.deepEqual(
    llm.map((entry) => entry.label),
    ["模型", "耗时", "输入 Token", "输出 Token", "错误信息", "缓存读取 Token", "缓存写入 Token", "总 Token"],
  );
  assert.equal(llm[1].text, "500 ms");
  assert.equal(llm[2].text, "100");
  assert.equal(llm[3].text, "25");
  assert.equal(llm[4].text, "—");

  const unknown = logEventDetailEntries("source_query", { source: "fofa", result_count: 7 });
  assert.deepEqual(
    unknown.map((entry) => [entry.key, entry.label]),
    [
      ["source", "source"],
      ["result_count", "result_count"],
    ],
  );
});

test("resolveLogTimeWindow computes presets and custom ranges with validation", () => {
  const anchor = 1_700_000_000_000;
  assert.deepEqual(resolveLogTimeWindow("all", anchor, "", ""), { since: null, until: null, error: null });
  assert.deepEqual(resolveLogTimeWindow("15m", anchor, "", ""), {
    since: anchor - 15 * 60 * 1000,
    until: null,
    error: null,
  });
  assert.deepEqual(resolveLogTimeWindow("7d", anchor, "", ""), {
    since: anchor - 7 * 24 * 60 * 60 * 1000,
    until: null,
    error: null,
  });

  const from = "2026-01-02T03:04";
  const to = "2026-01-02T05:06";
  const fromMs = new Date(from).getTime();
  const toMs = new Date(to).getTime();
  assert.equal(parseLocalDateTime(from), fromMs);
  assert.equal(parseLocalDateTime(to, true), toMs + 59_999);
  assert.equal(parseLocalDateTime("  "), null);
  assert.equal(parseLocalDateTime("not-a-date"), null);
  const custom = resolveLogTimeWindow("custom", anchor, from, to);
  assert.equal(custom.error, null);
  assert.equal(custom.since, fromMs);
  assert.equal(custom.until, toMs + 59_999);

  assert.match(resolveLogTimeWindow("custom", anchor, "", "").error ?? "", /请填写/);
  assert.match(resolveLogTimeWindow("custom", anchor, "bad", "").error ?? "", /开始时间格式无效/);
  assert.match(resolveLogTimeWindow("custom", anchor, "", "bad").error ?? "", /结束时间格式无效/);
  assert.match(resolveLogTimeWindow("custom", anchor, to, from).error ?? "", /开始时间不能晚于结束时间/);
});

test("listLogs sends all filters and parses response", async () => {
  const originalFetch = globalThis.fetch;
  const calls: FetchCall[] = [];
  try {
    stubFetch(
      {
        items: [
          {
            id: "l1",
            time: 1_700_000_000,
            category: "pentest",
            level: "error",
            event: "scan.failed",
            message: "boom",
            project_id: "p1",
            session_id: "s1",
            task_id: "t1",
          },
        ],
        total: 31,
        offset: 10,
        limit: 20,
        has_more: true,
      },
      calls,
    );
    const res = await listLogs({
      project_id: "p1",
      session_id: "s1",
      task_id: "t1",
      category: "penetration",
      level: "warning",
      event: "tool_call",
      q: "keyword",
      since: 1000,
      until: 2000,
      offset: 10,
      limit: 20,
    });
    assert.equal(res.items.length, 1);
    assert.equal(res.items[0].category, "pentest");
    assert.equal(res.total, 31);
    assert.equal(res.has_more, true);
    const url = parseUrl(calls[0].url);
    assert.equal(url.pathname, "/api/logs");
    assert.equal(url.searchParams.get("project_id"), "p1");
    assert.equal(url.searchParams.get("session_id"), "s1");
    assert.equal(url.searchParams.get("task_id"), "t1");
    assert.equal(url.searchParams.get("category"), "pentest");
    assert.equal(url.searchParams.get("level"), "warn");
    assert.equal(url.searchParams.get("event"), "tool_call");
    assert.equal(url.searchParams.get("q"), "keyword");
    assert.equal(url.searchParams.get("since"), "1000");
    assert.equal(url.searchParams.get("until"), "2000");
    assert.equal(url.searchParams.get("offset"), "10");
    assert.equal(url.searchParams.get("limit"), "20");
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("getLogFacets and exportLogs omit paging and keep filters", async () => {
  const originalFetch = globalThis.fetch;
  const calls: FetchCall[] = [];
  try {
    stubFetch({ categories: ["pentest"], levels: ["info"], events: [] }, calls);
    const facets = await getLogFacets({ project_id: "p1", category: "penetration", offset: 5, limit: 10 });
    assert.deepEqual(facets.categories, ["pentest"]);
    const facetUrl = parseUrl(calls[0].url);
    assert.equal(facetUrl.pathname, "/api/logs/facets");
    assert.equal(facetUrl.searchParams.get("project_id"), "p1");
    assert.equal(facetUrl.searchParams.get("category"), "pentest");
    assert.equal(facetUrl.searchParams.has("offset"), false);
    assert.equal(facetUrl.searchParams.has("limit"), false);

    stubResponse(
      () =>
        new Response("log line 1\nlog line 2\n", {
          status: 200,
          headers: {
            "Content-Type": "text/plain",
            "Content-Disposition": 'attachment; filename="logs-2026.txt"',
          },
        }),
      calls,
    );
    const file = await exportLogs({ task_id: "t1", level: "error", offset: 99, limit: 10 });
    assert.equal(file.filename, "logs-2026.txt");
    assert.equal(await file.blob.text(), "log line 1\nlog line 2\n");
    const exportUrl = parseUrl(calls[1].url);
    assert.equal(exportUrl.pathname, "/api/logs/export");
    assert.equal(exportUrl.searchParams.get("task_id"), "t1");
    assert.equal(exportUrl.searchParams.get("level"), "error");
    assert.equal(exportUrl.searchParams.has("offset"), false);
    assert.equal(exportUrl.searchParams.has("limit"), false);

    stubResponse(() => new Response(JSON.stringify({ error: "export denied" }), { status: 403 }), calls);
    await assert.rejects(() => exportLogs({ project_id: "p1" }), /export denied/);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("parseLogStreamEvent accepts direct logs and envelopes, ignores heartbeats", () => {
  const direct = parseLogStreamEvent(
    JSON.stringify({
      id: "l1",
      time: 1_700_000_000,
      category: "system",
      level: "info",
      event: "server.started",
      message: "ready",
    }),
  );
  assert.ok(direct);
  assert.equal(direct.id, "l1");
  assert.equal(direct.time, 1_700_000_000_000);

  const wrappedLog = parseLogStreamEvent(
    JSON.stringify({ type: "log", log: { id: "l2", event: "e", message: "m", category: "model", level: "ok" } }),
  );
  assert.ok(wrappedLog);
  assert.equal(wrappedLog.id, "l2");
  assert.equal(wrappedLog.category, "model");
  assert.equal(wrappedLog.level, "info");

  const recordFrame = parseLogStreamFrame(
    JSON.stringify({
      type: "log",
      record: {
        id: "l4",
        time: 1_700_000_000_000,
        category: "pentest",
        level: "info",
        event: "tool_call",
        message: "query done",
        detail: { count: 1 },
      },
    }),
  );
  assert.ok(recordFrame);
  assert.equal(recordFrame.type, "log");
  if (recordFrame.type === "log") {
    assert.equal(recordFrame.log.id, "l4");
    assert.equal(recordFrame.log.category, "pentest");
  }
  assert.deepEqual(parseLogStreamFrame(JSON.stringify({ type: "clear" })), { type: "clear" });
  assert.equal(parseLogStreamEvent(JSON.stringify({ type: "clear" })), null);

  const wrappedData = parseLogStreamEvent(
    JSON.stringify({ type: "log", data: { id: "l3", event: "e2", message: "m2" } }),
  );
  assert.ok(wrappedData);
  assert.equal(wrappedData.id, "l3");

  assert.equal(parseLogStreamEvent(JSON.stringify({ type: "hello" })), null);
  assert.equal(parseLogStreamEvent(JSON.stringify({ type: "heartbeat" })), null);
  assert.equal(parseLogStreamEvent("[DONE]"), null);
  assert.equal(parseLogStreamEvent("not json"), null);
});

test("openLogStream builds /api/logs/stream, dispatches record/clear frames and returns disposer", () => {
  const originalEventSource = globalThis.EventSource;
  const originalWindow = (globalThis as { window?: unknown }).window;
  const instances: Array<{
    url: string;
    onmessage: ((event: { data: string }) => void) | null;
    closed: boolean;
  }> = [];
  class FakeEventSource {
    url: string;
    onopen: ((event: Event) => void) | null = null;
    onmessage: ((event: { data: string }) => void) | null = null;
    onerror: ((event: Event) => void) | null = null;
    readyState = 0;
    closed = false;
    constructor(url: string) {
      this.url = url;
      instances.push(this);
    }
    addEventListener() {
      // no named events in use
    }
    close() {
      this.closed = true;
    }
  }
  try {
    (globalThis as { window?: unknown }).window = {
      setTimeout,
      clearTimeout,
      location: { origin: "http://localhost" },
    };
    (globalThis as unknown as { EventSource: typeof EventSource }).EventSource = FakeEventSource as never;
    const seen: string[] = [];
    let cleared = 0;
    const dispose = openLogStream(
      {
        onEvent: (log) => seen.push(log.id),
        onClear: () => {
          cleared += 1;
        },
        onOpen: () => undefined,
      },
      { task_id: "t1", category: "pentest", level: "warning", q: "x", offset: 10, limit: 20, since: 123 },
    );
    assert.equal(typeof dispose, "function");
    assert.equal(instances.length, 1);
    const url = parseUrl(instances[0].url);
    assert.equal(url.pathname, "/api/logs/stream");
    assert.equal(url.searchParams.get("task_id"), "t1");
    assert.equal(url.searchParams.get("category"), "pentest");
    assert.equal(url.searchParams.get("level"), "warn");
    assert.equal(url.searchParams.get("q"), "x");
    assert.equal(url.searchParams.has("offset"), false);
    assert.equal(url.searchParams.has("since"), false);

    instances[0].onmessage?.({
      data: JSON.stringify({
        type: "log",
        record: { id: "l9", event: "tool_call", message: "ok", category: "pentest", level: "info", time: 1 },
      }),
    });
    instances[0].onmessage?.({
      data: JSON.stringify({ type: "clear" }),
    });
    assert.deepEqual(seen, ["l9"]);
    assert.equal(cleared, 1);
    dispose();
  } finally {
    (globalThis as unknown as { EventSource: typeof EventSource }).EventSource = originalEventSource;
    if (originalWindow === undefined) delete (globalThis as { window?: unknown }).window;
    else (globalThis as { window?: unknown }).window = originalWindow;
  }
});

test("clearLogs requires a scope, rejects mixed all, and calls DELETE /api/logs", async () => {
  const originalFetch = globalThis.fetch;
  const calls: FetchCall[] = [];
  try {
    stubFetch({ ok: true, deleted: 5 }, calls);
    const res = await clearLogs({ project_id: "p1" });
    assert.deepEqual(res, { ok: true, deleted: 5 });
    const url = parseUrl(calls[0].url);
    assert.equal(url.pathname, "/api/logs");
    assert.equal(calls[0].init?.method, "DELETE");
    assert.equal(url.searchParams.get("project_id"), "p1");
    assert.equal(url.searchParams.has("all"), false);

    await clearLogs({ all: true });
    const allUrl = parseUrl(calls[1].url);
    assert.equal(allUrl.searchParams.get("all"), "true");

    await clearLogs({ session_id: "s1" });
    const sessionUrl = parseUrl(calls[2].url);
    assert.equal(sessionUrl.searchParams.get("session_id"), "s1");

    await assert.rejects(() => clearLogs({}), /project_id、session_id 或 all=true/);
    await assert.rejects(() => clearLogs({ all: true, project_id: "p1" }), /不能与 project_id 或 session_id 同时使用/);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("log_retention_days is parsed with default 30 and whitelisted in config patches", () => {
  assert.equal(normalizeAppConfig({ log_retention_days: 45 }).log_retention_days, 45);
  assert.equal(normalizeAppConfig({}).log_retention_days, 30);
  assert.equal(normalizeAppConfig({ log_retention_days: 0 }).log_retention_days, 30);
  assert.deepEqual(sanitizeConfigPatch({ log_retention_days: 45 }), { log_retention_days: 45 });
});
