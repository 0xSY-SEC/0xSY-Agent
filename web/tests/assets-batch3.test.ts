// Batch 3 + second-batch task client tests for `lib/assets.ts`.
// Run: cd web && npm test
import assert from "node:assert/strict";
import test from "node:test";
import {
  cancelAssetTask,
  exportAssets,
  exportDueDiligenceReport,
  getAssetTask,
  getDueDiligenceReport,
  normalizeCollectTask,
  normalizeDueDiligenceReport,
  parseAttachmentFilename,
  startDomainBrute,
  startDueDiligence,
  startHostCollide,
  startPortScan,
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

function stubResponse(build: (input: RequestInfo | URL, init?: RequestInit) => Response, calls: FetchCall[]): void {
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    calls.push({ url: String(input), init });
    return build(input, init);
  }) as typeof fetch;
}

function parseUrl(raw: string): URL {
  return new URL(raw, "http://localhost");
}

function headerValue(init: RequestInit | undefined, name: string): string | null {
  const headers = init?.headers;
  if (!headers) return null;
  if (headers instanceof Headers) return headers.get(name);
  const entries = Array.isArray(headers) ? headers : Object.entries(headers);
  for (const [key, value] of entries) {
    if (key.toLowerCase() === name.toLowerCase()) return String(value);
  }
  return null;
}

const SNAPSHOT = {
  id: "task-1",
  status: "pending",
  progress: { done: 0, total: 1, percent: 0, message: "等待开始" },
  domain: "example.com",
  error: null,
  created_at: 1700000000000,
  updated_at: 1700000000000,
};

test("startDomainBrute assembles the request body and enforces scope", async () => {
  const originalFetch = globalThis.fetch;
  const calls: FetchCall[] = [];
  try {
    stubFetch(SNAPSHOT, calls);
    await startDomainBrute({
      domain: "example.com",
      words: ["api", "dev"],
      sources: ["roots", "words"],
      status_probe: false,
      max_candidates: 500,
      project_id: "p1",
      session_id: "s1",
    });
    assert.equal(calls.length, 1);
    assert.equal(calls[0].init?.method, "POST");
    assert.equal(parseUrl(calls[0].url).pathname, "/api/assets/brute/domain");
    assert.deepEqual(JSON.parse(String(calls[0].init?.body)), {
      domain: "example.com",
      words: ["api", "dev"],
      sources: ["roots", "words"],
      status_probe: false,
      max_candidates: 500,
      project_id: "p1",
      session_id: "s1",
    });

    await assert.rejects(() => startDomainBrute({ domain: "example.com" }), /项目或会话范围/);
    assert.equal(calls.length, 1);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("startHostCollide assembles targets/hosts/ports/paths/limits and scope", async () => {
  const originalFetch = globalThis.fetch;
  const calls: FetchCall[] = [];
  try {
    stubFetch(SNAPSHOT, calls);
    await startHostCollide({
      targets: ["example.com", "10.0.0.5"],
      hosts: ["admin.example.com"],
      ports: [80, 443],
      paths: ["/", "/admin"],
      max_requests: 600,
      timeout_ms: 8000,
      project_id: "p1",
    });
    assert.equal(calls.length, 1);
    assert.equal(calls[0].init?.method, "POST");
    assert.equal(parseUrl(calls[0].url).pathname, "/api/assets/collide/host");
    assert.deepEqual(JSON.parse(String(calls[0].init?.body)), {
      targets: ["example.com", "10.0.0.5"],
      hosts: ["admin.example.com"],
      ports: [80, 443],
      paths: ["/", "/admin"],
      max_requests: 600,
      timeout_ms: 8000,
      project_id: "p1",
    });

    await assert.rejects(() => startHostCollide({ targets: [], project_id: "p1" }), /至少一个目标/);
    await assert.rejects(() => startHostCollide({ targets: ["example.com"] }), /项目或会话范围/);
    assert.equal(calls.length, 1);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("startPortScan assembles the body and adds the confirmation header only when confirmed", async () => {
  const originalFetch = globalThis.fetch;
  const calls: FetchCall[] = [];
  try {
    stubFetch(SNAPSHOT, calls);
    await startPortScan({
      mode: "verify",
      targets: ["10.0.0.5"],
      ports: "80,443,1000-2000",
      verify_out_of_scope: false,
      max_hosts: 128,
      project_id: "p1",
      session_id: "s1",
    });
    assert.equal(calls.length, 1);
    assert.equal(parseUrl(calls[0].url).pathname, "/api/assets/scan/port");
    assert.deepEqual(JSON.parse(String(calls[0].init?.body)), {
      mode: "verify",
      targets: ["10.0.0.5"],
      ports: "80,443,1000-2000",
      verify_out_of_scope: false,
      max_hosts: 128,
      project_id: "p1",
      session_id: "s1",
    });
    assert.equal(headerValue(calls[0].init, "X-Asset-Confirm-Out-Of-Scope"), null);

    stubFetch(SNAPSHOT, calls);
    await startPortScan({
      mode: "both",
      targets: ["203.0.113.30"],
      verify_out_of_scope: true,
      project_id: "p1",
    });
    assert.equal(calls.length, 2);
    assert.equal(JSON.parse(String(calls[1].init?.body)).verify_out_of_scope, true);
    assert.equal(headerValue(calls[1].init, "X-Asset-Confirm-Out-Of-Scope"), "true");

    // Omitting verify_out_of_scope never sends the header either.
    stubFetch(SNAPSHOT, calls);
    await startPortScan({ mode: "import", project_id: "p1" });
    assert.equal(headerValue(calls[2].init, "X-Asset-Confirm-Out-Of-Scope"), null);
    assert.equal("verify_out_of_scope" in JSON.parse(String(calls[2].init?.body)), false);

    await assert.rejects(() => startPortScan({ mode: "bogus" as never, project_id: "p1" }), /模式无效/);
    assert.equal(calls.length, 3);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("getAssetTask / cancelAssetTask use each task kind's progress and cancel paths", async () => {
  const originalFetch = globalThis.fetch;
  const calls: FetchCall[] = [];
  const expected: Record<string, string> = {
    domain_collect: "/api/assets/collect/domain",
    domain_brute: "/api/assets/brute/domain",
    host_collide: "/api/assets/collide/host",
    port_scan: "/api/assets/collect/domain",
    due_diligence: "/api/assets/due-diligence/tasks",
  };
  try {
    for (const [kind, base] of Object.entries(expected)) {
      stubFetch(SNAPSHOT, calls);
      await getAssetTask(kind as never, "task-1", { project_id: "p1", session_id: "s1" });
      const poll = calls[calls.length - 1];
      assert.equal(poll.init?.method, undefined);
      const pollUrl = parseUrl(poll.url);
      assert.equal(pollUrl.pathname, `${base}/task-1`, kind);
      assert.equal(pollUrl.searchParams.get("project_id"), "p1");
      assert.equal(pollUrl.searchParams.get("session_id"), "s1");

      stubFetch(SNAPSHOT, calls);
      await cancelAssetTask(kind as never, "task-1", { project_id: "p1", session_id: "s1" });
      const cancelCall = calls[calls.length - 1];
      assert.equal(cancelCall.init?.method, "POST");
      const cancelUrl = parseUrl(cancelCall.url);
      assert.equal(cancelUrl.pathname, `${base}/task-1/cancel`, kind);
      assert.equal(cancelUrl.searchParams.get("project_id"), "p1");
      assert.equal(cancelUrl.searchParams.get("session_id"), "s1");
    }
    const before = calls.length;
    await assert.rejects(() => getAssetTask("port_scan", "task-1", {}), /项目或会话范围/);
    await assert.rejects(() => cancelAssetTask("port_scan", "task-1", {}), /项目或会话范围/);
    assert.equal(calls.length, before);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("startDueDiligence sends entid from the form (manual or candidate) and omits it when blank", async () => {
  const originalFetch = globalThis.fetch;
  const calls: FetchCall[] = [];
  try {
    stubFetch({ ...SNAPSHOT, domain: "腾讯科技" }, calls);
    await startDueDiligence({
      company: " 腾讯科技 ",
      entid: "E1",
      max_queries: 25,
      project_id: "p1",
    });
    assert.equal(calls.length, 1);
    assert.equal(calls[0].init?.method, "POST");
    assert.equal(parseUrl(calls[0].url).pathname, "/api/assets/due-diligence");
    assert.deepEqual(JSON.parse(String(calls[0].init?.body)), {
      company: "腾讯科技",
      entid: "E1",
      max_queries: 25,
      project_id: "p1",
    });

    stubFetch({ ...SNAPSHOT, domain: "腾讯科技" }, calls);
    await startDueDiligence({ company: "腾讯科技", entid: "  ", project_id: "p1" });
    assert.equal("entid" in JSON.parse(String(calls[1].init?.body)), false);

    await assert.rejects(() => startDueDiligence({ company: "腾讯科技" }), /项目或会话范围/);
    await assert.rejects(() => startDueDiligence({ company: "", project_id: "p1" }), /企业名称/);
    assert.equal(calls.length, 2);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("normalizeCollectTask reads structured due diligence candidates and tolerates their absence", () => {
  const withCandidates = normalizeCollectTask({
    id: "task-dd",
    status: "failed",
    progress: { done: 1, total: 12, percent: 8, message: "需要选择企业" },
    domain: "示例科技",
    error: "企业搜索返回多个候选，请选择 entid 后重试",
    created_at: 1700000000000,
    updated_at: 1700000001000,
    candidates: [
      { name: "示例;科技有限公司", entid: "E1" },
      { name: "腾讯科技(深圳)有限公司", entid: "E2" },
      { name: "缺少标识" },
      { name: "重复标识", entid: "E1" },
    ],
  });
  assert.ok(withCandidates);
  assert.deepEqual(withCandidates.candidates, [
    { name: "示例;科技有限公司", entid: "E1" },
    { name: "腾讯科技(深圳)有限公司", entid: "E2" },
  ]);

  const withoutCandidates = normalizeCollectTask({
    id: "task-running",
    status: "running",
    progress: { done: 0, total: 2, percent: 0, message: "" },
    domain: "example.com",
    error: null,
    created_at: 1700000000000,
    updated_at: 1700000000000,
  });
  assert.ok(withoutCandidates);
  assert.deepEqual(withoutCandidates.candidates, []);
  assert.equal(withCandidates.domain, "示例科技");
});

test("normalizeDueDiligenceReport parses the structured report and partial status", () => {
  const report = normalizeDueDiligenceReport({
    ok: true,
    report_id: "r1",
    asset_id: 42,
    project_id: "p1",
    session_id: "s1",
    queried_at: 1700000000000,
    query_date: "2023-11-14",
    company_name: "腾讯科技（深圳）有限公司",
    entid: "E1",
    credit_code: "914403007000000000",
    risk_rating: "需要关注",
    risk_score: 5,
    rating_rules: "规则 v1",
    rating_basis: [
      {
        dimension: "administrative_penalty",
        label: "行政处罚",
        queried: true,
        record_count: 1,
        severity: "中",
        weight: 5,
        contribution: 5,
        note: "行政处罚 1 条",
      },
    ],
    rating_basis_summary: "行政处罚 1 条；结论依据：存在风险记录",
    basic_info: { name: "腾讯科技（深圳）有限公司", legal_person: "马化腾", record_count: 1 },
    equity_structure: [{ name: "股东甲", ratio: "60%" }],
    equity_structure_total: 2,
    key_personnel: [{ name: "马化腾", position: "董事长" }],
    key_personnel_total: 1,
    investments: [],
    investments_total: 0,
    recent_changes: [{ date: "2024-01-01", item: "注册资本变更", before: "1", after: "2" }],
    recent_changes_total: 1,
    risk_info: {
      administrative_penalty: {
        label: "行政处罚",
        status: "ok",
        record_count: 1,
        records: [{ reason: "示例" }],
        records_truncated: false,
        error: null,
      },
    },
    comprehensive_judgment: "综合判断内容",
    suggestions: ["建议一", "建议二"],
    dimension_status: [
      { dimension: "basic_info", label: "企业基本信息", status: "ok", record_count: 1 },
      { dimension: "investments", label: "对外投资", status: "not_queried", error: "查询次数已达上限" },
    ],
    queries_used: 12,
    queries_limit: 50,
    partial: true,
    warnings: ["对外投资 未查询"],
    markdown: "# 报告",
  });
  assert.ok(report);
  assert.equal(report.ok, true);
  assert.equal(report.report_id, "r1");
  assert.equal(report.asset_id, "42");
  assert.equal(report.project_id, "p1");
  assert.equal(report.session_id, "s1");
  assert.equal(report.company_name, "腾讯科技（深圳）有限公司");
  assert.equal(report.credit_code, "914403007000000000");
  assert.equal(report.risk_rating, "需要关注");
  assert.equal(report.risk_score, 5);
  assert.equal(report.rating_basis.length, 1);
  assert.equal(report.rating_basis[0].contribution, 5);
  assert.equal(report.equity_structure_total, 2);
  assert.equal(report.key_personnel.length, 1);
  assert.equal(report.recent_changes[0].item, "注册资本变更");
  assert.equal(report.dimension_status[1].status, "not_queried");
  assert.equal(report.dimension_status[1].error, "查询次数已达上限");
  assert.equal(report.partial, true);
  assert.equal(report.queries_used, 12);
  assert.equal(report.markdown, "# 报告");
  assert.ok(report.dimension_status[0].error === null);
  assert.equal(normalizeDueDiligenceReport({ ok: true }), null);
});

test("due diligence report fetch/export and asset export build scoped download requests", async () => {
  const originalFetch = globalThis.fetch;
  const calls: FetchCall[] = [];
  try {
    stubFetch(
      {
        ok: true,
        report_id: "r1",
        company_name: "示例公司",
        risk_rating: "低风险",
        risk_score: 0,
        rating_basis: [],
        rating_basis_summary: "",
        basic_info: {},
        equity_structure: [],
        key_personnel: [],
        investments: [],
        recent_changes: [],
        risk_info: {},
        comprehensive_judgment: "",
        suggestions: [],
        dimension_status: [],
        queries_used: 1,
        queries_limit: 50,
        partial: false,
        markdown: "# md",
        asset_id: 7,
        project_id: "p1",
      },
      calls,
    );
    const report = await getDueDiligenceReport("r1", { project_id: "p1" });
    assert.equal(report.company_name, "示例公司");
    const reportUrl = parseUrl(calls[0].url);
    assert.equal(reportUrl.pathname, "/api/assets/due-diligence/r1");
    assert.equal(reportUrl.searchParams.get("project_id"), "p1");
    await assert.rejects(() => getDueDiligenceReport("r1"), /项目或会话范围/);
    assert.equal(calls.length, 1);

    stubResponse(
      () =>
        new Response("# 报告正文", {
          status: 200,
          headers: {
            "Content-Type": "text/markdown; charset=utf-8",
            "Content-Disposition": 'attachment; filename="due-diligence-r1.md"',
          },
        }),
      calls,
    );
    const md = await exportDueDiligenceReport("r1", { session_id: "s1" });
    assert.equal(md.filename, "due-diligence-r1.md");
    assert.equal(await md.blob.text(), "# 报告正文");
    const mdUrl = parseUrl(calls[1].url);
    assert.equal(mdUrl.pathname, "/api/assets/due-diligence/r1/export");
    assert.equal(mdUrl.searchParams.get("session_id"), "s1");
    await assert.rejects(() => exportDueDiligenceReport("r1"), /项目或会话范围/);

    stubResponse(
      () =>
        new Response('{"ok":true}', {
          status: 200,
          headers: {
            "Content-Type": "application/json",
            "Content-Disposition": 'attachment; filename="assets-export-123.json"',
          },
        }),
      calls,
    );
    const jsonFile = await exportAssets({
      format: "json",
      project_id: "p1",
      session_id: "s1",
      kind: "due_diligence_report",
      q: "腾讯",
    });
    assert.equal(jsonFile.filename, "assets-export-123.json");
    assert.equal(await jsonFile.blob.text(), '{"ok":true}');
    const exportUrl = parseUrl(calls[2].url);
    assert.equal(exportUrl.pathname, "/api/assets/export");
    assert.equal(exportUrl.searchParams.get("format"), "json");
    assert.equal(exportUrl.searchParams.get("project_id"), "p1");
    assert.equal(exportUrl.searchParams.get("session_id"), "s1");
    assert.equal(exportUrl.searchParams.get("kind"), "due_diligence_report");
    assert.equal(exportUrl.searchParams.get("q"), "腾讯");

    stubResponse(
      () =>
        new Response("资产类型,标识值\n", {
          status: 200,
          headers: {
            "Content-Type": "text/csv; charset=utf-8",
            "Content-Disposition": "attachment; filename=assets-export-123.csv",
          },
        }),
      calls,
    );
    const csvFile = await exportAssets({ format: "csv", session_id: "s1" });
    assert.equal(csvFile.filename, "assets-export-123.csv");
    const csvUrl = parseUrl(calls[3].url);
    assert.equal(csvUrl.searchParams.get("format"), "csv");
    assert.equal(csvUrl.searchParams.get("session_id"), "s1");
    assert.equal(csvUrl.searchParams.get("project_id"), null);

    await assert.rejects(() => exportAssets({ format: "json" }), /项目或会话范围/);
    await assert.rejects(() => exportAssets({ format: "xml" as never, project_id: "p1" }), /格式无效/);
    assert.equal(calls.length, 4);

    stubResponse(() => new Response("{}", { status: 200 }), calls);
    await exportAssets({ format: "json", unassigned: true });
    const unassignedUrl = parseUrl(calls[4].url);
    assert.equal(unassignedUrl.searchParams.get("unassigned"), "true");
    assert.equal(unassignedUrl.searchParams.get("project_id"), null);

    assert.equal(parseAttachmentFilename('attachment; filename="a b.md"', "x.md"), "a b.md");
    assert.equal(parseAttachmentFilename(null, "fallback.json"), "fallback.json");
  } finally {
    globalThis.fetch = originalFetch;
  }
});
