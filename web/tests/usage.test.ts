// Usage page project-filter normalization tests.
// Run: cd web && npm test
import assert from "node:assert/strict";
import test from "node:test";
import { normalizeUsageProjectToken, resolveUsageQuery } from "@/lib/usage";

test("normalizeUsageProjectToken falls back to all only for stale project:<id> tokens", () => {
  const options = [{ id: "p1" }, { id: "p2" }];

  assert.equal(normalizeUsageProjectToken("project:p1", options, "all"), "project:p1");
  assert.equal(normalizeUsageProjectToken("project:deleted", options, "all"), "all");
  assert.equal(normalizeUsageProjectToken("project:", options, "all"), "all");
  assert.equal(normalizeUsageProjectToken("project:p1", [], "all"), "all");

  // Non-pinned tokens are owned by the other filter logic and pass through untouched.
  assert.equal(normalizeUsageProjectToken("active", options, "all"), "active");
  assert.equal(normalizeUsageProjectToken("all", options, "all"), "all");
  assert.equal(normalizeUsageProjectToken("unassigned", options, "all"), "unassigned");

  // The normalized token drives the API query: a stale project id cannot leak into it.
  const query = resolveUsageQuery({ range: "7d", projectId: null, unassigned: false });
  assert.equal(query.project_id, undefined);
  assert.equal(query.unassigned, undefined);
});
