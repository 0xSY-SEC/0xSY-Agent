// Settings config API tests: `restart_required` response parsing plus save payload.
// Run: cd web && npm test
import assert from "node:assert/strict";
import test from "node:test";
import {
  confirmSettingsTabSwitch,
  UNSAVED_CONFIG_TAB_SWITCH_MESSAGE,
} from "@/components/settings/settings-tabs";
import { getConfig, normalizeAppConfig, sanitizeConfigPatch, updateConfig } from "@/lib/config-api";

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

test("config API parses restart_required and sends only changed settings", async () => {
  const originalFetch = globalThis.fetch;
  const calls: FetchCall[] = [];
  const payload = {
    model: "test-model",
    max_tokens: 16000,
    browser_headless: false,
    browser_idle_timeout_ms: 600000,
    saved: true,
    runtime_updated: true,
    restart_required: ["browser_headless"],
  };
  const g = globalThis as unknown as {
    window?: { dispatchEvent: (event: unknown) => boolean };
    CustomEvent?: new (type: string) => { type: string };
  };
  const originalWindow = g.window;
  const originalCustomEvent = g.CustomEvent;
  g.window = { dispatchEvent: () => true };
  if (!g.CustomEvent) {
    g.CustomEvent = class {
      type: string;
      constructor(type: string) {
        this.type = type;
      }
    };
  }
  try {
    stubFetch(payload, calls);
    const fetched = await getConfig();
    assert.equal(calls[0].url, "/api/config");
    assert.equal(calls[0].init?.method, undefined);
    assert.deepEqual(fetched.restart_required, ["browser_headless"]);

    const updated = await updateConfig({ browser_headless: false, max_tokens: 12000 });
    assert.equal(calls[1].url, "/api/config");
    assert.equal(calls[1].init?.method, "PUT");
    assert.deepEqual(JSON.parse(String(calls[1].init?.body)), {
      browser_headless: false,
      max_tokens: 12000,
    });
    assert.deepEqual(updated.restart_required, ["browser_headless"]);

    // Responses without restart_required report no pending restart keys.
    stubFetch({ ...payload, restart_required: undefined }, calls);
    const noRestart = await updateConfig({ max_tokens: 12000 });
    assert.equal(noRestart.restart_required, undefined);
  } finally {
    globalThis.fetch = originalFetch;
    if (originalWindow === undefined) delete g.window;
    else g.window = originalWindow;
    if (originalCustomEvent === undefined) delete g.CustomEvent;
    else g.CustomEvent = originalCustomEvent;
  }
});

test("settings tab switch requires confirmation before discarding a dirty ConfigForm draft", () => {
  const calls: string[] = [];
  const decline = (message: string) => {
    calls.push(message);
    return false;
  };
  assert.equal(confirmSettingsTabSwitch("general", "env", true, decline), false);
  assert.deepEqual(calls, [UNSAVED_CONFIG_TAB_SWITCH_MESSAGE]);
  assert.equal(confirmSettingsTabSwitch("general", "env", true, () => true), true);

  // Clean forms and the env -> general direction never prompt.
  assert.equal(
    confirmSettingsTabSwitch("general", "env", false, () => {
      throw new Error("must not prompt for a clean form");
    }),
    true,
  );
  assert.equal(
    confirmSettingsTabSwitch("env", "general", true, () => {
      throw new Error("env tab has no ConfigForm draft");
    }),
    true,
  );
  assert.equal(
    confirmSettingsTabSwitch("general", "general", true, () => {
      throw new Error("same-tab click is a no-op");
    }),
    true,
  );
});

test("config API ignores removed asset settings", () => {
  const normalized = normalizeAppConfig({ asset_rate_per_sec: 99, auto_add_dictionary: false, log_retention_days: 7 });
  assert.equal(Object.hasOwn(normalized, "asset_rate_per_sec"), false);
  assert.equal(Object.hasOwn(normalized, "auto_add_dictionary"), false);
  assert.equal(normalized.log_retention_days, 7);
  assert.deepEqual(sanitizeConfigPatch({ asset_rate_per_sec: 99, auto_add_dictionary: false } as never), {});
});
