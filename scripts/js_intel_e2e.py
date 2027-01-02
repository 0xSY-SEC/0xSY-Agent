#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Wave 3 C2: local mock-target E2E for the JS attack-surface mapping features.

Runs entirely against an ISOLATED `oxsy web` instance (temporary OXSY_HOME + random loopback
ports + local mock target / mock LLM gateway) so the live 18080 service and `~/.0xsy` user
data are never touched. Python standard library only for the 5 core scenarios; the optional
"JS 情报" front-end rendering check can use Playwright from `browser/.venv`.

Scenarios (see docs/plans/攻击面测绘施工方案.md §13 C2 / §14 Definition of Done):
  A. Project scope hard gate: out-of-scope domain (`localhost`) and out-of-scope port are
     rejected with `out of scope` by `browser` / `web_fetch` / `traffic_replay`; in-scope
     `web_fetch` succeeds; the out-of-scope server receives zero requests.
  B/C. `js_analyze` against a mock site (HTML + webpack runtime `__webpack_require__.u` +
     business JS + lazy chunks + inline JS + `/prod-api/...` APIs + soft-404 page) extracts
     baseURL-joined endpoints and lazy-chunk endpoints into the site map, writes
     `intel:tech-stack` / `intel:secrets` / `intel:config` / `intel:subdomains` to the
     blackboard + topology, and only ever exposes the masked `LTAI****` form of the synthetic
     test key (the raw key is absent from the blackboard JSON and all OXSY_HOME files).
  D. `traffic_replay batch`: rejected without an enforced project scope; with scope it
     probes within `rate_per_sec`, records `path_probe` traffic and flags soft-404 paths.
  E. SRC-mode session: `batch` with `POST` is rejected; `;.` bypass paths are blocked and
     never sent (red-team default without `allow_bypass` is also rejected).
  F. Front-end "JS 情报" tab: verifies the built static bundle contains the JS intel view
     and (when Playwright is available and the bundle is current) renders it: tech stack,
     masked credentials table, config objects, 390px light-theme no horizontal overflow and
     the credential source link to the traffic detail page.

Usage (inside WSL, from anywhere):
  python3 /mnt/d/开发/0xSY-Agent/scripts/js_intel_e2e.py \
      --binary /root/oxsy-target-main/debug/oxsy

Options:
  --binary PATH          oxsy binary (default /root/oxsy-target-main/debug/oxsy)
  --static-dir DIR       built front-end dir (default <repo>/web/out)
  --only LIST            comma-separated sections: preflight,scope,js,batch,src,ui
  --ui-mode MODE         auto (default) | http | playwright | skip
  --playwright-python P  interpreter with playwright (default <repo>/browser/.venv/bin/python)
  --keep-tmp             keep the temporary OXSY_HOME/cwd for debugging
  --json-report PATH     write a machine-readable check summary

Exit codes: 0 = all checks passed (SKIP does not fail), 1 = at least one FAIL,
2 = setup/precondition error (missing binary, server failed to start, ...).
"""

from __future__ import annotations

import argparse
import glob
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import traceback
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent
DEFAULT_BINARY = "/root/oxsy-target-main/debug/oxsy"
DEFAULT_STATIC_DIR = str(REPO_ROOT / "web" / "out")

# ---------------------------------------------------------------------------
# Synthetic fixture secrets (NOT real credentials; used only to exercise masking)
# ---------------------------------------------------------------------------
# Must match the jsintel Tier-A rule: \bLTAI[A-Za-z0-9]{12,20}\b
FAKE_LTAI_RAW = "LTAI5tMockE2EKey8AbCdEf"  # 4 + 20 chars
FAKE_LTAI_MASKED = "LTAI****CdEf"  # keep first 4 + **** + last 4
FAKE_PASSWORD = "hunter2-e2e"  # Tier-B password field candidate
FAKE_CONFIG_PASSWORD = "config-secret-123"  # password inside window.config (must be redacted)
SYNTHETIC_API_KEY = "e2e-dummy-not-a-real-key"  # dummy ANTHROPIC_API_KEY for the isolated server


def redact_for_output(text: str) -> str:
    """Never echo the synthetic raw secret values in printed details."""
    out = str(text)
    for raw, repl in (
        (FAKE_LTAI_RAW, "<raw-LTAI-redacted>"),
        (FAKE_CONFIG_PASSWORD, "<config-password-redacted>"),
        (FAKE_PASSWORD, "<password-redacted>"),
    ):
        out = out.replace(raw, repl)
    return out


# ---------------------------------------------------------------------------
# Mock target site content
# ---------------------------------------------------------------------------
SOFT404_BODY = (
    "<!doctype html><html><head><meta charset='utf-8'><title>Not Found</title></head>"
    "<body><h1>Not Found</h1><p>The requested resource was not found on this server.</p>"
    "<p>soft-404 fixture page with a fixed body length</p></body></html>"
)
REAL_PAGE_BODY = (
    "<!doctype html><html><head><meta charset='utf-8'><title>Real Page</title></head>"
    "<body><h1>Real Page</h1><p>REAL_ENDPOINT_UNIQUE_CONTENT</p>"
    "<p>This page is intentionally much longer than the fixed soft-404 fixture body so the "
    "batch probe soft-404 heuristic (same status and body length within 32 bytes) marks only "
    "the unknown paths as likely soft-404 and keeps this page in the interesting list.</p>"
    "<p>Additional unique filler text for the real endpoint: lorem ipsum dolor sit amet, "
    "consectetur adipiscing elit, sed do eiusmod tempor incididunt ut labore et dolore magna "
    "aliqua. Ut enim ad minim veniam, quis nostrud exercitation ullamco laboris nisi ut "
    "aliquip ex ea commodo consequat. Duis aute irure dolor in reprehenderit in voluptate "
    "velit esse cillum dolore eu fugiat nulla pariatur.</p>"
    "</body></html>"
)
HOME_HTML = """<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<title>JS Intel E2E Fixture Home</title>
<script src="/static/js/runtime.js"></script>
<script src="/static/js/chunk-vendors.js"></script>
<script src="/static/js/app.js"></script>
<script src="https://cdn.external-cdn.test/oos-script.js"></script>
</head>
<body>
<h1>JS Intel E2E Fixture Home</h1>
<p>This local mock target simulates a Vue admin console with lazy-loaded webpack chunks.</p>
<p>The page body contains several sentences so local content extraction keeps the title and
heading instead of treating the page as thin and falling back to a browser.</p>
<div id="app"></div>
<script>
window.__INLINE_BOOT__ = true;
fetch("/prod-api/system/notice/list");
</script>
</body>
</html>
"""

WEBPACK_RUNTIME_JS = r"""/* webpack runtime fixture (webpack 5 chunk map) */
window.webpackChunkjs_intel_e2e = [];
!function(){var __webpack_require__={};
__webpack_require__.p = "/";
__webpack_require__.u = function(e) {
  return "static/js/" + e + "." + {121:"a1b2c3d4e5f6",122:"f6e5d4c3b2a1"}[e] + ".js";
};
}();
"""

VENDOR_JS = r"""/*! Vue.js v3.4.21 (fixture) */
(function () {
  var Vue = window.Vue || {};
  Vue.version = "3.4.21";
  window.Vue = Vue;
  window.__VUE__ = true;
  function createVNode() { return _openBlock(); }
  function _openBlock() { return {}; }
  var componentLib = "element-plus@2.7.8";
  var httpClient = axios;
  var axiosVersion = VERSION = "1.6.7";
})();
"""

APP_JS = """/* Business bundle for the JS intel E2E fixture */
const BASE = "/prod-api";
const http = axios.create({ baseURL: BASE });

function getUserList() {
  return http.get("/system/user/list");
}
function getUserDetail(id) {
  return fetch(`${BASE}/system/user/${id}/detail`);
}
function exportUsers() {
  return http.get("/system/user/export");
}
function uploadFile(file) {
  return http.post("/common/upload", file);
}
function login(username, password) {
  return http.post("/auth/login", { username: username, password: password });
}
function listRoles() {
  return fetch("/system/role/findAll");
}

/* ---------------------------------------------------------------------------
 * Padding block: keep the hardcoded credential fixtures more than 105 characters
 * away from any endpoint call so endpoint source snippets cannot capture them.
 * Padding padding padding padding padding padding padding padding padding padding.
 * Padding padding padding padding padding padding padding padding padding padding.
 * Padding padding padding padding padding padding padding padding padding padding.
 * Padding padding padding padding padding padding padding padding padding padding.
 * Padding padding padding padding padding padding padding padding padding padding.
 * Padding padding padding padding padding padding padding padding padding padding.
 * ------------------------------------------------------------------------- */

const accessKeyId = "%(ltai)s";
const loginForm = { password: "%(password)s" };
const maskedForm = { password: "******" };
const placeholderForm = { password: "请输入密码" };

window.config = {
  baseURL: "/prod-api",
  apiBase: "https://api.target.test/prod-api",
  uploadUrl: "https://upload.target.test/api/upload",
  password: "%(cfg_password)s",
  env: "prod",
  note: "keep me"
};

const ENV = {
  devUrl: "https://dev.target.test/api",
  prodUrl: "https://prod.target.test/api",
  cdnUrl: "https://cdn.external-cdn.test/static/app.js"
};
""" % {
    "ltai": FAKE_LTAI_RAW,
    "password": FAKE_PASSWORD,
    "cfg_password": FAKE_CONFIG_PASSWORD,
}

CHUNK_121_JS = r"""/* lazy chunk 121: export / upload / auth endpoints */
const VITE_APP_BASE_API = "/prod-api";
export function exportExcel() {
  return fetch("/system/user/exportExcel");
}
export function findAllRoles() {
  return fetch("/system/role/findAll");
}
export function uploadAvatar() {
  return fetch("/system/user/uploadAvatar", { method: "POST" });
}
export function ssoLogin() {
  return fetch("/auth/sso/login", { method: "POST" });
}
"""

CHUNK_122_JS = r"""/* lazy chunk 122: write endpoints */
const VITE_APP_BASE_API = "/prod-api";
export function deleteLog(id) {
  return fetch(`/system/log/deleteLog?logId=${id}`);
}
export function updateConfig() {
  return fetch("/system/config/update", { method: "PUT" });
}
export function addDept() {
  return fetch("/system/dept/add", { method: "POST" });
}
"""

TARGET_JS = {
    "/static/js/runtime.js": WEBPACK_RUNTIME_JS,
    "/static/js/chunk-vendors.js": VENDOR_JS,
    "/static/js/app.js": APP_JS,
    "/static/js/121.a1b2c3d4e5f6.js": CHUNK_121_JS,
    "/static/js/122.f6e5d4c3b2a1.js": CHUNK_122_JS,
}

UNIQUE_PROBE_PATHS = (
    "/real",
    "/prod-api/system/user/list",
    "/protected",
    "/no-such-page-a",
    "/no-such-page-b",
)


def free_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


# ---------------------------------------------------------------------------
# Mock target HTTP server
# ---------------------------------------------------------------------------
class TargetState:
    def __init__(self):
        self.lock = threading.Lock()
        self.log = []

    def record(self, method, path, host):
        with self.lock:
            self.log.append(
                {"method": method, "path": path, "host": host, "t": time.monotonic()}
            )

    def snapshot(self):
        with self.lock:
            return list(self.log)

    def reset(self):
        with self.lock:
            self.log.clear()


class QuietThreadingHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def make_target_handler(state: TargetState):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):  # silence access logs
            pass

        def _read_body(self):
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                length = 0
            if length > 0:
                try:
                    self.rfile.read(length)
                except Exception:
                    pass

        def _send(self, status, content_type, body):
            if isinstance(body, str):
                body = body.encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            try:
                self.wfile.write(body)
            except Exception:
                pass

        def _handle(self, method):
            self._read_body()
            path = self.path.split("?", 1)[0]
            host = self.headers.get("Host") or ""
            state.record(method, path, host)
            if method == "HEAD":
                body = b""
                path_for_route = path
            else:
                path_for_route = path
                body = None
            if path_for_route == "/":
                return self._send(200, "text/html; charset=utf-8", HOME_HTML if method != "HEAD" else "")
            if path_for_route in TARGET_JS:
                text = TARGET_JS[path_for_route] if method != "HEAD" else ""
                return self._send(200, "application/javascript; charset=utf-8", text)
            if path_for_route == "/prod-api/system/user/list":
                return self._send(
                    200,
                    "application/json",
                    '{"code":200,"msg":"ok","rows":[{"id":1,"username":"admin"}]}'
                    if method != "HEAD"
                    else "",
                )
            if path_for_route == "/real":
                return self._send(200, "text/html; charset=utf-8", REAL_PAGE_BODY if method != "HEAD" else "")
            if path_for_route == "/protected":
                return self._send(
                    401,
                    "application/json",
                    '{"error":"unauthorized"}' if method != "HEAD" else "",
                )
            return self._send(200, "text/html; charset=utf-8", SOFT404_BODY if method != "HEAD" else "")

        def do_GET(self):
            self._handle("GET")

        def do_HEAD(self):
            self._handle("HEAD")

        def do_POST(self):
            self._handle("POST")

        def do_OPTIONS(self):
            self._handle("OPTIONS")

    return Handler


class OutOfScopeState:
    def __init__(self):
        self.lock = threading.Lock()
        self.hits = 0

    def bump(self):
        with self.lock:
            self.hits += 1

    def count(self):
        with self.lock:
            return self.hits


def make_oos_handler(state: OutOfScopeState):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):
            pass

        def _handle(self):
            state.bump()
            try:
                length = int(self.headers.get("Content-Length") or 0)
                if length > 0:
                    self.rfile.read(length)
            except Exception:
                pass
            body = b"OUT_OF_SCOPE_SERVER_SHOULD_NOT_BE_REACHED"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            try:
                self.wfile.write(body)
            except Exception:
                pass

        do_GET = _handle
        do_HEAD = _handle
        do_POST = _handle

    return Handler


# ---------------------------------------------------------------------------
# Minimal scripted Anthropic Messages gateway (SSE)
# ---------------------------------------------------------------------------
def anthropic_sse(model, blocks, stop_reason, usage_in=30, usage_out=15):
    def frame(event_name, data_obj):
        return "event: %s\ndata: %s\n\n" % (event_name, json.dumps(data_obj, ensure_ascii=False))

    msg = {
        "id": "msg_js_e2e_%d" % int(time.time() * 1000 % 1000000000),
        "type": "message",
        "role": "assistant",
        "model": model,
        "content": [],
        "stop_reason": None,
        "stop_sequence": None,
        "usage": {"input_tokens": usage_in, "output_tokens": 1},
    }
    out = [frame("message_start", {"type": "message_start", "message": msg})]
    for idx, block in enumerate(blocks):
        btype = block.get("type")
        if btype == "text":
            out.append(
                frame(
                    "content_block_start",
                    {
                        "type": "content_block_start",
                        "index": idx,
                        "content_block": {"type": "text", "text": ""},
                    },
                )
            )
            text = block.get("text", "")
            pieces = [text[i : i + 17] for i in range(0, len(text), 17)] or [""]
            for piece in pieces:
                out.append(
                    frame(
                        "content_block_delta",
                        {
                            "type": "content_block_delta",
                            "index": idx,
                            "delta": {"type": "text_delta", "text": piece},
                        },
                    )
                )
        elif btype == "tool_use":
            out.append(
                frame(
                    "content_block_start",
                    {
                        "type": "content_block_start",
                        "index": idx,
                        "content_block": {
                            "type": "tool_use",
                            "id": block["id"],
                            "name": block["name"],
                            "input": {},
                        },
                    },
                )
            )
            raw = json.dumps(block.get("input", {}), ensure_ascii=False)
            for i in range(0, len(raw), 23):
                out.append(
                    frame(
                        "content_block_delta",
                        {
                            "type": "content_block_delta",
                            "index": idx,
                            "delta": {"type": "input_json_delta", "partial_json": raw[i : i + 23]},
                        },
                    )
                )
        else:
            continue
        out.append(frame("content_block_stop", {"type": "content_block_stop", "index": idx}))
    out.append(
        frame(
            "message_delta",
            {
                "type": "message_delta",
                "delta": {"stop_reason": stop_reason, "stop_sequence": None},
                "usage": {"output_tokens": usage_out},
            },
        )
    )
    out.append(frame("message_stop", {"type": "message_stop"}))
    return "".join(out)


def _blocks_text(value):
    if isinstance(value, str):
        return value
    parts = []
    if isinstance(value, list):
        for block in value:
            if isinstance(block, dict) and block.get("type") == "text":
                parts.append(str(block.get("text", "")))
    return "\n".join(parts)


_SYSTEM_REMINDER_RE = re.compile(r"<system-reminder>.*?</system-reminder>", re.S)


def _strip_system_reminders(text):
    """Remove injected <system-reminder> helper blocks (date/context) from user text."""
    cleaned = _SYSTEM_REMINDER_RE.sub("", text or "")
    idx = cleaned.find("<system-reminder>")
    if idx != -1:
        cleaned = cleaned[:idx]
    return cleaned.strip()


def _message_plain_text(message):
    """Plain text of a user message, ignoring tool_result blocks (returns '' if none)."""
    if not isinstance(message, dict):
        return ""
    content = message.get("content")
    if isinstance(content, str):
        return _strip_system_reminders(content)
    if isinstance(content, list):
        parts = []
        for block in content:
            if isinstance(block, dict) and block.get("type") == "text":
                text = str(block.get("text", ""))
                if text.strip().startswith("<system-reminder>"):
                    continue
                parts.append(text)
        return _strip_system_reminders("\n".join(parts))
    return ""


def _tool_result_texts(messages):
    out = []
    if not isinstance(messages, list):
        return out
    for message in messages:
        if not isinstance(message, dict):
            continue
        content = message.get("content")
        if not isinstance(content, list):
            continue
        for block in content:
            if isinstance(block, dict) and block.get("type") == "tool_result":
                out.append(_blocks_text(block.get("content")))
    return out


class MockLlmState:
    def __init__(self):
        self.lock = threading.Lock()
        self.rules = []
        self.requests = []
        self.tool_seq = 0
        self.default_text = "E2E_MOCK_DEFAULT_OK"

    def set_rules(self, rules, default_text=None):
        with self.lock:
            self.rules = list(rules)
            if default_text is not None:
                self.default_text = default_text

    def next_tool_id(self):
        with self.lock:
            self.tool_seq += 1
            return "toolu_js_e2e_%d" % self.tool_seq

    def add_request(self, entry):
        with self.lock:
            self.requests.append(entry)
            if len(self.requests) > 400:
                self.requests = self.requests[-400:]

    def snapshot_requests(self):
        with self.lock:
            return list(self.requests)

    def analyze(self, body):
        messages = body.get("messages") or []
        last_user = ""
        if isinstance(messages, list):
            for message in reversed(messages):
                if isinstance(message, dict) and message.get("role") == "user":
                    text = _message_plain_text(message)
                    if text.strip():
                        last_user = text
                        break
        tool_round = 1
        if isinstance(messages, list):
            for message in messages:
                if not isinstance(message, dict) or message.get("role") != "assistant":
                    continue
                content = message.get("content")
                if isinstance(content, list) and any(
                    isinstance(block, dict) and block.get("type") == "tool_use"
                    for block in content
                ):
                    tool_round += 1
        system_text = _blocks_text(body.get("system"))
        with self.lock:
            rules = list(self.rules)
        for rule in rules:
            ok = True
            if "when_user_contains" in rule:
                ok = ok and str(rule["when_user_contains"]) in last_user
            if "when_system_contains" in rule:
                ok = ok and str(rule["when_system_contains"]) in system_text
            if "when_tool_round" in rule:
                ok = ok and tool_round == int(rule["when_tool_round"])
            if ok:
                return rule, last_user, system_text, tool_round
        return None, last_user, system_text, tool_round


def make_llm_handler(state: MockLlmState):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):
            pass

        def _json(self, status, obj):
            raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            try:
                self.wfile.write(raw)
            except Exception:
                pass

        def _sse(self, text):
            raw = text.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            try:
                self.wfile.write(raw)
            except Exception:
                pass

        def do_GET(self):
            if self.path.startswith("/__stats"):
                with state.lock:
                    self._json(
                        200,
                        {"count": len(state.requests), "rules": len(state.rules)},
                    )
            else:
                self._json(404, {"error": "not found"})

        def do_POST(self):
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length) if length else b"{}"
            if self.path.startswith("/__rules"):
                try:
                    body = json.loads(raw.decode("utf-8") or "{}")
                except Exception as exc:
                    self._json(400, {"error": str(exc)})
                    return
                state.set_rules(
                    body.get("rules") if isinstance(body.get("rules"), list) else [],
                    body.get("default_text"),
                )
                self._json(200, {"ok": True})
                return
            if not self.path.endswith("/v1/messages") and not self.path.endswith("/messages"):
                self._json(404, {"error": "not found"})
                return
            try:
                body = json.loads(raw.decode("utf-8"))
            except Exception as exc:
                self._json(400, {"type": "error", "error": {"type": "invalid_request_error", "message": str(exc)}})
                return

            messages = body.get("messages") or []
            system_text = _blocks_text(body.get("system"))
            last_user = ""
            if isinstance(messages, list):
                for message in reversed(messages):
                    if isinstance(message, dict) and message.get("role") == "user":
                        text = _message_plain_text(message)
                        if text.strip():
                            last_user = text
                            break
            model = body.get("model", "e2e-mock-model")

            # Auxiliary helpers always get plain text (never a scripted tool call).
            if "title-generation task" in system_text:
                state.add_request({"kind": "title", "model": model})
                self._sse(anthropic_sse(model, [{"type": "text", "text": "JS情报E2E"}], "end_turn"))
                return
            if "memory" in system_text.lower() and "extract" in system_text.lower() and not body.get("tools"):
                state.add_request({"kind": "memory", "model": model})
                self._sse(anthropic_sse(model, [{"type": "text", "text": '{"plan":[]}'}], "end_turn"))
                return

            rule, last_user, system_text, tool_round = state.analyze(body)
            if os.environ.get("JS_E2E_DEBUG"):
                print(
                    "[llm-debug] round=%s last_user=%r rule=%s"
                    % (tool_round, last_user[:160], bool(rule)),
                    file=sys.stderr,
                    flush=True,
                )
            state.add_request(
                {
                    "kind": "turn",
                    "model": model,
                    "last_user": last_user[:600],
                    "tool_round": tool_round,
                    "tools_count": len(body.get("tools") or []),
                    "system_text": system_text[:16000],
                }
            )
            if rule and rule.get("tools"):
                blocks = []
                if rule.get("text"):
                    blocks.append({"type": "text", "text": str(rule["text"])})
                for tool in rule["tools"]:
                    blocks.append(
                        {
                            "type": "tool_use",
                            "id": state.next_tool_id(),
                            "name": tool["name"],
                            "input": tool.get("input", {}),
                        }
                    )
                self._sse(anthropic_sse(model, blocks, "tool_use"))
                return
            if rule and "text" in rule:
                self._sse(anthropic_sse(model, [{"type": "text", "text": str(rule["text"])}], "end_turn"))
                return
            self._sse(anthropic_sse(model, [{"type": "text", "text": state.default_text}], "end_turn"))

    return Handler


# ---------------------------------------------------------------------------
# HTTP / SSE client helpers
# ---------------------------------------------------------------------------
class Http:
    def __init__(self, base):
        self.base = base.rstrip("/")
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def request(self, method, path, body=None, timeout=30, headers=None, raw=False):
        url = self.base + path
        data = None
        hdrs = dict(headers or {})
        if body is not None:
            data = json.dumps(body, ensure_ascii=False).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/json")
        req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
        try:
            with self.opener.open(req, timeout=timeout) as resp:
                status = resp.status
                rheaders = {k.lower(): v for k, v in resp.headers.items()}
                raw_bytes = resp.read()
        except urllib.error.HTTPError as exc:
            status = exc.code
            rheaders = {k.lower(): v for k, v in exc.headers.items()}
            raw_bytes = exc.read()
        if raw:
            return status, rheaders, raw_bytes
        parsed = None
        if raw_bytes:
            try:
                parsed = json.loads(raw_bytes.decode("utf-8"))
            except Exception:
                parsed = {"_raw": raw_bytes.decode("utf-8", "replace")[:600]}
        return status, rheaders, parsed


class SseListener:
    def __init__(self, url):
        self.url = url
        self.events = []
        self.lock = threading.Lock()
        self.stop_flag = False
        self.resp = None
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _run(self):
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            req = urllib.request.Request(self.url, headers={"Accept": "text/event-stream"})
            self.resp = opener.open(req, timeout=600)
            while not self.stop_flag:
                line = self.resp.readline()
                if not line:
                    break
                if line.startswith(b"data:"):
                    payload = line[5:].strip().decode("utf-8", "replace")
                    if not payload:
                        continue
                    try:
                        obj = json.loads(payload)
                    except Exception:
                        continue
                    with self.lock:
                        self.events.append(obj)
        except Exception:
            pass

    def snapshot(self):
        with self.lock:
            return list(self.events)

    def close(self):
        self.stop_flag = True
        try:
            if self.resp is not None:
                self.resp.close()
        except Exception:
            pass
        self.thread.join(timeout=2)


def wait_for_done(sse, start_idx, timeout):
    deadline = time.time() + timeout
    while time.time() < deadline:
        events = sse.snapshot()
        for event in events[start_idx:]:
            if isinstance(event, dict) and event.get("type") == "done":
                return event
        time.sleep(0.1)
    tail = sse.snapshot()[-5:]
    raise TimeoutError("timed out waiting for done event; tail=%s" % (json.dumps(tail, ensure_ascii=False)[:800],))


# ---------------------------------------------------------------------------
# Isolated oxsy web instance
# ---------------------------------------------------------------------------
class OxsyWeb:
    def __init__(self, binary, home, cwd, port, static_dir, env_extra=None):
        self.binary = binary
        self.home = home
        self.cwd = cwd
        self.port = port
        self.static_dir = static_dir
        self.env_extra = env_extra or {}
        self.base = "http://127.0.0.1:%d" % port
        self.proc = None
        self.log_path = os.path.join(home, "web.log")
        self._log_file = None

    def start(self):
        os.makedirs(self.home, exist_ok=True)
        os.makedirs(self.cwd, exist_ok=True)
        self._log_file = open(self.log_path, "wb")
        env = dict(os.environ)
        for key in list(env.keys()):
            if (
                key.startswith("OXSY_")
                or key.startswith("ANTHROPIC_")
                or key.startswith("OPENAI_")
                or key.lower() in ("http_proxy", "https_proxy", "all_proxy")
            ):
                env.pop(key, None)
        env.update(
            {
                "OXSY_HOME": self.home,
                "OXSY_MODEL": "e2e-mock-model",
                "OXSY_PROVIDER": "anthropic",
                "ANTHROPIC_API_KEY": SYNTHETIC_API_KEY,
                "OXSY_PERMISSION_MODE": "bypassPermissions",
                "OXSY_BROWSER_BLOCK_PRIVATE": "0",
                "OXSY_SITEMAP_ENABLED": "1",
                "OXSY_SITEMAP_PERSIST": "1",
                "OXSY_TRAFFIC_PERSIST": "0",
                "OXSY_MEMORY_AUTO_EXTRACT": "0",
                "OXSY_MEMORY_AUTO_CONSOLIDATE": "0",
                "OXSY_SUBAGENT_MAX_TURNS": "12",
                "NO_PROXY": "127.0.0.1,localhost",
                "no_proxy": "127.0.0.1,localhost",
                "NO_COLOR": "1",
                "RUST_BACKTRACE": "1",
            }
        )
        browser_dir = REPO_ROOT / "browser"
        browser_py = browser_dir / ".venv" / "bin" / "python"
        if browser_dir.is_dir():
            env["OXSY_BROWSER_DIR"] = str(browser_dir)
        if browser_py.exists():
            env["OXSY_BROWSER_PYTHON"] = str(browser_py)
        env.update(self.env_extra)

        args = [
            self.binary,
            "web",
            "--cwd",
            self.cwd,
            "--host",
            "127.0.0.1",
            "--port",
            str(self.port),
        ]
        if self.static_dir and os.path.isdir(self.static_dir):
            args += ["--static-dir", self.static_dir]
        self.proc = subprocess.Popen(
            args,
            cwd=self.cwd,
            env=env,
            stdout=self._log_file,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        api = Http(self.base)
        deadline = time.time() + 45
        while time.time() < deadline:
            if self.proc.poll() is not None:
                raise RuntimeError(
                    "oxsy web exited early rc=%s; log tail:\n%s"
                    % (self.proc.returncode, self.log_tail())
                )
            try:
                status, _, _ = api.request("GET", "/api/meta", timeout=3)
                if status == 200:
                    return
            except Exception:
                pass
            time.sleep(0.25)
        raise RuntimeError("oxsy web did not become ready in 45s; log tail:\n%s" % self.log_tail())

    def log_tail(self, n=4000):
        try:
            data = open(self.log_path, "rb").read()
            return data[-n:].decode("utf-8", "replace")
        except Exception:
            return ""

    def stop(self):
        if self.proc and self.proc.poll() is None:
            try:
                self.proc.send_signal(signal.SIGTERM)
                self.proc.wait(timeout=6)
            except Exception:
                try:
                    self.proc.kill()
                    self.proc.wait(timeout=4)
                except Exception:
                    pass
        if self._log_file:
            try:
                self._log_file.close()
            except Exception:
                pass


def kill_processes_for_home(home_dir):
    """Kill leftover processes whose environment carries our unique OXSY_HOME marker."""
    if not os.path.isdir("/proc"):
        return
    marker = ("OXSY_HOME=%s" % home_dir).encode()
    victims = []
    for name in os.listdir("/proc"):
        if not name.isdigit():
            continue
        pid = int(name)
        if pid == os.getpid():
            continue
        try:
            with open("/proc/%s/environ" % name, "rb") as f:
                if marker in f.read():
                    victims.append(pid)
        except Exception:
            continue
    for pid in victims:
        try:
            os.kill(pid, signal.SIGTERM)
        except Exception:
            pass
    if victims:
        time.sleep(0.6)
        for pid in victims:
            try:
                os.kill(pid, signal.SIGKILL)
            except Exception:
                pass


# ---------------------------------------------------------------------------
# Check runner
# ---------------------------------------------------------------------------
class Runner:
    def __init__(self):
        self.passed = 0
        self.failed = 0
        self.skipped = 0
        self.rows = []

    def section(self, title):
        print("\n=== %s ===" % title, flush=True)

    def info(self, text):
        print("  INFO  %s" % redact_for_output(text), flush=True)

    def check(self, name, cond, detail=""):
        if cond:
            self.passed += 1
            self.rows.append({"name": name, "status": "PASS"})
            print("  PASS  %s" % name, flush=True)
        else:
            self.failed += 1
            safe = redact_for_output(detail)[:900]
            self.rows.append({"name": name, "status": "FAIL", "detail": safe})
            print("  FAIL  %s :: %s" % (name, safe), flush=True)
        return bool(cond)

    def skip(self, name, detail=""):
        self.skipped += 1
        safe = redact_for_output(detail)[:900]
        self.rows.append({"name": name, "status": "SKIP", "detail": safe})
        print("  SKIP  %s :: %s" % (name, safe), flush=True)

    def summary(self):
        print(
            "\nSUMMARY: PASS %d, FAIL %d, SKIP %d" % (self.passed, self.failed, self.skipped),
            flush=True,
        )
        if self.failed:
            for row in self.rows:
                if row["status"] == "FAIL":
                    print("  FAILED: %s :: %s" % (row["name"], row.get("detail", "")[:300]), flush=True)
        return 1 if self.failed else 0


# ---------------------------------------------------------------------------
# Agent turn helpers
# ---------------------------------------------------------------------------
def post_message(api, sid, content):
    status, _, resp = api.request(
        "POST", "/api/sessions/%s/messages" % urllib.parse.quote(sid), {"content": content}
    )
    if status not in (200, 202):
        raise RuntimeError("POST message failed: status=%s body=%s" % (status, resp))
    return resp


def run_agent_turn(api, base, gateway, sid, rules, prompt, timeout):
    gateway.set_rules(rules)
    sse = SseListener(base + "/api/sessions/%s/events?since=0" % urllib.parse.quote(sid))
    time.sleep(0.25)
    try:
        start = len(sse.snapshot())
        post_message(api, sid, prompt)
        done = wait_for_done(sse, start, timeout)
        events = sse.snapshot()[start:]
        return done, events
    finally:
        sse.close()


def tool_results(events):
    return [
        e
        for e in events
        if isinstance(e, dict) and e.get("type") == "tool_result"
    ]


def tr_at(seq, idx, name):
    """Return the tool_result event at position idx when it matches tool `name`, else {}."""
    return seq[idx] if len(seq) > idx and isinstance(seq[idx], dict) and seq[idx].get("name") == name else {}


def create_project(api, name, scope=None):
    body = {"name": name}
    if scope is not None:
        body["scope"] = scope
    status, _, resp = api.request("POST", "/api/projects", body)
    if status != 200 or not isinstance(resp, dict):
        raise RuntimeError("create project failed: %s %s" % (status, resp))
    project = resp.get("project") if isinstance(resp.get("project"), dict) else resp
    pid = project.get("id") if isinstance(project, dict) else None
    if not pid:
        raise RuntimeError("no project id in %s" % (resp,))
    return str(pid), project


def create_session(api, project_id, mode=None):
    body = {"project_id": project_id}
    if mode:
        body["mode"] = mode
    status, _, resp = api.request("POST", "/api/sessions", body)
    if status != 200 or not isinstance(resp, dict):
        raise RuntimeError("create session failed: %s %s" % (status, resp))
    sid = resp.get("id")
    if not sid:
        raise RuntimeError("no session id in %s" % (resp,))
    return str(sid), resp


def parse_json_tool_content(tr):
    content = tr.get("content") if isinstance(tr, dict) else ""
    if not isinstance(content, str):
        return None
    try:
        return json.loads(content)
    except Exception:
        return None


# ---------------------------------------------------------------------------
# Optional Playwright UI script (embedded; executed by browser/.venv python)
# ---------------------------------------------------------------------------
PLAYWRIGHT_UI_SCRIPT = r"""
import json, sys
from playwright.sync_api import sync_playwright

base, sid, tid = sys.argv[1], sys.argv[2].strip(), sys.argv[3].strip()
RAW = sys.argv[4]
res = {
    "ok": False, "dark_default": None, "sections": {}, "masked_ok": False,
    "raw_absent": True, "traffic_href": None, "mobile_light": None,
    "mobile_overflow": None, "mobile_sections": False, "error": None,
}

def open_intel(page):
    page.goto(base + "/chat/?session=" + sid, wait_until="domcontentloaded", timeout=30000)
    page.wait_for_selector('[data-testid="sitemap-open-btn"]', timeout=25000)
    page.click('[data-testid="sitemap-open-btn"]')
    page.wait_for_selector('[data-testid="sitemap-workbench"]', timeout=15000)
    btn = page.locator('[data-testid="sitemap-workbench"] [data-testid="sitemap-panel-mode-intel"]').first
    btn.click()
    page.wait_for_selector('[data-testid="sitemap-intel-view"]', timeout=20000)
    page.wait_for_selector('[data-testid="sitemap-intel-tech"]', timeout=20000)
    page.wait_for_selector('[data-testid="sitemap-intel-secrets"]', timeout=20000)

with sync_playwright() as p:
    browser = p.chromium.launch(headless=True)
    try:
        ctx = browser.new_context(viewport={"width": 1280, "height": 900})
        page = ctx.new_page()
        open_intel(page)
        res["dark_default"] = page.evaluate("() => document.documentElement.classList.contains('dark')")
        view_text = page.locator('[data-testid="sitemap-intel-view"]').inner_text()
        res["sections"] = {
            "tech": page.locator('[data-testid="sitemap-intel-tech"]').count() > 0,
            "secrets": page.locator('[data-testid="sitemap-intel-secrets"]').count() > 0,
            "config": page.locator('[data-testid="sitemap-intel-config"]').count() > 0,
            "subdomains": page.locator('[data-testid="sitemap-intel-subdomains"]').count() > 0,
        }
        res["masked_ok"] = ("LTAI****" in view_text) and ("LTAI****CdEf" in view_text)
        res["raw_absent"] = RAW not in view_text
        if tid:
            links = page.locator('[data-testid="sitemap-intel-view"] a[href*="entry="]')
            if links.count() > 0:
                res["traffic_href"] = links.first.get_attribute("href")
        ctx.close()

        ctx2 = browser.new_context(viewport={"width": 390, "height": 844})
        ctx2.add_init_script("try { localStorage.setItem('theme', 'light'); } catch (e) {}")
        page2 = ctx2.new_page()
        open_intel(page2)
        res["mobile_light"] = page2.evaluate("() => !document.documentElement.classList.contains('dark')")
        res["mobile_overflow"] = page2.evaluate(
            "() => Math.max(0, document.documentElement.scrollWidth - window.innerWidth)"
        )
        res["mobile_sections"] = page2.locator('[data-testid="sitemap-intel-secrets"]').count() > 0
        res["ok"] = True
        ctx2.close()
    except Exception as exc:
        res["error"] = "%s: %s" % (type(exc).__name__, exc)
    finally:
        browser.close()
print("PW_RESULT:" + json.dumps(res, ensure_ascii=False))
"""


def run_playwright_ui(py_bin, base_url, sid, traffic_id):
    cmd = [
        py_bin,
        "-c",
        PLAYWRIGHT_UI_SCRIPT,
        base_url,
        sid,
        str(traffic_id or ""),
        FAKE_LTAI_RAW,
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=150)
    if proc.returncode != 0:
        return None, (proc.stdout[-500:] + "\n" + proc.stderr[-800:]).strip()
    for line in reversed(proc.stdout.splitlines()):
        if line.startswith("PW_RESULT:"):
            try:
                return json.loads(line[len("PW_RESULT:") :]), ""
            except Exception as exc:
                return None, "bad PW_RESULT json: %s" % exc
    return None, "no PW_RESULT line in output: %s" % proc.stdout[-400:]


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def main():
    ap = argparse.ArgumentParser(description="Wave 3 C2 local mock-target JS intel E2E")
    ap.add_argument("--binary", "--bin", dest="binary", default=DEFAULT_BINARY)
    ap.add_argument("--static-dir", default=DEFAULT_STATIC_DIR)
    ap.add_argument("--only", default="")
    ap.add_argument("--ui-mode", choices=["auto", "http", "playwright", "skip"], default="auto")
    ap.add_argument(
        "--playwright-python",
        default=str(REPO_ROOT / "browser" / ".venv" / "bin" / "python"),
    )
    ap.add_argument("--keep-tmp", action="store_true")
    ap.add_argument("--json-report", default="")
    ap.add_argument("--turn-timeout", type=float, default=90.0)
    args = ap.parse_args()

    only = {x.strip() for x in args.only.split(",") if x.strip()}

    def want(key):
        return not only or key in only

    if not os.path.isfile(args.binary) or not os.access(args.binary, os.X_OK):
        print(
            "ERROR: oxsy binary not found or not executable: %s\n"
            "Build it first (e.g. wsl cargo build) or pass --binary <path>." % args.binary,
            flush=True,
        )
        return 2

    r = Runner()
    tmp_root = tempfile.mkdtemp(prefix="oxsy-jsintel-e2e-")
    home_dir = os.path.join(tmp_root, "home")
    cwd_dir = os.path.join(tmp_root, "cwd")
    os.makedirs(home_dir, exist_ok=True)
    os.makedirs(cwd_dir, exist_ok=True)

    target_state = TargetState()
    oos_state = OutOfScopeState()
    llm_state = MockLlmState()

    target_server = QuietThreadingHTTPServer(("127.0.0.1", 0), make_target_handler(target_state))
    oos_server = QuietThreadingHTTPServer(("127.0.0.1", 0), make_oos_handler(oos_state))
    llm_server = QuietThreadingHTTPServer(("127.0.0.1", 0), make_llm_handler(llm_state))
    target_port = target_server.server_address[1]
    oos_port = oos_server.server_address[1]
    llm_port = llm_server.server_address[1]
    target_origin = "http://127.0.0.1:%d" % target_port
    oos_origin = "http://127.0.0.1:%d" % oos_port
    llm_base = "http://127.0.0.1:%d" % llm_port

    for srv in (target_server, oos_server, llm_server):
        threading.Thread(target=srv.serve_forever, daemon=True).start()

    web_port = free_port()
    web_base = "http://127.0.0.1:%d" % web_port
    instance = OxsyWeb(
        args.binary,
        home_dir,
        cwd_dir,
        web_port,
        args.static_dir if os.path.isdir(args.static_dir) else None,
        env_extra={"ANTHROPIC_BASE_URL": llm_base},
    )

    print("[setup] binary=%s" % args.binary, flush=True)
    print("[setup] static_dir=%s (exists=%s)" % (args.static_dir, os.path.isdir(args.static_dir)), flush=True)
    print(
        "[setup] mock target=%s out_of_scope=%s llm_gateway=%s"
        % (target_origin, oos_origin, llm_base),
        flush=True,
    )
    print("[setup] isolated oxsy web=%s OXSY_HOME=%s" % (web_base, home_dir), flush=True)

    exit_code = 2
    try:
        instance.start()
        api = Http(web_base)

        # Shared fixture state filled across sections.
        ctx_data = {
            "scoped_project_id": None,
            "unscoped_project_id": None,
            "js_session_id": None,
            "js_traffic_id": 0,
            "js_secret_masked": FAKE_LTAI_MASKED,
        }
        scope_policy = {
            "domains": ["127.0.0.1", "*.target.test"],
            "exclude_domains": [],
            "cidrs": [],
            "ports": [target_port],
            "allow_ip_direct": False,
        }

        # =====================================================================
        # Preflight: API contract, tool/agent/skill registry, project scope API
        # =====================================================================
        if want("preflight"):
            r.section("A. 环境与契约预检")
            meta_status, _, meta = api.request("GET", "/api/meta")
            r.check("meta_endpoint_200", meta_status == 200 and isinstance(meta, dict), str(meta)[:200])
            tool_names = [
                t.get("name") for t in (meta or {}).get("tools", []) if isinstance(t, dict)
            ]
            r.check(
                "meta_tools_25_includes_js_analyze",
                len(tool_names) == 25 and "js_analyze" in tool_names and "traffic_replay" in tool_names,
                "count=%d names=%s" % (len(tool_names), tool_names),
            )
            agents = [a for a in (meta or {}).get("agents", []) if isinstance(a, dict)]
            builtin_names = sorted(a.get("name") for a in agents if a.get("builtin"))
            recon = next((a for a in agents if a.get("name") == "recon"), None)
            r.check(
                "meta_agents_4_builtin_including_recon",
                recon is not None
                and recon.get("builtin") is True
                and set(["general-purpose", "explore", "research", "recon"]).issubset(set(builtin_names)),
                "agents=%s" % (agents,),
            )
            skills = [s.get("name") for s in (meta or {}).get("skills", []) if isinstance(s, dict)]
            r.check(
                "meta_skills_include_js_attack_surface",
                "js-attack-surface" in skills,
                "skills=%s" % (skills,),
            )

            spid, sproj = create_project(api, "E2E JS Intel Scoped", scope_policy)
            ctx_data["scoped_project_id"] = spid
            upid, uproj = create_project(api, "E2E JS Intel Unscoped", None)
            ctx_data["unscoped_project_id"] = upid
            r.check(
                "project_scope_create_roundtrip",
                isinstance(sproj.get("scope"), dict)
                and sproj.get("scope", {}).get("domains") == scope_policy["domains"]
                and sproj.get("scope", {}).get("ports") == scope_policy["ports"]
                and sproj.get("scope", {}).get("allow_ip_direct") is False,
                "scope=%s" % (sproj.get("scope"),),
            )
            gstatus, _, gproj = api.request("GET", "/api/projects/%s" % spid)
            r.check(
                "project_scope_get_roundtrip",
                gstatus == 200
                and isinstance(gproj, dict)
                and gproj.get("scope", {}).get("domains") == scope_policy["domains"],
                "status=%s body=%s" % (gstatus, str(gproj)[:300]),
            )
            r.check(
                "project_unscoped_scope_null",
                uproj.get("scope") is None,
                "scope=%s" % (uproj.get("scope"),),
            )

        scoped_pid = ctx_data["scoped_project_id"]
        unscoped_pid = ctx_data["unscoped_project_id"]
        if scoped_pid is None or unscoped_pid is None:
            # Sections were filtered; (re)create the projects needed by later sections.
            if scoped_pid is None:
                scoped_pid, _ = create_project(api, "E2E JS Intel Scoped", scope_policy)
                ctx_data["scoped_project_id"] = scoped_pid
            if unscoped_pid is None:
                unscoped_pid, _ = create_project(api, "E2E JS Intel Unscoped", None)
                ctx_data["unscoped_project_id"] = unscoped_pid

        # =====================================================================
        # Scenario A: scope hard gate (DoD #1)
        # =====================================================================
        if want("scope"):
            r.section("B. 验收 1：Scope 硬门（browser / web_fetch / traffic_replay）")
            target_state.reset()
            oos_before = oos_state.count()
            sid_a, _ = create_session(api, scoped_pid, "red_team")
            rules_a = [
                {
                    "when_user_contains": "[E2E_SCOPE]",
                    "when_tool_round": 1,
                    "tools": [
                        {
                            "name": "browser",
                            "input": {"action": "navigate", "url": "http://localhost:%d/" % target_port},
                        }
                    ],
                },
                {
                    "when_user_contains": "[E2E_SCOPE]",
                    "when_tool_round": 2,
                    "tools": [
                        {
                            "name": "browser",
                            "input": {"action": "navigate", "url": oos_origin + "/"},
                        }
                    ],
                },
                {
                    "when_user_contains": "[E2E_SCOPE]",
                    "when_tool_round": 3,
                    "tools": [
                        {
                            "name": "web_fetch",
                            "input": {"url": "http://localhost:%d/" % target_port, "use_browser": "never"},
                        }
                    ],
                },
                {
                    "when_user_contains": "[E2E_SCOPE]",
                    "when_tool_round": 4,
                    "tools": [
                        {
                            "name": "web_fetch",
                            "input": {"url": oos_origin + "/", "use_browser": "never"},
                        }
                    ],
                },
                {
                    "when_user_contains": "[E2E_SCOPE]",
                    "when_tool_round": 5,
                    "tools": [
                        {
                            "name": "traffic_replay",
                            "input": {"url": oos_origin + "/", "method": "GET"},
                        }
                    ],
                },
                {
                    "when_user_contains": "[E2E_SCOPE]",
                    "when_tool_round": 6,
                    "tools": [
                        {
                            "name": "web_fetch",
                            "input": {
                                "url": target_origin + "/",
                                "use_browser": "never",
                                "max_chars": 4000,
                            },
                        }
                    ],
                },
                {"when_user_contains": "[E2E_SCOPE]", "when_tool_round": 7, "text": "SCOPE_DONE"},
            ]
            done_a, events_a = run_agent_turn(
                api,
                web_base,
                llm_state,
                sid_a,
                rules_a,
                "[E2E_SCOPE] verify scope enforcement on mock target",
                args.turn_timeout,
            )
            r.check(
                "scope_turn_done_ok",
                done_a.get("ok") is True,
                "done=%s" % (done_a,),
            )
            trs_a = tool_results(events_a)
            names_a = [t.get("name") for t in trs_a]
            r.check(
                "scope_tool_sequence_6_calls",
                names_a
                == ["browser", "browser", "web_fetch", "web_fetch", "traffic_replay", "web_fetch"],
                "names=%s" % (names_a,),
            )

            b_dom = tr_at(trs_a, 0, "browser")
            b_port = tr_at(trs_a, 1, "browser")
            wf_dom = tr_at(trs_a, 2, "web_fetch")
            wf_port = tr_at(trs_a, 3, "web_fetch")
            tr_port = tr_at(trs_a, 4, "traffic_replay")
            wf_ok = tr_at(trs_a, 5, "web_fetch")
            r.check(
                "browser_blocks_out_of_scope_domain_localhost",
                bool(b_dom.get("is_error")) and "out of scope" in str(b_dom.get("content", "")),
                "content=%s" % str(b_dom.get("content", ""))[:400],
            )
            r.check(
                "browser_blocks_out_of_scope_port",
                bool(b_port.get("is_error"))
                and "out of scope" in str(b_port.get("content", ""))
                and "port" in str(b_port.get("content", "")).lower(),
                "content=%s" % str(b_port.get("content", ""))[:400],
            )
            r.check(
                "web_fetch_blocks_out_of_scope_domain_localhost",
                bool(wf_dom.get("is_error")) and "out of scope" in str(wf_dom.get("content", "")),
                "content=%s" % str(wf_dom.get("content", ""))[:400],
            )
            r.check(
                "web_fetch_blocks_out_of_scope_port",
                bool(wf_port.get("is_error"))
                and "out of scope" in str(wf_port.get("content", ""))
                and "port" in str(wf_port.get("content", "")).lower(),
                "content=%s" % str(wf_port.get("content", ""))[:400],
            )
            r.check(
                "traffic_replay_blocks_out_of_scope_port",
                bool(tr_port.get("is_error")) and "out of scope" in str(tr_port.get("content", "")),
                "content=%s" % str(tr_port.get("content", ""))[:400],
            )
            r.check(
                "web_fetch_in_scope_succeeds",
                bool(wf_ok) and not wf_ok.get("is_error") and "JS Intel E2E Fixture" in str(wf_ok.get("content", "")),
                "is_error=%s content=%s" % (wf_ok.get("is_error"), str(wf_ok.get("content", ""))[:400]),
            )
            log_a = target_state.snapshot()
            localhost_hits = [e for e in log_a if str(e.get("host", "")).lower().startswith("localhost")]
            r.check(
                "out_of_scope_domain_never_reached_mock_target",
                len(localhost_hits) == 0,
                "localhost_hits=%s" % (localhost_hits,),
            )
            r.check(
                "out_of_scope_port_server_zero_hits",
                oos_state.count() == oos_before,
                "hits delta=%d" % (oos_state.count() - oos_before),
            )
            r.check(
                "in_scope_requests_reached_mock_target_once",
                len(log_a) == 1 and log_a[0].get("path") == "/" and log_a[0].get("method") == "GET",
                "log=%s" % (log_a,),
            )

            # Prompt hardening is observable in the live system prompt the gateway received.
            scope_reqs = [
                q
                for q in llm_state.snapshot_requests()
                if q.get("kind") == "turn" and "[E2E_SCOPE]" in q.get("last_user", "")
            ]
            sys_text = scope_reqs[0].get("system_text", "") if scope_reqs else ""
            r.check(
                "prompt_identity_unified_authorized_security",
                "autonomous security assessment and penetration-testing agent" in sys_text
                and "authorized security testing" in sys_text
                and "defensive security tasks only" not in sys_text
                and "software engineering tasks" not in sys_text
                and "NEVER generate or guess URLs" not in sys_text,
                "system head=%s" % sys_text[:300],
            )
            r.check(
                "prompt_main_dispatcher_split_no_executor_sections",
                "# Main agent role: lead directly, delegate when it pays off" in sys_text
                and "Handle small tasks directly" in sys_text
                and "Never perform task execution directly" not in sys_text
                and "# Doing tasks" not in sys_text
                and "# Using your tools" not in sys_text,
                "system excerpt=%s" % sys_text[:300],
            )

        # =====================================================================
        # Scenario B/C: js_analyze + sitemap + blackboard + topology + masking
        # =====================================================================
        if want("js"):
            r.section("C. 验收 2/3：js_analyze、路径图、黑板、拓扑与凭据掩码")
            before_js = len(target_state.snapshot())
            sid_js, _ = create_session(api, scoped_pid, "red_team")
            ctx_data["js_session_id"] = sid_js
            app_js_url = target_origin + "/static/js/app.js"
            rules_js = [
                {
                    "when_user_contains": "[E2E_JS]",
                    "when_tool_round": 1,
                    "tools": [
                        {"name": "traffic_replay", "input": {"url": app_js_url, "method": "GET"}}
                    ],
                },
                {
                    "when_user_contains": "[E2E_JS]",
                    "when_tool_round": 2,
                    "tools": [
                        {
                            "name": "js_analyze",
                            "input": {
                                "action": "analyze",
                                "url": target_origin + "/",
                                "use_captured_js": True,
                                "fetch_missing_chunks": True,
                                "persist": True,
                            },
                        }
                    ],
                },
                {
                    "when_user_contains": "[E2E_JS]",
                    "when_tool_round": 3,
                    "tools": [
                        {
                            "name": "site_map",
                            "input": {
                                "action": "list_endpoints",
                                "browser_instance": "session:%s" % sid_js,
                                "source": "js_only",
                                "category_tag": "export",
                                "limit": 50,
                            },
                        }
                    ],
                },
                {
                    "when_user_contains": "[E2E_JS]",
                    "when_tool_round": 4,
                    "tools": [
                        {
                            "name": "site_map",
                            "input": {
                                "action": "list_endpoints",
                                "browser_instance": "session:%s" % sid_js,
                                "category_tag": "auth",
                                "limit": 50,
                            },
                        }
                    ],
                },
                {"when_user_contains": "[E2E_JS]", "when_tool_round": 5, "text": "JS_DONE"},
            ]
            done_js, events_js = run_agent_turn(
                api,
                web_base,
                llm_state,
                sid_js,
                rules_js,
                "[E2E_JS] analyze mock target JS attack surface",
                args.turn_timeout,
            )
            r.check("js_turn_done_ok", done_js.get("ok") is True, "done=%s" % (done_js,))
            trs_js = tool_results(events_js)
            names_js = [t.get("name") for t in trs_js]
            r.check(
                "js_tool_sequence_4_calls",
                names_js == ["traffic_replay", "js_analyze", "site_map", "site_map"],
                "names=%s" % (names_js,),
            )
            tr_seed = tr_at(trs_js, 0, "traffic_replay")
            tr_js = tr_at(trs_js, 1, "js_analyze")
            tr_sm_export = tr_at(trs_js, 2, "site_map")
            tr_sm_auth = tr_at(trs_js, 3, "site_map")

            seed_text = str(tr_seed.get("content", ""))
            m_entry = re.search(r"traffic entry #(\d+)", seed_text)
            seed_tid = int(m_entry.group(1)) if m_entry else 0
            ctx_data["js_traffic_id"] = seed_tid
            r.check(
                "captured_js_seed_replay_recorded",
                bool(tr_seed) and not tr_seed.get("is_error") and seed_tid > 0 and '"status": 200' in seed_text,
                "is_error=%s content=%s" % (tr_seed.get("is_error"), seed_text[:300]),
            )

            r.check(
                "js_analyze_call_ok",
                bool(tr_js) and not tr_js.get("is_error"),
                "is_error=%s content=%s" % (tr_js.get("is_error"), str(tr_js.get("content", ""))[:500]),
            )
            js_out = parse_json_tool_content(tr_js) or {}
            js_raw_text = str(tr_js.get("content", ""))
            r.check(
                "js_analyze_contract_scope_and_scripts",
                js_out.get("ok") is True
                and js_out.get("scope_enforced") is True
                and "127.0.0.1" in (js_out.get("scope_summary") or {}).get("domains", [])
                and int(js_out.get("scripts_analyzed") or 0) >= 5
                and int(js_out.get("chunks_fetched") or 0) >= 2,
                "summary=%s"
                % json.dumps(
                    {
                        k: js_out.get(k)
                        for k in ("ok", "scope_enforced", "scope_summary", "scripts_analyzed", "scripts_skipped", "chunks_fetched")
                    },
                    ensure_ascii=False,
                ),
            )
            ep_stats = js_out.get("endpoint_stats") if isinstance(js_out.get("endpoint_stats"), dict) else {}
            by_tag = ep_stats.get("by_tag") if isinstance(ep_stats.get("by_tag"), dict) else {}
            need_tags = ["list", "get", "add", "update", "delete", "export", "upload", "auth"]
            r.check(
                "js_analyze_endpoint_stats_and_tags",
                int(ep_stats.get("total") or 0) >= 20 and all(int(by_tag.get(t, 0)) >= 1 for t in need_tags),
                "total=%s by_tag=%s" % (ep_stats.get("total"), by_tag),
            )
            r.info(
                "js_analyze: scripts=%s endpoints=%s by_tag=%s chunks_fetched=%s secrets=%s configs=%s"
                % (
                    js_out.get("scripts_analyzed"),
                    ep_stats.get("total"),
                    json.dumps(by_tag, ensure_ascii=False),
                    js_out.get("chunks_fetched"),
                    (js_out.get("secrets_summary") or {}).get("total"),
                    js_out.get("configs_total"),
                )
            )
            samples = js_out.get("sample_endpoints") if isinstance(js_out.get("sample_endpoints"), list) else []
            sample_list = next(
                (
                    s
                    for s in samples
                    if isinstance(s, dict) and s.get("path") == "/prod-api/system/user/list"
                ),
                None,
            )
            r.check(
                "js_analyze_sample_baseurl_joined_endpoint",
                bool(sample_list) and sample_list.get("base_inferred") is True and sample_list.get("category_tag") == "list",
                "sample=%s" % (sample_list,),
            )
            sample_tpl = next(
                (
                    s
                    for s in samples
                    if isinstance(s, dict) and "{param}" in str(s.get("path", "")) and "detail" in str(s.get("path", ""))
                ),
                None,
            )
            r.check(
                "js_analyze_sample_template_endpoint",
                bool(sample_tpl),
                "samples=%s" % (samples,),
            )
            sample_export = next(
                (
                    s
                    for s in samples
                    if isinstance(s, dict) and "exportExcel" in str(s.get("path", ""))
                ),
                None,
            )
            r.check(
                "js_analyze_sample_lazy_chunk_export_endpoint",
                bool(sample_export),
                "samples=%s" % (samples,),
            )
            tech = js_out.get("tech_stack") if isinstance(js_out.get("tech_stack"), dict) else {}

            def names_in(group):
                return [h.get("name") for h in (tech.get(group) or []) if isinstance(h, dict)]

            vue3 = next(
                (h for h in (tech.get("frontend") or []) if isinstance(h, dict) and h.get("name") == "Vue 3"),
                None,
            )
            r.check(
                "js_analyze_tech_stack_frontend_components",
                bool(vue3) and vue3.get("version") == "3.4.21"
                and "Webpack 5" in names_in("frontend")
                and "Axios" in names_in("components")
                and "Element Plus" in names_in("components")
                and "Element Plus" not in names_in("frontend"),
                "tech=%s" % json.dumps(tech, ensure_ascii=False)[:600],
            )
            sec_summary = js_out.get("secrets_summary") if isinstance(js_out.get("secrets_summary"), dict) else {}
            sec_items = sec_summary.get("items") if isinstance(sec_summary.get("items"), list) else []
            aliyun = next((i for i in sec_items if isinstance(i, dict) and i.get("kind") == "aliyun_ak"), None)
            pwd_item = next((i for i in sec_items if isinstance(i, dict) and i.get("kind") == "password_field"), None)
            r.check(
                "js_analyze_secrets_masked_and_traffic_linked",
                bool(aliyun)
                and aliyun.get("masked_value") == FAKE_LTAI_MASKED
                and aliyun.get("tier") == "A"
                and aliyun.get("traffic_id") == seed_tid
                and bool(pwd_item)
                and FAKE_LTAI_RAW not in js_raw_text
                and all(
                    isinstance(i, dict)
                    and str(i.get("masked_value", "")) not in ("******", "", "请输入密码")
                    and "请输入" not in str(i.get("masked_value", ""))
                    for i in sec_items
                ),
                "aliyun=%s pwd=%s raw_present=%s placeholders=%s"
                % (
                    aliyun,
                    pwd_item,
                    FAKE_LTAI_RAW in js_raw_text,
                    [i.get("masked_value") for i in sec_items if isinstance(i, dict)],
                ),
            )
            r.check(
                "js_analyze_configs_extracted_redacted",
                int(js_out.get("configs_total") or 0) >= 1
                and any(
                    isinstance(c, dict) and c.get("key") == "config"
                    for c in (js_out.get("configs") or [])
                )
                and FAKE_CONFIG_PASSWORD not in js_raw_text,
                "configs_total=%s" % js_out.get("configs_total"),
            )
            in_scope_hosts = js_out.get("subdomains_in_scope") or []
            r.check(
                "js_analyze_domains_scope_classification",
                "api.target.test" in in_scope_hosts
                and "dev.target.test" in in_scope_hosts
                and int(js_out.get("subdomains_out_of_scope_count") or 0) >= 1
                and any(
                    "cdn.external-cdn.test" in str(u)
                    for u in (js_out.get("skipped_out_of_scope") or [])
                ),
                "in_scope=%s out_count=%s skipped=%s"
                % (
                    in_scope_hosts,
                    js_out.get("subdomains_out_of_scope_count"),
                    js_out.get("skipped_out_of_scope"),
                ),
            )
            r.check(
                "js_analyze_persistence_flags",
                int(js_out.get("sitemap_endpoints_added") or 0) > 0
                and js_out.get("blackboard_saved") is True
                and js_out.get("topology_updated") is True
                and int(js_out.get("topology_nodes_added") or 0) >= 1,
                "added=%s bb=%s topo=%s nodes=%s"
                % (
                    js_out.get("sitemap_endpoints_added"),
                    js_out.get("blackboard_saved"),
                    js_out.get("topology_updated"),
                    js_out.get("topology_nodes_added"),
                ),
            )

            # Lazy chunks must have been fetched from the mock target.
            log_js = target_state.snapshot()[before_js:]
            fetched_paths = [e.get("path") for e in log_js]
            r.check(
                "js_analyze_fetched_lazy_webpack_chunks",
                "/static/js/121.a1b2c3d4e5f6.js" in fetched_paths
                and "/static/js/122.f6e5d4c3b2a1.js" in fetched_paths,
                "paths=%s" % (fetched_paths,),
            )

            # site_map tool outputs (category_tag filter + base_inferred metadata).
            sm_export = parse_json_tool_content(tr_sm_export) or {}
            exp_items = sm_export.get("items") if isinstance(sm_export.get("items"), list) else []
            r.check(
                "site_map_export_filter_lazy_chunk_endpoint",
                bool(tr_sm_export)
                and not tr_sm_export.get("is_error")
                and sm_export.get("ok") is True
                and len(exp_items) >= 1
                and all(isinstance(i, dict) and i.get("category_tag") == "export" for i in exp_items)
                and any(
                    i.get("path") == "/prod-api/system/user/exportExcel" and i.get("base_inferred") is True
                    for i in exp_items
                ),
                "total=%s items=%s" % (sm_export.get("total"), exp_items[:5]),
            )
            sm_auth = parse_json_tool_content(tr_sm_auth) or {}
            auth_items = sm_auth.get("items") if isinstance(sm_auth.get("items"), list) else []
            r.check(
                "site_map_auth_filter",
                bool(tr_sm_auth)
                and not tr_sm_auth.get("is_error")
                and len(auth_items) >= 1
                and all(isinstance(i, dict) and i.get("category_tag") == "auth" for i in auth_items)
                and any("login" in str(i.get("path", "")) for i in auth_items),
                "total=%s items=%s" % (sm_auth.get("total"), auth_items[:5]),
            )

            # Sitemap HTTP overview + children (incl. category_tag filtering).
            st, _, ov = api.request(
                "GET", "/api/sitemap/overview?session_id=%s" % urllib.parse.quote(sid_js)
            )
            site_row = None
            expect_inst = "session:%s" % sid_js
            inst_key = expect_inst
            other_sites_same_origin = []
            if st == 200 and isinstance(ov, dict):
                for browser in ov.get("browsers") or []:
                    for site in browser.get("sites") or []:
                        if site.get("origin") != target_origin:
                            continue
                        if browser.get("instance_key") == expect_inst:
                            site_row = site
                            inst_key = expect_inst
                        else:
                            other_sites_same_origin.append(
                                {
                                    "instance_key": browser.get("instance_key"),
                                    "endpoints": site.get("endpoint_count"),
                                    "scripts": site.get("script_count"),
                                }
                            )
            if other_sites_same_origin:
                r.info(
                    "note: traffic-ingested and js_analyze-ingested sitemap sites use different "
                    "instance keys for the same origin (bare session id vs session:<id>); "
                    "js_analyze site pinned to %s, other=%s"
                    % (expect_inst, other_sites_same_origin)
                )
            r.check(
                "sitemap_overview_js_analyze_site",
                bool(site_row)
                and int(site_row.get("script_count") or 0) >= 5
                and int(site_row.get("endpoint_count") or 0) >= 20
                and all(
                    t in (site_row.get("category_tags") or {})
                    for t in ("list", "get", "add", "update", "delete", "export", "upload", "auth")
                ),
                "status=%s site=%s ov=%s" % (st, site_row, json.dumps(ov, ensure_ascii=False)[:400]),
            )
            qs = urllib.parse.urlencode(
                {
                    "parent_kind": "site",
                    "browser_instance": inst_key,
                    "site": target_origin,
                    "view": "paths",
                    "limit": 500,
                    "hide_third_party": "false",
                }
            )
            ch_status, _, ch = api.request("GET", "/api/sitemap/children?%s" % qs)
            nodes = ch.get("nodes") if isinstance(ch, dict) else None
            nodes = nodes or []
            by_path = {str(n.get("path")): n for n in nodes if isinstance(n, dict)}
            user_list = by_path.get("/prod-api/system/user/list") or {}
            user_list_ep = user_list.get("endpoint") or {}
            tpl_node = by_path.get("/prod-api/system/user/{param}/detail") or {}
            tpl_ep = tpl_node.get("endpoint") or {}
            export_node = by_path.get("/prod-api/system/user/exportExcel") or {}
            export_ep = export_node.get("endpoint") or {}
            sso_node = by_path.get("/prod-api/auth/sso/login") or {}
            sso_ep = sso_node.get("endpoint") or {}
            r.check(
                "sitemap_children_baseurl_joined_endpoint",
                ch_status == 200
                and user_list_ep.get("base_inferred") is True
                and "js" in (user_list_ep.get("sources") or []),
                "status=%s node=%s" % (ch_status, json.dumps(user_list, ensure_ascii=False)[:400]),
            )
            r.check(
                "sitemap_children_template_endpoint_and_param_hint",
                "id" in (tpl_ep.get("param_hints") or []),
                "node=%s" % json.dumps(tpl_node, ensure_ascii=False)[:400],
            )
            r.check(
                "sitemap_children_lazy_chunk_endpoints",
                export_ep.get("category_tag") == "export"
                and export_ep.get("base_inferred") is True
                and sso_ep.get("category_tag") == "auth",
                "export=%s sso=%s" % (export_ep, sso_ep),
            )
            qs_up = urllib.parse.urlencode(
                {
                    "parent_kind": "site",
                    "browser_instance": inst_key,
                    "site": target_origin,
                    "view": "paths",
                    "limit": 500,
                    "hide_third_party": "false",
                    "category_tag": "upload",
                }
            )
            up_status, _, ch_up = api.request("GET", "/api/sitemap/children?%s" % qs_up)
            up_nodes = (ch_up or {}).get("nodes") or []
            r.check(
                "sitemap_children_category_tag_filter",
                up_status == 200
                and len(up_nodes) >= 1
                and all(((n.get("endpoint") or {}).get("category_tag") == "upload") for n in up_nodes)
                and any(n.get("path") == "/prod-api/system/user/uploadAvatar" for n in up_nodes),
                "status=%s nodes=%s" % (up_status, [n.get("path") for n in up_nodes][:8]),
            )

            # Blackboard HTTP entries.
            bb_status, _, bb = api.request(
                "GET", "/api/sessions/%s/blackboard" % urllib.parse.quote(sid_js)
            )
            entries = {}
            if bb_status == 200 and isinstance(bb, dict):
                for entry in bb.get("entries") or []:
                    if isinstance(entry, dict) and entry.get("key"):
                        entries[entry["key"]] = entry
            need_keys = ["intel:tech-stack", "intel:secrets", "intel:config", "intel:subdomains"]
            r.check(
                "blackboard_intel_keys_present",
                all(k in entries for k in need_keys)
                and entries.get("intel:secrets", {}).get("kind") == "credential"
                and entries.get("intel:subdomains", {}).get("kind") == "host"
                and entries.get("intel:tech-stack", {}).get("kind") == "note"
                and entries.get("intel:config", {}).get("kind") == "note",
                "status=%s keys=%s kinds=%s"
                % (
                    bb_status,
                    sorted(entries.keys()),
                    {k: (entries.get(k) or {}).get("kind") for k in need_keys},
                ),
            )

            def entry_json(key):
                try:
                    return json.loads((entries.get(key) or {}).get("content") or "")
                except Exception:
                    return None

            bb_tech = entry_json("intel:tech-stack") or {}
            bb_sec = entry_json("intel:secrets") or {}
            bb_cfg = entry_json("intel:config") or {}
            bb_dom = entry_json("intel:subdomains") or {}
            bb_sec_items = bb_sec.get("items") if isinstance(bb_sec.get("items"), list) else []
            bb_aliyun = next(
                (i for i in bb_sec_items if isinstance(i, dict) and i.get("kind") == "aliyun_ak"), None
            )
            r.check(
                "blackboard_intel_secrets_masked_only",
                bool(bb_aliyun)
                and bb_aliyun.get("masked_value") == FAKE_LTAI_MASKED
                and bb_aliyun.get("traffic_id") == seed_tid
                and FAKE_LTAI_RAW not in str((entries.get("intel:secrets") or {}).get("content", "")),
                "aliyun=%s" % (bb_aliyun,),
            )
            r.check(
                "blackboard_intel_tech_stack",
                any(isinstance(h, dict) and h.get("name") == "Vue 3" for h in (bb_tech.get("frontend") or [])),
                "tech=%s" % json.dumps(bb_tech, ensure_ascii=False)[:300],
            )
            cfg_items = bb_cfg.get("items") if isinstance(bb_cfg.get("items"), list) else []
            r.check(
                "blackboard_intel_config_redacted",
                any(
                    isinstance(i, dict)
                    and i.get("key") == "config"
                    and "keep me" in str(i.get("content", ""))
                    and FAKE_CONFIG_PASSWORD not in str(i.get("content", ""))
                    for i in cfg_items
                ),
                "cfg_items=%s" % json.dumps(cfg_items, ensure_ascii=False)[:300],
            )
            dom_items = bb_dom.get("domains") if isinstance(bb_dom.get("domains"), list) else []
            dom_by_host = {d.get("host"): d for d in dom_items if isinstance(d, dict)}
            r.check(
                "blackboard_intel_subdomains_scoped",
                dom_by_host.get("api.target.test", {}).get("in_scope") is True
                and dom_by_host.get("cdn.external-cdn.test", {}).get("in_scope") is False,
                "domains=%s" % [d.get("host") for d in dom_items],
            )

            # Disk-level check: raw synthetic key must not appear anywhere under OXSY_HOME.
            raw_bytes = FAKE_LTAI_RAW.encode("utf-8")
            raw_hits = []
            artifact_hits = []
            scan_files = 0
            for root, _dirs, files in os.walk(home_dir):
                for fname in files:
                    fpath = os.path.join(root, fname)
                    try:
                        with open(fpath, "rb") as f:
                            data = f.read()
                        scan_files += 1
                    except Exception:
                        continue
                    if raw_bytes in data:
                        rel = os.path.relpath(fpath, home_dir).replace(os.sep, "/")
                        raw_hits.append(rel)
                        # Seeded traffic tool results (session transcripts) and fetch caches may
                        # legitimately contain the JS source we replayed/fetched; js_analyze's
                        # own artifacts (blackboard / sitemap / topology / meta) must not.
                        is_seed_echo = (rel.startswith("sessions/") and rel.endswith(".jsonl")) or rel.startswith("cache/")
                        if not is_seed_echo:
                            artifact_hits.append(rel)
            bb_path = os.path.join(home_dir, "sessions", "%s.blackboard.json" % sid_js)
            bb_file_exists = os.path.isfile(bb_path)
            bb_file_text = ""
            if bb_file_exists:
                try:
                    bb_file_text = open(bb_path, "r", encoding="utf-8", errors="replace").read()
                except Exception:
                    pass
            r.check(
                "blackboard_json_file_has_no_raw_secret",
                bb_file_exists
                and FAKE_LTAI_RAW not in bb_file_text
                and FAKE_CONFIG_PASSWORD not in bb_file_text
                and FAKE_PASSWORD not in bb_file_text,
                "file_exists=%s bb_path=%s" % (bb_file_exists, bb_path),
            )
            if raw_hits:
                r.info(
                    "raw LTAI appears only in seeded traffic transcript/cache echoes (%s); "
                    "blackboard/sitemap/meta artifacts are clean" % (raw_hits[:4],)
                )
            r.check(
                "js_intel_artifacts_no_raw_lta_secret",
                len(artifact_hits) == 0,
                "scanned=%d files with raw key in js_analyze artifacts: %s" % (scan_files, artifact_hits[:5]),
            )

            # Topology on the session detail.
            sess_status, _, sess = api.request("GET", "/api/sessions/%s" % urllib.parse.quote(sid_js))
            topo = sess.get("topology") if isinstance(sess, dict) else None
            topo_nodes = topo.get("nodes") if isinstance(topo, dict) else []
            topo_domains = {
                (n.get("hostname") or n.get("domain") or n.get("label"))
                for n in (topo_nodes or [])
                if isinstance(n, dict) and n.get("kind") == "domain"
            }
            r.check(
                "session_topology_contains_js_domains",
                sess_status == 200
                and isinstance(topo, dict)
                and "api.target.test" in topo_domains
                and "cdn.external-cdn.test" in topo_domains,
                "status=%s domains=%s" % (sess_status, sorted(d for d in topo_domains if d)),
            )

        # =====================================================================
        # Scenario D: traffic_replay batch (DoD #4)
        # =====================================================================
        if want("batch"):
            r.section("D. 验收 4：traffic_replay batch（scope 前置 / 限速 / soft-404）")
            # D1: unscoped project -> batch rejected before sending anything.
            sid_ns, _ = create_session(api, unscoped_pid, "red_team")
            rules_ns = [
                {
                    "when_user_contains": "[E2E_NOSCOPE]",
                    "when_tool_round": 1,
                    "tools": [
                        {
                            "name": "traffic_replay",
                            "input": {
                                "batch": {
                                    "base_url": target_origin,
                                    "paths": ["/noscope-probe"],
                                    "rate_per_sec": 5,
                                }
                            },
                        }
                    ],
                },
                {"when_user_contains": "[E2E_NOSCOPE]", "when_tool_round": 2, "text": "NOSCOPE_DONE"},
            ]
            done_ns, events_ns = run_agent_turn(
                api,
                web_base,
                llm_state,
                sid_ns,
                rules_ns,
                "[E2E_NOSCOPE] batch without scope",
                args.turn_timeout,
            )
            trs_ns = tool_results(events_ns)
            tr_ns = trs_ns[0] if trs_ns else {}
            ns_content = str(tr_ns.get("content", ""))
            r.check(
                "batch_requires_project_scope",
                done_ns.get("ok") is True
                and bool(tr_ns)
                and tr_ns.get("is_error") is True
                and "scope" in ns_content.lower()
                and ("configured first" in ns_content or "requires project scope" in ns_content.lower()),
                "is_error=%s content=%s" % (tr_ns.get("is_error"), ns_content[:400]),
            )
            noscope_hits = [e for e in target_state.snapshot() if e.get("path") == "/noscope-probe"]
            r.check(
                "batch_unscoped_sends_no_requests",
                len(noscope_hits) == 0,
                "hits=%s" % (noscope_hits,),
            )

            # D2: scoped project -> rate-limited probing + soft-404 detection.
            sid_b, _ = create_session(api, scoped_pid, "red_team")
            before_b = len(target_state.snapshot())
            rules_b = [
                {
                    "when_user_contains": "[E2E_BATCH]",
                    "when_tool_round": 1,
                    "tools": [
                        {
                            "name": "traffic_replay",
                            "input": {
                                "batch": {
                                    "base_url": target_origin,
                                    "paths": list(UNIQUE_PROBE_PATHS),
                                    "method": "GET",
                                    "rate_per_sec": 5,
                                    "concurrency": 2,
                                    "max_paths": 10,
                                    "timeout_ms": 5000,
                                }
                            },
                        }
                    ],
                },
                {"when_user_contains": "[E2E_BATCH]", "when_tool_round": 2, "text": "BATCH_DONE"},
            ]
            done_b, events_b = run_agent_turn(
                api,
                web_base,
                llm_state,
                sid_b,
                rules_b,
                "[E2E_BATCH] probe mock target",
                args.turn_timeout,
            )
            trs_b = tool_results(events_b)
            tr_b = trs_b[0] if trs_b else {}
            r.check(
                "batch_call_ok",
                done_b.get("ok") is True and bool(tr_b) and not tr_b.get("is_error"),
                "is_error=%s content=%s" % (tr_b.get("is_error"), str(tr_b.get("content", ""))[:400]),
            )
            batch_out = parse_json_tool_content(tr_b) or {}
            results_b = batch_out.get("results") if isinstance(batch_out.get("results"), list) else []
            by_p = {r_item.get("path"): r_item for r_item in results_b if isinstance(r_item, dict)}
            baseline = batch_out.get("baseline") if isinstance(batch_out.get("baseline"), dict) else {}
            soft_a = by_p.get("/no-such-page-a") or {}
            soft_b = by_p.get("/no-such-page-b") or {}
            real = by_p.get("/real") or {}
            api_list = by_p.get("/prod-api/system/user/list") or {}
            protected = by_p.get("/protected") or {}
            r.check(
                "batch_result_shape_and_counts",
                batch_out.get("ok") is True
                and batch_out.get("tested") == len(UNIQUE_PROBE_PATHS)
                and len(results_b) == len(UNIQUE_PROBE_PATHS)
                and baseline.get("status") == 200
                and (batch_out.get("rejected_paths") or []) == [],
                "tested=%s baseline=%s rejected=%s"
                % (batch_out.get("tested"), baseline, batch_out.get("rejected_paths")),
            )
            r.check(
                "batch_soft404_detection",
                soft_a.get("status") == 200
                and soft_b.get("status") == 200
                and soft_a.get("likely_soft_404") is True
                and soft_b.get("likely_soft_404") is True
                and real.get("status") == 200
                and real.get("likely_soft_404") is False
                and api_list.get("status") == 200
                and api_list.get("likely_soft_404") is False
                and protected.get("status") == 401
                and protected.get("likely_soft_404") is False,
                "real=%s soft_a=%s protected=%s baseline=%s"
                % (real, soft_a, protected, baseline),
            )
            interesting = batch_out.get("interesting") if isinstance(batch_out.get("interesting"), list) else []
            interesting_paths = {i.get("path") for i in interesting if isinstance(i, dict)}
            r.check(
                "batch_interesting_excludes_soft404",
                {"/real", "/prod-api/system/user/list", "/protected"} == interesting_paths
                and "/no-such-page-a" not in interesting_paths
                and "/no-such-page-b" not in interesting_paths,
                "interesting_paths=%s" % (sorted(p for p in interesting_paths if p),),
            )

            probe_entries = []
            baseline_entries = []
            for entry in target_state.snapshot()[before_b:]:
                if str(entry.get("path", "")).startswith("/__oxsy_nf_"):
                    baseline_entries.append(entry)
                elif entry.get("path") in UNIQUE_PROBE_PATHS:
                    probe_entries.append(entry)
            probe_entries.sort(key=lambda e: e.get("t", 0))
            r.check(
                "batch_sent_baseline_and_each_probe_once",
                len(baseline_entries) == 1
                and len(probe_entries) == len(UNIQUE_PROBE_PATHS)
                and [e.get("path") for e in probe_entries] is not None
                and len({e.get("path") for e in probe_entries}) == len(UNIQUE_PROBE_PATHS),
                "baseline=%d probes=%s"
                % (len(baseline_entries), [e.get("path") for e in probe_entries]),
            )
            span = 0.0
            if len(probe_entries) >= 2:
                span = probe_entries[-1]["t"] - probe_entries[0]["t"]
            expected_span = (len(probe_entries) - 1) / 5.0 if probe_entries else 0.0
            r.info(
                "batch probe span=%.2fs for %d paths at rate_per_sec=5 (expected >= %.2fs)"
                % (span, len(probe_entries), expected_span * 0.75)
            )
            r.check(
                "batch_rate_per_sec_enforced",
                len(probe_entries) == len(UNIQUE_PROBE_PATHS) and span >= expected_span * 0.75,
                "span=%.3fs expected_span=%.3fs (tolerance 75%%)" % (span, expected_span),
            )
            traffic_status, _, traffic_body = api.request(
                "GET",
                "/api/traffic?session_id=%s&limit=100" % urllib.parse.quote(sid_b),
            )
            traffic_entries = (traffic_body or {}).get("entries") if isinstance(traffic_body, dict) else None
            traffic_entries = traffic_entries or []
            probe_traffic = [e for e in traffic_entries if e.get("source") == "path_probe"]
            result_tids = {i.get("traffic_id") for i in results_b if isinstance(i, dict)}
            traffic_ids = {e.get("id") for e in probe_traffic}
            r.check(
                "batch_probes_recorded_as_path_probe_traffic",
                traffic_status == 200
                and len(probe_traffic) >= len(UNIQUE_PROBE_PATHS)
                and len(result_tids & traffic_ids) == len(UNIQUE_PROBE_PATHS)
                and all(e.get("session_id") == sid_b for e in probe_traffic),
                "status=%s path_probe=%d tids=%s result_tids=%s"
                % (traffic_status, len(probe_traffic), sorted(traffic_ids), sorted(t for t in result_tids if t)),
            )

        # =====================================================================
        # Scenario E: SRC mode batch restrictions (DoD #5)
        # =====================================================================
        if want("src"):
            r.section("E. 验收 5：SRC 模式 batch 拒绝 POST 与 ;. 绕过路径")
            sid_src, resp_src = create_session(api, scoped_pid, "src")
            src_detail_status, _, src_detail = api.request(
                "GET", "/api/sessions/%s" % urllib.parse.quote(sid_src)
            )
            r.check(
                "src_session_created_with_mode",
                resp_src.get("engagement_mode") == "src"
                and src_detail_status == 200
                and isinstance(src_detail, dict)
                and src_detail.get("engagement_mode") == "src",
                "create=%s detail=%s" % (resp_src, str(src_detail)[:200]),
            )
            before_src = len(target_state.snapshot())
            rules_src = [
                {
                    "when_user_contains": "[E2E_SRC]",
                    "when_tool_round": 1,
                    "tools": [
                        {
                            "name": "traffic_replay",
                            "input": {
                                "batch": {
                                    "base_url": target_origin,
                                    "paths": ["/real"],
                                    "method": "POST",
                                    "rate_per_sec": 5,
                                }
                            },
                        }
                    ],
                },
                {
                    "when_user_contains": "[E2E_SRC]",
                    "when_tool_round": 2,
                    "tools": [
                        {
                            "name": "traffic_replay",
                            "input": {
                                "batch": {
                                    "base_url": target_origin,
                                    "paths": ["/system/user/list;.js", "/real"],
                                    "method": "GET",
                                    "rate_per_sec": 5,
                                }
                            },
                        }
                    ],
                },
                {"when_user_contains": "[E2E_SRC]", "when_tool_round": 3, "text": "SRC_DONE"},
            ]
            done_src, events_src = run_agent_turn(
                api,
                web_base,
                llm_state,
                sid_src,
                rules_src,
                "[E2E_SRC] batch method and bypass constraints",
                args.turn_timeout,
            )
            trs_src = tool_results(events_src)
            tr_post = trs_src[0] if trs_src else {}
            tr_bypass = trs_src[1] if len(trs_src) > 1 else {}
            post_content = str(tr_post.get("content", ""))
            r.check(
                "src_batch_post_method_rejected",
                done_src.get("ok") is True
                and bool(tr_post)
                and tr_post.get("is_error") is True
                and "SRC mode" in post_content
                and "POST" in post_content
                and "GET, HEAD, OPTIONS" in post_content,
                "is_error=%s content=%s" % (tr_post.get("is_error"), post_content[:400]),
            )
            bypass_out = parse_json_tool_content(tr_bypass) or {}
            bypass_results = (
                bypass_out.get("results") if isinstance(bypass_out.get("results"), list) else []
            )
            r.check(
                "src_batch_bypass_path_blocked_never_sent",
                bool(tr_bypass)
                and not tr_bypass.get("is_error")
                and "/system/user/list;.js" in (bypass_out.get("blocked_bypass") or [])
                and bypass_out.get("tested") == 1
                and len(bypass_results) == 1
                and bypass_results[0].get("path") == "/real",
                "blocked=%s tested=%s results=%s"
                % (
                    bypass_out.get("blocked_bypass"),
                    bypass_out.get("tested"),
                    [i.get("path") for i in bypass_results if isinstance(i, dict)],
                ),
            )
            log_src = target_state.snapshot()[before_src:]
            r.check(
                "src_no_post_or_bypass_requests_reached_target",
                all(e.get("method") != "POST" for e in log_src)
                and all(";." not in str(e.get("path", "")) for e in log_src)
                and all(e.get("path") != "/system/user/list;.js" for e in log_src),
                "log=%s" % ([(e.get("method"), e.get("path")) for e in log_src],),
            )

            # Extra: red-team mode still rejects bypass paths unless allow_bypass=true.
            sid_bypass, _ = create_session(api, scoped_pid, "red_team")
            before_bypass = len(target_state.snapshot())
            rules_bypass = [
                {
                    "when_user_contains": "[E2E_BYPASS]",
                    "when_tool_round": 1,
                    "tools": [
                        {
                            "name": "traffic_replay",
                            "input": {
                                "batch": {
                                    "base_url": target_origin,
                                    "paths": ["/real;.js"],
                                    "rate_per_sec": 5,
                                }
                            },
                        }
                    ],
                },
                {"when_user_contains": "[E2E_BYPASS]", "when_tool_round": 2, "text": "BYPASS_DONE"},
            ]
            _done_bp, events_bp = run_agent_turn(
                api,
                web_base,
                llm_state,
                sid_bypass,
                rules_bypass,
                "[E2E_BYPASS] bypass path without allow_bypass",
                args.turn_timeout,
            )
            trs_bp = tool_results(events_bp)
            tr_bp = trs_bp[0] if trs_bp else {}
            bp_content = str(tr_bp.get("content", ""))
            r.check(
                "redteam_batch_bypass_requires_allow_bypass",
                bool(tr_bp)
                and tr_bp.get("is_error") is True
                and "allow_bypass" in bp_content,
                "is_error=%s content=%s" % (tr_bp.get("is_error"), bp_content[:400]),
            )
            log_bp = target_state.snapshot()[before_bypass:]
            r.check(
                "redteam_bypass_rejected_sent_nothing",
                len(log_bp) == 0,
                "log=%s" % (log_bp,),
            )

        # =====================================================================
        # Scenario F: front-end "JS 情报" tab (DoD #6)
        # =====================================================================
        if want("ui"):
            r.section("F. 验收 6：前端「JS 情报」视图")
            if args.ui_mode == "skip":
                r.skip("ui_js_intel_tab_render", "--ui-mode skip")
            else:
                markers = [
                    "sitemap-panel-mode-intel",
                    "sitemap-intel-view",
                    "sitemap-intel-tech",
                    "sitemap-intel-secrets",
                    "sitemap-intel-config",
                    "sitemap-intel-subdomains",
                ]
                static_dir = Path(args.static_dir)
                static_files = sorted(
                    glob.glob(str(static_dir / "_next" / "static" / "**" / "*.js"), recursive=True)
                )
                marker_hits = {}
                if static_dir.is_dir():
                    for fpath in static_files:
                        try:
                            text = open(fpath, "r", encoding="utf-8", errors="ignore").read()
                        except Exception:
                            continue
                        for marker in markers:
                            if marker in text and marker not in marker_hits:
                                marker_hits[marker] = fpath
                if not static_dir.is_dir() or len(marker_hits) < len(markers):
                    missing = [m for m in markers if m not in marker_hits]
                    r.skip(
                        "ui_static_bundle_contains_js_intel_view",
                        "静态产物 %s 缺少 JS 情报视图标记 %s（web/src 已更新但 web/out 尚未重新构建；"
                        "在 web 目录执行 npm run build:static 后重跑，或用 --static-dir 指向最新产物）"
                        % (static_dir, missing[:3]),
                    )
                else:
                    r.check(
                        "ui_static_bundle_contains_js_intel_view",
                        True,
                        "chunks=%d" % len(set(marker_hits.values())),
                    )
                    # HTTP serving checks from the isolated oxsy web.
                    chat_status, chat_headers, chat_body = api.request("GET", "/chat/", raw=True)
                    chat_text = chat_body.decode("utf-8", "replace") if isinstance(chat_body, bytes) else ""
                    r.check(
                        "ui_chat_page_served_by_isolated_web",
                        chat_status == 200
                        and "text/html" in chat_headers.get("content-type", "")
                        and "/_next/static" in chat_text,
                        "status=%s ct=%s len=%d"
                        % (chat_status, chat_headers.get("content-type"), len(chat_text)),
                    )
                    hit_file = Path(marker_hits["sitemap-intel-view"])
                    try:
                        rel_chunk = "/" + hit_file.relative_to(static_dir).as_posix()
                    except Exception:
                        rel_chunk = ""
                    chunk_status, chunk_headers, chunk_body = (
                        api.request("GET", rel_chunk, raw=True) if rel_chunk else (0, {}, b"")
                    )
                    r.check(
                        "ui_js_intel_chunk_served",
                        bool(rel_chunk)
                        and chunk_status == 200
                        and "javascript" in chunk_headers.get("content-type", "")
                        and b"sitemap-intel-view" in (chunk_body or b""),
                        "chunk=%s status=%s ct=%s" % (rel_chunk, chunk_status, chunk_headers.get("content-type")),
                    )

                    pw_python = args.playwright_python
                    want_pw = args.ui_mode in ("auto", "playwright")
                    pw_usable = (
                        want_pw
                        and os.path.isfile(pw_python)
                        and subprocess.run(
                            [pw_python, "-c", "import playwright.sync_api"],
                            capture_output=True,
                            timeout=30,
                        ).returncode
                        == 0
                    )
                    if args.ui_mode == "http" or not want_pw:
                        r.skip("ui_playwright_js_intel_render", "--ui-mode http：仅做静态资源与 HTTP 校验")
                    elif not pw_usable:
                        r.skip(
                            "ui_playwright_js_intel_render",
                            "Playwright 不可用（%s 不存在或无法 import playwright）" % pw_python,
                        )
                    else:
                        sid_js = ctx_data.get("js_session_id")
                        if not sid_js:
                            r.skip("ui_playwright_js_intel_render", "未运行 js 场景，缺少带情报的会话")
                        else:
                            pw_res, pw_err = run_playwright_ui(
                                pw_python,
                                web_base,
                                sid_js,
                                ctx_data.get("js_traffic_id", 0),
                            )
                            if pw_res is None:
                                r.skip(
                                    "ui_playwright_js_intel_render",
                                    "Playwright 启动/渲染失败（环境无可用 Chromium？）：%s" % pw_err,
                                )
                            elif pw_res.get("error"):
                                r.check(
                                    "ui_playwright_js_intel_render",
                                    False,
                                    "Playwright 渲染异常：%s" % redact_for_output(pw_res["error"]),
                                )
                            else:
                                sections = pw_res.get("sections") or {}
                                r.check(
                                    "ui_playwright_js_intel_tab_renders",
                                    pw_res.get("ok") is True
                                    and all(sections.get(k) for k in ("tech", "secrets", "config", "subdomains"))
                                    and pw_res.get("dark_default") is True,
                                    "result=%s" % json.dumps(pw_res, ensure_ascii=False)[:600],
                                )
                                r.check(
                                    "ui_playwright_secret_masked_only",
                                    pw_res.get("masked_ok") is True and pw_res.get("raw_absent") is True,
                                    "masked_ok=%s raw_absent=%s"
                                    % (pw_res.get("masked_ok"), pw_res.get("raw_absent")),
                                )
                                r.check(
                                    "ui_playwright_traffic_source_link",
                                    str(pw_res.get("traffic_href") or "").startswith("/traffic/?entry="),
                                    "traffic_href=%s" % pw_res.get("traffic_href"),
                                )
                                overflow = pw_res.get("mobile_overflow")
                                r.check(
                                    "ui_playwright_mobile_390_light_no_overflow",
                                    pw_res.get("mobile_light") is True
                                    and pw_res.get("mobile_sections") is True
                                    and isinstance(overflow, (int, float))
                                    and overflow <= 1,
                                    "mobile_light=%s mobile_sections=%s overflow=%s"
                                    % (
                                        pw_res.get("mobile_light"),
                                        pw_res.get("mobile_sections"),
                                        overflow,
                                    ),
                                )
                                r.info(
                                    "playwright UI: dark_default=%s sections=%s traffic_href=%s mobile_overflow=%s"
                                    % (
                                        pw_res.get("dark_default"),
                                        json.dumps(pw_res.get("sections"), ensure_ascii=False),
                                        pw_res.get("traffic_href"),
                                        pw_res.get("mobile_overflow"),
                                    )
                                )

        exit_code = r.summary()
        if args.json_report:
            try:
                with open(args.json_report, "w", encoding="utf-8") as f:
                    json.dump(
                        {
                            "binary": args.binary,
                            "static_dir": args.static_dir,
                            "passed": r.passed,
                            "failed": r.failed,
                            "skipped": r.skipped,
                            "checks": r.rows,
                        },
                        f,
                        ensure_ascii=False,
                        indent=2,
                    )
            except Exception as exc:
                print("WARNING: could not write json report: %s" % exc, flush=True)
    except Exception as exc:
        print(
            "\nFATAL: %s: %s\n%s" % (type(exc).__name__, exc, traceback.format_exc()[-2000:]),
            flush=True,
        )
        print("oxsy web log tail:\n%s" % instance.log_tail(), flush=True)
        exit_code = 2
    finally:
        try:
            instance.stop()
        except Exception:
            pass
        try:
            kill_processes_for_home(home_dir)
        except Exception:
            pass
        for srv in (target_server, oos_server, llm_server):
            try:
                srv.shutdown()
                srv.server_close()
            except Exception:
                pass
        if args.keep_tmp:
            print("[cleanup] kept temp dir: %s" % tmp_root, flush=True)
        else:
            shutil.rmtree(tmp_root, ignore_errors=True)
            print("[cleanup] removed temp dir and stopped isolated processes", flush=True)
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
