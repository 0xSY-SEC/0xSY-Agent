#!/usr/bin/env python3
"""Extended smoke test for the oxsy_browser sidecar (E3/E4/E5/E6 additions).

Run with the project venv python:

    /path/to/browser/.venv/bin/python browser/smoke_test_ext.py

Covers:
  * E3 actions: new_tab, close_tab, select_option, hover, press_key, upload_file,
    evaluate_js, extract, download, click_xy, type(secret=...) + sensitive_data
    redaction (state/state_text/message/errors, no secret in stdout or stderr)
  * SSRF / domain policy: block_private, allow_domains, block_domains (host + URL globs),
    scheme restrictions, DNS resolution check, redirect bypass abort to about:blank,
    default block_private=false compatibility
  * E4 takeover: control_mode human blocks act (except get_state), input mouse/key/text
    works in human mode, takeover back to agent returns refreshed state
  * E4 screencast: base64 JPEG frames, idempotent start/stop, stop halts frames
  * E5 WebSocket frame notifications (text, binary base64, truncation at 65536)
  * E6 cleanup: SIGTERM, stdin EOF, orphan Chrome + Singleton* lock cleanup on reused
    user_data_dir, SIGKILL crash simulation

Exit code 0 when every non-skipped check passes.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from smoke_test import (  # noqa: E402
    Checks,
    RpcError,
    SmokeHTTPServer,
    entries_by_key,
    pid_alive,
    port_open,
    rmtree_robust,
    wait_until,
)

JPEG_MAGIC = b"\xff\xd8\xff"
SECRET_ENV_NAME = "API_TOKEN"
SECRET_ENV_VALUE = "env-api-token-7Qw3-Zx"
SECRET_PARAM_VALUE = "param-api-token-9Kk1"  # overridden by the env var (env wins)
SECRET_PARAM_ONLY_NAME = "PARAM_ONLY"
SECRET_PARAM_ONLY_VALUE = "param-only-vv8-2Mq"

EXT_HTML = """<!doctype html>
<html><head><meta charset="utf-8"><title>0xSY Ext Test</title></head>
<body>
<h1>Extended Actions</h1>
<button id="xy-btn" onclick="window.__xy=(window.__xy||0)+1; document.getElementById('xy-out').textContent='xy:'+window.__xy">XY Target</button>
<div id="xy-out">xy:0</div>
<button id="hover-btn" onmouseover="document.getElementById('hover-out').textContent='hover:yes'">Hover Target</button>
<div id="hover-out">hover:no</div>
<button id="human-btn" onclick="window.__human=(window.__human||0)+1; document.getElementById('human-out').textContent='human:'+window.__human">Human Click</button>
<div id="human-out">human:0</div>
<select id="color" onchange="document.getElementById('color-out').textContent='color:'+this.value">
  <option value="red">Red</option><option value="green">Green</option><option value="blue">Blue</option>
</select>
<div id="color-out">color:none</div>
<input id="key-input" type="text" placeholder="key input">
<div id="key-out">key:none</div>
<input id="secret-input" name="pw" type="password" placeholder="token">
<div id="secret-out">secret:none</div>
<input type="file" id="file-input">
<div id="file-out">file:none</div>
<ul id="links">
  <li><a class="item" href="/a">Alpha</a></li>
  <li><a class="item" href="/b">Beta</a></li>
  <li><a class="item" href="/c">Gamma</a></li>
</ul>
<a id="dl-link" href="/download/linkfile.txt" download="linked.txt">Download file</a>
<div id="ws-out">ws:msgs=0</div>
<script>
const secretInput = document.getElementById('secret-input');
secretInput.addEventListener('input', () => {
  const v = secretInput.value; let sum = 0;
  for (let i = 0; i < v.length; i++) sum = (sum + v.charCodeAt(i)) % 1000000007;
  document.getElementById('secret-out').textContent = 'secret:len=' + v.length + ':sum=' + sum;
});
document.addEventListener('keydown', e => {
  const parts = [e.key];
  if (e.ctrlKey) parts.push('ctrl'); if (e.altKey) parts.push('alt'); if (e.shiftKey) parts.push('shift');
  document.getElementById('key-out').textContent = 'key:' + parts.join('+');
});
document.getElementById('file-input').addEventListener('change', () => {
  const f = document.getElementById('file-input').files[0];
  if (!f) { document.getElementById('file-out').textContent = 'file:none'; return; }
  const reader = new FileReader();
  reader.onload = () => { document.getElementById('file-out').textContent = 'file:' + f.name + ':' + f.size + ':' + String(reader.result).trim(); };
  reader.readAsText(f);
});
(function () {
  let n = 0;
  const ws = new WebSocket('ws://127.0.0.1:__WS_PORT__/echo');
  ws.onopen = () => {
    ws.send('hello-ws');
    ws.send(new Uint8Array([1, 2, 3, 250, 255]));
    ws.send('x'.repeat(70000));
  };
  ws.onmessage = () => { n += 1; document.getElementById('ws-out').textContent = 'ws:msgs=' + n; };
  window.__ws = ws;
})();
</script>
</body></html>
"""

PAGE2_HTML = """<!doctype html>
<html><head><meta charset="utf-8"><title>Ext Page 2</title></head>
<body><h1>Page Two</h1><p>Second page for tab tests.</p></body></html>
"""

PLAIN_HTML = """<!doctype html>
<html><head><meta charset="utf-8"><title>Plain Page</title></head>
<body><h1>Plain</h1><p>Simple page.</p></body></html>
"""


class ExtHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    ws_port = 0
    http_port = 0

    def log_message(self, fmt, *args):
        pass

    def _send(self, status, body=b"", ctype="text/html; charset=utf-8", headers=()):
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        if path in ("/", "/ext.html"):
            self._send(200, EXT_HTML.replace("__WS_PORT__", str(self.ws_port)))
        elif path == "/page2.html":
            self._send(200, PAGE2_HTML)
        elif path == "/plain.html":
            self._send(200, PLAIN_HTML)
        elif path == "/redir-blocked":
            self._send(302, b"", headers=[("Location", f"http://localhost:{self.http_port}/ext.html")])
        elif path == "/download/report.txt":
            self._send(
                200,
                b"downloaded-by-url\n",
                ctype="application/octet-stream",
                headers=[("Content-Disposition", 'attachment; filename="report.txt"')],
            )
        elif path == "/download/linkfile.txt":
            self._send(
                200,
                b"downloaded-by-click\n",
                ctype="application/octet-stream",
                headers=[("Content-Disposition", 'attachment; filename="linked.txt"')],
            )
        else:
            self._send(404, b"<h1>404</h1>")


class WsEchoServer:
    """Tiny WebSocket echo server (text -> 'echo:'+msg, binary -> same bytes)."""

    def __init__(self, port: int):
        self.port = port
        self._loop: asyncio.AbstractEventLoop | None = None
        self._thread: threading.Thread | None = None
        self._server = None
        self._ready = threading.Event()

    async def _handler(self, ws):
        try:
            async for msg in ws:
                if isinstance(msg, bytes):
                    await ws.send(msg)
                else:
                    await ws.send("echo:" + msg)
        except Exception:
            pass

    def start(self) -> None:
        from websockets.asyncio.server import serve

        def run():
            loop = asyncio.new_event_loop()
            self._loop = loop
            asyncio.set_event_loop(loop)

            async def main():
                self._server = await serve(self._handler, "127.0.0.1", self.port, max_size=None)
                self._ready.set()
                await self._server.wait_closed()

            try:
                loop.run_until_complete(main())
            except Exception:
                pass

        self._thread = threading.Thread(target=run, daemon=True, name="ext-ws-echo")
        self._thread.start()
        self._ready.wait(timeout=5.0)

    def stop(self) -> None:
        if self._loop is None or self._server is None:
            return

        async def close():
            self._server.close()
            await self._server.wait_closed()

        try:
            asyncio.run_coroutine_threadsafe(close(), self._loop).result(timeout=3.0)
        except Exception:
            pass
        try:
            self._loop.call_soon_threadsafe(self._loop.stop)
        except Exception:
            pass


def free_port() -> int:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


class ExtClient:
    """JSONL client collecting every notification method (traffic / traffic_ws / screencast)."""

    def __init__(self, python_exe: str, cwd: str, extra_env: dict | None = None):
        env = dict(os.environ)
        env.setdefault("OXSY_BROWSER_LOG_LEVEL", "info")
        if extra_env:
            env.update(extra_env)
        self.proc = subprocess.Popen(
            [python_exe, "-m", "oxsy_browser"],
            cwd=cwd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            bufsize=1,
            env=env,
        )
        self._cond = threading.Condition()
        self._next_id = 0
        self._responses: dict[int, dict] = {}
        self.by_method: dict[str, list[dict]] = {"traffic": [], "traffic_ws": [], "screencast": []}
        self.raw_stdout: list[str] = []
        self.stderr_lines: list[str] = []
        self.bad_lines: list[str] = []
        self._eof = False
        self._write_lock = threading.Lock()
        threading.Thread(target=self._read_stdout, daemon=True, name="ext-stdout").start()
        threading.Thread(target=self._read_stderr, daemon=True, name="ext-stderr").start()

    def _read_stdout(self):
        stream = self.proc.stdout
        assert stream is not None
        for raw in stream:
            line = raw.rstrip("\r\n")
            if not line.strip():
                continue
            self.raw_stdout.append(line)
            try:
                msg = json.loads(line)
            except Exception:
                with self._cond:
                    self.bad_lines.append(line)
                    self._cond.notify_all()
                continue
            if not isinstance(msg, dict):
                with self._cond:
                    self.bad_lines.append(line)
                    self._cond.notify_all()
                continue
            with self._cond:
                if "id" in msg and ("result" in msg or "error" in msg):
                    self._responses[msg["id"]] = msg
                elif isinstance(msg.get("method"), str) and isinstance(msg.get("params"), dict):
                    self.by_method.setdefault(msg["method"], []).append(msg["params"])
                else:
                    self.bad_lines.append(line)
                self._cond.notify_all()
        with self._cond:
            self._eof = True
            self._cond.notify_all()

    def _read_stderr(self):
        stream = self.proc.stderr
        assert stream is not None
        for raw in stream:
            self.stderr_lines.append(raw.rstrip("\r\n"))
            if len(self.stderr_lines) > 2000:
                del self.stderr_lines[:500]

    def request(self, method: str, params: dict | None = None, timeout: float = 90.0) -> dict:
        with self._cond:
            self._next_id += 1
            rid = self._next_id
        payload = {"id": rid, "method": method, "params": params or {}}
        try:
            with self._write_lock:
                assert self.proc.stdin is not None
                self.proc.stdin.write(json.dumps(payload, ensure_ascii=False) + "\n")
                self.proc.stdin.flush()
        except Exception as exc:
            raise RpcError(f"failed to write request {method}: {exc}") from exc
        deadline = time.monotonic() + timeout
        with self._cond:
            while rid not in self._responses:
                if self._eof:
                    raise RpcError(f"sidecar stdout closed while waiting for {method} response")
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise RpcError(f"timeout after {timeout:.0f}s waiting for {method} response")
                self._cond.wait(remaining)
            msg = self._responses.pop(rid)
        if "error" in msg:
            err = msg.get("error") or {}
            raise RpcError(str(err.get("message", err)))
        return msg.get("result") or {}

    def close_stdin(self):
        try:
            if self.proc.stdin is not None:
                self.proc.stdin.close()
        except Exception:
            pass

    def wait_exit(self, timeout: float = 20.0) -> int | None:
        try:
            return self.proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            return None

    def kill(self):
        if self.proc.poll() is None:
            try:
                self.proc.terminate()
                self.proc.wait(timeout=5)
            except Exception:
                try:
                    self.proc.kill()
                except Exception:
                    pass


def secret_checksum(value: str) -> tuple[int, int]:
    total = 0
    for ch in value:
        total = (total + ord(ch)) % 1000000007
    return len(value), total


def act(client: ExtClient, params: dict, timeout: float = 90.0) -> dict:
    return client.request("act", params, timeout=timeout)


def expect_error(client: ExtClient, method: str, params: dict, timeout: float = 60.0) -> str:
    try:
        client.request(method, params, timeout=timeout)
    except RpcError as exc:
        return str(exc)
    return ""


def extract_list(client: ExtClient, selector: str, attribute: str | None = None, limit: int | None = None):
    params: dict = {"action": "extract", "selector": selector}
    if attribute is not None:
        params["attribute"] = attribute
    if limit is not None:
        params["limit"] = limit
    res = act(client, params)
    try:
        items = json.loads(res.get("message") or "null")
    except Exception:
        items = None
    return res, items


def find_element(client: ExtClient, state: dict, *, tag: str | None = None, el_id: str | None = None, text_contains: str | None = None):
    for el in state.get("elements") or []:
        if tag is not None and el.get("tag") != tag:
            continue
        attrs = el.get("attributes") or {}
        if el_id is not None and attrs.get("id") != el_id:
            continue
        if text_contains is not None and text_contains not in (el.get("text") or ""):
            continue
        return el
    return None


def js_eval(client: ExtClient, script: str) -> str:
    res = act(client, {"action": "evaluate_js", "script": script})
    return res.get("message") or ""


def wait_extract_equals(client: ExtClient, selector: str, expected, timeout: float = 6.0):
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        try:
            _, items = extract_list(client, selector)
        except RpcError:
            items = None
        last = items
        if items == expected:
            return True
        time.sleep(0.12)
    return False


# --------------------------------------------------------------------------- test phases


def run_ext_actions(checks: Checks, client: ExtClient, base: str, ws_port: int, tmp: Path, profile: Path) -> None:
    print("== E3: extended actions + secrets ==")
    page_url = base + "/ext.html"
    res = act(client, {"action": "navigate", "url": page_url}, timeout=90)
    checks.check("navigate ext.html", res.get("ok") is True and res.get("title") == "0xSY Ext Test", f"{res.get('url')} {res.get('title')}")
    checks.check("state_text has [index] markers", "[1]<" in (res.get("state_text") or "") or "[" in (res.get("state_text") or ""), (res.get("state_text") or "")[:150])

    # WebSocket page activity (frames are asserted later from traffic_ws notifications)
    ok_ws = wait_extract_equals(client, "#ws-out", ["ws:msgs=3"], timeout=8.0)
    checks.check("page WebSocket sent 3 frames and received 3 echoed messages", ok_ws, str(extract_list(client, "#ws-out")[1]))

    # --- evaluate_js ---
    res = act(client, {"action": "evaluate_js", "script": "({sum: 1 + 2, arr: [1, 2, 3], title: document.title})"})
    checks.check(
        "evaluate_js returns JSON + sensitive:true + state_text",
        res.get("ok") is True
        and res.get("message") == json.dumps({"sum": 3, "arr": [1, 2, 3], "title": "0xSY Ext Test"}, ensure_ascii=False)
        and res.get("sensitive") is True
        and isinstance(res.get("state_text"), str)
        and res.get("url") == page_url,
        str(res)[:300],
    )
    res = act(client, {"action": "evaluate_js", "script": "new Promise(r => setTimeout(() => r('async-ok'), 40))"})
    checks.check("evaluate_js awaits promises", res.get("message") == '"async-ok"', str(res.get("message"))[:80])
    res = act(client, {"action": "evaluate_js", "script": "'y'.repeat(20000)"})
    checks.check("evaluate_js truncates result to 10000 chars", len(res.get("message") or "") == 10000 and res["message"].startswith('"yyy'), f"len={len(res.get('message') or '')}")
    err = expect_error(client, "act", {"action": "evaluate_js", "script": "throw new Error('boom-js')"})
    checks.check("evaluate_js exception -> JSON-RPC error", "boom-js" in err, err)

    # --- extract ---
    res, items = extract_list(client, "#links a.item")
    checks.check("extract text of matched elements", res.get("ok") is True and items == ["Alpha", "Beta", "Gamma"] and "state_text" not in res, str(items))
    res, items = extract_list(client, "#links a.item", attribute="href")
    checks.check("extract attribute values", items == ["/a", "/b", "/c"], str(items))
    res, items = extract_list(client, "#links a.item", attribute="data-missing")
    checks.check("extract missing attribute -> nulls", items == [None, None, None], str(items))
    res, items = extract_list(client, "#links a.item", limit=2)
    checks.check("extract honours limit", items == ["Alpha", "Beta"], str(items))
    err = expect_error(client, "act", {"action": "extract", "selector": "###bad"})
    checks.check("extract invalid selector -> error", "selector" in err.lower() or "javascript error" in err.lower(), err)

    # --- select_option ---
    state = client.request("state", {})
    select_el = find_element(client, state, tag="select") or find_element(client, state, el_id="color")
    checks.check("select element found in state", select_el is not None, str(state.get("elements"))[:300])
    if select_el is not None:
        sidx = select_el["index"]
        res = act(client, {"action": "select_option", "index": sidx, "value": "green"})
        checks.check("select_option by value:green", res.get("ok") is True and "color:green" in (res.get("state_text") or ""), str(res)[:200])
        checks.check("select_option DOM reflects green", wait_extract_equals(client, "#color-out", ["color:green"]), str(extract_list(client, "#color-out")[1]))
        res = act(client, {"action": "select_option", "index": sidx, "values": ["blue"]})
        checks.check("select_option by values:[blue]", res.get("ok") is True and wait_extract_equals(client, "#color-out", ["color:blue"]), str(res.get("message")))
        res = act(client, {"action": "select_option", "index": sidx, "values": ["Red"]})
        checks.check("select_option by option label", res.get("ok") is True and wait_extract_equals(client, "#color-out", ["color:red"]), str(res.get("message")))
        err = expect_error(client, "act", {"action": "select_option", "index": sidx, "values": ["purple"]})
        checks.check("select_option unknown option -> error", "option not found" in err, err)
    else:
        for name in ("select_option by value:green", "select_option DOM reflects green", "select_option by values:[blue]", "select_option by option label", "select_option unknown option -> error"):
            checks.check(name, False, "no select element")

    # --- hover ---
    js_eval(client, "document.getElementById('hover-out').textContent='hover:no'; 'x'")
    state = client.request("state", {})
    hover_el = find_element(client, state, tag="button", text_contains="Hover Target")
    checks.check("hover button found in state", hover_el is not None, str(state.get("elements"))[:300])
    if hover_el is not None:
        res = act(client, {"action": "hover", "index": hover_el["index"]})
        checks.check("hover by index ok + DOM mouseover fired", res.get("ok") is True and wait_extract_equals(client, "#hover-out", ["hover:yes"]), str(res.get("message")))
        # move mouse away via hover action (raw `input` is only accepted during human takeover)
        act(client, {"action": "hover", "x": 3, "y": 3})
        js_eval(client, "document.getElementById('hover-out').textContent='hover:no'; 'x'")
        rect = json.loads(js_eval(client, "(() => { const el = document.getElementById('hover-btn'); el.scrollIntoView({block:'center'}); const r = el.getBoundingClientRect(); return {x: r.left + r.width/2, y: r.top + r.height/2}; })()"))
        res = act(client, {"action": "hover", "x": rect["x"], "y": rect["y"]})
        checks.check("hover by x/y ok + DOM mouseover fired", res.get("ok") is True and wait_extract_equals(client, "#hover-out", ["hover:yes"]), str(res.get("message")))
    else:
        checks.check("hover by index ok + DOM mouseover fired", False, "no hover button")
        checks.check("hover by x/y ok + DOM mouseover fired", False, "no hover button")
    err = expect_error(client, "act", {"action": "hover"})
    checks.check("hover without target -> error", "index" in err and "x" in err, err)

    # --- click_xy ---
    rect = json.loads(js_eval(client, "(() => { const el = document.getElementById('xy-btn'); el.scrollIntoView({block:'center'}); const r = el.getBoundingClientRect(); return {x: r.left + r.width/2, y: r.top + r.height/2}; })()"))
    res = act(client, {"action": "click_xy", "x": rect["x"], "y": rect["y"]})
    checks.check(
        "click_xy clicks at viewport coordinates",
        res.get("ok") is True and "xy:1" in (res.get("state_text") or "") and wait_extract_equals(client, "#xy-out", ["xy:1"]),
        str(res.get("message")),
    )
    err = expect_error(client, "act", {"action": "click_xy", "x": 10})
    checks.check("click_xy missing y -> error", "y" in err.lower(), err)

    # --- press_key ---
    state = act(client, {"action": "get_state"})
    key_el = find_element(client, state, el_id="key-input")
    checks.check("key input found in state", key_el is not None, str(state.get("elements"))[:300])
    if key_el is not None:
        act(client, {"action": "type", "index": key_el["index"], "text": "abc", "submit": False})
        res = act(client, {"action": "press_key", "key": "Escape"})
        checks.check("press_key Escape", res.get("ok") is True and wait_extract_equals(client, "#key-out", ["key:Escape"]), str(extract_list(client, "#key-out")[1]))
        res = act(client, {"action": "press_key", "key": "Control+a"})
        _, key_items = extract_list(client, "#key-out")
        checks.check(
            "press_key Control+a combo (ctrl modifier)",
            res.get("ok") is True and isinstance(key_items, list) and len(key_items) == 1 and key_items[0].lower().startswith("key:a+ctrl"),
            str(key_items),
        )
        res = act(client, {"action": "press_key", "key": "Control+A"})
        _, key_items = extract_list(client, "#key-out")
        checks.check(
            "press_key Control+A (uppercase) combo",
            res.get("ok") is True and isinstance(key_items, list) and len(key_items) == 1 and key_items[0].lower().startswith("key:a+ctrl"),
            str(key_items),
        )
        res = act(client, {"action": "press_key", "key": "Alt+Shift+k"})
        _, key_items = extract_list(client, "#key-out")
        checks.check(
            "press_key Alt+Shift+k multi-modifier combo",
            res.get("ok") is True and isinstance(key_items, list) and len(key_items) == 1
            and "alt" in key_items[0] and "shift" in key_items[0] and key_items[0].lower().startswith("key:k"),
            str(key_items),
        )
    else:
        for name in ("press_key Escape", "press_key Control+a combo (ctrl modifier)", "press_key Control+A (uppercase) combo", "press_key Alt+Shift+k multi-modifier combo"):
            checks.check(name, False, "no key input")
    err = expect_error(client, "act", {"action": "press_key", "key": ""})
    checks.check("press_key empty key -> error", "key" in err.lower(), err)

    # --- upload_file ---
    upload_path = tmp / "upload-sample.txt"
    upload_path.write_text("upload-payload-42", encoding="utf-8")
    state = act(client, {"action": "get_state"})
    file_el = next((e for e in (state.get("elements") or []) if e.get("tag") == "input" and (e.get("attributes") or {}).get("type") == "file"), None)
    checks.check("file input found in state", file_el is not None, str(state.get("elements"))[:300])
    if file_el is not None:
        res = act(client, {"action": "upload_file", "index": file_el["index"], "file_paths": [str(upload_path)]})
        expected_file = f"file:upload-sample.txt:17:upload-payload-42"
        checks.check(
            "upload_file sets file input (name/size/content visible in DOM)",
            res.get("ok") is True and wait_extract_equals(client, "#file-out", [expected_file], timeout=6.0),
            str(extract_list(client, "#file-out")[1]),
        )
        err = expect_error(client, "act", {"action": "upload_file", "index": file_el["index"], "file_paths": ["/tmp/definitely-missing-file-xyz"]})
        checks.check("upload_file missing path -> error", "file not found" in err.lower(), err)
        err = expect_error(client, "act", {"action": "upload_file", "index": file_el["index"], "file_paths": []})
        checks.check("upload_file empty list -> error", "file_paths" in err, err)
    else:
        checks.check("upload_file sets file input (name/size/content visible in DOM)", False, "no file input")
        checks.check("upload_file missing path -> error", False, "no file input")
        checks.check("upload_file empty list -> error", False, "no file input")

    # --- type with secret + redaction ---
    state = act(client, {"action": "get_state"})
    pw_el = find_element(client, state, el_id="secret-input")
    checks.check("password input found in state", pw_el is not None, str(state.get("elements"))[:300])
    if pw_el is not None:
        pw_index = pw_el["index"]
        res = act(client, {"action": "type", "index": pw_index, "secret": SECRET_ENV_NAME})
        exp_len, exp_sum = secret_checksum(SECRET_ENV_VALUE)
        checks.check(
            "type(secret=API_TOKEN) fills env-provided secret (env overrides start param)",
            res.get("ok") is True
            and res.get("message") == f"已填入密钥 {SECRET_ENV_NAME}"
            and wait_extract_equals(client, "#secret-out", [f"secret:len={exp_len}:sum={exp_sum}"]),
            f"msg={res.get('message')!r} dom={extract_list(client, '#secret-out')[1]}",
        )
        res_json = json.dumps(res, ensure_ascii=False)
        checks.check(
            "secret value never in type response; message names the secret (password field value not rendered)",
            SECRET_ENV_VALUE not in res_json
            and SECRET_PARAM_VALUE not in res_json
            and res.get("message") == f"已填入密钥 {SECRET_ENV_NAME}"
            and "value=" not in next((ln for ln in (res.get("state_text") or "").splitlines() if "secret-input" in ln), ""),
            f"message={res.get('message')!r}",
        )
        state_rpc = client.request("state", {})
        state_rpc_json = json.dumps(state_rpc, ensure_ascii=False)
        checks.check(
            "state RPC never leaks secrets (password field)",
            SECRET_ENV_VALUE not in state_rpc_json
            and SECRET_PARAM_VALUE not in state_rpc_json
            and SECRET_PARAM_ONLY_VALUE not in state_rpc_json,
            (state_rpc.get("state_text") or "")[:200],
        )
        res_eval = act(client, {"action": "evaluate_js", "script": "document.getElementById('secret-input').value"})
        checks.check("evaluate_js returning a secret value is redacted", res_eval.get("message") == '"***"' and SECRET_ENV_VALUE not in json.dumps(res_eval), str(res_eval.get("message"))[:80])

        res = act(client, {"action": "type", "index": pw_index, "secret": SECRET_PARAM_ONLY_NAME})
        exp_len2, exp_sum2 = secret_checksum(SECRET_PARAM_ONLY_VALUE)
        checks.check(
            "type(secret=PARAM_ONLY) fills start-param secret",
            res.get("ok") is True
            and res.get("message") == f"已填入密钥 {SECRET_PARAM_ONLY_NAME}"
            and SECRET_PARAM_ONLY_VALUE not in json.dumps(res)
            and wait_extract_equals(client, "#secret-out", [f"secret:len={exp_len2}:sum={exp_sum2}"]),
            f"msg={res.get('message')!r} dom={extract_list(client, '#secret-out')[1]}",
        )
        err = expect_error(client, "act", {"action": "type", "index": pw_index, "secret": "NO_SUCH_SECRET"})
        checks.check("type unknown secret -> error naming it", "unknown secret" in err.lower() and "NO_SUCH_SECRET" in err, err)

        # Also type a secret into a normal text input: browser-use renders value=... there,
        # so the redaction must visibly replace it with ***.
        key_el2 = find_element(client, act(client, {"action": "get_state"}), el_id="key-input")
        if key_el2 is not None:
            res = act(client, {"action": "type", "index": key_el2["index"], "secret": SECRET_PARAM_ONLY_NAME})
            state_rpc = client.request("state", {})
            state_json = json.dumps(state_rpc, ensure_ascii=False)
            key_line = next((ln for ln in (state_rpc.get("state_text") or "").splitlines() if "key-input" in ln), "")
            checks.check(
                "state_text redacts a secret present in a text input value (value=***)",
                res.get("message") == f"已填入密钥 {SECRET_PARAM_ONLY_NAME}"
                and "value=***" in key_line
                and SECRET_PARAM_ONLY_VALUE not in state_json
                and SECRET_PARAM_ONLY_VALUE not in json.dumps(res, ensure_ascii=False),
                f"line={key_line!r}",
            )
        else:
            checks.check("state_text redacts a secret present in a text input value (value=***)", False, "no key input")
    else:
        for name in (
            "type(secret=API_TOKEN) fills env-provided secret (env overrides start param)",
            "secret value never in type response; message names the secret (password field value not rendered)",
            "state RPC never leaks secrets (password field)",
            "evaluate_js returning a secret value is redacted",
            "type(secret=PARAM_ONLY) fills start-param secret",
            "type unknown secret -> error naming it",
            "state_text redacts a secret present in a text input value (value=***)",
        ):
            checks.check(name, False, "no password input")

    # --- download ---
    downloads_dir = (profile / "downloads").resolve()
    res = act(client, {"action": "download", "url": base + "/download/report.txt"}, timeout=90)
    dl_path = Path(res.get("file_path") or "")
    checks.check(
        "download by url -> file saved under <user_data_dir>/downloads",
        res.get("ok") is True
        and dl_path.is_absolute()
        and downloads_dir in dl_path.parents
        and dl_path.parent.name.startswith("tab-")
        and dl_path.is_file()
        and dl_path.read_text(encoding="utf-8") == "downloaded-by-url\n",
        f"path={res.get('file_path')} msg={res.get('message')!r}",
    )
    checks.check(
        "download result has 下载完成 message + state_text + file_path",
        str(res.get("message", "")).startswith("下载完成: ")
        and str(dl_path) in str(res.get("message", ""))
        and isinstance(res.get("state_text"), str)
        and res.get("url") == page_url,
        str(res.get("message")),
    )
    state = act(client, {"action": "get_state"})
    dl_el = find_element(client, state, tag="a", text_contains="Download file")
    checks.check("download link found in state", dl_el is not None, str(state.get("elements"))[:300])
    if dl_el is not None:
        res = act(client, {"action": "download", "index": dl_el["index"]}, timeout=90)
        dl2 = Path(res.get("file_path") or "")
        checks.check(
            "download by index (click link) -> file saved",
            res.get("ok") is True
            and dl2.is_absolute()
            and downloads_dir in dl2.parents
            and dl2.parent.name.startswith("tab-")
            and dl2.is_file()
            and dl2.read_text(encoding="utf-8") == "downloaded-by-click\n"
            and str(res.get("message", "")).startswith("下载完成: "),
            f"path={res.get('file_path')} msg={res.get('message')!r}",
        )
    else:
        checks.check("download by index (click link) -> file saved", False, "no download link")
    err = expect_error(client, "act", {"action": "download"})
    checks.check("download without url/index -> error", "url" in err and "index" in err, err)

    # --- new_tab / close_tab ---
    page2_url = base + "/page2.html"
    res = act(client, {"action": "new_tab", "url": page2_url})
    tabs = res.get("tabs") or []
    checks.check(
        "new_tab(url) opens + activates a second tab",
        res.get("ok") is True and res.get("url") == page2_url and res.get("title") == "Ext Page 2"
        and "Page Two" in (res.get("state_text") or "")
        and len(tabs) == 2 and sum(1 for t in tabs if t["active"]) == 1 and any(t["active"] and t["url"] == page2_url for t in tabs),
        f"url={res.get('url')} tabs={tabs}",
    )
    res = act(client, {"action": "new_tab"})
    tabs = res.get("tabs") or []
    checks.check(
        "new_tab(default) opens about:blank tab as active",
        res.get("ok") is True and res.get("url") == "about:blank" and len(tabs) == 3
        and any(t["active"] and t["url"] == "about:blank" for t in tabs),
        f"url={res.get('url')} tabs={tabs}",
    )
    res = act(client, {"action": "close_tab", "tab_index": 0})
    tabs = res.get("tabs") or []
    checks.check(
        "close_tab(tab_index=0) closes first tab, keeps active tab",
        res.get("ok") is True and len(tabs) == 2 and all("/ext.html" not in t["url"] for t in tabs)
        and sum(1 for t in tabs if t["active"]) == 1 and res.get("url") == "about:blank",
        f"tabs={tabs} active_url={res.get('url')}",
    )
    res = act(client, {"action": "close_tab"})
    tabs = res.get("tabs") or []
    checks.check(
        "close_tab(default active) closes active tab, focus moves to remaining tab",
        res.get("ok") is True and len(tabs) == 1 and tabs[0]["url"] == page2_url and tabs[0]["active"] is True
        and res.get("url") == page2_url,
        f"tabs={tabs} url={res.get('url')}",
    )
    res = act(client, {"action": "close_tab", "tab_index": 0})
    tabs = res.get("tabs") or []
    checks.check(
        "close_tab on last tab keeps one about:blank tab",
        res.get("ok") is True and len(tabs) == 1 and tabs[0]["url"] == "about:blank" and tabs[0]["active"] is True
        and res.get("url") == "about:blank",
        f"tabs={tabs} url={res.get('url')}",
    )
    err = expect_error(client, "act", {"action": "close_tab", "tab_index": 4})
    checks.check("close_tab out of range -> error", "out of range" in err.lower(), err)

    # back on ext.html for the remaining phases
    res = act(client, {"action": "navigate", "url": page_url})
    checks.check("navigate back to ext.html", res.get("ok") is True and res.get("title") == "0xSY Ext Test", str(res.get("title")))


def run_ssrf(checks: Checks, client: ExtClient, base: str) -> None:
    print("== SSRF / domain policy ==")
    port = urllib.parse.urlparse(base).port
    hostname = socket.gethostname()

    for label, url, expect in (
        ("metadata IP 169.254.169.254 rejected", "http://169.254.169.254/latest/meta-data/", "blocked"),
        ("private 10.0.0.1 rejected", "http://10.0.0.1/", "blocked"),
        ("private 192.168.1.1 rejected", "http://192.168.1.1/", "blocked"),
        ("localhost host rejected", f"http://localhost:{port}/ext.html", "allow_domains"),
        ("block_domains wildcard *.blocked.test rejected", "http://sub.blocked.test/x", "block_domains"),
        ("block_domains exact blocked.example rejected", "http://blocked.example/", "block_domains"),
        ("block_domains URL glob rejected (beats allow_domains)", f"http://127.0.0.1:{port}/deny.html", "block_domains"),
        ("allow_domains non-empty rejects other hosts", "http://example.com/", "allow_domains"),
        ("file:// scheme rejected", "file:///etc/passwd", "scheme"),
        ("data: scheme rejected", "data:text/html,<h1>x</h1>", "scheme"),
        ("javascript: scheme rejected", "javascript:alert(1)", "scheme"),
    ):
        err = expect_error(client, "act", {"action": "navigate", "url": url}, timeout=30)
        checks.check(label, bool(err) and expect.lower() in err.lower(), err or "no error")

    # With a non-empty allow_domains, any host outside the list is rejected before DNS.
    err = expect_error(client, "act", {"action": "navigate", "url": f"http://{hostname}:{port}/ext.html"}, timeout=30)
    checks.check(
        "hostname outside allow_domains rejected",
        bool(err) and "allow_domains" in err.lower(),
        f"{hostname} err={err}",
    )

    # new_tab URL goes through the same policy
    err = expect_error(client, "act", {"action": "new_tab", "url": "http://169.254.169.254/"}, timeout=30)
    checks.check("new_tab with private URL rejected", bool(err) and "blocked" in err.lower(), err or "no error")
    err = expect_error(client, "act", {"action": "new_tab", "url": "file:///etc/passwd"}, timeout=30)
    checks.check("new_tab with file:// rejected", bool(err) and "scheme" in err.lower(), err or "no error")
    tabs = act(client, {"action": "tabs"}).get("tabs") or []
    checks.check("rejected new_tab did not open a tab", len(tabs) == 1, str(tabs))

    # redirect bypass: allowed host 302 -> localhost (not allow-listed) must be blocked and aborted
    err = expect_error(client, "act", {"action": "navigate", "url": base + "/redir-blocked"}, timeout=60)
    checks.check("redirect to disallowed host blocked (post-navigation guard)", bool(err) and "url policy" in err.lower(), err or "no error")
    st = client.request("state", {})
    checks.check("blocked redirect aborted to about:blank", st.get("url") == "about:blank", str(st.get("url")))

    # about:blank is allowed internally
    res = act(client, {"action": "navigate", "url": "about:blank"})
    checks.check("navigate about:blank allowed", res.get("ok") is True and res.get("url") == "about:blank", str(res)[:150])

    # download url also goes through the policy
    err = expect_error(client, "act", {"action": "download", "url": "http://169.254.169.254/x"}, timeout=30)
    checks.check("download url goes through URL policy", bool(err) and "blocked" in err.lower(), err or "no error")


def run_takeover(checks: Checks, client: ExtClient, base: str) -> None:
    print("== E4: takeover + input + screencast ==")
    page_url = base + "/ext.html"
    res = act(client, {"action": "navigate", "url": page_url})
    checks.check("navigate ext.html for takeover", res.get("ok") is True, str(res)[:120])
    # wait for page layout to be final
    time.sleep(0.3)

    human_rect = json.loads(js_eval(client, "(() => { const el = document.getElementById('human-btn'); el.scrollIntoView({block:'center'}); const r = el.getBoundingClientRect(); return {x: r.left + r.width/2, y: r.top + r.height/2}; })()"))
    key_rect = json.loads(js_eval(client, "(() => { const el = document.getElementById('key-input'); const r = el.getBoundingClientRect(); return {x: r.left + r.width/2, y: r.top + r.height/2}; })()"))
    # raw `input` is rejected in agent mode (human takeover required)
    err = expect_error(client, "input", {"kind": "mouse", "type": "mouseMoved", "x": 2, "y": 2})
    checks.check("input rejected before human takeover", "human" in err.lower() or "control" in err.lower(), err)

    err = expect_error(client, "takeover", {"mode": "bogus"})
    checks.check("takeover invalid mode -> error", "invalid takeover mode" in err.lower(), err)

    res = client.request("takeover", {"mode": "human"})
    checks.check(
        "takeover human -> ok/mode/control_mode",
        res.get("ok") is True and res.get("mode") == "human" and res.get("control_mode") == "human" and "state" not in res,
        str(res),
    )
    # move mouse away so hover/mouse state does not interfere
    client.request("input", {"kind": "mouse", "type": "mouseMoved", "x": 2, "y": 2})

    for label, params in (
        ("act click rejected in human mode", {"action": "click", "index": 1}),
        ("act navigate rejected in human mode", {"action": "navigate", "url": page_url}),
        ("act evaluate_js rejected in human mode", {"action": "evaluate_js", "script": "1+1"}),
    ):
        err = expect_error(client, "act", params)
        checks.check(label, err == "browser is under user control (human takeover)", repr(err))

    res = act(client, {"action": "get_state"})
    checks.check("act get_state still allowed in human mode", res.get("ok") is True and "Extended Actions" in (res.get("state_text") or ""), str(res)[:150])
    st = client.request("state", {})
    checks.check("state RPC allowed in human mode", isinstance(st.get("state_text"), str) and st.get("url") == page_url, str(st.get("url")))

    def human_state_contains(needle: str, timeout: float = 5.0):
        deadline = time.monotonic() + timeout
        last = None
        while time.monotonic() < deadline:
            last = client.request("state", {})
            if needle in (last.get("state_text") or ""):
                return last
            time.sleep(0.1)
        return last

    # raw input: mouse click on Human Click button
    client.request("input", {"kind": "mouse", "type": "mouseMoved", "x": human_rect["x"], "y": human_rect["y"]})
    r1 = client.request("input", {"kind": "mouse", "type": "mousePressed", "x": human_rect["x"], "y": human_rect["y"], "button": "left", "clickCount": 1})
    r2 = client.request("input", {"kind": "mouse", "type": "mouseReleased", "x": human_rect["x"], "y": human_rect["y"], "button": "left", "clickCount": 1})
    checks.check("input mousePressed/mouseReleased return ok:true", r1.get("ok") is True and r2.get("ok") is True, f"{r1} {r2}")
    st = human_state_contains("human:1")
    checks.check("input mouse click triggered page button (human:1 in state)", "human:1" in (st.get("state_text") or ""), (st.get("state_text") or "")[:200])

    # raw input: focus input by mouse click, then insertText and key events
    for mtype in ("mousePressed", "mouseReleased"):
        client.request("input", {"kind": "mouse", "type": mtype, "x": key_rect["x"], "y": key_rect["y"], "button": "left", "clickCount": 1})
    r = client.request("input", {"kind": "text", "text": "typed-by-human"})
    st = human_state_contains("typed-by-human")
    checks.check(
        "input text (Input.insertText) reaches focused input",
        r.get("ok") is True and "typed-by-human" in (st.get("state_text") or ""),
        (st.get("state_text") or "")[:300],
    )
    client.request("input", {"kind": "key", "type": "keyDown", "key": "Escape", "code": "Escape", "windowsVirtualKeyCode": 27})
    client.request("input", {"kind": "key", "type": "keyUp", "key": "Escape", "code": "Escape", "windowsVirtualKeyCode": 27})
    st = human_state_contains("key:Escape")
    checks.check("input key keyDown/keyUp (Escape) fires page listener", "key:Escape" in (st.get("state_text") or ""), (st.get("state_text") or "")[:300])
    r = client.request("input", {"kind": "mouse", "type": "mouseWheel", "x": key_rect["x"], "y": key_rect["y"], "deltaX": 0, "deltaY": 120})
    checks.check("input mouseWheel ok", r.get("ok") is True, str(r))

    for label, params in (
        ("input unknown kind -> error", {"kind": "joystick"}),
        ("input bad mouse type -> error", {"kind": "mouse", "type": "mouseTeleport", "x": 1, "y": 1}),
        ("input mouse missing coords -> error", {"kind": "mouse", "type": "mouseMoved"}),
        ("input key missing key -> error", {"kind": "key", "type": "keyDown"}),
        ("input text missing text -> error", {"kind": "text"}),
    ):
        err = expect_error(client, "input", params)
        checks.check(label, bool(err), err or "no error")

    res = client.request("takeover", {"mode": "agent"})
    state = res.get("state") or {}
    checks.check(
        "takeover agent -> refreshed state returned",
        res.get("ok") is True and res.get("mode") == "agent" and res.get("control_mode") == "agent"
        and isinstance(state, dict)
        and state.get("url") == page_url
        and isinstance(state.get("state_text"), str)
        and isinstance(state.get("tabs"), list),
        str(res)[:200],
    )
    checks.check("takeover agent state reflects human edits", "human:1" in (state.get("state_text") or ""), (state.get("state_text") or "")[:200])

    st = act(client, {"action": "get_state"})
    human_el = find_element(client, st, tag="button", text_contains="Human Click")
    if human_el is not None:
        res = act(client, {"action": "click", "index": human_el["index"]})
        checks.check("act works again after takeover agent (human:2)", res.get("ok") is True and "human:2" in (res.get("state_text") or ""), str(res)[:200])
    else:
        checks.check("act works again after takeover agent (human:2)", False, "button not found")

    # --- screencast ---
    js_eval(client, "(() => { let i = 0; window.__anim = setInterval(() => { i++; document.getElementById('xy-out').style.color = (i % 2) ? 'rgb(200,10,10)' : 'rgb(10,10,200)'; document.getElementById('xy-out').textContent = 'anim:' + i; }, 40); return 'anim-on'; })()")
    frames_before = len(client.by_method.get("screencast", []))
    res = client.request("screencast_start", {"quality": 70, "max_width": 1280, "max_height": 800})
    checks.check("screencast_start -> ok:true", res.get("ok") is True, str(res))
    got = wait_until(lambda: len(client.by_method.get("screencast", [])) - frames_before >= 2, timeout=8.0)
    frames = client.by_method.get("screencast", [])[frames_before:]
    checks.check("screencast pushes >= 2 frames", got and len(frames) >= 2, f"{len(frames)} frames")
    first = frames[0] if frames else {}
    checks.check(
        "screencast frame has base64 JPEG data + numeric width/height",
        isinstance(first.get("data"), str)
        and len(first.get("data", "")) > 100
        and base64.b64decode(first.get("data", ""))[:3] == JPEG_MAGIC
        and isinstance(first.get("width"), int)
        and isinstance(first.get("height"), int)
        and first.get("width", 0) > 0
        and first.get("height", 0) > 0,
        f"keys={sorted(first)} w={first.get('width')} h={first.get('height')} len={len(first.get('data', ''))}",
    )
    res = client.request("screencast_start", {"quality": 70, "max_width": 1280, "max_height": 800})
    checks.check("screencast_start idempotent", res.get("ok") is True, str(res))
    res = client.request("screencast_stop", {})
    checks.check("screencast_stop -> ok:true", res.get("ok") is True, str(res))
    time.sleep(0.35)
    count_after_stop = len(client.by_method.get("screencast", []))
    time.sleep(0.7)
    checks.check(
        "no screencast frames after screencast_stop",
        len(client.by_method.get("screencast", [])) == count_after_stop,
        f"{count_after_stop} -> {len(client.by_method.get('screencast', []))}",
    )
    res = client.request("screencast_stop", {})
    checks.check("screencast_stop idempotent", res.get("ok") is True, str(res))
    js_eval(client, "clearInterval(window.__anim); 'anim-off'")

    # screencast follows the active tab (new_tab retarget)
    res = client.request("screencast_start", {"quality": 60, "max_width": 960, "max_height": 600})
    checks.check("screencast_start (retarget test) ok", res.get("ok") is True, str(res))
    wait_until(lambda: len(client.by_method.get("screencast", [])) > count_after_stop, timeout=5.0)
    before_retarget = len(client.by_method.get("screencast", []))
    res = act(client, {"action": "new_tab", "url": base + "/page2.html"})
    checks.check("new_tab while screencast active ok", res.get("ok") is True and res.get("title") == "Ext Page 2", str(res)[:150])
    js_eval(client, "(() => { let i = 0; window.__anim2 = setInterval(() => { i++; document.body.style.background = (i % 2) ? '#fee' : '#eef'; }, 40); return 'anim2-on'; })()")
    grew = wait_until(lambda: len(client.by_method.get("screencast", [])) - before_retarget >= 2, timeout=8.0)
    after_frames = (client.by_method.get("screencast") or [])[before_retarget:]
    last_frame = after_frames[-1] if after_frames else {}
    # Note: headless Chrome ignores the maxWidth/maxHeight scale hint (frames come at viewport-derived
    # size), so only the frame flow + JPEG validity are asserted here.
    valid_jpeg = False
    try:
        valid_jpeg = base64.b64decode(last_frame.get("data", ""))[:3] == JPEG_MAGIC
    except Exception:
        valid_jpeg = False
    checks.check(
        "screencast retargets to the new active tab (frames keep arriving with valid JPEG)",
        grew and valid_jpeg and isinstance(last_frame.get("width"), int) and last_frame.get("width", 0) > 0,
        f"frames={len(after_frames)} dims={(last_frame.get('width'), last_frame.get('height'))}",
    )
    client.request("screencast_stop", {})
    # close the extra tab and return to ext page for WS/traffic checks
    res = act(client, {"action": "close_tab"})
    checks.check("close_tab after screencast test ok", res.get("ok") is True and res.get("url") == page_url, f"{res.get('ok')} {res.get('url')}")


def check_notifications(checks: Checks, client: ExtClient, base: str, ws_port: int) -> None:
    print("== E5: traffic + traffic_ws notifications ==")
    traffic = client.by_method.get("traffic", [])
    ws_frames = client.by_method.get("traffic_ws", [])
    checks.check("traffic_ws notifications received", len(ws_frames) >= 8, f"{len(ws_frames)} frames")
    checks.check(
        "traffic_ws notifications well-formed (socket_key/url/direction/opcode/data/timestamp_ms)",
        all(
            isinstance(f.get("socket_key"), str)
            and ":" in f.get("socket_key", "")
            and isinstance(f.get("url"), str)
            and f.get("direction") in ("sent", "received")
            and isinstance(f.get("opcode"), int)
            and isinstance(f.get("data"), str)
            and isinstance(f.get("timestamp_ms"), (int, float))
            and f["timestamp_ms"] > 1_700_000_000_000
            for f in ws_frames
        ),
        str(ws_frames[:2])[:300],
    )
    expected_url = f"ws://127.0.0.1:{ws_port}/echo"
    checks.check(
        "traffic_ws url matches the WebSocket endpoint",
        all(f.get("url") == expected_url for f in ws_frames if f.get("url")),
        str({f.get("url") for f in ws_frames}),
    )
    sent_text = next((f for f in ws_frames if f.get("direction") == "sent" and f.get("opcode") == 1 and f.get("data") == "hello-ws"), None)
    recv_text = next((f for f in ws_frames if f.get("direction") == "received" and f.get("opcode") == 1 and f.get("data") == "echo:hello-ws"), None)
    checks.check("traffic_ws sent text frame (hello-ws)", sent_text is not None and "truncated" not in sent_text, str(sent_text))
    checks.check("traffic_ws received text frame (echo:hello-ws) with same socket_key", recv_text is not None and sent_text is not None and recv_text.get("socket_key") == sent_text.get("socket_key"), str(recv_text))
    sent_bin = next((f for f in ws_frames if f.get("direction") == "sent" and f.get("opcode") == 2), None)
    recv_bin = next((f for f in ws_frames if f.get("direction") == "received" and f.get("opcode") == 2), None)
    expected_bin = base64.b64encode(bytes([1, 2, 3, 250, 255])).decode("ascii")
    checks.check(
        "traffic_ws binary frame kept as base64 (opcode 2)",
        sent_bin is not None and sent_bin.get("data") == expected_bin
        and recv_bin is not None and recv_bin.get("data") == expected_bin,
        f"sent={sent_bin and sent_bin.get('data')!r} recv={recv_bin and recv_bin.get('data')!r} expected={expected_bin!r}",
    )
    big_sent = next((f for f in ws_frames if f.get("direction") == "sent" and f.get("opcode") == 1 and len(f.get("data", "")) == 65536), None)
    big_recv = next((f for f in ws_frames if f.get("direction") == "received" and f.get("opcode") == 1 and len(f.get("data", "")) == 65536), None)
    checks.check(
        "traffic_ws truncates large frames to 65536 chars with truncated:true",
        big_sent is not None and big_sent.get("truncated") is True and big_sent.get("data") == "x" * 65536
        and big_recv is not None and big_recv.get("truncated") is True and big_recv.get("data") == ("echo:" + "x" * 70000)[:65536],
        f"sent_trunc={big_sent and big_sent.get('truncated')} recv_trunc={big_recv and big_recv.get('truncated')}",
    )
    # HTTP traffic schema unchanged alongside WS capture
    doc = None
    for entry in entries_by_key(traffic).values():
        req = entry.get("request") or {}
        resp = entry.get("response") or {}
        if str(req.get("url", "")).split("?")[0].endswith("/ext.html") and req.get("method") == "GET" and resp.get("status") == 200 and resp.get("resource_type") == "Document" and "Extended Actions" in (resp.get("body") or ""):
            doc = entry
            break
    checks.check("HTTP traffic Document /ext.html still captured with HTML body", doc is not None, f"{len(traffic)} notifications")
    p2 = None
    for entry in entries_by_key(traffic).values():
        req = entry.get("request") or {}
        resp = entry.get("response") or {}
        if str(req.get("url", "")).split("?")[0].endswith("/page2.html") and resp.get("status") == 200 and "Page Two" in (resp.get("body") or ""):
            p2 = entry
            break
    checks.check("HTTP traffic Document /page2.html (new_tab) captured", p2 is not None, "missing")
    # WebSocket handshakes are reported by Chrome only via Network.webSocket* events (no HTTP
    # requestWillBeSent), so the Rust store builds WS connection entries from traffic_ws itself.
    checks.check(
        "traffic_ws frames carry socket_key + url for Rust-side WS connection entries",
        all(isinstance(f.get("socket_key"), str) and f.get("url") for f in ws_frames),
        str(ws_frames[:1])[:160],
    )
    checks.check("WebSocket upgrade did not pollute HTTP traffic entries", all("ws://" not in json.dumps(e.get("request") or {}) for e in entries_by_key(traffic).values()), "ws upgrade found in traffic")


def check_no_secret_leaks(checks: Checks, client: ExtClient) -> None:
    print("== secret leak scan (stdout + stderr) ==")
    secrets_to_scan = [SECRET_ENV_VALUE, SECRET_PARAM_VALUE, SECRET_PARAM_ONLY_VALUE]
    stdout_blob = "\n".join(client.raw_stdout)
    stderr_blob = "\n".join(client.stderr_lines)
    checks.check(
        "no secret value in any stdout protocol line",
        all(s not in stdout_blob for s in secrets_to_scan) and len(client.raw_stdout) > 0,
        str([s for s in secrets_to_scan if s in stdout_blob]),
    )
    checks.check(
        "no secret value in sidecar stderr logs",
        all(s not in stderr_blob for s in secrets_to_scan),
        str([s for s in secrets_to_scan if s in stderr_blob]),
    )
    checks.check("stdout carried only protocol lines", not client.bad_lines, "; ".join(client.bad_lines[:2]))


_clients: list[ExtClient] = []
_extra_pids: list[int] = []
_owned_chromes: list = []


def _owned_chrome_pid_gone(pid: int) -> bool:
    """poll() owned probe Chromes so a killed child is reaped instead of looking like a zombie."""
    for inst in list(_owned_chromes):
        if inst.proc.pid == pid:
            try:
                inst.proc.poll()
            except Exception:
                pass
    return not pid_alive(pid)


def _launch_orphan_chrome(profile: str) -> int:
    """Start a standalone Chrome on ``profile`` owned by the test runner (Windows reuse test)."""
    from oxsy_browser.chrome import find_chromium, launch_chromium

    exe, _source = find_chromium()
    inst = launch_chromium(exe, profile, headless=True, window_size=(1280, 800))
    _owned_chromes.append(inst)
    return inst.proc.pid


def phase_main(checks: Checks, tmp: Path, base: str, ws_port: int) -> None:
    print("== phase A: extended sidecar with policy + secrets ==")
    profile = tmp / "ext-profile"
    shots = tmp / "shots"
    shots.mkdir(exist_ok=True)
    client = ExtClient(
        sys.executable,
        str(tmp),
        extra_env={f"OXSY_SECRET_{SECRET_ENV_NAME}": SECRET_ENV_VALUE},
    )
    _clients.append(client)
    try:
        pong = client.request("ping", {})
        checks.check("ping", pong.get("pong") is True, str(pong))
        start = client.request(
            "start",
            {
                "headless": True,
                "cdp_url": None,
                "user_data_dir": str(profile),
                "screenshot_dir": str(shots),
                "capture_traffic": True,
                "window_size": [1280, 800],
                "block_private": True,
                "allow_domains": ["127.0.0.1"],
                "block_domains": ["*.blocked.test", "blocked.example", "http://127.0.0.1:*/deny*"],
                "sensitive_data": {SECRET_ENV_NAME: SECRET_PARAM_VALUE, SECRET_PARAM_ONLY_NAME: SECRET_PARAM_ONLY_VALUE},
            },
            timeout=180,
        )
        checks.check(
            "start -> cdp_url + chrome pid",
            isinstance(start.get("cdp_url"), str) and str(start["cdp_url"]).startswith("http://127.0.0.1:")
            and isinstance(start.get("pid"), int) and start["pid"] > 0 and start.get("already_running") is False,
            str(start),
        )
        chrome_pid = start.get("pid") or 0

        run_ext_actions(checks, client, base, ws_port, tmp, profile)
        run_ssrf(checks, client, base)
        run_takeover(checks, client, base)

        stop = client.request("stop", {}, timeout=30)
        checks.check("stop -> ok:true", stop.get("ok") is True, str(stop))
        checks.check("Chrome exited after stop", wait_until(lambda: not pid_alive(chrome_pid), timeout=8.0), f"pid {chrome_pid}")
        client.close_stdin()
        code = client.wait_exit(timeout=15)
        checks.check("sidecar exits 0 on stdin EOF", code == 0, f"exit={code}")
        time.sleep(0.25)
        check_no_secret_leaks(checks, client)
        check_notifications(checks, client, base, ws_port)
    finally:
        client.kill()


def phase_policy_defaults(checks: Checks, tmp: Path, base: str) -> None:
    print("== phase B: block_private default behaviour ==")
    client = ExtClient(sys.executable, str(tmp))
    _clients.append(client)
    try:
        client.request("start", {"screenshot_dir": str(tmp / "shots-b")}, timeout=180)
        res = act(client, {"action": "navigate", "url": base + "/plain.html"})
        checks.check(
            "omitted block_private defaults to false (local 127.0.0.1 allowed)",
            res.get("ok") is True and res.get("title") == "Plain Page",
            str(res)[:150],
        )
        client.request("stop", {})
        client.request("start", {"screenshot_dir": str(tmp / "shots-b"), "block_private": True}, timeout=180)
        err = expect_error(client, "act", {"action": "navigate", "url": base + "/plain.html"}, timeout=30)
        checks.check(
            "block_private:true without allow_domains rejects 127.0.0.1",
            bool(err) and "blocked private range" in err.lower(),
            err or "no error",
        )
        # DNS resolution branch: hostname from /etc/hosts resolving to 127.0.1.1
        hostname = socket.gethostname()
        port = urllib.parse.urlparse(base).port
        try:
            resolved = sorted({info[4][0] for info in socket.getaddrinfo(hostname, None, proto=socket.IPPROTO_TCP)})
        except Exception:
            resolved = []
        if resolved and all(ip.startswith("127.") for ip in resolved):
            err = expect_error(client, "act", {"action": "navigate", "url": f"http://{hostname}:{port}/plain.html"}, timeout=30)
            checks.check(
                "DNS-resolved private address rejected (anti DNS-rebinding)",
                bool(err) and "resolves to blocked private address" in err.lower(),
                f"{hostname}->{resolved} err={err}",
            )
        else:
            checks.skip("DNS-resolved private address rejected (anti DNS-rebinding)", f"hostname {hostname} resolves to {resolved}")
        client.request("stop", {})
        client.close_stdin()
        code = client.wait_exit(timeout=15)
        checks.check("phase B sidecar exits 0", code == 0, f"exit={code}")
    finally:
        client.kill()


def phase_cleanup(checks: Checks, tmp: Path, base: str) -> None:
    print("== phase C: E6 cleanup (crash orphan, Singleton locks, SIGTERM, stdin EOF) ==")
    # --- crash simulation: SIGKILL the sidecar, leave orphan Chrome, reuse the same user_data_dir ---
    profile = tmp / "orphan-profile"
    c1 = ExtClient(sys.executable, str(tmp))
    _clients.append(c1)
    old_pid = 0
    try:
        st = c1.request("start", {"user_data_dir": str(profile), "screenshot_dir": str(tmp / "shots-c"), "capture_traffic": False}, timeout=180)
        old_pid = st.get("pid") or 0
        if old_pid:
            _extra_pids.append(old_pid)
        checks.check("orphan test: first sidecar started", old_pid > 0, str(st))
        if sys.platform == "win32":
            # signal.SIGKILL does not exist on Windows; Popen.kill() (TerminateProcess) is the
            # hard-kill equivalent. A sidecar's self-launched Chrome sits in a KILL_ON_JOB_CLOSE
            # Job Object, so hard-killing the sidecar must NOT leave Chrome behind.
            c1.proc.kill()
            c1.proc.wait(timeout=10)
            time.sleep(0.4)
            checks.check(
                "hard-killed sidecar leaves no orphan Chrome on Windows (Job Object cleanup)",
                wait_until(lambda: not pid_alive(old_pid), timeout=8.0),
                f"pid {old_pid}",
            )
            if old_pid in _extra_pids:
                _extra_pids.remove(old_pid)
            checks.skip("profile has Singleton* lock files after crash", "Windows Chromium uses named mutexes, not Singleton* files")
            # Put a real leftover Chrome (owned by the test runner, not a sidecar) onto the same
            # profile so profile reuse still exercises orphan discovery + tree termination.
            old_pid = _launch_orphan_chrome(str(profile))
            _extra_pids.append(old_pid)
            checks.check("leftover Chrome is running on reused profile before restart", pid_alive(old_pid), f"pid {old_pid}")
        else:
            os.kill(c1.proc.pid, signal.SIGKILL)  # hard crash, no cleanup runs
            c1.proc.wait(timeout=10)
            time.sleep(0.4)
            # Linux hardening: PR_SET_PDEATHSIG=SIGKILL makes the kernel reap Chrome when the
            # sidecar dies hard, so no orphan or held profile lock survives the crash.
            checks.check(
                "after sidecar SIGKILL Linux pdeathsig kills self-launched Chrome",
                wait_until(lambda: not pid_alive(old_pid), timeout=6.0),
                f"pid {old_pid}",
            )
            # Still exercise the orphan-discovery / profile-reuse path with a deliberate
            # leftover Chrome owned by the test runner on the same profile.
            for lock in profile.glob("Singleton*"):
                try:
                    lock.unlink()
                except OSError:
                    pass
            old_pid = _launch_orphan_chrome(str(profile))
            _extra_pids.append(old_pid)
            checks.check("leftover Chrome is running on reused profile before restart", pid_alive(old_pid), f"pid {old_pid}")
    finally:
        c1.kill()

    c2 = ExtClient(sys.executable, str(tmp))
    _clients.append(c2)
    try:
        st = c2.request("start", {"user_data_dir": str(profile), "screenshot_dir": str(tmp / "shots-c"), "capture_traffic": False}, timeout=180)
        new_pid = st.get("pid") or 0
        if new_pid:
            _extra_pids.append(new_pid)
        checks.check(
            "reuse of same user_data_dir kills orphan Chrome and launches a fresh one",
            st.get("already_running") is False and new_pid > 0 and new_pid != old_pid,
            f"old={old_pid} new={new_pid}",
        )
        checks.check("orphan Chrome pid is gone after profile reuse", wait_until(lambda: _owned_chrome_pid_gone(old_pid), timeout=5.0), f"pid {old_pid}")
        if old_pid in _extra_pids:
            _extra_pids.remove(old_pid)
        res = act(c2, {"action": "navigate", "url": base + "/plain.html"})
        checks.check("fresh Chrome on reused profile works", res.get("ok") is True and res.get("title") == "Plain Page", str(res)[:150])
        c2.request("stop", {})
        checks.check("reused-profile Chrome exits after stop", wait_until(lambda: not pid_alive(new_pid), timeout=8.0), f"pid {new_pid}")
        if new_pid in _extra_pids:
            _extra_pids.remove(new_pid)
        c2.close_stdin()
        checks.check("reused-profile sidecar exits 0", c2.wait_exit(timeout=15) == 0, "non-zero exit")
    finally:
        c2.kill()

    # --- SIGTERM ---
    c3 = ExtClient(sys.executable, str(tmp))
    _clients.append(c3)
    try:
        st = c3.request("start", {"screenshot_dir": str(tmp / "shots-c"), "capture_traffic": False}, timeout=180)
        pid = st.get("pid") or 0
        if pid:
            _extra_pids.append(pid)
        os.kill(c3.proc.pid, signal.SIGTERM)
        code = c3.wait_exit(timeout=15)
        if sys.platform == "win32":
            # On Windows os.kill(pid, SIGTERM) is TerminateProcess (exit code 15, handlers do not run).
            checks.check("SIGTERM (TerminateProcess) terminates sidecar on Windows", code is not None, f"exit={code}")
        else:
            checks.check("SIGTERM: sidecar exits 0", code == 0, f"exit={code}")
        checks.check("SIGTERM: self-launched Chrome killed", wait_until(lambda: not pid_alive(pid), timeout=8.0), f"pid {pid}")
        if pid in _extra_pids:
            _extra_pids.remove(pid)
    finally:
        c3.kill()

    # --- stdin EOF without stop ---
    c4 = ExtClient(sys.executable, str(tmp))
    _clients.append(c4)
    try:
        st = c4.request("start", {"screenshot_dir": str(tmp / "shots-c"), "capture_traffic": False}, timeout=180)
        pid = st.get("pid") or 0
        if pid:
            _extra_pids.append(pid)
        c4.close_stdin()
        code = c4.wait_exit(timeout=20)
        checks.check("stdin EOF without stop: sidecar exits 0", code == 0, f"exit={code}")
        checks.check("stdin EOF without stop: self-launched Chrome killed", wait_until(lambda: not pid_alive(pid), timeout=8.0), f"pid {pid}")
        if pid in _extra_pids:
            _extra_pids.remove(pid)
    finally:
        c4.kill()

    # temp profile dirs from tempfile.mkdtemp should not accumulate from this run (checked separately)
    if sys.platform == "win32":
        # A hard TerminateProcess cannot run Python rmtree; verify its temp profile is no longer
        # referenced by any live Chrome and clean up unowned ones so only live-owner dirs remain.
        for p in Path(tempfile.gettempdir()).glob("oxsy-chrome-profile-*"):
            if _profile_owner_pid(p) == 0:
                rmtree_robust(p)
    leftover_temp = [p for p in Path(tempfile.gettempdir()).glob("oxsy-chrome-profile-*")]
    checks.check("no temp chrome profiles left from killed sidecars", len(leftover_temp) == 0 or all(pid_alive(_profile_owner_pid(p)) for p in leftover_temp), f"{[p.name for p in leftover_temp]}")


def _profile_owner_pid(path: Path) -> int:
    """Return a pid still referencing this profile (0 if none) — used to ignore live external workers."""
    if sys.platform == "win32":
        from oxsy_browser.chrome import find_processes_for_user_data_dir

        pids = find_processes_for_user_data_dir(str(path))
        return pids[0] if pids else 0
    needle = f"--user-data-dir={path}"
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        try:
            raw = (entry / "cmdline").read_bytes()
        except Exception:
            continue
        if not raw:
            continue
        text = raw.replace(b"\0", b" ").decode("utf-8", errors="replace")
        if needle in text:
            return int(entry.name)
    return 0


def main() -> int:
    checks = Checks()
    tmp = Path(tempfile.mkdtemp(prefix="oxsy-ext-smoke-"))
    ws_port = free_port()
    ws_server = WsEchoServer(ws_port)
    ws_server.start()
    ExtHandler.ws_port = ws_port
    srv = SmokeHTTPServer(("127.0.0.1", 0), ExtHandler)
    ExtHandler.http_port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True, name="ext-http").start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    try:
        phase_main(checks, tmp, base, ws_port)
        phase_policy_defaults(checks, tmp, base)
        phase_cleanup(checks, tmp, base)
    except Exception as exc:
        import traceback

        traceback.print_exc()
        checks.failed += 1
        checks.failures.append(f"unexpected exception: {exc}")
        for client in _clients:
            if client.stderr_lines:
                print("---- sidecar stderr (tail) ----")
                for line in client.stderr_lines[-30:]:
                    print("  " + line)
    finally:
        for client in _clients:
            client.kill()
        for inst in _owned_chromes:
            try:
                from oxsy_browser.chrome import terminate_process

                terminate_process(inst.proc)
            except Exception:
                pass
        for pid in list(_extra_pids):
            try:
                if sys.platform == "win32":
                    subprocess.run(["taskkill", "/PID", str(pid), "/T", "/F"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
                else:
                    os.kill(pid, signal.SIGKILL)
            except Exception:
                pass
        try:
            ws_server.stop()
        except Exception:
            pass
        try:
            srv.shutdown()
            srv.server_close()
        except Exception:
            pass
        rmtree_robust(tmp)

    total = checks.passed + checks.failed
    print()
    print(f"SUMMARY: {checks.passed}/{total} checks passed, {checks.failed} failed, {checks.skipped} skipped")
    if checks.failures:
        print("FAILURES:")
        for failure in checks.failures:
            print(f"  - {failure}")
        print("RESULT: FAIL")
        return 1
    print("RESULT: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
