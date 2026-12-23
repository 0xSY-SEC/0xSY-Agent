#!/usr/bin/env python3
"""End-to-end smoke test for the oxsy_browser sidecar.

Run with the project venv python (from any cwd):

    /path/to/browser/.venv/bin/python browser/smoke_test.py

What it does
------------
1. Spawns ``python -m oxsy_browser`` as a subprocess (from a temp cwd, proving the
   installed package works from anywhere) and speaks stdio JSON Lines JSON-RPC.
2. Serves a local test site (embedded ``http.server``): a title, ``<h1>``, a button
   incrementing a JS counter, an input + GET form, a tiny PNG image,
   ``fetch('/api.json')``, a POST ``fetch('/api/echo')``, a ``target=_blank`` link,
   a 302 redirect, repeated response headers and a failing image request.
3. Drives ping/start/state/act(navigate, click, type+submit, back, forward, tabs,
   switch_tab, get_state, screenshot, scroll, wait)/stop and asserts results.
4. Asserts the captured ``traffic`` notifications (Document HTML body, image base64
   PNG, JSON response body, POST body, redirect chain, 302, failed request, headers).
5. Attaches to an external Chromium via ``cdp_url`` and checks stop() leaves it alive.
6. Optionally visits https://example.com (skipped silently if the network fails).

Exit code: 0 if every non-skipped check passed, 1 otherwise.
"""

from __future__ import annotations

import base64
import html
import json
import os
import re
import shutil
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

from oxsy_browser.chrome import find_chromium, launch_chromium, terminate_process  # noqa: E402

PNG_MAGIC = b"\x89PNG\r\n\x1a\n"
TINY_PNG = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg=="
)
NATIVE_UPLOAD_FILENAME = "native-upload-payload.bin"
NATIVE_UPLOAD_PAYLOAD = b"native-form-upload-payload-0123456789-\x00\xfe\xff\x7f"

INDEX_HTML = """<!doctype html>
<html><head><meta charset="utf-8"><title>0xSY Smoke Test</title></head>
<body>
<h1>0xSY Browser Smoke Test</h1>
<button id="inc" onclick="window.__count=(window.__count||0)+1; document.getElementById('count').textContent='Counter: '+window.__count; this.textContent='Increment ('+window.__count+')'">Increment (0)</button>
<p id="count">Counter: 0</p>
<form action="/result" method="get">
  <input id="q" name="q" type="text" placeholder="Search query">
  <button type="submit" id="go">Go</button>
</form>
<img src="/pixel.png" alt="tiny pixel" width="16" height="16">
<a href="/second.html" target="_blank" id="open-second">Open second tab</a>
<div id="api">loading</div>
<div id="echo">echo pending</div>
<div id="upload">upload pending</div>
<div id="upload-raw">upload raw pending</div>
<div id="binary">binary pending</div>
<div id="chunked">chunked pending</div>
<script>
fetch('/api.json').then(r => r.json()).then(d => { document.getElementById('api').textContent = 'API: ' + d.message; });
fetch('/api/echo', {method: 'POST', headers: {'Content-Type': 'application/json', 'X-Smoke': 'yes'}, body: JSON.stringify({ping: 1})})
  .then(r => r.json()).then(d => { document.getElementById('echo').textContent = 'Echo: ' + d.echo.ping; });
const uploadForm = new FormData();
uploadForm.append('field', 'multipart-smoke-value');
uploadForm.append('file', new Blob(['file-payload-123'], {type: 'text/plain'}), 'note.txt');
fetch('/api/upload', {method: 'POST', body: uploadForm})
  .then(r => r.json()).then(d => { document.getElementById('upload').textContent = 'Upload: ' + d.received + ':' + d.boundary_ok + ':' + d.payload_ok; });
const rawMultipart = '--smoke-raw-boundary\\r\\nContent-Disposition: form-data; name="raw"\\r\\n\\r\\nraw-multipart-value\\r\\n--smoke-raw-boundary--\\r\\n';
fetch('/api/upload-raw', {method: 'POST', headers: {'Content-Type': 'multipart/form-data; boundary=smoke-raw-boundary'}, body: rawMultipart})
  .then(r => r.json()).then(d => { document.getElementById('upload-raw').textContent = 'UploadRaw: ' + d.received + ':' + d.boundary_ok; });
const binaryPayload = new Uint8Array([0, 1, 2, 250, 251, 255, 16, 32]);
fetch('/api/binary', {method: 'POST', headers: {'Content-Type': 'application/octet-stream'}, body: binaryPayload})
  .then(r => r.json()).then(d => { document.getElementById('binary').textContent = 'Binary: ' + d.received + ':' + d.hex; });
fetch('/api/chunked').then(r => r.json()).then(d => { document.getElementById('chunked').textContent = 'Chunked: ' + d.chunked; });
</script>
<div style="height: 2000px">spacer</div>
</body></html>
"""

SECOND_HTML = """<!doctype html>
<html><head><meta charset="utf-8"><title>Second Page</title></head>
<body>
<h1>Second Smoke Page</h1>
<p>This page is reached through the redirect and the new tab.</p>
<img src="http://127.0.0.1:__DEAD_PORT__/unreachable.png" alt="failing image" width="10" height="10">
</body></html>
"""

RESULT_HTML = """<!doctype html>
<html><head><meta charset="utf-8"><title>Smoke Result</title></head>
<body>
<h1>Result</h1>
<p id="received">Received: __Q__</p>
<p>Query string: __Q__</p>
</body></html>
"""

UPLOAD_FORM_HTML = """<!doctype html>
<html><head><meta charset="utf-8"><title>Native Upload Form</title></head>
<body>
<h1>Native Upload Form</h1>
<form id="upload-form" action="/api/upload-form" method="post" enctype="multipart/form-data">
  <input id="file-input" type="file" name="filename">
  <button type="submit" id="upload-submit">Submit Upload</button>
</form>
</body></html>
"""

NATIVE_UPLOAD_RESULT_HTML = """<!doctype html>
<html><head><meta charset="utf-8"><title>Native Upload Result</title></head>
<body>
<h1>Native Upload Result</h1>
<p id="native-upload-result">__TEXT__</p>
</body></html>
"""


# --------------------------------------------------------------------------- test HTTP server


class SmokeHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    dead_port = 1

    def log_message(self, fmt, *args):  # keep test output clean
        pass

    def _send(self, status, body=b"", ctype="text/html; charset=utf-8", headers=()):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _send_chunked(self, status, chunks, ctype="application/json"):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Transfer-Encoding", "chunked")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        if self.command != "HEAD":
            for chunk in chunks:
                self.wfile.write(("%x\r\n" % len(chunk)).encode("ascii") + chunk + b"\r\n")
            self.wfile.write(b"0\r\n\r\n")

    @staticmethod
    def _multipart_boundary(content_type: str) -> str:
        for part in content_type.split(";")[1:]:
            name, _, value = part.strip().partition("=")
            if name.strip().lower() == "boundary":
                return value.strip().strip('"')
        return ""

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        if path in ("/", "/index.html"):
            self._send(200, INDEX_HTML.encode("utf-8"))
        elif path == "/second.html":
            page = SECOND_HTML.replace("__DEAD_PORT__", str(self.dead_port))
            self._send(
                200,
                page.encode("utf-8"),
                headers=[
                    ("X-Multi", "alpha"),
                    ("X-Multi", "beta"),
                    ("Set-Cookie", "page_a=1; Path=/"),
                    ("Set-Cookie", "page_b=2; Path=/"),
                ],
            )
        elif path == "/redirect":
            self._send(
                302,
                b"",
                headers=[
                    ("Location", "/second.html"),
                    ("X-Multi", "one"),
                    ("X-Multi", "two"),
                    ("Set-Cookie", "redir_a=1; Path=/"),
                    ("Set-Cookie", "redir_b=2; Path=/"),
                ],
            )
        elif path == "/result":
            q = urllib.parse.parse_qs(parsed.query).get("q", [""])[0]
            page = RESULT_HTML.replace("__Q__", html.escape(q))
            self._send(200, page.encode("utf-8"))
        elif path == "/api.json":
            payload = {"ok": True, "message": "hello-from-api", "items": [1, 2, 3]}
            self._send(200, json.dumps(payload).encode("utf-8"), ctype="application/json")
        elif path == "/pixel.png":
            self._send(200, TINY_PNG, ctype="image/png")
        elif path == "/upload-form.html":
            self._send(200, UPLOAD_FORM_HTML.encode("utf-8"))
        elif path == "/api/chunked":
            payload = {"ok": True, "chunked": "yes", "payload": "chunk-one-chunk-two"}
            raw = json.dumps(payload).encode("utf-8")
            mid = len(raw) // 2
            self._send_chunked(200, [raw[:mid], raw[mid:]])
        else:
            self._send(404, b"<h1>404 Not Found</h1>")

    def do_POST(self):
        if self.path == "/api/echo":
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length) if length else b""
            try:
                data = json.loads(raw.decode("utf-8"))
            except Exception:
                data = None
            payload = {"method": "POST", "echo": data, "smoke_header": self.headers.get("X-Smoke")}
            self._send(200, json.dumps(payload).encode("utf-8"), ctype="application/json")
        elif self.path in ("/api/upload", "/api/upload-raw"):
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length) if length else b""
            content_type = self.headers.get("Content-Type") or ""
            boundary = self._multipart_boundary(content_type)
            boundary_bytes = ("--" + boundary).encode("utf-8") if boundary else b""
            payload = {
                "ok": True,
                "received": len(raw),
                "boundary_ok": bool(boundary_bytes) and boundary_bytes in raw,
                "payload_ok": b"multipart-smoke-value" in raw or b"raw-multipart-value" in raw,
                "content_type": content_type,
            }
            self._send(200, json.dumps(payload).encode("utf-8"), ctype="application/json")
        elif self.path == "/api/binary":
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length) if length else b""
            payload = {"ok": True, "received": len(raw), "hex": raw.hex()}
            self._send(200, json.dumps(payload).encode("utf-8"), ctype="application/json")
        elif self.path == "/api/upload-form":
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length) if length else b""
            content_type = self.headers.get("Content-Type") or ""
            boundary = self._multipart_boundary(content_type)
            boundary_ok = bool(boundary) and ("--" + boundary).encode("utf-8") in raw
            payload_ok = NATIVE_UPLOAD_PAYLOAD in raw
            filename_ok = (b'name="filename"' in raw) and (
                ('filename="' + NATIVE_UPLOAD_FILENAME + '"').encode("utf-8") in raw
            )
            text = (
                f"Native Upload: received={len(raw)}; boundary={'yes' if boundary_ok else 'no'}; "
                f"payload={'yes' if payload_ok else 'no'}; "
                f"filename={'yes' if filename_ok else 'no'}"
            )
            page = NATIVE_UPLOAD_RESULT_HTML.replace("__TEXT__", html.escape(text))
            self._send(200, page.encode("utf-8"))
        else:
            self._send(404, b"not found")


def closed_port() -> int:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


class SmokeHTTPServer(ThreadingHTTPServer):
    def handle_error(self, request, client_address):  # noqa: D102
        if sys.platform == "win32" and isinstance(sys.exc_info()[1], (ConnectionResetError, ConnectionAbortedError)):
            return  # Chrome aborts preconnect/keep-alive sockets with RST on Windows; benign.
        super().handle_error(request, client_address)


def start_test_server() -> tuple[ThreadingHTTPServer, str]:
    SmokeHandler.dead_port = closed_port()
    srv = SmokeHTTPServer(("127.0.0.1", 0), SmokeHandler)
    threading.Thread(target=srv.serve_forever, daemon=True, name="smoke-http").start()
    host, port = srv.server_address[:2]
    return srv, f"http://{host}:{port}"


# --------------------------------------------------------------------------- sidecar client


class RpcError(Exception):
    pass


class SidecarClient:
    """Minimal stdio JSON Lines client that also collects traffic notifications."""

    def __init__(self, python_exe: str, cwd: str):
        env = dict(os.environ)
        env.setdefault("OXSY_BROWSER_LOG_LEVEL", "info")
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
        self.traffic: list[dict] = []
        self.bad_lines: list[str] = []
        self.stderr_lines: list[str] = []
        self._eof = False
        self._write_lock = threading.Lock()
        threading.Thread(target=self._read_stdout, daemon=True, name="smoke-stdout").start()
        threading.Thread(target=self._read_stderr, daemon=True, name="smoke-stderr").start()

    def _read_stdout(self):
        stream = self.proc.stdout
        assert stream is not None
        for raw in stream:
            line = raw.rstrip("\r\n")
            if not line.strip():
                continue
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
                elif msg.get("method") == "traffic" and isinstance(msg.get("params"), dict):
                    self.traffic.append(msg["params"])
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
            if len(self.stderr_lines) > 600:
                del self.stderr_lines[:200]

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


# --------------------------------------------------------------------------- helpers


class Checks:
    def __init__(self):
        self.passed = 0
        self.failed = 0
        self.skipped = 0
        self.failures: list[str] = []

    def check(self, name: str, cond, detail: str = "") -> bool:
        if cond:
            self.passed += 1
            print(f"  PASS  {name}")
        else:
            self.failed += 1
            self.failures.append(name + (f" -- {detail}" if detail else ""))
            print(f"  FAIL  {name}" + (f"  [{detail}]" if detail else ""))
        return bool(cond)

    def skip(self, name: str, reason: str = ""):
        self.skipped += 1
        print(f"  SKIP  {name}" + (f"  ({reason})" if reason else ""))


def wait_until(fn, timeout: float = 8.0, interval: float = 0.05):
    deadline = time.monotonic() + timeout
    while True:
        value = fn()
        if value:
            return value
        if time.monotonic() >= deadline:
            return value
        time.sleep(interval)


def entries_by_key(params_list: list[dict]) -> dict[str, dict]:
    entries: dict[str, dict] = {}
    for params in list(params_list):
        key = params.get("key")
        if not isinstance(key, str):
            continue
        entry = entries.setdefault(key, {"key": key})
        phase = params.get("phase")
        if phase == "request":
            entry["request"] = params.get("request")
        elif phase == "response":
            entry["response"] = params.get("response")
        elif phase == "failed":
            entry["failed"] = params.get("error")
        entry.setdefault("phases", set()).add(phase)
    return entries


def find_complete(params_list, url_pred, method=None, status=None, resource_type=None):
    """Return the first entry whose URL matches and which has a response or failure."""
    for entry in entries_by_key(params_list).values():
        req = entry.get("request") or {}
        resp = entry.get("response") or {}
        url = str(req.get("url", ""))
        if not url_pred(url):
            continue
        if method is not None and str(req.get("method", "")).upper() != method.upper():
            continue
        if status is not None and resp.get("status") != status:
            continue
        if resource_type is not None and resp.get("resource_type") != resource_type:
            continue
        if "response" in entry or "failed" in entry:
            return entry
    return None


def pid_alive(pid: int) -> bool:
    if sys.platform == "win32":
        # On Windows os.kill(pid, 0) calls TerminateProcess (kills a live process, or returns
        # success on an already-dead process whose handle is still open) -> never use it here.
        from oxsy_browser.chrome import _win_pid_alive

        return _win_pid_alive(pid)
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def port_open(port: int) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.3):
            return True
    except OSError:
        return False


def browser_use_version() -> str:
    try:
        from importlib.metadata import version

        return version("browser-use")
    except Exception:
        return ""


# --------------------------------------------------------------------------- phases


def phase_local(checks: Checks, tmp: Path, base_url: str) -> None:
    print("== phase 1: sidecar-launched Chromium + browser-use + traffic capture ==")
    shots = tmp / "shots"
    profile = tmp / "profile"
    shots.mkdir(exist_ok=True)
    index_url = base_url + "/index.html"

    client = SidecarClient(sys.executable, str(tmp))
    _clients.append(client)
    try:
        # --- ping ---
        pong = client.request("ping", {}, timeout=20)
        expected_bu = browser_use_version()
        checks.check("ping -> pong:true", pong.get("pong") is True, str(pong))
        checks.check(
            f"ping reports browser-use version ({expected_bu})",
            bool(pong.get("browser_use")) and pong.get("browser_use") == expected_bu,
            str(pong),
        )

        # --- guard before start ---
        try:
            client.request("state", {})
            checks.check("state before start returns an error", False, "expected RPC error")
        except RpcError as exc:
            checks.check("state before start returns an error", "not started" in str(exc).lower(), str(exc))

        # --- start ---
        t0 = time.monotonic()
        start = client.request(
            "start",
            {
                "headless": True,
                "cdp_url": None,
                "user_data_dir": str(profile),
                "screenshot_dir": str(shots),
                "capture_traffic": True,
                "window_size": [1280, 800],
            },
            timeout=120,
        )
        print(f"  (start took {time.monotonic() - t0:.2f}s)")
        match = re.match(r"^http://127\.0\.0\.1:(\d+)$", str(start.get("cdp_url", "")))
        checks.check("start -> cdp_url is http://127.0.0.1:<port>", match is not None, str(start))
        checks.check(
            "start -> chrome pid returned",
            isinstance(start.get("pid"), int) and start["pid"] > 0,
            str(start),
        )
        checks.check("start -> already_running:false", start.get("already_running") is False, str(start))
        chrome_pid = start.get("pid") if isinstance(start.get("pid"), int) else 0
        cdp_port = int(match.group(1)) if match else 0

        start2 = client.request(
            "start",
            {
                "headless": True,
                "cdp_url": None,
                "user_data_dir": str(profile),
                "screenshot_dir": str(shots),
                "capture_traffic": True,
                "window_size": [1280, 800],
            },
        )
        checks.check(
            "start is idempotent (already_running:true, same cdp_url + pid)",
            start2.get("already_running") is True
            and start2.get("cdp_url") == start.get("cdp_url")
            and start2.get("pid") == start.get("pid"),
            str(start2),
        )

        # --- state on about:blank ---
        st0 = client.request("state", {})
        checks.check(
            "initial state has url/title/tabs/state_text/elements",
            isinstance(st0.get("url"), str)
            and isinstance(st0.get("title"), str)
            and isinstance(st0.get("tabs"), list)
            and len(st0["tabs"]) >= 1
            and isinstance(st0.get("state_text"), str)
            and isinstance(st0.get("elements"), list),
            json.dumps(st0)[:200],
        )
        checks.check(
            "tabs items have url/title/active and exactly one active",
            all(isinstance(t, dict) and {"url", "title", "active"} <= set(t) for t in st0["tabs"])
            and sum(1 for t in st0["tabs"] if t["active"]) == 1,
            str(st0.get("tabs")),
        )

        # --- navigate ---
        res = client.request("act", {"action": "navigate", "url": index_url}, timeout=90)
        checks.check("act navigate -> ok", res.get("ok") is True, str(res)[:200])
        checks.check("navigate -> url", res.get("url") == index_url, f"{res.get('url')} != {index_url}")
        checks.check("navigate -> title", res.get("title") == "0xSY Smoke Test", repr(res.get("title")))
        state_text = res.get("state_text") or ""
        elements = res.get("elements") or []
        checks.check("state_text contains [index] markers", bool(re.search(r"\[\d+\]<", state_text)), state_text[:200])
        checks.check("state_text contains <h1> text", "0xSY Browser Smoke Test" in state_text, state_text[:300])
        checks.check(
            "elements populated with index/tag/text/attributes",
            len(elements) >= 3
            and all(
                isinstance(e.get("index"), int)
                and isinstance(e.get("tag"), str)
                and isinstance(e.get("text"), str)
                and isinstance(e.get("attributes"), dict)
                for e in elements
            ),
            str(elements)[:300],
        )
        checks.check(
            "every elements index appears as [index]<tag in state_text",
            all(f"[{e['index']}]<{e['tag']}" in state_text for e in elements),
            state_text[:300],
        )

        # --- targeted find_elements lookup ---
        fe_text = client.request("act", {"action": "find_elements", "text": "increment", "tag": "button"})
        checks.check(
            "find_elements text+tag returns matching button (no state_text)",
            fe_text.get("ok") is True
            and "state_text" not in fe_text
            and isinstance(fe_text.get("total_matches"), int)
            and fe_text.get("total_matches", 0) >= 1
            and isinstance(fe_text.get("truncated"), bool)
            and any(
                e.get("tag") == "button" and "Increment" in e.get("text", "")
                for e in (fe_text.get("elements") or [])
            ),
            str(fe_text)[:300],
        )
        checks.check(
            "find_elements indices match current page elements",
            all(
                any(e["index"] == m.get("index") for e in elements)
                for m in (fe_text.get("elements") or [])
            ),
            str(fe_text)[:300],
        )
        fe_tag = client.request("act", {"action": "find_elements", "tag": "INPUT"})
        checks.check(
            "find_elements tag filter is case-insensitive",
            fe_tag.get("ok") is True
            and len(fe_tag.get("elements") or []) == 1
            and fe_tag["elements"][0].get("tag") == "input",
            str(fe_tag)[:300],
        )
        fe_limit = client.request("act", {"action": "find_elements", "tag": "button", "limit": 1})
        checks.check(
            "find_elements limit truncates with total_matches/truncated",
            fe_limit.get("ok") is True
            and len(fe_limit.get("elements") or []) == 1
            and fe_limit.get("total_matches", 0) >= 2
            and fe_limit.get("truncated") is True,
            str(fe_limit)[:300],
        )
        try:
            client.request("act", {"action": "find_elements"})
            checks.check("find_elements without text/tag returns an error", False, "expected RPC error")
        except RpcError as exc:
            checks.check(
                "find_elements without text/tag returns an error",
                "text" in str(exc) and "tag" in str(exc),
                str(exc),
            )

        # wait for the two fetch() calls to render their results into the DOM
        current = res
        seen_api = "API: hello-from-api" in state_text
        seen_echo = "Echo: 1" in state_text
        seen_upload = "Upload: " in state_text
        seen_upload_raw = "UploadRaw: " in state_text
        seen_binary = "Binary: 8:000102fafbff1020" in state_text
        seen_chunked = "Chunked: yes" in state_text
        deadline = time.monotonic() + 8.0
        while (
            not (seen_api and seen_echo and seen_upload and seen_upload_raw and seen_binary and seen_chunked)
            and time.monotonic() < deadline
        ):
            time.sleep(0.15)
            current = client.request("act", {"action": "get_state"})
            text_now = current.get("state_text") or ""
            seen_api = seen_api or "API: hello-from-api" in text_now
            seen_echo = seen_echo or "Echo: 1" in text_now
            seen_upload = seen_upload or "Upload: " in text_now
            seen_upload_raw = seen_upload_raw or "UploadRaw: " in text_now
            seen_binary = seen_binary or "Binary: 8:000102fafbff1020" in text_now
            seen_chunked = seen_chunked or "Chunked: yes" in text_now
        checks.check("fetch('/api.json') result visible in state_text", seen_api, (current.get("state_text") or "")[:300])
        checks.check("POST fetch('/api/echo') result visible in state_text", seen_echo, (current.get("state_text") or "")[:300])
        checks.check(
            "FormData/binary/chunked fetches completed in the page",
            seen_upload and seen_upload_raw and seen_binary and seen_chunked,
            (current.get("state_text") or "")[-400:],
        )

        # --- click the counter button by index ---
        before_elements = current.get("elements") or []
        button = next((e for e in before_elements if e["tag"] == "button" and "Increment" in e["text"]), None)
        checks.check("counter button found in elements", button is not None, str(before_elements)[:300])
        if button is not None:
            checks.check(
                "button index present in state_text",
                f"[{button['index']}]<button" in (current.get("state_text") or ""),
                (current.get("state_text") or "")[:200],
            )
            before_text = current.get("state_text") or ""
            res = client.request("act", {"action": "click", "index": button["index"]})
            after_text = res.get("state_text") or ""
            checks.check("act click -> ok", res.get("ok") is True, str(res)[:200])
            checks.check("click changed state_text", after_text != before_text and bool(after_text), after_text[:200])
            checks.check(
                "click incremented the counter (state_text shows Counter: 1 / Increment (1))",
                "Increment (1)" in after_text and "Counter: 1" in after_text,
                after_text[:400],
            )
            clicked_el = next((e for e in (res.get("elements") or []) if e["index"] == button["index"]), None)
            checks.check(
                "refreshed elements show updated button text",
                clicked_el is not None and "Increment (1)" in clicked_el.get("text", ""),
                str(clicked_el),
            )

        # --- unknown element index -> protocol error ---
        try:
            client.request("act", {"action": "click", "index": 999999})
            checks.check("click with unknown index -> error", False, "expected RPC error")
        except RpcError as exc:
            checks.check("click with unknown index -> error", "999999" in str(exc) or "not found" in str(exc).lower(), str(exc))
        try:
            client.request("act", {"action": "fly"})
            checks.check("unknown action -> error", False, "expected RPC error")
        except RpcError as exc:
            checks.check("unknown action -> error", "unknown action" in str(exc).lower(), str(exc))

        # --- type without submit stays on the page ---
        current = client.request("act", {"action": "get_state"})
        input_el = next((e for e in (current.get("elements") or []) if e["tag"] == "input"), None)
        checks.check("text input found in elements", input_el is not None, str(current.get("elements"))[:300])
        if input_el is not None:
            res = client.request("act", {"action": "type", "index": input_el["index"], "text": "draft", "submit": False})
            checks.check(
                "type(submit:false) stays on page",
                res.get("ok") is True and res.get("url") == index_url,
                f"{res.get('ok')} {res.get('url')}",
            )
            text_after = res.get("state_text") or ""
            checks.check("typed text visible in input state (value=draft)", "draft" in text_after, text_after[:400])

            # --- type into the input + submit:true ---
            res = client.request("act", {"action": "type", "index": input_el["index"], "text": "hello", "submit": True})
            checks.check("act type(submit:true) -> ok", res.get("ok") is True, str(res)[:200])
            checks.check("submit navigated to /result?q=hello", "/result?q=hello" in (res.get("url") or ""), str(res.get("url")))
            checks.check("result page title", res.get("title") == "Smoke Result", repr(res.get("title")))
            checks.check(
                "result page state_text shows submitted value",
                "Received: hello" in (res.get("state_text") or ""),
                (res.get("state_text") or "")[:300],
            )
        else:
            checks.check("act type(submit:true) -> ok", False, "no input element to type into")
            checks.check("submit navigated to /result?q=hello", False, "no input element to type into")

        # --- back / forward (history is [index, result]) ---
        res_back = client.request("act", {"action": "back"})
        checks.check(
            "act back -> index page",
            res_back.get("ok") is True and res_back.get("url") == index_url and res_back.get("title") == "0xSY Smoke Test",
            f"{res_back.get('ok')} {res_back.get('url')} {res_back.get('title')}",
        )
        res_fwd = client.request("act", {"action": "forward"})
        checks.check(
            "act forward -> /result?q=hello",
            res_fwd.get("ok") is True and "/result?q=hello" in (res_fwd.get("url") or "") and res_fwd.get("title") == "Smoke Result",
            f"{res_fwd.get('url')} {res_fwd.get('title')}",
        )
        res_back = client.request("act", {"action": "back"})
        checks.check(
            "act back again -> index page",
            res_back.get("ok") is True and res_back.get("url") == index_url and res_back.get("title") == "0xSY Smoke Test",
            f"{res_back.get('url')} {res_back.get('title')}",
        )

        # --- tabs: open second tab via target=_blank link, switch back ---
        link_el = next(
            (e for e in (res_back.get("elements") or []) if e["tag"] == "a" and "Open second tab" in e.get("text", "")),
            None,
        )
        checks.check("target=_blank link found in elements", link_el is not None, str(res_back.get("elements"))[:300])
        if link_el is not None:
            res = client.request("act", {"action": "click", "index": link_el["index"]})
            checks.check("click link -> ok", res.get("ok") is True, str(res)[:200])

            def second_active():
                r = client.request("act", {"action": "tabs"})
                tabs = r.get("tabs") or []
                act = [t for t in tabs if t.get("active")]
                if len(tabs) >= 2 and len(act) == 1 and "/second.html" in act[0]["url"]:
                    return r
                return None

            tabs_res = wait_until(second_active, timeout=10.0, interval=0.2)
            checks.check("clicking target=_blank opened + activated a second tab", tabs_res is not None, str(client.request("act", {"action": "tabs"}).get("tabs")))
            if tabs_res is None:
                tabs_res = client.request("act", {"action": "tabs"})
            tabs = tabs_res.get("tabs") or []
            checks.check(
                "tabs action lists both tabs",
                any("/index.html" in t["url"] for t in tabs) and any("/second.html" in t["url"] for t in tabs),
                str(tabs),
            )
            idx_tab = next((i for i, t in enumerate(tabs) if "/index.html" in t["url"]), None)
            if idx_tab is not None:
                res = client.request("act", {"action": "switch_tab", "index": idx_tab})
                checks.check(
                    "switch_tab -> index page active with refreshed state",
                    res.get("ok") is True
                    and res.get("url") == index_url
                    and "0xSY Browser Smoke Test" in (res.get("state_text") or "")
                    and any(t["active"] and "/index.html" in t["url"] for t in (res.get("tabs") or [])),
                    str(res)[:300],
                )
        try:
            client.request("act", {"action": "switch_tab", "index": 99})
            checks.check("switch_tab out of range -> error", False, "expected RPC error")
        except RpcError as exc:
            checks.check("switch_tab out of range -> error", "out of range" in str(exc).lower(), str(exc))

        # --- redirect chain ---
        res = client.request("act", {"action": "navigate", "url": base_url + "/redirect"})
        checks.check(
            "navigate through 302 redirect lands on /second.html",
            res.get("ok") is True and (res.get("url") or "").endswith("/second.html") and res.get("title") == "Second Page",
            f"{res.get('url')} / {res.get('title')}",
        )

        # --- screenshots / scroll / wait / get_state on the index page ---
        res = client.request("act", {"action": "navigate", "url": index_url})
        checks.check("re-navigate to index ok", res.get("ok") is True, str(res)[:200])

        shot1 = client.request("act", {"action": "screenshot", "full_page": False})
        p1 = Path(shot1.get("screenshot_path") or "")
        checks.check("screenshot -> ok, absolute path under screenshot_dir", shot1.get("ok") is True and p1.is_absolute() and p1.parent == shots.resolve(), str(shot1)[:200])
        data1 = p1.read_bytes() if p1.is_file() else b""
        checks.check("screenshot is a PNG (magic bytes, non-trivial size)", data1[:8] == PNG_MAGIC and len(data1) > 100, f"{len(data1)} bytes")
        checks.check("screenshot filename is shot-<unix_ms>-<n>.png", re.fullmatch(r"shot-\d+-\d+\.png", p1.name) is not None, p1.name)
        checks.check(
            "screenshot ActResult has url/title/tabs and no state_text",
            shot1.get("url") == index_url and shot1.get("title") == "0xSY Smoke Test" and isinstance(shot1.get("tabs"), list) and "state_text" not in shot1,
            str(shot1)[:200],
        )

        res = client.request("act", {"action": "scroll", "direction": "down", "amount": 600})
        checks.check("act scroll -> ok", res.get("ok") is True and "state_text" not in res, str(res)[:200])
        shot2 = client.request("act", {"action": "screenshot", "full_page": False})
        p2 = Path(shot2.get("screenshot_path") or "")
        data2 = p2.read_bytes() if p2.is_file() else b""
        checks.check("scroll changed the viewport (screenshots differ)", data2[:8] == PNG_MAGIC and data2 != data1, f"{len(data1)} vs {len(data2)} bytes")
        checks.check("screenshots have unique names", p1 != p2 and p1.is_file() and p2.is_file(), f"{p1.name} vs {p2.name}")

        res = client.request("act", {"action": "scroll", "direction": "up", "amount": 200})
        checks.check("act scroll up -> ok", res.get("ok") is True, str(res)[:200])

        res = client.request("act", {"action": "wait", "seconds": 0.3})
        checks.check("act wait -> ok", res.get("ok") is True, str(res)[:200])

        full = client.request("act", {"action": "screenshot", "full_page": True})
        pf = Path(full.get("screenshot_path") or "")
        checks.check("full_page screenshot saved as PNG", pf.is_file() and pf.read_bytes()[:8] == PNG_MAGIC, str(full.get("screenshot_path")))

        gs = client.request("act", {"action": "get_state"})
        checks.check(
            "act get_state -> ok with state_text/elements/tabs",
            gs.get("ok") is True
            and "0xSY Browser Smoke Test" in (gs.get("state_text") or "")
            and isinstance(gs.get("elements"), list)
            and len(gs["elements"]) >= 3
            and isinstance(gs.get("tabs"), list),
            str(gs)[:200],
        )

        # --- native multipart form upload (real <input type=file> + form submit) ---
        print("== native form upload ==")
        native_file = tmp / NATIVE_UPLOAD_FILENAME
        native_file.write_bytes(NATIVE_UPLOAD_PAYLOAD)
        res = client.request("act", {"action": "navigate", "url": base_url + "/upload-form.html"}, timeout=60)
        checks.check(
            "native upload: navigate to form page",
            res.get("ok") is True
            and (res.get("url") or "").endswith("/upload-form.html")
            and res.get("title") == "Native Upload Form",
            str(res)[:200],
        )
        form_elements = res.get("elements") or []
        file_input = next(
            (
                e
                for e in form_elements
                if e.get("tag") == "input"
                and str((e.get("attributes") or {}).get("type", "")).lower() == "file"
            ),
            None,
        )
        if file_input is None:
            file_input = next((e for e in form_elements if e.get("tag") == "input"), None)
        submit_button = next(
            (
                e
                for e in form_elements
                if e.get("tag") == "button" and "Submit Upload" in (e.get("text") or "")
            ),
            None,
        )
        checks.check(
            "native upload: form exposes file input + submit button",
            file_input is not None and submit_button is not None,
            str(form_elements)[:300],
        )
        if file_input is not None:
            try:
                res_up = client.request(
                    "act",
                    {
                        "action": "upload_file",
                        "index": file_input["index"],
                        "file_paths": [str(native_file)],
                    },
                    timeout=60,
                )
                checks.check(
                    "native upload: upload_file -> ok",
                    res_up.get("ok") is True and "Uploaded 1 file(s)" in (res_up.get("message") or ""),
                    str(res_up)[:250],
                )
                form_elements = res_up.get("elements") or form_elements
                submit_button = next(
                    (
                        e
                        for e in form_elements
                        if e.get("tag") == "button" and "Submit Upload" in (e.get("text") or "")
                    ),
                    submit_button,
                )
            except RpcError as exc:
                checks.check("native upload: upload_file -> ok", False, str(exc))
        if submit_button is not None:
            try:
                click_res = client.request(
                    "act", {"action": "click", "index": submit_button["index"]}, timeout=60
                )
                checks.check(
                    "native upload: click form submit -> ok",
                    click_res.get("ok") is True,
                    str(click_res)[:250],
                )
            except RpcError as exc:
                checks.check("native upload: click form submit -> ok", False, str(exc))

        def native_upload_page():
            try:
                st = client.request("act", {"action": "get_state"})
            except RpcError:
                return None
            text = st.get("state_text") or ""
            if "/api/upload-form" in (st.get("url") or "") and "Native Upload:" in text:
                return st
            return None

        native_state = wait_until(native_upload_page, timeout=10.0, interval=0.2)
        native_text = (native_state or {}).get("state_text") or ""
        checks.check(
            "native upload: form POST reached server with multipart boundary + file payload",
            native_state is not None
            and "payload=yes" in native_text
            and "boundary=yes" in native_text,
            native_text[:300] if native_text else "no upload result page",
        )

        # --- optional public site (skipped silently when the network is unavailable) ---
        print("== optional: public HTTPS site ==")
        try:
            pub = client.request("act", {"action": "navigate", "url": "https://example.com/"}, timeout=35)
            if pub.get("ok") and "Example" in (pub.get("title") or ""):
                checks.check(
                    "public: https://example.com title + state_text markers",
                    "Example Domain" in (pub.get("title") or "") and bool(re.search(r"\[\d+\]<", pub.get("state_text") or "")),
                    f"{pub.get('title')} / {(pub.get('state_text') or '')[:120]}",
                )
                pub_doc = wait_until(
                    lambda: find_complete(client.traffic, lambda u: u.startswith("https://example.com"), method="GET", status=200),
                    timeout=8.0,
                )
                checks.check(
                    "public: HTTPS Document traffic captured with body",
                    pub_doc is not None
                    and "<html" in ((pub_doc.get("response") or {}).get("body") or "").lower(),
                    str(pub_doc)[:200] if pub_doc else "no matching traffic entry",
                )
            else:
                checks.skip("public site https://example.com", f"unexpected result: {str(pub)[:120]}")
        except Exception as exc:
            checks.skip("public site https://example.com", f"network unavailable: {str(exc)[:120]}")

        # Make sure the local upload/binary/chunked traffic notifications arrived before stop.
        wait_until(
            lambda: all(
                find_complete(client.traffic, pred, method="POST" if method else None, status=200) is not None
                for pred, method in (
                    (lambda u: u.split("?")[0].endswith("/api/upload"), "POST"),
                    (lambda u: u.split("?")[0].endswith("/api/upload-form"), "POST"),
                    (lambda u: u.split("?")[0].endswith("/api/upload-raw"), "POST"),
                    (lambda u: u.split("?")[0].endswith("/api/binary"), "POST"),
                    (lambda u: u.split("?")[0].endswith("/api/chunked"), "GET"),
                )
            ),
            timeout=6.0,
        )

        # --- stop ---
        stop = client.request("stop", {}, timeout=30)
        checks.check("stop -> ok:true", stop.get("ok") is True, str(stop))
        try:
            client.request("state", {})
            checks.check("state after stop returns an error", False, "expected RPC error")
        except RpcError as exc:
            checks.check("state after stop returns an error", "not started" in str(exc).lower(), str(exc))
        checks.check(
            "Chromium process exited after stop",
            wait_until(lambda: not pid_alive(chrome_pid), timeout=8.0),
            f"pid {chrome_pid} still alive",
        )
        checks.check(
            "CDP port closed after stop",
            wait_until(lambda: not port_open(cdp_port), timeout=5.0),
            f"port {cdp_port} still open",
        )
        client.close_stdin()
        code = client.wait_exit(timeout=15)
        checks.check("sidecar exits with code 0 on stdin EOF", code == 0, f"exit={code}")
        checks.check("stdout carried only protocol JSON lines", not client.bad_lines, "; ".join(client.bad_lines[:3]))

        # let the reader thread drain any trailing stdout
        time.sleep(0.2)
        checks_traffic(checks, client.traffic, index_url, base_url)
    finally:
        client.kill()


def checks_traffic(checks: Checks, traffic: list[dict], index_url: str, base_url: str) -> None:
    print("== traffic capture assertions ==")
    entries = entries_by_key(traffic)
    checks.check(
        "traffic: notifications received",
        len(traffic) > 0 and len(entries) > 0,
        f"{len(traffic)} notifications, {len(entries)} entries",
    )
    checks.check(
        "traffic: every notification well-formed (key + phase + payload)",
        all(
            isinstance(p, dict)
            and isinstance(p.get("key"), str)
            and p.get("key")
            and (
                (p.get("phase") == "request" and isinstance(p.get("request"), dict))
                or (p.get("phase") == "response" and isinstance(p.get("response"), dict))
                or (p.get("phase") == "failed" and isinstance(p.get("error"), str))
            )
            for p in traffic
        ),
        str(traffic[:2])[:300],
    )
    checks.check(
        "traffic: every entry starts with a request phase",
        all("request" in e for e in entries.values()),
        str([e["key"] for e in entries.values() if "request" not in e][:3]),
    )
    keys = [p.get("key") for p in traffic]
    checks.check("traffic: keys are non-empty strings", all(isinstance(k, str) and k for k in keys), str(keys[:3]))
    request_notifs = [p for p in traffic if p.get("phase") == "request"]
    response_notifs = [p for p in traffic if p.get("phase") == "response"]
    checks.check(
        "traffic: every request notification carries body metadata fields",
        all(
            {"body", "body_encoding", "body_truncated", "body_unavailable", "body_bytes"} <= set(p["request"])
            and p["request"]["body_encoding"] in ("text", "base64")
            and isinstance(p["request"]["body_truncated"], bool)
            and isinstance(p["request"]["body_unavailable"], bool)
            and isinstance(p["request"]["body_bytes"], int)
            and p["request"]["body_bytes"] >= 0
            for p in request_notifs
        ),
        str(request_notifs[:2])[:300],
    )
    checks.check(
        "traffic: every request notification carries body_partial bool",
        all(
            isinstance(p["request"].get("body_partial"), bool)
            for p in request_notifs
        ),
        str(request_notifs[:3])[:300],
    )
    checks.check(
        "traffic: every response notification carries body_bytes (0 when body null)",
        all(
            isinstance(p["response"].get("body_bytes"), int)
            and p["response"]["body_bytes"] >= 0
            and (p["response"].get("body") is not None or p["response"]["body_bytes"] == 0)
            for p in response_notifs
        ),
        str(response_notifs[:2])[:300],
    )

    # --- Document GET /index.html ---
    doc = find_complete(traffic, lambda u: u.split("?")[0].endswith("/index.html"), method="GET", status=200, resource_type="Document")
    checks.check("traffic: Document GET /index.html captured (request + response)", doc is not None, ", ".join(sorted(entries))[:300])
    if doc:
        rq, rs = doc["request"], doc["response"]
        timing = rs.get("timing") or {}
        checks.check(
            "traffic: /index.html request fields (method/url/headers/body/timestamp_ms)",
            rq.get("method") == "GET"
            and rq.get("url") == index_url
            and isinstance(rq.get("headers"), dict)
            and any(k.lower() == "host" for k in rq["headers"])
            and rq.get("body") is None
            and rq.get("body_encoding") == "text"
            and rq.get("body_truncated") is False
            and rq.get("body_unavailable") is False
            and rq.get("body_bytes") == 0
            and isinstance(rq.get("timestamp_ms"), (int, float))
            and rq["timestamp_ms"] > 1_700_000_000_000,
            str(rq)[:300],
        )
        checks.check(
            "traffic: /index.html response status/status_text/mime/headers",
            rs.get("status") == 200
            and rs.get("status_text") == "OK"
            and str(rs.get("mime", "")).startswith("text/html")
            and any(k.lower() == "content-type" for k in (rs.get("headers") or {}))
            and rs.get("body_encoding") == "text"
            and rs.get("body_truncated") is False,
            str({k: rs.get(k) for k in ("status", "status_text", "mime", "body_encoding", "body_truncated")}),
        )
        checks.check(
            "traffic: /index.html response HTML body captured as text",
            isinstance(rs.get("body"), str) and "<h1>0xSY Browser Smoke Test</h1>" in rs["body"],
            str(rs.get("body"))[:120],
        )
        checks.check(
            "traffic: /index.html encoded_data_length/resource_type/timing",
            isinstance(rs.get("encoded_data_length"), int)
            and rs["encoded_data_length"] > 0
            and rs.get("resource_type") == "Document"
            and {"ttfb_ms", "duration_ms", "started_at_ms"} <= set(timing)
            and all(isinstance(timing.get(k), (int, float)) for k in ("ttfb_ms", "duration_ms", "started_at_ms"))
            and timing["duration_ms"] >= 0,
            f"len={rs.get('encoded_data_length')} timing={timing}",
        )
        checks.check(
            "traffic: /index.html response body_bytes equals decoded UTF-8 length",
            rs.get("body_bytes") == len((rs.get("body") or "").encode("utf-8"))
            and rs.get("body_bytes", 0) > 0
            and rs.get("encoded_data_length", 0) >= rs.get("body_bytes", 0),
            f"body_bytes={rs.get('body_bytes')} encoded={rs.get('encoded_data_length')}",
        )

    # --- image ---
    img = find_complete(traffic, lambda u: u.split("?")[0].endswith("/pixel.png"), method="GET", status=200, resource_type="Image")
    checks.check("traffic: Image GET /pixel.png captured", img is not None, ", ".join(sorted(entries))[:300])
    if img:
        rs = img["response"]
        raw = base64.b64decode(rs.get("body") or "") if rs.get("body_encoding") == "base64" else b""
        checks.check(
            "traffic: image body is base64-encoded PNG with mime image/png",
            rs.get("body_encoding") == "base64"
            and raw[:8] == PNG_MAGIC
            and raw == TINY_PNG
            and str(rs.get("mime", "")).startswith("image/png")
            and rs.get("body_truncated") is False
            and rs.get("body_bytes") == len(TINY_PNG)
            and rs.get("resource_type") == "Image",
            f"enc={rs.get('body_encoding')} mime={rs.get('mime')} len={len(raw)} bytes={rs.get('body_bytes')}",
        )

    # --- fetch('/api.json') ---
    api = find_complete(traffic, lambda u: u.split("?")[0].endswith("/api.json"), method="GET", status=200)
    checks.check("traffic: fetch GET /api.json captured", api is not None, ", ".join(sorted(entries))[:300])
    if api:
        rs = api["response"]
        try:
            parsed = json.loads(rs.get("body") or "")
        except Exception:
            parsed = None
        checks.check(
            "traffic: /api.json JSON response body decoded as text",
            parsed == {"ok": True, "message": "hello-from-api", "items": [1, 2, 3]}
            and rs.get("body_encoding") == "text"
            and rs.get("body_truncated") is False
            and rs.get("body_bytes") == len((rs.get("body") or "").encode("utf-8"))
            and str(rs.get("mime", "")).startswith("application/json")
            and rs.get("resource_type") in ("Fetch", "XHR"),
            f"mime={rs.get('mime')} rtype={rs.get('resource_type')} body_bytes={rs.get('body_bytes')} body={str(rs.get('body'))[:100]}",
        )

    # --- POST fetch('/api/echo') ---
    post = find_complete(traffic, lambda u: u.split("?")[0].endswith("/api/echo"), method="POST", status=200)
    checks.check("traffic: POST /api/echo captured", post is not None, ", ".join(sorted(entries))[:300])
    if post:
        rq, rs = post["request"], post["response"]
        try:
            req_json = json.loads(rq.get("body") or "")
        except Exception:
            req_json = None
        req_headers = {k.lower(): v for k, v in (rq.get("headers") or {}).items()}
        checks.check(
            "traffic: POST request body + content-type captured",
            req_json == {"ping": 1}
            and rq.get("body_encoding") == "text"
            and rq.get("body_truncated") is False
            and rq.get("body_unavailable") is False
            and rq.get("body_bytes") == len((rq.get("body") or "").encode("utf-8"))
            and "application/json" in req_headers.get("content-type", "")
            and req_headers.get("x-smoke") == "yes"
            and rs.get("resource_type") in ("Fetch", "XHR"),
            f"body={str(rq.get('body'))[:80]!r} req_bytes={rq.get('body_bytes')} headers_ct={req_headers.get('content-type')!r} x={req_headers.get('x-smoke')!r} rtype={rs.get('resource_type')!r}",
        )
        try:
            resp_json = json.loads(rs.get("body") or "")
        except Exception:
            resp_json = None
        checks.check(
            "traffic: POST response JSON body captured",
            isinstance(resp_json, dict) and resp_json.get("echo") == {"ping": 1} and resp_json.get("smoke_header") == "yes",
            str(rs.get("body"))[:120],
        )
        checks.check(
            "traffic: POST /api/echo response body_bytes equals decoded length",
            rs.get("body_bytes") == len((rs.get("body") or "").encode("utf-8"))
            and rs.get("body_bytes", 0) > 0,
            f"body_bytes={rs.get('body_bytes')} body={str(rs.get('body'))[:80]}",
        )

    # --- FormData / binary / chunked fetches ---
    upload = find_complete(traffic, lambda u: u.split("?")[0].endswith("/api/upload"), method="POST", status=200)
    checks.check("traffic: FormData POST /api/upload captured", upload is not None, ", ".join(sorted(entries))[:300])
    if upload:
        rq, rs = upload["request"], upload["response"]
        req_headers = {k.lower(): v for k, v in (rq.get("headers") or {}).items()}
        req_ct = req_headers.get("content-type", "")
        boundary_match = re.search(r"boundary=([^;\s]+)", req_ct, re.I)
        boundary = boundary_match.group(1).strip('"') if boundary_match else ""
        try:
            raw_req = base64.b64decode(rq.get("body") or "") if rq.get("body_encoding") == "base64" else b""
        except Exception:
            raw_req = b""
        try:
            upload_resp = json.loads(rs.get("body") or "")
        except Exception:
            upload_resp = None
        checks.check(
            "traffic: FormData multipart request body captured as base64 with boundary + payload",
            req_ct.lower().startswith("multipart/form-data")
            and bool(boundary)
            and rq.get("body_encoding") == "base64"
            and rq.get("body_truncated") is False
            and rq.get("body_unavailable") is False
            and isinstance(rq.get("body_bytes"), int)
            and rq["body_bytes"] > 0
            and len(raw_req) == rq.get("body_bytes")
            and ("--" + boundary).encode("utf-8") in raw_req
            and b"multipart-smoke-value" in raw_req
            and b"file-payload-123" in raw_req,
            f"enc={rq.get('body_encoding')} bytes={rq.get('body_bytes')} decoded={len(raw_req)} unavailable={rq.get('body_unavailable')} ct={req_ct!r}",
        )
        checks.check(
            "traffic: FormData upload reached server intact + response body_bytes",
            isinstance(upload_resp, dict)
            and upload_resp.get("ok") is True
            and upload_resp.get("boundary_ok") is True
            and upload_resp.get("payload_ok") is True
            and rs.get("body_bytes") == len((rs.get("body") or "").encode("utf-8")),
            f"resp={str(upload_resp)[:160]} body_bytes={rs.get('body_bytes')}",
        )

    # --- native multipart form upload through engine upload_file + form submit ---
    native_upload = find_complete(
        traffic,
        lambda u: u.split("?")[0].endswith("/api/upload-form"),
        method="POST",
        status=200,
    )
    checks.check(
        "traffic: native form POST /api/upload-form captured",
        native_upload is not None,
        ", ".join(sorted(entries))[:300],
    )
    if native_upload:
        rq, rs = native_upload["request"], native_upload["response"]
        req_headers = {k.lower(): v for k, v in (rq.get("headers") or {}).items()}
        content_length = str(req_headers.get("content-length", ""))
        try:
            raw_req = base64.b64decode(rq.get("body") or "") if rq.get("body_encoding") == "base64" else b""
        except Exception:
            raw_req = b""
        checks.check(
            "traffic: native multipart form request fully reconstructed (body_partial false, Content-Length matches decoded body, file payload present)",
            rq.get("body_partial") is False
            and rq.get("body_unavailable") is False
            and rq.get("body_truncated") is False
            and rq.get("body_encoding") == "base64"
            and content_length.isdigit()
            and int(content_length) == len(raw_req)
            and rq.get("body_bytes") == len(raw_req)
            and NATIVE_UPLOAD_PAYLOAD in raw_req
            and b'name="filename"' in raw_req,
            f"partial={rq.get('body_partial')} CL={content_length!r} decoded={len(raw_req)} "
            f"body_bytes={rq.get('body_bytes')} enc={rq.get('body_encoding')} "
            f"payload={NATIVE_UPLOAD_PAYLOAD in raw_req}",
        )
        checks.check(
            "traffic: native form upload response rendered the server result",
            "Native Upload:" in (rs.get("body") or "")
            and "payload=yes" in (rs.get("body") or ""),
            str(rs.get("body"))[:160],
        )

    upload_raw = find_complete(traffic, lambda u: u.split("?")[0].endswith("/api/upload-raw"), method="POST", status=200)
    checks.check("traffic: raw multipart Blob POST /api/upload-raw captured", upload_raw is not None, ", ".join(sorted(entries))[:300])
    if upload_raw:
        rq = upload_raw["request"]
        req_headers = {k.lower(): v for k, v in (rq.get("headers") or {}).items()}
        try:
            raw_req = base64.b64decode(rq.get("body") or "") if rq.get("body_encoding") == "base64" else b""
        except Exception:
            raw_req = b""
        checks.check(
            "traffic: raw multipart Blob request kept as base64 with custom boundary",
            rq.get("body_encoding") == "base64"
            and rq.get("body_truncated") is False
            and rq.get("body_unavailable") is False
            and rq.get("body_bytes") == len(raw_req)
            and "smoke-raw-boundary" in req_headers.get("content-type", "")
            and b"--smoke-raw-boundary" in raw_req
            and b"raw-multipart-value" in raw_req,
            f"enc={rq.get('body_encoding')} bytes={rq.get('body_bytes')} ct={req_headers.get('content-type')!r}",
        )

    binary = find_complete(traffic, lambda u: u.split("?")[0].endswith("/api/binary"), method="POST", status=200)
    checks.check("traffic: binary octet-stream POST /api/binary captured", binary is not None, ", ".join(sorted(entries))[:300])
    if binary:
        rq, rs = binary["request"], binary["response"]
        req_headers = {k.lower(): v for k, v in (rq.get("headers") or {}).items()}
        expected_binary = bytes([0, 1, 2, 250, 251, 255, 16, 32])
        try:
            raw_req = base64.b64decode(rq.get("body") or "") if rq.get("body_encoding") == "base64" else rq.get("body", "").encode()
        except Exception:
            raw_req = b""
        try:
            binary_resp = json.loads(rs.get("body") or "")
        except Exception:
            binary_resp = None
        checks.check(
            "traffic: binary request body preserved byte-for-byte as base64",
            "application/octet-stream" in req_headers.get("content-type", "").lower()
            and rq.get("body_encoding") == "base64"
            and rq.get("body_truncated") is False
            and rq.get("body_unavailable") is False
            and rq.get("body_bytes") == len(expected_binary)
            and raw_req == expected_binary
            and isinstance(binary_resp, dict)
            and binary_resp.get("hex") == expected_binary.hex(),
            f"enc={rq.get('body_encoding')} bytes={rq.get('body_bytes')} decoded={raw_req.hex()} resp={str(binary_resp)[:120]}",
        )

    chunked = find_complete(traffic, lambda u: u.split("?")[0].endswith("/api/chunked"), method="GET", status=200)
    checks.check("traffic: chunked GET /api/chunked captured", chunked is not None, ", ".join(sorted(entries))[:300])
    if chunked:
        rs = chunked["response"]
        try:
            chunked_resp = json.loads(rs.get("body") or "")
        except Exception:
            chunked_resp = None
        body_len = len((rs.get("body") or "").encode("utf-8"))
        checks.check(
            "traffic: chunked response body_bytes decoded length + encoded_data_length >= body_bytes",
            isinstance(chunked_resp, dict)
            and chunked_resp.get("chunked") == "yes"
            and rs.get("body_encoding") == "text"
            and rs.get("body_truncated") is False
            and rs.get("body_bytes") == body_len
            and body_len > 0
            and isinstance(rs.get("encoded_data_length"), int)
            and rs["encoded_data_length"] >= body_len,
            f"body_bytes={rs.get('body_bytes')} body_len={body_len} encoded={rs.get('encoded_data_length')} resp={str(chunked_resp)[:120]}",
        )

    # --- form submit document ---
    form_doc = find_complete(traffic, lambda u: "/result" in u and "q=hello" in u, method="GET", status=200, resource_type="Document")
    checks.check("traffic: form GET /result?q=hello Document captured", form_doc is not None, ", ".join(sorted(entries))[:300])
    if form_doc:
        rs = form_doc["response"]
        checks.check(
            "traffic: /result HTML body contains submitted value",
            "Received: hello" in (rs.get("body") or ""),
            str(rs.get("body"))[:120],
        )

    # --- redirect chain ---
    redir = find_complete(traffic, lambda u: u.split("?")[0].endswith("/redirect"), method="GET")
    checks.check(
        "traffic: redirect hop captured (302, Location header, body null)",
        redir is not None
        and redir["response"].get("status") == 302
        and redir["response"].get("body") is None
        and redir["response"].get("body_truncated") is False
        and redir["response"].get("body_bytes") == 0
        and {k.lower(): v for k, v in (redir["response"].get("headers") or {}).items()}.get("location") == "/second.html",
        str(redir)[:300] if redir else "missing",
    )
    sec = find_complete(traffic, lambda u: u.split("?")[0].endswith("/second.html"), method="GET", status=200, resource_type="Document")
    checks.check("traffic: post-redirect Document /second.html captured", sec is not None, ", ".join(sorted(entries))[:300])
    if sec and redir:
        checks.check("traffic: redirect chain uses distinct keys per hop", sec["key"] != redir["key"], f"{redir['key']} vs {sec['key']}")
    if sec:
        rs = sec["response"]
        checks.check(
            "traffic: /second.html HTML body captured",
            "Second Smoke Page" in (rs.get("body") or ""),
            str(rs.get("body"))[:120],
        )
        hdrs = {k.lower(): v for k, v in (rs.get("headers") or {}).items()}
        checks.check(
            "traffic: repeated response headers normalized (', ' and set-cookie '\\n')",
            hdrs.get("x-multi") == "alpha, beta" and hdrs.get("set-cookie") == "page_a=1; Path=/\npage_b=2; Path=/",
            f"x-multi={hdrs.get('x-multi')!r} set-cookie={hdrs.get('set-cookie')!r}",
        )
    if redir:
        hdrs = {k.lower(): v for k, v in (redir["response"].get("headers") or {}).items()}
        checks.check(
            "traffic: redirect response headers normalized (set-cookie '\\n', x-multi ', ')",
            hdrs.get("set-cookie") == "redir_a=1; Path=/\nredir_b=2; Path=/" and hdrs.get("x-multi") == "one, two",
            f"x-multi={hdrs.get('x-multi')!r} set-cookie={hdrs.get('set-cookie')!r}",
        )

    # --- failed request ---
    failed = wait_until(lambda: next((e for e in entries.values() if "failed" in e), None), timeout=6.0)
    checks.check(
        "traffic: failed request emits phase=failed with net::ERR_*",
        failed is not None and str(failed.get("failed", "")).startswith("net::ERR_"),
        str(failed) if failed else "no failed entry",
    )


def phase_external(checks: Checks, tmp: Path, base_url: str) -> None:
    print("== phase 2: attach to an external Chromium via cdp_url ==")
    index_url = base_url + "/index.html"
    shots = tmp / "shots"
    ext_profile = tmp / "profile-external"
    ext_profile.mkdir(parents=True, exist_ok=True)
    try:
        exe, _source = find_chromium()
    except Exception as exc:
        checks.skip("external cdp_url attach", f"chromium not found: {exc}")
        return
    ext = launch_chromium(exe, str(ext_profile), headless=True, window_size=(1280, 800))
    ext_chrome.append(ext)
    client = SidecarClient(sys.executable, str(tmp))
    _clients.append(client)
    try:
        start = client.request(
            "start",
            {
                "headless": True,
                "cdp_url": ext.cdp_url,
                "user_data_dir": None,
                "screenshot_dir": str(shots),
                "capture_traffic": True,
                "window_size": [1280, 800],
            },
            timeout=120,
        )
        checks.check(
            "external: start attaches without launching (pid null, cdp_url echoed)",
            start.get("already_running") is False and start.get("pid") is None and start.get("cdp_url") == ext.cdp_url,
            str(start),
        )
        res = client.request("act", {"action": "navigate", "url": index_url})
        checks.check(
            "external: navigate + state work on attached Chrome",
            res.get("ok") is True
            and res.get("title") == "0xSY Smoke Test"
            and bool(re.search(r"\[\d+\]<", res.get("state_text") or "")),
            str(res)[:200],
        )
        doc = wait_until(
            lambda: find_complete(client.traffic, lambda u: u.split("?")[0].endswith("/index.html"), method="GET", status=200, resource_type="Document"),
            timeout=8.0,
        )
        checks.check(
            "external: traffic capture works on attached Chrome (Document HTML body)",
            doc is not None and "<h1>0xSY Browser Smoke Test</h1>" in ((doc.get("response") or {}).get("body") or ""),
            "no matching traffic entry",
        )
        stop = client.request("stop", {}, timeout=30)
        checks.check("external: stop -> ok:true", stop.get("ok") is True, str(stop))
        checks.check(
            "external: Chrome still alive after sidecar stop",
            ext.proc.poll() is None and wait_until(lambda: port_open(ext.port), timeout=3.0),
            f"chrome rc={ext.proc.poll()}",
        )
        client.close_stdin()
        code = client.wait_exit(timeout=15)
        checks.check("external: sidecar exits with code 0", code == 0, f"exit={code}")
        checks.check("external: stdout carried only protocol JSON lines", not client.bad_lines, "; ".join(client.bad_lines[:3]))
    finally:
        client.kill()


_clients: list[SidecarClient] = []
ext_chrome: list = []


def rmtree_robust(path) -> None:
    if sys.platform != "win32":
        shutil.rmtree(path, ignore_errors=True)
        return
    import stat

    def _on_error(func, target, _exc):
        try:
            os.chmod(target, stat.S_IWRITE)
            func(target)
        except Exception:
            pass

    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        shutil.rmtree(path, ignore_errors=False, onerror=_on_error)
        if not Path(path).exists():
            return
        time.sleep(0.2)
    shutil.rmtree(path, ignore_errors=True)


def main() -> int:
    checks = Checks()
    tmp = Path(tempfile.mkdtemp(prefix="oxsy-smoke-"))
    srv, base_url = start_test_server()
    try:
        phase_local(checks, tmp, base_url)
        phase_external(checks, tmp, base_url)
    except Exception as exc:
        import traceback

        traceback.print_exc()
        checks.failed += 1
        checks.failures.append(f"unexpected exception: {exc}")
        for client in _clients:
            if client.stderr_lines:
                print("---- sidecar stderr (tail) ----")
                for line in client.stderr_lines[-25:]:
                    print("  " + line)
    finally:
        for client in _clients:
            client.kill()
        for ext in ext_chrome:
            try:
                terminate_process(ext.proc)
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
