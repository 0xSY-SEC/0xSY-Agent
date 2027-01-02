"""Real-Chromium integration tests for WebSocket policy enforcement.

Run explicitly (not part of the fast ``test_*_unit.py`` suite):

    cd browser && .venv/bin/python -m unittest test_ws_guard_integration -v

Only local loopback HTTP/WebSocket test servers are used. Two modes are covered:

* self-launched Chromium (the sidecar's SOCKS5 policy proxy blocks out-of-scope WS/HTTP),
* external ``cdp_url`` Chromium (the injected page guard validates WS via CDP binding,
  fail-closed when the binding is missing).
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from oxsy_browser.chrome import find_chromium

BROWSER_DIR = Path(__file__).resolve().parent


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


class _EchoWebSocketServer:
    """Tiny local WebSocket echo server (text frames only) that counts TCP connections."""

    def __init__(self, host: str, port: int):
        self.connections = 0
        self.frames: list[str] = []
        self.stop = False
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind((host, port))
        self._sock.listen(16)
        self._sock.settimeout(0.2)
        threading.Thread(target=self._accept_loop, daemon=True).start()

    def _accept_loop(self) -> None:
        while not self.stop:
            try:
                conn, _addr = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            self.connections += 1
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn: socket.socket) -> None:
        try:
            data = b""
            while b"\r\n\r\n" not in data:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                data += chunk
            key = ""
            for line in data.decode("latin1").split("\r\n"):
                if line.lower().startswith("sec-websocket-key:"):
                    key = line.split(":", 1)[1].strip()
            accept = base64.b64encode(
                hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()
            ).decode()
            conn.sendall(
                (
                    "HTTP/1.1 101 Switching Protocols\r\n"
                    "Upgrade: websocket\r\nConnection: Upgrade\r\n"
                    f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
                ).encode()
            )
            while not self.stop:
                header = conn.recv(2)
                if len(header) < 2:
                    break
                opcode = header[0] & 0x0F
                length = header[1] & 0x7F
                if length == 126:
                    length = struct.unpack("!H", conn.recv(2))[0]
                elif length == 127:
                    length = struct.unpack("!Q", conn.recv(8))[0]
                mask = conn.recv(4) if header[1] & 0x80 else b""
                payload = b""
                while len(payload) < length:
                    chunk = conn.recv(length - len(payload))
                    if not chunk:
                        break
                    payload += chunk
                if mask:
                    payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
                if opcode == 8:
                    break
                if opcode == 1:
                    text = payload.decode("utf-8", "replace")
                    self.frames.append(text)
                    reply = ("echo:" + text).encode()
                    if len(reply) < 126:
                        conn.sendall(bytes([0x81, len(reply)]) + reply)
                    else:
                        conn.sendall(bytes([0x81, 126]) + struct.pack("!H", len(reply)) + reply)
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except Exception:
                pass

    def close(self) -> None:
        self.stop = True
        try:
            self._sock.close()
        except Exception:
            pass


def _make_page_handler():
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def do_GET(self):
            if self.path.startswith("/health"):
                body = b"ok"
                content_type = "text/plain"
            elif self.path == "/page":
                body = (
                    "<!doctype html><meta charset=utf-8><script>\n"
                    "window.startWS = (url, send) => new Promise((resolve) => {\n"
                    "  let opened = false, done = false;\n"
                    "  const finish = (v) => { if (!done) { done = true; resolve(v); } };\n"
                    "  try {\n"
                    "    const ws = new WebSocket(url);\n"
                    "    ws.onopen = () => { opened = true; ws.send(send); };\n"
                    "    ws.onmessage = (e) => { finish('msg:' + e.data); try { ws.close(); } catch (e) {} };\n"
                    "    ws.onerror = () => { if (!opened) finish('error'); };\n"
                    "    ws.onclose = (e) => { if (!opened) finish('closed:' + e.code); };\n"
                    "    setTimeout(() => finish('timeout'), 4000);\n"
                    "  } catch (e) { finish('throw:' + e.name); }\n"
                    "});\n"
                    "</script><body>page</body>"
                ).encode()
                content_type = "text/html"
            else:
                body = b"not found"
                content_type = "text/plain"
            self.send_response(200 if body != b"not found" else 404)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    return Handler


class _SidecarClient:
    def __init__(self, env: dict[str, str], cwd: Path):
        self.proc = subprocess.Popen(
            [sys.executable, "-m", "oxsy_browser"],
            cwd=str(cwd),
            env=env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )
        self._responses: dict[int, dict] = {}
        self.notifications: list[dict] = []
        self.stderr_lines: list[str] = []
        self._cv = threading.Condition()
        self._next_id = 0
        threading.Thread(target=self._read_stdout, daemon=True).start()
        threading.Thread(target=self._read_stderr, daemon=True).start()

    def _read_stdout(self) -> None:
        for line in self.proc.stdout:
            try:
                message = json.loads(line)
            except Exception:
                continue
            with self._cv:
                if "id" in message:
                    self._responses[message["id"]] = message
                else:
                    self.notifications.append(message)
                self._cv.notify_all()

    def _read_stderr(self) -> None:
        for line in self.proc.stderr:
            self.stderr_lines.append(line.rstrip("\n"))

    def call(self, method: str, params: dict | None = None, timeout: float = 120.0):
        self._next_id += 1
        request_id = self._next_id
        assert self.proc.stdin is not None
        self.proc.stdin.write(
            json.dumps({"id": request_id, "method": method, "params": params or {}}) + "\n"
        )
        self.proc.stdin.flush()
        deadline = time.time() + timeout
        with self._cv:
            while request_id not in self._responses and time.time() < deadline:
                self._cv.wait(0.2)
            if request_id not in self._responses:
                raise TimeoutError(f"{method} timed out; stderr tail: {self.stderr_lines[-10:]}")
            response = self._responses.pop(request_id)
        if "error" in response:
            raise RuntimeError(response["error"].get("message") or "RPC error")
        return response.get("result")

    def wait_for_ws_frames(self, needle: str, timeout: float = 5.0) -> list[dict]:
        deadline = time.time() + timeout
        while time.time() < deadline:
            with self._cv:
                frames = [
                    n["params"]
                    for n in self.notifications
                    if n.get("method") == "traffic_ws"
                    and n.get("params", {}).get("data") == needle
                ]
            if frames:
                return frames
            time.sleep(0.05)
        return []

    def stop(self, timeout: float = 15.0) -> None:
        try:
            self.call("stop", {}, timeout=timeout)
        except Exception:
            pass
        try:
            self.proc.terminate()
            self.proc.wait(timeout=5)
        except Exception:
            try:
                self.proc.kill()
                self.proc.wait(timeout=2)
            except Exception:
                pass
        for pipe in (self.proc.stdin, self.proc.stdout, self.proc.stderr):
            try:
                if pipe is not None:
                    pipe.close()
            except Exception:
                pass


class WebSocketGuardIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        try:
            cls.chrome, _source = find_chromium()
        except Exception as exc:
            raise unittest.SkipTest(f"Chromium unavailable: {exc}")

    def _start_servers(self):
        http_port = _free_port()
        ws_allowed_port = _free_port()
        ws_blocked_port = _free_port()
        # HTML page is served from HTTP_PORT; allowed WS is a different port that must be
        # explicitly listed in scope.ports, blocked WS uses another port.
        handler = _make_page_handler()
        httpd = ThreadingHTTPServer(("127.0.0.1", http_port), handler)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        ws_allowed = _EchoWebSocketServer("127.0.0.1", ws_allowed_port)
        ws_blocked = _EchoWebSocketServer("127.0.0.1", ws_blocked_port)
        blocked_http_port = _free_port()
        blocked_hits: list[str] = []

        class BlockedHandler(BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass

            def do_GET(self):
                blocked_hits.append(self.path)
                body = b"data: hi\n\n" if self.path.startswith("/events") else b"ok"
                ctype = "text/event-stream" if self.path.startswith("/events") else "text/plain"
                self.send_response(200)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        blocked_httpd = ThreadingHTTPServer(("127.0.0.1", blocked_http_port), BlockedHandler)
        threading.Thread(target=blocked_httpd.serve_forever, daemon=True).start()
        return (
            httpd,
            http_port,
            ws_allowed,
            ws_allowed_port,
            ws_blocked,
            ws_blocked_port,
            blocked_httpd,
            blocked_http_port,
            blocked_hits,
        )

    def _env(self, root: str) -> dict[str, str]:
        env = dict(os.environ)
        home = os.path.join(root, "home")
        tmp = os.path.join(root, "tmp")
        os.makedirs(home, exist_ok=True)
        os.makedirs(tmp, exist_ok=True)
        env.update(
            {
                "HOME": home,
                "OXSY_HOME": home,
                "TMPDIR": tmp,
                "OXSY_CHROME_PATH": self.chrome,
                "PYTHONUNBUFFERED": "1",
            }
        )
        return env

    def _assert_policy_flow(
        self,
        client: _SidecarClient,
        http_port: int,
        ws_allowed,
        ws_allowed_port: int,
        ws_blocked,
        ws_blocked_port: int,
        blocked_http_port: int,
        blocked_hits: list[str],
    ) -> None:
        # Page itself is in scope (127.0.0.1 + allowed port).
        nav = client.call(
            "act",
            {
                "action": "navigate",
                "url": f"http://127.0.0.1:{http_port}/page",
                "with_state": False,
            },
            timeout=60,
        )
        self.assertEqual(nav["url"], f"http://127.0.0.1:{http_port}/page")

        # 1) Out-of-scope WebSocket (same host, port not in scope.ports) must never connect.
        out = client.call(
            "act",
            {
                "action": "evaluate_js",
                "script": f"startWS('ws://127.0.0.1:{ws_blocked_port}/ws', 'blocked-hello')",
                "with_state": False,
            },
            timeout=30,
        )
        result = json.loads(out["message"])
        self.assertNotEqual(result, "msg:echo:blocked-hello", result)
        self.assertTrue(
            result in ("error", "closed:1006", "timeout") or result.startswith("throw:"),
            result,
        )
        time.sleep(0.3)
        self.assertEqual(ws_blocked.connections, 0, "out-of-scope WebSocket reached target")
        deadline = time.time() + 3.0
        expected_log = (
            f"blocked HTTP request by URL policy at CDP Fetch level: "
            f"ws://127.0.0.1:{ws_blocked_port}/ws"
        )
        while time.time() < deadline and not any(expected_log in l for l in client.stderr_lines):
            time.sleep(0.05)
        self.assertTrue(
            any(expected_log in line for line in client.stderr_lines),
            client.stderr_lines[-20:],
        )

        # 2) In-scope WebSocket works and its frames are captured as traffic_ws.
        ok = client.call(
            "act",
            {
                "action": "evaluate_js",
                "script": f"startWS('ws://127.0.0.1:{ws_allowed_port}/ws', 'hello')",
                "with_state": False,
            },
            timeout=30,
        )
        self.assertEqual(json.loads(ok["message"]), "msg:echo:hello")
        self.assertEqual(ws_allowed.connections, 1)
        sent = client.wait_for_ws_frames("hello")
        received = client.wait_for_ws_frames("echo:hello")
        self.assertTrue(sent and received, "allowed WebSocket frames were not captured")
        self.assertTrue(
            any(f.get("direction") == "sent" and f.get("url", "").startswith(f"ws://127.0.0.1:{ws_allowed_port}/") for f in sent)
        )
        self.assertTrue(any(f.get("direction") == "received" for f in received))

        # 3) Other long-lived HTTP streams (streaming fetch / EventSource) are HTTP requests
        # covered by the same Fetch/proxy gate and must not reach an out-of-scope port.
        streams = client.call(
            "act",
            {
                "action": "evaluate_js",
                "script": (
                    "Promise.all(["
                    "fetch('http://127.0.0.1:%d/stream').then(()=> 'ok').catch(()=> 'blocked'),"
                    "new Promise((res)=>{try{const es=new EventSource('http://127.0.0.1:%d/events');"
                    "es.onopen=()=>res('opened');es.onerror=()=>res('blocked');"
                    "setTimeout(()=>res('timeout'),2500);}catch(e){res('throw')}})"
                    "]).then(a=>JSON.stringify(a))"
                )
                % (blocked_http_port, blocked_http_port),
                "with_state": False,
            },
            timeout=30,
        )
        self.assertEqual(json.loads(json.loads(streams["message"])), ["blocked", "blocked"])
        time.sleep(0.2)
        self.assertEqual(blocked_hits, [], "out-of-scope HTTP/EventSource request reached target")

        # 4) Media transports that bypass the TCP proxy are refused while policy is active.
        media = client.call(
            "act",
            {
                "action": "evaluate_js",
                "script": (
                    "JSON.stringify({"
                    "rtc:(()=>{try{new RTCPeerConnection();return 'created'}catch(e){return e.name}})(),"
                    "wt:(()=>{try{if(typeof WebTransport!=='function')return 'absent';"
                    "new WebTransport('https://127.0.0.1:1/x');return 'created'}catch(e){return e.name}})()"
                    "})"
                ),
                "with_state": False,
            },
            timeout=30,
        )
        media_result = json.loads(json.loads(media["message"]))
        self.assertEqual(media_result.get("rtc"), "SecurityError")
        self.assertIn(media_result.get("wt"), ("SecurityError", "absent"))

    def test_self_launched_chromium_blocks_out_of_scope_websocket(self) -> None:
        root = tempfile.mkdtemp(prefix="oxsy-ws-int-")
        (
            httpd,
            http_port,
            ws_allowed,
            ws_allowed_port,
            ws_blocked,
            ws_blocked_port,
            blocked_httpd,
            blocked_http_port,
            blocked_hits,
        ) = self._start_servers()
        client = _SidecarClient(self._env(root), BROWSER_DIR)
        try:
            start = client.call(
                "start",
                {
                    "headless": True,
                    "capture_traffic": True,
                    "block_private": False,
                    "scope": {
                        "ips": ["127.0.0.1"],
                        "ports": [http_port, ws_allowed_port],
                    },
                    "screenshot_dir": os.path.join(root, "shots"),
                    "profiles_root": os.path.join(root, "profiles"),
                },
                timeout=180,
            )
            self.assertTrue(start.get("cdp_url"))
            self._assert_policy_flow(
                client,
                http_port,
                ws_allowed,
                ws_allowed_port,
                ws_blocked,
                ws_blocked_port,
                blocked_http_port,
                blocked_hits,
            )
        finally:
            client.stop()
            httpd.shutdown()
            httpd.server_close()
            blocked_httpd.shutdown()
            blocked_httpd.server_close()
            ws_allowed.close()
            ws_blocked.close()
            shutil.rmtree(root, ignore_errors=True)

    def test_external_cdp_chromium_rejected_when_scope_enforced(self) -> None:
        root = tempfile.mkdtemp(prefix="oxsy-ws-ext-")
        (
            httpd,
            http_port,
            ws_allowed,
            ws_allowed_port,
            ws_blocked,
            ws_blocked_port,
            blocked_httpd,
            blocked_http_port,
            blocked_hits,
        ) = self._start_servers()
        cdp_port = _free_port()
        profile = os.path.join(root, "external-profile")
        chrome = subprocess.Popen(
            [
                self.chrome,
                f"--remote-debugging-port={cdp_port}",
                f"--user-data-dir={profile}",
                "--headless=new",
                "--no-sandbox",
                "--disable-dev-shm-usage",
                "--disable-gpu",
                "--no-first-run",
                "--no-default-browser-check",
                "--disable-background-networking",
                "--disable-component-update",
                "--disable-sync",
                "--disable-default-apps",
                "about:blank",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        client = _SidecarClient(self._env(root), BROWSER_DIR)
        try:
            import urllib.request

            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            deadline = time.time() + 15
            ready = False
            while time.time() < deadline:
                try:
                    with opener.open(
                        f"http://127.0.0.1:{cdp_port}/json/version", timeout=1
                    ) as resp:
                        if resp.status == 200:
                            ready = True
                            break
                except Exception:
                    time.sleep(0.1)
            self.assertTrue(ready, "external Chromium CDP did not come up")
            # External CDP cannot be routed through the sidecar's SOCKS policy proxy nor have
            # its DNS pinned, so an enforced scope / block_private requires fail-closed refusal.
            with self.assertRaises(RuntimeError) as ctx:
                client.call(
                    "start",
                    {
                        "cdp_url": f"http://127.0.0.1:{cdp_port}",
                        "headless": True,
                        "capture_traffic": True,
                        "block_private": False,
                        "scope": {
                            "ips": ["127.0.0.1"],
                            "ports": [http_port, ws_allowed_port],
                        },
                        "screenshot_dir": os.path.join(root, "shots"),
                    },
                    timeout=120,
                )
            self.assertIn("external cdp_url is not supported", str(ctx.exception))
        finally:
            client.stop()
            try:
                chrome.kill()
                chrome.wait(timeout=5)
            except Exception:
                pass
            httpd.shutdown()
            httpd.server_close()
            blocked_httpd.shutdown()
            blocked_httpd.server_close()
            ws_allowed.close()
            ws_blocked.close()
            shutil.rmtree(root, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
