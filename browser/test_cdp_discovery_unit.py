#!/usr/bin/env python3
"""Unit tests for hardened external CDP discovery (no Chromium required).

External ``http(s)://`` cdp_url discovery must not follow redirects, must cap the
discovery body at 64 KiB, and must only accept a ``webSocketDebuggerUrl`` whose
authority matches the discovery URL (and ``wss://`` when discovery is ``https://``).
"""

from __future__ import annotations

import json
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from oxsy_browser.server import RpcError, Sidecar, _validate_discovered_ws_url  # noqa: E402


class _DiscoveryHandler(BaseHTTPRequestHandler):
    server_version = "TestCDP/1.0"

    def log_message(self, fmt: str, *args) -> None:  # silence test logs
        pass

    def do_GET(self) -> None:
        spec = self.server.routes.get(self.path)  # type: ignore[attr-defined]
        self.server.hits[self.path] = self.server.hits.get(self.path, 0) + 1  # type: ignore[attr-defined]
        if spec is None:
            self.send_response(404)
            self.end_headers()
            return
        status, body, extra_headers = spec
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        for k, v in extra_headers.items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)


class _Server(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self) -> None:
        super().__init__(("127.0.0.1", 0), _DiscoveryHandler)
        self.routes: dict[str, tuple[int, bytes, dict[str, str]]] = {}
        self.hits: dict[str, int] = {}
        self.thread = threading.Thread(target=self.serve_forever, daemon=True)

    @property
    def base(self) -> str:
        return f"http://127.0.0.1:{self.server_address[1]}"

    def set_json(self, path: str, payload, status: int = 200, headers: dict[str, str] | None = None) -> None:
        body = payload if isinstance(payload, bytes) else json.dumps(payload).encode("utf-8")
        self.routes[path] = (status, body, headers or {})

    def __enter__(self) -> "_Server":
        self.thread.start()
        return self

    def __exit__(self, *exc) -> None:
        self.shutdown()
        self.server_close()
        self.thread.join(timeout=3)


class CdpUrlSyntaxTests(unittest.TestCase):
    def test_direct_ws_urls_pass_through(self) -> None:
        for url in (
            "ws://127.0.0.1:9222/devtools/browser/abc",
            "wss://cdp.example.com/devtools/browser/abc?token=xyz",
            "ws://[::1]:9222/devtools/browser/abc",
        ):
            self.assertEqual(Sidecar._resolve_external_cdp(url), (url, url))

    def test_rejects_invalid_cdp_urls(self) -> None:
        bad = [
            "",
            "   ",
            "file:///etc/passwd",
            "ftp://127.0.0.1/x",
            "javascript:alert(1)",
            "127.0.0.1:9222",
            "http://",
            "http://user:pw@127.0.0.1:9222",
            "http://user@127.0.0.1:9222",
            "http://127.0.0.1:0",
            "http://127.0.0.1:70000",
            "http://127.0.0.1:9222/#frag",
            "http://127.0.0.1:9222/has space",
            "http://127.0.0.1:9222/has\\backslash",
            "ws://user:pw@127.0.0.1:9222/devtools/browser/x",
        ]
        for url in bad:
            with self.subTest(url=url), self.assertRaises(RpcError) as ctx:
                Sidecar._resolve_external_cdp(url)
            self.assertIn("invalid cdp_url", str(ctx.exception))


class ExternalDiscoveryHttpTests(unittest.TestCase):
    def test_valid_discovery_returns_ws_url(self) -> None:
        with _Server() as srv:
            expected = f"ws://127.0.0.1:{srv.server_address[1]}/devtools/browser/abc"
            srv.set_json("/json/version", {"Browser": "Chrome/141", "webSocketDebuggerUrl": expected})
            base, ws_url = Sidecar._resolve_external_cdp(srv.base + "/")
            self.assertEqual(base, srv.base)
            self.assertEqual(ws_url, expected)
            self.assertEqual(srv.hits.get("/json/version"), 1)

    def test_redirect_is_not_followed(self) -> None:
        with _Server() as srv:
            port = srv.server_address[1]
            srv.set_json(
                "/json/version",
                b"",
                status=302,
                headers={"Location": f"{srv.base}/json/real"},
            )
            srv.set_json("/json/real", {"webSocketDebuggerUrl": f"ws://127.0.0.1:{port}/devtools/browser/real"})
            with self.assertRaises(RpcError) as ctx:
                Sidecar._resolve_external_cdp(srv.base)
            self.assertIn("cannot reach external CDP endpoint", str(ctx.exception))
            self.assertEqual(srv.hits.get("/json/version"), 1)
            self.assertEqual(srv.hits.get("/json/real", 0), 0, "redirect target must never be requested")

    def test_oversized_discovery_body_rejected(self) -> None:
        with _Server() as srv:
            srv.set_json("/json/version", {"pad": "x" * 70_000})
            with self.assertRaises(RpcError) as ctx:
                Sidecar._resolve_external_cdp(srv.base)
            self.assertIn("cannot reach external CDP endpoint", str(ctx.exception))
            self.assertIn("65536", str(ctx.exception))

    def test_non_object_json_rejected(self) -> None:
        with _Server() as srv:
            srv.set_json("/json/version", [1, 2, 3])
            with self.assertRaises(RpcError):
                Sidecar._resolve_external_cdp(srv.base)

    def test_cross_authority_ws_url_rejected(self) -> None:
        with _Server() as srv:
            port = srv.server_address[1]
            for evil in (
                "ws://evil.example:9222/devtools/browser/x",
                f"ws://127.0.0.1:{port + 1}/devtools/browser/x",
                "ws://attacker:pw@127.0.0.1:" + str(port) + "/devtools/browser/x",
                f"ws://127.0.0.1:{port}@evil.example/devtools/browser/x",
            ):
                with self.subTest(evil=evil):
                    srv.set_json("/json/version", {"webSocketDebuggerUrl": evil})
                    with self.assertRaises(RpcError):
                        Sidecar._resolve_external_cdp(srv.base)

    def test_missing_or_non_string_ws_url(self) -> None:
        with _Server() as srv:
            for payload in ({"Browser": "Chrome"}, {"webSocketDebuggerUrl": None}, {"webSocketDebuggerUrl": ""}):
                srv.set_json("/json/version", payload)
                base, ws_url = Sidecar._resolve_external_cdp(srv.base)
                self.assertEqual(base, srv.base)
                self.assertIsNone(ws_url)
            srv.set_json("/json/version", {"webSocketDebuggerUrl": 12345})
            with self.assertRaises(RpcError):
                Sidecar._resolve_external_cdp(srv.base)


class HttpsDiscoveryRuleTests(unittest.TestCase):
    def test_https_requires_wss_and_same_authority(self) -> None:
        base = "https://cdp.example.com:8443"
        good = "wss://cdp.example.com:8443/devtools/browser/x"
        self.assertEqual(_validate_discovered_ws_url(base, good), good)
        with self.assertRaises(RpcError):
            _validate_discovered_ws_url(base, "ws://cdp.example.com:8443/devtools/browser/x")
        with self.assertRaises(RpcError):
            _validate_discovered_ws_url(base, "wss://other.example.com:8443/devtools/browser/x")

    def test_default_port_equivalence(self) -> None:
        self.assertEqual(
            _validate_discovered_ws_url("http://cdp.example.com", "ws://cdp.example.com:80/devtools/browser/x"),
            "ws://cdp.example.com:80/devtools/browser/x",
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
