"""Unit tests for the WebSocket/connection policy guard (``netguard.py`` / ``pageguard.py``).

Covers the raw target validation used by the SOCKS5 policy proxy, the proxy protocol itself
(allow/deny/BIND/UDP), and the CDP page-guard bindings/log format in ``TrafficCapture``.
All connections stay on loopback test servers; no external hosts are contacted.
"""

from __future__ import annotations

import asyncio
import json
import logging
import socket
import struct
import unittest
from unittest import mock

from oxsy_browser.netguard import SocksPolicyProxy
from oxsy_browser.pageguard import page_guard_script
from oxsy_browser.security import DomainPolicy, ScopePolicy, UrlBlockedError
from oxsy_browser.traffic import TrafficCapture


async def _echo_server():
    connections = 0

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        nonlocal connections
        connections += 1
        try:
            while True:
                chunk = await reader.read(4096)
                if not chunk:
                    break
                writer.write(chunk)
                await writer.drain()
        except (ConnectionError, asyncio.CancelledError):
            pass
        finally:
            writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    port = int(server.sockets[0].getsockname()[1])
    return server, port, lambda: connections


async def _socks_handshake(reader, writer) -> None:
    writer.write(b"\x05\x01\x00")
    await writer.drain()
    reply = await reader.readexactly(2)
    assert reply == b"\x05\x00", reply


async def _socks_connect(proxy_port: int, host: str, port: int):
    reader, writer = await asyncio.open_connection("127.0.0.1", proxy_port)
    await _socks_handshake(reader, writer)
    try:
        packed_host = socket.inet_aton(host)
        addr = b"\x01" + packed_host
    except OSError:
        raw = host.encode("idna")
        addr = b"\x03" + bytes([len(raw)]) + raw
    writer.write(b"\x05\x01\x00" + addr + struct.pack("!H", port))
    await writer.drain()
    reply = await reader.readexactly(10)
    return reader, writer, reply


class ValidateConnectTargetTests(unittest.TestCase):
    def test_ws_url_scope_allow_and_deny(self) -> None:
        policy = DomainPolicy(
            block_private=True,
            allow_domains=["127.0.0.1"],
            scope={"ips": ["127.0.0.1"], "ports": [9000]},
        )
        self.assertEqual(
            asyncio.run(
                policy.validate_connect_target(
                    "127.0.0.1", 9000, ws_url="ws://127.0.0.1:9000/ws"
                )
            ),
            ["127.0.0.1"],
        )
        with self.assertRaises(UrlBlockedError) as ctx:
            asyncio.run(
                policy.validate_connect_target(
                    "127.0.0.2", 9000, ws_url="ws://127.0.0.2:9000/ws"
                )
            )
        self.assertIn("out of scope", str(ctx.exception))
        with self.assertRaises(UrlBlockedError):
            asyncio.run(
                policy.validate_connect_target(
                    "127.0.0.1", 9001, ws_url="ws://127.0.0.1:9001/ws"
                )
            )

    def test_scope_ips_only_ws_allowed_and_denied(self) -> None:
        policy = DomainPolicy(
            block_private=False,
            scope={"ips": ["127.0.0.1"], "ports": [8080]},
        )
        self.assertEqual(
            asyncio.run(
                policy.validate_connect_target("127.0.0.1", 8080, ws_url="ws://127.0.0.1:8080/s")
            ),
            ["127.0.0.1"],
        )
        with self.assertRaises(UrlBlockedError) as ctx:
            asyncio.run(policy.validate_connect_target("127.0.0.2", 8080))
        self.assertIn("out of scope", str(ctx.exception))

    def test_path_scoped_allow_domains_uses_announced_url(self) -> None:
        policy = DomainPolicy(
            block_private=False,
            allow_metadata=True,
            allow_domains=["http://127.0.0.1:8000/allowed*"],
        )
        self.assertEqual(
            asyncio.run(
                policy.validate_connect_target(
                    "127.0.0.1", 8000, ws_url="http://127.0.0.1:8000/allowed/page"
                )
            ),
            ["127.0.0.1"],
        )
        with self.assertRaises(UrlBlockedError):
            asyncio.run(
                policy.validate_connect_target(
                    "127.0.0.1", 8000, ws_url="http://127.0.0.1:8000/denied"
                )
            )

    def test_hostname_dns_private_blocked_and_pinned(self) -> None:
        private_policy = DomainPolicy(
            block_private=True,
            scope={"domains": ["rebind.test"]},
        )
        with mock.patch("oxsy_browser.security._resolve_host", return_value=["127.0.0.1"]):
            with self.assertRaises(UrlBlockedError) as ctx:
                asyncio.run(private_policy.validate_connect_target("rebind.test", 80))
            self.assertIn("blocked private", str(ctx.exception))

        exact_policy = DomainPolicy(
            block_private=True,
            allow_domains=["rebind.test"],
            allow_metadata=True,
        )
        with mock.patch("oxsy_browser.security._resolve_host", return_value=["203.0.113.7"]):
            # Exact allow_domains exempts block_private; the proxy returns the pinned address.
            self.assertEqual(
                asyncio.run(exact_policy.validate_connect_target("rebind.test", 80)),
                ["203.0.113.7"],
            )

    def test_unknown_scheme_and_bad_targets_fail_closed(self) -> None:
        policy = DomainPolicy(block_private=False)
        for host, port in (("", 80), ("bad host", 80), ("a/b", 80), ("a@b", 80)):
            with self.assertRaises(UrlBlockedError, msg=f"{host}:{port}"):
                asyncio.run(policy.validate_connect_target(host, port))
        with self.assertRaises(UrlBlockedError):
            asyncio.run(policy.validate_connect_target("127.0.0.1", 0))


class SocksPolicyProxyTests(unittest.TestCase):
    def test_proxy_allows_in_scope_loopback_and_blocks_others(self) -> None:
        async def run():
            server, echo_port, accepted = await _echo_server()
            blocked: list[tuple[str, int, str]] = []

            async def on_blocked(host: str, port: int, reason: str) -> None:
                blocked.append((host, port, reason))

            proxy = SocksPolicyProxy(
                DomainPolicy(
                    block_private=False,
                    scope={"ips": ["127.0.0.1"], "ports": [echo_port]},
                ),
                on_blocked=on_blocked,
            )
            await proxy.start()
            try:
                # Allowed loopback target: SOCKS reply succeeds and bytes are tunneled.
                reader, writer, reply = await _socks_connect(proxy.port, "127.0.0.1", echo_port)
                self.assertEqual(reply[0:2], b"\x05\x00")
                writer.write(b"ping")
                await writer.drain()
                self.assertEqual(await asyncio.wait_for(reader.readexactly(4), timeout=2), b"ping")
                writer.close()
                self.assertEqual(accepted(), 1)
                self.assertEqual(blocked, [])

                # Out-of-scope host: rejected before any upstream socket is opened.
                reader2, writer2, reply2 = await _socks_connect(proxy.port, "127.0.0.2", echo_port)
                self.assertEqual(reply2[0:2], b"\x05\x02")
                writer2.close()
                self.assertEqual(accepted(), 1)
                self.assertEqual(len(blocked), 1)
                self.assertEqual(blocked[0][0], "127.0.0.2")
                self.assertIn("out of scope", blocked[0][2])
            finally:
                await proxy.stop()
                server.close()
                await server.wait_closed()

        asyncio.run(run())

    def test_proxy_rejects_port_outside_scope_and_bind_or_udp(self) -> None:
        async def run():
            server, echo_port, accepted = await _echo_server()
            blocked: list[tuple[str, int, str]] = []

            async def on_blocked(host: str, port: int, reason: str) -> None:
                blocked.append((host, port, reason))

            other_port = echo_port + 1 if echo_port < 65535 else echo_port - 1
            proxy = SocksPolicyProxy(
                DomainPolicy(
                    block_private=False,
                    scope={"ips": ["127.0.0.1"], "ports": [other_port]},
                ),
                on_blocked=on_blocked,
            )
            await proxy.start()
            try:
                _reader, writer, reply = await _socks_connect(proxy.port, "127.0.0.1", echo_port)
                self.assertEqual(reply[0:2], b"\x05\x02")
                writer.close()
                self.assertEqual(accepted(), 0)
                self.assertIn("not in allowed ports", blocked[0][2])

                # BIND / UDP ASSOCIATE commands are refused (no UDP tunnel can be opened).
                for command in (0x02, 0x03):
                    r2, w2 = await asyncio.open_connection("127.0.0.1", proxy.port)
                    await _socks_handshake(r2, w2)
                    w2.write(b"\x05" + bytes([command]) + b"\x00\x01\x7f\x00\x00\x01" + struct.pack("!H", 53))
                    await w2.drain()
                    resp = await asyncio.wait_for(r2.readexactly(10), timeout=2)
                    self.assertEqual(resp[0:2], b"\x05\x07")
                    w2.close()
            finally:
                await proxy.stop()
                server.close()
                await server.wait_closed()

        asyncio.run(run())


class TrafficCaptureGuardTests(unittest.TestCase):
    def test_proxy_block_logs_pending_ws_url_in_fetch_format(self) -> None:
        blocked_calls: list[tuple] = []
        capture = TrafficCapture(
            "ws://127.0.0.1:1/x",
            emit=lambda _p: None,
            policy=DomainPolicy(scope={"domains": ["good.test"]}),
            on_blocked=lambda tid, url, reason, rt: blocked_calls.append((tid, url, reason, rt)),
            ws_proxy_active=True,
        )
        capture._page_sessions.add("sess-1")
        capture._on_ws_created(
            "sess-1",
            {"requestId": "r1", "url": "ws://evil.test:9000/ws"},
        )
        with self.assertLogs("oxsy_browser.traffic", level="WARNING") as logs:
            asyncio.run(
                capture.record_proxy_block(
                    "evil.test", 9000, "out of scope: host `evil.test` (domain not in scope)"
                )
            )
        joined = "\n".join(logs.output)
        self.assertIn(
            "blocked HTTP request by URL policy at CDP Fetch level: "
            "ws://evil.test:9000/ws (out of scope: host `evil.test` (domain not in scope))",
            joined,
        )
        self.assertEqual(blocked_calls[-1][1], "ws://evil.test:9000/ws")
        self.assertEqual(blocked_calls[-1][3], "WebSocket")

    def test_external_ws_binding_blocks_and_allows_with_same_log_format(self) -> None:
        sent: list[tuple] = []
        blocked_calls: list[tuple] = []

        async def fake_send(method, params=None, session_id=None):
            sent.append((method, params or {}, session_id))
            return {}

        capture = TrafficCapture(
            "ws://127.0.0.1:1/x",
            emit=lambda _p: None,
            policy=DomainPolicy(
                block_private=False,
                scope={"ips": ["203.0.113.5"], "ports": [80, 443]},
            ),
            on_blocked=lambda tid, url, reason, rt: blocked_calls.append((tid, url, reason, rt)),
            ws_proxy_active=False,
        )
        capture._send = fake_send  # type: ignore[method-assign]
        capture._page_sessions.add("sess-1")
        capture._session_targets["sess-1"] = "target-1"

        async def run():
            await capture._on_binding_called(
                "sess-1",
                {
                    "name": "__oxsyWsCheck",
                    "payload": json.dumps({"id": "bad", "url": "ws://203.0.113.6:80/ws"}),
                },
            )
            await capture._on_binding_called(
                "sess-1",
                {
                    "name": "__oxsyWsCheck",
                    "payload": json.dumps({"id": "good", "url": "ws://203.0.113.5:80/ws"}),
                },
            )

        with self.assertLogs("oxsy_browser.traffic", level="WARNING") as logs:
            asyncio.run(run())
        joined = "\n".join(logs.output)
        self.assertIn(
            "blocked HTTP request by URL policy at CDP Fetch level: "
            "ws://203.0.113.6:80/ws (out of scope:",
            joined,
        )
        self.assertEqual(len(blocked_calls), 1)
        self.assertEqual(blocked_calls[0][3], "WebSocket")
        results = [p["expression"] for m, p, _sid in sent if m == "Runtime.evaluate"]
        self.assertEqual(len(results), 2)
        self.assertIn('"allowed": false', results[0])
        self.assertIn('"allowed": true', results[1])

    def test_guard_script_renders_without_placeholders(self) -> None:
        script = page_guard_script(guard_websocket=True, policy_active=True)
        self.assertIn("class OxsyWebSocket", script)
        self.assertIn("RTCPeerConnection", script)
        self.assertIn("WebTransport", script)
        self.assertNotIn("__OXSY_", script)
        media_only = page_guard_script(guard_websocket=False, policy_active=False)
        self.assertIn("class OxsyWebSocket", media_only)
        self.assertNotIn("__OXSY_", media_only)


if __name__ == "__main__":
    unittest.main()
