#!/usr/bin/env python3
"""Unit tests for the 2026-12-27 audit fixes in the browser sidecar.

Covers:
* P0-2: WHATWG/backslash URL parsing parity, new metadata ranges (100.64/10, fd00:ec2::/32),
  trailing dot hostnames, control chars, CDP Fetch request-level blocking.
* P1-5: short-secret redaction, base64/multipart body and binary WS frame secret redaction,
  sensitive header list.
* P1-17: explicit `share_tab` authorization, unshared tab_handle rejection, shared-handle
  switch_tab guard.
* P1-18: per-RPC total deadline (shared substep budget) + best-effort stopLoading.
* P2-37: view write / input require human takeover, owner-scoped view state, screencast frame
  target_id binding and stale-frame drop.
* P2-39: Linux /proc argv/exe/zombie matching helpers.
* P2-40: download frameId attribution + per-target subdirectory.
"""

from __future__ import annotations

import asyncio
import base64
import json
import sys
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from oxsy_browser.chrome import (  # noqa: E402
    _linux_argv_matches_profile,
    _pid_alive,
    _proc_state_from_stat,
)
from oxsy_browser.control import CdpControl  # noqa: E402
from oxsy_browser.security import (  # noqa: E402
    DomainPolicy,
    UrlBlockedError,
    is_metadata_ip,
    is_private_ip,
    sanitize_traffic_payload,
)
from oxsy_browser.server import (  # noqa: E402
    RpcError,
    Sidecar,
    _rpc_budget_for,
)
from oxsy_browser import server as server_module  # noqa: E402
from oxsy_browser.tabscope import Binding, TabScope, TabScopeError  # noqa: E402
from oxsy_browser.traffic import TrafficCapture  # noqa: E402


class UrlPolicyHardeningTests(unittest.TestCase):
    def test_backslash_and_control_chars_rejected(self) -> None:
        open_policy = DomainPolicy(block_private=False)
        for url in (
            "http://127.0.0.1\\@evil.com/",
            "http://169.254.169.254\\@evil.com/",
            "http://evil.com\\@allowed.com/",
            "http://example.com/path\\x",
        ):
            with self.assertRaises(UrlBlockedError, msg=url):
                open_policy.validate_sync(url)
        for url in ("http://example.com/\n", "http://example.com/\t", "http://exa\x00mple.com/"):
            with self.assertRaises(UrlBlockedError, msg=repr(url)):
                open_policy.validate_sync(url)
        allow = DomainPolicy(allow_domains=["allowed.com"], block_private=False)
        with self.assertRaises(UrlBlockedError):
            allow.validate_sync("http://evil.com\\@allowed.com/")
        self.assertEqual(allow.validate_sync("http://allowed.com/x"), "http://allowed.com/x")

    def test_new_metadata_ranges_and_trailing_dot(self) -> None:
        self.assertTrue(is_metadata_ip("100.100.100.200"))
        self.assertTrue(is_metadata_ip("100.64.0.1"))
        self.assertTrue(is_metadata_ip("fd00:ec2::254"))
        self.assertTrue(is_private_ip("100.64.1.1"))
        for block_private in (True, False):
            policy = DomainPolicy(block_private=block_private)
            for url in (
                "http://100.100.100.200/latest/meta-data/",
                "http://100.64.0.1/",
                "http://[fd00:ec2::254]/latest/meta-data/",
                "http://metadata.google.internal./x",
            ):
                with self.assertRaises(UrlBlockedError, msg=f"{block_private} {url}"):
                    policy.validate_sync(url)
        blocked_local = DomainPolicy(block_private=True)
        with self.assertRaises(UrlBlockedError):
            blocked_local.validate_sync("http://localhost./x")
        allow_meta = DomainPolicy(block_private=False, allow_metadata=True)
        self.assertEqual(allow_meta.validate_sync("http://100.100.100.200/"), "http://100.100.100.200/")
        self.assertEqual(allow_meta.validate_sync("http://[fd00:ec2::254]/"), "http://[fd00:ec2::254]/")
        # Even with allow_metadata, block_private still blocks CGNAT/private space.
        strict_meta = DomainPolicy(block_private=True, allow_metadata=True)
        with self.assertRaises(UrlBlockedError):
            strict_meta.validate_sync("http://100.100.100.200/")


class TrafficRedactionHardeningTests(unittest.TestCase):
    def test_short_secret_is_redacted(self) -> None:
        out = sanitize_traffic_payload(
            {
                "phase": "request",
                "request": {
                    "url": "http://a.test/?p=xy",
                    "headers": {"X-Trace": "a-xy-b"},
                    "body": "pin=xy",
                },
            },
            {"PIN": "xy"},
        )
        self.assertNotIn("xy", out["request"]["url"])
        self.assertEqual(out["request"]["headers"]["X-Trace"], "a-***-b")
        self.assertEqual(out["request"]["body"], "pin=***")
        # Single-character explicit secret is redacted as well, without corrupting structural
        # attribution/pairing fields (owner/tab_id/key/phase).
        out1 = sanitize_traffic_payload(
            {
                "key": "k-abc",
                "phase": "request",
                "owner": "alice",
                "tab_id": "target-a",
                "body": "key=Z!",
                "url": "http://a.test/?q=Z",
            },
            {"K": "Z"},
        )
        self.assertEqual(out1["body"], "key=***!")
        self.assertEqual(out1["url"], "http://a.test/?q=***")
        self.assertEqual(out1["owner"], "alice")
        self.assertEqual(out1["tab_id"], "target-a")
        self.assertEqual(out1["key"], "k-abc")
        self.assertEqual(out1["phase"], "request")

    def test_base64_and_multipart_body_secret_bytes_redacted(self) -> None:
        secret = "s3cr3t!"
        raw = (
            b"--B\r\nContent-Disposition: form-data; name=\"pw\"\r\n\r\n"
            + secret.encode()
            + b"\r\n--B--\r\n"
        )
        payload = {
            "phase": "request",
            "request": {
                "headers": {"Content-Type": "multipart/form-data; boundary=B"},
                "body": base64.b64encode(raw).decode("ascii"),
                "body_encoding": "base64",
                "body_bytes": len(raw),
            },
        }
        out = sanitize_traffic_payload(payload, {"PW": secret})
        self.assertEqual(out["request"]["body_encoding"], "base64")
        decoded = base64.b64decode(out["request"]["body"])
        self.assertNotIn(secret.encode(), decoded)
        self.assertIn(b"***", decoded)
        self.assertEqual(out["request"]["body_bytes"], len(decoded))

    def test_binary_ws_frame_and_sensitive_headers(self) -> None:
        raw = b"\x00\x01secret-ws\xff"
        payload = {
            "direction": "sent",
            "opcode": 2,
            "data": base64.b64encode(raw).decode("ascii"),
        }
        out = sanitize_traffic_payload(payload, {"WS": "secret-ws"})
        decoded = base64.b64decode(out["data"])
        self.assertNotIn(b"secret-ws", decoded)
        self.assertIn(b"***", decoded)
        headers = sanitize_traffic_payload(
            {
                "headers": {
                    "api-key": "raw-key",
                    "X-Access-Token": "tok",
                    "X-Other": "secret-ws",
                    "Accept": "application/json",
                }
            },
            {"WS": "secret-ws"},
        )["headers"]
        self.assertEqual(headers["api-key"], "***")
        self.assertEqual(headers["X-Access-Token"], "***")
        self.assertEqual(headers["X-Other"], "***")
        self.assertEqual(headers["Accept"], "application/json")

    def test_traffic_capture_sanitizes_before_emit(self) -> None:
        emitted: list[dict] = []
        capture = TrafficCapture(
            "ws://127.0.0.1:1/devtools/browser/x",
            emit=emitted.append,
            emit_ws=emitted.append,
            owner_lookup=lambda _tid: "alice",
            secrets={"S": "ab"},
        )
        capture._session_targets["s1"] = "target-1"
        capture._emit_attributed(
            "s1",
            "traffic",
            {
                "phase": "request",
                "request": {
                    "headers": {"X-Api-Key": "raw", "X-Access-Token": "tok"},
                    "body": base64.b64encode(b"password=ab").decode("ascii"),
                    "body_encoding": "base64",
                },
            },
        )
        capture._emit_attributed(
            "s1",
            "ws",
            {"direction": "sent", "opcode": 2, "data": base64.b64encode(b"bin-ab").decode("ascii")},
        )
        self.assertEqual(len(emitted), 2)
        req = emitted[0]["request"]
        self.assertEqual(req["headers"]["X-Api-Key"], "***")
        self.assertEqual(req["headers"]["X-Access-Token"], "***")
        self.assertNotIn(b"ab", base64.b64decode(req["body"]))
        self.assertNotIn(b"ab", base64.b64decode(emitted[1]["data"]))


class FetchInterceptionTests(unittest.IsolatedAsyncioTestCase):
    async def test_fetch_paused_blocks_metadata_and_continues_allowed(self) -> None:
        policy = DomainPolicy(block_private=False)
        capture = TrafficCapture(
            "ws://127.0.0.1:1/devtools/browser/x",
            emit=lambda _p: None,
            policy=policy,
        )
        sent: list[tuple] = []

        async def fake_send(method, params=None, session_id=None):
            sent.append((method, params, session_id))
            return {}

        capture._send = fake_send  # type: ignore[method-assign]
        await capture._handle_fetch_paused(
            "s1",
            {"requestId": "r1", "request": {"url": "http://169.254.169.254/latest/meta-data/"}},
        )
        self.assertEqual(sent[-1][0], "Fetch.failRequest")
        self.assertEqual(sent[-1][1]["errorReason"], "BlockedByClient")
        self.assertEqual(sent[-1][2], "s1")
        await capture._handle_fetch_paused(
            "s1", {"requestId": "r2", "request": {"url": "http://100.100.100.200/"}}
        )
        self.assertEqual(sent[-1][0], "Fetch.failRequest")
        await capture._handle_fetch_paused(
            "s1", {"requestId": "r3", "request": {"url": "http://127.0.0.1:9/ok"}}
        )
        self.assertEqual(sent[-1][0], "Fetch.continueRequest")
        self.assertEqual(sent[-1][1], {"requestId": "r3"})
        # Backslash URL is rejected/blocked even at the Fetch layer.
        await capture._handle_fetch_paused(
            "s1", {"requestId": "r4", "request": {"url": "http://127.0.0.1\\@evil.com/"}}
        )
        self.assertEqual(sent[-1][0], "Fetch.failRequest")

    async def test_blocked_document_navigation_is_reported(self) -> None:
        policy = DomainPolicy(block_private=True)
        blocked: list[tuple] = []
        capture = TrafficCapture(
            "ws://127.0.0.1:1/devtools/browser/x",
            emit=lambda _p: None,
            policy=policy,
            on_blocked=lambda *args: blocked.append(args),
        )
        capture._session_targets["s1"] = "target-1"

        async def fake_send(method, params=None, session_id=None):
            return {}

        capture._send = fake_send  # type: ignore[method-assign]
        await capture._handle_fetch_paused(
            "s1",
            {
                "requestId": "r1",
                "request": {"url": "http://169.254.169.254/latest/meta-data/"},
                "resourceType": "Document",
            },
        )
        self.assertEqual(len(blocked), 1)
        self.assertEqual(blocked[0][0], "target-1")
        self.assertEqual(blocked[0][1], "http://169.254.169.254/latest/meta-data/")
        self.assertEqual(blocked[0][3], "Document")


class _FakeCdpTarget:
    def __init__(self, pages: list[dict]):
        self._pages = pages

    async def getTargets(self):  # noqa: N802
        return {"targetInfos": self._pages}


class _FakeSession:
    def __init__(self, pages: list[dict], cached_tabs: list[SimpleNamespace] | None = None):
        self.agent_focus_target_id = pages[0]["targetId"] if pages else None
        self.cdp_client = SimpleNamespace(send=SimpleNamespace(Target=_FakeCdpTarget(pages)))
        self._cached_tabs = cached_tabs or []

    async def get_tabs(self):
        return self._cached_tabs


def _page(tid: str) -> dict:
    return {"targetId": tid, "type": "page", "url": f"http://{tid}.test/", "title": tid}


class TabHandleSharingTests(unittest.IsolatedAsyncioTestCase):
    async def test_explicit_share_tab_authorizes_and_switch_tab_guards_shared_handle(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            pages = [_page("t-a"), _page("t-b"), _page("t-s")]
            cached = [SimpleNamespace(target_id=p["targetId"], url=p["url"], title=p["title"]) for p in pages]
            scope = TabScope(
                session=_FakeSession(pages, cached),
                policy=DomainPolicy(block_private=False),
                control=None,
                screenshot_dir=Path(td),
                download_dir=Path(td),
                upload_root=Path(td),
            )
            scope._bindings = {
                "owner:alice": Binding(key="owner:alice", owner="alice", tab_handle=None, target_id="t-a"),
                "owner:bob": Binding(key="owner:bob", owner="bob", tab_handle=None, target_id="t-b"),
                "handle:shared": Binding(
                    key="handle:shared", owner="alice", tab_handle="shared", target_id="t-s"
                ),
            }
            scope._owner_targets = {"alice": {"t-a", "t-s"}, "bob": {"t-b"}}

            # Self-declared join via the handle string is rejected.
            with self.assertRaises(TabScopeError) as ctx:
                await scope.ensure_binding("bob", "shared")
            self.assertIn("share", str(ctx.exception).lower())
            # Not visible until explicitly granted.
            self.assertIsNone(await scope.find_binding("bob", "shared"))
            bob_tabs = await scope.tabs_list("bob", "shared")
            self.assertEqual([t["tab_id"] for t in bob_tabs], ["t-b"])
            bob_bindings = await scope.bindings("bob", "shared")
            self.assertFalse(any(b["key"] == "handle:shared" for b in bob_bindings))

            # Only the creator may share; non-creators are rejected.
            with self.assertRaises(TabScopeError):
                await scope.act(
                    "bob",
                    {"action": "share_tab", "tab_handle": "shared", "share_with": ["erin"]},
                )

            res = await scope.act(
                "alice",
                {"action": "share_tab", "tab_handle": "shared", "share_with": ["bob"]},
            )
            self.assertTrue(res["ok"])
            self.assertEqual(res["shared_with"], ["bob"])
            binding, created = await scope.ensure_binding("bob", "shared")
            self.assertFalse(created)
            self.assertEqual(binding.target_id, "t-s")
            bob_bindings = await scope.bindings("bob", "shared")
            self.assertTrue(any(b["key"] == "handle:shared" for b in bob_bindings))

            # switch_tab must not rewrite the shared handle's global target_id.
            bob_tabs = await scope.tabs_list("bob", "shared")
            self.assertEqual({t["tab_id"] for t in bob_tabs}, {"t-b", "t-s"})
            idx = next(i for i, t in enumerate(bob_tabs) if t["tab_id"] == "t-b")
            with self.assertRaises(TabScopeError) as ctx2:
                await scope.act(
                    "bob", {"action": "switch_tab", "index": idx, "tab_handle": "shared"}
                )
            self.assertIn("shared tab_handle", str(ctx2.exception).lower())
            self.assertEqual(scope._bindings["handle:shared"].target_id, "t-s")
            self.assertEqual(scope._bindings["handle:shared"].shared_owners, {"bob"})

    async def test_unshared_handle_switch_tab_still_retargets_owner_binding(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            pages = [_page("t-c"), _page("t-s")]
            cached = [SimpleNamespace(target_id=p["targetId"], url=p["url"], title=p["title"]) for p in pages]
            scope = TabScope(
                session=_FakeSession(pages, cached),
                policy=DomainPolicy(block_private=False),
                control=None,
                screenshot_dir=Path(td),
                download_dir=Path(td),
                upload_root=Path(td),
            )
            scope._bindings = {
                "handle:solo": Binding(
                    key="handle:solo", owner="carol", tab_handle="solo", target_id="t-s"
                ),
            }
            scope._owner_targets = {"carol": {"t-c", "t-s"}}
            scope._enforce_target_policy = mock.AsyncMock()  # type: ignore[method-assign]
            scope._with_state = mock.AsyncMock(return_value={"ok": True, "tab_id": "t-c"})  # type: ignore[method-assign]
            tabs = await scope.tabs_list("carol", "solo")
            idx = next(i for i, t in enumerate(tabs) if t["tab_id"] == "t-c")
            res = await scope.act("carol", {"action": "switch_tab", "index": idx, "tab_handle": "solo"})
            self.assertTrue(res["ok"])
            self.assertEqual(scope._bindings["handle:solo"].target_id, "t-c")


class SidecarDeadlineTests(unittest.IsolatedAsyncioTestCase):
    def test_budget_table(self) -> None:
        self.assertIsNone(_rpc_budget_for("start", {}))
        self.assertIsNone(_rpc_budget_for("stop", {}))
        self.assertEqual(_rpc_budget_for("view", {"action": "state"}), 2.0)
        self.assertEqual(_rpc_budget_for("view", {"action": "navigate"}), 20.0)
        self.assertEqual(_rpc_budget_for("act", {"action": "wait", "seconds": 2}), 17.0)
        self.assertEqual(_rpc_budget_for("act", {"action": "wait", "seconds": 9999}), 315.0)
        self.assertEqual(_rpc_budget_for("act", {"action": "download"}), 65.0)
        self.assertEqual(_rpc_budget_for("input", {}), 12.0)

    def test_remaining_timeout_clamps_to_rpc_deadline(self) -> None:
        token = server_module._RPC_DEADLINE.set(time.monotonic() + 0.25)
        try:
            self.assertLessEqual(server_module._remaining_timeout(15.0), 0.25)
            self.assertGreater(server_module._remaining_timeout(15.0), 0.0)
        finally:
            server_module._RPC_DEADLINE.reset(token)
        self.assertEqual(server_module._remaining_timeout(15.0), 15.0)
        token = server_module._RPC_DEADLINE.set(time.monotonic() - 1.0)
        try:
            with self.assertRaises(RpcError):
                server_module._remaining_timeout(1.0)
        finally:
            server_module._RPC_DEADLINE.reset(token)

    async def test_handle_deadline_returns_rpc_error_and_tries_stop_loading(self) -> None:
        sidecar = Sidecar(lambda _obj: None)
        stopped: list[bool] = []

        async def fake_stop():
            stopped.append(True)

        async def slow_dispatch(_method, _params):
            await asyncio.sleep(1.0)
            return {"ok": True}

        sidecar._best_effort_stop_loading = fake_stop  # type: ignore[method-assign]
        sidecar._dispatch = slow_dispatch  # type: ignore[method-assign]
        sidecar._rpc_budget = lambda _m, _p: 0.08  # type: ignore[method-assign]
        with self.assertRaises(RpcError) as ctx:
            await sidecar.handle("view", {"action": "navigate"})
        self.assertIn("timed out", str(ctx.exception))
        self.assertIn("deadline", str(ctx.exception))
        self.assertEqual(stopped, [True])

    async def test_view_substeps_share_total_budget(self) -> None:
        sidecar = Sidecar(lambda _obj: None)
        stopped: list[bool] = []

        async def fake_stop():
            stopped.append(True)

        class _SlowControl:
            screencast_active = False
            screencast_target = None

            async def page_navigate(self, _tid, _url):
                await asyncio.sleep(1.0)
                return {}

            async def _send(self, _method, _params=None, _session_id=None):
                return {}

            async def _send_on_target(self, _tid, _method, _params):
                return {}

        class _SlowEngine:
            started = True
            scope = None
            _session = None

            async def validate_target_url(self, url):
                return url

            def focus_target_id(self):
                return "t1"

            async def get_location(self):
                return {"url": "", "title": "", "tabs": []}

        sidecar._engine = _SlowEngine()
        sidecar._control = _SlowControl()
        sidecar._control_mode = "human"
        sidecar._best_effort_stop_loading = fake_stop  # type: ignore[method-assign]
        sidecar._rpc_budget = lambda _m, _p: 0.12  # type: ignore[method-assign]
        started = time.monotonic()
        with self.assertRaises(RpcError) as ctx:
            await sidecar.handle("view", {"action": "navigate", "url": "http://127.0.0.1:9/x"})
        elapsed = time.monotonic() - started
        self.assertIn("timed out", str(ctx.exception))
        self.assertLess(elapsed, 0.6, "substep timeout must be clamped to the shared RPC budget")


class ViewInputOwnerSecurityTests(unittest.IsolatedAsyncioTestCase):
    async def test_input_requires_human_mode(self) -> None:
        sidecar = Sidecar(lambda _obj: None)
        sidecar._control = object()
        sidecar._control_mode = "agent"
        with self.assertRaises(RpcError) as ctx:
            await sidecar._dispatch("input", {"kind": "text", "text": "x"})
        self.assertIn("human", str(ctx.exception).lower())

    async def test_view_write_requires_human_mode_but_state_allowed(self) -> None:
        class _Engine:
            started = True
            scope = None
            _session = None

            def focus_target_id(self):
                return None

            async def get_location(self):
                return {"url": "", "title": "", "tabs": []}

        class _Control:
            screencast_active = False
            screencast_target = None

            async def _send(self, _method, _params=None, _session_id=None):
                return {}

        sidecar = Sidecar(lambda _obj: None)
        sidecar._engine = _Engine()
        sidecar._control = _Control()
        sidecar._control_mode = "agent"
        with self.assertRaises(RpcError) as ctx:
            await sidecar._dispatch("view", {"action": "navigate", "url": "http://127.0.0.1:9/x"})
        self.assertIn("human", str(ctx.exception).lower())
        state = await sidecar._dispatch("view", {"action": "state"})
        self.assertTrue(state["ok"])

    async def test_view_state_filters_tabs_by_owner_and_denies_foreign_tab_id(self) -> None:
        pages = [_page("t-a"), _page("t-b")]
        session = _FakeSession(pages)

        class _Scope:
            async def ensure_binding(self, owner, tab_handle=None):
                return SimpleNamespace(target_id="t-a"), False

            def _visible_target_ids(self, owner, tab_handle=None):
                return {"t-a"} if owner == "alice" else {"t-b"}

            def _target_accessible(self, owner, target_id, tab_handle=None):
                return target_id in self._visible_target_ids(owner, tab_handle)

        class _Engine:
            started = True
            _session = session

            def __init__(self):
                self.scope = _Scope()

            def focus_target_id(self):
                return "t-a"

            async def get_location(self):
                return {"url": "http://t-a.test/", "title": "t-a", "tabs": []}

        class _Control:
            screencast_active = False
            screencast_target = None

            async def _send_on_target(self, _tid, method, _params):
                if method == "Page.getNavigationHistory":
                    return {"currentIndex": 0, "entries": [{"id": 1, "url": "http://t-a.test/"}]}
                return {}

        sidecar = Sidecar(lambda _obj: None)
        sidecar._engine = _Engine()
        sidecar._control = _Control()
        sidecar._control_mode = "human"
        view = await sidecar._dispatch(
            "view", {"action": "state", "owner": "alice", "tab_id": "t-b"}
        )
        # Foreign tab_id is not returned to alice; only alice's visible tab is listed.
        self.assertEqual([t["target_id"] for t in view["tabs"]], ["t-a"])
        self.assertEqual(view["url"], "http://t-a.test/")
        with self.assertRaises(RpcError):
            await sidecar._dispatch(
                "view", {"action": "activate_tab", "owner": "alice", "tab_id": "t-b"}
            )
        view_bob = await sidecar._dispatch("view", {"action": "state", "owner": "bob"})
        self.assertEqual([t["target_id"] for t in view_bob["tabs"]], ["t-b"])


class ScreencastFrameBindingTests(unittest.TestCase):
    def test_frames_drop_without_cast_session_and_carry_target_id(self) -> None:
        emitted: list[tuple] = []
        control = CdpControl("ws://127.0.0.1:1/x", notify=lambda m, p: emitted.append((m, p)))
        frame = {"data": "AAAA", "metadata": {"deviceWidth": 10, "deviceHeight": 20}}

        # No active cast session -> stale frames dropped.
        control._on_screencast_frame("s1", dict(frame))
        self.assertEqual(emitted, [])

        control._cast_session = "s1"
        control._cast_target = "t-1"
        control._on_screencast_frame("s1", dict(frame))
        self.assertEqual(len(emitted), 1)
        self.assertEqual(emitted[0][0], "screencast")
        self.assertEqual(emitted[0][1]["target_id"], "t-1")
        # Frames from another session are dropped.
        control._on_screencast_frame("s2", dict(frame))
        self.assertEqual(len(emitted), 1)

    def test_download_will_begin_records_frame_id(self) -> None:
        control = CdpControl("ws://127.0.0.1:1/x", notify=lambda _m, _p: None)
        control._on_download_will_begin(
            {"guid": "g1", "frameId": "frame-1", "url": "http://x/f", "suggestedFilename": "f.bin"}
        )
        rec = control.download_record("g1")
        self.assertIsNotNone(rec)
        self.assertEqual(rec["frame_id"], "frame-1")


class DownloadIsolationTests(unittest.IsolatedAsyncioTestCase):
    async def test_download_filters_by_frame_and_moves_to_owner_subdir(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            dl_dir = root / "downloads"
            dl_dir.mkdir()
            other_file = root / "other.bin"
            own_file = root / "own.bin"
            other_file.write_bytes(b"other-owner")
            own_file.write_bytes(b"mine")

            class _DlControl:
                def __init__(self):
                    self.records: dict[str, dict] = {}
                    self.configured: list[str] = []

                async def frame_ids_for_target(self, _tid):
                    return {"frame-own"}

                async def configure_downloads(self, directory):
                    self.configured.append(directory)

                def download_guids(self):
                    return set(self.records)

                def download_record(self, guid):
                    rec = self.records.get(guid)
                    return dict(rec) if rec else None

                async def page_navigate(self, _tid, _url):
                    # Simulate concurrent downloads from another owner and from ours.
                    self.records["g-other"] = {
                        "guid": "g-other",
                        "frame_id": "frame-other",
                        "state": "completed",
                        "file_path": str(other_file),
                        "suggested_filename": "other.bin",
                    }
                    self.records["g-own"] = {
                        "guid": "g-own",
                        "frame_id": "frame-own",
                        "state": "completed",
                        "file_path": str(own_file),
                        "suggested_filename": "own.bin",
                    }
                    return {}

            control = _DlControl()
            scope = TabScope(
                session=SimpleNamespace(agent_focus_target_id="t1"),
                policy=DomainPolicy(block_private=False),
                control=control,
                screenshot_dir=root,
                download_dir=dl_dir,
                upload_root=root,
            )

            async def fake_doc_info(_tid):
                return {"url": "http://127.0.0.1:9/ok", "title": "", "ready": "complete", "timeOrigin": 1.0}

            scope._doc_info = fake_doc_info  # type: ignore[method-assign]
            scope._enforce_target_policy = mock.AsyncMock()  # type: ignore[method-assign]
            binding = Binding(key="owner:alice", owner="alice", tab_handle=None, target_id="t1")
            path, message = await scope._act_download(
                binding, {"url": "http://127.0.0.1:9/f"}, None
            )
            got = Path(path)
            self.assertEqual(got.read_bytes(), b"mine")
            self.assertEqual(got.parent.name, "tab-t1")
            self.assertIn(got.parent.parent, [dl_dir, dl_dir.resolve()])
            self.assertTrue(other_file.exists(), "other owner's file is left untouched")
            self.assertIn("下载完成", message)


class StartThreadingTests(unittest.IsolatedAsyncioTestCase):
    async def test_start_runs_blocking_helpers_in_threads(self) -> None:
        sidecar = Sidecar(lambda _obj: None)
        called: list[str] = []

        async def fake_to_thread(func, *args, **kwargs):
            name = getattr(func, "__name__", str(func))
            called.append(name)
            if name == "_resolve_external_cdp":
                raise RuntimeError("stop-after-external-cdp-thread")
            if name == "find_chromium":
                return ("/fake/chrome", "fake")
            if name == "prepare_user_data_dir":
                return None
            if name == "launch_chromium":
                raise RuntimeError("stop-after-launch-thread")
            raise RuntimeError(f"unexpected to_thread call: {name}")

        with mock.patch.object(server_module.asyncio, "to_thread", side_effect=fake_to_thread):
            with self.assertRaises((RpcError, RuntimeError)):
                await sidecar._start({"cdp_url": "ws://127.0.0.1:1/devtools/browser/x"})
        self.assertIn("_resolve_external_cdp", called)

        sidecar2 = Sidecar(lambda _obj: None)
        called.clear()
        with tempfile.TemporaryDirectory() as td:
            with mock.patch.object(server_module.asyncio, "to_thread", side_effect=fake_to_thread):
                with self.assertRaises((RpcError, RuntimeError)):
                    await sidecar2._start(
                        {
                            "headless": True,
                            "screenshot_dir": str(Path(td) / "shots"),
                            "user_data_dir": str(Path(td) / "profile"),
                        }
                    )
        self.assertIn("launch_chromium", called)
        self.assertIn("find_chromium", called)


class ExternalCdpPolicyTests(unittest.IsolatedAsyncioTestCase):
    async def test_start_rejects_external_cdp_when_policy_needs_dns_pinning(self) -> None:
        for params in (
            {"cdp_url": "ws://127.0.0.1:1/devtools/browser/x", "block_private": True},
            {
                "cdp_url": "ws://127.0.0.1:1/devtools/browser/x",
                "scope": {"domains": ["good.test"]},
            },
        ):
            sidecar = Sidecar(lambda _obj: None)
            with self.assertRaises(RpcError) as ctx:
                await sidecar._start(params)
            message = str(ctx.exception)
            self.assertIn("external cdp_url", message)
            self.assertIn("block_private/scope", message)

    async def test_set_policy_rejects_enforced_policy_for_external_cdp(self) -> None:
        sidecar = Sidecar(lambda _obj: None)
        sidecar._engine = SimpleNamespace(started=True)
        sidecar._external = True
        for params in (
            {"block_private": True},
            {"scope": {"domains": ["good.test"]}},
        ):
            with self.assertRaises(RpcError) as ctx:
                await sidecar._set_policy(params)
            self.assertIn("external CDP", str(ctx.exception))
        self.assertIsNone(sidecar._policy)
        # A no-pinning policy remains accepted for external CDP.
        result = await sidecar._set_policy({"block_private": False, "allow_metadata": False})
        self.assertTrue(result["ok"])


class NavigateImmediatePolicyTests(unittest.IsolatedAsyncioTestCase):
    async def test_navigate_runs_immediate_policy_check_after_page_navigate(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            calls: list[str] = []

            class _Page:
                async def navigate(self, params=None, session_id=None):  # noqa: N802
                    calls.append("page.navigate")
                    return {"loaderId": "L1"}

                async def getFrameTree(self, session_id=None):  # noqa: N802
                    calls.append("page.getFrameTree")
                    return {"frameTree": {"frame": {"id": "F1", "url": "http://127.0.0.1:9/ok"}}}

            class _Runtime:
                async def evaluate(self, params=None, session_id=None):  # noqa: N802
                    calls.append("runtime.evaluate")
                    return {
                        "result": {
                            "value": json.dumps(
                                {
                                    "url": "http://127.0.0.1:9/ok",
                                    "title": "OK",
                                    "ready": "complete",
                                    "timeOrigin": 1.0,
                                }
                            )
                        }
                    }

            class _Send:
                Page = _Page()
                Runtime = _Runtime()

            class _Cdp:
                cdp_client = SimpleNamespace(send=_Send())
                session_id = "s1"

            class _Session:
                agent_focus_target_id = "t1"

                async def get_or_create_cdp_session(self, target_id, focus=False):  # noqa: ARG002
                    return _Cdp()

                async def get_tabs(self):
                    return []

            cdp_client = SimpleNamespace(send=SimpleNamespace(Target=_FakeCdpTarget([_page("t1")])))
            session = _Session()
            session.cdp_client = cdp_client
            scope = TabScope(
                session=session,
                policy=DomainPolicy(block_private=False),
                control=None,
                screenshot_dir=Path(td),
                download_dir=Path(td),
                upload_root=Path(td),
            )
            await scope._navigate_target("t1", "http://127.0.0.1:9/ok", timeout=0.15)
            nav_idx = calls.index("page.navigate")
            self.assertIn("page.getFrameTree", calls)
            # The frame tree policy check runs immediately after Page.navigate returns,
            # before waiting for ready-complete polling via Runtime.evaluate.
            self.assertEqual(calls[nav_idx + 1], "page.getFrameTree")
            self.assertLess(calls.index("page.getFrameTree"), len(calls) - 1)

    async def test_enforce_target_policy_now_aborts_metadata_redirect(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            aborted: list[str] = []

            class _Page:
                async def getFrameTree(self, session_id=None):  # noqa: N802
                    return {
                        "frameTree": {
                            "frame": {"id": "F1", "url": "http://169.254.169.254/latest/meta-data/"}
                        }
                    }

            class _Cdp:
                cdp_client = SimpleNamespace(send=SimpleNamespace(Page=_Page()))
                session_id = "s1"

            class _Session:
                agent_focus_target_id = "t1"

                async def get_or_create_cdp_session(self, target_id, focus=False):  # noqa: ARG002
                    return _Cdp()

            scope = TabScope(
                session=_Session(),
                policy=DomainPolicy(block_private=False),
                control=None,
                screenshot_dir=Path(td),
                download_dir=Path(td),
                upload_root=Path(td),
            )

            async def fake_abort(target_id):
                aborted.append(target_id)

            scope._abort_target_to_blank = fake_abort  # type: ignore[method-assign]
            with self.assertRaises(TabScopeError) as ctx:
                await scope._enforce_target_policy_now("t1")
            self.assertIn("URL policy", str(ctx.exception))
            self.assertEqual(aborted, ["t1"])

    async def test_navigate_surfaces_fetch_blocked_redirect(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            aborted: list[str] = []
            holder: dict = {}

            class _Page:
                async def navigate(self, params=None, session_id=None):  # noqa: N802
                    holder["scope"].record_blocked_navigation(
                        "t1", "http://localhost:9/evil", "host 'localhost' is not in allow_domains"
                    )
                    return {"loaderId": "L1"}

                async def getFrameTree(self, session_id=None):  # noqa: N802
                    return {"frameTree": {"frame": {"id": "F1", "url": "about:blank"}}}

            class _Cdp:
                cdp_client = SimpleNamespace(send=SimpleNamespace(Page=_Page()))
                session_id = "s1"

            class _Session:
                agent_focus_target_id = "t1"

                async def get_or_create_cdp_session(self, target_id, focus=False):  # noqa: ARG002
                    return _Cdp()

            scope = TabScope(
                session=_Session(),
                policy=DomainPolicy(block_private=True, allow_domains=["127.0.0.1"]),
                control=None,
                screenshot_dir=Path(td),
                download_dir=Path(td),
                upload_root=Path(td),
            )
            holder["scope"] = scope

            async def fake_abort(target_id):
                aborted.append(target_id)

            scope._abort_target_to_blank = fake_abort  # type: ignore[method-assign]
            with self.assertRaises(TabScopeError) as ctx:
                await scope._navigate_target("t1", "http://127.0.0.1:9/redir", timeout=0.5)
            self.assertIn("blocked by url policy", str(ctx.exception).lower())
            self.assertEqual(aborted, ["t1"])
            self.assertIsNone(scope.take_blocked_navigation("t1"))


class ChromeProcessMatchingTests(unittest.TestCase):
    def test_proc_state_parser_handles_spaces_and_parens(self) -> None:
        self.assertEqual(_proc_state_from_stat("123 (chrome) Z 1 2 3"), "Z")
        self.assertEqual(
            _proc_state_from_stat("123 (chrome --user-data-dir=/a b (x)) R 1 2"), "R"
        )
        self.assertIsNone(_proc_state_from_stat(""))
        self.assertIsNone(_proc_state_from_stat("garbage"))

    def test_linux_argv_exact_match(self) -> None:
        target = "/tmp/profile dir/x"
        self.assertTrue(
            _linux_argv_matches_profile(
                ["/opt/google/chrome/chrome", f"--user-data-dir={target}", "--headless"], target
            )
        )
        self.assertTrue(
            _linux_argv_matches_profile(
                ["/opt/google/chrome/chrome", "--user-data-dir", target], target
            )
        )
        # Substring-like / prefix mismatches must not match.
        self.assertFalse(
            _linux_argv_matches_profile(
                ["/usr/bin/vim", f"note: --user-data-dir={target}"], target
            )
        )
        self.assertFalse(
            _linux_argv_matches_profile(
                ["/opt/google/chrome/chrome", f"--user-data-dir={target}2"], target
            )
        )

    @unittest.skipIf(sys.platform == "win32", "Linux /proc zombie check")
    def test_pid_alive_excludes_zombies(self) -> None:
        pid = __import__("os").getpid()
        with mock.patch("oxsy_browser.chrome._linux_proc_state", return_value="Z"):
            self.assertFalse(_pid_alive(pid))
        with mock.patch("oxsy_browser.chrome._linux_proc_state", return_value="R"):
            self.assertTrue(_pid_alive(pid))


if __name__ == "__main__":
    unittest.main(verbosity=2)
