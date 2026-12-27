#!/usr/bin/env python3
"""Unit tests for sidecar security fixes (no Chromium required).

Covers:
* DomainPolicy: wildcard allow never bypasses block_private; metadata only via allow_metadata;
  exact host allow exempts private only; DNS failure fails closed.
* validate_upload_paths: confinement to upload_root, symlink escape, sensitive files.
* Traffic sanitization: Authorization/Cookie/Set-Cookie and secret values redacted.
* TabScope owner filtering: tabs_list/bindings only expose own/shared targets; capture enforces
  URL policy and aborts to about:blank on violation; _with_state fails closed on _doc_info error.
"""

from __future__ import annotations

import asyncio
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from oxsy_browser.security import (  # noqa: E402
    DomainPolicy,
    UrlBlockedError,
    sanitize_traffic_payload,
    validate_upload_paths,
)
from oxsy_browser.tabscope import Binding, TabScope, TabScopeError  # noqa: E402
from oxsy_browser.traffic import TrafficCapture  # noqa: E402


class DomainPolicyTests(unittest.TestCase):
    def test_wildcard_allow_never_bypasses_private_blocking(self) -> None:
        for pattern in ("*", "*.example.com", "*.0.0.1"):
            policy = DomainPolicy(allow_domains=[pattern], block_private=True)
            for url in (
                "http://127.0.0.1:8080/",
                "http://10.1.2.3/",
                "http://192.168.1.1/",
                "http://[::1]/",
            ):
                with self.assertRaises(UrlBlockedError, msg=f"{pattern} vs {url}"):
                    policy.validate_sync(url)

    def test_exact_allow_exempts_private_but_not_metadata(self) -> None:
        exact = DomainPolicy(
            allow_domains=["10.0.0.5", "169.254.169.254", "metadata.google.internal"],
            block_private=True,
        )
        self.assertEqual(exact.validate_sync("http://10.0.0.5/x"), "http://10.0.0.5/x")
        with self.assertRaises(UrlBlockedError):
            exact.validate_sync("http://169.254.169.254/latest/meta-data/")
        with self.assertRaises(UrlBlockedError):
            exact.validate_sync("http://metadata.google.internal/computeMetadata/v1/")
        with self.assertRaises(UrlBlockedError):
            exact.validate_sync("http://10.0.0.6/")

    def test_allow_metadata_explicitly_opens_metadata(self) -> None:
        policy = DomainPolicy(block_private=False, allow_metadata=True)
        self.assertEqual(policy.validate_sync("http://169.254.169.254/latest"), "http://169.254.169.254/latest")
        self.assertEqual(
            policy.validate_sync("http://metadata.google.internal/x"),
            "http://metadata.google.internal/x",
        )
        # Default (allow_metadata=False) blocks metadata even with block_private=False.
        strict = DomainPolicy(block_private=False)
        with self.assertRaises(UrlBlockedError):
            strict.validate_sync("http://169.254.169.254/latest")

    def test_dns_failure_fails_closed(self) -> None:
        policy = DomainPolicy(block_private=True)
        with self.assertRaises(UrlBlockedError):
            asyncio.run(policy.validate_url("http://no-such-host.invalid/"))


class UploadPathTests(unittest.TestCase):
    def test_paths_must_stay_inside_root_and_avoid_sensitive_components(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "work"
            outside = Path(td) / "outside"
            root.mkdir()
            outside.mkdir()
            ok = root / "note.txt"
            ok.write_text("hi", encoding="utf-8")
            self.assertEqual(validate_upload_paths(["note.txt"], root), [str(ok.resolve())])
            self.assertEqual(validate_upload_paths([str(ok)], root), [str(ok.resolve())])

            secret = outside / "secret.txt"
            secret.write_text("no", encoding="utf-8")
            with self.assertRaises(ValueError):
                validate_upload_paths([str(secret)], root)
            with self.assertRaises(ValueError):
                validate_upload_paths(["../outside/secret.txt"], root)

            env = root / ".env"
            env.write_text("TOKEN=1", encoding="utf-8")
            with self.assertRaises(ValueError):
                validate_upload_paths([".env"], root)
            ssh = root / ".ssh"
            ssh.mkdir()
            key = ssh / "id_rsa"
            key.write_text("k", encoding="utf-8")
            with self.assertRaises(ValueError):
                validate_upload_paths([str(key)], root)

            link = root / "escape.txt"
            try:
                link.symlink_to(secret)
            except (OSError, NotImplementedError):
                link = None
            if link is not None:
                with self.assertRaises(ValueError):
                    validate_upload_paths([str(link)], root)

            with self.assertRaises(ValueError):
                validate_upload_paths([str(ok)], None)


class TrafficRedactionTests(unittest.TestCase):
    def test_payload_redacts_sensitive_headers_and_secret_values(self) -> None:
        secrets = {"API_TOKEN": "secret-value-abc"}
        payload = {
            "phase": "request",
            "request": {
                "url": "http://example.test/login?token=secret-value-abc",
                "headers": {
                    "Authorization": "Bearer raw-auth",
                    "cookie": "sid=raw-cookie",
                    "Set-Cookie": "sid=raw-set-cookie",
                    "X-Api-Key": "raw-key",
                    "X-Trace": "secret-value-abc",
                    "Accept": "application/json",
                },
                "body": "password=secret-value-abc",
            },
        }
        out = sanitize_traffic_payload(payload, secrets)
        headers = out["request"]["headers"]
        self.assertEqual(headers["Authorization"], "***")
        self.assertEqual(headers["cookie"], "***")
        self.assertEqual(headers["Set-Cookie"], "***")
        self.assertEqual(headers["X-Api-Key"], "***")
        self.assertEqual(headers["X-Trace"], "***")
        self.assertEqual(headers["Accept"], "application/json")
        self.assertNotIn("secret-value-abc", out["request"]["url"])
        self.assertNotIn("secret-value-abc", out["request"]["body"])

    def test_traffic_capture_sanitizes_before_emit(self) -> None:
        emitted: list[dict] = []
        secret = "pw-value-123456"
        capture = TrafficCapture(
            "ws://127.0.0.1:1/devtools/browser/x",
            emit=emitted.append,
            emit_ws=emitted.append,
            owner_lookup=lambda _tid: "alice",
            secrets={"PASSWORD": secret},
        )
        capture._session_targets["s1"] = "target-1"
        capture._emit_attributed(
            "s1",
            "traffic",
            {
                "phase": "request",
                "request": {
                    "method": "POST",
                    "url": f"http://example.test/?p={secret}",
                    "headers": {
                        "Cookie": "sid=raw-cookie",
                        "Authorization": "Bearer raw-auth",
                        "X-Other": secret,
                    },
                    "body": f"password={secret}",
                },
            },
        )
        self.assertEqual(len(emitted), 1)
        p = emitted[0]
        self.assertEqual(p["owner"], "alice")
        self.assertEqual(p["request"]["headers"]["Cookie"], "***")
        self.assertEqual(p["request"]["headers"]["Authorization"], "***")
        self.assertEqual(p["request"]["headers"]["X-Other"], "***")
        self.assertNotIn(secret, str(p))


class _FakeCdpTarget:
    def __init__(self, pages: list[dict]):
        self._pages = pages

    async def getTargets(self):  # noqa: N802 - mirrors CDP method name
        return {"targetInfos": self._pages}


class _FakeSession:
    def __init__(self, pages: list[dict], cached_tabs: list[SimpleNamespace]):
        self.agent_focus_target_id = pages[0]["targetId"] if pages else None
        self.cdp_client = SimpleNamespace(send=SimpleNamespace(Target=_FakeCdpTarget(pages)))
        self._cached_tabs = cached_tabs

    async def get_tabs(self):
        return self._cached_tabs


class TabScopeOwnershipAndPolicyTests(unittest.TestCase):
    def _make_scope(self, tmp: Path, pages: list[dict], cached: list[SimpleNamespace]):
        session = _FakeSession(pages, cached)
        return TabScope(
            session=session,
            policy=DomainPolicy(block_private=True),
            control=None,
            screenshot_dir=tmp,
            download_dir=tmp,
            upload_root=tmp,
        )

    def test_tabs_list_and_bindings_filter_by_owner_and_keep_shared_handle(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            pages = [
                {"targetId": "t-a", "type": "page", "url": "http://a.test/", "title": "A"},
                {"targetId": "t-b", "type": "page", "url": "http://b.test/", "title": "B"},
                {"targetId": "t-s", "type": "page", "url": "http://s.test/", "title": "S"},
            ]
            cached = [SimpleNamespace(target_id=p["targetId"], url=p["url"], title=p["title"]) for p in pages]
            scope = self._make_scope(Path(td), pages, cached)
            scope._bindings = {
                "owner:alice": Binding(key="owner:alice", owner="alice", tab_handle=None, target_id="t-a"),
                "owner:bob": Binding(key="owner:bob", owner="bob", tab_handle=None, target_id="t-b"),
                "handle:shared": Binding(
                    key="handle:shared",
                    owner="carol",
                    tab_handle="shared",
                    target_id="t-s",
                    shared_owners={"dave"},
                ),
            }
            scope._owner_targets = {"alice": {"t-a"}, "bob": {"t-b"}, "carol": {"t-s"}, "dave": {"t-s"}}

            async def run():
                alice_tabs = await scope.tabs_list(owner="alice")
                self.assertEqual([t["tab_id"] for t in alice_tabs], ["t-a"])
                bob_tabs = await scope.tabs_list(owner="bob")
                self.assertEqual([t["tab_id"] for t in bob_tabs], ["t-b"])
                dave_tabs = await scope.tabs_list(owner="dave")
                self.assertEqual([t["tab_id"] for t in dave_tabs], ["t-s"])
                all_tabs = await scope.tabs_list()
                self.assertEqual(len(all_tabs), 3)
                alice_bindings = await scope.bindings(owner="alice")
                self.assertEqual([b["key"] for b in alice_bindings], ["owner:alice"])
                dave_bindings = await scope.bindings(owner="dave")
                self.assertTrue(any(b["key"] == "handle:shared" for b in dave_bindings))
                erin_bindings = await scope.bindings(owner="erin")
                self.assertEqual(erin_bindings, [])
                # Ownership checks for switch/close target gating.
                self.assertTrue(scope._target_accessible("alice", "t-a"))
                self.assertFalse(scope._target_accessible("alice", "t-b"))
                self.assertFalse(scope._target_accessible("alice", "t-s"))
                self.assertTrue(scope._target_accessible("dave", "t-s"))

            asyncio.run(run())

    def test_capture_enforces_url_policy_and_aborts_blocked_tab(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            scope = self._make_scope(Path(td), [], [])
            aborted: list[str] = []

            async def fake_doc_info(_target_id):
                return {"url": "http://169.254.169.254/latest/meta-data/", "title": "meta", "ready": "complete", "timeOrigin": 1.0}

            async def fake_abort(target_id):
                aborted.append(target_id)

            scope._doc_info = fake_doc_info  # type: ignore[method-assign]
            scope._abort_target_to_blank = fake_abort  # type: ignore[method-assign]
            with self.assertRaises(TabScopeError) as ctx:
                asyncio.run(scope.capture("t1"))
            self.assertIn("URL policy", str(ctx.exception))
            self.assertEqual(aborted, ["t1"])

    def test_with_state_fails_closed_when_doc_info_fails(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            scope = self._make_scope(Path(td), [], [])
            binding = Binding(key="owner:a", owner="a", tab_handle=None, target_id="t1")

            async def failing_doc_info(_target_id):
                raise TabScopeError("cannot read tab document")

            scope._doc_info = failing_doc_info  # type: ignore[method-assign]
            with self.assertRaises(TabScopeError):
                asyncio.run(scope._with_state(binding, "a", "ok", with_state=False))



class SidecarConcurrencyTests(unittest.TestCase):
    def test_control_rpc_not_blocked_by_long_act(self) -> None:
        from oxsy_browser.server import Sidecar

        async def run():
            sidecar = Sidecar(lambda _obj: None)
            entered = asyncio.Event()

            async def fake_dispatch(method, _params):
                if method == "act":
                    entered.set()
                    await asyncio.sleep(0.6)
                    return {"ok": True}
                if method == "ping":
                    return {"pong": True}
                return {"ok": True}

            sidecar._dispatch = fake_dispatch  # type: ignore[method-assign]
            act_task = asyncio.create_task(sidecar.handle("act", {"action": "wait", "seconds": 0.5}))
            await asyncio.wait_for(entered.wait(), timeout=1.0)
            # ping/view/input bypass the browser lock and answer immediately during the long act.
            result = await asyncio.wait_for(sidecar.handle("ping", {}), timeout=0.2)
            self.assertEqual(result, {"pong": True})
            self.assertFalse(act_task.done())
            await asyncio.wait_for(act_task, timeout=2.0)

        asyncio.run(run())

    def test_evaluate_js_raw_has_no_10k_truncation_and_respects_cap(self) -> None:
        from oxsy_browser.engine import BrowserEngine

        big_value = '{"big":"' + ("X" * 20000) + '"}'

        class _Runtime:
            def __init__(self):
                self.calls: list[dict] = []

            async def evaluate(self, params=None, session_id=None):  # noqa: ARG002
                self.calls.append(params or {})
                if "location.href" in (params or {}).get("expression", ""):
                    return {"result": {"value": '{"url":"about:blank","title":""}'}}
                return {"result": {"value": big_value}}

        class _Send:
            def __init__(self):
                self.Runtime = _Runtime()

        class _CdpSession:
            def __init__(self):
                self.cdp_client = SimpleNamespace(send=_Send())
                self.session_id = "s1"

        class _Session:
            async def get_or_create_cdp_session(self, focus=False):  # noqa: ARG002
                return _CdpSession()

        with tempfile.TemporaryDirectory() as td:
            engine = BrowserEngine(Path(td) / "shots", Path(td) / "dl")
            engine._session = _Session()
            engine._policy = DomainPolicy()
            full = asyncio.run(
                engine.evaluate_js_raw("return 'big'", max_chars=25000, timeout_ms=4000)
            )
            self.assertEqual(full, big_value)
            self.assertGreater(len(full), 10_000, "raw replay must not be clipped at 10k")
            clipped = asyncio.run(engine.evaluate_js_raw("return 'big'", max_chars=100))
            self.assertLessEqual(len(clipped), 100)


class TabScopeCloseTabGuardTests(unittest.TestCase):
    def test_close_tab_rejects_index_of_other_owners_tab(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            pages = [
                {"targetId": "t-a", "type": "page", "url": "http://a.test/", "title": "A"},
                {"targetId": "t-b", "type": "page", "url": "http://b.test/", "title": "B"},
            ]
            cached = [SimpleNamespace(target_id=p["targetId"], url=p["url"], title=p["title"]) for p in pages]
            session = _FakeSession(pages, cached)
            scope = TabScope(
                session=session,
                policy=DomainPolicy(block_private=True),
                control=None,
                screenshot_dir=Path(td),
                download_dir=Path(td),
                upload_root=Path(td),
            )
            scope._bindings = {
                "owner:alice": Binding(key="owner:alice", owner="alice", tab_handle=None, target_id="t-a"),
                "owner:bob": Binding(key="owner:bob", owner="bob", tab_handle=None, target_id="t-b"),
            }
            scope._owner_targets = {"alice": {"t-a"}, "bob": {"t-b"}}
            # Alice only sees one tab; index 1 (bob's global tab) is out of range / rejected.
            with self.assertRaises(TabScopeError):
                asyncio.run(scope._act_close_tab("alice", None, 1))
if __name__ == "__main__":
    unittest.main(verbosity=2)

