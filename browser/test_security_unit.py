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
import time
import unittest
from pathlib import Path
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from oxsy_browser.security import (  # noqa: E402
    DomainPolicy,
    ScopePolicy,
    UrlBlockedError,
    is_metadata_ip,
    is_private_ip,
    sanitize_traffic_payload,
    validate_upload_paths,
)
from oxsy_browser.tabscope import Binding, TabScope, TabScopeError  # noqa: E402
from oxsy_browser.traffic import TrafficCapture  # noqa: E402

# Enforcing-scope params that do not trigger DNS resolution in ``validate_url`` (a non-IP host is
# resolved when ``allow_metadata`` is off or ``block_private`` is on, and the resolver fails
# closed for the unresolvable ``*.test`` names used here). Mirrors the existing Fetch tests.
_NO_DNS_SCOPE_PARAMS = {
    "block_private": False,
    "allow_metadata": True,
    "scope": {"domains": ["good.test"]},
}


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

    def test_host_port_patterns_restrict_matching_port(self) -> None:
        policy = DomainPolicy(
            allow_domains=["127.0.0.1:8080", "[::1]:8080"],
            block_private=True,
        )
        self.assertEqual(policy.validate_sync("http://127.0.0.1:8080/x"), "http://127.0.0.1:8080/x")
        self.assertEqual(policy.validate_sync("https://127.0.0.1:8080/"), "https://127.0.0.1:8080/")
        self.assertEqual(policy.validate_sync("http://[::1]:8080/"), "http://[::1]:8080/")
        for url in ("http://127.0.0.1:6379/", "http://127.0.0.1/", "http://[::1]:6379/"):
            with self.assertRaises(UrlBlockedError, msg=url):
                policy.validate_sync(url)

        # A port-qualified exact allowance must not exempt other ports from block_private.
        port_exempt = DomainPolicy(allow_domains=["10.0.0.5:8080"], block_private=True)
        self.assertEqual(port_exempt.validate_sync("http://10.0.0.5:8080/"), "http://10.0.0.5:8080/")
        with self.assertRaises(UrlBlockedError):
            port_exempt.validate_sync("http://10.0.0.5:6379/")

        # block_domains with an explicit port only blocks that port.
        blocked = DomainPolicy(block_domains=["evil.test:8080", "[::1]:9000"], block_private=False)
        with self.assertRaises(UrlBlockedError):
            blocked.validate_sync("http://evil.test:8080/x")
        self.assertEqual(blocked.validate_sync("http://evil.test:9090/x"), "http://evil.test:9090/x")
        with self.assertRaises(UrlBlockedError):
            blocked.validate_sync("http://[::1]:9000/")
        self.assertEqual(blocked.validate_sync("http://[::1]:9001/"), "http://[::1]:9001/")

        # Port-less patterns keep matching every port.
        any_port = DomainPolicy(allow_domains=["127.0.0.1"], block_private=True)
        self.assertEqual(any_port.validate_sync("http://127.0.0.1:6379/"), "http://127.0.0.1:6379/")
        self.assertEqual(any_port.validate_sync("http://127.0.0.1:8080/"), "http://127.0.0.1:8080/")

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

    def test_6to4_nested_private_and_metadata_addresses_are_blocked(self) -> None:
        # Parity with Rust `src/browser/policy.rs` (BUG-17).
        self.assertTrue(is_private_ip("2002:0a00:0001::"))  # 10.0.0.1
        self.assertTrue(is_private_ip("2002:7f00:0001::"))  # 127.0.0.1
        self.assertTrue(is_private_ip("2002:c0a8:0001::"))  # 192.168.0.1
        self.assertFalse(is_private_ip("2002:0808:0808::"))  # 8.8.8.8
        self.assertTrue(is_metadata_ip("2002:a9fe:a9fe::"))  # 169.254.169.254
        self.assertTrue(is_metadata_ip("2002:6440:6440::"))  # 100.64.0.1 CGNAT
        self.assertFalse(is_metadata_ip("2002:0808:0808::"))

    def test_nat64_nested_ipv4_uses_private_and_metadata_rules(self) -> None:
        self.assertTrue(is_private_ip("64:ff9b::7f00:1"))  # 127.0.0.1
        self.assertTrue(is_private_ip("64:ff9b::a00:1"))  # 10.0.0.1
        self.assertTrue(is_metadata_ip("64:ff9b::a9fe:a9fe"))  # 169.254.169.254
        self.assertFalse(is_metadata_ip("64:ff9b::808:808"))  # 8.8.8.8
        strict = DomainPolicy(block_private=True)
        with self.assertRaises(UrlBlockedError):
            strict.validate_sync("http://[64:ff9b::7f00:1]/")
        with self.assertRaises(UrlBlockedError):
            DomainPolicy(block_private=False).validate_sync("http://[64:ff9b::a9fe:a9fe]/")
        self.assertEqual(
            strict.validate_sync("http://[64:ff9b::808:808]/"), "http://[64:ff9b::808:808]/"
        )

    def test_malformed_ipv6_literal_is_a_policy_error(self) -> None:
        for bad in ("http://[::1/", "http://[not-ip]/"):
            with self.assertRaises(UrlBlockedError):
                DomainPolicy(block_private=False).validate_sync(bad)


class ScopePolicyTests(unittest.TestCase):
    def test_unenforced_scope_is_noop(self) -> None:
        for data in (None, {}, {"domains": [], "cidrs": [], "ports": [443], "allow_ip_direct": False}):
            policy = DomainPolicy(block_private=False, scope=data)
            self.assertFalse(policy.scope.enforced)
            self.assertEqual(policy.validate_sync("http://anything.test/x"), "http://anything.test/x")

    def test_scope_domains_wildcards_excludes_and_ports(self) -> None:
        policy = DomainPolicy(
            block_private=False,
            scope={
                "domains": ["*.example.com", "http://127.0.0.1:8787"],
                "exclude_domains": ["cdn.example.com", "*.internal.example.com"],
                "ports": [443, 8787],
            },
        )
        self.assertEqual(policy.validate_sync("https://example.com/"), "https://example.com/")
        self.assertEqual(policy.validate_sync("https://a.b.example.com/p?q=1"), "https://a.b.example.com/p?q=1")
        self.assertEqual(policy.validate_sync("http://127.0.0.1:8787/api"), "http://127.0.0.1:8787/api")
        cases = [
            ("https://cdn.example.com/lib.js", "excluded by scope"),
            ("https://x.internal.example.com/", "excluded by scope"),
            ("https://evil.test/", "domain not in scope"),
            ("https://example.com.evil.test/", "domain not in scope"),
            ("http://example.com/", "port 80 not in allowed ports"),
            ("https://example.com:8443/", "port 8443 not in allowed ports"),
            ("http://127.0.0.1:8788/", "port 8788 not in allowed ports"),
        ]
        for url, needle in cases:
            with self.assertRaises(UrlBlockedError, msg=url) as ctx:
                policy.validate_sync(url)
            message = str(ctx.exception)
            self.assertIn("out of scope: host `", message)
            self.assertIn(needle, message, f"{url}: {message}")

    def test_scope_bare_domain_matches_exact_only(self) -> None:
        policy = ScopePolicy({"domains": ["example.com"]})
        policy.check_url("https://example.com/path")
        with self.assertRaises(UrlBlockedError):
            policy.check_url("https://sub.example.com/path")

    def test_scope_cidrs_ip_literals_and_allow_ip_direct(self) -> None:
        cidr_policy = ScopePolicy({"cidrs": ["10.0.0.0/8", "192.168.10.0/24"], "ports": [80, 8080]})
        cidr_policy.check_url("http://10.1.2.3/")
        cidr_policy.check_url("http://192.168.10.9:8080/")
        with self.assertRaises(UrlBlockedError) as ctx:
            cidr_policy.check_url("http://11.0.0.1/")
        self.assertIn("bare IP direct disabled", str(ctx.exception))
        with self.assertRaises(UrlBlockedError):  # port restriction still applies to CIDRs
            cidr_policy.check_url("http://10.1.2.3:9999/")

        direct = ScopePolicy({"cidrs": ["10.0.0.0/8"], "allow_ip_direct": True})
        direct.check_url("http://203.0.113.5/")
        self.assertEqual(len(list(direct.cidrs)), 1)

        # allow_ip_direct still rejects bare IPs when any hostname rule exists (parity with Rust).
        mixed = ScopePolicy({"domains": ["example.com"], "allow_ip_direct": True})
        with self.assertRaises(UrlBlockedError) as ctx:
            mixed.check_url("http://203.0.113.5/")
        self.assertIn("bare IP not explicitly in scope", str(ctx.exception))

        # Explicit IP entries in domains and IPv4-mapped IPv6 canonicalization.
        exact = ScopePolicy({"domains": ["10.0.0.5"]})
        exact.check_url("http://10.0.0.5/")
        with self.assertRaises(UrlBlockedError):
            exact.check_url("http://10.0.0.6/")
        mapped = ScopePolicy({"cidrs": ["127.0.0.0/8"]})
        mapped.check_url("http://[::ffff:127.0.0.1]/")

        # Non-http schemes and backslash tricks fail closed.
        for bad in ("file:///etc/passwd", "ftp://example.com/x", "http://example.com\\@evil.test/"):
            with self.assertRaises(UrlBlockedError, msg=bad):
                exact.check_url(bad)

    def test_scope_ips_only_allows_exact_ip_and_rejects_others(self) -> None:
        scope = ScopePolicy({"ips": ["127.0.0.1"]})
        self.assertTrue(scope.enforced)
        scope.check_url("http://127.0.0.1/")
        scope.check_url("http://127.0.0.1:8080/api?x=1")
        # IPv4-mapped IPv6 canonicalizes to the same explicit IPv4 entry.
        scope.check_url("http://[::ffff:127.0.0.1]/")
        policy = DomainPolicy(block_private=False, scope={"ips": ["127.0.0.1"]})
        self.assertTrue(policy.active)
        with self.assertRaises(UrlBlockedError) as ctx:
            policy.validate_sync("http://127.0.0.2/")
        self.assertIn("bare IP direct disabled", str(ctx.exception))
        with self.assertRaises(UrlBlockedError):
            policy.validate_sync("http://example.com/")

    def test_scope_ips_and_cidrs_both_allow_their_ranges(self) -> None:
        scope = ScopePolicy({"ips": ["10.0.0.5"], "cidrs": ["192.168.10.0/24"]})
        scope.check_url("http://10.0.0.5/")
        scope.check_url("http://192.168.10.9/")
        for bad in ("http://10.0.0.6/", "http://192.168.11.1/"):
            with self.assertRaises(UrlBlockedError):
                scope.check_url(bad)

    def test_scope_ips_and_domains_both_allow_their_targets(self) -> None:
        policy = DomainPolicy(
            block_private=False,
            scope={"ips": ["203.0.113.9"], "domains": ["good.test"]},
        )
        policy.validate_sync("http://203.0.113.9/")
        policy.validate_sync("https://good.test/")
        with self.assertRaises(UrlBlockedError):
            policy.validate_sync("https://sub.good.test/")
        with self.assertRaises(UrlBlockedError) as ctx:
            policy.validate_sync("http://203.0.113.10/")
        with self.assertRaises(UrlBlockedError):
            policy.validate_sync("https://evil.test/")

    def test_scope_ips_rejects_address_outside_ips_and_respects_excludes(self) -> None:
        scope = ScopePolicy({"ips": ["127.0.0.1", "127.0.0.2"], "exclude_domains": ["127.0.0.2"]})
        scope.check_url("http://127.0.0.1/")
        with self.assertRaises(UrlBlockedError) as ctx:
            scope.check_url("http://127.0.0.2/")
        self.assertIn("excluded by scope", str(ctx.exception))
        with self.assertRaises(UrlBlockedError) as ctx:
            scope.check_url("http://127.0.0.3/")
        self.assertIn("bare IP direct disabled", str(ctx.exception))

    def test_scope_ips_with_port_restriction(self) -> None:
        scope = ScopePolicy({"ips": ["127.0.0.1"], "ports": [8080, 443]})
        scope.check_url("http://127.0.0.1:8080/")
        scope.check_url("https://127.0.0.1/")
        for url, needle in (
            ("http://127.0.0.1/", "port 80 not in allowed ports"),
            ("http://127.0.0.1:8081/", "port 8081 not in allowed ports"),
            ("http://127.0.0.2:8080/", "bare IP direct disabled"),
        ):
            with self.assertRaises(UrlBlockedError, msg=url) as ctx:
                scope.check_url(url)
            self.assertIn(needle, str(ctx.exception))

    def test_scope_ips_validation_matches_rust(self) -> None:
        with self.assertRaises(ValueError):
            ScopePolicy({"ips": "127.0.0.1"})
        with self.assertRaises(ValueError):
            ScopePolicy({"ips": [123]})
        for bad in ("", "not-an-ip", "127.0.0.1/32", "[::1]", "127.1", "fe80::1%eth0"):
            with self.assertRaises(ValueError, msg=bad):
                ScopePolicy({"ips": [bad]})
        with self.assertRaises(ValueError):
            ScopePolicy({"cidrs": ["not-a-cidr"]})
        with self.assertRaises(ValueError):
            ScopePolicy({"ips": [f"10.0.0.{i}" for i in range(201)]})
        with self.assertRaises(ValueError):
            ScopePolicy({"domains": [f"d{i}.test" for i in range(201)]})
        from oxsy_browser.server import RpcError, _policy_from_params

        with self.assertRaises(RpcError) as ctx:
            _policy_from_params({"scope": {"ips": ["bad-ip"]}})
        self.assertIn("invalid IP in scope.ips", str(ctx.exception))

    def test_scope_validation_rejects_bad_shapes_and_policy_params(self) -> None:
        with self.assertRaises(ValueError):
            ScopePolicy([])
        with self.assertRaises(ValueError):
            ScopePolicy({"domains": "example.com"})
        with self.assertRaises(ValueError):
            ScopePolicy({"ports": ["443"]})
        with self.assertRaises(ValueError):
            ScopePolicy({"allow_ip_direct": "yes"})

        from oxsy_browser.server import RpcError, _policy_from_params

        policy = _policy_from_params(
            {
                "block_private": False,
                "scope": {"domains": ["good.test"], "ports": [443], "allow_ip_direct": False},
            }
        )
        self.assertTrue(policy.scope.enforced)
        self.assertEqual(policy.validate_sync("https://good.test/a"), "https://good.test/a")
        with self.assertRaises(RpcError):
            _policy_from_params({"scope": "not-an-object"})
        with self.assertRaises(RpcError):
            _policy_from_params({"scope": {"cidrs": "10.0.0.0/8"}})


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



class ScopeEnforcementWiringTests(unittest.TestCase):
    def test_tabscope_target_policy_aborts_out_of_scope_url(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            scope = TabScope(
                session=_FakeSession([], []),
                policy=DomainPolicy(
                    block_private=False,
                    allow_metadata=True,
                    scope={"domains": ["good.test"], "ports": [443]},
                ),
                control=None,
                screenshot_dir=Path(td),
                download_dir=Path(td),
                upload_root=Path(td),
            )
            aborted: list[str] = []

            async def fake_abort(target_id):
                aborted.append(target_id)

            scope._abort_target_to_blank = fake_abort  # type: ignore[method-assign]

            async def run():
                await scope._check_target_url("t-good", "https://good.test/page")
                self.assertEqual(aborted, [])
                with self.assertRaises(TabScopeError) as ctx:
                    await scope._check_target_url("t-bad", "https://evil.example/landed")
                self.assertIn("out of scope: host `evil.example`", str(ctx.exception))
                self.assertEqual(aborted, ["t-bad"])

            asyncio.run(run())

    def test_cdp_fetch_request_interception_enforces_scope(self) -> None:
        sent: list[tuple[str, dict, str | None]] = []
        blocked: list[tuple] = []
        capture = TrafficCapture(
            "ws://127.0.0.1:1/devtools/browser/x",
            emit=lambda _p: None,
            policy=DomainPolicy(
                block_private=False,
                allow_metadata=True,
                scope={"domains": ["good.test"], "ports": [443], "exclude_domains": ["deny.good.test"]},
            ),
            on_blocked=lambda target_id, url, reason, resource_type: blocked.append(
                (target_id, url, reason, resource_type)
            ),
        )
        capture._session_targets["sess-1"] = "target-1"

        async def fake_send(method, params=None, session_id=None):
            sent.append((method, params or {}, session_id))
            return {}

        capture._send = fake_send  # type: ignore[method-assign]

        async def run():
            await capture._handle_fetch_paused(
                "sess-1",
                {
                    "requestId": "r-ok",
                    "resourceType": "XHR",
                    "request": {"url": "https://good.test/api"},
                },
            )
            await capture._handle_fetch_paused(
                "sess-1",
                {
                    "requestId": "r-bad",
                    "resourceType": "Document",
                    "request": {"url": "https://evil.example/redirected"},
                },
            )
            # Excluded subdomain also blocked (request-level defense for iframes/subresources).
            await capture._handle_fetch_paused(
                "sess-1",
                {
                    "requestId": "r-excl",
                    "resourceType": "SubFrame",
                    "request": {"url": "https://deny.good.test/frame"},
                },
            )

        asyncio.run(run())
        self.assertEqual(sent[0][0], "Fetch.continueRequest")
        self.assertEqual(sent[0][1]["requestId"], "r-ok")
        self.assertEqual(sent[1][0], "Fetch.failRequest")
        self.assertEqual(sent[1][1]["errorReason"], "BlockedByClient")
        self.assertEqual(sent[2][0], "Fetch.failRequest")
        self.assertEqual(len(blocked), 2)
        self.assertEqual(blocked[0][0], "target-1")
        self.assertEqual(blocked[0][1], "https://evil.example/redirected")
        self.assertIn("out of scope", blocked[0][2])
        self.assertEqual(blocked[1][3], "SubFrame")
        self.assertIn("excluded by scope", blocked[1][2])

    def test_set_policy_swaps_engine_tabscope_and_traffic_policy(self) -> None:
        from oxsy_browser.engine import BrowserEngine
        from oxsy_browser.server import RpcError, Sidecar

        with tempfile.TemporaryDirectory() as td:
            engine = BrowserEngine(Path(td) / "shots", Path(td) / "dl")
            scope = TabScope(
                session=_FakeSession([], []),
                policy=DomainPolicy(),
                control=None,
                screenshot_dir=Path(td),
                download_dir=Path(td),
                upload_root=Path(td),
            )
            engine._policy = DomainPolicy()
            engine.scope = scope
            capture = TrafficCapture("ws://127.0.0.1:1/x", emit=lambda _p: None, policy=engine._policy)
            sidecar = Sidecar(lambda _obj: None)
            sidecar._engine = engine
            sidecar._traffic = capture
            sidecar._policy = engine._policy
            # `_engine.started` is fake: mark via session.
            engine._session = _FakeSession([], [])

            result = asyncio.run(
                sidecar._set_policy(
                    {
                        "block_private": False,
                        "scope": {"domains": ["good.test"], "ports": [443]},
                    }
                )
            )
            self.assertTrue(result["ok"])
            self.assertTrue(result["policy_active"])
            for policy in (sidecar._policy, engine._policy, scope._policy, capture._policy):
                self.assertIsNotNone(policy)
                with self.assertRaises(UrlBlockedError):
                    policy.validate_sync("https://evil.example/")

            sidecar._engine = None
            with self.assertRaises(RpcError):
                asyncio.run(sidecar._set_policy({}))

    # ---------------------------------------------------------------- request interception hard gate

    @staticmethod
    def _interception_sidecar(send, *, policy=None):
        """Sidecar with a fake-but-started engine and a TrafficCapture whose CDP sends go to ``send``."""
        from oxsy_browser.engine import BrowserEngine
        from oxsy_browser.server import Sidecar

        with tempfile.TemporaryDirectory() as td:
            engine = BrowserEngine(Path(td) / "shots", Path(td) / "dl")
            capture = TrafficCapture(
                "ws://127.0.0.1:1/x", emit=lambda _p: None, policy=policy
            )
            capture._send = send  # type: ignore[method-assign]
            sidecar = Sidecar(lambda _obj: None)
            sidecar._engine = engine
            sidecar._traffic = capture
            sidecar._policy = policy
            engine._session = _FakeSession([], [])  # marks engine as started
        return sidecar, engine, capture

    def test_set_policy_enables_fetch_on_already_open_sessions(self) -> None:
        """A scope enforced after ``start`` must intercept tabs that were already open.

        The capture starts with no policy (so attaching sessions only got ``Network.enable``);
        ``set_policy`` with an enforcing scope has to re-assert ``Fetch.enable`` on every attached
        page session, and requests paused on those old sessions are then checked against it.
        """
        sent: list[tuple] = []

        async def send(method, params=None, session_id=None):
            sent.append((method, session_id))
            return {}

        async def run():
            sidecar, _engine, capture = self._interception_sidecar(send, policy=None)
            for sid in ("sess-old-1", "sess-old-2"):
                capture._page_sessions.add(sid)
                await capture._enable_network(sid, f"target-{sid}")
            # Without a policy each session only gets Network.enable (plus the resume that
            # releases the initially paused target).
            self.assertEqual(
                [m for m, _ in sent if m != "Runtime.runIfWaitingForDebugger"],
                ["Network.enable", "Network.enable"],
            )
            self.assertEqual(
                [m for m, _ in sent].count("Runtime.runIfWaitingForDebugger"), 2
            )
            sent.clear()

            result = await sidecar._set_policy(dict(_NO_DNS_SCOPE_PARAMS))
            self.assertTrue(result["ok"])
            self.assertTrue(result["policy_active"])
            # Both pre-existing sessions got Fetch.enable (exactly once each).
            fetch_sessions = [sid for m, sid in sent if m == "Fetch.enable"]
            self.assertEqual(sorted(fetch_sessions), ["sess-old-1", "sess-old-2"])
            self.assertEqual(capture.unprotected_sessions(), {})

            # A request paused on an old tab is now judged by the new scope.
            await capture._handle_fetch_paused(
                "sess-old-1", {"requestId": "r1", "request": {"url": "https://evil.example/x"}}
            )
            await capture._handle_fetch_paused(
                "sess-old-2", {"requestId": "r2", "request": {"url": "https://good.test/x"}}
            )
            self.assertEqual(sent[-2][0], "Fetch.failRequest")
            self.assertEqual(sent[-1][0], "Fetch.continueRequest")

            # A second set_policy is idempotent: nothing is re-sent for protected sessions.
            sent.clear()
            await sidecar._set_policy({**_NO_DNS_SCOPE_PARAMS, "scope": {"domains": ["good.test", "other.test"]}})
            self.assertNotIn("Fetch.enable", [m for m, _ in sent])

        asyncio.run(run())

    def test_set_policy_back_to_non_enforcing_is_symmetric_and_silent(self) -> None:
        """Dropping the enforcing scope keeps Fetch armed (the policy decides) and never errors."""
        sent: list[tuple] = []

        async def send(method, params=None, session_id=None):
            sent.append((method, session_id))
            return {}

        async def run():
            sidecar, _engine, capture = self._interception_sidecar(
                send, policy=DomainPolicy(**_NO_DNS_SCOPE_PARAMS)
            )
            capture._page_sessions.add("sess-1")
            await capture._enable_network("sess-1", "target-1")
            self.assertIn(("Fetch.enable", "sess-1"), sent)

            # Drop the scope entirely: the policy becomes non-enforcing (only the scheme
            # allow-list remains) without any DNS-dependent rule.
            result = await sidecar._set_policy({"block_private": False})
            self.assertTrue(result["ok"])
            self.assertFalse(result["policy_active"])
            # No Fetch.disable / re-enable churn and no unprotected session.
            self.assertNotIn("Fetch.disable", [m for m, _ in sent])
            self.assertEqual([m for m, _ in sent].count("Fetch.enable"), 1)
            self.assertEqual(capture.unprotected_sessions(), {})
            # Requests on the tab are still intercepted (now judged by the relaxed policy). An
            # IP literal (TEST-NET-3, public, not metadata) needs no DNS and is allowed.
            sent.clear()
            await capture._handle_fetch_paused(
                "sess-1", {"requestId": "r1", "request": {"url": "http://203.0.113.5/x"}}
            )
            self.assertEqual(sent[-1][0], "Fetch.continueRequest")
            # Re-enforcing the scope afterwards is likewise silent and keeps Fetch armed.
            result = await sidecar._set_policy(dict(_NO_DNS_SCOPE_PARAMS))
            self.assertTrue(result["policy_active"])
            self.assertEqual([m for m, _ in sent].count("Fetch.enable"), 0)
            await capture._handle_fetch_paused(
                "sess-1", {"requestId": "r2", "request": {"url": "http://203.0.113.5/x"}}
            )
            self.assertEqual(sent[-1][0], "Fetch.failRequest")

        asyncio.run(run())

    def test_fetch_enable_failure_fails_closed_and_blocks_following_actions(self) -> None:
        """``Fetch.enable`` failing on every retry must never degrade to "allow everything".

        ``set_policy`` returns an error, the session is reported as unprotected, and later
        ``act`` calls that could make the browser issue requests are refused with a clear message.
        Read-only actions stay available so the tab can still be inspected. Once ``Fetch.enable``
        succeeds again a ``set_policy`` retry re-arms the session and the gate opens.
        """
        attempts: dict[str, int] = {}
        fail_fetch = {"on": True}

        async def send(method, params=None, session_id=None):
            if method == "Fetch.enable":
                attempts[session_id] = attempts.get(session_id, 0) + 1
                if fail_fetch["on"]:
                    raise RuntimeError("CDP error -32601: Fetch.enable rejected")
            return {}

        async def run():
            from oxsy_browser.server import RpcError

            sidecar, _engine, capture = self._interception_sidecar(send, policy=None)
            capture._page_sessions.add("sess-1")
            await capture._enable_network("sess-1", "target-1")
            self.assertNotIn("Fetch.enable", attempts)  # no policy yet -> nothing to intercept

            with self.assertRaises(RpcError) as ctx:
                await sidecar._set_policy(dict(_NO_DNS_SCOPE_PARAMS))
            message = str(ctx.exception)
            self.assertIn("request interception", message)
            self.assertIn("sess-1", message)
            # Retried, not tried once.
            self.assertEqual(attempts["sess-1"], 3)
            self.assertEqual(
                capture.unprotected_sessions(),
                {"sess-1": "CDP error -32601: Fetch.enable rejected"},
            )

            # Following agent actions that can trigger requests are refused ...
            for action in (
                {"action": "navigate", "url": "https://good.test/"},
                {"action": "click", "index": 1},
                {"action": "evaluate_js", "script": "fetch('https://evil.example/')"},
            ):
                with self.assertRaises(RpcError) as act_ctx:
                    await sidecar._act(action)
                self.assertIn("request interception is not active", str(act_ctx.exception))

            # ... while read-only actions are not stopped by the gate (the fake engine has no
            # real CDP, so they may fail later for unrelated reasons — just not with this error).
            for action in ({"action": "tabs"}, {"action": "wait", "seconds": 0}):
                try:
                    await sidecar._act(action)
                except RpcError as exc:
                    self.assertNotIn("request interception is not active", str(exc))

            # The gap closes as soon as Fetch.enable succeeds: retrying set_policy re-arms the
            # session, the gate opens and the policy is reported active.
            fail_fetch["on"] = False
            result = await sidecar._set_policy(dict(_NO_DNS_SCOPE_PARAMS))
            self.assertTrue(result["ok"])
            self.assertTrue(result["policy_active"])
            self.assertEqual(capture.unprotected_sessions(), {})
            self.assertIsNone(sidecar._interception_error())
            self.assertEqual(attempts["sess-1"], 4)
            # A request on the recovered session is now checked against the scope.
            sent: list[tuple] = []
            original_send = send

            async def recording_send(method, params=None, session_id=None):
                sent.append((method, params or {}, session_id))
                return await original_send(method, params, session_id)

            capture._send = recording_send  # type: ignore[method-assign]
            await capture._handle_fetch_paused(
                "sess-1", {"requestId": "r1", "request": {"url": "https://evil.example/x"}}
            )
            self.assertEqual(sent[-1][0], "Fetch.failRequest")

        asyncio.run(run())


    def test_fetch_enable_failure_at_attach_is_refused_until_recovered(self) -> None:
        """A session whose Fetch.enable fails when it attaches is reported unprotected, and a
        later ``set_policy`` retries it instead of leaving the tab unchecked forever."""
        from oxsy_browser.traffic import InterceptionError

        fail = {"on": True}
        calls: list[str] = []

        async def send(method, params=None, session_id=None):
            if method == "Fetch.enable":
                calls.append(session_id)
                if fail["on"]:
                    raise ConnectionError("boom")
            return {}

        async def run():
            capture = TrafficCapture(
                "ws://127.0.0.1:1/x",
                emit=lambda _p: None,
                policy=DomainPolicy(**_NO_DNS_SCOPE_PARAMS),
            )
            capture._send = send  # type: ignore[method-assign]
            capture._page_sessions.add("sess-1")
            await capture._enable_network("sess-1", "target-1")
            self.assertEqual(len(calls), 3)  # retried at attach
            self.assertEqual(capture.unprotected_sessions(), {"sess-1": "boom"})
            # Network readiness is unaffected: the tab is captured, just not intercepted.
            self.assertIn("target-1", capture._net_ready_targets)
            with self.assertRaises(InterceptionError) as ctx:
                await capture.set_policy(DomainPolicy(scope={"domains": ["other.test"]}))
            self.assertEqual(ctx.exception.failures, {"sess-1": "boom"})

            fail["on"] = False
            await capture.set_policy(DomainPolicy(scope={"domains": ["other.test"]}))
            self.assertEqual(capture.unprotected_sessions(), {})
            # 3 at attach + 3 in the failing set_policy + 1 succeeding retry.
            self.assertEqual(len(calls), 7)

            # Detaching the session drops it from the bookkeeping.
            capture._on_event("Target.detachedFromTarget", {"sessionId": "sess-1"}, None)
            self.assertEqual(capture.unprotected_sessions(), {})
            self.assertNotIn("sess-1", capture._fetch_enabled)

        asyncio.run(run())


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


class RequestInterceptionCoverageTests(unittest.TestCase):
    def _capture(self, policy=None, emit_sink=None):
        from oxsy_browser.traffic import TrafficCapture

        capture = TrafficCapture(
            "ws://127.0.0.1:1/x",
            emit=emit_sink or (lambda _p: None),
            policy=policy,
        )
        sent: list[tuple[str, dict, str | None]] = []

        async def fake_send(method, params=None, session_id=None):
            sent.append((method, params or {}, session_id))
            return {}

        capture._send = fake_send  # type: ignore[method-assign]
        return capture, sent

    def test_fetch_paused_defaults_to_deny_for_non_http_and_missing_urls(self) -> None:
        capture, sent = self._capture(policy=DomainPolicy(**_NO_DNS_SCOPE_PARAMS))

        async def run():
            cases = [
                {"requestId": "r-ws", "request": {"url": "ws://good.test/socket"}},
                {"requestId": "r-wss", "request": {"url": "wss://evil.example/socket"}},
                {"requestId": "r-data", "request": {"url": "data:text/html,hi"}},
                {"requestId": "r-empty", "request": {}},
                {"requestId": "r-noreq"},
                {"requestId": "r-ok", "request": {"url": "https://good.test/api"}},
            ]
            for params in cases:
                await capture._handle_fetch_paused("sess-1", params)

        asyncio.run(run())
        by_request = {params["requestId"]: (method, params) for method, params, _sid in sent}
        for rid in ("r-ws", "r-wss", "r-data", "r-empty", "r-noreq"):
            self.assertEqual(by_request[rid][0], "Fetch.failRequest", rid)
            self.assertEqual(by_request[rid][1]["errorReason"], "BlockedByClient", rid)
        self.assertEqual(by_request["r-ok"][0], "Fetch.continueRequest")

    def test_worker_and_iframe_targets_get_interception_and_page_auto_attaches_children(self) -> None:
        capture, sent = self._capture(policy=DomainPolicy(**_NO_DNS_SCOPE_PARAMS))

        async def run():
            capture._on_event(
                "Target.attachedToTarget",
                {"sessionId": "sid-page", "targetInfo": {"type": "page", "targetId": "t-page", "url": "https://good.test/"}},
                None,
            )
            capture._on_event(
                "Target.attachedToTarget",
                {"sessionId": "sid-worker", "targetInfo": {"type": "worker", "targetId": "t-worker", "url": ""}},
                None,
            )
            capture._on_event(
                "Target.attachedToTarget",
                {"sessionId": "sid-iframe", "targetInfo": {"type": "iframe", "targetId": "t-frame", "url": "https://good.test/f"}},
                None,
            )
            capture._on_event(
                "Target.attachedToTarget",
                {"sessionId": "sid-sw", "targetInfo": {"type": "service_worker", "targetId": "t-sw", "url": "https://good.test/sw.js"}},
                None,
            )
            for _ in range(5):
                await asyncio.sleep(0)
            for task in list(capture._enable_tasks):
                await task

        asyncio.run(run())
        fetch_sessions = {sid for method, _p, sid in sent if method == "Fetch.enable"}
        self.assertEqual(fetch_sessions, {"sid-page", "sid-worker", "sid-iframe", "sid-sw"})
        self.assertEqual(capture.unprotected_sessions(), {}, "all child sessions are intercepted")
        # Page and iframe sessions auto-attach their own children (OOPIFs / nested workers);
        # workers/service workers do not own further targets.
        attach_sessions = {sid for method, _p, sid in sent if method == "Target.setAutoAttach"}
        self.assertEqual(attach_sessions, {"sid-page", "sid-iframe"})
        # The worker's session is tracked just like a page session (detach clears it).
        self.assertIn("sid-worker", capture._page_sessions)
        capture._on_event("Target.detachedFromTarget", {"sessionId": "sid-worker"}, None)
        self.assertNotIn("sid-worker", capture._page_sessions)
        self.assertNotIn("sid-worker", capture._fetch_enabled)

    def test_worker_fetch_failure_is_reported_unprotected(self) -> None:
        from oxsy_browser.traffic import TrafficCapture

        async def send(method, params=None, session_id=None):
            if method == "Fetch.enable" and session_id == "sid-worker":
                raise RuntimeError("Fetch.enable rejected")
            return {}

        capture = TrafficCapture(
            "ws://127.0.0.1:1/x",
            emit=lambda _p: None,
            policy=DomainPolicy(**_NO_DNS_SCOPE_PARAMS),
        )
        capture._send = send  # type: ignore[method-assign]

        async def run():
            capture._on_event(
                "Target.attachedToTarget",
                {"sessionId": "sid-worker", "targetInfo": {"type": "worker", "targetId": "t-w"}},
                None,
            )
            for task in list(capture._enable_tasks):
                await task

        asyncio.run(run())
        self.assertIn("sid-worker", capture.unprotected_sessions())

    def test_session_detach_and_request_finish_clean_up_bookkeeping(self) -> None:
        capture, _sent = self._capture(policy=DomainPolicy(**_NO_DNS_SCOPE_PARAMS))
        capture._seq[("sid-1", "r-1")] = 0
        capture._seq[("sid-2", "r-2")] = 0
        capture._ws_sockets[("sid-1", "ws-1")] = {"url": "ws://good.test/x", "socket_key": "sid-1:ws-1"}
        capture._ws_sockets[("sid-2", "ws-2")] = {"url": "ws://good.test/y", "socket_key": "sid-2:ws-2"}
        capture._drop_session_state("sid-1")
        self.assertNotIn(("sid-1", "r-1"), capture._seq)
        self.assertIn(("sid-2", "r-2"), capture._seq)
        self.assertNotIn(("sid-1", "ws-1"), capture._ws_sockets)
        self.assertIn(("sid-2", "ws-2"), capture._ws_sockets)

        # finishing a request drops its seq counter too
        capture._seq[("sid-2", "r-3")] = 2
        asyncio.run(capture._on_loading_finished("sid-2", {"requestId": "r-3"}))
        self.assertNotIn(("sid-2", "r-3"), capture._seq)


class PolicyInterceptionHardeningTests(unittest.TestCase):
    def test_policy_requires_interception_capture_and_websocket(self) -> None:
        from oxsy_browser.engine import BrowserEngine
        from oxsy_browser.server import RpcError, Sidecar

        with tempfile.TemporaryDirectory() as td:
            sidecar = Sidecar(lambda _o: None)
            with self.assertRaises(RpcError) as ctx:
                asyncio.run(
                    sidecar._start(
                        {
                            "capture_traffic": False,
                            "scope": {"domains": ["good.test"]},
                            "screenshot_dir": str(Path(td) / "shots"),
                        }
                    )
                )
            self.assertIn("capture_traffic", str(ctx.exception))

        with tempfile.TemporaryDirectory() as td:
            engine = BrowserEngine(Path(td) / "shots", Path(td) / "dl")
            engine._session = _FakeSession([], [])
            sidecar = Sidecar(lambda _o: None)
            sidecar._engine = engine
            sidecar._traffic = None
            sidecar._policy = DomainPolicy()
            with self.assertRaises(RpcError) as ctx:
                asyncio.run(
                    sidecar._set_policy({"block_private": False, "scope": {"domains": ["good.test"]}})
                )
            self.assertIn("request interception is unavailable", str(ctx.exception))

    def test_new_targets_wait_for_interception_before_resuming(self) -> None:
        capture = TrafficCapture(
            "ws://127.0.0.1:1/x",
            emit=lambda _p: None,
            policy=DomainPolicy(**_NO_DNS_SCOPE_PARAMS),
        )
        sent: list[tuple[str, dict, str | None]] = []

        async def fake_send(method, params=None, session_id=None):
            sent.append((method, params or {}, session_id))
            return {}

        capture._send = fake_send  # type: ignore[method-assign]

        async def run():
            capture._on_event(
                "Target.attachedToTarget",
                {"sessionId": "sid-page", "targetInfo": {"type": "page", "targetId": "t-page"}},
                None,
            )
            for task in list(capture._enable_tasks):
                await task

        asyncio.run(run())
        order = [(m, sid) for m, _p, sid in sent if sid == "sid-page"]
        self.assertLess(
            order.index(("Fetch.enable", "sid-page")),
            order.index(("Runtime.runIfWaitingForDebugger", "sid-page")),
            "targets must stay paused until Fetch.enable succeeded",
        )
        auto = [p for m, p, sid in sent if m == "Target.setAutoAttach" and sid == "sid-page"]
        self.assertTrue(auto and auto[0].get("waitForDebuggerOnStart") is True, auto)

        # Interception failure keeps the target paused (never resume an uninspected target).
        sent2: list[tuple[str, dict, str | None]] = []

        async def failing_send(method, params=None, session_id=None):
            if method == "Fetch.enable":
                raise RuntimeError("nope")
            sent2.append((method, params or {}, session_id))
            return {}

        capture2 = TrafficCapture(
            "ws://127.0.0.1:1/x",
            emit=lambda _p: None,
            policy=DomainPolicy(**_NO_DNS_SCOPE_PARAMS),
        )
        capture2._send = failing_send  # type: ignore[method-assign]

        async def run2():
            capture2._on_event(
                "Target.attachedToTarget",
                {"sessionId": "sid-w", "targetInfo": {"type": "worker", "targetId": "t-w"}},
                None,
            )
            for task in list(capture2._enable_tasks):
                await task

        asyncio.run(run2())
        self.assertNotIn("Runtime.runIfWaitingForDebugger", [m for m, _p, _sid in sent2])
        self.assertIn("sid-w", capture2.unprotected_sessions())


class TabScopeBindingConcurrencyTests(unittest.TestCase):
    def test_concurrent_ensure_binding_creates_one_tab_per_owner(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            scope = TabScope(
                session=_FakeSession([], []),
                policy=DomainPolicy(block_private=False),
                control=None,
                screenshot_dir=Path(td),
                download_dir=Path(td),
                upload_root=Path(td),
            )
            created: list[str] = []

            async def fake_infos():
                await asyncio.sleep(0.05)
                return {tid: {"targetId": tid, "type": "page"} for tid in created}

            async def fake_create(url):  # noqa: ARG001
                await asyncio.sleep(0.05)
                tid = f"t-{len(created) + 1}"
                created.append(tid)
                return tid

            async def fake_prepare(target_id, target_url):  # noqa: ARG001
                return None

            scope._page_target_infos = fake_infos  # type: ignore[method-assign]
            scope._create_target_only = fake_create  # type: ignore[method-assign]
            scope._prepare_new_target = fake_prepare  # type: ignore[method-assign]

            async def run():
                return await asyncio.gather(
                    scope.ensure_binding("alice"),
                    scope.ensure_binding("alice"),
                )

            (b1, new1), (b2, new2) = asyncio.run(run())
            self.assertEqual(b1.target_id, b2.target_id)
            self.assertEqual(len(created), 1, "concurrent ensure_binding must create one tab")
            self.assertEqual(sum(1 for n in (new1, new2) if n), 1)
            self.assertEqual(len(scope._bindings), 1)


class DocInfoAndPageLocationTests(unittest.TestCase):
    @staticmethod
    def _session_returning(value):
        class _Runtime:
            async def evaluate(self, params=None, session_id=None):  # noqa: ARG002
                return {"result": {"value": value}}

        class _Session:
            async def get_or_create_cdp_session(self, target_id=None, focus=False):  # noqa: ARG002
                return SimpleNamespace(
                    cdp_client=SimpleNamespace(send=SimpleNamespace(Runtime=_Runtime())),
                    session_id="s1",
                )

        return _Session()

    def test_doc_info_uses_object_literal_and_fails_closed_on_bad_shapes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            good = {"url": "https://good.test/", "title": "G", "ready": "complete", "timeOrigin": 1.0}
            scope = TabScope(
                session=self._session_returning(good),
                policy=DomainPolicy(block_private=False),
                control=None,
                screenshot_dir=Path(td),
                download_dir=Path(td),
                upload_root=Path(td),
            )
            info = asyncio.run(scope._doc_info("t1"))
            self.assertEqual(info["url"], "https://good.test/")
            # Legacy JSON string is still accepted (older mocks / CDP shapes).
            legacy = TabScope(
                session=self._session_returning('{"url":"https://good.test/x","title":"L","ready":"complete"}'),
                policy=DomainPolicy(block_private=False),
                control=None,
                screenshot_dir=Path(td),
                download_dir=Path(td),
                upload_root=Path(td),
            )
            self.assertEqual(asyncio.run(legacy._doc_info("t1"))["url"], "https://good.test/x")
            # Any non-mapping value fails closed as TabScopeError (never AttributeError).
            for bad in (None, "null", "[1]", 7, [1, 2]):
                broken = TabScope(
                    session=self._session_returning(bad),
                    policy=DomainPolicy(block_private=False),
                    control=None,
                    screenshot_dir=Path(td),
                    download_dir=Path(td),
                    upload_root=Path(td),
                )
                with self.assertRaises(TabScopeError, msg=repr(bad)):
                    asyncio.run(broken._doc_info("t1"))

    def test_doc_info_expression_does_not_depend_on_json_stringify(self) -> None:
        captured: list[str] = []

        class _Runtime:
            async def evaluate(self, params=None, session_id=None):  # noqa: ARG002
                captured.append((params or {}).get("expression", ""))
                return {"result": {"value": {"url": "about:blank", "title": "", "ready": "complete"}}}

        class _Session:
            async def get_or_create_cdp_session(self, target_id=None, focus=False):  # noqa: ARG002
                return SimpleNamespace(
                    cdp_client=SimpleNamespace(send=SimpleNamespace(Runtime=_Runtime())),
                    session_id="s1",
                )

        with tempfile.TemporaryDirectory() as td:
            scope = TabScope(
                session=_Session(),
                policy=DomainPolicy(block_private=False),
                control=None,
                screenshot_dir=Path(td),
                download_dir=Path(td),
                upload_root=Path(td),
            )
            asyncio.run(scope._doc_info("t1"))
        self.assertTrue(captured)
        self.assertNotIn("JSON.stringify", captured[0])
        self.assertIn("location.href", captured[0])

    def test_engine_page_location_prefers_object_value(self) -> None:
        from oxsy_browser.engine import BrowserEngine

        with tempfile.TemporaryDirectory() as td:
            engine = BrowserEngine(Path(td) / "shots", Path(td) / "dl")
            engine._policy = DomainPolicy(block_private=False)
            engine._session = self._session_returning({"url": "https://good.test/p", "title": "P"})
            loc = asyncio.run(engine._page_location())
            self.assertEqual(loc, {"url": "https://good.test/p", "title": "P"})
            engine._session = self._session_returning([1, 2])
            self.assertIsNone(asyncio.run(engine._page_location()))

    def test_malformed_url_policy_error_and_blocked_record_consumption(self) -> None:
        from oxsy_browser.engine import BrowserEngine

        with tempfile.TemporaryDirectory() as td:
            scope = TabScope(
                session=_FakeSession([{"targetId": "t1", "type": "page", "url": "https://good.test/"}], []),
                policy=DomainPolicy(block_private=False),
                control=None,
                screenshot_dir=Path(td),
                download_dir=Path(td),
                upload_root=Path(td),
            )
            aborted: list[str] = []

            async def fake_abort(target_id):
                aborted.append(target_id)

            scope._abort_target_to_blank = fake_abort  # type: ignore[method-assign]

            async def run():
                with self.assertRaises(TabScopeError) as ctx:
                    await scope._check_target_url("t1", "http://[::1")
                self.assertIn("URL policy", str(ctx.exception))
                self.assertEqual(aborted, ["t1"])

            asyncio.run(run())

            engine = BrowserEngine(Path(td) / "shots", Path(td) / "dl")
            engine._session = _FakeSession(
                [{"targetId": "t1", "type": "page", "url": "https://good.test/"}], []
            )
            engine._policy = DomainPolicy(block_private=False)
            engine.scope = scope
            scope.record_blocked_navigation("t1", "https://evil.example/", "out of scope")
            consumed = engine._take_blocked_focus_navigation()
            self.assertIsNotNone(consumed)
            self.assertEqual(consumed.get("url"), "https://evil.example/")
            self.assertIsNone(engine._take_blocked_focus_navigation(), "record is consumed once")

    def test_suggested_download_filename_cannot_escape_download_dir(self) -> None:
        from oxsy_browser.engine import BrowserEngine

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            downloads = root / "dl"
            downloads.mkdir()
            outside = root / "escape.json"
            outside.write_text("outside")
            inside = downloads / "ok.txt"
            inside.write_text("inside")
            engine = BrowserEngine(root / "shots", downloads)
            engine._policy = DomainPolicy(block_private=False)
            path = asyncio.run(
                engine._resolve_download_path(
                    {"suggested_filename": "../escape.json"}, downloads, time.time() - 10
                )
            )
            self.assertEqual(Path(path).parent, downloads.resolve())
            self.assertNotEqual(Path(path), outside.resolve())

    def test_download_trigger_navigation_error_surfaces_immediately(self) -> None:
        from oxsy_browser.engine import BrowserEngine, EngineError

        class _Ctrl:
            def download_guids(self):
                return set()

            async def configure_downloads(self, path):  # noqa: ARG002
                return None

            async def page_navigate(self, target_id, url):  # noqa: ARG002
                raise RuntimeError("boom: dead target")

        with tempfile.TemporaryDirectory() as td:
            engine = BrowserEngine(Path(td) / "shots", Path(td) / "dl")
            engine._policy = DomainPolicy(block_private=False)
            engine._session = DocInfoAndPageLocationTests._session_returning(
                {"url": "http://127.0.0.1:9/start", "title": ""}
            )
            engine._session.agent_focus_target_id = "t1"
            engine._control = _Ctrl()
            started = time.monotonic()
            with self.assertRaises(EngineError) as ctx:
                asyncio.run(engine.download(url="http://127.0.0.1:9/file"))
            self.assertIn("boom", str(ctx.exception))
            self.assertLess(time.monotonic() - started, 5.0, "no 60s poll on a dead control channel")

    def test_control_retry_only_on_stale_session_errors(self) -> None:
        from oxsy_browser.control import CdpControl, ControlError, _is_stale_session_error

        self.assertTrue(_is_stale_session_error("CDP error -32001: Session with given ID not found"))
        self.assertTrue(_is_stale_session_error("CDP error: Target closed"))
        self.assertFalse(_is_stale_session_error("CDP error -32602: Invalid parameters"))

        async def scenario(error_message: str):
            control = CdpControl("ws://127.0.0.1:1/x", lambda _k, _p: None)
            control._ws = object()  # pretend connected
            control._sessions = {"t1": "old-sid"}
            control._session_targets = {"old-sid": "t1"}
            attach_count = {"n": 0}
            sent: list[tuple[str, str | None]] = []

            async def ensure_session(target_id):
                attach_count["n"] += 1
                sid = "old-sid" if attach_count["n"] == 1 else "new-sid"
                control._sessions[target_id] = sid
                return sid

            async def fake_send(method, params=None, session_id=None):
                sent.append((method, session_id))
                if method == "Target.detachFromTarget":
                    return {}
                if session_id == "new-sid":
                    return {"ok": True}
                raise ControlError(error_message)

            control.ensure_session = ensure_session  # type: ignore[method-assign]
            control._send = fake_send  # type: ignore[method-assign]
            try:
                await control._send_on_target("t1", "Page.getFrameTree", {})
                return "ok", sent, attach_count["n"]
            except ControlError:
                return "error", sent, attach_count["n"]

        # Application error: no retry, no detach, no re-attach.
        result, sent, attaches = asyncio.run(scenario("CDP error -32602: Invalid parameters"))
        self.assertEqual(result, "error")
        self.assertEqual(attaches, 1)
        self.assertNotIn("Target.detachFromTarget", [m for m, _ in sent])
        # Stale session: detach the old session, re-attach once and retry.
        result, sent, attaches = asyncio.run(
            scenario("CDP error -32001: Session with given ID not found")
        )
        self.assertEqual(result, "ok")
        self.assertEqual(attaches, 2)
        self.assertIn(("Target.detachFromTarget", None), sent)
        self.assertEqual(sent[-1], ("Page.getFrameTree", "new-sid"))

    def test_encode_protocol_message_returns_none_on_serialization_error(self) -> None:
        from oxsy_browser.server import encode_protocol_message

        line = encode_protocol_message({"ok": True})
        self.assertTrue(line.endswith("\n"))
        self.assertIn('"ok":true', line)
        self.assertIsNone(encode_protocol_message({"bad": object()}))


class ProfileCleanupMarkerTests(unittest.TestCase):
    def test_prepare_user_data_dir_only_touches_marked_profiles(self) -> None:
        from oxsy_browser.chrome import mark_user_data_dir, prepare_user_data_dir

        with tempfile.TemporaryDirectory() as td:
            plain = Path(td) / "user-chrome-profile"
            plain.mkdir()
            lock = plain / "SingletonLock"
            lock.write_text("user browser lock")
            prepare_user_data_dir(str(plain))
            self.assertTrue(lock.exists(), "unmarked user profile must not be modified")

            managed = Path(td) / "sidecar-profile"
            mark_user_data_dir(str(managed))
            managed_lock = managed / "SingletonLock"
            managed_lock.write_text("stale")
            prepare_user_data_dir(str(managed))
            self.assertFalse(managed_lock.exists(), "sidecar-managed profile locks are cleared")

    def test_prepare_user_data_dir_backfills_legacy_profiles_inside_profiles_root(self) -> None:
        from oxsy_browser.chrome import PROFILE_MARKER_NAME, prepare_user_data_dir

        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "profiles"
            root.mkdir()
            legacy = root / "legacy-instance"
            legacy.mkdir()
            (legacy / "Default").mkdir()
            (legacy / "Default" / "Cookies").write_text("old")
            legacy_lock = legacy / "SingletonLock"
            legacy_lock.write_text("stale")

            # Legacy non-empty profile inside the sidecar-owned root gets marked and cleaned.
            prepare_user_data_dir(str(legacy), profiles_root=str(root))
            self.assertTrue((legacy / PROFILE_MARKER_NAME).is_file())
            self.assertFalse(legacy_lock.exists(), "legacy sidecar profile lock cleared after marking")

            # The root itself is never treated as a profile.
            root_lock = root / "SingletonLock"
            root_lock.write_text("keep")
            prepare_user_data_dir(str(root), profiles_root=str(root))
            self.assertFalse((root / PROFILE_MARKER_NAME).exists())
            self.assertTrue(root_lock.exists())

            # A directory outside the root (user's own Chrome profile) stays untouched even
            # when profiles_root is supplied.
            outside = Path(td) / "user-chrome-profile"
            outside.mkdir()
            outside_lock = outside / "SingletonLock"
            outside_lock.write_text("user")
            prepare_user_data_dir(str(outside), profiles_root=str(root))
            self.assertFalse((outside / PROFILE_MARKER_NAME).exists())
            self.assertTrue(outside_lock.exists())

            # A symlink under the root pointing at the user profile must not mark the target.
            linked = root / "link-out"
            try:
                linked.symlink_to(outside, target_is_directory=True)
            except (OSError, NotImplementedError):
                linked = None
            if linked is not None:
                prepare_user_data_dir(str(linked), profiles_root=str(root))
                self.assertFalse((outside / PROFILE_MARKER_NAME).exists())
                self.assertTrue(outside_lock.exists())

    def test_server_start_does_not_mark_symlinked_profile_outside_profiles_root(self) -> None:
        from unittest import mock
        from oxsy_browser import server as server_module
        from oxsy_browser.chrome import PROFILE_MARKER_NAME
        from oxsy_browser.server import RpcError, Sidecar

        async def fake_to_thread(func, *args, **kwargs):
            name = getattr(func, "__name__", str(func))
            if name == "find_chromium":
                return ("/fake/chrome", "fake")
            if name == "prepare_user_data_dir":
                return None
            if name == "launch_chromium":
                raise RuntimeError("stop-after-launch")
            raise RuntimeError(f"unexpected to_thread call: {name}")

        async def run_start(sidecar, params):
            with mock.patch.object(server_module.asyncio, "to_thread", side_effect=fake_to_thread):
                with self.assertRaises((RpcError, RuntimeError)):
                    await sidecar._start(params)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "profiles"
            root.mkdir()
            outside = Path(td) / "outside-empty"
            outside.mkdir()
            linked = root / "link-out"
            try:
                linked.symlink_to(outside, target_is_directory=True)
            except (OSError, NotImplementedError):
                self.skipTest("symlinks unavailable")

            # A symlink under profiles_root pointing at an empty dir outside the root must
            # not receive the sidecar marker.
            asyncio.run(
                run_start(
                    Sidecar(lambda _obj: None),
                    {
                        "headless": True,
                        "screenshot_dir": str(Path(td) / "shots"),
                        "user_data_dir": str(linked),
                        "profiles_root": str(root),
                        "capture_traffic": False,
                    },
                )
            )
            self.assertFalse((outside / PROFILE_MARKER_NAME).exists())

            # An empty profile inside profiles_root is still marked as sidecar-managed.
            managed = root / "managed-empty"
            managed.mkdir()
            asyncio.run(
                run_start(
                    Sidecar(lambda _obj: None),
                    {
                        "headless": True,
                        "screenshot_dir": str(Path(td) / "shots2"),
                        "user_data_dir": str(managed),
                        "profiles_root": str(root),
                        "capture_traffic": False,
                    },
                )
            )
            self.assertTrue((managed / PROFILE_MARKER_NAME).is_file())


if __name__ == "__main__":
    unittest.main(verbosity=2)

