#!/usr/bin/env python3
"""Smoke test for sidecar `view` RPC (HITL live page state + manual navigation).

Usage:
  # Fast in-process mock tests only (no Chrome / browser-use launch):
  python3 /root/view-a/browser/smoke_test_view.py --mock-only

  # Mock tests + real sidecar/Chrome over stdio JSON Lines:
  PYTHONPATH=/root/view-a/browser /mnt/d/开发/0xSY-Agent/browser/.venv/bin/python \
      /root/view-a/browser/smoke_test_view.py

Real mode starts its own local 127.0.0.1 HTTP server on a random ephemeral port and its own
sidecar (with an isolated temp user-data-dir). Teardown only ever touches processes belonging
to this run (matched by pid or unique profile path).
"""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from oxsy_browser.control import ControlError  # noqa: E402
from oxsy_browser.engine import EngineError  # noqa: E402
from oxsy_browser.server import RpcError, Sidecar, _normalize_view_url  # noqa: E402


# =============================================================================
# In-process mocks for sidecar `view` (no Chrome started)
# =============================================================================


class MockEventBus:
    def __init__(self):
        self.dispatched: list = []

    async def dispatch(self, event):
        self.dispatched.append(type(event).__name__)
        return None


class _MockTargetDomain:
    def __init__(self, engine: "MockEngine"):
        self.engine = engine

    async def getTargets(self):
        infos = [
            {
                "targetId": tid,
                "type": "page",
                "url": p["url"],
                "title": p["title"],
            }
            for tid, p in self.engine.pages.items()
        ]
        infos.extend(self.engine.extra_targets)
        return {"targetInfos": infos}

    async def closeTarget(self, params=None, **kw):
        params = params or kw
        tid = params.get("targetId")
        self.engine.close_page(tid)
        return {"success": True}


class _MockSend:
    def __init__(self, engine: "MockEngine"):
        self.Target = _MockTargetDomain(engine)


class MockCdpClient:
    def __init__(self, engine: "MockEngine"):
        self.send = _MockSend(engine)


class MockSession:
    def __init__(self, engine: "MockEngine"):
        self.engine = engine
        self.agent_focus_target_id = "t1"
        self.cdp_client = MockCdpClient(engine)
        self.event_bus = MockEventBus()

    async def _cdp_create_new_page(self, url: str = "about:blank"):
        return self.engine.add_page(url)

    async def get_current_page_url(self):
        tid = self.agent_focus_target_id
        p = self.engine.pages.get(tid)
        return p["url"] if p else None

    async def get_current_page_title(self):
        tid = self.agent_focus_target_id
        p = self.engine.pages.get(tid)
        return p["title"] if p else None


class MockScope:
    def __init__(self):
        self.owner_map = {"ownerA": "tOwner"}

    async def ensure_binding(self, owner: str, tab_handle: str | None = None):
        tid = self.owner_map.get(owner, "tOwner")
        return SimpleNamespace(target_id=tid), False


class MockEngine:
    def __init__(self):
        self.started = True
        self.pages: dict[str, dict] = {}
        self.extra_targets: list[dict] = [
            {"targetId": "sw-1", "type": "service_worker", "url": "chrome-extension://abc/bg.js", "title": "bg"},
            {"targetId": "dt-1", "type": "page", "url": "devtools://devtools/bundled/inspector.html", "title": "DevTools"},
        ]
        self.entry_seq = 100
        self._add_raw("t1", "https://one.test/", "One")
        self._add_raw("t2", "https://two.test/", "Two")
        self._add_raw("t3", "https://three.test/", "Three")
        self._add_raw("tOwner", "https://owner.test/", "Owner")
        self.activated: list[str] = []
        self.focused: list[str] = []
        self.scope = MockScope()
        self._session = MockSession(self)
        self.browser_closed = False

    def _add_raw(self, tid: str, url: str, title: str):
        self.pages[tid] = {
            "url": url,
            "title": title,
            "entries": [{"id": self.entry_seq, "url": url}],
            "index": 0,
        }
        self.entry_seq += 1

    def add_page(self, url: str = "about:blank") -> str:
        tid = f"new-{len(self.pages) + 1}-{int(time.time() * 1000) % 100000}"
        while tid in self.pages:
            tid += "x"
        title = "Blank" if url == "about:blank" else f"Title:{url}"
        self._add_raw(tid, url, title)
        return tid

    def close_page(self, tid: str):
        self.pages.pop(tid, None)
        if self._session.agent_focus_target_id not in self.pages:
            self._session.agent_focus_target_id = next(iter(self.pages), None)

    def focus_target_id(self):
        return self._session.agent_focus_target_id

    async def activate_target(self, target_id: str):
        self.activated.append(target_id)

    async def _focus_target(self, target_id: str, label: str):
        if target_id not in self.pages:
            raise EngineError(f"unknown target {target_id}")
        self.focused.append((target_id, label))
        self._session.agent_focus_target_id = target_id

    async def validate_target_url(self, url):
        if "blocked.test" in url:
            raise EngineError("Navigation blocked by URL policy: host 'blocked.test' is blocked")
        return url

    async def get_location(self):
        tid = self.focus_target_id()
        p = self.pages.get(tid) or {}
        return {"url": p.get("url", "") or "", "title": p.get("title", "") or "", "tabs": []}


class MockControl:
    def __init__(self, engine: MockEngine):
        self.engine = engine
        self.screencast_active = True
        self.screencast_target: str | None = "t1"
        self.retargets: list[str] = []
        self.calls: list[tuple] = []
        self.navigated_urls: list[tuple[str, str]] = []

    async def screencast_retarget(self, target_id: str):
        if not self.screencast_active:
            return
        self.retargets.append(target_id)
        self.screencast_target = target_id

    async def screencast_start(self, target_id: str, quality: int = 70, max_width: int = 1280, max_height: int = 800):
        self.screencast_active = True
        self.screencast_target = target_id
        self.retargets.append(target_id)

    async def _send(self, method: str, params: dict | None = None, session_id: str | None = None):
        params = params or {}
        self.calls.append((None, method, params))
        if method == "Target.getTargets":
            return await self.engine._session.cdp_client.send.Target.getTargets()
        if method == "Target.createTarget":
            return {"targetId": self.engine.add_page(params.get("url", "about:blank"))}
        if method == "Target.closeTarget":
            closing = params.get("targetId")
            self.engine.close_page(closing)
            if self.screencast_active and closing == self.screencast_target:
                # Chrome detaches the closed target's session (Target.detachedFromTarget).
                self.screencast_active = False
                self.screencast_target = None
            return {"success": True}
        raise ControlError(f"unexpected browser-level method {method}")

    async def _send_on_target(self, target_id: str, method: str, params: dict):
        self.calls.append((target_id, method, params))
        p = self.engine.pages.get(target_id)
        if p is None:
            raise ControlError(f"no such target {target_id}")
        if method == "Page.getNavigationHistory":
            return {"currentIndex": p["index"], "entries": list(p["entries"])}
        if method == "Page.navigateToHistoryEntry":
            eid = params.get("entryId")
            for i, e in enumerate(p["entries"]):
                if e["id"] == eid:
                    p["index"] = i
                    p["url"] = e["url"]
                    p["title"] = f"Title:{e['url']}" if e["url"] != "about:blank" else "Blank"
                    return {}
            raise ControlError(f"no history entry {eid}")
        if method == "Page.reload":
            return {}
        raise ControlError(f"unexpected target method {method}")

    async def page_navigate(self, target_id: str, url: str):
        self.navigated_urls.append((target_id, url))
        if "hardfail" in url:
            raise ControlError("mock hard navigation failure")
        p = self.engine.pages.get(target_id)
        if p is None:
            raise ControlError(f"no such target {target_id}")
        entries = p["entries"][: p["index"] + 1]
        entries.append({"id": self.engine.entry_seq, "url": url})
        self.engine.entry_seq += 1
        p["entries"] = entries
        p["index"] = len(entries) - 1
        p["url"] = url
        p["title"] = f"Title:{url}" if url != "about:blank" else "Blank"
        if "refused" in url:
            return {"frameId": "F1", "errorText": "net::ERR_CONNECTION_REFUSED"}
        return {"frameId": "F1", "loaderId": "L1"}


def make_mock_sidecar(control_mode: str = "human"):
    sc = Sidecar(lambda _line: None)
    engine = MockEngine()
    control = MockControl(engine)
    sc._engine = engine
    sc._control = control
    sc._control_mode = control_mode
    return sc, engine, control


async def run_mock_tests() -> tuple[int, int]:
    passed = 0
    failed = 0

    def check(name: str, ok: bool, detail: str = ""):
        nonlocal passed, failed
        if ok:
            passed += 1
            print(f"  PASS(mock): {name}", flush=True)
        else:
            failed += 1
            print(f"  FAIL(mock): {name} -- {str(detail)[:300]}", flush=True)

    async def expect_rpc_error(name: str, coro, needle: str | None = None):
        try:
            res = await coro
        except RpcError as exc:
            ok = needle is None or needle.lower() in str(exc).lower()
            check(name, ok, f"message={exc}")
        except Exception as exc:
            check(name, False, f"expected RpcError, got {type(exc).__name__}: {exc}")
        else:
            check(name, False, f"expected RpcError, got result {str(res)[:200]}")

    # 1. Parameter & scheme validation.
    sc, engine, control = make_mock_sidecar()
    for bad_action in ["teleport", 123, True, None]:
        await expect_rpc_error(f"invalid action {bad_action!r} -> RpcError", sc._dispatch("view", {"action": bad_action}))

    # Write actions require explicit human takeover; state stays read-only in agent mode.
    sc_agent, _eng_agent, _ctl_agent = make_mock_sidecar(control_mode="agent")
    await expect_rpc_error(
        "view write action rejected in agent mode",
        sc_agent._dispatch("view", {"action": "navigate", "url": "http://a.com"}),
        "human",
    )
    agent_state = await sc_agent._dispatch("view", {"action": "state"})
    check("view state allowed in agent mode", agent_state.get("ok") is True, str(agent_state)[:200])

    default_state = await sc._dispatch("view", {})
    check("omitted action defaults to state", default_state.get("ok") is True and default_state.get("running") is True, str(default_state)[:200])

    for bad_params, label in [
        ({"action": "navigate"}, "navigate missing url"),
        ({"action": "navigate", "url": ""}, "navigate empty url"),
        ({"action": "navigate", "url": "   "}, "navigate blank url"),
        ({"action": "navigate", "url": 123}, "navigate non-string url"),
        ({"action": "view"}, "unknown action view"),
        ({"action": "activate_tab"}, "activate_tab missing tab_id"),
        ({"action": "activate_tab", "tab_id": ""}, "activate_tab empty tab_id"),
        ({"action": "activate_tab", "tab_id": 42}, "activate_tab non-string tab_id"),
        ({"action": "activate_tab", "tab_id": "does-not-exist"}, "activate_tab nonexistent tab_id"),
        ({"action": "close_tab", "tab_id": "does-not-exist"}, "close_tab nonexistent tab_id"),
        ({"action": "navigate", "tab_id": "does-not-exist", "url": "example.com"}, "navigate nonexistent tab_id"),
        ({"action": "reload", "tab_id": "does-not-exist"}, "reload nonexistent tab_id"),
        ({"action": "back", "tab_id": 99}, "back non-string tab_id"),
        ({"action": "reload", "ignore_cache": "yes"}, "reload non-bool ignore_cache"),
        ({"action": "new_tab", "url": 99}, "new_tab non-string url"),
        ({"action": "new_tab", "url": "javascript:1"}, "new_tab javascript scheme"),
        ({"action": "new_tab", "url": "file:///tmp/x"}, "new_tab file scheme"),
        ({"action": "new_tab", "url": "about:config"}, "new_tab about:config scheme"),
    ]:
        before_tabs = len(engine.pages)
        await expect_rpc_error(f"{label} -> RpcError", sc._dispatch("view", bad_params))
        if label.startswith("new_tab") and bad_params.get("action") == "new_tab":
            check(f"{label} did not create tab", len(engine.pages) == before_tabs, f"{before_tabs} -> {len(engine.pages)}")

    for bad_url in [
        "javascript:alert(1)",
        "file:///etc/passwd",
        "data:text/html,<h1>x</h1>",
        "chrome://settings",
        "chrome-extension://abc/x",
        "about:config",
        "ftp://example.com/x",
    ]:
        await expect_rpc_error(f"navigate {bad_url!r} rejected", sc._dispatch("view", {"action": "navigate", "url": bad_url}), "scheme")

    await expect_rpc_error(
        "sidecar validate_target_url policy block -> RpcError",
        sc._dispatch("view", {"action": "navigate", "url": "https://blocked.test/x"}),
        "policy",
    )

    # 2. URL normalization (via navigate calls).
    nav_cases = [
        ("example.com", "https://example.com"),
        ("  example.com/a?b=1 ", "https://example.com/a?b=1"),
        ("localhost:8080/x", "http://localhost:8080/x"),
        ("192.168.1.2:9000", "http://192.168.1.2:9000"),
        ("[::1]:8080", "http://[::1]:8080"),
        ("http://a.com", "http://a.com"),
        ("HTTPS://B.com/X", "HTTPS://B.com/X"),
        ("about:blank", "about:blank"),
        ("ABOUT:BLANK", "about:blank"),
    ]
    norm_ok = True
    norm_detail = ""
    for raw, expected in nav_cases:
        r = await sc._dispatch("view", {"action": "navigate", "tab_id": "t1", "url": raw})
        got = control.navigated_urls[-1][1]
        if got != expected or r.get("ok") is not True:
            norm_ok = False
            norm_detail = f"{raw!r} -> {got!r}, expected {expected!r}"
            break
    check("URL normalization rules on navigate", norm_ok, norm_detail)

    # Pure helper checks too.
    pure_ok = True
    try:
        for bad in ["javascript:1", "file:///x", "data:x", ""]:
            try:
                _normalize_view_url(bad)
                pure_ok = False
            except RpcError:
                pass
    except Exception:
        pure_ok = False
    check("_normalize_view_url rejects bad inputs", pure_ok)

    # 3. _resolve_view_target priority identical to _input.
    sc, engine, control = make_mock_sidecar()
    p_explicit = await sc._resolve_view_target({"tab_id": "t2", "owner": "ownerA"})
    check("target priority: explicit tab_id wins", p_explicit == "t2", p_explicit)

    p_owner = await sc._resolve_view_target({"owner": "ownerA"})
    check("target priority: owner binding beats screencast/focus", p_owner == "tOwner", p_owner)

    p_cast = await sc._resolve_view_target({})
    check("target priority: screencast_target beats focus_target_id", p_cast == "t1" and engine.focus_target_id() == "t1", p_cast)
    engine._session.agent_focus_target_id = "t2"
    p_cast2 = await sc._resolve_view_target({})
    check("target priority: screencast_target 't1' vs focus 't2'", p_cast2 == "t1", p_cast2)

    control.screencast_active = False
    p_focus = await sc._resolve_view_target({})
    check("target priority: focus target when screencast inactive", p_focus == "t2", p_focus)

    engine._session.agent_focus_target_id = None
    await expect_rpc_error("_resolve_view_target raises RpcError when no target", sc._resolve_view_target({}))
    st_empty = await sc._dispatch("view", {"action": "state"})
    check("view state does not crash with zero focused target", st_empty.get("ok") is True and st_empty.get("running") is True, str(st_empty)[:200])

    # 4. state output shape & filtering of devtools/extension/non-page targets.
    sc, engine, control = make_mock_sidecar()
    engine._session.agent_focus_target_id = "t2"
    st = await sc._dispatch("view", {"action": "state"})
    tabs = st.get("tabs") or []
    tids = [t["target_id"] for t in tabs]
    check("state filters out devtools/extension/non-page targets", "dt-1" not in tids and "sw-1" not in tids and set(tids) == set(engine.pages.keys()), str(tids))
    check("state url/title match screencast target", st["url"] == "https://one.test/" and st["title"] == "One", f"{st['url']} {st['title']}")
    check("state active_target_id & screencast_target", st["screencast_target"] == "t1" and st["active_target_id"] == "t1", str(st)[:200])
    active_flags = [t["target_id"] for t in tabs if t["active"]]
    check("state tabs active flag matches screencast target", active_flags == ["t1"], str(active_flags))
    shape_ok = all(
        set(["target_id", "id", "url", "title", "type", "active"]).issubset(t.keys())
        and t["type"] == "page"
        and isinstance(t["active"], bool)
        and t["id"] == t["target_id"]
        for t in tabs
    ) and all(isinstance(st[k], bool) for k in ("can_go_back", "can_go_forward", "ok", "running"))
    check("state returns full contract fields", shape_ok, str(st)[:300])

    # 5. navigate with errorText -> warning (no RpcError); hard failure -> RpcError.
    sc, engine, control = make_mock_sidecar()
    nav_err = await sc._dispatch("view", {"action": "navigate", "tab_id": "t1", "url": "http://127.0.0.1:1/refused"})
    check("navigate errorText returns warning without raising", nav_err.get("ok") is True and nav_err.get("warning") == "net::ERR_CONNECTION_REFUSED" and "error" not in nav_err, str(nav_err)[:250])
    await expect_rpc_error("navigate ControlError -> RpcError", sc._dispatch("view", {"action": "navigate", "url": "https://hardfail.test/"}), "mock hard")

    # Explicit tab_id navigate activates/retargets screencast when target differs.
    await sc._dispatch("view", {"action": "navigate", "tab_id": "t2", "url": "https://two.test/nav"})
    check("navigate explicit tab_id retargets screencast to that tab", control.screencast_target == "t2" and control.retargets[-1] == "t2", str(control.retargets))

    # 6. back / forward / reload.
    sc, engine, control = make_mock_sidecar()
    control.screencast_target = "t1"
    await sc._dispatch("view", {"action": "navigate", "url": "https://one.test/pageA"})
    await sc._dispatch("view", {"action": "navigate", "url": "https://one.test/pageB"})
    b1 = await sc._dispatch("view", {"action": "back"})
    check("back goes to previous URL and can_go_forward=True", b1["url"] == "https://one.test/pageA" and b1["can_go_forward"] is True and b1["can_go_back"] is True, f"{b1['url']} back={b1['can_go_back']} fwd={b1['can_go_forward']}")
    b2 = await sc._dispatch("view", {"action": "back"})
    check("second back goes further back (can_go_back False at oldest reachable)", b2["can_go_back"] is False and b2["can_go_forward"] is True, f"{b2['url']} back={b2['can_go_back']}")
    b3 = await sc._dispatch("view", {"action": "back"})
    check("back with no history does nothing and no error", b3["ok"] is True and b3["url"] == b2["url"], str(b3["url"]))
    f1 = await sc._dispatch("view", {"action": "forward"})
    check("forward advances history (can_go_forward True)", f1["url"] == b1["url"] and f1["can_go_forward"] is True, f"{f1['url']} fwd={f1['can_go_forward']}")
    for _ in range(5):
        f_last = await sc._dispatch("view", {"action": "forward"})
    check("forward at end of history does nothing and no error", f_last["ok"] is True and f_last["can_go_forward"] is False, str(f_last)[:200])

    await sc._dispatch("view", {"action": "reload", "ignore_cache": True})
    await sc._dispatch("view", {"action": "reload"})
    reload_calls = [c for c in control.calls if c[1] == "Page.reload"]
    check("reload passes ignoreCache flag", reload_calls[-2][2] == {"ignoreCache": True} and reload_calls[-1][2] == {"ignoreCache": False}, str(reload_calls))

    # 7. new_tab / activate_tab / close_tab.
    sc, engine, control = make_mock_sidecar()
    before_n = len(engine.pages)
    nt = await sc._dispatch("view", {"action": "new_tab", "url": "example.com/new"})
    new_tid = nt["active_target_id"]
    check("new_tab returns active new tab + screencast retargeted", nt["ok"] is True and new_tid in engine.pages and control.screencast_target == new_tid and nt["screencast_target"] == new_tid, str(nt)[:250])
    check("new_tab increments tabs and marks new tab active", len(nt["tabs"]) == before_n + 1 and any(t["target_id"] == new_tid and t["active"] for t in nt["tabs"]), str(nt["tabs"]))
    check("new_tab normalizes bare URL", control.navigated_urls[-1] == (new_tid, "https://example.com/new"), str(control.navigated_urls[-1]))

    nt_blank = await sc._dispatch("view", {"action": "new_tab"})
    check("new_tab default url is about:blank", nt_blank["url"] == "about:blank" and len(nt_blank["tabs"]) == before_n + 2, f"url={nt_blank['url']}")

    act = await sc._dispatch("view", {"action": "activate_tab", "tab_id": "t1"})
    check("activate_tab focuses tab and retargets screencast", act["active_target_id"] == "t1" and control.screencast_target == "t1" and engine.focus_target_id() == "t1" and act["tabs"][0]["active"] is True, str(act)[:250])
    check("activate_tab calls engine.activate_target", "t1" in engine.activated, str(engine.activated))

    before_close = len(engine.pages)
    cl = await sc._dispatch("view", {"action": "close_tab", "tab_id": new_tid})
    check("close_tab explicit tab_id closes target and returns state", cl["ok"] is True and new_tid not in engine.pages and len(cl["tabs"]) == before_close - 1, f"{before_close} -> {len(cl['tabs'])}")

    # Close down until only 1 page target left, then close that unique tab -> must auto-open replacement.
    steps = 0
    while len(engine.pages) > 1 and steps < 20:
        st_now = await sc._dispatch("view", {"action": "state"})
        tid = st_now["tabs"][0]["target_id"]
        await sc._dispatch("view", {"action": "close_tab", "tab_id": tid})
        steps += 1
    check("closed down to exactly 1 page target", len(engine.pages) == 1, str(list(engine.pages)))
    last_tid = next(iter(engine.pages))
    cl_last = await sc._dispatch("view", {"action": "close_tab", "tab_id": last_tid})
    check("closing unique last tab opens replacement and browser survives", cl_last["ok"] is True and last_tid not in engine.pages and len(engine.pages) == 1 and len(cl_last["tabs"]) == 1, f"pages={list(engine.pages)}")

    # Closing the currently screencast-watched tab restarts screencast on a remaining tab even though
    # Chrome detached the old cast session during close.
    sc, engine, control = make_mock_sidecar()
    control.screencast_active = True
    control.screencast_target = "t2"
    cl_watch = await sc._dispatch("view", {"action": "close_tab", "tab_id": "t2"})
    check(
        "close_tab on watched tab resumes screencast on another live tab",
        cl_watch["ok"] is True and control.screencast_active is True and control.screencast_target in engine.pages and cl_watch["screencast_target"] == control.screencast_target,
        f"active={control.screencast_active} target={control.screencast_target}",
    )

    # Also exercise engine.close_tab delegation path.
    sc, engine, control = make_mock_sidecar()
    engine_calls: list[int] = []

    async def fake_tabs_internal():
        return [{"_target_id": tid, "active": tid == "t1"} for tid in engine.pages]

    async def fake_close_tab(idx):
        engine_calls.append(idx)
        tid = list(engine.pages)[idx]
        engine.close_page(tid)
        return f"Closed tab {idx}"

    engine._tabs_internal = fake_tabs_internal
    engine.close_tab = fake_close_tab
    cl_eng = await sc._dispatch("view", {"action": "close_tab", "tab_id": "t3"})
    check("close_tab reuses engine.close_tab when target known to browser-use", cl_eng["ok"] is True and len(engine_calls) == 1 and "t3" not in engine.pages, str(engine_calls))

    # Secret redaction on returned view state.
    sc, engine, control = make_mock_sidecar()
    sc._secrets = {"token": "supersecretvalue123"}
    engine.pages["t1"]["title"] = "prefix supersecretvalue123 suffix"
    st_sec = await sc._dispatch("view", {"action": "state"})
    check("view state redacts secret values", "supersecretvalue123" not in json.dumps(st_sec), str(st_sec["title"]))

    print(f"MOCK RESULT: {passed}/{passed + failed} passed ({failed} failed)", flush=True)
    return passed, failed


# =============================================================================
# Real sidecar over stdio JSON Lines
# =============================================================================


PAGE1_HTML = b"""<!doctype html>
<html><head><meta charset="utf-8"><title>View Page One</title></head>
<body><h1>Page One</h1><a href="/page2">to page 2</a></body></html>
"""

PAGE2_HTML = b"""<!doctype html>
<html><head><meta charset="utf-8"><title>View Page Two</title></head>
<body><h1>Page Two</h1><a href="/page1">to page 1</a></body></html>
"""


class ViewPageHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path.startswith("/page1"):
            body = PAGE1_HTML
        elif self.path.startswith("/page2"):
            body = PAGE2_HTML
        else:
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)


class RpcFailure(Exception):
    pass


class SidecarClientProc:
    def __init__(self, python_exe: str, cwd: str, env: dict):
        self.proc = subprocess.Popen(
            [python_exe, "-m", "oxsy_browser"],
            cwd=cwd,
            env=env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            bufsize=1,
            start_new_session=True,
        )
        self._cond = threading.Condition()
        self._next_id = 0
        self._responses: dict[int, dict] = {}
        self.bad_lines: list[str] = []
        self.stderr_lines: list[str] = []
        self._eof = False
        self._write_lock = threading.Lock()
        threading.Thread(target=self._read_stdout, daemon=True).start()
        threading.Thread(target=self._read_stderr, daemon=True).start()

    def _read_stdout(self):
        for raw in self.proc.stdout:
            line = raw.rstrip("\r\n")
            if not line.strip():
                continue
            try:
                msg = json.loads(line)
            except Exception:
                with self._cond:
                    self.bad_lines.append(line)
                continue
            with self._cond:
                if isinstance(msg, dict) and "id" in msg and ("result" in msg or "error" in msg):
                    self._responses[msg["id"]] = msg
                elif isinstance(msg, dict) and "method" in msg:
                    pass
                else:
                    self.bad_lines.append(line)
                self._cond.notify_all()
        with self._cond:
            self._eof = True
            self._cond.notify_all()

    def _read_stderr(self):
        for raw in self.proc.stderr:
            self.stderr_lines.append(raw.rstrip("\r\n"))
            if len(self.stderr_lines) > 400:
                del self.stderr_lines[:200]

    def request_raw(self, method: str, params: dict | None = None, timeout: float = 60.0) -> dict:
        with self._cond:
            self._next_id += 1
            rid = self._next_id
        payload = {"id": rid, "method": method, "params": params or {}}
        with self._write_lock:
            self.proc.stdin.write(json.dumps(payload, ensure_ascii=False) + "\n")
            self.proc.stdin.flush()
        deadline = time.monotonic() + timeout
        with self._cond:
            while rid not in self._responses:
                if self._eof:
                    raise RpcFailure(f"sidecar stdout closed during {method}")
                rem = deadline - time.monotonic()
                if rem <= 0:
                    raise RpcFailure(f"timeout waiting for {method}")
                self._cond.wait(rem)
            return self._responses.pop(rid)

    def request(self, method: str, params: dict | None = None, timeout: float = 60.0) -> dict:
        msg = self.request_raw(method, params, timeout)
        if "error" in msg:
            raise RpcFailure(str((msg.get("error") or {}).get("message", msg["error"])))
        return msg.get("result") or {}

    def expect_rpc_error(self, method: str, params: dict, timeout: float = 15.0) -> str:
        msg = self.request_raw(method, params, timeout)
        if "error" not in msg:
            raise AssertionError(f"expected RPC error for {method} {params}, got {msg}")
        return str((msg.get("error") or {}).get("message", ""))


def pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def wait_until(pred, timeout: float = 8.0, interval: float = 0.15) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if pred():
            return True
        time.sleep(interval)
    return bool(pred())


def our_profile_pids(profile_marker: str) -> list[int]:
    """Only PIDs whose command line contains THIS run's unique user-data-dir path."""
    found: list[int] = []
    marker_bytes = profile_marker.encode("utf-8", errors="ignore")
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        pid = int(entry)
        if pid == os.getpid():
            continue
        try:
            with open(f"/proc/{pid}/cmdline", "rb") as f:
                cmd = f.read()
        except Exception:
            continue
        if marker_bytes in cmd:
            found.append(pid)
    return found


def run_real_tests() -> tuple[int, int]:
    import oxsy_browser

    pkg_dir = Path(oxsy_browser.__file__).resolve().parent
    print(f"real sidecar package: {pkg_dir}", flush=True)
    assert str(pkg_dir).startswith(str(HERE) + os.sep), f"expected package under {HERE}, got {pkg_dir}"

    passed = 0
    failed = 0

    def check(name: str, ok: bool, detail: str = ""):
        nonlocal passed, failed
        if ok:
            passed += 1
            print(f"  PASS(real): {name}", flush=True)
        else:
            failed += 1
            print(f"  FAIL(real): {name} -- {str(detail)[:400]}", flush=True)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), ViewPageHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    port = srv.server_address[1]
    base = f"http://127.0.0.1:{port}"
    p1_url = base + "/page1"
    p2_url = base + "/page2"

    tmp = tempfile.mkdtemp(prefix="oxsy-view-smoke-")
    profile_dir = str(Path(tmp) / "profile")
    env = dict(os.environ)
    env["PYTHONPATH"] = str(HERE) + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    env["OXSY_BROWSER_LOG_LEVEL"] = "warning"

    client = SidecarClientProc(sys.executable, tmp, env)
    chrome_pid = 0
    stopped = False
    try:
        pong = client.request("ping", {}, timeout=20)
        check("ping -> pong", pong.get("pong") is True, str(pong))

        start = client.request(
            "start",
            {
                "headless": True,
                "cdp_url": None,
                "user_data_dir": profile_dir,
                "screenshot_dir": str(Path(tmp) / "shots"),
                "capture_traffic": False,
                "block_private": False,
                "window_size": [1280, 800],
            },
            timeout=120,
        )
        chrome_pid = int(start.get("pid") or 0)
        check("start real Chrome sidecar", chrome_pid > 0 and isinstance(start.get("cdp_url"), str), str(start)[:200])

        t = client.request("takeover", {"mode": "human"}, timeout=30)
        check("takeover human ok", t.get("mode") == "human", str(t))

        cast = client.request("screencast_start", {}, timeout=20)
        check("screencast_start ok (active screencast_target)", cast.get("ok") is True, str(cast))

        st0 = client.request("view", {"action": "state"}, timeout=15)
        required_keys = ("ok", "running", "url", "title", "active_target_id", "screencast_target", "can_go_back", "can_go_forward", "tabs")
        check("view state returns contract shape on real browser", all(k in st0 for k in required_keys) and st0["ok"] is True and st0["running"] is True and isinstance(st0["tabs"], list), str(st0)[:300])

        # Invalid action via stdio -> RPC error message.
        try:
            msg = client.expect_rpc_error("view", {"action": "bogus-action"}, timeout=10)
            check("real sidecar invalid view action returns RPC error", "action" in msg, msg)
        except Exception as exc:
            check("real sidecar invalid view action returns RPC error", False, str(exc))

        try:
            msg = client.expect_rpc_error("view", {"action": "navigate", "url": "javascript:1"}, timeout=10)
            check("real sidecar navigate javascript: rejected", "scheme" in msg or "url" in msg, msg)
        except Exception as exc:
            check("real sidecar navigate javascript: rejected", False, str(exc))

        # 1. navigate to page1.
        n1 = client.request("view", {"action": "navigate", "url": p1_url}, timeout=20)
        ok_n1 = wait_until(
            lambda: client.request("view", {"action": "state"}, timeout=10)["url"] == p1_url,
            timeout=6.0,
        )
        check("view navigate -> page1 url", n1.get("ok") is True and (n1.get("url") == p1_url or ok_n1), str(n1)[:250])

        # 2. view state reports page1 url/title.
        st1 = client.request("view", {"action": "state"}, timeout=10)
        wait_title1 = wait_until(
            lambda: (lambda s: s["url"] == p1_url and s["title"] == "View Page One")(
                client.request("view", {"action": "state"}, timeout=10)
            ),
            timeout=6.0,
        )
        st1b = client.request("view", {"action": "state"}, timeout=10)
        check(
            "view state returns page1 url and title",
            (st1.get("url") == p1_url and st1.get("title") == "View Page One") or (wait_title1 and st1b["title"] == "View Page One"),
            f"direct=({st1.get('url')}, {st1.get('title')}) after=({st1b.get('url')}, {st1b.get('title')})",
        )
        tab_actives = [t for t in st1b["tabs"] if t.get("active")]
        check("view state active tab points to page1", len(tab_actives) == 1 and tab_actives[0]["url"] == p1_url and st1b["screencast_target"] == tab_actives[0]["target_id"], f"tabs={st1b['tabs']} sc={st1b['screencast_target']}")

        # 3. navigate to page2 using bare host:port (also checks normalization).
        n2 = client.request("view", {"action": "navigate", "url": f"127.0.0.1:{port}/page2"}, timeout=20)
        check("view navigate bare 127.0.0.1:port/page2 -> http URL", n2.get("ok") is True and n2.get("url") == p2_url, str(n2)[:250])
        wait_until(lambda: client.request("view", {"action": "state"}, timeout=10).get("title") == "View Page Two", timeout=6.0)

        # 4. back -> page1 with can_go_forward:true.
        bk = client.request("view", {"action": "back"}, timeout=20)
        if not (bk.get("url") == p1_url and bk.get("can_go_forward") is True):
            wait_until(lambda: client.request("view", {"action": "state"}, timeout=10).get("url") == p1_url, timeout=5.0)
            bk2 = client.request("view", {"action": "state"}, timeout=10)
        else:
            bk2 = bk
        check("view back returns to page1 with can_go_forward:true", bk2.get("url") == p1_url and bk2.get("can_go_forward") is True, f"bk={bk.get('url')} fwd={bk.get('can_go_forward')} bk2={bk2.get('url')} fwd2={bk2.get('can_go_forward')}")

        # 5. forward -> page2.
        fw = client.request("view", {"action": "forward"}, timeout=20)
        if fw.get("url") != p2_url:
            wait_until(lambda: client.request("view", {"action": "state"}, timeout=10).get("url") == p2_url, timeout=5.0)
            fw2 = client.request("view", {"action": "state"}, timeout=10)
        else:
            fw2 = fw
        check("view forward returns to page2", fw2.get("url") == p2_url and fw2.get("can_go_back") is True, f"fw={fw.get('url')} fw2={fw2.get('url')}")

        # 6. reload.
        rl = client.request("view", {"action": "reload", "ignore_cache": True}, timeout=20)
        check("view reload ok and stays on page2", rl.get("ok") is True and rl.get("url") == p2_url, str(rl)[:200])

        # 7. new_tab with another URL -> active tab + tabs length + 1 + screencast on new tab.
        before_nt = client.request("view", {"action": "state"}, timeout=10)
        cnt_before = len(before_nt["tabs"])
        nt = client.request("view", {"action": "new_tab", "url": p1_url}, timeout=25)
        new_tid = nt.get("active_target_id")
        check(
            "view new_tab adds one tab and activates it",
            nt.get("ok") is True and isinstance(new_tid, str) and len(nt["tabs"]) == cnt_before + 1 and any(t["target_id"] == new_tid and t["active"] for t in nt["tabs"]),
            f"before={cnt_before} after={len(nt.get('tabs') or [])} new={new_tid}",
        )
        check("view new_tab screencast_target points to new tab", nt.get("screencast_target") == new_tid and nt.get("url") == p1_url, f"sc={nt.get('screencast_target')} url={nt.get('url')}")

        # Also default new_tab about:blank then close it (exercise both).
        nt_blank = client.request("view", {"action": "new_tab"}, timeout=25)
        blank_tid = nt_blank.get("active_target_id")
        check("view new_tab default about:blank", nt_blank.get("ok") is True and blank_tid not in (None, new_tid) and len(nt_blank["tabs"]) == cnt_before + 2, f"len={len(nt_blank.get('tabs') or [])}")
        cl_blank = client.request("view", {"action": "close_tab", "tab_id": blank_tid}, timeout=20)
        check("close_tab closes newly opened blank tab", cl_blank.get("ok") is True and len(cl_blank["tabs"]) == cnt_before + 1 and all(t["target_id"] != blank_tid for t in cl_blank["tabs"]), f"len={len(cl_blank.get('tabs') or [])}")

        # 8. activate_tab back to first original tab.
        original_first_tid = before_nt["tabs"][0]["target_id"]
        act = client.request("view", {"action": "activate_tab", "tab_id": original_first_tid}, timeout=20)
        check(
            "view activate_tab switches active_target_id & screencast_target",
            act.get("active_target_id") == original_first_tid
            and act.get("screencast_target") == original_first_tid
            and sum(1 for t in act["tabs"] if t.get("active")) == 1
            and any(t["target_id"] == original_first_tid and t["active"] for t in act["tabs"]),
            f"act={act.get('active_target_id')} sc={act.get('screencast_target')}",
        )

        # 9. close_tab current screen tab -> count - 1, Chrome still running.
        cur_cnt = len(act["tabs"])
        cl = client.request("view", {"action": "close_tab"}, timeout=20)
        next_sc = cl.get("screencast_target")
        check(
            "view close_tab closes current tab (count - 1), Chrome alive, screencast continues",
            cl.get("ok") is True
            and len(cl["tabs"]) == cur_cnt - 1
            and original_first_tid not in [t["target_id"] for t in cl["tabs"]]
            and pid_alive(chrome_pid)
            and isinstance(next_sc, str)
            and any(t["target_id"] == next_sc and t.get("active") for t in cl["tabs"]),
            f"{cur_cnt} -> {len(cl.get('tabs') or [])} sc={next_sc}",
        )

        # 10. Close remaining tabs down to the last one, then close the unique last tab.
        while True:
            s_cur = client.request("view", {"action": "state"}, timeout=10)
            if len(s_cur["tabs"]) <= 1:
                break
            client.request("view", {"action": "close_tab", "tab_id": s_cur["tabs"][0]["target_id"]}, timeout=20)
        cl_unique = client.request("view", {"action": "close_tab"}, timeout=20)
        check(
            "closing the only remaining tab auto-creates a blank tab without exiting Chrome and keeps screencast alive",
            cl_unique.get("ok") is True
            and len(cl_unique["tabs"]) >= 1
            and pid_alive(chrome_pid)
            and isinstance(cl_unique["url"], str)
            and isinstance(cl_unique.get("screencast_target"), str)
            and any(t.get("active") for t in cl_unique["tabs"]),
            f"tabs={cl_unique.get('tabs')} sc={cl_unique.get('screencast_target')} alive={pid_alive(chrome_pid)}",
        )

        # Clean teardown.
        sc_stop = client.request("screencast_stop", {}, timeout=15)
        check("screencast_stop ok", sc_stop.get("ok") is True, str(sc_stop))
        back_agent = client.request("takeover", {"mode": "agent"}, timeout=30)
        check("takeover back to agent", back_agent.get("control_mode") == "agent", str(back_agent)[:200])
        stop = client.request("stop", {}, timeout=30)
        stopped = stop.get("ok") is True
        check("stop -> ok:true", stopped, str(stop))
        exited_chrome = wait_until(lambda: not pid_alive(chrome_pid), timeout=10.0)
        check("our Chromium process exited after stop", exited_chrome, f"pid {chrome_pid} still alive")
        client.proc.stdin.close()
        rc = client.proc.wait(timeout=20)
        check("sidecar exits with code 0 on stdin EOF", rc == 0, f"exit={rc}")
        check("no protocol corruption on stdout", not client.bad_lines, "; ".join(client.bad_lines[:3]))

        leftover_own = our_profile_pids(profile_dir)
        check("no leftover processes with this run's user-data-dir", not leftover_own, f"pids={leftover_own}")

        children: list[int] = []
        for entry in os.listdir("/proc"):
            if not entry.isdigit():
                continue
            try:
                with open(f"/proc/{entry}/stat", encoding="utf-8") as f:
                    fields = f.read().rsplit(")", 1)[1].split()
                ppid = int(fields[1])
            except Exception:
                continue
            if ppid == os.getpid():
                children.append(int(entry))
        check("no leftover child processes of test runner", not children, f"pids={children}")
    finally:
        if not stopped:
            try:
                client.request("stop", {}, timeout=8)
            except Exception:
                pass
        if client.proc.poll() is None:
            try:
                client.proc.stdin.close()
            except Exception:
                pass
            try:
                client.proc.wait(timeout=8)
            except Exception:
                try:
                    client.proc.terminate()
                    client.proc.wait(timeout=5)
                except Exception:
                    try:
                        client.proc.kill()
                    except Exception:
                        pass
        # Only kill processes belonging to our own unique profile directory.
        for pid in our_profile_pids(profile_dir):
            try:
                os.kill(pid, signal.SIGKILL)
            except Exception:
                pass
        srv.shutdown()
        srv.server_close()
        shutil.rmtree(tmp, ignore_errors=True)
        if failed and client.stderr_lines:
            print("--- last sidecar stderr lines ---")
            for line in client.stderr_lines[-20:]:
                print("  ", line)

    print(f"REAL RESULT: {passed}/{passed + failed} passed ({failed} failed)", flush=True)
    return passed, failed


def main() -> int:
    mock_only = "--mock-only" in sys.argv[1:]
    mp, mf = asyncio.run(run_mock_tests())
    total_p, total_f = mp, mf
    if not mock_only:
        rp, rf = run_real_tests()
        total_p += rp
        total_f += rf
    print(f"\nTOTAL RESULT: {total_p}/{total_p + total_f} checks passed ({total_f} failed)", flush=True)
    return 0 if total_f == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
