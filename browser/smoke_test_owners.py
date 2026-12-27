#!/usr/bin/env python3
"""Multi-agent tab affinity & isolation smoke test for the oxsy_browser sidecar.

Run with the project venv python:

    /path/to/browser/.venv/bin/python browser/smoke_test_owners.py

Covers:
  1. owner/tab_handle bindings: first owner reuses the initial tab, later owners
     get their own background tabs (no global focus/active-tab changes).
  2. Concurrency: alice on /a and bob on /b click the same element index and
     get_state in 20 interleaved rounds (asyncio tasks) -> zero cross-tab clicks.
  3. state_version stale protection: version mismatch and live page change both
     return a "stale state" error and never click; no-version calls auto-refresh.
  4. tab_handle sharing: two owners with the same handle share a tab; owners
     without a handle get separate tabs; cookies are shared inside the same Chrome.
  5. Traffic attribution: traffic / traffic_ws notifications carry tab_id + owner.
  6. max_tabs limit, new_tab / switch_tab / close_tab with owner, bindings RPC,
     owner-pinned screencast_start, and cleanup (no leftover processes).
"""

from __future__ import annotations

import asyncio
import base64
import json
import os
import shutil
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

from smoke_test import Checks, RpcError, wait_until  # noqa: E402
from smoke_test_ext import WsEchoServer, free_port  # noqa: E402

JPEG_MAGIC = b"\xff\xd8\xff"


def pid_alive(pid: int) -> bool:
    """Like smoke_test.pid_alive, but treats zombie processes as dead."""
    try:
        stat = Path(f"/proc/{pid}/stat").read_text()
        state = stat.rsplit(")", 1)[1].split()[0]
        if state == "Z":
            return False
    except FileNotFoundError:
        return False
    except Exception:
        pass
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def make_page(label: str, *, fetch_api: bool = True, extra_script: str = "") -> str:
    fetch_js = (
        "fetch('/api/data.json').then(r => r.json()).then(() => {});" if fetch_api else ""
    )
    return f"""<!doctype html>
<html><head><meta charset="utf-8"><title>Page {label}</title></head>
<body>
<h1>{label} Page</h1>
<p id="marker">PAGE-{label}</p>
<button id="hit" onclick="window.__n=(window.__n||0)+1; document.getElementById('out').textContent='{label}:'+window.__n; fetch('/owner-{label.lower()}-hit')">Hit {label}</button>
<div id="out">{label}:0</div>
<input id="note" placeholder="note">
<script>{fetch_js}</script>
{extra_script}
</body></html>
"""


class OwnerSite:
    """Shared state for the local test HTTP server."""

    def __init__(self):
        self.lock = threading.Lock()
        self.hits: dict[str, int] = {"a": 0, "b": 0, "c": 0}
        self.ws_port = 0

    def count(self, key: str) -> int:
        with self.lock:
            return self.hits.get(key, 0)

    def bump(self, key: str) -> None:
        with self.lock:
            self.hits[key] = self.hits.get(key, 0) + 1

    def snapshot(self) -> dict[str, int]:
        with self.lock:
            return dict(self.hits)


class OwnerHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    site: OwnerSite = None  # type: ignore[assignment]

    def log_message(self, fmt, *args):
        pass

    def _send(self, status, body=b"", ctype="text/html; charset=utf-8"):
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self):
        path = urllib.parse.urlparse(self.path).path
        if path in ("/", "/a"):
            self._send(200, make_page("A", fetch_api=True))
        elif path == "/b":
            extra = (
                "<script>(function(){"
                "let i=0; setInterval(()=>{i++; document.body.style.background=(i%2)?'#fee':'#eef';}, 50);"
                f"const ws=new WebSocket('ws://127.0.0.1:{self.site.ws_port}/echo');"
                "ws.onopen=()=>ws.send('bob-ws'); ws.onmessage=()=>{};"
                "})();</script>"
            )
            self._send(200, make_page("B", fetch_api=True, extra_script=extra))
        elif path == "/c":
            self._send(200, make_page("C", fetch_api=False))
        elif path == "/api/data.json":
            self._send(200, json.dumps({"ok": True, "data": 42}).encode("utf-8"), ctype="application/json")
        elif path in ("/owner-a-hit", "/owner-b-hit", "/owner-c-hit"):
            self.site.bump(path.rsplit("-", 2)[-2])
            self._send(200, b"ok", ctype="text/plain")
        else:
            self._send(404, b"not found", ctype="text/plain")


class AsyncSidecarClient:
    """Asyncio stdio JSON-RPC client (lets several tasks interleave requests)."""

    def __init__(self, python_exe: str, cwd: str):
        self.python_exe = python_exe
        self.cwd = cwd
        self.proc: asyncio.subprocess.Process | None = None
        self._next_id = 0
        self._pending: dict[int, asyncio.Future] = {}
        self.by_method: dict[str, list[dict]] = {"traffic": [], "traffic_ws": [], "screencast": []}
        self.raw_stdout: list[str] = []
        self.stderr_lines: list[str] = []
        self.bad_lines: list[str] = []
        self._write_lock: asyncio.Lock | None = None
        self._reader_task: asyncio.Task | None = None
        self._stderr_task: asyncio.Task | None = None

    async def start(self) -> None:
        env = dict(os.environ)
        env.setdefault("OXSY_BROWSER_LOG_LEVEL", "info")
        self._write_lock = asyncio.Lock()
        self.proc = await asyncio.create_subprocess_exec(
            self.python_exe,
            "-m",
            "oxsy_browser",
            cwd=self.cwd,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=env,
            limit=16 * 1024 * 1024,
        )
        self._reader_task = asyncio.create_task(self._read_stdout())
        self._stderr_task = asyncio.create_task(self._read_stderr())

    async def _read_stdout(self) -> None:
        assert self.proc is not None and self.proc.stdout is not None
        while True:
            raw = await self.proc.stdout.readline()
            if not raw:
                break
            line = raw.decode("utf-8", errors="replace").rstrip("\r\n")
            if not line.strip():
                continue
            self.raw_stdout.append(line)
            try:
                msg = json.loads(line)
            except Exception:
                self.bad_lines.append(line)
                continue
            if not isinstance(msg, dict):
                self.bad_lines.append(line)
                continue
            if "id" in msg and ("result" in msg or "error" in msg):
                fut = self._pending.get(msg["id"])
                if fut is not None and not fut.done():
                    fut.set_result(msg)
            elif isinstance(msg.get("method"), str) and isinstance(msg.get("params"), dict):
                self.by_method.setdefault(msg["method"], []).append(msg["params"])
            else:
                self.bad_lines.append(line)
        for fut in list(self._pending.values()):
            if not fut.done():
                fut.set_exception(RpcError("sidecar stdout closed"))
        self._pending.clear()

    async def _read_stderr(self) -> None:
        assert self.proc is not None and self.proc.stderr is not None
        while True:
            raw = await self.proc.stderr.readline()
            if not raw:
                break
            self.stderr_lines.append(raw.decode("utf-8", errors="replace").rstrip("\r\n"))
            if len(self.stderr_lines) > 2000:
                del self.stderr_lines[:500]

    async def request(self, method: str, params: dict | None = None, timeout: float = 90.0) -> dict:
        assert self.proc is not None and self.proc.stdin is not None
        self._next_id += 1
        rid = self._next_id
        fut: asyncio.Future = asyncio.get_running_loop().create_future()
        self._pending[rid] = fut
        line = json.dumps({"id": rid, "method": method, "params": params or {}}, ensure_ascii=False) + "\n"
        async with self._write_lock:  # type: ignore[union-attr]
            self.proc.stdin.write(line.encode("utf-8"))
            await self.proc.stdin.drain()
        try:
            msg = await asyncio.wait_for(fut, timeout=timeout)
        except asyncio.TimeoutError as exc:
            raise RpcError(f"timeout after {timeout:.0f}s waiting for {method} response") from exc
        finally:
            self._pending.pop(rid, None)
        if "error" in msg:
            err = msg.get("error") or {}
            raise RpcError(str(err.get("message", err)))
        return msg.get("result") or {}

    async def close(self) -> None:
        if self.proc is None:
            return
        try:
            if self.proc.stdin is not None:
                self.proc.stdin.close()
        except Exception:
            pass
        try:
            await asyncio.wait_for(self.proc.wait(), timeout=15.0)
        except Exception:
            try:
                self.proc.kill()
            except Exception:
                pass
            try:
                await asyncio.wait_for(self.proc.wait(), timeout=5.0)
            except Exception:
                pass
        for task in (self._reader_task, self._stderr_task):
            if task is not None:
                task.cancel()
                try:
                    await task
                except (asyncio.CancelledError, Exception):
                    pass


def find_button_index(state: dict, label: str | None = None) -> int | None:
    for el in state.get("elements") or []:
        if el.get("tag") != "button":
            continue
        if label is None or label in (el.get("text") or ""):
            return el.get("index")
    return None


async def wait_for_notification(client: AsyncSidecarClient, method: str, predicate, timeout: float = 10.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        for params in list(client.by_method.get(method, [])):
            if predicate(params):
                return params
        await asyncio.sleep(0.1)
    return None


async def expect_rpc_error(coro) -> str:
    try:
        await coro
    except RpcError as exc:
        return str(exc)
    return ""


async def run_main_phase(checks: Checks, tmp: Path, base: str, ws_port: int, site: OwnerSite) -> None:
    print("== phase A: owner affinity, concurrency, stale protection, sharing, traffic ==")
    profile = tmp / "owners-profile"
    shots = tmp / "shots"
    shots.mkdir(exist_ok=True)
    c = AsyncSidecarClient(sys.executable, str(tmp))
    await c.start()
    try:
        pong = await c.request("ping", {})
        checks.check("ping", pong.get("pong") is True, str(pong))
        start = await c.request(
            "start",
            {
                "headless": True,
                "user_data_dir": str(profile),
                "screenshot_dir": str(shots),
                "capture_traffic": True,
                "window_size": [1280, 800],
                "max_tabs": 6,
            },
            timeout=180,
        )
        checks.check("start ok", isinstance(start.get("cdp_url"), str) and isinstance(start.get("pid"), int), str(start))
        chrome_pid = start.get("pid") or 0

        # ---------------- 1) bindings: alice reuses initial tab, bob gets a new one ----------------
        r_a = await c.request("act", {"action": "navigate", "url": base + "/a", "owner": "alice", "tab_handle": "alice-tab"})
        r_b = await c.request("act", {"action": "navigate", "url": base + "/b", "owner": "bob"})
        alice_tid = r_a.get("tab_id")
        bob_tid = r_b.get("tab_id")
        checks.check(
            "alice navigate /a (first owner reuses initial tab)",
            r_a.get("ok") is True and r_a.get("url") == base + "/a" and r_a.get("title") == "Page A"
            and r_a.get("owner") == "alice" and isinstance(alice_tid, str) and len(alice_tid) >= 8
            and isinstance(r_a.get("state_version"), int) and "PAGE-A" in (r_a.get("state_text") or "")
            and "Hit A" in (r_a.get("state_text") or ""),
            str({k: r_a.get(k) for k in ("ok", "url", "title", "owner", "tab_id", "state_version")}),
        )
        checks.check(
            "bob navigate /b gets a different background tab",
            r_b.get("ok") is True and r_b.get("url") == base + "/b" and r_b.get("title") == "Page B"
            and r_b.get("owner") == "bob" and isinstance(bob_tid, str) and bob_tid != alice_tid
            and "PAGE-B" in (r_b.get("state_text") or ""),
            str({k: r_b.get(k) for k in ("ok", "url", "title", "owner", "tab_id")}),
        )
        fe_a = await c.request(
            "act",
            {
                "action": "find_elements",
                "text": "hit a",
                "tag": "button",
                "owner": "alice",
                "tab_handle": "alice-tab",
            },
        )
        fe_b = await c.request(
            "act", {"action": "find_elements", "text": "Hit B", "owner": "bob"}
        )
        checks.check(
            "owner find_elements reuses tab snapshot (same state_version, per-tab indices)",
            fe_a.get("ok") is True and "state_text" not in fe_a
            and fe_a.get("state_version") == r_a.get("state_version")
            and fe_a.get("tab_id") == alice_tid and fe_a.get("url") == base + "/a"
            and fe_a.get("total_matches") == 1
            and [e.get("index") for e in fe_a.get("elements") or []] == [find_button_index(r_a, "Hit A")],
            str(fe_a)[:300],
        )
        checks.check(
            "owner find_elements stays scoped to each owner's tab",
            fe_b.get("ok") is True and fe_b.get("tab_id") == bob_tid and fe_b.get("url") == base + "/b"
            and fe_b.get("state_version") == r_b.get("state_version")
            and [e.get("index") for e in fe_b.get("elements") or []] == [find_button_index(r_b, "Hit B")],
            str(fe_b)[:300],
        )
        try:
            await c.request("act", {"action": "find_elements", "owner": "alice", "tab_handle": "alice-tab"})
            checks.check("owner find_elements requires text or tag", False, "expected RPC error")
        except RpcError as exc:
            checks.check(
                "owner find_elements requires text or tag",
                "text" in str(exc) and "tag" in str(exc),
                str(exc),
            )
        tabs_res = await c.request("act", {"action": "tabs"})
        tabs = tabs_res.get("tabs") or []
        checks.check(
            "tabs lists both tabs with tab_id; global active tab did not move",
            len(tabs) == 2
            and all("tab_id" in t for t in tabs)
            and any(t["active"] and t["tab_id"] == alice_tid for t in tabs)
            and all(not t["active"] for t in tabs if t["tab_id"] == bob_tid),
            str(tabs),
        )
        checks.check("legacy tabs result carries bindings", isinstance(tabs_res.get("bindings"), list) and len(tabs_res["bindings"]) == 2, str(tabs_res.get("bindings"))[:200])

        s_a = await c.request("state", {"owner": "alice", "tab_handle": "alice-tab"})
        s_b = await c.request("state", {"owner": "bob"})
        checks.check(
            "state RPC with owner returns state_version/tab_id/owner + own page",
            s_a.get("tab_id") == alice_tid and s_a.get("owner") == "alice" and isinstance(s_a.get("state_version"), int)
            and "PAGE-A" in (s_a.get("state_text") or "") and isinstance(s_a.get("bindings"), list)
            and s_b.get("tab_id") == bob_tid and s_b.get("owner") == "bob" and "PAGE-B" in (s_b.get("state_text") or ""),
            f"a={s_a.get('tab_id')} b={s_b.get('tab_id')}",
        )
        bindings = (await c.request("bindings", {})).get("bindings") or []
        by_key = {b.get("key"): b for b in bindings}
        checks.check(
            "bindings RPC lists owner/handle bindings with target ids",
            by_key.get("handle:alice-tab", {}).get("target_id") == alice_tid
            and by_key.get("handle:alice-tab", {}).get("owner") == "alice"
            and by_key.get("handle:alice-tab", {}).get("tab_handle") == "alice-tab"
            and by_key.get("owner:bob", {}).get("target_id") == bob_tid
            and by_key.get("owner:bob", {}).get("owner") == "bob"
            and by_key.get("owner:bob", {}).get("tab_handle") is None,
            str(bindings)[:300],
        )
        idx_a = find_button_index(r_a, "Hit A")
        idx_b = find_button_index(r_b, "Hit B")
        # browser-use selector indices are backendNodeIds, so they are document-specific (they may differ
        # between tabs); each owner uses the index from its own state, which is exactly what isolation must honor.
        checks.check(
            "both /a and /b expose a Hit button index in their own state (indices are per-document)",
            idx_a is not None and idx_b is not None,
            f"a={idx_a} b={idx_b}",
        )
        button_index = idx_a
        alice_index, bob_index = idx_a, idx_b

        # ---------------- 2) concurrent interleaved clicks + get_state (20 rounds each) ----------------
        t0 = time.monotonic()
        errors: list[str] = []

        async def worker(
            owner: str, tab_handle: str | None, tid: str, title: str, marker: str, click_index: int, rounds: int = 20
        ):
            params_base: dict = {"owner": owner}
            if tab_handle:
                params_base["tab_handle"] = tab_handle
            try:
                st = await c.request("act", {"action": "get_state", **params_base})
                version = st["state_version"]
                for round_no in range(rounds):
                    res = await c.request(
                        "act",
                        {
                            "action": "click",
                            "index": click_index,
                            "state_version": version,
                            **params_base,
                        },
                    )
                    text = res.get("state_text") or ""
                    if not (res.get("ok") is True and res.get("tab_id") == tid and res.get("title") == title and marker in text):
                        errors.append(f"{owner} round {round_no}: wrong tab/state: {res.get('tab_id')} {res.get('title')} {text[:80]!r}")
                        return
                    if not isinstance(res.get("state_version"), int) or res["state_version"] <= version:
                        errors.append(f"{owner} round {round_no}: state_version did not advance ({version} -> {res.get('state_version')})")
                        return
                    st = await c.request("act", {"action": "get_state", **params_base})
                    if st.get("tab_id") != tid or marker not in (st.get("state_text") or ""):
                        errors.append(f"{owner} round {round_no}: get_state landed on wrong tab: {st.get('tab_id')}")
                        return
                    if st["state_version"] <= res["state_version"]:
                        errors.append(f"{owner} round {round_no}: get_state version did not advance")
                        return
                    version = st["state_version"]
            except RpcError as exc:
                errors.append(f"{owner} RPC error: {exc}")

        await asyncio.gather(
            worker("alice", "alice-tab", alice_tid, "Page A", "PAGE-A", alice_index),
            worker("bob", None, bob_tid, "Page B", "PAGE-B", bob_index),
        )
        hits = site.snapshot()
        checks.check("concurrent 20+20 click rounds finished without RPC/serialization errors", not errors, "; ".join(errors[:3]))
        checks.check(
            "zero cross-tab clicks: /owner-a-hit=20, /owner-b-hit=20, /owner-c-hit=0",
            hits == {"a": 20, "b": 20, "c": 0},
            str(hits),
        )
        final_a = await c.request("act", {"action": "get_state", "owner": "alice", "tab_handle": "alice-tab"})
        final_b = await c.request("act", {"action": "get_state", "owner": "bob"})
        checks.check(
            "each tab shows its own counter (A:20 vs B:20)",
            "A:20" in (final_a.get("state_text") or "") and "B:" not in (final_a.get("state_text") or "")
            and "B:20" in (final_b.get("state_text") or "") and "A:" not in (final_b.get("state_text") or ""),
            f"a={(final_a.get('state_text') or '')[:120]!r} b={(final_b.get('state_text') or '')[:120]!r}",
        )
        tabs_after = (await c.request("act", {"action": "tabs"})).get("tabs") or []
        checks.check(
            "global active tab never moved during concurrent owner work",
            any(t["active"] and t["tab_id"] == alice_tid for t in tabs_after)
            and sum(1 for t in tabs_after if t["active"]) == 1,
            str(tabs_after),
        )
        print(f"  (20+20 interleaved rounds took {time.monotonic() - t0:.1f}s)")

        # ---------------- 3) state_version stale protection ----------------
        g1 = await c.request("act", {"action": "get_state", "owner": "alice", "tab_handle": "alice-tab"})
        v1 = g1["state_version"]
        # sharing a tab_handle is explicit: the creator (alice) authorizes bob via share_tab
        share_a = await c.request("act", {"action": "share_tab", "owner": "alice", "tab_handle": "alice-tab", "share_with": "bob"})
        checks.check(
            "alice explicitly shares tab_handle with bob via share_tab",
            share_a.get("ok") is True and share_a.get("tab_id") == alice_tid and "bob" in (share_a.get("shared_with") or []),
            str(share_a)[:200],
        )
        # bob navigates alice's shared tab via the same (explicitly shared) tab_handle
        nav = await c.request("act", {"action": "navigate", "url": base + "/c", "owner": "bob", "tab_handle": "alice-tab"})
        checks.check(
            "bob can drive alice's tab through the shared tab_handle (binding key handle:alice-tab)",
            nav.get("ok") is True and nav.get("url") == base + "/c" and nav.get("tab_id") == alice_tid and nav.get("title") == "Page C",
            str({k: nav.get(k) for k in ("ok", "url", "tab_id", "title")}),
        )
        err = await expect_rpc_error(
            c.request("act", {"action": "click", "index": button_index, "owner": "alice", "tab_handle": "alice-tab", "state_version": v1})
        )
        checks.check(
            "stale state_version after another owner refreshed the tab -> stale state error",
            "stale state" in err.lower() and "get_state" in err.lower(),
            err or "no error",
        )
        hits2 = site.snapshot()
        checks.check("stale click was not executed (counts unchanged)", hits2 == {"a": 20, "b": 20, "c": 0}, str(hits2))

        g2 = await c.request("act", {"action": "get_state", "owner": "alice", "tab_handle": "alice-tab"})
        v2 = g2["state_version"]
        checks.check("alice get_state after navigation returns new version + Page C", v2 > v1 and g2.get("url") == base + "/c" and "PAGE-C" in (g2.get("state_text") or ""), f"{v1}->{v2}")
        # navigation happens outside the owner snapshot cache: legacy navigate on the focused tab (alice's tab)
        legacy_nav = await c.request("act", {"action": "navigate", "url": base + "/b"})
        checks.check("legacy navigate on focus tab (alice's tab) -> Page B", legacy_nav.get("ok") is True and legacy_nav.get("title") == "Page B", str(legacy_nav.get("title")))
        err = await expect_rpc_error(
            c.request("act", {"action": "click", "index": button_index, "owner": "alice", "tab_handle": "alice-tab", "state_version": v2})
        )
        checks.check(
            "stale state_version after external page change (same version, new document) -> stale state error",
            "stale state" in err.lower() and "get_state" in err.lower(),
            err or "no error",
        )
        hits3 = site.snapshot()
        checks.check("no mis-click after external navigation (counts unchanged)", hits3 == {"a": 20, "b": 20, "c": 0}, str(hits3))

        # no state_version on a stale cache: the sidecar re-captures the tab instead of using the old map.
        # The old index is resolved against the FRESH map of /b (backendNodeIds changed), so it must error
        # with "not found" (never a stale mis-click), and the error lists the fresh available indices.
        err = await expect_rpc_error(
            c.request("act", {"action": "click", "index": alice_index, "owner": "alice", "tab_handle": "alice-tab"})
        )
        hits3b = site.snapshot()
        checks.check(
            "click without state_version on stale cache re-captures (fresh map) and never mis-clicks",
            ("not found in this tab's state" in err) and hits3b == {"a": 20, "b": 20, "c": 0},
            f"{err} | hits={hits3b}",
        )
        gs = await c.request("act", {"action": "get_state", "owner": "alice", "tab_handle": "alice-tab"})
        fresh_index = find_button_index(gs, "Hit B")
        res = await c.request("act", {"action": "click", "index": fresh_index, "owner": "alice", "tab_handle": "alice-tab"})
        hits4 = site.snapshot()
        checks.check(
            "click without state_version uses the latest cached state and hits the right page (b: 20 -> 21)",
            fresh_index is not None and res.get("ok") is True and res.get("tab_id") == alice_tid
            and res.get("title") == "Page B" and "B:1" in (res.get("state_text") or "")
            and hits4 == {"a": 20, "b": 21, "c": 0},
            f"{hits4} {res.get('title')} fresh_index={fresh_index}",
        )
        # explicit version mismatch without any page change
        ga = await c.request("act", {"action": "get_state", "owner": "alice", "tab_handle": "alice-tab"})
        gb = await c.request("act", {"action": "get_state", "owner": "alice", "tab_handle": "alice-tab"})
        err = await expect_rpc_error(
            c.request("act", {"action": "click", "index": button_index, "owner": "alice", "tab_handle": "alice-tab", "state_version": ga["state_version"]})
        )
        checks.check(
            "state_version mismatch (older get_state) -> stale state error",
            "stale state" in err.lower() and "does not match" in err.lower(),
            err or "no error",
        )
        checks.check("version-mismatch stale click not executed", site.snapshot() == {"a": 20, "b": 21, "c": 0}, str(site.snapshot()))
        # put alice back on /a
        res = await c.request("act", {"action": "navigate", "url": base + "/a", "owner": "alice", "tab_handle": "alice-tab"})
        checks.check("alice navigate back to /a", res.get("ok") is True and res.get("title") == "Page A", str(res.get("title")))

        # ---------------- 4) tab_handle sharing + cookie sharing ----------------
        r_carol = await c.request("act", {"action": "navigate", "url": base + "/a", "owner": "carol", "tab_handle": "shared-x"})
        shared_tid = r_carol.get("tab_id")
        # Dave is NOT allowed to join by merely passing "shared-x"; explicit creator grant required.
        err_unauth = await expect_rpc_error(
            c.request("act", {"action": "get_state", "owner": "dave", "tab_handle": "shared-x"})
        )
        checks.check(
            "unshared tab_handle access is rejected (no self-declared sharing)",
            "shared" in (err_unauth or "").lower() or "share_tab" in (err_unauth or ""),
            err_unauth or "no error",
        )
        share_c = await c.request("act", {"action": "share_tab", "owner": "carol", "tab_handle": "shared-x", "share_with": ["dave"]})
        checks.check(
            "carol shares shared-x with dave via share_tab",
            share_c.get("ok") is True and "dave" in (share_c.get("shared_with") or []),
            str(share_c)[:200],
        )
        r_dave = await c.request("act", {"action": "get_state", "owner": "dave", "tab_handle": "shared-x"})
        r_erin = await c.request("act", {"action": "get_state", "owner": "erin"})
        erin_tid = r_erin.get("tab_id")
        checks.check(
            "two owners sharing tab_handle bind to the same tab; handle-less owner gets its own tab",
            r_carol.get("ok") is True and isinstance(shared_tid, str)
            and shared_tid not in (alice_tid, bob_tid)
            and r_dave.get("tab_id") == shared_tid and r_dave.get("owner") == "dave"
            and "PAGE-A" in (r_dave.get("state_text") or "")
            and isinstance(erin_tid, str) and erin_tid not in (alice_tid, bob_tid, shared_tid),
            f"shared={shared_tid} dave={r_dave.get('tab_id')} erin={erin_tid}",
        )
        bindings = (await c.request("bindings", {})).get("bindings") or []
        by_key = {b.get("key"): b for b in bindings}
        checks.check(
            "bindings: handle:shared-x -> one target; owner:erin -> separate target",
            by_key.get("handle:shared-x", {}).get("target_id") == shared_tid
            and by_key.get("owner:erin", {}).get("target_id") == erin_tid
            and by_key.get("handle:shared-x", {}).get("tab_handle") == "shared-x",
            str(sorted(by_key))[:200],
        )
        ev = await c.request("act", {"action": "evaluate_js", "script": "document.cookie='sharedCookie=1; path=/'; document.cookie", "owner": "carol", "tab_handle": "shared-x"})
        checks.check(
            "set cookie in carol's shared tab (evaluate_js)",
            ev.get("ok") is True and ev.get("sensitive") is True and "sharedCookie=1" in (ev.get("message") or ""),
            str(ev.get("message"))[:80],
        )
        res = await c.request("act", {"action": "navigate", "url": base + "/a", "owner": "erin"})
        ev2 = await c.request("act", {"action": "evaluate_js", "script": "document.cookie", "owner": "erin"})
        ext = await c.request("act", {"action": "extract", "selector": "#marker", "owner": "erin"})
        checks.check(
            "another owner's tab in the same Chrome sees the shared cookie (same session) but isolated DOM",
            res.get("ok") is True and "sharedCookie=1" in (ev2.get("message") or "")
            and ext.get("message") == json.dumps(["PAGE-A"])
            and erin_tid != shared_tid,
            f"cookie_msg={str(ev2.get('message'))[:60]!r} extract={ext.get('message')!r}",
        )

        # ---------------- 5) traffic attribution (traffic + traffic_ws) ----------------
        alice_api = await wait_for_notification(
            c,
            "traffic",
            lambda p: p.get("phase") == "request"
            and str(((p.get("request") or {}).get("url")) or "").split("?")[0].endswith("/api/data.json")
            and p.get("tab_id") == alice_tid,
        )
        bob_api = await wait_for_notification(
            c,
            "traffic",
            lambda p: p.get("phase") == "request"
            and str(((p.get("request") or {}).get("url")) or "").split("?")[0].endswith("/api/data.json")
            and p.get("tab_id") == bob_tid,
        )
        checks.check(
            "traffic: alice tab /api/data.json request carries tab_id=alice tab_id, owner=alice",
            alice_api is not None and alice_api.get("owner") == "alice",
            str(alice_api)[:200] if alice_api else "no matching notification",
        )
        checks.check(
            "traffic: bob tab /api/data.json request carries tab_id=bob tab_id, owner=bob",
            bob_api is not None and bob_api.get("owner") == "bob",
            str(bob_api)[:200] if bob_api else "no matching notification",
        )
        # document request attribution + every notification carries the fields
        doc_alice = await wait_for_notification(
            c,
            "traffic",
            lambda p: p.get("phase") == "request"
            and ((p.get("request") or {}).get("url") == base + "/a")
            and p.get("tab_id") == alice_tid
            and p.get("owner") == "alice",
        )
        doc_bob = await wait_for_notification(
            c,
            "traffic",
            lambda p: p.get("phase") == "request"
            and ((p.get("request") or {}).get("url") == base + "/b")
            and p.get("tab_id") == bob_tid
            and p.get("owner") == "bob",
        )
        checks.check("traffic: Document requests attributed to alice/bob tabs", doc_alice is not None and doc_bob is not None, f"alice={doc_alice is not None} bob={doc_bob is not None}")
        all_traffic = c.by_method.get("traffic", [])
        checks.check(
            "traffic: every notification has tab_id + owner keys (values may be null)",
            len(all_traffic) > 0 and all("tab_id" in p and "owner" in p for p in all_traffic),
            f"{len(all_traffic)} notifications",
        )
        ws_attrib = await wait_for_notification(
            c,
            "traffic_ws",
            lambda p: p.get("direction") == "sent" and p.get("data") == "bob-ws" and p.get("tab_id") == bob_tid and p.get("owner") == "bob",
        )
        checks.check(
            "traffic_ws: WebSocket frame carries tab_id=bob tab_id, owner=bob",
            ws_attrib is not None and p_url_ok(ws_attrib, ws_port),
            str(ws_attrib)[:200] if ws_attrib else "no matching traffic_ws notification",
        )
        all_ws = c.by_method.get("traffic_ws", [])
        checks.check(
            "traffic_ws: every frame notification has tab_id + owner keys",
            len(all_ws) > 0 and all("tab_id" in p and "owner" in p for p in all_ws),
            f"{len(all_ws)} frames",
        )
        # handle-shared tab traffic is attributed to the binding's owner (carol created handle:shared-x)
        shared_doc = await wait_for_notification(
            c,
            "traffic",
            lambda p: p.get("phase") == "request"
            and ((p.get("request") or {}).get("url") == base + "/a")
            and p.get("tab_id") == shared_tid
            and p.get("owner") == "carol",
        )
        checks.check("traffic: handle-bound tab attributed to the owner that created the binding (carol)", shared_doc is not None, "missing")

        # ---------------- 6) new_tab / switch_tab / close_tab with owner + screencast owner ----------------
        tabs_before = (await c.request("act", {"action": "tabs"})).get("tabs") or []
        old_alice_tab = alice_tid
        nt = await c.request("act", {"action": "new_tab", "url": base + "/c", "owner": "alice", "tab_handle": "alice-tab"})
        new_alice_tid = nt.get("tab_id")
        tabs_mid = (await c.request("act", {"action": "tabs"})).get("tabs") or []
        checks.check(
            "new_tab(owner) opens + binds a new tab to that owner (old tab kept open)",
            nt.get("ok") is True and nt.get("url") == base + "/c" and nt.get("title") == "Page C"
            and isinstance(new_alice_tid, str) and new_alice_tid != old_alice_tab
            and len(tabs_mid) == len(tabs_before) + 1
            and any(t["tab_id"] == old_alice_tab for t in tabs_mid),
            f"new={new_alice_tid} tabs={len(tabs_before)}->{len(tabs_mid)}",
        )
        old_index = next((i for i, t in enumerate(tabs_mid) if t["tab_id"] == old_alice_tab), None)
        # alice-tab is shared with bob, so switch_tab must not rewrite the shared handle's global target_id.
        err_sw = await expect_rpc_error(
            c.request("act", {"action": "switch_tab", "index": old_index, "owner": "alice", "tab_handle": "alice-tab"})
        )
        checks.check(
            "switch_tab on a shared tab_handle is rejected (does not retarget shared binding)",
            "shared tab_handle" in (err_sw or "").lower() or "retarget" in (err_sw or "").lower(),
            err_sw or "no error",
        )
        cb = await c.request("act", {"action": "close_tab", "owner": "alice", "tab_handle": "alice-tab"})
        tabs_after_close = cb.get("tabs") or []
        all_tabs_after_close = (await c.request("act", {"action": "tabs"})).get("tabs") or []
        checks.check(
            "close_tab(owner) closes only that owner's bound tab; others untouched",
            cb.get("ok") is True and cb.get("tab_id") is None
            and [t["tab_id"] for t in tabs_after_close] == [old_alice_tab]
            and len(all_tabs_after_close) == len(tabs_mid) - 1
            and all(t["tab_id"] != new_alice_tid for t in all_tabs_after_close)
            and any(t["tab_id"] == bob_tid for t in all_tabs_after_close)
            and any(t["tab_id"] == shared_tid for t in all_tabs_after_close)
            and any(t["tab_id"] == old_alice_tab for t in all_tabs_after_close),
            f"closed={new_alice_tid} owner_remaining={[t['tab_id'] for t in tabs_after_close]} "
            f"all_remaining={[t['tab_id'] for t in all_tabs_after_close]}",
        )
        # next call for the closed owner auto-creates/rebinds a tab
        reb = await c.request("act", {"action": "get_state", "owner": "alice", "tab_handle": "alice-tab"})
        checks.check(
            "owner whose tab was closed is auto-rebound to a fresh tab on next call",
            reb.get("ok") is True and isinstance(reb.get("tab_id"), str) and reb.get("tab_id") not in (None, old_alice_tab)
            and reb.get("owner") == "alice",
            str({k: reb.get(k) for k in ("ok", "tab_id", "owner", "url")}),
        )
        new_alice_tid = reb.get("tab_id")

        # owner-pinned screencast: bob's tab is a background tab with an animation
        frames_before = len(c.by_method.get("screencast", []))
        sc = await c.request("screencast_start", {"owner": "bob", "quality": 70, "max_width": 1280, "max_height": 800})
        checks.check("screencast_start(owner=bob) -> ok:true", sc.get("ok") is True, str(sc))
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline and len(c.by_method.get("screencast", [])) - frames_before < 2:
            await asyncio.sleep(0.1)
        frames = c.by_method.get("screencast", [])[frames_before:]
        valid_frames = [
            p for p in frames
            if isinstance(p.get("data"), str) and len(p.get("data", "")) > 100
            and base64.b64decode(p["data"])[:3] == JPEG_MAGIC
        ]
        checks.check(
            "screencast_start(owner) streams JPEG frames from that owner's background tab",
            len(valid_frames) >= 2 and isinstance(frames[0].get("width"), int) and frames[0].get("width", 0) > 0,
            f"{len(frames)} frames ({len(valid_frames)} valid JPEG)",
        )
        st2 = await c.request("screencast_stop", {})
        checks.check("screencast_stop after owner screencast -> ok:true", st2.get("ok") is True, str(st2))
        time.sleep(0.3)
        stop_count = len(c.by_method.get("screencast", []))
        time.sleep(0.5)
        checks.check("no screencast frames after stop (owner-pinned)", len(c.by_method.get("screencast", [])) == stop_count, f"{stop_count} -> {len(c.by_method.get('screencast', []))}")
        # tab_id-pinned screencast
        sc2 = await c.request("screencast_start", {"tab_id": bob_tid, "quality": 60, "max_width": 960, "max_height": 600})
        got2 = await wait_for_notification(
            c, "screencast", lambda p: len(c.by_method.get("screencast", [])) > stop_count and isinstance(p.get("data"), str) and p.get("data"), timeout=8.0
        )
        checks.check("screencast_start(tab_id) works", sc2.get("ok") is True and got2 is not None, f"ok={sc2.get('ok')} frame={got2 is not None}")
        await c.request("screencast_stop", {})
        # legacy screencast still works after owner-pinned usage
        await c.request("act", {"action": "get_state", "owner": "alice", "tab_handle": "alice-tab"})
        sc3 = await c.request("screencast_start", {"quality": 70})
        checks.check("legacy screencast_start (no owner) still ok", sc3.get("ok") is True, str(sc3))
        await c.request("screencast_stop", {})

        # owner state/screenshot for an owner tab
        shot = await c.request("act", {"action": "screenshot", "owner": "bob"})
        sp = Path(shot.get("screenshot_path") or "")
        checks.check(
            "screenshot with owner captures that owner's tab",
            shot.get("ok") is True and sp.is_file() and sp.read_bytes()[:8] == b"\x89PNG\r\n\x1a\n" and shot.get("tab_id") == bob_tid,
            str(shot.get("screenshot_path")),
        )

        # stop + cleanup
        stop = await c.request("stop", {}, timeout=30)
        checks.check("stop -> ok:true", stop.get("ok") is True, str(stop))
        checks.check("Chrome exited after stop", wait_until(lambda: not pid_alive(chrome_pid), timeout=8.0), f"pid {chrome_pid}")
        await c.close()
        checks.check("sidecar exits cleanly after stdin EOF", c.proc is not None and c.proc.returncode == 0, f"rc={c.proc.returncode if c.proc else None}")
        checks.check("stdout carried only protocol JSON lines", not c.bad_lines, "; ".join(c.bad_lines[:2]))
    finally:
        await c.close()


def p_url_ok(params: dict, ws_port: int) -> bool:
    return str(params.get("url") or "").rstrip("/") == f"ws://127.0.0.1:{ws_port}/echo"


async def run_max_tabs_phase(checks: Checks, tmp: Path, base: str) -> None:
    print("== phase B: max_tabs limit ==")
    c = AsyncSidecarClient(sys.executable, str(tmp))
    await c.start()
    try:
        start = await c.request(
            "start",
            {"screenshot_dir": str(tmp / "shots-b"), "capture_traffic": False, "max_tabs": 2},
            timeout=180,
        )
        pid = start.get("pid") or 0
        checks.check("phase B start (max_tabs=2)", isinstance(pid, int) and pid > 0, str(start))
        r1 = await c.request("act", {"action": "navigate", "url": base + "/a", "owner": "o1"})
        checks.check("o1 reuses initial tab (1 tab)", r1.get("ok") is True and r1.get("url") == base + "/a", str(r1.get("url")))
        r2 = await c.request("act", {"action": "navigate", "url": base + "/b", "owner": "o2"})
        checks.check("o2 creates second tab", r2.get("ok") is True and r2.get("url") == base + "/b" and r2.get("tab_id") != r1.get("tab_id"), str(r2.get("tab_id")))
        err = await expect_rpc_error(c.request("act", {"action": "get_state", "owner": "o3"}))
        checks.check("third owner rejected with max_tabs error", "max_tabs" in err, err or "no error")
        err = await expect_rpc_error(c.request("act", {"action": "new_tab", "url": base + "/c", "owner": "o1"}))
        checks.check("new_tab at limit rejected with max_tabs error", "max_tabs" in err, err or "no error")
        tabs = (await c.request("act", {"action": "tabs"})).get("tabs") or []
        checks.check("still exactly 2 tabs after rejected requests", len(tabs) == 2, str(len(tabs)))
        cb = await c.request("act", {"action": "close_tab", "owner": "o2"})
        all_after = (await c.request("act", {"action": "tabs"})).get("tabs") or []
        checks.check(
            "o2 close_tab frees a slot",
            cb.get("ok") is True and len(cb.get("tabs") or []) == 0 and len(all_after) == 1,
            f"owner={len(cb.get('tabs') or [])} all={len(all_after)}",
        )
        r3 = await c.request("act", {"action": "get_state", "owner": "o3"})
        checks.check(
            "third owner now gets a fresh about:blank tab",
            r3.get("ok") is True and r3.get("url") == "about:blank" and isinstance(r3.get("tab_id"), str)
            and r3.get("tab_id") not in (None, r1.get("tab_id"), r2.get("tab_id")),
            str({k: r3.get(k) for k in ("ok", "url", "tab_id")}),
        )
        await c.request("stop", {})
        checks.check("phase B Chrome exited after stop", wait_until(lambda: not pid_alive(pid), timeout=8.0), f"pid {pid}")
        await c.close()
        checks.check("phase B sidecar exit code 0", c.proc is not None and c.proc.returncode == 0, f"rc={c.proc.returncode if c.proc else None}")
    finally:
        await c.close()


async def amain() -> int:
    checks = Checks()
    tmp = Path(tempfile.mkdtemp(prefix="oxsy-owners-smoke-"))
    site = OwnerSite()
    ws_port = free_port()
    site.ws_port = ws_port
    ws_server = WsEchoServer(ws_port)
    ws_server.start()
    OwnerHandler.site = site
    srv = ThreadingHTTPServer(("127.0.0.1", 0), OwnerHandler)
    threading.Thread(target=srv.serve_forever, daemon=True, name="owners-http").start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    try:
        await run_main_phase(checks, tmp, base, ws_port, site)
        await run_max_tabs_phase(checks, tmp, base)
    except Exception as exc:
        import traceback

        traceback.print_exc()
        checks.failed += 1
        checks.failures.append(f"unexpected exception: {exc}")
    finally:
        try:
            ws_server.stop()
        except Exception:
            pass
        try:
            srv.shutdown()
            srv.server_close()
        except Exception:
            pass
        shutil.rmtree(tmp, ignore_errors=True)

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
    sys.exit(asyncio.run(amain()))
