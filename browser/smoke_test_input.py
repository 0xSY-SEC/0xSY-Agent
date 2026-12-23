#!/usr/bin/env python3
"""End-to-end smoke test for HITL keyboard/paste input and screencast-target routing.

Run with the browser venv python (package dir resolved relative to this script):

    PYTHONPATH=/root/sidecar_h /path/to/browser/.venv/bin/python /root/sidecar_h/smoke_test_input.py

Checks:
1. Mouse click + Input.insertText (Chinese + ASCII) into a focused <input>.
2. Legacy client key events without windowsVirtualKeyCode: Backspace and Enter
   server-side VK / text completion.
3. Full-field Enter (keyDown text='\r', keyUp without text) and Tab focus traversal,
   multiline Chinese paste into <textarea>, Ctrl+A chord without text.
4. Input targets the screencast tab (screencast_target) rather than a newly focused
   background/other tab, and explicit tab_id override works.
5. Clean shutdown: screencast_stop -> takeover(agent) -> stop, Chrome exits, sidecar
   exits with code 0, no leftover child processes.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import oxsy_browser  # noqa: E402
from websockets.sync.client import connect as ws_connect  # noqa: E402

print(f"oxsy_browser package: {oxsy_browser.__file__}", flush=True)
assert Path(oxsy_browser.__file__).resolve().parent == (HERE / "oxsy_browser").resolve(), (
    f"expected package under {HERE}, got {oxsy_browser.__file__}"
)
assert str(Path(oxsy_browser.__file__).resolve()).startswith(str(HERE) + "/")


FORM_HTML = """<!doctype html>
<html><head><meta charset="utf-8"><title>Input Form</title></head>
<body>
<h1>Input Form</h1>
<input id="txt" type="text" style="position:absolute;left:40px;top:80px;width:320px;height:32px;font-size:16px;">
<textarea id="area" rows="4" style="position:absolute;left:40px;top:140px;width:320px;font-size:16px;"></textarea>
<button id="btn" type="button" style="position:absolute;left:40px;top:260px;width:120px;height:36px;" onclick="document.getElementById('btnout').textContent='CLICKED'">Click</button>
<div id="btnout"></div>
<script>
window.__lastKey = null;
window.__lastUp = null;
window.addEventListener('keydown', (e) => {
  window.__lastKey = { key: e.key, code: e.code, ctrlKey: e.ctrlKey, altKey: e.altKey, metaKey: e.metaKey };
});
window.addEventListener('keyup', (e) => {
  window.__lastUp = { key: e.key, code: e.code, ctrlKey: e.ctrlKey };
});
document.getElementById('txt').addEventListener('keydown', (e) => {
  if (e.key === 'Enter') document.getElementById('btnout').textContent = 'ENTERED';
});
</script>
</body></html>
"""


class FormHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path.startswith("/form"):
            body = FORM_HTML.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()


class RpcFailure(Exception):
    pass


class InputClient:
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
        )
        self._cond = threading.Condition()
        self._next_id = 0
        self._responses: dict[int, dict] = {}
        self.screencast_frames: list[dict] = []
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
                elif isinstance(msg, dict) and msg.get("method") == "screencast":
                    self.screencast_frames.append(msg.get("params") or {})
                elif isinstance(msg, dict) and "method" in msg and "id" not in msg:
                    pass  # traffic or other notification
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

    def request(self, method: str, params: dict | None = None, timeout: float = 90.0) -> dict:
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
            msg = self._responses.pop(rid)
        if "error" in msg:
            raise RpcFailure(str((msg.get("error") or {}).get("message", msg["error"])))
        return msg.get("result") or {}


class PageCdp:
    """Direct CDP Runtime.evaluate to a specific page target (works in human mode)."""

    def __init__(self, cdp_url: str):
        self.cdp_url = cdp_url.rstrip("/")
        self._ws = {}
        self._ids = {}

    def _conn(self, target_id: str):
        ws = self._ws.get(target_id)
        if ws is not None:
            return ws
        with urllib.request.urlopen(self.cdp_url + "/json/list", timeout=10) as resp:
            targets = json.loads(resp.read().decode("utf-8"))
        info = next((t for t in targets if t.get("id") == target_id), None)
        if info is None:
            raise RuntimeError(f"target {target_id} not in /json/list")
        ws = ws_connect(info["webSocketDebuggerUrl"], open_timeout=10)
        self._ws[target_id] = ws
        self._ids[target_id] = 0
        return ws

    def js(self, target_id: str, expression: str):
        ws = self._conn(target_id)
        self._ids[target_id] += 1
        mid = self._ids[target_id]
        ws.send(json.dumps({
            "id": mid,
            "method": "Runtime.evaluate",
            "params": {"expression": expression, "returnByValue": True},
        }))
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            raw = json.loads(ws.recv(timeout=max(0.1, deadline - time.monotonic())))
            if raw.get("id") == mid:
                res = raw.get("result") or {}
                if "exceptionDetails" in res or "exceptionDetails" in (res.get("result") or {}):
                    raise RuntimeError(f"JS exception: {res}")
                inner = res.get("result") or {}
                return inner.get("value")
        raise TimeoutError("CDP Runtime.evaluate timed out")

    def close(self):
        for ws in self._ws.values():
            try:
                ws.close()
            except Exception:
                pass
        self._ws.clear()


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


def wait_until(pred, timeout: float = 8.0, interval: float = 0.1) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if pred():
            return True
        time.sleep(interval)
    return bool(pred())


def main() -> int:
    checks = {"passed": 0, "failed": 0}

    def check(name: str, ok: bool, detail: str = ""):
        if ok:
            checks["passed"] += 1
            print(f"  PASS: {name}", flush=True)
        else:
            checks["failed"] += 1
            print(f"  FAIL: {name} -- {detail[:400]}", flush=True)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), FormHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"

    tmp = tempfile.mkdtemp(prefix="oxsy-input-smoke-")
    env = dict(os.environ)
    env["PYTHONPATH"] = str(HERE) + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    env["OXSY_BROWSER_LOG_LEVEL"] = "warning"

    client = InputClient(sys.executable, tmp, env)
    cdp: PageCdp | None = None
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
                "user_data_dir": str(Path(tmp) / "profile"),
                "screenshot_dir": str(Path(tmp) / "shots"),
                "capture_traffic": False,
                "window_size": [1280, 800],
            },
            timeout=120,
        )
        chrome_pid = int(start.get("pid") or 0)
        cdp_url = start.get("cdp_url")
        check("start -> chrome pid + cdp_url", chrome_pid > 0 and isinstance(cdp_url, str), str(start))
        cdp = PageCdp(cdp_url)

        nav = client.request("act", {"action": "navigate", "url": base + "/form?tab=A"}, timeout=60)
        check("navigate /form?tab=A", nav.get("ok") is True, str(nav)[:200])
        with urllib.request.urlopen(cdp_url + "/json/list", timeout=10) as resp:
            targets = json.loads(resp.read().decode("utf-8"))
        page_a = next(t for t in targets if t.get("type") == "page" and "tab=A" in t.get("url", ""))
        target_a = page_a["id"]
        check("resolved page A target_id", bool(target_a), str(targets)[:200])

        t_mode = client.request("takeover", {"mode": "human"})
        check("takeover human", t_mode.get("control_mode") == "human" and t_mode.get("mode") == "human", str(t_mode))

        cast = client.request("screencast_start", {})
        check("screencast_start (non-pinned)", cast.get("ok") is True, str(cast))
        got_frame = wait_until(lambda: len(client.screencast_frames) >= 1, timeout=5.0)
        check("screencast produced frames (or active)", got_frame or cast.get("ok") is True, f"frames={len(client.screencast_frames)}")

        def rect_center(tid: str, selector: str) -> dict:
            return cdp.js(
                tid,
                "(() => { const el = document.querySelector(" + json.dumps(selector) + "); "
                "el.scrollIntoView({block: 'center'}); "
                "const r = el.getBoundingClientRect(); "
                "return { x: Math.round(r.left + r.width / 2), y: Math.round(r.top + r.height / 2) }; })()",
            )

        def click_at(tid_unused, pos: dict):
            x, y = pos["x"], pos["y"]
            client.request("input", {"kind": "mouse", "type": "mouseMoved", "x": x, "y": y})
            client.request("input", {"kind": "mouse", "type": "mousePressed", "x": x, "y": y, "button": "left", "clickCount": 1})
            client.request("input", {"kind": "mouse", "type": "mouseReleased", "x": x, "y": y, "button": "left", "clickCount": 1})

        # 1. Mouse click #txt + kind:text Chinese/English insertText.
        pos_txt = rect_center(target_a, "#txt")
        click_at(target_a, pos_txt)
        active_id = wait_until(lambda: cdp.js(target_a, "document.activeElement && document.activeElement.id") == "txt", 4.0)
        check("mouse click focuses #txt", active_id, str(cdp.js(target_a, "document.activeElement && document.activeElement.tagName")))

        client.request("input", {"kind": "text", "text": "Hello 渗透测试"})
        val = cdp.js(target_a, "document.getElementById('txt').value")
        check("insertText 'Hello 渗透测试' enters #txt", val == "Hello 渗透测试", repr(val))

        # Button click via raw mouse input.
        pos_btn = rect_center(target_a, "#btn")
        click_at(target_a, pos_btn)
        clicked = wait_until(lambda: cdp.js(target_a, "document.getElementById('btnout').textContent") == "CLICKED", 3.0)
        check("mouse click on #btn fires page handler (CLICKED)", clicked)

        # Refocus #txt for keyboard checks.
        click_at(target_a, pos_txt)

        # 2. Legacy client key events WITHOUT windowsVirtualKeyCode (server fills VK + text).
        client.request("input", {"kind": "key", "type": "keyDown", "key": "Backspace"})
        client.request("input", {"kind": "key", "type": "keyUp", "key": "Backspace"})
        val = cdp.js(target_a, "document.getElementById('txt').value")
        last_key = cdp.js(target_a, "window.__lastKey")
        last_up = cdp.js(target_a, "window.__lastUp")
        check(
            "legacy Backspace (no VK) deletes last char via server VK fallback",
            val == "Hello 渗透测",
            f"value={val!r}",
        )
        check(
            "legacy Backspace keyDown/keyUp reach page listeners",
            (last_key or {}).get("key") == "Backspace" and (last_up or {}).get("key") == "Backspace",
            f"down={last_key} up={last_up}",
        )

        # Legacy Enter without VK/text also works (VK13 + text='\r' server-side).
        client.request("input", {"kind": "key", "type": "keyDown", "key": "Enter"})
        client.request("input", {"kind": "key", "type": "keyUp", "key": "Enter"})
        btn_txt = cdp.js(target_a, "document.getElementById('btnout').textContent")
        val_after_legacy_enter = cdp.js(target_a, "document.getElementById('txt').value")
        check(
            "legacy Enter (no VK/text) fires Enter keydown & no stray value text",
            btn_txt == "ENTERED" and val_after_legacy_enter == "Hello 渗透测",
            f"btn={btn_txt!r} val={val_after_legacy_enter!r}",
        )

        # 3. Full-field Enter (new frontend shape) + Tab focus traversal + multiline textarea text.
        client.request("input", {
            "kind": "key", "type": "keyDown", "key": "Enter", "code": "Enter",
            "modifiers": 0, "windowsVirtualKeyCode": 13, "nativeVirtualKeyCode": 13, "text": "\r",
        })
        client.request("input", {
            "kind": "key", "type": "keyUp", "key": "Enter", "code": "Enter",
            "modifiers": 0, "windowsVirtualKeyCode": 13, "nativeVirtualKeyCode": 13,
        })
        val_after_enter = cdp.js(target_a, "document.getElementById('txt').value")
        last_up = cdp.js(target_a, "window.__lastUp")
        check(
            "full-field Enter keyDown/keyUp keeps input value and sends keyUp",
            val_after_enter == "Hello 渗透测" and (last_up or {}).get("key") == "Enter",
            f"val={val_after_enter!r} up={last_up}",
        )

        client.request("input", {
            "kind": "key", "type": "keyDown", "key": "Tab", "code": "Tab",
            "modifiers": 0, "windowsVirtualKeyCode": 9, "nativeVirtualKeyCode": 9,
        })
        client.request("input", {
            "kind": "key", "type": "keyUp", "key": "Tab", "code": "Tab",
            "modifiers": 0, "windowsVirtualKeyCode": 9, "nativeVirtualKeyCode": 9,
        })
        focused_area = wait_until(lambda: cdp.js(target_a, "document.activeElement && document.activeElement.id") == "area", 3.0)
        check("Tab moves focus from #txt to #area", focused_area)

        multi = "粘贴的多行文字\n第二行"
        client.request("input", {"kind": "text", "text": multi})
        area_val = cdp.js(target_a, "document.getElementById('area').value")
        check("multiline Chinese text enters #area via insertText", area_val == multi, repr(area_val))

        # Ctrl+A chord (modifiers=2, no text) selects all text in textarea; Backspace clears it.
        client.request("input", {
            "kind": "key", "type": "keyDown", "key": "a", "code": "KeyA",
            "modifiers": 2, "windowsVirtualKeyCode": 65, "nativeVirtualKeyCode": 65,
        })
        client.request("input", {
            "kind": "key", "type": "keyUp", "key": "a", "code": "KeyA",
            "modifiers": 2, "windowsVirtualKeyCode": 65, "nativeVirtualKeyCode": 65,
        })
        sel_len = cdp.js(target_a, "(() => { const a = document.getElementById('area'); return a.selectionEnd - a.selectionStart; })()")
        check("Ctrl+A key chord (no text) selects textarea content", sel_len == len(multi), f"sel_len={sel_len}")
        client.request("input", {
            "kind": "key", "type": "keyDown", "key": "Backspace", "code": "Backspace",
            "windowsVirtualKeyCode": 8, "nativeVirtualKeyCode": 8,
        })
        client.request("input", {
            "kind": "key", "type": "keyUp", "key": "Backspace", "code": "Backspace",
            "windowsVirtualKeyCode": 8, "nativeVirtualKeyCode": 8,
        })
        cleared = cdp.js(target_a, "document.getElementById('area').value")
        check("Backspace after Ctrl+A clears selected text", cleared == "", repr(cleared))

        # 4. Screencast target vs focus target consistency.
        # Re-focus A's #txt and set known value on A, pin screencast to A, then open tab B (focus moves to B).
        click_at(target_a, pos_txt)
        client.request("input", {"kind": "text", "text": "AAA:"})
        client.request("screencast_stop", {})
        pinned_cast = client.request("screencast_start", {"tab_id": target_a})
        check("screencast_start pinned to tab A", pinned_cast.get("ok") is True, str(pinned_cast))

        # Open a second tab B while switching briefly to agent (screencast stays pinned on A).
        client.request("takeover", {"mode": "agent"})
        new_tab = client.request("act", {"action": "new_tab", "url": base + "/form?tab=B"}, timeout=60)
        check("act new_tab /form?tab=B", new_tab.get("ok") is True, str(new_tab)[:200])
        client.request("takeover", {"mode": "human"})

        st = client.request("state", {})
        active_tabs = [t for t in (st.get("tabs") or []) if t.get("active")]
        active_url = active_tabs[0].get("url") if active_tabs else ""
        check("focus_target moved to tab B while screencast stays on A", "tab=B" in active_url, f"tabs={st.get('tabs')}")

        with urllib.request.urlopen(cdp_url + "/json/list", timeout=10) as resp:
            targets = json.loads(resp.read().decode("utf-8"))
        page_b = next(t for t in targets if t.get("type") == "page" and "tab=B" in t.get("url", ""))
        target_b = page_b["id"]
        check("target A and target B are distinct", target_a != target_b and bool(target_b))

        # B has focus, A is on screen (screencast). Click A's #txt is backgrounded, so set A focus via DOM focus()
        # fallback is NOT used: we send plain text input with NO tab_id -> must go to screencast target A.
        val_a_before = cdp.js(target_a, "document.getElementById('txt').value")
        client.request("input", {"kind": "text", "text": "TO_VIEW"})
        val_a_after = cdp.js(target_a, "document.getElementById('txt').value")
        val_b_after = cdp.js(target_b, "document.getElementById('txt').value")
        check(
            "input without tab_id goes to screencast target A (not focused tab B)",
            val_a_after == (val_a_before or "") + "TO_VIEW" and val_b_after == "",
            f"A: {val_a_before!r}->{val_a_after!r}, B: {val_b_after!r}",
        )

        # Also test explicit tab_id routing override.
        cdp.js(target_b, "document.getElementById('txt').focus()")
        client.request("input", {"kind": "text", "text": "EXPLICIT_B", "tab_id": target_b})
        val_b_exp = cdp.js(target_b, "document.getElementById('txt').value")
        val_a_untouched = cdp.js(target_a, "document.getElementById('txt').value")
        check(
            "explicit tab_id input overrides screencast target",
            val_b_exp == "EXPLICIT_B" and val_a_untouched == val_a_after,
            f"A={val_a_untouched!r} B={val_b_exp!r}",
        )

        # 5. Clean teardown and process checks.
        sc_stop = client.request("screencast_stop", {})
        check("screencast_stop ok", sc_stop.get("ok") is True)
        back_agent = client.request("takeover", {"mode": "agent"})
        check("takeover back to agent", back_agent.get("control_mode") == "agent", str(back_agent)[:200])
        stop = client.request("stop", {}, timeout=30)
        stopped = stop.get("ok") is True
        check("stop -> ok:true", stopped, str(stop))
        check("Chromium process exited after stop", wait_until(lambda: not pid_alive(chrome_pid), timeout=10.0), f"pid {chrome_pid} still alive")
        client.proc.stdin.close()
        rc = client.proc.wait(timeout=20)
        check("sidecar exits with code 0 on stdin EOF", rc == 0, f"exit={rc}")
        check("no protocol corruption on stdout", not client.bad_lines, "; ".join(client.bad_lines[:3]))

        # No surviving child processes of this test runner.
        leftover: list[int] = []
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
                leftover.append(int(entry))
        check("no leftover child processes of test runner", not leftover, f"leftover pids={leftover}")
    finally:
        if cdp is not None:
            cdp.close()
        if not stopped:
            try:
                client.request("screencast_stop", {}, timeout=5)
            except Exception:
                pass
            try:
                client.request("stop", {}, timeout=15)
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
                client.proc.kill()
        if chrome_pid and pid_alive(chrome_pid):
            try:
                os.kill(chrome_pid, 9)
            except Exception:
                pass
        srv.shutdown()
        srv.server_close()
        shutil.rmtree(tmp, ignore_errors=True)
        if checks["failed"] and client.stderr_lines:
            print("--- last sidecar stderr lines ---")
            for line in client.stderr_lines[-20:]:
                print("  ", line)

    total = checks["passed"] + checks["failed"]
    print(f"\nRESULT: {checks['passed']}/{total} checks passed ({checks['failed']} failed)", flush=True)
    return 0 if checks["failed"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
