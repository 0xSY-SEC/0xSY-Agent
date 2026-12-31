//! Test-only fake sidecar (Python script driven over JSON Lines stdio).
//!
//! Used by `src/browser`, `browser` tool and pool/web tests so tests never launch Chrome or
//! browser-use and never touch real network traffic. Implements the `owner` / `tab_handle` /
//! `state_version` / `bindings` tab-isolation protocol (simulated per-slot page state).

use super::{BrowserManager, BrowserManagerConfig};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

const FAKE_SIDECAR_PY: &str = r#"
import base64
import json
import os
import sys
import threading
import time

PNG_1X1 = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII="
)

cur_url = "about:blank"
cur_title = "New Tab"
screenshot_dir = ""
req_counter = 0
shot_counter = 0
started = False
control_mode = "agent"
secrets = {}
crash_marker = ""
send_lock = threading.Lock()
screencast_stop_event = threading.Event()
click_redirect_pending = False
extra_tabs = []
# Long-running fake operations (wait / hang://) run on worker threads so the main stdin
# loop can still receive a request-scoped `cancel` and wake them via their threading.Event.
pending_ops = {}      # request id -> threading.Event
pending_lock = threading.Lock()

# Tab-isolation simulation state:
slots = {}           # slot_key -> {url, title, target_id, tab_handle}
slot_order = []      # insertion order of slot_keys (slot 0 = initial tab)
owner_to_slot = {}   # owner -> slot_key
handle_to_slot = {}  # tab_handle -> slot_key
version_counter = 0
active_owner = None
active_tab_id = None

# Live-view (`view` RPC) simulation state:
view_tabs = []          # [{"target_id", "url", "title"}]
view_hist = {}          # target_id -> {"entries": [url...], "index": int}
view_active_tid = None
view_tab_seq = 0
screencast_active_flag = False
screencast_target_flag = None


def send(obj):
    with send_lock:
        sys.stdout.write(json.dumps(obj) + "\n")
        sys.stdout.flush()


def log_rpc(method, params):
    if not screenshot_dir:
        return
    try:
        with open(os.path.join(screenshot_dir, "rpc_log.jsonl"), "a") as f:
            f.write(json.dumps({"method": method, "params": params}) + "\n")
    except Exception:
        pass


def bindings_list():
    out = []
    for sk in slot_order:
        sl = slots[sk]
        out.append({
            "key": sk,
            "owner": sl.get("owner") or "",
            "tab_handle": sl.get("tab_handle"),
            "target_id": sl["target_id"],
            "url": sl["url"],
            "title": sl["title"],
        })
    return out


def resolve_owner_slot(owner, tab_handle):
    global cur_url, cur_title, active_owner, active_tab_id
    active_owner = owner
    if owner is None:
        active_tab_id = None
        return
    if tab_handle:
        hk = str(tab_handle)
        if hk not in handle_to_slot:
            create_slot(hk, owner, tab_handle)
        sk = handle_to_slot[hk]
    else:
        ok = "owner:" + str(owner)
        if ok not in owner_to_slot:
            create_slot(ok, owner, None)
            owner_to_slot[ok] = ok
        sk = owner_to_slot[ok]
    sl = slots[sk]
    sl["owner"] = owner
    active_tab_id = sl["target_id"]
    cur_url = sl["url"]
    cur_title = sl["title"]


def create_slot(sk, owner, tab_handle):
    idx = len(slot_order)
    tid = "target-" + str(idx)
    slots[sk] = {
        "url": "about:blank" if idx > 0 else cur_url,
        "title": ("New Tab" if idx == 0 else "Tab " + str(idx)),
        "target_id": tid,
        "owner": owner,
        "tab_handle": tab_handle,
    }
    slot_order.append(sk)
    if tab_handle:
        handle_to_slot[str(tab_handle)] = sk


def save_back_to_slot():
    if active_owner is None:
        return
    for sk, sl in slots.items():
        if sl["target_id"] == active_tab_id:
            sl["url"] = cur_url
            sl["title"] = cur_title
            return


def current_target_id():
    return active_tab_id


def tabs_list():
    if slots and active_tab_id is not None:
        out = []
        for sk in slot_order:
            sl = slots[sk]
            out.append({"url": sl["url"], "title": sl["title"], "active": sl["target_id"] == active_tab_id})
        return out + list(extra_tabs)
    return [
        {"url": cur_url, "title": cur_title, "active": True},
        {"url": "about:blank", "title": "Second Tab", "active": False},
    ] + list(extra_tabs)


def state_text():
    return "[0] <a>Example link</a>\n[1] <input placeholder=\"Search\" />\n[2] <button>Go</button>"


def state_dict():
    return {
        "url": cur_url,
        "title": cur_title,
        "tab_id": current_target_id(),
        "state_version": version_counter,
        "tabs": tabs_list(),
        "state_text": state_text(),
        "elements": [{"index": 0, "tag": "a", "text": "Example link"}],
    }


def act_result(msg, extra=None):
    d = {
        "ok": True,
        "message": msg,
        "url": cur_url,
        "title": cur_title,
        "tab_id": current_target_id(),
        "state_version": version_counter,
        "tabs": tabs_list(),
    }
    if extra:
        d.update(extra)
    return d


def emit_traffic(url):
    global req_counter
    req_counter += 1
    key = "req-" + str(os.getpid()) + "-" + str(req_counter)
    ts = int(time.time() * 1000)
    p_req = {
        "key": key,
        "phase": "request",
        "request": {
            "method": "GET",
            "url": url,
            "headers": {"User-Agent": "fake-sidecar"},
            "body": None,
            "body_encoding": "text",
            "timestamp_ms": ts,
        },
        "owner": active_owner,
        "tab_id": active_tab_id,
    }
    p_res = {
        "key": key,
        "phase": "response",
        "response": {
            "status": 200,
            "status_text": "OK",
            "headers": {"Content-Type": "text/html"},
            "mime": "text/html",
            "body": "<html><body>fake body</body></html>",
            "body_encoding": "text",
            "body_truncated": False,
            "encoded_data_length": 35,
            "resource_type": "Document",
            "timing": {"ttfb_ms": 5.0, "duration_ms": 12.5, "started_at_ms": ts},
        },
        "owner": active_owner,
        "tab_id": active_tab_id,
    }
    send({"method": "traffic", "params": p_req})
    send({"method": "traffic", "params": p_res})


def emit_ws_test():
    ts = int(time.time() * 1000)
    sk = "sock-" + str(os.getpid())
    for direction, payload in [("sent", "ping-msg"), ("received", "pong-msg")]:
        send({
            "method": "traffic_ws",
            "params": {
                "socket_key": sk,
                "url": "wss://ws.example.test/socket",
                "direction": direction,
                "opcode": 1,
                "data": payload,
                "timestamp_ms": ts,
                "owner": active_owner,
                "tab_id": active_tab_id,
            },
        })
        ts += 1


def screencast_loop(ev):
    b64 = base64.b64encode(PNG_1X1).decode()
    n = 0
    while not ev.is_set() and n < 200:
        n += 1
        send({
            "method": "screencast",
            "params": {
                "data": b64,
                "width": 1280,
                "height": 800,
                "target_id": screencast_target_flag or "fake-target-1",
                "metadata": {"deviceWidth": 1280, "deviceHeight": 800},
            },
        })
        ev.wait(0.03)


for raw in sys.stdin:
    raw = raw.strip()
    if not raw:
        continue
    msg = json.loads(raw)
    mid = msg.get("id")
    method = msg.get("method")
    params = msg.get("params") or {}
    if method != "ping":
        log_rpc(method, params)

    if method == "ping":
        send({"id": mid, "result": {"pong": True, "browser_use": "fake-0.1"}})
    elif method == "start":
        started = True
        control_mode = "agent"
        click_redirect_pending = False
        extra_tabs = []
        screenshot_dir = params.get("screenshot_dir") or screenshot_dir or "/tmp"
        os.makedirs(screenshot_dir, exist_ok=True)
        secrets = dict(params.get("sensitive_data") or {})
        udd = params.get("user_data_dir")
        if udd:
            os.makedirs(udd, exist_ok=True)
        saved = dict(params)
        saved["sensitive_data"] = sorted(secrets.keys())
        saved["self_pid"] = os.getpid()
        with open(os.path.join(screenshot_dir, "start_params.json"), "w") as f:
            json.dump(saved, f)
        start_delay_ms = float(os.environ.get("OXSY_FAKE_START_DELAY_MS", "0") or 0)
        if start_delay_ms > 0:
            time.sleep(min(start_delay_ms, 60000.0) / 1000.0)
        crash_marker = os.path.join(screenshot_dir, ".crashed_once")
        send({
            "id": mid,
            "result": {
                "cdp_url": params.get("cdp_url") or "http://127.0.0.1:19222",
                "pid": os.getpid(),
                "already_running": False,
            },
        })
    elif method == "bindings":
        send({"id": mid, "result": {"bindings": bindings_list()}})
    elif method == "set_policy":
        send({"id": mid, "result": {"ok": True, "policy_active": True}})
    elif method == "takeover":
        mode = params.get("mode")
        if mode not in ("human", "agent"):
            send({"id": mid, "error": {"message": "invalid takeover mode"}})
            continue
        control_mode = mode
        send({"id": mid, "result": {"ok": True, "mode": mode, "control_mode": mode, "state": state_dict()}})
    elif method == "screencast_start":
        screencast_stop_event.set()
        screencast_stop_event = threading.Event()
        ev = screencast_stop_event
        screencast_active_flag = True
        screencast_target_flag = params.get("tab_id") or view_active_tid or "fake-target-1"
        send({"id": mid, "result": {"ok": True}})
        t = threading.Thread(target=screencast_loop, args=(ev,), daemon=True)
        t.start()
    elif method == "screencast_stop":
        screencast_stop_event.set()
        screencast_active_flag = False
        screencast_target_flag = None
        with open(os.path.join(screenshot_dir or "/tmp", "screencast_stopped.flag"), "w") as f:
            f.write("stopped")
        send({"id": mid, "result": {"ok": True}})
    elif method == "input":
        os.makedirs(screenshot_dir or "/tmp", exist_ok=True)
        with open(os.path.join(screenshot_dir or "/tmp", "input_events.jsonl"), "a") as f:
            f.write(json.dumps(params) + "\n")
        send({"id": mid, "result": {"ok": True}})
    elif method == "cancel":
        rid = params.get("request_id")
        cancelled = False
        with pending_lock:
            if rid is not None:
                ev = pending_ops.pop(rid, None)
                if ev is not None:
                    ev.set()
                    cancelled = True
        send({"id": mid, "result": {"ok": True, "target_id": None, "cancelled": cancelled, "request_id": rid}})
    elif method == "view":
        def ensure_view():
            global view_active_tid, view_tab_seq
            if not view_tabs:
                tid = "fake-target-1"
                u = cur_url or "about:blank"
                ti = cur_title or "New Tab"
                view_tabs.append({"target_id": tid, "url": u, "title": ti})
                view_hist[tid] = {"entries": [u], "index": 0}
                view_active_tid = tid
                view_tab_seq = max(view_tab_seq, 1)

        def find_vtab(tid):
            for t in view_tabs:
                if t["target_id"] == tid:
                    return t
            return None

        def vtitle(u):
            return "New Tab" if u == "about:blank" else ("Title of " + u)

        def push_hist(tid, u):
            h = view_hist.setdefault(tid, {"entries": [], "index": -1})
            entries = h["entries"][: h["index"] + 1]
            entries.append(u)
            h["entries"] = entries
            h["index"] = len(entries) - 1

        def vres():
            stid = screencast_target_flag if screencast_active_flag else None
            sel = view_active_tid if view_active_tid is not None else stid
            shown = stid or sel
            cur = find_vtab(shown)
            u = cur["url"] if cur else (cur_url or "")
            ti = cur["title"] if cur else (cur_title or "")
            h = view_hist.get(sel) or {"entries": [], "index": 0}
            entries = h["entries"]
            idx = h["index"]
            cb = isinstance(idx, int) and idx > 0
            cf = isinstance(idx, int) and (idx + 1 < len(entries))
            out_tabs = []
            for t in view_tabs:
                t_id = t["target_id"]
                is_act = (t_id == stid) if stid else (t_id == sel)
                out_tabs.append({
                    "target_id": t_id,
                    "id": t_id,
                    "url": t["url"],
                    "title": t["title"],
                    "type": "page",
                    "active": bool(is_act),
                })
            return {
                "ok": True,
                "running": True,
                "url": u,
                "title": ti,
                "active_target_id": sel,
                "screencast_target": stid,
                "can_go_back": cb,
                "can_go_forward": cf,
                "tabs": out_tabs,
            }

        vaction = params.get("action", "state")
        v_allowed = ("state", "navigate", "back", "forward", "reload", "new_tab", "activate_tab", "close_tab")
        if not isinstance(vaction, str) or vaction not in v_allowed:
            send({"id": mid, "error": {"message": "invalid view action: " + str(vaction)}})
            continue

        ensure_view()
        delay_ms = params.get("delay_ms")
        if isinstance(delay_ms, (int, float)) and delay_ms > 0:
            time.sleep(min(float(delay_ms) / 1000.0, 10.0))
        if vaction == "state":
            send({"id": mid, "result": vres()})
        elif vaction == "navigate":
            u = params.get("url")
            if not isinstance(u, str) or not u.strip():
                send({"id": mid, "error": {"message": "navigate requires a non-empty 'url'"}})
                continue
            tid = params.get("tab_id") or (screencast_target_flag if screencast_active_flag else None) or view_active_tid
            t = find_vtab(tid)
            if t is None:
                send({"id": mid, "error": {"message": "tab target not found: " + str(tid)}})
                continue
            u = u.strip()
            t["url"] = u
            t["title"] = vtitle(u)
            push_hist(tid, u)
            if tid == view_active_tid:
                cur_url = u
                cur_title = t["title"]
            send({"id": mid, "result": vres()})
        elif vaction in ("back", "forward"):
            tid = params.get("tab_id") or (screencast_target_flag if screencast_active_flag else None) or view_active_tid
            t = find_vtab(tid)
            if t is None:
                send({"id": mid, "error": {"message": "tab target not found: " + str(tid)}})
                continue
            h = view_hist.get(tid)
            if h and h["entries"]:
                nxt = h["index"] - 1 if vaction == "back" else h["index"] + 1
                if 0 <= nxt < len(h["entries"]):
                    h["index"] = nxt
                    u = h["entries"][nxt]
                    t["url"] = u
                    t["title"] = vtitle(u)
                    if tid == view_active_tid:
                        cur_url = u
                        cur_title = t["title"]
            send({"id": mid, "result": vres()})
        elif vaction == "reload":
            send({"id": mid, "result": vres()})
        elif vaction == "new_tab":
            u = params.get("url")
            u = u.strip() if isinstance(u, str) and u.strip() else "about:blank"
            view_tab_seq += 1
            new_tid = "fake-target-" + str(view_tab_seq)
            while find_vtab(new_tid) is not None:
                view_tab_seq += 1
                new_tid = "fake-target-" + str(view_tab_seq)
            t = {"target_id": new_tid, "url": u, "title": vtitle(u)}
            view_tabs.append(t)
            view_hist[new_tid] = {"entries": [u], "index": 0}
            view_active_tid = new_tid
            cur_url = u
            cur_title = t["title"]
            if screencast_active_flag:
                screencast_target_flag = new_tid
            send({"id": mid, "result": vres()})
        elif vaction == "activate_tab":
            tid = params.get("tab_id")
            if not isinstance(tid, str) or not tid.strip():
                send({"id": mid, "error": {"message": "activate_tab requires a non-empty 'tab_id'"}})
                continue
            t = find_vtab(tid.strip())
            if t is None:
                send({"id": mid, "error": {"message": "tab target not found: " + tid}})
                continue
            view_active_tid = t["target_id"]
            cur_url = t["url"]
            cur_title = t["title"]
            if screencast_active_flag:
                screencast_target_flag = t["target_id"]
            send({"id": mid, "result": vres()})
        elif vaction == "close_tab":
            tid = params.get("tab_id") or (screencast_target_flag if screencast_active_flag else None) or view_active_tid
            t = find_vtab(tid)
            if t is None:
                send({"id": mid, "error": {"message": "tab target not found: " + str(tid)}})
                continue
            view_tabs.remove(t)
            view_hist.pop(tid, None)
            if not view_tabs:
                view_tab_seq += 1
                nt = {"target_id": "fake-target-" + str(view_tab_seq), "url": "about:blank", "title": "New Tab"}
                view_tabs.append(nt)
                view_hist[nt["target_id"]] = {"entries": ["about:blank"], "index": 0}
            if view_active_tid == tid or find_vtab(view_active_tid) is None:
                view_active_tid = view_tabs[0]["target_id"]
            if screencast_active_flag and (screencast_target_flag == tid or find_vtab(screencast_target_flag) is None):
                screencast_target_flag = view_tabs[0]["target_id"]
            cur_view = find_vtab(view_active_tid)
            if cur_view is not None:
                cur_url = cur_view["url"]
                cur_title = cur_view["title"]
            send({"id": mid, "result": vres()})
    elif method == "state":
        sv = params.get("state_version")
        if sv is not None and sv != version_counter:
            send({"id": mid, "error": {"message": "stale state version: expected " + str(version_counter)}})
            continue
        resolve_owner_slot(params.get("owner"), params.get("tab_handle"))
        send({"id": mid, "result": state_dict()})
    elif method == "stop":
        screencast_stop_event.set()
        send({"id": mid, "result": {"ok": True}})
        break
    elif method == "act":
        action = params.get("action")
        url = params.get("url") or ""
        idx = params.get("index")

        if control_mode == "human" and action != "get_state":
            send({"id": mid, "error": {"message": "browser is under user control (human takeover)"}})
            continue

        sv = params.get("state_version")
        if sv is not None and sv != version_counter:
            send({"id": mid, "error": {"message": "stale state version: expected " + str(version_counter)}})
            continue

        if action == "navigate" and url == "crash://once":
            if crash_marker and not os.path.exists(crash_marker):
                with open(crash_marker, "w") as f:
                    f.write("1")
                sys.stderr.write("boom: simulated crash once\n")
                sys.stderr.flush()
                os._exit(2)
        if action == "navigate" and url == "crash://always":
            sys.stderr.write("boom: simulated fatal crash\n")
            sys.stderr.flush()
            os._exit(3)
        if action == "navigate" and url.startswith("hang://"):
            sys.stderr.write("hanging forever...\n")
            sys.stderr.flush()
            ev = threading.Event()
            with pending_lock:
                pending_ops[mid] = ev

            def _hang_worker(req_id=mid):
                cancelled = ev.wait(3600)
                with pending_lock:
                    pending_ops.pop(req_id, None)
                if cancelled:
                    send({"id": req_id, "error": {"message": "operation cancelled"}})

            threading.Thread(target=_hang_worker, daemon=True).start()
            continue
        if action == "stderr_flood" or (action == "type" and params.get("text") == "flood"):
            chunk = "E" * 200 + "\n"
            for _ in range(4000):
                sys.stderr.write(chunk)
            sys.stderr.flush()
            send({"id": mid, "result": act_result("Flooded stderr ok")})
            continue

        if not started and action != "get_state":
            send({"id": mid, "error": {"message": "browser not started"}})
            continue

        resolve_owner_slot(params.get("owner"), params.get("tab_handle"))

        if action == "navigate":
            if url.endswith("/redirect-out"):
                # Simulates a 302 to an out-of-scope origin (supported by real sidecars).
                cur_url = "https://evil.example/landed"
                cur_title = "Evil Landing"
            else:
                cur_url = url
                cur_title = "Title of " + url
                if url.endswith("/trigger-click"):
                    click_redirect_pending = True
            save_back_to_slot()
            version_counter += 1
            emit_traffic(cur_url)
            send({"id": mid, "result": act_result("Navigated to " + url, {"state_text": state_text()})})
        elif action == "click":
            if not isinstance(idx, int) or idx < 0 or idx >= 50:
                send({"id": mid, "error": {"message": "element index " + str(idx) + " not found on current page"}})
            else:
                if click_redirect_pending:
                    click_redirect_pending = False
                    cur_url = "https://evil.example/from-click"
                    cur_title = "Evil After Click"
                    save_back_to_slot()
                version_counter += 1
                send({"id": mid, "result": act_result("Clicked element " + str(idx), {"state_text": state_text()})})
        elif action == "type":
            sec_name = params.get("secret")
            if sec_name is not None:
                if sec_name not in secrets:
                    send({"id": mid, "error": {"message": "unknown secret name: " + str(sec_name)}})
                    continue
                version_counter += 1
                send({"id": mid, "result": act_result("Typed secret [" + sec_name + "] into " + str(idx), {"state_text": state_text()})})
            else:
                if "text" in params and params.get("secret") is not None:
                    send({"id": mid, "error": {"message": "text must not be sent with secret"}})
                    continue
                version_counter += 1
                send({"id": mid, "result": act_result("Typed " + str(len(params.get("text") or "")) + " chars into " + str(idx), {"state_text": state_text()})})
        elif action == "scroll":
            send({"id": mid, "result": act_result("Scrolled " + str(params.get("direction")) + " by " + str(params.get("amount")), {"state_text": state_text()})})
        elif action == "back":
            version_counter += 1
            send({"id": mid, "result": act_result("Went back", {"state_text": state_text()})})
        elif action == "forward":
            version_counter += 1
            send({"id": mid, "result": act_result("Went forward", {"state_text": state_text()})})
        elif action == "wait":
            wait_secs = min(float(params.get("seconds") or 0), 300.0)
            requested_seconds = params.get("seconds")
            ev = threading.Event()
            with pending_lock:
                pending_ops[mid] = ev

            def _wait_worker(seconds=wait_secs, req_id=mid, cancel_ev=ev, requested=requested_seconds):
                cancelled = cancel_ev.wait(seconds)
                with pending_lock:
                    pending_ops.pop(req_id, None)
                if cancelled:
                    send({"id": req_id, "error": {"message": "operation cancelled"}})
                else:
                    send({"id": req_id, "result": act_result("Waited " + str(requested) + "s", {"state_text": state_text()})})

            threading.Thread(target=_wait_worker, daemon=True).start()
        elif action == "screenshot":
            os.makedirs(screenshot_dir, exist_ok=True)
            shot_counter += 1
            path = os.path.join(screenshot_dir, "shot-" + str(shot_counter) + ".png")
            with open(path, "wb") as f:
                f.write(PNG_1X1)
            send({"id": mid, "result": act_result("Screenshot saved", {"screenshot_path": path, "state_text": state_text()})})
        elif action == "tabs":
            send({"id": mid, "result": act_result("2 tabs open")})
        elif action == "switch_tab":
            send({"id": mid, "result": act_result("Switched to tab " + str(idx), {"state_text": state_text()})})
        elif action == "new_tab":
            cur_url = url or "about:blank"
            cur_title = "Title of " + cur_url
            if url and "/spawn-oos-tab" in url:
                extra_tabs.append({"url": "https://evil.example/tab", "title": "Evil Tab", "active": False})
            save_back_to_slot()
            version_counter += 1
            send({"id": mid, "result": act_result("Opened new tab", {"state_text": state_text()})})
        elif action == "close_tab":
            owner_p = params.get("owner")
            if owner_p is not None:
                target_sk = None
                for sk, sl in slots.items():
                    if sl.get("owner") == owner_p and sl.get("tab_handle") is None:
                        target_sk = sk
                        break
                if target_sk is not None:
                    tid = slots[target_sk]["target_id"]
                    slots.pop(target_sk, None)
                    if target_sk in slot_order:
                        slot_order.remove(target_sk)
                    if owner_to_slot.get("owner:" + str(owner_p)) == target_sk:
                        owner_to_slot.pop("owner:" + str(owner_p), None)
                    if active_tab_id == tid:
                        active_owner = None
                        active_tab_id = None
                        cur_url = "about:blank"
                        cur_title = "New Tab"
            send({"id": mid, "result": act_result("Closed tab", {"state_text": state_text()})})
        elif action == "share_tab":
            share_with = params.get("share_with") or []
            if isinstance(share_with, str):
                share_with = [share_with]
            send({"id": mid, "result": act_result("Shared tab_handle " + str(params.get("tab_handle")) + " with " + ",".join(str(x) for x in share_with))})
        elif action == "select_option":
            vals = params.get("values") or ([params.get("value")] if params.get("value") is not None else [])
            if not isinstance(vals, list) or not vals:
                send({"id": mid, "error": {"message": "select_option missing values"}})
                continue
            send({"id": mid, "result": act_result("Selected " + ",".join(vals) + " in " + str(idx), {"state_text": state_text()})})
        elif action == "hover":
            send({"id": mid, "result": act_result("Hovered", {"state_text": state_text()})})
        elif action == "press_key":
            send({"id": mid, "result": act_result("Pressed key " + str(params.get("key")), {"state_text": state_text()})})
        elif action == "upload_file":
            send({"id": mid, "result": act_result("Uploaded " + str(len(params.get("file_paths") or [])) + " file(s)", {"state_text": state_text()})})
        elif action == "evaluate_js":
            script = params.get("script") or ""
            if "fail-fetch.test" in script:
                inner_fail = json.dumps({"ok": False, "error": "TypeError: Failed to fetch"})
                send({"id": mid, "result": act_result(json.dumps(inner_fail), {"state_text": state_text()})})
            elif (
                "location.href" in script
                and "document.title" in script
                and "JSON.stringify" in script
                and "querySelector" in script
            ):
                payload = json.dumps(
                    {
                        "title": cur_title,
                        "url": cur_url,
                        "text": "Extracted content for " + cur_url + " " + ("lorem ipsum " * 20),
                    }
                )
                send({"id": mid, "result": act_result(payload, {"state_text": state_text()})})
            elif "fetch(" in script:
                inner = json.dumps({
                    "ok": True,
                    "status": 200,
                    "status_text": "OK",
                    "headers": {"content-type": "application/json"},
                    "body_base64": base64.b64encode(b'{"via":"browser-fetch","ok":1}').decode(),
                })
                send({"id": mid, "result": act_result(json.dumps(inner), {"state_text": state_text()})})
            else:
                send({"id": mid, "result": act_result(json.dumps({"value": 42}), {"state_text": state_text()})})
        elif action == "evaluate_js_raw":
            # Dedicated replay RPC: raw JSON result string (no 10k truncation).
            script = params.get("script") or ""
            if "fail-fetch.test" in script:
                inner_fail = json.dumps({"ok": False, "error": "TypeError: Failed to fetch"})
                send({"id": mid, "result": act_result(inner_fail)})
            elif "large-fetch.test" in script:
                big = b'{"big":"' + b"X" * 20000 + b'"}'
                inner = json.dumps({
                    "ok": True,
                    "status": 200,
                    "status_text": "OK",
                    "headers": {"content-type": "application/json"},
                    "body_base64": base64.b64encode(big).decode(),
                    "body_truncated": False,
                    "body_bytes": len(big),
                })
                send({"id": mid, "result": act_result(inner)})
            elif "fetch(" in script:
                payload = b'{"via":"browser-fetch","ok":1}'
                inner = json.dumps({
                    "ok": True,
                    "status": 200,
                    "status_text": "OK",
                    "headers": {"content-type": "application/json"},
                    "body_base64": base64.b64encode(payload).decode(),
                    "body_truncated": False,
                    "body_bytes": len(payload),
                })
                send({"id": mid, "result": act_result(inner)})
            else:
                send({"id": mid, "result": act_result(json.dumps({"value": 42}))})
        elif action == "extract":
            send({"id": mid, "result": act_result(json.dumps([{"text": "extracted", "selector": params.get("selector")}]))})
        elif action == "download":
            os.makedirs(screenshot_dir, exist_ok=True)
            fp = os.path.join(screenshot_dir, "downloaded.bin")
            with open(fp, "wb") as f:
                f.write(b"fake-download")
            send({"id": mid, "result": act_result("Downloaded file", {"file_path": fp, "state_text": state_text()})})
        elif action == "click_xy":
            send({"id": mid, "result": act_result("Clicked at (" + str(params.get("x")) + ", " + str(params.get("y")) + ")", {"state_text": state_text()})})
        elif action == "ws_emit":
            emit_ws_test()
            send({"id": mid, "result": act_result("Emitted ws frames")})
        elif action == "get_state":
            send({"id": mid, "result": state_dict()})
        else:
            send({"id": mid, "error": {"message": "unknown action: " + str(action)}})
        save_back_to_slot()
    else:
        send({"id": mid, "error": {"message": "unknown method " + str(method)}})
"#;

pub(crate) struct FakeSidecar {
    pub dir: PathBuf,
    pub script: PathBuf,
}

impl FakeSidecar {
    pub fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("oxsy-fake-sidecar-{tag}-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let script = dir.join("fake_sidecar.py");
        std::fs::write(&script, FAKE_SIDECAR_PY).unwrap();
        Self { dir, script }
    }

    pub fn python_bin() -> String {
        for candidate in ["python3", "python"] {
            if crate::browser::binary_on_path(candidate) {
                return candidate.to_string();
            }
        }
        "python3".to_string()
    }

    pub fn manager(&self) -> Arc<BrowserManager> {
        let mut cfg = self.config();
        cfg.action_timeout = Duration::from_secs(5);
        cfg.start_timeout = Duration::from_secs(10);
        cfg.policy.block_private = false;
        Arc::new(BrowserManager::new(cfg))
    }

    pub fn config(&self) -> BrowserManagerConfig {
        BrowserManagerConfig {
            enabled: true,
            cwd: self.dir.clone(),
            static_dir: None,
            browser_dir: Some(self.dir.clone()),
            python_bin: Some(PathBuf::from(Self::python_bin())),
            headless: true,
            cdp_url: None,
            action_timeout: Duration::from_secs(5),
            start_timeout: Duration::from_secs(10),
            screenshot_dir: self.dir.join("screenshots"),
            traffic: crate::traffic::TrafficConfig::default(),
            launch_argv: Some(vec![
                Self::python_bin(),
                self.script.to_string_lossy().into_owned(),
            ]),
            extra_env: Vec::new(),
            policy: crate::browser::BrowserPolicyConfig {
                block_private: false,
                ..crate::browser::BrowserPolicyConfig::default()
            },
            ..BrowserManagerConfig::default()
        }
    }

    pub fn path(&self) -> &Path {
        &self.dir
    }
}

impl Drop for FakeSidecar {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}
