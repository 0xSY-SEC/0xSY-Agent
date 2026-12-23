#!/usr/bin/env python3
"""Real multi-agent per-owner browser Tab isolation E2E (WSL, real Chrome + sidecar).

Main agent (owner="main") navigates to page A and clicks Button A 4 times while a
background subagent (owner=<agent_id>) navigates to page B and clicks Button B 5 times
in the SAME session Chrome. Every click sends fetch('/hit?who=A'|'B') so server-side
hit counts and timestamps are ground truth of which tab/button was clicked.
"""
import argparse
import json
import os
import shutil
import sys
import tempfile
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import mock_e2e_backends as mocks  # noqa: E402
import wave123_e2e_suite as suite  # noqa: E402


PAGE_TEMPLATE = """<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>{label}_INIT</title></head>
<body>
<h1>{label} page</h1>
<button id="btn-{low}" style="display:block;width:220px;height:60px;margin:20px;font-size:20px"
 onclick="window.__c=(window.__c||0)+1;document.title='{label}_HIT_'+window.__c;document.getElementById('out').textContent='{label}_CLICKED_'+window.__c;fetch('/hit?who={label}');">Button {label}</button>
<div id="out" style="font-size:24px;margin:20px">{label}_CLICKED_0</div>
</body></html>"""


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--binary", required=True)
    ap.add_argument("--python", required=True)
    ap.add_argument("--browser-dir", required=True)
    ap.add_argument("--keep-tmp", action="store_true")
    args = ap.parse_args()

    hits = {"A": 0, "B": 0}
    hit_log = []
    lock = threading.Lock()

    class SiteHandler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *a):
            pass

        def do_GET(self):
            ctype = "application/json"
            if self.path.startswith("/page-a"):
                raw = PAGE_TEMPLATE.format(label="A", low="a").encode("utf-8")
                ctype = "text/html; charset=utf-8"
            elif self.path.startswith("/page-b"):
                raw = PAGE_TEMPLATE.format(label="B", low="b").encode("utf-8")
                ctype = "text/html; charset=utf-8"
            elif self.path.startswith("/hit-stats"):
                with lock:
                    raw = json.dumps({"hits": dict(hits), "log": list(hit_log)}).encode()
            elif self.path.startswith("/hit"):
                who = "A" if "who=A" in self.path else ("B" if "who=B" in self.path else "?")
                with lock:
                    hits[who] = hits.get(who, 0) + 1
                    hit_log.append((round(time.time(), 3), who))
                raw = b'{"ok":true}' 
            else:
                raw = b"ok"
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    site_srv = ThreadingHTTPServer(("127.0.0.1", 0), SiteHandler)
    site_port = site_srv.server_address[1]
    threading.Thread(target=site_srv.serve_forever, daemon=True).start()
    page_a = "http://127.0.0.1:%d/page-a" % site_port
    page_b = "http://127.0.0.1:%d/page-b" % site_port

    mocks_srv = mocks.BackendServers()
    mocks_srv.start()

    tmp = tempfile.mkdtemp(prefix="oxsy_iso_e2e_")
    inst = None
    passed = 0
    failed = 0

    def check(name, cond, detail=""):
        nonlocal passed, failed
        if cond:
            passed += 1
            print("[PASS] %s" % name, flush=True)
        else:
            failed += 1
            print("[FAIL] %s - %s" % (name, str(detail)[:900]), flush=True)

    try:
        rules = [
            # Subagent [ISO_SUB]: navigate B, click 5 times, report.
            {"when_user_contains": "[ISO_SUB]", "when_tool_round": 1,
             "tools": [{"name": "browser", "input": {"action": "navigate", "url": page_b}}]},
            *[
                {"when_user_contains": "[ISO_SUB]", "when_tool_round": r,
                 "tools": [{"name": "browser", "input": {"action": "click", "index": "__BTN_INDEX_INT__"}}]}
                for r in range(2, 7)
            ],
            {"when_user_contains": "[ISO_SUB]", "when_tool_round": 7, "text": "SUB_ISO_DONE"},
            # Main [ISO_MAIN]: navigate A, spawn background subagent, click A 4 times concurrently.
            {"when_user_contains": "[ISO_MAIN]", "when_tool_round": 1,
             "tools": [{"name": "browser", "input": {"action": "navigate", "url": page_a}}]},
            {"when_user_contains": "[ISO_MAIN]", "when_tool_round": 2,
             "tools": [{"name": "agent", "input": {
                 "description": "iso click B five times",
                 "prompt": "[ISO_SUB] Navigate to your own page B and click Button B exactly 5 times, then report SUB_ISO_DONE.",
                 "subagent_type": "general-purpose",
                 "run_in_background": True,
             }}]},
            *[
                {"when_user_contains": "[ISO_MAIN]", "when_tool_round": r,
                 "tools": [{"name": "browser", "input": {"action": "click", "index": "__BTN_INDEX_INT__"}}]}
                for r in range(3, 7)
            ],
            {"when_user_contains": "[ISO_MAIN]", "when_tool_round": 7, "text": "MAIN_ISO_FIRST_PASS_DONE"},
            {"when_user_contains": "<task-notification>", "text": "MAIN_ISO_ALL_DONE"},
        ]
        mocks._http("POST", mocks_srv.anthropic_url + "/__rules", {"rules": rules, "default_text": "IDLE_FALLBACK"})

        home = os.path.join(tmp, "home")
        cwd = os.path.join(tmp, "proj")
        os.makedirs(home, exist_ok=True)
        with open(os.path.join(home, "settings.json"), "w") as f:
            json.dump({"browser_headless": True, "browser_block_private": False}, f)

        port = suite.free_port()
        env = {
            "ANTHROPIC_BASE_URL": mocks_srv.anthropic_url,
            "OXSY_BROWSER_PYTHON": args.python,
            "OXSY_BROWSER_DIR": args.browser_dir,
            "OXSY_BROWSER_BLOCK_PRIVATE": "0",
            "OXSY_BROWSER_MAX_TABS": "16",
        }
        inst = suite.WebInstance(args.binary, home, cwd, port, env)
        inst.start()
        base = inst.base
        print("web up at %s" % base, flush=True)

        sid = suite.make_session(base)
        sse = suite.SseListener(base, sid)
        time.sleep(0.4)
        try:
            t_start = time.time()
            suite.run_chat(inst, sid, "[ISO_MAIN] coordinate browser test")

            # Main only emits MAIN_ISO_ALL_DONE on its auto-continue run AFTER subagent's
            # completed <task-notification> is delivered -> single clean completion signal.
            deadline = time.time() + 150
            atexts = []
            while time.time() < deadline:
                atexts = suite.assistant_texts(suite.find_messages(suite.jget(base, "/api/sessions/%s" % sid)))
                if any("MAIN_ISO_ALL_DONE" in a for a in atexts):
                    break
                time.sleep(0.4)
            elapsed = round(time.time() - t_start, 1)
            check("iso_main_finished_with_all_done", any("MAIN_ISO_ALL_DONE" in a for a in atexts),
                  "elapsed=%ss atexts=%s" % (elapsed, atexts[-3:]))

            time.sleep(1.5)
            hs = json.loads(urllib.request.urlopen("http://127.0.0.1:%d/hit-stats" % site_port, timeout=5).read())
            log = hs["log"]
            a_times = sorted(t for t, w in log if w == "A")
            b_times = sorted(t for t, w in log if w == "B")
            print("elapsed=%ss hit_counts=%s" % (elapsed, hs["hits"]), flush=True)
            print("A times=%s\nB times=%s" % (a_times, b_times), flush=True)

            check("iso_main_clicked_A_exactly_4_times", hs["hits"].get("A") == 4, "hits=%s" % hs["hits"])
            check("iso_sub_clicked_B_exactly_5_times", hs["hits"].get("B") == 5, "hits=%s" % hs["hits"])
            overlapped = bool(a_times and b_times) and (min(a_times) < max(b_times) and min(b_times) < max(a_times))
            check("iso_clicks_interleaved_in_time", overlapped, "A=%s B=%s" % (a_times, b_times))

            # Verify completed notification for subagent in main history.
            msgs = suite.find_messages(suite.jget(base, "/api/sessions/%s" % sid))
            raw_txt = json.dumps(msgs, ensure_ascii=False)
            check("iso_subagent_completed_notification_delivered",
                  "<task-notification>" in raw_txt and "<status>completed</status>" in raw_txt and "SUB_ISO_DONE" in raw_txt,
                  raw_txt[-500:])

            # Traffic owner attribution & API filter.
            t_main = suite.jget(base, "/api/traffic?owner=main&limit=200")
            m_entries = t_main.get("entries") if isinstance(t_main, dict) else t_main
            m_urls = [e.get("url", "") for e in (m_entries or [])]
            check("traffic_owner_main_has_A_and_no_B",
                  any("/hit?who=A" in u for u in m_urls) and not any("/hit?who=B" in u or "/page-b" in u for u in m_urls),
                  "main owner entries=%d" % len(m_urls))

            t_all = suite.jget(base, "/api/traffic?limit=300")
            all_entries = t_all.get("entries") if isinstance(t_all, dict) else t_all
            non_main_owners = sorted({e.get("owner") for e in (all_entries or []) if e.get("owner") and e.get("owner") != "main"})
            b_hit_owners = sorted({e.get("owner") for e in (all_entries or []) if "/hit?who=B" in (e.get("url") or "")})
            a_hit_owners = sorted({e.get("owner") for e in (all_entries or []) if "/hit?who=A" in (e.get("url") or "")})
            print("owners: non_main=%s A_hits=%s B_hits=%s" % (non_main_owners, a_hit_owners, b_hit_owners), flush=True)
            check("traffic_owner_subagent_distinct_from_main",
                  len(non_main_owners) >= 1 and a_hit_owners == ["main"] and len(b_hit_owners) >= 1 and "main" not in b_hit_owners,
                  "A=%s B=%s non_main=%s" % (a_hit_owners, b_hit_owners, non_main_owners))

            a_tabs = {e.get("tab_id") for e in (all_entries or []) if "/hit?who=A" in (e.get("url") or "") and e.get("tab_id")}
            b_tabs = {e.get("tab_id") for e in (all_entries or []) if "/hit?who=B" in (e.get("url") or "") and e.get("tab_id")}
            check("iso_A_and_B_on_distinct_tab_ids_in_same_chrome",
                  len(a_tabs) == 1 and len(b_tabs) == 1 and not (a_tabs & b_tabs),
                  "a_tabs=%s b_tabs=%s" % (a_tabs, b_tabs))

            st_br, _, br_raw = suite.http(base, "GET", "/api/browser/status")
            bstat = json.loads(br_raw.decode("utf-8")) if st_br == 200 else {}
            insts = bstat.get("instances") or []
            check("iso_single_shared_browser_pool_instance_for_session", bstat.get("running") is True and len(insts) <= 2, str(bstat)[:400])
        finally:
            sse.close()
            inst.stop()
            inst = None

        print("\nTAB ISO SUMMARY: %d passed, %d failed" % (passed, failed), flush=True)
        return 0 if failed == 0 else 1
    finally:
        if inst is not None:
            inst.stop()
        mocks_srv.stop()
        site_srv.shutdown()
        site_srv.server_close()
        if args.keep_tmp:
            print("kept tmp:", tmp, flush=True)
        else:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
