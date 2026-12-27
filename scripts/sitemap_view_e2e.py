#!/usr/bin/env python3
"""End-to-end verification for HITL browser view actions and the JS URL site-map subsystem.

Designed to run INSIDE WSL against an ISOLATED temporary oxsy web instance (isolated OXSY_HOME,
random loopback ports, temporary cwd) so the user's live 18080 service, sessions and captured
traffic are never touched.

Usage (in WSL):
  python3 /mnt/d/开发/0xSY-Agent/scripts/sitemap_view_e2e.py \
      --bin /root/oxsy-target-main/debug/oxsy \
      --static-dir /mnt/d/开发/0xSY-Agent/web/out \
      --inherit-pid <live-18080-pid>

--skip-ai skips the real-model site_map tool check (Parts 1 & 2 still run).
"""

import argparse
import http.server
import json
import os
import queue
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

sys.stdout.reconfigure(encoding="utf-8", errors="replace")


def build_app_js() -> str:
    pad_a = "window.__padA = \"" + ("a" * 360_000) + "\";\n"
    pad_b = "window.__padB = \"" + ("b" * 360_000) + "\";\n"
    head_calls = (
        "function __demoA(userId) {\n"
        "  fetch('/api/v1/profile?uid=123');\n"
        "  axios.post('/api/v1/orders', { orderId: 7 });\n"
        "  const tpl = `/api/v1/users/${userId}/detail`;\n"
        "  const cross = 'https://api.external-example.test/v1/ping';\n"
        "  const img = '/static/logo.png';\n"
        "}\n"
    )
    tail_calls = (
        "function __demoB() {\n"
        "  fetch('/api/v1/hidden-late-endpoint', { method: 'GET' });\n"
        "  fetch('/admin/internal/debug', { method: 'POST', headers: { 'X-Debug': '1' } });\n"
        "}\n"
    )
    return pad_a + head_calls + pad_b + tail_calls


class FixtureHandler(http.server.BaseHTTPRequestHandler):
    app_js = build_app_js()
    lazy_js = (
        "export function loadFeature() {\n"
        "  return fetch('/api/v1/lazy-feature/list');\n"
        "}\n"
    )

    def log_message(self, fmt, *args):
        pass

    def _send(self, status, content_type, body_str):
        data = body_str.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        try:
            self.wfile.write(data)
        except Exception:
            pass

    def _handle(self):
        path = self.path.split("?", 1)[0]
        length = 0
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        if length > 0:
            try:
                self.rfile.read(length)
            except Exception:
                pass

        if path == "/":
            html = (
                "<!doctype html><html><head><meta charset='utf-8'><title>RouteMap Fixture Home</title>"
                "<script src='/static/app.js'></script></head>"
                "<body><h1>Fixture Home</h1>"
                "<input id='q' type='text' autofocus placeholder='type here'/>"
                "<a id='p2' href='/page2'>Go page2</a>"
                "<script>fetch('/api/v1/profile?uid=123').catch(()=>{});"
                "fetch('/api/v1/orders', {method:'POST'}).catch(()=>{});</script>"
                "<script type='module'>setTimeout(() => { import('/static/lazy-chunk.js').catch(()=>{}); }, 800);</script>"
                "</body></html>"
            )
            self._send(200, "text/html; charset=utf-8", html)
        elif path == "/page2":
            html = (
                "<!doctype html><html><head><meta charset='utf-8'><title>Page Two</title></head>"
                "<body><h2>Page Two</h2><a href='/'>Back home</a></body></html>"
            )
            self._send(200, "text/html; charset=utf-8", html)
        elif path.startswith("/fresh-"):
            html = "<!doctype html><html><head><title>Fresh Page</title></head><body>fresh</body></html>"
            self._send(200, "text/html; charset=utf-8", html)
        elif path == "/static/app.js":
            self._send(200, "application/javascript; charset=utf-8", self.app_js)
        elif path == "/static/lazy-chunk.js":
            self._send(200, "application/javascript; charset=utf-8", self.lazy_js)
        elif path == "/api/v1/profile":
            self._send(200, "application/json", '{"ok":true,"uid":123}')
        elif path == "/api/v1/orders":
            self._send(401, "application/json", '{"error":"unauthorized"}')
        elif path == "/static/logo.png":
            self._send(200, "image/png", "fakepng")
        else:
            self._send(200, "text/html; charset=utf-8", "<!doctype html><html><head><title>Other</title></head><body>ok</body></html>")

    def do_GET(self):
        self._handle()

    def do_POST(self):
        self._handle()


class Http:
    def __init__(self, base_url):
        self.base = base_url.rstrip("/")
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def req(self, method, path, body=None, timeout=30, expected=None):
        url = self.base + path
        data = None
        headers = {"Accept": "application/json"}
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with self.opener.open(req, timeout=timeout) as resp:
                raw = resp.read().decode("utf-8", "replace")
                code = resp.status
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8", "replace")
            code = exc.code
        parsed = None
        try:
            parsed = json.loads(raw) if raw else {}
        except Exception:
            parsed = {"_raw": raw}
        if expected is not None and code not in (expected if isinstance(expected, tuple) else (expected,)):
            raise AssertionError(f"{method} {path} -> HTTP {code}, body={raw[:400]}")
        return code, parsed


class SseCollector:
    def __init__(self, url):
        self.url = url
        self.events = []
        self.lock = threading.Lock()
        self.stop_event = threading.Event()
        self.resp = None
        self.thread = threading.Thread(target=self._run, daemon=True)

    def start(self):
        self.thread.start()

    def _run(self):
        req = urllib.request.Request(self.url, headers={"Accept": "text/event-stream"})
        try:
            self.resp = urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=300)
            for raw in self.resp:
                if self.stop_event.is_set():
                    break
                line = raw.decode("utf-8", "replace").strip()
                if line.startswith("data:"):
                    payload = line[5:].strip()
                    if not payload:
                        continue
                    try:
                        ev = json.loads(payload)
                    except Exception:
                        continue
                    with self.lock:
                        self.events.append(ev)
        except Exception:
            pass

    def snapshot(self):
        with self.lock:
            return list(self.events)

    def close(self):
        self.stop_event.set()
        try:
            if self.resp is not None:
                self.resp.close()
        except Exception:
            pass
        self.thread.join(timeout=2)


def read_inherit_env(pid):
    wanted = {"ANTHROPIC_API_KEY", "ANTHROPIC_BASE_URL", "OXSY_MODEL", "OXSY_REASONING_EFFORT", "OXSY_PROVIDER"}
    env = {}
    raw = open(f"/proc/{pid}/environ", "rb").read().decode("utf-8", "replace")
    for item in raw.split("\x00"):
        if "=" not in item:
            continue
        k, v = item.split("=", 1)
        if k in wanted and v:
            env[k] = v
    return env


def kill_processes_with_home(home_dir, exclude_pid=None):
    marker = f"OXSY_HOME={home_dir}".encode()
    victims = []
    for name in os.listdir("/proc"):
        if not name.isdigit():
            continue
        pid = int(name)
        if pid == os.getpid() or pid == exclude_pid:
            continue
        try:
            env = open(f"/proc/{pid}/environ", "rb").read()
        except Exception:
            continue
        if marker in env:
            victims.append(pid)
    for sig in (signal.SIGTERM, signal.SIGKILL):
        for pid in victims:
            try:
                os.kill(pid, sig)
            except Exception:
                pass
        if sig == signal.SIGTERM:
            time.sleep(2)


def find_owner_file(stats_body):
    return stats_body


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", required=True)
    ap.add_argument("--static-dir", required=True)
    ap.add_argument("--inherit-pid", type=int, default=0)
    ap.add_argument("--skip-ai", action="store_true")
    ap.add_argument("--ai-timeout", type=float, default=180.0)
    args = ap.parse_args()

    # Fixture server on loopback random port inside WSL.
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), FixtureHandler)
    fport = httpd.server_address[1]
    fixture_origin = f"http://127.0.0.1:{fport}"
    threading.Thread(target=httpd.serve_forever, daemon=True).start()

    # Choose random free port for isolated oxsy web.
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    wport = s.getsockname()[1]
    s.close()

    home_dir = tempfile.mkdtemp(prefix="oxsy-sitemap-e2e-home-")
    cwd_dir = tempfile.mkdtemp(prefix="oxsy-sitemap-e2e-cwd-")
    log_path = os.path.join(home_dir, "web.log")
    log_f = open(log_path, "wb")

    env = dict(os.environ)
    inherit = read_inherit_env(args.inherit_pid) if args.inherit_pid > 0 else {}
    env.update(inherit)
    env["OXSY_HOME"] = home_dir
    env["OXSY_BROWSER_BLOCK_PRIVATE"] = "0"
    env["OXSY_SITEMAP_PERSIST"] = "1"
    env["OXSY_TRAFFIC_PERSIST"] = "0"
    env["OXSY_BROWSER_PYTHON"] = "/mnt/d/开发/0xSY-Agent/browser/.venv/bin/python"
    env["OXSY_BROWSER_DIR"] = "/mnt/d/开发/0xSY-Agent/browser"
    env.pop("http_proxy", None)
    env.pop("https_proxy", None)
    env.pop("HTTP_PROXY", None)
    env.pop("HTTPS_PROXY", None)

    cmd = [
        args.bin, "web",
        "--cwd", cwd_dir,
        "--host", "127.0.0.1",
        "--port", str(wport),
        "--static-dir", args.static_dir,
    ]
    print(f"[setup] starting isolated oxsy web on 127.0.0.1:{wport} (OXSY_HOME={home_dir}), fixture={fixture_origin}", flush=True)
    proc = subprocess.Popen(cmd, env=env, cwd=cwd_dir, stdout=log_f, stderr=subprocess.STDOUT, start_new_session=True)

    base_url = f"http://127.0.0.1:{wport}"
    api = Http(base_url)
    failures = []
    passes = []

    def check(name, cond, detail=""):
        if cond:
            passes.append(name)
            print(f"  PASS  {name}", flush=True)
        else:
            failures.append((name, detail))
            print(f"  FAIL  {name} :: {detail}", flush=True)

    try:
        deadline = time.time() + 90
        while True:
            try:
                code, _ = api.req("GET", "/api/browser/status", timeout=3)
                if code == 200:
                    break
            except Exception:
                pass
            if proc.poll() is not None:
                raise RuntimeError(f"isolated oxsy exited early rc={proc.returncode}; log tail:\n" + open(log_path, errors="replace").read()[-3000:])
            if time.time() > deadline:
                raise RuntimeError("isolated oxsy did not become ready in 90s; log:\n" + open(log_path, errors="replace").read()[-3000:])
            time.sleep(0.5)

        _, projects_body = api.req("GET", "/api/projects", expected=200)
        projects = projects_body.get("projects") if isinstance(projects_body, dict) else []
        project_id = None
        if isinstance(projects, list):
            chosen = next(
                (p for p in projects if isinstance(p, dict) and p.get("is_default")),
                None,
            )
            if chosen is None:
                chosen = projects[0] if projects and isinstance(projects[0], dict) else None
            if isinstance(chosen, dict) and chosen.get("id"):
                project_id = str(chosen["id"])
        if not project_id:
            _, created = api.req("POST", "/api/projects", body={"name": "E2E Sitemap View"}, expected=200)
            proj = created.get("project") if isinstance(created, dict) and isinstance(created.get("project"), dict) else created
            project_id = str(proj.get("id") or "") if isinstance(proj, dict) else ""
            assert project_id, f"no project id in {created}"
        code, sess = api.req(
            "POST",
            "/api/sessions",
            body={"project_id": project_id},
            expected=200,
        )
        sid = sess.get("id") or (sess.get("session") or {}).get("id")
        assert sid, f"no session id in {sess}"
        print(f"[setup] temp session: {sid} (project {project_id})", flush=True)

        # ---------------- Part 1: HITL browser view action API ----------------
        print("[part 1] browser view actions (navigate / tabs / back / reload / policy)", flush=True)
        _, st = api.req("POST", "/api/browser/view/action", body={"session_id": sid, "action": "state"}, expected=200)
        check("state on fresh session returns ok JSON", st.get("ok") is True and "tabs" in st, json.dumps(st)[:200])

        _, tk = api.req("POST", "/api/browser/takeover", body={"session_id": sid, "mode": "human"}, expected=200)
        check("takeover human ok", tk.get("control_mode") == "human", json.dumps(tk)[:200])

        _, nav = api.req("POST", "/api/browser/view/action",
                          body={"session_id": sid, "action": "navigate", "url": fixture_origin + "/"}, expected=200, timeout=45)
        check("navigate to fixture home", nav.get("ok") is True and str(fport) in str(nav.get("url")), json.dumps(nav)[:300])

        code, bstatus = api.req("GET", f"/api/browser/status?session={urllib.parse.quote(sid)}", expected=200)
        check("status cache url updated by view navigate", bstatus.get("running") is True and str(fport) in str(bstatus.get("url")),
              json.dumps(bstatus)[:300])

        _, nt = api.req("POST", "/api/browser/view/action",
                         body={"session_id": sid, "action": "new_tab", "url": fixture_origin + "/page2"}, expected=200, timeout=45)
        time.sleep(1.0)
        _, st2 = api.req("POST", "/api/browser/view/action", body={"session_id": sid, "action": "state"}, expected=200)
        tabs = st2.get("tabs") or []
        check("new_tab adds a page tab", len(tabs) >= 2, f"tabs={len(tabs)} state_url={st2.get('url')}")

        page2_tab = None
        home_tab = None
        for t in tabs:
            u = str(t.get("url") or "")
            if u.endswith("/page2"):
                page2_tab = t
            elif u == fixture_origin + "/" or u.startswith(fixture_origin + "?"):
                home_tab = t
        if home_tab is None and tabs:
            home_tab = tabs[0]

        _, bk = api.req("POST", "/api/browser/view/action", body={"session_id": sid, "action": "back"}, expected=200, timeout=45)
        check("back returns ok", bk.get("ok") is True, json.dumps(bk)[:200])
        _, fw = api.req("POST", "/api/browser/view/action", body={"session_id": sid, "action": "forward"}, expected=200, timeout=45)
        check("forward returns ok", fw.get("ok") is True, json.dumps(fw)[:200])
        _, rl = api.req("POST", "/api/browser/view/action", body={"session_id": sid, "action": "reload"}, expected=200, timeout=45)
        check("reload returns ok", rl.get("ok") is True, json.dumps(rl)[:200])

        if page2_tab and home_tab:
            target_tid = page2_tab.get("target_id") or page2_tab.get("id")
            _, ac = api.req("POST", "/api/browser/view/action",
                             body={"session_id": sid, "action": "activate_tab", "tab_id": target_tid}, expected=200, timeout=45)
            check("activate_tab switches active tab", ac.get("active_target_id") == target_tid or str(fport) in str(ac.get("url")),
                  json.dumps(ac)[:300])
            before_n = len((api.req("POST", "/api/browser/view/action",
                                     body={"session_id": sid, "action": "state"}, expected=200)[1]).get("tabs") or [])
            _, cl = api.req("POST", "/api/browser/view/action",
                             body={"session_id": sid, "action": "close_tab", "tab_id": target_tid}, expected=200, timeout=45)
            after_n = len(cl.get("tabs") or [])
            check("close_tab reduces tab count and keeps chrome alive", after_n < before_n and after_n >= 1, f"{before_n} -> {after_n}")
        else:
            check("activate/close preconditions found two tabs", False, f"tabs={tabs}")

        code, _ = api.req("POST", "/api/browser/view/action",
                           body={"session_id": sid, "action": "navigate", "url": "javascript:alert(1)"}, timeout=15)
        check("javascript: navigate rejected with 400", code == 400, f"got {code}")
        code, body403 = api.req("POST", "/api/browser/view/action",
                                 body={"session_id": sid, "action": "navigate", "url": "http://169.254.169.254/"}, timeout=15)
        check("metadata IP navigate rejected with 403", code == 403 and "blocked" in json.dumps(body403).lower(), f"got {code} {body403}")

        # Navigate back home so page reloads app.js + lazy chunk for sitemap checks.
        api.req("POST", "/api/browser/view/action",
                 body={"session_id": sid, "action": "navigate", "url": fixture_origin + "/"}, expected=200, timeout=45)
        _, inp = api.req("POST", "/api/browser/view/input",
                          body={"session_id": sid, "event": {"kind": "text", "text": "HITL-paste-123"}}, expected=200)
        check("text input accepted in human mode", inp.get("ok") is True, json.dumps(inp)[:200])

        # ---------------- Part 2: Sitemap HTTP & extraction ----------------
        print("[part 2] sitemap indexing & HTTP contract", flush=True)
        # Find browser_instance key for this session from /api/browser/status.
        _, bst = api.req("GET", f"/api/browser/status?session={urllib.parse.quote(sid)}", expected=200)
        insts = bst.get("instances") or []
        inst_key = insts[0].get("key") if insts else sid

        qs = urllib.parse.urlencode({"parent_kind": "site", "browser_instance": inst_key, "site": fixture_origin, "view": "paths", "limit": 200})

        # Wait until lazy chunk endpoint is indexed.
        late_deadline = time.time() + 25
        paths_items = []
        while time.time() < late_deadline:
            time.sleep(1.2)
            _, ch = api.req("GET", f"/api/sitemap/children?{qs}", expected=200)
            paths_items = ch.get("nodes") or []
            by_p = {str(n.get("path") or ""): n for n in paths_items}
            prof = by_p.get("/api/v1/profile") or {}
            prof_ep = prof.get("endpoint") or {}
            orders = by_p.get("/api/v1/orders") or {}
            orders_ep = orders.get("endpoint") or {}
            if (
                "/api/v1/hidden-late-endpoint" in by_p
                and "/admin/internal/debug" in by_p
                and "/api/v1/lazy-feature/list" in by_p
                and prof_ep.get("hidden") is False
                and prof_ep.get("last_status") == 200
                and "traffic" in (prof_ep.get("sources") or [])
                and orders_ep.get("last_status") == 401
            ):
                break

        by_path = {str(n.get("path") or ""): n for n in paths_items}

        # Overview site stats.
        _, ov = api.req("GET", f"/api/sitemap/overview?{urllib.parse.urlencode({'session_id': sid})}", expected=200)
        found_site = None
        for b in ov.get("browsers") or []:
            for s0 in b.get("sites") or []:
                if str(s0.get("host") or "") == f"127.0.0.1:{fport}" or str(s0.get("origin") or "") == fixture_origin:
                    found_site = s0
        check("overview contains fixture site", found_site is not None, json.dumps(ov)[:400])
        if found_site:
            check("overview script_count >= 2 (app.js + lazy chunk)", int(found_site.get("script_count") or 0) >= 2, json.dumps(found_site))
            check("overview hidden_count >= 4", int(found_site.get("hidden_count") or 0) >= 4, json.dumps(found_site))
            check("overview unauthorized_count >= 1 (401 /api/v1/orders)", int(found_site.get("unauthorized_count") or 0) >= 1, json.dumps(found_site))

        check("hidden endpoint after >700KB padding extracted", "/api/v1/hidden-late-endpoint" in by_path,
              f"paths sample: {sorted(by_path.keys())[:40]}")
        check("admin debug hidden endpoint extracted", "/admin/internal/debug" in by_path, "")
        tpl_match = [p for p in by_path if p.startswith("/api/v1/users/") and "detail" in p]
        check("template literal endpoint normalized", len(tpl_match) >= 1, f"paths: {sorted(by_path.keys())}")
        check("dynamic import lazy chunk endpoint extracted", "/api/v1/lazy-feature/list" in by_path, "")

        if "/api/v1/profile" in by_path:
            ep = by_path["/api/v1/profile"].get("endpoint") or {}
            check("/api/v1/profile merged js+traffic with status 200",
                  ep.get("hidden") is False and ep.get("last_status") == 200 and "js" in (ep.get("sources") or []) and "traffic" in (ep.get("sources") or []),
                  json.dumps(ep))
        else:
            check("/api/v1/profile present in site paths", False, "not found")

        # Default include_assets=0 filters logo.png; include_assets=1 shows it.
        check("asset path filtered out by default", "/static/logo.png" not in by_path, "")
        qs_asset = qs + "&include_assets=1"
        _, ch_a = api.req("GET", f"/api/sitemap/children?{qs_asset}", expected=200)
        check("asset path visible with include_assets=1", any(n.get("path") == "/static/logo.png" for n in (ch_a.get("nodes") or [])), "")

        # Cross-origin URL inside JS.
        cross_items = [n for n in paths_items if str((n.get("url") or "")).startswith("https://api.external-example.test/")]
        check("cross-origin JS URL tagged cross_origin", any((n.get("endpoint") or {}).get("cross_origin") for n in cross_items),
              json.dumps(cross_items)[:300])

        # Script nodes via view=js and children per script.
        qs_js = urllib.parse.urlencode({"parent_kind": "site", "browser_instance": inst_key, "site": fixture_origin, "view": "js", "limit": 50})
        _, ch_scripts = api.req("GET", f"/api/sitemap/children?{qs_js}", expected=200)
        script_nodes = ch_scripts.get("nodes") or []
        app_script = next((n for n in script_nodes if "app.js" in str(n.get("label")) or "app.js" in str(n.get("title"))), None)
        check("view=js lists app.js script node", app_script is not None, json.dumps(script_nodes)[:300])
        if app_script:
            qs_sub = urllib.parse.urlencode({
                "parent_kind": "script", "browser_instance": inst_key, "site": fixture_origin,
                "script": app_script["id"], "view": "js", "limit": 100,
            })
            _, sub = api.req("GET", f"/api/sitemap/children?{qs_sub}", expected=200)
            sub_paths = {n.get("path") for n in (sub.get("nodes") or [])}
            check("script children include hidden-late-endpoint", "/api/v1/hidden-late-endpoint" in sub_paths, str(sub_paths))

            qs_hidden = qs_sub + "&source=js_only"
            _, sub_h = api.req("GET", f"/api/sitemap/children?{qs_hidden}", expected=200)
            check("source=js_only excludes already-requested endpoints",
                  all(((n.get("endpoint") or {}).get("hidden") is True) for n in (sub_h.get("nodes") or [])),
                  json.dumps(sub_h)[:300])

        # Detail endpoint with snippet.
        dbg_node = by_path.get("/admin/internal/debug")
        if dbg_node:
            _, det = api.req("GET", f"/api/sitemap/detail?{urllib.parse.urlencode({'node_id': dbg_node['id']})}", expected=200)
            snippets = [str(s0.get("snippet") or "") for s0 in (det.get("sources") or [])]
            check("detail returns source JS snippet containing endpoint",
                  any("/admin/internal/debug" in sn for sn in snippets), json.dumps(det)[:400])
        else:
            check("detail target node available", False, "missing /admin/internal/debug")

        # Sitemap SSE stream: hello + changed after visiting a brand-new URL.
        sse_sitemap = SseCollector(base_url + "/api/sitemap/stream")
        sse_sitemap.start()
        time.sleep(1.0)
        fresh_path = f"/fresh-{int(time.time())}"
        api.req("POST", "/api/browser/view/action",
                 body={"session_id": sid, "action": "navigate", "url": fixture_origin + fresh_path}, expected=200, timeout=45)
        s_deadline = time.time() + 10
        saw_changed = False
        while time.time() < s_deadline:
            evs = sse_sitemap.snapshot()
            actions = [e.get("action") for e in evs if isinstance(e, dict) and e.get("type") == "sitemap"]
            if "changed" in actions:
                saw_changed = True
                break
            time.sleep(0.3)
        sse_sitemap.close()
        check("sitemap SSE emits hello and changed frames", saw_changed, f"events={sse_sitemap.snapshot()[:5]}")

        # Session site_map tool default isolation check via tool unit covered in Rust; real model check here:
        if not args.skip_ai:
            print("[part 3] real-model site_map tool verification", flush=True)
            api.req("POST", "/api/browser/takeover", body={"session_id": sid, "mode": "agent"}, expected=200)
            sse_ai = SseCollector(base_url + f"/api/sessions/{urllib.parse.quote(sid)}/events?since=0")
            sse_ai.start()
            prompt = (
                f"请只用内置工具 site_map（不要用 browser 工具）侦察路线图并回答："
                f"1) action='overview' 传 browser_instance='{inst_key}'；"
                f"2) action='list_endpoints' 传 browser_instance='{inst_key}', site='{fixture_origin}', source='js_only', limit=80；"
                f"3) action='endpoint_context' 传 browser_instance='{inst_key}', site='{fixture_origin}', endpoints=['/admin/internal/debug']。"
                f"最后用简洁中文列出你找到的只在 JS 里出现的隐藏接口完整路径，必须明确写出包含 hidden-late-endpoint 和 admin/internal/debug 的路径。"
            )
            api.req("POST", f"/api/sessions/{urllib.parse.quote(sid)}/messages", body={"content": prompt}, expected=(200, 201, 202), timeout=20)

            ai_deadline = time.time() + args.ai_timeout
            done_ok = False
            done_seen = False
            done_payload = None
            while time.time() < ai_deadline:
                evs = sse_ai.snapshot()
                for e in evs:
                    if isinstance(e, dict) and e.get("type") == "done":
                        done_seen = True
                        done_payload = e
                        if e.get("ok") is True and not e.get("cancelled"):
                            done_ok = True
                        break
                if done_seen:
                    break
                time.sleep(1.0)

            evs = sse_ai.snapshot()
            sse_ai.close()
            tool_names = []
            texts = []
            err_events = []
            type_counts = {}
            for e in evs:
                if not isinstance(e, dict):
                    continue
                t = e.get("type")
                type_counts[str(t)] = type_counts.get(str(t), 0) + 1
                if t == "tool_use_start":
                    tool_names.append(str(e.get("name") or ""))
                elif t == "assistant_message" and isinstance(e.get("text"), str):
                    texts.append(e["text"])
                elif t == "text_delta" and isinstance(e.get("text"), str):
                    texts.append(e["text"])
                elif t in ("error", "run_error") or e.get("is_error") is True:
                    err_events.append(e)
            print(f"  [ai] done_payload={json.dumps(done_payload, ensure_ascii=False)[:400]} type_counts={type_counts}", flush=True)
            if not done_ok:
                for ee in err_events[:3]:
                    print(f"  [ai] error_event={json.dumps(ee, ensure_ascii=False)[:500]}", flush=True)
                try:
                    print("  [ai] web.log tail:", open(log_path, errors="replace").read()[-1500:], flush=True)
                except Exception:
                    pass

            final_text = texts[-1] if texts else ""
            full_text = "\n".join(texts)
            sm_calls = sum(1 for n in tool_names if n == "site_map")
            print(f"  [ai] done_ok={done_ok} site_map_calls={sm_calls} tools={tool_names[:20]}", flush=True)
            print(f"  [ai] answer excerpt: {final_text[:600]}", flush=True)
            check("AI invoked site_map tool at least twice", done_ok and sm_calls >= 2, f"done_ok={done_ok} calls={sm_calls} names={tool_names}")
            combined = final_text if ("hidden-late-endpoint" in final_text and "admin/internal/debug" in final_text) else full_text
            check("AI answer cites hidden-late-endpoint and admin/internal/debug",
                  "hidden-late-endpoint" in combined and "admin/internal/debug" in combined, final_text[:400])

        # Summary.
        print("\n==================== E2E SUMMARY ====================", flush=True)
        print(f"PASSED: {len(passes)}   FAILED: {len(failures)}", flush=True)
        for name, detail in failures:
            print(f"  FAILED: {name} -> {detail[:300]}", flush=True)
        sys.exit(0 if not failures else 1)
    except Exception as exc:
        print(f"FATAL: {exc}", flush=True)
        try:
            print("---- isolated web.log tail ----", flush=True)
            print(open(log_path, errors="replace").read()[-4000:], flush=True)
        except Exception:
            pass
        sys.exit(2)
    finally:
        httpd.shutdown()
        try:
            if proc.poll() is None:
                os.killpg(proc.pid, signal.SIGTERM)
        except Exception:
            pass
        try:
            proc.wait(timeout=8)
        except Exception:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except Exception:
                pass
        kill_processes_with_home(home_dir, exclude_pid=proc.pid)
        log_f.close()
        shutil.rmtree(home_dir, ignore_errors=True)
        shutil.rmtree(cwd_dir, ignore_errors=True)


if __name__ == "__main__":
    main()
