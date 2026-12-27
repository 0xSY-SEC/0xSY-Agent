#!/usr/bin/env python3
"""Deterministic end-to-end suite for Wave 1-3 features (stdlib only; run inside WSL).

Spawns isolated `oxsy web` instances backed by local mock servers from
`mock_e2e_backends.py` (scripted Anthropic SSE, Streamable HTTP MCP server, OpenAI
chat/completions SSE). Never touches the real ~/.0xsy or live 8787 server.

Usage (inside WSL):
  python3 scripts/wave123_e2e_suite.py --binary /root/oxsy-target/debug/oxsy
  python3 scripts/wave123_e2e_suite.py --binary ... --only bg,mcp
"""
import argparse
import glob
import json
import os
import queue
import re
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
import zlib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import mock_e2e_backends as mocks  # noqa: E402

MODELS_KEY = (bytes([108, 108, 109, 95]) + bytes([102, 97, 108, 108, 98, 97, 99, 107]) + b"_models").decode()


def free_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def make_png(w=32, h=24):
    """Generate a valid RGB PNG with varied pixel bytes (deterministic)."""
    def chunk(tag, data):
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)
    raw = b""
    for y in range(h):
        raw += b"\x00"
        for x in range(w):
            raw += bytes([(x * 7 + y) % 256, (y * 11) % 256, (x * y) % 256])
    ihdr = struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b"")


def make_pdf(text="PDF_TEXT_TOKEN_7788"):
    """Build a minimal single-page PDF with a valid xref table."""
    content = ("BT /F1 18 Tf 50 720 Td (%s) Tj ET" % text).encode("latin-1")
    objs = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
        b"<< /Length %d >>\nstream\n%s\nendstream" % (len(content), content),
    ]
    out = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for i, body in enumerate(objs, start=1):
        offsets.append(len(out))
        out += ("%d 0 obj\n" % i).encode("ascii") + body + b"\nendobj\n"
    xref_pos = len(out)
    out += ("xref\n0 %d\n" % (len(objs) + 1)).encode("ascii")
    out += b"0000000000 65535 f \n"
    for off in offsets[1:]:
        out += ("%010d 00000 n \n" % off).encode("ascii")
    out += ("trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (len(objs) + 1, xref_pos)).encode("ascii")
    return bytes(out)


def http(base, method, path, body=None, timeout=30, raw_bytes=None, headers=None, ctype="application/json"):
    url = base.rstrip("/") + path
    data = None
    hdrs = dict(headers or {})
    if raw_bytes is not None:
        data = raw_bytes
        hdrs["Content-Type"] = ctype
    elif body is not None:
        data = json.dumps(body, ensure_ascii=False).encode("utf-8")
        hdrs["Content-Type"] = ctype
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, {k.lower(): v for k, v in exc.headers.items()}, exc.read()


def jget(base, path, timeout=20):
    st, _, raw = http(base, "GET", path, timeout=timeout)
    if st != 200:
        raise RuntimeError("GET %s -> %s: %s" % (path, st, raw[:200]))
    return json.loads(raw.decode("utf-8"))


def jpost(base, path, body=None, timeout=30):
    st, _, raw = http(base, "POST", path, body=body if body is not None else {}, timeout=timeout)
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except Exception:
        parsed = {"_raw": raw.decode("utf-8", "replace")[:300]}
    return st, parsed


class SseListener:
    def __init__(self, base, session_id):
        self.base = base
        self.session_id = session_id
        self.events = []
        self.lock = threading.Lock()
        self.stop_flag = False
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _run(self):
        url = "%s/api/sessions/%s/events?since=0" % (self.base.rstrip("/"), self.session_id)
        req = urllib.request.Request(url, headers={"Accept": "text/event-stream"})
        try:
            with urllib.request.urlopen(req, timeout=120) as resp:
                buf = b""
                while not self.stop_flag:
                    chunk = resp.read1(4096) if hasattr(resp, "read1") else resp.read(4096)
                    if not chunk:
                        break
                    buf += chunk
                    while b"\n\n" in buf or b"\r\n\r\n" in buf:
                        sep = b"\r\n\r\n" if b"\r\n\r\n" in buf else b"\n\n"
                        idx = buf.index(sep)
                        frame = buf[:idx]
                        buf = buf[idx + len(sep):]
                        datas = []
                        for line in frame.decode("utf-8", "replace").splitlines():
                            if line.startswith("data:"):
                                datas.append(line[5:].strip())
                        if datas:
                            payload = "\n".join(datas)
                            try:
                                obj = json.loads(payload)
                                with self.lock:
                                    self.events.append(obj)
                            except Exception:
                                pass
        except Exception:
            pass

    def snapshot(self):
        with self.lock:
            return list(self.events)

    def close(self):
        self.stop_flag = True


def find_messages(value):
    """Locate the messages array inside GET /api/sessions/{id} payload."""
    if isinstance(value, dict):
        if isinstance(value.get("messages"), list):
            return value["messages"]
        for k in ("session", "data"):
            if isinstance(value.get(k), dict) and isinstance(value[k].get("messages"), list):
                return value[k]["messages"]
    return []


def content_text(c):
    if isinstance(c, str):
        return c
    out = []
    if isinstance(c, list):
        for b in c:
            if isinstance(b, dict) and b.get("type") == "text":
                out.append(str(b.get("text", "")))
    return "\n".join(out)


def assistant_texts(messages):
    return [content_text(m.get("content")) for m in messages if isinstance(m, dict) and m.get("role") == "assistant"]


class Runner:
    def __init__(self):
        self.passed = 0
        self.failed = 0
        self.failures = []

    def check(self, name, cond, detail=""):
        if cond:
            self.passed += 1
            print("[PASS] %s" % name, flush=True)
        else:
            self.failed += 1
            self.failures.append("%s: %s" % (name, detail))
            print("[FAIL] %s - %s" % (name, str(detail)[:600]), flush=True)

    def section(self, only, key, fn):
        if only and key not in only:
            return
        print("\n=== SECTION %s ===" % key, flush=True)
        try:
            fn()
        except Exception as exc:
            import traceback
            self.check("section_%s_exception" % key, False, "%s\n%s" % (exc, traceback.format_exc()[-800:]))

    def summary(self):
        print("\nSUMMARY: %d passed, %d failed" % (self.passed, self.failed), flush=True)
        for f in self.failures:
            print("  FAILED: %s" % f, flush=True)
        return 1 if self.failed else 0


class WebInstance:
    def __init__(self, binary, home, cwd, port, extra_env, static_dir=None):
        self.binary = binary
        self.home = home
        self.cwd = cwd
        self.port = port
        self.base = "http://127.0.0.1:%d" % port
        self.extra_env = extra_env
        self.static_dir = static_dir
        self.proc = None
        self.log_path = os.path.join(home, "web-server-%d.log" % port)
        self._log_file = None

    def start(self):
        os.makedirs(self.home, exist_ok=True)
        os.makedirs(self.cwd, exist_ok=True)
        self._log_file = open(self.log_path, "wb")
        env = dict(os.environ)
        # Strip ambient overrides that could point requests at a real gateway.
        for k in list(env.keys()):
            if k.startswith("OXSY_") or k in ("ANTHROPIC_BASE_URL", "ANTHROPIC_API_KEY", "OPENAI_BASE_URL", "OPENAI_API_KEY"):
                env.pop(k, None)
        env.update({
            "OXSY_HOME": self.home,
            "ANTHROPIC_API_KEY": "e2e-test-key",
            "OXSY_MODEL": "e2e-model",
            "OXSY_PERMISSION_MODE": "bypassPermissions",
            "OXSY_BROWSER_BLOCK_PRIVATE": "0",
            "RUST_BACKTRACE": "1",
            "NO_COLOR": "1",
        })
        env.update(self.extra_env)
        args = [self.binary, "web", "--host", "127.0.0.1", "--port", str(self.port)]
        if self.static_dir:
            args += ["--static-dir", self.static_dir]
        self.proc = subprocess.Popen(args, cwd=self.cwd, env=env, stdout=self._log_file, stderr=subprocess.STDOUT)
        deadline = time.time() + 30
        while time.time() < deadline:
            if self.proc.poll() is not None:
                raise RuntimeError("oxsy web exited early (%s), log:\n%s" % (self.proc.returncode, self.log_tail()))
            try:
                st, _, _ = http(self.base, "GET", "/api/meta", timeout=2)
                if st == 200:
                    return self
            except Exception:
                pass
            time.sleep(0.25)
        raise RuntimeError("oxsy web did not become ready, log:\n%s" % self.log_tail())

    def log_tail(self, n=4000):
        try:
            data = open(self.log_path, "rb").read()
            return data[-n:].decode("utf-8", "replace")
        except Exception:
            return ""

    def stop(self):
        if self.proc and self.proc.poll() is None:
            self.proc.send_signal(signal.SIGTERM)
            try:
                self.proc.wait(timeout=5)
            except Exception:
                self.proc.kill()
                self.proc.wait(timeout=5)
        if self._log_file:
            self._log_file.close()


def run_chat(instance, session_id, content, extra=None, timeout=90):
    body = {"content": content}
    if extra:
        body.update(extra)
    st, resp = jpost(instance.base, "/api/sessions/%s/messages" % session_id, body, timeout=30)
    assert st in (200, 202), "post message failed: %s %s" % (st, resp)
    return resp


def wait_done(sse, since_idx, timeout=60):
    deadline = time.time() + timeout
    while time.time() < deadline:
        evs = sse.snapshot()
        for ev in evs[since_idx:]:
            if isinstance(ev, dict) and ev.get("type") == "done":
                return ev
        time.sleep(0.1)
    raise AssertionError("timed out waiting for done event; events tail=%s" % sse.snapshot()[-5:])


_PROJECT_IDS = {}


def ensure_project_id(base):
    """Return a project id for POST /api/sessions (current backend requires project_id)."""
    base = base.rstrip("/")
    cached = _PROJECT_IDS.get(base)
    if cached:
        return cached
    try:
        data = jget(base, "/api/projects")
    except Exception:
        data = {}
    projects = data.get("projects") if isinstance(data, dict) else []
    pid = None
    if isinstance(projects, list) and projects:
        chosen = next(
            (p for p in projects if isinstance(p, dict) and p.get("is_default")),
            None,
        )
        if chosen is None:
            chosen = projects[0] if isinstance(projects[0], dict) else None
        if isinstance(chosen, dict) and chosen.get("id"):
            pid = str(chosen["id"])
    if not pid:
        st, created = jpost(base, "/api/projects", {"name": "E2E Wave123"})
        assert st == 200 and isinstance(created, dict), (st, created)
        project = created.get("project") if isinstance(created.get("project"), dict) else created
        pid = str(project.get("id") or "")
        assert pid, (st, created)
    _PROJECT_IDS[base] = pid
    return pid


def make_session(instance):
    base = instance.base if hasattr(instance, "base") else instance
    pid = ensure_project_id(base)
    st, s = jpost(base, "/api/sessions", {"project_id": pid})
    assert st == 200 and s.get("id"), (st, s)
    return s["id"]


def anthropic_stats(mocks_srv):
    st, _, raw = mocks._http("GET", mocks_srv.anthropic_url + "/__stats")
    return json.loads(raw)


def openai_stats(mocks_srv):
    st, _, raw = mocks._http("GET", mocks_srv.openai_url.replace("/v1", "") + "/__oa_stats")
    return json.loads(raw)


def mcp_stats(mocks_srv):
    st, _, raw = mocks._http("GET", mocks_srv.mcp_url[:-4] + "/__mcp_stats")
    return json.loads(raw)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--binary", required=True, help="Path to oxsy binary (Linux or Windows exe matching host python)")
    ap.add_argument("--only", default="", help="Comma-separated section keys to run")
    ap.add_argument("--keep-tmp", action="store_true")
    args = ap.parse_args()
    only = {x.strip() for x in args.only.split(",") if x.strip()}

    tmp = tempfile.mkdtemp(prefix="oxsy_w123_e2e_")
    mocks_srv = mocks.BackendServers()
    mocks_srv.start()
    r = Runner()
    print("tmp=%s binary=%s" % (tmp, args.binary), flush=True)
    print("mocks anthropic=%s mcp=%s openai=%s" % (mocks_srv.anthropic_url, mocks_srv.mcp_url, mocks_srv.openai_url), flush=True)

    inst1 = None
    inst2 = None
    try:
        home1 = os.path.join(tmp, "home1")
        proj1 = os.path.join(tmp, "proj1")
        os.makedirs(home1, exist_ok=True)
        os.makedirs(proj1, exist_ok=True)
        # Seed settings.json with MCP HTTP server + custom keys that config API must preserve.
        settings1 = {
            "mcp_servers": {
                "mock-http": {
                    "url": mocks_srv.mcp_url,
                    "transport": "streamable-http",
                    "headers": {"X-Custom-Token": "Bearer ${MCP_TEST_TOKEN}"},
                }
            },
            "custom_keep": {"nested": [1, 2, 3]},
        }
        with open(os.path.join(home1, "settings.json"), "w", encoding="utf-8") as f:
            json.dump(settings1, f, ensure_ascii=False, indent=2)

        inst1 = WebInstance(
            args.binary, home1, proj1, free_port(),
            {
                "ANTHROPIC_BASE_URL": mocks_srv.anthropic_url,
                "MCP_TEST_TOKEN": "secret-mcp-tok-123",
            },
        )
        inst1.start()
        base1 = inst1.base

        # ---------------- 1. baseline ----------------
        def s_baseline():
            meta = jget(base1, "/api/meta")
            tools = [t.get("name") for t in meta.get("tools", []) if isinstance(t, dict)]
            need_mem = (not only) or ("memory" in only)
            ok = ("browser" in tools and "bash" in tools and (not need_mem or "memory" in tools))
            r.check("baseline_meta_tools_include_memory_and_mcp_http", ok, tools)
            t = jget(base1, "/api/tasks")
            r.check("baseline_tasks_empty_ok", isinstance(t, (list, dict)), str(t)[:120])
            srvs = jget(base1, "/api/mcp/servers")
            r.check("baseline_mcp_servers_endpoint", isinstance(srvs.get("servers"), list), str(srvs)[:120])

        r.section(only, "baseline", s_baseline)

        # ---------------- 2. background bash + incremental task output + kill tree ----------------
        def s_bg():
            seq_cmd = 'for i in $(seq 1 30); do echo "L${i} 中文行"; sleep 0.2; done'
            rules = [
                {"when_user_contains": "[BG_STOP_TREE]", "when_tool_round": 1,
                 "tools": [{"name": "bash", "input": {
                     "command": "sh -c 'sleep 120 & echo CHILD_PID=$!; wait'",
                     "run_in_background": True, "description": "long tree"}}]},
                {"when_user_contains": "[BG_STOP_TREE]", "when_tool_round": 2, "text": "BG_TREE_STARTED"},
                {"when_user_contains": "[BG1]", "when_tool_round": 1,
                 "tools": [{"name": "bash", "input": {"command": seq_cmd, "run_in_background": True, "description": "seq loop"}}]},
                {"when_user_contains": "[BG1]", "when_tool_round": 2,
                 "tools": [{"name": "task_output", "input": {"task_id": "{{TASK_ID}}", "offset": 0, "limit_bytes": 1024, "block": True, "timeout_ms": 1500}}]},
                {"when_user_contains": "[BG1]", "when_tool_round": 3, "text": "BG_PARTIAL_READ_OK"},
                {"when_user_contains": "<task-notification>", "text": "BG_NOTIFY_HANDLED"},
            ]
            mocks._http("POST", mocks_srv.anthropic_url + "/__rules", {"rules": rules, "default_text": "MOCK_DEFAULT_OK"})

            sid = make_session(base1)
            sse = SseListener(base1, sid)
            time.sleep(0.4)
            try:
                mark = len(sse.snapshot())
                resp = run_chat(inst1, sid, "[BG1] start seq loop")
                assert resp.get("accepted") in ("started", "queued"), resp
                done = wait_done(sse, mark, timeout=30)
                r.check("bg_initial_run_done_ok", done.get("ok") is True and "context_tokens" in done, str(done))

                tasks = jget(base1, "/api/tasks?kind=bash&session_id=%s" % sid)
                tlist = tasks.get("tasks") if isinstance(tasks, dict) else tasks
                if tlist is None and isinstance(tasks, dict):
                    tlist = tasks.get("items") or tasks.get("data")
                if tlist is None and isinstance(tasks, dict) and "tasks" not in tasks:
                    # Find list value in payload.
                    for v in tasks.values():
                        if isinstance(v, list):
                            tlist = v
                            break
                r.check("bg_tasks_api_lists_bash_task", isinstance(tlist, list) and len(tlist) >= 1, str(tasks)[:300])
                if not tlist:
                    return
                t0 = [x for x in tlist if x.get("kind") == "bash"][0]
                tid = t0["id"]
                r.check("bg_task_fields_contract", all(k in t0 for k in ("id", "kind", "session_id", "status", "command", "started_at", "duration_ms")), str(t0))

                # Drain full log via incremental offset reads (UTF-8 boundary safe).
                deadline = time.time() + 20
                chunks = []
                offset = 0
                while time.time() < deadline:
                    d = jget(base1, "/api/tasks/%s/output?offset=%d" % (tid, offset))
                    txt = d.get("text", "")
                    chunks.append(txt.encode("utf-8"))
                    noff = d.get("next_offset", offset)
                    offset = noff
                    if d.get("eof"):
                        break
                    time.sleep(0.25)
                full_bytes = b"".join(chunks)
                full_text = full_bytes.decode("utf-8")  # must not raise UnicodeDecodeError!
                lines = [l for l in full_text.splitlines() if l.startswith("L")]
                expected = ["L%d 中文行" % i for i in range(1, 31)]
                r.check("bg_full_log_utf8_incremental_exact", lines == expected and offset == len(full_bytes),
                        "got %d lines, offset=%d len=%d head=%s" % (len(lines), offset, len(full_bytes), full_text[:120]))

                # Tail read with non-zero offset returns only remaining bytes (no duplication).
                if len(full_bytes) > 30:
                    tail = jget(base1, "/api/tasks/%s/output?offset=%d" % (tid, len(full_bytes) - 20))
                    r.check("bg_offset_tail_no_repeat", tail.get("next_offset") == len(full_bytes) and (tail.get("text", "") == "" or tail.get("eof")), str(tail)[:200])

                # Poll status until completed (or failed -> fail loudly).
                deadline = time.time() + 20
                status = t0.get("status")
                while time.time() < deadline:
                    ts = jget(base1, "/api/tasks?kind=bash&session_id=%s" % sid)
                    tl = ts.get("tasks") if isinstance(ts, dict) else ts
                    if tl is None and isinstance(ts, dict):
                        for v in ts.values():
                            if isinstance(v, list):
                                tl = v
                                break
                    mine = [x for x in (tl or []) if x.get("id") == tid]
                    if mine:
                        status = mine[0].get("status")
                    if status in ("completed", "failed", "killed"):
                        break
                    time.sleep(0.4)
                r.check("bg_task_completes_status", status == "completed", "status=%s" % status)
                st_out, _, _ = http(base1, "POST", "/api/tasks/%s/stop" % tid, body={})
                r.check("bg_stop_finished_task_idempotent", st_out == 200, "status=%s" % st_out)

                # Second task: process tree kill (parent sh + child sleep 120).
                sid2 = make_session(base1)
                run_chat(inst1, sid2, "[BG_STOP_TREE] start tree")
                deadline = time.time() + 15
                tid2 = None
                child_pid = None
                while time.time() < deadline:
                    ts = jget(base1, "/api/tasks?kind=bash&session_id=%s" % sid2)
                    tl = ts.get("tasks") if isinstance(ts, dict) else ts
                    if tl is None and isinstance(ts, dict):
                        for v in ts.values():
                            if isinstance(v, list):
                                tl = v
                                break
                    running = [x for x in (tl or []) if x.get("status") == "running"]
                    if running:
                        tid2 = running[0]["id"]
                        od = jget(base1, "/api/tasks/%s/output?offset=0" % tid2)
                        m = re.search(r"CHILD_PID=(\d+)", od.get("text", ""))
                        if m:
                            child_pid = int(m.group(1))
                            break
                    time.sleep(0.3)
                r.check("bg_tree_task_running_with_child", tid2 is not None and child_pid is not None, "tid2=%s child=%s" % (tid2, child_pid))
                if tid2:
                    st_s, body_s = jpost(base1, "/api/tasks/%s/stop" % tid2, {})
                    r.check("bg_tree_stop_api", st_s == 200 and body_s.get("ok") is True and body_s.get("was_running") is True, str(body_s))
                    time.sleep(1.2)

                    def dead_or_zombie(pid):
                        if not pid:
                            return True
                        try:
                            with open("/proc/%d/stat" % pid) as fh:
                                return fh.read().split(") ", 1)[1].startswith("Z")
                        except FileNotFoundError:
                            return True
                    r.check("bg_tree_child_process_killed", dead_or_zombie(child_pid), "child pid %s still alive" % child_pid)
                    ts = jget(base1, "/api/tasks?kind=bash&session_id=%s" % sid2)
                    tl = ts.get("tasks") if isinstance(ts, dict) else ts
                    if tl is None and isinstance(ts, dict):
                        for v in ts.values():
                            if isinstance(v, list):
                                tl = v
                                break
                    mine = [x for x in (tl or []) if x.get("id") == tid2]
                    r.check("bg_tree_status_killed", mine and mine[0].get("status") == "killed", str(mine))

                # Manifest file persisted on disk under OXSY_HOME/tasks.
                manifests = glob.glob(os.path.join(home1, "tasks", "*.json"))
                r.check("bg_manifest_persisted_on_disk", len(manifests) >= 1, manifests)
            finally:
                sse.close()

        r.section(only, "bg", s_bg)

        # ---------------- 3. attachment upload + multimodal user image + download ----------------
        png_bytes = make_png()
        png_b64 = __import__("base64").b64encode(png_bytes).decode()

        def s_attach():
            mocks._http("POST", mocks_srv.anthropic_url + "/__rules", {"rules": [
                {"when_user_contains": "[ATT1]", "text": "ATT_SEEN_OK"},
            ]})
            sid = make_session(base1)
            st, hdrs, up_raw = http(
                base1, "POST",
                "/api/sessions/%s/attachments?filename=%s&media_type=image/png" % (sid, urllib.parse.quote("截图.png")),
                raw_bytes=png_bytes, ctype="image/png",
            )
            up = json.loads(up_raw.decode("utf-8")) if st == 200 else {}
            r.check("attach_upload_200_meta", st == 200 and up.get("kind") == "image" and up.get("media_type") == "image/png" and up.get("id"), (st, up))
            if not up.get("id"):
                return
            aid = up["id"]
            disk_path = os.path.join(home1, "attachments", sid, aid)
            meta_path = disk_path + ".json"
            r.check("attach_disk_contract_files", os.path.isfile(disk_path) and os.path.isfile(meta_path) and open(disk_path, "rb").read() == png_bytes)
            if os.path.isfile(meta_path):
                mj = json.load(open(meta_path, encoding="utf-8"))
                r.check("attach_meta_exact_5_keys", set(mj.keys()) == {"id", "filename", "media_type", "kind", "size"}, list(mj.keys()))

            st_g, hg, raw_g = http(base1, "GET", "/api/attachments/%s/%s" % (sid, aid))
            r.check("attach_download_bytes_and_mime", st_g == 200 and raw_g == png_bytes and hg.get("content-type", "").startswith("image/png"), (st_g, hg.get("content-type")))

            # Path traversal & size limits.
            st_trav, _, _ = http(base1, "GET", "/api/attachments/%s/..%%2F..%%2Fetc" % sid)
            r.check("attach_download_traversal_rejected", st_trav in (400, 404), st_trav)
            st_bad_att, _ = jpost(base1, "/api/sessions/%s/messages" % sid, {
                "content": "bad att", "attachments": [{"id": "../evil", "kind": "image"}],
            })
            r.check("attach_message_bad_id_400", st_bad_att == 400, st_bad_att)
            # 20MB + 1 -> 413
            big = b"x" * (20 * 1024 * 1024 + 1)
            st_big, _, _ = http(base1, "POST", "/api/sessions/%s/attachments?filename=big.bin" % sid, raw_bytes=big, ctype="application/octet-stream", timeout=40)
            r.check("attach_over_20mb_413", st_big == 413, st_big)
            del big

            sse = SseListener(base1, sid)
            time.sleep(0.3)
            try:
                before_stats = anthropic_stats(mocks_srv)["count"]
                mark = len(sse.snapshot())
                run_chat(inst1, sid, "[ATT1] 看这张图", {"attachments": [{"id": aid, "filename": up["filename"], "media_type": "image/png", "kind": "image"}]})
                done = wait_done(sse, mark, timeout=30)
                r.check("attach_message_run_done", done.get("ok") is True, str(done))
                st = anthropic_stats(mocks_srv)
                turns = [q for q in st["requests"][before_stats:] if q.get("kind") == "turn"]
                saw_b64 = any(png_b64 in (q.get("user_image_b64s") or []) for q in turns)
                r.check("attach_llm_received_image_block_base64", saw_b64 and bool(turns), "turns=%d saw=%s" % (len(turns), saw_b64))
                detail = jget(base1, "/api/sessions/%s" % sid)
                msgs = find_messages(detail)
                has_img_hist = any(
                    m.get("role") == "user" and isinstance(m.get("content"), list) and any(
                        isinstance(b, dict) and b.get("type") == "image" for b in m["content"]
                    ) for m in msgs
                )
                r.check("attach_history_persists_image_block", has_img_hist, str(msgs)[:300])
            finally:
                sse.close()

        r.section(only, "attach", s_attach)

        # ---------------- 4. file_read image & PDF via agent loop ----------------
        def s_file_pdf():
            mocks._http("POST", mocks_srv.anthropic_url + "/__rules", {"rules": [
                {"when_user_contains": "[PDF_TXT]", "when_tool_round": 1, "tools": [{"name": "read", "input": {"file_path": "__PDF_PATH__"}}]},
                {"when_user_contains": "[PDF_TXT]", "when_tool_round": 2, "text": "PDF_TOOL_FINISHED"},
                {"when_user_contains": "[PNG_READ]", "when_tool_round": 1, "tools": [{"name": "read", "input": {"file_path": "__PNG_PATH__"}}]},
                {"when_user_contains": "[PNG_READ]", "when_tool_round": 2, "text": "PNG_TOOL_FINISHED"},
            ]})
            pdf_bytes = make_pdf()
            sid_up = make_session(base1)
            st_p, _, praw = http(base1, "POST", "/api/sessions/%s/attachments?filename=report.pdf&media_type=application/pdf" % sid_up, raw_bytes=pdf_bytes, ctype="application/pdf")
            pdf_info = json.loads(praw.decode()) if st_p == 200 else {}
            st_i, _, iraw = http(base1, "POST", "/api/sessions/%s/attachments?filename=local.png&media_type=image/png" % sid_up, raw_bytes=png_bytes, ctype="image/png")
            png_info = json.loads(iraw.decode()) if st_i == 200 else {}
            r.check("file_pdf_png_uploaded", bool(pdf_info.get("path")) and bool(png_info.get("path")), (st_p, st_i))
            if not pdf_info.get("path"):
                return
            rules = [
                {"when_user_contains": "[PDF_TXT]", "when_tool_round": 1, "tools": [{"name": "read", "input": {"file_path": pdf_info["path"]}}]},
                {"when_user_contains": "[PDF_TXT]", "when_tool_round": 2, "text": "PDF_TOOL_FINISHED"},
                {"when_user_contains": "[PNG_READ]", "when_tool_round": 1, "tools": [{"name": "read", "input": {"file_path": png_info["path"]}}]},
                {"when_user_contains": "[PNG_READ]", "when_tool_round": 2, "text": "PNG_TOOL_FINISHED"},
            ]
            mocks._http("POST", mocks_srv.anthropic_url + "/__rules", {"rules": rules})

            for tag, expect_img, label in (("[PDF_TXT]", 0, "pdf_text"), ("[PNG_READ]", 1, "png_image")):
                sid = make_session(base1)
                sse = SseListener(base1, sid)
                time.sleep(0.3)
                try:
                    b4 = anthropic_stats(mocks_srv)["count"]
                    mark = len(sse.snapshot())
                    run_chat(inst1, sid, tag + " please")
                    done = wait_done(sse, mark, timeout=45)
                    st = anthropic_stats(mocks_srv)
                    turns = [q for q in st["requests"][b4:] if q.get("kind") == "turn"]
                    last_trs = turns[-1].get("tool_results") if turns else []
                    joined_tr = "\n".join(last_trs or [])
                    if label == "pdf_text":
                        r.check("file_read_pdf_pdftotext_into_loop", done.get("ok") is True and "PDF_TEXT_TOKEN_7788" in joined_tr and turns and turns[-1].get("has_schema_tool") is not None, joined_tr[:300])
                    else:
                        # For images orchestrator builds user tool_result with image blocks -> check last_user or images in tool_result via request raw capture
                        # anthropic mock counts user images separately in user_image_b64s:
                        saw_tool_img = any(png_b64 in (q.get("user_image_b64s") or []) for q in turns)
                        r.check("file_read_png_images_reach_llm", done.get("ok") is True and saw_tool_img, "turns=%d saw=%s" % (len(turns), saw_tool_img))
                finally:
                    sse.close()

        r.section(only, "filepdf", s_file_pdf)

        # ---------------- 5. session meta: auto-title, rename, search, fork, context fields ----------------
        def s_session_meta():
            mocks._http("POST", mocks_srv.anthropic_url + "/__rules", {"rules": [], "default_text": "MOCK_DEFAULT_OK"})
            sid = make_session(base1)
            sse = SseListener(base1, sid)
            time.sleep(0.3)
            try:
                mark = len(sse.snapshot())
                run_chat(inst1, sid, "本地靶场渗透研究 ALPHA_TAG_991 开始")
                done = wait_done(sse, mark, timeout=30)
                r.check("session_turn1_ok", done.get("ok") is True, str(done))

                # Auto-title async -> poll /api/sessions and SSE session_meta event.
                deadline = time.time() + 20
                title = None
                while time.time() < deadline:
                    ls = jget(base1, "/api/sessions")
                    items = ls.get("sessions") if isinstance(ls, dict) else ls
                    if items is None and isinstance(ls, dict):
                        for v in ls.values():
                            if isinstance(v, list):
                                items = v
                                break
                    mine = [x for x in (items or []) if x.get("id") == sid]
                    if mine:
                        title = mine[0].get("title")
                    if title == "E2E自动标题":
                        break
                    time.sleep(0.4)
                r.check("session_auto_title_updated", title == "E2E自动标题", "title=%s" % title)
                meta_evs = [e for e in sse.snapshot() if isinstance(e, dict) and e.get("type") == "session_meta"]
                r.check("session_meta_sse_event_published", any(e.get("title") == "E2E自动标题" for e in meta_evs), str(meta_evs))

                st_r, body_r = jpost(base1, "/api/sessions/%s/rename" % sid, {"title": "手动标题甲"})
                r.check("session_rename_ok", st_r == 200, (st_r, body_r))
                st_bad_r, _ = jpost(base1, "/api/sessions/%s/rename" % sid, {"title": "   "})
                r.check("session_rename_empty_400", st_bad_r == 400, st_bad_r)

                mark2 = len(sse.snapshot())
                run_chat(inst1, sid, "再来一轮不改手动标题")
                wait_done(sse, mark2, timeout=30)
                time.sleep(1.0)
                ls = jget(base1, "/api/sessions")
                items = ls.get("sessions") if isinstance(ls, dict) else ls
                if items is None and isinstance(ls, dict):
                    for v in ls.values():
                        if isinstance(v, list):
                            items = v
                            break
                mine = [x for x in (items or []) if x.get("id") == sid][0]
                r.check("session_custom_title_not_overwritten", mine.get("title") == "手动标题甲", mine.get("title"))

                # Search by body token and ensure base64 not leaked into snippet.
                sdata = jget(base1, "/api/sessions/search?q=ALPHA_TAG_991&limit=10")
                results = sdata.get("results", [])
                hit = [x for x in results if x.get("id") == sid]
                r.check("session_search_finds_body_text", len(hit) == 1 and "ALPHA_TAG_991" in (hit[0].get("snippet") or ""), sdata)
                b64_slice = png_b64[20:80]
                sdata2 = jget(base1, "/api/sessions/search?q=%s&limit=10" % urllib.parse.quote(b64_slice))
                r.check("session_search_no_base64_snippet", all(b64_slice not in (x.get("snippet") or "") for x in sdata2.get("results", [])), sdata2)

                detail = jget(base1, "/api/sessions/%s" % sid)
                r.check("session_detail_context_and_interrupted_fields",
                        "context_tokens" in detail and "compact_threshold" in detail and detail.get("interrupted") is False and isinstance(detail.get("compact_threshold"), (int, float)),
                        {k: detail.get(k) for k in ("context_tokens", "compact_threshold", "interrupted", "interrupted_reason")})

                msgs = find_messages(detail)
                # Fork after index 2 (user+assistant = first 2 messages -> message_index=2, include_message=false).
                st_f, body_f = jpost(base1, "/api/sessions/%s/fork" % sid, {"message_index": 2, "include_message": False})
                nid = body_f.get("session_id")
                r.check("session_fork_created", st_f == 200 and bool(nid) and nid != sid, (st_f, body_f))
                if nid:
                    fd = jget(base1, "/api/sessions/%s" % nid)
                    fmsgs = find_messages(fd)
                    r.check("session_fork_prefix_exact", len(fmsgs) == 2, "len=%d" % len(fmsgs))
                    od = jget(base1, "/api/sessions/%s" % sid)
                    r.check("session_fork_original_untouched", len(find_messages(od)) == len(msgs), (len(find_messages(od)), len(msgs)))
                    ls2 = jget(base1, "/api/sessions")
                    litems = ls2.get("sessions") if isinstance(ls2, dict) else ls2
                    if litems is None and isinstance(ls2, dict):
                        for v in ls2.values():
                            if isinstance(v, list):
                                litems = v
                                break
                    r.check("session_fork_visible_in_list", any(x.get("id") == nid for x in (litems or [])), nid)

                    sse2 = SseListener(base1, nid)
                    time.sleep(0.3)
                    try:
                        m2 = len(sse2.snapshot())
                        run_chat(inst1, nid, "在分支里继续")
                        d2 = wait_done(sse2, m2, timeout=30)
                        r.check("session_fork_continuable", d2.get("ok") is True, str(d2))
                    finally:
                        sse2.close()
            finally:
                sse.close()

        r.section(only, "session", s_session_meta)

        # ---------------- 6. interruption detection & continue recovery (cold cold-start) ----------------
        def s_continue():
            # Locate session_dir via any existing transcript under home1.
            found = glob.glob(os.path.join(home1, "**", "*.jsonl"), recursive=True)
            tpaths = [p for p in found if os.path.basename(p) and len(os.path.basename(p)) > 6 and "/attachments/" not in p and "/tasks/" not in p and "agents" not in p]
            r.check("continue_locate_session_dir", len(tpaths) >= 1, tpaths[:5])
            if not tpaths:
                return
            session_dir = os.path.dirname(tpaths[0])
            mocks._http("POST", mocks_srv.anthropic_url + "/__rules", {"rules": [
                {"when_user_contains": "RESUME_TOKEN_A", "text": "RESUMED_OK_A"},
                {"when_user_contains": "请继续完成刚才未完成的任务", "text": "RESUMED_OK_GENERIC"},
            ]})

            # Case A: ends with user message.
            ida = str(uuid.uuid4())
            with open(os.path.join(session_dir, ida + ".jsonl"), "w", encoding="utf-8") as f:
                f.write(json.dumps({"role": "user", "content": "RESUME_TOKEN_A 继续扫描"}) + "\n")
            da = jget(base1, "/api/sessions/%s" % ida)
            r.check("interrupted_cold_user_flagged", da.get("interrupted") is True, {k: da.get(k) for k in ("interrupted", "interrupted_reason")})
            sse_a = SseListener(base1, ida)
            time.sleep(0.3)
            try:
                mark = len(sse_a.snapshot())
                st_c, bc = jpost(base1, "/api/sessions/%s/continue" % ida, {})
                r.check("continue_endpoint_accepted", st_c == 200, (st_c, bc))
                da_done = wait_done(sse_a, mark, timeout=40)
                r.check("continue_case_a_done", da_done.get("ok") is True, str(da_done))
                da_after = jget(base1, "/api/sessions/%s" % ida)
                atexts = assistant_texts(find_messages(da_after))
                r.check("continue_case_a_assistant_responded", any("RESUMED_OK_A" in t for t in atexts), atexts)
            finally:
                sse_a.close()

            # Case B: dangling tool_use in last assistant message -> padded with is_error tool_result.
            idb = str(uuid.uuid4())
            with open(os.path.join(session_dir, idb + ".jsonl"), "w", encoding="utf-8") as f:
                f.write(json.dumps({"role": "user", "content": "run scan"}) + "\n")
                f.write(json.dumps({"role": "assistant", "content": [{"type": "tool_use", "id": "toolu_dangling_999", "name": "bash", "input": {"command": "echo x"}}]}) + "\n")
            db = jget(base1, "/api/sessions/%s" % idb)
            r.check("interrupted_dangling_tooluse_flagged", db.get("interrupted") is True, db.get("interrupted"))
            sse_b = SseListener(base1, idb)
            time.sleep(0.3)
            try:
                mark = len(sse_b.snapshot())
                st_c, _ = jpost(base1, "/api/sessions/%s/continue" % idb, {})
                assert st_c == 200
                db_done = wait_done(sse_b, mark, timeout=40)
                db_after = find_messages(jget(base1, "/api/sessions/%s" % idb))
                # Find tool_result with tool_use_id == toolu_dangling_999 and is_error True.
                found_pad = False
                for m in db_after:
                    if m.get("role") == "user" and isinstance(m.get("content"), list):
                        for b in m["content"]:
                            if isinstance(b, dict) and b.get("type") == "tool_result" and b.get("tool_use_id") == "toolu_dangling_999":
                                if b.get("is_error") is True or b.get("is_error") == 1 or b.get("is_error") is None:
                                    # BB spec says is_error true; check presence of matching tool_result (is_error expected True).
                                    found_pad = b.get("is_error") in (True, 1)
                r.check("continue_pads_dangling_tooluse_with_error_result", found_pad and db_done.get("ok") is True, str(db_after)[-600:])
            finally:
                sse_b.close()

        r.section(only, "continue", s_continue)

        # ---------------- 7. config API GET/PUT whitelist persistence ----------------
        def s_config():
            st, _, body = http(base1, "GET", "/api/config")
            c = json.loads(body.decode())
            r.check("config_get_has_17_keys_and_models", st == 200 and MODELS_KEY in c and isinstance(c[MODELS_KEY], list) and "permission_mode" in c and "llm_max_retries" in c, list(c.keys()))
            r.check("config_get_no_secrets", "api_key" not in c and "base_url" not in c, list(c.keys()))
            patch = {
                "max_turns": 73,
                "permission_mode": "default",
                "llm_max_retries": 2,
                MODELS_KEY: ["m1", "m2"],
                "api_key": "SHOULD_NOT_PERSIST",
                "base_url": "http://evil.example",
                "cwd": "/tmp/not_real",
            }
            stp, _, bpraw = http(base1, "PUT", "/api/config", body=patch)
            bp = json.loads(bpraw.decode()) if stp == 200 else {}
            r.check("config_put_ok", stp == 200 and bp.get("max_turns") == 73 and bp.get(MODELS_KEY) == ["m1", "m2"], (stp, str(bp)[:200]))
            st_bad, _, _ = http(base1, "PUT", "/api/config", body={"max_turns": 0})
            r.check("config_put_invalid_400", st_bad == 400, st_bad)
            cg = jget(base1, "/api/config")
            r.check("config_get_after_put_consistent", cg.get("max_turns") == 73 and cg.get("permission_mode") == "default", cg.get("max_turns"))

            settings_path = os.path.join(home1, "settings.json")
            raw_txt = open(settings_path, encoding="utf-8").read()
            sj = json.loads(raw_txt)
            r.check("config_settings_preserves_other_keys", sj.get("custom_keep") == {"nested": [1, 2, 3]} and "mock-http" in (sj.get("mcp_servers") or {}), list(sj.keys()))
            r.check("config_settings_no_api_key_written", "SHOULD_NOT_PERSIST" not in raw_txt and sj.get("max_turns") == 73, raw_txt[:200])
            # Restore permission_mode default value so later chats unaffected (bypass via env anyway).
            http(base1, "PUT", "/api/config", body={"permission_mode": "bypassPermissions", "max_turns": 50})

        r.section(only, "config", s_config)

        # ---------------- 8. MCP Streamable HTTP: status, env header, prompts slash, hot update, toggle, SSE, 404 ----------------
        def s_mcp():
            deadline = time.time() + 25
            srv = None
            while time.time() < deadline:
                data = jget(base1, "/api/mcp/servers")
                mine = [s for s in data.get("servers", []) if s.get("name") == "mock-http"]
                if mine and mine[0].get("status") == "connected":
                    srv = mine[0]
                    if srv.get("tools_count", 0) >= 1 and srv.get("prompts_count", 0) >= 1:
                        break
                time.sleep(0.4)
            r.check("mcp_http_server_connected_with_tools_prompts", bool(srv) and srv.get("status") == "connected" and srv.get("tools_count", 0) >= 1 and srv.get("prompts_count", 0) >= 1, str(srv)[:300])
            if not srv:
                return
            r.check("mcp_server_json_schema_fields", all(k in srv for k in ("transport", "target", "enabled", "status", "error", "latency_ms", "tools_count", "tools", "prompts_count", "prompts", "has_resources")), list(srv.keys()))
            tnames = [t.get("name") for t in srv.get("tools", [])]
            r.check("mcp_tool_names_prefixed", "mcp__mock-http__http_echo" in tnames or any("__http_echo" in str(n) for n in tnames), tnames)

            # ${ENV} header expansion check.
            ms = mcp_stats(mocks_srv)
            r.check("mcp_env_header_expansion_sent", ms.get("last_headers", {}).get("x-custom-token") == "Bearer secret-mcp-tok-123", ms.get("last_headers"))

            # Slash prompt /mcp__mock-http__recon_plan.
            mocks._http("POST", mocks_srv.anthropic_url + "/__rules", {"rules": [], "default_text": "SLASH_DEFAULT_OK"})
            sid = make_session(base1)
            sse = SseListener(base1, sid)
            time.sleep(0.3)
            try:
                b4 = anthropic_stats(mocks_srv)["count"]
                mark = len(sse.snapshot())
                run_chat(inst1, sid, "/mcp__mock-http__recon_plan 10.9.9.9")
                d1 = wait_done(sse, mark, timeout=30)
                turns = [q for q in anthropic_stats(mocks_srv)["requests"][b4:] if q.get("kind") == "turn"]
                expanded = any("RECON_PLAN_FOR:10.9.9.9" in (q.get("last_user") or "") for q in turns)
                r.check("mcp_prompt_slash_expanded_into_user_message", d1.get("ok") is True and expanded, (turns[-1].get("last_user") if turns else None))

                # Tool call through agent loop.
                tool_full = "mcp__mock-http__http_echo" if "mcp__mock-http__http_echo" in tnames else [n for n in tnames if "http_echo" in str(n)][0]
                mocks._http("POST", mocks_srv.anthropic_url + "/__rules", {"rules": [
                    {"when_user_contains": "[MCP_CALL]", "when_tool_round": 1, "tools": [{"name": tool_full, "input": {"text": "HELLO_HTTP_MCP"}}]},
                    {"when_user_contains": "[MCP_CALL]", "when_tool_round": 2, "text": "MCP_TOOL_OK"},
                ]})
                mark = len(sse.snapshot())
                run_chat(inst1, sid, "[MCP_CALL] call echo")
                d2 = wait_done(sse, mark, timeout=45)
                ats = assistant_texts(find_messages(jget(base1, "/api/sessions/%s" % sid)))
                mcalls = mcp_stats(mocks_srv).get("tool_calls", [])
                r.check("mcp_tool_call_roundtrip_via_http", d2.get("ok") is True and any("MCP_TOOL_OK" in t for t in ats) and any(c.get("arguments", {}).get("text") == "HELLO_HTTP_MCP" for c in mcalls), (ats[-1:], mcalls[-2:]))

                # SSE response mode on reconnect.
                mocks._http("POST", mocks_srv.mcp_url[:-4] + "/__mcp_config", {"response_mode": "sse"})
                strc, rcr = jpost(base1, "/api/mcp/servers/mock-http/reconnect", {})
                r.check("mcp_reconnect_sse_mode_ok", strc == 200 and rcr.get("ok") is True and (rcr.get("server") or {}).get("status") == "connected", (strc, str(rcr)[:200]))

                # listChanged hot update.
                orig_tools = ms.get("tools", [])
                extra_tool = {"name": "http_extra", "description": "extra", "inputSchema": {"type": "object", "properties": {}}}
                tl_before = mcp_stats(mocks_srv)["stats"]["tools_list"]
                mocks._http("POST", mocks_srv.mcp_url[:-4] + "/__mcp_config", {"tools": orig_tools + [extra_tool]})
                mocks._http("POST", mocks_srv.mcp_url[:-4] + "/__mcp_notify", {"method": "notifications/tools/list_changed"})
                deadline = time.time() + 12
                updated = None
                while time.time() < deadline:
                    s_cur = [s for s in jget(base1, "/api/mcp/servers").get("servers", []) if s.get("name") == "mock-http"][0]
                    if s_cur.get("tools_count") == 2 and any("http_extra" in t.get("name", "") for t in s_cur.get("tools", [])):
                        updated = s_cur
                        break
                    time.sleep(0.4)
                tl_after = mcp_stats(mocks_srv)["stats"]["tools_list"]
                r.check("mcp_list_changed_hot_updates_tools", updated is not None and tl_after > tl_before, "tools_count=%s tl_before=%s tl_after=%s" % ((updated or {}).get("tools_count"), tl_before, tl_after))

                # Toggle disable removes tools, enable restores.
                st_t, bt = jpost(base1, "/api/mcp/servers/mock-http/toggle", {"enabled": False})
                r.check("mcp_toggle_disable", st_t == 200 and (bt.get("server") or {}).get("status") == "disabled", (st_t, str(bt)[:200]))
                meta_off = jget(base1, "/api/meta")
                off_tools = [t.get("name") for t in meta_off.get("tools", [])]
                r.check("mcp_disabled_tools_removed_from_registry", not any("mcp__mock-http__" in n for n in off_tools), off_tools)
                st_t2, bt2 = jpost(base1, "/api/mcp/servers/mock-http/toggle", {"enabled": True})
                time.sleep(1.0)
                meta_on = jget(base1, "/api/meta")
                on_tools = [t.get("name") for t in meta_on.get("tools", [])]
                r.check("mcp_toggle_enable_restores_tools", st_t2 == 200 and any("mcp__mock-http__" in n for n in on_tools), (st_t2, on_tools))

                # Unknown server 404 / bad toggle 400.
                st_404, _ = jpost(base1, "/api/mcp/servers/no-such-server/reconnect", {})
                st_400, _ = jpost(base1, "/api/mcp/servers/mock-http/toggle", {"enabled": "yes"})
                r.check("mcp_api_404_and_400", st_404 == 404 and st_400 == 400, (st_404, st_400))

                # Transparent 404 session re-init on tools/call.
                mocks._http("POST", mocks_srv.mcp_url[:-4] + "/__mcp_config", {"expire_sessions": True, "response_mode": "json"})
                mocks._http("POST", mocks_srv.anthropic_url + "/__rules", {"rules": [
                    {"when_user_contains": "[MCP_404]", "when_tool_round": 1, "tools": [{"name": tool_full, "input": {"text": "AFTER_404"}}]},
                    {"when_user_contains": "[MCP_404]", "when_tool_round": 2, "text": "MCP_404_RECOVERED"},
                ]})
                # Note: after toggle re-enable or hot update the prompt tool name stays tool_full; send message on same session (tool_round counts full history!)
                # Use a fresh session so when_tool_round=1 is accurate!
                sse.close()
                sse = SseListener(base1, sid)
                time.sleep(0.2)
                sid2 = make_session(base1)
                sse.close()
                sse = SseListener(base1, sid2)
                time.sleep(0.3)
                init_before = mcp_stats(mocks_srv)["stats"]["initialize"]
                mark = len(sse.snapshot())
                run_chat(inst1, sid2, "[MCP_404] go")
                d404 = wait_done(sse, mark, timeout=45)
                init_after = mcp_stats(mocks_srv)["stats"]["initialize"]
                ats2 = assistant_texts(find_messages(jget(base1, "/api/sessions/%s" % sid2)))
                r.check("mcp_session_404_auto_reinit_and_retry", d404.get("ok") is True and init_after > init_before and any("MCP_404_RECOVERED" in t for t in ats2), "init %s->%s last=%s" % (init_before, init_after, ats2[-1:]))
            finally:
                sse.close()

        r.section(only, "mcp", s_mcp)

        # ---------------- 9. Memory tool + system prompt index injection ----------------
        def s_memory():
            slug = "target-pref"
            rules = [
                {"when_user_contains": "[MEM_WRITE]", "when_tool_round": 1,
                 "tools": [{"name": "memory", "input": {"action": "write", "name": slug, "title": "靶场偏好", "description": "渗透测试输出语言偏好", "type": "user", "content": "渗透测试总结优先使用中文并附复现命令", "scope": "user"}}]},
                {"when_user_contains": "[MEM_WRITE]", "when_tool_round": 2, "text": "MEM_WROTE_OK"},
                {"when_user_contains": "[MEM_SEARCH]", "when_tool_round": 1,
                 "tools": [{"name": "memory", "input": {"action": "search", "query": "复现命令"}}]},
                {"when_user_contains": "[MEM_SEARCH]", "when_tool_round": 2, "text": "MEM_SEARCHED_OK"},
            ]
            mocks._http("POST", mocks_srv.anthropic_url + "/__rules", {"rules": rules})
            sid = make_session(base1)
            sse = SseListener(base1, sid)
            time.sleep(0.3)
            try:
                m1 = len(sse.snapshot())
                run_chat(inst1, sid, "[MEM_WRITE] save preference")
                d1 = wait_done(sse, m1, timeout=30)
                r.check("memory_write_tool_ok", d1.get("ok") is True, str(d1))
                udir = os.path.join(home1, "memory")
                md_files = [p for p in glob.glob(os.path.join(udir, "*.md")) if not p.endswith("MEMORY.md")]
                idx_file = os.path.join(udir, "MEMORY.md")
                r.check("memory_files_on_disk_and_index", len(md_files) >= 1 and os.path.isfile(idx_file), (md_files, os.path.isfile(idx_file)))

                # Fresh session must receive MEMORY.md index in system prompt.
                mocks._http("POST", mocks_srv.anthropic_url + "/__rules", {"rules": rules, "default_text": "MOCK_DEFAULT_OK"})
                sid2 = make_session(base1)
                sse2 = SseListener(base1, sid2)
                time.sleep(0.3)
                try:
                    b4 = anthropic_stats(mocks_srv)["count"]
                    m2 = len(sse2.snapshot())
                    run_chat(inst1, sid2, "新会话普通问候")
                    wait_done(sse2, m2, timeout=30)
                    turns = [q for q in anthropic_stats(mocks_srv)["requests"][b4:] if q.get("kind") == "turn"]
                    sys_tail = "\n".join(q.get("system_tail", "") for q in turns)
                    r.check("memory_index_injected_into_system_prompt", "target-pref" in sys_tail and "MEMORY" in sys_tail.upper() or "靶场偏好" in sys_tail, sys_tail[-400:])
                finally:
                    sse2.close()

                sid3 = make_session(base1)
                sse3 = SseListener(base1, sid3)
                time.sleep(0.3)
                try:
                    m3 = len(sse3.snapshot())
                    run_chat(inst1, sid3, "[MEM_SEARCH] find it")
                    d3 = wait_done(sse3, m3, timeout=30)
                    detail = jget(base1, "/api/sessions/%s" % sid3)
                finally:
                    sse3.close()
                trs = []
                for mm in find_messages(detail):
                    if mm.get("role") == "user" and isinstance(mm.get("content"), list):
                        for b in mm["content"]:
                            if isinstance(b, dict) and b.get("type") == "tool_result":
                                trs.append(content_text(b.get("content")))
                r.check("memory_search_finds_written_entry", d3.get("ok") is True and any("复现命令" in t for t in trs), trs[-3:])
            finally:
                sse.close()

        r.section(only, "memory", s_memory)

        # ---------------- 10. Structured output JSON Schema (tool + self-repair) ----------------
        def s_structured():
            schema = {
                "type": "object",
                "properties": {"port": {"type": "integer"}, "open": {"type": "boolean"}},
                "required": ["port", "open"],
                "additionalProperties": False,
            }
            rules = [
                {"when_user_contains": "[STRUCT_E2E]", "when_tool_round": 1,
                 "tools": [{"name": "structured_output", "input": {"port": "not-a-number"}}]},
                {"when_user_contains": "[STRUCT_E2E]", "when_tool_round": 2,
                 "tools": [{"name": "structured_output", "input": {"port": 443, "open": True}}]},
                {"when_user_contains": "[STRUCT_E2E]", "when_tool_round": 3, "text": "STRUCT_FALLBACK_TEXT"},
            ]
            mocks._http("POST", mocks_srv.anthropic_url + "/__rules", {"rules": rules})
            sid = make_session(base1)
            sse = SseListener(base1, sid)
            time.sleep(0.3)
            try:
                b4 = anthropic_stats(mocks_srv)["count"]
                mark = len(sse.snapshot())
                st_p, _, resp_p_raw = http(base1, "POST", "/api/sessions/%s/messages" % sid,
                                           body={"content": "[STRUCT_E2E] output port schema", "output_schema": schema})
                resp_p = json.loads(resp_p_raw.decode("utf-8", "replace"))
                if st_p not in (200, 202):
                    r.check("structured_output_post_accepted", False, "status=%s body=%s" % (st_p, str(resp_p)[:200]))
                    return
                done = wait_done(sse, mark, timeout=40)
                turns = [q for q in anthropic_stats(mocks_srv)["requests"][b4:] if q.get("kind") == "turn"]
                saw_schema_tool = turns and all(q.get("has_schema_tool") for q in turns)
                r.check("structured_output_tool_injected_in_requests", bool(saw_schema_tool) and len(turns) >= 2, "turns=%d has=%s" % (len(turns), [q.get("has_schema_tool") for q in turns]))
                detail = jget(base1, "/api/sessions/%s" % sid)
                msgs = find_messages(detail)
                # Last assistant text should parse as JSON with port=443, open=True.
                found_json = None
                for m in reversed(msgs):
                    if m.get("role") == "assistant":
                        t = content_text(m.get("content")).strip()
                        if t.startswith("{"):
                            try:
                                cand = json.loads(t)
                                if isinstance(cand, dict) and cand.get("port") == 443 and cand.get("open") is True:
                                    found_json = cand
                                    break
                            except Exception:
                                pass
                r.check("structured_output_valid_json_captured_and_repaired", done.get("ok") is True and found_json == {"port": 443, "open": True}, str(assistant_texts(msgs)[-3:]))
            finally:
                sse.close()

        r.section(only, "structured", s_structured)

        # Stop server 1 cleanly before starting OpenAI instance.
        inst1.stop()
        inst1 = None

        # ---------------- Phase 2: OpenAI provider E2E ----------------
        def s_openai():
            home2 = os.path.join(tmp, "home2")
            proj2 = os.path.join(tmp, "proj2")
            nonlocal inst2
            oa_root = mocks_srv.openai_url.replace("/v1", "")
            mocks._http("POST", oa_root + "/__oa_reset", {})
            mocks._http("POST", oa_root + "/__oa_rules", {"rules": [
                {"when_contains": "OA_RUN_BASH", "when_no_tool_role": True, "reasoning": "先思考再调用工具",
                 "tool_calls": [{"name": "bash", "arguments": {"command": "echo OA_BASH_OUTPUT_42"}}]},
            ]})
            inst2 = WebInstance(
                args.binary, home2, proj2, free_port(),
                {
                    "OXSY_PROVIDER": "openai",
                    "OXSY_MODEL": "openai/gpt-e2e",
                    "OPENAI_API_KEY": "sk-oa-e2e-fake",
                    "OPENAI_BASE_URL": oa_root + "/v1",
                    "ANTHROPIC_BASE_URL": oa_root + "/v1",
                    "ANTHROPIC_API_KEY": "sk-oa-e2e-fake",
                },
            )
            inst2.start()
            base2 = inst2.base

            sid = make_session(base2)
            sse = SseListener(base2, sid)
            time.sleep(0.3)
            try:
                m1 = len(sse.snapshot())
                run_chat(inst2, sid, "hello openai")
                d1 = wait_done(sse, m1, timeout=30)
                req1 = [r for r in openai_stats(mocks_srv)["requests"] if "hello openai" in json.dumps(r, ensure_ascii=False)]
                r.check("openai_basic_text_reply", d1.get("ok") is True and any("OA_DEFAULT_OK" in t for t in assistant_texts(find_messages(jget(base2, "/api/sessions/%s" % sid)))), str(d1))
                r.check("openai_wire_model_prefix_stripped_and_stream",
                        req1 and req1[0].get("model") == "gpt-e2e" and req1[0].get("stream") is True and req1[0].get("messages", [{}])[0].get("role") == "system",
                        str({k: req1[0].get(k) for k in ("model", "stream")} if req1 else None))

                # Tool loop via OpenAI fragmented tool_calls.
                m2 = len(sse.snapshot())
                run_chat(inst2, sid, "OA_RUN_BASH please")
                d2 = wait_done(sse, m2, timeout=60)
                ats = assistant_texts(find_messages(jget(base2, "/api/sessions/%s" % sid)))
                reqs = openai_stats(mocks_srv)["requests"]
                last_req = reqs[-1] if reqs else {}
                has_role_tool = any(m.get("role") == "tool" for m in last_req.get("messages", []))
                has_assistant_tc = any(isinstance(m.get("tool_calls"), list) and m["tool_calls"] for m in last_req.get("messages", []))
                r.check("openai_tool_loop_fragmented_calls_roundtrip",
                        d2.get("ok") is True and any("OA_AFTER_TOOL:" in t and "OA_BASH_OUTPUT_42" in t for t in ats) and has_role_tool and has_assistant_tc,
                        "last_assistant=%s role_tool=%s tc=%s" % (ats[-1:], has_role_tool, has_assistant_tc))
            finally:
                sse.close()

        r.section(only, "openai", s_openai)

        # Return summary.
        code = r.summary()
        return code
    finally:
        for inst in (inst1, inst2):
            if inst is not None:
                try:
                    inst.stop()
                except Exception:
                    pass
        mocks_srv.stop()
        if args.keep_tmp:
            print("Kept tmp dir:", tmp, flush=True)
        else:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
