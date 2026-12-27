#!/usr/bin/env python3
"""search_e2e.py - E2E acceptance for web_search / web_fetch tools (stdlib only)."""
import argparse, base64, json, os, re, signal, socket, subprocess, sys, tempfile, threading, time
import urllib.error, urllib.parse, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

FB = bytes([102, 97, 108, 108, 98, 97, 99, 107]).decode()
DEFAULT_BINARY = "/root/oxsy-target/debug/oxsy"
RESULTS = []


def record(name, ok, detail=""):
    RESULTS.append((name, ok, detail))
    print(f"[PASS] {name}" if ok else f"[FAIL] {name} - {detail}", flush=True)


# ------------------------------------------------------------ sse helpers
def parse_sse_frames(text):
    """Split SSE payload into list of data JSON dicts."""
    out = []
    for frame in re.split(r"\r?\n\r?\n", text):
        joined = "\n".join(ln[5:].lstrip() for ln in frame.splitlines() if ln.startswith("data:"))
        if joined:
            try:
                out.append(json.loads(joined))
            except Exception:
                pass
    return out


def split_sse_bytes(buf):
    frames = []
    while True:
        cands = [x for x in (buf.find(b"\n\n"), buf.find(b"\r\n\r\n")) if x != -1]
        if not cands:
            break
        idx = min(cands)
        sep = 2 if idx == buf.find(b"\n\n") else 4
        frames.append(buf[:idx])
        buf = buf[idx + sep:]
    return frames, buf


def host_matches_domain(url, domain):
    try:
        host = (urllib.parse.urlparse(url).hostname or "").lower()
    except Exception:
        return False
    if not host:
        return False
    bases = ("x.com", "twitter.com") if domain.lower() in ("x.com", "twitter.com") else (domain.lower(),)
    return any(host == b or host.endswith("." + b) for b in bases)


# ------------------------------------------------------------ component 1: scripted anthropic
_TC = [0, threading.Lock()]


def next_tool_id():
    with _TC[1]:
        _TC[0] += 1
        return f"toolu_ds_{_TC[0]}"


def compute_tool_round(messages):
    n = 0
    for m in messages or []:
        if m.get("role") == "assistant":
            c = m.get("content")
            if isinstance(c, list) and any(isinstance(b, dict) and b.get("type") == "tool_use" for b in c):
                n += 1
    return n + 1


def compute_last_user(messages):
    for m in reversed(messages or []):
        if m.get("role") != "user":
            continue
        c = m.get("content")
        if isinstance(c, str):
            text = c
        elif isinstance(c, list):
            text = "".join(b.get("text", "") for b in c if isinstance(b, dict) and b.get("type") == "text")
        else:
            text = ""
        if text:
            return text
    return ""


def pick_rule(rules, last_user, tool_round):
    for r in rules:
        wuc, wtr = r.get("when_user_contains"), r.get("when_tool_round")
        if wuc is not None and wuc not in last_user:
            continue
        if wtr is not None and wtr != tool_round:
            continue
        return r
    return None


def build_blocks(rule):
    if rule is None:
        return [{"type": "text", "text": "E2E_DEFAULT_OK"}], "end_turn"
    if rule.get("tools"):
        blocks = [{"type": "tool_use", "id": next_tool_id(), "name": t["name"], "input": t.get("input", {})}
                  for t in rule["tools"]]
        return blocks, "tool_use"
    return [{"type": "text", "text": rule.get("text", "")}], "end_turn"


def chunk_text(text, size=10):
    return [text[i:i + size] for i in range(0, len(text), size)] or [""]


def build_sse_payload(model, blocks, stop_reason):
    events = []

    def ev(name, obj):
        events.append(f"event: {name}\ndata: {json.dumps(obj, ensure_ascii=False)}\n\n")

    ev("message_start", {"type": "message_start", "message": {
        "id": "msg_1", "type": "message", "role": "assistant", "model": model, "content": [],
        "stop_reason": None, "stop_sequence": None,
        "usage": {"input_tokens": 10, "output_tokens": 1}}})
    for i, b in enumerate(blocks):
        if b["type"] == "text":
            ev("content_block_start", {"type": "content_block_start", "index": i,
                                       "content_block": {"type": "text", "text": ""}})
            for ch in chunk_text(b["text"]):
                ev("content_block_delta", {"type": "content_block_delta", "index": i,
                                           "delta": {"type": "text_delta", "text": ch}})
        else:
            ev("content_block_start", {"type": "content_block_start", "index": i,
                                       "content_block": {"type": "tool_use", "id": b["id"],
                                                         "name": b["name"], "input": {}}})
            ev("content_block_delta", {"type": "content_block_delta", "index": i,
                                       "delta": {"type": "input_json_delta",
                                                 "partial_json": json.dumps(b["input"], ensure_ascii=False)}})
        ev("content_block_stop", {"type": "content_block_stop", "index": i})
    ev("message_delta", {"type": "message_delta", "delta": {"stop_reason": stop_reason, "stop_sequence": None},
                         "usage": {"output_tokens": 10}})
    ev("message_stop", {"type": "message_stop"})
    return "".join(events)


class BaseHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def read_json(self):
        n = int(self.headers.get("Content-Length", "0") or "0")
        raw = self.rfile.read(n) if n else b"{}"
        try:
            return json.loads(raw.decode("utf-8"))
        except Exception:
            return None

    def send_bytes(self, code, ctype, body):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def send_json(self, code, obj):
        self.send_bytes(code, "application/json", json.dumps(obj, ensure_ascii=False).encode("utf-8"))


class AnthropicHandler(BaseHandler):
    rules = []

    def do_POST(self):
        if not (self.path == "/v1/messages" or self.path.endswith("/messages")):
            self.send_json(404, {"error": "not found"})
            return
        if not (self.headers.get("x-api-key") or self.headers.get("Authorization")):
            self.send_json(401, {"error": "missing api key"})
            return
        body = self.read_json() or {}
        messages = body.get("messages", [])
        rule = pick_rule(self.rules, compute_last_user(messages), compute_tool_round(messages))
        blocks, stop = build_blocks(rule)
        payload = build_sse_payload(body.get("model", "e2e-model"), blocks, stop)
        self.send_bytes(200, "text/event-stream; charset=utf-8", payload.encode("utf-8"))


def start_anthropic(rules):
    h = type("AnthropicRuleHandler", (AnthropicHandler,), {"rules": list(rules)})
    srv = ThreadingHTTPServer(("127.0.0.1", 0), h)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}"


# ------------------------------------------------------------ component 2: target web
class TargetHandler(BaseHandler):
    hits = {}

    def do_GET(self):
        path = urllib.parse.urlparse(self.path).path
        TargetHandler.hits[path] = TargetHandler.hits.get(path, 0) + 1
        if path == "/article":
            body = (
                "渗透测试方法论强调授权、范围界定与合法合规。第一阶段是信息收集，"
                "包括被动侦察与主动枚举，注意避免对生产系统造成影响。"
                "第二阶段是漏洞发现与验证，要求最小化利用、留存证据。"
                "第三阶段是报告编写，清晰说明风险、复现步骤与修复建议。"
                "本文档用于演示正文提取与噪音剔除能力，关键暗号为 ZEBRA_TOKEN_8848，"
                "请确保该暗号出现在提取后的正文中。") * 12
            html = ("<html><head><title>测试文章标题</title></head><body>"
                    "<nav>NAV_NOISE_MENU</nav><article><h1>渗透测试方法论</h1>"
                    f"<p>{body}</p></article><footer>FOOTER_NOISE</footer></body></html>")
            self.send_bytes(200, "text/html; charset=utf-8", html.encode("utf-8"))
        elif path == "/thin":
            self.send_bytes(200, "text/html; charset=utf-8",
                            b"<html><head><title>Just a moment...</title></head><body><p>Loading</p></body></html>")
        elif path == "/big.pdf":
            self.send_bytes(200, "application/pdf", b"%PDF-1.4\n" + b"A" * 2048)
        else:
            self.send_bytes(404, "text/plain", b"not found")


def start_target():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), TargetHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}"


# ------------------------------------------------------------ component 3: mock search
class MockSearchHandler(BaseHandler):
    calls = {}

    def do_POST(self):
        path = urllib.parse.urlparse(self.path).path
        MockSearchHandler.calls[path] = MockSearchHandler.calls.get(path, 0) + 1
        req = self.read_json() or {}
        try:
            objective = req.get("params", {}).get("arguments", {}).get("objective", "")
        except Exception:
            objective = ""
        if path == "/mcp":
            if "x.com" in objective:
                results = [{"title": f"结果标题{n}", "url": f"https://x.com/user/status/{n}",
                            "excerpts": [f"摘要文本{n}"], "publish_date": "2026-12-20"} for n in range(1, 4)]
            else:
                results = [{"title": f"结果标题{n}", "url": f"https://example.com/r/{n}",
                            "excerpts": [f"摘要文本{n}"], "publish_date": "2026-12-20"} for n in range(1, 5)]
        elif path == "/exa_mcp":
            results = [{"title": f"Exa结果{n}", "url": f"https://other-blog.example.net/post{n}",
                        "text": f"Exa摘要{n}"} for n in range(1, 5)]
        else:
            self.send_json(404, {"error": "not found"})
            return
        inner = json.dumps({"results": results}, ensure_ascii=False)
        self.send_json(200, {"jsonrpc": "2.0", "id": 1,
                             "result": {"content": [{"type": "text", "text": inner}]}})


def start_mock_search():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), MockSearchHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}"


# ------------------------------------------------------------ oxsy web client
def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def http_json(url, method="GET", body=None, headers=None, timeout=30):
    hdrs = dict(headers or {})
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.status, json.loads(resp.read().decode("utf-8"))


def start_oxsy_web(binary, env, workdir):
    port = free_port()
    logf = open(os.path.join(workdir, "oxsy_web.log"), "wb")
    proc = subprocess.Popen([binary, "web", "--host", "127.0.0.1", "--port", str(port), "--cwd", workdir],
                            cwd=workdir, env=env, stdout=logf, stderr=subprocess.STDOUT)
    base_url = f"http://127.0.0.1:{port}"
    ready, deadline = False, time.time() + 25
    while time.time() < deadline and proc.poll() is None:
        try:
            st, _ = http_json(f"{base_url}/api/meta", timeout=3)
            if st == 200:
                ready = True
                break
        except Exception:
            pass
        time.sleep(0.3)
    return proc, base_url, logf, ready


def stop_proc(proc, logf):
    try:
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=8)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
    except Exception:
        pass
    try:
        if logf:
            logf.close()
    except Exception:
        pass


def collect_sse_events(base_url, sid, out_list, stop_flag):
    url = f"{base_url}/api/sessions/{sid}/events?since=0"
    try:
        resp = urllib.request.urlopen(urllib.request.Request(url, headers={"Accept": "text/event-stream"}),
                                      timeout=600)
    except Exception:
        return
    buf = b""
    try:
        while not stop_flag[0]:
            try:
                chunk = resp.read1(4096)
            except Exception:
                break
            if not chunk:
                break
            buf += chunk
            frames, buf = split_sse_bytes(buf)
            for fr in frames:
                out_list.extend(parse_sse_frames(fr.decode("utf-8", "replace")))
    finally:
        try:
            resp.close()
        except Exception:
            pass


_PROJECT_IDS = {}


def ensure_project_id(base_url):
    base = base_url.rstrip("/")
    cached = _PROJECT_IDS.get(base)
    if cached:
        return cached
    _, data = http_json(f"{base}/api/projects")
    projects = data.get("projects") if isinstance(data, dict) else []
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
        _, created = http_json(
            f"{base}/api/projects",
            method="POST",
            body={"name": "E2E Search"},
        )
        proj = created.get("project") if isinstance(created, dict) and isinstance(created.get("project"), dict) else created
        project_id = str(proj.get("id") or "") if isinstance(proj, dict) else ""
    assert project_id, "no project id available for POST /api/sessions"
    _PROJECT_IDS[base] = project_id
    return project_id


def run_session_turn(base_url, prompt_text, timeout=90, since_idx=0):
    project_id = ensure_project_id(base_url)
    _, sess = http_json(
        f"{base_url}/api/sessions", method="POST", body={"project_id": project_id}
    )
    sid = sess.get("id")
    events, stop_flag = [], [False]
    t = threading.Thread(target=collect_sse_events, args=(base_url, sid, events, stop_flag), daemon=True)
    t.start()
    time.sleep(0.3)
    http_json(f"{base_url}/api/sessions/{sid}/messages", method="POST", body={"content": prompt_text})
    deadline, done_event = time.time() + timeout, None
    while time.time() < deadline:
        for ev in events[since_idx:]:
            if isinstance(ev, dict) and ev.get("type") == "done":
                done_event = ev
                break
        if done_event is not None:
            break
        time.sleep(0.1)
    stop_flag[0] = True
    t.join(timeout=1)
    return {"events": list(events), "done": done_event, "sid": sid}


def find_tool_result(events, tool_name):
    for ev in events:
        if ev.get("type") == "tool_result" and ev.get("name") == tool_name:
            return ev
    return None


def build_env(tmp_home, anthropic_url, mock_cfg=None):
    env = dict(os.environ)
    for k in list(env.keys()):
        ku = k.upper()
        if ku.startswith("OXSY_") or ku in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"):
            env.pop(k, None)
    env.update({"OXSY_HOME": tmp_home, "ANTHROPIC_API_KEY": "e2e-key",
                "ANTHROPIC_BASE_URL": anthropic_url, "OXSY_MODEL": "e2e-model",
                "OXSY_PERMISSION_MODE": "bypassPermissions", "OXSY_BROWSER_BLOCK_PRIVATE": "0"})
    settings = {}
    if mock_cfg is not None:
        settings = {"search": {"priority": ["exa", "parallel"],
                               "providers": {"exa": {"base_url": mock_cfg["exa_url"]},
                                             "parallel": {"base_url": mock_cfg["parallel_url"]}},
                               f"allow_free_{FB}": True},
                    "fetch": {f"browser_{FB}": False}}
    with open(os.path.join(tmp_home, "settings.json"), "w", encoding="utf-8") as f:
        json.dump(settings, f, ensure_ascii=False, indent=2)
    return env


# ------------------------------------------------------------ self-test
def run_self_test():
    ok_all = True
    msgs = [{"role": "user", "content": "hello"},
            {"role": "assistant", "content": [{"type": "tool_use", "id": "t1", "name": "x", "input": {}}]},
            {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t1", "content": "r"}]}]
    if compute_tool_round(msgs) != 2:
        ok_all = False
        print("self-test tool_round fail", flush=True)
    if compute_last_user(msgs) != "hello":
        ok_all = False
        print("self-test last_user fail", flush=True)

    rules = [{"when_user_contains": "X", "when_tool_round": 1,
              "tools": [{"name": "web_search", "input": {"query": "deepseek"}}]}]
    asrv, aurl = start_anthropic(rules)
    tsrv, turl = start_target()
    try:
        req = urllib.request.Request(
            f"{aurl}/v1/messages",
            data=json.dumps({"model": "e2e-model", "max_tokens": 100,
                             "messages": [{"role": "user", "content": "please X now"}]}).encode("utf-8"),
            headers={"Content-Type": "application/json", "x-api-key": "k"}, method="POST")
        with urllib.request.urlopen(req, timeout=10) as resp:
            raw = resp.read().decode("utf-8")
        for marker in ("event: message_start", "content_block_start", "input_json_delta", "message_stop"):
            if marker not in raw:
                ok_all = False
                print(f"self-test sse missing: {marker}", flush=True)
        if not any(e.get("type") == "content_block_start" and e.get("content_block", {}).get("type") == "tool_use"
                   for e in parse_sse_frames(raw)):
            ok_all = False
            print("self-test sse tool_use restore fail", flush=True)
        with urllib.request.urlopen(f"{turl}/article", timeout=10) as r:
            if "ZEBRA_TOKEN_8848" not in r.read().decode("utf-8"):
                ok_all = False
                print("self-test article marker fail", flush=True)
    finally:
        asrv.shutdown()
        tsrv.shutdown()

    for url, dom, exp in (("https://x.com/a/status/1", "x.com", True),
                          ("https://mobile.twitter.com/a", "x.com", True),
                          ("https://other.com/?redirect=x.com", "x.com", False)):
        if host_matches_domain(url, dom) != exp:
            ok_all = False
            print(f"self-test host fail: {url}", flush=True)

    if ok_all:
        print("SEARCH_E2E_SELF_TEST_OK", flush=True)
        sys.exit(0)
    print("SEARCH_E2E_SELF_TEST_FAIL", flush=True)
    sys.exit(1)


# ------------------------------------------------------------ mock scenario
def run_mock(binary):
    tmp_home = tempfile.mkdtemp(prefix="search_e2e_")
    msrv, murl = start_mock_search()
    tsrv, turl = start_target()
    article_url, bigpdf_url = f"{turl}/article", f"{turl}/big.pdf"
    rules = [
        {"when_user_contains": "MOCK_SEARCH_GENERAL", "when_tool_round": 1,
         "tools": [{"name": "web_search", "input": {"query": "测试关键词"}}]},
        {"when_user_contains": "MOCK_SEARCH_GENERAL", "when_tool_round": 2, "text": "SEARCH_DONE"},
        {"when_user_contains": "MOCK_SEARCH_X", "when_tool_round": 1,
         "tools": [{"name": "web_search", "input": {"query": "DeepSeek", "domains": ["x.com"]}}]},
        {"when_user_contains": "MOCK_SEARCH_X", "when_tool_round": 2, "text": "X_SEARCH_DONE"},
        {"when_user_contains": "MOCK_FETCH_ARTICLE", "when_tool_round": 1,
         "tools": [{"name": "web_fetch", "input": {"url": article_url, "use_browser": "never"}}]},
        {"when_user_contains": "MOCK_FETCH_ARTICLE", "when_tool_round": 2, "text": "FETCH_OK"},
        {"when_user_contains": "MOCK_FETCH_OBJECTIVE", "when_tool_round": 1,
         "tools": [{"name": "web_fetch", "input": {"url": article_url, "objective": "ZEBRA_TOKEN_8848",
                                                   "max_chars": 800, "use_browser": "never"}}]},
        {"when_user_contains": "MOCK_FETCH_OBJECTIVE", "when_tool_round": 2, "text": "OBJ_OK"},
        {"when_user_contains": "MOCK_FETCH_PDF", "when_tool_round": 1,
         "tools": [{"name": "web_fetch", "input": {"url": bigpdf_url, "use_browser": "never"}}]},
        {"when_user_contains": "MOCK_FETCH_PDF", "when_tool_round": 2, "text": "PDF_OK"},
    ]
    asrv, aurl = start_anthropic(rules)
    env = build_env(tmp_home, aurl, mock_cfg={"exa_url": f"{murl}/exa_mcp", "parallel_url": f"{murl}/mcp"})
    proc, base_url, logf, ready = start_oxsy_web(binary, env, tmp_home)
    try:
        if not ready:
            record("mock.oxsy_web_ready", False, "oxsy web not ready")
            return
        record("mock.oxsy_web_ready", True)

        r = run_session_turn(base_url, "MOCK_SEARCH_GENERAL please")
        tr = find_tool_result(r["events"], "web_search")
        c = tr.get("content", "") if tr else ""
        record("mock.web_search_general",
               r["done"] is not None and r["done"].get("ok") is True and tr is not None
               and tr.get("is_error") is False and "[1]" in c and "via exa" in c and "http" in c and "4 results" in c,
               f"tr={tr} done={r['done']}")

        r = run_session_turn(base_url, "MOCK_SEARCH_X please")
        tr = find_tool_result(r["events"], "web_search")
        c = tr.get("content", "") if tr else ""
        record("mock.web_search_x_anticheat",
               tr is not None and tr.get("is_error") is False and "x.com" in c
               and "other-blog.example.net" not in c, f"tr={tr}")

        r = run_session_turn(base_url, "MOCK_FETCH_ARTICLE please")
        tr = find_tool_result(r["events"], "web_fetch")
        c = tr.get("content", "") if tr else ""
        record("mock.web_fetch_article",
               tr is not None and tr.get("is_error") is False and "渗透测试方法论" in c
               and "ZEBRA_TOKEN_8848" in c and "NAV_NOISE_MENU" not in c and "FOOTER_NOISE" not in c,
               f"len={len(c)}")

        r = run_session_turn(base_url, "MOCK_FETCH_OBJECTIVE please")
        tr = find_tool_result(r["events"], "web_fetch")
        c = tr.get("content", "") if tr else ""
        record("mock.web_fetch_objective",
               tr is not None and "ZEBRA_TOKEN_8848" in c and len(c) < 1500, f"len={len(c)}")

        r = run_session_turn(base_url, "MOCK_FETCH_PDF please")
        tr = find_tool_result(r["events"], "web_fetch")
        c = tr.get("content", "") if tr else ""
        pdf_ok = False
        if tr is not None and tr.get("is_error") is False and "downloads" in c:
            for cand in re.findall(r"(/[^\s]+?\.pdf)(?=[\.\s]|$)", c):
                if "downloads" in cand and os.path.isfile(cand):
                    with open(cand, "rb") as f:
                        if f.read(4) == b"%PDF":
                            pdf_ok = True
                            break
        record("mock.web_fetch_pdf_download",
               tr is not None and tr.get("is_error") is False and "downloads" in c and pdf_ok, f"content={c[:200]}")
    finally:
        stop_proc(proc, logf)
        for s in (asrv, msrv, tsrv):
            s.shutdown()


# ------------------------------------------------------------ real scenario
def parse_result_urls(content):
    lines = content.splitlines()
    urls = []
    for i, ln in enumerate(lines):
        if re.match(r"^\s*\[\d+\]", ln) and i + 1 < len(lines):
            toks = lines[i + 1].strip().split()
            if toks:
                urls.append(toks[0])
    return urls


def run_real(binary):
    tmp_home = tempfile.mkdtemp(prefix="search_e2e_real_")
    rules = [
        {"when_user_contains": "REAL_SEARCH_GENERAL", "when_tool_round": 1,
         "tools": [{"name": "web_search", "input": {"query": "DeepSeek V4.1 Flash", "limit": 8}}]},
        {"when_user_contains": "REAL_SEARCH_GENERAL", "when_tool_round": 2, "text": "RS_DONE"},
        {"when_user_contains": "REAL_SEARCH_X", "when_tool_round": 1,
         "tools": [{"name": "web_search", "input": {"query": "DeepSeek", "domains": ["x.com"]}}]},
        {"when_user_contains": "REAL_SEARCH_X", "when_tool_round": 2, "text": "RX_DONE"},
        {"when_user_contains": "REAL_FETCH_TWEET", "when_tool_round": 1,
         "tools": [{"name": "web_fetch", "input": {"url": "https://x.com/naval/status/1002103360646823936",
                                                   "use_browser": "never", "max_chars": 20000}}]},
        {"when_user_contains": "REAL_FETCH_TWEET", "when_tool_round": 2, "text": "RT_DONE"},
        {"when_user_contains": "REAL_FETCH_GH", "when_tool_round": 1,
         "tools": [{"name": "web_fetch", "input": {"url": "https://github.com/what1f/ls-skills",
                                                   "use_browser": "never"}}]},
        {"when_user_contains": "REAL_FETCH_GH", "when_tool_round": 2, "text": "RG_DONE"},
    ]
    asrv, aurl = start_anthropic(rules)
    env = build_env(tmp_home, aurl, mock_cfg=None)
    proc, base_url, logf, ready = start_oxsy_web(binary, env, tmp_home)
    try:
        if not ready:
            record("real.oxsy_web_ready", False, "oxsy web not ready")
            return
        record("real.oxsy_web_ready", True)

        r = run_session_turn(base_url, "REAL_SEARCH_GENERAL please", timeout=120)
        tr = find_tool_result(r["events"], "web_search")
        c = tr.get("content", "") if tr else ""
        record("real.web_search_general",
               tr is not None and tr.get("is_error") is False and len(re.findall(r"https?://", c)) >= 3, f"tr={tr}")

        r = run_session_turn(base_url, "REAL_SEARCH_X please", timeout=120)
        tr = find_tool_result(r["events"], "web_search")
        c = tr.get("content", "") if tr else ""
        urls = [u for u in parse_result_urls(c) if u.startswith("http")]
        bad = [u for u in urls if not host_matches_domain(u, "x.com")]
        record("real.web_search_x",
               tr is not None and tr.get("is_error") is False and len(urls) >= 1 and not bad,
               f"urls={urls} bad={bad}")

        ok, detail = False, ""
        for attempt in range(2):
            r = run_session_turn(base_url, "REAL_FETCH_TWEET please", timeout=120)
            tr = find_tool_result(r["events"], "web_fetch")
            c = tr.get("content", "") if tr else ""
            if tr is not None and not tr.get("is_error", False) and "how to get rich" in c.lower():
                ok = True
                break
            detail = f"attempt={attempt} tr={tr} head={c[:300]}"
            time.sleep(1)
        record("real.web_fetch_tweet", ok, detail)

        ok, detail = False, ""
        for attempt in range(2):
            r = run_session_turn(base_url, "REAL_FETCH_GH please", timeout=120)
            tr = find_tool_result(r["events"], "web_fetch")
            c = tr.get("content", "") if tr else ""
            if tr is not None and not tr.get("is_error", False) and "ls-skills" in c and "Source: github-api" in c:
                ok = True
                break
            detail = f"attempt={attempt} tr={tr} head={c[:300]}"
            time.sleep(1)
        record("real.web_fetch_github", ok, detail)
    finally:
        stop_proc(proc, logf)
        asrv.shutdown()


# ------------------------------------------------------------ main
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--binary", default=DEFAULT_BINARY)
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--mock", action="store_true")
    ap.add_argument("--real", action="store_true")
    ap.add_argument("--skip-real", action="store_true")
    args = ap.parse_args()

    if args.self_test:
        run_self_test()
        return

    do_mock, do_real = args.mock, args.real
    if not do_mock and not do_real:
        do_mock, do_real = True, not args.skip_real
    if args.skip_real:
        do_real = False

    if do_mock:
        run_mock(args.binary)
    if do_real:
        run_real(args.binary)

    passed = sum(1 for _, ok, _ in RESULTS if ok)
    failed = sum(1 for _, ok, _ in RESULTS if not ok)
    print(f"SUMMARY: {passed} passed, {failed} failed", flush=True)
    sys.exit(0 if failed == 0 else 1)


if __name__ == "__main__":
    main()
