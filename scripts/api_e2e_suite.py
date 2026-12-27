#!/usr/bin/env python3
"""End-to-end API test suite for 0xSY-Agent (python stdlib only)."""

import argparse
import http.server
import json
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


class TestRunner:
    def __init__(self):
        self.passed = 0
        self.failed = 0
        self.skipped = 0
        self.lock = threading.Lock()

    def record(self, name, status, detail=""):
        with self.lock:
            if status == "PASS":
                self.passed += 1
            elif status == "FAIL":
                self.failed += 1
            else:
                self.skipped += 1
            suffix = f" - {detail}" if detail else ""
            print(f"[{status}] {name}{suffix}", flush=True)

    def pass_(self, name, detail=""):
        self.record(name, "PASS", detail)

    def fail(self, name, detail=""):
        self.record(name, "FAIL", detail)

    def skip(self, name, detail=""):
        self.record(name, "SKIP", detail)

    def check(self, name, cond, detail=""):
        if cond:
            self.pass_(name, detail)
        else:
            self.fail(name, detail)

    def summary(self):
        print(
            f"SUMMARY: {self.passed} passed, {self.failed} failed, {self.skipped} skipped",
            flush=True,
        )
        return 1 if self.failed else 0


def http_request(base_url, method, path, body=None, timeout=90):
    url = base_url.rstrip("/") + path
    data = None
    headers = {"Accept": "application/json"}
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with _OPENER.open(req, timeout=timeout) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as exc:
        try:
            raw = exc.read()
        except Exception:
            raw = b""
        return exc.code, raw
    except Exception as exc:
        return 0, str(exc).encode("utf-8")


def parse_json(raw):
    try:
        if isinstance(raw, bytes):
            raw = raw.decode("utf-8", "replace")
        return json.loads(raw)
    except Exception:
        return None


def find_keys(obj, targets):
    found = set()
    if isinstance(obj, dict):
        for key, value in obj.items():
            if key in targets:
                found.add(key)
            found |= find_keys(value, targets)
    elif isinstance(obj, list):
        for item in obj:
            found |= find_keys(item, targets)
    return found


def run_model_free_cases(runner, base_url, timeout):
    # 1) meta
    status, raw = http_request(base_url, "GET", "/api/meta", timeout=timeout)
    data = parse_json(raw)
    if status != 200 or not isinstance(data, dict):
        runner.fail("meta", f"status={status}")
    else:
        has_tools = isinstance(data.get("tools"), list)
        leaked = find_keys(data, {"api_key", "base_url"})
        ok = has_tools and not leaked
        detail = "" if ok else f"tools_list={has_tools} leaked={sorted(leaked)}"
        runner.check("meta", ok, detail)

    # 2) traffic_list
    status, raw = http_request(base_url, "GET", "/api/traffic?limit=10", timeout=timeout)
    data = parse_json(raw)
    if status != 200 or not isinstance(data, dict) or not isinstance(data.get("entries"), list):
        runner.fail("traffic_list", f"status={status}")
    else:
        entries = [e for e in data["entries"] if isinstance(e, dict)]
        ids = [e.get("id") for e in entries]
        try:
            ok = (
                len(entries) == len(data["entries"])
                and all(isinstance(i, (int, float)) for i in ids)
                and ids == sorted(ids, reverse=True)
            )
        except Exception:
            ok = False
        runner.check("traffic_list", ok, "" if ok else f"ids={ids}")

    # 3) traffic_bad_status
    status, _ = http_request(base_url, "GET", "/api/traffic?status=abc", timeout=timeout)
    runner.check("traffic_bad_status", status == 400, f"status={status}")

    # 4) traffic_404
    status, _ = http_request(base_url, "GET", "/api/traffic/99999999", timeout=timeout)
    runner.check("traffic_404", status == 404, f"status={status}")

    # 5) har_export
    status, raw = http_request(base_url, "GET", "/api/traffic/export.har", timeout=timeout)
    if status == 404:
        runner.skip("har_export", "status=404")
    elif status != 200:
        runner.fail("har_export", f"status={status}")
    else:
        data = parse_json(raw)
        log = data.get("log") if isinstance(data, dict) else None
        version = log.get("version") if isinstance(log, dict) else None
        runner.check("har_export", version == "1.2", f"log.version={version}")

    # 6) browser_status
    status, raw = http_request(base_url, "GET", "/api/browser/status", timeout=timeout)
    data = parse_json(raw)
    ok = status == 200 and isinstance(data, dict) and "running" in data
    runner.check("browser_status", ok, f"status={status}")

    # 7) ssrf_replay
    status, _ = http_request(
        base_url,
        "POST",
        "/api/traffic/replay",
        body={"url": "http://169.254.169.254/latest/meta-data", "method": "GET"},
        timeout=timeout,
    )
    if status == 403:
        runner.pass_("ssrf_replay", "blocked 403")
    elif status == 404:
        runner.skip("ssrf_replay", "endpoint missing 404")
    else:
        runner.fail("ssrf_replay", f"status={status}")


class SSEClient:
    def __init__(self, base_url, session_id, timeout):
        sid = urllib.parse.quote(str(session_id))
        self.url = base_url.rstrip("/") + f"/api/sessions/{sid}/events?since=0"
        self.timeout = max(float(timeout), 60.0)
        self.events = []
        self.lock = threading.Lock()
        self.stop_event = threading.Event()
        self.finished = False
        self.error = None
        self.resp = None
        self.thread = threading.Thread(target=self._run, daemon=True)

    def start(self):
        self.thread.start()

    def _run(self):
        req = urllib.request.Request(
            self.url, headers={"Accept": "text/event-stream"}, method="GET"
        )
        try:
            if self.stop_event.is_set():
                return
            self.resp = _OPENER.open(req, timeout=self.timeout)
            for raw_line in self.resp:
                if self.stop_event.is_set():
                    break
                line = raw_line.decode("utf-8", "replace").strip()
                if not line.startswith("data:"):
                    continue
                payload = line[5:].strip()
                if not payload:
                    continue
                try:
                    event = json.loads(payload)
                except Exception:
                    continue
                with self.lock:
                    self.events.append(event)
        except Exception as exc:
            if not self.stop_event.is_set():
                self.error = str(exc)
        finally:
            self.finished = True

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


def ev_get(event, key, default=None):
    if not isinstance(event, dict):
        return default
    if key in event:
        return event[key]
    for nested_key in ("data", "payload", "message"):
        nested = event.get(nested_key)
        if isinstance(nested, dict) and key in nested:
            return nested[key]
    return default


def ev_type(event):
    if not isinstance(event, dict):
        return None
    value = event.get("type")
    if value is None:
        value = ev_get(event, "type")
    if value is None:
        value = event.get("event")
    return value


def wait_for_event_index(sse, predicate, start_index, deadline):
    while True:
        events = sse.snapshot()
        for idx in range(start_index, len(events)):
            try:
                if predicate(events[idx]):
                    return idx, events[idx]
            except Exception:
                continue
        if sse.error or sse.finished or time.time() >= deadline:
            events = sse.snapshot()
            for idx in range(start_index, len(events)):
                try:
                    if predicate(events[idx]):
                        return idx, events[idx]
                except Exception:
                    continue
            return -1, None
        time.sleep(0.1)


def resolve_project_id(base_url, timeout):
    """Return an existing project id (default/first) or create one for session creation."""
    status, raw = http_request(base_url, "GET", "/api/projects", timeout=timeout)
    data = parse_json(raw)
    projects = data.get("projects") if isinstance(data, dict) else None
    if status == 200 and isinstance(projects, list) and projects:
        chosen = next(
            (p for p in projects if isinstance(p, dict) and p.get("is_default")),
            None,
        )
        if chosen is None:
            chosen = projects[0] if isinstance(projects[0], dict) else None
        project_id = chosen.get("id") if isinstance(chosen, dict) else None
        if project_id:
            return str(project_id), ""
    status, raw = http_request(
        base_url,
        "POST",
        "/api/projects",
        body={"name": "E2E API Suite"},
        timeout=timeout,
    )
    data = parse_json(raw)
    if status in (200, 201) and isinstance(data, dict):
        project = data.get("project") if isinstance(data.get("project"), dict) else data
        project_id = project.get("id") if isinstance(project, dict) else None
        if project_id:
            return str(project_id), ""
    return None, f"no project available (POST /api/projects status={status})"


def create_session(base_url, timeout):
    project_id, err = resolve_project_id(base_url, timeout)
    if not project_id:
        return None, err
    status, raw = http_request(
        base_url,
        "POST",
        "/api/sessions",
        body={"project_id": project_id},
        timeout=timeout,
    )
    if status not in (200, 201):
        return None, f"status={status}"
    data = parse_json(raw)
    sid = None
    if isinstance(data, dict):
        sid = data.get("id") or data.get("session_id")
        if sid is None and isinstance(data.get("session"), dict):
            sid = data["session"].get("id")
    if not sid:
        return None, f"no id in response: {data}"
    return str(sid), ""


def delete_session(base_url, session_id, timeout):
    if not session_id:
        return
    sid = urllib.parse.quote(str(session_id))
    try:
        http_request(
            base_url,
            "POST",
            f"/api/sessions/{sid}/abort",
            body={},
            timeout=timeout,
        )
    except Exception:
        pass
    time.sleep(0.6)
    try:
        http_request(base_url, "DELETE", f"/api/sessions/{sid}", timeout=timeout)
    except Exception:
        pass


def post_message(base_url, session_id, payload, timeout):
    sid = urllib.parse.quote(str(session_id))
    return http_request(
        base_url, "POST", f"/api/sessions/{sid}/messages", body=payload, timeout=timeout
    )


def gateway_case_queue(runner, base_url, timeout):
    name = "gateway_queue"
    session_id = None
    sse = None
    try:
        session_id, err = create_session(base_url, timeout)
        if not session_id:
            runner.fail(name, f"create session failed: {err}")
            return
        sse = SSEClient(base_url, session_id, timeout)
        sse.start()
        status, _ = post_message(
            base_url,
            session_id,
            {"content": "用 bash 跑 sleep 8 然后回复 A_OK", "client_id": "q1"},
            timeout,
        )
        if status not in (200, 201, 202):
            runner.fail(name, f"first message status={status}")
            return
        deadline = time.time() + timeout
        idx_rs, _ = wait_for_event_index(
            sse, lambda e: ev_type(e) == "run_start", 0, deadline
        )
        if idx_rs < 0:
            runner.fail(name, f"no run_start (sse_error={sse.error})")
            return
        status, raw = post_message(
            base_url,
            session_id,
            {"content": "只回复 QUEUE_OK", "client_id": "q2", "mode": "queue"},
            timeout,
        )
        data = parse_json(raw)
        accepted = data.get("accepted") if isinstance(data, dict) else None
        if status not in (200, 201, 202) or accepted != "queued":
            runner.fail(name, f"second response status={status} accepted={accepted}")
            return
        idx_um, _ = wait_for_event_index(
            sse,
            lambda e: ev_type(e) == "user_message" and ev_get(e, "client_id") == "q2",
            idx_rs + 1,
            deadline,
        )
        if idx_um < 0:
            runner.fail(name, f"no user_message client_id=q2 (sse_error={sse.error})")
            return

        def has_queue_ok(event):
            if ev_type(event) == "user_message":
                return False
            try:
                blob = json.dumps(event, ensure_ascii=False)
            except Exception:
                return False
            return "QUEUE_OK" in blob

        idx_ok, _ = wait_for_event_index(sse, has_queue_ok, idx_um + 1, deadline)
        if idx_ok < 0:
            runner.fail(
                name, f"no subsequent QUEUE_OK text (sse_error={sse.error})"
            )
            return
        runner.pass_(name)
    except Exception as exc:
        runner.fail(name, f"exception: {exc}")
    finally:
        if sse is not None:
            sse.close()
        delete_session(base_url, session_id, timeout)


def gateway_case_interrupt(runner, base_url, timeout):
    name = "gateway_interrupt"
    session_id = None
    sse = None
    try:
        session_id, err = create_session(base_url, timeout)
        if not session_id:
            runner.fail(name, f"create session failed: {err}")
            return
        sse = SSEClient(base_url, session_id, timeout)
        sse.start()
        status, _ = post_message(
            base_url,
            session_id,
            {"content": "用 bash 跑 sleep 25", "client_id": "i1"},
            timeout,
        )
        if status not in (200, 201, 202):
            runner.fail(name, f"first message status={status}")
            return
        deadline = time.time() + timeout
        idx_rs, _ = wait_for_event_index(
            sse, lambda e: ev_type(e) == "run_start", 0, deadline
        )
        if idx_rs < 0:
            runner.fail(name, f"no run_start (sse_error={sse.error})")
            return
        time.sleep(2)
        status, _ = post_message(
            base_url,
            session_id,
            {"content": "只回复 INTERRUPT_OK", "mode": "interrupt", "client_id": "i2"},
            timeout,
        )
        if status not in (200, 201, 202):
            runner.fail(name, f"interrupt message status={status}")
            return
        idx_done, _ = wait_for_event_index(
            sse,
            lambda e: ev_type(e) == "done" and ev_get(e, "cancelled") is True,
            idx_rs + 1,
            deadline,
        )
        idx_trig, _ = wait_for_event_index(
            sse,
            lambda e: ev_type(e) == "run_start" and ev_get(e, "trigger") == "interrupt",
            idx_rs + 1,
            deadline,
        )
        missing = []
        if idx_done < 0:
            missing.append("done(cancelled=true)")
        if idx_trig < 0:
            missing.append('run_start(trigger="interrupt")')
        if missing:
            runner.fail(
                name, "missing " + ", ".join(missing) + f" (sse_error={sse.error})"
            )
        else:
            runner.pass_(name)
    except Exception as exc:
        runner.fail(name, f"exception: {exc}")
    finally:
        if sse is not None:
            sse.close()
        delete_session(base_url, session_id, timeout)


class MockHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        pass

    def _send_json(self, status, obj):
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        query = urllib.parse.parse_qs(parsed.query)
        if path == "/api/meta":
            self._send_json(200, {"tools": [{"name": "bash"}, {"name": "read"}]})
        elif path == "/api/traffic":
            if query.get("status") == ["abc"]:
                self._send_json(400, {"error": "invalid status"})
            else:
                self._send_json(200, {"entries": [{"id": 3}, {"id": 2}, {"id": 1}]})
        elif path == "/api/traffic/99999999":
            self._send_json(404, {"error": "not found"})
        elif path == "/api/traffic/export.har":
            self._send_json(200, {"log": {"version": "1.2", "entries": []}})
        elif path == "/api/browser/status":
            self._send_json(200, {"running": False})
        else:
            self._send_json(404, {"error": "not found"})

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0") or "0")
        if length:
            self.rfile.read(length)
        path = urllib.parse.urlparse(self.path).path
        if path == "/api/traffic/replay":
            self._send_json(403, {"error": "ssrf blocked"})
        else:
            self._send_json(404, {"error": "not found"})

    def do_DELETE(self):
        length = int(self.headers.get("Content-Length", "0") or "0")
        if length:
            self.rfile.read(length)
        self._send_json(404, {"error": "not found"})


def run_self_test(timeout):
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), MockHandler)
    port = server.server_address[1]
    base_url = f"http://127.0.0.1:{port}"
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    runner = TestRunner()
    try:
        run_model_free_cases(runner, base_url, timeout)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
    rc = runner.summary()
    total = runner.passed + runner.failed + runner.skipped
    if runner.passed != total:
        print(f"SELF-TEST EXPECTED ALL PASS: {runner.passed}/{total} passed")
        rc = 1
    return rc


def main():
    parser = argparse.ArgumentParser(description="0xSY-Agent API E2E test suite")
    parser.add_argument("--base-url", default="http://127.0.0.1:8787")
    parser.add_argument("--gateway-check", action="store_true", default=False)
    parser.add_argument("--self-test", action="store_true", default=False)
    parser.add_argument("--timeout", type=float, default=90.0)
    args = parser.parse_args()
    if args.self_test:
        return run_self_test(args.timeout)
    runner = TestRunner()
    run_model_free_cases(runner, args.base_url, args.timeout)
    if args.gateway_check:
        gateway_case_queue(runner, args.base_url, args.timeout)
        gateway_case_interrupt(runner, args.base_url, args.timeout)
    return runner.summary()


if __name__ == "__main__":
    sys.exit(main())
