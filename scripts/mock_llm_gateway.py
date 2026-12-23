#!/usr/bin/env python3
"""Mock Anthropic Messages API gateway for testing retry/backoff/fallback."""
import argparse
import http.client
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

COUNTS = {}
COUNTS_LOCK = threading.Lock()


def bump_count(model):
    with COUNTS_LOCK:
        COUNTS[model] = COUNTS.get(model, 0) + 1
        return COUNTS[model]


def get_counts():
    with COUNTS_LOCK:
        return dict(COUNTS)


def reset_counts():
    with COUNTS_LOCK:
        COUNTS.clear()


def sse_stream_text(model, text):
    events = [
        ("message_start", {
            "type": "message_start",
            "message": {
                "id": "msg_mock", "type": "message", "role": "assistant",
                "model": model, "content": [], "stop_reason": None,
                "stop_sequence": None,
                "usage": {"input_tokens": 10, "output_tokens": 1},
            },
        }),
        ("content_block_start", {
            "type": "content_block_start", "index": 0,
            "content_block": {"type": "text", "text": ""},
        }),
        ("content_block_delta", {
            "type": "content_block_delta", "index": 0,
            "delta": {"type": "text_delta", "text": text},
        }),
        ("content_block_stop", {"type": "content_block_stop", "index": 0}),
        ("message_delta", {
            "type": "message_delta",
            "delta": {"stop_reason": "end_turn", "stop_sequence": None},
            "usage": {"output_tokens": 5},
        }),
        ("message_stop", {"type": "message_stop"}),
    ]
    return "".join(
        "event: %s\ndata: %s\n\n" % (name, json.dumps(data))
        for name, data in events
    )


def sse_stream_tool(model, tool_name):
    start = {
        "type": "message_start",
        "message": {
            "id": "msg_mock", "type": "message", "role": "assistant",
            "model": model, "content": [], "stop_reason": None,
            "stop_sequence": None,
            "usage": {"input_tokens": 10, "output_tokens": 1},
        },
    }
    cb_start = {
        "type": "content_block_start", "index": 0,
        "content_block": {
            "type": "tool_use", "id": "toolu_1",
            "name": tool_name, "input": {},
        },
    }
    cb_delta = {
        "type": "content_block_delta", "index": 0,
        "delta": {
            "type": "input_json_delta",
            "partial_json": json.dumps({"command": "echo hi"}),
        },
    }
    cb_stop = {"type": "content_block_stop", "index": 0}
    msg_delta = {
        "type": "message_delta",
        "delta": {"stop_reason": "tool_use", "stop_sequence": None},
        "usage": {"output_tokens": 5},
    }
    msg_stop = {"type": "message_stop"}
    events = [
        ("message_start", start), ("content_block_start", cb_start),
        ("content_block_delta", cb_delta), ("content_block_stop", cb_stop),
        ("message_delta", msg_delta), ("message_stop", msg_stop),
    ]
    return "".join(
        "event: %s\ndata: %s\n\n" % (name, json.dumps(data))
        for name, data in events
    )


def json_message(model, content, stop_reason="end_turn"):
    return {
        "id": "msg_mock", "type": "message", "role": "assistant",
        "model": model, "content": content, "stop_reason": stop_reason,
        "stop_sequence": None,
        "usage": {"input_tokens": 10, "output_tokens": 5},
    }


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        pass

    def _send(self, status, body, content_type, extra_headers=None):
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Connection", "close")
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _send_json(self, status, obj, extra_headers=None):
        self._send(status, json.dumps(obj), "application/json", extra_headers)

    def do_GET(self):
        if self.path == "/stats":
            self._send_json(200, {"counts": get_counts()})
            return
        self._send_json(404, {"error": "not found"})

    def do_POST(self):
        if self.path != "/v1/messages":
            self._send_json(404, {"error": "not found"})
            return
        auth_header = self.headers.get("authorization", "")
        bearer_key = auth_header[7:].strip() if auth_header.lower().startswith("bearer ") else ""
        if not (self.headers.get("x-api-key") or bearer_key):
            self._send_json(401, {"type": "error", "error": {
                "type": "authentication_error", "message": "missing api key"}})
            return
        length = int(self.headers.get("Content-Length", "0") or "0")
        raw = self.rfile.read(length) if length > 0 else b"{}"
        try:
            req = json.loads(raw or b"{}")
        except Exception:
            self._send_json(400, {"type": "error", "error": {
                "type": "invalid_request_error", "message": "bad json"}})
            return
        model = req.get("model", "mock-good")
        stream = req.get("stream", False)
        hit = bump_count(model)

        if "fail429" in model:
            if hit <= 2:
                self._send_json(429, {"type": "error", "error": {
                    "type": "rate_limit_error", "message": "mock rate limited"}},
                    {"Retry-After": "0"})
                return
            self._respond_text(model, "MOCK_GATEWAY_OK", stream)
            return
        if "fail500" in model:
            self._send_json(500, {"type": "error", "error": {
                "type": "api_error", "message": "mock overloaded"}})
            return
        if "flaky401" in model:
            self._send_json(401, {"type": "error", "error": {
                "type": "authentication_error", "message": "mock 401"}})
            return
        if "echo-tool" in model:
            if hit == 1:
                tools = req.get("tools") or []
                name = "bash"
                if isinstance(tools, list) and tools and isinstance(tools[0], dict):
                    name = tools[0].get("name", "bash")
                if stream:
                    self._send(200, sse_stream_tool(model, name), "text/event-stream")
                else:
                    content = [{"type": "tool_use", "id": "toolu_1",
                                "name": name, "input": {"command": "echo hi"}}]
                    self._send_json(200, json_message(model, content, "tool_use"))
                return
            self._respond_text(model, "TOOL_DONE", stream)
            return
        self._respond_text(model, "MOCK_GATEWAY_OK", stream)

    def _respond_text(self, model, text, stream):
        if stream:
            self._send(200, sse_stream_text(model, text), "text/event-stream")
        else:
            self._send_json(200, json_message(model, [{"type": "text", "text": text}]))


def make_server(host, port):
    srv = ThreadingHTTPServer((host, port), Handler)
    srv.daemon_threads = True
    return srv


def self_test():
    reset_counts()
    srv = make_server("127.0.0.1", 0)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()

    def post(model, stream=True, tools=None):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        payload = {"model": model, "stream": stream, "max_tokens": 32}
        if tools:
            payload["tools"] = tools
        body = json.dumps(payload)
        conn.request("POST", "/v1/messages", body, {
            "x-api-key": "mock-key", "Content-Type": "application/json"})
        resp = conn.getresponse()
        data = resp.read().decode("utf-8")
        status = resp.status
        conn.close()
        return status, data

    ok = True

    def check(cond, msg):
        nonlocal ok
        if not cond:
            ok = False
            print("FAIL:", msg)

    try:
        s1, b1 = post("fail429")
        s2, b2 = post("fail429")
        s3, b3 = post("fail429")
        check(s1 == 429, "fail429 1st expected 429 got %s" % s1)
        check(s2 == 429, "fail429 2nd expected 429 got %s" % s2)
        check(s3 == 200 and "MOCK_GATEWAY_OK" in b3,
              "fail429 3rd expected 200 SSE, got %s" % s3)
        for _ in range(3):
            s5, _ = post("fail500")
            check(s5 == 500, "fail500 expected 500 got %s" % s5)
        s4, _ = post("flaky401")
        check(s4 == 401, "flaky401 expected 401 got %s" % s4)
        sg, bg = post("mock-good")
        check(sg == 200 and "MOCK_GATEWAY_OK" in bg,
              "mock-good expected 200 SSE, got %s" % sg)
        st1, bt1 = post("echo-tool", tools=[{"name": "bash"}])
        check(st1 == 200 and "toolu_1" in bt1, "echo-tool 1st expected tool_use")
        st2, bt2 = post("echo-tool", tools=[{"name": "bash"}])
        check(st2 == 200 and "TOOL_DONE" in bt2, "echo-tool 2nd expected TOOL_DONE")

        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request("GET", "/stats")
        resp = conn.getresponse()
        stats = json.loads(resp.read().decode("utf-8"))
        conn.close()
        counts = stats.get("counts", {})
        check(counts.get("fail429") == 3, "fail429 count expected 3 got %s"
              % counts.get("fail429"))
        check(counts.get("fail500") == 3, "fail500 count expected 3")
        check(counts.get("flaky401") == 1, "flaky401 count expected 1")
        check(counts.get("mock-good") == 1, "mock-good count expected 1")
    finally:
        srv.shutdown()
        srv.server_close()

    if ok:
        print("MOCK_GW_OK")
        return 0
    return 1


def main():
    parser = argparse.ArgumentParser(description="Mock LLM gateway")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--self-test", action="store_true", default=False)
    args = parser.parse_args()

    if args.self_test:
        raise SystemExit(self_test())

    reset_counts()
    srv = make_server(args.host, args.port)
    port = srv.server_address[1]
    print("LISTENING http://%s:%d" % (args.host, port), flush=True)
    print("KEY mock-key", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.shutdown()
        srv.server_close()


if __name__ == "__main__":
    main()
