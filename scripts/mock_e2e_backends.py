#!/usr/bin/env python3
"""Deterministic mock backends for end-to-end verification (stdlib only).

Provides three independent HTTP servers in one process:
1. Scripted Anthropic Messages API gateway (SSE, rules via POST /__rules).
2. Streamable HTTP MCP server (JSON or SSE responses, Mcp-Session-Id, GET stream
   for server notifications such as notifications/tools/list_changed, 404 expiry).
3. OpenAI-compatible /v1/chat/completions streaming server (fragmented tool_calls,
   reasoning_content, image_url input inspection, raw request capture).

Run `--self-test` to exercise all three servers in-process and exit.
"""
import argparse
import base64
import json
import queue
import re
import threading
import time
import urllib.request
import urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def sse_event(event_name, data_obj):
    if event_name:
        return "event: %s\ndata: %s\n\n" % (event_name, json.dumps(data_obj))
    return "data: %s\n\n" % json.dumps(data_obj)


def anthropic_sse(model, blocks, stop_reason, usage_in=25, usage_out=12):
    msg = {
        "id": "msg_e2e_%d" % int(time.time() * 1000 % 1000000000),
        "type": "message",
        "role": "assistant",
        "model": model,
        "content": [],
        "stop_reason": None,
        "stop_sequence": None,
        "usage": {"input_tokens": usage_in, "output_tokens": 1},
    }
    out = [sse_event("message_start", {"type": "message_start", "message": msg})]
    for idx, block in enumerate(blocks):
        btype = block.get("type")
        if btype == "text":
            out.append(sse_event("content_block_start", {
                "type": "content_block_start", "index": idx,
                "content_block": {"type": "text", "text": ""},
            }))
            text = block.get("text", "")
            # Split text into small deltas to exercise streaming accumulation.
            pieces = [text[i:i + 17] for i in range(0, len(text), 17)] or [""]
            for piece in pieces:
                out.append(sse_event("content_block_delta", {
                    "type": "content_block_delta", "index": idx,
                    "delta": {"type": "text_delta", "text": piece},
                }))
        elif btype == "tool_use":
            out.append(sse_event("content_block_start", {
                "type": "content_block_start", "index": idx,
                "content_block": {
                    "type": "tool_use",
                    "id": block["id"],
                    "name": block["name"],
                    "input": {},
                },
            }))
            raw = json.dumps(block.get("input", {}), ensure_ascii=False)
            for i in range(0, len(raw), 23):
                out.append(sse_event("content_block_delta", {
                    "type": "content_block_delta", "index": idx,
                    "delta": {"type": "input_json_delta", "partial_json": raw[i:i + 23]},
                }))
        elif btype == "thinking":
            out.append(sse_event("content_block_start", {
                "type": "content_block_start", "index": idx,
                "content_block": {"type": "thinking", "thinking": "", "signature": ""},
            }))
            out.append(sse_event("content_block_delta", {
                "type": "content_block_delta", "index": idx,
                "delta": {"type": "thinking_delta", "thinking": block.get("thinking", "")},
            }))
            out.append(sse_event("content_block_delta", {
                "type": "content_block_delta", "index": idx,
                "delta": {"type": "signature_delta", "signature": "sig_e2e"},
            }))
        else:
            continue
        out.append(sse_event("content_block_stop", {"type": "content_block_stop", "index": idx}))
    out.append(sse_event("message_delta", {
        "type": "message_delta",
        "delta": {"stop_reason": stop_reason, "stop_sequence": None},
        "usage": {"output_tokens": usage_out},
    }))
    out.append(sse_event("message_stop", {"type": "message_stop"}))
    return "".join(out)


def _content_to_text(content):
    if isinstance(content, str):
        return content
    parts = []
    if isinstance(content, list):
        for b in content:
            if isinstance(b, dict) and b.get("type") == "text":
                parts.append(str(b.get("text", "")))
    return "\n".join(parts)


def _tool_result_texts(messages):
    texts = []
    if isinstance(messages, list):
        for m in messages:
            c = m.get("content") if isinstance(m, dict) else None
            if isinstance(c, list):
                for b in c:
                    if isinstance(b, dict) and b.get("type") == "tool_result":
                        texts.append(_content_to_text(b.get("content")))
    return texts


class AnthropicState:
    def __init__(self):
        self.lock = threading.Lock()
        self.rules = []
        self.requests = []
        self.tool_seq = 0
        self.default_text = "MOCK_DEFAULT_OK"

    def next_tool_id(self):
        with self.lock:
            self.tool_seq += 1
            return "toolu_e2e_%d" % self.tool_seq

    def add_request(self, entry):
        with self.lock:
            self.requests.append(entry)
            if len(self.requests) > 200:
                self.requests = self.requests[-200:]

    def find_rule(self, body):
        messages = body.get("messages") or []
        last_user = ""
        for m in reversed(messages):
            if isinstance(m, dict) and m.get("role") == "user":
                t = _content_to_text(m.get("content"))
                if t.strip():
                    last_user = t
                    break
        # Only match tool results from the most recent tool_result batch so accumulated
        # history does not re-trigger earlier tool rules on later turns.
        recent_tr = []
        if isinstance(messages, list):
            for m in reversed(messages):
                c = m.get("content") if isinstance(m, dict) else None
                if isinstance(c, list) and any(isinstance(b, dict) and b.get("type") == "tool_result" for b in c):
                    recent_tr = _tool_result_texts([m])
                    break
        tool_round = 1
        if isinstance(messages, list):
            for m in messages:
                c = m.get("content") if isinstance(m, dict) else None
                if m.get("role") == "assistant" and isinstance(c, list) and any(isinstance(b, dict) and b.get("type") == "tool_use" for b in c):
                    tool_round += 1
        tr_texts = recent_tr
        joined_tr = "\n".join(tr_texts)
        sys_raw = body.get("system")
        system_text = _content_to_text(sys_raw)
        model = body.get("model", "")
        with self.lock:
            rules = list(self.rules)
        for rule in rules:
            conds = []
            if rule.get("when_user_contains") is not None:
                conds.append(str(rule["when_user_contains"]) in last_user)
            if rule.get("when_tool_result_contains") is not None:
                conds.append(str(rule["when_tool_result_contains"]) in joined_tr)
            if rule.get("when_system_contains") is not None:
                conds.append(str(rule["when_system_contains"]) in system_text)
            if rule.get("model") is not None:
                conds.append(model == rule["model"])
            if rule.get("when_tool_round") is not None:
                conds.append(tool_round == int(rule["when_tool_round"]))
            if all(conds):
                return rule, last_user, system_text, tr_texts
        return None, last_user, system_text, tr_texts


def make_anthropic_handler(state):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):
            pass

        def _json(self, status, obj):
            raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _sse(self, text):
            raw = text.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self):
            if self.path.startswith("/__stats"):
                with state.lock:
                    out = {
                        "requests": list(state.requests),
                        "count": len(state.requests),
                        "rules": len(state.rules),
                        "default_text": state.default_text,
                    }
                self._json(200, out)
            else:
                self._json(404, {"error": "not found"})

        def do_POST(self):
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length) if length else b"{}"
            if self.path.startswith("/__rules"):
                try:
                    body = json.loads(raw.decode("utf-8") or "{}")
                except Exception as exc:
                    self._json(400, {"error": str(exc)})
                    return
                with state.lock:
                    if isinstance(body.get("rules"), list):
                        state.rules = body["rules"]
                    if isinstance(body.get("append"), list):
                        state.rules.extend(body["append"])
                    if "default_text" in body:
                        state.default_text = str(body["default_text"])
                    out = {"ok": True, "rules": len(state.rules)}
                self._json(200, out)
                return
            if self.path.startswith("/__reset"):
                with state.lock:
                    state.requests.clear()
                    state.rules.clear()
                self._json(200, {"ok": True})
                return
            if not self.path.endswith("/v1/messages") and not self.path.endswith("/messages"):
                self._json(404, {"error": "not found"})
                return
            api_key = self.headers.get("x-api-key") or self.headers.get("Authorization") or ""
            if not api_key:
                self._json(401, {"type": "error", "error": {"type": "authentication_error", "message": "missing key"}})
                return
            try:
                body = json.loads(raw.decode("utf-8"))
            except Exception as exc:
                self._json(400, {"type": "error", "error": {"type": "invalid_request_error", "message": str(exc)}})
                return

            # Auto-title requests: short title only.
            sys_txt = _content_to_text(body.get("system"))
            if "只输出标题文字本身" in sys_txt or "不超过 14 个字" in sys_txt:
                blocks = [{"type": "text", "text": "E2E自动标题"}]
                state.add_request({
                    "kind": "title", "model": body.get("model"),
                    "tools_count": len(body.get("tools") or []),
                })
                self._sse(anthropic_sse(body.get("model", "mock"), blocks, "end_turn"))
                return

            rule, last_user, system_text, tr_texts = state.find_rule(body)
            user_images = []
            def _collect_imgs(node):
                if isinstance(node, list):
                    for item in node:
                        _collect_imgs(item)
                elif isinstance(node, dict):
                    if node.get("type") == "image" and isinstance(node.get("source"), dict):
                        d = node["source"].get("data")
                        if isinstance(d, str):
                            user_images.append(d)
                    for v in node.values():
                        if isinstance(v, (list, dict)):
                            _collect_imgs(v)
            if isinstance(body.get("messages"), list):
                for m in body["messages"]:
                    if isinstance(m, dict) and m.get("role") == "user":
                        _collect_imgs(m.get("content"))
            state.add_request({
                "kind": "turn",
                "user_image_b64s": user_images,
                "tool_results": tr_texts[-4:],
                "model": body.get("model"),
                "last_user": last_user[-1500:],
                "system_tail": system_text[-4000:],
                "has_schema_tool": any(
                    isinstance(t, dict) and (t.get("name") == "structured_output")
                    for t in (body.get("tools") or [])
                ),
                "tool_count": len(body.get("tools") or []),
                "stream": body.get("stream"),
                "effort": (body.get("output_config") or {}).get("effort") if isinstance(body.get("output_config"), dict) else None,
            })
            model = body.get("model", "mock")
            if rule and rule.get("status"):
                self._json(int(rule["status"]), {
                    "type": "error",
                    "error": {"type": "api_error", "message": "mock status"},
                })
                return
            if rule:
                if "text" in rule and not rule.get("tools"):
                    self._sse(anthropic_sse(model, [{"type": "text", "text": str(rule["text"])}], rule.get("stop_reason", "end_turn")))
                    return
                if rule.get("tools"):
                    blocks = []
                    if rule.get("thinking"):
                        blocks.append({"type": "thinking", "thinking": rule["thinking"]})
                    if rule.get("text"):
                        blocks.append({"type": "text", "text": str(rule["text"])})
                    last_tr = tr_texts[-1] if tr_texts else ""
                    btn_tr = ""
                    for mm in reversed(body.get("messages") or []):
                        cc = mm.get("content") if isinstance(mm, dict) else None
                        if isinstance(cc, list):
                            for bb in cc:
                                if isinstance(bb, dict) and bb.get("type") == "tool_result":
                                    tt = _content_to_text(bb.get("content"))
                                    if "<button" in tt:
                                        btn_tr = tt
                                        break
                        if btn_tr:
                            break
                    for t in rule["tools"]:
                        inp = resolve_templates(t.get("input", {}), last_tr, btn_tr)
                        blocks.append({
                            "type": "tool_use",
                            "id": state.next_tool_id(),
                            "name": t["name"],
                            "input": inp,
                        })
                    self._sse(anthropic_sse(model, blocks, "tool_use"))
                    return
                self._sse(anthropic_sse(model, [{"type": "text", "text": str(rule.get("text", "MOCK_OK"))}], "end_turn"))
                return

            # Implicit fallback: allow {task_id} substitution helper in rule tools via special template.
            self._sse(anthropic_sse(model, [{"type": "text", "text": state.default_text}], "end_turn"))
    return Handler


# Allow template placeholders in tool input strings (recursive): {{TR:<regex_group_1>}} from last tool_result.
def resolve_templates(value, tr_text, button_tr=None):
    if value == "__BTN_INDEX_INT__":
        src = button_tr if button_tr is not None else tr_text
        for line in src.splitlines():
            if "<button" in line:
                m_b = re.search(r"\[(\d+)\]", line)
                if m_b:
                    return int(m_b.group(1))
        m_any = re.search(r"\[(\d+)\]", src)
        return int(m_any.group(1)) if m_any else 1
    if isinstance(value, str):
        out = value.replace("{{TR}}", tr_text)
        m_id = re.search(r"b-[0-9a-f]{8}", tr_text) or re.search(r'task_id=\?"?([A-Za-z0-9_-]+)', tr_text)
        tid = m_id.group(1) if (m_id and m_id.lastindex) else (m_id.group(0) if m_id else "")
        return out.replace("{{TASK_ID}}", tid)
    if isinstance(value, list):
        return [resolve_templates(v, tr_text, button_tr) for v in value]
    if isinstance(value, dict):
        return {k: resolve_templates(v, tr_text, button_tr) for k, v in value.items()}
    return value


class McpHttpState:
    def __init__(self):
        self.lock = threading.Lock()
        self.tools = [{
            "name": "http_echo",
            "description": "Echo text over Streamable HTTP MCP",
            "inputSchema": {
                "type": "object",
                "properties": {"text": {"type": "string"}},
                "required": ["text"],
            },
        }]
        self.prompts = [{
            "name": "recon_plan",
            "description": "Build a recon plan for a target",
            "arguments": [{"name": "target", "description": "Target host", "required": True}],
        }]
        self.sessions = set()
        self.subscribers = []
        self.response_mode = "json"
        self.expire_next = False
        self.stats = {
            "initialize": 0,
            "tools_list": 0,
            "tools_call": 0,
            "prompts_list": 0,
            "prompts_get": 0,
            "session_header_ok": 0,
            "session_header_missing": 0,
            "forced_404": 0,
        }
        self.tool_calls = []
        self.prompt_gets = []
        self.last_headers = {}

    def handle_rpc(self, req, sid_header):
        method = req.get("method")
        rid = req.get("id")
        if method == "initialize":
            sid = "mcp-sess-%d" % int(time.time() * 1000000 % 100000000000)
            with self.lock:
                self.sessions.add(sid)
                self.stats["initialize"] += 1
            res = {
                "protocolVersion": req.get("params", {}).get("protocolVersion", "2025-03-26"),
                "capabilities": {
                    "tools": {"listChanged": True},
                    "prompts": {"listChanged": True},
                    "resources": {},
                },
                "serverInfo": {"name": "mock-http-mcp", "version": "1.0.0"},
            }
            return 200, {"jsonrpc": "2.0", "id": rid, "result": res}, sid
        if rid is None:
            # Notification
            return 202, None, None
        with self.lock:
            self.stats["session_header_ok" if sid_header in self.sessions else "session_header_missing"] += 1
            expire = self.expire_next and method != "initialize"
            if expire:
                self.expire_next = False
                self.stats["forced_404"] += 1
        if expire:
            return 404, {"error": "session expired"}, None

        if method == "ping":
            result = {}
        elif method == "tools/list":
            with self.lock:
                self.stats["tools_list"] += 1
                tools = list(self.tools)
            result = {"tools": tools}
        elif method == "tools/call":
            params = req.get("params") or {}
            with self.lock:
                self.stats["tools_call"] += 1
                self.tool_calls.append(params)
            args = params.get("arguments") or {}
            name = params.get("name")
            if name == "http_echo":
                txt = "HTTP_MCP_ECHO:" + str(args.get("text", ""))
            else:
                txt = "UNKNOWN_MCP_TOOL:" + str(name)
            result = {"content": [{"type": "text", "text": txt}], "isError": name != "http_echo"}
        elif method == "prompts/list":
            with self.lock:
                self.stats["prompts_list"] += 1
                prompts = list(self.prompts)
            result = {"prompts": prompts}
        elif method == "prompts/get":
            params = req.get("params") or {}
            with self.lock:
                self.stats["prompts_get"] += 1
                self.prompt_gets.append(params)
            args = params.get("arguments") or {}
            target = args.get("target") or "example.com"
            result = {
                "description": "Recon prompt",
                "messages": [{
                    "role": "user",
                    "content": {"type": "text", "text": "RECON_PLAN_FOR:" + str(target)},
                }],
            }
        elif method == "resources/list":
            result = {"resources": []}
        else:
            return 200, {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": "method not found: %s" % method}}, None
        return 200, {"jsonrpc": "2.0", "id": rid, "result": result}, None


def make_mcp_handler(state):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):
            pass

        def _send_raw(self, status, raw=b"", content_type="application/json", extra=None):
            self.send_response(status)
            if raw or status not in (202, 204):
                self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(raw)))
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            if raw:
                self.wfile.write(raw)

        def do_GET(self):
            if self.path.startswith("/__mcp_stats"):
                with state.lock:
                    out = {
                        "stats": dict(state.stats),
                        "tools": list(state.tools),
                        "prompts": list(state.prompts),
                        "tool_calls": list(state.tool_calls),
                        "prompt_gets": list(state.prompt_gets),
                        "subscribers": len(state.subscribers),
                        "sessions": len(state.sessions),
                        "last_headers": dict(state.last_headers),
                    }
                self._send_raw(200, json.dumps(out).encode("utf-8"))
                return
            if self.path.startswith("/__mcp_events") or self.path.rstrip("/").endswith("/mcp") or self.path == "/":
                # Server -> client SSE notification stream.
                q = queue.Queue()
                with state.lock:
                    state.subscribers.append(q)
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Cache-Control", "no-cache")
                self.send_header("Connection", "keep-alive")
                self.end_headers()
                try:
                    self.wfile.write(b": connected\n\n")
                    self.wfile.flush()
                    while True:
                        try:
                            item = q.get(timeout=15)
                        except queue.Empty:
                            self.wfile.write(b": keepalive\n\n")
                            self.wfile.flush()
                            continue
                        if item is None:
                            break
                        self.wfile.write(item.encode("utf-8"))
                        self.wfile.flush()
                except Exception:
                    pass
                finally:
                    with state.lock:
                        if q in state.subscribers:
                            state.subscribers.remove(q)
                return
            self._send_raw(405, b'{"error":"method not allowed"}')

        def do_DELETE(self):
            sid = self.headers.get("mcp-session-id") or self.headers.get("Mcp-Session-Id")
            with state.lock:
                state.sessions.discard(sid)
            self._send_raw(200, b"{}")

        def do_POST(self):
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length) if length else b"{}"
            if self.path.startswith("/__mcp_config"):
                body = json.loads(raw.decode("utf-8") or "{}")
                with state.lock:
                    if "tools" in body:
                        state.tools = body["tools"]
                    if "prompts" in body:
                        state.prompts = body["prompts"]
                    if "response_mode" in body:
                        state.response_mode = body["response_mode"]
                    if body.get("expire_sessions"):
                        state.expire_next = True
                self._send_raw(200, b'{"ok":true}')
                return
            if self.path.startswith("/__mcp_notify"):
                body = json.loads(raw.decode("utf-8") or "{}")
                method = body.get("method", "notifications/tools/list_changed")
                msg = {"jsonrpc": "2.0", "method": method, "params": body.get("params", {})}
                frame = "event: message\ndata: %s\n\n" % json.dumps(msg)
                with state.lock:
                    subs = list(state.subscribers)
                for q in subs:
                    q.put(frame)
                self._send_raw(200, json.dumps({"ok": True, "delivered": len(subs)}).encode("utf-8"))
                return

            try:
                req = json.loads(raw.decode("utf-8"))
            except Exception as exc:
                self._send_raw(400, json.dumps({"error": str(exc)}).encode("utf-8"))
                return
            sid = self.headers.get("mcp-session-id") or self.headers.get("Mcp-Session-Id")
            with state.lock:
                state.last_headers = {k.lower(): v for k, v in self.headers.items() if k.lower().startswith("x-")}
            if isinstance(req, list):
                results = []
                extra = {}
                for r in req:
                    status, resp, new_sid = state.handle_rpc(r, sid)
                    if new_sid:
                        extra["Mcp-Session-Id"] = new_sid
                    if resp is not None:
                        results.append(resp)
                status = 202 if not results else 200
                payload = json.dumps(results).encode("utf-8") if results else b""
                self._send_raw(status, payload, "application/json", extra)
                return

            status, resp, new_sid = state.handle_rpc(req, sid)
            extra = {}
            if new_sid:
                extra["Mcp-Session-Id"] = new_sid
            if status == 202 or resp is None:
                self._send_raw(202, b"", "application/json", extra)
                return
            if status != 200:
                self._send_raw(status, json.dumps(resp).encode("utf-8"), "application/json", extra)
                return
            with state.lock:
                mode = state.response_mode
            if mode == "sse":
                frame = ("event: message\ndata: %s\n\n" % json.dumps(resp)).encode("utf-8")
                self._send_raw(200, frame, "text/event-stream", extra)
            else:
                self._send_raw(200, json.dumps(resp).encode("utf-8"), "application/json", extra)
    return Handler


def openai_sse(model, text="", reasoning="", tool_calls=None, usage=(31, 14)):
    tool_calls = tool_calls or []
    created = int(time.time())
    base = {"id": "chatcmpl-e2e", "object": "chat.completion.chunk", "created": created, "model": model}
    frames = []

    def chunk(delta, finish=None):
        d = dict(base)
        d["choices"] = [{"index": 0, "delta": delta, "finish_reason": finish}]
        frames.append("data: %s\n\n" % json.dumps(d, ensure_ascii=False))

    chunk({"role": "assistant"})
    if reasoning:
        mid = max(1, len(reasoning) // 2)
        chunk({"reasoning_content": reasoning[:mid]})
        chunk({"reasoning_content": reasoning[mid:]})
    if text:
        for i in range(0, len(text), 9):
            chunk({"content": text[i:i + 9]})
    if tool_calls:
        for idx, tc in enumerate(tool_calls):
            tcid = tc.get("id") or ("call_e2e_%d" % idx)
            args = tc["arguments"] if isinstance(tc["arguments"], str) else json.dumps(tc["arguments"], ensure_ascii=False)
            # Fragmented tool_calls across 3 chunks, only index correlates them.
            cut1 = len(args) // 3
            cut2 = (len(args) * 2) // 3
            chunk({"tool_calls": [{
                "index": idx, "id": tcid, "type": "function",
                "function": {"name": tc["name"], "arguments": args[:cut1]},
            }]})
            chunk({"tool_calls": [{
                "index": idx, "type": "function", "function": {"arguments": args[cut1:cut2]},
            }]})
            chunk({"tool_calls": [{
                "index": idx, "type": "function", "function": {"arguments": args[cut2:]},
            }]})
    finish = "tool_calls" if tool_calls else "stop"
    chunk({}, finish)
    u = dict(base)
    u["choices"] = []
    u["usage"] = {"prompt_tokens": usage[0], "completion_tokens": usage[1], "total_tokens": usage[0] + usage[1]}
    frames.append("data: %s\n\n" % json.dumps(u))
    frames.append("data: [DONE]\n\n")
    return "".join(frames)


class OpenAiState:
    def __init__(self):
        self.lock = threading.Lock()
        self.rules = []
        self.requests = []

    def decide(self, body):
        msgs = body.get("messages") or []
        joined_text = ""
        has_img = False
        has_tool_role = False
        for m in msgs:
            c = m.get("content")
            if m.get("role") == "tool":
                has_tool_role = True
                joined_text += "\nTOOL:" + _content_to_text(c)
            elif isinstance(c, str):
                joined_text += "\n" + c
            elif isinstance(c, list):
                for p in c:
                    if isinstance(p, dict):
                        if p.get("type") == "text":
                            joined_text += "\n" + str(p.get("text", ""))
                        elif p.get("type") == "image_url":
                            has_img = True
        with self.lock:
            rules = list(self.rules)
        for r in rules:
            if r.get("when_contains") and r["when_contains"] not in joined_text:
                continue
            if r.get("when_no_tool_role") and has_tool_role:
                continue
            if r.get("when_tool_role") and not has_tool_role:
                continue
            if r.get("model") and body.get("model") != r["model"]:
                continue
            return r
        if has_tool_role and "OA_" in joined_text:
            # Continue default rule echoing tool content after tool response.
            for m in reversed(msgs):
                if m.get("role") == "tool":
                    return {"text": "OA_AFTER_TOOL:" + _content_to_text(m.get("content"))}
        if has_img:
            return {"text": "OA_SAW_IMAGE"}
        return {"text": "OA_DEFAULT_OK"}


def make_openai_handler(state):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):
            pass

        def _send(self, status, raw, ctype="application/json", extra=None):
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(raw)))
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self):
            if self.path.startswith("/__oa_stats"):
                with state.lock:
                    out = {"count": len(state.requests), "requests": list(state.requests)}
                self._send(200, json.dumps(out, ensure_ascii=False).encode("utf-8"))
                return
            if self.path.endswith("/models") or self.path.endswith("/models/"):
                out = {"object": "list", "data": [
                    {"id": "gpt-e2e", "object": "model", "created": 0, "owned_by": "mock"},
                    {"id": "deepseek-chat-e2e", "object": "model", "created": 0, "owned_by": "mock"},
                ]}
                self._send(200, json.dumps(out).encode("utf-8"))
                return
            self._send(404, b'{"error":"not found"}')

        def do_POST(self):
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length) if length else b"{}"
            if self.path.startswith("/__oa_rules"):
                body = json.loads(raw.decode("utf-8") or "{}")
                with state.lock:
                    if "rules" in body:
                        state.rules = body["rules"]
                    if "append" in body:
                        state.rules.extend(body["append"])
                self._send(200, b'{"ok":true}')
                return
            if self.path.startswith("/__oa_reset"):
                with state.lock:
                    state.requests.clear()
                    state.rules.clear()
                self._send(200, b'{"ok":true}')
                return
            if not self.path.rstrip("/").endswith("/chat/completions"):
                self._send(404, b'{"error":"not found"}')
                return
            auth = self.headers.get("Authorization", "")
            if not auth.startswith("Bearer "):
                self._send(401, b'{"error":{"message":"missing bearer"}}')
                return
            body = json.loads(raw.decode("utf-8"))
            with state.lock:
                state.requests.append(body)
                if len(state.requests) > 100:
                    state.requests = state.requests[-100:]
            r = state.decide(body)
            model = body.get("model", "gpt-e2e")
            if r.get("status"):
                self._send(int(r["status"]), json.dumps({"error": {"message": "mock oa error"}}).encode())
                return
            payload = openai_sse(
                model,
                text=str(r.get("text", "")),
                reasoning=str(r.get("reasoning", "")),
                tool_calls=r.get("tool_calls"),
            )
            if body.get("stream") is False:
                msg = {"role": "assistant", "content": r.get("text", "")}
                non_stream = {
                    "id": "chatcmpl-e2e", "object": "chat.completion", "created": int(time.time()), "model": model,
                    "choices": [{"index": 0, "message": msg, "finish_reason": "stop"}],
                    "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
                }
                self._send(200, json.dumps(non_stream, ensure_ascii=False).encode("utf-8"))
                return
            self._send(200, payload.encode("utf-8"), "text/event-stream", {"Cache-Control": "no-cache"})
    return Handler


class BackendServers:
    def __init__(self, host="127.0.0.1", anthropic_port=0, mcp_port=0, openai_port=0):
        self.anthropic_state = AnthropicState()
        self.mcp_state = McpHttpState()
        self.openai_state = OpenAiState()
        self.servers = [
            ThreadingHTTPServer((host, anthropic_port), make_anthropic_handler(self.anthropic_state)),
            ThreadingHTTPServer((host, mcp_port), make_mcp_handler(self.mcp_state)),
            ThreadingHTTPServer((host, openai_port), make_openai_handler(self.openai_state)),
        ]
        self.threads = []

    @property
    def anthropic_url(self):
        return "http://127.0.0.1:%d" % self.servers[0].server_address[1]

    @property
    def mcp_url(self):
        return "http://127.0.0.1:%d/mcp" % self.servers[1].server_address[1]

    @property
    def openai_url(self):
        return "http://127.0.0.1:%d/v1" % self.servers[2].server_address[1]

    def start(self):
        for srv in self.servers:
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            self.threads.append(t)

    def stop(self):
        for srv in self.servers:
            try:
                srv.shutdown()
                srv.server_close()
            except Exception:
                pass


def _http(method, url, body=None, headers=None, timeout=5):
    data = None
    hdrs = dict(headers or {})
    if body is not None:
        data = json.dumps(body).encode("utf-8") if not isinstance(body, (bytes, bytearray)) else bytes(body)
        hdrs.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, dict(resp.headers.items()), resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers.items()), exc.read()


def self_test():
    import urllib.error  # noqa: F401 (used in _http)

    servers = BackendServers()
    servers.start()
    try:
        # 1. Anthropic scripted rules + tool streaming + unique ids.
        _http("POST", servers.anthropic_url + "/__rules", {
            "rules": [{"when_user_contains": "RUN_BG", "tools": [{"name": "bash", "input": {"command": "echo 汉字", "run_in_background": True}}]}]
        })
        st, _, raw = _http("POST", servers.anthropic_url + "/v1/messages", {
            "model": "m1", "max_tokens": 1024, "messages": [{"role": "user", "content": "please RUN_BG now"}],
            "tools": [{"name": "bash", "description": "b", "input_schema": {"type": "object"}}],
        }, headers={"x-api-key": "test-key"})
        assert st == 200 and b"input_json_delta" in raw and b"run_in_background" in raw, raw
        # Verify unique tool ids across calls.
        _, _, raw2 = _http("POST", servers.anthropic_url + "/v1/messages", {
            "model": "m1", "max_tokens": 1024, "messages": [{"role": "user", "content": "RUN_BG again"}],
        }, headers={"x-api-key": "test-key"})
        assert b"toolu_e2e_1" in raw and b"toolu_e2e_2" in raw2
        st, _, raw3 = _http("POST", servers.anthropic_url + "/v1/messages", {
            "model": "m1", "max_tokens": 1024, "system": "根据对话生成不超过 14 个字的标题，只输出标题文字本身",
            "messages": [{"role": "user", "content": "hello"}],
        }, headers={"Authorization": "Bearer test-key"})
        assert st == 200 and b"E2E" in raw3 and b"\\u81ea\\u52a8" in raw3
        st, _, _ = _http("POST", servers.anthropic_url + "/v1/messages", {"model": "m1", "messages": []})
        assert st == 401

        # 2. MCP Streamable HTTP: initialize, session header, JSON + SSE modes, prompt get, listChanged stream, 404 re-init.
        st, hdrs, raw = _http("POST", servers.mcp_url, {
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}},
        })
        sid = hdrs.get("Mcp-Session-Id") or hdrs.get("mcp-session-id")
        assert st == 200 and sid, (st, hdrs)
        h = {"mcp-session-id": sid}
        st, _, _ = _http("POST", servers.mcp_url, {"jsonrpc": "2.0", "method": "notifications/initialized"}, headers=h)
        assert st == 202
        st, _, raw = _http("POST", servers.mcp_url, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}, headers=h)
        assert st == 200 and b"http_echo" in raw

        # Open SSE notification subscription in background thread.
        got_event = []
        def listen_sse():
            req = urllib.request.Request(servers.mcp_url, headers={"Accept": "text/event-stream"})
            try:
                with urllib.request.urlopen(req, timeout=4) as resp:
                    deadline = time.time() + 3
                    buf = b""
                    while time.time() < deadline:
                        chunk = resp.read1(1024) if hasattr(resp, "read1") else resp.read(1024)
                        if not chunk:
                            break
                        buf += chunk
                        if b"list_changed" in buf:
                            got_event.append(buf)
                            break
            except Exception:
                pass
        lt = threading.Thread(target=listen_sse, daemon=True)
        lt.start()
        for _ in range(40):
            with servers.mcp_state.lock:
                if servers.mcp_state.subscribers:
                    break
            time.sleep(0.05)
        st, _, raw = _http("POST", (servers.mcp_url[:-4]) + "/__mcp_notify", {"method": "notifications/tools/list_changed"})
        assert json.loads(raw)["delivered"] >= 1, raw
        lt.join(timeout=4)
        assert got_event and b"list_changed" in got_event[0]

        # SSE response mode + prompts/get.
        _http("POST", (servers.mcp_url[:-4]) + "/__mcp_config", {"response_mode": "sse"})
        st, hdrs2, raw = _http("POST", servers.mcp_url, {
            "jsonrpc": "2.0", "id": 3, "method": "prompts/get", "params": {"name": "recon_plan", "arguments": {"target": "10.0.0.5"}},
        }, headers=h)
        assert st == 200 and hdrs2.get("Content-Type", "").startswith("text/event-stream") and b"RECON_PLAN_FOR:10.0.0.5" in raw, raw

        # Expire session -> 404.
        _http("POST", (servers.mcp_url[:-4]) + "/__mcp_config", {"expire_sessions": True, "response_mode": "json"})
        st, _, _ = _http("POST", servers.mcp_url, {"jsonrpc": "2.0", "id": 4, "method": "tools/list"}, headers=h)
        assert st == 404

        # 3. OpenAI SSE: fragmented tool_calls + reasoning + tool roundtrip + image parts + prefix stripping capture.
        _http("POST", servers.openai_url.replace("/v1", "") + "/__oa_rules", {
            "rules": [{"when_contains": "CALL_OA_TOOL", "reasoning": "step by step", "tool_calls": [{"name": "bash", "arguments": {"command": "echo 你好"}}]}]
        })
        base_oa = servers.openai_url.replace("/v1", "")
        st, _, raw = _http("POST", base_oa + "/v1/chat/completions", {
            "model": "gpt-e2e", "stream": True,
            "messages": [{"role": "user", "content": "CALL_OA_TOOL now"}],
        }, headers={"Authorization": "Bearer sk-fake"})
        assert st == 200 and b"chat.completion.chunk" in raw and b"[DONE]" in raw and b"reasoning_content" in raw
        st, _, raw = _http("POST", base_oa + "/v1/chat/completions", {
            "model": "gpt-e2e", "stream": True,
            "messages": [{"role": "user", "content": [{"type": "text", "text": "看图"}, {"type": "image_url", "image_url": {"url": "data:image/png;base64," + base64.b64encode(b"123").decode()}}]}],
        }, headers={"Authorization": "Bearer sk-fake"})
        assert st == 200, st
        oa_text = ""
        for line in raw.decode("utf-8").splitlines():
            if line.startswith("data: ") and line != "data: [DONE]":
                ev = json.loads(line[6:])
                for ch in ev.get("choices") or []:
                    oa_text += (ch.get("delta") or {}).get("content") or ""
        assert oa_text == "OA_SAW_IMAGE", oa_text
        st, _, raw = _http("GET", base_oa + "/__oa_stats")
        stats = json.loads(raw)
        assert stats["count"] >= 2 and stats["requests"][0]["messages"][0]["content"] == "CALL_OA_TOOL now"

        print("MOCK_BACKENDS_SELF_TEST_OK")
    finally:
        servers.stop()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--anthropic-port", type=int, default=18901)
    parser.add_argument("--mcp-port", type=int, default=18902)
    parser.add_argument("--openai-port", type=int, default=18903)
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        self_test()
        return
    servers = BackendServers(args.host, args.anthropic_port, args.mcp_port, args.openai_port)
    servers.start()
    print("MOCK_ANTHROPIC=%s" % servers.anthropic_url, flush=True)
    print("MOCK_MCP=%s" % servers.mcp_url, flush=True)
    print("MOCK_OPENAI=%s" % servers.openai_url, flush=True)
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        servers.stop()


if __name__ == "__main__":
    import urllib.error  # noqa: F401 (ensure imported before _http runs)
    main()
