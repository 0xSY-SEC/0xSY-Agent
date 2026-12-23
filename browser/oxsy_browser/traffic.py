"""Passive HTTP(S) traffic capture over CDP (Network domain).

Runs on its own websocket connected to the browser-level CDP endpoint,
independent from browser-use's CDP connection:

* ``Target.setDiscoverTargets {discover: true}``
* ``Target.setAutoAttach {autoAttach: true, waitForDebuggerOnStart: false, flatten: true}``
* for every attached ``page`` target: ``Network.enable`` (flattened ``sessionId``)
* ``Network.requestWillBeSent`` / ``Network.responseReceived`` / ``Network.loadingFinished``
  / ``Network.loadingFailed`` -> emits ``traffic`` notification params via the callback.

``Network.requestWillBeSentExtraInfo`` / ``Network.responseReceivedExtraInfo`` are
merged into the headers because Chrome removes ``Set-Cookie`` from
``responseReceived`` and leaves ``Host``/``Cookie``/``Accept`` out of
``requestWillBeSent``. Request/redirect notifications are therefore emitted a few
milliseconds later (as soon as the extra info arrives, or after a short timeout),
and always before any response/failed notification for the same key.

Each request (and each hop of a redirect chain) gets a unique, stable key
``<sessionId>:<requestId>:<seq>``.
"""

from __future__ import annotations

import asyncio
import base64
import json
import logging
import os
import time
from dataclasses import dataclass
from typing import Any, Callable

from websockets.asyncio.client import connect

logger = logging.getLogger("oxsy_browser.traffic")

MAX_BODY_BYTES = 256 * 1024  # 262144 bytes
SCRIPT_MAX_BODY_BYTES = 5 * 1024 * 1024  # 5242880 bytes (5 MiB) for Script/JS responses
WS_MAX_FRAME_CHARS = 65536  # per-frame data cap for traffic_ws notifications

_REQUEST_EXTRA_WAIT = 0.25  # seconds to wait for requestWillBeSentExtraInfo
_REDIRECT_EXTRA_WAIT = 0.5  # seconds to wait for the 3xx responseReceivedExtraInfo (flushed earlier when it arrives)
_ATTR_GRACE_S = 0.2  # buffer unbound-target notifications this long for a late owner binding
_RESPONSE_HEADERS_GRACE_S = 0.5  # emit status+headers if loadingFinished has not arrived yet
# Resource types whose response body is consumed by page JS (not by the parser/loader). These
# can legitimately never emit Network.loadingFinished (unread fetch bodies, SSE / streaming
# responses, sendBeacon), so status + headers are forwarded early after the grace period.
_EARLY_HEADERS_RESOURCE_TYPES = frozenset({"Fetch", "XHR", "EventSource", "Ping", "Preflight"})

_NETWORK_ENABLE_PARAMS = {
    # Keep response bodies around long enough for Network.getResponseBody;
    # what we emit is still capped at MAX_BODY_BYTES.
    "maxTotalBufferSize": 256 * 1024 * 1024,
    "maxResourceBufferSize": 64 * 1024 * 1024,
    "maxPostDataSize": 1024 * 1024,
}

_CMD_TIMEOUT = 30.0


def _hval(value: Any) -> str:
    if isinstance(value, str):
        return value
    if value is None:
        return ""
    return str(value)


def normalize_headers(headers: Any) -> dict[str, str]:
    """Normalize CDP headers into a plain ``name -> value`` object.

    CDP joins repeated headers with ``"\\n"``; some producers send lists.
    Repeated values are joined with ``", "`` except ``set-cookie`` which is
    joined with ``"\\n"``.
    """
    out: dict[str, str] = {}
    if not isinstance(headers, dict):
        return out
    for name, value in headers.items():
        key = str(name)
        lower = key.lower()
        if isinstance(value, (list, tuple)):
            sep = "\n" if lower == "set-cookie" else ", "
            out[key] = sep.join(_hval(v) for v in value)
        else:
            text = _hval(value)
            if lower == "set-cookie":
                out[key] = text  # keep newline-joined cookies as-is
            else:
                out[key] = text.replace("\n", ", ")
    return out


def merge_headers(primary: Any, extra: Any) -> dict[str, str]:
    """Merge primary CDP headers with extraInfo headers (case-insensitively)."""
    merged = normalize_headers(primary)
    if not isinstance(extra, dict) or not extra:
        return merged
    lowered = {k.lower(): k for k in merged}
    for name, value in normalize_headers(extra).items():
        existing = lowered.get(name.lower())
        if existing is not None:
            merged[existing] = value
        else:
            merged[name] = value
            lowered[name.lower()] = name
    return merged


def _encode_body(result: dict, limit_bytes: int = MAX_BODY_BYTES) -> tuple[str | None, str, bool]:
    """Turn a ``Network.getResponseBody`` result into (body, body_encoding, truncated)."""
    body = result.get("body")
    if body is None:
        return None, "text", False
    if result.get("base64Encoded"):
        try:
            raw = base64.b64decode(body)
        except Exception:
            raw = b""
        truncated = len(raw) > limit_bytes
        if truncated:
            raw = raw[:limit_bytes]
        return base64.b64encode(raw).decode("ascii"), "base64", truncated
    # textual body
    try:
        raw = body.encode("utf-8")
    except UnicodeEncodeError:
        body = body.encode("utf-8", errors="replace").decode("utf-8")
        raw = body.encode("utf-8")
    if len(raw) > limit_bytes:
        return raw[:limit_bytes].decode("utf-8", errors="ignore"), "text", True
    return body, "text", False


def _request_body(request: dict) -> tuple[str | None, str]:
    """Extract the request post body (text) from a requestWillBeSent ``request`` object."""
    post = request.get("postData")
    if post is None:
        entries = request.get("postDataEntries")
        if isinstance(entries, list) and entries:
            chunks: list[bytes] = []
            for entry in entries:
                if not isinstance(entry, dict):
                    continue
                encoded = entry.get("bytes")
                if isinstance(encoded, str) and encoded:
                    try:
                        chunks.append(base64.b64decode(encoded))
                    except Exception:
                        pass
            if chunks:
                post = b"".join(chunks).decode("utf-8", errors="replace")
    if not isinstance(post, str):
        return None, "text"
    try:
        raw = post.encode("utf-8")
    except UnicodeEncodeError:
        post = post.encode("utf-8", errors="replace").decode("utf-8")
        raw = post.encode("utf-8")
    if len(raw) > MAX_BODY_BYTES:
        post = raw[:MAX_BODY_BYTES].decode("utf-8", errors="ignore")
    return post, "text"


def _round_ms(value: float | None) -> float | None:
    if value is None:
        return None
    return round(float(value), 2)


def _extract_request_time(response: dict) -> float | None:
    timing = response.get("timing")
    if isinstance(timing, dict):
        rt = timing.get("requestTime")
        if isinstance(rt, (int, float)):
            return float(rt)
    return None


@dataclass
class _Hop:
    key: str
    seq: int
    started_at_ms: int
    resource_type: str | None
    session_id: str = ""
    method: str = "GET"
    url: str = ""
    primary_headers: Any = None
    body: str | None = None
    body_encoding: str = "text"
    extra_request_headers: dict | None = None
    request_emitted: bool = False
    request_timer: asyncio.TimerHandle | None = None
    request_time: float | None = None  # CDP monotonic seconds (response.timing.requestTime)
    response: dict | None = None
    response_extra_headers: dict | None = None
    response_timestamp: float | None = None
    ttfb_ms: float | None = None
    request_id: str = ""
    headers_emitted: bool = False
    finish_timer: asyncio.TimerHandle | None = None


@dataclass
class _RedirectWaiter:
    ident: tuple[str, str]
    hop: _Hop
    redirect: dict
    params: dict
    timer: asyncio.TimerHandle | None = None


class TrafficCapture:
    """Captures Network.* events from Chrome and forwards traffic notifications."""

    def __init__(
        self,
        ws_url: str,
        emit: Callable[[dict], None],
        emit_ws: Callable[[dict], None] | None = None,
        owner_lookup: Callable[[str], str | None] | None = None,
        script_max_body_bytes: int | None = None,
    ):
        self._ws_url = ws_url
        self._emit = emit
        self._emit_ws = emit_ws
        self._owner_lookup = owner_lookup
        if script_max_body_bytes is None:
            try:
                script_max_body_bytes = int(os.environ.get("OXSY_TRAFFIC_SCRIPT_MAX_BODY_BYTES", ""))
            except (TypeError, ValueError):
                script_max_body_bytes = SCRIPT_MAX_BODY_BYTES
            script_max_body_bytes = max(256 * 1024, min(50 * 1024 * 1024, script_max_body_bytes))
        self._script_max_body_bytes = script_max_body_bytes
        self._ws_sockets: dict[tuple[str, str], dict[str, str]] = {}
        self._session_targets: dict[str, str] = {}
        self._pending_attr: dict[str, list[tuple[str, dict]]] = {}
        self._pending_attr_timers: dict[str, asyncio.TimerHandle] = {}
        self._net_ready_targets: set[str] = set()
        self._task: asyncio.Task | None = None
        self._stopping = False
        self._ws = None
        self._send_lock: asyncio.Lock | None = None
        self._next_id = 0
        self._pending: dict[int, asyncio.Future] = {}
        self._hops: dict[tuple[str, str], _Hop] = {}
        self._redirects: list[_RedirectWaiter] = []
        self._seq: dict[tuple[str, str], int] = {}
        self._page_sessions: set[str] = set()
        self._bg: set[asyncio.Task] = set()
        self._enable_tasks: set[asyncio.Task] = set()
        self._ready = asyncio.Event()

    # ------------------------------------------------------------------ lifecycle

    async def start(self) -> None:
        if self._task is None:
            self._stopping = False
            self._send_lock = asyncio.Lock()
            self._ready = asyncio.Event()
            self._task = asyncio.create_task(self._run(), name="oxsy-traffic")

    async def wait_ready(self, timeout: float = 10.0) -> bool:
        """Wait until auto-attach + Network.enable for existing page targets are in place."""
        try:
            await asyncio.wait_for(self._ready.wait(), timeout=timeout)
            return True
        except asyncio.TimeoutError:
            logger.warning("traffic capture did not become ready within %.0fs", timeout)
            return False

    async def stop(self) -> None:
        self._stopping = True
        task, self._task = self._task, None
        if task is not None:
            task.cancel()
            try:
                await task
            except (asyncio.CancelledError, Exception):
                pass
        for bg in list(self._bg):
            bg.cancel()
        self._bg.clear()
        self._enable_tasks.clear()
        self._ready.clear()
        self._fail_pending(ConnectionError("traffic capture stopped"))
        self._reset_connection_state()

    def _reset_connection_state(self) -> None:
        for timer in self._pending_attr_timers.values():
            timer.cancel()
        self._pending_attr_timers.clear()
        self._pending_attr.clear()
        for waiter in self._redirects:
            if waiter.timer is not None:
                waiter.timer.cancel()
        self._redirects.clear()
        for hop in self._hops.values():
            if hop.request_timer is not None:
                hop.request_timer.cancel()
            if hop.finish_timer is not None:
                hop.finish_timer.cancel()
        self._page_sessions.clear()
        self._session_targets.clear()
        self._net_ready_targets.clear()
        self._hops.clear()
        self._seq.clear()
        self._ws_sockets.clear()

    def _fail_pending(self, exc: Exception) -> None:
        for fut in list(self._pending.values()):
            if not fut.done():
                fut.set_exception(exc)
        self._pending.clear()

    # ------------------------------------------------------------------ connection

    async def _run(self) -> None:
        delay = 0.5
        while not self._stopping:
            try:
                async with connect(
                    self._ws_url,
                    max_size=None,
                    open_timeout=15,
                    ping_interval=20,
                    ping_timeout=20,
                ) as ws:
                    self._ws = ws
                    delay = 0.5
                    logger.info("traffic capture connected to %s", self._ws_url)
                    reader = asyncio.create_task(self._reader(ws), name="oxsy-traffic-reader")
                    try:
                        self._ready.clear()
                        await self._send("Target.setDiscoverTargets", {"discover": True})
                        await self._send(
                            "Target.setAutoAttach",
                            {"autoAttach": True, "waitForDebuggerOnStart": False, "flatten": True},
                        )
                        # Existing page targets were attached before setAutoAttach resolved;
                        # make sure their Network.enable calls completed before signalling readiness.
                        pending_enables = [t for t in self._enable_tasks if not t.done()]
                        if pending_enables:
                            await asyncio.gather(*pending_enables, return_exceptions=True)
                        self._ready.set()
                        await reader
                    finally:
                        reader.cancel()
                        try:
                            await reader
                        except (asyncio.CancelledError, Exception):
                            pass
                if not self._stopping:
                    logger.warning("traffic capture websocket closed; reconnecting")
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                if not self._stopping:
                    logger.warning("traffic capture connection error: %s; retrying in %.1fs", exc, delay)
            finally:
                self._ws = None
                self._ready.clear()
                self._fail_pending(ConnectionError("CDP traffic connection closed"))
                self._reset_connection_state()
            if self._stopping:
                break
            await asyncio.sleep(delay)
            delay = min(delay * 2, 5.0)

    async def _reader(self, ws) -> None:
        async for raw in ws:
            try:
                self._on_raw(raw)
            except Exception:
                logger.exception("failed to handle CDP traffic message")

    def _spawn(self, coro) -> asyncio.Task:
        task = asyncio.create_task(coro)
        self._bg.add(task)

        def _done(t: asyncio.Task) -> None:
            self._bg.discard(t)
            if t.cancelled():
                return
            exc = t.exception()
            if exc is not None:
                logger.warning("traffic capture background task failed: %s", exc)

        task.add_done_callback(_done)
        return task

    async def _send(self, method: str, params: dict | None = None, session_id: str | None = None) -> dict:
        ws = self._ws
        if ws is None:
            raise ConnectionError("CDP traffic websocket is not connected")
        self._next_id += 1
        msg_id = self._next_id
        fut: asyncio.Future = asyncio.get_running_loop().create_future()
        self._pending[msg_id] = fut
        payload: dict[str, Any] = {"id": msg_id, "method": method}
        if params is not None:
            payload["params"] = params
        if session_id is not None:
            payload["sessionId"] = session_id
        try:
            lock = self._send_lock
            if lock is None:
                await ws.send(json.dumps(payload))
            else:
                async with lock:
                    await ws.send(json.dumps(payload))
            return await asyncio.wait_for(fut, timeout=_CMD_TIMEOUT)
        finally:
            self._pending.pop(msg_id, None)

    # ------------------------------------------------------------------ messages

    def _on_raw(self, raw: str | bytes) -> None:
        try:
            msg = json.loads(raw)
        except Exception:
            return
        if not isinstance(msg, dict):
            return
        if "id" in msg:
            fut = self._pending.pop(msg["id"], None)
            if fut is not None and not fut.done():
                if "error" in msg:
                    err = msg.get("error") or {}
                    fut.set_exception(RuntimeError(f"CDP error {err.get('code')}: {err.get('message')}"))
                else:
                    fut.set_result(msg.get("result") or {})
            return
        method = msg.get("method")
        if not isinstance(method, str) or not method:
            return
        params = msg.get("params") or {}
        session_id = msg.get("sessionId")
        try:
            self._on_event(method, params, session_id)
        except Exception:
            logger.exception("traffic event handler failed for %s", method)

    def _on_event(self, method: str, params: dict, session_id: str | None) -> None:
        if method == "Target.attachedToTarget":
            info = params.get("targetInfo") or {}
            sid = params.get("sessionId")
            if info.get("type") == "page" and sid:
                self._page_sessions.add(sid)
                target_id = info.get("targetId")
                if isinstance(target_id, str) and target_id:
                    self._session_targets[sid] = target_id
                logger.debug(
                    "attached to page target ...%s (%s) session=%s",
                    str(info.get("targetId", ""))[-4:],
                    info.get("url", ""),
                    sid,
                )
                task = self._spawn(self._enable_network(sid, str(target_id or "")))
                self._enable_tasks.add(task)
                task.add_done_callback(self._enable_tasks.discard)
        elif method == "Target.detachedFromTarget":
            sid = params.get("sessionId")
            if sid:
                self._page_sessions.discard(sid)
                dead_target = self._session_targets.pop(sid, None)
                if dead_target:
                    self._net_ready_targets.discard(dead_target)
                self._drop_session_state(sid)
        elif method == "Network.requestWillBeSent":
            if session_id is not None:
                self._on_request_will_be_sent(session_id, params)
        elif method == "Network.requestWillBeSentExtraInfo":
            if session_id is not None:
                self._on_request_extra_info(session_id, params)
        elif method == "Network.responseReceived":
            if session_id is not None:
                self._on_response_received(session_id, params)
        elif method == "Network.responseReceivedExtraInfo":
            if session_id is not None:
                self._on_response_extra_info(session_id, params)
        elif method == "Network.loadingFinished":
            if session_id is not None:
                self._spawn(self._on_loading_finished(session_id, params))
        elif method == "Network.loadingFailed":
            if session_id is not None:
                self._on_loading_failed(session_id, params)
        elif method == "Network.webSocketCreated":
            if session_id is not None:
                self._on_ws_created(session_id, params)
        elif method == "Network.webSocketFrameSent":
            if session_id is not None:
                self._on_ws_frame(session_id, params, "sent")
        elif method == "Network.webSocketFrameReceived":
            if session_id is not None:
                self._on_ws_frame(session_id, params, "received")
        elif method == "Network.webSocketClosed":
            if session_id is not None:
                request_id = params.get("requestId")
                if isinstance(request_id, str):
                    self._ws_sockets.pop((session_id, request_id), None)

    def _drop_session_state(self, session_id: str) -> None:
        for key in [k for k in self._hops if k[0] == session_id]:
            hop = self._hops.pop(key, None)
            if hop is not None and hop.request_timer is not None:
                hop.request_timer.cancel()
        for waiter in [w for w in self._redirects if w.ident[0] == session_id]:
            if waiter.timer is not None:
                waiter.timer.cancel()
            self._redirects.remove(waiter)

    async def _enable_network(self, session_id: str, target_id: str = "") -> None:
        try:
            await self._send("Network.enable", dict(_NETWORK_ENABLE_PARAMS), session_id)
            if target_id:
                self._net_ready_targets.add(target_id)
            logger.debug("Network.enable sent for session %s", session_id)
        except Exception as exc:
            logger.warning("Network.enable failed for session %s: %s", session_id, exc)

    async def wait_target_ready(self, target_id: str, timeout: float = 8.0) -> bool:
        """Wait until Network.enable has been sent for ``target_id``'s page session.

        Used before navigating a freshly created owner tab so its first Document request is captured.
        """
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if target_id in self._net_ready_targets:
                return True
            await asyncio.sleep(0.02)
        logger.debug("traffic capture not ready for target ...%s within %.1fs", target_id[-6:], timeout)
        return False

    # ------------------------------------------------------------------ emission helpers

    def _next_key(self, session_id: str, request_id: str) -> tuple[str, int]:
        ident = (session_id, request_id)
        seq = self._seq.get(ident, -1) + 1
        self._seq[ident] = seq
        return f"{session_id}:{request_id}:{seq}", seq

    def _current_owner(self, target_id: str) -> str | None:
        if self._owner_lookup is None:
            return None
        try:
            return self._owner_lookup(target_id)
        except Exception:
            return None

    def _attribution(self, session_id: str | None) -> tuple[str | None, str | None]:
        """Map a flattened page session to ``(target_id, owner)`` for traffic notifications."""
        if not session_id:
            return None, None
        target_id = self._session_targets.get(session_id)
        if not target_id:
            return None, None
        return target_id, self._current_owner(target_id)

    def _deliver_attributed(self, kind: str, payload: dict, tab_id: str | None, owner: str | None) -> None:
        payload["tab_id"] = tab_id
        payload["owner"] = owner
        if kind == "ws":
            if self._emit_ws is not None:
                self._emit_ws(payload)
        else:
            self._emit(payload)

    def _flush_pending_attr(self, target_id: str, owner: str | None = None) -> None:
        timer = self._pending_attr_timers.pop(target_id, None)
        if timer is not None:
            timer.cancel()
        items = self._pending_attr.pop(target_id, None)
        if not items:
            return
        if owner is None:
            owner = self._current_owner(target_id)
        for kind, payload in items:
            self._deliver_attributed(kind, payload, target_id, owner)

    def _emit_attributed(self, session_id: str | None, kind: str, payload: dict) -> None:
        """Emit a notification with ``tab_id``/``owner`` attribution.

        A brand-new owner tab starts loading before its binding is registered, so notifications for a
        target without an owner yet are buffered briefly (in order) and flushed as soon as the owner
        becomes known or after a short grace period (truly unbound tabs keep owner=null).
        """
        tab_id, owner = self._attribution(session_id)
        if tab_id is not None and owner is None:
            self._pending_attr.setdefault(tab_id, []).append((kind, payload))
            if tab_id not in self._pending_attr_timers:
                try:
                    loop = asyncio.get_running_loop()
                    self._pending_attr_timers[tab_id] = loop.call_later(
                        _ATTR_GRACE_S, self._flush_pending_attr, tab_id
                    )
                except RuntimeError:
                    self._flush_pending_attr(tab_id)
            return
        if tab_id is not None and tab_id in self._pending_attr:
            # Owner became known: deliver earlier buffered notifications first to preserve order.
            self._flush_pending_attr(tab_id, owner)
        self._deliver_attributed(kind, payload, tab_id, owner)

    def _emit_traffic(self, session_id: str | None, payload: dict) -> None:
        self._emit_attributed(session_id, "traffic", payload)

    def _emit_request(self, hop: _Hop, headers: dict[str, str]) -> None:
        self._emit_traffic(
            hop.session_id,
            {
                "key": hop.key,
                "phase": "request",
                "request": {
                    "method": hop.method,
                    "url": hop.url,
                    "headers": headers,
                    "body": hop.body,
                    "body_encoding": hop.body_encoding,
                    "timestamp_ms": hop.started_at_ms,
                },
            },
        )

    def _flush_request(self, hop: _Hop) -> None:
        """Emit the request notification once (after extraInfo merged, or on timeout)."""
        if hop.request_emitted:
            return
        hop.request_emitted = True
        if hop.request_timer is not None:
            hop.request_timer.cancel()
            hop.request_timer = None
        headers = merge_headers(hop.primary_headers, hop.extra_request_headers)
        self._emit_request(hop, headers)

    def _emit_redirect_response(self, hop: _Hop, redirect: dict, params: dict, extra_headers: Any) -> None:
        self._flush_request(hop)
        timing = redirect.get("timing") if isinstance(redirect.get("timing"), dict) else {}
        req_time = timing.get("requestTime") if isinstance(timing.get("requestTime"), (int, float)) else None
        ttfb = None
        rhe = timing.get("receiveHeadersEnd")
        if isinstance(rhe, (int, float)) and rhe >= 0:
            ttfb = float(rhe)
        end_ts = params.get("timestamp")
        duration = None
        if req_time is not None and isinstance(end_ts, (int, float)):
            duration = max(0.0, (float(end_ts) - float(req_time)) * 1000.0)
        elif req_time is not None and isinstance(hop.response_timestamp, (int, float)):
            duration = max(0.0, (hop.response_timestamp - float(req_time)) * 1000.0)
        self._emit_traffic(
            hop.session_id,
            {
                "key": hop.key,
                "phase": "response",
                "response": {
                    "status": int(redirect.get("status") or 0),
                    "status_text": str(redirect.get("statusText") or ""),
                    "headers": merge_headers(redirect.get("headers"), extra_headers),
                    "mime": str(redirect.get("mimeType") or ""),
                    "body": None,
                    "body_encoding": "text",
                    "body_truncated": False,
                    "encoded_data_length": int(redirect.get("encodedDataLength") or 0),
                    "resource_type": hop.resource_type,
                    "timing": {
                        "ttfb_ms": _round_ms(ttfb),
                        "duration_ms": _round_ms(duration),
                        "started_at_ms": hop.started_at_ms,
                    },
                },
            }
        )

    def _flush_redirect_waiters(self, ident: tuple[str, str]) -> None:
        for waiter in [w for w in self._redirects if w.ident == ident]:
            self._redirects.remove(waiter)
            if waiter.timer is not None:
                waiter.timer.cancel()
                waiter.timer = None
            self._emit_redirect_response(waiter.hop, waiter.redirect, waiter.params, None)

    def _on_redirect_waiter_timeout(self, waiter: _RedirectWaiter) -> None:
        waiter.timer = None
        if waiter in self._redirects:
            self._redirects.remove(waiter)
            self._emit_redirect_response(waiter.hop, waiter.redirect, waiter.params, None)

    # ------------------------------------------------------------------ Network events

    def _on_request_will_be_sent(self, session_id: str, params: dict) -> None:
        if session_id not in self._page_sessions:
            return
        request_id = params.get("requestId")
        if not isinstance(request_id, str) or not request_id:
            return
        ident = (session_id, request_id)
        loop = asyncio.get_running_loop()

        redirect = params.get("redirectResponse")
        prev = self._hops.get(ident)
        if isinstance(redirect, dict) and prev is not None:
            self._hops.pop(ident, None)
            if prev.finish_timer is not None:
                prev.finish_timer.cancel()
                prev.finish_timer = None
            # Older redirect hops of the same request chain must be emitted first.
            self._flush_redirect_waiters(ident)
            # Complete the previous hop with the 3xx redirectResponse. Both its
            # requestWillBeSentExtraInfo and the 3xx responseReceivedExtraInfo may still
            # be in flight (they can arrive after the redirected requestWillBeSent), so
            # the waiter holds the hop until the extra info arrives or the timer fires.
            waiter = _RedirectWaiter(ident=ident, hop=prev, redirect=redirect, params=params)
            self._redirects.append(waiter)
            waiter.timer = loop.call_later(_REDIRECT_EXTRA_WAIT, self._on_redirect_waiter_timeout, waiter)

        key, seq = self._next_key(session_id, request_id)
        request = params.get("request") or {}
        req_url = str(request.get("url") or "").strip().lower()
        # Inline data:/blob: resources are not real network traffic; skip them.
        if req_url.startswith("data:") or req_url.startswith("blob:"):
            return
        wall = params.get("wallTime")
        if isinstance(wall, (int, float)) and wall > 0:
            started_ms = int(round(wall * 1000))
        else:
            started_ms = int(time.time() * 1000)
        body, body_encoding = _request_body(request)
        hop = _Hop(
            key=key,
            seq=seq,
            started_at_ms=started_ms,
            resource_type=params.get("type"),
            session_id=session_id,
            method=str(request.get("method") or "GET"),
            url=str(request.get("url") or ""),
            primary_headers=request.get("headers"),
            body=body,
            body_encoding=body_encoding,
            request_id=request_id,
        )
        self._hops[ident] = hop
        # Wait briefly for requestWillBeSentExtraInfo (Host, Cookie, Accept, ...), then emit anyway.
        hop.request_timer = loop.call_later(_REQUEST_EXTRA_WAIT, self._flush_request, hop)

    def _on_request_extra_info(self, session_id: str, params: dict) -> None:
        if session_id not in self._page_sessions:
            return
        request_id = params.get("requestId")
        if not isinstance(request_id, str) or not request_id:
            return
        ident = (session_id, request_id)
        hop: _Hop | None = None
        # A redirect hop still waiting for its 3xx extra info comes first: its request
        # extra info can arrive after the redirected requestWillBeSent was processed.
        for waiter in self._redirects:
            if waiter.ident == ident and not waiter.hop.request_emitted:
                hop = waiter.hop
                break
        if hop is None:
            current = self._hops.get(ident)
            if current is not None and not current.request_emitted:
                hop = current
        if hop is None:
            return
        hop.extra_request_headers = params.get("headers")
        self._flush_request(hop)

    def _on_response_extra_info(self, session_id: str, params: dict) -> None:
        if session_id not in self._page_sessions:
            return
        request_id = params.get("requestId")
        if not isinstance(request_id, str) or not request_id:
            return
        ident = (session_id, request_id)
        status_code = params.get("statusCode")
        headers = params.get("headers")
        # A pending redirect hop owns the 3xx extra info; anything else belongs to the current hop.
        for waiter in list(self._redirects):
            if waiter.ident != ident:
                continue
            redirect_status = int(waiter.redirect.get("status") or 0)
            if status_code is None or int(status_code) == redirect_status:
                self._redirects.remove(waiter)
                if waiter.timer is not None:
                    waiter.timer.cancel()
                    waiter.timer = None
                self._emit_redirect_response(waiter.hop, waiter.redirect, waiter.params, headers)
                return
        hop = self._hops.get(ident)
        if hop is not None:
            hop.response_extra_headers = headers

    def _on_response_received(self, session_id: str, params: dict) -> None:
        if session_id not in self._page_sessions:
            return
        request_id = params.get("requestId")
        if not isinstance(request_id, str) or not request_id:
            return
        ident = (session_id, request_id)
        response = params.get("response") or {}
        if not isinstance(response, dict):
            response = {}

        hop = self._hops.get(ident)
        if hop is None:
            resp_url = str(response.get("url") or "").strip().lower()
            if resp_url.startswith("data:") or resp_url.startswith("blob:"):
                return
            # We never saw requestWillBeSent (e.g. Network.enable raced the first navigation).
            # Synthesize the hop and emit a placeholder request so the response has an entry.
            key, seq = self._next_key(session_id, request_id)
            req_time = _extract_request_time(response)
            if req_time is not None:
                started_ms = int(round((time.time() - (time.monotonic() - req_time)) * 1000))
            else:
                started_ms = int(time.time() * 1000)
            hop = _Hop(
                key=key,
                seq=seq,
                started_at_ms=started_ms,
                resource_type=params.get("type"),
                session_id=session_id,
                method="GET",
                url=str(response.get("url") or ""),
                request_emitted=True,
                request_id=request_id,
            )
            self._hops[ident] = hop
            logger.debug("synthesized request entry for unobserved request %s", key)
            self._emit_request(hop, {})

        hop.response = response
        hop.response_timestamp = params.get("timestamp")
        hop.resource_type = params.get("type") or hop.resource_type
        timing = response.get("timing") if isinstance(response.get("timing"), dict) else {}
        req_time = timing.get("requestTime")
        if isinstance(req_time, (int, float)):
            hop.request_time = float(req_time)
        ttfb = None
        rhe = timing.get("receiveHeadersEnd")
        if isinstance(rhe, (int, float)) and rhe >= 0:
            ttfb = float(rhe)
        elif hop.request_time is not None and isinstance(hop.response_timestamp, (int, float)):
            ttfb = (float(hop.response_timestamp) - hop.request_time) * 1000.0
        hop.ttfb_ms = max(0.0, ttfb) if ttfb is not None else None
        if hop.finish_timer is None and hop.resource_type in _EARLY_HEADERS_RESOURCE_TYPES:
            try:
                loop = asyncio.get_running_loop()
                hop.finish_timer = loop.call_later(
                    _RESPONSE_HEADERS_GRACE_S, self._emit_response_headers_early, hop
                )
            except RuntimeError:
                self._emit_response_headers_early(hop)

    def _emit_response_headers_early(self, hop: _Hop) -> None:
        """Emit status + headers when loadingFinished is slow or never arrives.

        Chromium does not emit Network.loadingFinished for fetch() responses whose body is
        never consumed by JS, and slow/large responses can stay open for a long time. Sending
        a headers-only response after a short grace period keeps traffic entries out of a
        permanent Pending state; _on_loading_finished still emits the full body update if/when
        it arrives. Normal fast responses finish before the grace timer and are unchanged.
        """
        if hop.response is None or hop.headers_emitted:
            return
        if self._hops.get((hop.session_id, hop.request_id)) is not hop:
            return
        hop.finish_timer = None
        hop.headers_emitted = True
        response = hop.response
        self._flush_request(hop)
        self._emit_traffic(
            hop.session_id,
            {
                "key": hop.key,
                "phase": "response",
                "response": {
                    "status": int(response.get("status") or 0),
                    "status_text": str(response.get("statusText") or ""),
                    "headers": merge_headers(response.get("headers"), hop.response_extra_headers),
                    "mime": str(response.get("mimeType") or ""),
                    "body": None,
                    "body_encoding": "text",
                    "body_truncated": False,
                    "encoded_data_length": int(response.get("encodedDataLength") or 0),
                    "resource_type": hop.resource_type,
                    "timing": {
                        "ttfb_ms": _round_ms(hop.ttfb_ms),
                        "duration_ms": None,
                        "started_at_ms": hop.started_at_ms,
                    },
                },
            },
        )

    async def _on_loading_finished(self, session_id: str, params: dict) -> None:
        request_id = params.get("requestId")
        if not isinstance(request_id, str) or not request_id:
            return
        ident = (session_id, request_id)
        hop = self._hops.pop(ident, None)
        if hop is not None and hop.finish_timer is not None:
            hop.finish_timer.cancel()
            hop.finish_timer = None
        self._flush_redirect_waiters(ident)
        if hop is None or hop.response is None:
            return
        self._flush_request(hop)
        response = hop.response
        mime_l = str(response.get("mimeType") or "").lower()
        is_script = hop.resource_type == "Script" or ("javascript" in mime_l or "ecmascript" in mime_l)
        limit_bytes = self._script_max_body_bytes if is_script else MAX_BODY_BYTES
        body, body_encoding, truncated = None, "text", False
        try:
            result = await self._send("Network.getResponseBody", {"requestId": request_id}, session_id)
            body, body_encoding, truncated = _encode_body(result, limit_bytes)
        except Exception as exc:
            logger.debug("getResponseBody unavailable for %s/%s: %s", session_id, request_id, exc)

        response = hop.response
        finish_ts = params.get("timestamp")
        duration = None
        if hop.request_time is not None and isinstance(finish_ts, (int, float)):
            duration = max(0.0, (float(finish_ts) - hop.request_time) * 1000.0)
        elif hop.request_time is not None and isinstance(hop.response_timestamp, (int, float)):
            duration = max(0.0, (hop.response_timestamp - hop.request_time) * 1000.0)
        encoded = params.get("encodedDataLength")
        if not encoded:
            encoded = response.get("encodedDataLength") or 0
        self._emit_traffic(
            session_id,
            {
                "key": hop.key,
                "phase": "response",
                "response": {
                    "status": int(response.get("status") or 0),
                    "status_text": str(response.get("statusText") or ""),
                    "headers": merge_headers(response.get("headers"), hop.response_extra_headers),
                    "mime": str(response.get("mimeType") or ""),
                    "body": body,
                    "body_encoding": body_encoding,
                    "body_truncated": truncated,
                    "encoded_data_length": int(encoded or 0),
                    "resource_type": hop.resource_type,
                    "timing": {
                        "ttfb_ms": _round_ms(hop.ttfb_ms),
                        "duration_ms": _round_ms(duration),
                        "started_at_ms": hop.started_at_ms,
                    },
                },
            }
        )

    def _on_loading_failed(self, session_id: str, params: dict) -> None:
        request_id = params.get("requestId")
        if not isinstance(request_id, str) or not request_id:
            return
        ident = (session_id, request_id)
        hop = self._hops.pop(ident, None)
        if hop is not None and hop.finish_timer is not None:
            hop.finish_timer.cancel()
            hop.finish_timer = None
        self._flush_redirect_waiters(ident)
        if hop is None:
            return
        self._flush_request(hop)
        error = params.get("errorText") or ""
        if not error:
            blocked = params.get("blockedReason")
            error = f"net::ERR_BLOCKED_BY_CLIENT ({blocked})" if blocked else "net::ERR_FAILED"
        self._emit_traffic(session_id, {"key": hop.key, "phase": "failed", "error": str(error)})

    # ------------------------------------------------------------------ WebSocket frames

    def _on_ws_created(self, session_id: str, params: dict) -> None:
        if session_id not in self._page_sessions:
            return
        request_id = params.get("requestId")
        if not isinstance(request_id, str) or not request_id:
            return
        self._ws_sockets[(session_id, request_id)] = {
            "url": str(params.get("url") or ""),
            "socket_key": f"{session_id}:{request_id}",
        }

    def _on_ws_frame(self, session_id: str, params: dict, direction: str) -> None:
        if self._emit_ws is None or session_id not in self._page_sessions:
            return
        request_id = params.get("requestId")
        if not isinstance(request_id, str) or not request_id:
            return
        socket = self._ws_sockets.get((session_id, request_id))
        response = params.get("response") or {}
        try:
            opcode = int(response.get("opcode"))
        except (TypeError, ValueError):
            opcode = 1
        payload = response.get("payloadData")
        data = payload if isinstance(payload, str) else ""
        # CDP delivers text frames (opcode 1) as plain text and non-text frames (binary 2,
        # ping/pong/close) base64-encoded; pass through and cap the single-frame payload.
        truncated = False
        if len(data) > WS_MAX_FRAME_CHARS:
            data = data[:WS_MAX_FRAME_CHARS]
            truncated = True
        timestamp = params.get("timestamp")
        if isinstance(timestamp, (int, float)):
            timestamp_ms = int(round((time.time() - (time.monotonic() - float(timestamp))) * 1000))
        else:
            timestamp_ms = int(time.time() * 1000)
        out: dict[str, Any] = {
            "socket_key": f"{session_id}:{request_id}",
            "url": socket.get("url", "") if socket else "",
            "direction": direction,
            "opcode": opcode,
            "data": data,
            "timestamp_ms": timestamp_ms,
        }
        if truncated:
            out["truncated"] = True
        self._emit_attributed(session_id, "ws", out)
