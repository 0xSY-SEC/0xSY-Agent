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
import re
import time
import urllib.parse
from dataclasses import dataclass
from typing import Any, Callable

from websockets.asyncio.client import connect

from .pageguard import page_guard_script
from .security import sanitize_traffic_payload

logger = logging.getLogger("oxsy_browser.traffic")


class InterceptionError(RuntimeError):
    """CDP ``Fetch`` request interception could not be enabled on a page session.

    Raised instead of silently continuing: without interception the session's requests would leave
    Chrome without the scope/domain policy being applied.
    """

    def __init__(self, failures: dict[str, str]):
        self.failures = dict(failures)
        detail = "; ".join(f"{sid}: {err}" for sid, err in sorted(self.failures.items()))
        super().__init__(
            "request interception (CDP Fetch.enable) failed for "
            f"{len(self.failures)} page session(s); refusing to proceed without it: {detail}"
        )

MAX_BODY_BYTES = 256 * 1024  # 262144 bytes
SCRIPT_MAX_BODY_BYTES = 5 * 1024 * 1024  # 5242880 bytes (5 MiB) for Script/JS responses
WS_MAX_FRAME_CHARS = 65536  # per-frame data cap for traffic_ws notifications
WS_MAX_FRAME_BYTES = 256 * 1024  # per-frame payload byte cap (UTF-8)
WS_MAX_CONNECTION_BYTES = 8 * 1024 * 1024  # cumulative payload byte quota per WebSocket socket

_REQUEST_EXTRA_WAIT = 0.25  # seconds to wait for requestWillBeSentExtraInfo
_REQUEST_BODY_TIMEOUT = 0.8  # bounded wait for Network.getRequestPostData body recovery
_REDIRECT_EXTRA_WAIT = 0.5  # seconds to wait for the 3xx responseReceivedExtraInfo (flushed earlier when it arrives)
_ATTR_GRACE_S = 0.2  # buffer unbound-target notifications this long for a late owner binding
_RESPONSE_HEADERS_GRACE_S = 0.5  # emit status+headers if loadingFinished has not arrived yet
# Resource types whose response body is consumed by page JS (not by the parser/loader). These
# can legitimately never emit Network.loadingFinished (unread fetch bodies, SSE / streaming
# responses, sendBeacon), so status + headers are forwarded early after the grace period.
_EARLY_HEADERS_RESOURCE_TYPES = frozenset({"Fetch", "XHR", "EventSource", "Ping", "Preflight"})
# CDP target types whose network requests must be intercepted: top-level pages plus their
# child targets (cross-origin iframes / OOPIFs, dedicated & shared workers, service workers).
_INTERCEPTED_TARGET_TYPES = frozenset(
    {"page", "iframe", "worker", "shared_worker", "service_worker", "background_page", "webview", "other"}
)
# Child target types that can themselves own nested targets (OOPIFs with workers, etc.).
# These are also the target types on which Chrome implements the Fetch domain.
_AUTO_ATTACH_PARENT_TYPES = frozenset({"page", "iframe"})

# Request-interception (CDP Fetch) hard gate: how many times ``Fetch.enable`` is attempted per
# page session and how long to wait between attempts. If every attempt fails the session is
# reported as *unprotected* and the sidecar refuses to drive it (fail closed, never fail open).
_FETCH_ENABLE_ATTEMPTS = 3
_FETCH_ENABLE_RETRY_DELAY = 0.2

# Content types whose request bodies must be preserved as raw bytes (base64) even when the
# bytes happen to be valid UTF-8. Text-ish types (JSON, form-urlencoded, plain, XML, ...) stay text.
_BINARY_CONTENT_TYPES = frozenset(
    {
        "application/octet-stream",
        "application/protobuf",
        "application/x-protobuf",
        "application/vnd.google.protobuf",
        "application/grpc",
        "application/grpc+proto",
        "application/pdf",
        "application/zip",
        "application/gzip",
        "application/x-gzip",
        "application/x-binary",
        "application/msgpack",
        "application/x-msgpack",
        "application/cbor",
    }
)


_NETWORK_ENABLE_PARAMS = {
    # Keep response bodies around long enough for Network.getResponseBody;
    # what we emit is still capped at MAX_BODY_BYTES.
    "maxTotalBufferSize": 256 * 1024 * 1024,
    "maxResourceBufferSize": 64 * 1024 * 1024,
    "maxPostDataSize": 1024 * 1024,
}

_CMD_TIMEOUT = 30.0


def _ws_byte_len(data: str) -> int:
    return len(data.encode("utf-8", errors="ignore"))


def _truncate_ws_data(data: str, max_chars: int, max_bytes: int) -> tuple[str, bool]:
    """Truncate WebSocket frame text to at most ``max_chars`` chars and ``max_bytes`` UTF-8 bytes."""
    if not data:
        return data, False
    if len(data) <= max_chars and _ws_byte_len(data) <= max_bytes:
        return data, False
    out: list[str] = []
    chars = 0
    total = 0
    for ch in data:
        if chars >= max_chars:
            break
        size = len(ch.encode("utf-8", errors="ignore"))
        if total + size > max_bytes:
            break
        out.append(ch)
        chars += 1
        total += size
    return "".join(out), True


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


def _encode_body(result: dict, limit_bytes: int = MAX_BODY_BYTES) -> tuple[str | None, str, bool, int]:
    """Turn a ``Network.getResponseBody`` result into ``(body, encoding, truncated, body_bytes)``.

    ``body_bytes`` is the decoded full body byte length BEFORE truncation.
    """
    body = result.get("body")
    if body is None:
        return None, "text", False, 0
    if result.get("base64Encoded"):
        try:
            raw = base64.b64decode(body)
        except Exception:
            raw = b""
        full_bytes = len(raw)
        truncated = full_bytes > limit_bytes
        if truncated:
            raw = raw[:limit_bytes]
        return base64.b64encode(raw).decode("ascii"), "base64", truncated, full_bytes
    # textual body
    if not isinstance(body, str):
        body = _hval(body)
    try:
        raw = body.encode("utf-8")
    except UnicodeEncodeError:
        body = body.encode("utf-8", errors="replace").decode("utf-8")
        raw = body.encode("utf-8")
    full_bytes = len(raw)
    if full_bytes > limit_bytes:
        return raw[:limit_bytes].decode("utf-8", errors="ignore"), "text", True, full_bytes
    return body, "text", False, full_bytes


def _header_value(headers: Any, name: str) -> str:
    """Case-insensitive header lookup returning the last value as a plain string."""
    lower = name.lower()
    if not isinstance(headers, dict):
        return ""
    for key, value in headers.items():
        if str(key).lower() != lower:
            continue
        if isinstance(value, (list, tuple)):
            return ", ".join(_hval(v) for v in value)
        return _hval(value)
    return ""


def _is_binary_content_type(content_type: str) -> bool:
    main = content_type.split(";", 1)[0].strip().lower()
    if not main:
        return False
    if main.startswith("multipart/"):
        return True
    if main.startswith(("image/", "audio/", "video/", "font/")):
        return True
    return main in _BINARY_CONTENT_TYPES


def _format_request_body(raw: bytes | None, content_type: str) -> tuple[str | None, str, bool, int]:
    """Encode raw request bytes as text or base64, truncating safely on byte boundaries.

    Returns ``(body, body_encoding, body_truncated, body_bytes)`` where ``body_bytes`` is the
    full decoded request body length before truncation.
    """
    if raw is None:
        return None, "text", False, 0
    total = len(raw)
    use_base64 = _is_binary_content_type(content_type)
    if not use_base64:
        try:
            text_full = raw.decode("utf-8")
        except UnicodeDecodeError:
            use_base64 = True
        else:
            if total > MAX_BODY_BYTES:
                # Slice by bytes; errors="ignore" drops any incomplete trailing code point so
                # the emitted text stays valid UTF-8.
                text = raw[:MAX_BODY_BYTES].decode("utf-8", errors="ignore")
                return text, "text", True, total
            return text_full, "text", False, total
    truncated = total > MAX_BODY_BYTES
    payload = raw[:MAX_BODY_BYTES] if truncated else raw
    return base64.b64encode(payload).decode("ascii"), "base64", truncated, total


def _raw_request_body(request: dict) -> bytes | None:
    """Extract raw request body bytes from a requestWillBeSent ``request`` object."""
    entries = request.get("postDataEntries")
    if isinstance(entries, list):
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
            return b"".join(chunks)
    post = request.get("postData")
    if isinstance(post, str):
        try:
            return post.encode("utf-8")
        except UnicodeEncodeError:
            return post.encode("utf-8", errors="replace")
    return None


def _request_body_with_raw(
    request: dict,
) -> tuple[bytes | None, str | None, str, bool, bool, int]:
    """Extract both the raw request body bytes and the encoded body fields."""
    raw = _raw_request_body(request)
    content_type = _header_value(request.get("headers"), "content-type")
    body, body_encoding, body_truncated, body_bytes = _format_request_body(raw, content_type)
    has_post_data = request.get("hasPostData") is True
    body_unavailable = has_post_data and raw is None
    return raw, body, body_encoding, body_truncated, body_unavailable, body_bytes


def _request_body(request: dict) -> tuple[str | None, str, bool, bool, int]:
    """Extract the request post body from a requestWillBeSent ``request`` object.

    Returns ``(body, body_encoding, body_truncated, body_unavailable, body_bytes)``.
    ``body_unavailable`` is true when Chrome reported ``hasPostData`` but the body is absent
    (the caller then attempts ``Network.getRequestPostData`` recovery).
    """
    (
        _raw,
        body,
        body_encoding,
        body_truncated,
        body_unavailable,
        body_bytes,
    ) = _request_body_with_raw(request)
    return body, body_encoding, body_truncated, body_unavailable, body_bytes


def _raw_from_post_data_result(result: Any) -> bytes | None:
    """Extract raw bytes from a ``Network.getRequestPostData`` result, or None."""
    if not isinstance(result, dict):
        return None
    raw: bytes | None = None
    post = result.get("postData")
    if isinstance(post, str):
        if result.get("base64Encoded"):
            try:
                raw = base64.b64decode(post)
            except Exception:
                raw = None
        else:
            try:
                raw = post.encode("utf-8")
            except UnicodeEncodeError:
                raw = post.encode("utf-8", errors="replace")
    if raw is None:
        entries = result.get("postDataEntries")
        if isinstance(entries, list):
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
                raw = b"".join(chunks)
    return raw


def _body_from_post_data_result(result: Any, content_type: str) -> tuple[str, str, bool, int] | None:
    """Parse a ``Network.getRequestPostData`` result into encoded body fields, or None."""
    raw = _raw_from_post_data_result(result)
    if raw is None:
        return None
    body, body_encoding, body_truncated, body_bytes = _format_request_body(raw, content_type)
    return body, body_encoding, body_truncated, body_bytes


_MULTIPART_BOUNDARY_RE = re.compile(r'(?:^|;)\s*boundary\s*=\s*(?:"([^"]*)"|([^;\s]+))', re.IGNORECASE)
_FILENAME_STAR_RE = re.compile(r"(?:^|;)\s*filename\*\s*=\s*([^;]+)", re.IGNORECASE)
_FILENAME_RE = re.compile(r'(?:^|;)\s*filename\s*=\s*(?:"((?:\\.|[^"\\])*)"|([^;]*))', re.IGNORECASE)
_CONTENT_LENGTH_RE = re.compile(r"^\s*([0-9]+)\s*$")


@dataclass
class _MultipartPart:
    headers: bytes
    content_start: int
    content_end: int


def _is_multipart_content_type(content_type: str) -> bool:
    main = (content_type or "").split(";", 1)[0].strip().lower()
    return main.startswith("multipart/")


def _multipart_boundary(content_type: str) -> str | None:
    match = _MULTIPART_BOUNDARY_RE.search(content_type or "")
    if not match:
        return None
    boundary = match.group(1) if match.group(1) is not None else match.group(2)
    boundary = (boundary or "").strip()
    return boundary or None


def _parse_content_length(value: str) -> int | None:
    match = _CONTENT_LENGTH_RE.match(value or "")
    if not match:
        return None
    try:
        return int(match.group(1))
    except ValueError:
        return None


def _basename(name: str) -> str:
    return re.split(r"[\\/]", name)[-1]


def _part_filename(headers: bytes) -> str | None:
    """Return the basename from a part's Content-Disposition filename parameter."""
    try:
        text = headers.decode("utf-8")
    except UnicodeDecodeError:
        text = headers.decode("latin-1", errors="replace")
    # Unfold obs-fold continuation lines before splitting headers.
    text = re.sub(r"\r?\n[ \t]+", " ", text)
    disposition: str | None = None
    for line in re.split(r"\r?\n", text):
        name, sep, rest = line.partition(":")
        if sep and name.strip().lower() == "content-disposition":
            disposition = rest.strip()
            break
    if not disposition:
        return None
    star = _FILENAME_STAR_RE.search(disposition)
    if star:
        raw_value = star.group(1).strip().strip('"')
        charset, _, encoded = raw_value.partition("''")
        if encoded:
            try:
                decoded = urllib.parse.unquote(
                    encoded, encoding=(charset.strip() or "utf-8"), errors="replace"
                )
            except LookupError:
                decoded = urllib.parse.unquote(encoded, errors="replace")
        else:
            decoded = urllib.parse.unquote(raw_value, errors="replace")
        basename = _basename(decoded.strip())
        if basename:
            return basename
    match = _FILENAME_RE.search(disposition)
    if not match:
        return None
    if match.group(1) is not None:
        value = re.sub(r"\\(.)", r"\1", match.group(1))
    else:
        value = (match.group(2) or "").strip()
    basename = _basename(value.strip())
    return basename or None


def _parse_multipart_parts(raw: bytes, boundary: str) -> list[_MultipartPart] | None:
    """Split a multipart body into parts with byte offsets into ``raw``."""
    if not boundary:
        return None
    delim = b"--" + boundary.encode("utf-8", errors="replace")

    def _is_delimiter_line(idx: int) -> bool:
        if idx < 0:
            return False
        if idx == 0:
            pass
        elif idx >= 2 and raw[idx - 2 : idx] == b"\r\n":
            pass
        elif idx >= 1 and raw[idx - 1 : idx] == b"\n":
            pass
        else:
            return False
        after = idx + len(delim)
        return (
            raw[after : after + 2] in (b"\r\n", b"--")
            or raw[after : after + 1] == b"\n"
        )

    start = -1
    scan = 0
    while True:
        idx = raw.find(delim, scan)
        if idx < 0:
            return None
        if _is_delimiter_line(idx):
            start = idx
            break
        scan = idx + 1

    parts: list[_MultipartPart] = []
    pos = start
    while True:
        after = pos + len(delim)
        if raw[after : after + 2] == b"--":
            return parts
        if raw[after : after + 2] == b"\r\n":
            cursor = after + 2
        elif raw[after : after + 1] == b"\n":
            cursor = after + 1
        else:
            return None
        hdr_end = raw.find(b"\r\n\r\n", cursor)
        sep_len = 4
        lf_end = raw.find(b"\n\n", cursor)
        if lf_end >= 0 and (hdr_end < 0 or lf_end < hdr_end):
            hdr_end = lf_end
            sep_len = 2
        if hdr_end < 0:
            return None
        headers = raw[cursor:hdr_end]
        content_start = hdr_end + sep_len
        next_pos = -1
        scan = content_start
        while True:
            idx = raw.find(delim, scan)
            if idx < 0:
                return None
            if _is_delimiter_line(idx):
                next_pos = idx
                break
            scan = idx + 1
        if next_pos >= 2 and raw[next_pos - 2 : next_pos] == b"\r\n":
            content_end = next_pos - 2
        elif next_pos >= 1 and raw[next_pos - 1 : next_pos] == b"\n":
            content_end = next_pos - 1
        else:
            return None
        if content_end < content_start:
            return None
        parts.append(
            _MultipartPart(
                headers=headers,
                content_start=content_start,
                content_end=content_end,
            )
        )
        pos = next_pos


def _registry_bytes(registry: Any, name: str) -> bytes | None:
    if registry is None:
        return None
    try:
        data = registry.get(name)
    except Exception:
        return None
    if isinstance(data, (bytes, bytearray, memoryview)):
        return bytes(data)
    return None


def _repair_multipart_body(
    raw: bytes | None,
    content_type: str,
    content_length: int | None,
    registry: Any,
    has_post_data: bool = False,
) -> tuple[bytes | None, bool]:
    """Fill empty file parts of a CDP-captured multipart body from the upload registry.

    Returns ``(repaired_raw_or_None, body_partial)``. ``repaired_raw`` is None when
    the captured body should be kept unchanged (including when repair is impossible).
    """
    if not _is_multipart_content_type(content_type):
        return None, False
    if raw is None:
        partial = (content_length is not None and content_length > 0) or (
            content_length is None and has_post_data
        )
        return None, partial
    boundary = _multipart_boundary(content_type)
    if not boundary:
        return None, content_length is not None and len(raw) < content_length
    parts = _parse_multipart_parts(raw, boundary)
    if parts is None:
        return None, content_length is not None and len(raw) < content_length

    insertions: list[tuple[int, bytes]] = []
    unfilled = 0
    for part in parts:
        filename = _part_filename(part.headers)
        if not filename:
            continue
        if part.content_end > part.content_start:
            continue  # Never overwrite captured bytes.
        data = _registry_bytes(registry, filename)
        if data is None:
            unfilled += 1
            continue
        if data:
            insertions.append((part.content_start, data))
    if insertions:
        pieces: list[bytes] = []
        last = 0
        for position, data in sorted(insertions, key=lambda item: item[0]):
            pieces.append(raw[last:position])
            pieces.append(data)
            last = position
        pieces.append(raw[last:])
        reconstructed = b"".join(pieces)
    else:
        reconstructed = raw

    if content_length is not None:
        complete = len(reconstructed) == content_length
    else:
        complete = unfilled == 0

    if complete:
        if reconstructed == raw:
            return None, False
        return reconstructed, False

    partial = unfilled > 0 or (
        content_length is not None and len(raw) < content_length
    )
    return None, partial


def _round_ms(value: float | None) -> float | None:
    if value is None:
        return None
    return round(float(value), 2)


_TARGET_URL_TTL = 30.0
_TARGET_URL_MAX = 1024


def _url_target_key(url: str) -> tuple[str, int] | None:
    """Return the normalized ``(host, port)`` a ws(s)/http(s) URL connects to."""
    try:
        parsed = urllib.parse.urlparse((url or "").strip())
        scheme = (parsed.scheme or "").lower()
        host = (parsed.hostname or "").lower().rstrip(".")
        port = parsed.port
    except Exception:
        return None
    if not host:
        return None
    if scheme in ("ws", "http"):
        default = 80
    elif scheme in ("wss", "https"):
        default = 443
    else:
        return None
    if port is None:
        port = default
    return host, int(port)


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
    raw_body: bytes | None = None
    body: str | None = None
    body_encoding: str = "text"
    body_truncated: bool = False
    body_unavailable: bool = False
    body_partial: bool = False
    body_bytes: int = 0
    has_post_data: bool = False
    content_type: str = ""
    body_recovery_pending: bool = False
    body_recovery_task: asyncio.Task | None = None
    request_flush_requested: bool = False
    extra_request_headers: dict | None = None
    extra_request_received: bool = False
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
        upload_registry: Any | None = None,
        secrets: dict[str, str] | None = None,
        policy: Any | None = None,
        on_blocked: Callable[[str | None, str, str, Any], None] | None = None,
        ws_proxy_active: bool = False,
    ):
        self._ws_url = ws_url
        self._emit = emit
        self._emit_ws = emit_ws
        self._owner_lookup = owner_lookup
        self._upload_registry = upload_registry
        self._secrets = dict(secrets or {})
        # Request-level SSRF/domain enforcement via the CDP Fetch domain: every page session
        # pauses HTTP(S) requests before they leave Chrome and fails disallowed ones.
        self._policy = policy
        self._on_blocked = on_blocked
        # True when self-launched Chromium routes every TCP connection through the sidecar's
        # SOCKS5 policy proxy; it (not the CDP event-time check) blocks WebSocket handshakes.
        self._ws_proxy_active = bool(ws_proxy_active)
        self._pending_ws_targets: dict[tuple[str, int], tuple[str, float]] = {}
        self._recent_http_targets: dict[tuple[str, int], tuple[str, float]] = {}
        if script_max_body_bytes is None:
            try:
                script_max_body_bytes = int(os.environ.get("OXSY_TRAFFIC_SCRIPT_MAX_BODY_BYTES", ""))
            except (TypeError, ValueError):
                script_max_body_bytes = SCRIPT_MAX_BODY_BYTES
            script_max_body_bytes = max(256 * 1024, min(50 * 1024 * 1024, script_max_body_bytes))
        self._script_max_body_bytes = script_max_body_bytes
        self._ws_sockets: dict[tuple[str, str], dict[str, Any]] = {}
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
        # Every attached CDP session whose requests must be intercepted: top-level pages plus
        # their OOPIFs / workers / service workers (child targets auto-attach on the page session).
        self._page_sessions: set[str] = set()
        # CDP target type per attached session (`page`, `iframe`, `worker`, ...).
        self._session_types: dict[str, str] = {}
        # Page sessions whose ``Fetch.enable`` was acknowledged by Chrome, and the sessions whose
        # enable failed after all retries (``{session_id: error}``). While a session is unprotected
        # its requests would leave Chrome unchecked, so the sidecar must not act on it.
        self._fetch_enabled: set[str] = set()
        self._fetch_broken: dict[str, str] = {}
        # Page/worker guard installation (WebSocket for external CDP; WebTransport/WebRTC media
        # guard in every mode) per attached session.
        self._guard_installed: set[str] = set()
        self._guard_scripts: dict[str, str] = {}
        self._guard_broken: dict[str, str] = {}
        self._bg: set[asyncio.Task] = set()
        self._enable_tasks: set[asyncio.Task] = set()
        self._ready = asyncio.Event()

    # ------------------------------------------------------------------ lifecycle

    async def set_policy(self, policy: Any) -> None:
        """Swap the request-level CDP Fetch policy (BUG-26) and make sure every page session that
        is already open is intercepted under the new policy.

        ``Fetch.enable`` is normally sent when a page target attaches. Sessions that attached while
        no policy was set (``policy=None``) or whose enable failed never got it, so re-asserting it
        here closes that gap for already-open tabs (subresources, iframes, in-page ``fetch``). The
        call is idempotent for sessions that already have it.

        Swapping to a non-enforcing policy is symmetric and silent: ``Fetch`` stays enabled (the
        policy object itself decides what is allowed) and nothing is re-sent or disabled.

        Raises ``InterceptionError`` when a session still cannot be intercepted after retries, so
        the caller can fail closed instead of leaving that tab unchecked.
        """
        self._policy = policy
        if policy is None:
            return
        failures = await self.ensure_interception()
        await self.ensure_guard()
        if failures:
            raise InterceptionError(failures)

    def interception_wanted(self) -> bool:
        """True when request interception is required (a policy object is set)."""
        return self._policy is not None

    def unprotected_sessions(self) -> dict[str, str]:
        """Page sessions currently attached without ``Fetch`` interception or the page guard.

        Returns ``{session_id: error}``. Empty when every attached page session is intercepted
        and has the connection guard installed.
        """
        result = {
            sid: err
            for sid, err in self._fetch_broken.items()
            if sid in self._page_sessions
        }
        for sid, err in self._guard_broken.items():
            if sid in self._page_sessions and sid not in result:
                result[sid] = err
        return result

    async def ensure_interception(self) -> dict[str, str]:
        """(Re-)enable ``Fetch`` on every attached page session that does not have it yet.

        Returns the sessions that are still unprotected after retries (empty dict on success).
        """
        if not self.interception_wanted():
            return {}
        pending = [
            sid for sid in self._page_sessions if sid not in self._fetch_enabled
        ]
        if not pending:
            return {}
        results = await asyncio.gather(
            *(self._enable_fetch(sid) for sid in pending), return_exceptions=True
        )
        failures: dict[str, str] = {}
        for sid, result in zip(pending, results):
            # _enable_fetch returns the error text on failure (None on success); gather only wraps
            # real exceptions (e.g. a cancelled task) in the results list.
            if isinstance(result, BaseException):
                failures[sid] = str(result) or type(result).__name__
            elif isinstance(result, str) and result:
                failures[sid] = result
        # Re-assert child auto-attach on the sessions enabled here too: a page/iframe session
        # that attached while no policy was set never sent `Target.setAutoAttach`, so its
        # OOPIFs/workers would otherwise stay uninstrumented.
        for sid in pending:
            if sid in failures:
                continue
            if self._session_types.get(sid, "") in _AUTO_ATTACH_PARENT_TYPES:
                error = await self._auto_attach_children(sid)
                if error is not None:
                    failures[sid] = error
                    self._fetch_enabled.discard(sid)
                    self._fetch_broken[sid] = error
        return failures

    async def ensure_guard(self) -> dict[str, str]:
        """Install/refresh the injected connection guard on every attached session.

        Returns ``{session_id: last_error}`` for sessions whose guard could not be installed.
        """
        if self._policy is None:
            return {}
        for sid in list(self._page_sessions):
            await self._install_guard(sid, self._session_types.get(sid, ""))
        return {
            sid: err
            for sid, err in self._guard_broken.items()
            if sid in self._page_sessions
        }

    async def _install_guard(self, session_id: str, target_type: str = "") -> str | None:
        """Install the page/worker guard, or refresh its active-policy flag, on one session."""
        if self._policy is None:
            return None
        policy_active = bool(getattr(self._policy, "active", False))
        guard_ws = not self._ws_proxy_active
        if session_id in self._guard_installed:
            flag = "true" if policy_active else "false"
            try:
                await self._send(
                    "Runtime.evaluate",
                    {
                        "expression": (
                            "globalThis.__oxsyGuardSetPolicyActive && "
                            f"globalThis.__oxsyGuardSetPolicyActive({flag})"
                        ),
                        "returnByValue": True,
                    },
                    session_id,
                )
            except Exception as exc:
                logger.debug("guard policy-active refresh failed for %s: %s", session_id, exc)
            return None
        script = page_guard_script(guard_websocket=guard_ws, policy_active=policy_active)
        errors: list[str] = []
        if guard_ws:
            # Bindings are per execution context in Chromium and do not survive navigation.
            # Enable Runtime to observe new execution contexts (re-bound in
            # _bind_execution_context) and bind the current contexts now.
            try:
                await self._send("Runtime.enable", {}, session_id)
            except Exception as exc:
                errors.append(f"Runtime.enable failed: {exc}")
            for binding_name in ("__oxsyWsCheck", "__oxsyWsLog"):
                try:
                    await self._send("Runtime.addBinding", {"name": binding_name}, session_id)
                except Exception as exc:
                    errors.append(f"Runtime.addBinding({binding_name}) failed: {exc}")
        try:
            await self._send(
                "Runtime.evaluate",
                {"expression": script, "returnByValue": True},
                session_id,
            )
        except Exception as exc:
            errors.append(f"Runtime.evaluate guard failed: {exc}")
        if not errors and target_type in (
            "page",
            "iframe",
            "background_page",
            "webview",
        ):
            try:
                # Chromium only applies new-document scripts once the Page domain is enabled
                # on this session (otherwise addScript returns an identifier but never runs).
                await self._send("Page.enable", {}, session_id)
                res = await self._send(
                    "Page.addScriptToEvaluateOnNewDocument",
                    {"source": script},
                    session_id,
                )
                identifier = res.get("identifier") if isinstance(res, dict) else None
                if isinstance(identifier, str) and identifier:
                    self._guard_scripts[session_id] = identifier
            except Exception as exc:
                errors.append(f"Page.addScriptToEvaluateOnNewDocument guard failed: {exc}")
        if errors:
            error = "; ".join(errors)
            self._guard_broken[session_id] = error
            self._guard_installed.discard(session_id)
            logger.warning(
                "connection guard installation failed for session %s (%s): %s",
                session_id,
                target_type or "?",
                error,
            )
            return error
        self._guard_broken.pop(session_id, None)
        self._guard_installed.add(session_id)
        return None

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
            self._cancel_hop(waiter.hop)
        self._redirects.clear()
        for hop in self._hops.values():
            self._cancel_hop(hop)
        self._page_sessions.clear()
        self._session_types.clear()
        self._session_targets.clear()
        self._net_ready_targets.clear()
        self._hops.clear()
        self._seq.clear()
        self._ws_sockets.clear()
        self._pending_ws_targets.clear()
        self._recent_http_targets.clear()
        self._fetch_enabled.clear()
        self._fetch_broken.clear()
        self._guard_installed.clear()
        self._guard_scripts.clear()
        self._guard_broken.clear()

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
                            {"autoAttach": True, "waitForDebuggerOnStart": True, "flatten": True},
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
            target_type = info.get("type") if isinstance(info.get("type"), str) else ""
            if isinstance(sid, str) and sid and target_type in _INTERCEPTED_TARGET_TYPES:
                self._page_sessions.add(sid)
                self._session_types[sid] = target_type
                target_id = info.get("targetId")
                if isinstance(target_id, str) and target_id:
                    self._session_targets[sid] = target_id
                logger.debug(
                    "attached to %s target ...%s (%s) session=%s",
                    target_type,
                    str(info.get("targetId", ""))[-4:],
                    info.get("url", ""),
                    sid,
                )
                task = self._spawn(self._enable_network(sid, str(target_id or ""), target_type))
                self._enable_tasks.add(task)
                task.add_done_callback(self._enable_tasks.discard)
        elif method == "Target.detachedFromTarget":
            sid = params.get("sessionId")
            if sid:
                self._page_sessions.discard(sid)
                self._session_types.pop(sid, None)
                self._fetch_enabled.discard(sid)
                self._fetch_broken.pop(sid, None)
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
                self._spawn(self._on_loading_failed(session_id, params))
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
        elif method == "Fetch.requestPaused":
            if session_id is not None and self._policy is not None:
                self._spawn(self._handle_fetch_paused(session_id, params))
        elif method == "Runtime.bindingCalled":
            if session_id is not None:
                self._spawn(self._on_binding_called(session_id, params))
        elif method == "Runtime.executionContextCreated":
            if session_id is not None and self._policy is not None and not self._ws_proxy_active:
                self._spawn(self._bind_execution_context(session_id, params))

    async def _bind_execution_context(self, session_id: str, params: dict) -> None:
        """Bind the WebSocket guard bindings on a newly created execution context."""
        context = params.get("context") if isinstance(params.get("context"), dict) else {}
        context_id = context.get("id")
        if not isinstance(context_id, int):
            return
        for binding_name in ("__oxsyWsCheck", "__oxsyWsLog"):
            try:
                await self._send(
                    "Runtime.addBinding",
                    {"name": binding_name, "executionContextId": context_id},
                    session_id,
                )
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                logger.debug(
                    "Runtime.addBinding(%s) failed for session %s context %s: %s",
                    binding_name,
                    session_id,
                    context_id,
                    exc,
                )

    async def _on_binding_called(self, session_id: str, params: dict) -> None:
        """Handle calls from the injected page guard (WebSocket policy checks/logs)."""
        name = params.get("name")
        payload = params.get("payload")
        if name not in ("__oxsyWsCheck", "__oxsyWsLog") or not isinstance(payload, str):
            return
        try:
            data = json.loads(payload)
        except Exception:
            return
        if not isinstance(data, dict):
            return
        target_id = self._session_targets.get(session_id)
        if name == "__oxsyWsLog":
            url = data.get("url")
            reason = data.get("reason")
            if isinstance(url, str) and url and isinstance(reason, str) and reason:
                self._report_blocked(url, reason, "WebSocket", target_id)
            return
        req_id = data.get("id")
        url = data.get("url")
        if not isinstance(req_id, str) or not req_id:
            return
        allowed = False
        reason = ""
        if not isinstance(url, str) or not url:
            reason = "request has no URL (fail closed)"
        else:
            policy = self._policy
            if policy is None:
                reason = "no active URL policy (fail closed)"
            else:
                lower = url.lower()
                if lower.startswith("wss://"):
                    probe = "https://" + url[6:]
                elif lower.startswith("ws://"):
                    probe = "http://" + url[5:]
                elif lower.startswith("https://") or lower.startswith("http://"):
                    probe = url
                else:
                    probe = ""
                    scheme = url.split(":", 1)[0] if ":" in url else "?"
                    reason = (
                        f"URL scheme `{scheme}` is not allowed by request interception "
                        "(only ws/wss)"
                    )
                if probe:
                    try:
                        await policy.validate_url(probe)
                        allowed = True
                    except Exception as exc:
                        reason = str(exc) or type(exc).__name__
        if not allowed:
            self._report_blocked(url if isinstance(url, str) else "", reason, "WebSocket", target_id)
        result = json.dumps({"id": req_id, "allowed": allowed})
        expression = f"globalThis.__oxsyWsResult && globalThis.__oxsyWsResult({result})"
        try:
            await self._send(
                "Runtime.evaluate", {"expression": expression, "returnByValue": True}, session_id
            )
        except Exception as exc:
            logger.debug(
                "failed to deliver WebSocket policy result to session %s: %s", session_id, exc
            )

    def _cancel_hop(self, hop: _Hop) -> None:
        if hop.request_timer is not None:
            hop.request_timer.cancel()
            hop.request_timer = None
        if hop.finish_timer is not None:
            hop.finish_timer.cancel()
            hop.finish_timer = None
        task, hop.body_recovery_task = hop.body_recovery_task, None
        hop.body_recovery_pending = False
        if task is not None and not task.done():
            task.cancel()

    def _drop_session_state(self, session_id: str) -> None:
        for key in [k for k in self._hops if k[0] == session_id]:
            hop = self._hops.pop(key, None)
            if hop is not None:
                self._cancel_hop(hop)
        for waiter in [w for w in self._redirects if w.ident[0] == session_id]:
            if waiter.timer is not None:
                waiter.timer.cancel()
            self._cancel_hop(waiter.hop)
            self._redirects.remove(waiter)
        for key in [k for k in self._seq if k[0] == session_id]:
            self._seq.pop(key, None)
        for key in [k for k in self._ws_sockets if k[0] == session_id]:
            self._ws_sockets.pop(key, None)
        self._guard_installed.discard(session_id)
        self._guard_scripts.pop(session_id, None)
        self._guard_broken.pop(session_id, None)

    async def _auto_attach_children(self, session_id: str) -> str | None:
        """Auto-attach child targets (OOPIFs, workers, service workers) on a page/iframe session.

        Browser-level ``Target.setAutoAttach`` only sees top-level targets; without this call a
        page's cross-origin iframes and workers get their own CDP sessions that are never
        intercepted (their requests would leave Chrome unchecked). Returns an error string or
        ``None`` on success.
        """
        try:
            await self._send(
                "Target.setAutoAttach",
                {"autoAttach": True, "waitForDebuggerOnStart": True, "flatten": True},
                session_id,
            )
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            return f"Target.setAutoAttach failed: {exc}"
        return None

    async def _enable_network(self, session_id: str, target_id: str = "", target_type: str = "page") -> None:
        try:
            await self._send("Network.enable", dict(_NETWORK_ENABLE_PARAMS), session_id)
        except Exception as exc:
            logger.warning("Network.enable failed for session %s: %s", session_id, exc)
        # Request interception is a hard gate, not a capture nicety: enable it independently of
        # Network.enable and record the outcome so an unprotected session is never driven silently.
        error: str | None = None
        if self.interception_wanted():
            error = await self._enable_fetch(session_id)
            if error is None and target_type in _AUTO_ATTACH_PARENT_TYPES:
                error = await self._auto_attach_children(session_id)
            if error is not None:
                self._fetch_enabled.discard(session_id)
                self._fetch_broken[session_id] = error
                logger.error(
                    "request interception failed for session %s (%s): %s; the session is "
                    "NOT intercepted and will be refused",
                    session_id,
                    target_type or "?",
                    error,
                )
        if error is None and self._policy is not None:
            guard_error = await self._install_guard(session_id, target_type)
            if guard_error is not None:
                self._fetch_enabled.discard(session_id)
                self._fetch_broken[session_id] = guard_error
                error = guard_error
        if error is None:
            # Targets attach paused (`waitForDebuggerOnStart: true`) so their first request
            # cannot race `Fetch.enable`; resume only after the interception gate is armed.
            # When interception failed the target stays paused (fail closed).
            try:
                await self._send("Runtime.runIfWaitingForDebugger", {}, session_id)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                logger.warning(
                    "Runtime.runIfWaitingForDebugger failed for session %s: %s", session_id, exc
                )
        if target_id:
            self._net_ready_targets.add(target_id)
        logger.debug("Network.enable sent for session %s", session_id)

    async def _enable_fetch(self, session_id: str) -> str | None:
        """Enable ``Fetch`` request-stage interception on one page session, with retries.

        Returns ``None`` on success, or the last error message when every attempt failed. On
        success the session is removed from the unprotected set.
        """
        last_error = ""
        for attempt in range(1, _FETCH_ENABLE_ATTEMPTS + 1):
            try:
                await self._send(
                    "Fetch.enable",
                    {
                        "patterns": [
                            {"urlPattern": "http://*", "requestStage": "Request"},
                            {"urlPattern": "https://*", "requestStage": "Request"},
                            # WebSocket handshakes: harmless if a Chrome build does not match
                            # them, but when they do pause they go through the default-deny
                            # handler below instead of bypassing the policy.
                            {"urlPattern": "ws://*", "requestStage": "Request"},
                            {"urlPattern": "wss://*", "requestStage": "Request"},
                        ]
                    },
                    session_id,
                )
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                last_error = str(exc) or type(exc).__name__
                if attempt < _FETCH_ENABLE_ATTEMPTS:
                    await asyncio.sleep(_FETCH_ENABLE_RETRY_DELAY)
                continue
            self._fetch_enabled.add(session_id)
            self._fetch_broken.pop(session_id, None)
            return None
        self._fetch_enabled.discard(session_id)
        self._fetch_broken[session_id] = last_error
        return last_error

    async def _handle_fetch_paused(self, session_id: str, params: dict) -> None:
        """CDP Fetch request-stage handler: fail disallowed requests before they leave Chrome.

        Fail closed: only HTTP(S) URLs that pass the active policy are continued; any other
        scheme, a missing/empty URL, or a policy error is failed with ``BlockedByClient``
        (blocks metadata/private subresources, JS fetches and redirect targets even when the
        navigation itself was not validated by the caller).
        """
        request_id = params.get("requestId")
        if not isinstance(request_id, str) or not request_id:
            return
        request = params.get("request") if isinstance(params.get("request"), dict) else {}
        url = request.get("url") if isinstance(request.get("url"), str) else ""
        allowed = False
        reason = ""
        lower = url.lower()
        if url and (lower.startswith("http://") or lower.startswith("https://")):
            policy = self._policy
            if policy is None:
                reason = "no active URL policy (fail closed)"
            else:
                try:
                    await policy.validate_url(url)
                    allowed = True
                except Exception as exc:
                    reason = str(exc)
        elif not url:
            reason = "request has no URL (fail closed)"
        else:
            scheme = url.split("://", 1)[0] if "://" in url else "?"
            reason = f"URL scheme `{scheme}` is not allowed by request interception (only http/https)"
        try:
            if allowed:
                await self._send("Fetch.continueRequest", {"requestId": request_id}, session_id)
            else:
                self._report_blocked(
                    url,
                    reason,
                    params.get("resourceType"),
                    self._session_targets.get(session_id),
                )
                await self._send(
                    "Fetch.failRequest",
                    {"requestId": request_id, "errorReason": "BlockedByClient"},
                    session_id,
                )
        except Exception as exc:
            logger.debug("handling Fetch.requestPaused failed for %s: %s", url, exc)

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

    # ------------------------------------------------------------------ blocked reporting

    def _report_blocked(
        self, url: str, reason: str, resource_type: Any, target_id: str | None = None
    ) -> None:
        """Log a policy block in the same format used by the CDP Fetch gate + notify the backend."""
        logger.warning(
            "blocked HTTP request by URL policy at CDP Fetch level: %s (%s)", url, reason
        )
        try:
            if callable(self._on_blocked):
                self._on_blocked(target_id, url, reason, resource_type)
        except Exception:
            pass

    def _remember_target_url(
        self,
        table: dict[tuple[str, int], tuple[str, float]],
        url: str,
        *,
        now: float | None = None,
    ) -> None:
        key = _url_target_key(url)
        if key is None:
            return
        stamp = time.monotonic() if now is None else now
        table[key] = (url, stamp)
        if len(table) > _TARGET_URL_MAX:
            cutoff = stamp - _TARGET_URL_TTL
            for old_key in [k for k, (_, ts) in table.items() if ts < cutoff]:
                table.pop(old_key, None)
            if len(table) > _TARGET_URL_MAX:
                oldest = sorted(table.items(), key=lambda item: item[1][1])[: len(table) // 2]
                for old_key, _ in oldest:
                    table.pop(old_key, None)

    def lookup_target_url(self, host: str, port: int) -> tuple[str, str] | None:
        """Return ``(url, resource_type)`` recently announced by CDP for host:port.

        Used to attribute a SOCKS-proxy rejection to the WebSocket handshake (or HTTP request)
        Chrome was opening and to log the same URL/reason format as the Fetch gate.
        """
        normalized = (host or "").strip().strip("[]").lower().rstrip(".")
        try:
            port_int = int(port)
        except (TypeError, ValueError):
            return None
        key = (normalized, port_int)
        now = time.monotonic()
        candidates: list[tuple[str, float, str]] = []
        ws = self._pending_ws_targets.get(key)
        if ws is not None and now - ws[1] <= _TARGET_URL_TTL:
            candidates.append((ws[0], ws[1], "WebSocket"))
        http = self._recent_http_targets.get(key)
        if http is not None and now - http[1] <= _TARGET_URL_TTL:
            candidates.append((http[0], http[1], "Other"))
        if not candidates:
            return None
        candidates.sort(key=lambda item: item[1], reverse=True)
        best = candidates[0]
        return best[0], best[2]

    async def record_proxy_block(self, host: str, port: int, reason: str) -> None:
        """Callback for the SOCKS5 policy proxy: log a connection-blocked event.

        ``Network.webSocketCreated`` normally arrives a fraction of a millisecond before the TCP
        connect reaches the proxy; give a freshly emitted CDP event a tiny grace window so the
        recorded URL is the real ``ws://``/``wss://`` handshake URL.
        """
        found = self.lookup_target_url(host, port)
        if found is None:
            # Give the CDP event a short grace window (normally it leads the TCP connect by
            # less than a millisecond; loaded hosts can delay event delivery slightly).
            for _ in range(10):
                await asyncio.sleep(0.005)
                found = self.lookup_target_url(host, port)
                if found is not None:
                    break
        if found is not None:
            url, resource_type = found
        else:
            literal = f"[{host}]" if ":" in host and not host.startswith("[") else host
            scheme = "https" if port == 443 else "http"
            url = f"{scheme}://{literal}:{port}/"
            resource_type = "Other"
        self._report_blocked(url, reason, resource_type, None)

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

        Secret values and credential-bearing headers (Authorization/Cookie/Set-Cookie/...) are
        redacted here, before the payload is buffered or handed to the Rust backend.
        """
        payload = sanitize_traffic_payload(payload, self._secrets)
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
                    "body_truncated": hop.body_truncated,
                    "body_unavailable": hop.body_unavailable,
                    "body_partial": hop.body_partial,
                    "body_bytes": hop.body_bytes,
                    "timestamp_ms": hop.started_at_ms,
                },
            },
        )

    def _repair_request_body(self, hop: _Hop, headers: dict[str, str]) -> None:
        """Restore multipart file content stripped by CDP before emitting the request."""
        content_type = _header_value(headers, "content-type") or hop.content_type
        if not _is_multipart_content_type(content_type):
            return
        content_length = _parse_content_length(_header_value(headers, "content-length"))
        try:
            repaired_raw, body_partial = _repair_multipart_body(
                hop.raw_body,
                content_type,
                content_length,
                self._upload_registry,
                has_post_data=hop.has_post_data,
            )
        except Exception as exc:  # never let body repair break traffic capture
            logger.debug("multipart body repair failed for %s: %s", hop.key, exc)
            return
        hop.body_partial = body_partial
        if repaired_raw is not None:
            body, body_encoding, body_truncated, body_bytes = _format_request_body(
                repaired_raw, content_type
            )
            hop.body = body
            hop.body_encoding = body_encoding
            hop.body_truncated = body_truncated
            hop.body_bytes = body_bytes
            hop.body_unavailable = False

    def _flush_request(self, hop: _Hop) -> None:
        """Emit the request notification once (after body recovery + extraInfo, or on timeout).

        While ``Network.getRequestPostData`` recovery is in flight the request notification is
        held back (and the flush remembered) so neither the extraInfo timer nor a response path
        can emit a body-less request first.
        """
        if hop.request_emitted:
            return
        if hop.body_recovery_pending:
            hop.request_flush_requested = True
            return
        hop.request_emitted = True
        hop.request_flush_requested = False
        if hop.request_timer is not None:
            hop.request_timer.cancel()
            hop.request_timer = None
        headers = merge_headers(hop.primary_headers, hop.extra_request_headers)
        self._repair_request_body(hop, headers)
        self._emit_request(hop, headers)

    def _on_request_timer(self, hop: _Hop) -> None:
        hop.request_timer = None
        self._flush_request(hop)

    @staticmethod
    def _mark_body_unavailable(hop: _Hop) -> None:
        hop.body = None
        hop.body_encoding = "text"
        hop.body_truncated = False
        hop.body_unavailable = True
        hop.body_bytes = 0

    def _start_request_body_recovery(self, hop: _Hop) -> None:
        hop.body_recovery_pending = True
        hop.request_flush_requested = False
        hop.body_recovery_task = self._spawn(self._recover_request_body(hop))

    async def _recover_request_body(self, hop: _Hop) -> None:
        """Fetch the missing request post body via ``Network.getRequestPostData`` (bounded wait)."""
        cancelled = False
        try:
            result = None
            try:
                result = await asyncio.wait_for(
                    self._send(
                        "Network.getRequestPostData",
                        {"requestId": hop.request_id},
                        hop.session_id,
                    ),
                    timeout=_REQUEST_BODY_TIMEOUT,
                )
            except asyncio.TimeoutError:
                logger.debug(
                    "getRequestPostData timed out for %s/%s", hop.session_id, hop.request_id
                )
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                logger.debug(
                    "getRequestPostData unavailable for %s/%s: %s",
                    hop.session_id,
                    hop.request_id,
                    exc,
                )
            raw_body = _raw_from_post_data_result(result)
            if raw_body is not None:
                body, encoding, truncated, body_bytes = _format_request_body(
                    raw_body, hop.content_type
                )
                hop.raw_body = raw_body
                hop.body = body
                hop.body_encoding = encoding
                hop.body_truncated = truncated
                hop.body_unavailable = False
                hop.body_bytes = body_bytes
            else:
                self._mark_body_unavailable(hop)
        except asyncio.CancelledError:
            cancelled = True
            raise
        finally:
            hop.body_recovery_pending = False
            if hop.body_recovery_task is asyncio.current_task():
                hop.body_recovery_task = None
            if (
                not cancelled
                and not self._stopping
                and hop.request_flush_requested
                and hop.session_id in self._page_sessions
            ):
                self._flush_request(hop)

    async def _wait_request_body(self, hop: _Hop) -> None:
        """Await the in-flight request body recovery so responses never race a missing body."""
        task = hop.body_recovery_task
        if task is None:
            hop.body_recovery_pending = False
            return
        if not task.done():
            try:
                await asyncio.wait_for(
                    asyncio.shield(task), timeout=_REQUEST_BODY_TIMEOUT + 0.5
                )
            except asyncio.TimeoutError:
                self._mark_body_unavailable(hop)
                task.cancel()
                try:
                    await task
                except (asyncio.CancelledError, Exception):
                    pass
            except asyncio.CancelledError:
                if task.cancelled():
                    hop.body_recovery_pending = False
                raise
            except Exception:
                pass
        elif not task.cancelled():
            exc = task.exception()
            if exc is not None:
                self._mark_body_unavailable(hop)
        if hop.body_recovery_task is task:
            hop.body_recovery_task = None
        hop.body_recovery_pending = False
        if hop.has_post_data and hop.body is None and not hop.body_unavailable:
            self._mark_body_unavailable(hop)

    def _emit_redirect_response(self, hop: _Hop, redirect: dict, params: dict, extra_headers: Any) -> None:
        if hop.body_recovery_pending and not hop.request_emitted:
            self._spawn(self._emit_redirect_response_when_ready(hop, redirect, params, extra_headers))
            return
        self._flush_request(hop)
        self._emit_redirect_response_now(hop, redirect, params, extra_headers)

    async def _emit_redirect_response_when_ready(
        self, hop: _Hop, redirect: dict, params: dict, extra_headers: Any
    ) -> None:
        await self._wait_request_body(hop)
        if self._stopping:
            return
        self._flush_request(hop)
        self._emit_redirect_response_now(hop, redirect, params, extra_headers)

    def _emit_redirect_response_now(
        self, hop: _Hop, redirect: dict, params: dict, extra_headers: Any
    ) -> None:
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
                    "body_bytes": 0,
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
        raw_body, body, body_encoding, body_truncated, body_unavailable, body_bytes = (
            _request_body_with_raw(request)
        )
        content_type = _header_value(request.get("headers"), "content-type")
        has_post_data = request.get("hasPostData") is True
        hop = _Hop(
            key=key,
            seq=seq,
            started_at_ms=started_ms,
            resource_type=params.get("type"),
            session_id=session_id,
            method=str(request.get("method") or "GET"),
            url=str(request.get("url") or ""),
            primary_headers=request.get("headers"),
            raw_body=raw_body,
            body=body,
            body_encoding=body_encoding,
            body_truncated=body_truncated,
            body_unavailable=body_unavailable,
            body_bytes=body_bytes,
            has_post_data=has_post_data,
            content_type=content_type,
            request_id=request_id,
        )
        self._hops[ident] = hop
        if hop.url:
            self._remember_target_url(self._recent_http_targets, hop.url)
        if body_unavailable:
            # hasPostData was true but Chrome omitted postData/postDataEntries: recover it via
            # Network.getRequestPostData before the request notification may be emitted.
            self._start_request_body_recovery(hop)
        # Wait briefly for requestWillBeSentExtraInfo (Host, Cookie, Accept, ...), then emit anyway.
        hop.request_timer = loop.call_later(_REQUEST_EXTRA_WAIT, self._on_request_timer, hop)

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
            if (
                waiter.ident == ident
                and not waiter.hop.request_emitted
                and not waiter.hop.extra_request_received
            ):
                hop = waiter.hop
                break
        if hop is None:
            current = self._hops.get(ident)
            if (
                current is not None
                and not current.request_emitted
                and not current.extra_request_received
            ):
                hop = current
        if hop is None:
            return
        hop.extra_request_received = True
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
        if hop.body_recovery_pending and not hop.request_emitted:
            self._spawn(self._emit_response_headers_early_when_ready(hop))
            return
        self._emit_response_headers_early_now(hop)

    async def _emit_response_headers_early_when_ready(self, hop: _Hop) -> None:
        await self._wait_request_body(hop)
        if self._stopping:
            return
        if hop.response is None or hop.headers_emitted:
            return
        if self._hops.get((hop.session_id, hop.request_id)) is not hop:
            return
        self._emit_response_headers_early_now(hop)

    def _emit_response_headers_early_now(self, hop: _Hop) -> None:
        if hop.response is None or hop.headers_emitted:
            return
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
                    "body_bytes": 0,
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
        self._seq.pop(ident, None)
        hop = self._hops.get(ident)
        if hop is not None and hop.finish_timer is not None:
            hop.finish_timer.cancel()
            hop.finish_timer = None
        self._flush_redirect_waiters(ident)
        if hop is None or hop.response is None:
            self._hops.pop(ident, None)
            return
        await self._wait_request_body(hop)
        if self._hops.get(ident) is hop:
            self._hops.pop(ident, None)
        if self._stopping:
            return
        self._flush_request(hop)
        response = hop.response
        mime_l = str(response.get("mimeType") or "").lower()
        is_script = hop.resource_type == "Script" or ("javascript" in mime_l or "ecmascript" in mime_l)
        limit_bytes = self._script_max_body_bytes if is_script else MAX_BODY_BYTES
        body, body_encoding, truncated, body_bytes = None, "text", False, 0
        try:
            result = await self._send("Network.getResponseBody", {"requestId": request_id}, session_id)
            body, body_encoding, truncated, body_bytes = _encode_body(result, limit_bytes)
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
                    "body_bytes": body_bytes,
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

    async def _on_loading_failed(self, session_id: str, params: dict) -> None:
        request_id = params.get("requestId")
        if not isinstance(request_id, str) or not request_id:
            return
        ident = (session_id, request_id)
        self._seq.pop(ident, None)
        hop = self._hops.get(ident)
        if hop is not None and hop.finish_timer is not None:
            hop.finish_timer.cancel()
            hop.finish_timer = None
        self._flush_redirect_waiters(ident)
        if hop is None:
            return
        await self._wait_request_body(hop)
        if self._hops.get(ident) is hop:
            self._hops.pop(ident, None)
        if self._stopping:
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
        url = str(params.get("url") or "")
        if url:
            self._remember_target_url(self._pending_ws_targets, url)
        if self._policy is not None and url and not self._ws_proxy_active:
            # External CDP mode: the local SOCKS proxy cannot be injected into a Chrome we
            # did not launch, so the injected page guard blocks the handshake. Keep an event-time
            # check as defense in depth (it cannot stop the TCP connect itself).
            lower = url.lower()
            probe = url
            if lower.startswith("wss://"):
                probe = "https://" + url[6:]
            elif lower.startswith("ws://"):
                probe = "http://" + url[5:]
            self._spawn(self._check_ws_url(session_id, probe, url, params))
        self._ws_sockets[(session_id, request_id)] = {
            "url": url,
            "socket_key": f"{session_id}:{request_id}",
            "total_bytes": 0,
            "capped": False,
        }

    async def _check_ws_url(self, session_id: str, probe: str, url: str, params: dict) -> None:
        policy = self._policy
        if policy is None:
            return
        try:
            await policy.validate_url(probe)
        except Exception as exc:
            self._report_blocked(url, str(exc), "WebSocket", self._session_targets.get(session_id))

    def _on_ws_frame(self, session_id: str, params: dict, direction: str) -> None:
        if self._emit_ws is None or session_id not in self._page_sessions:
            return
        request_id = params.get("requestId")
        if not isinstance(request_id, str) or not request_id:
            return
        socket = self._ws_sockets.get((session_id, request_id))
        if socket is None:
            socket = {
                "url": "",
                "socket_key": f"{session_id}:{request_id}",
                "total_bytes": 0,
                "capped": False,
            }
            self._ws_sockets[(session_id, request_id)] = socket
        response = params.get("response") or {}
        try:
            opcode = int(response.get("opcode"))
        except (TypeError, ValueError):
            opcode = 1
        payload = response.get("payloadData")
        data = payload if isinstance(payload, str) else ""
        # CDP delivers text frames (opcode 1) as plain text and non-text frames (binary 2,
        # ping/pong/close) base64-encoded; cap both the single frame and the per-connection
        # cumulative payload so a chatty socket cannot grow the traffic store without bound.
        data, truncated = _truncate_ws_data(data, WS_MAX_FRAME_CHARS, WS_MAX_FRAME_BYTES)
        frame_bytes = _ws_byte_len(data)
        bytes_truncated = False
        used = int(socket.get("total_bytes", 0))
        if socket.get("capped"):
            return
        if used >= WS_MAX_CONNECTION_BYTES or used + frame_bytes > WS_MAX_CONNECTION_BYTES:
            allowed = max(0, WS_MAX_CONNECTION_BYTES - used)
            if frame_bytes > allowed:
                data, _ = _truncate_ws_data(data, WS_MAX_FRAME_CHARS, allowed)
                frame_bytes = _ws_byte_len(data)
                truncated = True
            bytes_truncated = True
            socket["capped"] = True
        socket["total_bytes"] = used + frame_bytes
        timestamp = params.get("timestamp")
        if isinstance(timestamp, (int, float)):
            timestamp_ms = int(round((time.time() - (time.monotonic() - float(timestamp))) * 1000))
        else:
            timestamp_ms = int(time.time() * 1000)
        out: dict[str, Any] = {
            "socket_key": f"{session_id}:{request_id}",
            "url": socket.get("url", ""),
            "direction": direction,
            "opcode": opcode,
            "data": data,
            "timestamp_ms": timestamp_ms,
        }
        if truncated:
            out["truncated"] = True
        if bytes_truncated:
            out["bytes_truncated"] = True
        self._emit_attributed(session_id, "ws", out)
