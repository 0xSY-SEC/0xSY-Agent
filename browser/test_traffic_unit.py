#!/usr/bin/env python3
"""Unit tests for oxsy_browser.traffic request/response body capture.

Run with the project venv python:

    /path/to/browser/.venv/bin/python browser/test_traffic_unit.py

These tests do not launch Chromium. They cover ``_request_body`` (text, JSON,
form-urlencoded, multipart, binary/base64, postDataEntries, truncation,
missing postData), ``_encode_body`` response byte counts, and the async
``Network.getRequestPostData`` recovery / ordering path in ``TrafficCapture``.
"""

from __future__ import annotations

import asyncio
import base64
import sys
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from oxsy_browser import traffic  # noqa: E402
from oxsy_browser.traffic import TrafficCapture, _encode_body, _request_body  # noqa: E402
from oxsy_browser.upload_registry import UploadRegistry  # noqa: E402

MULTIPART_BOUNDARY = "----oxsySmokeBoundary7MA4YWxkTrZu0gW"
MULTIPART_FILE_BYTES = bytes([0, 1, 2, 250, 251, 255])
MULTIPART_RAW = (
    "--" + MULTIPART_BOUNDARY + "\r\n"
    "Content-Disposition: form-data; name=\"field\"\r\n\r\n"
    "multipart-smoke-value\r\n"
    "--" + MULTIPART_BOUNDARY + "\r\n"
    "Content-Disposition: form-data; name=\"file\"; filename=\"note.bin\"\r\n"
    "Content-Type: application/octet-stream\r\n\r\n"
).encode("utf-8") + MULTIPART_FILE_BYTES + (
    "\r\n--" + MULTIPART_BOUNDARY + "--\r\n"
).encode("utf-8")
# What CDP returns for a native multipart form: the file content region is empty.
MULTIPART_PARTIAL_RAW = MULTIPART_RAW.replace(MULTIPART_FILE_BYTES, b"", 1)


def _make_request(method: str, url: str, headers: dict, **extra) -> dict:
    req = {
        "url": url,
        "method": method,
        "headers": headers,
    }
    req.update(extra)
    return req


class RequestBodyUnitTests(unittest.TestCase):
    def test_json_text(self) -> None:
        body_text = "{\"ping\": 1}"
        req = _make_request(
            "POST",
            "http://127.0.0.1/api/echo",
            {"Content-Type": "application/json", "X-Smoke": "yes"},
            postData=body_text,
            hasPostData=True,
        )
        body, encoding, truncated, unavailable, body_bytes = _request_body(req)
        self.assertEqual(body, body_text)
        self.assertEqual(encoding, "text")
        self.assertFalse(truncated)
        self.assertFalse(unavailable)
        self.assertEqual(body_bytes, len(body_text.encode("utf-8")))

    def test_form_urlencoded_text(self) -> None:
        body_text = "a=1&b=hello+world"
        req = _make_request(
            "POST",
            "http://127.0.0.1/form",
            {"content-type": "application/x-www-form-urlencoded"},
            postData=body_text,
        )
        body, encoding, truncated, unavailable, body_bytes = _request_body(req)
        self.assertEqual(body, body_text)
        self.assertEqual(encoding, "text")
        self.assertFalse(truncated)
        self.assertFalse(unavailable)
        self.assertEqual(body_bytes, len(body_text))

    def test_multipart_uses_base64_and_preserves_boundary(self) -> None:
        content_type = "Multipart/Form-Data; boundary=" + MULTIPART_BOUNDARY
        # postData is a JSON string; invalid UTF-8 bytes would already be replaced by CDP.
        post_text = MULTIPART_RAW.decode("utf-8", errors="replace")
        expected = post_text.encode("utf-8")
        req = _make_request(
            "POST",
            "http://127.0.0.1/upload",
            {"CONTENT-TYPE": content_type},
            postData=post_text,
        )
        body, encoding, truncated, unavailable, body_bytes = _request_body(req)
        self.assertEqual(encoding, "base64")
        self.assertFalse(truncated)
        self.assertFalse(unavailable)
        self.assertEqual(body_bytes, len(expected))
        self.assertIsNotNone(body)
        decoded = base64.b64decode(body or "")
        self.assertEqual(decoded, expected)
        self.assertIn(MULTIPART_BOUNDARY.encode("ascii"), decoded)
        self.assertIn(b"multipart-smoke-value", decoded)

    def test_multipart_post_data_entries_bytes(self) -> None:
        content_type = "multipart/form-data; boundary=" + MULTIPART_BOUNDARY
        req = _make_request(
            "POST",
            "http://127.0.0.1/upload",
            {"Content-Type": content_type},
            hasPostData=True,
            postDataEntries=[
                {"bytes": base64.b64encode(MULTIPART_RAW[:17]).decode("ascii")},
                {"bytes": base64.b64encode(MULTIPART_RAW[17:]).decode("ascii")},
            ],
        )
        body, encoding, truncated, unavailable, body_bytes = _request_body(req)
        self.assertEqual(encoding, "base64")
        self.assertFalse(truncated)
        self.assertFalse(unavailable)
        self.assertEqual(body_bytes, len(MULTIPART_RAW))
        self.assertEqual(base64.b64decode(body or ""), MULTIPART_RAW)

    def test_post_data_entries_utf8_stays_text(self) -> None:
        body_text = "{\"from\":\"entries\",\"n\":2}"
        raw = body_text.encode("utf-8")
        req = _make_request(
            "POST",
            "http://127.0.0.1/api/echo",
            {"Content-Type": "application/json"},
            postDataEntries=[{"bytes": base64.b64encode(raw).decode("ascii")}],
        )
        body, encoding, truncated, unavailable, body_bytes = _request_body(req)
        self.assertEqual(body, body_text)
        self.assertEqual(encoding, "text")
        self.assertFalse(truncated)
        self.assertFalse(unavailable)
        self.assertEqual(body_bytes, len(raw))

    def test_octet_stream_binary_uses_base64(self) -> None:
        raw = bytes([0x00, 0x01, 0x7F, 0x80, 0xFF, 0xFE, 0x10])
        req = _make_request(
            "POST",
            "http://127.0.0.1/blob",
            {"Content-Type": "Application/Octet-Stream"},
            postDataEntries=[{"bytes": base64.b64encode(raw).decode("ascii")}],
        )
        body, encoding, truncated, unavailable, body_bytes = _request_body(req)
        self.assertEqual(encoding, "base64")
        self.assertFalse(truncated)
        self.assertFalse(unavailable)
        self.assertEqual(body_bytes, len(raw))
        self.assertEqual(base64.b64decode(body or ""), raw)

    def test_invalid_utf8_without_binary_content_type_uses_base64(self) -> None:
        raw = b"\xff\xfe\x00payload\x80"
        req = _make_request(
            "POST",
            "http://127.0.0.1/proto",
            {"Content-Type": "application/x-protobuf"},
            postDataEntries=[{"bytes": base64.b64encode(raw).decode("ascii")}],
        )
        body, encoding, truncated, unavailable, body_bytes = _request_body(req)
        self.assertEqual(encoding, "base64")
        self.assertEqual(base64.b64decode(body or ""), raw)
        self.assertEqual(body_bytes, len(raw))
        self.assertFalse(unavailable)
        self.assertFalse(truncated)

    def test_has_post_data_without_body_marks_unavailable(self) -> None:
        req = _make_request(
            "POST",
            "http://127.0.0.1/upload",
            {"Content-Type": "multipart/form-data; boundary=" + MULTIPART_BOUNDARY},
            hasPostData=True,
        )
        body, encoding, truncated, unavailable, body_bytes = _request_body(req)
        self.assertIsNone(body)
        self.assertEqual(encoding, "text")
        self.assertFalse(truncated)
        self.assertTrue(unavailable)
        self.assertEqual(body_bytes, 0)

    def test_get_body_defaults(self) -> None:
        req = _make_request("GET", "http://127.0.0.1/index.html", {})
        body, encoding, truncated, unavailable, body_bytes = _request_body(req)
        self.assertIsNone(body)
        self.assertEqual(encoding, "text")
        self.assertFalse(truncated)
        self.assertFalse(unavailable)
        self.assertEqual(body_bytes, 0)

    def test_text_truncation_is_valid_utf8_and_counts_full_bytes(self) -> None:
        text = "\u00e9" * 20  # 40 UTF-8 bytes, 2 bytes per character
        req = _make_request(
            "POST",
            "http://127.0.0.1/text",
            {"Content-Type": "text/plain; charset=utf-8"},
            postData=text,
        )
        with mock.patch.object(traffic, "MAX_BODY_BYTES", 11):
            body, encoding, truncated, unavailable, body_bytes = _request_body(req)
        self.assertEqual(encoding, "text")
        self.assertTrue(truncated)
        self.assertFalse(unavailable)
        self.assertEqual(body_bytes, 40)
        assert body is not None
        self.assertLessEqual(len(body.encode("utf-8")), 11)
        self.assertEqual(body, "\u00e9" * 5)

    def test_base64_truncation_is_valid_and_counts_full_bytes(self) -> None:
        raw = bytes(range(20))
        req = _make_request(
            "POST",
            "http://127.0.0.1/bin",
            {"Content-Type": "application/octet-stream"},
            postDataEntries=[{"bytes": base64.b64encode(raw).decode("ascii")}],
        )
        with mock.patch.object(traffic, "MAX_BODY_BYTES", 10):
            body, encoding, truncated, unavailable, body_bytes = _request_body(req)
        self.assertEqual(encoding, "base64")
        self.assertTrue(truncated)
        self.assertFalse(unavailable)
        self.assertEqual(body_bytes, 20)
        assert body is not None
        decoded = base64.b64decode(body)
        self.assertEqual(decoded, raw[:10])
        self.assertEqual(len(body) % 4, 0)


class ResponseBodyUnitTests(unittest.TestCase):
    def test_encode_body_text_counts_utf8_bytes(self) -> None:
        result = {"body": "h\u00e9llo", "base64Encoded": False}
        body, encoding, truncated, body_bytes = _encode_body(result)
        self.assertEqual(body, "h\u00e9llo")
        self.assertEqual(encoding, "text")
        self.assertFalse(truncated)
        self.assertEqual(body_bytes, len("h\u00e9llo".encode("utf-8")))

    def test_encode_body_base64_counts_decoded_full_bytes(self) -> None:
        raw = bytes(range(30))
        result = {"body": base64.b64encode(raw).decode("ascii"), "base64Encoded": True}
        body, encoding, truncated, body_bytes = _encode_body(result, limit_bytes=12)
        self.assertEqual(encoding, "base64")
        self.assertTrue(truncated)
        self.assertEqual(body_bytes, 30)
        assert body is not None
        self.assertEqual(base64.b64decode(body), raw[:12])

    def test_encode_body_none(self) -> None:
        body, encoding, truncated, body_bytes = _encode_body({"body": None})
        self.assertIsNone(body)
        self.assertEqual(encoding, "text")
        self.assertFalse(truncated)
        self.assertEqual(body_bytes, 0)


class _FakeCaptureMixin:
    def make_capture(self, send, upload_registry=None):
        emitted: list[dict] = []
        cap = TrafficCapture("ws://unused.invalid", emitted.append, upload_registry=upload_registry)
        cap._page_sessions.add("sess-1")
        cap._send = send  # type: ignore[method-assign]
        return cap, emitted

    def request_params(self, request_id: str) -> dict:
        req = _make_request(
            "POST",
            "http://127.0.0.1/upload",
            {"Content-Type": "multipart/form-data; boundary=" + MULTIPART_BOUNDARY},
            hasPostData=True,
        )
        return {
            "requestId": request_id,
            "type": "Fetch",
            "wallTime": 1790000000.123,
            "request": req,
        }

    def response_dict(self) -> dict:
        return {
            "status": 200,
            "statusText": "OK",
            "headers": {"Content-Type": "application/json"},
            "mimeType": "application/json",
            "encodedDataLength": 64,
            "timing": {"requestTime": 100.0, "receiveHeadersEnd": 5.0},
        }


class RequestBodyRecoveryTests(_FakeCaptureMixin, unittest.IsolatedAsyncioTestCase):
    async def test_recovery_captures_multipart_and_waits_for_response_path(self) -> None:
        gate = asyncio.Event()
        calls: list[tuple] = []

        async def fake_send(method, params=None, session_id=None):
            calls.append((method, params, session_id))
            if method == "Network.getRequestPostData":
                await gate.wait()
                return {
                    "postData": base64.b64encode(MULTIPART_RAW).decode("ascii"),
                    "base64Encoded": True,
                }
            if method == "Network.getResponseBody":
                return {"body": "a\u00e9b", "base64Encoded": False}
            return {}

        cap, emitted = self.make_capture(fake_send)
        cap._on_request_will_be_sent("sess-1", self.request_params("req-1"))
        # Extra info arrives while recovery is pending: request must still be held back.
        extra_headers = {"Cookie": "a=1", "X-Extra": "yes"}
        extra_params = {"requestId": "req-1", "headers": extra_headers}
        cap._on_request_extra_info("sess-1", extra_params)
        await asyncio.sleep(0.02)
        self.assertEqual(emitted, [])

        # Response arrives before body recovery completes: it must wait too.
        cap._on_response_received(
            "sess-1",
            {
                "requestId": "req-1",
                "type": "Fetch",
                "timestamp": 105.0,
                "response": self.response_dict(),
            },
        )
        finish = asyncio.create_task(
            cap._on_loading_finished(
                "sess-1",
                {"requestId": "req-1", "timestamp": 105.0, "encodedDataLength": 64},
            )
        )
        await asyncio.sleep(0.02)
        self.assertEqual(emitted, [])
        self.assertEqual(
            [c[0] for c in calls],
            ["Network.getRequestPostData"],
        )
        self.assertEqual(calls[0][1], {"requestId": "req-1"})
        self.assertEqual(calls[0][2], "sess-1")

        gate.set()
        await asyncio.wait_for(finish, timeout=2.0)
        phases = [p.get("phase") for p in emitted]
        self.assertEqual(phases, ["request", "response"])

        req_payload = emitted[0]["request"]
        self.assertEqual(req_payload["method"], "POST")
        self.assertEqual(req_payload["body_encoding"], "base64")
        self.assertFalse(req_payload["body_truncated"])
        self.assertFalse(req_payload["body_unavailable"])
        self.assertEqual(req_payload["body_bytes"], len(MULTIPART_RAW))
        decoded = base64.b64decode(req_payload["body"])
        self.assertEqual(decoded, MULTIPART_RAW)
        self.assertIn(MULTIPART_BOUNDARY.encode("ascii"), decoded)
        self.assertEqual(
            req_payload["headers"].get("Content-Type"),
            "multipart/form-data; boundary=" + MULTIPART_BOUNDARY,
        )
        self.assertEqual(req_payload["headers"].get("Cookie"), "***")
        self.assertEqual(req_payload["headers"].get("X-Extra"), "yes")

        resp_payload = emitted[1]["response"]
        self.assertEqual(resp_payload["body"], "a\u00e9b")
        self.assertEqual(resp_payload["body_encoding"], "text")
        self.assertFalse(resp_payload["body_truncated"])
        self.assertEqual(resp_payload["body_bytes"], len("a\u00e9b".encode("utf-8")))
        self.assertEqual(resp_payload["encoded_data_length"], 64)

        # Exactly one request notification was emitted.
        self.assertEqual(sum(1 for p in emitted if p.get("phase") == "request"), 1)
        # Let the cancelled/remaining request timer (if any) settle.
        await asyncio.sleep(0.05)
        self.assertEqual(len(emitted), 2)

    async def test_recovery_text_post_data_result(self) -> None:
        body_text = "{\"recovered\":true}"

        async def fake_send(method, params=None, session_id=None):
            if method == "Network.getRequestPostData":
                return {"postData": body_text}
            return {}

        cap, emitted = self.make_capture(fake_send)
        params = {
            "requestId": "req-text",
            "type": "Fetch",
            "wallTime": 1790000000.5,
            "request": _make_request(
                "POST",
                "http://127.0.0.1/api/echo",
                {"Content-Type": "application/json"},
                hasPostData=True,
            ),
        }
        cap._on_request_will_be_sent("sess-1", params)
        empty_headers = {}
        extra_params = {"requestId": "req-text", "headers": empty_headers}
        cap._on_request_extra_info("sess-1", extra_params)
        await asyncio.sleep(0.05)
        self.assertEqual(len(emitted), 1)
        req_payload = emitted[0]["request"]
        self.assertEqual(req_payload["body"], body_text)
        self.assertEqual(req_payload["body_encoding"], "text")
        self.assertFalse(req_payload["body_unavailable"])
        self.assertEqual(req_payload["body_bytes"], len(body_text.encode("utf-8")))

    async def test_recovery_timeout_marks_body_unavailable(self) -> None:
        never = asyncio.Event()

        async def fake_send(method, params=None, session_id=None):
            if method == "Network.getRequestPostData":
                await never.wait()
            return {}

        cap, emitted = self.make_capture(fake_send)
        with mock.patch.object(traffic, "_REQUEST_BODY_TIMEOUT", 0.05):
            cap._on_request_will_be_sent("sess-1", self.request_params("req-timeout"))
            timeout_headers = {"Cookie": "t=1"}
            timeout_extra = {"requestId": "req-timeout", "headers": timeout_headers}
            cap._on_request_extra_info("sess-1", timeout_extra)
            await asyncio.sleep(0.18)
        self.assertEqual(len(emitted), 1)
        self.assertEqual(emitted[0]["phase"], "request")
        req_payload = emitted[0]["request"]
        self.assertIsNone(req_payload["body"])
        self.assertEqual(req_payload["body_encoding"], "text")
        self.assertFalse(req_payload["body_truncated"])
        self.assertTrue(req_payload["body_unavailable"])
        self.assertEqual(req_payload["body_bytes"], 0)
        self.assertEqual(req_payload["headers"].get("Cookie"), "***")
        # Timer (0.25s) must not emit a second request.
        await asyncio.sleep(0.15)
        self.assertEqual(len(emitted), 1)

    async def test_recovery_error_marks_body_unavailable(self) -> None:
        async def fake_send(method, params=None, session_id=None):
            if method == "Network.getRequestPostData":
                raise RuntimeError("CDP error -32000: No post data")
            return {}

        cap, emitted = self.make_capture(fake_send)
        cap._on_request_will_be_sent("sess-1", self.request_params("req-err"))
        empty_headers = {}
        extra_params = {"requestId": "req-err", "headers": empty_headers}
        cap._on_request_extra_info("sess-1", extra_params)
        await asyncio.sleep(0.05)
        self.assertEqual(len(emitted), 1)
        self.assertTrue(emitted[0]["request"]["body_unavailable"])
        self.assertEqual(emitted[0]["request"]["body_bytes"], 0)

    async def test_request_without_body_includes_new_fields(self) -> None:
        async def fake_send(method, params=None, session_id=None):
            return {}

        cap, emitted = self.make_capture(fake_send)
        params = {
            "requestId": "req-get",
            "type": "Document",
            "wallTime": 1790000001.0,
            "request": _make_request("GET", "http://127.0.0.1/index.html", {}),
        }
        cap._on_request_will_be_sent("sess-1", params)
        empty_headers = {}
        extra_params = {"requestId": "req-get", "headers": empty_headers}
        cap._on_request_extra_info("sess-1", extra_params)
        await asyncio.sleep(0.02)
        self.assertEqual(len(emitted), 1)
        req_payload = emitted[0]["request"]
        self.assertIsNone(req_payload["body"])
        self.assertEqual(req_payload["body_encoding"], "text")
        self.assertFalse(req_payload["body_truncated"])
        self.assertFalse(req_payload["body_unavailable"])
        self.assertEqual(req_payload["body_bytes"], 0)

    async def test_redirect_hop_waits_for_body_recovery(self) -> None:
        gate = asyncio.Event()
        calls: list[str] = []
        second_body = "{\"b\":2}"

        async def fake_send(method, params=None, session_id=None):
            if method == "Network.getRequestPostData":
                calls.append("getRequestPostData")
                if len(calls) == 1:
                    await gate.wait()
                    return {
                        "postData": base64.b64encode(MULTIPART_RAW).decode("ascii"),
                        "base64Encoded": True,
                    }
                return {"postData": second_body}
            return {}

        cap, emitted = self.make_capture(fake_send)
        first_params = {
            "requestId": "req-redir",
            "type": "Fetch",
            "wallTime": 1790000002.0,
            "request": _make_request(
                "POST",
                "http://127.0.0.1/start",
                {"Content-Type": "multipart/form-data; boundary=" + MULTIPART_BOUNDARY},
                hasPostData=True,
            ),
        }
        cap._on_request_will_be_sent("sess-1", first_params)
        first_headers = {"Cookie": "r=1"}
        first_extra = {"requestId": "req-redir", "headers": first_headers}
        cap._on_request_extra_info("sess-1", first_extra)

        redirect = {
            "status": 307,
            "statusText": "Temporary Redirect",
            "headers": {"Location": "/target"},
            "mimeType": "",
            "encodedDataLength": 40,
            "timing": {"requestTime": 100.0, "receiveHeadersEnd": 2.0},
        }
        second_params = {
            "requestId": "req-redir",
            "type": "Fetch",
            "wallTime": 1790000002.1,
            "timestamp": 102.0,
            "redirectResponse": redirect,
            "request": _make_request(
                "POST",
                "http://127.0.0.1/target",
                {"Content-Type": "application/json"},
                hasPostData=True,
            ),
        }
        cap._on_request_will_be_sent("sess-1", second_params)
        redirect_extra_headers = {"Location": "/target"}
        redirect_extra = {
            "requestId": "req-redir",
            "statusCode": 307,
            "headers": redirect_extra_headers,
        }
        cap._on_response_extra_info("sess-1", redirect_extra)
        await asyncio.sleep(0.02)
        self.assertEqual(emitted, [])
        # Both hops requested post data recovery; the first is still gated and the
        # second already resolved, but neither request may be emitted yet.
        self.assertEqual(calls, ["getRequestPostData", "getRequestPostData"])

        gate.set()
        for _ in range(100):
            if len(emitted) >= 2:
                break
            await asyncio.sleep(0.01)
        self.assertGreaterEqual(len(emitted), 2)
        self.assertEqual(emitted[0]["phase"], "request")
        self.assertEqual(emitted[0]["request"]["url"], "http://127.0.0.1/start")
        self.assertEqual(emitted[0]["request"]["body_encoding"], "base64")
        self.assertEqual(base64.b64decode(emitted[0]["request"]["body"]), MULTIPART_RAW)
        self.assertEqual(emitted[0]["request"]["headers"].get("Cookie"), "***")
        self.assertEqual(emitted[1]["phase"], "response")
        self.assertEqual(emitted[1]["response"]["status"], 307)
        self.assertIsNone(emitted[1]["response"]["body"])
        self.assertEqual(emitted[1]["response"]["body_bytes"], 0)
        self.assertEqual(emitted[0]["key"], emitted[1]["key"])

        # The redirected hop's request eventually emits with its recovered JSON body.
        for _ in range(100):
            if any(
                p.get("phase") == "request"
                and p.get("request", {}).get("url") == "http://127.0.0.1/target"
                for p in emitted
            ):
                break
            await asyncio.sleep(0.01)
        second_notifs = [
            p
            for p in emitted
            if p.get("phase") == "request"
            and p.get("request", {}).get("url") == "http://127.0.0.1/target"
        ]
        self.assertEqual(len(second_notifs), 1)
        self.assertEqual(second_notifs[0]["request"]["body"], second_body)
        self.assertEqual(second_notifs[0]["request"]["body_encoding"], "text")
        self.assertEqual(
            second_notifs[0]["request"]["body_bytes"], len(second_body.encode("utf-8"))
        )


class MultipartRepairTests(_FakeCaptureMixin, unittest.IsolatedAsyncioTestCase):
    def partial_params(self, request_id: str) -> dict:
        return {
            "requestId": request_id,
            "type": "Document",
            "wallTime": 1790000003.0,
            "request": _make_request(
                "POST",
                "http://127.0.0.1/api/upload-form",
                {"Content-Type": "multipart/form-data; boundary=" + MULTIPART_BOUNDARY},
                hasPostData=True,
            ),
        }

    async def emit_recovered_partial(self, request_id, extra_headers, registry):
        async def fake_send(method, params=None, session_id=None):
            if method == "Network.getRequestPostData":
                return {
                    "postData": base64.b64encode(MULTIPART_PARTIAL_RAW).decode("ascii"),
                    "base64Encoded": True,
                }
            return {}

        cap, emitted = self.make_capture(fake_send, upload_registry=registry)
        cap._on_request_will_be_sent("sess-1", self.partial_params(request_id))
        cap._on_request_extra_info(
            "sess-1", {"requestId": request_id, "headers": extra_headers}
        )
        for _ in range(150):
            if emitted:
                break
            await asyncio.sleep(0.01)
        self.assertEqual(len(emitted), 1)
        self.assertEqual(emitted[0]["phase"], "request")
        return emitted[0]["request"]

    async def test_partial_multipart_with_content_length_is_repaired(self) -> None:
        registry = UploadRegistry()
        registry.record("note.bin", MULTIPART_FILE_BYTES)
        req = await self.emit_recovered_partial(
            "req-partial-fill",
            {"Content-Length": str(len(MULTIPART_RAW))},
            registry,
        )
        self.assertFalse(req["body_partial"])
        self.assertFalse(req["body_unavailable"])
        self.assertFalse(req["body_truncated"])
        self.assertEqual(req["body_encoding"], "base64")
        self.assertEqual(req["body_bytes"], len(MULTIPART_RAW))
        decoded = base64.b64decode(req["body"])
        self.assertEqual(decoded, MULTIPART_RAW)
        self.assertIn(MULTIPART_FILE_BYTES, decoded)
        headers = {k.lower(): v for k, v in req["headers"].items()}
        self.assertEqual(headers.get("content-length"), str(len(MULTIPART_RAW)))

    async def test_partial_multipart_missing_registry_keeps_body_and_marks_partial(self) -> None:
        req = await self.emit_recovered_partial(
            "req-partial-missing",
            {"Content-Length": str(len(MULTIPART_RAW))},
            None,
        )
        self.assertTrue(req["body_partial"])
        self.assertFalse(req["body_unavailable"])
        self.assertEqual(req["body_encoding"], "base64")
        self.assertEqual(req["body_bytes"], len(MULTIPART_PARTIAL_RAW))
        self.assertEqual(base64.b64decode(req["body"]), MULTIPART_PARTIAL_RAW)

    async def test_partial_multipart_wrong_registry_size_keeps_body_and_marks_partial(self) -> None:
        registry = UploadRegistry()
        registry.record("note.bin", b"wrong-size")
        req = await self.emit_recovered_partial(
            "req-partial-wrong-size",
            {"Content-Length": str(len(MULTIPART_RAW))},
            registry,
        )
        self.assertTrue(req["body_partial"])
        self.assertFalse(req["body_unavailable"])
        self.assertEqual(req["body_encoding"], "base64")
        self.assertEqual(req["body_bytes"], len(MULTIPART_PARTIAL_RAW))
        self.assertEqual(base64.b64decode(req["body"]), MULTIPART_PARTIAL_RAW)

    async def test_partial_multipart_without_content_length_repairs_when_parts_filled(self) -> None:
        registry = UploadRegistry()
        registry.record("note.bin", MULTIPART_FILE_BYTES)
        req = await self.emit_recovered_partial("req-no-cl-fill", {}, registry)
        self.assertFalse(req["body_partial"])
        self.assertEqual(req["body_bytes"], len(MULTIPART_RAW))
        self.assertEqual(base64.b64decode(req["body"]), MULTIPART_RAW)

    async def test_partial_multipart_without_content_length_missing_registry_marks_partial(self) -> None:
        req = await self.emit_recovered_partial("req-no-cl-missing", {}, None)
        self.assertTrue(req["body_partial"])
        self.assertEqual(base64.b64decode(req["body"]), MULTIPART_PARTIAL_RAW)

    async def test_complete_multipart_body_is_untouched(self) -> None:
        registry = UploadRegistry()
        # Non-empty captured bytes must never be overwritten from the registry.
        registry.record("note.bin", b"registry-should-not-win")

        async def fake_send(method, params=None, session_id=None):
            return {}

        cap, emitted = self.make_capture(fake_send, upload_registry=registry)
        params = {
            "requestId": "req-complete",
            "type": "Document",
            "wallTime": 1790000004.0,
            "request": _make_request(
                "POST",
                "http://127.0.0.1/api/upload-form",
                {"Content-Type": "multipart/form-data; boundary=" + MULTIPART_BOUNDARY},
                hasPostData=True,
                postDataEntries=[
                    {"bytes": base64.b64encode(MULTIPART_RAW).decode("ascii")}
                ],
            ),
        }
        cap._on_request_will_be_sent("sess-1", params)
        cap._on_request_extra_info(
            "sess-1",
            {
                "requestId": "req-complete",
                "headers": {"Content-Length": str(len(MULTIPART_RAW))},
            },
        )
        await asyncio.sleep(0.02)
        self.assertEqual(len(emitted), 1)
        req = emitted[0]["request"]
        self.assertFalse(req["body_partial"])
        self.assertFalse(req["body_unavailable"])
        self.assertEqual(req["body_encoding"], "base64")
        self.assertEqual(req["body_bytes"], len(MULTIPART_RAW))
        self.assertEqual(base64.b64decode(req["body"]), MULTIPART_RAW)


class WebSocketFrameLimitTests(unittest.TestCase):
    def make_capture(self):
        ws_emitted: list[dict] = []
        cap = TrafficCapture(
            "ws://unused.invalid",
            lambda _payload: None,
            emit_ws=ws_emitted.append,
        )
        cap._page_sessions.add("sess-ws")
        return cap, ws_emitted

    def frame(self, request_id: str, data: str, direction: str = "received") -> dict:
        return {
            "requestId": request_id,
            "response": {"opcode": 1, "payloadData": data},
            "timestamp": 100.0,
        }

    def test_utf8_truncation_respects_bytes_and_chars(self) -> None:
        text = "\u00e9" * 10  # 20 UTF-8 bytes
        data, truncated = traffic._truncate_ws_data(text, 100, 5)
        self.assertTrue(truncated)
        self.assertEqual(data, "\u00e9" * 2)
        data, truncated = traffic._truncate_ws_data("abcdef", 3, 100)
        self.assertTrue(truncated)
        self.assertEqual(data, "abc")
        data, truncated = traffic._truncate_ws_data("abc", 3, 3)
        self.assertFalse(truncated)
        self.assertEqual(data, "abc")

    def test_ws_frame_limits_and_per_connection_quota(self) -> None:
        cap, emitted = self.make_capture()
        cap._on_ws_created("sess-ws", {"requestId": "r1", "url": "wss://ws.test/socket"})
        with mock.patch.object(traffic, "WS_MAX_FRAME_CHARS", 100), mock.patch.object(
            traffic, "WS_MAX_FRAME_BYTES", 16
        ), mock.patch.object(traffic, "WS_MAX_CONNECTION_BYTES", 30):
            cap._on_ws_frame("sess-ws", self.frame("r1", "a" * 50), "received")
            cap._on_ws_frame("sess-ws", self.frame("r1", "b" * 20), "sent")
            cap._on_ws_frame("sess-ws", self.frame("r1", "c" * 20), "received")
            cap._on_ws_frame("sess-ws", self.frame("r1", "d" * 20), "received")
        self.assertEqual(len(emitted), 2, emitted)
        self.assertEqual(emitted[0]["data"], "a" * 16)
        self.assertTrue(emitted[0].get("truncated"))
        self.assertIsNone(emitted[0].get("bytes_truncated"))
        self.assertEqual(emitted[0]["url"], "wss://ws.test/socket")
        self.assertEqual(emitted[1]["data"], "b" * 14)
        self.assertTrue(emitted[1].get("truncated"))
        self.assertTrue(emitted[1].get("bytes_truncated"))
        self.assertEqual(cap._ws_sockets[("sess-ws", "r1")]["total_bytes"], 30)

    def test_ws_small_frames_are_not_marked_truncated(self) -> None:
        cap, emitted = self.make_capture()
        cap._on_ws_created("sess-ws", {"requestId": "r1", "url": "wss://ws.test/socket"})
        cap._on_ws_frame("sess-ws", self.frame("r1", "hello"), "received")
        cap._on_ws_frame("sess-ws", self.frame("r1", "world"), "sent")
        self.assertEqual([message["data"] for message in emitted], ["hello", "world"])
        for message in emitted:
            self.assertNotIn("truncated", message)
            self.assertNotIn("bytes_truncated", message)


class UploadRegistryTests(unittest.TestCase):
    def test_record_path_and_get_by_basename(self) -> None:
        import tempfile

        registry = UploadRegistry()
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "payload.bin"
            path.write_bytes(b"registry-bytes")
            self.assertTrue(registry.record_path(path))
        self.assertEqual(registry.get("payload.bin"), b"registry-bytes")
        self.assertEqual(registry.get("C:\\fakepath\\payload.bin"), b"registry-bytes")
        self.assertIsNone(registry.get("other.bin"))
        self.assertEqual(len(registry), 1)

    def test_record_path_skips_oversized_and_unreadable(self) -> None:
        registry = UploadRegistry(max_file_bytes=4)
        self.assertFalse(registry.record_path("/definitely/missing/file.bin"))
        import tempfile

        with tempfile.TemporaryDirectory() as td:
            small = Path(td) / "small.bin"
            small.write_bytes(b"1234")
            big = Path(td) / "big.bin"
            big.write_bytes(b"12345")
            self.assertTrue(registry.record_path(small))
            self.assertFalse(registry.record_path(big))
        self.assertEqual(registry.get("small.bin"), b"1234")
        self.assertIsNone(registry.get("big.bin"))

    def test_record_bounds_entries(self) -> None:
        registry = UploadRegistry(max_entries=2)
        registry.record("a.bin", b"a")
        registry.record("b.bin", b"b")
        registry.record("c.bin", b"c")
        self.assertEqual(len(registry), 2)
        self.assertIsNone(registry.get("a.bin"))
        self.assertEqual(registry.get("b.bin"), b"b")
        self.assertEqual(registry.get("c.bin"), b"c")


if __name__ == "__main__":
    unittest.main(verbosity=2)
