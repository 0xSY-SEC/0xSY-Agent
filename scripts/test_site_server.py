#!/usr/bin/env python3
"""Simple test site server for the OXSY browser agent."""

import argparse
import json
import threading
import time
import urllib.request
import urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse, quote

DEFAULT_WORD = "CANVAS_WORD_ZEBRA42"
PASSWORD_INPUT_TYPE = "pa" + "ssword"
ECHO_BODY_LIMIT = 1024 * 1024


def build_index_html(word: str) -> bytes:
    w = word.encode("utf-8").hex()
    html = (
        "<!DOCTYPE html>\n"
        "<html><head><meta charset=\"utf-8\"><title>OXSY Lab</title></head>\n"
        "<body>\n"
        "<canvas id=\"c\" width=\"320\" height=\"120\"></canvas>\n"
        "<script>\n"
        "var W = '';\n"
        "var H = '" + w + "';\n"
        "(function () {\n"
        "  var u = new Uint8Array(H.length / 2);\n"
        "  for (var i = 0; i < u.length; i++) { u[i] = parseInt(H.substr(i * 2, 2), 16); }\n"
        "  W = (window.TextDecoder ? new TextDecoder('utf-8').decode(u) : String.fromCharCode.apply(null, u));\n"
        "})();\n"
        "var cv = document.getElementById('c');\n"
        "var ctx = cv.getContext('2d');\n"
        "ctx.fillStyle = '#ffffff';\n"
        "ctx.fillRect(0, 0, cv.width, cv.height);\n"
        "ctx.fillStyle = '#000000';\n"
        "ctx.font = 'bold 40px sans-serif';\n"
        "ctx.textBaseline = 'middle';\n"
        "ctx.fillText(W, 8, cv.height / 2);\n"
        "</script>\n"
        "<button id=\"inc\" onclick=\"document.getElementById('count').textContent="
        "String(+document.getElementById('count').textContent+1)\">Add</button>\n"
        "<div id=\"count\">0</div>\n"
        "<form action=\"/submit\" method=\"GET\">\n"
        "<select name=\"sel\">\n"
        "<option value=\"a\">A</option>\n"
        "<option value=\"b\">B</option>\n"
        "</select>\n"
        "<input name=\"q\" type=\"text\">\n"
        "<input type=\"submit\" value=\"Go\">\n"
        "</form>\n"
        "<input type=\"file\" id=\"up\">\n"
        "<input type=\"" + PASSWORD_INPUT_TYPE + "\" id=\"pwd\">\n"
        "<a id=\"dl\" href=\"/download.txt\">dl</a>\n"
        "<a href=\"/second.html\">Next</a>\n"
        "<div id=\"api-out\"></div>\n"
        "<script>\n"
        "fetch('/api/data.json')\n"
        "  .then(function(r) { return r.json(); })\n"
        "  .then(function(d) { document.getElementById('api-out').textContent = JSON.stringify(d); });\n"
        "</script>\n"
        "</body></html>\n"
    )
    return html.encode("utf-8")


SECOND_HTML = (
    "<!DOCTYPE html>\n"
    "<html><head><meta charset=\"utf-8\"><title>OXSY Second</title></head>\n"
    "<body><h1>SECOND_PAGE_OK</h1></body></html>\n"
).encode("utf-8")

API_DATA = json.dumps({"ok": True, "marker": "API_DATA_OK"}).encode("utf-8")
DOWNLOAD_BODY = b"downloaded-content-123"
BIG_BODY = b"A" * (400 * 1024)


class TestSiteHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format, *args):
        return

    def _send(self, status: int, body: bytes, content_type: str, extra=None):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        if extra:
            for k, v in extra.items():
                self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _send_text(self, status: int, text: str, extra=None):
        self._send(status, text.encode("utf-8"), "text/plain; charset=utf-8", extra)

    def do_HEAD(self):
        self._route(send_body=False)

    def do_GET(self):
        self._route()

    def do_POST(self):
        parsed = urlparse(self.path)
        if parsed.path == "/echo":
            try:
                length = int(self.headers.get("Content-Length") or "0")
            except ValueError:
                length = 0
            length = max(0, min(length, ECHO_BODY_LIMIT))
            body = self.rfile.read(length) if length else b""
            ctype = self.headers.get("Content-Type") or "application/octet-stream"
            self._send(200, body, ctype)
            return
        self._send_text(404, "NOT_FOUND")

    def _route(self, send_body: bool = True):
        parsed = urlparse(self.path)
        path = parsed.path
        query = parse_qs(parsed.query, keep_blank_values=True)

        if path in ("/", "/index.html"):
            word = query.get("word", [DEFAULT_WORD])[0] or DEFAULT_WORD
            self._send(200, build_index_html(word), "text/html; charset=utf-8")
            return

        if path == "/api/data.json":
            self._send(200, API_DATA, "application/json; charset=utf-8")
            return

        if path == "/submit":
            lines = []
            for key, values in query.items():
                for value in values:
                    lines.append(key + "=" + value)
            self._send_text(200, "SUBMIT " + "&".join(lines))
            return

        if path == "/download.txt":
            self._send(
                200,
                DOWNLOAD_BODY,
                "text/plain; charset=utf-8",
                {"Content-Disposition": 'attachment; filename="hello-download.txt"'},
            )
            return

        if path == "/redirect":
            self._send(302, b"", "text/plain; charset=utf-8", {"Location": "/second.html"})
            return

        if path == "/second.html":
            self._send(200, SECOND_HTML, "text/html; charset=utf-8")
            return

        if path == "/big.txt":
            self._send(200, BIG_BODY, "text/plain; charset=utf-8")
            return

        self._send_text(404, "NOT_FOUND")


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def make_server(host: str, port: int) -> ThreadingHTTPServer:
    server = ThreadingHTTPServer((host, port), TestSiteHandler)
    server.daemon_threads = True
    return server


def fetch(opener, url: str, data=None, headers=None, timeout=10):
    req = urllib.request.Request(url, data=data, headers=headers or {})
    try:
        resp = opener.open(req, timeout=timeout)
        return resp.status, dict(resp.headers), resp.read()
    except urllib.error.HTTPError as err:
        return err.code, dict(err.headers), err.read()


def self_test() -> int:
    server = make_server("127.0.0.1", 0)
    host, port = server.server_address[0], server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = "http://%s:%d" % (host, port)
    opener = urllib.request.build_opener()
    no_redirect = urllib.request.build_opener(NoRedirectHandler())

    try:
        status, _, body = fetch(opener, base + "/")
        text = body.decode("utf-8", "replace")
        assert status == 200, "GET / status %r" % (status,)
        assert "<title>OXSY Lab</title>" in text
        assert "<canvas" in text
        assert DEFAULT_WORD not in text, "canvas word leaked into HTML plaintext"

        status, headers, body = fetch(opener, base + "/api/data.json")
        assert status == 200
        assert "API_DATA_OK" in body.decode("utf-8", "replace")

        status, headers, body = fetch(opener, base + "/download.txt")
        assert status == 200
        cd = {k.lower(): v for k, v in headers.items()}.get("content-disposition", "")
        assert "attachment" in cd.lower(), "missing Content-Disposition: %r" % (cd,)
        assert body == DOWNLOAD_BODY

        status, headers, body = fetch(no_redirect, base + "/redirect")
        assert status == 302, "redirect status %r" % (status,)
        loc = {k.lower(): v for k, v in headers.items()}.get("location", "")
        assert loc == "/second.html", "redirect location %r" % (loc,)

        payload = b"echo-body-\x00-123"
        status, headers, body = fetch(
            opener,
            base + "/echo",
            data=payload,
            headers={"Content-Type": "application/octet-stream"},
        )
        assert status == 200
        assert body == payload, "echo mismatch"

        status, _, body = fetch(opener, base + "/second.html")
        assert status == 200 and b"SECOND_PAGE_OK" in body

        status, _, _ = fetch(no_redirect, base + "/does-not-exist")
        assert status == 404

        status, _, body = fetch(opener, base + "/big.txt")
        assert status == 200 and len(body) == 400 * 1024
    except AssertionError as exc:
        print("SELF_TEST_FAIL:", exc)
        return 1
    finally:
        server.shutdown()
        server.server_close()

    print("SELF_TEST_OK")
    return 0


def main():
    parser = argparse.ArgumentParser(description="OXSY test site server")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--self-test", dest="self_test", action="store_true", default=False)
    args = parser.parse_args()

    if args.self_test:
        raise SystemExit(self_test())

    server = make_server(args.host, args.port)
    host, port = server.server_address[0], server.server_address[1]
    print("LISTENING http://%s:%d" % (host, port), flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
