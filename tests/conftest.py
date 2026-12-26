"""Shared test fixtures: a small local HTTP target for scope and tool tests."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace
from urllib.parse import urlparse

import pytest


class _TargetHandler(BaseHTTPRequestHandler):
    server_version = "KaikenTestTarget/1.0"

    def log_message(self, format, *args):
        return

    def _handle(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode("utf-8") if length else ""
        record = {
            "method": self.command,
            "path": self.path,
            "headers": {k.lower(): v for k, v in self.headers.items()},
            "body": body,
        }
        self.server.records.append(record)
        parsed = urlparse(self.path)
        path = parsed.path
        if path == "/api/orders" and self.command == "GET":
            wants_order_2 = "id=2" in parsed.query
            self._send(
                200,
                {"Content-Type": "application/json"},
                json.dumps(
                    {"order": 2, "owner": "user-2"}
                    if wants_order_2
                    else {"order": 1, "owner": "user-1"}
                ),
            )
        elif path == "/api/orders" and self.command == "POST":
            self._send(
                201,
                {"Content-Type": "application/json"},
                json.dumps({"created": True, "body": body}),
            )
        elif path == "/api/echo":
            self._send(200, {"Content-Type": "application/json"}, json.dumps(record))
        elif path == "/api/admin":
            self._send(200, {"Content-Type": "text/plain"}, "admin area")
        elif path == "/api/redirect":
            self._send(302, {"Location": "http://example.com/out"}, "moved")
        else:
            self._send(404, {"Content-Type": "text/plain"}, "not found")

    def _send(self, status: int, headers: dict[str, str], text: str) -> None:
        data = text.encode("utf-8")
        self.send_response(status)
        for key, value in headers.items():
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    do_GET = _handle
    do_POST = _handle
    do_PUT = _handle
    do_PATCH = _handle
    do_DELETE = _handle
    do_HEAD = _handle
    do_OPTIONS = _handle


@pytest.fixture
def http_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _TargetHandler)
    server.records = []  # type: ignore[attr-defined]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address[:2]
    try:
        yield SimpleNamespace(
            url=f"http://{host}:{port}",
            host=host,
            port=port,
            server=server,
            records=server.records,  # type: ignore[attr-defined]
        )
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
