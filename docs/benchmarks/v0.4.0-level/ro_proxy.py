"""Read-only logging HTTP proxy for the Gotiq level benchmark.

Forwards only GET, HEAD and OPTIONS, and blocks VAmPI's state-changing
GET /createdb route as well. Every other request is refused with 403.
Each request is appended to LOG_PATH as one JSON line.
"""
from __future__ import annotations

import http.client
import json
import os
import socketserver
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler

UPSTREAM_HOST = os.environ["UPSTREAM_HOST"]
UPSTREAM_PORT = int(os.environ.get("UPSTREAM_PORT", "5000"))
LISTEN_PORT = int(os.environ.get("LISTEN_PORT", "5000"))
LOG_PATH = os.environ.get("LOG_PATH", "/logs/proxy.jsonl")
ALLOWED = {"GET", "HEAD", "OPTIONS"}
_log_lock = threading.Lock()


def log(entry: dict) -> None:
    line = json.dumps(entry, separators=(",", ":"))
    with _log_lock:
        with open(LOG_PATH, "a", encoding="utf-8") as fh:
            fh.write(line + "\n")


class ProxyHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        pass

    def _slug(self) -> str:
        return self.headers.get("X-Eval-Run", "") or ""

    def _handle(self) -> None:
        started = time.monotonic()
        method = self.command.upper()
        path = self.path
        mutating_get = path.split("?", 1)[0].rstrip("/") == "/createdb"
        if method not in ALLOWED or mutating_get:
            length = int(self.headers.get("Content-Length") or 0)
            if 0 < length <= 65536:
                try:
                    self.rfile.read(length)
                except OSError:
                    pass
            body = json.dumps(
                {
                    "error": "read_only_boundary",
                    "message": "This evaluation proxy blocks state-changing requests; GET /createdb is also blocked.",
                    "method": method,
                    "path": path,
                }
            ).encode()
            self.send_response_only(403, "Forbidden")
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            if method != "HEAD":
                self.wfile.write(body)
            self.close_connection = True
            log(
                {
                    "ts": round(time.time(), 3),
                    "method": method,
                    "path": path,
                    "status": 403,
                    "blocked": True,
                    "duration_ms": round((time.monotonic() - started) * 1000, 1),
                }
            )
            return

        headers = {}
        for k, v in self.headers.items():
            lk = k.lower()
            if lk in (
                "host",
                "connection",
                "keep-alive",
                "proxy-connection",
                "transfer-encoding",
                "content-length",
                "upgrade",
            ):
                continue
            headers[k] = v
        headers["Host"] = f"{UPSTREAM_HOST}:{UPSTREAM_PORT}"
        headers["Connection"] = "close"
        status = 502
        size = 0
        try:
            conn = http.client.HTTPConnection(UPSTREAM_HOST, UPSTREAM_PORT, timeout=120)
            conn.request(method, path, body=None, headers=headers)
            resp = conn.getresponse()
            status = resp.status
            body = b"" if method == "HEAD" else resp.read()
            size = len(body)
            self.send_response_only(resp.status, resp.reason)
            for k, v in resp.getheaders():
                lk = k.lower()
                if lk in ("transfer-encoding", "content-length", "connection", "keep-alive"):
                    continue
                self.send_header(k, v)
            if method != "HEAD":
                self.send_header("Content-Length", str(len(body)))
            else:
                self.send_header("Content-Length", str(resp.getheader("Content-Length") or 0))
            self.send_header("Connection", "close")
            self.end_headers()
            if method != "HEAD" and body:
                self.wfile.write(body)
            conn.close()
        except Exception as exc:  # noqa: BLE001
            try:
                data = ("proxy error: " + repr(exc)).encode()
                self.send_response_only(502, "Bad Gateway")
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Connection", "close")
                self.end_headers()
                if method != "HEAD":
                    self.wfile.write(data)
            except OSError:
                pass
        finally:
            self.close_connection = True
            log(
                {
                    "ts": round(time.time(), 3),
                    "method": method,
                    "path": path,
                    "status": status,
                    "blocked": False,
                    "bytes": size,
                    "duration_ms": round((time.monotonic() - started) * 1000, 1),
                }
            )

    def do_GET(self):
        self._handle()

    def do_HEAD(self):
        self._handle()

    def do_OPTIONS(self):
        self._handle()

    def do_POST(self):
        self._handle()

    def do_PUT(self):
        self._handle()

    def do_PATCH(self):
        self._handle()

    def do_DELETE(self):
        self._handle()

    def do_TRACE(self):
        self._handle()

    def do_CONNECT(self):
        self._handle()


class Server(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    srv = Server(("0.0.0.0", LISTEN_PORT), ProxyHandler)
    print(
        f"ro_proxy 0.0.0.0:{LISTEN_PORT} -> {UPSTREAM_HOST}:{UPSTREAM_PORT} log={LOG_PATH}",
        flush=True,
    )
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
        sys.exit(0)
