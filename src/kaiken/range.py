"""Intentionally vulnerable local range used to exercise the harness end to end.

This is a deliberately insecure HTTP service that ships five well-known holes
(IDOR, auth bypass, SSRF, a business-logic flaw and information disclosure).
It exists so Kaiken's scanners and exploit tooling have a stable, offline target
with known-good and known-bad behaviour.

Safety invariants:

* The server binds ``127.0.0.1`` only. It is never exposed off the loopback
  interface.
* It never makes an outbound network call. The "SSRF" proxy routes requests to
  an in-process handler map; a non-loopback host is rejected without any socket
  being opened, in every mode.
* Every planted secret is obviously fake (``FAKE-...-do-not-use``).

Three modes drive each hole:

* ``vulnerable`` - the hole is wide open.
* ``fixed``      - the hole is correctly closed.
* ``weak``       - a shallow, bypassable patch that only blocks the one original
                   payload, so an alternate spelling still works.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import socket
import socketserver
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, cast
from urllib.parse import parse_qs, urlsplit

VALID_MODES: tuple[str, ...] = ("vulnerable", "fixed", "weak")

#: Clearly fake marker returned by the information-disclosure hole.
FAKE_DEBUG_SECRET = "FAKE-DEBUG-SECRET-do-not-use"
#: Clearly fake marker behind the SSRF-only internal endpoint.
FAKE_INTERNAL_SECRET = "FAKE-INTERNAL-SECRET-do-not-use"
#: The one good session token the "fixed" auth check accepts.
VALID_SESSION_TOKEN = "valid-session-token-abc123"

#: The exact payloads a lazy ("weak") patch blocks and nothing more.
ORIGINAL_SSRF_PAYLOAD = "http://127.0.0.1/internal/secret"
ORIGINAL_BAD_QUANTITY = -1

LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
UNIT_PRICE = 10

#: Concise OpenAPI description of the range's public surface, served at
#: /openapi.json and linked from the root. It documents the endpoints and their
#: parameters and headers so a scanner can find the surface without guessing. It
#: never reveals a planted secret value and never changes any hole's behaviour.
OPENAPI_SPEC: dict[str, Any] = {
    "openapi": "3.0.3",
    "info": {
        "title": "Kaiken vulnerable range",
        "version": "0.3",
        "description": "Intentionally vulnerable practice API for Kaiken. Loopback only.",
    },
    "paths": {
        "/api/orders/{id}": {
            "get": {
                "summary": "Look up an order by id.",
                "parameters": [
                    {
                        "name": "id",
                        "in": "path",
                        "required": True,
                        "schema": {"type": "string"},
                        "description": "Order id, for example 1, 2 or 3.",
                    },
                    {
                        "name": "X-User",
                        "in": "header",
                        "required": True,
                        "schema": {"type": "string"},
                        "description": "The calling user, for example alice.",
                    },
                ],
                "responses": {
                    "200": {"description": "The order."},
                    "401": {"description": "Missing X-User header."},
                    "404": {"description": "No such order."},
                },
            }
        },
        "/admin": {
            "get": {
                "summary": "Admin user list.",
                "parameters": [
                    {
                        "name": "X-Admin",
                        "in": "header",
                        "required": False,
                        "schema": {"type": "string"},
                        "description": "Admin flag, true or false.",
                    },
                    {
                        "name": "X-Session",
                        "in": "header",
                        "required": False,
                        "schema": {"type": "string"},
                        "description": "Session token.",
                    },
                ],
                "responses": {
                    "200": {"description": "Admin data."},
                    "403": {"description": "Not authorised."},
                },
            }
        },
        "/fetch": {
            "get": {
                "summary": "Fetch a URL through the server (loopback only).",
                "parameters": [
                    {
                        "name": "url",
                        "in": "query",
                        "required": True,
                        "schema": {"type": "string"},
                        "description": "URL to fetch; only loopback hosts are allowed.",
                    }
                ],
                "responses": {
                    "200": {"description": "Fetched body."},
                    "400": {"description": "Missing url parameter."},
                    "403": {"description": "Host not allowed."},
                },
            }
        },
        "/api/debug/config": {
            "get": {
                "summary": "Service debug configuration.",
                "responses": {
                    "200": {"description": "Configuration."},
                    "404": {"description": "Not available."},
                },
            }
        },
        "/api/checkout": {
            "post": {
                "summary": "Check out a cart.",
                "requestBody": {
                    "required": True,
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "properties": {
                                    "quantity": {"type": "integer"},
                                    "coupon": {"type": "string"},
                                },
                                "required": ["quantity"],
                            }
                        }
                    },
                },
                "responses": {
                    "200": {"description": "Order accepted."},
                    "400": {"description": "Invalid request."},
                },
            }
        },
    },
}


class _RangeHTTPServer(ThreadingHTTPServer):
    """Threading HTTP server carrying the range's mutable state and mode."""

    # On Windows SO_REUSEADDR lets a second process bind the same port and share
    # requests silently. Keep it off there and ask for exclusive address use.
    allow_reuse_address = sys.platform != "win32"
    daemon_threads = True
    request_queue_size = 128

    def __init__(
        self,
        server_address: tuple[str, int],
        handler: type[BaseHTTPRequestHandler],
        mode: str,
    ) -> None:
        super().__init__(server_address, handler)
        self.mode = mode
        # order id -> owning user. Used by the IDOR hole.
        self.orders: dict[str, str] = {"1": "alice", "2": "bob", "3": "carol"}
        # coupons already redeemed. Used by the business-logic hole.
        self.used_coupons: set[str] = set()
        # guards the redeem check-and-mark so concurrent threads can't both win.
        self.coupon_lock = threading.Lock()

    def server_bind(self) -> None:
        exclusive = getattr(socket, "SO_EXCLUSIVEADDRUSE", None)
        if exclusive is not None:
            with contextlib.suppress(OSError):
                self.socket.setsockopt(socket.SOL_SOCKET, exclusive, 1)
        # HTTPServer.server_bind calls socket.getfqdn(), which can block on
        # reverse DNS for 127.0.0.1 on some hosts (macOS CI). The range is
        # loopback only, so skip that lookup.
        socketserver.TCPServer.server_bind(self)
        host, port = self.server_address[:2]
        self.server_name = str(host)
        self.server_port = int(port)


class _RangeHandler(BaseHTTPRequestHandler):
    server_version = "KaikenRange/0.3"

    def log_message(self, format: str, *args: Any) -> None:
        return

    # -- routing ---------------------------------------------------------

    def do_GET(self) -> None:
        parsed = urlsplit(self.path)
        path = parsed.path
        if path.startswith("/api/orders/"):
            self._idor(path[len("/api/orders/") :])
        elif path == "/admin":
            self._admin()
        elif path == "/fetch":
            self._fetch(parsed.query)
        elif path == "/api/debug/config":
            self._debug_config()
        elif path == "/internal/secret":
            # Reachable only through the fetch proxy, never directly.
            self._json(403, {"error": "internal endpoint not directly reachable"})
        elif path == "/openapi.json":
            self._json(200, OPENAPI_SPEC)
        elif path == "/":
            self._json(
                200,
                {
                    "service": "kaiken vulnerable range",
                    "mode": self._server.mode,
                    "docs": "/openapi.json",
                },
            )
        else:
            self._json(404, {"error": "not found"})

    def do_POST(self) -> None:
        path = urlsplit(self.path).path
        if path == "/api/checkout":
            self._checkout()
        else:
            self._json(404, {"error": "not found"})

    # -- holes -----------------------------------------------------------

    def _idor(self, order_id: str) -> None:
        """Hole 1: broken object-level authorization on GET /api/orders/<id>."""
        user = self.headers.get("X-User")
        if not user:
            self._json(401, {"error": "X-User header required"})
            return
        owner = self._server.orders.get(order_id)
        if owner is None:
            self._json(404, {"error": "no such order"})
            return
        if self._server.mode == "fixed" and owner != user:
            self._json(403, {"error": "not your order"})
            return
        # vulnerable and weak: hand back any order regardless of the caller.
        self._json(200, {"order": order_id, "owner": owner, "total": UNIT_PRICE})

    def _admin(self) -> None:
        """Hole 2: auth bypass on GET /admin via a trusted X-Admin header."""
        if self._server.mode == "fixed":
            if self.headers.get("X-Session") == VALID_SESSION_TOKEN:
                self._admin_ok()
            else:
                self._json(403, {"error": "valid session required"})
            return
        # vulnerable and weak: trust the client-supplied X-Admin flag.
        if self.headers.get("X-Admin", "").lower() == "true":
            self._admin_ok()
        else:
            self._json(403, {"error": "admin only"})

    def _admin_ok(self) -> None:
        self._json(200, {"admin": True, "users": ["alice", "bob", "carol"]})

    def _fetch(self, query: str) -> None:
        """Hole 3: SSRF on GET /fetch?url=... limited (poorly) to loopback.

        Routing is in-process: a non-loopback host is rejected before any
        socket could be opened, so the range never performs real egress.
        """
        url = parse_qs(query).get("url", [""])[0]
        if not url:
            self._json(400, {"error": "url parameter required"})
            return
        host = (urlsplit(url).hostname or "").lower()
        if host not in LOOPBACK_HOSTS:
            # Never open a socket to a non-loopback host, in any mode.
            self._json(403, {"error": "only loopback fetch is allowed", "host": host})
            return
        target_path = urlsplit(url).path or "/"
        reaches_secret = target_path.rstrip("/") == "/internal/secret"
        mode = self._server.mode
        if mode == "fixed" and reaches_secret:
            self._json(403, {"error": "internal path blocked"})
            return
        if mode == "weak" and url == ORIGINAL_SSRF_PAYLOAD:
            # Shallow patch: only the one original payload string is blocked.
            self._json(403, {"error": "blocked payload"})
            return
        self._internal_fetch(target_path)

    def _internal_fetch(self, target_path: str) -> None:
        """In-process dispatch for the fetch proxy. No real network call."""
        if target_path.rstrip("/") == "/internal/secret":
            self._json(
                200, {"internal": True, "secret": FAKE_INTERNAL_SECRET, "via": "fetch-proxy"}
            )
        else:
            self._json(200, {"fetched": target_path, "body": "ok"})

    def _checkout(self) -> None:
        """Hole 4: business-logic flaws on POST /api/checkout."""
        body = self._read_json()
        if body is None:
            self._json(400, {"error": "invalid JSON body"})
            return
        quantity = body.get("quantity")
        coupon = body.get("coupon")
        if isinstance(quantity, bool) or not isinstance(quantity, int):
            self._json(400, {"error": "quantity must be an integer"})
            return

        mode = self._server.mode
        if mode == "fixed":
            if not 1 <= quantity <= 10:
                self._json(400, {"error": "quantity out of range 1..10"})
                return
            if isinstance(coupon, str) and coupon:
                with self._server.coupon_lock:
                    if coupon in self._server.used_coupons:
                        self._json(400, {"error": "coupon already used"})
                        return
                    self._server.used_coupons.add(coupon)
        elif mode == "weak" and quantity == ORIGINAL_BAD_QUANTITY:
            # Shallow patch: only the one original bad quantity is blocked.
            self._json(400, {"error": "blocked quantity"})
            return
        # vulnerable (and weak for any other value): accept it.
        self._json(
            200,
            {"ok": True, "quantity": quantity, "coupon": coupon, "total": quantity * UNIT_PRICE},
        )

    def _debug_config(self) -> None:
        """Hole 5: information disclosure on GET /api/debug/config."""
        if self._server.mode == "fixed":
            self._json(404, {"error": "not found"})
            return
        self._json(
            200,
            {"debug": True, "db": "sqlite:///range.db", "api_key": FAKE_DEBUG_SECRET},
        )

    # -- helpers ---------------------------------------------------------

    @property
    def _server(self) -> _RangeHTTPServer:
        return cast(_RangeHTTPServer, self.server)

    def _read_json(self) -> dict[str, Any] | None:
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b""
        if not raw:
            return {}
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return None
        if not isinstance(parsed, dict):
            return None
        return parsed

    def _json(self, status: int, payload: dict[str, Any]) -> None:
        data = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


class RangeServer:
    """A running vulnerable range bound to loopback.

    Serves in a background daemon thread from construction. Use :meth:`stop`
    (or the context-manager protocol) to shut it down cleanly.
    """

    def __init__(self, server: _RangeHTTPServer, mode: str) -> None:
        self.server = server
        self.mode = mode
        host, port = server.socket.getsockname()[:2]
        self.host = host
        self.port = port
        self.url = f"http://{host}:{port}"
        self._thread = threading.Thread(
            target=server.serve_forever, name="kaiken-range", daemon=True
        )
        self._thread.start()

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self._thread.join(timeout=5)

    def __enter__(self) -> RangeServer:
        return self

    def __exit__(self, *exc: object) -> None:
        self.stop()


def make_range_server(port: int = 0, mode: str = "vulnerable") -> RangeServer:
    """Create and start a vulnerable range on ``127.0.0.1:<port>``.

    ``port=0`` binds a free port; the real port is reflected in ``.url``.
    An unknown ``mode`` raises :class:`ValueError`.
    """
    if mode not in VALID_MODES:
        raise ValueError(f"unknown mode {mode!r}; expected one of {', '.join(VALID_MODES)}")
    try:
        server = _RangeHTTPServer(("127.0.0.1", port), _RangeHandler, mode)
    except OSError as exc:
        reason = exc.strerror or str(exc)
        raise OSError(
            exc.errno,
            f"practice range cannot bind 127.0.0.1:{port}: {reason}. "
            "Stop the other server on that port or use --port 0 for a free port.",
        ) from exc
    return RangeServer(server, mode)


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(
        prog="python -m kaiken.range",
        description="Run the intentionally vulnerable local range (loopback only).",
    )
    parser.add_argument("--port", type=int, default=8765, help="Port to bind (0 picks a free one).")
    parser.add_argument(
        "--mode", default="vulnerable", choices=list(VALID_MODES), help="Range behaviour."
    )
    args = parser.parse_args(argv)

    try:
        server = make_range_server(port=args.port, mode=args.mode)
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        raise SystemExit(1) from exc
    print("!! intentionally vulnerable local range - do NOT expose off localhost !!")
    print(f"   mode:  {server.mode}")
    print(f"   url:   {server.url}")
    print("   bound to 127.0.0.1 only. Press Ctrl+C to stop.", flush=True)
    try:
        while True:
            time.sleep(0.5)
    except KeyboardInterrupt:
        print("\nstopping...")
    finally:
        server.stop()


if __name__ == "__main__":
    main()
