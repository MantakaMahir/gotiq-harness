"""Local out-of-band (OOB) callback listener for blind vulnerability probes.

Blind SSRF, XSS, XXE and command injection only show up when the target calls
back. The listener hands out one-time URLs and records whatever reaches them.
Callbacks come from the target, so every value is untrusted: sizes are capped,
credential headers are redacted, and nothing is written to disk or sent out.
"""

from __future__ import annotations

import re
import secrets
import socket
import threading
from dataclasses import dataclass
from datetime import UTC, datetime
from email.message import Message
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from socketserver import TCPServer
from typing import Any, cast
from urllib.parse import unquote, urlsplit

from gotiq.errors import HarnessError
from gotiq.redact import SECRET_HEADER_NAMES

LOOPBACK_HOSTS = ("127.0.0.1", "localhost", "::1")
MAX_LABEL_CHARS = 80
MAX_URL_CHARS = 2000
MAX_HEADER_CHARS = 300
MAX_HEADERS = 60
CLIENT_TIMEOUT_SECONDS = 5.0
REDACTED = "<redacted>"
REDACTED_HEADERS = SECRET_HEADER_NAMES
MAX_REPLY_BODY_BYTES = 16_384
MAX_REDIRECT_CHARS = 2_000
MAX_CONTENT_TYPE_CHARS = 200
DEFAULT_CONTENT_TYPE = "text/plain; charset=utf-8"

_PORT_TEMPLATE = "{port}"
_CONTENT_TYPE = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9!#$&^_.+-]*/[A-Za-z0-9][A-Za-z0-9!#$&^_.+-]*"
    r"(?:\s*;\s*[A-Za-z0-9_-]+=[A-Za-z0-9_.+\"-]+)*$"
)

# Loopback listener endpoints that are running right now. The browser may reach
# its own run's callback listener through this exact host and port only.
_active_lock = threading.Lock()
_active_loopback: set[tuple[str, int]] = set()


def active_loopback_endpoints() -> set[tuple[str, int]]:
    """Host and port pairs of running loopback callback listeners."""
    with _active_lock:
        return set(_active_loopback)


def _register_loopback(host: str, port: int) -> None:
    with _active_lock:
        if host in ("127.0.0.1", "localhost"):
            _active_loopback.add(("127.0.0.1", port))
            _active_loopback.add(("localhost", port))
        elif host == "::1":
            _active_loopback.add(("::1", port))
            _active_loopback.add(("localhost", port))


def _unregister_loopback(port: int) -> None:
    with _active_lock:
        for key in [key for key in _active_loopback if key[1] == port]:
            _active_loopback.discard(key)


@dataclass(frozen=True)
class CallbackReply:
    """One HTTP answer the callback listener sends back."""

    status: int = 200
    content_type: str = DEFAULT_CONTENT_TYPE
    body: bytes = b"ok"
    location: str = ""


def validate_reply(
    *,
    status: Any = None,
    content_type: Any = "",
    body: Any = None,
    location: Any = "",
) -> CallbackReply:
    """Validate a callback reply. Defaults stay 200, text/plain and 'ok'."""
    if location is None:
        location = ""
    if not isinstance(location, str):
        raise HarnessError("reply location must be a string")
    if location:
        if len(location) > MAX_REDIRECT_CHARS:
            raise HarnessError(
                f"reply location must be at most {MAX_REDIRECT_CHARS} characters"
            )
        if any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch.isspace() for ch in location):
            raise HarnessError("reply location must not contain spaces or control characters")
        lowered = location.lower()
        if lowered.startswith(("http://", "https://")):
            try:
                parts = urlsplit(location)
                _ = parts.port
            except ValueError:
                raise HarnessError("reply location is not a valid URL") from None
            if not parts.hostname or "@" in parts.netloc:
                raise HarnessError("reply location must be an http(s) URL without credentials")
        elif not location.startswith("/"):
            raise HarnessError("reply location must be an http(s) URL or an absolute path")
    if content_type is None:
        content_type = ""
    if not isinstance(content_type, str):
        raise HarnessError("reply content_type must be a string")
    media_type = content_type.strip() or DEFAULT_CONTENT_TYPE
    if len(media_type) > MAX_CONTENT_TYPE_CHARS:
        raise HarnessError(
            f"reply content_type must be at most {MAX_CONTENT_TYPE_CHARS} characters"
        )
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in media_type) or not _CONTENT_TYPE.match(
        media_type
    ):
        raise HarnessError("reply content_type is not a valid media type")
    if status is None:
        status = 302 if location else 200
    if isinstance(status, bool) or not isinstance(status, int) or not 200 <= status <= 599:
        raise HarnessError("reply status must be a whole number from 200 to 599")
    if location and not 300 <= status <= 399:
        raise HarnessError("a redirect reply needs a 3xx status")
    if not location and 300 <= status <= 399:
        raise HarnessError("a 3xx reply status needs a redirect location")
    if body is None:
        data = b"" if location else b"ok"
    elif isinstance(body, bytes):
        data = body
    elif isinstance(body, str):
        data = body.encode("utf-8")
    else:
        raise HarnessError("reply body must be a string")
    if len(data) > MAX_REPLY_BODY_BYTES:
        raise HarnessError(f"reply body is larger than {MAX_REPLY_BODY_BYTES} bytes")
    return CallbackReply(status=status, content_type=media_type, body=data, location=location)


def resolve_reply(reply: Any) -> CallbackReply:
    """Turn a reply dict, CallbackReply or None into a validated CallbackReply."""
    if reply is None:
        return validate_reply()
    if isinstance(reply, CallbackReply):
        return validate_reply(
            status=reply.status,
            content_type=reply.content_type,
            body=reply.body,
            location=reply.location,
        )
    if isinstance(reply, dict):
        unknown = sorted(set(reply) - {"status", "content_type", "body", "location"})
        if unknown:
            raise HarnessError("unknown reply field(s): " + ", ".join(str(k) for k in unknown))
        return validate_reply(
            status=reply.get("status"),
            content_type=reply.get("content_type", ""),
            body=reply.get("body"),
            location=reply.get("location", ""),
        )
    raise HarnessError("reply must be an object with status, content_type, body or location")


# ---- helpers ---------------------------------------------------------------


def _utc_now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _checked_int(name: str, value: Any, low: int, high: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise HarnessError(f"{name} must be a whole number from {low} to {high}")
    return value


def _checked_public_url(raw: str) -> str:
    """Validate an advertised URL. Errors never echo it, since it may hold a password."""
    url = raw.strip().rstrip("/")
    if not url:
        return ""
    try:
        parts = urlsplit(url.replace(_PORT_TEMPLATE, "1"))
        _ = parts.port  # raises ValueError when the port is invalid
    except ValueError:
        raise HarnessError("public_url is not a valid URL") from None
    if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
        raise HarnessError("public_url must be an http or https URL with a hostname")
    if "@" in parts.netloc:
        raise HarnessError("public_url must not contain a username or password")
    if any(ch.isspace() or ch in "?#" for ch in url):
        raise HarnessError("public_url must not contain spaces, a query or a fragment")
    return url


def _advertised_url(bind_host: str, public_url: str, port: int) -> str:
    """The base URL probes should call once the listener is bound to ``port``."""
    if not public_url:
        host = "[::1]" if bind_host == "::1" else "127.0.0.1"
        return f"http://{host}:{port}"
    if _PORT_TEMPLATE in public_url:
        return public_url.replace(_PORT_TEMPLATE, str(port))
    explicit = urlsplit(public_url).port
    if explicit is not None and explicit != port:
        raise HarnessError(
            f"public_url uses port {explicit} but the listener is bound to port {port}. "
            "Set the same port, or write {port} in public_url"
        )
    return public_url


def _safe_headers(headers: Message) -> dict[str, str]:
    safe: dict[str, str] = {}
    for name, value in headers.items():
        key = name.lower()
        if key not in safe and len(safe) >= MAX_HEADERS:
            continue
        safe[key] = REDACTED if key in REDACTED_HEADERS else str(value)[:MAX_HEADER_CHARS]
    return safe


def _body_length(headers: Message, limit: int) -> int:
    """Bytes to read. 0 when the length is unknown, because reading could block."""
    if headers.get("Transfer-Encoding"):
        return 0
    try:
        declared = int(headers.get("Content-Length") or 0)
    except ValueError:
        return 0
    return max(0, min(declared, limit))


def _copy_callback(record: dict[str, Any]) -> dict[str, Any]:
    return {**record, "headers": dict(record["headers"])}


# ---- HTTP server -----------------------------------------------------------


class _OobServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, host: str, port: int, listener: OutOfBandListener) -> None:
        self.address_family = socket.AF_INET6 if ":" in host else socket.AF_INET
        self.listener = listener
        super().__init__((host, port), _OobHandler)

    def server_bind(self) -> None:
        # HTTPServer.server_bind does a reverse DNS lookup. Skip it: no outbound calls.
        TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address[:2]  # type: ignore[assignment]

    def handle_error(self, request: Any, client_address: Any) -> None:
        # A client that hangs up mid-response is normal here. Keep stderr quiet.
        return


class _OobHandler(BaseHTTPRequestHandler):
    server_version = "GotiqOob/1.0"
    timeout = CLIENT_TIMEOUT_SECONDS

    def log_message(self, format: str, *args: Any) -> None:
        return

    def _handle(self) -> None:
        try:
            token = self._capture()
        except Exception:
            self._respond_reply(validate_reply(status=500, body=b""))
        else:
            listener = cast(_OobServer, self.server).listener
            self._respond_reply(listener.reply_for(token))

    def _capture(self) -> str:
        listener = cast(_OobServer, self.server).listener
        parts = urlsplit(self.path)
        body = self._read_body(_body_length(self.headers, listener.max_body_bytes))
        return listener._record(
            method=self.command.upper(),
            path=unquote(parts.path),
            query=parts.query,
            remote=str(self.client_address[0]),
            headers=_safe_headers(self.headers),
            body=body.decode("utf-8", errors="replace"),
        )

    def _read_body(self, length: int) -> bytes:
        """Read up to ``length`` bytes, keeping what arrived if the client stalls."""
        data = b""
        try:
            while len(data) < length:
                chunk = self.rfile.read1(length - len(data))
                if not chunk:
                    break
                data += chunk
        except OSError:
            pass  # a partial body is still evidence of a callback
        return data

    def _respond_reply(self, reply: CallbackReply) -> None:
        data = b"" if reply.status in (204, 304) else reply.body
        self.send_response(reply.status)
        self.send_header("Content-Type", reply.content_type)
        if reply.location:
            self.send_header("Location", reply.location)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD" and data:
            self.wfile.write(data)

    do_GET = _handle
    do_POST = _handle
    do_PUT = _handle
    do_PATCH = _handle
    do_DELETE = _handle
    do_OPTIONS = _handle
    do_HEAD = _handle


# ---- listener --------------------------------------------------------------


class OutOfBandListener:
    """Record HTTP callbacks and tie them to the probe that caused them.

    Issued tokens and stored callbacks survive :meth:`stop`, so results can be
    read after the port is released.
    """

    def __init__(
        self,
        *,
        bind_host: str = "127.0.0.1",
        port: int = 0,
        public_url: str = "",
        max_callbacks: int = 500,
        max_body_bytes: int = 16_384,
        allow_network: bool = False,
        reply: dict[str, Any] | CallbackReply | None = None,
    ) -> None:
        self._requested_port = _checked_int("port", port, 0, 65_535)
        self.max_callbacks = _checked_int("max_callbacks", max_callbacks, 1, 10_000)
        self.max_body_bytes = _checked_int("max_body_bytes", max_body_bytes, 256, 1_000_000)
        self._default_reply = resolve_reply(reply)
        self._bind_host = bind_host.strip().lower()
        self._public_url = _checked_public_url(public_url)
        if self._bind_host not in LOOPBACK_HOSTS and not self._public_url:
            raise HarnessError(
                "binding a non-loopback address needs public_url so probes know where to call back"
            )
        if self._bind_host not in LOOPBACK_HOSTS and not allow_network:
            raise HarnessError(
                "binding a non-loopback address needs the --oob-network command-line flag "
                "(allow_network=True); by default the callback listener stays on loopback"
            )
        self._lifecycle = threading.Lock()  # serializes start and stop
        self._lock = threading.Lock()  # guards the fields below
        self._server: _OobServer | None = None
        self._thread: threading.Thread | None = None
        self._base_url = ""
        self._port = 0
        self._issued: dict[str, dict[str, str]] = {}
        self._token_replies: dict[str, CallbackReply] = {}
        self._callbacks: list[dict[str, Any]] = []
        self._dropped = 0

    # -- lifecycle -------------------------------------------------------

    def start(self) -> str:
        """Start listening and return the base URL. Does nothing if already running."""
        with self._lifecycle:
            if self._server is not None:
                return self._base_url
            host = "127.0.0.1" if self._bind_host == "localhost" else self._bind_host
            try:
                server = _OobServer(host, self._requested_port, self)
            except OSError as exc:
                raise HarnessError(
                    f"could not listen on {self._bind_host} port {self._requested_port}: {exc}"
                ) from exc
            port = int(server.server_address[1])
            try:
                base_url = _advertised_url(self._bind_host, self._public_url, port)
                thread = threading.Thread(
                    target=server.serve_forever,
                    kwargs={"poll_interval": 0.05},
                    name="gotiq-oob",
                    daemon=True,
                )
                thread.start()
            except BaseException:
                server.server_close()
                raise
            with self._lock:
                self._server, self._thread = server, thread
                self._base_url, self._port = base_url, port
            if host in ("127.0.0.1", "::1"):
                _register_loopback(host, port)
            return base_url

    def stop(self) -> None:
        """Stop listening and free the port. Safe to call at any time."""
        with self._lifecycle:
            with self._lock:
                server, thread = self._server, self._thread
                port = self._port
                self._server = self._thread = None
                self._base_url, self._port = "", 0
            if port:
                _unregister_loopback(port)
            if server is None or thread is None:
                return
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)

    def __enter__(self) -> OutOfBandListener:
        self.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self.stop()

    @property
    def running(self) -> bool:
        return self._server is not None

    @property
    def base_url(self) -> str:
        return self._base_url

    @property
    def port(self) -> int:
        return self._port

    @property
    def bind_host(self) -> str:
        return self._bind_host

    # -- tokens ----------------------------------------------------------

    def new_token(self) -> str:
        return secrets.token_urlsafe(12)

    def set_reply(self, reply: dict[str, Any] | CallbackReply | None = None) -> CallbackReply:
        """Replace the default reply for later callbacks."""
        validated = resolve_reply(reply)
        with self._lock:
            self._default_reply = validated
        return validated

    def reply_for(self, token: str) -> CallbackReply:
        """Reply for one callback: its token route if set, otherwise the default."""
        with self._lock:
            return self._token_replies.get(token, self._default_reply)

    def new_url(
        self,
        label: str = "",
        *,
        reply: dict[str, Any] | CallbackReply | None = None,
    ) -> str:
        """Issue a fresh callback URL. ``label`` says which probe it belongs to.

        ``reply`` overrides the listener's default answer for this token only.
        """
        chosen = resolve_reply(reply) if reply is not None else None
        token = self.new_token()
        with self._lock:
            if not self._base_url:
                raise HarnessError("the callback listener is not running. Start it first")
            url = f"{self._base_url}/oob/{token}"
            self._issued[token] = {
                "token": token,
                "label": label[:MAX_LABEL_CHARS],
                "url": url,
                "ts": _utc_now(),
            }
            if chosen is not None:
                self._token_replies[token] = chosen
        return url

    def issued_tokens(self) -> list[dict[str, str]]:
        with self._lock:
            return [dict(item) for item in self._issued.values()]

    def match_token(self, text: str) -> str:
        """Longest issued token found in ``text``, or ""."""
        with self._lock:
            return max((token for token in self._issued if token in text), key=len, default="")

    def forget_tokens(self) -> int:
        with self._lock:
            count = len(self._issued)
            self._issued.clear()
            self._token_replies.clear()
        return count

    # -- callbacks -------------------------------------------------------

    def _record(
        self,
        *,
        method: str,
        path: str,
        query: str,
        remote: str,
        headers: dict[str, str],
        body: str,
    ) -> str:
        # Match before clipping, so a token late in a long URL still counts.
        token = self.match_token("\n".join((path, query, body)))
        with self._lock:
            token_count = sum(1 for item in self._callbacks if item.get("token"))
            junk_count = len(self._callbacks) - token_count
            if token and token_count >= self.max_callbacks:
                self._dropped += 1
                return token
            if not token and junk_count >= self.max_callbacks:
                self._dropped += 1
                return token
            self._callbacks.append(
                {
                    "id": len(self._callbacks) + 1,
                    "ts": _utc_now(),
                    "method": method,
                    "path": path[:MAX_URL_CHARS],
                    "query": query[:MAX_URL_CHARS],
                    "token": token,
                    "remote": remote,
                    "headers": headers,
                    "body": body,
                }
            )
        return token

    def poll(self, since_id: int = 0, token: str = "") -> list[dict[str, Any]]:
        """Stored callbacks newer than ``since_id``, oldest first."""
        if isinstance(since_id, bool) or not isinstance(since_id, int) or since_id < 0:
            raise HarnessError("since_id must be a whole number, 0 or higher")
        with self._lock:
            # Ids run 1, 2, 3 with no gaps, so an id is also a list offset.
            return [
                _copy_callback(record)
                for record in self._callbacks[since_id:]
                if not token
                or record["token"] == token
                or any(token in record[key] for key in ("path", "query", "body"))
            ]

    def stats(self) -> dict[str, Any]:
        with self._lock:
            return {
                "running": self._server is not None,
                "base_url": self._base_url,
                "bind_host": self._bind_host,
                "port": self._port,
                "issued": len(self._issued),
                "callbacks": len(self._callbacks),
                "dropped": self._dropped,
            }
