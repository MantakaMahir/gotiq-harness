"""Scope-enforced network access for the Docker sandbox and the browser.

Neither the sandbox nor the browser opens its own connections. The sandbox
container has no network and reaches in-scope hosts through a relay. Chromium
sends everything, including redirects, service workers and WebSockets, through
a local proxy. Both ask the same ScopePolicy here, in the Kaiken process, before
a connection is opened.
"""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import json
import subprocess
import tempfile
import threading
from collections.abc import Callable, Coroutine
from dataclasses import asdict, dataclass
from importlib import resources
from typing import Any, Protocol
from urllib.parse import parse_qs, urlsplit

from kaiken import _relay
from kaiken.errors import HarnessError
from kaiken.scope import METHOD_OVERRIDE_HEADERS

LOOPBACK_NAMES = ("localhost", "127.0.0.1", "0.0.0.0", "::1")
CONNECT_TIMEOUT = 10.0
START_TIMEOUT = 20.0
MAX_CONNECTIONS = 256
MAX_PROXY_HEAD = 65_536
MAX_LOGGED_HOSTS = 200
MAX_SNIFF_BYTES = 8192


class Policy(Protocol):
    def endpoints(self) -> list[tuple[str, int]]: ...
    def allows_endpoint(self, host: str, port: int) -> bool: ...
    def allows_url(self, url: str) -> bool: ...
    def allows_method(self, method: str) -> bool: ...


# ---- records ---------------------------------------------------------------


@dataclass
class HostTraffic:
    host: str
    port: int
    allowed: int = 0
    blocked: int = 0
    failed: int = 0
    bytes_sent: int = 0
    bytes_received: int = 0


class TrafficLog:
    """Connection counts per host and port. Never holds request contents."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._hosts: dict[tuple[str, int], HostTraffic] = {}

    def add(self, host: str, port: int, **counts: int) -> None:
        with self._lock:
            entry = self._hosts.get((host, port))
            if entry is None:
                if len(self._hosts) >= MAX_LOGGED_HOSTS:
                    return
                entry = self._hosts[(host, port)] = HostTraffic(host, port)
            for name, count in counts.items():
                setattr(entry, name, getattr(entry, name) + count)

    def snapshot(self) -> list[dict[str, Any]]:
        with self._lock:
            return [asdict(entry) for entry in self._hosts.values()]

    def blocked_hosts(self) -> list[str]:
        with self._lock:
            return [f"{e.host}:{e.port}" for e in self._hosts.values() if e.blocked]


# ---- background event loop --------------------------------------------------


class _LoopThread:
    """One asyncio loop in a daemon thread, driven from ordinary blocking code."""

    def __init__(self, name: str) -> None:
        self.loop = asyncio.new_event_loop()
        self._thread = threading.Thread(target=self.loop.run_forever, name=name, daemon=True)
        self._thread.start()

    def call(self, work: Coroutine[Any, Any, Any], timeout: float) -> Any:
        return asyncio.run_coroutine_threadsafe(work, self.loop).result(timeout)

    def stop(self) -> None:
        async def cancel_all() -> None:
            tasks = [t for t in asyncio.all_tasks() if t is not asyncio.current_task()]
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)

        with contextlib.suppress(Exception):
            self.call(cancel_all(), 5)
        self.loop.call_soon_threadsafe(self.loop.stop)
        self._thread.join(timeout=5)
        if not self._thread.is_alive():
            self.loop.close()


async def _dial(host: str, port: int) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    address = "127.0.0.1" if host == "0.0.0.0" else host
    return await asyncio.wait_for(asyncio.open_connection(address, port), CONNECT_TIMEOUT)


# ---- sandbox ---------------------------------------------------------------


@dataclass(frozen=True)
class RoutePlan:
    """How in-scope hosts appear inside a container that has only loopback."""

    routes: list[tuple[str, str, int]]  # (bind address, host, port)
    hosts: dict[str, str]  # extra /etc/hosts entries: name -> loopback address
    aliases: list[str]  # IP literal targets to add to the loopback interface


def plan_routes(endpoints: list[tuple[str, int]]) -> RoutePlan:
    hosts: dict[str, str] = {}
    aliases: list[str] = []
    routes: dict[tuple[str, int], str] = {}
    for host, port in endpoints:
        if host in LOOPBACK_NAMES:
            bind = "::1" if host == "::1" else "127.0.0.1"
        else:
            try:
                literal = ipaddress.ip_address(host)
            except ValueError:
                index = len(hosts)
                bind = hosts.setdefault(host, f"127.77.{index // 250}.{index % 250 + 1}")
            else:
                bind = str(literal)
                if not literal.is_loopback and bind not in aliases:
                    aliases.append(bind)
        routes.setdefault((bind, port), host)
    return RoutePlan([(bind, host, port) for (bind, port), host in routes.items()], hosts, aliases)


def relay_command(python: list[str], plan: RoutePlan) -> list[str]:
    """Command that runs the container end of the relay."""
    source = (resources.files("kaiken") / "_relay.py").read_text(encoding="utf-8")
    return [*python, "-c", source, json.dumps(plan.routes)]


class _Sniffer:
    """Reads the first request and response head bytes the relay forwards.

    Only what is visible on the wire is recorded: method, URL, headers and
    status for plain HTTP; host and port for TLS or other TCP traffic. Bodies
    are never buffered past the header block and never stored.
    """

    def __init__(self, host: str, port: int) -> None:
        self.host = host
        self.port = port
        self.request = bytearray()
        self.response = bytearray()
        self.request_done = False
        self.response_done = False

    def add_request(self, data: bytes) -> None:
        if self.request_done or not data:
            return
        room = MAX_SNIFF_BYTES - len(self.request)
        if room > 0:
            self.request.extend(data[:room])
        if b"\r\n\r\n" in self.request or len(self.request) >= MAX_SNIFF_BYTES:
            self.request_done = True

    def add_response(self, data: bytes) -> None:
        if self.response_done or not data:
            return
        room = MAX_SNIFF_BYTES - len(self.response)
        if room > 0:
            self.response.extend(data[:room])
        if b"\r\n" in self.response or len(self.response) >= MAX_SNIFF_BYTES:
            self.response_done = True

    def _hostport(self) -> str:
        default = 443 if self.port == 443 else 80
        return self.host if self.port == default else f"{self.host}:{self.port}"

    def _response_status(self) -> int | None:
        if not self.response:
            return None
        line = bytes(self.response).split(b"\n", 1)[0].strip()
        parts = line.split()
        if len(parts) >= 2 and parts[0].startswith(b"HTTP/") and parts[1].isdigit():
            return int(parts[1])
        return None

    def record(self) -> dict[str, Any] | None:
        raw = bytes(self.request)
        if not raw:
            return None
        hostport = self._hostport()
        if len(raw) >= 3 and raw[0] == 0x16 and raw[1] == 0x03:
            return {
                "host": self.host,
                "port": self.port,
                "tls": True,
                "method": "TLS",
                "url": f"https://{hostport}/",
                "headers": {},
                "status": None,
                "visibility": "host_only",
            }
        text = raw.decode("latin-1")
        lines = text.split("\r\n") if "\r\n" in text else text.split("\n")
        first = lines[0].strip()
        parts = first.split(" ", 2)
        target = parts[1] if len(parts) >= 2 else ""
        if (
            len(parts) < 2
            or not parts[0]
            or not parts[0].replace("-", "").isalpha()
            or not (target.startswith("/") or target.startswith(("http://", "https://")))
        ):
            return {
                "host": self.host,
                "port": self.port,
                "tls": False,
                "method": "TCP",
                "url": f"tcp://{hostport}/",
                "headers": {},
                "status": None,
                "visibility": "host_only",
            }
        method = parts[0].upper()
        headers: dict[str, str] = {}
        for line in lines[1:]:
            if not line:
                break
            name, sep, value = line.partition(":")
            if sep and name.strip() and len(headers) < 50:
                headers[name.strip()[:120]] = value.strip()[:4096]
        host_header = next((v for k, v in headers.items() if k.lower() == "host"), "")
        if target.startswith(("http://", "https://")):
            url = target
        else:
            url = f"http://{host_header or hostport}{target if target.startswith('/') else '/' + target}"
        return {
            "host": self.host,
            "port": self.port,
            "tls": False,
            "method": method[:20],
            "url": url,
            "headers": headers,
            "status": self._response_status(),
            "visibility": "partial",
        }


class _SniffWriter:
    """Writer wrapper that watches bytes sent to the upstream target."""

    def __init__(self, writer: Any, sniffer: _Sniffer) -> None:
        self._writer = writer
        self._sniffer = sniffer

    def write(self, data: bytes) -> Any:
        self._sniffer.add_request(data)
        return self._writer.write(data)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._writer, name)


class _SniffReader:
    """Reader wrapper that watches the first bytes returned by the target."""

    def __init__(self, reader: Any, sniffer: _Sniffer) -> None:
        self._reader = reader
        self._sniffer = sniffer

    async def read(self, size: int = -1) -> bytes:
        data = await self._reader.read(size)
        if data:
            self._sniffer.add_response(data)
        return data

    def __getattr__(self, name: str) -> Any:
        return getattr(self._reader, name)


class _KaikenRelay(_relay.Relay):
    """The trusted end: checks scope, then opens the real connection."""

    def __init__(
        self,
        loop: Any,
        read: Any,
        write: Any,
        policy: Policy,
        log: TrafficLog,
        on_traffic: Callable[[dict[str, Any]], object] | None = None,
    ) -> None:
        super().__init__(loop, read, write)
        self.policy = policy
        self.log = log
        self.on_traffic = on_traffic
        self.ready: asyncio.Future[list[str]] = loop.create_future()
        self._tasks: set[asyncio.Task[None]] = set()

    def on_control(self, kind: bytes, cid: int, payload: bytes) -> None:
        if kind == _relay.READY:
            if not self.ready.done():
                self.ready.set_result(_ready_failures(payload))
            return
        if cid in self.connections or len(self.connections) >= MAX_CONNECTIONS:
            self.send(_relay.FAILED, cid)
            return
        connection = _relay.Connection(self, cid)
        self.connections[cid] = connection
        task = asyncio.ensure_future(self._serve(connection, payload))
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    async def _serve(self, connection: Any, payload: bytes) -> None:
        opened = await self._open(payload)
        if opened is None:
            self.connections.pop(connection.cid, None)
            self.send(_relay.FAILED, connection.cid)
            return
        host, port, reader, writer = opened
        self.send(_relay.OPENED, connection.cid)
        sniffer = _Sniffer(host, port) if self.on_traffic is not None else None
        pump_reader: Any = _SniffReader(reader, sniffer) if sniffer is not None else reader
        pump_writer: Any = _SniffWriter(writer, sniffer) if sniffer is not None else writer
        watcher = asyncio.ensure_future(self._watch(connection, host, port))
        try:
            await connection.pump(pump_reader, pump_writer)
        finally:
            watcher.cancel()
            await asyncio.gather(watcher, return_exceptions=True)
            self.log.add(
                host,
                port,
                bytes_sent=connection.bytes_out,
                bytes_received=connection.bytes_in,
            )
            if sniffer is not None and self.on_traffic is not None:
                record = sniffer.record()
                if record is not None:
                    with contextlib.suppress(Exception):
                        self.on_traffic(record)

    async def _watch(self, connection: Any, host: str, port: int) -> None:
        """Close an open connection once scope no longer allows it."""
        interval = float(getattr(self.policy, "REFRESH_SECONDS", 1.0) or 1.0)
        while True:
            await asyncio.sleep(interval)
            try:
                allowed = bool(self.policy.allows_endpoint(host, port))
            except (HarnessError, OSError):
                allowed = False
            if not allowed:
                self.send(_relay.RESET, connection.cid)
                connection.inbox.put_nowait((_relay.RESET, b""))
                return

    async def _open(self, payload: bytes) -> tuple[str, int, Any, Any] | None:
        try:
            request = json.loads(payload)
            host, port = request["host"], request["port"]
        except (ValueError, KeyError, TypeError):
            return None
        if not isinstance(host, str) or not isinstance(port, int) or len(host) > 255:
            return None
        try:
            allowed = self.policy.allows_endpoint(host, port)
        except (HarnessError, OSError):
            allowed = False
        if not allowed:
            self.log.add(host, port, blocked=1)
            return None
        consume = getattr(self.policy, "consume", None)
        if callable(consume):
            try:
                reserved = bool(consume())
            except (HarnessError, OSError):
                reserved = False
            if not reserved:
                self.log.add(host, port, blocked=1)
                return None
        try:
            reader, writer = await _dial(host, port)
        except (TimeoutError, OSError):
            self.log.add(host, port, failed=1)
            return None
        self.log.add(host, port, allowed=1)
        return host, port, reader, writer


def _ready_failures(payload: bytes) -> list[str]:
    try:
        items = json.loads(payload)
    except ValueError:
        return []
    return [str(item)[:300] for item in items] if isinstance(items, list) else []


class SandboxEgress:
    """Runs the relay for one sandbox. When it stops, the sandbox has no network."""

    def __init__(
        self,
        command: list[str],
        policy: Policy,
        log: TrafficLog | None = None,
        on_traffic: Callable[[dict[str, Any]], object] | None = None,
    ) -> None:
        self.command = command
        self.policy = policy
        self.log = log or TrafficLog()
        self.on_traffic = on_traffic
        self.unreachable: list[str] = []
        self._process: subprocess.Popen[bytes] | None = None
        self._thread: _LoopThread | None = None
        self._relay: _KaikenRelay | None = None

    @property
    def running(self) -> bool:
        return (
            self._process is not None
            and self._process.poll() is None
            and self._relay is not None
            and not self._relay.closed.is_set()
        )

    def start(self) -> None:
        with tempfile.TemporaryFile() as errors:
            try:
                process = subprocess.Popen(
                    self.command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=errors
                )
            except OSError as exc:
                raise HarnessError(f"could not start the sandbox network relay: {exc}") from None
            self._process = process
            self._thread = _LoopThread("kaiken-egress")
            try:
                self.unreachable = self._thread.call(self._connect(process), START_TIMEOUT)
            except Exception:
                self.close()
                errors.seek(0)
                detail = errors.read()[-600:].decode("utf-8", errors="replace").strip()
                raise HarnessError(
                    "could not start the sandbox network relay. The sandbox image needs python3. "
                    + (detail or "The relay did not answer in time.")
                ) from None

    async def _connect(self, process: subprocess.Popen[bytes]) -> list[str]:
        assert process.stdin is not None and process.stdout is not None
        stdin, stdout = process.stdin, process.stdout

        def write(data: bytes) -> None:
            stdin.write(data)
            stdin.flush()

        relay = _KaikenRelay(
            asyncio.get_running_loop(),
            stdout.raw.read,  # type: ignore[attr-defined]
            write,
            self.policy,
            self.log,
            on_traffic=self.on_traffic,
        )
        self._relay = relay
        relay.start()
        stopped = asyncio.ensure_future(relay.closed.wait())
        waiting: set[asyncio.Future[Any]] = {relay.ready, stopped}
        await asyncio.wait(waiting, return_when=asyncio.FIRST_COMPLETED)
        stopped.cancel()
        if not relay.ready.done():
            raise ConnectionError("relay stopped")
        return relay.ready.result()

    def close(self) -> None:
        process, self._process = self._process, None
        if process is not None:
            with contextlib.suppress(OSError):
                process.kill()
            with contextlib.suppress(subprocess.TimeoutExpired):
                process.wait(timeout=5)
        thread, self._thread = self._thread, None
        if thread is not None:
            thread.stop()
        if process is not None:
            for pipe in (process.stdin, process.stdout):
                if pipe is not None:
                    with contextlib.suppress(OSError):
                        pipe.close()


# ---- browser ---------------------------------------------------------------


class ScopeProxy:
    """HTTP proxy on loopback that only reaches recorded scope.

    Plain HTTP requests are checked by full URL. HTTPS and WebSocket traffic
    arrives as CONNECT, so the proxy sees the host and port, not the path.
    """

    def __init__(self, policy: Policy, on_block: Callable[[str], None] | None = None) -> None:
        self.policy = policy
        self.on_block = on_block
        self.log = TrafficLog()
        self.url = ""
        self._thread: _LoopThread | None = None

    def start(self) -> str:
        self._thread = _LoopThread("kaiken-scope-proxy")
        server = self._thread.call(asyncio.start_server(self._handle, "127.0.0.1", 0), 10)
        self.url = f"http://127.0.0.1:{server.sockets[0].getsockname()[1]}"
        return self.url

    def close(self) -> None:
        thread, self._thread = self._thread, None
        if thread is not None:
            thread.stop()

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        upstream: asyncio.StreamWriter | None = None
        try:
            head = await _read_head(reader)
            method, target, headers = _parse_head(head)
            host, port, allowed = self._decide(method, target, headers)
            if not allowed:
                self.log.add(host, port, blocked=1)
                reason = "outside recorded scope or not approved"
                refusal = getattr(self.policy, "last_refusal", "")
                if isinstance(refusal, str) and refusal.startswith("refused by rules"):
                    reason = refusal
                if self.on_block is not None:
                    where = f"connection to {host}:{port}" if method == "CONNECT" else target
                    self.on_block(f"{where} ({reason})")
                await _refuse(reader, writer, "403 Forbidden", reason)
                return
            try:
                up_reader, upstream = await _dial(host, port)
            except (TimeoutError, OSError):
                self.log.add(host, port, failed=1)
                await _refuse(reader, writer, "502 Bad Gateway", "the target did not answer")
                return
            self.log.add(host, port, allowed=1)
            if method == "CONNECT":
                writer.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
                await writer.drain()
                interval = float(getattr(self.policy, "REFRESH_SECONDS", 1.0) or 1.0)
                await _splice(
                    reader,
                    writer,
                    up_reader,
                    upstream,
                    watch=lambda: self._ask(self.policy.allows_endpoint, host, port),
                    interval=interval,
                )
            else:
                await _forward_once(method, target, headers, reader, writer, up_reader, upstream)
        except (ValueError, OSError, asyncio.IncompleteReadError, asyncio.LimitOverrunError):
            pass
        finally:
            for side in (upstream, writer):
                if side is not None:
                    with contextlib.suppress(Exception):
                        side.close()

    def _decide(
        self, method: str, target: str, headers: list[tuple[str, str]] | None = None
    ) -> tuple[str, int, bool]:
        if method == "CONNECT":
            host, _, raw_port = target.rpartition(":")
            host, port = host.strip("[]").lower(), int(raw_port)
            return host, port, self._ask(self.policy.allows_endpoint, host, port)
        parts = urlsplit(target)
        host, port = (parts.hostname or "").lower(), parts.port or 80
        allowed = parts.scheme.lower() == "http" and self._ask(self.policy.allows_url, target)
        if not allowed:
            return host, port, False
        header_map = {str(name): value for name, value in (headers or []) if isinstance(name, str)}
        blocker = getattr(self.policy, "path_override_blocked", None)
        if callable(blocker) and self._ask(blocker, header_map):
            return host, port, False
        override = any(str(name).lower() in METHOD_OVERRIDE_HEADERS for name in header_map) or any(
            str(key).lower() == "_method" for key in parse_qs(parts.query, keep_blank_values=True)
        )
        if override and not self._ask(self.policy.allows_method, "DELETE"):
            return host, port, False
        return host, port, self._ask(self.policy.allows_method, method)

    @staticmethod
    def _ask(check: Any, *args: Any) -> bool:
        try:
            return bool(check(*args))
        except (HarnessError, OSError):
            return False


async def _read_head(reader: asyncio.StreamReader) -> bytes:
    head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 60)
    if len(head) > MAX_PROXY_HEAD:
        raise ValueError("request head is too large")
    return head


def _parse_head(head: bytes) -> tuple[str, str, list[tuple[str, str]]]:
    lines = head.decode("latin-1").split("\r\n")
    method, target, _version = lines[0].split(" ", 2)
    headers = []
    for line in lines[1:]:
        name, sep, value = line.partition(":")
        if sep:
            headers.append((name.strip(), value.strip()))
    return method.upper(), target, headers


async def _refuse(
    reader: asyncio.StreamReader, writer: asyncio.StreamWriter, status: str, reason: str
) -> None:
    body = f"Kaiken blocked this request: {reason}.\n".encode()
    writer.write(
        f"HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {len(body)}\r\n"
        "Connection: close\r\n\r\n".encode("latin-1")
        + body
    )
    await writer.drain()
    # Closing with an unread request body resets the connection, and the client
    # could lose this answer. Read the rest first, for a moment.
    with contextlib.suppress(OSError):
        writer.write_eof()

    async def discard() -> None:
        while await reader.read(65_536):
            pass

    with contextlib.suppress(TimeoutError, OSError):
        await asyncio.wait_for(discard(), 1)


async def _copy(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    while data := await reader.read(65_536):
        writer.write(data)
        await writer.drain()
    if writer.can_write_eof():
        with contextlib.suppress(OSError):
            writer.write_eof()


async def _watch_allowed(check: Callable[[], bool], interval: float) -> None:
    while True:
        await asyncio.sleep(interval)
        if not check():
            raise ConnectionResetError("no longer in recorded scope")


async def _splice(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    up_reader: asyncio.StreamReader,
    up_writer: asyncio.StreamWriter,
    *,
    watch: Callable[[], bool] | None = None,
    interval: float = 1.0,
) -> None:
    sides = [
        asyncio.ensure_future(_copy(reader, up_writer)),
        asyncio.ensure_future(_copy(up_reader, writer)),
    ]
    if watch is not None:
        sides.append(asyncio.ensure_future(_watch_allowed(watch, max(0.05, interval))))
    try:
        await asyncio.wait(sides, return_when=asyncio.FIRST_EXCEPTION)
    finally:
        for side in sides:
            side.cancel()
        await asyncio.gather(*sides, return_exceptions=True)


_CONNECTION_HEADERS = {"connection", "proxy-connection", "keep-alive", "proxy-authorization"}


async def _forward_once(
    method: str,
    target: str,
    headers: list[tuple[str, str]],
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    up_reader: asyncio.StreamReader,
    up_writer: asyncio.StreamWriter,
) -> None:
    """Forward exactly one request and its response.

    The connection is never reused. A second request on it could name another
    host or path, and it would not have been checked.
    """
    parts = urlsplit(target)
    path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
    kept = [(n, v) for n, v in headers if n.lower() not in _CONNECTION_HEADERS]
    lines = [f"{method} {path} HTTP/1.1", *(f"{n}: {v}" for n, v in kept), "Connection: close"]
    up_writer.write(("\r\n".join(lines) + "\r\n\r\n").encode("latin-1"))
    length = next((v for n, v in kept if n.lower() == "content-length"), "0")
    if any(n.lower() == "transfer-encoding" for n, _ in kept):
        raise ValueError("chunked request bodies are not forwarded")
    remaining = int(length)
    while remaining > 0:
        chunk = await reader.read(min(remaining, 65_536))
        if not chunk:
            return
        remaining -= len(chunk)
        up_writer.write(chunk)
        await up_writer.drain()
    head = await up_reader.readuntil(b"\r\n\r\n")
    status, *rest = head.decode("latin-1").split("\r\n")
    answer = [h for h in rest if h and h.partition(":")[0].lower() not in _CONNECTION_HEADERS]
    writer.write(
        ("\r\n".join([status, *answer, "Connection: close"]) + "\r\n\r\n").encode("latin-1")
    )
    await _copy(up_reader, writer)
