"""Relay TCP connections between the sandbox container and the Kaiken process.

The sandbox container has no network. This file runs on both ends of one
`docker exec -i` pipe instead: the container end listens on loopback addresses
that stand in for in-scope hosts, and the Kaiken end opens the real connection
after checking recorded scope. The container end is never trusted. It can only
ask for a connection, and the Kaiken end decides.

The container end is passed to `python3 -c` as text, so this file must stay
stdlib only, must not import kaiken and must run on Python 3.8 or later.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import struct
import sys
import threading

HEADER = struct.Struct(">cII")  # kind, connection id, payload length
CREDIT_SIZE = struct.Struct(">I")
MAX_PAYLOAD = 65_536
# Bytes one side may send on a connection before the other side has written them
# out. It bounds memory and stops one stalled connection from blocking the rest.
WINDOW = 262_144

READY = b"H"  # container: listeners are up, payload lists the ones that failed
OPEN = b"O"  # container: please connect, payload is {"host", "port"}
OPENED = b"K"
FAILED = b"X"
DATA = b"D"
CREDIT = b"W"
EOF = b"F"
RESET = b"R"
KINDS = frozenset((READY, OPEN, OPENED, FAILED, DATA, CREDIT, EOF, RESET))


class ProtocolError(Exception):
    """The other end sent something that is not a valid frame."""


class Connection:
    """One relayed TCP connection."""

    def __init__(self, relay, cid):
        self.relay = relay
        self.cid = cid
        self.inbox: asyncio.Queue = asyncio.Queue()  # (frame kind, payload) pairs
        self.unwritten = 0
        self.credit = WINDOW
        self.credit_ready = asyncio.Event()
        self.bytes_in = 0
        self.bytes_out = 0

    def receive(self, payload):
        self.unwritten += len(payload)
        if self.unwritten > WINDOW:
            raise ProtocolError("peer sent more than its window")
        self.inbox.put_nowait((DATA, payload))

    def add_credit(self, payload):
        if len(payload) != CREDIT_SIZE.size:
            raise ProtocolError("bad credit frame")
        self.credit = min(WINDOW, self.credit + CREDIT_SIZE.unpack(payload)[0])
        self.credit_ready.set()

    async def _send_side(self, reader):
        while True:
            while self.credit <= 0:
                self.credit_ready.clear()
                await self.credit_ready.wait()
            data = await reader.read(min(self.credit, MAX_PAYLOAD))
            if not data:
                self.relay.send(EOF, self.cid)
                return
            self.credit -= len(data)
            self.bytes_in += len(data)
            self.relay.send(DATA, self.cid, data)

    async def _receive_side(self, writer):
        while True:
            kind, data = await self.inbox.get()
            if kind == EOF:
                if writer.can_write_eof():
                    writer.write_eof()
                return
            if kind != DATA:
                raise ConnectionResetError
            writer.write(data)
            await writer.drain()
            self.unwritten -= len(data)
            self.bytes_out += len(data)
            self.relay.send(CREDIT, self.cid, CREDIT_SIZE.pack(len(data)))

    async def pump(self, reader, writer):
        """Copy both directions until both are finished or either one breaks."""
        sides = [
            asyncio.ensure_future(self._send_side(reader)),
            asyncio.ensure_future(self._receive_side(writer)),
        ]
        try:
            done, _ = await asyncio.wait(sides, return_when=asyncio.FIRST_EXCEPTION)
            if any(side.exception() is not None for side in done):
                self.relay.send(RESET, self.cid)
        finally:
            for side in sides:
                side.cancel()
            await asyncio.gather(*sides, return_exceptions=True)
            self.relay.connections.pop(self.cid, None)
            with contextlib.suppress(Exception):
                writer.close()


class Relay:
    """Frames over one byte pipe. Subclasses decide what to do with OPEN and READY."""

    def __init__(self, loop, read, write):
        self.loop = loop
        self._read = read
        self._write = write
        self.connections = {}
        self.closed = asyncio.Event()

    def start(self):
        threading.Thread(target=self._read_frames, daemon=True).start()

    def send(self, kind, cid, payload=b""):
        if self.closed.is_set():
            return
        try:
            self._write(HEADER.pack(kind, cid, len(payload)) + payload)
        except (OSError, ValueError):
            self.closed.set()

    def _read_exact(self, size):
        chunks = []
        while size:
            chunk = self._read(size)
            if not chunk:
                raise EOFError
            chunks.append(chunk)
            size -= len(chunk)
        return b"".join(chunks)

    def _read_frames(self):
        # Runs in its own thread and never waits on a connection, so the pipe is
        # always drained and the two ends cannot block each other.
        with contextlib.suppress(EOFError, OSError, ValueError, ProtocolError, RuntimeError):
            while True:
                kind, cid, size = HEADER.unpack(self._read_exact(HEADER.size))
                if kind not in KINDS or size > MAX_PAYLOAD:
                    raise ProtocolError("bad frame header")
                self.loop.call_soon_threadsafe(self._dispatch, kind, cid, self._read_exact(size))
        with contextlib.suppress(RuntimeError):
            self.loop.call_soon_threadsafe(self.closed.set)

    def _dispatch(self, kind, cid, payload):
        try:
            if kind in (READY, OPEN):
                self.on_control(kind, cid, payload)
                return
            connection = self.connections.get(cid)
            if connection is None:
                return  # A late frame for a connection that already ended.
            if kind == DATA:
                connection.receive(payload)
            elif kind == CREDIT:
                connection.add_credit(payload)
            else:
                connection.inbox.put_nowait((kind, payload))
        except ProtocolError:
            self.closed.set()

    def on_control(self, kind, cid, payload):
        raise ProtocolError("unexpected control frame")


class ContainerRelay(Relay):
    """The untrusted end: accepts local connections and asks for the real ones."""

    def __init__(self, loop, read, write):
        super().__init__(loop, read, write)
        self._last_cid = 0

    async def listen(self, routes):
        """Listen for every route. A route is [bind address, host, port]."""
        failures = []
        for bind, host, port in routes:
            try:
                await asyncio.start_server(self._accept(host, port), bind, port)
            except OSError as exc:
                failures.append("%s:%s (%s)" % (host, port, exc.strerror or exc))  # noqa: UP031
        self.send(READY, 0, json.dumps(failures).encode("utf-8")[:MAX_PAYLOAD])

    def _accept(self, host, port):
        async def handle(reader, writer):
            self._last_cid += 1
            connection = Connection(self, self._last_cid)
            self.connections[connection.cid] = connection
            request = json.dumps({"host": host, "port": port}).encode("utf-8")
            self.send(OPEN, connection.cid, request)
            answer, _ = await connection.inbox.get()
            if answer != OPENED:
                self.connections.pop(connection.cid, None)
                writer.close()
                return
            await connection.pump(reader, writer)

        return handle


async def _container_main(routes):
    stdin = open(sys.stdin.fileno(), "rb", buffering=0, closefd=False)  # noqa: SIM115
    relay = ContainerRelay(asyncio.get_running_loop(), stdin.read, _pipe_writer(sys.stdout.buffer))
    relay.start()
    await relay.listen(routes)
    await relay.closed.wait()


def _pipe_writer(stream):
    def write(data):
        stream.write(data)
        stream.flush()

    return write


if __name__ == "__main__":
    asyncio.run(_container_main(json.loads(sys.argv[1])))
