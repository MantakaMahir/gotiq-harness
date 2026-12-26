"""Scope-enforced egress: the sandbox relay and the browser proxy over real sockets."""

from __future__ import annotations

import http.client
import json
import os
import re
import socket
import struct
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import pytest

from kaiken import _relay, egress
from kaiken.errors import HarnessError
from kaiken.scope import ScopePolicy, scope_endpoints
from kaiken.service import Harness


class Policy:
    """In-memory policy with the same methods as ScopePolicy."""

    def __init__(self, endpoints=(), urls=(), writes=False):
        self.allowed = list(endpoints)
        self.urls = tuple(urls)
        self.writes = writes

    def endpoints(self):
        return list(self.allowed)

    def allows_endpoint(self, host, port):
        return (host, port) in self.allowed

    def allows_url(self, url):
        return url.startswith(self.urls) if self.urls else False

    def allows_method(self, method):
        return self.writes or method in ("GET", "HEAD", "OPTIONS")


class TcpServer:
    """Runs one handler per connection on a loopback port."""

    def __init__(self, handler):
        self.sock = socket.create_server(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.hits = 0
        self.handler = handler
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            self.hits += 1
            threading.Thread(target=self._run, args=(conn,), daemon=True).start()

    def _run(self, conn):
        with conn:
            self.handler(conn)

    def close(self):
        self.sock.close()


def _echo(conn):
    while data := conn.recv(65_536):
        conn.sendall(data)


@pytest.fixture
def echo():
    server = TcpServer(_echo)
    yield server
    server.close()


def _free_port():
    with socket.create_server(("127.0.0.1", 0)) as sock:
        return sock.getsockname()[1]


@pytest.fixture
def relay():
    """Start the container end as a local process, exactly as `docker exec` runs it.

    Hosts are reached through a different local port, because both ends share
    this machine's loopback interface in the test.
    """
    running = []

    def start(policy, routes):
        plan = egress.RoutePlan([("127.0.0.1", h, p) for h, p in routes], {}, [])
        side = egress.SandboxEgress(egress.relay_command([sys.executable, "-u"], plan), policy)
        running.append(side)
        side.start()
        return side

    yield start
    for side in running:
        side.close()


@pytest.fixture
def dial_map(monkeypatch):
    """Send a scope host and port to a local test server instead of the network."""
    table: dict[tuple[str, int], int] = {}
    real = egress._dial

    async def fake(host, port):
        if (host, port) not in table:
            raise OSError("unreachable")
        return await real("127.0.0.1", table[(host, port)])

    monkeypatch.setattr(egress, "_dial", fake)
    return table


# ---- route planning --------------------------------------------------------


def test_plan_routes_gives_every_host_its_own_loopback_address():
    plan = egress.plan_routes(
        [
            ("shop.test", 443),
            ("api.test", 443),
            ("shop.test", 8443),
            ("localhost", 3000),
            ("127.0.0.1", 3000),
            ("::1", 9000),
            ("10.0.0.5", 80),
            ("10.0.0.5", 443),
        ]
    )
    assert plan.hosts == {"shop.test": "127.77.0.1", "api.test": "127.77.0.2"}
    assert plan.aliases == ["10.0.0.5"]
    assert plan.routes == [
        ("127.77.0.1", "shop.test", 443),
        ("127.77.0.2", "api.test", 443),
        ("127.77.0.1", "shop.test", 8443),
        ("127.0.0.1", "localhost", 3000),
        ("::1", "::1", 9000),
        ("10.0.0.5", "10.0.0.5", 80),
        ("10.0.0.5", "10.0.0.5", 443),
    ]
    many = egress.plan_routes([(f"h{i}.test", 443) for i in range(600)])
    assert len(set(many.hosts.values())) == 600


# ---- sandbox relay ---------------------------------------------------------


def test_relay_reaches_an_in_scope_host_and_counts_traffic(relay, dial_map, echo):
    port = _free_port()
    dial_map[("shop.test", port)] = echo.port
    side = relay(Policy([("shop.test", port)]), [("shop.test", port)])
    assert side.unreachable == []
    with socket.create_connection(("127.0.0.1", port), timeout=10) as conn:
        conn.sendall(b"hello")
        assert conn.recv(100) == b"hello"
        conn.shutdown(socket.SHUT_WR)
        assert conn.recv(100) == b""
    deadline = time.monotonic() + 5
    while side.log.snapshot()[0]["bytes_received"] < 5 and time.monotonic() < deadline:
        time.sleep(0.01)
    entry = side.log.snapshot()[0]
    assert (entry["host"], entry["allowed"], entry["blocked"]) == ("shop.test", 1, 0)
    assert (entry["bytes_sent"], entry["bytes_received"]) == (5, 5)


def test_relay_refuses_a_host_the_policy_does_not_allow(relay, dial_map, echo):
    # The container end is untrusted. Even when it offers a route, scope decides.
    port = _free_port()
    dial_map[("evil.test", port)] = echo.port
    side = relay(Policy([("shop.test", port)]), [("evil.test", port)])
    with socket.create_connection(("127.0.0.1", port), timeout=10) as conn:
        assert conn.recv(100) == b""
    assert echo.hits == 0
    assert side.log.blocked_hosts() == [f"evil.test:{port}"]


def test_relay_applies_a_scope_change_to_new_connections(relay, dial_map, echo):
    port = _free_port()
    dial_map[("shop.test", port)] = echo.port
    policy = Policy([("shop.test", port)])
    relay(policy, [("shop.test", port)])
    with socket.create_connection(("127.0.0.1", port), timeout=10) as conn:
        conn.sendall(b"x")
        assert conn.recv(1) == b"x"
    policy.allowed.clear()
    with socket.create_connection(("127.0.0.1", port), timeout=10) as conn:
        assert conn.recv(100) == b""
    assert echo.hits == 1


def test_relay_keeps_large_parallel_streams_intact(relay, dial_map, echo):
    port = _free_port()
    dial_map[("shop.test", port)] = echo.port
    relay(Policy([("shop.test", port)]), [("shop.test", port)])

    def roundtrip(seed):
        # Bodies are larger than the window and include every control byte value.
        body = bytes((i * 31 + seed) % 256 for i in range(4096)) * 200
        with socket.create_connection(("127.0.0.1", port), timeout=30) as conn:
            sender = threading.Thread(target=lambda: (conn.sendall(body), conn.shutdown(1)))
            sender.start()
            got = bytearray()
            while data := conn.recv(65_536):
                got += data
            sender.join()
        return bytes(got) == body

    with ThreadPoolExecutor(20) as pool:
        assert all(pool.map(roundtrip, range(20)))


def test_a_stalled_connection_does_not_block_the_others(relay, dial_map):
    def flood(conn):
        with_data = b"z" * 65_536
        try:
            for _ in range(200):
                conn.sendall(with_data)
        except OSError:
            pass

    flooding, answering = TcpServer(flood), TcpServer(_echo)
    slow_port, fast_port = _free_port(), _free_port()
    dial_map[("slow.test", slow_port)] = flooding.port
    dial_map[("fast.test", fast_port)] = answering.port
    allowed = [("slow.test", slow_port), ("fast.test", fast_port)]
    relay(Policy(allowed), allowed)
    try:
        with socket.create_connection(("127.0.0.1", slow_port), timeout=10):
            time.sleep(0.3)  # Never read, so this stream fills its window.
            with socket.create_connection(("127.0.0.1", fast_port), timeout=10) as fast:
                fast.sendall(b"still alive")
                assert fast.recv(100) == b"still alive"
    finally:
        flooding.close()
        answering.close()


def test_relay_reports_ports_it_cannot_listen_on(relay):
    with socket.create_server(("127.0.0.1", 0)) as taken:
        port = taken.getsockname()[1]
        side = relay(Policy([("shop.test", port)]), [("shop.test", port)])
        assert len(side.unreachable) == 1
        assert side.unreachable[0].startswith(f"shop.test:{port} (")
        assert side.running is True


def test_relay_start_fails_clearly_and_stops_cleanly(tmp_path):
    missing = egress.SandboxEgress([str(tmp_path / "no-such-binary")], Policy())
    with pytest.raises(HarnessError, match="could not start the sandbox network relay"):
        missing.start()
    broken = egress.SandboxEgress(
        [sys.executable, "-c", "import sys; sys.exit('python3: not found')"], Policy()
    )
    with pytest.raises(HarnessError, match=r"needs python3\. python3: not found"):
        broken.start()
    assert broken.running is False
    broken.close()


HOSTILE = """
import struct, sys, time
out = sys.stdout.buffer
def frame(kind, cid, body=b"", size=None):
    out.write(struct.pack(">cII", kind, cid, len(body) if size is None else size) + body)
frame(b"H", 0, b"[]")
{frames}
out.flush()
time.sleep(30)
"""


@pytest.mark.parametrize(
    ("frames", "survives"),
    [
        ("frame(b'O', 1, b'not json')", True),
        ("frame(b'O', 1, b'{\"host\": 5, \"port\": 80}')", True),
        ('frame(b\'O\', 1, b\'{"host": "evil.test", "port": 80}\')', True),
        ("frame(b'D', 77, b'data for nobody')", True),
        ("frame(b'O', 1, size=4_000_000_000)", False),
        ("frame(b'?', 1)", False),
    ],
)
def test_hostile_frames_never_open_a_connection(monkeypatch, frames, survives):
    dialled = []

    async def record(host, port):
        dialled.append((host, port))
        raise OSError

    monkeypatch.setattr(egress, "_dial", record)
    script = HOSTILE.replace("{frames}", frames)
    side = egress.SandboxEgress([sys.executable, "-u", "-c", script], Policy([("a.test", 80)]))
    side.start()
    try:
        deadline = time.monotonic() + (0.3 if survives else 5)
        while side.running and time.monotonic() < deadline:
            time.sleep(0.02)
        assert side.running is survives
        assert dialled == []
    finally:
        side.close()


def test_a_peer_that_ignores_the_window_is_cut_off():
    connection = _relay.Connection.__new__(_relay.Connection)
    connection.unwritten = _relay.WINDOW
    with pytest.raises(_relay.ProtocolError, match="window"):
        connection.receive(b"x")
    connection.credit = 0
    with pytest.raises(_relay.ProtocolError, match="credit"):
        connection.add_credit(b"xx")


def test_relay_file_stays_standalone():
    # It runs inside the container as `python3 -c <text>`, without kaiken.
    source = open(_relay.__file__, encoding="utf-8").read()  # noqa: SIM115
    assert not re.search(r"^\s*(import|from) kaiken", source, re.MULTILINE)
    done = subprocess.run(
        [sys.executable, "-I", "-c", source, "[]"],
        input=b"",
        capture_output=True,
        timeout=20,
        env={k: v for k, v in os.environ.items() if k != "PYTHONPATH"},
    )
    assert done.returncode == 0
    kind, _, size = struct.unpack(">cII", done.stdout[:9])
    assert kind == _relay.READY and json.loads(done.stdout[9 : 9 + size]) == []


# ---- live scope policy -----------------------------------------------------


def _scoped(tmp_path, allow, deny=()):
    h = Harness(tmp_path)
    h.init()
    h.set_field("scope.authorization", "Self-owned local test range")
    h.set_field("scope.allow", list(allow))
    h.set_field("scope.deny", list(deny))
    h.set_field("scope.budget", {"max_requests": 20})
    h.set_field("scope.rules", ["read-only payloads only"])
    return h


def test_scope_endpoints_follow_allow_deny_and_case_status(tmp_path):
    h = _scoped(
        tmp_path,
        [
            "https://shop.test/app",
            "https://shop.test/other",
            "http://10.0.0.5:8080",
            "http://localhost:3000",
            "https://closed.test",
            "https://half.test",
            str(tmp_path),
        ],
        ["closed.test", "https://half.test/admin"],
    )
    assert scope_endpoints(h.case()) == [
        ("shop.test", 443),
        ("10.0.0.5", 8080),
        ("localhost", 3000),
        ("half.test", 443),
    ]
    policy = ScopePolicy(h)
    policy.REFRESH_SECONDS = 0.0  # type: ignore[misc]
    assert policy.allows_endpoint("SHOP.test.", 443) is True
    assert policy.allows_endpoint("shop.test", 80) is False
    assert policy.allows_endpoint("closed.test", 443) is False
    assert policy.allows_url("https://shop.test/app/x") is True
    assert policy.allows_url("https://shop.test/private") is False
    assert policy.allows_method("get") is True
    assert policy.allows_method("POST") is False
    h.approve("http-write", "Lab", approved_by="Owner")
    assert policy.allows_method("POST") is True
    h.set_field("scope.deny", ["shop.test"])
    assert policy.allows_endpoint("shop.test", 443) is False
    h.close("done")
    assert policy.endpoints() == []
    assert policy.allows_url("http://localhost:3000/") is False


def test_scope_policy_rereads_the_case_at_most_once_a_second(tmp_path, monkeypatch):
    h = _scoped(tmp_path, ["https://shop.test"])
    policy = ScopePolicy(h)
    reads = []
    real = h.case
    monkeypatch.setattr(h, "case", lambda: reads.append(1) or real())
    for _ in range(50):
        assert policy.allows_endpoint("shop.test", 443)
    assert len(reads) <= 2


# ---- browser proxy ---------------------------------------------------------


@pytest.fixture
def proxy():
    running = []

    def start(policy):
        side = egress.ScopeProxy(policy)
        running.append(side)
        side.start()
        return side

    yield start
    for side in running:
        side.close()


def _via(proxy, method, url, body=None, headers=None):
    conn = http.client.HTTPConnection("127.0.0.1", int(proxy.url.rsplit(":", 1)[1]), timeout=10)
    try:
        conn.request(method, url, body=body, headers=headers or {})
        response = conn.getresponse()
        return response.status, response.read().decode("utf-8", "replace")
    finally:
        conn.close()


def test_proxy_checks_the_full_url_of_plain_http(proxy, http_server):
    side = proxy(Policy(urls=[http_server.url + "/api"]))
    status, body = _via(side, "GET", http_server.url + "/api/orders")
    assert status == 200 and json.loads(body)["order"] == 1
    status, body = _via(side, "GET", http_server.url + "/private")
    assert status == 403 and "outside recorded scope" in body
    status, _ = _via(side, "GET", "http://evil.test/")
    assert status == 403
    assert [r["path"] for r in http_server.records] == ["/api/orders"]
    assert "evil.test:80" in side.log.blocked_hosts()


def test_proxy_refuses_writes_until_they_are_approved(proxy, http_server):
    policy = Policy(urls=[http_server.url])
    side = proxy(policy)
    for body in ("a=1", "x" * 500_000):  # The answer survives an unread body.
        assert _via(side, "POST", http_server.url + "/api/orders", body=body)[0] == 403
    assert http_server.records == []
    policy.writes = True
    status, body = _via(side, "POST", http_server.url + "/api/orders", body="a=1")
    assert status == 201 and json.loads(body)["body"] == "a=1"


def test_proxy_tunnels_connect_only_to_in_scope_endpoints(proxy, echo):
    side = proxy(Policy([("127.0.0.1", echo.port)]))
    port = int(side.url.rsplit(":", 1)[1])

    def connect(target):
        conn = socket.create_connection(("127.0.0.1", port), timeout=10)
        conn.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode())
        return conn

    with connect(f"127.0.0.1:{echo.port}") as conn:
        assert conn.recv(200).startswith(b"HTTP/1.1 200")
        conn.sendall(b"ping")
        assert conn.recv(100) == b"ping"
    with connect(f"evil.test:{echo.port}") as conn:
        assert conn.recv(200).startswith(b"HTTP/1.1 403")
    with connect("nonsense") as conn:
        assert conn.recv(200) == b""
    assert echo.hits == 1


def test_proxy_never_forwards_a_second_request_on_one_connection(proxy, http_server):
    side = proxy(Policy(urls=[http_server.url + "/api"]))
    port = int(side.url.rsplit(":", 1)[1])
    first = f"GET {http_server.url}/api/orders HTTP/1.1\r\nHost: x\r\n\r\n"
    smuggled = f"GET {http_server.url}/private HTTP/1.1\r\nHost: x\r\n\r\n"
    with socket.create_connection(("127.0.0.1", port), timeout=10) as conn:
        conn.sendall((first + smuggled).encode())
        got = b""
        while data := conn.recv(65_536):
            got += data
    assert got.count(b"HTTP/1.") == 1
    assert b"Connection: close" in got
    assert [r["path"] for r in http_server.records] == ["/api/orders"]


def test_proxy_fails_closed_when_the_policy_breaks(proxy, http_server):
    class Broken(Policy):
        def allows_url(self, url):
            raise HarnessError("case file is broken")

    side = proxy(Broken())
    assert _via(side, "GET", http_server.url + "/api/orders")[0] == 403
    assert http_server.records == []


def test_traffic_log_is_bounded():
    log = egress.TrafficLog()
    for i in range(egress.MAX_LOGGED_HOSTS + 50):
        log.add(f"h{i}.test", 443, blocked=1)
    assert len(log.snapshot()) == egress.MAX_LOGGED_HOSTS
