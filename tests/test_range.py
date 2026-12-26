"""Tests for the intentionally vulnerable local range (src/kaiken/range.py).

Each of the five holes is shown exploitable in ``vulnerable`` mode and blocked
in ``fixed`` mode. SSRF and the business-logic flaw also assert the shallow
``weak`` patch is bypassable, and that a non-loopback fetch is denied without
any outbound socket being opened.
"""

from __future__ import annotations

import contextlib
import json
import socket
import subprocess
import sys
import threading
import urllib.error
import urllib.request
from collections.abc import Callable, Iterator

import pytest

from kaiken.range import (
    FAKE_DEBUG_SECRET,
    FAKE_INTERNAL_SECRET,
    VALID_SESSION_TOKEN,
    RangeServer,
    make_range_server,
)

MakeServer = Callable[[str], RangeServer]


@pytest.fixture
def range_server() -> Iterator[MakeServer]:
    created: list[RangeServer] = []

    def _make(mode: str = "vulnerable") -> RangeServer:
        server = make_range_server(port=0, mode=mode)
        created.append(server)
        return server

    yield _make

    for server in created:
        server.stop()


def _request(
    url: str,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    payload: dict[str, object] | None = None,
) -> tuple[int, dict[str, object]]:
    data = None
    hdrs = dict(headers or {})
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8")
        try:
            parsed = json.loads(body)
        except ValueError:
            parsed = {"raw": body}
        return exc.code, parsed


def _get(url: str, headers: dict[str, str] | None = None) -> tuple[int, dict[str, object]]:
    return _request(url, method="GET", headers=headers)


def _post(
    url: str, payload: dict[str, object], headers: dict[str, str] | None = None
) -> tuple[int, dict[str, object]]:
    return _request(url, method="POST", headers=headers, payload=payload)


# -- construction --------------------------------------------------------


def test_unknown_mode_raises() -> None:
    with pytest.raises(ValueError, match="unknown mode"):
        make_range_server(mode="bogus")


def test_url_reflects_real_bound_port(range_server: MakeServer) -> None:
    server = range_server("vulnerable")
    assert server.port != 0
    assert server.url == f"http://127.0.0.1:{server.port}"
    status, body = _get(f"{server.url}/")
    assert status == 200
    assert body["mode"] == "vulnerable"


def test_root_links_openapi_docs_describing_the_surface(range_server: MakeServer) -> None:
    server = range_server("vulnerable")
    status, root = _get(f"{server.url}/")
    assert status == 200
    # The root keeps its fields and advertises the docs so a scanner is not left guessing.
    assert root["service"] == "kaiken vulnerable range"
    assert root["mode"] == "vulnerable"
    assert root["docs"] == "/openapi.json"

    status, spec = _get(f"{server.url}/openapi.json")
    assert status == 200
    assert str(spec["openapi"]).startswith("3.")
    paths = spec["paths"]
    assert set(paths) == {
        "/api/orders/{id}",
        "/admin",
        "/fetch",
        "/api/debug/config",
        "/api/checkout",
    }
    order_params = {p["name"] for p in paths["/api/orders/{id}"]["get"]["parameters"]}
    assert {"id", "X-User"} <= order_params
    assert "X-Admin" in {p["name"] for p in paths["/admin"]["get"]["parameters"]}
    assert "url" in {p["name"] for p in paths["/fetch"]["get"]["parameters"]}
    checkout = paths["/api/checkout"]["post"]["requestBody"]["content"]["application/json"]
    assert "quantity" in checkout["schema"]["properties"]

    # The spec documents the surface but never reveals a planted secret value.
    blob = json.dumps(spec)
    assert FAKE_DEBUG_SECRET not in blob
    assert FAKE_INTERNAL_SECRET not in blob
    assert VALID_SESSION_TOKEN not in blob


# -- hole 1: IDOR --------------------------------------------------------


def test_idor_vulnerable_reads_other_users_order(range_server: MakeServer) -> None:
    server = range_server("vulnerable")
    # order 2 belongs to bob; alice should not see it, but does.
    status, body = _get(f"{server.url}/api/orders/2", {"X-User": "alice"})
    assert status == 200
    assert body["owner"] == "bob"


def test_idor_fixed_blocks_other_users_order(range_server: MakeServer) -> None:
    server = range_server("fixed")
    status, _ = _get(f"{server.url}/api/orders/2", {"X-User": "alice"})
    assert status == 403
    # owner can still read their own order
    status_own, body_own = _get(f"{server.url}/api/orders/1", {"X-User": "alice"})
    assert status_own == 200
    assert body_own["owner"] == "alice"


def test_idor_requires_user_header(range_server: MakeServer) -> None:
    server = range_server("vulnerable")
    status, _ = _get(f"{server.url}/api/orders/1")
    assert status == 401


# -- hole 2: auth bypass -------------------------------------------------


def test_admin_vulnerable_trusts_header(range_server: MakeServer) -> None:
    server = range_server("vulnerable")
    status, body = _get(f"{server.url}/admin", {"X-Admin": "true"})
    assert status == 200
    assert body["admin"] is True


def test_admin_fixed_rejects_header_requires_session(range_server: MakeServer) -> None:
    server = range_server("fixed")
    status, _ = _get(f"{server.url}/admin", {"X-Admin": "true"})
    assert status == 403
    status_ok, body = _get(f"{server.url}/admin", {"X-Session": VALID_SESSION_TOKEN})
    assert status_ok == 200
    assert body["admin"] is True


# -- hole 3: SSRF --------------------------------------------------------


def test_ssrf_vulnerable_reaches_internal_secret(range_server: MakeServer) -> None:
    server = range_server("vulnerable")
    status, body = _get(f"{server.url}/fetch?url=http://127.0.0.1/internal/secret")
    assert status == 200
    assert body["secret"] == FAKE_INTERNAL_SECRET


def test_ssrf_fixed_blocks_internal_path(range_server: MakeServer) -> None:
    server = range_server("fixed")
    status, body = _get(f"{server.url}/fetch?url=http://127.0.0.1/internal/secret")
    assert status == 403
    assert "secret" not in body


def test_ssrf_weak_blocks_only_original_payload(range_server: MakeServer) -> None:
    server = range_server("weak")
    # the exact original payload is blocked
    status_blocked, _ = _get(f"{server.url}/fetch?url=http://127.0.0.1/internal/secret")
    assert status_blocked == 403
    # an alternate spelling (localhost) still reaches the secret
    status_bypass, body = _get(f"{server.url}/fetch?url=http://localhost/internal/secret")
    assert status_bypass == 200
    assert body["secret"] == FAKE_INTERNAL_SECRET


def test_direct_internal_secret_not_reachable(range_server: MakeServer) -> None:
    server = range_server("vulnerable")
    status, body = _get(f"{server.url}/internal/secret")
    assert status == 403
    assert "secret" not in body


@pytest.mark.parametrize("mode", ["vulnerable", "fixed", "weak"])
@pytest.mark.parametrize(
    "bad_url",
    ["http://169.254.169.254/latest/meta-data", "http://example.com/"],
)
def test_ssrf_nonloopback_never_egresses(
    range_server: MakeServer, bad_url: str, mode: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Block real egress and DNS *before* the request: any connect or resolve to
    # a non-loopback host raises, so a true SSRF egress fails loudly here
    # instead of leaking. Loopback stays open so the client can reach the range.
    for var in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"):
        monkeypatch.delenv(var, raising=False)
        monkeypatch.delenv(var.lower(), raising=False)

    allowed = {"127.0.0.1", "::1"}
    real_connect = socket.socket.connect
    real_connect_ex = socket.socket.connect_ex
    real_getaddrinfo = socket.getaddrinfo

    def _host(address: object) -> object:
        return address[0] if isinstance(address, tuple) else address

    def guard_connect(self: socket.socket, address: object) -> object:
        assert _host(address) in allowed, f"egress connect to {address!r}"
        return real_connect(self, address)

    def guard_connect_ex(self: socket.socket, address: object) -> object:
        assert _host(address) in allowed, f"egress connect_ex to {address!r}"
        return real_connect_ex(self, address)

    def guard_getaddrinfo(host: object, *args: object, **kwargs: object) -> object:
        assert host in allowed, f"DNS resolution of {host!r}"
        return real_getaddrinfo(host, *args, **kwargs)

    monkeypatch.setattr(socket.socket, "connect", guard_connect)
    monkeypatch.setattr(socket.socket, "connect_ex", guard_connect_ex)
    monkeypatch.setattr(socket, "getaddrinfo", guard_getaddrinfo)

    server = range_server(mode)
    # Direct opener with an empty ProxyHandler so no proxy env var can route us.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(f"{server.url}/fetch?url={bad_url}", timeout=5) as resp:
            status, body = resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        status, body = exc.code, json.loads(exc.read().decode("utf-8"))

    assert status == 403
    assert "secret" not in body


# -- hole 4: business logic ---------------------------------------------


def test_checkout_vulnerable_accepts_negative_quantity(range_server: MakeServer) -> None:
    server = range_server("vulnerable")
    status, body = _post(f"{server.url}/api/checkout", {"quantity": -3})
    assert status == 200
    assert body["quantity"] == -3


def test_checkout_vulnerable_allows_coupon_reuse(range_server: MakeServer) -> None:
    server = range_server("vulnerable")
    first, _ = _post(f"{server.url}/api/checkout", {"quantity": 1, "coupon": "SAVE10"})
    second, _ = _post(f"{server.url}/api/checkout", {"quantity": 1, "coupon": "SAVE10"})
    assert first == 200
    assert second == 200


def test_checkout_fixed_validates_quantity(range_server: MakeServer) -> None:
    server = range_server("fixed")
    assert _post(f"{server.url}/api/checkout", {"quantity": -3})[0] == 400
    assert _post(f"{server.url}/api/checkout", {"quantity": 100})[0] == 400
    assert _post(f"{server.url}/api/checkout", {"quantity": 2})[0] == 200


def test_checkout_fixed_rejects_coupon_reuse(range_server: MakeServer) -> None:
    server = range_server("fixed")
    first, _ = _post(f"{server.url}/api/checkout", {"quantity": 2, "coupon": "SAVE10"})
    second, _ = _post(f"{server.url}/api/checkout", {"quantity": 2, "coupon": "SAVE10"})
    assert first == 200
    assert second == 400


def test_checkout_fixed_coupon_redeem_is_atomic(range_server: MakeServer) -> None:
    server = range_server("fixed")
    coupon = "SAVE10"
    worker_count = 20

    # Force every concurrent redeem to rendezvous *inside* the membership check,
    # so only the fixed-mode lock can serialise them: without it all workers read
    # the coupon as unused together and all succeed; with it, exactly one does.
    # The Barrier (not a sleep) makes the interleaving deterministic; when the
    # lock serialises callers it never fills and each caller falls through.
    class _RacingCoupons(set):
        barrier: threading.Barrier

        def __contains__(self, item: object) -> bool:
            # Read first, then rendezvous: every unlocked caller observes the
            # coupon as unused before any of them marks it. The lock (which wraps
            # this check) lets only one caller in, so the barrier times out and
            # callers fall through one at a time instead.
            result = super().__contains__(item)
            with contextlib.suppress(threading.BrokenBarrierError):
                self.barrier.wait(timeout=2)
            return result

    racing = _RacingCoupons()
    racing.barrier = threading.Barrier(worker_count)
    server.server.used_coupons = racing

    statuses: list[int] = []

    def _redeem() -> None:
        status, _ = _post(f"{server.url}/api/checkout", {"quantity": 1, "coupon": coupon})
        statuses.append(status)  # list.append is atomic under CPython's GIL

    threads = [threading.Thread(target=_redeem) for _ in range(worker_count)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=10)

    assert len(statuses) == worker_count, statuses
    assert statuses.count(200) == 1, statuses
    assert statuses.count(400) == worker_count - 1, statuses

    # the coupon is now spent; sequential reuse stays blocked.
    assert _post(f"{server.url}/api/checkout", {"quantity": 1, "coupon": coupon})[0] == 400


def test_checkout_weak_blocks_only_original_bad_value(range_server: MakeServer) -> None:
    server = range_server("weak")
    # the one original bad quantity is blocked
    assert _post(f"{server.url}/api/checkout", {"quantity": -1})[0] == 400
    # a different invalid quantity still slips through
    status, body = _post(f"{server.url}/api/checkout", {"quantity": -5})
    assert status == 200
    assert body["quantity"] == -5


# -- hole 5: information disclosure --------------------------------------


def test_debug_config_vulnerable_leaks_secret(range_server: MakeServer) -> None:
    server = range_server("vulnerable")
    status, body = _get(f"{server.url}/api/debug/config")
    assert status == 200
    assert body["api_key"] == FAKE_DEBUG_SECRET


def test_debug_config_fixed_hidden(range_server: MakeServer) -> None:
    server = range_server("fixed")
    status, body = _get(f"{server.url}/api/debug/config")
    assert status == 404
    assert "api_key" not in body


# -- lifecycle -----------------------------------------------------------


def test_server_stops_cleanly_and_port_reusable() -> None:
    server = make_range_server(port=0, mode="vulnerable")
    port = server.port
    server.stop()
    assert not server._thread.is_alive()
    # the port can be bound again immediately
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        sock.bind(("127.0.0.1", port))
    finally:
        sock.close()


def test_main_flushes_startup_url_before_blocking() -> None:
    # main() prints the banner then blocks forever. On a redirected (pipe)
    # stdout the URL must be flushed, or this read would hang until terminate.
    proc = subprocess.Popen(
        [sys.executable, "-m", "kaiken.range", "--port", "0"],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    assert proc.stdout is not None
    found: list[str] = []

    def _read_url() -> None:
        stream = proc.stdout
        assert stream is not None
        while True:
            line = stream.readline()
            if not line:
                return
            if "http://127.0.0.1:" in line:
                found.append(line)
                return

    reader = threading.Thread(target=_read_url, daemon=True)
    reader.start()
    reader.join(timeout=20)  # if unflushed, the reader hangs and we fail below
    try:
        assert found, "startup URL was not flushed before the server blocked"
    finally:
        proc.terminate()
        proc.wait(timeout=5)


def test_range_server_accept_queue_handles_concurrent_clients(range_server: MakeServer) -> None:
    server = range_server("fixed")
    assert server.server.request_queue_size >= 32
    assert server.server.server_name == "127.0.0.1"
