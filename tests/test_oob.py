"""Out-of-band listener: validation, lifecycle, tokens, capture, redaction and paging."""

from __future__ import annotations

import contextlib
import json
import re
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from urllib.error import HTTPError
from urllib.request import ProxyHandler, Request, build_opener

import pytest

from kaiken import oob
from kaiken.errors import HarnessError
from kaiken.oob import OutOfBandListener

# Ignore any system proxy: these tests must stay on loopback.
_OPENER = build_opener(ProxyHandler({}))


@pytest.fixture
def listener():
    with OutOfBandListener() as running:
        yield running


def _call(
    url: str,
    method: str = "GET",
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, str, bytes]:
    request = Request(url, data=body, headers=headers or {}, method=method)
    with _OPENER.open(request, timeout=5) as response:
        return response.status, response.headers["Content-Type"], response.read()


def _raw(listener: OutOfBandListener, data: bytes) -> bytes:
    """Send exact bytes and return everything the listener answers."""
    with socket.create_connection(("127.0.0.1", listener.port), timeout=5) as sock:
        sock.sendall(data)
        answer = b""
        while chunk := sock.recv(4096):
            answer += chunk
    return answer


def _wait_for(listener: OutOfBandListener, count: int) -> list[dict]:
    deadline = time.monotonic() + 5
    while len(listener.poll()) < count and time.monotonic() < deadline:
        time.sleep(0.01)
    return listener.poll()


# ---- construction ----------------------------------------------------------


@pytest.mark.parametrize(
    "kwargs",
    [
        {"port": -1},
        {"port": 65_536},
        {"port": "80"},
        {"port": True},
        {"max_callbacks": 0},
        {"max_callbacks": 10_001},
        {"max_body_bytes": 255},
        {"max_body_bytes": 1_000_001},
    ],
)
def test_out_of_range_numbers_are_rejected(kwargs):
    with pytest.raises(HarnessError, match=next(iter(kwargs))):
        OutOfBandListener(**kwargs)


@pytest.mark.parametrize("host", ["0.0.0.0", "::", "192.168.1.20", ""])
def test_non_loopback_bind_needs_public_url(host):
    message = "binding a non-loopback address needs public_url so probes know where to call back"
    with pytest.raises(HarnessError, match=message):
        OutOfBandListener(bind_host=host)
    with pytest.raises(HarnessError, match=message):
        OutOfBandListener(bind_host=host, public_url="  ")
    # A public URL alone is not enough: a non-loopback bind also needs the flag.
    with pytest.raises(HarnessError, match="--oob-network"):
        OutOfBandListener(bind_host=host, public_url="http://example.test:{port}")
    # Accepted with both. Never started, so no external interface is bound.
    allowed = OutOfBandListener(
        bind_host=host, public_url="http://example.test:{port}", allow_network=True
    )
    assert allowed.bind_host == host
    assert not allowed.running


@pytest.mark.parametrize(
    "url",
    [
        "ftp://example.test",
        "example.test:8000",
        "http://",
        "http://example.test:notaport",
        "http://example.test:99999",
        "http://[::1",
        "http://example.test/?a=1",
        "http://example.test/#top",
        "http://exam ple.test",
    ],
)
def test_bad_public_url_is_rejected(url):
    with pytest.raises(HarnessError, match="public_url"):
        OutOfBandListener(public_url=url)


@pytest.mark.parametrize("userinfo", ["user:hunter2", "hunter2", ":hunter2"])
def test_public_url_credentials_are_rejected_and_not_echoed(userinfo):
    with pytest.raises(HarnessError, match="username or password") as caught:
        OutOfBandListener(public_url=f"https://{userinfo}@example.test")
    assert "hunter2" not in str(caught.value)


# ---- lifecycle -------------------------------------------------------------


def test_start_and_stop_lifecycle():
    listener = OutOfBandListener()
    assert (listener.running, listener.base_url, listener.port) == (False, "", 0)
    listener.stop()  # never started

    base = listener.start()
    try:
        assert listener.running
        assert listener.port > 0
        assert base == listener.base_url == f"http://127.0.0.1:{listener.port}"
        assert listener.start() == base
        assert _call(base) == (200, "text/plain; charset=utf-8", b"ok")
    finally:
        listener.stop()
    listener.stop()
    assert (listener.running, listener.base_url, listener.port) == (False, "", 0)
    assert len(listener.poll()) == 1  # results stay readable


def test_port_is_released_after_stop():
    with OutOfBandListener() as first:
        port = first.port
    with pytest.raises(OSError):
        socket.create_connection(("127.0.0.1", port), timeout=1).close()

    again = OutOfBandListener(port=port)
    for _ in range(3):
        assert again.start() == f"http://127.0.0.1:{port}"
        assert _call(again.base_url)[0] == 200
        again.stop()
    assert [item["id"] for item in again.poll()] == [1, 2, 3]


def test_context_manager_stops_after_an_error():
    listener = OutOfBandListener()
    with pytest.raises(RuntimeError), listener:
        assert listener.running
        raise RuntimeError("boom")
    assert not listener.running


def test_stop_does_not_wait_for_an_idle_client(listener):
    with socket.create_connection(("127.0.0.1", listener.port), timeout=5):
        started = time.monotonic()
        listener.stop()
        assert time.monotonic() - started < 3


def test_localhost_advertises_the_ipv4_address():
    with OutOfBandListener(bind_host="localhost") as listener:
        assert listener.base_url == f"http://127.0.0.1:{listener.port}"
        assert _call(listener.new_url())[0] == 200


def test_ipv6_loopback():
    try:
        with socket.socket(socket.AF_INET6) as probe:
            probe.bind(("::1", 0))
    except OSError:
        pytest.skip("IPv6 loopback is not available")
    with OutOfBandListener(bind_host="::1") as listener:
        assert listener.base_url == f"http://[::1]:{listener.port}"
        _call(listener.new_url())
        assert listener.poll()[0]["remote"] == "::1"


def test_bind_failure_is_a_harness_error(monkeypatch):
    def refuse(self):
        raise OSError("address in use")

    monkeypatch.setattr(oob._OobServer, "server_bind", refuse)
    listener = OutOfBandListener()
    with pytest.raises(HarnessError, match=r"could not listen on 127\.0\.0\.1"):
        listener.start()
    assert not listener.running


# ---- public_url ------------------------------------------------------------


def test_public_url_port_template_is_filled_in():
    with OutOfBandListener(public_url="http://example.test:{port}/") as listener:
        assert listener.base_url == f"http://example.test:{listener.port}"
        assert listener.new_url().startswith(f"{listener.base_url}/oob/")


def test_public_url_without_a_port_is_kept():
    with OutOfBandListener(public_url="https://tunnel.example.test/cb/") as listener:
        assert listener.base_url == "https://tunnel.example.test/cb"


def test_public_url_port_must_match_the_bound_port():
    with OutOfBandListener() as probe:
        port = probe.port
    other = port - 1 if port > 1024 else port + 1
    mismatched = OutOfBandListener(port=port, public_url=f"http://example.test:{other}")
    with pytest.raises(HarnessError, match=f"port {other}.*port {port}"):
        mismatched.start()
    assert not mismatched.running
    # The failed start released the port, so a matching URL can use it.
    with OutOfBandListener(port=port, public_url=f"http://example.test:{port}") as matching:
        assert matching.base_url == f"http://example.test:{port}"


# ---- tokens ----------------------------------------------------------------


def test_tokens_are_url_safe_and_unique():
    tokens = {OutOfBandListener().new_token() for _ in range(50)}
    assert len(tokens) == 50
    assert all(re.fullmatch(r"[A-Za-z0-9_-]{16}", token) for token in tokens)


def test_new_url_needs_a_running_listener():
    listener = OutOfBandListener()
    with pytest.raises(HarnessError, match="not running"):
        listener.new_url()
    listener.start()
    listener.stop()
    with pytest.raises(HarnessError, match="not running"):
        listener.new_url()
    assert listener.issued_tokens() == []


def test_issued_tokens_are_listed_matched_and_forgotten(listener):
    first = listener.new_url("blind ssrf")
    second = listener.new_url("x" * 200)
    issued = listener.issued_tokens()
    assert [item["url"] for item in issued] == [first, second]
    assert [item["label"] for item in issued] == ["blind ssrf", "x" * 80]
    assert all(set(item) == {"token", "label", "url", "ts"} for item in issued)
    assert all(item["ts"].endswith("Z") for item in issued)
    token = issued[0]["token"]
    assert first == f"{listener.base_url}/oob/{token}"

    issued[0]["token"] = "changed"
    assert listener.issued_tokens()[0]["token"] == token  # callers get a copy

    assert listener.match_token(f"see {first}?x=1") == token
    assert listener.match_token("nothing here") == ""
    assert listener.forget_tokens() == 2
    assert listener.forget_tokens() == 0
    assert listener.issued_tokens() == []
    assert listener.match_token(first) == ""


def test_match_token_prefers_the_longest(listener, monkeypatch):
    tokens = iter(["abc", "abcdef"])
    monkeypatch.setattr(listener, "new_token", lambda: next(tokens))
    listener.new_url()
    listener.new_url()
    assert listener.match_token("/oob/abcdef") == "abcdef"
    assert listener.match_token("/oob/abcxyz") == "abc"


# ---- capture ---------------------------------------------------------------


def test_get_is_recorded_with_its_token(listener):
    url = listener.new_url("ssrf")
    _call(f"{url}/a%20b?q=1%202&r=x", headers={"X-Probe": "v" * 400})
    [record] = listener.poll()
    token = listener.issued_tokens()[0]["token"]
    assert set(record) == {
        "id",
        "ts",
        "method",
        "path",
        "query",
        "token",
        "remote",
        "headers",
        "body",
    }
    assert record["id"] == 1
    assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", record["ts"])
    assert record["method"] == "GET"
    assert record["path"] == f"/oob/{token}/a b"
    assert record["query"] == "q=1%202&r=x"
    assert record["token"] == token
    assert record["remote"] == "127.0.0.1"
    assert record["headers"]["x-probe"] == "v" * 300
    assert record["body"] == ""


def test_post_body_is_recorded_and_can_carry_the_token(listener):
    token = listener.new_url().rsplit("/", 1)[1]
    body = json.dumps({"ref": token, "name": "zoë"}, ensure_ascii=False)
    _call(f"{listener.base_url}/other", "POST", body.encode())
    [record] = listener.poll()
    assert (record["method"], record["body"], record["token"]) == ("POST", body, token)


def test_large_body_is_truncated():
    with OutOfBandListener(max_body_bytes=256) as listener:
        # The listener stops reading at the cap, so the client may see a reset.
        with contextlib.suppress(OSError):
            _call(listener.base_url, "POST", b"a" * 5000)
        [record] = _wait_for(listener, 1)
        assert record["body"] == "a" * 256


def test_invalid_utf8_body_is_replaced(listener):
    _call(listener.base_url, "POST", b"\xff\xfeok")
    assert listener.poll()[0]["body"] == "\ufffd\ufffdok"


def test_long_path_and_query_are_clipped_but_still_matched(listener):
    token = listener.new_url().rsplit("/", 1)[1]
    _call(f"{listener.base_url}/{'p' * 3000}?{'q' * 3000}{token}")
    [record] = listener.poll()
    assert record["path"] == "/" + "p" * 1999
    assert record["query"] == "q" * 2000
    assert record["token"] == token
    assert listener.poll(token=token) == [record]


def test_credential_headers_are_redacted(listener):
    secret = "s3cr3t-value"
    names = ("Authorization", "Cookie", "Proxy-Authorization", "X-API-Key")
    _call(listener.base_url, headers={name: f"x {secret}" for name in names})
    [record] = listener.poll()
    assert all(record["headers"][name.lower()] == "<redacted>" for name in names)
    assert secret not in repr(record)
    assert secret not in json.dumps(record)


def test_header_count_is_capped(listener):
    _call(listener.base_url, headers={f"X-H-{i}": str(i) for i in range(80)})
    assert len(listener.poll()[0]["headers"]) == 60


@pytest.mark.parametrize("method", ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"])
def test_every_method_is_recorded_on_unknown_paths(listener, method):
    status, content_type, body = _call(f"{listener.base_url}/nope", method)
    assert (status, content_type) == (200, "text/plain; charset=utf-8")
    assert body == (b"" if method == "HEAD" else b"ok")
    [record] = listener.poll()
    assert (record["method"], record["path"], record["token"]) == (method, "/nope", "")


def test_head_sends_no_body_on_the_wire(listener):
    answer = _raw(listener, b"HEAD / HTTP/1.1\r\nHost: x\r\n\r\n")
    assert answer.startswith(b"HTTP/1.0 200")
    assert answer.endswith(b"\r\n\r\n")


@pytest.mark.parametrize(
    "header",
    ["Transfer-Encoding: chunked", "Content-Length: abc", "Content-Length: -5", "X-None: 1"],
)
def test_unknown_body_length_does_not_block(listener, header):
    answer = _raw(listener, f"POST /x HTTP/1.1\r\nHost: x\r\n{header}\r\n\r\n".encode())
    assert answer.startswith(b"HTTP/1.0 200")
    assert listener.poll()[0]["body"] == ""


def test_stalled_client_still_leaves_a_callback(listener, monkeypatch):
    monkeypatch.setattr(oob._OobHandler, "timeout", 0.2)
    answer = _raw(listener, b"POST /x HTTP/1.1\r\nContent-Length: 100\r\n\r\npartial")
    assert answer.startswith(b"HTTP/1.0 200")
    assert listener.poll()[0]["body"] == "partial"


def test_capture_failure_returns_500_and_the_server_survives(listener, monkeypatch, capfd):
    def fail(**_):
        raise RuntimeError("boom")

    with monkeypatch.context() as patch:
        patch.setattr(listener, "_record", fail)
        with pytest.raises(HTTPError) as caught:
            _call(listener.base_url)
        with caught.value as error:
            assert (error.code, error.read()) == (500, b"")
    assert _call(listener.base_url)[0] == 200
    assert len(listener.poll()) == 1
    assert capfd.readouterr().err == ""


# ---- polling ---------------------------------------------------------------


def test_poll_pages_forward_and_filters_by_token(listener):
    first, second = listener.new_url(), listener.new_url()
    for url in (first, second, first):
        _call(url)
    assert [item["id"] for item in listener.poll()] == [1, 2, 3]
    assert [item["id"] for item in listener.poll(since_id=1)] == [2, 3]
    assert listener.poll(since_id=3) == listener.poll(since_id=99) == []
    token = first.rsplit("/", 1)[1]
    assert [item["id"] for item in listener.poll(token=token)] == [1, 3]
    assert [item["id"] for item in listener.poll(since_id=1, token=token)] == [3]
    assert listener.poll(token="unknown") == []


def test_poll_returns_copies(listener):
    _call(listener.base_url)
    record = listener.poll()[0]
    record["path"] = "changed"
    record["headers"].clear()
    assert listener.poll()[0]["path"] != "changed"
    assert listener.poll()[0]["headers"]


@pytest.mark.parametrize("since_id", [-1, "1", 1.5, None, True])
def test_bad_since_id_is_rejected(since_id):
    with pytest.raises(HarnessError, match="since_id"):
        OutOfBandListener().poll(since_id=since_id)


def test_full_listener_drops_new_callbacks():
    with OutOfBandListener(max_callbacks=2) as listener:
        for number in range(5):
            _call(f"{listener.base_url}/{number}")
        assert [(item["id"], item["path"]) for item in listener.poll()] == [(1, "/0"), (2, "/1")]
        listener.new_url()
        assert listener.stats() == {
            "running": True,
            "base_url": listener.base_url,
            "bind_host": "127.0.0.1",
            "port": listener.port,
            "issued": 1,
            "callbacks": 2,
            "dropped": 3,
        }
    assert listener.stats()["running"] is False


def test_concurrent_callbacks_are_all_recorded(listener):
    urls = [listener.new_url(str(number)) for number in range(10)]
    barrier = threading.Barrier(10)

    def hit(url: str) -> int:
        barrier.wait(timeout=5)
        return _call(url)[0]

    with ThreadPoolExecutor(max_workers=10) as pool:
        assert list(pool.map(hit, urls)) == [200] * 10
    records = listener.poll()
    assert [item["id"] for item in records] == list(range(1, 11))
    assert {item["token"] for item in records} == {url.rsplit("/", 1)[1] for url in urls}
