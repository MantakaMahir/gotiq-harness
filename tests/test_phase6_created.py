"""Created-objects list (C-25): auto-fill, agent tool, policy and report summary."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace

import pytest

from kaiken.coach import render_status
from kaiken.created import created_match
from kaiken.errors import HarnessError
from kaiken.service import Harness
from kaiken.tools import ToolOptions, _http_request, build_tools
from kaiken.traffic import append_traffic, record_shell_event


def _ready_harness(tmp_path, target: str, *, write: bool = False):
    h = Harness(tmp_path)
    h.init(name="Shop")
    h.set_field("scope.authorization", "Self-owned test range")
    h.set_field("scope.allow", json.dumps([target]))
    h.set_field("scope.budget", json.dumps({"max_requests": 20}))
    h.set_field("scope.rules", json.dumps(["read-only payloads only"]))
    if write:
        h.approve("http-write", "create test objects", "Tester", method="api")
    return h


def test_created_is_reserved_and_starts_empty(tmp_path):
    h = Harness(tmp_path)
    case = h.init()
    assert case["created"] == []
    with pytest.raises(HarnessError, match="managed by the harness"):
        h.set_field("created", "[]")
    with pytest.raises(HarnessError, match="managed by the harness"):
        h.add_item("created", "x")


def test_created_reply_is_recorded_with_reminder(tmp_path, http_server):
    h = _ready_harness(tmp_path, http_server.url, write=True)
    out = _http_request(h, method="POST", url="/api/orders", body='{"item":"book"}', headers={})
    assert "Created object recorded as C-1" in out
    created = h.case()["created"]
    assert len(created) == 1
    entry = created[0]
    assert entry["id"] == "C-1"
    assert entry["request_id"] == "REQ-1"
    assert entry["method"] == "POST"
    assert entry["url"].endswith("/api/orders")
    assert entry["status"] == 201
    assert entry["source"] == "auto"


def test_writes_to_created_objects_are_allowed_and_others_refused(tmp_path, http_server):
    h = _ready_harness(tmp_path, http_server.url)
    # An object the test created through another path: the shell relay logged the write.
    record_shell_event(h, {"method": "POST", "url": http_server.url + "/api/orders", "status": 201})
    h.record_created("test order", url=http_server.url + "/api/orders/7", kind="record")
    # A change to the created object is allowed without http-write approval.
    out = _http_request(h, method="DELETE", url="/api/orders/7", headers={})
    assert "HTTP 404" in out or "HTTP 200" in out
    # Another object still needs approval.
    with pytest.raises(HarnessError, match="http-write"):
        _http_request(h, method="DELETE", url="/api/orders/8", headers={})


def test_record_created_tool_and_summaries(tmp_path, http_server):
    h = _ready_harness(tmp_path, http_server.url)
    tools = {tool.name: tool for tool in build_tools(h, ToolOptions(readonly=False))}
    assert "record_created" in tools
    text = tools["record_created"].handler(
        description="account alice-test", url=http_server.url + "/api/users/9", kind="account"
    )
    assert "C-1" in text
    case = h.case()
    assert case["created"][0]["description"] == "account alice-test"
    status = render_status(case, h.gate(case), h.store)
    assert "Created test objects" in status
    assert "C-1" in status and "account alice-test" in status
    report = h.report_markdown()
    assert "## Created test objects" in report
    assert "account alice-test" in report
    closed = h.close("done")
    assert "C-1" in closed


def test_record_created_rejects_secrets_and_bad_url(tmp_path):
    h = Harness(tmp_path)
    h.init()
    with pytest.raises(HarnessError, match="secret"):
        h.record_created("key sk-1234567890abcdefghijklmnop")
    with pytest.raises(HarnessError, match="http"):
        h.record_created("thing", url="not-a-url")
    with pytest.raises(HarnessError, match="description"):
        h.record_created("   ")


class _Shop(BaseHTTPRequestHandler):
    """Orders API. The reply style for a new order is set per test."""

    def log_message(self, format, *args):
        return

    def _handle(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        if length:
            self.rfile.read(length)
        self.server.records.append((self.command, self.path))
        status, headers, data = 200, {}, {"ok": True}
        if self.command == "POST":
            status, headers, data = self.server.reply
        elif self.command == "PUT" and self.path == "/files/a.txt":
            status, data = 201, {"created": True}
        body = json.dumps(data).encode()
        self.send_response(status)
        for name, value in {"Content-Type": "application/json", **headers}.items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = _handle


@pytest.fixture
def shop():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Shop)
    server.records = []  # type: ignore[attr-defined]
    server.reply = (201, {}, {"id": 42})  # type: ignore[attr-defined]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield SimpleNamespace(
            url=f"http://127.0.0.1:{server.server_address[1]}",
            server=server,
            records=server.records,  # type: ignore[attr-defined]
        )
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def _create(h: Harness, url: str = "/api/orders", method: str = "POST") -> str:
    """Create with http-write, then drop the approval so only the waiver is left."""
    h.approve("http-write", "create one test object", "Tester", method="api")
    out = _http_request(h, method=method, url=url, body='{"item":"book"}', headers={})
    case = h.case()
    case["approvals"] = []
    h.store.save_case(case)
    return out


def _refused(h: Harness, method: str, url: str) -> None:
    with pytest.raises(HarnessError, match="http-write"):
        _http_request(h, method=method, url=url, headers={})


@pytest.mark.parametrize(
    "reply",
    [
        (201, {}, {"id": 42}),
        (200, {}, {"created": True, "id": "42"}),
        (201, {}, {"data": {"id": 42}}),
        (201, {}, {"order": {"id": 42}}),
        (201, {"Location": "/api/orders/42"}, {}),
        (201, {"Location": "orders/42"}, {}),
    ],
)
def test_created_object_can_be_updated_and_deleted_but_nothing_else(tmp_path, shop, reply):
    h = _ready_harness(tmp_path, shop.url)
    shop.server.reply = reply
    out = _create(h)
    assert "exact URL are allowed under policy" in out
    assert h.case()["created"][0]["url"] == shop.url + "/api/orders/42"
    for method in ("PUT", "PATCH", "DELETE"):
        assert "HTTP 200" in _http_request(h, method=method, url="/api/orders/42", headers={})
    assert "HTTP 200" in _http_request(h, method="DELETE", url="/api/orders/42/", headers={})
    sent = len(shop.records)
    for url in (
        "/",
        "/api",
        "/api/orders",
        "/api/orders/",
        "/api/orders/43",
        "/api/orders/420",
        "/api/orders/42/items",
        "/api/orders/42?id=43",
    ):
        _refused(h, "DELETE", url)
    with pytest.raises(HarnessError):
        _http_request(h, method="DELETE", url="/api/orders/42/../43", headers={})
    with pytest.raises(HarnessError):
        _http_request(h, method="DELETE", url="/api/orders/42%2f..%2f43", headers={})
    assert len(shop.records) == sent


def test_put_that_creates_covers_only_its_own_url(tmp_path, shop):
    h = _ready_harness(tmp_path, shop.url)
    _create(h, "/files/a.txt", "PUT")
    assert "HTTP 201" in _http_request(h, method="PUT", url="/files/a.txt", headers={})
    assert "HTTP 200" in _http_request(h, method="DELETE", url="/files/a.txt", headers={})
    _refused(h, "DELETE", "/files/b.txt")
    _refused(h, "DELETE", "/files")


@pytest.mark.parametrize(
    "reply",
    [
        (201, {}, {"ok": True}),
        (201, {}, {"id": "../users"}),
        (201, {}, {"id": True}),
        (201, {}, {"order_no": 9, "user": {"id": 1}}),
        (201, {"Location": "/"}, {}),
        (201, {"Location": "/api"}, {}),
        (201, {"Location": "/api/orders"}, {}),
        (201, {"Location": "http://127.0.0.1:1/api/orders/42"}, {}),
    ],
)
def test_reply_without_one_object_url_is_listed_but_frees_no_write(tmp_path, shop, reply):
    h = _ready_harness(tmp_path, shop.url)
    shop.server.reply = reply
    out = _create(h)
    assert "Created object recorded as C-1" in out
    assert "still need approval" in out
    for url in ("/", "/api", "/api/orders", "/api/orders/1", "/api/orders/42", "/api/users"):
        _refused(h, "DELETE", url)
        _refused(h, "POST", url)


def test_agent_label_alone_frees_no_write(tmp_path, shop):
    h = _ready_harness(tmp_path, shop.url)
    out = h.record_created("someone's order", url=shop.url + "/api/orders/8")
    assert "C-1" in out and "still need the http-write approval" in out
    assert "someone's order" in h.report_markdown()
    _refused(h, "DELETE", "/api/orders/8")
    h.record_created("site", url=shop.url + "/")
    h.record_created("all orders", url=shop.url + "/api/orders")
    for url in ("/", "/api/orders", "/api/orders/8"):
        _refused(h, "DELETE", url)
    # Reading the object first proves nothing, and neither does an imported file.
    _http_request(h, method="GET", url="/api/orders/8", headers={})
    append_traffic(
        h,
        {
            "via": "har",
            "request": {"method": "POST", "url": shop.url + "/api/orders"},
            "response": {"status": 201, "headers": {"Location": "/api/orders/8"}},
        },
        allocate_id=True,
    )
    h.record_created("order again", url=shop.url + "/api/orders/8")
    _refused(h, "DELETE", "/api/orders/8")


def test_agent_can_register_the_object_the_log_shows(tmp_path, shop):
    h = _ready_harness(tmp_path, shop.url)
    shop.server.reply = (201, {}, {"ok": True})
    _create(h)
    # The reply named no URL. The agent found it, and it sits right below the collection.
    out = h.record_created("order", url=shop.url + "/api/orders/42")
    assert "exact URL are allowed" in out
    assert "HTTP 200" in _http_request(h, method="DELETE", url="/api/orders/42", headers={})
    _refused(h, "DELETE", "/api/orders/43")
    # The collection itself never counts as the object, and neither does the root.
    for url in ("/api/orders", "/"):
        assert "still need" in h.record_created("too wide", url=shop.url + url)
        _refused(h, "DELETE", url)
    # A reply that named one object does not support a claim about another one.
    other = _ready_harness(tmp_path / "other", shop.url)
    shop.server.reply = (201, {}, {"id": 42})
    _create(other)
    assert "still need" in other.record_created("not mine", url=shop.url + "/api/orders/43")
    _refused(other, "DELETE", "/api/orders/43")


def test_failed_or_foreign_shell_write_does_not_support_a_claim(tmp_path, shop):
    h = _ready_harness(tmp_path, shop.url)
    for event in (
        {"method": "GET", "url": shop.url + "/api/orders", "status": 200},
        {"method": "POST", "url": shop.url + "/api/orders", "status": 403},
        {"method": "POST", "url": "http://127.0.0.1:1/api/orders", "status": 201},
    ):
        record_shell_event(h, event)
    assert "still need" in h.record_created("order", url=shop.url + "/api/orders/8")
    record_shell_event(h, {"method": "POST", "url": shop.url + "/api/orders", "status": 201})
    # A POST target is a collection, even when the shell created something there.
    assert "still need" in h.record_created("orders", url=shop.url + "/api/orders")


def test_entries_from_an_older_version_and_known_collections_free_nothing(tmp_path, shop):
    h = _ready_harness(tmp_path, shop.url)
    case = h.case()
    case["created"] = [{"id": "C-1", "description": "old", "url": shop.url + "/api/orders/7"}]
    assert created_match(case, shop.url + "/api/orders/7") is None
    case["created"][0]["write_ok"] = True
    assert created_match(case, shop.url + "/api/orders/7") is case["created"][0]
    assert created_match(case, shop.url.replace("http:", "https:") + "/api/orders/7") is None
    # Learning that items live below a URL makes it a collection.
    case["created"][0]["url"] = shop.url + "/api/teams"
    assert created_match(case, shop.url + "/api/teams") is not None
    case["surface"] = {"endpoints": [{"method": "GET", "path": "/api/teams/{id}"}]}
    assert created_match(case, shop.url + "/api/teams") is None


def test_headers_that_move_the_request_lose_the_waiver(tmp_path, shop):
    h = _ready_harness(tmp_path, shop.url)
    _create(h)
    url = "/api/orders/42"
    host = shop.url.removeprefix("http://")
    for headers in (
        {"X-Original-URL": "/api/orders/43"},
        {"X-Rewrite-URL": "/api/orders/43"},
        {"X-HTTP-Method-Override": "DELETE"},
    ):
        with pytest.raises(HarnessError, match="http-write"):
            _http_request(h, method="DELETE", url=url, headers=headers)
    h.set_field("scope.allow", json.dumps([shop.url, "http://other.test"]))
    with pytest.raises(HarnessError):
        _http_request(h, method="DELETE", url=url, headers={"Host": "other.test"})
    assert "HTTP 200" in _http_request(h, method="DELETE", url=url, headers={"Host": host})
