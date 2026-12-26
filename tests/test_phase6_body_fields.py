"""Accepted body field probe (C-17): bounded, approved, created objects only."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from kaiken.cli import main
from kaiken.errors import HarnessError
from kaiken.service import Harness
from kaiken.tools import ToolOptions, _body_fields_probe, _http_request, build_tools


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        return

    def _send(self, status: int, text: str = "", content_type: str = "application/json") -> None:
        data = text.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _handle(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode("utf-8") if length else ""
        self.server.records.append((self.command, self.path, body, dict(self.headers)))
        if self.command == "POST" and self.path == "/items":
            try:
                data = json.loads(body)
            except ValueError:
                data = {}
            if not isinstance(data, dict) or "name" not in data:
                self._send(400, json.dumps({"error": "name required"}))
                return
            seen = getattr(self.server, "created_names", None)
            if seen is None:
                seen = set()
                self.server.created_names = seen  # type: ignore[attr-defined]
            name = data.get("name")
            if isinstance(name, str) and name not in seen:
                seen.add(name)
                self._send(
                    201, json.dumps({"id": 5, "created": True, "role": data.get("role", "user")})
                )
                return
            self._send(200, json.dumps({"id": 5, "role": data.get("role", "user")}))
            return
        if self.command == "PUT" and self.path == "/items/5":
            data = json.loads(body) if body else {}
            if "name" not in data:
                self._send(400, json.dumps({"error": "name required"}))
                return
            if isinstance(data.get("name"), (dict, list)) or data.get("name") is None:
                self._send(422, json.dumps({"error": "bad type"}))
                return
            self._send(200, json.dumps({"id": 5, "name": data.get("name")}))
            return
        self._send(404, json.dumps({"error": "not found"}))

    do_GET = _handle
    do_POST = _handle
    do_PUT = _handle
    do_DELETE = _handle


@pytest.fixture
def items_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    server.records = []
    server.created_names = set()
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address[:2]
    from types import SimpleNamespace

    try:
        yield SimpleNamespace(url=f"http://{host}:{port}", records=server.records)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def _setup(tmp_path, base: str, *, budget: int = 100, write: bool = True) -> Harness:
    h = Harness(tmp_path)
    h.init(name="Items")
    h.set_field("scope.authorization", "Self-owned test range")
    h.set_field("scope.allow", json.dumps([base]))
    h.set_field("scope.budget", json.dumps({"max_requests": budget}))
    h.set_field("scope.rules", json.dumps(["read-only payloads only"]))
    if write:
        h.approve("http-write", "create an item", "Tester", method="api")
    return h


def _create_item(h: Harness, base: str, name: str = "book") -> str:
    out = _http_request(
        h, method="POST", url="/items", body=json.dumps({"name": name, "qty": 1}), headers={}
    )
    assert "HTTP 201" in out
    assert "Created object recorded as C-1" in out
    return "REQ-1"


def test_body_fields_requires_approval_and_created_object(tmp_path, items_server):
    h = _setup(tmp_path, items_server.url, write=False)
    with pytest.raises(HarnessError, match="http-write"):
        _http_request(h, method="POST", url="/items", body='{"name":"book"}', headers={})
    # A refused POST (400) is recorded but did not create a listed object.
    h.approve("http-write", "probe", "Tester", method="api")
    out = _http_request(h, method="POST", url="/items", body='{"qty":1}', headers={})
    assert "HTTP 400" in out
    with pytest.raises(HarnessError, match="only on objects the test created"):
        _body_fields_probe(h, request_id="REQ-1")
    # Recording an object by hand does not link it to an old request.
    h.record_created("item", url=items_server.url + "/items/5")
    with pytest.raises(HarnessError, match="only on objects the test created"):
        _body_fields_probe(h, request_id="REQ-1")
    # A GET request is refused as not a write.
    _http_request(h, method="GET", url="/items/5", headers={})
    with pytest.raises(HarnessError, match="recorded write request"):
        _body_fields_probe(h, request_id="REQ-2")


def test_body_fields_sends_variants_through_shared_path(tmp_path, items_server):
    h = _setup(tmp_path, items_server.url)
    rid = _create_item(h, items_server.url)
    before = len(items_server.records)
    out = _body_fields_probe(h, request_id=rid)
    assert "Lead, not proof" in out
    sent = items_server.records[before:]
    assert len(sent) >= 6
    bodies = [json.loads(body) for _, _, body, _ in sent if body]
    # remove each field in turn
    assert any("name" not in b for b in bodies)
    assert any("qty" not in b for b in bodies)
    # likely fields next to a random control field
    assert any(b.get("role") == "admin" for b in bodies)
    assert any("is_admin" in b for b in bodies)
    assert all(any(k.startswith("kaiken_ctl_") for k in b) for b in bodies[:4])
    # type changes
    assert any(isinstance(b.get("name"), (dict, list)) or b.get("name") is None for b in bodies)
    # All probes are logged with request ids and shown with outcomes.
    assert "REQ-2" in out
    entries = h.case()["created"]
    assert len(entries) == 1  # probes did not create new recorded objects


def test_body_fields_hard_cap_and_budget(tmp_path, items_server):
    h = _setup(tmp_path, items_server.url, budget=100)
    rid = _create_item(h, items_server.url)
    out = _body_fields_probe(h, request_id=rid, limit=100)
    assert "limited to 60" in out or len(items_server.records) <= 61
    assert len(items_server.records) <= 61
    # Small budget stops cleanly with an honest note, no exception.
    h2_dir = tmp_path / "b"
    h2 = _setup(h2_dir, items_server.url, budget=3)
    rid2 = _create_item(h2, items_server.url, name="book2")
    out2 = _body_fields_probe(h2, request_id=rid2, limit=60)
    assert "Stopped after" in out2
    assert int(h2.case()["usage"]["http_requests"]) <= 3
    assert len(items_server.records) <= 64


def test_body_fields_uses_pacer(tmp_path, items_server):
    h = _setup(tmp_path, items_server.url)
    rid = _create_item(h, items_server.url)

    class FakePacer:
        waits = 0

        def wait(self):
            self.waits += 1

        def observe(self, *args, **kwargs):
            pass

    pacer = FakePacer()
    _body_fields_probe(h, request_id=rid, pacer=pacer, limit=4)
    assert pacer.waits == 4


def test_body_fields_tool_and_cli(tmp_path, items_server):
    h = _setup(tmp_path, items_server.url)
    rid = _create_item(h, items_server.url)
    tools = {tool.name: tool for tool in build_tools(h, ToolOptions(readonly=False))}
    assert "body_fields" in tools
    out = tools["body_fields"].handler(request_id=rid, limit=3)
    assert "Lead, not proof" in out
    # CLI entry uses the recorded case.
    code = main(["body-fields", rid, "--limit", "2", "--path", str(tmp_path)])
    assert code == 0


def test_body_fields_harness_method(tmp_path, items_server):
    # The public Harness.body_fields wrapper runs the same probe the CLI used to
    # reach for directly: the happy path returns the lead, and the refusal when
    # the cited request created nothing is unchanged.
    h = _setup(tmp_path, items_server.url)
    rid = _create_item(h, items_server.url)
    out = h.body_fields(rid, limit=3)
    assert "Lead, not proof" in out
    assert "REQ-2" in out
    h2 = _setup(tmp_path / "b", items_server.url)
    _http_request(h2, method="POST", url="/items", body='{"qty":1}', headers={})
    with pytest.raises(HarnessError, match="only on objects the test created"):
        h2.body_fields("REQ-1")
