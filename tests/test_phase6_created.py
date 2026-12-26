"""Created-objects list (C-25): auto-fill, agent tool, policy and report summary."""

from __future__ import annotations

import json

import pytest

from gotiq.coach import render_status
from gotiq.errors import HarnessError
from gotiq.service import Harness
from gotiq.tools import ToolOptions, _http_request, build_tools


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
    out = _http_request(
        h, method="POST", url="/api/orders", body='{"item":"book"}', headers={}
    )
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
    # Simulate an object the test created through another path.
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
