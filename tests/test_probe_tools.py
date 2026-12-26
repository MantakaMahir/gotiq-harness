"""Own-loop probe, diff and OOB tools against local HTTP servers."""

from __future__ import annotations

import json
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace
from urllib.parse import parse_qs, urlparse

import pytest

from kaiken.errors import HarnessError
from kaiken.service import Harness
from kaiken.tools import ToolOptions, build_tools


class _ProbeHandler(BaseHTTPRequestHandler):
    server_version = "KaikenProbeLab/1.0"

    def log_message(self, format, *args):
        return

    def _send(self, status: int, text: str, content_type: str = "text/plain") -> None:
        data = text.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def _handle(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        raw_body = self.rfile.read(length).decode("utf-8") if length else ""
        parsed = urlparse(self.path)
        self.server.records.append(  # type: ignore[attr-defined]
            {"method": self.command, "path": self.path, "body": raw_body}
        )
        if parsed.path == "/search":
            query = parse_qs(parsed.query, keep_blank_values=True)
            if self.command == "POST":
                form = parse_qs(raw_body, keep_blank_values=True)
                q = (form.get("q") or [""])[0]
            else:
                q = (query.get("q") or [""])[0]
            if q in ("hello'", 'hello"'):
                self._send(500, 'SQLITE_ERROR: near "\'": syntax error')
            elif q in ("hello", "hello''"):
                self._send(200, "results for hello")
            elif q == "'":
                self._send(200, "You have an error in your SQL syntax")
            elif q == "1":
                self._send(200, "one match")
            else:
                self._send(200, "results for " + q)
            return
        if parsed.path == "/order":
            auth = (self.headers.get("Authorization") or "").strip()
            if auth == "Bearer alice-session-token-111":
                self._send(200, json.dumps({"id": 1, "owner": "alice"}), "application/json")
            elif auth == "Bearer bob-session-token-222":
                self._send(200, json.dumps({"id": 1, "owner": "bob"}), "application/json")
            else:
                self._send(401, "unauthorized")
            return
        self._send(404, "not found")

    do_GET = _handle
    do_POST = _handle
    do_HEAD = _handle


@pytest.fixture
def probe_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _ProbeHandler)
    server.records = []  # type: ignore[attr-defined]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address[:2]
    try:
        yield SimpleNamespace(
            url=f"http://{host}:{port}",
            records=server.records,  # type: ignore[attr-defined]
        )
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def _harness(tmp_path, allow: list[str], budget: int = 30) -> Harness:
    h = Harness(tmp_path)
    h.init(track="engineer")
    h.set_field("scope.authorization", "Self-owned local probe lab")
    h.set_field("scope.allow", json.dumps(allow))
    h.set_field("scope.budget", json.dumps({"max_requests": budget}))
    h.set_field("scope.rules", json.dumps(["read-only payloads only"]))
    return h


def _tools(h: Harness, **options):
    return {tool.name: tool for tool in build_tools(h, ToolOptions(**options))}


def test_http_diff_tool_compares_two_recorded_identities_without_leaking_tokens(
    tmp_path, probe_server
):
    h = _harness(tmp_path, [probe_server.url])
    tools = _tools(h)
    tools["http_request"].handler(
        url="/order", headers={"Authorization": "Bearer alice-session-token-111"}
    )
    tools["http_request"].handler(
        url="/order", headers={"Authorization": "Bearer bob-session-token-222"}
    )
    result = json.loads(tools["http_diff"].handler(baseline_id="REQ-1", comparison_id="REQ-2"))
    assert result["baseline_id"] == "REQ-1"
    assert result["comparison_id"] == "REQ-2"
    assert result["request_matches"] is True
    assert result["credentials"] == "different"
    assert result["response_changed"] is True
    assert result["lead"] == "different credentials changed the response for the same request"
    assert result["changed_json_fields"] == [
        {"field": "owner", "baseline": "alice", "comparison": "bob"}
    ]
    serialized = json.dumps(result)
    assert "Bearer alice" not in serialized
    assert "Bearer bob" not in serialized
    assert "alice-session-token-111" not in serialized
    assert "bob-session-token-222" not in serialized
    assert "token" not in serialized.lower()
    with pytest.raises(HarnessError, match="no HTTP request"):
        tools["http_diff"].handler(baseline_id="REQ-1", comparison_id="REQ-9")


def test_oob_tools_start_issue_poll_and_stop(tmp_path):
    h = _harness(tmp_path, ["http://127.0.0.1"])
    tools = _tools(h)
    try:
        started = json.loads(tools["oob_start"].handler())
        assert started["running"] is True
        assert started["base_url"].startswith("http://127.0.0.1:")
        with pytest.raises(HarnessError, match="already running"):
            tools["oob_start"].handler()

        issued = json.loads(tools["oob_new_url"].handler(label="ssrf-probe"))
        assert issued["url"].startswith(started["base_url"] + "/oob/")
        assert issued["token"] in issued["url"]

        request = urllib.request.Request(
            issued["url"] + "?next=/admin",
            headers={"Authorization": "Bearer oob-secret", "X-Trace": "abc"},
        )
        with urllib.request.urlopen(request, timeout=10) as response:
            assert response.status == 200
            assert response.read() == b"ok"

        polled = json.loads(tools["oob_poll"].handler(since_id=0))
        assert polled["next_since"] == 1
        assert len(polled["callbacks"]) == 1
        callback = polled["callbacks"][0]
        assert callback["token"] == issued["token"]
        assert callback["query"] == "next=/admin"
        assert callback["headers"]["authorization"] == "<redacted>"
        assert callback["headers"]["x-trace"] == "abc"
        assert "oob-secret" not in json.dumps(polled)

        filtered = json.loads(tools["oob_poll"].handler(since_id=0, token=issued["token"]))
        assert len(filtered["callbacks"]) == 1
        assert json.loads(tools["oob_poll"].handler(since_id=1))["callbacks"] == []
        with pytest.raises(HarnessError, match="since_id"):
            tools["oob_poll"].handler(since_id=-1)

        stopped = json.loads(tools["oob_stop"].handler())
        assert stopped["running"] is False
        assert stopped["callbacks"] == 1
        after = json.loads(tools["oob_poll"].handler(since_id=0))
        assert len(after["callbacks"]) == 1
        with pytest.raises(HarnessError, match="not running"):
            tools["oob_new_url"].handler()
    finally:
        # Stop through the tool belt to guarantee the port is released.
        tools["oob_stop"].handler()


def test_oob_tools_need_start_before_use(tmp_path):
    h = _harness(tmp_path, ["http://127.0.0.1"])
    tools = _tools(h)
    with pytest.raises(HarnessError, match="not running"):
        tools["oob_new_url"].handler()
    with pytest.raises(HarnessError, match="has not been started"):
        tools["oob_poll"].handler()
    stopped = json.loads(tools["oob_stop"].handler())
    assert stopped["running"] is False


def test_probe_and_oob_tools_are_in_readonly_belt(tmp_path):
    h = _harness(tmp_path, ["http://app.test"])
    readonly = {
        tool.name for tool in build_tools(h, ToolOptions(readonly=True, include_agent_tools=False))
    }
    assert "http_diff" in readonly
    for name in ("oob_start", "oob_new_url", "oob_poll", "oob_stop"):
        assert name in readonly
    assert "kaiken_set" not in readonly
    assert "spawn_agent" not in readonly
