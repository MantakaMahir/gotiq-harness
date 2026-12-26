"""MCP HTTP and surface tools through a real MCP client and a local HTTP server."""

from __future__ import annotations

import asyncio
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace
from urllib.parse import urlparse

import pytest

pytest.importorskip("mcp")

from mcp import Client

from kaiken.mcp_server import build_server

SPEC_PATHS = {
    "/users/v1": {"get": {}},
    "/users/v1/_debug": {"get": {}},
    "/createdb": {"get": {}},
    "/private": {"get": {}},
    "/users/v1/login": {"post": {}},
}


class _Handler(BaseHTTPRequestHandler):
    server_version = "KaikenMcpLab/1.0"

    def log_message(self, format, *args):
        return

    def _send(self, status: int, body: str, content_type: str = "application/json") -> None:
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _handle(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        if length:
            self.rfile.read(length)
        path = urlparse(self.path).path
        self.server.records.append(  # type: ignore[attr-defined]
            {
                "method": self.command,
                "path": self.path,
                "authorization": self.headers.get("Authorization") or "",
            }
        )
        if path == "/openapi.json":
            spec = {"openapi": "3.0.3", "paths": SPEC_PATHS, "servers": [{"url": ""}]}
            self._send(200, json.dumps(spec))
        elif path in ("/users/v1", "/users/v1/_debug"):
            self._send(200, json.dumps({"ok": True, "path": path}))
        elif path == "/order":
            auth = self.headers.get("Authorization") or ""
            if auth == "Bearer alice-session-token-111":
                self._send(200, json.dumps({"id": 1, "owner": "alice"}))
            elif auth == "Bearer bob-session-token-222":
                self._send(200, json.dumps({"id": 1, "owner": "bob"}))
            else:
                self._send(401, "unauthorized", "text/plain")
        else:
            self._send(404, "not found", "text/plain")

    do_GET = _handle
    do_POST = _handle


@pytest.fixture
def lab():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    server.records = []  # type: ignore[attr-defined]
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01})
    thread.start()
    try:
        host, port = server.server_address[:2]
        yield SimpleNamespace(
            url=f"http://{host}:{port}",
            records=server.records,  # type: ignore[attr-defined]
        )
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


async def _call(client, name: str, arguments: dict | None = None) -> tuple[bool, str]:
    result = await client.call_tool(name, arguments or {})
    text = "\n".join(getattr(item, "text", "") for item in result.content)
    return bool(result.is_error), text


async def _set_scope(client, base: str, budget: int = 10, deny: list[str] | None = None) -> None:
    fields = [
        ("scope.authorization", "Self-owned local MCP lab"),
        ("scope.allow", json.dumps([base])),
        ("scope.budget", json.dumps({"max_requests": budget})),
        ("scope.rules", json.dumps(["read-only payloads only"])),
    ]
    if deny is not None:
        fields.append(("scope.deny", json.dumps(deny)))
    for field, value in fields:
        is_error, text = await _call(client, "kaiken_set", {"field": field, "value": value})
        assert is_error is False, text


def test_mcp_http_request_logs_tracks_surface_and_enforces_scope(tmp_path, lab):
    async def scenario() -> None:
        async with Client(build_server(tmp_path)) as client:
            assert (await _call(client, "kaiken_init", {"name": "MCP HTTP"}))[0] is False
            await _set_scope(client, lab.url, deny=[lab.url + "/private"])

            is_error, text = await _call(client, "kaiken_http_request", {"url": "/openapi.json"})
            assert is_error is False, text
            assert "HTTP 200" in text
            assert "Request ID: REQ-1" in text
            assert "Discovered 4 read-only API endpoint(s) from API docs." in text

            is_error, text = await _call(client, "kaiken_surface")
            assert is_error is False, text
            summary = json.loads(text)
            assert summary["total"] == 4
            by_path = {ep["path"]: ep for ep in summary["endpoints"]}
            assert set(by_path) == {"/users/v1", "/users/v1/_debug", "/createdb", "/users/v1/login"}
            assert "/private" not in by_path
            assert by_path["/users/v1/login"]["status"] == "skipped"
            assert "needs approval" in by_path["/users/v1/login"]["skip_reason"]
            assert by_path["/createdb"]["status"] == "skipped"
            assert by_path["/users/v1"]["status"] == "untested"

            is_error, text = await _call(client, "kaiken_http_request", {"url": "/users/v1"})
            assert is_error is False, text
            assert "Request ID: REQ-2" in text
            assert "1 endpoint(s) still untested." in text

            is_error, text = await _call(client, "kaiken_http_request", {"url": "/users/v1/_debug"})
            assert is_error is False, text
            assert "Request ID: REQ-3" in text
            assert "still untested" not in text

            is_error, text = await _call(client, "kaiken_surface")
            summary = json.loads(text)
            assert summary["tested"] == 2 and summary["untested"] == 0
            by_path = {ep["path"]: ep for ep in summary["endpoints"]}
            assert by_path["/users/v1"]["request_ids"] == ["REQ-2"]
            assert by_path["/users/v1/_debug"]["request_ids"] == ["REQ-3"]

            is_error, text = await _call(client, "kaiken_http_history", {"limit": 2})
            assert is_error is False, text
            assert "REQ-2" in text and "REQ-3" in text and "REQ-1" not in text

            is_error, text = await _call(client, "kaiken_http_replay", {"request_id": "REQ-2"})
            assert is_error is False, text
            assert "Request ID: REQ-4" in text and "HTTP 200" in text

            is_error, text = await _call(
                client, "kaiken_http_request", {"url": "http://other.test/secret"}
            )
            assert is_error is True and "outside recorded scope" in text
            is_error, text = await _call(client, "kaiken_http_request", {"url": "/private"})
            assert is_error is True and "outside recorded scope" in text
            is_error, text = await _call(
                client, "kaiken_http_request", {"url": "/users/v1", "method": "POST"}
            )
            assert is_error is True and "http-write" in text

            _, case_text = await _call(client, "kaiken_case")
            assert json.loads(case_text)["usage"]["http_requests"] == 4
            assert [r["method"] for r in lab.records] == ["GET", "GET", "GET", "GET"]

    asyncio.run(scenario())


def test_mcp_http_request_respects_the_request_budget(tmp_path, lab):
    async def scenario() -> None:
        async with Client(build_server(tmp_path)) as client:
            assert (await _call(client, "kaiken_init", {"name": "Budget"}))[0] is False
            await _set_scope(client, lab.url, budget=1)
            is_error, text = await _call(client, "kaiken_http_request", {"url": "/users/v1"})
            assert is_error is False and "Request ID: REQ-1" in text
            is_error, text = await _call(client, "kaiken_http_request", {"url": "/users/v1"})
            assert is_error is True and "request budget reached (1)" in text
            assert len(lab.records) == 1

    asyncio.run(scenario())


def test_mcp_surface_import_and_test_tools(tmp_path, lab):
    async def scenario() -> None:
        async with Client(build_server(tmp_path)) as client:
            assert (await _call(client, "kaiken_init", {"name": "Surface Bridge"}))[0] is False
            await _set_scope(client, lab.url, deny=[lab.url + "/private"])

            spec_text = json.dumps(
                {"openapi": "3.0.3", "paths": SPEC_PATHS, "servers": [{"url": ""}]}
            )
            is_error, text = await _call(
                client,
                "kaiken_surface_import",
                {"document_url": lab.url + "/openapi.json", "text": spec_text},
            )
            assert is_error is False, text
            imported = json.loads(text)
            assert imported["kind"] == "openapi"
            assert imported["source"] == "openapi:/openapi.json"
            assert imported["parsed"] == 5
            assert imported["in_scope"] == 4
            assert imported["added"] == 4
            assert imported["untested"] == 2
            assert imported["note"] == ""

            is_error, text = await _call(
                client,
                "kaiken_surface_test",
                {"endpoint_id": "EP-1", "reference": "GET /users/v1 -> 200, evidence E-1"},
            )
            assert is_error is False and "Marked EP-1 tested." in text
            is_error, text = await _call(
                client,
                "kaiken_surface_test",
                {"endpoint_id": "EP-1", "reference": "again"},
            )
            assert is_error is True and "already tested" in text
            is_error, text = await _call(
                client,
                "kaiken_surface_test",
                {"endpoint_id": "EP-2", "reference": "needs AKIAABCDEFGHIJKLMNOP"},
            )
            assert is_error is True and "contains a secret" in text
            is_error, text = await _call(
                client,
                "kaiken_surface_test",
                {"endpoint_id": "EP-2", "reference": "GET /users/v1/_debug -> 200"},
            )
            assert is_error is False, text

            is_error, text = await _call(client, "kaiken_surface")
            summary = json.loads(text)
            assert summary["tested"] == 2 and summary["untested"] == 0
            by_id = {ep["id"]: ep for ep in summary["endpoints"]}
            assert by_id["EP-1"]["test_reference"] == "GET /users/v1 -> 200, evidence E-1"

            is_error, text = await _call(
                client,
                "kaiken_surface_import",
                {
                    "document_url": lab.url + "/robots.txt",
                    "text": "User-agent: *\nDisallow: /ftp\n",
                },
            )
            assert is_error is False, text
            robots = json.loads(text)
            assert robots["kind"] == "robots" and robots["added"] == 1

            sitemap = (
                '<?xml version="1.0"?><urlset>'
                f"<url><loc>{lab.url}/products</loc></url>"
                "<url><loc>http://other.test/out</loc></url>"
                "</urlset>"
            )
            is_error, text = await _call(
                client,
                "kaiken_surface_import",
                {"document_url": lab.url + "/sitemap.xml", "text": sitemap},
            )
            assert is_error is False, text
            sm = json.loads(text)
            assert sm["kind"] == "sitemap" and sm["parsed"] == 1 and sm["added"] == 1

            is_error, text = await _call(
                client,
                "kaiken_surface_import",
                {"document_url": lab.url + "/index.html", "text": "<html>hello</html>"},
            )
            assert is_error is False, text
            empty = json.loads(text)
            assert empty["parsed"] == 0 and "No read-only endpoints were parsed" in empty["note"]

            is_error, text = await _call(
                client,
                "kaiken_surface_import",
                {"document_url": "not-a-url", "text": "{}"},
            )
            assert is_error is True and "http or https URL" in text

            is_error, text = await _call(
                client,
                "kaiken_surface_import",
                {"document_url": lab.url + "/out-of-scope.json", "text": _OUT_OF_SCOPE_SPEC},
            )
            assert is_error is False, text
            out = json.loads(text)
            assert out["parsed"] == 1 and out["in_scope"] == 0 and out["added"] == 0
            assert "outside the recorded scope" in out["note"]

    asyncio.run(scenario())


def test_mcp_surface_sweep_probes_in_one_batch(tmp_path, lab):
    async def scenario() -> None:
        async with Client(build_server(tmp_path)) as client:
            assert (await _call(client, "kaiken_init", {"name": "Sweep"}))[0] is False
            await _set_scope(client, lab.url, deny=[lab.url + "/private"])
            spec_text = json.dumps(
                {"openapi": "3.0.3", "paths": SPEC_PATHS, "servers": [{"url": ""}]}
            )
            is_error, text = await _call(
                client,
                "kaiken_surface_import",
                {"document_url": lab.url + "/openapi.json", "text": spec_text},
            )
            assert is_error is False, text

            is_error, text = await _call(client, "kaiken_surface_sweep", {"limit": 5})
            assert is_error is False, text
            assert "Swept 2 of 2 untested endpoint(s); 0 still untested." in text
            assert "REQ-1  GET /users/v1 -> 200" in text
            assert "REQ-2  GET /users/v1/_debug -> 200" in text

            is_error, text = await _call(client, "kaiken_surface")
            summary = json.loads(text)
            assert summary["tested"] == 2 and summary["untested"] == 0
            by_path = {ep["path"]: ep for ep in summary["endpoints"]}
            assert by_path["/users/v1"]["request_ids"] == ["REQ-1"]
            assert by_path["/users/v1/_debug"]["request_ids"] == ["REQ-2"]

            is_error, text = await _call(client, "kaiken_surface_sweep")
            assert is_error is False
            assert text == "No untested read-only API endpoints. Use kaiken_surface for the ledger."

    asyncio.run(scenario())


_OUT_OF_SCOPE_SPEC = json.dumps(
    {
        "openapi": "3.0.3",
        "paths": {"/x": {"get": {}}},
        "servers": [{"url": "/private"}],
    }
)


def test_mcp_http_diff_and_replay_with_headers(tmp_path, lab):
    async def scenario() -> None:
        async with Client(build_server(tmp_path)) as client:
            assert (await _call(client, "kaiken_init", {"name": "Diff"}))[0] is False
            await _set_scope(client, lab.url)

            is_error, text = await _call(
                client,
                "kaiken_http_request",
                {"url": "/order", "headers": {"Authorization": "Bearer alice-session-token-111"}},
            )
            assert is_error is False and "Request ID: REQ-1" in text and "HTTP 200" in text
            is_error, text = await _call(
                client,
                "kaiken_http_request",
                {"url": "/order", "headers": {"Authorization": "Bearer bob-session-token-222"}},
            )
            assert is_error is False and "Request ID: REQ-2" in text
            assert [r["authorization"] for r in lab.records] == [
                "Bearer alice-session-token-111",
                "Bearer bob-session-token-222",
            ]

            is_error, text = await _call(
                client,
                "kaiken_http_diff",
                {"baseline_id": "REQ-1", "comparison_id": "REQ-2"},
            )
            assert is_error is False, text
            diff = json.loads(text)
            assert diff["request_matches"] is True
            assert diff["credentials"] == "different"
            assert diff["response_changed"] is True
            assert diff["changed_json_fields"] == [
                {"field": "owner", "baseline": "alice", "comparison": "bob"}
            ]
            assert "Bearer alice" not in text and "Bearer bob" not in text
            assert "alice-session-token-111" not in text and "bob-session-token-222" not in text

            is_error, text = await _call(client, "kaiken_http_replay", {"request_id": "REQ-1"})
            assert is_error is True and "redacted in the traffic log" in text
            is_error, text = await _call(
                client,
                "kaiken_http_replay",
                {
                    "request_id": "REQ-1",
                    "headers": {"Authorization": "Bearer alice-session-token-111"},
                },
            )
            assert is_error is False, text
            assert "Request ID: REQ-3" in text and "HTTP 200" in text
            assert lab.records[-1]["authorization"] == "Bearer alice-session-token-111"

            is_error, text = await _call(
                client, "kaiken_http_diff", {"baseline_id": "REQ-1", "comparison_id": "REQ-99"}
            )
            assert is_error is True and "no HTTP request" in text

            _, case_text = await _call(client, "kaiken_case")
            assert json.loads(case_text)["usage"]["http_requests"] == 3
            log = (tmp_path / ".kaiken" / "evidence" / "http.jsonl").read_text(encoding="utf-8")
            assert "Bearer alice" not in log and "Bearer bob" not in log
            assert "alice-session-token-111" not in log and "bob-session-token-222" not in log

    asyncio.run(scenario())
