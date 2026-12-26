"""Phase 6.8: one traffic history for HTTP, browser, shell and HAR import."""

from __future__ import annotations

import json
import socket
import sys
import threading
import time
from pathlib import Path

import pytest

from kaiken import egress, gates, traffic
from kaiken.browser import BrowserSession
from kaiken.cli import main as cli_main
from kaiken.errors import HarnessError
from kaiken.redact import MASKED_BY
from kaiken.scope import ScopePolicy, ShellNetworkPolicy
from kaiken.service import Harness
from kaiken.store import read_jsonl
from kaiken.tools import _http_diff, _http_history, _http_replay, _http_request


def _case(tmp_path: Path, allow: list[str], *, budget: int = 20) -> Harness:
    h = Harness(tmp_path)
    h.init(name="Traffic case")
    h.set_field("scope.authorization", "Self-owned test target")
    h.set_field("scope.allow", json.dumps(allow))
    h.set_field("scope.budget", json.dumps({"max_requests": budget}))
    h.set_field("scope.rules", json.dumps(["read-only checks"]))
    return h


def _log(h: Harness) -> list[dict]:
    path = h.store.evidence_path()
    if not path.is_file():
        return []
    return list(read_jsonl(path))


def _raw_log(h: Harness) -> str:
    return h.store.evidence_path().read_text(encoding="utf-8")


# ---- unified via field ------------------------------------------------------


def test_http_traffic_records_via_http_and_history_replay_diff_keep_working(tmp_path, http_server):
    h = _case(tmp_path, [f"{http_server.url}/api"])
    out = _http_request(h, url="/api/orders?id=1")
    assert "Request ID: REQ-1" in out
    out2 = _http_request(h, url="/api/orders?id=2")
    assert "Request ID: REQ-2" in out2
    entries = _log(h)
    assert [e["via"] for e in entries] == ["http", "http"]
    assert [e["id"] for e in entries] == ["REQ-1", "REQ-2"]

    history = _http_history(h)
    assert "via=http" in history
    assert "REQ-1" in history and "REQ-2" in history

    replay = _http_replay(h, request_id="REQ-1", url="/api/echo?again=1")
    assert replay.startswith("HTTP 200")
    assert "Request ID: REQ-3" in replay
    assert _log(h)[-1]["via"] == "http"

    diff = json.loads(_http_diff(h, baseline_id="REQ-1", comparison_id="REQ-2"))
    assert diff["status_codes"] == {"baseline": 200, "comparison": 200}
    assert diff["body_equal"] is False


def test_browser_observations_join_the_same_log_masked(tmp_path):
    h = _case(tmp_path, ["http://127.0.0.1:9/api"])
    session = BrowserSession(
        tmp_path / "artifacts",
        ScopePolicy(h),
    )
    session._observed = [
        {
            "method": "GET",
            "url": "http://127.0.0.1:9/api/orders?token=SECRETTOKEN123",
            "resource_type": "document",
        },
        {
            "method": "POST",
            "url": "http://127.0.0.1:9/api/checkout?password=SECRETPASS123",
            "resource_type": "xhr",
        },
        {
            "method": "GET",
            "url": "http://127.0.0.1:9/api/orders?token=SECRETTOKEN123",
            "resource_type": "fetch",
        },
    ]
    report, _surface = session._take_observed_report()
    assert "Page-load requests" in report
    entries = _log(h)
    assert len(entries) == 2  # duplicate method+url collapsed in this batch
    assert {e["via"] for e in entries} == {"browser"}
    assert [e["id"] for e in entries] == ["REQ-1", "REQ-2"]
    assert entries[0]["request"]["method"] == "GET"
    assert entries[0]["request"]["identity"] == ""
    assert entries[1]["request"]["method"] == "POST"
    raw = _raw_log(h)
    assert "SECRETTOKEN123" not in raw
    assert "SECRETPASS123" not in raw
    assert all(e["masked_by"] == MASKED_BY for e in entries)
    assert entries[0]["visibility"] == "partial"
    assert "method and URL only" in entries[0]["note"]

    history = _http_history(h)
    assert "via=browser" in history
    assert "REQ-1" in history
    # A browser write observation is partial and cannot be replayed blindly.
    with pytest.raises(HarnessError, match="partial visibility"):
        _http_replay(h, request_id="REQ-2")


# ---- shell relay traffic ----------------------------------------------------


class _TcpEcho:
    def __init__(self) -> None:
        self.sock = socket.create_server(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self) -> None:
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._run, args=(conn,), daemon=True).start()

    def _run(self, conn: socket.socket) -> None:
        with conn:
            while data := conn.recv(65536):
                conn.sendall(data)

    def close(self) -> None:
        self.sock.close()


def _free_port() -> int:
    with socket.create_server(("127.0.0.1", 0)) as sock:
        return sock.getsockname()[1]


def _relay_env(tmp_path, http_server, monkeypatch, *, status: int = 200):
    port = _free_port()
    h = _case(tmp_path, [f"http://127.0.0.1:{port}"], budget=5)
    h.approve("shell-network", "Sandbox proof on local lab", approved_by="Mantaka")
    table = {("127.0.0.1", port): http_server.port if status == 200 else _TlsTargetPort.take()}
    real = egress._dial

    async def fake(host, port):
        if (host, port) not in table:
            raise OSError("unreachable")
        return await real("127.0.0.1", table[(host, port)])

    monkeypatch.setattr(egress, "_dial", fake)
    plan = egress.RoutePlan([("127.0.0.1", "127.0.0.1", port)], {}, [])
    events: list[dict] = []

    def on_traffic(event: dict) -> None:
        events.append(event)
        traffic.record_shell_event(h, event)

    side = egress.SandboxEgress(
        egress.relay_command([sys.executable, "-u"], plan),
        ShellNetworkPolicy(h),
        on_traffic=on_traffic,
    )
    side.start()
    return h, side, port, events


class _TlsTargetPort:
    echo: _TcpEcho | None = None

    @classmethod
    def take(cls) -> int:
        if cls.echo is None:
            cls.echo = _TcpEcho()
        return cls.echo.port


def _wait_for(predicate, timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.02)
    raise AssertionError("condition not met in time")


def test_shell_relay_records_plain_http_method_url_status_masked(
    tmp_path, http_server, monkeypatch
):
    h, side, port, _events = _relay_env(tmp_path, http_server, monkeypatch)
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=10) as conn:
            request = (
                f"GET /api/orders?id=2 HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{port}\r\n"
                f"Cookie: sid=SECRETCOOKIE99\r\n"
                f"Authorization: Bearer SECRETBEARER99\r\n"
                f"Connection: close\r\n\r\n"
            ).encode()
            conn.sendall(request)
            data = b""
            while chunk := conn.recv(65536):
                data += chunk
        assert b"200" in data.split(b"\r\n", 1)[0]
        _wait_for(lambda: len(_log(h)) >= 1)
        entries = _log(h)
        assert len(entries) == 1
        entry = entries[0]
        assert entry["via"] == "shell"
        assert entry["id"] == "REQ-1"
        assert entry["request"]["method"] == "GET"
        assert entry["request"]["url"] == f"http://127.0.0.1:{port}/api/orders?id=2"
        assert entry["response"]["status"] == 200
        assert entry["visibility"] == "partial"
        assert "not captured" in entry["note"]
        assert entry["request"]["body"] == ""
        assert entry["response"]["body"] == ""
        assert entry["masked_by"] == MASKED_BY
        raw = _raw_log(h)
        assert "SECRETCOOKIE99" not in raw and "SECRETBEARER99" not in raw
        assert "via=shell" in _http_history(h)
        # Each shell connection spends one request from the case budget.
        assert h.case()["usage"]["http_requests"] == 1
    finally:
        side.close()


def test_shell_relay_records_tls_metadata_only_without_inventing_bodies(
    tmp_path, http_server, monkeypatch
):
    h, side, port, _events = _relay_env(tmp_path, http_server, monkeypatch, status=503)
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=10) as conn:
            conn.sendall(b"\x16\x03\x01\x02\x00" + b"\x00" * 20)
            conn.recv(65536)
        _wait_for(lambda: len(_log(h)) >= 1)
        entry = _log(h)[0]
        assert entry["via"] == "shell"
        assert entry["request"]["method"] == "TLS"
        assert entry["request"]["url"] == f"https://127.0.0.1:{port}/"
        assert entry["visibility"] == "host_only"
        assert "host and port only" in entry["note"]
        assert "response" not in entry  # no status, headers or body invented
        assert entry["request"]["body"] == ""
        assert entry["request"]["headers"] == {}
        assert "via=shell" in _http_history(h)
        with pytest.raises(HarnessError, match="partial visibility"):
            _http_replay(h, request_id=entry["id"])
    finally:
        side.close()
        if _TlsTargetPort.echo is not None:
            _TlsTargetPort.echo.close()
            _TlsTargetPort.echo = None


# ---- HAR import -------------------------------------------------------------


def _write_har(path: Path, entries: list[dict]) -> Path:
    path.write_text(json.dumps({"log": {"version": "1.2", "entries": entries}}), encoding="utf-8")
    return path


def _har_entry(
    url: str,
    method: str = "GET",
    *,
    req_headers=None,
    resp_status: int = 200,
    resp_body: str = '{"ok": true}',
    req_body: str | None = None,
) -> dict:
    entry = {
        "startedDateTime": "2026-12-26T10:00:00.000Z",
        "time": 12.5,
        "request": {
            "method": method,
            "url": url,
            "httpVersion": "HTTP/1.1",
            "headers": [{"name": n, "value": v} for n, v in (req_headers or [])],
            "queryString": [],
            "headersSize": -1,
            "bodySize": -1,
        },
        "response": {
            "status": resp_status,
            "statusText": "OK",
            "httpVersion": "HTTP/1.1",
            "headers": [
                {"name": "Content-Type", "value": "application/json"},
                {"name": "Set-Cookie", "value": "sid=HARSETSECRET; HttpOnly"},
            ],
            "content": {"size": len(resp_body), "mimeType": "application/json", "text": resp_body},
            "redirectURL": "",
            "headersSize": -1,
            "bodySize": len(resp_body),
        },
        "cache": {},
        "timings": {"send": 1, "wait": 5, "receive": 6},
    }
    if req_body is not None:
        entry["request"]["postData"] = {
            "mimeType": "application/json",
            "text": req_body,
        }
    return entry


def test_import_har_masks_annotates_scope_and_uses_unified_tools(
    tmp_path, http_server, monkeypatch
):
    h = _case(tmp_path, [f"{http_server.url}/api"])
    har_path = _write_har(
        tmp_path / "clickthrough.har",
        [
            _har_entry(
                f"{http_server.url}/api/orders?api_key=HARQUERYSECRET",
                req_headers=[
                    ("Authorization", "Bearer HARTOKEN123"),
                    ("Cookie", "sid=HARCOOKIE123"),
                    ("X-User", "alice"),
                ],
                req_body='{"password": "HARPASS123", "note": "keep"}',
                resp_body='{"order": 2, "api_key": "HARRESPSECRET", "note": "kept"}',
            ),
            _har_entry(f"{http_server.url}/api/echo?x=1"),
            _har_entry("https://outside.example.test/api/private?token=OUTSECRET"),
        ],
    )

    # No outbound sockets are opened during import.
    def no_connect(*_args, **_kwargs):
        raise AssertionError("import_har must not open network connections")

    monkeypatch.setattr(socket.socket, "connect", no_connect)

    out = h.import_har(str(har_path))
    assert "Imported 3 HAR entries" in out
    assert "via=har" in out
    assert "2 in scope" in out and "1 out of scope" in out

    entries = _log(h)
    assert [e["id"] for e in entries] == ["REQ-1", "REQ-2", "REQ-3"]
    assert {e["via"] for e in entries} == {"har"}
    assert {e["masked_by"] for e in entries} == {MASKED_BY}
    first, second, third = entries
    assert first["source"] == "har:clickthrough.har#0"
    assert second["source"] == "har:clickthrough.har#1"
    assert third["source"] == "har:clickthrough.har#2"
    assert first["scope_status"] == "in_scope"
    assert second["scope_status"] == "in_scope"
    assert third["scope_status"] == "out_of_scope"
    assert first["request"]["method"] == "GET"
    assert first["request"]["identity"] == ""
    assert first["request"]["headers"]["X-User"] == "alice"
    assert "[redacted" in first["request"]["headers"]["Authorization"]
    assert "[redacted" in first["request"]["headers"]["Cookie"]
    assert first["response"]["status"] == 200
    assert "[redacted" in first["response"]["headers"]["Set-Cookie"]
    assert first["response"]["body"].startswith("{")
    raw = _raw_log(h)
    for secret in (
        "HARQUERYSECRET",
        "HARTOKEN123",
        "HARCOOKIE123",
        "HARPASS123",
        "HARRESPSECRET",
        "HARSETSECRET",
        "OUTSECRET",
    ):
        assert secret not in raw, secret

    history = _http_history(h)
    assert "via=har" in history
    assert history.count("via=har") == 3
    assert "REQ-1" in history and "REQ-3" in history

    # replay and diff work over imported ids; replay sends a fresh REQ-4 via http
    monkeypatch.undo()
    replay = _http_replay(h, request_id="REQ-2")
    assert replay.startswith("HTTP 200")
    assert "Request ID: REQ-4" in replay
    assert _log(h)[-1]["via"] == "http"

    diff = json.loads(_http_diff(h, baseline_id="REQ-1", comparison_id="REQ-2"))
    assert diff["status_codes"] == {"baseline": 200, "comparison": 200}

    # Imported in-scope read-only routes join the surface ledger and coverage.
    summary = h.surface_summary()
    paths = {ep["path"] for ep in summary["endpoints"]}
    assert "/api/orders" in paths and "/api/echo" in paths
    by_path = {ep["path"]: ep for ep in summary["endpoints"]}
    assert by_path["/api/orders"]["status"] == "untested"
    assert by_path["/api/echo"]["status"] == "tested"  # replayed as REQ-4 via http
    assert summary["untested"] >= 1

    # Re-import is idempotent on source references.
    again = h.import_har(str(har_path))
    assert "Imported 0 HAR entries" in again
    assert "3 duplicate" in again
    assert len(_log(h)) == 4


def test_har_import_caps_size_and_entry_count(tmp_path, monkeypatch):
    h = _case(tmp_path, ["http://127.0.0.1:9"])
    assert traffic.HAR_MAX_BYTES == 32 * 1024 * 1024
    assert traffic.HAR_MAX_ENTRIES == 2000

    big = tmp_path / "big.har"
    big.write_text("x" * 100, encoding="utf-8")
    monkeypatch.setattr(traffic, "HAR_MAX_BYTES", 50)
    with pytest.raises(HarnessError, match="larger than"):
        h.import_har(str(big))
    monkeypatch.undo()

    many = _write_har(
        tmp_path / "many.har", [_har_entry(f"http://127.0.0.1:9/api/{i}") for i in range(6)]
    )
    monkeypatch.setattr(traffic, "HAR_MAX_ENTRIES", 5)
    with pytest.raises(HarnessError, match="entry limit"):
        h.import_har(str(many))
    assert _log(h) == []


def test_har_import_rejects_malformed_files_and_missing_path(tmp_path):
    h = _case(tmp_path, ["http://127.0.0.1:9"])
    with pytest.raises(HarnessError, match="not found"):
        h.import_har(str(tmp_path / "missing.har"))

    bad_json = tmp_path / "bad.har"
    bad_json.write_text("{not json", encoding="utf-8")
    with pytest.raises(HarnessError, match="not valid JSON"):
        h.import_har(str(bad_json))

    no_log = tmp_path / "nolog.har"
    no_log.write_text(json.dumps({"foo": 1}), encoding="utf-8")
    with pytest.raises(HarnessError, match=r"log\.entries"):
        h.import_har(str(no_log))

    bad_entries = tmp_path / "badentries.har"
    bad_entries.write_text(json.dumps({"log": {"entries": "nope"}}), encoding="utf-8")
    with pytest.raises(HarnessError, match=r"log\.entries"):
        h.import_har(str(bad_entries))
    assert _log(h) == []


def test_cli_import_har_command(tmp_path, http_server, capsys):
    h = _case(tmp_path, [f"{http_server.url}/api"])
    har_path = _write_har(tmp_path / "cli.har", [_har_entry(f"{http_server.url}/api/orders")])
    code = cli_main(["import-har", str(har_path), "--path", str(tmp_path)])
    assert code == 0
    out = capsys.readouterr().out
    assert "Imported 1 HAR entries" in out
    assert _log(h)[0]["via"] == "har"


def test_imported_traffic_is_a_lead_and_not_recorded_proof(tmp_path):
    h = Harness(tmp_path)
    h.init()
    h.set_field("scope.authorization", "Own lab")
    h.set_field("scope.allow", json.dumps(["http://127.0.0.1:9"]))
    h.set_field("scope.budget", json.dumps({"max_requests": 10}))
    h.set_field("scope.rules", json.dumps(["read-only"]))

    def entry(order: int) -> dict:
        return {
            "request": {"method": "GET", "url": f"http://127.0.0.1:9/api/orders?id={order}"},
            "response": {"status": 200, "content": {"text": f'{{"owner":"user-{order}"}}'}},
        }

    (tmp_path / "c.har").write_text(
        json.dumps({"log": {"entries": [entry(2), entry(1)]}}), encoding="utf-8"
    )
    h.import_har("c.har")
    h.add_hypothesis(
        title="t",
        bug_class="IDOR",
        target="GET /api/orders on http://127.0.0.1:9",
        why="w",
        impact="i",
        test_plan="p",
        severity="high",
    )
    for rid, role in (("REQ-1", "attack"), ("REQ-2", "control")):
        h.add_evidence(kind="http", summary=role, hypothesis_id="H-1", request_id=rid, role=role)
    h.prove_hypothesis("H-1", "Proof.", ["E-1", "E-2"], severity="high")
    check = gates.prove_evidence(h.case())
    assert check.ok is False
    assert "REQ-1" in check.message and "http_replay" in check.message
    assert all(item["recorded"] is False for item in h.case()["evidence"])
