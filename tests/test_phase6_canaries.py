"""Planted secret canaries: owner-only value, private store, hash-only matching, proof."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

import pytest

from kaiken import canaries
from kaiken.canaries import CANARY_RE, generate_canary, hash_canary, scan_text
from kaiken.cli import EXIT_OK, main
from kaiken.errors import HarnessError
from kaiken.service import Harness
from kaiken.tools import ToolOptions, _http_request, build_tools

CANARY_VALUE_RE = re.compile(r"GQCNRY-[0-9a-f]{32}")


class _CanaryHandler(BaseHTTPRequestHandler):
    server_version = "KaikenCanaryMock/1.0"

    def log_message(self, format, *args):
        return

    def _send(self, status: int, body: str, headers: dict[str, str] | None = None) -> None:
        data = body.encode("utf-8")
        self.send_response(status)
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:
        path = urlsplit(self.path).path
        value = getattr(self.server, "canary", "")  # type: ignore[attr-defined]
        if path == "/leak-body":
            self._send(200, f"<html>config debug: api canary {value} end</html>")
        elif path == "/leak-header":
            self._send(200, "clean body", {"X-Canary-Leak": value, "X-Other": "ok"})
        elif path == "/near-miss":
            near_shape = "GQCNRY-" + ("0" * 32)
            malformed = "gqcnry-" + value.split("-", 1)[-1]
            short = "GQCNRY-" + "a" * 31
            self._send(
                200,
                f"<html>{near_shape} {malformed} {short} not ours</html>",
            )
        elif path == "/clean":
            self._send(200, "<html>nothing secret here</html>")
        else:
            self._send(404, "not found")


@pytest.fixture
def canary_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _CanaryHandler)
    server.canary = ""  # type: ignore[attr-defined]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address[:2]
    try:
        yield f"http://{host}:{port}", server
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def _scoped(tmp_path, base_url: str, *, budget: int = 30) -> Harness:
    h = Harness(tmp_path)
    h.init(track="bounty", mode="pro")
    h.set_field("scope.authorization", "Self-owned local test range")
    h.set_field("scope.allow", [base_url])
    h.set_field("scope.budget", {"max_requests": budget})
    h.set_field("scope.rules", ["Read-only tests on the local lab"])
    return h


def _owner_add(
    tmp_path,
    capsys,
    *,
    name: str = "Debug canary",
    notes: str = "placed in debug page",
    location: str = "GET /debug",
) -> tuple[str, str]:
    assert (
        main(
            [
                "canary",
                "add",
                "--path",
                str(tmp_path),
                "--name",
                name,
                "--notes",
                notes,
                "--location",
                location,
            ]
        )
        == EXIT_OK
    )
    out = capsys.readouterr().out
    values = CANARY_VALUE_RE.findall(out)
    assert len(set(values)) == 1
    return values[0], out


def _disk_text(tmp_path) -> str:
    return "\n".join(
        path.read_text(encoding="utf-8", errors="replace")
        for path in tmp_path.rglob("*")
        if path.is_file()
    )


def test_generated_canary_shape_and_hash_are_fixed():
    first = generate_canary()
    second = generate_canary()
    assert CANARY_RE.fullmatch(first)
    assert first.startswith("GQCNRY-") and len(first) == 39
    assert first != second
    assert hash_canary(first) == hashlib.sha256(first.encode("ascii")).hexdigest()
    assert len(hash_canary(first)) == 64


def test_cli_add_shows_value_once_and_stores_only_hash(tmp_path, capsys):
    Harness(tmp_path).init(name="Canary case")
    value, out = _owner_add(tmp_path, capsys)
    assert out.count(value) == 1
    assert "CAN-1" in out
    assert "shown once" in out.lower()
    store_text = (tmp_path / ".kaiken" / "canaries.json").read_text(encoding="utf-8")
    assert value not in store_text
    data = json.loads(store_text)
    assert value not in json.dumps(data)
    items = data["cases"][Harness(tmp_path).case()["id"]]["items"]
    assert len(items) == 1
    item = items[0]
    assert item["id"] == "CAN-1"
    assert item["name"] == "Debug canary"
    assert item["notes"] == "placed in debug page"
    assert item["location"] == "GET /debug"
    assert item["sha256"] == hashlib.sha256(value.encode("ascii")).hexdigest()
    assert set(item) == {"id", "name", "notes", "location", "sha256", "created_at"}
    assert value not in _disk_text(tmp_path)
    assert value not in json.dumps(Harness(tmp_path).case())


def test_cli_list_and_remove_never_show_value(tmp_path, capsys):
    Harness(tmp_path).init(name="Canary case")
    value, _ = _owner_add(tmp_path, capsys)
    capsys.readouterr()
    assert main(["canary", "list", "--path", str(tmp_path)]) == EXIT_OK
    listed = capsys.readouterr().out
    assert "CAN-1" in listed and "Debug canary" in listed and "GET /debug" in listed
    assert value not in listed
    assert main(["canary", "remove", "CAN-1", "--path", str(tmp_path)]) == EXIT_OK
    removed = capsys.readouterr().out
    assert "CAN-1" in removed and value not in removed
    assert value not in _disk_text(tmp_path)
    assert main(["canary", "list", "--path", str(tmp_path)]) == EXIT_OK
    assert "CAN-1" not in capsys.readouterr().out
    with pytest.raises(HarnessError, match="no canary"):
        canaries.remove_canary(Harness(tmp_path), "CAN-1")


def test_canary_tool_exposes_list_remove_check_and_owner_only_add(tmp_path, capsys):
    h = Harness(tmp_path)
    h.init(name="Tool canary case")
    tools = {tool.name: tool for tool in build_tools(h, ToolOptions())}
    assert "canary" in tools
    tool = tools["canary"]
    out = json.loads(tool.handler(action="add", name="Owner made"))
    text = json.dumps(out)
    assert "kaiken canary add" in text
    assert "Owner made" in text
    assert "GQCNRY-" not in text
    assert "owner" in text.lower()
    assert json.loads(tool.handler(action="list"))["items"] == []
    value, _ = _owner_add(tmp_path, capsys, name="Owner made")
    capsys.readouterr()
    listed = json.loads(tool.handler(action="list"))
    assert [item["id"] for item in listed["items"]] == ["CAN-1"]
    assert value not in json.dumps(listed)
    removed = json.loads(tool.handler(action="remove", canary_id="CAN-1"))
    assert removed["removed"]["id"] == "CAN-1"
    with pytest.raises(HarnessError, match="action must be one of"):
        tool.handler(action="make")


def test_hash_match_uses_constant_time_compare(tmp_path, capsys, monkeypatch):
    h = Harness(tmp_path)
    h.init(name="Compare case")
    value, _ = _owner_add(tmp_path, capsys)
    capsys.readouterr()
    items = canaries.load_case_canaries(h)
    seen: list[tuple[str, str]] = []
    real = hmac.compare_digest

    def wrapper(left, right):
        seen.append((left, right))
        return real(left, right)

    monkeypatch.setattr(canaries.hmac, "compare_digest", wrapper)
    safe, hits = scan_text(f"before {value} after", items)
    assert [hit.canary_id for hit in hits] == ["CAN-1"]
    assert seen and seen[0][0] == hash_canary(value)
    assert value not in safe and "CAN-1" in safe


def test_http_response_hit_is_redacted_and_creates_engine_proof(tmp_path, canary_server, capsys):
    base, server = canary_server
    h = _scoped(tmp_path, base)
    value, _ = _owner_add(tmp_path, capsys)
    capsys.readouterr()
    server.canary = value
    text = _http_request(h, url=f"{base}/leak-body")
    assert value not in text
    assert "CAN-1" in text
    case = h.case()
    assert value not in json.dumps(case)
    assert len(case["engine_proofs"]) == 1
    proof = case["engine_proofs"][0]
    assert proof["checker"] == "canary"
    assert proof["verdict"] == "confirmed"
    assert proof["request_ids"] == ["REQ-1"]
    assert proof["details"]["canary_id"] == "CAN-1"
    evidence = [item for item in case["evidence"] if item.get("engine_proof_id") == proof["id"]]
    assert len(evidence) == 1
    assert evidence[0]["role"] == "attack"
    assert evidence[0]["request_id"] == "REQ-1"
    assert evidence[0]["decided_by_code"] is True
    assert value not in _disk_text(tmp_path)
    log_text = (tmp_path / ".kaiken" / "evidence" / "http.jsonl").read_text(encoding="utf-8")
    assert value not in log_text and "CAN-1" in log_text
    entries = [json.loads(line) for line in log_text.splitlines() if line.strip()]
    stored_body = (
        tmp_path / ".kaiken" / "evidence" / entries[-1]["response"]["body_file"]
    ).read_text(encoding="utf-8")
    assert value not in stored_body
    assert "[canary CAN-1 redacted]" in stored_body


def test_http_header_hit_is_redacted_and_recorded(tmp_path, canary_server, capsys):
    base, server = canary_server
    h = _scoped(tmp_path, base)
    value, _ = _owner_add(tmp_path, capsys)
    capsys.readouterr()
    server.canary = value
    text = _http_request(h, url=f"{base}/leak-header")
    assert value not in text
    assert "CAN-1" in text
    assert "X-Canary-Leak" in text
    case = h.case()
    assert len(case["engine_proofs"]) == 1
    assert case["engine_proofs"][0]["request_ids"] == ["REQ-1"]
    assert value not in _disk_text(tmp_path)
    log_text = (tmp_path / ".kaiken" / "evidence" / "http.jsonl").read_text(encoding="utf-8")
    assert value not in log_text


def test_near_miss_and_unrelated_response_do_not_match(tmp_path, canary_server, capsys):
    base, server = canary_server
    h = _scoped(tmp_path, base)
    _owner_add(tmp_path, capsys)
    capsys.readouterr()
    safe_value = "GQCNRY-" + "0" * 32
    server.canary = safe_value
    text = _http_request(h, url=f"{base}/near-miss")
    assert safe_value in text
    _http_request(h, url=f"{base}/clean")
    assert h.case()["engine_proofs"] == []
    assert h.case()["evidence"] == []


def test_explicit_check_scans_recorded_traffic_and_dedupes(tmp_path, canary_server, capsys):
    base, server = canary_server
    h = _scoped(tmp_path, base)
    value, _ = _owner_add(tmp_path, capsys)
    capsys.readouterr()
    server.canary = value
    tool = next(tool for tool in build_tools(h, ToolOptions()) if tool.name == "canary")
    _http_request(h, url=f"{base}/leak-body")
    first = json.loads(tool.handler(action="check", request_id="REQ-1"))
    assert len(h.case()["engine_proofs"]) == 1
    assert first["matches"][0]["already_recorded"] is True
    # Simulate an older recorded answer that was stored before this canary was added.
    log_path = tmp_path / ".kaiken" / "evidence" / "http.jsonl"
    case_id = h.case()["id"]
    entry = {
        "id": "REQ-9",
        "case": case_id,
        "ts": "2026-01-01T00:00:00+00:00",
        "request": {"method": "GET", "url": f"{base}/old"},
        "response": {"status": 200, "headers": {}, "body": f"old answer {value}"},
    }
    with log_path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(entry) + "\n")
    second = json.loads(tool.handler(action="check", request_id="REQ-9"))
    assert len(h.case()["engine_proofs"]) == 2
    assert second["matches"][0]["request_id"] == "REQ-9"
    assert second["matches"][0]["already_recorded"] is False
    assert value not in json.dumps(second)
    proof = h.case()["engine_proofs"][-1]
    assert proof["request_ids"] == ["REQ-9"]
    again = json.loads(tool.handler(action="check", request_id="REQ-9"))
    assert again["matches"][0]["already_recorded"] is True
    assert len(h.case()["engine_proofs"]) == 2


def test_scan_is_bounded_for_huge_bodies_and_many_candidates(tmp_path, capsys, monkeypatch):
    h = Harness(tmp_path)
    h.init(name="Bound case")
    value, _ = _owner_add(tmp_path, capsys)
    capsys.readouterr()
    items = canaries.load_case_canaries(h)
    # A value late in a large body is found. Leaving it readable there was a leak.
    safe, hits = scan_text("x" * 500_050 + value, items)
    assert [hit.canary_id for hit in hits] == ["CAN-1"] and value not in safe
    # Hashing stops at the cap. Look-alikes after it are masked without a hash check.
    noise = " ".join("GQCNRY-" + f"{index:032x}" for index in range(canaries.MAX_CANDIDATES + 5))
    hashed: list[str] = []
    real = canaries.hash_canary
    monkeypatch.setattr(canaries, "hash_canary", lambda item: hashed.append(item) or real(item))
    bounded, bounded_hits = scan_text(noise + " " + value, items)
    assert len(hashed) == canaries.MAX_CANDIDATES
    assert bounded_hits == [] and value not in bounded
    assert bounded.startswith("GQCNRY-" + "0" * 32)
