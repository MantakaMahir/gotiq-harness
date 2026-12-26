"""Phase 6.3: code-decided checkers (base shape and each class)."""

from __future__ import annotations

import asyncio
import contextlib
import json
import re
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

import pytest

from kaiken.checkers import CHECKER_NAMES, VERDICTS, run_checker
from kaiken.errors import HarnessError
from kaiken.gates import prove_evidence
from kaiken.oob import OutOfBandListener
from kaiken.report import RECORDED_CODE_LABEL, render_report
from kaiken.service import Harness
from kaiken.tools import ToolOptions, build_tools

PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


class _VulnHandler(BaseHTTPRequestHandler):
    server_version = "KaikenVulnMock/1.0"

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
        parsed = urlsplit(self.path)
        query = parse_qs(parsed.query, keep_blank_values=True)
        self.server.records.append(self.path)  # type: ignore[attr-defined]
        if parsed.path == "/sqli":
            self._sqli(query.get("id", [""])[0])
        elif parsed.path == "/sqli_blind":
            self._sqli_blind(query.get("id", [""])[0])
        elif parsed.path == "/safe":
            value = query.get("id", [""])[0]
            self._send(200, f"<html>No results for {value}</html>")
        elif parsed.path == "/ssti":
            value = query.get("name", [""])[0]
            self._ssti(value)
        elif parsed.path == "/file":
            self._file(query.get("file", [""])[0], self.path)
        elif parsed.path == "/file_safe":
            # Bad app: resolves the missing control path to the same file too.
            value = query.get("file", [""])[0]
            if ".." in value or "%2e" in self.path.lower():
                self._send(200, PASSWD)
            else:
                self._send(200, "report body")
        elif parsed.path == "/file_encoded_only":
            self._file_encoded_only(query.get("file", [""])[0], self.path)
        elif parsed.path == "/custom_file":
            value = query.get("file", [""])[0]
            if value.endswith("/srv/secret.txt"):
                self._send(200, "CUSTOM-FILE-MARKER-12345")
            elif "gq-missing" in value:
                self._send(404, "missing")
            else:
                self._send(200, "index page")
        elif parsed.path in ("/timing", "/timing_pg", "/timing_flaky", "/timing_safe"):
            self._timing(query.get("id", [""])[0], parsed.path)
        elif parsed.path in ("/redirect", "/redirect_meta", "/redirect_safe", "/redirect_reflect"):
            self._redirect(query.get("next", [""])[0], parsed.path)
        elif parsed.path.startswith("/admin") or parsed.path == "/open_admin":
            self._admin_shape(self.path.split("?", 1)[0])
        elif parsed.path in (
            "/callback",
            "/callback_ignore",
            "/callback_control_only",
            "/cmd",
            "/cmd_strip",
        ):
            self._callback(query.get("url", query.get("cmd", [""]))[0], parsed.path)
        else:
            self._send(404, "not found")

    def _fetch_quiet(self, url: str) -> None:
        with contextlib.suppress(Exception):
            _OPENER.open(url, timeout=5).read()

    def _callback(self, value: str, path: str) -> None:
        if path == "/callback":
            if value.startswith("http://127.0.0.1:") and "/oob/" in value:
                self._fetch_quiet(value)
            self._send(200, "fetched")
            return
        if path == "/callback_ignore":
            self._send(200, "ignored")
            return
        if path == "/callback_control_only":
            listener = self.server.listener  # type: ignore[attr-defined]
            issued = {item["token"] for item in listener.issued_tokens()}
            if value.startswith("http://127.0.0.1:") and value.rsplit("/", 1)[-1] not in issued:
                self._fetch_quiet(value)
            self._send(200, "ignored")
            return
        match = re.search(r"(https?://\S+?)(?:;|$|\s)", value)
        if path == "/cmd" and match:
            self._fetch_quiet(match.group(1).rstrip(";"))
            self._send(200, "ran")
            return
        if path == "/cmd_strip" and match:
            url = match.group(1).rstrip(";").split("?", 1)[0]
            self._fetch_quiet(url)
            self._send(200, "ran")
            return
        self._send(200, "no")

    def _admin_shape(self, raw_path: str) -> None:
        if raw_path.startswith("/open_admin"):
            self._send(200, "admin console")
            return
        if raw_path.startswith("/admin_safe"):
            self._send(403, "forbidden")
            return
        if raw_path in ("/admin/", "/admin;x=1", "/admin%2f", "/admin%2F"):
            self._send(200, "admin console secrets")
        elif raw_path == "/admin":
            self._send(403, "forbidden")
        else:
            self._send(404, "not found")

    def _redirect(self, value: str, path: str) -> None:
        external = value.startswith(("http://", "https://"))
        if path == "/redirect":
            if external or value.startswith("/"):
                self._send(302, "moved", {"Location": value})
            else:
                self._send(200, "home page")
        elif path == "/redirect_meta":
            if external:
                body = (
                    "<html><head>"
                    f'<meta http-equiv="refresh" content="0; url={value}">'
                    "</head><body>loading</body></html>"
                )
                self._send(200, body)
            else:
                self._send(200, "home page")
        elif path == "/redirect_safe":
            self._send(302, "moved", {"Location": "/home"})
        elif path == "/redirect_reflect":
            self._send(302, "moved", {"Location": "/login?next=" + value.replace(" ", "")})

    def _timing(self, value: str, path: str) -> None:
        if path == "/timing_safe":
            self._send(200, "ok")
            return
        match = re.search(r"(?:SLEEP|pg_sleep)\((\d+(?:\.\d+)?)\)", value, re.IGNORECASE)
        delay = float(match.group(1)) if match else 0.0
        if path == "/timing_flaky" and delay > 0:
            self.server.timing_calls += 1  # type: ignore[attr-defined]
            if self.server.timing_calls > 1:  # type: ignore[attr-defined]
                delay = 0.0
        if delay > 0:
            time.sleep(delay)
        self._send(200, "ok")

    def _file(self, value: str, raw_path: str) -> None:
        decoded = unquote(value)
        if decoded.endswith("/etc/passwd") or decoded == "/etc/passwd":
            self._send(200, PASSWD)
        elif "gq-missing" in decoded:
            self._send(404, "missing file")
        elif decoded == "report.txt":
            self._send(200, "report body")
        else:
            self._send(200, "unknown file")

    def _file_encoded_only(self, value: str, raw_path: str) -> None:
        decoded = unquote(value)
        if ".." in decoded and decoded.endswith("/etc/passwd"):
            if "%2f" in raw_path.lower():
                self._send(200, PASSWD)
            else:
                self._send(403, "blocked by filter")
        elif "gq-missing" in decoded:
            self._send(404, "missing file")
        elif decoded == "report.txt":
            self._send(200, "report body")
        else:
            self._send(200, "unknown file")

    def _ssti(self, value: str) -> None:
        curly = re.fullmatch(r"\{\{(\d+)\*(\d+)\}\}", value)
        if curly:
            self._send(200, f"<html>Hello {int(curly.group(1)) * int(curly.group(2))}</html>")
            return
        self._send(200, f"<html>Hello {value}</html>")

    def _sqli(self, value: str) -> None:
        match = re.search(r"AND '([A-Za-z0-9]+)'='([A-Za-z0-9]+)'", value)
        if match:
            if match.group(1) == match.group(2):
                self._send(200, json.dumps({"rows": ["alpha", "beta"]}))
            else:
                self._send(200, json.dumps({"rows": []}))
            return
        union = re.search(r"UNION SELECT '([A-Za-z0-9]+)'\|\|'([A-Za-z0-9]+)'", value)
        if union:
            self._send(200, json.dumps({"rows": [union.group(1) + union.group(2)]}))
            return
        if value == "1":
            self._send(200, json.dumps({"rows": ["alpha", "beta"]}))
            return
        # A database reads a doubled quote as a plain quote inside the text.
        if "'" in value.replace("''", ""):
            self._send(
                500,
                "You have an error in your SQL syntax; check the manual near your query",
            )
            return
        self._send(200, json.dumps({"rows": []}))

    def _sqli_blind(self, value: str) -> None:
        # Boolean-only injection: quotes never raise a visible database error.
        match = re.search(r"AND '([A-Za-z0-9]+)'='([A-Za-z0-9]+)'", value)
        if match:
            if match.group(1) == match.group(2):
                self._send(200, json.dumps({"rows": ["alpha", "beta"]}))
            else:
                self._send(200, json.dumps({"rows": []}))
            return
        if value == "1":
            self._send(200, json.dumps({"rows": ["alpha", "beta"]}))
            return
        self._send(200, json.dumps({"rows": []}))


@pytest.fixture
def vuln_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _VulnHandler)
    server.records = []  # type: ignore[attr-defined]
    server.timing_calls = 0  # type: ignore[attr-defined]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address[:2]
    try:
        yield f"http://{host}:{port}", server
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def _scoped(tmp_path, base_url: str, *, budget: int = 60) -> Harness:
    h = Harness(tmp_path)
    h.init(track="bounty", mode="pro")
    h.set_field("scope.authorization", "Self-owned local test range")
    h.set_field("scope.allow", [base_url])
    h.set_field("scope.budget", {"max_requests": budget})
    h.set_field("scope.rules", ["Read-only tests on the local lab"])
    return h


def _active(tmp_path, base_url: str, *, budget: int = 60) -> Harness:
    h = _scoped(tmp_path, base_url, budget=budget)
    h.approve("active-tests", "Lab active tests approved", approved_by="Owner")
    return h


def _opts() -> ToolOptions:
    return ToolOptions()


def _run(h: Harness, **kwargs) -> dict:
    return json.loads(run_checker(h, _opts(), **kwargs))


def _lead(h: Harness, target: str, *, risk: str = "read_only") -> str:
    h.add_hypothesis(
        title="SQL injection in id parameter",
        bug_class="sql injection",
        target=target,
        why="The id value is joined into a query.",
        impact="Read other rows in the database.",
        test_plan="Send quote and boolean probes with controls.",
        risk=risk,
    )
    return "H-1"


# ---- base shape -------------------------------------------------------------


def test_checker_names_and_verdicts_are_fixed():
    assert VERDICTS == ("confirmed", "not_confirmed", "unclear")
    assert set(CHECKER_NAMES) == {
        "sqli",
        "ssti",
        "path_traversal",
        "timing",
        "open_redirect",
        "path_bypass",
        "callback",
    }


def test_checker_requires_approval_for_test_input(tmp_path, vuln_server):
    base, _server = vuln_server
    h = _scoped(tmp_path, base)
    with pytest.raises(HarnessError, match=r"approved hypothesis|active-tests"):
        _run(h, checker="sqli", url=f"{base}/sqli?id=1", param="id")
    assert h.case()["usage"]["http_requests"] == 0


def test_checker_refuses_when_budget_too_small(tmp_path, vuln_server):
    base, _server = vuln_server
    h = _active(tmp_path, base, budget=4)
    with pytest.raises(HarnessError, match="budget"):
        _run(h, checker="sqli", url=f"{base}/sqli?id=1", param="id", rounds=2)
    assert h.case()["usage"]["http_requests"] == 0


def test_checker_unknown_class_is_refused(tmp_path, vuln_server):
    base, _server = vuln_server
    h = _active(tmp_path, base)
    with pytest.raises(HarnessError, match="checker must be one of"):
        _run(h, checker="made-up", url=f"{base}/safe?id=1", param="id")


def test_checker_verdict_shape_and_rounds(tmp_path, vuln_server):
    base, server = vuln_server
    h = _active(tmp_path, base)
    result = _run(h, checker="sqli", url=f"{base}/sqli?id=1", param="id")
    assert set(result) >= {"verdict", "proof_id", "evidence_ids", "checker", "rounds", "reason"}
    assert result["verdict"] in VERDICTS
    assert result["checker"] == "sqli"
    assert result["rounds"] == 2
    assert result["proof_id"] == "EP-1"
    # 6 requests per round, 2 rounds, then 4 attack and control pairs in random order.
    assert len(server.records) == 20
    assert result["evidence_ids"] == [f"E-{i}" for i in range(1, 21)]
    assert h.case()["evidence"][0]["decided_by_code"] is True
    assert h.case()["evidence"][0]["recorded"] is True
    assert h.case()["engine_proofs"][0]["verdict"] == "confirmed"


def test_checker_tool_is_exposed_for_the_own_loop(tmp_path, vuln_server):
    base, _server = vuln_server
    h = _active(tmp_path, base)
    names = {tool.name for tool in build_tools(h, ToolOptions())}
    assert "run_checker" in names
    tool = next(tool for tool in build_tools(h, ToolOptions()) if tool.name == "run_checker")
    out = json.loads(tool.handler(checker="sqli", url=f"{base}/sqli?id=1", param="id"))
    assert out["verdict"] == "confirmed"


# ---- SQL injection ----------------------------------------------------------


def test_sqli_confirmed_with_repeat_and_control(tmp_path, vuln_server):
    base, _server = vuln_server
    h = _active(tmp_path, base)
    result = _run(h, checker="sqli", url=f"{base}/sqli?id=1", param="id")
    assert result["verdict"] == "confirmed"
    assert "sql" in result["reason"].lower()
    proof = h.case()["engine_proofs"][0]
    assert proof["checker"] == "sqli" and proof["verdict"] == "confirmed"
    roles = [item["role"] for item in h.case()["evidence"]]
    assert roles.count("attack") == 1 and roles.count("control") == 1
    assert roles.count("normal") == 1 and roles.count("repeat") == 17


def test_sqli_boolean_blind_confirmed(tmp_path, vuln_server):
    base, _server = vuln_server
    h = _active(tmp_path, base)
    result = _run(h, checker="sqli", url=f"{base}/sqli_blind?id=1", param="id")
    assert result["verdict"] == "confirmed"
    assert "boolean" in result["reason"].lower()


def test_sqli_not_confirmed_on_safe_target(tmp_path, vuln_server):
    base, _server = vuln_server
    h = _active(tmp_path, base)
    result = _run(h, checker="sqli", url=f"{base}/safe?id=1", param="id")
    assert result["verdict"] == "not_confirmed"
    assert "does not prove the target is safe" in result["note"].lower()
    assert h.case()["engine_proofs"][0]["verdict"] == "not_confirmed"
    # A not-confirmed engine result can be recorded but never proves a finding.
    h.add_hypothesis(
        title="SQL injection in id parameter",
        bug_class="sql injection",
        target=f"GET {base}/safe",
        why="The id value is joined into a query.",
        impact="Read other rows.",
        test_plan="Send quote probes.",
    )
    evidence_ids = result["evidence_ids"]
    h.record_finding(
        hypothesis_id="H-1",
        proof="Agent claims injection.",
        evidence_ids=evidence_ids,
        severity="medium",
    )
    gate = prove_evidence(h.case())
    assert gate.ok is False
    assert "not_confirmed" in gate.message and "only a confirmed engine result" in gate.message


def test_sqli_confirmed_engine_proof_proves_hypothesis_and_report(tmp_path, vuln_server):
    base, _server = vuln_server
    h = _active(tmp_path, base)
    _lead(h, "GET /sqli")
    h.approve("H-1", "Lab approved this hypothesis", approved_by="Owner")
    result = _run(h, checker="sqli", url=f"{base}/sqli?id=1", param="id", hypothesis_id="H-1")
    assert result["verdict"] == "confirmed"
    out = h.prove_hypothesis(
        "H-1",
        "Quote and boolean probes reproduced with controls in 2 rounds.",
        result["evidence_ids"],
        severity="high",
        severity_reason="Reads arbitrary rows.",
        fix="Use a parameterised query.",
        verification="Repeat the probe and expect no error or boolean difference.",
    )
    assert "not accepted" not in out
    assert prove_evidence(h.case()).ok is True
    case = h.case()
    case["stage"] = "report"
    case["report"].update(
        {
            "title": "SQL injection in id",
            "severity": "high",
            "summary": "The id parameter is injectable.",
            "steps": ["Send a quote probe", "Observe the database error"],
            "impact": "Read arbitrary rows.",
            "fix": "Use a parameterised query.",
            "verification": "Repeat the probe and expect no error.",
            "hypothesis_id": "H-1",
            "evidence_ids": result["evidence_ids"],
            "coverage": "Tested GET /sqli",
            "private": True,
        }
    )
    assert RECORDED_CODE_LABEL in render_report(case)


def test_checker_evidence_cannot_be_forged_by_agent_evidence_tools(tmp_path, vuln_server):
    base, _server = vuln_server
    h = _active(tmp_path, base)
    _lead(h, f"GET {base}/safe")
    _run(h, checker="sqli", url=f"{base}/safe?id=1", param="id", hypothesis_id="")
    # The agent cannot add decided_by_code or engine fields through record_finding.
    with pytest.raises(HarnessError, match="unknown evidence field"):
        h.record_finding(
            hypothesis_id="H-1",
            evidence=[
                {
                    "kind": "request",
                    "summary": "Forged",
                    "decided_by_code": True,
                }
            ],
            proof="Forged.",
        )
    assert "engine_proofs" in h.case()
    with pytest.raises(HarnessError, match="managed by the harness"):
        h.set_field("engine_proofs", [])


def test_agent_cannot_set_engine_proofs_field(tmp_path, vuln_server):
    base, _server = vuln_server
    h = _active(tmp_path, base)
    with pytest.raises(HarnessError, match="managed by the harness"):
        h.set_field("engine_proofs.0", {"verdict": "confirmed"})
    with pytest.raises(HarnessError, match="managed by the harness"):
        h.add_item("engine_proofs", {"verdict": "confirmed"})


# ---- template injection -----------------------------------------------------


def test_ssti_confirmed_with_two_random_numbers_and_plain_control(tmp_path, vuln_server):
    base, server = vuln_server
    h = _active(tmp_path, base)
    result = _run(h, checker="ssti", url=f"{base}/ssti?name=bob", param="name")
    assert result["verdict"] == "confirmed"
    assert "template" in result["reason"].lower()
    assert len(server.records) == 6  # first engine form confirmed after 2 rounds
    attacks = [record for record in server.records if record.startswith("/ssti?name=%7B%7B")]
    assert len(attacks) == 2
    products = []
    for record in attacks:
        raw = unquote(record.split("name=", 1)[1])
        match = re.search(r"(\d+)\*(\d+)", raw)
        assert match
        a, b = int(match.group(1)), int(match.group(2))
        assert 100 <= a <= 999 and 100 <= b <= 999
        products.append(a * b)
    assert products[0] != products[1]


def test_ssti_not_confirmed_on_reflecting_page(tmp_path, vuln_server):
    base, _server = vuln_server
    h = _active(tmp_path, base, budget=80)
    result = _run(h, checker="ssti", url=f"{base}/safe?id=bob", param="id")
    assert result["verdict"] == "not_confirmed"
    assert len(result["requests"]) == 24  # 4 engine forms, 3 requests, 2 rounds


def test_ssti_planned_budget_is_checked_before_spending(tmp_path, vuln_server):
    base, _server = vuln_server
    h = _active(tmp_path, base, budget=12)
    with pytest.raises(HarnessError, match="needs 24 request"):
        _run(h, checker="ssti", url=f"{base}/ssti?name=bob", param="name")
    assert h.case()["usage"]["http_requests"] == 0


# ---- path traversal ---------------------------------------------------------


def test_path_traversal_confirmed_with_raw_and_encoded_payloads(tmp_path, vuln_server):
    base, server = vuln_server
    h = _active(tmp_path, base)
    result = _run(h, checker="path_traversal", url=f"{base}/file?file=report.txt", param="file")
    assert result["verdict"] == "confirmed"
    assert "path traversal" in result["reason"].lower()
    # Normal, raw, encoded and missing per round, then 4 attack and control pairs.
    assert len(server.records) == 16
    assert any("file=../../" in record for record in server.records)
    assert any("%2e%2e%2f" in record.lower() for record in server.records)
    roles = [item["role"] for item in h.case()["evidence"]]
    assert roles.count("attack") == 1 and roles.count("control") == 1


def test_path_traversal_encoded_variant_confirms_when_raw_is_blocked(tmp_path, vuln_server):
    base, _server = vuln_server
    h = _active(tmp_path, base)
    result = _run(
        h,
        checker="path_traversal",
        url=f"{base}/file_encoded_only?file=report.txt",
        param="file",
    )
    assert result["verdict"] == "confirmed"
    assert "encoded" in result["reason"].lower()


def test_path_traversal_not_confirmed_when_missing_file_answers_same(tmp_path, vuln_server):
    base, _server = vuln_server
    h = _active(tmp_path, base)
    result = _run(
        h, checker="path_traversal", url=f"{base}/file_safe?file=report.txt", param="file"
    )
    assert result["verdict"] == "not_confirmed"


def test_path_traversal_custom_file_needs_signature(tmp_path, vuln_server):
    base, _server = vuln_server
    h = _active(tmp_path, base)
    with pytest.raises(HarnessError, match="file_signature is required"):
        _run(
            h,
            checker="path_traversal",
            url=f"{base}/custom_file?file=index.html",
            param="file",
            file_path="/srv/secret.txt",
        )
    result = _run(
        h,
        checker="path_traversal",
        url=f"{base}/custom_file?file=index.html",
        param="file",
        file_path="/srv/secret.txt",
        file_signature="CUSTOM-FILE-MARKER-[0-9]+",
    )
    assert result["verdict"] == "confirmed"


# ---- timing -----------------------------------------------------------------


def test_timing_confirmed_only_when_delay_repeats(tmp_path, vuln_server):
    base, server = vuln_server
    h = _active(tmp_path, base)
    result = _run(h, checker="timing", url=f"{base}/timing?id=1", param="id", delay=0.6)
    assert result["verdict"] == "confirmed"
    assert "timing" in result["reason"].lower() or "delay" in result["reason"].lower()
    # Normal, delayed attack and zero-delay control per round, then both delays once more.
    assert len(server.records) == 10
    assert "SLEEP(0.6)" in unquote(server.records[1])
    assert "SLEEP(0)" in unquote(server.records[2])
    rounds = result["details"]["rounds"]
    assert len(rounds) == 2
    assert all(item["pass"] for item in rounds)
    assert all(item["attack_seconds"] >= item["control_seconds"] + 0.3 for item in rounds)


def test_timing_confirmed_with_custom_template(tmp_path, vuln_server):
    base, _server = vuln_server
    h = _active(tmp_path, base)
    result = _run(
        h,
        checker="timing",
        url=f"{base}/timing_pg?id=1",
        param="id",
        delay=0.6,
        template="{orig}'; SELECT pg_sleep({delay})-- ",
    )
    assert result["verdict"] == "confirmed"


def test_timing_single_slow_answer_is_unclear(tmp_path, vuln_server):
    base, _server = vuln_server
    h = _active(tmp_path, base)
    result = _run(h, checker="timing", url=f"{base}/timing_flaky?id=1", param="id", delay=0.6)
    assert result["verdict"] == "unclear"


def test_timing_not_confirmed_when_answers_stay_fast(tmp_path, vuln_server):
    base, _server = vuln_server
    h = _active(tmp_path, base)
    result = _run(h, checker="timing", url=f"{base}/timing_safe?id=1", param="id", delay=0.5)
    assert result["verdict"] == "not_confirmed"


def test_timing_rejects_template_without_delay_and_bad_delay(tmp_path, vuln_server):
    base, _server = vuln_server
    h = _active(tmp_path, base)
    with pytest.raises(HarnessError, match=r"\{delay\}"):
        _run(
            h,
            checker="timing",
            url=f"{base}/timing?id=1",
            param="id",
            template="only plain text",
        )
    with pytest.raises(HarnessError, match="delay must be"):
        _run(h, checker="timing", url=f"{base}/timing?id=1", param="id", delay=9)


# ---- open redirect ----------------------------------------------------------


def test_open_redirect_confirmed_from_location_header(tmp_path, vuln_server):
    base, server = vuln_server
    h = _active(tmp_path, base)
    result = _run(h, checker="open_redirect", url=f"{base}/redirect?next=/home", param="next")
    assert result["verdict"] == "confirmed"
    assert "redirect" in result["reason"].lower()
    assert len(server.records) == 6
    attack_url = unquote(server.records[1])
    assert ".kaiken-checker.invalid/" in attack_url
    assert server.records[2].startswith("/redirect?next=gq")  # plain non-redirect control


def test_open_redirect_confirmed_from_meta_refresh(tmp_path, vuln_server):
    base, _server = vuln_server
    h = _active(tmp_path, base)
    result = _run(h, checker="open_redirect", url=f"{base}/redirect_meta?next=/home", param="next")
    assert result["verdict"] == "confirmed"


def test_open_redirect_same_origin_is_not_confirmed(tmp_path, vuln_server):
    base, _server = vuln_server
    h = _active(tmp_path, base)
    result = _run(h, checker="open_redirect", url=f"{base}/redirect_safe?next=/home", param="next")
    assert result["verdict"] == "not_confirmed"


def test_open_redirect_reflected_same_origin_path_is_not_confirmed(tmp_path, vuln_server):
    base, _server = vuln_server
    h = _active(tmp_path, base)
    result = _run(
        h, checker="open_redirect", url=f"{base}/redirect_reflect?next=/home", param="next"
    )
    assert result["verdict"] == "not_confirmed"


def test_open_redirect_custom_external_host_and_bad_host(tmp_path, vuln_server):
    base, _server = vuln_server
    h = _active(tmp_path, base)
    with pytest.raises(HarnessError, match="external_host"):
        _run(
            h,
            checker="open_redirect",
            url=f"{base}/redirect?next=/home",
            param="next",
            external_host="evil host/path",
        )
    result = _run(
        h,
        checker="open_redirect",
        url=f"{base}/redirect?next=/home",
        param="next",
        external_host="example.test",
    )
    assert result["verdict"] == "confirmed"


# ---- path-shape bypass ------------------------------------------------------


def test_path_shape_bypass_confirmed_with_control_staying_refused(tmp_path, vuln_server):
    base, server = vuln_server
    h = _active(tmp_path, base)
    result = _run(h, checker="path_bypass", url=f"{base}/admin")
    assert result["verdict"] == "confirmed"
    assert "trailing slash" in result["reason"].lower()
    # Normal, variant and control per round, then two random missing paths in the same shape,
    # then variant and missing path again, 9 times in random order.
    assert len(server.records) == 26
    missing = r"(/admin)?/gq-missing-\w+/"
    assert all(re.fullmatch(missing, item) for item in server.records[6:8])
    repeats = [re.sub(missing, "missing", item) for item in server.records[8:]]
    assert repeats.count("/admin/") == repeats.count("missing") == 9
    assert server.records[0] == "/admin"
    assert server.records[1] == "/admin/"
    assert server.records[2].startswith("/admin?gqcontrol=")
    roles = [item["role"] for item in h.case()["evidence"]]
    assert roles.count("attack") == 1 and roles.count("control") == 1


def test_path_shape_bypass_not_confirmed_when_all_variants_refused(tmp_path, vuln_server):
    base, _server = vuln_server
    h = _active(tmp_path, base)
    result = _run(h, checker="path_bypass", url=f"{base}/admin_safe")
    assert result["verdict"] == "not_confirmed"
    assert len(result["requests"]) == 24


def test_path_shape_bypass_not_confirmed_when_normal_path_is_open(tmp_path, vuln_server):
    base, _server = vuln_server
    h = _active(tmp_path, base)
    result = _run(h, checker="path_bypass", url=f"{base}/open_admin")
    assert result["verdict"] == "not_confirmed"
    assert "not refused" in result["reason"].lower()


def test_path_shape_bypass_with_approved_hypothesis_proves_high_finding(tmp_path, vuln_server):
    base, _server = vuln_server
    h = _active(tmp_path, base)
    h.add_hypothesis(
        title="Admin console reachable with a path variant",
        bug_class="broken access control",
        target="GET /admin",
        why="A path-shape variant may skip the auth filter.",
        impact="Read the admin console without login.",
        test_plan="Compare the normal path and shape variants without login.",
    )
    h.approve("H-1", "Lab approved", approved_by="Owner")
    result = _run(h, checker="path_bypass", url=f"{base}/admin", hypothesis_id="H-1")
    assert result["verdict"] == "confirmed"
    assert "trailing slash" in result["details"]["variants"]
    out = h.prove_hypothesis(
        "H-1",
        "The normal path and control were refused; a trailing-slash variant returned the console.",
        result["evidence_ids"],
        severity="high",
        severity_reason="Reads the admin console without login.",
        fix="Normalize paths before the auth check.",
        verification="Repeat the variant without login and expect 403.",
    )
    assert "not accepted" not in out
    assert prove_evidence(h.case()).ok is True


def test_path_shape_bypass_planned_budget_is_checked(tmp_path, vuln_server):
    base, _server = vuln_server
    h = _active(tmp_path, base, budget=10)
    with pytest.raises(HarnessError, match="needs 50 request"):
        _run(h, checker="path_bypass", url=f"{base}/admin")
    assert h.case()["usage"]["http_requests"] == 0


# ---- callbacks --------------------------------------------------------------


def _run_with_opts(h: Harness, opts: ToolOptions, **kwargs) -> dict:
    return json.loads(run_checker(h, opts, **kwargs))


def test_callback_confirmed_when_target_calls_issued_token(tmp_path, vuln_server):
    base, server = vuln_server
    with OutOfBandListener() as listener:
        h = _active(tmp_path, base)
        opts = ToolOptions(oob_listener=listener)
        result = _run_with_opts(
            h,
            opts,
            checker="callback",
            url=f"{base}/callback?url=http://example.invalid/",
            param="url",
            template="{oob}",
        )
        assert result["verdict"] == "confirmed"
        assert "callback" in result["reason"].lower()
        assert len(server.records) == 6
        # The control used an unissued token; its callback is junk and is not proof.
        stats = listener.stats()
        assert stats["callbacks"] >= 2
        assert h.case()["engine_proofs"][0]["checker"] == "callback"
        roles = [item["role"] for item in h.case()["evidence"]]
        assert roles.count("attack") == 1 and roles.count("control") == 1


def test_callback_command_proof_needs_its_own_nonce(tmp_path, vuln_server):
    base, _server = vuln_server
    with OutOfBandListener() as listener:
        h = _active(tmp_path, base)
        opts = ToolOptions(oob_listener=listener)
        result = _run_with_opts(
            h,
            opts,
            checker="callback",
            url=f"{base}/cmd?cmd=ls",
            param="cmd",
            template="{orig}; curl -s {oob}?nonce={nonce}; echo done",
        )
        assert result["verdict"] == "confirmed"
        assert "nonce" in result["reason"].lower()


def test_callback_token_without_nonce_is_unclear(tmp_path, vuln_server):
    base, _server = vuln_server
    with OutOfBandListener() as listener:
        h = _active(tmp_path, base)
        opts = ToolOptions(oob_listener=listener)
        result = _run_with_opts(
            h,
            opts,
            checker="callback",
            url=f"{base}/cmd_strip?cmd=ls",
            param="cmd",
            template="{orig}; curl -s {oob}?nonce={nonce}; echo done",
        )
        assert result["verdict"] == "unclear"
        assert "nonce" in result["reason"].lower()


def test_callback_junk_callbacks_do_not_confirm(tmp_path, vuln_server):
    base, server = vuln_server
    with OutOfBandListener() as listener:
        # The app asks the listener which tokens are unissued. The look of a token says nothing.
        server.listener = listener
        h = _active(tmp_path, base)
        opts = ToolOptions(oob_listener=listener)
        result = _run_with_opts(
            h,
            opts,
            checker="callback",
            url=f"{base}/callback_control_only?url=http://example.invalid/",
            param="url",
            template="{oob}",
        )
        assert result["verdict"] == "not_confirmed"
        assert listener.stats()["callbacks"] >= 2  # target's own junk probes, excluded


def test_callback_listener_unavailable_is_unclear_and_spends_nothing(tmp_path, vuln_server):
    base, _server = vuln_server
    h = _active(tmp_path, base)
    result = _run(h, checker="callback", url=f"{base}/callback?url=x", param="url")
    assert result["verdict"] == "unclear"
    assert "listener" in result["reason"].lower()
    assert result["evidence_ids"] == []
    assert h.case()["usage"]["http_requests"] == 0
    assert h.case()["engine_proofs"][0]["verdict"] == "unclear"


# ---- gates and approval paths ----------------------------------------------


def test_confirmed_timing_engine_proof_satisfies_high_gate_with_same_answers(tmp_path, vuln_server):
    base, _server = vuln_server
    h = _active(tmp_path, base)
    h.add_hypothesis(
        title="Timing injection in id",
        bug_class="sql injection",
        target="GET /timing",
        why="The id value reaches a SQL query.",
        impact="Time-based inference reads data.",
        test_plan="Send delayed and zero-delay payloads in alternating rounds.",
    )
    h.approve("H-1", "Lab approved", approved_by="Owner")
    result = _run(
        h,
        checker="timing",
        url=f"{base}/timing?id=1",
        param="id",
        delay=0.6,
        hypothesis_id="H-1",
    )
    assert result["verdict"] == "confirmed"
    out = h.prove_hypothesis(
        "H-1",
        "The delayed payload tracked the requested delay against the zero-delay control in 2 rounds.",
        result["evidence_ids"],
        severity="high",
        severity_reason="Blind inference reads arbitrary rows.",
        fix="Use a parameterised query.",
        verification="Repeat the delayed payload and expect no timing difference.",
    )
    assert "not accepted" not in out
    assert prove_evidence(h.case()).ok is True


def test_checker_with_approved_hypothesis_needs_no_wide_grant(tmp_path, vuln_server):
    base, _server = vuln_server
    h = _scoped(tmp_path, base)
    _lead(h, "GET /sqli")
    h.approve("H-1", "Lab approved", approved_by="Owner")
    result = _run(h, checker="sqli", url=f"{base}/sqli?id=1", param="id", hypothesis_id="H-1")
    assert result["verdict"] == "confirmed"
    assert result["hypothesis_id"] == "H-1"
    evidence = h.case()["evidence"]
    assert all(item["hypothesis_id"] == "H-1" for item in evidence)


def test_checker_write_like_method_needs_http_write_approval(tmp_path, vuln_server):
    base, _server = vuln_server
    h = _active(tmp_path, base)
    with pytest.raises(HarnessError, match="http-write"):
        _run(h, checker="sqli", url=f"{base}/sqli?id=1", param="id", method="POST")
    assert h.case()["usage"]["http_requests"] == 0


def test_mcp_kaiken_checker_runs_code_decided_check(tmp_path, vuln_server):
    pytest.importorskip("mcp")
    from mcp import Client

    from kaiken.mcp_server import build_server

    base, _server = vuln_server

    async def scenario() -> None:
        async with Client(build_server(tmp_path)) as client:
            result = await client.call_tool("kaiken_init", {"name": "MCP checker"})
            assert result.is_error is False
            h = Harness(tmp_path)
            h.set_field("scope.authorization", "Self-owned local test range")
            h.set_field("scope.allow", [base])
            h.set_field("scope.budget", {"max_requests": 20})
            h.set_field("scope.rules", ["Read-only tests on the local lab"])
            h.approve("active-tests", "Lab active tests approved", approved_by="Owner")
            result = await client.call_tool(
                "kaiken_checker",
                {"checker": "sqli", "url": f"{base}/sqli?id=1", "param": "id"},
            )
            text = "\n".join(getattr(item, "text", "") for item in result.content)
            assert result.is_error is False, text
            data = json.loads(text)
            assert data["checker"] == "sqli"
            assert data["verdict"] == "confirmed"
            assert data["proof_id"] == "EP-1"

    asyncio.run(scenario())
