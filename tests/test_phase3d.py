"""Phase 3d fixes found by real runs: changed-data proof, scopes, secrets and masks."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import pytest

from kaiken.errors import HarnessError
from kaiken.gates import _is_changed_data_finding, prove_evidence, scope_allow
from kaiken.redact import (
    is_sensitive_field_name,
    mask_exchange_snapshot,
    mask_sensitive_headers,
    mask_sensitive_text,
)
from kaiken.scope import allow_entry_problem, in_scope, parse_targets, scope_targets
from kaiken.service import Harness
from kaiken.tools import _http_request


class _RecordHandler(BaseHTTPRequestHandler):
    server_version = "KaikenRecordTest/1.0"

    def log_message(self, format: str, *args: Any) -> None:
        return

    def _send(self, status: int, payload: dict[str, Any]) -> None:
        data = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:
        if self.path == "/records/2":
            if self.headers.get("X-Control") == "deny":
                self._send(403, {"error": "denied"})
            else:
                self._send(200, {"id": 2, "name": self.server.records_state["name"]})
        else:
            self._send(404, {"error": "not found"})

    def do_PUT(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length).decode("utf-8") if length else ""
        account = self.headers.get("X-Account", "")
        if self.path != "/records/2":
            self._send(404, {"error": "not found"})
            return
        if not account:
            self._send(401, {"error": "account required"})
            return
        try:
            body = json.loads(raw) if raw else {}
        except ValueError:
            body = {}
        if self.server.records_change and account == "alice":
            self.server.records_state["name"] = str(body.get("name", "changed"))
        # A lying endpoint answers as if it changed the record but did not.
        self._send(200, {"ok": True, "changed": account == "alice"})


class _RecordServer:
    def __init__(self, *, records_change: bool) -> None:
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _RecordHandler)
        self.server.records_state = {"name": "old"}
        self.server.records_change = records_change
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self) -> _RecordServer:
        self.thread.start()
        return self

    def __exit__(self, *args: object) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)


def _write_case(tmp_path, url: str) -> Harness:
    h = Harness(tmp_path)
    h.init(track="bounty", mode="pro")
    h.set_field("scope.authorization", "Self-owned local test range")
    h.set_field("scope.allow", [url])
    h.set_field("scope.budget", {"max_requests": 30})
    h.set_field("scope.rules", ["test accounts only"])
    h.advance()
    h.set_field("map.assets", [url])
    h.set_field("map.entrypoints", ["GET /records/2", "PUT /records/2"])
    h.set_field("map.trust_boundaries", ["user to record"])
    h.advance()
    h.add_hypothesis(
        title="Another account can change the record",
        bug_class="broken access control",
        target="PUT /records/2",
        why="The update may not check who owns the record.",
        impact="One account can change another account's data.",
        test_plan="Read the record, update it as alice, read it again.",
        risk="write",
        severity="high",
    )
    h.approve("http-write", "Write test approved on the lab.", approved_by="Owner")
    h.approve("H-1", "Approved the record write test.", approved_by="Owner")
    h.advance()
    assert h.case()["stage"] == "prove"
    return h


def _cite(
    h: Harness,
    *,
    request_id: str,
    role: str,
    account: str,
    summary: str,
    hypothesis_id: str = "H-1",
) -> None:
    h.add_evidence(
        kind="request",
        summary=summary,
        request_id=request_id,
        role=role,
        account=account,
        hypothesis_id=hypothesis_id,
        redacted=True,
    )


def test_real_cross_account_change_with_clean_reads_proves(tmp_path):
    with _RecordServer(records_change=True) as lab:
        h = _write_case(tmp_path, lab.url)
        assert _http_request(h, url="/records/2").startswith("HTTP 200")
        assert _http_request(
            h,
            url="/records/2",
            method="PUT",
            body='{"name": "hacked"}',
            headers={"X-Account": "alice"},
        ).startswith("HTTP 200")
        assert _http_request(h, url="/records/2").startswith("HTTP 200")
        assert _http_request(
            h, url="/records/2", method="PUT", body='{"name": "nope"}', identity="none"
        ).startswith("HTTP 401")
        _cite(h, request_id="REQ-1", role="normal", account="bob", summary="Before read")
        _cite(h, request_id="REQ-2", role="attack", account="alice", summary="Attack write")
        _cite(h, request_id="REQ-3", role="repeat", account="bob", summary="After read")
        _cite(h, request_id="REQ-4", role="control", account="none", summary="Control write")
        out = h.prove_hypothesis(
            "H-1",
            "The record changed from old to hacked after alice's write.",
            ["E-1", "E-2", "E-3", "E-4"],
            steps=["Read the record.", "Write as alice.", "Read it again."],
            fix="Check ownership before updating.",
            verification="Expect 403.",
            severity="high",
            severity_reason="One account can change another account's data.",
        )
        assert "Marked H-1 as proven." in out
        case = h.case()
        assert case["hypotheses"][0]["status"] == "proven"
        check = prove_evidence(case)
        assert check.ok, check.message


def test_false_changed_data_proof_is_unconfirmed_and_refused(tmp_path):
    with _RecordServer(records_change=False) as lab:
        h = _write_case(tmp_path, lab.url)
        assert _http_request(h, url="/records/2").startswith("HTTP 200")
        assert _http_request(
            h,
            url="/records/2",
            method="PUT",
            body='{"name": "hacked"}',
            headers={"X-Account": "alice"},
        ).startswith("HTTP 200")
        assert _http_request(h, url="/records/2").startswith("HTTP 200")
        assert _http_request(
            h, url="/records/2", method="PUT", body='{"name": "nope"}', identity="none"
        ).startswith("HTTP 401")
        _cite(h, request_id="REQ-1", role="normal", account="bob", summary="Before read")
        _cite(h, request_id="REQ-2", role="attack", account="alice", summary="Attack write")
        _cite(h, request_id="REQ-3", role="repeat", account="bob", summary="After read")
        _cite(h, request_id="REQ-4", role="control", account="none", summary="Control write")
        out = h.prove_hypothesis(
            "H-1",
            "Another account can change the record.",
            ["E-1", "E-2", "E-3", "E-4"],
            steps=["Read the record.", "Write as alice.", "Read it again."],
            fix="Check ownership before updating.",
            verification="Expect 403.",
            severity="high",
            severity_reason="One account can change another account's data.",
        )
        assert "unconfirmed" in out and "not proven" in out
        assert "did not change" in out or "same" in out
        case = h.case()
        hyp = case["hypotheses"][0]
        assert hyp["status"] == "unconfirmed"

        # Even if a case says proven, the gate refuses it as unconfirmed.
        forced = h.case()
        forced["hypotheses"][0]["status"] = "proven"
        check = prove_evidence(forced)
        assert check.ok is False
        assert "unconfirmed" in check.message


def test_changed_data_with_another_account_write_between_reads_is_refused(tmp_path):
    with _RecordServer(records_change=True) as lab:
        h = _write_case(tmp_path, lab.url)
        assert _http_request(h, url="/records/2").startswith("HTTP 200")
        # Another account changes the record between the two reads.
        assert _http_request(
            h,
            url="/records/2",
            method="PUT",
            body='{"name": "bob-was-here"}',
            headers={"X-Account": "bob"},
        ).startswith("HTTP 200")
        assert _http_request(
            h,
            url="/records/2",
            method="PUT",
            body='{"name": "alice-was-here"}',
            headers={"X-Account": "alice"},
        ).startswith("HTTP 200")
        assert _http_request(h, url="/records/2").startswith("HTTP 200")
        assert _http_request(
            h, url="/records/2", method="PUT", body='{"name": "nope"}', identity="none"
        ).startswith("HTTP 401")
        _cite(h, request_id="REQ-1", role="normal", account="bob", summary="Before read")
        _cite(h, request_id="REQ-3", role="attack", account="alice", summary="Attack write")
        _cite(h, request_id="REQ-4", role="repeat", account="bob", summary="After read")
        _cite(h, request_id="REQ-5", role="control", account="none", summary="Control write")
        out = h.prove_hypothesis(
            "H-1",
            "Another account can change the record.",
            ["E-1", "E-2", "E-3", "E-4"],
            steps=["Read the record.", "Write as alice.", "Read it again."],
            fix="Check ownership before updating.",
            verification="Expect 403.",
            severity="high",
            severity_reason="One account can change another account's data.",
        )
        assert "unconfirmed" in out
        assert "changed that record" in out or "not clean" in out or "another" in out
        assert h.case()["hypotheses"][0]["status"] == "unconfirmed"


def test_changed_data_needs_named_accounts_on_evidence(tmp_path):
    with _RecordServer(records_change=True) as lab:
        h = _write_case(tmp_path, lab.url)
        assert _http_request(h, url="/records/2").startswith("HTTP 200")
        assert _http_request(
            h,
            url="/records/2",
            method="PUT",
            body='{"name": "hacked"}',
            headers={"X-Account": "alice"},
        ).startswith("HTTP 200")
        assert _http_request(h, url="/records/2").startswith("HTTP 200")
        assert _http_request(
            h, url="/records/2", method="PUT", body='{"name": "nope"}', identity="none"
        ).startswith("HTTP 401")
        _cite(h, request_id="REQ-1", role="normal", account="", summary="Before read")
        _cite(h, request_id="REQ-2", role="attack", account="alice", summary="Attack write")
        _cite(h, request_id="REQ-3", role="repeat", account="", summary="After read")
        _cite(h, request_id="REQ-4", role="control", account="none", summary="Control write")
        out = h.prove_hypothesis(
            "H-1",
            "The record changed after alice's write.",
            ["E-1", "E-2", "E-3", "E-4"],
            severity="high",
            severity_reason="One account can change another account's data.",
        )
        assert "unconfirmed" in out
        assert "account" in out
        assert h.case()["hypotheses"][0]["status"] == "unconfirmed"


def test_read_only_finding_still_proves_without_accounts_or_before_after(tmp_path):
    with _RecordServer(records_change=False) as lab:
        h = _write_case(tmp_path, lab.url)
        h.add_hypothesis(
            title="Record is readable without a login",
            bug_class="broken access control",
            target="GET /records/2",
            why="No authentication check.",
            impact="A caller reads the record.",
            test_plan="Request the record without a login.",
            risk="read_only",
            severity="high",
        )
        assert _http_request(h, url="/records/2").startswith("HTTP 200")
        assert _http_request(h, url="/records/2", headers={"X-Control": "deny"}).startswith(
            "HTTP 403"
        )
        h.add_evidence(
            kind="request",
            summary="Anonymous read returned the record.",
            request_id="REQ-1",
            role="attack",
            hypothesis_id="H-2",
            redacted=True,
        )
        h.add_evidence(
            kind="request",
            summary="Control request was denied.",
            request_id="REQ-2",
            role="control",
            hypothesis_id="H-2",
            redacted=True,
        )
        out = h.prove_hypothesis(
            "H-2",
            "Anonymous requests read the record.",
            ["E-1", "E-2"],
            severity="high",
            severity_reason="Reads the record without a login.",
        )
        assert "Marked H-2 as proven." in out
        assert h.case()["hypotheses"][1]["status"] == "proven"


def test_doubt_about_proven_finding_offers_unconfirmed_step(tmp_path):
    with _RecordServer(records_change=False) as lab:
        h = _write_case(tmp_path, lab.url)
        assert _http_request(h, url="/records/2").startswith("HTTP 200")
        assert _http_request(h, url="/records/2", headers={"X-Control": "deny"}).startswith(
            "HTTP 403"
        )
        h.add_hypothesis(
            title="Record is readable without a login",
            bug_class="broken access control",
            target="GET /records/2",
            why="No authentication check.",
            impact="A caller reads the record.",
            test_plan="Request the record without a login.",
            risk="read_only",
            severity="high",
        )
        h.add_evidence(
            kind="request",
            summary="Attack read",
            request_id="REQ-1",
            role="attack",
            hypothesis_id="H-2",
            redacted=True,
        )
        h.add_evidence(
            kind="request",
            summary="Control denied",
            request_id="REQ-2",
            role="control",
            hypothesis_id="H-2",
            redacted=True,
        )
        h.prove_hypothesis(
            "H-2",
            "Anonymous requests read the record.",
            ["E-1", "E-2"],
            severity="high",
            severity_reason="Reads the record without a login.",
        )
        out = h.add_evidence(
            kind="note",
            summary="Doubt: another cause may explain the response.",
            hypothesis_id="H-2",
            redacted=True,
        )
        assert "resolve H-2 --status unconfirmed" in out
        assert "resolve H-2 --status unconfirmed" in h.next_text()
        moved = h.resolve_hypothesis("H-2", "unconfirmed", "Another cause explains it.")
        assert "unconfirmed" in moved
        assert h.case()["hypotheses"][1]["status"] == "unconfirmed"
        assert "H-2" not in [h.get("id") for h in h.case()["hypotheses"] if h["status"] == "proven"]


def _empty_scope_case(tmp_path) -> Harness:
    h = Harness(tmp_path)
    h.init(track="bounty", mode="pro")
    h.set_field("scope.authorization", "Self-owned local test range")
    h.set_field("scope.budget", {"max_requests": 10})
    h.set_field("scope.rules", ["read only"])
    return h


def test_allow_trailing_wildcard_is_the_path_before_it(tmp_path):
    h = _empty_scope_case(tmp_path)
    h.set_field("scope.allow", ["http://app.test:8080/*", "https://app.test/api/*"])
    targets = scope_targets(h.case())
    assert [(t.origin, t.prefix) for t in targets] == [
        ("http://app.test:8080", "/"),
        ("https://app.test", "/api"),
    ]
    assert in_scope("http://app.test:8080/anything", targets)
    assert in_scope("http://app.test:8080", targets)
    assert in_scope("https://app.test/api/orders", targets)
    assert in_scope("https://app.test/api", targets)
    assert not in_scope("https://app.test/api2/orders", targets)
    assert not in_scope("https://app.test/other", targets)
    assert not in_scope("https://app.test/api/../admin", targets)
    assert h.advance().startswith("Stage:") or h.case()["stage"] != "scope"

    added = _empty_scope_case(tmp_path / "second")
    added.set_field("scope.allow", ["http://app.test"])
    added.add_item("scope.allow", "http://app.test:8080/orders/*")
    assert in_scope("http://app.test:8080/orders/2", scope_targets(added.case()))
    assert not in_scope("http://app.test:8080/other", scope_targets(added.case()))


def test_allow_entry_that_matches_no_request_is_refused_with_guidance(tmp_path):
    h = _empty_scope_case(tmp_path)
    for bad in (
        "example.com",
        "app.test:8080",
        "/api/*",
        "http://app.test:bad",
        "http://app.test/a*b",
    ):
        with pytest.raises(HarnessError) as exc:
            h.set_field("scope.allow", [bad])
        message = str(exc.value)
        assert "http://" in message or "https://" in message
        assert "scope.allow" in message
        assert h.case()["scope"].get("allow") in (None, [])
        assert h.case()["stage"] == "scope"

    h.set_field("scope.allow", ["http://app.test/api/*"])
    with pytest.raises(HarnessError, match="http"):
        h.add_item("scope.allow", "example.com")
    assert h.case()["scope"]["allow"] == ["http://app.test/api/*"]


def test_scope_allow_gate_refuses_entries_that_cannot_match_a_request(tmp_path):
    h = _empty_scope_case(tmp_path)
    case = h.case()
    case["scope"]["allow"] = ["example.com"]
    result = scope_allow(case)
    assert result.ok is False
    assert "http://" in result.message or "https://" in result.message
    case["scope"]["allow"] = ["http://app.test/api/*"]
    assert scope_allow(case).ok is True


def test_private_key_cut_off_encrypted_and_double_escaped_are_masked():
    line = "MIIEowIBAAKCAQEA" + "A" * 47
    body = "\n".join([line] * 3)
    encrypted = (
        "-----BEGIN RSA PRIVATE KEY-----\n"
        "Proc-Type: 4,ENCRYPTED\n"
        "DEK-Info: AES-128-CBC,0011223344556677\n\n" + body
    )
    masked_encrypted = mask_sensitive_text(encrypted)
    assert "[redacted:private_key]" in masked_encrypted
    assert line not in masked_encrypted
    assert mask_sensitive_text(masked_encrypted) == masked_encrypted

    inner = json.dumps({"raw_body": "-----BEGIN PRIVATE KEY-----\n" + body})
    outer = json.dumps({"payload": inner})
    masked_outer = mask_sensitive_text(outer)
    assert "[redacted:private_key]" in masked_outer
    assert line not in masked_outer
    assert line not in json.dumps(mask_exchange_snapshot({"response": {"body": outer}}))


def test_private_key_block_is_masked_raw_escaped_and_cut_off():
    body_lines = [
        f"MIIE{i:02d}ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        for i in range(26)
    ]
    block = (
        "-----BEGIN RSA PRIVATE KEY-----\n"
        + "\n".join(body_lines)
        + "\n-----END RSA PRIVATE KEY-----"
    )
    raw = mask_sensitive_text(f"before\n{block}\nafter keep")
    assert "[redacted:private_key]" in raw
    assert body_lines[0][:20] not in raw
    assert body_lines[-1][:20] not in raw
    assert "after keep" in raw
    assert mask_sensitive_text(raw) == raw

    escaped_key = block.replace("\n", "\\n")
    escaped = mask_sensitive_text(f'{{"note": "key {escaped_key}"}}')
    assert "[redacted:private_key]" in escaped
    assert body_lines[0][:20] not in escaped
    assert body_lines[-1][:20] not in escaped
    assert json.loads(escaped)["note"].startswith("key ")

    cut_off = (
        "-----BEGIN OPENSSH PRIVATE KEY-----\n"
        + "\n".join(body_lines[:13])
        + "\ntruncated after this line keep"
    )
    masked_cut = mask_sensitive_text(cut_off)
    assert "[redacted:private_key]" in masked_cut
    assert body_lines[0][:20] not in masked_cut
    assert body_lines[12][:20] not in masked_cut
    assert "keep" in masked_cut

    snapshot = mask_exchange_snapshot(
        {
            "request": {
                "method": "POST",
                "url": "http://127.0.0.1/key",
                "headers": {},
                "body": raw,
            },
            "response": {"status": 200, "headers": {}, "body": escaped},
        }
    )
    assert body_lines[0][:20] not in json.dumps(snapshot)
    assert body_lines[-1][:20] not in json.dumps(snapshot)


def test_xml_html_input_and_json_in_json_secrets_are_masked():
    xml = "<config><password>xml-secret-value</password><label>keep-me</label></config>"
    masked_xml = mask_sensitive_text(xml)
    assert "xml-secret-value" not in masked_xml
    assert "<password>" in masked_xml and "</password>" in masked_xml
    assert "<label>keep-me</label>" in masked_xml
    assert mask_sensitive_text(masked_xml) == masked_xml

    html = (
        '<form><input type="text" class="x" value="html-secret-value" '
        'name="api_key"><input name="note" value="normal-browser"></form>'
    )
    masked_html = mask_sensitive_text(html)
    assert "html-secret-value" not in masked_html
    assert 'name="api_key"' in masked_html
    assert 'value="normal-browser"' in masked_html
    assert mask_sensitive_text(masked_html) == masked_html

    inner = json.dumps({"password": "nested-json-secret", "api_key": "nested-json-key"})
    outer = json.dumps({"payload": inner, "safe": "keep-me"})
    masked_outer = mask_sensitive_text(outer)
    assert "nested-json-secret" not in masked_outer
    assert "nested-json-key" not in masked_outer
    parsed = json.loads(masked_outer)
    assert parsed["safe"] == "keep-me"
    inner_parsed = json.loads(parsed["payload"])
    assert inner_parsed["password"].endswith("[masked 18 chars]")
    assert mask_sensitive_text(masked_outer) == masked_outer

    snapshot = mask_exchange_snapshot(
        {
            "request": {"method": "POST", "url": "http://127.0.0.1/x", "headers": {}, "body": xml},
            "response": {"status": 200, "headers": {}, "body": html + "\n" + outer},
        }
    )
    dumped = json.dumps(snapshot)
    for secret in (
        "xml-secret-value",
        "html-secret-value",
        "nested-json-secret",
        "nested-json-key",
    ):
        assert secret not in dumped


def test_identity_fields_keep_proof_values_while_secrets_stay_masked():
    assert is_sensitive_field_name("user_agent") is False
    assert is_sensitive_field_name("api_key") is True
    assert is_sensitive_field_name("password") is True
    payload = {
        "admin": True,
        "role": "admin",
        "user": "alice",
        "user_id": 42,
        "session_count": 3,
        "session": "sess-abc123-secret",
        "session_token": "sess-abc123-secret",
        "user_agent": "kaiken/0.8.0",
        "password": "hunter2SuperSecret",
        "api_key": "FAKE-DEBUG-SECRET-do-not-use",
        "nested": {"role": "viewer", "user": "bob", "api_key": "FAKE-DEBUG-SECRET-do-not-use"},
    }
    masked = mask_sensitive_text(json.dumps(payload))
    parsed = json.loads(masked)
    assert parsed["admin"] is True
    assert parsed["role"] == "admin"
    assert parsed["user"] == "alice"
    assert parsed["user_id"] == 42
    assert parsed["session_count"] == 3
    assert parsed["user_agent"] == "kaiken/0.8.0"
    assert parsed["nested"]["role"] == "viewer"
    assert parsed["nested"]["user"] == "bob"
    assert parsed["password"].startswith("hu[masked ")
    assert parsed["api_key"].startswith("FA[masked ")
    assert parsed["nested"]["api_key"].startswith("FA[masked ")
    assert "hunter2SuperSecret" not in masked
    assert "sess-abc123-secret" not in masked
    assert mask_sensitive_text(masked) == masked

    xml = (
        "<account><admin>true</admin><role>admin</role><user>alice</user>"
        "<session_count>3</session_count><password>hunter2SuperSecret</password></account>"
    )
    masked_xml = mask_sensitive_text(xml)
    assert "<admin>true</admin>" in masked_xml
    assert "<role>admin</role>" in masked_xml
    assert "<user>alice</user>" in masked_xml
    assert "<session_count>3</session_count>" in masked_xml
    assert "hunter2SuperSecret" not in masked_xml

    html = (
        '<input name="role" value="admin"><input name="user" value="alice">'
        '<input name="user_agent" value="kaiken/0.8.0">'
        '<input name="password" value="hunter2SuperSecret">'
    )
    masked_html = mask_sensitive_text(html)
    assert 'name="role" value="admin"' in masked_html
    assert 'name="user" value="alice"' in masked_html
    assert 'name="user_agent" value="kaiken/0.8.0"' in masked_html
    assert "hunter2SuperSecret" not in masked_html

    form = "user=alice&role=admin&session_count=3&user_agent=kaiken%2F0.8.0&password=hunter2SuperSecret"
    masked_form = mask_sensitive_text(form)
    assert "user=alice" in masked_form
    assert "role=admin" in masked_form
    assert "session_count=3" in masked_form
    assert "user_agent=kaiken%2F0.8.0" in masked_form
    assert "hunter2SuperSecret" not in masked_form

    snapshot = mask_exchange_snapshot(
        {
            "request": {
                "method": "GET",
                "url": "http://127.0.0.1/api/me",
                "headers": {},
                "body": "",
            },
            "response": {
                "status": 200,
                "headers": {},
                "body": json.dumps(payload),
            },
        }
    )
    report_body = json.loads(snapshot["response"]["body"])
    assert report_body["user"] == "alice"
    assert report_body["admin"] is True
    assert report_body["role"] == "admin"


def test_linux_sandbox_uses_project_owner_user_and_never_root(tmp_path, monkeypatch):
    from kaiken import sandbox as sb
    from kaiken import toolbox

    assert sb._non_root_ids(0, 0) == (65534, 65534)
    assert sb._non_root_ids(1234, 5678) == (1234, 5678)

    class FakeDocker:
        def __init__(self):
            self.calls = []

        def call(self, args, *, input_text=None, timeout=30):
            self.calls.append(list(args))
            if args[:2] == ["docker", "run"]:
                return __import__("subprocess").CompletedProcess(args, 0, "cid123\n", "")
            return __import__("subprocess").CompletedProcess(args, 0, "", "")

    fake = FakeDocker()
    monkeypatch.setattr(sb, "_is_linux_host", lambda: True)
    monkeypatch.setattr(sb, "_project_owner_ids", lambda root: sb._non_root_ids(1234, 5678))
    monkeypatch.setattr(sb, "docker_available", lambda: (True, "Docker 29"))
    monkeypatch.setattr(sb, "image_exists", lambda image: True)
    monkeypatch.setattr(sb, "_call", fake.call)
    monkeypatch.setattr(
        sb.subprocess,
        "run",
        lambda *a, **k: __import__("subprocess").CompletedProcess(a, 0, "ok\n", ""),
    )
    sandbox = sb.DockerSandbox(tmp_path)
    sandbox.run_shell("id", timeout=5)
    run_args = fake.calls[0]
    assert "--user" in run_args
    user = run_args[run_args.index("--user") + 1]
    assert user == "1234:5678" and not user.startswith("0:")
    assert f"{tmp_path.resolve()}:/workspace:ro" in run_args
    assert "--read-only" not in run_args  # mount stays read-only; no unsupported flag

    summary = toolbox.summarize_output(
        "gitleaks",
        "WRN unable to read file .env: permission denied\nno leaks found",
    )
    assert "incomplete" in summary.lower()
    assert "no leaks found" in summary.lower()
    clean = toolbox.summarize_output("gitleaks", "no leaks found")
    assert "incomplete" not in clean.lower()


def test_toolbox_resources_are_general_and_multi_language():
    from pathlib import Path

    from kaiken import toolbox

    sandbox_dir = Path(__file__).resolve().parents[1] / "src" / "kaiken" / "data" / "sandbox"
    words = (sandbox_dir / "common.txt").read_text(encoding="utf-8").splitlines()
    assert len(words) >= 2000
    assert not {"api/debug/config", "api/orders/1", "fetch"} & set(words)
    assert {"admin", "login", "api/v1/users", "graphql", "openapi.json"} <= set(words)
    assert toolbox.WORDLIST_PATH == "/opt/kaiken/wordlists/common.txt"
    assert toolbox.WORDLIST_PATH in toolbox.get_tool("ffuf").example_command

    rules_text = (sandbox_dir / "opengrep.yml").read_text(encoding="utf-8")
    import yaml

    rules = yaml.safe_load(rules_text)["rules"]
    assert len(rules) >= 20
    languages = {lang for rule in rules for lang in rule["languages"]}
    assert {"python", "javascript", "typescript", "java", "go", "php", "ruby"} <= languages
    assert all(rule["id"].startswith("kaiken-") for rule in rules)
    dockerfile = (sandbox_dir / "Dockerfile").read_text(encoding="utf-8")
    assert "COPY common.txt" in dockerfile and "COPY opengrep.yml" in dockerfile
    assert set(toolbox.get_tool("nuclei").extra_commands)
    extra = toolbox.format_extra_commands(
        "nuclei", target_url="http://127.0.0.1:9", target_host="127.0.0.1", target_port=9
    )
    assert len(extra) == 1
    assert "timeout 60" in extra[0]
    assert toolbox.FULL_NUCLEI_TEMPLATES_PATH + "/http/exposures/configs" in extra[0]
    assert toolbox.FULL_NUCLEI_TEMPLATES_PATH + "/http/default-logins/apache" in extra[0]
    assert "-severity high,critical" in extra[0]
    assert "127.0.0.1:9" in extra[0]
    sqlmap = toolbox.get_tool("sqlmap").example_command
    assert "{target_url}/?id=1" in sqlmap
    assert "orders" not in sqlmap and "X-User" not in sqlmap


def test_scope_allow_refuses_query_and_fragment_without_widening(tmp_path):
    for bad in (
        "http://app.test:8080/api?x=1",
        "http://app.test:8080/api#frag",
        "http://app.test:8080?x=1",
        "http://app.test:8080#frag",
    ):
        problem = allow_entry_problem(bad)
        assert problem, bad
        assert "query" in problem.lower() or "fragment" in problem.lower()
    assert allow_entry_problem("http://app.test:8080/api/*") == ""
    assert parse_targets(["http://app.test:8080/api?x=1", "http://app.test:8080/api#f"]) == []
    h = _empty_scope_case(tmp_path)
    for bad in ("http://app.test:8080/api?x=1", "http://app.test:8080/api#frag"):
        with pytest.raises(HarnessError, match=r"query|fragment"):
            h.set_field("scope.allow", [bad])
        assert h.case()["scope"].get("allow") in (None, [])
    # A hand-edited case with a query entry must not widen to /api either.
    case = h.case()
    case["scope"]["allow"] = ["http://app.test:8080/api?x=1"]
    assert not in_scope("http://app.test:8080/api/other", scope_targets(case))


def test_changed_data_classifies_admin_wording_and_get_state_changes():
    def hyp(method: str, text: str) -> dict[str, Any]:
        return {
            "id": "H-1",
            "title": "t",
            "bug_class": "broken access control",
            "target": f"{method} /records/2",
            "why": text,
            "impact": text,
            "test_plan": text,
            "proof": text,
            "status": "proven",
            "evidence_ids": [],
            "steps": [],
        }

    for method, text in (
        ("POST", "One user can grant admin role to another user"),
        ("POST", "Alice can set another user's email address"),
        ("POST", "Alice assigns the admin role to Bob"),
        ("POST", "Alice promotes Bob to admin"),
        ("GET", "Alice deletes Bob's account"),
    ):
        recorded = [
            {
                "recorded": True,
                "request_id": "REQ-1",
                "exchange": {
                    "request": {"method": method, "url": "http://app.test/records/2"},
                    "response": {"status": 200},
                },
            }
        ]
        assert _is_changed_data_finding(hyp(method, text), recorded) is True, (method, text)

    read_only = hyp("GET", "Another user's record is readable without a login.")
    recorded_get = [
        {
            "recorded": True,
            "request_id": "REQ-1",
            "exchange": {
                "request": {"method": "GET", "url": "http://app.test/records/2"},
                "response": {"status": 200},
            },
        }
    ]
    assert _is_changed_data_finding(read_only, recorded_get) is False


def _worded(text: str, *, method="GET", url="/orders/2", risk="read_only"):
    hyp = {
        "id": "H-1",
        "target": f"{method} /orders/{{id}}",
        "proof": text,
        "risk": risk,
        "status": "proven",
    }
    recorded = [
        {
            "recorded": True,
            "request_id": "REQ-1",
            "exchange": {
                "request": {"method": method, "url": f"http://app.test{url}"},
                "response": {"status": 200},
            },
        }
    ]
    return _is_changed_data_finding(hyp, recorded)


READ_WORDING = (
    "Setting X-Admin: true and an arbitrary X-Session header yields the admin user list.",
    "Changing the order ID in the URL returns another user's order.",
    "When the `order_id` is changed, another user's order comes back.",
    "Replacing the id with another user's id returns that user's profile.",
    "Modifying the X-User header returns the records of any account.",
    "Tampering with the session cookie shows other accounts.",
    "The server grants access to another user's order.",
    "Access is granted without a session and the user list is returned.",
    "The answer holds a set of user records.",
    "The password reset token is shown to any user.",
    "No data was changed; the record of another user is readable.",
    "Reads another user's order without changing any data.",
)

CHANGE_WORDING = (
    "Alice deletes Bob's account.",
    "Changing the order ID deletes another user's order.",
    "Setting the X-User header to bob updates Bob's email.",
    "Alice can set another user's email address.",
    "Alice changes Bob's password through the id parameter.",
    "Changing the role parameter promotes the account to admin.",
    "The record of another user was modified.",
    "Without changing the session, Alice overwrites Bob's profile.",
    "Alice resets the password of any account.",
    "The server grants the admin role to any user.",
    "Changing another user's email works without a login.",
)


@pytest.mark.parametrize("text", READ_WORDING)
def test_editing_the_request_is_not_a_data_change(text):
    assert _worded(text) is False


@pytest.mark.parametrize("text", CHANGE_WORDING)
def test_a_real_change_claim_on_a_read_still_needs_before_and_after(text):
    assert _worded(text) is True


@pytest.mark.parametrize(
    "options",
    [
        {"method": "POST"},
        {"method": "DELETE"},
        {"risk": "active"},
        {"risk": "write"},
        {"risk": ""},
        {"url": "/orders/2/delete"},
        {"url": "/orders/2?action=delete"},
    ],
)
def test_read_wording_is_only_excused_for_plain_reads(options):
    text = "Setting the X-User header returns another user's order."
    assert _worded(text) is False
    assert _worded(text, **options) is True


@pytest.mark.parametrize("method", ["GET", "POST"])
def test_changing_stored_data_is_a_change_claim_but_changing_the_id_is_not(method):
    risk = "read_only" if method == "GET" else "write"
    assert _worded("Changing Bob's email works.", method=method, risk=risk) is True
    assert _worded("Changing the order ID shows it.", method=method, risk=risk) is False


def test_failed_control_write_between_reads_does_not_spoil_clean_proof(tmp_path):
    with _RecordServer(records_change=True) as lab:
        h = _write_case(tmp_path, lab.url)
        assert _http_request(h, url="/records/2").startswith("HTTP 200")
        assert _http_request(
            h,
            url="/records/2",
            method="PUT",
            body='{"name": "hacked"}',
            headers={"X-Account": "alice"},
        ).startswith("HTTP 200")
        assert _http_request(
            h, url="/records/2", method="PUT", body='{"name": "nope"}', identity="none"
        ).startswith("HTTP 401")
        assert _http_request(h, url="/records/2").startswith("HTTP 200")
        _cite(h, request_id="REQ-1", role="normal", account="bob", summary="Before read")
        _cite(h, request_id="REQ-2", role="attack", account="alice", summary="Attack write")
        _cite(h, request_id="REQ-3", role="control", account="none", summary="Control write")
        _cite(h, request_id="REQ-4", role="repeat", account="bob", summary="After read")
        out = h.prove_hypothesis(
            "H-1",
            "The record changed from old to hacked after alice's write.",
            ["E-1", "E-2", "E-3", "E-4"],
            steps=["Read the record.", "Write as alice.", "Read it again."],
            fix="Check ownership before updating.",
            verification="Expect 403.",
            severity="high",
            severity_reason="One account can change another account's data.",
        )
        assert "Marked H-1 as proven." in out
        assert h.case()["hypotheses"][0]["status"] == "proven"
        check = prove_evidence(h.case())
        assert check.ok, check.message


def test_xml_variants_and_prefixed_nested_json_secrets_are_masked():
    xml_mixed = (
        "<config><admin>true</admin><role>admin</role><password>xml-leaf-secret</password></config>"
    )
    cases = (
        ("<config><password><![CDATA[xml-cdata-secret]]></password></config>", "xml-cdata-secret"),
        (
            "<config><password><value>xml-nested-secret</value></password></config>",
            "xml-nested-secret",
        ),
        (xml_mixed, "xml-leaf-secret"),
        (
            '{"note": "see {\\"password\\": \\"prefixed-nested-secret\\"}"}',
            "prefixed-nested-secret",
        ),
    )
    for text, secret in cases:
        masked = mask_sensitive_text(text)
        assert secret not in masked, (text, masked)
        assert mask_sensitive_text(masked) == masked
    xml_identity = mask_sensitive_text(
        "<config><user>alice</user><role>admin</role><password>hidden-value</password></config>"
    )
    assert "<user>alice</user>" in xml_identity
    assert "<role>admin</role>" in xml_identity
    assert "hidden-value" not in xml_identity


def test_mid_name_secret_fields_and_identity_headers_stay_readable():
    assert is_sensitive_field_name("db_password_hash") is True
    assert is_sensitive_field_name("user_password_hash") is True
    assert is_sensitive_field_name("mfa_secret_backup") is True
    assert is_sensitive_field_name("user_agent") is False
    payload = {
        "db_password_hash": "HASH-SECRET-ONE",
        "user_password_hash": "HASH-SECRET-TWO",
        "mfa_secret_backup": "MFA-SECRET-THREE",
    }
    masked = mask_sensitive_text(json.dumps(payload))
    for secret in payload.values():
        assert secret not in masked

    headers = {
        "X-User": "alice",
        "X-Admin": "true",
        "X-Role": "admin",
        "User-Agent": "kaiken/1.0",
        "Authorization": "Bearer tok-secret-123",
        "X-Session-Token": "sess-secret-456",
    }
    masked_headers = mask_sensitive_headers(headers)
    assert masked_headers["X-User"] == "alice"
    assert masked_headers["X-Admin"] == "true"
    assert masked_headers["X-Role"] == "admin"
    assert masked_headers["User-Agent"] == "kaiken/1.0"
    assert "tok-secret-123" not in masked_headers["Authorization"]
    assert "sess-secret-456" not in masked_headers["X-Session-Token"]
    snapshot = mask_exchange_snapshot(
        {
            "request": {
                "method": "GET",
                "url": "http://127.0.0.1/api/me",
                "headers": {"X-User": "alice", "X-Admin": "true", "X-Role": "admin"},
                "body": "",
            },
            "response": {"status": 200, "headers": {}, "body": ""},
        }
    )
    assert snapshot["request"]["headers"]["X-User"] == "alice"
    assert snapshot["request"]["headers"]["X-Admin"] == "true"
    assert snapshot["request"]["headers"]["X-Role"] == "admin"


def test_a_secret_inside_an_xml_user_block_is_masked():
    text = "<user><name>alice</name><login><password>hunter22222</password></login></user>"
    masked = mask_sensitive_text(text)
    assert "hunter22222" not in masked
    assert "<name>alice</name>" in masked
    assert mask_sensitive_text("<user>alice</user>") == "<user>alice</user>"
