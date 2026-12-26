"""Phase 3c core fixes: snapshot masking and honest prove messages."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from gotiq.errors import HarnessError
from gotiq.gates import evaluate_stage, prove_evidence
from gotiq.range import FAKE_DEBUG_SECRET, make_range_server
from gotiq.redact import (
    SENSITIVE_FIELD_WORDS,
    is_sensitive_field_name,
    mask_exchange_snapshot,
    mask_field_value,
    mask_sensitive_text,
    mask_sensitive_url,
)
from gotiq.report import (
    export_content,
    findings_csv,
    findings_json,
    render_report,
    sarif_report,
)
from gotiq.service import Harness, _proof_refused_for
from gotiq.tools import _http_diff, _http_history, _http_replay, _http_request


def _case(tmp_path, allow, budget=30) -> Harness:
    Path(tmp_path).mkdir(parents=True, exist_ok=True)
    h = Harness(tmp_path)
    h.init(track="bounty", mode="pro")
    h.set_field("scope.authorization", "Self-owned local test range")
    h.set_field("scope.allow", list(allow))
    h.set_field("scope.budget", {"max_requests": budget})
    h.set_field("scope.rules", ["read only"])
    return h


def _prepare_high(h: Harness, target: str = "GET /api/orders/{id}") -> None:
    h.set_field("map.assets", ["http://127.0.0.1"])
    h.set_field("map.entrypoints", [target])
    h.set_field("map.trust_boundaries", ["browser -> api"])
    h.advance()
    h.add_hypothesis(
        title="Order IDOR",
        bug_class="broken access control",
        target=target,
        why="The handler trusts X-User and never checks ownership.",
        impact="Read another user's order.",
        test_plan="Request order 2 as user 1.",
        severity="high",
    )
    h.advance()


def _mark_verified(h: Harness) -> None:
    h.record_verification(
        "H-1",
        outcome="reproduced",
        facts={
            "who_controls_input": "caller controls the order id",
            "what_they_could_already_do": "read their own order",
            "what_bug_adds": "read another user's order",
            "who_is_hurt": "other customers",
            "what_must_be_true_first": "a normal account",
        },
        attack="Request for order 2 returned bob's order.",
        control="Request for order 1 returned alice's order.",
        model="test-verifier",
        tool_calls=2,
        turns=2,
    )


def _record_pair(h: Harness, attack_url: str, control_url: str) -> None:
    _http_request(h, url=attack_url, headers={"X-User": "1"})
    _http_request(h, url=control_url, headers={"X-User": "1"})
    h.add_evidence(
        kind="request",
        summary="Attack request",
        request_id="REQ-1",
        role="attack",
        hypothesis_id="H-1",
        redacted=True,
    )
    h.add_evidence(
        kind="request",
        summary="Control request",
        request_id="REQ-2",
        role="control",
        hypothesis_id="H-1",
        redacted=True,
    )


def test_sensitive_field_helpers_mask_json_form_and_header_values():
    secret = "FAKE-DEBUG-SECRET-do-not-use"
    hint = secret[:2] + f"[masked {len(secret)} chars]"
    assert "api_key" in SENSITIVE_FIELD_WORDS
    assert is_sensitive_field_name("api_key") is True
    assert is_sensitive_field_name("debug") is False
    assert mask_field_value(secret) == hint
    assert mask_field_value("ab") == "[masked 2 chars]"

    body = json.dumps(
        {
            "debug": True,
            "db": "sqlite:///range.db",
            "api_key": secret,
            "nested": {"items": [{"password": "hunter2-pass", "label": "keep-me"}]},
        }
    )
    masked_body = mask_sensitive_text(body)
    assert secret not in masked_body
    parsed = json.loads(masked_body)
    assert parsed["debug"] is True
    assert parsed["db"] == "sqlite:///range.db"
    assert parsed["api_key"] == hint
    assert parsed["nested"]["items"][0]["label"] == "keep-me"
    password = "hunter2-pass"
    assert (
        parsed["nested"]["items"][0]["password"] == password[:2] + f"[masked {len(password)} chars]"
    )
    assert mask_sensitive_text(masked_body) == masked_body

    form = f"name=alice&api_key={secret}&page=2"
    masked_form = mask_sensitive_text(form)
    assert secret not in masked_form
    assert "name=alice" in masked_form
    assert f"api_key={hint}" in masked_form
    assert "page=2" in masked_form

    raw_snapshot = {
        "request": {
            "method": "POST",
            "url": f"http://127.0.0.1/api?api_key={secret}&page=2",
            "headers": {
                "Content-Type": "application/json",
                "X-Api-Key": secret,
                "User-Agent": "gotiq-harness/0.8.0",
                "Authorization": "Bearer [redacted 24 chars] h=0123456789abcdef",
            },
            "body": body,
        },
        "response": {
            "status": 200,
            "headers": {"X-Request-Id": "req-1", "X-Secret": secret},
            "body": json.dumps({"ok": True, "api_key": secret}),
        },
    }
    masked = mask_exchange_snapshot(raw_snapshot)
    serialized = json.dumps(masked)
    assert secret not in serialized
    assert masked["masked_by"] == "Gotiq"
    assert "masked_by" not in raw_snapshot
    assert raw_snapshot["request"]["body"] == body

    request = masked["request"]
    assert request["headers"]["X-Api-Key"] == hint
    assert request["headers"]["Content-Type"] == "application/json"
    assert request["headers"]["User-Agent"] == "gotiq-harness/0.8.0"
    assert request["headers"]["Authorization"] == "Bearer [redacted 24 chars] h=0123456789abcdef"
    assert secret not in request["url"]
    assert "page=2" in request["url"]
    assert json.loads(request["body"])["api_key"] == hint
    response = masked["response"]
    assert response["headers"]["X-Request-Id"] == "req-1"
    assert response["headers"]["X-Secret"] == hint
    assert json.loads(response["body"])["api_key"] == hint
    assert json.loads(response["body"])["ok"] is True

    again = mask_exchange_snapshot(masked)
    assert again == masked


def test_mask_sensitive_text_applies_known_secret_patterns():
    key = "AKIAABCDEFGHIJKLMNOP"
    masked = mask_sensitive_text(json.dumps({"note": f"key {key}"}))
    assert key not in masked
    assert "[redacted:aws_access_key]" in masked


def test_range_debug_config_secret_is_masked_in_case_file_and_still_proven(tmp_path):
    with make_range_server(mode="vulnerable") as server:
        h = _case(tmp_path, [server.url], budget=10)
        h.set_field("map.assets", [server.url])
        h.set_field("map.entrypoints", ["GET /api/debug/config"])
        h.set_field("map.trust_boundaries", ["browser -> api"])
        h.advance()
        h.add_hypothesis(
            title="Debug config leaks an api_key",
            bug_class="information disclosure",
            target="GET /api/debug/config",
            why="The debug endpoint prints configuration without auth.",
            impact="A caller can read an API key.",
            test_plan="Request /api/debug/config without a login.",
            severity="medium",
        )
        h.advance()
        out = _http_request(h, url="/api/debug/config")
        assert "HTTP 200" in out
        h.add_evidence(
            kind="request",
            summary="Unauthenticated debug config returned an api_key field.",
            request_id="REQ-1",
            role="attack",
            hypothesis_id="H-1",
            redacted=True,
        )
        case = h.case()
        item = case["evidence"][0]
        assert item["recorded"] is True
        assert item["redacted"] is True
        exchange = item["exchange"]
        assert exchange["masked_by"] == "Gotiq"
        assert exchange["response"]["status"] == 200
        body = exchange["response"]["body"]
        assert FAKE_DEBUG_SECRET not in body
        assert FAKE_DEBUG_SECRET[:2] + f"[masked {len(FAKE_DEBUG_SECRET)} chars]" in body
        assert '"debug": true' in body
        assert '"db": "sqlite:///range.db"' in body

        case_file = h.store.case_path(str(case["id"])).read_text(encoding="utf-8")
        assert FAKE_DEBUG_SECRET not in case_file

        prove_out = h.prove_hypothesis(
            "H-1",
            "An unauthenticated request returned debug configuration and an api_key.",
            ["E-1"],
            steps=["Request /api/debug/config without a login."],
            fix="Remove the debug endpoint from deployed builds.",
            verification="Request /api/debug/config and expect 404.",
            severity="medium",
        )
        assert "not accepted yet" not in prove_out
        assert "Marked H-1 as proven." in prove_out
        check = prove_evidence(h.case())
        assert check.ok, check.message
        rendered = render_report(h.case())
        assert FAKE_DEBUG_SECRET not in rendered
        data = findings_json(h.case())
        assert FAKE_DEBUG_SECRET not in data


def test_prove_message_says_not_accepted_yet_when_gate_refuses(tmp_path):
    with make_range_server(mode="vulnerable") as server:
        h = _case(tmp_path, [server.url], budget=10)
        _prepare_high(h)
        _record_pair(h, "/api/orders/2", "/api/orders/2")
        h.advance()
        assert h.case()["stage"] == "prove"
        out = h.prove_hypothesis(
            "H-1",
            "User 1 read order 2 owned by bob.",
            ["E-1", "E-2"],
            steps=["Request order 2 as user 1."],
            fix="Check ownership.",
            verification="Expect 403.",
            severity="high",
            severity_reason="Reads another customer's order.",
        )
        assert "not accepted yet" in out
        assert "Gate: BLOCKED" in out
        assert "same request" in out
        assert not prove_evidence(h.case()).ok


def test_prove_message_still_accepts_a_valid_high_proof(tmp_path):
    with make_range_server(mode="vulnerable") as server:
        h = _case(tmp_path, [server.url], budget=10)
        _prepare_high(h)
        _record_pair(h, "/api/orders/2", "/api/orders/1")
        h.advance()
        assert h.case()["stage"] == "prove"
        _mark_verified(h)
        out = h.prove_hypothesis(
            "H-1",
            "User 1 read order 2 owned by bob while their own order 1 belongs to alice.",
            ["E-1", "E-2"],
            steps=["Request order 2 as user 1."],
            fix="Check ownership.",
            verification="Expect 403.",
            severity="high",
            severity_reason="Reads another customer's order.",
        )
        assert "not accepted yet" not in out
        assert "Marked H-1 as proven." in out
        assert "Gate: PASS" in out
        assert h.gate().passed


def test_mask_sensitive_text_masks_odd_query_and_multiline_form_parts():
    secret = FAKE_DEBUG_SECRET
    hint = secret[:2] + f"[masked {len(secret)} chars]"
    assert mask_sensitive_text(f"api_key={secret}&") == f"api_key={hint}&"
    both = mask_sensitive_text(f"name=alice&&api_key={secret}&flag&page=2")
    assert secret not in both
    assert "name=alice" in both
    assert f"api_key={hint}" in both
    assert "flag" in both
    assert "page=2" in both
    trailing = mask_sensitive_text(f"name=alice&api_key={secret}&")
    assert secret not in trailing
    assert "name=alice" in trailing
    assert f"api_key={hint}" in trailing
    multiline = mask_sensitive_text(f"name=alice\napi_key={secret}")
    assert secret not in multiline
    assert multiline == f"name=alice\napi_key={hint}"
    semicolons = mask_sensitive_text(f"name=alice; api_key={secret}; page=2")
    assert secret not in semicolons
    assert f"api_key={hint}" in semicolons
    assert "name=alice" in semicolons and "page=2" in semicolons

    snapshot = {
        "request": {
            "method": "GET",
            "url": f"http://127.0.0.1/api/debug/config?api_key={secret}&",
            "headers": {},
            "body": f"name=alice&api_key={secret}&",
        },
        "response": {"status": 200, "headers": {}, "body": f"name=alice\napi_key={secret}"},
    }
    masked = mask_exchange_snapshot(snapshot)
    assert secret not in json.dumps(masked)
    assert f"api_key={hint}&" in masked["request"]["url"]
    assert f"api_key={hint}" in masked["request"]["body"]
    assert f"api_key={hint}" in masked["response"]["body"]

    hash_key = "project-key-0123456789abcdef0123456789abcdef"
    with_digest = mask_sensitive_text(f"api_key={secret}&", hash_key=hash_key)
    assert with_digest.startswith(f"api_key={hint} h=")
    assert with_digest.endswith("&")
    assert mask_sensitive_text(with_digest, hash_key=hash_key) == with_digest
    other = "Z" + secret[1:]
    assert mask_sensitive_text(f"api_key={other}&", hash_key=hash_key) != with_digest
    assert mask_field_value("1", hash_key=hash_key) != mask_field_value("2", hash_key=hash_key)
    assert mask_field_value("1", hash_key=hash_key).startswith("[masked 1 chars] h=")
    assert mask_field_value("true", hash_key=hash_key) != mask_field_value(
        "truX", hash_key=hash_key
    )
    assert mask_field_value("true", hash_key=hash_key).startswith("tr[masked 4 chars] h=")

    nested = json.dumps(
        {
            "api_key": secret,
            "nested": {"items": [{"password": "hunter2-pass", "label": "keep-me"}]},
        }
    )
    masked_nested = mask_sensitive_text(nested, hash_key=hash_key)
    parsed = json.loads(masked_nested)
    assert parsed["api_key"] == mask_field_value(secret, hash_key=hash_key)
    assert parsed["nested"]["items"][0]["password"] == mask_field_value(
        "hunter2-pass", hash_key=hash_key
    )
    assert parsed["nested"]["items"][0]["label"] == "keep-me"
    assert "h=" in parsed["api_key"]
    assert "h=" in parsed["nested"]["items"][0]["password"]
    assert mask_sensitive_text(masked_nested, hash_key=hash_key) == masked_nested


def test_mask_sensitive_text_masks_malformed_or_truncated_json():
    secret = FAKE_DEBUG_SECRET
    hint = secret[:2] + f"[masked {len(secret)} chars]"
    variants = [
        (f'{{"debug":true,"api_key":"{secret}"', f'{{"debug":true,"api_key":"{hint}"'),
        (f'{{"api_key":"{secret}', f'{{"api_key":"{hint}'),
        ('{"api_key":12345678', '{"api_key":12[masked 8 chars]'),
        (f'{{"nested":[{{"password":"{secret}"', f'{{"nested":[{{"password":"{hint}"'),
    ]
    for raw, expected in variants:
        masked = mask_sensitive_text(raw)
        assert secret not in masked
        assert masked == expected
    key = "AKIAABCDEFGHIJKLMNOP"
    with_pattern = mask_sensitive_text(f'{{"note":"{key}')
    assert key not in with_pattern
    assert "[redacted:aws_access_key]" in with_pattern

    hash_key = "project-key-0123456789abcdef0123456789abcdef"
    with_digest = mask_sensitive_text(f'{{"api_key":"{secret}"', hash_key=hash_key)
    assert secret not in with_digest
    assert " h=" in with_digest
    assert mask_sensitive_text(with_digest, hash_key=hash_key) == with_digest


def test_mask_sensitive_text_masks_bom_dangling_and_json_like_forms():
    secret = FAKE_DEBUG_SECRET
    hint = secret[:2] + f"[masked {len(secret)} chars]"
    hash_key = "project-key-0123456789abcdef0123456789abcdef"
    variants = [
        f'\ufeff{{"debug": true, "api_key": "{secret}"}}',
        '{"debug": true, "api_key": "' + secret + "\\",
        '{"api_key":"' + secret + "\\",
        "{'api_key': '" + secret + "'}",
        '{api_key: "' + secret + '"}',
        "{api_key: '" + secret + "'}",
        '{"api\\u005fkey": "' + secret + '"}',
    ]
    for raw in variants:
        masked = mask_sensitive_text(raw)
        assert secret not in masked, raw
        assert hint in masked, raw
        assert mask_sensitive_text(masked) == masked, raw
        with_digest = mask_sensitive_text(raw, hash_key=hash_key)
        assert secret not in with_digest, raw
        assert " h=" in with_digest, raw
        assert mask_sensitive_text(with_digest, hash_key=hash_key) == with_digest, raw


def test_mask_sensitive_text_malformed_scalar_is_idempotent_and_store_stable(tmp_path):
    raw = '{"api_key":12345678'
    once = mask_sensitive_text(raw)
    assert once == '{"api_key":12[masked 8 chars]'
    assert mask_sensitive_text(once) == once

    hash_key = "project-key-0123456789abcdef0123456789abcdef"
    with_key = mask_sensitive_text(raw, hash_key=hash_key)
    assert with_key.startswith('{"api_key":12[masked 8 chars] h=')
    assert len(with_key.rsplit(" h=", 1)[1]) == 16
    assert mask_sensitive_text(with_key, hash_key=hash_key) == with_key
    assert mask_sensitive_text(with_key) == with_key

    h = _case(tmp_path, ["http://127.0.0.1"], budget=10)
    case = h.case()
    exchange = {
        "request": {
            "method": "GET",
            "url": "http://127.0.0.1/api",
            "headers": {},
            "body": raw,
        },
        "response": {
            "status": 200,
            "headers": {"Content-Type": "application/json"},
            "body": raw,
        },
    }
    case["evidence"] = [
        {
            "id": "E-1",
            "kind": "request",
            "summary": "truncated scalar snapshot",
            "redacted": True,
            "recorded": True,
            "request_id": "REQ-1",
            "role": "attack",
            "exchange": exchange,
        }
    ]
    h.store.save_case(case)
    first = h.store.load_case(str(case["id"]))["evidence"]
    h.store.save_case(h.store.load_case(str(case["id"])))
    second = h.store.load_case(str(case["id"]))["evidence"]
    assert first == second
    assert " h=" in first[0]["exchange"]["request"]["body"]
    assert " h=" in first[0]["exchange"]["response"]["body"]


def test_traffic_log_masks_request_and_evidence_and_replay_refuses_masked_values(tmp_path):
    with make_range_server(mode="vulnerable") as server:
        h = _case(tmp_path, [server.url], budget=12)
        h.approve("http-write", "Write test approved on the lab", approved_by="Mantaka")
        h.set_field("map.assets", [server.url])
        h.set_field("map.entrypoints", ["GET /api/debug/config"])
        h.set_field("map.trust_boundaries", ["browser -> api"])
        h.advance()
        h.add_hypothesis(
            title="Debug config leaks an api_key",
            bug_class="information disclosure",
            target="GET /api/debug/config",
            why="The debug endpoint prints configuration without auth.",
            impact="A caller can read an API key.",
            test_plan="Request /api/debug/config without a login.",
            severity="medium",
        )
        h.advance()

        secret = FAKE_DEBUG_SECRET
        hint = secret[:2] + f"[masked {len(secret)} chars]"
        out_url = _http_request(h, url=f"/api/debug/config?api_key={secret}")
        assert "HTTP 200" in out_url
        out_header = _http_request(
            h, url="/api/debug/config", headers={"X-User": f"{secret} [masked 1 chars]"}
        )
        assert "HTTP 200" in out_header
        body = json.dumps({"api_key": secret, "note": "keep-me"})
        out_body = _http_request(h, method="POST", url="/api/debug/config", body=body)
        assert "HTTP 404" in out_body
        out_plain = _http_request(h, url="/api/debug/config")
        assert "HTTP 200" in out_plain

        log_text = h.store.evidence_path().read_text(encoding="utf-8")
        assert secret not in log_text
        entries = [json.loads(line) for line in log_text.splitlines() if line.strip()]
        assert len(entries) == 4
        req_url = entries[0]["request"]
        assert f"api_key={hint} h=" in req_url["url"]
        assert "?api_key=" in req_url["url"]
        req_header = entries[1]["request"]
        assert req_header["headers"]["X-User"].startswith("FA[masked 45 chars] h=")
        assert secret not in json.dumps(req_header)
        req_body = entries[2]["request"]
        parsed_body = json.loads(req_body["body"])
        assert parsed_body["api_key"].startswith(hint + " h=")
        assert parsed_body["note"] == "keep-me"
        assert entries[3]["request"]["url"].endswith("/api/debug/config")

        history = _http_history(h)
        assert secret not in history
        assert f"api_key={hint}" in history
        diff = _http_diff(h, baseline_id="REQ-1", comparison_id="REQ-4")
        assert secret not in diff
        assert "request_matches" in diff

        with pytest.raises(HarnessError, match="redacted in the traffic log"):
            _http_replay(h, request_id="REQ-1")
        with pytest.raises(HarnessError, match="redacted in the traffic log"):
            _http_replay(h, request_id="REQ-2")
        with pytest.raises(HarnessError, match="redacted in the traffic log"):
            _http_replay(h, request_id="REQ-3")
        replay_url = _http_replay(h, request_id="REQ-1", url=f"/api/debug/config?api_key={secret}")
        assert "HTTP 200" in replay_url
        replay_header = _http_replay(h, request_id="REQ-2", headers={"X-User": "1"})
        assert "HTTP 200" in replay_header
        replay_body = _http_replay(h, request_id="REQ-3", body=body)
        assert "HTTP 404" in replay_body
        replay_plain = _http_replay(h, request_id="REQ-4")
        assert "HTTP 200" in replay_plain

        for index in range(1, 5):
            h.add_evidence(
                kind="request",
                summary=f"Recorded request {index}.",
                request_id=f"REQ-{index}",
                role="attack",
                hypothesis_id="H-1",
                redacted=True,
            )
        proven = h.prove_hypothesis(
            "H-1",
            "An unauthenticated request returned debug configuration and an api_key.",
            ["E-1"],
            steps=["GET /api/debug/config"],
            fix="Remove the debug endpoint from deployed builds.",
            verification="Request /api/debug/config and expect 404.",
            severity="medium",
        )
        assert "Marked H-1 as proven." in proven
        case = h.case()
        assert secret not in json.dumps(case)
        case_file = h.store.case_path(str(case["id"])).read_text(encoding="utf-8")
        assert secret not in case_file
        assert secret not in h.store.evidence_path().read_text(encoding="utf-8")
        for text in (
            render_report(case),
            findings_json(case),
            findings_csv(case),
            sarif_report(case),
            export_content(case, "coverage"),
        ):
            assert secret not in text
        assert secret not in h.report_markdown()


def test_load_case_repairs_legacy_raw_case_file_on_disk(tmp_path):
    h = _case(tmp_path, ["http://127.0.0.1"], budget=10)
    case = h.case()
    case["evidence"] = [
        {
            "id": "E-1",
            "kind": "request",
            "summary": "old raw snapshot",
            "redacted": True,
            "recorded": True,
            "request_id": "REQ-1",
            "role": "attack",
            "exchange": _raw_debug_exchange(),
        }
    ]
    path = h.store.case_path(str(case["id"]))
    path.write_text(json.dumps(case, indent=2) + "\n", encoding="utf-8")

    loaded = h.store.load_case(str(case["id"]))
    assert FAKE_DEBUG_SECRET not in json.dumps(loaded)
    on_disk = path.read_text(encoding="utf-8")
    assert FAKE_DEBUG_SECRET not in on_disk
    parsed = json.loads(on_disk)
    assert parsed["evidence"][0]["exchange"]["masked_by"] == "Gotiq"
    assert " h=" in parsed["evidence"][0]["exchange"]["response"]["body"]

    path.write_text(json.dumps(case, indent=2) + "\n", encoding="utf-8")
    rendered = h.report_markdown()
    assert FAKE_DEBUG_SECRET not in rendered
    on_disk = path.read_text(encoding="utf-8")
    assert FAKE_DEBUG_SECRET not in on_disk
    assert json.loads(on_disk)["evidence"][0]["exchange"]["masked_by"] == "Gotiq"

    path.write_text(json.dumps(case, indent=2) + "\n", encoding="utf-8")
    with h.store.edit_lock():
        nested = h.store.load_case(str(case["id"]))
        assert FAKE_DEBUG_SECRET not in json.dumps(nested)
    on_disk = path.read_text(encoding="utf-8")
    assert FAKE_DEBUG_SECRET not in on_disk
    assert json.loads(on_disk)["evidence"][0]["exchange"]["masked_by"] == "Gotiq"


def test_header_masking_requires_a_whole_value_mask_match():
    secret = FAKE_DEBUG_SECRET
    raw_user = f"{secret} [masked 1 chars]"
    raw_cookie = "session=abc [redacted 3 chars]"
    snapshot = {
        "request": {
            "method": "GET",
            "url": "http://127.0.0.1/api",
            "headers": {
                "X-User": raw_user,
                "X-Admin": "true",
                "Authorization": "Bearer [redacted 24 chars] h=0123456789abcdef",
                "Cookie": raw_cookie,
            },
            "body": "",
        }
    }
    masked = mask_exchange_snapshot(snapshot)
    headers = masked["request"]["headers"]
    assert secret not in json.dumps(masked)
    assert headers["X-User"] == mask_field_value(raw_user)
    assert headers["X-Admin"] == "true"
    assert headers["Authorization"] == "Bearer [redacted 24 chars] h=0123456789abcdef"
    assert headers["Cookie"] == mask_field_value(raw_cookie)


def test_traffic_log_masks_sensitive_response_body_and_keeps_replay(tmp_path):
    with make_range_server(mode="vulnerable") as server:
        h = _case(tmp_path, [server.url], budget=10)
        out = _http_request(h, url="/api/debug/config")
        assert "HTTP 200" in out
        log_path = h.store.evidence_path()
        log_text = log_path.read_text(encoding="utf-8")
        assert FAKE_DEBUG_SECRET not in log_text
        entry = json.loads(log_text.splitlines()[-1])
        body = entry["response"]["body"]
        hint = FAKE_DEBUG_SECRET[:2] + f"[masked {len(FAKE_DEBUG_SECRET)} chars]"
        assert hint in body
        assert " h=" in body
        parsed = json.loads(body)
        assert parsed["api_key"].startswith(hint + " h=")
        assert parsed["debug"] is True
        replayed = _http_replay(h, request_id="REQ-1")
        assert "HTTP 200" in replayed
        h.add_evidence(
            kind="request",
            summary="Debug config leak.",
            request_id="REQ-1",
            redacted=True,
        )
        exchange = h.case()["evidence"][0]["exchange"]
        assert FAKE_DEBUG_SECRET not in json.dumps(exchange)
        assert exchange["masked_by"] == "Gotiq"
        assert mask_exchange_snapshot(exchange, hash_key=h.store.redact_key()) == exchange


def test_traffic_log_masks_before_truncating_response_body(tmp_path, monkeypatch):
    import gotiq.tools as tools_module

    full = json.dumps({"debug": True, "db": "sqlite:///range.db", "api_key": FAKE_DEBUG_SECRET})
    cutoff = full.index(FAKE_DEBUG_SECRET) + 10
    monkeypatch.setattr(tools_module, "MAX_LOG_BODY", cutoff)
    with make_range_server(mode="vulnerable") as server:
        h = _case(tmp_path, [server.url], budget=10)
        out = _http_request(h, url="/api/debug/config")
        assert "HTTP 200" in out
        entry = json.loads(h.store.evidence_path().read_text(encoding="utf-8").splitlines()[-1])
        logged = entry["response"]["body"]
        assert FAKE_DEBUG_SECRET[:10] not in logged
        assert "FA[masked" in logged


def _raw_debug_exchange() -> dict:
    return {
        "request": {
            "method": "GET",
            "url": f"http://127.0.0.1/api/debug/config?api_key={FAKE_DEBUG_SECRET}&",
            "headers": {"X-Api-Key": FAKE_DEBUG_SECRET, "X-User": "1"},
            "body": f"name=alice&api_key={FAKE_DEBUG_SECRET}&",
        },
        "response": {
            "status": 200,
            "headers": {"Content-Type": "application/json"},
            "body": json.dumps({"debug": True, "api_key": FAKE_DEBUG_SECRET}),
        },
    }


def test_load_case_masks_raw_copy_and_export_rewrites_case_file(tmp_path):
    h = _case(tmp_path, ["http://127.0.0.1"], budget=10)
    case = h.case()
    case["evidence"] = [
        {
            "id": "E-1",
            "kind": "request",
            "summary": "old raw snapshot",
            "redacted": True,
            "recorded": True,
            "request_id": "REQ-1",
            "role": "attack",
            "exchange": _raw_debug_exchange(),
        }
    ]
    path = h.store.case_path(str(case["id"]))
    path.write_text(json.dumps(case, indent=2) + "\n", encoding="utf-8")
    loaded = h.store.load_case(str(case["id"]))
    assert FAKE_DEBUG_SECRET not in json.dumps(loaded)
    exchange = loaded["evidence"][0]["exchange"]
    assert exchange["masked_by"] == "Gotiq"
    assert " h=" in exchange["response"]["body"]

    out = h.export(tmp_path / "out.md", "md")
    assert out.is_file()
    assert FAKE_DEBUG_SECRET not in out.read_text(encoding="utf-8")
    cleaned = path.read_text(encoding="utf-8")
    assert FAKE_DEBUG_SECRET not in cleaned
    assert '"masked_by": "Gotiq"' in cleaned
    assert " h=" in cleaned
    reloaded = h.store.load_case(str(case["id"]))
    assert reloaded["evidence"][0]["exchange"]["masked_by"] == "Gotiq"


def _record_custom_pair(
    h: Harness,
    attack_url: str,
    attack_headers: dict[str, str],
    control_url: str,
    control_headers: dict[str, str],
) -> None:
    attack_out = _http_request(h, url=attack_url, headers=attack_headers)
    control_out = _http_request(h, url=control_url, headers=control_headers)
    assert attack_out.startswith("HTTP ") and control_out.startswith("HTTP ")
    h.add_evidence(
        kind="request",
        summary="Attack request",
        request_id="REQ-1",
        role="attack",
        hypothesis_id="H-1",
        redacted=True,
    )
    h.add_evidence(
        kind="request",
        summary="Control request",
        request_id="REQ-2",
        role="control",
        hypothesis_id="H-1",
        redacted=True,
    )


def test_high_idor_same_url_different_users_gives_same_answer_guidance(tmp_path):
    with make_range_server(mode="vulnerable") as server:
        h = _case(tmp_path, [server.url], budget=10)
        _prepare_high(h)
        _record_custom_pair(h, "/api/orders/2", {"X-User": "1"}, "/api/orders/2", {"X-User": "2"})
        h.advance()
        assert h.case()["stage"] == "prove"
        out = h.prove_hypothesis(
            "H-1",
            "User 1 read order 2 owned by bob.",
            ["E-1", "E-2"],
            steps=["Request order 2 as user 1."],
            fix="Check ownership.",
            verification="Expect 403.",
            severity="high",
            severity_reason="Reads another customer's order.",
        )
        assert "not accepted yet" in out
        assert "same answer" in out
        assert "normal" in out
        assert "without login" in out
        assert "same request" not in out


def test_high_admin_header_pair_with_truthy_values_proves(tmp_path):
    with make_range_server(mode="vulnerable") as server:
        h = _case(tmp_path, [server.url], budget=10)
        _prepare_high(h, "GET /admin")
        _record_custom_pair(h, "/admin", {"X-Admin": "true"}, "/admin", {"X-Admin": "truX"})
        h.advance()
        assert h.case()["stage"] == "prove"
        _mark_verified(h)
        out = h.prove_hypothesis(
            "H-1",
            "The X-Admin header granted admin access without a session.",
            ["E-1", "E-2"],
            steps=["Send X-Admin true."],
            fix="Do not trust a client admin header.",
            verification="Expect 403.",
            severity="high",
            severity_reason="Reads the admin user list without a login.",
        )
        assert "not accepted yet" not in out
        assert "Marked H-1 as proven." in out
        assert "Gate: PASS" in out
        assert h.gate().passed
        check = prove_evidence(h.case())
        assert check.ok, check.message
        evidence = h.case()["evidence"]
        attack_headers = evidence[0]["exchange"]["request"]["headers"]
        control_headers = evidence[1]["exchange"]["request"]["headers"]
        assert attack_headers["X-Admin"] != control_headers["X-Admin"]


def test_proof_refused_for_only_matches_the_given_hypothesis():
    case = {
        "stage": "prove",
        "hypotheses": [
            {
                "id": "H-1",
                "status": "proven",
                "proof": "Valid proof for H-1.",
                "evidence_ids": ["E-1"],
                "severity": "medium",
            },
            {
                "id": "H-2",
                "status": "proven",
                "proof": "Proof for H-2 citing E-1.",
                "evidence_ids": ["E-1"],
                "severity": "medium",
            },
        ],
        "evidence": [
            {
                "id": "E-1",
                "kind": "request",
                "summary": "Evidence summary.",
                "recorded": False,
                "hypothesis_id": "H-1",
            }
        ],
    }
    gate = evaluate_stage(case)
    check = gate.check("prove.evidence")
    assert check is not None and not check.ok
    assert "H-2 cites E-1, which is linked to H-1" in check.message
    assert _proof_refused_for(gate, "H-2") is True
    assert _proof_refused_for(gate, "H-1") is False


def test_proving_valid_hypothesis_ignores_other_hypothesis_blocker(tmp_path):
    h = _case(tmp_path, ["http://127.0.0.1"], budget=10)
    h.set_field("map.assets", ["http://127.0.0.1"])
    h.set_field("map.entrypoints", ["GET /api/orders/2"])
    h.set_field("map.trust_boundaries", ["browser -> api"])
    h.advance()
    h.add_hypothesis(
        title="Valid issue",
        bug_class="broken access control",
        target="GET /api/orders/2",
        why="The handler trusts X-User.",
        impact="Read another user's order.",
        test_plan="Request order 2 as user 1.",
        severity="medium",
    )
    h.add_hypothesis(
        title="Blocking issue",
        bug_class="information disclosure",
        target="GET /debug",
        why="Debug page is public.",
        impact="Leaks config.",
        test_plan="Fetch debug page.",
        severity="medium",
    )
    h.advance()
    h.add_evidence(
        kind="request",
        summary="Evidence for H-1.",
        hypothesis_id="H-1",
        redacted=True,
    )
    with h.store.edit_lock():
        case = h.case()
        case["hypotheses"][1].update(
            status="proven",
            proof="Proof for H-2.",
            evidence_ids=["E-1"],
        )
        h.store.save_case(case)
    out = h.prove_hypothesis(
        "H-1",
        "Valid proof for H-1.",
        ["E-1"],
        steps=["Request order 2 as user 1."],
        fix="Check ownership.",
        verification="Expect 403.",
        severity="medium",
    )
    assert "not accepted yet" not in out
    assert "Marked H-1 as proven." in out


def test_prove_before_prove_stage_checks_the_proof_gate(tmp_path):
    with make_range_server(mode="vulnerable") as server:
        h = _case(tmp_path, [server.url], budget=10)
        _prepare_high(h)
        assert h.case()["stage"] == "pick"
        _record_custom_pair(h, "/api/orders/2", {"X-User": "1"}, "/api/orders/2", {"X-User": "1"})
        invalid = h.prove_hypothesis(
            "H-1",
            "User 1 read order 2 owned by bob.",
            ["E-1", "E-2"],
            steps=["Request order 2 as user 1."],
            fix="Check ownership.",
            verification="Expect 403.",
            severity="high",
            severity_reason="Reads another customer's order.",
        )
        assert h.case()["stage"] == "pick"
        assert "not accepted yet" in invalid
        assert "Gate: BLOCKED" in invalid
        assert "Gate: PASS" not in invalid
        assert "same request" in invalid


def test_prove_before_prove_stage_accepts_a_valid_high_proof(tmp_path):
    with make_range_server(mode="vulnerable") as server:
        h = _case(tmp_path, [server.url], budget=10)
        _prepare_high(h)
        assert h.case()["stage"] == "pick"
        _record_custom_pair(h, "/api/orders/2", {"X-User": "1"}, "/api/orders/1", {"X-User": "1"})
        accepted = h.prove_hypothesis(
            "H-1",
            "User 1 read order 2 owned by bob while their own order 1 belongs to alice.",
            ["E-1", "E-2"],
            steps=["Request order 2 as user 1."],
            fix="Check ownership.",
            verification="Expect 403.",
            severity="high",
            severity_reason="Reads another customer's order.",
        )
        assert h.case()["stage"] == "pick"
        assert "not accepted yet" not in accepted
        assert "Marked H-1 as proven." in accepted
        assert "Gate: PASS" in accepted
        assert h.gate().passed


def test_malformed_json_sensitive_containers_and_plain_text_are_masked():
    key = "k" * 40
    secret = FAKE_DEBUG_SECRET
    cases = [
        '{"password": {"value": "' + secret + '"',
        '{"password": ["' + secret + '"]',
        '{"api_key": ["' + secret + '"]',
        '[{"user": {"name": "' + secret + '"',
        '\ufeff{"debug": true, "api_key": "' + secret + '"}',
        '{"debug": true, "api_key": "' + secret + "\\",
        "{'api_key': '" + secret + "'}",
        '{api_key: "' + secret + '"}',
        f"api_key: {secret}",
        f"saw api_key={secret}",
        f"see http://x/a?api_key={secret}&",
        f"curl -H 'Authorization: Bearer {secret}' http://x",
        f"secret {secret}",
    ]
    for raw in cases:
        once = mask_sensitive_text(raw, hash_key=key)
        assert secret not in once, raw
        assert mask_sensitive_text(once, hash_key=key) == once, raw


def test_mask_sensitive_url_masks_matrix_and_fragment_parameters():
    secret = FAKE_DEBUG_SECRET
    key = "k" * 40
    for raw in (
        f"/a;api_key={secret}",
        f"/a%3Bapi_key={secret}",
        f"/a?x=1#api_key={secret}",
        f"/a#api_key={secret}",
    ):
        masked = mask_sensitive_url(raw, hash_key=key)
        assert secret not in masked
        assert mask_sensitive_url(masked, hash_key=key) == masked


def test_request_matrix_url_secret_is_not_logged(tmp_path):
    secret = FAKE_DEBUG_SECRET
    with make_range_server(mode="vulnerable") as server:
        h = _case(tmp_path, [server.url], budget=10)
        for url in (
            f"/api/debug/config;api_key={secret}",
            f"/api/debug/config%3Bapi_key={secret}",
        ):
            _http_request(h, url=url)
        log_text = h.store.evidence_path().read_text(encoding="utf-8")
        assert secret not in log_text
        assert "FA[masked" in log_text


def test_legacy_http_log_is_repaired_and_history_diff_are_clean(tmp_path):
    secret = FAKE_DEBUG_SECRET
    h = _case(tmp_path, ["http://127.0.0.1"], budget=10)
    raw_entry = {
        "id": "REQ-1",
        "case": h.case()["id"],
        "ts": "2026-01-01T00:00:00+00:00",
        "request": {
            "method": "GET",
            "url": f"http://127.0.0.1/api/debug/config?api_key={secret}&",
            "identity": "operator",
            "headers": {"User-Agent": "gotiq-harness/0.8.0", "X-User": secret},
            "body": json.dumps({"api_key": secret, "note": "keep"}),
        },
        "response": {
            "status": 200,
            "headers": {"Content-Type": "application/json"},
            "body": json.dumps({"debug": True, "api_key": secret}),
        },
    }
    second = json.loads(json.dumps(raw_entry))
    second["id"] = "REQ-2"
    second["response"]["body"] = json.dumps({"debug": True, "api_key": secret + "-2"})
    path = h.store.evidence_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(raw_entry) + "\n" + json.dumps(second) + "\n", encoding="utf-8")

    history = _http_history(h)
    assert secret not in history
    assert secret not in path.read_text(encoding="utf-8")
    diff = _http_diff(h, baseline_id="REQ-1", comparison_id="REQ-2")
    assert secret not in diff
    stored = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
    assert all(item.get("masked_by") == "Gotiq" for item in stored)
    with pytest.raises(HarnessError, match="redacted"):
        _http_replay(h, request_id="REQ-1")


def test_legacy_case_free_text_is_masked_and_readonly_file_loads(tmp_path):
    import os
    import stat
    import time

    secret = FAKE_DEBUG_SECRET
    h = _case(tmp_path, ["http://127.0.0.1"], budget=10)
    case = h.case()
    case["evidence"] = [
        {
            "id": "E-1",
            "kind": "note",
            "summary": f"saw api_key={secret}",
            "redacted": False,
            "recorded": True,
        }
    ]
    case["hypotheses"] = [
        {
            "id": "H-1",
            "title": "Note leak",
            "bug_class": "x",
            "target": "GET /",
            "why": f"api_key={secret}",
            "impact": "x",
            "test_plan": "x",
            "severity": "low",
            "status": "open",
        }
    ]
    path = h.store.case_path(str(case["id"]))
    path.write_text(json.dumps(case, indent=2) + "\n", encoding="utf-8")
    loaded = h.store.load_case(str(case["id"]))
    assert secret not in json.dumps(loaded)
    assert secret not in path.read_text(encoding="utf-8")
    assert " h=" in json.dumps(loaded["evidence"][0]["summary"])

    case["evidence"][0]["summary"] = f"secret {secret}"
    path.write_text(json.dumps(case, indent=2) + "\n", encoding="utf-8")
    os.chmod(path, stat.S_IREAD)
    started = time.monotonic()
    try:
        loaded = h.store.load_case(str(case["id"]))
        assert secret not in json.dumps(loaded)
        assert time.monotonic() - started < 2
    finally:
        os.chmod(path, stat.S_IWRITE | stat.S_IREAD)


def test_request_body_with_noncredential_fields_stays_replayable(tmp_path):
    with make_range_server(mode="vulnerable") as server:
        h = _case(tmp_path, [server.url], budget=20)
        h.set_field("map.assets", [server.url])
        h.set_field("map.entrypoints", ["GET /api/debug/config"])
        h.set_field("map.trust_boundaries", ["browser -> api"])
        h.advance()
        h.add_hypothesis(
            title="Debug",
            bug_class="information disclosure",
            target="GET /api/debug/config",
            why="x",
            impact="x",
            test_plan="x",
            severity="medium",
        )
        h.advance()
        h.approve("http-write", "Write test approved", approved_by="Mantaka")
        body = json.dumps({"message": "Password Reset flow", "role": "normal", "note": "keep"})
        out = _http_request(h, method="POST", url="/api/debug/config", body=body)
        assert out.startswith("HTTP ")
        entry = json.loads(h.store.evidence_path().read_text(encoding="utf-8").splitlines()[0])
        assert entry["request"]["body"] == body
        assert _http_replay(h, request_id="REQ-1").startswith("HTTP ")


def test_readonly_legacy_case_still_exports(tmp_path):
    import os
    import stat

    secret = FAKE_DEBUG_SECRET
    h = _case(tmp_path, ["http://127.0.0.1"], budget=10)
    case = h.case()
    case["evidence"] = [
        {
            "id": "E-1",
            "kind": "request",
            "summary": "raw",
            "redacted": True,
            "recorded": True,
            "request_id": "REQ-1",
            "role": "attack",
            "exchange": _raw_debug_exchange(),
        }
    ]
    path = h.store.case_path(str(case["id"]))
    path.write_text(json.dumps(case, indent=2) + "\n", encoding="utf-8")
    os.chmod(path, stat.S_IREAD)
    try:
        out = h.export(tmp_path / "out.md", "md")
        assert out.is_file()
        assert secret not in out.read_text(encoding="utf-8")
    finally:
        os.chmod(path, stat.S_IWRITE | stat.S_IREAD)


def test_mid_sentence_plain_pair_masks_secret_but_not_prose():
    secret = FAKE_DEBUG_SECRET
    key = "k" * 40
    leaked = (
        f"The response contains api_key: {secret}",
        f'{{"message": "The response contains api_key: {secret}", "debug": true}}',
        f'{{"error": {{"detail": "leaked token: {secret}"}}}}',
    )
    for raw in leaked:
        masked = mask_sensitive_text(raw, hash_key=key)
        assert secret not in masked, raw
        assert mask_sensitive_text(masked, hash_key=key) == masked, raw
    for prose in (
        "api_key: leaked in response",
        "api_key: present in the response",
        "secret: exposed in log",
        "password: required length is 12",
        "Note role: normal",
        "Note user: alice",
    ):
        assert mask_sensitive_text(prose, hash_key=key) == prose, prose
