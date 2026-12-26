"""Regression tests for Phase 3c gate guidance and report deduplication."""

from __future__ import annotations

import json
from copy import deepcopy
from typing import Any

from kaiken.gates import _proof_pair_problem, prove_evidence
from kaiken.range import FAKE_DEBUG_SECRET, make_range_server
from kaiken.report import (
    export_content,
    findings_csv,
    findings_json,
    render_report,
    sarif_report,
)
from kaiken.service import Harness
from kaiken.store import Store
from kaiken.tools import _http_request


def _exchange(
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    body: str = "",
    status: int = 200,
    response_body: str = '{"ok": true}',
) -> dict[str, Any]:
    return {
        "request": {
            "method": method,
            "url": url,
            "headers": headers or {},
            "body": body,
        },
        "response": {
            "status": status,
            "headers": {"Content-Type": "application/json"},
            "body": response_body,
        },
    }


def _pair(
    attack_exchange: dict[str, Any],
    control_exchange: dict[str, Any],
    *,
    attack_id: str = "REQ-1",
    control_id: str = "REQ-2",
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    attacks = [{"request_id": attack_id, "exchange": attack_exchange}]
    controls = [{"request_id": control_id, "exchange": control_exchange}]
    return attacks, controls


def test_equal_answers_refusal_explains_the_right_control_for_access_bugs():
    attack = _exchange("GET", "http://app.test/orders/2", headers={"X-User": "1"})
    control = _exchange("GET", "http://app.test/orders/3", headers={"X-User": "1"})
    attacks, controls = _pair(attack, control)

    message = _proof_pair_problem("H-1", "GET /orders/{id}", attacks, controls)

    assert "same answer" in message
    assert "normal" in message
    assert "without login" in message


def test_proof_pair_keeps_other_refusal_reasons_intact():
    attack = _exchange("GET", "http://app.test/orders/2", headers={"X-User": "1"})
    attacks, controls = _pair(attack, attack, control_id="REQ-1")
    same_request = _proof_pair_problem("H-1", "GET /orders/{id}", attacks, controls)
    assert "different requests" in same_request

    unanswered = {"request": {"method": "GET", "url": "http://app.test/orders/2"}}
    attacks, controls = _pair(attack, unanswered)
    no_answer = _proof_pair_problem("H-1", "GET /orders/{id}", attacks, controls)
    assert "no recorded answer" in no_answer

    elsewhere = _exchange("GET", "http://app.test/profile", headers={"X-User": "1"})
    attacks, controls = _pair(attack, elsewhere)
    outside = _proof_pair_problem("H-1", "GET /orders/{id}", attacks, controls)
    assert "does not fit" in outside


def test_prove_evidence_refusal_includes_control_hint():
    attack = _exchange("GET", "http://app.test/orders/2", headers={"X-User": "1"})
    control = _exchange("GET", "http://app.test/orders/3", headers={"X-User": "1"})
    case: dict[str, Any] = {
        "report": {"hypothesis_id": "H-1", "severity": "high"},
        "hypotheses": [
            {
                "id": "H-1",
                "title": "IDOR",
                "target": "GET /orders/{id}",
                "status": "proven",
                "proof": "User 1 reads someone else's order.",
                "severity": "high",
                "evidence_ids": ["E-1", "E-2"],
            }
        ],
        "evidence": [
            {
                "id": "E-1",
                "kind": "request",
                "summary": "Attack",
                "recorded": True,
                "request_id": "REQ-1",
                "role": "attack",
                "exchange": attack,
            },
            {
                "id": "E-2",
                "kind": "request",
                "summary": "Control",
                "recorded": True,
                "request_id": "REQ-2",
                "role": "control",
                "exchange": control,
            },
        ],
    }

    check = prove_evidence(case)

    assert not check.ok
    assert "same answer" in check.message
    assert "normal" in check.message
    assert "without login" in check.message


def _report_case(with_extra: bool) -> dict[str, Any]:
    hypotheses: list[dict[str, Any]] = [
        {
            "id": "H-1",
            "title": "Main issue",
            "bug_class": "broken access control",
            "target": "GET /orders/2",
            "why": "No ownership check.",
            "impact": "Main impact from hypothesis.",
            "test_plan": "Read another user's order.",
            "risk": "read_only",
            "status": "proven",
            "proof": "User 1 reads order 2 owned by user 2.",
            "evidence_ids": ["E-1"],
            "severity": "medium",
            "steps": ["Main hypothesis step."],
            "fix": "Main hypothesis fix.",
            "verification": "Main hypothesis verification.",
        }
    ]
    evidence: list[dict[str, Any]] = [
        {
            "id": "E-1",
            "kind": "request",
            "summary": "MAIN EVIDENCE SUMMARY",
            "redacted": True,
        }
    ]
    if with_extra:
        hypotheses.append(
            {
                "id": "H-2",
                "title": "Extra issue",
                "bug_class": "information disclosure",
                "target": "GET /debug",
                "why": "Debug page is public.",
                "impact": "Extra impact.",
                "test_plan": "Fetch debug page.",
                "risk": "read_only",
                "status": "proven",
                "proof": "Debug page leaks config.",
                "evidence_ids": ["E-2"],
                "severity": "low",
                "steps": ["Extra step."],
                "fix": "Extra fix.",
                "verification": "Extra verification.",
            }
        )
        evidence.append(
            {
                "id": "E-2",
                "kind": "log",
                "summary": "EXTRA EVIDENCE SUMMARY",
                "redacted": True,
            }
        )
    return {
        "id": "case-1",
        "title": "Report",
        "status": "open",
        "stage": "report",
        "track": "engineer",
        "target": {"name": "app", "kind": "web", "url": "http://app.test"},
        "scope": {
            "allow": ["http://app.test"],
            "authorization": "Own lab",
            "budget": {"max_requests": 10},
            "rules": ["read only"],
        },
        "map": {"assets": ["app"], "entrypoints": ["/orders"], "trust_boundaries": ["login"]},
        "hypotheses": hypotheses,
        "evidence": evidence,
        "report": {
            "title": "Main issue",
            "severity": "medium",
            "summary": "Summary text.",
            "steps": ["MAIN STEP ONE", "MAIN STEP TWO"],
            "impact": "MAIN IMPACT TEXT",
            "fix": "MAIN FIX TEXT",
            "verification": "MAIN VERIFICATION TEXT",
            "hypothesis_id": "H-1",
            "evidence_ids": ["E-1"],
            "private": True,
        },
    }


def test_report_prints_main_finding_fields_once_with_one_finding():
    report = render_report(_report_case(with_extra=False))

    assert "### H-1: Main issue (medium)" in report
    assert report.count("MAIN STEP ONE") == 1
    assert report.count("MAIN STEP TWO") == 1
    assert report.count("MAIN IMPACT TEXT") == 1
    assert report.count("MAIN FIX TEXT") == 1
    assert report.count("MAIN VERIFICATION TEXT") == 1
    assert report.count("MAIN EVIDENCE SUMMARY") == 1


def test_report_prints_each_finding_once_with_extra_findings():
    report = render_report(_report_case(with_extra=True))

    assert "### H-1: Main issue (medium)" in report
    assert "### H-2: Extra issue (low)" in report
    assert report.count("MAIN STEP ONE") == 1
    assert report.count("MAIN STEP TWO") == 1
    assert report.count("MAIN IMPACT TEXT") == 1
    assert report.count("MAIN FIX TEXT") == 1
    assert report.count("MAIN VERIFICATION TEXT") == 1
    assert report.count("MAIN EVIDENCE SUMMARY") == 1
    assert report.count("Extra step.") == 1
    assert report.count("Extra fix.") == 1
    assert report.count("Extra verification.") == 1
    assert report.count("EXTRA EVIDENCE SUMMARY") == 1


def test_report_keeps_legacy_fields_when_no_finding_is_proven():
    case = deepcopy(_report_case(with_extra=False))
    case["hypotheses"][0]["status"] = "open"
    report = render_report(case)

    assert "## Steps to reproduce" in report
    assert "1. MAIN STEP ONE" in report
    assert "MAIN IMPACT TEXT" in report
    assert "MAIN FIX TEXT" in report
    assert "MAIN VERIFICATION TEXT" in report
    assert "MAIN EVIDENCE SUMMARY" in report


def _masked_secret_hint() -> str:
    return FAKE_DEBUG_SECRET[:2] + f"[masked {len(FAKE_DEBUG_SECRET)} chars]"


def _raw_debug_exchange() -> dict[str, Any]:
    return {
        "request": {
            "method": "GET",
            "url": f"http://app.test/api/debug/config?api_key={FAKE_DEBUG_SECRET}",
            "headers": {"X-Api-Key": FAKE_DEBUG_SECRET},
            "body": "",
        },
        "response": {
            "status": 200,
            "headers": {"Content-Type": "application/json"},
            "body": json.dumps(
                {
                    "debug": True,
                    "db": "sqlite:///range.db",
                    "api_key": FAKE_DEBUG_SECRET,
                }
            ),
        },
    }


def test_range_debug_finding_masks_snapshot_and_labels_kaiken_masking(tmp_path):
    with make_range_server(mode="vulnerable") as server:
        h = Harness(tmp_path)
        h.init(track="bounty", mode="pro")
        h.set_field("scope.authorization", "Self-owned local test range")
        h.set_field("scope.allow", [server.url])
        h.set_field("scope.budget", {"max_requests": 10})
        h.set_field("scope.rules", ["read only"])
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
        exchange = case["evidence"][0]["exchange"]
        assert exchange["masked_by"] == "Kaiken"
        assert FAKE_DEBUG_SECRET not in json.dumps(exchange)
        assert _masked_secret_hint() in exchange["response"]["body"]

        prove_out = h.prove_hypothesis(
            "H-1",
            "An unauthenticated request returned debug configuration and an api_key.",
            ["E-1"],
            steps=["Request /api/debug/config without a login."],
            fix="Remove the debug endpoint from deployed builds.",
            verification="Request /api/debug/config and expect 404.",
            severity="medium",
        )
        assert "Marked H-1 as proven." in prove_out
        assert prove_evidence(h.case()).ok

        report = render_report(h.case())
        assert "### H-1: Debug config leaks an api_key (medium)" in report
        assert "redacted, marked by the agent" in report
        assert "masked by Kaiken" in report
        assert report.count("masked by Kaiken") == 1
        assert FAKE_DEBUG_SECRET not in report

        data = json.loads(findings_json(h.case()))
        rendered_evidence = data["findings"][0]["evidence"][0]
        assert rendered_evidence["snapshot_masked"] is True
        assert rendered_evidence["masked_by"] == "Kaiken"
        assert rendered_evidence["masked_label"] == "masked by Kaiken"
        assert rendered_evidence["exchange"]["masked_by"] == "Kaiken"
        assert FAKE_DEBUG_SECRET not in json.dumps(data)


def _case_with_raw_snapshot() -> dict[str, Any]:
    case = deepcopy(_report_case(with_extra=False))
    item = case["evidence"][0]
    item["recorded"] = True
    item["request_id"] = "REQ-1"
    item["role"] = "attack"
    item["exchange"] = _raw_debug_exchange()
    return case


def test_old_raw_snapshot_is_masked_in_report_and_all_exports():
    case = _case_with_raw_snapshot()
    before = deepcopy(case)
    assert FAKE_DEBUG_SECRET in json.dumps(case)

    report = render_report(case)
    json_text = findings_json(case)
    csv_text = findings_csv(case)
    sarif_text = sarif_report(case)
    coverage_text = export_content(case, "coverage")

    for text in (report, json_text, csv_text, sarif_text, coverage_text):
        assert FAKE_DEBUG_SECRET not in text
    assert case == before
    assert "masked by Kaiken" in report
    assert _masked_secret_hint() in report

    data = json.loads(json_text)
    rendered_evidence = data["findings"][0]["evidence"][0]
    assert rendered_evidence["snapshot_masked"] is True
    assert rendered_evidence["masked_by"] == "Kaiken"
    assert rendered_evidence["exchange"]["masked_by"] == "Kaiken"
    assert rendered_evidence["exchange"]["response"]["status"] == 200
    assert _masked_secret_hint() in rendered_evidence["exchange"]["response"]["body"]
    assert _masked_secret_hint() in rendered_evidence["exchange"]["request"]["headers"]["X-Api-Key"]
    assert "api_key=" in rendered_evidence["exchange"]["request"]["url"]
    assert FAKE_DEBUG_SECRET not in rendered_evidence["exchange"]["request"]["url"]


def test_store_save_masks_old_raw_snapshot_in_case_file(tmp_path):
    store = Store(tmp_path)
    created = store.initialize(track="bounty", mode="pro")
    case_id = created["id"]
    case = store.load_case(case_id)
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

    store.save_case(case)

    saved_text = store.case_path(case_id).read_text(encoding="utf-8")
    assert FAKE_DEBUG_SECRET not in saved_text
    assert '"masked_by": "Kaiken"' in saved_text
    loaded = store.load_case(case_id)
    assert loaded["evidence"][0]["exchange"]["masked_by"] == "Kaiken"
    assert _masked_secret_hint() in loaded["evidence"][0]["exchange"]["response"]["body"]

    store.save_case(loaded)
    again = store.load_case(case_id)
    assert again["evidence"] == loaded["evidence"]
