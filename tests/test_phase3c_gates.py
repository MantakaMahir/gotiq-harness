"""Regression tests for Phase 3c gate guidance and report deduplication."""

from __future__ import annotations

from copy import deepcopy
from typing import Any

from gotiq.gates import _proof_pair_problem, prove_evidence
from gotiq.report import render_report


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
