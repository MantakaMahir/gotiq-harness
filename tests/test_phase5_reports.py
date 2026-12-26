"""Phase 5 reports: CWE/CVSS/SARIF metadata, clear header, honest block, HTML and endings."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest

from kaiken import __version__
from kaiken.cli import EXIT_ERROR, EXIT_OK, main
from kaiken.errors import HarnessError
from kaiken.gates import evaluate_stage, report_fields, report_recorded
from kaiken.report import (
    AGENT_STATEMENT_LABEL,
    RECORDED_AGENT_LABEL,
    export_content,
    findings,
    findings_json,
    normalize_cwe,
    parse_cvss_vector,
    render_html,
    render_report,
    sarif_report,
)
from kaiken.scan import build_scan_plan, create_scan_case
from kaiken.service import Harness

VALID_CVSS = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
XSS_CVSS = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"


def _hyp(**overrides: Any) -> dict[str, Any]:
    item: dict[str, Any] = {
        "id": "H-1",
        "title": "Reflected cross-site scripting",
        "bug_class": "cross-site scripting",
        "target": "GET /search?q=",
        "why": "The query is echoed.",
        "impact": "Script runs in another user's session.",
        "test_plan": "Send a script tag in q.",
        "risk": "read_only",
        "status": "proven",
        "proof": "The response echoed the script tag unescaped.",
        "evidence_ids": ["E-1"],
        "severity": "medium",
        "severity_reason": "Needs a victim to open the crafted link.",
        "steps": ["Open /search?q=<script>alert(1)</script>."],
        "fix": "Escape q on output.",
        "verification": "Repeat and expect an escaped value.",
    }
    item.update(overrides)
    return item


def _case(**overrides: Any) -> dict[str, Any]:
    case: dict[str, Any] = {
        "id": "case-20261226-1",
        "title": "Shop review",
        "status": "open",
        "stage": "report",
        "track": "bounty",
        "created_at": "2026-12-25T10:00:00+00:00",
        "updated_at": "2026-12-26T11:00:00+00:00",
        "target": {
            "name": "Shop app",
            "kind": "web",
            "url": "https://shop.example.test",
            "revision": "abc123",
        },
        "scope": {
            "authorization": "Authorised by Owner for a paid test",
            "allow": ["https://shop.example.test"],
            "deny": [],
            "budget": {"max_requests": 20},
            "rules": ["read only"],
        },
        "map": {
            "summary": "Shop web app.",
            "assets": ["web"],
            "entrypoints": ["GET /search"],
            "trust_boundaries": ["internet -> app"],
        },
        "hypotheses": [_hyp()],
        "evidence": [
            {
                "id": "E-1",
                "kind": "request",
                "summary": "Response reflected the script tag.",
                "reference": "GET /search?q=test",
                "redacted": True,
                "recorded": False,
            }
        ],
        "report": {
            "title": "Reflected cross-site scripting on search",
            "severity": "medium",
            "summary": "The search query is reflected without escaping.",
            "steps": ["Open /search?q=<script>alert(1)</script>."],
            "impact": "Script runs in a victim's session.",
            "fix": "Escape q on output.",
            "verification": "Repeat and expect an escaped value.",
            "hypothesis_id": "H-1",
            "evidence_ids": ["E-1"],
            "coverage": ["Tested /search with a script tag", "Skipped /admin: login required"],
            "private": True,
        },
    }
    case.update(overrides)
    return case


def _write_lines(path: Path, count: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(f"line {number}\n" for number in range(1, count + 1)), encoding="utf-8")


def _harness_to_prove(tmp_path: Path, *, severity: str = "medium") -> Harness:
    h = Harness(tmp_path)
    h.init(name="Shop", track="bounty", mode="pro")
    h.set_field("scope.authorization", "Authorised by Owner for a paid test")
    h.set_field("scope.allow", ["https://shop.example.test"])
    h.set_field("scope.budget", {"max_requests": 20})
    h.set_field("scope.rules", ["read only"])
    h.set_field(
        "target",
        {
            "name": "Shop app",
            "kind": "web",
            "url": "https://shop.example.test",
            "revision": "abc123",
        },
    )
    h.advance()
    h.set_field("map.assets", ["web"])
    h.set_field("map.entrypoints", ["GET /search"])
    h.set_field("map.trust_boundaries", ["internet -> app"])
    h.advance()
    h.add_hypothesis(
        title="Reflected cross-site scripting",
        bug_class="cross-site scripting",
        target="GET /search?q=",
        why="w",
        impact="i",
        test_plan="p",
        severity=severity,
    )
    h.advance()
    h.add_evidence(
        kind="request",
        summary="typed statement",
        hypothesis_id="H-1",
        redacted=True,
    )
    return h


def _complete_harness(tmp_path: Path) -> Harness:
    h = _harness_to_prove(tmp_path, severity="medium")
    h.prove_hypothesis(
        "H-1",
        "The response echoed the script tag.",
        ["E-1"],
        steps=["Open /search?q=test."],
        fix="Escape q.",
        verification="Repeat and expect an escaped value.",
        severity="medium",
        severity_reason="Needs a victim to open the crafted link.",
    )
    h.set_field(
        "report",
        {
            "title": "Reflected cross-site scripting on search",
            "severity": "medium",
            "summary": "The search query is reflected without escaping.",
            "steps": ["Open /search?q=test."],
            "impact": "Script runs in a victim's session.",
            "fix": "Escape q on output.",
            "verification": "Repeat and expect an escaped value.",
            "hypothesis_id": "H-1",
            "evidence_ids": ["E-1"],
            "private": True,
        },
    )
    return h


# ---- 5.11 CWE, CVSS, file/line and SARIF metadata --------------------------


def test_cwe_is_validated_and_normalized(tmp_path):
    assert normalize_cwe("cwe-79") == "CWE-79"
    h = Harness(tmp_path)
    h.init()
    h.set_field("report", {"cwe": "cwe-79"})
    assert h.case()["report"]["cwe"] == "CWE-79"
    h.set_field("report.cwe", "CWE-89")
    assert h.case()["report"]["cwe"] == "CWE-89"
    for bad in ("79", "CWE-abc", "CWE-0", "CWE-079", "CWE-", "x CWE-79"):
        with pytest.raises(HarnessError, match="cwe"):
            h.set_field("report.cwe", bad)
    with pytest.raises(HarnessError, match="cwe"):
        normalize_cwe(79)


def test_cvss_v31_base_metrics_are_parsed_and_scored_in_code():
    critical = parse_cvss_vector(VALID_CVSS)
    assert critical["vector"] == VALID_CVSS
    assert critical["score"] == 9.8
    assert critical["rating"] == "critical"
    medium = parse_cvss_vector(XSS_CVSS)
    assert medium["score"] == 6.1
    assert medium["rating"] == "medium"
    none = parse_cvss_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N")
    assert none["score"] == 0.0
    assert none["rating"] == "none"
    # Metric order is parsed by name, and the vector is stored in canonical order.
    reordered = parse_cvss_vector("CVSS:3.1/A:H/I:H/C:H/S:U/UI:N/PR:N/AC:L/AV:N")
    assert reordered["vector"] == VALID_CVSS
    assert reordered["score"] == 9.8

    for bad in (
        "",
        "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/A:H",
        "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:U",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:",
        "not a vector",
    ):
        with pytest.raises(HarnessError, match="cvss"):
            parse_cvss_vector(bad)
    with pytest.raises(HarnessError, match="cvss"):
        parse_cvss_vector(98)


def test_reports_reject_malformed_metadata_and_agent_supplied_cvss_numbers(tmp_path):
    h = Harness(tmp_path)
    h.init()
    _write_lines(tmp_path / "src" / "app.py", 42)
    with pytest.raises(HarnessError, match="cvss"):
        h.set_field("report.cvss", "CVSS:3.1/AV:N/AC:L")
    with pytest.raises(HarnessError, match="computed by Kaiken"):
        h.set_field("report", {"cvss": VALID_CVSS, "cvss_score": 9.8})
    with pytest.raises(HarnessError, match="computed by Kaiken"):
        h.set_field("report", {"cvss_rating": "critical"})
    with pytest.raises(HarnessError, match="computed by Kaiken"):
        h.set_field("report.cvss_score", 9.8)
    with pytest.raises(HarnessError, match=r"line requires file|line needs"):
        h.set_field("report.line", 12)
    with pytest.raises(HarnessError, match="line"):
        h.set_field("report", {"file": "src/app.py", "line": 0})
    with pytest.raises(HarnessError, match="line"):
        h.set_field("report", {"file": "src/app.py", "line": True})
    h.set_field("report", {"file": "src/app.py", "line": 42})
    assert h.case()["report"]["line"] == 42


def test_report_and_hypothesis_fields_flow_into_findings_and_json():
    case = _case()
    case["report"].update(
        {
            "cwe": "CWE-79",
            "cvss": XSS_CVSS,
            "file": "src/app.py",
            "line": 42,
        }
    )
    item = findings(case)[0]
    assert item["cwe"] == "CWE-79"
    assert item["cvss"] == XSS_CVSS
    assert item["cvss_score"] == 6.1
    assert item["cvss_rating"] == "medium"
    assert item["file"] == "src/app.py"
    assert item["line"] == 42

    data = json.loads(findings_json(case))
    first = data["findings"][0]
    assert first["cwe"] == "CWE-79"
    assert first["cvss_score"] == 6.1
    assert first["cvss_rating"] == "medium"
    assert first["file"] == "src/app.py"
    assert first["line"] == 42
    md = render_report(case)
    assert "CWE-79" in md
    assert "CVSS v3.1" in md and "6.1 medium" in md and XSS_CVSS in md
    assert "src/app.py:42" in md

    html = render_html(case)
    assert "CWE-79" in html
    assert "6.1" in html
    assert "src/app.py:42" in html


def test_hypothesis_prove_accepts_optional_cwe_cvss_file_and_line(tmp_path):
    h = _harness_to_prove(tmp_path)
    _write_lines(tmp_path / "src" / "app.py", 10)
    h.prove_hypothesis(
        "H-1",
        "Proof.",
        ["E-1"],
        steps=["s"],
        fix="f",
        verification="v",
        severity="medium",
        cwe="cwe-79",
        cvss=XSS_CVSS,
        file="src/app.py",
        line=7,
    )
    hyp = h.case()["hypotheses"][0]
    assert hyp["cwe"] == "CWE-79"
    assert hyp["cvss"] == XSS_CVSS
    assert hyp["file"] == "src/app.py"
    assert hyp["line"] == 7
    with pytest.raises(HarnessError, match="cvss"):
        h.prove_hypothesis("H-1", "Proof.", ["E-1"], cvss="bad")
    with pytest.raises(HarnessError, match="cwe"):
        h.prove_hypothesis("H-1", "Proof.", ["E-1"], cwe="79")


def test_report_fields_gate_validates_new_metadata_without_weakening_old_rules():
    good = _case()
    assert report_fields(good).ok is True
    bad_cwe = _case()
    bad_cwe["report"]["cwe"] = "79"
    result = report_fields(bad_cwe)
    assert not result.ok and "cwe" in result.message
    bad_cvss = _case()
    bad_cvss["report"]["cvss"] = "CVSS:3.1/AV:N"
    result = report_fields(bad_cvss)
    assert not result.ok and "cvss" in result.message
    supplied = _case()
    supplied["report"]["cvss_score"] = 9.8
    result = report_fields(supplied)
    assert not result.ok and "computed by Kaiken" in result.message
    bad_line = _case()
    bad_line["report"]["line"] = 3
    result = report_fields(bad_line)
    assert not result.ok and "file" in result.message
    # Existing missing report fields still block as before.
    missing = _case()
    missing["report"].pop("summary")
    assert not report_fields(missing).ok


def test_sarif_uses_cwe_rule_ids_metadata_and_physical_location():
    case = _case()
    case["report"].update({"cwe": "CWE-79", "cvss": XSS_CVSS, "file": "src/app.py", "line": 42})
    sarif = json.loads(sarif_report(case))
    run = sarif["runs"][0]
    rule = run["tool"]["driver"]["rules"][0]
    assert rule["id"] == "CWE-79"
    assert rule["name"] == "CWE-79"
    assert rule["helpUri"] == "https://cwe.mitre.org/data/definitions/79.html"
    assert rule["shortDescription"]["text"]
    assert rule["fullDescription"]["text"]
    assert rule["help"]["text"]
    assert "CWE-79" in rule["properties"]["tags"]
    assert "external/cwe/cwe-079" in rule["properties"]["tags"]
    assert rule["properties"]["security-severity"] == "6.1"
    result = run["results"][0]
    assert result["ruleId"] == "CWE-79"
    location = result["locations"][0]
    assert location["physicalLocation"]["artifactLocation"]["uri"] == "src/app.py"
    assert location["physicalLocation"]["region"]["startLine"] == 42
    assert "logicalLocations" not in location
    assert result["partialFingerprints"]["kaikenFinding/v1"]
    assert result["properties"]["cwe"] == "CWE-79"
    assert result["properties"]["cvss"] == XSS_CVSS
    assert result["properties"]["cvss_score"] == 6.1
    assert result["properties"]["has_physical_location"] is True


def test_sarif_fallback_rule_is_sanitized_and_web_results_state_location_limit():
    case = _case()
    case["hypotheses"][0]["bug_class"] = "Broken Access Control / IDOR!"
    case["report"]["bug_class"] = case["hypotheses"][0]["bug_class"]
    sarif = json.loads(sarif_report(case))
    run = sarif["runs"][0]
    rule = run["tool"]["driver"]["rules"][0]
    assert rule["id"] == "kaiken-broken-access-control-idor"
    assert " " not in rule["id"]
    assert rule["helpUri"].startswith("https://github.com/GotiqLab/kaiken")
    assert "security-severity" not in rule["properties"]
    result = run["results"][0]
    assert result["ruleId"] == "kaiken-broken-access-control-idor"
    location = result["locations"][0]
    assert "physicalLocation" not in location
    assert location["logicalLocations"][0]["fullyQualifiedName"] == "GET /search?q="
    assert result["properties"]["has_physical_location"] is False
    note = run["properties"]["github_code_scanning_note"]
    assert "GitHub code scanning" in note and "physicalLocation" in note
    # The same case gives the same sanitized rule id and fingerprint twice.
    again = json.loads(sarif_report(copy.deepcopy(case)))
    assert again["runs"][0]["tool"]["driver"]["rules"][0]["id"] == rule["id"]
    assert again["runs"][0]["results"][0]["partialFingerprints"] == result["partialFingerprints"]


# ---- 5.12 clear client header ----------------------------------------------


def test_report_header_is_clear_for_a_client(tmp_path):
    h = _complete_harness(tmp_path)
    assert report_recorded(h.case()) is True
    case = h.case()
    report = render_report(case)
    header = report.split("## Summary", 1)[0]
    assert "- **Target:** https://shop.example.test" in header
    assert "- **Created:** " in header and case["created_at"] in header
    assert "- **Updated:** " in header and case["updated_at"] in header
    assert "- **Authorisation:** Authorised by Owner for a paid test" in header
    assert f"- **Kaiken version:** {__version__}" in header
    assert "- **State:** complete" in header
    assert "- **Status:**" not in header
    assert "stage report" not in header.lower()


def test_draft_header_says_draft_and_keeps_workflow_secondary():
    case = _case()
    case["report"]["private"] = False
    case["stage"] = "scope"
    report = render_report(case)
    header = report.split("## Summary", 1)[0]
    assert "DRAFT: gates not passed" in header
    assert "- **State:** draft" in header
    assert "- **Workflow:** open (stage scope)" in header


def test_fixed_report_header_uses_plain_verified_state():
    case = _case()
    case["status"] = "closed"
    case["stage"] = "retro"
    case["retest"] = {
        "outcome": "not_reproduced",
        "poc_passed": False,
        "property_passed": True,
        "revision": "def456",
        "security_property": "q is escaped",
        "evidence_ids": ["E-2"],
    }
    # A typed answer is a statement, so the report does not call the bug fixed.
    typed = render_report(case)
    assert "- **State:** closed" in typed.split("## Summary", 1)[0]
    assert "stated by the tester, not run by Kaiken" in typed

    case["evidence"].append(
        {
            "id": "E-9",
            "kind": "engine_proof",
            "stage": "retest",
            "summary": "retest run",
            "recorded": True,
            "redacted": True,
            "engine_proof": {"outcome": "not_reproduced", "run_id": "RT-1"},
        }
    )
    case["retest"]["evidence_ids"] = ["E-9"]
    case["retest"]["run"] = {
        "id": "RT-1",
        "hypothesis_id": case["report"]["hypothesis_id"],
        "outcome": "not_reproduced",
        "poc_passed": False,
        "property_passed": True,
        "evidence_ids": ["E-9"],
    }
    report = render_report(case)
    header = report.split("## Summary", 1)[0]
    assert "- **State:** fixed and verified" in header
    assert "- **Status:**" not in header
    assert "stated by the tester" not in report


def test_closed_outcome_header_and_escaping(tmp_path):
    h = Harness(tmp_path)
    h.init(name="Empty shop", track="bounty", mode="pro")
    h.set_field("scope.authorization", "Own lab <script>alert(1)</script>")
    h.set_field("scope.allow", ["https://shop.example.test"])
    h.add_hypothesis(
        title="XSS <img src=x onerror=alert(1)>",
        bug_class="xss",
        target="GET /search",
        why="w",
        impact="i",
        test_plan="p",
    )
    h.close("Checked only the public pages.")
    report = render_report(h.case())
    assert "# Empty shop" in report
    assert "- **State:** closed" in report
    assert "- **Status:** closed" in report
    assert "- **Target:** https://shop.example.test" in report
    assert "<img" not in report and "<script>" not in report
    assert "&lt;img" in report


def test_closed_outcome_renders_html_without_unescaped_markup(tmp_path):
    h = Harness(tmp_path)
    h.init(name="Empty <shop>", track="bounty", mode="pro")
    h.set_field("scope.authorization", "Own lab <script>alert(1)</script>")
    h.set_field("scope.allow", ["https://shop.example.test"])
    h.close("Checked <b>only</b> public pages.")
    html = render_html(h.case())
    assert html.startswith("<!DOCTYPE html>")
    assert "Closed with no finding proven" in html
    assert "Empty &lt;shop&gt;" in html
    assert "<script>" not in html
    assert "What was not tested" in html


# ---- 5.13 honest block, escaping, draft agreement --------------------------


def _honest_case() -> dict[str, Any]:
    exchange = {
        "request": {"method": "GET", "url": "https://shop.example.test/api/orders/2"},
        "response": {"status": 200, "headers": {}, "body": '{"owner":"bob"}'},
    }
    return _case(
        hypotheses=[
            _hyp(id="H-1", evidence_ids=["E-1", "E-2"], severity="high"),
            _hyp(
                id="H-2",
                title="Verbose error",
                bug_class="information disclosure",
                target="GET /api/error",
                evidence_ids=["E-3"],
                severity="info",
                steps=["Read the error page."],
                fix="Return a generic error.",
                verification="Trigger the error and expect no stack trace.",
                proof="The stack trace appeared.",
            ),
        ],
        evidence=[
            {
                "id": "E-1",
                "kind": "request",
                "summary": "Attack read another order.",
                "redacted": True,
                "recorded": True,
                "request_id": "REQ-1",
                "role": "attack",
                "exchange": exchange,
            },
            {
                "id": "E-2",
                "kind": "request",
                "summary": "Control read own order.",
                "redacted": True,
                "recorded": True,
                "request_id": "REQ-2",
                "role": "control",
                "exchange": {
                    "request": {"method": "GET", "url": "https://shop.example.test/api/orders/1"},
                    "response": {"status": 403, "headers": {}, "body": '{"error":"denied"}'},
                },
            },
            {
                "id": "E-3",
                "kind": "log",
                "summary": "The error page showed a path.",
                "redacted": True,
                "recorded": False,
            },
        ],
        report={
            "title": "Shop findings",
            "severity": "high",
            "summary": "Two issues.",
            "steps": ["Open the order endpoint."],
            "impact": "Data exposure.",
            "fix": "Check ownership.",
            "verification": "Repeat and expect 403.",
            "hypothesis_id": "H-1",
            "evidence_ids": ["E-1", "E-2"],
            "coverage": ["Tested order and error routes", "Skipped admin: no account"],
            "private": True,
        },
        surface={
            "endpoints": [
                {
                    "id": "EP-1",
                    "method": "GET",
                    "path": "/api/orders/{id}",
                    "url": "https://shop.example.test/api/orders/{id}",
                    "template": True,
                    "status": "tested",
                    "request_ids": ["REQ-1"],
                    "skip_reason": "",
                    "source": "openapi",
                },
                {
                    "id": "EP-2",
                    "method": "GET",
                    "path": "/api/admin",
                    "url": "https://shop.example.test/api/admin",
                    "template": False,
                    "status": "skipped",
                    "request_ids": [],
                    "skip_reason": "state-changing path segment 'admin'; not probed automatically",
                    "source": "openapi",
                },
            ]
        },
    )


def test_honest_block_shows_proof_strength_and_what_was_not_tested():
    case = _honest_case()
    md = render_report(case)
    assert "## Proof strength and limits" in md
    block = md.split("## Proof strength and limits", 1)[1].split("\n## ", 1)[0]
    assert RECORDED_AGENT_LABEL in block
    assert AGENT_STATEMENT_LABEL in block
    assert "recorded attack and control requests linked for comparison" in block
    assert "not verified by a recorded attack and control traffic comparison" in block
    assert "### What was not tested" in block
    assert "Tested order and error routes" in block
    assert "Skipped admin: no account" in block
    assert "Skipped GET /api/admin" in block
    assert "state-changing path segment 'admin'" in block
    assert "not proof that the target is safe" in block

    data = json.loads(findings_json(case))
    strengths = {item["finding_id"]: item for item in data["proof_strength"]}
    assert strengths["H-1"]["traffic_comparison"] is True
    assert strengths["H-1"]["recorded_by_agent"] is True
    assert strengths["H-1"]["agent_statement"] is False
    assert strengths["H-2"]["traffic_comparison"] is False
    assert strengths["H-2"]["agent_statement"] is True
    assert any("Tested order and error routes" in line for line in data["not_tested"])
    assert any("Skipped GET /api/admin" in line for line in data["not_tested"])
    assert data["state"] == "draft"
    assert data["created_at"] == case["created_at"]
    assert data["updated_at"] == case["updated_at"]

    html = render_html(case)
    assert "Proof strength and limits" in html
    assert "What was not tested" in html
    assert "recorded by Kaiken, conclusion by the agent" in html
    assert "agent statement, not verified by Kaiken" in html
    assert "Skipped GET /api/admin" in html


def test_code_decided_proof_strength_is_labelled():
    case = _case()
    case["evidence"][0].update(
        {
            "recorded": True,
            "request_id": "REQ-1",
            "role": "attack",
            "decided_by_code": True,
            "exchange": {
                "request": {"method": "GET", "url": "https://shop.example.test/search"},
                "response": {"status": 200, "headers": {}, "body": "ok"},
            },
        }
    )
    item = findings(case)[0]
    assert item["proof_strength"]["recorded_by_code"] is True
    assert "recorded by Kaiken, conclusion by code" in render_report(case)


def test_markdown_and_html_neutralize_target_derived_text():
    case = _case()
    evil_title = "<img src=x onerror=alert(1)> [click](javascript:alert(1))"
    case["title"] = "Case " + evil_title
    case["report"]["title"] = evil_title
    case["report"]["summary"] = "## Injected heading\n- fake bullet\n<script>alert(1)</script>"
    case["report"]["steps"] = ["<b>step</b> [link](https://evil.test)", "```code```"]
    case["evidence"][0]["summary"] = "| pipe | <svg onload=alert(1)> | [x](https://evil.test)"
    case["hypotheses"][0]["title"] = evil_title
    case["hypotheses"][0]["proof"] = "Proof <iframe src=javascript:alert(1)></iframe>"
    md = render_report(case)
    assert "<img" not in md
    assert "<script" not in md
    assert "<svg" not in md
    assert "<iframe" not in md
    assert "&lt;img" in md
    assert "[click](javascript:" not in md
    assert "\\[click\\]" in md
    assert all(not line.startswith("## Injected") for line in md.splitlines())
    assert "\\## Injected heading" in md
    assert "| pipe |" not in md
    assert "```code```" not in md

    html = render_html(case)
    assert "<img" not in html
    assert "<script" not in html
    assert "<svg" not in html
    assert "<iframe" not in html
    assert "&lt;img" in html
    assert "&lt;script&gt;" in html
    assert "**" not in html  # no raw markdown markers in HTML output


def test_secret_masking_is_preserved_in_markdown_html_and_json():
    case = _case()
    secret = "AKIAABCDEFGHIJKLMNOP"
    case["report"]["summary"] = f"Leaked key {secret} in the page."
    case["evidence"][0]["summary"] = f"Response body contained {secret}"
    md = render_report(case)
    html = render_html(case)
    data = findings_json(case)
    for text in (md, html, data):
        assert secret not in text
        assert "redacted:aws_access_key" in text


def test_docs_agree_that_drafts_list_every_proven_finding():
    root = Path(__file__).resolve().parents[1]
    stages = (root / "docs/STAGES.md").read_text(encoding="utf-8")
    architecture = (root / "docs/ARCHITECTURE.md").read_text(encoding="utf-8")
    for text in (stages, architecture):
        lowered = text.lower()
        assert "draft" in lowered and "every proven finding" in lowered
        assert "unredacted" in lowered
    # Code behaviour matches: a draft still lists the reported and the extra proven finding.
    case = _case()
    case["report"]["private"] = False
    case["hypotheses"].append(
        _hyp(
            id="H-2",
            title="Extra proven finding",
            bug_class="information disclosure",
            target="GET /debug",
            evidence_ids=["E-1"],
            severity="low",
            proof="Debug page leaks paths.",
        )
    )
    report = render_report(case)
    assert "DRAFT" in report
    assert "### H-1:" in report and "### H-2:" in report


# ---- 5.14 HTML export and R-12 unknown export endings ----------------------


def test_html_export_is_self_contained_print_ready_and_escaped():
    case = _honest_case()
    case["report"]["title"] = "<b>Shop</b> findings"
    html = render_html(case)
    assert html.startswith("<!DOCTYPE html>")
    assert '<meta charset="utf-8">' in html
    assert "<style>" in html and "@page" in html
    assert "size: A4" in html
    assert "@media print" in html
    assert "<script" not in html.lower()
    assert "<link" not in html.lower()
    assert "@import" not in html
    assert 'src="http' not in html
    assert "url(http" not in html
    assert "&lt;b&gt;Shop&lt;/b&gt; findings" in html
    assert "<b>Shop</b>" not in html
    # Header, honest block, evidence and coverage are present.
    for needle in (
        "https://shop.example.test",
        "<dt>Created</dt>",
        "<dt>Authorisation</dt>",
        __version__,
        "Proof strength and limits",
        "What was not tested",
        "E-1",
        "Coverage and limits",
        "API surface coverage",
        "GET /api/admin",
        "Skipped",
    ):
        assert needle in html
    # Worst first: H-1 (high) appears before H-2 (info).
    assert html.index("H-1: Reflected cross-site scripting") < html.index("H-2: Verbose error")
    assert export_content(case, "html") == html


def test_html_draft_banner_is_prominent_and_absent_when_complete(tmp_path):
    draft_case = _case()
    draft_case["report"]["private"] = False
    draft_html = render_html(draft_case)
    assert 'class="draft-banner"' in draft_html
    assert "DRAFT: gates not passed" in draft_html
    complete = _complete_harness(tmp_path)
    assert report_recorded(complete.case()) is True
    html = render_html(complete.case())
    assert 'class="draft-banner"' not in html
    assert "DRAFT" not in html
    assert "<dt>State</dt><dd>complete</dd>" in html


def test_html_escapes_attributes_and_preserves_masked_snapshot(tmp_path):
    case = _case()
    case["hypotheses"][0]["target"] = 'GET /search?q="><script>alert(1)</script>'
    case["evidence"][0].update(
        {
            "recorded": True,
            "request_id": "REQ-1",
            "role": "attack",
            "exchange": {
                "request": {
                    "method": "GET",
                    "url": 'https://shop.example.test/search?q="><img src=x onerror=alert(1)>',
                },
                "response": {
                    "status": 200,
                    "headers": {"content-type": "text/html"},
                    "body": "<script>alert(1)</script> AKIAABCDEFGHIJKLMNOP",
                },
            },
        }
    )
    html = render_html(case)
    assert "<script>alert(1)</script>" not in html
    assert "<img src=x" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "&quot;&gt;&lt;script&gt;" in html
    assert "AKIAABCDEFGHIJKLMNOP" not in html
    assert "redacted:aws_access_key" in html


def test_cli_export_writes_html_and_refuses_unknown_endings(tmp_path, capsys):
    h = _complete_harness(tmp_path)
    html_path = tmp_path / "report.html"
    assert main(["export", "--path", str(tmp_path), "--out", str(html_path)]) == EXIT_OK
    assert "Wrote" in capsys.readouterr().out
    text = html_path.read_text(encoding="utf-8")
    assert text.startswith("<!DOCTYPE html>")
    assert "Proof strength and limits" in text

    explicit = tmp_path / "explicit.htm"
    assert (
        main(["export", "--path", str(tmp_path), "--out", str(explicit), "--format", "html"])
        == EXIT_OK
    )
    capsys.readouterr()
    assert explicit.read_text(encoding="utf-8").startswith("<!DOCTYPE html>")

    coverage_path = tmp_path / "findings.coverage"
    assert main(["export", "--path", str(tmp_path), "--out", str(coverage_path)]) == EXIT_OK
    capsys.readouterr()
    assert json.loads(coverage_path.read_text(encoding="utf-8"))["case_id"] == h.case()["id"]

    for suffix in (".pdf", ".txt", ".exe", ".xml"):
        bad = tmp_path / f"report{suffix}"
        code = main(["export", "--path", str(tmp_path), "--out", str(bad)])
        err = capsys.readouterr().err
        assert code == EXIT_ERROR
        assert not bad.exists()
        assert "unknown export" in err and suffix in err
        # Explicit format does not bypass the extension check.
        code = main(["export", "--path", str(tmp_path), "--out", str(bad), "--format", "json"])
        assert code == EXIT_ERROR
        assert not bad.exists()
        capsys.readouterr()

    assert main(["export", "--path", str(tmp_path), "--out", str(tmp_path / "r.md")]) == EXIT_OK
    capsys.readouterr()
    assert main(["export", "--path", str(tmp_path), "--out", str(tmp_path / "r.json")]) == EXIT_OK
    capsys.readouterr()
    assert main(["export", "--path", str(tmp_path), "--out", str(tmp_path / "r.sarif")]) == EXIT_OK
    capsys.readouterr()
    assert main(["export", "--path", str(tmp_path), "--out", str(tmp_path / "r.csv")]) == EXIT_OK
    capsys.readouterr()
    with pytest.raises(HarnessError, match="unknown export format"):
        export_content(h.case(), "xml")


def test_docs_describe_html_sarif_location_limit_and_new_fields():
    root = Path(__file__).resolve().parents[1]
    stages = (root / "docs/STAGES.md").read_text(encoding="utf-8")
    architecture = (root / "docs/ARCHITECTURE.md").read_text(encoding="utf-8")
    for text in (stages, architecture):
        assert "html" in text.lower()
        assert "physicalLocation" in text or "physical location" in text
        assert "GitHub" in text
        assert "CWE-79" in text or "`cwe`" in text
        assert "CVSS" in text or "`cvss`" in text
    assert "unknown" in stages.lower() and "extension" in stages.lower()
    assert "Proof strength" in stages and "Proof strength" in architecture
    skill = (root / "skills/kaiken/SKILL.md").read_text(encoding="utf-8")
    assert "`cwe`" in skill and "`cvss`" in skill and "`file`" in skill and "`line`" in skill
    assert (root / "skills/kaiken/SKILL.md").read_text(encoding="utf-8") == (
        root / "src/kaiken/data/skill/SKILL.md"
    ).read_text(encoding="utf-8")


# ---- 5.11/5.12/5.13 review fixes -------------------------------------------


def test_metadata_location_must_be_a_real_file_and_line(tmp_path):
    h = _complete_harness(tmp_path)
    _write_lines(tmp_path / "src" / "app.py", 3)
    with pytest.raises(
        HarnessError, match=r"missing|not a file|no such file|cannot|could not|FileNotFound"
    ):
        h.set_field("report.file", "src/missing.py")
    with pytest.raises(HarnessError, match="past the end"):
        h.set_field("report", {"file": "src/app.py", "line": 9})
    h.set_field("report.file", "src/app.py")
    h.set_field("report.line", 2)
    case = h.case()
    item = findings(case)[0]
    assert item["file"] == "src/app.py"
    assert item["line"] == 2
    # The gate also checks a tampered case when it knows the project root.
    tampered = copy.deepcopy(case)
    tampered["report"]["file"] = "src/ghost.py"
    result = evaluate_stage({**tampered, "stage": "report"}, root=tmp_path)
    assert not result.passed
    assert any("ghost.py" in blocker.message for blocker in result.blockers)


def test_findings_never_stitch_file_and_line_across_records():
    case = _case()
    case["hypotheses"][0].update({"file": "src/real.py", "line": 10})
    case["report"]["file"] = "src/other.py"
    item = findings(case)[0]
    assert item["file"] == "src/other.py"
    assert item["line"] is None
    case = _case()
    case["evidence"].append(
        {
            "id": "E-9",
            "kind": "code",
            "summary": "code quote",
            "redacted": True,
            "file": "src/real.py",
            "start_line": 10,
            "end_line": 10,
            "quote": "line ten",
        }
    )
    case["hypotheses"][0]["evidence_ids"] = ["E-1", "E-9"]
    case["report"]["file"] = "src/other.py"
    item = findings(case)[0]
    assert item["file"] == "src/other.py"
    assert item["line"] is None


def test_sarif_location_requires_both_file_and_line():
    case = _case()
    case["report"]["file"] = "src/app.py"
    sarif = json.loads(sarif_report(case))
    result = sarif["runs"][0]["results"][0]
    location = result["locations"][0]
    assert "physicalLocation" not in location
    assert location["logicalLocations"][0]["fullyQualifiedName"] == "GET /search?q="
    assert result["properties"]["has_physical_location"] is False


def test_unredacted_code_evidence_does_not_leak_location_in_draft(tmp_path):
    h = _harness_to_prove(tmp_path)
    _write_lines(tmp_path / "app.py", 3)
    h.add_evidence(
        kind="code",
        summary="a code quote",
        hypothesis_id="H-1",
        redacted=False,
        file="app.py",
        start_line=2,
        end_line=2,
        quote="line 2",
    )
    h.prove_hypothesis(
        "H-1",
        "Proof.",
        ["E-1"],
        steps=["s"],
        fix="f",
        verification="v",
        severity="low",
    )
    case = h.case()
    assert not case["hypotheses"][0].get("file")
    item = findings(case)[0]
    assert not item.get("file") and not item.get("line")
    md = render_report(case)
    assert "app.py:2" not in md.split("## Evidence", 1)[0]


def test_report_state_is_not_fixed_when_another_finding_is_unfixed(tmp_path):
    h = _complete_harness(tmp_path)
    h.add_hypothesis(
        title="Verbose error",
        bug_class="information disclosure",
        target="GET /api/error",
        why="w",
        impact="i",
        test_plan="p",
        severity="low",
    )
    h.add_evidence(
        kind="log",
        summary="the error page showed a path",
        hypothesis_id="H-2",
        redacted=True,
    )
    h.prove_hypothesis(
        "H-2",
        "The error page showed a path.",
        ["E-2"],
        steps=["Open /api/error."],
        fix="Return a generic error.",
        verification="Expect no path.",
        severity="low",
    )
    case = h.case()
    case["retest"] = {"outcome": "not_reproduced", "property_passed": True}
    assert report_recorded(case) is True
    md = render_report(case)
    header = md.split("## Summary", 1)[0]
    assert "- **State:** fixed and verified" not in header
    assert "- **State:** complete" in header


def test_scan_case_puts_authorized_by_in_the_header(tmp_path):
    plan = build_scan_plan(
        targets=["http://127.0.0.1:3000"],
        authorized_by="Alice Owner",
        authorization="Ticket 42 approved",
    )
    scoped, case = create_scan_case(Harness(tmp_path), plan)
    assert scoped.case()["scope"]["authorized_by"] == "Alice Owner"
    md = render_report(case)
    header = md.split("## Summary", 1)[0]
    assert "- **Authorisation:** Ticket 42 approved" in header
    assert "- **Authorised by:** Alice Owner" in header
    data = json.loads(findings_json(case))
    assert data["authorized_by"] == "Alice Owner"


def test_markdown_neutralizes_placeholder_links_setext_fences_and_controls():
    case = _case()
    case["report"]["summary"] = "[redacted:x](javascript:alert(1))\nordinary\n===\nhello\n~~~\ncode"
    case["hypotheses"][0]["title"] = "[masked 5 chars](https://evil.example) A\x00B\u202eC"
    md = render_report(case)
    html = render_html(case)
    assert "\\[redacted:x\\]" in md
    assert "\\[masked 5 chars\\]" in md
    assert "\\[redacted:x\\](" in md
    assert "\\[masked 5 chars\\](" in md
    assert not any(line.strip() == "===" for line in md.splitlines())
    assert not any(line.strip().startswith("~~~") for line in md.splitlines())
    assert "\x00" not in md and "\u202e" not in md
    assert "\x00" not in html and "\u202e" not in html


def test_cli_own_loop_and_mcp_accept_finding_metadata(tmp_path, capsys):
    h = _harness_to_prove(tmp_path)
    _write_lines(tmp_path / "src" / "app.py", 20)
    from kaiken.tools import ToolOptions, build_tools

    tools = {tool.name: tool for tool in build_tools(h, ToolOptions())}
    for name in ("kaiken_add_hypothesis", "kaiken_prove", "record_finding"):
        props = tools[name].parameters["properties"]
        assert {"cwe", "cvss", "file", "line"} <= set(props)
    out = tools["kaiken_prove"].handler(
        hypothesis_id="H-1",
        proof="Proof.",
        evidence_ids="E-1",
        cwe="CWE-79",
        cvss=XSS_CVSS,
        file="src/app.py",
        line=4,
    )
    assert "Marked H-1 as proven" in out
    hyp = h.case()["hypotheses"][0]
    assert hyp["cwe"] == "CWE-79" and hyp["file"] == "src/app.py" and hyp["line"] == 4

    code = main(
        [
            "hypothesis",
            "add",
            "--path",
            str(tmp_path),
            "--title",
            "SQL injection",
            "--bug-class",
            "sql injection",
            "--target",
            "src/app.py",
            "--why",
            "w",
            "--impact",
            "i",
            "--test-plan",
            "p",
            "--cwe",
            "CWE-89",
            "--cvss",
            VALID_CVSS,
            "--file",
            "src/app.py",
            "--line",
            "5",
        ]
    )
    assert code == EXIT_OK
    capsys.readouterr()
    added = h.case()["hypotheses"][1]
    assert added["cwe"] == "CWE-89" and added["line"] == 5

    pytest.importorskip("mcp")
    import asyncio

    from mcp import Client

    from kaiken.mcp_server import build_server

    async def scenario() -> None:
        async with Client(build_server(tmp_path)) as client:
            await client.call_tool(
                "kaiken_prove",
                {
                    "hypothesis_id": "H-1",
                    "proof": "Proof.",
                    "evidence_ids": ["E-1"],
                    "cwe": "CWE-79",
                    "cvss": XSS_CVSS,
                    "file": "src/app.py",
                    "line": 6,
                },
            )

    asyncio.run(scenario())
    assert h.case()["hypotheses"][0]["line"] == 6

    code = main(
        [
            "prove",
            "--path",
            str(tmp_path),
            "H-1",
            "--proof",
            "Proof.",
            "--evidence",
            "E-1",
            "--cwe",
            "CWE-79",
            "--cvss",
            XSS_CVSS,
            "--file",
            "src/app.py",
            "--line",
            "8",
        ]
    )
    assert code == EXIT_OK
    capsys.readouterr()
    assert h.case()["hypotheses"][0]["line"] == 8


def test_html_includes_threat_model_and_created_objects_like_markdown():
    case = _case()
    case["map"]["threat_model"] = {
        "attacker": "Anonymous <b>internet</b> user",
        "critical": "Customer invoices",
    }
    case["created"] = [
        {
            "id": "OBJ-1",
            "description": "Test account <script>alert(1)</script>",
            "method": "POST",
            "url": "https://shop.example.test/users",
            "status": 201,
            "request_id": "REQ-1",
        }
    ]
    html = render_html(case)
    assert "Threat model" in html
    assert "Customer invoices" in html
    assert "Anonymous &lt;b&gt;internet&lt;/b&gt; user" in html
    assert "Created test objects" in html
    assert "Test account &lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "<script>alert(1)</script>" not in html


def test_identical_attack_and_control_exchanges_are_not_a_traffic_comparison():
    exchange = {
        "request": {"method": "GET", "url": "https://shop.example.test/a"},
        "response": {"status": 200, "headers": {}, "body": "same"},
    }
    case = _case()
    case["evidence"] = [
        {
            "id": "E-1",
            "kind": "request",
            "summary": "attack",
            "redacted": True,
            "recorded": True,
            "request_id": "REQ-1",
            "role": "attack",
            "exchange": exchange,
        },
        {
            "id": "E-2",
            "kind": "request",
            "summary": "control",
            "redacted": True,
            "recorded": True,
            "request_id": "REQ-2",
            "role": "control",
            "exchange": copy.deepcopy(exchange),
        },
    ]
    case["hypotheses"][0]["evidence_ids"] = ["E-1", "E-2"]
    data = json.loads(findings_json(case))
    strength = data["proof_strength"][0]
    assert strength["traffic_comparison"] is False
