"""Phase 6.14: finding fingerprints, proof upgrades, sibling hints and known issues."""

from __future__ import annotations

import copy
import json

import pytest

from kaiken.cli import EXIT_ERROR, EXIT_OK, main
from kaiken.coverage import coverage_report
from kaiken.errors import HarnessError
from kaiken.fingerprint import (
    finding_fingerprint,
    match_known,
    normalize_host,
    normalize_path,
    proof_hash,
)
from kaiken.gates import evaluate_stage, needs_verification
from kaiken.report import findings, findings_json, render_html, render_report, sarif_report
from kaiken.service import Harness

TARGET = "https://shop.example.test"


def _prepare_case(h: Harness) -> None:
    h.set_field("target.url", TARGET)
    h.set_field("scope.authorization", "Local lab")
    h.set_field("scope.allow", [TARGET])
    h.set_field("scope.budget", json.dumps({"max_requests": 20}))
    h.set_field("scope.rules", json.dumps(["read-only"]))


def _harness(tmp_path) -> Harness:
    h = Harness(tmp_path)
    h.init(name="Shop", track="bounty", mode="pro")
    _prepare_case(h)
    return h


def _prove_simple(
    h: Harness,
    *,
    hid: str = "H-1",
    target: str = "GET /api/users/{id}?id=",
    bug_class: str = "idor",
    proof: str = "The response returned another user's record.",
    steps: list[str] | None = None,
    fix: str = "",
    verification: str = "",
    severity: str = "medium",
) -> str:
    h.add_hypothesis(
        title="Record access",
        bug_class=bug_class,
        target=target,
        why="IDs are predictable.",
        impact="Another user's data is exposed.",
        test_plan="Request another user's id.",
        risk="read_only",
        severity=severity,
    )
    if steps is None:
        steps = ["Request the id as another user."]
    h.add_evidence(
        kind="note",
        summary="Recorded comparison between two identities.",
        reference="local probe",
        hypothesis_id=hid,
        redacted=True,
    )
    case = h.case()
    evidence = [item for item in case["evidence"] if item.get("hypothesis_id") == hid]
    eid = str(evidence[-1]["id"])
    return h.prove_hypothesis(
        hid,
        proof,
        [eid],
        steps=steps,
        fix=fix,
        verification=verification,
        severity=severity,
    )


def test_fingerprint_is_normalized_deterministic_and_reports_gaps():
    first = finding_fingerprint(
        {"target": {"url": "https://Example.TEST:443"}},
        {
            "bug_class": "cross-site scripting",
            "target": "GET https://Example.TEST:443/api/users/123?b=2&a=1",
        },
    )
    second = finding_fingerprint(
        {"target": {"url": "https://example.test"}},
        {
            "bug_class": "xss",
            "target": "GET https://example.test/api/users/456/?a=7&b=8",
        },
    )
    assert first["fingerprint"] == second["fingerprint"]
    assert len(first["fingerprint"]) == 32
    assert first["parts"] == {
        "class": "xss",
        "host": "example.test",
        "route": "GET /api/users/{id}",
        "parameter": "a,b",
    }
    assert first["gaps"] == []

    case_upper = finding_fingerprint(
        {"target": {"url": "https://Shop.Example.Test:8443"}},
        {"bug_class": "SQL injection", "target": "GET /search?q="},
    )
    assert case_upper["parts"]["host"] == "shop.example.test:8443"
    assert case_upper["parts"]["route"] == "GET /search"
    assert case_upper["parts"]["parameter"] == "q"

    missing = finding_fingerprint(
        {},
        {"bug_class": "ssrf", "target": "/fetch"},
    )
    assert missing["parts"]["class"] == "ssrf"
    assert missing["parts"]["host"] == ""
    assert "host" in missing["gaps"]
    assert "method" in missing["gaps"]
    assert "parameter" in missing["gaps"]
    assert missing["fingerprint"] != first["fingerprint"]

    no_class = finding_fingerprint({}, {"target": "GET /health"})
    assert "class" in no_class["gaps"]
    assert "route" in finding_fingerprint({}, {"bug_class": "xss", "target": ""})["gaps"]

    explicit_param = finding_fingerprint(
        {}, {"bug_class": "xss", "target": "GET /search", "parameter": ["q", "sort"]}
    )
    assert explicit_param["parts"]["parameter"] == "q,sort"
    assert "parameter" not in explicit_param["gaps"]
    assert normalize_path("//api//Users/550e8400-e29b-41d4-a716-446655440000/") == (
        "/api/Users/{id}"
    )
    assert normalize_host("HTTPS://Example.Test:443/path") == "example.test"
    assert proof_hash("Same   proof\n") == proof_hash("Same proof")
    assert proof_hash("Same proof") != proof_hash("Different proof")


def test_findings_json_and_sarif_share_the_same_fingerprint(tmp_path):
    h = _harness(tmp_path)
    _prove_simple(h)
    case = h.case()
    item = findings(case)[0]
    assert len(item["fingerprint"]) == 32
    assert item["fingerprint_parts"]["class"] == "idor"
    assert item["fingerprint_parts"]["host"] == "shop.example.test"
    assert item["fingerprint_parts"]["route"] == "GET /api/users/{id}"
    assert item["fingerprint_parts"]["parameter"] == "id"
    assert item["fingerprint_gaps"] == []
    assert item["proof_hash"] == proof_hash(item["proof"])
    assert item["known"] is False and item["expected"] is False

    data = json.loads(findings_json(case))
    json_item = data["findings"][0]
    assert json_item["fingerprint"] == item["fingerprint"]
    assert json_item["fingerprint_parts"] == item["fingerprint_parts"]
    assert json_item["fingerprint_gaps"] == item["fingerprint_gaps"]
    assert json_item["proof_hash"] == item["proof_hash"]

    sarif = json.loads(sarif_report(case))
    result = sarif["runs"][0]["results"][0]
    assert result["partialFingerprints"]["kaikenFinding/v1"] == item["fingerprint"]
    props = result["properties"]
    assert props["fingerprint"] == item["fingerprint"]
    assert props["fingerprint_parts"] == item["fingerprint_parts"]
    assert props["fingerprint_gaps"] == []
    assert props["proof_hash"] == item["proof_hash"]
    assert props["known"] is False and props["expected"] is False

    again = json.loads(sarif_report(copy.deepcopy(case)))
    assert again["runs"][0]["results"][0]["partialFingerprints"] == result["partialFingerprints"]


def test_better_proof_upgrades_existing_finding_and_weaker_duplicate_is_dropped(tmp_path):
    h = _harness(tmp_path)
    _prove_simple(h, proof="First short proof.", severity="low")

    h.add_hypothesis(
        title="Record access again",
        bug_class="idor",
        target="GET /api/users/{id}?id=",
        why="IDs are predictable.",
        impact="Another user's data is exposed.",
        test_plan="Repeat with another account.",
        risk="read_only",
        severity="medium",
    )
    h.add_evidence(
        kind="note",
        summary="Second identity comparison.",
        reference="second probe",
        hypothesis_id="H-2",
        redacted=True,
    )
    e2 = [item for item in h.case()["evidence"] if item.get("hypothesis_id") == "H-2"][-1]["id"]
    out = h.prove_hypothesis(
        "H-2",
        "Stronger proof: user B read user A's record with a recorded control comparison.",
        [str(e2)],
        steps=["Open user B's session.", "Request user A's id."],
        fix="Check ownership on every record lookup.",
        verification="Repeat as user B and expect 403.",
        severity="medium",
        severity_reason="Requires two accounts but exposes another user's record.",
    )
    assert "H-1" in out
    assert "upgraded" in out.lower()
    case = h.case()
    items = findings(case)
    assert len(items) == 1
    assert items[0]["id"] == "H-1"
    assert items[0]["proof"].startswith("Stronger proof")
    assert items[0]["severity"] == "medium"
    assert items[0]["evidence_ids"]
    h2 = next(hyp for hyp in case["hypotheses"] if hyp["id"] == "H-2")
    assert h2["status"] == "dropped"
    assert h2["duplicate_of"] == "H-1"
    evidence = {item["id"]: item for item in case["evidence"]}
    for eid in items[0]["evidence_ids"]:
        owner = evidence[eid].get("hypothesis_id")
        assert owner in ("", "H-1")

    # Same fingerprint with a weaker proof does not add a second finding.
    h.add_hypothesis(
        title="Record access third",
        bug_class="idor",
        target="GET /api/users/{id}?id=",
        why="IDs are predictable.",
        impact="Another user's data is exposed.",
        test_plan="Repeat.",
        risk="read_only",
    )
    h.add_evidence(
        kind="note",
        summary="Third note.",
        reference="third probe",
        hypothesis_id="H-3",
        redacted=True,
    )
    e3 = [item for item in h.case()["evidence"] if item.get("hypothesis_id") == "H-3"][-1]["id"]
    out2 = h.prove_hypothesis("H-3", "tiny proof", [str(e3)], severity="low")
    assert "H-1" in out2
    assert "duplicate" in out2.lower()
    case = h.case()
    assert len(findings(case)) == 1
    assert findings(case)[0]["proof"].startswith("Stronger proof")
    h3 = next(hyp for hyp in case["hypotheses"] if hyp["id"] == "H-3")
    assert h3["status"] == "dropped"
    assert h3["duplicate_of"] == "H-1"


def test_record_finding_duplicate_upgrades_instead_of_adding_a_finding(tmp_path):
    h = _harness(tmp_path)
    _prove_simple(h, proof="Small proof.")
    out = h.record_finding(
        title="Record access duplicate",
        bug_class="idor",
        target="GET /api/users/{id}?id=",
        why="IDs are predictable.",
        impact="Another user's data is exposed.",
        test_plan="Repeat with a recorded control.",
        risk="read_only",
        severity="medium",
        evidence=[
            {
                "kind": "note",
                "summary": "New comparison for the same route.",
                "reference": "duplicate probe",
                "redacted": True,
            }
        ],
        proof="Longer and more complete proof with steps, a fix and a verification recipe.",
        steps=["Send the request as user B.", "Compare with user A."],
        fix="Enforce object ownership.",
        verification="Expect a refusal for the other user.",
    )
    assert "H-1" in out
    case = h.case()
    items = findings(case)
    assert len(items) == 1
    assert items[0]["id"] == "H-1"
    assert items[0]["proof"].startswith("Longer and more complete proof")


def test_sibling_routes_hint_appears_for_each_confirmed_bug(tmp_path):
    h = _harness(tmp_path)
    endpoints = [
        {
            "method": "GET",
            "path": "/api/users/{id}",
            "url": f"{TARGET}/api/users/{{id}}",
            "template": True,
        },
        {
            "method": "GET",
            "path": "/api/users/{id}/orders",
            "url": f"{TARGET}/api/users/{{id}}/orders",
            "template": True,
        },
        {
            "method": "POST",
            "path": "/api/users/{id}/delete",
            "url": f"{TARGET}/api/users/{{id}}/delete",
            "template": True,
        },
        {
            "method": "GET",
            "path": "/health",
            "url": f"{TARGET}/health",
            "template": False,
        },
    ]
    h.record_surface(discovered=endpoints, source="openapi:test")
    out = _prove_simple(h)
    assert "Check sibling routes" in out
    assert "/api/users/{id}/orders" in out
    next_text = h.next_text()
    assert "Check sibling routes" in next_text
    assert "H-1" in next_text


def test_known_issues_cli_add_list_import_and_new_case_labels(tmp_path, capsys):
    project = tmp_path / "project"
    project.mkdir()
    h = _harness(project)
    _prove_simple(h, proof="Proof stored with the known issue.")

    assert (
        main(
            [
                "known",
                "add",
                "--path",
                str(project),
                "--finding",
                "H-1",
                "--note",
                "Expected on staging",
            ]
        )
        == EXIT_OK
    )
    capsys.readouterr()
    known_path = project / ".kaiken" / "known_issues.json"
    assert known_path.is_file()
    payload = json.loads(known_path.read_text(encoding="utf-8"))
    assert payload["version"] == 1
    assert payload["targets"] == ["shop.example.test"]
    assert len(payload["issues"]) == 1
    issue = payload["issues"][0]
    assert issue["fingerprint"] == findings(h.case())[0]["fingerprint"]
    assert issue["proof_hash"] == findings(h.case())[0]["proof_hash"]
    assert issue["note"] == "Expected on staging"
    assert issue["parts"]["class"] == "idor"
    assert issue["added_at"]

    assert main(["known", "list", "--path", str(project), "--json"]) == EXIT_OK
    listed = json.loads(capsys.readouterr().out)
    assert listed["targets"] == ["shop.example.test"]
    assert listed["issues"][0]["fingerprint"] == issue["fingerprint"]
    assert main(["known", "list", "--path", str(project)]) == EXIT_OK
    text = capsys.readouterr().out
    assert "known issue" in text.lower() and issue["fingerprint"] in text

    new_case = h.new_case(title="Second case")
    assert new_case["known_issues"][0]["fingerprint"] == issue["fingerprint"]
    _prepare_case(h)
    _prove_simple(h, hid="H-1", proof="Proof stored with the known issue.")
    case = h.case()
    item = findings(case)[0]
    assert item["known"] is True
    assert item["expected"] is True
    assert item["known_note"] == "Expected on staging"
    assert item["status"] == "proven"

    report = render_report(case)
    assert "known" in report.lower()
    html = render_html(case)
    assert "known" in html.lower()
    sarif = json.loads(sarif_report(case))
    result = sarif["runs"][0]["results"][0]
    assert result["properties"]["known"] is True
    assert result["properties"]["expected"] is True
    assert "baselineState" not in result
    assert "suppressions" not in result

    cov = coverage_report(case)
    assert cov["findings"] == {"total": 1, "new": 0, "known": 1}

    # A different proof for the same route and class is not suppressed as known.
    h.new_case(title="Different proof case")
    _prepare_case(h)
    _prove_simple(h, hid="H-1", proof="A different proof sentence for the same route.")
    item2 = findings(h.case())[0]
    assert item2["fingerprint"] == item["fingerprint"]
    assert item2["proof_hash"] != item["proof_hash"]
    assert item2["known"] is False
    assert coverage_report(h.case())["findings"] == {"total": 1, "new": 1, "known": 0}

    # An explicit import into a fresh project loads issues into new cases too.
    other = tmp_path / "other"
    other.mkdir()
    h2 = _harness(other)
    import_file = tmp_path / "known-import.json"
    import_file.write_text(
        json.dumps({"version": 1, "issues": payload["issues"]}), encoding="utf-8"
    )
    assert main(["known", "import", "--path", str(other), "--file", str(import_file)]) == EXIT_OK
    out = capsys.readouterr().out
    assert "1 known issue" in out
    assert len(h2.known_list()["issues"]) == 1
    h2.new_case(title="Imported case")
    _prepare_case(h2)
    assert len(h2.case()["known_issues"]) == 1
    _prove_simple(h2, hid="H-1", proof="Proof stored with the known issue.")
    assert findings(h2.case())[0]["known"] is True

    bad = tmp_path / "bad-known.json"
    bad.write_text(json.dumps({"issues": [{"title": "no fingerprint"}]}), encoding="utf-8")
    assert main(["known", "import", "--path", str(other), "--file", str(bad)]) == EXIT_ERROR
    err = capsys.readouterr().err
    assert "fingerprint" in err.lower() or "parts" in err.lower()


def test_known_add_requires_a_proven_finding_and_import_rejects_bad_files(tmp_path, capsys):
    h = _harness(tmp_path)
    h.add_hypothesis(
        title="Open lead",
        bug_class="xss",
        target="GET /search?q=",
        why="Echoed.",
        impact="Session risk.",
        test_plan="Send a marker.",
        risk="read_only",
    )
    assert main(["known", "add", "--path", str(tmp_path), "--finding", "H-1"]) == EXIT_ERROR
    assert "proven" in capsys.readouterr().err.lower()
    with pytest.raises(HarnessError):
        h.known_add("H-9")
    with pytest.raises(HarnessError):
        h.known_import(str(tmp_path / "missing.json"))


def test_known_issue_without_a_proof_hash_never_hides_a_finding(tmp_path):
    h = _harness(tmp_path)
    _prove_simple(h, proof="First proof sentence.")
    info = findings(h.case())[0]
    entry = {"fingerprint": info["fingerprint"]}
    # The matcher needs both values, also for entries saved by an older version.
    assert match_known({"known_issues": [entry]}, info["fingerprint"], info["proof_hash"]) is None
    assert match_known({"known_issues": [entry]}, info["fingerprint"], "") is None
    full = {**entry, "proof_hash": info["proof_hash"]}
    assert match_known({"known_issues": [full]}, info["fingerprint"], "") is None
    assert match_known({"known_issues": [full]}, info["fingerprint"], "0" * 32) is None
    assert match_known({"known_issues": [full]}, info["fingerprint"], info["proof_hash"]) is full


def test_known_import_needs_a_proof_hash_or_proof_text(tmp_path):
    h = _harness(tmp_path)
    _prove_simple(h, proof="First proof sentence.")
    info = findings(h.case())[0]
    path = tmp_path / "import.json"
    path.write_text(json.dumps([{"fingerprint": info["fingerprint"]}]), encoding="utf-8")
    with pytest.raises(HarnessError, match="proof_hash"):
        h.known_import(str(path))
    assert h.known_list()["issues"] == []
    # Proof text works too: the hash is computed from it.
    path.write_text(
        json.dumps([{"fingerprint": info["fingerprint"], "proof": "First  proof sentence."}]),
        encoding="utf-8",
    )
    h.known_import(str(path))
    assert findings(h.case())[0]["known"] is True


def test_known_file_from_an_older_version_still_loads_and_can_be_extended(tmp_path):
    h = _harness(tmp_path)
    _prove_simple(h, proof="First proof sentence.")
    info = findings(h.case())[0]
    h.store.save_known_payload(
        {"version": 1, "targets": [], "issues": [{"fingerprint": info["fingerprint"]}]}
    )
    case = h.case()
    case["known_issues"] = h.store.load_known_issues()
    h.store.save_case(case)
    assert findings(h.case())[0]["known"] is False
    # The old entry does not block adding the same finding with its proof.
    h.known_add("H-1")
    assert findings(h.case())[0]["known"] is True
    assert len(h.known_list()["issues"]) == 2


def _second_proof(h: Harness, hid: str = "H-2", **fields) -> str:
    h.add_hypothesis(
        title="Record access again",
        bug_class="idor",
        target="GET /api/users/{id}?id=",
        why="IDs are predictable.",
        impact="Another user's data is exposed.",
        test_plan="Repeat with another account.",
        risk="read_only",
    )
    h.add_evidence(
        kind="note",
        summary=f"Comparison for {hid}.",
        reference="probe",
        hypothesis_id=hid,
        redacted=True,
    )
    eid = [e for e in h.case()["evidence"] if e.get("hypothesis_id") == hid][-1]["id"]
    return h.prove_hypothesis(hid, fields.pop("proof"), [str(eid)], **fields)


def test_duplicate_upgrade_keeps_the_earlier_evidence_cited(tmp_path):
    h = _harness(tmp_path)
    _prove_simple(h, proof="First short proof.", steps=[], severity="")
    stronger = {
        "steps": ["Open user B's session.", "Request user A's id."],
        "fix": "Check ownership.",
        "verification": "Repeat as user B and expect 403.",
    }
    _second_proof(h, proof="Stronger proof with a control comparison.", **stronger)
    case = h.case()
    h1 = next(hyp for hyp in case["hypotheses"] if hyp["id"] == "H-1")
    assert h1["proof"].startswith("Stronger proof")
    assert h1["evidence_ids"] == ["E-1", "E-2"]
    owners = {item["id"]: item.get("hypothesis_id") for item in case["evidence"]}
    assert owners == {"E-1": "H-1", "E-2": "H-1"}
    assert findings(case)[0]["evidence_ids"] == ["E-1", "E-2"]
    gate = evaluate_stage({**case, "stage": "prove"}, root=tmp_path)
    assert gate.check("prove.evidence").ok
    # A longer trail does not block a later, equally backed but better proof.
    out = _second_proof(
        h,
        "H-3",
        proof="Third proof, same facts, with a severity reason and a longer explanation.",
        severity="medium",
        severity_reason="Needs an account.",
        **stronger,
    )
    assert "upgraded" in out
    h1 = next(hyp for hyp in h.case()["hypotheses"] if hyp["id"] == "H-1")
    assert h1["evidence_ids"] == ["E-1", "E-2", "E-3"]


def test_duplicate_upgrade_leaves_out_missing_or_foreign_evidence(tmp_path):
    h = _harness(tmp_path)
    _prove_simple(h, proof="First short proof.", steps=[], severity="")
    h.add_evidence(kind="note", summary="Belongs to nobody else.", redacted=True)
    case = h.case()
    h1 = case["hypotheses"][0]
    case["evidence"][1]["hypothesis_id"] = "H-9"
    h1["evidence_ids"] = ["E-1", "E-2", "E-77"]
    h.store.save_case(case)
    _second_proof(h, proof="Stronger proof.", steps=["Repeat."], fix="Check ownership.")
    case = h.case()
    assert case["hypotheses"][0]["evidence_ids"] == ["E-1", "E-3"]
    gate = evaluate_stage({**case, "stage": "prove"}, root=tmp_path)
    assert gate.check("prove.evidence").ok


def test_carried_evidence_does_not_stand_in_for_the_new_proof():
    evidence = [
        {
            "id": "E-1",
            "summary": "checker result",
            "recorded": True,
            "decided_by_code": True,
            "hypothesis_id": "H-1",
        },
        {"id": "E-2", "summary": "note", "hypothesis_id": "H-1", "redacted": True},
    ]
    hyp = {
        "id": "H-1",
        "status": "proven",
        "severity": "high",
        "proof": "p",
        "evidence_ids": ["E-1", "E-2"],
    }
    case = {"evidence": evidence, "hypotheses": [hyp]}
    assert needs_verification(case, hyp) is False
    # E-1 backed the replaced proof only, so the new claim still needs its second check.
    hyp["carried_evidence_ids"] = ["E-1"]
    assert needs_verification(case, hyp) is True
