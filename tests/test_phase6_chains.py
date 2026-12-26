"""Phase 6.9: chains as data, built only from proven findings and fixed powers."""

from __future__ import annotations

import copy

import pytest

from kaiken import chains
from kaiken.errors import HarnessError
from kaiken.gates import evaluate_stage
from kaiken.report import findings, findings_json, render_report, sarif_report
from kaiken.service import Harness


def _case(hyps=None, evidence=None) -> dict:
    return {
        "id": "case-chains",
        "title": "Chains test",
        "status": "open",
        "stage": "prove",
        "track": "bounty",
        "mode": "pro",
        "scope": {
            "authorization": "Local lab",
            "allow": ["http://127.0.0.1:3000"],
            "budget": {"max_requests": 20},
            "rules": ["read-only"],
        },
        "map": {
            "assets": ["http://127.0.0.1:3000"],
            "entrypoints": ["GET /api/x"],
            "trust_boundaries": ["b"],
        },
        "hypotheses": hyps or [],
        "evidence": evidence or [],
        "report": {"private": True},
        "usage": {"http_requests": 1},
        "surface": {"endpoints": []},
    }


def _proven(hid: str, grants=None, needs=None, severity="medium", **extra) -> dict:
    item = {
        "id": hid,
        "title": f"Finding {hid}",
        "bug_class": "idor",
        "target": "GET /api/orders/{id}",
        "why": "why",
        "impact": "impact",
        "test_plan": "plan",
        "risk": "read_only",
        "status": "proven",
        "severity": severity,
        "proof": f"Proof for {hid}.",
        "evidence_ids": [f"E-{hid[-1]}"],
        "grants": grants or [],
        "needs": needs or [],
    }
    item.update(extra)
    return item


def _open(hid: str, grants=None, needs=None, **extra) -> dict:
    item = {
        "id": hid,
        "title": f"Lead {hid}",
        "bug_class": "ssrf",
        "target": "GET /api/fetch?url=",
        "why": "why",
        "impact": "impact",
        "test_plan": "plan",
        "risk": "read_only",
        "status": "open",
        "grants": grants or [],
        "needs": needs or [],
    }
    item.update(extra)
    return item


def _evidence(ids, **extra) -> list[dict]:
    return [
        {
            "id": eid,
            "kind": "request",
            "summary": f"summary {eid}",
            "redacted": True,
            "recorded": True,
            "created_at": f"2026-12-26T10:00:0{i}Z",
            **extra,
        }
        for i, eid in enumerate(ids)
    ]


def test_power_list_is_fixed_and_covers_web_and_ai():
    assert 12 <= len(chains.POWER_IDS) <= 15
    assert len(set(chains.POWER_IDS)) == len(chains.POWER_IDS)
    required = {
        "read_file",
        "write_file",
        "run_command",
        "read_database",
        "make_server_request",
        "reach_internal_service",
        "hold_user_login",
        "control_admin",
        "read_other_user_data",
        "change_user_data",
        "move_to_another_host",
        "control_model_input",
        "call_tool_as_user",
        "make_tool_send_data",
    }
    assert required <= set(chains.POWER_IDS)
    assert all(chains.POWER_LABELS[pid].strip() for pid in chains.POWER_IDS)
    assert chains.EDGES
    for edge in chains.EDGES:
        assert edge["from"] in chains.POWER_IDS and edge["to"] in chains.POWER_IDS
        assert edge["method"].strip() and len(edge["method"]) <= 140
        assert edge["from"] != edge["to"]
    assert set(chains.GOALS) <= set(chains.POWER_IDS)


def test_analysis_is_deterministic_pure_and_unproven_grants_nothing():
    case = _case(
        hyps=[
            _open("H-1", grants=["read_file"]),
            _proven("H-2", grants=["read_file"], severity="medium"),
        ],
        evidence=_evidence(["E-2"]),
    )
    case["hypotheses"][1]["status"] = "not_reproduced"
    before = copy.deepcopy(case)
    first = chains.analyze(case)
    second = chains.analyze(copy.deepcopy(case))
    assert first == second
    assert case == before
    assert first["available"] == {}
    assert first["links"] == []
    assert first["chains"] == []
    assert first["next_step"] is None
    assert chains.first_step(case) is None


def test_proven_finding_grants_powers_and_shortest_path_shows_one_step():
    case = _case(
        hyps=[_proven("H-1", grants=["make_server_request"])],
        evidence=_evidence(["E-1"]),
    )
    analysis = chains.analyze(case)
    assert analysis["available"] == {"make_server_request": ["H-1"]}
    assert len(analysis["links"]) == 1
    assert analysis["links"][0]["finding_id"] == "H-1"
    step = analysis["next_step"]
    assert step is not None
    assert step["from"] == "make_server_request"
    assert step["source_findings"] == ["H-1"]
    assert step["goal"] in chains.GOALS
    assert step["method"].strip()
    assert step["to"] in chains.POWER_IDS
    assert chains.first_step(case) == step
    assert step["steps_left"] >= 1


def test_next_text_shows_only_the_first_chain_step(tmp_path):
    h = Harness(tmp_path)
    h.init(track="bounty", mode="pro")
    h.set_field("scope.authorization", "Local lab")
    h.set_field("scope.allow", ["http://127.0.0.1:3000"])
    h.set_field("scope.budget", {"max_requests": 20})
    h.set_field("scope.rules", ["read-only"])
    h.add_hypothesis(
        title="SSRF",
        bug_class="ssrf",
        target="GET http://127.0.0.1:3000/fetch?url=",
        why="w",
        impact="i",
        test_plan="p",
        grants="make_server_request",
        severity="medium",
    )
    h.add_evidence(
        kind="request",
        summary="The fetch route called a URL we chose.",
        reference="local probe note",
        hypothesis_id="H-1",
        redacted=True,
    )
    h.prove_hypothesis("H-1", "Server fetched our URL.", ["E-1"])
    text = h.next_text()
    assert "Chain next step:" in text
    assert "H-1" in text
    assert "make_server_request" in text
    assert "-> reach_internal_service" in text
    # The second hop toward the goal is not printed.
    assert "read_database" not in text.split("Chain next step:", 1)[1].splitlines()[0]


def test_needs_gate_powers_and_false_finding_removes_built_chains():
    case = _case(
        hyps=[
            _proven("H-1", grants=["make_server_request"]),
            _proven("H-2", needs=["make_server_request"], grants=["reach_internal_service"]),
        ],
        evidence=_evidence(["E-1", "E-2"]),
    )
    analysis = chains.analyze(case)
    assert analysis["available"] == {
        "make_server_request": ["H-1"],
        "reach_internal_service": ["H-2"],
    }
    assert [link["finding_id"] for link in analysis["links"]] == ["H-1", "H-2"]
    assert len(analysis["chains"]) == 1
    assert analysis["chains"][0]["finding_ids"] == ["H-1", "H-2"]

    for status in ("dropped", "not_reproduced", "unconfirmed", "open"):
        dropped = copy.deepcopy(case)
        dropped["hypotheses"][0]["status"] = status
        after = chains.analyze(dropped)
        assert after["available"] == {}
        assert after["links"] == []
        assert after["chains"] == []
        assert after["next_step"] is None

    cleared = copy.deepcopy(case)
    cleared["hypotheses"][0]["severity"] = ""
    after = chains.analyze(cleared)
    assert "make_server_request" not in after["available"]
    assert after["chains"] == []


def test_closed_step_and_new_evidence_reopens_it(tmp_path):
    h = Harness(tmp_path)
    h.init(track="bounty", mode="pro")
    h.set_field("scope.authorization", "Local lab")
    h.set_field("scope.allow", ["http://127.0.0.1:3000"])
    h.set_field("scope.budget", {"max_requests": 20})
    h.set_field("scope.rules", ["read-only"])
    h.add_hypothesis(
        title="SSRF",
        bug_class="ssrf",
        target="GET http://127.0.0.1:3000/fetch?url=",
        why="w",
        impact="i",
        test_plan="p",
        grants="make_server_request",
        severity="medium",
    )
    h.add_evidence(
        kind="request", summary="s1", reference="local probe", hypothesis_id="H-1", redacted=True
    )
    h.prove_hypothesis("H-1", "Server fetched our URL.", ["E-1"])
    h.add_hypothesis(
        title="Internal admin via SSRF",
        bug_class="ssrf",
        target="GET http://127.0.0.1:3000/internal",
        why="w",
        impact="i",
        test_plan="p",
        needs="make_server_request",
        grants="reach_internal_service",
    )
    h.resolve_hypothesis("H-2", "not_reproduced", "The internal path returned 404.")
    case = h.case()
    assert "reach_internal_service" in chains.analyze(case)["closed"]
    # The only shortest path to a new goal goes through the closed power.
    assert chains.analyze(case)["next_step"] is None

    h.add_evidence(
        kind="note",
        summary="A second path from the internal service now answers.",
        reference="new local note",
        hypothesis_id="H-2",
    )
    case = h.case()
    reopened = chains.analyze(case)
    assert "reach_internal_service" not in reopened["closed"]
    assert reopened["reopened"] and reopened["reopened"][0]["finding_id"] == "H-2"
    assert reopened["next_step"]["to"] == "reach_internal_service"


def test_report_chains_section_cites_engine_proof_and_excludes_unproven():
    case = _case(
        hyps=[
            _proven("H-1", grants=["read_file"], proof="Config file exposed through debug route."),
            _open("H-2", grants=["read_file"]),
        ],
        evidence=_evidence(["E-1"]),
    )
    case["report"] = {"private": True}
    items = findings(case)
    assert items[0]["grants"] == ["read_file"]
    assert items[0]["needs"] == []
    data = findings_json(case)
    assert '"grants": [' in data and "read_file" in data
    sarif = sarif_report(case)
    assert "read_file" in sarif and "grants" in sarif
    md = render_report(case)
    assert "## Chains" in md
    section = md.split("## Chains", 1)[1].split("\n## ", 1)[0]
    assert "H-1" in section
    assert "Engine proof" in section or "proof" in section.lower()
    assert "E-1" in section
    assert "H-2" not in section


def test_service_validates_and_stores_grants_and_needs(tmp_path):
    h = Harness(tmp_path)
    h.init(track="bounty", mode="pro")
    h.set_field("scope.authorization", "Local lab")
    h.set_field("scope.allow", ["http://127.0.0.1:3000"])
    h.set_field("scope.budget", {"max_requests": 20})
    h.set_field("scope.rules", ["read-only"])
    with pytest.raises(HarnessError, match="power"):
        h.add_hypothesis(
            title="Bad",
            bug_class="ssrf",
            target="GET /x",
            why="w",
            impact="i",
            test_plan="p",
            grants=["become_root"],
        )
    with pytest.raises(HarnessError, match="at most 5"):
        h.add_hypothesis(
            title="Too many",
            bug_class="ssrf",
            target="GET /x",
            why="w",
            impact="i",
            test_plan="p",
            grants=[
                "read_file",
                "write_file",
                "run_command",
                "read_database",
                "control_admin",
                "hold_user_login",
            ],
        )
    h.add_hypothesis(
        title="SSRF",
        bug_class="ssrf",
        target="GET /fetch?url=",
        why="w",
        impact="i",
        test_plan="p",
        grants="make_server_request, make_server_request",
        needs="read_file",
        severity="medium",
    )
    hyp = h.case()["hypotheses"][0]
    assert hyp["grants"] == ["make_server_request"]
    assert hyp["needs"] == ["read_file"]
    assert h.case()["status"] == "open"


def test_gates_still_run_with_grants_present(tmp_path):
    case = _case(
        hyps=[_proven("H-1", grants=["read_file"])],
        evidence=_evidence(["E-1"]),
    )
    gate = evaluate_stage(case)
    assert gate.passed or all(not c.ok for c in gate.checks if c.id != "prove.proven")


def test_failed_lead_does_not_cancel_a_proven_power():
    case = _case(
        hyps=[
            _proven("H-1", grants=["make_server_request"]),
            _open("H-2", grants=["make_server_request"], needs=["read_file"]),
            _open("H-3", grants=["reach_internal_service"]),
        ],
        evidence=_evidence(["E-1"]),
    )
    case["hypotheses"][1]["status"] = "not_reproduced"
    # H-3 failed on its own; it was never a step from H-1.
    case["hypotheses"][2]["status"] = "not_reproduced"
    analysis = chains.analyze(case)
    assert analysis["closed"] == []
    assert analysis["next_step"]["from"] == "make_server_request"
    assert analysis["next_step"]["to"] == "reach_internal_service"


def test_link_that_needs_two_findings_joins_them_in_order():
    case = _case(
        hyps=[
            _proven("H-1", needs=["read_file", "hold_user_login"], grants=["control_admin"]),
            _proven("H-2", grants=["read_file"]),
            _proven("H-3", grants=["hold_user_login"]),
        ],
        evidence=_evidence(["E-1", "E-2", "E-3"]),
    )
    found = chains.analyze(case)["chains"]
    assert [chain["finding_ids"] for chain in found] == [["H-2", "H-3", "H-1"]]
