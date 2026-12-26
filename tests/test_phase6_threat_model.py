"""Threat model in the map stage (C-51): prompts, fields, report and no new gate."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from kaiken.coach import render_explain, render_next
from kaiken.errors import HarnessError
from kaiken.gates import CHECKERS
from kaiken.playbook import load_playbook, stage_by_id
from kaiken.report import findings_json, render_report
from kaiken.service import Harness


def _map_case(tmp_path) -> Harness:
    h = Harness(tmp_path)
    h.init(name="Shop")
    h.set_field("scope.authorization", "Self-owned test range")
    h.set_field("scope.allow", json.dumps(["http://127.0.0.1:3009"]))
    h.set_field("scope.budget", json.dumps({"max_requests": 10}))
    h.set_field("scope.rules", json.dumps(["read-only only"]))
    case = h.case()
    case["stage"] = "map"
    h.store.save_case(case)
    h.set_field("map.assets", json.dumps(["shop web app"]))
    h.set_field("map.entrypoints", json.dumps(["GET /"]))
    h.set_field("map.trust_boundaries", json.dumps(["browser to API"]))
    return h


def test_playbook_map_stage_has_attacker_and_critical_prompts():
    stage = stage_by_id("map")
    text = json.dumps(stage).lower()
    assert "who is the attacker" in text
    assert "what is critical" in text
    threat = stage.get("threat_model")
    assert isinstance(threat, dict)
    fields = threat.get("fields")
    assert isinstance(fields, list) and len(fields) >= 2
    paths = [item.get("path") for item in fields if isinstance(item, dict)]
    assert "map.threat_model.attacker" in paths
    assert "map.threat_model.critical" in paths
    checklist = " ".join(stage.get("checklist", [])).lower()
    assert "attacker" in checklist and "critical" in checklist
    # The playbook still has the same gate count as docs/PLAN.md.
    assert len(CHECKERS) == 33
    all_gates = [gate for stage_item in load_playbook()["stages"] for gate in stage_item["gates"]]
    assert not any("threat" in str(gate.get("id", "")) for gate in all_gates)
    # Skill docs mention the threat model fields too and the two copies match.
    root = Path(__file__).resolve().parents[1]
    skill = (root / "src" / "kaiken" / "data" / "skill" / "SKILL.md").read_text(encoding="utf-8")
    other = (root / "skills" / "kaiken" / "SKILL.md").read_text(encoding="utf-8")
    assert skill == other
    lower = skill.lower()
    assert "attacker" in lower and "critical" in lower and "map.threat_model" in skill


def test_coach_map_next_and_explain_render_threat_model_prompts(tmp_path):
    h = _map_case(tmp_path)
    case = h.case()
    nxt = render_next(case, h.gate(case), h.store)
    assert "Threat model:" in nxt
    assert "Who is the attacker" in nxt
    assert "What is critical" in nxt
    assert "map.threat_model.attacker" in nxt
    assert "map.threat_model.critical" in nxt
    explained = render_explain("map")
    assert "Who is the attacker" in explained
    assert "What is critical" in explained
    # Other stages do not grow a threat model section.
    assert "Threat model:" not in render_explain("pick")


def test_threat_model_fields_capture_and_validation(tmp_path):
    h = _map_case(tmp_path)
    # The map gate passes without a threat model: no new blocking gate.
    assert h.gate().passed is True
    h.set_field(
        "map.threat_model",
        json.dumps(
            {
                "attacker": "A logged-in customer with a stolen session.",
                "critical": "Order history, addresses and payment methods.",
            }
        ),
    )
    threat = h.case()["map"]["threat_model"]
    assert threat["attacker"].startswith("A logged-in customer")
    assert "payment methods" in threat["critical"]
    h.set_field("map.threat_model.critical", "Customer payment data and admin access")
    assert h.case()["map"]["threat_model"]["critical"] == "Customer payment data and admin access"
    for bad in (
        "not an object",
        {"unknown": "x"},
        {"attacker": ["list"]},
        {"critical": 5},
        {"attacker": "x", "critical": "y", "extra": "z"},
    ):
        with pytest.raises(HarnessError):
            h.set_field("map.threat_model", json.dumps(bad))
    with pytest.raises(HarnessError):
        h.set_field("map.threat_model.other", "x")
    with pytest.raises(HarnessError):
        h.set_field("map", json.dumps({"assets": ["x"], "threat_model": {"attacker": 3}}))
    # Setting map as a whole with a valid threat model works.
    h.set_field(
        "map",
        json.dumps(
            {
                "assets": ["shop web app"],
                "entrypoints": ["GET /"],
                "trust_boundaries": ["browser to API"],
                "threat_model": {"attacker": "guest user", "critical": "order data"},
            }
        ),
    )
    assert h.case()["map"]["threat_model"]["attacker"] == "guest user"


def test_threat_model_in_report_and_export_and_masked(tmp_path):
    h = _map_case(tmp_path)
    # No section before the fields are filled.
    assert "## Threat model" not in render_report(h.case())
    h.set_field(
        "map.threat_model",
        json.dumps(
            {
                "attacker": "Insider with order access",
                "critical": "Token sk-1234567890abcdefghijklmnop in notes",
            }
        ),
    )
    case = h.case()
    report = render_report(case)
    assert "## Threat model" in report
    assert "Name the person or role" not in report
    assert "Insider with order access" in report
    assert "sk-1234567890abcdefghijklmnop" not in report
    payload = json.loads(findings_json(case))
    assert payload["threat_model"]["attacker"] == "Insider with order access"
    assert "sk-1234567890abcdefghijklmnop" not in payload["threat_model"]["critical"]
    # Hand-over note built for context compaction includes the threat model too.
    from kaiken.context import build_handover_note

    note = build_handover_note(case)
    assert "Threat model:" in note
    assert "Insider with order access" in note
