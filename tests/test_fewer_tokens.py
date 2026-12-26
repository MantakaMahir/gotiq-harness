"""Replies and tool text stay short without losing what the agent needs."""

from __future__ import annotations

import json

import pytest

from kaiken.errors import HarnessError
from kaiken.gates import report_fields, report_unused_budget
from kaiken.loop import MAX_TOOLS_PER_TURN, SYSTEM_PROMPT
from kaiken.service import Harness
from kaiken.surface import ledger
from kaiken.tools import ToolOptions, build_tools

ORIGIN = "http://127.0.0.1:9"


def _harness(tmp_path, endpoints: int = 0, stage: str = "") -> Harness:
    h = Harness(tmp_path)
    h.init(track="bounty", mode="pro")
    h.set_field("scope.authorization", "Practice app I own")
    h.set_field("scope.allow", json.dumps([ORIGIN]))
    h.set_field("scope.budget.max_requests", "100")
    case = h.case()
    if endpoints:
        case["surface"] = {
            "endpoints": [
                {
                    "id": f"EP-{i}",
                    "method": "GET",
                    "path": f"/p{i}",
                    "url": f"{ORIGIN}/p{i}",
                    "status": "untested",
                }
                for i in range(1, endpoints + 1)
            ]
        }
    if stage:
        case["stage"] = stage
    h.store.save_case(case)
    return h


def _statuses(h: Harness) -> dict[str, str]:
    return {str(ep["id"]): str(ep["status"]) for ep in ledger(h.case())}


# ---- map lists --------------------------------------------------------------


def test_map_lists_accept_plain_text(tmp_path):
    h = _harness(tmp_path)
    h.set_field("map.trust_boundaries", "browser to API")
    assert h.case()["map"]["trust_boundaries"] == ["browser to API"]
    h.set_field("map.entrypoints", "- GET /users\n- GET /orders")
    assert h.case()["map"]["entrypoints"] == ["GET /users", "GET /orders"]


def test_map_lists_keep_json_items_and_refuse_other_values(tmp_path):
    h = _harness(tmp_path)
    h.set_field("map.assets", json.dumps([{"name": "Orders API", "kind": "api"}]))
    asset = h.case()["map"]["assets"][0]
    assert asset["name"] == "Orders API" and asset["kind"] == "api"
    for bad in ("", "   ", "42", '{"name": "x"}', json.dumps("quoted")):
        with pytest.raises(HarnessError, match="must be a list"):
            h.set_field("map.assets", bad)
    assert h.case()["map"]["assets"][0]["name"] == "Orders API"


def test_setting_a_filled_map_list_says_what_it_replaced(tmp_path):
    h = _harness(tmp_path)
    assert "replaced" not in h.set_field("map.assets", "Orders API")
    h.add_item("map.assets", "Users API")
    assert "replaced 2 earlier item(s)" in h.set_field("map.assets", "Billing API")


def test_scope_lists_still_need_json(tmp_path):
    h = _harness(tmp_path)
    for field in ("scope.allow", "scope.deny", "scope.rules"):
        with pytest.raises(HarnessError, match="must be a list"):
            h.set_field(field, "http://evil.test")


# ---- report in one call -----------------------------------------------------


def test_missing_report_fields_show_one_call_that_sets_them_all(tmp_path):
    h = _harness(tmp_path)
    message = report_fields(h.case()).message
    assert "Set them all in one call: field report" in message
    example = json.loads(message[message.index("{") :])
    assert set(example) == {
        "title",
        "severity",
        "summary",
        "impact",
        "fix",
        "verification",
        "steps",
    }
    example["severity"] = "low"
    h.set_field("report", json.dumps(example))
    assert report_fields(h.case()).ok

    h.set_field("report.fix", '""')
    message = report_fields(h.case()).message
    assert message == "Report is missing: fix"


def test_setting_the_report_object_keeps_the_other_fields(tmp_path):
    h = _harness(tmp_path)
    h.set_field("report", json.dumps({"title": "One", "evidence_ids": ["E-1"], "private": True}))
    h.set_field("report", json.dumps({"title": "Two", "summary": "Text"}))
    report = h.case()["report"]
    assert report["title"] == "Two" and report["summary"] == "Text"
    assert report["evidence_ids"] == ["E-1"] and report["private"] is True

    with pytest.raises(HarnessError):
        h.set_field("report", json.dumps({"private": "no"}))
    with pytest.raises(HarnessError, match="computed by Kaiken"):
        h.set_field("report", json.dumps({"cvss_score": 9.8}))
    assert h.case()["report"] == report

    h.set_field("report", "{}")
    assert not h.case()["report"].get("title")


# ---- skipping endpoints -----------------------------------------------------


def test_skip_accepts_several_ids_with_one_reason(tmp_path):
    h = _harness(tmp_path, endpoints=5)
    out = h.skip_surface_endpoint("EP-1, EP-2 EP-3,EP-1", "the docs path returned 404")
    assert "Skipped EP-1, EP-2, EP-3." in out
    assert _statuses(h) == {
        "EP-1": "skipped",
        "EP-2": "skipped",
        "EP-3": "skipped",
        "EP-4": "untested",
        "EP-5": "untested",
    }
    for ep in ledger(h.case())[:3]:
        assert ep["skip_reason"] == "the docs path returned 404"
    audit = json.dumps(h.case().get("audit", []))
    assert all(f"EP-{i}: the docs path" in audit for i in (1, 2, 3))


@pytest.mark.parametrize("ids", ["EP-1, EP-99", "EP-1, rest", "EP-1, EP-5", ""])
def test_one_bad_id_skips_nothing(tmp_path, ids):
    h = _harness(tmp_path, endpoints=5)
    h.skip_surface_endpoint("EP-5", "needs a login we do not have")
    before = _statuses(h)
    with pytest.raises(HarnessError):
        h.skip_surface_endpoint(ids, "no safe way to test")
    assert _statuses(h) == before


def test_skip_list_keeps_the_reason_rules_and_a_cap(tmp_path):
    h = _harness(tmp_path, endpoints=30)
    with pytest.raises(HarnessError, match="reason"):
        h.skip_surface_endpoint("EP-1, EP-2", "  ")
    with pytest.raises(HarnessError, match="at most 25"):
        h.skip_surface_endpoint(", ".join(f"EP-{i}" for i in range(1, 27)), "same reason")
    assert set(_statuses(h).values()) == {"untested"}


# ---- repeated gate notes ----------------------------------------------------


def _report_case(tmp_path) -> Harness:
    h = _harness(tmp_path, endpoints=6, stage="report")
    h.skip_surface_endpoint("EP-1, EP-2, EP-3, EP-4", "returned 404 with the normal control")
    h.skip_surface_endpoint("EP-5, EP-6", "needs an account we were not given")
    h.forget_shown_notes()
    return h


def test_an_unchanged_long_warning_is_shown_in_full_only_once(tmp_path):
    h = _report_case(tmp_path)
    full = report_unused_budget(h.case()).message
    first = h.set_field("report.title", "One")
    second = h.set_field("report.summary", "Two")
    assert full in first
    assert full not in second
    assert "Most of the budget is left" in second
    assert "kaiken_check shows the full note" in second
    # Blockers are never shortened, and the check itself always has the whole text.
    assert "Report is missing: severity" in second
    tools = {tool.name: tool for tool in build_tools(h, ToolOptions())}
    check = json.loads(tools["kaiken_check"].handler())
    assert full in [item["message"] for item in check["warnings"]]

    # After a context trim, and in a new process, the full text comes back.
    h.forget_shown_notes()
    assert full in h.set_field("report.impact", "Three")
    assert full in Harness(tmp_path).set_field("report.fix", "Four")


def test_a_changed_warning_is_shown_in_full_again(tmp_path):
    h = _report_case(tmp_path)
    h.set_field("report.title", "One")
    case = h.case()
    case["usage"] = {"http_requests": 7}
    h.store.save_case(case)
    assert report_unused_budget(h.case()).message in h.set_field("report.summary", "Two")


def test_leftover_ideas_group_endpoints_with_the_same_reason(tmp_path):
    message = report_unused_budget(_report_case(tmp_path).case()).message
    for i in range(1, 7):
        assert f"EP-{i}" in message
    assert message.count("returned 404 with the normal control") == 1
    assert message.count("needs an account we were not given") == 1
    assert message.count("next idea") == 2


# ---- fixed text sent every turn ---------------------------------------------


def test_prompt_asks_for_batched_calls_up_to_the_real_limit():
    assert f"together in one turn, up to {MAX_TOOLS_PER_TURN}" in " ".join(SYSTEM_PROMPT.split())


def test_tool_text_stays_short_and_keeps_the_safety_facts(tmp_path):
    h = Harness(tmp_path)
    h.init()
    tools = {tool.name: tool.description for tool in build_tools(h, ToolOptions())}
    assert sum(len(text) for text in tools.values()) <= 11_500
    for name, facts in {
        "kaiken_set": ("Scope and approvals are user-only",),
        "kaiken_add_evidence": ("redacted true only after secrets are removed", "agent statement"),
        "http_request": ("http-write approval", "untrusted data", "in recorded scope"),
        "http_batch": ("active-tests or write-tests grant",),
        "websocket": ("http-write approval", "active-tests", "untrusted data"),
        "request_scope": ("Do not test the target until it is approved",),
        "record_created": ("everything else needs approval",),
        "body_fields": ("Needs http-write approval", "not proof"),
        "run_checker": ("approved hypothesis", "http-write", "nothing is sent"),
        "ai_check": ("approved hypothesis", "http-write approval", "never proof"),
        "canary": ("never a value", "never proof"),
        "crawl_site": ("never submitted", "untrusted hints"),
        "proof_script": ("never confirm",),
        "retest": ("unclear never closes a finding",),
        "terminal": ("limited to recorded scope", "untrusted data"),
        "browser": ("Out-of-scope requests", "http-write approval", "untrusted data"),
    }.items():
        for fact in facts:
            assert fact in tools[name], (name, fact)
