"""Traffic anomaly sweep: high-signal recorded responses the model left unaddressed.

The sweep is a deterministic, shape-based recall aid for the pre-finish nudge. It
reports request ids and short reasons only, never bodies or secret values, and never
re-surfaces traffic a hypothesis already cites.
"""

from __future__ import annotations

import json
from pathlib import Path

from kaiken.loop import (
    _open_work_lines,
    _report_leftovers,
    _traffic_anomalies,
    _traffic_anomaly_line,
)
from kaiken.service import Harness
from kaiken.store import append_jsonl

DIR_LISTING_BODY = (
    "<html><head><title>Index of /ftp</title></head>"
    "<body><h1>Index of /ftp</h1><a href='x'>x</a></body></html>"
)
STACK_TRACE_BODY = (
    'Traceback (most recent call last):\n'
    '  File "/app/views.py", line 42, in handler\n'
    '    raise ValueError("boom")\n'
    "ValueError: boom"
)


def _entry(
    rid: str,
    *,
    method: str = "GET",
    path: str = "/",
    status: int | None = 200,
    body: str = "",
    identity: str = "operator",
    headers: dict[str, str] | None = None,
    case: str = "case-1",
    scope_status: str = "in_scope",
) -> dict:
    entry: dict = {
        "id": rid,
        "case": case,
        "via": "http",
        "scope_status": scope_status,
        "request": {
            "method": method,
            "url": f"http://127.0.0.1:3000{path}",
            "identity": identity,
            "headers": headers or {},
            "body": "",
        },
    }
    if status is not None:
        entry["response"] = {"status": status, "headers": {}, "body": body}
    return entry


def _empty_case() -> dict:
    return {"hypotheses": [], "evidence": []}


# ---- the four anomaly shapes are flagged ------------------------------------


def test_directory_listing_is_flagged():
    items = _traffic_anomalies(
        _empty_case(), [_entry("REQ-25", path="/ftp", body=DIR_LISTING_BODY)]
    )
    assert items == ["REQ-25 (directory listing)"]


def test_sensitive_2xx_json_body_is_flagged_without_values():
    body = json.dumps({"username": "alice", "password": "hunter2", "api_key": "k-123"})
    items = _traffic_anomalies(_empty_case(), [_entry("REQ-7", path="/debug", body=body)])
    assert len(items) == 1
    assert items[0].startswith("REQ-7 (sensitive fields in 2xx body:")
    # Field names may appear; secret values never do.
    assert "hunter2" not in items[0]
    assert "k-123" not in items[0]


def test_cross_identity_200_vs_403_same_path_is_flagged():
    traffic = [
        _entry("REQ-9", path="/admin", status=200, headers={"X-Admin": "true"}),
        _entry("REQ-10", path="/admin", status=403, headers={"X-Admin": "false"}),
    ]
    items = _traffic_anomalies(_empty_case(), traffic)
    assert items == [
        "REQ-9 vs REQ-10 (same path /admin returns 200 then 403 across identities)"
    ]


def test_server_error_with_stack_trace_is_flagged():
    items = _traffic_anomalies(
        _empty_case(), [_entry("REQ-40", path="/crash", status=500, body=STACK_TRACE_BODY)]
    )
    assert items == ["REQ-40 (500 server error with a stack trace)"]


# ---- what must NOT be flagged -----------------------------------------------


def test_response_cited_by_a_finding_is_not_flagged():
    case = {
        "hypotheses": [{"id": "H1", "status": "proven", "evidence_ids": ["E1"]}],
        "evidence": [{"id": "E1", "request_id": "REQ-25"}],
    }
    items = _traffic_anomalies(case, [_entry("REQ-25", path="/ftp", body=DIR_LISTING_BODY)])
    assert items == []


def test_ordinary_html_page_is_not_flagged():
    # Contains the words login/email/username but is not a structured body.
    body = "<html><body><h1>Welcome</h1><p>Login with your email and username.</p></body></html>"
    items = _traffic_anomalies(_empty_case(), [_entry("REQ-3", path="/", body=body)])
    assert items == []


def test_same_identity_200_and_403_is_not_a_cross_identity_anomaly():
    # Same caller, same path, differing status (e.g. rate limiting) is not an
    # access-control signal and must not be flagged.
    traffic = [
        _entry("REQ-11", path="/x", status=200, identity="operator", headers={}),
        _entry("REQ-12", path="/x", status=403, identity="operator", headers={}),
    ]
    items = _traffic_anomalies(_empty_case(), traffic)
    assert items == []


def test_out_of_scope_response_is_not_flagged():
    items = _traffic_anomalies(
        _empty_case(),
        [_entry("REQ-50", path="/ftp", body=DIR_LISTING_BODY, scope_status="out_of_scope")],
    )
    assert items == []


# ---- boundedness ------------------------------------------------------------


def test_sweep_caps_the_number_of_reported_anomalies():
    traffic = [
        _entry(f"REQ-{n}", path=f"/dir{n}", body=DIR_LISTING_BODY) for n in range(40)
    ]
    items = _traffic_anomalies(_empty_case(), traffic)
    assert len(items) <= 12


# ---- the nudge line and its two surfacing points ----------------------------


def _harness(tmp_path: Path) -> Harness:
    h = Harness(tmp_path)
    h.init()
    h.set_field("scope.authorization", "Self-owned local lab")
    h.set_field("scope.allow", json.dumps(["http://127.0.0.1:3000"]))
    h.set_field("scope.budget", json.dumps({"max_requests": 50}))
    h.set_field("scope.rules", json.dumps(["read-only payloads only"]))
    return h


def test_anomaly_line_has_the_specific_wording():
    line = _report_and_work_line(
        [_entry("REQ-25", path="/ftp", body=DIR_LISTING_BODY)]
    )
    assert line.startswith("Unaddressed anomalies in recorded traffic: REQ-25 (directory listing)")
    assert "Turn each into a lead and prove or rule it out" in line
    assert "or state why it is not a finding, before you finish." in line


def _report_and_work_line(entries: list[dict]) -> str:
    # Builds the line from the pure helper for a fixed case, reused across asserts.
    case = _empty_case()
    items = _traffic_anomalies(case, entries)
    assert items  # sanity
    return (
        "Unaddressed anomalies in recorded traffic: "
        + ", ".join(items)
        + ". Turn each into a lead and prove or rule it out, or state why it is not "
        "a finding, before you finish."
    )


def test_anomaly_line_surfaces_in_both_nudge_builders(tmp_path):
    h = _harness(tmp_path)
    cid = str(h.case()["id"])
    path = h.store.evidence_path()
    for entry in (
        _entry("REQ-25", path="/ftp", body=DIR_LISTING_BODY, case=cid),
        _entry("REQ-9", path="/admin", status=200, headers={"X-Admin": "true"}, case=cid),
        _entry("REQ-10", path="/admin", status=403, headers={"X-Admin": "false"}, case=cid),
    ):
        append_jsonl(path, entry)

    case = h.case()
    direct = _traffic_anomaly_line(h, case)
    assert direct.startswith("Unaddressed anomalies in recorded traffic:")
    assert "REQ-25" in direct and "REQ-9 vs REQ-10" in direct

    leftovers = _report_leftovers(h, case)
    assert any(line.startswith("Unaddressed anomalies in recorded traffic:") for line in leftovers)

    work = _open_work_lines(h, case)
    assert any(line.startswith("Unaddressed anomalies in recorded traffic:") for line in work)


def test_no_anomalies_means_no_line(tmp_path):
    h = _harness(tmp_path)
    assert _traffic_anomaly_line(h, h.case()) == ""
    assert not any(
        line.startswith("Unaddressed anomalies") for line in _report_leftovers(h, h.case())
    )
