"""Phase 6.11: coverage by route, bug class and user from route facts and recorded tests."""

from __future__ import annotations

import json

from gotiq import coverage
from gotiq.coverage import applicable_classes, coverage_report, route_coverage, route_facts
from gotiq.service import Harness
from gotiq.tools import _http_request


def _endpoint(ep_id: str, method: str, path: str, **extra) -> dict:
    return {
        "id": ep_id,
        "method": method,
        "path": path,
        "url": f"http://127.0.0.1:3000{path}",
        "template": "{" in path,
        "status": "untested",
        "request_ids": [],
        "skip_reason": "",
        "source": "openapi:/openapi.json",
        **extra,
    }


def _case(**overrides) -> dict:
    case = {
        "id": "case-cov",
        "title": "Coverage test",
        "status": "open",
        "stage": "report",
        "track": "bounty",
        "mode": "pro",
        "scope": {
            "authorization": "Local lab",
            "allow": ["http://127.0.0.1:3000"],
            "budget": {"max_requests": 20},
            "rules": ["read-only"],
        },
        "map": {"assets": [], "entrypoints": [], "trust_boundaries": []},
        "hypotheses": [],
        "evidence": [],
        "report": {"private": True},
        "usage": {"http_requests": 1},
        "surface": {"endpoints": []},
    }
    case.update(overrides)
    return case


def _test(request_id: str, url: str, status: int | None, **extra) -> dict:
    return {
        "request_id": request_id,
        "method": "GET",
        "url": url,
        "status": status,
        "status_class": f"{status // 100}xx" if isinstance(status, int) else "failed",
        "failed": status is None,
        "identity": "operator",
        "signals": [],
        "params": [],
        "reflected": False,
        **extra,
    }


def test_route_facts_and_fixed_class_table():
    id_route = {"method": "GET", "path": "/users/{id}"}
    facts = route_facts(id_route)
    assert facts["has_id"] is True and facts["has_params"] is True
    assert facts["changes_state"] is False and facts["graphql"] is False
    classes = applicable_classes(facts)
    assert "idor" in classes
    assert {"xss", "sqli", "ssti"} <= set(classes)

    upload = {"method": "POST", "path": "/api/upload", "params": ["file"]}
    upload_facts = route_facts(upload)
    assert upload_facts["changes_state"] is True and upload_facts["takes_file"] is True
    upload_classes = applicable_classes(upload_facts)
    assert {"csrf", "file-path", "xss", "sqli", "ssti"} <= set(upload_classes)

    fetch = {"method": "GET", "path": "/api/fetch", "params": ["url"]}
    fetch_facts = route_facts(fetch)
    assert fetch_facts["takes_url"] is True
    assert "ssrf" in applicable_classes(fetch_facts)

    graphql = {"method": "POST", "path": "/graphql"}
    gql_facts = route_facts(graphql)
    assert gql_facts["graphql"] is True and gql_facts["changes_state"] is True
    assert {"graphql", "csrf"} <= set(applicable_classes(gql_facts))

    admin = {"method": "GET", "path": "/admin", "auth_required": True}
    admin_facts = route_facts(admin)
    assert admin_facts["auth_required"] is True
    assert "auth-bypass" in applicable_classes(admin_facts)

    reflected_route = {
        "method": "GET",
        "path": "/echo",
        "tests": [
            _test(
                "REQ-1",
                "http://127.0.0.1:3000/echo?q=hello",
                200,
                signals=["xss"],
                reflected=True,
                params=["q"],
            )
        ],
    }
    echoed = route_facts(reflected_route)
    assert echoed["reflects_input"] is True
    assert "xss" in applicable_classes(echoed)


def test_one_completed_request_does_not_count_as_a_test_of_any_class():
    ep = _endpoint(
        "EP-1",
        "GET",
        "/search",
        params=["q"],
        status="tested",
        request_ids=["REQ-1"],
    )
    case = _case(surface={"endpoints": [ep]})
    matrix = route_coverage(case)
    pairs = matrix["pairs"]
    assert pairs
    assert all(pair["harness"]["tested"] is False for pair in pairs)
    assert matrix["tested"] == 0
    assert matrix["untested"] == len(pairs)


def test_bad_statuses_errors_and_missing_signals_do_not_count():
    tests = [
        _test("REQ-1", "http://127.0.0.1:3000/search?q=hello", 200, params=["q"]),
        _test(
            "REQ-2",
            "http://127.0.0.1:3000/search?q=' OR '1'='1",
            401,
            signals=["sqli"],
            params=["q"],
        ),
        _test(
            "REQ-3",
            "http://127.0.0.1:3000/search?q=<script>alert(1)</script>",
            500,
            signals=["xss"],
            params=["q"],
        ),
        _test(
            "REQ-4",
            "http://127.0.0.1:3000/search?q={{7*7}}",
            None,
            signals=["ssti"],
            params=["q"],
        ),
    ]
    ep = _endpoint("EP-1", "GET", "/search", params=["q"], tests=tests)
    case = _case(surface={"endpoints": [ep]})
    matrix = route_coverage(case)
    pairs = {pair["bug_class"]: pair for pair in matrix["pairs"]}
    assert set(pairs) >= {"xss", "sqli", "ssti"}
    for bug_class in ("xss", "sqli", "ssti"):
        assert pairs[bug_class]["harness"]["tested"] is False
        assert pairs[bug_class]["harness"]["request_ids"] == []
        assert pairs[bug_class]["harness"]["users"] == []
    assert matrix["tested"] == 0


def test_recorded_probe_with_class_signal_counts_only_that_class_and_user():
    tests = [
        _test(
            "REQ-10",
            "http://127.0.0.1:3000/search?q=<script>alert(1)</script>",
            200,
            signals=["xss"],
            params=["q"],
            reflected=True,
        ),
    ]
    ep = _endpoint("EP-1", "GET", "/search", params=["q"], tests=tests)
    case = _case(surface={"endpoints": [ep]})
    matrix = route_coverage(case)
    pairs = {pair["bug_class"]: pair for pair in matrix["pairs"]}
    assert pairs["xss"]["harness"]["tested"] is True
    assert pairs["xss"]["harness"]["request_ids"] == ["REQ-10"]
    assert pairs["xss"]["harness"]["users"] == ["operator"]
    assert pairs["sqli"]["harness"]["tested"] is False
    assert pairs["ssti"]["harness"]["tested"] is False


def test_recorded_evidence_exchange_counts_with_named_account_and_scope_identities():
    ep = _endpoint("EP-1", "GET", "/search", params=["q"], status="reached")
    evidence = [
        {
            "id": "E-1",
            "kind": "request",
            "summary": "quote payload answered",
            "redacted": True,
            "recorded": True,
            "role": "attack",
            "account": "alice",
            "hypothesis_id": "H-1",
            "exchange": {
                "request": {
                    "method": "GET",
                    "url": "http://127.0.0.1:3000/search?q=' OR '1'='1",
                    "headers": {},
                    "body": "",
                },
                "response": {"status": 200, "headers": {}, "body": "ok"},
            },
        }
    ]
    hypotheses = [
        {
            "id": "H-1",
            "title": "SQLi on search",
            "bug_class": "sql injection",
            "target": "GET /search?q=",
            "status": "open",
            "why": "w",
            "impact": "i",
            "test_plan": "p",
            "risk": "read_only",
        }
    ]
    case = _case(
        scope={
            "authorization": "Local lab",
            "allow": ["http://127.0.0.1:3000"],
            "budget": {"max_requests": 20},
            "rules": ["read-only"],
            "identities": [{"name": "alice"}, {"name": "bob"}],
        },
        surface={"endpoints": [ep]},
        evidence=evidence,
        hypotheses=hypotheses,
    )
    matrix = route_coverage(case)
    assert matrix["users"] == ["alice", "bob"]
    pairs = {pair["bug_class"]: pair for pair in matrix["pairs"]}
    assert pairs["sqli"]["harness"]["tested"] is True
    assert pairs["sqli"]["harness"]["request_ids"] == ["E-1"]
    assert pairs["sqli"]["harness"]["users"] == ["alice"]
    assert pairs["sqli"]["agent_says"]["claimed"] is True
    assert pairs["sqli"]["agent_says"]["hypothesis_ids"] == ["H-1"]
    assert pairs["xss"]["harness"]["tested"] is False
    assert matrix["by_user"].get("alice", 0) >= 1
    assert matrix["by_user"].get("bob") == 0


def test_agent_says_is_kept_separate_from_harness_saw():
    ep = _endpoint("EP-1", "GET", "/search", params=["q"], status="tested")
    case = _case(
        surface={"endpoints": [ep]},
        hypotheses=[
            {
                "id": "H-1",
                "title": "XSS claim",
                "bug_class": "xss",
                "target": "GET /search?q=",
                "status": "open",
                "why": "w",
                "impact": "i",
                "test_plan": "p",
                "risk": "read_only",
            }
        ],
        evidence=[
            {
                "id": "E-1",
                "kind": "note",
                "summary": "I think this is reflected.",
                "redacted": True,
                "recorded": False,
            }
        ],
    )
    matrix = route_coverage(case)
    pairs = {pair["bug_class"]: pair for pair in matrix["pairs"]}
    assert pairs["xss"]["agent_says"]["claimed"] is True
    assert pairs["xss"]["harness"]["tested"] is False


def test_auth_bypass_counts_only_with_a_valid_alternate_identity_answer():
    ep = _endpoint("EP-1", "GET", "/admin", auth_required=True, params=[])
    none_ok = _test(
        "REQ-1",
        "http://127.0.0.1:3000/admin",
        200,
        identity="none",
        signals=["auth-bypass"],
    )
    case = _case(surface={"endpoints": [ep | {"tests": [none_ok]}]})
    matrix = route_coverage(case)
    assert matrix["users"] == ["operator", "none"]
    pair = next(p for p in matrix["pairs"] if p["bug_class"] == "auth-bypass")
    assert pair["harness"]["tested"] is True
    assert pair["harness"]["users"] == ["none"]

    refused = _test(
        "REQ-2",
        "http://127.0.0.1:3000/admin",
        401,
        identity="none",
        signals=["auth-bypass"],
    )
    case2 = _case(surface={"endpoints": [ep | {"tests": [refused]}]})
    pair2 = next(p for p in route_coverage(case2)["pairs"] if p["bug_class"] == "auth-bypass")
    assert pair2["harness"]["tested"] is False


def test_post_route_from_loopback_traffic_joins_ledger_and_counts_state_change(
    tmp_path, http_server
):
    h = Harness(tmp_path)
    h.init(name="Local", track="bounty", mode="pro")
    h.set_field("scope.authorization", "Self-owned local test range")
    h.set_field("scope.allow", json.dumps([f"{http_server.url}/api"]))
    h.set_field("scope.budget", json.dumps({"max_requests": 10}))
    h.set_field("scope.rules", json.dumps(["read-only payloads only"]))
    h.approve("http-write", "Local write test", approved_by="Lab owner")
    out = _http_request(h, method="POST", url="/api/orders", body='{"item": 1}')
    assert out.startswith("HTTP 201")
    endpoints = h.surface_summary()["endpoints"]
    post = [ep for ep in endpoints if ep["method"] == "POST" and ep["path"] == "/api/orders"]
    assert len(post) == 1
    assert post[0]["status"] == "tested"
    matrix = route_coverage(h.case())
    pair = next(
        p for p in matrix["pairs"] if p["route"] == "POST /api/orders" and p["bug_class"] == "csrf"
    )
    assert pair["harness"]["tested"] is True
    assert pair["harness"]["users"] == ["operator"]
    assert pair["harness"]["request_ids"]
    # A 404 write route is tracked as reached, not tested.
    _http_request(h, method="POST", url="/api/missing", body="x")
    missing = [
        ep
        for ep in h.surface_summary()["endpoints"]
        if ep["method"] == "POST" and ep["path"] == "/api/missing"
    ]
    assert len(missing) == 1 and missing[0]["status"] == "reached"
    matrix2 = route_coverage(h.case())
    miss_pair = next(
        p
        for p in matrix2["pairs"]
        if p["route"] == "POST /api/missing" and p["bug_class"] == "csrf"
    )
    assert miss_pair["harness"]["tested"] is False


def test_least_tested_pairs_flow_into_coverage_and_next_outputs(tmp_path):
    ep = _endpoint("EP-1", "GET", "/search", params=["q"])
    case = _case(surface={"endpoints": [ep]})
    report = coverage_report(case)
    assert "route_coverage" in report
    rc = report["route_coverage"]
    assert rc["untested"] == rc["pairs_total"] > 0
    assert rc["least_tested"]
    first = rc["least_tested"][0]
    assert first["route"] == "GET /search"
    assert first["bug_class"] in {"xss", "sqli", "ssti"}
    assert rc["next_hint"].startswith("Coverage next:")

    h = Harness(tmp_path)
    h.init(name="Local", track="bounty", mode="pro")
    h.set_field("scope.authorization", "Local lab")
    h.set_field("scope.allow", ["http://127.0.0.1:3000"])
    h.set_field("scope.budget", {"max_requests": 10})
    h.set_field("scope.rules", ["read-only"])
    h.record_surface(
        discovered=[
            {
                "method": "GET",
                "path": "/search",
                "url": "http://127.0.0.1:3000/search",
                "template": False,
                "params": ["q"],
            }
        ],
        source="openapi:/openapi.json",
    )
    text = h.next_text()
    assert "Coverage next:" in text
    assert "GET /search" in text
    summary = h.surface_summary()
    assert summary["route_coverage"]["least_tested"]


def test_coverage_handles_old_sparse_case_without_crashing():
    old = {"id": "old", "hypotheses": ["junk"], "evidence": ["junk"], "surface": "junk"}
    matrix = route_coverage(old)
    assert matrix["pairs_total"] == 0
    assert matrix["least_tested"] == []
    assert matrix["users"] == ["operator", "none"]


def test_public_class_ids_are_fixed():
    assert len(coverage.CLASS_IDS) >= 8
    assert set(coverage.CLASS_LABELS) == set(coverage.CLASS_IDS)
    assert {
        "idor",
        "ssrf",
        "file-path",
        "csrf",
        "graphql",
        "xss",
        "sqli",
        "ssti",
        "auth-bypass",
    } <= set(coverage.CLASS_IDS)
    assert isinstance(applicable_classes(route_facts({"method": "GET", "path": "/health"})), list)
