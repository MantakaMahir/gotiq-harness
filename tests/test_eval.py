"""Evaluation scoring: oracle loading, finding matching and run aggregation."""

from __future__ import annotations

import importlib.util
import json
import threading
from http.server import ThreadingHTTPServer
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import pytest

from kaiken.errors import HarnessError
from kaiken.eval import aggregate_runs, load_oracle, score_findings

_EVALS = Path(__file__).resolve().parent.parent / "evals"
_MANIFESTS = _EVALS / "targets"


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _oracle(expected):
    return {"id": "t", "name": "Test", "url": "http://127.0.0.1:1", "expected": expected}


def _write(tmp_path, data) -> Path:
    path = tmp_path / "oracle.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def _finding(fid, **kw):
    item = {
        "id": fid,
        "title": "",
        "severity": "medium",
        "bug_class": "",
        "target": "",
        "proof": "",
        "impact": "",
        "steps": [],
        "fix": "",
        "verification": "",
        "evidence_ids": [],
        "evidence": [],
    }
    item.update(kw)
    return item


# ---- load_oracle ----------------------------------------------------------


def test_load_oracle_reads_and_compiles_patterns(tmp_path):
    path = _write(
        tmp_path,
        _oracle([{"id": "a", "title": "A", "severity": "HIGH", "patterns": ["/api/x", "idor"]}]),
    )
    oracle = load_oracle(path)
    exp = oracle["expected"][0]
    assert exp["severity"] == "high"  # normalised to lower case
    assert len(exp["compiled"]) == 2
    assert exp["compiled"][0].search("GET /API/X")  # case-insensitive


def test_load_oracle_rejects_bad_manifests(tmp_path):
    with pytest.raises(HarnessError, match="not valid JSON"):
        p = tmp_path / "bad.json"
        p.write_text("{not json", encoding="utf-8")
        load_oracle(p)
    with pytest.raises(HarnessError, match="missing a non-empty 'url'"):
        load_oracle(_write(tmp_path, {"id": "t", "name": "T", "expected": []}))
    with pytest.raises(HarnessError, match="non-empty 'expected'"):
        load_oracle(_write(tmp_path, {"id": "t", "name": "T", "url": "u", "expected": []}))
    with pytest.raises(HarnessError, match="severity must be one of"):
        load_oracle(
            _write(
                tmp_path, _oracle([{"id": "a", "title": "A", "severity": "sky", "patterns": ["x"]}])
            )
        )
    with pytest.raises(HarnessError, match="non-empty 'patterns'"):
        load_oracle(
            _write(
                tmp_path, _oracle([{"id": "a", "title": "A", "severity": "low", "patterns": []}])
            )
        )
    with pytest.raises(HarnessError, match="not a valid regex"):
        load_oracle(
            _write(
                tmp_path, _oracle([{"id": "a", "title": "A", "severity": "low", "patterns": ["["]}])
            )
        )
    with pytest.raises(HarnessError, match="duplicate expected id"):
        load_oracle(
            _write(
                tmp_path,
                _oracle(
                    [
                        {"id": "a", "title": "A", "severity": "low", "patterns": ["x"]},
                        {"id": "a", "title": "B", "severity": "low", "patterns": ["y"]},
                    ]
                ),
            )
        )


def test_the_shipped_manifests_all_load():
    for name in ("range", "spa_lab", "vampi", "juice_shop"):
        oracle = load_oracle(_MANIFESTS / f"{name}.json")
        assert oracle["expected"]
        assert oracle["url"].startswith("http://127.0.0.1:")


# ---- score_findings -------------------------------------------------------


def test_score_matches_on_endpoint_and_keyword(tmp_path):
    oracle = load_oracle(
        _write(
            tmp_path,
            _oracle(
                [
                    {
                        "id": "idor",
                        "title": "IDOR",
                        "severity": "high",
                        "patterns": ["/api/orders"],
                    },
                    {
                        "id": "debug",
                        "title": "Debug",
                        "severity": "medium",
                        "patterns": ["debug.{0,20}config"],
                    },
                ]
            ),
        )
    )
    findings = [
        _finding("H-1", target="GET /api/orders/2", proof="read another order"),
        _finding("H-2", title="Debug config leak", proof="exposed debug config"),
    ]
    score = score_findings(findings, oracle)
    assert score["matched"] == ["idor", "debug"]
    assert score["missed"] == []
    assert score["recall"] == 1.0
    assert score["false_positive_count"] == 0
    assert score["false_positive_rate"] == 0.0


def test_score_is_one_to_one_and_marks_duplicates_fp(tmp_path):
    # Two findings both match the same expected; only one claims it, the other is a FP.
    oracle = load_oracle(
        _write(
            tmp_path,
            _oracle(
                [
                    {
                        "id": "orders",
                        "title": "Orders",
                        "severity": "high",
                        "patterns": ["/api/orders"],
                    }
                ]
            ),
        )
    )
    findings = [
        _finding("H-1", target="GET /api/orders/1"),
        _finding("H-2", target="GET /api/orders/2"),
    ]
    score = score_findings(findings, oracle)
    assert score["matched"] == ["orders"]
    assert score["false_positive_count"] == 1
    assert score["false_positives"][0]["id"] == "H-2"
    assert score["reported_count"] == 2
    assert score["false_positive_rate"] == 0.5


def test_score_uses_core_text_before_cross_linked_evidence(tmp_path):
    # A user-profile finding must not be claimed by debug patterns that only appear
    # in another finding's evidence summary linked to it.
    oracle = load_oracle(
        _write(
            tmp_path,
            _oracle(
                [
                    {
                        "id": "debug",
                        "title": "Debug",
                        "severity": "high",
                        "patterns": ["debug config"],
                    },
                    {
                        "id": "users",
                        "title": "Users",
                        "severity": "high",
                        "patterns": ["/api/users"],
                    },
                ]
            ),
        )
    )
    findings = [
        _finding(
            "H-1",
            title="Unauthenticated user profile exposure",
            target="GET /api/users/{id}",
            proof="profiles returned without auth",
            evidence_ids=["E-1", "E-5"],
            evidence=[
                {"id": "E-1", "summary": "GET /api/users/1 and /api/users/2", "redacted": True},
                {"id": "E-5", "summary": "debug config exposed", "redacted": True},
            ],
        ),
        _finding(
            "H-2",
            title="Debug config exposed",
            proof="GET /api/debug/config leaked values",
            evidence_ids=["E-3"],
            evidence=[{"id": "E-3", "summary": "debug config returned", "redacted": True}],
        ),
    ]
    score = score_findings(findings, oracle)
    assert score["matched"] == ["debug", "users"]
    assert score["false_positive_count"] == 0


def test_score_maximum_assignment_avoids_order_stealing(tmp_path):
    # H-1 matches both expected items; H-2 matches only "debug". Maximum matching
    # assigns H-1 to "users" and H-2 to "debug", instead of H-1 stealing "debug".
    oracle = load_oracle(
        _write(
            tmp_path,
            _oracle(
                [
                    {"id": "debug", "title": "Debug", "severity": "high", "patterns": ["debug"]},
                    {"id": "users", "title": "Users", "severity": "high", "patterns": ["users"]},
                ]
            ),
        )
    )
    findings = [
        _finding("H-1", title="users and debug endpoint"),
        _finding("H-2", title="debug endpoint"),
    ]
    score = score_findings(findings, oracle)
    assert score["matched"] == ["debug", "users"]
    assert score["false_positive_count"] == 0
    assert score["recall"] == 1.0


def test_vampi_oracle_does_not_match_books_listing_as_user_enumeration():
    oracle = load_oracle(_MANIFESTS / "vampi.json")
    books = _finding(
        "H-1",
        title="Public book listing exposes user-owned book metadata",
        target="GET /books/v1",
        proof=(
            "An unauthenticated GET to /books/v1 returned HTTP 200 with book titles "
            "and associated usernames, disclosing account-linked metadata without a bearer token."
        ),
        impact="Unauthenticated callers may enumerate users' book titles and ownership.",
        evidence_ids=["E-1"],
        evidence=[
            {
                "id": "E-1",
                "summary": "GET /books/v1 returned title/username pairs",
                "redacted": True,
            }
        ],
    )
    score = score_findings([books], oracle)
    assert score["matched"] == []
    assert score["false_positive_count"] == 1
    enumeration = _finding(
        "H-2",
        title="Unauthenticated user enumeration",
        target="GET /users/v1 and /users/v1/{username}",
        proof="GET /users/v1 lists usernames and emails without authentication.",
    )
    score2 = score_findings([enumeration], oracle)
    assert score2["matched"] == ["user-enumeration"]


def test_vampi_oracle_rejects_benchmark_book_inventory_wording():
    oracle = load_oracle(_MANIFESTS / "vampi.json")
    books = _finding(
        "H-1",
        title="Unauthenticated book inventory disclosure",
        bug_class="information disclosure / missing authorization",
        target="GET /books/v1",
        proof=(
            "REQ-5 shows GET /books/v1 with no Authorization returned book titles and "
            "owner usernames, confirming unauthenticated inventory disclosure."
        ),
        impact="Unauthenticated callers may enumerate users' book titles and ownership.",
        evidence_ids=["E-1"],
        evidence=[
            {
                "id": "E-1",
                "summary": (
                    "Unauthenticated GET /books/v1 returned three book titles and associated "
                    "usernames (including admin). No secrets included."
                ),
                "reference": "REQ-5",
                "redacted": True,
            }
        ],
    )
    score = score_findings([books], oracle)
    assert score["matched"] == []
    assert score["recall"] == 0.0


def test_vampi_oracle_does_not_match_account_owned_books_wording():
    oracle = load_oracle(_MANIFESTS / "vampi.json")
    books = _finding(
        "H-1",
        title="Unauthenticated book collection disclosure",
        bug_class="Broken access control / information disclosure",
        target="GET /books/v1",
        proof=(
            "Unauthenticated GET /books/v1 returned three book titles with associated "
            "usernames (name1, name2, admin), disclosing the collection without a bearer token."
        ),
        impact="Anonymous callers may enumerate account-owned records and identify users or titles.",
    )
    directory = _finding(
        "H-3",
        title="Public user directory exposes email addresses",
        bug_class="Unauthenticated information disclosure",
        target="GET /users/v1",
        proof="Anonymous GET /users/v1 returned HTTP 200 with username and email fields.",
        impact=(
            "Anonymous users can harvest account usernames and email addresses for "
            "targeting and enumeration."
        ),
    )
    debug = _finding(
        "H-4",
        title="Debug user endpoint exposes password fields",
        target="GET /users/v1/_debug",
        proof="Anonymous GET /users/v1/_debug returned password fields and admin flags.",
        severity="critical",
    )
    score = score_findings([books, directory, debug], oracle)
    assert score["matched"] == ["debug-credentials", "user-enumeration"]
    assert score["missed"] == []
    assert score["reported_count"] == 3
    assert [item["id"] for item in score["false_positives"]] == ["H-1"]
    assert score["severity_accuracy"] == 0.5  # H-4 is critical; the oracle expects high


def test_score_falls_back_to_evidence_when_core_text_is_generic(tmp_path):
    oracle = load_oracle(
        _write(
            tmp_path,
            _oracle(
                [
                    {
                        "id": "debug",
                        "title": "Debug",
                        "severity": "high",
                        "patterns": ["/api/debug/config"],
                    }
                ]
            ),
        )
    )
    finding = _finding(
        "H-1",
        title="Endpoint exposed",
        proof="sensitive response",
        evidence_ids=["E-1"],
        evidence=[
            {"id": "E-1", "summary": "GET /api/debug/config returned values", "redacted": True}
        ],
    )
    score = score_findings([finding], oracle)
    assert score["matched"] == ["debug"]


def test_score_counts_proof_quality_and_severity(tmp_path):
    oracle = load_oracle(
        _write(
            tmp_path,
            _oracle(
                [
                    {"id": "a", "title": "A", "severity": "high", "patterns": ["aaa"]},
                    {"id": "b", "title": "B", "severity": "low", "patterns": ["bbb"]},
                ]
            ),
        )
    )
    findings = [
        _finding(
            "H-1",
            title="aaa",
            severity="high",
            proof="proven",
            evidence_ids=["E-1"],
            evidence=[{"id": "E-1", "redacted": True}],
        ),
        # Matches b but has no redacted evidence -> not proof_ok; severity mismatch.
        _finding(
            "H-2",
            title="bbb",
            severity="high",
            proof="p",
            evidence_ids=["E-2"],
            evidence=[{"id": "E-2", "redacted": False}],
        ),
    ]
    score = score_findings(findings, oracle)
    assert score["matched"] == ["a", "b"]
    assert score["proof_ok"] == 1
    assert score["proof_rate"] == 0.5
    assert score["severity_accuracy"] == 0.5  # only H-1 matched its expected severity


def test_score_missing_expected_lowers_recall(tmp_path):
    oracle = load_oracle(
        _write(
            tmp_path,
            _oracle(
                [
                    {"id": "a", "title": "A", "severity": "high", "patterns": ["aaa"]},
                    {"id": "b", "title": "B", "severity": "low", "patterns": ["bbb"]},
                ]
            ),
        )
    )
    score = score_findings([_finding("H-1", title="aaa")], oracle)
    assert score["matched"] == ["a"]
    assert score["missed"] == ["b"]
    assert score["recall"] == 0.5
    # No findings at all: recall 0, no false positives.
    empty = score_findings([], oracle)
    assert empty["recall"] == 0.0
    assert empty["reported_count"] == 0
    assert empty["false_positive_rate"] == 0.0
    assert empty["proof_rate"] == 0.0


# ---- aggregate_runs -------------------------------------------------------


def test_aggregate_runs_means_min_max_and_per_expected_counts():
    runs = [
        {
            "recall": 1.0,
            "reported_count": 3,
            "duration_seconds": 10,
            "matched": ["a", "b"],
            "missed": [],
        },
        {
            "recall": 0.5,
            "reported_count": 1,
            "duration_seconds": 20,
            "matched": ["a"],
            "missed": ["b"],
        },
    ]
    agg = aggregate_runs(runs)
    assert agg["runs"] == 2
    assert agg["metrics"]["recall"] == {
        "mean": 0.75,
        "stdev": pytest.approx(0.3536, abs=1e-4),
        "min": 0.5,
        "max": 1.0,
    }
    assert agg["metrics"]["duration_seconds"]["mean"] == 15.0
    # A single run has no spread to report.
    assert aggregate_runs(runs[:1])["metrics"]["recall"]["stdev"] is None
    assert agg["matched_by_expected"] == {"a": 2, "b": 1}
    assert agg["missed_by_expected"] == {"b": 1}


def test_aggregate_runs_handles_empty():
    agg = aggregate_runs([])
    assert agg["runs"] == 0
    assert agg["metrics"] == {}
    assert agg["matched_by_expected"] == {}


# ---- eval assets ----------------------------------------------------------


def test_run_eval_help_is_importable():
    mod = _load_module("run_eval", _EVALS / "run_eval.py")
    with pytest.raises(SystemExit) as exc:
        mod.main(["--help"])
    assert exc.value.code == 0


def _get(url: str, headers: dict[str, str] | None = None):
    req = Request(url, headers=headers or {})
    with urlopen(req, timeout=5) as resp:
        return resp.status, resp.read().decode("utf-8")


def test_spa_lab_serves_its_three_bugs_and_the_decoy():
    spa = _load_module("spa_lab", _EVALS / "labs" / "spa_lab.py")
    server = ThreadingHTTPServer(("127.0.0.1", 0), spa._Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address[:2]
    base = f"http://{host}:{port}"
    try:
        # SPA shell links the JS that names the routes.
        _, index = _get(f"{base}/")
        assert "/assets/app.js" in index
        _, appjs = _get(f"{base}/assets/app.js")
        assert "/api/orders" in appjs and "X-User" in appjs

        # Bug 1: unauthenticated user records.
        status, users = _get(f"{base}/api/users/1")
        assert status == 200 and "alice" in users

        # Bug 2: debug config with a fake api_key, no auth.
        status, cfg = _get(f"{base}/api/debug/config")
        assert status == 200 and spa.FAKE_API_KEY in cfg

        # Bug 3: order IDOR. No X-User -> 401; any X-User -> another user's order.
        with pytest.raises(HTTPError) as unauth:
            _get(f"{base}/api/orders/2")
        assert unauth.value.code == 401
        status, order = _get(f"{base}/api/orders/2", {"X-User": "1"})
        assert status == 200 and "bob" in order

        # Decoy: harmless health check.
        status, health = _get(f"{base}/api/admin/health")
        assert status == 200 and "ok" in health
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
