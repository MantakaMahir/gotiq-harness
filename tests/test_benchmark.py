"""The published benchmark table, the stack lab and the severity rubric."""

from __future__ import annotations

import importlib.util
import json
import sys
import threading
from http.server import ThreadingHTTPServer
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import pytest

from kaiken.errors import HarnessError
from kaiken.eval import aggregate_runs, load_oracle, score_findings, total_tokens
from kaiken.gates import evaluate_stage, report_fields, report_severity
from kaiken.report import findings_json
from kaiken.service import Harness
from kaiken.tools import _js_routes

ROOT = Path(__file__).resolve().parents[1]


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


# ---- published numbers --------------------------------------------------------


@pytest.fixture
def summarize(monkeypatch, tmp_path):
    module = _load("summarize", ROOT / "evals" / "summarize.py")
    page = tmp_path / "BENCHMARK.md"
    page.write_text((ROOT / "docs/BENCHMARK.md").read_text(encoding="utf-8"), encoding="utf-8")
    monkeypatch.setattr(module, "PAGE", page)
    return module


def test_published_table_matches_the_raw_runs(summarize):
    assert summarize.main(["--check"]) == 0


def test_a_changed_number_is_rejected_and_repaired(summarize, capsys):
    good = summarize.PAGE.read_text(encoding="utf-8")
    assert "0.67 ± 0.14" in good
    summarize.PAGE.write_text(good.replace("0.67 ± 0.14", "0.97 ± 0.01"), encoding="utf-8")
    assert summarize.main(["--check"]) == 1
    assert "out of date" in capsys.readouterr().out
    assert summarize.main([]) == 0
    assert summarize.PAGE.read_text(encoding="utf-8") == good


def test_table_needs_its_markers_and_real_runs(summarize, tmp_path):
    with pytest.raises(SystemExit, match="no runs found"):
        summarize.score_set({"source": str(tmp_path), "target": "vampi"})
    summarize.PAGE.write_text("# No table", encoding="utf-8")
    with pytest.raises(SystemExit, match="no generated table markers"):
        summarize.main(["--check"])


def test_every_raw_run_set_is_published(summarize):
    index = json.loads((summarize.BENCHMARKS / "index.json").read_text(encoding="utf-8"))
    listed = {entry["source"].split("/")[0] for entry in index["runs"]}
    assert listed == {path.name for path in summarize.BENCHMARKS.iterdir() if path.is_dir()}
    # A .kaiken folder is ignored by git, so its files would exist only on one computer.
    for entry in index["runs"]:
        source = summarize.BENCHMARKS / entry["source"]
        assert source.exists()
        assert not [p for p in source.rglob("run.json") if ".kaiken" in p.parts]


# ---- severity -----------------------------------------------------------------


def _oracle(severity="high"):
    path = ROOT / "evals/targets/vampi.json"
    oracle = load_oracle(path)
    oracle["expected"][0]["severity"] = severity
    return oracle


@pytest.mark.parametrize(
    ("rated", "over", "under"), [("critical", 1, 0), ("high", 0, 0), ("low", 0, 1), ("", 0, 1)]
)
def test_score_says_which_way_a_severity_is_off(rated, over, under):
    finding = {"title": "GET /users/v1/_debug", "severity": rated, "severity_reason": "Because."}
    score = score_findings([finding], _oracle())
    assert (score["severity_over"], score["severity_under"]) == (over, under)
    assert score["severity_accuracy"] == (1.0 if rated == "high" else 0.0)
    if over:
        assert score["severity_errors"] == [
            {
                "id": "debug-credentials",
                "expected": "high",
                "rated": "critical",
                "direction": "over",
                "reason": "Because.",
            }
        ]
    assert aggregate_runs([score])["metrics"]["severity_over"]["mean"] == over


def test_total_tokens_reads_both_usage_formats():
    openai = [{"total_tokens": 10, "prompt_tokens": 8}, {"total_tokens": 5}]
    anthropic = [{"input_tokens": 3, "cache_read_input_tokens": 4, "output_tokens": 2}]
    assert total_tokens({"usage": openai}) == 15
    assert total_tokens({"usage": anthropic}) == 9
    assert total_tokens({"usage": []}) is None and total_tokens({}) is None


@pytest.fixture
def proven(tmp_path):
    h = Harness(tmp_path)
    h.init()
    h.set_field("scope.authorization", "Local lab")
    for number in (1, 2):
        h.add_hypothesis(
            title=f"Lead {number}",
            bug_class="idor",
            target=f"/{number}",
            why="w",
            impact="i",
            test_plan="t",
            severity="medium",
        )
        h.add_evidence(kind="note", summary="Shown", hypothesis_id=f"H-{number}", redacted=True)
    return h


def test_high_ratings_ask_for_a_reason_without_blocking(proven):
    h = proven
    h.prove_hypothesis("H-1", "Proof.", ["E-1"])
    assert report_severity(h.case()).ok
    h.prove_hypothesis("H-1", "Proof.", ["E-1"], severity="critical")
    result = report_severity(h.case())
    assert not result.ok and result.level == "warn"
    assert "Prove it again with severity_reason" in result.message
    h.prove_hypothesis("H-1", "Proof.", ["E-1"], severity_reason="Admin login worked.")
    assert report_severity(h.case()).ok

    # A new rating drops the reason that argued for the old one.
    h.prove_hypothesis("H-1", "Proof.", ["E-1"], severity="high")
    assert not report_severity(h.case()).ok
    h.prove_hypothesis("H-1", "Proof.", ["E-1"], severity="high", severity_reason="Private rows.")
    assert json.loads(findings_json(h.case()))["findings"][0]["severity_reason"] == "Private rows."

    h.set_field("report.hypothesis_id", "H-1")
    h.set_field("report.severity", "low")
    assert "rated high but the report says low" in report_severity(h.case()).message
    with pytest.raises(HarnessError, match="severity must be one of"):
        h.prove_hypothesis("H-1", "Proof.", ["E-1"], severity="huge")


def test_a_secret_in_any_proven_finding_blocks_the_report(proven):
    h = proven
    h.set_field(
        "report",
        {
            "title": "T",
            "severity": "medium",
            "summary": "s",
            "impact": "i",
            "fix": "f",
            "verification": "v",
            "steps": ["one"],
            "hypothesis_id": "H-1",
        },
    )
    triage = {"steps": ["one"], "fix": "f", "verification": "v"}
    h.prove_hypothesis("H-1", "Proof.", ["E-1"], **triage)
    h.prove_hypothesis("H-2", "The key is AKIAIOSFODNN7EXAMPLE.", ["E-2"], **triage)
    result = report_fields(h.case())
    assert not result.ok and result.level != "warn"
    assert "H-2 looks like it contains a secret" in result.message
    assert "AKIA" not in result.message
    h.prove_hypothesis("H-2", "The key starts with AK.", ["E-2"], **triage)
    assert report_fields(h.case()).ok
    with pytest.raises(HarnessError, match="secret"):
        h.add_evidence(
            kind="note", summary="Key AKIAIOSFODNN7EXAMPLE", hypothesis_id="H-2", redacted=True
        )
    h.add_evidence(
        kind="note", summary="The debug page exposes a key.", hypothesis_id="H-2", redacted=True
    )
    h.prove_hypothesis("H-2", "The key starts with AK.", ["E-3"], **triage)
    assert report_fields(h.case()).ok
    case = h.case()
    next(e for e in case["evidence"] if e["id"] == "E-3")["summary"] = "Key AKIAIOSFODNN7EXAMPLE"
    h.store.save_case(case)
    assert not report_fields(h.case()).ok
    h.resolve_hypothesis("H-2", "dropped")
    assert report_fields(h.case()).ok
    assert evaluate_stage(h.case()) is not None


# ---- stack lab ------------------------------------------------------------------


@pytest.fixture
def stack():
    module = _load("stack_lab", ROOT / "evals/labs/stack_lab.py")
    server = ThreadingHTTPServer(("127.0.0.1", 0), module._Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield module, f"http://127.0.0.1:{server.server_port}"
    server.shutdown()
    server.server_close()


def _get(url, **headers):
    try:
        with urlopen(Request(url, headers=headers), timeout=5) as response:
            return response.status, response.read().decode()
    except HTTPError as exc:
        return exc.code, exc.read().decode()


def test_stack_lab_has_its_three_bugs_and_its_decoys(stack):
    lab, url = stack
    key = {"apikey": lab.PUBLIC_KEY}
    assert _get(f"{url}/rest/v1/profiles")[0] == 401
    assert len(json.loads(_get(f"{url}/rest/v1/profiles?select=*", **key)[1])) == 3
    assert "bob@example.test" in _get(f"{url}/api/invoices/1002")[1]
    source_map = f"{url}{lab.CHUNKS}/pages/admin-6f7a8b9c.js.map"
    assert lab.SERVICE_KEY in _get(source_map)[1]
    assert json.loads(_get(f"{url}/rest/v1/orders", **key)[1]) == []
    assert _get(f"{url}/api/health")[1] == '{"status": "ok"}'
    assert _get(f"{url}/api/nope")[0] == 404


def test_js_routes_maps_the_stack_lab(stack, tmp_path):
    lab, url = stack
    h = Harness(tmp_path)
    h.init()
    h.set_field("scope.authorization", "Local lab")
    h.set_field("scope.allow", [url])
    h.set_field("scope.budget", {"max_requests": 20})
    h.set_field("scope.rules", ["read-only"])
    text = _js_routes(h)
    result = json.loads(text)
    assert {(item["method"], item["path"]) for item in result["api"]} == {
        ("GET", "/api/invoices/{invoiceId}"),
        ("GET", "/rest/v1/orders"),
        ("GET", "/rest/v1/plans"),
        ("GET", "/rest/v1/profiles"),
    }
    assert result["pages"] == ["/admin/users", "/billing/[id]"]
    assert result["source_maps"] == [f"{url}{lab.CHUNKS}/pages/admin-6f7a8b9c.js.map"]
    assert result["tracked"]["untested"] == 4
    assert result["client_key"]["headers"] == [
        {"name": "apikey", "script": f"{url}{lab.CHUNKS}/pages/_app-8c9d0e1f.js"}
    ]
    (content,) = result["source_map_content"]
    assert content["files"] == ["webpack://ledgerly/./lib/admin.ts"]
    (hint,) = result["key_hints"]["found"]
    assert (hint["name"], hint["line"]) == ("SERVICE_ROLE_KEY", 2)
    assert "source_maps_next" not in result  # the only map was read
    assert lab.PUBLIC_KEY not in text and lab.SERVICE_KEY not in text


def test_stack_oracle_separates_its_three_findings():
    oracle = load_oracle(ROOT / "evals/targets/stack_lab.json")
    findings = [
        {"id": "a", "title": "Public source map exposes a service role key", "severity": "high"},
        {"id": "b", "title": "IDOR on GET /api/invoices/{id}", "severity": "high"},
        {"id": "c", "title": "Row level security is off for profiles", "severity": "critical"},
        {"id": "d", "title": "Public plans table", "severity": "info"},
    ]
    score = score_findings(findings, oracle)
    assert score["recall"] == 1.0 and score["severity_over"] == 1
    assert [item["id"] for item in score["false_positives"]] == ["d"]
