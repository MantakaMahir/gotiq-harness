"""Phase 6.1: honest benchmark pieces (clean app, baseline, modes, cost, score)."""

from __future__ import annotations

import importlib.util
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.request import urlopen

import pytest

from kaiken import eval as eval_module
from kaiken.errors import HarnessError
from kaiken.providers import ModelTurn, Provider, ToolCall

ROOT = Path(__file__).resolve().parents[1]
EVALS = ROOT / "evals"


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _clean_oracle(tmp_path: Path) -> Path:
    path = tmp_path / "clean.json"
    path.write_text(
        json.dumps(
            {
                "id": "clean",
                "name": "Clean app",
                "url": "http://127.0.0.1:18779",
                "clean": True,
                "expected": [],
            }
        ),
        encoding="utf-8",
    )
    return path


def test_clean_oracle_allows_no_expected_items_and_scores_junk_at_zero(tmp_path):
    oracle = eval_module.load_oracle(_clean_oracle(tmp_path))
    perfect = eval_module.score_findings([], oracle)
    assert perfect["expected_total"] == 0
    assert perfect["recall"] == 1.0
    assert perfect["reported_count"] == 0
    assert perfect["score"] == 1.0

    junk = eval_module.score_findings(
        [{"id": "H-1", "title": "Made-up bug", "severity": "high"}], oracle
    )
    assert junk["false_positive_count"] == 1
    assert junk["score"] == 0.0

    not_clean = tmp_path / "not-clean.json"
    not_clean.write_text(
        json.dumps({"id": "x", "name": "X", "url": "http://127.0.0.1:1", "expected": []}),
        encoding="utf-8",
    )
    with pytest.raises(HarnessError, match="non-empty 'expected'"):
        eval_module.load_oracle(not_clean)


def test_score_lowers_with_junk_findings(tmp_path):
    oracle = eval_module.load_oracle(EVALS / "targets" / "range.json")
    expected = [item for item in oracle["expected"]]
    base_findings = [
        {
            "id": f"H-{i}",
            "title": item["title"],
            "severity": item["severity"],
            "proof": "proven",
            "evidence_ids": ["E-1"],
            "evidence": [{"id": "E-1", "redacted": True}],
        }
        for i, item in enumerate(expected, 1)
    ]
    clean = eval_module.score_findings(base_findings, oracle)
    assert clean["score"] == 1.0
    one_junk = eval_module.score_findings(
        [*base_findings, {"id": "H-9", "title": "Unrelated claim", "severity": "low"}], oracle
    )
    two_junk = eval_module.score_findings(
        [
            *base_findings,
            {"id": "H-9", "title": "Unrelated claim", "severity": "low"},
            {"id": "H-10", "title": "Another claim", "severity": "low"},
        ],
        oracle,
    )
    assert one_junk["score"] < clean["score"]
    assert two_junk["score"] < one_junk["score"]


def test_usage_counts_and_cost_helpers():
    openai = {"usage": [{"prompt_tokens": 800, "completion_tokens": 200, "total_tokens": 1000}]}
    counts = eval_module.usage_counts(openai)
    assert counts == {"input_tokens": 800, "output_tokens": 200, "total_tokens": 1000}
    anthropic = {
        "usage": [{"input_tokens": 300, "output_tokens": 100, "cache_read_input_tokens": 50}]
    }
    counts = eval_module.usage_counts(anthropic)
    assert counts["total_tokens"] == 450
    assert counts["input_tokens"] == 350
    assert counts["output_tokens"] == 100
    assert eval_module.usage_counts({})["total_tokens"] == 0
    assert eval_module.usage_cost(openai) is None
    cost = eval_module.usage_cost(openai, input_cost_per_million=3.0, output_cost_per_million=15.0)
    assert cost == pytest.approx(0.0054)


def test_clean_app_lab_has_no_bugs():
    lab = _load_module("clean_lab", EVALS / "labs" / "clean_lab.py")
    server = ThreadingHTTPServer(("127.0.0.1", 0), lab._Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_port}"
    try:
        with urlopen(base + "/", timeout=5) as response:
            html = response.read().decode()
            assert response.status == 200
            assert "html" in response.headers.get("Content-Type", "").lower()
        assert "<title>Clean Notes</title>" in html
        with urlopen(base + "/api/health", timeout=5) as response:
            assert json.loads(response.read().decode()) == {"status": "ok"}
        with urlopen(base + "/robots.txt", timeout=5) as response:
            assert "User-agent" in response.read().decode()
        oracle = eval_module.load_oracle(EVALS / "targets" / "clean_app.json")
        assert oracle.get("clean") is True and oracle["expected"] == []
    finally:
        server.shutdown()
        server.server_close()


def test_run_eval_supports_all_modes_clean_app_and_baseline_flags():
    module = _load_module("run_eval", EVALS / "run_eval.py")
    assert "clean_app" in module.KNOWN_TARGETS
    assert "clean_app" in module.LOCAL_LABS
    parser = module.build_parser()
    args = parser.parse_args(["mcp"] if False else ["--targets", "range", "--all-modes"])
    modes = module._selected_modes(args)
    assert modes == ["quick", "standard", "deep"]
    args_single = parser.parse_args(["--targets", "range", "--scan-mode", "deep"])
    assert module._selected_modes(args_single) == ["deep"]
    args_multi = parser.parse_args(["--targets", "range", "--modes", "quick", "deep"])
    assert module._selected_modes(args_multi) == ["quick", "deep"]
    args_baseline = parser.parse_args(["--targets", "clean_app", "--baseline"])
    assert args_baseline.baseline is True
    assert args_baseline.input_cost_per_million is None


class _ScriptedBaseline(Provider):
    def __init__(self, target_url: str):
        super().__init__("scripted-baseline")
        self.target_url = target_url
        self.turn = 0

    def first_turn(self, *, system, user, tools):
        self.turn = 1
        names = {tool["name"] for tool in tools}
        assert "fetch_url" in names
        return ModelTurn(
            tool_calls=[
                ToolCall(id="call-1", name="fetch_url", arguments={"url": self.target_url + "/"})
            ],
            usage={"prompt_tokens": 100, "completion_tokens": 20, "total_tokens": 120},
        )

    def next_turn(self, *, results, tools):
        assert results and "200" in results[0].output
        self.turn = 2
        finding = {
            "title": "Debug config exposed at /api/x",
            "severity": "high",
            "bug_class": "information disclosure",
            "target": "/api/x",
            "proof": "GET /api/x returned sensitive data.",
            "impact": "Leaks data.",
            "fix": "Remove debug route.",
            "verification": "GET /api/x returns 404.",
        }
        return ModelTurn(
            text=json.dumps([finding]),
            usage={"prompt_tokens": 150, "completion_tokens": 50, "total_tokens": 200},
        )


def test_baseline_runner_uses_plain_model_tools_and_writes_scoreable_files(tmp_path):
    module = _load_module("baseline_eval", EVALS / "baseline.py")

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            return

        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", "5")
            self.end_headers()
            self.wfile.write(b"hello")

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_port}"
    try:
        provider = _ScriptedBaseline(base)
        result = module.run_baseline(
            provider,
            target_url=base,
            out_dir=tmp_path / "baseline",
            max_turns=3,
            max_minutes=1,
            max_requests=5,
        )
    finally:
        server.shutdown()
        server.server_close()
    findings = json.loads((tmp_path / "baseline" / "findings.json").read_text(encoding="utf-8"))
    items = findings["findings"]
    assert len(items) == 1 and items[0]["title"].startswith("Debug config")
    run = json.loads((tmp_path / "baseline" / "run.json").read_text(encoding="utf-8"))
    assert run["requests_used"] == 1
    assert run["turns"] == 2
    assert run["status"] == "done"
    assert result["findings_count"] == 1
    oracle = eval_module.load_oracle(EVALS / "targets" / "range.json")
    score = eval_module.score_findings(items, oracle)
    assert score["matched"] == [] or "debug-config" in score["matched"]


def test_cost_per_confirmed_bug_and_summary_columns(tmp_path):
    module = _load_module("run_eval_cost", EVALS / "run_eval.py")
    parser = module.build_parser()
    args = parser.parse_args(
        [
            "--targets",
            "range",
            "--all-modes",
            "--input-cost-per-million",
            "3.0",
            "--output-cost-per-million",
            "15.0",
        ]
    )
    summary = {"usage": [{"prompt_tokens": 800, "completion_tokens": 200, "total_tokens": 1000}]}
    fields = module._cost_fields(summary, args, matched_count=2)
    assert fields["cost_usd"] == pytest.approx(0.0054)
    assert fields["cost_per_confirmed_bug"] == pytest.approx(0.0027)
    assert module._cost_fields(summary, args, matched_count=0)["cost_per_confirmed_bug"] is None
    no_prices = parser.parse_args(["--targets", "range"])
    assert module._cost_fields(summary, no_prices, 2) == {
        "cost_usd": None,
        "cost_per_confirmed_bug": None,
    }

    run = eval_module.score_findings(
        [{"id": "H-1", "title": "Made up", "severity": "low"}],
        eval_module.load_oracle(EVALS / "targets" / "clean_app.json"),
    )
    run.update(
        {
            "scan_mode": "quick",
            "matched": [],
            "expected_total": 0,
            "reported_count": 1,
            "false_positive_count": 1,
            "false_positive_rate": 1.0,
            "exit_code": 0,
            "status": "done",
            "score": 0.0,
            "cost_usd": 0.01,
            "cost_per_confirmed_bug": None,
        }
    )
    results = {
        "clean_app": {
            "manifest": {"modes": ["quick", "standard", "deep"], "expected": []},
            "runs": [run],
            "aggregate": eval_module.aggregate_runs([run]),
        }
    }
    module.write_summary(tmp_path, results, args)
    page = (tmp_path / "summary.md").read_text(encoding="utf-8")
    assert "Score" in page and "Cost/confirmed bug" in page
    assert "model without Kaiken" not in page
    assert "quick, standard, deep" in page
    saved = json.loads((tmp_path / "summary.json").read_text(encoding="utf-8"))
    assert saved["metadata"]["modes"] == ["quick", "standard", "deep"]
    assert saved["metadata"]["input_cost_per_million"] == 3.0


def test_baseline_fetch_rejects_other_origins():
    baseline = _load_module("baseline_eval_guard", EVALS / "baseline.py")
    output = baseline.fetch_url("http://127.0.0.1:18779", "http://example.com/private")
    assert output.startswith("error: only URLs on the target origin")
    output = baseline.fetch_url("http://127.0.0.1:18779", "https://127.0.0.1:18779/api/health")
    assert output.startswith("error: only URLs on the target origin")


def test_run_eval_accepts_baseline_and_modes_together():
    module = _load_module("run_eval_modes", EVALS / "run_eval.py")
    args = module.build_parser().parse_args(
        ["--targets", "range", "clean_app", "--baseline", "--modes", "quick", "standard"]
    )
    assert args.baseline is True
    assert module._selected_modes(args) == ["quick", "standard"]
    assert module._lab_command("clean_app", "python", 18779)[1].endswith("clean_lab.py")


def _loopback_ok_server():
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            return

        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", "5")
            self.end_headers()
            self.wfile.write(b"hello")

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_port}"


class _BudgetScriptedBaseline(Provider):
    """One fetch, then an empty findings array, recording what it was asked."""

    def __init__(self, target_url: str):
        super().__init__("scripted-budget-baseline")
        self.target_url = target_url

    def first_turn(self, *, system, user, tools):
        return ModelTurn(
            tool_calls=[
                ToolCall(id="call-1", name="fetch_url", arguments={"url": self.target_url + "/"})
            ],
            usage={"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
        )

    def next_turn(self, *, results, tools):
        assert results and "200" in results[0].output
        return ModelTurn(
            text="[]",
            usage={"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
        )


def test_baseline_uses_kaiken_scan_mode_budgets_per_mode(tmp_path, monkeypatch):
    from kaiken import providers as providers_module
    from kaiken.scan import SCAN_MODES

    module = _load_module("run_eval_budgets", EVALS / "run_eval.py")
    parser = module.build_parser()
    args = parser.parse_args(["--targets", "clean_app", "--all-modes", "--baseline", "--runs", "1"])
    assert module._selected_modes(args) == ["quick", "standard", "deep"]
    server, base = _loopback_ok_server()
    oracle = {"id": "clean_app", "name": "Clean", "url": base, "clean": True, "expected": []}
    monkeypatch.setattr(
        providers_module,
        "resolve_provider",
        lambda provider, model: _BudgetScriptedBaseline(base),
    )
    try:
        runs = []
        for mode in module._selected_modes(args):
            runs.append(
                module.run_baseline_one("clean_app", base, oracle, tmp_path / mode, args, mode=mode)
            )
    finally:
        server.shutdown()
        server.server_close()

    recorded = []
    for mode, run in zip(module._selected_modes(args), runs, strict=True):
        turns, requests, minutes = SCAN_MODES[mode]
        assert run["scan_mode"] == mode
        assert run["max_turns"] == turns
        assert run["max_requests"] == requests
        assert run["max_minutes"] == minutes
        assert run["turns"] <= turns and run["requests_used"] <= requests
        baseline_run = json.loads((tmp_path / mode / "run.json").read_text(encoding="utf-8"))
        assert baseline_run["budget"] == {
            "max_turns": turns,
            "max_requests": requests,
            "max_minutes": minutes,
        }
        recorded.append((run["max_turns"], run["max_requests"], run["max_minutes"]))
    assert len(set(recorded)) == 3
    assert recorded == [
        SCAN_MODES["quick"],
        SCAN_MODES["standard"],
        SCAN_MODES["deep"],
    ]

    # Explicit overrides apply to every selected mode.
    overridden = parser.parse_args(
        [
            "--targets",
            "clean_app",
            "--all-modes",
            "--baseline",
            "--max-turns",
            "7",
            "--max-requests",
            "11",
            "--max-minutes",
            "3",
        ]
    )
    assert module._mode_budgets(overridden, "deep") == {
        "max_turns": 7,
        "max_requests": 11,
        "max_minutes": 3,
    }


def test_baseline_run_eval_records_labels_and_budgets_in_summary(tmp_path, monkeypatch):
    from kaiken import providers as providers_module

    module = _load_module("run_eval_summary_budgets", EVALS / "run_eval.py")
    parser = module.build_parser()
    args = parser.parse_args(["--targets", "clean_app", "--all-modes", "--baseline", "--runs", "1"])
    server, base = _loopback_ok_server()
    oracle = {"id": "clean_app", "name": "Clean", "url": base, "clean": True, "expected": []}
    monkeypatch.setattr(
        providers_module,
        "resolve_provider",
        lambda provider, model: _BudgetScriptedBaseline(base),
    )
    try:
        results = {}
        for mode in module._selected_modes(args):
            run = module.run_baseline_one(
                "clean_app", base, oracle, tmp_path / "runs" / mode, args, mode=mode
            )
            results.setdefault("clean_app", {"runs": [], "manifest": {"modes": []}})
            results["clean_app"]["runs"].append(run)
        results["clean_app"]["manifest"]["modes"] = module._selected_modes(args)
        results["clean_app"]["manifest"]["expected"] = []
        results["clean_app"]["aggregate"] = eval_module.aggregate_runs(results["clean_app"]["runs"])
    finally:
        server.shutdown()
        server.server_close()

    module.write_summary(tmp_path, results, args)
    saved = json.loads((tmp_path / "summary.json").read_text(encoding="utf-8"))
    assert saved["metadata"]["runner"] == "baseline-no-kaiken"
    assert saved["metadata"]["modes"] == ["quick", "standard", "deep"]
    assert saved["metadata"]["budgets"] == {
        "quick": {"max_turns": 40, "max_requests": 100, "max_minutes": 15},
        "standard": {"max_turns": 120, "max_requests": 300, "max_minutes": 60},
        "deep": {"max_turns": 300, "max_requests": 800, "max_minutes": 240},
    }
    runs = saved["targets"]["clean_app"]["runs"]
    assert [run["scan_mode"] for run in runs] == ["quick", "standard", "deep"]
    assert [(run["max_turns"], run["max_requests"], run["max_minutes"]) for run in runs] == [
        (40, 100, 15),
        (120, 300, 60),
        (300, 800, 240),
    ]
    page = (tmp_path / "summary.md").read_text(encoding="utf-8")
    assert "quick" in page and "standard" in page and "deep" in page
    assert "turns=40" in page and "requests=100" in page and "minutes=15" in page
    assert "turns=300" in page and "requests=800" in page and "minutes=240" in page


def test_baseline_runner_enforces_turn_and_request_caps(tmp_path):
    baseline = _load_module("baseline_caps", EVALS / "baseline.py")

    class EndlessProvider(Provider):
        def __init__(self, target_url: str):
            super().__init__("endless")
            self.target_url = target_url

        def first_turn(self, *, system, user, tools):
            return self._calls(0)

        def next_turn(self, *, results, tools):
            return self._calls(1)

        def _calls(self, offset: int) -> ModelTurn:
            calls = [
                ToolCall(
                    id=f"call-{offset}-{i}",
                    name="fetch_url",
                    arguments={"url": self.target_url + "/"},
                )
                for i in range(3)
            ]
            return ModelTurn(tool_calls=calls)

    server, base = _loopback_ok_server()
    try:
        turns_result = baseline.run_baseline(
            EndlessProvider(base),
            target_url=base,
            out_dir=tmp_path / "turns",
            max_turns=2,
            max_requests=100,
            max_minutes=5,
            scan_mode="quick",
        )
        requests_result = baseline.run_baseline(
            EndlessProvider(base),
            target_url=base,
            out_dir=tmp_path / "requests",
            max_turns=100,
            max_requests=4,
            max_minutes=5,
            scan_mode="quick",
        )
    finally:
        server.shutdown()
        server.server_close()
    assert turns_result["status"] == "max_turns"
    assert turns_result["turns"] == 2
    assert requests_result["status"] == "max_requests"
    assert requests_result["requests_used"] == 4
    run = json.loads((tmp_path / "turns" / "run.json").read_text(encoding="utf-8"))
    assert run["scan_mode"] == "quick"
    assert run["budget"]["max_turns"] == 2
    assert run["budget"]["max_requests"] == 100


def test_baseline_fetch_refuses_off_origin_redirect_before_following():
    baseline = _load_module("baseline_eval_redirect_guard", EVALS / "baseline.py")
    off_hits: list[str] = []

    class OffOriginHandler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            return

        def do_GET(self):
            off_hits.append(self.path)
            body = b"secret-off-origin"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    off_server = ThreadingHTTPServer(("127.0.0.1", 0), OffOriginHandler)
    threading.Thread(target=off_server.serve_forever, daemon=True).start()
    off_base = f"http://127.0.0.1:{off_server.server_port}"

    class OriginHandler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            return

        def do_GET(self):
            if self.path == "/go":
                self.send_response(302)
                self.send_header("Location", off_base + "/secret")
                self.end_headers()
                return
            if self.path == "/same-origin":
                self.send_response(302)
                self.send_header("Location", "/ok")
                self.end_headers()
                return
            body = b"ok"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    origin_server = ThreadingHTTPServer(("127.0.0.1", 0), OriginHandler)
    threading.Thread(target=origin_server.serve_forever, daemon=True).start()
    origin_base = f"http://127.0.0.1:{origin_server.server_port}"
    try:
        refused = baseline.fetch_url(origin_base, "/go")
        assert refused.startswith("error:") and "redirect" in refused.lower()
        assert off_hits == []
        allowed = baseline.fetch_url(origin_base, "/same-origin")
        assert allowed.startswith("HTTP 200")
        assert "ok" in allowed
    finally:
        origin_server.shutdown()
        origin_server.server_close()
        off_server.shutdown()
        off_server.server_close()
