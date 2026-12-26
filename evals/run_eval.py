#!/usr/bin/env python3
"""Run the Kaiken evaluation harness against one or more targets and score the findings.

Stdlib only (plus kaiken, which must be importable). For the local process labs
(``range``, ``spa_lab``, ``stack_lab`` and ``clean_app``) the runner starts the server
on loopback, waits for it, runs the scans and stops it again, even on failure. For the
Docker labs (``vampi``, ``juice_shop``) it assumes the container is already up (see
evals/labs/public_labs.sh) and fails with a clear message if the URL is unreachable.

Examples:
  python evals/run_eval.py --targets all --runs 3 \\
    --provider openai-compatible --model gpt-6-luna --out evals/results/demo
  python evals/run_eval.py --targets range --all-modes --runs 3
  python evals/run_eval.py --targets range clean_app --baseline
  python evals/run_eval.py --targets clean_app --baseline --runs 1

The clean app has no bugs; any finding reported on it is junk and lowers the score.
``--baseline`` runs the same model and provider with one plain read-only fetch tool
and no Kaiken, using the same per-mode budget as Kaiken's SCAN_MODES (turns, requests,
minutes), so the same scorer can compare it with Kaiken on the same target.
``--max-turns``, ``--max-requests`` and ``--max-minutes`` override the caps for every
selected mode in both runners. Passing ``--input-cost-per-million`` and
``--output-cost-per-million`` adds a cost estimate and cost per confirmed (matched)
bug to each run and summary.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

_HERE = Path(__file__).resolve().parent
_TARGETS_DIR = _HERE / "targets"
_LABS_DIR = _HERE / "labs"

# Ensure kaiken and the eval helpers are importable when run straight from a checkout.
sys.path.insert(0, str(_HERE.parent / "src"))
sys.path.insert(0, str(_HERE))

from kaiken import __version__  # noqa: E402
from kaiken.eval import (  # noqa: E402
    aggregate_runs,
    load_oracle,
    score_findings,
    total_tokens,
    usage_cost,
)
from kaiken.scan import SCAN_MODES  # noqa: E402

KNOWN_TARGETS = ("range", "spa_lab", "stack_lab", "clean_app", "vampi", "juice_shop")
# Targets the runner starts itself; the others must already be running.
LOCAL_LABS = frozenset({"range", "spa_lab", "stack_lab", "clean_app"})
MODES = ("quick", "standard", "deep")

DEFAULT_PROMPT = (
    "Find every read-only information disclosure and access-control issue on this target. "
    "Enumerate the endpoints, reading any linked API docs or JavaScript. For each distinct "
    "issue, add a hypothesis, prove it with a real request and redacted evidence, and give it "
    "its own severity, steps, fix and verification. Do not perform or report write or "
    "business-logic changes. Fill report.coverage with what you tested and what you skipped, "
    "and note that no finding in an area is not a clean bill of health. Stay strictly "
    "read-only and in scope."
)


def _lab_command(target: str, python: str, port: int) -> list[str]:
    if target == "range":
        return [python, "-m", "kaiken.range", "--port", str(port)]
    if target in ("spa_lab", "stack_lab", "clean_app"):
        script = "clean_lab.py" if target == "clean_app" else f"{target}.py"
        return [python, str(_LABS_DIR / script), "--port", str(port)]
    raise ValueError(f"{target} is not a local lab")


def _port_from_url(url: str) -> int:
    from urllib.parse import urlsplit

    port = urlsplit(url).port
    if port is None:
        return 443 if url.startswith("https") else 80
    return port


def wait_http(url: str, timeout: float = 30.0) -> bool:
    """Poll until the URL answers at all (any HTTP status counts as up)."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            urllib.request.urlopen(url, timeout=3)
            return True
        except urllib.error.HTTPError:
            return True
        except (urllib.error.URLError, OSError):
            time.sleep(0.5)
    return False


def start_lab(target: str, python: str, url: str) -> subprocess.Popen[bytes]:
    port = _port_from_url(url)
    proc = subprocess.Popen(
        _lab_command(target, python, port),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    if not wait_http(url, timeout=30):
        proc.terminate()
        raise RuntimeError(f"local lab {target} did not become ready at {url}")
    return proc


def stop_lab(proc: subprocess.Popen[bytes]) -> None:
    proc.terminate()
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)


def _find_artifacts(workspace: Path) -> tuple[Path | None, Path | None]:
    runs = workspace / ".kaiken" / "runs"
    if not runs.is_dir():
        return None, None
    run_dirs = sorted(p for p in runs.iterdir() if p.is_dir())
    if not run_dirs:
        return None, None
    run_dir = run_dirs[-1]
    findings = run_dir / "artifacts" / "findings.json"
    run_json = run_dir / "run.json"
    return (findings if findings.is_file() else None, run_json if run_json.is_file() else None)


def _read_json(path: Path | None) -> dict[str, Any]:
    if path is None:
        return {}
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}


def _selected_modes(args: argparse.Namespace) -> list[str]:
    """The scan modes requested: --all-modes, --modes or the single --scan-mode."""
    if getattr(args, "all_modes", False):
        return list(MODES)
    modes = getattr(args, "modes", None)
    if modes:
        return list(modes)
    return [args.scan_mode]


def _mode_budgets(args: argparse.Namespace, mode: str) -> dict[str, int]:
    """The effective caps for one scan mode: SCAN_MODES unless explicitly overridden."""
    turns, requests, minutes = SCAN_MODES[mode]
    return {
        "max_turns": args.max_turns if getattr(args, "max_turns", None) is not None else turns,
        "max_requests": (
            args.max_requests if getattr(args, "max_requests", None) is not None else requests
        ),
        "max_minutes": (
            args.max_minutes if getattr(args, "max_minutes", None) is not None else minutes
        ),
    }


def _cost_fields(
    run_summary: dict[str, Any], args: argparse.Namespace, matched_count: int
) -> dict[str, Any]:
    """Usage cost and cost per confirmed (matched) bug from the run summary."""
    cost = usage_cost(
        run_summary.get("usage"),
        input_cost_per_million=getattr(args, "input_cost_per_million", None),
        output_cost_per_million=getattr(args, "output_cost_per_million", None),
    )
    per_bug = None
    if cost is not None and matched_count:
        per_bug = cost / matched_count
    return {"cost_usd": cost, "cost_per_confirmed_bug": per_bug}


def _run_fields(
    score: dict[str, Any],
    *,
    target: str,
    mode: str,
    exit_code: int,
    error: str,
    coverage_count: int,
    run_summary: dict[str, Any],
    wall: float,
    workspace: Path,
    args: argparse.Namespace,
) -> dict[str, Any]:
    budget = run_summary.get("budget") if isinstance(run_summary.get("budget"), dict) else {}
    fields: dict[str, Any] = {
        "target": target,
        "scan_mode": mode,
        "max_turns": budget.get("max_turns"),
        "max_requests": budget.get("max_requests"),
        "max_minutes": budget.get("max_minutes"),
        "budget": dict(budget),
        "exit_code": exit_code,
        "error": error,
        "coverage_count": coverage_count,
        "duration_seconds": run_summary.get("duration_seconds"),
        "requests_used": run_summary.get("requests_used"),
        "turns": run_summary.get("turns"),
        "tool_calls": run_summary.get("tool_calls"),
        "total_tokens": total_tokens(run_summary),
        "status": run_summary.get("status", ""),
        "stop_reason": run_summary.get("stop_reason", ""),
        "parse_error": run_summary.get("parse_error", ""),
        "wall_seconds": round(wall, 1),
        "workspace": str(workspace),
    }
    fields.update(_cost_fields(run_summary, args, len(score.get("matched", []))))
    score.update(fields)
    return score


def run_one(
    target: str,
    url: str,
    oracle: dict[str, Any],
    workspace: Path,
    args: argparse.Namespace,
    mode: str | None = None,
) -> dict[str, Any]:
    """Run one scan into its own workspace and score it against the oracle."""
    workspace.mkdir(parents=True, exist_ok=True)
    scan_mode = mode or args.scan_mode
    prompt = args.instruction or DEFAULT_PROMPT
    cmd = [
        args.python,
        "-m",
        "kaiken",
        "scan",
        "--path",
        str(workspace),
        "--target",
        url,
        "--authorized-by",
        "Kaiken eval harness",
        "--authorization",
        "Local eval lab only; read-only.",
        "--rules",
        "Read-only only. No writes or deletes. Local lab only.",
        "--mode",
        scan_mode,
        "--no-sandbox",
        "--fail-on",
        args.fail_on,
        "--provider",
        args.provider,
        "--model",
        args.model,
        "--instruction",
        prompt,
    ]
    if args.max_turns is not None:
        cmd += ["--max-turns", str(args.max_turns)]
    if args.max_requests is not None:
        cmd += ["--max-requests", str(args.max_requests)]
    if args.max_minutes is not None:
        cmd += ["--max-minutes", str(args.max_minutes)]

    started = time.monotonic()
    completed = subprocess.run(cmd, capture_output=True, text=True, env=os.environ.copy())
    wall = time.monotonic() - started
    (workspace / "scan_stdout.log").write_text(completed.stdout, encoding="utf-8")
    (workspace / "scan_stderr.log").write_text(completed.stderr, encoding="utf-8")

    findings_path, run_json_path = _find_artifacts(workspace)
    error = ""
    findings: list[dict[str, Any]] = []
    coverage: list[Any] = []
    if findings_path is None:
        error = "no findings.json was produced by the scan"
    else:
        data = _read_json(findings_path)
        raw = data.get("findings")
        findings = raw if isinstance(raw, list) else []
        cov = data.get("coverage")
        coverage = cov if isinstance(cov, list) else []

    run_summary = _read_json(run_json_path)
    score = score_findings(findings, oracle)
    return _run_fields(
        score,
        target=target,
        mode=scan_mode,
        exit_code=completed.returncode,
        error=error,
        coverage_count=len(coverage),
        run_summary=run_summary,
        wall=wall,
        workspace=workspace,
        args=args,
    )


def run_baseline_one(
    target: str,
    url: str,
    oracle: dict[str, Any],
    workspace: Path,
    args: argparse.Namespace,
    mode: str | None = None,
) -> dict[str, Any]:
    """Run the same model without Kaiken (plain fetch tool) and score the result."""
    import baseline  # evals/baseline.py, on sys.path through _HERE

    from kaiken.providers import resolve_provider

    workspace.mkdir(parents=True, exist_ok=True)
    scan_mode = mode or args.scan_mode
    budgets = _mode_budgets(args, scan_mode)
    provider = resolve_provider(args.provider, args.model)
    started = time.monotonic()
    result = baseline.run_baseline(
        provider,
        target_url=url,
        out_dir=workspace,
        max_turns=budgets["max_turns"],
        max_minutes=budgets["max_minutes"],
        max_requests=budgets["max_requests"],
        scan_mode=scan_mode,
        instruction=args.instruction or "",
    )
    wall = time.monotonic() - started
    data = _read_json(workspace / "findings.json")
    raw = data.get("findings")
    findings = raw if isinstance(raw, list) else []
    run_summary = _read_json(workspace / "run.json")
    score = score_findings(findings, oracle)
    return _run_fields(
        score,
        target=target,
        mode=scan_mode,
        exit_code=0 if result.get("status") == "done" else 1,
        error=result.get("parse_error", ""),
        coverage_count=0,
        run_summary=run_summary,
        wall=wall,
        workspace=workspace,
        args=args,
    )


def _run_target(target: str, args: argparse.Namespace, out: Path) -> dict[str, Any]:
    manifest_path = _TARGETS_DIR / f"{target}.json"
    oracle = load_oracle(manifest_path)
    url = str(oracle["url"])
    modes = _selected_modes(args)
    runs: list[dict[str, Any]] = []
    lab: subprocess.Popen[bytes] | None = None
    try:
        if target in LOCAL_LABS:
            print(f"[eval] starting local lab {target} ...")
            lab = start_lab(target, args.python, url)
        elif not wait_http(url, timeout=5):
            raise SystemExit(
                f"[eval] target {target} is not reachable at {url}. "
                "Start it first (see evals/labs/public_labs.sh)."
            )
        for mode in modes:
            for n in range(1, args.runs + 1):
                folder = f"{target}-r{n}" if len(modes) == 1 else f"{target}-{mode}-r{n}"
                ws = out / "runs" / folder
                runner = "baseline" if args.baseline else "kaiken"
                print(f"[eval] {target} {mode} run {n}/{args.runs} ({runner}) -> {ws}")
                if args.baseline:
                    runs.append(run_baseline_one(target, url, oracle, ws, args, mode))
                else:
                    runs.append(run_one(target, url, oracle, ws, args, mode))
    finally:
        if lab is not None:
            stop_lab(lab)
    return {
        "manifest": {
            "id": oracle.get("id"),
            "name": oracle.get("name"),
            "url": url,
            "clean": oracle.get("clean") is True,
            "runner": "baseline-no-kaiken" if args.baseline else "kaiken",
            "modes": modes,
            "expected": [
                {"id": e.get("id"), "title": e.get("title"), "severity": e.get("severity")}
                for e in oracle.get("expected", [])
            ],
        },
        "runs": runs,
        "aggregate": aggregate_runs(runs),
    }


def _fmt(value: Any, spec: str = "") -> str:
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return format(value, spec) if spec else str(value)
    return "n/a"


def _metric_mean(agg: dict[str, Any], name: str, spec: str = "") -> str:
    """The mean, with the standard deviation when there is more than one run."""
    metric = agg.get("metrics", {}).get(name)
    if not isinstance(metric, dict):
        return "n/a"
    text = _fmt(metric.get("mean"), spec)
    return text if metric.get("stdev") is None else f"{text} ± {_fmt(metric['stdev'], spec)}"


def write_summary(out: Path, results: dict[str, dict[str, Any]], args: argparse.Namespace) -> None:
    modes = _selected_modes(args)
    metadata = {
        "tool": "kaiken",
        "version": __version__,
        "runner": "baseline-no-kaiken" if args.baseline else "kaiken",
        "model": args.model,
        "provider": args.provider,
        "scan_mode": args.scan_mode,
        "modes": modes,
        "budgets": {mode: _mode_budgets(args, mode) for mode in modes},
        "runs_per_target": args.runs,
        "fail_on": args.fail_on,
        "input_cost_per_million": args.input_cost_per_million,
        "output_cost_per_million": args.output_cost_per_million,
        "timestamp": datetime.now(UTC).isoformat(),
    }
    (out / "summary.json").write_text(
        json.dumps({"metadata": metadata, "targets": results}, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

    runner = "model without Kaiken (baseline)" if args.baseline else "Kaiken"
    budget_text = "; ".join(
        f"{mode}: turns={budget['max_turns']} requests={budget['max_requests']} "
        f"minutes={budget['max_minutes']}"
        for mode in modes
        for budget in (metadata["budgets"][mode],)
    )
    lines = [
        "# Kaiken evaluation summary",
        "",
        f"- Tool: kaiken {__version__}",
        f"- Runner: {runner}",
        f"- Model: {args.model} (provider {args.provider})",
        f"- Modes: {', '.join(modes)}, runs per target: {args.runs}",
        f"- Budgets: {budget_text}",
        f"- Timestamp: {metadata['timestamp']}",
        "",
        (
            "Oracles are curated read-only subsets, not exhaustive. No finding is not a clean "
            "bill of health. The score is the F1 of recall and precision, so junk findings lower "
            "it; a clean app with no findings scores 1.00 and any junk finding on it scores 0.00."
        ),
        "",
        (
            "| Target | Modes | Runs | Expected | Score | Recall | Reported | FP rate | Proof rate "
            "| Severity match | Duration (s) | Requests | Turns | Cost (USD) | Cost/confirmed bug |"
        ),
        "|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|",
    ]
    for target, result in results.items():
        agg = result["aggregate"]
        expected = len(result["manifest"]["expected"])
        lines.append(
            f"| {target} | {', '.join(result['manifest'].get('modes', modes))} | "
            f"{agg.get('runs', 0)} | {expected} | "
            f"{_metric_mean(agg, 'score', '.2f')} | "
            f"{_metric_mean(agg, 'recall', '.2f')} | "
            f"{_metric_mean(agg, 'reported_count', '.1f')} | "
            f"{_metric_mean(agg, 'false_positive_rate', '.2f')} | "
            f"{_metric_mean(agg, 'proof_rate', '.2f')} | "
            f"{_metric_mean(agg, 'severity_accuracy', '.2f')} | "
            f"{_metric_mean(agg, 'duration_seconds', '.0f')} | "
            f"{_metric_mean(agg, 'requests_used', '.1f')} | "
            f"{_metric_mean(agg, 'turns', '.1f')} | "
            f"{_metric_mean(agg, 'cost_usd', '.4f')} | "
            f"{_metric_mean(agg, 'cost_per_confirmed_bug', '.4f')} |"
        )
    lines.append("")
    for target, result in results.items():
        lines.append(f"## {target}")
        lines.append("")
        for i, run in enumerate(result["runs"], 1):
            note = f" error: {run['error']}" if run.get("error") else ""
            budget_note = ""
            if run.get("max_turns") is not None:
                budget_note = (
                    f", budget turns={run.get('max_turns')} "
                    f"requests={run.get('max_requests')} "
                    f"minutes={run.get('max_minutes')}"
                )
            lines.append(
                f"- run {i} ({run.get('scan_mode', 'standard')}{budget_note}): matched "
                f"{len(run['matched'])}/{run['expected_total']} "
                f"(missed {', '.join(run['missed']) or 'none'}); "
                f"score {_fmt(run.get('score'), '.2f')}; "
                f"reported {run['reported_count']}, false positives {run['false_positive_count']}; "
                f"cost {_fmt(run.get('cost_usd'), '.4f')} USD, "
                f"per confirmed bug {_fmt(run.get('cost_per_confirmed_bug'), '.4f')} USD; "
                f"exit {run['exit_code']}, status {run.get('status', '')}{note}"
            )
            for item in run.get("severity_errors", []):
                why = f": {item['reason']}" if item["reason"] else ", no reason given"
                lines.append(
                    f"  - {item['id']} rated {item['rated']}, oracle {item['expected']}{why}"
                )
        lines.append("")
    (out / "summary.md").write_text("\n".join(lines), encoding="utf-8")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Run and score Kaiken evaluations.")
    parser.add_argument(
        "--targets",
        nargs="+",
        default=["all"],
        help="target ids to run, or 'all' (" + ", ".join(KNOWN_TARGETS) + ")",
    )
    parser.add_argument("--runs", type=int, default=1, help="runs per target (default 1)")
    parser.add_argument("--provider", default="openai-compatible", help="kaiken provider alias")
    parser.add_argument("--model", default="gpt-6-luna", help="model name")
    parser.add_argument("--out", default="evals/results/latest", help="output directory")
    parser.add_argument(
        "--scan-mode", default="standard", choices=list(MODES), help="one scan mode (default)"
    )
    parser.add_argument(
        "--modes",
        nargs="+",
        choices=list(MODES),
        default=None,
        help="scan modes to run for every target",
    )
    parser.add_argument(
        "--all-modes",
        action="store_true",
        help="run quick, standard and deep for every target (an honest range of effort)",
    )
    parser.add_argument(
        "--baseline",
        action="store_true",
        help="run the same model with one plain fetch tool and no Kaiken",
    )
    parser.add_argument(
        "--input-cost-per-million",
        type=float,
        default=None,
        help="USD per million input tokens, for cost and cost per confirmed bug",
    )
    parser.add_argument(
        "--output-cost-per-million",
        type=float,
        default=None,
        help="USD per million output tokens, for cost and cost per confirmed bug",
    )
    parser.add_argument(
        "--max-turns", type=int, default=None, help="override the per-mode turn cap"
    )
    parser.add_argument(
        "--max-requests", type=int, default=None, help="override the per-mode request cap"
    )
    parser.add_argument(
        "--max-minutes", type=int, default=None, help="override the per-mode time cap in minutes"
    )
    parser.add_argument("--python", default=sys.executable, help="python to run kaiken with")
    parser.add_argument("--instruction", default="", help="override the scan instruction prompt")
    parser.add_argument(
        "--fail-on", default="high", help="severity that makes a scan exit 2 (default high)"
    )
    return parser


def _resolve_targets(selected: list[str]) -> list[str]:
    if "all" in selected:
        return list(KNOWN_TARGETS)
    unknown = [t for t in selected if t not in KNOWN_TARGETS]
    if unknown:
        raise SystemExit(
            f"unknown target(s): {', '.join(unknown)}. Known: {', '.join(KNOWN_TARGETS)}"
        )
    return selected


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.runs < 1:
        raise SystemExit("--runs must be at least 1")
    targets = _resolve_targets(args.targets)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    results: dict[str, dict[str, Any]] = {}
    for target in targets:
        results[target] = _run_target(target, args, out)

    write_summary(out, results, args)
    print("\n[eval] summary:")
    for target, result in results.items():
        agg = result["aggregate"]
        print(
            f"  {target}: score mean {_metric_mean(agg, 'score', '.2f')}, "
            f"recall mean {_metric_mean(agg, 'recall', '.2f')}, "
            f"reported mean {_metric_mean(agg, 'reported_count', '.1f')}, "
            f"FP rate mean {_metric_mean(agg, 'false_positive_rate', '.2f')} "
            f"over {agg.get('runs', 0)} run(s)"
        )
    print(f"[eval] wrote {out / 'summary.json'} and {out / 'summary.md'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
