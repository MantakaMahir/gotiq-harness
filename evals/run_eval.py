#!/usr/bin/env python3
"""Run the Gotiq evaluation harness against one or more targets and score the findings.

Stdlib only (plus gotiq, which must be importable). For the local process labs
(``range``, ``spa_lab`` and ``stack_lab``) the runner starts the server on loopback, waits for it, runs
the scans and stops it again, even on failure. For the Docker labs (``vampi``,
``juice_shop``) it assumes the container is already up (see evals/labs/public_labs.sh)
and fails with a clear message if the URL is unreachable.

Example:
  python evals/run_eval.py --targets all --runs 3 \\
    --provider openai-compatible --model gpt-6-luna --out evals/results/demo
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

# Ensure gotiq is importable when run straight from a checkout.
sys.path.insert(0, str(_HERE.parent / "src"))

from gotiq import __version__  # noqa: E402
from gotiq.eval import aggregate_runs, load_oracle, score_findings, total_tokens  # noqa: E402

KNOWN_TARGETS = ("range", "spa_lab", "stack_lab", "vampi", "juice_shop")
# Targets the runner starts itself; the others must already be running.
LOCAL_LABS = frozenset({"range", "spa_lab", "stack_lab"})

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
        return [python, "-m", "gotiq.range", "--port", str(port)]
    if target in ("spa_lab", "stack_lab"):
        return [python, str(_LABS_DIR / f"{target}.py"), "--port", str(port)]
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
    runs = workspace / ".gotiq" / "runs"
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


def run_one(
    target: str,
    url: str,
    oracle: dict[str, Any],
    workspace: Path,
    args: argparse.Namespace,
) -> dict[str, Any]:
    """Run one scan into its own workspace and score it against the oracle."""
    workspace.mkdir(parents=True, exist_ok=True)
    prompt = args.instruction or DEFAULT_PROMPT
    cmd = [
        args.python,
        "-m",
        "gotiq",
        "scan",
        "--path",
        str(workspace),
        "--target",
        url,
        "--authorized-by",
        "Gotiq eval harness",
        "--authorization",
        "Local eval lab only; read-only.",
        "--rules",
        "Read-only only. No writes or deletes. Local lab only.",
        "--mode",
        args.scan_mode,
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
    score.update(
        {
            "target": target,
            "exit_code": completed.returncode,
            "error": error,
            "coverage_count": len(coverage),
            "duration_seconds": run_summary.get("duration_seconds"),
            "requests_used": run_summary.get("requests_used"),
            "turns": run_summary.get("turns"),
            "tool_calls": run_summary.get("tool_calls"),
            "total_tokens": total_tokens(run_summary),
            "status": run_summary.get("status", ""),
            "stop_reason": run_summary.get("stop_reason", ""),
            "wall_seconds": round(wall, 1),
            "workspace": str(workspace),
        }
    )
    return score


def _run_target(target: str, args: argparse.Namespace, out: Path) -> dict[str, Any]:
    manifest_path = _TARGETS_DIR / f"{target}.json"
    oracle = load_oracle(manifest_path)
    url = str(oracle["url"])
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
        for n in range(1, args.runs + 1):
            ws = out / "runs" / f"{target}-r{n}"
            print(f"[eval] {target} run {n}/{args.runs} -> {ws}")
            runs.append(run_one(target, url, oracle, ws, args))
    finally:
        if lab is not None:
            stop_lab(lab)
    return {
        "manifest": {
            "id": oracle.get("id"),
            "name": oracle.get("name"),
            "url": url,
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
    metadata = {
        "tool": "gotiq",
        "version": __version__,
        "model": args.model,
        "provider": args.provider,
        "scan_mode": args.scan_mode,
        "runs_per_target": args.runs,
        "fail_on": args.fail_on,
        "timestamp": datetime.now(UTC).isoformat(),
    }
    (out / "summary.json").write_text(
        json.dumps({"metadata": metadata, "targets": results}, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

    lines = [
        "# Gotiq evaluation summary",
        "",
        f"- Tool: gotiq {__version__}",
        f"- Model: {args.model} (provider {args.provider})",
        f"- Scan mode: {args.scan_mode}, runs per target: {args.runs}",
        f"- Timestamp: {metadata['timestamp']}",
        "",
        (
            "Oracles are curated read-only subsets, not exhaustive. No finding is not a clean "
            "bill of health."
        ),
        "",
        (
            "| Target | Runs | Expected | Recall | Reported | FP rate | Proof rate | "
            "Severity match | Duration (s) | Requests | Turns |"
        ),
        "|---|---|---|---|---|---|---|---|---|---|---|",
    ]
    for target, result in results.items():
        agg = result["aggregate"]
        expected = len(result["manifest"]["expected"])
        lines.append(
            f"| {target} | {agg.get('runs', 0)} | {expected} | "
            f"{_metric_mean(agg, 'recall', '.2f')} | "
            f"{_metric_mean(agg, 'reported_count', '.1f')} | "
            f"{_metric_mean(agg, 'false_positive_rate', '.2f')} | "
            f"{_metric_mean(agg, 'proof_rate', '.2f')} | "
            f"{_metric_mean(agg, 'severity_accuracy', '.2f')} | "
            f"{_metric_mean(agg, 'duration_seconds', '.0f')} | "
            f"{_metric_mean(agg, 'requests_used', '.1f')} | "
            f"{_metric_mean(agg, 'turns', '.1f')} |"
        )
    lines.append("")
    for target, result in results.items():
        lines.append(f"## {target}")
        lines.append("")
        for i, run in enumerate(result["runs"], 1):
            note = f" error: {run['error']}" if run.get("error") else ""
            lines.append(
                f"- run {i}: matched {len(run['matched'])}/{run['expected_total']} "
                f"(missed {', '.join(run['missed']) or 'none'}); "
                f"reported {run['reported_count']}, false positives {run['false_positive_count']}; "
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
    parser = argparse.ArgumentParser(description="Run and score Gotiq evaluations.")
    parser.add_argument(
        "--targets",
        nargs="+",
        default=["all"],
        help="target ids to run, or 'all' (" + ", ".join(KNOWN_TARGETS) + ")",
    )
    parser.add_argument("--runs", type=int, default=1, help="runs per target (default 1)")
    parser.add_argument("--provider", default="openai-compatible", help="gotiq provider alias")
    parser.add_argument("--model", default="gpt-6-luna", help="model name")
    parser.add_argument("--out", default="evals/results/latest", help="output directory")
    parser.add_argument("--scan-mode", default="standard", choices=["quick", "standard", "deep"])
    parser.add_argument("--max-requests", type=int, default=None)
    parser.add_argument("--max-minutes", type=int, default=None)
    parser.add_argument("--python", default=sys.executable, help="python to run gotiq with")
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
            f"  {target}: recall mean {_metric_mean(agg, 'recall', '.2f')}, "
            f"reported mean {_metric_mean(agg, 'reported_count', '.1f')}, "
            f"FP rate mean {_metric_mean(agg, 'false_positive_rate', '.2f')} "
            f"over {agg.get('runs', 0)} run(s)"
        )
    print(f"[eval] wrote {out / 'summary.json'} and {out / 'summary.md'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
