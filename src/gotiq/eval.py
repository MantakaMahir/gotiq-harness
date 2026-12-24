"""Scoring for the Gotiq evaluation harness.

An oracle manifest lists the findings a target is expected to yield. These helpers
load a manifest, score one scan's findings against it, and aggregate many runs. The
matching is deliberately simple and explicit: a finding matches an expected item when
any of the expected item's regexes matches the finding's combined text, and each
expected item is claimed by at most one finding (greedy, one-to-one).

Oracles are curated subsets of a target's real issues, not an exhaustive list, so a
high false-positive rate here can mean the oracle is incomplete, not that the finding
is wrong. See docs/EVALUATION.md.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from gotiq.errors import HarnessError
from gotiq.gates import SEVERITIES

# Numeric per-run metrics that aggregate_runs reduces to mean/min/max.
NUMERIC_METRICS = (
    "recall",
    "false_positive_rate",
    "proof_rate",
    "severity_accuracy",
    "reported_count",
    "false_positive_count",
    "duration_seconds",
    "requests_used",
    "turns",
    "tool_calls",
)


def _text(value: Any) -> str:
    return value.strip() if isinstance(value, str) else ""


def load_oracle(path: str | Path) -> dict[str, Any]:
    """Load and validate an oracle manifest, compiling its patterns.

    Each expected item gains a ``compiled`` list of case-insensitive ``re.Pattern``.
    Raises HarnessError with a clear message on any malformed field.
    """
    p = Path(path)
    try:
        raw = p.read_text(encoding="utf-8")
    except OSError as exc:
        raise HarnessError(f"could not read oracle manifest {path}: {exc}") from None
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise HarnessError(f"oracle manifest {path} is not valid JSON: {exc}") from None
    if not isinstance(data, dict):
        raise HarnessError(f"oracle manifest {path} must be a JSON object")
    for key in ("id", "name", "url"):
        if not _text(data.get(key)):
            raise HarnessError(f"oracle manifest {path} is missing a non-empty {key!r}")
    expected = data.get("expected")
    if not isinstance(expected, list) or not expected:
        raise HarnessError(f"oracle manifest {path} needs a non-empty 'expected' list")
    seen_ids: set[str] = set()
    for i, item in enumerate(expected):
        label = f"expected[{i}]"
        if not isinstance(item, dict):
            raise HarnessError(f"{path}: {label} must be an object")
        eid = _text(item.get("id"))
        if not eid:
            raise HarnessError(f"{path}: {label} is missing a non-empty 'id'")
        if eid in seen_ids:
            raise HarnessError(f"{path}: duplicate expected id {eid!r}")
        seen_ids.add(eid)
        if not _text(item.get("title")):
            raise HarnessError(f"{path}: expected {eid!r} is missing a non-empty 'title'")
        severity = _text(item.get("severity")).lower()
        if severity not in SEVERITIES:
            raise HarnessError(
                f"{path}: expected {eid!r} severity must be one of {', '.join(SEVERITIES)}"
            )
        item["severity"] = severity
        patterns = item.get("patterns")
        if not isinstance(patterns, list) or not patterns:
            raise HarnessError(f"{path}: expected {eid!r} needs a non-empty 'patterns' list")
        compiled: list[re.Pattern[str]] = []
        for pat in patterns:
            if not isinstance(pat, str) or not pat.strip():
                raise HarnessError(f"{path}: expected {eid!r} has an empty pattern")
            try:
                compiled.append(re.compile(pat, re.IGNORECASE))
            except re.error as exc:
                raise HarnessError(
                    f"{path}: expected {eid!r} pattern {pat!r} is not a valid regex: {exc}"
                ) from None
        item["compiled"] = compiled
    return data


def _finding_text(finding: dict[str, Any]) -> str:
    """Join the finding fields the oracle patterns match against."""
    parts: list[str] = [
        _text(finding.get("title")),
        _text(finding.get("bug_class")),
        _text(finding.get("target")),
        _text(finding.get("proof")),
        _text(finding.get("impact")),
        _text(finding.get("fix")),
        _text(finding.get("verification")),
    ]
    steps = finding.get("steps")
    if isinstance(steps, list):
        parts += [str(s) for s in steps]
    evidence = finding.get("evidence")
    if isinstance(evidence, list):
        for item in evidence:
            if isinstance(item, dict):
                parts += [
                    _text(item.get("summary")),
                    _text(item.get("reference")),
                    _text(item.get("id")),
                ]
    ids = finding.get("evidence_ids")
    if isinstance(ids, list):
        parts += [str(x) for x in ids]
    return "\n".join(p for p in parts if p)


def _proof_ok(finding: dict[str, Any]) -> bool:
    """A matched finding is well-proven: a proof sentence, a linked evidence id, and
    at least one linked evidence item marked redacted."""
    if not _text(finding.get("proof")):
        return False
    ids = finding.get("evidence_ids")
    if not isinstance(ids, list) or not ids:
        return False
    evidence = finding.get("evidence")
    items = evidence if isinstance(evidence, list) else []
    return any(isinstance(e, dict) and e.get("redacted") is True for e in items)


def score_findings(findings: list[dict[str, Any]], oracle: dict[str, Any]) -> dict[str, Any]:
    """Score one scan's findings against an oracle with greedy one-to-one matching."""
    expected = [e for e in oracle.get("expected", []) if isinstance(e, dict)]
    expected_total = len(expected)
    matched_eids: list[str] = []
    matched_findings: list[dict[str, Any]] = []
    taken: set[int] = set()
    false_positives: list[dict[str, Any]] = []
    proof_ok = 0
    severity_hits = 0

    for finding in findings:
        if not isinstance(finding, dict):
            continue
        text = _finding_text(finding)
        hit_index: int | None = None
        for idx, exp in enumerate(expected):
            if idx in taken:
                continue
            if any(pat.search(text) for pat in exp.get("compiled", [])):
                hit_index = idx
                break
        if hit_index is None:
            false_positives.append(
                {
                    "id": _text(finding.get("id")),
                    "title": _text(finding.get("title")),
                    "severity": _text(finding.get("severity")),
                }
            )
            continue
        taken.add(hit_index)
        exp = expected[hit_index]
        matched_eids.append(_text(exp.get("id")))
        matched_findings.append(finding)
        if _proof_ok(finding):
            proof_ok += 1
        if _text(finding.get("severity")).lower() == _text(exp.get("severity")).lower():
            severity_hits += 1

    missed = [_text(e.get("id")) for i, e in enumerate(expected) if i not in taken]
    matched_count = len(matched_eids)
    reported_count = len([f for f in findings if isinstance(f, dict)])
    # No expected findings means there is nothing to miss: recall is 1.0 by convention.
    recall = (matched_count / expected_total) if expected_total else 1.0
    fp_count = len(false_positives)
    fp_rate = (fp_count / reported_count) if reported_count else 0.0
    proof_rate = (proof_ok / matched_count) if matched_count else 0.0
    severity_accuracy = (severity_hits / matched_count) if matched_count else 0.0
    return {
        "expected_total": expected_total,
        "matched": matched_eids,
        "missed": missed,
        "recall": recall,
        "reported_count": reported_count,
        "false_positives": false_positives,
        "false_positive_count": fp_count,
        "false_positive_rate": fp_rate,
        "proof_ok": proof_ok,
        "proof_rate": proof_rate,
        "severity_accuracy": severity_accuracy,
    }


def _stats(values: list[float]) -> dict[str, float]:
    return {"mean": sum(values) / len(values), "min": min(values), "max": max(values)}


def aggregate_runs(run_scores: list[dict[str, Any]]) -> dict[str, Any]:
    """Aggregate per-run scores: mean/min/max per numeric metric, and per-expected-id
    matched/missed counts across runs."""
    runs = [r for r in run_scores if isinstance(r, dict)]
    if not runs:
        return {"runs": 0, "metrics": {}, "matched_by_expected": {}, "missed_by_expected": {}}
    metrics: dict[str, dict[str, float]] = {}
    for name in NUMERIC_METRICS:
        values = [
            float(r[name])
            for r in runs
            if isinstance(r.get(name), (int, float)) and not isinstance(r.get(name), bool)
        ]
        if values:
            metrics[name] = _stats(values)
    matched_by: dict[str, int] = {}
    missed_by: dict[str, int] = {}
    for r in runs:
        for eid in r.get("matched", []) if isinstance(r.get("matched"), list) else []:
            matched_by[str(eid)] = matched_by.get(str(eid), 0) + 1
        for eid in r.get("missed", []) if isinstance(r.get("missed"), list) else []:
            missed_by[str(eid)] = missed_by.get(str(eid), 0) + 1
    return {
        "runs": len(runs),
        "metrics": metrics,
        "matched_by_expected": matched_by,
        "missed_by_expected": missed_by,
    }
