"""Scoring for the Kaiken evaluation harness.

An oracle manifest lists the findings a target is expected to yield. These helpers
load a manifest, score one scan's findings against it, and aggregate many runs. A
finding's own text (title, bug class, target, proof, impact, steps, fix, verification)
is matched first; only if that matches nothing do its linked evidence summaries
count. Each expected item is claimed by at most one finding, and the assignment is a
maximum one-to-one matching so finding order cannot steal a unique match.

Oracles are curated subsets of a target's real issues, not an exhaustive list, so a
high false-positive rate here can mean the oracle is incomplete, not that the finding
is wrong. See docs/EVALUATION.md.
"""

from __future__ import annotations

import json
import re
import statistics
from pathlib import Path
from typing import Any

from kaiken.errors import HarnessError
from kaiken.gates import SEVERITIES

# Numeric per-run metrics that aggregate_runs reduces to mean, stdev, min and max.
NUMERIC_METRICS = (
    "score",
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
    "total_tokens",
    "severity_over",
    "severity_under",
    "cost_usd",
    "cost_per_confirmed_bug",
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
    # A clean-app oracle has no expected findings. It must say so explicitly, so an
    # empty list is never accepted by accident for a vulnerable target.
    if expected == [] and data.get("clean") is True:
        data["clean"] = True
        return data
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


def _finding_core_text(finding: dict[str, Any]) -> str:
    """The finding's own fields (no linked evidence summaries)."""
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
    return "\n".join(p for p in parts if p)


def _finding_evidence_text(finding: dict[str, Any]) -> str:
    """Linked evidence summaries, references and ids."""
    parts: list[str] = []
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


def _finding_text(finding: dict[str, Any]) -> str:
    """Join all finding fields the oracle patterns may match against."""
    parts = [_finding_core_text(finding), _finding_evidence_text(finding)]
    return "\n".join(p for p in parts if p)


def _match_candidates(finding: dict[str, Any], expected: list[dict[str, Any]]) -> list[int]:
    """Expected indices matching this finding; core text wins over linked evidence."""
    core = _finding_core_text(finding)
    candidates = [
        idx
        for idx, exp in enumerate(expected)
        if any(pat.search(core) for pat in exp.get("compiled", []))
    ]
    if candidates:
        return candidates
    evidence = _finding_evidence_text(finding)
    if not evidence:
        return []
    return [
        idx
        for idx, exp in enumerate(expected)
        if any(pat.search(evidence) for pat in exp.get("compiled", []))
    ]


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
    """Score one scan's findings against an oracle with maximum one-to-one matching."""
    expected = [e for e in oracle.get("expected", []) if isinstance(e, dict)]
    expected_total = len(expected)
    reported = [f for f in findings if isinstance(f, dict)]
    candidates = {
        finding_idx: _match_candidates(finding, expected)
        for finding_idx, finding in enumerate(reported)
    }
    # Maximum bipartite matching (augmenting paths): expected index -> finding index.
    assigned: dict[int, int] = {}

    def assign(finding_idx: int, seen: set[int]) -> bool:
        for exp_idx in candidates[finding_idx]:
            if exp_idx in seen:
                continue
            seen.add(exp_idx)
            current = assigned.get(exp_idx)
            if current is None or assign(current, seen):
                assigned[exp_idx] = finding_idx
                return True
        return False

    for finding_idx in range(len(reported)):
        assign(finding_idx, set())

    matched_pairs = sorted(assigned.items())
    matched_eids = [_text(expected[exp_idx].get("id")) for exp_idx, _ in matched_pairs]
    matched_finding_indices = {finding_idx for _, finding_idx in matched_pairs}
    matched_ids = set(matched_eids)
    missed = [_text(e.get("id")) for e in expected if _text(e.get("id")) not in matched_ids]
    false_positives = [
        {
            "id": _text(finding.get("id")),
            "title": _text(finding.get("title")),
            "severity": _text(finding.get("severity")),
        }
        for idx, finding in enumerate(reported)
        if idx not in matched_finding_indices
    ]
    proof_ok = 0
    severity_hits = 0
    severity_errors: list[dict[str, Any]] = []
    for exp_idx, finding_idx in matched_pairs:
        finding = reported[finding_idx]
        if _proof_ok(finding):
            proof_ok += 1
        if (
            _text(finding.get("severity")).lower()
            == _text(expected[exp_idx].get("severity")).lower()
        ):
            severity_hits += 1
        else:
            wanted = _text(expected[exp_idx].get("severity")).lower()
            rated = _text(finding.get("severity")).lower()
            higher = rated in SEVERITIES and SEVERITIES.index(rated) < SEVERITIES.index(wanted)
            severity_errors.append(
                {
                    "id": _text(expected[exp_idx].get("id")),
                    "expected": wanted,
                    "rated": rated,
                    "direction": "over" if higher else "under",
                    "reason": _text(finding.get("severity_reason")),
                }
            )

    matched_count = len(matched_eids)
    reported_count = len(reported)
    # No expected findings means there is nothing to miss: recall is 1.0 by convention.
    recall = (matched_count / expected_total) if expected_total else 1.0
    fp_count = len(false_positives)
    fp_rate = (fp_count / reported_count) if reported_count else 0.0
    precision = (matched_count / reported_count) if reported_count else 1.0
    # One number for comparisons: the F1 of recall and precision. Junk findings lower
    # precision, so they lower the score even when every expected bug was found. A
    # clean app with no findings scores 1.0; any junk finding on it scores 0.0.
    score = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    proof_rate = (proof_ok / matched_count) if matched_count else 0.0
    severity_accuracy = (severity_hits / matched_count) if matched_count else 0.0
    return {
        "score": score,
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
        "severity_errors": severity_errors,
        "severity_over": sum(1 for e in severity_errors if e["direction"] == "over"),
        "severity_under": sum(1 for e in severity_errors if e["direction"] == "under"),
    }


def usage_counts(usage: dict[str, Any] | list[Any] | None) -> dict[str, int]:
    """Sum input, output and total tokens from a provider usage list or a run summary.

    Accepts either the raw usage dict from API responses ({"usage": ...}) or a list of
    those dicts as stored in run.json. Anthropic reports cache reads apart from
    input_tokens, so they are counted as input tokens.
    """
    items = usage.get("usage") if isinstance(usage, dict) else usage
    if not isinstance(items, list):
        return {"input_tokens": 0, "output_tokens": 0, "total_tokens": 0}
    input_tokens = 0
    output_tokens = 0
    total_tokens = 0
    for item in items:
        if not isinstance(item, dict):
            continue
        item_input = 0
        item_output = 0
        for key, value in item.items():
            if not isinstance(value, int) or isinstance(value, bool):
                continue
            if key.endswith("input_tokens") or key == "prompt_tokens":
                item_input += value
            elif key == "output_tokens" or key == "completion_tokens":
                item_output += value
        explicit_total = item.get("total_tokens")
        item_total = (
            explicit_total
            if isinstance(explicit_total, int) and not isinstance(explicit_total, bool)
            else item_input + item_output
        )
        input_tokens += item_input
        output_tokens += item_output
        total_tokens += item_total
    return {
        "input_tokens": input_tokens,
        "output_tokens": output_tokens,
        "total_tokens": total_tokens,
    }


def usage_cost(
    usage: dict[str, Any] | list[Any] | None,
    *,
    input_cost_per_million: float | None = None,
    output_cost_per_million: float | None = None,
) -> float | None:
    """Cost in USD from token counts and per-million-token prices. None if no prices."""
    if input_cost_per_million is None or output_cost_per_million is None:
        return None
    counts = usage_counts(usage)
    return (
        counts["input_tokens"] * input_cost_per_million / 1_000_000
        + counts["output_tokens"] * output_cost_per_million / 1_000_000
    )


def total_tokens(run: dict[str, Any]) -> int | None:
    """Tokens of a whole run from the usage list in run.json. None when not recorded."""
    usage = run.get("usage")
    if not isinstance(usage, list):
        return None
    total = 0
    for item in usage:
        if not isinstance(item, dict):
            continue
        parts = [item.get("total_tokens")]
        if not isinstance(parts[0], int):  # Anthropic reports input and output apart.
            parts = [
                v for k, v in item.items() if k.endswith("input_tokens") or k == "output_tokens"
            ]
        total += sum(v for v in parts if isinstance(v, int) and not isinstance(v, bool))
    return total or None


def _stats(values: list[float]) -> dict[str, float | None]:
    return {
        "mean": sum(values) / len(values),
        # One run says nothing about the spread, so it has no deviation instead of zero.
        "stdev": statistics.stdev(values) if len(values) > 1 else None,
        "min": min(values),
        "max": max(values),
    }


def aggregate_runs(run_scores: list[dict[str, Any]]) -> dict[str, Any]:
    """Aggregate per-run scores: mean/stdev/min/max per numeric metric, and per-expected-id
    matched/missed counts across runs."""
    runs = [r for r in run_scores if isinstance(r, dict)]
    if not runs:
        return {"runs": 0, "metrics": {}, "matched_by_expected": {}, "missed_by_expected": {}}
    metrics: dict[str, dict[str, float | None]] = {}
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
