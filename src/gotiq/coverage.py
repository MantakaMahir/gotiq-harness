"""Structured coverage report for a case: API surface, leads, evidence and limits.

Pure over the case dict. Used by `coverage.json` artifacts, `gotiq export --format
coverage`, the CLI `gotiq surface` command and the MCP `gotiq_coverage` tool.
"""

from __future__ import annotations

import json
from typing import Any

from gotiq import __version__
from gotiq.gates import report_recorded
from gotiq.store import now_iso
from gotiq.surface import summarize


def _as_dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _as_list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def coverage_report(case: dict[str, Any]) -> dict[str, Any]:
    """Summarize what was tested, skipped, proven and left open."""
    surface = summarize(case)
    if surface.get("dropped"):
        surface["dropped_note"] = f"{surface['dropped']} not recorded (endpoint cap)"
    if surface.get("not_reached"):
        surface["not_reached_note"] = f"{surface['not_reached']} not reached (request budget spent)"
    raw_hyps = _as_list(case.get("hypotheses"))
    hypotheses: list[dict[str, Any]] = []
    counts = {"open": 0, "proven": 0, "not_reproduced": 0, "inconclusive": 0, "dropped": 0}
    for hyp in raw_hyps:
        if not isinstance(hyp, dict):
            continue
        status = str(hyp.get("status") or "open")
        if status not in counts:
            counts[status] = 0
        counts[status] += 1
        hypotheses.append(
            {
                "id": hyp.get("id", ""),
                "title": hyp.get("title", ""),
                "bug_class": hyp.get("bug_class", ""),
                "status": status,
                "severity": hyp.get("severity", ""),
                "evidence_ids": _as_list(hyp.get("evidence_ids")),
                "has_proof": bool(str(hyp.get("proof") or "").strip()),
            }
        )
    raw_evidence = _as_list(case.get("evidence"))
    evidence = [item for item in raw_evidence if isinstance(item, dict)]
    report = _as_dict(case.get("report"))
    usage = _as_dict(case.get("usage"))
    scope = _as_dict(case.get("scope"))
    configured_identities = [
        {"name": str(item.get("name")), "role": str(item.get("role") or "")}
        for item in _as_list(scope.get("identities"))
        if isinstance(item, dict) and item.get("name")
    ]
    used_identities = sorted(
        {
            str(endpoint.get("identity"))
            for endpoint in _as_list(surface.get("endpoints"))
            if isinstance(endpoint, dict) and endpoint.get("identity")
        }
    )
    report_coverage = [item for item in _as_list(report.get("coverage")) if item is not None]
    closed = str(case.get("status", "")) == "closed"
    recorded = report_recorded(case)
    open_hypotheses = counts.get("open", 0) + counts.get("unconfirmed", 0)
    complete = closed or (
        surface["untested"] == 0 and open_hypotheses == 0 and recorded and not closed
    )
    return {
        "version": __version__,
        "generated_at": now_iso(),
        "case_id": str(case.get("id", "")),
        "title": str(case.get("title", "")),
        "status": str(case.get("status", "")),
        "stage": str(case.get("stage", "")),
        "complete": bool(complete),
        "report_recorded": recorded,
        "closed": closed,
        "surface": surface,
        "identities": {
            "configured": configured_identities,
            "used": used_identities,
        },
        "hypotheses": {"counts": counts, "entries": hypotheses},
        "evidence": {
            "total": len(evidence),
            "redacted": sum(1 for item in evidence if item.get("redacted") is True),
        },
        "report_coverage": report_coverage,
        "usage": {
            "http_requests": usage.get("http_requests", 0),
            "turns": usage.get("turns", 0),
        },
    }


def export_coverage(case: dict[str, Any]) -> str:
    """Render the coverage report as formatted JSON."""
    return json.dumps(coverage_report(case), indent=2, ensure_ascii=False) + "\n"
