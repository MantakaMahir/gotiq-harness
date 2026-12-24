"""Render a case as a Markdown report a developer can act on."""

from __future__ import annotations

import csv
import io
import json
from typing import Any

from gotiq import __version__
from gotiq.errors import HarnessError
from gotiq.gates import SEVERITIES, hypothesis_fingerprint, report_recorded
from gotiq.store import duration_seconds
from gotiq.surface import ledger, summarize


def _text(value: Any) -> str:
    return value.strip() if isinstance(value, str) else ""


def _report_gate_passed(case: dict[str, Any]) -> bool:
    return report_recorded(case)


def _as_dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _evidence(case: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {
        str(item.get("id")): item
        for item in case.get("evidence", [])
        if isinstance(item, dict) and item.get("id")
    }


def _bullets(items: Any, empty: str = "Not recorded.") -> str:
    if not isinstance(items, list) or not items:
        return empty
    out: list[str] = []
    for item in items:
        if isinstance(item, dict):
            out.append("- " + "; ".join(f"{k}: {v}" for k, v in item.items()))
        else:
            out.append("- " + str(item))
    return "\n".join(out)


def _count(value: Any) -> str:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return "not recorded"
    return str(int(value))


def _surface_lines(case: dict[str, Any]) -> list[str]:
    """Compact API coverage section. Empty when no API docs were found."""
    summary = summarize(case)
    if not summary["total"]:
        return []
    lines = [
        "## API surface coverage",
        "",
        (
            "Read-only endpoints found in the target's API docs. Tested means a request "
            "completed, not that the endpoint is safe."
        ),
        "",
        f"- Tested: {summary['tested']}",
        f"- Skipped: {summary['skipped']}",
        f"- Untested: {summary['untested']}",
    ]
    for ep in ledger(case):
        if ep.get("status") == "skipped":
            lines.append(
                f"- Skipped `{ep.get('method')} {ep.get('path')}`: "
                f"{_text(ep.get('skip_reason')) or 'no reason recorded'}"
            )
    return [*lines, ""]


def _closed_without_finding(case: dict[str, Any]) -> bool:
    if str(case.get("status", "")) != "closed":
        return False
    hyps = case.get("hypotheses")
    hyps = hyps if isinstance(hyps, list) else []
    return not any(isinstance(h, dict) and h.get("status") == "proven" for h in hyps)


def _render_closed_report(case: dict[str, Any]) -> str:
    """Honest outcome report for a closed case that proved no finding.

    The proof template would read "Not recorded" in every section, which is
    useless. This records what the run established: how it closed, each
    hypothesis and its resolution, coverage limits, scope and effort spent.
    """
    report = _as_dict(case.get("report"))
    target = _as_dict(case.get("target"))
    scope = _as_dict(case.get("scope"))
    usage = _as_dict(case.get("usage"))
    title = _text(report.get("title")) or _text(case.get("title")) or "Untitled security case"

    lines: list[str] = [
        f"# {title}",
        "",
        (
            "> **Closed with no finding proven.** This is an honest outcome report, "
            "not a vulnerability report and not a clean bill of health. Absence of a "
            "proven finding is not proof that the target is safe."
        ),
        "",
        f"- **Case:** {case.get('id', '')}",
        f"- **Status:** {case.get('status', '')} ({case.get('stage', '')})",
        f"- **Track:** {case.get('track', '')}",
        f"- **Target:** {target.get('name', '')} {target.get('kind', '')}".rstrip(),
    ]
    if target.get("url"):
        lines.append(f"- **URL:** {target['url']}")
    lines.append("")

    lines += ["## Why it closed", "", _text(case.get("close_reason")) or "Not recorded.", ""]

    lines += ["## Hypotheses and resolutions"]
    raw_hyps = case.get("hypotheses")
    hyps: list[Any] = raw_hyps if isinstance(raw_hyps, list) else []
    recorded = False
    for hyp in hyps:
        if not isinstance(hyp, dict):
            continue
        recorded = True
        bug = _text(hyp.get("bug_class"))
        suffix = f" ({bug})" if bug else ""
        lines.append(
            f"- **{hyp.get('id', '?')}** [{hyp.get('status', 'open')}] "
            f"{_text(hyp.get('title'))}{suffix}".rstrip()
        )
        detail = _text(hyp.get("proof")) or _text(hyp.get("note"))
        if detail:
            lines.append(f"  - {detail}")
    if not recorded:
        lines.append("None recorded.")
    lines.append("")

    lines += [
        "## Coverage",
        "",
        (
            "Only the hypotheses above were examined. See the close reason for what "
            "was not checked. This run did not look beyond what is listed here."
        ),
        "",
    ]

    lines += _surface_lines(case)

    lines += ["## Effort and scope", ""]
    lines.append(f"- HTTP requests: {_count(usage.get('http_requests'))}")
    lines.append(f"- Model turns: {_count(usage.get('turns'))}")
    seconds = duration_seconds(_text(usage.get("started_at")), _text(case.get("closed_at")))
    lines.append(f"- Time: {f'{seconds} seconds' if seconds is not None else 'not recorded'}")
    allow = scope.get("allow") if isinstance(scope.get("allow"), list) else []
    lines.append(f"- In scope: {', '.join(str(x) for x in allow) if allow else 'not recorded'}")
    deny = scope.get("deny") if isinstance(scope.get("deny"), list) else []
    if deny:
        lines.append(f"- Out of scope: {', '.join(str(x) for x in deny)}")
    lines.append(f"- Authorisation: {_text(scope.get('authorization')) or 'not recorded'}")
    lines.append("")

    lines += _approval_lines(case)

    lines += [
        "---",
        "",
        "Generated by Gotiq. Keep this report private until disclosure is approved.",
        "",
    ]
    return "\n".join(lines)


APPROVAL_METHODS = {
    "terminal": "confirmed at a terminal",
    "scan-flag": "given by a scan command flag",
    "lab": "recorded by the agent in lab mode, NOT verified by a person",
    "api": "recorded through the Python API",
}


def _approval_lines(case: dict[str, Any]) -> list[str]:
    """List approvals and how each one was given, so a reader can judge them."""
    raw = case.get("approvals")
    approvals = [a for a in raw if isinstance(a, dict)] if isinstance(raw, list) else []
    if not approvals:
        return []
    raw_hyps = case.get("hypotheses")
    hyps = raw_hyps if isinstance(raw_hyps, list) else []
    current = {str(h.get("id")): hypothesis_fingerprint(h) for h in hyps if isinstance(h, dict)}
    lines = ["## Approvals", ""]
    for item in approvals:
        wanted = _text(item.get("scope"))
        how = APPROVAL_METHODS.get(_text(item.get("method")), "method not recorded")
        stale = wanted in current and item.get("hypothesis_fingerprint") != current[wanted]
        lines.append(
            f"- **{wanted}** by {_text(item.get('approved_by')) or 'unknown'} on "
            f"{_text(item.get('created_at')) or 'unknown date'} ({how})"
            + (". No longer valid: the hypothesis changed afterwards" if stale else "")
        )
    return [*lines, ""]


def render_report(case: dict[str, Any]) -> str:
    if _closed_without_finding(case):
        return _render_closed_report(case)
    report = _as_dict(case.get("report"))
    target = _as_dict(case.get("target"))
    scope = _as_dict(case.get("scope"))
    fix = _as_dict(case.get("fix"))
    retest = _as_dict(case.get("retest"))
    evidence = _evidence(case)

    title = _text(report.get("title")) or _text(case.get("title")) or "Untitled security case"
    draft = not _report_gate_passed(case)
    lines: list[str] = [f"# {title}", ""]
    if draft:
        lines += [
            (
                "> **DRAFT: gates not passed.** This is working material, not a proven finding. "
                "Do not share or publish it."
            ),
            "",
        ]
    lines.append(f"- **Case:** {case.get('id', '')}")
    lines.append(f"- **Status:** {case.get('status', '')} ({case.get('stage', '')})")
    lines.append(f"- **Track:** {case.get('track', '')}")
    lines.append(f"- **Severity:** {_text(report.get('severity')) or 'not set'}")
    lines.append(f"- **Target:** {target.get('name', '')} {target.get('kind', '')}".rstrip())
    if target.get("url"):
        lines.append(f"- **URL:** {target['url']}")
    if target.get("revision"):
        lines.append(f"- **Revision:** {target['revision']}")
    lines.append(f"- **Private:** {'yes' if report.get('private', True) is True else 'no'}")
    lines.append("")

    lines += ["## Summary", "", _text(report.get("summary")) or "Not recorded.", ""]

    steps = report.get("steps")
    lines += ["## Steps to reproduce"]
    if isinstance(steps, list) and steps:
        lines += [f"{i}. {step}" for i, step in enumerate(steps, 1)]
    else:
        lines.append("Not recorded.")
    lines.append("")

    lines += ["## Evidence"]
    ids = report.get("evidence_ids") if isinstance(report.get("evidence_ids"), list) else []
    if ids:
        for eid in ids:
            item = evidence.get(str(eid))
            if item is None:
                lines.append(f"- {eid} (missing)")
            else:
                kind = item.get("kind") or item.get("type") or "evidence"
                if item.get("redacted") is not True:
                    lines.append(
                        f"- **{eid}** ({kind}, NOT MARKED REDACTED): summary withheld until redacted."
                    )
                    continue
                lines.append(
                    f"- **{eid}** ({kind}, redacted): {_text(item.get('summary')) or 'no summary'}"
                )
                if item.get("reference"):
                    lines.append(f"  - Reference: {item['reference']}")
    else:
        lines.append("Not linked.")
    lines.append("")

    lines += ["## Impact", "", _text(report.get("impact")) or "Not recorded.", ""]
    if _text(report.get("root_cause")):
        lines += ["## Root cause", "", _text(report.get("root_cause")), ""]
    lines += [
        "## Fix",
        "",
        _text(report.get("fix")) or _text(fix.get("proposal")) or "Not recorded.",
        "",
    ]
    if _text(fix.get("link")):
        lines.append(f"Change: {fix['link']}")
        lines.append("")
    lines += ["## Verification", "", _text(report.get("verification")) or "Not recorded.", ""]

    if retest:
        lines += ["## Retest"]
        lines.append(f"- Outcome: {_text(retest.get('outcome')) or 'not set'}")
        lines.append(f"- Security property: {_text(retest.get('security_property')) or 'not set'}")
        lines.append(f"- Revision tested: {_text(retest.get('revision')) or 'not set'}")
        poc = retest.get("poc_passed")
        prop = retest.get("property_passed")
        lines.append(
            f"- Original proof of concept still works: {poc if isinstance(poc, bool) else 'not set'}"
        )
        lines.append(f"- Security property passed: {prop if isinstance(prop, bool) else 'not set'}")
        if isinstance(retest.get("evidence_ids"), list) and retest["evidence_ids"]:
            lines.append("- Retest evidence: " + ", ".join(str(x) for x in retest["evidence_ids"]))
        if _text(retest.get("notes")):
            lines.append(f"- Notes: {_text(retest['notes'])}")
        lines.append("")

    proven = findings(case)
    reported = [item for item in proven if item["reported"]]
    others = [item for item in proven if not item["reported"]]
    if reported:
        lines += ["## Reported hypothesis"]
        for item in reported:
            lines.append(
                f"- **{item['id']}** [proven] {item['title']} "
                f"({item['bug_class']}) severity {item['severity']}"
            )
            if item["proof"]:
                lines.append(f"  - Proof: {item['proof']}")
            if item["evidence_ids"]:
                lines.append(f"  - Evidence: {', '.join(item['evidence_ids'])}")
        lines.append("")
    if others:
        lines += [
            "## Additional proven findings",
            "",
            "These leads were also proven in this case. Each carries its own severity.",
            "",
        ]
        for item in others:
            lines.append(f"### {item['id']}: {item['title']} ({item['severity']})")
            if item["severity_reason"]:
                lines.append(f"- Severity reason: {item['severity_reason']}")
            if item["bug_class"]:
                lines.append(f"- Bug class: {item['bug_class']}")
            if item["target"]:
                lines.append(f"- Target: {item['target']}")
            if item["impact"]:
                lines.append(f"- Impact: {item['impact']}")
            if item["proof"]:
                lines.append(f"- Proof: {item['proof']}")
            if item["steps"]:
                lines.append("- Steps to reproduce:")
                for i, step in enumerate(item["steps"], 1):
                    lines.append(f"  {i}. {step}")
            if item["fix"]:
                lines.append(f"- Fix: {item['fix']}")
            if item["verification"]:
                lines.append(f"- Verification: {item['verification']}")
            if item["evidence"]:
                lines.append("- Evidence:")
                for ev in item["evidence"]:
                    if ev["redacted"]:
                        lines.append(
                            f"  - **{ev['id']}** ({ev['kind']}, redacted): "
                            f"{ev['summary'] or 'no summary'}"
                        )
                        if ev["reference"]:
                            lines.append(f"    - Reference: {ev['reference']}")
                    else:
                        lines.append(
                            f"  - **{ev['id']}** ({ev['kind']}, NOT MARKED REDACTED): "
                            "summary withheld until redacted."
                        )
            lines.append("")

    coverage = report.get("coverage")
    if isinstance(coverage, list) and any(_text(x) for x in coverage):
        lines += [
            "## Coverage and limits",
            "",
            (
                "What was and was not tested. Absence of a finding below is not a clean bill "
                "of health."
            ),
            "",
        ]
        lines += [f"- {_text(x)}" for x in coverage if _text(x)]
        lines.append("")

    lines += _surface_lines(case)

    lines += ["## Scope", ""]
    allow = scope.get("allow") if isinstance(scope.get("allow"), list) else []
    lines.append(f"- In scope: {', '.join(str(x) for x in allow) if allow else 'not recorded'}")
    lines.append(f"- Authorisation: {_text(scope.get('authorization')) or 'not recorded'}")
    lines.append("")

    lines += _approval_lines(case)

    lines += [
        "---",
        "",
        "Generated by Gotiq. Keep this report private until disclosure is approved.",
        "",
    ]
    return "\n".join(lines)


def findings(case: dict[str, Any]) -> list[dict[str, Any]]:
    """Structured proven findings. Severity comes from the report when it covers the lead."""
    report = _as_dict(case.get("report"))
    reported_id = _text(report.get("hypothesis_id"))
    reported_severity = _text(report.get("severity")).lower()
    by_evidence = _evidence(case)
    raw_hyps = case.get("hypotheses")
    hyps: list[Any] = raw_hyps if isinstance(raw_hyps, list) else []
    items: list[dict[str, Any]] = []
    for hyp in hyps:
        if not isinstance(hyp, dict) or str(hyp.get("status", "")) != "proven":
            continue
        hid = str(hyp.get("id", ""))
        is_reported = bool(reported_id) and hid == reported_id
        if is_reported and reported_severity in SEVERITIES:
            # The reported finding keeps the severity the human set on the report.
            severity = reported_severity
        else:
            # Any other proven finding carries its own severity, info only when unset.
            own = _text(hyp.get("severity")).lower()
            severity = own if own in SEVERITIES else "info"
        raw_ids = hyp.get("evidence_ids")
        ids: list[Any] = raw_ids if isinstance(raw_ids, list) else []
        evidence_items: list[dict[str, Any]] = []
        for eid in ids:
            item = by_evidence.get(str(eid)) or {}
            redacted = item.get("redacted") is True
            evidence_items.append(
                {
                    "id": str(eid),
                    "kind": str(item.get("kind") or item.get("type") or "evidence"),
                    "summary": _text(item.get("summary")) if redacted else "",
                    "reference": _text(item.get("reference")) if redacted else "",
                    "redacted": redacted,
                }
            )
        raw_steps = hyp.get("steps")
        steps = [str(s) for s in raw_steps] if isinstance(raw_steps, list) else []
        items.append(
            {
                "id": hid,
                "title": _text(hyp.get("title")),
                "severity": severity,
                "severity_reason": _text(hyp.get("severity_reason")),
                "status": "proven",
                "reported": is_reported,
                "bug_class": _text(hyp.get("bug_class")),
                "target": _text(hyp.get("target")),
                "why": _text(hyp.get("why")),
                "impact": _text(hyp.get("impact")),
                "proof": _text(hyp.get("proof")),
                "steps": steps,
                "fix": _text(hyp.get("fix")),
                "verification": _text(hyp.get("verification")),
                "evidence_ids": [str(x) for x in ids],
                "evidence": evidence_items,
            }
        )
    return items


def findings_json(case: dict[str, Any]) -> str:
    report = _as_dict(case.get("report"))
    raw_coverage = report.get("coverage")
    coverage = (
        [_text(x) for x in raw_coverage if _text(x)] if isinstance(raw_coverage, list) else []
    )
    return (
        json.dumps(
            {
                "case_id": case.get("id", ""),
                "title": case.get("title", ""),
                "status": case.get("status", ""),
                "stage": case.get("stage", ""),
                "coverage": coverage,
                "surface": summarize(case),
                "findings": findings(case),
            },
            indent=2,
            ensure_ascii=False,
        )
        + "\n"
    )


def findings_csv(case: dict[str, Any]) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(
        [
            "id",
            "title",
            "severity",
            "status",
            "bug_class",
            "target",
            "impact",
            "proof",
            "evidence_ids",
            "reported",
        ]
    )
    for item in findings(case):
        writer.writerow(
            [
                item["id"],
                item["title"],
                item["severity"],
                item["status"],
                item["bug_class"],
                item["target"],
                item["impact"],
                item["proof"],
                ";".join(item["evidence_ids"]),
                "true" if item["reported"] else "false",
            ]
        )
    return buffer.getvalue()


def sarif_report(case: dict[str, Any]) -> str:
    """SARIF 2.1.0 for proven findings, suitable for code scanning ingestion."""
    items = findings(case)
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    level_map = {
        "critical": "error",
        "high": "error",
        "medium": "warning",
        "low": "note",
        "info": "note",
    }
    for item in items:
        rule_id = item["bug_class"] or "security-finding"
        if rule_id not in rules:
            rules[rule_id] = {
                "id": rule_id,
                "name": rule_id,
                "shortDescription": {"text": rule_id},
            }
        message = item["title"] or "Proven security finding"
        if item["proof"]:
            message += f": {item['proof']}"
        location: dict[str, Any] = {
            "logicalLocations": [{"fullyQualifiedName": item["target"] or "target"}]
        }
        results.append(
            {
                "ruleId": rule_id,
                "level": level_map.get(item["severity"], "note"),
                "message": {"text": message},
                "locations": [location],
                "properties": {
                    "case_id": case.get("id", ""),
                    "hypothesis_id": item["id"],
                    "severity": item["severity"],
                    "reported": item["reported"],
                    "evidence_ids": item["evidence_ids"],
                },
            }
        )
    payload = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Gotiq",
                        "version": __version__,
                        "informationUri": "https://github.com/MantakaMahir/gotiq-harness",
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"


def export_content(case: dict[str, Any], fmt: str = "md") -> str:
    clean = (fmt or "md").strip().lower()
    if clean in ("md", "markdown"):
        return render_report(case)
    if clean == "json":
        return findings_json(case)
    if clean == "sarif":
        return sarif_report(case)
    if clean == "csv":
        return findings_csv(case)
    if clean == "coverage":
        from gotiq.coverage import export_coverage

        return export_coverage(case)
    raise HarnessError(f"unknown export format {fmt!r}. Use md, json, sarif, csv or coverage.")
