"""Render a case as a Markdown report a developer can act on."""

from __future__ import annotations

from typing import Any

from gotiq.gates import report_evidence, report_fields, report_hypothesis, report_private


def _text(value: Any) -> str:
    return value.strip() if isinstance(value, str) else ""


def _report_gate_passed(case: dict[str, Any]) -> bool:
    return all(
        check(case).ok
        for check in (report_fields, report_hypothesis, report_evidence, report_private)
    )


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


def render_report(case: dict[str, Any]) -> str:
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

    raw_hyps = case.get("hypotheses")
    hyps: list[Any] = raw_hyps if isinstance(raw_hyps, list) else []
    reported_id = _text(report.get("hypothesis_id"))
    if reported_id:
        lines += ["## Reported hypothesis"]
        for hyp in hyps:
            if not isinstance(hyp, dict) or str(hyp.get("id", "")) != reported_id:
                continue
            lines.append(
                f"- **{hyp.get('id', '?')}** [{hyp.get('status', 'open')}] {hyp.get('title', '')} "
                f"({hyp.get('bug_class', '')})"
            )
            if _text(hyp.get("proof")):
                lines.append(f"  - Proof: {hyp['proof']}")
        lines.append("")

    lines += ["## Scope", ""]
    allow = scope.get("allow") if isinstance(scope.get("allow"), list) else []
    lines.append(f"- In scope: {', '.join(str(x) for x in allow) if allow else 'not recorded'}")
    lines.append(f"- Authorisation: {_text(scope.get('authorization')) or 'not recorded'}")
    lines.append("")

    lines += [
        "---",
        "",
        "Generated by Gotiq. Keep this report private until disclosure is approved.",
        "",
    ]
    return "\n".join(lines)
