"""Render a case as a Markdown report a developer can act on.

Every export format uses the same finding data, the same draft flag and the same
secret masking. Findings are ordered worst first and the report is rated by its
worst finding. Markdown and HTML escape target-derived text so it cannot change
the page.
"""

from __future__ import annotations

import csv
import html
import io
import json
import math
import re
from pathlib import Path
from typing import Any

from kaiken import __version__, chains
from kaiken.errors import HarnessError
from kaiken.fingerprint import finding_fingerprint as _compute_fingerprint
from kaiken.fingerprint import hash_parts as _hash_parts
from kaiken.fingerprint import match_known as _match_known
from kaiken.fingerprint import proof_hash as _proof_hash
from kaiken.gates import (
    SEVERITIES,
    hyp_has_engine_proof,
    hypothesis_fingerprint,
    needs_verification,
    report_recorded,
    retest_verified_fix,
)
from kaiken.redact import MASKED_BY, mask_exchange_snapshot
from kaiken.secretscan import mask_secret_matches
from kaiken.store import duration_seconds, now_iso
from kaiken.surface import ledger, summarize

SCHEMA_VERSION = "1.0"
_SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
_CSV_FORMULA_STARTS = ("=", "+", "-", "@", "\t", "\r")
AGENT_STATEMENT_LABEL = "agent statement, not verified by Kaiken"
RECORDED_AGENT_LABEL = "recorded by Kaiken, conclusion by the agent"
RECORDED_CODE_LABEL = "recorded by Kaiken, conclusion by code"
CWE_PATTERN = re.compile(r"^CWE-[1-9][0-9]{0,5}$")
CVSS_PREFIX = "CVSS:3.1/"
CVSS_ORDER = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")
_CVSS_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_CVSS_AC = {"L": 0.77, "H": 0.44}
_CVSS_PR = {
    "U": {"N": 0.85, "L": 0.62, "H": 0.27},
    "C": {"N": 0.85, "L": 0.68, "H": 0.5},
}
_CVSS_UI = {"N": 0.85, "R": 0.62}
_CVSS_SCOPE = ("U", "C")
_CVSS_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}
_MASKED_PLACEHOLDER_RE = re.compile(
    r"\[(?:masked \d+ chars(?: h=[0-9a-f]{16})?|redacted:[a-z0-9_]+)\]"
)
GITHUB_LOCATION_NOTE = (
    "GitHub code scanning requires a physicalLocation with artifactLocation.uri and "
    "region.startLine. Results with a recorded file and line include one; web findings "
    "without a recorded file and line use logicalLocations only and are not ready for "
    "GitHub ingestion without a physical location."
)


def _text(value: Any) -> str:
    return value.strip() if isinstance(value, str) else ""


def normalize_cwe(value: Any) -> str:
    """Validate a CWE id such as CWE-79. Never invents a mapping."""
    if not isinstance(value, str):
        raise HarnessError("cwe must be a CWE id such as CWE-79.")
    text = value.strip().upper()
    if not CWE_PATTERN.fullmatch(text):
        raise HarnessError(
            "cwe must look like CWE-79: CWE- followed by a positive number without leading zeros."
        )
    return text


def _roundup(value: float) -> float:
    if value <= 0:
        return 0.0
    int_input = round(value * 100000)
    if int_input % 10000 == 0:
        return int_input / 100000.0
    return (math.floor(int_input / 10000) + 1) / 10.0


def _cvss_rating(score: float) -> str:
    if score <= 0:
        return "none"
    if score < 4.0:
        return "low"
    if score < 7.0:
        return "medium"
    if score < 9.0:
        return "high"
    return "critical"


def _cvss_allowed_values(metric: str) -> tuple[str, ...]:
    return {
        "AV": tuple(_CVSS_AV),
        "AC": tuple(_CVSS_AC),
        "PR": ("N", "L", "H"),
        "UI": tuple(_CVSS_UI),
        "S": _CVSS_SCOPE,
        "C": tuple(_CVSS_CIA),
        "I": tuple(_CVSS_CIA),
        "A": tuple(_CVSS_CIA),
    }[metric]


def parse_cvss_vector(value: Any) -> dict[str, Any]:
    """Parse a CVSS v3.1 base vector and compute its score and rating in code."""
    example = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    if not isinstance(value, str):
        raise HarnessError(f"cvss must be a CVSS v3.1 base vector string such as {example}.")
    text = value.strip()
    if not text.startswith(CVSS_PREFIX):
        raise HarnessError("cvss must be a CVSS v3.1 base vector starting with CVSS:3.1/.")
    tokens = text[len(CVSS_PREFIX) :].split("/")
    if not tokens or any(not token for token in tokens):
        raise HarnessError(
            "cvss has an empty metric. Use all base metrics AV, AC, PR, UI, S, C, I, A."
        )
    metrics: dict[str, str] = {}
    for token in tokens:
        if token.count(":") != 1:
            raise HarnessError(f"cvss metric {token!r} must look like AV:N.")
        key, val = token.split(":", 1)
        if key not in CVSS_ORDER:
            raise HarnessError(
                f"cvss has unknown metric {key!r}. Only base metrics AV, AC, PR, UI, S, C, I, A "
                "are accepted."
            )
        if key in metrics:
            raise HarnessError(f"cvss repeats metric {key}.")
        if val not in _cvss_allowed_values(key):
            allowed = ", ".join(_cvss_allowed_values(key))
            raise HarnessError(
                f"cvss metric {key} has invalid value {val!r}. Use one of {allowed}."
            )
        metrics[key] = val
    missing = [key for key in CVSS_ORDER if key not in metrics]
    if missing:
        raise HarnessError("cvss is missing metric(s): " + ", ".join(missing) + ".")

    scope = metrics["S"]
    pr = _CVSS_PR[scope][metrics["PR"]]
    exploitability = (
        8.22 * _CVSS_AV[metrics["AV"]] * _CVSS_AC[metrics["AC"]] * pr * _CVSS_UI[metrics["UI"]]
    )
    conf = _CVSS_CIA[metrics["C"]]
    integ = _CVSS_CIA[metrics["I"]]
    avail = _CVSS_CIA[metrics["A"]]
    iss = 1.0 - (1.0 - conf) * (1.0 - integ) * (1.0 - avail)
    impact = 6.42 * iss if scope == "U" else 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    if impact <= 0:
        score = 0.0
    elif scope == "U":
        score = _roundup(min(impact + exploitability, 10.0))
    else:
        score = _roundup(min(1.08 * (impact + exploitability), 10.0))
    canonical = CVSS_PREFIX + "/".join(f"{key}:{metrics[key]}" for key in CVSS_ORDER)
    return {
        "vector": canonical,
        "score": score,
        "rating": _cvss_rating(score),
        "metrics": metrics,
    }


def normalize_file(value: Any) -> str:
    if not isinstance(value, str):
        raise HarnessError("file must be a path such as src/app.py.")
    text = value.strip()
    if not text:
        raise HarnessError("file must not be empty.")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in text):
        raise HarnessError("file must be one line without control characters.")
    return text


def normalize_line(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise HarnessError("line must be a positive whole number.")
    if value < 1:
        raise HarnessError("line must be a positive whole number.")
    return value


def validate_location(
    root: str | Path, file_value: Any, line_value: Any = None
) -> tuple[str, int | None]:
    """Check that a recorded file exists in the project and a line is inside it."""
    from kaiken.filesafety import resolve_project_file

    file_text = normalize_file(file_value)
    line_no = normalize_line(line_value) if line_value not in (None, "") else None
    path = resolve_project_file(Path(root), file_text, kind="source file")
    root_path = Path(root).resolve()
    rel = path.resolve().relative_to(root_path).as_posix()
    try:
        data = path.read_bytes()
    except OSError as exc:
        raise HarnessError(f"could not read {rel}: {exc}") from None
    if b"\x00" in data[:4096]:
        raise HarnessError(f"refused: {rel} looks like a binary file")
    text = data.decode("utf-8", errors="replace").replace("\r\n", "\n").replace("\r", "\n")
    lines = text.split("\n")
    if lines and lines[-1] == "" and text.endswith("\n"):
        lines = lines[:-1]
    if line_no is not None and line_no > len(lines):
        raise HarnessError(f"line {line_no} is past the end of {rel} ({len(lines)} lines).")
    return rel, line_no


def normalize_finding_field(key: str, value: Any) -> Any:
    if key == "cwe":
        return normalize_cwe(value)
    if key == "cvss":
        return parse_cvss_vector(value)["vector"]
    if key == "file":
        return normalize_file(value)
    if key == "line":
        return normalize_line(value)
    raise HarnessError(f"unknown finding metadata field {key!r}.")


def _optional_cwe(value: Any) -> str:
    try:
        return normalize_cwe(value) if value not in (None, "") else ""
    except HarnessError:
        return ""


def _optional_cvss(value: Any) -> dict[str, Any] | None:
    try:
        return parse_cvss_vector(value) if value not in (None, "") else None
    except HarnessError:
        return None


def _optional_file(value: Any) -> str:
    try:
        return normalize_file(value) if value not in (None, "") else ""
    except HarnessError:
        return ""


def _optional_line(value: Any) -> int | None:
    try:
        return normalize_line(value) if value not in (None, "") else None
    except HarnessError:
        return None


def _report_gate_passed(case: dict[str, Any]) -> bool:
    return report_recorded(case)


def _as_dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _as_list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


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


def _mask(text: str) -> str:
    return mask_secret_matches(text)[0]


_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u202a-\u202e\u2066-\u2069]")


def _clean_text(text: str) -> str:
    """Drop control and bidi characters, and turn tabs into spaces."""
    return _CONTROL_CHARS_RE.sub("", text.replace("\t", " "))


def _md_escape_raw(text: str) -> str:
    held: list[str] = []

    def hold(match: re.Match[str]) -> str:
        held.append(match.group(0))
        return f"\x00{len(held) - 1}\x00"

    text = _MASKED_PLACEHOLDER_RE.sub(hold, text)
    text = text.replace("\\", "\\\\")
    text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    for char in ("`", "*", "[", "]", "|"):
        text = text.replace(char, "\\" + char)
    text = re.sub(r"(?<![A-Za-z0-9])_|_(?![A-Za-z0-9])", r"\\_", text)

    def restore(match: re.Match[str]) -> str:
        marker = held[int(match.group(1))]
        tail = text[match.end() : match.end() + 1]
        if tail in ("(", "[", "\\[", ":"):
            return marker.replace("[", "\\[").replace("]", "\\]")
        return marker

    return re.sub(r"\x00(\d+)\x00", restore, text)


def _md_inline(value: Any) -> str:
    text = _mask(_clean_text("" if value is None else str(value)))
    text = text.replace("\r\n", "\n").replace("\r", "\n").replace("\n", " ")
    return _md_escape_raw(text)


def _md_block(value: Any) -> str:
    text = _mask(_clean_text("" if value is None else str(value)))
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    lines: list[str] = []
    for line in text.split("\n"):
        escaped = _md_escape_raw(line)
        if re.match(
            r"^\s*(?:[-+]\s|#{1,6}\s|\d+[.)]\s|=+\s*$|-+\s*$|`{3,}|~{3,})",
            escaped,
        ):
            escaped = re.sub(r"^(\s*)(.)", r"\1\\\2", escaped, count=1)
        lines.append(escaped)
    return "\n".join(lines)


def _md_continuation(value: Any, indent: str) -> str:
    return _md_block(value).replace("\n", "\n" + indent)


def _md_code(value: Any) -> str:
    text = _mask(_clean_text("" if value is None else str(value)))
    text = text.replace("\n", " ").replace("`", "'").replace("<", "&lt;").replace(">", "&gt;")
    return f"`{text}`"


def _html_text(value: Any) -> str:
    return html.escape(_mask(_clean_text("" if value is None else str(value))), quote=True)


def _severity_of(value: Any) -> str:
    text = value.strip().lower() if isinstance(value, str) else ""
    return text if text in SEVERITIES else ""


def _worst_severity(items: list[dict[str, Any]], fallback: str = "") -> str:
    severities = [str(item.get("severity", "")) for item in items if item.get("severity")]
    severities = [s for s in severities if s in SEVERITIES]
    if not severities:
        return fallback if fallback in SEVERITIES else "not set"
    return max(severities, key=lambda s: _SEVERITY_ORDER.get(s, 0))


def _target_display(case: dict[str, Any]) -> str:
    target = _as_dict(case.get("target"))
    url = _text(target.get("url"))
    name = _text(target.get("name"))
    title = _text(case.get("title"))
    if url:
        return url
    if name and name != title:
        return name
    for entry in _as_list(_as_dict(case.get("scope")).get("allow")):
        text = _text(entry)
        if text:
            return text
    return "not recorded"


def _target_name(case: dict[str, Any]) -> str:
    target = _as_dict(case.get("target"))
    name = _text(target.get("name"))
    url = _text(target.get("url"))
    title = _text(case.get("title"))
    if name and name != title and name != url:
        return name
    return ""


def _report_state(case: dict[str, Any], items: list[dict[str, Any]]) -> str:
    if not _report_gate_passed(case):
        return "draft"
    if items and all(item.get("status") == "fixed" for item in items):
        return "fixed and verified"
    if str(case.get("status", "")) == "closed":
        return "closed"
    return "complete"


def _header_rows(
    case: dict[str, Any], items: list[dict[str, Any]], *, closed_outcome: bool = False
) -> list[tuple[str, str]]:
    target = _as_dict(case.get("target"))
    scope = _as_dict(case.get("scope"))
    report = _as_dict(case.get("report"))
    draft = not _report_gate_passed(case)
    rows: list[tuple[str, str]] = [("Case", str(case.get("id", "")))]
    rows.append(("State", "closed" if closed_outcome else _report_state(case, items)))
    if closed_outcome:
        rows.append(("Status", "closed"))
    rows.append(("Target", _target_display(case)))
    target_name = _target_name(case)
    if target_name:
        rows.append(("Target name", target_name))
    if _text(target.get("revision")):
        rows.append(("Target revision", _text(target.get("revision"))))
    rows.append(("Created", _text(case.get("created_at")) or "not recorded"))
    rows.append(
        (
            "Updated",
            _text(case.get("updated_at")) or _text(case.get("created_at")) or "not recorded",
        )
    )
    rows.append(("Track", str(case.get("track", ""))))
    rows.append(("Severity", _worst_severity(items, _severity_of(report.get("severity")))))
    rows.append(("Authorisation", _text(scope.get("authorization")) or "not recorded"))
    if _text(scope.get("authorized_by")):
        rows.append(("Authorised by", _text(scope.get("authorized_by"))))
    rows.append(("Kaiken version", __version__))
    rows.append(("Schema version", SCHEMA_VERSION))
    rows.append(("Private", "yes" if report.get("private", True) is True else "no"))
    if draft and not closed_outcome:
        rows.append(("Workflow", f"{case.get('status', '')} (stage {case.get('stage', '')})"))
    return rows


def _surface_lines(case: dict[str, Any]) -> list[str]:
    """Compact API coverage section. Empty when no API docs were found."""
    summary = summarize(case)
    if not summary["total"] and not summary.get("dropped"):
        return []
    lines = [
        "## API surface coverage",
        "",
        (
            "Read-only endpoints found in the target's API docs. Tested means a valid 2xx "
            "answer (JSON when the spec expects JSON), not that the endpoint is safe."
        ),
        "",
        f"- Tested: {summary['tested']}",
    ]
    if summary.get("reached", 0):
        lines.append(f"- Reached, not tested: {summary['reached']}")
    if summary.get("not_reached", 0):
        lines.append(f"- Not reached, budget spent: {summary['not_reached']}")
    lines += [
        f"- Skipped: {summary['skipped']}",
        f"- Untested: {summary['untested']}",
    ]
    if summary.get("auto_skipped", 0):
        lines.append(f"- Skipped automatically (state-changing): {summary['auto_skipped']}")
    dropped = summary.get("dropped", 0)
    if dropped:
        lines.append(f"- {dropped} not recorded (the endpoint cap dropped them)")
    for ep in ledger(case):
        method = _md_inline(ep.get("method"))
        path = _md_inline(ep.get("path"))
        if ep.get("status") in ("skipped", "not_reached"):
            reason = _md_inline(_text(ep.get("skip_reason")) or "no reason recorded")
            lines.append(
                f"- {ep.get('status', 'skipped').replace('_', ' ').capitalize()} "
                f"`{method} {path}`: {reason}"
            )
        elif ep.get("status") == "reached":
            lines.append(
                f"- Reached `{method} {path}` "
                f"({_md_inline(ep.get('status_class') or 'unknown')}, not tested)"
            )
    return [*lines, ""]


def _not_tested_items(case: dict[str, Any]) -> list[str]:
    report = _as_dict(case.get("report"))
    raw_coverage = report.get("coverage")
    coverage = (
        [_text(x) for x in raw_coverage if _text(x)] if isinstance(raw_coverage, list) else []
    )
    items: list[str] = []
    for note in coverage:
        items.append(f"Coverage note: {note}")
    summary = summarize(case)
    if summary["total"] or summary.get("dropped"):
        items.append(
            f"API surface ledger: {summary['tested']} tested, {summary['skipped']} skipped, "
            f"{summary['untested']} untested, {summary.get('reached', 0)} reached but not tested."
        )
        dropped = summary.get("dropped", 0)
        if dropped:
            items.append(f"{dropped} endpoint(s) not recorded (the endpoint cap dropped them).")
        for ep in ledger(case):
            method = _text(ep.get("method"))
            path = _text(ep.get("path"))
            status = _text(ep.get("status"))
            if status in ("skipped", "not_reached"):
                reason = _text(ep.get("skip_reason")) or "no reason recorded"
                label = status.replace("_", " ").capitalize()
                items.append(f"{label} {method} {path}: {reason}")
            elif status == "reached":
                items.append(
                    f"Reached but not tested {method} {path} "
                    f"({_text(ep.get('status_class')) or 'unknown'})."
                )
    else:
        items.append(
            "No endpoint ledger was recorded. Routes and bug classes not covered by a "
            "hypothesis were not tested."
        )
    if not coverage:
        items.append("No coverage notes were recorded by the agent.")
    items.append("Absence of a finding is not proof that the target is safe.")
    return items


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
    scope = _as_dict(case.get("scope"))
    usage = _as_dict(case.get("usage"))
    title = _text(report.get("title")) or _text(case.get("title")) or "Untitled security case"
    rows = _header_rows(case, [], closed_outcome=True)
    lines: list[str] = [
        f"# {_md_inline(title)}",
        "",
        (
            "> **Closed with no finding proven.** This is an honest outcome report, "
            "not a vulnerability report and not a clean bill of health. Absence of a "
            "proven finding is not proof that the target is safe."
        ),
        "",
    ]
    lines += [f"- **{label}:** {_md_inline(value)}" for label, value in rows]
    if case.get("closed_at"):
        lines.append(f"- **Closed:** {_md_inline(case['closed_at'])}")
    lines.append("")

    lines += [
        "## Why it closed",
        "",
        _md_block(_text(case.get("close_reason")) or "Not recorded."),
        "",
    ]

    lines += ["## Hypotheses and resolutions"]
    raw_hyps = case.get("hypotheses")
    hyps: list[Any] = raw_hyps if isinstance(raw_hyps, list) else []
    recorded = False
    for hyp in hyps:
        if not isinstance(hyp, dict):
            continue
        recorded = True
        bug = _text(hyp.get("bug_class"))
        suffix = f" ({_md_inline(bug)})" if bug else ""
        lines.append(
            f"- **{_md_inline(hyp.get('id', '?'))}** [{_md_inline(hyp.get('status', 'open'))}] "
            f"{_md_inline(_text(hyp.get('title')))}{suffix}".rstrip()
        )
        detail = _text(hyp.get("proof")) or _text(hyp.get("note"))
        if detail:
            lines.append(f"  - {_md_inline(detail)}")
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

    lines += _honest_lines(case, [])
    lines += _surface_lines(case)

    lines += ["## Effort and scope", ""]
    lines.append(f"- HTTP requests: {_count(usage.get('http_requests'))}")
    lines.append(f"- Model turns: {_count(usage.get('turns'))}")
    seconds = duration_seconds(_text(usage.get("started_at")), _text(case.get("closed_at")))
    lines.append(f"- Time: {f'{seconds} seconds' if seconds is not None else 'not recorded'}")
    allow = scope.get("allow") if isinstance(scope.get("allow"), list) else []
    allow_text = ", ".join(_md_inline(x) for x in allow) if allow else "not recorded"
    lines.append(f"- In scope: {allow_text}")
    deny = scope.get("deny") if isinstance(scope.get("deny"), list) else []
    if deny:
        lines.append(f"- Out of scope: {', '.join(_md_inline(x) for x in deny)}")
    lines.append(
        f"- Authorisation: {_md_inline(_text(scope.get('authorization')) or 'not recorded')}"
    )
    lines.append("")

    lines += _threat_model_lines(case)
    lines += _approval_lines(case)
    lines += _created_lines(case)

    lines += [
        "---",
        "",
        "Generated by Kaiken. Keep this report private until disclosure is approved.",
        "",
    ]
    return _mask("\n".join(lines))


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
            f"- **{_md_inline(wanted)}** by {_md_inline(_text(item.get('approved_by')) or 'unknown')} on "
            f"{_md_inline(_text(item.get('created_at')) or 'unknown date')} ({how})"
            + (". No longer valid: the hypothesis changed afterwards" if stale else "")
        )
    return [*lines, ""]


def _threat_model_payload(case: dict[str, Any]) -> dict[str, str]:
    raw_map = case.get("map")
    map_obj = raw_map if isinstance(raw_map, dict) else {}
    raw_threat = map_obj.get("threat_model")
    threat = raw_threat if isinstance(raw_threat, dict) else {}
    return {
        "attacker": _text(threat.get("attacker")),
        "critical": _text(threat.get("critical")),
    }


def _threat_model_lines(case: dict[str, Any]) -> list[str]:
    payload = _threat_model_payload(case)
    attacker = payload["attacker"]
    critical = payload["critical"]
    if not attacker and not critical:
        return []
    lines = ["## Threat model", ""]
    if attacker:
        lines.append(f"- **Who is the attacker**: {_md_inline(attacker)}")
    if critical:
        lines.append(f"- **What is critical**: {_md_inline(critical)}")
    lines.append("")
    return lines


def _created_lines(case: dict[str, Any]) -> list[str]:
    raw = case.get("created")
    items = [item for item in raw if isinstance(item, dict)] if isinstance(raw, list) else []
    if not items:
        return []
    lines = [
        "## Created test objects",
        "",
        (
            "Objects the test created. Remove or restore them with the owner before closing "
            "the engagement."
        ),
        "",
    ]
    for entry in items:
        line = f"- **{_md_inline(entry.get('id', '?'))}**: {_md_inline(_text(entry.get('description')) or 'created object')}"
        details: list[str] = []
        if _text(entry.get("method")):
            details.append(_md_inline(_text(entry.get("method"))))
        if _text(entry.get("url")):
            details.append(_md_inline(_text(entry.get("url"))))
        if entry.get("status") is not None:
            details.append(f"status {_md_inline(entry.get('status'))}")
        if _text(entry.get("request_id")):
            details.append(f"request {_md_inline(_text(entry.get('request_id')))}")
        if details:
            line += " (" + ", ".join(details) + ")"
        lines.append(line)
    return [*lines, ""]


def _threat_model_html(case: dict[str, Any]) -> str:
    payload = _threat_model_payload(case)
    if not payload["attacker"] and not payload["critical"]:
        return ""
    parts = ['<section id="threat-model"><h2>Threat model</h2><ul>']
    if payload["attacker"]:
        parts.append(
            f"<li><strong>Who is the attacker:</strong> {_html_text(payload['attacker'])}</li>"
        )
    if payload["critical"]:
        parts.append(
            f"<li><strong>What is critical:</strong> {_html_text(payload['critical'])}</li>"
        )
    parts.append("</ul></section>")
    return "\n".join(parts)


def _created_html(case: dict[str, Any]) -> str:
    raw = case.get("created")
    items = [item for item in raw if isinstance(item, dict)] if isinstance(raw, list) else []
    if not items:
        return ""
    parts = [
        '<section id="created"><h2>Created test objects</h2>',
        (
            "<p>Objects the test created. Remove or restore them with the owner before closing "
            "the engagement.</p><ul>"
        ),
    ]
    for entry in items:
        detail = f"<strong>{_html_text(entry.get('id', '?'))}</strong>: "
        detail += _html_text(_text(entry.get("description")) or "created object")
        extras: list[str] = []
        if _text(entry.get("method")):
            extras.append(_html_text(_text(entry.get("method"))))
        if _text(entry.get("url")):
            extras.append(_html_text(_text(entry.get("url"))))
        if entry.get("status") is not None:
            extras.append("status " + _html_text(entry.get("status")))
        if _text(entry.get("request_id")):
            extras.append("request " + _html_text(_text(entry.get("request_id"))))
        if extras:
            detail += " (" + ", ".join(extras) + ")"
        parts.append(f"<li>{detail}</li>")
    parts.append("</ul></section>")
    return "\n".join(parts)


def _recorded_statement(item: dict[str, Any]) -> str:
    if item.get("decided_by_code") is True:
        return RECORDED_CODE_LABEL
    return RECORDED_AGENT_LABEL


def _evidence_rendered(item: dict[str, Any]) -> dict[str, Any]:
    redacted = item.get("redacted") is True
    recorded = item.get("recorded") is True
    raw_exchange = item.get("exchange")
    exchange: dict[str, Any] | None = None
    snapshot_masked = False
    if recorded and isinstance(raw_exchange, dict):
        exchange = mask_exchange_snapshot(raw_exchange)
        snapshot_masked = exchange.get("masked_by") == MASKED_BY
    return {
        "id": str(item.get("id", "")),
        "kind": str(item.get("kind") or item.get("type") or "evidence"),
        "summary": _text(item.get("summary")) if redacted else "",
        "reference": _text(item.get("reference")) if redacted else "",
        "redacted": redacted,
        "recorded": recorded,
        "request_id": _text(item.get("request_id")) if recorded else "",
        "role": _text(item.get("role")) if recorded else "",
        "account": _text(item.get("account")) if recorded else "",
        "statement": _recorded_statement(item) if recorded else AGENT_STATEMENT_LABEL,
        "snapshot_masked": snapshot_masked,
        "masked_by": MASKED_BY if snapshot_masked else "",
        "masked_label": f"masked by {MASKED_BY}" if snapshot_masked else "",
        "file": _text(item.get("file")) if redacted else "",
        "start_line": item.get("start_line") if redacted else None,
        "end_line": item.get("end_line") if redacted else None,
        "quote": _text(item.get("quote")) if redacted else "",
        "exchange": exchange,
    }


def _pick_field(
    report: dict[str, Any],
    hyp: dict[str, Any],
    is_reported: bool,
    key: str,
) -> Any:
    if is_reported:
        value = report.get(key)
        if isinstance(value, list):
            if value:
                return value
        elif _text(value):
            return value
    return hyp.get(key)


def _pick_meta(report: dict[str, Any], hyp: dict[str, Any], is_reported: bool, key: str) -> Any:
    if is_reported and key in report and report.get(key) not in (None, ""):
        return report.get(key)
    return hyp.get(key)


def _has_answer(exchange: Any) -> bool:
    if not isinstance(exchange, dict):
        return False
    response = exchange.get("response")
    if not isinstance(response, dict):
        return False
    status = response.get("status")
    return status not in (None, "")


def _proof_strength(evidence_items: list[dict[str, Any]]) -> dict[str, Any]:
    labels = list(dict.fromkeys(ev["statement"] for ev in evidence_items if ev.get("statement")))
    recorded_items = [ev for ev in evidence_items if ev.get("recorded") is True]
    attack = [
        ev
        for ev in recorded_items
        if ev.get("role") == "attack" and ev.get("request_id") and _has_answer(ev.get("exchange"))
    ]
    control = [
        ev
        for ev in recorded_items
        if ev.get("role") == "control" and ev.get("request_id") and _has_answer(ev.get("exchange"))
    ]
    traffic = any(
        a["request_id"] != c["request_id"] and a.get("exchange") != c.get("exchange")
        for a in attack
        for c in control
    )
    return {
        "labels": labels,
        "recorded": bool(recorded_items),
        "recorded_by_code": any(ev["statement"] == RECORDED_CODE_LABEL for ev in recorded_items),
        "recorded_by_agent": any(ev["statement"] == RECORDED_AGENT_LABEL for ev in recorded_items),
        "agent_statement": any(
            ev.get("statement") == AGENT_STATEMENT_LABEL for ev in evidence_items
        ),
        "traffic_comparison": traffic,
        "summary": "; ".join(labels) if labels else "no evidence linked",
        "traffic_summary": (
            "recorded attack and control requests linked for comparison"
            if traffic
            else "not verified by a recorded attack and control traffic comparison"
        ),
    }


def _retest_display(value: Any) -> str:
    text = _text(value)
    return "not run" if text.lower().replace(" ", "_") == "not_run" else text


def _second_check(case: dict[str, Any], hyp: dict[str, Any]) -> str:
    """Who repeated the finding, in plain words, and with which requests."""
    record = _as_dict(hyp.get("verify"))
    outcome = _text(record.get("outcome"))
    if needs_verification(case, hyp):
        return f"not passed ({outcome.replace('_', ' ')})" if outcome else "not done"
    if outcome != "reproduced":
        return "decided by code" if hyp_has_engine_proof(case, hyp) else "not needed"
    request_ids = [str(rid) for rid in _as_list(record.get("request_ids"))]
    ids = " and ".join(request_ids)
    if len(request_ids) == 1:
        ids += ", a read only; the change itself was not repeated"
    source = _text(record.get("model_source"))
    if source == "host":
        who = "repeated by the coding agent itself, independence not checked"
    else:
        who = f"repeated by a fresh checker with {'another' if source == 'separate' else 'the same'} model"
    return f"{who} ({ids})" if ids else who


def _retest_source_note(retest: dict[str, Any]) -> str:
    outcome = _text(retest.get("outcome")).lower().replace(" ", "_")
    if outcome in ("", "not_run") or _as_dict(retest.get("run")):
        return ""
    return " (stated by the tester, not run by Kaiken)"


def findings(case: dict[str, Any]) -> list[dict[str, Any]]:
    """Structured proven findings, worst first, with consistent effective fields."""
    report = _as_dict(case.get("report"))
    reported_id = _text(report.get("hypothesis_id"))
    reported_severity = _severity_of(report.get("severity"))
    retest = _as_dict(case.get("retest"))
    retest_outcome = _text(retest.get("outcome")).lower().replace(" ", "_")
    # Only a retest that Kaiken ran can mark a finding fixed. A typed answer stays a statement.
    fixed = retest_verified_fix(case)
    by_evidence = _evidence(case)
    raw_hyps = case.get("hypotheses")
    hyps: list[Any] = raw_hyps if isinstance(raw_hyps, list) else []
    items: list[dict[str, Any]] = []
    for index, hyp in enumerate(hyps):
        if not isinstance(hyp, dict) or str(hyp.get("status", "")) != "proven":
            continue
        hid = str(hyp.get("id", ""))
        is_reported = bool(reported_id) and hid == reported_id
        own = _severity_of(hyp.get("severity"))
        if is_reported and reported_severity:
            candidates = [s for s in (own, reported_severity) if s]
            severity = max(candidates, key=lambda s: _SEVERITY_ORDER.get(s, 0))
        else:
            severity = own or "info"
        raw_ids = hyp.get("evidence_ids")
        ids: list[Any] = raw_ids if isinstance(raw_ids, list) else []
        evidence_items: list[dict[str, Any]] = []
        code_locations: list[tuple[str, int | None]] = []
        for eid in ids:
            item = by_evidence.get(str(eid)) or {"id": str(eid)}
            evidence_items.append(_evidence_rendered(item))
            if item.get("file") and item.get("redacted") is True:
                start = item.get("start_line")
                code_locations.append(
                    (
                        str(item.get("file")),
                        start if isinstance(start, int) and not isinstance(start, bool) else None,
                    )
                )

        raw_steps = _pick_field(report, hyp, is_reported, "steps")
        steps = [str(s) for s in raw_steps] if isinstance(raw_steps, list) else []
        reason = _text(_pick_field(report, hyp, is_reported, "severity_reason"))
        cwe = _optional_cwe(_pick_meta(report, hyp, is_reported, "cwe"))
        cvss_info = _optional_cvss(_pick_meta(report, hyp, is_reported, "cvss"))
        report_has_location = is_reported and (
            report.get("file") not in (None, "") or report.get("line") not in (None, "")
        )
        location_source = report if report_has_location else hyp
        file_path = _optional_file(location_source.get("file"))
        line_no = _optional_line(location_source.get("line"))
        if file_path and line_no is None:
            # Same-file fallback only: never pair one record's file with another's line.
            for same_file, same_line in code_locations:
                if same_file == file_path and same_line is not None:
                    line_no = _optional_line(same_line)
                    break
            if (
                line_no is None
                and hyp.get("file") == file_path
                and hyp.get("line") not in (None, "")
            ):
                line_no = _optional_line(hyp.get("line"))
        if not file_path and code_locations:
            fallback_file, fallback_line = code_locations[0]
            file_path = _optional_file(fallback_file)
            line_no = _optional_line(fallback_line)
        fp_info = _compute_fingerprint(case, hyp)
        proof_digest = _proof_hash(hyp.get("proof"))
        known_entry = _match_known(case, fp_info["fingerprint"], proof_digest)
        items.append(
            {
                "id": hid,
                "fingerprint": fp_info["fingerprint"],
                "fingerprint_parts": fp_info["parts"],
                "fingerprint_gaps": fp_info["gaps"],
                "proof_hash": proof_digest,
                "known": known_entry is not None,
                "expected": known_entry is not None,
                "known_note": _text((known_entry or {}).get("note")),
                "title": _text(hyp.get("title")),
                "severity": severity,
                "severity_reason": reason,
                "status": "fixed" if (is_reported and fixed) else "proven",
                "retest_outcome": _retest_display(retest_outcome) if is_reported else "",
                "retest_note": _retest_source_note(retest) if is_reported else "",
                "reported": is_reported,
                "bug_class": _text(hyp.get("bug_class")),
                "target": _text(hyp.get("target")),
                "why": _text(hyp.get("why")),
                "impact": _text(_pick_field(report, hyp, is_reported, "impact")),
                "proof": _text(hyp.get("proof")),
                "steps": steps,
                "fix": _text(_pick_field(report, hyp, is_reported, "fix")),
                "verification": _text(_pick_field(report, hyp, is_reported, "verification")),
                "cwe": cwe,
                "cvss": cvss_info["vector"] if cvss_info else "",
                "cvss_score": cvss_info["score"] if cvss_info else None,
                "cvss_rating": cvss_info["rating"] if cvss_info else "",
                "file": file_path,
                "line": line_no,
                "evidence_ids": [str(x) for x in ids],
                "grants": chains.stored_powers(hyp.get("grants")),
                "needs": chains.stored_powers(hyp.get("needs")),
                "evidence": evidence_items,
                "recorded": any(item["recorded"] for item in evidence_items),
                "evidence_statements": [item["statement"] for item in evidence_items],
                "proof_strength": _proof_strength(evidence_items),
                "second_check": _second_check(case, hyp),
                "_order": index,
            }
        )
    items.sort(key=lambda item: (-_SEVERITY_ORDER.get(item["severity"], 0), item["_order"]))
    for item in items:
        item.pop("_order", None)
    return items


def _render_exchange_lines(exchange: Any) -> list[str]:
    if not isinstance(exchange, dict):
        return []
    exchange = mask_exchange_snapshot(exchange)
    lines: list[str] = []
    request = exchange.get("request")
    if isinstance(request, dict):
        method = _md_inline(_text(request.get("method")) or "?")
        url = _md_inline(_text(request.get("url")))
        lines.append(f"    - Recorded request: {method} {url}".rstrip())
        headers = request.get("headers")
        if isinstance(headers, dict) and headers:
            lines.append(
                f"      - Request headers: {_md_inline(json.dumps(headers, ensure_ascii=False))}"
            )
        body = _text(request.get("body"))
        if body:
            lines.append(
                f"      - Request body: {_md_block(body[:1000]).replace(chr(10), chr(10) + '        ')}"
            )
    response = exchange.get("response")
    if isinstance(response, dict):
        lines.append(f"    - Recorded response: {_md_inline(response.get('status', 'no status'))}")
        headers = response.get("headers")
        if isinstance(headers, dict) and headers:
            lines.append(
                f"      - Response headers: {_md_inline(json.dumps(headers, ensure_ascii=False))}"
            )
        body = _text(response.get("body"))
        if body:
            lines.append(
                f"      - Response body: {_md_block(body[:1500]).replace(chr(10), chr(10) + '        ')}"
            )
    if _text(exchange.get("error")):
        lines.append(f"    - Recorded error: {_md_inline(_text(exchange.get('error')))}")
    return lines


def _render_evidence_block(item: dict[str, Any], indent: str = "") -> list[str]:
    eid = _md_inline(item["id"])
    kind = _md_inline(item["kind"])
    if not item["redacted"]:
        return [
            f"{indent}- **{eid}** ({kind}, NOT MARKED REDACTED): summary withheld until redacted."
        ]
    label = "redacted, marked by the agent"
    summary = _md_inline(item["summary"] or "no summary")
    head = f"{indent}- **{eid}** ({kind}, {label}): {summary}"
    lines = [head]
    if item.get("recorded"):
        request_id = _md_inline(item.get("request_id") or "recorded")
        role = _md_inline(item.get("role") or "normal")
        lines.append(f"{indent}  - Recorded by Kaiken: {request_id}, role {role}")
        if item.get("account"):
            lines.append(f"{indent}  - Test account: {_md_inline(item['account'])}")
        lines.append(f"{indent}  - {item.get('statement') or RECORDED_AGENT_LABEL}")
        exchange = item.get("exchange")
        snapshot_masked = (
            item.get("snapshot_masked") is True
            or item.get("masked_by") == MASKED_BY
            or (isinstance(exchange, dict) and exchange.get("masked_by") == MASKED_BY)
        )
        if snapshot_masked:
            lines.append(f"{indent}  - Snapshot masked by {MASKED_BY}")
    else:
        lines.append(f"{indent}  - {AGENT_STATEMENT_LABEL}")
    if item.get("reference"):
        lines.append(f"{indent}  - Reference: {_md_inline(item['reference'])}")
    if item.get("quote"):
        start = item.get("start_line")
        end = item.get("end_line") or start
        loc = _text(item.get("file"))
        if loc and start:
            loc += f":{start}" + (f"-{end}" if end and end != start else "")
        if loc:
            lines.append(f"{indent}  - Exact code quote ({_md_inline(loc)}):")
        else:
            lines.append(f"{indent}  - Exact code quote:")
        quoted_lines = [_mask(part) for part in item["quote"].split("\n")]
        longest = max(
            (len(match) for part in quoted_lines for match in re.findall(r"`+", part)), default=0
        )
        fence = "`" * max(3, longest + 1)
        lines.append(f"{indent}  {fence}")
        for quoted in quoted_lines:
            lines.append(f"{indent}  {quoted}")
        lines.append(f"{indent}  {fence}")
    lines += _render_exchange_lines(item.get("exchange"))
    return lines


def _metadata_lines(item: dict[str, Any]) -> list[str]:
    lines: list[str] = []
    if item.get("cwe"):
        lines.append(f"- **CWE:** {_md_inline(item['cwe'])}")
    if item.get("cvss"):
        score = item.get("cvss_score")
        rating = _text(item.get("cvss_rating"))
        score_text = f"{score:.1f}" if isinstance(score, (int, float)) else "not scored"
        lines.append(
            f"- **CVSS v3.1:** {score_text} {_md_inline(rating)} (`{_md_inline(item['cvss'])}`)"
        )
    if item.get("file"):
        location = _md_inline(item["file"])
        if item.get("line"):
            location += f":{item['line']}"
        lines.append(f"- **Location:** {location}")
    return lines


def _finding_section_lines(item: dict[str, Any]) -> list[str]:
    title = _md_inline(item["title"])
    lines = [f"### {_md_inline(item['id'])}: {title} ({_md_inline(item['severity'])})", ""]
    lines.append(f"- **Status:** {_md_inline(item.get('status', 'proven'))}")
    if item.get("fingerprint"):
        lines.append(f"- **Fingerprint:** {_md_inline(str(item['fingerprint']))}")
    if item.get("fingerprint_gaps"):
        lines.append(
            "- **Fingerprint gaps:** "
            + _md_inline(", ".join(str(gap) for gap in item["fingerprint_gaps"]))
        )
    if item.get("known"):
        note = _md_inline(item.get("known_note") or "listed as a known issue")
        lines.append(f"- **Known issue:** expected ({note})")
    reason = item.get("severity_reason")
    if reason:
        lines.append(f"- **Severity reason:** {_md_block(reason)}")
    elif item["severity"] in ("critical", "high"):
        lines.append("- **Severity reason:** not recorded (high and critical need a reason)")
    if item.get("retest_outcome"):
        shown = _retest_display(item["retest_outcome"]) + str(item.get("retest_note") or "")
        lines.append(f"- **Retest outcome:** {_md_inline(shown)}")
    if item["bug_class"]:
        lines.append(f"- **Bug class:** {_md_inline(item['bug_class'])}")
    if item["target"]:
        lines.append(f"- **Target:** {_md_inline(item['target'])}")
    lines += _metadata_lines(item)
    if item["impact"]:
        lines.append(f"- **Impact:** {_md_block(item['impact'])}")
    if item["proof"]:
        lines.append(f"- **Proof:** {_md_block(item['proof'])}")
    if item["steps"]:
        lines.append("- **Steps to reproduce:**")
        lines += [
            f"  {i}. {_md_continuation(step, '     ')}" for i, step in enumerate(item["steps"], 1)
        ]
    if item["fix"]:
        lines.append(f"- **Fix:** {_md_block(item['fix'])}")
    if item["verification"]:
        lines.append(f"- **Verification:** {_md_block(item['verification'])}")
    if item["evidence"]:
        lines.append("- **Evidence:**")
        for ev in item["evidence"]:
            lines += _render_evidence_block(ev, indent="  ")
    lines.append("")
    return lines


def _chain_lines(case: dict[str, Any]) -> list[str]:
    data = chains.report_data(case)
    links = data.get("links") or []
    if not links:
        return []
    lines = [
        "## Chains",
        "",
        (
            "Built only from proven findings. Every link cites a proven hypothesis and its "
            "proof; unproven leads are excluded."
        ),
        "",
    ]
    for link in links:
        title = _md_inline(link.get("title") or "")
        proof = _md_block(link.get("proof") or "")
        evidence = _md_inline(", ".join(link.get("evidence_ids") or []) or "none")
        grants = _md_inline(
            ", ".join(f"{power} ({chains.label_for(power)})" for power in link.get("grants") or [])
        )
        line = (
            f"- **{_md_inline(link.get('finding_id', '?'))}** "
            f"({_md_inline(link.get('severity', ''))}, proven): {title}. "
            f"Engine proof: {proof} Evidence: {evidence}. Grants: {grants}."
        )
        if link.get("needs"):
            line += f" Needs: {_md_inline(', '.join(link['needs']))}."
        lines.append(line)
    multi = [chain for chain in data.get("chains") or [] if len(chain.get("links", [])) > 1]
    if multi:
        lines += ["", "Proven chains:", ""]
        for chain in multi:
            parts = [
                (
                    f"{_md_inline(link['finding_id'])} "
                    f"(proof: {_md_inline(link.get('proof') or '')}; "
                    f"evidence: {_md_inline(', '.join(link.get('evidence_ids') or []))})"
                )
                for link in chain["links"]
            ]
            lines.append(
                "- " + " -> ".join(parts) + f". Grants: {_md_inline(', '.join(chain['grants']))}."
            )
    lines.append("")
    return lines


def _chains_html(case: dict[str, Any]) -> str:
    data = chains.report_data(case)
    links = data.get("links") or []
    if not links:
        return ""
    parts = [
        '<section id="chains"><h2>Chains</h2>',
        (
            "<p>Built only from proven findings. Every link cites a proven hypothesis and its "
            "proof; unproven leads are excluded.</p><ul>"
        ),
    ]
    for link in links:
        grants = ", ".join(
            f"{power} ({chains.label_for(power)})" for power in link.get("grants") or []
        )
        parts.append(
            f"<li><strong>{_html_text(link.get('finding_id', '?'))}</strong> "
            f"({_html_text(link.get('severity', ''))}, proven): {_html_text(link.get('title', ''))}. "
            f"Engine proof: {_html_text(link.get('proof', ''))} "
            f"Evidence: {_html_text(', '.join(link.get('evidence_ids') or []))}. "
            f"Grants: {_html_text(grants)}.</li>"
        )
    multi = [chain for chain in data.get("chains") or [] if len(chain.get("links", [])) > 1]
    if multi:
        parts.append("</ul><h3>Proven chains</h3><ul>")
        for chain in multi:
            steps = " -> ".join(
                (
                    f"{_html_text(link['finding_id'])} "
                    f"(proof: {_html_text(link.get('proof') or '')}; "
                    f"evidence: {_html_text(', '.join(link.get('evidence_ids') or []))})"
                )
                for link in chain["links"]
            )
            parts.append(f"<li>{steps}. Grants: {_html_text(', '.join(chain['grants']))}.</li>")
    parts.append("</ul></section>")
    return "".join(parts)


def _honest_lines(case: dict[str, Any], items: list[dict[str, Any]]) -> list[str]:
    lines = ["## Proof strength and limits", "", "### Proof strength", ""]
    if items:
        lines.append("| Finding | Evidence strength | Traffic comparison/control | Second check |")
        lines.append("|---|---|---|---|")
        for item in items:
            strength = item.get("proof_strength") or _proof_strength(item.get("evidence", []))
            safe_id = _md_inline(item["id"])
            safe_strength = _md_inline(strength["summary"])
            safe_traffic = _md_inline(strength["traffic_summary"])
            safe_check = _md_inline(str(item.get("second_check") or "not recorded"))
            lines.append(f"| {safe_id} | {safe_strength} | {safe_traffic} | {safe_check} |")
    else:
        lines.append(
            "No finding was proven, so there is no proof strength to rate. "
            "Nothing in this report is verified by Kaiken."
        )
    lines += ["", "### What was not tested", ""]
    for note in _not_tested_items(case):
        lines.append(f"- {_md_continuation(note, '  ')}")
    lines.append("")
    return lines


def _surface_html(case: dict[str, Any]) -> str:
    summary = summarize(case)
    if not summary["total"] and not summary.get("dropped"):
        return ""
    parts = [
        '<section id="api-surface">',
        "<h2>API surface coverage</h2>",
        (
            "<p>Read-only endpoints found in the target's API docs. Tested means a valid 2xx "
            "answer (JSON when the spec expects JSON), not that the endpoint is safe.</p>"
        ),
        "<ul>",
        f"<li>Tested: {summary['tested']}</li>",
    ]
    if summary.get("reached", 0):
        parts.append(f"<li>Reached, not tested: {summary['reached']}</li>")
    if summary.get("not_reached", 0):
        parts.append(f"<li>Not reached, budget spent: {summary['not_reached']}</li>")
    parts.append(f"<li>Skipped: {summary['skipped']}</li>")
    parts.append(f"<li>Untested: {summary['untested']}</li>")
    if summary.get("auto_skipped", 0):
        parts.append(f"<li>Skipped automatically (state-changing): {summary['auto_skipped']}</li>")
    dropped = summary.get("dropped", 0)
    if dropped:
        parts.append(f"<li>{dropped} not recorded (the endpoint cap dropped them)</li>")
    parts.append("</ul>")
    rows: list[str] = []
    for ep in ledger(case):
        status = str(ep.get("status", ""))
        if status == "skipped":
            rows.append(
                f"<li>Skipped <code>{_html_text(ep.get('method'))} {_html_text(ep.get('path'))}</code>: "
                f"{_html_text(_text(ep.get('skip_reason')) or 'no reason recorded')}</li>"
            )
        elif status == "not_reached":
            rows.append(
                f"<li>Not reached <code>{_html_text(ep.get('method'))} {_html_text(ep.get('path'))}</code>: "
                f"{_html_text(_text(ep.get('skip_reason')) or 'no reason recorded')}</li>"
            )
        elif status == "reached":
            rows.append(
                f"<li>Reached <code>{_html_text(ep.get('method'))} {_html_text(ep.get('path'))}</code> "
                f"({_html_text(ep.get('status_class') or 'unknown')}, not tested)</li>"
            )
    if rows:
        parts.append("<ul>" + "".join(rows) + "</ul>")
    parts.append("</section>")
    return "\n".join(parts)


def _approvals_html(case: dict[str, Any]) -> str:
    raw = case.get("approvals")
    approvals = [a for a in raw if isinstance(a, dict)] if isinstance(raw, list) else []
    if not approvals:
        return ""
    raw_hyps = case.get("hypotheses")
    hyps = raw_hyps if isinstance(raw_hyps, list) else []
    current = {str(h.get("id")): hypothesis_fingerprint(h) for h in hyps if isinstance(h, dict)}
    rows: list[str] = []
    for item in approvals:
        wanted = _text(item.get("scope"))
        how = APPROVAL_METHODS.get(_text(item.get("method")), "method not recorded")
        stale = wanted in current and item.get("hypothesis_fingerprint") != current[wanted]
        tail = " No longer valid: the hypothesis changed afterwards." if stale else ""
        rows.append(
            "<li>"
            f"<strong>{_html_text(wanted)}</strong> by "
            f"{_html_text(_text(item.get('approved_by')) or 'unknown')} on "
            f"{_html_text(_text(item.get('created_at')) or 'unknown date')} "
            f"({_html_text(how)}).{tail}"
            "</li>"
        )
    return (
        '<section id="approvals">\n<h2>Approvals</h2>\n<ul>' + "".join(rows) + "</ul>\n</section>"
    )


def _evidence_html(item: dict[str, Any]) -> str:
    eid = _html_text(item["id"])
    kind = _html_text(item["kind"])
    if not item["redacted"]:
        return (
            f'<li class="evidence"><strong>{eid}</strong> '
            f"({kind}, NOT MARKED REDACTED): summary withheld until redacted.</li>"
        )
    parts = [
        (
            f'<li class="evidence"><strong>{eid}</strong> '
            f"({kind}, redacted, marked by the agent): "
            f"{_html_text(item['summary'] or 'no summary')}"
        )
    ]
    inner: list[str] = []
    if item.get("recorded"):
        inner.append(
            f"Recorded by Kaiken: {_html_text(item.get('request_id') or 'recorded')}, "
            f"role {_html_text(item.get('role') or 'normal')}"
        )
        if item.get("account"):
            inner.append(f"Test account: {_html_text(item['account'])}")
        inner.append(str(item.get("statement") or RECORDED_AGENT_LABEL))
        exchange = item.get("exchange")
        snapshot_masked = (
            item.get("snapshot_masked") is True
            or item.get("masked_by") == MASKED_BY
            or (isinstance(exchange, dict) and exchange.get("masked_by") == MASKED_BY)
        )
        if snapshot_masked:
            inner.append(f"Snapshot masked by {MASKED_BY}")
    else:
        inner.append(AGENT_STATEMENT_LABEL)
    if item.get("reference"):
        inner.append(f"Reference: {_html_text(item['reference'])}")
    if item.get("quote"):
        start = item.get("start_line")
        end = item.get("end_line") or start
        loc = _text(item.get("file"))
        if loc and start:
            loc += f":{start}" + (f"-{end}" if end and end != start else "")
        label = f"Exact code quote ({_html_text(loc)})" if loc else "Exact code quote"
        inner.append(f"{label}<pre>{_html_text(_mask(item['quote']))}</pre>")
    exchange = item.get("exchange")
    if isinstance(exchange, dict):
        exchange = mask_exchange_snapshot(exchange)
        request = exchange.get("request")
        if isinstance(request, dict):
            inner.append(
                f"Recorded request: {_html_text(request.get('method') or '?')} "
                f"{_html_text(request.get('url'))}"
            )
            headers = request.get("headers")
            if isinstance(headers, dict) and headers:
                inner.append(
                    "Request headers: " + _html_text(json.dumps(headers, ensure_ascii=False))
                )
            body = _text(request.get("body"))
            if body:
                inner.append("Request body: " + _html_text(body[:1000]))
        response = exchange.get("response")
        if isinstance(response, dict):
            inner.append(f"Recorded response: {_html_text(response.get('status', 'no status'))}")
            headers = response.get("headers")
            if isinstance(headers, dict) and headers:
                inner.append(
                    "Response headers: " + _html_text(json.dumps(headers, ensure_ascii=False))
                )
            body = _text(response.get("body"))
            if body:
                inner.append("Response body: " + _html_text(body[:1500]))
        if _text(exchange.get("error")):
            inner.append("Recorded error: " + _html_text(exchange.get("error")))
    if inner:
        parts.append(
            '<ul class="evidence-detail">' + "".join(f"<li>{x}</li>" for x in inner) + "</ul>"
        )
    parts.append("</li>")
    return "".join(parts)


def _metadata_html(item: dict[str, Any]) -> str:
    rows: list[str] = []
    if item.get("cwe"):
        rows.append(f"<dt>CWE</dt><dd>{_html_text(item['cwe'])}</dd>")
    if item.get("cvss"):
        score = item.get("cvss_score")
        score_text = f"{score:.1f}" if isinstance(score, (int, float)) else "not scored"
        rows.append(
            "<dt>CVSS v3.1</dt><dd>"
            f"{_html_text(score_text)} {_html_text(item.get('cvss_rating'))} "
            f"(<code>{_html_text(item['cvss'])}</code>)</dd>"
        )
    if item.get("file"):
        location = _html_text(item["file"])
        if item.get("line"):
            location += f":{_html_text(item['line'])}"
        rows.append(f"<dt>Location</dt><dd><code>{location}</code></dd>")
    if not rows:
        return ""
    return '<dl class="finding-meta">' + "".join(rows) + "</dl>"


_HTML_CSS = """
@page { size: A4; margin: 16mm 14mm; }
* { box-sizing: border-box; }
body {
  margin: 0 auto;
  padding: 24px;
  max-width: 200mm;
  font-family: system-ui, -apple-system, "Segoe UI", Roboto, Arial, sans-serif;
  font-size: 11pt;
  line-height: 1.45;
  color: #1b1b1b;
  background: #ffffff;
}
h1 { font-size: 22pt; line-height: 1.2; margin: 0 0 12px; }
h2 { font-size: 15pt; margin: 26px 0 8px; padding-bottom: 4px; border-bottom: 1px solid #c8c8c8; }
h3 { font-size: 12.5pt; margin: 18px 0 6px; }
h4 { font-size: 11pt; margin: 12px 0 4px; }
p { margin: 6px 0 10px; }
.text { white-space: pre-wrap; }
table { width: 100%; border-collapse: collapse; margin: 8px 0 16px; }
th, td { border: 1px solid #b8b8b8; padding: 6px 8px; text-align: left; vertical-align: top; }
th { background: #f0f0f0; font-weight: 600; }
code, pre { font-family: ui-monospace, "Cascadia Mono", Consolas, monospace; font-size: 9pt; }
code { word-break: break-word; }
pre {
  white-space: pre-wrap;
  word-break: break-word;
  background: #f7f7f7;
  border: 1px solid #d5d5d5;
  padding: 8px;
  margin: 6px 0;
}
.draft-banner {
  border: 2px solid #8a0000;
  background: #fff1f1;
  color: #5a0000;
  padding: 12px 14px;
  margin: 0 0 16px;
  font-weight: 600;
}
.closed-banner {
  border: 2px solid #555555;
  background: #f4f4f4;
  padding: 12px 14px;
  margin: 0 0 16px;
  font-weight: 600;
}
.meta { display: grid; grid-template-columns: max-content 1fr; gap: 4px 14px; margin: 8px 0 18px; }
.meta dt { font-weight: 600; }
.meta dd { margin: 0; word-break: break-word; }
.finding { break-inside: avoid; page-break-inside: avoid; margin-bottom: 18px; }
.finding-meta { display: grid; grid-template-columns: max-content 1fr; gap: 2px 10px; margin: 6px 0; }
.finding-meta dt { font-weight: 600; }
.finding-meta dd { margin: 0; }
.finding-fields { margin: 6px 0; padding-left: 20px; }
.finding-fields li { margin: 4px 0; }
.evidence { margin: 6px 0 10px; }
.evidence-detail { margin: 4px 0 0; padding-left: 20px; }
.evidence-detail li { margin: 2px 0; word-break: break-word; }
footer { margin-top: 28px; padding-top: 10px; border-top: 1px solid #c8c8c8; font-size: 9.5pt; color: #444; }
@media print {
  body { max-width: none; padding: 0; font-size: 10.5pt; }
  h2, h3 { break-after: avoid; page-break-after: avoid; }
  .finding, tr, .evidence { break-inside: avoid; page-break-inside: avoid; }
  .draft-banner, .closed-banner { break-inside: avoid; }
}
""".strip()


def _meta_html(
    case: dict[str, Any], items: list[dict[str, Any]], *, closed_outcome: bool = False
) -> str:
    rows = _header_rows(case, items, closed_outcome=closed_outcome)
    parts = ['<dl class="meta">']
    parts += [f"<dt>{_html_text(label)}</dt><dd>{_html_text(value)}</dd>" for label, value in rows]
    if closed_outcome and case.get("closed_at"):
        parts.append(f"<dt>Closed</dt><dd>{_html_text(case['closed_at'])}</dd>")
    parts.append("</dl>")
    return "\n".join(parts)


def _html_head(title: str) -> list[str]:
    return [
        "<!DOCTYPE html>",
        '<html lang="en">',
        "<head>",
        '<meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        f"<title>{_html_text(title)}</title>",
        f"<style>\n{_HTML_CSS}\n</style>",
        "</head>",
        "<body>",
        '<main class="report">',
    ]


def _honest_html(case: dict[str, Any], items: list[dict[str, Any]]) -> str:
    parts = [
        '<section id="proof-strength">',
        "<h2>Proof strength and limits</h2>",
        "<h3>Proof strength</h3>",
    ]
    if items:
        parts.append(
            "<table><thead><tr><th>Finding</th><th>Evidence strength</th>"
            "<th>Traffic comparison/control</th><th>Second check</th></tr></thead><tbody>"
        )
        for item in items:
            strength = item.get("proof_strength") or _proof_strength(item.get("evidence", []))
            parts.append(
                "<tr>"
                f"<td>{_html_text(item['id'])}</td>"
                f"<td>{_html_text(strength['summary'])}</td>"
                f"<td>{_html_text(strength['traffic_summary'])}</td>"
                f"<td>{_html_text(str(item.get('second_check') or 'not recorded'))}</td>"
                "</tr>"
            )
        parts.append("</tbody></table>")
    else:
        parts.append(
            "<p>No finding was proven, so there is no proof strength to rate. "
            "Nothing in this report is verified by Kaiken.</p>"
        )
    parts.append("<h3>What was not tested</h3><ul>")
    for note in _not_tested_items(case):
        parts.append(f"<li>{_html_text(note)}</li>")
    parts.append("</ul></section>")
    return "\n".join(parts)


def _render_closed_html(case: dict[str, Any]) -> str:
    report = _as_dict(case.get("report"))
    scope = _as_dict(case.get("scope"))
    usage = _as_dict(case.get("usage"))
    title = _text(report.get("title")) or _text(case.get("title")) or "Untitled security case"
    lines = _html_head(title)
    lines.append(f"<h1>{_html_text(title)}</h1>")
    lines.append(
        '<div class="closed-banner" role="note">'
        "<strong>Closed with no finding proven.</strong> This is an honest outcome report, "
        "not a vulnerability report and not a clean bill of health. Absence of a proven "
        "finding is not proof that the target is safe.</div>"
    )
    lines.append(_meta_html(case, [], closed_outcome=True))
    lines.append('<section id="why-closed"><h2>Why it closed</h2>')
    lines.append(
        f'<p class="text">{_html_text(_text(case.get("close_reason")) or "Not recorded.")}</p>'
    )
    lines.append("</section>")
    lines.append('<section id="hypotheses"><h2>Hypotheses and resolutions</h2>')
    raw_hyps = case.get("hypotheses")
    hyps: list[Any] = raw_hyps if isinstance(raw_hyps, list) else []
    rows: list[str] = []
    for hyp in hyps:
        if not isinstance(hyp, dict):
            continue
        bug = _text(hyp.get("bug_class"))
        suffix = f" ({_html_text(bug)})" if bug else ""
        detail = _text(hyp.get("proof")) or _text(hyp.get("note"))
        detail_html = f'<div class="text">{_html_text(detail)}</div>' if detail else ""
        rows.append(
            "<li>"
            f"<strong>{_html_text(hyp.get('id', '?'))}</strong> "
            f"[{_html_text(hyp.get('status', 'open'))}] "
            f"{_html_text(_text(hyp.get('title')))}{suffix}{detail_html}"
            "</li>"
        )
    if rows:
        lines.append("<ul>" + "".join(rows) + "</ul>")
    else:
        lines.append("<p>None recorded.</p>")
    lines.append("</section>")
    lines.append('<section id="coverage"><h2>Coverage</h2>')
    lines.append(
        "<p>Only the hypotheses above were examined. See the close reason for what was not "
        "checked. This run did not look beyond what is listed here.</p>"
    )
    lines.append("</section>")
    lines.append(_honest_html(case, []))
    surface = _surface_html(case)
    if surface:
        lines.append(surface)
    lines.append('<section id="effort"><h2>Effort and scope</h2><ul>')
    lines.append(f"<li>HTTP requests: {_html_text(_count(usage.get('http_requests')))}</li>")
    lines.append(f"<li>Model turns: {_html_text(_count(usage.get('turns')))}</li>")
    seconds = duration_seconds(_text(usage.get("started_at")), _text(case.get("closed_at")))
    time_text = f"{seconds} seconds" if seconds is not None else "not recorded"
    lines.append(f"<li>Time: {_html_text(time_text)}</li>")
    allow = scope.get("allow") if isinstance(scope.get("allow"), list) else []
    allow_text = ", ".join(str(x) for x in allow) if allow else "not recorded"
    lines.append(f"<li>In scope: {_html_text(allow_text)}</li>")
    deny = scope.get("deny") if isinstance(scope.get("deny"), list) else []
    if deny:
        lines.append(f"<li>Out of scope: {_html_text(', '.join(str(x) for x in deny))}</li>")
    lines.append(
        f"<li>Authorisation: {_html_text(_text(scope.get('authorization')) or 'not recorded')}</li>"
    )
    lines.append("</ul></section>")
    for extra in (_threat_model_html(case), _created_html(case)):
        if extra:
            lines.append(extra)
    approvals = _approvals_html(case)
    if approvals:
        lines.append(approvals)
    lines.append(
        "<footer>Generated by Kaiken. Keep this report private until disclosure is approved.</footer>"
    )
    lines.append("</main>")
    lines.append("</body>")
    lines.append("</html>")
    return _mask("\n".join(lines) + "\n")


def _findings_table_html(items: list[dict[str, Any]]) -> str:
    parts = [
        (
            "<table><thead><tr><th>ID</th><th>Severity</th><th>Status</th><th>Known</th>"
            "<th>Title</th><th>Reason</th></tr></thead><tbody>"
        )
    ]
    for item in items:
        parts.append(
            "<tr>"
            f"<td>{_html_text(item['id'])}</td>"
            f"<td>{_html_text(item['severity'])}</td>"
            f"<td>{_html_text(item.get('status', 'proven'))}</td>"
            f"<td>{'known' if item.get('known') else 'new'}</td>"
            f"<td>{_html_text(item['title'])}</td>"
            f"<td>{_html_text(item['severity_reason'] or 'not recorded')}</td>"
            "</tr>"
        )
    parts.append("</tbody></table>")
    return "\n".join(parts)


def _finding_html(item: dict[str, Any]) -> str:
    parts = [
        f'<section class="finding" id="finding-{_html_text(item["id"])}">',
        (
            f"<h3>{_html_text(item['id'])}: {_html_text(item['title'])} "
            f"({_html_text(item['severity'])})</h3>"
        ),
        _metadata_html(item),
        '<ul class="finding-fields">',
        f"<li><strong>Status:</strong> {_html_text(item.get('status', 'proven'))}</li>",
    ]
    if item.get("fingerprint"):
        parts.append(
            f"<li><strong>Fingerprint:</strong> {_html_text(str(item['fingerprint']))}</li>"
        )
    if item.get("fingerprint_gaps"):
        parts.append(
            "<li><strong>Fingerprint gaps:</strong> "
            + _html_text(", ".join(str(gap) for gap in item["fingerprint_gaps"]))
            + "</li>"
        )
    if item.get("known"):
        note = _html_text(item.get("known_note") or "listed as a known issue")
        parts.append(f"<li><strong>Known issue:</strong> expected ({note})</li>")
    reason = item.get("severity_reason")
    if reason:
        parts.append(
            f'<li><strong>Severity reason:</strong> <span class="text">{_html_text(reason)}</span></li>'
        )
    elif item["severity"] in ("critical", "high"):
        parts.append(
            "<li><strong>Severity reason:</strong> not recorded "
            "(high and critical need a reason)</li>"
        )
    if item.get("retest_outcome"):
        parts.append(
            f"<li><strong>Retest outcome:</strong> "
            f"{_html_text(_retest_display(item['retest_outcome']) + str(item.get('retest_note') or ''))}</li>"
        )
    if item["bug_class"]:
        parts.append(f"<li><strong>Bug class:</strong> {_html_text(item['bug_class'])}</li>")
    if item["target"]:
        parts.append(f"<li><strong>Target:</strong> {_html_text(item['target'])}</li>")
    if item["impact"]:
        parts.append(
            f'<li><strong>Impact:</strong> <span class="text">{_html_text(item["impact"])}</span></li>'
        )
    if item["proof"]:
        parts.append(
            f'<li><strong>Proof:</strong> <span class="text">{_html_text(item["proof"])}</span></li>'
        )
    parts.append("</ul>")
    if item["steps"]:
        parts.append("<h4>Steps to reproduce</h4><ol>")
        for step in item["steps"]:
            parts.append(f'<li class="text">{_html_text(step)}</li>')
        parts.append("</ol>")
    if item["fix"]:
        parts.append(
            f'<p><strong>Fix:</strong> <span class="text">{_html_text(item["fix"])}</span></p>'
        )
    if item["verification"]:
        parts.append(
            f"<p><strong>Verification:</strong> "
            f'<span class="text">{_html_text(item["verification"])}</span></p>'
        )
    if item["evidence"]:
        parts.append("<h4>Evidence</h4><ul>")
        for ev in item["evidence"]:
            parts.append(_evidence_html(ev))
        parts.append("</ul>")
    parts.append("</section>")
    return "\n".join(parts)


def render_html(case: dict[str, Any]) -> str:
    """Self-contained HTML report that prints on A4. No remote assets or scripts."""
    if _closed_without_finding(case):
        return _render_closed_html(case)
    report = _as_dict(case.get("report"))
    scope = _as_dict(case.get("scope"))
    fix = _as_dict(case.get("fix"))
    retest = _as_dict(case.get("retest"))
    evidence = _evidence(case)

    title = _text(report.get("title")) or _text(case.get("title")) or "Untitled security case"
    draft = not _report_gate_passed(case)
    items = findings(case)
    lines = _html_head(title)
    lines.append(f"<h1>{_html_text(title)}</h1>")
    if draft:
        lines.append(
            '<div class="draft-banner" role="alert">'
            "<strong>DRAFT: gates not passed.</strong> This is working material, not a proven "
            "finding. Do not share or publish it.</div>"
        )
    lines.append(_meta_html(case, items))
    lines.append('<section id="summary"><h2>Summary</h2>')
    lines.append(
        f'<p class="text">{_html_text(_text(report.get("summary")) or "Not recorded.")}</p>'
    )
    lines.append("</section>")

    lines.append('<section id="findings"><h2>Findings</h2>')
    if items:
        lines.append(
            "<p>Worst first. Every proven finding is listed with its own severity and reason. "
            "Recorded requests are recorded by Kaiken; the conclusion is the agent's unless "
            "code decided it.</p>"
        )
        lines.append(_findings_table_html(items))
    else:
        lines.append("<p>No proven finding recorded.</p>")
    lines.append("</section>")

    chains_html = _chains_html(case)
    if chains_html:
        lines.append(chains_html)

    if _text(report.get("root_cause")):
        lines.append('<section id="root-cause"><h2>Root cause</h2>')
        lines.append(f'<p class="text">{_html_text(report["root_cause"])}</p>')
        lines.append("</section>")
    if _text(fix.get("link")):
        lines.append('<section id="fix-link"><h2>Fix link</h2>')
        lines.append(f"<p>Change: {_html_text(fix['link'])}</p>")
        lines.append("</section>")

    if not items:
        lines.append('<section id="draft-details">')
        lines.append("<h2>Steps to reproduce</h2>")
        steps = report.get("steps")
        if isinstance(steps, list) and steps:
            lines.append("<ol>")
            for step in steps:
                lines.append(f'<li class="text">{_html_text(step)}</li>')
            lines.append("</ol>")
        else:
            lines.append("<p>Not recorded.</p>")
        lines.append("<h2>Impact</h2>")
        lines.append(
            f'<p class="text">{_html_text(_text(report.get("impact")) or "Not recorded.")}</p>'
        )
        lines.append("<h2>Fix</h2>")
        lines.append(
            f'<p class="text">{_html_text(_text(report.get("fix")) or _text(fix.get("proposal")) or "Not recorded.")}</p>'
        )
        lines.append("<h2>Verification</h2>")
        lines.append(
            f'<p class="text">{_html_text(_text(report.get("verification")) or "Not recorded.")}</p>'
        )
        lines.append("<h2>Evidence</h2>")
        ids = report.get("evidence_ids") if isinstance(report.get("evidence_ids"), list) else []
        if ids:
            lines.append("<ul>")
            for eid in ids:
                source_item = evidence.get(str(eid))
                if source_item is None:
                    lines.append(f"<li>{_html_text(eid)} (missing)</li>")
                else:
                    lines.append(_evidence_html(_evidence_rendered(source_item)))
            lines.append("</ul>")
        else:
            lines.append("<p>Not linked.</p>")
        lines.append("</section>")

    for item in items:
        lines.append(_finding_html(item))

    if retest:
        outcome_display = (
            _retest_display(retest.get("outcome")) + _retest_source_note(retest)
        ) or "not set"
        lines.append('<section id="retest"><h2>Retest</h2><ul>')
        lines.append(f"<li>Outcome: {_html_text(outcome_display)}</li>")
        if outcome_display == "not run":
            reason = _text(retest.get("reason")) or _text(retest.get("notes"))
            lines.append(f"<li>Reason: {_html_text(reason or 'not recorded')}</li>")
            if _text(retest.get("security_property")):
                lines.append(
                    f"<li>Security property: {_html_text(retest['security_property'])}</li>"
                )
            if _text(retest.get("revision")):
                lines.append(f"<li>Revision tested: {_html_text(retest['revision'])}</li>")
            lines.append("<li>Original proof of concept still works: not run</li>")
            lines.append("<li>Security property passed: not run</li>")
            if isinstance(retest.get("evidence_ids"), list) and retest["evidence_ids"]:
                lines.append(
                    "<li>Retest evidence: "
                    + _html_text(", ".join(str(x) for x in retest["evidence_ids"]))
                    + "</li>"
                )
            if _text(retest.get("notes")) and _text(retest.get("notes")) != reason:
                lines.append(f"<li>Notes: {_html_text(retest['notes'])}</li>")
        else:
            lines.append(
                f"<li>Security property: "
                f"{_html_text(_text(retest.get('security_property')) or 'not set')}</li>"
            )
            lines.append(
                f"<li>Revision tested: {_html_text(_text(retest.get('revision')) or 'not set')}</li>"
            )
            poc = retest.get("poc_passed")
            prop = retest.get("property_passed")
            lines.append(
                "<li>Original proof of concept still works: "
                f"{_html_text(poc if isinstance(poc, bool) else 'not set')}</li>"
            )
            lines.append(
                "<li>Security property passed: "
                f"{_html_text(prop if isinstance(prop, bool) else 'not set')}</li>"
            )
            if isinstance(retest.get("evidence_ids"), list) and retest["evidence_ids"]:
                lines.append(
                    "<li>Retest evidence: "
                    + _html_text(", ".join(str(x) for x in retest["evidence_ids"]))
                    + "</li>"
                )
            if _text(retest.get("notes")):
                lines.append(f"<li>Notes: {_html_text(retest['notes'])}</li>")
        lines.append("</ul></section>")

    lines.append(_honest_html(case, items))

    coverage = report.get("coverage")
    if isinstance(coverage, list) and any(_text(x) for x in coverage):
        lines.append('<section id="coverage-limits"><h2>Coverage and limits</h2>')
        lines.append(
            "<p>What was and was not tested. Absence of a finding below is not a clean bill "
            "of health.</p><ul>"
        )
        for note in coverage:
            if _text(note):
                lines.append(f'<li class="text">{_html_text(note)}</li>')
        lines.append("</ul></section>")

    surface = _surface_html(case)
    if surface:
        lines.append(surface)

    lines.append('<section id="scope"><h2>Scope</h2><ul>')
    allow = scope.get("allow") if isinstance(scope.get("allow"), list) else []
    allow_text = ", ".join(str(x) for x in allow) if allow else "not recorded"
    lines.append(f"<li>In scope: {_html_text(allow_text)}</li>")
    lines.append(
        f"<li>Authorisation: {_html_text(_text(scope.get('authorization')) or 'not recorded')}</li>"
    )
    lines.append("</ul></section>")

    for extra in (_threat_model_html(case), _created_html(case)):
        if extra:
            lines.append(extra)

    approvals = _approvals_html(case)
    if approvals:
        lines.append(approvals)

    lines.append(
        "<footer>Generated by Kaiken. Keep this report private until disclosure is approved.</footer>"
    )
    lines.append("</main>")
    lines.append("</body>")
    lines.append("</html>")
    return _mask("\n".join(lines) + "\n")


def render_report(case: dict[str, Any]) -> str:
    if _closed_without_finding(case):
        return _render_closed_report(case)
    report = _as_dict(case.get("report"))
    scope = _as_dict(case.get("scope"))
    fix = _as_dict(case.get("fix"))
    retest = _as_dict(case.get("retest"))
    evidence = _evidence(case)

    title = _text(report.get("title")) or _text(case.get("title")) or "Untitled security case"
    draft = not _report_gate_passed(case)
    items = findings(case)
    lines: list[str] = [f"# {_md_inline(title)}", ""]
    if draft:
        lines += [
            (
                "> **DRAFT: gates not passed.** This is working material, not a proven finding. "
                "Do not share or publish it."
            ),
            "",
        ]
    lines += [f"- **{label}:** {_md_inline(value)}" for label, value in _header_rows(case, items)]
    lines.append("")

    lines += [
        "## Summary",
        "",
        _md_block(_text(report.get("summary")) or "Not recorded."),
        "",
    ]

    if items:
        lines += [
            "## Findings",
            "",
            "Worst first. Every proven finding is listed with its own severity and reason.",
            (
                "Recorded requests are recorded by Kaiken; the conclusion is the agent's unless "
                "code decided it."
            ),
            "",
            "| ID | Severity | Status | Known | Title | Reason |",
            "|---|---|---|---|---|---|",
        ]
        for item in items:
            safe_title = _md_inline(item["title"])
            safe_reason = _md_inline(item["severity_reason"])
            known_label = "known" if item.get("known") else "new"
            lines.append(
                f"| {_md_inline(item['id'])} | {_md_inline(item['severity'])} | "
                f"{_md_inline(item.get('status', 'proven'))} | {known_label} | "
                f"{safe_title} | {safe_reason or 'not recorded'} |"
            )
        lines.append("")
    else:
        lines += ["## Findings", "", "No proven finding recorded.", ""]

    if _text(report.get("root_cause")):
        lines += ["## Root cause", "", _md_block(report["root_cause"]), ""]
    if _text(fix.get("link")):
        lines += ["## Fix link", "", f"Change: {_md_inline(fix['link'])}", ""]

    if not items:
        # Draft with no proven finding: keep showing the report fields as recorded.
        lines += ["## Steps to reproduce"]
        steps = report.get("steps")
        if isinstance(steps, list) and steps:
            lines += [f"{i}. {_md_continuation(step, '   ')}" for i, step in enumerate(steps, 1)]
        else:
            lines.append("Not recorded.")
        lines.append("")

        lines += [
            "## Impact",
            "",
            _md_block(_text(report.get("impact")) or "Not recorded."),
            "",
        ]
        lines += [
            "## Fix",
            "",
            _md_block(_text(report.get("fix")) or _text(fix.get("proposal")) or "Not recorded."),
            "",
        ]
        lines += [
            "## Verification",
            "",
            _md_block(_text(report.get("verification")) or "Not recorded."),
            "",
        ]

        lines += ["## Evidence"]
        ids = report.get("evidence_ids") if isinstance(report.get("evidence_ids"), list) else []
        if ids:
            for eid in ids:
                source_item = evidence.get(str(eid))
                if source_item is None:
                    lines.append(f"- {_md_inline(eid)} (missing)")
                else:
                    rendered = _evidence_rendered(source_item)
                    lines += _render_evidence_block(rendered)
        else:
            lines.append("Not linked.")
        lines.append("")

    for item in items:
        lines += _finding_section_lines(item)

    lines += _chain_lines(case)

    if retest:
        outcome_display = (
            _retest_display(retest.get("outcome")) + _retest_source_note(retest)
        ) or "not set"
        lines += ["## Retest"]
        lines.append(f"- Outcome: {_md_inline(outcome_display)}")
        if outcome_display == "not run":
            reason = _text(retest.get("reason")) or _text(retest.get("notes"))
            lines.append(f"- Reason: {_md_inline(reason or 'not recorded')}")
            if _text(retest.get("security_property")):
                lines.append(f"- Security property: {_md_inline(retest['security_property'])}")
            if _text(retest.get("revision")):
                lines.append(f"- Revision tested: {_md_inline(retest['revision'])}")
            lines.append("- Original proof of concept still works: not run")
            lines.append("- Security property passed: not run")
            if isinstance(retest.get("evidence_ids"), list) and retest["evidence_ids"]:
                lines.append(
                    "- Retest evidence: "
                    + _md_inline(", ".join(str(x) for x in retest["evidence_ids"]))
                )
            if _text(retest.get("notes")) and _text(retest.get("notes")) != reason:
                lines.append(f"- Notes: {_md_inline(retest['notes'])}")
        else:
            lines.append(
                f"- Security property: "
                f"{_md_inline(_text(retest.get('security_property')) or 'not set')}"
            )
            lines.append(
                f"- Revision tested: {_md_inline(_text(retest.get('revision')) or 'not set')}"
            )
            poc = retest.get("poc_passed")
            prop = retest.get("property_passed")
            lines.append(
                f"- Original proof of concept still works: "
                f"{_md_inline(poc if isinstance(poc, bool) else 'not set')}"
            )
            lines.append(
                f"- Security property passed: "
                f"{_md_inline(prop if isinstance(prop, bool) else 'not set')}"
            )
            if isinstance(retest.get("evidence_ids"), list) and retest["evidence_ids"]:
                lines.append(
                    "- Retest evidence: "
                    + _md_inline(", ".join(str(x) for x in retest["evidence_ids"]))
                )
            if _text(retest.get("notes")):
                lines.append(f"- Notes: {_md_inline(retest['notes'])}")
        lines.append("")

    lines += _honest_lines(case, items)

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
        lines += [f"- {_md_continuation(_text(x), '  ')}" for x in coverage if _text(x)]
        lines.append("")

    lines += _surface_lines(case)

    lines += ["## Scope", ""]
    allow = scope.get("allow") if isinstance(scope.get("allow"), list) else []
    allow_text = ", ".join(_md_inline(x) for x in allow) if allow else "not recorded"
    lines.append(f"- In scope: {allow_text}")
    lines.append(
        f"- Authorisation: {_md_inline(_text(scope.get('authorization')) or 'not recorded')}"
    )
    lines.append("")

    lines += _threat_model_lines(case)
    lines += _approval_lines(case)
    lines += _created_lines(case)

    lines += [
        "---",
        "",
        "Generated by Kaiken. Keep this report private until disclosure is approved.",
        "",
    ]
    return _mask("\n".join(lines))


def _target_payload(case: dict[str, Any]) -> dict[str, Any]:
    target = _as_dict(case.get("target"))
    return {
        "name": _text(target.get("name")),
        "kind": _text(target.get("kind")),
        "url": _text(target.get("url")),
        "revision": _text(target.get("revision")),
    }


def _export_meta(case: dict[str, Any]) -> dict[str, Any]:
    target = _target_payload(case)
    items = findings(case)
    return {
        "schema_version": SCHEMA_VERSION,
        "version": __version__,
        "generated_at": _text(case.get("updated_at")) or now_iso(),
        "created_at": _text(case.get("created_at")),
        "updated_at": _text(case.get("updated_at")) or _text(case.get("created_at")),
        "state": _report_state(case, items),
        "draft": not _report_gate_passed(case),
        "target": target,
        "authorisation": _text(_as_dict(case.get("scope")).get("authorization")),
        "authorized_by": _text(_as_dict(case.get("scope")).get("authorized_by")),
    }


def findings_json(case: dict[str, Any]) -> str:
    report = _as_dict(case.get("report"))
    raw_coverage = report.get("coverage")
    coverage = (
        [_text(x) for x in raw_coverage if _text(x)] if isinstance(raw_coverage, list) else []
    )
    meta = _export_meta(case)
    items = findings(case)
    proof_strength = [
        {"finding_id": item["id"], **(item.get("proof_strength") or {})} for item in items
    ]
    raw_created = case.get("created")
    created_entries = (
        [item for item in raw_created if isinstance(item, dict)]
        if isinstance(raw_created, list)
        else []
    )
    payload = {
        "case_id": case.get("id", ""),
        "title": case.get("title", ""),
        "status": case.get("status", ""),
        "stage": case.get("stage", ""),
        "schema_version": meta["schema_version"],
        "version": meta["version"],
        "generated_at": meta["generated_at"],
        "date": meta["generated_at"],
        "created_at": meta["created_at"],
        "updated_at": meta["updated_at"],
        "state": meta["state"],
        "draft": meta["draft"],
        "target": meta["target"],
        "authorisation": meta["authorisation"],
        "authorized_by": meta["authorized_by"],
        "threat_model": _threat_model_payload(case),
        "coverage": coverage,
        "surface": summarize(case),
        "not_tested": _not_tested_items(case),
        "proof_strength": proof_strength,
        "chains": chains.report_data(case),
        "created": [
            {
                "id": item.get("id", ""),
                "description": _text(item.get("description")),
                "url": _text(item.get("url")),
                "method": _text(item.get("method")),
                "request_id": _text(item.get("request_id")),
                "status": item.get("status"),
            }
            for item in created_entries
        ],
        "findings": items,
    }
    return _mask(json.dumps(payload, indent=2, ensure_ascii=False) + "\n")


def _csv_safe(value: Any) -> str:
    text = "" if value is None else str(value)
    if text[:1] in _CSV_FORMULA_STARTS:
        return "'" + text
    return text


CSV_COLUMNS = [
    "id",
    "title",
    "severity",
    "status",
    "severity_reason",
    "cwe",
    "cvss",
    "cvss_score",
    "cvss_rating",
    "bug_class",
    "target",
    "file",
    "line",
    "impact",
    "proof",
    "steps",
    "fix",
    "verification",
    "evidence_ids",
    "evidence",
    "reported",
    "retest_outcome",
    "draft",
    "tool_version",
    "schema_version",
    "generated_at",
]


def findings_csv(case: dict[str, Any]) -> str:
    meta = _export_meta(case)
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(CSV_COLUMNS)
    for item in findings(case):
        score = item.get("cvss_score")
        writer.writerow(
            [
                _csv_safe(item["id"]),
                _csv_safe(item["title"]),
                _csv_safe(item["severity"]),
                _csv_safe(item["status"]),
                _csv_safe(item["severity_reason"]),
                _csv_safe(item["cwe"]),
                _csv_safe(item["cvss"]),
                _csv_safe("" if score is None else f"{score:.1f}"),
                _csv_safe(item["cvss_rating"]),
                _csv_safe(item["bug_class"]),
                _csv_safe(item["target"]),
                _csv_safe(item["file"]),
                _csv_safe("" if item["line"] is None else str(item["line"])),
                _csv_safe(item["impact"]),
                _csv_safe(item["proof"]),
                _csv_safe("\n".join(item["steps"])),
                _csv_safe(item["fix"]),
                _csv_safe(item["verification"]),
                _csv_safe(";".join(item["evidence_ids"])),
                _csv_safe(
                    "; ".join(
                        (
                            f"{ev['id']} {ev['kind']} [{ev['statement']}]"
                            + (f" (account: {ev['account']})" if ev.get("account") else "")
                            + f" {ev['summary']}"
                        ).strip()
                        for ev in item["evidence"]
                    )
                ),
                "true" if item["reported"] else "false",
                _csv_safe(item["retest_outcome"]),
                "true" if meta["draft"] else "false",
                _csv_safe(meta["version"]),
                _csv_safe(meta["schema_version"]),
                _csv_safe(meta["generated_at"]),
            ]
        )
    return _mask(buffer.getvalue())


def _sarif_rule_id(item: dict[str, Any]) -> str:
    if item.get("cwe"):
        return str(item["cwe"])
    slug = re.sub(r"[^a-z0-9]+", "-", str(item.get("bug_class") or "").lower()).strip("-")
    return f"kaiken-{slug}" if slug else "kaiken-security-finding"


def _cwe_number(cwe: str) -> str:
    return cwe.split("-", 1)[1]


def _cwe_tags(cwe: str) -> list[str]:
    number = _cwe_number(cwe)
    return ["security", "kaiken", cwe, f"external/cwe/cwe-{int(number):03d}"]


def _finding_fingerprint(item: dict[str, Any]) -> str:
    fingerprint = _text(item.get("fingerprint"))
    if fingerprint:
        return fingerprint
    parts = item.get("fingerprint_parts")
    if isinstance(parts, dict) and parts:
        return _hash_parts(parts)
    return _hash_parts(
        {
            "class": item.get("bug_class", ""),
            "host": "",
            "route": item.get("target", ""),
            "parameter": "",
        }
    )


def _sarif_rule(rule_id: str, item: dict[str, Any], draft: bool) -> dict[str, Any]:
    cwe = str(item.get("cwe") or "")
    bug_class = str(item.get("bug_class") or "")
    if cwe and bug_class:
        label = f"{cwe}: {bug_class}"
    elif cwe:
        label = cwe
    elif bug_class:
        label = bug_class
    else:
        label = "Security finding"
    help_uri = (
        f"https://cwe.mitre.org/data/definitions/{int(_cwe_number(cwe))}.html"
        if cwe
        else "https://github.com/GotiqLab/kaiken"
    )
    help_text = (
        "Review this finding in the Kaiken report, verify the recorded request and response, "
        "and apply the fix. " + GITHUB_LOCATION_NOTE
    )
    if cwe:
        help_text += f" CWE reference: {help_uri}"
    properties: dict[str, Any] = {
        "tags": _cwe_tags(cwe) if cwe else ["security", "kaiken"],
        "draft": draft,
    }
    if cwe:
        properties["cwe"] = cwe
    return {
        "id": rule_id,
        "name": rule_id,
        "shortDescription": {"text": label},
        "fullDescription": {
            "text": (
                f"{label}. Kaiken finding for rule {rule_id}. "
                "SARIF results include a physicalLocation only when a real file and line are "
                "recorded; web findings use logicalLocations only."
            )
        },
        "helpUri": help_uri,
        "help": {"text": help_text},
        "properties": properties,
    }


def sarif_report(case: dict[str, Any]) -> str:
    """SARIF 2.1.0 for proven findings, with draft state and fixed findings marked."""
    items = findings(case)
    meta = _export_meta(case)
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
        rule_id = _sarif_rule_id(item)
        if rule_id not in rules:
            rules[rule_id] = _sarif_rule(rule_id, item, meta["draft"])
        rule = rules[rule_id]
        score = item.get("cvss_score")
        if isinstance(score, (int, float)):
            rule_props = rule["properties"]
            existing = rule_props.get("security-severity")
            existing_score = float(existing) if isinstance(existing, str) else -1.0
            if float(score) > existing_score:
                rule_props["security-severity"] = f"{float(score):.1f}"
                rule_props["cvss"] = item.get("cvss", "")
                rule_props["cvss_score"] = score
                rule_props["cvss_rating"] = item.get("cvss_rating", "")
        message = _text(item["title"]) or "Proven security finding"
        if item["proof"]:
            message += f": {item['proof']}"
        if item["severity_reason"]:
            message += f" | Reason: {item['severity_reason']}"
        statements = item.get("evidence_statements") or []
        if statements:
            unique = list(dict.fromkeys(statements))
            message += " | Evidence: " + "; ".join(unique)
        if item.get("file") and item.get("line"):
            location: dict[str, Any] = {
                "physicalLocation": {
                    "artifactLocation": {"uri": item["file"]},
                    "region": {"startLine": item["line"]},
                }
            }
            has_physical = True
        else:
            location = {"logicalLocations": [{"fullyQualifiedName": item["target"] or "target"}]}
            has_physical = False
        properties: dict[str, Any] = {
            "case_id": case.get("id", ""),
            "hypothesis_id": item["id"],
            "severity": item["severity"],
            "severity_reason": item["severity_reason"],
            "reported": item["reported"],
            "status": item["status"],
            "retest_outcome": item["retest_outcome"],
            "draft": meta["draft"],
            "evidence_ids": item["evidence_ids"],
            "evidence_statements": item.get("evidence_statements", []),
            "cwe": item.get("cwe", ""),
            "cvss": item.get("cvss", ""),
            "cvss_score": item.get("cvss_score"),
            "cvss_rating": item.get("cvss_rating", ""),
            "file": item.get("file", ""),
            "line": item.get("line"),
            "has_physical_location": has_physical,
            "grants": item.get("grants", []),
            "needs": item.get("needs", []),
            "fingerprint": item.get("fingerprint", ""),
            "fingerprint_parts": item.get("fingerprint_parts", {}),
            "fingerprint_gaps": item.get("fingerprint_gaps", []),
            "proof_hash": item.get("proof_hash", ""),
            "known": bool(item.get("known")),
            "expected": bool(item.get("expected")),
            "known_note": item.get("known_note", ""),
        }
        result: dict[str, Any] = {
            "ruleId": rule_id,
            "level": level_map.get(item["severity"], "note"),
            "message": {"text": message},
            "locations": [location],
            "partialFingerprints": {"kaikenFinding/v1": _finding_fingerprint(item)},
            "properties": properties,
        }
        if item["status"] == "fixed":
            result["baselineState"] = "absent"
            result["suppressions"] = [
                {
                    "kind": "external",
                    "justification": (
                        f"Retest outcome: {item['retest_outcome'] or 'not_reproduced'}"
                    ),
                }
            ]
        results.append(result)
    payload = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Kaiken",
                        "version": __version__,
                        "informationUri": "https://github.com/GotiqLab/kaiken",
                        "rules": list(rules.values()),
                    }
                },
                "properties": {
                    "draft": meta["draft"],
                    "schema_version": meta["schema_version"],
                    "generated_at": meta["generated_at"],
                    "case_id": case.get("id", ""),
                    "github_code_scanning_note": GITHUB_LOCATION_NOTE,
                },
                "results": results,
            }
        ],
    }
    return _mask(json.dumps(payload, indent=2, ensure_ascii=False) + "\n")


def export_content(case: dict[str, Any], fmt: str = "md") -> str:
    clean = (fmt or "md").strip().lower()
    if clean in ("md", "markdown"):
        return render_report(case)
    if clean == "html":
        return render_html(case)
    if clean == "json":
        return findings_json(case)
    if clean == "sarif":
        return sarif_report(case)
    if clean == "csv":
        return findings_csv(case)
    if clean == "coverage":
        from kaiken.coverage import export_coverage

        return _mask(export_coverage(case))
    raise HarnessError(
        f"unknown export format {fmt!r}. Use md, json, sarif, csv, html or coverage."
    )
