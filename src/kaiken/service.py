"""The harness service: one API used by the CLI, MCP server and own agent loop."""

from __future__ import annotations

import contextlib
import functools
import hashlib
import json
import math
import re
import unicodedata
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from typing import Any, TypeVar
from urllib.parse import urlsplit

from kaiken import canaries
from kaiken.auth import RESERVED_IDENTITIES, identity_names
from kaiken.chains import normalize_powers
from kaiken.coach import doubt_hints, render_explain, render_next, render_status
from kaiken.coverage import route_coverage
from kaiken.created import created_match as created_match
from kaiken.created import created_url, reply_says_created, run_created
from kaiken.errors import HarnessError
from kaiken.fingerprint import (
    finding_fingerprint,
    known_targets,
    normalize_known_entry,
    proof_hash,
    proof_quality,
    sibling_hint,
)
from kaiken.gates import (
    RISKS,
    SEVERITIES,
    CheckResult,
    GateResult,
    evaluate_stage,
    hypothesis_fingerprint,
    target_problem,
)
from kaiken.playbook import (
    index_of,
    is_optional_for,
    next_stage_id,
    stage_by_id,
    stage_ids,
    stages,
    validate_mode,
)
from kaiken.redact import mask_exchange_snapshot
from kaiken.report import (
    normalize_cwe,
    normalize_file,
    normalize_finding_field,
    normalize_line,
    parse_cvss_vector,
    render_report,
    validate_location,
)
from kaiken.secretscan import find_secret_patterns
from kaiken.store import (
    RESERVED_FIELDS,
    Store,
    now_iso,
    parse_value,
    path_parts,
    read_jsonl,
)
from kaiken.surface import (
    MAX_ENDPOINT_TESTS,
    MAX_ENDPOINTS,
    MAX_REASON_CHARS,
    WRITE_METHODS,
    auto_skip_reason,
    classify_http_result,
    is_template,
    keep_tests,
    ledger,
    match_endpoints,
    normalize_path,
    summarize,
    untested,
)

_F = TypeVar("_F", bound=Callable[..., Any])

# Approval scopes that are not a hypothesis id, and what a person agrees to.
WIDE_APPROVALS = {
    "fix": "Marking a fix as applied in this case.",
    "http-write": "State-changing HTTP requests (POST, PUT, PATCH, DELETE) to every in-scope target.",
    "active-tests": "Every active test in this case, including ones added later. No write tests.",
    "write-tests": "Every active and write test in this case, including ones added later.",
    "shell-network": (
        "Sandbox shell and Python traffic to in-scope hosts. That traffic is not checked for "
        "method or approval, and each connection uses one request from the budget."
    ),
}
APPROVAL_FIELDS = ("title", "risk", "bug_class", "target", "why", "impact", "test_plan")
EVIDENCE_ROLES = ("normal", "attack", "control", "repeat")
ENGINE_VERDICTS = ("confirmed", "not_confirmed", "unclear")
_CHECKER_NAME = re.compile(r"^[a-z][a-z0-9_]{1,40}$")
_REQUEST_ID_TOKEN = re.compile(r"\bREQ-\d+\b", re.IGNORECASE)
MAX_CODE_LINES = 200
MAX_CODE_QUOTE_CHARS = 20_000
MAX_SURFACE_LEADS = 300
MAX_SCANNER_RUNS = 20
SURFACE_LEAD_LABEL = "Lead, not proof"
VERIFY_OUTCOMES = ("reproduced", "not_reproduced", "unclear")
VERIFY_FACTS = (
    "who_controls_input",
    "what_they_could_already_do",
    "what_bug_adds",
    "who_is_hurt",
    "what_must_be_true_first",
)


def _clip(text: Any, limit: int = 4000) -> str:
    value = text if isinstance(text, str) else ""
    return value[:limit] + ("... [cut]" if len(value) > limit else "")


def _log_entry_for(case: dict[str, Any], store: Store, request_id: str) -> dict[str, Any] | None:
    path = store.evidence_path()
    if not path.is_file():
        return None
    store.assert_state_path(path)
    wanted = request_id.strip().upper()
    case_id = case.get("id")
    found: dict[str, Any] | None = None
    try:
        for entry in read_jsonl(path, containing=json.dumps(wanted)):
            if entry.get("id") == wanted and entry.get("case", case_id) == case_id:
                found = entry
    except OSError:
        return None
    return found


def _exchange_snapshot(
    entry: dict[str, Any], hash_key: str | bytes | None = None
) -> dict[str, Any]:
    raw_request = entry.get("request")
    request = raw_request if isinstance(raw_request, dict) else {}
    request_body = request.get("body")
    snapshot: dict[str, Any] = {
        "request": {
            "method": str(request.get("method") or ""),
            "url": str(request.get("url") or ""),
            "headers": dict(request.get("headers") or {})
            if isinstance(request.get("headers"), dict)
            else {},
            "body": request_body if isinstance(request_body, str) else "",
        }
    }
    if isinstance(entry.get("ts"), str) and entry.get("ts"):
        snapshot["ts"] = entry["ts"]
    raw_response = entry.get("response")
    if isinstance(raw_response, dict):
        headers = raw_response.get("headers")
        response_body = raw_response.get("body")
        snapshot["response"] = {
            "status": raw_response.get("status"),
            "headers": dict(headers) if isinstance(headers, dict) else {},
            "body": response_body if isinstance(response_body, str) else "",
        }
    raw_error = entry.get("error")
    if raw_error:
        snapshot["error"] = raw_error if isinstance(raw_error, str) else ""
    # Mask headers and bodies before clipping, so a secret can never reach the
    # case file raw or cut in the middle.
    masked = mask_exchange_snapshot(snapshot, hash_key=hash_key)
    masked_request = masked.get("request")
    if isinstance(masked_request, dict):
        masked_request["body"] = _clip(masked_request.get("body"))
    masked_response = masked.get("response")
    if isinstance(masked_response, dict):
        masked_response["body"] = _clip(masked_response.get("body"))
    if "error" in masked:
        masked["error"] = _clip(masked.get("error"))
    return masked


OBJECT_ROOTS = {"target", "scope", "map", "report", "fix", "retest", "retro"}
EDITABLE_ROOTS = {"title", *OBJECT_ROOTS}
LIST_FIELDS = {
    "scope.allow",
    "scope.deny",
    "scope.rules",
    "scope.identities",
    "map.assets",
    "map.entrypoints",
    "map.trust_boundaries",
    "report.steps",
    "report.coverage",
    "report.evidence_ids",
    "retest.evidence_ids",
}
BOOL_FIELDS = {
    "report.private",
    "fix.applied",
    "retest.poc_passed",
    "retest.property_passed",
}
ADDABLE_LISTS = {
    "scope.allow",
    "scope.deny",
    "scope.rules",
    "scope.identities",
    "map.assets",
    "map.entrypoints",
    "map.trust_boundaries",
    "report.steps",
    "report.coverage",
}
PLAIN_TEXT_LIST_FIELDS = {
    "report.steps",
    "report.evidence_ids",
    "report.coverage",
    "retest.evidence_ids",
}
# Plain text becomes one item per line. JSON lists keep their items as they are.
MAP_TEXT_LIST_FIELDS = {"map.assets", "map.entrypoints", "map.trust_boundaries"}
# A longer gate warning is shown in full once, then by its first sentence while unchanged.
REPEAT_NOTE_CHARS = 240
MAX_SKIP_IDS = 25
BUDGET_FIELDS = ("max_requests", "max_minutes", "max_usd")
EVIDENCE_ENTRY_FIELDS = {
    "kind",
    "summary",
    "reference",
    "request_id",
    "role",
    "account",
    "hypothesis_id",
    "redacted",
    "file",
    "start_line",
    "end_line",
    "quote",
}
_LIST_BULLET = re.compile(r"^(?:[-*\u2022]+|\(?\d+[.)])\s+")


def parse_text_list(value: Any) -> list[str]:
    """Turn a list, a JSON list string or plain text lines into a list of strings.

    Plain text is split on lines. Leading bullets such as "-", "*" and numbered
    prefixes such as "1." or "1)" are removed.
    """
    if value is None:
        return []
    if isinstance(value, list):
        return [str(item).strip() for item in value if str(item).strip()]
    if not isinstance(value, str):
        text = str(value).strip()
        return [text] if text else []
    raw = value.strip()
    if not raw:
        return []
    if raw.startswith("["):
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError:
            parsed = None
        if isinstance(parsed, list):
            return [str(item).strip() for item in parsed if str(item).strip()]
    items: list[str] = []
    for line in value.splitlines():
        cleaned = _LIST_BULLET.sub("", line.strip()).strip()
        if cleaned:
            items.append(cleaned)
    return items


def parse_evidence_ids(value: Any) -> list[str]:
    """Parse evidence ids from a list, JSON list, lines, comma or space separated text."""
    ids: list[str] = []
    for chunk in parse_text_list(value):
        for part in chunk.replace(" ", ",").split(","):
            part = part.strip()
            if part and part not in ids:
                ids.append(part)
    return ids


def _json_string_scalar(raw: Any) -> bool:
    """True when raw text is a quoted JSON string scalar such as '\"text\"'."""
    if not isinstance(raw, str):
        return False
    text = raw.strip()
    if len(text) < 2 or not (text.startswith('"') and text.endswith('"')):
        return False
    try:
        return isinstance(json.loads(text), str)
    except json.JSONDecodeError:
        return False


def _normalize_report_lists(value: dict[str, Any]) -> dict[str, Any]:
    out = dict(value)
    for key, raw in value.items():
        if key in ("cvss_score", "cvss_rating"):
            raise HarnessError(
                f"report.{key} is computed by Kaiken from cvss; set report.cvss instead."
            )
        if key in ("cwe", "cvss", "file", "line"):
            out[key] = normalize_finding_field(key, raw)
        elif key == "evidence_ids" and isinstance(raw, str):
            out[key] = parse_evidence_ids(raw)
        elif key in ("steps", "coverage") and isinstance(raw, str):
            out[key] = parse_text_list(raw)
        elif key == "private" and not isinstance(raw, bool):
            raise HarnessError("report.private must be true or false.")
    if "line" in out and not _text_value(out.get("file")):
        raise HarnessError("report.line needs report.file, for example report.file src/app.py.")
    return out


def _text_value(value: Any) -> str:
    return value.strip() if isinstance(value, str) else ""


def _normalize_newlines(text: str) -> str:
    return text.replace("\r\n", "\n").replace("\r", "\n")


def _validate_code_evidence(
    root: str | Path, file: Any, start_line: Any, end_line: Any, quote: Any
) -> dict[str, Any]:
    """Check a code quote against the exact file lines. Only newlines are normalized."""
    from kaiken.filesafety import resolve_project_file

    if not isinstance(file, str) or not file.strip():
        raise HarnessError("code evidence needs file, start_line, end_line and quote.")
    if isinstance(start_line, bool) or not isinstance(start_line, int):
        raise HarnessError(
            "code evidence needs a line range: start_line and end_line are required."
        )
    if isinstance(end_line, bool) or not isinstance(end_line, int):
        raise HarnessError(
            "code evidence needs a line range: start_line and end_line are required."
        )
    if start_line < 1 or end_line < start_line:
        raise HarnessError(
            "code evidence line range is invalid: start_line must be 1 or more and end_line "
            "must be at least start_line."
        )
    if end_line - start_line + 1 > MAX_CODE_LINES:
        raise HarnessError(f"code evidence line range is too large (max {MAX_CODE_LINES} lines).")
    if not isinstance(quote, str) or not quote:
        raise HarnessError("code evidence needs a non-empty exact quote.")
    quote_norm = _normalize_newlines(quote)
    if len(quote_norm) > MAX_CODE_QUOTE_CHARS:
        raise HarnessError(
            f"code evidence quote is too large (max {MAX_CODE_QUOTE_CHARS} characters)."
        )
    path = resolve_project_file(Path(root), file.strip(), kind="code file")
    root_path = Path(root).resolve()
    rel = path.resolve().relative_to(root_path).as_posix()
    try:
        data = path.read_bytes()
    except OSError as exc:
        raise HarnessError(f"could not read {rel}: {exc}") from None
    if b"\x00" in data[:4096]:
        raise HarnessError(f"refused: {rel} looks like a binary file")
    text = _normalize_newlines(data.decode("utf-8", errors="replace"))
    lines = text.split("\n")
    if lines and lines[-1] == "" and text.endswith("\n"):
        lines = lines[:-1]
    if end_line > len(lines):
        raise HarnessError(
            f"code evidence line range {start_line}-{end_line} is past the end of {rel} "
            f"({len(lines)} lines)."
        )
    expected = "\n".join(lines[start_line - 1 : end_line])
    if expected != quote_norm:
        raise HarnessError(
            f"code quote does not match {rel} lines {start_line}-{end_line}. "
            "Quote the exact text without changing it."
        )
    return {
        "file": rel,
        "start_line": start_line,
        "end_line": end_line,
        "quote": quote_norm,
        "reference": f"{rel}:{start_line}-{end_line}",
    }


def _optional_finding_metadata(
    *, cwe: Any = "", cvss: Any = "", file: Any = "", line: Any = None
) -> dict[str, Any]:
    data: dict[str, Any] = {}
    if cwe not in ("", None):
        data["cwe"] = normalize_cwe(cwe)
    if cvss not in ("", None):
        data["cvss"] = parse_cvss_vector(cvss)["vector"]
    if file not in ("", None):
        data["file"] = normalize_file(file)
    if line not in (None, ""):
        data["line"] = normalize_line(line)
    return data


def _apply_finding_metadata(
    root: str | Path, item: dict[str, Any], extras: dict[str, Any], *, context: str
) -> None:
    """Apply optional finding metadata, checking that any file and line are real."""
    if "file" in extras and "line" not in extras:
        # A new file invalidates an old line from another file.
        item.pop("line", None)
    if "line" in extras and not (_text_value(extras.get("file")) or _text_value(item.get("file"))):
        raise HarnessError(f"line requires file, for example {context} file='src/app.py', line=42.")
    if "file" in extras or "line" in extras:
        file_text = extras.get("file", item.get("file"))
        line_val = extras.get("line", item.get("line"))
        rel, line_no = validate_location(root, file_text, line_val)
        item["file"] = rel
        if line_no is not None:
            item["line"] = line_no
        else:
            item.pop("line", None)
    for key in ("cwe", "cvss"):
        if key in extras:
            item[key] = extras[key]


def _plain(value: Any) -> str:
    """One line without control characters, so case text cannot fake or hide a prompt."""
    text = " ".join(str(value if value is not None else "").split())
    return "".join("?" if unicodedata.category(c).startswith("C") else c for c in text)


def _locked(method: _F) -> _F:
    @functools.wraps(method)
    def wrapper(self: Harness, *args: Any, **kwargs: Any) -> Any:
        with self.store.edit_lock():
            return method(self, *args, **kwargs)

    return wrapper  # type: ignore[return-value]


def _skipped_stages(case: dict[str, Any]) -> set[str]:
    raw = case.get("skipped")
    items: list[Any] = raw if isinstance(raw, list) else []
    return {str(item.get("stage")) for item in items if isinstance(item, dict)}


def _history_blockers(
    case: dict[str, Any], current: str, *, root: str | Path | None = None
) -> list[str]:
    skipped = _skipped_stages(case)
    problems: list[str] = []
    for stage_id in stage_ids():
        if stage_id == current:
            break
        if stage_id in skipped:
            continue
        result = evaluate_stage({**case, "stage": stage_id}, root=root)
        for blocker in result.blockers:
            problems.append(f"stage {stage_id}: {blocker.message}")
    return problems


def _gate_dict(gate: GateResult) -> dict[str, Any]:
    return {
        "passed": gate.passed,
        "blockers": [{"id": c.id, "message": c.message} for c in gate.blockers],
        "warnings": [{"id": c.id, "message": c.message} for c in gate.warnings],
    }


def _gate_line(gate: GateResult) -> str:
    if gate.passed:
        return "Gate: PASS" + (f" ({len(gate.warnings)} warning(s))" if gate.warnings else "")
    return f"Gate: BLOCKED ({len(gate.blockers)} blocker(s))"


def _proof_refused_for(gate: GateResult, hypothesis_id: str) -> bool:
    check = gate.check("prove.evidence")
    if check is None or check.ok or check.level != "blocker":
        return False
    hid = str(hypothesis_id)
    for segment in check.message.split("; "):
        part = segment.strip()
        if part.startswith(f"{hid} ") or part.endswith(f" on {hid} has no summary"):
            return True
    return False


def _validate_threat_model(value: Any) -> None:
    if value is None:
        return
    if not isinstance(value, dict):
        raise HarnessError(
            "map.threat_model must be a JSON object with attacker and critical text."
        )
    unknown = set(value) - {"attacker", "critical"}
    if unknown:
        raise HarnessError(
            "unknown map.threat_model field(s): "
            + ", ".join(sorted(str(x) for x in unknown))
            + ". Use attacker and critical."
        )
    for key in ("attacker", "critical"):
        if key not in value:
            continue
        item = value.get(key)
        if not isinstance(item, str):
            raise HarnessError(f"map.threat_model.{key} must be text.")
        if len(item) > 4000:
            raise HarnessError(f"map.threat_model.{key} must be at most 4000 characters.")


def scope_request_summary(case: dict[str, Any], *, limit: int = 20) -> list[dict[str, Any]]:
    """Scope requests recorded on the case, oldest first, bounded."""
    raw = case.get("scope_requests")
    if not isinstance(raw, list):
        return []
    out = [item for item in raw if isinstance(item, dict)]
    return out[-limit:] if limit > 0 else out


def created_summary_lines(case: dict[str, Any], *, limit: int = 20) -> list[str]:
    """One line per object the test created, for status, close and report summaries."""
    items = case.get("created")
    if not isinstance(items, list) or not items:
        return []
    lines: list[str] = []
    for entry in items[:limit]:
        if not isinstance(entry, dict):
            continue
        line = f"{entry.get('id', '?')}: {entry.get('description', 'created object')}"
        if entry.get("url"):
            line += f" ({entry['url']})"
        if entry.get("request_id"):
            line += f" request={entry['request_id']}"
        lines.append(line)
    if len(items) > limit:
        lines.append(f"... and {len(items) - limit} more")
    return lines


class Harness:
    """Stateful facade over the store, playbook and gates."""

    def __init__(self, root: str | Path = ".", *, case_id: str | None = None) -> None:
        self.store = Store(root)
        self.case_id = case_id
        self._shown_notes: dict[tuple[str, str], str] = {}

    def for_case(self, case_id: str) -> Harness:
        """A harness pinned to one case, so switching the active case cannot redirect a run."""
        return Harness(self.store.root, case_id=case_id)

    # ---- setup ---------------------------------------------------------

    def is_initialized(self) -> bool:
        return self.store.is_initialized()

    @_locked
    def init(
        self, *, name: str | None = None, track: str = "engineer", mode: str = "guided"
    ) -> dict[str, Any]:
        return self.store.initialize(name=name, track=track, mode=mode)

    def ensure(self) -> dict[str, Any]:
        return self.store.ensure_initialized()

    @_locked
    def new_case(
        self, *, title: str | None = None, track: str | None = None, mode: str | None = None
    ) -> dict[str, Any]:
        return self.store.new_case(title=title, track=track, mode=mode)

    def list_cases(self) -> list[dict[str, Any]]:
        return self.store.list_cases()

    @_locked
    def use_case(self, case_id: str) -> None:
        self.store.set_active_case(case_id)

    def case(self) -> dict[str, Any]:
        return self.store.load_case(self.case_id)

    @_locked
    def lock_scope(self) -> None:
        """Persist that this case's scope can no longer be edited by an agent.

        A copied scope or a session that sent its first request keeps this lock
        with the case, so a server restart does not open the scope again.
        """
        case = self.case()
        if case.get("scope_locked") is True:
            return
        case["scope_locked"] = True
        self.store.append_audit(case, "lock_scope", "scope locked")
        self.store.save_case(case)

    # ---- read ----------------------------------------------------------

    def gate(self, case: dict[str, Any] | None = None) -> GateResult:
        return evaluate_stage(case or self.case(), root=self.store.root)

    def status(self) -> dict[str, Any]:
        case = self.case()
        gate = self.gate(case)
        stage = stage_by_id(str(case.get("stage", "scope")))
        order = stages()
        return {
            "case_id": case.get("id"),
            "title": case.get("title"),
            "track": case.get("track"),
            "mode": case.get("mode"),
            "status": case.get("status"),
            "stage": stage["id"],
            "stage_title": stage["title"],
            "stage_number": index_of(stage["id"]) + 1,
            "stage_count": len(order),
            "gate": _gate_dict(gate),
            "case_file": self.store.case_file(str(case.get("id", ""))),
        }

    def status_text(self) -> str:
        case = self.case()
        gate = self.gate(case)
        return render_status(case, gate, self.store)

    def next_text(self, *, force_guided: bool = False) -> str:
        case = self.case()
        gate = self.gate(case)
        return render_next(case, gate, self.store, force_guided=force_guided)

    def explain(self, stage_id: str) -> str:
        return render_explain(stage_id)

    def report_markdown(self) -> str:
        return render_report(self.case())

    # ---- edit ----------------------------------------------------------

    def _editable_case(self) -> dict[str, Any]:
        case = self.case()
        if case.get("status") == "closed":
            raise HarnessError("This case is closed. Start a new case with `kaiken new`.")
        return case

    def _doubt_suffix(self, case: dict[str, Any]) -> str:
        hints = doubt_hints(case, path=str(self.store.root))
        return "\n" + "\n".join(hints) if hints else ""

    def forget_shown_notes(self) -> None:
        """Show every gate warning in full again, for example after a context trim."""
        self._shown_notes.clear()

    def _gate_suffix(self, case: dict[str, Any], gate: GateResult) -> str:
        """Blockers in full, and each long warning in full only when it is new or changed."""
        warnings: list[CheckResult] = []
        for item in gate.warnings:
            key = (str(case.get("id", "")), item.id)
            repeated = self._shown_notes.get(key) == item.message
            self._shown_notes[key] = item.message
            if repeated and len(item.message) > REPEAT_NOTE_CHARS:
                first = item.message.split(". ", 1)[0][:REPEAT_NOTE_CHARS]
                item = replace(
                    item, message=f"{first}. [unchanged; kaiken_check shows the full note]"
                )
            warnings.append(item)
        return _blocker_suffix(gate, warnings)

    def _edit_result(self, case: dict[str, Any], message: str) -> str:
        self.store.save_case(case)
        gate = self.gate(case)
        return (
            f"{message}\n{_gate_line(gate)}{self._gate_suffix(case, gate)}"
            f"{self._doubt_suffix(case)}"
        )

    @_locked
    def start_time_budget_clock(self) -> None:
        """Start usage.started_at now if a time budget is set and not yet started.

        A scan case gets scope.budget.max_minutes at creation, but usage.started_at
        is otherwise set only on the first HTTP request. Starting it here makes a
        budgeted case resumable even when it is interrupted before any request. A
        case with no time budget, or one already started, is left unchanged.
        """
        case = self._editable_case()
        budget = case.get("scope", {}).get("budget", {})
        minutes = budget.get("max_minutes") if isinstance(budget, dict) else None
        if not isinstance(minutes, (int, float)) or isinstance(minutes, bool) or minutes <= 0:
            return
        usage = case.get("usage")
        if not isinstance(usage, dict):
            usage = {}
            case["usage"] = usage
        if isinstance(usage.get("started_at"), str) and usage["started_at"].strip():
            return  # already started
        usage["started_at"] = now_iso()
        self.store.save_case(case)

    def _apply_set(self, case: dict[str, Any], field: str, value: Any) -> str:
        """Validate and apply one case field edit in memory. Returns the canonical path."""
        raw_is_text = isinstance(value, str)
        parsed = parse_value(value) if raw_is_text else value
        parts = path_parts(field)
        if not parts:
            raise HarnessError("empty field path")
        root = parts[0]
        if root in RESERVED_FIELDS:
            # Raises the standard "managed by the harness" message.
            self.store.set_path(case, field, parsed)
        if root == "hypotheses":
            raise HarnessError(
                "hypotheses are changed with `kaiken hypothesis add`, `kaiken prove` and `kaiken resolve`, not generic set."
            )
        if root == "evidence":
            if not (len(parts) == 3 and parts[2] == "redacted"):
                raise HarnessError(
                    "evidence items are added with `kaiken evidence add`. Only evidence.<id>.redacted can be set."
                )
            if not isinstance(parsed, bool):
                raise HarnessError("redacted must be true or false.")
            canonical = f"evidence.{parts[1]}.redacted"
            self.store.set_path(case, canonical, parsed)
            self.store.append_audit(case, "set", canonical)
            return canonical
        if root not in EDITABLE_ROOTS:
            valid = ", ".join(sorted(EDITABLE_ROOTS))
            raise HarnessError(
                f"unknown case field {root!r}. Valid editable fields: {valid}; "
                "evidence.<id>.redacted; hypotheses use `kaiken hypothesis add`, `kaiken prove` and "
                "`kaiken resolve`."
            )
        canonical = ".".join(parts)
        if len(parts) == 1 and root in OBJECT_ROOTS and not isinstance(parsed, dict):
            raise HarnessError(f"{root} must be a JSON object.")
        if canonical == "scope.budget" and not isinstance(parsed, dict):
            raise HarnessError(
                "scope.budget must be a JSON object. Pass a JSON object, or set one field with "
                "`kaiken set scope.budget.max_requests 40`."
            )
        if canonical.startswith("scope.budget."):
            if len(parts) != 3 or parts[2] not in BUDGET_FIELDS:
                raise HarnessError(
                    "scope.budget fields are: "
                    + ", ".join(f"scope.budget.{key}" for key in BUDGET_FIELDS)
                )
            if isinstance(parsed, bool):
                raise HarnessError(f"{canonical} must be a positive number, not true or false.")
            if not isinstance(parsed, (int, float)) or not math.isfinite(parsed) or parsed <= 0:
                raise HarnessError(f"{canonical} must be a positive number.")
        if canonical in LIST_FIELDS:
            if (
                canonical in PLAIN_TEXT_LIST_FIELDS
                and raw_is_text
                and isinstance(value, str)
                and not _json_string_scalar(value)
            ):
                parsed = (
                    parse_evidence_ids(value)
                    if canonical.endswith("evidence_ids")
                    else parse_text_list(value)
                )
            elif (
                canonical in MAP_TEXT_LIST_FIELDS
                and isinstance(value, str)
                and isinstance(parsed, str)
                and not _json_string_scalar(value)
            ):
                parsed = parse_text_list(value) or parsed
            if not isinstance(parsed, list):
                if canonical in ADDABLE_LISTS:
                    hint = (
                        f' Pass a JSON list such as ["item"], or add one item with '
                        f"`kaiken add {canonical} <value>`."
                    )
                else:
                    hint = (
                        ' Pass a JSON list such as ["item"], or plain text with one item per line.'
                    )
                raise HarnessError(f"{canonical} must be a list.{hint}")
        if canonical in BOOL_FIELDS and not isinstance(parsed, bool):
            raise HarnessError(f"{canonical} must be true or false.")
        if canonical == "title" and not isinstance(parsed, (str, int, float)):
            raise HarnessError("title must be text.")
        if canonical == "report" and isinstance(parsed, dict):
            parsed = _normalize_report_lists(parsed)
            raw_report = case.get("report")
            # Given fields change and the others stay. An empty object clears the report.
            kept = raw_report if isinstance(raw_report, dict) and parsed else {}
            if "file" in parsed or "line" in parsed:
                rel, line_no = validate_location(
                    self.store.root, parsed.get("file"), parsed.get("line", kept.get("line"))
                )
                parsed["file"] = rel
                if line_no is not None:
                    parsed["line"] = line_no
                else:
                    parsed.pop("line", None)
            parsed = {**kept, **parsed}
        if root == "report" and len(parts) == 2:
            report_key = parts[1]
            if report_key in ("cvss_score", "cvss_rating"):
                raise HarnessError(
                    f"report.{report_key} is computed by Kaiken from cvss; set report.cvss instead."
                )
            if report_key in ("cwe", "cvss", "file", "line"):
                normalized = normalize_finding_field(report_key, parsed)
                current_report = case.get("report")
                prospective = dict(current_report) if isinstance(current_report, dict) else {}
                prospective[report_key] = normalized
                if "line" in prospective and not _text_value(prospective.get("file")):
                    raise HarnessError(
                        "report.line needs report.file, for example report.file src/app.py."
                    )
                if report_key in ("file", "line"):
                    rel, line_no = validate_location(
                        self.store.root, prospective.get("file"), prospective.get("line")
                    )
                    if report_key == "file":
                        normalized = rel
                    elif line_no is not None:
                        normalized = line_no
                parsed = normalized
        if canonical == "map.threat_model" or canonical.startswith("map.threat_model."):
            if canonical == "map.threat_model":
                _validate_threat_model(parsed)
            else:
                if len(parts) != 3 or parts[2] not in ("attacker", "critical"):
                    raise HarnessError("map.threat_model fields are: attacker, critical.")
                raw_map = case.get("map")
                current_map = raw_map if isinstance(raw_map, dict) else {}
                raw_threat = current_map.get("threat_model")
                current_threat = raw_threat if isinstance(raw_threat, dict) else {}
                prospective = dict(current_threat)
                prospective[parts[2]] = parsed
                _validate_threat_model(prospective)
        if canonical == "map" and isinstance(parsed, dict) and "threat_model" in parsed:
            _validate_threat_model(parsed.get("threat_model"))
        if canonical == "scope.roe" or canonical.startswith("scope.roe."):
            from kaiken.roe import validate_roe

            if canonical == "scope.roe":
                validate_roe(parsed)
            else:
                if len(parts) != 3:
                    raise HarnessError(
                        "scope.roe fields are: hours, max_requests_per_minute, forbidden."
                    )
                raw_scope = case.get("scope")
                current_scope = raw_scope if isinstance(raw_scope, dict) else {}
                raw_roe = current_scope.get("roe")
                current_roe = raw_roe if isinstance(raw_roe, dict) else {}
                prospective = dict(current_roe)
                prospective[parts[2]] = parsed
                validate_roe(prospective)
        if canonical == "scope.marker" or canonical.startswith("scope.marker."):
            from kaiken.marker import validate_marker

            if canonical == "scope.marker":
                validate_marker(parsed)
            else:
                if len(parts) != 3 or parts[2] not in ("enabled", "header"):
                    raise HarnessError("scope.marker fields are: enabled, header.")
                raw_scope = case.get("scope")
                current_scope = raw_scope if isinstance(raw_scope, dict) else {}
                raw_marker = current_scope.get("marker")
                current_marker = raw_marker if isinstance(raw_marker, dict) else {}
                prospective = dict(current_marker)
                prospective[parts[2]] = parsed
                validate_marker(prospective)
        if canonical == "scope.allow":
            from kaiken.scope import validate_allow_entries

            validate_allow_entries(parsed, root=self.store.root)
        if canonical == "scope.deny":
            from kaiken.scope import parse_deny_rules

            parse_deny_rules(parsed)
        if canonical == "scope.identities":
            from kaiken.auth import validate_identities

            validate_identities(parsed)
        if canonical == "scope" and isinstance(parsed, dict):
            from kaiken.auth import validate_identities
            from kaiken.marker import validate_marker
            from kaiken.roe import validate_roe
            from kaiken.scope import parse_deny_rules, validate_allow_entries

            parse_deny_rules(parsed.get("deny"))
            if "allow" in parsed:
                validate_allow_entries(parsed.get("allow"), root=self.store.root)
            if "identities" in parsed:
                validate_identities(parsed.get("identities"))
            if "roe" in parsed:
                validate_roe(parsed.get("roe"))
            if "marker" in parsed:
                validate_marker(parsed.get("marker"))
        if canonical == "retest.run" or canonical.startswith("retest.run."):
            raise HarnessError("retest.run is managed by the harness. Run `kaiken retest` instead.")
        if canonical == "retest" and isinstance(parsed, dict):
            if "run" in parsed:
                raise HarnessError(
                    "retest.run is managed by the harness. Run `kaiken retest` instead."
                )
            raw_outcome = parsed.get("outcome")
            if isinstance(raw_outcome, str):
                parsed = {
                    **parsed,
                    "outcome": raw_outcome.strip().lower().replace(" ", "_"),
                }
        if canonical == "retest.outcome" and isinstance(parsed, str):
            parsed = parsed.strip().lower().replace(" ", "_")
        self.store.set_path(case, canonical, parsed)
        self.store.append_audit(case, "set", canonical)
        return canonical

    @_locked
    def set_field(self, field: str, value: Any) -> str:
        case = self._editable_case()
        raw_map = case.get("map")
        before = dict(raw_map) if isinstance(raw_map, dict) else {}
        canonical = self._apply_set(case, field, value)
        note = ""
        if canonical in MAP_TEXT_LIST_FIELDS:
            old = before.get(canonical.split(".")[1])
            if isinstance(old, list) and old:
                note = f" It replaced {len(old)} earlier item(s); use add to keep them."
        return self._edit_result(case, f"Set {canonical}.{note}")

    @_locked
    def add_item(self, list_field: str, item: Any) -> str:
        case = self._editable_case()
        parsed = parse_value(item) if isinstance(item, str) else item
        parts = path_parts(list_field)
        if not parts:
            raise HarnessError("empty list path")
        if parts[0] in RESERVED_FIELDS:
            # Raises the standard "managed by the harness" message.
            self.store.add_item(case, list_field, parsed)
        if parts[0] in ("hypotheses", "evidence"):
            raise HarnessError(
                f"{parts[0]} items are added with dedicated commands, not generic add."
            )
        canonical = ".".join(parts)
        if canonical not in ADDABLE_LISTS:
            raise HarnessError("list_field must be one of: " + ", ".join(sorted(ADDABLE_LISTS)))
        if canonical == "scope.allow":
            from kaiken.scope import validate_allow_entries

            current = case.get("scope", {}).get("allow", [])
            incoming = parsed if isinstance(parsed, list) else [parsed]
            validate_allow_entries(
                [*(current if isinstance(current, list) else []), *incoming],
                root=self.store.root,
            )
        if canonical == "scope.deny":
            from kaiken.scope import parse_deny_rules

            current = case.get("scope", {}).get("deny", [])
            parse_deny_rules([*(current if isinstance(current, list) else []), parsed])
        if canonical == "scope.identities":
            from kaiken.auth import validate_identities

            current = case.get("scope", {}).get("identities", [])
            incoming = parsed if isinstance(parsed, list) else [parsed]
            validate_identities([*(current if isinstance(current, list) else []), *incoming])
        added = self.store.add_item(case, canonical, parsed)
        self.store.append_audit(case, "add", canonical)
        ident = added.get("id") if isinstance(added, dict) else None
        label = f"{canonical} item {ident}" if ident else f"{canonical} item"
        return self._edit_result(case, f"Added {label}.")

    @staticmethod
    def _require_text(value: str, name: str) -> str:
        text = (value or "").strip() if isinstance(value, str) else ""
        if not text:
            raise HarnessError(f"{name} is required.")
        return text

    @staticmethod
    def _find_hypothesis(case: dict[str, Any], hypothesis_id: str) -> dict[str, Any]:
        for hyp in case.get("hypotheses", []):
            if isinstance(hyp, dict) and str(hyp.get("id")) == str(hypothesis_id):
                return hyp
        raise HarnessError(f"no hypothesis {hypothesis_id!r}")

    def _update_hypothesis_lead(
        self,
        case: dict[str, Any],
        hyp: dict[str, Any],
        *,
        title: str = "",
        bug_class: str = "",
        target: str = "",
        why: str = "",
        impact: str = "",
        test_plan: str = "",
        risk: str = "read_only",
        severity: str = "",
        severity_reason: str = "",
        cwe: str = "",
        cvss: str = "",
        file: str = "",
        line: int | None = None,
        grants: list[str] | str | None = None,
        needs: list[str] | str | None = None,
    ) -> None:
        risk_text = self._require_text(risk, "risk")
        if risk_text not in RISKS:
            raise HarnessError(f"risk must be one of: {', '.join(RISKS)}")
        grant_list = normalize_powers(grants) if grants is not None else []
        need_list = normalize_powers(needs) if needs is not None else []
        if grant_list:
            hyp["grants"] = grant_list
        if need_list:
            hyp["needs"] = need_list
        for key, value in (
            ("title", title),
            ("bug_class", bug_class),
            ("target", target),
            ("why", why),
            ("impact", impact),
            ("test_plan", test_plan),
        ):
            if isinstance(value, str) and value.strip():
                field_text = value.strip()
                if key == "target":
                    problem = target_problem(field_text)
                    if problem:
                        raise HarnessError(problem)
                hyp[key] = field_text
        extras = _optional_finding_metadata(cwe=cwe, cvss=cvss, file=file, line=line)
        _apply_finding_metadata(self.store.root, hyp, extras, context="prove with")
        if isinstance(hyp.get("target"), str):
            problem = target_problem(hyp["target"])
            if problem:
                raise HarnessError(problem)
        existing_risk = str(hyp.get("risk", ""))
        if risk_text != existing_risk and (
            risk_text in ("active", "write") or existing_risk not in ("active", "write")
        ):
            hyp["risk"] = risk_text
        severity_text = severity.strip().lower() if isinstance(severity, str) else ""
        if severity_text:
            if severity_text not in SEVERITIES:
                raise HarnessError(f"severity must be one of: {', '.join(SEVERITIES)}")
            if severity_text != hyp.get("severity"):
                hyp["severity"] = severity_text
                hyp.pop("severity_reason", None)
        reason_text = severity_reason.strip() if isinstance(severity_reason, str) else ""
        if reason_text:
            hyp["severity_reason"] = reason_text
        self.store.append_audit(case, "updated", f"hypothesis {hyp.get('id')}")

    def _add_hypothesis_to(
        self,
        case: dict[str, Any],
        *,
        title: str,
        bug_class: str,
        target: str,
        why: str,
        impact: str,
        test_plan: str,
        risk: str = "read_only",
        severity: str = "",
        cwe: str = "",
        cvss: str = "",
        file: str = "",
        line: int | None = None,
        grants: list[str] | str | None = None,
        needs: list[str] | str | None = None,
    ) -> dict[str, Any]:
        risk_text = self._require_text(risk, "risk")
        if risk_text not in RISKS:
            raise HarnessError(f"risk must be one of: {', '.join(RISKS)}")
        grant_list = normalize_powers(grants)
        need_list = normalize_powers(needs)
        severity_text = severity.strip().lower() if isinstance(severity, str) else ""
        if severity_text and severity_text not in SEVERITIES:
            raise HarnessError(f"severity must be one of: {', '.join(SEVERITIES)}")
        target_text = self._require_text(target, "target")
        problem = target_problem(target_text)
        if problem:
            raise HarnessError(problem)
        item: dict[str, Any] = {
            "title": self._require_text(title, "title"),
            "bug_class": self._require_text(bug_class, "bug_class"),
            "target": target_text,
            "why": self._require_text(why, "why"),
            "impact": self._require_text(impact, "impact"),
            "test_plan": self._require_text(test_plan, "test_plan"),
            "risk": risk_text,
        }
        if severity_text:
            item["severity"] = severity_text
        extras = _optional_finding_metadata(cwe=cwe, cvss=cvss, file=file, line=line)
        _apply_finding_metadata(self.store.root, item, extras, context="add the hypothesis with")
        if grant_list:
            item["grants"] = grant_list
        if need_list:
            item["needs"] = need_list
        added = self.store.add_item(case, "hypotheses", item)
        self.store.append_audit(case, "add", f"hypothesis {added['id']}")
        return added

    @_locked
    def add_hypothesis(
        self,
        *,
        title: str,
        bug_class: str,
        target: str,
        why: str,
        impact: str,
        test_plan: str,
        risk: str = "read_only",
        severity: str = "",
        cwe: str = "",
        cvss: str = "",
        file: str = "",
        line: int | None = None,
        grants: list[str] | str | None = None,
        needs: list[str] | str | None = None,
    ) -> str:
        case = self._editable_case()
        added = self._add_hypothesis_to(
            case,
            title=title,
            bug_class=bug_class,
            target=target,
            why=why,
            impact=impact,
            test_plan=test_plan,
            risk=risk,
            severity=severity,
            cwe=cwe,
            cvss=cvss,
            file=file,
            line=line,
            grants=grants,
            needs=needs,
        )
        return self._edit_result(case, f"Added hypothesis {added['id']}.")

    def _add_evidence_to(
        self,
        case: dict[str, Any],
        *,
        kind: str,
        summary: str,
        reference: str = "",
        hypothesis_id: str = "",
        redacted: bool = False,
        request_id: str = "",
        role: str = "",
        account: str = "",
        engine_from_harness: bool = False,
        file: str = "",
        start_line: int | None = None,
        end_line: int | None = None,
        quote: str = "",
    ) -> dict[str, Any]:
        kind_text = self._require_text(kind, "kind")
        if kind_text.lower().startswith("engine_proof") and not engine_from_harness:
            raise HarnessError(
                "engine_proof evidence is recorded by the harness only when a proof script "
                "or retest run passes its checks."
            )
        if not isinstance(redacted, bool):
            raise HarnessError("redacted must be true or false.")
        linked_id = hypothesis_id.strip() if isinstance(hypothesis_id, str) else ""
        if linked_id:
            # Fail before writing anything when the link points nowhere.
            self._find_hypothesis(case, linked_id)
        kind_text = self._require_text(kind, "kind")
        code_fields: dict[str, Any] = {}
        code_given = bool(file) or start_line is not None or end_line is not None or bool(quote)
        if kind_text.lower() == "code":
            code_fields = _validate_code_evidence(
                self.store.root, file, start_line, end_line, quote
            )
            quote_found = sorted(set(find_secret_patterns(code_fields["quote"])))
            if quote_found:
                raise HarnessError(
                    "code quote looks like it contains a secret ("
                    + ", ".join(quote_found)
                    + "). Remove the secret value before quoting it."
                )
        elif code_given:
            raise HarnessError(
                "code evidence fields (file, start_line, end_line, quote) require kind 'code'."
            )
        summary_text = self._require_text(summary, "summary")
        reference_text = reference.strip() if isinstance(reference, str) else ""
        if code_fields and not reference_text:
            reference_text = str(code_fields["reference"])
        found = sorted(
            set(find_secret_patterns(summary_text) + find_secret_patterns(reference_text))
        )
        if found:
            raise HarnessError(
                "evidence looks like it contains a secret ("
                + ", ".join(found)
                + "). Remove the secret value before adding evidence."
            )
        requested_id = request_id.strip().upper() if isinstance(request_id, str) else ""
        role_text = role.strip().lower() if isinstance(role, str) else ""
        account_text = " ".join(account.split()) if isinstance(account, str) else ""
        if role_text and not requested_id:
            raise HarnessError("role requires a recorded request_id.")
        if role_text and role_text not in EVIDENCE_ROLES:
            raise HarnessError(f"role must be one of: {', '.join(EVIDENCE_ROLES)}")
        if account_text and not requested_id:
            raise HarnessError("account requires a recorded request_id.")
        named_users = identity_names(case)
        if account_text and named_users:
            choices = {name.lower(): name for name in (*named_users, *RESERVED_IDENTITIES)}
            if account_text.lower() not in choices:
                raise HarnessError(
                    f"account {account_text!r} is not a user in scope.identities. Use one of: "
                    f"{', '.join((*named_users, 'operator', 'none', 'custom'))}."
                )
            account_text = choices[account_text.lower()]
        # Any request id named in free text must still exist in this case's log.
        referenced_ids = sorted(
            {token.upper() for token in _REQUEST_ID_TOKEN.findall(reference_text)}
        )
        for token in referenced_ids:
            if token != requested_id and _log_entry_for(case, self.store, token) is None:
                raise HarnessError(f"no recorded HTTP request {token} in this case.")
        entry: dict[str, Any] | None = None
        if requested_id:
            entry = _log_entry_for(case, self.store, requested_id)
            if entry is None:
                raise HarnessError(f"no recorded HTTP request {requested_id} in this case.")
        imported = entry is not None and entry.get("via") == "har"
        logged_request = entry.get("request") if entry is not None else None
        sent_as = (
            _text_value(logged_request.get("identity")) if isinstance(logged_request, dict) else ""
        )
        if account_text and sent_as in named_users and account_text != sent_as:
            raise HarnessError(
                f"{requested_id} was sent as {sent_as!r}, not {account_text!r}. Name the user "
                "that sent it, or leave account empty."
            )
        item: dict[str, Any] = {
            "kind": kind_text,
            "summary": summary_text,
            "reference": reference_text,
            "redacted": redacted,
            # Kaiken did not send imported traffic, so it can point to a bug but not prove one.
            "recorded": entry is not None and not imported,
            "stage": str(case.get("stage", "")),
        }
        if imported:
            item["imported"] = True
        if code_fields:
            for key in ("file", "start_line", "end_line", "quote"):
                item[key] = code_fields[key]
        if entry is not None:
            item["request_id"] = requested_id
            item["role"] = role_text or "normal"
            if account_text:
                item["account"] = account_text
            # Harness facts from the traffic log. Coverage uses them, not the account label.
            if sent_as:
                item["request_identity"] = sent_as
            item["request_via"] = str(entry.get("via") or "http")
            item["exchange"] = _exchange_snapshot(entry, self.store.redact_key())
        elif role_text:
            item["role"] = role_text
        if linked_id:
            item["hypothesis_id"] = linked_id
        added = self.store.add_item(case, "evidence", item)
        if linked_id:
            hyp = self._find_hypothesis(case, linked_id)
            ids = hyp.setdefault("evidence_ids", [])
            if isinstance(ids, list) and added["id"] not in ids:
                ids.append(added["id"])
            if code_fields and redacted:
                if not _text_value(hyp.get("file")):
                    hyp["file"] = code_fields["file"]
                if hyp.get("line") in (None, ""):
                    hyp["line"] = code_fields["start_line"]
        self.store.append_audit(case, "add", f"evidence {added['id']}")
        return added

    @_locked
    def add_evidence(
        self,
        *,
        kind: str,
        summary: str,
        reference: str = "",
        hypothesis_id: str = "",
        redacted: bool = False,
        request_id: str = "",
        role: str = "",
        account: str = "",
        file: str = "",
        start_line: int | None = None,
        end_line: int | None = None,
        quote: str = "",
    ) -> str:
        case = self._editable_case()
        added = self._add_evidence_to(
            case,
            kind=kind,
            summary=summary,
            reference=reference,
            hypothesis_id=hypothesis_id,
            redacted=redacted,
            request_id=request_id,
            role=role,
            account=account,
            file=file,
            start_line=start_line,
            end_line=end_line,
            quote=quote,
        )
        return self._edit_result(case, f"Added evidence {added['id']}.")

    def _dedupe_proven(
        self, case: dict[str, Any], hyp: dict[str, Any]
    ) -> tuple[dict[str, Any], str]:
        """Merge a same-fingerprint proof into the existing proven finding."""
        fingerprint = finding_fingerprint(case, hyp)["fingerprint"]
        match: dict[str, Any] | None = None
        for other in case.get("hypotheses", []):
            if not isinstance(other, dict) or other is hyp:
                continue
            if str(other.get("id")) == str(hyp.get("id")):
                continue
            if str(other.get("status", "")) != "proven":
                continue
            if finding_fingerprint(case, other)["fingerprint"] == fingerprint:
                match = other
                break
        if match is None:
            return hyp, ""
        old_id = str(match.get("id"))
        new_id = str(hyp.get("id"))
        if proof_quality(case, hyp) > proof_quality(case, match):
            owners = {
                str(item.get("id")): str(item.get("hypothesis_id") or "")
                for item in case.get("evidence", [])
                if isinstance(item, dict) and item.get("id")
            }
            raw_old, raw_new = match.get("evidence_ids"), hyp.get("evidence_ids")
            new_ids = [str(eid) for eid in raw_new] if isinstance(raw_new, list) else []
            carried = [
                str(eid)
                for eid in (raw_old if isinstance(raw_old, list) else [])
                if str(eid) not in new_ids and owners.get(str(eid)) in ("", old_id)
            ]
            # Oldest first. The earlier evidence stays cited but does not back the new proof.
            match["evidence_ids"] = list(dict.fromkeys([*carried, *new_ids]))
            match["carried_evidence_ids"] = carried
            for key in (
                "proof",
                "severity",
                "severity_reason",
                "steps",
                "fix",
                "verification",
                "cwe",
                "cvss",
                "file",
                "line",
            ):
                value = hyp.get(key)
                if value not in (None, "", []):
                    match[key] = value
            for key in ("grants", "needs"):
                value = hyp.get(key)
                if value:
                    match[key] = list(value)
            moved = set(new_ids)
            for item in case.get("evidence", []):
                if (
                    isinstance(item, dict)
                    and str(item.get("id")) in moved
                    and str(item.get("hypothesis_id") or "") in ("", new_id)
                ):
                    item["hypothesis_id"] = old_id
            report = case.get("report")
            if isinstance(report, dict) and str(report.get("hypothesis_id") or "") == new_id:
                report["hypothesis_id"] = old_id
            hyp["status"] = "dropped"
            hyp["duplicate_of"] = old_id
            hyp["note"] = f"Duplicate of {old_id}: its stronger proof was merged into {old_id}."
            self.store.append_audit(
                case, "upgraded", f"{old_id}: merged stronger proof from {new_id}"
            )
            return (
                match,
                (
                    f"{old_id} was upgraded with the stronger proof from {new_id}; "
                    f"{new_id} was a duplicate and is dropped."
                ),
            )
        hyp["status"] = "dropped"
        hyp["duplicate_of"] = old_id
        hyp["note"] = f"Duplicate of {old_id}: same or weaker proof."
        self.store.append_audit(case, "duplicate", f"{new_id}: duplicate of {old_id}")
        return (
            match,
            (
                f"{new_id} duplicates {old_id} with the same or weaker proof; "
                f"kept {old_id} and dropped {new_id}."
            ),
        )

    @_locked
    def record_engine_proof(
        self,
        *,
        checker: str,
        verdict: str,
        reason: str,
        target: str,
        steps: list[dict[str, Any]] | None = None,
        hypothesis_id: str = "",
        rounds: int = 0,
        details: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Save a checker result decided by code as engine proof tied to recorded requests.

        Only harness code calls this. Evidence entries from a checker carry
        decided_by_code, the engine proof id and the verdict, fields the agent
        cannot set through the evidence tools. Unclear and not confirmed results
        are recorded as evidence too, but only a confirmed result can prove a
        finding.
        """
        case = self._editable_case()
        if case.get("status") == "closed":
            raise HarnessError("This case is closed. Start a new case with `kaiken new`.")
        checker_text = checker.strip() if isinstance(checker, str) else ""
        if not _CHECKER_NAME.fullmatch(checker_text):
            raise HarnessError("checker must be a short lowercase name.")
        verdict_text = verdict.strip().lower() if isinstance(verdict, str) else ""
        if verdict_text not in ENGINE_VERDICTS:
            raise HarnessError("verdict must be one of: " + ", ".join(ENGINE_VERDICTS))
        reason_text = self._require_text(reason, "reason")
        target_text = target.strip() if isinstance(target, str) else ""
        if not target_text:
            raise HarnessError("engine proof needs a target.")
        linked_id = hypothesis_id.strip() if isinstance(hypothesis_id, str) else ""
        if linked_id:
            self._find_hypothesis(case, linked_id)
        raw_steps = steps if isinstance(steps, list) else []
        if len(raw_steps) > 80:
            raise HarnessError("engine proof accepts at most 80 recorded steps.")
        proofs = case.get("engine_proofs")
        if not isinstance(proofs, list):
            proofs = []
            case["engine_proofs"] = proofs
        highest = 0
        for proof in proofs:
            match = re.fullmatch(
                r"EP-(\d+)", str(proof.get("id", "")) if isinstance(proof, dict) else ""
            )
            if match:
                highest = max(highest, int(match.group(1)))
        proof_id = f"EP-{highest + 1}"
        evidence_ids: list[str] = []
        request_ids: list[str] = []
        for step in raw_steps:
            if not isinstance(step, dict):
                raise HarnessError("engine proof steps must be objects.")
            request_id = str(step.get("request_id", "")).strip().upper()
            role = str(step.get("role", "")).strip().lower()
            summary = str(step.get("summary", "")).strip()
            if not summary:
                summary = f"{checker_text} checker recorded request ({role or 'normal'})"
            added = self._add_evidence_to(
                case,
                kind="engine_proof",
                summary=summary,
                reference=f"checker:{checker_text}:{proof_id}",
                hypothesis_id=linked_id,
                redacted=True,
                request_id=request_id,
                role=role,
                engine_from_harness=True,
            )
            added["decided_by_code"] = True
            added["engine_proof_id"] = proof_id
            added["checker"] = checker_text
            added["engine_verdict"] = verdict_text
            evidence_ids.append(str(added["id"]))
            if request_id and request_id not in request_ids:
                request_ids.append(request_id)
        record = {
            "id": proof_id,
            "checker": checker_text,
            "verdict": verdict_text,
            "reason": reason_text[:400],
            "target": target_text[:400],
            "hypothesis_id": linked_id,
            "rounds": int(rounds)
            if isinstance(rounds, int) and not isinstance(rounds, bool)
            else 0,
            "request_ids": request_ids,
            "evidence_ids": evidence_ids,
            "details": details if isinstance(details, dict) else {},
            "created_at": now_iso(),
        }
        proofs.append(record)
        self.store.append_audit(case, "engine_proof", f"{proof_id}: {checker_text} {verdict_text}")
        self.store.save_case(case)
        return {
            "proof_id": proof_id,
            "verdict": verdict_text,
            "checker": checker_text,
            "evidence_ids": evidence_ids,
            "request_ids": request_ids,
            "hypothesis_id": linked_id,
        }

    def _record_created_in(
        self,
        case: dict[str, Any],
        *,
        description: str,
        url: str = "",
        kind: str = "object",
        note: str = "",
        method: str = "",
        status: int | None = None,
        request_id: str = "",
        source: str = "agent",
        write_ok: bool = False,
    ) -> dict[str, Any]:
        text = " ".join(self._require_text(description, "description").split())
        if find_secret_patterns(text):
            raise HarnessError("description looks like it contains a secret. Remove it first.")
        clean_url = url.strip() if isinstance(url, str) else ""
        if clean_url:
            from kaiken.scope import parse_http_url

            if parse_http_url(clean_url) is None:
                raise HarnessError(
                    "url must be a full http or https URL, for example http://host/path."
                )
        item: dict[str, Any] = {
            "description": text,
            "kind": " ".join(kind.split())[:40]
            if isinstance(kind, str) and kind.strip()
            else "object",
            "url": clean_url,
            "note": " ".join(note.split())[:300] if isinstance(note, str) else "",
            "source": source,
        }
        if method:
            item["method"] = method.strip().upper()
        if isinstance(status, int) and not isinstance(status, bool):
            item["status"] = status
        if request_id:
            item["request_id"] = request_id
        if write_ok:
            item["write_ok"] = True
        return self.store.add_item(case, "created", item, allow_reserved=True)

    @_locked
    def record_created(
        self,
        description: str,
        *,
        url: str = "",
        kind: str = "object",
        note: str = "",
    ) -> str:
        """Register an object the test created (account, record, upload) for cleanup and policy.

        The label is the caller's word. Writes to the URL are freed only when the traffic log
        shows that this run created that exact object.
        """
        case = self._editable_case()
        write_ok = False
        if isinstance(url, str) and url.strip():
            from kaiken.traffic import case_entries

            records = case_entries(self, str(case.get("id", "")))
            write_ok = run_created(case, url.strip(), records)
        added = self._record_created_in(
            case,
            description=description,
            url=url,
            kind=kind,
            note=note,
            source="agent",
            write_ok=write_ok,
        )
        self.store.append_audit(case, "created", f"{added['id']}: {added['description'][:100]}")
        self.store.save_case(case)
        policy = (
            "Changes or deletes to this exact URL are allowed under policy; anything else still "
            "needs approval."
            if write_ok
            else "It is listed for cleanup. Changes or deletes still need the http-write approval, "
            "because the traffic log does not show this run creating one object at that URL."
        )
        return f"Recorded created object {added['id']}: {added['description']}. {policy}"

    def body_fields(
        self,
        request_id: str,
        *,
        limit: int = 60,
        identity: str = "operator",
        hypothesis_id: str = "",
        proxy: str = "",
        tls_cert: str = "",
    ) -> str:
        """Probe which body fields a route accepts on an object the test created.

        A thin public wrapper over the body-field probe so callers (the CLI, the
        MCP tool) go through the Harness instead of importing a private helper.
        Refuses unless http-write is approved and the cited request created a
        listed object; results are a lead, not proof.
        """
        from kaiken.tools import _body_fields_probe

        return _body_fields_probe(
            self,
            request_id=request_id,
            limit=limit,
            identity=identity,
            hypothesis_id=hypothesis_id,
            proxy=proxy,
            tls_cert=tls_cert,
        )

    @_locked
    def record_created_reply(
        self,
        *,
        method: str,
        url: str,
        request_id: str,
        status: int | None,
        body_text: str,
        location: str = "",
    ) -> dict[str, Any] | None:
        """Record an object from a successful created reply. Returns the entry or None."""
        if method.upper() in ("GET", "HEAD", "OPTIONS"):
            return None
        if not reply_says_created(status, body_text):
            return None
        case = self.case()
        if case.get("status") == "closed":
            return None
        own_url = created_url(
            case, method=method.upper(), url=url, body_text=body_text, location=location
        )
        target = location.strip() if isinstance(location, str) else ""
        from kaiken.scope import parse_http_url

        if target.startswith("/"):
            try:
                parts = urlsplit(url)
                target = f"{parts.scheme}://{parts.netloc}{target}"
            except ValueError:
                target = ""
        if not target or parse_http_url(target) is None:
            target = url
        description = f"{method.upper()} {urlsplit(target).path or '/'}"
        if isinstance(body_text, str) and body_text.strip():
            with contextlib.suppress(ValueError, RecursionError):
                data = json.loads(body_text)
                if isinstance(data, dict):
                    for key in ("id", "name", "title", "username", "email"):
                        value = data.get(key)
                        if isinstance(value, (str, int)) and not isinstance(value, bool):
                            description += f" (id={value})" if key == "id" else f" {value}"
                            break
        added = self._record_created_in(
            case,
            description=description,
            url=own_url or target,
            kind="object",
            method=method.upper(),
            status=status if isinstance(status, int) else None,
            request_id=request_id,
            source="auto",
            write_ok=bool(own_url),
        )
        self.store.append_audit(case, "created", f"{added['id']}: auto from {request_id}")
        self.store.save_case(case)
        return added

    def _prove_hypothesis_in(
        self,
        case: dict[str, Any],
        hypothesis_id: str,
        proof: str,
        evidence_ids: list[str] | str | None = None,
        *,
        steps: list[str] | str | None = None,
        fix: str = "",
        verification: str = "",
        severity: str = "",
        severity_reason: str = "",
        cwe: str = "",
        cvss: str = "",
        file: str = "",
        line: int | None = None,
        grants: list[str] | str | None = None,
        needs: list[str] | str | None = None,
    ) -> tuple[dict[str, Any], str]:
        hyp = self._find_hypothesis(case, hypothesis_id)
        grant_list = normalize_powers(grants) if grants is not None else []
        need_list = normalize_powers(needs) if needs is not None else []
        extras = _optional_finding_metadata(cwe=cwe, cvss=cvss, file=file, line=line)
        _apply_finding_metadata(self.store.root, hyp, extras, context="prove with")
        proof_text = self._require_text(proof, "proof")
        severity_text = severity.strip().lower() if isinstance(severity, str) else ""
        if severity_text and severity_text not in SEVERITIES:
            raise HarnessError(f"severity must be one of: {', '.join(SEVERITIES)}")
        ids = parse_evidence_ids(evidence_ids)
        if not ids:
            raise HarnessError("proof needs at least one evidence id, for example --evidence E-1")
        by_id = {
            str(item.get("id")): item
            for item in case.get("evidence", [])
            if isinstance(item, dict) and item.get("id")
        }
        missing = [eid for eid in ids if eid not in by_id]
        if missing:
            raise HarnessError(
                f"cannot cite missing evidence {', '.join(missing)}. Add it with `kaiken evidence add` first."
            )
        for eid in ids:
            owner = by_id[eid].get("hypothesis_id")
            if isinstance(owner, str) and owner.strip() and owner.strip() != hypothesis_id:
                raise HarnessError(
                    f"evidence {eid} is linked to {owner.strip()}, not {hypothesis_id}."
                )
        hyp["status"] = "proven"
        hyp.pop("unconfirmed_reason", None)
        hyp.pop("resolved_at", None)
        hyp.pop("resolved_evidence_ids", None)
        hyp["proof"] = proof_text
        hyp["evidence_ids"] = list(dict.fromkeys(ids))
        hyp.pop("carried_evidence_ids", None)
        if grant_list:
            hyp["grants"] = grant_list
        if need_list:
            hyp["needs"] = need_list
        # Optional triage fields, so an additional finding reads like the primary one.
        step_list = parse_text_list(steps)
        if step_list:
            hyp["steps"] = step_list
        fix_text = fix.strip() if isinstance(fix, str) else ""
        if fix_text:
            hyp["fix"] = fix_text
        verification_text = verification.strip() if isinstance(verification, str) else ""
        if verification_text:
            hyp["verification"] = verification_text
        if severity_text and severity_text != hyp.get("severity"):
            hyp["severity"] = severity_text
            hyp.pop("severity_reason", None)  # It argued for the old rating.
        reason_text = severity_reason.strip() if isinstance(severity_reason, str) else ""
        if reason_text:
            hyp["severity_reason"] = reason_text
        hyp.update(extras)
        final_hyp, dedupe_note = self._dedupe_proven(case, hyp)
        if not dedupe_note:
            self.store.append_audit(case, "proved", f"{hypothesis_id}: {proof_text[:120]}")
        return final_hyp, dedupe_note

    def _apply_changed_data_status(self, case: dict[str, Any], hyp: dict[str, Any]) -> str:
        """Keep a changed-data proof that lacks clean before/after reads unconfirmed."""
        if hyp.get("status") != "proven":
            return ""
        from kaiken.gates import changed_data_proof_problem

        problem = changed_data_proof_problem(case, hyp, root=self.store.root)
        if not problem:
            hyp.pop("unconfirmed_reason", None)
            return ""
        hyp["status"] = "unconfirmed"
        hyp["unconfirmed_reason"] = problem
        self.store.append_audit(case, "unconfirmed", f"{hyp.get('id')}: {problem[:160]}")
        return problem

    @_locked
    def prove_hypothesis(
        self,
        hypothesis_id: str,
        proof: str,
        evidence_ids: list[str] | str | None = None,
        *,
        steps: list[str] | str | None = None,
        fix: str = "",
        verification: str = "",
        severity: str = "",
        severity_reason: str = "",
        cwe: str = "",
        cvss: str = "",
        file: str = "",
        line: int | None = None,
        grants: list[str] | str | None = None,
        needs: list[str] | str | None = None,
    ) -> str:
        case = self._editable_case()
        hyp, dedupe_note = self._prove_hypothesis_in(
            case,
            hypothesis_id,
            proof,
            evidence_ids,
            steps=steps,
            fix=fix,
            verification=verification,
            severity=severity,
            severity_reason=severity_reason,
            cwe=cwe,
            cvss=cvss,
            file=file,
            line=line,
            grants=grants,
            needs=needs,
        )
        changed_problem = self._apply_changed_data_status(case, hyp)
        self.store.save_case(case)
        if changed_problem:
            gate = self.gate(case)
            message = f"Marked {hyp['id']} as unconfirmed, not proven. {changed_problem}"
            return (
                f"{message}\n{_gate_line(gate)}{self._gate_suffix(case, gate)}"
                f"{self._doubt_suffix(case)}"
            )
        gate = self.gate(case)
        proof_gate = evaluate_stage({**case, "stage": "prove"}, root=self.store.root)
        message = dedupe_note or f"Marked {hyp['id']} as proven."
        sibling = sibling_hint(case, hyp)
        if _proof_refused_for(proof_gate, str(hyp["id"])):
            prefix = dedupe_note or f"Marked {hyp['id']} as proven"
            message = (
                f"{prefix}. The proof is not accepted yet. "
                "Fix the blocker shown below, then run prove again."
            )
            return (
                f"{message}\n{_gate_line(proof_gate)}{self._gate_suffix(case, proof_gate)}"
                f"{self._doubt_suffix(case)}\n{sibling}"
            )
        return (
            f"{message}\n{_gate_line(gate)}{self._gate_suffix(case, gate)}"
            f"{self._doubt_suffix(case)}\n{sibling}"
        )

    @_locked
    def record_finding(
        self,
        *,
        hypothesis_id: str = "",
        title: str = "",
        bug_class: str = "",
        target: str = "",
        why: str = "",
        impact: str = "",
        test_plan: str = "",
        risk: str = "read_only",
        severity: str = "",
        evidence: list[dict[str, Any]] | str | None = None,
        proof: str = "",
        evidence_ids: list[str] | str | None = None,
        steps: list[str] | str | None = None,
        fix: str = "",
        verification: str = "",
        severity_reason: str = "",
        report: dict[str, Any] | None = None,
        cwe: str = "",
        cvss: str = "",
        file: str = "",
        line: int | None = None,
        grants: list[str] | str | None = None,
        needs: list[str] | str | None = None,
    ) -> str:
        """Record a lead, evidence, proof and report fields in one transactional edit."""
        case = self._editable_case()
        report_fields: dict[str, Any] = {}
        if report is not None:
            if not isinstance(report, dict):
                raise HarnessError("report must be an object.")
            for key, raw in report.items():
                if not isinstance(key, str) or not key.strip() or "." in key:
                    raise HarnessError("report field names must be simple names without dots.")
                if key in RESERVED_FIELDS:
                    raise HarnessError(
                        f"{key!r} is managed by the harness. Use `kaiken advance`, `kaiken close` "
                        "or `kaiken mode`."
                    )
                report_fields[key] = raw

        entries: list[dict[str, Any]] = []
        if evidence is not None:
            raw_evidence: Any = evidence
            if isinstance(raw_evidence, str):
                try:
                    raw_evidence = json.loads(raw_evidence)
                except json.JSONDecodeError:
                    raise HarnessError("evidence must be a list of objects.") from None
            if not isinstance(raw_evidence, list):
                raise HarnessError("evidence must be a list of objects.")
            for entry in raw_evidence:
                if not isinstance(entry, dict):
                    raise HarnessError("each evidence entry must be an object.")
                unknown = sorted(set(entry) - EVIDENCE_ENTRY_FIELDS)
                if unknown:
                    raise HarnessError(
                        f"unknown evidence field {unknown[0]!r}. Allowed fields: "
                        + ", ".join(sorted(EVIDENCE_ENTRY_FIELDS))
                    )
                entries.append(entry)

        hid = hypothesis_id.strip() if isinstance(hypothesis_id, str) else ""
        lead_values = (title, bug_class, target, why, impact, test_plan)
        lead_given = any(str(value).strip() for value in lead_values if value is not None)
        proof_text = proof.strip() if isinstance(proof, str) else ""
        steps_list = parse_text_list(steps)
        fix_text = fix.strip() if isinstance(fix, str) else ""
        verification_text = verification.strip() if isinstance(verification, str) else ""
        reason_text = severity_reason.strip() if isinstance(severity_reason, str) else ""
        severity_text = severity.strip().lower() if isinstance(severity, str) else ""
        explicit_ids = parse_evidence_ids(evidence_ids)
        will_create = not hid and lead_given
        will_update = bool(hid) and lead_given
        if not proof_text and (
            explicit_ids
            or steps_list
            or fix_text
            or verification_text
            or reason_text
            or (severity_text and not will_create and not will_update)
        ):
            raise HarnessError(
                "proof text is required to set evidence_ids, steps, fix, verification, "
                "severity or severity_reason."
            )
        if not (lead_given or entries or proof_text or report_fields):
            raise HarnessError(
                "nothing to record: pass hypothesis_id or the lead fields, evidence, proof or report."
            )
        if proof_text and not hid and not lead_given:
            raise HarnessError(
                "record_finding needs hypothesis_id or the lead fields (title, bug_class, target, "
                "why, impact, test_plan) to record a proof."
            )

        messages: list[str] = []
        target_hid = hid
        if target_hid:
            hyp = self._find_hypothesis(case, target_hid)
            if lead_given:
                self._update_hypothesis_lead(
                    case,
                    hyp,
                    title=title,
                    bug_class=bug_class,
                    target=target,
                    why=why,
                    impact=impact,
                    test_plan=test_plan,
                    risk=risk,
                    severity="" if proof_text else severity,
                    severity_reason="" if proof_text else severity_reason,
                    cwe="" if proof_text else cwe,
                    cvss="" if proof_text else cvss,
                    file="" if proof_text else file,
                    line=None if proof_text else line,
                    grants=grants,
                    needs=needs,
                )
                messages.append(f"Updated hypothesis {target_hid}.")
        elif lead_given:
            added = self._add_hypothesis_to(
                case,
                title=title,
                bug_class=bug_class,
                target=target,
                why=why,
                impact=impact,
                test_plan=test_plan,
                risk=risk,
                severity=severity,
                cwe=cwe,
                cvss=cvss,
                file=file,
                line=line,
                grants=grants,
                needs=needs,
            )
            target_hid = str(added["id"])
            messages.append(f"Added hypothesis {target_hid}.")

        added_ids: list[str] = []
        for entry in entries:
            linked = entry.get("hypothesis_id")
            linked_text = linked.strip() if isinstance(linked, str) else ""
            item = self._add_evidence_to(
                case,
                kind=entry.get("kind", ""),
                summary=entry.get("summary", ""),
                reference=entry.get("reference", ""),
                hypothesis_id=linked_text or target_hid,
                redacted=entry.get("redacted", False),
                request_id=entry.get("request_id", ""),
                role=entry.get("role", ""),
                account=entry.get("account", ""),
                file=entry.get("file", ""),
                start_line=entry.get("start_line"),
                end_line=entry.get("end_line"),
                quote=entry.get("quote", ""),
            )
            added_ids.append(str(item["id"]))
        if added_ids:
            messages.append("Added evidence " + ", ".join(added_ids) + ".")

        proof_index = -1
        proof_unconfirmed = ""
        proven_hyp: dict[str, Any] | None = None
        if proof_text:
            ids = explicit_ids or added_ids
            hyp, dedupe_note = self._prove_hypothesis_in(
                case,
                target_hid,
                proof_text,
                ids,
                steps=steps,
                fix=fix,
                verification=verification,
                severity=severity,
                severity_reason=severity_reason,
                cwe=cwe,
                cvss=cvss,
                file=file,
                line=line,
                grants=grants,
                needs=needs,
            )
            proof_index = len(messages)
            proof_unconfirmed = self._apply_changed_data_status(case, hyp)
            if proof_unconfirmed:
                messages.append(
                    f"Marked {hyp['id']} as unconfirmed, not proven. {proof_unconfirmed}"
                )
            elif dedupe_note:
                messages.append(dedupe_note)
                proven_hyp = hyp
            else:
                messages.append(f"Marked {hyp['id']} as proven.")
                proven_hyp = hyp

        if report_fields:
            for key, raw in report_fields.items():
                self._apply_set(case, f"report.{key}", raw)
            messages.append("Set report fields: " + ", ".join(report_fields) + ".")

        self.store.save_case(case)
        gate = self.gate(case)
        if proof_index >= 0 and not proof_unconfirmed:
            proof_gate = evaluate_stage({**case, "stage": "prove"}, root=self.store.root)
            if _proof_refused_for(proof_gate, target_hid):
                messages[proof_index] = (
                    f"Marked {target_hid} as proven, but the proof is not accepted yet. "
                    "Fix the blocker shown below, then run prove again."
                )
                body = "\n".join(messages)
                return (
                    f"{body}\n{_gate_line(proof_gate)}{self._gate_suffix(case, proof_gate)}"
                    f"{self._doubt_suffix(case)}"
                )
        body = "\n".join(messages)
        sibling = sibling_hint(case, proven_hyp) if proven_hyp is not None else ""
        if sibling:
            body = f"{body}\n{sibling}"
        return (
            f"{body}\n{_gate_line(gate)}{self._gate_suffix(case, gate)}{self._doubt_suffix(case)}"
        )

    @_locked
    def resolve_hypothesis(self, hypothesis_id: str, status: str, note: str = "") -> str:
        status = (status or "").strip()
        if status not in ("not_reproduced", "inconclusive", "dropped", "unconfirmed"):
            raise HarnessError(
                "status must be not_reproduced, inconclusive, dropped or unconfirmed. "
                "To mark proven use `prove`."
            )
        case = self._editable_case()
        hyp = self._find_hypothesis(case, hypothesis_id)
        hyp["status"] = status
        hyp["resolved_at"] = now_iso()
        raw_ids = hyp.get("evidence_ids")
        hyp["resolved_evidence_ids"] = (
            [str(eid) for eid in raw_ids] if isinstance(raw_ids, list) else []
        )
        if status == "unconfirmed":
            hyp["unconfirmed_reason"] = (
                note.strip() if note.strip() else "Marked unconfirmed by the agent."
            )
        else:
            hyp.pop("unconfirmed_reason", None)
        if note.strip():
            hyp["note"] = note.strip()
        self.store.append_audit(case, "resolved", f"{hypothesis_id}: {status}")
        return self._edit_result(case, f"Marked {hyp['id']} as {status}.")

    # ---- proof scripts and retest --------------------------------------

    def save_proof_script(self, script: str, *, name: str = "", hypothesis_id: str = "") -> str:
        """Save a bounded proof script under .kaiken/proofs and an entry in the case."""
        from kaiken import proof

        record = proof.save_script(self, script, name=name, hypothesis_id=hypothesis_id)
        return f"Saved proof script {record['id']} ({record['name']}, {record['size']} bytes)."

    def get_proof_script(self, proof_id: str) -> dict[str, Any]:
        """Return a saved proof script and its metadata."""
        from kaiken import proof

        return proof.get_script(self, proof_id)

    def list_proof_scripts(self) -> list[dict[str, Any]]:
        """List saved proof scripts (metadata only)."""
        from kaiken import proof

        return proof.list_scripts(self)

    def _with_sandbox(self, sandbox: Any, action: Any) -> Any:
        if sandbox is not None:
            return action(sandbox)
        from kaiken import traffic
        from kaiken.sandbox import SandboxManager
        from kaiken.scope import ShellNetworkPolicy

        manager = SandboxManager(
            self.store.root,
            writable=False,
            image="",
            enabled=True,
            policy=ShellNetworkPolicy(self),
            open_egress=False,
        )
        manager.traffic_recorder = lambda event: traffic.record_shell_event(self, event)
        try:
            active = manager.get()
            if active is None:
                raise HarnessError("sandbox tools are disabled for this run (--no-sandbox)")
            return action(active)
        finally:
            manager.close()

    def run_proof_script(
        self,
        proof_id: str = "",
        *,
        script: str = "",
        name: str = "",
        hypothesis_id: str = "",
        timeout: int = 120,
        sandbox: Any = None,
    ) -> dict[str, Any]:
        """Run a saved proof script twice (attack and control) and record engine proof."""
        from kaiken import proof

        return self._with_sandbox(
            sandbox,
            lambda active: proof.run_proof_script(
                self,
                proof_id=proof_id,
                script=script,
                name=name,
                hypothesis_id=hypothesis_id,
                timeout=timeout,
                sandbox=active,
            ),
        )

    def retest(
        self,
        proof_id: str = "",
        *,
        request_id: str = "",
        variants: list[dict[str, Any]] | None = None,
        normal: dict[str, Any] | None = None,
        hypothesis_id: str = "",
        revision: str = "",
        security_property: str = "",
        timeout: int = 120,
        sandbox: Any = None,
        default_headers: dict[str, str] | None = None,
        secret_header_names: frozenset[str] = frozenset(),
        pacer: Any = None,
        proxy: str = "",
        tls_cert: str = "",
        identity: str = "",
        cookie_jar: str = "",
    ) -> dict[str, Any]:
        """Run the saved proof (script or recorded request) against the current app."""
        from kaiken import proof

        if proof_id and request_id:
            raise HarnessError("pass proof_id or request_id, not both.")
        if proof_id:
            return self._with_sandbox(
                sandbox,
                lambda active: proof.run_script_retest(
                    self,
                    proof_id=proof_id,
                    sandbox=active,
                    timeout=timeout,
                    hypothesis_id=hypothesis_id,
                    revision=revision,
                    security_property=security_property,
                ),
            )
        if request_id:
            return proof.run_recorded_retest(
                self,
                request_id=request_id,
                variants=variants,
                normal=normal,
                hypothesis_id=hypothesis_id,
                revision=revision,
                security_property=security_property,
                default_headers=default_headers,
                secret_header_names=secret_header_names,
                pacer=pacer,
                proxy=proxy,
                tls_cert=tls_cert,
                identity=identity,
                cookie_jar=cookie_jar,
            )
        raise HarnessError("proof_id or request_id is required.")

    # ---- traffic import ------------------------------------------------

    def import_har(self, path: str) -> str:
        """Import a HAR file into the unified traffic log as via=har. Sends nothing."""
        from kaiken import traffic

        summary, discovered = traffic.import_har(self, path)
        added_surface = 0
        if discovered:
            counts = self.record_surface(
                discovered=discovered, source=f"har:{summary.get('file', '')}"
            )
            added_surface = int(counts.get("added", 0))
        added = int(summary.get("added", 0))
        message = (
            f"Imported {added} HAR entries (via=har) from {summary.get('file', '')}: "
            f"{summary.get('in_scope', 0)} in scope, {summary.get('out_of_scope', 0)} out of scope."
        )
        if added and summary.get("first_id"):
            message += f" IDs {summary['first_id']} to {summary['last_id']}."
        if summary.get("skipped"):
            message += f" {summary['skipped']} malformed entries skipped."
        if summary.get("duplicates"):
            message += f" {summary['duplicates']} duplicate entries skipped."
        if added_surface:
            message += (
                f" Added {added_surface} in-scope read-only endpoint(s) to the surface ledger "
                "as untested."
            )
        seen = summary.get("canary_requests")
        if isinstance(seen, list) and seen:
            message += (
                f" Planted canary matched and redacted in {', '.join(seen[:10])}. A capture file is "
                "a lead, not proof. Replay the request with http_replay to record proof."
            )
        message += " Sends nothing."
        return message

    # ---- API surface ---------------------------------------------------

    def surface_summary(self) -> dict[str, Any]:
        """Endpoint coverage counts, the tracked endpoints and the route matrix."""
        case = self.case()
        return {**summarize(case), "route_coverage": route_coverage(case)}

    @staticmethod
    def _is_placeholder_map_list(value: Any) -> bool:
        if not isinstance(value, list):
            return True
        items = [
            str(item).strip().lower() for item in value if isinstance(item, str) and item.strip()
        ]
        placeholders = {"surface unknown", "unknown", "n/a", "none", "tbd", "?"}
        return not items or all(item in placeholders for item in items)

    @staticmethod
    def _origin_of_url(raw: Any) -> str:
        if not isinstance(raw, str) or not raw.strip():
            return ""
        try:
            parsed = urlsplit(raw.strip())
        except ValueError:
            return ""
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            return ""
        return f"{parsed.scheme}://{parsed.netloc}"

    def _sync_map_from_surface(
        self, case: dict[str, Any], *, method: str = "", url: str = ""
    ) -> bool:
        """Fill empty or guessed map fields from the recorded surface and request."""
        if case.get("status") == "closed":
            return False
        if str(case.get("stage", "scope")) != "map":
            return False
        origins: list[str] = []
        entries: list[str] = []
        raw_scope = case.get("scope")
        allow = raw_scope.get("allow") if isinstance(raw_scope, dict) else None
        for item in allow if isinstance(allow, list) else []:
            origin = self._origin_of_url(item)
            if origin and origin not in origins:
                origins.append(origin)
        for endpoint in ledger(case):
            origin = self._origin_of_url(endpoint.get("url"))
            if origin and origin not in origins:
                origins.append(origin)
            ep_method = str(endpoint.get("method", "")).upper()
            ep_path = str(endpoint.get("path", ""))
            if ep_method and ep_path:
                entry = f"{ep_method} {ep_path}"
                if entry not in entries:
                    entries.append(entry)
        if method and url:
            origin = self._origin_of_url(url)
            if origin and origin not in origins:
                origins.append(origin)
            try:
                path = urlsplit(url).path or "/"
            except ValueError:
                path = ""
            request_method = method.strip().upper()
            if path and request_method:
                entry = f"{request_method} {path}"
                if entry not in entries:
                    entries.append(entry)
        if not origins and not entries:
            return False
        raw_map = case.get("map")
        map_data: dict[str, Any] = raw_map if isinstance(raw_map, dict) else {}
        if not isinstance(raw_map, dict):
            case["map"] = map_data
        changed = False
        if origins and self._is_placeholder_map_list(map_data.get("assets")):
            map_data["assets"] = origins[:20]
            changed = True
        if entries and self._is_placeholder_map_list(map_data.get("entrypoints")):
            map_data["entrypoints"] = entries[:100]
            changed = True
        return changed

    def _add_endpoints(
        self, case: dict[str, Any], discovered: list[dict[str, Any]], source: str
    ) -> tuple[int, int]:
        known = {(ep.get("method"), ep.get("path")) for ep in ledger(case)}
        added = 0
        dropped = 0
        for found in discovered:
            key = (found["method"], found["path"])
            # The cap covers the whole case, so many hostile specs cannot bloat it either.
            if key in known:
                continue
            if len(known) >= MAX_ENDPOINTS:
                dropped += 1
                continue
            reason = auto_skip_reason(found["path"], found)
            endpoint_item: dict[str, Any] = {
                "method": found["method"],
                "path": found["path"],
                "url": found["url"],
                "template": found["template"],
                "status": "skipped" if reason else "untested",
                "request_ids": [],
                "skip_reason": reason,
                "source": source,
            }
            for extra in ("operation_id", "summary"):
                if isinstance(found.get(extra), str) and found[extra]:
                    endpoint_item[extra] = found[extra]
            raw_params = found.get("params")
            if isinstance(raw_params, list):
                params = [
                    str(item).strip()
                    for item in raw_params
                    if isinstance(item, str) and item.strip()
                ]
                if params:
                    endpoint_item["params"] = list(dict.fromkeys(params))[:40]
            if found.get("auth_required") is True:
                endpoint_item["auth_required"] = True
            if found.get("source_derived") is True:
                endpoint_item["source_derived"] = True
                for extra in ("file", "line", "handler", "middleware", "framework"):
                    value = found.get(extra)
                    if value not in (None, ""):
                        endpoint_item[extra] = value
            if found.get("expects_json") is True:
                endpoint_item["expects_json"] = True
            self.store.add_item(
                case,
                "surface.endpoints",
                endpoint_item,
                allow_reserved=True,
            )
            known.add(key)
            added += 1
        return added, dropped

    @staticmethod
    def _mark_probed(
        case: dict[str, Any],
        method: str,
        url: str,
        request_id: str,
        *,
        status: int | None = None,
        failed: bool = False,
        content_type: str = "",
        identity: str = "",
        probe: dict[str, Any] | None = None,
    ) -> int:
        updated = 0
        for endpoint in match_endpoints(ledger(case), method, url):
            raw_ids = endpoint.get("request_ids")
            ids: list[Any] = raw_ids if isinstance(raw_ids, list) else []
            raw_tests = endpoint.get("tests")
            tests: list[Any] = raw_tests if isinstance(raw_tests, list) else []
            if failed:
                result_status, status_class = "reached", "failed"
            elif status is None:
                # Direct record_surface calls without a response keep the legacy
                # "a request covered this endpoint" behaviour.
                result_status, status_class = "tested", ""
            else:
                result_status, status_class = classify_http_result(
                    status, content_type, bool(endpoint.get("expects_json"))
                )
            previous = (
                endpoint.get("status"),
                list(ids),
                endpoint.get("status_class"),
                endpoint.get("http_status"),
                endpoint.get("identity"),
                len(tests),
            )
            if request_id not in ids:
                ids.append(request_id)
            endpoint["request_ids"] = ids
            if request_id and not any(
                isinstance(item, dict) and item.get("request_id") == request_id for item in tests
            ):
                probe_data = probe if isinstance(probe, dict) else {}
                tests = [
                    *keep_tests(tests, MAX_ENDPOINT_TESTS - 1),
                    {
                        "request_id": request_id,
                        "method": method.upper() if method else "",
                        "url": url,
                        "status": None if failed else status,
                        "status_class": status_class,
                        "failed": bool(failed) or status is None,
                        "identity": identity or "operator",
                        "signals": [
                            str(item)
                            for item in probe_data.get("signals", [])
                            if isinstance(item, str)
                        ],
                        "params": [
                            str(item)
                            for item in probe_data.get("params", [])
                            if isinstance(item, str)
                        ],
                        "reflected": probe_data.get("reflected") is True,
                        "graphql": probe_data.get("graphql") is True,
                        "content_type": str(probe_data.get("content_type") or content_type or ""),
                        "object": str(probe_data.get("object") or ""),
                    },
                ]
                endpoint["tests"] = tests
            if failed:
                endpoint["http_status"] = None
                endpoint["status_class"] = status_class
            elif status is not None:
                endpoint["http_status"] = status
                endpoint["status_class"] = status_class
            if identity:
                endpoint["identity"] = identity
            elif (status is not None or failed) and not endpoint.get("identity"):
                endpoint["identity"] = "operator"
            if endpoint.get("status") == "tested" and result_status != "tested":
                # A later refused or failed request must not erase a real test.
                pass
            elif result_status == "tested":
                endpoint.update(status="tested", skip_reason="")
            else:
                endpoint.update(status="reached", skip_reason="")
            current = (
                endpoint.get("status"),
                list(ids),
                endpoint.get("status_class"),
                endpoint.get("http_status"),
                endpoint.get("identity"),
                len(tests),
            )
            if current != previous:
                updated += 1
        return updated

    @_locked
    def record_surface(
        self,
        *,
        discovered: list[dict[str, Any]] | None = None,
        source: str = "",
        method: str = "",
        url: str = "",
        request_id: str = "",
        status: int | None = None,
        failed: bool = False,
        content_type: str = "",
        identity: str = "",
        dropped: int = 0,
        probe: dict[str, Any] | None = None,
    ) -> dict[str, int]:
        """Record endpoints from an API spec, a completed request, or both in one save."""
        case = self.case()
        added = updated = 0
        cap_dropped = 0
        parsed_dropped = (
            dropped if isinstance(dropped, int) and not isinstance(dropped, bool) else 0
        )
        # A request that was in flight when the case closed must not edit it.
        if case.get("status") != "closed":
            added, cap_dropped = self._add_endpoints(case, discovered or [], source)
            if request_id:
                request_method = method.strip().upper() if isinstance(method, str) else ""
                if (
                    request_method in WRITE_METHODS
                    and isinstance(url, str)
                    and url.strip()
                    and not match_endpoints(ledger(case), request_method, url)
                    and len(ledger(case)) < MAX_ENDPOINTS
                ):
                    parts = urlsplit(url)
                    path = normalize_path(parts.path or "/")
                    if path:
                        origin = f"{parts.scheme}://{parts.netloc}" if parts.netloc else ""
                        self.store.add_item(
                            case,
                            "surface.endpoints",
                            {
                                "method": request_method,
                                "path": path,
                                "url": origin + path,
                                "template": False,
                                "status": "untested",
                                "request_ids": [],
                                "skip_reason": "",
                                "source": "traffic",
                            },
                            allow_reserved=True,
                        )
                updated = self._mark_probed(
                    case,
                    method,
                    url,
                    request_id,
                    status=status,
                    failed=failed,
                    content_type=content_type,
                    identity=identity,
                    probe=probe,
                )
            map_changed = (
                False if failed else self._sync_map_from_surface(case, method=method, url=url)
            )
            total_dropped = parsed_dropped + cap_dropped
            if total_dropped:
                surface = case.get("surface")
                if not isinstance(surface, dict):
                    surface = {}
                    case["surface"] = surface
                previous_dropped = surface.get("dropped")
                if isinstance(previous_dropped, int) and not isinstance(previous_dropped, bool):
                    surface["dropped"] = previous_dropped + total_dropped
                else:
                    surface["dropped"] = total_dropped
            if added or updated or total_dropped or map_changed:
                self.store.save_case(case)
        return {
            "added": added,
            "updated": updated,
            "untested": len(untested(case)),
            "dropped": parsed_dropped + cap_dropped,
        }

    @staticmethod
    def _lead_key(lead: dict[str, Any]) -> tuple[Any, ...]:
        return (
            str(lead.get("kind") or ""),
            str(lead.get("tool") or ""),
            str(lead.get("file") or ""),
            lead.get("line"),
            str(lead.get("pattern") or lead.get("rule") or ""),
            str(lead.get("package") or ""),
            str(lead.get("detail") or ""),
        )

    @staticmethod
    def _surface_lists(case: dict[str, Any]) -> tuple[dict[str, Any], list[Any], list[Any]]:
        surface = case.get("surface")
        if not isinstance(surface, dict):
            surface = {}
            case["surface"] = surface
        raw_leads = surface.get("leads")
        if not isinstance(raw_leads, list):
            raw_leads = []
            surface["leads"] = raw_leads
        raw_runs = surface.get("scanner_runs")
        if not isinstance(raw_runs, list):
            raw_runs = []
            surface["scanner_runs"] = raw_runs
        return surface, raw_leads, raw_runs

    @_locked
    def record_source_routes(self, source_path: str) -> dict[str, Any]:
        """Scan one local source path, add routes to the surface ledger and store leads."""
        from kaiken.secretscan import mask_secret_matches
        from kaiken.sourcecode import require_source_path, scan_source_tree

        case = self._editable_case()
        cleaned = require_source_path(source_path)
        scan = scan_source_tree(self.store.root, cleaned)
        source_label = f"source:{scan['source']}"[:MAX_REASON_CHARS]
        discovered: list[dict[str, Any]] = []
        for route in scan["routes"]:
            path = str(route.get("path") or "")
            discovered.append(
                {
                    "method": route.get("method"),
                    "path": path,
                    "url": path,
                    "template": is_template(path),
                    "source_derived": True,
                    "file": route.get("file", ""),
                    "line": route.get("line"),
                    "handler": route.get("handler", ""),
                    "middleware": route.get("middleware", ""),
                    "framework": route.get("framework", ""),
                }
            )
        added, dropped = self._add_endpoints(case, discovered, source_label)
        _surface, stored_leads, _runs = self._surface_lists(case)
        known = {self._lead_key(item) for item in stored_leads if isinstance(item, dict)}
        recorded_leads = 0
        for raw in scan["leads"]:
            snippet, _ = mask_secret_matches(str(raw.get("snippet") or ""))
            lead = {
                "kind": "source-pattern",
                "tool": "source-pattern",
                "pattern": str(raw.get("pattern") or ""),
                "file": str(raw.get("file") or ""),
                "line": raw.get("line"),
                "snippet": snippet[:220],
                "label": SURFACE_LEAD_LABEL,
            }
            key = self._lead_key(lead)
            if key in known or len(stored_leads) >= MAX_SURFACE_LEADS:
                continue
            stored_leads.append(lead)
            known.add(key)
            recorded_leads += 1
        self.store.append_audit(
            case,
            "source_scan",
            f"{scan['source']}: {len(discovered)} route(s), {recorded_leads} lead(s)",
        )
        self.store.save_case(case)
        result_leads = [{**item, "label": SURFACE_LEAD_LABEL} for item in scan["leads"]]
        return {
            "source": scan["source"],
            "files_scanned": scan["files_scanned"],
            "routes": scan["routes"],
            "route_count": len(scan["routes"]),
            "added": added,
            "dropped": dropped,
            "leads": result_leads,
            "leads_recorded": recorded_leads,
            "untested": len(untested(case)),
            "truncated": scan["truncated"],
        }

    @_locked
    def record_scanner_result(self, tool: str, output: str) -> dict[str, Any]:
        """Store scanner hits as unproven surface leads and record the run honestly."""
        from kaiken import toolbox
        from kaiken.secretscan import mask_secret_matches

        case = self._editable_case()
        parsed = toolbox.parse_scanner_output(tool, output)
        status = str(parsed.get("status") or "unknown")
        summary = str(parsed.get("summary") or "")
        _surface, stored_leads, runs = self._surface_lists(case)
        known = {self._lead_key(item) for item in stored_leads if isinstance(item, dict)}
        recorded = 0
        stored_now: list[dict[str, Any]] = []
        raw_leads = parsed.get("leads")
        lead_items = raw_leads if isinstance(raw_leads, list) else []
        for raw in lead_items:
            if not isinstance(raw, dict):
                continue
            detail, _ = mask_secret_matches(str(raw.get("detail") or ""))
            lead = {
                "kind": "scanner",
                "tool": tool,
                "rule": str(raw.get("rule") or ""),
                "file": str(raw.get("file") or ""),
                "line": raw.get("line"),
                "detail": detail[:300],
                "label": SURFACE_LEAD_LABEL,
            }
            for extra in ("package", "ecosystem"):
                if raw.get(extra):
                    lead[extra] = str(raw[extra])
            key = self._lead_key(lead)
            if key in known:
                continue
            if len(stored_leads) >= MAX_SURFACE_LEADS:
                break
            stored_leads.append(lead)
            known.add(key)
            stored_now.append(lead)
            recorded += 1
        runs.append(
            {
                "tool": tool,
                "status": status,
                "summary": summary[:500],
                "recorded": recorded,
                "at": now_iso(),
            }
        )
        if len(runs) > MAX_SCANNER_RUNS:
            del runs[: len(runs) - MAX_SCANNER_RUNS]
        self.store.append_audit(case, "scanner_run", f"{tool}: {status} ({recorded} lead(s))")
        self.store.save_case(case)
        return {
            "tool": tool,
            "status": status,
            "summary": summary,
            "recorded": recorded,
            "leads": stored_now,
        }

    @_locked
    def begin_second_check(self, hypothesis_id: str, *, after_request: int) -> None:
        """Remember where the traffic log stood when a second check started."""
        case = self._editable_case()
        hyp = self._find_hypothesis(case, hypothesis_id)
        hyp["verify_started"] = {"at": now_iso(), "after_request": int(after_request)}
        self.store.append_audit(case, "verify_started", str(hyp["id"]))
        self.store.save_case(case)

    @_locked
    def record_verification(
        self,
        hypothesis_id: str,
        *,
        outcome: str,
        facts: dict[str, Any] | None = None,
        attack: str = "",
        control: str = "",
        suggested_severity: str = "",
        severity_reason: str = "",
        model: str = "",
        provider: str = "",
        model_source: str = "same",
        helper_model: str = "",
        main_model: str = "",
        turns: int = 0,
        tool_calls: int = 0,
        transcript: dict[str, Any] | None = None,
        transcript_path: str = "",
        transcript_sha256: str = "",
        reason: str = "",
        request_ids: list[str] | None = None,
    ) -> dict[str, Any]:
        """Store the second-check result on a hypothesis, service-managed."""
        case = self._editable_case()
        hyp = self._find_hypothesis(case, hypothesis_id)
        clean_outcome = str(outcome or "").strip().lower()
        if clean_outcome not in VERIFY_OUTCOMES:
            raise HarnessError("verification outcome must be one of: " + ", ".join(VERIFY_OUTCOMES))
        clean_facts: dict[str, str] = {}
        raw_facts = facts if isinstance(facts, dict) else {}
        for key in VERIFY_FACTS:
            value = raw_facts.get(key)
            text = " ".join(value.split()) if isinstance(value, str) else ""
            if text:
                clean_facts[key] = text[:1000]
        clean_attack = " ".join(attack.split())[:2000] if isinstance(attack, str) else ""
        clean_control = " ".join(control.split())[:2000] if isinstance(control, str) else ""
        if clean_outcome == "reproduced" and (
            len(clean_facts) != len(VERIFY_FACTS)
            or not clean_attack
            or not clean_control
            or clean_attack.lower() == clean_control.lower()
            or not isinstance(tool_calls, int)
            or isinstance(tool_calls, bool)
            or tool_calls < 1
        ):
            clean_outcome = "unclear"
        severity_text = (
            suggested_severity.strip().lower()
            if isinstance(suggested_severity, str)
            and suggested_severity.strip().lower() in SEVERITIES
            else ""
        )
        source_text = model_source if model_source in ("separate", "host") else "same"
        highest = 0
        for item in case.get("hypotheses", []):
            if not isinstance(item, dict):
                continue
            existing_record = item.get("verify")
            if not isinstance(existing_record, dict):
                continue
            raw_id = existing_record.get("id")
            if isinstance(raw_id, str) and raw_id.startswith("V-") and raw_id[2:].isdigit():
                highest = max(highest, int(raw_id[2:]))
        verify_id = f"V-{highest + 1}"
        saved_path = transcript_path
        saved_sha = transcript_sha256
        if isinstance(transcript, dict):
            saved_path = self.store.save_verification_transcript(
                str(case.get("id", "case")), verify_id, transcript
            )
            saved_sha = hashlib.sha256((self.store.root / saved_path).read_bytes()).hexdigest()
        record: dict[str, Any] = {
            "id": verify_id,
            "outcome": clean_outcome,
            "facts": clean_facts,
            "attack": clean_attack,
            "control": clean_control,
            "suggested_severity": severity_text,
            "severity_reason": " ".join(severity_reason.split())[:1000]
            if isinstance(severity_reason, str)
            else "",
            "model": model.strip() if isinstance(model, str) else "",
            "provider": provider.strip() if isinstance(provider, str) else "",
            "model_source": source_text,
            "helper_model": (helper_model or model).strip()
            if isinstance(helper_model or model, str)
            else "",
            "main_model": main_model.strip() if isinstance(main_model, str) else "",
            "turns": turns if isinstance(turns, int) and not isinstance(turns, bool) else 0,
            "tool_calls": tool_calls
            if isinstance(tool_calls, int) and not isinstance(tool_calls, bool)
            else 0,
            "transcript_path": saved_path,
            "transcript_sha256": saved_sha,
            "recorded_at": now_iso(),
            # A coding agent's own subagent may have seen the case; Kaiken cannot check that.
            "blind": source_text != "host",
            "reason": " ".join(reason.split())[:500] if isinstance(reason, str) else "",
            "request_ids": [str(rid) for rid in request_ids or []][:2],
            # What was checked, so a changed finding needs a new check.
            "target": str(hyp.get("target") or ""),
            "evidence_ids": [str(eid) for eid in hyp.get("evidence_ids") or []],
        }
        hyp.pop("verify_started", None)
        hyp["verify"] = record
        self.store.append_audit(
            case, "verify_recorded", f"{hyp['id']}: {clean_outcome} ({record['model']})"
        )
        self.store.save_case(case)
        return record

    @_locked
    def mark_surface_control(
        self,
        *,
        method: str,
        url: str,
        request_id: str,
        control_request_id: str,
        same: bool,
    ) -> int:
        """Record a random-path control for the endpoint a request covered."""
        case = self.case()
        if case.get("status") == "closed":
            return 0
        changed = 0
        for endpoint in match_endpoints(ledger(case), method, url):
            raw_ids = endpoint.get("request_ids")
            ids: list[Any] = raw_ids if isinstance(raw_ids, list) else []
            if request_id and request_id not in ids:
                continue
            endpoint["control_request_id"] = control_request_id
            endpoint["control_same"] = bool(same)
            if same and endpoint.get("status") == "tested":
                endpoint["status"] = "reached"
                endpoint["skip_reason"] = ""
                endpoint["status_class"] = endpoint.get("status_class") or "2xx"
            changed += 1
        if changed:
            self.store.save_case(case)
        return changed

    @_locked
    def skip_surface_endpoint(self, endpoint_id: str, reason: str) -> str:
        case = self._editable_case()
        # One line, because the reason is shown in the report.
        text = " ".join(self._require_text(reason, "reason").split())
        if len(text) > MAX_REASON_CHARS:
            raise HarnessError(f"reason must be at most {MAX_REASON_CHARS} characters.")
        if find_secret_patterns(text):
            raise HarnessError("reason looks like it contains a secret. Remove it first.")
        wanted = endpoint_id.strip() if isinstance(endpoint_id, str) else ""
        if wanted.lower() in ("rest", "remaining", "all", "*"):
            return self._skip_surface_rest(case, text)
        # Several ids can share one reason. Check every id first, so a bad one skips nothing.
        ids = list(dict.fromkeys(parse_evidence_ids(endpoint_id))) or [wanted]
        if len(ids) > MAX_SKIP_IDS:
            raise HarnessError(f"skip at most {MAX_SKIP_IDS} endpoints in one call.")
        by_id = {str(ep.get("id")): ep for ep in ledger(case)}
        for ident in ids:
            endpoint = by_id.get(ident)
            if endpoint is None:
                raise HarnessError(f"no endpoint {ident!r}. Use kaiken_surface for the list.")
            if endpoint.get("status") in ("tested", "skipped", "not_reached"):
                raise HarnessError(f"{ident} is already {endpoint['status']}.")
        for ident in ids:
            by_id[ident].update(status="skipped", skip_reason=text)
            self.store.append_audit(case, "skip_surface", f"{ident}: {text[:120]}")
        return self._edit_result(case, f"Skipped {', '.join(ids)}.")

    def _skip_surface_rest(self, case: dict[str, Any], text: str) -> str:
        """Bulk-mark every remaining endpoint not reached once the request budget is spent."""
        scope = case.get("scope")
        budget = scope.get("budget") if isinstance(scope, dict) else None
        raw_limit = budget.get("max_requests") if isinstance(budget, dict) else None
        usage = case.get("usage")
        used = usage.get("http_requests") if isinstance(usage, dict) else 0
        limit = (
            int(raw_limit)
            if isinstance(raw_limit, (int, float))
            and not isinstance(raw_limit, bool)
            and raw_limit > 0
            else None
        )
        used_int = int(used) if isinstance(used, (int, float)) and not isinstance(used, bool) else 0
        if limit is None or used_int < limit:
            raise HarnessError(
                "marking all remaining endpoints not reached is only for a spent request budget. "
                "Test them with surface_sweep or skip each one with an honest reason."
            )
        pending = untested(case)
        if not pending:
            raise HarnessError("no endpoints are left untested.")
        for endpoint in pending:
            endpoint.update(status="not_reached", skip_reason=text)
        self.store.append_audit(case, "not_reached_surface", f"{len(pending)}: {text[:120]}")
        return self._edit_result(
            case,
            f"Marked {len(pending)} endpoint(s) not reached (request budget spent).",
        )

    @_locked
    def mark_surface_tested(self, endpoint_id: str, reference: str) -> str:
        """Mark an endpoint tested from a host agent's own request, with a short reference."""
        case = self._editable_case()
        text = " ".join(self._require_text(reference, "reference").split())
        if len(text) > MAX_REASON_CHARS:
            raise HarnessError(f"reference must be at most {MAX_REASON_CHARS} characters.")
        if find_secret_patterns(text):
            raise HarnessError("reference looks like it contains a secret. Remove it first.")
        wanted = endpoint_id.strip() if isinstance(endpoint_id, str) else ""
        endpoint = next((ep for ep in ledger(case) if ep.get("id") == wanted), None)
        if endpoint is None:
            raise HarnessError(f"no endpoint {endpoint_id!r}. Use kaiken_surface for the list.")
        if endpoint.get("status") == "tested":
            raise HarnessError(f"{wanted} is already tested.")
        endpoint.update(status="tested", skip_reason="", test_reference=text)
        self.store.append_audit(case, "test_surface", f"{wanted}: {text[:120]}")
        return self._edit_result(case, f"Marked {wanted} tested.")

    @_locked
    def request_scope(self, target: str, reason: str) -> str:
        """Record an agent's request for a person to add a target to scope.allow."""
        case = self._editable_case()
        target_text = " ".join(self._require_text(target, "target").split())
        from kaiken.scope import validate_allow_entries

        validate_allow_entries([target_text], root=self.store.root)
        reason_text = " ".join(self._require_text(reason, "reason").split())
        if len(reason_text) > MAX_REASON_CHARS:
            raise HarnessError(f"reason must be at most {MAX_REASON_CHARS} characters.")
        if find_secret_patterns(reason_text):
            raise HarnessError("reason looks like it contains a secret. Remove it first.")
        raw_scope = case.get("scope")
        allow = raw_scope.get("allow") if isinstance(raw_scope, dict) else None
        if isinstance(allow, list) and target_text in allow:
            raise HarnessError(f"{target_text} is already in scope.allow.")
        self._refuse_denied_target(case, target_text)
        for existing in scope_request_summary(case, limit=0):
            if existing.get("status") == "pending" and existing.get("target") == target_text:
                raise HarnessError(
                    f"a pending scope request for {target_text} already exists: "
                    f"{existing.get('id', '?')}. Ask a person to answer it."
                )
        item = {
            "target": target_text,
            "reason": reason_text,
            "source": "agent",
            "status": "pending",
        }
        added = self.store.add_item(case, "scope_requests", item, allow_reserved=True)
        self.store.append_audit(case, "scope_request", f"{added.get('id')}: {target_text[:160]}")
        return self._edit_result(
            case,
            f"Recorded scope request {added.get('id')} for {target_text}. A person must answer "
            f"it in their own terminal (kaiken answer-scope {added.get('id')} --decision "
            "approve|deny --by NAME --reason TEXT); the agent cannot approve or deny it, and "
            "must not test the target until it is approved.",
        )

    @staticmethod
    def _refuse_denied_target(case: dict[str, Any], target: str) -> None:
        """Adding a target the owner put in scope.deny would look open but stay blocked."""
        from kaiken.scope import deny_rules, url_access

        if url_access(target, [], deny_rules(case)).reason == "denied":
            raise HarnessError(
                f"{target} is covered by a scope.deny rule, so it cannot be added to "
                "scope.allow. Nothing was recorded. Only a person can change scope.deny."
            )

    def scope_request_request(self, request_id: str) -> tuple[str, str]:
        """What a person is asked to decide on a scope request, and a digest for that text."""
        case = self.case()
        entry = self._find_scope_request(case, request_id)
        raw_scope = case.get("scope")
        limits = raw_scope if isinstance(raw_scope, dict) else {}
        allow = limits.get("allow")
        allow_text = "; ".join(_plain(v) for v in allow) if isinstance(allow, list) else "none"
        deny = limits.get("deny")
        deny_text = "; ".join(_plain(v) for v in deny) if isinstance(deny, list) else "none"
        status = _plain(entry.get("status") or "pending")
        lines = [
            f"Scope request {_plain(entry.get('id'))}: {status}",
            f"Target: {_plain(entry.get('target'))}",
            f"Reason: {_plain(entry.get('reason'))}",
            f"Current scope allow: {allow_text or 'none'}",
            f"Current scope deny: {deny_text or 'none'}",
        ]
        if entry.get("decided_by"):
            lines.append(f"Decided by: {_plain(entry.get('decided_by'))}")
        if entry.get("decision_reason"):
            lines.append(f"Decision reason: {_plain(entry.get('decision_reason'))}")
        text = f"Case {case.get('id')}: {_plain(case.get('title'))}\n  " + "\n  ".join(lines)
        return text, hashlib.sha256(text.encode("utf-8")).hexdigest()

    def _find_scope_request(self, case: dict[str, Any], request_id: str) -> dict[str, Any]:
        wanted = request_id.strip().upper() if isinstance(request_id, str) else ""
        for entry in scope_request_summary(case, limit=0):
            if str(entry.get("id", "")).upper() == wanted:
                return entry
        raise HarnessError(
            f"no scope request {request_id!r} found (pending ids are listed in `kaiken status` "
            "and `kaiken next`)."
        )

    @_locked
    def answer_scope_request(
        self,
        request_id: str,
        *,
        decision: str,
        approved_by: str,
        reason: str = "",
        shown: str = "",
    ) -> str:
        """Record a person's decision on a scope request (person-only in the CLI path)."""
        case = self._editable_case()
        entry = self._find_scope_request(case, request_id)
        wanted = decision.strip().lower() if isinstance(decision, str) else ""
        if wanted in ("approve", "approved"):
            status = "approved"
        elif wanted in ("deny", "denied"):
            status = "denied"
        else:
            raise HarnessError("decision must be approve or deny.")
        if entry.get("status") != "pending":
            raise HarnessError(
                f"scope request {entry.get('id', '?')} is already answered "
                f"({entry.get('status', '?')})."
            )
        if shown and shown != self.scope_request_request(str(entry.get("id", "")))[1]:
            raise HarnessError(
                "the scope request or scope changed while you were reading. Nothing was "
                "recorded. Run the command again to see the current text."
            )
        by_text = self._require_text(approved_by, "decided_by (who approved or denied this?)")
        reason_text = self._require_text(reason, "reason")
        target = _plain(entry.get("target"))
        if status == "approved":
            self._refuse_denied_target(case, target)
            raw_scope = case.get("scope")
            allow = raw_scope.get("allow") if isinstance(raw_scope, dict) else None
            current = list(allow) if isinstance(allow, list) else []
            if target not in current:
                current.append(target)
                self._apply_set(case, "scope.allow", current)
            message = (
                f"Scope request {entry.get('id', '?')} approved by {by_text}. "
                f"Added {target} to scope.allow."
            )
        else:
            message = (
                f"Scope request {entry.get('id', '?')} denied by {by_text}. "
                f"{target} was not added to scope.allow."
            )
        entry.update(
            status=status,
            decided_by=by_text,
            decision_reason=reason_text,
            answered_at=now_iso(),
        )
        self.store.append_audit(
            case,
            "scope_request_answer",
            f"{entry.get('id', '?')} {status} by {by_text}: {reason_text[:120]}",
        )
        return self._edit_result(case, message)

    def approval_request(self, scope: str) -> tuple[str, str]:
        """What a person is asked to approve, and a digest that ties their answer to it."""
        case = self.case()
        wanted = self._require_text(scope, "scope")
        if wanted in WIDE_APPROVALS:
            lines = [f"{wanted}: {WIDE_APPROVALS[wanted]}"]
        else:
            hyp = self._approvable_hypothesis(case, wanted)
            lines = [f"{key.replace('_', ' ')}: {_plain(hyp.get(key))}" for key in APPROVAL_FIELDS]
        raw_scope = case.get("scope")
        limits = raw_scope if isinstance(raw_scope, dict) else {}
        for key in ("allow", "deny", "rules"):
            values = limits.get(key)
            shown = "; ".join(_plain(v) for v in values) if isinstance(values, list) else ""
            lines.append(f"scope {key}: {shown or 'none'}")
        text = f"Case {case.get('id')}: {_plain(case.get('title'))}\n  " + "\n  ".join(lines)
        return text, hashlib.sha256(text.encode("utf-8")).hexdigest()

    def _approvable_hypothesis(self, case: dict[str, Any], scope: str) -> dict[str, Any]:
        try:
            return self._find_hypothesis(case, scope)
        except HarnessError:
            raise HarnessError(
                "approval scope must be a hypothesis id (for example H-1), 'fix', "
                "'http-write', 'active-tests', 'write-tests' or 'shell-network'."
            ) from None

    @_locked
    def approve(
        self,
        scope: str,
        reason: str,
        approved_by: str = "",
        *,
        method: str = "api",
        shown: str = "",
    ) -> str:
        """Record a human decision. An approval always names the person who gave it.

        method says how it was given (see report.APPROVAL_METHODS). shown is the digest
        from approval_request: when it is set, the approval only counts for that text.
        """
        case = self._editable_case()
        scope_text = self._require_text(scope, "scope")
        if shown and shown != self.approval_request(scope_text)[1]:
            raise HarnessError(
                f"{scope_text} or the scope changed while you were reading. Nothing was approved. "
                "Run the command again to see the current text."
            )
        reason_text = self._require_text(reason, "reason")
        by_text = self._require_text(approved_by, "approved_by (who approved this?)")
        item: dict[str, Any] = {
            "scope": scope_text,
            "decision": "approved",
            "reason": reason_text,
            "approved_by": by_text,
            "method": method,
        }
        if scope_text not in WIDE_APPROVALS:
            hyp = self._approvable_hypothesis(case, scope_text)
            item["hypothesis_fingerprint"] = hypothesis_fingerprint(hyp)
        added = self.store.add_item(case, "approvals", item, allow_reserved=True)
        self.store.append_audit(
            case, "approved", f"{item['scope']} by {by_text}: {reason_text[:120]}"
        )
        return self._edit_result(
            case, f"Recorded approval {added['id']} for {item['scope']} by {by_text}."
        )

    @_locked
    def set_mode(self, mode: str) -> str:
        mode = validate_mode(mode)
        case = self.case()
        if case.get("status") == "closed":
            raise HarnessError("This case is closed. Create a new case with `kaiken new`.")
        case["mode"] = mode
        self.store.append_audit(case, "mode", mode)
        self.store.save_case(case)
        self.store.update_config(mode=mode)
        return f"Mode set to {mode}."

    # ---- flow ----------------------------------------------------------

    @_locked
    def advance(self, *, skip: str = "") -> str:
        case = self.case()
        if case.get("status") == "closed":
            raise HarnessError("This case is already closed.")
        current = str(case.get("stage", "scope"))
        stage = stage_by_id(current)
        track = str(case.get("track", "engineer"))
        nxt = next_stage_id(current)
        history = _history_blockers(case, current, root=self.store.root)

        if skip.strip():
            if not is_optional_for(current, track):
                raise HarnessError(
                    f"Stage {current!r} is required for the {track} track. Pass its gate instead of skipping it."
                )
            if nxt is None:
                raise HarnessError("There is no next stage after the final stage.")
            if history:
                raise HarnessError(
                    "Earlier stage gate no longer passes:\n"
                    + "\n".join(f"  - {item}" for item in history)
                )
            reason = skip.strip()
            if not isinstance(case.get("skipped"), list):
                case["skipped"] = []
            case["skipped"].append({"stage": current, "reason": reason, "at": now_iso()})
            self.store.append_audit(case, "skipped", f"{current}: {reason}")
            case["stage"] = nxt
            self.store.save_case(case)
            return f"Skipped {stage['title']} ({current}) for the {track} track: {reason}\nNext stage: {stage_by_id(nxt)['title']} ({nxt})."

        gate = self.gate(case)
        if not gate.passed or history:
            lines = [f"Gate blocked for stage {current!r}:"]
            lines += [f"  - {item.message}" for item in gate.blockers]
            if history:
                lines.append("Earlier stage gate no longer passes:")
                lines += [f"  - {item}" for item in history]
            raise HarnessError("\n".join(lines))

        if nxt is None:
            skipped = _skipped_stages(case)
            raw_retest = case.get("retest")
            retest: dict[str, Any] = raw_retest if isinstance(raw_retest, dict) else {}
            outcome = str(retest.get("outcome", "")).strip()
            if track == "engineer" and "retest" not in skipped and outcome != "not_reproduced":
                raise HarnessError(
                    "This engineer case cannot close as fixed: the retest outcome is "
                    f"{outcome or 'missing'!r}. Fix and retest, or close it honestly as not fixed "
                    'with `kaiken close --reason "..."`.'
                )
            case["status"] = "closed"
            case["closed_at"] = now_iso()
            self.store.append_audit(case, "closed", "case complete")
            self.store.save_case(case)
            outcome = str(retest.get("outcome", "not recorded"))
            message = (
                "Case closed. Every gate passed, including the learning note. "
                f"Retest outcome: {outcome}.\n"
                "Export the report with `kaiken export --out kaiken-report.md`."
            )
            created_lines = created_summary_lines(case)
            if created_lines:
                message += "\nCreated test objects (clean up):\n" + "\n".join(
                    f"  - {line}" for line in created_lines
                )
            return message

        case["stage"] = nxt
        self.store.append_audit(case, "advanced", f"{current} -> {nxt}")
        self.store.save_case(case)
        next_stage = stage_by_id(nxt)
        optional = " (optional for this track)" if is_optional_for(nxt, track) else ""
        return f"Advanced to {next_stage['title']} ({nxt}){optional}. Run `kaiken next` for the checklist."

    @_locked
    def close(self, reason: str) -> str:
        reason = (reason or "").strip()
        if not reason:
            raise HarnessError('Closing needs a reason. Use `kaiken close --reason "..."`.')
        case = self.case()
        if case.get("status") == "closed":
            raise HarnessError("This case is already closed.")
        case["status"] = "closed"
        case["close_reason"] = reason
        case["closed_at"] = now_iso()
        self.store.append_audit(case, "closed", reason)
        self.store.save_case(case)
        message = f"Case closed: {reason}"
        created_lines = created_summary_lines(case)
        if created_lines:
            message += "\nCreated test objects (clean up):\n" + "\n".join(
                f"  - {line}" for line in created_lines
            )
        return message

    def close_by_agent(self, reason: str) -> str:
        """close() for an agent. "Nothing found" must not hide endpoints nobody tested."""
        left = [
            f"{ep.get('id')} {ep.get('method')} {ep.get('path')}" for ep in untested(self.case())
        ]
        if left:
            more = f" and {len(left) - 5} more" if len(left) > 5 else ""
            raise HarnessError(
                f"{len(left)} endpoint(s) are still untested: {', '.join(left[:5])}{more}. Test them "
                "with surface_sweep (MCP: kaiken_surface_sweep), or skip each one with an honest "
                "reason through kaiken_surface_skip. A person can still run `kaiken close`."
            )
        return self.close(reason)

    def export(self, out: str | Path, fmt: str = "md") -> Path:
        from kaiken.report import export_content

        target = Path(out)
        if not target.is_absolute():
            target = self.store.root / target
        with self.store.edit_lock():
            case = self.case()
            content = export_content(case, fmt)
            with contextlib.suppress(OSError):
                self.store.save_case(case)
        Store._atomic_write(target, canaries.guard_output(self, content))
        return target

    # ---- known issues --------------------------------------------------

    def known_list(self) -> dict[str, Any]:
        payload = self.store.load_known_payload()
        issues = payload["issues"]
        targets = payload["targets"] or known_targets(issues)
        return {
            "path": str(self.store.known_issues_path()),
            "version": payload["version"],
            "targets": targets,
            "issues": issues,
        }

    def _merge_known(
        self, existing: list[dict[str, Any]], incoming: list[dict[str, Any]]
    ) -> tuple[list[dict[str, Any]], int]:
        merged = [
            normalize_known_entry(item, source=f" #{index + 1}", allow_missing_proof=True)
            for index, item in enumerate(existing)
        ]
        added = 0
        for entry in incoming:
            key = (entry["fingerprint"], entry["proof_hash"])
            found = False
            for index, current in enumerate(merged):
                if (current["fingerprint"], current["proof_hash"]) == key:
                    merged[index] = entry
                    found = True
                    break
            if not found:
                merged.append(entry)
                added += 1
        return merged, added

    @_locked
    def known_add(self, hypothesis_id: str, note: str = "") -> str:
        case = self._editable_case()
        hyp = self._find_hypothesis(case, hypothesis_id)
        if str(hyp.get("status", "")) != "proven":
            raise HarnessError(
                f"{hypothesis_id} is not proven. Only a proven finding can be added as a known issue."
            )
        note_text = note.strip() if isinstance(note, str) else ""
        found = sorted(set(find_secret_patterns(note_text)))
        if found:
            raise HarnessError(
                "known issue note looks like it contains a secret ("
                + ", ".join(found)
                + "). Remove the secret value first."
            )
        info = finding_fingerprint(case, hyp)
        entry = normalize_known_entry(
            {
                "fingerprint": info["fingerprint"],
                "proof_hash": proof_hash(hyp.get("proof")),
                "parts": info["parts"],
                "gaps": info["gaps"],
                "title": str(hyp.get("title") or ""),
                "bug_class": str(hyp.get("bug_class") or ""),
                "target": str(hyp.get("target") or ""),
                "note": note_text,
            }
        )
        existing = self.store.load_known_payload()["issues"]
        merged, added = self._merge_known(existing, [entry])
        self.store.save_known_payload(
            {"version": 1, "targets": known_targets(merged), "issues": merged}
        )
        case["known_issues"] = list(merged)
        self.store.append_audit(case, "known_add", entry["fingerprint"])
        self.store.save_case(case)
        verb = "Added" if added else "Updated"
        return f"{verb} known issue {entry['fingerprint']} for {hypothesis_id}."

    @_locked
    def known_import(self, file_path: str) -> str:
        case = self._editable_case()
        raw_path = file_path.strip() if isinstance(file_path, str) else ""
        if not raw_path:
            raise HarnessError("known import needs an explicit file path.")
        path = Path(raw_path).expanduser()
        if not path.is_absolute():
            path = Path.cwd() / path
        if not path.is_file():
            raise HarnessError(f"known issues import file not found: {path}")
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise HarnessError(f"could not read known issues file {path}: {exc}") from None
        if isinstance(data, list):
            raw_issues: Any = data
        elif isinstance(data, dict):
            raw_issues = data.get("issues", data.get("known_issues"))
        else:
            raise HarnessError(
                "known issues import file must hold a list or an object with issues."
            )
        if not isinstance(raw_issues, list):
            raise HarnessError("known issues import file needs an issues list.")
        if len(raw_issues) > 1000:
            raise HarnessError("known issues import file has too many entries (limit 1000).")
        incoming = [
            normalize_known_entry(item, source=f" #{index + 1}")
            for index, item in enumerate(raw_issues)
        ]
        for index, entry in enumerate(incoming):
            found = sorted(
                set(
                    find_secret_patterns(entry["note"])
                    + find_secret_patterns(entry["title"])
                    + find_secret_patterns(entry["target"])
                )
            )
            if found:
                raise HarnessError(
                    f"known issue #{index + 1} looks like it contains a secret ("
                    + ", ".join(found)
                    + "). Remove the secret value first."
                )
        if not incoming:
            raise HarnessError("known issues import file has no issues.")
        existing = self.store.load_known_payload()["issues"]
        merged, added = self._merge_known(existing, incoming)
        self.store.save_known_payload(
            {"version": 1, "targets": known_targets(merged), "issues": merged}
        )
        case["known_issues"] = list(merged)
        self.store.append_audit(case, "known_import", f"{added} new, {len(merged)} total")
        self.store.save_case(case)
        return f"Imported {len(incoming)} known issue(s): {added} new, {len(merged)} total."


def _blocker_suffix(gate: GateResult, warnings: list[CheckResult] | None = None) -> str:
    if gate.passed:
        return ""
    lines = [""]
    lines += [f"  - {item.message}" for item in gate.blockers]
    shown = gate.warnings if warnings is None else warnings
    lines += [f"  ! {item.message}" for item in shown]
    return "\n" + "\n".join(lines)
