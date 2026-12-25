"""The harness service: one API used by the CLI, MCP server and own agent loop."""

from __future__ import annotations

import contextlib
import functools
import hashlib
import json
import re
import unicodedata
from collections.abc import Callable
from pathlib import Path
from typing import Any, TypeVar

from gotiq.coach import render_explain, render_next, render_status
from gotiq.errors import HarnessError
from gotiq.gates import RISKS, SEVERITIES, GateResult, evaluate_stage, hypothesis_fingerprint
from gotiq.playbook import (
    index_of,
    is_optional_for,
    next_stage_id,
    stage_by_id,
    stage_ids,
    stages,
    validate_mode,
)
from gotiq.redact import mask_exchange_snapshot
from gotiq.report import render_report
from gotiq.secretscan import find_secret_patterns
from gotiq.store import (
    RESERVED_FIELDS,
    Store,
    now_iso,
    parse_value,
    path_parts,
    read_jsonl,
)
from gotiq.surface import (
    MAX_ENDPOINTS,
    MAX_REASON_CHARS,
    auto_skip_reason,
    classify_http_result,
    ledger,
    match_endpoints,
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
_REQUEST_ID_TOKEN = re.compile(r"\bREQ-\d+\b", re.IGNORECASE)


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
    "map.assets",
    "map.entrypoints",
    "map.trust_boundaries",
    "report.steps",
    "report.coverage",
}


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


def _history_blockers(case: dict[str, Any], current: str) -> list[str]:
    skipped = _skipped_stages(case)
    problems: list[str] = []
    for stage_id in stage_ids():
        if stage_id == current:
            break
        if stage_id in skipped:
            continue
        result = evaluate_stage({**case, "stage": stage_id})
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


class Harness:
    """Stateful facade over the store, playbook and gates."""

    def __init__(self, root: str | Path = ".", *, case_id: str | None = None) -> None:
        self.store = Store(root)
        self.case_id = case_id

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
        return evaluate_stage(case or self.case())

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
            raise HarnessError("This case is closed. Start a new case with `gotiq new`.")
        return case

    def _edit_result(self, case: dict[str, Any], message: str) -> str:
        self.store.save_case(case)
        gate = self.gate(case)
        return f"{message}\n{_gate_line(gate)}{_blocker_suffix(gate)}"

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

    @_locked
    def set_field(self, field: str, value: Any) -> str:
        case = self._editable_case()
        parsed = parse_value(value) if isinstance(value, str) else value
        parts = path_parts(field)
        if not parts:
            raise HarnessError("empty field path")
        root = parts[0]
        if root in RESERVED_FIELDS:
            # Raises the standard "managed by the harness" message.
            self.store.set_path(case, field, parsed)
        if root == "hypotheses":
            raise HarnessError(
                "hypotheses are changed with `gotiq hypothesis add`, `gotiq prove` and `gotiq resolve`, not generic set."
            )
        if root == "evidence":
            if not (len(parts) == 3 and parts[2] == "redacted"):
                raise HarnessError(
                    "evidence items are added with `gotiq evidence add`. Only evidence.<id>.redacted can be set."
                )
            if not isinstance(parsed, bool):
                raise HarnessError("redacted must be true or false.")
            canonical = f"evidence.{parts[1]}.redacted"
            self.store.set_path(case, canonical, parsed)
            self.store.append_audit(case, "set", canonical)
            return self._edit_result(case, f"Set {canonical}.")
        if root not in EDITABLE_ROOTS:
            raise HarnessError(f"unknown case field {root!r}")
        canonical = ".".join(parts)
        if len(parts) == 1 and root in OBJECT_ROOTS and not isinstance(parsed, dict):
            raise HarnessError(f"{root} must be a JSON object.")
        if canonical == "scope.budget" and not isinstance(parsed, dict):
            raise HarnessError("scope.budget must be a JSON object.")
        if canonical in LIST_FIELDS and not isinstance(parsed, list):
            raise HarnessError(f"{canonical} must be a list.")
        if canonical in BOOL_FIELDS and not isinstance(parsed, bool):
            raise HarnessError(f"{canonical} must be true or false.")
        if canonical == "title" and not isinstance(parsed, (str, int, float)):
            raise HarnessError("title must be text.")
        if canonical == "scope.deny":
            from gotiq.scope import parse_deny_rules

            parse_deny_rules(parsed)
        if canonical == "scope" and isinstance(parsed, dict):
            from gotiq.scope import parse_deny_rules

            parse_deny_rules(parsed.get("deny"))
        self.store.set_path(case, canonical, parsed)
        self.store.append_audit(case, "set", canonical)
        return self._edit_result(case, f"Set {canonical}.")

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
        if canonical == "scope.deny":
            from gotiq.scope import parse_deny_rules

            current = case.get("scope", {}).get("deny", [])
            parse_deny_rules([*(current if isinstance(current, list) else []), parsed])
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
    ) -> str:
        case = self._editable_case()
        risk_text = self._require_text(risk, "risk")
        if risk_text not in RISKS:
            raise HarnessError(f"risk must be one of: {', '.join(RISKS)}")
        severity_text = severity.strip().lower() if isinstance(severity, str) else ""
        if severity_text and severity_text not in SEVERITIES:
            raise HarnessError(f"severity must be one of: {', '.join(SEVERITIES)}")
        item = {
            "title": self._require_text(title, "title"),
            "bug_class": self._require_text(bug_class, "bug_class"),
            "target": self._require_text(target, "target"),
            "why": self._require_text(why, "why"),
            "impact": self._require_text(impact, "impact"),
            "test_plan": self._require_text(test_plan, "test_plan"),
            "risk": risk_text,
        }
        if severity_text:
            item["severity"] = severity_text
        added = self.store.add_item(case, "hypotheses", item)
        self.store.append_audit(case, "add", f"hypothesis {added['id']}")
        return self._edit_result(case, f"Added hypothesis {added['id']}.")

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
    ) -> str:
        if not isinstance(redacted, bool):
            raise HarnessError("redacted must be true or false.")
        case = self._editable_case()
        linked_id = hypothesis_id.strip() if isinstance(hypothesis_id, str) else ""
        if linked_id:
            # Fail before writing anything when the link points nowhere.
            self._find_hypothesis(case, linked_id)
        summary_text = self._require_text(summary, "summary")
        reference_text = reference.strip() if isinstance(reference, str) else ""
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
        if role_text and not requested_id:
            raise HarnessError("role requires a recorded request_id.")
        if role_text and role_text not in EVIDENCE_ROLES:
            raise HarnessError(f"role must be one of: {', '.join(EVIDENCE_ROLES)}")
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
        item: dict[str, Any] = {
            "kind": self._require_text(kind, "kind"),
            "summary": summary_text,
            "reference": reference_text,
            "redacted": redacted,
            "recorded": entry is not None,
            "stage": str(case.get("stage", "")),
        }
        if entry is not None:
            item["request_id"] = requested_id
            item["role"] = role_text or "normal"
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
        self.store.append_audit(case, "add", f"evidence {added['id']}")
        return self._edit_result(case, f"Added evidence {added['id']}.")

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
    ) -> str:
        case = self._editable_case()
        hyp = self._find_hypothesis(case, hypothesis_id)
        proof_text = self._require_text(proof, "proof")
        severity_text = severity.strip().lower() if isinstance(severity, str) else ""
        if severity_text and severity_text not in SEVERITIES:
            raise HarnessError(f"severity must be one of: {', '.join(SEVERITIES)}")
        if isinstance(evidence_ids, str):
            ids = [
                part.strip() for part in evidence_ids.replace(" ", ",").split(",") if part.strip()
            ]
        elif isinstance(evidence_ids, list):
            ids = [str(part).strip() for part in evidence_ids if str(part).strip()]
        else:
            ids = []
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
                f"cannot cite missing evidence {', '.join(missing)}. Add it with `gotiq evidence add` first."
            )
        for eid in ids:
            owner = by_id[eid].get("hypothesis_id")
            if isinstance(owner, str) and owner.strip() and owner.strip() != hypothesis_id:
                raise HarnessError(
                    f"evidence {eid} is linked to {owner.strip()}, not {hypothesis_id}."
                )
        hyp["status"] = "proven"
        hyp["proof"] = proof_text
        hyp["evidence_ids"] = list(dict.fromkeys(ids))
        # Optional triage fields, so an additional finding reads like the primary one.
        if isinstance(steps, str):
            step_list = [line.strip() for line in steps.splitlines() if line.strip()]
        elif isinstance(steps, list):
            step_list = [str(s).strip() for s in steps if str(s).strip()]
        else:
            step_list = []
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
        self.store.append_audit(case, "proved", f"{hypothesis_id}: {proof_text[:120]}")
        self.store.save_case(case)
        gate = self.gate(case)
        proof_gate = evaluate_stage({**case, "stage": "prove"})
        message = f"Marked {hyp['id']} as proven."
        if _proof_refused_for(proof_gate, str(hyp["id"])):
            message = (
                f"Marked {hyp['id']} as proven, but the proof is not accepted yet. "
                "Fix the blocker shown below, then run prove again."
            )
            return f"{message}\n{_gate_line(proof_gate)}{_blocker_suffix(proof_gate)}"
        return f"{message}\n{_gate_line(gate)}{_blocker_suffix(gate)}"

    @_locked
    def resolve_hypothesis(self, hypothesis_id: str, status: str, note: str = "") -> str:
        status = (status or "").strip()
        if status not in ("not_reproduced", "inconclusive", "dropped"):
            raise HarnessError(
                "status must be not_reproduced, inconclusive or dropped. To mark proven use `prove`."
            )
        case = self._editable_case()
        hyp = self._find_hypothesis(case, hypothesis_id)
        hyp["status"] = status
        if note.strip():
            hyp["note"] = note.strip()
        self.store.append_audit(case, "resolved", f"{hypothesis_id}: {status}")
        return self._edit_result(case, f"Marked {hyp['id']} as {status}.")

    # ---- API surface ---------------------------------------------------

    def surface_summary(self) -> dict[str, Any]:
        """Endpoint coverage counts plus the tracked endpoints."""
        return summarize(self.case())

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
    ) -> int:
        updated = 0
        for endpoint in match_endpoints(ledger(case), method, url):
            raw_ids = endpoint.get("request_ids")
            ids: list[Any] = raw_ids if isinstance(raw_ids, list) else []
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
            )
            if request_id not in ids:
                ids.append(request_id)
            endpoint["request_ids"] = ids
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
                updated = self._mark_probed(
                    case,
                    method,
                    url,
                    request_id,
                    status=status,
                    failed=failed,
                    content_type=content_type,
                    identity=identity,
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
            if added or updated or total_dropped:
                self.store.save_case(case)
        return {
            "added": added,
            "updated": updated,
            "untested": len(untested(case)),
            "dropped": parsed_dropped + cap_dropped,
        }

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
        endpoint = next((ep for ep in ledger(case) if ep.get("id") == wanted), None)
        if endpoint is None:
            raise HarnessError(f"no endpoint {endpoint_id!r}. Use gotiq_surface for the list.")
        if endpoint.get("status") in ("tested", "skipped", "not_reached"):
            raise HarnessError(f"{wanted} is already {endpoint['status']}.")
        endpoint.update(status="skipped", skip_reason=text)
        self.store.append_audit(case, "skip_surface", f"{wanted}: {text[:120]}")
        return self._edit_result(case, f"Skipped {wanted}.")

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
            raise HarnessError(f"no endpoint {endpoint_id!r}. Use gotiq_surface for the list.")
        if endpoint.get("status") == "tested":
            raise HarnessError(f"{wanted} is already tested.")
        endpoint.update(status="tested", skip_reason="", test_reference=text)
        self.store.append_audit(case, "test_surface", f"{wanted}: {text[:120]}")
        return self._edit_result(case, f"Marked {wanted} tested.")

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
            raise HarnessError("This case is closed. Create a new case with `gotiq new`.")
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
        history = _history_blockers(case, current)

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
                    'with `gotiq close --reason "..."`.'
                )
            case["status"] = "closed"
            case["closed_at"] = now_iso()
            self.store.append_audit(case, "closed", "case complete")
            self.store.save_case(case)
            outcome = str(retest.get("outcome", "not recorded"))
            return (
                "Case closed. Every gate passed, including the learning note. "
                f"Retest outcome: {outcome}.\n"
                "Export the report with `gotiq export --out gotiq-report.md`."
            )

        case["stage"] = nxt
        self.store.append_audit(case, "advanced", f"{current} -> {nxt}")
        self.store.save_case(case)
        next_stage = stage_by_id(nxt)
        optional = " (optional for this track)" if is_optional_for(nxt, track) else ""
        return f"Advanced to {next_stage['title']} ({nxt}){optional}. Run `gotiq next` for the checklist."

    @_locked
    def close(self, reason: str) -> str:
        reason = (reason or "").strip()
        if not reason:
            raise HarnessError('Closing needs a reason. Use `gotiq close --reason "..."`.')
        case = self.case()
        if case.get("status") == "closed":
            raise HarnessError("This case is already closed.")
        case["status"] = "closed"
        case["close_reason"] = reason
        case["closed_at"] = now_iso()
        self.store.append_audit(case, "closed", reason)
        self.store.save_case(case)
        return f"Case closed: {reason}"

    def close_by_agent(self, reason: str) -> str:
        """close() for an agent. "Nothing found" must not hide endpoints nobody tested."""
        left = [
            f"{ep.get('id')} {ep.get('method')} {ep.get('path')}" for ep in untested(self.case())
        ]
        if left:
            more = f" and {len(left) - 5} more" if len(left) > 5 else ""
            raise HarnessError(
                f"{len(left)} endpoint(s) are still untested: {', '.join(left[:5])}{more}. Test them "
                "with surface_sweep (MCP: gotiq_surface_sweep), or skip each one with an honest "
                "reason through gotiq_surface_skip. A person can still run `gotiq close`."
            )
        return self.close(reason)

    def export(self, out: str | Path, fmt: str = "md") -> Path:
        from gotiq.report import export_content

        target = Path(out)
        if not target.is_absolute():
            target = self.store.root / target
        with self.store.edit_lock():
            case = self.case()
            content = export_content(case, fmt)
            with contextlib.suppress(OSError):
                self.store.save_case(case)
        Store._atomic_write(target, content)
        return target


def _blocker_suffix(gate: GateResult) -> str:
    if gate.passed:
        return ""
    lines = [""]
    lines += [f"  - {item.message}" for item in gate.blockers]
    lines += [f"  ! {item.message}" for item in gate.warnings]
    return "\n" + "\n".join(lines)
