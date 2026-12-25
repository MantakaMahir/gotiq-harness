"""The harness service: one API used by the CLI, MCP server and own agent loop."""

from __future__ import annotations

import functools
import hashlib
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
from gotiq.report import render_report
from gotiq.secretscan import find_secret_patterns
from gotiq.store import RESERVED_FIELDS, Store, now_iso, parse_value, path_parts
from gotiq.surface import (
    MAX_ENDPOINTS,
    MAX_REASON_CHARS,
    auto_skip_reason,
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
        item: dict[str, Any] = {
            "kind": self._require_text(kind, "kind"),
            "summary": summary_text,
            "reference": reference_text,
            "redacted": redacted,
        }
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
        known = {
            str(item.get("id"))
            for item in case.get("evidence", [])
            if isinstance(item, dict) and item.get("id")
        }
        missing = [eid for eid in ids if eid not in known]
        if missing:
            raise HarnessError(
                f"cannot cite missing evidence {', '.join(missing)}. Add it with `gotiq evidence add` first."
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
        return self._edit_result(case, f"Marked {hyp['id']} as proven.")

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
    ) -> int:
        known = {(ep.get("method"), ep.get("path")) for ep in ledger(case)}
        added = 0
        for found in discovered:
            key = (found["method"], found["path"])
            # The cap covers the whole case, so many hostile specs cannot bloat it either.
            if key in known or len(known) >= MAX_ENDPOINTS:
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
            self.store.add_item(
                case,
                "surface.endpoints",
                endpoint_item,
                allow_reserved=True,
            )
            known.add(key)
            added += 1
        return added

    @staticmethod
    def _mark_probed(case: dict[str, Any], method: str, url: str, request_id: str) -> int:
        updated = 0
        for endpoint in match_endpoints(ledger(case), method, url):
            raw_ids = endpoint.get("request_ids")
            ids: list[Any] = raw_ids if isinstance(raw_ids, list) else []
            if endpoint.get("status") == "tested" and request_id in ids:
                continue
            if request_id not in ids:
                ids.append(request_id)
            endpoint.update(status="tested", request_ids=ids, skip_reason="")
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
    ) -> dict[str, int]:
        """Record endpoints from an API spec, a completed request, or both in one save.

        Known endpoints keep their status. A completed request marks every matching
        endpoint tested, even a skipped one, because a real test is stronger.
        """
        case = self.case()
        added = updated = 0
        # A request that was in flight when the case closed must not edit it.
        if case.get("status") != "closed":
            added = self._add_endpoints(case, discovered or [], source)
            if request_id:
                updated = self._mark_probed(case, method, url, request_id)
            if added or updated:
                self.store.save_case(case)
        return {"added": added, "updated": updated, "untested": len(untested(case))}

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
        endpoint = next((ep for ep in ledger(case) if ep.get("id") == wanted), None)
        if endpoint is None:
            raise HarnessError(f"no endpoint {endpoint_id!r}. Use gotiq_surface for the list.")
        if endpoint.get("status") in ("tested", "skipped"):
            raise HarnessError(f"{wanted} is already {endpoint['status']}.")
        endpoint.update(status="skipped", skip_reason=text)
        self.store.append_audit(case, "skip_surface", f"{wanted}: {text[:120]}")
        return self._edit_result(case, f"Skipped {wanted}.")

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
        Store._atomic_write(target, export_content(self.case(), fmt))
        return target


def _blocker_suffix(gate: GateResult) -> str:
    if gate.passed:
        return ""
    lines = [""]
    lines += [f"  - {item.message}" for item in gate.blockers]
    lines += [f"  ! {item.message}" for item in gate.warnings]
    return "\n" + "\n".join(lines)
