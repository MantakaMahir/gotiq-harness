"""Planted secret canaries: hash-only private store, scanning and engine proof.

The owner generates a canary value in their own terminal. Only the SHA-256 hash
and descriptive metadata are stored in .gotiq/canaries.json. The plaintext value
is shown once and never written to disk, the case or any model tool output.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

from gotiq.errors import HarnessError
from gotiq.store import now_iso

if TYPE_CHECKING:
    from gotiq.service import Harness

CANARY_PREFIX = "GQCNRY-"
CANARY_RE = re.compile(r"GQCNRY-[0-9a-f]{32}")
CANARY_STORE_FILE = "canaries.json"
MAX_NAME_CHARS = 100
MAX_NOTES_CHARS = 300
MAX_LOCATION_CHARS = 200
MAX_SCAN_CHARS = 500_000
MAX_CANDIDATES = 1000
_CANARY_ID_RE = re.compile(r"CAN-(\d+)")


@dataclass(frozen=True)
class CanaryHit:
    canary_id: str
    name: str
    location: str
    value: str = field(repr=False)


def generate_canary() -> str:
    """Return a fresh canary value: GQCNRY- followed by 32 lowercase hex chars."""
    return f"{CANARY_PREFIX}{secrets.token_hex(16)}"


def hash_canary(value: str) -> str:
    """SHA-256 hex digest used for stored canary hashes and candidate matching."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _store_path(store: Any) -> Path:
    path = store.state_dir / CANARY_STORE_FILE
    store.assert_state_path(path)
    return path


def _load_document(store: Any) -> dict[str, Any]:
    path = _store_path(store)
    if not path.is_file():
        return {"version": 1, "cases": {}}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise HarnessError(f"canaries store is unreadable: {exc}") from None
    if not isinstance(data, dict) or not isinstance(data.get("cases"), dict):
        raise HarnessError("canaries store is not a JSON object with cases")
    return data


def _save_document(store: Any, data: dict[str, Any]) -> None:
    path = _store_path(store)
    store._atomic_write(path, json.dumps(data, indent=2, ensure_ascii=False) + "\n")


def _case_bucket(data: dict[str, Any], case_id: str, *, create: bool = False) -> dict[str, Any]:
    cases = data.setdefault("cases", {})
    bucket = cases.get(case_id)
    if not isinstance(bucket, dict):
        if not create:
            return {"next": 1, "items": []}
        bucket = {"next": 1, "items": []}
        cases[case_id] = bucket
    if not isinstance(bucket.get("items"), list):
        bucket["items"] = []
    if not isinstance(bucket.get("next"), int) or isinstance(bucket.get("next"), bool):
        bucket["next"] = len(bucket["items"]) + 1
    return bucket


def _active_case_id(harness: Harness) -> str:
    case = harness.case()
    if case.get("status") == "closed":
        raise HarnessError("This case is closed. Start a new case with `gotiq new`.")
    return str(case.get("id", ""))


def _clean_text(value: Any, label: str, limit: int, *, required: bool = False) -> str:
    if value is None:
        text = ""
    elif isinstance(value, str):
        text = value.strip()
    else:
        raise HarnessError(f"{label} must be text")
    if required and not text:
        raise HarnessError(f"{label} is required")
    if len(text) > limit:
        raise HarnessError(f"{label} must be at most {limit} characters")
    if any(ord(char) < 32 for char in text):
        raise HarnessError(f"{label} must not contain control characters")
    return text


def load_case_canaries(harness: Harness) -> list[dict[str, Any]]:
    """Stored canary records for the active case, hash and metadata only."""
    if not _store_path(harness.store).is_file():
        return []
    case_id = str(harness.case().get("id", ""))
    with harness.store.edit_lock():
        data = _load_document(harness.store)
        bucket = _case_bucket(data, case_id)
        items: list[dict[str, Any]] = []
        for raw in bucket.get("items", []):
            if not isinstance(raw, dict):
                continue
            canary_id = str(raw.get("id", ""))
            digest = raw.get("sha256")
            if not _CANARY_ID_RE.fullmatch(canary_id) or not isinstance(digest, str):
                continue
            if not re.fullmatch(r"[0-9a-f]{64}", digest):
                continue
            items.append(
                {
                    "id": canary_id,
                    "name": str(raw.get("name", "")),
                    "notes": str(raw.get("notes", "")),
                    "location": str(raw.get("location", "")),
                    "sha256": digest,
                    "created_at": str(raw.get("created_at", "")),
                }
            )
        return items


def add_canary(
    harness: Harness, *, name: str, notes: str = "", location: str = ""
) -> dict[str, Any]:
    """Generate a canary, store only its hash, and return the value once to the owner."""
    clean_name = _clean_text(name, "name", MAX_NAME_CHARS, required=True)
    clean_notes = _clean_text(notes, "notes", MAX_NOTES_CHARS)
    clean_location = _clean_text(location, "location", MAX_LOCATION_CHARS)
    case = harness.case()
    if case.get("status") == "closed":
        raise HarnessError("This case is closed. Start a new case with `gotiq new`.")
    case_id = str(case.get("id", ""))
    value = generate_canary()
    digest = hash_canary(value)
    with harness.store.edit_lock():
        data = _load_document(harness.store)
        bucket = _case_bucket(data, case_id, create=True)
        highest = 0
        for item in bucket["items"]:
            if not isinstance(item, dict):
                continue
            match = _CANARY_ID_RE.fullmatch(str(item.get("id", "")))
            if match:
                highest = max(highest, int(match.group(1)))
        next_number = max(int(bucket.get("next", 1)), highest + 1)
        canary_id = f"CAN-{next_number}"
        item = {
            "id": canary_id,
            "name": clean_name,
            "notes": clean_notes,
            "location": clean_location,
            "sha256": digest,
            "created_at": now_iso(),
        }
        bucket["items"].append(item)
        bucket["next"] = next_number + 1
        _save_document(harness.store, data)
    return {**item, "value": value}


def list_canaries(harness: Harness) -> list[dict[str, Any]]:
    return load_case_canaries(harness)


def remove_canary(harness: Harness, canary_id: str) -> dict[str, Any]:
    wanted = canary_id.strip().upper() if isinstance(canary_id, str) else ""
    if not _CANARY_ID_RE.fullmatch(wanted):
        raise HarnessError("canary_id must look like CAN-1")
    case_id = _active_case_id(harness)
    with harness.store.edit_lock():
        data = _load_document(harness.store)
        bucket = _case_bucket(data, case_id)
        removed: dict[str, Any] | None = None
        kept: list[Any] = []
        for item in bucket["items"]:
            if (
                removed is None
                and isinstance(item, dict)
                and str(item.get("id", "")).upper() == wanted
            ):
                removed = {
                    "id": str(item.get("id", "")),
                    "name": str(item.get("name", "")),
                    "notes": str(item.get("notes", "")),
                    "location": str(item.get("location", "")),
                    "sha256": str(item.get("sha256", "")),
                    "created_at": str(item.get("created_at", "")),
                }
                continue
            kept.append(item)
        if removed is None:
            raise HarnessError(f"no canary {wanted} in this case")
        bucket["items"] = kept
        _save_document(harness.store, data)
        return removed


def _scan_text_hits(text: str, items: list[dict[str, Any]]) -> list[CanaryHit]:
    if not isinstance(text, str) or not text or not items:
        return []
    bounded = text[:MAX_SCAN_CHARS]
    hits: list[CanaryHit] = []
    seen_values: set[str] = set()
    matched_ids: set[str] = set()
    count = 0
    for match in CANARY_RE.finditer(bounded):
        count += 1
        if count > MAX_CANDIDATES:
            break
        candidate = match.group(0)
        if candidate in seen_values:
            continue
        seen_values.add(candidate)
        digest = hash_canary(candidate)
        matched: dict[str, Any] | None = None
        for item in items:
            stored = item.get("sha256")
            if not isinstance(stored, str) or not stored:
                continue
            if hmac.compare_digest(digest, stored) and matched is None:
                matched = item
        if matched is None:
            continue
        canary_id = str(matched.get("id", ""))
        if canary_id in matched_ids:
            continue
        matched_ids.add(canary_id)
        hits.append(
            CanaryHit(
                canary_id=canary_id,
                name=str(matched.get("name", "")),
                location=str(matched.get("location", "")),
                value=candidate,
            )
        )
    return hits


def _redact_hits(text: str, hits: list[CanaryHit]) -> str:
    safe = text
    for hit in sorted(hits, key=lambda item: len(item.value), reverse=True):
        if hit.value in safe:
            safe = safe.replace(hit.value, f"[canary {hit.canary_id} redacted]")
    return safe


def scan_text(text: str, items: list[dict[str, Any]]) -> tuple[str, list[CanaryHit]]:
    """Scan bounded text for canary candidates, returning redacted text and hits."""
    if not isinstance(text, str) or not text:
        return (text if isinstance(text, str) else ""), []
    hits = _scan_text_hits(text, items)
    return _redact_hits(text, hits), hits


def scan_and_redact(
    harness: Harness,
    body: str,
    header_items: list[tuple[str, str]],
) -> tuple[str, list[tuple[str, str]], list[CanaryHit]]:
    """Scan a response body and headers against this case's canary hashes.

    Returns the body and header list with matched values replaced, plus the
    hits (metadata only; values stay internal for redaction and are never logged).
    """
    items = load_case_canaries(harness)
    if not items:
        return body, header_items, []
    body_hits = _scan_text_hits(body, items)
    safe_body = _redact_hits(body, body_hits)
    all_hits = list(body_hits)
    seen_ids = {hit.canary_id for hit in all_hits}
    safe_headers: list[tuple[str, str]] = []
    for name, value in header_items:
        value_hits = _scan_text_hits(value, items)
        safe_value = _redact_hits(value, value_hits)
        for hit in value_hits:
            if hit.canary_id not in seen_ids:
                all_hits.append(hit)
                seen_ids.add(hit.canary_id)
        safe_headers.append((name, safe_value))
    return safe_body, safe_headers, all_hits


def record_canary_hits(
    harness: Harness,
    *,
    hits: list[CanaryHit],
    request_id: str,
    target_url: str,
    source: str = "http",
) -> list[dict[str, Any]]:
    """Record each new canary hit as engine proof tied to the request id.

    Dedupes per (canary id, request id). Never stores the plaintext value.
    """
    if not hits or not request_id:
        return []
    clean_request = request_id.strip().upper()
    results: list[dict[str, Any]] = []
    with harness.store.edit_lock():
        case = harness.case()
        existing: dict[str, str] = {}
        proofs = case.get("engine_proofs")
        if isinstance(proofs, list):
            for proof in proofs:
                if not isinstance(proof, dict) or proof.get("checker") != "canary":
                    continue
                details = proof.get("details")
                details_dict = details if isinstance(details, dict) else {}
                canary_id = str(details_dict.get("canary_id", ""))
                request_ids = proof.get("request_ids")
                if canary_id and isinstance(request_ids, list) and clean_request in request_ids:
                    existing[canary_id] = str(proof.get("id", ""))
        for hit in hits:
            safe_target = target_url
            if hit.value in safe_target:
                safe_target = safe_target.replace(hit.value, f"[canary {hit.canary_id} redacted]")
            if hit.canary_id in existing:
                results.append(
                    {
                        "canary_id": hit.canary_id,
                        "name": hit.name,
                        "request_id": clean_request,
                        "proof_id": existing[hit.canary_id],
                        "already_recorded": True,
                    }
                )
                continue
            recorded = harness.record_engine_proof(
                checker="canary",
                verdict="confirmed",
                reason=(
                    f"planted canary {hit.canary_id} ({hit.name}) appeared in the "
                    f"response for {clean_request}"
                ),
                target=safe_target[:400] or f"request {clean_request}",
                steps=[
                    {
                        "request_id": clean_request,
                        "role": "attack",
                        "summary": (
                            f"planted canary {hit.canary_id} matched the stored hash in "
                            f"the response"
                        ),
                    }
                ],
                rounds=1,
                details={
                    "canary_id": hit.canary_id,
                    "name": hit.name,
                    "location": hit.location,
                    "request_id": clean_request,
                    "source": source,
                },
            )
            existing[hit.canary_id] = str(recorded["proof_id"])
            results.append(
                {
                    "canary_id": hit.canary_id,
                    "name": hit.name,
                    "request_id": clean_request,
                    "proof_id": str(recorded["proof_id"]),
                    "already_recorded": False,
                }
            )
    return results


def _entry_response(entry: dict[str, Any]) -> dict[str, Any]:
    raw = entry.get("response")
    return raw if isinstance(raw, dict) else {}


def _entry_hits(entry: dict[str, Any], items: list[dict[str, Any]]) -> list[CanaryHit]:
    response = _entry_response(entry)
    hits: list[CanaryHit] = []
    seen_ids: set[str] = set()
    body = response.get("body")
    if isinstance(body, str):
        for hit in _scan_text_hits(body, items):
            if hit.canary_id not in seen_ids:
                hits.append(hit)
                seen_ids.add(hit.canary_id)
    headers = response.get("headers")
    if isinstance(headers, dict):
        for value in headers.values():
            for hit in _scan_text_hits(str(value), items):
                if hit.canary_id not in seen_ids:
                    hits.append(hit)
                    seen_ids.add(hit.canary_id)
    header_list = response.get("headers_list")
    if isinstance(header_list, list):
        for pair in header_list:
            if isinstance(pair, (list, tuple)) and len(pair) >= 2:
                values = [str(pair[1])]
            elif isinstance(pair, dict) and "value" in pair:
                values = [str(pair.get("value", ""))]
            else:
                continue
            for value in values:
                for hit in _scan_text_hits(value, items):
                    if hit.canary_id not in seen_ids:
                        hits.append(hit)
                        seen_ids.add(hit.canary_id)
    return hits


def check_entry(
    harness: Harness,
    entry: dict[str, Any],
    *,
    items: list[dict[str, Any]] | None = None,
    source: str = "recorded_traffic",
) -> list[dict[str, Any]]:
    """Scan one recorded traffic entry and report matches, new or already recorded."""
    request_id = str(entry.get("id", "")).strip().upper()
    if not request_id:
        return []
    canaries = items if items is not None else load_case_canaries(harness)
    if not canaries:
        return []
    hits = _entry_hits(entry, canaries)
    request = entry.get("request")
    request_dict = request if isinstance(request, dict) else {}
    url = str(request_dict.get("url", ""))
    results = record_canary_hits(
        harness,
        hits=hits,
        request_id=request_id,
        target_url=url,
        source=source,
    )
    seen = {(item["canary_id"], item["proof_id"]) for item in results}
    case = harness.case()
    proofs = case.get("engine_proofs")
    if isinstance(proofs, list):
        for proof in proofs:
            if not isinstance(proof, dict) or proof.get("checker") != "canary":
                continue
            request_ids = proof.get("request_ids")
            if not isinstance(request_ids, list) or request_id not in request_ids:
                continue
            details = proof.get("details")
            details_dict = details if isinstance(details, dict) else {}
            canary_id = str(details_dict.get("canary_id", ""))
            proof_id = str(proof.get("id", ""))
            key = (canary_id, proof_id)
            if key in seen:
                continue
            if any(item["canary_id"] == canary_id for item in results):
                continue
            seen.add(key)
            results.append(
                {
                    "canary_id": canary_id,
                    "name": str(details_dict.get("name", "")),
                    "request_id": request_id,
                    "proof_id": proof_id,
                    "already_recorded": True,
                }
            )
    return results


def check_entries(
    harness: Harness,
    entries: list[dict[str, Any]],
    *,
    items: list[dict[str, Any]] | None = None,
    source: str = "recorded_traffic",
) -> dict[str, Any]:
    canaries = items if items is not None else load_case_canaries(harness)
    matches: list[dict[str, Any]] = []
    checked = 0
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        checked += 1
        for match in check_entry(harness, entry, items=canaries, source=source):
            item = dict(match)
            item["request_id"] = str(entry.get("id", "")).strip().upper() or item["request_id"]
            matches.append(item)
    return {
        "canaries": len(canaries),
        "checked_requests": checked,
        "matches": matches,
    }
