"""Planted secret canaries: hash-only private store, scanning and engine proof.

The owner generates a canary value in their own terminal. Only the SHA-256 hash
and descriptive metadata are stored in .kaiken/canaries.json. The plaintext value
is shown once and never written to disk, the case or any model tool output.

Two shared checks keep that promise whatever path the text took:

- `redact_text` runs inside every `.kaiken` write and JSONL read in `store.py`.
- `guard_output` and `guarded_errors` run on every tool result and tool error in
  the own loop, its subagents and the MCP server.

Paths that can prove a leak (HTTP, WebSocket, browser) also scan first, so a
match becomes engine proof. A match counts only when the value came back from
the target: a value the tester already sent is redacted, but proves nothing.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import hmac
import html
import json
import os
import re
import secrets
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import unquote

from kaiken.errors import HarnessError
from kaiken.store import _when_free, is_link, now_iso, read_shared

if TYPE_CHECKING:
    from kaiken.service import Harness

CANARY_PREFIX = "GQCNRY-"
CANARY_RE = re.compile(r"GQCNRY-[0-9a-f]{32}")
CANARY_STORE_FILE = "canaries.json"
MAX_NAME_CHARS = 100
MAX_NOTES_CHARS = 300
MAX_LOCATION_CHARS = 200
# Distinct values hashed per text. Past this, canary-shaped values are masked
# without a hash check, so a page full of decoys cannot push a real one through.
MAX_CANDIDATES = 1000
_HEX_CHARS = 32
# Also matches a value cut short by a size limit, which can no longer be hashed.
_SHAPE_RE = re.compile(r"GQCNRY-([0-9a-f]{8,32})", re.IGNORECASE)
_SHAPE_HINT = CANARY_PREFIX.lower()
_FRAGMENT_MARKER = "[canary fragment redacted]"
_UNCHECKED_MARKER = "[unchecked canary redacted]"
_CANARY_ID_RE = re.compile(r"CAN-(\d+)")
_REQUEST_ID_RE = re.compile(r"REQ-(\d+)")
_BODY_FILE_RE = re.compile(rb'"body_file": ?"([^"\\]+)"')
_BASE64_RE = re.compile(r"[A-Za-z0-9+/_-]{48,}")
_ESCAPE_RE = re.compile(r"\\u([0-9a-fA-F]{4})|\\x([0-9a-fA-F]{2})")
_NOT_WORD_RE = re.compile(r"[^0-9a-z]+")
_SCAN_BLOCK_BYTES = 1 << 20
_SENT_REASON = "the tester had already sent this value, so an echo proves nothing"
_CAPTURE_REASON = (
    "a capture file is a lead, not proof. Replay this request with http_replay to record proof"
)


@dataclass(frozen=True)
class CanaryHit:
    canary_id: str
    name: str
    location: str
    value: str = field(repr=False)
    # Number of the first request that could carry the value, or 0 if never sent.
    sent_from: int = 0


@dataclass(frozen=True)
class ResponseScan:
    """One redacted answer: hits came from the target, echoes were sent by the tester."""

    body: str
    headers: list[tuple[str, str]]
    hits: list[CanaryHit]
    echoes: list[CanaryHit]

    @property
    def hit_ids(self) -> list[str]:
        return [hit.canary_id for hit in self.hits]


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
        data = json.loads(read_shared(path))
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
        raise HarnessError("This case is closed. Start a new case with `kaiken new`.")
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


def _clean_item(raw: Any) -> dict[str, Any] | None:
    if not isinstance(raw, dict):
        return None
    canary_id = str(raw.get("id", ""))
    digest = raw.get("sha256")
    if not _CANARY_ID_RE.fullmatch(canary_id) or not isinstance(digest, str):
        return None
    if not re.fullmatch(r"[0-9a-f]{64}", digest):
        return None
    item: dict[str, Any] = {
        "id": canary_id,
        "name": str(raw.get("name", "")),
        "notes": str(raw.get("notes", "")),
        "location": str(raw.get("location", "")),
        "sha256": digest,
        "created_at": str(raw.get("created_at", "")),
    }
    sent_from = raw.get("sent_from")
    if isinstance(sent_from, int) and not isinstance(sent_from, bool) and sent_from > 0:
        item["sent_from"] = sent_from
    return item


def load_case_canaries(harness: Harness) -> list[dict[str, Any]]:
    """Stored canary records for the active case, hash and metadata only."""
    if not _store_path(harness.store).is_file():
        return []
    bucket = _case_bucket(_load_document(harness.store), str(harness.case().get("id", "")))
    cleaned = (_clean_item(raw) for raw in bucket["items"])
    return [item for item in cleaned if item is not None]


def _known_items(state_dir: Path, case_id: str = "") -> list[dict[str, Any]] | None:
    """Every hash in this project, or None when the store cannot be read.

    Removed canaries and those of other cases may still be planted, so they are
    redacted too. They are marked foreign, because they never count as a hit.
    """
    path = state_dir / CANARY_STORE_FILE
    if not path.is_file():
        return []
    try:
        data = json.loads(read_shared(path))
    except (OSError, ValueError, RecursionError):
        return None
    cases = data.get("cases") if isinstance(data, dict) else None
    if not isinstance(cases, dict):
        return None
    items: list[dict[str, Any]] = []
    for owner, bucket in cases.items():
        if not isinstance(bucket, dict):
            continue
        other_case = bool(case_id) and owner != case_id
        for key in ("items", "removed"):
            raws = bucket.get(key)
            for raw in raws if isinstance(raws, list) else []:
                item = _clean_item(raw)
                if item is None:
                    continue
                item["case"] = str(owner)
                item["other_case"] = other_case
                item["foreign"] = other_case or key == "removed"
                items.append(item)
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
        raise HarnessError("This case is closed. Start a new case with `kaiken new`.")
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
        # The value may still sit in the application. Keep its hash so later
        # answers are still redacted.
        retired = bucket.get("removed")
        bucket["removed"] = [
            *(retired if isinstance(retired, list) else []),
            {"id": removed["id"], "sha256": removed["sha256"]},
        ]
        _save_document(harness.store, data)
        return removed


# ---- scanning --------------------------------------------------------------


def _may_hold(text: str) -> bool:
    return _SHAPE_HINT in text.lower()


def _match_item(value: str, items: list[dict[str, Any]]) -> dict[str, Any] | None:
    digest = hash_canary(value)
    matched: dict[str, Any] | None = None
    for item in items:
        stored = item.get("sha256")
        if not isinstance(stored, str) or not stored:
            continue
        if hmac.compare_digest(digest, stored) and matched is None:
            matched = item
    return matched


def _marker(item: dict[str, Any]) -> str:
    # Ids start at CAN-1 in every case, so another case's id would mislead here.
    return "[canary redacted]" if item.get("other_case") else f"[canary {item['id']} redacted]"


def _fit(marker: str, length: int) -> str:
    return (marker if len(marker) <= length else "[canary cut]").ljust(length)


def _scan(
    text: str, items: list[dict[str, Any]], *, same_length: bool = False
) -> tuple[str, list[CanaryHit]]:
    hits: list[CanaryHit] = []
    markers: dict[str, str] = {}

    def verdict(match: re.Match[str]) -> str:
        if len(match.group(1)) < _HEX_CHARS:
            return _FRAGMENT_MARKER
        value = CANARY_PREFIX + match.group(1).lower()
        if value not in markers:
            if len(markers) >= MAX_CANDIDATES:
                return _UNCHECKED_MARKER
            item = _match_item(value, items)
            markers[value] = _marker(item) if item is not None else ""
            if item is not None and not item.get("foreign"):
                hits.append(
                    CanaryHit(
                        canary_id=str(item.get("id", "")),
                        name=str(item.get("name", "")),
                        location=str(item.get("location", "")),
                        value=value,
                        sent_from=int(item.get("sent_from") or 0),
                    )
                )
        return markers[value]

    def replace(match: re.Match[str]) -> str:
        marker = verdict(match)
        if not marker:
            return match.group(0)
        return _fit(marker, len(match.group(0))) if same_length else marker

    return _SHAPE_RE.sub(replace, text), hits


def scan_text(text: str, items: list[dict[str, Any]]) -> tuple[str, list[CanaryHit]]:
    """Redact registered canary values in text and return the hits.

    One pass over the text, which every caller already caps, and at most
    MAX_CANDIDATES hashes. Unregistered look-alikes stay readable.
    """
    if not isinstance(text, str) or not text:
        return (text if isinstance(text, str) else ""), []
    if not items or not _may_hold(text):
        return text, []
    return _scan(text, items)


def any_registered(harness: Harness) -> bool:
    return _known_items(harness.store.state_dir) != []


def redact_text(state_dir: Path, text: str, case_id: str = "") -> str:
    """Remove every canary value this project knows. Unreadable store: mask all look-alikes."""
    if not text or not _may_hold(text):
        return text
    items = _known_items(state_dir, case_id)
    if items is None:
        return _SHAPE_RE.sub(_UNCHECKED_MARKER, text)
    return _scan(text, items)[0] if items else text


def _case_id_of(harness: Harness) -> str:
    try:
        return str(harness.case().get("id", ""))
    except (HarnessError, OSError):
        return ""


def guard_output(harness: Harness, value: Any) -> Any:
    """Redact canary values in a tool result before a model or a run log sees it."""
    if isinstance(value, str):
        if not _may_hold(value):
            return value
        return redact_text(harness.store.state_dir, value, _case_id_of(harness))
    if isinstance(value, dict):
        return {guard_output(harness, k): guard_output(harness, v) for k, v in value.items()}
    if isinstance(value, list):
        return [guard_output(harness, item) for item in value]
    return value


@contextlib.contextmanager
def guarded_errors(harness: Harness) -> Iterator[None]:
    """guard_output for the message of a failed tool. Target text can end up there too."""
    try:
        yield
    except Exception as exc:
        text = str(exc)
        safe = guard_output(harness, text)
        if safe == text:
            raise
        if isinstance(exc, HarnessError):
            exc.args = (safe, *exc.args[1:])
            raise
        raise HarnessError(f"{type(exc).__name__}: {safe}") from None


def scan_output(harness: Harness, text: str) -> tuple[str, list[CanaryHit]]:
    """Redact one text for the active case and return this case's hits."""
    if not isinstance(text, str) or not text or not _may_hold(text):
        return (text if isinstance(text, str) else ""), []
    items = _known_items(harness.store.state_dir, _case_id_of(harness))
    if items is None:
        return _SHAPE_RE.sub(_UNCHECKED_MARKER, text), []
    return _scan(text, items) if items else (text, [])


def scan_and_redact(
    harness: Harness,
    body: str,
    header_items: list[tuple[str, str]],
) -> tuple[str, list[tuple[str, str]], list[CanaryHit]]:
    """Scan a response body and headers against this case's canary hashes.

    Returns the body and header list with matched values replaced, plus the
    hits (metadata only; values stay internal for redaction and are never logged).
    """
    safe_body, hits = scan_output(harness, body)
    safe_headers: list[tuple[str, str]] = []
    for name, value in header_items:
        safe_name, name_hits = scan_output(harness, name)
        safe_value, value_hits = scan_output(harness, value)
        safe_headers.append((safe_name, safe_value))
        hits = [*hits, *name_hits, *value_hits]
    return safe_body, safe_headers, _unique(hits)


def _unique(hits: Iterable[CanaryHit]) -> list[CanaryHit]:
    return list({hit.canary_id: hit for hit in hits}.values())


# ---- what the tester sent ----------------------------------------------------


def _decoded_forms(part: Any) -> Iterator[str]:
    """The text of one request part, plus the simple encodings a server undoes."""
    if part is None:
        return
    if isinstance(part, bytes):
        text = part.decode("utf-8", errors="replace").replace("\0", "")
    elif isinstance(part, str):
        text = part
    else:
        text = json.dumps(part, ensure_ascii=False, default=str)
    yield text
    plain = unquote(text)
    yield plain
    yield html.unescape(unquote(plain))
    yield _ESCAPE_RE.sub(lambda match: chr(int(match[1] or match[2], 16)), plain)
    for token in _BASE64_RE.findall(plain)[:20]:
        with contextlib.suppress(ValueError):
            padded = token.replace("-", "+").replace("_", "/") + "=" * (-len(token) % 4)
            yield base64.b64decode(padded).decode("latin-1")


def _carries(value: str, parts: Iterable[Any]) -> bool:
    """True when a request holds this value, even split or without its prefix."""
    secret = value[len(CANARY_PREFIX) :].lower()
    return any(
        secret in _NOT_WORD_RE.sub("", form.lower())
        for part in parts
        for form in _decoded_forms(part)
    )


def _mark_sent(store: Any, case_id: str, ids: set[str], number: int) -> None:
    if not ids:
        return
    with store.edit_lock():
        data = _load_document(store)
        changed = False
        for item in _case_bucket(data, case_id)["items"]:
            if not isinstance(item, dict) or str(item.get("id", "")) not in ids:
                continue
            known = item.get("sent_from")
            if not isinstance(known, int) or known > number:
                item["sent_from"] = number
                changed = True
        if changed:
            _save_document(store, data)


def note_sent(harness: Harness, *parts: Any, request_id: str = "") -> None:
    """Remember canaries the tester is about to send, before anything leaves.

    From this request on the target can hold the value because we gave it, so a
    later match is redacted and reported, but it is not proof of a leak.
    """
    if not _store_path(harness.store).is_file():
        return
    pending = [item for item in load_case_canaries(harness) if not item.get("sent_from")]
    if not pending:
        return
    ids = {
        hit.canary_id
        for part in parts
        for form in _decoded_forms(part)
        for hit in scan_text(form, pending)[1]
    }
    if ids:
        case_id = _case_id_of(harness)
        _mark_sent(
            harness.store, case_id, ids, _number(request_id) or _next_number(harness, case_id)
        )


def _number(request_id: str) -> int:
    match = _REQUEST_ID_RE.fullmatch(request_id.strip().upper())
    return int(match.group(1)) if match else 0


def _next_number(harness: Harness, case_id: str) -> int:
    from kaiken.traffic import highest_traffic_number

    return highest_traffic_number(harness, case_id) + 1


def _split_echoes(
    hits: Iterable[CanaryHit], request: Iterable[Any], number: int
) -> tuple[list[CanaryHit], list[CanaryHit]]:
    """Split hits into values the target gave us and values we had sent to it."""
    parts = list(request)
    real: list[CanaryHit] = []
    echoes: list[CanaryHit] = []
    for hit in hits:
        sent = hit.sent_from and (not number or number >= hit.sent_from)
        (echoes if sent or _carries(hit.value, parts) else real).append(hit)
    return real, echoes


def scan_response(
    harness: Harness,
    *,
    body: str = "",
    headers: Iterable[tuple[str, str]] = (),
    raw: bytes = b"",
    request: Iterable[Any] = (),
    request_id: str = "",
) -> ResponseScan:
    """Redact one target answer and decide which matches count.

    request holds what was sent for this answer. raw is for binary bodies, whose
    stored text is only a summary.
    """
    safe_body, safe_headers, hits = scan_and_redact(harness, body, list(headers))
    if raw:
        hits = _unique([*hits, *scan_output(harness, raw.decode("latin-1"))[1]])
    real, echoes = _split_echoes(hits, request, _number(request_id))
    return ResponseScan(safe_body, safe_headers, real, echoes)


# ---- engine proof --------------------------------------------------------------


def settle(
    harness: Harness,
    *,
    hits: list[CanaryHit],
    echoes: list[CanaryHit],
    request_id: str,
    target_url: str,
    source: str = "http",
) -> str:
    """Record proof for the hits and return the note for the tool result."""
    note = ""
    if hits:
        ids = ", ".join(hit.canary_id for hit in hits)
        try:
            matched = record_canary_hits(
                harness, hits=hits, request_id=request_id, target_url=target_url, source=source
            )
        except (HarnessError, OSError) as exc:
            note += (
                f"\nPlanted canary matched: {ids}. The value was redacted, but the proof was not "
                f"saved: {exc} Run canary check to record it."
            )
        else:
            pieces = [
                f"{item['canary_id']} (already recorded)"
                if item["already_recorded"]
                else f"{item['canary_id']} (engine proof {item['proof_id']})"
                for item in matched
            ]
            note += f"\nPlanted canary matched: {', '.join(pieces)}. The value was redacted."
    if echoes:
        ids = ", ".join(hit.canary_id for hit in echoes)
        note += (
            f"\nPlanted canary seen but not counted as proof: {ids}. The value was redacted: "
            f"{_SENT_REASON}."
        )
    return note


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
        safe_target = guard_output(harness, target_url)
        place = "the browser page loaded by" if source == "browser" else "the response for"
        for hit in hits:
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
                    f"planted canary {hit.canary_id} ({hit.name}) appeared in {place} "
                    f"{clean_request}"
                ),
                target=safe_target[:400] or f"request {clean_request}",
                steps=[
                    {
                        "request_id": clean_request,
                        "role": "attack",
                        "summary": (
                            f"planted canary {hit.canary_id} matched the stored hash in "
                            f"{place} {clean_request}"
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


# ---- recorded traffic ------------------------------------------------------------


def _entry_hits(
    entry: dict[str, Any], items: list[dict[str, Any]], stored_body: str = ""
) -> list[CanaryHit]:
    """Hits in one raw record that the target gave us. HAR and browser parts included."""
    texts = [json.dumps(entry.get("response"), ensure_ascii=False, default=str), stored_body]
    hits = _unique(hit for text in texts for hit in scan_text(text, items)[1])
    return _split_echoes(hits, [entry.get("request")], _number(str(entry.get("id", ""))))[0]


def _flagged(entry: dict[str, Any]) -> set[str]:
    raw = entry.get("canary_hits")
    return {str(item) for item in raw} if isinstance(raw, list) else set()


def _proof_ids(harness: Harness, request_id: str) -> dict[str, tuple[str, str]]:
    """Canary id to (proof id, name) already recorded for this request."""
    found: dict[str, tuple[str, str]] = {}
    proofs = harness.case().get("engine_proofs")
    for proof in proofs if isinstance(proofs, list) else []:
        if not isinstance(proof, dict) or proof.get("checker") != "canary":
            continue
        request_ids = proof.get("request_ids")
        details = proof.get("details")
        if (
            isinstance(request_ids, list)
            and request_id in request_ids
            and isinstance(details, dict)
        ):
            found.setdefault(
                str(details.get("canary_id", "")),
                (str(proof.get("id", "")), str(details.get("name", ""))),
            )
    return found


def check_entry(
    harness: Harness,
    entry: dict[str, Any],
    *,
    items: list[dict[str, Any]] | None = None,
    source: str = "recorded_traffic",
) -> list[dict[str, Any]]:
    """Report the matches of one recorded entry and record proof that is still missing."""
    request_id = str(entry.get("id", "")).strip().upper()
    canaries = items if items is not None else load_case_canaries(harness)
    if not request_id or not canaries:
        return []
    ids = _flagged(entry) | {hit.canary_id for hit in _entry_hits(entry, canaries)}
    hits = [
        CanaryHit(str(item["id"]), str(item.get("name", "")), str(item.get("location", "")), "")
        for item in canaries
        if str(item.get("id")) in ids
    ]
    recorded = _proof_ids(harness, request_id)
    reason = ""
    if str(entry.get("via") or "").lower() == "har":
        reason = _CAPTURE_REASON
    elif harness.case().get("status") == "closed":
        reason = "this case is closed, so no new proof was recorded"
    results: list[dict[str, Any]] = []
    if reason:
        results = [
            {
                "canary_id": hit.canary_id,
                "name": hit.name,
                "request_id": request_id,
                "proof_id": "",
                "already_recorded": False,
                "not_proof": reason,
            }
            for hit in hits
            if hit.canary_id not in recorded
        ]
    elif hits:
        request = entry.get("request")
        url = str(request.get("url", "")) if isinstance(request, dict) else ""
        results = record_canary_hits(
            harness, hits=hits, request_id=request_id, target_url=url, source=source
        )
    shown = {item["canary_id"] for item in results}
    for canary_id, (proof_id, name) in recorded.items():
        if canary_id not in shown:
            results.append(
                {
                    "canary_id": canary_id,
                    "name": name,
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
    usable = [entry for entry in entries if isinstance(entry, dict)]
    return {
        "canaries": len(canaries),
        "checked_requests": len(usable),
        "matches": [
            match
            for entry in usable
            for match in check_entry(harness, entry, items=canaries, source=source)
        ],
    }


def unrecorded_requests(harness: Harness, entries: list[dict[str, Any]]) -> list[str]:
    """Request ids whose stored match has no engine proof yet. Capture files never get one."""
    return [
        str(entry.get("id", ""))
        for entry in entries
        if _flagged(entry)
        and str(entry.get("via") or "").lower() != "har"
        and not _flagged(entry) <= set(_proof_ids(harness, str(entry.get("id", ""))))
    ]


# ---- cleaning older files ------------------------------------------------------------


def _redact_bytes(data: bytes, items: list[dict[str, Any]], *, same_length: bool = False) -> bytes:
    # latin-1 maps every byte to one character and back, so nothing else changes.
    text = data.decode("latin-1")
    if not _may_hold(text):
        return data
    return _scan(text, items, same_length=same_length)[0].encode("latin-1")


def _needs_redaction(path: Path, items: list[dict[str, Any]]) -> bool:
    """Read a file in blocks, so a large log or artifact does not fill memory."""
    tail = b""
    with _when_free(lambda: path.open("rb")) as handle:
        while block := handle.read(_SCAN_BLOCK_BYTES):
            window = tail + block
            if _redact_bytes(window, items) != window:
                return True
            tail = window[-64:]
    return False


def _overwrite_in_place(path: Path, items: list[dict[str, Any]]) -> bool:
    """Replace values by markers of the same length, without moving anything else.

    A live run appends to its own logs without the case lock. Swapping the file
    could lose those lines. Overwriting only the matched bytes cannot, and every
    intermediate state is still valid JSON.
    """
    with _when_free(lambda: path.open("r+b", buffering=0)) as handle:
        data = handle.readall()
        safe = _redact_bytes(data, items, same_length=True)
        if safe == data:
            return False
        for match in _SHAPE_RE.finditer(data.decode("latin-1")):
            start, end = match.span()
            if safe[start:end] != data[start:end]:
                handle.seek(start)
                handle.write(safe[start:end])
        os.fsync(handle.fileno())
    return True


def _clean_traffic_log(
    harness: Harness, items: list[dict[str, Any]], bodies: dict[str, Path]
) -> bool:
    """Redact the shared traffic log under the case lock, in one atomic replace.

    Each match is first written into its record as canary_hits, so the proof can
    still be recorded if this process stops here, or later by the other case that
    owns the record. Ids, order and every other field stay as they were.
    """
    store = harness.store
    path = store.evidence_path()
    with store.edit_lock():
        store.assert_state_path(path)
        lines = _when_free(path.read_bytes).split(b"\n")
        active = _case_id_of(harness)
        entries: dict[int, dict[str, Any]] = {}
        changed = False
        for index, line in enumerate(lines):
            names = {name.decode("latin-1") for name in _BODY_FILE_RE.findall(line)}
            safe = _redact_bytes(line, items)
            if safe == line and not names & bodies.keys():
                continue
            try:
                entry = json.loads(line.decode("utf-8", errors="replace"))
            except (ValueError, RecursionError):
                entry = None
            if isinstance(entry, dict):
                entries[index] = entry
            else:
                lines[index], changed = safe, True

        def owned(entry: dict[str, Any]) -> list[dict[str, Any]]:
            case_id = str(entry.get("case") or active)
            known = _known_items(store.state_dir, case_id) or []
            return [item for item in known if not item["foreign"]]

        for entry in entries.values():
            # A capture can show the owner planting the value, and a page can put
            # it in a URL itself. Every other request was sent by the tester.
            if str(entry.get("via") or "").lower() in ("har", "browser"):
                continue
            own = owned(entry)
            sent = {
                hit.canary_id
                for form in _decoded_forms(entry.get("request"))
                for hit in scan_text(form, own)[1]
            }
            number = _number(str(entry.get("id", "")))
            if sent and number:
                _mark_sent(store, str(entry.get("case") or active), sent, number)
        for index, entry in entries.items():
            response = entry.get("response")
            name = response.get("body_file") if isinstance(response, dict) else None
            stored = bodies.get(name) if isinstance(name, str) else None
            stored_body = (
                _when_free(stored.read_bytes).decode("utf-8", errors="replace") if stored else ""
            )
            found = {hit.canary_id for hit in _entry_hits(entry, owned(entry), stored_body)}
            if found - _flagged(entry):
                entry["canary_hits"] = sorted(found | _flagged(entry))
            line = json.dumps(entry, ensure_ascii=False).encode("utf-8", errors="replace")
            line = _redact_bytes(line, items)
            if line != lines[index]:
                lines[index], changed = line, True
        if changed:
            store._atomic_write_bytes(path, b"\n".join(lines))
        return changed


def save_log_matches(harness: Harness) -> None:
    """Call before any other rewrite of the traffic log. Masking would hide an old match."""
    items = _known_items(harness.store.state_dir)
    if items is None:
        raise HarnessError("canaries store is unreadable, so the traffic log was left as it is")
    if items:
        _clean_traffic_log(harness, items, {})


def _swap_case_hash(store: Any, old: bytes, new: bytes) -> None:
    """Point the cases at the redacted version of a saved script or transcript."""
    old_hash, new_hash = (hashlib.sha256(raw).hexdigest().encode() for raw in (old, new))
    for path in sorted(store.cases_dir.glob("*.json")):
        data = _when_free(path.read_bytes)
        if old_hash in data:
            store._atomic_write_bytes(path, data.replace(old_hash, new_hash))


def clean_state(harness: Harness) -> tuple[int, list[str]]:
    """Remove canary values that older versions left anywhere under .kaiken.

    Returns how many files changed and which ones could not be cleaned. Safe to
    stop and run again: the traffic log goes first and keeps every match, then
    each file is replaced on its own.
    """
    store = harness.store
    items = _known_items(store.state_dir)
    if items is None:
        raise HarnessError("canaries store is unreadable, so older files were not cleaned")
    if not items:
        return 0, []
    log_path = store.evidence_path()
    changed = 0
    failed: list[str] = []
    dirty: list[Path] = []
    log_dirty = False
    for path in _state_files(store.state_dir):
        try:
            if not _needs_redaction(path, items):
                continue
        except FileNotFoundError:
            continue  # a temp file that was renamed in the meantime
        except OSError:
            failed.append(path.relative_to(store.root).as_posix())
            continue
        if path == log_path:
            log_dirty = True
        else:
            dirty.append(path)
    bodies = {
        path.relative_to(store.evidence_dir).as_posix(): path
        for path in dirty
        if path.parent == store.evidence_dir / "bodies"
    }
    if (log_dirty or bodies) and log_path.is_file():
        try:
            changed += int(_clean_traffic_log(harness, items, bodies))
        except OSError:
            # A body may hold the only copy of a match the log could not save yet.
            failed.append(log_path.relative_to(store.root).as_posix())
            dirty = [path for path in dirty if path not in bodies.values()]
    for path in dirty:
        try:
            if store.runs_dir in path.parents:
                changed += int(_overwrite_in_place(path, items))
                continue
            with store.edit_lock():
                data = _when_free(path.read_bytes)
                safe = _redact_bytes(data, items)
                if safe == data:
                    continue
                if path.parent != store.cases_dir:
                    # Hash first. If this stops in between, the next run still
                    # finds the old file and finishes the same change.
                    _swap_case_hash(store, data, safe)
                store._atomic_write_bytes(path, safe)
                changed += 1
        except OSError:
            failed.append(path.relative_to(store.root).as_posix())
    return changed, failed


def _state_files(state_dir: Path) -> Iterator[Path]:
    """Plain files under .kaiken, without following links."""
    for folder, names, files in os.walk(state_dir):
        base = Path(folder)
        names[:] = [name for name in names if not is_link(base / name)]
        for name in files:
            path = base / name
            # Another process holds a byte lock on .lock, and it is always empty.
            if name != ".lock" and not is_link(path):
                yield path
