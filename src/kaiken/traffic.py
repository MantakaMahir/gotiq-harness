"""Unified traffic history: one record format for HTTP, browser, shell and HAR.

Every record lives in `.kaiken/evidence/http.jsonl`, carries an id REQ-<n>,
a `via` field (http, browser, shell or har) and the same secret masking.
Sources that can only see part of a exchange say so in the record instead of
inventing headers, bodies or status values.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from kaiken import canaries
from kaiken.errors import HarnessError
from kaiken.redact import (
    MASKED_BY,
    mask_header_value,
    mask_sensitive_text,
    mask_sensitive_url,
)
from kaiken.scope import READ_ONLY_METHODS, deny_rules, scope_targets, url_access
from kaiken.store import append_jsonl, now_iso, read_jsonl
from kaiken.surface import is_template, normalize_path

VIA_VALUES = ("http", "browser", "shell", "har")
HAR_MAX_BYTES = 32 * 1024 * 1024
HAR_MAX_ENTRIES = 2000
MAX_LOG_BODY = 50_000
MAX_HAR_HEADER_ITEMS = 100
MAX_SNIFF_HEADERS = 50
MAX_HAR_DISCOVERED = 40
_STATIC_PATH = re.compile(
    r"\.(?:m?js|css|map|png|jpe?g|gif|svg|ico|webp|avif|woff2?|ttf|eot|otf|mp[34]|webm|pdf)$",
    re.I,
)
_REQ_ID_RE = re.compile(r"^REQ-(\d+)$")

SHELL_PLAIN_NOTE = (
    "Relay saw the plain HTTP request line, headers and status line only; "
    "request and response bodies are not captured."
)
SHELL_TLS_NOTE = (
    "TLS connection: relay saw host and port only; method, path and bodies are not visible."
)
SHELL_TCP_NOTE = "Non-HTTP connection: relay saw host and port only."
BROWSER_NOTE = (
    "Browser observed request: method and URL only; headers, bodies and responses are not recorded."
)


def _read_case_entries(harness: Any, case_id: str) -> list[dict[str, Any]]:
    path = harness.store.evidence_path()
    if not path.is_file():
        return []
    harness.store.assert_state_path(path)
    found: list[dict[str, Any]] = []
    for entry in read_jsonl(path, containing="REQ-"):
        entry_case = entry.get("case")
        if entry_case not in (None, case_id):
            continue
        found.append(entry)
    return found


def case_entries(harness: Any, case_id: str = "") -> list[dict[str, Any]]:
    """Return this case's unified traffic entries, oldest first."""
    if not case_id:
        case_id = str(harness.case().get("id", ""))
    return _read_case_entries(harness, case_id)


def entries_after(harness: Any, case_id: str, highest_number: int) -> list[dict[str, Any]]:
    """Return traffic entries recorded after the given REQ number."""
    found: list[dict[str, Any]] = []
    for entry in _read_case_entries(harness, case_id):
        match = _REQ_ID_RE.match(str(entry.get("id", "")))
        if match and int(match.group(1)) > highest_number:
            found.append(entry)
    return found


def highest_traffic_number(harness: Any, case_id: str) -> int:
    """Highest REQ-n number already stored in this case's traffic log, or 0."""
    highest = 0
    for entry in _read_case_entries(harness, case_id):
        match = _REQ_ID_RE.match(str(entry.get("id", "")))
        if match:
            highest = max(highest, int(match.group(1)))
    return highest


def append_traffic(
    harness: Any,
    entry: dict[str, Any],
    *,
    case_id: str = "",
    allocate_id: bool = False,
) -> str:
    """Append one record under the edit lock. Returns its request id."""
    with harness.store.edit_lock():
        path = harness.store.evidence_path()
        harness.store.assert_state_path(path)
        if not case_id:
            case_id = str(harness.case().get("id", ""))
        record = dict(entry)
        record.setdefault("case", case_id)
        record.setdefault("ts", now_iso())
        via = str(record.get("via") or "http").lower()
        record["via"] = via if via in VIA_VALUES else "http"
        if not record.get("id") or allocate_id:
            number = highest_traffic_number(harness, case_id) + 1
            record["id"] = f"REQ-{number}"
        record["masked_by"] = MASKED_BY
        append_jsonl(path, harness.store.scrub(record, target=True))
        return str(record["id"])


# ---- browser ---------------------------------------------------------------


def record_browser_observations(
    harness: Any,
    raw: list[dict[str, Any]],
    *,
    identity: str = "",
) -> int:
    """Log browser-observed requests with via=browser. Method and URL only."""
    items: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for item in raw:
        if not isinstance(item, dict):
            continue
        url = str(item.get("url") or "")
        method = str(item.get("method") or "GET").upper()
        if not url.startswith(("http://", "https://")) or not method:
            continue
        key = (method, url)
        if key in seen:
            continue
        seen.add(key)
        items.append(
            {
                "method": method[:20],
                "url": url,
                "resource_type": str(item.get("resource_type") or "")[:30],
            }
        )
    if not items:
        return 0
    with harness.store.edit_lock():
        case = harness.case()
        case_id = str(case.get("id", ""))
        if case.get("status") == "closed":
            return 0
        key_hash = harness.store.redact_key()
        number = highest_traffic_number(harness, case_id) + 1
        ts = now_iso()
        count = 0
        for item in items[:200]:
            entry = {
                "id": f"REQ-{number}",
                "case": case_id,
                "ts": ts,
                "via": "browser",
                "source": "browser",
                "resource_type": item["resource_type"],
                "visibility": "partial",
                "note": BROWSER_NOTE,
                "request": {
                    "method": item["method"],
                    "url": mask_sensitive_url(
                        harness.store.scrub(item["url"], target=True), hash_key=key_hash
                    ),
                    "identity": identity,
                    "headers": {},
                    "body": "",
                },
                "masked_by": MASKED_BY,
            }
            append_jsonl(harness.store.evidence_path(), harness.store.scrub(entry, target=True))
            number += 1
            count += 1
        return count


def browser_request_id(harness: Any, page_url: str) -> str:
    """The logged request that best explains what this page shows, or "".

    Prefers the newest load of exactly this URL, then the newest browser request
    to the same origin, for pages that changed their URL without loading again.
    """
    try:
        page = urlsplit(page_url)
    except ValueError:
        return ""
    if page.scheme not in ("http", "https") or not page.netloc:
        return ""
    wanted = mask_sensitive_url(page_url.split("#", 1)[0], hash_key=harness.store.redact_key())
    same_origin = ""
    for entry in reversed(case_entries(harness)):
        if entry.get("via") != "browser":
            continue
        request = entry.get("request")
        url = str(request.get("url", "")) if isinstance(request, dict) else ""
        if url.split("#", 1)[0] == wanted:
            return str(entry.get("id", ""))
        if not same_origin and url.startswith(f"{page.scheme}://{page.netloc}/"):
            same_origin = str(entry.get("id", ""))
    return same_origin


# ---- shell relay -----------------------------------------------------------


def record_shell_event(harness: Any, event: dict[str, Any]) -> str:
    """Log one connection the sandbox relay allowed, with honest partial visibility."""
    if not isinstance(event, dict):
        raise HarnessError("shell traffic event must be an object")
    with harness.store.edit_lock():
        case = harness.case()
        case_id = str(case.get("id", ""))
        key_hash = harness.store.redact_key()
        number = highest_traffic_number(harness, case_id) + 1
        tls = bool(event.get("tls"))
        visibility = str(event.get("visibility") or ("host_only" if tls else "partial"))
        method = str(event.get("method") or ("TLS" if tls else "TCP"))[:20]
        url = str(event.get("url") or "")
        if not url:
            host = str(event.get("host") or "")
            port = event.get("port") or 0
            scheme = "https" if tls else ("tcp" if method in ("TCP", "TLS") else "http")
            suffix = f":{port}" if port else ""
            url = f"{scheme}://{host}{suffix}/"
        raw_headers = event.get("headers")
        canaries.note_sent(harness, url, raw_headers, request_id=f"REQ-{number}")
        masked_headers: dict[str, str] = {}
        if isinstance(raw_headers, dict):
            for index, (name, value) in enumerate(raw_headers.items()):
                if index >= MAX_SNIFF_HEADERS:
                    break
                masked_headers[str(name)[:120]] = mask_header_value(
                    str(name), value, frozenset(), key_hash
                )
        entry: dict[str, Any] = {
            "id": f"REQ-{number}",
            "case": case_id,
            "ts": now_iso(),
            "via": "shell",
            "source": "sandbox-relay",
            "visibility": visibility,
            "note": str(
                event.get("note")
                or (
                    SHELL_TLS_NOTE
                    if tls
                    else (SHELL_PLAIN_NOTE if method not in ("TCP", "TLS") else SHELL_TCP_NOTE)
                )
            ),
            "request": {
                "method": method,
                "url": mask_sensitive_url(harness.store.scrub(url, target=True), hash_key=key_hash),
                "identity": "sandbox",
                "headers": masked_headers,
                "body": "",
            },
            "masked_by": MASKED_BY,
        }
        status = event.get("status")
        if isinstance(status, int) and not isinstance(status, bool):
            entry["response"] = {
                "status": status,
                "headers": {},
                "body": "",
                "partial": True,
            }
        append_jsonl(harness.store.evidence_path(), harness.store.scrub(entry, target=True))
        return str(entry["id"])


# ---- HAR import ------------------------------------------------------------


def _har_header_pairs(raw: Any) -> list[tuple[str, str]]:
    pairs: list[tuple[str, str]] = []
    if not isinstance(raw, list):
        return pairs
    for item in raw[:MAX_HAR_HEADER_ITEMS]:
        if not isinstance(item, dict):
            continue
        name = item.get("name")
        value = item.get("value")
        if not isinstance(name, str) or not name.strip():
            continue
        pairs.append((name.strip()[:120], str(value if value is not None else "")[:16_000]))
    return pairs


def _pairs_dict(pairs: list[tuple[str, str]]) -> dict[str, str]:
    out: dict[str, str] = {}
    keys: dict[str, str] = {}
    for name, value in pairs:
        lower = name.lower()
        if lower in keys:
            out[keys[lower]] = out[keys[lower]] + ", " + value
        else:
            keys[lower] = name
            out[name] = value
    return out


def _clip_body(text: str) -> tuple[str, bool]:
    if len(text) > MAX_LOG_BODY:
        return text[:MAX_LOG_BODY], True
    return text, False


def _har_request_body(request: dict[str, Any]) -> tuple[str, bool]:
    post = request.get("postData")
    if not isinstance(post, dict):
        return "", False
    text = post.get("text")
    if isinstance(text, str) and text:
        return text, len(text) > MAX_LOG_BODY
    params = post.get("params")
    if isinstance(params, list):
        pairs = []
        for item in params[:MAX_HAR_HEADER_ITEMS]:
            if isinstance(item, dict) and isinstance(item.get("name"), str):
                pairs.append(
                    f"{item['name']}={item.get('value', '') if item.get('value') is not None else ''}"
                )
        if pairs:
            joined = "&".join(pairs)
            return joined, len(joined) > MAX_LOG_BODY
    return "", False


def parse_har_file(path: Path) -> tuple[list[Any], str]:
    """Read a HAR file with size and entry caps. Never sends anything."""
    if not path.exists() or not path.is_file():
        raise HarnessError(f"HAR file not found: {path}")
    try:
        size = path.stat().st_size
    except OSError as exc:
        raise HarnessError(f"HAR file could not be read: {exc}") from None
    if size > HAR_MAX_BYTES:
        raise HarnessError(
            f"HAR file is larger than {HAR_MAX_BYTES} bytes ({size} bytes): {path}. "
            "Export a smaller capture."
        )
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        raise HarnessError(f"HAR file could not be read: {exc}") from None
    try:
        data = json.loads(text)
    except (json.JSONDecodeError, RecursionError):
        raise HarnessError(f"HAR file is not valid JSON: {path}") from None
    if not isinstance(data, dict):
        raise HarnessError("HAR file must be a JSON object with log.entries.")
    log_data = data.get("log")
    entries = log_data.get("entries") if isinstance(log_data, dict) else None
    if not isinstance(entries, list):
        raise HarnessError("HAR file must contain log.entries as a list.")
    if len(entries) > HAR_MAX_ENTRIES:
        raise HarnessError(
            f"HAR has {len(entries)} entries, above the entry limit of {HAR_MAX_ENTRIES}. "
            "Split the capture or import a smaller part."
        )
    return entries, path.name


def _har_summary(
    *,
    file_name: str,
    added: int,
    skipped: int,
    duplicates: int,
    in_scope: int,
    out_of_scope: int,
    first_id: str,
    last_id: str,
) -> dict[str, Any]:
    return {
        "file": file_name,
        "added": added,
        "skipped": skipped,
        "duplicates": duplicates,
        "in_scope": in_scope,
        "out_of_scope": out_of_scope,
        "first_id": first_id,
        "last_id": last_id,
    }


def import_har(harness: Any, raw_path: str) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Import HAR entries into the unified traffic log as via=har.

    Returns a summary and the in-scope read-only endpoint candidates found.
    Scope is annotated only; nothing is sent.
    """
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise HarnessError("path is required")
    path = Path(raw_path.strip())
    if not path.is_absolute():
        path = harness.store.root / path
    entries, file_name = parse_har_file(path)
    with harness.store.edit_lock():
        case = harness.case()
        if case.get("status") == "closed":
            raise HarnessError("This case is closed. Start a new case with `kaiken new`.")
        case_id = str(case.get("id", ""))
        key_hash = harness.store.redact_key()
        targets = scope_targets(case)
        denied = deny_rules(case)
        existing = _read_case_entries(harness, case_id)
        existing_sources = {
            str(item.get("source"))
            for item in existing
            if item.get("via") == "har" and item.get("source")
        }
        usage = case.get("usage")
        used = usage.get("http_requests") if isinstance(usage, dict) else 0
        used_int = int(used) if isinstance(used, (int, float)) and not isinstance(used, bool) else 0
        highest = 0
        for item in existing:
            match = _REQ_ID_RE.match(str(item.get("id", "")))
            if match:
                highest = max(highest, int(match.group(1)))
        number = max(used_int, highest) + 1
        added = skipped = duplicates = in_scope = out_of_scope = 0
        first_id = last_id = ""
        canary_requests: list[str] = []
        discovered: list[dict[str, Any]] = []
        seen_routes: set[tuple[str, str]] = set()
        for index, raw_entry in enumerate(entries):
            if not isinstance(raw_entry, dict):
                skipped += 1
                continue
            request = raw_entry.get("request")
            if not isinstance(request, dict):
                skipped += 1
                continue
            url = request.get("url")
            if not isinstance(url, str) or not url.strip():
                skipped += 1
                continue
            request_id = f"REQ-{number}"
            source = f"har:{file_name}#{index}"
            if source in existing_sources:
                duplicates += 1
                continue
            method = str(request.get("method") or "GET").strip().upper()[:20] or "GET"
            req_pairs = _har_header_pairs(request.get("headers"))
            masked_req_pairs: list[tuple[str, str]] = [
                (name, mask_header_value(name, value, frozenset(), key_hash))
                for name, value in req_pairs
            ]
            body_raw, _body_truncated = _har_request_body(request)
            body_raw = harness.store.scrub(body_raw, target=True)
            masked_body = (
                mask_sensitive_text(body_raw, hash_key=key_hash, strong_only=True)
                if body_raw
                else ""
            )
            masked_body, stored_truncated = _clip_body(masked_body)
            access = url_access(url.strip(), targets, denied, allow_traversal=False)
            scope_status = "in_scope" if access.allowed else "out_of_scope"
            if access.allowed:
                in_scope += 1
            else:
                out_of_scope += 1
            response_raw = raw_entry.get("response")
            response: dict[str, Any] = {}
            canary_ids: list[str] = []
            if isinstance(response_raw, dict):
                content = response_raw.get("content")
                content = content if isinstance(content, dict) else {}
                resp_text = content.get("text")
                # Masking or clipping first could hide part of a planted value.
                scan = canaries.scan_response(
                    harness,
                    body=resp_text if isinstance(resp_text, str) else "",
                    headers=_har_header_pairs(response_raw.get("headers")),
                    request=(url, req_pairs, body_raw),
                    request_id=request_id,
                )
                canary_ids = scan.hit_ids
                resp_text, resp_pairs = scan.body, scan.headers
                masked_resp_pairs: list[tuple[str, str]] = [
                    (name, mask_header_value(name, value, frozenset(), key_hash))
                    for name, value in resp_pairs
                ]
                resp_truncated = False
                if resp_text:
                    if str(content.get("encoding", "")).lower() == "base64":
                        resp_body = f"[binary HAR body omitted: {len(resp_text)} base64 chars]"
                        resp_truncated = True
                    else:
                        resp_body = mask_sensitive_text(
                            harness.store.scrub(resp_text, target=True), hash_key=key_hash
                        )
                        resp_body, resp_truncated = _clip_body(resp_body)
                        resp_truncated = resp_truncated or len(resp_text) > len(resp_body)
                else:
                    resp_body = ""
                status = response_raw.get("status")
                status_int = (
                    status if isinstance(status, int) and not isinstance(status, bool) else None
                )
                response = {
                    "status": status_int,
                    "headers": _pairs_dict(masked_resp_pairs),
                    "headers_list": [list(pair) for pair in masked_resp_pairs],
                    "body": resp_body,
                    "truncated": resp_truncated,
                }
                elapsed_ms = raw_entry.get("time")
                if isinstance(elapsed_ms, (int, float)) and not isinstance(elapsed_ms, bool):
                    response["elapsed_seconds"] = round(float(elapsed_ms) / 1000.0, 3)
            timestamp = raw_entry.get("startedDateTime")
            item_entry: dict[str, Any] = {
                "id": request_id,
                "case": case_id,
                "ts": timestamp if isinstance(timestamp, str) and timestamp else now_iso(),
                "via": "har",
                "source": source,
                "har_index": index,
                "scope_status": scope_status,
                "request": {
                    "method": method,
                    "url": mask_sensitive_url(
                        harness.store.scrub(url.strip(), target=True), hash_key=key_hash
                    ),
                    "identity": "",
                    "headers": _pairs_dict(masked_req_pairs),
                    "headers_list": [list(pair) for pair in masked_req_pairs],
                    "body": masked_body,
                    "truncated": stored_truncated,
                },
                "masked_by": MASKED_BY,
            }
            if response:
                item_entry["response"] = response
            if canary_ids:
                item_entry["canary_hits"] = canary_ids
                canary_requests.append(request_id)
            if not access.allowed:
                item_entry["scope_reason"] = access.reason
            append_jsonl(
                harness.store.evidence_path(), harness.store.scrub(item_entry, target=True)
            )
            existing_sources.add(source)
            if not first_id:
                first_id = request_id
            last_id = request_id
            added += 1
            number += 1
            if access.allowed and method in READ_ONLY_METHODS:
                try:
                    parts = urlsplit(url.strip())
                    raw_path_part = parts.path or "/"
                    if (
                        parts.scheme in ("http", "https")
                        and parts.netloc
                        and not _STATIC_PATH.search(raw_path_part)
                    ):
                        clean_path = normalize_path(raw_path_part)
                        route_key = (method, clean_path)
                        if (
                            clean_path
                            and route_key not in seen_routes
                            and len(discovered) < MAX_HAR_DISCOVERED
                        ):
                            seen_routes.add(route_key)
                            discovered.append(
                                {
                                    "method": method,
                                    "path": clean_path,
                                    "url": f"{parts.scheme.lower()}://{parts.netloc}{clean_path}",
                                    "template": is_template(clean_path),
                                }
                            )
                except ValueError:
                    pass
        if added:
            harness.store.append_audit(
                case,
                "import_har",
                f"{added} entries from {file_name} ({in_scope} in scope, {out_of_scope} out of scope)",
            )
            harness.store.save_case(case)
        summary = _har_summary(
            file_name=file_name,
            added=added,
            skipped=skipped,
            duplicates=duplicates,
            in_scope=in_scope,
            out_of_scope=out_of_scope,
            first_id=first_id,
            last_id=last_id,
        )
        if canary_requests:
            summary["canary_requests"] = canary_requests
        return summary, discovered
