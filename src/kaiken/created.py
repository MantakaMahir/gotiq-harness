"""Objects the test created, and the one exact URL each of them frees for writes.

A write normally needs the http-write approval. The only exception is an object this
run created itself, and it covers that object's exact URL: same origin, same normalised
path, same query. A collection, the site root and any other object still need approval.
Pure helpers over plain case dicts and traffic records.
"""

from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import parse_qsl, quote, urljoin, urlsplit

ObjectKey = tuple[str, str, int, str, tuple[tuple[str, str], ...]]
_OBJECT_ID = re.compile(r"(?!\.{1,2}\Z)[A-Za-z0-9._~:@=+-]{1,200}")
_ID_FIELDS = ("id", "_id", "uuid")
_WRAPPER_FIELDS = ("data", "result", "item", "object")


def _dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _json_object(text: Any) -> dict[str, Any]:
    if not isinstance(text, str) or not text.strip():
        return {}
    try:
        return _dict(json.loads(text))
    except (ValueError, RecursionError):
        return {}


def reply_says_created(status: Any, body_text: Any) -> bool:
    """True when a reply says the request created something (201 or created true)."""
    if not isinstance(status, int) or isinstance(status, bool):
        return False
    if status == 201:
        return True
    return 200 <= status < 300 and _json_object(body_text).get("created") is True


def object_key(url: Any) -> ObjectKey | None:
    """The exact address of one object, or None when the URL is ambiguous."""
    from kaiken.scope import parse_http_url, path_kind

    parsed = parse_http_url(url)
    if parsed is None:
        return None
    kind, path = path_kind(parsed.parsed.path)
    if kind != "ok":
        return None
    query = tuple(sorted(parse_qsl(parsed.parsed.query, keep_blank_values=True)))
    return parsed.scheme, parsed.host, parsed.port, path.rstrip("/") or "/", query


def _reply_id(request_path: str, body_text: Any) -> str:
    """The new object's id from a JSON reply, or ''."""
    data = _json_object(body_text)
    collection = request_path.rstrip("/").rsplit("/", 1)[-1].lower()
    wrappers = (*_WRAPPER_FIELDS, collection.removesuffix("s"))
    for holder in (data, *(_dict(data.get(name)) for name in wrappers)):
        for field in _ID_FIELDS:
            value = holder.get(field)
            if isinstance(value, bool) or not isinstance(value, (str, int)):
                continue
            if _OBJECT_ID.fullmatch(str(value)):
                return str(value)
    return ""


def _holds_items(case: dict[str, Any], path: str) -> bool:
    """True when the case already knows an item below this path, so it is a collection."""
    from kaiken.fingerprint import normalize_path

    known = [item.get("url") for item in _entries(case)]
    endpoints = _dict(case.get("surface")).get("endpoints")
    for endpoint in endpoints if isinstance(endpoints, list) else []:
        known.append(_dict(endpoint).get("path"))
    prefix = path.rstrip("/") + "/"
    for raw in known:
        if not isinstance(raw, str):
            continue
        plain = urlsplit(raw).path if "://" in raw else raw
        if not plain.startswith(prefix):
            continue
        item = plain[len(prefix) :].split("/", 1)[0]
        if item and normalize_path(f"/x/{item}") == "/x/{id}":
            return True
    return False


def _is_single_object(case: dict[str, Any], key: ObjectKey) -> bool:
    return key[3] != "/" and not _holds_items(case, key[3])


def created_url(
    case: dict[str, Any], *, method: str, url: str, body_text: Any, location: str = ""
) -> str:
    """The created object's own URL as its reply names it, or '' when it does not."""
    request = object_key(url)
    if request is None:
        return ""
    parts = urlsplit(url)
    path = parts.path.rstrip("/")
    new_id = _reply_id(path, body_text)
    # The request went to the new object itself, not to the collection that holds it.
    sent_to_object = method == "PUT" or (bool(new_id) and path.rsplit("/", 1)[-1] == new_id)
    if location.strip():
        named = urljoin(url, location.strip())
    elif sent_to_object:
        named = url
    elif method == "POST" and new_id and path:
        named = f"{parts.scheme}://{parts.netloc}{path}/{quote(new_id, safe='')}"
    else:
        return ""
    key = object_key(named)
    if key is None or key[:3] != request[:3] or not _is_single_object(case, key):
        return ""
    if not sent_to_object and f"{request[3]}/".startswith(f"{key[3]}/"):
        return ""  # The reply points back at the collection, not at the new object.
    return named.split("#", 1)[0]


def _made_by(case: dict[str, Any], key: ObjectKey, record: dict[str, Any]) -> bool:
    """True when this recorded request created the object at key, as far as the log shows."""
    via = str(record.get("via") or "http")
    request = _dict(record.get("request"))
    response = _dict(record.get("response"))
    method = str(request.get("method") or "").upper()
    url = str(request.get("url") or "")
    status = response.get("status")
    if via in ("shell", "browser"):
        # These paths log no reply body, and TLS from the shell shows only host and port.
        # A person approved this traffic, so a write that did not fail is enough.
        if method not in ("POST", "PUT", "TLS", "TCP"):
            return False
        if isinstance(status, int) and not 200 <= status < 400:
            return False
        try:
            parts = urlsplit(url)
            port = parts.port or (443 if parts.scheme == "https" else 80)
        except ValueError:
            return False
        return ((parts.hostname or "").lower(), port) == key[1:3]
    body = response.get("body")
    sent_to = object_key(url)
    if via != "http" or method not in ("POST", "PUT") or sent_to is None:
        return False  # An imported HAR is a file, not something this run sent.
    if sent_to[:3] != key[:3] or not reply_says_created(status, body):
        return False
    headers = {str(k).lower(): str(v) for k, v in _dict(response.get("headers")).items()}
    location = headers.get("location", "")
    named = created_url(case, method=method, url=url, body_text=body, location=location)
    if named or location or _reply_id(sent_to[3], body):
        return bool(named) and object_key(named) == key
    return key[3].rsplit("/", 1)[0] == sent_to[3]


def run_created(case: dict[str, Any], url: str, records: list[dict[str, Any]]) -> bool:
    """True when the recorded traffic supports the claim that this run created url."""
    key = object_key(url)
    if key is None or not _is_single_object(case, key):
        return False
    for record in records:
        request = _dict(record.get("request"))
        sent_to = object_key(request.get("url"))
        if (
            record.get("via") != "har"
            and str(request.get("method") or "").upper() == "POST"
            and sent_to is not None
            and sent_to[:4] == key[:4]
        ):
            return False  # New objects were posted to this URL, so it is a collection.
    return any(_made_by(case, key, record) for record in records)


def _entries(case: dict[str, Any]) -> list[dict[str, Any]]:
    items = case.get("created")
    return [item for item in items if isinstance(item, dict)] if isinstance(items, list) else []


def created_match(case: dict[str, Any], url: str) -> dict[str, Any] | None:
    """The object this run created at exactly this URL, or None."""
    key = object_key(url)
    if key is None or not _is_single_object(case, key):
        return None
    for entry in _entries(case):
        if entry.get("write_ok") is True and object_key(entry.get("url")) == key:
            return entry
    return None
