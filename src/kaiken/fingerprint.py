"""Stable finding fingerprints, proof quality, sibling route hints and known issues.

Pure helpers over plain case dicts. Fingerprint parts are normalized class, host,
route and parameter. A missing part is recorded in ``gaps`` instead of being
invented. Known issues are matched by fingerprint and proof hash so a different
proof for the same route is not silently hidden.
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any
from urllib.parse import parse_qsl, unquote, urlsplit

from kaiken.errors import HarnessError
from kaiken.store import now_iso

PART_KEYS: tuple[str, ...] = ("class", "host", "route", "parameter")
_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}
_UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
_HEX_ID_RE = re.compile(r"^[0-9a-f]{8,64}$", re.I)
_PLACEHOLDER_RE = re.compile(r"^\{[^{}/]+\}$")
_HEX_RE = re.compile(r"^[0-9a-f]{16,64}$")


def _text(value: Any) -> str:
    return value.strip() if isinstance(value, str) else ""


def _as_dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _as_list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def normalize_class(raw: Any) -> str:
    """Normalize a bug class to the fixed coverage id, or a stable slug."""
    text_value = _text(raw).lower()
    if not text_value:
        return ""
    from kaiken.coverage import classify_bug_class

    known = classify_bug_class(text_value)
    if known:
        return known
    slug = re.sub(r"[^a-z0-9]+", "-", text_value).strip("-")
    return slug


def normalize_host(raw: Any) -> str:
    """Lowercase hostname with a non-default port. Scheme and path are dropped."""
    text_value = _text(raw)
    if not text_value:
        return ""
    candidate = text_value if "://" in text_value else "//" + text_value
    try:
        parts = urlsplit(candidate)
        hostname = (parts.hostname or "").lower()
        port = parts.port
    except ValueError:
        return ""
    if not hostname:
        return ""
    default = (
        443 if parts.scheme.lower() == "https" else 80 if parts.scheme.lower() == "http" else 0
    )
    if port and port != default:
        return f"{hostname}:{port}"
    return hostname


def _normalize_segment(segment: str, index: int = 1) -> str:
    decoded = unquote(segment)
    if _PLACEHOLDER_RE.match(decoded):
        return "{id}"
    if index <= 0:
        return decoded
    if _UUID_RE.match(decoded):
        return "{id}"
    if decoded.isdigit():
        return "{id}"
    if _HEX_ID_RE.match(decoded) and any(ch.isdigit() for ch in decoded):
        return "{id}"
    return decoded


def normalize_path(raw: Any) -> str:
    """Normalize a route path for fingerprints."""
    text_value = _text(raw)
    if not text_value:
        return "/"
    if "://" in text_value:
        try:
            text_value = urlsplit(text_value).path or "/"
        except ValueError:
            text_value = "/" + text_value.split("://", 1)[-1].split("/", 1)[-1]
    text_value = text_value.split("?", 1)[0].split("#", 1)[0]
    text_value = unquote(text_value)
    text_value = re.sub(r"/{2,}", "/", text_value or "/")
    if not text_value.startswith("/"):
        text_value = "/" + text_value
    segments = [segment for segment in text_value.split("/") if segment]
    if not segments:
        return "/"
    normalized = "/" + "/".join(
        _normalize_segment(segment, index) for index, segment in enumerate(segments)
    )
    return normalized.rstrip("/") or "/"


def _normalize_param_name(name: Any) -> str:
    text_value = _text(name)
    if not text_value:
        return ""
    text_value = unquote(text_value).strip().lower()
    while text_value.endswith("[]"):
        text_value = text_value[:-2]
    return text_value


def normalize_parameter(value: Any) -> str:
    """Normalize parameter names into a sorted comma-separated string."""
    names: list[str] = []
    if isinstance(value, dict):
        raw_items: list[Any] = list(value.keys())
    elif isinstance(value, (list, tuple, set)):
        raw_items = list(value)
    elif isinstance(value, str):
        raw_items = [part for part in re.split(r"[,;\s]+", value) if part]
    else:
        raw_items = []
    for item in raw_items:
        name = _normalize_param_name(item)
        if name and name not in names:
            names.append(name)
    return ",".join(sorted(names))


def hash_parts(parts: dict[str, Any]) -> str:
    canonical = {key: _text(parts.get(key)) for key in PART_KEYS}
    payload = json.dumps(canonical, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:32]


def _split_target(target: Any) -> tuple[str, str, str, str]:
    """Return (method, host, path_with_query, base_host) from a target string."""
    text_value = _text(target)
    if not text_value:
        return "", "", "", ""
    method = ""
    rest = text_value
    words = text_value.split(None, 1)
    if words and words[0].upper() in _METHODS:
        method = words[0].upper()
        rest = words[1].strip() if len(words) > 1 else ""
    base = ""
    match = re.match(r"^(\S+)\s+(?:on|at)\s+(\S+)$", rest, re.IGNORECASE)
    if match:
        route_part, base = match.group(1), match.group(2)
    else:
        route_part = rest
    host = ""
    path_query = route_part
    if "://" in route_part:
        host = normalize_host(route_part)
        try:
            parts = urlsplit(route_part)
            path_query = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
        except ValueError:
            path_query = "/"
    if not host and base:
        host = normalize_host(base)
    return method, host, path_query, base


def _query_parts(path_query: str) -> tuple[str, list[str]]:
    raw = _text(path_query)
    if not raw:
        return "", []
    path_part = raw.split("#", 1)[0]
    query = ""
    if "?" in path_part:
        path_part, query = path_part.split("?", 1)
    if "://" in path_part:
        try:
            parsed = urlsplit(path_part)
            path_part, query = parsed.path or "/", parsed.query
        except ValueError:
            path_part = "/"
    names: list[str] = []
    if query:
        for name, _value in parse_qsl(query, keep_blank_values=True):
            normalized = _normalize_param_name(name)
            if normalized and normalized not in names:
                names.append(normalized)
    for match in re.finditer(r"\{([^{}/]+)\}", path_part):
        normalized = _normalize_param_name(match.group(1))
        if normalized and normalized not in names:
            names.append(normalized)
    return path_part, names


def _evidence_map(case: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {
        str(item.get("id")): item
        for item in _as_list(case.get("evidence"))
        if isinstance(item, dict) and item.get("id")
    }


def _endpoint_matches(endpoint_path: str, wanted_path: str) -> bool:
    left = normalize_path(endpoint_path).split("/")
    right = normalize_path(wanted_path).split("/")
    if len(left) != len(right):
        return False
    for a, b in zip(left, right, strict=True):
        if a == b:
            continue
        if a == "{id}" or b == "{id}":
            continue
        return False
    return True


def _matching_endpoint(case: dict[str, Any], method: str, path: str) -> dict[str, Any] | None:
    if not path or path == "/":
        return None
    surface = _as_dict(case.get("surface"))
    for endpoint in _as_list(surface.get("endpoints")):
        if not isinstance(endpoint, dict):
            continue
        endpoint_method = _text(endpoint.get("method")).upper()
        if method and endpoint_method and endpoint_method != method:
            continue
        endpoint_path = _text(endpoint.get("path"))
        if endpoint_path and _endpoint_matches(endpoint_path, path):
            return endpoint
    return None


def _evidence_urls(case: dict[str, Any], hyp: dict[str, Any]) -> list[dict[str, Any]]:
    by_id = _evidence_map(case)
    entries: list[dict[str, Any]] = []
    for eid in _as_list(hyp.get("evidence_ids")):
        item = by_id.get(str(eid))
        if not isinstance(item, dict):
            continue
        exchange = _as_dict(item.get("exchange"))
        request = _as_dict(exchange.get("request"))
        if request:
            entries.append(request)
    return entries


def finding_fingerprint(case: dict[str, Any], hyp: dict[str, Any]) -> dict[str, Any]:
    """Return deterministic fingerprint, normalized parts and missing-part gaps."""
    case = _as_dict(case)
    hyp = _as_dict(hyp)
    bug_class = normalize_class(hyp.get("bug_class"))
    target = hyp.get("target")
    method, host, path_query, _base = _split_target(target)
    path_part, param_names = _query_parts(path_query)
    path = normalize_path(path_part) if _text(path_part) else ""
    route = f"{method} {path}" if method and path else path if path else ""

    endpoint = _matching_endpoint(case, method, path)
    if endpoint is not None:
        if not method:
            endpoint_method = _text(endpoint.get("method")).upper()
            if endpoint_method:
                method = endpoint_method
                if path:
                    route = f"{method} {path}"
        if not host and _text(endpoint.get("url")):
            host = normalize_host(endpoint.get("url"))
        for name in _as_list(endpoint.get("params")):
            normalized = _normalize_param_name(name)
            if normalized and normalized not in param_names:
                param_names.append(normalized)

    for request in _evidence_urls(case, hyp):
        request_method = _text(request.get("method")).upper()
        request_url = _text(request.get("url"))
        if not request_url:
            continue
        if not method and request_method:
            method = request_method
            if path:
                route = f"{method} {path}"
        if not host:
            host = normalize_host(request_url)
        try:
            parsed = urlsplit(request_url)
            query = parsed.query
        except ValueError:
            query = ""
        if query:
            for name, _value in parse_qsl(query, keep_blank_values=True):
                normalized = _normalize_param_name(name)
                if normalized and normalized not in param_names:
                    param_names.append(normalized)

    if not host:
        explicit_host = _text(hyp.get("host"))
        if explicit_host:
            host = normalize_host(explicit_host)
    if not host:
        target_info = _as_dict(case.get("target"))
        target_url = _text(target_info.get("url"))
        if target_url:
            host = normalize_host(target_url)
    if not host:
        scope = _as_dict(case.get("scope"))
        allow = [item for item in _as_list(scope.get("allow")) if isinstance(item, str)]
        hosts = sorted({normalize_host(item) for item in allow if normalize_host(item)})
        if len(hosts) == 1:
            host = hosts[0]

    explicit_param = hyp.get("parameter")
    if explicit_param not in (None, ""):
        for name in normalize_parameter(explicit_param).split(","):
            if name and name not in param_names:
                param_names.append(name)

    parameter = normalize_parameter(param_names)
    parts = {
        "class": bug_class,
        "host": host,
        "route": route,
        "parameter": parameter,
    }
    gaps: list[str] = []
    if not bug_class:
        gaps.append("class")
    if not host:
        gaps.append("host")
    if not path:
        gaps.append("route")
    elif not method:
        gaps.append("method")
    if not parameter:
        gaps.append("parameter")
    return {
        "fingerprint": hash_parts(parts),
        "parts": parts,
        "gaps": gaps,
    }


def proof_hash(proof: Any) -> str:
    """Stable hash of proof text with whitespace collapsed."""
    text_value = re.sub(r"\s+", " ", _text(proof))
    if not text_value:
        return ""
    return hashlib.sha256(text_value.encode("utf-8")).hexdigest()[:32]


def _has_answer(exchange: Any) -> bool:
    response = _as_dict(_as_dict(exchange).get("response"))
    status = response.get("status")
    return status not in (None, "")


def proof_quality(case: dict[str, Any], hyp: dict[str, Any]) -> tuple[int, ...]:
    """Deterministic quality score used to pick the stronger duplicate proof."""
    from kaiken.gates import proof_evidence_ids

    by_id = _evidence_map(_as_dict(case))
    ids = proof_evidence_ids(_as_dict(hyp))
    evidence = [by_id[eid] for eid in ids if eid in by_id]
    recorded = [item for item in evidence if item.get("recorded") is True]
    code = any(item.get("decided_by_code") is True for item in recorded)
    attacks = [
        item
        for item in recorded
        if _text(item.get("role")) == "attack" and _has_answer(item.get("exchange"))
    ]
    controls = [
        item
        for item in recorded
        if _text(item.get("role")) == "control" and _has_answer(item.get("exchange"))
    ]
    traffic = any(
        _text(attack.get("request_id")) != _text(control.get("request_id"))
        for attack in attacks
        for control in controls
    )
    triage = sum(
        1
        for key in ("steps", "fix", "verification", "severity", "severity_reason")
        if _as_dict(hyp).get(key) not in (None, "", [], {})
    )
    return (
        int(traffic),
        int(code),
        len(recorded),
        triage,
        len(evidence),
        len(_text(_as_dict(hyp).get("proof"))),
    )


def sibling_routes(case: dict[str, Any], hyp: dict[str, Any]) -> list[str]:
    """Other tracked routes that share a literal path segment with this finding."""
    case = _as_dict(case)
    hyp = _as_dict(hyp)
    method, _host, path_query, _base = _split_target(hyp.get("target"))
    path_part, _params = _query_parts(path_query)
    path = normalize_path(path_part) if _text(path_part) else ""
    if not path or path == "/":
        return []
    own_segments = {
        segment.lower() for segment in path.split("/") if segment and segment not in ("{id}",)
    }
    own_route = (method, path)
    siblings: list[str] = []
    surface = _as_dict(case.get("surface"))
    for endpoint in _as_list(surface.get("endpoints")):
        if not isinstance(endpoint, dict):
            continue
        endpoint_method = _text(endpoint.get("method")).upper() or "GET"
        endpoint_path = _text(endpoint.get("path"))
        if not endpoint_path:
            continue
        normalized = normalize_path(endpoint_path)
        same_route = (endpoint_method, normalized) == own_route
        segments = {
            segment.lower()
            for segment in normalized.split("/")
            if segment and segment not in ("{id}",)
        }
        if same_route or not (own_segments & segments):
            continue
        label = f"{endpoint_method} {normalized}"
        if label not in siblings:
            siblings.append(label)
    return sorted(siblings)[:8]


def sibling_hint(case: dict[str, Any], hyp: dict[str, Any]) -> str:
    """Short lead hint to check routes shaped like a confirmed bug."""
    hyp = _as_dict(hyp)
    hid = _text(hyp.get("id")) or "this finding"
    info = finding_fingerprint(case, hyp)
    route = info["parts"]["route"] or _text(hyp.get("target")) or "this route"
    siblings = sibling_routes(case, hyp)
    if siblings:
        return (
            f"Check sibling routes for {hid} ({route}): {', '.join(siblings)}. "
            "Test each with a recorded probe for the same bug class."
        )
    return (
        f"Check sibling routes for {hid} ({route}): test other routes with the same "
        "shape or parameters for the same bug class."
    )


def normalize_known_entry(
    raw: Any, *, source: str = "", allow_missing_proof: bool = False
) -> dict[str, Any]:
    """Validate and normalize one known-issue entry.

    allow_missing_proof is only for entries already in the file. They stay listed but
    match_known() never uses an entry without a proof hash.
    """
    if not isinstance(raw, dict):
        raise HarnessError(f"known issue{source} must be an object.")
    raw_parts = _as_dict(raw.get("parts"))
    parts = {key: _text(raw_parts.get(key)) for key in PART_KEYS} if raw_parts else {}
    fingerprint = _text(raw.get("fingerprint")).lower()
    if not fingerprint:
        if raw_parts and any(parts.values()):
            fingerprint = hash_parts(parts)
        else:
            raise HarnessError(
                f"known issue{source} needs a fingerprint or normalized parts "
                "(class, host, route, parameter)."
            )
    if not _HEX_RE.fullmatch(fingerprint):
        raise HarnessError(
            f"known issue{source} fingerprint must be 16 to 64 lowercase hex characters."
        )
    stored_proof_hash = _text(raw.get("proof_hash")).lower()
    if not stored_proof_hash and _text(raw.get("proof")):
        stored_proof_hash = proof_hash(raw.get("proof"))
    if stored_proof_hash and not _HEX_RE.fullmatch(stored_proof_hash):
        raise HarnessError(
            f"known issue{source} proof_hash must be 16 to 64 lowercase hex characters."
        )
    if not stored_proof_hash and not allow_missing_proof:
        raise HarnessError(
            f"known issue{source} needs a proof_hash (or the proof text), so a different proof "
            "for the same route is not hidden. Export it with `kaiken known list --json` or add "
            "it with `kaiken known add`."
        )
    gaps = [
        str(item).strip()
        for item in _as_list(raw.get("gaps"))
        if isinstance(item, str) and item.strip()
    ]
    return {
        "fingerprint": fingerprint,
        "proof_hash": stored_proof_hash,
        "parts": parts,
        "gaps": list(dict.fromkeys(gaps)),
        "title": _text(raw.get("title"))[:200],
        "bug_class": _text(raw.get("bug_class"))[:120],
        "target": _text(raw.get("target"))[:300],
        "note": _text(raw.get("note"))[:1000],
        "added_at": _text(raw.get("added_at")) or now_iso(),
    }


def known_targets(issues: list[dict[str, Any]]) -> list[str]:
    targets: list[str] = []
    for issue in issues:
        if not isinstance(issue, dict):
            continue
        parts = _as_dict(issue.get("parts"))
        target = _text(parts.get("host")) or _text(issue.get("target"))
        if target and target not in targets:
            targets.append(target)
    return sorted(targets)


def match_known(case: dict[str, Any], fingerprint: str, proof_value: str) -> dict[str, Any] | None:
    """Return the known issue with this fingerprint and this exact proof hash, or None."""
    raw_known = _as_dict(case).get("known_issues")
    if not isinstance(raw_known, list):
        return None
    wanted = _text(fingerprint).lower()
    wanted_proof = _text(proof_value).lower()
    if not wanted or not wanted_proof:
        return None
    for item in raw_known:
        if not isinstance(item, dict):
            continue
        if _text(item.get("fingerprint")).lower() != wanted:
            continue
        if _text(item.get("proof_hash")).lower() == wanted_proof:
            return item
    return None
