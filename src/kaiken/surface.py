"""API surface ledger: which endpoints were discovered, tested or skipped.

Covers read-only endpoints, write operations that need approval, and GraphQL
queries and mutations from introspection JSON or SDL. Pure helpers over plain
dicts. Specs come from the target, so every value is untrusted: sizes are
capped, odd paths are dropped and no regex is ever built from a spec.
"""

from __future__ import annotations

import html
import json
import re
from typing import Any
from urllib.parse import SplitResult, unquote, urljoin, urlsplit

COVERAGE_METHODS = ("GET", "HEAD", "OPTIONS")
WRITE_METHODS = ("POST", "PUT", "PATCH", "DELETE")
ACTION_READ = "read"
ACTION_NEEDS_APPROVAL = "needs_approval"
MAX_ENDPOINTS = 300
MAX_ENDPOINT_TESTS = 25
MAX_PATH_CHARS = 200
MAX_REASON_CHARS = 300

STATE_CHANGING_SEGMENTS = {
    "createdb",
    "reset",
    "reseed",
    "seed",
    "delete",
    "remove",
    "drop",
    "wipe",
    "clear",
    "purge",
    "flush",
    "reindex",
    "logout",
    "signout",
    "shutdown",
    "restart",
    "stop",
    "start",
    "kill",
    "terminate",
    "migrate",
    "install",
    "uninstall",
    "setup",
    "cancel",
    "refund",
    "revoke",
    "rotate",
    "pay",
    "send",
    "transfer",
    "subscribe",
    "unsubscribe",
    "publish",
    "approve",
    "reject",
    "deactivate",
    "disable",
    "enable",
    "activate",
    "ban",
    "unban",
    "run",
    "trigger",
    "execute",
    "invite",
    "register",
    "update",
    "edit",
    "upload",
    "import",
    "archive",
    "restore",
    "close",
    "clone",
    "copy",
    "move",
    "rename",
    "write",
    "set",
    "add",
    "create",
    "save",
    "submit",
    "confirm",
    "redeem",
    "withdraw",
    "deposit",
    "charge",
    "checkout",
    "deploy",
    "provision",
    "suspend",
    "pause",
    "resume",
    "lock",
    "unlock",
    "block",
    "unblock",
    "assign",
    "grant",
    "promote",
    "demote",
    "sync",
    "merge",
    "link",
    "unlink",
    "attach",
    "detach",
    "verify",
}
# Extra words in a spec operationId/summary that name an action, not a read.
_STATE_HINT_WORDS = STATE_CHANGING_SEGMENTS | {
    "delete",
    "patch",
    "put",
    "post",
    "cancel",
    "charge",
    "bill",
    "refund",
    "reset",
    "power",
}

# Common inflected forms in spec summaries and operation ids.
_ACTION_FORMS = frozenset(
    {
        "deletes",
        "deleted",
        "deleting",
        "creates",
        "created",
        "creating",
        "removes",
        "removed",
        "removing",
        "updates",
        "updated",
        "updating",
        "resets",
        "resetting",
        "cancels",
        "cancelled",
        "canceled",
        "canceling",
        "cancelling",
        "revokes",
        "revoked",
        "rotates",
        "rotated",
        "refunds",
        "refunded",
        "sends",
        "sent",
        "publishes",
        "published",
        "subscribes",
        "unsubscribes",
        "disables",
        "disabled",
        "enables",
        "enabled",
        "activates",
        "deactivates",
        "archives",
        "restores",
        "imports",
        "uploads",
        "approves",
        "rejects",
        "invites",
        "registers",
        "verifies",
        "verified",
        "deploys",
        "suspends",
        "locks",
        "unlocks",
        "assigns",
        "grants",
        "wipes",
        "flushes",
        "closes",
        "starts",
        "stops",
        "restarts",
        "pays",
        "paid",
        "charges",
        "charged",
        "transfers",
        "transferred",
        "migrates",
        "installs",
        "uninstalls",
        "sets",
        "adds",
        "edits",
        "writes",
        "runs",
        "triggers",
        "executes",
        "processes",
        "submits",
        "confirms",
        "redeems",
        "withdraws",
        "deposits",
        "merges",
        "links",
        "unlinks",
        "attaches",
        "detaches",
        "promotes",
        "demotes",
        "pauses",
        "resumes",
        "puts",
        "putting",
    }
)

_PLACEHOLDER = re.compile(r"\{[^/{}]+\}")
# Never valid in a URL path. "?" and "#" would end it and hide the rest.
_BAD_PATH_CHARS = set('\\?#<>"`')


# ---- parsing ---------------------------------------------------------------


def normalize_path(raw: Any) -> str:
    """Clean an endpoint path, or return "" when it is unusable."""
    if not isinstance(raw, str) or not raw.startswith("/") or len(raw) > MAX_PATH_CHARS:
        return ""
    if any(ch.isspace() or not ch.isprintable() or ch in _BAD_PATH_CHARS for ch in raw):
        return ""
    path = re.sub(r"/{2,}", "/", raw)
    if any(segment in (".", "..") for segment in path.split("/")):
        return ""
    return path.rstrip("/") or "/"


def is_template(path: str) -> bool:
    return bool(_PLACEHOLDER.search(path))


def _split(url: str) -> SplitResult | None:
    try:
        parts = urlsplit(url)
        _ = parts.port  # raises ValueError when the port is invalid
    except ValueError:
        return None
    return parts if parts.scheme.lower() in ("http", "https") and parts.hostname else None


def _origin(url: str) -> tuple[str, str, int] | None:
    parts = _split(url)
    if parts is None:
        return None
    scheme = parts.scheme.lower()
    port = parts.port or (443 if scheme == "https" else 80)
    return scheme, (parts.hostname or "").rstrip("."), port


def _base_path(spec: dict[str, Any], document_url: str) -> str | None:
    """Base path on the document's origin, or None when the API lives elsewhere."""
    if "openapi" not in spec:
        raw = spec.get("basePath")
        text = raw.strip("/") if isinstance(raw, str) else ""
        return f"/{text}" if text else ""
    servers = spec.get("servers")
    if not isinstance(servers, list) or not servers:
        return ""
    for server in servers:
        url = server.get("url") if isinstance(server, dict) else None
        if not isinstance(url, str):
            continue
        if not url.strip():
            return ""
        try:
            resolved = urljoin(document_url, url.strip())
        except ValueError:
            continue
        # The origin check also stops "//other.host/x", which starts with "/".
        parts = _split(resolved)
        if parts is not None and _origin(resolved) == _origin(document_url):
            return parts.path.rstrip("/")
    return None


_YAML_SPEC = re.compile(r"(?m)^\s*(?:openapi|swagger)\s*:")


def _operation_expects_json(operation: dict[str, Any]) -> bool:
    responses = operation.get("responses")
    if isinstance(responses, dict):
        for response in responses.values():
            if not isinstance(response, dict):
                continue
            content = response.get("content")
            if isinstance(content, dict) and any("json" in str(key).lower() for key in content):
                return True
    produces = operation.get("produces")
    return bool(
        isinstance(produces, list) and any("json" in str(item).lower() for item in produces)
    )


_SDL_LINE_START = re.compile(
    r'(?m)^\s*(?:#|"""|(?:extend\s+)?(?:schema|type|interface|input|enum|union|scalar|directive)\b)'
)
_GRAPHQL_NAME = re.compile(r"^[_A-Za-z][_0-9A-Za-z]{0,99}$")
_SDL_IDENT = re.compile(r"[_A-Za-z][_0-9A-Za-z]*")
_GRAPHQL_META = frozenset({"__schema", "__type", "__typename"})


def _graphql_roots(schema: dict[str, Any]) -> dict[str, str]:
    roots: dict[str, str] = {}
    for kind, default in (
        ("query", "Query"),
        ("mutation", "Mutation"),
        ("subscription", "Subscription"),
    ):
        if kind + "Type" not in schema:
            roots[kind] = default
            continue
        raw = schema.get(kind + "Type")
        name = raw.get("name") if isinstance(raw, dict) else None
        roots[kind] = name.strip() if isinstance(name, str) and name.strip() else ""
    return roots


def _graphql_entry(
    document: SplitResult,
    origin: str,
    *,
    kind: str,
    name: str,
    description: str,
) -> dict[str, Any]:
    path = normalize_path(document.path) or "/"
    needs_approval = kind != "query"
    note = (
        "GraphQL mutation; needs approval before testing"
        if kind == "mutation"
        else "GraphQL subscription; needs approval before testing"
        if kind == "subscription"
        else "GraphQL query; read-only candidate"
    )
    entry: dict[str, Any] = {
        "method": f"{kind.upper()} {name}",
        "path": path,
        "url": origin + path,
        "template": is_template(path),
        "operation_id": name,
        "summary": description or f"GraphQL {kind} {name}",
        "graphql_type": kind,
        "graphql_field": name,
        "needs_approval": needs_approval,
        "action_class": ACTION_NEEDS_APPROVAL if needs_approval else ACTION_READ,
        "note": note,
    }
    return entry


def _graphql_entries(
    document_url: str,
    roots: dict[str, str],
    type_fields: dict[str, list[tuple[str, str]]],
) -> tuple[list[dict[str, Any]], int, str]:
    parsed = _document_origin(document_url)
    if parsed is None:
        return [], 0, ""
    document, origin = parsed
    found: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    dropped = 0
    for kind in ("query", "mutation", "subscription"):
        root = roots.get(kind, "")
        if not root:
            continue
        for name, description in type_fields.get(root, []):
            identity = (kind, name)
            if identity in seen:
                continue
            seen.add(identity)
            if len(found) >= MAX_ENDPOINTS:
                dropped += 1
                continue
            found.append(
                _graphql_entry(document, origin, kind=kind, name=name, description=description)
            )
    return found, dropped, ""


def _parse_graphql_introspection_full(
    spec: dict[str, Any], document_url: str
) -> tuple[list[dict[str, Any]], int, str]:
    recognized = False
    schema: Any = None
    data = spec.get("data")
    if isinstance(data, dict) and "__schema" in data:
        recognized, schema = True, data.get("__schema")
    elif "__schema" in spec:
        recognized, schema = True, spec.get("__schema")
    if not recognized:
        return [], 0, ""
    if not isinstance(schema, dict):
        return [], 0, "GraphQL introspection JSON did not contain a usable schema."
    roots = _graphql_roots(schema)
    type_fields: dict[str, list[tuple[str, str]]] = {}
    raw_types = schema.get("types")
    if isinstance(raw_types, list) and len(raw_types) <= MAX_ENDPOINTS * 20:
        for item in raw_types:
            if not isinstance(item, dict):
                continue
            type_name = item.get("name")
            fields = item.get("fields")
            if not isinstance(type_name, str) or not isinstance(fields, list):
                continue
            parsed_fields: list[tuple[str, str]] = []
            for field in fields[: MAX_ENDPOINTS * 4]:
                if not isinstance(field, dict):
                    continue
                field_name = field.get("name")
                if (
                    not isinstance(field_name, str)
                    or not _GRAPHQL_NAME.match(field_name)
                    or field_name in _GRAPHQL_META
                ):
                    continue
                description = field.get("description")
                text = description.strip()[:200] if isinstance(description, str) else ""
                parsed_fields.append((field_name, text))
            type_fields[type_name] = parsed_fields
    return _graphql_entries(document_url, roots, type_fields)


def _strip_sdl_noise(text: str) -> str:
    """Replace GraphQL comments and strings with spaces, keeping line breaks."""
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "#":
            end = text.find("\n", i)
            if end < 0:
                end = n
            out.append(" " * (end - i))
            i = end
            continue
        if text.startswith('"""', i):
            end = text.find('"""', i + 3)
            end = n if end < 0 else end + 3
            out.append("".join("\n" if c == "\n" else " " for c in text[i:end]))
            i = end
            continue
        if ch == '"':
            j = i + 1
            while j < n:
                if text[j] == "\\":
                    j += 2
                    continue
                if text[j] == '"':
                    j += 1
                    break
                j += 1
            end = min(j, n)
            out.append("".join("\n" if c == "\n" else " " for c in text[i:end]))
            i = end
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _skip_spaces(text: str, i: int) -> int:
    n = len(text)
    while i < n and text[i] in " \t\r\n,":
        i += 1
    return i


def _skip_parens(text: str, i: int) -> int:
    depth = 0
    n = len(text)
    while i < n:
        if text[i] == "(":
            depth += 1
        elif text[i] == ")":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return n


def _skip_directive(text: str, i: int) -> int:
    n = len(text)
    if i < n and text[i] == "@":
        i += 1
    match = _SDL_IDENT.match(text, i)
    if match:
        i = match.end()
    i = _skip_spaces(text, i)
    if i < n and text[i] == "(":
        i = _skip_parens(text, i)
    return i


def _skip_sdl_type(text: str, i: int) -> int:
    i = _skip_spaces(text, i)
    n = len(text)
    if i < n and text[i] == "[":
        i = _skip_spaces(text, i + 1)
    match = _SDL_IDENT.match(text, i)
    if match:
        i = match.end()
    i = _skip_spaces(text, i)
    if i < n and text[i] == "!":
        i = _skip_spaces(text, i + 1)
    if i < n and text[i] == "]":
        i = _skip_spaces(text, i + 1)
    if i < n and text[i] == "!":
        i += 1
    return i


def _sdl_fields(body: str) -> list[str]:
    names: list[str] = []
    i = 0
    n = len(body)
    while i < n:
        i = _skip_spaces(body, i)
        if i >= n:
            break
        if body[i] == "@":
            i = _skip_directive(body, i)
            continue
        match = _SDL_IDENT.match(body, i)
        if not match:
            i += 1
            continue
        name = match.group(0)
        i = _skip_spaces(body, match.end())
        if i < n and body[i] == "(":
            i = _skip_parens(body, i)
            i = _skip_spaces(body, i)
        while i < n and body[i] == "@":
            i = _skip_directive(body, i)
            i = _skip_spaces(body, i)
        if i >= n or body[i] != ":":
            continue
        i = _skip_sdl_type(body, i + 1)
        i = _skip_spaces(body, i)
        while i < n and body[i] == "@":
            i = _skip_directive(body, i)
            i = _skip_spaces(body, i)
        if _GRAPHQL_NAME.match(name) and name not in _GRAPHQL_META:
            names.append(name)
    return names


def _sdl_root_types(clean: str) -> dict[str, str]:
    roots = {"query": "Query", "mutation": "Mutation", "subscription": "Subscription"}
    match = re.search(r"\bschema\s*\{([^{}]{0,4000})\}", clean)
    if match:
        block = match.group(1)
        for kind in roots:
            root = re.search(rf"\b{kind}\s*:\s*({_SDL_IDENT.pattern})", block)
            roots[kind] = root.group(1) if root else ""
    return roots


def _sdl_type_blocks(clean: str, wanted: set[str]) -> dict[str, list[str]]:
    bodies: dict[str, list[str]] = {}
    if not wanted:
        return bodies
    pattern = re.compile(r"(?<![\w$])(?:extend\s+)?type\s+([_A-Za-z][_0-9A-Za-z]*)\b[^{}]{0,500}\{")
    for match in pattern.finditer(clean):
        name = match.group(1)
        if name not in wanted:
            continue
        start = match.end() - 1
        depth = 0
        i = start
        n = len(clean)
        while i < n:
            if clean[i] == "{":
                depth += 1
            elif clean[i] == "}":
                depth -= 1
                if depth == 0:
                    break
            i += 1
        if depth == 0 and i < n:
            bodies.setdefault(name, []).append(clean[start + 1 : i])
    return bodies


def _looks_like_graphql_sdl(body: str) -> bool:
    head = body.lstrip("\ufeff \t\r\n")
    if not head or head.startswith(("{", "[")):
        return False
    if _YAML_SPEC.search(body):
        return False
    if "{" not in body or ":" not in body:
        return False
    return bool(_SDL_LINE_START.search(body))


def _parse_graphql_sdl_full(text: str, document_url: str) -> tuple[list[dict[str, Any]], int, str]:
    if not _looks_like_graphql_sdl(text):
        return [], 0, ""
    clean = _strip_sdl_noise(text)
    roots = _sdl_root_types(clean)
    wanted = {value for value in roots.values() if value}
    blocks = _sdl_type_blocks(clean, wanted)
    type_fields: dict[str, list[tuple[str, str]]] = {}
    for type_name, bodies in blocks.items():
        fields = type_fields.setdefault(type_name, [])
        known = {name for name, _ in fields}
        for body in bodies:
            for field_name in _sdl_fields(body):
                if field_name not in known:
                    known.add(field_name)
                    fields.append((field_name, ""))
    found, dropped, reason = _graphql_entries(document_url, roots, type_fields)
    if not found and not dropped:
        return [], 0, "GraphQL schema has no query or mutation fields."
    return found, dropped, reason


def parse_graphql_full(text: str, document_url: str) -> tuple[list[dict[str, Any]], int, str]:
    """GraphQL introspection JSON or SDL into endpoint entries.

    Queries are read-only candidates. Mutations and subscriptions need approval.
    Returns (endpoints, dropped_count, reason).
    """
    body = text.lstrip("\ufeff \t\r\n") if isinstance(text, str) else ""
    document = _split(document_url)
    if not body or document is None:
        return [], 0, ""
    if body.startswith("{"):
        try:
            spec = json.loads(body)
        except (ValueError, RecursionError):
            return [], 0, ""
        if not isinstance(spec, dict) or "openapi" in spec or "swagger" in spec:
            return [], 0, ""
        return _parse_graphql_introspection_full(spec, document_url)
    if _YAML_SPEC.search(body):
        return [], 0, ""
    return _parse_graphql_sdl_full(body, document_url)


def parse_graphql(text: str, document_url: str) -> list[dict[str, Any]]:
    """GraphQL query mutation entries from introspection JSON or SDL text."""
    return parse_graphql_full(text, document_url)[0]


def _schema_property_names(schema: Any) -> list[str]:
    if not isinstance(schema, dict):
        return []
    properties = schema.get("properties")
    if not isinstance(properties, dict):
        return []
    return [str(name) for name in properties if isinstance(name, str) and name.strip()][:40]


def _operation_param_names(path_item: dict[str, Any], operation: dict[str, Any]) -> list[str]:
    names: list[str] = []
    for raw_list in (path_item.get("parameters"), operation.get("parameters")):
        if not isinstance(raw_list, list):
            continue
        for parameter in raw_list[:100]:
            if not isinstance(parameter, dict):
                continue
            name = parameter.get("name")
            if isinstance(name, str) and name.strip():
                names.append(name.strip())
            schema = parameter.get("schema")
            names.extend(_schema_property_names(schema))
    request_body = operation.get("requestBody")
    if isinstance(request_body, dict):
        content = request_body.get("content")
        if isinstance(content, dict):
            for media in list(content.values())[:10]:
                if isinstance(media, dict):
                    names.extend(_schema_property_names(media.get("schema")))
    return list(dict.fromkeys(names))[:40]


def _operation_needs_auth(spec: dict[str, Any], operation: dict[str, Any]) -> bool:
    raw = operation.get("security") if "security" in operation else spec.get("security")
    return isinstance(raw, list) and any(isinstance(item, dict) and item for item in raw[:20])


def parse_openapi_full(text: str, document_url: str) -> tuple[list[dict[str, Any]], int, str]:
    """Read and write endpoints from an OpenAPI 3 or Swagger 2 JSON document.

    GraphQL introspection JSON and SDL are also recognized here so existing
    document readers can surface them. Returns (endpoints, dropped_count, reason).
    The reason explains why nothing was tracked when the text looks like a spec.
    """
    body = text.lstrip("\ufeff \t\r\n") if isinstance(text, str) else ""
    document = _split(document_url)
    if not body or document is None:
        return [], 0, ""
    if not body.startswith("{"):
        if _YAML_SPEC.search(body):
            return [], 0, "YAML API specs are not supported; send OpenAPI or Swagger JSON."
        return _parse_graphql_sdl_full(body, document_url)
    try:
        spec = json.loads(body)
    except (ValueError, RecursionError):
        return [], 0, ""
    if not isinstance(spec, dict):
        return [], 0, ""
    if not ("openapi" in spec or "swagger" in spec):
        return _parse_graphql_introspection_full(spec, document_url)
    paths = spec.get("paths")
    if not isinstance(paths, dict):
        return [], 0, ""
    base = _base_path(spec, document_url)
    if base is None:
        return [], 0, "API spec servers point to another origin; its endpoints were not tracked."
    origin = f"{document.scheme.lower()}://{document.netloc}"
    found: dict[tuple[str, str], dict[str, Any]] = {}
    seen: set[tuple[str, str]] = set()
    dropped = 0
    for raw_path, operations in paths.items():
        # Checked before joining, so a path without its leading "/" is refused.
        own_path = normalize_path(raw_path)
        path = normalize_path(base + own_path) if own_path else ""
        if not path or not isinstance(operations, dict):
            continue
        for key, operation in operations.items():
            method = key.upper()
            if method not in (*COVERAGE_METHODS, *WRITE_METHODS) or not isinstance(operation, dict):
                continue
            identity = (method, path)
            if identity in seen:
                continue
            seen.add(identity)
            if len(found) >= MAX_ENDPOINTS:
                dropped += 1
                continue
            entry: dict[str, Any] = {
                "method": method,
                "path": path,
                "url": origin + path,
                "template": is_template(path),
            }
            for source_key, target_key in (("operationId", "operation_id"), ("summary", "summary")):
                value = operation.get(source_key)
                if isinstance(value, str) and value.strip():
                    entry[target_key] = value.strip()[:200]
            params = _operation_param_names(operations, operation)
            if params:
                entry["params"] = params
            if _operation_needs_auth(spec, operation):
                entry["auth_required"] = True
            if _operation_expects_json(operation):
                entry["expects_json"] = True
            if method in WRITE_METHODS:
                entry["needs_approval"] = True
                entry["action_class"] = ACTION_NEEDS_APPROVAL
                entry["note"] = "write operation; needs approval before testing"
            found[identity] = entry
    return list(found.values()), dropped, ""


def parse_openapi(text: str, document_url: str) -> list[dict[str, Any]]:
    """Read and write endpoints from an OpenAPI 3 or Swagger 2 JSON document."""
    return parse_openapi_full(text, document_url)[0]


def classify_http_result(
    status: int | None, content_type: str = "", expects_json: bool = False
) -> tuple[str, str]:
    """Return (ledger status, status class) for one answer or failure."""
    if not isinstance(status, int):
        return "reached", "failed"
    status_class = f"{status // 100}xx"
    if not 200 <= status < 300:
        return "reached", status_class
    media_type = (content_type or "").split(";", 1)[0].strip().lower()
    if expects_json and media_type and "json" not in media_type:
        return "reached", status_class
    return "tested", status_class


def _read_only(method: str, path: str, origin: str) -> dict[str, Any]:
    return {
        "method": method,
        "path": path,
        "url": origin + path,
        "template": is_template(path),
    }


def _document_origin(document_url: str) -> tuple[SplitResult, str] | None:
    document = _split(document_url)
    if document is None:
        return None
    return document, f"{document.scheme.lower()}://{document.netloc}"


def parse_robots_full(text: str, document_url: str) -> tuple[list[dict[str, Any]], int]:
    parsed = _document_origin(document_url)
    if parsed is None or not isinstance(text, str):
        return [], 0
    _, origin = parsed
    found: dict[tuple[str, str], dict[str, Any]] = {}
    seen: set[tuple[str, str]] = set()
    dropped = 0
    for line in text.splitlines():
        prefix, sep, value = line.partition(":")
        if not sep or prefix.strip().lower() not in ("allow", "disallow"):
            continue
        raw = value.strip()
        for marker in ("*", "$"):
            if marker in raw:
                raw = raw.split(marker, 1)[0]
        if not raw.startswith("/"):
            continue
        path = normalize_path(raw)
        if not path or ("GET", path) in seen:
            continue
        seen.add(("GET", path))
        if len(found) >= MAX_ENDPOINTS:
            dropped += 1
            continue
        found[("GET", path)] = _read_only("GET", path, origin)
    return list(found.values()), dropped


def parse_robots(text: str, document_url: str) -> list[dict[str, Any]]:
    """GET paths named in a robots.txt Allow or Disallow directive.

    Wildcards and anchors end the literal prefix; the prefix is what can be
    requested. Only the document's own origin is used.
    """
    return parse_robots_full(text, document_url)[0]


def _sitemap_locs(text: str) -> list[str]:
    """Find <loc>...</loc> values with str.find only, never a backtracking regex."""
    lower = text.lower()
    values: list[str] = []
    pos = 0
    while True:
        start = lower.find("<loc>", pos)
        if start < 0:
            break
        start += len("<loc>")
        end = lower.find("</loc>", start)
        if end < 0:
            break
        values.append(text[start:end])
        pos = end + len("</loc>")
    return values


def parse_sitemap_full(text: str, document_url: str) -> tuple[list[dict[str, Any]], int]:
    parsed = _document_origin(document_url)
    if parsed is None or not isinstance(text, str):
        return [], 0
    document, origin = parsed
    document_origin = _origin(document_url)
    found: dict[tuple[str, str], dict[str, Any]] = {}
    seen: set[tuple[str, str]] = set()
    dropped = 0
    for value in _sitemap_locs(text):
        raw = html.unescape(value).strip()
        if not raw:
            continue
        try:
            resolved = urljoin(document.geturl(), raw)
        except ValueError:
            continue
        parts = _split(resolved)
        if parts is None or _origin(resolved) != document_origin:
            continue
        path = normalize_path(parts.path)
        if not path or ("GET", path) in seen:
            continue
        seen.add(("GET", path))
        if len(found) >= MAX_ENDPOINTS:
            dropped += 1
            continue
        found[("GET", path)] = _read_only("GET", path, origin)
    return list(found.values()), dropped


def parse_sitemap(text: str, document_url: str) -> list[dict[str, Any]]:
    """GET paths from a sitemap XML document on the same origin."""
    return parse_sitemap_full(text, document_url)[0]


def doc_source(kind: str, document_url: str) -> str:
    """Short source label stored with discovered endpoints."""
    parts = _split(document_url)
    label = (
        kind
        if kind in ("robots", "sitemap", "javascript", "graphql", "browser", "crawl", "source")
        else "openapi"
    )
    return f"{label}:" + ((parts.path if parts else "") or "/")[:MAX_PATH_CHARS]


def spec_source(document_url: str) -> str:
    return doc_source("openapi", document_url)


def _split_words(text: str) -> list[str]:
    cleaned = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", text)
    cleaned = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1 \2", cleaned)
    return [word.lower() for word in re.split(r"[^A-Za-z0-9]+", cleaned) if word]


def _action_words(words: list[str], *, description: bool = False) -> str:
    action_words = STATE_CHANGING_SEGMENTS if not description else _STATE_HINT_WORDS | _ACTION_FORMS
    for index, word in enumerate(words):
        if word in action_words:
            return word
        if word in ("log", "logs", "sign", "signs") and words[index + 1 : index + 2] == ["out"]:
            return "logout"
    return ""


# Safe words that can come before the verb in a spec summary.
_LEADING_ADVERBS = frozenset(
    {
        "actively",
        "accidentally",
        "additionally",
        "afterwards",
        "again",
        "aggressively",
        "already",
        "also",
        "always",
        "automatically",
        "carefully",
        "cleanly",
        "completely",
        "currently",
        "deliberately",
        "directly",
        "effectively",
        "eventually",
        "explicitly",
        "finally",
        "first",
        "forcefully",
        "forcibly",
        "fully",
        "further",
        "globally",
        "gracefully",
        "hard",
        "immediately",
        "instantly",
        "intentionally",
        "irreversibly",
        "just",
        "later",
        "locally",
        "manually",
        "never",
        "next",
        "normally",
        "not",
        "now",
        "often",
        "only",
        "optionally",
        "partially",
        "permanently",
        "previously",
        "quickly",
        "quietly",
        "recursively",
        "safely",
        "silently",
        "simply",
        "soft",
        "still",
        "subsequently",
        "temporarily",
        "then",
        "thereafter",
        "therefore",
        "thus",
        "totally",
        "unintentionally",
        "usually",
    }
)
_LEADING_CONJUNCTIONS = frozenset({"and", "or"})
_LEADING_PRONOUNS = frozenset({"it"})
_LEADING_AUXILIARIES = frozenset(
    {
        "be",
        "been",
        "being",
        "can",
        "could",
        "did",
        "do",
        "does",
        "had",
        "has",
        "have",
        "is",
        "are",
        "may",
        "might",
        "must",
        "shall",
        "should",
        "to",
        "was",
        "were",
        "will",
        "would",
    }
)
_SUBJECT_NOUNS = (
    "endpoint",
    "method",
    "route",
    "handler",
    "operation",
    "api",
    "service",
    "function",
    "resource",
)
_LEADING_PHRASES = (
    tuple(("this", noun) for noun in _SUBJECT_NOUNS)
    + tuple(("the", noun) for noun in _SUBJECT_NOUNS)
    + tuple((noun,) for noun in _SUBJECT_NOUNS)
)
_ALLOW_VERBS = frozenset({"allows", "lets", "permits"})
_PAST_PARTICIPLES = frozenset(
    {
        "added",
        "approved",
        "archived",
        "assigned",
        "attached",
        "cancelled",
        "canceled",
        "charged",
        "closed",
        "cloned",
        "confirmed",
        "copied",
        "created",
        "deleted",
        "demoted",
        "deposited",
        "detached",
        "disabled",
        "edited",
        "enabled",
        "flushed",
        "granted",
        "imported",
        "installed",
        "invited",
        "linked",
        "locked",
        "merged",
        "migrated",
        "moved",
        "paid",
        "paused",
        "promoted",
        "published",
        "redeemed",
        "refreshed",
        "refunded",
        "rejected",
        "removed",
        "renamed",
        "restarted",
        "restored",
        "resumed",
        "reviewed",
        "revoked",
        "rotated",
        "saved",
        "sent",
        "started",
        "stopped",
        "submitted",
        "subscribed",
        "suspended",
        "transferred",
        "uninstalled",
        "unlinked",
        "unlocked",
        "unsubscribed",
        "updated",
        "uploaded",
        "verified",
        "wiped",
        "withdrawn",
        "written",
    }
)
_ACTION_DETERMINERS = frozenset(
    {
        "a",
        "all",
        "an",
        "another",
        "any",
        "anybody",
        "anyone",
        "anything",
        "both",
        "each",
        "either",
        "every",
        "everybody",
        "everyone",
        "everything",
        "few",
        "her",
        "his",
        "i",
        "it",
        "its",
        "many",
        "me",
        "much",
        "my",
        "neither",
        "no",
        "nobody",
        "nothing",
        "one",
        "other",
        "our",
        "several",
        "she",
        "some",
        "somebody",
        "someone",
        "something",
        "such",
        "that",
        "the",
        "their",
        "them",
        "these",
        "they",
        "this",
        "those",
        "us",
        "we",
        "what",
        "which",
        "who",
        "whom",
        "whose",
        "you",
        "your",
    }
)


_PLURAL_QUANTIFIERS = frozenset({"all", "both", "few", "many", "several", "some"})
_BASE_READ_NOUN_VERBS = frozenset({"set", "reset", "put", "process"})
_PROCESS_READ_NOUNS = frozenset(
    {
        "data",
        "details",
        "detail",
        "info",
        "information",
        "list",
        "report",
        "reports",
        "results",
        "result",
        "status",
        "summary",
    }
)


def _plural_noun(word: str) -> bool:
    return len(word) > 3 and word.endswith("s") and not word.endswith("ss")


def _base_verb_read_noun_phrase(words: list[str], index: int) -> bool:
    """True for a title-like noun phrase such as 'Reset password form' or 'Put options'."""
    word = words[index]
    tail = words[index:]
    next_word = tail[1] if len(tail) > 1 else ""
    if word == "set":
        if next_word == "of":
            return True
        if len(tail) == 2 and next_word in {"list", "details"}:
            return True
        return len(tail) == 3 and next_word == "options" and tail[2] in {"page", "view", "form"}
    if word == "reset":
        if len(tail) == 2 and next_word == "tokens":
            return True
        if len(tail) == 3 and next_word == "form" and tail[2] in {"data", "details"}:
            return True
        return (
            len(tail) == 3
            and next_word not in _ACTION_DETERMINERS
            and tail[2] in {"form", "page", "view", "endpoint"}
        )
    if word == "put":
        if len(tail) == 2 and next_word in {"requests", "options"}:
            return True
        return (
            len(tail) == 3
            and next_word not in _ACTION_DETERMINERS
            and tail[2] in {"history", "list", "details"}
        )
    if word == "process":
        return len(tail) == 2 and next_word in _PROCESS_READ_NOUNS
    return False


def _skip_leading_word(words: list[str], index: int) -> int:
    """Index after one safe leading word or subject phrase, or the same index."""
    word = words[index]
    if (
        word in _LEADING_ADVERBS
        or word in _LEADING_CONJUNCTIONS
        or word in _LEADING_AUXILIARIES
        or word in _LEADING_PRONOUNS
    ):
        return index + 1
    if word in ("used", "able") and words[index + 1 : index + 2] == ["to"]:
        return index + 2
    for phrase in _LEADING_PHRASES:
        if tuple(words[index : index + len(phrase)]) == phrase:
            return index + len(phrase)
    return index


def _action_at(words: list[str], index: int, action_words: set[str] | frozenset[str]) -> str:
    """Return the action word at index, resolving past-participle adjectives."""
    if index >= len(words):
        return ""
    word = words[index]
    if word in ("log", "logs", "sign", "signs") and words[index + 1 : index + 2] == ["out"]:
        return "logout"
    if word not in action_words:
        return ""
    if word in _BASE_READ_NOUN_VERBS and _base_verb_read_noun_phrase(words, index):
        return ""
    if word in _PAST_PARTICIPLES:
        next_word = words[index + 1] if index + 1 < len(words) else ""
        if (
            next_word in _PLURAL_QUANTIFIERS
            and index + 2 < len(words)
            and _plural_noun(words[index + 2])
        ):
            return ""
        if next_word and next_word not in _ACTION_DETERMINERS:
            return ""
    return word


def _allowed_action(words: list[str], index: int, action_words: set[str] | frozenset[str]) -> str:
    """Judge "allows/lets/permits [object phrase] [to] <action>"."""
    stop = min(index + 10, len(words))
    for cursor in range(index + 1, stop):
        if words[cursor] == "to":
            after = cursor + 1
            while after < len(words):
                next_after = _skip_leading_word(words, after)
                if next_after == after:
                    break
                after = next_after
            return _action_at(words, after, action_words)
        if words[cursor] == "setting":
            return _action_at(["set", *words[cursor + 1 :]], 0, action_words)
        action = _action_at(words, cursor, action_words)
        if action:
            return action
    return ""


def _leading_action(words: list[str]) -> str:
    """Judge a summary by its leading verb only, not by words later in the sentence."""
    action_words = _STATE_HINT_WORDS | _ACTION_FORMS | {"process"}
    index = 0
    while index < len(words):
        if words[index] in _ALLOW_VERBS:
            return _allowed_action(words, index, action_words)
        next_index = _skip_leading_word(words, index)
        if next_index == index:
            break
        index = next_index
    if index >= len(words):
        return ""
    if words[index] in _ALLOW_VERBS:
        return _allowed_action(words, index, action_words)
    return _action_at(words, index, action_words)


def auto_skip_reason(path: str, endpoint: dict[str, Any] | None = None) -> str:
    """Why automation must not probe this path, or "" when it looks safe."""
    explicit_read = False
    if isinstance(endpoint, dict):
        method = str(endpoint.get("method") or "").strip()
        action = endpoint.get("action_class")
        wants_approval = (
            endpoint.get("needs_approval") is True
            or action == ACTION_NEEDS_APPROVAL
            or method.upper() in WRITE_METHODS
        )
        if wants_approval:
            label = method or "write"
            return (
                f"state-changing method {label}; needs approval: http-write approval is "
                "required before testing; not probed automatically"
            )
        explicit_read = action == ACTION_READ
    for segment in path.split("/"):
        decoded = unquote(segment)
        if decoded.startswith("{") and decoded.endswith("}"):
            continue  # a path parameter placeholder, not an action
        words = _split_words(decoded)
        hit = _action_words(words)
        if not hit and decoded.lower() in STATE_CHANGING_SEGMENTS:
            hit = decoded.lower()
        if hit:
            return f"state-changing path segment '{segment}'; not probed automatically"
    if explicit_read:
        return ""
    if isinstance(endpoint, dict):
        operation_id = endpoint.get("operation_id")
        if isinstance(operation_id, str) and operation_id.strip():
            hit = _action_words(_split_words(operation_id), description=True)
            if hit:
                return (
                    f"state-changing API description (operation_id contains '{hit}'); "
                    "not probed automatically"
                )
        summary = endpoint.get("summary")
        if isinstance(summary, str) and summary.strip():
            hit = _leading_action(_split_words(summary))
            if hit:
                return (
                    f"state-changing API description (summary leads with '{hit}'); "
                    "not probed automatically"
                )
    return ""


# ---- matching --------------------------------------------------------------


def _request_path(raw: str) -> str:
    path = re.sub(r"/{2,}", "/", "/" + unquote(raw.split("?", 1)[0]))
    return path.rstrip("/") or "/"


def _segment_matches(pattern: str, segment: str) -> bool:
    holes = list(_PLACEHOLDER.finditer(pattern))
    if not holes:
        return unquote(pattern) == segment
    prefix, suffix = unquote(pattern[: holes[0].start()]), unquote(pattern[holes[-1].end() :])
    return (
        len(segment) > len(prefix) + len(suffix)
        and segment.startswith(prefix)
        and segment.endswith(suffix)
    )


def template_matches(template: str, path: str) -> bool:
    patterns, segments = template.split("/"), path.split("/")
    return len(patterns) == len(segments) and all(
        _segment_matches(p, s) for p, s in zip(patterns, segments, strict=True)
    )


def match_endpoints(endpoints: list[dict[str, Any]], method: str, url: str) -> list[dict[str, Any]]:
    """Tracked endpoints that a concrete request covers.

    url is a full URL or a bare path. A full URL only covers endpoints on its own
    origin. Templates are tried only when no exact endpoint has the same path, so
    /users/_debug never counts as a test of /users/{name}.
    """
    parts = _split(url)
    origin = _origin(url)
    path = _request_path(parts.path if parts is not None else url)
    candidates = [
        ep
        for ep in endpoints
        if origin is None or _origin(str(ep.get("url", ""))) in (None, origin)
    ]
    exact = [
        ep
        for ep in candidates
        if not ep.get("template") and _request_path(str(ep.get("path", ""))) == path
    ]
    matched = exact or [
        ep
        for ep in candidates
        if ep.get("template") and template_matches(str(ep.get("path", "")), path)
    ]
    return [ep for ep in matched if ep.get("method") == method.upper()]


# ---- ledger ----------------------------------------------------------------


def ledger(case: dict[str, Any]) -> list[dict[str, Any]]:
    """Tracked endpoints. Empty for old cases that have no surface field."""
    surface = case.get("surface")
    items = surface.get("endpoints") if isinstance(surface, dict) else None
    return [ep for ep in items if isinstance(ep, dict)] if isinstance(items, list) else []


def keep_tests(tests: list[Any], limit: int) -> list[Any]:
    """Trim recorded tests, dropping plain traffic before the requests that show a real test."""
    kept = [item for item in tests if isinstance(item, dict)]

    def useful(index: int) -> bool:
        item, later = kept[index], kept[index + 1 :]
        same_user = [other for other in later if other.get("identity") == item.get("identity")]
        if (
            item.get("status_class") == "2xx"
            and item.get("signals")
            and not any(
                other.get("status_class") == "2xx" and other.get("signals") == item["signals"]
                for other in same_user
            )
        ):
            return True
        # The same request sent as another user is half of an access comparison.
        wanted = item.get("object")
        return bool(wanted) and (
            any(
                other.get("object") == wanted and other.get("identity") != item.get("identity")
                for other in kept
            )
            and not any(other.get("object") == wanted for other in same_user)
        )

    while len(kept) > max(0, limit):
        kept.pop(next((i for i in range(len(kept)) if not useful(i)), 0))
    return kept


def leads(case: dict[str, Any]) -> list[dict[str, Any]]:
    """Stored source-pattern and scanner leads. Leads, never proof or findings."""
    surface = case.get("surface")
    items = surface.get("leads") if isinstance(surface, dict) else None
    return [item for item in items if isinstance(item, dict)] if isinstance(items, list) else []


def is_covered(endpoint: dict[str, Any]) -> bool:
    """True when the endpoint was tested, skipped with a reason, or not reached with one."""
    if endpoint.get("status") == "tested":
        return True
    reason = endpoint.get("skip_reason")
    return (
        endpoint.get("status") in ("skipped", "not_reached")
        and isinstance(reason, str)
        and bool(reason.strip())
    )


def untested(case: dict[str, Any]) -> list[dict[str, Any]]:
    return [ep for ep in ledger(case) if not is_covered(ep)]


def is_missing_crawl_path(endpoint: dict[str, Any]) -> bool:
    """True when only the crawler suggested this exact path and every answer so far was 404."""
    tests = endpoint.get("tests")
    return (
        str(endpoint.get("source") or "").startswith("crawl:")
        and endpoint.get("status") == "reached"
        and endpoint.get("method") == "GET"
        and not endpoint.get("template")
        and str(endpoint.get("path") or "/") != "/"
        and isinstance(tests, list)
        and bool(tests)
        and all(isinstance(item, dict) and item.get("status") == 404 for item in tests)
    )


def label(endpoint: dict[str, Any]) -> str:
    return f"{endpoint.get('id', '?')} {endpoint.get('method', '?')} {endpoint.get('path', '?')}"


def is_auto_skipped(endpoint: dict[str, Any]) -> bool:
    """True when automation skipped an endpoint as state-changing."""
    reason = endpoint.get("skip_reason")
    return (
        endpoint.get("status") == "skipped"
        and isinstance(reason, str)
        and reason.startswith(
            (
                "state-changing path segment ",
                "state-changing API description ",
                "state-changing method ",
            )
        )
    )


def summarize(case: dict[str, Any]) -> dict[str, Any]:
    endpoints = ledger(case)
    tested = sum(1 for ep in endpoints if ep.get("status") == "tested")
    reached = sum(1 for ep in endpoints if ep.get("status") == "reached")
    skipped = sum(1 for ep in endpoints if ep.get("status") == "skipped")
    auto_skipped = sum(1 for ep in endpoints if is_auto_skipped(ep))
    not_reached = sum(1 for ep in endpoints if ep.get("status") == "not_reached")
    open_count = len(untested(case))
    surface = case.get("surface")
    raw_dropped = surface.get("dropped") if isinstance(surface, dict) else 0
    dropped = (
        raw_dropped if isinstance(raw_dropped, int) and not isinstance(raw_dropped, bool) else 0
    )
    lead_items = leads(case)
    return {
        "total": len(endpoints),
        "tested": tested,
        "reached": reached,
        "skipped": skipped,
        "auto_skipped": auto_skipped,
        "not_reached": not_reached,
        "untested": open_count,
        "dropped": dropped,
        "leads": len(lead_items),
        "endpoints": endpoints,
    }
