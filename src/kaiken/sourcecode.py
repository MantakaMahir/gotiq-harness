"""Bounded local source scanning for routes and risky-call leads.

Reads a small set of project files without running them. Route patterns for
FastAPI, Express and Next.js become untested routes for the surface ledger.
Risky-call pattern hits are leads ("where to look"), never findings or proof.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from kaiken.errors import HarnessError
from kaiken.filesafety import resolve_project_file, walk_project_files
from kaiken.secretscan import mask_secret_matches
from kaiken.surface import is_template, normalize_path

MAX_SOURCE_FILES = 400
MAX_SOURCE_FILE_BYTES = 300_000
MAX_SOURCE_TOTAL_BYTES = 4_000_000
MAX_SOURCE_ROUTES = 300
MAX_SOURCE_LEADS = 80
MAX_SOURCE_LINE_CHARS = 220
SOURCE_EXTENSIONS = (".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs")
NEXT_ROUTE_FILES = (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs")
HTTP_METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD", "TRACE")
LEAD_LABEL = "Lead, not proof"

_PY_ROUTE = re.compile(
    r"^\s*@(?P<owner>[A-Za-z_]\w*)\.(?P<method>get|post|put|patch|delete|options|head|trace)"
    r"\(\s*(?P<quote>['\"])(?P<path>[^'\"]+)(?P=quote)(?P<rest>.*)$"
)
_PY_DEF = re.compile(r"^\s*(?:async\s+)?def\s+(?P<name>[A-Za-z_]\w*)\s*\(")
_PY_ROUTER_PREFIX = re.compile(
    r"(?P<name>[A-Za-z_]\w*)\s*=\s*(?:fastapi\.)?APIRouter\([^)]*"
    r"prefix\s*=\s*(?P<quote>['\"])(?P<prefix>[^'\"]+)(?P=quote)"
)
_PY_INCLUDE_ROUTER = re.compile(
    r"include_router\(\s*(?P<name>[A-Za-z_]\w*)[^)]*"
    r"prefix\s*=\s*(?P<quote>['\"])(?P<prefix>[^'\"]+)(?P=quote)"
)
_PY_DEPENDENCIES = re.compile(r"dependencies\s*=\s*\[([^\]]*)\]")

_EXPRESS_ROUTE = re.compile(
    r"\b(?P<owner>[A-Za-z_]\w*)\.(?P<method>get|post|put|patch|delete|options|head)"
    r"\(\s*(?P<quote>['\"`])(?P<path>[^'\"`]+)(?P=quote)\s*,\s*(?P<rest>.+)$"
)
_EXPRESS_ROUTER = re.compile(r"(?P<name>[A-Za-z_]\w*)\s*=\s*(?:express\.)?Router\s*\(")
_EXPRESS_USE = re.compile(
    r"\b[A-Za-z_]\w*\.use\(\s*(?P<quote>['\"])(?P<prefix>/[^'\"]*)(?P=quote)\s*,\s*"
    r"(?P<name>[A-Za-z_]\w*)\s*\)"
)
_IDENTIFIER = re.compile(r"^[A-Za-z_$][\w$]*$")

_NEXT_PAGES_METHOD = (
    re.compile(r"req\.method\s*===?\s*['\"]([A-Za-z]+)['\"]"),
    re.compile(r"['\"]([A-Za-z]+)['\"]\s*===?\s*req\.method"),
)
_NEXT_EXPORT_FN = re.compile(
    r"export\s+(?:async\s+)?function\s+(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b"
)
_NEXT_EXPORT_CONST = re.compile(r"export\s+const\s+(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s*=")

_RISKY_PYTHON: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("python-eval", re.compile(r"\beval\s*\(")),
    ("python-exec", re.compile(r"\bexec\s*\(")),
    ("python-os-system", re.compile(r"\bos\.system\s*\(")),
    ("python-shell-true", re.compile(r"\bsubprocess\.\w+\([^)]*shell\s*=\s*True")),
    ("python-pickle", re.compile(r"\bpickle\.loads?\s*\(")),
    ("python-yaml-load", re.compile(r"\byaml\.load\s*\(")),
    (
        "python-raw-sql",
        re.compile(r"(?:execute|executemany)\s*\(\s*(?:f['\"]|[^)]*%\s*[\w(]|[^)]*\.format\s*\()"),
    ),
)
_RISKY_JS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("js-eval", re.compile(r"\beval\s*\(")),
    ("js-new-function", re.compile(r"\bnew\s+Function\s*\(")),
    ("js-child-process", re.compile(r"\.(?:exec|execSync|spawn|spawnSync)\s*\(")),
    ("js-innerhtml", re.compile(r"\.innerHTML\s*=")),
    ("js-dangerous-html", re.compile(r"dangerouslySetInnerHTML")),
    ("js-document-write", re.compile(r"\bdocument\.write\s*\(")),
    ("js-raw-sql", re.compile(r"(?:query|execute)\s*\(\s*`[^`]*\$\{")),
)


def _rel_posix(root: Path, path: Path) -> str:
    return path.resolve().relative_to(root.resolve()).as_posix()


def _trim_snippet(line: str) -> str:
    snippet = " ".join(line.strip().split())
    if len(snippet) > MAX_SOURCE_LINE_CHARS:
        snippet = snippet[:MAX_SOURCE_LINE_CHARS] + "..."
    masked, _ = mask_secret_matches(snippet)
    return masked


def _join_path(prefix: str, path: str) -> str:
    left = prefix.rstrip("/")
    right = path if path.startswith("/") else "/" + path
    joined = f"{left}{right}" if left else right
    joined = re.sub(r"/{2,}", "/", joined)
    return normalize_path(joined)


def _convert_brackets(path: str) -> str:
    # Next.js dynamic segments: [id], [...slug], [[...slug]] -> {id}, {slug}
    def replace(match: re.Match[str]) -> str:
        inner = match.group(1)
        name = inner.replace("...", "").strip()
        return "{" + name + "}" if name else match.group(0)

    return re.sub(r"\[([^\[\]]+)\]", replace, path)


def _split_args(text: str) -> list[str]:
    parts: list[str] = []
    current: list[str] = []
    depth = 0
    quote = ""
    escape = False
    for ch in text:
        if quote:
            current.append(ch)
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == quote:
                quote = ""
            continue
        if ch in "'\"`":
            quote = ch
            current.append(ch)
            continue
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            if depth == 0:
                break
            depth -= 1
        if ch == "," and depth == 0:
            parts.append("".join(current).strip())
            current = []
            continue
        current.append(ch)
    tail = "".join(current).strip()
    if tail:
        parts.append(tail)
    return parts


def _simple_handler(text: str) -> tuple[str, str]:
    """Return (handler, middleware) from the arguments after the Express path."""
    args = _split_args(text)
    if not args:
        return "", ""
    raw_handler = args[-1].strip()
    if raw_handler.endswith(";"):
        raw_handler = raw_handler.rstrip(";").strip()
    handler = raw_handler if len(raw_handler) <= 80 else raw_handler[:77] + "..."
    middleware = [
        item.strip()
        for item in args[:-1]
        if _IDENTIFIER.match(item.strip()) and len(item.strip()) <= 60
    ]
    return handler, ", ".join(middleware)


def _extract_fastapi(
    rel: str, lines: list[str], routes: list[dict[str, Any]], leads: list[dict[str, Any]]
) -> None:
    prefixes: dict[str, str] = {}
    for line in lines:
        match = _PY_ROUTER_PREFIX.search(line)
        if match:
            prefixes.setdefault(match.group("name"), match.group("prefix"))
    for pattern in (_PY_INCLUDE_ROUTER,):
        for line in lines:
            match = pattern.search(line)
            if match:
                name = match.group("name")
                prefixes[name] = _join_path(prefixes.get(name, ""), match.group("prefix")) or "/"
    for index, line in enumerate(lines):
        stripped = line.strip()
        if stripped.startswith("#"):
            continue
        route_match = _PY_ROUTE.match(line)
        if route_match:
            method = route_match.group("method").upper()
            owner = route_match.group("owner")
            path = _join_path(prefixes.get(owner, ""), route_match.group("path"))
            if path:
                handler = ""
                for follow in lines[index + 1 : index + 7]:
                    def_match = _PY_DEF.match(follow)
                    if def_match:
                        handler = def_match.group("name")
                        break
                    if follow.strip() and not follow.lstrip().startswith("@"):
                        break
                middleware = ""
                deps = _PY_DEPENDENCIES.search(route_match.group("rest") or "")
                if deps:
                    names = [
                        name
                        for name in re.findall(r"[A-Za-z_][\w.]*", deps.group(1))
                        if name not in ("Depends", "Security")
                    ]
                    middleware = ", ".join(dict.fromkeys(names))
                routes.append(
                    {
                        "method": method,
                        "path": path,
                        "file": rel,
                        "line": index + 1,
                        "handler": handler,
                        "middleware": middleware,
                        "framework": "fastapi",
                    }
                )
        for name, pattern in _RISKY_PYTHON:
            if pattern.search(line):
                leads.append(_lead(rel, index + 1, name, line))
                break


def _extract_express(
    rel: str, lines: list[str], routes: list[dict[str, Any]], leads: list[dict[str, Any]]
) -> None:
    routers: set[str] = set()
    for line in lines:
        match = _EXPRESS_ROUTER.search(line)
        if match:
            routers.add(match.group("name"))
    prefixes: dict[str, str] = {}
    for line in lines:
        match = _EXPRESS_USE.search(line)
        if match and match.group("name") in routers:
            prefixes[match.group("name")] = match.group("prefix")
    for index, line in enumerate(lines):
        stripped = line.strip()
        if stripped.startswith("//"):
            continue
        route_match = _EXPRESS_ROUTE.search(line)
        if route_match:
            method = route_match.group("method").upper()
            owner = route_match.group("owner")
            raw_path = re.sub(r":([A-Za-z_]\w*)", r"{\1}", route_match.group("path"))
            prefix = prefixes.get(owner, "")
            path = _join_path(prefix, raw_path)
            handler, middleware = _simple_handler(route_match.group("rest"))
            if path:
                routes.append(
                    {
                        "method": method,
                        "path": path,
                        "file": rel,
                        "line": index + 1,
                        "handler": handler,
                        "middleware": middleware,
                        "framework": "express",
                    }
                )
        for name, pattern in _RISKY_JS:
            if pattern.search(line):
                leads.append(_lead(rel, index + 1, name, line))
                break


def _lead(rel: str, line_no: int, pattern_name: str, line: str) -> dict[str, Any]:
    return {
        "tool": "source-pattern",
        "pattern": pattern_name,
        "file": rel,
        "line": line_no,
        "snippet": _trim_snippet(line),
        "label": LEAD_LABEL,
    }


def _route_segments(parts: tuple[str, ...]) -> list[str]:
    segments: list[str] = []
    for part in parts:
        if part.startswith("(") and part.endswith(")"):
            continue
        if part.startswith("@"):
            continue
        segments.append(part)
    return segments


def _next_pages_routes(rel: str, lines: list[str]) -> list[dict[str, Any]] | None:
    parts = rel.split("/")
    api_at = -1
    for index in range(len(parts) - 2):
        if parts[index] == "pages" and parts[index + 1] == "api":
            api_at = index + 2
            break
    if api_at < 0:
        return None
    file_name = parts[-1]
    stem = file_name.rsplit(".", 1)[0]
    folder_parts = tuple(parts[api_at:-1])
    segments = _route_segments(folder_parts)
    if stem != "index":
        segments.append(stem)
    path = "/api" + ("/" + "/".join(segments) if segments else "")
    path = normalize_path(_convert_brackets(path))
    if not path:
        return None
    found_methods: list[tuple[str, int]] = []
    for index, line in enumerate(lines):
        for pattern in _NEXT_PAGES_METHOD:
            for name in pattern.findall(line):
                method = name.upper()
                if method in HTTP_METHODS and all(m != method for m, _ in found_methods):
                    found_methods.append((method, index + 1))
    handler = "default"
    default_line = 1
    for index, line in enumerate(lines):
        match = re.search(r"export\s+default\s+(?:async\s+)?function\s+([A-Za-z_]\w*)", line)
        if match:
            handler = match.group(1)
            default_line = index + 1
            break
    if not found_methods:
        found_methods = [("GET", default_line)]
    return [
        {
            "method": method,
            "path": path,
            "file": rel,
            "line": line_no,
            "handler": handler,
            "middleware": "",
            "framework": "nextjs",
        }
        for method, line_no in found_methods
    ]


def _next_app_routes(rel: str, lines: list[str]) -> list[dict[str, Any]] | None:
    parts = rel.split("/")
    file_name = parts[-1]
    stem = file_name.rsplit(".", 1)[0]
    if stem != "route" or len(parts) < 2:
        return None
    app_at = -1
    for index in range(len(parts) - 1):
        if parts[index] == "app":
            app_at = index
    if app_at < 0:
        return None
    segments = _route_segments(tuple(parts[app_at + 1 : -1]))
    path = normalize_path("/" + "/".join(segments)) if segments else "/"
    if not path:
        return None
    routes: list[dict[str, Any]] = []
    seen: set[str] = set()
    for index, line in enumerate(lines):
        for pattern in (_NEXT_EXPORT_FN, _NEXT_EXPORT_CONST):
            for method in pattern.findall(line):
                if method in seen:
                    continue
                seen.add(method)
                routes.append(
                    {
                        "method": method,
                        "path": _convert_brackets(path),
                        "file": rel,
                        "line": index + 1,
                        "handler": method,
                        "middleware": "",
                        "framework": "nextjs",
                    }
                )
    return routes


def _file_routes_and_leads(
    rel: str,
    lines: list[str],
    routes: list[dict[str, Any]],
    leads: list[dict[str, Any]],
    truncated: list[str],
) -> None:
    name = rel.rsplit("/", 1)[-1]
    suffix = "." + name.rsplit(".", 1)[-1] if "." in name else ""
    if suffix == ".py":
        _extract_fastapi(rel, lines, routes, leads)
    elif suffix in NEXT_ROUTE_FILES:
        next_routes = _next_pages_routes(rel, lines)
        if next_routes is None:
            next_routes = _next_app_routes(rel, lines)
        if next_routes:
            for route in next_routes:
                _append_route(routes, route, truncated)
        _extract_express(rel, lines, routes, leads)


def _append_route(
    routes: list[dict[str, Any]], route: dict[str, Any], truncated: list[str]
) -> bool:
    if len(routes) >= MAX_SOURCE_ROUTES:
        if "route_limit" not in truncated:
            truncated.append("route_limit")
        return False
    key = (route.get("method"), route.get("path"), route.get("file"), route.get("line"))
    if any(
        (item.get("method"), item.get("path"), item.get("file"), item.get("line")) == key
        for item in routes
    ):
        return False
    routes.append(route)
    return True


def scan_source_tree(root: Path, source_path: str) -> dict[str, Any]:
    """Scan one explicit local source path under root without running any code."""
    base = Path(root).resolve()
    start = resolve_project_file(base, source_path, kind="source path", allow_dirs=True)
    rel_start = _rel_posix(base, start)
    files = walk_project_files(base, start)
    candidates = [path for path in files if path.suffix.lower() in SOURCE_EXTENSIONS]
    routes: list[dict[str, Any]] = []
    leads: list[dict[str, Any]] = []
    truncated: list[str] = []
    scanned = 0
    total_bytes = 0
    for path in candidates:
        if scanned >= MAX_SOURCE_FILES:
            if "file_limit" not in truncated:
                truncated.append("file_limit")
            break
        try:
            size = path.stat().st_size
        except OSError:
            continue
        if size > MAX_SOURCE_FILE_BYTES:
            if "file_size_limit" not in truncated:
                truncated.append("file_size_limit")
            continue
        if total_bytes + size > MAX_SOURCE_TOTAL_BYTES:
            if "total_size_limit" not in truncated:
                truncated.append("total_size_limit")
            break
        try:
            data = path.read_bytes()
        except OSError:
            continue
        if b"\x00" in data[:4096]:
            continue
        total_bytes += size
        scanned += 1
        text = data.decode("utf-8", errors="replace")
        text = text.replace("\r\n", "\n").replace("\r", "\n")
        lines = text.split("\n")
        rel = _rel_posix(base, path)
        before_routes = len(routes)
        file_routes: list[dict[str, Any]] = []
        file_leads: list[dict[str, Any]] = []
        file_truncated: list[str] = []
        _file_routes_and_leads(rel, lines, file_routes, file_leads, file_truncated)
        for route in file_routes:
            _append_route(routes, route, truncated)
        if (
            len(routes) == before_routes
            and "route_limit" in file_truncated
            and "route_limit" not in truncated
        ):
            truncated.append("route_limit")
        for lead in file_leads:
            if len(leads) >= MAX_SOURCE_LEADS:
                if "lead_limit" not in truncated:
                    truncated.append("lead_limit")
                break
            leads.append(lead)
        if "lead_limit" in file_truncated and "lead_limit" not in truncated:
            truncated.append("lead_limit")
    routes.sort(key=lambda item: (str(item.get("file", "")), int(item.get("line", 0))))
    leads.sort(key=lambda item: (str(item.get("file", "")), int(item.get("line", 0))))
    return {
        "source": rel_start,
        "files_scanned": scanned,
        "routes": routes,
        "leads": leads,
        "truncated": truncated,
    }


def format_source_result(result: dict[str, Any], *, max_lines: int = 120) -> str:
    """Bounded plain-text output. Route lines are hints; risky-call hits are leads only."""
    raw_routes = result.get("routes")
    raw_leads = result.get("leads")
    raw_truncated = result.get("truncated")
    routes: list[dict[str, Any]] = (
        [item for item in raw_routes if isinstance(item, dict)]
        if isinstance(raw_routes, list)
        else []
    )
    leads: list[dict[str, Any]] = (
        [item for item in raw_leads if isinstance(item, dict)]
        if isinstance(raw_leads, list)
        else []
    )
    truncated: list[Any] = raw_truncated if isinstance(raw_truncated, list) else []
    lines = [
        (
            f"Source route scan of {result.get('source', '.')}: {len(routes)} source-derived "
            f"route(s) in {result.get('files_scanned', 0)} file(s), {len(leads)} risky-call "
            "lead(s). Leads only, not proof or findings."
        ),
    ]
    if "added" in result:
        lines.append(
            f"Added {result.get('added', 0)} route(s) to the surface ledger as source-derived; "
            f"{result.get('untested', 0)} endpoint(s) still untested. "
            "Read-only routes feed the live test plan; write routes stay skipped until approved."
        )
    for route in routes[:max_lines]:
        line = (
            f"- {route.get('method')} {route.get('path')}  {route.get('file')}:{route.get('line')}  "
            f"handler={route.get('handler') or '?'} framework={route.get('framework') or '?'}"
        )
        if route.get("middleware"):
            line += f" middleware={route['middleware']}"
        lines.append(line)
    if len(routes) > max_lines:
        lines.append(f"- ... and {len(routes) - max_lines} more route(s)")
    lines.append(f"Risky-call leads ({LEAD_LABEL}; where to look, never findings):")
    for lead in leads[:max_lines]:
        lines.append(
            f"- [{LEAD_LABEL}] {lead.get('file')}:{lead.get('line')} "
            f"{lead.get('pattern')}: {lead.get('snippet')}"
        )
    if len(leads) > max_lines:
        lines.append(f"- ... and {len(leads) - max_lines} more lead(s)")
    if not leads:
        lines.append("- none in the scanned files")
    if truncated:
        lines.append("Truncated: " + ", ".join(str(item) for item in truncated))
    return "\n".join(lines)


def route_is_template(path: str) -> bool:
    """Expose template detection for callers converting source routes."""
    return is_template(path)


def require_source_path(source_path: Any) -> str:
    if not isinstance(source_path, str) or not source_path.strip():
        raise HarnessError("source path is required, for example 'src'.")
    return source_path.strip()
