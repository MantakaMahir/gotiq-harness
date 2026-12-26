"""Named users: scope validation, TOTP codes, login recipes and private sessions.

Secrets come from environment variables named in the scope file. The case file
stores only env var names and never a password, TOTP secret or raw cookie. The
login recipe runs through the normal HTTP path so scope, budget, pacing,
approval, redaction and traffic logging all still apply.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import os
import re
import struct
import time
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from gotiq.errors import HarnessError
from gotiq.gates import is_approved
from gotiq.redact import is_login_secret_name
from gotiq.store import now_iso

RESERVED_IDENTITIES = frozenset({"operator", "none", "custom"})
IDENTITY_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{0,31}$")
ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
FIELD_NAME_RE = re.compile(r"^[A-Za-z0-9_.\[\]-]{1,64}$")
MAX_IDENTITIES = 12
MAX_LOGIN_FIELDS = 20
MAX_SUCCESS_VALUE = 200
SESSION_JAR_PREFIX = "user-"
SESSIONS_FILE = "sessions.json"
LOGIN_FORMATS = ("form", "json")
SUCCESS_KEYS = ("status", "url_contains", "location_contains", "body_contains", "selector")
IDENTITY_KEYS = {
    "name",
    "role",
    "notes",
    "login_url",
    "login_page",
    "login_format",
    "fields",
    "hidden_fields",
    "totp_secret_env",
    "totp_field",
    "success",
    "relogin_hint",
    "logout_url",
}
_SECRET_TOP_KEYS = ("password", "passwd", "secret", "totp_secret", "token", "cookie")
_HTML_INPUT_RE = re.compile(r"<input\b[^>]*>", re.IGNORECASE)
_HTML_ATTR_RE = re.compile(
    r"""(?P<name>[A-Za-z_:][-A-Za-z0-9_:.]*)\s*=\s*"""
    r"""(?:"(?P<dq>[^"]*)"|'(?P<sq>[^']*)'|(?P<bare>[^\s"'=<>`]+))"""
)


@dataclass
class LoginResult:
    """Outcome of one login recipe. Never holds a password, TOTP secret or cookie."""

    ok: bool
    user: str
    step: str = ""
    detail: str = ""
    request_ids: list[str] = field(default_factory=list)

    def text(self) -> str:
        if self.ok:
            used = ", ".join(self.request_ids) if self.request_ids else "none"
            return (
                f"Login ok for {self.user}. Session saved and cookies recorded. "
                f"Requests: {used}. Identity: {self.user}."
            )
        return (
            f"Login failed for {self.user}: step {self.step or 'outside'} failed "
            f"({self.detail or 'unknown reason'}). No secret values were read or shown. "
            "Next: fix the recipe or environment and ask the operator; never ask a model "
            "to read the password or TOTP secret."
        )


# ---- scope identities --------------------------------------------------------


def case_identities(case: dict[str, Any]) -> list[dict[str, Any]]:
    scope = case.get("scope")
    raw = scope.get("identities") if isinstance(scope, dict) else None
    return [item for item in raw if isinstance(item, dict)] if isinstance(raw, list) else []


def identity_names(case: dict[str, Any]) -> list[str]:
    return [str(item.get("name")) for item in case_identities(case) if item.get("name")]


def find_identity(case: dict[str, Any], name: Any) -> dict[str, Any] | None:
    if not isinstance(name, str) or not name:
        return None
    for item in case_identities(case):
        if item.get("name") == name:
            return item
    return None


def identity_choices(case: dict[str, Any]) -> list[str]:
    return ["operator", "none", "custom", *identity_names(case)]


def identity_not_found_message(case: dict[str, Any]) -> str:
    return f"identity must be one of: {', '.join(identity_choices(case))}"


def resolve_identity_url(case: dict[str, Any], ident: dict[str, Any], key: str) -> str:
    """Return the absolute login or logout URL for one identity."""
    raw = ident.get(key)
    if not isinstance(raw, str) or not raw.strip():
        return ""
    text = raw.strip()
    if text.startswith("/"):
        from gotiq.scope import scope_targets

        targets = scope_targets(case)
        if targets:
            return targets[0].origin + text
        return text
    return text


def _valid_url_or_path(value: Any) -> bool:
    if not isinstance(value, str) or not value.strip():
        return False
    text = value.strip()
    if len(text) > 2048 or any(ch.isspace() or ord(ch) < 0x20 for ch in text):
        return False
    if text.startswith("/"):
        return not text.startswith("//")
    from gotiq.scope import parse_http_url

    return parse_http_url(text) is not None


def _validate_success(raw: Any, label: str) -> None:
    if not isinstance(raw, dict) or not raw:
        raise HarnessError(
            f"{label}.success must be an object with at least one of: " + ", ".join(SUCCESS_KEYS)
        )
    unknown = set(raw) - set(SUCCESS_KEYS)
    if unknown:
        raise HarnessError(
            f"{label}.success has unknown field(s): {', '.join(sorted(str(k) for k in unknown))}. "
            "Use: " + ", ".join(SUCCESS_KEYS)
        )
    status = raw.get("status")
    if status is not None:
        values = status if isinstance(status, list) else [status]
        if not values or any(
            isinstance(item, bool) or not isinstance(item, int) or not 100 <= item <= 599
            for item in values
        ):
            raise HarnessError(
                f"{label}.success.status must be an HTTP status code or a short list."
            )
    for key in ("url_contains", "location_contains", "body_contains", "selector"):
        if key in raw and raw[key] is not None:
            text = raw[key]
            if not isinstance(text, str) or not text.strip() or len(text) > MAX_SUCCESS_VALUE:
                raise HarnessError(
                    f"{label}.success.{key} must be text up to {MAX_SUCCESS_VALUE} characters."
                )


def _validate_field(raw: Any, label: str, has_totp_env: bool) -> None:
    if not isinstance(raw, dict):
        raise HarnessError(f"{label} fields must be objects with name and value, env or totp.")
    unknown = set(raw) - {"name", "value", "env", "totp"}
    if unknown:
        raise HarnessError(
            f"{label} field has unknown key(s): {', '.join(sorted(str(k) for k in unknown))}. "
            "Use name plus one of value, env or totp."
        )
    name = raw.get("name")
    if not isinstance(name, str) or not FIELD_NAME_RE.fullmatch(name):
        raise HarnessError(f"{label} field name is missing or invalid.")
    modes = [key for key in ("value", "env", "totp") if key in raw]
    if len(modes) != 1:
        raise HarnessError(f"{label} field {name!r} needs exactly one of value, env or totp.")
    mode = modes[0]
    if mode == "value":
        value = raw.get("value")
        if not isinstance(value, str) or len(value) > 256:
            raise HarnessError(f"{label} field {name!r} value must be text up to 256 characters.")
        if is_login_secret_name(name):
            raise HarnessError(
                f"{label} field {name!r} looks like a secret. Store only the environment "
                "variable name with env, never the secret value in the case."
            )
    elif mode == "env":
        env = raw.get("env")
        if not isinstance(env, str) or not ENV_NAME_RE.fullmatch(env):
            raise HarnessError(
                f"{label} field {name!r} env must be an environment variable name such as "
                "ALICE_PASSWORD."
            )
    else:
        if raw.get("totp") is not True:
            raise HarnessError(f"{label} field {name!r} totp must be true.")
        if not has_totp_env:
            raise HarnessError(f"{label} field {name!r} uses totp but totp_secret_env is not set.")


def validate_identities(raw: Any) -> None:
    """Validate scope.identities. Refuses plaintext secrets and ambiguous recipes."""
    if raw is None:
        return
    if not isinstance(raw, list):
        raise HarnessError("scope.identities must be a list of named user objects.")
    if len(raw) > MAX_IDENTITIES:
        raise HarnessError(f"scope.identities supports at most {MAX_IDENTITIES} named users.")
    seen: set[str] = set()
    for index, item in enumerate(raw):
        label = f"scope.identities[{index}]"
        if not isinstance(item, dict):
            raise HarnessError(f"{label} must be an object.")
        unknown = set(item) - IDENTITY_KEYS
        if unknown:
            raise HarnessError(
                f"{label} has unknown field(s): {', '.join(sorted(str(k) for k in unknown))}. "
                "Allowed: " + ", ".join(sorted(IDENTITY_KEYS))
            )
        for key in item:
            low = str(key).lower()
            if any(
                part == low or (part in low and not low.endswith("_env"))
                for part in _SECRET_TOP_KEYS
            ):
                raise HarnessError(
                    f"{label} field {key!r} cannot store a secret. Use env names such as "
                    "password_env or totp_secret_env."
                )
        name = item.get("name")
        if not isinstance(name, str) or not IDENTITY_NAME_RE.fullmatch(name):
            raise HarnessError(
                f"{label}.name must be 1-32 letters, digits, dash or underscore and start "
                "with a letter."
            )
        if name.lower() in RESERVED_IDENTITIES:
            raise HarnessError(
                f"{label}.name {name!r} is reserved; use operator, none or custom only for "
                "the built-in identities."
            )
        if name in seen:
            raise HarnessError(f"duplicate named user {name!r} in scope.identities.")
        seen.add(name)
        label = f"scope.identities[{name!r}]"
        for key in ("role", "notes", "relogin_hint"):
            if key in item and item[key] is not None:
                value = item[key]
                limit = 1000 if key == "notes" else 300
                if not isinstance(value, str) or len(value) > limit:
                    raise HarnessError(f"{label}.{key} must be text up to {limit} characters.")
        login_url = item.get("login_url", item.get("login_page"))
        if not _valid_url_or_path(login_url):
            raise HarnessError(
                f"{label}.login_url is required and must be an http(s) URL or a path starting "
                "with '/'."
            )
        if "login_format" in item and item["login_format"] not in LOGIN_FORMATS:
            raise HarnessError(f"{label}.login_format must be form or json.")
        if "hidden_fields" in item and not isinstance(item["hidden_fields"], bool):
            raise HarnessError(f"{label}.hidden_fields must be true or false.")
        totp_env = item.get("totp_secret_env")
        if totp_env is not None and (
            not isinstance(totp_env, str) or not ENV_NAME_RE.fullmatch(totp_env)
        ):
            raise HarnessError(
                f"{label}.totp_secret_env must be an environment variable name, not a secret value."
            )
        totp_field = item.get("totp_field", "totp")
        if not isinstance(totp_field, str) or not FIELD_NAME_RE.fullmatch(totp_field):
            raise HarnessError(f"{label}.totp_field must be a field name.")
        fields = item.get("fields")
        if not isinstance(fields, list) or not 1 <= len(fields) <= MAX_LOGIN_FIELDS:
            raise HarnessError(
                f"{label}.fields must be a list of 1 to {MAX_LOGIN_FIELDS} login fields."
            )
        names: set[str] = set()
        for field_item in fields:
            _validate_field(field_item, label, bool(totp_env))
            field_name = str(field_item.get("name"))
            if field_name in names:
                raise HarnessError(f"{label} has duplicate login field {field_name!r}.")
            names.add(field_name)
        _validate_success(item.get("success"), label)
        if (
            "logout_url" in item
            and item["logout_url"] not in (None, "")
            and not _valid_url_or_path(item["logout_url"])
        ):
            raise HarnessError(f"{label}.logout_url must be an http(s) URL or a path.")


# ---- TOTP (RFC 6238) ---------------------------------------------------------


def totp_code(secret: str, *, at: float | None = None, digits: int = 6, period: int = 30) -> str:
    """Generate an RFC 6238 TOTP code from a base32 secret using stdlib only."""
    if not isinstance(secret, str):
        raise ValueError("TOTP secret must be base32 text")
    normalized = re.sub(r"\s+", "", secret).upper().rstrip("=")
    if not normalized or not re.fullmatch(r"[A-Z2-7]+", normalized):
        raise ValueError("TOTP secret must be base32 text")
    padded = normalized + "=" * ((8 - len(normalized) % 8) % 8)
    try:
        raw_secret = base64.b32decode(padded, casefold=True)
    except (binascii.Error, ValueError):
        raise ValueError("TOTP secret must be base32 text") from None
    if not raw_secret:
        raise ValueError("TOTP secret must not be empty")
    moment = time.time() if at is None else float(at)
    counter = int(moment // period)
    digest = hmac.new(raw_secret, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = (struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % (10**digits)
    return f"{value:0{digits}d}"


# ---- private sessions --------------------------------------------------------


def session_jar_name(user: str) -> str:
    return f"{SESSION_JAR_PREFIX}{user}"


def sessions_path(harness: Any) -> Path:
    return harness.store.evidence_path().parent / SESSIONS_FILE


def load_sessions(harness: Any) -> dict[str, Any]:
    path = sessions_path(harness)
    if not path.is_file():
        return {"version": 1, "cases": {}}
    harness.store.assert_state_path(path)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"version": 1, "cases": {}}
    if not isinstance(data, dict) or not isinstance(data.get("cases"), dict):
        return {"version": 1, "cases": {}}
    return data


def save_sessions(harness: Any, data: dict[str, Any]) -> None:
    path = sessions_path(harness)
    harness.store.assert_state_path(path)
    harness.store._atomic_write(path, json.dumps(data, indent=1, ensure_ascii=False) + "\n")


def _case_session_records(harness: Any, case_id: str) -> dict[str, Any]:
    data = load_sessions(harness)
    cases = data.get("cases")
    case_data = cases.get(case_id) if isinstance(cases, dict) else None
    return case_data if isinstance(case_data, dict) else {}


def _record_session(harness: Any, case_id: str, user: str, info: dict[str, Any]) -> None:
    with harness.store.edit_lock():
        data = load_sessions(harness)
        cases = data.setdefault("cases", {})
        case_data = cases.setdefault(case_id, {})
        record = case_data.get(user) if isinstance(case_data.get(user), dict) else {}
        record.update(info)
        record["logged_in_at"] = now_iso()
        case_data[user] = record
        save_sessions(harness, data)


def _forget_session(harness: Any, case_id: str, user: str) -> None:
    with harness.store.edit_lock():
        data = load_sessions(harness)
        cases = data.get("cases")
        if isinstance(cases, dict) and isinstance(cases.get(case_id), dict):
            cases[case_id].pop(user, None)
            save_sessions(harness, data)
        from gotiq.tools import _load_cookie_data, _save_cookie_data

        cookies = _load_cookie_data(harness)
        cookie_cases = cookies.get("cases")
        if isinstance(cookie_cases, dict) and isinstance(cookie_cases.get(case_id), dict):
            cookie_cases[case_id].pop(session_jar_name(user), None)
            _save_cookie_data(harness, cookies)


def session_ready(harness: Any, case: dict[str, Any], user: str) -> bool:
    case_id = str(case.get("id", ""))
    record = _case_session_records(harness, case_id).get(user)
    if not isinstance(record, dict) or not record.get("logged_in_at"):
        return False
    from gotiq.tools import _case_cookies, _load_cookie_data

    cookies = _case_cookies(_load_cookie_data(harness), case_id, session_jar_name(user))
    return bool(cookies)


def session_summary(harness: Any, case: dict[str, Any]) -> dict[str, Any]:
    """Configured named users and whether a saved session exists. No secrets."""
    case_id = str(case.get("id", ""))
    records = _case_session_records(harness, case_id)
    users: list[dict[str, Any]] = []
    for ident in case_identities(case):
        name = str(ident.get("name", ""))
        raw_record = records.get(name)
        record: dict[str, Any] = raw_record if isinstance(raw_record, dict) else {}
        users.append(
            {
                "name": name,
                "role": str(ident.get("role") or ""),
                "has_session": session_ready(harness, case, name),
                "logged_in_at": str(record.get("logged_in_at") or ""),
            }
        )
    return {"count": len(users), "users": users}


# ---- login recipe ------------------------------------------------------------


def _hidden_inputs(html: str) -> dict[str, str]:
    found: dict[str, str] = {}
    for tag in _HTML_INPUT_RE.findall(html or ""):
        attrs = list(_HTML_ATTR_RE.finditer(tag))
        values: dict[str, str] = {}
        for match in attrs:
            value = None
            for group in ("dq", "sq", "bare"):
                if match.group(group) is not None:
                    value = match.group(group)
                    break
            if value is not None:
                values[match.group("name").lower()] = value
        if values.get("type", "").lower() != "hidden":
            continue
        name = values.get("name", "")
        if name and name not in found:
            found[name] = values.get("value", "")
    return found


def _header_value(headers: Any, name: str) -> str:
    if not isinstance(headers, dict):
        return ""
    wanted = name.lower()
    for key, value in headers.items():
        if str(key).lower() == wanted:
            return str(value)
    return ""


def _selector_present(body: str, selector: str) -> bool:
    text = selector.strip()
    if not text:
        return True
    escaped = re.escape(text[1:] if text[:1] in ".#" else text)
    if text.startswith("#"):
        return bool(re.search(rf"""\bid\s*=\s*["']?{escaped}(?:["'\s/>]|$)""", body, re.I))
    if text.startswith("."):
        classes = re.findall(r"""\bclass\s*=\s*["']([^"']*)["']""", body, re.I)
        return any(text[1:] in item.split() for item in classes)
    if "<" + text.lower() in body.lower():
        return True
    return bool(re.search(rf"""(?:\bid|\bname)\s*=\s*["']?{escaped}(?:["'\s/>]|$)""", body, re.I))


def success_check_matches(ident: dict[str, Any], outcome: Any) -> bool:
    success = ident.get("success")
    if not isinstance(success, dict):
        return False
    status = outcome.status
    wanted = success.get("status")
    if wanted is not None:
        allowed = wanted if isinstance(wanted, list) else [wanted]
        if status not in allowed:
            return False
    location = _header_value(outcome.headers, "location")
    target = str(getattr(outcome, "text", "") or "")
    body = outcome.body if isinstance(outcome.body, str) else ""
    if success.get("location_contains") and str(success["location_contains"]) not in location:
        return False
    if success.get("url_contains"):
        needle = str(success["url_contains"])
        if needle not in location and needle not in target and needle not in body:
            return False
    if success.get("body_contains") and str(success["body_contains"]) not in body:
        return False
    return not (success.get("selector") and not _selector_present(body, str(success["selector"])))


def _path_word_match(path: str, words: tuple[str, ...]) -> bool:
    low = path.lower()
    return any(re.search(rf"(?:^|/){re.escape(word)}(?:/|$)", low) for word in words)


def is_login_or_logout_url(case: dict[str, Any], ident: dict[str, Any], url: str) -> bool:
    path = urllib.parse.urlsplit(url).path or "/"
    login_path = (
        urllib.parse.urlsplit(
            resolve_identity_url(case, ident, "login_url")
            or resolve_identity_url(case, ident, "login_page")
        ).path
        or "/"
    )
    logout_path = urllib.parse.urlsplit(resolve_identity_url(case, ident, "logout_url")).path or ""
    if path == login_path or (logout_path and path == logout_path):
        return True
    return _path_word_match(
        path, ("login", "signin", "sign-in", "signin", "logout", "signout", "sign-out")
    )


def _session_config_problem(case: dict[str, Any], ident: dict[str, Any]) -> tuple[str, str]:
    """Return (step, detail) for a missing or invalid secret setting, or ('', '')."""
    for field_item in ident.get("fields", []):
        if not isinstance(field_item, dict):
            continue
        name = str(field_item.get("name") or "")
        if "value" in field_item and is_login_secret_name(name):
            return (
                "password",
                f"field {name!r} stores a literal secret in the case; replace value with env",
            )
        if "env" in field_item:
            env = str(field_item.get("env") or "")
            if not os.environ.get(env):
                step = "code" if _is_otp_field(name) else "password"
                return step, f"missing environment variable {env}"
        if field_item.get("totp") is True:
            env = str(ident.get("totp_secret_env") or "")
            if not env or not os.environ.get(env):
                return "code", f"missing environment variable {env or 'totp_secret_env'}"
            try:
                totp_code(os.environ[env])
            except ValueError as exc:
                return "code", f"invalid value in {env}: {exc}"
    has_totp_field = any(
        isinstance(item, dict) and item.get("totp") is True for item in ident.get("fields", [])
    )
    if ident.get("totp_secret_env") and not has_totp_field:
        env = str(ident.get("totp_secret_env"))
        if not os.environ.get(env):
            return "code", f"missing environment variable {env}"
        try:
            totp_code(os.environ[env])
        except ValueError as exc:
            return "code", f"invalid value in {env}: {exc}"
    return "", ""


def _build_login_body(
    ident: dict[str, Any], hidden: dict[str, str]
) -> tuple[list[tuple[str, str]], list[str], list[str], bool]:
    """Return (pairs, field names, scrub values, used_totp) or raise ValueError."""
    pairs: list[tuple[str, str]] = []
    names: list[str] = []
    scrub: list[str] = []
    configured: set[str] = set()
    for item in ident.get("fields", []):
        if isinstance(item, dict):
            configured.add(str(item.get("name") or ""))
    for name, value in hidden.items():
        if name not in configured:
            pairs.append((name, value))
            names.append(name)
            if value:
                scrub.append(value)
    used_totp = False
    for item in ident.get("fields", []):
        name = str(item.get("name") or "")
        value = ""
        if "value" in item:
            value = str(item.get("value") or "")
        elif "env" in item:
            env = str(item.get("env") or "")
            raw = os.environ.get(env)
            if not raw:
                step = "code" if _is_otp_field(name) else "password"
                raise _RecipeError(step, f"missing environment variable {env}")
            value = raw
            scrub.append(value)
        elif item.get("totp") is True:
            env = str(ident.get("totp_secret_env") or "")
            raw = os.environ.get(env)
            if not raw:
                raise _RecipeError("code", f"missing environment variable {env}")
            try:
                value = totp_code(raw)
            except ValueError as exc:
                raise _RecipeError("code", f"invalid value in {env}: {exc}") from None
            used_totp = True
            scrub.append(value)
        pairs.append((name, value))
        names.append(name)
    has_totp_field = any(
        isinstance(item, dict) and item.get("totp") is True for item in ident.get("fields", [])
    )
    totp_env = ident.get("totp_secret_env")
    if totp_env and not has_totp_field:
        env = str(totp_env)
        raw = os.environ.get(env)
        if not raw:
            raise _RecipeError("code", f"missing environment variable {env}")
        try:
            value = totp_code(raw)
        except ValueError as exc:
            raise _RecipeError("code", f"invalid value in {env}: {exc}") from None
        used_totp = True
        scrub.append(value)
        name = str(ident.get("totp_field") or "totp")
        pairs.append((name, value))
        names.append(name)
    return pairs, names, scrub, used_totp


class _RecipeError(Exception):
    def __init__(self, step: str, detail: str) -> None:
        super().__init__(detail)
        self.step = step
        self.detail = detail


def _is_otp_field(name: str) -> bool:
    low = name.lower()
    return low in ("otp", "totp", "code", "mfa", "2fa", "token")


def login_user(
    harness: Any,
    user: Any,
    *,
    pacer: Any = None,
    proxy: str = "",
    tls_cert: str = "",
) -> LoginResult:
    """Run one user's login recipe through the normal HTTP safety path."""
    if not isinstance(user, str) or not user.strip():
        raise HarnessError("user is required.")
    name = user.strip()
    case = harness.case()
    ident = find_identity(case, name)
    if ident is None:
        raise HarnessError(
            f"unknown named user {name!r}. Configure it in scope.identities and add an "
            "http-write approval for login if the server starts the session on POST. "
            f"Configured: {', '.join(identity_names(case)) or 'none'}."
        )
    problem_step, problem_detail = _session_config_problem(case, ident)
    if problem_step:
        return LoginResult(False, name, problem_step, problem_detail)
    if case.get("status") == "closed":
        return LoginResult(False, name, "outside", "this case is closed")
    if not is_approved(case, "http-write"):
        return LoginResult(
            False,
            name,
            "outside",
            "login POST is state-changing and needs a recorded http-write approval from a person",
        )
    login_url = resolve_identity_url(case, ident, "login_url") or resolve_identity_url(
        case, ident, "login_page"
    )
    from gotiq.tools import _http_exchange

    jar = session_jar_name(name)
    fmt = str(ident.get("login_format") or "form")
    request_ids: list[str] = []
    hidden: dict[str, str] = {}
    try:
        page = _http_exchange(
            harness,
            method="GET",
            url=login_url,
            identity=name,
            cookie_jar=jar,
            skip_session=True,
            pacer=pacer,
            proxy=proxy,
            tls_cert=tls_cert,
        )
    except HarnessError as exc:
        return LoginResult(False, name, "outside", str(exc))
    if page.request_id:
        request_ids.append(page.request_id)
    json_missing_page = fmt == "json" and page.status in (404, 405)
    if page.status is None or page.status >= 500:
        return LoginResult(
            False,
            name,
            "outside",
            "login page did not answer "
            f"(HTTP {page.status if page.status is not None else 'error'})",
        )
    if not json_missing_page and not 200 <= page.status < 300:
        return LoginResult(False, name, "outside", f"login page answered HTTP {page.status}")
    if not json_missing_page and ident.get("hidden_fields", True):
        hidden = _hidden_inputs(page.body)
    try:
        pairs, field_names, scrub, used_totp = _build_login_body(ident, hidden)
    except _RecipeError as exc:
        return LoginResult(False, name, exc.step, exc.detail)
    if fmt == "json":
        payload = {key: value for key, value in pairs}
        body_text = json.dumps(payload)
        content_type = "application/json"
    else:
        body_text = urllib.parse.urlencode(pairs)
        content_type = "application/x-www-form-urlencoded"
    try:
        posted = _http_exchange(
            harness,
            method="POST",
            url=login_url,
            headers={"Content-Type": content_type},
            body=body_text,
            identity=name,
            cookie_jar=jar,
            skip_session=True,
            log_body_summary=field_names,
            extra_scrub_values=scrub,
            pacer=pacer,
            proxy=proxy,
            tls_cert=tls_cert,
        )
    except HarnessError as exc:
        message = str(exc)
        step = "outside"
        if "http-write" in message or "outside recorded scope" in message or "budget" in message:
            step = "outside"
        return LoginResult(False, name, step, message)
    if posted.request_id:
        request_ids.append(posted.request_id)
    if posted.status is None:
        _forget_session(harness, str(case.get("id", "")), name)
        return LoginResult(False, name, "outside", "login POST got no HTTP answer")
    if posted.status >= 500:
        _forget_session(harness, str(case.get("id", "")), name)
        return LoginResult(False, name, "outside", f"login POST answered HTTP {posted.status}")
    if 200 <= posted.status < 400 and success_check_matches(ident, posted):
        _record_session(
            harness,
            str(case.get("id", "")),
            name,
            {
                "login_url": login_url,
                "format": fmt,
                "has_totp": used_totp,
            },
        )
        return LoginResult(True, name, "", "", request_ids)
    _forget_session(harness, str(case.get("id", "")), name)
    step = _failure_step(posted.body, used_totp)
    if posted.status in (401, 403):
        detail = f"server refused the login (HTTP {posted.status})"
    else:
        detail = f"success check did not match (HTTP {posted.status})"
    return LoginResult(False, name, step, detail, request_ids)


def _failure_step(body: Any, used_totp: bool) -> str:
    low = body.lower() if isinstance(body, str) else ""
    if "password" in low or "passwd" in low:
        return "password"
    if any(word in low for word in ("otp", "totp", "mfa", "2fa")) or (
        "code" in low and "error" in low
    ):
        return "code"
    return "code" if used_totp else "password"


def session_died(
    case: dict[str, Any],
    ident: dict[str, Any],
    outcome: Any,
    *,
    method: str,
    url: str,
) -> bool:
    """Whether a named-user answer says the saved session is no longer valid."""
    if is_login_or_logout_url(case, ident, url):
        return False
    if outcome.status in (401, 403):
        return True
    if method.upper() not in ("GET", "HEAD", "OPTIONS"):
        return False
    if str(ident.get("login_format") or "form") == "json":
        return False
    success = ident.get("success")
    if not isinstance(success, dict):
        return False
    marker = success.get("body_contains")
    selector = success.get("selector")
    if not marker and not selector:
        return False
    content_type = _header_value(outcome.headers, "content-type").lower()
    body = outcome.body if isinstance(outcome.body, str) else ""
    if outcome.status is None or not 200 <= outcome.status < 400:
        return False
    if "html" not in content_type and not body.lstrip().startswith("<"):
        return False
    return bool(
        (marker and str(marker) not in body)
        or (selector and not _selector_present(body, str(selector)))
    )


def login_failure_hint(harness: Any, user: str) -> str:
    try:
        ident = find_identity(harness.case(), user)
    except HarnessError:
        ident = None
    if isinstance(ident, dict) and ident.get("relogin_hint"):
        return str(ident["relogin_hint"])
    return ""
