"""Shared redaction for secret headers, body echoes and saved tool arguments.

One list of secret header names is used by the HTTP log, the traffic
comparison tool, the callback listener and the run transcript. Values from
configured headers are scrubbed in every form a target might echo: raw, after
the auth scheme, URL-encoded, HTML-escaped, JSON-escaped or base64-encoded.
Passwords of named users go through `login_secrets`, which also covers short
values.
"""

from __future__ import annotations

import base64
import copy
import functools
import hashlib
import hmac
import html
import json
import os
import re
import urllib.parse
from dataclasses import dataclass, field
from html.entities import codepoint2name
from typing import Any

from kaiken.secretscan import mask_secret_matches

SECRET_HEADER_NAMES = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "api-key",
        "x-auth-token",
        "x-access-token",
        "private-token",
        "x-session-token",
        "x-csrf-token",
        "x-xsrf-token",
        "x-goog-api-key",
        "x-amz-security-token",
        "x-amz-credential",
        "x-amz-signature",
    }
)

SECRET_FIELD_WORDS = (
    "password",
    "passwords",
    "passwd",
    "pwd",
    "secret",
    "secrets",
    "token",
    "tokens",
    "credential",
    "credentials",
    "cookies",
    "api_key",
    "apikey",
    "credential",
    "authorization",
    "cookie",
    "private_key",
    "access_key",
    "secret_key",
    "client_secret",
    "session_token",
    "auth_token",
    "access_token",
    "refresh_token",
    "csrf",
    "csrf_token",
    "xsrf",
    "xsrf_token",
    "totp",
    "otp",
    "id_token",
    "api_token",
)

IDENTITY_FIELD_WORDS = (
    "session",
    "sessions",
    "session_count",
    "session_id",
    "admin",
    "admins",
    "role",
    "roles",
    "user",
    "users",
    "user_id",
    "userid",
    "user_name",
    "username",
    "usernames",
    "email",
    "emails",
    "login",
    "ssn",
    "credit_card",
    "card_number",
    "phone",
    "address",
    "birth",
)

SENSITIVE_FIELD_WORDS = (*SECRET_FIELD_WORDS, *IDENTITY_FIELD_WORDS)

SENSITIVE_TEXT_RE = re.compile(
    r"(?i)\b(password|passwd|secret|token|api[_-]?key|authorization|cookie|session|"
    r"admin|role|email|username|ssn|credit[_-]?card|phone)\b"
)

# Login field names whose value is a secret, compared without case, digits or separators.
_LOGIN_SECRET_PARTS = (
    "password",
    "passwd",
    "passwort",
    "passcode",
    "passphrase",
    "passkey",
    "pwd",
    "pword",
    "pswd",
    "secret",
    "token",
    "otp",
    "credential",
    "apikey",
    "accesskey",
    "privatekey",
    "pincode",
)
_LOGIN_SECRET_WORDS = frozenset(
    {"pass", "passw", "pw", "psw", "pin", "cred", "creds", "answer"},
)
_LOGIN_NAME_PREFIX_RE = re.compile(
    r"^(?:user|login|auth|account|acct|access|form|txt|my|new|old|u|j)+(?=.)"
)

MASKED_BY = "Kaiken"
_DIGEST_SUFFIX = r"(?: h=[0-9a-f]{16})?"
_MASKED_VALUE_RE = re.compile(rf"^.{{0,2}}\[masked \d+ chars\]{_DIGEST_SUFFIX}\Z")
_ALREADY_MASKED_RE = re.compile(
    rf"^(?:(?:Bearer|Basic|Digest) )?\[redacted(?: \d+ chars)?\]{_DIGEST_SUFFIX}\Z",
    re.IGNORECASE,
)
_REDACTED_TOKEN_RE = re.compile(r"^\[redacted:[A-Za-z0-9_]+\]\Z")
_FORM_PAIR_RE = re.compile(
    r"(?P<lead>^|[&;\r\n]+|(?:%3[bB]|%26))(?P<space>[ \t]*)"
    r"(?P<key>[A-Za-z0-9_.%+~\[\]-]+)="
    r"(?P<value>(?:(?!%26|%3[bB])[^&;\r\n])*)"
)
_MASKED_SCALAR_RE = re.compile(r"[^\r\n]{0,2}\[masked \d+ chars\](?: h=[0-9a-f]{16})?")
_LOOSE_SEP_RE = re.compile(r"[:=]")
_SAFE_HEADER_NAMES = frozenset({"user-agent", "x-user-agent"})


def is_login_secret_name(name: str) -> bool:
    """True when a login form field name says its value is a password, PIN or token."""
    words = re.findall(r"[a-z]+", _normalize_field_name(name))
    joined = "".join(words)
    if any(part in joined for part in _LOGIN_SECRET_PARTS):
        return True
    if any(word in _LOGIN_SECRET_WORDS for word in words):
        return True
    return _LOGIN_NAME_PREFIX_RE.sub("", joined) in _LOGIN_SECRET_WORDS


_IDENTITY_HEADER_WORDS = frozenset(
    [
        "user",
        "username",
        "userid",
        "uid",
        "role",
        "roles",
        "admin",
        "isadmin",
        "superuser",
        "account",
        "accountid",
        "member",
        "memberid",
        "customer",
        "customerid",
        "principal",
        "subject",
        "actor",
        "owner",
        "identity",
        "impersonate",
        "impersonated",
        "impersonation",
        "behalf",
        "group",
        "groups",
        "permission",
        "permissions",
        "claims",
        "email",
        "login",
        "auth",
        "authenticated",
        "session",
        "sessionid",
        "token",
        "jwt",
        "from",
    ]
)
_BROWSER_HEADER_WORDS = frozenset({"agent", "timezone", "locale", "language", "sec"})


def is_identity_header(name: str) -> bool:
    """True when a header name says who the caller is, such as X-User, X-Role or From.

    Tenant and organization headers name the data a request asks for, so they stay.
    """
    split = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "-", name)
    words = set(re.findall(r"[a-z]+", split.lower()))
    return bool(words & _IDENTITY_HEADER_WORDS) and not words & _BROWSER_HEADER_WORDS


def secret_digest(value: str, key: str | bytes) -> str:
    """Short keyed digest of a secret, safe to store next to its mask."""
    raw_key = key.encode("utf-8") if isinstance(key, str) else bytes(key)
    raw_value = value.encode("utf-8", errors="replace")
    return hmac.new(raw_key, raw_value, hashlib.sha256).hexdigest()[:16]


def redact_headers(
    headers: dict[str, Any] | None,
    extra_names: frozenset[str] = frozenset(),
    hash_key: str | bytes | None = None,
) -> dict[str, Any]:
    """Copy headers for logging, masking credential values.

    Keeps the name and a short hint of the value's shape so the record stays
    useful as evidence. When a project key is given, a short keyed digest of
    the real value is stored next to the mask so two secrets of equal length
    can still be compared without storing either value.
    """
    if not isinstance(headers, dict):
        return {}
    secret = SECRET_HEADER_NAMES | {str(n).lower() for n in extra_names}
    masked: dict[str, Any] = {}
    for name, value in headers.items():
        if str(name).lower() in secret and value:
            text = value if isinstance(value, str) else str(value)
            scheme = text.split(" ", 1)[0] if " " in text else ""
            prefix = (
                f"{scheme} " if scheme and scheme.lower() in ("bearer", "basic", "digest") else ""
            )
            suffix = f" h={secret_digest(text, hash_key)}" if hash_key else ""
            masked[name] = f"{prefix}[redacted {len(text)} chars]{suffix}"
        else:
            masked[name] = value
    return masked


def mask_header_value(
    name: str,
    value: object,
    extra_names: frozenset[str] = frozenset(),
    hash_key: str | bytes | None = None,
) -> str:
    """Mask one header value by name, configured secrets and known secret patterns."""
    text_name = str(name)
    single = {text_name: "" if value is None else str(value)}
    red = redact_headers(single, extra_names, hash_key)
    masked = mask_sensitive_headers(red, hash_key)
    result = str(masked.get(text_name, ""))
    if result:
        result = mask_sensitive_text(result, hash_key=hash_key)
    return result


def _variants(value: str) -> set[str]:
    variants: set[str] = set()
    bases = {value}
    if " " in value:
        bases.add(value.split(" ", 1)[1])
    for base in bases:
        if len(base) < 4:
            continue
        variants.add(base)
        encoded = urllib.parse.quote(base, safe="")
        variants.add(encoded)
        variants.add(urllib.parse.quote_plus(base))
        variants.add(json.dumps(base)[1:-1])
        escaped = html.escape(base)
        variants |= {escaped, escaped.replace("&#x27;", "&#39;"), html.escape(base, quote=False)}
        raw = base.encode("utf-8")
        variants.add(base64.b64encode(raw).decode("ascii"))
        variants.add(base64.urlsafe_b64encode(raw).decode("ascii").rstrip("="))
    if len(value) >= 4:
        variants.add(value)
        variants.add(urllib.parse.quote(value, safe=""))
        variants.add(urllib.parse.quote_plus(value))
        raw = value.encode("utf-8")
        variants.add(base64.b64encode(raw).decode("ascii"))
        variants.add(base64.urlsafe_b64encode(raw).decode("ascii").rstrip("="))
    return {item for item in variants if len(item) >= 4}


def scrub_secret_values(text: str, secrets: list[str] | tuple[str, ...]) -> str:
    """Replace every exact occurrence of a secret value with [redacted]."""
    if not text or not secrets:
        return text
    variants: set[str] = set()
    for secret in secrets:
        if secret:
            variants |= _variants(secret)
    for variant in sorted(variants, key=len, reverse=True):
        if variant in text:
            text = text.replace(variant, "[redacted]")
    return text


# ---- passwords and TOTP secrets of the named users ---------------------------

# A shorter password is masked only where it stands alone as a whole value. A
# plain substring match would cut ordinary words apart.
_WHOLE_VALUE_CHARS = 8
_PUBLIC_LOGIN_WORDS = frozenset(
    [
        "user",
        "username",
        "userid",
        "uid",
        "login",
        "email",
        "mail",
        "name",
        "account",
        "tenant",
        "org",
        "organization",
        "company",
        "domain",
        "realm",
    ]
)
_COMMON_WORDS = frozenset({*SECRET_FIELD_WORDS, *IDENTITY_FIELD_WORDS, *_LOGIN_SECRET_WORDS})
# Keys whose value steers Kaiken itself. A short password that equals such a word
# must not change a status, a role or a method.
_STRUCTURAL_KEYS = frozenset(
    [
        "id",
        "case",
        "case_id",
        "run_id",
        "request_id",
        "hypothesis_id",
        "evidence_ids",
        "request_ids",
        "ts",
        "event",
        "via",
        "source",
        "masked_by",
        "identity",
        "owner",
        "user",
        "method",
        "cookie_jar",
        "body_file",
        "body_digest",
        "content_type",
        "kind",
        "role",
        "risk",
        "status",
        "stage",
        "severity",
        "scope",
        "decision",
        "track",
        "mode",
        "type",
        "verdict",
        "outcome",
        "checker",
        "state",
        "env",
        "name",
        "bug_class",
        "fingerprint",
        "model",
        "provider",
        "approach",
        "stop_reason",
        "skipped",
        "grants",
        "needs",
    ]
)
_NEVER_SCRUBBED_KEYS = frozenset({"identities", "allow", "deny"})
_AMP = r"(?:&(?:amp;)*|\\+u0026(?:amp;)*|%26(?:amp%3[bB])*)"
_NAMED_SECRET = (
    r"(?:password|passwd|passcode|passphrase|pwd|secret|credentials?|token|"
    r"(?<![A-Za-z])(?:pass|pin|pw|psw|otp|totp)%s)\d?"
)


@functools.lru_cache(maxsize=256)
def _any_encoding(value: str) -> str:
    """Regex source for a value whose special characters may be escaped in any common way."""
    parts: list[str] = []
    for char in value:
        if char.isascii() and char.isalnum():
            parts.append(char)
            continue
        code = ord(char)
        names = [name for name in (codepoint2name.get(code), "apos" if char == "'" else "") if name]
        entity = "|".join([rf"(?:#|%23)(?:0*{code}|[xX]0*(?i:{code:x}))(?!\w)", *names])
        percent = "".join(rf"%(?:25)*(?i:{byte:02x})" for byte in char.encode("utf-8", "replace"))
        units = char.encode("utf-16-be", "surrogatepass")
        json_units = "".join(rf"\\+u(?i:{units[i : i + 2].hex()})" for i in range(0, len(units), 2))
        forms = [rf"{_AMP}(?:{entity})(?:;|%3[bB])?", percent, json_units]
        if char in "\"'\\/":
            forms.append(r"\\+" + re.escape(char))
        if char == " ":
            forms.append(r"\+")
        parts.append(f"(?:{'|'.join([*forms, re.escape(char)])})")
    return "".join(parts)


@functools.lru_cache(maxsize=512)
def _whole_value_re(value: str, login_step: bool) -> re.Pattern[str]:
    """Match a secret that stands alone, not one inside a word, path, host name or id."""
    before = after = ""
    if value[0].isalnum():
        inside = r"(?<![^\W_])" if login_step else r"(?<![\w\-./@\\])"
        escape_end = r"(?<=\\[nrtbf])|(?<=%[0-9A-Fa-f]{2})|(?<=\\u[0-9A-Fa-f]{4})"
        before = f"(?:{inside}|{escape_end})"
    if value[-1].isalnum():
        after = r"(?![^\W_])" if login_step else r"(?![\w@])(?![\-./]\w)"
    return re.compile(f"{before}{_any_encoding(value)}{after}")


@functools.lru_cache(maxsize=512)
def _quoted_word_re(value: str) -> re.Pattern[str]:
    """Match an ordinary word only where it is written as a value, not in a sentence."""
    return re.compile(
        rf"""(?<=["'`=>(]){value}(?=["'`<),;&}}\]\\]|\Z)|(?<=[:=] ){value}(?=\s*\Z)"""
    )


@functools.lru_cache(maxsize=512)
def _named_value_re(value: str, names: tuple[str, ...]) -> re.Pattern[str]:
    """Match a secret only as the value of a password-like field."""
    extra = "".join(f"|{re.escape(name)}" for name in names)
    named = f"(?i:{_NAMED_SECRET % extra})"
    quote = r"""(?:\\*["']|&quot;|&#0*3[49];)?"""
    pair = rf"{named}{quote}\]?\s*(?:=>|=|:|\bis\b)\s*{quote}"
    tag = (
        rf"""<input\b(?=[^>]*(?:type\s*=\s*["']?password|name\s*=\s*["']?{named}))"""
        rf"""[^>]*?\bvalue\s*=\s*["']?"""
    )
    return re.compile(rf"(?P<lead>{pair}|{tag}){_any_encoding(value)}(?!\w)")


def _replace_whole_value(match: re.Match[str]) -> str:
    text, start, end = match.string, match.start(), match.end()
    if not match.group(0).isdigit():
        return "[redacted]"
    lead = text[max(0, start - 260) : start]
    if re.search(r"://[^\s/\"'<>]*:\Z", lead):
        return match.group(0)  # a port number
    # Keep JSON readable when a PIN stands where a number was.
    bare = re.search(r"[:\[,]\s*\Z", lead) and re.match(r"\s*[,\]}]", text[end : end + 40])
    return '"[redacted]"' if bare else "[redacted]"


@dataclass(frozen=True)
class LoginSecrets:
    """Passwords and TOTP secrets of a case's named users, read from the environment.

    A long value is masked everywhere. A short one is masked where it stands alone.
    A value that is also public text, such as a username, or that is only one or two
    characters long is masked only as the value of a password-like field. The
    answer to the login request itself (`login_step`) is stricter, because any
    echo there is the secret that was just sent. Kaiken's own notes (`prose`) keep an
    ordinary short word such as `test` unless it is written as a value.
    """

    values: tuple[str, ...] = field(default=(), repr=False)
    public: frozenset[str] = frozenset()
    names: tuple[str, ...] = ()

    def scrub(
        self,
        text: str,
        *,
        login_step: bool = False,
        long_only: bool = False,
        prose: bool = False,
    ) -> str:
        for value in self.values:
            public = self._is_public(value)
            whole_only = public or len(value) < _WHOLE_VALUE_CHARS
            if whole_only and long_only:
                continue
            if value.isalnum() and value.isascii() and value not in text:
                pass  # letters and digits are never escaped, so there is nothing to find
            elif not whole_only:
                text = re.sub(_any_encoding(value), "[redacted]", text)
            elif not login_step and (public or len(value) < 3):
                text = _named_value_re(value, self.names).sub(r"\g<lead>[redacted]", text)
            elif prose and value.isascii() and value.isalpha() and value.islower():
                text = _named_value_re(value, self.names).sub(r"\g<lead>[redacted]", text)
                text = _quoted_word_re(value).sub("[redacted]", text)
            else:
                text = _whole_value_re(value, login_step).sub(_replace_whole_value, text)
            if len(value) >= 4 and not public:
                raw = value.encode("utf-8", "replace")
                for encoded in (base64.b64encode(raw), base64.urlsafe_b64encode(raw).rstrip(b"=")):
                    text = text.replace(encoded.decode("ascii"), "[redacted]")
        return text

    def _is_public(self, value: str) -> bool:
        return value.lower() in self.public or value.lower() in _COMMON_WORDS

    def scrub_tree(self, value: Any, key: str = "", *, prose: bool = False) -> Any:
        """Scrub every string in nested data. Returns the same object when nothing changed."""
        if not self.values:
            return value
        if isinstance(value, str):
            return self.scrub(value, long_only=key in _STRUCTURAL_KEYS, prose=prose)
        if isinstance(value, dict):
            cleaned = {
                name: item
                if name in _NEVER_SCRUBBED_KEYS
                else self.scrub_tree(item, name if isinstance(name, str) else "", prose=prose)
                for name, item in value.items()
            }
            return cleaned if any(cleaned[name] is not value[name] for name in value) else value
        if isinstance(value, (list, tuple)):
            items = [self.scrub_tree(item, key, prose=prose) for item in value]
            same = all(new is old for new, old in zip(items, value, strict=True))
            return value if same else items
        return value


def login_secrets(case: Any) -> LoginSecrets:
    """Collect the login secrets of the named users in one case. Reads the environment."""
    scope = case.get("scope") if isinstance(case, dict) else None
    identities = scope.get("identities") if isinstance(scope, dict) else None
    values: set[str] = set()
    public: set[str] = set()
    names: set[str] = set()
    for ident in identities if isinstance(identities, list) else []:
        if not isinstance(ident, dict):
            continue
        public.update(str(ident.get(key) or "").lower() for key in ("name", "role"))
        fields = ident.get("fields")
        for item in fields if isinstance(fields, list) else []:
            if not isinstance(item, dict):
                continue
            name = str(item.get("name") or "")
            secret = is_login_secret_name(name)
            if isinstance(item.get("value"), str) and not secret:
                public.add(item["value"].lower())
                continue
            words = set(re.findall(r"[a-z]+", _normalize_field_name(name)))
            if not secret and words & _PUBLIC_LOGIN_WORDS:
                continue
            names.add(name)
            values.add(str(item.get("value") or os.environ.get(str(item.get("env") or ""), "")))
        totp = os.environ.get(str(ident.get("totp_secret_env") or ""), "")
        values.update({totp, re.sub(r"\s+", "", totp)})
    values.discard("")
    public.discard("")
    # Longest first, so a password that contains another one is masked as a whole.
    ordered = tuple(sorted(values, key=lambda item: (-len(item), item)))
    return LoginSecrets(ordered, frozenset(public), tuple(sorted(names - {""})))


def redact_tool_arguments(
    arguments: dict[str, Any],
    extra_names: frozenset[str] = frozenset(),
    secret_values: list[str] | tuple[str, ...] = (),
) -> dict[str, Any]:
    """Mask secret headers and echoed secret values in saved tool arguments."""
    if not isinstance(arguments, dict):
        return {}
    copied = copy.deepcopy(arguments)

    def walk(value: Any, key: str = "") -> Any:
        if isinstance(value, dict):
            if key.lower() == "headers":
                return redact_headers(value, extra_names)
            return {str(k): walk(v, str(k)) for k, v in value.items()}
        if isinstance(value, list):
            return [walk(item, key) for item in value]
        if isinstance(value, str):
            return scrub_secret_values(value, list(secret_values))
        return value

    return walk(copied)


def _normalize_field_name(name: str) -> str:
    text = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name)
    return re.sub(r"[^a-z0-9]+", "_", text.lower()).strip("_")


def _field_kind(name: str) -> str:
    """Return 'secret', 'identity' or '' for a field name using whole-word matches."""
    if not isinstance(name, str) or not name:
        return ""
    low = _normalize_field_name(name)
    if not low:
        return ""
    tokens = set(low.split("_"))
    for word in SECRET_FIELD_WORDS:
        if low == word or low.endswith("_" + word) or low.startswith(word + "_"):
            return "secret"
        if "_" in word and f"_{word}_" in f"_{low}_":
            return "secret"
        if "_" not in word and word in tokens:
            return "secret"
    for word in IDENTITY_FIELD_WORDS:
        if low == word or low.endswith("_" + word):
            return "identity"
    return ""


def _identity_value_kept(value: Any, field_name: str = "") -> bool:
    """Keep booleans, numbers, short role names and test-user names for identity fields."""
    if value is None or isinstance(value, bool):
        return True
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return True
    if not isinstance(value, str):
        return False
    text = value.strip()
    if not text:
        return True
    low = text.lower()
    if low in {"true", "false", "null", "none", "yes", "no"}:
        return True
    if re.fullmatch(r"[+-]?\d+(?:\.\d+)?", text):
        return True
    normalized = _normalize_field_name(field_name)
    if "session" in normalized:
        return False
    if mask_secret_matches(text)[0] != text:
        return False
    if len(text) > 64:
        return False
    if re.fullmatch(r"[A-Za-z][A-Za-z0-9 _.-]{0,39}", text):
        return True
    return bool(re.fullmatch(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", text))


def is_sensitive_field_name(name: str) -> bool:
    """True when a field name looks like it holds a secret or personal data."""
    return bool(_field_kind(name))


def _edit_distance_at_most_one(first: str, second: str) -> bool:
    if first == second:
        return True
    if abs(len(first) - len(second)) > 1:
        return False
    if len(first) == len(second):
        return sum(a != b for a, b in zip(first, second, strict=True)) <= 1
    shorter, longer = (first, second) if len(first) < len(second) else (second, first)
    i = j = 0
    skipped = False
    while i < len(shorter) and j < len(longer):
        if shorter[i] == longer[j]:
            i += 1
            j += 1
            continue
        if skipped:
            return False
        skipped = True
        j += 1
    return True


def _near_sensitive_field_name(name: str) -> bool:
    """True for a misspelled sensitive key in malformed JSON (one edit away)."""
    if not isinstance(name, str) or len(name) < 3:
        return False
    low = name.lower()
    for word in SENSITIVE_FIELD_WORDS:
        if len(word) >= 4 and _edit_distance_at_most_one(low, word):
            return True
    return False


def _value_text(value: Any) -> str:
    if isinstance(value, str):
        return value
    if value is None:
        return ""
    try:
        return json.dumps(value, ensure_ascii=False, default=str)
    except (TypeError, ValueError):
        return str(value)


def _is_already_masked(text: str) -> bool:
    """True only when the whole value is one of the mask formats."""
    return bool(
        _MASKED_VALUE_RE.match(text)
        or _ALREADY_MASKED_RE.match(text)
        or _REDACTED_TOKEN_RE.match(text)
    )


def mask_field_value(value: Any, hash_key: str | bytes | None = None) -> str:
    """Mask a sensitive value while keeping its length and first two characters.

    Short values do not show a prefix, so the full value never appears in the
    mask. Values that already look masked are returned unchanged. With a project
    key, a short keyed digest is added so equal-length secrets can still be
    compared without storing either value.
    """
    text = _value_text(value)
    if not text or _is_already_masked(text):
        return text
    prefix = text[:2] if len(text) > 2 else ""
    suffix = f" h={secret_digest(text, hash_key)}" if hash_key else ""
    return f"{prefix}[masked {len(text)} chars]{suffix}"


_XML_OPEN_RE = re.compile(
    r"<(?P<tag>[A-Za-z_][\w:.-]*)(?P<attrs>(?:\"[^\"]*\"|'[^']*'|[^<>\"'])*?)(?P<empty>/?)>",
    re.DOTALL,
)
_HTML_INPUT_RE = re.compile(r"<input\b[^>]*>", re.IGNORECASE)
_HTML_ATTR_RE = re.compile(
    r"""(?P<name>[A-Za-z_:][-A-Za-z0-9_:.]*)\s*=\s*"""
    r"""(?:"(?P<dq>[^"]*)"|'(?P<sq>[^']*)'|(?P<bare>[^\s"'=<>`]+))"""
)


def _xml_plain_text(body: str) -> str:
    body = re.sub(r"<!\[CDATA\[(.*?)\]\]>", lambda m: m.group(1), body, flags=re.DOTALL)
    return re.sub(r"<[^>]*>", "", body)


def _find_xml_close(text: str, tag: str, start: int) -> tuple[int, int] | None:
    pattern = re.compile(
        rf"<(?P<close>/)?{re.escape(tag)}(?=[\s/>])[^<>]*>", re.IGNORECASE | re.DOTALL
    )
    depth = 1
    pos = start
    while True:
        match = pattern.search(text, pos)
        if match is None:
            return None
        token = match.group(0)
        if match.group("close"):
            depth -= 1
            if depth == 0:
                return match.start(), match.end()
        elif not token.rstrip().endswith("/>"):
            depth += 1
        pos = match.end()


def _mask_xml_elements(text: str, hash_key: str | bytes | None = None) -> str:
    """Mask text values of XML elements whose local name is sensitive."""
    out: list[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        lt = text.find("<", pos)
        if lt < 0:
            out.append(text[pos:])
            break
        out.append(text[pos:lt])
        if text.startswith("<!--", lt):
            end = text.find("-->", lt + 4)
            end = n if end < 0 else end + 3
            out.append(text[lt:end])
            pos = end
            continue
        if text.startswith("<![CDATA[", lt):
            end = text.find("]]>", lt + 9)
            end = n if end < 0 else end + 3
            out.append(text[lt:end])
            pos = end
            continue
        if text.startswith(("<?", "<!"), lt):
            end = text.find(">", lt + 2)
            end = n if end < 0 else end + 1
            out.append(text[lt:end])
            pos = end
            continue
        match = _XML_OPEN_RE.match(text, lt)
        if match is None:
            out.append("<")
            pos = lt + 1
            continue
        tag = match.group("tag")
        if match.group("empty"):
            out.append(match.group(0))
            pos = match.end()
            continue
        close = _find_xml_close(text, tag, match.end())
        if close is None:
            out.append(match.group(0))
            pos = match.end()
            continue
        close_start, close_end = close
        inner = text[match.end() : close_start]
        local = tag.rsplit(":", 1)[-1]
        kind = _field_kind(local)
        if kind == "secret":
            plain = _xml_plain_text(inner)
            masked_body = mask_field_value(plain, hash_key=hash_key) if plain else ""
            out.append(match.group(0))
            out.append(masked_body or _mask_xml_elements(inner, hash_key=hash_key))
            out.append(text[close_start:close_end])
        elif kind == "identity":
            plain = _xml_plain_text(inner)
            if _identity_value_kept(plain, local):
                out.append(match.group(0))
                # A <user> block can hold a <password>, so its children are checked too.
                out.append(_mask_xml_elements(inner, hash_key=hash_key))
                out.append(text[close_start:close_end])
            else:
                out.append(match.group(0))
                out.append(mask_field_value(plain, hash_key=hash_key))
                out.append(text[close_start:close_end])
        else:
            out.append(match.group(0))
            out.append(_mask_xml_elements(inner, hash_key=hash_key))
            out.append(text[close_start:close_end])
        pos = close_end
    return "".join(out)


def _attr_value(attrs: list[re.Match[str]], name: str) -> str:
    for match in attrs:
        if match.group("name").lower() == name:
            for group in ("dq", "sq", "bare"):
                value = match.group(group)
                if value is not None:
                    return str(value)
    return ""


def _mask_html_inputs(text: str, hash_key: str | bytes | None = None) -> str:
    """Mask value attributes on HTML inputs whose name or type is secret."""

    def replace_tag(match: re.Match[str]) -> str:
        tag = match.group(0)
        attrs = list(_HTML_ATTR_RE.finditer(tag))
        field = _attr_value(attrs, "name") or _attr_value(attrs, "id")
        if not field and _attr_value(attrs, "type").lower() == "password":
            field = "password"
        kind = _field_kind(field)
        if not field or not kind:
            return tag
        edits: list[tuple[int, int, str]] = []
        for attr in attrs:
            if attr.group("name").lower() != "value":
                continue
            for group in ("dq", "sq", "bare"):
                value = attr.group(group)
                if value is None:
                    continue
                if kind == "identity" and _identity_value_kept(value, field):
                    break
                masked = mask_field_value(value, hash_key=hash_key)
                if masked != value:
                    edits.append((attr.start(group), attr.end(group), masked))
                break
        if not edits:
            return tag
        for start, end, replacement in reversed(edits):
            tag = tag[:start] + replacement + tag[end:]
        return tag

    return _HTML_INPUT_RE.sub(replace_tag, text)


def _mask_markup(text: str, hash_key: str | bytes | None = None) -> str:
    if "<" not in text or ">" not in text:
        return text
    current = _mask_xml_elements(text, hash_key=hash_key)
    return _mask_html_inputs(current, hash_key=hash_key)


def _mask_nested_string(
    text: str, *, hash_key: str | bytes | None = None, strong_only: bool = False
) -> str:
    """Mask a JSON document or markup carried inside a string value."""
    stripped = text.lstrip("\ufeff \t\r\n")
    if stripped.startswith(("{", "[")):
        try:
            data = json.loads(stripped)
        except (ValueError, RecursionError):
            data = None
        if isinstance(data, (dict, list)):
            masked_data = _mask_sensitive_data(data, hash_key=hash_key, strong_only=strong_only)
            if masked_data != data:
                prefix = text[: len(text) - len(stripped)]
                return prefix + json.dumps(masked_data, ensure_ascii=False)
    if "<" in text and ">" in text:
        masked_markup = _mask_markup(text, hash_key=hash_key)
        if masked_markup != text:
            return masked_markup
    if "{" in text or "[" in text:
        decoder = json.JSONDecoder()
        out: list[str] = []
        pos = 0
        i = 0
        changed = False
        n = len(text)
        while i < n:
            if text[i] not in "{[":
                i += 1
                continue
            if text.startswith(("[masked", "[redacted"), i):
                i += 1
                continue
            try:
                data, end = decoder.raw_decode(text[i:])
            except (ValueError, RecursionError):
                i += 1
                continue
            if not isinstance(data, (dict, list)):
                i += 1
                continue
            masked_data = _mask_sensitive_data(data, hash_key=hash_key, strong_only=strong_only)
            if masked_data != data:
                out.append(text[pos:i])
                out.append(json.dumps(masked_data, ensure_ascii=False))
                pos = i + end
                i = pos
                changed = True
            else:
                i += 1
        if changed:
            out.append(text[pos:])
            return "".join(out)
    return text


def _mask_sensitive_data(
    value: Any,
    *,
    inside_sensitive: bool = False,
    identity_field: str = "",
    hash_key: str | bytes | None = None,
    strong_only: bool = False,
) -> Any:
    if isinstance(value, dict):
        masked: dict[str, Any] = {}
        for key, item in value.items():
            key_text = str(key)
            kind = _field_kind(key_text)
            if strong_only and kind != "secret":
                kind = ""
            near = not strong_only and kind == "" and _near_sensitive_field_name(key_text)
            container = isinstance(item, (dict, list))
            if inside_sensitive or kind == "secret" or near:
                if container:
                    masked[key_text] = _mask_sensitive_data(
                        item,
                        inside_sensitive=True,
                        hash_key=hash_key,
                        strong_only=strong_only,
                    )
                else:
                    masked[key_text] = (
                        item if item is None else mask_field_value(item, hash_key=hash_key)
                    )
            elif kind == "identity":
                if container:
                    masked[key_text] = _mask_sensitive_data(
                        item,
                        identity_field=key_text,
                        hash_key=hash_key,
                        strong_only=strong_only,
                    )
                elif item is None or _identity_value_kept(item, key_text):
                    masked[key_text] = item
                else:
                    masked[key_text] = mask_field_value(item, hash_key=hash_key)
            else:
                masked[key_text] = _mask_sensitive_data(
                    item,
                    inside_sensitive=inside_sensitive,
                    identity_field=identity_field,
                    hash_key=hash_key,
                    strong_only=strong_only,
                )
        return masked
    if isinstance(value, list):
        return [
            _mask_sensitive_data(
                item,
                inside_sensitive=inside_sensitive,
                identity_field=identity_field,
                hash_key=hash_key,
                strong_only=strong_only,
            )
            for item in value
        ]
    if inside_sensitive:
        return value if value is None else mask_field_value(value, hash_key=hash_key)
    if identity_field:
        if value is None or _identity_value_kept(value, identity_field):
            return value
        return mask_field_value(value, hash_key=hash_key)
    if isinstance(value, str):
        return _mask_nested_string(value, hash_key=hash_key, strong_only=strong_only)
    return value


def _mask_sensitive_form(
    text: str, hash_key: str | bytes | None = None, *, strong_only: bool = False
) -> str | None:
    changed = False

    def replace(match: re.Match[str]) -> str:
        nonlocal changed
        key = match.group("key")
        decoded_key = urllib.parse.unquote_plus(key)
        kind = _field_kind(decoded_key)
        if strong_only and kind != "secret":
            kind = ""
        if not kind:
            return match.group(0)
        raw_value = match.group("value")
        if not raw_value:
            return match.group(0)
        decoded = urllib.parse.unquote_plus(raw_value)
        if kind == "identity" and _identity_value_kept(decoded, decoded_key):
            return match.group(0)
        masked = mask_field_value(decoded, hash_key=hash_key)
        if masked == decoded:
            return match.group(0)
        changed = True
        return f"{match.group('lead')}{match.group('space')}{key}={masked}"

    output = _FORM_PAIR_RE.sub(replace, text)
    return output if changed else None


def mask_sensitive_url(url: str, hash_key: str | bytes | None = None) -> str:
    """Mask sensitive query, matrix and fragment parameters in a URL."""
    if not isinstance(url, str) or not url:
        return url
    main, hash_marker, fragment = url.partition("#")

    def mask_piece(piece: str) -> str:
        masked = _mask_sensitive_form(piece, hash_key=hash_key)
        return piece if masked is None else masked

    base, query_marker, query = main.partition("?")
    base = mask_piece(base)
    if query_marker:
        query = mask_piece(query)
    if hash_marker:
        if "?" in fragment:
            frag_path, frag_query = fragment.split("?", 1)
            fragment = mask_piece(frag_path) + "?" + mask_piece(frag_query)
        else:
            fragment = mask_piece(fragment)
    return f"{base}{query_marker}{query}{hash_marker}{fragment}"


def _is_strong_text_key(name: str) -> bool:
    return _field_kind(name) == "secret"


def _is_sensitive_header_name(name: str) -> bool:
    low = name.strip().lower()
    if low in _SAFE_HEADER_NAMES:
        return False
    return low in SECRET_HEADER_NAMES or is_sensitive_field_name(name)


def _mask_header_value(value: Any, hash_key: str | bytes | None = None) -> Any:
    if isinstance(value, str):
        if not value or _is_already_masked(value):
            return value
        return mask_field_value(value, hash_key=hash_key)
    if value is None or value == "":
        return value
    return mask_field_value(value, hash_key=hash_key)


def mask_sensitive_headers(headers: Any, hash_key: str | bytes | None = None) -> dict[str, Any]:
    """Mask header values whose names look sensitive, keeping names intact."""
    if not isinstance(headers, dict):
        return {}
    masked: dict[str, Any] = {}
    for name, value in headers.items():
        name_text = str(name)
        if _is_sensitive_header_name(name_text):
            identity_kept = (
                _field_kind(name_text) == "identity"
                and _identity_value_kept(value, name_text)
                and not (isinstance(value, str) and len(value.strip()) > 20)
            )
            if identity_kept:
                masked[name_text] = value
            else:
                masked[name_text] = _mask_header_value(value, hash_key=hash_key)
        else:
            masked[name_text] = value
    return masked


def _decode_json_key(raw_key: str) -> str:
    if len(raw_key) >= 2 and raw_key.startswith('"') and raw_key.endswith('"'):
        try:
            decoded = json.loads(raw_key)
        except (ValueError, TypeError):
            return raw_key[1:-1]
        return decoded if isinstance(decoded, str) else raw_key[1:-1]
    if len(raw_key) >= 2 and raw_key.startswith("'") and raw_key.endswith("'"):
        return raw_key[1:-1].replace("\\'", "'")
    return raw_key


def _scan_quoted(text: str, start: int, quote: str) -> tuple[int, bool]:
    """End index after a quoted token, and whether its closing quote was found."""
    i = start + 1
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "\\":
            i += 2
            continue
        if ch == quote:
            return i + 1, True
        i += 1
    return n, False


def _mask_quoted_token(token: str, closed: bool, hash_key: str | bytes | None) -> str:
    if not token:
        return token
    quote = token[0]
    inner = token[1:-1] if closed else token[1:]
    trailing = ""
    if not closed:
        backslashes = len(inner) - len(inner.rstrip("\\"))
        if backslashes % 2 == 1:
            inner = inner[:-1]
            trailing = "\\"
    if quote == '"':
        if closed:
            try:
                decoded = json.loads(token)
            except (ValueError, TypeError):
                decoded = inner
            value = decoded if isinstance(decoded, str) else inner
        else:
            try:
                decoded = json.loads('"' + inner + '"')
            except (ValueError, TypeError):
                decoded = inner.replace('\\"', '"').replace("\\\\", "\\")
            value = decoded if isinstance(decoded, str) else inner
    else:
        value = inner.replace("\\'", "'")
    masked = mask_field_value(value, hash_key=hash_key)
    if masked == value:
        return token
    return f"{quote}{masked}{trailing}{quote if closed else ''}"


def _mask_malformed_json(
    text: str, hash_key: str | bytes | None = None, *, inside: bool = False
) -> str:
    """Mask sensitive pairs and sensitive containers in unparseable JSON text."""
    n = len(text)
    out: list[str] = []

    def mask_value(i: int, in_sensitive: bool, depth: int) -> int:
        if i >= n:
            return i
        ch = text[i]
        if ch in "{[":
            return mask_container(i, in_sensitive, depth + 1)
        if ch in "\"'":
            end, closed = _scan_quoted(text, i, ch)
            token = text[i:end]
            out.append(_mask_quoted_token(token, closed, hash_key) if in_sensitive else token)
            return end
        if in_sensitive:
            masked_match = _MASKED_SCALAR_RE.match(text, i)
            if masked_match:
                out.append(masked_match.group(0))
                return masked_match.end()
        j = i
        while j < n and text[j] not in ",]}\r\n\"'[{":
            j += 1
        token = text[i:j]
        if in_sensitive and token:
            if token.strip() == "null":
                out.append(token)
            else:
                out.append(mask_field_value(token, hash_key=hash_key))
        else:
            out.append(token)
        if j == i:
            out.append(text[i])
            return i + 1
        return j

    def mask_container(i: int, in_sensitive: bool, depth: int) -> int:
        if depth > 256:
            out.append(mask_field_value(text[i:], hash_key=hash_key))
            return n
        opener = text[i]
        closer = "}" if opener == "{" else "]"
        out.append(opener)
        i += 1
        if opener == "{":
            tainted = in_sensitive
            while i < n:
                ws_start = i
                while i < n and text[i] in " \t\r\n":
                    i += 1
                out.append(text[ws_start:i])
                if i >= n:
                    break
                if text[i] == closer:
                    out.append(text[i])
                    return i + 1
                if text[i] == ",":
                    out.append(text[i])
                    i += 1
                    continue
                if text[i] in "\"'":
                    end, closed = _scan_quoted(text, i, text[i])
                    key_token = text[i:end]
                    i = end
                    key = _decode_json_key(key_token) if closed else key_token[1:]
                else:
                    j = i
                    while j < n and text[j] not in ":,{}[]\r\n":
                        j += 1
                    key_token = text[i:j]
                    i = j
                    key = key_token.strip()
                if not key_token.strip():
                    if i >= n:
                        break
                    out.append(text[i])
                    i += 1
                    continue
                out.append(key_token)
                ws_start = i
                while i < n and text[i] in " \t\r\n":
                    i += 1
                out.append(text[ws_start:i])
                sensitive = (
                    tainted or is_sensitive_field_name(key) or _near_sensitive_field_name(key)
                )
                if i < n and text[i] == ":":
                    out.append(":")
                    i += 1
                    ws_start = i
                    while i < n and text[i] in " \t\r\n":
                        i += 1
                    out.append(text[ws_start:i])
                    i = mask_value(i, sensitive, depth)
                elif sensitive and i < n and text[i] not in ",}]":
                    looks_like_key = False
                    if text[i] in "\"'":
                        end, closed = _scan_quoted(text, i, text[i])
                        after = end
                        while after < n and text[after] in " \t\r\n":
                            after += 1
                        looks_like_key = closed and after < n and text[after] == ":"
                    if looks_like_key:
                        tainted = True
                    else:
                        i = mask_value(i, True, depth)
            return i
        while i < n:
            ws_start = i
            while i < n and text[i] in " \t\r\n":
                i += 1
            out.append(text[ws_start:i])
            if i >= n:
                break
            if text[i] == closer:
                out.append(text[i])
                return i + 1
            if text[i] == ",":
                out.append(text[i])
                i += 1
                continue
            i = mask_value(i, in_sensitive, depth)
        return i

    if text and text[0] in "{[":
        i = mask_container(0, inside, 0)
        if i < n:
            out.append(text[i:])
        return "".join(out)
    return text


def _matching_loose_container(text: str, start: int) -> int:
    """End index of a loose bracketed block, or len(text) when it is cut off."""
    pairs = {"{": "}", "[": "]"}
    stack = [pairs[text[start]]]
    i = start + 1
    n = len(text)
    while i < n:
        ch = text[i]
        if ch in "\"'":
            i, _ = _scan_quoted(text, i, ch)
            continue
        if ch in pairs:
            stack.append(pairs[ch])
        elif stack and ch == stack[-1]:
            stack.pop()
            if not stack:
                return i + 1
        i += 1
    return n


def _looks_like_secret_value(token: str) -> bool:
    if not token:
        return False
    if "[masked" in token or "[redacted" in token:
        return True
    if len(token) < 4 or (token.isdigit() and len(token) <= 3):
        return False
    if any(ch.isupper() or ch.isdigit() for ch in token):
        return True
    if any(ch in "-_./+=@#$%^&*~?" for ch in token):
        return True
    return len(token) >= 12


def _mask_loose_value(
    text: str,
    i: int,
    key: str,
    hash_key: str | bytes | None,
    *,
    mask_known: bool = True,
    colon: bool = False,
) -> tuple[str, int]:
    n = len(text)
    if i >= n:
        return "", i
    masked_match = _MASKED_SCALAR_RE.match(text, i)
    if masked_match:
        return masked_match.group(0), masked_match.end()
    ch = text[i]
    if ch in "\"'":
        end, closed = _scan_quoted(text, i, ch)
        return _mask_quoted_token(text[i:end], closed, hash_key), end

    def maybe_mask(token: str) -> str:
        if colon and not _looks_like_secret_value(token):
            return token
        if token.isdigit() and len(token) <= 3:
            return token
        if not mask_known and mask_secret_matches(token)[0] != token:
            return token
        return mask_field_value(token, hash_key=hash_key)

    low_key = key.lower()
    if "authorization" in low_key:
        scheme = re.match(r"(?i)(Bearer|Basic|Digest|Token)(\s+)", text[i:])
        if scheme:
            after = i + scheme.end()
            already = _MASKED_SCALAR_RE.match(text, after)
            if already:
                return text[i : already.end()], already.end()
            j = after
            while j < n and text[j] not in " \t\r\n,;\"'&]}":
                j += 1
            token = text[after:j]
            if token:
                return scheme.group(0) + maybe_mask(token), j
    if text.startswith("[redacted]", i):
        return "[redacted]", i + len("[redacted]")
    if ch in "{[":
        end = _matching_loose_container(text, i)
        block = _mask_malformed_json(text[i:end], hash_key=hash_key, inside=True)
        return block, end
    j = i
    while j < n and text[j] not in " \t\r\n,;&\"'#]}>":
        j += 1
    if j == i:
        return text[i], i + 1
    token = text[i:j]
    return maybe_mask(token), j


def _loose_key_chars(j: int, text: str) -> int:
    count = 0
    while j >= 0 and (text[j].isalnum() or text[j] in "_.-%") and count < 64:
        j -= 1
        count += 1
    return j


def _loose_key_before(text: str, sep_index: int) -> tuple[int, str, int] | None:
    """Return (key_start, key, value_start) for a key ending right before sep_index."""
    i = sep_index - 1
    spaces = 0
    while i >= 0 and text[i] in " \t" and spaces < 32:
        i -= 1
        spaces += 1
    if i < 0:
        return None
    quote = ""
    if text[i] in "\"'":
        quote = text[i]
        i -= 1
    key_end = i + 1
    if quote:
        j = i
        count = 0
        while j >= 0 and (text[j].isalnum() or text[j] in "_.-%") and count < 64:
            j -= 1
            count += 1
        if count == 0 or j < 0 or text[j] != quote:
            return None
        key_start = j
        key = text[j + 1 : key_end]
    else:
        j = i
        count = 0
        while j >= 0 and (text[j].isalnum() or text[j] in "_.-%") and count < 64:
            j -= 1
            count += 1
        if count == 0:
            return None
        key_start = j + 1
        key = text[key_start:key_end]
        if not (key[0].isalpha() or key[0] == "_"):
            return None
        if not _is_strong_text_key(urllib.parse.unquote_plus(key)):
            k = key_start - 1
            if k >= 0 and text[k] == " ":
                j = _loose_key_chars(k - 1, text)
                if j < k - 1:
                    candidate = text[j + 1 : key_start] + key
                    if _is_strong_text_key(urllib.parse.unquote_plus(candidate)):
                        key_start = j + 1
                        key = candidate
    before = text[key_start - 1] if key_start > 0 else ""
    boundary_ok = before == "" or not (before.isalnum() or before in "_.-")
    if not boundary_ok:
        prefix = text[max(0, key_start - 3) : key_start].lower()
        boundary_ok = prefix in ("%3b", "%26")
    if not boundary_ok:
        return None
    value_start = sep_index + 1
    trailing = 0
    while value_start < len(text) and text[value_start] in " \t" and trailing < 32:
        value_start += 1
        trailing += 1
    if text[sep_index] == ":" and not quote:
        line_start = text.rfind("\n", 0, key_start) + 1
        line_prefix = text[line_start:key_start]
        allowed_before = ("", "{", "[", ",", ";", "&", "?", "(", "'", '"')
        if line_prefix.strip() and before not in allowed_before:
            prev_start = key_start - 2
            while prev_start >= 0 and text[prev_start] not in " \t":
                prev_start -= 1
            prev_word = text[prev_start + 1 : key_start - 1].lower()
            allowed_prefix = prev_word in {
                "access",
                "api",
                "auth",
                "authorization",
                "client",
                "private",
                "refresh",
                "secret",
                "session",
                "x",
            }
            value_token = ""
            if value_start < len(text) and text[value_start] not in "\"'":
                end = value_start
                while end < len(text) and text[end] not in " \t\r\n,;\"'#]}":
                    end += 1
                value_token = text[value_start:end]
            if not allowed_prefix and not _looks_like_secret_value(value_token):
                return None
    return key_start, key, value_start


def _mask_loose_text(
    text: str, hash_key: str | bytes | None = None, *, mask_known: bool = True
) -> str:
    """Mask sensitive key/value pairs anywhere in free text or a URL."""
    out: list[str] = []
    pos = 0
    search_pos = 0
    n = len(text)
    while True:
        sep = _LOOSE_SEP_RE.search(text, search_pos)
        if sep is None:
            break
        sep_index = sep.start()
        parsed = _loose_key_before(text, sep_index)
        if parsed is None:
            search_pos = sep_index + 1
            continue
        key_start, key, value_start = parsed
        if key_start < pos:
            search_pos = sep_index + 1
            continue
        decoded_key = urllib.parse.unquote_plus(key)
        strong = _is_strong_text_key(decoded_key)
        if not strong:
            container_value = (
                is_sensitive_field_name(decoded_key)
                and value_start < n
                and text[value_start] in "{["
            )
            if not container_value:
                search_pos = sep_index + 1
                continue
        out.append(text[pos:value_start])
        value_text, next_pos = _mask_loose_value(
            text,
            value_start,
            key,
            hash_key,
            mask_known=mask_known,
            colon=text[sep_index] == ":",
        )
        out.append(value_text)
        pos = next_pos
        search_pos = max(next_pos, sep_index + 1)
    if pos < n:
        out.append(text[pos:])
    return "".join(out)


def _mask_quoted_values(text: str, hash_key: str | bytes | None) -> str:
    """Mask quoted string values (not object keys) left in malformed JSON."""
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch not in "\"'":
            out.append(ch)
            i += 1
            continue
        end, closed = _scan_quoted(text, i, ch)
        token = text[i:end]
        after = end
        while after < n and text[after] in " \t\r\n":
            after += 1
        is_key = closed and after < n and text[after] == ":"
        if is_key:
            out.append(token)
        else:
            inner = token[1:-1] if closed else token[1:]
            if mask_secret_matches(inner)[0] != inner:
                out.append(token)
            else:
                out.append(_mask_quoted_token(token, closed, hash_key))
        i = end
    return "".join(out)


_KEYWORD_VALUE_RE = re.compile(
    r"(?i)\b(secret|password|passwd|token|api[_-]?key|apikey)\b([ \t]+)(?P<value>[^\s,;\"']+)"
)


def _mask_keyword_values(text: str, hash_key: str | bytes | None) -> str:
    """Mask a long, secret-looking token written after a sensitive word in prose."""

    def replace(match: re.Match[str]) -> str:
        value = match.group("value")
        if (
            "[masked" in value
            or "[redacted" in value
            or len(value) < 8
            or not any(ch.isupper() or ch.isdigit() for ch in value)
        ):
            return match.group(0)
        masked = mask_field_value(value, hash_key=hash_key)
        if masked == value:
            return match.group(0)
        return match.group(0)[: match.start("value") - match.start()] + masked

    return _KEYWORD_VALUE_RE.sub(replace, text)


def mask_sensitive_text(
    text: str,
    hash_key: str | bytes | None = None,
    *,
    mask_known: bool = True,
    strong_only: bool = False,
) -> str:
    """Mask sensitive fields in JSON, form and free text and known secret patterns."""
    if not isinstance(text, str) or not text:
        return text if isinstance(text, str) else ""
    stripped = text.lstrip("\ufeff \t\r\n")
    prefix = text[: len(text) - len(stripped)]
    if stripped.startswith(("{", "[")):
        try:
            data = json.loads(stripped)
        except (ValueError, RecursionError):
            data = None
        if isinstance(data, (dict, list)):
            masked_data = _mask_sensitive_data(data, hash_key=hash_key, strong_only=strong_only)
            dumped = json.dumps(masked_data, ensure_ascii=False)
            dumped = _mask_loose_text(dumped, hash_key=hash_key, mask_known=mask_known)
            dumped = _mask_keyword_values(dumped, hash_key)
            return prefix + (mask_secret_matches(dumped)[0] if mask_known else dumped)
        malformed = _mask_malformed_json(stripped, hash_key=hash_key)
        malformed = _mask_quoted_values(malformed, hash_key)
        malformed = _mask_loose_text(malformed, hash_key=hash_key, mask_known=mask_known)
        malformed = _mask_keyword_values(malformed, hash_key)
        return prefix + (mask_secret_matches(malformed)[0] if mask_known else malformed)
    current = _mask_markup(text, hash_key=hash_key)
    form_text = current.strip()
    form = _mask_sensitive_form(form_text, hash_key=hash_key, strong_only=strong_only)
    if form is not None:
        start = current.find(form_text)
        current = current[:start] + form + current[start + len(form_text) :] if start >= 0 else form
    current = _mask_loose_text(current, hash_key=hash_key, mask_known=mask_known)
    decoder = json.JSONDecoder()
    embedded: tuple[int, int, Any] | None = None
    first_candidate: int | None = None
    for index, char in enumerate(current):
        if char not in "{[":
            continue
        if current.startswith(("[masked", "[redacted"), index):
            continue
        if first_candidate is None:
            first_candidate = index
        try:
            decoded, end = decoder.raw_decode(current[index:])
        except (ValueError, RecursionError):
            continue
        if not isinstance(decoded, (dict, list)):
            continue
        masked_data = _mask_sensitive_data(decoded, hash_key=hash_key, strong_only=strong_only)
        if masked_data != decoded:
            embedded = (index, end, masked_data)
            break
    if embedded is not None:
        index, end, masked_data = embedded
        current = (
            current[:index] + json.dumps(masked_data, ensure_ascii=False) + current[index + end :]
        )
    elif first_candidate is not None:
        tail = _mask_malformed_json(current[first_candidate:], hash_key=hash_key)
        current = current[:first_candidate] + tail
    current = _mask_keyword_values(current, hash_key)
    return mask_secret_matches(current)[0] if mask_known else current


def mask_exchange_snapshot(
    snapshot: dict[str, Any], hash_key: str | bytes | None = None
) -> dict[str, Any]:
    """Return a masked copy of a recorded exchange snapshot.

    Masks sensitive headers, JSON and form bodies and known secret patterns,
    and marks the copy with ``"masked_by": "Kaiken"``. The input is not changed.
    """
    if not isinstance(snapshot, dict):
        return {"masked_by": MASKED_BY}
    masked = copy.deepcopy(snapshot)
    for side in ("request", "response"):
        part = masked.get(side)
        if not isinstance(part, dict):
            continue
        if isinstance(part.get("url"), str):
            part["url"] = mask_sensitive_url(part["url"], hash_key=hash_key)
        if "headers" in part:
            part["headers"] = mask_sensitive_headers(part.get("headers"), hash_key=hash_key)
        body = part.get("body")
        if isinstance(body, str):
            part["body"] = mask_sensitive_text(body, hash_key=hash_key)
        elif isinstance(body, (dict, list)):
            part["body"] = _mask_sensitive_data(body, hash_key=hash_key)
    error = masked.get("error")
    if isinstance(error, str):
        masked["error"] = mask_sensitive_text(error, hash_key=hash_key)
    masked["masked_by"] = MASKED_BY
    return masked
