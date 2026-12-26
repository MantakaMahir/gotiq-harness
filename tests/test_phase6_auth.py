"""Phase 6.2: named users, real form/JSON login, TOTP, saved sessions and re-login."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import stat
import struct
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

import pytest

from kaiken import auth
from kaiken.coverage import coverage_report
from kaiken.errors import HarnessError
from kaiken.service import Harness
from kaiken.tools import _http_replay, _http_request, build_tools

TOTP_SECRET_B32 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"  # RFC 6238 SHA1 test secret
TOTP_SECRET_RAW = b"12345678901234567890"
ALICE_PASSWORD = "alice-password-SECRET-123"
BOB_PASSWORD = "bob-password-SECRET-456"
CSRF_TOKEN = "hidden-csrf-123"


def _totp(secret_raw: bytes, at: float, digits: int = 6, period: int = 30) -> str:
    counter = int(at // period)
    digest = hmac.new(secret_raw, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % (10**digits)
    return f"{code:0{digits}d}"


class _AuthHandler(BaseHTTPRequestHandler):
    server_version = "KaikenAuthTest/1.0"

    def log_message(self, format, *args):
        return

    def _record(self) -> bytes:
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b""
        self.server.records.append(  # type: ignore[attr-defined]
            {
                "method": self.command,
                "path": self.path,
                "headers": {k.lower(): v for k, v in self.headers.items()},
                "body": raw.decode("utf-8", errors="replace"),
            }
        )
        return raw

    def _send(
        self,
        status: int,
        headers: dict[str, str] | None = None,
        text: str = "",
        cookies: list[str] | None = None,
    ) -> None:
        data = text.encode("utf-8")
        self.send_response(status)
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        for cookie in cookies or []:
            self.send_header("Set-Cookie", cookie)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def _session_user(self) -> str:
        cookie = self.headers.get("Cookie") or ""
        for part in cookie.split(";"):
            name, _, value = part.strip().partition("=")
            if name == "session":
                with self.server.lock:  # type: ignore[attr-defined]
                    user = self.server.sessions.get(value)  # type: ignore[attr-defined]
                    expired = self.server.expire_users  # type: ignore[attr-defined]
                    if user in expired:
                        self.server.sessions.pop(value, None)  # type: ignore[attr-defined]
                        expired.discard(user)
                        return ""
                    return user or ""
        return ""

    def _check_login(self, form: dict[str, str], *, require_csrf: bool = True) -> tuple[str, str]:
        if require_csrf and form.get("csrf") != CSRF_TOKEN:
            return "", "csrf"
        user = form.get("username") or ""
        password = form.get("password") or ""
        otp = form.get("otp") or ""
        if user == "alice":
            if password != ALICE_PASSWORD:
                return "", "password"
            expected = _totp(TOTP_SECRET_RAW, time.time())
            # Accept one adjacent step to avoid a boundary flake when the clock ticks.
            if otp not in {expected, _totp(TOTP_SECRET_RAW, time.time() - 30)}:
                return "", "code"
            return user, ""
        if user == "bob":
            if password != BOB_PASSWORD:
                return "", "password"
            return user, ""
        return "", "password"

    def _login(self, form: dict[str, str], json_style: bool) -> None:
        user, failed = self._check_login(form, require_csrf=not json_style)
        if failed:
            message = "invalid code" if failed == "code" else "invalid password"
            if json_style:
                self._send(401, {"Content-Type": "application/json"}, json.dumps({"ok": False}))
            else:
                self._send(401, {"Content-Type": "text/plain"}, message)
            return
        token = os.urandom(16).hex()
        with self.server.lock:  # type: ignore[attr-defined]
            self.server.sessions[token] = user  # type: ignore[attr-defined]
            self.server.logins[user] += 1  # type: ignore[attr-defined]
        cookie = f"session={token}; Path=/; HttpOnly"
        if json_style:
            self._send(
                200,
                {"Content-Type": "application/json"},
                json.dumps({"ok": True, "user": user}),
                cookies=[cookie],
            )
        else:
            self._send(
                302,
                {"Location": "/dashboard", "Content-Type": "text/html"},
                "<html><body>Sign out</body></html>",
                cookies=[cookie],
            )

    def _handle(self) -> None:
        raw = self._record()
        path = self.path.split("?", 1)[0]
        server = self.server
        if path == "/login" and self.command == "GET":
            html = (
                "<html><body><form method='post' action='/login'>"
                f"<input type='hidden' name='csrf' value='{CSRF_TOKEN}'>"
                "<input name='username'><input name='password' type='password'>"
                "<input name='otp'><button>Sign in</button></form></body></html>"
            )
            self._send(200, {"Content-Type": "text/html"}, html)
            return
        if path == "/login" and self.command == "POST":
            form = {k: v[0] for k, v in parse_qs(raw.decode("utf-8")).items()}
            self._login(form, json_style=False)
            return
        if path == "/api/login" and self.command == "POST":
            try:
                data = json.loads(raw.decode("utf-8"))
            except ValueError:
                data = {}
            form = {str(k): str(v) for k, v in data.items()} if isinstance(data, dict) else {}
            self._login(form, json_style=True)
            return
        if path == "/dashboard":
            user = self._session_user()
            if not user:
                self._send(302, {"Location": "/login"}, "")
                return
            self._send(
                200,
                {"Content-Type": "text/html"},
                f"<html><body>Dashboard for {user} <a id='logout'>Sign out</a></body></html>",
            )
            return
        if path == "/private":
            user = self._session_user()
            if user != "alice":
                self._send(401, {"Content-Type": "application/json"}, '{"error":"login"}')
                return
            self._send(
                200,
                {"Content-Type": "application/json"},
                json.dumps({"owner": "alice", "data": "ALICE-PRIVATE-MARKER"}),
            )
            return
        if path == "/marker-page":
            user = self._session_user()
            if not user:
                self._send(401, {"Content-Type": "text/html"}, "login")
                return
            # A page that loses the configured success marker on expiry.
            if server.expire_users:  # type: ignore[attr-defined]
                with server.lock:  # type: ignore[attr-defined]
                    server.expire_users.discard(user)  # type: ignore[attr-defined]
                self._send(
                    200, {"Content-Type": "text/html"}, "<html><body>logged out</body></html>"
                )
                return
            self._send(
                200,
                {"Content-Type": "text/html"},
                f"<html><body>{user} <a id='logout'>Sign out</a></body></html>",
            )
            return
        self._send(404, {"Content-Type": "text/plain"}, "not found")

    do_GET = _handle
    do_POST = _handle
    do_HEAD = _handle


@pytest.fixture
def auth_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _AuthHandler)
    server.records = []  # type: ignore[attr-defined]
    server.sessions = {}  # type: ignore[attr-defined]
    server.logins = {"alice": 0, "bob": 0}  # type: ignore[attr-defined]
    server.expire_users = set()  # type: ignore[attr-defined]
    server.lock = threading.Lock()  # type: ignore[attr-defined]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address[:2]
    try:
        yield server, f"http://{host}:{port}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def _identity_alice(base: str, *, login_url: str | None = None) -> dict:
    return {
        "name": "alice",
        "role": "owner",
        "notes": "Primary test customer",
        "login_url": login_url or f"{base}/login",
        "fields": [
            {"name": "username", "value": "alice"},
            {"name": "password", "env": "ALICE_PASSWORD"},
            {"name": "otp", "totp": True},
        ],
        "totp_secret_env": "ALICE_TOTP",
        "hidden_fields": True,
        "success": {
            "status": 302,
            "location_contains": "/dashboard",
            "body_contains": "Sign out",
        },
        "relogin_hint": "Check ALICE_PASSWORD and ALICE_TOTP.",
        "logout_url": "/logout",
    }


def _identity_bob(base: str) -> dict:
    return {
        "name": "bob",
        "role": "other",
        "login_url": "/api/login",
        "login_format": "json",
        "fields": [
            {"name": "username", "value": "bob"},
            {"name": "password", "env": "BOB_PASSWORD"},
        ],
        "success": {"status": 200, "body_contains": '"ok": true'},
    }


def _harness(
    tmp_path,
    base: str,
    identities: list[dict],
    *,
    budget: int = 60,
    approve_write: bool = True,
) -> Harness:
    h = Harness(tmp_path)
    h.init()
    h.set_field("scope.authorization", "Self-owned local lab")
    h.set_field("scope.allow", [base])
    h.set_field("scope.budget", {"max_requests": budget})
    h.set_field("scope.rules", ["Local lab only"])
    h.set_field("scope.identities", json.dumps(identities))
    if approve_write:
        h.approve("http-write", "Local lab login", approved_by="Owner")
    return h


# ---- pure helpers: TOTP, identity validation ---------------------------------


def test_totp_matches_rfc6238_vectors():
    assert auth.totp_code(TOTP_SECRET_B32, at=59, digits=8) == "94287082"
    assert auth.totp_code(TOTP_SECRET_B32, at=1111111109, digits=8) == "07081804"
    assert auth.totp_code(TOTP_SECRET_B32, at=1234567890, digits=8) == "89005924"
    assert auth.totp_code(TOTP_SECRET_B32.lower(), at=59) == "287082"
    with pytest.raises(ValueError):
        auth.totp_code("not base32 !!!")


def test_identity_validation_refuses_plaintext_secrets_bad_names_and_duplicates(tmp_path):
    base_identity = _identity_alice("http://127.0.0.1:9")
    h = Harness(tmp_path)
    h.init()
    h.set_field("scope.authorization", "Local")
    h.set_field("scope.allow", ["http://127.0.0.1:9"])
    h.set_field("scope.budget", {"max_requests": 10})
    h.set_field("scope.rules", ["Local"])
    h.set_field("scope.identities", json.dumps([base_identity]))

    bad_value = json.loads(json.dumps(base_identity))
    bad_value["fields"][1] = {"name": "password", "value": "plaintext-secret"}
    with pytest.raises(HarnessError, match="env"):
        h.set_field("scope.identities", json.dumps([bad_value]))

    duplicate = [base_identity, json.loads(json.dumps(base_identity))]
    with pytest.raises(HarnessError, match="duplicate"):
        h.set_field("scope.identities", json.dumps(duplicate))

    reserved = json.loads(json.dumps(base_identity))
    reserved["name"] = "operator"
    with pytest.raises(HarnessError, match="reserved"):
        h.set_field("scope.identities", json.dumps([reserved]))

    for broken in (
        {**base_identity, "login_url": "ftp://host/login"},
        {**base_identity, "success": {}},
        {**base_identity, "fields": [{"name": "password", "env": "bad env name"}]},
        {**base_identity, "totp_secret_env": "has-value-not-env"},
        {**base_identity, "password": "raw"},
    ):
        with pytest.raises(HarnessError):
            h.set_field("scope.identities", json.dumps([broken]))


# ---- login recipe ------------------------------------------------------------


def test_login_success_saves_private_session_and_masks_secrets(tmp_path, auth_server, monkeypatch):
    server, base = auth_server
    monkeypatch.setenv("ALICE_PASSWORD", ALICE_PASSWORD)
    monkeypatch.setenv("ALICE_TOTP", TOTP_SECRET_B32)
    monkeypatch.setenv("BOB_PASSWORD", BOB_PASSWORD)
    h = _harness(tmp_path, base, [_identity_alice(base), _identity_bob(base)], budget=30)

    result = auth.login_user(h, "alice")
    assert result.ok is True, result.detail
    assert result.user == "alice"
    assert result.step == ""
    assert len(result.request_ids) >= 2
    session_token = next(iter(server.sessions))
    blob = (
        json.dumps(result.__dict__, default=str)
        + "\n"
        + "\n".join(
            path.read_text(encoding="utf-8", errors="replace")
            for path in (tmp_path / ".kaiken").rglob("*")
            if path.is_file()
        )
    )
    assert ALICE_PASSWORD not in blob
    assert TOTP_SECRET_B32 not in blob
    assert session_token not in blob
    assert CSRF_TOKEN not in blob
    # The saved session lives outside the model-visible case JSON.
    case_text = (tmp_path / ".kaiken" / "cases").glob("*.json")
    for case_file in case_text:
        text = case_file.read_text(encoding="utf-8")
        assert ALICE_PASSWORD not in text and session_token not in text
    evidence = tmp_path / ".kaiken" / "evidence"
    assert (evidence / "sessions.json").is_file()
    assert (evidence / "cookie-jars.json").is_file()
    if os.name == "posix":
        for name in ("sessions.json", "cookie-jars.json"):
            assert stat.S_IMODE((evidence / name).stat().st_mode) & 0o077 == 0
    # Traffic log records identity alice and masks the login body and cookie.
    lines = (evidence / "http.jsonl").read_text(encoding="utf-8").splitlines()
    entries = [json.loads(line) for line in lines]
    login_posts = [
        entry
        for entry in entries
        if entry["request"]["method"] == "POST" and entry["request"]["url"].endswith("/login")
    ]
    assert login_posts and login_posts[-1]["request"]["identity"] == "alice"
    assert "hidden-csrf" not in json.dumps(entries)
    assert "sign in" not in json.dumps(login_posts[-1]["request"]).lower()

    # Session reuse: a named request sends the saved cookie and does not log in again.
    logins_before = server.logins["alice"]
    requests_before = len(server.records)
    out = _http_request(h, url="/private", identity="alice")
    assert out.startswith("HTTP 200")
    assert "ALICE-PRIVATE-MARKER" in out
    assert "Identity: alice" in out
    assert session_token not in out
    assert server.logins["alice"] == logins_before
    assert len(server.records) == requests_before + 1
    assert f"session={session_token}" in server.records[-1]["headers"]["cookie"]
    last_log = json.loads((evidence / "http.jsonl").read_text(encoding="utf-8").splitlines()[-1])
    assert last_log["request"]["identity"] == "alice"
    assert session_token not in json.dumps(last_log)

    # JSON login works for bob too.
    bob = auth.login_user(h, "bob")
    assert bob.ok is True, bob.detail
    out_bob = _http_request(h, url="/dashboard", identity="bob")
    assert out_bob.startswith("HTTP 200")
    assert "bob" in out_bob
    assert server.logins["bob"] == 1

    # Replay keeps the named identity and saved session without another login.
    request_id = next(
        line.split(": ", 1)[1] for line in out_bob.splitlines() if line.startswith("Request ID:")
    )
    replayed = _http_replay(h, request_id=request_id)
    assert replayed.startswith("HTTP 200")
    assert "bob" in replayed
    assert server.logins["bob"] == 1

    # Coverage lists configured named users and used identities, never secrets.
    coverage = coverage_report(h.case())
    assert {"name": "alice", "role": "owner"} in coverage["identities"]["configured"]
    assert any(item["name"] == "bob" for item in coverage["identities"]["configured"])
    assert ALICE_PASSWORD not in json.dumps(coverage)
    assert BOB_PASSWORD not in json.dumps(coverage)


def test_http_login_tool_and_named_identity_validation(tmp_path, auth_server, monkeypatch):
    _server, base = auth_server
    monkeypatch.setenv("ALICE_PASSWORD", ALICE_PASSWORD)
    monkeypatch.setenv("ALICE_TOTP", TOTP_SECRET_B32)
    h = _harness(tmp_path, base, [_identity_alice(base)], budget=30)
    tools = {tool.name: tool for tool in build_tools(h)}
    assert "http_login" in tools
    assert tools["http_login"].parameters["properties"]["user"]
    text = tools["http_login"].handler(user="alice")
    assert "ok" in text.lower() and "alice" in text.lower()
    assert ALICE_PASSWORD not in text and TOTP_SECRET_B32 not in text
    listed = json.loads(tools["http_cookies"].handler(action="list", jar="user-alice"))
    assert listed["jars"] and listed["jars"][0]["name"] == "user-alice"
    assert ALICE_PASSWORD not in json.dumps(listed)
    with pytest.raises(HarnessError, match="identity must be one of"):
        _http_request(h, url="/private", identity="nobody")
    with pytest.raises(HarnessError, match="unknown named user"):
        tools["http_login"].handler(user="nobody")


def test_login_failure_names_the_step_and_never_leaks_secrets(tmp_path, auth_server, monkeypatch):
    server, base = auth_server
    monkeypatch.setenv("ALICE_TOTP", TOTP_SECRET_B32)
    h = _harness(tmp_path, base, [_identity_alice(base)], budget=30)

    missing_password = auth.login_user(h, "alice")
    assert missing_password.ok is False
    assert missing_password.step == "password"
    assert "ALICE_PASSWORD" in missing_password.detail
    assert ALICE_PASSWORD not in missing_password.detail

    monkeypatch.setenv("ALICE_PASSWORD", ALICE_PASSWORD)
    monkeypatch.delenv("ALICE_TOTP")
    missing_code = auth.login_user(h, "alice")
    assert missing_code.ok is False
    assert missing_code.step == "code"
    assert "ALICE_TOTP" in missing_code.detail

    monkeypatch.setenv("ALICE_TOTP", TOTP_SECRET_B32)
    monkeypatch.setenv("ALICE_PASSWORD", "wrong-password-SECRET")
    wrong_password = auth.login_user(h, "alice")
    assert wrong_password.ok is False and wrong_password.step == "password"
    assert "wrong-password-SECRET" not in json.dumps(wrong_password.__dict__)

    monkeypatch.setenv("ALICE_PASSWORD", ALICE_PASSWORD)
    monkeypatch.setenv("ALICE_TOTP", "MFRGGZDFMZTWQ2LK")  # valid base32, wrong secret
    wrong_code = auth.login_user(h, "alice")
    assert wrong_code.ok is False and wrong_code.step == "code"
    assert "MFRGGZDFMZTWQ2LK" not in json.dumps(wrong_code.__dict__)

    # Missing http-write approval fails outside, before login, without leaking.
    monkeypatch.setenv("ALICE_TOTP", TOTP_SECRET_B32)
    h2 = _harness(
        tmp_path / "noapproval",
        base,
        [_identity_alice(base)],
        budget=30,
        approve_write=False,
    )
    no_approval = auth.login_user(h2, "alice")
    assert no_approval.ok is False and no_approval.step == "outside"
    assert "http-write" in no_approval.detail

    # Login page outside scope is refused by the existing scope path.
    other = json.loads(json.dumps(_identity_alice(base)))
    other["login_url"] = "http://127.0.0.1:9/login"
    h3 = _harness(tmp_path / "outside", base, [other], budget=30)
    sent_before = len(server.records)
    outside = auth.login_user(h3, "alice")
    assert outside.ok is False and outside.step == "outside"
    assert "outside recorded scope" in outside.detail
    assert len(server.records) == sent_before


def test_session_expiry_relogs_once_and_retries_once(tmp_path, auth_server, monkeypatch):
    server, base = auth_server
    monkeypatch.setenv("ALICE_PASSWORD", ALICE_PASSWORD)
    monkeypatch.setenv("ALICE_TOTP", TOTP_SECRET_B32)
    h = _harness(tmp_path, base, [_identity_alice(base)], budget=40)
    first = _http_request(h, url="/private", identity="alice")
    assert first.startswith("HTTP 200")
    assert server.logins["alice"] == 1

    # Expire the stored session on the server. The next request gets 401.
    server.expire_users.add("alice")
    logins_before = server.logins["alice"]
    out = _http_request(h, url="/private", identity="alice")
    assert out.startswith("HTTP 200")
    assert "ALICE-PRIVATE-MARKER" in out
    assert "logged in again" in out.lower()
    assert "retried once" in out.lower()
    assert server.logins["alice"] == logins_before + 1
    # A later request reuses the fresh session without another login.
    again = _http_request(h, url="/private", identity="alice")
    assert again.startswith("HTTP 200")
    assert server.logins["alice"] == logins_before + 1

    # Marker lost on a non-login HTML route also triggers one re-login and one retry.
    server.expire_users.add("alice")
    logins_before = server.logins["alice"]
    marked = _http_request(h, url="/marker-page", identity="alice")
    assert "logged in again" in marked.lower()
    assert server.logins["alice"] == logins_before + 1
    # No loop: if the server keeps failing, there is at most one re-login.
    server.expire_users.add("alice")
    logins_before = server.logins["alice"]
    second = _http_request(h, url="/private", identity="alice")
    assert second.startswith("HTTP 200")
    assert server.logins["alice"] == logins_before + 1
