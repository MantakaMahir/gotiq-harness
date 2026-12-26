"""Phase 6.4: access matrix across named users with caps, read-only guards and leads."""

from __future__ import annotations

import hashlib
import hmac
import json
import struct
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

import pytest

from kaiken import auth, authmatrix
from kaiken.errors import HarnessError
from kaiken.service import Harness
from kaiken.tools import _http_request, build_tools

ALICE_PASSWORD = "alice-matrix-SECRET-123"
BOB_PASSWORD = "bob-matrix-SECRET-456"
TOTP_SECRET_B32 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
TOTP_SECRET_RAW = b"12345678901234567890"
CSRF_TOKEN = "matrix-csrf-hidden-789"
PRIVATE_MARKER = "ALICE-PRIVATE-MATRIX-MARKER"


def _totp(secret_raw: bytes, at: float, digits: int = 6, period: int = 30) -> str:
    counter = int(at // period)
    digest = hmac.new(secret_raw, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % (10**digits)
    return f"{code:0{digits}d}"


class _MatrixHandler(BaseHTTPRequestHandler):
    server_version = "KaikenMatrixTest/1.0"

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

    def _token(self) -> str:
        cookie = self.headers.get("Cookie") or ""
        for part in cookie.split(";"):
            name, _, value = part.strip().partition("=")
            if name == "session":
                return value
        return ""

    def _user(self) -> str:
        token = self._token()
        if not token:
            return ""
        with self.server.lock:  # type: ignore[attr-defined]
            return self.server.sessions.get(token, "")  # type: ignore[attr-defined]

    def _check_login(self, form: dict[str, str]) -> tuple[str, str]:
        if form.get("csrf") != CSRF_TOKEN:
            return "", "csrf"
        user = form.get("username") or ""
        password = form.get("password") or ""
        otp = form.get("otp") or ""
        if user == "alice":
            if password != ALICE_PASSWORD:
                return "", "password"
            expected = _totp(TOTP_SECRET_RAW, time.time())
            if otp not in {expected, _totp(TOTP_SECRET_RAW, time.time() - 30)}:
                return "", "code"
            return user, ""
        if user == "bob":
            if password != BOB_PASSWORD:
                return "", "password"
            return user, ""
        return "", "password"

    def _handle(self) -> None:
        raw = self._record()
        path = self.path.split("?", 1)[0]
        server = self.server
        user = self._user()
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
            user_name, failed = self._check_login(form)
            if failed:
                message = "invalid code" if failed == "code" else "invalid password"
                self._send(401, {"Content-Type": "text/plain"}, message)
                return
            token = __import__("os").urandom(16).hex()
            with server.lock:  # type: ignore[attr-defined]
                server.sessions[token] = user_name  # type: ignore[attr-defined]
                server.logins[user_name] += 1  # type: ignore[attr-defined]
            self._send(
                302,
                {
                    "Location": "/home",
                    "Content-Type": "text/html",
                },
                "<html><body>Sign out</body></html>",
                cookies=[f"session={token}; Path=/; HttpOnly"],
            )
            return
        if path == "/home":
            if not user:
                self._send(302, {"Location": "/login"}, "")
                return
            self._send(
                200,
                {"Content-Type": "text/html"},
                f"<html><body>Home {user} <a id='logout'>Sign out</a></body></html>",
            )
            return
        if path == "/public":
            self._send(200, {"Content-Type": "text/plain"}, "public page for everyone")
            return
        if path == "/private":
            if not user:
                self._send(401, {"Content-Type": "application/json"}, '{"error":"login"}')
                return
            # Both users get Alice's private record.
            self._send(
                200,
                {"Content-Type": "application/json"},
                json.dumps({"owner": "alice", "data": PRIVATE_MARKER}),
            )
            return
        if path == "/admin":
            if not user:
                self._send(401, {"Content-Type": "application/json"}, '{"error":"login"}')
                return
            if user != "alice":
                self._send(403, {"Content-Type": "application/json"}, '{"error":"forbidden"}')
                return
            self._send(
                200,
                {"Content-Type": "application/json"},
                json.dumps({"area": "admin", "data": PRIVATE_MARKER}),
            )
            return
        if path == "/echo":
            if not user:
                self._send(401, {"Content-Type": "text/plain"}, "login")
                return
            self._send(200, {"Content-Type": "text/plain"}, f"hello {user}")
            return
        if path == "/logout":
            with server.lock:  # type: ignore[attr-defined]
                server.logout_hits += 1  # type: ignore[attr-defined]
                token = self._token()
                if token:
                    server.sessions.pop(token, None)  # type: ignore[attr-defined]
            self._send(200, {"Content-Type": "text/plain"}, "bye")
            return
        if path == "/end-session":
            with server.lock:  # type: ignore[attr-defined]
                server.end_session_hits += 1  # type: ignore[attr-defined]
            self._send(200, {"Content-Type": "text/plain"}, "end")
            return
        if path == "/items" and self.command == "POST":
            if not user:
                self._send(401, {"Content-Type": "application/json"}, '{"error":"login"}')
                return
            with server.lock:  # type: ignore[attr-defined]
                server.write_hits[user] += 1  # type: ignore[attr-defined]
            self._send(200, {"Content-Type": "application/json"}, '{"written": true}')
            return
        self._send(404, {"Content-Type": "text/plain"}, "not found")

    do_GET = _handle
    do_POST = _handle
    do_HEAD = _handle


@pytest.fixture
def matrix_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _MatrixHandler)
    server.records = []  # type: ignore[attr-defined]
    server.sessions = {}  # type: ignore[attr-defined]
    server.logins = {"alice": 0, "bob": 0}  # type: ignore[attr-defined]
    server.logout_hits = 0  # type: ignore[attr-defined]
    server.end_session_hits = 0  # type: ignore[attr-defined]
    server.write_hits = {"alice": 0, "bob": 0}  # type: ignore[attr-defined]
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


def _alice(base: str) -> dict:
    return {
        "name": "alice",
        "role": "owner",
        "login_url": "/login",
        "fields": [
            {"name": "username", "value": "alice"},
            {"name": "password", "env": "MATRIX_ALICE_PASSWORD"},
            {"name": "otp", "totp": True},
        ],
        "totp_secret_env": "MATRIX_ALICE_TOTP",
        "hidden_fields": True,
        "success": {
            "status": 302,
            "location_contains": "/home",
            "body_contains": "Sign out",
        },
        "logout_url": "/end-session",
    }


def _bob(base: str) -> dict:
    return {
        "name": "bob",
        "role": "other",
        "login_url": "/login",
        "fields": [
            {"name": "username", "value": "bob"},
            {"name": "password", "env": "MATRIX_BOB_PASSWORD"},
        ],
        "hidden_fields": True,
        "success": {
            "status": 302,
            "location_contains": "/home",
            "body_contains": "Sign out",
        },
    }


def _extra_user(index: int) -> dict:
    return {
        "name": f"user{index}",
        "role": "extra",
        "login_url": "/login",
        "fields": [
            {"name": "username", "value": f"user{index}"},
            {"name": "password", "env": "MATRIX_EXTRA_PASSWORD"},
        ],
        "success": {"status": 302, "location_contains": "/home"},
    }


def _harness(
    tmp_path,
    base: str,
    identities: list[dict],
    *,
    budget: int = 120,
    approvals: tuple[str, ...] = ("http-write",),
) -> Harness:
    h = Harness(tmp_path)
    h.init()
    h.set_field("scope.authorization", "Self-owned local lab")
    h.set_field("scope.allow", [base])
    h.set_field("scope.budget", {"max_requests": budget})
    h.set_field("scope.rules", ["Local lab only"])
    h.set_field("scope.identities", json.dumps(identities))
    for scope in approvals:
        h.approve(scope, "Local matrix lab", approved_by="Owner")
    return h


@pytest.fixture
def matrix_env(tmp_path, matrix_server, monkeypatch):
    server, base = matrix_server
    monkeypatch.setenv("MATRIX_ALICE_PASSWORD", ALICE_PASSWORD)
    monkeypatch.setenv("MATRIX_ALICE_TOTP", TOTP_SECRET_B32)
    monkeypatch.setenv("MATRIX_BOB_PASSWORD", BOB_PASSWORD)
    h = _harness(tmp_path, base, [_alice(base), _bob(base)])
    assert auth.login_user(h, "alice").ok is True
    assert auth.login_user(h, "bob").ok is True
    return h, server, base


def _req(h: Harness, *, method: str = "GET", url: str, identity: str) -> str:
    out = _http_request(h, method=method, url=url, identity=identity)
    return out.split("\n")[1].split(": ", 1)[1].strip()


def test_matrix_sorts_refused_public_got_data_unclear_and_saves_leads(matrix_env):
    h, server, _base = matrix_env
    private_id = _req(h, url="/private", identity="alice")
    public_id = _req(h, url="/public", identity="alice")
    admin_id = _req(h, url="/admin", identity="alice")
    echo_id = _req(h, url="/echo", identity="alice")
    hits_before = len(server.records)
    lines_before = len(h.store.evidence_path().read_text(encoding="utf-8").splitlines())

    out = authmatrix.run_access_matrix(
        h,
        request_ids=[private_id, public_id, admin_id, echo_id],
        marker=PRIVATE_MARKER,
    )
    assert "lead" in out.lower() and "not proof" in out.lower()
    # One route line per recorded request, with the four categories.
    private_line = next(line for line in out.splitlines() if "/private" in line)
    public_line = next(line for line in out.splitlines() if "/public" in line)
    admin_line = next(line for line in out.splitlines() if "/admin" in line)
    echo_line = next(line for line in out.splitlines() if "/echo" in line)
    assert "got_owner_data" in private_line and "refused" in private_line
    assert "public" in public_line and "got_owner_data" not in public_line
    assert "refused" in admin_line and "got_owner_data" not in admin_line
    assert "unclear" in echo_line
    assert PRIVATE_MARKER not in out
    assert ALICE_PASSWORD not in out and BOB_PASSWORD not in out
    assert CSRF_TOKEN not in out

    # Leads are saved in the case, labelled lead, without the private body.
    case = h.case()
    leads = case.get("leads", [])
    assert len(leads) == 1
    lead = leads[0]
    assert lead["status"] == "lead"
    assert lead["kind"] == "access-matrix"
    assert lead["owner"] == "alice" and lead["user"] == "bob"
    assert lead["url"].endswith("/private")
    assert lead["id"] in out
    assert PRIVATE_MARKER not in json.dumps(leads)
    assert ALICE_PASSWORD not in json.dumps(leads)
    assert lead["request_ids"]

    # Traffic records every matrix request with its identity.
    entries = [
        json.loads(line)
        for line in h.store.evidence_path().read_text(encoding="utf-8").splitlines()
    ]
    new_entries = entries[lines_before:]
    assert len(new_entries) == len(server.records) - hits_before
    identities_new = [entry["request"]["identity"] for entry in new_entries]
    assert identities_new.count("alice") == 4
    assert identities_new.count("none") == 4
    assert identities_new.count("bob") == 4
    bob_private = [
        entry
        for entry in new_entries
        if entry["request"]["identity"] == "bob" and entry["request"]["url"].endswith("/private")
    ]
    assert len(bob_private) == 1 and bob_private[0]["response"]["status"] == 200
    for entry in new_entries:
        text = json.dumps(entry)
        assert ALICE_PASSWORD not in text and BOB_PASSWORD not in text
    # The private marker is in the target response, not in output or leads.
    assert PRIVATE_MARKER not in out

    # Without a marker, the response comparer still decides "got A's data".
    out2 = authmatrix.run_access_matrix(h, request_ids=[private_id], marker="")
    line2 = next(line for line in out2.splitlines() if "/private" in line)
    assert "got_owner_data" in line2
    assert len(h.case().get("leads", [])) == 2


def test_matrix_never_sends_logout_and_stops_writes_after_first_accepted(matrix_env):
    h, server, _base = matrix_env
    # Add the active/write grant needed to record and later matrix a state-changing request.
    h.approve("active-tests", "Local matrix writes", approved_by="Owner")
    logout_id = _req(h, url="/logout", identity="alice")
    assert server.logout_hits == 1
    assert auth.login_user(h, "alice").ok is True
    end_id = _req(h, url="/end-session", identity="alice")
    assert server.end_session_hits == 1
    write_id = _req(h, method="POST", url="/items", identity="alice")
    assert server.write_hits["alice"] == 1
    records_before = len(server.records)
    entries_before = len(h.store.evidence_path().read_text(encoding="utf-8").splitlines())
    out = authmatrix.run_access_matrix(h, request_ids=[logout_id, end_id, write_id])
    assert "logout" in out.lower() and "never sent" in out.lower()
    assert server.logout_hits == 1
    assert server.end_session_hits == 1
    # Only the owner repeat of the write route was sent, then the route stopped.
    new_records = server.records[records_before:]
    assert [(r["method"], r["path"]) for r in new_records] == [("POST", "/items")]
    assert server.write_hits["alice"] == 2 and server.write_hits["bob"] == 0
    entries_after = h.store.evidence_path().read_text(encoding="utf-8").splitlines()
    assert len(entries_after) == entries_before + 1
    write_line = next(line for line in out.splitlines() if "/items" in line)
    assert "stop" in write_line.lower() or "accepted" in write_line.lower()
    assert "write" in out.lower()


def test_matrix_writes_need_active_or_write_approval_and_scope_refusal_sends_nothing(
    tmp_path, matrix_server, monkeypatch
):
    server, base = matrix_server
    monkeypatch.setenv("MATRIX_ALICE_PASSWORD", ALICE_PASSWORD)
    monkeypatch.setenv("MATRIX_ALICE_TOTP", TOTP_SECRET_B32)
    monkeypatch.setenv("MATRIX_BOB_PASSWORD", BOB_PASSWORD)
    # No active-tests or write-tests grant here.
    h = _harness(tmp_path / "no-write-grant", base, [_alice(base), _bob(base)])
    assert auth.login_user(h, "alice").ok is True
    assert auth.login_user(h, "bob").ok is True
    write_id = _req(h, method="POST", url="/items", identity="alice")
    before = len(server.records)
    lines_before = len(h.store.evidence_path().read_text(encoding="utf-8").splitlines())
    with pytest.raises(HarnessError, match="active-tests or write-tests"):
        authmatrix.run_access_matrix(h, request_ids=[write_id])
    assert len(server.records) == before
    assert len(h.store.evidence_path().read_text(encoding="utf-8").splitlines()) == lines_before

    # Scope refusal is checked for the whole plan before any request.
    h2 = _harness(tmp_path / "scoped", base, [_alice(base), _bob(base)], approvals=("http-write",))
    assert auth.login_user(h2, "alice").ok is True
    private_id = _req(h2, url="/private", identity="alice")
    h2.set_field("scope.deny", ["/private"])
    before = len(server.records)
    lines_before = len(h2.store.evidence_path().read_text(encoding="utf-8").splitlines())
    with pytest.raises(HarnessError, match=r"outside recorded scope|denied"):
        authmatrix.run_access_matrix(h2, request_ids=[private_id], marker=PRIVATE_MARKER)
    assert len(server.records) == before
    assert len(h2.store.evidence_path().read_text(encoding="utf-8").splitlines()) == lines_before


def test_matrix_caps_are_hard_and_validated_before_any_request(matrix_env, tmp_path):
    h, server, base = matrix_env
    h, server, base = matrix_env
    public_id = _req(h, url="/public", identity="alice")
    before = len(server.records)
    constants = (
        authmatrix.MAX_MATRIX_ROUTES,
        authmatrix.MAX_MATRIX_USERS,
        authmatrix.MAX_MATRIX_REQUESTS,
    )
    assert all(isinstance(value, int) and value > 0 for value in constants)
    too_many_routes = [public_id] * (authmatrix.MAX_MATRIX_ROUTES + 1)
    with pytest.raises(HarnessError, match="at most"):
        authmatrix.run_access_matrix(h, request_ids=too_many_routes)
    too_many_users = ["alice", *[f"user{i}" for i in range(authmatrix.MAX_MATRIX_USERS + 1)]]
    with pytest.raises(HarnessError, match=r"at most|unknown|owner"):
        authmatrix.run_access_matrix(h, request_ids=[public_id], users=too_many_users)
    assert len(server.records) == before
    # Total request cap needs refusing before login attempts or sends.
    extras = [_extra_user(i) for i in range(authmatrix.MAX_MATRIX_USERS - 1)]
    h_big = _harness(
        tmp_path / "big",
        base,
        [_alice(base), _bob(base), *extras],
        budget=500,
        approvals=("http-write",),
    )
    route_ids = []
    for _ in range(min(authmatrix.MAX_MATRIX_ROUTES, 10)):
        route_ids.append(_req(h_big, url="/public", identity="alice"))
    before_big = len(server.records)
    with pytest.raises(HarnessError, match=r"request cap|needs"):
        authmatrix.run_access_matrix(h_big, request_ids=route_ids, owner="alice")
    assert len(server.records) == before_big


def test_matrix_tool_is_registered_with_caps_and_lead_label(matrix_env):
    h, _server, _base = matrix_env
    tools = {tool.name: tool for tool in build_tools(h)}
    assert "access_matrix" in tools
    assert "http_login" in tools
    params = tools["access_matrix"].parameters["properties"]
    assert {"request_ids", "owner", "users", "marker"} <= set(params)
    private_id = _req(h, url="/private", identity="alice")
    out = tools["access_matrix"].handler(request_ids=[private_id], marker=PRIVATE_MARKER)
    assert "got_owner_data" in out and "lead" in out.lower()
    assert PRIVATE_MARKER not in out
    with pytest.raises(HarnessError):
        tools["access_matrix"].handler(request_ids=[])


def test_matrix_result_counts_as_an_access_test_in_coverage(matrix_env):
    h, _server, base = matrix_env
    h.record_surface(
        discovered=[
            {
                "method": "GET",
                "path": path,
                "url": base + path,
                "template": False,
                "params": params,
            }
            for path, params in (("/private", ["id"]), ("/admin", []))
        ],
        source="openapi:/openapi.json",
    )

    def users(route: str, bug_class: str) -> list[str]:
        pairs = h.surface_summary()["route_coverage"]["pairs"]
        found = [p for p in pairs if p["route"] == route and p["bug_class"] == bug_class]
        return found[0]["harness"]["users"] if found else []

    ids = [_req(h, url=url, identity="alice") for url in ("/private?id=7", "/admin")]
    assert users("GET /private", "idor") == []
    authmatrix.run_access_matrix(h, request_ids=ids, marker=PRIVATE_MARKER)
    assert users("GET /private", "idor") == ["alice", "bob"]
    # Refused without a login while the owner got in: a finished test with a clean result.
    assert users("GET /admin", "auth-bypass") == ["none"]


# ---- the user cap also holds when users is left out --------------------------


def test_matrix_user_cap_holds_when_users_is_omitted(matrix_env, tmp_path):
    _h, server, base = matrix_env
    extras = [_extra_user(i) for i in range(1, 12)]
    h = _harness(tmp_path / "many", base, [_alice(base), *extras], budget=500)
    public_id = _req(h, url="/public", identity="alice")
    before = len(server.records)
    with pytest.raises(HarnessError, match=r"11 other named users.*at most 8.*users=\["):
        authmatrix.run_access_matrix(h, request_ids=[public_id])
    assert len(server.records) == before
    # Naming up to the cap passes the check and reaches the login step.
    with pytest.raises(HarnessError, match="login failed for 'user1'"):
        authmatrix.run_access_matrix(
            h, request_ids=[public_id], users=[f"user{i}" for i in range(1, 9)]
        )


# ---- logout is never sent, wherever the request says it ----------------------


def _route(url: str, method: str = "GET", body: str | None = None, headers=None) -> dict:
    return {"url": url, "method": method, "body": body, "headers": headers or {}}


LAB = "http://127.0.0.1:9"
LOGOUT_ROUTES = (
    _route(f"{LAB}/logoff"),
    _route(f"{LAB}/account/logout.php"),
    _route(f"{LAB}/Account/LogOff"),
    _route(f"{LAB}/api/v1/auth/signOut"),
    _route(f"{LAB}/log%6Fut"),
    _route(f"{LAB}/oidc/endsession"),
    _route(f"{LAB}/index.php?action=logout"),
    _route(f"{LAB}/bye?action=logout"),
    _route(f"{LAB}/wp-login.php?action=logout&_wpnonce=ab12"),
    _route(f"{LAB}/?logout"),
    _route(f"{LAB}/?logout=1"),
    _route(f"{LAB}/?do=sign-out"),
    _route(f"{LAB}/?r=site/logout"),
    _route(f"{LAB}/?action=log%256Fut"),
    _route(f"{LAB}/account", "POST", "action=logout&csrf=1"),
    _route(f"{LAB}/account", "POST", "btnLogout=Sign+out"),
    _route(f"{LAB}/account", "POST", '{"action": "logout"}'),
    _route(f"{LAB}/account", "POST", '{"event": {"type": "LOG_OUT"}}'),
    _route(f"{LAB}/account", "POST", '{"logout": true}'),
    _route(f"{LAB}/graphql", "POST", '{"query": "mutation { logout { ok } }"}'),
    _route(f"{LAB}/graphql", "POST", '{"operationName": "SignOut", "query": "mutation A { a }"}'),
    _route(f"{LAB}/soap", "POST", "<s:Envelope><s:Body><m:Logout/></s:Body></s:Envelope>"),
    _route(f"{LAB}/soap", "POST", "<r><action>logout</action></r>"),
    _route(
        f"{LAB}/x",
        "POST",
        '--b\r\nContent-Disposition: form-data; name="op"\r\n\r\nlogout\r\n--b--',
    ),
    _route(f"{LAB}/soap", "POST", "<a/>", {"SOAPAction": '"urn:Logout"'}),
)
ORDINARY_ROUTES = (
    _route(f"{LAB}/catalogoutput"),
    _route(f"{LAB}/blog/outlet"),
    _route(f"{LAB}/logs/output"),
    _route(f"{LAB}/log?out=1"),
    _route(f"{LAB}/index.php?action=view"),
    _route(f"{LAB}/search?q=logout"),
    _route(f"{LAB}/orders?next=/logout"),
    _route(f"{LAB}/profile?returnUrl=%2Flogout"),
    _route(f"{LAB}/settings", "PUT", '{"logout_url": "/bye", "logoutTimeout": 30}'),
    _route(f"{LAB}/tickets", "POST", "title=logout+fails&message=The+logout+button+is+broken"),
    _route(
        f"{LAB}/tickets", "POST", '{"title": "logout", "body": "the page to log out of is broken"}'
    ),
    _route(f"{LAB}/graphql", "POST", '{"query": "query { orders { id } }"}'),
)


@pytest.mark.parametrize("route", LOGOUT_ROUTES, ids=lambda r: (r["body"] or r["url"])[:60])
def test_logout_requests_are_recognised(route):
    assert authmatrix._is_logout_route({"scope": {}}, route) is True


@pytest.mark.parametrize("route", ORDINARY_ROUTES, ids=lambda r: (r["body"] or r["url"])[:60])
def test_ordinary_requests_are_not_taken_for_logout(route):
    assert authmatrix._is_logout_route({"scope": {}}, route) is False


def test_configured_logout_url_with_a_query_blocks_only_that_action():
    ident = {**_extra_user(1), "logout_url": f"{LAB}/index.php?do=leave&t=1"}
    case = {"scope": {"allow": [LAB], "identities": [ident]}}
    assert authmatrix._is_logout_route(case, _route(f"{LAB}/index.php?t=1&do=leave&x=2"))
    assert not authmatrix._is_logout_route(case, _route(f"{LAB}/index.php?do=orders"))
    ident["logout_url"] = f"{LAB}/leave"
    assert authmatrix._is_logout_route(case, _route(f"{LAB}/leave/now"))
    ident["logout_url"] = f"{LAB}/?go=leave"
    assert not authmatrix._is_logout_route(case, _route(f"{LAB}/orders/1"))


def test_matrix_never_sends_a_logout_named_in_query_or_body(matrix_env):
    h, server, _base = matrix_env
    h.approve("active-tests", "Local matrix writes", approved_by="Owner")
    ids = [
        _req(h, url="/public?action=logout", identity="alice"),
        _req(h, url="/bye?action=logout", identity="alice"),
        _req(h, url="/logoff", identity="alice"),
    ]
    for body in ("action=logout", '{"action": "logout"}'):
        sent = _http_request(h, method="POST", url="/bye", body=body, identity="alice")
        ids.append(sent.split("\n")[1].split(": ", 1)[1].strip())
    public_id = _req(h, url="/public?action=view", identity="alice")
    before = len(server.records)
    out = authmatrix.run_access_matrix(h, request_ids=[*ids, public_id])
    new = [record["path"] for record in server.records[before:]]
    assert new == ["/public?action=view"] * 3
    assert out.count("logout route never sent") == len(ids)
