"""Phase 6.2 and 6.4 fixes: secrets, masking, expired sessions and matrix identities."""

from __future__ import annotations

import html
import json
import os
import threading
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, quote, urlsplit

import pytest

from kaiken import auth, authmatrix
from kaiken.authmatrix import run_access_matrix
from kaiken.errors import HarnessError
from kaiken.loop import run_loop
from kaiken.providers import ModelTurn, Provider, ToolCall
from kaiken.redact import is_identity_header, login_secrets, scrub_secret_values
from kaiken.service import Harness
from kaiken.tools import _http_request, build_tools
from kaiken.untrusted import wrap_untrusted


class _LabHandler(BaseHTTPRequestHandler):
    """Small app: form login, a session cookie, and pages set by each test."""

    def log_message(self, format, *args):
        return

    def _send(self, status, text="", headers=None, cookies=()):
        data = text.encode("utf-8")
        self.send_response(status)
        for key, value in {"Content-Type": "text/html", **(headers or {})}.items():
            self.send_header(key, value)
        for cookie in cookies:
            self.send_header("Set-Cookie", cookie)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def _handle(self):
        lab = self.server
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length).decode("utf-8") if length else ""
        path = urlsplit(self.path).path
        user = ""
        for part in (self.headers.get("Cookie") or "").split(";"):
            name, _, value = part.strip().partition("=")
            if name == "session":
                user = lab.sessions.get(value, "")
        lab.records.append((self.command, self.path, user, dict(self.headers.items()), raw))
        if path == "/login" and self.command == "GET":
            if user and lab.login_page_redirects:
                self._send(302, headers={"Location": "/home"})
                return
            self._send(200, lab.login_page)
            return
        if path == "/login":
            form = {key: values[0] for key, values in parse_qs(raw).items()}
            name = form.get("username", "")
            if form.get("password") != lab.passwords.get(name):
                self._send(401, lab.login_error(form.get("password", "")))
                return
            token = "sess" + os.urandom(12).hex()
            lab.sessions[token] = name
            lab.logins[name] = lab.logins.get(name, 0) + 1
            cookies = [f"session={token}; Path=/"] if lab.sets_cookie else []
            self._send(302, headers={"Location": "/home"}, cookies=cookies)
            return
        page = lab.pages.get(path)
        if page is None:
            self._send(404, "not found")
            return
        self._send(*page(user))

    do_GET = _handle
    do_POST = _handle
    do_HEAD = _handle


@pytest.fixture
def lab():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _LabHandler)
    server.records = []
    server.sessions = {}
    server.logins = {}
    server.passwords = {}
    server.sets_cookie = True
    server.login_page_redirects = False
    server.login_page = "<form><input name=username><input name=password type=password></form>"
    server.login_error = lambda sent: "bad login"
    server.pages = {}
    server.base = f"http://127.0.0.1:{server.server_address[1]}"
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def _lab(tmp_path, base: str, identities: list[dict], *, budget: int = 60) -> Harness:
    h = Harness(tmp_path)
    h.init()
    h.set_field("scope.authorization", "Self-owned local lab")
    h.set_field("scope.allow", [base])
    h.set_field("scope.budget", {"max_requests": budget})
    h.set_field("scope.rules", ["Local lab only"])
    h.set_field("scope.identities", json.dumps(identities))
    h.approve("http-write", "Local lab login", approved_by="Owner")
    return h


def _user(name: str = "alice", env: str = "LAB_ALICE_PW", **changes) -> dict:
    return {
        "name": name,
        "login_url": "/login",
        "fields": [
            {"name": "username", "value": name},
            {"name": "password", "env": env},
        ],
        "success": {"status": 302, "location_contains": "/home"},
        **changes,
    }


# ---- secret login fields must come from the environment ----------------------

SECRET_NAMES = (
    "pass",
    "Pass",
    "pass1",
    "userPass",
    "user_pass",
    "userpass",
    "login-pw",
    "pw",
    "psw",
    "pwd2",
    "pin",
    "PIN",
    "user[pin]",
    "pincode",
    "loginpin",
    "passcode",
    "passphrase",
    "pass_word",
    "credential",
    "credentials",
    "api_key",
    "security_answer",
)
PLAIN_NAMES = (
    "username",
    "email",
    "company",
    "remember_me",
    "submit",
    "passport_number",
    "compass",
    "shipping",
    "spinner",
    "keyboard",
    "country_code",
)


@pytest.mark.parametrize("field_name", SECRET_NAMES)
def test_literal_values_for_secret_login_fields_are_refused(field_name):
    literal = _user(
        fields=[
            {"name": "username", "value": "alice"},
            {"name": field_name, "value": "PLAINTEXT-SECRET-VALUE"},
        ]
    )
    with pytest.raises(HarnessError, match="env") as caught:
        auth.validate_identities([literal])
    assert "PLAINTEXT-SECRET-VALUE" not in str(caught.value)
    backed = _user(
        fields=[
            {"name": "username", "value": "alice"},
            {"name": field_name, "env": "LAB_ALICE_PW"},
        ]
    )
    auth.validate_identities([backed])


@pytest.mark.parametrize("field_name", PLAIN_NAMES)
def test_ordinary_login_fields_still_take_a_literal_value(field_name):
    auth.validate_identities(
        [
            _user(
                fields=[
                    {"name": field_name, "value": "plain"},
                    {"name": "password", "env": "LAB_ALICE_PW"},
                ]
            )
        ]
    )


def test_refused_literal_secret_never_reaches_the_case_file(tmp_path):
    h = _lab(tmp_path, "http://127.0.0.1:9", [_user()])
    bad = _user(
        fields=[
            {"name": "username", "value": "alice"},
            {"name": "pin", "value": "PLAINTEXT-SECRET-VALUE"},
        ]
    )
    with pytest.raises(HarnessError):
        h.set_field("scope.identities", json.dumps([bad]))
    with pytest.raises(HarnessError):
        h.add_item("scope.identities", json.dumps({**bad, "name": "bob"}))
    stored = "".join(p.read_text(encoding="utf-8") for p in (tmp_path / ".kaiken").rglob("*.json"))
    assert "PLAINTEXT-SECRET-VALUE" not in stored


def test_old_case_with_a_literal_secret_is_not_used_for_login(tmp_path):
    h = _lab(tmp_path, "http://127.0.0.1:9", [_user()])
    case = h.case()
    case["scope"]["identities"][0]["fields"][1] = {"name": "pass", "value": "old-literal"}
    h.store.save_case(case)
    result = auth.login_user(h, "alice")
    assert result.ok is False and result.step == "password"
    assert "env" in result.detail and "old-literal" not in result.text()
    assert not h.store.evidence_path().is_file()


# ---- passwords are masked wherever they can land ----------------------------

LONG_PW = "long<pass&word>\"1'/x"


def _disk(tmp_path) -> str:
    """Everything Kaiken wrote, without the random keys and encrypted cookies."""
    skipped = {"redact.key", "cookie-jars.json"}
    return "\n".join(
        path.read_text(encoding="utf-8", errors="replace")
        for path in sorted((tmp_path / ".kaiken").rglob("*"))
        if path.is_file() and path.name not in skipped
    )


def _forms(secret: str) -> dict[str, str]:
    return {
        "raw": secret,
        "html": html.escape(secret),
        "html_no_quotes": html.escape(secret, quote=False),
        "html_decimal": "".join(c if c.isalnum() else f"&#{ord(c)};" for c in secret),
        "html_hex": "".join(c if c.isalnum() else f"&#x{ord(c):02X};" for c in secret),
        "html_php": html.escape(secret).replace("&#x27;", "&#039;"),
        "url": quote(secret, safe=""),
        "url_lower": "".join(c if c.isalnum() else f"%{ord(c):02x}" for c in secret),
        "json": json.dumps(secret)[1:-1],
        "json_slash": json.dumps(secret)[1:-1].replace("/", "\\/"),
        "json_unicode": "".join(c if c.isalnum() else f"\\u{ord(c):04x}" for c in secret),
        "html_in_json": json.dumps(html.escape(secret)).replace("&", "\\u0026")[1:-1],
        "twice_html": html.escape(html.escape(secret)),
    }


@pytest.mark.parametrize("secret", [LONG_PW, "zq<7", "q&9"])
@pytest.mark.parametrize("form", sorted(_forms("x<y")))
def test_password_is_masked_in_every_encoding(monkeypatch, secret, form):
    monkeypatch.setenv("LAB_ALICE_PW", secret)
    secrets = login_secrets({"scope": {"identities": [_user()]}})
    shown = _forms(secret)[form]
    cleaned = secrets.scrub(f"wrong password: {shown} for alice")
    assert cleaned == "wrong password: [redacted] for alice"


def test_header_and_cookie_secrets_are_masked_when_html_escaped():
    shown = f"token {html.escape('tok<en&1')} end"
    assert scrub_secret_values(shown, ["tok<en&1"]) == "token [redacted] end"


@pytest.mark.parametrize("password", ["zq7", "zq7x9", "zq<7", LONG_PW])
@pytest.mark.parametrize("escape", [str, html.escape])
def test_echoed_password_stays_out_of_output_log_and_bodies(
    tmp_path, lab, monkeypatch, password, escape
):
    monkeypatch.setenv("LAB_ALICE_PW", password)
    lab.login_error = lambda sent: f"<p>invalid password: {escape(sent)}</p>"
    lab.passwords["alice"] = password + "-other"
    h = _lab(tmp_path, lab.base, [_user()])
    result = auth.login_user(h, "alice")
    assert result.ok is False
    tools = {tool.name: tool for tool in build_tools(h)}
    shown = tools["http_body"].handler(request_id="REQ-2")
    found = tools["http_body"].handler(request_id="REQ-2", pattern="invalid")
    history = tools["http_history"].handler()
    blob = "\n".join((result.text(), shown, found, history, _disk(tmp_path)))
    assert "invalid password: [redacted]" in shown
    assert password not in blob and html.escape(password) not in blob


def test_password_on_a_later_page_is_masked_for_every_identity(tmp_path, lab, monkeypatch):
    monkeypatch.setenv("LAB_ALICE_PW", LONG_PW)
    monkeypatch.setenv("LAB_BOB_PW", "zq7")
    lab.passwords.update(alice=LONG_PW, bob="zq7")
    leak = json.dumps({"alice": LONG_PW, "bob": "zq7", "sku": "zq7000", "note": "ok"})
    lab.pages["/debug"] = lambda user: (
        200,
        leak,
        {"Content-Type": "application/json", "X-Debug": "bob:zq7", "Location": "/x?pw=zq7&n=1"},
    )
    h = _lab(tmp_path, lab.base, [_user(), _user("bob", "LAB_BOB_PW")])
    tools = {tool.name: tool for tool in build_tools(h)}
    outs = [_http_request(h, url="/debug", identity=who) for who in ("alice", "bob", "none")]
    outs.append(tools["http_body"].handler(request_id="REQ-3"))
    outs.append(tools["http_history"].handler(query="debug"))
    h.approve("active-tests", "Local lab", approved_by="Owner")
    outs.append(tools["http_batch"].handler(requests=[{"url": "/debug", "identity": "bob"}]))
    blob = "\n".join([*outs, _disk(tmp_path)])
    assert LONG_PW not in blob and json.dumps(LONG_PW)[1:-1] not in blob
    assert '"zq7"' not in blob and "bob:zq7" not in blob and "pw=zq7" not in blob
    # A longer word that only contains the short password is left alone.
    assert "zq7000" in outs[0] and '"note": "ok"' in outs[0]


@pytest.mark.parametrize("password", ["web", "test", "admin1", "1234"])
def test_short_password_leaves_unrelated_text_alone(monkeypatch, password):
    monkeypatch.setenv("LAB_ALICE_PW", password)
    secrets = login_secrets({"scope": {"identities": [_user()]}})
    text = (
        f"x{password}y {password}s /{password}/page /api/{password} {password}.example.test "
        f"id-{password} {password}_id C:\\work\\{password} http://127.0.0.1:{password}0/ http://127.0.0.1:{password}"
    )
    if not password.isdigit():
        text = text.rsplit(" ", 1)[0]
    assert secrets.scrub(text) == text
    assert secrets.scrub(f"Your password is {password}.") == "Your password is [redacted]."
    assert secrets.scrub(f'{{"p":"{password}"}}') == '{"p":"[redacted]"}'
    assert json.loads(secrets.scrub(f'{{"p": {password}, "q": 2}}') if password == "1234" else "1")


def test_password_equal_to_a_public_name_is_masked_only_as_a_password(monkeypatch):
    monkeypatch.setenv("LAB_ALICE_PW", "alice")
    secrets = login_secrets({"scope": {"identities": [_user()]}})
    page = 'Welcome alice, <a href="/users/alice">alice</a> {"username": "alice"}'
    assert secrets.scrub(page) == page
    assert secrets.scrub('{"password": "alice"}') == '{"password": "[redacted]"}'
    assert secrets.scrub("password=alice&user=alice") == "password=[redacted]&user=alice"
    field = '<input type="password" name="p" value="alice">'
    assert secrets.scrub(field) == '<input type="password" name="p" value="[redacted]">'


@pytest.mark.parametrize("password", ["a", "1", "ok"])
def test_one_or_two_character_password_does_not_shred_pages(monkeypatch, password):
    monkeypatch.setenv("LAB_ALICE_PW", password)
    secrets = login_secrets({"scope": {"identities": [_user()]}})
    page = f'{password} is a word, page {password} of 3, {{"id": "{password}"}}'
    assert secrets.scrub(page) == page
    assert secrets.scrub(f"password: {password}") == "password: [redacted]"
    # Right after sending it, the login answer is the one place where any echo is the secret.
    assert secrets.scrub(f"you sent {password}", login_step=True) == "you sent [redacted]"


def test_username_from_the_environment_is_not_treated_as_a_password(monkeypatch):
    monkeypatch.setenv("LAB_ALICE_USER", "alice-login")
    monkeypatch.setenv("LAB_ALICE_PW", "s3cret-value")
    ident = _user(
        fields=[
            {"name": "username", "env": "LAB_ALICE_USER"},
            {"name": "password", "env": "LAB_ALICE_PW"},
        ]
    )
    secrets = login_secrets({"scope": {"identities": [ident]}})
    assert secrets.scrub("alice-login s3cret-value") == "alice-login [redacted]"
    assert "s3cret-value" not in repr(secrets)


def test_password_stays_out_of_case_report_and_runs(tmp_path, lab, monkeypatch):
    monkeypatch.setenv("LAB_ALICE_PW", LONG_PW)
    monkeypatch.setenv("LAB_BOB_PW", "zq7")
    h = _lab(tmp_path, lab.base, [_user(), _user("bob", "LAB_BOB_PW")])
    escaped = html.escape(LONG_PW)
    h.add_hypothesis(
        title=f"Reset page shows {LONG_PW}",
        bug_class="information disclosure",
        target="GET /reset",
        why=f"The page prints {escaped} and zq7.",
        impact="Takes over bob: password zq7",
        test_plan="Open the page.",
    )
    h.set_field("report.summary", f"The page prints {escaped} and zq7.")

    class _Provider(Provider):
        def __init__(self):
            super().__init__("scripted-test")
            self.seen: list[str] = []

        def first_turn(self, *, system, user, tools):
            self.seen.append(user)
            (tmp_path / "notes.txt").write_text(f"bob zq7\nalice {LONG_PW}", encoding="utf-8")
            call = ToolCall(id="c1", name="read_file", arguments={"path": "notes.txt"})
            return ModelTurn(text=f"I saw {escaped}", tool_calls=[call])

        def next_turn(self, *, results, tools):
            self.seen.extend(item.output for item in results)
            return ModelTurn(text="Done, bob uses zq7")

        def note(self, *, text, tools):
            return ModelTurn(text="")

    provider = _Provider()
    run_loop(h, provider, f"Look at bob zq7 and {LONG_PW}", sandbox_enabled=False, max_turns=3)
    exported = [h.export(f"out.{fmt}", fmt).read_text("utf-8") for fmt in ("md", "json", "html")]
    blob = "\n".join([h.report_markdown(), *exported, *provider.seen, _disk(tmp_path)])
    for form in _forms(LONG_PW).values():
        assert form not in blob
    assert "zq7" not in blob
    case = h.case()
    assert case["scope"]["identities"] == [_user(), _user("bob", "LAB_BOB_PW")]
    assert case["scope"]["allow"] == [lab.base]


def test_ordinary_word_as_password_does_not_rewrite_the_case(tmp_path, monkeypatch):
    monkeypatch.setenv("LAB_ALICE_PW", "active")
    h = _lab(tmp_path, "http://127.0.0.1:9", [_user()])
    h.add_hypothesis(
        title="Title with active inside",
        bug_class="access control",
        target="GET /active",
        why='The page prints {"p":"active"} and password=active.',
        impact="Reads data. The password is active.",
        test_plan="Use an active session.",
        risk="active",
    )
    hyp = h.case()["hypotheses"][0]
    assert hyp["risk"] == "active" and hyp["target"] == "GET /active"
    assert hyp["title"] == "Title with active inside"
    assert hyp["test_plan"] == "Use an active session."
    assert hyp["why"].startswith('The page prints {"p":"[redacted]"} and ')
    assert "active" not in hyp["why"] and "ac[masked" not in hyp["why"]
    assert hyp["impact"] == "Reads data. The password is [redacted]."
    # The same word in text from the target is masked, because it may be the echo.
    page = wrap_untrusted("Sorry, active was refused")
    assert "Sorry, [redacted] was refused" in h.store.scrub(page)


# ---- an expired session is renewed once, a real denial is not ---------------


def _member_page(lab, text: str = "home of"):
    """A page that sends visitors without a live session to the login form."""
    return lambda user: (
        (200, f"{text} {user}") if user else (302, "", {"Location": "/login?next=/home"})
    )


def _paths(lab, path: str) -> list[str]:
    return [user for _method, target, user, _h, _b in lab.records if urlsplit(target).path == path]


@pytest.fixture
def alice(tmp_path, lab, monkeypatch):
    monkeypatch.setenv("LAB_ALICE_PW", "alice-pass-1")
    lab.passwords["alice"] = "alice-pass-1"
    return _lab(tmp_path, lab.base, [_user()])


def test_expired_session_that_redirects_to_login_is_renewed_once(alice, lab):
    lab.pages["/home"] = _member_page(lab)
    assert "home of alice" in _http_request(alice, url="/home", identity="alice")
    lab.sessions.clear()
    text = _http_request(alice, url="/home", identity="alice")
    assert "home of alice" in text
    assert "logged in again" in text and "retried once" in text
    assert lab.logins["alice"] == 2
    assert _paths(lab, "/home") == ["alice", "", "alice"]


@pytest.mark.parametrize(
    "answer",
    [
        (302, "", {"Location": "/login"}),
        (303, "", {"Location": "http://HOST/login?next=%2Fhome"}),
        (302, "", {"Location": "/?page=login"}),
        (302, "", {"Location": "/users/sign_in"}),
        (302, "", {"Location": "/session-expired"}),
        (401, "no"),
        (440, "login timeout"),
        (403, "Your session has expired. Please log in again."),
        (403, '{"detail": "Authentication credentials were not provided."}'),
        (403, "no", {"WWW-Authenticate": "Bearer"}),
        (200, "<form><input name=username><input type=password name=password></form>"),
    ],
)
def test_each_sign_of_an_expired_session_renews_it(alice, lab, answer):
    status, body, *rest = answer
    headers = {k: v.replace("http://HOST", lab.base) for k, v in (rest or [{}])[0].items()}
    lab.pages["/home"] = lambda user: (200, "home") if user else (status, body, headers)
    _http_request(alice, url="/home", identity="alice")
    lab.sessions.clear()
    assert "HTTP 200" in _http_request(alice, url="/home", identity="alice")
    assert lab.logins["alice"] == 2 and _paths(lab, "/home") == ["alice", "", "alice"]


@pytest.mark.parametrize(
    "answer",
    [
        (403, "forbidden"),
        (403, '{"error": "You need the admin role. Contact support to login as admin."}'),
        (302, "", {"Location": "/home"}),
        (302, "", {"Location": "/admin/"}),
        (404, "not found"),
        (200, "<form>Change it: <input type=password name=new_password></form>"),
    ],
)
def test_a_real_answer_for_a_logged_in_user_does_not_log_in_again(alice, lab, answer):
    lab.pages["/admin"] = lambda user: answer
    for _ in range(3):
        text = _http_request(alice, url="/admin", identity="alice")
        assert f"HTTP {answer[0]}" in text and "logged in again" not in text
    assert lab.logins["alice"] == 1
    assert _paths(lab, "/admin") == ["alice"] * 3


def test_bare_403_renews_only_a_page_this_session_could_open(alice, lab):
    lab.pages["/data"] = lambda user: (200, "data") if user else (403, "forbidden")
    _http_request(alice, url="/data", identity="alice")
    lab.sessions.clear()
    assert "HTTP 200" in _http_request(alice, url="/data", identity="alice")
    assert lab.logins["alice"] == 2


def test_denials_that_look_like_expiry_do_not_cause_a_login_loop(alice, lab):
    # Some apps answer 401, or send a logged-in user to the login page, when access is denied.
    lab.pages["/a"] = lambda user: (401, "no")
    lab.pages["/b"] = lambda user: (302, "", {"Location": "/login?next=/b"})
    texts = [_http_request(alice, url=path, identity="alice") for path in ("/a", "/b") * 5]
    assert lab.logins["alice"] == 2
    assert "HTTP 401" in texts[0] and "HTTP 302" in texts[1]
    assert "still" in texts[0] and "refused" in texts[0]
    # login (2) + 10 pages + one renewal (2) and its retry (1)
    assert alice.case()["usage"]["http_requests"] == 15


def test_session_that_dies_on_every_request_stops_costing_logins(alice, lab):
    def page(user):
        lab.sessions.clear()
        return (200, "once") if user else (401, "expired")

    lab.pages["/once"] = page
    for _ in range(12):
        _http_request(alice, url="/once", identity="alice")
    assert lab.logins["alice"] <= 1 + auth.MAX_RENEWALS_PER_WINDOW


def test_renewal_is_skipped_when_the_budget_cannot_pay_for_it(alice, lab):
    lab.pages["/home"] = _member_page(lab)
    _http_request(alice, url="/home", identity="alice")
    lab.sessions.clear()
    used = alice.case()["usage"]["http_requests"]
    alice.set_field("scope.budget", {"max_requests": used + 3})
    text = _http_request(alice, url="/home", identity="alice")
    assert "HTTP 302" in text and "budget" in text
    assert lab.logins["alice"] == 1
    assert alice.case()["usage"]["http_requests"] == used + 1


def test_refused_password_is_not_tried_again_until_it_changes(alice, lab, monkeypatch):
    lab.pages["/home"] = _member_page(lab)
    monkeypatch.setenv("LAB_ALICE_PW", "wrong-password")
    for _ in range(4):
        with pytest.raises(HarnessError, match="login failed for alice"):
            _http_request(alice, url="/home", identity="alice")
    assert [m for m, target, *_ in lab.records if target == "/login"] == ["GET", "POST"]
    assert auth.login_user(alice, "alice").ok is False  # a direct http_login still tries
    monkeypatch.setenv("LAB_ALICE_PW", "alice-pass-1")
    assert "home of alice" in _http_request(alice, url="/home", identity="alice")


def test_login_that_sets_no_cookie_fails_clearly_and_once(alice, lab):
    lab.pages["/home"] = _member_page(lab)
    lab.sets_cookie = False
    for _ in range(3):
        with pytest.raises(HarnessError, match="cookie"):
            _http_request(alice, url="/home", identity="alice")
    assert lab.logins["alice"] == 1


def test_login_starts_clean_when_the_old_session_still_works(alice, lab):
    lab.login_page_redirects = True
    assert auth.login_user(alice, "alice").ok
    assert auth.login_user(alice, "alice").ok
    assert lab.logins["alice"] == 2


def test_failed_renewal_page_keeps_the_saved_session(alice, lab):
    lab.pages["/home"] = _member_page(lab)
    assert auth.login_user(alice, "alice").ok
    lab.login_page = "down"
    lab.login_page_redirects = False
    broken = {**_user(), "login_url": "/missing"}
    alice.set_field("scope.identities", json.dumps([broken]))
    assert auth.login_user(alice, "alice").ok is False
    assert auth.session_ready(alice, alice.case(), "alice")


def test_write_sent_to_the_login_page_is_not_sent_twice(alice, lab):
    lab.pages["/pay"] = lambda user: (302, "", {"Location": "/login"})
    alice.approve("write-tests", "Local lab", approved_by="Owner")
    text = _http_request(alice, method="POST", url="/pay", body="n=1", identity="alice")
    assert "http_login" in text
    assert _paths(lab, "/pay") == ["alice"] and lab.logins["alice"] == 1


def test_two_parallel_requests_share_one_renewal(alice, lab):
    lab.pages["/home"] = _member_page(lab)
    _http_request(alice, url="/home", identity="alice")
    lab.sessions.clear()
    with ThreadPoolExecutor(max_workers=2) as pool:
        jobs = [
            pool.submit(
                _http_request, alice.for_case(alice.case()["id"]), url="/home", identity="alice"
            )
            for _ in range(2)
        ]
        texts = [job.result() for job in jobs]
    assert all("home of alice" in text for text in texts)
    assert lab.logins["alice"] == 2


def test_batch_says_when_a_session_looks_expired(alice, lab):
    lab.pages["/home"] = _member_page(lab)
    _http_request(alice, url="/home", identity="alice")
    lab.sessions.clear()
    alice.approve("active-tests", "Local lab", approved_by="Owner")
    tools = {tool.name: tool for tool in build_tools(alice)}
    text = tools["http_batch"].handler(requests=[{"url": "/home", "identity": "alice"}])
    assert "expired" in text and "http_login" in text
    assert lab.logins["alice"] == 1


def test_saved_session_is_never_sent_for_another_identity(alice, lab):
    lab.pages["/home"] = _member_page(lab)
    _http_request(alice, url="/home", identity="alice")
    with pytest.raises(HarnessError, match="session"):
        _http_request(alice, url="/home", identity="operator", cookie_jar="user-alice")
    tools = {tool.name: tool for tool in build_tools(alice)}
    text = tools["http_replay"].handler(request_id="REQ-3", identity="none")
    assert "HTTP 302" in text
    assert _paths(lab, "/home")[-1] == ""


# ---- access matrix: expired sessions, request counts and owner headers ------

ALICE_RECORD = '{"owner": "alice", "note": "private-to-alice"}'


@pytest.fixture
def pair(tmp_path, lab, monkeypatch):
    """Alice and Bob, both logged in, on an app where any member can read /secret."""
    monkeypatch.setenv("LAB_ALICE_PW", "alice-pass-1")
    monkeypatch.setenv("LAB_BOB_PW", "bob-pass-22")
    lab.passwords.update(alice="alice-pass-1", bob="bob-pass-22")
    lab.pages["/secret"] = lambda user: (200, ALICE_RECORD) if user else (401, "log in")
    h = _lab(tmp_path, lab.base, [_user(), _user("bob", "LAB_BOB_PW")], budget=200)
    assert auth.login_user(h, "alice").ok and auth.login_user(h, "bob").ok
    return h


def _record(h, url: str, **kwargs) -> str:
    text = _http_request(h, url=url, identity="alice", **kwargs)
    return text.split("Request ID: ", 1)[1].split("\n", 1)[0].strip()


def _expire(lab, user: str) -> None:
    for token in [key for key, name in lab.sessions.items() if name == user]:
        del lab.sessions[token]


def _used(h) -> int:
    return h.case()["usage"]["http_requests"]


def _line(out: str, path: str) -> str:
    return next(line for line in out.splitlines() if f" {path} [" in line)


def test_matrix_renews_an_expired_user_and_sees_the_owner_data(pair, lab):
    rid = _record(pair, "/secret")
    _expire(lab, "bob")
    used = _used(pair)
    out = run_access_matrix(pair, request_ids=[rid])
    assert "bob=got_owner_data" in _line(out, "/secret")
    assert "none=refused" in _line(out, "/secret")
    assert lab.logins == {"alice": 1, "bob": 2}
    assert [lead["user"] for lead in pair.case()["leads"]] == ["bob"]
    # Three planned requests, then two for the login and one for the repeat. All are counted.
    assert _used(pair) - used == 6
    assert _paths(lab, "/secret")[-4:] == ["alice", "", "", "bob"]


@pytest.mark.parametrize(
    "visitor",
    [
        (401, "log in"),
        (403, "forbidden"),
        (302, "", {"Location": "/login"}),
        (302, "", {"Location": "/welcome"}),
        (200, "please become a member"),
    ],
)
def test_matrix_finds_an_expired_session_behind_any_visitor_answer(pair, lab, visitor):
    lab.pages["/secret"] = lambda user: (200, ALICE_RECORD) if user else visitor
    rid = _record(pair, "/secret")
    _expire(lab, "bob")
    out = run_access_matrix(pair, request_ids=[rid])
    assert "bob=got_owner_data" in _line(out, "/secret")
    assert lab.logins["bob"] == 2


@pytest.mark.parametrize("denial", [(401, "no"), (403, "no"), (302, "", {"Location": "/login"})])
def test_matrix_records_a_real_denial_as_refused_without_login_loops(pair, lab, denial):
    for path in ("/a", "/b", "/c", "/d"):
        lab.pages[path] = lambda user: (200, "alice only") if user == "alice" else denial
    ids = [_record(pair, path) for path in ("/a", "/b", "/c", "/d")]
    out = run_access_matrix(pair, request_ids=ids)
    for path in ("/a", "/b", "/c", "/d"):
        assert "bob=refused" in _line(out, path)
    assert lab.logins["bob"] <= 2 and lab.logins["alice"] == 1
    assert not pair.case().get("leads")


def test_matrix_keeps_a_plain_403_for_a_live_user_without_a_new_login(pair, lab):
    lab.pages["/own"] = lambda user: (
        (200, "alice only") if user == "alice" else (403, f"no access for {user}")
    )
    out = run_access_matrix(pair, request_ids=[_record(pair, "/own")])
    assert "bob=refused" in _line(out, "/own")
    assert lab.logins == {"alice": 1, "bob": 1}


def test_matrix_renews_an_expired_owner(pair, lab):
    lab.pages["/secret"] = lambda user: (200, ALICE_RECORD) if user else (403, "forbidden")
    rid = _record(pair, "/secret")
    _expire(lab, "alice")
    out = run_access_matrix(pair, request_ids=[rid])
    assert "owner=200" in _line(out, "/secret") and "bob=got_owner_data" in _line(out, "/secret")
    assert lab.logins == {"alice": 2, "bob": 1}


def test_matrix_renewal_uses_one_login_for_all_routes(pair, lab):
    for path in ("/a", "/b", "/c"):
        lab.pages[path] = lambda user: (200, ALICE_RECORD) if user else (401, "log in")
    ids = [_record(pair, path) for path in ("/a", "/b", "/c")]
    _expire(lab, "bob")
    out = run_access_matrix(pair, request_ids=ids)
    assert out.count("bob=got_owner_data") == 3
    assert lab.logins["bob"] == 2


def test_matrix_calls_an_expired_user_unclear_when_nothing_is_left_to_renew(pair, lab):
    rid = _record(pair, "/secret")
    _expire(lab, "bob")
    pair.set_field("scope.budget", {"max_requests": _used(pair) + 4})
    out = run_access_matrix(pair, request_ids=[rid])
    assert "bob=unclear" in _line(out, "/secret") and "bob=refused" not in out
    assert "budget" in out and "http_login(user='bob')" in out
    assert lab.logins["bob"] == 1


def test_matrix_keeps_a_lead_when_a_page_only_lacks_the_login_marker(pair, lab):
    marked = {"status": 302, "location_contains": "/home", "body_contains": "Sign out"}
    page = f"<html>{ALICE_RECORD}</html>"
    lab.pages["/secret"] = lambda user: (200, page) if user else (401, "log in")
    rid = _record(pair, "/secret")
    users = [_user(success=marked), _user("bob", "LAB_BOB_PW", success=marked)]
    pair.set_field("scope.identities", json.dumps(users))
    pair.set_field("scope.budget", {"max_requests": _used(pair) + 3})
    out = run_access_matrix(pair, request_ids=[rid])
    assert "bob=got_owner_data" in _line(out, "/secret")


def test_matrix_never_passes_its_request_cap_with_renewals(pair, lab, monkeypatch):
    rid = _record(pair, "/secret")
    _expire(lab, "bob")
    monkeypatch.setattr(authmatrix, "MAX_MATRIX_REQUESTS", 5)
    used = _used(pair)
    out = run_access_matrix(pair, request_ids=[rid])
    assert _used(pair) - used <= 5
    assert "bob=unclear" in _line(out, "/secret")


def test_matrix_counts_first_logins_in_its_cap(tmp_path, lab, monkeypatch):
    monkeypatch.setenv("LAB_ALICE_PW", "alice-pass-1")
    lab.passwords.update(alice="alice-pass-1", bob="alice-pass-1")
    lab.pages["/secret"] = lambda user: (200, ALICE_RECORD)
    h = _lab(tmp_path, lab.base, [_user(), _user("bob")], budget=200)
    rid = _record(h, "/secret")
    monkeypatch.setattr(authmatrix, "MAX_MATRIX_REQUESTS", 4)
    before = len(lab.records)
    with pytest.raises(HarnessError, match="to log in 1 user"):
        run_access_matrix(h, request_ids=[rid])
    assert len(lab.records) == before


def test_matrix_stops_asking_after_a_refused_renewal(pair, lab, monkeypatch):
    for path in ("/a", "/b", "/c"):
        lab.pages[path] = lambda user: (200, ALICE_RECORD) if user else (401, "log in")
    ids = [_record(pair, path) for path in ("/a", "/b", "/c")]
    _expire(lab, "bob")
    monkeypatch.setenv("LAB_BOB_PW", "no-longer-right")
    out = run_access_matrix(pair, request_ids=ids)
    posts = [
        body for method, path, _u, _h, body in lab.records if (method, path) == ("POST", "/login")
    ]
    assert sum("username=bob" in body for body in posts) == 2  # the first login and one renewal
    assert "bob=refused" not in out and "login failed for 'bob'" in out
    assert "no-longer-right" not in out


def test_matrix_write_is_repeated_once_after_an_expired_session(pair, lab):
    pair.approve("write-tests", "Local lab", approved_by="Owner")
    lab.pages["/items"] = lambda user: (
        (201, "made") if user == "bob" else (401, "log in") if not user else (403, "read only")
    )
    rid = _record(pair, "/items", method="POST", body="n=1")
    _expire(lab, "bob")
    before = len(_paths(lab, "/items"))
    out = run_access_matrix(pair, request_ids=[rid])
    assert _paths(lab, "/items")[before:] == ["alice", "", "", "bob"]
    assert "first accepted write by bob" in out


def test_matrix_sends_owner_headers_only_as_the_owner(pair, lab):
    lab.pages["/me"] = lambda user: (200, "page")
    headers = {
        "X-User": "alice",
        "X-Role": "admin",
        "X-Admin": "1",
        "X-Acting-Person": "alice",
        "X-Tenant-Id": "t-1",
        "Accept": "application/json",
    }
    rid = _record(pair, "/me", headers=headers)
    before = len(lab.records)
    out = run_access_matrix(
        pair, request_ids=[rid], default_headers={"X-Remote-User": "root", "X-Program": "lab"}
    )
    sent = [{k.lower(): v for k, v in record[3].items()} for record in lab.records[before:]]
    assert [record[2] for record in lab.records[before:]] == ["alice", "", "bob"]
    owner, *others = sent
    assert owner["x-user"] == "alice" and owner["x-role"] == "admin" and owner["x-admin"] == "1"
    for seen in others:
        assert not {"x-user", "x-role", "x-admin", "x-acting-person", "x-remote-user"} & set(seen)
        assert seen["x-tenant-id"] == "t-1" and seen["accept"] == "application/json"
    assert "cookie" not in sent[1]
    assert "Sent only as alice" in out and "X-Role" in out
    # The recording keeps the header, because the owner really sent it.
    assert '"X-Role": "admin"' in pair.store.evidence_path().read_text(encoding="utf-8")


def test_replay_as_someone_else_drops_the_first_users_headers(pair, lab):
    lab.pages["/me"] = lambda user: (200, "page")
    rid = _record(pair, "/me", headers={"X-User": "alice", "Accept": "text/plain"})
    replay = {tool.name: tool for tool in build_tools(pair)}["http_replay"].handler
    text = replay(request_id=rid, identity="bob")
    sent = {k.lower(): v for k, v in lab.records[-1][3].items()}
    assert lab.records[-1][2] == "bob" and "x-user" not in sent and sent["accept"] == "text/plain"
    assert "X-User" in text and "Not sent as bob" in text
    replay(request_id=rid)
    assert lab.records[-1][2] == "alice"
    assert {k.lower(): v for k, v in lab.records[-1][3].items()}["x-user"] == "alice"
    replay(request_id=rid, identity="bob", headers={"X-User": "alice"})
    assert {k.lower(): v for k, v in lab.records[-1][3].items()}["x-user"] == "alice"


@pytest.mark.parametrize(
    "name", ["X-User", "X-User-Id", "X-Role", "X-Admin", "X-Forwarded-Email", "Remote-User", "From"]
)
def test_identity_headers_are_recognised(name):
    assert is_identity_header(name)


@pytest.mark.parametrize(
    "name",
    [
        "User-Agent",
        "Sec-Fetch-User",
        "X-Tenant-Id",
        "X-Requested-With",
        "Accept-Language",
        "Origin",
    ],
)
def test_other_headers_are_not_identity_headers(name):
    assert not is_identity_header(name)
