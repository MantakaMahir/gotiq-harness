"""Harmless apps that answer oddly. No checker class may call any of them confirmed.

Each class also has a real bug next to it, so the stricter check still finds real problems.
"""

from __future__ import annotations

import html
import itertools
import json
import random
import re
import sqlite3
import threading
import time
import urllib.request
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

import pytest

from kaiken import checkers
from kaiken.checkers import (
    CHECKERS,
    _holds_any_number,
    _page_problem,
    _same_page,
    _Step,
    run_checker,
)
from kaiken.errors import HarnessError
from kaiken.gates import prove_evidence
from kaiken.oob import OutOfBandListener
from kaiken.service import Harness
from kaiken.tools import HttpOutcome, ToolOptions

PASSWD = "root:x:0:0:root:/root:/bin/bash\n"
# app(path, value) -> (status, body) or (status, body, headers)
App = Callable[[str, str], tuple]


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        return

    def do_GET(self) -> None:
        parts = urlsplit(self.path)
        query = parse_qs(parts.query, keep_blank_values=True)
        self.server.records.append(self.path)  # type: ignore[attr-defined]
        status, body, *rest = self.server.app(  # type: ignore[attr-defined]
            parts.path, query.get("q", [""])[0]
        )
        data = body.encode("utf-8")
        self.send_response(status)
        for name, value in (rest[0] if rest else {}).items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


@pytest.fixture
def lab(tmp_path):
    """Run one checker against one small app and return its result."""
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    server.records = []  # type: ignore[attr-defined]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    harness = Harness(tmp_path)
    harness.init(track="bounty", mode="pro")
    harness.set_field("scope.authorization", "Self-owned local test range")
    harness.set_field("scope.allow", [base])
    harness.set_field("scope.budget", {"max_requests": 200})
    harness.set_field("scope.rules", ["Read-only tests on the local lab"])
    harness.approve("active-tests", "Lab active tests approved", approved_by="Owner")

    def run(app: App, checker: str, path: str = "/item?q=1", *, options=None, **kwargs) -> dict:
        server.app = app  # type: ignore[attr-defined]
        server.records.clear()  # type: ignore[attr-defined]
        if checker != "path_bypass":
            kwargs.setdefault("param", "q")
        opts = options or ToolOptions()
        return json.loads(run_checker(harness, opts, checker=checker, url=base + path, **kwargs))

    run.harness, run.records, run.base = harness, server.records, base  # type: ignore[attr-defined]
    try:
        yield run
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


# ---- SQL injection ----------------------------------------------------------


def _quote_filter(path: str, value: str) -> tuple:
    if "'" in value:
        return 400, "Request blocked: this looks like SQL syntax."
    return 200, f"Results for {html.escape(value)}"


def _sql_help_search(path: str, value: str) -> tuple:
    if "'" in value:
        return 200, "<h1>Help</h1>You have an error in your SQL syntax: how to fix it"
    return 200, "<h1>Help</h1>No articles"


def _strips_punctuation(path: str, value: str) -> tuple:
    return 200, "You searched for " + re.sub(r"['|]", "", value)


def _search_syntax(path: str, value: str) -> tuple:
    if value.count("'") % 2:
        return 400, "Unclosed quotation mark in your search"
    return 200, "No results"


def _typed_parameter(path: str, value: str) -> tuple:
    # A safe, parameterised query on a number column. The database refuses the text as a number.
    if not value.isdigit():
        return 500, f'invalid input syntax for type integer: "{value}"'
    return 200, "One result"


@pytest.mark.parametrize(
    "app", [_quote_filter, _sql_help_search, _strips_punctuation, _search_syntax, _typed_parameter]
)
def test_sqli_is_not_confirmed_by_a_page_that_reacts_to_quotes(lab, app):
    assert lab(app, "sqli")["verdict"] == "not_confirmed"


@pytest.mark.parametrize("period", [2, 3, 4, 5, 6])
def test_sqli_is_not_confirmed_by_a_page_that_rotates_its_content(lab, period):
    tips = itertools.cycle(f"<p>Tip number {chr(65 + i)}</p>" for i in range(period))
    assert lab(lambda path, value: (200, next(tips)), "sqli")["verdict"] != "confirmed"


def test_sqli_is_not_confirmed_by_a_length_limit(lab):
    # The false condition may not be longer than the true one, or a limit alone tells them apart.
    seen: set[int] = set()

    def app(path: str, value: str) -> tuple:
        if " AND " in value:
            seen.add(len(value))
        return (400, "Value too long") if len(value) > 40 else (200, "ok")

    assert lab(app, "sqli")["verdict"] != "confirmed"
    assert len(seen) == 1


def _database(value: str) -> list[tuple]:
    """A real injectable query: the value is joined into the SQL text."""
    db = sqlite3.connect(":memory:")
    db.execute("CREATE TABLE items (id TEXT, name TEXT)")
    db.execute("INSERT INTO items VALUES ('1', 'alpha')")
    try:
        return db.execute(f"SELECT name FROM items WHERE id = '{value}'").fetchall()
    finally:
        db.close()


def test_sqli_real_database_error_still_confirms(lab):
    def app(path: str, value: str) -> tuple:
        try:
            return 200, json.dumps(_database(value))
        except sqlite3.Error as exc:
            return 500, f"sqlite3.OperationalError: {exc}"

    result = lab(app, "sqli")
    assert result["verdict"] == "confirmed" and "error-based" in result["reason"]


def test_sqli_real_blind_database_still_confirms(lab):
    def app(path: str, value: str) -> tuple:
        try:
            rows = _database(value)
        except sqlite3.Error:
            rows = []
        # The tested value 1 is also in the page, as in <h1>.
        return 200, "<h1>Item</h1>" + ("<li>In stock</li>" if rows else "<p>Nothing here</p>")

    result = lab(app, "sqli")
    assert result["verdict"] == "confirmed" and "boolean" in result["reason"]
    assert len(result["requests"]) == 20


def test_sqli_real_union_answer_still_confirms(lab):
    def app(path: str, value: str) -> tuple:
        try:
            return 200, json.dumps([row for row in _database(value) if row[0] != "alpha"])
        except sqlite3.Error:
            return 200, "[]"

    result = lab(app, "sqli")
    assert result["verdict"] == "confirmed" and "UNION" in result["reason"]


def test_sqli_is_not_confirmed_by_a_busy_database(lab):
    answers = itertools.cycle(["ok", "sqlite3.OperationalError: database is locked"] + ["ok"] * 4)
    assert lab(lambda path, value: (200, next(answers)), "sqli")["verdict"] != "confirmed"


# ---- template injection -----------------------------------------------------


def _every_six_digit_number() -> str:
    """A digit stream that holds every number of up to six digits (a de Bruijn sequence)."""
    seen, out, state = bytearray(10**6), ["000000"], 0
    seen[0] = 1
    while True:
        tail = (state % 100_000) * 10
        state = next((tail + d for d in range(9, -1, -1) if not seen[tail + d]), -1)
        if state < 0:
            return "".join(out)
        seen[state] = 1
        out.append(str(state % 10))


def test_ssti_is_not_confirmed_by_a_page_full_of_numbers(lab):
    dump = _every_six_digit_number()

    def app(path: str, value: str) -> tuple:
        # An error page with a long dump, shown only for unusual characters.
        return (200, dump) if re.search(r"[{$<#]", value) else (200, "ok")

    assert lab(app, "ssti")["verdict"] != "confirmed"


def test_ssti_decoys_ignore_digits_inside_the_real_product(monkeypatch):
    # 100 * 123 = 12300 is part of 612300, which is the answer itself and no other number.
    monkeypatch.setattr("kaiken.checkers._random_factors", lambda: (100, 123))
    assert _holds_any_number("Hello 612300", 612300) is False
    assert _holds_any_number("Hello 612300, order 12300", 612300) is True


def test_ssti_real_bug_still_confirms_on_a_page_with_some_numbers(lab):
    def app(path: str, value: str) -> tuple:
        match = re.fullmatch(r"\$\{(\d+)\*(\d+)\}", value)
        text = str(int(match[1]) * int(match[2])) if match else value
        return 200, f"Order 48213, total 1999. Hello {text}"

    assert lab(app, "ssti")["verdict"] == "confirmed"


# ---- path traversal ---------------------------------------------------------


def test_path_traversal_is_not_confirmed_by_a_page_about_the_file(lab):
    def app(path: str, value: str) -> tuple:
        if "etc/passwd" in unquote(value):
            return 200, f"<h1>About /etc/passwd</h1><pre>{PASSWD}</pre>"
        return 200, "No such article"

    assert lab(app, "path_traversal")["verdict"] == "not_confirmed"


def test_path_traversal_refuses_a_signature_the_payload_itself_matches(lab):
    for signature in ("secret", ".*", r"\.\./", "%2e"):
        with pytest.raises(HarnessError, match="file_signature"):
            lab(
                lambda path, value: (404, f"Cannot open {value}"),
                "path_traversal",
                file_path="/srv/secret.txt",
                file_signature=signature,
            )
    assert lab.records == []


# ---- timing -----------------------------------------------------------------


@pytest.mark.parametrize("slow", [0.6, 1.0])
def test_timing_is_not_confirmed_by_a_fixed_pause(lab, slow):
    # A tarpit that slows every request with a non-zero number, always by the same time.
    def app(path: str, value: str) -> tuple:
        if re.search(r"SLEEP\((?!0\))", value):
            time.sleep(slow)
        return 200, "ok"

    assert lab(app, "timing", delay=0.6)["verdict"] == "unclear"


def test_timing_real_bug_follows_two_different_delays(lab):
    def app(path: str, value: str) -> tuple:
        match = re.search(r"SLEEP\(([\d.]+)\)", value)
        time.sleep(float(match[1]) if match else 0)
        return 200, "ok"

    result = lab(app, "timing", delay=0.5)
    assert result["verdict"] == "confirmed"
    assert [item["delay_seconds"] for item in result["details"]["rounds"]] == [0.5, 1.0]


# ---- open redirect ----------------------------------------------------------


def _meta(value: str) -> str:
    return f'<meta http-equiv="refresh" content="0; url={value}">'


@pytest.mark.parametrize(
    "app",
    [
        lambda path, value: (200, f"<!-- {_meta(value)} --><p>home</p>"),
        lambda path, value: (200, f"<textarea>{_meta(value)}</textarea>"),
        lambda path, value: (200, f"<script>var t = '{_meta(value)}';</script>"),
        lambda path, value: (200, f"<template>{_meta(value)}</template>"),
        lambda path, value: (200, _meta(value), {"Content-Type": "text/plain"}),
        lambda path, value: (304, "", {"Location": value}),
        lambda path, value: (201, "saved", {"Location": value}),
        lambda path, value: (302, "", {"Location": "/leaving?to=" + value}),
        lambda path, value: (200, f'You are leaving. <a href="{value}">Continue</a>'),
    ],
    ids=[
        "comment",
        "textarea",
        "script",
        "template",
        "plain-text",
        "304",
        "201",
        "own-page",
        "link-only",
    ],
)
def test_open_redirect_is_not_confirmed_when_no_browser_would_leave(lab, app):
    assert lab(app, "open_redirect")["verdict"] == "not_confirmed"


@pytest.mark.parametrize(
    "app",
    [
        lambda path, value: (307, "", {"Location": value}),
        lambda path, value: (200, "", {"Refresh": f"0; url={value}"}),
        lambda path, value: (200, _meta(value), {"Content-Type": "text/html; charset=utf-8"}),
    ],
    ids=["307", "refresh-header", "meta"],
)
def test_open_redirect_real_bug_still_confirms(lab, app):
    assert lab(app, "open_redirect")["verdict"] == "confirmed"


# ---- path-shape bypass ------------------------------------------------------


def _guarded(answer: App) -> App:
    """/admin and everything below it is refused. Every other path gets the given answer."""

    def app(path: str, value: str) -> tuple:
        if path == "/admin" or (path.startswith("/admin/") and path != "/admin/"):
            return 403, "forbidden"
        return answer(path, value)

    return app


def _varied_missing_page(path: str, value: str) -> tuple:
    ideas = " ".join(random.choices(["alpha", "beta", "gamma", "delta", "kappa"], k=30))
    return 200, (
        f"<html><title>Shop</title><body><h1>We looked everywhere</h1><p>{html.escape(path)}</p>"
        f"<p>Try: {ideas}</p><small>ref {random.getrandbits(64):x}</small></body></html>"
    )


DIGITS = str.maketrans("0123456789", "ghijklmnop")
HARMLESS_PATH_APPS: dict[str, App] = {
    "catch-all": lambda path, value: (200, "<h1>Welcome to the shop</h1><p>Browse items</p>"),
    "catch-all with path": lambda path, value: (200, f"<h1>Hello</h1><p>You asked for {path}</p>"),
    "varied missing page": _varied_missing_page,
    "empty": lambda path, value: (200, "" if path == "/admin/" else "x"),
    "not found text": lambda path, value: (
        (200, "<h1>Page not found</h1>") if path.lower().startswith("/admin") else (404, "none")
    ),
    "access denied text": lambda path, value: (
        (200, '{"error": "Unauthorized"}') if path.lower().startswith("/admin") else (404, "none")
    ),
    "login page": lambda path, value: (
        (200, '<h1>Staff</h1><form><input name="u"><input type="password" name="p"></form>')
        if path.lower().startswith("/admin")
        else (404, "none")
    ),
    "app shell": lambda path, value: (
        (200, '<div id="root"></div><script src="/app.js"></script>')
        if path.lower().startswith("/admin")
        else (404, "none")
    ),
}


@pytest.mark.parametrize("name", HARMLESS_PATH_APPS)
@pytest.mark.parametrize("guard_children", [True, False])
def test_path_bypass_is_not_confirmed_by_a_generic_page(lab, name, guard_children):
    answer = HARMLESS_PATH_APPS[name]
    app = (
        _guarded(answer)
        if guard_children
        else lambda path, value: (403, "forbidden") if path == "/admin" else answer(path, value)
    )
    result = lab(app, "path_bypass", "/admin")
    assert result["verdict"] != "confirmed", result["reason"]
    if name.startswith("catch-all"):
        assert result["verdict"] == "not_confirmed"
        assert "random missing path" in result["reason"]


@pytest.mark.parametrize("guard_children", [True, False])
def test_path_bypass_is_not_confirmed_by_pages_that_change_on_their_own(lab, guard_children):
    def story(path: str, value: str) -> tuple:
        # The same layout every time, so only the words tell two of these pages apart.
        words = [f"{random.getrandbits(40):x}".translate(DIGITS) for _ in range(20)]
        return 200, f"<h1>{words[0]}</h1>" + "".join(f"<p>{word}</p>" for word in words)

    app = (
        _guarded(story)
        if guard_children
        else lambda path, value: (403, "forbidden") if path == "/admin" else story(path, value)
    )
    assert lab(app, "path_bypass", "/admin")["verdict"] == "unclear"


def test_error_pages_are_told_apart_from_pages_that_hold_an_error_number():
    for body in (
        "404",
        "<h1>404</h1>",
        "<title>Shop</title><h1>Oops 404</h1>",
        "<title>Error 403</title>",
        "<p>Error: 401</p>",
        "<p>Shop</p><p>HTTP 403</p>",
        "<p>Shop</p><p>HTTP/1.1 403</p>",
        "<p>Shop</p><p>Status code: 404</p>",
        "<p>Shop</p><p>404 error</p>",
    ):
        assert _page_problem(body) == ("an error or sign-in message", True)
    assert _page_problem("<h1>Orders</h1><p>Order 404</p><p>403 open</p>") == ("", True)


def test_page_comparison_reads_headings_and_ignores_numbers():
    page = "<h1>{}</h1><p>Seen {} times</p>"
    first = page.format("Orders", 41)
    assert _same_page(first, "/a", page.format("Orders", 7), "/b") is True
    assert _same_page(first, "/a", page.format("Welcome", 41), "/b") is False
    assert _same_page(page.format("No /a", 1), "/a", page.format("No /b", 2), "/b") is True


def test_generic_page_never_becomes_proof_of_a_high_finding(lab):
    h = lab.harness
    h.add_hypothesis(
        title="Admin console reachable with a path variant",
        bug_class="broken access control",
        target="GET /admin",
        why="A path-shape variant may skip the auth filter.",
        impact="Read the admin console without login.",
        test_plan="Compare the normal path and shape variants without login.",
    )
    h.approve("H-1", "Lab approved", approved_by="Owner")
    app = _guarded(HARMLESS_PATH_APPS["catch-all"])
    result = lab(app, "path_bypass", "/admin", hypothesis_id="H-1")
    assert result["verdict"] == "not_confirmed"
    assert h.case()["engine_proofs"][-1]["verdict"] == "not_confirmed"
    assert {item["role"] for item in h.case()["evidence"]} <= {"normal", "repeat"}
    h.record_finding(
        hypothesis_id="H-1",
        proof="The variant returned a page.",
        evidence_ids=result["evidence_ids"],
        severity="high",
        severity_reason="Reads the admin console.",
    )
    assert prove_evidence(h.case()).ok is False


ADMIN_PAGE = (
    "<html><title>Shop</title><h1>Orders</h1><table><tr><td>Alice</td><td>4111</td></tr>"
    "<tr><td>Bob</td><td>5500</td></tr></table><a href='/admin/export'>Export</a></html>"
)


@pytest.mark.parametrize("shape", ["/admin/", "/admin;x=1", "/admin%2f", "/ADMIN"])
@pytest.mark.parametrize(
    "missing",
    [
        lambda path, value: (404, "not found"),
        lambda path, value: (200, "<html><title>Shop</title><h1>Welcome</h1></html>"),
        _varied_missing_page,
    ],
    ids=["404", "catch-all", "varied"],
)
def test_path_bypass_real_admin_page_still_confirms(lab, shape, missing):
    def app(path: str, value: str) -> tuple:
        if path == "/admin":
            return 403, "forbidden"
        return (200, ADMIN_PAGE) if path == shape else missing(path, value)

    result = lab(app, "path_bypass", "/admin")
    assert result["verdict"] == "confirmed", result["reason"]
    roles = [item["role"] for item in lab.harness.case()["evidence"]]
    assert roles.count("attack") == 1 and roles.count("control") == 1


def test_path_bypass_is_unclear_when_scope_blocks_the_missing_page_check(lab):
    lab.harness.set_field("scope.allow", [lab.base + "/shop/admin"])

    def app(path: str, value: str) -> tuple:
        return (403, "forbidden") if path == "/shop/admin" else (200, ADMIN_PAGE)

    result = lab(app, "path_bypass", "/shop/admin")
    assert result["verdict"] == "unclear"
    assert "missing" in result["reason"] and "scope" in result["reason"]


# ---- callbacks --------------------------------------------------------------


def _issued(listener: OutOfBandListener) -> set[str]:
    return {item["token"] for item in listener.issued_tokens()}


def test_callback_verdict_never_depends_on_how_a_token_looks(lab, monkeypatch):
    """Issued tokens may start with any letter, so the control must be known by the listener."""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    tokens = (f"x{i:03d}Issued-token" for i in itertools.count())
    monkeypatch.setattr(OutOfBandListener, "new_token", staticmethod(lambda: next(tokens)))
    with OutOfBandListener() as listener:

        def calls_only_unissued(path: str, value: str) -> tuple:
            token = value.rsplit("/", 1)[-1]
            if "/oob/" in value and token not in _issued(listener):
                opener.open(value, timeout=5).read()
            return 200, "ok"

        result = lab(
            calls_only_unissued,
            "callback",
            options=ToolOptions(oob_listener=listener),
            template="{oob}",
        )
        assert result["verdict"] == "not_confirmed"
        assert listener.stats()["callbacks"] == 2
        controls = [unquote(item).rsplit("/", 1)[-1] for item in lab.records[2::3]]
        # Same shape as an issued token, so an app cannot treat the two differently.
        assert all(re.fullmatch(r"x\d{3}Issued-token", item) for item in controls)
        assert not set(controls) & _issued(listener)


def test_callback_result_does_not_claim_command_execution(lab):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def link_preview(path: str, value: str) -> tuple:
        # Fetches the first link in the text. It runs no command.
        match = re.search(r"https?://[^\s;]+", value)
        if match:
            opener.open(match.group(0), timeout=5).read()
        return 200, "preview"

    with OutOfBandListener() as listener:
        result = lab(
            link_preview,
            "callback",
            options=ToolOptions(oob_listener=listener),
            template="{orig}; curl -s {oob}?nonce={nonce}; echo done",
        )
    assert result["verdict"] == "confirmed"
    assert "does not prove that a command ran" in result["reason"]


# ---- apps that change on their own ------------------------------------------

SEEDS = 200
TWO_PAGES = ["<h1>Spring sale</h1><p>Shoes for less</p>", "<h1>New coats</h1><ul><li>Red</li></ul>"]
FIVE_PAGES = [
    *TWO_PAGES,
    "<h1>Our story</h1><p>Since long ago</p>",
    "<h1>Help</h1><b>Ask us</b>",
    "<h1>Jobs</h1><i>Join</i>",
]


def _random_story(rng: random.Random) -> str:
    words = [f"{rng.getrandbits(40):x}".translate(DIGITS) for _ in range(rng.randint(5, 40))]
    return f"<h1>{words[0]}</h1>" + "".join(f"<p>{word}</p>" for word in words)


def _sometimes(rng: random.Random, share: float, odd: tuple[int, str], usual: tuple[int, str]):
    return odd if rng.random() < share else usual


# Each app ignores the request and picks an answer by chance: (status, body) or a pause.
RANDOM_APPS: dict[str, Callable[[random.Random], tuple[int, str] | float]] = {
    "random words": lambda rng: (200, _random_story(rng)),
    "two pages": lambda rng: (200, rng.choice(TWO_PAGES)),
    "five pages": lambda rng: (200, rng.choice(FIVE_PAGES)),
    "refused half the time": lambda rng: _sometimes(rng, 0.5, (403, "no"), (200, TWO_PAGES[0])),
    "database trouble": lambda rng: _sometimes(
        rng, 0.33, (500, "You have an error in your SQL syntax"), (200, "ok")
    ),
    "file example": lambda rng: _sometimes(rng, 0.33, (200, PASSWD), (200, "text")),
    "random speed": lambda rng: rng.uniform(0, 1.8),
    "slow steps": lambda rng: rng.choice([0.0, 0.6, 1.2]),
}


class _SeededSecrets:
    """Stands in for the secrets module, so every seed gives the same run each time."""

    def __init__(self, seed: int) -> None:
        self.rng = random.Random(seed)

    def token_hex(self, size: int) -> str:
        return f"{self.rng.getrandbits(8 * size):0{2 * size}x}"

    def randbelow(self, limit: int) -> int:
        return self.rng.randrange(limit)

    def SystemRandom(self) -> random.Random:
        return self.rng


def _confirmed_seeds(lab, monkeypatch, name: str, answer, seeds: range = range(SEEDS)) -> list[int]:
    """Seeds for which a checker calls the app confirmed. Answers come from memory, not HTTP."""
    kwargs = {} if name == "path_bypass" else {"param": "q"}
    if name == "timing":
        kwargs["delay"] = 0.6
    path = "/admin" if name == "path_bypass" else "/item?q=1"
    checker = CHECKERS[name](lab.harness, ToolOptions(), url=lab.base + path, **kwargs)
    found = []
    for seed in seeds:
        rng = random.Random(seed)
        sent = itertools.count()

        def send(round_index, purpose, label, url, rng=rng, sent=sent, **_kwargs) -> _Step:
            next(sent)
            result = answer(rng, url.removeprefix(lab.base))
            status, body, elapsed = (
                (200, "ok", result) if isinstance(result, float) else (*result, 0.01)
            )
            outcome = HttpOutcome(text="", status=status, body=body, elapsed=elapsed)
            return _Step(round=round_index, purpose=purpose, label=label, outcome=outcome)

        monkeypatch.setattr(checkers, "secrets", _SeededSecrets(seed))
        monkeypatch.setattr(checker, "_send", send)
        verdict = checker.evaluate()[0]
        assert next(sent) <= checker.planned_requests()
        if verdict == "confirmed":
            found.append(seed)
    return found


@pytest.mark.parametrize("app", RANDOM_APPS)
@pytest.mark.parametrize(
    "name", ["sqli", "ssti", "path_traversal", "timing", "open_redirect", "path_bypass"]
)
def test_no_checker_confirms_an_app_that_answers_by_chance(lab, monkeypatch, name, app):
    answer = RANDOM_APPS[app]
    assert _confirmed_seeds(lab, monkeypatch, name, lambda rng, path: answer(rng)) == []


@pytest.mark.parametrize("app", ["random words", "two pages", "five pages"])
@pytest.mark.parametrize("guard_children", [True, False])
def test_path_bypass_never_confirms_random_pages_behind_a_real_guard(
    lab, monkeypatch, app, guard_children
):
    def answer(rng: random.Random, path: str):
        path = path.split("?")[0]
        guarded = path == "/admin" or (guard_children and path.startswith("/admin/gq"))
        return (403, "forbidden") if guarded else RANDOM_APPS[app](rng)

    assert _confirmed_seeds(lab, monkeypatch, "path_bypass", answer) == []


@pytest.mark.parametrize("missing", ["404", "random words", "one page"])
def test_path_bypass_real_admin_page_confirms_for_every_seed(lab, monkeypatch, missing):
    def answer(rng: random.Random, path: str):
        path = path.split("?")[0]
        if path == "/admin":
            return 403, "forbidden"
        if path == "/admin/":
            # Live numbers, like a real page. Some of them are 401, 403 or 404.
            rows = "".join(f"<tr><td>{rng.randint(1, 9999)}</td></tr>" for _ in range(20))
            return 200, f"<h1>Orders</h1><p>{rng.randint(1, 9999)} open</p>{rows}"
        if missing == "one page":
            return 200, TWO_PAGES[0]
        return (404, "not found") if missing == "404" else (404, _random_story(rng))

    seeds = range(SEEDS)
    assert _confirmed_seeds(lab, monkeypatch, "path_bypass", answer, seeds) == list(seeds)
