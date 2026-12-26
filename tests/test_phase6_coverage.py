"""Phase 6.11: coverage by route, bug class and user from route facts and recorded tests."""

from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread
from urllib.parse import parse_qs, urlsplit

import pytest

from kaiken import coverage
from kaiken.canaries import add_canary
from kaiken.coverage import (
    applicable_classes,
    coverage_report,
    probe_signals,
    route_coverage,
    route_facts,
)
from kaiken.errors import HarnessError
from kaiken.service import Harness
from kaiken.surface import keep_tests
from kaiken.tools import _http_request


def _endpoint(ep_id: str, method: str, path: str, **extra) -> dict:
    return {
        "id": ep_id,
        "method": method,
        "path": path,
        "url": f"http://127.0.0.1:3000{path}",
        "template": "{" in path,
        "status": "untested",
        "request_ids": [],
        "skip_reason": "",
        "source": "openapi:/openapi.json",
        **extra,
    }


def _pair(case: dict, route: str, bug_class: str) -> dict:
    return next(
        pair
        for pair in route_coverage(case)["pairs"]
        if pair["route"] == route and pair["bug_class"] == bug_class
    )


def _case(**overrides) -> dict:
    case = {
        "id": "case-cov",
        "title": "Coverage test",
        "status": "open",
        "stage": "report",
        "track": "bounty",
        "mode": "pro",
        "scope": {
            "authorization": "Local lab",
            "allow": ["http://127.0.0.1:3000"],
            "budget": {"max_requests": 20},
            "rules": ["read-only"],
        },
        "map": {"assets": [], "entrypoints": [], "trust_boundaries": []},
        "hypotheses": [],
        "evidence": [],
        "report": {"private": True},
        "usage": {"http_requests": 1},
        "surface": {"endpoints": []},
    }
    case.update(overrides)
    return case


def _test(request_id: str, url: str, status: int | None, **extra) -> dict:
    return {
        "request_id": request_id,
        "method": "GET",
        "url": url,
        "status": status,
        "status_class": f"{status // 100}xx" if isinstance(status, int) else "failed",
        "failed": status is None,
        "identity": "operator",
        "signals": [],
        "params": [],
        "reflected": False,
        **extra,
    }


def test_route_facts_and_fixed_class_table():
    id_route = {"method": "GET", "path": "/users/{id}"}
    facts = route_facts(id_route)
    assert facts["has_id"] is True and facts["has_params"] is True
    assert facts["changes_state"] is False and facts["graphql"] is False
    classes = applicable_classes(facts)
    assert "idor" in classes
    assert {"xss", "sqli", "ssti"} <= set(classes)

    upload = {"method": "POST", "path": "/api/upload", "params": ["file"]}
    upload_facts = route_facts(upload)
    assert upload_facts["changes_state"] is True and upload_facts["takes_file"] is True
    upload_classes = applicable_classes(upload_facts)
    assert {"csrf", "file-path", "xss", "sqli", "ssti"} <= set(upload_classes)

    fetch = {"method": "GET", "path": "/api/fetch", "params": ["url"]}
    fetch_facts = route_facts(fetch)
    assert fetch_facts["takes_url"] is True
    assert "ssrf" in applicable_classes(fetch_facts)

    graphql = {"method": "POST", "path": "/graphql"}
    gql_facts = route_facts(graphql)
    assert gql_facts["graphql"] is True and gql_facts["changes_state"] is True
    assert {"graphql", "csrf"} <= set(applicable_classes(gql_facts))

    admin = {"method": "GET", "path": "/admin", "auth_required": True}
    admin_facts = route_facts(admin)
    assert admin_facts["auth_required"] is True
    assert "auth-bypass" in applicable_classes(admin_facts)

    reflected_route = {
        "method": "GET",
        "path": "/echo",
        "tests": [
            _test(
                "REQ-1",
                "http://127.0.0.1:3000/echo?q=hello",
                200,
                signals=["xss"],
                reflected=True,
                params=["q"],
            )
        ],
    }
    echoed = route_facts(reflected_route)
    assert echoed["reflects_input"] is True
    assert "xss" in applicable_classes(echoed)


def test_one_completed_request_does_not_count_as_a_test_of_any_class():
    ep = _endpoint(
        "EP-1",
        "GET",
        "/search",
        params=["q"],
        status="tested",
        request_ids=["REQ-1"],
    )
    case = _case(surface={"endpoints": [ep]})
    matrix = route_coverage(case)
    pairs = matrix["pairs"]
    assert pairs
    assert all(pair["harness"]["tested"] is False for pair in pairs)
    assert matrix["tested"] == 0
    assert matrix["untested"] == len(pairs)


def test_bad_statuses_errors_and_missing_signals_do_not_count():
    tests = [
        _test("REQ-1", "http://127.0.0.1:3000/search?q=hello", 200, params=["q"]),
        _test(
            "REQ-2",
            "http://127.0.0.1:3000/search?q=' OR '1'='1",
            401,
            signals=["sqli"],
            params=["q"],
        ),
        _test(
            "REQ-3",
            "http://127.0.0.1:3000/search?q=<script>alert(1)</script>",
            500,
            signals=["xss"],
            params=["q"],
        ),
        _test(
            "REQ-4",
            "http://127.0.0.1:3000/search?q={{7*7}}",
            None,
            signals=["ssti"],
            params=["q"],
        ),
    ]
    ep = _endpoint("EP-1", "GET", "/search", params=["q"], tests=tests)
    case = _case(surface={"endpoints": [ep]})
    matrix = route_coverage(case)
    pairs = {pair["bug_class"]: pair for pair in matrix["pairs"]}
    assert set(pairs) >= {"xss", "sqli", "ssti"}
    for bug_class in ("xss", "sqli", "ssti"):
        assert pairs[bug_class]["harness"]["tested"] is False
        assert pairs[bug_class]["harness"]["request_ids"] == []
        assert pairs[bug_class]["harness"]["users"] == []
    assert matrix["tested"] == 0


def test_recorded_probe_with_class_signal_counts_only_that_class_and_user():
    tests = [
        _test(
            "REQ-10",
            "http://127.0.0.1:3000/search?q=<script>alert(1)</script>",
            200,
            signals=["xss"],
            params=["q"],
            reflected=True,
        ),
    ]
    ep = _endpoint("EP-1", "GET", "/search", params=["q"], tests=tests)
    case = _case(surface={"endpoints": [ep]})
    matrix = route_coverage(case)
    pairs = {pair["bug_class"]: pair for pair in matrix["pairs"]}
    assert pairs["xss"]["harness"]["tested"] is True
    assert pairs["xss"]["harness"]["request_ids"] == ["REQ-10"]
    assert pairs["xss"]["harness"]["users"] == ["operator"]
    assert pairs["sqli"]["harness"]["tested"] is False
    assert pairs["ssti"]["harness"]["tested"] is False


def test_recorded_evidence_exchange_counts_with_named_account_and_scope_identities():
    ep = _endpoint("EP-1", "GET", "/search", params=["q"], status="reached")
    evidence = [
        {
            "id": "E-1",
            "kind": "request",
            "summary": "quote payload answered",
            "redacted": True,
            "recorded": True,
            "role": "attack",
            "account": "alice",
            "hypothesis_id": "H-1",
            "exchange": {
                "request": {
                    "method": "GET",
                    "url": "http://127.0.0.1:3000/search?q=' OR '1'='1",
                    "headers": {},
                    "body": "",
                },
                "response": {"status": 200, "headers": {}, "body": "ok"},
            },
        }
    ]
    hypotheses = [
        {
            "id": "H-1",
            "title": "SQLi on search",
            "bug_class": "sql injection",
            "target": "GET /search?q=",
            "status": "open",
            "why": "w",
            "impact": "i",
            "test_plan": "p",
            "risk": "read_only",
        }
    ]
    case = _case(
        scope={
            "authorization": "Local lab",
            "allow": ["http://127.0.0.1:3000"],
            "budget": {"max_requests": 20},
            "rules": ["read-only"],
            "identities": [{"name": "alice"}, {"name": "bob"}],
        },
        surface={"endpoints": [ep]},
        evidence=evidence,
        hypotheses=hypotheses,
    )
    matrix = route_coverage(case)
    assert matrix["users"] == ["alice", "bob"]
    pairs = {pair["bug_class"]: pair for pair in matrix["pairs"]}
    assert pairs["sqli"]["harness"]["tested"] is True
    assert pairs["sqli"]["harness"]["request_ids"] == ["E-1"]
    assert pairs["sqli"]["harness"]["users"] == ["alice"]
    assert pairs["sqli"]["agent_says"]["claimed"] is True
    assert pairs["sqli"]["agent_says"]["hypothesis_ids"] == ["H-1"]
    assert pairs["xss"]["harness"]["tested"] is False
    assert matrix["by_user"].get("alice", 0) >= 1
    assert matrix["by_user"].get("bob") == 0


def test_agent_says_is_kept_separate_from_harness_saw():
    ep = _endpoint("EP-1", "GET", "/search", params=["q"], status="tested")
    case = _case(
        surface={"endpoints": [ep]},
        hypotheses=[
            {
                "id": "H-1",
                "title": "XSS claim",
                "bug_class": "xss",
                "target": "GET /search?q=",
                "status": "open",
                "why": "w",
                "impact": "i",
                "test_plan": "p",
                "risk": "read_only",
            }
        ],
        evidence=[
            {
                "id": "E-1",
                "kind": "note",
                "summary": "I think this is reflected.",
                "redacted": True,
                "recorded": False,
            }
        ],
    )
    matrix = route_coverage(case)
    pairs = {pair["bug_class"]: pair for pair in matrix["pairs"]}
    assert pairs["xss"]["agent_says"]["claimed"] is True
    assert pairs["xss"]["harness"]["tested"] is False


def test_auth_bypass_counts_only_with_a_valid_alternate_identity_answer():
    ep = _endpoint("EP-1", "GET", "/admin", auth_required=True, params=[])
    none_ok = _test(
        "REQ-1",
        "http://127.0.0.1:3000/admin",
        200,
        identity="none",
        signals=["auth-bypass"],
    )
    case = _case(surface={"endpoints": [ep | {"tests": [none_ok]}]})
    matrix = route_coverage(case)
    assert matrix["users"] == ["operator", "none"]
    pair = next(p for p in matrix["pairs"] if p["bug_class"] == "auth-bypass")
    assert pair["harness"]["tested"] is True
    assert pair["harness"]["users"] == ["none"]

    refused = _test(
        "REQ-2",
        "http://127.0.0.1:3000/admin",
        401,
        identity="none",
        signals=["auth-bypass"],
    )
    case2 = _case(surface={"endpoints": [ep | {"tests": [refused]}]})
    pair2 = next(p for p in route_coverage(case2)["pairs"] if p["bug_class"] == "auth-bypass")
    assert pair2["harness"]["tested"] is False


def test_post_route_from_loopback_traffic_joins_ledger_and_counts_cross_site_writes(
    tmp_path, http_server
):
    h = Harness(tmp_path)
    h.init(name="Local", track="bounty", mode="pro")
    h.set_field("scope.authorization", "Self-owned local test range")
    h.set_field("scope.allow", json.dumps([f"{http_server.url}/api"]))
    h.set_field("scope.budget", json.dumps({"max_requests": 10}))
    h.set_field("scope.rules", json.dumps(["read-only payloads only"]))
    h.approve("http-write", "Local write test", approved_by="Lab owner")
    out = _http_request(h, method="POST", url="/api/orders", body='{"item": 1}')
    assert out.startswith("HTTP 201")
    endpoints = h.surface_summary()["endpoints"]
    post = [ep for ep in endpoints if ep["method"] == "POST" and ep["path"] == "/api/orders"]
    assert len(post) == 1
    assert post[0]["status"] == "tested"
    # A normal write is what every client sends. It says nothing about CSRF.
    assert _pair(h.case(), "POST /api/orders", "csrf")["harness"]["tested"] is False
    own = {"Origin": http_server.url, "Referer": f"{http_server.url}/cart"}
    _http_request(h, method="POST", url="/api/orders", body='{"item": 1}', headers=own)
    assert _pair(h.case(), "POST /api/orders", "csrf")["harness"]["tested"] is False
    foreign = {"Origin": "https://other.test"}
    _http_request(h, method="POST", url="/api/orders", body='{"item": 1}', headers=foreign)
    matrix = route_coverage(h.case())
    pair = next(
        p for p in matrix["pairs"] if p["route"] == "POST /api/orders" and p["bug_class"] == "csrf"
    )
    assert pair["harness"]["tested"] is True
    assert pair["harness"]["users"] == ["operator"]
    assert pair["harness"]["request_ids"] == ["REQ-3"]
    # A 404 write route is tracked as reached, not tested.
    _http_request(h, method="POST", url="/api/missing", body="x", headers=foreign)
    missing = [
        ep
        for ep in h.surface_summary()["endpoints"]
        if ep["method"] == "POST" and ep["path"] == "/api/missing"
    ]
    assert len(missing) == 1 and missing[0]["status"] == "reached"
    matrix2 = route_coverage(h.case())
    miss_pair = next(
        p
        for p in matrix2["pairs"]
        if p["route"] == "POST /api/missing" and p["bug_class"] == "csrf"
    )
    assert miss_pair["harness"]["tested"] is False


def test_least_tested_pairs_flow_into_coverage_and_next_outputs(tmp_path):
    ep = _endpoint("EP-1", "GET", "/search", params=["q"])
    case = _case(surface={"endpoints": [ep]})
    report = coverage_report(case)
    assert "route_coverage" in report
    rc = report["route_coverage"]
    assert rc["untested"] == rc["pairs_total"] > 0
    assert rc["least_tested"]
    first = rc["least_tested"][0]
    assert first["route"] == "GET /search"
    assert first["bug_class"] in {"xss", "sqli", "ssti"}
    assert rc["next_hint"].startswith("Coverage next:")

    h = Harness(tmp_path)
    h.init(name="Local", track="bounty", mode="pro")
    h.set_field("scope.authorization", "Local lab")
    h.set_field("scope.allow", ["http://127.0.0.1:3000"])
    h.set_field("scope.budget", {"max_requests": 10})
    h.set_field("scope.rules", ["read-only"])
    h.record_surface(
        discovered=[
            {
                "method": "GET",
                "path": "/search",
                "url": "http://127.0.0.1:3000/search",
                "template": False,
                "params": ["q"],
            }
        ],
        source="openapi:/openapi.json",
    )
    text = h.next_text()
    assert "Coverage next:" in text
    assert "GET /search" in text
    summary = h.surface_summary()
    assert summary["route_coverage"]["least_tested"]


def test_coverage_handles_old_sparse_case_without_crashing():
    old = {"id": "old", "hypotheses": ["junk"], "evidence": ["junk"], "surface": "junk"}
    matrix = route_coverage(old)
    assert matrix["pairs_total"] == 0
    assert matrix["least_tested"] == []
    assert matrix["users"] == ["operator", "none"]


def test_public_class_ids_are_fixed():
    assert len(coverage.CLASS_IDS) >= 8
    assert set(coverage.CLASS_LABELS) == set(coverage.CLASS_IDS)
    assert {
        "idor",
        "ssrf",
        "file-path",
        "csrf",
        "graphql",
        "xss",
        "sqli",
        "ssti",
        "auth-bypass",
    } <= set(coverage.CLASS_IDS)
    assert isinstance(applicable_classes(route_facts({"method": "GET", "path": "/health"})), list)


# ---- ordinary use is not a test, real tests are ------------------------------


BASE = "http://127.0.0.1:3000"


@pytest.mark.parametrize(
    ("method", "path", "body", "headers"),
    [
        ("GET", "/users/1", "", {}),
        ("GET", "/users/6f9619ff-8b86-4011-b42d-00c04fc964ff?expand=orders", "", {}),
        ("GET", "/search?q=hello", "", {}),
        ("GET", "/search?q=O%27Brien+and+sons", "", {}),
        ("GET", "/search?q=%22exact+phrase%22&sort=name--asc", "", {}),
        ("GET", "/search?q=27%22+screen+or+27%22", "", {}),
        ("GET", "/search?q=John+%3Cjohn@example.test%3E", "", {}),
        ("GET", "/search?q=select+a+gift+from+our+union+store", "", {}),
        ("GET", "/docs/a--b/1.2..3?path=guides/start.html", "", {}),
        ("GET", "/go?next=/home&url=https://example.com/a.png", "", {}),
        ("GET", "/go?next=http://127.0.0.1:3000/home&return=http://localhost:3000/", "", {}),
        ("GET", "/files/report.pdf?file=report.pdf", "", {}),
        ("POST", "/login", '{"user":"alice","note":"don\'t, it\'s (ok) and fine"}', {}),
        ("POST", "/orders", '{"a":{"b":{"c":1}},"items":[{"id":2}]}', {}),
        ("PUT", "/orders/7", '{"text":"Hi {{name}}, costs ${price}; select one"}', {}),
        ("POST", "/posts", '{"html":"<p>Hi <b>all</b> <a href=\\"/x\\">x</a></p>"}', {}),
        ("POST", "/orders", "item=1", {"Origin": BASE, "Referer": f"{BASE}/cart"}),
        ("POST", "/graphql", '{"query":"query { me { id __typename } }"}', {}),
        (
            "POST",
            "/upload",
            (
                '--b\r\nContent-Disposition: form-data; name="file"; filename="cat.png"\r\n'
                "Content-Type: image/png\r\n\r\nPNG 'data'\r\n--b--\r\n"
            ),
            {"Content-Type": "multipart/form-data; boundary=b"},
        ),
    ],
)
def test_ordinary_requests_have_no_attack_signal(method, path, body, headers):
    probe = probe_signals(method, BASE + path, body, "", "hello 1", headers=headers)
    assert probe["signals"] == []


@pytest.mark.parametrize(
    ("bug_class", "method", "path", "body", "headers"),
    [
        ("xss", "GET", "/search?q=%3Cscript%3Ealert(1)%3C/script%3E", "", {}),
        ("xss", "GET", "/search?q=%22%3E%3Cb%3Egq", "", {}),
        ("xss", "GET", "/search?q=%253Csvg/onload%253Dalert(1)%253E", "", {}),
        ("xss", "GET", "/go?next=javascript:alert(1)", "", {}),
        ("xss", "POST", "/posts", '{"a":{"text":"<img src=x onerror=alert(1)>"}}', {}),
        ("xss", "POST", "/posts", "text=%3Ciframe+src%3Dx%3E", {}),
        ("sqli", "GET", "/users/1%27", "", {}),
        ("sqli", "GET", "/users?id=1+AND+1=1", "", {}),
        ("sqli", "GET", "/search?q=x%27+OR+%271%27=%271", "", {}),
        ("sqli", "GET", "/search?q=x%27/**/UNION/**/SELECT/**/1,2--+-", "", {}),
        ("sqli", "GET", "/search?q=1;SELECT+pg_sleep(5)--", "", {}),
        ("sqli", "GET", "/search?q[$ne]=1", "", {}),
        ("sqli", "POST", "/login", '{"user":{"$gt":""},"password":{"$gt":""}}', {}),
        ("sqli", "POST", "/login", '{"user":"admin\' -- "}', {}),
        ("ssti", "GET", "/hi?name={{7*7}}", "", {}),
        ("ssti", "GET", "/hi?name=%24%7B7*7%7D", "", {}),
        ("ssti", "POST", "/hi", '{"name":"<%= 7*7 %>"}', {}),
        ("ssti", "POST", "/hi", '{"name":"{{config}}"}', {}),
        ("ssrf", "GET", "/fetch?url=http://169.254.169.254/latest/meta-data/", "", {}),
        ("ssrf", "GET", "/fetch?url=http%3A%2F%2F127.0.0.1%3A22%2F", "", {}),
        ("ssrf", "GET", "/fetch?url=http://2130706433/", "", {}),
        ("ssrf", "POST", "/hook", '{"url":"http://127.0.0.1:3000/oob/AbCdEfGh12345678"}', {}),
        ("ssrf", "POST", "/hook", '{"url":"https://abc.oast.fun/x"}', {}),
        ("file-path", "GET", "/files?name=../../etc/passwd", "", {}),
        ("file-path", "GET", "/files/..%252f..%252fetc%252fpasswd", "", {}),
        (
            "file-path",
            "POST",
            "/upload",
            (
                '--b\r\nContent-Disposition: form-data; name="file"; filename="a.php"\r\n'
                "Content-Type: image/png\r\n\r\nx\r\n--b--\r\n"
            ),
            {"content-type": "multipart/form-data; boundary=b"},
        ),
        ("csrf", "POST", "/orders", "item=1", {"Origin": "https://other.test"}),
        ("csrf", "DELETE", "/orders/7", "", {"Origin": "null"}),
        ("graphql", "POST", "/graphql", '{"query":"{ __schema { types { name } } }"}', {}),
        ("graphql", "POST", "/graphql", '[{"query":"{a}"},{"query":"{a}"}]', {}),
    ],
)
def test_real_payloads_have_their_class_signal(bug_class, method, path, body, headers):
    probe = probe_signals(method, BASE + path, body, "", "ok", headers=headers)
    assert probe["signals"] == [bug_class]


def test_only_a_request_without_login_signals_auth_bypass():
    def signals(identity: str, path: str = "/admin", **extra) -> list[str]:
        return probe_signals("GET", BASE + path, identity=identity, **extra)["signals"]

    assert signals("none") == ["auth-bypass"]
    assert signals("custom") == ["auth-bypass"]
    assert signals("operator") == []
    assert signals("alice") == []
    # Custom headers with a login are normal use as that user, and so is signing in.
    assert signals("custom", headers={"Authorization": "Bearer x"}) == []
    assert signals("none", "/api/login") == []


class _App(BaseHTTPRequestHandler):
    canary = ""

    def log_message(self, format, *args):
        pass

    def _reply(self) -> None:
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        parts = urlsplit(self.path)
        query = {name: values[0] for name, values in parse_qs(parts.query).items()}
        status, text = 200, '{"ok": true}'
        if parts.path == "/search":
            text = f"results for {query.get('q', '')}"
        elif parts.path.startswith("/files"):
            status, text = 400, "bad name"
        elif parts.path.startswith("/notes/"):
            text = f"note {type(self).canary}"
        elif parts.path.startswith("/orders/") and self.headers.get("Authorization") != "a":
            status, text = 403, "not yours"
        data = text.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_GET = do_POST = _reply


@pytest.fixture
def app():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _App)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def _identity(name: str) -> dict:
    return {
        "name": name,
        "login_url": "/login",
        "fields": [{"name": "username", "value": name}],
        "success": {"status": 200},
    }


def _lab(tmp_path, base: str, *, users: tuple[str, ...] = ()) -> Harness:
    h = Harness(tmp_path)
    h.init(name="Local", track="bounty", mode="pro")
    h.set_field("scope.authorization", "Self-owned local test range")
    h.set_field("scope.allow", json.dumps([base]))
    h.set_field("scope.budget", json.dumps({"max_requests": 80}))
    h.set_field("scope.rules", json.dumps(["Local lab only"]))
    if users:
        h.set_field("scope.identities", json.dumps([_identity(name) for name in users]))
    h.approve("active-tests", "Local lab", approved_by="Lab owner")
    routes = {
        "/users/{id}": ["id"],
        "/orders/{id}": ["id"],
        "/notes/{id}": ["id"],
        "/search": ["q"],
        "/files": ["name"],
    }
    h.record_surface(
        discovered=[
            {
                "method": "GET",
                "path": path,
                "url": base + path,
                "template": "{" in path,
                "params": params,
            }
            for path, params in routes.items()
        ],
        source="openapi:/openapi.json",
    )
    return h


def _lead(h: Harness, bug_class: str, target: str) -> None:
    h.add_hypothesis(
        title=f"{bug_class} lead",
        bug_class=bug_class,
        target=target,
        why="w",
        impact="i",
        test_plan="p",
        risk="read_only",
    )


def test_ordinary_browsing_tests_nothing(tmp_path, app):
    h = _lab(tmp_path, app)
    for url in ("/users/1", "/users/2", "/users/1", "/search?q=hello", "/search?q=O'Brien+son"):
        _http_request(h, method="GET", url=url.replace("'", "%27"))
    matrix = route_coverage(h.case())
    assert matrix["tested"] == 0
    assert matrix["by_user"] == {"operator": 0, "none": 0}
    listed = {(item["route"], item["bug_class"]) for item in matrix["least_tested"]}
    assert {("GET /users/{id}", "idor"), ("GET /search", "xss")} <= listed
    # The echo is still a route fact, so XSS stays on the list of things to test.
    search = next(route for route in matrix["routes"] if route["route"] == "GET /search")
    assert search["facts"]["reflects_input"] is True
    # A real payload on the same route counts, for its own class only.
    _http_request(h, method="GET", url="/search?q=%3Cscript%3Ealert(1)%3C/script%3E")
    assert _pair(h.case(), "GET /search", "xss")["harness"]["request_ids"] == ["REQ-6"]
    assert _pair(h.case(), "GET /search", "sqli")["harness"]["tested"] is False


def test_same_object_as_two_users_tests_access_control(tmp_path, app):
    h = _lab(tmp_path, app)
    login = {"Authorization": "a"}
    _http_request(h, method="GET", url="/orders/7", identity="custom", headers=login)
    _http_request(h, method="GET", url="/orders/8", identity="operator")
    assert _pair(h.case(), "GET /orders/{id}", "idor")["harness"]["tested"] is False
    # The other user asks for the same object. A clean refusal is a finished test too.
    _http_request(h, method="GET", url="/orders/7", identity="operator")
    pair = _pair(h.case(), "GET /orders/{id}", "idor")
    assert pair["harness"]["tested"] is True
    assert pair["harness"]["request_ids"] == ["REQ-1", "REQ-3"]
    assert pair["harness"]["users"] == ["operator", "custom"]
    # The 403 shows the route needs a login. A request without one tests that.
    assert _pair(h.case(), "GET /orders/{id}", "auth-bypass")["harness"]["tested"] is False
    _http_request(h, method="GET", url="/orders/7", identity="none")
    pair = _pair(h.case(), "GET /orders/{id}", "auth-bypass")
    assert pair["harness"]["tested"] is True and pair["harness"]["users"] == ["none"]


def test_agent_cannot_credit_a_user_that_did_not_send_the_request(tmp_path, app):
    h = _lab(tmp_path, app, users=("alice", "bob"))
    _http_request(h, method="GET", url="/search?q=x%27+OR+1=1")
    before = route_coverage(h.case())
    # A named user may be cited for an operator request, but the log decides the credit.
    h.add_evidence(kind="note", summary="cited", request_id="REQ-1", account="bob", redacted=True)
    after = route_coverage(h.case())
    assert after["by_user"] == before["by_user"] == {"alice": 0, "bob": 0, "operator": 1}
    pair = _pair(h.case(), "GET /search", "sqli")
    assert pair["harness"]["users"] == ["operator"]
    assert pair["harness"]["missing_users"] == ["alice", "bob"]
    assert after["tested"] == before["tested"] == 1


def test_account_must_be_a_named_user_and_match_the_log(tmp_path, app):
    h = _lab(tmp_path, app, users=("alice", "bob"))
    _http_request(h, method="GET", url="/search?q=hello")
    with pytest.raises(HarnessError, match=r"scope\.identities"):
        h.add_evidence(
            kind="note", summary="claimed", request_id="REQ-1", account="mallory", redacted=True
        )
    assert h.case()["evidence"] == []
    for account, stored in (("Bob", "bob"), ("none", "none"), ("custom", "custom")):
        h.add_evidence(
            kind="note", summary="cited", request_id="REQ-1", account=account, redacted=True
        )
        item = h.case()["evidence"][-1]
        assert item["account"] == stored and item["request_identity"] == "operator"
    # A request the log ties to one named user cannot be cited as another one.
    entry = json.loads(h.store.evidence_path().read_text(encoding="utf-8").splitlines()[0])
    entry["request"]["identity"] = "alice"
    h.store.evidence_path().write_text(json.dumps(entry) + "\n", encoding="utf-8")
    with pytest.raises(HarnessError, match="sent as 'alice'"):
        h.add_evidence(
            kind="note", summary="claimed", request_id="REQ-1", account="bob", redacted=True
        )
    for account in ("alice", ""):
        h.add_evidence(
            kind="note", summary="ok", request_id="REQ-1", account=account, redacted=True
        )


def test_account_stays_free_text_without_named_users_and_never_reaches_coverage(tmp_path, app):
    h = _lab(tmp_path, app)
    _http_request(h, method="GET", url="/search?q=x%27+OR+1=1")
    h.add_evidence(
        kind="note", summary="cited", request_id="REQ-1", account="mallory", redacted=True
    )
    assert h.case()["evidence"][-1]["account"] == "mallory"
    matrix = route_coverage(h.case())
    assert matrix["by_user"] == {"operator": 1, "none": 0}
    assert "mallory" not in json.dumps(matrix)
    # Old evidence without the logged user gets no credit for an unknown name either.
    case = h.case()
    del case["evidence"][-1]["request_identity"], case["evidence"][-1]["request_via"]
    assert "mallory" not in json.dumps(route_coverage(case))


def test_checker_results_count_whatever_status_the_app_answered(tmp_path, app):
    h = _lab(tmp_path, app)
    for name in ("a.txt", "x"):
        _http_request(h, method="GET", url=f"/files?name={name}")
    steps = [
        {"request_id": "REQ-1", "role": "attack", "summary": "attack"},
        {"request_id": "REQ-2", "role": "control", "summary": "control"},
    ]
    target = f"GET {app}/files?name=a.txt"

    def result(checker: str, verdict: str, **extra) -> None:
        h.record_engine_proof(
            checker=checker, verdict=verdict, reason="r", target=target, steps=steps, **extra
        )

    result("path_traversal", "unclear")
    result("callback", "not_confirmed")
    assert route_coverage(h.case())["tested"] == 0
    result("path_traversal", "not_confirmed")
    # The route facts do not suggest file paths for "name", but the harness tested it.
    pair = _pair(h.case(), "GET /files", "file-path")
    assert pair["harness"]["tested"] is True
    assert pair["harness"]["request_ids"] == ["REQ-1", "REQ-2"]
    assert pair["harness"]["users"] == ["operator"]
    # A linked finding names the class of a checker that fits several.
    _lead(h, "ssrf", "GET /files")
    result("callback", "not_confirmed", hypothesis_id="H-1")
    assert _pair(h.case(), "GET /files", "ssrf")["harness"]["tested"] is True
    # A lead cannot turn one checker's result into a test of another class.
    result("path_bypass", "not_confirmed", hypothesis_id="H-1")
    pair = _pair(h.case(), "GET /files", "auth-bypass")
    assert pair["harness"]["tested"] is True
    assert "sqli" not in {
        item["bug_class"] for item in route_coverage(h.case())["pairs"] if item["harness"]["tested"]
    }


def test_canary_that_comes_back_counts_as_an_access_test(tmp_path, app, monkeypatch):
    h = _lab(tmp_path, app)
    value = add_canary(h, name="Victim note")["value"]
    _http_request(h, method="GET", url="/notes/5")
    assert _pair(h.case(), "GET /notes/{id}", "idor")["harness"]["tested"] is False
    monkeypatch.setattr(_App, "canary", value)
    _http_request(h, method="GET", url="/notes/5")
    pair = _pair(h.case(), "GET /notes/{id}", "idor")
    assert pair["harness"]["tested"] is True
    assert pair["harness"]["request_ids"] == ["REQ-2"]


def test_recorded_attack_and_control_count_for_the_class_of_their_finding(tmp_path, app):
    h = _lab(tmp_path, app)
    _lead(h, "xss", "GET /search")
    for word in ("probe-one", "probe-two"):
        _http_request(h, method="GET", url=f"/search?q={word}")

    def cite(request_id: str, role: str) -> None:
        h.add_evidence(
            kind="request",
            summary=f"{role} request",
            request_id=request_id,
            role=role,
            hypothesis_id="H-1",
            redacted=True,
        )

    cite("REQ-1", "attack")
    # An attack alone, or compared with itself, shows nothing.
    assert _pair(h.case(), "GET /search", "xss")["harness"]["tested"] is False
    cite("REQ-1", "control")
    assert _pair(h.case(), "GET /search", "xss")["harness"]["tested"] is False
    cite("REQ-2", "control")
    pair = _pair(h.case(), "GET /search", "xss")
    assert pair["harness"]["tested"] is True
    assert pair["harness"]["request_ids"] == ["REQ-1"]
    assert _pair(h.case(), "GET /search", "sqli")["harness"]["tested"] is False


def test_imported_har_traffic_is_not_a_harness_test(tmp_path, app):
    h = _lab(tmp_path, app)
    request = {"method": "GET", "url": f"{app}/search?q=<script>1</script>", "headers": []}
    response = {"status": 200, "headers": [], "content": {"text": "ok"}}
    log = {"log": {"entries": [{"request": request, "response": response}]}}
    (tmp_path / "old.har").write_text(json.dumps(log), encoding="utf-8")
    from kaiken.traffic import import_har

    import_har(h, "old.har")
    h.add_evidence(kind="request", summary="from HAR", request_id="REQ-1", redacted=True)
    assert h.case()["evidence"][-1]["request_via"] == "har"
    assert route_coverage(h.case())["tested"] == 0


def test_real_tests_are_not_pushed_out_by_later_traffic(tmp_path, app):
    h = _lab(tmp_path, app)
    _http_request(h, method="GET", url="/search?q=%3Cscript%3E1%3C/script%3E")
    for index in range(30):
        _http_request(h, method="GET", url=f"/search?q=word{index}")
    pair = _pair(h.case(), "GET /search", "xss")
    assert pair["harness"]["tested"] is True and pair["harness"]["request_ids"] == ["REQ-1"]

    def test(number: int, user: str, key: str, **extra) -> dict:
        return {"n": number, "identity": user, "object": key, "status_class": "2xx", **extra}

    tests = [
        test(1, "alice", "a"),
        test(2, "bob", "a"),
        test(3, "alice", "b"),
        test(4, "alice", "c", signals=["sqli"], status_class="5xx"),
        test(5, "alice", "d", signals=["sqli"]),
        test(6, "alice", "e", signals=["sqli"]),
    ]
    assert [item["n"] for item in keep_tests(tests, 3)] == [1, 2, 6]
    assert [item["n"] for item in keep_tests(tests, 2)] == [2, 6]
    assert keep_tests(tests, 0) == []


def test_next_hint_names_users_that_have_not_run_a_test():
    scope = {"allow": [BASE], "identities": [{"name": "alice"}, {"name": "bob"}]}
    tests = [
        _test("REQ-1", f"{BASE}/x", 200, identity="alice", signals=["graphql"]),
        _test("REQ-2", f"{BASE}/x", 200, identity="alice", signals=["csrf"], method="POST"),
    ]
    endpoint = _endpoint("EP-1", "POST", "/graphql", tests=tests, status="tested")
    matrix = route_coverage(_case(scope=scope, surface={"endpoints": [endpoint]}))
    assert matrix["untested"] == 0
    assert "2 pair(s) are not tested as every named user" in matrix["next_hint"]
    assert "as bob" in matrix["next_hint"]
    assert matrix["by_user"] == {"alice": 2, "bob": 0}
