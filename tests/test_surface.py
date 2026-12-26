"""API surface ledger: spec parsing, matching, the report gate, tools and the scan stop rule."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from itertools import count
from pathlib import Path
from types import SimpleNamespace

import pytest

from kaiken.coach import case_brief
from kaiken.errors import HarnessError
from kaiken.gates import CHECKERS, evaluate_stage, report_recorded, report_surface
from kaiken.loop import SYSTEM_PROMPT, run_loop
from kaiken.providers import ModelTurn, Provider, ToolCall, ToolResult
from kaiken.report import findings_json, render_report
from kaiken.scan import build_scan_plan, plan_task
from kaiken.service import Harness
from kaiken.surface import (
    MAX_ENDPOINTS,
    auto_skip_reason,
    doc_source,
    match_endpoints,
    normalize_path,
    parse_openapi,
    parse_robots,
    parse_sitemap,
    spec_source,
    summarize,
)
from kaiken.tools import (
    MAX_SURFACE_DOC_BYTES,
    MAX_SWEEP_ENDPOINTS,
    ToolOptions,
    _body_signals,
    _crawl_site,
    _http_request,
    _surface_sweep,
    build_tools,
    record_surface_document,
)

DOC = "http://app.test:8080/docs/openapi.json"
ORIGIN = "http://app.test:8080"


def _spec(paths: dict, **extra) -> str:
    return json.dumps({"openapi": "3.0.3", "paths": paths, **extra})


def _paths(text: str, url: str = DOC) -> list[str]:
    return [ep["path"] for ep in parse_openapi(text, url)]


# ---- parsing ---------------------------------------------------------------


def _write(method: str, path: str) -> dict:
    return {
        "method": method,
        "path": path,
        "url": ORIGIN + path,
        "template": "{" in path,
        "needs_approval": True,
        "action_class": "needs_approval",
        "note": "write operation; needs approval before testing",
    }


def test_parse_openapi3_keeps_read_methods_and_flags_writes():
    text = _spec(
        {
            "/users/v1/_debug": {"get": {}, "post": {}, "parameters": []},
            "/users/v1/{username}": {"get": {}, "delete": {}, "put": {}},
            "/health": {"head": {}, "options": {}, "patch": {}, "trace": {}},
        }
    )
    assert parse_openapi(text, DOC) == [
        {
            "method": "GET",
            "path": "/users/v1/_debug",
            "url": f"{ORIGIN}/users/v1/_debug",
            "template": False,
        },
        _write("POST", "/users/v1/_debug"),
        {
            "method": "GET",
            "path": "/users/v1/{username}",
            "url": f"{ORIGIN}/users/v1/{{username}}",
            "template": True,
        },
        _write("DELETE", "/users/v1/{username}"),
        _write("PUT", "/users/v1/{username}"),
        {"method": "HEAD", "path": "/health", "url": f"{ORIGIN}/health", "template": False},
        {"method": "OPTIONS", "path": "/health", "url": f"{ORIGIN}/health", "template": False},
        _write("PATCH", "/health"),
    ]


@pytest.mark.parametrize(
    ("base", "expected"),
    [("/api/v2", "/api/v2/x"), ("api/v2/", "/api/v2/x"), ("/", "/x"), (None, "/x"), (5, "/x")],
)
def test_parse_swagger2_base_path(base, expected):
    text = json.dumps({"swagger": "2.0", "basePath": base, "paths": {"/x": {"get": {}}}})
    assert _paths(text) == [expected]


@pytest.mark.parametrize(
    ("servers", "expected"),
    [
        ([], ["/x"]),
        ([{"url": ""}], ["/x"]),  # what VAmPI serves
        ([{"url": "/"}], ["/x"]),
        ([{"url": "/v1/"}], ["/v1/x"]),
        ([{"url": "v1"}], ["/docs/v1/x"]),  # relative to the document
        ([{"url": "http://APP.test:8080/v3"}], ["/v3/x"]),
        ([{"url": "https://other.test/v1"}], []),
        ([{"url": "//other.test/v1"}], []),  # starts with "/" but names another host
        ([{"url": "http://app.test:9999"}], []),
        ([{"url": "http://app.test:bad"}], []),
        ([{"url": "http://[bad"}], []),
        ([{"url": "https://other.test"}, "junk", {"url": "/v4"}], ["/v4/x"]),
    ],
)
def test_parse_openapi3_servers_stay_on_the_document_origin(servers, expected):
    assert _paths(_spec({"/x": {"get": {}}}, servers=servers)) == expected


def test_parse_normalizes_and_deduplicates_paths():
    text = _spec(
        {
            "//a///b/": {"get": {}},
            "/a/b": {"get": {}},
            "/": {"get": {}},
            "no-slash": {"get": {}},
            "/has space": {"get": {}},
            "/line\nbreak": {"get": {}},
            "/up/../admin": {"get": {}},
            "/q?x=1": {"get": {}},
            "/tick`": {"get": {}},
            "/lone\ud800": {"get": {}},
            "/" + "a" * 300: {"get": {}},
            "/bad-item": ["get"],
            "/bad-operation": {"get": "nope"},
        }
    )
    assert _paths(text) == ["/a/b", "/"]
    assert normalize_path(None) == ""


def test_parse_caps_the_number_of_endpoints():
    assert len(_paths(_spec({f"/p{i}": {"get": {}} for i in range(1000)}))) == MAX_ENDPOINTS


@pytest.mark.parametrize(
    "text",
    [
        "",
        "not json",
        "{broken",
        "[]",
        "{" * 5000,
        '{"a":' * 100_000,
        '{"paths": {"/x": {"get": {}}}}',
        '{"openapi": "3.0.0"}',
        '{"openapi": "3.0.0", "paths": ["/x"]}',
        '{"openapi": null, "paths": {"/x": null}}',
        '[{"openapi": "3.0.0", "paths": {"/x": {"get": {}}}}]',
    ],
)
def test_parse_ignores_anything_that_is_not_a_usable_spec(text):
    assert parse_openapi(text, DOC) == []


def test_the_recorded_vampi_benchmark_spec_is_tracked():
    # The run that stopped early: its real spec must yield the endpoint it missed.
    log = Path(__file__).parents[1] / "docs/benchmarks/v0.4.0-level/gotiq-http.jsonl"
    entries = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
    entry = next(e for e in entries if e["request"]["url"].endswith("/openapi.json"))
    paths = _paths(entry["response"]["body"], entry["request"]["url"])
    assert {"/createdb", "/users/v1", "/users/v1/_debug", "/books/v1"} <= set(paths)


def test_spec_source_uses_only_the_path():
    assert spec_source(f"{ORIGIN}/openapi.json?token=abc") == "openapi:/openapi.json"
    assert doc_source("robots", f"{ORIGIN}/robots.txt") == "robots:/robots.txt"
    assert doc_source("sitemap", f"{ORIGIN}/sitemap.xml") == "sitemap:/sitemap.xml"


def test_parse_robots_keeps_literal_same_origin_paths():
    text = (
        "# comment\nUser-agent: *\n"
        "Disallow: /ftp\n"
        "Disallow: /metrics/\n"
        "Allow: /api/*\n"
        "Disallow: /createdb\n"
        "Disallow: *\n"
        "Disallow: https://other.test/x\n"
        "Sitemap: https://other.test/sitemap.xml\n"
        "Disallow: /ftp\n"
    )
    assert parse_robots(text, f"{ORIGIN}/robots.txt") == [
        {"method": "GET", "path": "/ftp", "url": f"{ORIGIN}/ftp", "template": False},
        {"method": "GET", "path": "/metrics", "url": f"{ORIGIN}/metrics", "template": False},
        {"method": "GET", "path": "/api", "url": f"{ORIGIN}/api", "template": False},
        {"method": "GET", "path": "/createdb", "url": f"{ORIGIN}/createdb", "template": False},
    ]
    assert parse_robots("not robots", f"{ORIGIN}/robots.txt") == []
    assert parse_robots("Disallow: /x", "not-a-url") == []


def test_parse_sitemap_keeps_same_origin_paths_and_unescapes():
    xml = (
        '<?xml version="1.0"?><urlset>'
        f"<url><loc>{ORIGIN}/</loc></url>"
        f"<url><loc>{ORIGIN}/products?page=1</loc></url>"
        f"<url><loc>{ORIGIN}/search?q=a&amp;b=c</loc></url>"
        "<url><loc>http://other.test/out</loc></url>"
        "<url><loc>/relative/path/</loc></url>"
        "<url><loc>not a url</loc></url>"
        "</urlset>"
    )
    assert parse_sitemap(xml, f"{ORIGIN}/sitemap.xml") == [
        {"method": "GET", "path": "/", "url": f"{ORIGIN}/", "template": False},
        {"method": "GET", "path": "/products", "url": f"{ORIGIN}/products", "template": False},
        {"method": "GET", "path": "/search", "url": f"{ORIGIN}/search", "template": False},
        {
            "method": "GET",
            "path": "/relative/path",
            "url": f"{ORIGIN}/relative/path",
            "template": False,
        },
    ]
    assert parse_sitemap("<urlset></urlset>", f"{ORIGIN}/sitemap.xml") == []


# ---- classification --------------------------------------------------------


@pytest.mark.parametrize("path", ["/createdb", "/admin/Create-DB/now", "/auth/logout", "/setup"])
def test_state_changing_paths_are_classified(path):
    assert "state-changing path segment" in auto_skip_reason(path)


@pytest.mark.parametrize(
    "path", ["/", "/users/v1/_debug", "/settings", "/deleted-items", "/seeds", "/x/{reset}"]
)
def test_ordinary_paths_are_not_classified(path):
    assert auto_skip_reason(path) == ""


def test_state_changing_reason_names_the_segment():
    assert auto_skip_reason("/createdb") == (
        "state-changing path segment 'createdb'; not probed automatically"
    )


# ---- matching --------------------------------------------------------------


def _endpoint(path: str, method: str = "GET", origin: str = ORIGIN) -> dict:
    return {"method": method, "path": path, "url": origin + path, "template": "{" in path}


def _matched(endpoints: list[dict], method: str, url: str) -> list[str]:
    return [ep["path"] for ep in match_endpoints(endpoints, method, url)]


def test_exact_match_beats_a_template():
    endpoints = [_endpoint("/users/v1/{username}"), _endpoint("/users/v1/_debug")]
    assert _matched(endpoints, "GET", "/users/v1/_debug") == ["/users/v1/_debug"]
    assert _matched(endpoints, "GET", "/users/v1/alice") == ["/users/v1/{username}"]


def test_exact_path_with_another_method_still_blocks_the_template():
    endpoints = [_endpoint("/users/{id}"), _endpoint("/users/me", "HEAD")]
    assert _matched(endpoints, "GET", "/users/me") == []


def test_match_ignores_query_and_trailing_slash_but_not_method():
    endpoints = [_endpoint("/books/v1"), _endpoint("/")]
    for url in ("/books/v1", "/books/v1/", "/books/v1?x=/y", f"{ORIGIN}/books//v1/?a=1"):
        assert _matched(endpoints, "get", url) == ["/books/v1"]
    assert _matched(endpoints, "GET", ORIGIN) == ["/"]
    assert _matched(endpoints, "HEAD", "/books/v1") == []
    assert _matched(endpoints, "POST", "/books/v1") == []


def test_template_covers_exactly_one_non_empty_segment():
    endpoints = [_endpoint("/a/{id}/b"), _endpoint("/files/{name}.json"), _endpoint("/x.y/{z}")]
    assert _matched(endpoints, "GET", "/a/1/b") == ["/a/{id}/b"]
    assert _matched(endpoints, "GET", "/a/1/2/b") == []
    assert _matched(endpoints, "GET", "/a//b") == []
    assert _matched(endpoints, "GET", "/files/r.json") == ["/files/{name}.json"]
    assert _matched(endpoints, "GET", "/files/.json") == []
    # Spec text is literal, never a pattern.
    assert _matched(endpoints, "GET", "/xqy/1") == []


def test_a_request_to_another_origin_covers_nothing():
    endpoints = [_endpoint("/x"), _endpoint("/y", origin="http://app.test")]
    assert _matched(endpoints, "GET", "http://other.test/x") == []
    assert _matched(endpoints, "GET", "http://app.test:80/y") == ["/y"]


def test_a_hostile_template_cannot_stall_matching():
    # As a regex this would backtrack for a very long time.
    endpoints = [_endpoint("/" + "{a}x" * 45 + "!")]
    assert _matched(endpoints, "GET", "/" + "x" * 8000) == []


# ---- harness, gate and report ----------------------------------------------


def _harness(tmp_path, url: str = ORIGIN, budget: int = 30, **scope) -> Harness:
    h = Harness(tmp_path)
    h.init(name="Shop", track="bounty", mode="pro")
    h.set_field("scope.authorization", "Self-owned local test range")
    h.set_field("scope.allow", json.dumps(scope.get("allow", [url])))
    h.set_field("scope.deny", json.dumps(scope.get("deny", [])))
    h.set_field("scope.budget", json.dumps({"max_requests": budget}))
    h.set_field("scope.rules", json.dumps(["read-only payloads only"]))
    return h


def _discover(h: Harness, *paths: str) -> dict[str, int]:
    found = parse_openapi(_spec({p: {"get": {}} for p in paths}), DOC)
    return h.record_surface(discovered=found, source=spec_source(DOC))


def _endpoints(h: Harness) -> dict[str, dict]:
    return {
        ep["path"]: ep
        for ep in h.case()["surface"]["endpoints"]
        if ep["method"] in ("GET", "HEAD", "OPTIONS")
    }


def test_record_surface_assigns_ids_and_keeps_existing_status(tmp_path):
    h = _harness(tmp_path)
    assert h.case()["surface"] == {"endpoints": []}
    assert _discover(h, "/a", "/createdb") == {
        "added": 2,
        "updated": 0,
        "untested": 1,
        "dropped": 0,
    }
    assert _endpoints(h)["/a"] == {
        "id": "EP-1",
        "method": "GET",
        "path": "/a",
        "url": f"{ORIGIN}/a",
        "template": False,
        "status": "untested",
        "request_ids": [],
        "skip_reason": "",
        "source": "openapi:/docs/openapi.json",
    }
    assert _endpoints(h)["/createdb"]["status"] == "skipped"

    probe = {"method": "GET", "url": f"{ORIGIN}/a", "request_id": "REQ-1"}
    assert h.record_surface(**probe)["updated"] == 1
    assert h.record_surface(**probe)["updated"] == 0  # same request, no duplicate id
    assert _discover(h, "/a", "/b") == {
        "added": 1,
        "updated": 0,
        "untested": 1,
        "dropped": 0,
    }
    assert _endpoints(h)["/a"]["status"] == "tested"
    assert _endpoints(h)["/a"]["request_ids"] == ["REQ-1"]
    assert _endpoints(h)["/b"]["id"] == "EP-3"


def test_a_real_test_upgrades_a_skipped_endpoint(tmp_path):
    h = _harness(tmp_path)
    _discover(h, "/createdb")
    h.record_surface(method="GET", url=f"{ORIGIN}/createdb", request_id="REQ-1")
    assert _endpoints(h)["/createdb"]["status"] == "tested"
    assert _endpoints(h)["/createdb"]["skip_reason"] == ""


def test_the_endpoint_cap_covers_the_whole_case(tmp_path):
    h = _harness(tmp_path)
    _discover(h, *(f"/a{i}" for i in range(200)))
    assert _discover(h, *(f"/b{i}" for i in range(200)))["added"] == MAX_ENDPOINTS - 200


def test_record_surface_leaves_a_closed_case_alone(tmp_path):
    h = _harness(tmp_path)
    h.close("Stopping here.")
    before = h.case()
    assert _discover(h, "/a")["added"] == 0
    assert h.case() == before


def test_skip_validates_its_input_and_writes_an_audit_entry(tmp_path):
    h = _harness(tmp_path)
    _discover(h, "/a", "/b", "/createdb")
    h.record_surface(method="GET", url=f"{ORIGIN}/b", request_id="REQ-1")
    with pytest.raises(HarnessError, match="reason is required"):
        h.skip_surface_endpoint("EP-1", "  ")
    with pytest.raises(HarnessError, match="at most"):
        h.skip_surface_endpoint("EP-1", "x" * 1000)
    with pytest.raises(HarnessError, match="contains a secret"):
        h.skip_surface_endpoint("EP-1", "needs AKIAABCDEFGHIJKLMNOP")
    with pytest.raises(HarnessError, match="no endpoint 'EP-9'"):
        h.skip_surface_endpoint("EP-9", "reason")
    with pytest.raises(HarnessError, match="already tested"):
        h.skip_surface_endpoint("EP-2", "reason")
    with pytest.raises(HarnessError, match="already skipped"):
        h.skip_surface_endpoint("EP-3", "reason")
    assert h.skip_surface_endpoint("EP-1", "Sends\nemail to users").startswith("Skipped EP-1.")
    assert _endpoints(h)["/a"]["skip_reason"] == "Sends email to users"
    assert h.case()["audit"][-1]["action"] == "skip_surface"
    assert h.case()["audit"][-1]["detail"] == "EP-1: Sends email to users"


def test_mark_surface_tested_validates_its_input_and_records_reference(tmp_path):
    h = _harness(tmp_path)
    _discover(h, "/a", "/b", "/createdb")
    h.record_surface(method="GET", url=f"{ORIGIN}/b", request_id="REQ-1")
    with pytest.raises(HarnessError, match="reference is required"):
        h.mark_surface_tested("EP-1", "  ")
    with pytest.raises(HarnessError, match="at most"):
        h.mark_surface_tested("EP-1", "x" * 1000)
    with pytest.raises(HarnessError, match="contains a secret"):
        h.mark_surface_tested("EP-1", "needs AKIAABCDEFGHIJKLMNOP")
    with pytest.raises(HarnessError, match="no endpoint 'EP-9'"):
        h.mark_surface_tested("EP-9", "GET /a -> 200")
    with pytest.raises(HarnessError, match="already tested"):
        h.mark_surface_tested("EP-2", "GET /b -> 200")
    assert h.mark_surface_tested("EP-1", "GET /a ->\n404, evidence E-1").startswith(
        "Marked EP-1 tested."
    )
    endpoint = _endpoints(h)["/a"]
    assert endpoint["status"] == "tested"
    assert endpoint["skip_reason"] == ""
    assert endpoint["test_reference"] == "GET /a -> 404, evidence E-1"
    assert h.case()["audit"][-1]["action"] == "test_surface"
    assert h.case()["audit"][-1]["detail"] == "EP-1: GET /a -> 404, evidence E-1"

    # A real test is stronger than an automatic skip, so it can upgrade a skipped entry.
    assert h.mark_surface_tested("EP-3", "GET /createdb -> 405").startswith("Marked EP-3 tested.")
    skipped = _endpoints(h)["/createdb"]
    assert skipped["status"] == "tested" and skipped["skip_reason"] == ""
    assert report_surface(h.case()).ok


def test_mark_surface_tested_rejects_a_closed_case(tmp_path):
    h = _harness(tmp_path)
    _discover(h, "/a")
    h.close("Stopping here.")
    with pytest.raises(HarnessError, match="closed"):
        h.mark_surface_tested("EP-1", "GET /a -> 200")


def test_record_surface_document_validates_url_text_and_size(tmp_path):
    h = _harness(tmp_path)
    for bad_url, message in (
        ("", "http or https URL"),
        ("ftp://app.test/x", "http or https URL"),
        ("http://app.test/a b", "http or https URL"),
        ("http://app.test:bad/x", "invalid port"),
    ):
        with pytest.raises(HarnessError, match=message):
            record_surface_document(h, document_url=bad_url, text="{}")
    with pytest.raises(HarnessError, match="text must be a string"):
        record_surface_document(h, document_url=f"{ORIGIN}/openapi.json", text=None)  # type: ignore[arg-type]
    with pytest.raises(HarnessError, match="larger than"):
        record_surface_document(
            h,
            document_url=f"{ORIGIN}/openapi.json",
            text="x" * (MAX_SURFACE_DOC_BYTES + 1),
        )
    assert record_surface_document(h, document_url=f"{ORIGIN}/openapi.json", text="{}") == {
        "source": "openapi:/openapi.json",
        "kind": "openapi",
        "parsed": 0,
        "in_scope": 0,
        "added": 0,
        "updated": 0,
        "untested": 0,
        "dropped": 0,
        "note": (
            "No read-only endpoints were parsed. Send OpenAPI 3 or Swagger 2 JSON text, "
            "robots.txt text or sitemap XML text."
        ),
    }


@pytest.mark.parametrize("field", ["surface", "surface.endpoints", "surface.endpoints.EP-1.status"])
def test_surface_is_reserved(tmp_path, field):
    h = _harness(tmp_path)
    _discover(h, "/a")
    with pytest.raises(HarnessError, match="managed by the harness"):
        h.set_field(field, "[]")
    with pytest.raises(HarnessError, match="managed by the harness"):
        h.add_item(field, "{}")
    assert _endpoints(h)["/a"]["status"] == "untested"


@pytest.mark.parametrize("surface", [None, [], {}, {"endpoints": None}, {"endpoints": ["x"]}])
def test_old_or_odd_cases_without_a_ledger_still_work(surface):
    case = {"stage": "report", "surface": surface}
    assert report_surface(case).ok
    assert report_surface({"stage": "report"}).ok
    assert summarize(case)["total"] == 0
    assert "API surface" not in case_brief(case)
    assert "API surface" not in render_report(case)


def test_an_old_case_file_gains_a_ledger_on_first_use(tmp_path):
    h = _harness(tmp_path)
    case = h.case()
    del case["surface"]
    h.store.save_case(case)
    assert h.surface_summary()["total"] == 0
    assert _discover(h, "/a")["added"] == 1


def test_gate_lists_untested_endpoints_and_truncates(tmp_path):
    h = _harness(tmp_path)
    _discover(h, *(f"/p{i}" for i in range(15)))
    message = report_surface(h.case()).message
    assert "EP-1 GET /p0" in message and "EP-12 GET /p11" in message
    assert "EP-13" not in message and "... and 3 more" in message
    assert "kaiken_surface_skip" in message and "{...}" in message

    case = {**h.case(), "stage": "report"}
    assert "report.surface" in CHECKERS
    assert "report.surface" in [item.id for item in evaluate_stage(case).blockers]

    # A skip without a reason never counts as covered.
    case["surface"]["endpoints"] = [{"id": "EP-1", "status": "skipped", "skip_reason": " "}]
    assert not report_surface(case).ok
    assert summarize(case)["untested"] == 1


def test_brief_report_and_json_show_coverage(tmp_path):
    h = _harness(tmp_path)
    _discover(h, "/createdb", *(f"/p{i}" for i in range(12)))
    h.record_surface(method="GET", url=f"{ORIGIN}/p0", request_id="REQ-1")
    case = h.case()

    brief = case_brief(case)
    assert "13 read-only endpoint(s) from API docs, 1 tested, 1 skipped, 11 untested." in brief
    assert "- EP-3 GET /p1\n" in brief and "- ... and 1 more" in brief

    for rendered in (render_report(case), render_report({**case, "status": "closed"})):
        assert "## API surface coverage" in rendered
        assert "- Tested: 1\n- Skipped: 1\n- Untested: 11" in rendered
        assert "- Skipped `GET /createdb`: state-changing path segment 'createdb'" in rendered

    surface = json.loads(findings_json(case))["surface"]
    assert (surface["total"], surface["tested"], surface["untested"]) == (13, 1, 11)


def test_prompts_state_the_coverage_rule():
    task = plan_task(build_scan_plan(targets=[ORIGIN], authorized_by="Lab owner"))
    for text in (SYSTEM_PROMPT, task):
        assert "kaiken_surface" in text and "kaiken_surface_skip" in text
        assert "surface_sweep" in text


# ---- tools against a live local API ----------------------------------------


class _ApiHandler(BaseHTTPRequestHandler):
    """A small VAmPI-like API. The spec body can be replaced per test."""

    def log_message(self, format, *args):
        return

    def do_GET(self) -> None:
        path = self.path.split("?", 1)[0]
        self.server.requests.append(path)  # type: ignore[attr-defined]
        host = self.headers.get("Host") or "127.0.0.1"
        if path == "/openapi.json":
            status, text = 200, self.server.spec  # type: ignore[attr-defined]
        elif path == "/broken-docs":
            status, text = 500, self.server.spec  # type: ignore[attr-defined]
        elif path == "/robots.txt":
            status, text = (
                200,
                "User-agent: *\nDisallow: /ftp\nDisallow: /metrics\nDisallow: /createdb\n",
            )
        elif path == "/sitemap.xml":
            sitemap = (
                '<?xml version="1.0"?><urlset>'
                f"<url><loc>http://{host}/products</loc></url>"
                f"<url><loc>http://{host}/ftp/acquisitions.md</loc></url>"
                "<url><loc>http://other.test/out</loc></url>"
                "</urlset>"
            )
            status, text = 200, sitemap
        elif path in ("/users/v1", "/users/v1/_debug"):
            status, text = 200, json.dumps({"users": [{"username": "name1"}]})
        else:
            status, text = 404, "not found"
        data = text.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


VAMPI_LIKE = _spec(
    {
        "/createdb": {"get": {}},
        "/users/v1": {"get": {}},
        "/users/v1/_debug": {"get": {}},
        "/users/v1/{username}": {"get": {}, "delete": {}},
        "/users/v1/login": {"post": {}},
    },
    servers=[{"url": ""}],
)


@pytest.fixture
def api():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _ApiHandler)
    server.spec = VAMPI_LIKE  # type: ignore[attr-defined]
    server.requests = []  # type: ignore[attr-defined]
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01})
    thread.start()
    try:
        yield SimpleNamespace(url=f"http://127.0.0.1:{server.server_address[1]}", server=server)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_http_request_discovers_then_covers_endpoints(tmp_path, api):
    h = _harness(tmp_path, api.url)
    out = _http_request(h, url="/openapi.json")
    assert out.startswith("HTTP 200")
    assert "Discovered 6 read-only API endpoint(s) from API docs." in out
    assert "3 endpoint(s) still untested" in out
    assert _endpoints(h)["/createdb"]["status"] == "skipped"
    assert _endpoints(h)["/users/v1"]["source"] == "openapi:/openapi.json"
    assert "Discovered" not in _http_request(h, url="/openapi.json")  # nothing new

    _http_request(h, url="/users/v1/_debug")
    assert _endpoints(h)["/users/v1/_debug"]["status"] == "tested"
    assert _endpoints(h)["/users/v1/_debug"]["request_ids"] == ["REQ-3"]
    assert _endpoints(h)["/users/v1/{username}"]["status"] == "untested"
    assert not report_surface(h.case()).ok

    # A 404 is a reached answer, not a tested endpoint; it still needs a skip or a real test.
    assert _http_request(h, url="/users/v1/nobody").startswith("HTTP 404")
    missed = _endpoints(h)["/users/v1/{username}"]
    assert missed["status"] == "reached"
    assert missed["status_class"] == "4xx" and missed["http_status"] == 404
    assert missed["identity"] == "operator"
    assert not report_surface(h.case()).ok
    h.skip_surface_endpoint("EP-4", "Placeholder id returns 404; no user object readable")

    assert "still untested" not in _http_request(h, url="/users/v1?page=1")
    assert report_surface(h.case()).ok  # the skipped /createdb and EP-4 do not block


def test_a_failed_connection_does_not_count_as_a_test(tmp_path, api):
    h = _harness(tmp_path, api.url)
    _http_request(h, url="/openapi.json")
    api.server.shutdown()
    api.server.server_close()
    assert _http_request(h, url="/users/v1").startswith("HTTP request failed")
    failed = _endpoints(h)["/users/v1"]
    assert failed["status"] == "reached" and failed["status_class"] == "failed"
    assert failed["http_status"] is None
    assert not report_surface(h.case()).ok


def test_http_request_tracks_robots_and_sitemap_paths(tmp_path, api):
    h = _harness(tmp_path, api.url)
    out = _http_request(h, url="/robots.txt")
    assert "HTTP 200" in out
    assert "Discovered 3 read-only API endpoint(s) from discovery files." in out
    endpoints = _endpoints(h)
    assert endpoints["/ftp"]["source"] == "robots:/robots.txt"
    assert endpoints["/ftp"]["status"] == "untested"
    assert endpoints["/metrics"]["source"] == "robots:/robots.txt"
    assert endpoints["/createdb"]["status"] == "skipped"

    out = _http_request(h, url="/sitemap.xml")
    assert "from discovery files" in out
    endpoints = _endpoints(h)
    assert endpoints["/products"]["source"] == "sitemap:/sitemap.xml"
    assert endpoints["/ftp/acquisitions.md"]["source"] == "sitemap:/sitemap.xml"
    assert "/out" not in endpoints
    assert report_surface(h.case()).ok is False


def test_method_override_does_not_count_as_a_read_only_test(tmp_path, api):
    h = _harness(tmp_path, api.url)
    h.approve("http-write", "Lab write test", approved_by="Lab owner")
    _http_request(h, url="/openapi.json")
    _http_request(h, url="/users/v1", headers={"X-HTTP-Method-Override": "DELETE"})
    assert _endpoints(h)["/users/v1"]["status"] == "untested"


def test_endpoints_outside_the_recorded_scope_are_not_tracked(tmp_path, api):
    h = _harness(
        tmp_path,
        allow=[f"{api.url}/users", f"{api.url}/openapi.json"],
        deny=[f"{api.url}/users/v1/_debug"],
    )
    _http_request(h, url=f"{api.url}/openapi.json")
    assert set(_endpoints(h)) == {"/users/v1", "/users/v1/{username}"}


@pytest.mark.parametrize(
    "spec", ["{broken", '{"a":' * 30_000, '{"openapi": 3, "paths": {"/x": 1}}']
)
def test_malformed_specs_never_break_http_request(tmp_path, api, spec):
    api.server.spec = spec
    h = _harness(tmp_path, api.url)
    assert _http_request(h, url="/openapi.json").startswith("HTTP 200")
    assert h.case()["surface"]["endpoints"] == []


def test_a_spec_in_an_error_response_is_ignored(tmp_path, api):
    h = _harness(tmp_path, api.url)
    assert _http_request(h, url="/broken-docs").startswith("HTTP 500")
    assert h.case()["surface"]["endpoints"] == []


def test_a_ledger_failure_still_returns_the_response(tmp_path, api, monkeypatch):
    h = _harness(tmp_path, api.url)

    def fail(**kwargs):
        raise HarnessError("timed out waiting for the Kaiken case lock")

    monkeypatch.setattr(h, "record_surface", fail)
    out = _http_request(h, url="/users/v1")
    assert out.startswith("HTTP 200") and "name1" in out
    assert "API surface ledger was not updated: timed out" in out


@pytest.mark.parametrize(
    "body",
    [
        "<html><head><title>Index of /ftp</title></head><body><h1>Index of /ftp</h1></body>",
        "<h1>listing directory /ftp</h1><ul><li><a href='acquisitions.md'>acquisitions.md</a></li></ul>",
        "<title>Index of /</title>",
    ],
)
def test_body_signals_flags_a_directory_listing(body):
    signals, _records = _body_signals(body)
    assert "directory-listing" in signals


@pytest.mark.parametrize(
    "body",
    [
        "<html><body><h1>Welcome</h1><p>Our index of products is below.</p></body></html>",
        '{"items": ["a", "b"]}',
        "<title>Search results for listing a directory</title>",
    ],
)
def test_body_signals_does_not_flag_ordinary_pages_as_listings(body):
    signals, _records = _body_signals(body)
    assert "directory-listing" not in signals


def test_surface_sweep_probes_in_one_batch_and_reports_signals(tmp_path, api):
    h = _harness(tmp_path, api.url)
    _http_request(h, url="/openapi.json")
    api.server.requests.clear()
    out = _surface_sweep(h, limit=MAX_SWEEP_ENDPOINTS)
    assert "Swept 3 of 3 untested endpoint(s); 1 still untested." in out
    assert "Every request used the normal scope, budget and logging rules." in out
    assert "REQ-2  GET /users/v1 -> 200" in out
    assert "sensitive fields: username" in out
    assert "records=1" in out
    assert "REQ-6  GET /users/v1/{username} -> 404" in out
    assert "reached, not tested (4xx)" in out
    assert out.count("random-path control") == 2
    assert "random-path control REQ-3 answered differently" in out
    assert "random-path control REQ-5 answered differently" in out
    assert "Sensitive field names are hints, not findings." in out
    assert "name1" not in out  # values never leave the HTTP log
    assert "/createdb" not in api.server.requests
    real_paths = [p for p in api.server.requests if ".kaiken-control-" not in p]
    assert sorted(real_paths) == ["/users/v1", "/users/v1/1", "/users/v1/_debug"]
    assert len(api.server.requests) == 5  # each 200 hit also asked a random sibling path
    endpoints = _endpoints(h)
    assert endpoints["/users/v1"]["status"] == "tested"
    assert endpoints["/users/v1/_debug"]["status"] == "tested"
    assert endpoints["/users/v1/{username}"]["status"] == "reached"
    assert endpoints["/users/v1"]["request_ids"] == ["REQ-2"]
    assert endpoints["/users/v1"]["control_request_id"] == "REQ-3"
    assert endpoints["/users/v1"]["control_same"] is False
    assert endpoints["/users/v1/_debug"]["request_ids"] == ["REQ-4"]
    assert endpoints["/users/v1/_debug"]["control_request_id"] == "REQ-5"
    # The random control path also looks like the templated /users/v1/{username} route.
    assert endpoints["/users/v1/{username}"]["request_ids"] == ["REQ-3", "REQ-6"]
    assert not report_surface(h.case()).ok
    h.skip_surface_endpoint("EP-4", "Placeholder id returns 404; nothing sensitive")
    assert report_surface(h.case()).ok
    assert (
        _surface_sweep(h)
        == "No untested read-only API endpoints. Use kaiken_surface for the ledger."
    )


# ---- paths that only the crawler suggested ------------------------------------

CRAWLED_PAGES = {
    "/": (
        "text/html",
        (
            '<a href="/about">About</a> <a href="/old">Old</a> <a href="/item?id=5">Item</a>'
            '<a href="/orders/57">Order</a><form action="/search"><input name="q"></form>'
        ),
    ),
    "/about": ("text/html", "<p>About</p>"),
    "/item?id=5": ("text/html", "<p>Item 5</p>"),
    "/app.js": ("text/javascript", 'load("/profile")'),
}


class _CrawledSite(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        return

    def do_GET(self) -> None:
        self.server.requests.append(self.path)  # type: ignore[attr-defined]
        kind, text = CRAWLED_PAGES.get(self.path, ("text/html", f"Cannot GET {self.path}"))
        if self.path.startswith("/api"):
            kind, text = "application/json", '{"error": "no such route"}'
        self.send_response(200 if self.path in CRAWLED_PAGES else 404)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(text)))
        self.end_headers()
        self.wfile.write(text.encode())


@pytest.fixture
def crawled(tmp_path):
    server = ThreadingHTTPServer(("127.0.0.1", 0), _CrawledSite)
    server.requests = []  # type: ignore[attr-defined]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    h = _harness(tmp_path, f"http://127.0.0.1:{server.server_address[1]}", budget=60)
    yield h, server
    server.shutdown()
    server.server_close()


def test_sweep_closes_paths_only_the_crawler_suggested(crawled):
    h, server = crawled
    _http_request(h, url="/app.js")
    _crawl_site(h)
    server.requests.clear()
    out = _surface_sweep(h, limit=MAX_SWEEP_ENDPOINTS)
    endpoints = _endpoints(h)
    closed = {path for path, ep in endpoints.items() if ep["status"] == "skipped"}
    # Guesses and a dead link. The 404 page names the path, which does not matter.
    assert closed == {"/admin", "/login", "/uploads", "/old"}
    assert "Closed 4 path(s) that only the crawler suggested" in out
    reason = endpoints["/admin"]["skip_reason"]
    request_id = endpoints["/admin"]["request_ids"][-1]
    assert "404 like a random missing path" in reason and request_id in reason
    # Still open: another 404 page, a script, a form, a link that worked with a query, a template.
    kept = {path for path, ep in endpoints.items() if ep["status"] == "reached"}
    assert kept == {"/api", "/profile", "/search", "/item", "/orders/{id}"}
    assert not report_surface(h.case()).ok
    # One control for the whole folder, and the next sweep leaves closed paths alone.
    assert sum(".kaiken-control-" in path for path in server.requests) == 1
    server.requests.clear()
    assert "Closed" not in _surface_sweep(h)
    assert not {"/admin", "/login", "/uploads", "/old"} & set(server.requests)
    # A later request opens the path again.
    _http_request(h, url="/admin")
    assert _endpoints(h)["/admin"]["status"] == "reached"


def test_sweep_keeps_a_missing_path_from_documents_and_scripts(crawled):
    h, _server = crawled
    url = h.case()["scope"]["allow"][0]
    for source in ("openapi:/openapi.json", "javascript:/", "robots:/robots.txt", "browser:/"):
        path = f"/gone-{source.split(':')[0]}"
        h.record_surface(
            discovered=[{"method": "GET", "path": path, "url": url + path, "template": False}],
            source=source,
        )
    out = _surface_sweep(h)
    assert "4 still untested" in out and "Closed" not in out
    assert {ep["status"] for ep in _endpoints(h).values()} == {"reached"}


def test_sweep_keeps_a_crawled_path_without_a_control(crawled):
    h, _server = crawled
    url = h.case()["scope"]["allow"][0]
    h.record_surface(
        discovered=[{"method": "GET", "path": "/admin", "url": url + "/admin", "template": False}],
        source="crawl:/",
    )
    h.set_field("scope.budget", {"max_requests": 1})  # none left for the control
    assert "1 still untested" in _surface_sweep(h)
    assert _endpoints(h)["/admin"]["status"] == "reached"


def test_surface_sweep_respects_budget_limit_and_validation(tmp_path, api):
    h = _harness(tmp_path, api.url, budget=1)
    _http_request(h, url="/users/v1")  # uses the only allowed request, not part of the ledger
    h.record_surface(
        discovered=[
            {
                "method": "GET",
                "path": "/users/v1",
                "url": f"{api.url}/users/v1",
                "template": False,
            },
            {
                "method": "GET",
                "path": "/users/v1/_debug",
                "url": f"{api.url}/users/v1/_debug",
                "template": False,
            },
        ],
        source="openapi:/openapi.json",
    )
    out = _surface_sweep(h, limit=5)
    assert "Swept 0 of 2 untested endpoint(s); 2 still untested." in out
    assert "Stopped early:" in out and "request budget reached (1)" in out
    assert [p for p in api.server.requests if p.endswith("_debug")] == []

    with pytest.raises(HarnessError, match=f"between 1 and {MAX_SWEEP_ENDPOINTS}"):
        _surface_sweep(h, limit=0)
    with pytest.raises(HarnessError, match="between 1 and"):
        _surface_sweep(h, limit="2")  # type: ignore[arg-type]


def test_surface_tools_and_the_readonly_belt(tmp_path, api):
    h = _harness(tmp_path, api.url)
    root = {tool.name: tool for tool in build_tools(h, ToolOptions())}
    readonly = {
        tool.name: tool
        for tool in build_tools(h, ToolOptions(readonly=True, include_agent_tools=False))
    }
    assert "kaiken_surface" in readonly and "kaiken_surface_skip" not in readonly
    assert "surface_sweep" in root and "surface_sweep" in readonly

    # Discovery by a read-only subagent lands in the shared ledger.
    readonly["http_request"].handler(url="/openapi.json")
    shown = json.loads(root["kaiken_surface"].handler())
    assert (shown["total"], shown["skipped"], shown["untested"]) == (6, 3, 3)

    for ep in shown["endpoints"]:
        if ep["status"] == "untested":
            assert not report_surface(h.case()).ok
            root["kaiken_surface_skip"].handler(endpoint_id=ep["id"], reason="Out of time")
    assert report_surface(h.case()).ok


# ---- scan stop rule --------------------------------------------------------


class _Scripted(Provider):
    def __init__(self, turns: list[ModelTurn]) -> None:
        super().__init__("scripted-surface")
        self._turns = list(turns)
        self.results: list[list[ToolResult]] = []

    def first_turn(self, *, system: str, user: str, tools: list[dict]) -> ModelTurn:
        return self._turns.pop(0)

    def next_turn(self, *, results: list[ToolResult], tools: list[dict]) -> ModelTurn:
        self.results.append(results)
        return self._turns.pop(0) if self._turns else ModelTurn(text="Script finished.")


def test_scan_does_not_stop_until_every_endpoint_is_covered(tmp_path, api):
    h = _harness(tmp_path, api.url)
    h.set_field("map.assets", json.dumps([api.url]))
    h.set_field("map.entrypoints", json.dumps(["GET /users/v1"]))
    h.set_field("map.trust_boundaries", json.dumps(["client -> API"]))
    h.add_hypothesis(
        title="Anyone can list users",
        bug_class="broken access control",
        target="GET /users/v1",
        why="No authentication is required.",
        impact="User data is exposed.",
        test_plan="Request the list with no credentials.",
    )
    h.add_evidence(kind="request", summary="User list", hypothesis_id="H-1", redacted=True)
    h.prove_hypothesis("H-1", "An anonymous caller lists users.", ["E-1"])
    report = {
        "title": "Anyone can list users",
        "severity": "medium",
        "summary": "The user list needs no authentication.",
        "steps": ["Request /users/v1."],
        "impact": "User data is exposed.",
        "fix": "Require authentication.",
        "verification": "Repeat the request and expect 401.",
        "hypothesis_id": "H-1",
        "evidence_ids": ["E-1"],
        "private": True,
    }
    ids = count(1)

    def turn(name: str, **arguments) -> ModelTurn:
        return ModelTurn(tool_calls=[ToolCall(f"c{next(ids)}", name, arguments)])

    provider = _Scripted(
        [
            turn("http_request", url="/openapi.json"),
            turn("http_request", url="/users/v1"),
            turn("kaiken_set", field="report", value=json.dumps(report)),  # too early
            turn("kaiken_surface"),
            turn("http_request", url="/users/v1/_debug"),
            turn("kaiken_surface_skip", endpoint_id="EP-4", reason="Covered by _debug output"),
            turn("kaiken_close", reason="This turn must never run."),
        ]
    )
    result = run_loop(
        h,
        provider,
        "Scan the API",
        max_turns=20,
        stop_on_report=True,
        sandbox_enabled=False,
        browser_enabled=False,
    )
    assert result.stop_reason == "report_recorded"
    assert result.turns == 6  # not 3, when the report was first recorded
    assert result.incomplete is False
    case = h.case()
    assert report_recorded(case)
    assert case["status"] == "open"
    assert "DRAFT" not in render_report(case)
