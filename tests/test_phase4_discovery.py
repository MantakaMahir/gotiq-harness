"""Phase 4 discovery: JS route resolution, same-site crawler, write and GraphQL surface."""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from kaiken import crawler, jsroutes
from kaiken.errors import HarnessError
from kaiken.service import Harness
from kaiken.surface import (
    auto_skip_reason,
    doc_source,
    parse_graphql,
    parse_graphql_full,
    parse_openapi,
    parse_openapi_full,
    summarize,
)
from kaiken.tools import record_surface_document

SITE = "https://shop.test"
JS = f"{SITE}/assets/app.js"
DOC = "http://app.test:8080/docs/openapi.json"
ORIGIN = "http://app.test:8080"


def _js(js: str, *, page_origin: str = SITE, script_url: str = JS) -> jsroutes.ScriptHints:
    return jsroutes.extract(js, script_url, page_origin)


def _routes(hints: jsroutes.ScriptHints) -> set[tuple[str, str]]:
    return {(route.method, route.path) for route in hints.routes}


def _routes_of(js: str) -> set[tuple[str, str]]:
    return _routes(_js(js))


# ---- 4.5 JavaScript routes ---------------------------------------------------


def test_resolves_simple_constants_joined_with_plus():
    assert ("GET", "/api/v2/orders") in _routes_of('const API="/api/v2";fetch(API + "/orders")')
    hints = _js('const API="/api";const USERS=API+"/users";fetch(USERS + "/" + id + "/notes")')
    assert ("GET", "/api/users/{id}/notes") in _routes(hints)


def test_resolves_template_literals_with_known_constants():
    hints = _js('const base="/api/v2";fetch(`${base}/orders/${orderId}`)')
    assert ("GET", "/api/v2/orders/{orderId}") in _routes(hints)
    hints = _js(f'const ORIGIN="{SITE}";fetch(`${{ORIGIN}}/api/me`)')
    assert ("GET", "/api/me") in _routes(hints)
    hints = _js('const base="/api";n.default.get(`${base}/users`)')
    assert ("GET", "/api/users") in _routes(hints)


def test_resolves_inline_axios_base_url():
    hints = _js(
        'const api=axios.create({baseURL:"/api/v2"});'
        'api.get("/users");api.post("/orders");api.get(`/teams/${teamId}`)'
    )
    routes = _routes(hints)
    assert ("GET", "/api/v2/users") in routes
    assert ("POST", "/api/v2/orders") in routes
    assert ("GET", "/api/v2/teams/{teamId}") in routes
    assert ("GET", "/users") not in routes
    assert all(route.path != "/api/v2" for route in hints.routes)


def test_resolves_nearby_base_url_bindings():
    hints = _js('this.baseURL="/api/v2";this.get("/users")')
    assert ("GET", "/api/v2/users") in _routes(hints)
    hints = _js('const baseURL="/api/v2";axios.get("/users")')
    assert ("GET", "/api/v2/users") in _routes(hints)
    hints = _js(f'const b=axios.create({{baseURL:"{SITE}/api/v2"}});b.get("/users")')
    assert ("GET", "/api/v2/users") in _routes(hints)
    # Do not double the prefix when the call already carries it.
    hints = _js('const api=axios.create({baseURL:"/api/v2"});api.get("/api/v2/users")')
    assert ("GET", "/api/v2/users") in _routes(hints)


def test_foreign_base_url_keeps_existing_hint_behavior():
    hints = _js('const c=axios.create({baseURL:"https://api.shop.test/v1"});c.get("/orders")')
    assert set(hints.hosts) == {"https://api.shop.test"}
    assert hints.hosts["https://api.shop.test"] == {"/v1"}
    assert "https://api.shop.test" in hints.api_hosts
    assert ("GET", "/orders") in _routes(hints)
    assert not any(route.path == "/v1/orders" for route in hints.routes)


def test_dynamic_base_urls_are_not_treated_as_same_origin():
    hints = _js(
        "const BASE=getBase();const api=axios.create({baseURL: BASE});"
        'api.get("/orders");getBase().get("/hidden");'
    )
    normal = {(r.method, r.path) for r in hints.routes if r.kind != "base-unknown"}
    assert ("GET", "/orders") not in normal
    assert ("GET", "/hidden") not in normal
    unknown = {(r.method, r.path) for r in hints.routes if r.kind == "base-unknown"}
    assert {("GET", "/orders"), ("GET", "/hidden")} <= unknown


def test_base_url_identifier_constants_are_resolved():
    same = _js('const BASE="/api/v2";const api=axios.create({baseURL: BASE});api.get("/users")')
    assert ("GET", "/api/v2/users") in _routes(same)
    foreign = _js(
        'const BASE="https://api.shop.test/v1";const api=axios.create({baseURL: BASE});'
        'api.get("/orders")'
    )
    assert set(foreign.hosts) == {"https://api.shop.test"}
    assert "https://api.shop.test" in foreign.api_hosts
    assert not any(r.kind != "base-unknown" and r.path == "/v1/orders" for r in foreign.routes)
    unknown = _js('const BASE=getBase();const api=axios.create({baseURL: BASE});api.get("/orders")')
    assert ("GET", "/orders") not in {
        (r.method, r.path) for r in unknown.routes if r.kind != "base-unknown"
    }


def test_resolves_fetch_wrappers_and_url_variables():
    hints = _js(
        'const api="/api/v2";function req(path, opts){return fetch(api + path, opts)}'
        'req("/orders");req("/users")'
    )
    routes = _routes(hints)
    assert ("GET", "/api/v2/orders") in routes
    assert ("GET", "/api/v2/users") in routes
    hints = _js('const request=(path)=>fetch("/api" + path);request("/items")')
    assert ("GET", "/api/items") in _routes(hints)
    hints = _js('const API="/api";const getJson=(p)=>fetch(`${API}${p}`);getJson("/health")')
    assert ("GET", "/api/health") in _routes(hints)
    hints = _js('const url="/api/orders";fetch(url)')
    assert ("GET", "/api/orders") in _routes(hints)
    hints = _js('const url="/api/orders";axios.post(url)')
    assert ("POST", "/api/orders") in _routes(hints)
    hints = _js('const req=(url,o)=>fetch(url,o);req("/api/ping")')
    assert ("GET", "/api/ping") in _routes(hints)


def test_resolves_xhr_open_and_request_literals():
    assert ("GET", "/api/items") in _routes_of(
        'const x=new XMLHttpRequest();x.open("GET","/api/items")'
    )
    assert ("POST", "/api/orders") in _routes_of(
        'const x=new XMLHttpRequest();x.open("post","/api/orders")'
    )
    assert ("GET", "/api/feed") in _routes_of('new Request("/api/feed")')
    assert ("POST", "/api/upload") in _routes_of(
        'fetch(new Request("/api/upload",{method:"POST"}))'
    )
    hints = _js('const API="/api";const x=new XMLHttpRequest();x.open("GET",API+"/list")')
    assert ("GET", "/api/list") in _routes(hints)


def test_unknown_base_suffix_is_kept_as_base_unknown_hint():
    hints = _js('const API=getBase();fetch(API + "/api/orders")')
    hinted = [route for route in hints.routes if route.kind == "base-unknown"]
    assert [(r.method, r.path, r.base_unknown) for r in hinted] == [("GET", "/api/orders", True)]
    assert ("GET", "/api/orders") not in {
        (r.method, r.path) for r in hints.routes if r.kind != "base-unknown"
    }

    shop = _js(
        "class A{constructor(){this.hostServer=''}feedback(){"
        "return this.http.get(this.hostServer+`/api/Feedbacks`)}}"
    )
    assert any(
        r.kind == "base-unknown" and r.path == "/api/Feedbacks" and r.method == "GET"
        for r in shop.routes
    )
    unknown_tpl = _js("fetch(`${base}/api/items`)")
    assert any(r.kind == "base-unknown" and r.path == "/api/items" for r in unknown_tpl.routes)
    # Arbitrary joined strings are not routes.
    assert _routes_of('const x = prefix + "/not-a-route";') == set()


def test_merge_observed_requests_dedupes_and_strips_queries():
    hints = _js('fetch("/api/me")')
    merged = jsroutes.merge_observed(
        hints.routes,
        [
            {"method": "GET", "url": f"{SITE}/api/me"},
            {"method": "GET", "url": f"{SITE}/api/orders?expand=items"},
            ("POST", "/api/orders"),
            {"method": "GET", "url": "/api/orders?page=2"},
            {"method": "GET", "url": f"{SITE}/api/me#top"},
            "https://shop.test/api/observed",
        ],
        page_origin=SITE,
    )
    keys = [(route.method, route.path, route.kind) for route in merged]
    assert ("GET", "/api/me", "fetch") in keys
    assert ("GET", "/api/orders", "observed") in keys
    assert ("POST", "/api/orders", "observed") in keys
    assert ("GET", "/api/observed", "observed") in keys
    assert sum(1 for m, p, _ in keys if (m, p) == ("GET", "/api/orders")) == 1
    assert sum(1 for m, p, _ in keys if (m, p) == ("GET", "/api/me")) == 1

    page_hints = _js('{"href":"/about"}')
    merged = jsroutes.merge_observed(
        page_hints.routes,
        [{"method": "GET", "url": f"{SITE}/about"}],
        page_origin=SITE,
    )
    assert [(r.method, r.path) for r in merged if r.path == "/about"] == [("", "/about")]


# ---- 4.6 same-site crawler ---------------------------------------------------


def _outcome(url, status, body, content_type="text/html; charset=utf-8", headers=None):
    hs = {"Content-Type": content_type} if content_type else {}
    if headers:
        hs.update(headers)
    body_text = body.decode("utf-8", errors="replace") if isinstance(body, bytes) else body
    return SimpleNamespace(url=url, status=status, headers=hs, body=body_text)


class _Site:
    def __init__(self, pages):
        self.pages = pages
        self.calls = []

    def fetch(self, url):
        self.calls.append(url)
        entry = self.pages.get(url)
        if entry is None:
            return _outcome(url, 404, "not found", "text/plain")
        return entry(url) if callable(entry) else entry


def test_crawler_maps_pages_links_forms_and_query_parameters():
    base = "http://127.0.0.1:8000"
    home = """<html><head><title> Home page </title></head><body>
      <a href="/about">About</a>
      <a href="/search?q=hello&amp;lang=en">Search</a>
      <a href="/logout">Log out</a>
      <a href="https://other.test/out">Out</a>
      <a href="mailto:a@b.test">mail</a>
      <a href="#top">top</a>
      <form action="/login" method="post">
        <input name="user" type="text">
        <input name="password" type="password">
        <input type="hidden" name="csrf" value="HIDDEN_SECRET_VALUE">
      </form>
      <form action="/search" method="get"><input name="q"></form>
      <form action="https://other.test/steal" method="post"><input name="x"></form>
      </body></html>"""
    about = """<html><head><title>About</title></head><body>
      <a href="/">Home</a><a href="/about">Self</a></body></html>"""
    secret = "SECRET_BODY_VALUE"
    pages = {
        base + "/": _outcome(base + "/", 200, home),
        base + "/about": _outcome(base + "/about", 200, about),
        base + "/search?q=hello&lang=en": _outcome(
            base + "/search?q=hello&lang=en",
            200,
            "<title>Results</title><a href='/item/1?q=x'>one</a>",
        ),
        base + "/item/1?q=x": _outcome(
            base + "/item/1?q=x", 200, f"<title>Item</title><p>{secret}</p>"
        ),
    }
    site = _Site(pages)
    result = crawler.crawl(base + "/", site.fetch, max_pages=10, max_depth=2, extra_paths=())

    assert result["origin"] == base
    urls = [page["url"] for page in result["pages"]]
    assert base + "/" in urls and base + "/about" in urls
    assert base + "/search?q=hello&lang=en" in urls
    assert base + "/item/1?q=x" in urls
    assert base + "/logout" not in site.calls
    assert not any(call.startswith("https://other.test") for call in site.calls)
    assert len(site.calls) == len(set(site.calls))

    home_page = result["pages"][0]
    assert home_page["status"] == 200 and home_page["title"] == "Home page"
    assert base + "/about" in home_page["links"]
    assert base + "/logout" in home_page["links"]
    assert not any("other.test" in link for link in home_page["links"])

    forms = {form["method"] + " " + form["action"]: form for form in home_page["forms"]}
    login = forms["POST " + base + "/login"]
    assert [(f["name"], f["type"]) for f in login["fields"]] == [
        ("user", "text"),
        ("password", "password"),
        ("csrf", "hidden"),
    ]
    assert any(
        form["action"] == base + "/search" and form["method"] == "GET"
        for form in home_page["forms"]
    )
    assert any("other.test/steal" in form["action"] for form in home_page["forms"])

    params = {(p["path"], p["name"], p["source"]) for p in result["query_parameters"]}
    assert ("/search", "q", "link") in params
    assert ("/search", "lang", "link") in params
    assert ("/search", "q", "form") in params
    assert ("/item/1", "q", "link") in params
    assert not any(p["path"] == "/login" for p in result["query_parameters"])

    endpoints = {(e["method"], e["path"]): e for e in result["endpoints"]}
    assert endpoints[("GET", "/about")]["needs_approval"] is False
    assert endpoints[("GET", "/about")]["action_class"] == "read"
    assert endpoints[("GET", "/item/{id}")]["template"] is True
    assert endpoints[("GET", "/item/{id}")]["needs_approval"] is False
    assert endpoints[("POST", "/login")]["needs_approval"] is True
    assert endpoints[("POST", "/login")]["action_class"] == "needs_approval"
    assert endpoints[("GET", "/search")]["needs_approval"] is False
    assert ("GET", "/logout") in endpoints and endpoints[("GET", "/logout")][
        "needs_approval"
    ] is True
    assert not any(method != "GET" and path == "/steal" for method, path in endpoints)

    blob = json.dumps(result)
    assert secret not in blob and "HIDDEN_SECRET_VALUE" not in blob


def test_crawler_records_start_query_parameters():
    base = "http://app.test"
    pages = {
        base + "/app?startparam=1": _outcome(base + "/app?startparam=1", 200, "<title>App</title>")
    }
    result = crawler.crawl(
        base + "/app?startparam=1",
        _Site(pages).fetch,
        max_pages=2,
        max_depth=1,
        extra_paths=(),
    )
    params = {(p["path"], p["name"], p["source"]) for p in result["query_parameters"]}
    assert ("/app", "startparam", "start") in params


def test_crawler_same_origin_caps_depth_pages_and_extra_paths():
    base = "http://app.test"
    pages = {
        base + "/": _outcome(
            base + "/",
            200,
            '<a href="/p1">1</a><a href="http://app.test:80/p2">2</a>'
            '<a href="https://app.test/p3">tls</a><a href="http://app.test:9000/p4">port</a>'
            '<a href="//evil.test/p5">other</a>',
        ),
        base + "/p1": _outcome(
            base + "/p1", 200, f'<a href="{base}/p2">2</a><a href="/deep">d</a>'
        ),
        base + "/p2": _outcome(base + "/p2", 200, '<a href="/p3">3</a>'),
        base + "/p3": _outcome(base + "/p3", 200, "<title>3</title>"),
        base + "/admin": _outcome(base + "/admin", 200, "<title>Admin</title>"),
        base + "/extra": _outcome(base + "/extra", 200, "<title>Extra</title>"),
    }
    site = _Site(pages)
    result = crawler.crawl(
        base + "/", site.fetch, max_pages=3, max_depth=1, extra_paths=("/admin", "/extra")
    )
    assert len(result["pages"]) <= 3
    assert len(site.calls) <= 3
    assert site.calls[0] == base + "/"
    assert base + "/p1" in site.calls  # default port is the same origin
    assert not any(
        "evil.test" in call or ":9000" in call or call.startswith("https://") for call in site.calls
    )
    assert base + "/deep" not in site.calls  # depth cap
    assert len(result["pages"]) == len({page["url"] for page in result["pages"]})

    site2 = _Site(
        {
            base + "/": _outcome(base + "/", 200, "<title>Root</title>"),
            base + "/admin": _outcome(base + "/admin", 200, "<title>Admin</title>"),
            base + "/extra": _outcome(base + "/extra", 200, "<title>Extra</title>"),
        }
    )
    result2 = crawler.crawl(
        base + "/", site2.fetch, max_pages=5, max_depth=1, extra_paths=("/admin", "/extra")
    )
    assert site2.calls[1:] == [base + "/admin", base + "/extra"]
    assert {page["url"] for page in result2["pages"]} >= {base + "/admin", base + "/extra"}
    endpoints = {(e["method"], e["path"]) for e in result2["endpoints"]}
    assert ("GET", "/admin") in endpoints and ("GET", "/extra") in endpoints


def test_crawler_skips_binary_non_html_and_handles_missing_headers_and_loops():
    base = "http://site.test:8080"
    pages = {
        base + "/": _outcome(
            base + "/",
            200,
            '<a href="/img">img</a><a href="/data">json</a><a href="/file.pdf">pdf</a>'
            '<a href="/plain">plain</a><a href="/">self</a><a href="/ok">ok</a>',
        ),
        base + "/img": _outcome(base + "/img", 200, b"\x89PNG\r\n\x1a\nsecretbytes", "image/png"),
        base + "/data": _outcome(
            base + "/data", 200, '{"secret":"JSON_SECRET"}', "application/json"
        ),
        base + "/file.pdf": _outcome(base + "/file.pdf", 200, "%PDF SECRET", "application/pdf"),
        base + "/plain": _outcome(base + "/plain", 200, "just text SECRET", "text/plain"),
        base + "/ok": _outcome(base + "/ok", 200, "<html><title>OK</title></html>", ""),
    }
    site = _Site(pages)
    result = crawler.crawl(base + "/", site.fetch, max_pages=10, max_depth=2, extra_paths=())
    urls = {page["url"] for page in result["pages"]}
    assert urls == {base + "/", base + "/ok"}
    assert len(site.calls) == len(set(site.calls))
    blob = json.dumps(result)
    assert "JSON_SECRET" not in blob and "secretbytes" not in blob and "just text" not in blob


def test_crawler_is_deterministic_and_validates_limits():
    base = "http://det.test"
    pages = {
        base + "/": _outcome(base + "/", 200, '<a href="/a">a</a><a href="/b">b</a>'),
        base + "/a": _outcome(base + "/a", 200, '<a href="/b">b</a>'),
        base + "/b": _outcome(base + "/b", 200, "<title>B</title>"),
    }
    first = crawler.crawl(base + "/", _Site(pages).fetch, max_pages=10, max_depth=2, extra_paths=())
    second = crawler.crawl(
        base + "/", _Site(pages).fetch, max_pages=10, max_depth=2, extra_paths=()
    )
    assert first == second
    with pytest.raises(ValueError, match="max_pages"):
        crawler.crawl(base + "/", _Site(pages).fetch, max_pages=0)
    with pytest.raises(ValueError, match="max_depth"):
        crawler.crawl(base + "/", _Site(pages).fetch, max_depth=-1)


# ---- 4.7 write routes and GraphQL -------------------------------------------


def _openapi(paths: dict) -> str:
    return json.dumps({"openapi": "3.0.3", "servers": [{"url": ""}], "paths": paths})


def test_openapi_write_operations_are_parsed_and_need_approval():
    text = _openapi(
        {
            "/login": {"post": {"operationId": "login", "summary": "Log in"}},
            "/transfer": {"post": {"operationId": "transfer", "summary": "Transfer funds"}},
            "/orders/{id}": {
                "get": {"operationId": "getOrder"},
                "put": {},
                "patch": {},
                "delete": {},
            },
        }
    )
    found, dropped, reason = parse_openapi_full(text, DOC)
    assert dropped == 0 and reason == ""
    by = {(ep["method"], ep["path"]): ep for ep in found}
    read = by[("GET", "/orders/{id}")]
    assert read == {
        "method": "GET",
        "path": "/orders/{id}",
        "url": f"{ORIGIN}/orders/{{id}}",
        "template": True,
        "operation_id": "getOrder",
    }
    for method in ("PUT", "PATCH", "DELETE"):
        entry = by[(method, "/orders/{id}")]
        assert entry["needs_approval"] is True
        assert entry["action_class"] == "needs_approval"
        assert entry["note"] and "approval" in entry["note"]
    for path in ("/login", "/transfer"):
        entry = by[("POST", path)]
        assert entry["needs_approval"] is True and entry["action_class"] == "needs_approval"
        reason = auto_skip_reason(path, entry)
        assert reason.startswith("state-changing method POST")
        assert "http-write approval" in reason
    assert auto_skip_reason("/users/v1", {"method": "GET"}) == ""
    assert "state-changing path segment" in auto_skip_reason("/createdb")
    assert parse_openapi(text, DOC) == found


def _harness(tmp_path) -> Harness:
    h = Harness(tmp_path)
    h.init(name="Discovery")
    h.set_field("scope.authorization", "Self-owned local lab")
    h.set_field("scope.allow", json.dumps(["http://app.test:8080"]))
    h.set_field("scope.budget", json.dumps({"max_requests": 30}))
    h.set_field("scope.rules", json.dumps(["read-only payloads only"]))
    return h


def test_openapi_write_operations_reach_the_ledger_as_skipped_for_approval(tmp_path):
    h = _harness(tmp_path)
    spec = _openapi(
        {
            "/login": {"post": {}},
            "/transfer": {"post": {}},
            "/orders": {"get": {}},
        }
    )
    result = record_surface_document(h, document_url=DOC, text=spec)
    assert result["added"] == 3
    assert result["untested"] == 1
    endpoints = {(e["method"], e["path"]): e for e in h.case()["surface"]["endpoints"]}
    assert endpoints[("GET", "/orders")]["status"] == "untested"
    for path in ("/login", "/transfer"):
        entry = endpoints[("POST", path)]
        assert entry["status"] == "skipped"
        assert "http-write approval" in entry["skip_reason"]
        assert "needs approval" in entry["skip_reason"]
    summary = summarize(h.case())
    assert summary["total"] == 3 and summary["untested"] == 1 and summary["skipped"] == 2
    assert summary["auto_skipped"] == 2


INTROSPECTION = {
    "data": {
        "__schema": {
            "queryType": {"name": "Query"},
            "mutationType": {"name": "Mutation"},
            "types": [
                {
                    "kind": "OBJECT",
                    "name": "Query",
                    "fields": [
                        {"name": "user", "description": "Fetch a user"},
                        {"name": "transfers"},
                    ],
                },
                {
                    "kind": "OBJECT",
                    "name": "Mutation",
                    "fields": [
                        {"name": "login", "description": "Log in"},
                        {"name": "transfer", "description": "Move money"},
                    ],
                },
                {"kind": "OBJECT", "name": "User", "fields": [{"name": "email"}]},
            ],
        }
    }
}


def test_graphql_introspection_json_queries_and_mutations():
    text = json.dumps(INTROSPECTION)
    found, dropped, reason = parse_graphql_full(text, f"{ORIGIN}/graphql")
    assert dropped == 0 and reason == ""
    assert len(found) == 4
    by_name = {ep["operation_id"]: ep for ep in found}
    assert set(by_name) == {"user", "transfers", "login", "transfer"}
    for name in ("user", "transfers"):
        ep = by_name[name]
        assert ep["path"] == "/graphql" and ep["url"] == f"{ORIGIN}/graphql"
        assert ep["needs_approval"] is False and ep["action_class"] == "read"
        assert "query" in ep["method"].lower()
    for name in ("login", "transfer"):
        ep = by_name[name]
        assert ep["path"] == "/graphql" and ep["needs_approval"] is True
        assert ep["action_class"] == "needs_approval"
        assert "mutation" in ep["method"].lower()
        assert auto_skip_reason("/graphql", ep).startswith("state-changing method MUTATION")
    assert parse_graphql(text, f"{ORIGIN}/graphql") == found
    # Raw __schema without the data envelope is accepted too.
    raw = {"__schema": INTROSPECTION["data"]["__schema"]}
    assert len(parse_graphql(json.dumps(raw), f"{ORIGIN}/graphql")) == 4


SDL = '''
"""Root schema description."""
schema {
  query: QueryRoot
  mutation: MutationRoot
}

type QueryRoot {
  user(id: ID!): User
  users(limit: Int = 10, filter: String): [User!]!
}

type MutationRoot {
  login(input: LoginInput!): AuthPayload
  transfer(from: ID!, to: ID!, amount: Float!): TransferResult
}

type User implements Node {
  id: ID!
  email: String
}

input LoginInput { username: String! password: String! }
'''


def test_graphql_sdl_queries_and_mutations():
    found, dropped, reason = parse_graphql_full(SDL, f"{ORIGIN}/api/graphql")
    assert dropped == 0 and reason == ""
    by_name = {ep["operation_id"]: ep for ep in found}
    assert set(by_name) == {"user", "users", "login", "transfer"}
    assert by_name["user"]["needs_approval"] is False
    assert by_name["users"]["action_class"] == "read"
    assert by_name["login"]["needs_approval"] is True
    assert by_name["transfer"]["action_class"] == "needs_approval"
    assert all(ep["path"] == "/api/graphql" for ep in found)
    assert all(ep["url"] == f"{ORIGIN}/api/graphql" for ep in found)
    assert all("mutation" in by_name[n]["method"].lower() for n in ("login", "transfer"))
    # Default root type names work without a schema block.
    default = "type Query { me: User } type Mutation { updateMe(name: String): User }"
    default_eps = parse_graphql(default, f"{ORIGIN}/graphql")
    assert {(ep["operation_id"], ep["needs_approval"]) for ep in default_eps} == {
        ("me", False),
        ("updateMe", True),
    }


def test_graphql_documents_are_detected_through_the_document_path_and_ledger(tmp_path):
    h = _harness(tmp_path)
    result = record_surface_document(
        h, document_url=f"{ORIGIN}/graphql", text=json.dumps(INTROSPECTION)
    )
    assert result["added"] == 4
    assert result["untested"] == 2
    endpoints = {
        (e["method"], e["path"], e.get("operation_id")): e for e in h.case()["surface"]["endpoints"]
    }
    assert endpoints[("QUERY user", "/graphql", "user")]["status"] == "untested"
    mutation = endpoints[("MUTATION login", "/graphql", "login")]
    assert mutation["status"] == "skipped"
    assert "http-write approval" in mutation["skip_reason"]
    # SDL is detected the same way.
    h2 = _harness(tmp_path / "sdl")
    sdl_result = record_surface_document(h2, document_url=f"{ORIGIN}/graphql", text=SDL)
    assert sdl_result["added"] == 4
    assert summarize(h2.case())["untested"] == 2
    # OpenAPI YAML handling and malformed JSON are unchanged.
    with pytest.raises(HarnessError, match="larger than"):
        record_surface_document(h2, document_url=f"{ORIGIN}/openapi.json", text="x" * 1_000_001)
    yaml = record_surface_document(
        h2,
        document_url=f"{ORIGIN}/openapi.yaml",
        text="openapi: 3.0.0\npaths:\n  /x:\n    get: {}\n",
    )
    assert yaml["parsed"] == 0 and "YAML" in yaml["note"]
    assert parse_graphql("not graphql at all", f"{ORIGIN}/graphql") == []
    assert doc_source("graphql", f"{ORIGIN}/graphql") == "graphql:/graphql"
