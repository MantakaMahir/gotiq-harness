"""js_routes: routes, API paths and hosts named in JavaScript bundles."""

from __future__ import annotations

import importlib.util
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import ClassVar

import pytest

from kaiken import jsroutes
from kaiken.cli import main
from kaiken.errors import HarnessError
from kaiken.providers import ModelTurn, Provider, ToolCall
from kaiken.service import Harness
from kaiken.tools import ToolOptions, _http_request, _js_routes, build_tools

SITE = "https://shop.test"


def _routes(js, url=f"{SITE}/_next/static/chunks/a.js"):
    return {(r.method, r.path) for r in jsroutes.extract(js, url, SITE).routes}


# ---- extraction --------------------------------------------------------------


@pytest.mark.parametrize(
    ("js", "expected"),
    [
        ('fetch("/api/orders")', ("GET", "/api/orders")),
        ("fetch(`/api/users/${e.userId}/orders`)", ("GET", "/api/users/{userId}/orders")),
        ("fetch(`/api/u/${encodeURIComponent(t)}`)", ("GET", "/api/u/{param}")),
        ('fetch("/api/users/"+e.id+"/notes")', ("GET", "/api/users/{id}/notes")),
        ('fetch("/api/users/".concat(e.id,"/notes"))', ("GET", "/api/users/{id}/notes")),
        ('fetch("/save",{method:"POST",body:b})', ("POST", "/save")),
        ('fetch("/save",{headers:h,method:t})', ("", "/save")),
        ('fetch("/a");fetch("/b",{method:"POST"})', ("GET", "/a")),
        ('n.default.post("/orders",e)', ("POST", "/orders")),
        ('axios({method:"delete",url:"/orders/1"})', ("DELETE", "/orders/1")),
        ('fetch("/a",{method:"POST"});fetch("/b")', ("GET", "/b")),
        ('l("/api/cards",{body:e})', ("", "/api/cards")),
        ('new EventSource("/events/live")', ("GET", "/events/live")),
        ('{"href":"/about"}', ("", "/about")),
        ('r.push("/checkout?step=1")', ("", "/checkout")),
        ('self.__next_f.push([1,"{\\"href\\":\\"/deals\\"}"])', ("", "/deals")),
        ('{"/shop/[slug]":["static\\u002Fchunks\\u002Fpages\\u002Fs.js"]}', ("", "/shop/[slug]")),
        ("// GET /internal/health - for the dashboard", ("GET", "/internal/health")),
    ],
)
def test_extracts_routes_from_minified_code(js, expected):
    assert expected in _routes(js)


@pytest.mark.parametrize(
    "js",
    [
        'x="/";y="//";z="/a/b"',
        'fetch("/logo.png")',
        "var r=/api/;s='/'+x",
        '"/api/ with spaces"',
        'fetch("/api/key/AKIAIOSFODNN7EXAMPLE")',
        'fetch("/' + "a" * 400 + '")',
    ],
)
def test_ignores_text_that_is_not_a_route(js):
    assert _routes(js) == set()


def test_other_hosts_are_kept_apart_without_secrets():
    hints = jsroutes.extract(
        'const a=axios.create({baseURL:"https://api.shop.test/v2"});'
        'fetch("https://user:hunter2@api.shop.test/v2/me?token=s3cr3t");'
        '"https://www.w3.org/2000/svg";"https://a/b";"https://cdn.test/lib";'
        'new WebSocket("wss://live.test/feed");fetch("https://shop.test/api/own")',
        f"{SITE}/app.js",
        SITE,
    )
    assert set(hints.hosts) == {"https://api.shop.test", "https://cdn.test", "https://live.test"}
    assert hints.hosts["https://api.shop.test"] == {"/v2", "/v2/me"}
    assert "https://api.shop.test" in hints.api_hosts and "https://cdn.test" not in hints.api_hosts
    assert [r.path for r in hints.routes] == ["/api/own"]
    assert "hunter2" not in repr(hints) and "s3cr3t" not in repr(hints)


def test_finds_the_chunks_that_code_names():
    runtime = (
        'a.u=e=>"static/chunks/"+(({7:"x"})[e]||e)+"."+{12:"0a1b2c3d4e",34:"ffee00112233"}[e]+".js"'
    )
    url = f"{SITE}/_next/static/chunks/webpack.js"
    assert jsroutes.extract(runtime, url, SITE).scripts == [
        f"{SITE}/_next/static/chunks/12.0a1b2c3d4e.js",
        f"{SITE}/_next/static/chunks/34.ffee00112233.js",
    ]
    vite = 'import("./Orders-x1.js");d=["assets/Admin-y2.js"];//# sourceMappingURL=index.js.map'
    hints = jsroutes.extract(vite, f"{SITE}/assets/index.js", SITE)
    assert hints.scripts == [f"{SITE}/assets/Orders-x1.js", f"{SITE}/assets/Admin-y2.js"]
    assert hints.source_map == f"{SITE}/assets/index.js.map"


def test_reads_links_forms_and_inline_code_from_a_page():
    page = """<base href="/shop/"><a href="sale?x=1">s</a><a href="https://other.test/x">o</a>
      <form action="/login" method="post"></form><script src="app.js"></script>
      <link rel="modulepreload" href="/m.js"><script>fetch('/api/me')</script><a href="mailto:a@b">m</a>"""
    hints = jsroutes.read_page(page, f"{SITE}/shop/")
    found = {(r.method, r.path) for r in hints.routes}
    assert found == {("GET", "/api/me"), ("POST", "/login"), ("", "/shop/sale")}
    assert hints.scripts == [f"{SITE}/shop/app.js", f"{SITE}/m.js"]


@pytest.mark.parametrize(
    "hostile",
    [
        '"/' * 300_000,
        "`/${" * 200_000,
        'fetch("/a"' + "+a" * 300_000,
        'static/chunks/"+' + "{" * 300_000,
        "static/chunks/'+" * 20_000,
        '"/x".concat(' + "(" * 300_000,
        "https://" * 100_000,
        'url:"/a' * 100_000,
        "<script>" * 50_000,
        "sk_live_abcdefghijklmnop1234 " * 10_000,
        "headers:{" + "a," * 300_000,
        '"sources":[' * 50_000,
    ],
)
def test_hostile_scripts_finish_quickly(hostile):
    started = time.monotonic()
    jsroutes.extract(hostile, f"{SITE}/a.js", SITE)
    jsroutes.read_page(hostile, f"{SITE}/")
    jsroutes.is_app_shell(hostile)
    jsroutes.read_source_map(
        json.dumps({"sources": ["a"], "sourcesContent": [hostile]}), SITE, SITE
    )
    assert time.monotonic() - started < 6


# ---- the tool ------------------------------------------------------------------

PAGE = """<html><body><div id="__next"></div>
<script src="/_next/static/chunks/framework-1.js"></script>
<script src="/_next/static/chunks/pages/_app-2.js"></script>
<script src="/_next/static/b1/_buildManifest.js"></script>
<script src="https://cdn.other.test/tag.js"></script></body></html>"""
FILES = {
    "/": ("text/html", PAGE),
    "/_next/static/b1/_buildManifest.js": (
        "text/javascript",
        (
            'self.__BUILD_MANIFEST={"/":["static/chunks/pages/index-3.js"],'
            '"/account/[id]":["static/chunks/pages/account-4.js"]}'
        ),
    ),
    "/_next/static/chunks/pages/_app-2.js": (
        "text/javascript",
        (
            'fetch("/api/session");fetch(`/api/orders/${t.orderId}`);'
            'fetch("/api/orders",{method:"POST"});fetch("/private/keys")'
        ),
    ),
    "/_next/static/chunks/pages/account-4.js": (
        "text/javascript",
        'fetch("/api/account");"https://cdn.other.test/x"//# sourceMappingURL=account-4.js.map',
    ),
    "/_next/static/chunks/framework-1.js": ("text/javascript", "var react=1"),
    "/moved": ("text/html", ""),
}


class _Spa(BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.hits.append(self.path)
        kind, body = self.server.files.get(self.path, ("text/html", PAGE))  # SPA fallback
        self.send_response(302 if self.path == "/moved" else 200)
        if self.path == "/moved":
            self.send_header("Location", "/")
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body.encode())))
        self.end_headers()
        self.wfile.write(body.encode())

    def log_message(self, *args):
        return


@pytest.fixture
def spa(tmp_path):
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Spa)
    server.hits = []
    server.files = dict(FILES)
    server.url = f"http://127.0.0.1:{server.server_port}"
    threading.Thread(target=server.serve_forever, daemon=True).start()
    h = Harness(tmp_path)
    h.init()
    h.set_field("scope.authorization", "Self-owned test range")
    h.set_field("scope.allow", [server.url])
    h.set_field("scope.deny", [server.url + "/private"])
    h.set_field("scope.budget", {"max_requests": 30})
    h.set_field("scope.rules", ["read-only"])
    yield h, server
    server.shutdown()
    server.server_close()


def test_base_unknown_routes_are_marked_in_output_and_not_tracked(spa):
    h, server = spa
    server.files["/_next/static/chunks/pages/account-4.js"] = (
        "text/javascript",
        'const API=getBase();fetch(API + "/api/orders");',
    )
    result = json.loads(_js_routes(h))
    items = {item["path"]: item for item in result["api"]}
    assert items["/api/orders"].get("base_unknown") is True
    assert "base URL" in result.get("base_url_note", "") or "base_unknown" in json.dumps(result)
    tracked = {ep["path"] for ep in h.surface_summary()["endpoints"]}
    assert "/api/orders" not in tracked


def test_dynamic_base_url_routes_are_not_tracked(spa):
    h, server = spa
    server.files["/_next/static/chunks/pages/account-4.js"] = (
        "text/javascript",
        (
            'const B=getBase();const api=axios.create({baseURL:B});api.get("/orders");'
            'getBase().get("/hidden");'
        ),
    )
    result = json.loads(_js_routes(h))
    items = {item["path"]: item for item in result["api"]}
    assert items["/orders"].get("base_unknown") is True
    assert items["/hidden"].get("base_unknown") is True
    tracked = {ep["path"] for ep in h.surface_summary()["endpoints"]}
    assert "/orders" not in tracked and "/hidden" not in tracked


def test_inventory_of_a_next_style_app(spa):
    h, server = spa
    result = json.loads(_js_routes(h))
    listed = {(item["method"], item["path"]) for item in result["api"]}
    assert listed == {
        ("GET", "/api/session"),
        ("GET", "/api/orders/{orderId}"),
        ("POST", "/api/orders"),
        ("GET", "/api/account"),
        ("GET", "/private/keys"),
    }
    assert result["pages"] == ["/account/[id]"]
    assert result["scripts"]["out_of_scope"] == ["https://cdn.other.test/tag.js"]
    assert result["source_maps"] == [f"{server.url}/_next/static/chunks/pages/account-4.js.map"]
    # The page, then the manifest first, and nothing twice. The map is read last.
    assert server.hits[0] == "/" and server.hits[1].endswith("_buildManifest.js")
    assert len(server.hits) == len(set(server.hits))
    assert [path.endswith(".map") for path in server.hits].index(True) == len(server.hits) - 1
    assert "could not be read as a source map (HTTP 200, text/html)" in result["notes"][-1]

    # Only reads the site clearly answers are tracked. Denied paths never are.
    tracked = {ep["path"] for ep in h.surface_summary()["endpoints"]}
    assert tracked == {"/api/session", "/api/orders/{orderId}", "/api/account"}
    assert result["tracked"]["untested"] == 3
    assert h.case()["usage"]["http_requests"] == len(server.hits)
    assert len(json.dumps(result)) < 4_000


def test_an_external_api_host_is_reported_and_never_contacted(spa):
    h, server = spa
    other = ThreadingHTTPServer(("127.0.0.1", 0), _Spa)
    other.hits, other.files = [], {}
    threading.Thread(target=other.serve_forever, daemon=True).start()
    api = f"http://127.0.0.1:{other.server_port}"
    server.files["/_next/static/chunks/pages/_app-2.js"] = (
        "text/javascript",
        f'const c=axios.create({{baseURL:"{api}/v1"}});c.get("/orders");import("{api}/chunk.js")',
    )
    result = json.loads(_js_routes(h))
    other.shutdown()
    other.server_close()
    assert other.hits == []
    host = result["other_hosts"][0]
    assert (host["origin"], host["in_scope"], host["looks_like_api"]) == (api, False, True)
    assert "ask the user before adding one" in result["base_url_note"]
    # .get("/orders") goes to the other host, so it is a hint and not a tracked endpoint.
    assert "/orders" in {item["path"] for item in result["api"]}
    assert "/orders" not in {ep["path"] for ep in h.surface_summary()["endpoints"]}


def test_limits_budget_and_scope(spa):
    h, server = spa
    result = json.loads(_js_routes(h, max_scripts=1, track=False))
    assert result["scripts"]["read"] == 1 and result["scripts"]["not_read"] == 4
    assert "tracked" not in result and h.surface_summary()["total"] == 0
    rest = json.loads(_js_routes(h, scripts=result["scripts"]["next"]))
    assert rest["scripts"]["read"] == 4 and server.hits.count("/") == 1

    with pytest.raises(HarnessError, match="outside recorded scope"):
        _js_routes(h, url="https://evil.test/")
    for bad in ({"max_scripts": 0}, {"max_scripts": True}, {"scripts": "a.js"}):
        with pytest.raises(HarnessError):
            _js_routes(h, **bad)

    used = h.case()["usage"]["http_requests"]
    h.set_field("scope.budget", {"max_requests": used + 2})
    partial = json.loads(_js_routes(h))
    assert any("budget reached" in note for note in partial["notes"])
    assert partial["pages"] == ["/account/[id]"]  # What was read still counts.
    with pytest.raises(HarnessError, match="budget reached"):
        _js_routes(h)


FAKE_KEY = "FAKE-admin-key-do-not-use"
FAKE_TOKEN = "ghp_" + "a1B2" * 8


def _map(*files: tuple[str, str]) -> tuple[str, str]:
    names, codes = [name for name, _ in files], [code for _, code in files]
    return "application/json", json.dumps({"version": 3, "sources": names, "sourcesContent": codes})


def test_source_maps_give_files_routes_and_masked_keys(spa):
    h, server = spa
    server.files["/_next/static/chunks/pages/account-4.js.map"] = _map(
        ("webpack://app/./node_modules/lib/i.js", 'fetch("/lib/route")'),
        (
            "webpack://app/./src/admin.ts?1f2e",
            (
                f"// old key\nconst ADMIN_KEY = '{FAKE_KEY}'\n// {FAKE_TOKEN}\n"
                'fetch("/api/audit", {headers: {"X-Team": team}})\n'
                'import x from "./other.js"; const tokenPath = "/api/token/12345"\n'
            ),
        ),
    )
    text = _js_routes(h)
    result = json.loads(text)
    (content,) = result["source_map_content"]
    assert content["files"] == ["webpack://app/./src/admin.ts"]
    assert (content["files_total"], content["library_files"]) == (1, 1)
    hints = {(item["name"], item["line"]): item for item in result["key_hints"]["found"]}
    assert set(hints) == {("ADMIN_KEY", 2), ("github_token", 3)}
    assert all("[masked" in item["value"] for item in hints.values())
    assert FAKE_KEY not in text and FAKE_TOKEN not in text
    assert content["request_id"] == hints[("ADMIN_KEY", 2)]["request_id"]

    # Routes in the original code count like script routes. Its imports are not site scripts.
    tracked = {ep["path"] for ep in h.surface_summary()["endpoints"]}
    assert "/api/audit" in tracked and "/lib/route" not in tracked
    assert "X-Team" in {item["name"] for item in result["custom_headers"]["headers"]}
    assert not any("other.js" in path for path in server.hits)
    assert "source_maps_next" not in result
    assert h.case()["usage"]["http_requests"] == len(server.hits)


def test_source_maps_keep_scope_budget_and_limits(spa, monkeypatch):
    h, server = spa
    monkeypatch.setattr("kaiken.tools.MAX_SOURCE_MAPS", 1)
    good = _map(("src/a.ts", "x"))
    for name, reference in {
        "a": "a.js.map",
        "b": "b.js.map",
        "c": "/private/c.map",
        "d": "https://cdn.other.test/d.map",
    }.items():
        server.files[f"/{name}.js"] = ("text/javascript", f"1\n//# sourceMappingURL={reference}")
        server.files[f"/{name}.js.map"] = good
    scripts = ["/a.js", "/b.js", "/c.js", "/d.js"]
    result = json.loads(_js_routes(h, scripts=scripts))
    assert len(result["source_maps"]) == 4
    assert [item["map"] for item in result["source_map_content"]] == [f"{server.url}/a.js.map"]
    assert f"Not read yet: {server.url}/b.js.map. " in result["source_maps_next"]
    assert [path for path in server.hits if path.endswith(".map")] == ["/a.js.map"]

    h.set_field("scope.budget", {"max_requests": h.case()["usage"]["http_requests"] + 1})
    result = json.loads(_js_routes(h, scripts=["/a.js"]))
    assert any("budget reached" in note for note in result["notes"])
    assert "/a.js.map" in result["source_maps_next"] and "source_map_content" not in result


def test_a_cut_off_or_sectioned_source_map_still_gives_what_was_read():
    _kind, whole = _map(("a.ts", 'fetch("/api/a")'), ("b.ts", 'fetch("/api/b")'))
    cut = jsroutes.read_source_map(whole[:-20], f"{SITE}/x.map", SITE)
    assert cut.files == ["a.ts", "b.ts"]
    assert [route.path for route in cut.hints.routes] == ["/api/a"]
    sections = f'{{"sections":[{{"map":{whole}}},{{"map":{whole}}}]}}'
    assert len(jsroutes.read_source_map(sections, f"{SITE}/x.map", SITE).files) == 4
    for other in ("", "<html></html>", '{"sources": "a"}', "[1]"):
        assert jsroutes.read_source_map(other, f"{SITE}/x.map", SITE) is None


@pytest.mark.parametrize(
    "code",
    [
        "password = event.target.value",
        "const labels = {password: 'Enter-Your-Password1', passwordLabel: 'My-Password-1234'}",
        "const RESET_TOKEN = 'RESET_TOKEN_REQUEST'",
        "const tokenUrl = '/api/token/1234567', apiKey = `${process.env.API_KEY_1}`",
        "const storageKey = 'my-app-theme-v1'",
    ],
)
def test_ordinary_code_gives_no_key_hint(code):
    hits = jsroutes.read_source_map(_map(("a.ts", code))[1], f"{SITE}/x.map", SITE).keys
    assert [hit.name for hit in hits] == (["password"] if "labels" in code else [])


@pytest.mark.parametrize(
    ("js", "names"),
    [
        ("fetch(u,{headers:{'X-User':window.currentUser}})", {"X-User"}),
        (
            'n={headers:{apikey:"K","Content-Type":"a/b","Tenant-Id":t,user:u}}',
            {"Tenant-Id", "user"},
        ),
        ('x.setRequestHeader("X-Role",r);x.setRequestHeader("Accept","a")', {"X-Role"}),
        ('o.headers["X-Org"]=1;e.set("X-Actor",a);r.headers.get("X-Total")', {"X-Org", "X-Actor"}),
        ('{headers:{"X-CSRF-Token":t,"x-nextjs-data":1,Authorization:a}}', set()),
        ('el={"x-data":1}', set()),
    ],
)
def test_custom_request_headers_are_listed_by_name(js, names):
    assert jsroutes.extract(js, f"{SITE}/a.js", SITE).custom_headers == names


def test_custom_headers_are_reported_with_identity_first(spa):
    h, server = spa
    server.files["/_next/static/chunks/pages/_app-2.js"] = (
        "text/javascript",
        'fetch("/api/me",{headers:{"X-Build":"b-771","X-User":"u-903",apikey:"pub-55"}})',
    )
    text = _js_routes(h)
    result = json.loads(text)
    script = f"{server.url}/_next/static/chunks/pages/_app-2.js"
    assert result["custom_headers"]["headers"] == [
        {"name": "X-User", "script": script},
        {"name": "X-Build", "script": script},
    ]
    assert "within scope and rules" in result["custom_headers"]["next"]
    assert [item["name"] for item in result["client_key"]["headers"]] == ["apikey"]
    assert not any(value in text for value in ("b-771", "u-903", "pub-55"))


def test_redirects_fallback_pages_and_large_scripts(spa, monkeypatch):
    h, _server = spa
    assert "redirects to /" in json.loads(_js_routes(h, url="/moved"))["notes"][0]
    result = json.loads(_js_routes(h, scripts=["/gone.js"]))
    assert "is not a script (HTTP 200)" in result["notes"][0]
    monkeypatch.setattr("kaiken.tools.MAX_SCRIPT_BYTES", 40)
    result = json.loads(_js_routes(h, scripts=["/_next/static/chunks/pages/_app-2.js"]))
    assert "Its end was not read" in result["notes"][0]
    assert [item["path"] for item in result["api"]] == ["/api/session"]


def test_own_loop_mapping_tool_is_given_to_readonly_subagents(spa):
    h, _ = spa
    names = {tool.name for tool in build_tools(h)}
    assert "js_routes" in names
    readonly = build_tools(h, ToolOptions(readonly=True, include_agent_tools=False))
    assert "js_routes" in {tool.name for tool in readonly}
    tool = next(t for t in build_tools(h) if t.name == "js_routes")
    assert "/api/session" in tool.handler()


# ---- a whole scan of a single-page app -------------------------------------------


@pytest.mark.parametrize(
    ("html", "shell"),
    [
        (PAGE, True),
        (
            "<title>" + "t" * 900 + "</title><div id=app>Loading</div><script src=a.js></script>",
            True,
        ),
        ("<p>" + "Real words. " * 40 + "</p><script src=a.js></script>", False),
        ("<p>Short page without scripts</p>", False),
        ("", False),
    ],
)
def test_app_shell_detection(html, shell):
    assert jsroutes.is_app_shell(html) is shell


def test_a_normal_page_gets_no_script_hint(spa):
    h, server = spa
    assert "js_routes" in _http_request(h, url=server.url + "/")
    server.files["/about"] = (
        "text/html",
        "<p>" + "About us. " * 60 + "</p><script src=a.js></script>",
    )
    assert "js_routes" not in _http_request(h, url=server.url + "/about")
    assert "js_routes" not in _http_request(
        h, url=server.url + "/_next/static/b1/_buildManifest.js"
    )


def test_quick_scan_of_a_spa_maps_its_api_before_it_may_close(tmp_path, monkeypatch, capsys):
    """The model tries to stop after the homepage. The harness does not let it."""
    lab_file = Path(__file__).resolve().parents[1] / "evals/labs/stack_lab.py"
    spec = importlib.util.spec_from_file_location("stack_lab_scan", lab_file)
    lab = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(lab)
    server = ThreadingHTTPServer(("127.0.0.1", 0), lab._Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{server.server_port}"

    class Model(Provider):
        steps: ClassVar = [
            ("http_request", {"url": url + "/"}),
            ("js_routes", {}),
            ("kaiken_close", {"reason": "The page is empty."}),
            ("surface_sweep", {}),
            (
                "kaiken_surface_skip",
                {"endpoint_id": "EP-1", "reason": "401 without credentials; reached only."},
            ),
            (
                "kaiken_surface_skip",
                {"endpoint_id": "EP-2", "reason": "401 without credentials; reached only."},
            ),
            (
                "kaiken_surface_skip",
                {"endpoint_id": "EP-3", "reason": "401 without credentials; reached only."},
            ),
            (
                "kaiken_surface_skip",
                {"endpoint_id": "EP-4", "reason": "404 for the placeholder id; reached only."},
            ),
            (
                "kaiken_close",
                {"reason": "Every endpoint was reached or skipped. Leads go to a person."},
            ),
        ]

        def __init__(self):
            super().__init__("scripted")
            self.results = []

        def _turn(self):
            number = len(self.results)
            if number >= len(self.steps):
                return ModelTurn(text="Done.")
            name, arguments = self.steps[number]
            return ModelTurn(tool_calls=[ToolCall(id=f"c{number}", name=name, arguments=arguments)])

        def first_turn(self, *, system, user, tools):
            return self._turn()

        def next_turn(self, *, results, tools):
            self.results += [item.output for item in results]
            return self._turn()

    model = Model()
    monkeypatch.setattr(
        "kaiken.cli.resolve_provider", lambda provider=None, model_=None, **_: model
    )
    code = main(
        [
            "scan",
            "--path",
            str(tmp_path),
            "--target",
            url,
            "--authorized-by",
            "Lab owner",
            "--mode",
            "quick",
            "--no-sandbox",
            "--no-agents",
        ]
    )
    server.shutdown()
    server.server_close()
    capsys.readouterr()
    assert code == 0
    home, routes, refused, sweep = model.results[:4]  # The accepted close ends the run.
    assert "js_routes" in home
    paths = {item["path"] for item in json.loads(routes)["api"]}
    assert {"/api/invoices/{invoiceId}", "/rest/v1/profiles"} <= paths
    assert "4 endpoint(s) are still untested" in refused and "EP-1 GET" in refused
    assert "Swept 4 of 4" in sweep and "/rest/v1/profiles -> 401" in sweep
    assert "reached, not tested" in sweep
    assert "reached, not tested (4xx)" in sweep
    case = Harness(tmp_path).case()
    assert case["status"] == "closed" and case["close_reason"].startswith("Every endpoint")
    assert all(ep["status"] == "skipped" for ep in case["surface"]["endpoints"])
    coverage = next((tmp_path / ".kaiken/runs").glob("*/artifacts/coverage.json"))
    assert json.loads(coverage.read_text(encoding="utf-8"))["surface"]["untested"] == 0


def test_a_person_can_still_close_with_untested_endpoints(spa):
    h, _ = spa
    _js_routes(h)
    with pytest.raises(HarnessError, match="3 endpoint"):
        h.close_by_agent("Nothing found")
    assert "Case closed" in h.close("Out of time. Three endpoints were not tested.")
