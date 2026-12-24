"""js_routes: routes, API paths and hosts named in JavaScript bundles."""

from __future__ import annotations

import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from gotiq import jsroutes
from gotiq.errors import HarnessError
from gotiq.service import Harness
from gotiq.tools import ToolOptions, _js_routes, build_tools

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
    ],
)
def test_hostile_scripts_finish_quickly(hostile):
    started = time.monotonic()
    jsroutes.extract(hostile, f"{SITE}/a.js", SITE)
    jsroutes.read_page(hostile, f"{SITE}/")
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
    # The page, then the manifest first, and nothing twice. The map is only a hint.
    assert server.hits[0] == "/" and server.hits[1].endswith("_buildManifest.js")
    assert len(server.hits) == len(set(server.hits))
    assert not any(path.endswith(".map") for path in server.hits)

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


def test_redirects_fallback_pages_and_large_scripts(spa, monkeypatch):
    h, _server = spa
    assert "redirects to /" in json.loads(_js_routes(h, url="/moved"))["notes"][0]
    result = json.loads(_js_routes(h, scripts=["/gone.js"]))
    assert "is not a script (HTTP 200)" in result["notes"][0]
    monkeypatch.setattr("gotiq.tools.MAX_SCRIPT_BYTES", 40)
    result = json.loads(_js_routes(h, scripts=["/_next/static/chunks/pages/_app-2.js"]))
    assert "Its end was not read" in result["notes"][0]
    assert [item["path"] for item in result["api"]] == ["/api/session"]


def test_own_loop_tool_is_not_given_to_subagents(spa):
    h, _ = spa
    names = {tool.name for tool in build_tools(h)}
    assert "js_routes" in names
    assert "js_routes" not in {tool.name for tool in build_tools(h, ToolOptions(readonly=True))}
    tool = next(t for t in build_tools(h) if t.name == "js_routes")
    assert "/api/session" in tool.handler()
