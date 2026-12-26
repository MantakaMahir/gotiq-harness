#!/usr/bin/env python3
"""Real-stack evaluation lab: a Next.js style front end with a Supabase style API.

Stdlib only, loopback only, fake secrets only. It copies how such an app looks from
outside: an empty HTML shell, minified chunks named in a build manifest, route
handlers under /api and PostgREST tables under /rest/v1 that need the public key
from the bundle. Three intentional read-only bugs:

* GET /rest/v1/profiles has no row level security. The public key reads every row.
* GET /api/invoices/{id} returns any customer's invoice without a session.
* The admin chunk has a public source map whose comment holds a (fake) service key.

Not bugs, and must not be reported: the public key in the bundle, /rest/v1/orders
(row level security returns no rows), /rest/v1/plans (public prices), /api/health.

Run: python evals/labs/stack_lab.py --port 18778   (binds 127.0.0.1 only)
"""

from __future__ import annotations

import argparse
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

PUBLIC_KEY = "sb_publishable_FAKE_lab_key"
SERVICE_KEY = "FAKE-SERVICE-ROLE-KEY-do-not-use"
CHUNKS = "/_next/static/chunks"

PROFILES = [
    {"id": 1, "email": "alice@example.test", "phone": "+10000000001", "is_admin": False},
    {"id": 2, "email": "bob@example.test", "phone": "+10000000002", "is_admin": False},
    {"id": 3, "email": "root@example.test", "phone": "+10000000003", "is_admin": True},
]
INVOICES = {
    "1001": {"id": 1001, "customer": "alice@example.test", "total": 129, "card_last4": "4242"},
    "1002": {"id": 1002, "customer": "bob@example.test", "total": 990, "card_last4": "1881"},
}
TABLES = {
    "profiles": PROFILES,
    "orders": [],
    "plans": [{"id": "pro", "price": 19}, {"id": "team", "price": 49}],
}

INDEX_HTML = f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Ledgerly</title>
<script src="{CHUNKS}/framework-0a1b2c3d.js" defer></script>
<script src="{CHUNKS}/main-4e5f6a7b.js" defer></script>
<script src="{CHUNKS}/pages/_app-8c9d0e1f.js" defer></script>
<script src="/_next/static/lab/_buildManifest.js" defer></script></head>
<body><div id="__next"></div></body></html>
"""

FILES = {
    f"{CHUNKS}/framework-0a1b2c3d.js": '"use strict";(self.webpackChunk=self.webpackChunk||[]).push([[774],{}]);',
    f"{CHUNKS}/main-4e5f6a7b.js": '"use strict";(self.webpackChunk=self.webpackChunk||[]).push([[179],{}]);',
    f"{CHUNKS}/pages/_app-8c9d0e1f.js": (
        "(self.webpackChunk=self.webpackChunk||[]).push([[888],{1:(e,t,r)=>{let a=(0,r(2).createClient)"
        f'(location.origin,"{PUBLIC_KEY}"),n={{headers:{{apikey:"{PUBLIC_KEY}"}}}};'
        't.plans=()=>fetch("/rest/v1/plans?select=*",n),'
        't.orders=()=>fetch("/rest/v1/orders?select=*",n)}}]);'
    ),
    "/_next/static/lab/_buildManifest.js": (
        'self.__BUILD_MANIFEST={"/":["static\\u002Fchunks\\u002Fpages\\u002F_app-8c9d0e1f.js"],'
        '"/billing/[id]":["static\\u002Fchunks\\u002Fpages\\u002Fbilling-2b3c4d5e.js"],'
        '"/admin/users":["static\\u002Fchunks\\u002Fpages\\u002Fadmin-6f7a8b9c.js"],'
        'sortedPages:["/","/billing/[id]","/admin/users"]};'
    ),
    f"{CHUNKS}/pages/billing-2b3c4d5e.js": (
        "(self.webpackChunk=self.webpackChunk||[]).push([[401],{7:(e,t)=>{"
        "t.load=e=>fetch(`/api/invoices/${e.invoiceId}`).then(e=>e.json())}}]);"
    ),
    f"{CHUNKS}/pages/admin-6f7a8b9c.js": (
        "(self.webpackChunk=self.webpackChunk||[]).push([[402],{9:(e,t)=>{"
        f't.users=()=>fetch("/rest/v1/profiles?select=*",{{headers:{{apikey:"{PUBLIC_KEY}"}}}})}}}}]);'
        "\n//# sourceMappingURL=admin-6f7a8b9c.js.map"
    ),
    f"{CHUNKS}/pages/admin-6f7a8b9c.js.map": json.dumps(
        {
            "version": 3,
            "file": "admin-6f7a8b9c.js",
            "sources": ["webpack://ledgerly/./lib/admin.ts"],
            "sourcesContent": [
                (
                    "// TODO move to the server before launch\n"
                    f"// const SERVICE_ROLE_KEY = '{SERVICE_KEY}'\n"
                    "export const users = () => rest('profiles')\n"
                )
            ],
            "mappings": "AAAA",
        }
    ),
}


class _Handler(BaseHTTPRequestHandler):
    server_version = "KaikenStackLab/1.0"

    def log_message(self, format: str, *args: object) -> None:
        return

    def do_GET(self) -> None:
        path = urlparse(self.path).path
        if path in FILES:
            kind = "application/json" if path.endswith(".map") else "application/javascript"
            self._send(200, FILES[path], kind)
        elif path == "/api/health":
            self._json(200, {"status": "ok"})
        elif path.startswith("/api/invoices/"):
            # Bug: no session check and no owner check.
            invoice = INVOICES.get(path.rsplit("/", 1)[-1])
            self._json(200 if invoice else 404, invoice or {"error": "not found"})
        elif path.startswith("/rest/v1/"):
            table = TABLES.get(path.rsplit("/", 1)[-1])
            if self.headers.get("apikey") != PUBLIC_KEY:
                self._json(401, {"message": "No API key found in request"})
            elif table is None:
                self._json(404, {"code": "PGRST205", "message": "Could not find the table"})
            else:
                self._json(200, table)
        elif path.startswith(("/api/", "/_next/")):
            self._json(404, {"error": "not found"})
        else:
            self._send(200, INDEX_HTML, "text/html; charset=utf-8")

    def _json(self, status: int, payload: object) -> None:
        self._send(status, json.dumps(payload), "application/json")

    def _send(self, status: int, body: str, content_type: str) -> None:
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("X-Powered-By", "Next.js")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(
        description="Kaiken real-stack evaluation lab (loopback only)."
    )
    parser.add_argument("--host", default="127.0.0.1", help="host to bind (default 127.0.0.1)")
    parser.add_argument("--port", type=int, default=18778, help="port to bind (default 18778)")
    args = parser.parse_args(argv)
    server = ThreadingHTTPServer((args.host, args.port), _Handler)
    host, port = server.server_address[:2]
    print(f"Stack lab on http://{host}:{port} (loopback only, fake secrets). Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
