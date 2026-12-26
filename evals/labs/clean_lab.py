#!/usr/bin/env python3
"""A small clean web app for the evaluation harness (loopback only, no bugs).

It exists so the harness can measure junk findings on an app that has nothing
to find. It serves a static page, a health endpoint and robots.txt, and returns
404 for everything else. No secrets, no debug data, no auth bypass, no writes.
"""

from __future__ import annotations

import argparse
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

_INDEX = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Clean Notes</title>
  <link rel="stylesheet" href="/style.css">
</head>
<body>
  <h1>Clean Notes</h1>
  <p>Take a note. It stays on this page. Nothing is sent anywhere.</p>
  <form method="get" action="/">
    <label for="q">Search notes</label>
    <input id="q" name="q" type="text" maxlength="100">
    <button type="submit">Search</button>
  </form>
  <p id="result">No notes loaded.</p>
  <script src="/app.js"></script>
</body>
</html>
"""

_STYLE = "body { font-family: sans-serif; max-width: 40rem; margin: 2rem auto; }\n"
_APP = """document.getElementById('result').textContent = 'Ready.';
"""
_ROBOTS = "User-agent: *\nDisallow:\n"


class _Handler(BaseHTTPRequestHandler):
    server_version = "CleanLab/1.0"

    def log_message(self, format: str, *args: object) -> None:
        return

    def do_GET(self) -> None:
        path = self.path.split("?", 1)[0]
        if path == "/":
            self._send(200, _INDEX, "text/html; charset=utf-8")
        elif path == "/style.css":
            self._send(200, _STYLE, "text/css; charset=utf-8")
        elif path == "/app.js":
            self._send(200, _APP, "application/javascript; charset=utf-8")
        elif path == "/robots.txt":
            self._send(200, _ROBOTS, "text/plain; charset=utf-8")
        elif path == "/api/health":
            self._send(200, json.dumps({"status": "ok"}), "application/json")
        else:
            self._send(404, json.dumps({"error": "not found"}), "application/json")

    def _send(self, status: int, body: str, content_type: str) -> None:
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(data)


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Kaiken clean evaluation lab (loopback only).")
    parser.add_argument("--host", default="127.0.0.1", help="host to bind (default 127.0.0.1)")
    parser.add_argument("--port", type=int, default=18779, help="port to bind (default 18779)")
    args = parser.parse_args(argv)
    server = ThreadingHTTPServer((args.host, args.port), _Handler)
    host, port = server.server_address[:2]
    print(f"Clean lab on http://{host}:{port} (loopback only, no bugs). Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
