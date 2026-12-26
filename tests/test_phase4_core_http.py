"""Phase 4 core HTTP lane: headers, bodies, scope forms, TLS pin, timing, batch, WS."""

from __future__ import annotations

import base64
import contextlib
import gzip
import hashlib
import json
import re
import socket
import ssl
import sys
import threading
import time
import zlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import ModuleType, SimpleNamespace
from urllib.parse import parse_qs, urlparse

import pytest

from kaiken.browser import BrowserManager, BrowserSession
from kaiken.errors import HarnessError
from kaiken.loop import run_loop
from kaiken.scope import (
    ScopePolicy,
    in_scope,
    scope_targets,
)
from kaiken.service import Harness
from kaiken.tools import (
    ToolOptions,
    _http_diff,
    _http_history,
    _http_replay,
    _http_request,
    build_tools,
)

CERT1_PEM = """-----BEGIN CERTIFICATE-----
MIIDGjCCAgKgAwIBAgIUSrbkW191NLVXl5VeKzYWHy+q6oMwDQYJKoZIhvcNAQEL
BQAwFDESMBAGA1UEAwwJMTI3LjAuMC4xMB4XDTI2MTIyNTIwMjUzOFoXDTM2MTIy
MjIwMjUzOFowFDESMBAGA1UEAwwJMTI3LjAuMC4xMIIBIjANBgkqhkiG9w0BAQEF
AAOCAQ8AMIIBCgKCAQEAqKxrn86e3PDyzkrYwoXgefifU1OSd+MsI16WtGj1e8/4
5R0czazLWRByQPkpu1m5uMKB57nxl8dG2uu5cL1S+Hz16xL/lJZ+UtNw3NDViV5j
oqJjL1YH94gVI24ZY2eRj5NKlGkCXfcfas+oIiWKjpchijGoruomrb6uDiwHchZO
mHK/uJSFSB+eD6PdDmUBPqIlmVy20DGq2T16BNNSc3V7vD2FJKcM3xPN6doKFshc
KrafJwxx8iyFcJ1hzcdlBMxqUTAjhUw242m5rsU7wsUXSytvOm4QRcrrw+FQDCqU
EKaIwcZeBqwCNEMxfuVEOJsHnphp1L/NJ9C8I193LwIDAQABo2QwYjAdBgNVHQ4E
FgQU56ts5IOa2nFRs68X53JgXppH2wswHwYDVR0jBBgwFoAU56ts5IOa2nFRs68X
53JgXppH2wswDwYDVR0TAQH/BAUwAwEB/zAPBgNVHREECDAGhwR/AAABMA0GCSqG
SIb3DQEBCwUAA4IBAQB4az96wmLmyZOvaV4Bgi8rID6JfglNcfxph8ppj/Ej7A3+
nXYtUr6mEo0GTibhQRRdMrc8fVBvMoqYHTK3PPvfB5uPSOXTD5HrAcv19wi3XZbK
CDBL0GyNCQuisKZXH3EOUkXOkbp/gVTuGoAzSlz3z9wc4nkk8l2ZSxSD0HnXCvCD
5AIwhwboABqVqyiY+fAky3lKb9H9trVKBQWP5bLHCPXij04G8+E6YG4MC+o5BINa
kmB9yHaDYXsnuvqZQo7Rz0irlNoz3n0VYzUnB0JAPPiblYsbEH0zEwZP9UCMXTBS
9obfCzRHObzVAvO0IwYTICk4NRfwuZvDipwVnerY
-----END CERTIFICATE-----
"""

KEY1_PEM = """-----BEGIN PRIVATE KEY-----
MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQCorGufzp7c8PLO
StjCheB5+J9TU5J34ywjXpa0aPV7z/jlHRzNrMtZEHJA+Sm7Wbm4woHnufGXx0ba
67lwvVL4fPXrEv+Uln5S03Dc0NWJXmOiomMvVgf3iBUjbhljZ5GPk0qUaQJd9x9q
z6giJYqOlyGKMaiu6iatvq4OLAdyFk6Ycr+4lIVIH54Po90OZQE+oiWZXLbQMarZ
PXoE01JzdXu8PYUkpwzfE83p2goWyFwqtp8nDHHyLIVwnWHNx2UEzGpRMCOFTDbj
abmuxTvCxRdLK286bhBFyuvD4VAMKpQQpojBxl4GrAI0QzF+5UQ4mweemGnUv80n
0LwjX3cvAgMBAAECggEAAjJ0wxki5/KE3Hu3Gm7kqfy7aToedKH954a05IFgKTkK
n0QOJakJi7hzdIs0/Z7BP48xDVQBD0lmOosgLZVvE5OKdIHD2ICkAUTbJH/dODPa
4mRxHE286X7ZSk6F1Xik5Go2aiZ6rxSn+8aGryMutzAax2e22x3BBo8ESg+iwoao
a2HIY2mlgUpQZb3WPe7pafPYyHyxRhZU20WhRoxqN9Ka25orfpbMNbveeQ9MMcRy
F9jOQtrd6++uzmHip6lAN1f2K6+JAA4p3erutR8VYs8PnUFfqO4OFkFGX16nY+n/
NxWU22JuR8+gBMH/S3HsLsNrVUB3NFwNNRe6kZBBwQKBgQC8JRasbvVmOlXuYc+J
AZc9HynDxXWqTgsDzAYeW0cmHrI/y7TcQefbwFXOhEnbyw2HBOT+63LlzCAkQq4N
3CLOZbHD0sHdpH4m0AvSnWKc4p5FrweAhX2IV0gjXvWv9spx4DWxmKvU2nujqwyv
OwbvP9nlXzWCegM8Sz6q1i9oYQKBgQDlgZfrvpDAaOgRbJWoYtL1voenzNzTGM+A
4q/YwofYSutqDzapqGHJ5qPyH480eVHqWgdfXCYPQaf+/4un2OGAWhPmEykxtXkE
9KOWe7TWFhiyhvPG1NAJ406D096AoBrr/GwPWUxqtkNpt313IwQg/Hju3cjtTfb5
E949S/DJjwKBgQCmMdDkgqNNKSytBUORD5GsETIQWAWHaab7NKcW+6ROvQDRr7zU
b3dDO5PQeDTR7XzGjwFFWXBGI1klDq23WoR4c4Zip3JOujYhTNeUtSfd06ThgyoK
UmDAJfF4JTK7vDG6A8cKWQU4YcKjob3zsB2BC5MLtV2MIwFmqkTyHX8FIQKBgQCz
XnlxkdpnxpW5KHg+xh3CWkqDZqUfhsCGJqTwb/jjnoomtgUuy57BwTRYwzmU9UyE
MCCa8tX8DoBR1z86y1JSkhQDOO51HzOaH+jKb5yBxXs/7CESQLjnQXPXq/q15Gum
C/4YcN48eH5vXSz9s6xCa4/IgCXM8aYYPOLwXS2vGQKBgFBrbLJwwN69kZeWfwKf
xXdqU+z4PIiGtTD9RtEj+A4iC9p3ythFuvwnhf8k7CRR6f993vIUrppSzh5sunGq
QjOr5mJEFu9v0H5XZnNU3CwurthQo/pYRoyLNnhxdyImtTFN97MRUgCp7QF7O89U
9ZQR5tFSyA3ZUj6BweGsnc7N
-----END PRIVATE KEY-----
"""

CERT2_PEM = """-----BEGIN CERTIFICATE-----
MIIDGjCCAgKgAwIBAgIUDE1RN2VUK9koltn9Kzlf8eVwzqAwDQYJKoZIhvcNAQEL
BQAwFDESMBAGA1UEAwwJMTI3LjAuMC4xMB4XDTI2MTIyNTIwMjUzOFoXDTM2MTIy
MjIwMjUzOFowFDESMBAGA1UEAwwJMTI3LjAuMC4xMIIBIjANBgkqhkiG9w0BAQEF
AAOCAQ8AMIIBCgKCAQEAr5x5+6vGv1SaJD2XZGoMWGyw/s9wo1Ml8xwgLet0K+D1
+06h/L6pFametJuhWzyW0B/JCtOhXzsHuV80aYVuJ/KZ6f/SUcLUM3lPmA5vljDL
ltVpe85QDjlXBAEAPT7NCF0Oeo54Qr3xsyd/J4JoldvXQeY980frZBAdCsRqUbL+
W4nQrKt6HExfR4smmaOKBCgpHDm8PE/jsvzjHWAMjV11MoWEzKK0YcTv4MS1CgPx
B/OzcBzq7TvzbcPjysmWILfh4344d9lnTnXPHD5lzNkus8SXXEeqznrw/36YJqrU
NgdnISEXNkXSb2KB73w5YeO1MA4d5UlQ67p84itVrwIDAQABo2QwYjAdBgNVHQ4E
FgQUfFCCjf8KiTM3WjjRQXGNnMz7HPMwHwYDVR0jBBgwFoAUfFCCjf8KiTM3WjjR
QXGNnMz7HPMwDwYDVR0TAQH/BAUwAwEB/zAPBgNVHREECDAGhwR/AAABMA0GCSqG
SIb3DQEBCwUAA4IBAQCeQwcmB3dL55fw2tOUO8P/7sNg25/IjR50+E/leb5eSW17
YGe1JWzZoqIUnkZTXxQCkVjsMZXb5qvKz6u6F5yHt8eVW/Sz4i5i6AcT4fxvKZVK
m+t985Tii7lglv2KTMKG2GzzRRY+LWxkCBIRH14XDIuYVbODmCKk21NHRFDimCEp
wzUFxJz/S1n2/rxCK/dP4DcqCCPI+HxH8y+OdJXepZ6JYkPS6Pw6xkcUIqgEc0YQ
MdJ69p8UrnPOWbkh3/l7gc+rz24ra3p0B/HKE2KdiDTMejE1iQpkZEO5hP9V2rSx
Rbe/p2FINU8pY1LfN/bsCyqZtDVIBgbRU5MA0GFg
-----END CERTIFICATE-----
"""

KEY2_PEM = """-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCvnHn7q8a/VJok
PZdkagxYbLD+z3CjUyXzHCAt63Qr4PX7TqH8vqkVqZ60m6FbPJbQH8kK06FfOwe5
XzRphW4n8pnp/9JRwtQzeU+YDm+WMMuW1Wl7zlAOOVcEAQA9Ps0IXQ56jnhCvfGz
J38ngmiV29dB5j3zR+tkEB0KxGpRsv5bidCsq3ocTF9HiyaZo4oEKCkcObw8T+Oy
/OMdYAyNXXUyhYTMorRhxO/gxLUKA/EH87NwHOrtO/Ntw+PKyZYgt+Hjfjh32WdO
dc8cPmXM2S6zxJdcR6rOevD/fpgmqtQ2B2chIRc2RdJvYoHvfDlh47UwDh3lSVDr
unziK1WvAgMBAAECggEAV6rpJp+Zh3invsHUqzdZ1GbmcT6Dv7VJs7Ttx57Mjv8u
LXgS3AceiAb2iLlM8ywrKdlEVxhRbiYc9Ai4NJl85YpyFeQ1TcXSg6Pi/Ujvoe3Y
JQODNmBHjOJJM2GAihKo7qzuBnbLSJ5kZAiqrMGojm+CZY6YjLPxqjF1HiPx47iA
oOQJLVG41fQW4Q5EOjvvU7fRPmuPaz5hXSIDzv7w3+4u9BWN8687IQ65kwFSHfO3
AcII8FjjKizK9hwHXfkDTP2MHYX4feKAMn8BWLkv3e02+CgP/+7J//HcO1OumGso
sa8gTRPQBlzWDlXtVsL9TVEzeuDtfvm99B81ep+7uQKBgQDGWHOXQ2Qamsrv3oPu
L4bpRevPFPyT4tde/hYI2dKbEY36Sp1XlrvePWvy/IX9clhsgr2En+8fiq8MZ/SO
ZjZ0l0XQ/I6ZGrkhrFcEM9YUadZe5gL2oc/cD+ZlNKu3eRwGl6o/uODgYIA5a+s0
QnzpcRSPAFpWHkkYeigAiAdgfQKBgQDiqEq4MRUvMuhEt7pJMcvdcR1Vvw7KMllV
EOS/iuJdlCMOcCdyWPhxh67b153lRVMLWfzglj8PPXY1tVtMNOlhWt3Pnsiz05F6
kzhzchodC+3zs1EHjXJKrn5qnzuul2Z3Uks0SPmGdyYsp/Lfj78AMGt84hYKLaak
5Q4sbqGymwKBgEfbfa0cZiTZVZJHXCaro0XZ5g90+/ib4wjwJo14VLuHRZea9pvn
6RIf0H8Mi4KBrZVKXFyzEI+tz7M/6jK4xxvAPjPze7nuG4oehLvqB7IHkfl5fTNa
9hI01HRv+5IR11xwD+bcFORVMb8b4O9i8xwjsp4IM7IlcLfkcZ+XqIyFAoGAUmiF
4jpWTXbg5Ds4y+wDB1xdIhP5OKLdwAQIZ2wDqap2pIU6kmSuz/hZJy1aB0YRT4tE
WhPGka/zDswFicujHvZ+t0IwDtHZjwt/9tmBjRYNShHkYC6ZY3XWGMYUWQJLCw8s
sLHnp3AivRHDSG1nMJZqPlmlUcYPVNzDLnx65gkCgYEAiv/itiNY8YhxHuVIro0A
mzAzrF88/Yr93KU/B37c8abz6S8cu+AmKI9CGl3x4KLWQ2b0oV1/G1naCf5BZSim
OyjN3xpXvVN7OijSvhI5gDDDioEYoL4/f9SQIYaoq2oJqGNuqVanbE16Kg3xjmY4
wOE3KNyIxTRKczsg5ew4N7Y=
-----END PRIVATE KEY-----
"""

CERT1_SPKI_PIN = "l3U6JalgVuE4ZXLyIC+wKOE5p5JCKAIfPLIZ1ul9JcE="
SESSION_SECRET = "SESSIONSECRETVALUE1234567890"
COOKIE_THEME = "darkmodeCOOKIE-456"
DEBUG_TOKEN = "debugtokensecret1234567890"
BODY_SECRET = "SUPERSECRETVALUE-IN-BODY-999"
BIG_BODY_MARKER_1 = "MARKER-AT-9000"
BIG_BODY_MARKER_2 = "MARKER-AT-60000"


class _CoreHandler(BaseHTTPRequestHandler):
    server_version = "KaikenPhase4Target/1.0"
    protocol_version = "HTTP/1.1"

    def log_message(self, format, *args):
        return

    def _read_body(self) -> bytes:
        length = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(length) if length else b""

    def _record(self, body: bytes) -> dict:
        parsed = urlparse(self.path)
        record = {
            "method": self.command,
            "path": self.path,
            "url_path": parsed.path,
            "query": parse_qs(parsed.query),
            "headers": {k.lower(): v for k, v in self.headers.items()},
            "header_items": list(self.headers.items()),
            "body": body,
        }
        with self.server.lock:  # type: ignore[attr-defined]
            self.server.records.append(record)  # type: ignore[attr-defined]
        return record

    def _send(
        self,
        status: int,
        headers: list[tuple[str, str]] | dict[str, str],
        body: bytes,
        *,
        method: str | None = None,
    ) -> None:
        method = method or self.command
        self.send_response_only(status)
        items = headers.items() if isinstance(headers, dict) else headers
        names = set()
        for name, value in items:
            names.add(name.lower())
            self.send_header(name, value)
        if "content-length" not in names:
            self.send_header("Content-Length", str(len(body)))
        if "connection" not in names:
            self.send_header("Connection", "close")
        self.end_headers()
        if method != "HEAD":
            self.wfile.write(body)

    def _handle(self) -> None:
        body = self._read_body()
        record = self._record(body)
        path = record["url_path"]
        method = self.command

        if path == "/api/orders" and method == "GET":
            wants_two = "id=2" in (record["headers"].get("cookie", "") + self.path)
            payload = (
                {"order": 2, "owner": "user-2"} if wants_two else {"order": 1, "owner": "user-1"}
            )
            self._send(200, {"Content-Type": "application/json"}, json.dumps(payload).encode())
            return
        if path == "/api/echo":
            payload = {
                "method": method,
                "path": self.path,
                "host": self.headers.get("Host"),
                "content_type": self.headers.get("Content-Type"),
                "headers": record["headers"],
                "body": body.decode("utf-8", errors="replace"),
                "body_base64": base64.b64encode(body).decode("ascii"),
            }
            self._send(200, {"Content-Type": "application/json"}, json.dumps(payload).encode())
            return
        if "secret.txt" in self.path:
            self._send(200, {"Content-Type": "text/plain"}, b"TOPSECRET-STATIC-FILE")
            return
        if path == "/headers":
            headers = [
                ("Content-Type", "text/plain"),
                ("Set-Cookie", f"session={SESSION_SECRET}; HttpOnly; Path=/"),
                ("Set-Cookie", f"theme={COOKIE_THEME}; Path=/"),
                ("Set-Cookie", "securecookie=SECUREVALUE123; Path=/app; Secure"),
                ("Set-Cookie", "pathcookie=PATHVALUE456; Path=/app"),
                ("X-Debug-Token", DEBUG_TOKEN),
                ("Access-Control-Allow-Origin", "*"),
                ("Content-Security-Policy", "default-src 'self'"),
            ]
            self._send(200, headers, b"headers body")
            return
        if path in ("/app/application", "/app/x"):
            cookie = self.headers.get("Cookie") or ""
            self._send(200, {"Content-Type": "text/plain"}, cookie.encode())
            return
        if path == "/login" and method == "POST":
            if b"alice" in body:
                headers = [
                    ("Content-Type", "application/json"),
                    ("Set-Cookie", f"session={SESSION_SECRET}; HttpOnly; Path=/"),
                ]
                self._send(200, headers, json.dumps({"ok": True}).encode())
            else:
                self._send(401, {"Content-Type": "application/json"}, b'{"ok": false}')
            return
        if path == "/me":
            cookie = self.headers.get("Cookie") or ""
            if f"session={SESSION_SECRET}" in cookie:
                self._send(200, {"Content-Type": "application/json"}, b'{"user": "alice"}')
            else:
                self._send(401, {"Content-Type": "application/json"}, b'{"user": null}')
            return
        if path == "/big":
            prefix = "A" * 9000 + BIG_BODY_MARKER_1
            middle = "B" * (60_000 - len(prefix)) + BIG_BODY_MARKER_2
            secret_part = f'\n{{"api_key": "{BODY_SECRET}"}}\n'
            tail = "C" * (130_000 - len(prefix) - len(middle) - len(secret_part))
            text = prefix + middle + secret_part + tail
            self._send(200, {"Content-Type": "text/plain"}, text.encode())
            return
        if path == "/gzip":
            text = "GZIP-BODY-START " + "x" * 9000 + " LEAKED-PASSWORD-gzip-77"
            self._send(
                200,
                {"Content-Type": "text/plain", "Content-Encoding": "gzip"},
                gzip.compress(text.encode()),
            )
            return
        if path == "/gzip-negotiated":
            if "gzip" in (self.headers.get("Accept-Encoding") or "").lower():
                text = "DECODED-NEGOTIATED-GZIP-BODY"
                self._send(
                    200,
                    {"Content-Type": "text/html; charset=utf-8", "Content-Encoding": "gzip"},
                    gzip.compress(text.encode()),
                )
            else:
                self._send(200, {"Content-Type": "text/html"}, b"PLAIN-BODY")
            return
        if path == "/deflate":
            text = "DEFLATE-BODY-CONTENT-4321"
            self._send(
                200,
                {"Content-Type": "text/plain", "Content-Encoding": "deflate"},
                zlib.compress(text.encode()),
            )
            return
        if path == "/br":
            self._send(
                200,
                {"Content-Type": "text/plain", "Content-Encoding": "br"},
                b"\x0b\x02\x80hello\x03",
            )
            return
        if path == "/binary":
            data = (
                b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"
                + b"\x00\x01\x02\x03" * 30
                + b"PRINTABLE-MARKER-STRING"
                + b"\x00\xff\xfe"
                + b"second-string-here"
            )
            self._send(200, {"Content-Type": "image/png"}, data)
            return
        if path == "/page":
            variant = record["query"].get("v", ["1"])[0]
            token = "csrfTokenAAA111" if variant == "1" else "csrfTokenBBB222"
            html = (
                "<html><body><h1>Welcome</h1>"
                f'<input type="hidden" name="csrf" value="{token}">'
                f"<p>Report {variant}</p></body></html>"
            )
            self._send(200, {"Content-Type": "text/html; charset=utf-8"}, html.encode())
            return
        if path == "/html-diff":
            variant = record["query"].get("v", ["1"])[0]
            html = (
                "<html><body><h1>Same</h1>"
                f"<p>Report {variant}</p>"
                "<p>api_key=SUPERSECRETDIFFVALUE999</p></body></html>"
            )
            self._send(200, {"Content-Type": "text/html; charset=utf-8"}, html.encode())
            return
        if path == "/secret-diff":
            variant = record["query"].get("v", ["1"])[0]
            value = "AKIAABCDEFGHIJKLMNOP" if variant == "1" else "AKIAABCDEFGHIJKLMNOQ"
            self._send(
                200,
                {"Content-Type": "application/json"},
                json.dumps({"value": value, "same": True}).encode(),
            )
            return
        if path == "/redirect-secret":
            self._send(
                302,
                [
                    ("Content-Type", "text/plain"),
                    ("Location", "/reset?token=tokensecret1234567890"),
                    ("X-Trace-Id", "AKIAABCDEFGHIJKLMNOP"),
                ],
                b"",
            )
            return
        if path == "/echo-auth":
            auth = self.headers.get("Authorization") or ""
            self._send(
                200,
                {"Content-Type": "application/json"},
                json.dumps({"echo": auth}).encode(),
            )
            return
        if path == "/json-order":
            variant = record["query"].get("v", ["1"])[0]
            raw = b'{"a":1,"b":2}' if variant == "1" else b'{"b": 2, "a": 1}'
            self._send(200, {"Content-Type": "application/json"}, raw)
            return
        if path in ("/trace", "/propfind"):
            self._send(
                200,
                {"Content-Type": "application/json"},
                json.dumps({"method": method, "path": path}).encode(),
            )
            return
        if path == "/slow":
            ms = int(record["query"].get("ms", ["200"])[0])
            item = record["query"].get("id", [""])[0]
            with self.server.lock:  # type: ignore[attr-defined]
                self.server.active += 1  # type: ignore[attr-defined]
                self.server.max_active = max(  # type: ignore[attr-defined]
                    self.server.max_active,
                    self.server.active,  # type: ignore[attr-defined]
                )
            time.sleep(ms / 1000.0)
            with self.server.lock:  # type: ignore[attr-defined]
                self.server.active -= 1  # type: ignore[attr-defined]
            self._send(
                200,
                {"Content-Type": "application/json"},
                json.dumps({"ok": True, "id": item, "ms": ms}).encode(),
            )
            return
        self._send(404, {"Content-Type": "text/plain"}, b"not found")

    do_GET = _handle
    do_POST = _handle
    do_PUT = _handle
    do_PATCH = _handle
    do_DELETE = _handle
    do_HEAD = _handle
    do_OPTIONS = _handle
    do_TRACE = _handle
    do_PROPFIND = _handle


def _make_server(ssl_context: ssl.SSLContext | None = None):
    server = ThreadingHTTPServer(("127.0.0.1", 0), _CoreHandler)
    server.daemon_threads = True
    server.records = []  # type: ignore[attr-defined]
    server.lock = threading.Lock()  # type: ignore[attr-defined]
    server.active = 0  # type: ignore[attr-defined]
    server.max_active = 0  # type: ignore[attr-defined]
    if ssl_context is not None:
        server.socket = ssl_context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address[:2]
    scheme = "https" if ssl_context is not None else "http"
    return SimpleNamespace(
        server=server,
        records=server.records,  # type: ignore[attr-defined]
        url=f"{scheme}://{host}:{port}",
        host=host,
        port=port,
        thread=thread,
        close=lambda: (server.shutdown(), server.server_close(), thread.join(timeout=5)),
    )


@pytest.fixture
def core_server():
    target = _make_server()
    try:
        yield target
    finally:
        target.close()


def _harness(tmp_path, allow: list[str], budget: int = 20, **extra) -> Harness:
    h = Harness(tmp_path)
    h.init()
    h.set_field("scope.authorization", "Self-owned local test range")
    h.set_field("scope.allow", json.dumps(allow))
    h.set_field("scope.budget", json.dumps({"max_requests": budget, **extra}))
    h.set_field("scope.rules", json.dumps(["read-only payloads only"]))
    return h


# ---- 4.9 URL fragments and true refusal messages ---------------------------


def test_fragment_is_dropped_before_scope_check_and_not_sent(tmp_path, core_server):
    h = _harness(tmp_path, [core_server.url], budget=5)
    out = _http_request(h, url="/api/orders?id=1#/login")
    assert out.startswith("HTTP 200")
    assert core_server.records[-1]["path"] == "/api/orders?id=1"
    assert "#" not in core_server.records[-1]["path"]
    log = h.store.evidence_path().read_text(encoding="utf-8")
    entry = json.loads(log.splitlines()[-1])
    assert entry["request"]["url"].endswith("/api/orders?id=1")
    assert "#" not in entry["request"]["url"]

    # Scope checks themselves accept fragments now.
    targets = scope_targets(h.case())
    assert in_scope(f"{core_server.url}/api/orders#home", targets)

    # The live browser policy accepts hash URLs too.
    policy = ScopePolicy(h)
    policy.REFRESH_SECONDS = 0
    assert policy.allows_url(f"{core_server.url}/#/login") is True
    assert policy.allows_url(f"{core_server.url}/static/../secret.txt") is False


def test_deny_entries_with_fragments_are_still_refused(tmp_path):
    h = _harness(tmp_path, ["http://app.test"])
    with pytest.raises(HarnessError, match=r"cannot understand scope\.deny"):
        h.set_field("scope.deny", ["http://app.test/admin#a"])


def test_raw_space_and_websocket_urls_get_true_reasons(tmp_path, core_server):
    h = _harness(tmp_path, [core_server.url], budget=5)
    with pytest.raises(HarnessError) as space_exc:
        _http_request(h, url="/api/a b")
    message = str(space_exc.value).lower()
    assert "space" in message or "whitespace" in message
    assert "outside recorded scope" not in message
    with pytest.raises(HarnessError) as ws_exc:
        _http_request(h, url="ws://127.0.0.1:9/socket")
    ws_message = str(ws_exc.value).lower()
    assert "websocket" in ws_message
    assert "outside recorded scope" not in ws_message
    assert core_server.records == []
    assert h.case()["usage"]["http_requests"] == 0


# ---- 4.8 path traversal test forms -----------------------------------------


@pytest.mark.parametrize(
    "path",
    [
        "/static/../secret.txt",
        "/static/..%2fsecret.txt",
        "/static/%2e%2e/secret.txt",
        "/static/%252e%252e/secret.txt",
    ],
)
def test_path_traversal_forms_allowed_with_approval_and_sent_raw(tmp_path, core_server, path):
    h = _harness(tmp_path, [core_server.url], budget=10)
    with pytest.raises(HarnessError, match="test input"):
        _http_request(h, url=path)
    assert core_server.records == []
    assert h.case()["usage"]["http_requests"] == 0

    h.approve("active-tests", "Path traversal tests approved on the lab", approved_by="Owner")
    out = _http_request(h, url=path)
    assert out.startswith("HTTP 200")
    assert "TOPSECRET-STATIC-FILE" in out
    assert core_server.records[-1]["path"] == path
    entry = json.loads(h.store.evidence_path().read_text(encoding="utf-8").splitlines()[-1])
    assert entry["request"]["url"].endswith(path)


def test_path_traversal_with_approved_hypothesis_or_write_tests(tmp_path, core_server):
    h = _harness(tmp_path, [core_server.url], budget=10)
    h.add_hypothesis(
        title="Traversal reads files",
        bug_class="path traversal",
        target="/static/../secret.txt",
        why="Static handler joins raw path.",
        impact="Read files outside static.",
        test_plan="Request /static/../secret.txt.",
        risk="active",
    )
    with pytest.raises(HarnessError, match="needs recorded approval"):
        _http_request(h, url="/static/../secret.txt", hypothesis_id="H-1")
    h.approve("H-1", "Traversal test approved", approved_by="Owner")
    out = _http_request(h, url="/static/../secret.txt", hypothesis_id="H-1")
    assert out.startswith("HTTP 200")
    assert core_server.records[-1]["path"] == "/static/../secret.txt"
    with pytest.raises(HarnessError, match="does not fit"):
        _http_request(h, url="/static/../other.txt", hypothesis_id="H-1")

    h.add_hypothesis(
        title="Billing traversal",
        bug_class="path traversal",
        target="/billing",
        why="wrong target",
        impact="x",
        test_plan="x",
        risk="active",
    )
    h.approve("H-2", "Approved unrelated target", approved_by="Owner")
    with pytest.raises(HarnessError, match="does not fit"):
        _http_request(h, url="/static/../secret.txt", hypothesis_id="H-2")

    second = _harness(tmp_path / "write", [core_server.url], budget=10)
    second.approve("write-tests", "Write tests approved", approved_by="Owner")
    assert _http_request(second, url="/static/%2e%2e/secret.txt").startswith("HTTP 200")


def test_path_traversal_refusal_gives_true_reason_for_path_scope_and_deny_rule(
    tmp_path, core_server
):
    scoped = _harness(tmp_path / "scoped", [core_server.url + "/api"], budget=5)
    scoped.approve("active-tests", "Active approved", approved_by="Owner")
    with pytest.raises(HarnessError) as scoped_exc:
        _http_request(scoped, url="/api/../secret.txt")
    assert "path-scoped" in str(scoped_exc.value)
    assert "outside recorded scope" in str(scoped_exc.value)
    assert core_server.records == []

    denied = _harness(tmp_path / "denied", [core_server.url], budget=5)
    denied.set_field("scope.deny", ["/admin"])
    denied.approve("active-tests", "Active approved", approved_by="Owner")
    with pytest.raises(HarnessError) as denied_exc:
        _http_request(denied, url="/static/../admin")
    message = str(denied_exc.value)
    assert "deny" in message.lower()
    assert "outside recorded scope" not in message.lower()
    assert core_server.records == []

    # Ordinary denied paths still read as outside recorded scope.
    with pytest.raises(HarnessError, match="outside recorded scope"):
        _http_request(denied, url="/admin")
    assert core_server.records == []


def test_path_traversal_browser_policy_needs_wide_grant(tmp_path, core_server):
    h = _harness(tmp_path, [core_server.url], budget=5)
    policy = ScopePolicy(h)
    policy.REFRESH_SECONDS = 0
    assert policy.allows_url(f"{core_server.url}/static/../secret.txt") is False
    h.approve("active-tests", "Active approved", approved_by="Owner")
    policy._loaded_at = float("-inf")
    assert policy.allows_url(f"{core_server.url}/static/../secret.txt") is True
    h.set_field("scope.deny", ["/admin"])
    policy._loaded_at = float("-inf")
    assert policy.allows_url(f"{core_server.url}/static/../secret.txt") is False


# ---- 4.2 response headers, repeated headers and cookie jars -----------------


def test_response_headers_keep_duplicates_mask_values_and_history_search(tmp_path, core_server):
    from kaiken.tools import _http_exchange

    h = _harness(tmp_path, [core_server.url], budget=5)
    outcome = _http_exchange(h, url="/headers")
    out = outcome.text
    assert out.startswith("HTTP 200")
    assert out.count("Set-Cookie:") >= 2
    assert "Access-Control-Allow-Origin: *" in out
    assert SESSION_SECRET not in out
    assert COOKIE_THEME not in out
    assert DEBUG_TOKEN not in out
    assert "text/plain" in out

    log_path = h.store.evidence_path()
    entry = json.loads(log_path.read_text(encoding="utf-8").splitlines()[-1])
    items = entry["response"]["headers_list"]
    assert [name for name, _ in items].count("Set-Cookie") == 4
    assert all(SESSION_SECRET not in value and COOKIE_THEME not in value for _, value in items)
    assert all(DEBUG_TOKEN not in value for _, value in items)
    assert all(
        token not in json.dumps(entry["response"]) for token in (SESSION_SECRET, DEBUG_TOKEN)
    )
    assert SESSION_SECRET in outcome.headers["Set-Cookie"]
    assert COOKIE_THEME in outcome.headers["Set-Cookie"]

    found = _http_history(h, query="default-src")
    assert "REQ-1" in found
    found_header = _http_history(h, query="Access-Control-Allow-Origin")
    assert "REQ-1" in found_header


def test_cookie_jar_round_trip_list_clear_and_identity_none_refusal(tmp_path, core_server):
    from kaiken.tools import _http_cookies

    h = _harness(tmp_path, [core_server.url], budget=10)
    first = _http_request(h, url="/headers", cookie_jar="lab")
    assert first.startswith("HTTP 200")
    jar_path = tmp_path / ".kaiken" / "evidence" / "cookie-jars.json"
    assert jar_path.is_file()
    jar_text = jar_path.read_text(encoding="utf-8")
    assert SESSION_SECRET not in jar_text
    assert COOKIE_THEME not in jar_text

    entry = json.loads(h.store.evidence_path().read_text(encoding="utf-8").splitlines()[-1])
    assert entry["request"]["cookie_jar"] == "lab"

    me = _http_request(h, url="/me", cookie_jar="lab")
    assert me.startswith("HTTP 200")
    assert '"user": "alice"' in me
    assert SESSION_SECRET not in me
    assert COOKIE_THEME not in me
    sent_cookie = core_server.records[-1]["headers"]["cookie"]
    assert f"session={SESSION_SECRET}" in sent_cookie
    assert f"theme={COOKIE_THEME}" in sent_cookie
    assert SESSION_SECRET not in h.store.evidence_path().read_text(encoding="utf-8")

    listed = json.loads(_http_cookies(h, action="list"))
    assert listed["jars"][0]["name"] == "lab"
    cookies = {item["name"]: item for item in listed["jars"][0]["cookies"]}
    assert cookies["session"]["value"] == f"[masked {len(SESSION_SECRET)} chars]"
    assert cookies["theme"]["value"] == f"[masked {len(COOKIE_THEME)} chars]"
    assert SESSION_SECRET not in listed.__str__()
    assert SESSION_SECRET[:2] + "[" not in listed.__str__()

    # Secure cookies are not sent over HTTP; Path matches only on a segment boundary.
    scoped = _http_request(h, url="/headers", cookie_jar="scoped")
    assert scoped.startswith("HTTP 200")
    other = _http_request(h, url="/app/application", cookie_jar="scoped")
    assert other.startswith("HTTP 200")
    assert "pathcookie" not in other and "securecookie" not in other
    inside = _http_request(h, url="/app/x", cookie_jar="scoped")
    assert inside.startswith("HTTP 200")
    sent = core_server.records[-1]["headers"]["cookie"]
    assert "pathcookie=PATHVALUE456" in sent
    assert "securecookie=SECUREVALUE123" not in sent

    cleared = json.loads(_http_cookies(h, action="clear", jar="lab"))
    assert cleared["cleared"] == "lab"
    after = _http_request(h, url="/me", cookie_jar="lab")
    assert after.startswith("HTTP 401")

    with pytest.raises(HarnessError, match="identity none"):
        _http_request(h, url="/me", cookie_jar="lab", identity="none")
    with pytest.raises(HarnessError, match="jar"):
        _http_request(h, url="/me", cookie_jar="bad jar name")


def test_http_cookies_tool_is_listed_but_not_readonly_belt(tmp_path):
    h = _harness(tmp_path, ["http://127.0.0.1:9"])
    root = {tool.name for tool in build_tools(h, ToolOptions())}
    readonly = {
        tool.name for tool in build_tools(h, ToolOptions(readonly=True, include_agent_tools=False))
    }
    assert {"http_body", "http_batch", "websocket", "http_cookies"} <= root
    assert {"http_body", "http_batch", "websocket"} <= readonly
    assert "http_cookies" not in readonly


# ---- 4.3 stored bodies and http_body ----------------------------------------


def test_full_body_is_stored_masked_and_http_body_pages_and_searches(tmp_path, core_server):
    from kaiken.tools import _http_body

    h = _harness(tmp_path, [core_server.url], budget=5)
    out = _http_request(h, url="/big")
    assert out.startswith("HTTP 200")
    assert "http_body" in out
    assert BODY_SECRET not in out
    assert BIG_BODY_MARKER_2 not in out  # display cap still applies

    case_id = str(h.case()["id"])
    body_path = tmp_path / ".kaiken" / "evidence" / "bodies" / f"{case_id}-REQ-1.txt"
    assert body_path.is_file()
    stored = body_path.read_text(encoding="utf-8")
    assert BIG_BODY_MARKER_1 in stored and BIG_BODY_MARKER_2 in stored
    assert BODY_SECRET not in stored
    assert "api_key" in stored

    entry = json.loads(h.store.evidence_path().read_text(encoding="utf-8").splitlines()[-1])
    assert entry["response"]["body_file"].endswith("REQ-1.txt")
    assert len(entry["response"]["body"]) <= 50_000
    assert BIG_BODY_MARKER_1 in entry["response"]["body"]

    part = _http_body(h, request_id="REQ-1", offset=9000, limit=len(BIG_BODY_MARKER_1))
    assert BIG_BODY_MARKER_1 in part
    assert "untrusted data" in part.lower()

    found = _http_body(h, request_id="REQ-1", pattern=BIG_BODY_MARKER_2)
    assert BIG_BODY_MARKER_2 in found
    assert "60000" in found or "60002" in found
    assert BODY_SECRET not in found
    missed = _http_body(h, request_id="REQ-1", pattern=BODY_SECRET)
    assert "no match" in missed.lower()
    api_lines = _http_body(h, request_id="REQ-1", pattern="api_key")
    assert "api_key" in api_lines
    assert BODY_SECRET not in api_lines

    stored_path = body_path
    stored_path.unlink()
    fallback = _http_body(h, request_id="REQ-1", pattern=BIG_BODY_MARKER_1)
    assert "traffic log" in fallback.lower()
    assert BIG_BODY_MARKER_1 in fallback

    with pytest.raises(HarnessError, match="no HTTP request with id"):
        _http_body(h, request_id="REQ-99")


# ---- 4.4 content encodings and binary responses -----------------------------


def test_gzip_deflate_negotiated_br_and_binary_decoding(tmp_path, core_server):
    h = _harness(tmp_path, [core_server.url], budget=10)
    gz = _http_request(h, url="/gzip")
    assert gz.startswith("HTTP 200")
    assert "GZIP-BODY-START" in gz
    assert h.store.evidence_path().read_text(encoding="utf-8").count("GZIP-BODY-START") >= 1
    stored = tmp_path / ".kaiken" / "evidence" / "bodies" / f"{h.case()['id']}-REQ-1.txt"
    assert "GZIP-BODY-START" in stored.read_text(encoding="utf-8")

    negotiated = _http_request(h, url="/gzip-negotiated")
    assert "DECODED-NEGOTIATED-GZIP-BODY" in negotiated
    assert "gzip" in (core_server.records[-1]["headers"].get("accept-encoding") or "").lower()

    deflated = _http_request(h, url="/deflate")
    assert "DEFLATE-BODY-CONTENT-4321" in deflated

    br = _http_request(h, url="/br")
    assert br.startswith("HTTP 200")
    lower = br.lower()
    assert "br" in lower and "not supported" in lower

    binary = _http_request(h, url="/binary")
    assert binary.startswith("HTTP 200")
    assert "image/png" in binary
    assert "PRINTABLE-MARKER-STRING" in binary
    assert "second-string-here" in binary
    assert "SHA-256" in binary or "sha256" in binary.lower()
    assert "\\x89PNG" not in binary
    assert b"\x89PNG".decode("latin-1") not in binary


# ---- 4.8 traversal extras ---------------------------------------------------


def test_traversal_scope_hypothesis_fit_uses_normalized_dot_paths(tmp_path, core_server):
    h = _harness(tmp_path, [core_server.url], budget=5)
    h.add_hypothesis(
        title="Traversal to secret",
        bug_class="path traversal",
        target="/static/other.txt",
        why="Static handler joins raw path.",
        impact="Read files outside static.",
        test_plan="Request /static/../secret.txt.",
        risk="active",
    )
    h.approve("H-1", "Traversal test approved", approved_by="Owner")
    with pytest.raises(HarnessError, match="does not fit"):
        _http_request(h, url="/static/../secret.txt", hypothesis_id="H-1")


# ---- 4.10 TLS certificate ---------------------------------------------------


def _tls_fixture(tmp_path):
    cert1 = tmp_path / "cert1.pem"
    key1 = tmp_path / "key1.pem"
    cert2 = tmp_path / "cert2.pem"
    key2 = tmp_path / "key2.pem"
    cert1.write_text(CERT1_PEM, encoding="utf-8")
    key1.write_text(KEY1_PEM, encoding="utf-8")
    cert2.write_text(CERT2_PEM, encoding="utf-8")
    key2.write_text(KEY2_PEM, encoding="utf-8")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certfile=str(cert1), keyfile=str(key1))
    target = _make_server(context)
    return cert1, cert2, target


def test_tls_cert_flag_trusts_only_the_named_cert_for_http(tmp_path):
    cert1, cert2, target = _tls_fixture(tmp_path)
    try:
        h = _harness(tmp_path / "case", [target.url], budget=10)
        failed = _http_request(h, url="/api/orders?id=1")
        assert "failed" in failed.lower()
        assert "certificate" in failed.lower()

        ok = _http_request(h, url="/api/orders?id=1", tls_cert=str(cert1))
        assert ok.startswith("HTTP 200")
        assert '"owner": "user-1"' in ok

        wrong = _http_request(h, url="/api/orders?id=1", tls_cert=str(cert2))
        assert "failed" in wrong.lower()
        assert "certificate" in wrong.lower()

        with pytest.raises(HarnessError, match="TLS certificate"):
            _http_request(h, url="/api/orders", tls_cert=str(tmp_path / "missing.pem"))
    finally:
        target.close()


def test_tls_cert_accepts_der_certificate_for_http(tmp_path):
    _cert1, _cert2, target = _tls_fixture(tmp_path)
    der1 = tmp_path / "cert1.der"
    der1.write_bytes(ssl.PEM_cert_to_DER_cert(CERT1_PEM))
    der2 = tmp_path / "cert2.der"
    der2.write_bytes(ssl.PEM_cert_to_DER_cert(CERT2_PEM))
    try:
        h = _harness(tmp_path / "case-der", [target.url], budget=10)
        ok = _http_request(h, url="/api/orders?id=1", tls_cert=str(der1))
        assert ok.startswith("HTTP 200")
        wrong = _http_request(h, url="/api/orders?id=1", tls_cert=str(der2))
        assert "failed" in wrong.lower() and "certificate" in wrong.lower()
    finally:
        target.close()


def test_redirect_location_note_is_masked(tmp_path, core_server):
    from kaiken.tools import _js_routes

    h = _harness(tmp_path / "redirect", [core_server.url], budget=5)
    out = _http_request(h, url="/redirect-secret")
    assert "HTTP 302" in out
    assert "tokensecret1234567890" not in out
    assert "AKIAABCDEFGHIJKLMNOP" not in out
    assert "Redirect not followed" in out
    h2 = _harness(tmp_path / "redirect-js", [core_server.url], budget=5)
    js_out = _js_routes(h2, url="/redirect-secret", track=False)
    assert "tokensecret1234567890" not in js_out


def test_der_cert_context_trusts_only_the_named_cert(tmp_path):
    from kaiken.tools import _tls_context

    der = tmp_path / "cert1.der"
    der.write_bytes(ssl.PEM_cert_to_DER_cert(CERT1_PEM))
    pem = tmp_path / "cert1.pem"
    pem.write_text(CERT1_PEM, encoding="utf-8")
    der_stats = _tls_context(str(der)).cert_store_stats()
    pem_stats = _tls_context(str(pem)).cert_store_stats()
    assert der_stats["x509_ca"] == pem_stats["x509_ca"]
    assert der_stats["x509"] == pem_stats["x509"]
    assert der_stats["x509_ca"] < 10


def test_http_diff_sees_scrubbed_secret_value_difference(tmp_path, core_server):
    h = _harness(tmp_path, [core_server.url], budget=5)
    _http_request(h, url="/echo-auth", headers={"Authorization": "Bearer SECRETALPHA1234567890"})
    _http_request(h, url="/echo-auth", headers={"Authorization": "Bearer SECRETBETA1234567890"})
    raw_log = h.store.evidence_path().read_text(encoding="utf-8")
    assert "SECRETALPHA1234567890" not in raw_log
    assert "SECRETBETA1234567890" not in raw_log
    result = json.loads(_http_diff(h, baseline_id="REQ-1", comparison_id="REQ-2"))
    assert result["body_equal"] is False
    assert result["response_changed"] is True
    dumped = json.dumps(result)
    assert "SECRETALPHA1234567890" not in dumped
    assert "SECRETBETA1234567890" not in dumped


def test_http_diff_json_key_order_is_equal(tmp_path, core_server):
    h = _harness(tmp_path, [core_server.url], budget=5)
    _http_request(h, url="/json-order?v=1")
    _http_request(h, url="/json-order?v=2")
    result = json.loads(_http_diff(h, baseline_id="REQ-1", comparison_id="REQ-2"))
    assert result["body_equal"] is True
    assert result["response_changed"] is False
    assert "masked secret values differ" not in json.dumps(result)


def test_tls_cert_cli_flag_and_loop_plumbing(tmp_path, monkeypatch):
    from kaiken import cli as cli_module
    from kaiken import loop as loop_module
    from kaiken.providers import ModelTurn, Provider

    cert = tmp_path / "cert.pem"
    cert.write_text(CERT1_PEM, encoding="utf-8")
    parser = cli_module.build_parser()
    run_args = parser.parse_args(["run", "--path", str(tmp_path), "--tls-cert", str(cert)])
    assert run_args.tls_cert == str(cert)
    scan_args = parser.parse_args(
        [
            "scan",
            "--path",
            str(tmp_path),
            "--target",
            "http://127.0.0.1:9",
            "--authorized-by",
            "Owner",
            "--tls-cert",
            str(cert),
        ]
    )
    assert scan_args.tls_cert == str(cert)

    class OneTurn(Provider):
        def __init__(self):
            super().__init__("test-model")

        def first_turn(self, *, system, user, tools):
            return ModelTurn(text="Done.")

        def next_turn(self, *, results, tools):
            return ModelTurn(text="Done.")

    captured: dict = {}
    original_build = loop_module.build_tools

    def capture_build(harness, options=None):
        captured["options"] = options
        return original_build(harness, options)

    class FakeBrowserManager:
        def __init__(self, *args, tls_cert="", **kwargs):
            captured["browser_tls"] = tls_cert

        def describe(self):
            return {}

        def close(self):
            return None

    monkeypatch.setattr(loop_module, "build_tools", capture_build)
    monkeypatch.setattr(loop_module, "BrowserManager", FakeBrowserManager)
    h = _harness(tmp_path / "loop", ["http://127.0.0.1:9"], budget=5)
    run_loop(
        h,
        OneTurn(),
        "Just finish.",
        max_turns=1,
        sandbox_enabled=False,
        browser_enabled=True,
        allow_agents=False,
        tls_cert=str(cert),
    )
    assert captured["browser_tls"] == str(cert)
    assert captured["options"].tls_cert == str(cert)


def test_browser_spki_pin_and_launch_args(tmp_path, monkeypatch):
    from kaiken import browser as browser_module

    cert = tmp_path / "cert.pem"
    cert.write_text(CERT1_PEM, encoding="utf-8")
    assert browser_module.cert_spki_pin(cert) == CERT1_SPKI_PIN

    state: dict = {}

    class FakeContext:
        def route(self, pattern, handler):
            pass

        def route_web_socket(self, pattern, handler):
            pass

        def new_cdp_session(self, page):
            class DevTools:
                def on(self, event, handler):
                    pass

                def send(self, method, params=None):
                    pass

            return DevTools()

        def new_page(self):
            class Page:
                def set_default_timeout(self, timeout):
                    pass

            return Page()

    class FakeBrowser:
        def new_context(self, **kwargs):
            return FakeContext()

        def close(self):
            pass

    class FakeChromium:
        def launch(self, **kwargs):
            state["launch"] = kwargs
            return FakeBrowser()

    class FakePlaywright:
        def __init__(self):
            self.chromium = FakeChromium()

        def stop(self):
            pass

    class FakeStarter:
        def start(self):
            return FakePlaywright()

    module = ModuleType("playwright.sync_api")
    module.sync_playwright = lambda: FakeStarter()  # type: ignore[attr-defined]
    parent = ModuleType("playwright")
    parent.sync_api = module  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "playwright", parent)
    monkeypatch.setitem(sys.modules, "playwright.sync_api", module)

    class Policy:
        def allows_url(self, url):
            return True

        def allows_method(self, method):
            return True

    session = BrowserSession(tmp_path, Policy(), tls_cert=str(cert))
    session._ensure()
    args = state["launch"]["args"]
    assert f"--ignore-certificate-errors-spki-list={CERT1_SPKI_PIN}" in args
    assert "--ignore-certificate-errors" not in args
    session.close()

    with pytest.raises(HarnessError, match="TLS certificate"):
        BrowserManager(tmp_path, Policy(), tls_cert=str(tmp_path / "missing.pem")).get()
    with pytest.raises(HarnessError, match="TLS certificate"):
        BrowserSession(tmp_path, Policy(), tls_cert=str(tmp_path / "missing.pem"))


# ---- 4.11 elapsed and http_batch --------------------------------------------


def test_elapsed_time_is_printed_and_logged(tmp_path, core_server):
    h = _harness(tmp_path, [core_server.url], budget=5)
    out = _http_request(h, url="/slow?ms=20")
    assert out.startswith("HTTP 200")
    match = re.search(r"Elapsed: (\d+\.\d\d)s", out)
    assert match, out
    assert float(match.group(1)) >= 0.01
    entry = json.loads(h.store.evidence_path().read_text(encoding="utf-8").splitlines()[-1])
    assert isinstance(entry["response"]["elapsed_seconds"], float)


def test_http_batch_requires_wide_grant_runs_in_parallel_and_keeps_order(tmp_path, core_server):
    from kaiken.tools import _http_batch

    h = _harness(tmp_path, [core_server.url], budget=10)
    requests = [
        {"url": "/slow?ms=150&id=first"},
        {"url": "/slow?ms=150&id=second"},
        {"url": "/api/orders?id=1"},
    ]
    with pytest.raises(HarnessError, match="active-tests"):
        _http_batch(h, requests=requests)
    assert core_server.records == []
    assert h.case()["usage"]["http_requests"] == 0

    h.approve("active-tests", "Batch approved on the lab", approved_by="Owner")
    out = _http_batch(h, requests=requests)
    assert "REQ-1" in out and "REQ-2" in out and "REQ-3" in out
    assert out.index("REQ-1") < out.index("REQ-2") < out.index("REQ-3")
    assert '"id": "first"' in out and '"id": "second"' in out
    assert '"order": 1' in out
    assert core_server.server.max_active >= 2  # type: ignore[attr-defined]
    assert h.case()["usage"]["http_requests"] == 3
    entries = {
        entry["id"]: entry
        for entry in (
            json.loads(line)
            for line in h.store.evidence_path().read_text(encoding="utf-8").splitlines()
            if line.strip()
        )
    }
    assert set(entries) == {"REQ-1", "REQ-2", "REQ-3"}
    assert entries["REQ-1"]["request"]["url"].endswith("slow?ms=150&id=first")
    assert entries["REQ-2"]["request"]["url"].endswith("slow?ms=150&id=second")
    assert entries["REQ-3"]["request"]["url"].endswith("/api/orders?id=1")


def test_http_batch_budget_is_atomic_and_item_errors_are_reported(tmp_path, core_server):
    from kaiken.tools import _http_batch

    h = _harness(tmp_path, [core_server.url], budget=1)
    h.approve("active-tests", "Batch approved on the lab", approved_by="Owner")
    with pytest.raises(HarnessError, match="budget"):
        _http_batch(h, requests=[{"url": "/api/orders?id=1"}, {"url": "/api/orders?id=2"}])
    assert core_server.records == []
    assert h.case()["usage"]["http_requests"] == 0

    h2 = _harness(tmp_path / "mixed", [core_server.url], budget=5)
    h2.approve("active-tests", "Batch approved on the lab", approved_by="Owner")
    out = _http_batch(
        h2,
        requests=[
            {"url": "/api/orders?id=1"},
            {"url": "http://example.com/api/orders"},
            {"url": "/slow?ms=10&id=three"},
        ],
    )
    assert "REQ-1" in out and "REQ-2" in out
    assert "outside recorded scope" in out
    assert '"order": 1' in out and '"id": "three"' in out
    assert out.index("REQ-1") < out.index("outside recorded scope") < out.index("REQ-2")
    assert h2.case()["usage"]["http_requests"] == 2

    with pytest.raises(HarnessError, match="between 1 and 8"):
        _http_batch(h2, requests=[])
    with pytest.raises(HarnessError, match="between 1 and 8"):
        _http_batch(h2, requests=[{"url": "/"}] * 9)
    bad_items = _http_batch(h2, requests=[{"url": "/api/orders?id=1"}, {"headers": {}}])
    assert "outside recorded scope" not in bad_items
    assert "url is required" in bad_items.lower()


# ---- 4.12 base64 bodies, Host, TRACE/PROPFIND, WebSocket --------------------


def test_base64_request_body_is_byte_exact_logged_safely_and_replayable(tmp_path, core_server):
    h = _harness(tmp_path, [core_server.url], budget=10)
    h.approve("http-write", "Write tests approved on the lab", approved_by="Owner")
    raw = b"\x00\x01binary\xffpayload-" + b"Z" * 40
    encoded = base64.b64encode(raw).decode("ascii")
    out = _http_request(h, method="POST", url="/api/echo", body_base64=encoded)
    assert out.startswith("HTTP 200")
    assert core_server.records[-1]["body"] == raw
    assert base64.b64encode(core_server.records[-1]["body"]).decode("ascii") == encoded

    entry = json.loads(h.store.evidence_path().read_text(encoding="utf-8").splitlines()[-1])
    request_part = entry["request"]
    assert request_part.get("body_base64") is True
    assert request_part["body_sha256"] == hashlib.sha256(raw).hexdigest()
    assert encoded not in json.dumps(request_part)
    assert "binary request body" in request_part["body"].lower()

    with pytest.raises(HarnessError, match="body_base64"):
        _http_replay(h, request_id="REQ-1")
    replay = _http_replay(h, request_id="REQ-1", body_base64=encoded)
    assert replay.startswith("HTTP 200")
    assert core_server.records[-1]["body"] == raw

    with pytest.raises(HarnessError, match="base64"):
        _http_request(h, method="POST", url="/api/echo", body_base64="not base64!!")
    with pytest.raises(HarnessError, match="either body or body_base64"):
        _http_request(h, method="POST", url="/api/echo", body="x", body_base64=encoded)
    too_big = base64.b64encode(b"A" * 100_001).decode("ascii")
    with pytest.raises(HarnessError, match="larger than"):
        _http_request(h, method="POST", url="/api/echo", body_base64=too_big)
    assert h.case()["usage"]["http_requests"] == 2


def test_host_header_requires_scope_and_reaches_target(tmp_path, core_server):
    alternate = f"http://app.internal:{core_server.port}"
    h = _harness(tmp_path, [core_server.url, alternate], budget=10)
    out = _http_request(h, url="/api/echo", headers={"Host": f"app.internal:{core_server.port}"})
    assert out.startswith("HTTP 200")
    assert core_server.records[-1]["headers"]["host"] == f"app.internal:{core_server.port}"

    with pytest.raises(HarnessError, match="outside recorded scope"):
        _http_request(h, url="/api/echo", headers={"Host": f"evil.test:{core_server.port}"})
    assert len(core_server.records) == 1

    h.set_field("scope.deny", ["/api"])
    denied = _harness(tmp_path / "deny", [core_server.url, alternate], budget=5)
    denied.set_field("scope.deny", ["/api"])
    with pytest.raises(HarnessError, match=r"outside recorded scope|denied"):
        _http_request(denied, url="/api/echo", headers={"Host": f"app.internal:{core_server.port}"})
    assert len(core_server.records) == 1


def test_trace_and_propfind_need_http_write(tmp_path, core_server):
    h = _harness(tmp_path, [core_server.url], budget=10)
    for method in ("TRACE", "PROPFIND"):
        with pytest.raises(HarnessError, match="http-write"):
            _http_request(h, url="/trace", method=method)
    assert core_server.records == []
    h.approve("http-write", "Write tests approved on the lab", approved_by="Owner")
    trace = _http_request(h, url="/trace", method="TRACE")
    assert trace.startswith("HTTP 200")
    assert '"method": "TRACE"' in trace
    propfind = _http_request(h, url="/propfind", method="PROPFIND")
    assert propfind.startswith("HTTP 200")
    assert '"method": "PROPFIND"' in propfind


class _WebSocketLab:
    """Small stdlib WebSocket echo server for 127.0.0.1 tests."""

    def __init__(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(5)
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self.headers: list[dict[str, str]] = []
        self.frames: list[tuple[int, bool, bytes]] = []
        self.connections: list[socket.socket] = []
        self.lock = threading.Lock()
        self.stop_event = threading.Event()
        self.thread = threading.Thread(target=self._accept_loop, daemon=True)
        self.thread.start()

    def _accept_loop(self):
        while not self.stop_event.is_set():
            try:
                conn, _ = self.sock.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            self.connections.append(conn)
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _read_exact(self, conn, n):
        data = b""
        while len(data) < n:
            chunk = conn.recv(n - len(data))
            if not chunk:
                raise ConnectionError("closed")
            data += chunk
        return data

    def _server_frame(self, opcode: int, payload: bytes) -> bytes:
        length = len(payload)
        if length < 126:
            head = bytes([0x80 | opcode, length])
        elif length < 65536:
            head = bytes([0x80 | opcode, 126]) + length.to_bytes(2, "big")
        else:
            head = bytes([0x80 | opcode, 127]) + length.to_bytes(8, "big")
        return head + payload

    def _handle(self, conn):
        conn.settimeout(5)
        try:
            raw = b""
            while b"\r\n\r\n" not in raw:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                raw += chunk
            head = raw.split(b"\r\n\r\n", 1)[0].decode("latin-1")
            lines = head.split("\r\n")
            headers = {}
            for line in lines[1:]:
                if ":" in line:
                    name, value = line.split(":", 1)
                    headers[name.strip().lower()] = value.strip()
            with self.lock:
                self.headers.append(headers)
            key = headers.get("sec-websocket-key", "")
            accept = base64.b64encode(
                hashlib.sha1(
                    (key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode("ascii")
                ).digest()
            ).decode("ascii")
            conn.sendall(
                (
                    "HTTP/1.1 101 Switching Protocols\r\n"
                    "Upgrade: websocket\r\n"
                    "Connection: Upgrade\r\n"
                    f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
                ).encode("ascii")
            )
            while not self.stop_event.is_set():
                first = self._read_exact(conn, 2)
                opcode = first[0] & 0x0F
                masked = bool(first[1] & 0x80)
                length = first[1] & 0x7F
                if length == 126:
                    length = int.from_bytes(self._read_exact(conn, 2), "big")
                elif length == 127:
                    length = int.from_bytes(self._read_exact(conn, 8), "big")
                mask = self._read_exact(conn, 4) if masked else b""
                payload = self._read_exact(conn, length) if length else b""
                if masked:
                    payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
                with self.lock:
                    self.frames.append((opcode, masked, payload))
                if opcode == 8:
                    conn.sendall(self._server_frame(8, payload[:2]))
                    return
                if opcode == 9:
                    conn.sendall(self._server_frame(10, payload))
                elif opcode == 1:
                    conn.sendall(self._server_frame(1, payload.upper()))
        except (OSError, ConnectionError):
            return
        finally:
            with contextlib.suppress(OSError):
                conn.close()

    @property
    def url(self) -> str:
        return f"ws://127.0.0.1:{self.port}/socket"

    def close(self):
        self.stop_event.set()
        for conn in self.connections:
            with contextlib.suppress(OSError):
                conn.close()
        with contextlib.suppress(OSError):
            self.sock.close()
        self.thread.join(timeout=2)


def test_websocket_roundtrip_and_approvals(tmp_path, core_server):
    lab = _WebSocketLab()
    try:
        h = _harness(
            tmp_path,
            [core_server.url, f"http://127.0.0.1:{lab.port}"],
            budget=10,
        )
        options = ToolOptions()
        tools = {tool.name: tool for tool in build_tools(h, options)}
        ws = tools["websocket"]

        with pytest.raises(HarnessError, match="outside recorded scope"):
            ws.handler(url=f"ws://evil.test:{lab.port}/socket", action="connect")
        with pytest.raises(HarnessError, match="test input"):
            ws.handler(url=f"ws://127.0.0.1:{core_server.port}/static/../socket", action="connect")
        h.approve("active-tests", "Active tests approved on the lab", approved_by="Owner")
        with pytest.raises(HarnessError, match="outside recorded scope"):
            ws.handler(url=f"ws://evil.test:{lab.port}/socket", action="connect")

        connected = ws.handler(url=lab.url, action="connect")
        assert "101" in connected
        assert "untrusted" in connected.lower()
        assert "Requests used: 1/10" in connected
        handshake = lab.headers[-1]
        assert handshake.get("upgrade", "").lower() == "websocket"
        assert "sec-websocket-key" in handshake

        with pytest.raises(HarnessError, match="http-write"):
            ws.handler(action="send", message="hello")
        with pytest.raises(HarnessError, match="not connected"):
            ws.handler(action="receive", session="missing")

        h.approve("http-write", "Write tests approved on the lab", approved_by="Owner")
        secret_message = "hello api_key=WS-SECRET-9999"
        sent = ws.handler(action="send", message=secret_message)
        assert "Sent" in sent or "sent" in sent
        assert lab.frames[-1][0] == 1
        assert lab.frames[-1][1] is True  # client frames are masked
        assert lab.frames[-1][2] == secret_message.encode()

        received = ws.handler(action="receive", timeout=2)
        assert "HELLO API_KEY=" in received
        assert "untrusted" in received.lower()
        log_text = h.store.evidence_path().read_text(encoding="utf-8")
        assert "WS-SECRET-9999" not in log_text
        assert "[masked" in log_text
        entries = [json.loads(line) for line in log_text.splitlines() if line.strip()]
        assert any(entry["request"]["method"] == "WS" for entry in entries)

        # With active-tests already granted, test-like message text is allowed.
        assert "sent" in ws.handler(action="send", message="1' OR 1=1--").lower()

        closed = ws.handler(action="close")
        assert "closed" in closed.lower()
        with pytest.raises(HarnessError, match="not connected"):
            ws.handler(action="send", message="after close")

        before = h.case()["usage"]["http_requests"]
        ws.handler(action="close")
        assert h.case()["usage"]["http_requests"] == before
        assert before == 4

        strict = _harness(
            tmp_path / "strict",
            [core_server.url, f"http://127.0.0.1:{lab.port}"],
            budget=5,
        )
        strict.approve("http-write", "Write tests approved on the lab", approved_by="Owner")
        strict_opts = ToolOptions()
        strict_ws = {tool.name: tool for tool in build_tools(strict, strict_opts)}["websocket"]
        assert "101" in strict_ws.handler(url=lab.url, action="connect")
        with pytest.raises(HarnessError, match="test input"):
            strict_ws.handler(action="send", message="1' OR 1=1--")
        assert "sent" in strict_ws.handler(action="send", message="plain hello").lower()
        assert "closed" in strict_ws.handler(action="close").lower()
    finally:
        lab.close()


# ---- 4.17 JSON content type, HTML diff, replay restore ----------------------


def test_websocket_refusals_are_clear(tmp_path, core_server):
    from kaiken.tools import _websocket

    lab = _WebSocketLab()
    try:
        h = _harness(tmp_path, [core_server.url, f"http://127.0.0.1:{lab.port}"], budget=5)
        opts = ToolOptions()
        with pytest.raises(HarnessError, match=r"must start with ws://"):
            _websocket(h, opts, action="connect", url="http://127.0.0.1:9/x")
        with pytest.raises(HarnessError, match="outside recorded scope"):
            _websocket(h, opts, action="connect", url="ws://127.0.0.1:9/socket")
        assert h.case()["usage"]["http_requests"] == 0

        h.set_field("scope.deny", ["/admin"])
        with pytest.raises(HarnessError, match="path override header"):
            _websocket(
                h,
                opts,
                action="connect",
                url=lab.url,
                headers={"X-Original-URL": "/socket"},
            )
        with pytest.raises(HarnessError, match=r"must start with ws://"):
            _websocket(h, opts, action="connect", url="ftp://127.0.0.1/socket")
        assert h.case()["usage"]["http_requests"] == 0
    finally:
        lab.close()


def test_json_body_sets_content_type_when_missing(tmp_path, core_server):
    h = _harness(tmp_path, [core_server.url], budget=5)
    h.approve("http-write", "Write tests approved on the lab", approved_by="Owner")
    out = _http_request(h, method="POST", url="/api/echo", body='{"item": 1}')
    assert out.startswith("HTTP 200")
    record = core_server.records[-1]
    assert record["headers"]["content-type"] == "application/json"
    assert record["body"] == b'{"item": 1}'
    entry = json.loads(h.store.evidence_path().read_text(encoding="utf-8").splitlines()[-1])
    assert entry["request"]["headers"]["Content-Type"] == "application/json"

    kept = _http_request(
        h,
        method="POST",
        url="/api/echo",
        headers={"Content-Type": "text/plain"},
        body='{"item": 2}',
    )
    assert kept.startswith("HTTP 200")
    assert core_server.records[-1]["headers"]["content-type"] == "text/plain"


def test_http_diff_adds_masked_html_changed_lines(tmp_path, core_server):
    h = _harness(tmp_path, [core_server.url], budget=5)
    _http_request(h, url="/html-diff?v=1")
    _http_request(h, url="/html-diff?v=2")
    result = json.loads(_http_diff(h, baseline_id="REQ-1", comparison_id="REQ-2"))
    assert result["changed_json_fields"] == []
    assert result["body_equal"] is False
    lines = result["text_diff"]
    assert lines
    text = json.dumps(lines)
    assert "Report 1" in text and "Report 2" in text
    assert "SUPERSECRETDIFFVALUE999" not in text


def test_http_diff_sees_a_difference_hidden_by_secret_masking(tmp_path, core_server):
    h = _harness(tmp_path, [core_server.url], budget=5)
    _http_request(h, url="/secret-diff?v=1")
    _http_request(h, url="/secret-diff?v=2")
    result = json.loads(_http_diff(h, baseline_id="REQ-1", comparison_id="REQ-2"))
    assert result["body_equal"] is False
    assert result["response_changed"] is True
    assert "AKIAABCDEFGHIJKLMNOP" not in json.dumps(result)


def test_own_loop_closes_websocket_sessions_on_exit(tmp_path, monkeypatch):
    from kaiken import loop as loop_module
    from kaiken.providers import ModelTurn, Provider

    class OneTurn(Provider):
        def __init__(self):
            super().__init__("test-model")

        def first_turn(self, *, system, user, tools):
            return ModelTurn(text="Done.")

        def next_turn(self, *, results, tools):
            return ModelTurn(text="Done.")

    closed = {"sock": False}

    class FakeSock:
        def shutdown(self, how):
            closed["sock"] = True

        def close(self):
            closed["sock"] = True

    captured: dict = {}
    original_build = loop_module.build_tools

    def capture_build(harness, options=None):
        opts = options
        opts.websocket_sessions["default"] = SimpleNamespace(sock=FakeSock())
        captured["options"] = opts
        return original_build(harness, opts)

    monkeypatch.setattr(loop_module, "build_tools", capture_build)
    h = _harness(tmp_path, ["http://127.0.0.1:9"], budget=5)
    run_loop(
        h,
        OneTurn(),
        "Just finish.",
        max_turns=1,
        sandbox_enabled=False,
        browser_enabled=False,
        allow_agents=False,
    )
    assert captured["options"].websocket_sessions == {}
    assert closed["sock"] is True


def test_replay_restores_identity_cookie_jar_and_operator_default_headers(tmp_path, core_server):
    h = _harness(tmp_path, [core_server.url], budget=10)
    operator = {"Authorization": "Bearer operator-secret-1234567890"}
    names = frozenset({"authorization"})
    first = _http_request(h, url="/api/echo", default_headers=operator, secret_header_names=names)
    assert first.startswith("HTTP 200")
    assert core_server.records[-1]["headers"]["authorization"] == operator["Authorization"]

    replay = _http_replay(
        h,
        request_id="REQ-1",
        default_headers=operator,
        secret_header_names=names,
    )
    assert replay.startswith("HTTP 200")
    assert core_server.records[-1]["headers"]["authorization"] == operator["Authorization"]
    entry = json.loads(h.store.evidence_path().read_text(encoding="utf-8").splitlines()[-1])
    assert entry["request"]["identity"] == "operator"

    anon = _http_request(
        h,
        url="/api/echo",
        identity="none",
        default_headers=operator,
        secret_header_names=names,
    )
    assert anon.startswith("HTTP 200")
    assert "authorization" not in core_server.records[-1]["headers"]
    anon_replay = _http_replay(
        h, request_id="REQ-3", default_headers=operator, secret_header_names=names
    )
    assert anon_replay.startswith("HTTP 200")
    assert "authorization" not in core_server.records[-1]["headers"]
    entry = json.loads(h.store.evidence_path().read_text(encoding="utf-8").splitlines()[-1])
    assert entry["request"]["identity"] == "none"

    _http_request(h, url="/headers", cookie_jar="lab")
    me = _http_request(h, url="/me", cookie_jar="lab")
    assert me.startswith("HTTP 200")
    me_id = json.loads(h.store.evidence_path().read_text(encoding="utf-8").splitlines()[-1])["id"]
    replayed_me = _http_replay(h, request_id=me_id)
    assert replayed_me.startswith("HTTP 200")
    assert f"session={SESSION_SECRET}" in core_server.records[-1]["headers"]["cookie"]
    entry = json.loads(h.store.evidence_path().read_text(encoding="utf-8").splitlines()[-1])
    assert entry["request"]["cookie_jar"] == "lab"
