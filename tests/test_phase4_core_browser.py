"""Phase 4 core browser, OOB replies, passive traffic checks, crawl and wiring."""

from __future__ import annotations

import http.client
import json
import socket
from urllib.error import HTTPError
from urllib.request import ProxyHandler, Request, build_opener

import pytest

from gotiq import oob
from gotiq.errors import HarnessError
from gotiq.oob import MAX_REPLY_BODY_BYTES, OutOfBandListener

_OPENER = build_opener(ProxyHandler({}))


def _request(url: str, *, method: str = "GET", headers: dict[str, str] | None = None):
    """Raw status, headers and body without following redirects."""
    from urllib.parse import urlsplit

    parts = urlsplit(url)
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    conn = http.client.HTTPConnection(parts.hostname or "", parts.port or 80, timeout=5)
    try:
        conn.request(method, path, headers=headers or {})
        response = conn.getresponse()
        return response.status, dict(response.getheaders()), response.read()
    finally:
        conn.close()


# ---- 4.14 OOB custom replies and redirects ----------------------------------


def test_oob_default_reply_stays_ok():
    with OutOfBandListener() as listener:
        status, headers, body = _request(listener.base_url)
        assert status == 200
        assert headers["Content-Type"] == "text/plain; charset=utf-8"
        assert body == b"ok"
        assert len(listener.poll()) == 1


def test_oob_custom_status_content_type_and_body():
    reply = {"status": 201, "content_type": "application/json", "body": '{"seen":true}'}
    with OutOfBandListener(reply=reply) as listener:
        status, headers, body = _request(f"{listener.base_url}/oob/x")
        assert status == 201
        assert headers["Content-Type"] == "application/json"
        assert body == b'{"seen":true}'
        assert listener.poll()[0]["path"] == "/oob/x"


def test_oob_redirect_location_and_default_302():
    reply = {"location": "https://example.test/next?a=1"}
    with OutOfBandListener(reply=reply) as listener:
        status, headers, body = _request(listener.base_url)
        assert status == 302
        assert headers["Location"] == "https://example.test/next?a=1"
        assert body == b""
        explicit = OutOfBandListener(reply={"status": 307, "location": "/local"})
        explicit.start()
        try:
            status, headers, _body = _request(explicit.base_url)
            assert status == 307 and headers["Location"] == "/local"
        finally:
            explicit.stop()


def test_oob_per_token_reply_keeps_default_for_other_routes():
    with OutOfBandListener() as listener:
        custom_url = listener.new_url(
            "custom", reply={"status": 202, "content_type": "text/html", "body": "<b>hi</b>"}
        )
        plain_url = listener.new_url("plain")
        status, headers, body = _request(custom_url)
        assert (status, headers["Content-Type"], body) == (202, "text/html", b"<b>hi</b>")
        status, headers, body = _request(plain_url)
        assert (status, headers["Content-Type"], body) == (
            200,
            "text/plain; charset=utf-8",
            b"ok",
        )
        status, _headers, body = _request(f"{listener.base_url}/unknown")
        assert (status, body) == (200, b"ok")
        records = listener.poll()
        assert [record["token"] for record in records] == [
            custom_url.rsplit("/", 1)[-1],
            plain_url.rsplit("/", 1)[-1],
            "",
        ]
        # Issued token records keep their existing shape.
        assert all(
            set(item) == {"token", "label", "url", "ts"} for item in listener.issued_tokens()
        )


def test_oob_reply_validation_rejects_bad_input():
    bad_replies = [
        {"status": 200, "location": "https://example.test/"},
        {"status": 302},
        {"status": 99},
        {"status": 600},
        {"status": True},
        {"status": "200"},
        {"location": "https://example.test/\r\nX-Evil: 1"},
        {"location": "/next\nSet-Cookie: a=b"},
        {"location": "javascript:alert(1)"},
        {"location": "http://example.test/" + "a" * 3000},
        {"content_type": "text/html\r\nX-Evil: 1"},
        {"content_type": "not a type"},
        {"body": "x" * (MAX_REPLY_BODY_BYTES + 5)},
        {"body": 12},
        {"unknown_field": 1},
        "not a dict",
    ]
    for reply in bad_replies:
        with pytest.raises(HarnessError):
            OutOfBandListener(reply=reply)
    listener = OutOfBandListener()
    for reply in bad_replies:
        with pytest.raises(HarnessError):
            listener.new_url(reply=reply)
    assert listener.issued_tokens() == []


def test_oob_tool_custom_reply_and_redirect(tmp_path):
    from gotiq.tools import ToolOptions, _oob_new_url, _oob_poll, _oob_start, _oob_stop

    opts = ToolOptions()
    started = json.loads(
        _oob_start(
            opts,
            reply_status=204,
            reply_content_type="text/plain",
            reply_body="",
        )
    )
    assert started["running"] is True
    status, headers, body = _request(started["base_url"])
    assert (status, body) == (204, b"")
    issued = json.loads(
        _oob_new_url(
            opts,
            label="redirect",
            reply_status=302,
            reply_location="https://example.test/redirected",
        )
    )
    status, headers, _ = _request(issued["url"])
    assert status == 302 and headers["Location"] == "https://example.test/redirected"
    polled = json.loads(_oob_poll(opts))
    assert len(polled["callbacks"]) == 2
    _oob_stop(opts)
