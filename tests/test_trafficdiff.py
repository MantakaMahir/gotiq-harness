"""Recorded traffic comparison: credentials, request matching and JSON diffs."""

from __future__ import annotations

import json

import pytest

from kaiken.errors import HarnessError
from kaiken.trafficdiff import (
    body_equal,
    changed_json_fields,
    credentials_class,
    diff_exchanges,
    request_matches,
)


def exchange(
    *,
    entry_id: str = "REQ-1",
    method: str = "GET",
    url: str = "http://lab.test/api/orders/1",
    headers: dict[str, str] | None = None,
    body: str | None = None,
    status: int | None = 200,
    response_headers: dict[str, str] | None = None,
    response_body: str | None = '{"id": 1, "owner": "alice"}',
) -> dict:
    item: dict = {
        "id": entry_id,
        "ts": "2026-12-24T00:00:00Z",
        "request": {
            "method": method,
            "url": url,
            "headers": headers if headers is not None else {},
            "body": body,
        },
    }
    if status is not None:
        item["response"] = {
            "status": status,
            "headers": response_headers or {"Content-Type": "application/json"},
            "body": response_body,
            "truncated": False,
        }
    return item


def test_credentials_class_compares_without_leaking_values():
    a = {"Authorization": "Bearer alpha", "Cookie": "sid=one"}
    b = {"authorization": "Bearer alpha", "cookie": "sid=one"}
    assert credentials_class(a, b) == "same"
    assert (
        credentials_class(a, {"Authorization": "Bearer beta", "Cookie": "sid=one"}) == "different"
    )
    assert credentials_class({"Accept": "*/*"}, {"Accept": "*/*"}) == "not_observed"
    assert credentials_class({}, {"Authorization": "Bearer alpha"}) == "different"
    assert credentials_class(None, {}) == "not_observed"


def test_request_matches_ignores_volatile_and_credential_headers():
    base = exchange(headers={"User-Agent": "one", "Accept": "application/json", "X-Trace": "1"})
    other = exchange(
        headers={
            "User-Agent": "two",
            "Host": "lab.test",
            "Content-Length": "0",
            "Authorization": "Bearer other",
            "Accept": "application/json",
            "X-Trace": "1",
        }
    )
    assert request_matches(base, other) is True

    assert request_matches(base, exchange(url="http://lab.test/api/orders/2")) is False
    assert request_matches(base, exchange(method="POST")) is False
    assert request_matches(base, exchange(body="x=1")) is False
    changed = exchange(headers={"User-Agent": "one", "Accept": "text/html", "X-Trace": "1"})
    assert request_matches(base, changed) is False


def test_request_matches_treats_json_bodies_with_different_key_order_as_equal():
    base = exchange(method="POST", body='{"a": 1, "b": 2}')
    reordered = exchange(method="POST", body='{\n  "b": 2, "a": 1\n}')
    assert request_matches(base, reordered) is True


def test_body_equal_handles_json_and_plain_text_and_missing_values():
    assert body_equal('{"a": 1, "b": [1, 2]}', '{"b":[1,2],"a":1}') is True
    assert body_equal('{"id": 9007199254740993}', '{"id": 9007199254740992}') is False
    assert body_equal("plain", "plain") is True
    assert body_equal("plain", "other") is False
    assert body_equal(None, None) is True
    assert body_equal("", None) is True
    assert body_equal("x", None) is False
    assert body_equal("{not json", "{not json") is True


def test_changed_json_fields_reports_nested_paths_and_limit():
    a = {"id": 1, "user": {"name": "alice", "roles": ["a", "b"]}, "keep": True}
    b = {"id": 1, "user": {"name": "bob", "roles": ["a", "c", "d"]}, "keep": True, "extra": 2}
    fields = {item["field"]: item for item in changed_json_fields(json.dumps(a), json.dumps(b))}
    assert set(fields) == {"user.name", "user.roles.1", "user.roles.2", "extra"}
    assert fields["user.name"]["baseline"] == "alice"
    assert fields["user.name"]["comparison"] == "bob"
    assert fields["user.roles.1"]["comparison"] == "c"
    assert fields["user.roles.2"]["baseline"] == "<missing>"
    assert fields["extra"]["baseline"] == "<missing>"

    many_a = {f"k{i}": i for i in range(30)}
    many_b = {f"k{i}": i + 1 for i in range(30)}
    assert len(changed_json_fields(json.dumps(many_a), json.dumps(many_b))) == 20
    assert len(changed_json_fields(json.dumps(many_a), json.dumps(many_b), limit=3)) == 3

    # Large integers keep precision.
    big = changed_json_fields('{"n": 9007199254740993}', '{"n": 9007199254740992}')
    assert big == [{"field": "n", "baseline": "9007199254740993", "comparison": "9007199254740992"}]


def test_changed_json_fields_handles_root_changes_and_non_json():
    assert changed_json_fields('{"a": 1}', "[1, 2]") == [
        {"field": "$", "baseline": "{...}", "comparison": "[...]"}
    ]
    assert changed_json_fields("plain", "plain") == []
    assert changed_json_fields('{"a": 1}', "not json") == []
    assert changed_json_fields('{"a": {"x": 1}}', '{"a": 5}') == [
        {"field": "a", "baseline": "{...}", "comparison": "5"}
    ]


def test_changed_json_fields_clips_previews_and_escapes_none_and_bool():
    long = "x" * 500
    fields = changed_json_fields(
        '{"a": "old", "flag": true, "empty": 1}',
        json.dumps({"a": long, "flag": False, "empty": None}),
    )
    by_field = {item["field"]: item for item in fields}
    assert len(by_field["a"]["comparison"]) == 120
    assert by_field["flag"] == {"field": "flag", "baseline": "true", "comparison": "false"}
    assert by_field["empty"] == {"field": "empty", "baseline": "1", "comparison": "null"}


def test_diff_exchanges_idor_lead_and_no_credential_leak():
    base = exchange(
        entry_id="REQ-1",
        headers={"Authorization": "Bearer alice-secret-token", "Accept": "application/json"},
        response_body='{"id": 1, "owner": "alice", "email": "alice@example.test"}',
    )
    other = exchange(
        entry_id="REQ-2",
        headers={"Authorization": "Bearer bob-secret-token", "Accept": "application/json"},
        response_body='{"id": 1, "owner": "alice", "email": "alice@example.test"}',
    )
    result = diff_exchanges(base, other)
    assert result["baseline_id"] == "REQ-1"
    assert result["comparison_id"] == "REQ-2"
    assert result["status_codes"] == {"baseline": 200, "comparison": 200}
    assert result["request_matches"] is True
    assert result["credentials"] == "different"
    assert result["body_equal"] is True
    assert result["response_changed"] is False
    assert result["lead"] == "credentials differ but the response is the same"
    assert "alice-secret-token" not in json.dumps(result)
    assert "bob-secret-token" not in json.dumps(result)

    leaked = exchange(
        entry_id="REQ-2",
        headers={"Authorization": "Bearer bob-secret-token", "Accept": "application/json"},
        response_body='{"id": 1, "owner": "alice", "email": "leaked@example.test"}',
    )
    result = diff_exchanges(base, leaked)
    assert result["response_changed"] is True
    assert result["credentials"] == "different"
    assert result["lead"] == "different credentials changed the response for the same request"
    assert result["changed_json_fields"] == [
        {
            "field": "email",
            "baseline": "alice@example.test",
            "comparison": "leaked@example.test",
        }
    ]
    assert "alice-secret-token" not in json.dumps(result)
    assert "bob-secret-token" not in json.dumps(result)


def test_diff_exchanges_other_leads_and_error_exchanges():
    base = exchange()
    same = exchange()
    result = diff_exchanges(base, same)
    assert result["lead"] == ""
    assert result["credentials"] == "not_observed"
    assert result["response_changed"] is False

    different_status = exchange(status=500, response_body="boom")
    result = diff_exchanges(base, different_status)
    assert result["lead"] == (
        "same request and credentials gave a different response (check for time/state/volatile data)"
    )
    assert result["status_codes"] == {"baseline": 200, "comparison": 500}

    moved = exchange(response_headers={"Location": "http://lab.test/other"}, status=302)
    assert diff_exchanges(base, moved)["response_changed"] is True

    wrong_request = exchange(url="http://lab.test/api/orders/2")
    assert diff_exchanges(base, wrong_request)["lead"] == (
        "the two requests differ; compare only same-method, same-URL, same-body requests"
    )

    error_entry = exchange(status=None, response_body=None)
    assert "response" not in error_entry
    result = diff_exchanges(base, error_entry)
    assert result["status_codes"] == {"baseline": 200, "comparison": None}
    assert result["response_changed"] is True
    assert result["content_length"] == {
        "baseline": len('{"id": 1, "owner": "alice"}'),
        "comparison": 0,
    }


def test_diff_exchanges_validates_inputs():
    with pytest.raises(HarnessError, match="baseline must be a recorded HTTP exchange"):
        diff_exchanges({}, exchange())
    with pytest.raises(HarnessError, match="comparison must be a recorded HTTP exchange"):
        diff_exchanges(exchange(), {"request": "nope"})
    with pytest.raises(HarnessError):
        diff_exchanges([], exchange())  # type: ignore[arg-type]
