"""Deterministic probe helpers: request mutation, page comparison and verdicts."""

from __future__ import annotations

import html
import json
from urllib.parse import quote, quote_plus

import pytest

from gotiq import probe
from gotiq.errors import HarnessError
from gotiq.probe import (
    Baseline,
    Page,
    ProbeAnswer,
    RequestSpec,
    find_value,
    header_value,
    is_blocked,
    is_sensitive_value,
    page_from_response,
    redact_value,
    restore_reflection,
    run_batch_probe,
    run_sqli_check,
    sql_error,
    sqli_families,
    with_value,
)

# ---- request mutation ------------------------------------------------------


def test_header_value_is_case_insensitive():
    spec = RequestSpec(headers={"Content-Type": "text/plain", "X-Token": "a"})
    assert header_value(spec.headers, "content-type") == "text/plain"
    assert header_value(spec.headers, "x-token") == "a"
    assert header_value(spec.headers, "missing") == ""
    assert header_value(None, "x") == ""


def test_query_find_and_set_preserves_other_pairs_and_encodes_space():
    spec = RequestSpec(url="http://lab.test/search?q=hello+world&page=2")
    place, old = find_value(spec, "q")
    assert (place, old) == ("query", "hello world")
    changed = with_value(spec, "query", "q", "a b&c")
    assert changed.url == "http://lab.test/search?q=a%20b%26c&page=2"
    assert changed is not spec
    assert spec.url == "http://lab.test/search?q=hello+world&page=2"
    added = with_value(spec, "query", "sort", "asc")
    assert added.url.endswith("&sort=asc")
    assert header_value(spec.headers, "x") == ""


def test_query_error_when_explicit_place_missing_and_auto_fallback():
    spec = RequestSpec(url="http://lab.test/api", body="q=one", headers={})
    with pytest.raises(HarnessError, match="in its query"):
        find_value(spec, "q", "query")
    assert find_value(spec, "q") == ("form", "one")


def test_form_find_and_set_adds_content_type():
    spec = RequestSpec(method="POST", url="http://lab.test/login", body="user=alice&pass=x")
    assert find_value(spec, "user", "form") == ("form", "alice")
    changed = with_value(spec, "form", "user", "bob smith")
    assert changed.body == "user=bob%20smith&pass=x"
    assert header_value(changed.headers, "content-type") == "application/x-www-form-urlencoded"
    assert spec.body == "user=alice&pass=x"

    json_spec = RequestSpec(
        method="POST",
        url="http://lab.test/login",
        headers={"Content-Type": "application/json"},
        body='{"q": "x"}',
    )
    with pytest.raises(HarnessError, match="not a URL-encoded form"):
        find_value(json_spec, "q", "form")
    with pytest.raises(HarnessError, match="not a URL-encoded form"):
        with_value(json_spec, "form", "q", "y")


def test_json_dotted_path_literal_key_priority_and_missing_errors():
    spec = RequestSpec(
        method="POST",
        url="http://lab.test/api",
        headers={"Content-Type": "application/json"},
        body='{"user":{"id":"7"},"items":[{"id":"a"}],"a.b":"literal"}',
    )
    assert find_value(spec, "user.id", "json") == ("json", "7")
    assert find_value(spec, "items.0.id", "json") == ("json", "a")
    assert find_value(spec, "a.b", "json") == ("json", "literal")
    assert find_value(spec, "user.id") == ("json", "7")

    changed = with_value(spec, "json", "items.0.id", "new-id")
    assert json.loads(changed.body or "") == {
        "user": {"id": "7"},
        "items": [{"id": "new-id"}],
        "a.b": "literal",
    }
    assert json.loads(spec.body or "")["items"][0]["id"] == "a"

    added = with_value(spec, "json", "extra", "1")
    assert json.loads(added.body or "")["extra"] == "1"

    for missing in ("user.missing", "items.5.id", "user.id.deep"):
        with pytest.raises(HarnessError, match=r"no field|holds an object or a list"):
            find_value(spec, missing, "json")
    with pytest.raises(HarnessError, match=r"no field|holds an object"):
        with_value(spec, "json", "user.missing.deep", "x")
    with pytest.raises(HarnessError, match="holds an object or a list"):
        find_value(spec, "user", "json")

    bad = RequestSpec(method="POST", body="not json", headers={"Content-Type": "application/json"})
    with pytest.raises(HarnessError, match="not JSON"):
        find_value(bad, "x", "json")


def test_json_leaf_conversion_for_bool_null_and_number():
    spec = RequestSpec(
        method="POST",
        body='{"ok":true,"off":false,"empty":null,"n":12}',
        headers={"Content-Type": "application/json"},
    )
    assert find_value(spec, "ok", "json") == ("json", "true")
    assert find_value(spec, "off", "json") == ("json", "false")
    assert find_value(spec, "empty", "json") == ("json", "")
    assert find_value(spec, "n", "json") == ("json", "12")


def test_path_replaces_last_matching_segment_and_preserves_query():
    spec = RequestSpec(url="http://lab.test/users/123/orders/123?x=1")
    assert find_value(spec, "123", "path") == ("path", "123")
    changed = with_value(spec, "path", "123", "benign/user")
    assert changed.url == "http://lab.test/users/123/orders/benign%2Fuser?x=1"
    with pytest.raises(HarnessError, match="no segment"):
        find_value(spec, "nope", "path")
    with pytest.raises(HarnessError, match="no segment"):
        with_value(spec, "path", "nope", "x")


def test_cookie_find_and_set():
    spec = RequestSpec(headers={"Cookie": "sid=abc; theme=dark"})
    assert find_value(spec, "sid", "cookie") == ("cookie", "abc")
    assert find_value(spec, "missing", "cookie") == ("cookie", "")
    changed = with_value(spec, "cookie", "sid", "a;b c")
    assert changed.headers["Cookie"] == "sid=a%3Bb%20c; theme=dark"
    missing_header = RequestSpec(headers={})
    assert find_value(missing_header, "sid", "cookie") == ("cookie", "")
    added = with_value(missing_header, "cookie", "sid", "abc")
    assert added.headers["Cookie"] == "sid=abc"


def test_header_find_set_and_refusals():
    spec = RequestSpec(headers={"X-Role": "user"})
    assert find_value(spec, "x-role", "header") == ("header", "user")
    changed = with_value(spec, "header", "x-role", "admin")
    assert changed.headers == {"X-Role": "admin"}
    added = with_value(spec, "header", "X-Test", "1")
    assert added.headers == {"X-Role": "user", "X-Test": "1"}

    with pytest.raises(HarnessError, match="frames or routes"):
        find_value(spec, "Host", "header")
    with pytest.raises(HarnessError, match="frames or routes"):
        with_value(spec, "header", "Content-Length", "5")
    with pytest.raises(HarnessError, match="cannot hold CR, LF or NUL"):
        with_value(spec, "header", "X-Test", "a\r\nb")
    with pytest.raises(HarnessError, match="invalid header name"):
        with_value(spec, "header", "bad name", "x")


def test_invalid_place_and_param_errors():
    spec = RequestSpec(url="http://lab.test/?q=1")
    with pytest.raises(HarnessError, match="in has to be one of"):
        find_value(spec, "q", "body")
    with pytest.raises(HarnessError, match="in has to be one of"):
        with_value(spec, "body", "q", "2")
    with pytest.raises(HarnessError, match="param is required"):
        find_value(spec, "")
    with pytest.raises(HarnessError, match="no parameter"):
        find_value(spec, "missing")
    with pytest.raises(HarnessError, match="must be a string"):
        with_value(spec, "query", "q", 1)  # type: ignore[arg-type]


# ---- comparison ------------------------------------------------------------


def test_restore_reflection_handles_common_encodings():
    sent = 'a\'b<c> "d"'
    original = "ORIG"
    assert restore_reflection("q=" + quote(sent, safe=""), sent, original) == "q=ORIG"
    assert restore_reflection("q=" + quote_plus("a b"), "a b", "c d") == "q=c+d"
    assert restore_reflection(html.escape(sent, quote=True), sent, original) == html.escape(
        original, quote=True
    )
    assert restore_reflection(html.escape(sent, quote=False), sent, original) == html.escape(
        original, quote=False
    )
    json_escaped = json.dumps(sent)[1:-1]
    assert restore_reflection('{"v":"' + json_escaped + '"}', sent, original) == '{"v":"ORIG"}'
    assert restore_reflection("plain", "same", "same") == "plain"
    assert restore_reflection("plain", "", "x") == "plain"


def test_restore_reflection_handles_longest_form_first():
    sent = "a b"
    original = "orig"
    text = "p=" + quote(sent, safe="") + " q=" + quote_plus(sent)
    assert restore_reflection(text, sent, original) == "p=orig q=orig"


def test_page_from_response_json_tokens_are_sorted_and_typed():
    body = json.dumps(
        {
            "user": {"name": "alice"},
            "roles": ["a"],
            "ok": True,
            "n": 1,
            "z": None,
        }
    )
    page = page_from_response(200, {"Content-Type": "application/json"}, body)
    assert page.status == 200
    assert page.unusable is False
    assert list(page.order) == sorted(page.order)
    assert set(page.words) >= {
        "/={}",
        "user={}",
        "user/name=alice",
        "roles=[1]",
        "roles/#=a",
        "ok=true",
        "n=1",
        "z=null",
    }
    assert page.location == ""


def test_page_from_response_ignores_script_style_and_location_is_restored():
    body = (
        "<html><head><style>.x{color:red}</style><script>var hidden = 'secret';</script>"
        "</head><body>Hello <b>world</b> for probe</body></html>"
    )
    page = page_from_response(
        200, {"Location": "http://lab.test/next?q=probe"}, body, sent="probe", original="x"
    )
    assert page.location == "http://lab.test/next?q=x"
    assert set(page.words) == {"Hello", "world", "for", "x"}
    assert list(page.order) == ["Hello", "world", "for", "x"]


def test_page_unusable_when_json_is_too_large():
    big = {"k" + str(i): "v" * 300 for i in range(2000)}
    page = page_from_response(200, {}, json.dumps(big))
    assert page.unusable is True


def test_page_from_response_reflection_removes_echo():
    baseline = page_from_response(200, {}, "results for hello")
    echoed = page_from_response(
        200, {}, "results for hello' OR 1", sent="hello' OR 1", original="hello"
    )
    assert Baseline(baseline, baseline).same(echoed) is True


def test_baseline_stable_same_alike_and_new_text():
    common = ("one", "two", "three", "four", "five", "six", "seven", "eight")
    a = Page(200, "", frozenset((*common, "four-a")), (*common, "four-a"))
    b = Page(200, "", frozenset((*common, "four-b")), (*common, "four-b"))
    base = Baseline(a, b)
    assert base.common == frozenset(common)
    assert base.volatile == 1
    assert base.stable is True
    assert base.same(Page(200, "", a.words, a.order)) is True
    changed = Page(200, "", frozenset((*common, "new", "extra")), (*common, "new", "extra"))
    assert base.same(changed) is False
    assert (
        base.alike(
            Page(200, "", frozenset((*common, "left")), (*common, "left")),
            Page(200, "", frozenset((*common, "right")), (*common, "right")),
        )
        is True
    )
    assert base.new_text(changed) == "new extra"
    assert base.new_text(Page(200, "", a.words, a.order)) == ""

    unstable = Baseline(
        Page(200, "", frozenset({"a"}), ("a",)),
        Page(200, "", frozenset({"b"}), ("b",)),
    )
    assert unstable.stable is False
    assert unstable.same(Page(200, "", frozenset({"c", "d", "e"}), ("c", "d", "e"))) is False


def test_unusable_page_makes_baseline_false_everywhere():
    good = Page(200, "", frozenset({"a"}), ("a",))
    bad = Page(200, "", frozenset(), (), True)
    base = Baseline(good, bad)
    assert base.unusable and not base.stable
    assert base.same(good) is False
    assert base.alike(good, good) is False
    assert base.new_text(good) == ""


def test_is_blocked_detects_status_and_phrases():
    first = Page(200, "", frozenset({"ok"}), ("ok",))
    assert is_blocked(first, Page(403, "", frozenset(), ()), "") is True
    assert is_blocked(first, Page(406, "", frozenset(), ()), "") is True
    assert is_blocked(first, Page(200, "", frozenset(), ()), "Request blocked by WAF") is True
    assert is_blocked(first, Page(200, "", frozenset(), ()), "please solve the captcha") is True
    assert is_blocked(first, Page(200, "", frozenset(), ()), "normal result") is False
    assert is_blocked(Page(403, "", frozenset(), ()), Page(403, "", frozenset(), ()), "") is False


def test_sql_error_patterns_for_each_database_and_no_false_positive():
    samples = {
        "sqlite": 'SQLITE_ERROR: near "\'": syntax error',
        "mysql": "You have an error in your SQL syntax; check the manual",
        "postgresql": 'ERROR: syntax error at or near "\'"',
        "mssql": "Unclosed quotation mark after the character string 'x'.",
        "oracle": "ORA-01756: quoted string not properly terminated",
    }
    for label, text in samples.items():
        assert sql_error(text).startswith(label + ":"), label
    assert sql_error("no errors here") == ""
    assert len(sql_error(samples["mysql"])) <= 130


def test_sensitive_detection_and_redaction():
    assert is_sensitive_value("query", "password", "x") is True
    assert is_sensitive_value("header", "Authorization", "x") is True
    assert is_sensitive_value("cookie", "sid", "x") is True
    assert is_sensitive_value("query", "id", "1") is False
    assert redact_value("hello'", "hello", False) == "hello'"
    assert redact_value("hello'", "hello", True) == "<redacted>'"
    assert redact_value("other", "hello", True) == "<redacted>"
    assert redact_value("hello''", "hello", True) == "<redacted>''"
    assert redact_value("x" * 500, "x", False) == "x" * 200


def test_sqli_families_for_text_and_number():
    text = sqli_families("alice")
    assert [item["name"] for item in text] == ["single_quote", "double_quote"]
    assert text[0]["breaks"] == "alice'"
    assert [repair["value"] for repair in text[0]["repairs"]] == [
        "alice''",
        "alice'||'",
        "alice' '",
        "alice'+'",
    ]
    number = sqli_families("7")
    assert [item["name"] for item in number] == ["single_quote", "arithmetic", "double_quote"]
    assert number[1]["breaks"] == "7-"
    assert number[1]["repairs"] == [{"value": "7-0", "preserving": True}]


# ---- SQLi verdict runner ---------------------------------------------------


def sender_for(handler):
    calls: list[tuple[str, RequestSpec, str]] = []

    def send(step: str, spec: RequestSpec, value: str) -> ProbeAnswer:
        calls.append((step, spec, value))
        status, body = handler(step, spec, value)
        return ProbeAnswer(
            status=status,
            headers={"Content-Type": "text/plain"},
            body=body,
            request_id=f"REQ-{len(calls)}",
            elapsed_ms=3,
        )

    return send, calls


def query_spec(path: str = "/search?q=hello") -> RequestSpec:
    return RequestSpec(method="GET", url="http://lab.test" + path)


def test_sqli_error_based_confirmed_repeats_and_redacts_nothing():
    def handler(step, spec, value):
        if value == "hello'":
            return 500, 'SQLITE_ERROR: near "\'": syntax error'
        return 200, "results for " + value

    send, calls = sender_for(handler)
    result = run_sqli_check(send, query_spec(), "q")
    assert result["verdict"] == "confirmed"
    assert result["technique"] == "error_based"
    assert "twice" in result["reason"]
    assert result["in"] == "query"
    assert result["param"] == "q"
    assert result["requests_sent"] == len(calls) == 5
    assert result["stopped"] == ""
    assert [step for step, _, _ in calls] == [
        "baseline",
        "single_quote_unbalanced",
        "single_quote_balanced",
        "single_quote_unbalanced",
        "single_quote_balanced",
    ]
    assert all(row["request_id"] for row in result["steps"])


def test_sqli_evaluated_expression_likely_for_number():
    def handler(step, spec, value):
        if value == "7-":
            return 500, "internal error"
        return 200, "item 7"

    send, calls = sender_for(handler)
    result = run_sqli_check(send, query_spec("/item?id=7"), "id")
    assert result["verdict"] == "likely"
    assert result["technique"] == "evaluated_expression"
    assert "evaluates the value" in result["reason"]
    assert result["requests_sent"] == len(calls) == 7


def test_sqli_filtered_never_called_injection():
    def handler(step, spec, value):
        if "'" in value or '"' in value:
            return 403, "Access denied"
        return 200, "results for " + value

    send, calls = sender_for(handler)
    result = run_sqli_check(send, query_spec(), "q")
    assert result["verdict"] == "filtered"
    assert result["technique"] == ""
    assert result["reason"] == "a filter answered the unbalanced value"
    assert result["requests_sent"] == len(calls) == 3


def test_sqli_not_detected_when_echo_restores_everything():
    send, calls = sender_for(lambda step, spec, value: (200, "results for " + value))
    result = run_sqli_check(send, query_spec(), "q")
    assert result["verdict"] == "not_detected"
    assert "blind injection is not ruled out" in result["reason"]
    assert result["requests_sent"] == len(calls) == 3


def test_sqli_baseline_failures_are_inconclusive():
    send, calls = sender_for(lambda step, spec, value: (500, "broken"))
    result = run_sqli_check(send, query_spec(), "q")
    assert result["verdict"] == "inconclusive"
    assert result["reason"] == "the normal request already fails with status 500"
    assert len(calls) == 1

    send, calls = sender_for(
        lambda step, spec, value: (
            200,
            "Warning: mysql_query(): You have an error in your SQL syntax",
        )
    )
    result = run_sqli_check(send, query_spec(), "q")
    assert result["verdict"] == "inconclusive"
    assert result["reason"] == "the normal request already shows a database error"
    assert len(calls) == 1

    def send_error(step, spec, value):
        return ProbeAnswer(
            status=0, headers={}, body="", request_id="REQ-1", error="connection refused"
        )

    result = run_sqli_check(send_error, query_spec(), "q")
    assert result["verdict"] == "inconclusive"
    assert result["reason"] == "the request itself got no complete answer"


def test_sqli_difference_that_does_not_repeat_is_inconclusive():
    counter = {"n": 0}

    def handler(step, spec, value):
        if value == "hello'":
            counter["n"] += 1
            if counter["n"] == 1:
                return 500, 'SQLITE_ERROR: near "\'": syntax error'
        return 200, "results for " + value

    send, calls = sender_for(handler)
    result = run_sqli_check(send, query_spec(), "q")
    assert result["verdict"] == "inconclusive"
    assert result["reason"] == "the difference did not repeat"
    assert len(calls) == 4


def test_sqli_cap_is_enforced(monkeypatch):
    monkeypatch.setattr(probe, "MAX_SQLI_REQUESTS", 2)

    def handler(step, spec, value):
        if value == "hello'":
            return 500, "SQLITE_ERROR"
        return 200, "results for " + value

    send, calls = sender_for(handler)
    result = run_sqli_check(send, query_spec(), "q")
    assert result["verdict"] == "inconclusive"
    assert result["stopped"] == "request_cap"
    assert result["requests_sent"] == 2
    assert len(calls) == 2


def test_sqli_redacts_sensitive_values_in_every_field():
    def handler(step, spec, value):
        if value.endswith("'") and not value.endswith("''"):
            return 500, "You have an error in your SQL syntax"
        return 200, "account dashboard"

    spec = RequestSpec(
        method="GET",
        url="http://lab.test/me",
        headers={"Cookie": "session=topsecret123; lang=en"},
    )
    send, _calls = sender_for(handler)
    result = run_sqli_check(send, spec, "session", "cookie")
    serialized = json.dumps(result)
    assert "topsecret123" not in serialized
    assert result["original"] == "<redacted>"
    assert result["verdict"] == "confirmed"
    for row in result["steps"]:
        assert row["value"] == "<redacted>" or row["value"].startswith("<redacted>")

    query = query_spec("/login?password=topsecret123")
    send, _ = sender_for(handler)
    result = run_sqli_check(send, query, "password")
    assert "topsecret123" not in json.dumps(result)
    assert result["original"] == "<redacted>"


# ---- batch probe -----------------------------------------------------------


DEFAULT_PAGE = "results for abc"


def batch_sender(handler):
    calls: list[tuple[str, RequestSpec, str]] = []

    def send(step: str, spec: RequestSpec, value: str) -> ProbeAnswer:
        calls.append((step, spec, value))
        status, body = handler(step, spec, value)
        return ProbeAnswer(
            status=status,
            headers={"Content-Type": "text/html"},
            body=body,
            request_id=f"REQ-{len(calls)}",
            elapsed_ms=2,
        )

    return send, calls


def test_batch_unchanged_reflection_including_html_escape():
    def handler(step, spec, value):
        return 200, "You searched: " + html.escape(value)

    spec = query_spec("/search?q=abc")
    send, calls = batch_sender(handler)
    result = run_batch_probe(send, spec, "q", probes=["x", "<b>", "abc"])
    assert result["verdict"] == "ok"
    assert result["requests_sent"] == len(calls) == 5
    assert result["unchanged"] == ["x", "<b>", "abc"]
    assert result["clusters"] == []
    assert result["steps"][0]["changed"] is False


def test_batch_groups_alike_changed_answers_and_new_text():
    def handler(step, spec, value):
        if value == "abc":
            return 200, "abc"
        if value in ("1", "2"):
            return 200, value + " result"
        if value == "3":
            return 200, value + " error"
        if value == "x":
            return 200, "x"
        if value == "'":
            return 200, "You have an error in your SQL syntax"
        if value == "<script>":
            return 403, "Request blocked"
        return 200, value

    spec = query_spec("/search?q=abc")
    send, calls = batch_sender(handler)
    probes = [
        "1",
        "2",
        "3",
        "x",
        {"value": "'", "label": "quote"},
        {"value": "<script>", "label": "tag"},
    ]
    result = run_batch_probe(send, spec, "q", probes=probes)
    assert result["verdict"] == "ok"
    assert result["requests_sent"] == len(calls) == 8
    assert result["unchanged"] == ["x"]
    assert result["errors"] == []
    clusters = result["clusters"]
    labels = [cluster["probes"] for cluster in clusters]
    assert ["1", "2"] in labels
    assert ["3"] in labels
    assert ["quote"] in labels
    assert ["tag"] in labels
    by_probes = {tuple(cluster["probes"]): cluster for cluster in clusters}
    assert by_probes[("1", "2")]["new_text"] == "result"
    assert by_probes[("3",)]["new_text"] == "error"
    assert by_probes[("quote",)]["sql_error"].startswith("mysql:")
    assert by_probes[("tag",)]["blocked"] is True
    assert all(cluster["sample_request_id"].startswith("REQ-") for cluster in clusters)
    assert [row["label"] for row in result["steps"]] == ["1", "2", "3", "x", "quote", "tag"]


def test_batch_unstable_baseline_is_inconclusive():
    count = {"n": 0}

    def handler(step, spec, value):
        if step == "baseline":
            count["n"] += 1
            if count["n"] == 1:
                return 200, "alpha unique one"
            return 200, "beta unique two"
        return 200, "whatever"

    send, calls = batch_sender(handler)
    result = run_batch_probe(send, query_spec("/search?q=abc"), "q", probes=["x"])
    assert result["verdict"] == "inconclusive"
    assert result["reason"] == "the page changes by itself too much to compare"
    assert result["requests_sent"] == len(calls) == 2
    assert result["clusters"] == []


def test_batch_baseline_transport_error_is_inconclusive():
    def send(step, spec, value):
        if step == "baseline":
            return ProbeAnswer(status=0, headers={}, body="", request_id="REQ-1", error="timeout")
        raise AssertionError("no probe should be sent")

    result = run_batch_probe(send, query_spec("/search?q=abc"), "q", probes=["x"])
    assert result["verdict"] == "inconclusive"
    assert result["reason"] == "the request itself got no complete answer"
    assert result["requests_sent"] == 1


def test_batch_rate_limit_stops_remaining_probes():
    def handler(step, spec, value):
        if step == "baseline":
            return 200, "abc"
        return 429, "slow down"

    send, calls = batch_sender(handler)
    result = run_batch_probe(send, query_spec("/search?q=abc"), "q", probes=["1", "2", "3"])
    assert result["requests_sent"] == len(calls) == 3
    assert result["stopped"] == "rate_limit_or_transport"
    assert len(result["clusters"]) == 1
    assert result["clusters"][0]["status"] == 429


def test_batch_transport_errors_stop_after_two_in_a_row():
    def handler(step, spec, value):
        if step == "baseline":
            return 200, "abc"
        return 0, ""

    def send(step, spec, value):
        status, body = handler(step, spec, value)
        if status == 0:
            return ProbeAnswer(status=0, headers={}, body="", error="reset")
        return ProbeAnswer(status=200, headers={}, body=body, request_id="REQ-1")

    result = run_batch_probe(send, query_spec("/search?q=abc"), "q", probes=["1", "2", "3"])
    assert result["requests_sent"] == 4
    assert result["stopped"] == "rate_limit_or_transport"
    assert result["errors"] == ["1", "2"]


def test_batch_caps_probes_and_defaults_values():
    send, calls = batch_sender(lambda step, spec, value: (200, "abc"))
    with pytest.raises(HarnessError, match="too many probes"):
        run_batch_probe(send, query_spec("/search?q=abc"), "q", probes=[str(i) for i in range(26)])
    assert calls == []

    result = run_batch_probe(send, query_spec("/search?q=abc"), "q")
    assert result["requests_sent"] == len(calls) == 2 + len(probe.DEFAULT_BATCH_VALUES)
    assert result["unchanged"] == [str(value) for value in probe.DEFAULT_BATCH_VALUES]

    send, calls = batch_sender(lambda step, spec, value: (200, "abc"))
    result = run_batch_probe(
        send, query_spec("/search?q=abc"), "q", probes=[str(i) for i in range(25)]
    )
    assert result["requests_sent"] == len(calls) == 27


def test_batch_redacts_sensitive_params():
    send, _calls = batch_sender(lambda step, spec, value: (200, "result " + value))
    spec = query_spec("/login?password=topsecret123")
    result = run_batch_probe(send, spec, "password", probes=["1", "2"])
    serialized = json.dumps(result)
    assert "topsecret123" not in serialized
    assert result["original"] == "<redacted>"
    assert result["unchanged"] == ["1", "2"]
    assert result["clusters"] == []
    assert [row["value"] for row in result["steps"]] == ["<redacted>", "<redacted>"]


def test_batch_probe_validates_param_place_and_items():
    send, calls = batch_sender(lambda step, spec, value: (200, "abc"))
    with pytest.raises(HarnessError, match="no parameter"):
        run_batch_probe(send, query_spec("/search?q=abc"), "missing", probes=["x"])
    assert calls == []
    with pytest.raises(HarnessError, match="string value"):
        run_batch_probe(send, query_spec("/search?q=abc"), "q", probes=[{"value": 1}])
    with pytest.raises(HarnessError, match="in has to be one of"):
        run_batch_probe(send, query_spec("/search?q=abc"), "q", place="body", probes=["x"])
