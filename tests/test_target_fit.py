"""One approval covers one target. Every tool that takes a hypothesis id uses the same check."""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from kaiken import proof
from kaiken.ai_check import AI_CHECK_NAMES, run_ai_check
from kaiken.checkers import CHECKER_NAMES, run_checker
from kaiken.errors import HarnessError
from kaiken.gates import _request_fits_target, target_mismatch
from kaiken.service import Harness
from kaiken.tools import ToolOptions, _body_fields_probe, _http_batch, _http_request

BASE = "http://127.0.0.1:3000"


def _harness(tmp_path, allow, *, budget: int = 80) -> Harness:
    h = Harness(tmp_path)
    h.init(track="bounty", mode="pro")
    h.set_field("scope.authorization", "Self-owned local test lab")
    h.set_field("scope.allow", allow if isinstance(allow, list) else [allow])
    h.set_field("scope.budget", {"max_requests": budget})
    h.set_field("scope.rules", ["Local tests approved on the lab"])
    return h


def _approved(h: Harness, target: str, *, risk: str = "active") -> str:
    h.add_hypothesis(
        title=f"Lead on {target}",
        bug_class="injection",
        target=target,
        why="The value may reach a sink.",
        impact="Read other data.",
        test_plan="Send a payload and a control.",
        risk=risk,
    )
    hid = str(h.case()["hypotheses"][-1]["id"])
    h.approve(hid, "Lab approved this target", approved_by="Owner")
    return hid


# ---- the rule itself --------------------------------------------------------


@pytest.mark.parametrize(
    ("target", "method", "url"),
    [
        ("GET /item", "GET", f"{BASE}/item?id=1"),
        ("/item", "POST", f"{BASE}/item"),
        ("GET /item", "GET", f"{BASE}/item/"),
        ("GET /", "GET", f"{BASE}/?q=1"),
        (BASE, "GET", f"{BASE}/"),
        (f"GET /item on {BASE}", "GET", f"{BASE}/item"),
        (f"GET {BASE}/item?id=", "GET", f"{BASE}/item?id=2"),
        ("GET /orders/{id}", "GET", f"{BASE}/orders/2"),
        ("GET /orders/{id}", "GET", f"{BASE}/orders/2'%20OR%201=1"),
        ("GET /files/{name}.json", "GET", f"{BASE}/files/report.json"),
        ("GET /orders/{id}/delete", "GET", f"{BASE}/orders/2/delete"),
        ("/static/../secret.txt", "GET", f"{BASE}/static/%2e%2e/secret.txt"),
    ],
)
def test_requests_on_the_approved_target_fit(target, method, url):
    assert target_mismatch(target, method, url, default_origin=BASE) == ""


@pytest.mark.parametrize(
    ("target", "method", "url", "reason"),
    [
        ("GET /item", "GET", f"{BASE}/other", "path"),
        ("GET /item", "GET", f"{BASE}/item/2", "path"),
        ("GET /item", "GET", f"{BASE}/item/../other", "path"),
        ("GET /item", "GET", f"{BASE}/item/..%2fother", "path"),
        ("GET /item", "GET", f"{BASE}/items", "path"),
        ("GET /", "GET", f"{BASE}/other", "path"),
        (BASE, "GET", f"{BASE}/other", "path"),
        ("GET /orders/{id}", "GET", f"{BASE}/orders/2/notes", "path"),
        ("GET /orders/{id}", "GET", f"{BASE}/orders", "path"),
        ("GET /users/{id}", "GET", f"{BASE}/users/delete", "state-changing"),
        ("GET /item", "POST", f"{BASE}/item", "GET"),
        ("GET /item", "GET", "http://127.0.0.1:3001/item", "127.0.0.1:3000"),
        ("GET /item", "GET", "https://127.0.0.1:3000/item", "http://127.0.0.1:3000"),
        (f"GET /item on {BASE}", "GET", "http://127.0.0.1:3001/item", "127.0.0.1:3000"),
        ("src/app.py", "GET", f"{BASE}/app.py", "web route"),
        ("", "GET", f"{BASE}/", "web route"),
    ],
)
def test_requests_off_the_approved_target_do_not_fit(target, method, url, reason):
    assert reason in target_mismatch(target, method, url, default_origin=BASE)


def test_query_named_by_the_target_binds_checks_that_name_their_parameter():
    def fits(target: str, url: str, param: str | None) -> str:
        return target_mismatch(target, "GET", BASE + url, default_origin=BASE, param=param)

    assert fits("GET /search?q=", "/search?q=1&sort=a", "q") == ""
    assert "'sort'" in fits("GET /search?q=", "/search?q=1&sort=a", "sort")
    # A front controller names its route in the query.
    assert fits("GET /index.php?page=news&id=1", "/index.php?page=news&id=1", "id") == ""
    assert "page" in fits("GET /index.php?page=news&id=1", "/index.php?page=admin&id=1", "id")
    # A target without a query, or a placeholder value, leaves the query open.
    assert fits("GET /search", "/search?sort=a", "sort") == ""
    assert fits("GET /item?id={id}", "/item?id=7", "") == ""
    # The plain HTTP tool cannot know which value is the payload, so it skips this rule.
    assert fits("GET /search?q=test", "/search?q=other", None) == ""


def test_finding_target_root_is_only_the_root_page():
    for target in ("GET /", "/", BASE):
        assert _request_fits_target(target, {"method": "GET", "url": f"{BASE}/?q=1"})
        assert not _request_fits_target(target, {"method": "GET", "url": f"{BASE}/admin"})


# ---- checkers and AI probes send nothing on a mismatch ----------------------


def _refused(run) -> str:
    with pytest.raises(HarnessError) as exc:
        run()
    return str(exc.value)


def _assert_says_what_next(text: str, hid: str, place: str) -> None:
    assert "does not fit" in text and hid in text
    assert "not sent" in text
    assert f'add a hypothesis with target "{place}"' in text
    assert "ask the user to approve it in their own terminal" in text


@pytest.mark.parametrize("name", CHECKER_NAMES)
@pytest.mark.parametrize("path", ["/api/echo", "/api/orders/2", "/api/orders/../echo", "/"])
def test_no_checker_leaves_the_approved_target(tmp_path, http_server, name, path):
    h = _harness(tmp_path, http_server.url)
    hid = _approved(h, "GET /api/orders")
    text = _refused(
        lambda: run_checker(
            h,
            ToolOptions(),
            checker=name,
            url=f"{http_server.url}{path}?id=1",
            param="id",
            hypothesis_id=hid,
        )
    )
    _assert_says_what_next(text, hid, f"GET {path} on {http_server.url}")
    assert http_server.records == []
    assert h.case()["usage"]["http_requests"] == 0
    assert not h.case().get("engine_proofs") and not h.case()["evidence"]


def test_checker_wrong_method_other_origin_and_other_parameter_are_refused(tmp_path, http_server):
    other = "http://127.0.0.1:1"
    h = _harness(tmp_path, [http_server.url, other])
    h.approve("http-write", "Lab writes approved", approved_by="Owner")
    hid = _approved(h, "GET /api/orders?id=")
    calls = (
        {"url": f"{http_server.url}/api/orders?id=1", "param": "id", "method": "POST"},
        {"url": f"{other}/api/orders?id=1", "param": "id"},
        {"url": f"{http_server.url}/api/orders?id=1&sort=a", "param": "sort"},
    )
    for call in calls:
        text = _refused(
            lambda call=call: run_checker(
                h, ToolOptions(), checker="sqli", hypothesis_id=hid, **call
            )
        )
        assert "does not fit" in text
    assert http_server.records == []


def test_wide_grant_does_not_link_a_checker_to_the_wrong_hypothesis(tmp_path, http_server):
    h = _harness(tmp_path, http_server.url)
    h.approve("active-tests", "Lab active tests approved", approved_by="Owner")
    hid = _approved(h, "GET /api/orders")
    args = {
        "checker": "open_redirect",
        "url": f"{http_server.url}/api/echo?next=/",
        "param": "next",
    }
    text = _refused(lambda: run_checker(h, ToolOptions(), hypothesis_id=hid, **args))
    assert "leave out hypothesis_id" in text
    assert http_server.records == []
    # The same check without the id is covered by the recorded grant.
    assert json.loads(run_checker(h, ToolOptions(), **args))["verdict"] == "not_confirmed"
    assert http_server.records


def test_checker_stops_when_the_approval_is_voided_during_the_run(tmp_path, http_server):
    h = _harness(tmp_path, http_server.url)
    hid = _approved(h, "GET /api/orders")

    class _VoidAfterTwo:
        sent = 0

        def wait(self, *args, **kwargs):
            self.sent += 1
            if self.sent == 2:
                h.record_finding(hypothesis_id=hid, target="GET /api/echo")

    text = _refused(
        lambda: run_checker(
            h,
            ToolOptions(pacer=_VoidAfterTwo()),
            checker="open_redirect",
            url=f"{http_server.url}/api/orders?next=/home",
            param="next",
            hypothesis_id=hid,
        )
    )
    assert "needs recorded approval" in text
    assert len(http_server.records) == 2


def test_path_only_url_with_a_nested_address_keeps_its_own_origin(tmp_path, http_server):
    h = _harness(tmp_path, http_server.url)
    hid = _approved(h, "GET /api/orders")
    result = json.loads(
        run_checker(
            h,
            ToolOptions(),
            checker="open_redirect",
            url="/api/orders?next=http://app.test/home",
            param="next",
            hypothesis_id=hid,
        )
    )
    assert result["verdict"] == "not_confirmed"
    assert len(http_server.records) == 6


@pytest.mark.parametrize("probe", AI_CHECK_NAMES)
def test_no_ai_probe_leaves_the_approved_target(tmp_path, http_server, probe):
    h = _harness(tmp_path, http_server.url)
    h.approve("http-write", "Lab writes approved", approved_by="Owner")
    hid = _approved(h, "POST /api/one")
    text = _refused(
        lambda: run_ai_check(
            h,
            ToolOptions(),
            probe=probe,
            url=f"{http_server.url}/api/other",
            hypothesis_id=hid,
        )
    )
    _assert_says_what_next(text, hid, f"POST /api/other on {http_server.url}")
    assert http_server.records == []
    assert h.case()["usage"]["http_requests"] == 0
    get_only = _approved(h, "GET /api/one")
    text = _refused(
        lambda: run_ai_check(h, ToolOptions(), probe=probe, url="/api/one", hypothesis_id=get_only)
    )
    assert "does not fit" in text and "names GET" in text
    assert http_server.records == []


# ---- the other tools that take a hypothesis id ------------------------------


def test_http_test_input_stays_on_the_approved_target(tmp_path, http_server):
    h = _harness(tmp_path, http_server.url)
    hid = _approved(h, "GET /api/orders")
    root = _approved(h, "GET /")
    for wrong in ("/api/echo?x=1'--", "/api/orders/2'--"):
        for used in (hid, root):
            assert "does not fit" in _refused(
                lambda wrong=wrong, used=used: _http_request(h, url=wrong, hypothesis_id=used)
            )
    # A path override header names the route the app really serves.
    assert "does not fit" in _refused(
        lambda: _http_request(
            h,
            url="/api/orders?id=1'--",
            headers={"X-Original-URL": "/api/echo"},
            hypothesis_id=hid,
        )
    )
    assert http_server.records == []
    assert _http_request(h, url="/api/orders?id=1'--", hypothesis_id=hid).startswith("HTTP 200")
    # Ordinary requests need no approval, so an id on them blocks nothing.
    assert _http_request(h, url="/api/echo", hypothesis_id=hid).startswith("HTTP 200")


def test_batch_items_stay_on_the_approved_target(tmp_path, http_server):
    h = _harness(tmp_path, http_server.url)
    h.approve("active-tests", "Lab active tests approved", approved_by="Owner")
    hid = _approved(h, "GET /api/orders")
    out = _http_batch(
        h,
        requests=[
            {"url": "/api/echo?id=1'--", "hypothesis_id": hid},
            {"url": "/api/orders?id=1'--", "hypothesis_id": hid},
        ],
    )
    assert "does not fit" in out
    assert [record["path"].split("?")[0] for record in http_server.records] == ["/api/orders"]


def test_body_field_probe_stays_on_the_approved_target(tmp_path, http_server):
    h = _harness(tmp_path, http_server.url)
    h.approve("http-write", "Lab writes approved", approved_by="Owner")
    _http_request(h, method="POST", url="/api/orders", body='{"name": "a"}')
    before = len(http_server.records)
    wrong = _approved(h, "POST /api/echo", risk="write")
    text = _refused(lambda: _body_fields_probe(h, request_id="REQ-1", hypothesis_id=wrong))
    _assert_says_what_next(text, wrong, f"POST /api/orders on {http_server.url}")
    assert len(http_server.records) == before
    right = _approved(h, "POST /api/orders", risk="write")
    out = _body_fields_probe(h, request_id="REQ-1", hypothesis_id=right, limit=2)
    assert "Sent 2 of 2 probe(s)" in out


def _attack_evidence(h, hypothesis_id, request_id):
    h.add_evidence(
        kind="request",
        summary="attack request",
        hypothesis_id=hypothesis_id,
        request_id=request_id,
        role="attack",
        redacted=True,
    )


def test_recorded_retest_stays_on_the_finding_route(tmp_path, http_server):
    h = _harness(tmp_path, http_server.url)
    hid = _approved(h, "GET /api/orders")
    _http_request(h, url="/api/orders?id=2")
    _http_request(h, url="/api/echo?id=2")
    for number in (1, 2):
        _attack_evidence(h, hid, f"REQ-{number}")
    before = len(http_server.records)
    normal = {"method": "GET", "url": "/api/orders?id=1"}
    good = [{"url": "/api/orders?id=3"}, {"url": "/api/orders?id=4"}]
    stray = [{"url": "/api/orders?id=3"}, {"url": "/api/echo?id=4"}]
    for request_id, variants in (("REQ-2", good), ("REQ-1", stray)):
        text = _refused(
            lambda request_id=request_id, variants=variants: proof.run_recorded_retest(
                h, request_id=request_id, variants=variants, normal=normal, hypothesis_id=hid
            )
        )
        assert "does not fit" in text or "not the feature the proof was about" in text
    assert len(http_server.records) == before
    result = proof.run_recorded_retest(
        h, request_id="REQ-1", variants=good, normal=normal, hypothesis_id=hid
    )
    assert result["outcome"] == "reproduced"


def test_recorded_retest_may_change_the_object_id_of_the_finding(tmp_path, http_server):
    h = _harness(tmp_path, http_server.url)
    hid = _approved(h, "GET /api/items/2")
    _http_request(h, url="/api/items/2")
    _attack_evidence(h, hid, "REQ-1")
    result = proof.run_recorded_retest(
        h,
        request_id="REQ-1",
        variants=None,
        normal={"method": "GET", "url": "/api/items/1"},
        hypothesis_id=hid,
    )
    assert result["run"]["variants"][1]["route"].endswith("/api/items/3")


def test_proof_script_on_another_route_never_proves_the_linked_hypothesis(tmp_path, http_server):
    h = _harness(tmp_path, http_server.url)
    hid = _approved(h, "GET /api/orders")

    class _Sandbox:
        traffic_recorder = None

        def run_python(self, script, *, timeout, env):
            attack = env["KAIKEN_MODE"] == "attack"
            _http_request(h, url=f"{script}?id={2 if attack else 1}")
            return SimpleNamespace(
                output=env["KAIKEN_MARKER"] if attack else "", exit_code=0, timed_out=False
            )

    stray = proof.run_proof_script(h, script="/api/echo", hypothesis_id=hid, sandbox=_Sandbox())
    assert stray["outcome"] == "unclear"
    assert "did not reach the finding's target" in stray["reason"]
    assert stray["evidence_ids"] == []
    fits = proof.run_proof_script(h, script="/api/orders", hypothesis_id=hid, sandbox=_Sandbox())
    assert fits["outcome"] == "confirmed" and len(fits["evidence_ids"]) == 2
