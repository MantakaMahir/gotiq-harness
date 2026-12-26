"""Phase 6.2 fixes: secret field names, password masking and session expiry."""

from __future__ import annotations

import json

import pytest

from gotiq import auth
from gotiq.errors import HarnessError
from gotiq.service import Harness


def _lab(tmp_path, base: str, identities: list[dict], *, budget: int = 60) -> Harness:
    h = Harness(tmp_path)
    h.init()
    h.set_field("scope.authorization", "Self-owned local lab")
    h.set_field("scope.allow", [base])
    h.set_field("scope.budget", {"max_requests": budget})
    h.set_field("scope.rules", ["Local lab only"])
    h.set_field("scope.identities", json.dumps(identities))
    h.approve("http-write", "Local lab login", approved_by="Owner")
    return h


def _user(name: str = "alice", env: str = "LAB_ALICE_PW", **changes) -> dict:
    return {
        "name": name,
        "login_url": "/login",
        "fields": [
            {"name": "username", "value": name},
            {"name": "password", "env": env},
        ],
        "success": {"status": 302, "location_contains": "/home"},
        **changes,
    }


# ---- secret login fields must come from the environment ----------------------

SECRET_NAMES = (
    "pass",
    "Pass",
    "pass1",
    "userPass",
    "user_pass",
    "userpass",
    "login-pw",
    "pw",
    "psw",
    "pwd2",
    "pin",
    "PIN",
    "user[pin]",
    "pincode",
    "loginpin",
    "passcode",
    "passphrase",
    "pass_word",
    "credential",
    "credentials",
    "api_key",
    "security_answer",
)
PLAIN_NAMES = (
    "username",
    "email",
    "company",
    "remember_me",
    "submit",
    "passport_number",
    "compass",
    "shipping",
    "spinner",
    "keyboard",
    "country_code",
)


@pytest.mark.parametrize("field_name", SECRET_NAMES)
def test_literal_values_for_secret_login_fields_are_refused(field_name):
    literal = _user(
        fields=[
            {"name": "username", "value": "alice"},
            {"name": field_name, "value": "PLAINTEXT-SECRET-VALUE"},
        ]
    )
    with pytest.raises(HarnessError, match="env") as caught:
        auth.validate_identities([literal])
    assert "PLAINTEXT-SECRET-VALUE" not in str(caught.value)
    backed = _user(
        fields=[
            {"name": "username", "value": "alice"},
            {"name": field_name, "env": "LAB_ALICE_PW"},
        ]
    )
    auth.validate_identities([backed])


@pytest.mark.parametrize("field_name", PLAIN_NAMES)
def test_ordinary_login_fields_still_take_a_literal_value(field_name):
    auth.validate_identities(
        [
            _user(
                fields=[
                    {"name": field_name, "value": "plain"},
                    {"name": "password", "env": "LAB_ALICE_PW"},
                ]
            )
        ]
    )


def test_refused_literal_secret_never_reaches_the_case_file(tmp_path):
    h = _lab(tmp_path, "http://127.0.0.1:9", [_user()])
    bad = _user(
        fields=[
            {"name": "username", "value": "alice"},
            {"name": "pin", "value": "PLAINTEXT-SECRET-VALUE"},
        ]
    )
    with pytest.raises(HarnessError):
        h.set_field("scope.identities", json.dumps([bad]))
    with pytest.raises(HarnessError):
        h.add_item("scope.identities", json.dumps({**bad, "name": "bob"}))
    stored = "".join(p.read_text(encoding="utf-8") for p in (tmp_path / ".gotiq").rglob("*.json"))
    assert "PLAINTEXT-SECRET-VALUE" not in stored


def test_old_case_with_a_literal_secret_is_not_used_for_login(tmp_path):
    h = _lab(tmp_path, "http://127.0.0.1:9", [_user()])
    case = h.case()
    case["scope"]["identities"][0]["fields"][1] = {"name": "pass", "value": "old-literal"}
    h.store.save_case(case)
    result = auth.login_user(h, "alice")
    assert result.ok is False and result.step == "password"
    assert "env" in result.detail and "old-literal" not in result.text()
    assert not h.store.evidence_path().is_file()
