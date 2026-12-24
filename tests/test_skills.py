"""Built-in security skill packs: listing, loading and validation."""

from __future__ import annotations

import pytest

from gotiq.errors import HarnessError
from gotiq.skills import list_skills, skill_index, skill_text

EXPECTED = {
    "access-control-idor",
    "api-security",
    "api-surface-testing",
    "authentication-jwt",
    "business-logic-race",
    "cache-host-header-redirect",
    "cloud-and-secrets",
    "command-injection-rce",
    "counterevidence-and-severity",
    "csrf",
    "expert-methodology",
    "file-upload-path-traversal",
    "frameworks-and-source-review",
    "graphql-and-websockets",
    "http-request-smuggling",
    "information-disclosure",
    "llm-and-ai-apps",
    "mass-assignment",
    "nosql-injection",
    "oauth-sso-saml",
    "prototype-pollution",
    "recon-and-attack-surface",
    "session-mfa-ato",
    "sql-injection",
    "ssti-and-deserialization",
    "ssrf",
    "subdomain-takeover",
    "xss",
    "xxe",
}


def test_builtin_skill_packs_load():
    items = list_skills()
    names = [item.name for item in items]
    assert names == sorted(names)
    assert set(names) == EXPECTED
    for item in items:
        assert item.description and item.description != "No description."
        text = skill_text(item.name)
        assert text.startswith(f"---\nname: {item.name}")
        assert "\u2014" not in text
        assert "## " in text
    index = skill_index()
    assert "load_skill" in index
    assert "sql-injection:" in index
    assert "access-control-idor:" in index


def test_skill_text_rejects_bad_names_and_unknown():
    for bad in ("../x", "SQL Injection", "a/b", "", "UPPER", "x" * 80):
        with pytest.raises(HarnessError, match="lowercase letters"):
            skill_text(bad)
    with pytest.raises(HarnessError, match="no skill named 'missing-pack'"):
        skill_text("missing-pack")
    with pytest.raises(HarnessError, match="Available:"):
        skill_text("missing-pack")
