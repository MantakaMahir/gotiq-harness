"""Built-in security skill packs: listing, loading and validation."""

from __future__ import annotations

from pathlib import Path

import pytest

from kaiken.errors import HarnessError
from kaiken.skills import list_skills, skill_index, skill_text

EXPECTED = {
    "access-control-idor",
    "ai-agent-security",
    "api-security",
    "api-surface-testing",
    "argument-and-parser-edge-cases",
    "authentication-jwt",
    "browser-security",
    "business-logic-race",
    "cache-host-header-redirect",
    "clickjacking",
    "cloud-and-secrets",
    "cloud-providers",
    "command-injection-rce",
    "cors",
    "counterevidence-and-severity",
    "csrf",
    "desktop-apps",
    "expert-methodology",
    "exploit-chaining",
    "file-upload-path-traversal",
    "fix-verification",
    "framework-deep-dives",
    "graphql-and-websockets",
    "grpc",
    "header-injection",
    "http-request-smuggling",
    "identity-platforms",
    "information-disclosure",
    "kubernetes-and-containers",
    "ldap-and-xpath",
    "llm-and-ai-apps",
    "mass-assignment",
    "mcp-servers",
    "nosql-injection",
    "oauth-sso-saml",
    "observability-stacks",
    "passkeys",
    "php-and-aspnet",
    "planner-executor-discipline",
    "prototype-pollution",
    "query-language-injection",
    "recon-and-attack-surface",
    "recon-tooling",
    "resource-exhaustion",
    "saml",
    "scan-strategies",
    "session-mfa-ato",
    "source-audit-playbook",
    "sql-injection",
    "ssti-and-deserialization",
    "ssrf",
    "subdomain-takeover",
    "supply-chain-and-ci",
    "tooling-code-and-browser",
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


def test_skill_coverage_map_lists_every_pack():
    coverage = Path(__file__).resolve().parents[1] / "docs" / "SKILL_COVERAGE.md"
    text = coverage.read_text(encoding="utf-8")
    for name in EXPECTED:
        assert f"`{name}`" in text, f"{name} missing from SKILL_COVERAGE.md"
    assert "Strix" in text and "Shannon" in text and "PentestGPT" in text
    assert "THIRD_PARTY_NOTICES.md" in text
