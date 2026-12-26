"""Phase 1 safety hardening: shell network, scope, secrets, browser and callbacks."""

from __future__ import annotations

import http.client
import urllib.parse
from pathlib import Path

import pytest

import kaiken.doctor as doctor
from kaiken.errors import HarnessError
from kaiken.oob import OutOfBandListener
from kaiken.secretscan import find_secret_patterns, mask_secret_matches
from kaiken.service import Harness
from kaiken.tools import _is_sensitive, _read_file, _search_files


def _case(tmp_path, allow, deny=None, budget=None, rules=None):
    h = Harness(tmp_path)
    h.init(track="bounty", mode="pro")
    h.set_field("scope.authorization", "Self-owned local test range")
    h.set_field("scope.allow", list(allow))
    if deny is not None:
        h.set_field("scope.deny", list(deny))
    h.set_field("scope.budget", budget or {"max_requests": 50})
    if rules is not None:
        h.set_field("scope.rules", list(rules))
    else:
        h.set_field("scope.rules", ["read only"])
    return h


# ---- 1.12 install hints name the GitHub repository, not PyPI ----------------


def test_browser_and_doctor_hints_use_github_install():
    from kaiken.browser import BROWSER_INSTALL_HINT

    assert "github.com/GotiqLab/kaiken" in BROWSER_INSTALL_HINT
    assert "pip install kaiken" not in BROWSER_INSTALL_HINT
    assert "pip install 'kaiken" not in BROWSER_INSTALL_HINT
    seen = {}

    def no_playwright(name):
        seen["name"] = name
        return None

    old = doctor.find_spec
    doctor.find_spec = no_playwright
    try:
        result = doctor._check_browser()
    finally:
        doctor.find_spec = old
    assert "github.com/GotiqLab/kaiken" in result.fix
    assert "pip install" not in result.fix


# ---- 1.11 secret patterns, file names, masking and evidence ----------------

R = "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5bC7dE9fG1hJ3k"

SECRET_SAMPLES = [
    "sk-ant-api03-" + R + "-" + R,
    "sk-proj-" + R,
    "sk-" + R,
    "sk-or-v1-" + R,
    "github_pat_11ABCDEFG0" + R,
    "ghp_" + R[:36],
    "glpat-" + R[:20],
    "AIza" + R[:35],
    "ASIA" + "Q3EGABCDEFGHIJKL",
    "AKIA" + "Q3EGABCDEFGHIJKL",
    "aws_secret_access_key = " + R[:40],
    "npm_" + R[:36],
    "hf_" + R[:34],
    "rk_live_" + R[:24],
    "sk_live_" + R[:24],
    "xapp-1-" + R,
    "xoxb-123456789012-" + R[:20],
    "SG." + R[:22] + "." + R[:43],
    "postgres://admin:S3cretPw@db.internal/app",
    "Authorization: Bearer " + R,
    "password=hunter2SuperSecret",
    "-----BEGIN PGP PRIVATE KEY BLOCK-----",
    "-----BEGIN OPENSSH PRIVATE KEY-----",
    "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
    "Set-Cookie: session=" + R,
]


@pytest.mark.parametrize("sample", SECRET_SAMPLES)
def test_current_secret_formats_are_caught(sample):
    assert find_secret_patterns(sample), sample


def test_database_url_masking_is_linear_on_hostile_input():
    """The database_url pattern must not blow up (ReDoS) on a large adversarial string."""
    import time

    # ~50 KB of scheme characters broken up by '-' (many word boundaries, no "://").
    # The old quadratic pattern took about 5 seconds on this; the bounded one is fast.
    hostile = "a-" * 25_000
    start = time.perf_counter()
    masked, names = mask_secret_matches(hostile)
    elapsed = time.perf_counter() - start

    assert elapsed < 0.5, f"masking took {elapsed:.3f}s, expected well under a second"
    assert "database_url" not in names  # nothing real to mask here
    assert masked == hostile


def test_database_url_masking_still_masks_real_urls():
    """Linearising the pattern must not narrow what it detects."""
    for url in (
        "postgres://admin:S3cretPw@db.internal/app",
        "postgresql://u:p@host/db",
        "mysql://root:secret@127.0.0.1:3306/app",
        "mongodb://admin:pw@db.example.com:27017",
        "mongodb+srv://user:p%40ss@cluster0.abcd.mongodb.net/test",
        "amqp://guest:guest@rabbit:5672",
        "AMQP://Guest:Guest@Rabbit",  # scheme is matched case-insensitively
    ):
        masked, names = mask_secret_matches(url)
        assert "database_url" in names, url
        assert "[redacted:database_url]" in masked, url


@pytest.mark.parametrize(
    "name",
    [
        ".env",
        ".ENV",
        ".env.local",
        "prod.env",
        "_netrc",
        "config.env.bak",
        ".env~",
        ".env.bak",
        "env.production",
        "wp-config.php",
        "database.yml",
        "secrets/prod.txt",
        "id_rsa.bak",
        "my_id_rsa",
        "kubeconfig",
        "token.txt",
        "apikey.txt",
        ".vault-token",
        "gcp-key.json",
        ".aws/config",
        "auth.json",
        "terraform.tfstate.backup",
    ],
)
def test_sensitive_file_names_are_blocked(name):
    assert _is_sensitive(Path(name)) is True


def test_safe_env_example_stays_readable():
    assert _is_sensitive(Path(".env.example")) is False


def test_read_file_masks_secret_matches_instead_of_refusing(tmp_path):
    key = "sk-ant-api03-" + R
    (tmp_path / "settings.py").write_text(
        f"KEY = '{key}'\nDB = 'postgres://admin:S3cretPw@db.internal/app'\n", encoding="utf-8"
    )
    out = _read_file(tmp_path, "settings.py")
    assert key not in out
    assert "S3cretPw" not in out
    assert "settings.py (lines 1-2 of 2)" in out
    assert "redacted" in out


def test_search_files_masks_secret_text(tmp_path):
    key = "sk-ant-api03-" + R
    (tmp_path / "app.py").write_text(f"key = '{key}'\nneedle = 1\n", encoding="utf-8")
    out = _search_files(tmp_path, "needle")
    assert "app.py:2" in out
    assert key not in out


def test_add_evidence_refuses_secrets_when_added(tmp_path):
    h = _case(tmp_path, ["http://127.0.0.1:9"])
    h.add_hypothesis(
        title="t",
        bug_class="b",
        target="/",
        why="w",
        impact="i",
        test_plan="p",
        risk="read_only",
    )
    with pytest.raises(HarnessError, match="secret"):
        h.add_evidence(
            kind="response",
            summary="body had sk-ant-api03-" + R,
            hypothesis_id="H-1",
        )
    with pytest.raises(HarnessError, match="secret"):
        h.add_evidence(
            kind="request",
            summary="normal",
            reference="Authorization: Bearer " + R,
            hypothesis_id="H-1",
        )
    assert h.case()["evidence"] == []


# ---- 1.15 callback listener network bind and token room -------------------


@pytest.mark.parametrize("host", ["0.0.0.0", "::", "192.168.1.20"])
def test_non_loopback_callback_bind_needs_network_flag(host):
    with pytest.raises(HarnessError, match=r"allow_network|command-line"):
        OutOfBandListener(bind_host=host, public_url="http://example.test:{port}")
    allowed = OutOfBandListener(
        bind_host=host, public_url="http://example.test:{port}", allow_network=True
    )
    assert allowed.bind_host == host
    assert not allowed.running


def test_token_callback_survives_junk_flood():
    with OutOfBandListener(max_callbacks=10) as listener:
        issued = listener.new_url("ssrf")
        token = issued.rsplit("/", 1)[-1]
        for i in range(25):
            conn = http.client.HTTPConnection("127.0.0.1", listener.port, timeout=5)
            conn.request("GET", f"/junk{i}")
            conn.getresponse().read()
            conn.close()
        conn = http.client.HTTPConnection("127.0.0.1", listener.port, timeout=5)
        conn.request("GET", urllib.parse.urlsplit(issued).path)
        conn.getresponse().read()
        conn.close()
        records = listener.poll(token=token)
        assert len(records) == 1
        assert records[0]["token"] == token
