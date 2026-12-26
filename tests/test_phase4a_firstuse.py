"""Phase 4A first use: Docker contexts, setup hints, next examples, shared .mcp.json."""

from __future__ import annotations

import asyncio
import json
import shlex
import sys
from pathlib import Path

import pytest

from kaiken import doctor, setup
from kaiken.cli import build_parser, main
from kaiken.errors import HarnessError
from kaiken.gates import CHECKERS
from kaiken.install import HOST_NAMES, HOSTS, configured_hosts, host_configured, install_host
from kaiken.service import Harness
from kaiken.setup import kaiken_command, setup_project

# --- doctor: Docker contexts -------------------------------------------------


def _docker_env(tmp_path: Path, monkeypatch, *, context=None, metas=()) -> Path:
    monkeypatch.delenv("DOCKER_HOST", raising=False)
    monkeypatch.delenv("DOCKER_CONTEXT", raising=False)
    config_dir = tmp_path / "docker-config"
    config_dir.mkdir()
    monkeypatch.setenv("DOCKER_CONFIG", str(config_dir))
    if context is not None:
        (config_dir / "config.json").write_text(
            json.dumps({"currentContext": context}), encoding="utf-8"
        )
    for index, meta in enumerate(metas):
        folder = config_dir / "contexts" / "meta" / f"context-{index}"
        folder.mkdir(parents=True)
        if isinstance(meta, str):
            (folder / "meta.json").write_text(meta, encoding="utf-8")
        else:
            (folder / "meta.json").write_text(json.dumps(meta), encoding="utf-8")
    return config_dir


def _meta(name: str, host: str) -> dict:
    return {"Name": name, "Endpoints": {"docker": {"Host": host, "SkipTLSVerify": False}}}


def _probe_result(monkeypatch) -> dict[str, int]:
    calls = {"docker": 0, "image": 0}

    def docker_available():
        calls["docker"] += 1
        return True, "Docker 27.0"

    def image_exists(image):
        calls["image"] += 1
        return True

    monkeypatch.setattr(doctor, "docker_available", docker_available)
    monkeypatch.setattr(doctor, "image_exists", image_exists)
    return calls


@pytest.mark.parametrize(
    ("context", "metas"),
    [
        (None, []),
        ("default", []),
        ("desktop-linux", []),
        (
            "desktop-linux",
            [_meta("desktop-linux", "npipe:////./pipe/dockerDesktopLinuxEngine")],
        ),
        ("desktop-linux", [_meta("desktop-linux", "unix:///var/run/docker.sock")]),
        ("desktop-windows", []),
        ("local-unix", [_meta("local-unix", "unix:///tmp/docker.sock")]),
        ("local-pipe", [_meta("local-pipe", "npipe:////./pipe/myengine")]),
        ("local-fd", [_meta("local-fd", "fd://3")]),
    ],
)
def test_doctor_checks_docker_for_local_contexts(tmp_path, monkeypatch, context, metas):
    _docker_env(tmp_path, monkeypatch, context=context, metas=metas)
    calls = _probe_result(monkeypatch)

    result = doctor._check_docker()

    assert result.status == doctor.PASS
    assert calls == {"docker": 1, "image": 1}


@pytest.mark.parametrize(
    ("context", "metas"),
    [
        ("remote-tcp", [_meta("remote-tcp", "tcp://192.0.2.10:2375")]),
        ("remote-ssh", [_meta("remote-ssh", "ssh://user@example.test")]),
        ("remote-https", [_meta("remote-https", "https://example.test:2376")]),
        ("remote-http", [_meta("remote-http", "http://example.test:2375")]),
        ("mystery", []),
        ("bad-meta", ["{not valid json"]),
        ("other-name", [_meta("different", "unix:///var/run/docker.sock")]),
        ("no-host", [{"Name": "no-host", "Endpoints": {}}]),
    ],
)
def test_doctor_skips_docker_for_remote_or_unknown_contexts(tmp_path, monkeypatch, context, metas):
    _docker_env(tmp_path, monkeypatch, context=context, metas=metas)

    def boom(*args, **kwargs):
        raise AssertionError("docker must not be probed for a remote or unknown context")

    monkeypatch.setattr(doctor, "docker_available", boom)
    monkeypatch.setattr(doctor, "image_exists", boom)

    result = doctor._check_docker()

    assert result.status == doctor.WARN
    assert "offline" in result.detail


def test_doctor_skips_docker_probe_when_docker_context_env_is_set(tmp_path, monkeypatch):
    _docker_env(tmp_path, monkeypatch, context="desktop-linux")

    def boom(*args, **kwargs):
        raise AssertionError("docker must not be probed when DOCKER_CONTEXT is set")

    monkeypatch.setenv("DOCKER_CONTEXT", "local-unix")
    monkeypatch.setattr(doctor, "docker_available", boom)
    monkeypatch.setattr(doctor, "image_exists", boom)

    assert doctor._check_docker().status == doctor.WARN


def test_doctor_skips_docker_probe_when_docker_host_env_is_set_for_local_context(
    tmp_path, monkeypatch
):
    _docker_env(
        tmp_path,
        monkeypatch,
        context="desktop-linux",
        metas=[_meta("desktop-linux", "npipe:////./pipe/dockerDesktopLinuxEngine")],
    )

    def boom(*args, **kwargs):
        raise AssertionError("docker must not be probed when DOCKER_HOST is set")

    monkeypatch.setenv("DOCKER_HOST", "tcp://192.0.2.10:2375")
    monkeypatch.setattr(doctor, "docker_available", boom)
    monkeypatch.setattr(doctor, "image_exists", boom)

    assert doctor._check_docker().status == doctor.WARN


# --- setup: concrete host hints and command form -----------------------------


def test_setup_without_host_markers_lists_concrete_hosts_and_usable_command(tmp_path, monkeypatch):
    monkeypatch.setattr(setup, "kaiken_command", lambda: "uv run kaiken")
    monkeypatch.setattr(setup, "detect_host_commands", lambda: [])

    result = setup_project(tmp_path, host="auto")

    assert result.created_case is True
    assert result.hosts == []
    joined = "\n".join([*result.actions, *result.next_steps])
    assert "<" not in joined
    assert "uv run kaiken install all" in joined
    assert "uv run kaiken doctor" in joined
    assert "uv run kaiken scan" in joined
    no_host = next(line for line in result.actions if "No coding-agent host" in line)
    for host in HOSTS:
        assert host in no_host
    assert "uv run kaiken install claude" in no_host
    assert "uv run kaiken" in result.next_steps[0]
    leftovers = joined.replace("uv run kaiken", "")
    assert "`kaiken " not in leftovers


def test_setup_suggests_installed_agent_commands(tmp_path, monkeypatch):
    monkeypatch.setattr(setup, "kaiken_command", lambda: "kaiken")
    monkeypatch.setattr(setup, "detect_host_commands", lambda: ["codex", "opencode"])

    result = setup_project(tmp_path, host="auto")

    joined = "\n".join([*result.actions, *result.next_steps])
    assert "kaiken install codex" in joined
    assert "codex" in result.next_steps[0]
    assert "opencode" in joined
    assert "<" not in joined


def test_kaiken_command_prefers_uv_run_under_uv(monkeypatch):
    monkeypatch.setenv("UV", "1")
    monkeypatch.setattr(setup.shutil, "which", lambda name: f"/bin/{name}")
    assert setup.kaiken_command() == "uv run kaiken"


def test_kaiken_command_uses_path_binary_outside_uv(monkeypatch):
    monkeypatch.delenv("UV", raising=False)
    monkeypatch.delenv("UV_RUN_RECURSION_DEPTH", raising=False)
    monkeypatch.delenv("VIRTUAL_ENV", raising=False)
    monkeypatch.setattr(
        setup.shutil,
        "which",
        lambda name: "/usr/local/bin/kaiken" if name == "kaiken" else None,
    )
    assert setup.kaiken_command() == "kaiken"


def test_kaiken_command_falls_back_to_uv_or_module(monkeypatch):
    monkeypatch.delenv("UV", raising=False)
    monkeypatch.delenv("UV_RUN_RECURSION_DEPTH", raising=False)
    monkeypatch.delenv("VIRTUAL_ENV", raising=False)
    monkeypatch.setattr(
        setup.shutil,
        "which",
        lambda name: "/usr/local/bin/uv" if name == "uv" else None,
    )
    assert setup.kaiken_command() == "uv run kaiken"

    monkeypatch.setattr(setup.shutil, "which", lambda name: None)
    fallback = setup.kaiken_command()
    assert fallback.endswith("-m kaiken")
    assert "kaiken" in fallback


# --- next: example commands per blocker and set --help -----------------------


def _try_lines(text: str) -> list[str]:
    lines = []
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("Try: "):
            lines.append(stripped[len("Try: ") :])
    return lines


def test_next_prints_example_command_for_each_scope_blocker(tmp_path):
    h = Harness(tmp_path)
    h.init()

    text = h.next_text()

    tries = _try_lines(text)
    assert len(tries) == 4
    prefix = kaiken_command()
    parser = build_parser()
    for cmd in tries:
        tokens = shlex.split(cmd)
        assert cmd.startswith(prefix + " ")
        parsed = parser.parse_args(tokens[len(shlex.split(prefix)) :])
        assert parsed.path == str(tmp_path)
    assert any('set scope.authorization "YOUR AUTHORIZATION NOTE"' in cmd for cmd in tries)
    assert any('add scope.allow "http://127.0.0.1:3000"' in cmd for cmd in tries)
    assert any("set scope.budget.max_requests 40" in cmd for cmd in tries)
    assert any(" add scope.rules " in cmd for cmd in tries)
    lines = text.splitlines()
    for blocker in h.gate().blockers:
        index = next(i for i, line in enumerate(lines) if blocker.message in line)
        assert lines[index + 1].strip().startswith("Try: ")


def test_next_prints_example_commands_for_map_and_pick_stages(tmp_path):
    h = Harness(tmp_path)
    h.init()
    for field, value in (
        ("scope.authorization", "Self-owned local test range"),
        ("scope.allow", json.dumps(["http://127.0.0.1:3000"])),
        ("scope.budget", json.dumps({"max_requests": 40})),
        ("scope.rules", json.dumps(["Read-only tests"])),
    ):
        h.set_field(field, value)
    h.advance()

    map_tries = _try_lines(h.next_text())
    assert len(map_tries) == 3
    assert any(" add map.assets " in cmd for cmd in map_tries)
    assert any(" add map.entrypoints " in cmd for cmd in map_tries)
    assert any(" add map.trust_boundaries " in cmd for cmd in map_tries)
    assert all(str(tmp_path) in cmd for cmd in map_tries)

    for field, value in (
        ("map.assets", json.dumps(["http://127.0.0.1:3000"])),
        ("map.entrypoints", json.dumps(["GET /api/orders/{id}"])),
        ("map.trust_boundaries", json.dumps(["client -> API"])),
        ("map.summary", "Local orders API."),
    ):
        h.set_field(field, value)
    h.advance()

    pick_tries = _try_lines(h.next_text())
    assert pick_tries
    assert any(" hypothesis add --title " in cmd for cmd in pick_tries)
    assert all(str(tmp_path) in cmd for cmd in pick_tries)


def test_every_gate_check_has_a_parseable_example_command():
    from kaiken.coach import example_command

    parser = build_parser()
    prefix = shlex.split(kaiken_command())
    for check_id in CHECKERS:
        command = example_command(check_id, path=str(Path.cwd()))
        assert command, check_id
        tokens = shlex.split(command)
        assert tokens[: len(prefix)] == prefix, check_id
        assert "\n" not in command, check_id
        parsed = parser.parse_args(tokens[len(prefix) :])
        assert parsed.command, check_id
        assert parsed.path == str(Path.cwd()), check_id
    assert example_command("not.a.check") == ""


def test_next_examples_are_static_placeholders_and_read_only(tmp_path):
    h = Harness(tmp_path)
    h.init(name="Case title marker")
    case_file = next((tmp_path / ".kaiken" / "cases").glob("*.json"))
    before = case_file.read_bytes()

    text = h.next_text()

    assert case_file.read_bytes() == before
    for command in _try_lines(text):
        assert "Case title marker" not in command
    assert any("YOUR AUTHORIZATION NOTE" in command for command in _try_lines(text))
    assert "http://127.0.0.1:3000" in _try_lines(text)[1]


def test_set_help_lists_editable_fields_and_value_forms(capsys):
    with pytest.raises(SystemExit) as exc:
        main(["set", "--help"])

    assert exc.value.code == 0
    out = capsys.readouterr().out
    for field in (
        "title",
        "scope.authorization",
        "scope.allow",
        "scope.deny",
        "scope.rules",
        "scope.budget.max_requests",
        "scope.budget.max_minutes",
        "scope.budget.max_usd",
        "map.summary",
        "map.assets",
        "map.entrypoints",
        "map.trust_boundaries",
        "report.title",
        "report.steps",
        "report.private",
        "fix.proposal",
        "retest.security_property",
        "retro.learned",
        "evidence.<id>.redacted",
    ):
        assert field in out, field
    assert "JSON" in out
    assert "plain text" in out


# --- shared .mcp.json: Claude Code and GitHub Copilot ------------------------


def _mcp_entry(root: Path) -> dict:
    data = json.loads((root / ".mcp.json").read_text(encoding="utf-8"))
    return data["mcpServers"]["kaiken"]


def _expected_command(root: Path) -> list[str]:
    return [sys.executable, "-I", "-m", "kaiken", "mcp", str(root.resolve())]


def test_claude_install_writes_one_entry_both_hosts_accept(tmp_path):
    install_host(tmp_path, "claude")

    entry = _mcp_entry(tmp_path)
    expected = _expected_command(tmp_path)
    assert entry == {"type": "stdio", "command": expected[0], "args": expected[1:]}
    assert configured_hosts(tmp_path) == ["claude", "copilot"]
    assert host_configured(tmp_path, "claude")
    assert host_configured(tmp_path, "copilot")

    first = (tmp_path / ".mcp.json").read_bytes()
    install_host(tmp_path, "copilot")
    assert (tmp_path / ".mcp.json").read_bytes() == first
    assert configured_hosts(tmp_path) == ["claude", "copilot"]


def test_copilot_then_claude_keeps_the_same_entry(tmp_path):
    install_host(tmp_path, "copilot")
    first = (tmp_path / ".mcp.json").read_bytes()

    install_host(tmp_path, "claude")

    assert (tmp_path / ".mcp.json").read_bytes() == first
    assert configured_hosts(tmp_path) == ["claude", "copilot"]


def test_setup_all_keeps_both_hosts_and_does_not_rewrite(tmp_path):
    install_host(tmp_path, "claude")
    install_host(tmp_path, "copilot")
    before = (tmp_path / ".mcp.json").read_bytes()
    assert configured_hosts(tmp_path) == ["claude", "copilot"]

    result = setup_project(tmp_path, host="all")

    assert any("Kept existing claude config" in line for line in result.actions)
    assert any("Kept existing copilot config" in line for line in result.actions)
    assert (tmp_path / ".mcp.json").read_bytes() == before
    hosts = configured_hosts(tmp_path)
    assert "claude" in hosts and "copilot" in hosts
    host = doctor._check_hosts(tmp_path)
    assert host.status == doctor.PASS
    assert HOST_NAMES["claude"] in host.detail
    assert HOST_NAMES["copilot"] in host.detail


def test_install_all_cli_lists_both_hosts_and_keeps_one_entry(tmp_path, capsys):
    assert main(["install", "all", "--path", str(tmp_path)]) == 0
    out = capsys.readouterr().out

    entry = _mcp_entry(tmp_path)
    expected = _expected_command(tmp_path)
    assert entry == {"type": "stdio", "command": expected[0], "args": expected[1:]}
    assert "Claude Code: MCP server kaiken written to .mcp.json" in out
    assert "GitHub Copilot: MCP server kaiken written to .mcp.json (type stdio)" in out
    hosts = configured_hosts(tmp_path)
    assert "claude" in hosts and "copilot" in hosts
    host = doctor._check_hosts(tmp_path)
    assert host.status == doctor.PASS
    assert "Claude Code" in host.detail
    assert "GitHub Copilot" in host.detail

    before = (tmp_path / ".mcp.json").read_bytes()
    assert main(["install", "all", "--path", str(tmp_path)]) == 0
    assert (tmp_path / ".mcp.json").read_bytes() == before


def test_shared_mcp_install_drops_unknown_keys_keeps_other_entries(tmp_path):
    (tmp_path / ".mcp.json").write_text(
        json.dumps(
            {
                "mcpServers": {
                    "other": {"command": "x"},
                    "kaiken": {
                        "command": "old",
                        "args": ["mcp"],
                        "type": "http",
                        "env": {"PYTHONPATH": "evil"},
                        "cwd": "/tmp",
                    },
                },
                "theme": "dark",
            }
        ),
        encoding="utf-8",
    )

    install_host(tmp_path, "claude")

    data = json.loads((tmp_path / ".mcp.json").read_text(encoding="utf-8"))
    assert data["theme"] == "dark"
    assert "other" in data["mcpServers"]
    entry = data["mcpServers"]["kaiken"]
    assert set(entry) == {"type", "command", "args"}
    assert entry["type"] == "stdio"
    assert entry["command"] == sys.executable
    assert entry["args"] == ["-I", "-m", "kaiken", "mcp", str(tmp_path.resolve())]
    first = (tmp_path / ".mcp.json").read_bytes()
    install_host(tmp_path, "copilot")
    assert (tmp_path / ".mcp.json").read_bytes() == first


def test_shared_mcp_invalid_json_is_untouched_and_setup_preflights_it(tmp_path):
    bad = "{ this is not valid json"
    (tmp_path / ".mcp.json").write_text(bad, encoding="utf-8")

    with pytest.raises(HarnessError, match="not valid JSON"):
        install_host(tmp_path, "claude")
    assert (tmp_path / ".mcp.json").read_text(encoding="utf-8") == bad

    with pytest.raises(HarnessError, match="not valid JSON"):
        install_host(tmp_path, "copilot")
    assert (tmp_path / ".mcp.json").read_text(encoding="utf-8") == bad

    with pytest.raises(HarnessError, match="not valid JSON"):
        setup_project(tmp_path, host="copilot")
    assert not (tmp_path / ".kaiken").exists()
    assert (tmp_path / ".mcp.json").read_text(encoding="utf-8") == bad


def test_existing_shared_entry_without_type_counts_for_claude_only(tmp_path):
    (tmp_path / ".mcp.json").write_text(
        json.dumps({"mcpServers": {"kaiken": {"command": "kaiken", "args": ["mcp", "."]}}}),
        encoding="utf-8",
    )

    assert host_configured(tmp_path, "claude")
    assert not host_configured(tmp_path, "copilot")
    assert configured_hosts(tmp_path) == ["claude"]


# --- 4A.7: host config end to end -------------------------------------------


def _host_server_command(project: Path, host: str) -> tuple[str, list[str]]:
    """Read the generated host config in its documented format and return its command."""
    if host == "claude":
        data = json.loads((project / ".mcp.json").read_text(encoding="utf-8"))
        entry = data["mcpServers"]["kaiken"]
        assert entry.get("type", "stdio") == "stdio"
        command, args = entry["command"], entry["args"]
        assert isinstance(command, str)
        assert isinstance(args, list) and all(isinstance(arg, str) for arg in args)
        return command, args
    if host == "codex":
        import tomllib

        data = tomllib.loads((project / ".codex" / "config.toml").read_text(encoding="utf-8"))
        entry = data["mcp_servers"]["kaiken"]
        command, args = entry["command"], entry["args"]
        assert isinstance(command, str)
        assert isinstance(args, list) and all(isinstance(arg, str) for arg in args)
        return command, args
    if host == "opencode":
        data = json.loads((project / "opencode.json").read_text(encoding="utf-8"))
        entry = data["mcp"]["servers"]["kaiken"]
        assert entry["type"] == "local"
        command_list = entry["command"]
        assert isinstance(command_list, list) and command_list
        assert all(isinstance(part, str) for part in command_list)
        return command_list[0], command_list[1:]
    raise AssertionError(f"unexpected host {host}")


async def _mcp_call(client, name: str, arguments: dict | None = None) -> str:
    result = await client.call_tool(name, arguments or {})
    text = "\n".join(getattr(item, "text", "") for item in result.content)
    if result.is_error:
        raise AssertionError(f"{name} failed: {text}")
    return text


async def _run_full_mcp_case(
    client, base_url: str, project: Path | None = None
) -> tuple[str, dict]:
    names = {tool.name for tool in (await client.list_tools()).tools}
    assert "kaiken_init" in names
    await _mcp_call(client, "kaiken_init", {"name": "Host config case"})
    for field, value in (
        ("scope.authorization", "Self-owned local test range"),
        ("scope.allow", json.dumps([base_url])),
        ("scope.budget", json.dumps({"max_requests": 40, "max_minutes": 10})),
        ("scope.rules", json.dumps(["Read-only tests on the local range"])),
    ):
        await _mcp_call(client, "kaiken_set", {"field": field, "value": value})
    await _mcp_call(client, "kaiken_advance")
    for field, value in (
        ("map.assets", json.dumps([base_url, "orders API"])),
        ("map.entrypoints", json.dumps(["GET /api/orders/{id}"])),
        ("map.trust_boundaries", json.dumps(["client -> orders API"])),
        ("map.summary", "A small orders API on the local range."),
    ):
        await _mcp_call(client, "kaiken_set", {"field": field, "value": value})
    await _mcp_call(client, "kaiken_advance")
    await _mcp_call(
        client,
        "kaiken_add_hypothesis",
        {
            "title": "Any user can read another user's order",
            "bug_class": "broken access control",
            "target": "GET /api/orders/{id}",
            "why": "The handler trusts X-User and never checks ownership.",
            "impact": "A signed-in user can read another customer's order.",
            "test_plan": "As user 1, fetch order 2 and order 1 and compare owners.",
            "risk": "read_only",
            "severity": "high",
        },
    )
    await _mcp_call(client, "kaiken_advance")
    await _mcp_call(
        client,
        "kaiken_http_request",
        {"url": "/api/orders/2", "headers": {"X-User": "1"}},
    )
    await _mcp_call(
        client,
        "kaiken_add_evidence",
        {
            "kind": "request",
            "summary": "User 1 reading order 2 gets bob's order (bob owns order 2).",
            "reference": "GET /api/orders/2 X-User: 1 -> 200 owner=bob",
            "hypothesis_id": "H-1",
            "redacted": True,
            "request_id": "REQ-1",
            "role": "attack",
        },
    )
    await _mcp_call(
        client,
        "kaiken_http_request",
        {"url": "/api/orders/1", "headers": {"X-User": "1"}},
    )
    await _mcp_call(
        client,
        "kaiken_add_evidence",
        {
            "kind": "request",
            "summary": "Control: user 1 reading their own order 1 gets alice's order.",
            "reference": "GET /api/orders/1 X-User: 1 -> 200 owner=alice",
            "hypothesis_id": "H-1",
            "redacted": True,
            "request_id": "REQ-2",
            "role": "control",
        },
    )
    await _mcp_call(
        client,
        "kaiken_prove",
        {
            "hypothesis_id": "H-1",
            "proof": "User 1 read order 2 owned by bob by changing the id, with no ownership check.",
            "evidence_ids": ["E-1", "E-2"],
            "steps": [
                "Send GET /api/orders/2 with header X-User: 1.",
                "Observe order 2, owned by bob, is returned to user 1.",
            ],
            "fix": "Check the order belongs to X-User before returning it.",
            "verification": "Repeat as user 1 and expect 403 for order 2.",
            "severity": "high",
            "severity_reason": "Reads another customer's private order data with one header change.",
        },
    )
    if project is not None:
        # A person runs `kaiken verify H-1` in their terminal before the gate passes.
        Harness(project).record_verification(
            "H-1",
            outcome="reproduced",
            facts={
                "who_controls_input": "caller controls the order id",
                "what_they_could_already_do": "read their own order",
                "what_bug_adds": "read another user's order",
                "who_is_hurt": "other customers",
                "what_must_be_true_first": "a normal account",
            },
            attack="GET /api/orders/2 as user 1 returned bob's order.",
            control="GET /api/orders/1 as user 1 returned alice's order.",
            model="test-verifier",
            tool_calls=2,
            turns=2,
        )
    await _mcp_call(client, "kaiken_advance")
    await _mcp_call(
        client,
        "kaiken_set",
        {
            "field": "report",
            "value": json.dumps(
                {
                    "title": "Any user can read another customer's order",
                    "severity": "high",
                    "summary": "GET /api/orders/{id} returns another user's order for any X-User.",
                    "steps": [
                        "Send GET /api/orders/2 with header X-User: 1.",
                        "Observe bob's order is returned to user 1.",
                    ],
                    "impact": "A user can read another customer's private order.",
                    "fix": "Check the order owner matches X-User before returning it.",
                    "verification": "Repeat as user 1 and expect 403.",
                    "hypothesis_id": "H-1",
                    "evidence_ids": ["E-1", "E-2"],
                    "private": True,
                }
            ),
        },
    )
    report = await _mcp_call(client, "kaiken_report")
    check = json.loads(await _mcp_call(client, "kaiken_check"))
    return report, check


@pytest.mark.parametrize("host", ["claude", "codex", "opencode"])
def test_host_config_starts_mcp_and_runs_full_case(tmp_path, host, monkeypatch):
    pytest.importorskip("mcp")
    from mcp import Client
    from mcp.client.stdio import StdioServerParameters

    from kaiken.range import make_range_server

    monkeypatch.delenv("KAIKEN_BIN", raising=False)
    project = tmp_path / f"project-{host}"
    project.mkdir()
    install_host(project, host)

    command, args = _host_server_command(project, host)
    assert command == sys.executable
    assert args[:3] == ["-I", "-m", "kaiken"]
    assert args[-2:] == ["mcp", str(project.resolve())]

    with make_range_server(mode="vulnerable") as server:

        async def scenario() -> tuple[str, dict]:
            params = StdioServerParameters(command=command, args=args, cwd=str(project))
            async with Client(params) as client:
                return await _run_full_mcp_case(client, server.url, project)

        report, check = asyncio.run(scenario())

    assert check["passed"] is True, check
    assert check["stage"] == "report", check
    assert "DRAFT" not in report
    assert "- **State:** complete" in report
    assert "### H-1:" in report
    assert "Any user can read another customer's order" in report


def test_host_configured_copilot_needs_stdio_type_and_install_upgrades_legacy_entry(tmp_path):
    (tmp_path / ".mcp.json").write_text(
        json.dumps(
            {
                "mcpServers": {
                    "other": {"command": "x", "args": []},
                    "kaiken": {"command": "kaiken", "args": ["mcp", "."]},
                }
            }
        ),
        encoding="utf-8",
    )
    assert host_configured(tmp_path, "claude")
    assert not host_configured(tmp_path, "copilot")
    assert configured_hosts(tmp_path) == ["claude"]

    install_host(tmp_path, "copilot")
    assert host_configured(tmp_path, "claude")
    assert host_configured(tmp_path, "copilot")
    data = json.loads((tmp_path / ".mcp.json").read_text(encoding="utf-8"))
    assert set(data["mcpServers"]["kaiken"]) == {"type", "command", "args"}
    assert data["mcpServers"]["kaiken"]["type"] == "stdio"
    assert "other" in data["mcpServers"]
