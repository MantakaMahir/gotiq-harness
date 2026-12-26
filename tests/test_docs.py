"""Docs state facts that the code decides. These tests stop them from drifting."""

from __future__ import annotations

import asyncio
import re
from pathlib import Path

import pytest

import kaiken
from kaiken.gates import CHECKERS
from kaiken.service import Harness
from kaiken.skills import list_skills
from kaiken.tools import build_tools

ROOT = Path(__file__).resolve().parents[1]


def _read(name: str) -> str:
    return (ROOT / name).read_text(encoding="utf-8")


def _stated(name: str, pattern: str) -> int:
    match = re.search(pattern, re.sub(r"\s+", " ", _read(name)))
    assert match, f"{name} no longer states {pattern!r}"
    return int(match.group(1))


def test_own_loop_tool_count(tmp_path):
    Harness(tmp_path).init()
    names = {tool.name for tool in build_tools(Harness(tmp_path))}
    helpers = {"spawn_agent", "wait_agent", "list_agents", "stop_agent", "message_agent"}
    page = "docs/REFERENCE.md"
    assert _stated(page, r"(\d+) tools in total") == len(names - helpers)
    assert _stated(page, r"or (\d+) tools when subagents are on") == len(names | helpers)
    # Every tool of the loop itself is described. The shared kaiken_* tools are in the skill.
    own = {name for name in names | helpers if not name.startswith("kaiken_")}
    assert {name for name in own if f"`{name}`" not in _read(page)} == set()


def test_mcp_tool_count(tmp_path):
    pytest.importorskip("mcp")
    from kaiken.mcp_server import build_server

    tools = asyncio.run(build_server(tmp_path).list_tools())
    names = {tool.name for tool in getattr(tools, "tools", tools)}
    assert _stated("README.md", r"\*\*(\d+) MCP tools\*\*") == len(names)
    assert _stated("docs/REFERENCE.md", r"MCP server exposes (\d+) tools") == len(names)
    assert _stated("docs/ARCHITECTURE.md", r"MCP server with (\d+) tools") == len(names)
    assert _stated("docs/VISION.md", r"through (\d+) MCP tools") == len(names)
    # The skill a host agent reads must name every tool it can call.
    skill = _read("skills/kaiken/SKILL.md")
    assert {name for name in names if f"`{name}" not in skill} == set()


def test_gate_skill_pack_and_version_facts():
    assert _stated("docs/PLAN.md", r"playbook with (\d+) gate checks") == len(CHECKERS)
    assert _stated("docs/VISION.md", r"(\d+) built-in skill packs") == len(list_skills())
    assert f'version = "{kaiken.__version__}"' in _read("pyproject.toml")
    assert _read("skills/kaiken/SKILL.md") == _read("src/kaiken/data/skill/SKILL.md")


def test_relative_links_in_docs_resolve():
    broken = [
        f"{path.name}: {target}"
        for folder in ("", "docs", "evals")
        for path in (ROOT / folder).glob("*.md")
        for target in re.findall(r"\]\(([^)\s#]+)", path.read_text(encoding="utf-8"))
        if "://" not in target and not target.startswith("mailto:")
        if not (path.parent / target).exists()
    ]
    assert broken == []


def test_adapted_files_and_notices_name_each_other():
    listed = set(re.findall(r"^\| `(src/[^`]+)`", _read("THIRD_PARTY_NOTICES.md"), re.MULTILINE))
    marked = {
        path.relative_to(ROOT).as_posix()
        for path in (ROOT / "src").rglob("*")
        if path.suffix in {".py", ".md"}
        and "THIRD_PARTY_NOTICES.md" in path.read_text(encoding="utf-8")
    }
    assert listed == marked != set()


def test_actions_are_pinned_to_a_commit():
    for path in (ROOT / ".github/workflows").glob("*.yml"):
        used = re.findall(r"uses: (\S+)(.*)", path.read_text(encoding="utf-8"))
        loose = [
            name
            for name, note in used
            if not re.search(r"@[0-9a-f]{40}$", name) or "# v" not in note
        ]
        assert loose == [], path.name


def test_release_workflow_cannot_publish_by_accident():
    yaml = pytest.importorskip("yaml")
    jobs = yaml.safe_load(_read(".github/workflows/release.yml"))["jobs"]
    assert "id-token" not in jobs["build"]["permissions"]
    assert (
        jobs["testpypi"]["steps"][-1]["with"]["repository-url"] == "https://test.pypi.org/legacy/"
    )
    assert "inputs.target == 'testpypi'" in jobs["testpypi"]["if"]
    assert "vars.PYPI_PUBLISH == 'true'" in jobs["pypi"]["if"]
    assert "github.event_name == 'push'" in jobs["pypi"]["if"]
    assert "--draft" in jobs["draft-release"]["steps"][-1]["run"]
