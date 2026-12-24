"""Docs state facts that the code decides. These tests stop them from drifting."""

from __future__ import annotations

import asyncio
import re
from pathlib import Path

import pytest

import gotiq
from gotiq.service import Harness
from gotiq.skills import list_skills
from gotiq.tools import build_tools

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
    helpers = {"spawn_agent", "wait_agent", "list_agents"}
    assert _stated("README.md", r"plus (\d+) tools \(") == len(names - helpers)
    assert _stated("README.md", r"plus \d+ tools \((\d+) when") == len(names | helpers)


def test_mcp_tool_count(tmp_path):
    pytest.importorskip("mcp")
    from gotiq.mcp_server import build_server

    tools = asyncio.run(build_server(tmp_path).list_tools())
    names = {tool.name for tool in getattr(tools, "tools", tools)}
    assert _stated("README.md", r"MCP server exposes (\d+) tools") == len(names)
    assert _stated("docs/ARCHITECTURE.md", r"MCP server with (\d+) tools") == len(names)
    assert _stated("docs/VISION.md", r"through (\d+) MCP tools") == len(names)
    # The skill a host agent reads must name every tool it can call.
    skill = _read("skills/gotiq/SKILL.md")
    assert {name for name in names if f"`{name}" not in skill} == set()


def test_skill_pack_count_version_and_skill_copy():
    assert _stated("docs/VISION.md", r"(\d+) built-in skill packs") == len(list_skills())
    assert f'version = "{gotiq.__version__}"' in _read("pyproject.toml")
    assert _read("skills/gotiq/SKILL.md") == _read("src/gotiq/data/skill/SKILL.md")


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
