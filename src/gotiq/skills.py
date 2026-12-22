"""Internal knowledge packs loaded by Gotiq's own loop on demand.

Each pack is a small SKILL.md file shipped in package data. The packs give the
agent deeper, practical notes for one vulnerability class or testing area.
They are original notes, not a substitute for the recorded scope and gates.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from importlib import resources

from gotiq.errors import HarnessError

SKILL_NAME = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")


@dataclass(frozen=True)
class SkillInfo:
    name: str
    description: str


def _skills_dir():
    return resources.files("gotiq") / "data" / "skills"


def _parse_frontmatter(text: str) -> dict[str, str]:
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        return {}
    data: dict[str, str] = {}
    for line in lines[1:]:
        if line.strip() == "---":
            break
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        key = key.strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]
        if key:
            data[key] = value
    return data


def list_skills() -> list[SkillInfo]:
    base = _skills_dir()
    found: list[SkillInfo] = []
    for entry in base.iterdir():
        if not entry.is_dir():
            continue
        name = entry.name
        if not SKILL_NAME.fullmatch(name):
            continue
        skill_file = entry / "SKILL.md"
        if not skill_file.is_file():
            continue
        text = skill_file.read_text(encoding="utf-8")
        meta = _parse_frontmatter(text)
        description = meta.get("description") or "No description."
        found.append(SkillInfo(name=name, description=description))
    return sorted(found, key=lambda item: item.name)


def skill_text(name: str) -> str:
    if not isinstance(name, str) or not SKILL_NAME.fullmatch(name.strip()):
        raise HarnessError(
            "skill name must use lowercase letters, digits and hyphens, for example access-control-idor"
        )
    clean = name.strip()
    path = _skills_dir() / clean / "SKILL.md"
    if not path.is_file():
        available = ", ".join(item.name for item in list_skills()) or "none"
        raise HarnessError(f"no skill named {clean!r}. Available: {available}")
    return path.read_text(encoding="utf-8")


def skill_index() -> str:
    items = list_skills()
    if not items:
        return "No skill packs are installed."
    lines = ["Skill packs (call load_skill with one name when it fits the target):"]
    for item in items:
        lines.append(f"- {item.name}: {item.description}")
    return "\n".join(lines)
