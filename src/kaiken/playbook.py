"""Load the stage playbook and answer questions about it."""

from __future__ import annotations

import json
from functools import lru_cache
from importlib import resources
from typing import Any

from kaiken.errors import HarnessError

VALID_TRACKS = ("engineer", "bounty")
VALID_MODES = ("guided", "pro")
VALID_APPROACHES = ("hybrid", "tool", "chain")


@lru_cache(maxsize=1)
def load_playbook() -> dict[str, Any]:
    """Load the playbook shipped with the package."""
    path = resources.files("kaiken") / "data" / "playbook.json"
    with path.open("r", encoding="utf-8") as handle:
        data = json.load(handle)
    if not data.get("stages"):
        raise HarnessError("playbook has no stages")
    return data


def stages() -> list[dict[str, Any]]:
    return load_playbook()["stages"]


def stage_ids() -> list[str]:
    return [stage["id"] for stage in stages()]


def stage_by_id(stage_id: str) -> dict[str, Any]:
    for stage in stages():
        if stage["id"] == stage_id:
            return stage
    raise HarnessError(f"unknown stage {stage_id!r}. Stages: {', '.join(stage_ids())}")


def index_of(stage_id: str) -> int:
    for i, stage in enumerate(stages()):
        if stage["id"] == stage_id:
            return i
    raise HarnessError(f"unknown stage {stage_id!r}")


def next_stage_id(stage_id: str) -> str | None:
    order = stages()
    i = index_of(stage_id)
    if i + 1 >= len(order):
        return None
    return order[i + 1]["id"]


def previous_stage_id(stage_id: str) -> str | None:
    order = stages()
    i = index_of(stage_id)
    if i == 0:
        return None
    return order[i - 1]["id"]


def is_required_for(stage_id: str, track: str) -> bool:
    return track in stage_by_id(stage_id).get("required_for", [])


def is_optional_for(stage_id: str, track: str) -> bool:
    return track in stage_by_id(stage_id).get("optional_for", [])


def gate_labels(stage_id: str) -> dict[str, str]:
    return {gate["id"]: gate["label"] for gate in stage_by_id(stage_id).get("gates", [])}


def validate_track(track: str) -> str:
    if track not in VALID_TRACKS:
        raise HarnessError(f"unknown track {track!r}. Use one of: {', '.join(VALID_TRACKS)}")
    return track


def validate_mode(mode: str) -> str:
    if mode not in VALID_MODES:
        raise HarnessError(f"unknown mode {mode!r}. Use one of: {', '.join(VALID_MODES)}")
    return mode


def validate_approach(approach: str) -> str:
    clean = (approach or "hybrid").strip().lower()
    if clean not in VALID_APPROACHES:
        raise HarnessError(f"approach must be one of: {', '.join(VALID_APPROACHES)}")
    return clean
