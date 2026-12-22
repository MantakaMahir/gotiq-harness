# Agent guide for this repo

This file is for coding agents working on Gotiq. For using Gotiq as an agent,
see `README.md` and `src/gotiq/data/skill/SKILL.md`.

## What this repo is

Gotiq is a Python security harness: one private case per project, eight gated
stages, a CLI, an MCP server for Claude Code, OpenCode and Codex, and its own
LLM loop. The core package is stdlib only. The `mcp` extra is optional.

## Commands

Run from the repo root:

```bash
uv sync --extra mcp                 # install dev deps and mcp
uv run pytest                       # full suite, no internet
uv run ruff check src tests
uv run ruff format --check src tests
uv run mypy
uv build                            # wheel check
```

After code changes, run ruff format, ruff check, mypy and pytest. After
docs changes, check that any count or limit you touched still matches the code.

## Hard rules

- Never weaken a gate, approval check, reserved field, URL scope check or
  secret-file block to make a test pass.
- The own loop must not be able to edit `scope` or `approvals`, and must not
  get an approve tool.
- `approved_by` stays required for `Harness.approve`, CLI `approve --by` and
  MCP `gotiq_approve`.
- Keep the core stdlib only. MCP imports belong behind the extra.
- Tests never touch the public internet. Use the `http_server` fixture.
- Do not commit `.gotiq/`, `.env`, keys or private findings.
- Update docs when behaviour, commands, tool names or limits change.

## Where things live

- `src/gotiq/data/playbook.json`: stages, checklists, coaching, gate ids.
- `src/gotiq/gates.py`: gate checkers, one per id in `CHECKERS`.
- `src/gotiq/service.py`: `Harness` facade. All front ends go through it.
- `src/gotiq/store.py`: `.gotiq/` store, case edits, run records, private
  atomic writes.
- `src/gotiq/tools.py`: own-loop tools and safety checks.
- `src/gotiq/providers.py`: Anthropic and OpenAI adapters.
- `src/gotiq/loop.py`: own loop and run recorder.
- `src/gotiq/mcp_server.py`: MCP tools; wrap `HarnessError` in `ToolError`.
- `src/gotiq/install.py`: skill and host config installer.
- `src/gotiq/data/skill/SKILL.md`: skill copied by `gotiq install`.
- `docs/`: plan, architecture and stage reference.

## Conventions

- Python 3.11+, `from __future__ import annotations`, type annotations on
  public functions. mypy checks `src`.
- Plain messages: say what is missing and what to do next. No hype.
- Keep functions small and pure where possible. Gate checkers do no I/O.
- No em dashes in user-facing text. Short sentences.
- Commits: `type(scope): message`, one topic each, author `MantakaMahir`. Do not
  add AI co-author lines.
