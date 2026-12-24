# Agent guide for this repo

This file is for coding agents working on Gotiq. For using Gotiq as an agent,
see `README.md` and `src/gotiq/data/skill/SKILL.md`.

## What this repo is

Gotiq is a Python security harness: one private case per project, eight gated
stages, a CLI, an MCP server for Claude Code, OpenCode, Codex, Cursor, Gemini
CLI, GitHub Copilot, Windsurf and other skills hosts, and its own LLM loop with
autonomous scans, a Docker sandbox, an optional browser, skill packs and
read-only subagents. The core package is stdlib only. The `mcp` and `browser`
extras are optional.

## Commands

Run from the repo root:

```bash
uv sync --extra all                 # dev deps, mcp and browser
uv run pytest                       # full suite, no internet
GOTIQ_DOCKER_TESTS=1 GOTIQ_BROWSER_TESTS=1 uv run pytest   # adds real Docker and Chromium
uv run python evals/soak.py --minutes 5   # after changes to store.py or the traffic log
uv run ruff check src tests evals
uv run ruff format --check src tests evals
uv run mypy
uv build                            # wheel check
```

After code changes, run ruff format, ruff check, mypy and pytest. After
docs changes, check that any count or limit you touched still matches the code.
If you edit `src/gotiq/data/skill/SKILL.md`, copy it to `skills/gotiq/SKILL.md`;
a test checks they match.

## Hard rules

- Never weaken a gate, approval check, reserved field, URL scope check,
  browser route check, sandbox mount limit or secret-file block to make a test
  pass.
- The own loop must not be able to edit `scope` or `approvals`, and must not
  get an approve tool. Subagents must stay read-only and cannot spawn.
- Scope-wide `active-tests` and `write-tests` grants come only from the scan CLI
  flags or an explicit approve call with `approved_by`.
- `approved_by` stays required for `Harness.approve` and CLI `approve --by`. The
  CLI needs an interactive terminal and a typed confirmation. MCP `gotiq_approve`
  must not record an approval unless the server runs with `--lab-approvals`.
- Over MCP, scope cannot be widened after the scope stage.
- Keep the core stdlib only. MCP, Playwright and project-specific imports
  belong behind optional extras or lazy imports.
- The sandbox mounts the project read-only by default, passes no host
  environment, keeps resource limits and removes the container at run end. It has
  no network of its own unless the operator passes `--open-egress`.
- Tests never touch the public internet. Use the `http_server` and
  `model_server` fixtures and fake sandbox/browser backends.
- Do not commit `.gotiq/`, `.env`, keys or private findings.
- Update docs when behaviour, commands, tool names or limits change.

## Where things live

- `src/gotiq/data/playbook.json`: stages, checklists, coaching, gate ids.
- `src/gotiq/gates.py`: gate checkers and approval scope matching.
- `src/gotiq/service.py`: `Harness` facade. All front ends go through it.
- `src/gotiq/store.py`: `.gotiq/` store, case edits, run records, artifacts,
  child logs, private atomic writes.
- `src/gotiq/scope.py`: URL scope and deny matching shared by every network path.
- `src/gotiq/egress.py`: scope-checked sandbox relay and browser proxy.
- `src/gotiq/_relay.py`: relay protocol. Its source also runs inside the container, so keep it stdlib only, Python 3.8 compatible and free of `gotiq` imports.
- `src/gotiq/tools.py`: own-loop tools and safety checks.
- `src/gotiq/surface.py`: OpenAPI, robots.txt and sitemap parsing, endpoint matching and the API surface ledger summary.
- `src/gotiq/probe.py`: deterministic request mutation, reflection-aware comparison, `verify_sqli` and `batch_probe`.
- `src/gotiq/trafficdiff.py`: recorded exchange comparison for `http_diff`.
- `src/gotiq/oob.py`: local out-of-band callback listener.
- `src/gotiq/coverage.py`: coverage report used by `coverage.json`, `gotiq export --format coverage` and MCP `gotiq_coverage`.
- `src/gotiq/sandbox.py`: Docker sandbox lifecycle and command execution.
- `src/gotiq/browser.py`: optional Playwright browser with scope blocking.
- `src/gotiq/skills.py` + `src/gotiq/data/skills/`: built-in skill packs.
- `src/gotiq/agents.py`: read-only subagent pool.
- `src/gotiq/scan.py`: autonomous scan planning, approach guidance and case setup.
- `src/gotiq/providers.py`: Anthropic and OpenAI-compatible adapters, aliases, fork.
- `src/gotiq/loop.py`: own loop and run recorder.
- `src/gotiq/context.py`: context-window compaction for long own-loop runs.
- `src/gotiq/resume.py`: resume a recorded run and build its brief.
- `src/gotiq/pacing.py`: request pacing shared by the loop and subagents.
- `src/gotiq/report.py`: Markdown, JSON, CSV and SARIF exports.
- `src/gotiq/mcp_server.py`: MCP tools; wrap `HarnessError` in `ToolError`.
- `src/gotiq/install.py`: skill and host config installer.
- `src/gotiq/setup.py`: one-command setup (case plus detected-host install).
- `src/gotiq/doctor.py`: offline, read-only environment and project check.
- `src/gotiq/range.py`: intentionally vulnerable local range for tests.
- `src/gotiq/data/skill/SKILL.md`: skill copied by `gotiq install`.
- `skills/gotiq/SKILL.md`: copy for `npx skills add MantakaMahir/gotiq-harness`.
- `docs/`: plan, vision, architecture, stage reference and live-scan runbook.

## Conventions

- Python 3.11+, `from __future__ import annotations`, type annotations on
  public functions. mypy checks `src`.
- Plain messages: say what is missing and what to do next. No hype.
- Keep functions small and pure where possible. Gate checkers do no I/O.
- No em dashes in user-facing text. Short sentences.
- Commits: `type(scope): message`, one topic each, author `MantakaMahir`. Do not
  add AI co-author lines.
