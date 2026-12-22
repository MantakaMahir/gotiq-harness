# Contributing

Thanks for helping Gotiq. Keep changes small, tested and in the same plain
voice as the rest of the repo.

## Setup

Python 3.11 or newer and [uv](https://docs.astral.sh/uv/).

```bash
uv sync --extra mcp
uv run pytest
uv run ruff check src tests
uv run ruff format --check src tests
uv run mypy
```

Run the CLI from source:

```bash
uv run gotiq init --track engineer --mode guided
uv run gotiq next
```

## Ground rules

- The core package stays standard library only. The `mcp` extra is the only
  optional dependency, and importing `gotiq` must not require it.
- Gates and safety rules live in code, not only in prompts or docs. A rule that
  matters gets a checker, a tool check or a test.
- Never report or store secrets in tests, fixtures, docs or issues.
- Keep every reported claim backed by evidence. If you add a number to the docs
  (counts, limits, test totals), verify it.
- Findings in `.gotiq/` are private. Do not commit that folder.
- No telemetry, no hidden network calls. `gotiq run` only talks to the provider
  the user chose; tests use a local mock server.

## Layout

| Path | What is there |
|---|---|
| `src/gotiq/store.py` | `.gotiq/` layout, case CRUD, reserved fields, atomic private writes, run records |
| `src/gotiq/data/playbook.json` | stages, checklists, coaching, gate ids |
| `src/gotiq/gates.py` | one checker per gate id |
| `src/gotiq/service.py` | `Harness` facade used by CLI, MCP and the own loop |
| `src/gotiq/tools.py` | own-loop tools and their policies |
| `src/gotiq/secretscan.py` | shared secret-pattern checks |
| `src/gotiq/providers.py` | Anthropic and OpenAI adapters, malformed-call repair, retries |
| `src/gotiq/loop.py` | own agent loop and run recorder |
| `src/gotiq/mcp_server.py` | MCP server |
| `src/gotiq/install.py` | skill and project-scoped MCP config writers |
| `src/gotiq/data/skill/SKILL.md` | host skill copied by `gotiq install` |
| `tests/` | pytest suite, including a local HTTP fixture and an MCP client test |

## Adding or changing a gate

1. Add the gate entry to the stage in `src/gotiq/data/playbook.json` with a
   unique `id` and a short `label` for checklists and the stage table.
2. Implement `def your_gate(case: dict[str, Any]) -> CheckResult` in
   `src/gotiq/gates.py` and register it in `CHECKERS`. The checker supplies the
   `message` and `level` (`block` or `warn`) through `CheckResult`.
3. Keep checkers pure: read only from `case`, no I/O.
4. Write the message so the model or person knows the next action, not only
   that something failed.
5. Add tests for pass, block and warn paths in `tests/test_harness.py`.
   `test_every_playbook_gate_has_a_checker` fails if an id has no checker.
6. Update `docs/STAGES.md` and, if the stage rules changed, the skill text.

## Changing the own-loop tool belt

- Scope and approvals are not editable by the loop. Tests in
  `tests/test_tools.py` check this. Keep it that way.
- New tools need URL/path validation, output bounds where output can be large,
  and tests for abuse cases.
- Run artifacts go under `.gotiq/runs/<run-id>/` through `RunRecorder`; do not
  add another log location.

## Changing host install

`install.py` must keep existing config entries, refuse invalid JSON or TOML,
refuse symlinked paths, and leave files untouched on failure. Add fixture-based
tests in `tests/test_harness.py` for every host format you touch.

## Tests

- `tests/test_harness.py`: store, gates, service, CLI, install.
- `tests/test_tools.py`: URL scope, headers, budgets, approvals, file tools.
- `tests/test_providers.py`: argument parsing and repair, retries, adapter
  history shape, against a local mock HTTP server.
- `tests/test_loop.py`: loop behaviour, run records, malformed calls, bounds.
- `tests/test_mcp.py`: real MCP client against the server.

Tests must not reach the public internet. Use the `http_server` fixture.

## Commits and pull requests

- Small commits with a clear prefix: `feat:`, `fix:`, `docs:`, `test:`,
  `refactor:`, `chore:`.
- One topic per pull request. Describe what changed, why, and how it was
  tested.
- Run the full check list above before opening a pull request.
