# Contributing

Thanks for helping Gotiq. Keep changes small, tested and in the same plain
voice as the rest of the repo.

## Setup

Python 3.11 or newer and [uv](https://docs.astral.sh/uv/).

```bash
uv sync --extra all                  # mcp + browser extras for local work
uv run pytest
uv run ruff check src tests evals
uv run ruff format --check src tests evals
uv run mypy
```

CI runs `uv sync --extra mcp` and the test suite without browser binaries; the
browser tests use a fake Playwright module. A separate CI job runs the scope
boundary tests in a real container and a real browser. Run them locally with
`GOTIQ_DOCKER_TESTS=1` and `GOTIQ_BROWSER_TESTS=1` after changing `egress.py`,
`_relay.py`, `sandbox.py` or `browser.py`. After changing `store.py` or the traffic
log, also run `uv run python evals/soak.py --minutes 5`. Run the CLI from source:

```bash
uv run gotiq init --track engineer --mode guided
uv run gotiq next
uv run gotiq skills list
```

Releases are described in [docs/RELEASING.md](docs/RELEASING.md).

## Ground rules

- The core package stays standard library only. The `mcp` and `browser` extras
  are optional, and importing `gotiq` must not require either. Import Playwright
  lazily inside the browser session, never at module import time.
- Gates and safety rules live in code, not only in prompts or docs. A rule that
  matters gets a checker, a tool check or a test.
- Never report or store secrets in tests, fixtures, docs or issues.
- Keep every reported claim backed by evidence. If you add a number to the docs
  (counts, limits, test totals), verify it.
- Findings in `.gotiq/` are private. Do not commit that folder.
- No telemetry, no hidden network calls. `gotiq run` and `gotiq scan` only talk
  to the provider the user chose and the targets the user put in scope; tests
  use a local mock server and fake sandbox or browser backends.

## Layout

| Path | What is there |
|---|---|
| `src/gotiq/store.py` | `.gotiq/` layout, case CRUD, reserved fields, atomic private writes, run records, child logs, artifacts |
| `src/gotiq/data/playbook.json` | stages, checklists, coaching, gate ids |
| `src/gotiq/gates.py` | one checker per gate id, approval scope matching |
| `src/gotiq/service.py` | `Harness` facade used by CLI, MCP and the own loop |
| `src/gotiq/tools.py` | own-loop tools and their policies |
| `src/gotiq/surface.py` | OpenAPI/Swagger, robots.txt and sitemap parsing, endpoint matching and surface summary |
| `src/gotiq/probe.py` | deterministic parameter mutation, `verify_sqli` and `batch_probe` |
| `src/gotiq/trafficdiff.py` | recorded exchange comparison for `http_diff` |
| `src/gotiq/oob.py` | local out-of-band callback listener |
| `src/gotiq/coverage.py` | coverage report for `coverage.json` and MCP `gotiq_coverage` |
| `src/gotiq/secretscan.py` | shared secret-pattern checks |
| `src/gotiq/providers.py` | Anthropic and OpenAI-compatible adapters, aliases, malformed-call repair, retries, fork |
| `src/gotiq/loop.py` | own agent loop, run recorder and manager lifecycle |
| `src/gotiq/scope.py` | URL and endpoint scope matching, live scope policy |
| `src/gotiq/egress.py`, `src/gotiq/_relay.py` | scope-checked sandbox relay and browser proxy |
| `src/gotiq/sandbox.py` | Docker sandbox lifecycle and command execution |
| `src/gotiq/browser.py` | optional Playwright browser with scope checks |
| `src/gotiq/skills.py` | built-in knowledge pack loader and index |
| `src/gotiq/agents.py` | read-only subagent pool |
| `src/gotiq/scan.py` | autonomous scan planning, case setup and thresholds |
| `src/gotiq/report.py` | Markdown, JSON, CSV, SARIF and coverage exports |
| `src/gotiq/mcp_server.py` | MCP server |
| `src/gotiq/install.py` | skill and project-scoped MCP config writers |
| `src/gotiq/data/skill/SKILL.md` | host skill copied by `gotiq install` |
| `skills/gotiq/SKILL.md` | repo copy for `npx skills add MantakaMahir/gotiq-harness`; must match package data |
| `src/gotiq/data/skills/<slug>/SKILL.md` | built-in security knowledge packs |
| `src/gotiq/data/sandbox/Dockerfile` | bundled Kali sandbox image |
| `tests/` | pytest suite, including local HTTP, model and fake sandbox/browser fixtures |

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
  `tests/test_tools.py` check this. Keep it that way. Subagents must stay
  read-only and cannot spawn.
- New tools need URL/path validation, output bounds where output can be large,
  and tests for abuse cases.
- Sandbox tools must keep the read-only mount default, no host environment,
  resource limits, `no-new-privileges`, timeout validation and cleanup at the
  end of the run.
- Browser tools must check every request against the recorded scope in the
  route handler and label page text untrusted.
- Run artifacts go under `.gotiq/runs/<run-id>/` through `Store` and
  `RunRecorder`; do not add another log location.
- Keep both skill copies identical: edit `src/gotiq/data/skill/SKILL.md`, then
  copy it to `skills/gotiq/SKILL.md`. A test fails if they drift.

## Changing host install

`install.py` must keep existing config entries, refuse invalid JSON or TOML,
refuse symlinked paths, and leave files untouched on failure. Add fixture-based
tests in `tests/test_harness.py` for every host format you touch. Hosts without
a stable project MCP config (Windsurf, unknown skills agents) get the skill and
a note instead of a guessed config file.

## Tests

- `tests/test_harness.py`: store, gates, approvals, exports, service, CLI, install.
- `tests/test_tools.py`: URL scope, headers, budgets, approvals, HTTP history and
  replay, file tools, readonly belt, sandbox/browser/skill/subagent tool handlers.
- `tests/test_providers.py`: argument parsing and repair, retries, adapter
  history shape, aliases, extra headers and fork, against a local mock server.
- `tests/test_loop.py`: loop behaviour, run records, malformed calls, bounds,
  v0.2 prompt and flags.
- `tests/test_mcp.py`: real MCP client against the server.
- `tests/test_skills.py`: built-in pack loading and validation.
- `tests/test_sandbox.py`: command construction, limits, image handling, manager.
- `tests/test_browser.py`: scope route blocking, actions, lazy Playwright import.
- `tests/test_agents.py`: read-only child belt, transcripts, limits and timeouts.
- `tests/test_scan.py`: plan validation, fresh case setup, CLI scan, artifacts,
  exit codes, `sandbox` and `skills` commands.
- `tests/test_surface.py`: spec, robots.txt and sitemap parsing, endpoint
  matching, the surface ledger, `report.surface`, tools and the scan stop rule.
- `tests/test_probe.py` and `tests/test_probe_tools.py`: parameter mutation,
  reflection-aware comparison, `verify_sqli`, `batch_probe` and the probe/diff/OOB
  tools through local servers.
- `tests/test_trafficdiff.py`: recorded exchange comparison.
- `tests/test_oob.py`: callback listener lifecycle, redaction and caps.
- `tests/test_coverage.py`: coverage report, CLI surface/export/skip and MCP
  tools.
- `tests/test_mcp_surface_http.py`: MCP HTTP tools (request, replay, history,
  diff, budget, scope, approvals, redaction) and MCP surface import/test tools.

The suite has 559 tests. Tests must not reach the public internet. Use the
`http_server` and `model_server` fixtures and fake sandbox or browser backends;
the suite needs neither Docker nor Playwright binaries. Real Docker and browser
checks are manual smoke tests before a release.

## Commits and pull requests

- Small commits with a clear prefix: `feat:`, `fix:`, `docs:`, `test:`,
  `refactor:`, `chore:`.
- One topic per pull request. Describe what changed, why, and how it was
  tested.
- Run the full check list above before opening a pull request.
