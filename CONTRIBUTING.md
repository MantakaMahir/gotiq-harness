# Contributing

Thanks for helping Kaiken. Keep changes small, tested and in the same plain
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

CI runs `uv sync --extra mcp` and the test suite on Linux (Python 3.11, 3.12
and 3.13), Windows (3.12) and macOS (3.12), without browser binaries; the
browser tests use a fake Playwright module. A separate CI job runs the scope
boundary tests in a real container and a real browser. The weekly `Sandbox
image` workflow builds the real sandbox image with `kaiken sandbox build` and
runs the Docker sandbox tests plus all ten sandbox tool example commands; it
never publishes an image. The `Soak` workflow runs the share-and-kill test
weekly. Run the Docker and browser checks locally with `KAIKEN_DOCKER_TESTS=1`
and `KAIKEN_BROWSER_TESTS=1` after changing `egress.py`, `_relay.py`,
`sandbox.py` or `browser.py`. After changing `store.py` or the traffic log,
also run `uv run python evals/soak.py --minutes 5`. Run the CLI from source:

```bash
uv run kaiken init --track engineer --mode guided
uv run kaiken next
uv run kaiken skills list
```

Releases are described in [docs/RELEASING.md](docs/RELEASING.md).

## Ground rules

- The core package stays standard library only. The `mcp` and `browser` extras
  are optional, and importing `kaiken` must not require either. Import Playwright
  lazily inside the browser session, never at module import time.
- Gates and safety rules live in code, not only in prompts or docs. A rule that
  matters gets a checker, a tool check or a test.
- Never report or store secrets in tests, fixtures, docs or issues.
- Keep every reported claim backed by evidence. If you add a number to the docs
  (counts, limits, test totals), verify it.
- Findings in `.kaiken/` are private. Do not commit that folder.
- No telemetry, no hidden network calls. `kaiken run` and `kaiken scan` only talk
  to the provider the user chose and the targets the user put in scope; tests
  use a local mock server and fake sandbox or browser backends.

## Layout

| Path | What is there |
|---|---|
| `src/kaiken/store.py` | `.kaiken/` layout, case CRUD, reserved fields, atomic private writes, run records, child logs, artifacts |
| `src/kaiken/data/playbook.json` | stages, checklists, coaching, gate ids |
| `src/kaiken/gates.py` | one checker per gate id, approval scope matching |
| `src/kaiken/service.py` | `Harness` facade used by CLI, MCP and the own loop |
| `src/kaiken/tools.py` | own-loop tools and their policies |
| `src/kaiken/surface.py` | OpenAPI/Swagger, robots.txt and sitemap parsing, endpoint matching and surface summary |
| `src/kaiken/trafficdiff.py` | recorded exchange comparison for `http_diff` |
| `src/kaiken/oob.py` | local out-of-band callback listener |
| `src/kaiken/coverage.py` | coverage report for `coverage.json` and MCP `kaiken_coverage` |
| `src/kaiken/secretscan.py` | shared secret-pattern checks |
| `src/kaiken/providers.py` | Anthropic and OpenAI-compatible adapters, aliases, malformed-call repair, retries, fork |
| `src/kaiken/loop.py` | own agent loop, run recorder and manager lifecycle |
| `src/kaiken/scope.py` | URL and endpoint scope matching, live scope policy |
| `src/kaiken/egress.py`, `src/kaiken/_relay.py` | scope-checked sandbox relay and browser proxy |
| `src/kaiken/sandbox.py` | Docker sandbox lifecycle and command execution |
| `src/kaiken/browser.py` | optional Playwright browser with scope checks |
| `src/kaiken/skills.py` | built-in knowledge pack loader and index |
| `src/kaiken/agents.py` | read-only subagent pool |
| `src/kaiken/scan.py` | autonomous scan planning, case setup and thresholds |
| `src/kaiken/report.py` | Markdown, HTML, JSON, CSV, SARIF and coverage exports |
| `src/kaiken/mcp_server.py` | MCP server |
| `src/kaiken/install.py` | skill and project-scoped MCP config writers |
| `src/kaiken/data/skill/SKILL.md` | host skill copied by `kaiken install` |
| `skills/kaiken/SKILL.md` | repo copy for `npx skills add GotiqLab/kaiken`; must match package data |
| `src/kaiken/data/skills/<slug>/SKILL.md` | built-in security knowledge packs |
| `src/kaiken/data/sandbox/Dockerfile` | bundled Kali sandbox image |
| `tests/` | pytest suite, including local HTTP, model and fake sandbox/browser fixtures |

## Adding or changing a gate

1. Add the gate entry to the stage in `src/kaiken/data/playbook.json` with a
   unique `id` and a short `label` for checklists and the stage table.
2. Implement `def your_gate(case: dict[str, Any]) -> CheckResult` in
   `src/kaiken/gates.py` and register it in `CHECKERS`. The checker supplies the
   `message` and `level` (`blocker` or `warn`) through `CheckResult`.
3. Keep checkers read-only. They read the case, and a few also read the recorded
   traffic log. They never change anything and never send a request.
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
- Run artifacts go under `.kaiken/runs/<run-id>/` through `Store` and
  `RunRecorder`; do not add another log location.
- Keep both skill copies identical: edit `src/kaiken/data/skill/SKILL.md`, then
  copy it to `skills/kaiken/SKILL.md`. A test fails if they drift.

## Changing host install

`install.py` must keep existing config entries, refuse invalid JSON or TOML,
refuse symlinked paths, and leave files untouched on failure. Add fixture-based
tests in `tests/test_harness.py` for every host format you touch. Hosts without
a stable project MCP config (Windsurf, unknown skills agents) get the skill and
a note instead of a guessed config file.

## Tests

The suite is split across these files:

- `tests/test_harness.py`: store, gates, approvals, exports, service, CLI, install.
- `tests/test_tools.py`: URL scope, headers, budgets, approvals, HTTP history and
  replay, file tools, readonly belt, sandbox/browser/skill/subagent tool handlers.
- `tests/test_providers.py`, `tests/test_provider_compaction.py`: argument
  parsing and repair, retries, adapter history shape, aliases, extra headers,
  fork and context compaction against a local mock server.
- `tests/test_loop.py`, `tests/test_loop_budget.py`, `tests/test_context.py`,
  `tests/test_resume.py`, `tests/test_pacing.py`, `tests/test_reliability.py`:
  own-loop behaviour, budgets, context, resume, pacing and retries.
- `tests/test_mcp.py`, `tests/test_mcp_surface_http.py`: real MCP client,
  MCP HTTP tools and MCP surface import/test tools.
- `tests/test_skills.py`, `tests/test_phase4a_packs.py`, `tests/test_phase5_packs.py`:
  built-in pack loading, Dockerfile tool coverage and packed content rules.
- `tests/test_sandbox.py`, `tests/test_sandbox_docker.py`, `tests/test_egress.py`,
  `tests/test_browser.py`, `tests/test_browser_real.py`: sandbox limits, real
  Docker and browser checks, egress relay and browser scope blocking.
- `tests/test_agents.py`, `tests/test_approvals.py`, `tests/test_safety_phase1.py`,
  `tests/test_safety_hardening.py`, `tests/test_trust_phase2.py`,
  `tests/test_verifier_security.py`: read-only child belt, approval rules,
  scope hardening and trust boundaries.
- `tests/test_scan.py`, `tests/test_e2e_scan.py`, `tests/test_range.py`,
  `tests/test_cli_v03.py`, `tests/test_setup.py`, `tests/test_doctor.py`,
  `tests/test_docs.py`, `tests/test_phase5_docs.py`: scan planning, end-to-end
  scan, range, CLI edges, setup, doctor, docs facts and contributor files.
- `tests/test_surface.py`, `tests/test_probe_tools.py`, `tests/test_trafficdiff.py`,
  `tests/test_oob.py`, `tests/test_coverage.py`, `tests/test_js_routes.py`:
  API surface, probe tools, traffic diff, callback listener, coverage and
  JavaScript route discovery.
- `tests/test_eval.py`, `tests/test_benchmark.py`: evaluation harness and the
  generated benchmark table.
- `tests/test_checkers_harmless.py`, `tests/test_target_fit.py`: harmless apps that
  no checker may call vulnerable, and the rule that one approval covers one target.
- `tests/test_old_case_folder.py`: case folders from before the rename to Kaiken.
- `tests/test_phase3.py`, `tests/test_phase3b.py`, `tests/test_phase3c_core.py`,
  `tests/test_phase3c_discovery.py`, `tests/test_phase3c_gates.py`,
  `tests/test_phase3d.py`, `tests/test_phase3d_tail.py`,
  `tests/test_phase4_core_browser.py`, `tests/test_phase4_core_http.py`,
  `tests/test_phase4_discovery.py`, `tests/test_phase4_loop_helpers.py`,
  `tests/test_phase4a_core.py`, `tests/test_phase4a_firstuse.py`,
  `tests/test_phase4a_gates.py`, `tests/test_phase4a_loop.py`,
  `tests/test_phase4a_mcp.py`, `tests/test_phase5_reports.py`: phase
  regression suites for discovery, probes, browsers, first use and reports.
- `tests/test_phase6_*.py`: one file per feature, such as named users, the access
  matrix, checkers, canaries, AI checks, proof scripts, the second check, chains,
  cost caps, rules of engagement and source routes.

The suite has 2321 tests. Tests must not reach the public internet. Use
the `http_server` and `model_server` fixtures and fake sandbox or browser
backends; the suite needs neither Docker nor Playwright binaries. Real Docker
and browser checks run in CI and are manual smoke tests before a release.

## Commits and pull requests

- Small commits with a clear prefix: `feat:`, `fix:`, `docs:`, `test:`,
  `refactor:`, `chore:`.
- One topic per pull request. Describe what changed, why, and how it was
  tested.
- The pull request checklist mirrors CI: `uv run ruff check src tests evals`,
  `uv run ruff format --check src tests evals`, `uv run mypy` and `uv run
  pytest`.
- By contributing you agree to follow [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
- `CODEOWNERS` asks the maintainer to review every change. Dependabot checks the
  `uv` lockfile, the sandbox Dockerfile and GitHub Actions weekly; review its
  pull requests like any other change.
