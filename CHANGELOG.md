# Changelog

All notable changes to Gotiq are recorded here. Versions follow the project's
own alpha track.

## 0.5.0

Depth from existing open-source pentest tools, deterministic coverage and a
reproducible surface gate.

### Added

- API surface coverage ledger (`surface.py`): read-only endpoints from OpenAPI 3
  and Swagger 2 JSON documents, `robots.txt` Allow/Disallow literal prefixes and
  same-origin sitemap `<loc>` URLs are stored in the case under
  `surface.endpoints` (`EP-1`, `EP-2`, ...). Path matching prefers exact paths
  then templates. Obviously state-changing segments such as `createdb`, `logout`
  and `setup` are skipped automatically with a reason. Destinations outside scope
  or under a deny rule are dropped.
- `report.surface` gate: the report gate (and the scan stop rule through
  `report_recorded`) blocks until every tracked endpoint is `tested` by one
  completed HTTP response (a failed connection does not count) or `skipped` with
  a written reason. This closes the 0.4.0 VAmPI gap (`/users/v1/_debug`) by
  construction.
- `gotiq_surface` and `gotiq_surface_skip` own-loop tools, `gotiq surface` CLI
  command (with `--json`), and MCP `gotiq_surface`, `gotiq_surface_skip` and
  `gotiq_coverage` tools.
- Deterministic probe tools: `verify_sqli` runs a bounded baseline and repair
  check on one parameter (query, form, JSON, path, cookie or header, dotted JSON
  paths supported), compares responses with reflections removed and returns a
  verdict (`confirmed`, `likely`, `filtered`, `not_detected`, `inconclusive`) with
  a request id per step (16-request cap). `batch_probe` tries up to 25 values,
  removes reflected input, clusters answers and recognizes SQL error signatures
  (stops early on HTTP 429 or two transport errors).
- `http_diff`: compares two recorded exchanges and reports credential class,
  request match, status/body change, changed JSON fields and a lead sentence
  without printing header values.
- Local out-of-band callback listener (`oob.py`): `oob_start`, `oob_new_url`,
  `oob_poll` and `oob_stop` own-loop tools. Binds loopback by default, supports
  a public `{port}` URL, issues a token per URL, redacts sensitive callback
  headers and caps callbacks. The loop stops the listener in its `finally`
  block.
- Coverage report and artifact: `coverage.json` in scan artifacts,
  `gotiq export --format coverage`, `coverage_report` / `export_coverage` API.
- Two skill packs: `api-surface-testing` and `counterevidence-and-severity`
  (14 total).
- Tool/harness tests for the surface ledger, probes, diff, OOB listener,
  coverage export, CLI and MCP tools against local HTTP servers.

### Changed

- Version bumped to 0.5.0. The package no longer carries the
  `Private :: Do Not Upload` classifier.
- Own-loop tool belt has 31 tools plus the 3 subagent tools; the read-only
  subagent belt has 15 tools (adds `http_diff` and `gotiq_surface`); MCP exposes
  22 tools; gates total 27.
- Scan artifacts now include `coverage.json` alongside `report.md`,
  `findings.json` and `findings.sarif`.
- README, AGENTS.md, PLAN.md, STAGES.md, ARCHITECTURE.md, VISION.md and the
  bundled skill file updated for the new tools, counts, limits and gates.
- Test suite grown to 541 tests.

## 0.4.0

Depth and release hygiene.

### Added

- `gotiq scan --header-env HEADER=ENV_VAR` (repeatable): attach an authentication
  header to in-scope requests, reading its value from an environment variable at
  scan start. The value never lands in the case file, scope, rules, plan, events,
  traffic log, or stdout/stderr; in-scope requests get the header automatically and
  an injected default wins over an agent-supplied header of the same name. Scope
  checks still run first, so a denied or out-of-scope request never receives it.
  Header names are validated (no malformed pairs, bad header names, hop-by-hop,
  host or content-length headers, duplicates, or missing or empty env vars).
- `report.coverage`: an optional list field for a coverage and limits ledger. When
  set, the report renders a "Coverage and limits" section and `findings.json`
  carries the list at the top level. The scan guidance asks the agent to record the
  endpoints and bug classes tested and the areas skipped, and to be explicit that no
  finding in an area is not a clean bill of health.
- Per-hypothesis `steps`, `fix` and `verification`, settable when proving (via the
  `gotiq_prove` tool, `gotiq prove --step/--fix/--verification`, or the MCP tool), so
  every proven finding is triage-ready. The report's additional-findings section and
  `findings.json` carry them. Old proofs without these fields render as before.
- Scan guidance for read-only SSRF leads: test a URL, fetch, proxy, webhook,
  callback or link parameter against one in-scope or loopback target with GET, never
  send traffic to an out-of-scope host or use write verbs, and note a skipped lead.
- Evaluation harness (`evals/`, `gotiq.eval`): score `gotiq scan` findings against
  curated read-only oracles for the local range, a new stdlib SPA lab, VAmPI and Juice
  Shop. `evals/run_eval.py` starts the local labs, runs scans, scores recall,
  false-positive rate and proof rate, and writes `summary.json` and `summary.md`;
  `evals/labs/public_labs.sh` runs the Docker labs on loopback. See docs/EVALUATION.md.
- Benchmark report (`docs/BENCHMARK.md`) and raw run artifacts under
  `docs/benchmarks/v0.4.0/`: Gotiq 0.4.0, three runs per target, versus Strix,
  PentestGPT and Shannon on VAmPI, same local model.

### Changed

- Version bumped to 0.4.0. Added this changelog.
- Evaluation scoring: match a finding's own text before linked evidence, and use
  maximum one-to-one matching instead of greedy order. Tightened the VAmPI oracle so a
  `/books/v1` listing is not scored as user enumeration.
- Test suite grown to 328 tests, including the evaluation scoring tests.

## 0.3.4

- Scan guidance: keep one distinct issue per hypothesis; do not bundle separate
  endpoints or bug classes into a single lead, and never leave an observed issue
  unevidenced or folded into another lead.

## 0.3.2 and 0.3.3

- Per-finding severity: a hypothesis carries an optional severity, and the report,
  `findings.json`, SARIF and CSV present every proven finding with its own severity,
  not only the reported one.
- Access-control probing: probe caller-controlled identities, ids, roles and headers
  with at least two plausible read-only values, and do not resolve a lead on a
  missing-credential 401 or 403.

## 0.3.1

- Honest outcome report for a case closed with no finding proven.
- Discoverable local practice range: the range links an OpenAPI description at
  `/openapi.json`, and the scan reads linked API docs before closing.
- A deterministic scan stop: `gotiq scan` stops cleanly once the report is recorded
  or the case is closed, before another model call, and does not wander into the
  optional fix and retest stages.

## 0.3.0

- The harness core, CLI and gated stages (recon, scope, map, pick, prove, report,
  fix, retest, retro) with quality gates per stage.
- Gotiq's own agent loop and the autonomous `gotiq scan` command, with a Docker
  sandbox, an optional scope-checked browser, read-only subagents and skill packs.
- MCP bridge and installers for Claude Code, OpenCode, Codex, Cursor, Gemini CLI,
  GitHub Copilot and Windsurf.
- Context compaction and resume, a local vulnerable range, and an end-to-end scan
  test.
