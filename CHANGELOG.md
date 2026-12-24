# Changelog

All notable changes to Gotiq are recorded here. Versions follow the project's
own alpha track; the package stays private (not for public upload) until a 1.0.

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
