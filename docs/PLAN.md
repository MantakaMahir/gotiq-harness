# Product plan

Status: v0.7.0 alpha is the first public release, 2026-12-24. 0.8.0 is on `main` and
not released yet. The harness core, an 8-stage
playbook with 33 gate checks, CLI, MCP bridge, host
installers, own agent loop, autonomous scan with tool-first and chaining
approaches, Docker sandbox, optional browser, 56 built-in skill packs, read-only
subagents, one-command setup, an offline
doctor check, run metrics, context compaction, resume, request pacing, a local
vulnerable range, evaluation harness, the API surface coverage ledger, compact
surface sweep triage, probe and traffic diff tools, an out-of-band callback
listener, coverage exports, MCP HTTP and surface tools and tests are in this
repo. See [VISION.md](VISION.md) for direction.

## Problem

Coding agents can find plausible bugs quickly. Left alone they also overstate
leads, skip permission and scope, write reports without proof, and call a
payload that stopped working a fixed vulnerability. People learning security
get little coaching from a bare chat box. Professionals repeat the same case
bookkeeping in every session and lose it when they switch tools.

Kaiken addresses the method, not the model: one private case, eight gated stages,
safe tools, and a bridge that lets Claude Code, OpenCode, Codex, Cursor, Gemini
CLI, GitHub Copilot, Windsurf and Kaiken's own loop drive the same record.

## Who it is for

- **Learners:** guided mode explains why each stage matters, the habit of a top
  engineer and common mistakes. Gates stop them from reporting a guess.
- **Engineers testing their own software:** engineer track ends with a proposed
  fix and a property-based retest.
- **Bug bounty testers and lab users:** bounty track ends with a private report
  and a reusable lesson; fix and retest are optional.
- **Autonomous runs:** `kaiken scan` sets up a fresh authorised case and lets the
  own loop work it with a Docker sandbox, optional browser, skill packs and
  read-only helpers.
- **Host agents:** the skill and MCP server give any MCP-capable host the method
  without embedding the gate rules in a prompt.

## Principles

1. **Scope first.** No target is touched until permission, in-scope entries,
   budget and rules are recorded.
2. **Proof or no report.** A report points to a proven hypothesis with linked,
   redacted evidence. Honest negative results are first-class.
3. **Read-only by default.** Active, write and state-changing tests need a
   recorded approval that names the approver. Per-hypothesis approvals are tied
   to the current hypothesis fields. Scope-wide scan grants are recorded only
   from the command line by the authorising person.
4. **Verify the property, not the payload.** `not_reproduced` requires the old
   proof of concept to fail and the security property to pass.
5. **One case, many hosts.** The case file is the source of truth. Switching
   assistants loses nothing.
6. **Rules in code.** Gates, reservation of fields and tool policies are
   enforced by the harness, not only asked for in a prompt.
7. **Small trusted core.** Standard library by default, optional extras for MCP
   and Playwright, private files, no telemetry.

## What v0.1 shipped

- Pure-stdlib Python package `kaiken` with a `kaiken` CLI.
- 8-stage playbook with its gates in code (26 checks), two tracks, two modes.
- Private case store under `.kaiken/` with atomic writes, cross-thread and
  cross-process edit locks, audit trail, symlink and junction refusal, corrupt
  case skipping and reserved harness fields.
- MCP server with 19 tools including `kaiken_case`; harness errors returned as
  `ToolError` with exact blockers; case listing, creation and switching.
- Host installers for Claude Code, OpenCode and Codex.
- Own agent loop with Anthropic Messages and OpenAI Chat Completions adapters:
  pinned case, case brief with scope and open leads, retries, malformed
  tool-call recovery and history repair, per-turn call limit, truncated-response
  tool refusal, head/tail output bounding with spill-to-disk, run transcripts
  and summaries.
- Scoped own-loop tools: paged `read_file` with secret block checks,
  `search_files`, and `http_request` with URL scope, deny rules, headers,
  approvals, budget and traffic logging.
- 70 tests, ruff, mypy and CI.

## What v0.2 adds

- **Autonomous scan:** `kaiken scan` creates a fresh bounty/pro case from
  targets, `--authorized-by`, budgets, deny rules and rules of engagement, then
  runs the own loop. Modes `quick`, `standard` and `deep` set turns, request
  and time budgets. Exit codes were 0 clean, 1 error, 2 finding at or above
  `--fail-on`; the current CLI returns 3 for an unfinished scan and 64 for a
  usage or argument error so it cannot be confused with a finding (see README).
  Scan folders get `report.md`, `findings.json` and `findings.sarif` artifacts.
- **Docker sandbox:** `terminal` and `python_exec` run in a Kali image built
  from the bundled Dockerfile. Read-only project mount by default, writable
  only with `--workspace-write`, no host environment, memory/CPU/PID limits,
  `no-new-privileges`, persistent shell working directory per session, removed
  at the end of the run. `kaiken sandbox status|build` checks or builds the
  image. `--no-sandbox` skips Docker. Shell and Python traffic needs the
  `shell-network` approval, counts against the request budget, and can only
  connect to hosts and ports in recorded scope unless `--open-egress` is passed.
- **Optional browser:** Playwright Chromium behind the `[browser]` extra.
  Requests, redirects, service workers and WebSockets outside recorded scope are
  blocked, and all browser traffic goes through a scope-checking local proxy.
  Snapshots, clicks, forms, keys, waits, evaluate, screenshots, history and
  scroll. Screenshots stay under the run folder.
- **Skill packs:** 12 original knowledge packs under `src/kaiken/data/skills/`
  loaded by the own-loop `load_skill` tool; listed with `kaiken skills`.
- **Read-only subagents:** `spawn_agent`, `wait_agent` and `list_agents`. Up to
  8 children per run, 12 turns each, 4 tool calls per child turn, up to 5 skill
  packs each. Children share the case, cannot edit it or spawn, and leave a JSONL
  transcript under the run folder. They no longer share the sandbox and browser:
  they have no shell or Python tool, and each has its own browser session.
- **Traffic history and replay:** own-loop HTTP entries get request IDs
  (`REQ-1`, `REQ-2`, ...). `http_history` filters traffic; `http_replay` repeats
  a request with changes under the same scope, budget, approval and logging
  checks.
- **Scope-wide scan grants:** `active-tests` and `write-tests` approvals recorded
  only by `kaiken scan --allow-active` / `--allow-write`; `write-tests` covers
  active and write risks and also records `http-write`.
- **Exports:** Markdown report, findings JSON, CSV and SARIF 2.1.0 through
  `kaiken export`, the `Harness.export` API and scan artifacts.
- **More providers:** `openai-compatible`, `openrouter` and `ollama` aliases,
  provider-prefixed model ids, shared `KAIKEN_API_KEY` fallback and `fork()` for
  subagents.
- **More hosts:** installers for Cursor, Gemini CLI, GitHub Copilot, Windsurf
  and the universal `.agents/skills` folder, plus a repo-level
  `skills/kaiken/SKILL.md` for `npx skills add GotiqLab/kaiken`.
- 114 tests, ruff, mypy and CI on Python 3.11, 3.12 and 3.13.

## What v0.3 adds

- **One-command setup:** `kaiken setup` creates the first case and connects every
  coding agent it detects, reusing the safe installer. It is idempotent, keeps an
  existing case and host config untouched, and `--dry-run` shows the plan and
  writes nothing.
- **Offline doctor:** `kaiken doctor` is a read-only, offline health check. It
  reports the interpreter, the case, whether `.kaiken/` is git-ignored, and
  whether a provider key, the MCP extra, Docker, the sandbox image and the
  browser are present. It reports only whether a provider variable is set, never
  its value. `--json` for CI.
- **Run metrics:** each run records `duration_seconds`, `findings_proven` and
  `requests_used` in `run.json`, plus `provider` and `resumed_from` where they
  apply. `kaiken runs` shows `dur=<n>s` for recorded durations.
- **Context compaction:** long own-loop runs shorten old tool results first to
  fit the context window so turns stay, drop the oldest turn groups only when
  needed, and add a fresh case brief after each trim. The case file stays the
  source of truth.
- **Wall-clock time budget:** the own loop stops when the minute budget elapses,
  not only when turns or requests run out, and records a budget stop in
  `run.json`.
- **Resume:** `kaiken run --resume last` (or a run id) rebuilds a brief from a
  recorded run and continues on the same case.
- **Request pacing:** `--min-interval-ms N` on `run` and `scan` spaces HTTP
  requests by at least N milliseconds (0 to 10000), shared across subagents.
  Pacing waits as asked on HTTP 429, halves the rate, recovers slowly and stops
  after two refused credentialed logins on a login-like path.
- **Local vulnerable range:** `python -m kaiken.range` serves five known holes
  (IDOR, auth bypass, SSRF, a business-logic flaw and information disclosure) on
  loopback only, with `vulnerable`, `fixed` and `weak` modes, and never makes an
  outbound call. An end-to-end test scans it from an authorised scope, proves a
  finding and checks the result.
- **Docs refresh:** README, this plan and `AGENTS.md` brought up to v0.3.
- 328 tests, ruff, mypy and CI on Python 3.11, 3.12 and 3.13.

## What v0.4 shipped

- **Header injection from env:** `kaiken scan --header-env HEADER=ENV_VAR`
  attaches an auth header to in-scope requests without writing its value to the
  case, logs or output.
- **Richer findings:** optional `report.coverage` (rendered as "Coverage and
  limits"), per-hypothesis `steps`, `fix` and `verification`, and read-only SSRF
  lead guidance.
- **Evaluation harness and benchmark:** `evals/` with curated oracles for the
  local range, SPA lab, VAmPI and Juice Shop, `docs/EVALUATION.md`, and the
  0.4.0 benchmark in `docs/BENCHMARK.md` with raw artifacts.
- **Scan and README polish:** the read-only VAmPI run exposed the
  `/users/v1/_debug` exploration gap that 0.5 closes.

## What v0.5 adds

- **API surface coverage ledger:** `surface.py` parses OpenAPI 3 and Swagger 2
  JSON, `robots.txt` Allow/Disallow literal prefixes and same-origin sitemap
  `<loc>` URLs. Read-only endpoints are stored in the case under
  `surface.endpoints` with `EP-n` ids, matched against real requests (exact path
  or template) and marked tested only by a valid 2xx response (refused, missing,
  fallback, error and failed answers are `reached`, not tested). State-changing
  path segments (split on `-`, `_` and capitals) and `operationId`/`summary`
  actions such as `createdb` or `deleteUser` are skipped automatically with a
  reason. The `report.surface` gate blocks the report and the deterministic scan
  stop until every endpoint is tested or skipped with a written reason.
  Surfaces: `kaiken surface`, `kaiken_surface` / `kaiken_surface_skip` own-loop
  tools and MCP tools.
- **Traffic diff:** `http_diff` compares two recorded exchanges from different
  sessions or identities and reports status/body changes, changed JSON fields,
  credential class and request match without exposing header values.
- **Out-of-band callback listener:** `oob_start`, `oob_new_url`, `oob_poll` and
  `oob_stop` (loopback by default, optional public URL with `{port}`, per-URL
  tokens, redacted sensitive headers, bounded callbacks). The loop stops the
  listener in its cleanup block.
- **Coverage export:** `coverage.json` in scan artifacts,
  `kaiken export --format coverage`, `kaiken_coverage` MCP tool.
- **Two more skill packs:** `api-surface-testing` and
  `counterevidence-and-severity` (14 total).
- **Counts:** 27 gates, 31 own-loop tools plus 3 subagent tools (15-tool
  read-only subagent belt), 22 MCP tools, 541 tests.
- **Honest limit:** the VAmPI gap is now covered deterministically by tests. A
  fresh 0.5 model benchmark was not run because the local model pooler returned
  `503 quota_exhausted`.

## What v0.8.0 adds (on main, not released yet)

This version closes the gaps from the production-readiness list (issue #8).

- **Scoped sandbox network:** sandbox commands reach only the hosts and ports in recorded
  scope and need the `shell-network` approval. The browser checks redirects, workers and
  WebSockets too.
- **Approvals by a person:** `kaiken approve` needs a terminal and a typed confirmation.
  An agent over MCP cannot record an approval or widen scope after the scope stage. A new
  MCP case starts with its copied scope locked, a session pinned past the scope stage
  starts locked, and the lock is stored with the case so a restart keeps it.
- **Grounded proof:** unknown request IDs are refused, recorded evidence keeps a redacted
  request/response snapshot, and high or critical findings need recorded attack and
  control requests that got answers, fit the target, differ as requests and have
  different answers. Recorded evidence says `recorded by Kaiken, conclusion by the agent`
  unless code decided the result.
- **JavaScript routes:** `js_routes` lists what a front end calls and feeds the ledger.
- **Surface accuracy:** a `summary` is judged by its leading verb only, while path
  segments and `operationId` keep the wide action list. The number skipped automatically
  as state-changing is shown in the summary, report, coverage and CLI.
- **Severity with a reason:** high and critical findings say why. Every proven finding is
  scanned for secrets before a report leaves the draft state, and reports and exports
  share one finding model with CSV formula quoting and fixed-finding markers.
- **Run checks and recovery:** preflight checks run before Docker or a model call,
  requests have one deadline, pacing reacts to rate limits, resume restores interval and
  auth header names, context trimming keeps turns, and stuck-agent checks stop repeated
  calls.
- **Shared cases that hold up:** a soak test kills processes at random and checks that no
  confirmed write is lost.
- **Benchmark table from raw runs**, a Next.js and Supabase style lab, and a release
  workflow with checksums, an SBOM and attestations.
- **Counts:** 54 MCP tools, 50 own-loop tools plus 3 subagent tools and 2 helper
  control tools (55 total), 33 gates, 56 skill packs, 2318 tests.
- **Still open:** a fresh benchmark with several runs per target, the PyPI publisher, and
  scope checks by path or method inside the sandbox.

## What v0.7.0 adds

- **Two testing approaches plus hybrid:** `kaiken scan --approach tool` runs a
  faster tool-first style around compact sweeps and probes; `--approach chain`
  runs model-led prompt chaining with `exploit-chaining`; `--approach hybrid`
  (default) combines both. `kaiken run` accepts the same flag. Every run records
  its approach in `run.json` and the `run_started` event.
- **Complete skill library:** 44 built-in packs (was 29). The 15 new packs cover
  cloud providers, Kubernetes and containers, framework deep dives, identity
  platforms, observability and desktop apps, browser security, recon tooling,
  code and browser tooling, supply chain and CI, web edge cases, source audit,
  exploit chaining, planner/executor discipline, fix verification and scan
  strategies. They cover the methods reviewed in Strix, Shannon and PentestGPT.
  `docs/SKILL_COVERAGE.md` maps the sources to packs.
- **Counts:** 29 MCP tools, 32 own-loop tools plus 3 subagent tools (15-tool
  read-only belt), 27 gates, 44 skill packs, 559 tests.

## What v0.6.1 adds

- **Oracle precision:** the VAmPI `user-enumeration` pattern rejects
  "enumerate account-owned records" from a `/books/v1` finding so the one-to-one
  match goes to the real `/users/v1` directory finding. Regression test covers
  the v0.6.0 wording and the correct matches.
- **Benchmark:** the v0.6.0 run and the fixed-oracle v0.6.1 rerun are recorded
  in BENCHMARK.md with raw artifacts.
- **Counts:** 29 MCP tools, 32 own-loop tools plus 3 subagent tools (15-tool
  read-only belt), 27 gates, 29 skill packs, 556 tests.

## What v0.6.0 adds

- **Compact surface sweep:** `surface_sweep` (own loop) and
  `kaiken_surface_sweep` (MCP) probe every untested read-only endpoint in one
  logged batch, up to 25 per call. Each line has request id, status, size,
  content type, record count and sensitive field names, never values; full
  bodies stay in the traffic log for `http_replay`. This removes one model turn
  per endpoint and keeps exploration token-efficient.
- **Expert skill library:** 29 built-in packs, adding `expert-methodology`,
  `recon-and-attack-surface`, `graphql-and-websockets`, `oauth-sso-saml`,
  `cache-host-header-redirect`, `ssti-and-deserialization`, `cloud-and-secrets`,
  `http-request-smuggling`, `session-mfa-ato`, `llm-and-ai-apps`,
  `nosql-injection`, `mass-assignment`, `prototype-pollution`,
  `subdomain-takeover` and `frameworks-and-source-review`. Scan and loop prompts
  tell the model to load only the few packs that fit the target and bug classes.
- **Sharper findings guidance:** reviewed 2xx endpoints that expose account
  data, credentials or private records need their own proven hypothesis even
  when another finding exists; different endpoints with different data sets are
  separate findings.
- **Benchmark integrity:** the VAmPI `user-enumeration` oracle pattern no
  longer matches a `/books/v1` book-inventory finding that mentions
  "enumerate users' book titles". The controlled VAmPI rerun is recorded in
  BENCHMARK.md with raw artifacts.
- **Provider hardening:** API keys are stripped of stray whitespace and invalid
  header errors no longer echo secret values.
- **Counts:** 29 MCP tools, 32 own-loop tools plus 3 subagent tools (15-tool
  read-only belt), 27 gates, 29 skill packs, 555 tests.

## What v0.5.1 adds

- **Host-agent HTTP tools:** MCP `kaiken_http_request`, `kaiken_http_replay`,
  `kaiken_http_history` and `kaiken_http_diff` expose the same scope, deny,
  budget, approval, redaction, traffic-log and surface-tracking engine as the
  own loop. Host agents no longer need to bypass the harness for HTTP traffic.
- **Host-agent surface tools:** MCP `kaiken_surface_import(document_url, text)`
  records endpoints from API doc, `robots.txt` or sitemap text fetched with the
  agent's own tools, and `kaiken_surface_test(endpoint_id, reference)` marks an
  endpoint tested with a short secret-checked reference stored as
  `test_reference`. Both are agent attestations; `kaiken_http_request` remains
  the verifiable path.
- **CLI surface skip:** `kaiken surface --skip EP-1 --reason "..."`. When the
  request budget is spent, `kaiken surface --skip rest --reason "..."` marks all
  remaining endpoints `not_reached`. The ledger view shows `reference=` for
  manually tested endpoints.
- **Counts:** MCP exposes 28 tools (was 22). Own-loop and subagent counts are
  unchanged. Test suite 549 tests.

## What Kaiken is not

- Not a scanner engine bundle on the host. The host package does not ship SAST,
  dependency or network scanning engines; the optional Docker sandbox image
  installs common open-source tools such as nmap, sqlmap, nuclei and ffuf, and
  the model uses them inside that sandbox.
- Not a hosted service, dashboard, billing product or telemetry pipeline.
- Not a claim that any tested system is safe. Coverage limits are reported, not
  hidden behind a "secure" label.
- Not a virtual-machine isolation boundary. The Docker sandbox protects the own
  loop's terminal and Python tools; host agents bring their own tools.
- No accuracy, speed or benchmark claims until they are measured and published
  with the method.

## Roadmap

### Remaining for 0.3 and 0.4

Most of the 0.3 roadmap has shipped: context compaction, resume, the local
range, the end-to-end scan test and the doctor git-ignore check. Still open:

- Record real scan evidence from the local range in the repo.
- The remaining 0.4 work below.

### 0.4 Extensible tools and evaluation

- `--header-env`: pass target auth headers from environment variables so a token
  never lands in the case file, logs or output. **Shipped in 0.4.**
- Evaluation harness: local lab plus public vulnerable apps or CTF-style
  targets, scoring recall, false-positive rate, proof rate and effort per run.
  Publish the task set, model settings and raw runs. **Shipped in 0.4.0** (see
  `evals/` and docs/EVALUATION.md; first benchmark in docs/BENCHMARK.md).
  Retest-correctness scoring and more targets remain.
- Plugin API for host-provided tools with the same scope, approval and logging
  rules as `http_request`.
- Stream and step-limit control for subagents, plus optional child write access
  granted by the root agent only inside a recorded approval.
- Request/response diffing and search in the captured traffic log. **Diffing
  shipped in 0.5** (`http_diff`); search stays in `http_history` filters.
- Independent model reviews of the harness design and code before a 1.0 tag.

### Research questions

- Does guided mode help a learner pass gates with fewer hints than a bare chat?
- Does property-based retest catch weak patches that a payload-only retest
  marks as fixed? The local range should include at least one weak patch.
- Which tool output bounds keep runs within context while preserving proof
  details?
- How often do host agents skip calling `kaiken_approve` unless the MCP tool
  error makes the requirement explicit?
- How much does a read-only helper pool improve scan coverage per model turn
  compared with a single loop?

## Success measures

For the local range and any published evaluation:

- Every reported finding has a reproducible proof and linked evidence.
- No false report passes the gates.
- A weak patch that blocks only the original payload is classified as
  `partially_reproduced` or `reproduced`, never `not_reproduced`.
- A full engineer-track case completes through CLI, MCP and own loop.
- CI stays green on Python 3.11, 3.12 and 3.13 with lint, format, types, tests
  and a wheel smoke test.
