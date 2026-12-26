# Kaiken vision: the AI cybersecurity engineer

Last updated: 2026-12-24.

Kaiken is becoming one AI cybersecurity engineer, not a scanner. It does the
day-to-day security work on one durable case: red, green, blue and purple team.
It keeps that case as memory, proves findings with evidence, writes reports,
proposes fixes and retests them. It runs where the engineer works: a coding
agent host, the CLI, the browser, CI, later Slack or Jira.

This file is direction. For what runs today, read "Shipped (today)"
below. For the build plan, read PLAN.md.

## Roles to grow into

- **Red team (offense):** scope and authorization intake, recon and attack
  surface mapping, web and API testing, auth and session logic, access control,
  business logic, injection, SSRF, file upload, cloud and identity exposure,
  exploit proof, attack paths, severity and impact.
- **Green team and AppSec (build):** security code review, threat modeling, PR
  and diff review, fix proposals, auto-fix pull requests, security regression
  tests, dependency, secret and IaC triage, release gates.
- **Blue team (defend):** control and detection validation, alert triage,
  hardening guidance, log evidence review, compliance evidence mapping.
- **Purple team (test the defense):** adversary emulation, then attack, detect,
  tune and retest loops that validate both the weakness and the detection.

One case is the shared memory for every role.

## Shipped (today)

These are the main features on `main`, and they are tested. The latest release is
v0.7.0; [CHANGELOG.md](../CHANGELOG.md) shows what changed after it.

- Own agent loop (`kaiken run`) with gated stages. A stage gate must pass before
  the next stage.
- Autonomous, scope-gated scan (`kaiken scan`) against targets you own, with
  selectable approaches: `tool` for faster tool-first sweeps and probes, `chain`
  for model-led prompt chaining, and `hybrid` (default) for both. `kaiken run`
  accepts the same `--approach`.
- MCP server (`kaiken mcp`) so a coding agent can drive the same case and tools
  through 54 MCP tools, including scope-checked HTTP tools, compact surface
  sweep and surface import/test tools, the scope-checked browser, the loopback
  callback listener, the read-only Docker sandbox, the skill pack guide, proof
  scripts, harness-run retest, HAR import, engine-proof checkers, hash-only
  planted canaries, real AI feature and MCP probes and one-call finding recording
  for host agents.
- Read-only subagents for parallel reading on a 24-tool belt, including mapping
  and callback tools, each with its own browser session and without shell or
  Python tools. The root can list, message and stop helpers, and every ending
  carries honest closing sections. Disable with `--no-agents`.
- Docker sandbox for shell commands, off until the `shell-network` approval and
  limited to the hosts and ports in recorded scope; each connection counts toward
  the request budget. `--open-egress` turns the host limit off with the same approval.
- Browser scope checks for requests, redirects, service workers and WebSockets.
- Context-window compaction for the loop.
- Wall-clock budget (`--max-minutes`) and a model-turn budget (`--max-turns`).
- Resume a recorded run (`kaiken run --resume <run-id>`, accepts `last`).
- Request pacing (`--min-interval-ms`) and an HTTP request budget
  (`--max-requests`), both on the HTTP tool.
- A local vulnerable range (`python -m kaiken.range`) plus an end-to-end scan
  test (`tests/test_e2e_scan.py`).
- One-command setup (`kaiken setup`) and environment checks (`kaiken doctor`).
- Run metrics: each run records its duration and is listed by `kaiken runs`.
- `--header-env` auth headers from environment variables, never written to the
  case, logs or output.
- Evaluation harness (`evals/`, `kaiken.eval`) and the benchmark report in
  `docs/BENCHMARK.md` with the 0.4.0 comparison, later 0.6.x reruns and raw
  artifacts.
- API surface coverage ledger from OpenAPI/Swagger, `robots.txt`, sitemaps and
  JavaScript bundles (`js_routes` / `kaiken_js_routes`),
  with a `report.surface` gate that blocks the report until every discovered
  read-only endpoint is tested or skipped with a reason (refused, missing,
  fallback or failed answers are `reached`, not tested).
- Recorded traffic diffing (`http_diff`) and a local out-of-band callback
  listener.
- Coverage artifact (`coverage.json`), `kaiken export --format coverage`,
  `kaiken surface` (with `--skip`), compact `surface_sweep` /
  `kaiken_surface_sweep` batch triage, 56 built-in skill packs including
  `expert-methodology`, recon, GraphQL and WebSockets, OAuth and SAML, cache and
  host headers, SSTI and deserialization, cloud providers, Kubernetes, identity
  platforms, request smuggling, session/MFA takeover, LLM and agentic apps,
  AI agent security, MCP servers, clickjacking, passkeys, resource exhaustion,
  CORS, SAML, gRPC, LDAP and XPath, header injection, PHP and ASP.NET,
  NoSQL injection, mass assignment, prototype pollution, subdomain takeover,
  framework deep dives and source review, observability stacks, desktop apps,
  argument and parser edge cases, query-language injection, browser security,
  source audit, exploit chaining, fix verification, supply chain and CI,
  planner/executor discipline and scan strategies.
- Host-agent HTTP parity: MCP `kaiken_http_request`, `kaiken_http_replay`,
  `kaiken_http_history` and `kaiken_http_diff` run through the same scope, budget,
  approval, logging and surface rules; `kaiken_surface_import` and
  `kaiken_surface_test` cover agents that use their own HTTP client.
- Host-agent toolbox parity: MCP `kaiken_browser`, `kaiken_oob`, `kaiken_sandbox`,
  `kaiken_skill` and `kaiken_record_finding` bring the own-loop browser, callback
  listener, Docker sandbox, skill packs and one-call finding record to coding
  agents with the same scope, approval, redaction and cleanup rules.
- Code-decided checks and planted canaries: MCP `kaiken_checker`, `kaiken_canary`
  and `kaiken_ai_check` bring engine-proof vulnerability checks, hash-only canary
  scanning and real AI feature and MCP probes to host agents.
- A fresh second check for every high and critical finding that code did not decide
  (`kaiken verify`, MCP `kaiken_verify`).
- Named users with real logins, and an access matrix that sends one recorded request
  as every user.
- A same-site crawler (`crawl_site`), passive checks over recorded traffic, and
  routes read from local source code (`kaiken source`).
- A cost cap (`--max-cost`) and fallback models for the own loop.
- Known issues, so a repeated finding is marked as known, and scope requests that
  only a person can accept.
- Reports in Markdown, HTML, JSON, CSV and SARIF.

## Future (not built yet)

Everything below is direction, not shipped. Do not treat any of it as present.

### v0.4 and v0.5 leftovers (not built yet)

- Published package on PyPI and a one-line install path. The release workflow is
  ready; the PyPI publisher is not set up (GitHub issue #5).
- `kaiken demo`: start the local range and run a guided quick scan from one
  command.
- Auth profiles for dedicated test accounts, stored outside the case.
- GitHub Action and CI scan: PR summary and SARIF upload, read-only by default.
- Plugin API for host tools under the same scope, approval, budget and logging
  rules.
- More labs and retest-correctness scoring in the evaluation harness.

### v0.6+ "Security engineer workflows" (not built yet)

- Code review and PR diff mode, then auto-fix pull requests with tests and human
  approval.
- Ticketing and chat: GitHub and GitLab issues, Jira, Slack. Report, ticket and
  retest in one case.
- Scheduled and event-driven runs with result diffing for continuous
  monitoring.
- Cloud, identity and posture packs in read-only mode.
- Team memory, reusable skills, case templates and a case dashboard.
- SSO, SCIM, RBAC, audit log and usage metering for paid tiers.
- A control plane API and worker queue for long-running, concurrent
  assessments.

### v1.0 "The AI security engineer" (not built yet)

- Red, green, blue and purple role packs on one shared case.
- Always-on per-asset agent: watch changes, test, prove, propose fixes, retest,
  report.
- Multi-agent team with parallel specialists, shared evidence and a human
  approval layer.
- Purple-team attack, detect and tune loops.
- A marketplace of skills, packs and integrations.
- Hosted or on-prem control plane, published benchmarks and public scorecards.

## North-star metrics (to measure, not yet measured)

None of these are measured yet. Every number must come from repeated runs with a
fixed task set, model and settings. Publish the method, raw runs and model
version. Never claim a number before it is measured. Do not quote competitor
numbers from memory.

| Metric | What it means | Direction |
|---|---|---|
| Setup time | Clean machine to first local scan started | Under 5 minutes |
| Time to first proven finding | Scan start to first proven hypothesis with linked evidence | Lower |
| Proof rate | Valid findings proven with evidence, over valid findings in the task set | Higher |
| False-report rate | Reported findings that do not reproduce, over all reports | Zero by gate design |
| Retest correctness | Weak patches caught and fixed patches passed | 100 percent on the published set |
| Cost per proven finding | Tokens, dollars and wall-clock minutes per proven finding | Lower |
| Coverage honesty | Tested categories vs recorded not-tested categories | No hidden gaps |
| Resume success | Interrupted runs continued to a valid stop without duplicate work | Higher |

The evaluation harness exists since v0.4, the 0.4.0 comparison is published in
`docs/BENCHMARK.md`, and later 0.6.x reruns on the same VAmPI lab are recorded
there with raw artifacts. The other metrics above are still targets, not
results.
