# Gotiq vision: the AI cybersecurity engineer

Last updated: 2026-12-24.

Gotiq is becoming one AI cybersecurity engineer, not a scanner. It does the
day-to-day security work on one durable case: red, green, blue and purple team.
It keeps that case as memory, proves findings with evidence, writes reports,
proposes fixes and retests them. It runs where the engineer works: a coding
agent host, the CLI, the browser, CI, later Slack or Jira.

This file is direction. For what runs today, read "Shipped in v0.3 (today)"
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

## Shipped in v0.3 (today)

These exist now and are tested. This is the whole list.

- Own agent loop (`gotiq run`) with gated stages. A stage gate must pass before
  the next stage.
- Autonomous, scope-gated scan (`gotiq scan`) against targets you own.
- MCP server (`gotiq mcp`) so a coding agent can drive the same case and tools.
- Read-only subagents for parallel reading. Disable with `--no-agents`.
- Docker sandbox for shell commands. Read the egress caveat below.
- Context-window compaction for the loop.
- Wall-clock budget (`--max-minutes`) and a model-turn budget (`--max-turns`).
- Resume a recorded run (`gotiq run --resume <run-id>`, accepts `last`).
- Request pacing (`--min-interval-ms`) and an HTTP request budget
  (`--max-requests`), both on the HTTP tool.
- A local vulnerable range (`python -m gotiq.range`) plus an end-to-end scan
  test (`tests/test_e2e_scan.py`).
- One-command setup (`gotiq setup`) and environment checks (`gotiq doctor`).
- Run metrics: each run records its duration and is listed by `gotiq runs`.

Sandbox egress caveat: "Sandbox shell commands are not restricted to recorded scope; the sandbox can reach other hosts. Use --no-sandbox for live targets unless you have network isolation."

## Future (not built yet)

Everything below is direction, not shipped. Do not treat any of it as present.

### v0.4 "One command, measured" (not built yet)

- Published package and a one-line install path.
- `gotiq demo`: start the local range and run a guided quick scan from one
  command.
- Evaluation harness over the local range and public labs (Juice Shop, DVWA,
  WebGoat). Publish the task set, model, settings and raw runs.
- Auth profiles for dedicated test accounts, stored outside the case.
- GitHub Action and CI scan: PR summary and SARIF upload, read-only by default.
- Plugin API for host tools under the same scope, approval, budget and logging
  rules.
- More skill packs and a short metrics summary artifact.

### v0.5 "Security engineer workflows" (not built yet)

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

Measurement starts when the evaluation harness exists (v0.4). Until then these
are targets, not results.
